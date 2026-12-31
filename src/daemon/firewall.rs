//! The firewall that the user chose for the virtual interface, kept across restarts.

use super::{power, DaemonContext};
use crate::daemon::ipc::{FirewallState, IpcResponse};
use crate::firewall::{
    system_firewall, Firewall, FirewallError, FirewallMode, FirewallRules, SystemFirewall,
};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::MutexGuard;
use std::time::{Duration, Instant};
use tracing::{info, warn};

const FILE: &str = "firewall.json";
const DAMAGED_FILE: &str = "firewall.json.damaged";
const VERSION: u32 = 1;
/// Short, because the user runs the command that the window shows and looks again.
const SYSTEM_CHECK_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Serialize, Deserialize)]
struct Stored {
    version: u32,
    #[serde(flatten)]
    rules: FirewallRules,
}

/// The holder of `power_lock` is the only one who changes it.
pub(super) struct FirewallControl {
    dir: Option<PathBuf>,
    rules: FirewallRules,
    decided: bool,
    /// The choice for a new installation is not on the disk yet.
    unsaved: bool,
    active: Option<Firewall>,
    system: Option<(Instant, Option<(SystemFirewall, Option<bool>)>)>,
}

impl Default for FirewallControl {
    /// A daemon without a state directory does only what it is asked to.
    fn default() -> Self {
        Self {
            dir: None,
            rules: FirewallRules::only(FirewallMode::Unrestricted),
            decided: false,
            unsaved: false,
            active: None,
            system: None,
        }
    }
}

impl FirewallControl {
    /// A new installation is protected. One from before the firewall keeps its behaviour, because
    /// a service that members use would stop without a word, until the user decides.
    pub fn load(dir: PathBuf) -> Self {
        let (mode, decided) = match read(&dir) {
            Ok(Some(rules)) => {
                return Self {
                    dir: Some(dir),
                    rules,
                    decided: true,
                    ..Self::default()
                }
            }
            Ok(None) if crate::client::control_flow::identity_path(&dir).exists() => {
                (FirewallMode::Unrestricted, false)
            }
            Ok(None) => {
                let mut control = Self {
                    dir: Some(dir),
                    rules: FirewallRules::only(FirewallMode::Protected),
                    decided: true,
                    unsaved: true,
                    ..Self::default()
                };
                control.save_first_choice();
                return control;
            }
            Err(e) => {
                warn!(error = %e, "stored firewall setting not usable: the interface is protected");
                (FirewallMode::Protected, true)
            }
        };
        Self {
            dir: Some(dir),
            rules: FirewallRules::only(mode),
            decided,
            ..Self::default()
        }
    }

    /// Without the file, the next start would take this installation for an older one.
    fn save_first_choice(&mut self) {
        if let (true, Some(dir)) = (self.unsaved, &self.dir) {
            match write(dir, &self.rules) {
                Ok(()) => self.unsaved = false,
                Err(e) => warn!(error = %e, "firewall setting not stored"),
            }
        }
    }

    fn enforce(&mut self, interface: &str, rules: &FirewallRules) -> Result<(), FirewallError> {
        match &mut self.active {
            Some(_) if rules.mode == FirewallMode::Unrestricted => self.active = None,
            Some(active) => active.replace(rules)?,
            None => self.active = Firewall::new(interface, rules)?,
        }
        Ok(())
    }

    fn state(&mut self, interface: &str) -> FirewallState {
        let system = match self.system {
            Some((at, system)) if at.elapsed() < SYSTEM_CHECK_INTERVAL => system,
            _ => {
                let system = system_firewall(interface);
                self.system = Some((Instant::now(), system));
                system
            }
        };
        FirewallState {
            mode: self.rules.mode,
            ports: self.rules.ports.clone(),
            decided: self.decided,
            system: system.map(|(name, _)| name),
            system_allows: system.and_then(|(_, allows)| allows),
        }
    }
}

fn read(dir: &Path) -> crate::Result<Option<FirewallRules>> {
    let Some(text) = power::read_file(dir, FILE)? else {
        return Ok(None);
    };
    let stored: Stored = serde_json::from_str(&text)?;
    anyhow::ensure!(
        stored.version == VERSION,
        "unknown version {}",
        stored.version
    );
    stored.rules.check()?;
    Ok(Some(stored.rules))
}

fn write(dir: &Path, rules: &FirewallRules) -> crate::Result<()> {
    if read(dir).is_err() {
        std::fs::rename(dir.join(FILE), dir.join(DAMAGED_FILE))
            .context("damaged firewall setting could not be set aside")?;
    }
    let stored = Stored {
        version: VERSION,
        rules: rules.clone(),
    };
    power::write_file(dir, FILE, &serde_json::to_string(&stored)?)
}

impl DaemonContext {
    pub(super) fn firewall(&self) -> MutexGuard<'_, FirewallControl> {
        // A poisoned lock still holds a whole value.
        self.firewall
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub(super) fn firewall_state(&self) -> FirewallState {
        self.firewall().state(&self.config.interface.interface_name)
    }

    /// The caller holds `power_lock`, and does not open the interface after an error.
    pub(super) fn raise_firewall(&self) -> Result<(), FirewallError> {
        if self.config.interface.mock_mode {
            return Ok(());
        }
        let mut control = self.firewall();
        control.save_first_choice();
        let rules = control.rules.clone();
        control.enforce(&self.config.interface.interface_name, &rules)?;
        info!(mode = ?rules.mode, ports = rules.ports.len(), "firewall of the interface set");
        Ok(())
    }

    /// The caller holds `power_lock`, and the interface is closed.
    pub(super) fn lower_firewall(&self) {
        self.firewall().active = None;
    }

    pub(super) async fn set_firewall(&self, rules: FirewallRules) -> IpcResponse {
        if let Err(e) = rules.check() {
            return IpcResponse::Error {
                code: 400,
                message: e.to_string(),
            };
        }
        let _power = self.power_lock.lock().await;
        let running = self.connected.load(Ordering::SeqCst) && !self.config.interface.mock_mode;
        let mut control = self.firewall();
        if running {
            let interface = &self.config.interface.interface_name;
            if let Err(e) = control.enforce(interface, &rules) {
                warn!(error = %e, "firewall not changed");
                return IpcResponse::Error {
                    code: 500,
                    message: format!("The firewall of the interface could not be set: {e}"),
                };
            }
        }
        info!(mode = ?rules.mode, ports = rules.ports.len(), running, "firewall chosen");
        let stored = match &control.dir {
            Some(dir) => write(dir, &rules),
            None => Ok(()),
        };
        control.rules = rules;
        control.decided = true;
        match stored {
            Ok(()) => IpcResponse::Success {
                message: "Firewall changed".to_string(),
            },
            Err(e) => {
                warn!(error = %e, "firewall setting not stored");
                IpcResponse::Error {
                    code: 507,
                    message: "The firewall changed, but the choice was not saved. The next start uses the earlier one".to_string(),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::daemon::power::TestDir;
    use crate::firewall::{PortProtocol, PortRule};

    fn mode_after_start(dir: &TestDir) -> (FirewallMode, bool) {
        let control = FirewallControl::load(dir.path().to_path_buf());
        (control.rules.mode, control.decided)
    }

    #[test]
    fn a_new_installation_stays_protected_after_a_full_disk() {
        let dir = TestDir::new();
        let state = dir.path().join("state");
        let mut control = FirewallControl::load(state.clone());
        assert_eq!(control.rules.mode, FirewallMode::Protected);
        assert!(control.unsaved);
        std::fs::create_dir(&state).unwrap();
        std::fs::write(crate::client::control_flow::identity_path(&state), "{}").unwrap();
        control.save_first_choice();
        let control = FirewallControl::load(state);
        assert_eq!(control.rules.mode, FirewallMode::Protected);
        assert!(control.decided);
    }

    #[test]
    fn a_new_installation_is_protected_and_stays_so() {
        let dir = TestDir::new();
        assert_eq!(mode_after_start(&dir), (FirewallMode::Protected, true));
        // The identity comes with the first power on.
        std::fs::write(dir.path().join("identity"), "x").unwrap();
        assert_eq!(mode_after_start(&dir), (FirewallMode::Protected, true));
    }

    #[test]
    fn an_older_installation_changes_only_when_the_user_decides() {
        for name in ["identity", "identidade.txt"] {
            let dir = TestDir::new();
            std::fs::write(dir.path().join(name), "x").unwrap();
            for _ in 0..2 {
                assert_eq!(mode_after_start(&dir), (FirewallMode::Unrestricted, false));
            }
            write(dir.path(), &FirewallRules::only(FirewallMode::Unrestricted)).unwrap();
            assert_eq!(mode_after_start(&dir), (FirewallMode::Unrestricted, true));
        }
    }

    #[test]
    fn a_damaged_file_protects_and_is_kept() {
        for content in [
            "",
            "{",
            r#"{"version":2,"mode":"unrestricted"}"#,
            r#"{"version":1,"mode":"open"}"#,
            r#"{"version":1,"mode":"custom","ports":[{"protocol":"tcp","first":0,"last":9}]}"#,
        ] {
            let dir = TestDir::new();
            std::fs::write(dir.path().join("identity"), "x").unwrap();
            std::fs::write(dir.path().join(FILE), content).unwrap();
            assert_eq!(mode_after_start(&dir), (FirewallMode::Protected, true));
            let kept = |name| std::fs::read_to_string(dir.path().join(name)).unwrap();
            assert_eq!(kept(FILE), content);
            let rules = FirewallRules {
                mode: FirewallMode::Custom,
                ports: vec![PortRule {
                    protocol: PortProtocol::Udp,
                    first: 27015,
                    last: 27030,
                }],
            };
            write(dir.path(), &rules).unwrap();
            assert_eq!(kept(DAMAGED_FILE), content);
            let control = FirewallControl::load(dir.path().to_path_buf());
            assert_eq!(control.rules, rules);
        }
    }
}
