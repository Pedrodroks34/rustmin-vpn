//! Whether the user wants the VPN on, kept across restarts of the daemon.
//!
//! The file holds that choice and nothing else. Networks are not stored here: the server keeps
//! the memberships of the device identity and lists them after the login.

use super::DaemonContext;
use crate::daemon::ipc::IpcResponse;
use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};

const STATE_FILE: &str = "state.json";
const DAMAGED_FILE: &str = "state.json.damaged";
const STATE_VERSION: u32 = 1;
const MAX_STATE_BYTES: u64 = 8192;
const FIRST_RETRY: Duration = Duration::from_secs(2);
const MAX_RETRY: Duration = Duration::from_secs(60);
/// An interface that lived this long did not fail because of the last attempt.
const STABLE_INTERFACE: Duration = Duration::from_secs(60);

#[derive(Serialize, Deserialize)]
struct StoredState {
    version: u32,
    vpn_enabled: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum Loaded {
    Missing,
    Enabled(bool),
    Damaged(String),
}

pub(super) struct PowerState {
    dir: PathBuf,
}

impl PowerState {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    /// A file that cannot be read leaves the VPN off and stays as it is.
    pub fn enabled(&self) -> bool {
        match load(&self.dir) {
            Loaded::Enabled(enabled) => enabled,
            Loaded::Missing => false,
            Loaded::Damaged(reason) => {
                warn!(%reason, "stored power state not usable: the VPN stays off");
                false
            }
        }
    }

    pub fn store(&self, enabled: bool) -> crate::Result<()> {
        match load(&self.dir) {
            Loaded::Enabled(current) if current == enabled => return Ok(()),
            Loaded::Damaged(_) => {
                let kept = self.dir.join(DAMAGED_FILE);
                std::fs::rename(self.dir.join(STATE_FILE), &kept)
                    .context("damaged power state could not be set aside")?;
                warn!(file = %kept.display(), "damaged power state set aside");
            }
            _ => {}
        }
        save(&self.dir, enabled).or_else(|e| {
            // Without a file the VPN stays off, which works on a full disk too.
            if !enabled && std::fs::remove_file(self.dir.join(STATE_FILE)).is_ok() {
                return Ok(());
            }
            Err(e)
        })
    }
}

fn load(dir: &Path) -> Loaded {
    let text = match read_file(dir, STATE_FILE) {
        Ok(Some(text)) => text,
        Ok(None) => return Loaded::Missing,
        Err(e) => return Loaded::Damaged(e.to_string()),
    };
    match serde_json::from_str::<StoredState>(&text) {
        Ok(state) if state.version == STATE_VERSION => Loaded::Enabled(state.vpn_enabled),
        Ok(state) => Loaded::Damaged(format!("unknown version {}", state.version)),
        Err(e) => Loaded::Damaged(e.to_string()),
    }
}

fn save(dir: &Path, enabled: bool) -> crate::Result<()> {
    let state = StoredState {
        version: STATE_VERSION,
        vpn_enabled: enabled,
    };
    write_file(dir, STATE_FILE, &serde_json::to_string(&state)?)
}

/// A small file of the state directory. `None` when it does not exist.
pub(super) fn read_file(dir: &Path, name: &str) -> std::io::Result<Option<String>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join(name));
    let mut text = String::new();
    match file {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
        Ok(file) => file.take(MAX_STATE_BYTES).read_to_string(&mut text)?,
    };
    Ok(Some(text))
}

/// Replaces the file in one step. The caller holds `power_lock`.
pub(super) fn write_file(dir: &Path, name: &str, text: &str) -> crate::Result<()> {
    let temporary = dir.join(format!(".state.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&temporary);
    let written = (|| -> crate::Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)
            .context("create")?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&temporary, dir.join(name)).context("replace")?;
        std::fs::File::open(dir)?.sync_all()?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    written
}

impl DaemonContext {
    /// Records an explicit choice of the user. The caller holds `power_lock`.
    pub(super) fn choose_power(&self, enabled: bool) -> crate::Result<()> {
        self.power_wanted.send_replace(enabled);
        let Some(state) = &self.power_state else {
            return Ok(());
        };
        tokio::task::block_in_place(|| state.store(enabled)).inspect_err(|e| {
            warn!(error = %e, enabled, "power state not stored: the next start uses the earlier one");
        })
    }

    /// Turns the VPN on again after a restart or a failure of the interface, for as long as the
    /// user wants it on.
    pub(super) async fn keep_power(self: Arc<Self>) {
        let mut wanted = self.power_wanted.subscribe();
        let mut failures = 0u32;
        loop {
            if wanted.wait_for(|on| *on).await.is_err() {
                return;
            }
            if self.connected.load(Ordering::SeqCst) {
                let since = Instant::now();
                tokio::select! {
                    _ = self.power_lost.notified() => {}
                    _ = wanted.wait_for(|on| !*on) => {}
                }
                if since.elapsed() >= STABLE_INTERFACE {
                    failures = 0;
                }
                continue;
            }
            if failures > 0 {
                let delay = (FIRST_RETRY * (1 << (failures - 1).min(5))).min(MAX_RETRY);
                let off = tokio::time::timeout(delay, wanted.wait_for(|on| !*on)).await;
                if off.is_ok() {
                    failures = 0;
                    continue;
                }
            }
            failures = failures.saturating_add(1);
            match self.restore_power().await {
                Some(IpcResponse::Error { code, message }) => {
                    warn!(code, %message, failures, "VPN not restored; trying again later");
                }
                Some(_) => info!("VPN restored"),
                None => {}
            }
        }
    }

    /// Never registers a device: that needs a request of the user.
    async fn restore_power(&self) -> Option<IpcResponse> {
        let _power = self.power_lock.lock().await;
        if !*self.power_wanted.borrow() || self.connected.load(Ordering::SeqCst) {
            return None;
        }
        let outcome = self.power_on().await;
        // Under `power_lock`, so that it never replaces the result of a later power change.
        if let IpcResponse::Error { message, .. } = &outcome {
            self.set_vpn_error(Some(message.clone()));
        }
        Some(outcome)
    }
}

/// A private directory for one test, removed at its end.
#[cfg(test)]
pub(super) struct TestDir(PathBuf);

#[cfg(test)]
impl TestDir {
    pub fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "rustmin-state-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn the_choice_survives_and_the_file_is_private() {
        let dir = TestDir::new();
        let state = PowerState::new(dir.path().to_path_buf());
        assert!(!state.enabled(), "a new device starts off");
        state.store(true).unwrap();
        assert!(state.enabled());
        let meta = std::fs::metadata(dir.path().join(STATE_FILE)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        state.store(false).unwrap();
        assert!(!PowerState::new(dir.path().to_path_buf()).enabled());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn a_damaged_file_means_off_and_is_kept() {
        for content in [
            "",
            "{",
            "{\"version\":2,\"vpn_enabled\":true}",
            "[true]",
            "\u{0}\u{0}",
        ] {
            let dir = TestDir::new();
            let path = dir.path().join(STATE_FILE);
            std::fs::write(&path, content).unwrap();
            let state = PowerState::new(dir.path().to_path_buf());
            assert!(!state.enabled(), "{content:?}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), content);
            state.store(true).unwrap();
            assert!(state.enabled());
            let kept = std::fs::read_to_string(dir.path().join(DAMAGED_FILE)).unwrap();
            assert_eq!(kept, content);
        }
    }

    #[test]
    fn a_link_in_place_of_the_file_is_not_followed() {
        let dir = TestDir::new();
        let other = dir.path().join("other");
        std::fs::write(&other, "{\"version\":1,\"vpn_enabled\":true}").unwrap();
        std::os::unix::fs::symlink(&other, dir.path().join(STATE_FILE)).unwrap();
        assert!(matches!(load(dir.path()), Loaded::Damaged(_)));
    }

    #[test]
    fn a_power_off_counts_even_when_the_file_cannot_be_written() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TestDir::new();
        let state = PowerState::new(dir.path().to_path_buf());
        state.store(true).unwrap();
        // A directory in the place of the temporary file makes the write fail.
        let temporary = format!(".state.{}.tmp", std::process::id());
        std::fs::create_dir_all(dir.path().join(&temporary).join("x")).unwrap();
        state.store(false).unwrap();
        assert!(!state.enabled());
        assert!(state.store(true).is_err());

        std::fs::remove_dir_all(dir.path().join(&temporary)).unwrap();
        state.store(true).unwrap();
        let mode = |bits| std::fs::set_permissions(dir.path(), PermissionsExt::from_mode(bits));
        mode(0o500).unwrap();
        let stored = state.store(false);
        mode(0o700).unwrap();
        assert!(stored.is_err(), "the caller has to tell the user");
    }
}
