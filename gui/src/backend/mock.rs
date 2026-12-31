use super::types::*;
use std::collections::HashMap;

#[derive(Debug, Clone)]
pub struct MockDaemon {
    powered: bool,
    networks: Vec<String>,
    peers: Vec<u64>,
    commands: HashMap<String, u32>,
}

impl Default for MockDaemon {
    fn default() -> Self {
        Self::new()
    }
}

impl MockDaemon {
    pub fn new() -> Self {
        Self {
            powered: false,
            networks: Vec::new(),
            peers: Vec::new(),
            commands: HashMap::new(),
        }
    }

    pub fn execute(&mut self, name: &str) -> Result<(bool, String), String> {
        *self.commands.entry(name.to_string()).or_insert(0) += 1;
        let count = self.commands.get(name).copied().unwrap_or(0);

        let outcome = match name {
            "SwitchPower" => {
                self.powered = !self.powered;
                if self.powered {
                    (true, "data plane on".to_string())
                } else {
                    (false, "data plane off".to_string())
                }
            }
            "QueryStatus" => (
                true,
                format!(
                    "connected={} peers={} networks={}",
                    self.powered,
                    self.peers.len(),
                    self.networks.len()
                ),
            ),
            "EnumNetworks" => (true, self.networks.join(", ")),
            "JoinNetwork" => {
                self.networks.push(format!("network-mock-{count}"));
                (true, "joined the network (mock)".to_string())
            }
            "CreateNetwork" => {
                self.networks.push(format!("created-mock-{count}"));
                (true, "network created (mock)".to_string())
            }
            "LeaveNetwork" => (false, "leave network: identifier discarded".to_string()),
            "ListPeers" => (true, format!("{} peers", self.peers.len())),
            "Disconnect" => {
                self.powered = false;
                (false, "disconnected".to_string())
            }
            "EstadoPlano" => (
                false,
                "504: the data plane is not available without CAP_NET_ADMIN".to_string(),
            ),
            other => (false, format!("unknown command: {other}")),
        };
        Ok(outcome)
    }

    pub fn mock_snapshot(&self) -> DaemonSnapshot {
        let mut i = DaemonSnapshot::loading();
        i.availability = if self.powered {
            DaemonAvailability::Ready
        } else {
            DaemonAvailability::Unavailable
        };
        i.powered = self.powered;
        i.phase = if self.powered {
            ControlSessionPhase::Connected
        } else {
            ControlSessionPhase::Disconnected
        };
        i.active_network = self.networks.last().cloned();
        i.networks = self
            .networks
            .iter()
            .map(|n| Network {
                nid: None,
                peers: Vec::new(),
                id: None,
                name: n.clone(),
                owned: true,
                standing: Default::default(),
            })
            .collect();
        i.peers = Vec::new();
        i.vip = Address::Unavailable {
            reason: UnavailableReason::NoDataPlane,
        };
        i.vmac = Address::Unavailable {
            reason: UnavailableReason::NoDataPlane,
        };
        i.traffic = None;
        i.updated_at = super::format::utc_clock();
        i.events
            .push("MOCK: invented data, only for the layout".to_string());
        i
    }
}

pub fn init_mock(powered: bool, networks: &[&str]) -> MockDaemon {
    let mut m = MockDaemon::new();
    m.powered = powered;
    m.networks = networks.iter().map(|s| s.to_string()).collect();
    m
}
