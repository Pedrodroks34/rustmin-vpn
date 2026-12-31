#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonAvailability {
    Loading,
    Ready,
    NoDaemon,
    UntrustedServer,
    NeedsPrivilege,
    /// The user is in the control group, but this session started before and did not get it.
    NeedsNewSession,
    Unavailable,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlSessionPhase {
    Disconnected,
    Connecting,
    Connected,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    pub id: Option<u64>,
    pub nid: Option<String>,
    pub name: String,
    pub owned: bool,
    pub peers: Vec<u64>,
    pub standing: super::wire::Standing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub rid: u64,
    pub state: String,
    pub transport: Option<String>,
    pub name: Option<String>,
    pub vip: Option<String>,
    pub listed: bool,
    pub presence: super::wire::Presence,
    pub channel: super::wire::Channel,
    pub rx_bytes: Option<u64>,
    pub tx_bytes: Option<u64>,
    pub error: Option<String>,
    pub rtt_us: Option<u64>,
    /// How long the present link has been authenticated.
    pub connected_ms: Option<u64>,
    pub policy: super::wire::PeerPolicy,
    /// This device does not want its chat messages.
    pub blocked: bool,
}

impl Peer {
    pub fn minimal(rid: u64) -> Self {
        Self {
            rid,
            state: String::new(),
            transport: None,
            name: None,
            vip: None,
            listed: false,
            presence: super::wire::Presence::Unknown,
            channel: super::wire::Channel::Absent,
            rx_bytes: None,
            tx_bytes: None,
            error: None,
            rtt_us: None,
            connected_ms: None,
            policy: Default::default(),
            blocked: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    Known { ip: String, mac: Option<String> },
    Unavailable { reason: UnavailableReason },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnavailableReason {
    NoDataPlane,
    NoDaemon,
    NeedsPrivilege,
}

impl UnavailableReason {
    pub fn content(self) -> &'static str {
        match self {
            Self::NoDataPlane => "no active data plane",
            Self::NoDaemon => "service not available",
            Self::NeedsPrivilege => "needs privileges",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Traffic {
    pub frames_read: u64,
    pub frames_written: u64,
    pub frames_dispatched: u64,
    pub frames_invalid: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DaemonSnapshot {
    pub availability: DaemonAvailability,
    pub phase: ControlSessionPhase,
    pub powered: bool,
    pub active_network: Option<String>,
    pub active_network_id: Option<u64>,
    pub networks: Vec<Network>,
    pub peers: Vec<Peer>,
    pub vip: Address,
    pub vmac: Address,
    pub node_mac: Option<String>,
    pub peers_online: u64,
    pub traffic: Option<Traffic>,
    /// Why the service could not be asked.
    pub failure: Option<String>,
    pub events: Vec<String>,
    pub updated_at: String,
    pub own_name: Option<String>,
    pub own_rid: Option<u64>,
    pub rtt_broker_us: Option<u64>,
    pub vpn: super::wire::VpnState,
    pub transport_control: bool,
    /// The networks first, in the order of their names.
    pub chats: Vec<super::wire::ChatSummary>,
    /// Nothing when the service has none.
    pub firewall: Option<super::wire::FirewallState>,
}

impl DaemonSnapshot {
    pub fn loading() -> Self {
        Self {
            availability: DaemonAvailability::Loading,
            phase: ControlSessionPhase::Disconnected,
            powered: false,
            active_network: None,
            active_network_id: None,
            networks: Vec::new(),
            peers: Vec::new(),
            vip: Address::Unavailable {
                reason: UnavailableReason::NoDaemon,
            },
            vmac: Address::Unavailable {
                reason: UnavailableReason::NoDaemon,
            },
            node_mac: None,
            peers_online: 0,
            traffic: None,
            failure: None,
            events: Vec::new(),
            updated_at: "--:--:--".to_string(),
            own_name: None,
            own_rid: None,
            rtt_broker_us: None,
            vpn: Default::default(),
            transport_control: false,
            chats: Vec::new(),
            firewall: None,
        }
    }

    pub fn no_daemon(path: &str) -> Self {
        Self {
            availability: DaemonAvailability::NoDaemon,
            events: vec![format!("the service is not available at {path}")],
            ..Self::loading()
        }
    }
}
