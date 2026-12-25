use crate::protocol::RosNodeAddress;

pub mod channel;
pub mod direct_tcp;
pub mod direct_udp;
pub mod link;
pub mod registry;
pub mod secret;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeVisualStatus {
    Unknown,
    Applicant,
    Connecting,
    Connected,
    Disconnected,
}

/// Keepalive/ping state for a peer connection.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ping {
    pub seq: u32,
    pub sent_ms: i64,
    pub answered: bool,
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub node_address: RosNodeAddress,
    pub alias: Option<String>,
    pub status: NodeVisualStatus,
    pub region: Option<String>,
}
