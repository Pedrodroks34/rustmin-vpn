//! Transports only carry bytes. The one cipher of a peer link is in `peer::channel`; a transport
//! that sealed frames by itself would be a second path to keep correct.

use crate::protocol::framing::FramedPacket;
use crate::Result;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::time::Duration;

pub mod enet_adapter;
pub mod enet_channel;

pub use enet_channel::EnetChannel;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChannelType {
    UdpDirect,
    UdpNat,
    TcpDirect,
    TcpNat,
    Relay,
    Teredo,
}

/// Part of the configuration file. `encryption` is kept so that existing files still load; no
/// code reads it, and a peer link is always sealed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelConfig {
    pub channel_type: ChannelType,
    pub max_packet_size: usize,
    pub priority: u32,
    pub compression: bool,
    pub encryption: bool,
    pub connect_timeout: Duration,
    pub keepalive_interval: Duration,
}

impl Default for ChannelConfig {
    fn default() -> Self {
        Self {
            channel_type: ChannelType::TcpDirect,
            max_packet_size: 1400,
            priority: 0,
            compression: false,
            encryption: true,
            connect_timeout: Duration::from_secs(5),
            keepalive_interval: Duration::from_secs(10),
        }
    }
}

/// A message transport. It neither encrypts nor authenticates.
#[async_trait]
pub trait PeerTransport: Send + Sync {
    async fn send(&mut self, payload: Vec<u8>) -> Result<()>;
    async fn receive(&mut self) -> Result<FramedPacket>;
}
