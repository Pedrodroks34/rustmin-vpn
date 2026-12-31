pub mod netlink;
pub mod tap;

pub use netlink::{InterfaceConfigurator, NetlinkError};
pub use tap::{
    is_valid_name, AnyTap, Ip4, L3Bridge, LinuxTap, Mac, MockTap, MockTapEndpoint, TapConfig,
    TapError,
};

use crate::Result;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tracing::{error, info, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelType {
    Tun,
    Tap,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TunnelConfig {
    pub tunnel_type: TunnelType,
    pub interface_name: String,
    pub mtu: u16,
    pub local_ip: Option<String>,
    pub remote_ip: Option<String>,
    pub subnet: Option<String>,
    pub mac_address: Option<[u8; 6]>,
    pub mock_mode: bool,
}

impl Default for TunnelConfig {
    fn default() -> Self {
        Self {
            tunnel_type: TunnelType::Tap,
            interface_name: "rustmin0".to_string(),
            mtu: 1500,
            local_ip: None,
            remote_ip: None,
            subnet: None,
            mac_address: None,
            mock_mode: false,
        }
    }
}

#[derive(Debug, Default)]
pub struct TunnelMetrics {
    pub tx_frames: AtomicU64,
    pub rx_frames: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub dropped_frames: AtomicU64,
}

pub struct Tunnel {
    config: TunnelConfig,
    device: Option<AnyTap>,
    metrics: Arc<TunnelMetrics>,
}

impl Tunnel {
    pub fn new(config: TunnelConfig) -> Self {
        Self {
            config,
            device: None,
            metrics: Arc::new(TunnelMetrics::default()),
        }
    }

    pub fn metrics(&self) -> Arc<TunnelMetrics> {
        self.metrics.clone()
    }

    pub fn config(&self) -> &TunnelConfig {
        &self.config
    }

    pub fn open(&mut self) -> Result<()> {
        if self.config.mock_mode {
            let (mock, _) = MockTap::new();
            self.device = Some(AnyTap::Mock(mock));
            info!("TAP device opened in simulation mode (MockTap)");
            return Ok(());
        }

        match LinuxTap::open(&self.config.interface_name) {
            Ok(tap) => {
                let name = tap.name().to_string();
                info!("Linux TAP interface opened: {}", name);

                if let Err(e) = InterfaceConfigurator::set_mtu(&name, self.config.mtu) {
                    warn!("Could not set MTU via Netlink/ioctl: {}", e);
                }

                if let Some(mac) = self.config.mac_address {
                    if let Err(e) = InterfaceConfigurator::set_mac_address(&name, mac) {
                        warn!("Could not set MAC address via ioctl: {}", e);
                    }
                }

                if let Some(ip_str) = &self.config.local_ip {
                    if let Ok(ip) = ip_str.parse::<std::net::Ipv4Addr>() {
                        let netmask = self
                            .config
                            .subnet
                            .as_deref()
                            .and_then(|s| s.parse::<std::net::Ipv4Addr>().ok())
                            .unwrap_or(std::net::Ipv4Addr::new(255, 0, 0, 0));

                        if let Err(e) =
                            InterfaceConfigurator::set_ip_and_netmask(&name, ip, netmask)
                        {
                            warn!("Could not assign virtual IP via Netlink/ioctl: {}", e);
                        }
                        // A computer without IPv6 keeps working with IPv4.
                        if let Err(e) = InterfaceConfigurator::change_ipv6(&name, ip.octets(), true)
                        {
                            warn!("The interface has no virtual IPv6 address: {}", e);
                        }
                    }
                }

                if let Err(e) = InterfaceConfigurator::set_up(&name) {
                    warn!("Could not bring interface up (IFF_UP): {}", e);
                }

                self.device = Some(AnyTap::Linux(tap));
                Ok(())
            }
            Err(e) => {
                error!("Failed to open TAP interface: {}", e);
                Err(anyhow::anyhow!(e))
            }
        }
    }

    pub fn with_mock_tap(&mut self, mock: MockTap) {
        self.device = Some(AnyTap::Mock(mock));
    }

    /// Hands the device to the data plane so frame I/O does not hold the tunnel lock.
    pub fn take_device(&mut self) -> Option<AnyTap> {
        self.device.take()
    }

    pub async fn read_frame(&self) -> Result<Vec<u8>> {
        let dev = self
            .device
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("the TAP interface is not initialized"))?;

        let mut buf = vec![0u8; self.config.mtu as usize + 14 + 4]; // MTU + Ethernet header + VLAN
        let n = dev.read_frame(&mut buf).await?;
        buf.truncate(n);
        self.metrics.rx_frames.fetch_add(1, Ordering::Relaxed);
        self.metrics.rx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        Ok(buf)
    }

    pub async fn write_frame(&self, frame: &[u8]) -> Result<()> {
        let dev = self
            .device
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("the TAP interface is not initialized"))?;

        let n = dev.write_frame(frame).await?;
        self.metrics.tx_frames.fetch_add(1, Ordering::Relaxed);
        self.metrics.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
        Ok(())
    }
}
