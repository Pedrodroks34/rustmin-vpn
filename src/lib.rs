pub mod cli;
pub mod client;
pub mod config;
pub mod crypto;
pub mod daemon;
pub mod datapath;
pub mod discovery;
pub mod ethernet;
pub mod firewall;
pub mod nat;
pub mod orchestration;
pub mod peer;
pub mod protocol;
pub mod relay;
pub mod session;
pub mod sh;
pub mod transport;
pub mod tunnel;

#[cfg(test)]
mod contract_tests;

pub use anyhow::{Error, Result};
pub use tracing::{debug, error, info, warn};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

pub const SERVICE_NAME: &str = "rustmin-vpn";

pub const SYSTEM_SOCKET_PATH: &str = "/run/rustmin-vpn/daemon.sock";

#[derive(Debug, Clone, Copy)]
pub struct Io;
