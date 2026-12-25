//! Deadlines and limits of one connection attempt (section 7 of the connection spec).

use std::time::Duration;

/// §7.2.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(45);

/// Purpose-5 session read: up to 30 s, and at most 12 s after op 23.
pub const BROKER_SESSION_WINDOW: Duration = Duration::from_secs(30);
pub const WINDOW_AFTER_OP23: Duration = Duration::from_secs(12);
pub const MAX_BROKER_RECORDS: usize = 32;

/// Direct TCP path (§7.2).
pub const MAX_DIAL_LANES: usize = 4;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
pub const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(3);

pub const RELAY_PAIRING_TIMEOUT: Duration = Duration::from_secs(33);

/// Relay handicap (§7.4): S + 4 s, T + 8 s, and T + 16 s once the peer has been heard.
pub const RELAY_AFTER_S: Duration = Duration::from_secs(4);
pub const RELAY_AFTER_T: Duration = Duration::from_secs(8);
pub const RELAY_HEARD: Duration = Duration::from_secs(16);

/// On a reconnect that prefers direct, the relay authenticates only after the direct paths end.
pub const RELAY_PREFERRING_DIRECT: Duration = Duration::from_secs(20);
