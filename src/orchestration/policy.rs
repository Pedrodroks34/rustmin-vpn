//! Which transport a connection to a peer may use, and which one starts first.
//!
//! The policy has four rules. Only the pauses of rule 4 have a random part:
//!
//! 1. Direct TCP and ENET start together and the relay starts later. The first path that completes
//!    the authenticated handshake is used.
//! 2. A direct path starts later when its last connection with this peer was lost early, or when
//!    its measured round trip was clearly worse than that of the other one.
//! 3. A healthy direct connection is never replaced to try another transport. The history only
//!    counts at the next connection.
//! 4. The relay is the fallback, and a peer can need it only for a moment. A connection over the
//!    relay is therefore followed by a few attempts of the direct paths, see `DIRECT_RETRIES`. It
//!    stays in use until a direct one is authenticated. The attempts count for the peer and not
//!    for the connection, so the relay and a direct path cannot alternate without a limit. The
//!    count starts again with the first connection over the relay after an hour without one.

use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// A connection that lasts this long is not an early loss.
pub const STABLE_AFTER: Duration = Duration::from_secs(60);
/// Older observations describe another network situation and are ignored.
pub const LOSS_MEMORY: Duration = Duration::from_secs(10 * 60);
pub const RTT_MEMORY: Duration = Duration::from_secs(30 * 60);

/// The pauses before the attempts to leave the relay with one peer: after the start of the
/// connection or after the attempt before. Then the connection stays on the relay.
pub const DIRECT_RETRIES: [Duration; 3] = [
    Duration::from_secs(30),
    Duration::from_secs(2 * 60),
    Duration::from_secs(10 * 60),
];

/// The attempts of a peer count again from zero when none was made for this long and a new
/// connection over the relay begins.
pub const DIRECT_RETRY_MEMORY: Duration = Duration::from_secs(60 * 60);

const EARLY_LOSS_DELAY: Duration = Duration::from_secs(2);
const MAX_LOSS_DELAY: Duration = Duration::from_secs(4);
const SLOWER_DELAY: Duration = Duration::from_millis(500);
const MIN_RTT_SAMPLES: usize = 3;
const RTT_SAMPLES: usize = 8;
/// Two transports are only told apart by a difference of at least this much and of a quarter of
/// the lower value, so that ordinary variation never decides.
const RTT_MARGIN: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Tcp,
    Enet,
    Relay,
}

impl Transport {
    pub const ALL: [Transport; 3] = [Transport::Tcp, Transport::Enet, Transport::Relay];

    /// The names that the links of the data plane report.
    pub fn route(self) -> &'static str {
        match self {
            Transport::Tcp => "TCP",
            Transport::Enet => "ENET",
            Transport::Relay => "relay",
        }
    }

    pub fn from_route(route: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|transport| transport.route() == route)
    }
}

/// What the user chose for one peer. The names are part of the IPC contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportMode {
    #[default]
    Automatic,
    Tcp,
    Enet,
    Relay,
}

impl TransportMode {
    pub fn allows(self, transport: Transport) -> bool {
        match self {
            TransportMode::Automatic => true,
            TransportMode::Tcp => transport == Transport::Tcp,
            TransportMode::Enet => transport == Transport::Enet,
            TransportMode::Relay => transport == Transport::Relay,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            TransportMode::Automatic => "automatic",
            TransportMode::Tcp => "tcp",
            TransportMode::Enet => "enet",
            TransportMode::Relay => "relay",
        }
    }
}

impl std::str::FromStr for TransportMode {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.to_ascii_lowercase().as_str() {
            "auto" | "automatic" => Ok(TransportMode::Automatic),
            "tcp" => Ok(TransportMode::Tcp),
            "enet" | "udp" => Ok(TransportMode::Enet),
            "relay" => Ok(TransportMode::Relay),
            _ => Err(format!("unknown transport: {text}")),
        }
    }
}

/// How long the authentication of a ready direct path waits for the other direct path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PathDelays {
    pub tcp: Duration,
    pub enet: Duration,
}

/// How one attempt may connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DialPolicy {
    pub mode: TransportMode,
    pub delays: PathDelays,
    /// The peer is already connected over the relay, so only a direct path is of use.
    pub direct_only: bool,
}

impl DialPolicy {
    pub fn allows(&self, transport: Transport) -> bool {
        self.mode.allows(transport) && !(self.direct_only && transport == Transport::Relay)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measurement {
    /// Median of the recent samples.
    pub rtt: Duration,
    /// Difference between the highest and the lowest recent sample.
    pub spread: Duration,
    pub samples: usize,
    pub age: Duration,
}

#[derive(Debug, Clone, Default)]
struct TransportRecord {
    rtt: VecDeque<Duration>,
    measured_at: Option<Instant>,
    early_losses: u32,
    lost_at: Option<Instant>,
}

impl TransportRecord {
    fn measurement(&self, now: Instant) -> Option<Measurement> {
        let age = now.saturating_duration_since(self.measured_at?);
        if age > RTT_MEMORY || self.rtt.is_empty() {
            return None;
        }
        let mut sorted: Vec<Duration> = self.rtt.iter().copied().collect();
        sorted.sort_unstable();
        Some(Measurement {
            rtt: sorted[sorted.len() / 2],
            spread: sorted[sorted.len() - 1] - sorted[0],
            samples: sorted.len(),
            age,
        })
    }

    fn early_losses(&self, now: Instant) -> u32 {
        match self.lost_at {
            Some(at) if now.saturating_duration_since(at) <= LOSS_MEMORY => self.early_losses,
            _ => 0,
        }
    }

    fn loss_delay(&self, now: Instant) -> Duration {
        (EARLY_LOSS_DELAY * self.early_losses(now)).min(MAX_LOSS_DELAY)
    }
}

/// What this daemon observed on its own connections with one peer.
#[derive(Debug, Clone, Default)]
pub struct TransportHistory {
    tcp: TransportRecord,
    enet: TransportRecord,
    relay: TransportRecord,
}

impl TransportHistory {
    fn record(&self, transport: Transport) -> &TransportRecord {
        match transport {
            Transport::Tcp => &self.tcp,
            Transport::Enet => &self.enet,
            Transport::Relay => &self.relay,
        }
    }

    fn record_mut(&mut self, transport: Transport) -> &mut TransportRecord {
        match transport {
            Transport::Tcp => &mut self.tcp,
            Transport::Enet => &mut self.enet,
            Transport::Relay => &mut self.relay,
        }
    }

    pub fn measured(&mut self, transport: Transport, rtt: Duration, now: Instant) {
        let record = self.record_mut(transport);
        if record.measurement(now).is_none() {
            record.rtt.clear();
        }
        if record.rtt.len() == RTT_SAMPLES {
            record.rtt.pop_front();
        }
        record.rtt.push_back(rtt);
        record.measured_at = Some(now);
    }

    /// A connection ended without a request of the user or a change of authorization.
    pub fn lost(&mut self, transport: Transport, lived: Duration, now: Instant) {
        let record = self.record_mut(transport);
        if lived >= STABLE_AFTER {
            record.early_losses = 0;
            record.lost_at = None;
        } else {
            record.early_losses = record.early_losses(now).saturating_add(1);
            record.lost_at = Some(now);
        }
    }

    pub fn measurement(&self, transport: Transport, now: Instant) -> Option<Measurement> {
        self.record(transport).measurement(now)
    }

    pub fn early_losses(&self, transport: Transport, now: Instant) -> u32 {
        self.record(transport).early_losses(now)
    }

    /// A direct connection that breaks early would only alternate with the relay.
    pub fn direct_lost_early(&self, now: Instant) -> bool {
        self.tcp.early_losses(now) > 0 || self.enet.early_losses(now) > 0
    }

    /// At least one of the two direct paths never waits.
    pub fn delays(&self, now: Instant) -> PathDelays {
        let mut delays = PathDelays {
            tcp: self.tcp.loss_delay(now),
            enet: self.enet.loss_delay(now),
        };
        if let (Some(tcp), Some(enet)) = (self.tcp.measurement(now), self.enet.measurement(now)) {
            if tcp.samples >= MIN_RTT_SAMPLES && enet.samples >= MIN_RTT_SAMPLES {
                if clearly_slower(tcp.rtt, enet.rtt) {
                    delays.tcp += SLOWER_DELAY;
                } else if clearly_slower(enet.rtt, tcp.rtt) {
                    delays.enet += SLOWER_DELAY;
                }
            }
        }
        let common = delays.tcp.min(delays.enet);
        delays.tcp -= common;
        delays.enet -= common;
        delays
    }
}

fn clearly_slower(candidate: Duration, reference: Duration) -> bool {
    candidate.saturating_sub(reference) >= RTT_MARGIN.max(reference / 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: fn(u64) -> Duration = Duration::from_millis;

    fn measured(tcp: &[u64], enet: &[u64]) -> (TransportHistory, Instant) {
        let now = Instant::now();
        let mut history = TransportHistory::default();
        for ms in tcp {
            history.measured(Transport::Tcp, MS(*ms), now);
        }
        for ms in enet {
            history.measured(Transport::Enet, MS(*ms), now);
        }
        (history, now)
    }

    #[test]
    fn an_attempt_to_leave_the_relay_does_not_use_it() {
        let mut policy = DialPolicy::default();
        assert!(Transport::ALL.into_iter().all(|t| policy.allows(t)));
        policy.direct_only = true;
        assert!(policy.allows(Transport::Tcp) && policy.allows(Transport::Enet));
        assert!(!policy.allows(Transport::Relay));
        policy.mode = TransportMode::Tcp;
        assert!(!policy.allows(Transport::Enet));
    }

    #[test]
    fn without_history_both_direct_paths_start_together() {
        let history = TransportHistory::default();
        assert_eq!(history.delays(Instant::now()), PathDelays::default());
    }

    #[test]
    fn clearly_lower_latency_starts_first() {
        let (history, now) = measured(&[80, 82, 81], &[20, 21, 22]);
        let delays = history.delays(now);
        assert_eq!((delays.tcp, delays.enet), (SLOWER_DELAY, Duration::ZERO));
        let (history, now) = measured(&[20, 21, 22], &[80, 82, 81]);
        let delays = history.delays(now);
        assert_eq!((delays.tcp, delays.enet), (Duration::ZERO, SLOWER_DELAY));
    }

    #[test]
    fn small_or_variable_differences_do_not_decide() {
        for (tcp, enet) in [
            (vec![20, 21, 22], vec![24, 25, 26]),
            (vec![100, 101, 102], vec![118, 119, 120]),
            (vec![20, 90, 24, 22, 85], vec![25, 26, 27]),
        ] {
            let (history, now) = measured(&tcp, &enet);
            assert_eq!(history.delays(now), PathDelays::default());
        }
    }

    #[test]
    fn too_few_samples_do_not_decide() {
        let (history, now) = measured(&[80, 82], &[20, 21, 22]);
        assert_eq!(history.delays(now), PathDelays::default());
    }

    #[test]
    fn an_early_loss_delays_only_that_transport_and_is_forgotten() {
        let now = Instant::now();
        let mut history = TransportHistory::default();
        history.lost(Transport::Tcp, MS(500), now);
        assert_eq!(history.delays(now).tcp, EARLY_LOSS_DELAY);
        assert_eq!(history.delays(now).enet, Duration::ZERO);
        for _ in 0..10 {
            history.lost(Transport::Tcp, MS(500), now);
        }
        assert_eq!(history.delays(now).tcp, MAX_LOSS_DELAY, "bounded");
        let later = now + LOSS_MEMORY + MS(1);
        assert_eq!(history.delays(later), PathDelays::default());
        history.lost(Transport::Tcp, STABLE_AFTER, now);
        assert_eq!(history.delays(now), PathDelays::default(), "stable again");
    }

    #[test]
    fn one_direct_path_never_waits() {
        let now = Instant::now();
        let mut history = TransportHistory::default();
        history.lost(Transport::Tcp, MS(1), now);
        history.lost(Transport::Enet, MS(1), now);
        history.lost(Transport::Enet, MS(1), now);
        let delays = history.delays(now);
        assert_eq!(delays.tcp, Duration::ZERO);
        assert_eq!(delays.enet, EARLY_LOSS_DELAY);
    }

    #[test]
    fn measurement_reports_median_spread_and_expires() {
        let (history, now) = measured(&[30, 10, 20], &[]);
        let value = history.measurement(Transport::Tcp, now).unwrap();
        assert_eq!(
            (value.rtt, value.spread, value.samples),
            (MS(20), MS(20), 3)
        );
        assert!(history.measurement(Transport::Enet, now).is_none());
        let later = now + RTT_MEMORY + MS(1);
        assert!(history.measurement(Transport::Tcp, later).is_none());
    }

    #[test]
    fn a_manual_mode_allows_only_its_transport() {
        for mode in [
            TransportMode::Tcp,
            TransportMode::Enet,
            TransportMode::Relay,
        ] {
            let allowed = Transport::ALL.into_iter().filter(|t| mode.allows(*t));
            assert_eq!(allowed.count(), 1);
            assert_eq!(mode.name().parse(), Ok(mode));
        }
        assert!(Transport::ALL
            .into_iter()
            .all(|t| TransportMode::Automatic.allows(t)));
        assert!("quic".parse::<TransportMode>().is_err());
    }
}
