//! The peer handshake runs once, over the winning transport, with the offer
//! secret as password. A socket that only connected never becomes a link.

pub mod inbound;
mod limits;
pub mod policy;
mod race;

pub use race::{
    negotiate, open_broker_session, BrokerOffer, RaceTimings, RaceWinner, SplitStream,
    TransportKind,
};

use crate::datapath::DataPlane;
use crate::Result;
use policy::{DialPolicy, TransportMode};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tracing::{debug, info, warn};

pub const CONTROL_PORT: u16 = 17301;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptState {
    Pending,
    Resolving,
    DirectConnecting,
    RelayConnecting,
    Authenticating,
    ConnectedDirect,
    ConnectedRelay,
    ConnectedEnet,
    Retrying,
    Failed,
    Disconnected,
}

impl std::fmt::Display for AttemptState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let t = match self {
            AttemptState::Pending => "pending",
            AttemptState::Resolving => "resolving",
            AttemptState::DirectConnecting => "direct-connecting",
            AttemptState::RelayConnecting => "relay-connecting",
            AttemptState::Authenticating => "authenticating",
            AttemptState::ConnectedDirect => "connected-direct",
            AttemptState::ConnectedRelay => "connected-relay",
            AttemptState::ConnectedEnet => "connected-enet",
            AttemptState::Retrying => "retrying",
            AttemptState::Failed => "failed",
            AttemptState::Disconnected => "disconnected",
        };
        f.write_str(t)
    }
}

#[derive(Debug, Clone)]
pub enum AttemptFailure {
    NoServer,
    ConnectionRefused(String),
    SessionRefused(String),
    NoOffer,
    NoCandidates,
    Handshake(String),
    TransportKind(String),
    TimedOut,
}

impl std::fmt::Display for AttemptFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AttemptFailure::NoServer => f.write_str("the peer has no server in the roster"),
            AttemptFailure::ConnectionRefused(e) => {
                write!(
                    f,
                    "the connection to the server of the peer was refused: {e}"
                )
            }
            AttemptFailure::SessionRefused(e) => {
                write!(f, "the purpose 5 session was refused: {e}")
            }
            AttemptFailure::NoOffer => f.write_str("the server did not offer the connection"),
            AttemptFailure::NoCandidates => f.write_str("no direct candidate and no relay"),
            AttemptFailure::Handshake(e) => write!(f, "peer handshake: {e}"),
            AttemptFailure::TransportKind(e) => write!(f, "transport: {e}"),
            AttemptFailure::TimedOut => f.write_str("the time for the attempt is over"),
        }
    }
}

#[derive(Clone)]
pub struct DialTarget {
    pub rid: u64,
    pub vip: [u8; 4],
    pub server: [u8; 4],
    pub port: u16,
    pub own_rid: u64,
    pub name: String,
    pub credential: Vec<u8>,
    pub server_key_modulus: Vec<u8>,
    pub relay_only: bool,
    pub prefer_direct: bool,
    /// Only the acceptor sends the nonce in op 28 and op 3.
    pub is_acceptor: bool,
}

impl std::fmt::Debug for DialTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DialTarget")
            .field("rid", &self.rid)
            .field("relay_only", &self.relay_only)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone)]
pub struct AttemptView {
    pub rid: u64,
    pub state: AttemptState,
    pub seconds: f64,
    pub failure: Option<String>,
    pub transport: Option<&'static str>,
}

struct Attempt {
    rid: u64,
    state: AttemptState,
    since: Instant,
    /// Paths that are in the peer handshake or completed it.
    in_handshake: u32,
    failure: Option<AttemptFailure>,
    transport: Option<&'static str>,
}

/// One attempt per peer. The data plane, not this table, decides whether a finished attempt may
/// still register its link: it checks the admission revision taken before the attempt.
pub struct TransportOrchestrator {
    attempts: Mutex<HashMap<u64, Attempt>>,
}

impl Default for TransportOrchestrator {
    fn default() -> Self {
        Self::new()
    }
}

struct AttemptInProgress<'a> {
    orchestrator: &'a TransportOrchestrator,
    rid: u64,
    since: Instant,
}

impl Drop for AttemptInProgress<'_> {
    fn drop(&mut self) {
        if let Ok(mut attempts) = self.orchestrator.attempts.lock() {
            if attempts.get(&self.rid).is_some_and(|link| {
                link.since == self.since
                    && matches!(
                        link.state,
                        AttemptState::Pending
                            | AttemptState::Resolving
                            | AttemptState::Authenticating
                    )
            }) {
                attempts.remove(&self.rid);
            }
        }
    }
}

impl TransportOrchestrator {
    pub fn new() -> Self {
        Self {
            attempts: Mutex::new(HashMap::new()),
        }
    }

    pub fn views(&self) -> Vec<AttemptView> {
        let Ok(t) = self.attempts.lock() else {
            return Vec::new();
        };
        t.values().map(view).collect()
    }

    pub fn view(&self, rid: u64) -> Option<AttemptView> {
        let t = self.attempts.lock().ok()?;
        t.get(&rid).map(view)
    }

    pub fn abandon(&self, rid: u64) {
        if let Ok(mut t) = self.attempts.lock() {
            if let Some(x) = t.get_mut(&rid) {
                if !matches!(
                    x.state,
                    AttemptState::ConnectedDirect
                        | AttemptState::ConnectedRelay
                        | AttemptState::ConnectedEnet
                ) {
                    x.state = AttemptState::Disconnected;
                }
            }
        }
    }

    pub fn forget(&self, rid: u64) {
        if let Ok(mut t) = self.attempts.lock() {
            t.remove(&rid);
        }
    }

    /// The link of a finished attempt is gone. An attempt in progress stays.
    pub fn forget_finished(&self, rid: u64) {
        let mut attempts = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        if attempts.get(&rid).is_some_and(|attempt| {
            matches!(
                attempt.state,
                AttemptState::ConnectedDirect
                    | AttemptState::ConnectedRelay
                    | AttemptState::ConnectedEnet
                    | AttemptState::Disconnected
            )
        }) {
            attempts.remove(&rid);
        }
    }

    pub(crate) fn forget_all(&self) {
        if let Ok(mut attempts) = self.attempts.lock() {
            attempts.clear();
        }
    }

    /// Whether the peer may already count on a path of this attempt.
    pub(crate) fn in_handshake(&self, rid: u64) -> bool {
        let attempts = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        attempts.get(&rid).is_some_and(|x| {
            let finished = matches!(
                x.state,
                AttemptState::ConnectedDirect
                    | AttemptState::ConnectedRelay
                    | AttemptState::ConnectedEnet
                    | AttemptState::Failed
                    | AttemptState::Disconnected
            );
            x.in_handshake > 0 && !finished
        })
    }

    #[cfg(test)]
    pub(crate) fn handshake_for_tests(&self, rid: u64, started: bool) {
        let since = self.attempts.lock().unwrap()[&rid].since;
        self.count_handshake(rid, since, started);
    }

    fn count_handshake(&self, rid: u64, since: Instant, started: bool) {
        let mut attempts = self.attempts.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(x) = attempts.get_mut(&rid).filter(|x| x.since == since) {
            x.in_handshake = match started {
                true => x.in_handshake.saturating_add(1),
                false => x.in_handshake.saturating_sub(1),
            };
        }
    }

    pub(crate) fn allow_new_attempt(&self, rid: u64) {
        if let Ok(mut attempts) = self.attempts.lock() {
            if attempts.get(&rid).is_some_and(|link| {
                matches!(
                    link.state,
                    AttemptState::ConnectedDirect
                        | AttemptState::ConnectedRelay
                        | AttemptState::ConnectedEnet
                        | AttemptState::Failed
                        | AttemptState::Disconnected
                )
            }) {
                attempts.remove(&rid);
            }
        }
    }

    pub fn record_failure(&self, rid: u64, reason: AttemptFailure) {
        if !self.register_attempt(rid) {
            if let Ok(mut t) = self.attempts.lock() {
                if let Some(x) = t.get_mut(&rid) {
                    x.state = AttemptState::Failed;
                    x.failure = Some(reason);
                }
            }
            return;
        }
        self.fail(rid, reason);
    }

    pub async fn connect(
        self: &Arc<Self>,
        plane: &Arc<DataPlane>,
        target: DialTarget,
    ) -> Result<(u64, &'static str)> {
        self.connect_with_timings(plane, target, RaceTimings::production())
            .await
    }

    pub async fn connect_with_timings(
        self: &Arc<Self>,
        plane: &Arc<DataPlane>,
        target: DialTarget,
        timings: RaceTimings,
    ) -> Result<(u64, &'static str)> {
        let revision = plane.admission_revision(target.rid)?;
        self.connect_filtered(plane, target, revision, timings, DialPolicy::default())
            .await
    }

    /// `revision` is the admission that the caller saw before it read the target.
    pub(crate) async fn connect_admitted(
        self: &Arc<Self>,
        plane: &Arc<DataPlane>,
        target: DialTarget,
        revision: u64,
        policy: DialPolicy,
    ) -> Result<(u64, &'static str)> {
        let timings = RaceTimings::production();
        self.connect_filtered(plane, target, revision, timings, policy)
            .await
    }

    async fn connect_filtered(
        self: &Arc<Self>,
        plane: &Arc<DataPlane>,
        mut target: DialTarget,
        revision: u64,
        timings: RaceTimings,
        policy: DialPolicy,
    ) -> Result<(u64, &'static str)> {
        let started = Instant::now();
        target.relay_only |= policy.mode == TransportMode::Relay;
        let rid = target.rid;
        let since = self.reserve_attempt(rid).ok_or_else(|| {
            anyhow::anyhow!("an attempt to connect to rid {rid} is already running")
        })?;
        let _attempt = AttemptInProgress {
            orchestrator: self,
            rid,
            since,
        };
        self.mark(target.rid, AttemptState::Resolving);

        let own_rid = plane.current_own_rid();
        let remote_rid = target.rid;
        let vip = target.vip;
        let own_vip = plane.own_vip();
        let task_target = target.clone();
        self.mark(target.rid, AttemptState::Authenticating);
        let cancel = race::RaceCancel::default();
        let _cancel_on_drop = race::CancelOnDrop(cancel.clone());
        let orchestrator = Arc::clone(self);
        let confirmed = tokio::task::spawn_blocking(move || {
            race::negotiate_with(
                &task_target,
                &timings,
                policy,
                &cancel,
                Arc::new(move |transport, secret, done| {
                    let name = transport.name();
                    anyhow::ensure!(
                        policy.allows(transport.transport()),
                        "the transport {name} is not part of the mode {}",
                        policy.mode.name()
                    );
                    let (r, w): (
                        crate::peer::link::NegotiatedReader,
                        crate::peer::link::NegotiatedWriter,
                    ) = match transport.split()? {
                        SplitStream::Tcp(r, w) => (Box::new(r), Box::new(w)),
                        SplitStream::Enet(r, w) => (Box::new(r), Box::new(w)),
                    };
                    orchestrator.count_handshake(remote_rid, since, true);
                    let authenticated = crate::peer::link::authenticate_candidate(
                        r,
                        w,
                        crate::peer::link::PeerLinkParams {
                            own_rid,
                            peer_rid: remote_rid,
                            own_vip,
                            peer_vip: vip,
                            secret,
                        },
                        done,
                    );
                    if authenticated.is_err() {
                        orchestrator.count_handshake(remote_rid, since, false);
                    }
                    let (channel, closing) = authenticated?;
                    Ok((name, channel, closing))
                }),
            )
        })
        .await
        .map_err(|e| anyhow::anyhow!("negotiation task: {e}"))
        .and_then(|v| v);

        let (name, channel, closing) = confirmed.inspect_err(|e| {
            self.fail(target.rid, AttemptFailure::TransportKind(e.to_string()));
        })?;
        let route = match name {
            "relay" => "relay",
            "enet" => "ENET",
            _ => "TCP",
        };
        let rid = plane
            .register_negotiated_channel(
                channel, own_rid, target.rid, vip, closing, revision, route, started,
            )
            .inspect_err(|e| {
                self.fail(target.rid, AttemptFailure::Handshake(e.to_string()));
            })?;

        if let Ok(mut t) = self.attempts.lock() {
            if let Some(x) = t.get_mut(&target.rid) {
                x.state = match name {
                    "relay" => AttemptState::ConnectedRelay,
                    "enet" => AttemptState::ConnectedEnet,
                    _ => AttemptState::ConnectedDirect,
                };
                x.transport = Some(name);
            }
        }
        info!(
            rid,
            transport = name,
            "link connected on the outbound path and registered in the data plane"
        );
        Ok((rid, name))
    }

    fn register_attempt(&self, rid: u64) -> bool {
        self.reserve_attempt(rid).is_some()
    }

    fn reserve_attempt(&self, rid: u64) -> Option<Instant> {
        let mut t = self.attempts.lock().ok()?;
        if t.contains_key(&rid) {
            return None;
        }
        let since = Instant::now();
        t.insert(
            rid,
            Attempt {
                rid,
                state: AttemptState::Pending,
                since,
                in_handshake: 0,
                failure: None,
                transport: None,
            },
        );
        Some(since)
    }

    pub fn mark(&self, rid: u64, state: AttemptState) {
        if let Ok(mut t) = self.attempts.lock() {
            if let Some(x) = t.get_mut(&rid) {
                x.state = state;
            }
        }
        debug!(rid, state = %state, "transport orchestration");
    }

    fn fail(&self, rid: u64, reason: AttemptFailure) {
        if let Ok(mut t) = self.attempts.lock() {
            if let Some(x) = t.get_mut(&rid) {
                x.state = AttemptState::Failed;
                x.failure = Some(reason.clone());
            }
        }
        warn!(rid, reason = %reason, "connection attempt failed");
    }
}

fn view(x: &Attempt) -> AttemptView {
    AttemptView {
        rid: x.rid,
        state: x.state,
        seconds: x.since.elapsed().as_secs_f64(),
        failure: x.failure.as_ref().map(|m| m.to_string()),
        transport: x.transport,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_target(rid: u64) -> DialTarget {
        DialTarget {
            rid,
            vip: [26, 0, 0, 9],
            server: [127, 0, 0, 1],
            port: 1,
            own_rid: 1,
            name: "test".to_string(),
            credential: b"test-secret".to_vec(),
            server_key_modulus: Vec::new(),
            relay_only: false,
            is_acceptor: false,
            prefer_direct: false,
        }
    }

    #[test]
    fn duplicate_attempt_for_same_rid_is_rejected() {
        let o = TransportOrchestrator::new();
        assert!(o.register_attempt(10), "the first attempt gets in");
        assert!(
            !o.register_attempt(10),
            "a second attempt for the same rid does not get in"
        );
        o.forget(10);
        assert!(o.register_attempt(10), "after forgetting, it gets in again");
    }

    #[test]
    fn cancelled_negotiation_releases_rid() {
        let o = TransportOrchestrator::new();
        let since = o.reserve_attempt(10).unwrap();
        o.mark(10, AttemptState::Authenticating);
        drop(AttemptInProgress {
            orchestrator: &o,
            rid: 10,
            since,
        });
        assert!(o.register_attempt(10));
    }

    #[test]
    fn recovery_reopens_only_finished_attempt() {
        let o = TransportOrchestrator::new();
        assert!(o.register_attempt(10));
        o.mark(10, AttemptState::Authenticating);
        o.allow_new_attempt(10);
        assert!(!o.register_attempt(10));
        o.mark(10, AttemptState::ConnectedEnet);
        o.allow_new_attempt(10);
        assert!(o.register_attempt(10));
    }

    #[test]
    fn recorded_failure_is_visible_with_reason() {
        let o = TransportOrchestrator::new();
        o.record_failure(77, AttemptFailure::NoServer);
        let v = o.view(77).expect("attempt view");
        assert_eq!(v.state, AttemptState::Failed);
        assert_eq!(
            v.failure.as_deref(),
            Some("the peer has no server in the roster")
        );
        assert!(v.transport.is_none(), "a failure has no transport");
    }

    #[test]
    fn abandon_does_not_mark_established_connection_disconnected() {
        let o = TransportOrchestrator::new();
        o.register_attempt(5);
        o.mark(5, AttemptState::ConnectedDirect);
        o.abandon(5);
        assert_eq!(
            o.view(5).map(|v| v.state),
            Some(AttemptState::ConnectedDirect),
            "an established connection does not go back to disconnected on abandon"
        );
        o.register_attempt(6);
        o.mark(6, AttemptState::DirectConnecting);
        o.abandon(6);
        assert_eq!(
            o.view(6).map(|v| v.state),
            Some(AttemptState::Disconnected),
            "an in-progress attempt becomes disconnected"
        );
    }

    #[test]
    fn a_finished_attempt_is_not_in_the_handshake() {
        let o = TransportOrchestrator::new();
        let since = o.reserve_attempt(7).unwrap();
        assert!(!o.in_handshake(7));
        o.count_handshake(7, since, true);
        assert!(o.in_handshake(7));
        o.fail(7, AttemptFailure::Handshake("refused".into()));
        assert!(!o.in_handshake(7), "its registration was refused");
        o.forget(7);
        assert!(!o.in_handshake(7));
    }

    #[tokio::test]
    async fn target_without_server_fails_before_any_socket() {
        let o = Arc::new(TransportOrchestrator::new());
        let (tap, _e) = crate::tunnel::tap::MockTap::new();
        let plane = Arc::new(crate::datapath::DataPlane::new(
            crate::ethernet::NodeAddr::new([0; 6], [26, 0, 0, 1]),
            1,
            Arc::new(crate::datapath::LocalTap {
                device: Arc::new(crate::tunnel::tap::AnyTap::Mock(tap)),
                mtu: 1500,
            }),
        ));
        let mut target = test_target(55);
        target.server = [0, 0, 0, 0];
        let error = o
            .connect_with_timings(&plane, target, RaceTimings::for_tests())
            .await
            .expect_err("without a server there is nobody to ask for an offer");
        assert!(
            error.to_string().contains("server"),
            "the reason must be the real one: {error}"
        );
        assert_eq!(o.view(55).map(|v| v.state), Some(AttemptState::Failed));
    }
}
