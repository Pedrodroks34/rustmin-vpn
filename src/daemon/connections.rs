//! Keeps the connections with authorized peers: who is dialed, when, how many at once and over
//! which transport.
//!
//! Membership and presence come from the broker and the admission of a link belongs to the data
//! plane. This module only decides when to ask for a connection. It wakes on events (`wake`) and
//! at the next retry, so an idle daemon does not poll.

use super::{DaemonContext, MAX_EXPECTED_LINKS, TASK_SHUTDOWN_TIMEOUT};
use crate::daemon::ipc::{IpcResponse, PeerPolicy, TransportMeasurement};
use crate::datapath::{DataPlane, LinkObservation};
use crate::orchestration::policy::{
    DialPolicy, Transport, TransportHistory, TransportMode, DIRECT_RETRIES, DIRECT_RETRY_MEMORY,
    STABLE_AFTER,
};
use crate::protocol::control::{NewConnection, PRESENCE_ONLINE};
use crate::Result;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{oneshot, Notify};
use tracing::{debug, info, warn};

/// Every dial opens its own session with the broker of the peer.
const MAX_DIALS: usize = 8;
/// Attempts to leave the relay. The other places stay free for peers without a connection.
const MAX_DIRECT_RETRIES: usize = 2;
/// Links that the daemon opens by itself. A user request is not subject to it.
const MAX_AUTOMATIC_LINKS: usize = 64;
/// Peers whose choices outlive their membership.
const MAX_REMEMBERED_CHOICES: usize = 1024;
const RETRY_BASE: Duration = Duration::from_millis(1500);
const FAST_RETRIES: u32 = 5;
const SLOW_RETRY: Duration = Duration::from_secs(60);
const MAX_SLOW_RETRY: Duration = Duration::from_secs(5 * 60);
/// Without the automatic mode a connection that does not come back is given up.
const MAX_ATTEMPTS_WITHOUT_AUTOMATION: u32 = 5;
/// The broker material of an offer that waits for the end of our own dial.
const HELD_OFFER_VALIDITY: Duration = Duration::from_secs(30);
const IDLE_CHECK: Duration = Duration::from_secs(5 * 60);

#[derive(Clone)]
pub(super) struct DirectTarget {
    pub addr: String,
    pub own_rid: u64,
    pub vip: [u8; 4],
    pub secret: crate::peer::secret::PeerSecret,
}

struct HeldOffer {
    offer: NewConnection,
    generation: u64,
    at: Instant,
}

/// The attempts to leave the relay with one peer.
#[derive(Default)]
struct DirectRetries {
    used: usize,
    last: Option<Instant>,
    /// For the current connection over the relay.
    next: Option<Instant>,
}

impl DirectRetries {
    /// `from` is the start of the connection or of the attempt before.
    fn plan(&mut self, from: Instant, now: Instant) {
        if self
            .last
            .is_some_and(|last| now.saturating_duration_since(last) >= DIRECT_RETRY_MEMORY)
        {
            self.used = 0;
        }
        self.next = DIRECT_RETRIES
            .get(self.used)
            .map(|pause| from + with_random_part(*pause));
    }

    fn started(&mut self, now: Instant) {
        self.used += 1;
        self.last = Some(now);
        self.plan(now, now);
    }
}

#[derive(Default)]
struct PeerConnection {
    mode: TransportMode,
    /// The user closed this connection: nothing opens it again until the user asks.
    paused: bool,
    /// The user asked for this connection.
    requested: bool,
    connected_before: bool,
    failures: u32,
    next_attempt: Option<Instant>,
    direct_target: Option<DirectTarget>,
    held_offer: Option<HeldOffer>,
    history: TransportHistory,
    last_sample: Option<(Instant, u64)>,
    /// The live link that was seen last.
    last_link: Option<(Transport, Instant)>,
    direct_retries: DirectRetries,
}

impl PeerConnection {
    fn has_choice(&self) -> bool {
        self.paused || self.mode != TransportMode::Automatic
    }

    fn retry_now(&mut self) {
        self.failures = 0;
        self.next_attempt = None;
    }

    fn retry_later(&mut self) {
        self.failures = self.failures.saturating_add(1);
        self.next_attempt = Some(Instant::now() + retry_delay(self.failures));
    }

    /// When a connection over the relay tries the direct paths again.
    fn direct_retry(&self, now: Instant) -> Option<Instant> {
        if self.mode != TransportMode::Automatic || self.history.direct_lost_early(now) {
            return None;
        }
        self.direct_retries.next
    }

    fn wanted(&self) -> bool {
        !self.paused && (self.requested || self.connected_before)
    }
}

#[derive(Default)]
pub(super) struct Connections {
    peers: std::sync::Mutex<HashMap<u64, PeerConnection>>,
    pub wake: Arc<Notify>,
}

/// What the snapshot reports about one peer.
pub(super) struct ConnectionStatus {
    pub policy: PeerPolicy,
    pub recovering: bool,
}

pub(super) enum OfferDecision {
    Accept,
    /// Our own dial goes on and the offer waits for its result.
    Hold,
    Ignore(&'static str),
}

impl Connections {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, PeerConnection>> {
        self.peers.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn update<T>(&self, rid: u64, change: impl FnOnce(&mut PeerConnection) -> T) -> T {
        change(self.lock().entry(rid).or_default())
    }

    fn update_known<T>(
        &self,
        rid: u64,
        change: impl FnOnce(&mut PeerConnection) -> T,
    ) -> Option<T> {
        self.lock().get_mut(&rid).map(change)
    }

    pub fn wanted(&self) -> Vec<u64> {
        let peers = self.lock();
        let wanted = peers.iter().filter(|(_, peer)| peer.wanted());
        wanted.map(|(rid, _)| *rid).collect()
    }

    pub fn keep_direct_target(&self, rid: u64, target: DirectTarget) {
        self.update(rid, |peer| {
            peer.direct_target = Some(target);
            peer.requested = true;
            peer.retry_now();
        });
    }

    pub fn dial_policy(&self, rid: u64) -> DialPolicy {
        self.update_known(rid, |peer| DialPolicy {
            mode: peer.mode,
            delays: match peer.mode {
                TransportMode::Automatic => peer.history.delays(Instant::now()),
                _ => Default::default(),
            },
            direct_only: false,
        })
        .unwrap_or_default()
    }

    pub fn accepts(&self, rid: u64, transport: Transport) -> bool {
        self.update_known(rid, |peer| !peer.paused && peer.mode.allows(transport))
            .unwrap_or(true)
    }

    /// The failures count until the link proves stable: a peer that accepts and closes at once
    /// is asked less and less often.
    pub fn connected(&self, rid: u64) {
        self.update(rid, |peer| {
            peer.connected_before = true;
            peer.held_offer = None;
            peer.next_attempt = None;
        });
    }

    fn direct_retry_started(&self, rid: u64) {
        self.update_known(rid, |peer| {
            peer.direct_retries.started(Instant::now());
        });
    }

    #[cfg(test)]
    pub fn direct_retry_now(&self, rid: u64) -> bool {
        let planned = self.update_known(rid, |peer| {
            let next = &mut peer.direct_retries.next;
            *next = next.map(|_| Instant::now());
            next.is_some()
        });
        self.wake.notify_one();
        planned.unwrap_or(false)
    }

    #[cfg(test)]
    pub fn direct_retry_planned(&self, rid: u64) -> bool {
        self.update_known(rid, |peer| peer.direct_retries.next.is_some())
            .unwrap_or(false)
    }

    #[cfg(test)]
    pub fn holds_offer(&self, rid: u64) -> bool {
        self.update_known(rid, |peer| peer.held_offer.is_some())
            .unwrap_or(false)
    }

    fn failed(&self, rid: u64) {
        self.update_known(rid, PeerConnection::retry_later);
    }

    /// The user closed the connection. Returns whether there was something to close.
    pub fn pause(&self, rid: u64) -> bool {
        self.update(rid, |peer| {
            let planned = peer.wanted();
            peer.paused = true;
            peer.requested = false;
            peer.connected_before = false;
            peer.direct_target = None;
            peer.held_offer = None;
            peer.last_link = None;
            peer.direct_retries.next = None;
            peer.retry_now();
            planned
        })
    }

    fn request(&self, rid: u64) {
        self.update(rid, |peer| {
            peer.paused = false;
            peer.requested = true;
            peer.retry_now();
        });
    }

    /// The peer lost its authorization. Only explicit choices of the user survive.
    pub fn revoked(&self, rid: u64) {
        let mut peers = self.lock();
        let Some(peer) = peers.remove(&rid) else {
            return;
        };
        let remembered = peers.values().filter(|other| other.has_choice()).count();
        if peer.has_choice() && remembered < MAX_REMEMBERED_CHOICES {
            peers.insert(rid, choice_of(&peer));
        }
    }

    pub fn powered_off(&self) {
        self.lock().retain(|_, peer| {
            *peer = choice_of(peer);
            peer.has_choice()
        });
    }

    /// The user switched the VPN off, which also ends the closed connections.
    pub fn forget_pauses(&self) {
        self.lock().retain(|_, peer| {
            peer.paused = false;
            peer.has_choice()
        });
    }

    /// Something changed that makes an earlier failure say little about the next attempt.
    pub fn retry_soon(&self, rid: Option<u64>) {
        match rid {
            Some(rid) => {
                self.update_known(rid, PeerConnection::retry_now);
            }
            None => self.lock().values_mut().for_each(PeerConnection::retry_now),
        }
        self.wake.notify_one();
    }

    pub fn observe(&self, live: &[LinkObservation], dead: &[LinkObservation]) {
        let now = Instant::now();
        let mut peers = self.lock();
        let mut newly_relayed = false;
        for link in live {
            let Some(transport) = link.route.and_then(Transport::from_route) else {
                continue;
            };
            let peer = peers.entry(link.rid).or_default();
            let seen = peer.last_link.replace((transport, link.since));
            if seen != peer.last_link {
                peer.direct_retries.next = None;
                if transport == Transport::Relay {
                    // The peer can notice the loss of a direct link first and come back over the
                    // relay. The old link is then replaced and never reported as dead.
                    let reported = |since| {
                        dead.iter()
                            .any(|lost| (lost.rid, lost.since) == (link.rid, since))
                    };
                    if let Some((earlier, since)) = seen.filter(|(earlier, since)| {
                        *earlier != Transport::Relay
                            && peer.mode.allows(*earlier)
                            && !reported(*since)
                    }) {
                        let lived = link.since.saturating_duration_since(since);
                        peer.history.lost(earlier, lived, now);
                    }
                    peer.direct_retries.plan(link.since, now);
                    newly_relayed = true;
                }
            }
            let Some((count, rtt)) = link.rtt else {
                continue;
            };
            // A link that the chosen mode does not allow stays while others are tried: their
            // failures still count.
            if now.saturating_duration_since(link.since) >= STABLE_AFTER
                && peer.mode.allows(transport)
            {
                peer.failures = 0;
            }
            if peer.last_sample != Some((link.since, count)) {
                peer.last_sample = Some((link.since, count));
                peer.history.measured(transport, rtt, now);
            }
        }
        for (rid, peer) in peers.iter_mut() {
            if peer.last_link.is_some() && !live.iter().any(|link| link.rid == *rid) {
                peer.last_link = None;
                peer.direct_retries.next = None;
            }
        }
        for link in dead {
            let Some(peer) = peers.get_mut(&link.rid) else {
                continue;
            };
            let transport = link.route.and_then(Transport::from_route);
            // The user chose another transport, and the peer closed the old link first.
            let given_up = transport.is_some_and(|transport| !peer.mode.allows(transport));
            if let Some(transport) = transport.filter(|_| !given_up) {
                peer.history
                    .lost(transport, now.saturating_duration_since(link.since), now);
            }
            if now.saturating_duration_since(link.since) >= STABLE_AFTER {
                peer.retry_now();
            } else if !given_up {
                peer.retry_later();
            }
        }
        drop(peers);
        if !dead.is_empty() || newly_relayed {
            self.wake.notify_one();
        }
    }

    fn hold_offer(&self, offer: &NewConnection, generation: u64) {
        self.update(offer.rid, |peer| {
            peer.held_offer = Some(HeldOffer {
                offer: offer.clone(),
                generation,
                at: Instant::now(),
            });
        });
    }

    fn take_offer(&self, rid: u64) -> Option<(NewConnection, u64)> {
        let held = self.update_known(rid, |peer| peer.held_offer.take())??;
        (held.at.elapsed() < HELD_OFFER_VALIDITY).then_some((held.offer, held.generation))
    }

    pub fn status(&self, rid: u64) -> ConnectionStatus {
        let now = Instant::now();
        let peers = self.lock();
        let Some(peer) = peers.get(&rid) else {
            return ConnectionStatus {
                policy: PeerPolicy::default(),
                recovering: false,
            };
        };
        let measurements = Transport::ALL
            .into_iter()
            .filter_map(|transport| {
                let value = peer.history.measurement(transport, now);
                let early_losses = peer.history.early_losses(transport, now);
                (value.is_some() || early_losses > 0).then(|| TransportMeasurement {
                    transport: transport.route().to_string(),
                    rtt_us: value.map(|v| v.rtt.as_micros() as u64),
                    spread_us: value.map(|v| v.spread.as_micros() as u64),
                    samples: value.map_or(0, |v| v.samples as u32),
                    age_ms: value.map(|v| v.age.as_millis() as u64),
                    early_losses,
                })
            })
            .collect();
        ConnectionStatus {
            policy: PeerPolicy {
                mode: peer.mode,
                paused: peer.paused,
                failures: peer.failures,
                retry_in_ms: peer
                    .next_attempt
                    .map(|at| at.saturating_duration_since(now).as_millis() as u64),
                measurements,
                ..Default::default()
            },
            recovering: peer.wanted(),
        }
    }
}

fn choice_of(peer: &PeerConnection) -> PeerConnection {
    PeerConnection {
        mode: peer.mode,
        paused: peer.paused,
        ..Default::default()
    }
}

/// 1.5 s doubling up to 24 s, then one to five minutes. The random part keeps many peers that
/// failed together from trying together again.
fn retry_delay(failures: u32) -> Duration {
    let base = match failures {
        0 => return Duration::ZERO,
        1..=FAST_RETRIES => RETRY_BASE * (1 << (failures - 1)),
        _ => (SLOW_RETRY * (1 << (failures - FAST_RETRIES - 1).min(4))).min(MAX_SLOW_RETRY),
    };
    with_random_part(base)
}

fn with_random_part(base: Duration) -> Duration {
    base + base.mul_f64(rand::random_range(0.0..0.5))
}

struct Candidate {
    rid: u64,
    requested: bool,
    known: bool,
    due: Option<Instant>,
    /// The peer is connected over the relay and tries the direct paths again.
    direct_retry: bool,
}

impl DaemonContext {
    pub(super) async fn start_connection_manager(&self) -> tokio::task::JoinHandle<()> {
        let weak = self.self_ref.lock().await.clone();
        let wake = Arc::clone(&self.connections.wake);
        tokio::spawn(async move {
            loop {
                let wait = {
                    let Some(ctx) = weak.upgrade() else {
                        return;
                    };
                    let Some(plane) = ctx.plane.lock().await.clone() else {
                        return;
                    };
                    if plane.closing() {
                        return;
                    }
                    ctx.start_due_connections(&plane).await
                };
                tokio::select! {
                    _ = wake.notified() => {}
                    _ = tokio::time::sleep(wait) => {}
                }
            }
        })
    }

    /// Starts what is due and returns how long nothing else will be.
    async fn start_due_connections(self: &Arc<Self>, plane: &DataPlane) -> Duration {
        if !self.connected.load(Ordering::SeqCst) {
            return IDLE_CHECK;
        }
        let live: HashMap<u64, Option<&'static str>> = plane
            .live_links()
            .into_iter()
            .map(|link| (link.rid, link.route))
            .collect();
        let busy: std::collections::HashSet<u64> = {
            let mut busy: std::collections::HashSet<u64> = self
                .inbound_accepts
                .lock()
                .await
                .values()
                .map(|acceptance| acceptance.rid)
                .collect();
            let relayed = self.relay_accepts.lock().await;
            busy.extend(relayed.values().map(|acceptance| acceptance.rid));
            busy
        };
        let mut candidates = self.connection_candidates(&live).await;
        candidates.retain(|candidate| !busy.contains(&candidate.rid));
        candidates.sort_by_key(|c| (c.direct_retry, !c.requested, !c.known, c.due, c.rid));

        let now = Instant::now();
        let mut wait = IDLE_CHECK;
        let mut automatic_links = live.len();
        for candidate in candidates {
            if let Some(due) = candidate.due.filter(|due| *due > now) {
                wait = wait.min(due - now);
                continue;
            }
            let direct_retry = candidate.direct_retry;
            if !candidate.requested && !direct_retry && automatic_links >= MAX_AUTOMATIC_LINKS {
                continue;
            }
            match self
                .start_dial(candidate.rid, false, direct_retry, None)
                .await
            {
                Ok(()) if direct_retry => self.connections.direct_retry_started(candidate.rid),
                Ok(()) => automatic_links += 1,
                Err(DialRefused::Running) => {}
                // The end of a running dial wakes the manager.
                Err(DialRefused::Full) => break,
            }
        }
        wait
    }

    async fn connection_candidates(
        &self,
        live: &HashMap<u64, Option<&'static str>>,
    ) -> Vec<Candidate> {
        let eligible = if self.automatic {
            Some(self.reachable_members().await)
        } else {
            None
        };
        let now = Instant::now();
        let mut peers = self.connections.lock();
        if eligible.is_none() {
            peers.retain(|rid, peer| {
                let given_up = peer.failures >= MAX_ATTEMPTS_WITHOUT_AUTOMATION;
                if given_up {
                    warn!(rid, "connection did not come back; giving up");
                }
                !given_up || peer.has_choice()
            });
        }
        let rids: Vec<u64> = match eligible {
            Some(eligible) => eligible,
            None => peers.keys().copied().collect(),
        };
        rids.into_iter()
            .filter_map(|rid| {
                let peer = peers.get(&rid);
                if self.automatic {
                    if peer.is_some_and(|peer| peer.paused) {
                        return None;
                    }
                } else if !peer.is_some_and(PeerConnection::wanted) {
                    return None;
                }
                if let Some(route) = live.get(&rid) {
                    // Only a manual choice, or a direct path instead of the relay, replaces a
                    // live link.
                    let transport = route.and_then(Transport::from_route)?;
                    if peer.is_none_or(|peer| peer.mode.allows(transport)) {
                        let relayed = self.automatic && transport == Transport::Relay;
                        let due = peer.filter(|_| relayed)?.direct_retry(now)?;
                        return Some(Candidate {
                            rid,
                            requested: false,
                            known: true,
                            due: Some(due),
                            direct_retry: true,
                        });
                    }
                }
                Some(Candidate {
                    rid,
                    requested: peer.is_some_and(|peer| peer.requested),
                    known: peer.is_some_and(|peer| peer.connected_before),
                    due: peer.and_then(|peer| peer.next_attempt),
                    direct_retry: false,
                })
            })
            .collect()
    }

    /// Members that the current session lists as online and that can be dialed.
    async fn reachable_members(&self) -> Vec<u64> {
        let own_rid = *self.own_rid.lock().await;
        let evidence = self.presence.lock().await;
        if !self.control_was_active() || own_rid == 0 {
            return Vec::new();
        }
        let generation = self.session_generation.load(Ordering::SeqCst);
        let roster = self.roster.lock().await;
        evidence
            .members
            .iter()
            .filter(|(rid, member)| {
                **rid != own_rid
                    && member.generation == generation
                    && member
                        .presence
                        .is_some_and(|bits| bits & PRESENCE_ONLINE != 0)
                    && roster
                        .get(rid)
                        .is_some_and(|peer| peer.server.is_some() && peer.vip.is_some())
            })
            .map(|(rid, _)| *rid)
            .collect()
    }

    async fn start_dial(
        self: &Arc<Self>,
        rid: u64,
        by_user: bool,
        direct_retry: bool,
        reply: Option<oneshot::Sender<Result<&'static str>>>,
    ) -> std::result::Result<(), DialRefused> {
        let ctx = Arc::clone(self);
        let mut dials = self.dials.lock().await;
        dials.retain(|_, dial| !dial.task.is_finished());
        if let Some(running) = dials.get_mut(&rid) {
            running.by_user |= by_user;
            return Err(DialRefused::Running);
        }
        let retries = dials.values().filter(|dial| dial.direct_retry).count();
        if dials.len() >= MAX_DIALS || (direct_retry && retries >= MAX_DIRECT_RETRIES) {
            return Err(DialRefused::Full);
        }
        let target = self
            .connections
            .update(rid, |peer| peer.direct_target.clone());
        let id = NEXT_DIAL.fetch_add(1, Ordering::Relaxed);
        let task = tokio::spawn(async move {
            let outcome = match target {
                Some(target) => ctx.dial_direct(rid, target).await,
                None => ctx.negotiate_peer_via_broker(rid, direct_retry).await,
            };
            match &outcome {
                Ok(transport) => {
                    ctx.connections.connected(rid);
                    info!(rid, transport, "peer connected");
                }
                Err(e) if direct_retry && ctx.has_live_link(rid).await => {
                    // The peer is connected, so this is not a failure to report.
                    ctx.orchestrator.forget(rid);
                    info!(rid, error = %e, "no direct path yet; the relay stays in use");
                }
                Err(e) => {
                    ctx.connections.failed(rid);
                    debug!(rid, error = %e, "peer connection attempt failed");
                }
            }
            if let Some(reply) = reply {
                let _ = reply.send(outcome);
            }
            let held = {
                let mut dials = ctx.dials.lock().await;
                if dials.get(&rid).is_some_and(|dial| dial.id == id) {
                    dials.remove(&rid);
                }
                ctx.connections.take_offer(rid)
            };
            if let Some((offer, generation)) = held {
                ctx.accept_offer(offer, generation).await;
            }
            ctx.connections.wake.notify_one();
        });
        let dial = Dial {
            id,
            task,
            by_user,
            direct_retry,
        };
        dials.insert(rid, dial);
        Ok(())
    }

    /// An attempt to leave the relay does not use the relay itself. Once the connection over it is
    /// gone, the peer needs the offer that waits or an attempt over every path. A path that is in
    /// the handshake may be the reason why the peer closed the relay, so that attempt goes on.
    pub(super) async fn end_direct_retries(self: &Arc<Self>, plane: &DataPlane) {
        let ended: Vec<_> = {
            let mut dials = self.dials.lock().await;
            let useless: Vec<u64> = dials
                .iter()
                .filter(|(rid, dial)| {
                    dial.direct_retry
                        && plane.link(**rid).is_none_or(|link| link.dead)
                        && !self.orchestrator.in_handshake(**rid)
                })
                .map(|(rid, _)| *rid)
                .collect();
            useless
                .into_iter()
                .filter_map(|rid| {
                    let dial = dials.remove(&rid)?;
                    dial.task.abort();
                    Some((dial, self.connections.take_offer(rid)))
                })
                .collect()
        };
        for (dial, offer) in ended {
            let _ = tokio::time::timeout(TASK_SHUTDOWN_TIMEOUT, dial.task).await;
            if let Some((offer, generation)) = offer {
                self.accept_offer(offer, generation).await;
            }
            self.connections.wake.notify_one();
        }
    }

    async fn has_live_link(&self, rid: u64) -> bool {
        let plane = self.plane.lock().await.clone();
        plane
            .and_then(|plane| plane.link(rid))
            .is_some_and(|link| !link.dead)
    }

    async fn dial_direct(&self, rid: u64, target: DirectTarget) -> Result<&'static str> {
        self.open_peer_link(
            target.addr,
            rid,
            target.own_rid,
            target.vip,
            target.secret.expose().to_vec(),
            false,
        )
        .await
        .map(|()| "tcp")
    }

    pub(super) async fn cancel_dial(&self, rid: u64) -> bool {
        let Some(dial) = self.dials.lock().await.remove(&rid) else {
            return false;
        };
        let running = !dial.task.is_finished();
        dial.task.abort();
        let _ = tokio::time::timeout(TASK_SHUTDOWN_TIMEOUT, dial.task).await;
        running
    }

    /// Connection requested by the user.
    pub(super) async fn dial_via_broker(&self, rid: u64) -> IpcResponse {
        let Some(ctx) = self.self_ref.lock().await.upgrade() else {
            return IpcResponse::Error {
                code: 500,
                message: "the internal state of the daemon is not available".to_string(),
            };
        };
        let accepted = |detail: &str| IpcResponse::Success {
            message: format!("request to connect to peer {rid} accepted; {detail}"),
        };
        let already_requested = self
            .dials
            .lock()
            .await
            .get(&rid)
            .is_some_and(|dial| dial.by_user && !dial.task.is_finished());
        if already_requested {
            return IpcResponse::Error {
                code: 503,
                message: format!(
                    "The connection could not be started: an attempt to connect to rid {rid} is already running"
                ),
            };
        }
        if !self.connected.load(Ordering::SeqCst) {
            return IpcResponse::Error {
                code: 503,
                message: "the VPN is off".to_string(),
            };
        }
        if !self.knows_peer(rid).await {
            return unknown_peer(rid);
        }
        self.connections.request(rid);
        let (inbound, relayed) = (&self.inbound_accepts, &self.relay_accepts);
        if inbound.lock().await.values().any(|a| a.rid == rid)
            || relayed.lock().await.values().any(|a| a.rid == rid)
        {
            // The manager dials if the connection that the peer started does not complete.
            return accepted(
                "the peer has already started the connection and the negotiation is running",
            );
        }
        let (reply, outcome) = oneshot::channel();
        match ctx.start_dial(rid, true, false, Some(reply)).await {
            Ok(()) => {}
            Err(DialRefused::Running) => {
                return accepted("the negotiation is already running");
            }
            Err(DialRefused::Full) => {
                return accepted("it starts when one of the running attempts ends");
            }
        }
        match tokio::time::timeout(super::DIAL_REPLY_WINDOW, outcome).await {
            Ok(Ok(Ok(transport))) => {
                let route = match transport {
                    "tcp" => "TCP",
                    other => other,
                };
                IpcResponse::Success {
                    message: format!("peer {rid} connected through {route}"),
                }
            }
            Ok(Ok(Err(e))) => IpcResponse::Error {
                code: 503,
                message: format!("The connection could not be started: {e}"),
            },
            Ok(Err(_)) => IpcResponse::Error {
                code: 503,
                message: format!("the attempt to connect to peer {rid} was cancelled"),
            },
            Err(_) => {
                accepted("the negotiation continues, and the list of peers shows its progress")
            }
        }
    }

    pub(super) async fn knows_peer(&self, rid: u64) -> bool {
        self.presence.lock().await.members.contains_key(&rid)
            || self.roster.lock().await.contains_key(&rid)
            || self.connections.lock().contains_key(&rid)
    }

    /// The new mode counts from the next connection. A live link that it does not allow stays
    /// until its replacement is authenticated.
    pub(super) async fn set_peer_transport(&self, rid: u64, mode: TransportMode) -> IpcResponse {
        if !self.knows_peer(rid).await {
            return unknown_peer(rid);
        }
        let changed = self.connections.update(rid, |peer| {
            let changed = peer.mode != mode;
            peer.mode = mode;
            if changed {
                peer.retry_now();
                peer.last_link = None;
                peer.direct_retries = DirectRetries::default();
            }
            changed
        });
        let current = self
            .plane
            .lock()
            .await
            .as_ref()
            .and_then(|plane| plane.view(rid))
            .filter(|link| !link.dead)
            .and_then(|link| link.route);
        let keeps = current
            .as_deref()
            .and_then(Transport::from_route)
            .is_some_and(|transport| mode.allows(transport));
        if changed {
            info!(rid, mode = mode.name(), "transport mode chosen by the user");
            // An attempt of the earlier mode no longer matters.
            self.cancel_dial(rid).await;
            self.expected_links.lock().await.remove(&rid);
            self.cancel_acceptances(rid, true).await;
            self.connections.wake.notify_one();
        }
        IpcResponse::Success {
            message: match current {
                Some(route) if !keeps => format!(
                    "transport mode of peer {rid}: {}; the current connection ({route}) stays until the new one is authenticated",
                    mode.name()
                ),
                _ => format!("transport mode of peer {rid}: {}", mode.name()),
            },
        }
    }

    /// Of two connections that start at the same time, the one that the lower RID started wins.
    /// Both ends know both RIDs, so they decide alike.
    pub(super) async fn decide_offer(&self, offer: &NewConnection) -> OfferDecision {
        if !self
            .connections
            .update_known(offer.rid, |peer| !peer.paused)
            .unwrap_or(true)
        {
            return OfferDecision::Ignore("the user closed this connection");
        }
        // This acceptor announces no TCP listener, so the peer could not use that transport.
        if !self.connections.accepts(offer.rid, Transport::Enet)
            && !self.connections.accepts(offer.rid, Transport::Relay)
        {
            return OfferDecision::Ignore("the chosen transport is only available when dialing");
        }
        let own_rid = *self.own_rid.lock().await;
        // Held together with the offer: the end of the dial takes both.
        let dials = self.dials.lock().await;
        if !dials
            .get(&offer.rid)
            .is_some_and(|dial| !dial.task.is_finished())
        {
            return OfferDecision::Accept;
        }
        if own_rid < offer.rid {
            let generation = self.session_generation.load(Ordering::SeqCst);
            self.connections.hold_offer(offer, generation);
            return OfferDecision::Hold;
        }
        drop(dials);
        self.cancel_dial(offer.rid).await;
        OfferDecision::Accept
    }

    /// `generation` is the session that delivered the offer.
    pub(super) async fn accept_offer(self: &Arc<Self>, offer: NewConnection, generation: u64) {
        match self.register_offer(&offer, generation).await {
            Ok(true) if self.connections.accepts(offer.rid, Transport::Enet) => {
                self.start_inbound_acceptance(offer).await;
            }
            Ok(_) => {}
            Err(e) => warn!(error = %e, "broker offer rejected by the daemon"),
        }
    }
}

#[cfg(test)]
impl DaemonContext {
    pub(super) async fn running_dials(&self) -> usize {
        let dials = self.dials.lock().await;
        dials.values().filter(|d| !d.task.is_finished()).count()
    }
}

fn unknown_peer(rid: u64) -> IpcResponse {
    IpcResponse::Error {
        code: 404,
        message: format!("peer {rid} is not a member of any current network"),
    }
}

const _: () = assert!(MAX_DIALS <= MAX_EXPECTED_LINKS);

static NEXT_DIAL: AtomicU64 = AtomicU64::new(0);

pub(super) struct Dial {
    id: u64,
    pub task: tokio::task::JoinHandle<()>,
    pub by_user: bool,
    direct_retry: bool,
}

enum DialRefused {
    Running,
    Full,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retries_grow_and_stay_bounded() {
        assert_eq!(retry_delay(0), Duration::ZERO);
        for failures in 1..200 {
            let delay = retry_delay(failures);
            assert!(delay >= RETRY_BASE, "{failures}: {delay:?}");
            assert!(delay <= MAX_SLOW_RETRY + MAX_SLOW_RETRY / 2);
        }
        assert!(retry_delay(1) < Duration::from_secs(3));
        assert!(retry_delay(FAST_RETRIES) >= Duration::from_secs(24));
        assert!(retry_delay(FAST_RETRIES + 1) >= SLOW_RETRY);
    }

    #[test]
    fn a_revoked_peer_keeps_only_the_choices_of_the_user() {
        let connections = Connections::default();
        connections.connected(1);
        connections.failed(1);
        connections.revoked(1);
        assert!(connections.lock().is_empty());

        connections.connected(2);
        connections.update(2, |peer| peer.mode = TransportMode::Enet);
        connections.revoked(2);
        assert_eq!(connections.dial_policy(2).mode, TransportMode::Enet);
        assert!(connections.wanted().is_empty());
    }

    #[test]
    fn a_paused_peer_is_not_wanted_until_the_user_asks() {
        let connections = Connections::default();
        connections.connected(1);
        assert!(connections.pause(1));
        assert!(connections.wanted().is_empty());
        assert!(!connections.accepts(1, Transport::Enet));
        connections.request(1);
        assert_eq!(connections.wanted(), [1]);
        assert!(connections.accepts(1, Transport::Enet));
    }

    #[test]
    fn a_link_that_ends_early_is_asked_for_less_and_less_often() {
        let connections = Connections::default();
        let lost = |lived| {
            connections.connected(1);
            let since = Instant::now().checked_sub(lived).unwrap();
            let link = LinkObservation {
                rid: 1,
                route: Some("TCP"),
                since,
                rtt: None,
            };
            connections.observe(&[], &[link]);
            let peers = connections.lock();
            let peer = &peers[&1];
            (peer.failures, peer.next_attempt.is_some())
        };
        assert_eq!(lost(Duration::from_secs(1)), (1, true));
        assert_eq!(lost(Duration::from_secs(1)), (2, true));
        assert_eq!(lost(STABLE_AFTER), (0, false), "it was stable");
    }

    #[test]
    fn a_link_that_the_choice_of_the_user_ends_is_not_a_loss() {
        let connections = Connections::default();
        let link = LinkObservation {
            rid: 1,
            route: Some("TCP"),
            since: Instant::now(),
            rtt: None,
        };
        connections.observe(&[link], &[]);
        connections.update(1, |peer| peer.mode = TransportMode::Relay);
        connections.observe(&[], &[link]);
        let peers = connections.lock();
        assert_eq!((peers[&1].failures, peers[&1].next_attempt), (0, None));
        let losses = peers[&1]
            .history
            .early_losses(Transport::Tcp, Instant::now());
        assert_eq!(losses, 0);
    }

    #[test]
    fn the_end_of_a_stable_link_of_another_mode_starts_an_attempt_at_once() {
        let connections = Connections::default();
        let link = LinkObservation {
            rid: 1,
            route: Some("relay"),
            since: Instant::now().checked_sub(STABLE_AFTER).unwrap(),
            rtt: None,
        };
        connections.request(1);
        connections.update(1, |peer| peer.mode = TransportMode::Tcp);
        connections.failed(1);
        connections.observe(&[], &[link]);
        assert_eq!(connections.lock()[&1].next_attempt, None);
    }

    #[test]
    fn a_link_of_another_mode_does_not_hide_the_failures_of_the_chosen_one() {
        let connections = Connections::default();
        let link = LinkObservation {
            rid: 1,
            route: Some("TCP"),
            since: Instant::now().checked_sub(2 * STABLE_AFTER).unwrap(),
            rtt: Some((1, Duration::from_millis(1))),
        };
        connections.request(1);
        connections.update(1, |peer| peer.mode = TransportMode::Relay);
        for failures in 1..=3 {
            connections.failed(1);
            connections.observe(&[link], &[]);
            assert_eq!(connections.lock()[&1].failures, failures);
        }
        connections.update(1, |peer| peer.mode = TransportMode::Tcp);
        connections.observe(&[link], &[]);
        assert_eq!(connections.lock()[&1].failures, 0);
    }

    fn relayed(since: Instant) -> LinkObservation {
        LinkObservation {
            rid: 1,
            route: Some("relay"),
            since,
            rtt: None,
        }
    }

    fn direct_retry(connections: &Connections) -> Option<Instant> {
        connections.lock()[&1].direct_retry(Instant::now())
    }

    /// The pause of the given attempt, counted from `from`.
    fn planned(connections: &Connections, from: Instant, attempt: usize) -> bool {
        let pause = DIRECT_RETRIES[attempt];
        direct_retry(connections)
            .is_some_and(|at| (from + pause..from + pause + pause / 2).contains(&at))
    }

    #[test]
    fn a_connection_over_the_relay_tries_the_direct_paths_a_few_times() {
        let connections = Connections::default();
        let since = Instant::now();
        connections.observe(&[relayed(since)], &[]);
        assert!(planned(&connections, since, 0));
        for attempt in 1..DIRECT_RETRIES.len() {
            let started = Instant::now();
            connections.direct_retry_started(1);
            connections.observe(&[relayed(since)], &[]);
            assert!(planned(&connections, started, attempt));
        }
        connections.direct_retry_started(1);
        connections.observe(&[relayed(since)], &[]);
        assert_eq!(direct_retry(&connections), None, "it stays on the relay");
    }

    #[test]
    fn the_relay_and_a_direct_path_do_not_alternate_without_a_limit() {
        let connections = Connections::default();
        let start = Instant::now().checked_sub(20 * STABLE_AFTER).unwrap();
        let direct = |since| LinkObservation {
            route: Some("TCP"),
            ..relayed(since)
        };
        let mut attempts = 0;
        for round in 0..8 {
            // Every direct link is stable, so its end does not count as an early loss.
            let since = start + 2 * round * STABLE_AFTER;
            let found = since + Duration::from_secs(1);
            connections.observe(&[relayed(since)], &[]);
            if direct_retry(&connections).is_some() {
                attempts += 1;
                connections.direct_retry_started(1);
            }
            connections.observe(&[direct(found)], &[]);
            assert_eq!(direct_retry(&connections), None, "it is direct already");
            connections.observe(&[], &[direct(found)]);
        }
        assert_eq!(attempts, DIRECT_RETRIES.len());

        let forgotten = Instant::now().checked_sub(DIRECT_RETRY_MEMORY).unwrap();
        connections.update(1, |peer| peer.direct_retries.last = Some(forgotten));
        let since = Instant::now();
        connections.observe(&[relayed(since)], &[]);
        assert!(planned(&connections, since, 0));
    }

    #[test]
    fn a_direct_link_that_breaks_early_does_not_alternate_with_the_relay() {
        let since = Instant::now();
        let later = since + Duration::from_secs(1);
        let direct = LinkObservation {
            route: Some("TCP"),
            ..relayed(since)
        };
        let losses = |connections: &Connections| {
            let peers = connections.lock();
            let history = &peers[&1].history;
            history.early_losses(Transport::Tcp, Instant::now())
        };
        let reported = Connections::default();
        reported.observe(&[direct], &[]);
        reported.observe(&[relayed(later)], &[direct]);
        assert_eq!((losses(&reported), direct_retry(&reported)), (1, None));

        let replaced_by_the_peer = Connections::default();
        replaced_by_the_peer.observe(&[direct], &[]);
        replaced_by_the_peer.observe(&[relayed(later)], &[]);
        assert_eq!(losses(&replaced_by_the_peer), 1);
        assert_eq!(direct_retry(&replaced_by_the_peer), None);

        let closed_by_the_user = Connections::default();
        closed_by_the_user.observe(&[direct], &[]);
        closed_by_the_user.pause(1);
        closed_by_the_user.request(1);
        closed_by_the_user.observe(&[relayed(later)], &[]);
        assert_eq!(losses(&closed_by_the_user), 0);
        assert!(planned(&closed_by_the_user, later, 0));

        let chosen_by_the_user = Connections::default();
        chosen_by_the_user.observe(&[direct], &[]);
        chosen_by_the_user.update(1, |peer| peer.mode = TransportMode::Relay);
        chosen_by_the_user.observe(&[relayed(later)], &[]);
        assert_eq!(losses(&chosen_by_the_user), 0);
        assert_eq!(direct_retry(&chosen_by_the_user), None, "the user chose it");
        chosen_by_the_user.update(1, |peer| peer.mode = TransportMode::Automatic);
        assert!(planned(&chosen_by_the_user, later, 0));
    }

    #[test]
    fn powering_off_ends_pauses_and_keeps_modes() {
        let connections = Connections::default();
        connections.pause(1);
        connections.connected(2);
        connections.update(3, |peer| peer.mode = TransportMode::Relay);
        connections.powered_off();
        assert!(connections.wanted().is_empty());
        assert!(
            !connections.accepts(1, Transport::Tcp),
            "a failed interface does not open what the user closed"
        );
        connections.forget_pauses();
        let peers = connections.lock();
        assert_eq!(peers.keys().collect::<Vec<_>>(), [&3]);
    }

    #[test]
    fn a_failure_of_an_unknown_peer_is_not_stored() {
        let connections = Connections::default();
        connections.failed(9);
        assert!(connections.lock().is_empty());
    }
}
