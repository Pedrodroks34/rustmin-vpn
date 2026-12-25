use super::limits::{
    ATTEMPT_TIMEOUT, BROKER_SESSION_WINDOW, CONNECT_TIMEOUT, MAX_BROKER_RECORDS, MAX_DIAL_LANES,
    PREAMBLE_TIMEOUT, RELAY_AFTER_S, RELAY_AFTER_T, RELAY_HEARD, RELAY_PAIRING_TIMEOUT,
    RELAY_PREFERRING_DIRECT, WINDOW_AFTER_OP23,
};
use super::policy::{DialPolicy, PathDelays, Transport};
use super::DialTarget;
use crate::client::interrupt::{ControlStreams, RegisteredStream};
use crate::peer::direct_tcp::{order_candidates, tcp_direct_dial_blocking};
use crate::peer::secret::PeerSecret;
use crate::protocol::control::{
    build_mapped_announcement, build_relay_request, build_tcp_candidates, build_udp_announcement,
    ServerMessage,
};
use crate::relay::tcp::{relay_connect_raw, Ticket};
use crate::session::secure_session::{
    open_client, SecureSession, SecureSessionError, SessionRandomDraw,
};
use crate::Result;
use std::net::{TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering as AtomicOrdering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};
use tracing::{debug, info};

#[derive(Debug, Clone, Copy)]
pub struct RaceTimings {
    pub max_dial_lanes: usize,
    pub connect_timeout: Duration,
    pub preamble_timeout: Duration,
    pub broker_session_window: Duration,
    pub window_after_op23: Duration,
    pub attempt_timeout: Duration,
    pub max_broker_records: usize,
    pub relay_after_s: Duration,
    pub relay_after_t: Duration,
    pub relay_heard: Duration,
    pub relay_preferring_direct: Duration,
    pub relay_pairing_timeout: Duration,
    pub decision_interval: Duration,
    pub read_interval: Duration,
    /// How long one path keeps the exclusive right to authenticate.
    pub handshake_turn: Duration,
}

impl Default for RaceTimings {
    fn default() -> Self {
        Self::production()
    }
}

impl RaceTimings {
    pub fn production() -> Self {
        Self {
            max_dial_lanes: MAX_DIAL_LANES,
            connect_timeout: CONNECT_TIMEOUT,
            preamble_timeout: PREAMBLE_TIMEOUT,
            broker_session_window: BROKER_SESSION_WINDOW,
            window_after_op23: WINDOW_AFTER_OP23,
            attempt_timeout: ATTEMPT_TIMEOUT,
            max_broker_records: MAX_BROKER_RECORDS,
            relay_after_s: RELAY_AFTER_S,
            relay_after_t: RELAY_AFTER_T,
            relay_heard: RELAY_HEARD,
            relay_preferring_direct: RELAY_PREFERRING_DIRECT,
            relay_pairing_timeout: RELAY_PAIRING_TIMEOUT,
            decision_interval: Duration::from_millis(50),
            read_interval: Duration::from_millis(100),
            handshake_turn: Duration::from_secs(3),
        }
    }

    pub fn for_tests() -> Self {
        Self {
            max_dial_lanes: MAX_DIAL_LANES,
            connect_timeout: Duration::from_millis(600),
            preamble_timeout: Duration::from_millis(600),
            broker_session_window: Duration::from_secs(4),
            window_after_op23: Duration::from_secs(3),
            attempt_timeout: Duration::from_secs(12),
            max_broker_records: MAX_BROKER_RECORDS,
            relay_after_s: Duration::from_millis(400),
            relay_after_t: Duration::from_millis(900),
            relay_heard: Duration::from_millis(1600),
            relay_preferring_direct: Duration::from_millis(2200),
            relay_pairing_timeout: Duration::from_secs(2),
            decision_interval: Duration::from_millis(10),
            read_interval: Duration::from_millis(60),
            handshake_turn: Duration::from_millis(1500),
        }
    }
}

/// Never await while holding this lock; waits use the `Condvar`.
#[derive(Default)]
pub struct RaceState {
    pub cid: u64,
    pub sid: u32,
    pub candidates: Option<Vec<std::net::SocketAddr>>,
    pub candidates_read: bool,
    pub relay_offer: Option<crate::protocol::control::RelayOffer>,
    pub t_ms: Option<Instant>,
    pub s_ms: Option<Instant>,
    pub heard: bool,
    pub ues_endpoint: Option<std::net::SocketAddr>,
    pub udp_remote: Option<(Vec<std::net::SocketAddr>, Option<u16>)>,
    pub udp_mapped: Option<(std::net::SocketAddr, Option<u16>)>,
    /// Loopback candidates are kept only when the control route is loopback.
    pub loopback_route: bool,
    pub failure: Option<String>,
    pub finished: bool,
    pub session_dead: bool,
}

#[derive(Debug, Clone)]
pub struct BrokerOffer {
    pub cid: u64,
    pub secret: PeerSecret,
    pub sid: u32,
    pub ues: Vec<[u8; 4]>,
}

pub enum TransportKind {
    Direct(TcpStream),
    Relay {
        reader: TcpStream,
        writer: TcpStream,
    },
    Enet {
        reader: crate::transport::enet_adapter::EnetReader,
        writer: crate::transport::enet_adapter::EnetWriter,
    },
}

impl TransportKind {
    pub fn name(&self) -> &'static str {
        match self {
            TransportKind::Direct(_) => "tcp",
            TransportKind::Relay { .. } => "relay",
            TransportKind::Enet { .. } => "enet",
        }
    }

    pub fn transport(&self) -> Transport {
        match self {
            TransportKind::Direct(_) => Transport::Tcp,
            TransportKind::Relay { .. } => Transport::Relay,
            TransportKind::Enet { .. } => Transport::Enet,
        }
    }
}

pub enum SplitStream {
    Tcp(TcpStream, TcpStream),
    Enet(
        crate::transport::enet_adapter::EnetReader,
        crate::transport::enet_adapter::EnetWriter,
    ),
}

impl TransportKind {
    pub fn split(self) -> Result<SplitStream> {
        match self {
            TransportKind::Direct(stream) => {
                let (r, w) = crate::peer::link::split_tcp(stream)?;
                Ok(SplitStream::Tcp(r, w))
            }
            TransportKind::Relay { reader, writer } => {
                crate::peer::link::apply_link_timeouts(&reader)?;
                crate::peer::link::apply_link_timeouts(&writer)?;
                Ok(SplitStream::Tcp(reader, writer))
            }
            TransportKind::Enet { reader, writer } => Ok(SplitStream::Enet(reader, writer)),
        }
    }
}

pub struct RaceWinner {
    pub transport: TransportKind,
    pub secret: PeerSecret,
}

#[derive(Debug, Clone, Copy)]
struct RaceTarget {
    is_acceptor: bool,
    relay_only: bool,
    own_rid: u64,
    prefer_direct: bool,
}

impl RaceTarget {
    fn from_target(a: &DialTarget) -> Self {
        Self {
            is_acceptor: a.is_acceptor,
            relay_only: a.relay_only,
            own_rid: a.own_rid,
            prefer_direct: a.prefer_direct,
        }
    }
}

fn lock_state(state: &Arc<Mutex<RaceState>>) -> std::sync::MutexGuard<'_, RaceState> {
    state.lock().unwrap_or_else(|e| e.into_inner())
}

/// Ends a race from outside: the flag stops the paths and the interruption ends the broker
/// session, which may be blocked in a read.
#[derive(Clone, Default)]
pub(crate) struct RaceCancel {
    done: Arc<AtomicBool>,
    streams: ControlStreams,
}

impl RaceCancel {
    pub(crate) fn cancel(&self) {
        self.done.store(true, AtomicOrdering::Release);
        self.streams.interrupt();
    }

    fn cancelled(&self) -> bool {
        self.done.load(AtomicOrdering::Acquire)
    }
}

pub(crate) struct CancelOnDrop(pub(crate) RaceCancel);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

pub fn open_broker_session(
    target: &DialTarget,
    timings: &RaceTimings,
) -> Result<(BrokerOffer, SecureSession<TcpStream, TcpStream>, TcpStream)> {
    open_broker_session_with(target, timings, &RaceCancel::default())
        .map(|(offer, session, stream, _)| (offer, session, stream))
}

type OpenedBrokerSession = (
    BrokerOffer,
    SecureSession<TcpStream, TcpStream>,
    TcpStream,
    RegisteredStream,
);

fn open_broker_session_with(
    target: &DialTarget,
    timings: &RaceTimings,
    cancel: &RaceCancel,
) -> Result<OpenedBrokerSession> {
    if target.server == [0, 0, 0, 0] {
        return Err(anyhow::anyhow!(
            "peer {} has no server in the roster: no address for the purpose 5 session",
            target.rid
        ));
    }
    let address = format!(
        "{}.{}.{}.{}:{}",
        target.server[0], target.server[1], target.server[2], target.server[3], target.port
    );
    let ip: std::net::IpAddr = address
        .parse::<std::net::SocketAddr>()
        .map_err(|_| anyhow::anyhow!("invalid address of the server of the peer: {address}"))?
        .ip();
    let stream = TcpStream::connect_timeout(
        &std::net::SocketAddr::new(ip, target.port),
        timings.connect_timeout,
    )
    .map_err(|e| anyhow::anyhow!("connect {address}: {e}"))?;
    // The handshake reads whole records, so it gets the whole window; the short interval
    // applies only once reads can be resumed.
    apply_timeouts(&stream, timings.broker_session_window)?;
    let registration = cancel
        .streams
        .register(&stream)
        .map_err(|e| anyhow::anyhow!("socket clone: {e}"))?;
    if cancel.cancelled() {
        return Err(anyhow::anyhow!("attempt cancelled"));
    }

    let key = if target.server_key_modulus.is_empty() {
        crate::session::secure_session::PublicKey::official()?
    } else {
        crate::session::secure_session::PublicKey::init(&target.server_key_modulus)
            .map_err(|e| anyhow::anyhow!("key of the server of the peer: {e}"))?
    };
    let random_draw =
        SessionRandomDraw::new(&key).map_err(|e| anyhow::anyhow!("random draw: {e}"))?;
    let reader = stream
        .try_clone()
        .map_err(|e| anyhow::anyhow!("socket clone: {e}"))?;
    let writer = stream
        .try_clone()
        .map_err(|e| anyhow::anyhow!("socket clone: {e}"))?;
    let mut session: SecureSession<TcpStream, TcpStream> = open_client(
        reader,
        writer,
        vec![0u8; 65536],
        vec![0u8; 65536],
        &key,
        5,
        target.own_rid,
        &target.credential,
        &random_draw,
    )
    .map_err(|e| anyhow::anyhow!("purpose 5 session: {e}"))?;

    let login = crate::protocol::control::build_login_payload(&target.name, 5, 0, Some(target.rid))
        .map_err(|e| anyhow::anyhow!("purpose 5 login: {e}"))?;
    session
        .send(&login)
        .map_err(|e| anyhow::anyhow!("send the purpose 5 login: {e}"))?;
    stream
        .set_read_timeout(Some(timings.read_interval))
        .map_err(|e| anyhow::anyhow!("read_timeout: {e}"))?;

    let start = Instant::now();
    let mut offer: Option<(u64, PeerSecret)> = None;
    let mut sid = 0u32;
    let mut ues: Vec<[u8; 4]> = Vec::new();
    let mut records = 0;
    while records < timings.max_broker_records {
        if cancel.cancelled() {
            return Err(anyhow::anyhow!("attempt cancelled"));
        }
        if start.elapsed() > timings.broker_session_window {
            return Err(anyhow::anyhow!(
                "the purpose 5 session gave no offer in {:?}",
                timings.broker_session_window
            ));
        }
        let bytes = match session.receive() {
            Ok(bytes) => bytes,
            Err(SecureSessionError::ReadTimeout(_)) => continue,
            Err(e) => return Err(anyhow::anyhow!("read from the server: {e}")),
        };
        records += 1;
        let msg = ServerMessage::from_bytes(&bytes)
            .map_err(|e| anyhow::anyhow!("malformed message from the server: {e}"))?;
        match msg {
            ServerMessage::LoginComplete(lc) => {
                // Op 21 carries no rid: the target identity is checked on the offer (op 11).
                sid = lc.server_id.unwrap_or(0);
                ues = lc.ues.clone();
            }
            ServerMessage::NewConnection(nc) => {
                if nc.rid != target.rid {
                    return Err(anyhow::anyhow!(
                        "the offer of the server is for another rid: {} instead of {}",
                        nc.rid,
                        target.rid
                    ));
                }
                if offer.is_some() {
                    return Err(anyhow::anyhow!(
                        "a second op 11 in the same session: the attempt ends (§8.3)"
                    ));
                }
                offer = Some((nc.cid, nc.secret.clone()));
                info!(
                    rid = target.rid,
                    cid = nc.cid,
                    "broker opened the connection to the peer"
                );
                break;
            }
            ServerMessage::Refusal(_) => {
                return Err(anyhow::anyhow!(
                    "the server refused the connection to the peer (op 44)"
                ));
            }
            ServerMessage::SessionClosed(_) => {
                return Err(anyhow::anyhow!("the purpose 5 session was ended (op 16)"));
            }
            _ => {
                debug!(records, "intermediate purpose 5 session message");
            }
        }
    }
    let Some((cid, secret)) = offer else {
        return Err(anyhow::anyhow!(
            "{} records without the offer: giving up",
            timings.max_broker_records
        ));
    };
    Ok((
        BrokerOffer {
            cid,
            secret,
            sid,
            ues,
        },
        session,
        stream,
        registration,
    ))
}

fn apply_timeouts(stream: &TcpStream, deadline: Duration) -> Result<()> {
    stream
        .set_read_timeout(Some(deadline))
        .map_err(|e| anyhow::anyhow!("read_timeout: {e}"))?;
    stream
        .set_write_timeout(Some(deadline))
        .map_err(|e| anyhow::anyhow!("write_timeout: {e}"))?;
    stream
        .set_nodelay(true)
        .map_err(|e| anyhow::anyhow!("nodelay: {e}"))?;
    Ok(())
}

pub fn negotiate(target: &DialTarget, timings: &RaceTimings) -> Result<RaceWinner> {
    negotiate_with(
        target,
        timings,
        DialPolicy::default(),
        &RaceCancel::default(),
        Arc::new(|transport, secret, _| Ok(RaceWinner { transport, secret })),
    )
}

type Confirm<T> = dyn Fn(TransportKind, PeerSecret, Arc<AtomicBool>) -> Result<T> + Send + Sync;

/// Candidate transports coexist, but only one authenticates at a time: both ends use the same
/// secret on every path of an offer, and two handshakes that end together could leave each end
/// with a different path. A path that takes too long loses this right, so it cannot block others.
#[derive(Default)]
struct Turn {
    last_ticket: u64,
    holder: Option<(u64, Instant)>,
}

struct Contest<T> {
    confirm: Arc<Confirm<T>>,
    winner: Mutex<Option<T>>,
    direct_paths: AtomicUsize,
    done: Arc<AtomicBool>,
    turn: Mutex<Turn>,
    started: Instant,
    delays: PathDelays,
    timings: RaceTimings,
}

impl<T> Contest<T> {
    fn new(
        confirm: Arc<Confirm<T>>,
        done: Arc<AtomicBool>,
        delays: PathDelays,
        timings: RaceTimings,
    ) -> Self {
        Self {
            confirm,
            winner: Mutex::new(None),
            direct_paths: AtomicUsize::new(0),
            done,
            turn: Mutex::default(),
            started: Instant::now(),
            delays,
            timings,
        }
    }

    fn lock_turn(&self) -> std::sync::MutexGuard<'_, Turn> {
        self.turn.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn wait_for_turn(&self, transport: Transport) -> Option<u64> {
        let ready_at = self.started
            + match transport {
                Transport::Tcp => self.delays.tcp,
                Transport::Enet => self.delays.enet,
                Transport::Relay => Duration::ZERO,
            };
        loop {
            if self.done.load(AtomicOrdering::Acquire) {
                return None;
            }
            // Without another direct path there is nothing to wait for.
            let alone = self.direct_paths.load(AtomicOrdering::Acquire) <= 1;
            if alone || Instant::now() >= ready_at {
                let mut turn = self.lock_turn();
                let free = turn
                    .holder
                    .is_none_or(|(_, since)| since.elapsed() >= self.timings.handshake_turn);
                if free {
                    turn.last_ticket += 1;
                    turn.holder = Some((turn.last_ticket, Instant::now()));
                    return Some(turn.last_ticket);
                }
            }
            std::thread::sleep(
                self.timings
                    .decision_interval
                    .min(Duration::from_millis(20)),
            );
        }
    }

    fn end_turn(&self, ticket: u64) {
        let mut turn = self.lock_turn();
        if turn.holder.is_some_and(|(holder, _)| holder == ticket) {
            turn.holder = None;
        }
    }

    fn offer(&self, transport: TransportKind, secret: PeerSecret) -> bool {
        let kind = transport.transport();
        let ready = self.started.elapsed();
        let Some(ticket) = self.wait_for_turn(kind) else {
            return false;
        };
        let outcome = (self.confirm)(transport, secret, self.done.clone());
        let accepted = match outcome {
            Ok(candidate) => {
                let mut winner = self.winner.lock().unwrap_or_else(|e| e.into_inner());
                if self.done.swap(true, AtomicOrdering::AcqRel) {
                    false
                } else {
                    *winner = Some(candidate);
                    info!(
                        transport = kind.route(),
                        ready_ms = ready.as_millis() as u64,
                        authenticated_ms = self.started.elapsed().as_millis() as u64,
                        "path confirmed the channel"
                    );
                    true
                }
            }
            Err(e) => {
                debug!(transport = kind.route(), error = %e, "path rejected; the others go on");
                false
            }
        };
        self.end_turn(ticket);
        accepted
    }
}

struct ActiveDirectPath<'a>(&'a AtomicUsize, &'a Condvar);

impl Drop for ActiveDirectPath<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, AtomicOrdering::AcqRel);
        self.1.notify_all();
    }
}

pub(crate) fn negotiate_with<T: Send + 'static>(
    target: &DialTarget,
    timings: &RaceTimings,
    policy: DialPolicy,
    cancel: &RaceCancel,
    confirm: Arc<Confirm<T>>,
) -> Result<T> {
    let requested = Instant::now();
    let (offer, mut session, stream, _registration) =
        open_broker_session_with(target, timings, cancel)?;
    info!(
        rid = target.rid,
        cid = offer.cid,
        mode = policy.mode.name(),
        offer_ms = requested.elapsed().as_millis() as u64,
        "peer attempt has an offer"
    );
    let allows = |transport| {
        policy.allows(transport) && (!target.relay_only || transport == Transport::Relay)
    };
    let direct = allows(Transport::Tcp) || allows(Transport::Enet);
    if offer.sid == 0 && direct {
        return Err(anyhow::anyhow!(
            "no SID from the login complete (op 21): the preamble needs SID ≠ 0 (§4.3)"
        ));
    }

    let state: Arc<Mutex<RaceState>> = Arc::new(Mutex::new(RaceState {
        cid: offer.cid,
        sid: offer.sid,
        loopback_route: stream
            .local_addr()
            .map(|a| a.ip().is_loopback())
            .unwrap_or(false),
        ..RaceState::default()
    }));
    let notify = Arc::new(Condvar::new());
    let done = cancel.done.clone();
    let start = Instant::now();

    if direct {
        let request =
            build_tcp_candidates(offer.cid, &[]).map_err(|e| anyhow::anyhow!("op 2: {e}"))?;
        session
            .send(&request)
            .map_err(|e| anyhow::anyhow!("send op 2: {e}"))?;
    }
    let relay_request =
        build_relay_request(offer.cid).map_err(|e| anyhow::anyhow!("op 22: {e}"))?;
    session
        .send(&relay_request)
        .map_err(|e| anyhow::anyhow!("send op 22: {e}"))?;

    // The acceptor nonce is drawn once per brokered connection and used on both
    // paths and both punch sides. The initiator sends op 3 and op 28 without it.
    let own_nonce: Option<u16> = if direct && target.is_acceptor_role() {
        Some(crate::peer::direct_udp::random_nonce()?)
    } else {
        None
    };

    let local_udp_socket: Option<(UdpSocket, Option<u16>)> = if allows(Transport::Enet) {
        match std::net::UdpSocket::bind("0.0.0.0:0") {
            Ok(sl) => {
                let port = sl.local_addr().map(|a| a.port()).unwrap_or(0);
                let _ = sl.set_nonblocking(true);
                let local_candidates: Vec<std::net::SocketAddr> =
                    local_udp_candidates(&stream, port);
                let nonce = own_nonce;
                if !local_candidates.is_empty() && port != 0 {
                    match build_udp_announcement(offer.cid, &local_candidates, nonce) {
                        Ok(announcement) => {
                            let _ = session.send(&announcement);
                            debug!(port, "local UDP candidates announced in op 28");
                        }
                        Err(e) => debug!(error = %e, "op 28 could not be built"),
                    }
                }
                Some((sl, nonce))
            }
            Err(e) => {
                debug!(error = %e, "local UDP socket did not open");
                None
            }
        }
    } else {
        None
    };

    let race_target = RaceTarget::from_target(target);
    let contest = Arc::new(Contest::new(confirm, done.clone(), policy.delays, *timings));
    // The session belongs to this thread, so the discovery hands its announcement over.
    let (outgoing, announcements) = std::sync::mpsc::channel::<Vec<u8>>();
    let runtime = tokio::runtime::Handle::current();
    let threads = {
        let mut v = Vec::new();
        if allows(Transport::Tcp) {
            contest.direct_paths.fetch_add(1, AtomicOrdering::AcqRel);
            v.push(std::thread::spawn({
                let (state, notify, done) =
                    (Arc::clone(&state), Arc::clone(&notify), Arc::clone(&done));
                let timings = *timings;
                let contest = contest.clone();
                let secret = offer.secret.clone();
                move || {
                    let _active = ActiveDirectPath(&contest.direct_paths, &notify);
                    direct_path(
                        race_target,
                        &state,
                        &notify,
                        &done,
                        timings,
                        &contest,
                        secret,
                    )
                }
            }));
        }
        let mapped = allows(Transport::Enet) && offer.ues.len() >= 2;
        let udp_paths = [
            local_udp_socket.map(|(socket, nonce)| (UdpPath::Local, Some(socket), nonce)),
            mapped.then_some((UdpPath::Mapped, None, own_nonce)),
        ];
        for (which, socket, nonce) in udp_paths.into_iter().flatten() {
            contest.direct_paths.fetch_add(1, AtomicOrdering::AcqRel);
            v.push(std::thread::spawn({
                let (state, notify, done) =
                    (Arc::clone(&state), Arc::clone(&notify), Arc::clone(&done));
                let timings = *timings;
                let is_acceptor = target.is_acceptor_role();
                let contest = contest.clone();
                let secret = offer.secret.clone();
                let (cid, ues) = (offer.cid, offer.ues.clone());
                let (outgoing, runtime) = (outgoing.clone(), runtime.clone());
                move || {
                    let _active = ActiveDirectPath(&contest.direct_paths, &notify);
                    let socket = match socket {
                        Some(socket) => socket,
                        None => match discover_mapped(cid, &ues, nonce, &done, &outgoing) {
                            Ok((socket, endpoint)) => {
                                lock_state(&state).ues_endpoint = endpoint;
                                notify.notify_all();
                                socket
                            }
                            Err(e) => {
                                debug!(error = %e, "mapped path not available");
                                return;
                            }
                        },
                    };
                    let _runtime = runtime.enter();
                    let socket = match tokio::net::UdpSocket::from_std(socket) {
                        Ok(socket) => socket,
                        Err(e) => {
                            debug!(error = %e, "UDP socket could not become async; path abandoned");
                            return;
                        }
                    };
                    drop(_runtime);
                    udp_path(
                        which,
                        socket,
                        nonce,
                        is_acceptor,
                        state,
                        notify.clone(),
                        done,
                        timings,
                        &contest,
                        secret,
                    )
                }
            }));
        }
        if allows(Transport::Relay) {
            v.push(std::thread::spawn({
                let (state, notify, done) =
                    (Arc::clone(&state), Arc::clone(&notify), Arc::clone(&done));
                let timings = *timings;
                let contest = contest.clone();
                let secret = offer.secret.clone();
                move || relay_path(race_target, state, notify, done, timings, &contest, secret)
            }));
        }
        v
    };
    drop(outgoing);

    // The broker window does not limit the handshake of an available transport.
    let attempt_deadline = start + timings.attempt_timeout;
    let mut deadline = (start + timings.broker_session_window).min(attempt_deadline);
    let mut records_read = 0;
    while records_read < timings.max_broker_records {
        if done.load(AtomicOrdering::SeqCst) {
            break;
        }
        while let Ok(announcement) = announcements.try_recv() {
            let _ = session.send(&announcement);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let bytes = match session.receive() {
            Ok(b) => b,
            Err(SecureSessionError::ReadTimeout(_)) => continue,
            Err(SecureSessionError::EndOfStream) => break,
            Err(e) => {
                let mut g = lock_state(&state);
                g.failure = Some(format!("read from the server: {e}"));
                g.finished = true;
                break;
            }
        };
        records_read += 1;
        let msg = match ServerMessage::from_bytes(&bytes) {
            Ok(m) => m,
            Err(_) => {
                debug!("malformed message from the server: discarded (§8.6)");
                continue;
            }
        };
        let expected_cid = lock_state(&state).cid;
        match msg {
            ServerMessage::LoginComplete(lc) => {
                let mut g = lock_state(&state);
                if g.sid == 0 {
                    g.sid = lc.server_id.unwrap_or(0);
                }
            }
            ServerMessage::TcpCandidates(c) if c.cid == expected_cid => {
                let mut g = lock_state(&state);
                if !g.candidates_read {
                    g.candidates = Some(c.candidates);
                    g.candidates_read = true;
                }
            }
            ServerMessage::UdpCandidates(c) if c.cid == expected_cid => {
                let mut g = lock_state(&state);
                if g.udp_remote.is_none() {
                    g.udp_remote = Some((c.candidates.clone(), c.nonce));
                    let n = c.candidates.len();
                    drop(g);
                    debug!(
                        candidates = n,
                        nonce = ?c.nonce,
                        "UDP candidates from the server given to the UDP path"
                    );
                }
                notify.notify_all();
            }
            ServerMessage::MappedEndpoint(e) if e.cid == expected_cid => {
                if e.endpoint.port() != 0 {
                    let mut g = lock_state(&state);
                    if g.udp_mapped.is_none() {
                        g.udp_mapped = Some((e.endpoint, e.nonce));
                        drop(g);
                        debug!(endpoint = %e.endpoint, "mapped endpoint from the server");
                    }
                    notify.notify_all();
                }
            }
            ServerMessage::RelayOffer(o) if o.cid == expected_cid => {
                let mut g = lock_state(&state);
                if g.relay_offer.is_none() {
                    g.relay_offer = Some(o);
                    g.t_ms = Some(Instant::now());
                    let shortened = Instant::now() + timings.window_after_op23;
                    if shortened < deadline {
                        deadline = shortened;
                    }
                }
            }
            ServerMessage::Refusal(_) => {
                let mut g = lock_state(&state);
                g.failure = Some("the server refused the connection (op 44)".to_string());
                g.finished = true;
                break;
            }
            ServerMessage::SessionClosed(_) => {
                let mut g = lock_state(&state);
                g.failure = Some("the control session was ended (op 16)".to_string());
                g.finished = true;
                break;
            }
            _ => {}
        }
        notify.notify_all();
    }

    lock_state(&state).session_dead = true;
    notify.notify_all();
    while !done.load(AtomicOrdering::Acquire)
        && !lock_state(&state).finished
        && Instant::now() < attempt_deadline
        && threads.iter().any(|thread| !thread.is_finished())
    {
        std::thread::sleep(timings.decision_interval);
    }
    done.store(true, AtomicOrdering::Release);
    notify.notify_all();
    let cid = offer.cid;
    let join = move || {
        for t in threads {
            let _ = t.join();
        }
        debug!(cid, "race workers joined");
    };
    let take_winner = || {
        let mut winner = contest.winner.lock().unwrap_or_else(|e| e.into_inner());
        winner.take()
    };
    let mut winner = take_winner();
    if winner.is_some() {
        // The peer uses the new link already. A path that still waits for an answer, for a few
        // seconds at most, must not delay the registration.
        tokio::runtime::Handle::current().spawn_blocking(join);
    } else {
        join();
        winner = take_winner();
    }
    drop(session);
    drop(stream);

    winner.ok_or_else(|| {
        let failure = lock_state(&state)
            .failure
            .clone()
            .unwrap_or_else(|| "the attempt has no path left".to_string());
        anyhow::anyhow!("no path confirmed the channel: {failure}")
    })
}

/// Asks the UES hosts for the public endpoint of a new socket and announces it (op 3).
fn discover_mapped(
    cid: u64,
    hosts: &[[u8; 4]],
    nonce: Option<u16>,
    done: &AtomicBool,
    outgoing: &std::sync::mpsc::Sender<Vec<u8>>,
) -> Result<(UdpSocket, Option<std::net::SocketAddr>)> {
    let socket = UdpSocket::bind("0.0.0.0:0")?;
    let outcome = crate::nat::ues::discover(
        &socket,
        hosts,
        &crate::nat::ues::random_draw()?,
        crate::nat::ues::BASE_PORT,
        crate::nat::ues::PORT_COUNT,
        Duration::from_millis(crate::nat::ues::TIMEOUT_MS),
        Some(done),
    );
    match &outcome {
        Some(found) => {
            let ip = match found.endpoint.ip() {
                std::net::IpAddr::V4(ip) => ip,
                std::net::IpAddr::V6(_) => anyhow::bail!("mapped endpoint without IPv4"),
            };
            let announcement = build_mapped_announcement(cid, ip, found.endpoint.port(), nonce)?;
            let _ = outgoing.send(announcement);
            info!(cid, class = ?found.class, "public endpoint found and announced");
        }
        None => debug!(
            cid,
            hosts = hosts.len(),
            "no answer about the public endpoint"
        ),
    }
    socket.set_nonblocking(true)?;
    Ok((socket, outcome.map(|found| found.endpoint)))
}

fn direct_path<T>(
    target: RaceTarget,
    state: &Arc<Mutex<RaceState>>,
    notify: &Condvar,
    done: &AtomicBool,
    timings: RaceTimings,
    contest: &Contest<T>,
    secret: PeerSecret,
) {
    let candidates = {
        let mut g = lock_state(state);
        while g.candidates.is_none()
            && !g.session_dead
            && !g.finished
            && !done.load(AtomicOrdering::SeqCst)
        {
            let (g2, _) = notify
                .wait_timeout(g, Duration::from_millis(100))
                .unwrap_or_else(|e| e.into_inner());
            g = g2;
        }
        g.candidates.clone().unwrap_or_default()
    };
    if candidates.is_empty() {
        let mut g = lock_state(state);
        g.failure
            .get_or_insert_with(|| "no TCP candidates from the server".to_string());
        drop(g);
        notify.notify_all();
        return;
    }

    let (ordered, lanes, cid, sid, own_rid) = {
        let g = lock_state(state);
        let ordered = order_candidates(&candidates, g.loopback_route);
        let lanes = timings.max_dial_lanes.min(ordered.len());
        (ordered, lanes, g.cid, g.sid, target.own_rid)
    };
    for addr in ordered.into_iter().take(lanes) {
        if done.load(AtomicOrdering::SeqCst) {
            break;
        }
        {
            let mut g = lock_state(state);
            g.s_ms = Some(Instant::now());
            drop(g);
            notify.notify_all();
        }
        match tcp_direct_dial_blocking(
            addr,
            own_rid,
            cid,
            sid,
            timings.connect_timeout,
            timings.preamble_timeout,
        ) {
            Ok(stream) => {
                lock_state(state).heard = true;
                notify.notify_all();
                if contest.offer(TransportKind::Direct(stream), secret.clone()) {
                    notify.notify_all();
                    return;
                }
            }
            Err(e) => {
                debug!(destination = %addr, error = %e, "direct candidate failed");
            }
        }
    }
}

fn relay_path<T>(
    target: RaceTarget,
    state: Arc<Mutex<RaceState>>,
    notify: Arc<Condvar>,
    done: Arc<AtomicBool>,
    timings: RaceTimings,
    contest: &Contest<T>,
    secret: PeerSecret,
) {
    let offer = {
        let mut g = lock_state(&state);
        while g.relay_offer.is_none()
            && !g.session_dead
            && !g.finished
            && !done.load(AtomicOrdering::SeqCst)
        {
            let (g2, _) = notify
                .wait_timeout(g, Duration::from_millis(100))
                .unwrap_or_else(|e| e.into_inner());
            g = g2;
        }
        g.relay_offer.clone()
    };
    let Some(offer) = offer else {
        let mut g = lock_state(&state);
        g.failure
            .get_or_insert_with(|| "no relay offer".to_string());
        drop(g);
        notify.notify_all();
        return;
    };

    let destination = offer.destination.to_string();
    let ticket = match Ticket::try_from_bytes(&offer.ticket) {
        Ok(t) => t,
        Err(e) => {
            let mut g = lock_state(&state);
            g.failure = Some(format!("invalid relay ticket: {e}"));
            drop(g);
            notify.notify_all();
            return;
        }
    };
    let destination = destination.clone();
    let ticket = ticket.clone();

    let (reader, writer) = match pair_on_relay(
        &destination,
        &ticket,
        timings.relay_pairing_timeout,
        &done,
        timings.decision_interval,
    ) {
        Ok(link) => link,
        Err(e) => {
            if done.load(AtomicOrdering::Acquire) {
                debug!("relay pairing cancelled");
                return;
            }
            let mut g = lock_state(&state);
            g.failure = Some(e.to_string());
            drop(g);
            notify.notify_all();
            return;
        }
    };

    loop {
        if done.load(AtomicOrdering::SeqCst) {
            drop((reader, writer));
            return;
        }
        let released = {
            let g = lock_state(&state);
            relay_released(
                &g,
                &target,
                &timings,
                contest.direct_paths.load(AtomicOrdering::Acquire),
                Instant::now(),
            )
        };
        if released {
            contest.offer(TransportKind::Relay { reader, writer }, secret);
            notify.notify_all();
            return;
        }
        std::thread::sleep(timings.decision_interval.max(Duration::from_millis(20)));
    }
}

fn pair_on_relay(
    destination: &str,
    ticket: &Ticket,
    deadline: Duration,
    done: &AtomicBool,
    interval: Duration,
) -> Result<(TcpStream, TcpStream)> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| anyhow::anyhow!("relay runtime: {e}"))?;
    rt.block_on(async {
        tokio::select! {
            _ = wait_for_cancel(done, interval) => anyhow::bail!("the race is over"),
            outcome = relay_connect_raw(destination, ticket, deadline) => outcome,
        }
    })
    .map_err(|e| anyhow::anyhow!("relay {destination} did not pair: {e}"))
}

async fn wait_for_cancel(done: &AtomicBool, interval: Duration) {
    while !done.load(AtomicOrdering::Acquire) {
        tokio::time::sleep(interval.max(Duration::from_millis(1))).await;
    }
}

impl DialTarget {
    pub fn is_acceptor_role(&self) -> bool {
        self.is_acceptor
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum UdpPath {
    Local,
    Mapped,
}

fn udp_path<T>(
    which: UdpPath,
    sl: tokio::net::UdpSocket,
    own_nonce: Option<u16>,
    is_acceptor: bool,
    state: Arc<Mutex<RaceState>>,
    notify: Arc<Condvar>,
    done: Arc<AtomicBool>,
    timings: RaceTimings,
    contest: &Contest<T>,
    secret: PeerSecret,
) {
    use crate::peer::direct_udp::{PunchRole, UdpAttempt, RENDEZVOUS_WINDOW};

    let role = if is_acceptor {
        PunchRole::Acceptor
    } else {
        PunchRole::Initiator
    };
    let wait_ready = |state: &Arc<Mutex<RaceState>>| loop {
        if done.load(AtomicOrdering::SeqCst) {
            return false;
        }
        let g = lock_state(state);
        if g.finished {
            return false;
        }
        let backoff = match which {
            UdpPath::Local => g.udp_remote.is_some(),
            UdpPath::Mapped => g.udp_mapped.is_some(),
        };
        if backoff {
            return true;
        }
        if g.session_dead {
            return false;
        }
        drop(
            notify
                .wait_timeout(g, Duration::from_millis(100))
                .unwrap_or_else(|e| e.into_inner())
                .0,
        );
    };
    if !wait_ready(&state) {
        return;
    }

    let ((candidates, remote_nonce), loopback_route) = {
        let g = lock_state(&state);
        let announced = match which {
            UdpPath::Local => g.udp_remote.clone().unwrap_or_default(),
            UdpPath::Mapped => g
                .udp_mapped
                .map(|(ep, n)| (vec![ep], n))
                .unwrap_or_default(),
        };
        (announced, g.loopback_route)
    };
    let candidates: Vec<std::net::SocketAddr> = candidates
        .into_iter()
        .filter(|c| loopback_route || !crate::peer::direct_tcp::candidate_is_loopback(c.ip()))
        .collect();
    if candidates.is_empty() {
        return;
    }
    // Local path: the initiator uses the op 29 nonce, the acceptor its own.
    // Mapped path: the acceptor uses its own, the initiator the op 7 nonce.
    let nonce = match which {
        UdpPath::Local => remote_nonce.or(own_nonce),
        UdpPath::Mapped => own_nonce.or(remote_nonce),
    };
    let Some(nonce) = nonce else {
        debug!("UDP path without a usable nonce; giving up");
        return;
    };

    // The ENET runtime must outlive this thread: the channel pump is one of its tasks.
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
    {
        Ok(rt) => Arc::new(rt),
        Err(_) => return,
    };
    let punch_rt = Arc::clone(&rt);
    let punch_outcome = punch_rt.block_on(async {
        tokio::select! {
            _ = wait_for_cancel(&done, timings.decision_interval) => None,
            outcome = async {
                let mut attempt =
                    UdpAttempt::new(sl, role, nonce).map_err(|e| anyhow::anyhow!("attempt: {e}"))?;
                let chosen = attempt
                    .rendezvous(&candidates, RENDEZVOUS_WINDOW)
                    .await
                    .map_err(|e| anyhow::anyhow!("punch: {e}"))?;
                let destination = chosen.ok_or_else(|| anyhow::anyhow!("punch: no endpoint"))?;
                attempt
                    .connect_enet(destination, crate::transport::ChannelConfig::default())
                    .await
                    .map_err(|e| anyhow::anyhow!("enet: {e}"))
            } => Some(outcome),
        }
    });

    let Some(punch_outcome) = punch_outcome else {
        debug!("UDP rendezvous cancelled");
        return;
    };
    match punch_outcome {
        Ok(channel) => {
            let adapter = crate::transport::enet_adapter::EnetAdapter::with_runtime(
                channel,
                Some(Arc::clone(&rt)),
            );
            lock_state(&state).heard = true;
            notify.notify_all();
            let (reader, writer) = adapter.split();
            contest.offer(TransportKind::Enet { reader, writer }, secret);
        }
        Err(e) => {
            debug!(error = %e, "UDP path failed");
        }
    }
    notify.notify_all();
}

fn local_udp_candidates(stream: &TcpStream, port: u16) -> Vec<std::net::SocketAddr> {
    if port == 0 {
        return Vec::new();
    }
    let Ok(local) = stream.local_addr() else {
        return Vec::new();
    };
    let std::net::IpAddr::V4(ip) = local.ip() else {
        return Vec::new();
    };
    let o = ip.octets();
    let forbidden = o[0] == 0
        || (224..=239).contains(&o[0])
        || o == [255, 255, 255, 255]
        || (o[0] == 127 && !local.ip().is_loopback());
    if forbidden && !local.ip().is_loopback() {
        return Vec::new();
    }
    if o == [255, 255, 255, 255] {
        return Vec::new();
    }
    vec![std::net::SocketAddr::new(local.ip(), port)]
}

fn relay_released(
    g: &RaceState,
    target: &RaceTarget,
    timings: &RaceTimings,
    direct_paths: usize,
    now: Instant,
) -> bool {
    let Some(t) = g.t_ms else {
        return false;
    };
    let no_direct = if target.is_acceptor {
        target.relay_only
    } else {
        direct_paths == 0
    };
    if no_direct {
        return true;
    }
    if target.prefer_direct {
        return now >= t + timings.relay_preferring_direct;
    }
    if g.heard {
        return now >= t + timings.relay_heard;
    }
    let s = g.s_ms.unwrap_or(t).max(t);
    now >= (s + timings.relay_after_s).min(t + timings.relay_after_t)
}

#[cfg(test)]
mod contest_tests {
    use super::*;

    #[tokio::test]
    async fn cancelled_pairing_closes_socket_without_relay_reply() {
        use tokio::io::AsyncReadExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let destination = listener.local_addr().unwrap().to_string();
        let done = Arc::new(AtomicBool::new(false));
        let cancel = done.clone();
        let worker = tokio::task::spawn_blocking(move || {
            pair_on_relay(
                &destination,
                &Ticket([0x5a; crate::relay::tcp::TICKET_LEN]),
                Duration::from_secs(30),
                &cancel,
                Duration::from_millis(10),
            )
        });
        tokio::time::timeout(Duration::from_secs(2), async {
            let (mut socket, _) = listener.accept().await.unwrap();
            let size = socket.read_u32().await.unwrap() as usize;
            assert!(size <= crate::relay::tcp::MAX_RELAY_RESPONSE_LEN);
            let mut hello = vec![0; size];
            socket.read_exact(&mut hello).await.unwrap();
            assert!(crate::relay::tcp::Hello::from_bytes(&hello).is_ok());
            done.store(true, AtomicOrdering::Release);
            assert_eq!(socket.read(&mut [0]).await.unwrap(), 0);
            assert!(worker.await.unwrap().is_err());
        })
        .await
        .expect("cancellation must reclaim the socket before the pairing deadline");
    }

    #[test]
    fn relay_respects_role_and_counts_from_t_when_s_came_first() {
        let timings = RaceTimings::for_tests();
        let s = Instant::now();
        let t = s + Duration::from_secs(1);
        let state = RaceState {
            s_ms: Some(s),
            t_ms: Some(t),
            ..RaceState::default()
        };
        let target = RaceTarget {
            is_acceptor: false,
            relay_only: false,
            own_rid: 1,
            prefer_direct: false,
        };
        let is_acceptor = RaceTarget {
            is_acceptor: true,
            ..target
        };
        assert!(!relay_released(&state, &is_acceptor, &timings, 0, t));
        let relay_exclusive = RaceTarget {
            relay_only: true,
            ..is_acceptor
        };
        assert!(relay_released(&state, &relay_exclusive, &timings, 0, t));
        assert!(!relay_released(&state, &target, &timings, 1, t));
        assert!(relay_released(&state, &target, &timings, 0, t));
        assert!(relay_released(
            &state,
            &target,
            &timings,
            1,
            t + timings.relay_after_s
        ));
    }

    #[test]
    fn path_failing_confirmation_does_not_close_contest() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let other = || TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let secret = || PeerSecret::new(b"test-secret".to_vec()).unwrap();
        let contest = Contest::new(
            Arc::new(|t: TransportKind, _, _| match t {
                TransportKind::Direct(_) => anyhow::bail!("handshake failed"),
                t => Ok(t.name()),
            }),
            Arc::default(),
            PathDelays::default(),
            RaceTimings::for_tests(),
        );
        assert!(!contest.offer(TransportKind::Direct(other()), secret()));
        assert!(!contest.done.load(AtomicOrdering::Acquire));
        assert!(contest.offer(
            TransportKind::Relay {
                reader: other(),
                writer: other()
            },
            secret()
        ));
        assert_eq!(*contest.winner.lock().unwrap(), Some("relay"));
    }
}
