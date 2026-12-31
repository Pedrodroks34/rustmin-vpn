use crate::backend::types::{
    Address, ControlSessionPhase, DaemonAvailability, DaemonSnapshot, Peer,
};
use crate::backend::wire::{Channel, ControlPhase, MemberState, PeerPolicy, Presence, Standing};
use crate::latency::PingFailure;
use crate::session::{Session, SessionState};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Of members that were seen. Above it, only the present ones are kept.
const MAX_NAMES: usize = 4096;
pub const MAX_EVENTS: usize = 200;
pub const MAX_SAMPLES: usize = 60;
pub const MAX_LATENCY_ROUNDS: usize = 30;
pub const LATENCY_FRESHNESS: Duration = Duration::from_secs(60);
pub const ONLINE_SAMPLE_STEP: Duration = Duration::from_secs(5);
/// A planned new login takes less than this, and is not worth an entry in the history.
pub const LOSS_GRACE: Duration = Duration::from_secs(5);
/// After a login, the list of networks can arrive after the session itself.
const LIST_GRACE: Duration = Duration::from_secs(3);
/// A login that a join has started shows its networks only after the join.
const KNOWN_LIST_GRACE: Duration = Duration::from_secs(40);
/// The service sends the age of a link. Smaller differences come from the way of the message.
const LINK_AGE_TOLERANCE: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PeerDisplayState {
    Offline,
    Unknown,
    NoChannel,
    Connecting,
    DirectTcp,
    DirectEnet,
    Relay,
    Reconnecting,
    Failed,
    Removed,
    /// The last attempt failed. The service tries again later.
    Retrying,
    /// The user closed the connection.
    Paused,
    /// Authenticated, over a route that this window does not know.
    Connected,
}

impl PeerDisplayState {
    pub const ALL: [Self; 13] = [
        Self::Offline,
        Self::Unknown,
        Self::NoChannel,
        Self::Connecting,
        Self::DirectTcp,
        Self::DirectEnet,
        Self::Relay,
        Self::Reconnecting,
        Self::Failed,
        Self::Removed,
        Self::Retrying,
        Self::Paused,
        Self::Connected,
    ];

    pub fn authenticated(self) -> bool {
        matches!(
            self,
            Self::DirectTcp | Self::DirectEnet | Self::Relay | Self::Connected
        )
    }

    pub fn online(self) -> bool {
        !matches!(self, Self::Offline | Self::Unknown)
    }

    pub fn index(self) -> i32 {
        self as i32
    }

    pub fn sort_priority(self) -> u8 {
        match self {
            Self::DirectTcp | Self::DirectEnet | Self::Relay | Self::Connected => 0,
            Self::NoChannel | Self::Paused => 1,
            Self::Connecting | Self::Reconnecting | Self::Retrying => 2,
            Self::Failed | Self::Removed | Self::Unknown => 3,
            Self::Offline => 4,
        }
    }
}

pub fn peer_display_state(peer: &Peer) -> PeerDisplayState {
    peer_state(peer, true)
}

/// `was_linked` says that this window has seen the peer connected.
pub fn peer_state(peer: &Peer, was_linked: bool) -> PeerDisplayState {
    use PeerDisplayState as State;
    if !peer.listed && peer.channel != Channel::Absent {
        return State::Removed;
    }
    let policy = &peer.policy;
    let waits = !policy.dialing && policy.failures > 0;
    match peer.channel {
        Channel::Authenticated => linked_state(peer),
        Channel::Negotiating => State::Connecting,
        // The service keeps the wish to connect while the other computer is away.
        Channel::Reconnecting | Channel::Failed if peer.presence == Presence::Offline => {
            State::Offline
        }
        Channel::Reconnecting if waits => State::Retrying,
        Channel::Failed if waits && policy.retry_in_ms.is_some() => State::Retrying,
        Channel::Reconnecting if was_linked => State::Reconnecting,
        Channel::Reconnecting => State::Connecting,
        Channel::Failed => State::Failed,
        Channel::Absent => match peer.presence {
            Presence::Online if policy.paused => State::Paused,
            Presence::Online => State::NoChannel,
            Presence::Offline => State::Offline,
            Presence::Unknown | Presence::Stale => State::Unknown,
        },
    }
}

fn linked_state(peer: &Peer) -> PeerDisplayState {
    match peer.transport.as_deref() {
        Some("TCP") => PeerDisplayState::DirectTcp,
        Some("ENET") => PeerDisplayState::DirectEnet,
        Some("relay") => PeerDisplayState::Relay,
        _ => PeerDisplayState::Connected,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VpnStatus {
    Loading,
    NoDaemon,
    Off,
    TurningOn,
    SigningIn,
    Online,
    Failed,
    NoNetwork,
}

impl VpnStatus {
    pub fn index(self) -> i32 {
        self as i32
    }
}

pub fn vpn_status_of(snap: &DaemonSnapshot) -> VpnStatus {
    match snap.availability {
        DaemonAvailability::Loading => return VpnStatus::Loading,
        DaemonAvailability::Ready => {}
        _ => return VpnStatus::NoDaemon,
    }
    if !snap.powered {
        return if snap.vpn.enabled {
            VpnStatus::TurningOn
        } else {
            VpnStatus::Off
        };
    }
    // After a loss the phase stays `Failed` until the next session, but the service says what it
    // is doing about it.
    if snap.phase != ControlSessionPhase::Connected {
        match snap.vpn.control {
            ControlPhase::Connecting => return VpnStatus::SigningIn,
            ControlPhase::Waiting | ControlPhase::Replaced => return VpnStatus::Failed,
            ControlPhase::Off | ControlPhase::Online => {}
        }
    }
    match snap.phase {
        ControlSessionPhase::Connected => VpnStatus::Online,
        ControlSessionPhase::Connecting => VpnStatus::SigningIn,
        ControlSessionPhase::Failed => VpnStatus::Failed,
        ControlSessionPhase::Disconnected if snap.networks.is_empty() => VpnStatus::NoNetwork,
        ControlSessionPhase::Disconnected => VpnStatus::TurningOn,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Measurement {
    pub rtt: Option<Duration>,
    pub timestamp: SystemTime,
    pub instant: Instant,
    pub failure: Option<PingFailure>,
}

/// One connection to a peer. A measurement belongs to it and ends with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    since: SystemTime,
    route: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventKind {
    VpnTurnedOn,
    VpnTurnedOff,
    ServerConnected,
    ServerLost,
    JoinedNetwork,
    LeftNetwork,
    DeletedNetwork,
    CreatedNetwork,
    PeerOnline,
    PeerOffline,
    ChannelEstablished,
    ChannelLost,
    TransportChanged,
    ConnectionFailed,
    OperationFailed,
    DaemonLost,
    DaemonBack,
    /// There was no session yet, so nothing was lost.
    ServerUnreachable,
    /// The interface went away while the user wants the VPN on.
    VpnInterrupted,
    /// The user closed the connection to a peer.
    PeerDisconnected,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Category {
    Connections,
    Networks,
    Errors,
    System,
}

impl EventKind {
    pub fn category(self) -> Category {
        match self {
            Self::PeerOnline
            | Self::PeerOffline
            | Self::ChannelEstablished
            | Self::ChannelLost
            | Self::PeerDisconnected
            | Self::TransportChanged => Category::Connections,
            Self::JoinedNetwork
            | Self::LeftNetwork
            | Self::DeletedNetwork
            | Self::CreatedNetwork => Category::Networks,
            Self::ConnectionFailed
            | Self::OperationFailed
            | Self::ServerLost
            | Self::ServerUnreachable
            | Self::VpnInterrupted
            | Self::DaemonLost => Category::Errors,
            Self::VpnTurnedOn | Self::VpnTurnedOff | Self::ServerConnected | Self::DaemonBack => {
                Category::System
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct ActivityEvent {
    pub timestamp: SystemTime,
    pub kind: EventKind,
    pub subject: String,
    pub detail: Option<String>,
    pub rid: Option<u64>,
    pub state: Option<PeerDisplayState>,
    /// The user asked for what this event is about. The service also dials by itself.
    pub asked: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct PeerView {
    pub rid: u64,
    pub name: String,
    pub known_name: bool,
    pub vip: Option<String>,
    pub state: PeerDisplayState,
    /// The server says so, or a link to the member works.
    pub online: bool,
    pub networks: Vec<String>,
    pub rx_rate: Option<f64>,
    pub tx_rate: Option<f64>,
    pub rx_total: Option<u64>,
    pub tx_total: Option<u64>,
    pub latency: Option<Measurement>,
    pub error: Option<String>,
    pub authenticated_since: Option<SystemTime>,
    pub raw_presence: String,
    pub raw_channel: String,
    pub raw_route: String,
    /// Round trip of the live link, measured by the daemon.
    pub rtt: Option<Duration>,
    pub policy: PeerPolicy,
    pub blocked: bool,
}

impl PeerView {
    /// A fresh ping, else the round trip that the service measures on the link itself.
    pub fn latency_now(&self, instant: Instant) -> Option<Duration> {
        self.latency
            .as_ref()
            .filter(|m| is_fresh(m, instant))
            .and_then(|m| m.rtt)
            .or(self.rtt)
    }
}

fn is_fresh(measurement: &Measurement, instant: Instant) -> bool {
    instant.saturating_duration_since(measurement.instant) < LATENCY_FRESHNESS
}

#[derive(Debug, Clone, PartialEq)]
pub struct NetworkView {
    pub name: String,
    pub nid: Option<String>,
    pub peers: Vec<u64>,
    pub online: usize,
    pub standing: Standing,
}

impl NetworkView {
    pub fn member(&self, rid: u64) -> Option<&MemberState> {
        self.standing.members.iter().find(|m| m.rid == rid)
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Metrics {
    pub online: usize,
    pub total: usize,
    pub networks: usize,
    pub median_latency: Option<Duration>,
    pub latency_samples: usize,
    pub rx_rate: Option<f64>,
    pub tx_rate: Option<f64>,
    pub direct: usize,
    pub relays: usize,
    /// All authenticated links, also those over a route that is not known.
    pub linked: usize,
    pub online_history: Vec<f64>,
    pub traffic_history: Vec<f64>,
    pub latency_history: Vec<f64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct View {
    pub session: Session,
    pub status: VpnStatus,
    pub powered: bool,
    /// The user wants the VPN on, even while the daemon cannot open the interface.
    pub wanted: bool,
    pub transport_control: bool,
    pub own_name: Option<String>,
    pub vip: Option<String>,
    pub own_rid: Option<u64>,
    pub broker_rtt: Option<Duration>,
    pub networks: Vec<NetworkView>,
    /// There is a session, and its list of networks has arrived. Else the last known one is shown.
    pub networks_live: bool,
    /// The service has said which networks there are, now or earlier.
    pub networks_known: bool,
    /// Members with a link that works, in no network that this window knows.
    pub unlisted: Vec<u64>,
    pub peers: BTreeMap<u64, PeerView>,
    pub metrics: Metrics,
}

impl View {
    pub fn peer(&self, rid: u64) -> Option<&PeerView> {
        self.peers.get(&rid)
    }
}

type CountersByPeer = HashMap<u64, (u64, u64)>;

/// What the history already says about the connection to the server.
#[derive(Debug, Default)]
struct ServerMemory {
    connected: bool,
    lost_at: Option<Instant>,
    loss_recorded: bool,
}

#[derive(Default)]
pub struct Presenter {
    /// Networks with a delete or create request on the way.
    pub deleting: BTreeSet<String>,
    pub creating: BTreeSet<String>,
    previous_counters: Option<(Instant, CountersByPeer)>,
    rates: HashMap<u64, (f64, f64)>,
    online_history: VecDeque<f64>,
    last_online_sample: Option<Instant>,
    traffic_history: VecDeque<f64>,
    latency_history: VecDeque<f64>,
    events: VecDeque<ActivityEvent>,
    last_states: HashMap<u64, PeerDisplayState>,
    networks: Option<BTreeSet<String>>,
    daemon_answers: Option<bool>,
    powered: Option<bool>,
    /// The service has just started again and has not opened the interface yet.
    starting_again: bool,
    server: ServerMemory,
    was_online: bool,
    live_since: Option<Instant>,
    list_seen: bool,
    silent_polls: u32,
    links: HashMap<u64, Link>,
    /// How old the service said that each link is, in milliseconds. A link only gets older.
    link_ages: HashMap<u64, u64>,
    was_linked: HashSet<u64>,
    /// Links that ended while there was no session.
    ended_links: HashSet<u64>,
    /// The last answer said which links there were, so a link that is not among them is new.
    links_known: bool,
    /// Peers that the user asked to connect, until the first result.
    asked: HashSet<u64>,
    failure_recorded: HashSet<u64>,
    latencies: HashMap<u64, Measurement>,
    last_networks: Vec<NetworkView>,
    last_peers: BTreeMap<u64, PeerView>,
    names: HashMap<u64, String>,
    /// The number of the last event. It never goes back.
    pub generation: u64,
}

fn display_name(peer: &Peer, cache: &HashMap<u64, String>) -> (String, bool) {
    match peer.name.as_deref().filter(|n| !n.trim().is_empty()) {
        Some(name) => (name.to_string(), true),
        None => match cache.get(&peer.rid) {
            Some(name) => (name.clone(), true),
            None => (format!("#{}", peer.rid), false),
        },
    }
}

fn push_bounded<T>(queue: &mut VecDeque<T>, value: T, limit: usize) {
    queue.push_back(value);
    while queue.len() > limit {
        queue.pop_front();
    }
}

pub fn median(values: &mut [Duration]) -> Option<Duration> {
    if values.is_empty() {
        return None;
    }
    values.sort();
    let mid = values.len() / 2;
    Some(if values.len().is_multiple_of(2) {
        (values[mid - 1] + values[mid]) / 2
    } else {
        values[mid]
    })
}

impl Presenter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn events(&self) -> impl DoubleEndedIterator<Item = &ActivityEvent> {
        self.events.iter()
    }

    pub fn event_count(&self) -> usize {
        self.events.len()
    }

    /// Events after the one with the number `generation`, the oldest first.
    pub fn events_since(&self, generation: u64) -> impl DoubleEndedIterator<Item = &ActivityEvent> {
        let new = self.generation.saturating_sub(generation);
        let new = usize::try_from(new).unwrap_or(usize::MAX);
        self.events
            .iter()
            .skip(self.events.len().saturating_sub(new))
    }

    /// Another socket is another service. Only the history stays.
    pub fn forget_service(&mut self) {
        *self = Self {
            events: std::mem::take(&mut self.events),
            generation: self.generation,
            ..Self::default()
        };
    }

    pub fn connect_requested(&mut self, rid: u64) {
        self.asked.insert(rid);
        self.failure_recorded.remove(&rid);
    }

    /// The service refused a request to connect. The state of the peer can say the same later.
    pub fn connect_refused(&mut self, rid: u64, name: &str, reason: String, now: SystemTime) {
        self.asked.remove(&rid);
        if self.failure_recorded.insert(rid) {
            self.record(ActivityEvent {
                timestamp: now,
                kind: EventKind::ConnectionFailed,
                subject: name.to_string(),
                detail: Some(reason),
                rid: Some(rid),
                state: None,
                asked: true,
            });
        }
    }

    /// One slow or damaged answer says nothing about the service. The second one in a row counts.
    pub fn accepts(&mut self, snap: &DaemonSnapshot) -> bool {
        if !matches!(
            snap.availability,
            DaemonAvailability::Unavailable | DaemonAvailability::Error
        ) {
            self.silent_polls = 0;
            return true;
        }
        self.silent_polls = self.silent_polls.saturating_add(1);
        self.silent_polls > 1 || self.daemon_answers != Some(true)
    }

    pub fn record(&mut self, event: ActivityEvent) {
        push_bounded(&mut self.events, event, MAX_EVENTS);
        self.generation += 1;
    }

    pub fn record_latency(&mut self, rid: u64, measurement: Measurement) {
        self.latencies.insert(rid, measurement);
    }

    pub fn link(&self, rid: u64) -> Option<&Link> {
        self.links.get(&rid)
    }

    pub fn latency(&self, rid: u64) -> Option<&Measurement> {
        self.latencies.get(&rid)
    }

    pub fn close_latency_round(&mut self, instant: Instant) {
        let mut fresh: Vec<Duration> = self
            .last_peers
            .values()
            .filter(|p| p.state.authenticated())
            .filter_map(|p| match self.latencies.get(&p.rid) {
                Some(m) if is_fresh(m, instant) => m.rtt.or(p.rtt),
                _ => p.rtt,
            })
            .collect();
        if let Some(m) = median(&mut fresh) {
            push_bounded(
                &mut self.latency_history,
                m.as_secs_f64() * 1000.0,
                MAX_LATENCY_ROUNDS,
            );
        }
    }

    pub fn apply(&mut self, snap: &DaemonSnapshot, now: SystemTime, instant: Instant) -> View {
        self.receive(snap, now, instant);
        self.view(snap, instant)
    }

    /// Takes in one answer of the service: rates, history and events. Once for each answer.
    pub fn receive(&mut self, snap: &DaemonSnapshot, now: SystemTime, instant: Instant) {
        let status = vpn_status_of(snap);
        self.session_events(status, snap, now, instant);
        for peer in &snap.peers {
            if let Some(name) = peer.name.as_ref().filter(|n| !n.trim().is_empty()) {
                self.names.insert(peer.rid, name.clone());
            }
        }
        self.receive_counters(snap, instant);
        self.receive_links(snap, now);
        if status != VpnStatus::Online || self.list_is_late(snap, instant) {
            self.follow_links(status, snap, now);
            return;
        }
        let peers = self.peer_views(snap);
        let networks = network_views(snap, &peers);
        self.peer_events(&peers, now);
        self.network_events(&networks, now);

        let (rx, tx) = total_rates(&peers);
        if let (Some(rx), Some(tx)) = (rx, tx) {
            push_bounded(&mut self.traffic_history, rx + tx, MAX_SAMPLES);
        }
        if self
            .last_online_sample
            .is_none_or(|u| instant.saturating_duration_since(u) >= ONLINE_SAMPLE_STEP)
        {
            self.last_online_sample = Some(instant);
            let (online, _) = members_online(&networks, &peers);
            push_bounded(&mut self.online_history, online as f64, MAX_SAMPLES);
        }
        self.last_networks = networks;
        self.last_peers = peers;
        if self.names.len() > MAX_NAMES {
            let known = &self.last_peers;
            self.names.retain(|rid, _| known.contains_key(rid));
        }
    }

    fn receive_counters(&mut self, snap: &DaemonSnapshot, instant: Instant) {
        let counters: CountersByPeer = snap
            .peers
            .iter()
            .filter_map(|p| Some((p.rid, (p.rx_bytes?, p.tx_bytes?))))
            .collect();
        if let Some((before, previous)) = &self.previous_counters {
            let dt = instant.saturating_duration_since(*before).as_secs_f64();
            if dt < 0.2 {
                return;
            }
            self.rates = counters
                .iter()
                .filter_map(|(rid, (rx, tx))| {
                    let (rx0, tx0) = previous.get(rid)?;
                    let received = rx.checked_sub(*rx0)? as f64 / dt;
                    let sent = tx.checked_sub(*tx0)? as f64 / dt;
                    Some((*rid, (received, sent)))
                })
                .collect();
        }
        self.previous_counters = Some((instant, counters));
    }

    fn receive_links(&mut self, snap: &DaemonSnapshot, now: SystemTime) {
        let mut linked = HashMap::new();
        let mut ages = HashMap::new();
        for peer in &snap.peers {
            if peer.channel != Channel::Authenticated {
                continue;
            }
            let seen = self.links.get(&peer.rid).map(|link| link.since);
            let since = match peer.connected_ms {
                Some(age) => {
                    let start = now
                        .checked_sub(Duration::from_millis(age))
                        .unwrap_or(UNIX_EPOCH);
                    ages.insert(peer.rid, age);
                    let last = self.link_ages.get(&peer.rid);
                    let younger = last.is_some_and(|last| age < *last);
                    seen.filter(|seen| !younger && distance(*seen, start) < LINK_AGE_TOLERANCE)
                        .unwrap_or(start)
                }
                None => seen.unwrap_or(now),
            };
            let route = peer.transport.clone();
            linked.insert(peer.rid, Link { since, route });
            self.was_linked.insert(peer.rid);
            self.asked.remove(&peer.rid);
            self.failure_recorded.remove(&peer.rid);
        }
        self.link_ages = ages;
        let before = std::mem::replace(&mut self.links, linked);
        self.latencies.retain(|rid, _| {
            self.links.contains_key(rid) && self.links.get(rid) == before.get(rid)
        });
        if !snap.powered {
            self.was_linked.clear();
            self.ended_links.clear();
            self.asked.clear();
            self.failure_recorded.clear();
        }
    }

    fn peer_view(&self, peer: &Peer, state: PeerDisplayState, networks: Vec<String>) -> PeerView {
        let (name, known_name) = display_name(peer, &self.names);
        let linked = state.authenticated();
        let rate = self.rates.get(&peer.rid).filter(|_| linked);
        PeerView {
            rid: peer.rid,
            name,
            known_name,
            vip: peer.vip.clone(),
            state,
            online: linked || (state.online() && peer.presence == Presence::Online),
            networks,
            rx_rate: rate.map(|t| t.0),
            tx_rate: rate.map(|t| t.1),
            rx_total: peer.rx_bytes,
            tx_total: peer.tx_bytes,
            latency: self.latencies.get(&peer.rid).cloned().filter(|_| linked),
            // The service keeps the error of the last own attempt, also when the other side made
            // the link that works now.
            error: peer.error.clone().filter(|_| !linked),
            authenticated_since: self
                .links
                .get(&peer.rid)
                .map(|link| link.since)
                .filter(|_| linked),
            raw_presence: format!("{:?}", peer.presence).to_lowercase(),
            raw_channel: format!("{:?}", peer.channel).to_lowercase(),
            raw_route: peer.transport.clone().unwrap_or_default(),
            rtt: peer.rtt_us.map(Duration::from_micros).filter(|_| linked),
            policy: peer.policy.clone(),
            blocked: peer.blocked,
        }
    }

    fn peer_views(&self, snap: &DaemonSnapshot) -> BTreeMap<u64, PeerView> {
        let mut networks: HashMap<u64, Vec<String>> = HashMap::new();
        for network in &snap.networks {
            for rid in &network.peers {
                networks.entry(*rid).or_default().push(network.name.clone());
            }
        }
        snap.peers
            .iter()
            .filter(|p| Some(p.rid) != snap.own_rid)
            .map(|p| {
                let state = peer_state(p, self.was_linked.contains(&p.rid));
                let networks = networks.remove(&p.rid).unwrap_or_default();
                (p.rid, self.peer_view(p, state, networks))
            })
            .collect()
    }

    /// The last known peers without a session. A link that still works is shown as it is: the
    /// service keeps it for some time while the server is away.
    fn remembered_peers(&self, snap: &DaemonSnapshot) -> BTreeMap<u64, PeerView> {
        let links: HashMap<u64, &Peer> = snap
            .peers
            .iter()
            .filter(|p| p.channel == Channel::Authenticated)
            .map(|p| (p.rid, p))
            .collect();
        // A window that was opened since the server went away knows only the links.
        let unknown = links
            .values()
            .filter(|p| Some(p.rid) != snap.own_rid && !self.last_peers.contains_key(&p.rid))
            .map(|p| (p.rid, self.peer_view(p, linked_state(p), Vec::new())));
        self.last_peers
            .values()
            .map(|known| {
                let view = match links.get(&known.rid) {
                    Some(peer) => self.peer_view(peer, linked_state(peer), known.networks.clone()),
                    None => PeerView {
                        state: PeerDisplayState::Unknown,
                        online: false,
                        rx_rate: None,
                        tx_rate: None,
                        latency: None,
                        rtt: None,
                        error: None,
                        authenticated_since: None,
                        raw_presence: "—".into(),
                        raw_channel: "—".into(),
                        raw_route: String::new(),
                        ..known.clone()
                    },
                };
                (known.rid, view)
            })
            .chain(unknown)
            .collect()
    }

    /// Builds what the window shows. It changes nothing, so it can run at any time.
    pub fn view(&self, snap: &DaemonSnapshot, instant: Instant) -> View {
        let status = vpn_status_of(snap);
        let live = status == VpnStatus::Online && !self.list_is_late(snap, instant);
        let (networks, peers) = if live {
            let peers = self.peer_views(snap);
            (network_views(snap, &peers), peers)
        } else if matches!(status, VpnStatus::Loading | VpnStatus::NoNetwork) {
            (Vec::new(), BTreeMap::new())
        } else {
            let networks = self
                .last_networks
                .iter()
                .map(|r| NetworkView {
                    online: 0,
                    ..r.clone()
                })
                .collect();
            (networks, self.remembered_peers(snap))
        };
        let vip = match &snap.vip {
            Address::Known { ip, .. } if !ip.is_empty() => Some(ip.clone()),
            _ => None,
        };
        let session = Session {
            state: SessionState::of(snap, self.was_online),
            reason: snap.failure.clone().or_else(|| snap.vpn.error.clone()),
            powered: snap.powered,
            wanted: snap.powered || snap.vpn.enabled,
            vip: vip.clone(),
        };
        let listed: HashSet<u64> = networks
            .iter()
            .flat_map(|n| n.peers.iter().copied())
            .collect();
        let unlisted = peers
            .values()
            .filter(|p| p.state.authenticated() && !listed.contains(&p.rid))
            .map(|p| p.rid)
            .collect();
        let metrics = self.metrics(&networks, &peers, live, instant);
        View {
            status,
            powered: session.powered,
            wanted: session.wanted,
            session,
            transport_control: snap.transport_control,
            own_name: snap.own_name.clone(),
            vip,
            own_rid: snap.own_rid,
            broker_rtt: snap
                .rtt_broker_us
                .filter(|_| live)
                .map(Duration::from_micros),
            networks,
            networks_live: live,
            networks_known: live || status == VpnStatus::NoNetwork,
            unlisted,
            peers,
            metrics,
        }
    }

    fn metrics(
        &self,
        networks: &[NetworkView],
        peers: &BTreeMap<u64, PeerView>,
        live: bool,
        instant: Instant,
    ) -> Metrics {
        let count = |wanted: &[PeerDisplayState]| {
            peers.values().filter(|p| wanted.contains(&p.state)).count()
        };
        let mut latencies: Vec<Duration> = peers
            .values()
            .filter_map(|p| p.latency_now(instant))
            .collect();
        let (online, total) = members_online(networks, peers);
        let (rx_rate, tx_rate) = total_rates(peers);
        Metrics {
            online,
            total,
            networks: networks.len(),
            latency_samples: latencies.len(),
            median_latency: median(&mut latencies).filter(|_| live),
            rx_rate: rx_rate.filter(|_| live),
            tx_rate: tx_rate.filter(|_| live),
            direct: count(&[PeerDisplayState::DirectTcp, PeerDisplayState::DirectEnet]),
            relays: count(&[PeerDisplayState::Relay]),
            linked: peers.values().filter(|p| p.state.authenticated()).count(),
            online_history: self.online_history.iter().copied().collect(),
            traffic_history: self.traffic_history.iter().copied().collect(),
            latency_history: self.latency_history.iter().copied().collect(),
        }
    }

    /// An empty list just after a login is not a statement about the networks yet.
    fn list_is_late(&self, snap: &DaemonSnapshot, instant: Instant) -> bool {
        // Only members of a network have a link, so with one there is a network too.
        let expected = self.networks.as_ref().is_some_and(|n| !n.is_empty())
            || snap
                .peers
                .iter()
                .any(|p| p.channel == Channel::Authenticated);
        let grace = if expected {
            KNOWN_LIST_GRACE
        } else {
            LIST_GRACE
        };
        snap.networks.is_empty()
            && !self.list_seen
            && self
                .live_since
                .is_some_and(|since| instant.saturating_duration_since(since) < grace)
    }

    fn event(
        &mut self,
        timestamp: SystemTime,
        kind: EventKind,
        subject: String,
        detail: Option<String>,
        rid: Option<u64>,
    ) {
        self.record(ActivityEvent {
            timestamp,
            kind,
            subject,
            detail,
            rid,
            state: None,
            asked: false,
        });
    }

    fn peer_event(
        &mut self,
        timestamp: SystemTime,
        kind: EventKind,
        peer: &PeerView,
        detail: Option<String>,
    ) {
        self.record(ActivityEvent {
            timestamp,
            kind,
            subject: peer.name.clone(),
            detail,
            rid: Some(peer.rid),
            state: Some(peer.state),
            asked: false,
        });
    }

    fn session_events(
        &mut self,
        status: VpnStatus,
        snap: &DaemonSnapshot,
        now: SystemTime,
        instant: Instant,
    ) {
        if status == VpnStatus::Loading {
            return;
        }
        let plain = |presenter: &mut Self, kind, reason| {
            presenter.event(now, kind, String::new(), reason, None);
        };
        if status != VpnStatus::Online {
            self.live_since = None;
            self.list_seen = false;
        }
        let answered = self.daemon_answers;
        self.daemon_answers = Some(status != VpnStatus::NoDaemon);
        if status == VpnStatus::NoDaemon {
            if answered == Some(true) {
                plain(self, EventKind::DaemonLost, snap.failure.clone());
            }
            return;
        }
        let back = answered == Some(false);
        if back {
            plain(self, EventKind::DaemonBack, None);
        }

        let wanted = snap.powered || snap.vpn.enabled;
        let opening = wanted && !snap.powered && snap.vpn.error.is_none();
        self.starting_again = opening && (back || self.starting_again);
        match self.powered {
            Some(false) if snap.powered => plain(self, EventKind::VpnTurnedOn, None),
            Some(true) if !wanted => plain(self, EventKind::VpnTurnedOff, None),
            Some(true) if !snap.powered && !self.starting_again => {
                plain(self, EventKind::VpnInterrupted, snap.vpn.error.clone());
            }
            _ => {}
        }
        self.powered = Some(if back || self.starting_again {
            wanted
        } else {
            snap.powered
        });

        if !snap.powered {
            self.server = ServerMemory::default();
            self.was_online = false;
            return;
        }
        match status {
            VpnStatus::Online => {
                if !self.server.connected && answered.is_some() {
                    plain(self, EventKind::ServerConnected, None);
                }
                self.server = ServerMemory {
                    connected: true,
                    ..Default::default()
                };
                self.was_online = true;
                self.live_since.get_or_insert(instant);
            }
            VpnStatus::NoNetwork => self.server = ServerMemory::default(),
            _ if self.server.loss_recorded => {}
            _ => {
                let lost_at = *self.server.lost_at.get_or_insert(instant);
                let failed = status == VpnStatus::Failed;
                let lasting = instant.saturating_duration_since(lost_at) >= LOSS_GRACE;
                if self.server.connected && (failed || lasting) {
                    plain(self, EventKind::ServerLost, snap.vpn.error.clone());
                } else if failed {
                    plain(self, EventKind::ServerUnreachable, snap.vpn.error.clone());
                } else {
                    return;
                }
                self.server.connected = false;
                self.server.loss_recorded = true;
            }
        }
    }

    /// Without the lists of the server only the links are certain. The history says when one of
    /// them ends or works again.
    fn follow_links(&mut self, status: VpnStatus, snap: &DaemonSnapshot, now: SystemTime) {
        let before = std::mem::take(&mut self.last_states);
        let links_known = std::mem::take(&mut self.links_known);
        if !snap.powered || matches!(status, VpnStatus::NoDaemon | VpnStatus::NoNetwork) {
            return;
        }
        self.links_known = true;
        let peers = self.remembered_peers(snap);
        for (rid, state) in before.iter().filter(|(_, state)| state.authenticated()) {
            match peers.get(rid).filter(|peer| peer.state.authenticated()) {
                Some(peer) => {
                    if peer.state != *state {
                        self.peer_event(now, EventKind::TransportChanged, peer, None);
                    }
                    self.last_states.insert(*rid, peer.state);
                }
                None => {
                    let closed = snap.peers.iter().any(|p| p.rid == *rid && p.policy.paused);
                    let kind = if closed {
                        EventKind::PeerDisconnected
                    } else {
                        EventKind::ChannelLost
                    };
                    let name = self.names.get(rid).cloned();
                    let name = name.unwrap_or_else(|| format!("#{rid}"));
                    self.event(now, kind, name, None, Some(*rid));
                    self.ended_links.insert(*rid);
                }
            }
        }
        for peer in peers.values().filter(|peer| peer.state.authenticated()) {
            if self.last_states.contains_key(&peer.rid) {
                continue;
            }
            if self.ended_links.remove(&peer.rid) || links_known {
                self.peer_event(now, EventKind::ChannelEstablished, peer, None);
            }
            self.last_states.insert(peer.rid, peer.state);
        }
    }

    fn peer_events(&mut self, peers: &BTreeMap<u64, PeerView>, now: SystemTime) {
        let first = self.last_states.is_empty() && self.networks.is_none();
        self.links_known = true;
        let previous_values = std::mem::take(&mut self.last_states);
        let ended = std::mem::take(&mut self.ended_links);
        for (rid, peer) in peers {
            self.last_states.insert(*rid, peer.state);
            if peer.state == PeerDisplayState::Offline {
                self.failure_recorded.remove(rid);
                self.asked.remove(rid);
            }
            if first {
                continue;
            }
            let before = previous_values
                .get(rid)
                .copied()
                .or_else(|| ended.contains(rid).then_some(PeerDisplayState::NoChannel));
            let Some(before) = before else {
                continue;
            };
            if before == peer.state {
                continue;
            }
            match (before.authenticated(), peer.state.authenticated()) {
                (false, true) => self.peer_event(now, EventKind::ChannelEstablished, peer, None),
                (true, true) => self.peer_event(now, EventKind::TransportChanged, peer, None),
                (true, false) if peer.policy.paused => {
                    self.peer_event(now, EventKind::PeerDisconnected, peer, None);
                }
                (true, false) => self.peer_event(now, EventKind::ChannelLost, peer, None),
                (false, false) => {}
            }
            let failed = matches!(
                peer.state,
                PeerDisplayState::Failed | PeerDisplayState::Retrying
            );
            if failed && self.failure_recorded.insert(*rid) {
                let asked = self.asked.remove(rid);
                self.record(ActivityEvent {
                    timestamp: now,
                    kind: EventKind::ConnectionFailed,
                    subject: peer.name.clone(),
                    detail: peer.error.clone(),
                    rid: Some(*rid),
                    state: Some(peer.state),
                    asked,
                });
            }
            match (before.online(), peer.state.online()) {
                (false, true) => self.peer_event(now, EventKind::PeerOnline, peer, None),
                (true, false) => self.peer_event(now, EventKind::PeerOffline, peer, None),
                _ => {}
            }
        }
    }

    fn network_events(&mut self, networks: &[NetworkView], now: SystemTime) {
        self.list_seen = true;
        let current_names: BTreeSet<String> = networks.iter().map(|r| r.name.clone()).collect();
        let Some(before) = self.networks.replace(current_names.clone()) else {
            return;
        };
        for added in current_names.difference(&before) {
            let kind = if self.creating.remove(added) {
                EventKind::CreatedNetwork
            } else {
                EventKind::JoinedNetwork
            };
            self.event(now, kind, added.clone(), None, None);
        }
        for removed_name in before.difference(&current_names) {
            let kind = if self.deleting.remove(removed_name) {
                EventKind::DeletedNetwork
            } else {
                EventKind::LeftNetwork
            };
            self.event(now, kind, removed_name.clone(), None, None);
        }
    }
}

fn distance(a: SystemTime, b: SystemTime) -> Duration {
    a.duration_since(b).unwrap_or_else(|e| e.duration())
}

fn network_views(snap: &DaemonSnapshot, peers: &BTreeMap<u64, PeerView>) -> Vec<NetworkView> {
    snap.networks
        .iter()
        .map(|r| {
            let members: Vec<u64> = r
                .peers
                .iter()
                .copied()
                .filter(|rid| Some(*rid) != snap.own_rid)
                .collect();
            let online = members
                .iter()
                .filter(|rid| peers.get(*rid).is_some_and(|p| p.online))
                .count();
            NetworkView {
                name: r.name.clone(),
                nid: r.nid.clone(),
                peers: members,
                online,
                standing: r.standing.clone(),
            }
        })
        .collect()
}

/// Online and all members. A member of two networks counts once.
fn members_online(networks: &[NetworkView], peers: &BTreeMap<u64, PeerView>) -> (usize, usize) {
    let members: BTreeSet<u64> = networks
        .iter()
        .flat_map(|r| r.peers.iter().copied())
        .collect();
    let online = members
        .iter()
        .filter(|rid| peers.get(*rid).is_some_and(|p| p.online))
        .count();
    (online, members.len())
}

fn total_rates(peers: &BTreeMap<u64, PeerView>) -> (Option<f64>, Option<f64>) {
    let sum = |rate: fn(&PeerView) -> Option<f64>| {
        peers
            .values()
            .filter_map(rate)
            .fold(None, |total, rate| Some(total.unwrap_or(0.0) + rate))
    };
    (sum(|p| p.rx_rate), sum(|p| p.tx_rate))
}
