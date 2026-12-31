//! What the window shows for each state of the service, without a window.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant, SystemTime};

use rustmin_gui::backend::types::{
    ControlSessionPhase, DaemonAvailability, DaemonSnapshot, Network, Peer,
};
use rustmin_gui::backend::wire::{
    Channel, ControlPhase, MemberRole, Presence, Standing, TransportMode,
};
use rustmin_gui::outcome::NetworkCommand;
use rustmin_gui::preferences::Language;
use rustmin_gui::presenter::{
    ActivityEvent, EventKind, Measurement, PeerDisplayState, Presenter, View,
};
use rustmin_gui::rows::{
    self, Cursor, EmptyList, ListOptions, PeerCommand, PendingCommands, Row, RowKind,
};
use rustmin_gui::session::{Action, SessionState, Tone};
use rustmin_gui::{graph, labels, notifications};

fn peer(rid: u64, presence: Presence, channel: Channel) -> Peer {
    let mut peer = Peer::minimal(rid);
    peer.name = Some(format!("peer-{rid:03}"));
    peer.vip = Some(format!("192.0.2.{}", rid % 250));
    peer.listed = true;
    peer.presence = presence;
    peer.channel = channel;
    peer
}

fn linked(rid: u64, route: &str) -> Peer {
    let mut peer = peer(rid, Presence::Online, Channel::Authenticated);
    peer.transport = Some(route.to_string());
    peer
}

fn network(name: &str, peers: &[u64]) -> Network {
    Network {
        id: None,
        nid: Some(format!("{name}-nid")),
        name: name.into(),
        owned: false,
        peers: peers.to_vec(),
        standing: Default::default(),
    }
}

fn online(peers: Vec<Peer>, networks: Vec<Network>) -> DaemonSnapshot {
    let mut snap = DaemonSnapshot::loading();
    snap.availability = DaemonAvailability::Ready;
    snap.phase = ControlSessionPhase::Connected;
    snap.powered = true;
    snap.vpn.enabled = true;
    snap.vpn.control = ControlPhase::Online;
    snap.peers = peers;
    snap.networks = networks;
    snap.own_rid = Some(1);
    snap.transport_control = true;
    snap
}

fn without_session(control: ControlPhase) -> DaemonSnapshot {
    let mut snap = online(Vec::new(), Vec::new());
    snap.phase = ControlSessionPhase::Disconnected;
    snap.vpn.control = control;
    snap
}

/// A window that follows the service with one answer each second.
struct Window {
    presenter: Presenter,
    now: Instant,
    clock: SystemTime,
}

impl Window {
    fn new() -> Self {
        Self {
            presenter: Presenter::new(),
            now: Instant::now(),
            clock: SystemTime::now(),
        }
    }

    fn see(&mut self, snap: &DaemonSnapshot) -> View {
        self.now += Duration::from_secs(1);
        self.clock += Duration::from_secs(1);
        self.presenter.apply(snap, self.clock, self.now)
    }

    fn kinds_since(&self, generation: u64) -> Vec<EventKind> {
        self.presenter
            .events_since(generation)
            .map(|event| event.kind)
            .collect()
    }
}

struct List {
    expanded: HashMap<String, bool>,
    expanded_in_results: HashMap<String, bool>,
    pending: PendingCommands,
    search: String,
    connected_only: bool,
    show_offline: bool,
    selected: Option<u64>,
}

impl List {
    fn new() -> Self {
        Self {
            expanded: HashMap::new(),
            expanded_in_results: HashMap::new(),
            pending: PendingCommands::default(),
            search: String::new(),
            connected_only: false,
            show_offline: true,
            selected: None,
        }
    }

    fn rows(&self, view: &View) -> Vec<Row> {
        rows::build(
            view,
            &ListOptions {
                language: Language::En,
                compact: false,
                search: &self.search,
                connected_only: self.connected_only,
                show_offline: self.show_offline,
                expanded: &self.expanded,
                expanded_in_results: &self.expanded_in_results,
                selected: self.selected,
                pending: &self.pending,
                instant: Instant::now(),
            },
        )
    }
}

fn names(rows: &[Row]) -> Vec<&str> {
    rows.iter()
        .map(|row| match row.kind {
            RowKind::Network => row.network.as_str(),
            _ => row.name.as_str(),
        })
        .collect()
}

#[test]
fn a_member_in_the_list_is_not_shown_as_connected() {
    let mut window = Window::new();
    let view = window.see(&online(
        vec![
            peer(2, Presence::Online, Channel::Absent),
            peer(3, Presence::Online, Channel::Negotiating),
            linked(4, "TCP"),
            linked(5, "relay"),
            linked(6, "a route of a newer service"),
        ],
        vec![network("home", &[2, 3, 4, 5, 6])],
    ));
    let list = List::new().rows(&view);
    let label = |rid| {
        let row = list.iter().find(|row| row.rid == Some(rid)).unwrap();
        (
            row.label.as_str(),
            row.actions.disconnect,
            row.actions.measure,
        )
    };
    assert_eq!(label(2), ("Not connected", false, false));
    assert_eq!(label(3).0, "Connecting");
    assert_eq!(label(4).0, "Direct TCP");
    assert_eq!(label(5).0, "Relay");
    assert_eq!(label(6).0, "Connected", "no route is made up");
    assert_eq!(view.metrics.linked, 3);
    assert_eq!((view.metrics.direct, view.metrics.relays), (1, 1));
}

#[test]
fn every_action_of_a_member_is_possible_in_its_state() {
    let mut window = Window::new();
    let mut paused = peer(3, Presence::Online, Channel::Absent);
    paused.policy.paused = true;
    let mut waiting = peer(4, Presence::Online, Channel::Failed);
    waiting.policy.failures = 2;
    waiting.policy.retry_in_ms = Some(4_000);
    let mut snap = online(
        vec![
            peer(2, Presence::Online, Channel::Absent),
            paused,
            waiting,
            peer(5, Presence::Online, Channel::Negotiating),
            peer(6, Presence::Offline, Channel::Absent),
            linked(7, "ENET"),
        ],
        vec![network("home", &[2, 3, 4, 5, 6, 7])],
    );
    let actions = |view: &View, rid| {
        let actions = rows::peer_actions(view, view.peer(rid).unwrap());
        (actions.connect, actions.disconnect)
    };
    let view = window.see(&snap);
    assert_eq!(view.peer(3).unwrap().state, PeerDisplayState::Paused);
    assert_eq!(view.peer(4).unwrap().state, PeerDisplayState::Retrying);
    assert_eq!(actions(&view, 2), (true, false));
    assert_eq!(actions(&view, 3), (true, false));
    assert_eq!(actions(&view, 4), (true, true));
    assert_eq!(actions(&view, 5), (false, true));
    assert_eq!(actions(&view, 6), (false, false));
    assert_eq!(actions(&view, 7), (false, true));

    // The server goes away. Only the link that still works has an action.
    snap.phase = ControlSessionPhase::Failed;
    snap.vpn.control = ControlPhase::Waiting;
    snap.networks.clear();
    snap.peers = vec![linked(7, "ENET")];
    let view = window.see(&snap);
    assert!(!view.networks_live);
    for rid in 2..7 {
        assert_eq!(actions(&view, rid), (false, false), "{rid}");
        assert!(!rows::peer_actions(&view, view.peer(rid).unwrap()).choose_transport);
    }
    assert_eq!(actions(&view, 7), (false, true));
    let list = List::new().rows(&view);
    let label = |rid| &list.iter().find(|row| row.rid == Some(rid)).unwrap().label;
    assert_eq!(label(2), "No data");
    assert_eq!(label(7), "Direct ENET");
}

#[test]
fn the_list_is_sorted_filtered_and_explains_what_it_hides() {
    let mut window = Window::new();
    let snap = online(
        vec![
            peer(2, Presence::Offline, Channel::Absent),
            peer(3, Presence::Online, Channel::Absent),
            linked(4, "TCP"),
            peer(5, Presence::Offline, Channel::Absent),
        ],
        vec![
            network("home", &[2, 3, 4, 5]),
            network("work", &[3]),
            network("empty", &[]),
        ],
    );
    let view = window.see(&snap);
    let mut list = List::new();
    assert_eq!(
        names(&list.rows(&view))[..5],
        ["home", "peer-004", "peer-003", "peer-002", "peer-005"]
    );
    assert_eq!(list.rows(&view)[0].count_label, "2 of 4 online");

    list.show_offline = false;
    let rows = list.rows(&view);
    assert_eq!(
        names(&rows)[..4],
        ["home", "peer-004", "peer-003", "+ 2 offline (show)"]
    );
    assert_eq!(rows[3].kind, RowKind::ShowOffline);
    assert_eq!(rows.last().unwrap().kind, RowKind::Note);

    list.connected_only = true;
    assert_eq!(names(&list.rows(&view)), ["home", "peer-004"]);
    list.connected_only = false;
    list.search = " PEER-003 ".into();
    assert_eq!(
        names(&list.rows(&view)),
        ["home", "peer-003", "work", "peer-003"]
    );
    list.search = "192.0.2.4".into();
    assert_eq!(names(&list.rows(&view)), ["home", "peer-004"]);
    list.search = "nobody".into();
    let rows = list.rows(&view);
    assert!(rows.is_empty());
    assert_eq!(
        rows::empty_list(&view, &rows, &list.search),
        EmptyList::NothingFound
    );

    list.search.clear();
    list.expanded.insert("home".into(), false);
    assert_eq!(names(&list.rows(&view))[..2], ["home", "work"]);
}

#[test]
fn a_closed_network_does_not_hide_what_was_searched_for() {
    let view = Window::new().see(&online(
        vec![linked(2, "TCP"), peer(3, Presence::Online, Channel::Absent)],
        vec![network("home", &[2, 3])],
    ));
    let mut list = List::new();
    list.expanded.insert("home".into(), false);
    assert_eq!(names(&list.rows(&view)), ["home"]);
    list.search = "peer-003".into();
    assert_eq!(names(&list.rows(&view)), ["home", "peer-003"]);
    list.search.clear();
    list.connected_only = true;
    assert_eq!(names(&list.rows(&view)), ["home", "peer-002"]);
    list.expanded_in_results.insert("home".into(), false);
    assert_eq!(names(&list.rows(&view)), ["home"], "closed in the results");
    list.connected_only = false;
    list.expanded.clear();
    assert_eq!(
        names(&list.rows(&view)),
        ["home", "peer-002", "peer-003"],
        "the results have their own memory"
    );
}

#[test]
fn every_state_has_its_own_word_in_the_compact_list() {
    for language in [Language::En, Language::PtBr] {
        let mut seen = HashSet::new();
        for state in PeerDisplayState::ALL {
            let short = labels::peer_state_short(language, state);
            assert!(!short.is_empty() && short.chars().count() <= 14, "{short}");
            let full = labels::peer_state_label(language, state);
            assert!(seen.insert(full), "{full} has two meanings");
        }
    }
}

#[test]
fn an_empty_list_says_why() {
    let empty = |snap: &DaemonSnapshot, window: &mut Window, connected_only| {
        let view = window.see(snap);
        let mut list = List::new();
        list.connected_only = connected_only;
        rows::empty_list(&view, &list.rows(&view), "")
    };
    let mut window = Window::new();
    assert_eq!(
        empty(&DaemonSnapshot::loading(), &mut window, false),
        EmptyList::Loading
    );
    let mut stopped = DaemonSnapshot::loading();
    for availability in [
        DaemonAvailability::NoDaemon,
        DaemonAvailability::NeedsPrivilege,
        DaemonAvailability::NeedsNewSession,
        DaemonAvailability::Unavailable,
        DaemonAvailability::Error,
        DaemonAvailability::UntrustedServer,
    ] {
        stopped.availability = availability;
        assert_eq!(empty(&stopped, &mut window, false), EmptyList::NoService);
    }
    let mut off = without_session(ControlPhase::Off);
    off.powered = false;
    off.vpn.enabled = false;
    assert_eq!(empty(&off, &mut window, false), EmptyList::NotKnown);
    let no_networks = online(Vec::new(), Vec::new());
    assert_eq!(
        empty(&no_networks, &mut window, false),
        EmptyList::NotKnown,
        "an empty list just after the login can still be on its way"
    );
    for _ in 0..30 {
        empty(&no_networks, &mut window, false);
    }
    assert_eq!(
        empty(&no_networks, &mut window, false),
        EmptyList::NoNetwork
    );
    let idle = online(
        vec![peer(2, Presence::Online, Channel::Absent)],
        vec![network("home", &[2])],
    );
    assert_eq!(empty(&idle, &mut window, true), EmptyList::NobodyConnected);
}

#[test]
fn the_keyboard_stays_on_the_same_member_when_the_list_is_sorted_again() {
    let mut window = Window::new();
    let idle = |rid| peer(rid, Presence::Online, Channel::Absent);
    let networks = vec![network("home", &[2, 3, 4]), network("work", &[3])];
    let mut list = List::new();
    let mut cursor = Cursor::default();
    let view = window.see(&online(vec![idle(2), idle(3), idle(4)], networks.clone()));
    let rows = list.rows(&view);
    cursor.enter(&rows);
    assert_eq!(cursor.index(), 0);
    cursor.move_by(&rows, 3);
    assert_eq!(cursor.row(&rows).unwrap().rid, Some(4));

    let view = window.see(&online(
        vec![idle(2), idle(3), linked(4, "TCP")],
        networks.clone(),
    ));
    let rows = list.rows(&view);
    cursor.follow(&rows);
    assert_eq!(cursor.index(), 1);
    assert_eq!(cursor.row(&rows).unwrap().rid, Some(4));

    list.expanded.insert("home".into(), false);
    let rows = list.rows(&view);
    cursor.follow(&rows);
    assert_eq!(cursor.row(&rows).unwrap().kind, RowKind::Network);
    assert_eq!(cursor.row(&rows).unwrap().network, "home");

    cursor.move_by(&rows, i64::MAX);
    assert_eq!(cursor.index(), rows.len() - 1);
    cursor.move_by(&rows, i64::MIN);
    assert_eq!(cursor.index(), 0);
    cursor.follow(&[]);
    assert!(cursor.row(&[]).is_none());
    cursor.move_by(&[], 1);
    assert_eq!(cursor.index(), 0);
}

#[test]
fn the_keyboard_starts_at_the_selected_member() {
    let mut window = Window::new();
    let view = window.see(&online(
        vec![linked(2, "TCP"), linked(3, "TCP")],
        vec![network("home", &[2, 3])],
    ));
    let mut list = List::new();
    list.selected = Some(3);
    let rows = list.rows(&view);
    let mut cursor = Cursor::default();
    cursor.enter(&rows);
    assert_eq!(cursor.row(&rows).unwrap().rid, Some(3));
}

#[test]
fn one_command_for_each_member_and_the_last_transport_wins() {
    let mut pending = PendingCommands::default();
    assert!(pending.start(2, PeerCommand::Connect));
    assert!(!pending.start(2, PeerCommand::Connect), "a second click");
    assert!(pending.choose_transport(3, TransportMode::Enet));
    assert_eq!(pending.get(3), Some(PeerCommand::Transport));
    assert_eq!(pending.wanted_transport(3), Some(TransportMode::Enet));
    assert!(!pending.choose_transport(3, TransportMode::Tcp));
    assert!(!pending.choose_transport(3, TransportMode::Relay));
    assert_eq!(pending.wanted_transport(3), Some(TransportMode::Relay));
    assert_eq!(pending.finish(3), Some(TransportMode::Relay));
    assert_eq!(pending.finish(3), None);
    assert_eq!(pending.wanted_transport(3), None);

    // The user goes back to the choice that is already on its way.
    assert!(pending.choose_transport(4, TransportMode::Enet));
    assert!(!pending.choose_transport(4, TransportMode::Tcp));
    assert!(!pending.choose_transport(4, TransportMode::Enet));
    assert_eq!(pending.finish(4), None);

    // A choice during another command is sent after it.
    assert!(!pending.choose_transport(2, TransportMode::Tcp));
    assert_eq!(pending.get(2), Some(PeerCommand::Connect));
    assert_eq!(pending.finish(2), Some(TransportMode::Tcp));
    assert_eq!(pending.finish(2), None);
    assert_eq!(pending.get(2), None);
}

#[test]
fn the_state_never_stays_at_an_old_connecting_or_loading() {
    let mut window = Window::new();
    let state = |window: &mut Window, snap: &DaemonSnapshot| window.see(snap).session.state;
    assert_eq!(
        state(&mut window, &DaemonSnapshot::loading()),
        SessionState::Loading
    );
    let mut stopped = DaemonSnapshot::loading();
    stopped.availability = DaemonAvailability::NoDaemon;
    let working = online(Vec::new(), vec![network("home", &[])]);
    let steps = [
        (stopped.clone(), SessionState::ServiceStopped),
        (
            without_session(ControlPhase::Connecting),
            SessionState::SigningIn,
        ),
        (working.clone(), SessionState::Online),
        (
            without_session(ControlPhase::Connecting),
            SessionState::Reconnecting,
        ),
        (
            without_session(ControlPhase::Waiting),
            SessionState::Waiting,
        ),
        (
            without_session(ControlPhase::Replaced),
            SessionState::IdentityTaken,
        ),
        (working, SessionState::Online),
        (stopped, SessionState::ServiceStopped),
    ];
    for (snap, expected) in steps {
        assert_eq!(state(&mut window, &snap), expected);
    }
}

#[test]
fn an_interface_that_cannot_open_is_not_shown_as_off() {
    let mut snap = without_session(ControlPhase::Off);
    snap.powered = false;
    let state = |snap: &DaemonSnapshot| SessionState::of(snap, false);
    assert_eq!(state(&snap), SessionState::TurningOn);
    snap.vpn.error = Some("the TUN device could not be opened: busy".into());
    assert_eq!(state(&snap), SessionState::StartFailed);
    let view = Window::new().see(&snap);
    let notice = view.session.notice(Language::En).unwrap();
    assert_eq!(
        (notice.tone, notice.action),
        (Tone::Warning, Action::TurnOff)
    );
    assert!(view.session.wanted && !view.session.powered);
    snap.vpn.enabled = false;
    assert_eq!(state(&snap), SessionState::Off);
}

#[test]
fn a_request_of_the_user_comes_before_the_last_answer() {
    let view = Window::new().see(&online(Vec::new(), vec![network("home", &[])]));
    let session = view.session.clone().with_request(Some(false));
    assert_eq!(session.state, SessionState::TurningOff);
    let mut stopped = DaemonSnapshot::loading();
    stopped.availability = DaemonAvailability::NoDaemon;
    let session = Window::new().see(&stopped).session.with_request(Some(true));
    assert_eq!(
        session.state,
        SessionState::ServiceStopped,
        "a service that is gone cannot turn on"
    );
    assert!(!session.can_toggle());
}

#[test]
fn a_loss_is_recorded_once_and_the_user_is_told_apart_from_a_failure() {
    let mut window = Window::new();
    let networks = || vec![network("home", &[2, 3])];
    window.see(&online(
        vec![linked(2, "TCP"), linked(3, "relay")],
        networks(),
    ));
    let start = window.presenter.generation;
    let mut closed = peer(2, Presence::Online, Channel::Absent);
    closed.policy.paused = true;
    let lost = peer(3, Presence::Online, Channel::Reconnecting);
    let snap = online(vec![closed, lost], networks());
    let view = window.see(&snap);
    window.see(&snap);
    assert_eq!(view.peer(3).unwrap().state, PeerDisplayState::Reconnecting);
    assert_eq!(
        window.kinds_since(start),
        [EventKind::PeerDisconnected, EventKind::ChannelLost]
    );
}

#[test]
fn an_attempt_that_fails_again_and_again_is_one_event() {
    let mut window = Window::new();
    let networks = || vec![network("home", &[2])];
    window.see(&online(
        vec![peer(2, Presence::Online, Channel::Absent)],
        networks(),
    ));
    let start = window.presenter.generation;
    window.presenter.connect_requested(2);
    let mut failed = peer(2, Presence::Online, Channel::Failed);
    failed.error = Some("the VPN is off".into());
    failed.policy.failures = 1;
    failed.policy.retry_in_ms = Some(1_000);
    let mut dialing = peer(2, Presence::Online, Channel::Negotiating);
    dialing.policy.dialing = true;
    for _ in 0..4 {
        window.see(&online(vec![failed.clone()], networks()));
        window.see(&online(vec![dialing.clone()], networks()));
    }
    assert_eq!(window.kinds_since(start), [EventKind::ConnectionFailed]);
    window.see(&online(vec![linked(2, "TCP")], networks()));
    assert_eq!(
        window.kinds_since(start),
        [EventKind::ConnectionFailed, EventKind::ChannelEstablished]
    );
    // The service dials by itself after a loss. Nobody waits for that attempt.
    window.see(&online(vec![failed], networks()));
    let asked: Vec<bool> = window
        .presenter
        .events_since(start)
        .map(|e| e.asked)
        .collect();
    let kinds = window.kinds_since(start);
    assert_eq!(
        kinds.last(),
        Some(&EventKind::ConnectionFailed),
        "{kinds:?}"
    );
    assert_eq!((asked[0], asked.last()), (true, Some(&false)));
}

#[test]
fn a_service_that_stops_and_returns_leaves_two_events() {
    let mut window = Window::new();
    let working = online(vec![linked(2, "TCP")], vec![network("home", &[2])]);
    window.see(&working);
    let start = window.presenter.generation;
    let mut stopped = DaemonSnapshot::loading();
    stopped.availability = DaemonAvailability::NoDaemon;
    window.see(&stopped);
    let view = window.see(&stopped);
    assert!(view.peers.values().all(|peer| !peer.state.authenticated()));
    window.see(&working);
    assert_eq!(
        window.kinds_since(start),
        [EventKind::DaemonLost, EventKind::DaemonBack]
    );
}

#[test]
fn one_slow_answer_does_not_empty_the_window() {
    let mut presenter = Presenter::new();
    let working = online(Vec::new(), vec![network("home", &[])]);
    let mut silent = DaemonSnapshot::loading();
    silent.availability = DaemonAvailability::Unavailable;
    assert!(presenter.accepts(&silent), "nothing is known yet");
    assert!(presenter.accepts(&working));
    presenter.apply(&working, SystemTime::now(), Instant::now());
    assert!(!presenter.accepts(&silent));
    assert!(presenter.accepts(&silent));
    assert!(presenter.accepts(&working));
    assert!(!presenter.accepts(&silent), "the count starts again");
}

#[test]
fn another_service_starts_without_the_members_of_the_one_before() {
    let mut window = Window::new();
    window.see(&online(vec![linked(2, "TCP")], vec![network("home", &[2])]));
    window.see(&online(vec![linked(2, "TCP")], Vec::new()));
    let events = window.presenter.event_count();
    window.presenter.forget_service();
    let mut off = without_session(ControlPhase::Off);
    off.powered = false;
    off.vpn.enabled = false;
    let view = window.see(&off);
    assert!(view.peers.is_empty() && view.networks.is_empty());
    assert_eq!(window.presenter.event_count(), events, "the history stays");
}

#[test]
fn the_history_keeps_failures_without_a_language() {
    let mut window = Window::new();
    let event = |subject: String| ActivityEvent {
        timestamp: window.clock,
        kind: EventKind::OperationFailed,
        subject,
        detail: Some("the VPN is off".into()),
        rid: None,
        state: None,
        asked: true,
    };
    let mut seen = HashSet::new();
    for (command, name) in [
        (NetworkCommand::Join, "a:b {reason}"),
        (NetworkCommand::Create, "home"),
        (NetworkCommand::Leave, "home"),
        (NetworkCommand::Delete, "home"),
    ] {
        let event = event(labels::network_operation(command, name));
        let en = labels::event_text(Language::En, &event);
        let pt = labels::event_text(Language::PtBr, &event);
        assert!(en.contains(name) && pt.contains(name), "{en} / {pt}");
        assert!(en.ends_with(": the VPN is off") && pt.ends_with(": a VPN está desligada"));
        assert!(seen.insert(en) && seen.insert(pt));
    }
    let event = event(labels::peer_operation(PeerCommand::Transport, "peer"));
    assert_eq!(
        labels::event_text(Language::En, &event),
        "Couldn't change the connection to peer: the VPN is off"
    );
    window.presenter.record(event);
    assert_eq!(window.presenter.event_count(), 1);
}

#[test]
fn leaving_a_network_says_what_it_closes() {
    for language in [Language::En, Language::PtBr] {
        let mut standing = Standing::default();
        let texts = [0, 1, 7].map(|members| labels::leave_warning(language, members, &standing));
        assert!(texts[2].contains('7'), "{}", texts[2]);
        assert!(!texts[0].contains('0') && !texts[1].contains('1'));
        assert!(texts[1].len() > texts[0].len());
        // Only a private network has a password.
        standing.public = true;
        let public = labels::leave_warning(language, 0, &standing);
        assert_ne!(public, texts[0]);
        standing.role = MemberRole::Pending;
        assert_ne!(labels::leave_warning(language, 0, &standing), public);
    }
}

#[test]
fn names_on_the_map_are_shown_only_where_they_have_room() {
    let map = |count: u64| {
        let peers = (2..2 + count)
            .map(|rid| match rid % 3 {
                0 => linked(rid, "TCP"),
                1 => peer(rid, Presence::Online, Channel::Absent),
                _ => peer(rid, Presence::Offline, Channel::Absent),
            })
            .collect();
        let members: Vec<u64> = (2..2 + count).collect();
        let view = Window::new().see(&online(peers, vec![network("home", &members)]));
        graph::layout(&view, true)
    };
    // A map of 640 by 640 points. The largest zoom of the window is 2.
    let fitting = |map: &graph::Graph| (320.0 - 52.0) / map.extent;
    let shown = |map: &graph::Graph, zoom: f64| -> Vec<(f64, f64)> {
        let shown = map.nodes.iter().filter(|node| node.name_zoom <= zoom);
        shown.map(|node| (node.x * zoom, node.y * zoom)).collect()
    };
    let few = map(8);
    assert_eq!(shown(&few, fitting(&few)).len(), 8);
    assert_eq!(map(1).nodes[0].name_zoom, 0.0);
    // Names of two members never lie over each other, at any zoom.
    for (count, zoom) in [(8, 0.3), (30, 0.5), (30, 1.0), (250, 2.0)] {
        let names = shown(&map(count), zoom);
        assert!(!names.is_empty(), "{count} members, zoom {zoom}");
        for (i, a) in names.iter().enumerate() {
            for b in &names[i + 1..] {
                let apart = (a.0 - b.0).abs() > 40.0 || (a.1 - b.1).abs() > 19.9;
                assert!(apart, "{count} members, zoom {zoom}: {a:?} {b:?}");
            }
        }
    }
}

#[test]
fn a_name_on_the_map_keeps_away_from_the_name_of_its_network() {
    for members in [1, 2, 3, 8, 40] {
        let all: Vec<u64> = (2..2 + members).collect();
        let peers = all.iter().map(|rid| linked(*rid, "TCP")).collect();
        let half = all.len() / 2;
        let networks = vec![network("home", &all[..half]), network("work", &all[half..])];
        let map = graph::layout(&Window::new().see(&online(peers, networks)), true);
        for zoom in [0.4, 0.8, 1.2, 2.0] {
            for node in map.nodes.iter().filter(|node| node.name_zoom <= zoom) {
                for label in &map.networks {
                    // The narrowest boxes: a name of eight letters and one of four.
                    let (name, title) = (50.0, 30.0);
                    let dx = (label.x - node.x) * zoom + label.away.0;
                    let dy = (label.y - node.y) * zoom + label.away.1 - 21.0;
                    let apart = dx.abs() >= (name + title) / 2.0 || dy.abs() >= 18.0;
                    assert!(apart, "{members} members, zoom {zoom}: {dx:.0} {dy:.0}");
                }
            }
        }
    }
}

#[test]
fn a_view_can_be_built_again_without_changing_anything() {
    let mut window = Window::new();
    let snap = |bytes: u64| {
        let mut peer = linked(2, "TCP");
        (peer.rx_bytes, peer.tx_bytes) = (Some(bytes), Some(2 * bytes));
        online(vec![peer], vec![network("home", &[2])])
    };
    window.see(&snap(1_000));
    let view = window.see(&snap(3_000));
    assert_eq!(view.peer(2).unwrap().rx_rate, Some(2_000.0));
    let events = window.presenter.generation;
    for _ in 0..3 {
        assert_eq!(window.presenter.view(&snap(3_000), window.now), view);
    }
    assert_eq!(window.presenter.generation, events);
}

#[test]
fn the_age_and_the_latency_of_a_link_come_from_the_service() {
    let mut window = Window::new();
    let mut peer = linked(2, "TCP");
    peer.connected_ms = Some(60_000);
    peer.rtt_us = Some(31_000);
    let snap = online(vec![peer], vec![network("home", &[2])]);
    let view = window.see(&snap);
    let shown = view.peer(2).unwrap();
    let start = window.clock - Duration::from_secs(60);
    assert_eq!(shown.authenticated_since, Some(start));
    assert_eq!(
        shown.latency_now(window.now),
        Some(Duration::from_millis(31)),
        "without a ping, the round trip of the link"
    );
    let later = window.see(&snap);
    let still = later.peer(2).unwrap().authenticated_since;
    assert_eq!(still, Some(start), "small differences do not move it");
}

#[test]
fn a_measurement_ends_with_the_connection_that_it_measured() {
    let with = |route: &str, age: Option<u64>| {
        let mut peer = linked(2, route);
        peer.connected_ms = age;
        online(vec![peer], vec![network("home", &[2])])
    };
    let measured = |before: Option<u64>, route: &str, after: Option<u64>| {
        let mut window = Window::new();
        window.see(&with("TCP", before));
        window.presenter.record_latency(
            2,
            Measurement {
                rtt: Some(Duration::from_millis(5)),
                timestamp: window.clock,
                instant: window.now,
                failure: None,
            },
        );
        let view = window.see(&with(route, after));
        view.peer(2).unwrap().latency.is_some()
    };
    let old = Some(60_000);
    assert!(measured(old, "TCP", Some(61_000)), "the same connection");
    assert!(measured(old, "TCP", Some(60_400)), "a late answer");
    assert!(
        !measured(old, "relay", Some(300)),
        "a new one, another type"
    );
    assert!(!measured(old, "relay", Some(61_000)), "another type");
    assert!(!measured(old, "TCP", Some(300)), "a new one");
    assert!(!measured(Some(900), "TCP", Some(100)), "a new one, soon");
    // A service that does not say how old a connection is.
    assert!(measured(None, "TCP", None), "nothing changed");
    assert!(!measured(None, "relay", None), "another type");
}

#[test]
fn a_list_that_comes_after_the_login_is_not_a_change_of_networks() {
    let mut window = Window::new();
    let working = online(vec![linked(2, "TCP")], vec![network("home", &[2])]);
    window.see(&working);
    let start = window.presenter.generation;
    let mut connecting = without_session(ControlPhase::Connecting);
    connecting.peers = vec![linked(2, "TCP")];
    window.see(&connecting);
    for _ in 0..10 {
        let view = window.see(&online(vec![linked(2, "TCP")], Vec::new()));
        assert!(!view.networks_live, "the list is not there yet");
        assert_eq!(view.networks.len(), 1, "the last known one stays");
        assert_eq!(view.peer(2).unwrap().state, PeerDisplayState::DirectTcp);
    }
    window.see(&working);
    let kinds = window.kinds_since(start);
    for wrong in [
        EventKind::LeftNetwork,
        EventKind::JoinedNetwork,
        EventKind::ChannelEstablished,
    ] {
        assert!(!kinds.contains(&wrong), "{kinds:?}");
    }

    // A list that stays empty is an answer: the networks are gone.
    window.see(&without_session(ControlPhase::Connecting));
    let mut last = None;
    for _ in 0..60 {
        last = Some(window.see(&online(Vec::new(), Vec::new())));
    }
    assert!(last.unwrap().networks.is_empty());
    assert!(window.kinds_since(start).contains(&EventKind::LeftNetwork));
}

#[test]
fn a_window_that_opens_during_an_outage_shows_the_links_that_work() {
    let mut snap = without_session(ControlPhase::Waiting);
    snap.peers = vec![
        linked(7, "ENET"),
        peer(8, Presence::Unknown, Channel::Absent),
    ];
    let view = Window::new().see(&snap);
    assert_eq!(view.unlisted, [7]);
    assert!(view.networks.is_empty() && !view.networks_live);
    let rows = List::new().rows(&view);
    assert_eq!(rows[0].kind, RowKind::Note);
    assert_eq!(rows[1].rid, Some(7));
    assert_eq!(rows[1].label, "Direct ENET");
    assert!(rows[1].actions.disconnect && !rows[1].actions.connect);
    assert_eq!(rows.len(), 2, "nothing is said about the other member");
}

#[test]
fn a_link_that_ends_while_the_server_is_away_is_recorded_once() {
    let mut window = Window::new();
    let networks = || vec![network("home", &[2, 3])];
    let working = online(vec![linked(2, "TCP"), linked(3, "TCP")], networks());
    window.see(&working);
    let mut away = without_session(ControlPhase::Waiting);
    away.peers = vec![linked(2, "TCP"), linked(3, "TCP")];
    window.see(&away);
    let start = window.presenter.generation;
    away.peers.pop();
    for _ in 0..3 {
        window.see(&away);
    }
    assert_eq!(window.kinds_since(start), [EventKind::ChannelLost]);
    let absent = peer(3, Presence::Online, Channel::Absent);
    window.see(&online(vec![linked(2, "TCP"), absent], networks()));
    window.see(&working);
    let kinds = window.kinds_since(start);
    let count = |kind| kinds.iter().filter(|k| **k == kind).count();
    assert_eq!(count(EventKind::ChannelLost), 1, "{kinds:?}");
    assert_eq!(count(EventKind::ChannelEstablished), 1, "{kinds:?}");
}

#[test]
fn a_service_that_starts_again_did_not_stop_the_vpn() {
    let mut window = Window::new();
    let working = online(vec![linked(2, "TCP")], vec![network("home", &[2])]);
    window.see(&working);
    let start = window.presenter.generation;
    let mut stopped = DaemonSnapshot::loading();
    stopped.availability = DaemonAvailability::NoDaemon;
    window.see(&stopped);
    // The new process first opens its interface, with the choice that it had stored.
    let mut opening = without_session(ControlPhase::Off);
    opening.powered = false;
    window.see(&opening);
    window.see(&opening);
    window.see(&without_session(ControlPhase::Connecting));
    window.see(&working);
    let kinds = window.kinds_since(start);
    assert_eq!(kinds[..2], [EventKind::DaemonLost, EventKind::DaemonBack]);
    for wrong in [EventKind::VpnInterrupted, EventKind::VpnTurnedOff] {
        assert!(!kinds.contains(&wrong), "{kinds:?}");
    }
}

#[test]
fn the_history_tells_what_happened_to_the_server_and_the_interface() {
    let mut window = Window::new();
    let working = online(Vec::new(), vec![network("home", &[])]);
    window.see(&working);
    let start = window.presenter.generation;
    let mut waiting = without_session(ControlPhase::Waiting);
    waiting.vpn.error = Some("the server did not answer the login in time".into());
    window.see(&waiting);
    window.see(&waiting);
    assert_eq!(window.kinds_since(start), [EventKind::ServerLost]);
    window.see(&working);
    let mut broken = without_session(ControlPhase::Off);
    broken.powered = false;
    broken.vpn.error = Some("the TUN device could not be opened: busy".into());
    window.see(&broken);
    window.see(&broken);
    assert_eq!(
        window.kinds_since(start)[1..],
        [EventKind::ServerConnected, EventKind::VpnInterrupted]
    );

    // The first login of a window that never saw a session.
    let mut window = Window::new();
    let mut idle = without_session(ControlPhase::Off);
    idle.powered = false;
    idle.vpn.enabled = false;
    window.see(&idle);
    let start = window.presenter.generation;
    window.see(&without_session(ControlPhase::Connecting));
    window.see(&waiting);
    window.see(&waiting);
    assert_eq!(
        window.kinds_since(start),
        [EventKind::VpnTurnedOn, EventKind::ServerUnreachable]
    );
}

#[test]
fn only_what_somebody_waits_for_becomes_a_notification() {
    let event = |kind, asked, subject: &str| ActivityEvent {
        timestamp: SystemTime::now(),
        kind,
        subject: subject.into(),
        detail: None,
        rid: None,
        state: None,
        asked,
    };
    let texts = |events: &[ActivityEvent]| notifications::texts(Language::En, events.iter());
    assert!(texts(&[]).is_empty());
    assert!(texts(&[
        event(EventKind::PeerOnline, false, "ana"),
        event(EventKind::ConnectionFailed, false, "ana"),
        event(EventKind::JoinedNetwork, false, "home"),
    ])
    .is_empty());
    let told = texts(&[
        event(EventKind::ConnectionFailed, true, "ana"),
        event(EventKind::OperationFailed, true, "leave:home"),
        event(EventKind::ChannelLost, false, "bob"),
    ]);
    assert_eq!(told.len(), 3);
    assert!(told[0].contains("ana") && told[1].contains("home"));
    let many: Vec<ActivityEvent> = (0..9)
        .map(|n| event(EventKind::ChannelLost, false, &format!("peer-{n}")))
        .collect();
    let told = texts(&many);
    assert_eq!(told.len(), 6);
    assert_eq!(told[5], labels::more_changes(Language::En, 4));
}

#[test]
fn a_created_network_is_not_announced_as_joined() {
    let mut window = Window::new();
    window.see(&online(Vec::new(), vec![network("home", &[])]));
    let start = window.presenter.generation;
    window.presenter.creating.insert("new".into());
    let both = online(Vec::new(), vec![network("home", &[]), network("new", &[])]);
    window.see(&both);
    window.see(&both);
    assert_eq!(window.kinds_since(start), [EventKind::CreatedNetwork]);
    assert!(window.presenter.creating.is_empty());
}

#[test]
fn a_link_that_starts_while_the_server_is_away_is_recorded_once() {
    let mut window = Window::new();
    let networks = || vec![network("home", &[2, 3])];
    let absent = peer(3, Presence::Online, Channel::Absent);
    window.see(&online(vec![linked(2, "TCP"), absent], networks()));
    let mut away = without_session(ControlPhase::Waiting);
    away.peers = vec![linked(2, "TCP")];
    window.see(&away);
    let start = window.presenter.generation;
    away.peers.push(linked(3, "TCP"));
    for _ in 0..3 {
        window.see(&away);
    }
    window.see(&online(
        vec![linked(2, "TCP"), linked(3, "TCP")],
        networks(),
    ));
    let kinds = window.kinds_since(start);
    let count = |kind| kinds.iter().filter(|k| **k == kind).count();
    assert_eq!(count(EventKind::ChannelEstablished), 1, "{kinds:?}");
}

#[test]
fn links_that_were_there_before_the_window_are_no_news() {
    let mut window = Window::new();
    let mut away = without_session(ControlPhase::Waiting);
    away.peers = vec![linked(2, "TCP")];
    for _ in 0..3 {
        window.see(&away);
    }
    // One answer that did not come in time says nothing about the links.
    let mut silent = DaemonSnapshot::loading();
    silent.availability = DaemonAvailability::NoDaemon;
    window.see(&silent);
    window.see(&away);
    window.see(&online(vec![linked(2, "TCP")], vec![network("home", &[2])]));
    let kinds = window.kinds_since(0);
    assert!(!kinds.contains(&EventKind::ChannelEstablished), "{kinds:?}");
}
