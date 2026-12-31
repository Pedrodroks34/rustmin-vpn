use std::time::{Duration, Instant, SystemTime};

use rustmin_gui::backend::types::{
    ControlSessionPhase, DaemonAvailability, DaemonSnapshot, Network, Peer,
};
use rustmin_gui::backend::wire::{Channel, Presence};
use rustmin_gui::preferences::{
    self, Language, Preferences, Scheme, StartupMode, WindowMode, WindowSize,
};
use rustmin_gui::presenter::{
    median, peer_display_state, vpn_status_of, ActivityEvent, EventKind, Measurement,
    PeerDisplayState, Presenter, VpnStatus, MAX_EVENTS, MAX_SAMPLES,
};
use rustmin_gui::session::SessionState;
use rustmin_gui::{graph, labels, latency, themes};

fn peer(rid: u64, presence: Presence, channel: Channel, route: Option<&str>) -> Peer {
    let mut p = Peer::minimal(rid);
    p.name = Some(format!("peer-{rid}"));
    p.vip = Some(format!("26.0.0.{}", rid % 250));
    p.listed = true;
    p.presence = presence;
    p.channel = channel;
    p.transport = route.map(str::to_string);
    p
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
    let mut s = DaemonSnapshot::loading();
    s.availability = DaemonAvailability::Ready;
    s.phase = ControlSessionPhase::Connected;
    s.powered = true;
    s.peers = peers;
    s.networks = networks;
    s.own_rid = Some(1);
    s.own_name = Some("eu".into());
    s
}

#[test]
fn peer_state_separates_presence_from_authenticated_channel() {
    use Channel::*;
    use Presence::*;
    assert_eq!(
        peer_display_state(&peer(2, Online, Authenticated, Some("TCP"))),
        PeerDisplayState::DirectTcp
    );
    assert_eq!(
        peer_display_state(&peer(2, Online, Authenticated, Some("ENET"))),
        PeerDisplayState::DirectEnet
    );
    assert_eq!(
        peer_display_state(&peer(2, Online, Authenticated, Some("relay"))),
        PeerDisplayState::Relay
    );
    assert_eq!(
        peer_display_state(&peer(2, Online, Absent, None)),
        PeerDisplayState::NoChannel
    );
    assert_eq!(
        peer_display_state(&peer(2, Online, Negotiating, None)),
        PeerDisplayState::Connecting
    );
    assert_eq!(
        peer_display_state(&peer(2, Online, Reconnecting, None)),
        PeerDisplayState::Reconnecting
    );
    assert_eq!(
        peer_display_state(&peer(2, Online, Failed, None)),
        PeerDisplayState::Failed
    );
    assert_eq!(
        peer_display_state(&peer(2, Offline, Absent, None)),
        PeerDisplayState::Offline
    );
    assert_eq!(
        peer_display_state(&peer(2, Unknown, Absent, None)),
        PeerDisplayState::Unknown
    );
    assert!(!PeerDisplayState::NoChannel.authenticated());
    assert!(PeerDisplayState::Relay.authenticated());
}

#[test]
fn peer_outside_roster_with_channel_shows_as_removed() {
    let mut p = peer(2, Presence::Online, Channel::Authenticated, Some("TCP"));
    p.listed = false;
    assert_eq!(peer_display_state(&p), PeerDisplayState::Removed);
    assert!(!PeerDisplayState::Removed.authenticated());
}

#[test]
fn vpn_status_follows_availability_power_and_phase() {
    let mut s = DaemonSnapshot::loading();
    assert_eq!(vpn_status_of(&s), VpnStatus::Loading);
    s.availability = DaemonAvailability::NoDaemon;
    assert_eq!(vpn_status_of(&s), VpnStatus::NoDaemon);
    s.availability = DaemonAvailability::Ready;
    s.powered = false;
    assert_eq!(vpn_status_of(&s), VpnStatus::Off);
    s.powered = true;
    s.phase = ControlSessionPhase::Connecting;
    assert_eq!(vpn_status_of(&s), VpnStatus::SigningIn);
    s.phase = ControlSessionPhase::Failed;
    assert_eq!(vpn_status_of(&s), VpnStatus::Failed);
    s.phase = ControlSessionPhase::Connected;
    assert_eq!(vpn_status_of(&s), VpnStatus::Online);
}

#[test]
fn view_excludes_own_node_from_lists() {
    let peers = vec![
        peer(1, Presence::Online, Channel::Absent, None),
        peer(2, Presence::Online, Channel::Absent, None),
    ];
    let mut a = Presenter::new();
    let v = a.apply(
        &online(peers, vec![network("A", &[1, 2])]),
        SystemTime::now(),
        Instant::now(),
    );
    assert!(v.peer(1).is_none());
    assert_eq!(v.networks[0].peers, vec![2]);
    assert_eq!(v.metrics.total, 1);
    assert_eq!(v.metrics.online, 1);
}

#[test]
fn rate_comes_from_counter_delta() {
    let mut a = Presenter::new();
    let t0 = Instant::now();
    let mut p = peer(2, Presence::Online, Channel::Authenticated, Some("TCP"));
    p.rx_bytes = Some(1_000);
    p.tx_bytes = Some(500);
    let v0 = a.apply(
        &online(vec![p.clone()], vec![network("A", &[2])]),
        SystemTime::now(),
        t0,
    );
    assert_eq!(v0.metrics.rx_rate, None);
    p.rx_bytes = Some(3_000);
    p.tx_bytes = Some(1_500);
    let v1 = a.apply(
        &online(vec![p], vec![network("A", &[2])]),
        SystemTime::now(),
        t0 + Duration::from_secs(2),
    );
    assert_eq!(v1.peer(2).and_then(|x| x.rx_rate), Some(1_000.0));
    assert_eq!(v1.metrics.tx_rate, Some(500.0));
}

#[test]
fn counter_going_backwards_yields_no_negative_rate() {
    let mut a = Presenter::new();
    let t0 = Instant::now();
    let mut p = peer(2, Presence::Online, Channel::Authenticated, Some("TCP"));
    p.rx_bytes = Some(5_000);
    p.tx_bytes = Some(5_000);
    a.apply(
        &online(vec![p.clone()], vec![network("A", &[2])]),
        SystemTime::now(),
        t0,
    );
    p.rx_bytes = Some(10);
    p.tx_bytes = Some(10);
    let v = a.apply(
        &online(vec![p], vec![network("A", &[2])]),
        SystemTime::now(),
        t0 + Duration::from_secs(1),
    );
    assert_eq!(v.peer(2).and_then(|x| x.rx_rate), None);
}

#[test]
fn latency_is_never_invented() {
    let mut a = Presenter::new();
    let peers = vec![peer(
        2,
        Presence::Online,
        Channel::Authenticated,
        Some("TCP"),
    )];
    let now = Instant::now();
    let v = a.apply(
        &online(peers.clone(), vec![network("A", &[2])]),
        SystemTime::now(),
        now,
    );
    assert_eq!(v.metrics.median_latency, None);
    assert_eq!(v.metrics.latency_samples, 0);
    a.record_latency(
        2,
        Measurement {
            rtt: Some(Duration::from_millis(12)),
            timestamp: SystemTime::now(),
            instant: now,
            failure: None,
        },
    );
    let v = a.apply(
        &online(peers.clone(), vec![network("A", &[2])]),
        SystemTime::now(),
        now,
    );
    assert_eq!(v.metrics.median_latency, Some(Duration::from_millis(12)));
    let v = a.apply(
        &online(peers, vec![network("A", &[2])]),
        SystemTime::now(),
        now + Duration::from_secs(61),
    );
    assert_eq!(v.metrics.median_latency, None);
}

#[test]
fn latency_disappears_when_the_channel_drops() {
    let mut a = Presenter::new();
    let now = Instant::now();
    let authenticated = vec![peer(
        2,
        Presence::Online,
        Channel::Authenticated,
        Some("TCP"),
    )];
    a.apply(
        &online(authenticated, vec![network("A", &[2])]),
        SystemTime::now(),
        now,
    );
    a.record_latency(
        2,
        Measurement {
            rtt: Some(Duration::from_millis(5)),
            timestamp: SystemTime::now(),
            instant: now,
            failure: None,
        },
    );
    let no_channel_peer = vec![peer(2, Presence::Online, Channel::Absent, None)];
    let v = a.apply(
        &online(no_channel_peer, vec![network("A", &[2])]),
        SystemTime::now(),
        now,
    );
    assert!(v.peer(2).is_some_and(|p| p.latency.is_none()));
    assert!(a.latency(2).is_none());
}

#[test]
fn event_history_is_bounded() {
    let mut a = Presenter::new();
    for i in 0..(MAX_EVENTS + 50) {
        a.record(ActivityEvent {
            timestamp: SystemTime::now(),
            kind: EventKind::CreatedNetwork,
            subject: format!("r{i}"),
            detail: None,
            rid: None,
            state: None,
            asked: false,
        });
    }
    assert_eq!(a.events().count(), MAX_EVENTS);
    assert_eq!(a.event_count(), MAX_EVENTS);
    // "Clear" and the notifications remember a generation, also when old events are gone.
    let cleared = a.generation;
    assert_eq!(a.events_since(cleared).count(), 0);
    a.record(ActivityEvent {
        timestamp: SystemTime::now(),
        kind: EventKind::CreatedNetwork,
        subject: "new".into(),
        detail: None,
        rid: None,
        state: None,
        asked: false,
    });
    let new: Vec<&str> = a
        .events_since(cleared)
        .map(|e| e.subject.as_str())
        .collect();
    assert_eq!(new, ["new"]);
    assert_eq!(a.events_since(0).count(), MAX_EVENTS);
}

#[test]
fn metric_history_is_bounded() {
    let mut a = Presenter::new();
    let t0 = Instant::now();
    let mut v = None;
    for i in 0..(MAX_SAMPLES as u64 * 3) {
        let mut p = peer(2, Presence::Online, Channel::Authenticated, Some("TCP"));
        p.rx_bytes = Some(i * 1000);
        p.tx_bytes = Some(i * 1000);
        v = Some(a.apply(
            &online(vec![p], vec![network("A", &[2])]),
            SystemTime::now(),
            t0 + Duration::from_secs(i * 6),
        ));
    }
    let v = v.expect("applied");
    assert!(v.metrics.traffic_history.len() <= MAX_SAMPLES);
    assert!(v.metrics.online_history.len() <= MAX_SAMPLES);
}

#[test]
fn vpn_off_keeps_networks_but_not_live_state() {
    let mut a = Presenter::new();
    let peers = vec![peer(
        2,
        Presence::Online,
        Channel::Authenticated,
        Some("TCP"),
    )];
    a.apply(
        &online(peers, vec![network("A", &[2])]),
        SystemTime::now(),
        Instant::now(),
    );
    let mut off = DaemonSnapshot::loading();
    off.availability = DaemonAvailability::Ready;
    off.powered = false;
    let v = a.apply(&off, SystemTime::now(), Instant::now());
    assert_eq!(v.status, VpnStatus::Off);
    assert!(!v.networks_live);
    assert_eq!(v.networks.len(), 1);
    assert!(v.peers.values().all(|p| !p.state.authenticated()));
    assert!(v
        .peers
        .values()
        .all(|p| p.raw_channel == "—" && p.raw_presence == "—" && p.raw_route.is_empty()));
    assert_eq!(v.metrics.direct, 0);
    assert_eq!(v.metrics.rx_rate, None);
}

#[test]
fn powered_without_session_or_network_is_idle_not_connecting() {
    let mut s = DaemonSnapshot::loading();
    s.availability = DaemonAvailability::Ready;
    s.powered = true;
    s.phase = ControlSessionPhase::Disconnected;
    assert_eq!(vpn_status_of(&s), VpnStatus::NoNetwork);
    s.networks = vec![network("A", &[2])];
    assert_eq!(vpn_status_of(&s), VpnStatus::TurningOn);
}

#[test]
fn no_network_state_hides_networks_the_daemon_lacks() {
    let mut a = Presenter::new();
    let peers = vec![peer(
        2,
        Presence::Online,
        Channel::Authenticated,
        Some("TCP"),
    )];
    a.apply(
        &online(peers, vec![network("A", &[2])]),
        SystemTime::now(),
        Instant::now(),
    );
    let mut ready = DaemonSnapshot::loading();
    ready.availability = DaemonAvailability::Ready;
    ready.powered = true;
    ready.phase = ControlSessionPhase::Disconnected;
    let v = a.apply(&ready, SystemTime::now(), Instant::now());
    assert_eq!(v.status, VpnStatus::NoNetwork);
    assert!(v.networks.is_empty());
    assert!(v.peers.is_empty());
}

#[test]
fn removed_peer_records_event_and_is_not_counted_as_direct() {
    let mut a = Presenter::new();
    let now = SystemTime::now();
    a.apply(
        &online(
            vec![peer(
                2,
                Presence::Online,
                Channel::Authenticated,
                Some("TCP"),
            )],
            vec![network("A", &[2])],
        ),
        now,
        Instant::now(),
    );
    let mut removed = peer(2, Presence::Online, Channel::Authenticated, Some("TCP"));
    removed.listed = false;
    let v = a.apply(
        &online(vec![removed], vec![network("A", &[])]),
        now,
        Instant::now(),
    );
    assert_eq!(v.peer(2).map(|p| p.state), Some(PeerDisplayState::Removed));
    assert_eq!(v.metrics.direct, 0);
    assert!(a.events().any(|e| e.rid == Some(2)));
}

#[test]
fn median_even_and_odd() {
    let ms = |v: u64| Duration::from_millis(v);
    assert_eq!(median(&mut []), None);
    assert_eq!(median(&mut [ms(30), ms(10), ms(20)]), Some(ms(20)));
    assert_eq!(median(&mut [ms(10), ms(20), ms(30), ms(40)]), Some(ms(25)));
}

#[test]
fn graph_only_links_peers_with_authenticated_channel() {
    let mut a = Presenter::new();
    let peers = vec![
        peer(2, Presence::Online, Channel::Authenticated, Some("TCP")),
        peer(3, Presence::Online, Channel::Authenticated, Some("relay")),
        peer(4, Presence::Online, Channel::Absent, None),
        peer(5, Presence::Offline, Channel::Absent, None),
    ];
    let v = a.apply(
        &online(
            peers,
            vec![network("A", &[2, 3, 4, 5]), network("Empty", &[])],
        ),
        SystemTime::now(),
        Instant::now(),
    );
    let g = graph::layout(&v, true);
    assert_eq!(g.nodes.len(), 4);
    assert_eq!(g.direct_edges.matches('M').count(), 1);
    assert!(g.relay_edges.matches('M').count() >= 2);
    assert_eq!(g.networks.len(), 1);
    let without_offline = graph::layout(&v, false);
    assert_eq!(without_offline.nodes.len(), 3);
}

#[test]
fn graph_places_shared_peer_once() {
    let mut a = Presenter::new();
    let peers = vec![
        peer(2, Presence::Online, Channel::Authenticated, Some("ENET")),
        peer(3, Presence::Online, Channel::Absent, None),
    ];
    let v = a.apply(
        &online(peers, vec![network("A", &[2, 3]), network("B", &[2])]),
        SystemTime::now(),
        Instant::now(),
    );
    let g = graph::layout(&v, true);
    assert_eq!(g.nodes.len(), 2);
    assert_eq!(g.direct_edges.matches('M').count(), 1);
}

#[test]
fn dashed_path_respects_length() {
    let mut s = String::new();
    graph::dashed_path(0.0, 0.0, 100.0, 0.0, 6.0, 4.0, &mut s);
    assert_eq!(s.matches('M').count(), 10);
    let mut empty_state = String::new();
    graph::dashed_path(5.0, 5.0, 5.0, 5.0, 6.0, 4.0, &mut empty_state);
    assert!(empty_state.is_empty());
}

#[test]
fn every_theme_has_readable_contrast() {
    for (i, name) in themes::PRESETS.iter().enumerate() {
        for is_dark in [true, false] {
            let p = themes::palette(i, is_dark);
            for backdrop in [p.bg, p.surface, p.raised] {
                assert!(
                    themes::contrast(p.text, backdrop) >= 7.0,
                    "{name} dark={is_dark}: text"
                );
                assert!(
                    themes::contrast(p.muted, backdrop) >= 4.5,
                    "{name} dark={is_dark}: secondary"
                );
            }
            for status in [p.ok, p.warn, p.bad, p.info] {
                assert!(
                    themes::contrast(status, p.surface) >= 4.5,
                    "{name} dark={is_dark}: status"
                );
            }
            assert!(
                themes::contrast(p.accent_on, p.accent) >= 4.5,
                "{name} dark={is_dark}: text on the accent"
            );
        }
    }
}

#[test]
fn unknown_preset_becomes_violet() {
    assert_eq!(themes::preset_index("does-not-exist"), 0);
    assert_eq!(themes::preset_index("terminal"), 5);
}

fn temp_dir_for(label: &str) -> std::path::PathBuf {
    let base =
        std::env::temp_dir().join(format!("rustmin-gui-test-{}-{label}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    base
}

#[test]
fn preferences_round_trip_with_restricted_permissions() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir_for("ida");
    let path = dir.join("cfg").join("settings.json");
    let prefs = Preferences {
        mode: WindowMode::Compact,
        startup_mode: StartupMode::Full,
        theme: "ocean".into(),
        scheme: Scheme::Light,
        language: Language::En,
        compact_size: Some(WindowSize {
            width: 360.0,
            height: 520.0,
        }),
        ..Preferences::default()
    };
    preferences::save(&path, &prefs).expect("save");
    assert_eq!(preferences::load(&path), prefs);
    let mode = std::fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let dir_mode = std::fs::metadata(path.parent().expect("parent"))
        .expect("meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(prefs.startup_window_mode(), WindowMode::Full);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn invalid_preferences_are_normalized() {
    let dir = temp_dir_for("norm");
    std::fs::create_dir_all(&dir).expect("folder");
    let path = dir.join("settings.json");
    std::fs::write(
        &path,
        br#"{"tema":"x","intervalo_s":9,"tamanho_completo":{"largura":-5,"altura":1e30},"socket":"  "}"#,
    )
    .expect("write");
    let p = preferences::load(&path);
    assert_eq!(p.theme, "violet");
    assert_eq!(p.interval_s, 1);
    assert_eq!(p.full_size, None);
    assert_eq!(p.socket, None);
    std::fs::write(&path, b"not json").expect("write");
    assert_eq!(preferences::load(&path), Preferences::default());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn preferences_have_no_password_field() {
    let content = serde_json::to_string(&Preferences::default())
        .expect("json")
        .to_lowercase();
    assert!(!content.contains("senha"));
    assert!(!content.contains("password"));
}

#[test]
fn icmp_checksum_matches_known_vector() {
    let packet = latency::echo_request(1, b"abcd");
    assert_eq!(packet[0], 8);
    assert_eq!(latency::checksum(&packet), 0);
    assert_eq!(
        latency::checksum(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
        0x220d
    );
}

#[test]
fn echo_reply_must_match_sequence_and_payload() {
    let mut response = latency::echo_request(7, b"radmin");
    response[0] = 0;
    assert!(latency::reply_matches(&response, 7, b"radmin"));
    assert!(!latency::reply_matches(&response, 8, b"radmin"));
    assert!(!latency::reply_matches(&response, 7, b"other!"));
    assert!(!latency::reply_matches(&response[..9], 7, b"radmin"));
    let request = latency::echo_request(7, b"radmin");
    assert!(!latency::reply_matches(&request, 7, b"radmin"));
}

#[test]
fn text_formats() {
    assert_eq!(labels::ms(Duration::from_micros(400)), "<1 ms");
    assert_eq!(labels::ms(Duration::from_micros(4_250)), "4.2 ms");
    assert_eq!(labels::ms(Duration::from_millis(42)), "42 ms");
    assert_eq!(labels::bytes(512), "512 B");
    assert_eq!(labels::bytes(2048), "2.0 KB");
    assert_eq!(labels::rate(f64::NAN), "—");
    assert_eq!(labels::rate(-1.0), "—");
    assert_eq!(labels::count_of(Language::PtBr, 3, 5), "3 de 5");
    assert_eq!(labels::count_of(Language::En, 3, 5), "3 of 5");
    assert_eq!(
        labels::connected_for(Language::PtBr, Duration::from_secs(3_720)),
        "há 1 h 2 min"
    );
}

#[test]
fn labels_exist_in_both_languages() {
    use PeerDisplayState::*;
    for e in [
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
        Retrying,
        Paused,
        Connected,
    ] {
        let pt = labels::peer_state_label(Language::PtBr, e);
        let en = labels::peer_state_label(Language::En, e);
        assert!(!pt.is_empty() && !en.is_empty());
    }
    for state in SessionState::ALL {
        for language in [Language::PtBr, Language::En] {
            assert!(!state.label(language).is_empty());
            assert!(!state.server_line(language).is_empty());
        }
    }
}

#[test]
fn second_instance_asks_the_first_to_show() {
    let name = format!("rustmin-gui-test-{}", std::process::id());
    let first = match rustmin_gui::single_instance::acquire(&name).expect("first") {
        rustmin_gui::single_instance::Instance::Primary(listener) => listener,
        rustmin_gui::single_instance::Instance::AlreadyRunning => panic!("the test name is in use"),
    };
    assert!(matches!(
        rustmin_gui::single_instance::acquire(&name).expect("second"),
        rustmin_gui::single_instance::Instance::AlreadyRunning
    ));
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(rustmin_gui::single_instance::pending_requests(&first), 1);
    assert_eq!(rustmin_gui::single_instance::pending_requests(&first), 0);
}

#[test]
fn request_with_wrong_content_is_ignored() {
    use std::io::Write;
    use std::os::linux::net::SocketAddrExt;
    let name = format!("rustmin-gui-test-bad-{}", std::process::id());
    let first = match rustmin_gui::single_instance::acquire(&name).expect("first") {
        rustmin_gui::single_instance::Instance::Primary(listener) => listener,
        rustmin_gui::single_instance::Instance::AlreadyRunning => panic!("the test name is in use"),
    };
    let address =
        std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).expect("address");
    let mut c = std::os::unix::net::UnixStream::connect_addr(&address).expect("connect");
    c.write_all(b"quit\n").expect("write");
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(rustmin_gui::single_instance::pending_requests(&first), 0);
}

#[test]
fn network_commands_wait_longer_than_the_broker_deadline() {
    use rustmin_gui::backend::client::command_deadline;
    use rustmin_gui::backend::wire::IpcCommand;
    let create = IpcCommand::CreateNetwork {
        network_name: "x".into(),
        password: "segredo".into(),
    };
    let join = IpcCommand::JoinNetwork {
        network_name: "x".into(),
        password: "segredo".into(),
    };
    assert!(command_deadline(&create) > Duration::from_secs(20));
    assert!(command_deadline(&join) > Duration::from_secs(20));
    assert!(
        command_deadline(&IpcCommand::LeaveNetworkByNid { nid: "ab".into() })
            > Duration::from_secs(20)
    );
    assert!(
        command_deadline(&IpcCommand::DeleteNetworkByNid { nid: "ab".into() })
            > Duration::from_secs(20)
    );
    assert!(command_deadline(&IpcCommand::PresenceSnapshot) <= Duration::from_secs(6));
}

#[test]
fn delete_uses_the_leave_opcode_and_carries_the_nid() {
    use rustmin_gui::backend::wire::IpcCommand;
    let delete_mode = IpcCommand::DeleteNetworkByNid { nid: "abcd".into() };
    let quit = IpcCommand::LeaveNetworkByNid { nid: "abcd".into() };
    assert_eq!(delete_mode.command_id(), quit.command_id());
    let json = serde_json::to_string(&delete_mode).unwrap();
    assert!(
        json.contains("DeleteNetworkByNid") && json.contains("abcd"),
        "{json}"
    );
}

#[test]
fn deleted_network_records_delete_event_not_leave() {
    let mut a = Presenter::new();
    let now = SystemTime::now();
    a.apply(
        &online(vec![], vec![network("A", &[]), network("B", &[])]),
        now,
        Instant::now(),
    );
    a.deleting.insert("A".to_string());
    a.apply(
        &online(vec![], vec![network("B", &[])]),
        now,
        Instant::now(),
    );
    assert!(a
        .events()
        .any(|e| e.kind == EventKind::DeletedNetwork && e.subject == "A"));
    assert!(!a
        .events()
        .any(|e| e.kind == EventKind::LeftNetwork && e.subject == "A"));
    assert!(a.deleting.is_empty());
    a.apply(&online(vec![], vec![]), now, Instant::now());
    assert!(a
        .events()
        .any(|e| e.kind == EventKind::LeftNetwork && e.subject == "B"));
}

#[test]
fn a_transport_change_is_announced_with_what_was_measured() {
    use rustmin_gui::backend::wire::{TransportMeasurement, TransportMode};
    let mut linked = peer(2, Presence::Online, Channel::Authenticated, Some("TCP"));
    linked.rtt_us = Some(31_000);
    linked.policy.measurements = vec![TransportMeasurement {
        transport: "ENET".into(),
        rtt_us: None,
        early_losses: 2,
    }];
    let idle = peer(3, Presence::Online, Channel::Absent, None);
    let snapshot = online(vec![linked, idle], vec![network("home", &[2, 3])]);
    let view = Presenter::default().apply(&snapshot, SystemTime::now(), Instant::now());
    let linked = view.peer(2).unwrap();
    for language in [Language::En, Language::PtBr] {
        let warning = |mode| labels::transport_warning(language, linked, mode);
        assert_eq!(warning(TransportMode::Automatic), None);
        assert_eq!(warning(TransportMode::Tcp), None, "already in use");
        let text = warning(TransportMode::Enet).unwrap();
        assert!(text.contains("31") && text.lines().count() == 4, "{text}");
        let missing = if language == Language::En {
            "not measured"
        } else {
            "não medida"
        };
        assert!(text.contains(missing), "{text}");
        let note = labels::transport_note(language, linked);
        assert!(note.contains("TCP") && note.contains("31"), "{note}");
        assert!(!note.contains("ENET"), "only what was measured: {note}");
        let nothing = labels::transport_note(language, view.peer(3).unwrap());
        assert!(!nothing.contains("TCP") && !nothing.is_empty(), "{nothing}");
        let idle = view.peer(3).unwrap();
        assert_eq!(
            labels::transport_warning(language, idle, TransportMode::Relay),
            None,
            "there is nothing to interrupt"
        );
    }
}

#[test]
fn a_type_that_was_chosen_and_is_not_in_use_is_said() {
    use rustmin_gui::backend::wire::TransportMode;
    let note = |language, channel, route: &str, mode, failures| {
        let mut chosen = peer(2, Presence::Online, channel, Some(route));
        chosen.policy.mode = mode;
        chosen.policy.failures = failures;
        let snapshot = online(vec![chosen], vec![network("home", &[2])]);
        let view = Presenter::default().apply(&snapshot, SystemTime::now(), Instant::now());
        labels::transport_note(language, view.peer(2).unwrap())
    };
    for (language, changing, failed, advice, way_back, none) in [
        (
            Language::En,
            "Changing to TCP. The connection still uses ENET.",
            "The change to TCP has not worked so far. The connection still uses ENET.",
            "disconnect and connect again",
            "If that fails, choose Automatic.",
            "No latency was measured with this member yet.",
        ),
        (
            Language::PtBr,
            "Mudando para TCP. A conexão ainda usa ENET.",
            "A mudança para TCP não funcionou até agora. A conexão ainda usa ENET.",
            "desconecte e conecte de novo",
            "Se não der certo, escolha Automático.",
            "Nenhuma latência foi medida com este membro ainda.",
        ),
    ] {
        let live =
            |route, mode, failures| note(language, Channel::Authenticated, route, mode, failures);
        assert_eq!(
            live("ENET", TransportMode::Tcp, 0),
            format!("{changing}\n{none}")
        );
        let text = live("ENET", TransportMode::Tcp, 1);
        assert!(text.starts_with(failed), "{text}");
        assert!(text.contains(advice), "{text}");
        // Only the chosen type is tried after a disconnect, and it may never work.
        assert!(text.contains(way_back), "{text}");
        assert!(text.ends_with(&format!("\n{none}")), "{text}");
        for (route, mode) in [
            ("ENET", TransportMode::Enet),
            ("relay", TransportMode::Automatic),
            ("a new route", TransportMode::Tcp),
        ] {
            assert_eq!(live(route, mode, 3), none, "{route} {mode:?}");
        }
        for channel in [Channel::Absent, Channel::Negotiating] {
            let closed = note(language, channel, "ENET", TransportMode::Tcp, 3);
            assert_eq!(closed, none);
        }
    }
}

#[test]
fn the_state_of_the_daemon_is_shown_before_the_first_network() {
    use rustmin_gui::backend::wire::ControlPhase;
    let mut snapshot = online(Vec::new(), Vec::new());
    snapshot.phase = ControlSessionPhase::Disconnected;
    assert_eq!(vpn_status_of(&snapshot), VpnStatus::NoNetwork);
    snapshot.vpn.control = ControlPhase::Connecting;
    assert_eq!(vpn_status_of(&snapshot), VpnStatus::SigningIn);
    snapshot.vpn.control = ControlPhase::Waiting;
    assert_eq!(vpn_status_of(&snapshot), VpnStatus::Failed);
    snapshot.powered = false;
    assert_eq!(vpn_status_of(&snapshot), VpnStatus::Off);
    snapshot.vpn.enabled = true;
    assert_eq!(vpn_status_of(&snapshot), VpnStatus::TurningOn);
    let view = Presenter::default().apply(&snapshot, SystemTime::now(), Instant::now());
    assert!(
        view.wanted && !view.powered,
        "the power button must be able to stop the retries"
    );
}

#[test]
fn a_stored_reason_of_the_service_follows_the_language_of_the_window() {
    let event = ActivityEvent {
        timestamp: SystemTime::now(),
        kind: EventKind::ConnectionFailed,
        subject: "peer-7".to_string(),
        detail: Some("The connection could not be started: the VPN is off".to_string()),
        rid: Some(7),
        state: None,
        asked: true,
    };
    assert_eq!(
        labels::event_text(Language::PtBr, &event),
        "Não foi possível conectar a peer-7: Falha ao iniciar a conexão: a VPN está desligada"
    );
    assert_eq!(
        labels::event_text(Language::En, &event),
        "Couldn't connect to peer-7: The connection could not be started: the VPN is off"
    );
}

/// Slint registers a visible tray icon as soon as it exists, and waits for the desktop on the
/// thread of the window. A panel that hangs then kept the window closed.
#[test]
fn the_tray_icon_waits_until_the_desktop_was_asked() {
    let source = include_str!("../ui/app.slint");
    let start = source.find("component Tray inherits SystemTrayIcon {");
    let tray = &source[start.expect("the icon of the tray")..];
    let first_part = &tray[..tray.find("in property").expect("the properties")];
    assert!(first_part.contains("visible: false;"));
}
