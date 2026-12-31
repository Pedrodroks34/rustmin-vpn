use rustmin_gui::backend::config::{resolve, SocketSource};
use rustmin_gui::backend::format::{format_duration, mac_or_unavailable, utc_clock};
use rustmin_gui::backend::state::{error_code, SessionModel};
use rustmin_gui::backend::types::{
    Address, ControlSessionPhase, DaemonAvailability, Network, Peer, Traffic, UnavailableReason,
};
use std::env;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());
const SYSTEM_SOCKET: &str = "/run/rustmin-vpn/daemon.sock";

/// The computer that runs the tests may have the service.
fn system_source() -> SocketSource {
    match std::path::Path::new(SYSTEM_SOCKET).exists() {
        true => SocketSource::SystemExisting,
        false => SocketSource::Default,
    }
}

#[test]
fn explicit_socket_takes_priority_over_env() {
    let _g = ENV_LOCK.lock().unwrap();
    env::set_var("RUSTMIN_SOCKET", "/tmp/must-be-ignored.sock");
    let r = resolve(Some("/tmp/explicito.sock"));
    assert_eq!(r.path.to_str(), Some("/tmp/explicito.sock"));
    assert_eq!(r.source, SocketSource::Explicit);
    env::remove_var("RUSTMIN_SOCKET");
}

#[test]
fn radmin_socket_env_is_used_without_explicit_path() {
    let _g = ENV_LOCK.lock().unwrap();
    env::set_var("RUSTMIN_SOCKET", "/tmp/from-environment.sock");
    let r = resolve(None);
    assert_eq!(r.path.to_str(), Some("/tmp/from-environment.sock"));
    assert_eq!(r.source, SocketSource::Explicit);
    env::remove_var("RUSTMIN_SOCKET");
}

#[test]
fn empty_radmin_socket_is_ignored() {
    let _g = ENV_LOCK.lock().unwrap();
    env::set_var("RUSTMIN_SOCKET", "");
    let r = resolve(None);
    assert_eq!(r.source, system_source());
    assert_eq!(r.path.to_str(), Some(SYSTEM_SOCKET));
    env::remove_var("RUSTMIN_SOCKET");
}

#[test]
fn the_system_socket_is_the_default() {
    let _g = ENV_LOCK.lock().unwrap();
    env::remove_var("RUSTMIN_SOCKET");
    let r = resolve(None);
    assert_eq!(r.source, system_source());
    assert_eq!(r.path.to_str(), Some(SYSTEM_SOCKET));
}

#[test]
fn utc_clock_has_expected_format() {
    let t = utc_clock();
    assert_eq!(t.len(), 19, "YYYY-MM-DD HH:MM:SS, got {t}");
    assert_eq!(&t[4..5], "-");
    assert_eq!(&t[10..11], " ");
    assert_eq!(&t[13..14], ":");
    assert!(t.starts_with("20"), "got {t}");
}

#[test]
fn duration_formats_seconds_minutes_and_hours() {
    assert_eq!(format_duration(9), "9s");
    assert_eq!(format_duration(59), "59s");
    assert_eq!(format_duration(61), "1m 1s");
    assert_eq!(format_duration(3661), "1h 1m 1s");
}

#[test]
fn well_formed_mac_is_accepted_and_formatted() {
    let b = [0x02, 0x1a, 26, 100, 200, 1];
    assert_eq!(
        mac_or_unavailable(&Some(b), UnavailableReason::NoDataPlane),
        "02:1a:1a:64:c8:01"
    );
}

#[test]
fn missing_mac_shows_unavailable_never_zero() {
    let content = mac_or_unavailable(&None, UnavailableReason::NoDataPlane);
    assert!(content.contains("not available"), "got {content}");
    assert!(
        !content.contains("00:00"),
        "zero must not replace 'not available'"
    );
}

#[test]
fn error_code_extracts_the_daemon_number() {
    assert_eq!(
        error_code("daemon[503]: data plane not available"),
        Some(503)
    );
    assert_eq!(error_code("timeout"), None);
    assert_eq!(error_code("daemon[abc]"), None);
}

#[test]
fn model_starts_in_loading_state() {
    let m = SessionModel::new("/tmp/x.sock".to_string(), false, 1);
    assert_eq!(m.snapshot.availability, DaemonAvailability::Loading);
    assert!(m.snapshot.events.is_empty());
}

#[test]
fn error_503_becomes_needs_privilege_not_zero() {
    let mut m = SessionModel::new("/tmp/x.sock".to_string(), false, 1);
    m.needs_privilege();
    assert_eq!(m.snapshot.availability, DaemonAvailability::NeedsPrivilege);
    assert!(
        m.snapshot.traffic.is_none(),
        "a missing privilege must not show counters at zero"
    );
}

#[test]
fn unavailable_resets_state_and_records_event() {
    let mut m = SessionModel::new("/tmp/x.sock".to_string(), false, 1);
    m.unavailable("/tmp/x.sock");
    assert_eq!(m.snapshot.availability, DaemonAvailability::NoDaemon);
    assert!(!m.snapshot.events.is_empty());
}

#[test]
fn events_are_deduplicated_and_bounded() {
    let mut m = SessionModel::new("/tmp/x.sock".to_string(), false, 1);
    for i in 0..200 {
        let mut snap = m.snapshot.clone();
        snap.events.push(format!("event-{i}"));
        snap.events.push("event-repeated".to_string());
        m.apply(snap);
    }
    assert!(m.snapshot.events.len() <= 40, "the log must be limited");
    let repeated = m
        .snapshot
        .events
        .iter()
        .filter(|e| e.as_str() == "event-repeated")
        .count();
    assert_eq!(repeated, 1, "repeated events must become one");
}

#[test]
fn types_compile_and_keep_shape() {
    let network = Network {
        id: None,
        nid: None,
        name: "home".to_string(),
        owned: true,
        peers: Vec::new(),
        standing: Default::default(),
    };
    assert_eq!(network.name, "home");
    let peer = Peer {
        state: "Established".to_string(),
        transport: Some("EnetUdp".to_string()),
        ..Peer::minimal(7)
    };
    assert_eq!(peer.rid, 7);
    let t = Traffic {
        frames_read: 9,
        frames_written: 6,
        frames_dispatched: 6,
        frames_invalid: 3,
    };
    assert_eq!(t.frames_read, 9);
    let known = Address::Known {
        ip: "26.0.0.1".to_string(),
        mac: None,
    };
    assert!(matches!(known, Address::Known { .. }));
    let unavailable_address = Address::Unavailable {
        reason: UnavailableReason::NoDaemon,
    };
    assert!(matches!(unavailable_address, Address::Unavailable { .. }));
    assert_eq!(
        ControlSessionPhase::Connected,
        ControlSessionPhase::Connected
    );
}
#[test]
fn snapshot_without_memberships_still_decodes_and_new_one_carries_them() {
    use rustmin_gui::backend::wire::IpcResponse;
    let base = r#"{"PresenceSnapshot":{"powered":true,"control_session":"SessionActive","active_network":null,"network_ids":{},"networks":["A","B"],"peers":[],"virtual_ip":null,"virtual_mac":null,"plano":null__M__}}"#;
    let old_format: IpcResponse = serde_json::from_str(&base.replace("__M__", "")).unwrap();
    let new_format: IpcResponse = serde_json::from_str(&base.replace(
        "__M__",
        r#","memberships":[{"name":"A","nid":"00","id":1,"peers":[7]},{"name":"B","nid":"01","id":2,"peers":[7,8]}]"#,
    ))
    .unwrap();
    let IpcResponse::PresenceSnapshot { memberships, .. } = old_format else {
        panic!()
    };
    assert!(memberships.is_empty());
    let IpcResponse::PresenceSnapshot { memberships, .. } = new_format else {
        panic!()
    };
    assert_eq!(memberships.len(), 2);
    assert_eq!(memberships[1].peers, vec![7, 8]);
}
