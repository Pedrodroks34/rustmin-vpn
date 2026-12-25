//! The daemon as the service runs it: with a state directory and without a frontend.

use super::*;
use crate::daemon::ipc::{ControlPhase, TransportMode, VpnState};
use crate::daemon::power::TestDir;

fn identity(server: [u8; 4]) -> DeviceIdentity {
    DeviceIdentity {
        rid: OWN_RID,
        vip: OWN_VIP,
        server,
        name: "node".to_string(),
        companion: [1u8; 16],
        credential: CREDENTIAL.to_vec(),
        legacy_credential: None,
    }
}

async fn service(b: &Broker, dir: &TestDir, server: [u8; 4]) -> (Daemon, Arc<DaemonContext>) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut cfg = crate::config::Config::default();
    cfg.interface.mock_mode = true;
    let socket = std::env::temp_dir().join(format!(
        "rustmin-automatic-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut daemon = Daemon::with_state_dir(cfg, dir.path().to_path_buf()).with_ipc_socket(socket);
    let ctx = daemon.context();
    *ctx.forced_identity.lock().await = Some(identity(server));
    *ctx.control_key_modulus.lock().await = Some(b.modulus.clone());
    daemon.start().await.unwrap();
    (daemon, ctx)
}

async fn vpn(ctx: &DaemonContext) -> VpnState {
    match ctx.presence_snapshot().await {
        IpcResponse::PresenceSnapshot { vpn, .. } => vpn,
        other => panic!("{other:?}"),
    }
}

fn failures(ctx: &DaemonContext, rid: u64) -> u32 {
    ctx.connections.status(rid).policy.failures
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restart_restores_the_vpn_and_an_explicit_leave_stays() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    assert_eq!(
        vpn(&ctx).await,
        VpnState::default(),
        "off until the user asks"
    );
    assert!(is_success(&power(&ctx, true).await));
    join_a_and_b(&ctx).await;
    assert!(is_success(&leave_network(&ctx, NETWORK_A).await));
    daemon.stop().await.unwrap();

    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    wait_networks(&ctx, &[NETWORK_B]).await;
    wait_member(&ctx, RID_PB, &[NID_B]).await;
    assert!(ctx.network_passwords.lock().await.is_empty());
    let state = vpn(&ctx).await;
    assert!(state.enabled);
    assert_eq!((state.control, state.error), (ControlPhase::Online, None));
    let events = b.session_events(b.session());
    assert!(!events.iter().any(|event| event.starts_with("joined")));
    assert!(is_success(&power(&ctx, false).await));
    daemon.stop().await.unwrap();

    let sessions = b.session();
    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        !ctx.connected.load(Ordering::SeqCst),
        "the user switched it off"
    );
    assert_eq!(b.session(), sessions, "a VPN that is off does not log in");
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_without_a_server_waits_and_then_logs_in() {
    let b = default_broker();
    b.with_state(|e| e.count_value.insert(NID_B));
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir, [127, 99, 98, 97]).await;
    assert!(is_success(&power(&ctx, true).await));
    wait_until(
        "failed login reported",
        Duration::from_secs(10),
        async || {
            let state = vpn(&ctx).await;
            state.control == ControlPhase::Waiting && state.error.is_some()
        },
    )
    .await;
    assert!(
        broker_networks(&ctx).await.is_empty(),
        "nothing is invented"
    );
    *ctx.forced_identity.lock().await = Some(identity(b.address));
    wait_until("login", Duration::from_secs(20), async || {
        vpn(&ctx).await.control == ControlPhase::Online
    })
    .await;
    wait_networks(&ctx, &[NETWORK_B]).await;
    assert_eq!(vpn(&ctx).await.error, None);
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn authorized_online_peers_are_dialed_without_a_request() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    assert!(is_success(&power(&ctx, true).await));
    join_a_and_b(&ctx).await;
    let (_silent, silent) = silent_listener(&format!("127.42.0.77:{PORT}"));
    let silent = silent.ip().to_string();
    let refuses = "127.42.0.78";
    let crowd: Vec<u64> = (0..12).map(|i| 3_700_100 + i).collect();
    for (i, rid) in crowd.iter().enumerate() {
        let server = if i < 6 { &silent } else { refuses };
        b.push_message(msg_member_served_by(
            NID_B,
            *rid,
            [26, 9, 9, i as u8 + 1],
            server,
        ));
        b.push_message(msg_presence(*rid, 1));
    }
    ctx.handle(IpcCommand::ClosePeerLink { rid: crowd[0] })
        .await;
    b.push_message(msg_member_served_by(
        NID_B,
        3_700_200,
        [26, 9, 9, 99],
        refuses,
    ));
    b.push_message(msg_presence(3_700_200, 0));

    let mut most = 0;
    let deadline = Instant::now() + Duration::from_secs(25);
    while Instant::now() < deadline && !crowd[6..].iter().all(|rid| failures(&ctx, *rid) > 1) {
        most = most.max(ctx.running_dials().await);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!((1..=8).contains(&most), "dials at the same time: {most}");
    let tried = crowd[6..].iter().filter(|rid| failures(&ctx, **rid) > 1);
    assert_eq!(tried.count(), 6, "peers that do not answer hold the others");
    assert_eq!(failures(&ctx, crowd[0]), 0, "closed by the user");
    assert_eq!(failures(&ctx, 3_700_200), 0, "offline");

    assert!(is_success(&power(&ctx, false).await));
    assert_eq!(ctx.running_dials().await, 0);
    assert!(ctx.connections.wanted().is_empty());
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_contradicted_membership_is_settled_by_a_new_login() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _pa = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    let _ps = open_channel(&plane, RID_PS, VIP_PS).await.unwrap();
    let sessions = b.session();
    let partial = b.with_state(|e| {
        e.links.retain(|(rid, _, _)| *rid != RID_PA);
        msg_snapshot(e, &[])
    });
    b.push_message(partial);
    wait_until("revocation", Duration::from_secs(15), async || {
        plane.view(RID_PA).is_none() && plane.admission_revision(RID_PA).is_err()
    })
    .await;
    assert_eq!(b.session(), sessions + 1, "one login decides");
    wait_member(&ctx, RID_PS, &[NID_A, NID_B]).await;
    assert!(plane.view(RID_PS).is_some_and(|link| !link.dead));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_partial_member_list_does_not_revoke_a_member_that_the_login_lists() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _pa = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    let sessions = b.session();
    let partial = b.with_state(|e| {
        let links = e.links.clone();
        e.links.retain(|(rid, _, _)| *rid != RID_PA);
        let partial = msg_snapshot(e, &[]);
        e.links = links;
        partial
    });
    b.push_message(partial.clone());
    wait_until("login", Duration::from_secs(15), async || {
        b.session() > sessions
    })
    .await;
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    b.push_message(partial);
    tokio::time::sleep(Duration::from_secs(7)).await;
    assert_eq!(b.session(), sessions + 1, "no login for every message");
    assert!(plane.view(RID_PA).is_some_and(|link| !link.dead));

    // The next message is true. The member goes with the first login that the limit allows.
    let real = b.with_state(|e| {
        e.links.retain(|(rid, _, _)| *rid != RID_PA);
        msg_snapshot(e, &[])
    });
    b.push_message(real);
    {
        let mut evidence = ctx.presence.lock().await;
        assert!(evidence.partial_lists_seen && RECONCILE_INTERVAL_PARTIAL <= MAX_UNCONFIRMED / 6);
        evidence.last_reconcile = evidence
            .last_reconcile
            .and_then(|at| at.checked_sub(RECONCILE_INTERVAL_PARTIAL));
    }
    wait_until("revocation", Duration::from_secs(15), async || {
        plane.view(RID_PA).is_none() && plane.admission_revision(RID_PA).is_err()
    })
    .await;
}

/// The clock of members without a confirmation must not start again with every login.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_login_that_confirms_nobody_does_not_extend_the_authorization() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    drop_control(&ctx).await;
    let mut evidence = ctx.presence.lock().await;
    let started = evidence.unconfirmed_since.expect("the clock runs");
    let generation = ctx.session_generation.load(Ordering::SeqCst);
    assert!(evidence.members.values().all(|m| m.generation < generation));
    evidence.end_unconfirmed_time(generation);
    assert_eq!(evidence.unconfirmed_since, Some(started));
    for member in evidence.members.values_mut() {
        member.generation = generation;
    }
    evidence.end_unconfirmed_time(generation);
    assert_eq!(evidence.unconfirmed_since, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_sessions_make_the_next_login_wait_longer() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    assert_eq!(ctx.short_sessions(), 0);
    ctx.record_login(0);
    assert_eq!(ctx.short_sessions(), 1);
    ctx.record_login(3);
    assert_eq!(ctx.short_sessions(), 4);
    *ctx.last_login.lock().unwrap() =
        Some((Instant::now().checked_sub(STABLE_SESSION).unwrap(), 3));
    assert_eq!(ctx.short_sessions(), 0, "the last one was stable");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_identity_ends_every_authorization() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _pb = open_channel(&plane, RID_PB, VIP_PB).await.unwrap();
    b.push_message(msg_session_closed(1));
    wait_until("revocation", Duration::from_secs(5), async || {
        plane.rids().is_empty() && plane.admission_revision(RID_PB).is_err()
    })
    .await;
    assert_eq!(vpn(&ctx).await.control, ControlPhase::Replaced);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn members_that_no_session_confirms_lose_their_authorization() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _pb = open_channel(&plane, RID_PB, VIP_PB).await.unwrap();
    ctx.revoke_unconfirmed(Duration::ZERO).await;
    assert!(plane.view(RID_PB).is_some(), "a live session confirms them");
    drop_control(&ctx).await;
    ctx.revoke_unconfirmed(MAX_UNCONFIRMED).await;
    assert!(
        plane.view(RID_PB).is_some(),
        "a short outage keeps the link"
    );
    ctx.revoke_unconfirmed(Duration::ZERO).await;
    assert!(plane.view(RID_PB).is_none());
    assert!(plane.admission_revision(RID_PB).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_chosen_transport_is_reported_and_unknown_peers_are_refused() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let set = async |rid, mode| ctx.handle(IpcCommand::SetPeerTransport { rid, mode }).await;
    assert!(is_success(&set(RID_PB, TransportMode::Relay).await));
    let IpcResponse::PresenceSnapshot { peers, .. } = ctx.presence_snapshot().await else {
        panic!("snapshot");
    };
    let mode = |rid| peers.iter().find(|p| p.rid == rid).unwrap().policy.mode;
    assert_eq!(mode(RID_PB), TransportMode::Relay);
    assert_eq!(mode(RID_PA), TransportMode::Automatic);
    let unknown = set(999, TransportMode::Tcp).await;
    assert!(matches!(unknown, IpcResponse::Error { code: 404, .. }));

    // Leaving the network must not leave an automatic connection behind.
    assert!(is_success(&leave_network(&ctx, NETWORK_B).await));
    assert!(ctx.connections.wanted().is_empty());
}

/// The server may have applied a leave whose answer got lost: the next login must not undo it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_without_an_answer_is_not_joined_again() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let sessions = b.session();
    b.with_state(|e| e.lose_leave_answer = true);
    let answer = leave_network(&ctx, NETWORK_A).await;
    assert!(matches!(answer, IpcResponse::Error { .. }), "{answer:?}");
    wait_until("login", Duration::from_secs(20), async || {
        b.session() > sessions && ctx.control_was_active()
    })
    .await;
    wait_member(&ctx, RID_PB, &[NID_B]).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    b.with_state(|e| assert!(!e.count_value.contains(&NID_A), "joined again"));
    let networks = broker_networks(&ctx).await;
    assert_eq!(networks, vec![NETWORK_B.to_string()]);
}

async fn unanswered_leave(applied: bool) -> (Broker, Arc<DaemonContext>, ContextGuard) {
    let b = default_broker();
    let (ctx, guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let sessions = b.session();
    b.with_state(|e| e.silent_leave = Some(applied));
    let answer = leave_network(&ctx, NETWORK_A).await;
    assert!(matches!(answer, IpcResponse::Error { .. }), "{answer:?}");
    assert_eq!(b.session(), sessions, "the session is still the same");
    wait_until("one login decides", Duration::from_secs(20), async || {
        b.session() > sessions && ctx.control_was_active()
    })
    .await;
    (b, ctx, guard)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_leave_that_the_service_applied_ends_the_authorization() {
    let (b, ctx, _guard) = unanswered_leave(true).await;
    let plane = plane_of(&ctx).await;
    wait_until("revocation", Duration::from_secs(10), async || {
        plane.admission_revision(RID_PA).is_err()
    })
    .await;
    wait_member(&ctx, RID_PS, &[NID_B]).await;
    b.with_state(|e| assert!(!e.count_value.contains(&NID_A), "joined again"));
}

/// Such a leave says nothing about the lists of the service, so a later removal must not wait
/// for the longer limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unanswered_leave_without_effect_does_not_count_as_a_partial_list() {
    let (_b, ctx, _guard) = unanswered_leave(false).await;
    wait_until("login applied", Duration::from_secs(10), async || {
        ctx.presence.lock().await.contested.is_empty()
    })
    .await;
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    assert!(!ctx.presence.lock().await.partial_lists_seen);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_identity_at_the_login_ends_every_authorization() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    assert!(is_success(&power(&ctx, true).await));
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _pb = open_channel(&plane, RID_PB, VIP_PB).await.unwrap();
    b.with_state(|e| {
        e.replaced_at_login = true;
        e.session += 1;
    });
    wait_until("revocation", Duration::from_secs(10), async || {
        plane.rids().is_empty() && plane.admission_revision(RID_PB).is_err()
    })
    .await;
    assert_eq!(vpn(&ctx).await.control, ControlPhase::Replaced);
    let sessions = b.session();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(b.session(), sessions, "the daemon fought for the identity");
    daemon.stop().await.unwrap();
}

/// The login does not list network A, and each attempt to join it again loses the session. Its
/// members are never confirmed, so their limit must run from the first loss.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn repeated_losses_during_the_rejoin_do_not_extend_the_authorization() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    assert!(is_success(&power(&ctx, true).await));
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _pa = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    let sessions = b.with_state(|e| {
        e.count_value.remove(&NID_A);
        e.lose_joins = true;
        e.session += 1;
        e.session
    });
    wait_until("loss noticed", Duration::from_secs(10), async || {
        ctx.presence.lock().await.unconfirmed_since.is_some()
    })
    .await;
    let started = ctx.presence.lock().await.unconfirmed_since.unwrap();
    wait_until("three lost rejoins", Duration::from_secs(40), async || {
        (sessions + 1..=b.session())
            .filter(|session| {
                let events = b.session_events(*session);
                events.iter().any(|event| event.starts_with("join"))
            })
            .count()
            >= 3
    })
    .await;
    assert_eq!(ctx.presence.lock().await.unconfirmed_since, Some(started));
    assert!(plane.admission_revision(RID_PA).is_ok(), "not yet decided");
    ctx.revoke_unconfirmed(boot_time().saturating_sub(started))
        .await;
    assert!(plane.admission_revision(RID_PA).is_err());
    assert!(plane.view(RID_PA).is_none());
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_from_before_a_loss_or_a_revocation_is_not_stored() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let offer = |cid| crate::protocol::control::NewConnection {
        cid,
        rid: RID_PA,
        secret: secret_of(RID_PA),
    };
    let generation = ctx.session_generation.load(Ordering::SeqCst);
    assert!(!ctx.register_offer(&offer(1), generation - 1).await.unwrap());
    assert!(ctx.expected_links.lock().await.is_empty());
    assert!(ctx.register_offer(&offer(2), generation).await.unwrap());

    // The revocation runs after the offer read the roster.
    let roster = ctx.roster.lock().await.get(&RID_PA).cloned().unwrap();
    ctx.revoke_peer_authorization(RID_PA).await;
    assert!(ctx.expected_links.lock().await.is_empty());
    ctx.roster.lock().await.insert(RID_PA, roster);
    assert!(!ctx.register_offer(&offer(3), generation).await.unwrap());
    assert!(ctx.expected_links.lock().await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_member_can_have_a_link() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    let plane = plane_of(&ctx).await;
    assert!(plane.admission_revision(RID_PA).is_err(), "no membership");
    assert!(open_channel(&plane, RID_PA, VIP_PA).await.is_err());
    join_a_and_b(&ctx).await;
    let first = plane.admission_revision(RID_PA).unwrap();
    assert!(is_success(&leave_network(&ctx, NETWORK_A).await));
    assert!(plane.admission_revision(RID_PA).is_err());
    let joined = join(&ctx, NETWORK_A, PASSWORD_A).await;
    assert!(is_success(&joined));
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    assert!(
        plane.admission_revision(RID_PA).unwrap() > first,
        "work from before the leave stays refused"
    );
}

#[test]
fn the_list_of_left_networks_has_a_limit() {
    let mut evidence = PresenceEvidence::default();
    for i in 0..MAX_LEFT_NETWORKS as u128 + 10 {
        evidence.mark_left(i.to_be_bytes());
        assert!(evidence.left_networks.contains(&i.to_be_bytes()));
    }
    assert_eq!(evidence.left_networks.len(), MAX_LEFT_NETWORKS);
    evidence.mark_left([0; 16]);
    assert!(evidence.left_networks.contains(&[0; 16]));
}

async fn new_plane(ctx: &DaemonContext, old: &Arc<DataPlane>) -> Arc<DataPlane> {
    wait_until("a new interface", Duration::from_secs(15), async || {
        let plane = ctx.plane.lock().await.clone();
        plane.is_some_and(|plane| !Arc::ptr_eq(&plane, old) && !plane.closing())
    })
    .await;
    plane_of(ctx).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_interface_and_its_networks_come_back() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    assert!(is_success(&power(&ctx, true).await));
    join_a_and_b(&ctx).await;
    let old = plane_of(&ctx).await;
    let _pb = open_channel(&old, RID_PB, VIP_PB).await.unwrap();
    old.close();
    let plane = new_plane(&ctx, &old).await;
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
    wait_member(&ctx, RID_PB, &[NID_B]).await;
    assert!(plane.view(RID_PB).is_none(), "the old link is gone");
    assert!(plane.admission_revision(RID_PB).is_ok());
    wait_until("no error left", Duration::from_secs(5), async || {
        vpn(&ctx).await.error.is_none()
    })
    .await;
    daemon.stop().await.unwrap();
}

/// Only a request of the user may take the identity back from another device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_interface_does_not_take_a_replaced_identity_back() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    assert!(is_success(&power(&ctx, true).await));
    join_a_and_b(&ctx).await;
    b.push_message(msg_session_closed(1));
    wait_until("replacement noticed", Duration::from_secs(5), async || {
        ctx.session_replaced.load(Ordering::SeqCst)
    })
    .await;
    let sessions = b.session();
    let old = plane_of(&ctx).await;
    old.close();
    new_plane(&ctx, &old).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(b.session(), sessions, "the daemon fought for the identity");
    assert_eq!(vpn(&ctx).await.control, ControlPhase::Replaced);
    assert!(is_success(&power(&ctx, false).await));
    assert!(is_success(&power(&ctx, true).await));
    wait_until("login of the user", Duration::from_secs(10), async || {
        b.session() > sessions && ctx.control_was_active()
    })
    .await;
    daemon.stop().await.unwrap();
}

/// A change of the VIP revokes the peer and admits it again. Work that already read the old
/// address must not go on under the new admission.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_offer_that_crosses_a_new_admission_is_not_used() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let offer = crate::protocol::control::NewConnection {
        cid: 7,
        rid: RID_PA,
        secret: secret_of(RID_PA),
    };
    let generation = ctx.session_generation.load(Ordering::SeqCst);
    let roster = ctx.roster.lock().await;
    let stored = tokio::spawn({
        let (ctx, offer) = (ctx.clone(), offer.clone());
        async move { ctx.register_offer(&offer, generation).await }
    });
    let accepted = tokio::spawn({
        let ctx = ctx.clone();
        async move { ctx.start_inbound_acceptance(offer).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    plane.revoke_admission(RID_PA).await;
    plane.restore_admission(RID_PA);
    drop(roster);
    assert!(!stored.await.unwrap().unwrap());
    accepted.await.unwrap();
    assert!(ctx.expected_links.lock().await.is_empty());
    assert!(ctx.inbound_accepts.lock().await.is_empty());
}

/// A link of the given route. The other end answers and stays open while the value lives.
async fn linked_over(
    plane: &Arc<DataPlane>,
    rid: u64,
    vip: [u8; 4],
    route: &'static str,
) -> PeerLink {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let args = PeerLinkParams {
        own_rid: rid,
        peer_rid: plane.current_own_rid(),
        own_vip: vip,
        peer_vip: plane.local_node().vip,
        secret: secret_of(rid),
    };
    let other_end = tokio::spawn(async move {
        let stream = tokio::net::TcpStream::connect(address).await.unwrap();
        let (r, w) = split_tcp(stream.into_std().unwrap()).unwrap();
        PeerLink::open(r, w, args).await.unwrap()
    });
    let (stream, _) = listener.accept().await.unwrap();
    let (r, w) = split_tcp(stream.into_std().unwrap()).unwrap();
    let revision = plane.admission_revision(rid).unwrap();
    plane
        .accept_link_with_route(r, w, rid, vip, secret_of(rid), revision, Some(route), None)
        .await
        .unwrap();
    other_end.await.unwrap()
}

/// Peers with a link over the relay and a broker that accepts dials and never answers.
async fn relayed_peers<const N: usize>(
    b: &Broker,
    ctx: &Arc<DaemonContext>,
    server: &str,
    peers: [([u8; 16], u64, [u8; 4]); N],
) -> (std::net::TcpListener, [PeerLink; N]) {
    assert!(is_success(&power(ctx, true).await));
    join_a_and_b(ctx).await;
    let plane = plane_of(ctx).await;
    let mut links = Vec::new();
    for (_, rid, vip) in peers {
        links.push(linked_over(&plane, rid, vip, "relay").await);
    }
    let (listener, _) = silent_listener(&format!("{server}:{PORT}"));
    listener.set_nonblocking(true).unwrap();
    for (nid, rid, vip) in peers {
        b.push_message(msg_member_served_by(nid, rid, vip, server));
        b.push_message(msg_presence(rid, 1));
    }
    wait_until("servers and links", Duration::from_secs(5), async || {
        let roster = ctx.roster.lock().await;
        peers.iter().all(|(_, rid, _)| {
            roster.get(rid).is_some_and(|peer| peer.server.is_some())
                && ctx.connections.direct_retry_planned(*rid)
        })
    })
    .await;
    (listener, links.try_into().ok().unwrap())
}

async fn next_dial(server: &std::net::TcpListener) -> TcpStream {
    let mut dial = None;
    wait_until("a dial", Duration::from_secs(8), async || {
        dial = dial.take().or(server.accept().ok());
        dial.is_some()
    })
    .await;
    dial.unwrap().0
}

/// The peer may have been unreachable for a moment only. The relay stays in use meanwhile, and an
/// attempt without a result is not a failure of the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_over_the_relay_tries_a_direct_path_again() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    let peers = [(NID_B, RID_PB, VIP_PB)];
    let (server, _relayed) = relayed_peers(&b, &ctx, "127.42.0.79", peers).await;
    let plane = plane_of(&ctx).await;
    let _direct = linked_over(&plane, RID_PA, VIP_PA, "TCP").await;
    b.push_message(msg_member_served_by(NID_A, RID_PA, VIP_PA, "127.42.0.79"));
    b.push_message(msg_presence(RID_PA, 1));
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(server.accept().is_err(), "a working link is left alone");

    assert!(ctx.connections.direct_retry_now(RID_PB));
    assert!(!ctx.connections.direct_retry_now(RID_PA));
    let attempt = next_dial(&server).await;
    assert!(ctx.dials.lock().await.contains_key(&RID_PB));
    assert!(!plane.link(RID_PB).unwrap().dead);
    drop(attempt);
    wait_until(
        "the end of the attempt",
        Duration::from_secs(15),
        async || ctx.dials.lock().await.is_empty(),
    )
    .await;
    let link = plane.link(RID_PB).unwrap();
    assert_eq!((link.route.as_deref(), link.dead), (Some("relay"), false));
    assert_eq!(failures(&ctx, RID_PB), 0);
    assert!(ctx.orchestrator.view(RID_PB).is_none(), "nothing to report");
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(server.accept().is_err(), "the next attempt has to wait");
    daemon.stop().await.unwrap();
}

/// The broker of a peer. It offers a relay at once and the direct address only when the relay
/// would already be in use.
fn offer_paths(
    server: &std::net::TcpListener,
    relay: std::net::SocketAddr,
    direct: Vec<std::net::SocketAddr>,
    cid: u64,
) -> anyhow::Result<()> {
    server.set_nonblocking(false)?;
    let (stream, _) = server.accept()?;
    server.set_nonblocking(true)?;
    let clock = stream.try_clone()?;
    let auth = Authenticator {
        secret_bytes: Box::new(move |_p, _i| Some(ShCredential::Password(CREDENTIAL.to_vec()))),
    };
    let accepted = accept_server(
        stream.try_clone()?,
        stream,
        vec![0u8; 65536],
        vec![0u8; 65536],
        &PrivateKey::from_rsa(test_rsa()),
        &auth,
        &[3u8; 16],
        &[5u8; 64],
    )
    .map_err(|e| anyhow::anyhow!("accept_server: {e}"))?;
    let mut session: SecureSession<TcpStream, TcpStream> = accepted.session;
    let send = |session: &mut SecureSession<TcpStream, TcpStream>, msg: Vec<u8>| {
        session.send(&msg).map_err(|e| anyhow::anyhow!("send: {e}"))
    };
    session
        .receive()
        .map_err(|e| anyhow::anyhow!("login: {e}"))?;
    send(&mut session, msg_login_complete())?;
    send(&mut session, msg_offer(cid, RID_PB))?;
    clock.set_read_timeout(Some(Duration::from_millis(100)))?;
    let mut relay_offered = None;
    let mut announced = false;
    loop {
        match receive_one_message(&mut session) {
            Some(Ok(msg)) if opcode(&msg) == Some(ClientOp::RelayRequest as u32) => {
                send(&mut session, msg_relay_offer(cid, relay))?;
                relay_offered = Some(Instant::now());
            }
            Some(Err(())) => return Ok(()),
            _ => {}
        }
        if !announced && relay_offered.is_some_and(|at| at.elapsed() > Duration::from_secs(6)) {
            let candidates = crate::protocol::control::TcpCandidates {
                cid,
                candidates: direct.clone(),
            };
            send(&mut session, candidates.as_bytes())?;
            announced = true;
        }
    }
}

/// The peer answers on one of two direct addresses. The other one accepts and stays silent.
async fn leave_the_relay(broker_address: &str, peer_closes_the_relay: bool) {
    const CID: u64 = 0x4242_0000_0001;
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    let peers = [(NID_B, RID_PB, VIP_PB)];
    let (server, [relayed]) = relayed_peers(&b, &ctx, broker_address, peers).await;
    let plane = plane_of(&ctx).await;
    let (relay, relay_address) = silent_listener("127.0.0.1:0");
    relay.set_nonblocking(true).unwrap();
    let (_silent, silent_address) = silent_listener("127.0.0.1:0");
    let direct = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addresses = vec![silent_address, direct.local_addr().unwrap()];
    let broker = std::thread::spawn(move || {
        offer_paths(&server, relay_address, addresses, CID)?;
        anyhow::Ok(server)
    });
    let args = PeerLinkParams {
        own_rid: RID_PB,
        peer_rid: plane.current_own_rid(),
        own_vip: VIP_PB,
        peer_vip: plane.local_node().vip,
        secret: secret_of(RID_PB),
    };
    let peer = tokio::spawn(async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut stream, _) = direct.accept().await.unwrap();
        let mut preamble = [0u8; crate::peer::direct_tcp::PREAMBLE_SIZE];
        stream.read_exact(&mut preamble).await.unwrap();
        let answer = crate::peer::direct_tcp::preamble_response(&preamble);
        stream.write_all(&answer).await.unwrap();
        let (r, w) = split_tcp(stream.into_std().unwrap()).unwrap();
        let link = PeerLink::accept(r, w, args).await.unwrap();
        let relayed = (!peer_closes_the_relay).then_some(relayed);
        (link, relayed, Instant::now())
    });

    assert!(ctx.connections.direct_retry_now(RID_PB));
    wait_until("the direct link", Duration::from_secs(15), async || {
        let link = plane.link(RID_PB).filter(|link| !link.dead);
        assert!(link.is_some() || peer_closes_the_relay, "still connected");
        link.is_some_and(|link| link.route.as_deref() == Some("TCP"))
    })
    .await;
    let registered = Instant::now();
    let (_direct, _relayed, authenticated) = peer.await.unwrap();
    let gap = registered.saturating_duration_since(authenticated);
    assert!(gap < Duration::from_secs(1), "no link for {gap:?}");
    assert!(relay.accept().is_err(), "the relay is already in use");
    wait_until("the end of the dial", Duration::from_secs(5), async || {
        ctx.dials.lock().await.is_empty() && !ctx.connections.direct_retry_planned(RID_PB)
    })
    .await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let link = plane.link(RID_PB).unwrap();
    assert_eq!((link.route.as_deref(), link.dead), (Some("TCP"), false));
    let server = broker.join().unwrap().unwrap();
    assert!(server.accept().is_err(), "one attempt was enough");
    assert_eq!(failures(&ctx, RID_PB), 0);
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_path_replaces_the_relay_without_using_the_relay_again() {
    leave_the_relay("127.42.0.80", false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_closes_the_relay_first_keeps_the_new_link() {
    leave_the_relay("127.42.0.83", true).await;
}

/// The peer closes the relay when the handshake of the new path ends at its side, which can be
/// before the end at this side.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attempt_in_the_handshake_goes_on_without_the_relay() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    let peers = [(NID_B, RID_PB, VIP_PB)];
    let (server, [relayed]) = relayed_peers(&b, &ctx, "127.42.0.84", peers).await;
    assert!(ctx.connections.direct_retry_now(RID_PB));
    let _attempt = next_dial(&server).await;
    ctx.orchestrator.handshake_for_tests(RID_PB, true);
    drop(relayed);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(server.accept().is_err(), "the attempt goes on");
    assert_eq!(failures(&ctx, RID_PB), 0, "a replaced link is not a loss");
    ctx.orchestrator.handshake_for_tests(RID_PB, false);
    let _full = next_dial(&server).await;
    daemon.stop().await.unwrap();
}

/// An attempt to leave the relay has no relay to fall back to.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_ends_during_an_attempt_does_not_wait_for_it() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    let peers = [(NID_B, RID_PB, VIP_PB), (NID_A, RID_PA, VIP_PA)];
    let (server, [dialed, _offered]) = relayed_peers(&b, &ctx, "127.42.0.81", peers).await;

    assert!(ctx.connections.direct_retry_now(RID_PB));
    let _attempt = next_dial(&server).await;
    drop(dialed);
    let _full = next_dial(&server).await;
    assert!(ctx.dials.lock().await.contains_key(&RID_PB));

    assert!(ctx.connections.direct_retry_now(RID_PA));
    let _attempt = next_dial(&server).await;
    b.push_message(msg_offer(9, RID_PA));
    wait_until("the offer waits", Duration::from_secs(5), async || {
        ctx.connections.holds_offer(RID_PA)
    })
    .await;
    // As after a suspend: the link is removed and not reported as dead.
    plane_of(&ctx).await.remove(RID_PA);
    wait_until("the offer is used", Duration::from_secs(5), async || {
        let accepts = ctx.inbound_accepts.lock().await;
        accepts.values().any(|acceptance| acceptance.rid == RID_PA)
    })
    .await;
    daemon.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn attempts_to_leave_the_relay_keep_places_for_other_peers() {
    let b = default_broker();
    let dir = TestDir::new();
    let (mut daemon, ctx) = service(&b, &dir, b.address).await;
    let peers = [
        (NID_B, RID_PB, VIP_PB),
        (NID_A, RID_PA, VIP_PA),
        (NID_A, RID_PS, VIP_PS),
    ];
    let (server, _links) = relayed_peers(&b, &ctx, "127.42.0.82", peers).await;
    for (_, rid, _) in peers {
        assert!(ctx.connections.direct_retry_now(rid));
    }
    let first = next_dial(&server).await;
    let _second = next_dial(&server).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(server.accept().is_err(), "two at the same time");
    assert_eq!(ctx.running_dials().await, 2);
    drop(first);
    let _third = next_dial(&server).await;
    daemon.stop().await.unwrap();
}
