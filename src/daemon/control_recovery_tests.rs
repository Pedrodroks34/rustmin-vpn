use super::*;

async fn first_request_fails(session_survives: bool) {
    let b = default_broker();
    b.with_state(|e| {
        e.count_value.insert(NID_A);
        e.count_value.insert(NID_B);
        if session_survives {
            e.refuse.insert(NETWORK_C.to_string());
        } else {
            e.hold.insert(NETWORK_C.to_string());
        }
    });
    let (ctx, _guard) = daemon_no_broker(&b).await;
    let joiner = {
        let ctx = ctx.clone();
        tokio::spawn(async move { join(&ctx, NETWORK_C, PASSWORD_C).await })
    };
    if !session_survives {
        wait_until("held join", Duration::from_secs(5), async || {
            b.with_state(|e| e.log.iter().any(|(_, t)| t == "join network-c"))
        })
        .await;
        ctx.control_streams.interrupt();
    }
    assert!(!is_success(&joiner.await.unwrap()));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let plane = plane_of(&ctx).await;
    let _only_a = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    assert!(plane.view(RID_PA).is_some_and(|v| !v.dead));
    b.with_state(|e| {
        e.count_value.remove(&NID_A);
        e.hold.clear();
        e.refuse.clear();
        e.session += 1;
    });
    let before = b.session();
    tokio::time::sleep(Duration::from_secs(8)).await;
    let reconnected = b.session() > before;
    let linked = plane.view(RID_PA).is_some_and(|v| !v.dead);
    assert!(reconnected, "the control loss was not recovered");
    assert!(!linked, "a peer of a lost network kept its link");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_first_join_is_supervised() {
    first_request_fails(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_join_that_ends_the_session_is_supervised() {
    first_request_fails(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_after_a_dead_user_session_reconciles() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let _only_a = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
    assert!(plane.view(RID_PA).is_some_and(|v| !v.dead));
    b.with_state(|e| {
        e.hold.insert(NETWORK_C.to_string());
        e.session += 1;
    });
    wait_until("control loss", Duration::from_secs(4), async || {
        !ctx.control_was_active() && !ctx.presence.lock().await.networks_at_loss.is_empty()
    })
    .await;
    let joiner = {
        let ctx = ctx.clone();
        tokio::spawn(async move { join(&ctx, NETWORK_C, PASSWORD_C).await })
    };
    wait_until("held join", Duration::from_secs(5), async || {
        b.with_state(|e| e.log.iter().any(|(_, t)| t == "join network-c"))
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1600)).await;
    b.with_state(|e| {
        e.count_value.clear();
        e.refuse.insert(NETWORK_A.to_string());
        e.refuse.insert(NETWORK_B.to_string());
    });
    ctx.control_streams.interrupt();
    assert!(!is_success(&joiner.await.unwrap()));
    tokio::time::sleep(Duration::from_secs(6)).await;
    let linked = plane.view(RID_PA).is_some_and(|v| !v.dead);
    assert!(!linked, "a peer of a lost network kept its link");
}

fn broker_and_peer(server_ip: [u8; 4], own_vip: [u8; 4]) -> std::thread::JoinHandle<()> {
    use crate::peer::direct_tcp::preamble_response;
    use std::io::{Read, Write};
    let rsa = test_rsa();
    let listener = std::net::TcpListener::bind((Ipv4Addr::from(server_ip), PORT)).unwrap();
    let handle = tokio::runtime::Handle::current();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let auth = Authenticator {
            secret_bytes: Box::new(|_, _| Some(ShCredential::Password(CREDENTIAL.to_vec()))),
        };
        let accepted = accept_server(
            stream.try_clone().unwrap(),
            stream,
            vec![0u8; 65536],
            vec![0u8; 65536],
            &PrivateKey::from_rsa(rsa),
            &auth,
            &[3u8; 16],
            &[5u8; 64],
        )
        .unwrap();
        assert_eq!(accepted.purpose, 5);
        let mut session: SecureSession<TcpStream, TcpStream> = accepted.session;
        session.receive().unwrap();
        session.send(&msg_login_complete()).unwrap();
        session.send(&msg_offer(99, RID_PA)).unwrap();
        let peer = std::net::TcpListener::bind((Ipv4Addr::from(server_ip), 0)).unwrap();
        session
            .send(
                &crate::protocol::control::TcpCandidates {
                    cid: 99,
                    candidates: vec![peer.local_addr().unwrap()],
                }
                .as_bytes(),
            )
            .unwrap();
        let (mut stream, _) = peer.accept().unwrap();
        let mut preamble = [0u8; crate::peer::direct_tcp::PREAMBLE_SIZE];
        stream.read_exact(&mut preamble).unwrap();
        stream.write_all(&preamble_response(&preamble)).unwrap();
        let (r, w) = split_tcp(stream).unwrap();
        let _link = handle.block_on(PeerLink::accept(
            r,
            w,
            PeerLinkParams {
                own_rid: RID_PA,
                peer_rid: OWN_RID,
                own_vip,
                peer_vip: OWN_VIP,
                secret: secret_of(RID_PA),
            },
        ));
        std::thread::sleep(Duration::from_secs(3));
        drop(session);
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_does_not_register_the_previous_vip() {
    vip_change_during_a_reconnect([127, 38, 0, 1], VIP_PA).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_to_a_peer_that_uses_its_new_vip() {
    vip_change_during_a_reconnect([127, 38, 0, 2], [26, 37, 0, 61]).await;
}

async fn vip_change_during_a_reconnect(server_ip: [u8; 4], peer_uses: [u8; 4]) {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let server = broker_and_peer(server_ip, peer_uses);
    let address = Ipv4Addr::from(server_ip).to_string();
    b.push_message(msg_member_served_by(NID_A, RID_PA, VIP_PA, &address));
    wait_until("server of the peer", Duration::from_secs(5), async || {
        let roster = ctx.roster.lock().await;
        roster.get(&RID_PA).is_some_and(|p| p.server.is_some())
    })
    .await;
    stop_pump(&ctx).await;
    let slot = ctx.control_session_slot.lock().await;
    let reconnect = {
        let ctx = ctx.clone();
        tokio::spawn(async move { ctx.negotiate_peer_via_broker(RID_PA, false).await })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    let generation = ctx.session_generation.load(Ordering::SeqCst);
    for message in [
        msg_member_served_by(NID_A, RID_PA, [26, 37, 0, 61], &address),
        msg_member_upsert(NID_A, RID_PA2, VIP_PA),
    ] {
        let message = crate::protocol::control::ServerMessage::from_bytes(&message).unwrap();
        ctx.apply_server_message(generation, message).await;
    }
    drop(slot);
    let outcome = reconnect.await.unwrap();
    let link = plane.view(RID_PA).filter(|v| !v.dead).map(|v| v.vip);
    let owner = ctx.roster.lock().await.get(&RID_PA2).and_then(|p| p.vip);
    assert_eq!(owner, Some(VIP_PA));
    if outcome.is_ok() {
        server.join().unwrap();
    }
    assert_ne!(
        link,
        Some(VIP_PA),
        "registered with an address of another peer"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn power_on_after_two_power_offs_wins() {
    // On a busy computer the first power-off can end before the power-on. Then the order that
    // this test needs did not happen, and it is arranged again.
    for _ in 0..5 {
        let b = default_broker();
        let (ctx, _guard) = daemon_no_broker(&b).await;
        join_a_and_b(&ctx).await;
        let plane = plane_of(&ctx).await;
        let _link = open_channel(&plane, RID_PA, VIP_PA).await.unwrap();
        drop(plane);
        let mut offs = Vec::new();
        for _ in 0..2 {
            let ctx = ctx.clone();
            offs.push(tokio::spawn(async move { power(&ctx, false).await }));
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        let overlapped = !offs[0].is_finished();
        let on = power(&ctx, true).await;
        assert!(is_success(&on), "{on:?}");
        if overlapped {
            return;
        }
    }
    panic!("the first power-off always ended too early");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn power_off_during_an_adopted_session_leaves_nothing() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    b.with_state(|e| {
        e.hold.insert(NETWORK_C.to_string());
        e.session += 1;
    });
    wait_until("control loss", Duration::from_secs(4), async || {
        !ctx.control_was_active()
    })
    .await;
    let joiner = {
        let ctx = ctx.clone();
        tokio::spawn(async move { join(&ctx, NETWORK_C, PASSWORD_C).await })
    };
    wait_until("held join", Duration::from_secs(5), async || {
        b.with_state(|e| e.log.iter().any(|(_, t)| t == "join network-c"))
    })
    .await;
    assert!(is_success(&power(&ctx, false).await));
    assert!(!is_success(&joiner.await.unwrap()));
    tokio::time::sleep(Duration::from_secs(3)).await;
    let evidence = ctx.presence.lock().await;
    assert!(evidence.broker_networks.is_empty() && evidence.members.is_empty());
    assert!(!ctx.control_was_active());
    assert!(ctx.control_session_slot.lock().await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replaced_session_leaves_no_pending_offer() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    stop_pump(&ctx).await;
    let generation = ctx.session_generation.load(Ordering::SeqCst);
    let offer = crate::protocol::control::ServerMessage::from_bytes(&msg_offer(51_000, RID_PA));
    ctx.apply_server_message(generation, offer.unwrap()).await;
    assert!(ctx.expected_links.lock().await.contains_key(&RID_PA));
    b.with_state(|e| e.session += 1);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!is_success(&join(&ctx, NETWORK_C, PASSWORD_C).await));
    let second = join(&ctx, NETWORK_C, PASSWORD_C).await;
    assert!(is_success(&second), "{second:?}");
    let pending = ctx.expected_links.lock().await.contains_key(&RID_PA);
    assert!(!pending, "an offer of the ended session is still pending");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_membership_is_recorded_before_the_session_is_released() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_B, PASSWORD_B).await));
    tokio::time::sleep(Duration::from_millis(700)).await;
    let epoch = ctx.power_epoch.load(Ordering::SeqCst);
    // The record waits for this lock.
    let recording = ctx.joined_networks.lock().await;
    let joiner = {
        let ctx = ctx.clone();
        tokio::spawn(async move {
            ctx.join_over_session(
                epoch,
                NETWORK_A,
                JoinAccess::Password(PASSWORD_A),
                JoinOrigin::User,
            )
            .await
        })
    };
    wait_until("join confirmed", Duration::from_secs(5), async || {
        b.with_state(|e| {
            e.log
                .iter()
                .any(|(_, t)| *t == format!("joined {NETWORK_A}"))
        })
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let start = Instant::now();
    let mut released = false;
    while start.elapsed() < Duration::from_millis(500) {
        released |= ctx.control_session_slot.try_lock().is_ok();
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    drop(recording);
    let (_, recorded) = joiner.await.unwrap().unwrap();
    assert!(recorded);
    assert!(!released, "a removal could be applied before the record");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopping_daemon_does_not_power_on() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    assert!(is_success(&power(&ctx, false).await));
    ctx.stopping.store(true, Ordering::SeqCst);
    let on = power(&ctx, true).await;
    assert!(matches!(on, IpcResponse::Error { code: 503, .. }), "{on:?}");
    assert!(ctx.plane.lock().await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn power_off_during_a_registration_wins() {
    let ctx = Daemon::new(crate::config::Config::default()).context();
    *ctx.forced_identity.lock().await = Some(DeviceIdentity {
        rid: OWN_RID,
        vip: OWN_VIP,
        server: [127, 0, 0, 1],
        name: "node".to_string(),
        companion: [1u8; 16],
        credential: CREDENTIAL.to_vec(),
        legacy_credential: None,
    });
    let registering = ctx.network_change_lock.lock().await;
    let on = {
        let ctx = ctx.clone();
        tokio::spawn(async move { power(&ctx, true).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(is_success(&power(&ctx, false).await));
    drop(registering);
    let on = on.await.unwrap();
    assert!(matches!(on, IpcResponse::Error { code: 409, .. }), "{on:?}");
    assert!(!ctx.connected.load(Ordering::SeqCst));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_acceptances_are_bounded() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let waiting = || tokio::spawn(std::future::pending::<()>());
    for i in 0..MAX_EXPECTED_LINKS as u64 {
        let (cid, rid) = (60_000 + i, 70_000 + i);
        let (inbound, _) = crate::orchestration::inbound::InboundCandidates::new(cid);
        let task = waiting();
        let acceptance = InboundAcceptance { rid, inbound, task };
        ctx.inbound_accepts.lock().await.insert(cid, acceptance);
        let acceptance = RelayAcceptance {
            rid,
            task: waiting(),
        };
        ctx.relay_accepts.lock().await.insert(cid, acceptance);
    }
    let (_relay, relay_address) = silent_listener("127.0.0.1:0");
    let generation = ctx.session_generation.load(Ordering::SeqCst);
    for message in [
        msg_offer(61_000, RID_PA),
        msg_relay_offer(61_000, relay_address),
    ] {
        let message = crate::protocol::control::ServerMessage::from_bytes(&message).unwrap();
        ctx.apply_server_message(generation, message).await;
    }
    assert!(ctx.expected_links.lock().await.contains_key(&RID_PA));
    let inbound = ctx.inbound_accepts.lock().await.len();
    let relay = ctx.relay_accepts.lock().await.len();
    assert_eq!((inbound, relay), (MAX_EXPECTED_LINKS, MAX_EXPECTED_LINKS));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_moved_vip_is_admitted_after_its_old_work_ends() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let before = plane.admission_revision(RID_PA).unwrap();
    let ending_the_dial = ctx.dials.lock().await;
    let change = {
        let ctx = ctx.clone();
        tokio::spawn(async move { ctx.close_previous_vip(RID_PA).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    let meanwhile = plane.admission_revision(RID_PA);
    drop(ending_the_dial);
    change.await.unwrap();
    assert!(meanwhile.is_err(), "admitted while old work can still run");
    assert!(plane.admission_revision(RID_PA).unwrap() > before);
}

/// Pairs one connection as the relay does and returns it.
fn pair_one(relay: &std::net::TcpListener) -> std::net::TcpStream {
    use std::io::{Read, Write};
    let (mut stream, _) = relay.accept().unwrap();
    let mut length = [0u8; 4];
    stream.read_exact(&mut length).unwrap();
    let mut hello = vec![0u8; u32::from_be_bytes(length) as usize];
    stream.read_exact(&mut hello).unwrap();
    let body = crate::relay::tcp::PairingResponse {
        kind: crate::relay::tcp::PAIRED_RESPONSE_KIND,
    }
    .to_bytes();
    let length = (body.len() as u32).to_be_bytes();
    stream.write_all(&[&length[..], &body].concat()).unwrap();
    stream
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_direct_link_ends_the_wait_for_the_relay() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let (relay, address) = silent_listener("127.0.0.1:0");
    let paired = tokio::task::spawn_blocking(move || pair_one(&relay));
    b.push_message(msg_offer(44_020, RID_PA));
    b.push_message(msg_relay_offer(44_020, address));
    let mut stream = paired.await.unwrap();
    wait_until("handshake waits", Duration::from_secs(4), async || {
        !ctx.expected_links.lock().await.contains_key(&RID_PA)
    })
    .await;
    assert!(ctx.relay_accepts.lock().await.contains_key(&44_020));
    ctx.cancel_relay_acceptance(44_020).await;
    assert!(ctx.relay_accepts.lock().await.is_empty());
    let closed = tokio::task::spawn_blocking(move || {
        use std::io::Read;
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        stream.read(&mut [0u8; 1])
    });
    assert_eq!(closed.await.unwrap().unwrap(), 0, "the relay stays open");
}

/// The side that starts a connection opens the handshake on every transport, also over the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_that_starts_over_the_relay_gets_a_link() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let (own_rid, own_vip) = (plane.current_own_rid(), plane.own_vip());
    let (relay, address) = silent_listener("127.0.0.1:0");
    let peer = tokio::spawn(async move {
        let stream = tokio::task::spawn_blocking(move || pair_one(&relay))
            .await
            .unwrap();
        // The peer waits for its direct paths before it uses the relay.
        tokio::time::sleep(Duration::from_secs(1)).await;
        let (reader, writer) = split_tcp(stream).unwrap();
        let args = PeerLinkParams {
            own_rid: RID_PA,
            peer_rid: own_rid,
            own_vip: VIP_PA,
            peer_vip: own_vip,
            secret: secret_of(RID_PA),
        };
        PeerLink::open(reader, writer, args).await
    });
    b.push_message(msg_offer(44_010, RID_PA));
    b.push_message(msg_relay_offer(44_010, address));
    let link = peer.await.unwrap().expect("the daemon answers the peer");
    wait_until("link over the relay", Duration::from_secs(4), async || {
        plane.view(RID_PA).is_some_and(|view| !view.dead)
    })
    .await;
    drop(link);
}

async fn relay_negotiation_starts(ctx: &Arc<DaemonContext>, cid: u64, age: Duration) -> bool {
    let (relay, address) = silent_listener("127.0.0.1:0");
    let server = std::thread::spawn(move || {
        let _stream = pair_one(&relay);
        std::thread::sleep(Duration::from_secs(3));
    });
    ctx.expected_links.lock().await.insert(
        RID_PA,
        OfferMaterial {
            registered_at: Instant::now().checked_sub(age).unwrap(),
            vip: VIP_PA,
            secret: secret_of(RID_PA),
            cid,
            generation: ctx.session_generation.load(Ordering::SeqCst),
        },
    );
    let offer = RelayOffer {
        cid,
        destination: address,
        ticket: vec![0x41; crate::protocol::control::RELAY_TICKET_LEN],
    };
    let ended = tokio::time::timeout(Duration::from_secs(2), ctx.receive_relay_offer(&offer)).await;
    server.join().unwrap();
    ended.is_err()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_offer_is_refused_on_the_relay() {
    let b = default_broker();
    let (ctx, _guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    assert!(relay_negotiation_starts(&ctx, 44_001, Duration::ZERO).await);
    let expired = EXPECTED_LINK_TIMEOUT + Duration::from_secs(1);
    assert!(!relay_negotiation_starts(&ctx, 44_002, expired).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_power_on_without_an_interface_leaves_nothing() {
    const CHILD: &str = "RADMIN_TEST_NO_INTERFACE";
    if std::env::var_os(CHILD).is_none() {
        // A new user namespace has no privilege over the network, so the interface cannot open.
        let thread = std::thread::current();
        let name = thread.name().unwrap().to_string();
        let child = std::process::Command::new("unshare")
            .arg("-Ur")
            .arg(std::env::current_exe().unwrap())
            .args(["--exact", &name])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&child.stdout);
        let errors = String::from_utf8_lossy(&child.stderr);
        assert!(child.status.success(), "{text}{errors}");
        assert!(text.contains("1 passed"), "{text}");
        return;
    }
    let b = default_broker();
    let daemon = Daemon::new(crate::config::Config::default());
    let ctx = daemon.context();
    *ctx.forced_identity.lock().await = Some(DeviceIdentity {
        rid: OWN_RID,
        vip: OWN_VIP,
        server: b.address,
        name: "no-interface".to_string(),
        companion: [1u8; 16],
        credential: CREDENTIAL.to_vec(),
        legacy_credential: None,
    });
    let answer = ctx.handle(IpcCommand::SwitchPower { enable: true }).await;
    assert!(
        matches!(answer, IpcResponse::Error { code: 501, .. }),
        "{answer:?}"
    );
    assert!(!ctx.connected.load(Ordering::SeqCst));
    assert!(ctx.plane.lock().await.is_none());
    assert!(ctx.virtual_ip.lock().await.is_none());
}
