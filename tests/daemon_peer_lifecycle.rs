use rustmin_vpn::config::Config;
use rustmin_vpn::daemon::ipc::{IpcCommand, IpcHandler, IpcResponse};
use rustmin_vpn::daemon::Daemon;
use rustmin_vpn::peer::link::{split_tcp, PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use std::sync::Arc;
use std::time::Duration;

const RID_PEER_A: u64 = 910_001;
const RID_PEER_B: u64 = 910_002;
const RID_PEER_C: u64 = 910_003;
const RID_DO_DAEMON: u64 = 910_000;
const SECRET: &[u8] = b"secret-daemon-proof";
const VIP_ME: [u8; 4] = [26, 100, 200, 1];
const VIP_PEER_A: [u8; 4] = [26, 100, 200, 2];
const VIP_PEER_B: [u8; 4] = [26, 100, 200, 3];
const VIP_PEER_C: [u8; 4] = [26, 100, 200, 4];

fn config_mock() -> Config {
    let mut c = Config::default();
    c.interface.mock_mode = true;
    c.server.address = "127.0.0.1".to_string();
    c.server.port = 1;
    c
}

fn peer_args(own_rid: u64, other_rid: u64, own_vip: [u8; 4], other_vip: [u8; 4]) -> PeerLinkParams {
    PeerLinkParams {
        own_rid,
        peer_rid: other_rid,
        own_vip,
        peer_vip: other_vip,
        secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
    }
}

async fn daemon_with_plane() -> Arc<rustmin_vpn::daemon::DaemonContext> {
    let d = Daemon::new(config_mock());
    let ctx = d.context();
    ctx.manual_links_enabled
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let response = ctx.handle(IpcCommand::SwitchPower { enable: true }).await;
    match response {
        IpcResponse::Success { .. } => {}
        IpcResponse::Error { code, message } => {
            panic!("SwitchPower failed: {code} {message}")
        }
        other_value => panic!("unexpected SwitchPower response: {other_value:?}"),
    }
    for _ in 0..50 {
        if ctx.plane.lock().await.is_some() {
            return ctx;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("the data plane did not come up through IPC")
}

async fn wait_for_peer(
    ctx: &rustmin_vpn::daemon::DaemonContext,
    rid: u64,
    alive: bool,
    deadline: Duration,
) {
    let finish = std::time::Instant::now() + deadline;
    while std::time::Instant::now() < finish {
        let state = {
            let plane = ctx.plane.lock().await.clone();
            plane.and_then(|p| p.link(rid))
        };
        match (state, alive) {
            (Some(v), true) if !v.dead => return,
            (None, false) => return,
            _ => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
    panic!("peer {rid} did not reach the expected state (alive={alive}) in time");
}

async fn peer_on_other_side(
    listener: tokio::net::TcpListener,
    own_rid: u64,
    other_rid: u64,
    own_vip: [u8; 4],
    other_vip: [u8; 4],
) -> tokio::task::JoinHandle<PeerLink> {
    tokio::spawn(async move {
        let (stream, _) = listener
            .accept()
            .await
            .expect("accept the daemon connection");
        let (r, w) = split_tcp(stream.into_std().expect("into_std")).expect("split");
        let mut link = PeerLink::accept(r, w, peer_args(own_rid, other_rid, own_vip, other_vip))
            .await
            .expect("handshake of the peer");
        while link.receive_frame().await.is_some() {}
        link
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn id_collision_refuses_and_second_network_without_collision_skips_single_network_policy() {
    let ctx = daemon_with_plane().await;
    let name_a = "AAAAAA";
    let name_b = "\u{6d66}\u{5395}\u{c396}\u{85a0}AA";
    {
        let mut nets = ctx.joined_networks.lock().await;
        nets.push(name_a.to_string());
    }

    let response = ctx
        .handle(IpcCommand::JoinNetwork {
            network_name: name_b.to_string(),
            password: "secret-network".to_string(),
        })
        .await;
    match response {
        IpcResponse::Error { code, message } => {
            assert_eq!(
                code, 409,
                "the collision must be refused with 409: {message}"
            );
            assert!(
                message.contains(name_b) && message.contains(name_a),
                "the message must name both networks: {message}"
            );
        }
        other_value => panic!("the colliding join should have failed: {other_value:?}"),
    }

    let without_conflict = ctx
        .handle(IpcCommand::JoinNetwork {
            network_name: "network-without-collision".to_string(),
            password: "secret-network".to_string(),
        })
        .await;
    match without_conflict {
        IpcResponse::Error { message, .. } => {
            assert!(
                !message.contains("Leave the current network")
                    && !message.contains("several networks"),
                "the single-network policy was removed: {message}"
            );
        }
        IpcResponse::Success { message } => {
            panic!("without a control connection the join must not pass: {message}")
        }
        other_value => panic!("unexpected response for a non-colliding network: {other_value:?}"),
    }
}

#[tokio::test]
async fn repeated_listen_on_same_address_arms_a_single_loop() {
    let ctx = daemon_with_plane().await;
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let addr = format!("127.0.0.1:{port}");

    for (rid, vip) in [
        (RID_PEER_A, VIP_PEER_A),
        (RID_PEER_B, VIP_PEER_B),
        (RID_PEER_C, VIP_PEER_C),
    ] {
        let response = ctx
            .handle(IpcCommand::OpenPeerLink {
                addr: addr.clone(),
                rid,
                own_rid: RID_DO_DAEMON,
                vip,
                secret: SECRET.to_vec(),
                listen: true,
            })
            .await;
        assert!(
            matches!(response, IpcResponse::Error { code: 502, .. }),
            "listen must not report an established peer: {response:?}"
        );
    }

    let finish = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < finish {
        if ctx.armed_accept_loops() == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        ctx.armed_accept_loops(),
        1,
        "three listens on the same address must share a single accept loop"
    );
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(
        ctx.armed_accept_loops(),
        1,
        "the single loop must not die on its own once armed"
    );

    let another = tokio::net::TcpStream::connect(&addr).await.expect("discar");
    let (r, w) = split_tcp(another.into_std().unwrap()).unwrap();
    let initiator = PeerLink::open(
        r,
        w,
        peer_args(RID_PEER_A, RID_DO_DAEMON, VIP_PEER_A, VIP_ME),
    )
    .await
    .expect("handshake of the peer that dialed");
    wait_for_peer(&ctx, RID_PEER_A, true, Duration::from_secs(5)).await;

    let view = {
        let plane = ctx.plane.lock().await.clone().expect("plane");
        plane.view(RID_PEER_A).expect("view of the accepted peer")
    };
    assert_eq!(view.vip, VIP_PEER_A);
    assert_eq!(
        view.peer_mac,
        rustmin_vpn::ethernet::mac_for_vip(VIP_PEER_A),
        "the MAC of the peer must be derived from its VIP"
    );

    let other2 = tokio::net::TcpStream::connect(&addr)
        .await
        .expect("dial again");
    let (r2, w2) = split_tcp(other2.into_std().unwrap()).unwrap();
    let initiator2 = PeerLink::open(
        r2,
        w2,
        peer_args(RID_PEER_B, RID_DO_DAEMON, VIP_PEER_B, VIP_ME),
    )
    .await
    .expect("the rearmed loop must accept the next peer");
    wait_for_peer(&ctx, RID_PEER_B, true, Duration::from_secs(5)).await;

    drop((initiator, initiator2));
}

#[tokio::test]
async fn two_listen_addresses_accept_two_simultaneous_peers_on_one_plane() {
    let ctx = daemon_with_plane().await;
    let probe1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let probe2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a1 = probe1.local_addr().unwrap();
    let a2 = probe2.local_addr().unwrap();
    drop(probe1);
    drop(probe2);

    for (addr, rid, vip) in [
        (a1.to_string(), RID_PEER_B, VIP_PEER_B),
        (a2.to_string(), RID_PEER_C, VIP_PEER_C),
    ] {
        let response = ctx
            .handle(IpcCommand::OpenPeerLink {
                addr,
                rid,
                own_rid: RID_DO_DAEMON,
                vip,
                secret: SECRET.to_vec(),
                listen: true,
            })
            .await;
        assert!(matches!(response, IpcResponse::Error { code: 502, .. }));
    }
    let finish = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < finish {
        if ctx.armed_accept_loops() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(
        ctx.armed_accept_loops(),
        2,
        "one listener per address, one loop each"
    );

    let d1 = tokio::net::TcpStream::connect(a1).await.unwrap();
    let d2 = tokio::net::TcpStream::connect(a2).await.unwrap();
    let (r1, w1) = split_tcp(d1.into_std().unwrap()).unwrap();
    let (r2, w2) = split_tcp(d2.into_std().unwrap()).unwrap();
    let p1 = PeerLink::open(
        r1,
        w1,
        peer_args(RID_PEER_B, RID_DO_DAEMON, VIP_PEER_B, VIP_ME),
    )
    .await
    .unwrap();
    let p2 = PeerLink::open(
        r2,
        w2,
        peer_args(RID_PEER_C, RID_DO_DAEMON, VIP_PEER_C, VIP_ME),
    )
    .await
    .unwrap();

    wait_for_peer(&ctx, RID_PEER_B, true, Duration::from_secs(5)).await;
    wait_for_peer(&ctx, RID_PEER_C, true, Duration::from_secs(5)).await;

    let plane = ctx.plane.lock().await.clone().expect("plane");
    let mut rids = plane.rids();
    rids.sort();
    assert_eq!(
        rids,
        vec![RID_PEER_B, RID_PEER_C],
        "both peers in the same plane"
    );

    let counters = plane.counters();
    assert_eq!(
        counters
            .frames_dispatched
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing was dispatched: nobody wrote to the mock TAP"
    );
    drop((p1, p2));
}

#[tokio::test]
async fn dropped_peer_reconnects_and_explicit_disconnect_does_not() {
    let ctx = daemon_with_plane().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let first = peer_on_other_side(listener, RID_PEER_A, RID_DO_DAEMON, VIP_PEER_A, VIP_ME).await;
    let response = ctx
        .handle(IpcCommand::OpenPeerLink {
            addr: addr.clone(),
            rid: RID_PEER_A,
            own_rid: RID_DO_DAEMON,
            vip: VIP_PEER_A,
            secret: SECRET.to_vec(),
            listen: false,
        })
        .await;
    assert!(
        matches!(response, IpcResponse::Success { .. }),
        "the outbound dial must establish the peer: {response:?}"
    );
    wait_for_peer(&ctx, RID_PEER_A, true, Duration::from_secs(5)).await;

    let response = ctx.handle(IpcCommand::PresenceSnapshot).await;
    let snapshot = serde_json::to_value(response).unwrap();
    let link = &snapshot["PresenceSnapshot"]["peers"][0];
    assert_eq!(link["rid"], RID_PEER_A);
    assert_eq!(link["channel"], "authenticated");
    assert_eq!(link["route"], "TCP");

    first.abort();
    let _ = first.await;
    wait_for_peer(&ctx, RID_PEER_A, false, Duration::from_secs(5)).await;

    let response = ctx.handle(IpcCommand::PresenceSnapshot).await;
    let snapshot = serde_json::to_value(response).unwrap();
    let link = &snapshot["PresenceSnapshot"]["peers"][0];
    assert_eq!(link["rid"], RID_PEER_A);
    assert_eq!(link["channel"], "reconnecting");
    assert_eq!(link["route"], serde_json::Value::Null);

    let second = peer_on_other_side(
        tokio::net::TcpListener::bind(addr.parse::<std::net::SocketAddr>().unwrap())
            .await
            .unwrap(),
        RID_PEER_A,
        RID_DO_DAEMON,
        VIP_PEER_A,
        VIP_ME,
    )
    .await;
    wait_for_peer(&ctx, RID_PEER_A, true, Duration::from_secs(20)).await;

    let response = ctx.handle(IpcCommand::PresenceSnapshot).await;
    let snapshot = serde_json::to_value(response).unwrap();
    let link = &snapshot["PresenceSnapshot"]["peers"][0];
    assert_eq!(link["rid"], RID_PEER_A);
    assert_eq!(link["channel"], "authenticated");
    assert_eq!(link["route"], "TCP");

    let response = ctx
        .handle(IpcCommand::ClosePeerLink { rid: RID_PEER_A })
        .await;
    assert!(
        matches!(response, IpcResponse::Success { .. }),
        "disconnect the peer: {response:?}"
    );
    tokio::time::sleep(Duration::from_secs(4)).await;
    let state = {
        let plane = ctx.plane.lock().await.clone();
        plane.and_then(|p| p.link(RID_PEER_A))
    };
    assert!(
        state.is_none(),
        "a deliberately disconnected peer must not come back on its own"
    );
    assert!(
        ctx.pending_reconnects().await == 0,
        "the disconnected peer's reconnect plan must be removed"
    );
    second.abort();
}

#[tokio::test]
async fn reconnection_gives_up_after_five_attempts() {
    let ctx = daemon_with_plane().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();

    let first = peer_on_other_side(listener, RID_PEER_A, RID_DO_DAEMON, VIP_PEER_A, VIP_ME).await;
    let response = ctx
        .handle(IpcCommand::OpenPeerLink {
            addr: addr.clone(),
            rid: RID_PEER_A,
            own_rid: RID_DO_DAEMON,
            vip: VIP_PEER_A,
            secret: SECRET.to_vec(),
            listen: false,
        })
        .await;
    assert!(matches!(response, IpcResponse::Success { .. }));
    wait_for_peer(&ctx, RID_PEER_A, true, Duration::from_secs(5)).await;

    first.abort();
    let _ = first.await;
    wait_for_peer(&ctx, RID_PEER_A, false, Duration::from_secs(5)).await;

    let finish = std::time::Instant::now() + Duration::from_secs(45);
    loop {
        if ctx.pending_reconnects().await == 0 {
            break;
        }
        assert!(
            std::time::Instant::now() < finish,
            "the reconnect did not give up within 45 s; the reconnect plan got stuck"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let state = {
        let plane = ctx.plane.lock().await.clone();
        plane.and_then(|p| p.link(RID_PEER_A))
    };
    assert!(
        state.is_none(),
        "the dead peer must not come back without a counterpart"
    );
}
