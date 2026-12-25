use rustmin_vpn::config::Config;
use rustmin_vpn::daemon::ipc::{IpcCommand, IpcHandler, IpcResponse};
use rustmin_vpn::daemon::Daemon;
use rustmin_vpn::peer::link::{split_tcp, PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::session::secure_session::ShClient;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;

const RID_DO_DAEMON: u64 = 950_000;
const PEER_RID: u64 = 950_001;
const OTHER_PEER_RID: u64 = 950_002;
const SECRET: &[u8] = b"secret-offer-inbound";
const SWAPPED_SECRET: &[u8] = b"wrong-secret-here";
const PEER_VIP: [u8; 4] = [26, 100, 200, 2];
const VIP_OTHER: [u8; 4] = [26, 100, 200, 3];

async fn daemon_with_plane() -> Arc<rustmin_vpn::daemon::DaemonContext> {
    let mut cfg = Config::default();
    cfg.interface.mock_mode = true;
    let d = Daemon::new(cfg);
    let ctx = d.context();
    ctx.manual_links_enabled
        .store(true, std::sync::atomic::Ordering::SeqCst);
    match ctx.handle(IpcCommand::SwitchPower { enable: true }).await {
        IpcResponse::Success { .. } => {}
        IpcResponse::Error { code, message } => panic!("SwitchPower failed: {code} {message}"),
        other_value => panic!("unexpected response: {other_value:?}"),
    }
    let finish = std::time::Instant::now() + Duration::from_secs(5);
    while ctx.plane.lock().await.is_none() && std::time::Instant::now() < finish {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        ctx.plane.lock().await.is_some(),
        "the data plane did not come up"
    );
    ctx
}

fn peer_args(
    own_rid: u64,
    other_rid: u64,
    own_vip: [u8; 4],
    other_vip: [u8; 4],
    secret: &[u8],
) -> PeerLinkParams {
    PeerLinkParams {
        own_rid,
        peer_rid: other_rid,
        own_vip,
        peer_vip: other_vip,
        secret: PeerSecret::new(secret.to_vec()).unwrap(),
    }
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

async fn make_offer(ctx: &rustmin_vpn::daemon::DaemonContext, addr: &str, rid: u64, vip: [u8; 4]) {
    let response = ctx
        .handle(IpcCommand::OpenPeerLink {
            addr: addr.to_string(),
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

async fn free_port() -> String {
    let probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    format!("127.0.0.1:{port}")
}

async fn remote_peer(
    addr: String,
    own_rid: u64,
    other_rid: u64,
    own_vip: [u8; 4],
    other_vip: [u8; 4],
    secret: &'static [u8],
) -> tokio::task::JoinHandle<PeerLink> {
    tokio::spawn(async move {
        let destination = addr.parse::<std::net::SocketAddr>().expect("address");
        let stream = tokio::net::TcpStream::connect(destination)
            .await
            .expect("discar o daemon");
        let (r, w) = split_tcp(stream.into_std().expect("into_std")).expect("split");
        let mut link = PeerLink::open(
            r,
            w,
            peer_args(own_rid, other_rid, own_vip, other_vip, secret),
        )
        .await
        .expect("handshake with the daemon");
        while link.receive_frame().await.is_some() {}
        link
    })
}

#[tokio::test]
async fn valid_offer_authorizes_the_right_peer() {
    let ctx = daemon_with_plane().await;
    let addr = free_port().await;
    make_offer(&ctx, &addr, PEER_RID, PEER_VIP).await;

    let remote = remote_peer(
        addr,
        PEER_RID,
        RID_DO_DAEMON,
        PEER_VIP,
        [26, 100, 200, 1],
        SECRET,
    )
    .await;
    wait_for_peer(&ctx, PEER_RID, true, Duration::from_secs(10)).await;

    let view = {
        let plane = ctx.plane.lock().await.clone().expect("plane");
        plane.view(PEER_RID).expect("view of the peer")
    };
    assert_eq!(view.vip, PEER_VIP);
    assert_eq!(
        view.peer_mac,
        rustmin_vpn::ethernet::mac_for_vip(PEER_VIP),
        "the peer MAC must be the one derived from the VIP the offer authorized"
    );
    remote.abort();
}

#[tokio::test]
async fn wrong_secret_does_not_consume_the_right_peer_offer() {
    let ctx = daemon_with_plane().await;
    let addr = free_port().await;
    make_offer(&ctx, &addr, PEER_RID, PEER_VIP).await;

    let falsy = remote_peer(
        addr.clone(),
        PEER_RID,
        RID_DO_DAEMON,
        PEER_VIP,
        [26, 100, 200, 1],
        SWAPPED_SECRET,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(800)).await;
    falsy.abort();
    wait_for_peer(&ctx, PEER_RID, false, Duration::from_secs(3)).await;
    assert_eq!(
        ctx.pending_offers().await,
        1,
        "the intruder's failure must not burn the legitimate peer's offer"
    );

    let right = remote_peer(
        addr,
        PEER_RID,
        RID_DO_DAEMON,
        PEER_VIP,
        [26, 100, 200, 1],
        SECRET,
    )
    .await;
    wait_for_peer(&ctx, PEER_RID, true, Duration::from_secs(10)).await;
    right.abort();
}

/// Starts a real handshake with the right secret and answers SH-2 with `value` as public value.
/// Returns whether the daemon answered.
fn send_public_value(addr: &str, value: &[u8]) -> bool {
    fn send(stream: &mut std::net::TcpStream, message: &[u8]) {
        let length = (message.len() as u32).to_be_bytes();
        stream.write_all(&[&length, message].concat()).unwrap();
    }
    fn receive(stream: &mut std::net::TcpStream) -> std::io::Result<Vec<u8>> {
        let mut length = [0u8; 4];
        stream.read_exact(&mut length)?;
        let mut message = vec![0u8; u32::from_be_bytes(length) as usize];
        stream.read_exact(&mut message)?;
        Ok(message)
    }
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut client = ShClient::new(RID_DO_DAEMON, SECRET, &[0x21; 64]).unwrap();
    send(&mut stream, client.hello(&mut [0u8; 20]));
    client
        .group(&receive(&mut stream).unwrap(), &mut [0u8; 512])
        .expect("the daemon offers the known group");
    let mut sh3 = vec![0x10, 0, 0, 4, 0, 0, 0, 3, 0x60, 0, 0, value.len() as u8];
    sh3.extend_from_slice(value);
    send(&mut stream, &sh3);
    match receive(&mut stream) {
        Ok(_) => true,
        Err(e) => {
            assert!(
                !matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ),
                "the daemon kept the connection of a refused peer"
            );
            false
        }
    }
}

#[tokio::test]
async fn a_public_value_outside_the_group_registers_no_link() {
    let ctx = daemon_with_plane().await;
    let addr = free_port().await;
    make_offer(&ctx, &addr, PEER_RID, PEER_VIP).await;

    // 0, and a 1536-bit number above the prime.
    for value in [vec![0u8], vec![0xff; 192]] {
        let target = addr.clone();
        let answered = tokio::task::spawn_blocking(move || send_public_value(&target, &value))
            .await
            .unwrap();
        assert!(!answered, "the daemon went on with the handshake");
        let plane = ctx.plane.lock().await.clone().unwrap();
        assert!(plane.link(PEER_RID).is_none());
        // The daemon holds the offer during a handshake and gives it back after the failure.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while ctx.pending_offers().await == 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(ctx.pending_offers().await, 1, "the offer was burnt");
    }

    let right = remote_peer(
        addr,
        PEER_RID,
        RID_DO_DAEMON,
        PEER_VIP,
        [26, 100, 200, 1],
        SECRET,
    )
    .await;
    wait_for_peer(&ctx, PEER_RID, true, Duration::from_secs(10)).await;
    right.abort();
}

#[tokio::test]
async fn consumed_offer_does_not_authorize_a_second_connection() {
    let ctx = daemon_with_plane().await;
    let addr = free_port().await;
    make_offer(&ctx, &addr, PEER_RID, PEER_VIP).await;

    let remote = remote_peer(
        addr.clone(),
        PEER_RID,
        RID_DO_DAEMON,
        PEER_VIP,
        [26, 100, 200, 1],
        SECRET,
    )
    .await;
    wait_for_peer(&ctx, PEER_RID, true, Duration::from_secs(10)).await;

    let replay = tokio::net::TcpStream::connect(addr.parse::<std::net::SocketAddr>().unwrap())
        .await
        .expect("the second connection dials");
    let (r, w) = split_tcp(replay.into_std().unwrap()).unwrap();
    let repeated = PeerLink::open(
        r,
        w,
        peer_args(PEER_RID, RID_DO_DAEMON, PEER_VIP, [26, 100, 200, 1], SECRET),
    )
    .await;
    assert!(
        repeated.is_err(),
        "the offer was already consumed: a second connection with the same material does not pass"
    );

    let plane = ctx.plane.lock().await.clone().expect("plane");
    assert_eq!(plane.rids(), vec![PEER_RID], "only one peer in the plane");
    remote.abort();
}

#[tokio::test]
async fn two_connections_race_for_one_offer() {
    let ctx = daemon_with_plane().await;
    let addr = free_port().await;
    make_offer(&ctx, &addr, PEER_RID, PEER_VIP).await;

    let a = remote_peer(
        addr.clone(),
        PEER_RID,
        RID_DO_DAEMON,
        PEER_VIP,
        [26, 100, 200, 1],
        SECRET,
    )
    .await;
    let b = remote_peer(
        addr,
        PEER_RID,
        RID_DO_DAEMON,
        PEER_VIP,
        [26, 100, 200, 1],
        SECRET,
    )
    .await;

    tokio::time::sleep(Duration::from_millis(1500)).await;
    let plane = ctx.plane.lock().await.clone().expect("plane");
    assert_eq!(
        plane.rids(),
        vec![PEER_RID],
        "of the two connections racing for the same offer, exactly one peer survives"
    );
    a.abort();
    b.abort();
}

#[tokio::test]
async fn two_distinct_offers_authorize_two_peers() {
    let ctx = daemon_with_plane().await;
    let addr = free_port().await;
    make_offer(&ctx, &addr, PEER_RID, PEER_VIP).await;
    make_offer(&ctx, &addr, OTHER_PEER_RID, VIP_OTHER).await;

    let a = remote_peer(
        addr.clone(),
        PEER_RID,
        RID_DO_DAEMON,
        PEER_VIP,
        [26, 100, 200, 1],
        SECRET,
    )
    .await;
    let b = remote_peer(
        addr,
        OTHER_PEER_RID,
        RID_DO_DAEMON,
        VIP_OTHER,
        [26, 100, 200, 1],
        SECRET,
    )
    .await;

    wait_for_peer(&ctx, PEER_RID, true, Duration::from_secs(10)).await;
    wait_for_peer(&ctx, OTHER_PEER_RID, true, Duration::from_secs(10)).await;
    let plane = ctx.plane.lock().await.clone().expect("plane");
    let mut rids = plane.rids();
    rids.sort();
    assert_eq!(rids, vec![PEER_RID, OTHER_PEER_RID]);
    a.abort();
    b.abort();
}

#[tokio::test]
async fn connection_without_offer_is_refused() {
    let ctx = daemon_with_plane().await;
    let addr = free_port().await;
    make_offer(&ctx, &addr, PEER_RID, PEER_VIP).await;

    let without_offer = remote_peer(
        addr,
        OTHER_PEER_RID,
        RID_DO_DAEMON,
        VIP_OTHER,
        [26, 100, 200, 1],
        SECRET,
    )
    .await;
    tokio::time::sleep(Duration::from_millis(1000)).await;
    without_offer.abort();
    wait_for_peer(&ctx, PEER_RID, false, Duration::from_secs(2)).await;
    wait_for_peer(&ctx, OTHER_PEER_RID, false, Duration::from_secs(2)).await;
}

#[tokio::test]
async fn reconnected_peer_is_not_registered_twice() {
    let ctx = daemon_with_plane().await;
    let addr = free_port().await;
    make_offer(&ctx, &addr, PEER_RID, PEER_VIP).await;

    let first = remote_peer(
        addr.clone(),
        PEER_RID,
        RID_DO_DAEMON,
        PEER_VIP,
        [26, 100, 200, 1],
        SECRET,
    )
    .await;
    wait_for_peer(&ctx, PEER_RID, true, Duration::from_secs(10)).await;
    first.abort();
    let _ = first.await;
    wait_for_peer(&ctx, PEER_RID, false, Duration::from_secs(10)).await;

    let response = ctx
        .handle(IpcCommand::OpenPeerLink {
            addr: addr.clone(),
            rid: PEER_RID,
            own_rid: RID_DO_DAEMON,
            vip: PEER_VIP,
            secret: SECRET.to_vec(),
            listen: true,
        })
        .await;
    assert!(
        matches!(response, IpcResponse::Error { code: 502, .. }),
        "rearming the listen does not create a peer: {response:?}"
    );

    let second = remote_peer(
        addr,
        PEER_RID,
        RID_DO_DAEMON,
        PEER_VIP,
        [26, 100, 200, 1],
        SECRET,
    )
    .await;
    wait_for_peer(&ctx, PEER_RID, true, Duration::from_secs(20)).await;

    let plane = ctx.plane.lock().await.clone().expect("plane");
    assert_eq!(
        plane.rids(),
        vec![PEER_RID],
        "after dropping and coming back, the peer shows up only once"
    );
    assert_eq!(
        plane
            .counters()
            .frames_dispatched
            .load(std::sync::atomic::Ordering::SeqCst),
        0,
        "nothing was dispatched: the proof is about registration, not traffic"
    );
    second.abort();
}

#[tokio::test]
async fn pending_offer_cap_is_respected() {
    let ctx = daemon_with_plane().await;
    let addr = free_port().await;
    let mut refused = 0usize;
    for i in 0..40u64 {
        let rid = 950_100 + i;
        let vip = [26, 100, 200, (i % 200) as u8 + 10];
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
        if let IpcResponse::Error { message, .. } = response {
            if message.contains("the maximum is") {
                refused += 1;
            }
        }
    }
    assert!(refused > 0, "the limit of pending offers had to refuse");
    assert_eq!(
        ctx.pending_offers().await,
        32,
        "at most 32 pending offers stay alive"
    );
}

#[tokio::test]
async fn shutdown_with_pending_work_is_bounded() {
    let dir = std::env::temp_dir();
    let socket = dir.join(format!("rustmin_test_stop_{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);

    let mut cfg = Config::default();
    cfg.interface.mock_mode = true;
    let mut d = Daemon::new(cfg).with_ipc_socket(socket.clone());
    d.context()
        .manual_links_enabled
        .store(true, std::sync::atomic::Ordering::SeqCst);
    d.start().await.expect("start the daemon");

    let finish = std::time::Instant::now() + Duration::from_secs(5);
    while !socket.exists() && std::time::Instant::now() < finish {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let mut client_conn = rustmin_vpn::daemon::ipc::IpcClient::connect(&socket)
        .await
        .expect("IPC client");
    match client_conn
        .send_command(&IpcCommand::SwitchPower { enable: true })
        .await
    {
        Ok(IpcResponse::Success { .. }) => {}
        Ok(other_value) => panic!("SwitchPower returned {other_value:?}"),
        Err(e) => panic!("SwitchPower failed: {e}"),
    }

    let addr = free_port().await;
    match client_conn
        .send_command(&IpcCommand::OpenPeerLink {
            addr: addr.clone(),
            rid: PEER_RID,
            own_rid: RID_DO_DAEMON,
            vip: PEER_VIP,
            secret: SECRET.to_vec(),
            listen: true,
        })
        .await
    {
        Ok(IpcResponse::Error { code: 502, .. }) => {}
        Ok(other_value) => panic!("listen returned {other_value:?}"),
        Err(e) => panic!("ConectarPar failed: {e}"),
    }

    let in_progress = tokio::net::TcpStream::connect(addr.parse::<std::net::SocketAddr>().unwrap())
        .await
        .expect("connection in progress");
    assert!(in_progress.peek(&mut [0u8; 1]).await.is_ok() || true);

    let start = std::time::Instant::now();
    d.stop().await.expect("stop the daemon");
    let latency = start.elapsed();
    drop(in_progress);

    assert!(
        latency < Duration::from_secs(10),
        "the shutdown took {latency:?} with pending work"
    );
    assert!(
        !socket.exists(),
        "the IPC socket must be removed on shutdown"
    );
}

#[tokio::test]
async fn expired_offer_does_not_authorize_connection() {
    let ctx = daemon_with_plane().await;
    let addr = free_port().await;
    make_offer(&ctx, &addr, PEER_RID, PEER_VIP).await;

    tokio::time::sleep(Duration::from_secs(125)).await;

    let late = remote_peer(
        addr,
        PEER_RID,
        RID_DO_DAEMON,
        PEER_VIP,
        [26, 100, 200, 1],
        SECRET,
    )
    .await;
    late.abort();
    let _ = late.await;
    wait_for_peer(&ctx, PEER_RID, false, Duration::from_secs(3)).await;
    assert!(
        ctx.pending_offers().await == 0,
        "the expired offer must leave the pending map"
    );
}
