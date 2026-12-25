use rustmin_vpn::peer::link::{split_tcp, PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::tunnel::tap::MockTap;
use std::sync::atomic::Ordering;

const RID_LISTENER: u64 = 900_001;
const RID_INITIATOR: u64 = 900_002;
const VIP_LISTENER: [u8; 4] = [26, 0, 0, 1];
const VIP_INITIATOR: [u8; 4] = [26, 0, 0, 2];

fn args(own_rid: u64, other_rid: u64, own_vip: [u8; 4], other_vip: [u8; 4]) -> PeerLinkParams {
    PeerLinkParams {
        own_rid,
        peer_rid: other_rid,
        own_vip,
        peer_vip: other_vip,
        secret: PeerSecret::new(b"secret-inbound".to_vec()).unwrap(),
    }
}

fn frame(dst: [u8; 4], payload: u8) -> Vec<u8> {
    let mut frame_bytes = Vec::with_capacity(42);
    frame_bytes.extend_from_slice(&[0x02, 0x1a, dst[0], dst[1], dst[2], dst[3]]);
    frame_bytes.extend_from_slice(&[0x02, 0x1a, 0, 0, 0, 0]);
    frame_bytes.push(0x08);
    frame_bytes.push(0x00);
    frame_bytes.resize(42, payload);
    frame_bytes
}

#[tokio::test]
async fn inbound_connection_establishes_peer_and_delivers_both_ways() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap();

    let responder = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let (r, w) = split_tcp(stream.into_std().unwrap()).unwrap();
        PeerLink::accept(
            r,
            w,
            args(RID_LISTENER, RID_INITIATOR, VIP_LISTENER, VIP_INITIATOR),
        )
        .await
        .unwrap()
    });

    let connected = tokio::net::TcpStream::connect(port).await.unwrap();
    let (r, w) = split_tcp(connected.into_std().unwrap()).unwrap();
    let mut initiator = PeerLink::open(
        r,
        w,
        args(RID_INITIATOR, RID_LISTENER, VIP_INITIATOR, VIP_LISTENER),
    )
    .await
    .unwrap();
    let mut tcp_listener = responder.await.unwrap();

    assert_eq!(tcp_listener.own_rid, RID_LISTENER);
    assert_eq!(tcp_listener.rid, RID_INITIATOR);
    assert_eq!(initiator.rid, RID_LISTENER);
    assert_eq!(tcp_listener.vip, VIP_INITIATOR);

    initiator.enqueue(frame(VIP_LISTENER, 0x11));
    let came = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tcp_listener.receive_frame(),
    )
    .await
    .expect("deadline")
    .expect("inbound frame");
    assert_eq!(came.last(), Some(&0x11));

    tcp_listener.enqueue(frame(VIP_INITIATOR, 0x22));
    let returned =
        tokio::time::timeout(std::time::Duration::from_secs(5), initiator.receive_frame())
            .await
            .expect("deadline")
            .expect("outbound frame");
    assert_eq!(returned.last(), Some(&0x22));

    drop((initiator, tcp_listener));
}

#[tokio::test]
async fn two_simultaneous_inbound_connections_stay_isolated() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap();

    let responder = tokio::spawn(async move {
        let (s1, _) = listener.accept().await.unwrap();
        let (r, w) = split_tcp(s1.into_std().unwrap()).unwrap();
        let p1 = PeerLink::accept(
            r,
            w,
            args(RID_LISTENER, RID_INITIATOR, VIP_LISTENER, VIP_INITIATOR),
        )
        .await
        .unwrap();
        let (s2, _) = listener.accept().await.unwrap();
        let (r, w) = split_tcp(s2.into_std().unwrap()).unwrap();
        let p2 = PeerLink::accept(
            r,
            w,
            args(RID_LISTENER, RID_INITIATOR + 1, VIP_LISTENER, [26, 0, 0, 3]),
        )
        .await
        .unwrap();
        (p1, p2)
    });

    let (c1, c2) = (
        tokio::net::TcpStream::connect(port).await.unwrap(),
        tokio::net::TcpStream::connect(port).await.unwrap(),
    );
    let (r1, w1) = split_tcp(c1.into_std().unwrap()).unwrap();
    let d1 = PeerLink::open(
        r1,
        w1,
        args(RID_INITIATOR, RID_LISTENER, VIP_INITIATOR, VIP_LISTENER),
    )
    .await
    .unwrap();
    let (r2, w2) = split_tcp(c2.into_std().unwrap()).unwrap();
    let d2 = PeerLink::open(
        r2,
        w2,
        args(RID_INITIATOR + 1, RID_LISTENER, [26, 0, 0, 3], VIP_LISTENER),
    )
    .await
    .unwrap();

    let (mut e1, mut e2) = responder.await.unwrap();

    d1.enqueue(frame(VIP_LISTENER, 0xa1));
    d2.enqueue(frame(VIP_LISTENER, 0xb2));

    let v1 = tokio::time::timeout(std::time::Duration::from_secs(5), e1.receive_frame())
        .await
        .expect("deadline 1")
        .expect("frame 1");
    let v2 = tokio::time::timeout(std::time::Duration::from_secs(5), e2.receive_frame())
        .await
        .expect("deadline 2")
        .expect("frame 2");

    assert_eq!(v1.last(), Some(&0xa1));
    assert_eq!(v2.last(), Some(&0xb2));

    let leaked =
        tokio::time::timeout(std::time::Duration::from_millis(400), e1.receive_frame()).await;
    assert!(leaked.is_err(), "peer 2's frame must not leak to peer 1");
    assert_eq!(e1.rx_bytes.load(Ordering::SeqCst), v1.len() as u64);

    drop((d1, d2, e1, e2));
}

#[tokio::test]
async fn one_inbound_peer_failure_does_not_affect_the_other() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap();

    let responder = tokio::spawn(async move {
        let (s1, _) = listener.accept().await.unwrap();
        let (r, w) = split_tcp(s1.into_std().unwrap()).unwrap();
        let p1 = PeerLink::accept(
            r,
            w,
            args(RID_LISTENER, RID_INITIATOR, VIP_LISTENER, VIP_INITIATOR),
        )
        .await
        .unwrap();
        let (s2, _) = listener.accept().await.unwrap();
        let (r, w) = split_tcp(s2.into_std().unwrap()).unwrap();
        let p2 = PeerLink::accept(
            r,
            w,
            args(RID_LISTENER, RID_INITIATOR + 1, VIP_LISTENER, [26, 0, 0, 3]),
        )
        .await
        .unwrap();
        (p1, p2)
    });

    let (c1, c2) = (
        tokio::net::TcpStream::connect(port).await.unwrap(),
        tokio::net::TcpStream::connect(port).await.unwrap(),
    );
    let (r1, w1) = split_tcp(c1.into_std().unwrap()).unwrap();
    let mut d1 = PeerLink::open(
        r1,
        w1,
        args(RID_INITIATOR, RID_LISTENER, VIP_INITIATOR, VIP_LISTENER),
    )
    .await
    .unwrap();
    let (r2, w2) = split_tcp(c2.into_std().unwrap()).unwrap();
    let d2 = PeerLink::open(
        r2,
        w2,
        args(RID_INITIATOR + 1, RID_LISTENER, [26, 0, 0, 3], VIP_LISTENER),
    )
    .await
    .unwrap();
    let (mut e1, mut e2) = responder.await.unwrap();

    e1.shutdown();
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    match tokio::time::timeout(std::time::Duration::from_secs(4), d1.receive_frame()).await {
        Ok(None) | Err(_) => {}
        Ok(Some(frame_bytes)) => panic!("the closed peer delivered {} bytes", frame_bytes.len()),
    }
    assert!(
        d1.is_dead(),
        "the initiator must detect the inbound peer closing"
    );

    d2.enqueue(frame(VIP_LISTENER, 0xc3));
    let still = tokio::time::timeout(std::time::Duration::from_secs(5), e2.receive_frame())
        .await
        .expect("deadline")
        .expect("frame");
    assert_eq!(
        still.last(),
        Some(&0xc3),
        "one peer failing must not affect the other"
    );

    drop((d1, d2, e1, e2));
}

#[tokio::test]
async fn tap_mock_roundtrip_preserves_frame_bytes() {
    let (tap, endpoint) = MockTap::new();
    let frame_bytes = frame(VIP_LISTENER, 0x5a);
    endpoint.inject_frame(frame_bytes.clone()).await.unwrap();
    let mut buf = vec![0u8; 2048];
    let n = tokio::time::timeout(std::time::Duration::from_secs(3), tap.read_frame(&mut buf))
        .await
        .expect("deadline")
        .unwrap();
    assert_eq!(&buf[..n], frame_bytes.as_slice());
    assert_eq!(n, 42);
}
