use rustmin_vpn::peer::link::{split_tcp, PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::tunnel::tap::MockTap;
use std::sync::atomic::Ordering;

const RID_ME: u64 = 800_001;
const RID_A: u64 = 800_002;
const RID_B: u64 = 800_003;
const VIP_ME: [u8; 4] = [26, 0, 0, 1];
const VIP_A: [u8; 4] = [26, 0, 0, 2];
const VIP_B: [u8; 4] = [26, 0, 0, 3];

fn args(own_rid: u64, other_rid: u64, own_vip: [u8; 4], other_vip: [u8; 4]) -> PeerLinkParams {
    PeerLinkParams {
        own_rid,
        peer_rid: other_rid,
        own_vip,
        peer_vip: other_vip,
        secret: PeerSecret::new(b"secret-datapath".to_vec()).unwrap(),
    }
}

async fn loopback_peer(
    rid_a: u64,
    rid_b: u64,
    vip_a: [u8; 4],
    vip_b: [u8; 4],
) -> (PeerLink, PeerLink) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap();
    let connected = tokio::net::TcpStream::connect(port).await.unwrap();
    let (r, w) = split_tcp(connected.into_std().unwrap()).unwrap();
    let opener =
        tokio::spawn(async move { PeerLink::open(r, w, args(rid_a, rid_b, vip_a, vip_b)).await });

    let (stream, _) = listener.accept().await.unwrap();
    let (r, w) = split_tcp(stream.into_std().unwrap()).unwrap();
    let responder =
        tokio::spawn(async move { PeerLink::accept(r, w, args(rid_b, rid_a, vip_b, vip_a)).await });

    (
        opener.await.unwrap().unwrap(),
        responder.await.unwrap().unwrap(),
    )
}

#[tokio::test]
async fn three_simultaneous_peers_keep_mapping_and_isolation() {
    let (a1, mut b1) = loopback_peer(RID_ME, RID_A, VIP_ME, VIP_A).await;
    let (a2, mut b2) = loopback_peer(RID_ME, RID_B, VIP_ME, VIP_B).await;

    assert_eq!(a1.own_rid, RID_ME);
    assert_eq!(a2.own_rid, RID_ME);
    assert_eq!(a1.vip, VIP_A);
    assert_eq!(a2.vip, VIP_B);

    a1.enqueue(frame(VIP_A, 0xa1));
    a2.enqueue(frame(VIP_B, 0xb2));

    let came1 = tokio::time::timeout(std::time::Duration::from_secs(5), b1.receive_frame())
        .await
        .expect("peer 1 deadline")
        .expect("peer 1 frame");
    let came2 = tokio::time::timeout(std::time::Duration::from_secs(5), b2.receive_frame())
        .await
        .expect("peer 2 deadline")
        .expect("peer 2 frame");

    assert_eq!(came1.last(), Some(&0xa1));
    assert_eq!(came2.last(), Some(&0xb2));
    assert_ne!(
        came1.last(),
        came2.last(),
        "each peer must receive exactly what was sent to it"
    );

    let must_not =
        tokio::time::timeout(std::time::Duration::from_millis(400), b1.receive_frame()).await;
    assert!(must_not.is_err(), "peer 2's frame must not leak to peer 1");
    assert_eq!(b1.rx_bytes.load(Ordering::SeqCst), came1.len() as u64);

    drop((a1, b1, a2, b2));
}

#[tokio::test]
async fn one_peer_failure_does_not_affect_the_other() {
    let (a1, mut b1) = loopback_peer(RID_ME, RID_A, VIP_ME, VIP_A).await;
    let (mut a2, mut b2) = loopback_peer(RID_ME, RID_B, VIP_ME, VIP_B).await;

    b2.shutdown();
    assert!(b2.is_dead());
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    match tokio::time::timeout(std::time::Duration::from_secs(4), a2.receive_frame()).await {
        Ok(None) | Err(_) => {}
        Ok(Some(frame_bytes)) => panic!(
            "the closed peer delivered {} bytes after the close",
            frame_bytes.len()
        ),
    }
    assert!(
        a2.is_dead(),
        "the other side must detect the channel close and not become a zombie peer"
    );

    a1.enqueue(frame(VIP_A, 0xc3));
    let still = tokio::time::timeout(std::time::Duration::from_secs(5), b1.receive_frame())
        .await
        .expect("deadline")
        .expect("frame");
    assert_eq!(
        still.last(),
        Some(&0xc3),
        "one peer failing must not interrupt the other"
    );

    drop((a1, b1, a2, b2));
}

#[tokio::test]
async fn peer_removal_prevents_new_deliveries() {
    let (a1, mut b1) = loopback_peer(RID_ME, RID_A, VIP_ME, VIP_A).await;

    b1.shutdown();
    assert!(b1.is_dead());

    let before = b1.rx_bytes.load(Ordering::SeqCst);
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;
    match tokio::time::timeout(std::time::Duration::from_secs(3), b1.receive_frame()).await {
        Ok(None) | Err(_) => {}
        Ok(Some(frame_bytes)) => panic!(
            "the removed peer delivered {} bytes after the close",
            frame_bytes.len()
        ),
    }

    a1.enqueue(frame(VIP_A, 0xd4));
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    assert_eq!(
        b1.rx_bytes.load(Ordering::SeqCst),
        before,
        "a removed peer must not receive new deliveries"
    );

    drop((a1, b1));
}

#[tokio::test]
async fn tap_mock_roundtrip_preserves_frame() {
    let (tap, endpoint) = MockTap::new();
    let sent_frame = frame(VIP_A, 0xe5);

    endpoint.inject_frame(sent_frame.clone()).await.unwrap();

    let mut buf = vec![0u8; 2048];
    let n = tokio::time::timeout(std::time::Duration::from_secs(3), tap.read_frame(&mut buf))
        .await
        .expect("mock TAP deadline")
        .unwrap();

    assert_eq!(
        n,
        sent_frame.len(),
        "the mock TAP must return the whole frame"
    );
    assert_eq!(&buf[..n], sent_frame.as_slice(), "byte a byte");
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
