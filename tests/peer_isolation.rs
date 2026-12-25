use rustmin_vpn::peer::link::{split_tcp, PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use std::sync::atomic::Ordering;

const RID_A: u64 = 700_001;
const RID_B: u64 = 700_002;
const VIP_A: [u8; 4] = [26, 0, 0, 1];
const VIP_B: [u8; 4] = [26, 0, 0, 2];

fn args(own_rid: u64, other_rid: u64, own_vip: [u8; 4], other_vip: [u8; 4]) -> PeerLinkParams {
    PeerLinkParams {
        own_rid,
        peer_rid: other_rid,
        own_vip,
        peer_vip: other_vip,
        secret: PeerSecret::new(b"secret-multi-peer".to_vec()).unwrap(),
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

    let a = opener.await.unwrap().unwrap();
    let b = responder.await.unwrap().unwrap();
    (a, b)
}

#[tokio::test]
async fn two_simultaneous_peers_do_not_share_state() {
    let (mut peer1a, mut peer1b) = loopback_peer(RID_A, RID_B, VIP_A, VIP_B).await;

    assert_eq!(peer1a.rid, RID_B);
    assert_eq!(peer1b.rid, RID_A);
    assert_eq!(peer1a.vip, VIP_B);
    assert_eq!(peer1b.vip, VIP_A);
    assert_eq!(peer1a.own_rid, RID_A);
    assert_eq!(peer1b.own_rid, RID_B);

    assert!(peer1a.enqueue(frame(VIP_B, 0xa1)), "peer 1 frame");
    assert!(peer1b.enqueue(frame(VIP_A, 0xb1)));

    let came1 = tokio::time::timeout(std::time::Duration::from_secs(5), peer1b.receive_frame())
        .await
        .expect("peer 1 deadline")
        .expect("peer 1 frame");
    assert_eq!(came1.last(), Some(&0xa1));

    let returned1 = tokio::time::timeout(std::time::Duration::from_secs(5), peer1a.receive_frame())
        .await
        .expect("peer 1 return deadline")
        .expect("peer 1 reply");
    assert_eq!(returned1.last(), Some(&0xb1));

    assert_eq!(peer1b.rx_bytes.load(Ordering::SeqCst), came1.len() as u64);
    assert_eq!(
        peer1a.rx_bytes.load(Ordering::SeqCst),
        returned1.len() as u64
    );
    assert_eq!(peer1a.dropped.load(Ordering::SeqCst), 0);
    assert_eq!(peer1b.dropped.load(Ordering::SeqCst), 0);

    drop(peer1a);
    drop(peer1b);
}

#[tokio::test]
async fn frames_of_one_peer_do_not_leak_to_the_other() {
    let (peer1a, mut peer1b) = loopback_peer(RID_A, RID_B, VIP_A, VIP_B).await;
    let (peer2a, mut peer2b) = loopback_peer(RID_B, RID_A, VIP_B, VIP_A).await;

    assert_ne!(peer1a.rid, peer2a.rid);

    peer2a.enqueue(frame(VIP_A, 0xc2));

    let came_in_2 = tokio::time::timeout(std::time::Duration::from_secs(5), peer2b.receive_frame())
        .await
        .expect("peer 2 deadline")
        .expect("peer 2 frame");
    assert_eq!(came_in_2.last(), Some(&0xc2));

    let must_not_arrive = tokio::time::timeout(
        std::time::Duration::from_millis(400),
        peer1b.receive_frame(),
    )
    .await;
    assert!(
        must_not_arrive.is_err(),
        "peer 2's frame must not show up on peer 1"
    );
    assert_eq!(
        peer1b.rx_bytes.load(Ordering::SeqCst),
        0,
        "peer 1 must not have received bytes from peer 2"
    );

    drop(peer1a);
    drop(peer1b);
    drop(peer2a);
    drop(peer2b);
}

#[tokio::test]
async fn dead_peer_delivers_no_new_frames_and_releases_resources() {
    let (mut peer_opener, mut peer_responder) = loopback_peer(RID_A, RID_B, VIP_A, VIP_B).await;

    peer_responder.shutdown();
    assert!(peer_responder.is_dead(), "closing must set the dead flag");

    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    let new = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        peer_opener.receive_frame(),
    )
    .await;

    match new {
        Ok(None) | Err(_) => {}
        Ok(Some(frame)) => panic!(
            "a closed peer delivered {} bytes after the close; expected silence",
            frame.len()
        ),
    }
    assert!(
        peer_opener.is_dead(),
        "the other side must detect the channel close and not become a zombie peer"
    );

    drop(peer_opener);
    drop(peer_responder);
}

#[tokio::test]
async fn multiple_peers_keep_rid_to_channel_mapping() {
    let (a1, b1) = loopback_peer(RID_A, RID_B, VIP_A, VIP_B).await;
    let (a2, b2) = loopback_peer(RID_B + 10, RID_A + 10, VIP_B, VIP_A).await;

    let mut channels = std::collections::HashMap::new();
    channels.insert(a1.own_rid, a1.rid);
    channels.insert(a2.own_rid, a2.rid);

    assert_eq!(channels.len(), 2, "two peers, two entries");
    assert_eq!(channels.get(&RID_A), Some(&RID_B));
    assert_eq!(channels.get(&(RID_B + 10)), Some(&(RID_A + 10)));
    assert_ne!(
        channels.get(&RID_A),
        channels.get(&(RID_B + 10)),
        "different rids must not map to the same destination"
    );

    drop((a1, b1, a2, b2));
}
