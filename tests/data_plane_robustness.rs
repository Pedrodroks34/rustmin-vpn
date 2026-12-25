use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::{self, Mac, NodeAddr};
use rustmin_vpn::peer::link::{split_tcp, PeerLink, PeerLinkParams, LINK_QUEUE_CAPACITY};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::tunnel::tap::{MockTap, MockTapEndpoint};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

const RID_ME: u64 = 920_001;
const RID_A: u64 = 920_002;
const RID_B: u64 = 920_003;
const RID_C: u64 = 920_004;
const VIP_ME: [u8; 4] = [26, 0, 0, 1];
const VIP_A: [u8; 4] = [26, 0, 0, 2];
const VIP_B: [u8; 4] = [26, 0, 0, 3];
const VIP_C: [u8; 4] = [26, 0, 0, 4];
const SECRET: &[u8] = b"secret-robustness-datapath";

fn mac_for_vip(vip: [u8; 4]) -> Mac {
    ethernet::mac_for_vip(vip)
}

fn args(own_rid: u64, other_rid: u64, own_vip: [u8; 4], other_vip: [u8; 4]) -> PeerLinkParams {
    PeerLinkParams {
        own_rid,
        peer_rid: other_rid,
        own_vip,
        peer_vip: other_vip,
        secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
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

fn plane_with_mock() -> (Arc<DataPlane>, Arc<MockTapEndpoint>) {
    let (tap, endpoint) = MockTap::new();
    let tap_local = Arc::new(LocalTap {
        device: Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Mock(tap)),
        mtu: 1500,
    });
    let local_node = NodeAddr::new(mac_for_vip(VIP_ME), VIP_ME);
    (
        Arc::new(DataPlane::new(local_node, RID_ME, tap_local)),
        endpoint,
    )
}

fn arp_frame(dst_mac: Mac, src_mac: Mac, sender_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(60);
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0806u16.to_be_bytes());
    frame.extend_from_slice(&0x0001u16.to_be_bytes());
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.push(6);
    frame.push(4);
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&sender_ip);
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&target_ip);
    frame.resize(60, 0);
    frame
}

const MARKER_AT: usize = 59;

fn unicast_to(vip: [u8; 4], marker_name: u8) -> Vec<u8> {
    let mut frame = arp_frame(mac_for_vip(vip), mac_for_vip(VIP_ME), VIP_ME, vip);
    frame[MARKER_AT] = marker_name;
    frame
}

fn gratuitous_arp(marker_name: u8) -> Vec<u8> {
    let mut frame = arp_frame(ethernet::MAC_BROADCAST, mac_for_vip(VIP_ME), VIP_ME, VIP_ME);
    frame[MARKER_AT] = marker_name;
    frame
}

#[tokio::test]
async fn frame_flood_is_fully_accounted_and_delivers_what_was_dispatched() {
    let (plane, _endpoint) = plane_with_mock();
    let (my, mut another) = loopback_peer(RID_ME, RID_A, VIP_ME, VIP_A).await;
    plane.register(my);

    let total = 4_000usize;
    let mut dispatched = 0usize;
    for i in 0..total {
        if plane.from_local(&unicast_to(VIP_A, (i % 251) as u8)) > 0 {
            dispatched += 1;
        }
    }

    let counters = plane.counters();
    let drops = counters.link_drops.load(Ordering::SeqCst) as usize;
    assert_eq!(
        dispatched + drops,
        total,
        "every frame must be either dispatched or dropped: complete accounting, \
         nothing vanishes silently"
    );
    assert_eq!(
        counters.frames_dispatched.load(Ordering::SeqCst) as usize,
        dispatched,
        "the plane counter must match what from_local returned"
    );

    let mut received_list = 0usize;
    while received_list < dispatched {
        let frame = tokio::time::timeout(Duration::from_secs(5), another.receive_frame())
            .await
            .expect("deadline")
            .expect("frame");
        assert_eq!(frame.len(), 60);
        received_list += 1;
    }
    assert_eq!(
        received_list, dispatched,
        "what was dispatched must arrive: no phantom deliveries in the count"
    );
    let extra = tokio::time::timeout(Duration::from_millis(300), another.receive_frame()).await;
    assert!(
        extra.is_err(),
        "a dropped frame must not show up on the other side"
    );

    drop((another,));
}

#[tokio::test]
async fn out_of_range_frame_never_enters_queue() {
    let (plane, _endpoint) = plane_with_mock();
    let (my, _other) = loopback_peer(RID_ME, RID_A, VIP_ME, VIP_A).await;
    let discarded_before = my.dropped.load(Ordering::SeqCst);

    let short = unicast_to(VIP_A, 1);
    let mut short = short;
    short.truncate(13);
    assert!(!my.enqueue(short), "a 13-byte frame must not get in");

    let mut long = unicast_to(VIP_A, 2);
    long.resize(1515, 0);
    assert!(!my.enqueue(long), "a 1515-byte frame must not get in");

    assert_eq!(
        my.dropped.load(Ordering::SeqCst),
        discarded_before + 2,
        "both drops must be counted in the peer"
    );
    assert_eq!(
        plane.counters().frames_dispatched.load(Ordering::SeqCst),
        0,
        "the plane dispatched nothing"
    );
    drop((_other,));
}

#[tokio::test]
async fn gratuitous_broadcast_reaches_all_and_unicast_only_the_target() {
    let (plane, _endpoint) = plane_with_mock();
    let (m1, mut b1) = loopback_peer(RID_ME, RID_A, VIP_ME, VIP_A).await;
    let (m2, mut b2) = loopback_peer(RID_ME, RID_B, VIP_ME, VIP_B).await;
    let (m3, mut b3) = loopback_peer(RID_ME, RID_C, VIP_ME, VIP_C).await;
    plane.register(m1);
    plane.register(m2);
    plane.register(m3);

    assert_eq!(
        plane.from_local(&gratuitous_arp(0x51)),
        3,
        "gratuitous ARP is FrameTarget::All: one copy per peer"
    );
    for (name, link) in [("A", &mut b1), ("B", &mut b2), ("C", &mut b3)] {
        let frame = tokio::time::timeout(Duration::from_secs(5), link.receive_frame())
            .await
            .unwrap_or_else(|_| panic!("peer {name} did not receive the broadcast"))
            .expect("frame");
        assert_eq!(frame[MARKER_AT], 0x51);
    }

    assert_eq!(
        plane.from_local(&unicast_to(VIP_B, 0x52)),
        1,
        "a unicast goes to the peer of the VIP and to nobody else"
    );
    let frame = tokio::time::timeout(Duration::from_secs(5), b2.receive_frame())
        .await
        .expect("deadline")
        .expect("frame");
    assert_eq!(frame[MARKER_AT], 0x52);
    for (name, link) in [("A", &mut b1), ("C", &mut b3)] {
        let leaked = tokio::time::timeout(Duration::from_millis(400), link.receive_frame()).await;
        assert!(leaked.is_err(), "the unicast of B leaked to peer {name}");
    }

    assert_eq!(
        plane.from_local(&unicast_to([26, 0, 0, 99], 0x53)),
        0,
        "VIP without a peer: nothing dispatched, nothing counted as delivered"
    );

    drop((b1, b2, b3));
}

async fn peer_with_delivery(
    plane: &Arc<DataPlane>,
    other_rid: u64,
    other_vip: [u8; 4],
) -> (u64, PeerLink) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap();
    let connected = tokio::net::TcpStream::connect(port).await.unwrap();
    let (r, w) = split_tcp(connected.into_std().unwrap()).unwrap();
    let opener = tokio::spawn(async move {
        PeerLink::open(r, w, args(other_rid, RID_ME, other_vip, VIP_ME)).await
    });

    let (stream, _) = listener.accept().await.unwrap();
    let (r, w) = split_tcp(stream.into_std().unwrap()).unwrap();
    let secret = PeerSecret::new(SECRET.to_vec()).unwrap();
    let rid = plane
        .accept_link(r, w, other_rid, other_vip, secret)
        .await
        .expect("accept the peer into the plane");
    (rid, opener.await.unwrap().unwrap())
}

#[tokio::test]
async fn foreign_origin_frame_never_enters_local_tap() {
    let (plane, _endpoint) = plane_with_mock();
    let (_rid, another) = peer_with_delivery(&plane, RID_A, VIP_A).await;

    let spurious = arp_frame(mac_for_vip(VIP_C), mac_for_vip(VIP_C), VIP_C, VIP_ME);
    another.enqueue(spurious);
    tokio::time::sleep(Duration::from_millis(600)).await;

    let counters = plane.counters();
    assert_eq!(
        counters.frames_written.load(Ordering::SeqCst),
        0,
        "a frame with a foreign source must not be written to the local TAP"
    );
    assert!(
        counters.invalid_frames.load(Ordering::SeqCst) >= 1,
        "the refusal must be counted, not silent"
    );

    let own = arp_frame(mac_for_vip(VIP_ME), mac_for_vip(VIP_A), VIP_A, VIP_ME);
    another.enqueue(own);
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        counters.frames_written.load(Ordering::SeqCst),
        1,
        "a frame legitimately addressed to this node must reach the local TAP"
    );

    drop((another,));
}

#[tokio::test]
async fn removal_under_traffic_discards_immediately() {
    let (plane, _endpoint) = plane_with_mock();
    let (m1, mut b1) = loopback_peer(RID_ME, RID_A, VIP_ME, VIP_A).await;
    let (m2, mut b2) = loopback_peer(RID_ME, RID_B, VIP_ME, VIP_B).await;
    plane.register(m1);
    plane.register(m2);

    b1.shutdown();
    tokio::time::sleep(Duration::from_millis(400)).await;
    plane.reap_dead();

    let before = plane.counters().frames_dispatched.load(Ordering::SeqCst);
    assert_eq!(
        plane.from_local(&unicast_to(VIP_A, 0x61)),
        0,
        "a removed peer must not be a target"
    );
    assert_eq!(
        plane.counters().frames_dispatched.load(Ordering::SeqCst),
        before,
        "the count must not grow with deliveries to a dead peer"
    );

    assert_eq!(plane.from_local(&unicast_to(VIP_B, 0x62)), 1);
    let frame = tokio::time::timeout(Duration::from_secs(5), b2.receive_frame())
        .await
        .expect("deadline")
        .expect("frame");
    assert_eq!(frame[MARKER_AT], 0x62, "the other peer keeps being served");

    drop((b2,));
}

#[tokio::test]
async fn shutdown_with_pending_frames_neither_delivers_nor_leaks() {
    let (plane, _endpoint) = plane_with_mock();
    let (my, another) = loopback_peer(RID_ME, RID_A, VIP_ME, VIP_A).await;
    plane.register(my);

    let written_before = plane.counters().frames_written.load(Ordering::SeqCst);
    let accepted = (0..LINK_QUEUE_CAPACITY)
        .filter(|i| plane.from_local(&unicast_to(VIP_A, *i as u8)) > 0)
        .count();
    assert_eq!(
        accepted, LINK_QUEUE_CAPACITY,
        "the queue filled up before shutdown"
    );

    plane.close();
    tokio::time::sleep(Duration::from_millis(400)).await;

    assert_eq!(
        plane.from_local(&unicast_to(VIP_A, 0x71)),
        0,
        "a closed plane dispatches nothing more"
    );

    let finish = plane.counters().frames_written.load(Ordering::SeqCst);
    assert_eq!(
        written_before, finish,
        "nothing was written to the TAP after closing"
    );

    drop((another,));
}
