use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept, udp_direct_connect};
use rustmin_vpn::peer::link::{PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::transport::enet_adapter::EnetAdapter;

const RID_OPENER: u64 = 970_001;
const RID_RESPONDER: u64 = 970_002;
const VIP_OPENER: [u8; 4] = [26, 0, 0, 1];
const VIP_RESPONDER: [u8; 4] = [26, 0, 0, 2];
const SECRET: &[u8] = b"secret-adapter-enet";
const FRAME: &[u8] = b"FRAME-VIA-ENET-ADAPTED";

#[tokio::test]
async fn enet_adapter_carries_peer_handshake_and_delivers_frame() {
    let nonce = random_nonce().expect("nonce");
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = probe.local_addr().unwrap();
    drop(probe);

    let (a, b) = tokio::join!(
        udp_direct_accept(destination, 0, 0, 0, nonce),
        udp_direct_connect(destination, 0, 0, 0, nonce),
    );
    let (channel_a, channel_b) = (a.expect("ENET acceptor"), b.expect("ENET initiator"));

    let ad_a = EnetAdapter::new(channel_a);
    let ad_b = EnetAdapter::new(channel_b);
    let (la, ea) = ad_a.split();
    let (lb, eb) = ad_b.split();

    let args_a = PeerLinkParams {
        own_rid: RID_OPENER,
        peer_rid: RID_RESPONDER,
        own_vip: VIP_OPENER,
        peer_vip: VIP_RESPONDER,
        secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
    };
    let args_b = PeerLinkParams {
        own_rid: RID_RESPONDER,
        peer_rid: RID_OPENER,
        own_vip: VIP_RESPONDER,
        peer_vip: VIP_OPENER,
        secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
    };

    let (peer_a, peer_b) = tokio::join!(
        PeerLink::open(la, ea, args_a),
        PeerLink::accept(lb, eb, args_b),
    );
    let mut peer_a = peer_a.expect("the opener completes the handshake through the adapter");
    let mut peer_b = peer_b.expect("the responder completes the handshake through the adapter");

    assert!(peer_a.enqueue(FRAME.to_vec()));
    let came = peer_b
        .receive_frame()
        .await
        .expect("frame arrived through the adapter");
    assert_eq!(came.as_slice(), FRAME, "the frame arrived byte for byte");

    assert!(peer_b.enqueue(FRAME.to_vec()));
    let came = peer_a
        .receive_frame()
        .await
        .expect("frame came back through the adapter");
    assert_eq!(came.as_slice(), FRAME, "the frame came back byte for byte");

    peer_a.shutdown();
    peer_b.shutdown();
}
