use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept, udp_direct_connect};
use rustmin_vpn::peer::link::{PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::transport::enet_adapter::EnetAdapter;

const RID_OPENER: u64 = 971_001;
const RID_RESPONDER: u64 = 971_002;
const VIP_OPENER: [u8; 4] = [26, 0, 0, 1];
const VIP_RESPONDER: [u8; 4] = [26, 0, 0, 2];
const SECRET: &[u8] = b"secret-path-production";
const FRAME: &[u8] = b"FRAME-VIA-PATH-PRODUCTION!";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn production_path_without_broker_runs_sh_over_enet() {
    let nonce = random_nonce().expect("nonce");
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let destination = probe.local_addr().unwrap();
    drop(probe);

    let (a, b) = tokio::join!(
        udp_direct_accept(destination, 0, 0, 0, nonce),
        udp_direct_connect(destination, 0, 0, 0, nonce),
    );
    let (channel_a, channel_b) = (
        a.expect("ENET acceptor on the production path"),
        b.expect("ENET initiator on the production path"),
    );
    eprintln!("PROD_PATH: both ENET channels are ready");

    let ad_a = EnetAdapter::new(channel_a);
    let ad_b = EnetAdapter::new(channel_b);
    let (la, ea) = ad_a.split();
    let (lb, eb) = ad_b.split();
    eprintln!("PROD_PATH: adapters created");

    let args_a = PeerLinkParams {
        own_rid: RID_RESPONDER,
        peer_rid: RID_OPENER,
        own_vip: VIP_RESPONDER,
        peer_vip: VIP_OPENER,
        secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
    };
    let args_b = PeerLinkParams {
        own_rid: RID_OPENER,
        peer_rid: RID_RESPONDER,
        own_vip: VIP_OPENER,
        peer_vip: VIP_RESPONDER,
        secret: PeerSecret::new(SECRET.to_vec()).unwrap(),
    };

    let (peer_a, peer_b) = tokio::join!(
        PeerLink::accept(la, ea, args_a),
        PeerLink::open(lb, eb, args_b),
    );
    let mut peer_a = peer_a.expect("responder completes SH over ENET");
    let mut peer_b = peer_b.expect("opener completes SH over ENET");
    eprintln!("PROD_PATH: handshake complete on both sides");

    assert!(peer_b.enqueue(FRAME.to_vec()));
    let came = peer_a
        .receive_frame()
        .await
        .expect("frame over the production path");
    assert_eq!(came.as_slice(), FRAME);

    assert!(peer_a.enqueue(FRAME.to_vec()));
    let came = peer_b
        .receive_frame()
        .await
        .expect("return frame over the production path");
    assert_eq!(came.as_slice(), FRAME);
    eprintln!("PROD_PATH: frame in both directions");

    peer_a.shutdown();
    peer_b.shutdown();
}
