use anyhow::Result;
use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::{mac_for_vip, NodeAddr};
use rustmin_vpn::orchestration::{DialTarget, RaceTimings, TransportOrchestrator};
use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept};
use rustmin_vpn::peer::link::PeerLinkParams;
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::protocol::control::{
    ClientOp, NewConnection, ServerOp, TcpCandidates, UdpCandidates,
};
use rustmin_vpn::protocol::tlv::{TlvEncoder, TlvMessage, TlvTag};
use rustmin_vpn::session::secure_session::{
    accept_server, Authenticator, PrivateKey, SecureSession, ShCredential,
};
use rustmin_vpn::transport::enet_adapter::EnetAdapter;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const RID_INITIATOR: u64 = 5_700_101;
const RID_A: u64 = 5_700_001;
const RID_B: u64 = 5_700_002;
const VIP_INITIATOR: [u8; 4] = [26, 10, 0, 9];
const VIP_A: [u8; 4] = [26, 10, 0, 1];
const VIP_B: [u8; 4] = [26, 10, 0, 2];
const CREDENTIAL: &[u8] = b"test-credential-two-peers";
const PEER_SECRET: &[u8] = b"broker-secret-op11-two-peers";
const CID_A: u64 = 0x6d75_6c74_6960_0001;
const CID_B: u64 = 0x6d75_6c74_6960_0002;
const OFFER_SID: u32 = 0x2929;

const CLIENT_DIRECTION: TlvTag = TlvTag(0x0100_031f);
const SERVER_DIRECTION: TlvTag = TlvTag(0x0100_0320);
const TAG_RID: TlvTag = TlvTag(0x0200_01e1);
const TAG_SERVER_ID: TlvTag = TlvTag(0x0100_025b);
const TAG_TARGET_RID: TlvTag = TlvTag(0x0200_030b);

struct PeerMulti {
    initiator_rid: u64,
    initiator_plane: Arc<DataPlane>,
    target_plane: Arc<DataPlane>,
    target_hand: tokio::task::JoinHandle<Result<u64>>,
    shutdown: Arc<AtomicBool>,
}

fn test_plane(own_vip: [u8; 4], own_rid: u64) -> Arc<DataPlane> {
    let (tap, endpoint) = rustmin_vpn::tunnel::tap::MockTap::new();
    let _ = endpoint;
    Arc::new(DataPlane::new(
        NodeAddr::new(mac_for_vip(own_vip), own_vip),
        own_rid,
        Arc::new(LocalTap {
            device: Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Mock(tap)),
            mtu: 1500,
        }),
    ))
}

fn frame(dst_vip: [u8; 4], src_vip: [u8; 4], load: u8) -> Vec<u8> {
    let mut frame_bytes = Vec::new();
    frame_bytes.extend_from_slice(&mac_for_vip(dst_vip));
    frame_bytes.extend_from_slice(&mac_for_vip(src_vip));
    frame_bytes.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&20u16.to_be_bytes());
    ip[8] = 64;
    ip[12..16].copy_from_slice(&src_vip);
    ip[16..20].copy_from_slice(&dst_vip);
    let ck = rustmin_vpn::ethernet::checksum(&ip);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    frame_bytes.extend_from_slice(&ip);
    frame_bytes.resize(60, load);
    frame_bytes
}

fn msg_login_complete(server_id: u32, rid: u64) -> Vec<u8> {
    let mut msg = TlvEncoder::new();
    msg.message(SERVER_DIRECTION, ServerOp::LoginComplete as u32)
        .unwrap();
    msg.int64(TAG_RID, rid).unwrap();
    msg.int32(TAG_SERVER_ID, server_id).unwrap();
    msg.into_inner()
}

fn client_opcode(plain: &[u8]) -> Option<u32> {
    TlvMessage::parse(plain).ok()?.get_u32(CLIENT_DIRECTION)
}

fn login_target_rid(plain: &[u8]) -> Option<u64> {
    TlvMessage::parse(plain).ok()?.get_u64(TAG_TARGET_RID)
}

fn split(s: TcpStream) -> (TcpStream, TcpStream) {
    s.set_nonblocking(false).unwrap();
    let r = s.try_clone().unwrap();
    (r, s)
}

fn run_broker(
    listen_socket: TcpListener,
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
    acceptor_udp: std::net::SocketAddr,
    cid: u64,
    offered_rid: u64,
    nonce: u16,
) -> std::thread::JoinHandle<Result<()>> {
    std::thread::spawn(move || -> Result<()> {
        let private_key = PrivateKey::from_rsa(rsa);
        let (stream, _origin) = listen_socket.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        stream.set_write_timeout(Some(Duration::from_secs(60)))?;
        let (r, w) = split(stream);
        let mut secret_b = [0u8; 64];
        openssl::rand::rand_bytes(&mut secret_b).map_err(|e| anyhow::anyhow!("rand: {e}"))?;
        let mut salt = [0u8; 16];
        openssl::rand::rand_bytes(&mut salt).map_err(|e| anyhow::anyhow!("rand: {e}"))?;
        let auth = Authenticator {
            secret_bytes: Box::new(move |_p, _i| Some(ShCredential::Password(CREDENTIAL.to_vec()))),
        };
        let accepts = accept_server(
            r,
            w,
            vec![0u8; 65536],
            vec![0u8; 65536],
            &private_key,
            &auth,
            &salt,
            &secret_b,
        )
        .map_err(|e| anyhow::anyhow!("accept_server: {e}"))?;
        let mut session: SecureSession<TcpStream, TcpStream> = accepts.session;
        let login = session
            .receive()
            .map_err(|e| anyhow::anyhow!("login: {e}"))?;
        assert_eq!(client_opcode(&login), Some(ClientOp::Login as u32));
        let request =
            login_target_rid(&login).ok_or_else(|| anyhow::anyhow!("login without target_rid"))?;
        assert_eq!(
            request, offered_rid,
            "the login target must be the requested peer"
        );
        session.send(&msg_login_complete(OFFER_SID, RID_INITIATOR))?;
        let offer = NewConnection {
            cid,
            rid: offered_rid,
            secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
        };
        session.send(&offer.as_bytes())?;
        let mut op29_sent = false;
        while let Ok(msg) = session.receive() {
            match client_opcode(&msg) {
                Some(op) if op == ClientOp::TcpCandidates as u32 => {
                    let empty = TcpCandidates {
                        cid,
                        candidates: Vec::new(),
                    };
                    session.send(&empty.as_bytes())?;
                }
                Some(op) if op == ClientOp::UdpCandidates as u32 => {
                    if !op29_sent {
                        let response = UdpCandidates {
                            cid,
                            candidates: vec![acceptor_udp],
                            nonce: Some(nonce),
                        };
                        session.send(&response.as_bytes())?;
                        op29_sent = true;
                    }
                }
                Some(op) if op == ClientOp::RelayRequest as u32 => {}
                _ => {}
            }
        }
        Ok(())
    })
}

async fn run_acceptor(
    plane: Arc<DataPlane>,
    address: std::net::SocketAddr,
    nonce: u16,
    other_rid: u64,
    other_vip: [u8; 4],
    shutdown: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
) -> Result<u64> {
    let channel = udp_direct_accept(address, 0, 0, 0, nonce)
        .await
        .map_err(|e| anyhow::anyhow!("udp_direct_accept: {e}"))?;
    let (l, w) = EnetAdapter::new(channel).split();
    let args = PeerLinkParams {
        own_rid: plane.current_own_rid(),
        peer_rid: other_rid,
        own_vip: plane.local_node().vip,
        peer_vip: other_vip,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let rid = plane
        .accept_link(l, w, other_rid, other_vip, args.secret.clone())
        .await
        .map_err(|e| anyhow::anyhow!("accept peer: {e}"))?;
    println!("TWO_PEERS_ACCEPTOR rid={rid}");
    ready.store(true, Ordering::SeqCst);
    while !shutdown.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if plane.link(rid).map(|v| v.dead).unwrap_or(true) {
            println!("TWO_PEERS_PEER_DEAD rid={rid}");
            break;
        }
    }
    Ok(rid)
}

fn free_port() -> Result<u16> {
    let probe = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let port = probe.local_addr()?.port();
    drop(probe);
    Ok(port)
}

async fn build_peer(
    name: &str,
    target_rid: u64,
    target_vip: [u8; 4],
    cid: u64,
    initiator_vip: [u8; 4],
) -> Result<PeerMulti> {
    let module = {
        let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
        let m = rsa.n().to_vec();
        (rsa, m)
    };
    let (rsa, module) = module;
    let acceptor_port = free_port()?;
    let acceptor_udp: std::net::SocketAddr = format!("127.0.0.1:{acceptor_port}").parse()?;
    let listen_socket = TcpListener::bind("127.0.0.1:0")?;
    let broker_addr = listen_socket.local_addr()?;
    let nonce = random_nonce()?;
    let broker = run_broker(listen_socket, rsa, acceptor_udp, cid, target_rid, nonce);

    let target_plane = test_plane(target_vip, target_rid);
    let shutdown = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(AtomicBool::new(false));
    let target_hand = tokio::spawn(run_acceptor(
        Arc::clone(&target_plane),
        acceptor_udp,
        nonce,
        RID_INITIATOR,
        initiator_vip,
        Arc::clone(&shutdown),
        Arc::clone(&ready),
    ));

    let initiator_plane = test_plane(initiator_vip, RID_INITIATOR);
    let orch = Arc::new(TransportOrchestrator::new());
    let target = DialTarget {
        rid: target_rid,
        vip: target_vip,
        server: match broker_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            other => anyhow::bail!("broker ip is not ipv4: {other}"),
        },
        port: broker_addr.port(),
        own_rid: RID_INITIATOR,
        name: format!("dialer-{name}"),
        credential: CREDENTIAL.to_vec(),
        server_key_modulus: module,
        relay_only: false,
        prefer_direct: false,
        is_acceptor: false,
    };
    let outbound = orch
        .connect_with_timings(&initiator_plane, target, RaceTimings::for_tests())
        .await;
    let (rid, transport) = outbound.map_err(|e| anyhow::anyhow!("negotiation for {name}: {e}"))?;
    println!("TWO_PEERS_NEGOTIATION peer={name} rid={rid} transport={transport}");
    assert_eq!(transport, "enet", "the transport for {name} must be ENET");
    let _ = broker
        .join()
        .map_err(|_| anyhow::anyhow!("broker thread"))?;
    let deadline = Instant::now() + Duration::from_secs(20);
    while !ready.load(Ordering::SeqCst) && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        ready.load(Ordering::SeqCst),
        "the acceptor for {name} did not register the peer within 20 s"
    );
    Ok(PeerMulti {
        initiator_rid: rid,
        initiator_plane,
        target_plane,
        target_hand,
        shutdown,
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn two_enet_peers_coexist_isolated() {
    let (a, b) = tokio::join!(
        build_peer("A", RID_A, VIP_A, CID_A, VIP_INITIATOR),
        build_peer("B", RID_B, VIP_B, CID_B, VIP_INITIATOR),
    );
    let peer_a = a.expect("peer A through orchestration");
    let peer_b = b.expect("peer B through orchestration");

    for (link, vip) in [(&peer_a, VIP_A), (&peer_b, VIP_B)] {
        let view = link
            .target_plane
            .link(RID_INITIATOR)
            .expect("peer registered in the acceptor plane");
        assert_eq!(
            view.peer_mac,
            mac_for_vip(VIP_INITIATOR),
            "the MAC of the peer for {vip:?} must match the initiator VIP"
        );
        assert!(!view.dead, "the peer for {vip:?} must be alive");
    }

    let q_a = frame(VIP_INITIATOR, VIP_A, 0xa1);
    let delivered_a = peer_a.target_plane.from_local(&q_a);
    assert_eq!(delivered_a, 1, "the frame for A must be delivered");
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut rx_a = 0u64;
    let mut rx_b = 0u64;
    while Instant::now() < deadline && (rx_a < q_a.len() as u64 || rx_b == 0) {
        rx_a = peer_a
            .initiator_plane
            .view(peer_a.initiator_rid)
            .map(|v| v.rx_bytes)
            .unwrap_or(0);
        rx_b = peer_b
            .initiator_plane
            .view(peer_b.initiator_rid)
            .map(|v| v.rx_bytes)
            .unwrap_or(0);
        if rx_a >= q_a.len() as u64 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        rx_a >= q_a.len() as u64,
        "the frame addressed to A did not reach A's disk: rx_a={rx_a}"
    );
    assert_eq!(
        rx_b, 0,
        "B's peer received traffic that was not its own: rx_b={rx_b}"
    );
    println!("TWO_PEERS_ISOLATION_A_OK rx_a={rx_a} rx_b={rx_b}");

    let q_b = frame(VIP_INITIATOR, VIP_B, 0xb2);
    assert_eq!(
        peer_b.target_plane.from_local(&q_b),
        1,
        "the frame for B must be delivered"
    );
    let before_a = peer_a
        .initiator_plane
        .view(peer_a.initiator_rid)
        .map(|v| v.rx_bytes)
        .unwrap_or(0);
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut rx_b2 = 0u64;
    while Instant::now() < deadline && rx_b2 < q_b.len() as u64 {
        rx_b2 = peer_b
            .initiator_plane
            .view(peer_b.initiator_rid)
            .map(|v| v.rx_bytes)
            .unwrap_or(0);
        if rx_b2 >= q_b.len() as u64 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        rx_b2 >= q_b.len() as u64,
        "the frame addressed to B did not arrive: {rx_b2}"
    );
    let after_a = peer_a
        .initiator_plane
        .view(peer_a.initiator_rid)
        .map(|v| v.rx_bytes)
        .unwrap_or(0);
    assert_eq!(
        after_a, before_a,
        "A's peer received B's traffic: {after_a}"
    );
    println!("TWO_PEERS_ISOLATION_B_OK rx_b={rx_b2} rx_a_stable={after_a}");

    peer_a.target_plane.close();
    tokio::time::sleep(Duration::from_millis(300)).await;
    let q_b2 = frame(VIP_INITIATOR, VIP_B, 0xb3);
    assert_eq!(
        peer_b.target_plane.from_local(&q_b2),
        1,
        "the acceptor plane still delivers"
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut rx_b3 = 0u64;
    while Instant::now() < deadline && rx_b3 < q_b2.len() as u64 {
        rx_b3 = peer_b
            .initiator_plane
            .view(peer_b.initiator_rid)
            .map(|v| v.rx_bytes)
            .unwrap_or(0);
        if rx_b3 >= q_b2.len() as u64 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        rx_b3 >= q_b2.len() as u64,
        "B's peer stopped receiving: {rx_b3}"
    );
    println!("TWO_PEERS_REMOVAL_OK rx_b={rx_b3}");
    println!("TWO_PEERS_OK");

    peer_a.shutdown.store(true, Ordering::SeqCst);
    peer_b.shutdown.store(true, Ordering::SeqCst);
    let _ = tokio::join!(
        async {
            let _ = peer_a.target_hand.await;
        },
        async {
            let _ = peer_b.target_hand.await;
        },
    );
}
