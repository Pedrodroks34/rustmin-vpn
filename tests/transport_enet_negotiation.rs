use anyhow::Result;
use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::mac_for_vip;
use rustmin_vpn::ethernet::NodeAddr;
use rustmin_vpn::orchestration::{AttemptState, DialTarget, RaceTimings, TransportOrchestrator};
use rustmin_vpn::peer::direct_udp::udp_direct_accept;
use rustmin_vpn::peer::link::{PeerLink, PeerLinkParams};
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
use std::sync::{Arc, Mutex};
use std::time::Duration;

const RID_INITIATOR: u64 = 970_001;
const RID_ACCEPTOR: u64 = 970_002;
const VIP_INITIATOR: [u8; 4] = [26, 0, 0, 1];
const VIP_ACCEPTOR: [u8; 4] = [26, 0, 0, 2];
const CREDENTIAL: &[u8] = b"test-credential";
const PEER_SECRET: &[u8] = b"broker-secret-op11";
const OFFER_CID: u64 = 0x6162_6364_6566_3031;
const OFFER_SID: u32 = 0x2028;
const NONCE_UDP: u16 = 0x2a2b;

const CLIENT_DIRECTION: TlvTag = TlvTag(0x0100_031f);
const SERVER_DIRECTION: TlvTag = TlvTag(0x0100_0320);
const TAG_RID: TlvTag = TlvTag(0x0200_01e1);
const TAG_SERVER_ID: TlvTag = TlvTag(0x0100_025b);
const TAG_TARGET_RID: TlvTag = TlvTag(0x0200_030b);

struct Scenario {
    dir: std::path::PathBuf,
    module: Vec<u8>,
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
}

impl Scenario {
    fn new(name: &str) -> Result<Self> {
        let dir = std::path::PathBuf::from(format!("target/test-output/enet_negotiation/{name}"));
        std::fs::create_dir_all(&dir)?;
        let _ = std::fs::remove_file(dir.join("acceptor_udp"));
        let _ = std::fs::remove_file(dir.join("broker"));
        let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
        let module = rsa.n().to_vec();
        Ok(Self { dir, module, rsa })
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_string()
    }
}

fn msg_login_complete(server_id: u32) -> Vec<u8> {
    let mut msg = TlvEncoder::new();
    msg.message(SERVER_DIRECTION, ServerOp::LoginComplete as u32)
        .unwrap();
    msg.int64(TAG_RID, RID_INITIATOR).unwrap();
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

type TcpFailed = (std::net::SocketAddr, std::sync::mpsc::Receiver<()>);

fn run_broker(
    c: &Scenario,
    mut failed_tcp: Option<TcpFailed>,
) -> Result<std::thread::JoinHandle<Result<()>>> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    std::fs::write(c.path("broker"), listener.local_addr()?.to_string())?;
    let acceptor_udp = std::fs::read_to_string(c.path("acceptor_udp"))
        .map_err(|e| anyhow::anyhow!("UDP acceptor unavailable: {e}"))?
        .trim()
        .to_string();
    let acceptor_address: std::net::SocketAddr = acceptor_udp
        .parse()
        .map_err(|e| anyhow::anyhow!("invalid acceptor address ({acceptor_udp}): {e}"))?;
    let rsa = c.rsa.clone();

    Ok(std::thread::spawn(move || -> Result<()> {
        let private_key = PrivateKey::from_rsa(rsa);
        let (stream, _origin) = listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;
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
            request, RID_ACCEPTOR,
            "the login target must be the requested peer"
        );
        session.send(&msg_login_complete(OFFER_SID))?;
        let offer = NewConnection {
            cid: OFFER_CID,
            rid: RID_ACCEPTOR,
            secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
        };
        session.send(&offer.as_bytes())?;
        println!("BROKER_OFFER");

        let mut op29_sent = false;
        while let Ok(msg) = session.receive() {
            match client_opcode(&msg) {
                Some(op) if op == ClientOp::TcpCandidates as u32 => {
                    let candidate_list = TcpCandidates {
                        cid: OFFER_CID,
                        candidates: failed_tcp
                            .as_ref()
                            .map(|(addr, _)| vec![*addr])
                            .unwrap_or_default(),
                    };
                    session.send(&candidate_list.as_bytes())?;
                }
                Some(op) if op == ClientOp::UdpCandidates as u32 => {
                    if !op29_sent {
                        if let Some((_, ready)) = failed_tcp.take() {
                            ready.recv_timeout(Duration::from_secs(5))?;
                        }
                        let response = UdpCandidates {
                            cid: OFFER_CID,
                            candidates: vec![acceptor_address],
                            nonce: Some(NONCE_UDP),
                        };
                        session.send(&response.as_bytes())?;
                        op29_sent = true;
                        println!("BROKER_OP29 {acceptor_address}");
                    }
                }
                Some(op) if op == ClientOp::RelayRequest as u32 => {
                    println!("BROKER_OP22_IGNORED");
                }
                _ => {}
            }
        }
        Ok(())
    }))
}

async fn run_acceptor(
    dir_udp: String,
    shutdown: Arc<AtomicBool>,
    finish: Arc<Mutex<Option<PeerLink>>>,
) -> Result<()> {
    let probe = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let port = probe.local_addr()?.port();
    drop(probe);
    std::fs::write(&dir_udp, format!("127.0.0.1:{port}"))?;
    let address: std::net::SocketAddr = format!("127.0.0.1:{port}").parse()?;

    let channel = udp_direct_accept(address, 0, 0, 0, NONCE_UDP)
        .await
        .map_err(|e| anyhow::anyhow!("udp_direct_accept: {e}"))?;
    println!("ACCEPTOR_ENET");
    let (l, w) = EnetAdapter::new(channel).split();
    let args = PeerLinkParams {
        own_rid: RID_ACCEPTOR,
        peer_rid: RID_INITIATOR,
        own_vip: VIP_ACCEPTOR,
        peer_vip: VIP_INITIATOR,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let mut link = PeerLink::accept(l, w, args)
        .await
        .map_err(|e| anyhow::anyhow!("accept: {e}"))?;
    println!("ACCEPTOR_SH");

    while !shutdown.load(Ordering::SeqCst) {
        match tokio::time::timeout(Duration::from_millis(200), link.receive_frame()).await {
            Ok(Some(frame)) => {
                println!("ACCEPTOR_FRAME {} bytes", frame.len());
                if !link.enqueue(frame) {
                    break;
                }
            }
            Ok(None) => {
                println!("ACCEPTOR_PEER_CLOSED");
                break;
            }
            Err(_) => continue,
        }
    }
    if let Ok(mut g) = finish.lock() {
        *g = Some(link);
    }
    Ok(())
}

fn test_plane(
    rid: u64,
) -> (
    Arc<DataPlane>,
    Arc<rustmin_vpn::tunnel::tap::MockTapEndpoint>,
) {
    let (tap, endpoint) = rustmin_vpn::tunnel::tap::MockTap::new();
    (
        Arc::new(DataPlane::new(
            NodeAddr::new(mac_for_vip(VIP_INITIATOR), VIP_INITIATOR),
            rid,
            Arc::new(LocalTap {
                device: Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Mock(tap)),
                mtu: 1500,
            }),
        )),
        endpoint,
    )
}

fn frame(load: u8) -> Vec<u8> {
    let mut frame_bytes = Vec::new();
    frame_bytes.extend_from_slice(&mac_for_vip(VIP_ACCEPTOR));
    frame_bytes.extend_from_slice(&mac_for_vip(VIP_INITIATOR));
    frame_bytes.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&20u16.to_be_bytes());
    ip[8] = 64;
    ip[12..16].copy_from_slice(&VIP_INITIATOR);
    ip[16..20].copy_from_slice(&VIP_ACCEPTOR);
    let ck = rustmin_vpn::ethernet::checksum(&ip);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    frame_bytes.extend_from_slice(&ip);
    frame_bytes.resize(60, load);
    frame_bytes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn udp_enet_negotiation_registers_peer_and_carries_frame() {
    prove_enet_fallback(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tcp_arrives_first_but_enet_wins_after_handshake_failure() {
    prove_enet_fallback(true).await;
}

async fn prove_enet_fallback(with_failed_tcp: bool) {
    let c = Scenario::new(if with_failed_tcp {
        "enet-fallback"
    } else {
        "enet"
    })
    .expect("scenario");
    let (failed_tcp, tcp_peer) = if with_failed_tcp {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let link = tokio::task::spawn_blocking(move || -> Result<()> {
            use rustmin_vpn::peer::direct_tcp::{accept_optional_preamble, PreambleSeen};
            use std::io::Read;
            let (socket, _) = listener.accept()?;
            socket.set_read_timeout(Some(Duration::from_secs(5)))?;
            socket.set_write_timeout(Some(Duration::from_secs(5)))?;
            let mut write = socket.try_clone()?;
            let (mut read, seen) = accept_optional_preamble(
                socket,
                &mut write,
                RID_INITIATOR,
                OFFER_CID,
                Duration::from_secs(3),
            )?;
            anyhow::ensure!(
                matches!(seen, PreambleSeen::Valid),
                "TCP did not get past the preamble"
            );
            read.read_exact(&mut [0; 1])?;
            write.shutdown(std::net::Shutdown::Both)?;
            tx.send(())?;
            Ok(())
        });
        (Some((addr, rx)), Some(link))
    } else {
        (None, None)
    };
    let dir_udp = c.path("acceptor_udp");
    let shutdown = Arc::new(AtomicBool::new(false));
    let finish = Arc::new(Mutex::new(None));

    let is_acceptor = tokio::spawn(run_acceptor(
        dir_udp,
        Arc::clone(&shutdown),
        Arc::clone(&finish),
    ));

    let broker = {
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            if std::path::Path::new(&c.path("acceptor_udp")).exists() {
                break run_broker(&c, failed_tcp).expect("broker");
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the acceptor did not publish its UDP port"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let broker_addr: std::net::SocketAddr = std::fs::read_to_string(c.path("broker"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    let (plane, _endpoint) = test_plane(RID_INITIATOR);
    let orch = Arc::new(TransportOrchestrator::new());
    let target = DialTarget {
        rid: RID_ACCEPTOR,
        vip: VIP_ACCEPTOR,
        server: match broker_addr.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            other => panic!("broker ip is not ipv4: {other}"),
        },
        port: broker_addr.port(),
        own_rid: RID_INITIATOR,
        name: "node-initiator-enet".to_string(),
        credential: CREDENTIAL.to_vec(),
        server_key_modulus: c.module.clone(),
        relay_only: false,
        prefer_direct: false,
        is_acceptor: false,
    };

    let outbound = orch
        .connect_with_timings(&plane, target, RaceTimings::for_tests())
        .await;
    let (rid, transport) = match outbound {
        Ok(link) => link,
        Err(e) => {
            let _ = is_acceptor.await;
            match broker.join() {
                Ok(b) => println!("BROKER_END {b:?}"),
                Err(_) => println!("BROKER_END join failed"),
            }
            panic!("negotiation over the UDP/ENET path failed: {e}");
        }
    };
    assert_eq!(
        rid, RID_ACCEPTOR,
        "the registered peer is the one from the offer"
    );
    assert_eq!(transport, "enet", "the winning transport must be ENET");
    let view = plane.link(rid).expect("the peer must be in the data plane");
    assert_eq!(
        view.peer_mac,
        mac_for_vip(VIP_ACCEPTOR),
        "the peer MAC matches the offer VIP: the identity survived the UDP path"
    );
    assert_eq!(
        orch.view(rid).map(|v| v.state),
        Some(AttemptState::ConnectedEnet),
        "the orchestrator state confirms ENET"
    );

    let frame_bytes = frame(0x5a);
    let delivered = plane.from_local(&frame_bytes);
    assert_eq!(
        delivered, 1,
        "the frame must be delivered to the registered peer"
    );
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(v) = plane.view(rid) {
            if v.rx_bytes >= frame_bytes.len() as u64 {
                println!(
                    "PROOF_ENET_OK rid={rid} transport={transport} rx={}",
                    v.rx_bytes
                );
                shutdown.store(true, Ordering::SeqCst);
                break;
            }
        }
        if std::time::Instant::now() > deadline {
            shutdown.store(true, Ordering::SeqCst);
            let v = plane.view(rid);
            panic!(
                "the frame did not come back over ENET: {:?}",
                v.map(|v| v.rx_bytes)
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let _ = is_acceptor.await;
    broker.join().expect("broker thread").expect("broker");
    if let Some(link) = tcp_peer {
        link.await
            .expect("thread TCP")
            .expect("TCP reached the handshake");
    }
}
