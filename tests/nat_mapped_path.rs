use anyhow::Result;
use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::{mac_for_vip, NodeAddr};
use rustmin_vpn::nat::ues::{TestServer, BASE_PORT, PORT_COUNT};
use rustmin_vpn::orchestration::{DialTarget, RaceTimings, TransportOrchestrator};
use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept};
use rustmin_vpn::peer::link::PeerLinkParams;
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::protocol::control::{
    ClientOp, MappedEndpoint, NewConnection, ServerOp, TcpCandidates, UdpCandidates,
};
use rustmin_vpn::protocol::tlv::{TlvEncoder, TlvMessage, TlvTag};
use rustmin_vpn::session::secure_session::{
    accept_server, Authenticator, PrivateKey, SecureSession, ShCredential,
};
use rustmin_vpn::transport::enet_adapter::EnetAdapter;
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const RID_INITIATOR: u64 = 5_900_001;
const RID_ACCEPTOR: u64 = 5_900_002;
const VIP_INITIATOR: [u8; 4] = [26, 0, 0, 1];
const VIP_ACCEPTOR: [u8; 4] = [26, 0, 0, 2];
const CREDENTIAL: &[u8] = b"test-credential-mapped";
const PEER_SECRET: &[u8] = b"broker-secret-op11-mapped";
const OFFER_CID: u64 = 0x6d61_7065_6164_6f30;
const OFFER_SID: u32 = 0x2939;
const IP_EXTRA: [u8; 4] = [10, 99, 99, 1];

const CLIENT_DIRECTION: TlvTag = TlvTag(0x0100_031f);
const SERVER_DIRECTION: TlvTag = TlvTag(0x0100_0320);
const TAG_RID: TlvTag = TlvTag(0x0200_01e1);
const TAG_SERVER_ID: TlvTag = TlvTag(0x0100_025b);
const TAG_TARGET_RID: TlvTag = TlvTag(0x0200_030b);
const TAG_HOSTS_UES: TlvTag = TlvTag(0x0000_1340);
const TAG_HOST_UES: TlvTag = TlvTag(0x0e00_036c);

fn extra_ip_text() -> String {
    IP_EXTRA
        .iter()
        .map(|b| b.to_string())
        .collect::<Vec<_>>()
        .join(".")
        + "/32"
}

fn ensure_extra_ip() -> Result<[u8; 4]> {
    let _ = std::process::Command::new("ip")
        .args(["addr", "add", &extra_ip_text(), "dev", "lo"])
        .output();
    Ok(IP_EXTRA)
}

fn remove_extra_ip() {
    let _ = std::process::Command::new("ip")
        .args(["addr", "del", &extra_ip_text(), "dev", "lo"])
        .output();
}

fn ues_hosts() -> Vec<[u8; 4]> {
    let mut v: Vec<[u8; 4]> = Vec::new();
    if let Ok(outbound) = std::process::Command::new("ip")
        .args(["-o", "addr", "show"])
        .output()
    {
        let text = String::from_utf8_lossy(&outbound.stdout).to_string();
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            if fields.find(|c| *c == "inet").is_none() {
                continue;
            }
            let Some(raw) = fields.next() else { continue };
            let Some((ip, _)) = raw.split_once('/') else {
                continue;
            };
            let Ok(address) = ip.parse::<std::net::Ipv4Addr>() else {
                continue;
            };
            let o = address.octets();
            if o[0] == 127 || o == [0, 0, 0, 0] {
                continue;
            }
            if !v.contains(&o) {
                v.push(o);
            }
        }
    }
    if !v.contains(&IP_EXTRA) {
        v.push(IP_EXTRA);
    }
    v.truncate(2);
    v
}

fn msg_login_complete(server_id: u32, ues: &[[u8; 4]]) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::LoginComplete as u32)
        .unwrap();
    enc.int64(TAG_RID, RID_INITIATOR).unwrap();
    enc.int32(TAG_SERVER_ID, server_id).unwrap();
    if !ues.is_empty() {
        enc.open(TAG_HOSTS_UES).unwrap();
        for h in ues {
            let text = h
                .iter()
                .map(|b| b.to_string())
                .collect::<Vec<_>>()
                .join(".");
            enc.asciiz(TAG_HOST_UES, &text).unwrap();
        }
        enc.close().unwrap();
    }
    enc.into_inner()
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

fn run_ues_server(device: &str, finish: Arc<AtomicBool>) -> std::thread::JoinHandle<u16> {
    let device = device.to_string();
    std::thread::spawn(move || {
        let mut a = match TestServer::start([0, 0, 0, 0], BASE_PORT, PORT_COUNT) {
            Ok(s) => s,
            Err(_) => return 0,
        };
        let port = a.port();
        let _ = std::fs::write(device.as_str(), format!("{port}\n"));
        let _ = a.serve(true);
        let deadline = std::time::Instant::now() + Duration::from_secs(40);
        while !finish.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        a.shutdown();
        port
    })
}

fn run_broker(
    listen_socket: TcpListener,
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
    acceptor_udp: std::net::SocketAddr,
    acceptor_nonce: u16,
    hosts: Vec<[u8; 4]>,
) -> std::thread::JoinHandle<Result<()>> {
    std::thread::spawn(move || -> Result<()> {
        let private_key = PrivateKey::from_rsa(rsa);
        let (stream, _origin) = listen_socket.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(120)))?;
        stream.set_write_timeout(Some(Duration::from_secs(120)))?;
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
        session.send(&msg_login_complete(OFFER_SID, &hosts))?;
        let offer = NewConnection {
            cid: OFFER_CID,
            rid: RID_ACCEPTOR,
            secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
        };
        session.send(&offer.as_bytes())?;
        println!("MAPPED_BROKER_OFFER");
        let mut op29_sent = false;
        let mut op7_sent = false;
        while let Ok(msg) = session.receive() {
            match client_opcode(&msg) {
                Some(op) if op == ClientOp::TcpCandidates as u32 => {
                    let empty = TcpCandidates {
                        cid: OFFER_CID,
                        candidates: Vec::new(),
                    };
                    session.send(&empty.as_bytes())?;
                    println!("MAPPED_BROKER_WITHOUT_TCP");
                }
                Some(op) if op == ClientOp::UdpCandidates as u32 => {
                    if !op29_sent {
                        let response = UdpCandidates {
                            cid: OFFER_CID,
                            candidates: Vec::new(),
                            nonce: None,
                        };
                        session.send(&response.as_bytes())?;
                        op29_sent = true;
                        println!("MAPPED_BROKER_OP29_WITHOUT_CANDIDATES");
                    }
                }
                Some(op) if op == ClientOp::MappedEndpoint as u32 => {
                    println!("MAPPED_BROKER_OP3_RECEIVED");
                    if !op7_sent {
                        let op7 = MappedEndpoint {
                            cid: OFFER_CID,
                            endpoint: acceptor_udp,
                            nonce: Some(acceptor_nonce),
                        };
                        session.send(&op7.as_bytes())?;
                        op7_sent = true;
                        println!("MAPPED_BROKER_OP7_SENT {acceptor_udp}");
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
    shutdown: Arc<AtomicBool>,
) -> Result<u64> {
    let channel = udp_direct_accept(address, 0, 0, 0, nonce)
        .await
        .map_err(|e| anyhow::anyhow!("udp_direct_accept: {e}"))?;
    let (l, w) = EnetAdapter::new(channel).split();
    let args = PeerLinkParams {
        own_rid: RID_ACCEPTOR,
        peer_rid: RID_INITIATOR,
        own_vip: VIP_ACCEPTOR,
        peer_vip: VIP_INITIATOR,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let rid = plane
        .accept_link(l, w, args.peer_rid, args.peer_vip, args.secret.clone())
        .await
        .map_err(|e| anyhow::anyhow!("accept peer: {e}"))?;
    println!("MAPPED_ACCEPTOR_SH rid={rid}");
    while !shutdown.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if plane.link(rid).map(|v| v.dead).unwrap_or(true) {
            break;
        }
    }
    Ok(rid)
}

fn test_plane(vip: [u8; 4], rid: u64) -> Arc<DataPlane> {
    let (tap, _endpoint) = rustmin_vpn::tunnel::tap::MockTap::new();
    Arc::new(DataPlane::new(
        NodeAddr::new(mac_for_vip(vip), vip),
        rid,
        Arc::new(LocalTap {
            device: Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Mock(tap)),
            mtu: 1500,
        }),
    ))
}

#[test]
fn mapped_path_op3_op7_punch_and_registration() -> Result<()> {
    ensure_extra_ip()?;
    let hosts = ues_hosts();
    println!("MAPPED_HOSTS {hosts:?}");
    if hosts.len() < 2 {
        remove_extra_ip();
        eprintln!("SKIPPED: this computer has no two addresses for the discovery");
        return Ok(());
    }
    let dir = "target/test-output/mapped_path";
    std::fs::create_dir_all(dir)?;
    let _ = std::fs::remove_file(format!("{dir}/ues"));

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(8)
        .enable_all()
        .build()
        .expect("proof runtime");
    let res = rt.block_on(async move {
        let ues_end = Arc::new(AtomicBool::new(false));
        let ues = run_ues_server(&format!("{dir}/ues"), Arc::clone(&ues_end));
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while !std::path::Path::new(&format!("{dir}/ues")).exists()
            && std::time::Instant::now() < deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let server_live = std::fs::read_to_string(format!("{dir}/ues"))
            .unwrap_or_default()
            .trim()
            .to_string();
        println!("MAPPED_UES_PORT {server_live}");

        let probe = std::net::UdpSocket::bind("127.0.0.1:0")?;
        let port = probe.local_addr()?.port();
        drop(probe);
        let acceptor_udp: std::net::SocketAddr = format!("127.0.0.1:{port}").parse()?;
        let nonce = random_nonce()?;
        let acceptor_plane = test_plane(VIP_ACCEPTOR, RID_ACCEPTOR);
        let shutdown = Arc::new(AtomicBool::new(false));
        let acceptor_hand = tokio::spawn(run_acceptor(
            Arc::clone(&acceptor_plane),
            acceptor_udp,
            nonce,
            Arc::clone(&shutdown),
        ));

        let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
        let module = rsa.n().to_vec();
        let listen_socket = TcpListener::bind("127.0.0.1:0")?;
        let broker_addr = listen_socket.local_addr()?;
        let broker = run_broker(listen_socket, rsa, acceptor_udp, nonce, hosts);

        let initiator_plane = test_plane(VIP_INITIATOR, RID_INITIATOR);
        let orch = Arc::new(TransportOrchestrator::new());
        let target = DialTarget {
            rid: RID_ACCEPTOR,
            vip: VIP_ACCEPTOR,
            server: match broker_addr.ip() {
                std::net::IpAddr::V4(v) => v.octets(),
                other => anyhow::bail!("broker ip is not ipv4: {other}"),
            },
            port: broker_addr.port(),
            own_rid: RID_INITIATOR,
            name: "dialer-mapped".to_string(),
            credential: CREDENTIAL.to_vec(),
            server_key_modulus: module,
            relay_only: false,
            prefer_direct: false,
            is_acceptor: false,
        };
        let outbound = orch
            .connect_with_timings(&initiator_plane, target, RaceTimings::for_tests())
            .await;
        shutdown.store(true, Ordering::SeqCst);
        let (rid, transport) = outbound.map_err(|e| anyhow::anyhow!("negotiation: {e}"))?;
        let view = initiator_plane.link(rid).expect("peer registered");
        println!("MAPPED_NEGOTIATION rid={rid} transport={transport}");
        assert_eq!(transport, "enet", "the mapped path won over ENET");
        assert_eq!(
            view.peer_mac,
            mac_for_vip(VIP_ACCEPTOR),
            "the peer MAC matches the acceptor VIP"
        );
        let acceptor_deadline = std::time::Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(v) = acceptor_plane.link(RID_INITIATOR) {
                assert!(!v.dead, "the acceptor's peer must be alive");
                break;
            }
            assert!(
                std::time::Instant::now() < acceptor_deadline,
                "the acceptor did not register the peer within 15 s"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        println!("MAPPED_PROOF_OK rid={rid} transport={transport}");
        let _ = tokio::time::timeout(Duration::from_secs(5), acceptor_hand).await;
        let _ = broker
            .join()
            .map_err(|_| anyhow::anyhow!("broker thread"))?;
        ues_end.store(true, Ordering::SeqCst);
        let _ = ues.join();
        Ok(())
    });
    remove_extra_ip();
    res
}

#[test]
fn op_7_parser_validates_nonce_ip_and_cid() {
    use rustmin_vpn::protocol::tlv::{TlvEncoder, TlvTag};

    fn build(cid: u64, ip: Option<&str>, port: Option<u32>, nonce: Option<u32>) -> Vec<u8> {
        let mut enc = TlvEncoder::new();
        enc.message(TlvTag(0x0100_0320), ServerOp::MappedEndpoint as u32)
            .unwrap();
        enc.int64(TlvTag(0x0200_01c1), cid).unwrap();
        enc.open(TlvTag(0x0000_1237)).unwrap();
        if let Some(ip) = ip {
            enc.text(TlvTag(0x0300_01c4), ip).unwrap();
        }
        if let Some(p) = port {
            enc.int32(TlvTag(0x0100_01c5), p).unwrap();
        }
        if let Some(n) = nonce {
            enc.int32(TlvTag(0x0100_020a), n).unwrap();
        }
        enc.close().unwrap();
        enc.into_inner()
    }

    let msg = TlvMessage::parse(&build(7, Some("203.0.113.9"), Some(45001), Some(777)))
        .expect("valid message");
    let e = MappedEndpoint::from_tlv(&msg).expect("endpoint valid");
    assert_eq!(e.endpoint.port(), 45001);
    assert_eq!(e.nonce, Some(777), "a valid nonce passes unchanged");

    let msg = TlvMessage::parse(&build(7, Some("203.0.113.9"), Some(45001), Some(0))).unwrap();
    assert_eq!(
        MappedEndpoint::from_tlv(&msg).unwrap().nonce,
        None,
        "nonce 0 must count as missing"
    );
    let msg = TlvMessage::parse(&build(7, Some("203.0.113.9"), Some(45001), Some(65536))).unwrap();
    assert_eq!(
        MappedEndpoint::from_tlv(&msg).unwrap().nonce,
        None,
        "nonce 65536 must not become 0 through the cast"
    );
    assert!(
        MappedEndpoint::from_tlv(
            &TlvMessage::parse(&build(7, Some("203.0.113.9"), Some(45001), Some(65535))).unwrap()
        )
        .unwrap()
        .nonce
            == Some(65535)
    );

    let msg = TlvMessage::parse(&build(7, Some("0.0.0.0"), Some(45001), None)).unwrap();
    let e = MappedEndpoint::from_tlv(&msg).unwrap();
    assert_eq!(e.endpoint.port(), 0, "0.0.0.0 yields no candidate");
    let msg = TlvMessage::parse(&build(7, None, Some(45001), None)).unwrap();
    assert_eq!(
        MappedEndpoint::from_tlv(&msg).unwrap().endpoint.port(),
        0,
        "a missing IP yields no candidate"
    );
    let msg = TlvMessage::parse(&build(7, Some("239.5.5.5"), Some(45001), None)).unwrap();
    assert_eq!(
        MappedEndpoint::from_tlv(&msg).unwrap().endpoint.port(),
        0,
        "multicast yields no candidate"
    );

    let msg = TlvMessage::parse(&build(7, None, None, None)).unwrap();
    assert_eq!(MappedEndpoint::from_tlv(&msg).unwrap().endpoint.port(), 0);

    let msg = TlvMessage::parse(&build(0, Some("203.0.113.9"), Some(45001), None)).unwrap();
    assert!(
        MappedEndpoint::from_tlv(&msg).is_err(),
        "cid 0 must make op 7 invalid"
    );
}
