use anyhow::Result;
use rustmin_vpn::nat::ues::TestServer;
use rustmin_vpn::orchestration::{DialTarget, RaceTimings};
use rustmin_vpn::peer::direct_tcp::{preamble_is_valid, preamble_response, PREAMBLE_SIZE};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::protocol::control::{ClientOp, NewConnection, ServerOp, TcpCandidates};
use rustmin_vpn::protocol::tlv::{TlvEncoder, TlvMessage, TlvTag};
use rustmin_vpn::session::secure_session::{
    accept_server, Authenticator, PrivateKey, SecureSession, ShCredential,
};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const RID_INITIATOR: u64 = 970_001;
const RID_ACCEPTOR: u64 = 970_002;
const VIP_INITIATOR: [u8; 4] = [26, 0, 0, 1];
const VIP_ACCEPTOR: [u8; 4] = [26, 0, 0, 2];
const CREDENTIAL: &[u8] = b"test-credential";
const PEER_SECRET: &[u8] = b"broker-secret-op11";
const OFFER_CID: u64 = 0x6162_6364_6566_6768;
const OFFER_SID: u32 = 0x0c1d;

const CLIENT_DIRECTION: TlvTag = TlvTag(0x0100_031f);
const SERVER_DIRECTION: TlvTag = TlvTag(0x0100_0320);
const TAG_RID: TlvTag = TlvTag(0x0200_01e1);
const TAG_SERVER_ID: TlvTag = TlvTag(0x0100_025b);
const TAG_CID: TlvTag = TlvTag(0x0200_01c1);
const TAG_TARGET_RID: TlvTag = TlvTag(0x0200_030b);
const TAG_HOSTS_UES: TlvTag = TlvTag(0x0000_1340);
const TAG_HOST_UES: TlvTag = TlvTag(0x0e00_036c);

struct Scenario {
    dir: std::path::PathBuf,
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
}

impl Scenario {
    fn new(name: &str) -> Result<Self> {
        let dir = std::path::PathBuf::from(format!("target/test-output/ues/{name}"));
        std::fs::create_dir_all(&dir)?;
        for device in ["broker", "acceptor", "ues"] {
            let _ = std::fs::remove_file(dir.join(device));
        }
        let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
        Ok(Self { dir, rsa })
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_string()
    }

    fn read_address(&self, name: &str) -> Result<std::net::SocketAddr> {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(t) = std::fs::read_to_string(self.dir.join(name)) {
                let t = t.trim();
                if !t.is_empty() {
                    return t
                        .parse()
                        .map_err(|e| anyhow::anyhow!("invalid address for {name}: {e}"));
                }
            }
            if std::time::Instant::now() > deadline {
                return Err(anyhow::anyhow!("{name} did not publish an address"));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }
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

fn local_non_loopback_addresses() -> Vec<[u8; 4]> {
    let outbound = std::process::Command::new("ip")
        .args(["-o", "addr", "show"])
        .output();
    let Ok(outbound) = outbound else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&outbound.stdout).to_string();
    let mut v: Vec<[u8; 4]> = Vec::new();
    for line in text.lines() {
        let mut fields = line.split_whitespace();
        let elsewhere = fields.find(|c| *c == "inet");
        if elsewhere.is_none() {
            continue;
        }
        let Some(raw) = fields.next() else {
            continue;
        };
        let Some((ip, _mask)) = raw.split_once('/') else {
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
    v.truncate(2);
    v
}

fn run_ues_server(device: &str, hosts: &[[u8; 4]]) -> std::thread::JoinHandle<u16> {
    let device = device.to_string();
    let _ = hosts;
    std::thread::spawn(move || {
        let mut a = match TestServer::start(
            [0, 0, 0, 0],
            rustmin_vpn::nat::ues::BASE_PORT,
            rustmin_vpn::nat::ues::PORT_COUNT,
        ) {
            Ok(s) => s,
            Err(_) => return 0,
        };
        let port = a.port();
        let _ = std::fs::write(device.as_str(), format!("{port}\n"));
        let _ = a.serve(true);
        std::thread::sleep(Duration::from_secs(6));
        a.shutdown();
        port
    })
}

fn run_broker(
    c: &Scenario,
    ues_hosts: Vec<[u8; 4]>,
    ues_port: u16,
    without_hosts: bool,
) -> Result<std::thread::JoinHandle<anyhow::Result<()>>> {
    let listen_socket = c.path("broker");
    let acceptor_file = c.path("acceptor");
    let rsa = c.rsa.clone();
    let c_without_hosts: u8 = if without_hosts { 1 } else { 0 };
    Ok(std::thread::spawn(move || {
        let private_key = PrivateKey::from_rsa(rsa);
        let listener = TcpListener::bind("127.0.0.1:0")?;
        std::fs::write(listen_socket.as_str(), listener.local_addr()?.to_string())?;
        println!("BROKER_LISTENING {}", listener.local_addr()?);

        let (stream, origin_addr) = listener.accept()?;
        println!("BROKER_SESSION {origin_addr}");
        stream.set_read_timeout(Some(Duration::from_secs(60)))?;
        stream.set_nodelay(true).ok();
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
        assert_eq!(accepts.purpose, 5, "the session must be purpose 5");
        let mut session: SecureSession<TcpStream, TcpStream> = accepts.session;

        let login = session
            .receive()
            .map_err(|e| anyhow::anyhow!("login: {e}"))?;
        assert_eq!(client_opcode(&login), Some(ClientOp::Login as u32));
        let request =
            login_target_rid(&login).ok_or_else(|| anyhow::anyhow!("login without target_rid"))?;
        assert_eq!(request, RID_ACCEPTOR);

        let mut hosts = ues_hosts.clone();
        if hosts.len() < 2 && c_without_hosts == 0 {
            hosts = local_non_loopback_addresses();
        }
        if hosts.len() < 2 && c_without_hosts == 0 {
            hosts = vec![[192, 168, 15, 16], [10, 54, 66, 182]];
        }
        let hosts_with_port: Vec<[u8; 4]> = hosts;
        session
            .send(&msg_login_complete(OFFER_SID, &hosts_with_port))
            .map_err(|e| anyhow::anyhow!("op 21: {e}"))?;
        println!("BROKER_UES_HOSTS {}", hosts_with_port.len());

        let nc = NewConnection {
            cid: OFFER_CID,
            rid: RID_ACCEPTOR,
            secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
        };
        session
            .send(&nc.as_bytes())
            .map_err(|e| anyhow::anyhow!("op 11: {e}"))?;
        println!("BROKER_OFFER cid={OFFER_CID:x}");

        let is_acceptor: std::net::SocketAddr = std::fs::read_to_string(&acceptor_file)?
            .trim()
            .parse()
            .map_err(|e| anyhow::anyhow!("acceptor port: {e}"))?;
        let mut saw_op28 = false;
        let mut saw_op3 = false;
        let mut endpoint_ues: Option<std::net::SocketAddr> = None;

        for _ in 0..12 {
            let bytes = match session.receive() {
                Ok(b) => b,
                Err(_) => break,
            };
            match client_opcode(&bytes) {
                Some(o) if o == ClientOp::TcpCandidates as u32 => {
                    let candidate_list = TcpCandidates {
                        cid: OFFER_CID,
                        candidates: vec![is_acceptor],
                    };
                    session
                        .send(&candidate_list.as_bytes())
                        .map_err(|e| anyhow::anyhow!("op 6: {e}"))?;
                    println!("BROKER_CANDIDATES {is_acceptor}");
                }
                Some(o) if o == ClientOp::RelayRequest as u32 => {
                    println!("BROKER_OP22");
                }
                Some(o) if o == ClientOp::UdpCandidates as u32 => {
                    saw_op28 = true;
                    let msg = TlvMessage::parse(&bytes)?;
                    let local = udp_candidates_of(&msg);
                    println!("BROKER_OP28 {} candidates", local.len());
                    let response = TestUdpCandidates {
                        cid: OFFER_CID,
                        candidate_list: local,
                    };
                    let msg_udp = response.as_bytes();
                    session
                        .send(&msg_udp)
                        .map_err(|e| anyhow::anyhow!("op 29: {e}"))?;
                    println!("BROKER_OP29");
                }
                Some(o) if o == ClientOp::MappedEndpoint as u32 => {
                    saw_op3 = true;
                    if let Some(ep) = endpoint_do_op3(&bytes) {
                        endpoint_ues = Some(ep);
                        println!("BROKER_OP3 {ep}");
                    }
                }
                _ => {}
            }
        }
        println!("BROKER_SUMMARY op28={saw_op28} op3={saw_op3} ues_port={ues_port}");
        let _ = std::fs::write(
            format!("{listen_socket}.summary"),
            format!("op28={saw_op28} op3={saw_op3}\n"),
        );
        if saw_op3 {
            if let Some(ep) = endpoint_ues {
                let _ = std::fs::write(format!("{listen_socket}.endpoint"), ep.to_string());
            }
        }
        Ok(())
    }))
}

fn text_of(reg: &TlvTag, msg: &TlvMessage) -> Option<String> {
    let r = msg.get(*reg)?;
    let b = r.as_bytes();
    if b.len() % 2 == 0 {
        let u: Vec<u16> = b
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u16::from_be_bytes([p[0], p[1]]))
            .collect();
        if let Ok(s) = String::from_utf16(&u) {
            let t = s.trim_end_matches('\u{1}');
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    std::str::from_utf8(b)
        .ok()
        .map(|s| s.trim_end_matches('\0').to_string())
        .filter(|s| !s.is_empty())
}

fn u32_of(msg: &TlvMessage, tag: TlvTag) -> Option<u32> {
    msg.get_u32(tag).or_else(|| {
        msg.get(tag)
            .and_then(|r| r.as_bytes().try_into().ok().map(u32::from_be_bytes))
    })
}

fn udp_candidates_of(msg: &TlvMessage) -> Vec<std::net::SocketAddr> {
    let Some(content) = msg.get_buffer(TlvTag(0x0000_127b)) else {
        return Vec::new();
    };
    let Ok(internal) = TlvMessage::parse(content) else {
        return Vec::new();
    };
    internal
        .get_all(TlvTag(0x0000_127d))
        .iter()
        .filter_map(|reg| {
            let body_bytes = TlvMessage::parse(reg.as_bytes()).ok()?;
            let text = text_of(&TlvTag(0x0300_01c2), &body_bytes)?;
            let ip: std::net::IpAddr = text.parse().ok()?;
            let port = u32_of(&body_bytes, TlvTag(0x0100_01c3)).unwrap_or(0);
            Some(std::net::SocketAddr::new(ip, port as u16))
        })
        .collect()
}

struct TestUdpCandidates {
    cid: u64,
    candidate_list: Vec<std::net::SocketAddr>,
}

impl TestUdpCandidates {
    fn as_bytes(&self) -> Vec<u8> {
        let mut enc = TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::UdpCandidates as u32)
            .unwrap();
        enc.int64(TAG_CID, self.cid).unwrap();
        enc.open(TlvTag(0x0000_127c)).unwrap();
        for c in &self.candidate_list {
            enc.open(TlvTag(0x0000_127d)).unwrap();
            enc.text(TlvTag(0x0300_01c2), &c.ip().to_string()).unwrap();
            enc.int32(TlvTag(0x0100_01c3), c.port() as u32).unwrap();
            enc.close().unwrap();
        }
        enc.close().unwrap();
        enc.into_inner()
    }
}

fn endpoint_do_op3(bytes: &[u8]) -> Option<std::net::SocketAddr> {
    let msg = TlvMessage::parse(bytes).ok()?;
    let content = msg.get_buffer(TlvTag(0x0000_1231))?;
    let internal = TlvMessage::parse(content).ok()?;
    let text = text_of(&TlvTag(0x0300_01c4), &internal)?;
    let port = u32_of(&internal, TlvTag(0x0100_01c5)).unwrap_or(0);
    Some(std::net::SocketAddr::new(text.parse().ok()?, port as u16))
}

fn split(s: TcpStream) -> (TcpStream, TcpStream) {
    s.set_nonblocking(false).unwrap();
    let r = s.try_clone().unwrap();
    (r, s)
}

fn client_opcode(plain: &[u8]) -> Option<u32> {
    TlvMessage::parse(plain).ok()?.get_u32(CLIENT_DIRECTION)
}

fn login_target_rid(plain: &[u8]) -> Option<u64> {
    TlvMessage::parse(plain).ok()?.get_u64(TAG_TARGET_RID)
}

/// `answer_after` keeps the direct path open for a while. The search for the public address runs
/// at the same time as the direct path, so a fast direct path ends the attempt before it.
async fn run_acceptor(
    port_file: &str,
    shutdown: Arc<AtomicBool>,
    answer_after: Duration,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    std::fs::write(port_file, format!("127.0.0.1:{port}\n"))?;
    println!("ACCEPTOR_LISTENING {port}");
    let (stream, origin_addr) = loop {
        tokio::select! {
            accepts = listener.accept() => break accepts?,
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if shutdown.load(Ordering::SeqCst) {
                    return Ok(());
                }
            }
        }
    };
    println!("ACCEPTOR_CONNECTION {origin_addr}");
    tokio::time::sleep(answer_after).await;
    let mut buf = [0u8; PREAMBLE_SIZE];
    let mut stream = stream;
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("preamble did not arrive"))??;
    assert!(
        preamble_is_valid(&buf, RID_INITIATOR, OFFER_CID),
        "the preamble must satisfy the §4.6 conditions"
    );
    stream.write_all(&preamble_response(&buf)).await?;
    stream.flush().await?;
    let std = stream.into_std()?;
    let (r, w) = split(std);
    let args = rustmin_vpn::peer::link::PeerLinkParams {
        own_rid: RID_ACCEPTOR,
        peer_rid: RID_INITIATOR,
        own_vip: VIP_ACCEPTOR,
        peer_vip: VIP_INITIATOR,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let mut link = rustmin_vpn::peer::link::PeerLink::accept(r, w, args)
        .await
        .map_err(|e| anyhow::anyhow!("accept: {e}"))?;
    println!("ACCEPTOR_HANDSHAKE_OK");
    while !shutdown.load(Ordering::SeqCst) {
        if let Ok(Some(frame)) =
            tokio::time::timeout(Duration::from_millis(200), link.receive_frame()).await
        {
            println!("ACCEPTOR_FRAME {} bytes", frame.len());
            link.enqueue(frame);
        }
    }
    Ok(())
}

async fn proof(c: &Scenario) -> Result<()> {
    let server = run_ues_server(&c.path("ues"), &[]);
    let ues_port = {
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(t) = std::fs::read_to_string(c.dir.join("ues")) {
                if let Ok(p) = t.trim().parse::<u16>() {
                    if p != 0 {
                        break p;
                    }
                }
            }
            if std::time::Instant::now() > deadline {
                let _ = server.join();
                anyhow::bail!("UES server did not publish its port");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    println!("UES_PORT {ues_port}");

    let shutdown = Arc::new(AtomicBool::new(false));
    let acceptor_path: &'static str = Box::leak(c.path("acceptor").into_boxed_str());
    let acceptor = tokio::spawn(run_acceptor(
        acceptor_path,
        Arc::clone(&shutdown),
        Duration::from_secs(2),
    ));

    let broker = run_broker(c, vec![], ues_port, false)?;
    let broker_address = c.read_address("broker")?;
    let port = broker_address.port();
    let ip = match broker_address.ip() {
        std::net::IpAddr::V4(v) => v.octets(),
        other => anyhow::bail!("broker ip is not ipv4: {other}"),
    };
    let target = DialTarget {
        rid: RID_ACCEPTOR,
        vip: VIP_ACCEPTOR,
        server: ip,
        port,
        own_rid: RID_INITIATOR,
        name: "node-initiator".to_string(),
        credential: CREDENTIAL.to_vec(),
        server_key_modulus: c.rsa.n().to_vec(),
        relay_only: false,
        prefer_direct: false,
        is_acceptor: false,
    };

    let orch = Arc::new(rustmin_vpn::orchestration::TransportOrchestrator::new());
    let outbound = orch
        .connect_with_timings(&test_plane(), target, RaceTimings::for_tests())
        .await;
    println!(
        "ORCHESTRATION {:?}",
        outbound
            .as_ref()
            .map(|(r, t)| (*r, *t))
            .map_err(|e| e.to_string())
    );
    let _ = outbound;

    shutdown.store(true, Ordering::SeqCst);
    let _ = acceptor.await;
    let _ = broker
        .join()
        .map_err(|_| anyhow::anyhow!("broker thread"))?;
    let _ = server.join();
    Ok(())
}

fn test_plane() -> Arc<rustmin_vpn::datapath::DataPlane> {
    use rustmin_vpn::datapath::{DataPlane, LocalTap};
    use rustmin_vpn::ethernet::NodeAddr;
    let (tap, _endpoint) = rustmin_vpn::tunnel::tap::MockTap::new();
    Arc::new(DataPlane::new(
        NodeAddr::new(
            rustmin_vpn::ethernet::mac_for_vip(VIP_INITIATOR),
            VIP_INITIATOR,
        ),
        RID_INITIATOR,
        Arc::new(LocalTap {
            device: Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Mock(tap)),
            mtu: 1500,
        }),
    ))
}

static UES_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn ues_delivers_hosts_and_orchestrator_announces_op3() {
    let _lock = UES_LOCK.lock().await;
    let c = Scenario::new("op3").expect("scenario");
    proof(&c).await.expect("the UES integration runs");
    let summary = std::fs::read_to_string(c.dir.join("broker.summary"))
        .expect("the broker publishes the summary");
    println!("SUMMARY {summary}");
    assert!(
        summary.contains("op28=true"),
        "the local UDP path must announce the candidates in op 28: {summary}"
    );
    assert!(
        summary.contains("op3=true"),
        "the endpoint of the UES must be announced in op 3: {summary}"
    );
    if let Ok(ep) = std::fs::read_to_string(c.dir.join("broker.endpoint")) {
        let ep = ep.trim();
        assert!(
            !ep.contains("0.0.0.0"),
            "the announced endpoint must not be the unspecified one: {ep}"
        );
        println!("ENDPOINT_UES {ep}");
    }
}

#[tokio::test]
async fn ues_without_hosts_in_op21_does_not_announce_op3() -> anyhow::Result<()> {
    let _lock = UES_LOCK.lock().await;
    let c = Scenario::new("without_hosts").expect("scenario");
    let server = run_ues_server(&c.path("ues"), &[]);
    let shutdown = Arc::new(AtomicBool::new(true));
    let acceptor_path: &'static str = Box::leak(c.path("acceptor").into_boxed_str());
    tokio::spawn(run_acceptor(
        acceptor_path,
        Arc::clone(&shutdown),
        Duration::ZERO,
    ));

    let broker = run_broker(&c, vec![], 0, true)?;
    let address = c.read_address("broker")?;
    let target = DialTarget {
        rid: RID_ACCEPTOR,
        vip: VIP_ACCEPTOR,
        server: match address.ip() {
            std::net::IpAddr::V4(v) => v.octets(),
            _ => [127, 0, 0, 1],
        },
        port: address.port(),
        own_rid: RID_INITIATOR,
        name: "node-initiator".to_string(),
        credential: CREDENTIAL.to_vec(),
        server_key_modulus: c.rsa.n().to_vec(),
        relay_only: false,
        prefer_direct: false,
        is_acceptor: false,
    };
    let orch = Arc::new(rustmin_vpn::orchestration::TransportOrchestrator::new());
    let outbound = orch
        .connect_with_timings(&test_plane(), target, RaceTimings::for_tests())
        .await;
    println!(
        "ORCHESTRATION_WITHOUT_UES {:?}",
        outbound
            .as_ref()
            .map(|(r, t)| (*r, *t))
            .map_err(|e| e.to_string())
    );
    let _ = broker.join();
    let _ = server.join();
    let summary = std::fs::read_to_string(c.dir.join("broker.summary")).unwrap_or_default();
    assert!(
        !summary.contains("op3=true"),
        "without UES hosts there can be no op 3: {summary}"
    );
    Ok(())
}
