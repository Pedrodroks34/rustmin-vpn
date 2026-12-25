use anyhow::Result;
use rustmin_vpn::datapath::{DataPlane, LocalTap};
use rustmin_vpn::ethernet::{mac_for_vip, NodeAddr};
use rustmin_vpn::orchestration::{AttemptState, DialTarget, RaceTimings, TransportOrchestrator};
use rustmin_vpn::peer::direct_tcp::{preamble_is_valid, preamble_response, PREAMBLE_SIZE};
use rustmin_vpn::peer::link::{PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::protocol::control::{ClientOp, NewConnection, ServerOp, TcpCandidates};
use rustmin_vpn::protocol::tlv::{TlvEncoder, TlvMessage, TlvTag};
use rustmin_vpn::relay::tcp::{Ticket, TICKET_LEN};
use rustmin_vpn::session::secure_session::{
    accept_server, Authenticator, PrivateKey, SecureSession, ShCredential,
};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const RID_INITIATOR: u64 = 970_001;
const RID_ACCEPTOR: u64 = 970_002;
const VIP_INITIATOR: [u8; 4] = [26, 0, 0, 1];
const VIP_ACCEPTOR: [u8; 4] = [26, 0, 0, 2];
const CREDENTIAL: &[u8] = b"test-credential-selection";
const PEER_SECRET: &[u8] = b"broker-secret-op11-selection";
const WRONG_SECRET: &[u8] = b"deliberately-wrong-secret";
const OFFER_CID: u64 = 0x5152_5354_5556_5758;
const OFFER_SID: u32 = 0x0c1d;

const CLIENT_DIRECTION: TlvTag = TlvTag(0x0100_031f);
const SERVER_DIRECTION: TlvTag = TlvTag(0x0100_0320);
const TAG_RID: TlvTag = TlvTag(0x0200_01e1);
const TAG_SERVER_ID: TlvTag = TlvTag(0x0100_025b);
const TAG_CID: TlvTag = TlvTag(0x0200_01c1);
const TAG_TARGET_RID: TlvTag = TlvTag(0x0200_030b);
const TAG_RELAY_OFFER: TlvTag = TlvTag(0x0000_123f);
const TAG_HOST_RELAY: TlvTag = TlvTag(0x0300_01cb);
const TAG_RELAY_PORT: TlvTag = TlvTag(0x0100_01cc);
const TAG_TICKET: TlvTag = TlvTag(0x0900_01ca);
const TAG_RELAY_KIND: TlvTag = TlvTag(0x0100_01df);

#[derive(Clone, Copy, PartialEq, Eq)]
enum RelayMode {
    Off,
    Real,
    BlackHole,
}

struct Scenario {
    dir: std::path::PathBuf,
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
    module: Vec<u8>,
    peer_failed: bool,
    relay: RelayMode,
    delay_op23: Duration,
}

impl Scenario {
    fn new(name: &str, peer_failed: bool, relay: RelayMode, delay_op23: Duration) -> Result<Self> {
        let dir = std::path::PathBuf::from(format!("target/test-output/race/{name}"));
        std::fs::create_dir_all(&dir)?;
        for name in ["broker", "acceptor", "relay_port"] {
            let _ = std::fs::remove_file(dir.join(name));
        }
        let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
        let module = rsa.n().to_vec();
        Ok(Self {
            dir,
            rsa,
            module,
            peer_failed,
            relay,
            delay_op23,
        })
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).to_str().unwrap().to_string()
    }

    fn read_address(&self, name: &str) -> Result<std::net::SocketAddr> {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(t) = std::fs::read_to_string(self.dir.join(name)) {
                let t = t.trim();
                if !t.is_empty() {
                    return t
                        .parse()
                        .map_err(|e| anyhow::anyhow!("invalid address for {name} ({t}): {e}"));
                }
            }
            if Instant::now() > deadline {
                return Err(anyhow::anyhow!(
                    "{name} did not publish an address within 20 s"
                ));
            }
            std::thread::sleep(Duration::from_millis(25));
        }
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

fn relay_offer_msg(cid: u64, destination: std::net::SocketAddr, ticket: &[u8]) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::RelayOffer as u32)
        .unwrap();
    enc.int64(TAG_CID, cid).unwrap();
    enc.open(TAG_RELAY_OFFER).unwrap();
    enc.text(TAG_HOST_RELAY, &destination.ip().to_string())
        .unwrap();
    enc.int32(TAG_RELAY_PORT, destination.port() as u32)
        .unwrap();
    enc.buffer(TAG_TICKET, ticket).unwrap();
    enc.close().unwrap();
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

fn run_broker(
    c: &Scenario,
    ticket: &'static [u8],
) -> Result<std::thread::JoinHandle<anyhow::Result<()>>> {
    let listen_socket = c.path("broker");
    let acceptor_file = c.path("acceptor");
    let relay_file2 = match c.relay {
        RelayMode::Off => None,
        _ => Some(c.path("relay_port")),
    };
    let rsa = c.rsa.clone();
    let delay = c.delay_op23;

    Ok(std::thread::spawn(move || {
        let private_key = PrivateKey::from_rsa(rsa);
        let listener = TcpListener::bind("127.0.0.1:0")?;
        std::fs::write(listen_socket.as_str(), listener.local_addr()?.to_string())?;
        println!("BROKER_LISTENING {}", listener.local_addr()?);

        let (stream, _) = listener.accept()?;
        stream.set_read_timeout(Some(Duration::from_secs(90)))?;
        stream.set_write_timeout(Some(Duration::from_secs(90)))?;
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
        let _request =
            login_target_rid(&login).ok_or_else(|| anyhow::anyhow!("login without target_rid"))?;
        session
            .send(&msg_login_complete(OFFER_SID))
            .map_err(|e| anyhow::anyhow!("op 21: {e}"))?;
        let nc = NewConnection {
            cid: OFFER_CID,
            rid: RID_ACCEPTOR,
            secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
        };
        session
            .send(&nc.as_bytes())
            .map_err(|e| anyhow::anyhow!("op 11: {e}"))?;
        println!("BROKER_OFFER cid={OFFER_CID:x}");

        let op2 = session
            .receive()
            .map_err(|e| anyhow::anyhow!("op 2: {e}"))?;
        assert_eq!(
            client_opcode(&op2),
            Some(ClientOp::TcpCandidates as u32),
            "op 2 follows op 11"
        );
        let is_acceptor: std::net::SocketAddr = std::fs::read_to_string(&acceptor_file)?
            .trim()
            .parse()
            .map_err(|e| anyhow::anyhow!("acceptor port: {e}"))?;
        let candidate_list = TcpCandidates {
            cid: OFFER_CID,
            candidates: vec![is_acceptor],
        };
        session
            .send(&candidate_list.as_bytes())
            .map_err(|e| anyhow::anyhow!("op 6: {e}"))?;
        println!("BROKER_CANDIDATES {is_acceptor}");

        let op22 = session
            .receive()
            .map_err(|e| anyhow::anyhow!("op 22: {e}"))?;
        assert_eq!(
            client_opcode(&op22),
            Some(ClientOp::RelayRequest as u32),
            "op 22 follows op 2"
        );
        if let Some(device) = relay_file2 {
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            let destination: std::net::SocketAddr = std::fs::read_to_string(&device)?
                .trim()
                .parse()
                .map_err(|e| anyhow::anyhow!("relay address: {e}"))?;
            session
                .send(&relay_offer_msg(OFFER_CID, destination, ticket))
                .map_err(|e| anyhow::anyhow!("op 23: {e}"))?;
            println!("BROKER_RELAY {destination}");
        }

        let deadline = Instant::now() + Duration::from_secs(40);
        while Instant::now() < deadline {
            if session.receive().is_err() {
                break;
            }
        }
        println!("BROKER_DONE");
        Ok(())
    }))
}

struct AcceptorView {
    connections: Arc<AtomicUsize>,
    valid_preamble: Arc<AtomicBool>,
    handshake: Arc<Mutex<Option<Instant>>>,
    handshake_failure: Arc<Mutex<Option<String>>>,
}

async fn run_acceptor(
    port_file: &str,
    secret: &[u8],
    v: AcceptorView,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    std::fs::write(port_file, format!("127.0.0.1:{port}\n"))?;
    println!("ACCEPTOR_LISTENING {port}");

    let (stream, _) = loop {
        tokio::select! {
            accepts = listener.accept() => break accepts?,
            _ = tokio::time::sleep(Duration::from_millis(100)) => {
                if shutdown.load(Ordering::SeqCst) {
                    return Ok(());
                }
            }
        }
    };
    v.connections.fetch_add(1, Ordering::SeqCst);
    println!("ACCEPTOR_CONNECTION");
    let mut buf = [0u8; PREAMBLE_SIZE];
    let mut stream = stream;
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("preamble did not arrive"))??;
    let ok = preamble_is_valid(&buf, RID_INITIATOR, OFFER_CID);
    v.valid_preamble.store(ok, Ordering::SeqCst);
    assert!(ok, "the preamble must satisfy the §4.6 conditions");
    stream.write_all(&preamble_response(&buf)).await?;
    stream.flush().await?;
    let std = stream.into_std()?;
    let (r, w) = split(std);
    let args = PeerLinkParams {
        own_rid: RID_ACCEPTOR,
        peer_rid: RID_INITIATOR,
        own_vip: VIP_ACCEPTOR,
        peer_vip: VIP_INITIATOR,
        secret: PeerSecret::new(secret.to_vec()).unwrap(),
    };
    match PeerLink::accept(r, w, args).await {
        Ok(mut link) => {
            println!("ACCEPTOR_HANDSHAKE_OK");
            if let Ok(mut g) = v.handshake.lock() {
                *g = Some(Instant::now());
            }
            while !shutdown.load(Ordering::SeqCst) {
                if let Ok(Some(frame)) =
                    tokio::time::timeout(Duration::from_millis(200), link.receive_frame()).await
                {
                    link.enqueue(frame);
                }
            }
        }
        Err(e) => {
            println!("ACCEPTOR_HANDSHAKE_FAILED {e}");
            if let Ok(mut g) = v.handshake_failure.lock() {
                *g = Some(e.to_string());
            }
        }
    }
    Ok(())
}

async fn run_relay_acceptor(
    relay_file: &str,
    ticket: &[u8],
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    use rustmin_vpn::relay::tcp::Hello;
    let address: std::net::SocketAddr = {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(t) = std::fs::read_to_string(relay_file) {
                if !t.trim().is_empty() {
                    break t
                        .trim()
                        .parse()
                        .map_err(|e| anyhow::anyhow!("relay address: {e}"))?;
                }
            }
            if Instant::now() > deadline {
                anyhow::bail!("relay did not publish an address");
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    let t = Ticket::try_from_bytes(ticket)?;
    let hello = Hello::from_ticket(&t).to_bytes();
    let mut frame = Vec::new();
    frame.extend_from_slice(&(hello.len() as u32).to_be_bytes());
    frame.extend_from_slice(&hello);

    let mut stream = tokio::net::TcpStream::connect(address).await?;
    stream.write_all(&frame).await?;
    stream.flush().await?;
    let mut head = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut head))
        .await
        .map_err(|_| anyhow::anyhow!("relay reply did not arrive"))??;
    let n = u32::from_be_bytes(head) as usize;
    let mut response = vec![0u8; n];
    stream.read_exact(&mut response).await?;

    let std = stream.into_std()?;
    let (r, w) = split(std);
    let args = PeerLinkParams {
        own_rid: RID_ACCEPTOR,
        peer_rid: RID_INITIATOR,
        own_vip: VIP_ACCEPTOR,
        peer_vip: VIP_INITIATOR,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let mut link = PeerLink::accept(r, w, args)
        .await
        .map_err(|e| anyhow::anyhow!("accept over the relay: {e}"))?;
    println!("ACCEPTOR_RELAY_HANDSHAKE_OK");

    while !shutdown.load(Ordering::SeqCst) {
        if let Ok(Some(frame_bytes)) =
            tokio::time::timeout(Duration::from_millis(200), link.receive_frame()).await
        {
            link.enqueue(frame_bytes);
        }
    }
    Ok(())
}

fn run_relay(device: &str, ticket: &[u8]) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    std::fs::write(device, listener.local_addr()?.to_string())?;
    let t = ticket.to_vec();
    std::thread::spawn(move || {
        let a = listener.accept();
        let b = listener.accept();
        let (Ok((a, _)), Ok((b, _))) = (a, b) else {
            return;
        };
        for s in [&a, &b] {
            s.set_nonblocking(false).ok();
            s.set_read_timeout(Some(Duration::from_secs(90))).ok();
        }
        let mut wa = a.try_clone().unwrap();
        let mut wb = b.try_clone().unwrap();
        let Ok(ha) = read_framed(&mut wa) else {
            return;
        };
        let Ok(hb) = read_framed(&mut wb) else {
            return;
        };
        assert_eq!(&ha[ha.len() - TICKET_LEN..], &t, "ticket A");
        assert_eq!(&hb[hb.len() - TICKET_LEN..], &t, "ticket B");
        let response: Vec<u8> = {
            let mut enc = TlvEncoder::new();
            enc.int32(TAG_RELAY_KIND, 2).unwrap();
            enc.into_inner()
        };
        for w in [&mut wa, &mut wb] {
            let mut frame = Vec::new();
            frame.extend_from_slice(&(response.len() as u32).to_be_bytes());
            frame.extend_from_slice(&response);
            let _ = w.write_all(&frame);
            let _ = w.flush();
        }
        let (mut ra, mut wa) = (a.try_clone().unwrap(), a.try_clone().unwrap());
        let (mut rb, mut wb) = (b.try_clone().unwrap(), b.try_clone().unwrap());
        let forward = std::thread::spawn(move || loop {
            let mut buf = [0u8; 8192];
            match ra.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if wb.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        });
        let back = std::thread::spawn(move || loop {
            let mut buf = [0u8; 8192];
            match rb.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if wa.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        });
        let _ = forward.join();
        let _ = back.join();
    });
    Ok(())
}

fn run_black_hole_relay(device: &str) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    std::fs::write(device, listener.local_addr()?.to_string())?;
    std::thread::spawn(move || {
        let mut alive_count = Vec::new();
        while let Ok((s, _)) = listener.accept() {
            let _ = s.set_nonblocking(false);
            alive_count.push(s);
        }
        drop(alive_count);
    });
    Ok(())
}

fn read_framed(s: &mut TcpStream) -> Result<Vec<u8>> {
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    let n = u32::from_be_bytes(head) as usize;
    let mut body_bytes = vec![0u8; n];
    s.read_exact(&mut body_bytes)?;
    Ok(body_bytes)
}

struct ArmedScenario {
    plane: Arc<DataPlane>,
    orch: Arc<TransportOrchestrator>,
    target: DialTarget,
    v: AcceptorView,
    shutdown: Arc<AtomicBool>,
    broker: std::thread::JoinHandle<anyhow::Result<()>>,
    relay_acceptor: Option<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

async fn scenario(c: &Scenario) -> Result<ArmedScenario> {
    let ticket: &'static [u8] = Box::leak(vec![0x7e; TICKET_LEN].into_boxed_slice());
    match c.relay {
        RelayMode::Real => run_relay(&c.path("relay_port"), ticket)?,
        RelayMode::BlackHole => run_black_hole_relay(&c.path("relay_port"))?,
        RelayMode::Off => {}
    }
    let broker = run_broker(c, ticket)?;
    let shutdown = Arc::new(AtomicBool::new(false));
    let v = AcceptorView {
        connections: Arc::new(AtomicUsize::new(0)),
        valid_preamble: Arc::new(AtomicBool::new(false)),
        handshake: Arc::new(Mutex::new(None)),
        handshake_failure: Arc::new(Mutex::new(None)),
    };
    let peer_secret2 = if c.peer_failed {
        WRONG_SECRET
    } else {
        PEER_SECRET
    };
    let acceptor_path: &'static str = Box::leak(c.path("acceptor").into_boxed_str());
    let relay_path: &'static str = Box::leak(c.path("relay_port").into_boxed_str());
    let _peer = tokio::spawn(run_acceptor(
        acceptor_path,
        peer_secret2,
        AcceptorView {
            connections: Arc::clone(&v.connections),
            valid_preamble: Arc::clone(&v.valid_preamble),
            handshake: Arc::clone(&v.handshake),
            handshake_failure: Arc::clone(&v.handshake_failure),
        },
        Arc::clone(&shutdown),
    ));
    let relay_acceptor = if c.relay == RelayMode::Real {
        Some(tokio::spawn(run_relay_acceptor(
            relay_path,
            ticket,
            Arc::clone(&shutdown),
        )))
    } else {
        None
    };

    let (tap, _endpoint) = rustmin_vpn::tunnel::tap::MockTap::new();
    let plane = Arc::new(DataPlane::new(
        NodeAddr::new(mac_for_vip(VIP_INITIATOR), VIP_INITIATOR),
        RID_INITIATOR,
        Arc::new(LocalTap {
            device: Arc::new(rustmin_vpn::tunnel::tap::AnyTap::Mock(tap)),
            mtu: 1500,
        }),
    ));
    let orch = Arc::new(TransportOrchestrator::new());
    let broker_address = c.read_address("broker")?;
    let ip = match broker_address.ip() {
        std::net::IpAddr::V4(v) => v.octets(),
        other => anyhow::bail!("broker ip is not ipv4: {other}"),
    };
    let target = DialTarget {
        rid: RID_ACCEPTOR,
        vip: VIP_ACCEPTOR,
        server: ip,
        port: broker_address.port(),
        own_rid: RID_INITIATOR,
        name: "node-initiator".to_string(),
        credential: CREDENTIAL.to_vec(),
        server_key_modulus: c.module.clone(),
        relay_only: false,
        prefer_direct: false,
        is_acceptor: false,
    };
    Ok(ArmedScenario {
        plane,
        orch,
        target,
        v,
        shutdown,
        broker,
        relay_acceptor,
    })
}

async fn wait_until(deadline: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let finish = Instant::now() + deadline;
    while Instant::now() < finish {
        if cond() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    cond()
}

#[tokio::test]
async fn tcp_auth_failure_does_not_stop_relay_from_winning() {
    let c = Scenario::new(
        "tcp_fails_relay_wins",
        true,
        RelayMode::Real,
        Duration::ZERO,
    )
    .expect("scenario");
    let scenario = scenario(&c).await.expect("scenario ready");

    let start = Instant::now();
    let outbound = scenario
        .orch
        .connect_with_timings(&scenario.plane, scenario.target, RaceTimings::for_tests())
        .await;
    let elapsed = start.elapsed();
    println!("SELECTION elapsed={elapsed:?} outbound={outbound:?}");

    let (rid, transport) =
        outbound.expect("the viable relay must win after the TCP authentication fails");
    assert_eq!(transport, "relay", "the winner must be the relay");
    assert!(
        scenario.plane.link(rid).is_some(),
        "the peer must be registered"
    );
    assert_eq!(
        scenario.plane.link(rid).map(|p| p.route),
        Some(Some("relay".to_string())),
        "the registered peer route is the winner's"
    );
    assert_eq!(
        scenario.orch.view(rid).map(|v| v.state),
        Some(AttemptState::ConnectedRelay),
        "the orchestrator state confirms the relay"
    );

    let tcp_seen = wait_until(Duration::from_secs(5), || {
        scenario.v.connections.load(Ordering::SeqCst) >= 1
    })
    .await;
    assert!(
        tcp_seen,
        "the TCP candidate must actually have been reached (connection seen by the peer)"
    );
    assert!(
        scenario.v.valid_preamble.load(Ordering::SeqCst),
        "the direct TCP path preamble must be valid"
    );
    let failure = wait_until(Duration::from_secs(5), || {
        scenario
            .v
            .handshake_failure
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(false)
    })
    .await;
    assert!(
        failure,
        "the TCP peer authentication must actually have failed (wrong secret): \
         the race survived it and the relay won"
    );

    scenario.shutdown.store(true, Ordering::SeqCst);
    if let Some(t) = scenario.relay_acceptor {
        let _ = t.await;
    }
    let _ = scenario.broker.join();
}

#[tokio::test]
async fn authenticated_winner_registers_without_waiting_for_relay_pairing() {
    let c = Scenario::new(
        "winner_held_by_relay",
        false,
        RelayMode::BlackHole,
        Duration::ZERO,
    )
    .expect("scenario");
    let scenario = scenario(&c).await.expect("scenario ready");

    let mut rules = RaceTimings::for_tests();
    rules.relay_pairing_timeout = Duration::from_secs(4);

    let start = Instant::now();
    let outbound = scenario
        .orch
        .connect_with_timings(&scenario.plane, scenario.target, rules)
        .await;
    let elapsed = start.elapsed();
    println!("HOLD elapsed={elapsed:?} outbound={outbound:?}");

    let (rid, transport) = outbound.expect("the authenticated TCP must win and register");
    assert_eq!(transport, "tcp", "the winner is direct TCP");
    assert!(
        scenario.plane.link(rid).is_some(),
        "the authenticated peer must be registered"
    );

    let handshake_in = scenario
        .v
        .handshake
        .lock()
        .ok()
        .and_then(|g| *g)
        .expect("the TCP peer must have completed the handshake before registration");
    let since_handshake = handshake_in.duration_since(start);
    let retention = elapsed.saturating_sub(since_handshake);
    println!(
        "HOLD measured: handshake in {since_handshake:?} since the start; \
         registered in {elapsed:?}; hold after the handshake {retention:?}; \
         pairing deadline of the relay 4s"
    );
    assert!(
        retention < Duration::from_millis(1500),
        "the authenticated winner was held back by relay pairing: \
         post-handshake retention {retention:?} (the blackhole relay pairs for 4s; \
         with `done` already decided by the winner, the negotiate_with join waits for the \
         relay thread without a cap and the authenticated peer registration only happens at the end \
         of pairing — in production, up to RELAY_PAIRING_TIMEOUT=33s)"
    );

    scenario.shutdown.store(true, Ordering::SeqCst);
    match scenario.broker.join() {
        Ok(Ok(())) => println!("BROKER_END ok"),
        Ok(Err(e)) => println!("BROKER_END broker: {e}"),
        Err(_) => println!("BROKER_END ended with a panic"),
    }
}

/// The peer uses the new link as soon as the handshake ends, so the registration must not wait
/// for a path that still hopes for an answer.
#[tokio::test]
async fn a_silent_tcp_address_does_not_delay_the_winner() {
    let c = Scenario::new("tcp_silent", false, RelayMode::Real, Duration::ZERO).expect("scenario");
    let scenario = scenario(&c).await.expect("scenario ready");
    let published = || std::path::Path::new(&c.path("acceptor")).exists();
    assert!(wait_until(Duration::from_secs(5), published).await);
    let silent = TcpListener::bind("127.0.0.1:0").expect("silent address");
    let address = silent.local_addr().unwrap().to_string();
    std::fs::write(c.path("acceptor"), address).expect("announce the silent address");

    let mut rules = RaceTimings::for_tests();
    rules.preamble_timeout = Duration::from_secs(6);
    let start = Instant::now();
    let outbound = scenario
        .orch
        .connect_with_timings(&scenario.plane, scenario.target, rules)
        .await;
    let elapsed = start.elapsed();
    let (rid, transport) = outbound.expect("the relay must win");
    assert_eq!(transport, "relay");
    assert!(scenario.plane.link(rid).is_some());
    silent.set_nonblocking(true).unwrap();
    assert!(silent.accept().is_ok(), "the silent address was dialed");
    assert!(
        elapsed < Duration::from_secs(4),
        "registered after {elapsed:?}: it waited for the silent address"
    );

    scenario.shutdown.store(true, Ordering::SeqCst);
    if let Some(t) = scenario.relay_acceptor {
        let _ = t.await;
    }
    let _ = scenario.broker.join();
}

#[tokio::test]
async fn unauthenticated_tcp_registers_nothing() {
    let c = Scenario::new(
        "tcp_without_authentication",
        true,
        RelayMode::Off,
        Duration::ZERO,
    )
    .expect("scenario");
    let scenario = scenario(&c).await.expect("scenario ready");

    let outbound = scenario
        .orch
        .connect_with_timings(&scenario.plane, scenario.target, RaceTimings::for_tests())
        .await;
    match outbound {
        Ok(link) => panic!("without authentication it must not connect: {link:?}"),
        Err(e) => println!("FAILURE_EXPECTED {e}"),
    }
    assert!(
        scenario.plane.link(RID_ACCEPTOR).is_none(),
        "no peer may be registered without authentication"
    );
    assert_eq!(
        scenario.orch.view(RID_ACCEPTOR).map(|v| v.state),
        Some(AttemptState::Failed),
        "the attempt fails with a visible state"
    );
    assert!(
        scenario.v.connections.load(Ordering::SeqCst) >= 1,
        "the TCP candidate must actually have been reached"
    );

    scenario.shutdown.store(true, Ordering::SeqCst);
    let _ = scenario.broker.join();
}
