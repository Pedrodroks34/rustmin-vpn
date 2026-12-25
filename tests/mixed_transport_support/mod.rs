#![allow(dead_code)]

use anyhow::Result;
use rustmin_vpn::config::Config;
use rustmin_vpn::daemon::ipc::{IpcClient, IpcCommand, IpcResponse};
use rustmin_vpn::daemon::Daemon;
use rustmin_vpn::datapath::PeerLinkSnapshot;
use rustmin_vpn::ethernet::mac_for_vip;
use rustmin_vpn::orchestration::{DialTarget, RaceTimings};
use rustmin_vpn::peer::direct_tcp::{preamble_is_valid, preamble_response, PREAMBLE_SIZE};
use rustmin_vpn::peer::direct_udp::udp_direct_accept;
use rustmin_vpn::peer::link::{PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::protocol::control::{
    ClientOp, NewConnection, PeerInfo, ServerOp, TcpCandidates, UdpCandidates,
};
use rustmin_vpn::protocol::tlv::{TlvEncoder, TlvMessage, TlvTag};
use rustmin_vpn::relay::tcp::{Ticket, TICKET_LEN};
use rustmin_vpn::session::secure_session::{
    accept_server, Authenticator, PrivateKey, SecureSession, ShCredential,
};
use rustmin_vpn::transport::enet_adapter::EnetAdapter;
use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const TEST_CONTROL_PORT: u16 = 17401;
pub const RID_HUB: u64 = 970_001;
pub const CID_BASE: u64 = 0x7068_3333_0000_0000;
pub const CREDENTIAL: &[u8] = b"test-credential";
pub const PEER_SECRET: &[u8] = b"broker-secret-op11";
pub const PAYLOAD_SIZES: [usize; 5] = [64, 256, 512, 1200, 1400];
pub const BACKGROUND_TOLERANCE: u64 = 1;
pub const MARK_OFFSET: usize = 54;
pub const MIN_MARK_SIZE: usize = 62;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Tcp,
    Enet,
    Relay,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Tcp => "tcp",
            Mode::Enet => "enet",
            Mode::Relay => "relay",
        }
    }
}

#[derive(Debug, Clone)]
pub struct PeerDef {
    pub rid: u64,
    pub mode: Mode,
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub rid: u64,
    pub mode: Mode,
    pub cid: u64,
    pub nonce: u16,
    pub ticket: Vec<u8>,
    pub tcp: std::net::SocketAddr,
    pub udp: std::net::SocketAddr,
    pub relay: std::net::SocketAddr,
    pub vip: [u8; 4],
}

impl Peer {
    pub fn name(&self) -> String {
        format!("peer-{}", self.mode.as_str())
    }
}

#[derive(Clone)]
pub struct PeerAddresses {
    pub tcp: std::net::SocketAddr,
    pub udp: std::net::SocketAddr,
    pub relay: std::net::SocketAddr,
}

pub type Samples = Arc<Mutex<Vec<u64>>>;

#[derive(Debug, Default)]
pub struct AcceptorSnapshot {
    pub frames: AtomicU64,
    pub bytes: AtomicU64,
    pub hash: AtomicU64,
    pub enqueue_failed: AtomicU64,
}

pub fn new_samples() -> Samples {
    Arc::new(Mutex::new(Vec::new()))
}

pub fn new_snapshot() -> Arc<AcceptorSnapshot> {
    Arc::new(AcceptorSnapshot::default())
}

pub fn fnv1a(current: u64, data: &[u8]) -> u64 {
    let mut h = current;
    for b in data {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

pub fn epoch_micros() -> u64 {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_micros() as u64
}

pub fn device(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

pub fn write_frame(dir: &Path, name: &str, content: &str) -> Result<()> {
    std::fs::write(device(dir, name), content)?;
    Ok(())
}

pub fn wait_for_file(dir: &Path, name: &str, deadline: Duration) -> Result<String> {
    let finish = Instant::now() + deadline;
    loop {
        match std::fs::read_to_string(device(dir, name)) {
            // The writer creates the file before it fills it. Only the signals `ready` are empty on purpose.
            Ok(t) if t.trim().is_empty() && !name.contains("ready") => {}
            Ok(t) => return Ok(t.trim().to_string()),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(anyhow::anyhow!("{name}: {e}")),
        }
        if Instant::now() > finish {
            anyhow::bail!("{name} did not appear within {deadline:?}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

pub fn read_address(dir: &Path, name: &str) -> Result<std::net::SocketAddr> {
    let t = wait_for_file(dir, name, Duration::from_secs(20))?;
    t.parse()
        .map_err(|e| anyhow::anyhow!("invalid address for {name} ({t}): {e}"))
}

pub fn msg_login_complete(server_id: u32) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::LoginComplete as u32)
        .unwrap();
    enc.int64(TAG_RID, RID_HUB).unwrap();
    enc.int32(TAG_SERVER_ID, server_id).unwrap();
    enc.into_inner()
}

pub fn relay_offer_msg(cid: u64, destination: std::net::SocketAddr, ticket: &[u8]) -> Vec<u8> {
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

pub fn client_opcode(plain: &[u8]) -> Option<u32> {
    TlvMessage::parse(plain).ok()?.get_u32(CLIENT_DIRECTION)
}

pub fn login_target_rid(plain: &[u8]) -> Option<u64> {
    TlvMessage::parse(plain).ok()?.get_u64(TAG_TARGET_RID)
}

pub fn split(s: TcpStream) -> (TcpStream, TcpStream) {
    s.set_nonblocking(false).unwrap();
    let r = s.try_clone().unwrap();
    (r, s)
}

pub fn peer_in_roster(rid: u64, vip: [u8; 4]) -> PeerInfo {
    PeerInfo {
        rid,
        name: format!("peer-{rid}"),
        vip: Some(vip),
        server: Some([127, 0, 0, 1]),
        presence: Some(1),
    }
}

pub fn run_broker(
    port: u16,
    dir: &Path,
    addresses: BrokerAddresses2,
    tickets: TicketsBroker,
    modes: HashMap<u64, Mode>,
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
    close: Arc<AtomicBool>,
) -> Result<std::thread::JoinHandle<()>> {
    let listener = TcpListener::bind(format!("127.0.0.1:{port}")).map_err(|e| {
        anyhow::anyhow!("control port {port} unavailable (another proof running?): {e}")
    })?;
    listener.set_nonblocking(true).ok();
    write_frame(dir, "broker", &listener.local_addr()?.to_string())?;
    Ok(std::thread::spawn(move || loop {
        if close.load(Ordering::SeqCst) {
            return;
        }
        match listener.accept() {
            Ok((stream, _origin)) => {
                stream.set_nonblocking(false).ok();
                let addresses = addresses.clone();
                let tickets = tickets.clone();
                let modes = modes.clone();
                let rsa = rsa.clone();
                std::thread::spawn(move || {
                    let private_key = PrivateKey::from_rsa(rsa);
                    if let Err(e) =
                        broker_session(stream, &private_key, &addresses, &tickets, &modes)
                    {
                        eprintln!("BROKER_SESSION_ERROR {e}");
                    }
                });
            }
            Err(ref e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return,
        }
    }))
}

fn broker_session(
    stream: TcpStream,
    private_key: &PrivateKey,
    addresses: &BrokerAddresses2,
    tickets: &TicketsBroker,
    modes: &HashMap<u64, Mode>,
) -> Result<()> {
    let (r, w) = split(stream.try_clone()?);
    let clock = stream;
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
        private_key,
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
    let (mode, cid) = match modes.get(&request) {
        Some(m) => (*m, CID_BASE.wrapping_add(request)),
        None => anyhow::bail!("login of an unknown rid: {request}"),
    };
    let end = {
        let guard = addresses
            .lock()
            .map_err(|_| anyhow::anyhow!("addresses poisoned"))?;
        guard
            .get(&request)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("rid {request} has no acceptor addresses"))?
    };
    session.send(&msg_login_complete(0x3333))?;
    let offer = NewConnection {
        cid,
        rid: request,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    session.send(&offer.as_bytes())?;
    println!("BROKER_OFFER rid={request} cid={cid:x} mode={mode:?}");

    let mut op6_sent = false;
    let mut op29_sent = false;
    let mut op23_sent = false;
    let _ = clock.set_read_timeout(Some(Duration::from_millis(200)));
    while let Ok(msg) = session.receive() {
        match client_opcode(&msg) {
            Some(op) if op == ClientOp::TcpCandidates as u32 => {
                if !op6_sent {
                    let candidate_list = if mode == Mode::Tcp {
                        vec![end.tcp]
                    } else {
                        Vec::new()
                    };
                    let response = TcpCandidates {
                        cid,
                        candidates: candidate_list.clone(),
                    };
                    session.send(&response.as_bytes())?;
                    op6_sent = true;
                    println!("BROKER_OP6 rid={request} candidates={candidate_list:?}");
                }
            }
            Some(op) if op == ClientOp::UdpCandidates as u32 => {
                if !op29_sent && mode == Mode::Enet {
                    let response = UdpCandidates {
                        cid,
                        candidates: vec![end.udp],
                        nonce: Some(0x3300u16.wrapping_add(request as u16)),
                    };
                    session.send(&response.as_bytes())?;
                    op29_sent = true;
                    println!("BROKER_OP29 rid={request} candidate={}", end.udp);
                }
            }
            Some(op) if op == ClientOp::RelayRequest as u32 => {
                if !op23_sent && mode == Mode::Relay {
                    let ticket = {
                        let guard = tickets
                            .lock()
                            .map_err(|_| anyhow::anyhow!("tickets poisoned"))?;
                        guard
                            .get(&request)
                            .cloned()
                            .ok_or_else(|| anyhow::anyhow!("rid {request} without ticket"))?
                    };
                    session.send(&relay_offer_msg(cid, end.relay, &ticket))?;
                    op23_sent = true;
                    println!("BROKER_OP23 rid={request} relay={}", end.relay);
                }
            }
            Some(op) if op == ClientOp::MappedEndpoint as u32 => {
                println!("BROKER_OP3_IGNORED rid={request}");
            }
            _ => {}
        }
    }
    println!("BROKER_SESSION_END rid={request}");
    Ok(())
}

/// An address for a socket that is bound later. The numbers are below the range that the system
/// gives out itself, so no other test of the process takes one in between.
fn free_address(usable: impl Fn(std::net::SocketAddr) -> bool) -> Result<std::net::SocketAddr> {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(20_000);
    for _ in 0..2_000 {
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        if usable(address) {
            return Ok(address);
        }
    }
    anyhow::bail!("no free port")
}

pub async fn echo_with_retry(
    link: &mut PeerLink,
    echo_frame: Vec<u8>,
    snap: &Option<Arc<AcceptorSnapshot>>,
) -> bool {
    for _ in 0..50 {
        if link.enqueue(echo_frame.clone()) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    if let Some(r) = snap {
        r.enqueue_failed.fetch_add(1, Ordering::Relaxed);
    }
    false
}

pub async fn tcp_acceptor(
    rid: u64,
    cid: u64,
    port: u16,
    vip_hub: [u8; 4],
    own_vip: [u8; 4],
    stop: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    samples: Option<Samples>,
    snap: Option<Arc<AcceptorSnapshot>>,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}")).await?;
    let (stream, origin_addr) = loop {
        tokio::select! {
            accepts = listener.accept() => break accepts?,
            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                if shutdown.load(Ordering::SeqCst) || stop.load(Ordering::SeqCst) {
                    println!("ACCEPTOR_TCP_CLOSED_WITHOUT_CONNECTION rid={rid}");
                    return Ok(());
                }
            }
        }
    };
    println!("ACCEPTOR_TCP_CONNECTION rid={rid} {origin_addr}");
    let mut buf = [0u8; PREAMBLE_SIZE];
    let mut stream = stream;
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("preamble did not arrive"))??;
    assert!(
        preamble_is_valid(&buf, RID_HUB, cid),
        "the preamble must satisfy the §4.6 conditions"
    );
    stream.write_all(&preamble_response(&buf)).await?;
    stream.flush().await?;
    let std = stream.into_std()?;
    let closer = std
        .try_clone()
        .map_err(|e| anyhow::anyhow!("acceptor socket clone: {e}"))?;
    let (r, w) = split(std);
    let args = PeerLinkParams {
        own_rid: rid,
        peer_rid: RID_HUB,
        own_vip,
        peer_vip: vip_hub,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let mut link = PeerLink::accept(r, w, args)
        .await
        .map_err(|e| anyhow::anyhow!("accept: {e}"))?;
    println!("ACCEPTOR_TCP_SH_OK rid={rid}");

    while !shutdown.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
        match tokio::time::timeout(Duration::from_millis(100), link.receive_frame()).await {
            Ok(Some(frame)) => {
                register_inbound(&frame, &samples, &snap);
                let echo_frame = invert_frame(&frame);
                echo_with_retry(&mut link, echo_frame, &snap).await;
            }
            Ok(None) => {
                println!("ACCEPTOR_TCP_PEER_CLOSED rid={rid}");
                break;
            }
            Err(_) => continue,
        }
    }
    println!(
        "ACCEPTOR_TCP_END rid={rid} stop={}",
        stop.load(Ordering::SeqCst)
    );
    drop(link);
    let _ = closer.shutdown(std::net::Shutdown::Both);
    Ok(())
}

pub async fn enet_acceptor(
    rid: u64,
    address: std::net::SocketAddr,
    nonce: u16,
    vip_hub: [u8; 4],
    own_vip: [u8; 4],
    stop: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    samples: Option<Samples>,
    snap: Option<Arc<AcceptorSnapshot>>,
) -> Result<()> {
    enet_acceptor_behavior(
        rid,
        address,
        nonce,
        vip_hub,
        own_vip,
        Behavior::Echo,
        Arc::new(AtomicBool::new(false)),
        stop,
        shutdown,
        samples,
        snap,
    )
    .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Behavior {
    Echo,
    Silent,
    WithoutEcho,
}

pub async fn enet_acceptor_behavior(
    rid: u64,
    address: std::net::SocketAddr,
    nonce: u16,
    vip_hub: [u8; 4],
    own_vip: [u8; 4],
    behavior: Behavior,
    mute: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    samples: Option<Samples>,
    snap: Option<Arc<AcceptorSnapshot>>,
) -> Result<()> {
    let channel = udp_direct_accept(address, 0, 0, 0, nonce)
        .await
        .map_err(|e| anyhow::anyhow!("udp_direct_accept: {e}"))?;
    println!("ACCEPTOR_ENET_OK rid={rid} behavior={behavior:?}");
    let (l, w) = EnetAdapter::new(channel).split();
    let args = PeerLinkParams {
        own_rid: rid,
        peer_rid: RID_HUB,
        own_vip,
        peer_vip: vip_hub,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let mut link = PeerLink::accept(l, w, args)
        .await
        .map_err(|e| anyhow::anyhow!("accept enet: {e}"))?;
    println!("ACCEPTOR_ENET_SH_OK rid={rid} behavior={behavior:?}");

    if behavior == Behavior::Silent {
        while !shutdown.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        println!("ACCEPTOR_ENET_SILENT_END rid={rid}");
        drop(link);
        return Ok(());
    }

    while !shutdown.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
        match tokio::time::timeout(Duration::from_millis(100), link.receive_frame()).await {
            Ok(Some(frame)) => {
                register_inbound(&frame, &samples, &snap);
                if behavior == Behavior::Echo && !mute.load(Ordering::SeqCst) {
                    let echo_frame = invert_frame(&frame);
                    echo_with_retry(&mut link, echo_frame, &snap).await;
                }
            }
            Ok(None) => {
                println!("ACCEPTOR_ENET_PEER_CLOSED rid={rid}");
                break;
            }
            Err(_) => continue,
        }
    }
    println!(
        "ACCEPTOR_ENET_END rid={rid} stop={}",
        stop.load(Ordering::SeqCst)
    );
    drop(link);
    Ok(())
}

pub async fn relay_acceptor(
    rid: u64,
    address: std::net::SocketAddr,
    ticket: Vec<u8>,
    vip_hub: [u8; 4],
    own_vip: [u8; 4],
    stop: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    samples: Option<Samples>,
    snap: Option<Arc<AcceptorSnapshot>>,
) -> Result<()> {
    use rustmin_vpn::relay::tcp::Hello;
    let t = Ticket::try_from_bytes(&ticket)?;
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
    println!(
        "ACCEPTOR_RELAY_PAIRED rid={rid} {:?}",
        String::from_utf8_lossy(&response)
    );

    let std = stream.into_std()?;
    let closer = std
        .try_clone()
        .map_err(|e| anyhow::anyhow!("clone of the relay socket: {e}"))?;
    let (r, w) = split(std);
    let args = PeerLinkParams {
        own_rid: rid,
        peer_rid: RID_HUB,
        own_vip,
        peer_vip: vip_hub,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let mut link = PeerLink::accept(r, w, args)
        .await
        .map_err(|e| anyhow::anyhow!("accept over the relay: {e}"))?;
    println!("ACCEPTOR_RELAY_SH_OK rid={rid}");

    while !shutdown.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
        match tokio::time::timeout(Duration::from_millis(100), link.receive_frame()).await {
            Ok(Some(frame_bytes)) => {
                register_inbound(&frame_bytes, &samples, &snap);
                let echo_frame = invert_frame(&frame_bytes);
                echo_with_retry(&mut link, echo_frame, &snap).await;
            }
            Ok(None) => {
                println!("ACCEPTOR_RELAY_PEER_CLOSED rid={rid}");
                break;
            }
            Err(_) => continue,
        }
    }
    println!(
        "ACCEPTOR_RELAY_END rid={rid} stop={}",
        stop.load(Ordering::SeqCst)
    );
    drop(link);
    let _ = closer.shutdown(std::net::Shutdown::Both);
    Ok(())
}

fn register_inbound(frame: &[u8], samples: &Option<Samples>, snap: &Option<Arc<AcceptorSnapshot>>) {
    if let Some(r) = snap {
        r.frames.fetch_add(1, Ordering::Relaxed);
        r.bytes.fetch_add(frame.len() as u64, Ordering::Relaxed);
        if frame.len() >= MARK_OFFSET + 8 {
            let mut ts = [0u8; 8];
            ts.copy_from_slice(&frame[MARK_OFFSET..MARK_OFFSET + 8]);
            let sent = u64::from_le_bytes(ts);
            let now = epoch_micros();
            if let Some(a) = samples {
                if let Ok(mut g) = a.lock() {
                    g.push(now.saturating_sub(sent));
                }
            }
        }
        let body_bytes = if frame.len() > MARK_OFFSET + 8 {
            &frame[MARK_OFFSET + 8..]
        } else {
            frame
        };
        let h = fnv1a(r.hash.load(Ordering::Relaxed), body_bytes);
        r.hash.store(h, Ordering::Relaxed);
    }
}

pub type RelayEnds = Arc<Mutex<Option<(TcpStream, TcpStream)>>>;
pub type TicketsBroker = Arc<Mutex<HashMap<u64, Vec<u8>>>>;
pub type BrokerAddresses2 = Arc<Mutex<HashMap<u64, PeerAddresses>>>;

pub fn new_relay_ends() -> RelayEnds {
    Arc::new(Mutex::new(None))
}

#[derive(Debug, Clone, Default)]
pub struct RelayControl {
    pub pause: Arc<AtomicBool>,
    pub corrupt: Arc<AtomicBool>,
    pub single_use: Arc<AtomicBool>,
    pub consumed: Arc<AtomicBool>,
    pub close: Arc<AtomicBool>,
}

impl RelayControl {
    pub fn new() -> Self {
        Self::default()
    }
}

pub fn run_relay(
    device: &Path,
    ticket: &[u8],
    ends: RelayEnds,
    control: RelayControl,
) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    std::fs::write(device, listener.local_addr()?.to_string())?;
    let t = ticket.to_vec();
    std::thread::spawn(move || {
        let a = listener.accept();
        let b = listener.accept();
        let (Ok((a, _)), Ok((b, _))) = (a, b) else {
            return;
        };
        if let Ok(mut g) = ends.lock() {
            *g = Some((
                a.try_clone().expect("clone a"),
                b.try_clone().expect("clone b"),
            ));
        }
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
        let single = control.single_use.load(Ordering::SeqCst);
        let already_used = control.consumed.swap(true, Ordering::SeqCst);
        let kind: u32 = if single && already_used { 1 } else { 2 };
        println!("RELAY_PAIRED kind={kind} single_use={single} already_used={already_used}");
        let response: Vec<u8> = {
            let mut enc = TlvEncoder::new();
            enc.int32(TAG_RELAY_KIND, kind).unwrap();
            enc.into_inner()
        };
        for w in [&mut wa, &mut wb] {
            let mut frame = Vec::new();
            frame.extend_from_slice(&(response.len() as u32).to_be_bytes());
            frame.extend_from_slice(&response);
            let _ = w.write_all(&frame);
            let _ = w.flush();
        }
        if kind != 2 {
            return;
        }
        let (mut ra, mut wa) = (a.try_clone().unwrap(), a.try_clone().unwrap());
        let (mut rb, mut wb) = (b.try_clone().unwrap(), b.try_clone().unwrap());
        let pause = control.pause.clone();
        let corrupt = control.corrupt.clone();
        let close_a = control.close.clone();
        let forward = std::thread::spawn(move || loop {
            if close_a.load(Ordering::SeqCst) {
                break;
            }
            if pause.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            let mut buf = [0u8; 8192];
            match ra.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if corrupt.load(Ordering::SeqCst) {
                        for b in buf[..n].iter_mut() {
                            *b = b.wrapping_add(0x5a);
                        }
                    }
                    if wb.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        });
        let pause = control.pause.clone();
        let corrupt = control.corrupt.clone();
        let close_b = control.close.clone();
        let back = std::thread::spawn(move || loop {
            if close_b.load(Ordering::SeqCst) {
                break;
            }
            if pause.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            let mut buf = [0u8; 8192];
            match rb.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if corrupt.load(Ordering::SeqCst) {
                        for b in buf[..n].iter_mut() {
                            *b = b.wrapping_add(0x5a);
                        }
                    }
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

pub fn read_framed(s: &mut TcpStream) -> Result<Vec<u8>> {
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    let n = u32::from_be_bytes(head) as usize;
    let mut body_bytes = vec![0u8; n];
    s.read_exact(&mut body_bytes)?;
    Ok(body_bytes)
}

pub fn frame(load: u8, vip_hub: [u8; 4], destination_vip: [u8; 4]) -> Vec<u8> {
    let mut frame_bytes = Vec::new();
    frame_bytes.extend_from_slice(&mac_for_vip(destination_vip));
    frame_bytes.extend_from_slice(&mac_for_vip(vip_hub));
    frame_bytes.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&20u16.to_be_bytes());
    ip[8] = 64;
    ip[12..16].copy_from_slice(&vip_hub);
    ip[16..20].copy_from_slice(&destination_vip);
    let ck = rustmin_vpn::ethernet::checksum(&ip);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    frame_bytes.extend_from_slice(&ip);
    frame_bytes.resize(60, load);
    frame_bytes
}

pub fn group_frame(load: u8, vip_hub: [u8; 4], size: usize) -> Vec<u8> {
    let group_ip: [u8; 4] = [0xe0, 0x00, 0x00, 0xfb];
    let group_mac =
        rustmin_vpn::ethernet::group_mac_for_ip(group_ip).expect("224.0.0.251 is a valid IP group");
    let mut frame = Vec::new();
    frame.extend_from_slice(&group_mac);
    frame.extend_from_slice(&mac_for_vip(vip_hub));
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&20u16.to_be_bytes());
    ip[8] = 64;
    ip[12..16].copy_from_slice(&vip_hub);
    ip[16..20].copy_from_slice(&group_ip);
    let ck = rustmin_vpn::ethernet::checksum(&ip);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.resize(size, load);
    let total = (frame.len() - 14) as u16;
    frame[16..18].copy_from_slice(&total.to_be_bytes());
    frame[24..26].fill(0);
    let ck = rustmin_vpn::ethernet::checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&ck.to_be_bytes());
    frame
}

pub fn frame_of_size(load: u8, vip_hub: [u8; 4], destination_vip: [u8; 4], size: usize) -> Vec<u8> {
    let mut frame_bytes = frame(load, vip_hub, destination_vip);
    frame_bytes.resize(size, load);
    let total = (frame_bytes.len() - 14) as u16;
    frame_bytes[16..18].copy_from_slice(&total.to_be_bytes());
    frame_bytes[24..26].fill(0);
    let ck = rustmin_vpn::ethernet::checksum(&frame_bytes[14..34]);
    frame_bytes[24..26].copy_from_slice(&ck.to_be_bytes());
    frame_bytes
}

pub fn marked_frame(
    load: u8,
    vip_hub: [u8; 4],
    destination_vip: [u8; 4],
    size: usize,
    mark: u64,
) -> Vec<u8> {
    assert!(
        size >= MIN_MARK_SIZE,
        "a frame of {size} bytes has no room for the mark of 8 bytes at {MARK_OFFSET}"
    );
    let mut frame = frame_of_size(load, vip_hub, destination_vip, size);
    frame[MARK_OFFSET..MARK_OFFSET + 8].copy_from_slice(&mark.to_le_bytes());
    frame
}

pub fn invert_frame(frame: &[u8]) -> Vec<u8> {
    if frame.len() < 34 {
        return Vec::new();
    }
    let mut echo_frame = frame.to_vec();
    echo_frame[0..6].copy_from_slice(&frame[6..12]);
    echo_frame[6..12].copy_from_slice(&frame[0..6]);
    let origin_addr: [u8; 4] = frame[26..30].try_into().unwrap();
    let destination: [u8; 4] = frame[30..34].try_into().unwrap();
    echo_frame[26..30].copy_from_slice(&destination);
    echo_frame[30..34].copy_from_slice(&origin_addr);
    let total = (echo_frame.len() - 14) as u16;
    echo_frame[16..18].copy_from_slice(&total.to_be_bytes());
    echo_frame[24..26].fill(0);
    let ck = rustmin_vpn::ethernet::checksum(&echo_frame[14..34]);
    echo_frame[24..26].copy_from_slice(&ck.to_be_bytes());
    echo_frame
}

pub fn vips_do_daemon(base: [u8; 4], n: usize) -> Vec<[u8; 4]> {
    (1..=n)
        .map(|i| {
            let mut v = base;
            v[3] = v[3].wrapping_add(i as u8);
            v
        })
        .collect()
}

pub async fn plane_peers(client_conn: &mut IpcClient) -> Result<Vec<PeerLinkSnapshot>> {
    match client_conn
        .send_command(&IpcCommand::DataPlaneStatus)
        .await?
    {
        IpcResponse::DataPlaneStatus { links, .. } => Ok(links),
        other_value => anyhow::bail!("EstadoPlano returned {other_value:?}"),
    }
}

pub async fn wait_for_peer(
    client_conn: &mut IpcClient,
    rid: u64,
    deadline: Duration,
) -> Result<PeerLinkSnapshot> {
    let finish = Instant::now() + deadline;
    loop {
        if let Some(p) = plane_peers(client_conn)
            .await?
            .into_iter()
            .find(|p| p.rid == rid)
        {
            return Ok(p);
        }
        if Instant::now() > finish {
            anyhow::bail!("peer {rid} did not appear in the plane within {deadline:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub async fn wait_for_peers(
    client_conn: &mut IpcClient,
    n: usize,
    deadline: Duration,
) -> Result<()> {
    let finish = Instant::now() + deadline;
    loop {
        if plane_peers(client_conn).await?.len() >= n {
            return Ok(());
        }
        if Instant::now() > finish {
            anyhow::bail!("the plane did not reach {n} peers within {deadline:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub async fn wait_for_flow(
    client_conn: &mut IpcClient,
    rid: u64,
    deadline: Duration,
) -> Result<(u64, u64)> {
    let finish = Instant::now() + deadline;
    loop {
        if let Some(p) = plane_peers(client_conn)
            .await?
            .into_iter()
            .find(|p| p.rid == rid)
        {
            if p.tx_bytes > 0 && p.rx_bytes > 0 {
                return Ok((p.tx_bytes, p.rx_bytes));
            }
        }
        if Instant::now() > finish {
            let current = plane_peers(client_conn)
                .await?
                .into_iter()
                .find(|p| p.rid == rid)
                .map(|p| (p.tx_bytes, p.rx_bytes));
            anyhow::bail!("peer {rid} did not carry frames in both directions: {current:?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

pub async fn plane_measurements(client_conn: &mut IpcClient) -> Result<(u64, u64, u64)> {
    match client_conn
        .send_command(&IpcCommand::DataPlaneStatus)
        .await?
    {
        IpcResponse::DataPlaneStatus {
            frames_dispatched,
            invalid_frames,
            link_drops,
            ..
        } => Ok((frames_dispatched, invalid_frames, link_drops)),
        other_value => anyhow::bail!("EstadoPlano returned {other_value:?}"),
    }
}

pub async fn wait_for_dispatches(
    client_conn: &mut IpcClient,
    before: u64,
    n: u64,
    deadline: Duration,
) -> Result<u64> {
    let finish = Instant::now() + deadline;
    loop {
        let (current, _, _) = plane_measurements(client_conn).await?;
        if current >= before + n {
            return Ok(current - before);
        }
        if Instant::now() > finish {
            let (current, _, _) = plane_measurements(client_conn).await?;
            anyhow::bail!(
                "the plane did not dispatch {n} frame(s): dispatched {} since the baseline",
                current.saturating_sub(before)
            );
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Summary {
    pub n: u64,
    pub p50: u64,
    pub p95: u64,
    pub p99: u64,
    pub max: u64,
    pub mean: u64,
}

pub struct CounterSet {
    pub frames: HashMap<u64, u64>,
    pub plane: (u64, u64, u64),
}

pub async fn isolation_control(arrangement: &mut Arrangement, label: &str) -> Result<()> {
    let a0 = arrangement.counter_set().await?;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let a1 = arrangement.counter_set().await?;
    let background: HashMap<u64, u64> = arrangement
        .links
        .iter()
        .map(|p| {
            (
                p.rid,
                a1.frames.get(&p.rid).copied().unwrap_or(0)
                    - a0.frames.get(&p.rid).copied().unwrap_or(0),
            )
        })
        .collect();
    let dispatch_cap2 = calibrate_kernel_dispatch(arrangement).await?;
    println!("BACKGROUND label={label} {background:?} kernel_dispatch_limit={dispatch_cap2}");
    let alive_now: Vec<u64> = arrangement
        .links()
        .await?
        .into_iter()
        .filter(|p| !p.dead)
        .map(|p| p.rid)
        .collect();
    let links: Vec<Peer> = arrangement
        .links
        .iter()
        .filter(|p| alive_now.contains(&p.rid))
        .cloned()
        .collect();
    for link in &links {
        let before = arrangement.counter_set().await?;
        let injected_ok = arrangement.inject_frame(link.rid, 0x5a, 64).await?;
        assert!(
            injected_ok,
            "label={label}: the frame for {:?} must go to exactly one peer",
            link.vip
        );
        arrangement
            .dispatches(before.plane.0, 1, Duration::from_secs(10))
            .await?;
        tokio::time::sleep(Duration::from_millis(400)).await;
        let after = arrangement.counter_set().await?;
        let dispatch_delta = after.plane.0 - before.plane.0;
        assert!(
            dispatch_delta >= 1,
            "label={label}: the plane did not dispatch the injected frame"
        );
        assert!(
            dispatch_delta <= 1 + dispatch_cap2,
            "label={label}: the plane dispatched {dispatch_delta} frames for one injected (kernel cap {dispatch_cap2})"
        );
        assert!(
            after.plane.1 - before.plane.1 <= 2,
            "label={label}: {} invalid frames on ingress",
            after.plane.1 - before.plane.1
        );
        assert_eq!(
            after.plane.2 - before.plane.2,
            0,
            "label={label}: no full-queue drop"
        );
        for another in &links {
            let delta = after.frames.get(&another.rid).copied().unwrap_or(0)
                - before.frames.get(&another.rid).copied().unwrap_or(0);
            let other_background = background.get(&another.rid).copied().unwrap_or(0);
            if another.rid == link.rid {
                assert!(
                    delta + BACKGROUND_TOLERANCE > other_background.saturating_sub(BACKGROUND_TOLERANCE),
                    "label={label}: the owner of {:?} did not receive the frame ({delta} frames, background {other_background})",
                    link.vip
                );
            } else {
                assert!(
                    delta <= other_background + BACKGROUND_TOLERANCE,
                    "label={label}: peer {} received {delta} frames that were not its own (background {other_background})",
                    another.rid
                );
            }
        }
        println!(
            "ISOLATION label={label} owner={} vip={:?} frame=64 bytes",
            link.rid, link.vip
        );
    }
    Ok(())
}

pub async fn calibrate_kernel_dispatch(arrangement: &mut Arrangement) -> Result<u64> {
    let rids: Vec<u64> = arrangement.links.iter().map(|p| p.rid).collect();
    let before = arrangement.counters().await?;
    for rid in &rids {
        arrangement.inject_frame(*rid, 0x5c, 64).await?;
    }
    tokio::time::sleep(Duration::from_millis(600)).await;
    let after = arrangement.counters().await?;
    Ok(after
        .0
        .saturating_sub(before.0)
        .saturating_sub(rids.len() as u64))
}

pub async fn broadcast_control(arrangement: &mut Arrangement, label: &str) -> Result<()> {
    let alive_count: Vec<u64> = arrangement
        .links()
        .await?
        .into_iter()
        .filter(|p| !p.dead)
        .map(|p| p.rid)
        .collect();
    let a0 = arrangement.counter_set().await?;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let a1 = arrangement.counter_set().await?;
    let background: HashMap<u64, u64> = arrangement
        .links
        .iter()
        .map(|p| {
            (
                p.rid,
                a1.frames.get(&p.rid).copied().unwrap_or(0)
                    - a0.frames.get(&p.rid).copied().unwrap_or(0),
            )
        })
        .collect();
    let dispatch_cap2 = calibrate_kernel_dispatch(arrangement).await?;
    let before = arrangement.counter_set().await?;
    let frame = group_frame(0x5b, arrangement.vip_hub, 64);
    let delivered = arrangement.inject_group(64).await?;
    assert_eq!(
        delivered,
        alive_count.len(),
        "label={label}: the group frame must be delivered to all {alive_count:?}"
    );
    arrangement
        .dispatches(
            before.plane.0,
            alive_count.len() as u64,
            Duration::from_secs(10),
        )
        .await?;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let after = arrangement.counter_set().await?;
    assert!(
        after.plane.0 - before.plane.0 >= alive_count.len() as u64,
        "label={label}: the plane did not dispatch one copy per live peer"
    );
    assert!(
        after.plane.0 - before.plane.0 <= alive_count.len() as u64 + dispatch_cap2,
        "label={label}: the plane dispatched {} copies for {} live peers (kernel cap {dispatch_cap2})",
        after.plane.0 - before.plane.0,
        alive_count.len()
    );
    assert!(
        after.plane.1 - before.plane.1 <= alive_count.len() as u64 + 1,
        "label={label}: {} invalid frames on ingress ({} live peers)",
        after.plane.1 - before.plane.1,
        alive_count.len()
    );
    for rid in &alive_count {
        let delta = after.frames.get(rid).copied().unwrap_or(0)
            - before.frames.get(rid).copied().unwrap_or(0);
        let background_rid = background.get(rid).copied().unwrap_or(0);
        assert!(
            delta + BACKGROUND_TOLERANCE > background_rid.saturating_sub(BACKGROUND_TOLERANCE),
            "label={label}: peer {rid} did not receive the group copy ({delta}, background {background_rid})"
        );
    }
    println!(
        "BROADCAST label={label} alive={:?} frame={} bytes copies={delivered}",
        alive_count,
        frame.len()
    );
    Ok(())
}

pub fn summarize(samples: &[u64]) -> Summary {
    if samples.is_empty() {
        return Summary {
            n: 0,
            p50: 0,
            p95: 0,
            p99: 0,
            max: 0,
            mean: 0,
        };
    }
    let mut v: Vec<u64> = samples.to_vec();
    v.sort_unstable();
    let pick = |p: f64| -> u64 {
        let i = ((v.len() as f64 - 1.0) * p).round() as usize;
        v[i.min(v.len() - 1)]
    };
    Summary {
        n: v.len() as u64,
        p50: pick(0.50),
        p95: pick(0.95),
        p99: pick(0.99),
        max: v[v.len() - 1],
        mean: (v.iter().sum::<u64>() / v.len() as u64),
    }
}

pub fn cpu_jiffies() -> u64 {
    let s = match std::fs::read_to_string("/proc/self/stat") {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let finish = match s.rfind(')') {
        Some(i) => i,
        None => return 0,
    };
    let fields: Vec<&str> = s[finish + 1..].split_whitespace().collect();
    let utime: u64 = fields.get(11).and_then(|c| c.parse().ok()).unwrap_or(0);
    let stime: u64 = fields.get(12).and_then(|c| c.parse().ok()).unwrap_or(0);
    utime + stime
}

pub fn rss_kb() -> u64 {
    let s = match std::fs::read_to_string("/proc/self/statm") {
        Ok(s) => s,
        Err(_) => return 0,
    };
    let resident: u64 = s
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    resident * 4
}

pub fn clear(dir: &Path) -> Result<()> {
    let _ = std::fs::remove_dir_all(dir);
    std::fs::create_dir_all(dir)?;
    Ok(())
}

pub struct Arrangement {
    pub dir: PathBuf,
    pub daemon: Daemon,
    pub control: IpcClient,
    pub vip_hub: [u8; 4],
    pub links: Vec<Peer>,
    close_drain2: Option<Arc<AtomicBool>>,
    pub shutdown: Arc<AtomicBool>,
    pub drops: HashMap<u64, Arc<AtomicBool>>,
    pub samples: HashMap<u64, Samples>,
    pub snapshots: HashMap<u64, Arc<AcceptorSnapshot>>,
    pub module: Vec<u8>,
    pub control_port: u16,
    pub tickets: TicketsBroker,
    pub broker_addresses: BrokerAddresses2,
    pub relay_controls: HashMap<u64, RelayControl>,
    pub modes: HashMap<u64, Mode>,
    pub silences: HashMap<u64, Arc<AtomicBool>>,
    pub hash_hub: Mutex<HashMap<u64, u64>>,
    pub relay_ends: Vec<(u64, RelayEnds)>,
    broker_close: Arc<AtomicBool>,
    broker: Option<std::thread::JoinHandle<()>>,
    tasks: Vec<tokio::task::JoinHandle<anyhow::Result<()>>>,
}

pub async fn open_peer_link(
    plane: &Arc<rustmin_vpn::datapath::DataPlane>,
    ctx: &Arc<rustmin_vpn::daemon::DaemonContext>,
    module: &[u8],
    port: u16,
    link: &Peer,
) -> Result<String> {
    let orch = Arc::clone(&ctx.orchestrator);
    let target = DialTarget {
        rid: link.rid,
        vip: link.vip,
        server: [127, 0, 0, 1],
        port,
        own_rid: RID_HUB,
        name: link.name(),
        credential: CREDENTIAL.to_vec(),
        server_key_modulus: module.to_vec(),
        relay_only: false,
        prefer_direct: false,
        is_acceptor: false,
    };
    let (rid, transport) = orch
        .connect_with_timings(plane, target, RaceTimings::for_tests())
        .await?;
    if rid != link.rid {
        anyhow::bail!("the registered peer was {rid}, not {}", link.rid);
    }
    Ok(transport.to_string())
}

impl Arrangement {
    pub async fn new(dir: &Path, defs: &[PeerDef]) -> Result<Arrangement> {
        Self::new_with_port(dir, defs, TEST_CONTROL_PORT).await
    }

    pub async fn new_with_port(dir: &Path, defs: &[PeerDef], port: u16) -> Result<Arrangement> {
        clear(dir)?;
        let rids: Vec<u64> = defs.iter().map(|d| d.rid).collect();
        for rid in &rids {
            let _ = std::fs::remove_file(device(dir, &format!("peer_{rid}_tcp")));
            let _ = std::fs::remove_file(device(dir, &format!("peer_{rid}_udp")));
            let _ = std::fs::remove_file(device(dir, &format!("peer_{rid}_relay")));
        }
        let _ = std::fs::remove_file(device(dir, "broker"));
        let _ = std::fs::remove_file(device(dir, "ipc"));

        let mut links = Vec::new();
        let addresses: BrokerAddresses2 = Arc::new(Mutex::new(HashMap::new()));
        let tickets: TicketsBroker = Arc::new(Mutex::new(HashMap::new()));
        let mut modes: HashMap<u64, Mode> = HashMap::new();
        let mut relay_ends: Vec<(u64, RelayEnds)> = Vec::new();
        let mut relay_controls: HashMap<u64, RelayControl> = HashMap::new();

        for def in defs {
            let tcp = free_address(|address| TcpListener::bind(address).is_ok())?;
            let udp = free_address(|address| std::net::UdpSocket::bind(address).is_ok())?;
            write_frame(dir, &format!("peer_{}_tcp", def.rid), &tcp.to_string())?;
            write_frame(dir, &format!("peer_{}_udp", def.rid), &udp.to_string())?;

            let mut ticket = vec![0u8; TICKET_LEN];
            ticket[..8].copy_from_slice(&def.rid.to_le_bytes());
            for (i, b) in ticket.iter_mut().enumerate().skip(8) {
                *b = (i as u8).wrapping_mul(31).wrapping_add(0x5a);
            }
            let relay_path = device(dir, &format!("peer_{}_relay", def.rid));
            let ends = new_relay_ends();
            let control = RelayControl::new();
            run_relay(&relay_path, &ticket, Arc::clone(&ends), control.clone())?;
            relay_ends.push((def.rid, ends));
            relay_controls.insert(def.rid, control);
            let relay = read_address(dir, &format!("peer_{}_relay", def.rid))?;

            let link = Peer {
                rid: def.rid,
                mode: def.mode,
                cid: CID_BASE.wrapping_add(def.rid),
                nonce: 0x3300u16.wrapping_add(def.rid as u16),
                ticket: ticket.clone(),
                tcp,
                udp,
                relay,
                vip: [0, 0, 0, 0],
            };
            if let Ok(mut guard) = addresses.lock() {
                guard.insert(
                    def.rid,
                    PeerAddresses {
                        tcp: link.tcp,
                        udp: link.udp,
                        relay: link.relay,
                    },
                );
            }
            if let Ok(mut guard) = tickets.lock() {
                guard.insert(def.rid, ticket);
            }
            modes.insert(def.rid, def.mode);
            links.push(link);
        }

        let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
        let module = rsa.n().to_vec();
        let broker_close = Arc::new(AtomicBool::new(false));
        let broker = run_broker(
            port,
            dir,
            Arc::clone(&addresses),
            Arc::clone(&tickets),
            modes.clone(),
            rsa.clone(),
            Arc::clone(&broker_close),
        )?;

        let socket = device(dir, "ipc");
        let mut config = Config::default();
        config.interface.mock_mode = true;
        let mut daemon = Daemon::new(config);
        daemon = daemon.with_ipc_socket(socket.clone());
        *daemon.context().own_rid.lock().await = RID_HUB;
        // The peers of this arrangement share no network, so the test names them itself.
        daemon
            .context()
            .manual_links_enabled
            .store(true, Ordering::SeqCst);
        daemon.start().await.expect("start the daemon");
        tokio::time::sleep(Duration::from_millis(150)).await;

        let mut control = IpcClient::connect(&socket).await.expect("IPC client");
        match control
            .send_command(&IpcCommand::SwitchPower { enable: true })
            .await?
        {
            IpcResponse::Success { message } => println!("DAEMON SwitchPower: {message}"),
            other_value => anyhow::bail!("SwitchPower returned {other_value:?}"),
        }

        let ctx = daemon.context();
        let drain_flag = Arc::new(AtomicBool::new(false));
        {
            let drain_plane = ctx
                .plane
                .lock()
                .await
                .clone()
                .ok_or_else(|| anyhow::anyhow!("the daemon data plane did not come up"))?;
            let close_drain = Arc::clone(&drain_flag);
            tokio::spawn(async move {
                loop {
                    if close_drain.load(Ordering::SeqCst) {
                        break;
                    }
                    match &*drain_plane.tap.device {
                        rustmin_vpn::tunnel::tap::AnyTap::Mock(m) => {
                            let _ = m.recv_outbound().await;
                        }
                        _ => tokio::time::sleep(Duration::from_millis(100)).await,
                    }
                }
            });
        }
        let interface_name = {
            let guard = ctx.tunnel.lock().await;
            guard
                .as_ref()
                .map(|t| t.config().interface_name.clone())
                .unwrap_or_default()
        };
        if !interface_name.is_empty() {
            let path = format!("/proc/sys/net/ipv6/conf/{interface_name}/disable_ipv6");
            match std::fs::write(&path, "1") {
                Ok(()) => println!("IPV6_OFF iface={interface_name}"),
                Err(e) => println!("IPV6_KEPT iface={interface_name} error={e}"),
            }
        }
        let mut invalid_seen = u64::MAX;
        let mut stable = 0;
        let seat_limit = Instant::now() + Duration::from_secs(20);
        loop {
            let (_dispatched, inv, _desc) = plane_measurements(&mut control).await?;
            if inv == invalid_seen {
                stable += 1;
            } else {
                stable = 0;
                invalid_seen = inv;
            }
            if stable >= 4 {
                break;
            }
            if Instant::now() > seat_limit {
                println!("SETTLE_LIMIT reached");
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        println!("SETTLE_INITIAL invalid_total={invalid_seen}");
        let vip_hub = ctx
            .virtual_ip
            .lock()
            .await
            .ok_or_else(|| anyhow::anyhow!("the daemon did not receive a tunnel VIP"))?
            .octets();
        let vips = vips_do_daemon(vip_hub, links.len());
        for (link, vip) in links.iter_mut().zip(vips) {
            link.vip = vip;
        }
        {
            let mut roster = ctx.roster.lock().await;
            for link in &links {
                roster.insert(link.rid, peer_in_roster(link.rid, link.vip));
            }
        }

        let drops: HashMap<u64, Arc<AtomicBool>> = links
            .iter()
            .map(|p| (p.rid, Arc::new(AtomicBool::new(false))))
            .collect();
        let silences: HashMap<u64, Arc<AtomicBool>> = links
            .iter()
            .map(|p| (p.rid, Arc::new(AtomicBool::new(false))))
            .collect();
        let samples: HashMap<u64, Samples> = links.iter().map(|p| (p.rid, new_samples())).collect();
        let snapshots: HashMap<u64, Arc<AcceptorSnapshot>> =
            links.iter().map(|p| (p.rid, new_snapshot())).collect();

        Ok(Arrangement {
            dir: dir.to_path_buf(),
            daemon,
            control,
            vip_hub,
            links,
            shutdown: Arc::new(AtomicBool::new(false)),
            close_drain2: Some(drain_flag),
            drops,
            silences,
            samples,
            snapshots,
            module,
            control_port: port,
            tickets,
            broker_addresses: addresses,
            relay_controls,
            modes: modes.clone(),
            hash_hub: Mutex::new(HashMap::new()),
            broker_close,
            broker: Some(broker),
            relay_ends,
            tasks: Vec::new(),
        })
    }

    pub async fn plane(&self) -> Result<Arc<rustmin_vpn::datapath::DataPlane>> {
        self.daemon
            .context()
            .plane
            .lock()
            .await
            .clone()
            .ok_or_else(|| anyhow::anyhow!("the daemon data plane did not come up"))
    }

    pub async fn start_acceptors(&mut self) -> Result<()> {
        for i in 0..self.links.len() {
            let link = self.links[i].clone();
            self.spawn_acceptor(&link)?;
        }
        Ok(())
    }

    pub async fn restart_acceptor(&mut self, rid: u64) -> Result<()> {
        self.restart_acceptor_with(rid, Behavior::Echo).await
    }

    pub async fn restart_acceptor_with(&mut self, rid: u64, behavior: Behavior) -> Result<()> {
        let link = self
            .links
            .iter()
            .find(|p| p.rid == rid)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("rid {rid} is not in the arrangement"))?;
        self.spawn_acceptor_with(&link, behavior)
    }

    fn spawn_acceptor(&mut self, link: &Peer) -> Result<()> {
        self.spawn_acceptor_with(link, Behavior::Echo)
    }

    fn spawn_acceptor_with(&mut self, link: &Peer, behavior: Behavior) -> Result<()> {
        let stop = self
            .drops
            .get(&link.rid)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("drop for peer {} does not exist", link.rid))?;
        let shutdown = Arc::clone(&self.shutdown);
        let samples = self.samples.get(&link.rid).cloned();
        let snap = self.snapshots.get(&link.rid).cloned();
        let mute = self
            .silences
            .get(&link.rid)
            .cloned()
            .unwrap_or_else(|| Arc::new(AtomicBool::new(false)));
        let vip_hub = self.vip_hub;
        let own_vip = link.vip;
        let rid = link.rid;
        let task = match link.mode {
            Mode::Tcp => {
                let port = link.tcp.port();
                let cid = link.cid;
                tokio::spawn(async move {
                    tcp_acceptor(
                        rid, cid, port, vip_hub, own_vip, stop, shutdown, samples, snap,
                    )
                    .await
                })
            }
            Mode::Enet => {
                let address = link.udp;
                let nonce = link.nonce;
                tokio::spawn(async move {
                    enet_acceptor_behavior(
                        rid, address, nonce, vip_hub, own_vip, behavior, mute, stop, shutdown,
                        samples, snap,
                    )
                    .await
                })
            }
            Mode::Relay => {
                let address = link.relay;
                let ticket = link.ticket.clone();
                tokio::spawn(async move {
                    relay_acceptor(
                        rid, address, ticket, vip_hub, own_vip, stop, shutdown, samples, snap,
                    )
                    .await
                })
            }
        };
        self.tasks.push(task);
        Ok(())
    }

    pub async fn connect(&self, link: &Peer) -> Result<String> {
        let plane = self.plane().await?;
        let ctx = self.daemon.context();
        open_peer_link(&plane, &ctx, &self.module, self.control_port, link).await
    }

    /// An attempt that began before the peer came back can still run. It must end and leave the
    /// way free, so a refusal because of it is no result.
    pub async fn reconnect(&self, link: &Peer) -> Result<String> {
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            match self.connect(link).await {
                Err(e)
                    if e.to_string().contains("an attempt to connect to rid")
                        && Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                outcome => return outcome,
            }
        }
    }

    pub async fn connect_all(&self, delay_ms: u64) -> Result<HashMap<u64, String>> {
        let start = Instant::now();
        let ctx = self.daemon.context();
        let plane = self.plane().await?;
        let module = self.module.clone();
        let port = self.control_port;
        let mut set = tokio::task::JoinSet::new();
        for (i, link) in self.links.iter().enumerate() {
            let plane = Arc::clone(&plane);
            let ctx = Arc::clone(&ctx);
            let module = module.clone();
            let link = link.clone();
            let delay = Duration::from_millis(i as u64 * delay_ms);
            set.spawn(async move {
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                let t = open_peer_link(&plane, &ctx, &module, port, &link).await?;
                Ok::<(u64, String), anyhow::Error>((link.rid, t))
            });
        }
        let mut outbound = HashMap::new();
        while let Some(res) = set.join_next().await {
            let (rid, t) = res.map_err(|e| anyhow::anyhow!("connection task: {e}"))??;
            println!("DAEMON_PEER rid={rid} transport={t}");
            outbound.insert(rid, t);
        }
        println!(
            "CONCURRENT_NEGOTIATION {:.2}s peers={}",
            start.elapsed().as_secs_f32(),
            outbound.len()
        );
        Ok(outbound)
    }

    pub async fn links(&mut self) -> Result<Vec<PeerLinkSnapshot>> {
        plane_peers(&mut self.control).await
    }

    pub async fn wait_for_peers(&mut self, n: usize, deadline: Duration) -> Result<()> {
        wait_for_peers(&mut self.control, n, deadline).await
    }

    pub async fn wait_for_peer(
        &mut self,
        rid: u64,
        deadline: Duration,
    ) -> Result<PeerLinkSnapshot> {
        wait_for_peer(&mut self.control, rid, deadline).await
    }

    pub async fn wait_for_flow(&mut self, rid: u64, deadline: Duration) -> Result<(u64, u64)> {
        self.inject_frame(rid, 0x55, 64).await?;
        wait_for_flow(&mut self.control, rid, deadline).await
    }

    pub async fn counters(&mut self) -> Result<(u64, u64, u64)> {
        plane_measurements(&mut self.control).await
    }

    pub async fn counter_set(&mut self) -> Result<CounterSet> {
        let plane = self.counters().await?;
        let mut frames = HashMap::new();
        for link in &self.links {
            let (frame, _b, _h, _f) = self.snapshot_of(link.rid);
            frames.insert(link.rid, frame);
        }
        Ok(CounterSet { frames, plane })
    }

    pub async fn dispatches(&mut self, before: u64, n: u64, deadline: Duration) -> Result<u64> {
        wait_for_dispatches(&mut self.control, before, n, deadline).await
    }

    pub async fn swap_ticket_and_relay(&mut self, rid: u64) -> Result<()> {
        let control = self
            .relay_controls
            .get(&rid)
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("rid {rid} has no relay in the arrangement"))?;
        control.close.store(true, Ordering::SeqCst);
        let new_control = RelayControl::new();
        self.relay_controls.insert(rid, new_control.clone());
        let mut ticket = vec![0u8; TICKET_LEN];
        let mut salt = [0u8; 8];
        openssl::rand::rand_bytes(&mut salt).map_err(|e| anyhow::anyhow!("rand: {e}"))?;
        ticket[..8].copy_from_slice(&rid.to_le_bytes());
        ticket[8..16].copy_from_slice(&salt);
        for (i, b) in ticket.iter_mut().enumerate().skip(16) {
            *b = (i as u8).wrapping_mul(37).wrapping_add(0x3c);
        }
        let name = format!("peer_{rid}_relay_new");
        let path = device(&self.dir, &name);
        let ends = new_relay_ends();
        run_relay(&path, &ticket, Arc::clone(&ends), new_control)?;
        let address = read_address(&self.dir, &name)?;
        if let Ok(mut guard) = self.tickets.lock() {
            guard.insert(rid, ticket.clone());
        }
        if let Ok(mut guard) = self.broker_addresses.lock() {
            if let Some(e) = guard.get_mut(&rid) {
                e.relay = address;
            }
        }
        self.relay_ends.push((rid, ends));
        if let Some(p) = self.links.iter_mut().find(|p| p.rid == rid) {
            p.relay = address;
            p.ticket = ticket;
        }
        control.consumed.store(false, Ordering::SeqCst);
        println!("NEW_RELAY rid={rid} relay={address}");
        Ok(())
    }

    pub async fn kill_relay(&mut self, rid: u64) -> Result<()> {
        let mut closed = 0usize;
        if let Some(c) = self.relay_controls.get(&rid) {
            c.close.store(true, Ordering::SeqCst);
        }
        for (owner, ends) in &self.relay_ends {
            if *owner != rid {
                continue;
            }
            if let Ok(mut g) = ends.lock() {
                if let Some((a, b)) = g.take() {
                    let _ = a.shutdown(std::net::Shutdown::Both);
                    let _ = b.shutdown(std::net::Shutdown::Both);
                    closed += 1;
                }
            }
        }
        println!("RELAY_DOWN rid={rid} closed_ends={closed}");
        Ok(())
    }

    pub async fn restart_broker(&mut self) -> Result<()> {
        self.broker_close.store(true, Ordering::SeqCst);
        if let Some(b) = self.broker.take() {
            let _ = b.join();
        }
        self.broker_close = Arc::new(AtomicBool::new(false));
        let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
        self.module = rsa.n().to_vec();
        let port = self.control_port;
        let dir = self.dir.clone();
        let addresses = Arc::clone(&self.broker_addresses);
        let tickets = Arc::clone(&self.tickets);
        let modes = self.modes.clone();
        let close = Arc::clone(&self.broker_close);
        let broker = run_broker(port, &dir, addresses, tickets, modes, rsa, close)?;
        self.broker = Some(broker);
        println!("BROKER_RESTARTED port={port}");
        Ok(())
    }

    pub async fn kill_broker(&mut self) -> Result<()> {
        self.broker_close.store(true, Ordering::SeqCst);
        if let Some(b) = self.broker.take() {
            let _ = b.join();
        }
        println!("BROKER_DOWN");
        Ok(())
    }

    pub async fn seed_flow(&self) -> Result<()> {
        for link in self.links.clone() {
            self.inject_frame(link.rid, 0x55, 64).await?;
        }
        Ok(())
    }

    pub async fn inject_frame(&self, rid: u64, load: u8, size: usize) -> Result<bool> {
        self.inject_frame_with(rid, 0x55, load, size).await
    }

    pub async fn inject_frame_with(
        &self,
        rid: u64,
        mark: u8,
        load: u8,
        size: usize,
    ) -> Result<bool> {
        let plane = self.plane().await?;
        let vip = self
            .links
            .iter()
            .find(|p| p.rid == rid)
            .map(|p| p.vip)
            .ok_or_else(|| anyhow::anyhow!("peer {rid} is not in the arrangement"))?;
        let frame = marked_frame(mark, self.vip_hub, vip, size, epoch_micros());
        let _ = load;
        let ok = plane.from_local(&frame) == 1;
        if ok {
            let body_bytes = if frame.len() > MARK_OFFSET + 8 {
                &frame[MARK_OFFSET + 8..]
            } else {
                &frame[..]
            };
            if let Ok(mut g) = self.hash_hub.lock() {
                let state = g.entry(rid).or_insert(0);
                *state = fnv1a(*state, body_bytes);
            }
        }
        Ok(ok)
    }

    pub async fn inject_group(&self, size: usize) -> Result<usize> {
        let plane = self.plane().await?;
        let frame = group_frame(0x5b, self.vip_hub, size);
        let n = plane.from_local(&frame);
        if n > 0 {
            let body_bytes = if frame.len() > MARK_OFFSET + 8 {
                &frame[MARK_OFFSET + 8..]
            } else {
                &frame[..]
            };
            if let Ok(mut g) = self.hash_hub.lock() {
                for link in &self.links {
                    let state = g.entry(link.rid).or_insert(0);
                    *state = fnv1a(*state, body_bytes);
                }
            }
        }
        Ok(n)
    }

    pub fn hub_hash_of(&self, rid: u64) -> u64 {
        self.hash_hub
            .lock()
            .ok()
            .and_then(|g| g.get(&rid).copied())
            .unwrap_or(0)
    }

    pub fn outage(&self, rid: u64) -> Arc<AtomicBool> {
        self.drops.get(&rid).cloned().expect("peer drop exists")
    }

    pub fn drain_samples(&self, rid: u64) -> Vec<u64> {
        self.samples
            .get(&rid)
            .and_then(|a| a.lock().ok().map(|mut g| std::mem::take(&mut *g)))
            .unwrap_or_default()
    }

    pub fn snapshot_of(&self, rid: u64) -> (u64, u64, u64, u64) {
        self.snapshots
            .get(&rid)
            .map(|r| {
                (
                    r.frames.load(Ordering::Relaxed),
                    r.bytes.load(Ordering::Relaxed),
                    r.hash.load(Ordering::Relaxed),
                    r.enqueue_failed.load(Ordering::Relaxed),
                )
            })
            .unwrap_or((0, 0, 0, 0))
    }

    pub async fn shutdown(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(d) = self.close_drain2.take() {
            d.store(true, Ordering::SeqCst);
        }
        for t in self.tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(6), t).await;
        }
        for (_rid, ends) in self.relay_ends.drain(..) {
            if let Ok(mut g) = ends.lock() {
                drop(g.take());
            }
        }
        self.daemon.stop().await.expect("stop the daemon");
        self.broker_close.store(true, Ordering::SeqCst);
        if let Some(b) = self.broker.take() {
            let _ = b.join();
        }
        let _ = std::fs::remove_file(device(&self.dir, "ipc"));
    }
}

impl Drop for Arrangement {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        for (_rid, ends) in &self.relay_ends {
            if let Ok(mut g) = ends.lock() {
                drop(g.take());
            }
        }
        self.broker_close.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_file(device(&self.dir, "ipc"));
    }
}
