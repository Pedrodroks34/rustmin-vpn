use anyhow::{Context, Result};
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
    ClientOp, NewConnection, ServerOp, TcpCandidates, UdpCandidates,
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
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

static DIR: std::sync::LazyLock<String> =
    std::sync::LazyLock::new(|| format!("target/test-output/mixed-{}", uuid::Uuid::new_v4()));

const RID_HUB: u64 = 960_001;
const RID_TCP: u64 = 960_002;
const RID_ENET: u64 = 960_003;
const RID_RELAY: u64 = 960_004;

const CREDENTIAL: &[u8] = b"test-credential-mixed";
const PEER_SECRET: &[u8] = b"broker-secret-op11-mixed";
const NONCE_UDP: u16 = 0x33cc;

const CID_TCP: u64 = 0x7068_3332_7463_7031;
const CID_ENET: u64 = 0x7068_3332_656e_6574;
const CID_RELAY: u64 = 0x7068_3332_7265_6c61;
const OFFER_SID: u32 = 0x3232;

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
enum Mode {
    Tcp,
    Enet,
    Relay,
}

fn now(name: &str) -> String {
    format!("{}/{name}", DIR.as_str())
}

fn peer_in_roster(rid: u64, vip: [u8; 4]) -> rustmin_vpn::protocol::control::PeerInfo {
    rustmin_vpn::protocol::control::PeerInfo {
        rid,
        name: format!("peer-{rid}"),
        vip: Some(vip),
        server: Some([127, 0, 0, 1]),
        presence: Some(1),
    }
}

fn wait_for_file(name: &str, deadline: Duration) -> Result<String> {
    let finish = Instant::now() + deadline;
    loop {
        match std::fs::read_to_string(now(name)) {
            // The writer creates the file before it fills it. Only the signals `ready` are empty on purpose.
            Ok(t) if t.trim().is_empty() && !name.contains("ready") => {}
            Ok(t) => return Ok(t.trim().to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(anyhow::anyhow!("{name}: {e}")),
        }
        if Instant::now() > finish {
            anyhow::bail!("{name} did not appear within {deadline:?}");
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn read_address(name: &str) -> Result<std::net::SocketAddr> {
    let t = wait_for_file(name, Duration::from_secs(20))?;
    t.parse()
        .map_err(|e| anyhow::anyhow!("invalid address for {name} ({t}): {e}"))
}

fn msg_login_complete(server_id: u32) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::LoginComplete as u32)
        .unwrap();
    enc.int64(TAG_RID, RID_HUB).unwrap();
    enc.int32(TAG_SERVER_ID, server_id).unwrap();
    enc.into_inner()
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

#[derive(Clone)]
struct BrokerAddresses {
    tcp: std::net::SocketAddr,
    udp: std::net::SocketAddr,
    relay: std::net::SocketAddr,
}

fn run_broker(
    addresses: BrokerAddresses,
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
    ticket: Vec<u8>,
    close: Arc<AtomicBool>,
) -> Result<std::thread::JoinHandle<()>> {
    let listener = TcpListener::bind("127.0.0.1:17301").map_err(|e| {
        anyhow::anyhow!("control port 17301 unavailable (another proof running?): {e}")
    })?;
    listener.set_nonblocking(true).ok();
    std::fs::write(now("broker"), listener.local_addr()?.to_string())?;
    Ok(std::thread::spawn(move || loop {
        if close.load(Ordering::SeqCst) {
            return;
        }
        match listener.accept() {
            Ok((stream, _origin)) => {
                stream.set_nonblocking(false).ok();
                let addresses = addresses.clone();
                let ticket = ticket.clone();
                let rsa = rsa.clone();
                std::thread::spawn(move || {
                    let private_key = PrivateKey::from_rsa(rsa);
                    if let Err(e) = broker_session(stream, &private_key, &addresses, &ticket) {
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
    addresses: &BrokerAddresses,
    ticket: &[u8],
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
    let (rid, cid, mode) = match request {
        RID_TCP => (RID_TCP, CID_TCP, Mode::Tcp),
        RID_ENET => (RID_ENET, CID_ENET, Mode::Enet),
        RID_RELAY => (RID_RELAY, CID_RELAY, Mode::Relay),
        another => anyhow::bail!("login of an unknown rid: {another}"),
    };
    session.send(&msg_login_complete(OFFER_SID))?;
    let offer = NewConnection {
        cid,
        rid,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    session.send(&offer.as_bytes())?;
    println!("BROKER_OFFER rid={rid} cid={cid:x} mode={mode:?}");

    let mut op6_sent = false;
    let mut op29_sent = false;
    let mut op23_sent = false;
    let _ = clock.set_read_timeout(Some(Duration::from_millis(200)));
    while let Ok(msg) = session.receive() {
        match client_opcode(&msg) {
            Some(op) if op == ClientOp::TcpCandidates as u32 => {
                if !op6_sent {
                    let candidate_list = if mode == Mode::Tcp {
                        vec![addresses.tcp]
                    } else {
                        Vec::new()
                    };
                    let response = TcpCandidates {
                        cid,
                        candidates: candidate_list,
                    };
                    session.send(&response.as_bytes())?;
                    op6_sent = true;
                    println!("BROKER_OP6 rid={rid} candidates={:?}", response.candidates);
                }
            }
            Some(op) if op == ClientOp::UdpCandidates as u32 => {
                if !op29_sent && mode == Mode::Enet {
                    let response = UdpCandidates {
                        cid,
                        candidates: vec![addresses.udp],
                        nonce: Some(NONCE_UDP),
                    };
                    session.send(&response.as_bytes())?;
                    op29_sent = true;
                    println!("BROKER_OP29 rid={rid} candidate={}", addresses.udp);
                }
            }
            Some(op) if op == ClientOp::RelayRequest as u32 => {
                if !op23_sent && mode == Mode::Relay {
                    session.send(&relay_offer_msg(cid, addresses.relay, ticket))?;
                    op23_sent = true;
                    println!("BROKER_OP23 rid={rid} relay={}", addresses.relay);
                }
            }
            Some(op) if op == ClientOp::MappedEndpoint as u32 => {
                println!("BROKER_OP3_IGNORED rid={rid}");
            }
            _ => {}
        }
    }
    println!("BROKER_SESSION_END rid={rid}");
    Ok(())
}

async fn tcp_acceptor(
    port: u16,
    vip_hub: [u8; 4],
    own_vip: [u8; 4],
    stop: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}")).await?;
    let (stream, origin_addr) = loop {
        tokio::select! {
            accepts = listener.accept() => break accepts?,
            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                if shutdown.load(Ordering::SeqCst) || stop.load(Ordering::SeqCst) {
                    println!("ACCEPTOR_TCP_CLOSED_WITHOUT_CONNECTION");
                    return Ok(());
                }
            }
        }
    };
    println!("ACCEPTOR_TCP_CONNECTION {origin_addr}");
    let mut buf = [0u8; PREAMBLE_SIZE];
    let mut stream = stream;
    tokio::time::timeout(Duration::from_secs(30), stream.read_exact(&mut buf))
        .await
        .map_err(|_| anyhow::anyhow!("preamble did not arrive"))??;
    assert!(
        preamble_is_valid(&buf, RID_HUB, CID_TCP),
        "the preamble must satisfy the §4.6 conditions"
    );
    stream.write_all(&preamble_response(&buf)).await?;
    stream.flush().await?;
    let std = stream.into_std()?;
    let (r, w) = rustmin_vpn::peer::link::split_tcp(std)?;
    let args = PeerLinkParams {
        own_rid: RID_TCP,
        peer_rid: RID_HUB,
        own_vip,
        peer_vip: vip_hub,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let mut link = PeerLink::accept(r, w, args)
        .await
        .map_err(|e| anyhow::anyhow!("accept: {e}"))?;
    println!("ACCEPTOR_TCP_SH_OK");

    while !shutdown.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
        match tokio::time::timeout(Duration::from_millis(100), link.receive_frame()).await {
            Ok(Some(frame)) => {
                println!("ACCEPTOR_TCP_FRAME {} bytes", frame.len());
                let echo_frame = invert_frame(&frame);
                if !link.enqueue(echo_frame) {
                    break;
                }
                println!("ACCEPTOR_TCP_ECHO_OK");
            }
            Ok(None) => {
                println!("ACCEPTOR_TCP_PEER_CLOSED");
                break;
            }
            Err(_) => continue,
        }
    }
    println!("ACCEPTOR_TCP_END stop={}", stop.load(Ordering::SeqCst));
    drop(link);
    Ok(())
}

async fn enet_acceptor(
    address: std::net::SocketAddr,
    vip_hub: [u8; 4],
    own_vip: [u8; 4],
    stop: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
) -> Result<()> {
    let channel = udp_direct_accept(address, 0, 0, 0, NONCE_UDP)
        .await
        .map_err(|e| anyhow::anyhow!("udp_direct_accept: {e}"))?;
    println!("ACCEPTOR_ENET_OK");
    let (l, w) = EnetAdapter::new(channel).split();
    let args = PeerLinkParams {
        own_rid: RID_ENET,
        peer_rid: RID_HUB,
        own_vip,
        peer_vip: vip_hub,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let mut link = PeerLink::accept(l, w, args)
        .await
        .map_err(|e| anyhow::anyhow!("accept enet: {e}"))?;
    println!("ACCEPTOR_ENET_SH_OK");

    while !shutdown.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
        match tokio::time::timeout(Duration::from_millis(100), link.receive_frame()).await {
            Ok(Some(frame)) => {
                println!("ACCEPTOR_ENET_FRAME {} bytes", frame.len());
                let echo_frame = invert_frame(&frame);
                if !link.enqueue(echo_frame) {
                    break;
                }
                println!("ACCEPTOR_ENET_ECHO_OK");
            }
            Ok(None) => {
                println!("ACCEPTOR_ENET_PEER_CLOSED");
                break;
            }
            Err(_) => continue,
        }
    }
    println!("ACCEPTOR_ENET_END stop={}", stop.load(Ordering::SeqCst));
    drop(link);
    Ok(())
}

async fn relay_acceptor(
    address: std::net::SocketAddr,
    ticket: Vec<u8>,
    vip_hub: [u8; 4],
    own_vip: [u8; 4],
    stop: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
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
        "ACCEPTOR_RELAY_PAIRED {:?}",
        String::from_utf8_lossy(&response)
    );

    let std = stream.into_std()?;
    let (r, w) = rustmin_vpn::peer::link::split_tcp(std)?;
    let args = PeerLinkParams {
        own_rid: RID_RELAY,
        peer_rid: RID_HUB,
        own_vip,
        peer_vip: vip_hub,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).unwrap(),
    };
    let mut link = PeerLink::accept(r, w, args)
        .await
        .map_err(|e| anyhow::anyhow!("accept over the relay: {e}"))?;
    println!("ACCEPTOR_RELAY_SH_OK");

    while !shutdown.load(Ordering::SeqCst) && !stop.load(Ordering::SeqCst) {
        match tokio::time::timeout(Duration::from_millis(100), link.receive_frame()).await {
            Ok(Some(frame_bytes)) => {
                println!("ACCEPTOR_RELAY_FRAME {} bytes", frame_bytes.len());
                let echo_frame = invert_frame(&frame_bytes);
                if !link.enqueue(echo_frame) {
                    break;
                }
                println!("ACCEPTOR_RELAY_ECHO_OK");
            }
            Ok(None) => {
                println!("ACCEPTOR_RELAY_PEER_CLOSED");
                break;
            }
            Err(_) => continue,
        }
    }
    println!("ACCEPTOR_RELAY_END stop={}", stop.load(Ordering::SeqCst));
    drop(link);
    Ok(())
}

type RelayEnds = Arc<std::sync::Mutex<Option<(TcpStream, TcpStream)>>>;

fn run_relay(device: &str, ticket: &[u8], ends: RelayEnds) -> Result<()> {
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

fn read_framed(s: &mut TcpStream) -> Result<Vec<u8>> {
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    let n = u32::from_be_bytes(head) as usize;
    let mut body_bytes = vec![0u8; n];
    s.read_exact(&mut body_bytes)?;
    Ok(body_bytes)
}

fn large_frame(load: u8, vip_hub: [u8; 4], destination_vip: [u8; 4]) -> Vec<u8> {
    let mut frame_bytes = frame(load, vip_hub, destination_vip);
    frame_bytes.resize(1400, load);
    let total = (frame_bytes.len() - 14) as u16;
    frame_bytes[16..18].copy_from_slice(&total.to_be_bytes());
    frame_bytes[24..26].fill(0);
    let ck = rustmin_vpn::ethernet::checksum(&frame_bytes[14..34]);
    frame_bytes[24..26].copy_from_slice(&ck.to_be_bytes());
    frame_bytes
}

fn invert_frame(frame: &[u8]) -> Vec<u8> {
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

fn frame(load: u8, vip_hub: [u8; 4], destination_vip: [u8; 4]) -> Vec<u8> {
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

async fn plane_peers(client_conn: &mut IpcClient) -> Result<Vec<PeerLinkSnapshot>> {
    match client_conn
        .send_command(&IpcCommand::DataPlaneStatus)
        .await?
    {
        IpcResponse::DataPlaneStatus { links, .. } => Ok(links),
        other_value => anyhow::bail!("EstadoPlano returned {other_value:?}"),
    }
}

async fn wait_for_peer(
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

async fn wait_for_peers(client_conn: &mut IpcClient, n: usize, deadline: Duration) -> Result<()> {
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

async fn wait_for_flow(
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

async fn drops(client_conn: &mut IpcClient, rid: u64) -> Result<u64> {
    for p in plane_peers(client_conn).await? {
        if p.rid == rid {
            return Ok(p.drops);
        }
    }
    anyhow::bail!("peer {rid} is not in the plane")
}

fn vips_do_daemon(base: [u8; 4]) -> ([u8; 4], [u8; 4], [u8; 4]) {
    let mut a = base;
    a[3] = a[3].wrapping_add(1);
    let mut b = base;
    b[3] = b[3].wrapping_add(2);
    let mut c = base;
    c[3] = c[3].wrapping_add(3);
    (a, b, c)
}

async fn measure_background(
    client_conn: &mut IpcClient,
    rids: &[u64],
) -> Result<Vec<(u64, u64, u64)>> {
    let a = plane_peers(client_conn).await?;
    let before: HashMap<u64, (u64, u64)> = a
        .iter()
        .filter(|p| rids.contains(&p.rid))
        .map(|p| (p.rid, (p.tx_bytes, p.rx_bytes)))
        .collect();
    tokio::time::sleep(Duration::from_secs(2)).await;
    let b = plane_peers(client_conn).await?;
    let mut outbound = Vec::new();
    for p in b {
        if !rids.contains(&p.rid) {
            continue;
        }
        let (tx0, rx0) = before.get(&p.rid).copied().unwrap_or((0, 0));
        outbound.push((
            p.rid,
            p.tx_bytes.saturating_sub(tx0),
            p.rx_bytes.saturating_sub(rx0),
        ));
    }
    Ok(outbound)
}

async fn plane_measurements(client_conn: &mut IpcClient) -> Result<(u64, u64, u64)> {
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

async fn wait_for_dispatches(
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

#[test]
fn inverted_echo_passes_hub_validation() {
    let vip_hub = [26, 100, 200, 1];
    let peer_vip = [26, 100, 200, 2];
    let frame = large_frame(0xa1, vip_hub, peer_vip);
    let echo_frame = invert_frame(&frame);
    let peer = rustmin_vpn::ethernet::NodeAddr::new(mac_for_vip(peer_vip), peer_vip);
    let hub = rustmin_vpn::ethernet::NodeAddr::new(mac_for_vip(vip_hub), vip_hub);
    assert!(
        rustmin_vpn::datapath::accepts_ingress(&echo_frame, &peer, &hub),
        "the reversed echo must be accepted by the hub: len={} src={} dst={}",
        echo_frame.len(),
        echo_frame[26..30]
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join("."),
        echo_frame[30..34]
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(".")
    );
}

#[tokio::test]
async fn three_transports_coexist_in_one_daemon() -> Result<()> {
    let total_start = Instant::now();
    let dir = PathBuf::from(DIR.as_str());
    std::fs::create_dir_all(&dir)?;
    for name in ["tcp_port", "udp_port", "relay_port", "broker", "ipc"] {
        let _ = std::fs::remove_file(now(name));
    }

    let listener_tcp = TcpListener::bind("127.0.0.1:0")?;
    let tcp_port = listener_tcp.local_addr()?.port();
    drop(listener_tcp);
    let udp_probe = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let udp_port = udp_probe.local_addr()?.port();
    drop(udp_probe);
    std::fs::write(now("tcp_port"), tcp_port.to_string())?;
    std::fs::write(now("udp_port"), udp_port.to_string())?;

    let ticket = vec![0x5cu8; TICKET_LEN];
    let relay_ends: RelayEnds = Arc::new(std::sync::Mutex::new(None));
    run_relay(&now("relay_port"), &ticket, Arc::clone(&relay_ends))?;
    let addresses = BrokerAddresses {
        tcp: format!("127.0.0.1:{tcp_port}").parse()?,
        udp: format!("127.0.0.1:{udp_port}").parse()?,
        relay: read_address("relay_port")?,
    };

    let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow::anyhow!("rsa: {e}"))?;
    let close_broker = Arc::new(AtomicBool::new(false));
    let acceptor_addresses = addresses.clone();
    let module = rsa.n().to_vec();
    let broker = run_broker(
        addresses,
        rsa.clone(),
        ticket.clone(),
        Arc::clone(&close_broker),
    )?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let stop_tcp = Arc::new(AtomicBool::new(false));
    let stop_enet = Arc::new(AtomicBool::new(false));
    let stop_relay = Arc::new(AtomicBool::new(false));

    let socket = PathBuf::from(now("ipc"));
    let mut config = Config::default();
    config.interface.mock_mode = true;
    let mut daemon = Daemon::new(config);
    daemon = daemon.with_ipc_socket(socket.clone());
    *daemon.context().own_rid.lock().await = RID_HUB;
    // The peers share no network here, so the test names them itself.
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
        other_value => panic!("SwitchPower returned {other_value:?}"),
    }

    let ctx = daemon.context();
    let vip_hub = ctx
        .virtual_ip
        .lock()
        .await
        .ok_or_else(|| anyhow::anyhow!("the daemon did not receive a tunnel VIP"))?
        .octets();
    let (vip_tcp, vip_enet, vip_relay) = vips_do_daemon(vip_hub);
    println!("DAEMON_VIP hub={vip_hub:?} tcp={vip_tcp:?} enet={vip_enet:?} relay={vip_relay:?}");
    assert_eq!(
        *ctx.own_rid.lock().await,
        RID_HUB,
        "the plane must have been created with the own rid"
    );
    {
        let mut roster = ctx.roster.lock().await;
        for (rid, vip) in [
            (RID_TCP, vip_tcp),
            (RID_ENET, vip_enet),
            (RID_RELAY, vip_relay),
        ] {
            roster.insert(rid, peer_in_roster(rid, vip));
        }
    }

    let t_tcp = {
        let stop = Arc::clone(&stop_tcp);
        let shutdown = Arc::clone(&shutdown);
        tokio::spawn(async move { tcp_acceptor(tcp_port, vip_hub, vip_tcp, stop, shutdown).await })
    };
    let t_enet = {
        let stop = Arc::clone(&stop_enet);
        let shutdown = Arc::clone(&shutdown);
        let address = acceptor_addresses.udp;
        tokio::spawn(async move { enet_acceptor(address, vip_hub, vip_enet, stop, shutdown).await })
    };
    let t_relay = {
        let stop = Arc::clone(&stop_relay);
        let shutdown = Arc::clone(&shutdown);
        let address = acceptor_addresses.relay;
        let ticket = ticket.clone();
        tokio::spawn(async move {
            relay_acceptor(address, ticket, vip_hub, vip_relay, stop, shutdown).await
        })
    };

    let plane = ctx
        .plane
        .lock()
        .await
        .clone()
        .ok_or_else(|| anyhow::anyhow!("the daemon data plane did not come up"))?;
    let orch = Arc::clone(&ctx.orchestrator);
    let module = module.clone();

    let targets = [
        DialTarget {
            rid: RID_TCP,
            vip: vip_tcp,
            server: [127, 0, 0, 1],
            port: rustmin_vpn::orchestration::CONTROL_PORT,
            own_rid: RID_HUB,
            name: "peer-tcp".to_string(),
            credential: CREDENTIAL.to_vec(),
            server_key_modulus: module.clone(),
            relay_only: false,
            prefer_direct: false,
            is_acceptor: false,
        },
        DialTarget {
            rid: RID_ENET,
            vip: vip_enet,
            server: [127, 0, 0, 1],
            port: rustmin_vpn::orchestration::CONTROL_PORT,
            own_rid: RID_HUB,
            name: "peer-enet".to_string(),
            credential: CREDENTIAL.to_vec(),
            server_key_modulus: module.clone(),
            relay_only: false,
            prefer_direct: false,
            is_acceptor: false,
        },
        DialTarget {
            rid: RID_RELAY,
            vip: vip_relay,
            server: [127, 0, 0, 1],
            port: rustmin_vpn::orchestration::CONTROL_PORT,
            own_rid: RID_HUB,
            name: "peer-relay".to_string(),
            credential: CREDENTIAL.to_vec(),
            server_key_modulus: module,
            relay_only: false,
            prefer_direct: false,
            is_acceptor: false,
        },
    ];

    let negotiation_start = Instant::now();
    let mut per_rid: HashMap<u64, String> = HashMap::new();
    let (r1, r2, r3) = tokio::join!(
        orch.connect_with_timings(&plane, targets[0].clone(), RaceTimings::for_tests()),
        async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            orch.connect_with_timings(&plane, targets[1].clone(), RaceTimings::for_tests())
                .await
        },
        async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            orch.connect_with_timings(&plane, targets[2].clone(), RaceTimings::for_tests())
                .await
        }
    );
    println!(
        "CONCURRENT_NEGOTIATION {:.2}s",
        negotiation_start.elapsed().as_secs_f32()
    );
    for (rid, result) in [(RID_TCP, r1), (RID_ENET, r2), (RID_RELAY, r3)] {
        match result {
            Ok((rid_reg, transport)) => {
                assert_eq!(
                    rid_reg, rid,
                    "the registered peer must be the requested rid"
                );
                println!("DAEMON_PEER rid={rid} transport={transport}");
                per_rid.insert(rid, transport.to_string());
            }
            Err(e) => anyhow::bail!("peer {rid} failed: {e}"),
        }
    }
    println!("TRANSPORTS {per_rid:?}");
    assert_eq!(
        per_rid.get(&RID_TCP).map(String::as_str),
        Some("tcp"),
        "the TCP peer should have won the direct path"
    );
    assert_eq!(
        per_rid.get(&RID_ENET).map(String::as_str),
        Some("enet"),
        "the ENET peer should have won the UDP/ENET path"
    );
    assert_eq!(
        per_rid.get(&RID_RELAY).map(String::as_str),
        Some("relay"),
        "the relay peer had to win the relay"
    );

    wait_for_peers(&mut control, 3, Duration::from_secs(20)).await?;
    let links = plane_peers(&mut control).await?;
    for (rid, vip) in [
        (RID_TCP, vip_tcp),
        (RID_ENET, vip_enet),
        (RID_RELAY, vip_relay),
    ] {
        let link = wait_for_peer(&mut control, rid, Duration::from_secs(5)).await?;
        assert_eq!(
            link.vip, vip,
            "the VIP of peer {rid} is the one of the roster"
        );
        assert_eq!(
            link.peer_mac,
            mac_for_vip(vip),
            "the MAC of peer {rid} is the one of the VIP announced in the handshake"
        );
        assert!(!link.dead, "peer {rid} must be alive");
        let _ = links;
    }
    println!("THREE_PEERS_IN_ONE_PLANE {}", links.len());
    let response = control.send_command(&IpcCommand::PresenceSnapshot).await?;
    let snapshot = serde_json::to_value(response)?;
    let observed = snapshot["PresenceSnapshot"]["peers"]
        .as_array()
        .context("peers missing from the IPC snapshot")?;
    for (rid, route) in [(RID_TCP, "TCP"), (RID_ENET, "ENET"), (RID_RELAY, "relay")] {
        let link = observed
            .iter()
            .find(|link| link["rid"] == rid)
            .with_context(|| format!("peer {rid} is missing in the IPC snapshot"))?;
        assert_eq!(link["channel"], "authenticated");
        assert_eq!(link["route"], route);
    }
    println!("AUTHENTICATED_ROUTES {snapshot}");

    for vip in [vip_tcp, vip_enet, vip_relay] {
        assert_eq!(plane.from_local(&frame(0x55, vip_hub, vip)), 1);
    }
    let (tx_tcp, rx_tcp) = wait_for_flow(&mut control, RID_TCP, Duration::from_secs(30)).await?;
    let (tx_enet, rx_enet) = wait_for_flow(&mut control, RID_ENET, Duration::from_secs(30)).await?;
    let (tx_relay, rx_relay) =
        wait_for_flow(&mut control, RID_RELAY, Duration::from_secs(30)).await?;
    println!(
        "FLOW tcp=({tx_tcp},{rx_tcp}) enet=({tx_enet},{rx_enet}) relay=({tx_relay},{rx_relay})"
    );
    let response = control.send_command(&IpcCommand::PresenceSnapshot).await?;
    let snapshot = serde_json::to_value(response)?;
    let observed = snapshot["PresenceSnapshot"]["peers"]
        .as_array()
        .context("peers missing from the snapshot after the echoes")?;
    for rid in [RID_TCP, RID_ENET, RID_RELAY] {
        let link = observed
            .iter()
            .find(|link| link["rid"] == rid)
            .with_context(|| format!("peer {rid} missing after the echoes"))?;
        assert!(link["traffic"]["rx_bytes"].as_u64().is_some_and(|n| n > 0));
        assert!(link["traffic"]["tx_bytes"].as_u64().is_some_and(|n| n > 0));
    }
    println!("COUNTERS_AFTER_ECHOES {snapshot}");
    for rid in [RID_TCP, RID_ENET, RID_RELAY] {
        assert_eq!(
            drops(&mut control, rid).await?,
            0,
            "peer {rid} should not drop any frame"
        );
    }

    let cases = [
        (0xa1u8, vip_tcp, RID_TCP),
        (0xb2u8, vip_enet, RID_ENET),
        (0xc3u8, vip_relay, RID_RELAY),
    ];
    let all = [RID_TCP, RID_ENET, RID_RELAY];
    println!(
        "BACKGROUND {:?}",
        measure_background(&mut control, &all).await?
    );
    let plane = daemon.context().plane.lock().await.clone().unwrap();
    for (mark, vip, owner) in cases {
        let (dispatched_before, invalid_before, discarded_before) =
            plane_measurements(&mut control).await?;
        let before: HashMap<u64, (u64, u64)> = plane_peers(&mut control)
            .await?
            .into_iter()
            .filter(|p| all.contains(&p.rid))
            .map(|p| (p.rid, (p.tx_bytes, p.rx_bytes)))
            .collect();

        let frame_bytes = frame(mark, vip_hub, vip);
        let delivered = plane.from_local(&frame_bytes);
        assert_eq!(
            delivered, 1,
            "the frame for {vip:?} must go to exactly one peer"
        );

        wait_for_dispatches(&mut control, dispatched_before, 1, Duration::from_secs(10)).await?;
        let (dispatched_after, invalid_after, discarded_after) =
            plane_measurements(&mut control).await?;
        assert_eq!(
            dispatched_after - dispatched_before,
            1,
            "the plane dispatched exactly one frame"
        );
        assert_eq!(invalid_after, invalid_before, "no invalid frame on ingress");
        assert_eq!(
            discarded_after, discarded_before,
            "no frame dropped for a full peer"
        );

        let (tx0, _rx0) = before.get(&owner).copied().unwrap_or((0, 0));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let after: HashMap<u64, (u64, u64)> = plane_peers(&mut control)
            .await?
            .into_iter()
            .filter(|p| all.contains(&p.rid))
            .map(|p| (p.rid, (p.tx_bytes, p.rx_bytes)))
            .collect();
        let (tx1, _rx1) = after.get(&owner).copied().unwrap_or((0, 0));
        assert!(
            tx1 > tx0,
            "the owner of {vip:?} sent at least one frame: tx={tx1} base={tx0}"
        );

        let _ = all;
        println!(
            "ISOLATION_CASE vip={vip:?} owner={owner} frame={} bytes tx_owner={}",
            frame_bytes.len(),
            tx1.saturating_sub(tx0)
        );
    }
    println!("ISOLATION_OK");

    let frame_bytes = frame(0xd4, vip_hub, vip_enet);
    let before = plane.view(RID_ENET).expect("ENET registered");
    assert_eq!(plane.from_local(&frame_bytes), 1);
    let (tx, rx) = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let p = plane.view(RID_ENET).expect("ENET registered");
            let tx = p.tx_bytes - before.tx_bytes;
            let rx = p.rx_bytes - before.rx_bytes;
            if tx >= frame_bytes.len() as u64 && rx >= frame_bytes.len() as u64 {
                break (tx, rx);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    println!("INTEGRITY_OK len={} tx={tx} rx={rx}", frame_bytes.len());

    stop_tcp.store(true, Ordering::SeqCst);
    let finish = Instant::now() + Duration::from_secs(10);
    loop {
        let links = plane_peers(&mut control).await?;
        if !links.iter().any(|p| p.rid == RID_TCP && !p.dead) {
            break;
        }
        if Instant::now() > finish {
            anyhow::bail!("the TCP peer stays active after the drop");
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let alive_count: Vec<u64> = plane_peers(&mut control)
        .await?
        .into_iter()
        .filter(|p| !p.dead)
        .map(|p| p.rid)
        .collect();
    println!("AFTER_LOSS_TCP alive={alive_count:?}");
    let response = control.send_command(&IpcCommand::PresenceSnapshot).await?;
    let snapshot = serde_json::to_value(response)?;
    let observed = snapshot["PresenceSnapshot"]["peers"]
        .as_array()
        .context("peers missing from the snapshot after the drop")?;
    if let Some(tcp) = observed.iter().find(|link| link["rid"] == RID_TCP) {
        assert_ne!(tcp["channel"], "authenticated");
        assert!(tcp["route"].is_null());
        assert!(tcp["traffic"].is_null());
    }
    for (rid, route) in [(RID_ENET, "ENET"), (RID_RELAY, "relay")] {
        let link = observed
            .iter()
            .find(|link| link["rid"] == rid)
            .with_context(|| format!("peer {rid} missing after the drop"))?;
        assert_eq!(link["channel"], "authenticated");
        assert_eq!(link["route"], route);
    }
    println!("AFTER_LOSS_TCP {snapshot}");

    assert!(
        alive_count.contains(&RID_ENET),
        "the ENET peer survived the TCP one"
    );
    assert!(
        alive_count.contains(&RID_RELAY),
        "the relay peer survived the TCP one"
    );
    for (mark, vip, owner) in [(0xe5u8, vip_enet, RID_ENET), (0xf6u8, vip_relay, RID_RELAY)] {
        let before = plane_peers(&mut control)
            .await?
            .into_iter()
            .find(|p| p.rid == owner)
            .map(|p| p.tx_bytes)
            .unwrap_or(0);
        let frame_bytes = frame(mark, vip_hub, vip);
        let plane = daemon.context().plane.lock().await.clone().unwrap();
        assert_eq!(
            plane.from_local(&frame_bytes),
            1,
            "survivor {owner} still receives"
        );
        tokio::time::sleep(Duration::from_millis(400)).await;
        let after = plane_peers(&mut control)
            .await?
            .into_iter()
            .find(|p| p.rid == owner)
            .map(|p| p.tx_bytes)
            .unwrap_or(0);
        assert!(after > before, "survivor {owner} sent after the drop");
    }
    println!("ISOLATION_AFTER_LOSS_OK");

    shutdown.store(true, Ordering::SeqCst);
    let _ = tokio::time::timeout(Duration::from_secs(6), t_tcp).await;
    let _ = tokio::time::timeout(Duration::from_secs(6), t_enet).await;
    let _ = tokio::time::timeout(Duration::from_secs(6), t_relay).await;
    if let Ok(mut g) = relay_ends.lock() {
        drop(g.take());
    }
    drop(control);
    daemon.stop().await.expect("stop the daemon");
    close_broker.store(true, Ordering::SeqCst);
    let _ = broker.join();
    let _ = std::fs::remove_file(now("ipc"));

    println!(
        "MIXED_OK transports={} peers=3 in {:.1}s",
        per_rid.len(),
        total_start.elapsed().as_secs_f32()
    );
    Ok(())
}
