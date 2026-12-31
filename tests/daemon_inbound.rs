use anyhow::{anyhow, bail, ensure, Result};
use rustmin_vpn::config::Config;
use rustmin_vpn::daemon::ipc::{Channel, IpcClient, IpcCommand, IpcHandler, IpcResponse};
use rustmin_vpn::daemon::{Daemon, DaemonContext};
use rustmin_vpn::datapath::PeerLinkSnapshot;
use rustmin_vpn::ethernet::mac_for_vip;
use rustmin_vpn::peer::direct_udp::{
    Punch, PunchRole, UdpAttempt, PUNCH_ACK, PUNCH_CHOSEN, PUNCH_PROBE, PUNCH_SIZE,
};
use rustmin_vpn::peer::link::{PeerLink, PeerLinkParams};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::protocol::control::{
    ClientOp, NewConnection, ServerOp, TcpCandidates, UdpCandidates, TAG_SERVER_TEXT,
};
use rustmin_vpn::protocol::tlv::{TlvEncoder, TlvMessage, TlvTag};
use rustmin_vpn::session::secure_session::{
    accept_server, Authenticator, PrivateKey, SecureSession, ShCredential, ShServer,
};
use rustmin_vpn::transport::{enet_adapter::EnetAdapter, ChannelConfig};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

const RID_ME: u64 = 5_860_001;
const PEER_RID: u64 = 5_860_002;
const RID_A: u64 = 5_860_003;
const RID_B: u64 = 5_860_004;
const VIP_A: [u8; 4] = [26, 96, 0, 3];
const VIP_B: [u8; 4] = [26, 96, 0, 4];
const VIP_ME: [u8; 4] = [26, 96, 0, 1];
const PEER_VIP: [u8; 4] = [26, 96, 0, 2];
const MY_CREDENTIAL: &[u8] = b"test-credential-daemon";
const PEER_SECRET: &[u8] = b"broker-secret-op11-daemon";
const OFFER_CID: u64 = 0x6633_3664_6165_6d01;
const WRONG_CID: u64 = 0x6633_3664_6165_6dff;
const NETWORK: &str = "network-daemon";
const NETWORK_PASSWORD: &str = "password-daemon";
const NID: [u8; 16] = [
    0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45,
];
const COMPANION: [u8; 16] = [0x5c; 16];
const SERVER_ID: u32 = 0x3636;
const BROKER_PORT: u16 = 17301;

const CLIENT_DIRECTION: TlvTag = TlvTag(0x0100_031f);
const SERVER_DIRECTION: TlvTag = TlvTag(0x0100_0320);
const TAG_RID: TlvTag = TlvTag(0x0200_01e1);
const TAG_SERVER_ID: TlvTag = TlvTag(0x0100_025b);
const TAG_NID: TlvTag = TlvTag(0x0d00_0309);
const TAG_VIP: TlvTag = TlvTag(0x0100_0305);
const TAG_COMPANION: TlvTag = TlvTag(0x0900_0305);
const TAG_NODE_NAME: TlvTag = TlvTag(0x0300_0304);
const TAG_NETWORK_NAME: TlvTag = TlvTag(0x0300_0306);
const TAG_ROLE: TlvTag = TlvTag(0x0100_030a);
const TAG_PRESENCE: TlvTag = TlvTag(0x0100_03a0);
const TAG_SNAPSHOT_CONTAINER: TlvTag = TlvTag(0x0000_1316);
const TAG_NETWORK_CONTAINER: TlvTag = TlvTag(0x0000_1315);
const TAG_PEER_ENTRY: TlvTag = TlvTag(0x0000_1317);
const TAG_CHANGES: TlvTag = TlvTag(0x0000_131f);
const TAG_UPSERT_MEMBER: TlvTag = TlvTag(0x0000_131e);
const TAG_JOIN_REQUEST: TlvTag = TlvTag(0x0000_131c);
const TAG_BLOB_SH: TlvTag = TlvTag(0x0a00_030e);
const TAG_REQUEST_ID: TlvTag = TlvTag(0x0200_0340);
const TAG_SEQUENCE: TlvTag = TlvTag(0x0100_03be);
const TAG_JOIN_STATUS: TlvTag = TlvTag(0x0200_0303);
const TAG_UDP_CANDIDATES: TlvTag = TlvTag(0x0000_127b);
const TAG_CANDIDATE: TlvTag = TlvTag(0x0000_127d);
const TAG_CANDIDATE_IP: TlvTag = TlvTag(0x0300_01c2);
const TAG_CANDIDATE_PORT: TlvTag = TlvTag(0x0100_01c3);
const TAG_CID: TlvTag = TlvTag(0x0200_01c1);
const TAG_NONCE: TlvTag = TlvTag(0x0100_020a);
const TAG_RELAY_OFFER: TlvTag = TlvTag(0x0000_123f);
const TAG_HOST_RELAY: TlvTag = TlvTag(0x0300_01cb);
const TAG_RELAY_PORT: TlvTag = TlvTag(0x0100_01cc);
const TAG_TICKET: TlvTag = TlvTag(0x0900_01ca);

fn split(s: TcpStream) -> (TcpStream, TcpStream) {
    let r = s.try_clone().expect("clone of the reader");
    (r, s)
}

fn client_opcode(plain: &[u8]) -> Option<u32> {
    let msg = TlvMessage::parse(plain).ok()?;
    msg.get_u32(CLIENT_DIRECTION)
}

fn text_of(msg: &TlvMessage, tag: TlvTag) -> Option<String> {
    let bytes = msg.get_buffer(tag)?;
    if bytes.len() < 2 || bytes.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|p| u16::from_be_bytes([p[0], p[1]]))
        .collect();
    let text = String::from_utf16(&units).ok()?;
    Some(text.trim_end_matches('\u{1}').to_string())
}

fn msg_login_complete(server_id: u32) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::LoginComplete as u32)
        .expect("opcode login complete");
    enc.int32(TAG_SERVER_ID, server_id).expect("server id");
    if std::env::var_os("GUI_NAT_ROLE").is_some() {
        enc.open(TlvTag(0x0000_1340)).expect("UES");
        for ip in ["198.51.100.2", "192.0.2.2"] {
            enc.asciiz(TlvTag(0x0e00_036c), ip).expect("host UES");
        }
        enc.close().expect("close UES");
    }
    enc.into_inner()
}

const NETWORK_B: &str = "network-b";
const NID_B: [u8; 16] = [0x42; 16];

fn msg_networks(
    vip: [u8; 4],
    include_peer: bool,
    network: Option<(&str, [u8; 16])>,
    include_b: bool,
) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::Networks as u32)
        .expect("opcode networks");
    enc.open(TAG_SNAPSHOT_CONTAINER).expect("snapshot");
    enc.int32(TAG_VIP, u32::from_be_bytes(vip)).expect("vip");
    enc.buffer(TAG_COMPANION, &COMPANION).expect("companion");
    if let Some((name, nid)) = network {
        enc.open(TAG_NETWORK_CONTAINER).expect("network");
        enc.guid(TAG_NID, &nid).expect("nid");
        enc.text(TAG_NETWORK_NAME, name).expect("network name");
        enc.int32(TAG_ROLE, 1).expect("role");
        enc.close().expect("close network");
    }
    let selective = include_b || std::env::var_os("INBOUND_SEVERAL_NETWORKS").is_some();
    if selective {
        enc.open(TAG_NETWORK_CONTAINER).unwrap();
        enc.guid(TAG_NID, &NID_B).unwrap();
        enc.text(TAG_NETWORK_NAME, NETWORK_B).unwrap();
        enc.int32(TAG_ROLE, 1).unwrap();
        enc.close().unwrap();
    }
    if include_peer {
        enc.open(TAG_PEER_ENTRY).expect("peer no snapshot");
        enc.int64(TAG_RID, PEER_RID).expect("rid");
        enc.int32(TAG_VIP, u32::from_be_bytes(PEER_VIP))
            .expect("vip");
        enc.text(TAG_NODE_NAME, "peer").expect("name");
        enc.close().expect("close peer");
        enc.open(rustmin_vpn::protocol::control::TAG_MEMBERSHIP)
            .expect("membership");
        let main_nid = network.map_or(NID, |(_, nid)| nid);
        enc.guid(TAG_NID, &main_nid).expect("nid");
        enc.int64(TAG_RID, PEER_RID).expect("rid");
        enc.int32(TAG_ROLE, 1).expect("role");
        enc.close().expect("close membership");
        if selective {
            enc.open(rustmin_vpn::protocol::control::TAG_MEMBERSHIP)
                .unwrap();
            enc.guid(TAG_NID, &NID_B).unwrap();
            enc.int64(TAG_RID, PEER_RID).unwrap();
            enc.int32(TAG_ROLE, 1).unwrap();
            enc.close().unwrap();
        }
        for (rid, vip, name, nid) in [
            (RID_A, VIP_A, "peer-exclusive-a", NID),
            (RID_B, VIP_B, "peer-exclusive-b", NID_B),
        ] {
            if !(include_b || main_nid == NID_B && nid == NID_B) {
                continue;
            }
            enc.open(TAG_PEER_ENTRY).unwrap();
            enc.int64(TAG_RID, rid).unwrap();
            enc.int32(TAG_VIP, u32::from_be_bytes(vip)).unwrap();
            enc.text(TAG_NODE_NAME, name).unwrap();
            enc.close().unwrap();
            enc.open(rustmin_vpn::protocol::control::TAG_MEMBERSHIP)
                .unwrap();
            enc.guid(TAG_NID, &nid).unwrap();
            enc.int64(TAG_RID, rid).unwrap();
            enc.int32(TAG_ROLE, 1).unwrap();
            enc.close().unwrap();
        }
    }
    enc.close().expect("close snapshot");
    enc.into_inner()
}

fn msg_roster(presence: Option<u32>) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::NetworksChanges as u32)
        .expect("opcode networks changes");
    enc.open(TAG_CHANGES).expect("changes");
    enc.open(TAG_UPSERT_MEMBER).expect("member upsert");
    enc.guid(TAG_NID, &NID).expect("nid");
    enc.int64(TAG_RID, PEER_RID).expect("rid");
    enc.int32(TAG_VIP, u32::from_be_bytes(PEER_VIP))
        .expect("vip");
    enc.text(TAG_NODE_NAME, "peer").expect("name");
    enc.int32(TAG_ROLE, 1).expect("role");
    enc.text(
        TAG_SERVER_TEXT,
        if std::env::var_os("GUI_NAT_ROLE").is_some() {
            "198.51.100.2"
        } else {
            "127.0.0.1"
        },
    )
    .expect("server");
    if let Some(value) = presence {
        enc.int32(TAG_PRESENCE, value).expect("presence");
    }
    enc.close().expect("close upsert");
    enc.close().expect("close changes");
    enc.into_inner()
}

async fn wait_for_observer(marker_name: &str) -> Result<()> {
    if let Some(dir) = std::env::var_os("GUI_SMOKE_DIR") {
        let path = std::path::PathBuf::from(dir).join(marker_name);
        tokio::time::timeout(Duration::from_secs(10), async {
            while !path.exists() {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .map_err(|_| anyhow!("observer did not release {marker_name}"))?;
    }
    Ok(())
}

fn wait_for_broker_observer(marker_name: &str, close: &AtomicBool) -> Result<()> {
    if let Some(dir) = std::env::var_os("GUI_SMOKE_DIR") {
        let path = std::path::PathBuf::from(dir).join(marker_name);
        let deadline = Instant::now() + Duration::from_secs(20);
        while !path.exists() {
            ensure!(
                !close.load(Ordering::SeqCst) && Instant::now() < deadline,
                "observer did not release {marker_name}"
            );
            std::thread::sleep(Duration::from_millis(25));
        }
    }
    Ok(())
}

fn inbound_step_msg(id: u64, sequence: u32, blob: &[u8]) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::JoinStep as u32)
        .expect("join step opcode");
    enc.open(TAG_JOIN_REQUEST).expect("container");
    enc.int64(TAG_REQUEST_ID, id).expect("request id");
    enc.int32(TAG_SEQUENCE, sequence).expect("sequence");
    enc.int64(TAG_JOIN_STATUS, 0).expect("status ok");
    enc.blob(TAG_BLOB_SH, blob).expect("blob sh");
    enc.close().expect("close container");
    enc.into_inner()
}

#[derive(Clone)]
struct PeerAddresses2 {
    udp: SocketAddr,
    decoy: SocketAddr,
}

struct BrokerOutbound {
    reconnect: Arc<AtomicBool>,
    close: Arc<AtomicBool>,
    wire: Option<std::thread::JoinHandle<()>>,
}

impl Drop for BrokerOutbound {
    fn drop(&mut self) {
        self.close.store(true, Ordering::SeqCst);
        if let Some(f) = self.wire.take() {
            let _ = f.join();
        }
    }
}

fn run_broker(
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
    addresses: PeerAddresses2,
    close: Arc<AtomicBool>,
    announcement: mpsc::UnboundedSender<(SocketAddr, u16)>,
) -> Result<BrokerOutbound> {
    let host = if std::env::var_os("GUI_NAT_ROLE").is_some() {
        "198.51.100.2"
    } else {
        "127.0.0.1"
    };
    let left_a = Arc::new(AtomicBool::new(false));
    let reconnect = Arc::new(AtomicBool::new(false));
    let listener = TcpListener::bind((host, BROKER_PORT)).map_err(|e| {
        anyhow!(
            "port {} unavailable (another proof running?): {e}",
            BROKER_PORT
        )
    })?;
    listener.set_nonblocking(true).ok();
    Ok(BrokerOutbound {
        reconnect: reconnect.clone(),
        close: close.clone(),
        wire: Some(std::thread::spawn(move || loop {
            if close.load(Ordering::SeqCst) {
                return;
            }
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).ok();
                    let rsa = rsa.clone();
                    let addresses = addresses.clone();
                    let close = close.clone();
                    let announcement = announcement.clone();
                    let left_a = left_a.clone();
                    let reconnect = reconnect.clone();
                    std::thread::spawn(move || {
                        if let Err(e) = broker_session(
                            stream,
                            &rsa,
                            &addresses,
                            &close,
                            &announcement,
                            &left_a,
                            &reconnect,
                        ) {
                            eprintln!("BROKER_SESSION_ERROR {e:#}");
                        }
                    });
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => return,
            }
        })),
    })
}

const OUTBOUND_NONCE: u16 = 0x3626;

fn broker_session_outbound(
    mut session: SecureSession<TcpStream, TcpStream>,
    endpoint: SocketAddr,
) -> Result<()> {
    let login = session.receive()?;
    let msg = TlvMessage::parse(&login)?;
    ensure!(client_opcode(&login) == Some(ClientOp::Login as u32));
    ensure!(msg.get_u64(TlvTag(0x0200_030b)) == Some(PEER_RID));
    println!("OUTBOUND_LOGIN purpose=5 rid={PEER_RID}");
    session.send(&msg_login_complete(SERVER_ID))?;
    session.send(
        &NewConnection {
            cid: OFFER_CID,
            rid: PEER_RID,
            secret: PeerSecret::new(PEER_SECRET.to_vec())?,
        }
        .as_bytes(),
    )?;
    let mut sent_udp = false;
    let nat = std::env::var_os("GUI_NAT_ROLE").is_some();
    while let Ok(msg) = session.receive() {
        match client_opcode(&msg) {
            Some(op) if op == ClientOp::TcpCandidates as u32 => {
                session.send(
                    &TcpCandidates {
                        cid: OFFER_CID,
                        candidates: vec![],
                    }
                    .as_bytes(),
                )?;
            }
            Some(op) if op == ClientOp::UdpCandidates as u32 && !sent_udp && !nat => {
                session.send(
                    &UdpCandidates {
                        cid: OFFER_CID,
                        candidates: vec![endpoint],
                        nonce: Some(OUTBOUND_NONCE),
                    }
                    .as_bytes(),
                )?;
                sent_udp = true;
                println!("OUTBOUND_OP29 cid={OFFER_CID:x} endpoint={endpoint}");
            }
            Some(op) if op == ClientOp::MappedEndpoint as u32 && nat && !sent_udp => {
                session.send(
                    &rustmin_vpn::protocol::control::MappedEndpoint {
                        cid: OFFER_CID,
                        endpoint,
                        nonce: Some(OUTBOUND_NONCE),
                    }
                    .as_bytes(),
                )?;
                sent_udp = true;
                println!("NAT_OP7 cid={OFFER_CID:x} endpoint={endpoint}");
            }
            _ => {}
        }
    }
    ensure!(sent_udp, "the outbound side received no candidates");
    Ok(())
}

/// Set when the daemon closes its connection to the relay.
static RELAY_CLOSED: AtomicBool = AtomicBool::new(false);

/// Offers a relay for the same connection and pairs it, but never starts a handshake on it.
fn offer_paired_relay(session: &mut SecureSession<TcpStream, TcpStream>) -> Result<()> {
    use std::io::{Read, Write};
    let relay = TcpListener::bind("127.0.0.1:0")?;
    let address = relay.local_addr()?;
    let mut offer = TlvEncoder::new();
    offer.message(SERVER_DIRECTION, ServerOp::RelayOffer as u32)?;
    offer.int64(TAG_CID, OFFER_CID)?;
    offer.open(TAG_RELAY_OFFER)?;
    offer.text(TAG_HOST_RELAY, &address.ip().to_string())?;
    offer.int32(TAG_RELAY_PORT, address.port().into())?;
    offer.buffer(TAG_TICKET, &[0x41; 256])?;
    offer.close()?;
    session.send(&offer.into_inner())?;
    let (paired, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || -> Result<()> {
        let (mut stream, _) = relay.accept()?;
        let mut length = [0u8; 4];
        stream.read_exact(&mut length)?;
        std::io::copy(
            &mut (&stream).take(u32::from_be_bytes(length).into()),
            &mut std::io::sink(),
        )?;
        let body = rustmin_vpn::relay::tcp::PairingResponse {
            kind: rustmin_vpn::relay::tcp::PAIRED_RESPONSE_KIND,
        }
        .to_bytes();
        stream.write_all(&(body.len() as u32).to_be_bytes())?;
        stream.write_all(&body)?;
        paired.send(())?;
        let read = stream.read(&mut [0u8; 1])?;
        ensure!(read == 0, "the daemon must not speak first on the relay");
        RELAY_CLOSED.store(true, Ordering::SeqCst);
        Ok(())
    });
    wait.recv_timeout(Duration::from_secs(5))
        .map_err(|_| anyhow!("the daemon did not pair with the relay"))?;
    // The daemon now waits for the handshake over the relay.
    std::thread::sleep(Duration::from_millis(300));
    ensure!(
        !RELAY_CLOSED.load(Ordering::SeqCst),
        "the relay closed too early"
    );
    println!("BROKER_RELAY_PAIRED");
    Ok(())
}

fn confirm_inbound(
    session: &mut SecureSession<TcpStream, TcpStream>,
    first: &[u8],
    expected: &str,
) -> Result<()> {
    let msg = TlvMessage::parse(first)?;
    let container = msg
        .get_buffer(TAG_JOIN_REQUEST)
        .ok_or_else(|| anyhow!("join request without a container"))?
        .to_vec();
    let inside = TlvMessage::parse(&container)?;
    let name =
        text_of(&inside, TAG_NETWORK_NAME).ok_or_else(|| anyhow!("request without a name"))?;
    ensure!(name == expected, "unexpected network: {name}");
    let request_id = inside.get_u64(TAG_REQUEST_ID).unwrap_or(0);
    let sequence = inside.get_u32(TAG_SEQUENCE).unwrap_or(0);
    let sh1 = inside
        .get_buffer(TAG_BLOB_SH)
        .ok_or_else(|| anyhow!("request without an SH hello"))?
        .to_vec();

    let mut b_join_secret = [0u8; 64];
    openssl::rand::rand_bytes(&mut b_join_secret)?;
    let mut sh = ShServer::new(&b_join_secret).unwrap();
    let client_id = sh.hello(&sh1).map_err(|e| anyhow!("SH-1: {e}"))?;
    println!("BROKER_JOIN_SH1 client_id={client_id}");

    let mut salt_join = [0u8; 16];
    openssl::rand::rand_bytes(&mut salt_join)?;
    let mut password_with_nul = NETWORK_PASSWORD.as_bytes().to_vec();
    password_with_nul.push(0);
    let mut sh2 = vec![0u8; 512];
    let n2 = sh
        .offer_password(&password_with_nul, &salt_join, &mut sh2)
        .map_err(|e| anyhow!("SH-2: {e}"))?;
    session.send(&inbound_step_msg(request_id, sequence, &sh2[..n2]))?;

    let third = session.receive().map_err(|e| anyhow!("SH-3: {e}"))?;
    let msg3 = TlvMessage::parse(&third)?;
    let c3 = msg3
        .get_buffer(TAG_JOIN_REQUEST)
        .ok_or_else(|| anyhow!("SH-3 without container"))?
        .to_vec();
    let d3 = TlvMessage::parse(&c3)?;
    let sh3 = d3.get_buffer(TAG_BLOB_SH).unwrap_or(&[]).to_vec();
    let mut sh4 = vec![0u8; 512];
    let n4 = sh
        .public(&sh3, &mut sh4)
        .map_err(|e| anyhow!("SH-4: {e}"))?;
    session.send(&inbound_step_msg(request_id, sequence, &sh4[..n4]))?;

    let fifth = session.receive().map_err(|e| anyhow!("SH-5: {e}"))?;
    let msg5 = TlvMessage::parse(&fifth)?;
    let c5 = msg5
        .get_buffer(TAG_JOIN_REQUEST)
        .ok_or_else(|| anyhow!("SH-5 without container"))?
        .to_vec();
    let d5 = TlvMessage::parse(&c5)?;
    let sh5 = d5.get_buffer(TAG_BLOB_SH).unwrap_or(&[]).to_vec();
    let mut sh6 = vec![0u8; 512];
    let _key = sh
        .finish(&sh5, &mut sh6)
        .map_err(|e| anyhow!("SH-6: {e}"))?;
    session.send(&inbound_step_msg(request_id, sequence, &sh6))?;
    println!("BROKER_JOIN_SH_OK");

    Ok(())
}

fn recover_broker(
    session: &mut SecureSession<TcpStream, TcpStream>,
    clock: &TcpStream,
    close: &AtomicBool,
    mode: &str,
) -> Result<()> {
    use rustmin_vpn::protocol::control::{
        TAG_ERROR_CODE, TAG_NETWORK_ACTION, TAG_NETWORK_RESPONSE_CONTAINER,
    };
    clock.set_read_timeout(Some(Duration::from_secs(8)))?;
    let mut network_list = Vec::new();
    if mode != "after-leave" {
        let first = session.receive()?;
        ensure!(client_opcode(&first) == Some(ClientOp::JoinNetwork as u32));
        if mode == "partial" {
            let mut response = TlvEncoder::new();
            response.message(SERVER_DIRECTION, ServerOp::NetworkResponse as u32)?;
            response.open(TAG_NETWORK_RESPONSE_CONTAINER)?;
            response.int32(TAG_NETWORK_ACTION, 2)?;
            response.int32(TAG_ERROR_CODE, 5)?;
            response.close()?;
            session.send(&response.into_inner())?;
            println!("REJOIN_A_REFUSED");
        } else {
            confirm_inbound(session, &first, NETWORK)?;
            session.send(&msg_networks(VIP_ME, true, Some((NETWORK, NID)), false))?;
            network_list.push(NETWORK);
        }
    }
    let second = session.receive()?;
    ensure!(client_opcode(&second) == Some(ClientOp::JoinNetwork as u32));
    confirm_inbound(session, &second, NETWORK_B)?;
    let state = if network_list.is_empty() {
        msg_networks(VIP_ME, true, Some((NETWORK_B, NID_B)), false)
    } else {
        msg_networks(VIP_ME, true, Some((NETWORK, NID)), true)
    };
    session.send(&state)?;
    network_list.push(NETWORK_B);
    println!("REJOIN_BROKER mode={mode} networks={network_list:?}");
    clock.set_read_timeout(Some(Duration::from_millis(300)))?;
    while !close.load(Ordering::SeqCst) {
        match session.receive() {
            Ok(msg) => match client_opcode(&msg) {
                Some(op) if op == ClientOp::Heartbeat as u32 => {
                    let mut response = TlvEncoder::new();
                    response.message(SERVER_DIRECTION, ServerOp::Heartbeat as u32)?;
                    session.send(&response.into_inner())?;
                }
                Some(op) if op == ClientOp::JoinNetwork as u32 => {
                    bail!("unexpected rejoin after B")
                }
                _ => {}
            },
            Err(e)
                if e.to_string().contains("timed out") || e.to_string().contains("temporarily") => {
            }
            Err(_) => break,
        }
    }
    Ok(())
}

fn broker_session(
    stream: TcpStream,
    rsa: &openssl::rsa::Rsa<openssl::pkey::Private>,
    addresses: &PeerAddresses2,
    close: &AtomicBool,
    announcement: &mpsc::UnboundedSender<(SocketAddr, u16)>,
    left_a: &AtomicBool,
    reconnect: &AtomicBool,
) -> Result<()> {
    let (r, w) = split(stream.try_clone()?);
    let clock = stream;
    let mut secret_b = [0u8; 64];
    openssl::rand::rand_bytes(&mut secret_b)?;
    let mut salt = [0u8; 16];
    openssl::rand::rand_bytes(&mut salt)?;
    let auth = Authenticator {
        secret_bytes: Box::new(move |_p, _i| Some(ShCredential::Password(MY_CREDENTIAL.to_vec()))),
    };
    let private_key = PrivateKey::from_rsa(rsa.clone());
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
    .map_err(|e| anyhow!("accept_server: {e}"))?;
    if accepts.purpose == 5 && std::env::var_os("GUI_SMOKE_OUTBOUND").is_some() {
        return broker_session_outbound(accepts.session, addresses.udp);
    }
    ensure!(accepts.purpose == 4, "the session must be purpose 4");
    let mut session: SecureSession<TcpStream, TcpStream> = accepts.session;
    println!("BROKER_SESSION purpose=4");

    let login = session.receive().map_err(|e| anyhow!("login: {e}"))?;
    ensure!(
        client_opcode(&login) == Some(ClientOp::Login as u32),
        "expected the login (op 20)"
    );
    session.send(&msg_login_complete(SERVER_ID))?;
    if reconnect.load(Ordering::SeqCst) {
        let name = std::env::var("INBOUND_REJOIN")?;
        session.send(&msg_networks(VIP_ME, false, None, false))?;
        return recover_broker(&mut session, &clock, close, &name);
    }
    let second_one = left_a.load(Ordering::SeqCst);
    let selective = std::env::var_os("INBOUND_SELECTIVE_LEAVE").is_some();
    session.send(&msg_networks(
        VIP_ME,
        false,
        (!second_one && !selective).then_some((NETWORK, NID)),
        false,
    ))?;
    println!("BROKER_LOGIN_OK");

    if std::env::var_os("INBOUND_SEVERAL_NETWORKS").is_some() {
        clock.set_read_timeout(Some(Duration::from_secs(2)))?;
        if let Ok(request) = session.receive() {
            ensure!(client_opcode(&request) != Some(ClientOp::JoinNetwork as u32));
            ensure!(client_opcode(&request) != Some(52));
        }
        println!("BROKER_SEVERAL_NETWORKS_WITHOUT_CHANGE");
        return Ok(());
    }

    let first = session
        .receive()
        .map_err(|e| anyhow!("join request: {e}"))?;
    ensure!(
        client_opcode(&first) == Some(ClientOp::JoinNetwork as u32),
        "expected the join request (op 39)"
    );
    confirm_inbound(
        &mut session,
        &first,
        if second_one { NETWORK_B } else { NETWORK },
    )?;
    if second_one {
        session.send(&msg_networks(
            VIP_ME,
            false,
            Some((NETWORK_B, NID_B)),
            false,
        ))?;
        println!("BROKER_NETWORK_B_AFTER_LEAVE");
        let _ = clock.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = session.receive();
        return Ok(());
    }
    session.send(&msg_networks(VIP_ME, true, Some((NETWORK, NID)), false))?;
    std::thread::sleep(Duration::from_millis(300));
    if std::env::var_os("GUI_SMOKE_DIR").is_some() {
        wait_for_broker_observer("release-presence", close)?;
    }
    session.send(&msg_roster(Some(1)))?;
    if std::env::var_os("GUI_SMOKE_OUTBOUND").is_some() {
        let _ = clock.set_read_timeout(Some(Duration::from_millis(300)));
        while !close.load(Ordering::SeqCst) {
            match session.receive() {
                Ok(m) if client_opcode(&m) == Some(ClientOp::Heartbeat as u32) => {
                    let mut response = TlvEncoder::new();
                    response.message(SERVER_DIRECTION, ServerOp::Heartbeat as u32)?;
                    session.send(&response.into_inner())?;
                }
                Ok(_) => {}
                Err(e)
                    if e.to_string().contains("timed out")
                        || e.to_string().contains("temporarily") => {}
                Err(_) => break,
            }
        }
        return Ok(());
    }
    wait_for_broker_observer("release-offer", close)?;
    println!("BROKER_ROSTER rid={PEER_RID}");
    std::thread::sleep(Duration::from_millis(300));
    let offer = NewConnection {
        cid: OFFER_CID,
        rid: PEER_RID,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).map_err(|e| anyhow!("secret: {e}"))?,
    };
    session.send(&offer.as_bytes())?;
    println!("BROKER_OFFER rid={PEER_RID} cid={OFFER_CID:x}");

    let _ = clock.set_read_timeout(Some(Duration::from_millis(300)));
    let mut announcement_seen = false;
    let deadline = Instant::now() + Duration::from_secs(120);
    while !close.load(Ordering::SeqCst) && Instant::now() < deadline {
        if reconnect.load(Ordering::SeqCst) {
            clock.shutdown(std::net::Shutdown::Both)?;
            return Ok(());
        }
        let msg = match session.receive() {
            Ok(m) => m,
            Err(e) => {
                let text = e.to_string();
                if text.contains("timed out") || text.contains("temporarily") {
                    continue;
                }
                break;
            }
        };
        let op = client_opcode(&msg);
        if selective && op == Some(ClientOp::JoinNetwork as u32) {
            clock.set_read_timeout(Some(Duration::from_secs(5)))?;
            confirm_inbound(&mut session, &msg, NETWORK_B)?;
            session.send(&msg_networks(VIP_ME, true, Some((NETWORK, NID)), true))?;
            clock.set_read_timeout(Some(Duration::from_millis(300)))?;
            println!("BROKER_JOIN_B_NID_CONFIRMED");
            continue;
        }
        if op == Some(ClientOp::Heartbeat as u32) {
            let mut enc = TlvEncoder::new();
            enc.message(SERVER_DIRECTION, ServerOp::Heartbeat as u32)?;
            session.send(&enc.into_inner())?;
            continue;
        }
        if op == Some(52)
            && (std::env::var_os("INBOUND_SELECTIVE_LEAVE").is_some()
                || std::env::var_os("INBOUND_REFUSED_LEAVE").is_some()
                || std::env::var_os("INBOUND_NETWORK_CHANGE").is_some())
        {
            let refuse = std::env::var_os("INBOUND_REFUSED_LEAVE").is_some();
            use rustmin_vpn::protocol::control::{
                TAG_CONTEXT, TAG_MANAGE_CONTAINER, TAG_NETWORK_ACTION,
                TAG_NETWORK_RESPONSE_CONTAINER,
            };
            let request = TlvMessage::parse(&msg)?;
            let management = TlvMessage::parse(
                request
                    .get_buffer(TAG_MANAGE_CONTAINER)
                    .ok_or_else(|| anyhow!("management request without a container"))?,
            )?;
            ensure!(management.get_u32(TAG_NETWORK_ACTION) == Some(3));
            let nid: [u8; 16] = management
                .get_buffer(TAG_NID)
                .ok_or_else(|| anyhow!("NID missing"))?
                .try_into()?;
            ensure!(matches!(nid, NID | NID_B));
            let id = management
                .get_u64(TAG_REQUEST_ID)
                .ok_or_else(|| anyhow!("ID missing"))?;
            let context = management
                .get_u32(TAG_CONTEXT)
                .ok_or_else(|| anyhow!("context missing"))?;
            let mut response = TlvEncoder::new();
            response.message(SERVER_DIRECTION, 37)?;
            response.open(TAG_NETWORK_RESPONSE_CONTAINER)?;
            response.int32(TAG_NETWORK_ACTION, 3)?;
            response.int64(TAG_REQUEST_ID, id)?;
            response.int32(TAG_CONTEXT, context)?;
            response.guid(TAG_NID, &nid)?;
            if refuse {
                response.int32(rustmin_vpn::protocol::control::TAG_ERROR_CODE, 5)?;
                std::thread::sleep(Duration::from_millis(200));
            }
            response.close()?;
            session.send(&response.into_inner())?;
            if !refuse && nid == NID && std::env::var_os("INBOUND_NETWORK_CHANGE").is_some() {
                left_a.store(true, Ordering::SeqCst);
            }
            println!(
                "BROKER_MANAGEMENT result={}",
                if refuse { "refusal" } else { "confirmation" }
            );
            continue;
        }
        if announcement_seen || op != Some(ClientOp::UdpCandidates as u32) {
            continue;
        }
        let parsed = match TlvMessage::parse(&msg) {
            Ok(p) => p,
            Err(_) => continue,
        };
        if parsed.get_u64(TAG_CID) != Some(OFFER_CID) {
            continue;
        }
        let content = match parsed.get_buffer(TAG_UDP_CANDIDATES) {
            Some(c) => c.to_vec(),
            None => continue,
        };
        let internal = match TlvMessage::parse(&content) {
            Ok(i) => i,
            Err(_) => continue,
        };
        let nonce = match internal.get_u32(TAG_NONCE) {
            Some(n) if n != 0 => n as u16,
            _ => continue,
        };
        let mut endpoint = None;
        for cand in internal.get_all(TAG_CANDIDATE) {
            let Ok(field) = TlvMessage::parse(cand.as_bytes()) else {
                continue;
            };
            let Some(ip_text) = text_of(&field, TAG_CANDIDATE_IP) else {
                continue;
            };
            let Ok(ip) = ip_text.trim().parse::<std::net::Ipv4Addr>() else {
                continue;
            };
            let Some(port) = field.get_u32(TAG_CANDIDATE_PORT) else {
                continue;
            };
            endpoint = Some(SocketAddr::new(std::net::IpAddr::V4(ip), port as u16));
            break;
        }
        let Some(daemon_endpoint) = endpoint else {
            continue;
        };
        announcement_seen = true;
        println!("BROKER_ANNOUNCEMENT endpoint={daemon_endpoint} nonce={nonce}");
        let _ = announcement.send((daemon_endpoint, nonce));

        let wrong = UdpCandidates {
            cid: WRONG_CID,
            candidates: vec![addresses.decoy],
            nonce: Some(0xbeef),
        };
        session.send(&wrong.as_bytes())?;
        println!("BROKER_WRONG_CID candidate={}", addresses.decoy);
        offer_paired_relay(&mut session)?;
        let right = UdpCandidates {
            cid: OFFER_CID,
            candidates: vec![addresses.udp],
            nonce: Some(nonce),
        };
        session.send(&right.as_bytes())?;
        println!("BROKER_OP29 candidate={}", addresses.udp);
    }
    Ok(())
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

fn test_frame(load: u8, origin_addr: [u8; 4], destination: [u8; 4]) -> Vec<u8> {
    let mut frame = Vec::new();
    frame.extend_from_slice(&mac_for_vip(destination));
    frame.extend_from_slice(&mac_for_vip(origin_addr));
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = vec![0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&20u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&origin_addr);
    ip[16..20].copy_from_slice(&destination);
    let ck = rustmin_vpn::ethernet::checksum(&ip);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    frame.extend_from_slice(&ip);
    frame.resize(60, load);
    frame
}

fn group_frame(origin_addr: [u8; 4], destination: [u8; 4], mac: [u8; 6], load: u8) -> Vec<u8> {
    let mut frame = test_frame(load, origin_addr, destination);
    frame[..6].copy_from_slice(&mac);
    frame[16..18].copy_from_slice(&46u16.to_be_bytes());
    frame[23] = 17;
    frame[24..26].fill(0);
    let checksum = rustmin_vpn::ethernet::checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&checksum.to_be_bytes());
    frame[34..42].copy_from_slice(&[0xC0, 0x01, 0x11, 0x5D, 0, 26, 0, 0]);
    frame
}

async fn acceptor_peer(
    socket: tokio::net::UdpSocket,
    mut reception: mpsc::UnboundedReceiver<(SocketAddr, u16)>,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    echo: Arc<Mutex<usize>>,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    let (daemon_endpoint, nonce) = tokio::time::timeout(Duration::from_secs(40), reception.recv())
        .await
        .map_err(|_| anyhow!("the daemon announcement did not reach the peer within 40 s"))?
        .ok_or_else(|| anyhow!("the announcement channel closed"))?;
    println!("PEER_ANNOUNCEMENT daemon={daemon_endpoint} nonce={nonce}");

    let mut buf = [0u8; PUNCH_SIZE + 1];
    let origin = loop {
        let bytes_read = tokio::time::timeout(Duration::from_secs(30), socket.recv_from(&mut buf))
            .await
            .map_err(|_| anyhow!("the daemon did not probe the peer within 30 s"))?
            .map_err(|e| anyhow!("receive of the peer: {e}"))?;
        let (n, origin_addr) = bytes_read;
        if n != PUNCH_SIZE {
            continue;
        }
        let punch = Punch::from_bytes(&buf[..n], nonce)
            .map_err(|e| anyhow!("invalid daemon probe: {e}"))?;
        if punch.marker != PUNCH_PROBE {
            continue;
        }
        println!("PEER_PROBE received from {origin_addr} marker=P");
        break origin_addr;
    };
    wait_for_observer("release-punch").await?;
    let response = Punch {
        nonce,
        remote_port: origin.port(),
        local_port: socket
            .local_addr()
            .map_err(|e| anyhow!("local port: {e}"))?
            .port(),
        marker: PUNCH_ACK,
    };
    socket
        .send_to(&response.to_bytes(), origin)
        .await
        .map_err(|e| anyhow!("peer reply: {e}"))?;
    println!("PEER_REPLY sent to {origin}");

    let origin_listen = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let (n, origin_addr) = socket.recv_from(&mut buf).await?;
            if n == PUNCH_SIZE && origin_addr == origin {
                let punch = Punch::from_bytes(&buf[..n], nonce)?;
                if punch.marker == PUNCH_CHOSEN {
                    return Ok::<_, anyhow::Error>(origin_addr);
                }
            }
        }
    })
    .await
    .map_err(|_| anyhow!("the peer did not receive the chosen endpoint"))??;
    println!("PEER_CHOSEN from {origin_listen}");

    let attempt = UdpAttempt::new(socket, PunchRole::Initiator, nonce)?;
    let channel = attempt
        .connect_enet(daemon_endpoint, ChannelConfig::default())
        .await
        .map_err(|e| anyhow!("ENET of the peer: {e}"))?;
    println!("PEER_ENET_OK");
    let (reader, writer) = EnetAdapter::new(channel).split();
    let args = PeerLinkParams {
        own_rid: PEER_RID,
        peer_rid: RID_ME,
        own_vip: PEER_VIP,
        peer_vip: VIP_ME,
        secret: PeerSecret::new(PEER_SECRET.to_vec()).map_err(|e| anyhow!("secret: {e}"))?,
    };
    let link = PeerLink::open(reader, writer, args)
        .await
        .map_err(|e| anyhow!("handshake de peer: {e}"))?;
    println!("PEER_SH_OK");

    echo_remote(link, frames, echo, stop).await
}

async fn peer_outbound(
    socket: tokio::net::UdpSocket,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    echo: Arc<Mutex<usize>>,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    let mut data = [0; PUNCH_SIZE + 1];
    let (n, origin_addr) =
        tokio::time::timeout(Duration::from_secs(20), socket.recv_from(&mut data)).await??;
    let probe = Punch::from_bytes(&data[..n], OUTBOUND_NONCE)?;
    ensure!(probe.marker == PUNCH_PROBE);
    wait_for_observer("release-punch").await?;
    let mut attempt = UdpAttempt::new(socket, PunchRole::Acceptor, OUTBOUND_NONCE)?;
    attempt.add_candidate(origin_addr);
    attempt.send_punch(origin_addr, PUNCH_CHOSEN).await?;
    let channel = attempt
        .connect_enet(origin_addr, ChannelConfig::default())
        .await?;
    println!("OUTBOUND_PEER_ENET_OK");
    let (reader, writer) = EnetAdapter::new(channel).split();
    let link = PeerLink::accept(
        reader,
        writer,
        PeerLinkParams {
            own_rid: PEER_RID,
            peer_rid: RID_ME,
            own_vip: PEER_VIP,
            peer_vip: VIP_ME,
            secret: PeerSecret::new(PEER_SECRET.to_vec())?,
        },
    )
    .await?;
    println!("OUTBOUND_PEER_SH_OK");
    echo_remote(link, frames, echo, stop).await
}

async fn echo_remote(
    mut link: PeerLink,
    frames: Arc<Mutex<Vec<Vec<u8>>>>,
    echo: Arc<Mutex<usize>>,
    stop: Arc<AtomicBool>,
) -> Result<()> {
    while !stop.load(Ordering::SeqCst) {
        match tokio::time::timeout(Duration::from_millis(100), link.receive_frame()).await {
            Ok(Some(frame)) => {
                frames.lock().expect("frames").push(frame.clone());
                let echo_frame = invert_frame(&frame);
                if !link.enqueue(echo_frame) {
                    break;
                }
                *echo.lock().expect("echo") += 1;
            }
            Ok(None) => break,
            Err(_) => continue,
        }
    }
    println!("PEER_END stop={}", stop.load(Ordering::SeqCst));
    Ok(())
}

async fn wait_for_registered_peer(
    ctx: &Arc<DaemonContext>,
    deadline: Duration,
) -> Result<PeerLinkSnapshot> {
    let start = Instant::now();
    loop {
        if start.elapsed() > deadline {
            bail!("peer {PEER_RID} was not registered in the plane within {deadline:?}");
        }
        if let Some(plane) = ctx.plane.lock().await.clone() {
            if let Some(view) = plane.link(PEER_RID).filter(|v| !v.dead) {
                return Ok(view);
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

fn peer_rx(ctx: &Arc<DaemonContext>) -> u64 {
    ctx.plane
        .try_lock()
        .ok()
        .and_then(|g| g.clone())
        .and_then(|p| p.link(PEER_RID))
        .map(|v| v.rx_bytes)
        .unwrap_or(0)
}

async fn open_peer_fixture(
    plane: &rustmin_vpn::datapath::DataPlane,
    rid: u64,
    vip: [u8; 4],
) -> Result<PeerLink> {
    use rustmin_vpn::peer::link::split_tcp;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let destination = listener.local_addr()?;
    let accept_inbound = tokio::spawn(async move {
        let (socket, _) = listener.accept().await?;
        let (reader, writer) = split_tcp(socket.into_std()?)?;
        PeerLink::accept(
            reader,
            writer,
            PeerLinkParams {
                own_rid: rid,
                peer_rid: RID_ME,
                own_vip: vip,
                peer_vip: VIP_ME,
                secret: PeerSecret::new(PEER_SECRET.to_vec())?,
            },
        )
        .await
    });
    let socket = tokio::net::TcpStream::connect(destination).await?;
    let (reader, writer) = split_tcp(socket.into_std()?)?;
    plane
        .open_link(
            reader,
            writer,
            rid,
            vip,
            PeerSecret::new(PEER_SECRET.to_vec())?,
        )
        .await?;
    accept_inbound.await?
}

fn frame_hash(frame: &[u8]) -> String {
    openssl::sha::sha256(frame)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

struct TapObserver(std::os::fd::OwnedFd);

impl TapObserver {
    fn open(name: &str) -> Result<Self> {
        use std::os::fd::{AsRawFd, FromRawFd};
        let name = std::ffi::CString::new(name)?;
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        ensure!(index != 0, "TAP missing");
        let protocol = (libc::ETH_P_ALL as u16).to_be();
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                i32::from(protocol),
            )
        };
        ensure!(
            fd >= 0,
            "socket AF_PACKET: {}",
            std::io::Error::last_os_error()
        );
        let fd = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
        let address = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as u16,
            sll_protocol: protocol,
            sll_ifindex: index as i32,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let status = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&address as *const libc::sockaddr_ll).cast(),
                std::mem::size_of_val(&address) as libc::socklen_t,
            )
        };
        ensure!(
            status == 0,
            "bind AF_PACKET: {}",
            std::io::Error::last_os_error()
        );
        Ok(Self(fd))
    }

    fn send(&self, frame: &[u8]) -> Result<()> {
        use std::os::fd::AsRawFd;
        let sent = unsafe { libc::send(self.0.as_raw_fd(), frame.as_ptr().cast(), frame.len(), 0) };
        ensure!(
            sent == frame.len() as isize,
            "send through the TAP: {}",
            std::io::Error::last_os_error()
        );
        Ok(())
    }

    async fn wait_for(&self, expected: &[u8]) -> Result<()> {
        use std::os::fd::AsRawFd;
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut buf = [0u8; 2048];
            loop {
                let n = unsafe {
                    libc::recv(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
                };
                if n >= 0 {
                    if &buf[..n as usize] == expected {
                        return Ok(());
                    }
                } else {
                    let error = std::io::Error::last_os_error();
                    if error.kind() != std::io::ErrorKind::WouldBlock {
                        return Err(error.into());
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        })
        .await?
    }
}

async fn prove_rejoin(
    client_conn: &mut IpcClient,
    ctx: &DaemonContext,
    broker: &BrokerOutbound,
    mode: &str,
) -> Result<()> {
    let generation = ctx.session_generation.load(Ordering::SeqCst);
    broker.reconnect.store(true, Ordering::SeqCst);
    let expected = if mode == "both" {
        vec![NETWORK_B, NETWORK]
    } else {
        vec![NETWORK_B]
    };
    let mut saw_drop = false;
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            if let IpcResponse::PresenceSnapshot {
                control_session,
                networks,
                active_network,
                memberships,
                ..
            } = client_conn
                .send_command(&IpcCommand::PresenceSnapshot)
                .await?
            {
                if ctx.session_generation.load(Ordering::SeqCst) > generation && networks.is_empty()
                {
                    saw_drop = true;
                }
                if ctx.session_generation.load(Ordering::SeqCst) >= generation + 2
                    && control_session.as_deref() == Some("SessionActive")
                    && networks == expected
                    && active_network.as_deref()
                        == Some(if mode == "both" { NETWORK } else { NETWORK_B })
                    && memberships.len() == expected.len()
                    && memberships.iter().any(|m| {
                        m.name == NETWORK_B
                            && m.peers.contains(&PEER_RID)
                            && m.peers.contains(&RID_B)
                    })
                {
                    ensure!(
                        saw_drop,
                        "missing membership during the outage was not observed"
                    );
                    if mode == "partial" {
                        let plane = ctx
                            .plane
                            .lock()
                            .await
                            .clone()
                            .ok_or_else(|| anyhow!("plane missing"))?;
                        tokio::time::timeout(Duration::from_secs(2), async {
                            while plane.link(RID_A).is_some() {
                                tokio::time::sleep(Duration::from_millis(25)).await;
                            }
                        })
                        .await
                        .map_err(|_| {
                            anyhow!("peer A kept its channel despite the rejoin failure")
                        })?;
                        ensure!(plane.link(RID_B).is_some_and(|link| !link.dead));
                        ensure!(plane.link(PEER_RID).is_some_and(|link| !link.dead));
                    }
                    println!(
                        "REJOIN_IPC mode={mode} networks={networks:?} active={active_network:?}"
                    );
                    return Ok::<_, anyhow::Error>(());
                }
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?
}

#[tokio::test(flavor = "multi_thread")]
async fn inbound_acceptor_with_candidates_in_production_daemon() -> Result<()> {
    let dir = std::env::temp_dir().join(format!("rustmin-inbound-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    let sock = match std::env::var_os("GUI_SMOKE_DIR") {
        Some(dir) => std::path::PathBuf::from(dir).join("d.sock"),
        None => dir.join("daemon.sock"),
    };

    let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| anyhow!("rsa: {e}"))?;
    let module = rsa.n().to_vec();

    let peer_socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let peer_endpoint = peer_socket.local_addr()?;
    let decoy = std::net::UdpSocket::bind("127.0.0.1:0")?;
    let decoy_endpoint = decoy.local_addr()?;
    let mut decoy_buf = [0u8; 64];
    println!("PEER_ENDPOINT {peer_endpoint} DECOY_ENDPOINT {decoy_endpoint}");

    let (tx_announcement, rx_announcement) = mpsc::unbounded_channel();
    let close = Arc::new(AtomicBool::new(false));
    let broker = run_broker(
        rsa.clone(),
        PeerAddresses2 {
            udp: peer_endpoint,
            decoy: decoy_endpoint,
        },
        close.clone(),
        tx_announcement,
    )?;

    let mut config = Config::default();
    config.interface.mock_mode = std::env::var_os("INBOUND_REAL_TAP").is_none();
    let mut daemon = Daemon::new(config).with_ipc_socket(sock.clone());
    {
        let ctx = daemon.context();
        *ctx.forced_identity.lock().await = Some(rustmin_vpn::client::identity::DeviceIdentity {
            rid: RID_ME,
            vip: VIP_ME,
            server: [127, 0, 0, 1],
            name: "node-daemon".to_string(),
            companion: [1u8; 16],
            credential: MY_CREDENTIAL.to_vec(),
            legacy_credential: None,
        });
        *ctx.control_key_modulus.lock().await = Some(module);
    }
    daemon.start().await?;

    let mut client_conn = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(c) = IpcClient::connect(&sock).await {
                break c;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .map_err(|_| anyhow!("the IPC socket did not come up within 5 s"))?;
    match client_conn
        .send_command(&IpcCommand::SwitchPower { enable: true })
        .await?
    {
        IpcResponse::Success { .. } => {}
        other_value => bail!("unexpected SwitchPower: {other_value:?}"),
    }
    println!("DAEMON_POWER_OK");

    let ctx = daemon.context();
    let first_join = IpcCommand::JoinNetwork {
        network_name: NETWORK.to_string(),
        password: NETWORK_PASSWORD.to_string(),
    };
    let join = if std::env::var_os("INBOUND_CONCURRENT_JOINS").is_some() {
        let other_value = IpcCommand::JoinNetwork {
            network_name: NETWORK_B.to_string(),
            password: NETWORK_PASSWORD.to_string(),
        };
        let context = ctx.clone();
        let first_one = tokio::spawn(async move { context.handle(first_join).await });
        tokio::time::sleep(Duration::from_millis(30)).await;
        let second_one = client_conn.send_command(&other_value).await?;
        ensure!(matches!(second_one, IpcResponse::Error { code: 409, .. }));
        println!("CONCURRENT_JOINS_ONLY_A");
        first_one.await?
    } else {
        client_conn.send_command(&first_join).await?
    };
    if std::env::var_os("INBOUND_SEVERAL_NETWORKS").is_some() {
        ensure!(
            matches!(join, IpcResponse::Error { ref message, .. }
            if message.contains("several networks")),
            "{join:?}"
        );
        daemon.stop().await?;
        drop(broker);
        println!("DAEMON_SEVERAL_NETWORKS_REFUSED");
        return Ok(());
    }
    match &join {
        IpcResponse::Success { message } => println!("DAEMON_JOIN_OK {message}"),
        other_value => bail!("network join failed: {other_value:?}"),
    }

    peer_socket.set_nonblocking(true)?;
    let peer_socket_tokio = tokio::net::UdpSocket::from_std(peer_socket)?;
    let frames = Arc::new(Mutex::new(Vec::new()));
    let echo = Arc::new(Mutex::new(0usize));
    let stop_peer = Arc::new(AtomicBool::new(false));
    let peer_frames = frames.clone();
    let echo_peer = echo.clone();
    let stop_peer_task = stop_peer.clone();
    let peer_task = tokio::spawn(async move {
        if std::env::var_os("GUI_SMOKE_OUTBOUND").is_some() {
            return peer_outbound(peer_socket_tokio, peer_frames, echo_peer, stop_peer_task).await;
        }
        acceptor_peer(
            peer_socket_tokio,
            rx_announcement,
            peer_frames,
            echo_peer,
            stop_peer_task,
        )
        .await
    });

    let view = wait_for_registered_peer(&ctx, Duration::from_secs(60)).await?;
    println!(
        "PEER_REGISTERED rid={} vip={:?} mac={:?} route={:?} rx={} tx={}",
        view.rid, view.vip, view.peer_mac, view.route, view.rx_bytes, view.tx_bytes
    );
    ensure!(
        view.route.as_deref() == Some("ENET"),
        "the registered peer route must say ENET: {:?}",
        view.route
    );
    if std::env::var_os("GUI_SMOKE_OUTBOUND").is_none() {
        let limit = Instant::now() + Duration::from_secs(5);
        while !RELAY_CLOSED.load(Ordering::SeqCst) {
            ensure!(
                Instant::now() < limit,
                "the wait for the relay goes on after a direct link"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        println!("RELAY_WAIT_ENDED");
    }
    let duplicated = IpcCommand::JoinNetwork {
        network_name: NETWORK.to_string(),
        password: NETWORK_PASSWORD.to_string(),
    };
    if std::env::var_os("INBOUND_SELECTIVE_LEAVE").is_some() {
        let join_b = IpcCommand::JoinNetwork {
            network_name: NETWORK_B.to_string(),
            password: NETWORK_PASSWORD.to_string(),
        };
        let response = client_conn.send_command(&join_b).await?;
        ensure!(
            matches!(response, IpcResponse::Success { .. }),
            "{response:?}"
        );
        let IpcResponse::PresenceSnapshot { memberships, .. } = client_conn
            .send_command(&IpcCommand::PresenceSnapshot)
            .await?
        else {
            bail!("membership snapshot unavailable");
        };
        ensure!(memberships.len() == 2);
        for (name, nid) in [(NETWORK, NID), (NETWORK_B, NID_B)] {
            ensure!(memberships.iter().any(|network| network.name == name
                && network.nid == format!("{:032x}", u128::from_le_bytes(nid))));
        }
    }
    let response = client_conn.send_command(&duplicated).await?;
    ensure!(
        matches!(response, IpcResponse::Success { .. }),
        "{response:?}"
    );
    ensure!(
        wait_for_registered_peer(&ctx, Duration::from_secs(1))
            .await?
            .rid
            == PEER_RID
    );

    let rx_before = peer_rx(&ctx);

    let snapshot = ctx.handle(IpcCommand::PresenceSnapshot).await;
    match snapshot {
        IpcResponse::PresenceSnapshot { peers, .. } => {
            let link = peers
                .iter()
                .find(|p| p.rid == PEER_RID)
                .ok_or_else(|| anyhow!("the peer disappeared from the presence snapshot"))?;
            println!(
                "SNAPSHOT listed={} presence={:?} channel={:?} route={:?}",
                link.listed, link.presence, link.channel, link.route
            );
            ensure!(
                link.channel == Channel::Authenticated,
                "the snapshot must not say authenticated before the channel: {:?}",
                link.channel
            );
        }
        other_value => bail!("unexpected snapshot: {other_value:?}"),
    }

    let p2 = test_frame(0xa5, VIP_ME, PEER_VIP);
    let plane = ctx
        .plane
        .lock()
        .await
        .clone()
        .ok_or_else(|| anyhow!("plane missing"))?;
    let observer = match plane.tap.device.as_ref() {
        rustmin_vpn::tunnel::tap::AnyTap::Linux(tap) => {
            println!("REAL_TAP interface={}", tap.name());
            Some(TapObserver::open(tap.name())?)
        }
        rustmin_vpn::tunnel::tap::AnyTap::Mock(_) => None,
    };
    let send = |frame: Vec<u8>| {
        let observer = observer.as_ref();
        let tap = plane.tap.device.as_ref();
        async move {
            match (observer, tap) {
                (Some(capture), _) => capture.send(&frame),
                (_, rustmin_vpn::tunnel::tap::AnyTap::Mock(tap)) => {
                    tap.inject_inbound(frame).await?;
                    Ok(())
                }
                _ => bail!("TAP observer unavailable"),
            }
        }
    };
    let check_return = |expected: Vec<u8>| {
        let observer = observer.as_ref();
        let tap = plane.tap.device.as_ref();
        async move {
            match (observer, tap) {
                (Some(capture), _) => capture.wait_for(&expected).await?,
                (_, rustmin_vpn::tunnel::tap::AnyTap::Mock(tap)) => {
                    let received =
                        tokio::time::timeout(Duration::from_secs(5), tap.recv_outbound())
                            .await?
                            .ok_or_else(|| anyhow!("MockTap closed"))?;
                    ensure!(received == expected, "return frame differs");
                }
                _ => bail!("TAP observer unavailable"),
            }
            Ok(())
        }
    };
    send(p2.clone()).await?;
    let found = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            {
                let guard = frames.lock().expect("frames");
                if guard.iter().any(|frame_bytes| **frame_bytes == p2) {
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| anyhow!("the peer did not receive the daemon's exact frame within 15 s"))?;
    ensure!(found, "exact frame not observed on the peer");
    println!("TRAFFIC_DAEMON_TO_PEER_OK bytes={}", p2.len());
    check_return(invert_frame(&p2)).await?;
    println!("TAP_ECHO_EXACT bytes={}", p2.len());

    let observed_echo = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if *echo.lock().expect("echo") >= 1 {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| anyhow!("the peer echo did not come back within 15 s"))?;
    ensure!(observed_echo, "echo not observed");
    let rx_after = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let now = peer_rx(&ctx);
            if now > rx_before {
                return now;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .map_err(|_| anyhow!("the channel counters did not rise with the echo within 10 s"))?;
    println!("TRAFFIC_TO_DAEMON_OK rx_before={rx_before} rx_after={rx_after}");

    if std::env::var_os("INBOUND_REFUSED_LEAVE").is_some() {
        let IpcResponse::PresenceSnapshot { network_ids, .. } = client_conn
            .send_command(&IpcCommand::PresenceSnapshot)
            .await?
        else {
            bail!("snapshot unavailable")
        };
        let leave = IpcCommand::LeaveNetwork {
            network_id: network_ids[NETWORK],
        };
        let (outbound, other_value) = tokio::join!(client_conn.send_command(&leave), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            ctx.handle(duplicated.clone()).await
        });
        ensure!(matches!(outbound?, IpcResponse::Error { code: 503, .. }));
        ensure!(matches!(other_value, IpcResponse::Success { .. }));
        let IpcResponse::PresenceSnapshot {
            networks, powered, ..
        } = client_conn
            .send_command(&IpcCommand::PresenceSnapshot)
            .await?
        else {
            bail!("snapshot after refusal unavailable")
        };
        ensure!(powered && networks == [NETWORK]);
        ensure!(plane.link(PEER_RID).is_some_and(|link| !link.dead));
        println!("REFUSED_LEAVE_KEPT_NETWORK_AND_CHANNEL");
    }

    if std::env::var_os("INBOUND_NETWORK_CHANGE").is_some() {
        let IpcResponse::PresenceSnapshot { network_ids, .. } = client_conn
            .send_command(&IpcCommand::PresenceSnapshot)
            .await?
        else {
            bail!("snapshot unavailable")
        };
        let response = client_conn
            .send_command(&IpcCommand::LeaveNetwork {
                network_id: network_ids[NETWORK],
            })
            .await?;
        ensure!(
            matches!(response, IpcResponse::Success { .. }),
            "{response:?}"
        );
        ensure!(plane.link(PEER_RID).is_none());
        let response = client_conn
            .send_command(&IpcCommand::SwitchPower { enable: true })
            .await?;
        ensure!(
            matches!(response, IpcResponse::Success { .. }),
            "{response:?}"
        );
        let response = client_conn
            .send_command(&IpcCommand::JoinNetwork {
                network_name: NETWORK_B.to_string(),
                password: NETWORK_PASSWORD.to_string(),
            })
            .await?;
        ensure!(
            matches!(response, IpcResponse::Success { .. }),
            "{response:?}"
        );
        let IpcResponse::PresenceSnapshot {
            networks, powered, ..
        } = client_conn
            .send_command(&IpcCommand::PresenceSnapshot)
            .await?
        else {
            bail!("snapshot after switch unavailable")
        };
        ensure!(powered && networks == [NETWORK_B]);
        println!("INBOUND_B_AFTER_CONFIRMED_LEAVE_A");
    }

    let gui_output = std::env::var_os("GUI_SMOKE_OUTBOUND").is_some();
    if !gui_output {
        decoy.set_read_timeout(Some(Duration::from_millis(500)))?;
        let without_wrong_probe = match decoy.recv(&mut decoy_buf) {
            Err(ref e) => {
                let kind = e.kind();
                kind == std::io::ErrorKind::WouldBlock || kind == std::io::ErrorKind::TimedOut
            }
            Ok(n) => {
                eprintln!("DECOY_RECEIVED {n} bytes");
                false
            }
        };
        ensure!(
            without_wrong_probe,
            "the wrong CID must not make the daemon probe the decoy: data arrived on {}",
            decoy_endpoint
        );
        println!("WRONG_CID_CONTROL_OK decoy={decoy_endpoint} without traffic");
    }
    if std::env::var_os("INBOUND_SELECTIVE_LEAVE").is_some() {
        let IpcResponse::PresenceSnapshot { network_ids, .. } = client_conn
            .send_command(&IpcCommand::PresenceSnapshot)
            .await?
        else {
            bail!("network snapshot unavailable")
        };
        ensure!(network_ids.len() == 2);
        let leave_a = IpcCommand::LeaveNetworkByNid {
            nid: format!("{:032x}", u128::from_le_bytes(NID)),
        };
        let absent = client_conn
            .send_command(&IpcCommand::LeaveNetworkByNid {
                nid: format!("{:032x}", u128::from_le_bytes([0xFE; 16])),
            })
            .await?;
        ensure!(
            matches!(absent, IpcResponse::Error { code: 409, .. }),
            "{absent:?}"
        );
        let mut exclusive = Vec::new();
        for (rid, vip, network, mark) in [
            (RID_A, VIP_A, NETWORK, 0x41),
            (RID_B, VIP_B, NETWORK_B, 0x42),
        ] {
            tokio::time::timeout(Duration::from_secs(4), async {
                loop {
                    if matches!(client_conn.send_command(&IpcCommand::PresenceSnapshot).await?,
                        IpcResponse::PresenceSnapshot { memberships, .. } if memberships.iter()
                            .filter(|m| m.peers.contains(&rid)).map(|m| m.name.as_str()).eq([network]))
                    {
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            })
            .await??;
            let mut remote = open_peer_fixture(&plane, rid, vip).await?;
            let forward = test_frame(mark, VIP_ME, vip);
            send(forward.clone()).await?;
            let got = tokio::time::timeout(Duration::from_secs(3), remote.receive_frame())
                .await?
                .ok_or_else(|| anyhow!("exclusive peer did not receive a frame"))?;
            ensure!(got == forward);
            let back = test_frame(mark + 8, vip, VIP_ME);
            ensure!(remote.enqueue(back.clone()));
            check_return(back.clone()).await?;
            println!(
                "EXCLUSIVE_BEFORE rid={rid} route=TCP bytes={} out={} back={}",
                forward.len(),
                frame_hash(&got),
                frame_hash(&back)
            );
            exclusive.push(remote);
        }
        if std::env::var_os("INBOUND_GROUPS").is_some() {
            ensure!(observer.is_some(), "INBOUND_GROUPS needs a real TAP");
            let multicast = [224, 0, 2, 60];
            let mac_multicast = [1, 0, 94, 0, 2, 60];
            for (ip, mac) in [(multicast, mac_multicast), ([255; 4], [255; 6])] {
                let forward = group_frame(VIP_ME, ip, mac, 0x88);
                send(forward.clone()).await?;
                for remote in &mut exclusive {
                    let frame =
                        tokio::time::timeout(Duration::from_secs(2), remote.receive_frame())
                            .await?;
                    ensure!(frame.as_ref() == Some(&forward), "the group is different");
                }
            }

            let udp = tokio::net::UdpSocket::bind(("0.0.0.0", 4445)).await?;
            udp.join_multicast_v4(multicast.into(), VIP_ME.into())?;
            let back = group_frame(VIP_A, multicast, mac_multicast, 0x89);
            ensure!(exclusive[0].enqueue(back.clone()));
            check_return(back.clone()).await?;
            let mut payload = [0u8; 64];
            let (n, origin_addr) =
                tokio::time::timeout(Duration::from_secs(2), udp.recv_from(&mut payload)).await??;
            ensure!(
                origin_addr.ip() == std::net::IpAddr::from(VIP_A),
                "the source VIP is different"
            );
            ensure!(
                payload[..n] == [0x89; 18],
                "the UDP payload of the multicast is different"
            );
            ensure!(
                tokio::time::timeout(Duration::from_millis(150), udp.recv_from(&mut payload))
                    .await
                    .is_err(),
                "multicast duplicate",
            );
            let reflected = tokio::time::timeout(Duration::from_millis(150), async {
                while let Some(frame) = exclusive[1].receive_frame().await {
                    if frame == back {
                        return true;
                    }
                }
                false
            })
            .await;
            ensure!(
                !matches!(reflected, Ok(true)),
                "multicast received from a peer was reflected"
            );
            println!("TAP_GROUPS multicast_udp=18 two_peers=true");
        }
        if let Ok(mode) = std::env::var("INBOUND_REJOIN") {
            if mode != "after-leave" {
                prove_rejoin(&mut client_conn, &ctx, &broker, &mode).await?;
                stop_peer.store(true, Ordering::SeqCst);
                daemon.stop().await?;
                return Ok(());
            }
        }
        let id_b = network_ids[NETWORK_B];
        if let Some(dir) = std::env::var_os("GUI_LEAVE_DIR") {
            std::fs::write(std::path::PathBuf::from(dir).join("two-networks"), "")?;
            tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    if matches!(
                        client_conn.send_command(&IpcCommand::PresenceSnapshot).await?,
                        IpcResponse::PresenceSnapshot { networks, .. } if networks == [NETWORK_B]
                    ) {
                        return Ok::<_, anyhow::Error>(());
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await??;
            println!("WINDOW_LEAVE_A_CONFIRMED");
            wait_for_observer("release-second-leave").await?;
        } else {
            let response = client_conn.send_command(&leave_a).await?;
            ensure!(
                matches!(response, IpcResponse::Success { .. }),
                "{response:?}"
            );
        }
        let IpcResponse::PresenceSnapshot {
            networks, powered, ..
        } = client_conn
            .send_command(&IpcCommand::PresenceSnapshot)
            .await?
        else {
            bail!("snapshot after leave unavailable")
        };
        ensure!(powered && networks == [NETWORK_B]);
        ensure!(plane
            .link(PEER_RID)
            .is_some_and(|link| !link.dead && link.route.as_deref() == Some("ENET")));
        let later = test_frame(0x37, VIP_ME, PEER_VIP);
        send(later.clone()).await?;
        check_return(invert_frame(&later)).await?;
        println!("AFTER_LEAVE_A_B_ENET_ECHO_EXACT bytes={}", later.len());
        ensure!(plane.link(RID_A).is_none());
        ensure!(plane.link(RID_B).is_some_and(|link| !link.dead));
        let new_a = test_frame(0x81, VIP_ME, VIP_A);
        send(new_a.clone()).await?;
        let received_a =
            tokio::time::timeout(Duration::from_millis(300), exclusive[0].receive_frame()).await;
        ensure!(!matches!(received_a, Ok(Some(frame)) if frame == new_a));
        let from_a = test_frame(0x82, VIP_A, VIP_ME);
        let _ = exclusive[0].enqueue(from_a.clone());
        let delivery_a =
            tokio::time::timeout(Duration::from_millis(300), check_return(from_a)).await;
        ensure!(!matches!(delivery_a, Ok(Ok(()))));
        println!("EXCLUSIVE_A_REVOKED rid={RID_A} new_frames=0");
        let to_b = test_frame(0x83, VIP_ME, VIP_B);
        send(to_b.clone()).await?;
        let received_b = tokio::time::timeout(Duration::from_secs(3), async {
            while let Some(frame) = exclusive[1].receive_frame().await {
                if std::env::var_os("INBOUND_GROUPS").is_none()
                    || frame.get(12..14) != Some(&[0x08, 0x00])
                    || frame.get(23) != Some(&2)
                {
                    return Ok(frame);
                }
            }
            Err(anyhow!("peer B lost traffic"))
        })
        .await??;
        ensure!(received_b == to_b);
        let from_b = test_frame(0x84, VIP_B, VIP_ME);
        ensure!(exclusive[1].enqueue(from_b.clone()));
        check_return(from_b.clone()).await?;
        println!(
            "EXCLUSIVE_B_KEPT rid={RID_B} route=TCP bytes={} out={} back={}",
            to_b.len(),
            frame_hash(&received_b),
            frame_hash(&from_b)
        );
        if let Ok(mode) = std::env::var("INBOUND_REJOIN") {
            ensure!(mode == "after-leave");
            prove_rejoin(&mut client_conn, &ctx, &broker, &mode).await?;
            stop_peer.store(true, Ordering::SeqCst);
            daemon.stop().await?;
            return Ok(());
        }
        let response = client_conn
            .send_command(&IpcCommand::LeaveNetwork { network_id: id_b })
            .await?;
        ensure!(
            matches!(response, IpcResponse::Success { .. }),
            "{response:?}"
        );
        let IpcResponse::PresenceSnapshot {
            networks,
            powered,
            peers,
            ..
        } = client_conn
            .send_command(&IpcCommand::PresenceSnapshot)
            .await?
        else {
            bail!("final snapshot unavailable")
        };
        ensure!(!powered && networks.is_empty() && peers.is_empty());
        ensure!(plane.link(PEER_RID).is_none());
        ensure!(plane.link(RID_B).is_none());
        println!("LAST_LEAVE_WITHOUT_CHANNEL");
    }
    wait_for_observer("release-shutdown").await?;
    stop_peer.store(true, Ordering::SeqCst);
    let _ = tokio::time::timeout(Duration::from_secs(5), peer_task).await;
    let _ = client_conn.send_command(&IpcCommand::Disconnect).await;
    daemon.stop().await?;
    drop(broker);
    let _ = std::fs::remove_file(&sock);
    println!(
        "{}",
        if gui_output {
            "GUI_CONNECT_OK"
        } else {
            "DAEMON_ACCEPTOR_OK"
        }
    );
    Ok(())
}
async fn wait_for_nat_file(dir: &std::path::Path, name: &str) -> Result<String> {
    tokio::time::timeout(Duration::from_secs(45), async {
        loop {
            if let Ok(data) = std::fs::read_to_string(dir.join(name)) {
                return data;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
    })
    .await
    .map_err(|_| anyhow!("NAT file missing: {name}"))
}

async fn nat_middle(dir: &std::path::Path) -> Result<()> {
    use rustmin_vpn::nat::ues::{TestServer, BASE_PORT, PORT_COUNT};
    let mut ues_a = TestServer::start([198, 51, 100, 2], BASE_PORT, PORT_COUNT)?;
    let mut ues_b = TestServer::start([192, 0, 2, 2], BASE_PORT, PORT_COUNT)?;
    ues_a.serve(true)?;
    ues_b.serve(true)?;
    std::fs::write(dir.join("ready_middle"), "")?;
    let mapped = wait_for_nat_file(dir, "map-b").await?.parse()?;
    let rsa = openssl::rsa::Rsa::private_key_from_pem(&std::fs::read(dir.join("key.pem"))?)?;
    let (announcement, _) = mpsc::unbounded_channel();
    let broker = run_broker(
        rsa,
        PeerAddresses2 {
            udp: mapped,
            decoy: mapped,
        },
        Arc::new(AtomicBool::new(false)),
        announcement,
    )?;
    std::fs::write(dir.join("broker-ready"), "")?;
    wait_for_nat_file(dir, "end").await?;
    drop(broker);
    ues_a.shutdown();
    ues_b.shutdown();
    Ok(())
}

fn check_tap_route(vip: [u8; 4], name: &str) -> Result<()> {
    let ip = std::net::Ipv4Addr::from(vip).to_string();
    let route = std::process::Command::new("ip")
        .args(["-j", "route", "get", &ip])
        .output()?;
    ensure!(route.status.success(), "TAP route unavailable");
    let json: serde_json::Value = serde_json::from_slice(&route.stdout)?;
    ensure!(
        json[0]["dev"].as_str() == Some(name),
        "route does not go through the TAP: {json}"
    );
    println!("NAT_TAP_ROUTE {json}");
    Ok(())
}

const PAYLOAD_A: &[u8; 1024] = &[0x36; 1024];
const PAYLOAD_B: &[u8; 1536] = &[0xa5; 1536];

async fn nat_traffic(dir: &std::path::Path, side_a: bool) -> Result<()> {
    let (vip, peer, port) = if side_a {
        (VIP_ME, PEER_VIP, 36361)
    } else {
        (PEER_VIP, VIP_ME, 36362)
    };
    let socket = tokio::net::UdpSocket::bind((std::net::Ipv4Addr::from(vip), port)).await?;
    let another = (
        std::net::Ipv4Addr::from(peer),
        if side_a { 36362 } else { 36361 },
    );
    socket.connect(another).await?;
    let mut bytes = [0; 2048];
    if side_a {
        ensure!(socket.send(PAYLOAD_A).await? == PAYLOAD_A.len());
        let n = tokio::time::timeout(Duration::from_secs(10), socket.recv(&mut bytes)).await??;
        ensure!(&bytes[..n] == PAYLOAD_B, "payload B is different");
        println!("NAT_A_PAYLOAD_OK bytes={n}");
    } else {
        std::fs::write(dir.join("peer-ready"), "")?;
        let n = tokio::time::timeout(Duration::from_secs(15), socket.recv(&mut bytes)).await??;
        ensure!(&bytes[..n] == PAYLOAD_A, "payload A is different");
        ensure!(socket.send(PAYLOAD_B).await? == PAYLOAD_B.len());
        println!("NAT_B_PAYLOAD_OK bytes={n}");
    }
    Ok(())
}

async fn peer_nat(dir: &std::path::Path) -> Result<()> {
    use rustmin_vpn::datapath::{DataPlane, LocalTap};
    use rustmin_vpn::ethernet::NodeAddr;
    use rustmin_vpn::nat::ues::{discover, BASE_PORT, PORT_COUNT};
    use rustmin_vpn::tunnel::{
        netlink::InterfaceConfigurator,
        tap::{AnyTap, LinuxTap},
    };
    let tap = LinuxTap::open("testpeer")?;
    InterfaceConfigurator::set_mac_address("testpeer", mac_for_vip(PEER_VIP))?;
    InterfaceConfigurator::set_ip_and_netmask("testpeer", PEER_VIP.into(), [255, 0, 0, 0].into())?;
    InterfaceConfigurator::set_up("testpeer")?;
    check_tap_route(VIP_ME, "testpeer")?;
    let plane = Arc::new(DataPlane::new(
        NodeAddr::new(mac_for_vip(PEER_VIP), PEER_VIP),
        PEER_RID,
        Arc::new(LocalTap {
            device: Arc::new(AnyTap::Linux(tap)),
            mtu: 1500,
        }),
    ));
    wait_for_nat_file(dir, "ready_middle").await?;
    let udp = UdpSocket::bind("0.0.0.0:0")?;
    let mut draw = [0; 38];
    openssl::rand::rand_bytes(&mut draw)?;
    let map = tokio::task::block_in_place(|| {
        discover(
            &udp,
            &[[198, 51, 100, 2], [192, 0, 2, 2]],
            &draw,
            BASE_PORT,
            PORT_COUNT,
            Duration::from_secs(3),
            None,
        )
    })
    .ok_or_else(|| anyhow!("UES did not discover mapping B"))?;
    ensure!(map.endpoint.ip() == std::net::Ipv4Addr::new(192, 0, 2, 1));
    std::fs::write(dir.join("map-b.tmp"), map.endpoint.to_string())?;
    std::fs::rename(dir.join("map-b.tmp"), dir.join("map-b"))?;
    std::fs::write(dir.join("ready_cli_b"), "")?;
    println!(
        "NAT_MAPPED internal={} external={}",
        udp.local_addr()?,
        map.endpoint
    );
    udp.set_read_timeout(None)?;
    udp.set_nonblocking(true)?;
    let udp = tokio::net::UdpSocket::from_std(udp)?;
    let mut data = [0; PUNCH_SIZE + 1];
    let (n, origin_addr) =
        tokio::time::timeout(Duration::from_secs(30), udp.recv_from(&mut data)).await??;
    ensure!(origin_addr.ip() == std::net::Ipv4Addr::new(198, 51, 100, 1));
    ensure!(Punch::from_bytes(&data[..n], OUTBOUND_NONCE)?.marker == PUNCH_PROBE);
    wait_for_observer("release-punch").await?;
    let mut attempt = UdpAttempt::new(udp, PunchRole::Acceptor, OUTBOUND_NONCE)?;
    attempt.add_candidate(origin_addr);
    attempt.send_punch(origin_addr, PUNCH_CHOSEN).await?;
    let channel = attempt
        .connect_enet(origin_addr, ChannelConfig::default())
        .await?;
    let (r, w) = EnetAdapter::new(channel).split();
    plane
        .accept_link(r, w, RID_ME, VIP_ME, PeerSecret::new(PEER_SECRET.to_vec())?)
        .await?;
    println!("NAT_SH_OK remote={origin_addr} transport=ENET");
    let reader = plane
        .clone()
        .spawn_tap_reader(Arc::new(AtomicBool::new(true)));
    nat_traffic(dir, false).await?;
    wait_for_nat_file(dir, "traffic-checked").await?;
    reader.abort();
    plane.close();
    Ok(())
}

async fn daemon_nat(dir: &std::path::Path) -> Result<()> {
    wait_for_nat_file(dir, "broker-ready").await?;
    let sock = std::path::PathBuf::from(std::env::var("GUI_SMOKE_DIR")?).join("d.sock");
    let mut daemon = Daemon::new(Config::default()).with_ipc_socket(sock.clone());
    let ctx = daemon.context();
    *ctx.forced_identity.lock().await = Some(rustmin_vpn::client::identity::DeviceIdentity {
        rid: RID_ME,
        vip: VIP_ME,
        server: [198, 51, 100, 2],
        name: "daemon-nat".into(),
        companion: [1; 16],
        credential: MY_CREDENTIAL.to_vec(),
        legacy_credential: None,
    });
    *ctx.control_key_modulus.lock().await = Some(std::fs::read(dir.join("modulus"))?);
    daemon.start().await?;
    let mut ipc = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Ok(client_conn) = IpcClient::connect(&sock).await {
                break client_conn;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?;
    let up = ipc
        .send_command(&IpcCommand::SwitchPower { enable: true })
        .await?;
    ensure!(matches!(up, IpcResponse::Success { .. }), "{up:?}");
    let inbound = ipc
        .send_command(&IpcCommand::JoinNetwork {
            network_name: NETWORK.into(),
            password: NETWORK_PASSWORD.into(),
        })
        .await?;
    ensure!(
        matches!(inbound, IpcResponse::Success { .. }),
        "{inbound:?}"
    );
    let plane = ctx
        .plane
        .lock()
        .await
        .clone()
        .ok_or_else(|| anyhow!("plane missing"))?;
    let rustmin_vpn::tunnel::tap::AnyTap::Linux(tap) = plane.tap.device.as_ref() else {
        bail!("the NAT proof needs a real TAP in the daemon");
    };
    check_tap_route(PEER_VIP, tap.name())?;
    std::fs::write(dir.join("ready_cli_a"), "")?;
    let link = wait_for_registered_peer(&ctx, Duration::from_secs(25)).await?;
    ensure!(link.route.as_deref() == Some("ENET"));
    wait_for_nat_file(dir, "peer-ready").await?;
    nat_traffic(dir, true).await?;
    std::fs::write(dir.join("traffic-checked"), "")?;
    wait_for_observer("release-shutdown").await?;
    daemon.stop().await?;
    Ok(())
}

#[ignore = "run by the harness nat_two_production"]
#[tokio::test(flavor = "multi_thread")]
async fn role_two_nats() -> Result<()> {
    let dir = std::path::PathBuf::from(std::env::var("GUI_NAT_DIR")?);
    match std::env::var("GUI_NAT_ROLE")?.as_str() {
        "middle" => nat_middle(&dir).await,
        "cli_a" => daemon_nat(&dir).await,
        "cli_b" => peer_nat(&dir).await,
        another => bail!("invalid NAT role: {another}"),
    }
}
