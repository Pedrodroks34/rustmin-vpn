use super::*;
use crate::client::identity::DeviceIdentity;
use crate::datapath::DataPlane;
use crate::ethernet::{mac_for_vip, NodeAddr};
use crate::peer::link::{split_tcp, PeerLink, PeerLinkParams};
use crate::protocol::control::{
    ClientOp, ServerOp, TAG_CONTEXT, TAG_ERROR_CODE, TAG_MANAGE_CONTAINER, TAG_MEMBERSHIP,
    TAG_NETWORK_ACTION, TAG_NETWORK_RESPONSE_CONTAINER, TAG_SERVER_TEXT,
};
use crate::protocol::tlv::{TlvEncoder, TlvMessage, TlvTag};
use crate::session::secure_session::{
    accept_server, Authenticator, PrivateKey, SecureSession, ShCredential, ShServer,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::TcpStream;
use std::sync::atomic::AtomicU8;

#[path = "control_hardening_tests.rs"]
mod control_hardening_tests;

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
const TAG_MEMBER_UPSERT: TlvTag = TlvTag(0x0000_131e);
const TAG_JOIN_REQUEST: TlvTag = TlvTag(0x0000_131c);
const TAG_BLOB_SH: TlvTag = TlvTag(0x0a00_030e);
const TAG_REQUEST_ID: TlvTag = TlvTag(0x0200_0340);
const TAG_SEQUENCE: TlvTag = TlvTag(0x0100_03be);
const TAG_JOIN_STATUS: TlvTag = TlvTag(0x0200_0303);

const PORT: u16 = crate::client::control_flow::OFFICIAL_PORT;
const CREDENTIAL: &[u8] = b"test-credential";
const OWN_RID: u64 = 3_700_001;
const OWN_VIP: [u8; 4] = [26, 37, 0, 1];

const NETWORK_A: &str = "network-a";
const NETWORK_B: &str = "network-b";
const NETWORK_C: &str = "network-c";
const NID_A: [u8; 16] = [0xA7; 16];
const NID_B: [u8; 16] = [0xB7; 16];
const NID_C: [u8; 16] = [0xC7; 16];
const PASSWORD_A: &str = "password-a";
const PASSWORD_B: &str = "password-b";
const PASSWORD_C: &str = "password-c";

const RID_PA: u64 = 3_700_011;
const RID_PB: u64 = 3_700_012;
const RID_PS: u64 = 3_700_013;
const RID_PA2: u64 = 3_700_014;
const VIP_PA: [u8; 4] = [26, 37, 0, 11];
const VIP_PB: [u8; 4] = [26, 37, 0, 12];
const VIP_PS: [u8; 4] = [26, 37, 0, 13];
const VIP_PA2: [u8; 4] = [26, 37, 0, 14];

const TOTAL: usize = 1_000_000;
const CHUNK: usize = 1_000;
const WINDOW: usize = 25;

fn test_rsa() -> openssl::rsa::Rsa<openssl::pkey::Private> {
    static DER: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let der = DER.get_or_init(|| {
        openssl::rsa::Rsa::generate(1536)
            .unwrap()
            .private_key_to_der()
            .unwrap()
    });
    openssl::rsa::Rsa::private_key_from_der(der).unwrap()
}

fn next_address() -> [u8; 4] {
    static N: AtomicU8 = AtomicU8::new(1);
    [127, 37, 0, N.fetch_add(1, Ordering::SeqCst)]
}

fn opcode(plain: &[u8]) -> Option<u32> {
    TlvMessage::parse(plain).ok()?.get_u32(CLIENT_DIRECTION)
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

fn msg_login_complete() -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::LoginComplete as u32)
        .unwrap();
    enc.int32(TAG_SERVER_ID, 0x3737).unwrap();
    enc.into_inner()
}

fn msg_heartbeat() -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::Heartbeat as u32)
        .unwrap();
    enc.into_inner()
}

fn msg_snapshot(e: &BrokerState, extra_networks: &[(&str, [u8; 16])]) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::Networks as u32)
        .unwrap();
    enc.open(TAG_SNAPSHOT_CONTAINER).unwrap();
    enc.int32(TAG_VIP, u32::from_be_bytes(OWN_VIP)).unwrap();
    enc.buffer(TAG_COMPANION, &[0x5c; 16]).unwrap();
    let mut visible: BTreeSet<[u8; 16]> = e.count_value.clone();
    for (name, (nid, _)) in &e.network_set {
        if e.count_value.contains(nid) {
            enc.open(TAG_NETWORK_CONTAINER).unwrap();
            enc.guid(TAG_NID, nid).unwrap();
            enc.text(TAG_NETWORK_NAME, name).unwrap();
            let role = !e.applicant_in.contains(nid);
            enc.int32(TAG_ROLE, role.into()).unwrap();
            e.chat.list_network(&mut enc, nid);
            enc.close().unwrap();
        }
    }
    for (name, nid) in extra_networks {
        visible.insert(*nid);
        enc.open(TAG_NETWORK_CONTAINER).unwrap();
        enc.guid(TAG_NID, nid).unwrap();
        enc.text(TAG_NETWORK_NAME, name).unwrap();
        enc.int32(TAG_ROLE, 1).unwrap();
        enc.close().unwrap();
    }
    for (rid, vip, nids) in &e.links {
        let active_items: Vec<&[u8; 16]> = nids.iter().filter(|n| visible.contains(*n)).collect();
        if active_items.is_empty() {
            continue;
        }
        if !active_items.iter().all(|nid| e.applicant_in.contains(*nid)) {
            enc.open(TAG_PEER_ENTRY).unwrap();
            enc.int64(TAG_RID, *rid).unwrap();
            enc.int32(TAG_VIP, u32::from_be_bytes(*vip)).unwrap();
            enc.text(TAG_NODE_NAME, &format!("peer-{rid}")).unwrap();
            enc.close().unwrap();
        }
        for nid in active_items {
            enc.open(TAG_MEMBERSHIP).unwrap();
            enc.guid(TAG_NID, nid).unwrap();
            enc.int64(TAG_RID, *rid).unwrap();
            enc.int32(TAG_ROLE, 1).unwrap();
            enc.close().unwrap();
        }
    }
    enc.close().unwrap();
    enc.into_inner()
}

fn msg_member_upsert(nid: [u8; 16], rid: u64, vip: [u8; 4]) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::NetworksChanges as u32)
        .unwrap();
    enc.open(TAG_CHANGES).unwrap();
    enc.open(TAG_MEMBER_UPSERT).unwrap();
    enc.guid(TAG_NID, &nid).unwrap();
    enc.int64(TAG_RID, rid).unwrap();
    enc.int32(TAG_VIP, u32::from_be_bytes(vip)).unwrap();
    enc.text(TAG_NODE_NAME, &format!("peer-{rid}")).unwrap();
    enc.text(TAG_SERVER_TEXT, "127.0.0.1").unwrap();
    enc.int32(TAG_ROLE, 1).unwrap();
    enc.int32(TAG_PRESENCE, 1).unwrap();
    enc.close().unwrap();
    enc.close().unwrap();
    enc.into_inner()
}

fn msg_join_response_with_snapshot(
    e: &BrokerState,
    request_id_value: u64,
    name: &str,
    nid: [u8; 16],
) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::NetworkResponse as u32)
        .unwrap();
    enc.open(TAG_NETWORK_RESPONSE_CONTAINER).unwrap();
    enc.int32(TAG_NETWORK_ACTION, 2).unwrap();
    enc.int64(TAG_REQUEST_ID, request_id_value).unwrap();
    enc.open(TAG_SNAPSHOT_CONTAINER).unwrap();
    enc.open(TAG_NETWORK_CONTAINER).unwrap();
    enc.guid(TAG_NID, &nid).unwrap();
    enc.text(TAG_NETWORK_NAME, name).unwrap();
    enc.int32(TAG_ROLE, 1).unwrap();
    enc.close().unwrap();
    let members: Vec<_> = e
        .links
        .iter()
        .filter(|(_, _, nids)| nids.contains(&nid))
        .collect();
    for (rid, vip, _) in &members {
        enc.open(TAG_PEER_ENTRY).unwrap();
        enc.int64(TAG_RID, *rid).unwrap();
        enc.int32(TAG_VIP, u32::from_be_bytes(*vip)).unwrap();
        enc.text(TAG_NODE_NAME, &format!("peer-{rid}")).unwrap();
        enc.close().unwrap();
    }
    for (rid, _, _) in &members {
        enc.open(TAG_MEMBERSHIP).unwrap();
        enc.guid(TAG_NID, &nid).unwrap();
        enc.int64(TAG_RID, *rid).unwrap();
        enc.int32(TAG_ROLE, 1).unwrap();
        enc.close().unwrap();
    }
    enc.close().unwrap();
    enc.close().unwrap();
    enc.into_inner()
}

fn msg_join_response_without_snapshot(request_id_value: u64, name: &str, nid: [u8; 16]) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::NetworkResponse as u32)
        .unwrap();
    enc.open(TAG_NETWORK_RESPONSE_CONTAINER).unwrap();
    enc.int32(TAG_NETWORK_ACTION, 2).unwrap();
    enc.int64(TAG_REQUEST_ID, request_id_value).unwrap();
    enc.open(TAG_NETWORK_CONTAINER).unwrap();
    enc.guid(TAG_NID, &nid).unwrap();
    enc.text(TAG_NETWORK_NAME, name).unwrap();
    enc.int32(TAG_ROLE, 1).unwrap();
    enc.close().unwrap();
    enc.close().unwrap();
    enc.into_inner()
}

fn msg_join_step(id: u64, sequence: u32, status: u64, blob: &[u8]) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::JoinStep as u32)
        .unwrap();
    enc.open(TAG_JOIN_REQUEST).unwrap();
    // Like the official server.
    enc.int64(TAG_REQUEST_ID, id & 0xFFFF_FFFF).unwrap();
    enc.int32(TAG_SEQUENCE, sequence).unwrap();
    enc.int64(TAG_JOIN_STATUS, status).unwrap();
    enc.blob(TAG_BLOB_SH, blob).unwrap();
    enc.close().unwrap();
    enc.into_inner()
}

#[derive(Default)]
struct BrokerState {
    network_set: BTreeMap<String, ([u8; 16], String)>,
    count_value: BTreeSet<[u8; 16]>,
    links: Vec<(u64, [u8; 4], Vec<[u8; 16]>)>,
    refuse: BTreeSet<String>,
    hold: BTreeSet<String>,
    refuse_leave: bool,
    lose_leave_answer: bool,
    /// No answer to a leave, but the session goes on. The value says if the leave has an effect.
    silent_leave: Option<bool>,
    lose_joins: bool,
    replaced_at_login: bool,
    log: Vec<(u64, String)>,
    push_message: VecDeque<(u64, Vec<u8>)>,
    session: u64,
    join_via_37: bool,
    join_37_without_snapshot: bool,
    creation: CreationMode,
    creations: Vec<(String, bool, usize)>,
    creation_ids: Vec<(u64, u32)>,
    last_admin: bool,
    mute: bool,
    rename: RenameMode,
    renames: Vec<String>,
    chat: control_hardening_tests::chat_tests::ChatServer,
    /// The management requests as they came, and the code of a refusal.
    managed: Vec<Vec<(u32, Vec<u8>)>>,
    refuse_management: Option<u32>,
    /// The login lists this device as an applicant there, and the members without an address.
    applicant_in: BTreeSet<[u8; 16]>,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum RenameMode {
    #[default]
    Accept,
    Refuse,
    Silence,
}

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum CreationMode {
    #[default]
    Accept,
    Refuse,
    Silence,
}

type RaceState = Arc<std::sync::Mutex<BrokerState>>;

struct Broker {
    state: RaceState,
    close: Arc<AtomicBool>,
    address: [u8; 4],
    modulus: Vec<u8>,
    wire: Option<std::thread::JoinHandle<()>>,
}

impl Broker {
    fn new(
        network_set: &[(&str, [u8; 16], &str)],
        links: &[(u64, [u8; 4], &[[u8; 16]])],
    ) -> Broker {
        let rsa = test_rsa();
        let modulus = rsa.n().to_vec();
        let mut initial = BrokerState::default();
        for (name, nid, password) in network_set {
            initial
                .network_set
                .insert((*name).to_string(), (*nid, (*password).to_string()));
        }
        for (rid, vip, nids) in links {
            initial.links.push((*rid, *vip, nids.to_vec()));
        }
        let state: RaceState = Arc::new(std::sync::Mutex::new(initial));
        let (listener, address) = loop {
            let e = next_address();
            if let Ok(l) = std::net::TcpListener::bind((Ipv4Addr::from(e), PORT)) {
                break (l, e);
            }
        };
        listener.set_nonblocking(true).unwrap();
        let close = Arc::new(AtomicBool::new(false));
        let wire = {
            let state = state.clone();
            let close = close.clone();
            std::thread::spawn(move || loop {
                if close.load(Ordering::SeqCst) {
                    return;
                }
                match listener.accept() {
                    Ok((stream, _)) => {
                        let state = state.clone();
                        let close = close.clone();
                        let rsa = rsa.clone();
                        std::thread::spawn(move || {
                            if let Err(e) = serve(stream, rsa, state, close) {
                                eprintln!("BROKER_SESSION_ERROR {e:#}");
                            }
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => return,
                }
            })
        };
        Broker {
            state,
            close,
            address,
            modulus,
            wire: Some(wire),
        }
    }

    fn with_state<R>(&self, f: impl FnOnce(&mut BrokerState) -> R) -> R {
        f(&mut self.state.lock().unwrap())
    }

    fn session(&self) -> u64 {
        self.with_state(|e| e.session)
    }

    fn session_events(&self, session: u64) -> Vec<String> {
        self.with_state(|e| {
            e.log
                .iter()
                .filter(|(s, _)| *s == session)
                .map(|(_, t)| t.clone())
                .collect()
        })
    }

    fn push_message(&self, msg: Vec<u8>) {
        self.with_state(|e| {
            let s = e.session;
            e.push_message.push_back((s, msg));
        });
    }
}

impl Drop for Broker {
    fn drop(&mut self) {
        self.close.store(true, Ordering::SeqCst);
        if let Some(f) = self.wire.take() {
            let _ = f.join();
        }
    }
}

fn receive_one_message(
    s: &mut SecureSession<TcpStream, TcpStream>,
) -> Option<std::result::Result<Vec<u8>, ()>> {
    match s.receive() {
        Ok(m) => Some(Ok(m)),
        Err(e) => {
            let t = e.to_string();
            if t.contains("timed out") || t.contains("temporarily") || t.contains("WouldBlock") {
                None
            } else {
                Some(Err(()))
            }
        }
    }
}

fn wait_message(
    s: &mut SecureSession<TcpStream, TcpStream>,
    close: &AtomicBool,
) -> anyhow::Result<Vec<u8>> {
    loop {
        anyhow::ensure!(!close.load(Ordering::SeqCst), "broker closed");
        match receive_one_message(s) {
            Some(Ok(m)) if opcode(&m) == Some(ClientOp::Heartbeat as u32) => {
                s.send(&msg_heartbeat())?;
            }
            Some(Ok(m)) => return Ok(m),
            Some(Err(())) => anyhow::bail!("client session dropped"),
            None => {}
        }
    }
}

fn blob_of(m: &[u8]) -> anyhow::Result<Vec<u8>> {
    let msg = TlvMessage::parse(m)?;
    let c = msg
        .get_buffer(TAG_JOIN_REQUEST)
        .ok_or_else(|| anyhow::anyhow!("without container"))?
        .to_vec();
    let d = TlvMessage::parse(&c)?;
    Ok(d.get_buffer(TAG_BLOB_SH).unwrap_or(&[]).to_vec())
}

fn serve(
    stream: TcpStream,
    rsa: openssl::rsa::Rsa<openssl::pkey::Private>,
    state: RaceState,
    close: Arc<AtomicBool>,
) -> anyhow::Result<()> {
    stream.set_nonblocking(false)?;
    let clock = stream.try_clone()?;
    let reader = stream.try_clone()?;
    let mut secret_b = [0u8; 64];
    openssl::rand::rand_bytes(&mut secret_b)?;
    let mut salt = [0u8; 16];
    openssl::rand::rand_bytes(&mut salt)?;
    let auth = Authenticator {
        secret_bytes: Box::new(move |_p, _i| Some(ShCredential::Password(CREDENTIAL.to_vec()))),
    };
    let private_network = PrivateKey::from_rsa(rsa);
    let accepts = accept_server(
        reader,
        stream,
        vec![0u8; 65536],
        vec![0u8; 65536],
        &private_network,
        &auth,
        &salt,
        &secret_b,
    )
    .map_err(|e| anyhow::anyhow!("accept_server: {e}"))?;
    anyhow::ensure!(accepts.purpose == 4, "purpose {}", accepts.purpose);
    let mut s: SecureSession<TcpStream, TcpStream> = accepts.session;
    let login = s.receive().map_err(|e| anyhow::anyhow!("login: {e}"))?;
    anyhow::ensure!(opcode(&login) == Some(ClientOp::Login as u32));
    let id = {
        let mut e = state.lock().unwrap();
        e.session += 1;
        let id = e.session;
        e.log.push((id, "session".into()));
        id
    };
    if state.lock().unwrap().replaced_at_login {
        s.send(&control_hardening_tests::msg_session_closed(1))?;
        return Ok(());
    }
    s.send(&msg_login_complete())?;
    let snap = msg_snapshot(&state.lock().unwrap(), &[]);
    s.send(&snap)?;
    clock.set_read_timeout(Some(Duration::from_millis(50)))?;
    loop {
        if close.load(Ordering::SeqCst) {
            return Ok(());
        }
        let pending_items: Vec<Vec<u8>> = {
            let mut e = state.lock().unwrap();
            if e.session != id {
                return Ok(());
            }
            let (mine, others): (Vec<_>, Vec<_>) = e
                .push_message
                .drain(..)
                .partition(|(session, _)| *session == id);
            e.push_message.extend(others);
            mine.into_iter().map(|(_, m)| m).collect()
        };
        for m in pending_items {
            s.send(&m)?;
        }
        let msg = match receive_one_message(&mut s) {
            Some(Ok(m)) => m,
            Some(Err(())) => return Ok(()),
            None => continue,
        };
        match opcode(&msg) {
            Some(op) if op == ClientOp::Heartbeat as u32 => {
                if !state.lock().unwrap().mute {
                    s.send(&msg_heartbeat())?;
                }
            }
            Some(op) if op == ClientOp::JoinNetwork as u32 => {
                join_on_broker(&mut s, &msg, id, &state, &close)?
            }
            Some(52) if management_action(&msg) == Some(1) => {
                create_on_broker(&mut s, &msg, id, &state)?
            }
            Some(52) if management_action(&msg) == Some(10) => {
                rename_on_broker(&mut s, &msg, &state)?
            }
            Some(52) if matches!(management_action(&msg), Some(4..=6 | 8 | 9 | 11)) => {
                control_hardening_tests::network_admin_tests::manage(&mut s, &msg, &state)?
            }
            Some(52) => leave_on_broker(&mut s, &msg, id, &state)?,
            Some(43) => control_hardening_tests::network_admin_tests::search(&mut s, &msg)?,
            Some(48) => {
                let answers = state.lock().unwrap().chat.answer(&msg);
                for answer in answers {
                    s.send(&answer)?;
                }
            }
            _ => {}
        }
    }
}

fn join_on_broker(
    s: &mut SecureSession<TcpStream, TcpStream>,
    first_item: &[u8],
    id: u64,
    state: &RaceState,
    close: &AtomicBool,
) -> anyhow::Result<()> {
    let msg = TlvMessage::parse(first_item)?;
    let container = msg
        .get_buffer(TAG_JOIN_REQUEST)
        .ok_or_else(|| anyhow::anyhow!("request without a container"))?
        .to_vec();
    let inside = TlvMessage::parse(&container)?;
    let name = text_of(&inside, TAG_NETWORK_NAME)
        .ok_or_else(|| anyhow::anyhow!("request without a name"))?;
    let request_id_value = inside.get_u64(TAG_REQUEST_ID).unwrap_or(0);
    let sequence = inside.get_u32(TAG_SEQUENCE).unwrap_or(0);
    if inside.get_buffer(TAG_BLOB_SH).is_none() {
        return control_hardening_tests::network_admin_tests::ask(s, &inside, &name);
    }
    let sh1 = inside
        .get_buffer(TAG_BLOB_SH)
        .ok_or_else(|| anyhow::anyhow!("request without a hello"))?
        .to_vec();
    state.lock().unwrap().log.push((id, format!("join {name}")));
    anyhow::ensure!(!state.lock().unwrap().lose_joins, "the session is lost");
    loop {
        anyhow::ensure!(!close.load(Ordering::SeqCst), "broker closed");
        if !state.lock().unwrap().hold.contains(&name) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let (refuse, network) = {
        let e = state.lock().unwrap();
        (e.refuse.contains(&name), e.network_set.get(&name).cloned())
    };
    let Some((nid, password)) = network.filter(|_| !refuse) else {
        s.send(&msg_join_step(
            request_id_value,
            sequence,
            3,
            &[0x10, 0, 0, 0, 0, 0, 0, 0],
        ))?;
        state
            .lock()
            .unwrap()
            .log
            .push((id, format!("refused {name}")));
        return Ok(());
    };
    let mut secret_b_value = [0u8; 64];
    openssl::rand::rand_bytes(&mut secret_b_value)?;
    let mut sh = ShServer::new(&secret_b_value).unwrap();
    sh.hello(&sh1).map_err(|e| anyhow::anyhow!("SH-1: {e}"))?;
    let mut salt = [0u8; 16];
    openssl::rand::rand_bytes(&mut salt)?;
    let mut nul_password = password.as_bytes().to_vec();
    nul_password.push(0);
    let mut sh2 = vec![0u8; 512];
    let n2 = sh
        .offer_password(&nul_password, &salt, &mut sh2)
        .map_err(|e| anyhow::anyhow!("SH-2: {e}"))?;
    s.send(&msg_join_step(request_id_value, sequence, 0, &sh2[..n2]))?;
    let sh3 = blob_of(&wait_message(s, close)?)?;
    let mut sh4 = vec![0u8; 512];
    let n4 = sh
        .public(&sh3, &mut sh4)
        .map_err(|e| anyhow::anyhow!("SH-4: {e}"))?;
    s.send(&msg_join_step(request_id_value, sequence, 0, &sh4[..n4]))?;
    let sh5 = blob_of(&wait_message(s, close)?)?;
    let mut sh6 = vec![0u8; 512];
    sh.finish(&sh5, &mut sh6)
        .map_err(|e| anyhow::anyhow!("SH-6: {e}"))?;
    s.send(&msg_join_step(request_id_value, sequence, 0, &sh6))?;
    let responses = {
        let mut e = state.lock().unwrap();
        e.count_value.insert(nid);
        e.log.push((id, format!("joined {name}")));
        if e.join_via_37 {
            let first = if e.join_37_without_snapshot {
                msg_join_response_without_snapshot(request_id_value, &name, nid)
            } else {
                msg_join_response_with_snapshot(&e, request_id_value, &name, nid)
            };
            let mut responses = vec![first];
            responses.extend(
                e.links
                    .iter()
                    .filter(|(_, _, nids)| nids.contains(&nid))
                    .map(|(rid, vip, _)| msg_member_upsert(nid, *rid, *vip)),
            );
            responses
        } else {
            vec![msg_snapshot(&e, &[])]
        }
    };
    for response in responses {
        s.send(&response)?;
    }
    Ok(())
}

fn management_action(msg: &[u8]) -> Option<u32> {
    let request = TlvMessage::parse(msg).ok()?;
    let management = TlvMessage::parse(request.get_buffer(TAG_MANAGE_CONTAINER)?).ok()?;
    management.get_u32(TAG_NETWORK_ACTION)
}

fn create_on_broker(
    s: &mut SecureSession<TcpStream, TcpStream>,
    msg: &[u8],
    id: u64,
    state: &RaceState,
) -> anyhow::Result<()> {
    let request = TlvMessage::parse(msg)?;
    let management = TlvMessage::parse(
        request
            .get_buffer(TAG_MANAGE_CONTAINER)
            .ok_or_else(|| anyhow::anyhow!("creation without a container"))?,
    )?;
    let id_req = management
        .get_u64(TAG_REQUEST_ID)
        .ok_or_else(|| anyhow::anyhow!("id missing"))?;
    let context = management
        .get_u32(TAG_CONTEXT)
        .ok_or_else(|| anyhow::anyhow!("context missing"))?;
    let poll_fd = management
        .get_buffer(crate::protocol::control::TAG_DESCRIPTOR)
        .map(TlvMessage::parse)
        .transpose()?;
    let name = poll_fd
        .as_ref()
        .and_then(|d| text_of(d, TAG_NETWORK_NAME))
        .unwrap_or_default();
    let verifier = poll_fd
        .as_ref()
        .and_then(|d| d.get_buffer(crate::protocol::control::TAG_VERIFIER))
        .map(<[u8]>::len)
        .unwrap_or(0);
    let mode = {
        let mut e = state.lock().unwrap();
        e.log
            .push((id, format!("create {name} verifier={verifier}")));
        e.creations
            .push((name.clone(), poll_fd.is_some(), verifier));
        e.creation_ids.push((id_req, context));
        e.creation
    };
    let nid = [0xD9; 16];
    let mut response = TlvEncoder::new();
    response.message(SERVER_DIRECTION, 37)?;
    response.open(TAG_NETWORK_RESPONSE_CONTAINER)?;
    response.int32(TAG_NETWORK_ACTION, 1)?;
    response.int64(TAG_REQUEST_ID, id_req)?;
    response.int32(TAG_CONTEXT, context)?;
    match mode {
        CreationMode::Silence => return Ok(()),
        CreationMode::Refuse => {
            response.int32(TAG_ERROR_CODE, 5)?;
        }
        CreationMode::Accept => {
            response.open(TAG_NETWORK_CONTAINER)?;
            response.guid(TAG_NID, &nid)?;
            response.text(TAG_NETWORK_NAME, &name)?;
            response.int32(TAG_ROLE, 2)?;
            response.close()?;
        }
    }
    response.close()?;
    s.send(&response.into_inner())?;
    Ok(())
}

/// The answer has the form of the official one: no network and no name.
fn rename_on_broker(
    s: &mut SecureSession<TcpStream, TcpStream>,
    msg: &[u8],
    state: &RaceState,
) -> anyhow::Result<()> {
    let request = TlvMessage::parse(msg)?;
    let management = TlvMessage::parse(
        request
            .get_buffer(TAG_MANAGE_CONTAINER)
            .ok_or_else(|| anyhow::anyhow!("rename without a container"))?,
    )?;
    anyhow::ensure!(management.get_buffer(TAG_NID).is_none(), "NID in a rename");
    let name = text_of(&management, TAG_NODE_NAME).unwrap_or_default();
    let mode = {
        let mut e = state.lock().unwrap();
        e.renames.push(name);
        e.rename
    };
    if mode == RenameMode::Silence {
        return Ok(());
    }
    let mut response = TlvEncoder::new();
    response.message(SERVER_DIRECTION, 37)?;
    response.open(TAG_NETWORK_RESPONSE_CONTAINER)?;
    response.int32(TAG_NETWORK_ACTION, 10)?;
    response.int64(
        TAG_REQUEST_ID,
        management.get_u64(TAG_REQUEST_ID).unwrap_or(0),
    )?;
    response.int32(TAG_CONTEXT, management.get_u32(TAG_CONTEXT).unwrap_or(0))?;
    if mode == RenameMode::Refuse {
        response.int32(TAG_ERROR_CODE, 5)?;
    }
    response.close()?;
    s.send(&response.into_inner())?;
    Ok(())
}

fn leave_on_broker(
    s: &mut SecureSession<TcpStream, TcpStream>,
    msg: &[u8],
    id: u64,
    state: &RaceState,
) -> anyhow::Result<()> {
    let request = TlvMessage::parse(msg)?;
    let management = TlvMessage::parse(
        request
            .get_buffer(TAG_MANAGE_CONTAINER)
            .ok_or_else(|| anyhow::anyhow!("management without a container"))?,
    )?;
    let action_code = management.get_u32(TAG_NETWORK_ACTION);
    let nid: [u8; 16] = <[u8; 16]>::try_from(
        management
            .get_buffer(TAG_NID)
            .ok_or_else(|| anyhow::anyhow!("NID missing"))?,
    )?;
    let id_req = management
        .get_u64(TAG_REQUEST_ID)
        .ok_or_else(|| anyhow::anyhow!("id missing"))?;
    let context = management
        .get_u32(TAG_CONTEXT)
        .ok_or_else(|| anyhow::anyhow!("context missing"))?;
    let refuse: Option<u32> = {
        let mut e = state.lock().unwrap();
        let name = e
            .network_set
            .iter()
            .find(|(_, (n, _))| *n == nid)
            .map(|(name, _)| name.clone())
            .unwrap_or_default();
        let refusal = if e.refuse_leave {
            Some(5)
        } else if e.last_admin && action_code == Some(3) {
            Some(19)
        } else {
            None
        };
        e.log.push((
            id,
            format!(
                "leave {name} action={action_code:?} refused={}",
                refusal.is_some()
            ),
        ));
        let before = msg_snapshot(&e, &[]);
        let applied = refusal.is_none() && e.silent_leave != Some(false);
        if applied && matches!(action_code, Some(3) | Some(7)) {
            e.count_value.remove(&nid);
        }
        if e.silent_leave.is_some() {
            drop(e);
            // Sent before the leave had an effect.
            return Ok(s.send(&before)?);
        }
        anyhow::ensure!(!e.lose_leave_answer, "the answer to the leave is lost");
        refusal
    };
    let mut response = TlvEncoder::new();
    response.message(SERVER_DIRECTION, 37)?;
    response.open(TAG_NETWORK_RESPONSE_CONTAINER)?;
    response.int32(TAG_NETWORK_ACTION, action_code.unwrap_or(3))?;
    response.int64(TAG_REQUEST_ID, id_req)?;
    response.int32(TAG_CONTEXT, context)?;
    response.guid(TAG_NID, &nid)?;
    if let Some(code_value) = refuse {
        response.int32(TAG_ERROR_CODE, code_value)?;
    }
    response.close()?;
    s.send(&response.into_inner())?;
    Ok(())
}

struct ContextGuard(Arc<DaemonContext>);

impl Drop for ContextGuard {
    fn drop(&mut self) {
        self.0.connected.store(false, Ordering::SeqCst);
        if let Ok(mut t) = self.0.control_task.try_lock() {
            if let Some(h) = t.take() {
                h.abort();
            }
        }
        if let Ok(mut t) = self.0.connection_task.try_lock() {
            if let Some(h) = t.take() {
                h.abort();
            }
        }
    }
}

async fn daemon_no_broker(b: &Broker) -> (Arc<DaemonContext>, ContextGuard) {
    let mut cfg = crate::config::Config::default();
    cfg.interface.mock_mode = true;
    let daemon = Daemon::new(cfg);
    let ctx = daemon.context();
    *ctx.forced_identity.lock().await = Some(DeviceIdentity {
        rid: OWN_RID,
        vip: OWN_VIP,
        server: b.address,
        name: "test-node".to_string(),
        companion: [1u8; 16],
        credential: CREDENTIAL.to_vec(),
        legacy_credential: None,
    });
    *ctx.control_key_modulus.lock().await = Some(b.modulus.clone());
    let powered = ctx.handle(IpcCommand::SwitchPower { enable: true }).await;
    assert!(
        matches!(powered, IpcResponse::Success { .. }),
        "{powered:?}"
    );
    let done = Instant::now() + Duration::from_secs(5);
    while ctx.plane.lock().await.is_none() {
        assert!(Instant::now() < done, "data plane did not come up");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let guard = ContextGuard(ctx.clone());
    (ctx, guard)
}

async fn join(ctx: &DaemonContext, name: &str, password: &str) -> IpcResponse {
    ctx.handle(IpcCommand::JoinNetwork {
        network_name: name.to_string(),
        password: password.to_string(),
    })
    .await
}

async fn leave_network(ctx: &DaemonContext, name: &str) -> IpcResponse {
    ctx.handle(IpcCommand::LeaveNetwork {
        network_id: network_id_from_name(name),
    })
    .await
}

fn is_success(r: &IpcResponse) -> bool {
    matches!(r, IpcResponse::Success { .. })
}

async fn broker_networks(ctx: &DaemonContext) -> Vec<String> {
    ctx.presence
        .lock()
        .await
        .broker_networks
        .keys()
        .cloned()
        .collect()
}

async fn wait_networks(ctx: &DaemonContext, expected_names: &[&str]) {
    let done = Instant::now() + Duration::from_secs(10);
    loop {
        let current_items = broker_networks(ctx).await;
        if current_items.iter().map(String::as_str).collect::<Vec<_>>() == expected_names {
            return;
        }
        assert!(
            Instant::now() < done,
            "broker_networks {current_items:?} != {expected_names:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn member_networks(ctx: &DaemonContext, rid: u64) -> Option<(bool, BTreeSet<[u8; 16]>)> {
    let ev = ctx.presence.lock().await;
    let generation = ctx.session_generation.load(Ordering::SeqCst);
    ev.members
        .get(&rid)
        .map(|m| (m.generation == generation, m.networks.clone()))
}

async fn wait_member(ctx: &DaemonContext, rid: u64, nids: &[[u8; 16]]) {
    let expected: BTreeSet<[u8; 16]> = nids.iter().copied().collect();
    let done = Instant::now() + Duration::from_secs(10);
    loop {
        let current = member_networks(ctx, rid).await;
        if current.as_ref() == Some(&(true, expected.clone())) {
            return;
        }
        assert!(
            Instant::now() < done,
            "member {rid}: {current:?} != {expected:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn plane_of(ctx: &DaemonContext) -> Arc<DataPlane> {
    ctx.plane.lock().await.clone().expect("data plane")
}

fn mock(plane: &DataPlane) -> &crate::tunnel::tap::MockTap {
    match &*plane.tap.device {
        crate::tunnel::tap::AnyTap::Mock(m) => m,
        _ => panic!("expected MockTap"),
    }
}

fn node_of(vip: [u8; 4]) -> NodeAddr {
    NodeAddr::new(mac_for_vip(vip), vip)
}

fn secret_of(rid: u64) -> crate::peer::secret::PeerSecret {
    crate::peer::secret::PeerSecret::new(format!("test-secret-{rid}").into_bytes()).unwrap()
}

async fn open_channel(plane: &Arc<DataPlane>, rid: u64, vip: [u8; 4]) -> anyhow::Result<PeerLink> {
    let local_node = plane.local_node();
    let own_rid_value = plane.current_own_rid();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let remote = tokio::spawn(async move {
        let (s, _) = listener.accept().await?;
        let (r, w) = split_tcp(s.into_std()?)?;
        let link = PeerLink::accept(
            r,
            w,
            PeerLinkParams {
                own_rid: rid,
                peer_rid: own_rid_value,
                own_vip: vip,
                peer_vip: local_node.vip,
                secret: secret_of(rid),
            },
        )
        .await?;
        Ok::<PeerLink, anyhow::Error>(link)
    });
    let s = tokio::net::TcpStream::connect(addr).await?;
    let (r, w) = split_tcp(s.into_std()?)?;
    let opened = plane.open_link(r, w, rid, vip, secret_of(rid)).await;
    match opened {
        Ok(_) => Ok(tokio::time::timeout(Duration::from_secs(5), remote).await???),
        Err(e) => {
            remote.abort();
            Err(e)
        }
    }
}

fn payload(seed: u64, index: u32, size: usize) -> Vec<u8> {
    let mut v = Vec::with_capacity(size);
    v.extend_from_slice(&seed.to_be_bytes());
    v.extend_from_slice(&index.to_be_bytes());
    let mut x = seed ^ ((index as u64) << 32) ^ 0x9E37_79B9_7F4A_7C15;
    while v.len() < size {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        v.push((x & 0xff) as u8);
    }
    v
}

fn frame(dst: NodeAddr, src: NodeAddr, body: &[u8]) -> Vec<u8> {
    let mut frame_bytes = Vec::with_capacity(42 + body.len());
    frame_bytes.extend_from_slice(&dst.mac);
    frame_bytes.extend_from_slice(&src.mac);
    frame_bytes.extend_from_slice(&0x0800u16.to_be_bytes());
    let mut ip = [0u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&((20 + 8 + body.len()) as u16).to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&src.vip);
    ip[16..20].copy_from_slice(&dst.vip);
    let ck = crate::datapath::checksum(&ip);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    frame_bytes.extend_from_slice(&ip);
    frame_bytes.extend_from_slice(&4037u16.to_be_bytes());
    frame_bytes.extend_from_slice(&4037u16.to_be_bytes());
    frame_bytes.extend_from_slice(&((8 + body.len()) as u16).to_be_bytes());
    frame_bytes.extend_from_slice(&[0, 0]);
    frame_bytes.extend_from_slice(body);
    frame_bytes
}

fn payload_of(frame: &[u8]) -> &[u8] {
    frame.get(42..).unwrap_or(&[])
}

fn seed_of(frame: &[u8]) -> Option<u64> {
    let c = payload_of(frame);
    (c.len() >= 8).then(|| u64::from_be_bytes(c[..8].try_into().unwrap()))
}

fn hex(d: [u8; 32]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

#[derive(Debug, PartialEq, Eq)]
struct Measurement {
    bytes: usize,
    sha256: String,
}

async fn local_to_link(
    plane: &Arc<DataPlane>,
    remote: &mut PeerLink,
    destination: NodeAddr,
    seed: u64,
) -> (Measurement, Measurement) {
    let local_node = plane.local_node();
    let tap = mock(plane);
    let mut env = openssl::sha::Sha256::new();
    let mut rec = openssl::sha::Sha256::new();
    let (mut ne, mut nr) = (0usize, 0usize);
    let chunks = (TOTAL / CHUNK) as u32;
    let mut i = 0u32;
    while i < chunks {
        let done = (i + WINDOW as u32).min(chunks);
        for k in i..done {
            let c = payload(seed, k, CHUNK);
            env.update(&c);
            ne += c.len();
            tap.inject_inbound(frame(destination, local_node, &c))
                .await
                .unwrap();
        }
        for k in i..done {
            let frame_bytes = tokio::time::timeout(Duration::from_secs(5), remote.receive_frame())
                .await
                .unwrap_or_else(|_| panic!("seed {seed:x} chunk {k}: frame did not reach the peer"))
                .expect("channel of the peer open");
            let c = payload_of(&frame_bytes);
            assert_eq!(
                c,
                payload(seed, k, CHUNK).as_slice(),
                "seed {seed:x} part {k}"
            );
            rec.update(c);
            nr += c.len();
        }
        i = done;
    }
    (
        Measurement {
            bytes: ne,
            sha256: hex(env.finish()),
        },
        Measurement {
            bytes: nr,
            sha256: hex(rec.finish()),
        },
    )
}

async fn link_to_local(
    plane: &Arc<DataPlane>,
    remote: &PeerLink,
    source: NodeAddr,
    seed: u64,
) -> (Measurement, Measurement) {
    let local_node = plane.local_node();
    let tap = mock(plane);
    let mut env = openssl::sha::Sha256::new();
    let mut rec = openssl::sha::Sha256::new();
    let (mut ne, mut nr) = (0usize, 0usize);
    let chunks = (TOTAL / CHUNK) as u32;
    let mut i = 0u32;
    while i < chunks {
        let done = (i + WINDOW as u32).min(chunks);
        for k in i..done {
            let c = payload(seed, k, CHUNK);
            env.update(&c);
            ne += c.len();
            assert!(
                remote.enqueue(frame(local_node, source, &c)),
                "peer queue refused"
            );
        }
        let mut k = i;
        while k < done {
            let frame_bytes = tokio::time::timeout(Duration::from_secs(5), tap.recv_outbound())
                .await
                .unwrap_or_else(|_| panic!("seed {seed:x} chunk {k}: frame did not reach the TAP"))
                .expect("TAP open");
            if seed_of(&frame_bytes) != Some(seed) {
                continue;
            }
            let c = payload_of(&frame_bytes);
            assert_eq!(
                c,
                payload(seed, k, CHUNK).as_slice(),
                "seed {seed:x} part {k}"
            );
            rec.update(c);
            nr += c.len();
            k += 1;
        }
        i = done;
    }
    (
        Measurement {
            bytes: ne,
            sha256: hex(env.finish()),
        },
        Measurement {
            bytes: nr,
            sha256: hex(rec.finish()),
        },
    )
}

async fn transfer_both_ways(
    plane: &Arc<DataPlane>,
    remote: &mut PeerLink,
    node: NodeAddr,
    label: &str,
    seed: u64,
) {
    let (e, r) = local_to_link(plane, remote, node, seed).await;
    println!(
        "INTEGRITY {label} tap->peer sent={} sha256_sent={} received={} sha256_received={}",
        e.bytes, e.sha256, r.bytes, r.sha256
    );
    assert_eq!(e.bytes, TOTAL);
    assert_eq!(e, r);
    let (e, r) = link_to_local(plane, remote, node, seed ^ 0xFFFF_0000_0000_0000).await;
    println!(
        "INTEGRITY {label} peer->tap sent={} sha256_sent={} received={} sha256_received={}",
        e.bytes, e.sha256, r.bytes, r.sha256
    );
    assert_eq!(e.bytes, TOTAL);
    assert_eq!(e, r);
}

async fn round_trip(plane: &Arc<DataPlane>, remote: &mut PeerLink, node: NodeAddr, seed: u64) {
    let local_node = plane.local_node();
    let c = payload(seed, 0, 64);
    mock(plane)
        .inject_inbound(frame(node, local_node, &c))
        .await
        .unwrap();
    let frame_bytes = tokio::time::timeout(Duration::from_secs(5), remote.receive_frame())
        .await
        .expect("barrier tap->peer")
        .expect("channel open");
    assert_eq!(payload_of(&frame_bytes), c.as_slice());
    let c = payload(seed ^ 1, 0, 64);
    assert!(remote.enqueue(frame(local_node, node, &c)));
    loop {
        let frame_bytes = tokio::time::timeout(Duration::from_secs(5), mock(plane).recv_outbound())
            .await
            .expect("barrier peer->tap")
            .expect("TAP open");
        if payload_of(&frame_bytes) == c.as_slice() {
            return;
        }
    }
}

async fn drain_tap(plane: &DataPlane, window: Duration) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while let Ok(Some(frame)) = tokio::time::timeout(window, mock(plane).recv_outbound()).await {
        v.push(frame);
    }
    v
}

async fn install_session_simulating_reconnect(ctx: &Arc<DaemonContext>, b: &Broker) {
    let id = ctx
        .forced_identity
        .lock()
        .await
        .clone()
        .expect("test identity");
    let modulus = b.modulus.clone();
    let address = b.address;
    let session = tokio::task::block_in_place(move || {
        let addr = format!(
            "{}.{}.{}.{}:{}",
            address[0], address[1], address[2], address[3], PORT
        );
        let key = crate::session::secure_session::PublicKey::init(&modulus).unwrap();
        let mut s = crate::client::control_flow::ControlSession::open_at(
            &addr, 4, OWN_RID, CREDENTIAL, &key,
        )
        .unwrap();
        s.send_login_attach("test-node", 0).unwrap();
        s
    });
    let _evidence_guard = ctx.presence.lock().await;
    let mut control_guard = ctx.control_session_slot.lock().await;
    assert!(
        control_guard.is_none(),
        "the drop must have removed the old session"
    );
    *control_guard = Some(ActiveControl {
        session,
        identity: id,
    });
    drop(control_guard);
    ctx.reset_control_machine().await;
    ctx.mark_control_active().await;
}

async fn stop_pump(ctx: &Arc<DaemonContext>) {
    if let Some(h) = ctx.control_task.lock().await.take() {
        h.abort();
        let _ = h.await;
    }
}

async fn resume_pump(ctx: &Arc<DaemonContext>) {
    let h = ctx.start_control_supervision().await;
    *ctx.control_task.lock().await = Some(h);
}

async fn drop_control(ctx: &Arc<DaemonContext>) {
    stop_pump(ctx).await;
    let generation = ctx.session_generation.load(Ordering::SeqCst);
    assert!(
        ctx.record_control_loss(generation, "simulated loss", false)
            .await
    );
}

async fn reconnect(ctx: &Arc<DaemonContext>, b: &Broker) -> u64 {
    drop_control(ctx).await;
    install_session_simulating_reconnect(ctx, b).await;
    let session = b.session();
    ctx.rejoin_networks().await;
    resume_pump(ctx).await;
    session
}

fn default_broker() -> Broker {
    Broker::new(
        &[
            (NETWORK_A, NID_A, PASSWORD_A),
            (NETWORK_B, NID_B, PASSWORD_B),
            (NETWORK_C, NID_C, PASSWORD_C),
        ],
        &[
            (RID_PA, VIP_PA, &[NID_A]),
            (RID_PB, VIP_PB, &[NID_B]),
            (RID_PS, VIP_PS, &[NID_A, NID_B]),
            (RID_PA2, VIP_PA2, &[NID_A]),
        ],
    )
}

async fn join_a_and_b(ctx: &Arc<DaemonContext>) {
    let r = join(ctx, NETWORK_A, PASSWORD_A).await;
    assert!(is_success(&r), "join A: {r:?}");
    let r = join(ctx, NETWORK_B, PASSWORD_B).await;
    assert!(is_success(&r), "join B: {r:?}");
    wait_networks(ctx, &[NETWORK_A, NETWORK_B]).await;
    wait_member(ctx, RID_PA, &[NID_A]).await;
    wait_member(ctx, RID_PB, &[NID_B]).await;
    wait_member(ctx, RID_PS, &[NID_A, NID_B]).await;
}

async fn memberships(ctx: &DaemonContext) -> Vec<(String, Vec<u64>)> {
    let IpcResponse::PresenceSnapshot { memberships, .. } = ctx.presence_snapshot().await else {
        panic!("snapshot expected");
    };
    memberships.into_iter().map(|m| (m.name, m.peers)).collect()
}

async fn ipc_active_network(ctx: &DaemonContext) -> Option<String> {
    let IpcResponse::PresenceSnapshot { active_network, .. } = ctx.presence_snapshot().await else {
        panic!("snapshot expected");
    };
    active_network
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn topology_a_b_s_selective_leave_with_integrity() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    assert_eq!(
        memberships(&ctx).await,
        vec![
            (NETWORK_A.to_string(), vec![RID_PA, RID_PS, RID_PA2]),
            (NETWORK_B.to_string(), vec![RID_PB, RID_PS]),
        ]
    );

    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    let mut pb = open_channel(&plane, RID_PB, VIP_PB)
        .await
        .expect("channel PB");
    let mut ps = open_channel(&plane, RID_PS, VIP_PS)
        .await
        .expect("channel PS");

    transfer_both_ways(&plane, &mut pa, node_of(VIP_PA), "before PA", 0xA000_0001).await;
    transfer_both_ways(&plane, &mut pb, node_of(VIP_PB), "before PB", 0xB000_0001).await;
    transfer_both_ways(&plane, &mut ps, node_of(VIP_PS), "before PS", 0x5000_0001).await;

    let local_node = plane.local_node();
    let own_rid_value = plane.current_own_rid();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let late_remote = tokio::spawn(async move {
        let (s, _) = listener.accept().await.unwrap();
        let _ = release_rx.await;
        let (r, w) = split_tcp(s.into_std().unwrap()).unwrap();
        PeerLink::accept(
            r,
            w,
            PeerLinkParams {
                own_rid: RID_PA2,
                peer_rid: own_rid_value,
                own_vip: VIP_PA2,
                peer_vip: local_node.vip,
                secret: secret_of(RID_PA2),
            },
        )
        .await
    });
    let late_plane = plane.clone();
    let late_open = tokio::spawn(async move {
        let s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (r, w) = split_tcp(s.into_std().unwrap()).unwrap();
        late_plane
            .open_link(r, w, RID_PA2, VIP_PA2, secret_of(RID_PA2))
            .await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !late_open.is_finished(),
        "the PA2 negotiation must be pending before the leave"
    );

    let leave = leave_network(&ctx, NETWORK_A).await;
    assert!(is_success(&leave), "leave A: {leave:?}");
    assert!(b
        .session_events(b.session())
        .iter()
        .any(|e| e.starts_with(&format!("leave {NETWORK_A}"))));

    assert_eq!(broker_networks(&ctx).await, vec![NETWORK_B.to_string()]);
    assert_eq!(
        *ctx.joined_networks.lock().await,
        vec![NETWORK_B.to_string()]
    );
    assert_eq!(
        ctx.network_passwords
            .lock()
            .await
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec![NETWORK_B.to_string()]
    );
    assert!(ctx.presence.lock().await.left_networks.contains(&NID_A));
    assert_eq!(member_networks(&ctx, RID_PA).await, None);
    assert_eq!(member_networks(&ctx, RID_PA2).await, None);
    wait_member(&ctx, RID_PS, &[NID_B]).await;
    wait_member(&ctx, RID_PB, &[NID_B]).await;
    assert!(plane.view(RID_PA).is_none(), "PA must not keep a channel");
    assert!(
        plane.admission_revision(RID_PA).is_err(),
        "PA must not keep admission"
    );
    assert!(plane.view(RID_PB).is_some_and(|v| !v.dead));
    assert!(plane.view(RID_PS).is_some_and(|v| !v.dead));
    assert!(plane.admission_revision(RID_PS).is_ok());
    assert!(!ctx.roster.lock().await.contains_key(&RID_PA));
    assert!(!ctx.connections.wanted().contains(&RID_PA));
    assert!(!ctx.expected_links.lock().await.contains_key(&RID_PA));
    assert!(ctx
        .inbound_accepts
        .lock()
        .await
        .values()
        .all(|a| a.rid != RID_PA));

    let _ = release_tx.send(());
    let late_flag = tokio::time::timeout(Duration::from_secs(10), late_open)
        .await
        .expect("late negotiation finished")
        .expect("task");
    assert!(
        late_flag.is_err(),
        "a negotiation finished after the leave must not register a channel"
    );
    assert!(plane.view(RID_PA2).is_none());
    let _ = late_remote.await;

    assert_eq!(
        memberships(&ctx).await,
        vec![(NETWORK_B.to_string(), vec![RID_PB, RID_PS])]
    );
    let IpcResponse::PresenceSnapshot {
        peers, networks, ..
    } = ctx.presence_snapshot().await
    else {
        panic!("snapshot expected");
    };
    assert_eq!(networks, vec![NETWORK_B.to_string()]);
    assert!(peers
        .iter()
        .all(|p| p.rid != RID_PA || p.channel != ipc::Channel::Authenticated));

    round_trip(&plane, &mut pb, node_of(VIP_PB), 0xBA44_0001).await;
    let seed_inbound_pa = 0xDEAD_0001u64;
    let _ = pa.enqueue(frame(
        local_node,
        node_of(VIP_PA),
        &payload(seed_inbound_pa, 0, 64),
    ));
    let leave_pa = frame(node_of(VIP_PA), local_node, &payload(0xDEAD_0002, 0, 64));
    assert_eq!(
        plane.from_local(&leave_pa),
        0,
        "TAP -> revoked PA was forwarded"
    );
    mock(&plane)
        .inject_inbound(frame(
            node_of(VIP_PA),
            local_node,
            &payload(0xDEAD_0003, 0, 64),
        ))
        .await
        .unwrap();
    round_trip(&plane, &mut ps, node_of(VIP_PS), 0x5A44_0001).await;
    let seen = drain_tap(&plane, Duration::from_millis(500)).await;
    assert!(
        seen.iter()
            .all(|frame_bytes| seed_of(frame_bytes) != Some(seed_inbound_pa)),
        "a new frame from PA reached the TAP after revocation"
    );
    let pa_received = tokio::time::timeout(Duration::from_millis(500), pa.receive_frame())
        .await
        .ok()
        .flatten();
    assert!(
        pa_received.is_none(),
        "PA received a new frame after revocation: {pa_received:?}"
    );
    assert!(
        open_channel(&plane, RID_PA, VIP_PA).await.is_err(),
        "PA got a new authenticated channel after revocation"
    );
    println!(
        "REVOCATION PA new_inbound_delivered=false new_outbound_forwarded=0 rechannel=refused"
    );

    transfer_both_ways(&plane, &mut pb, node_of(VIP_PB), "after PB", 0xB000_0002).await;
    transfer_both_ways(&plane, &mut ps, node_of(VIP_PS), "after PS", 0x5000_0002).await;

    let mut rids = plane.rids();
    rids.sort();
    assert_eq!(rids, vec![RID_PB, RID_PS]);
    assert!(ctx.expected_links.lock().await.is_empty());
    assert!(ctx.inbound_accepts.lock().await.is_empty());

    let leave = leave_network(&ctx, NETWORK_B).await;
    assert!(is_success(&leave), "leave B: {leave:?}");
    assert!(
        ctx.connected.load(Ordering::SeqCst) && !plane.closing(),
        "only the user switches the VPN off"
    );
    assert!(broker_networks(&ctx).await.is_empty());
    assert!(plane.rids().is_empty());
    assert!(ctx.network_passwords.lock().await.is_empty());
    assert!(ctx.joined_networks.lock().await.is_empty());
    assert!(plane.view(RID_PB).is_none() && plane.view(RID_PS).is_none());
    assert!(ctx.connections.wanted().is_empty());
    assert!(ctx.expected_links.lock().await.is_empty());
    assert!(ctx.inbound_accepts.lock().await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reconnect_restores_both_networks() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let session = reconnect(&ctx, &b).await;
    let events = b.session_events(session);
    assert!(
        events.contains(&format!("joined {NETWORK_A}")),
        "{events:?}"
    );
    assert!(
        events.contains(&format!("joined {NETWORK_B}")),
        "{events:?}"
    );
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
    wait_member(&ctx, RID_PS, &[NID_A, NID_B]).await;
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    wait_member(&ctx, RID_PB, &[NID_B]).await;
    assert_eq!(
        *ctx.joined_networks.lock().await,
        vec![NETWORK_A.to_string(), NETWORK_B.to_string()]
    );
    assert_eq!(ctx.network_passwords.lock().await.len(), 2);
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn left_network_does_not_return_on_reconnect() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    assert!(is_success(&leave_network(&ctx, NETWORK_A).await));
    let session = reconnect(&ctx, &b).await;
    let events = b.session_events(session);
    assert!(
        !events.iter().any(|e| e.contains(NETWORK_A)),
        "the reconnect rejoined the network that was left: {events:?}"
    );
    assert!(
        events.contains(&format!("joined {NETWORK_B}")),
        "{events:?}"
    );
    wait_networks(&ctx, &[NETWORK_B]).await;
    wait_member(&ctx, RID_PS, &[NID_B]).await;
    assert_eq!(
        memberships(&ctx).await,
        vec![(NETWORK_B.to_string(), vec![RID_PB, RID_PS])]
    );
    assert_eq!(
        *ctx.joined_networks.lock().await,
        vec![NETWORK_B.to_string()]
    );
    let plane = plane_of(&ctx).await;
    assert!(plane.admission_revision(RID_PA).is_err());
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn partial_rejoin_does_not_invent_membership() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    b.with_state(|e| {
        e.count_value.remove(&NID_A);
        e.refuse.insert(NETWORK_A.to_string());
    });
    let session = reconnect(&ctx, &b).await;
    let events = b.session_events(session);
    assert!(
        events.contains(&format!("refused {NETWORK_A}")),
        "{events:?}"
    );
    assert!(
        events.contains(&format!("joined {NETWORK_B}")),
        "{events:?}"
    );
    wait_networks(&ctx, &[NETWORK_B]).await;
    let names: Vec<String> = memberships(&ctx)
        .await
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert_eq!(
        names,
        vec![NETWORK_B.to_string()],
        "a refused network showed up as membership"
    );
    wait_member(&ctx, RID_PS, &[NID_B]).await;
    println!(
        "wanted={:?} passwords={:?}",
        ctx.joined_networks.lock().await.clone(),
        ctx.network_passwords
            .lock()
            .await
            .keys()
            .cloned()
            .collect::<Vec<_>>()
    );
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_exclusive_to_network_lost_on_reconnect_loses_authorization() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    let mut pb = open_channel(&plane, RID_PB, VIP_PB)
        .await
        .expect("channel PB");
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0x3B00_0001).await;
    b.with_state(|e| {
        e.count_value.remove(&NID_A);
        e.refuse.insert(NETWORK_A.to_string());
    });
    reconnect(&ctx, &b).await;
    wait_networks(&ctx, &[NETWORK_B]).await;
    wait_member(&ctx, RID_PB, &[NID_B]).await;
    wait_member(&ctx, RID_PS, &[NID_B]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    round_trip(&plane, &mut pb, node_of(VIP_PB), 0x3B00_0002).await;
    let local_node = plane.local_node();
    let sent_count = plane.from_local(&frame(
        node_of(VIP_PA),
        local_node,
        &payload(0x3B00_0003, 0, 64),
    ));
    let channel = plane.view(RID_PA).is_some_and(|v| !v.dead);
    let admission = plane.admission_revision(RID_PA).is_ok();
    let member = member_networks(&ctx, RID_PA).await;
    println!("pa_channel_alive={channel} pa_admission={admission} tap->pa_forwarded={sent_count} member={member:?}");
    assert_eq!(
        sent_count, 0,
        "a peer without legitimate membership after the reconnect still receives new frames"
    );
    assert!(
        !channel,
        "a peer without legitimate membership after the reconnect kept its channel"
    );
    assert!(
        !admission,
        "a peer without legitimate membership after the reconnect kept admission"
    );
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn late_events_do_not_restore_left_network() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    assert!(is_success(&leave_network(&ctx, NETWORK_A).await));
    let late = b.with_state(|e| msg_snapshot(e, &[(NETWORK_A, NID_A)]));
    b.push_message(late);
    b.push_message(msg_member_upsert(NID_A, RID_PA, VIP_PA));
    b.push_message(msg_member_upsert(NID_A, RID_PA2, VIP_PA2));
    let marker_bytes = b.with_state(|e| msg_snapshot(e, &[]));
    b.push_message(marker_bytes);
    tokio::time::sleep(Duration::from_millis(800)).await;
    wait_networks(&ctx, &[NETWORK_B]).await;
    assert_eq!(
        member_networks(&ctx, RID_PA).await,
        None,
        "a late upsert authorized PA again"
    );
    let plane = plane_of(&ctx).await;
    assert!(plane.admission_revision(RID_PA).is_err());
    assert!(plane.admission_revision(RID_PA2).is_err());
    assert!(open_channel(&plane, RID_PA, VIP_PA).await.is_err());
    let session = reconnect(&ctx, &b).await;
    assert!(!b
        .session_events(session)
        .iter()
        .any(|e| e.contains(NETWORK_A)));
    wait_networks(&ctx, &[NETWORK_B]).await;
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_restore_does_not_duplicate_ownership() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    for _ in 0..3 {
        reconnect(&ctx, &b).await;
        wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
        wait_member(&ctx, RID_PS, &[NID_A, NID_B]).await;
    }
    for _ in 0..3 {
        let snap = b.with_state(|e| msg_snapshot(e, &[]));
        b.push_message(snap);
        b.push_message(msg_member_upsert(NID_A, RID_PS, VIP_PS));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        *ctx.joined_networks.lock().await,
        vec![NETWORK_A.to_string(), NETWORK_B.to_string()]
    );
    assert_eq!(ctx.network_passwords.lock().await.len(), 2);
    assert_eq!(memberships(&ctx).await.len(), 2);
    wait_member(&ctx, RID_PS, &[NID_A, NID_B]).await;
    let plane = plane_of(&ctx).await;
    let mut ps = open_channel(&plane, RID_PS, VIP_PS)
        .await
        .expect("channel PS");
    assert!(is_success(&leave_network(&ctx, NETWORK_A).await));
    wait_member(&ctx, RID_PS, &[NID_B]).await;
    assert!(
        plane.view(RID_PS).is_some_and(|v| !v.dead),
        "PS dropped on leaving A despite B"
    );
    round_trip(&plane, &mut ps, node_of(VIP_PS), 0x5500_0001).await;
    assert!(is_success(&leave_network(&ctx, NETWORK_B).await));
    assert!(plane.view(RID_PS).is_none());
    assert!(plane.admission_revision(RID_PS).is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_during_rejoin_follows_authoritative_order() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    drop_control(&ctx).await;
    install_session_simulating_reconnect(&ctx, &b).await;
    let session = b.session();
    b.with_state(|e| {
        e.hold.insert(NETWORK_A.to_string());
    });
    let rejoin = {
        let ctx = ctx.clone();
        tokio::spawn(async move { ctx.rejoin_networks().await })
    };
    let done = Instant::now() + Duration::from_secs(5);
    while !b
        .session_events(session)
        .contains(&format!("join {NETWORK_A}"))
    {
        assert!(Instant::now() < done, "the rejoin did not request A");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let leave_b = {
        let ctx = ctx.clone();
        tokio::spawn(async move { leave_network(&ctx, NETWORK_B).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    b.with_state(|e| {
        e.hold.clear();
    });
    let leave_b = tokio::time::timeout(Duration::from_secs(30), leave_b)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(30), rejoin)
        .await
        .unwrap()
        .unwrap();
    println!("leave_b_during_rejoin={leave_b:?}");
    let events = b.session_events(session);
    match &leave_b {
        IpcResponse::Error { .. } => {
            assert!(!events
                .iter()
                .any(|e| e.starts_with(&format!("leave {NETWORK_B}"))));
            assert_eq!(
                *ctx.joined_networks.lock().await,
                vec![NETWORK_A.to_string(), NETWORK_B.to_string()]
            );
            assert_eq!(ctx.network_passwords.lock().await.len(), 2);
            assert!(
                events.contains(&format!("joined {NETWORK_B}")),
                "{events:?}"
            );
        }
        IpcResponse::Success { .. } => {
            let leave_position = events
                .iter()
                .position(|e| e.starts_with(&format!("leave {NETWORK_B}")));
            let join_position = events
                .iter()
                .rposition(|e| e == &format!("joined {NETWORK_B}"));
            assert!(
                join_position.is_none() || leave_position > join_position,
                "the rejoin reopened B after the confirmed leave: {events:?}"
            );
        }
        other_message => panic!("unexpected response: {other_message:?}"),
    }
    resume_pump(&ctx).await;
    let expected_names: Vec<&str> = if is_success(&leave_b) {
        vec![NETWORK_A]
    } else {
        vec![NETWORK_A, NETWORK_B]
    };
    wait_networks(&ctx, &expected_names).await;
    if !is_success(&leave_b) {
        let r = leave_network(&ctx, NETWORK_B).await;
        assert!(is_success(&r), "leave B after the rejoin: {r:?}");
    }
    let session2 = reconnect(&ctx, &b).await;
    let events2 = b.session_events(session2);
    assert!(
        !events2.iter().any(|e| e.contains(NETWORK_B)),
        "{events2:?}"
    );
    assert!(
        events2.contains(&format!("joined {NETWORK_A}")),
        "{events2:?}"
    );
    wait_networks(&ctx, &[NETWORK_A]).await;
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn refused_join_does_not_mutate_state() {
    let b = default_broker();
    b.with_state(|e| {
        e.refuse.insert(NETWORK_B.to_string());
    });
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    wait_networks(&ctx, &[NETWORK_A]).await;
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    let r = join(&ctx, NETWORK_B, PASSWORD_B).await;
    assert!(matches!(r, IpcResponse::Error { .. }), "{r:?}");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(broker_networks(&ctx).await, vec![NETWORK_A.to_string()]);
    assert_eq!(
        *ctx.joined_networks.lock().await,
        vec![NETWORK_A.to_string()]
    );
    assert_eq!(
        ctx.network_passwords
            .lock()
            .await
            .keys()
            .cloned()
            .collect::<Vec<_>>(),
        vec![NETWORK_A.to_string()]
    );
    assert_eq!(ipc_active_network(&ctx).await.as_deref(), Some(NETWORK_A));
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0xE000_0001).await;
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_refused_by_broker_does_not_mutate_state() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    b.with_state(|e| e.refuse_leave = true);
    let r = leave_network(&ctx, NETWORK_A).await;
    // 409 is a clear refusal. 503 would mean that the result is not known.
    assert!(matches!(r, IpcResponse::Error { code: 409, .. }), "{r:?}");
    assert_eq!(
        broker_networks(&ctx).await,
        vec![NETWORK_A.to_string(), NETWORK_B.to_string()]
    );
    assert_eq!(
        *ctx.joined_networks.lock().await,
        vec![NETWORK_A.to_string(), NETWORK_B.to_string()]
    );
    assert_eq!(ctx.network_passwords.lock().await.len(), 2);
    assert!(!ctx.presence.lock().await.left_networks.contains(&NID_A));
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    assert!(plane.admission_revision(RID_PA).is_ok());
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0xE100_0001).await;
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn active_selection_survives_reconnect() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    assert!(is_success(&join(&ctx, NETWORK_C, PASSWORD_C).await));
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B, NETWORK_C]).await;
    assert!(is_success(&leave_network(&ctx, NETWORK_C).await));
    let before = ipc_active_network(&ctx).await;
    let internal_before = ctx.active_network.lock().await.clone();
    reconnect(&ctx, &b).await;
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
    let after = ipc_active_network(&ctx).await;
    let internal_after = ctx.active_network.lock().await.clone();
    println!("SELECTION ipc_before={before:?} ipc_after={after:?} internal_before={internal_before:?} internal_after={internal_after:?}");
    assert!(
        before.is_some(),
        "active network missing before the reconnect"
    );
    assert_eq!(
        after, before,
        "the reconnect changed or cleared the published active network"
    );
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_and_rejoin_cycles_do_not_accumulate_resources() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let mut pb = open_channel(&plane, RID_PB, VIP_PB)
        .await
        .expect("channel PB");
    let mut ps = open_channel(&plane, RID_PS, VIP_PS)
        .await
        .expect("channel PS");
    let mut samples = Vec::new();
    for cycle in 0..12u64 {
        let mut pa = open_channel(&plane, RID_PA, VIP_PA)
            .await
            .expect("channel PA authorized again");
        round_trip(&plane, &mut pa, node_of(VIP_PA), 0xC000_0000 + cycle).await;
        assert!(
            is_success(&leave_network(&ctx, NETWORK_A).await),
            "cycle {cycle}: leave A"
        );
        assert!(
            plane.view(RID_PA).is_none(),
            "cycle {cycle}: PA kept its channel"
        );
        assert!(plane.admission_revision(RID_PA).is_err());
        round_trip(&plane, &mut pb, node_of(VIP_PB), 0xC100_0000 + cycle).await;
        round_trip(&plane, &mut ps, node_of(VIP_PS), 0xC200_0000 + cycle).await;
        assert!(
            is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await),
            "cycle {cycle}: join A"
        );
        wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
        wait_member(&ctx, RID_PA, &[NID_A]).await;
        wait_member(&ctx, RID_PS, &[NID_A, NID_B]).await;
        let sample = {
            let ev = ctx.presence.lock().await;
            (
                ev.left_networks.len(),
                ev.members.len(),
                ctx.joined_networks.lock().await.len(),
                ctx.network_passwords.lock().await.len(),
                ctx.roster.lock().await.len(),
                ctx.connections.wanted().len(),
                ctx.expected_links.lock().await.len(),
                ctx.inbound_accepts.lock().await.len(),
                plane.rids().len(),
            )
        };
        samples.push(sample);
    }
    println!("RESOURCES (left, members, wanted, passwords, roster, reconnects, offers, accepts, channels) first={:?} last={:?}", samples.first(), samples.last());
    assert_eq!(
        samples.first(),
        samples.last(),
        "state grew between cycles: {samples:?}"
    );
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn peer_removed_during_outage_without_explicit_event() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    let mut pb = open_channel(&plane, RID_PB, VIP_PB)
        .await
        .expect("channel PB");
    let mut ps = open_channel(&plane, RID_PS, VIP_PS)
        .await
        .expect("channel PS");
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0x3C00_0001).await;
    drop_control(&ctx).await;
    b.with_state(|e| e.links.retain(|(rid, _, _)| *rid != RID_PA));
    install_session_simulating_reconnect(&ctx, &b).await;
    ctx.rejoin_networks().await;
    resume_pump(&ctx).await;
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
    wait_member(&ctx, RID_PB, &[NID_B]).await;
    wait_member(&ctx, RID_PS, &[NID_A, NID_B]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    round_trip(&plane, &mut pb, node_of(VIP_PB), 0x3C00_0002).await;
    round_trip(&plane, &mut ps, node_of(VIP_PS), 0x3C00_0003).await;
    let published = memberships(&ctx).await;
    let pa_published = published.iter().any(|(_, links)| links.contains(&RID_PA));
    let local_node = plane.local_node();
    let sent_count = plane.from_local(&frame(
        node_of(VIP_PA),
        local_node,
        &payload(0x3C00_0004, 0, 64),
    ));
    let channel = plane.view(RID_PA).is_some_and(|v| !v.dead);
    let admission = plane.admission_revision(RID_PA).is_ok();
    let member = member_networks(&ctx, RID_PA).await;
    println!("ipc_publishes_pa={pa_published} pa_channel_alive={channel} pa_admission={admission} tap->pa_forwarded={sent_count} member={member:?}");
    assert!(
        !pa_published,
        "IPC published PA after the broker left it out of the new session roster"
    );
    assert_eq!(
        sent_count, 0,
        "a peer left out of the new session roster still receives new frames"
    );
    assert!(
        !channel,
        "a peer left out of the new session roster kept its channel"
    );
    assert!(
        !admission,
        "a peer left out of the new session roster kept admission"
    );
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_without_a_does_not_revoke_a_member_before_rejoin() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0x3D00_0001).await;
    b.with_state(|e| {
        e.count_value.remove(&NID_A);
    });
    let session = reconnect(&ctx, &b).await;
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    wait_member(&ctx, RID_PS, &[NID_A, NID_B]).await;
    let events = b.session_events(session);
    assert!(
        events.contains(&format!("joined {NETWORK_A}")),
        "{events:?}"
    );
    let channel = plane.view(RID_PA).is_some_and(|v| !v.dead);
    println!(
        "pa_channel_alive={channel} member={:?}",
        member_networks(&ctx, RID_PA).await
    );
    assert!(
        channel,
        "a login snapshot without A revoked PA before the legitimate rejoin of A"
    );
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0x3D00_0002).await;
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejoin_via_37_and_41_revokes_peer_removed_during_outage() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    let mut pb = open_channel(&plane, RID_PB, VIP_PB)
        .await
        .expect("channel PB");
    let mut ps = open_channel(&plane, RID_PS, VIP_PS)
        .await
        .expect("channel PS");
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0x3E00_0001).await;
    drop_control(&ctx).await;
    b.with_state(|e| {
        e.count_value.remove(&NID_A);
        e.links.retain(|(rid, _, _)| *rid != RID_PA);
        e.join_via_37 = true;
    });
    install_session_simulating_reconnect(&ctx, &b).await;
    ctx.rejoin_networks().await;
    resume_pump(&ctx).await;
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
    wait_member(&ctx, RID_PB, &[NID_B]).await;
    wait_member(&ctx, RID_PS, &[NID_A, NID_B]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    round_trip(&plane, &mut pb, node_of(VIP_PB), 0x3E00_0002).await;
    round_trip(&plane, &mut ps, node_of(VIP_PS), 0x3E00_0003).await;
    let published = memberships(&ctx).await;
    let pa_published = published.iter().any(|(_, links)| links.contains(&RID_PA));
    let local_node = plane.local_node();
    let sent_count = plane.from_local(&frame(
        node_of(VIP_PA),
        local_node,
        &payload(0x3E00_0004, 0, 64),
    ));
    let channel = plane.view(RID_PA).is_some_and(|v| !v.dead);
    let admission = plane.admission_revision(RID_PA).is_ok();
    let member = member_networks(&ctx, RID_PA).await;
    println!("networks={published:?} pa_channel_alive={channel} pa_admission={admission} tap->pa_forwarded={sent_count} member={member:?}");
    let names: BTreeSet<&str> = published.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        names,
        BTreeSet::from([NETWORK_A, NETWORK_B]),
        "network rejoined through 37 not published"
    );
    assert!(
        !pa_published,
        "IPC published PA after the rejoin through 37 left it out"
    );
    assert_eq!(
        sent_count, 0,
        "a peer left out of the join snapshot still receives new frames"
    );
    assert!(
        !channel,
        "a peer left out of the join snapshot kept its channel"
    );
    assert!(
        !admission,
        "a peer left out of the join snapshot kept admission"
    );
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejoin_via_37_keeps_legitimate_member_and_channel() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0x3F00_0001).await;
    drop_control(&ctx).await;
    b.with_state(|e| {
        e.count_value.remove(&NID_A);
        e.join_via_37 = true;
    });
    install_session_simulating_reconnect(&ctx, &b).await;
    ctx.rejoin_networks().await;
    resume_pump(&ctx).await;
    wait_networks(&ctx, &[NETWORK_A, NETWORK_B]).await;
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    wait_member(&ctx, RID_PS, &[NID_A, NID_B]).await;
    let channel = plane.view(RID_PA).is_some_and(|v| !v.dead);
    println!(
        "pa_channel_alive={channel} member={:?}",
        member_networks(&ctx, RID_PA).await
    );
    assert!(
        channel,
        "a legitimate rejoin through 37 dropped the channel of a listed member"
    );
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0x3F00_0002).await;
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejoin_via_37_without_snapshot_revokes_peer_removed_during_outage() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    let mut pb = open_channel(&plane, RID_PB, VIP_PB)
        .await
        .expect("channel PB");
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0x3700_0701).await;
    drop_control(&ctx).await;
    b.with_state(|e| {
        e.count_value.remove(&NID_A);
        e.links.retain(|(rid, _, _)| *rid != RID_PA);
        e.join_via_37 = true;
        e.join_37_without_snapshot = true;
    });
    install_session_simulating_reconnect(&ctx, &b).await;
    ctx.rejoin_networks().await;
    resume_pump(&ctx).await;
    wait_member(&ctx, RID_PB, &[NID_B]).await;
    wait_member(&ctx, RID_PS, &[NID_A, NID_B]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    round_trip(&plane, &mut pb, node_of(VIP_PB), 0x3700_0702).await;
    let published = memberships(&ctx).await;
    let names: BTreeSet<&str> = published.iter().map(|(name, _)| name.as_str()).collect();
    let pa_published = published.iter().any(|(_, links)| links.contains(&RID_PA));
    let local_node = plane.local_node();
    let sent_count = plane.from_local(&frame(
        node_of(VIP_PA),
        local_node,
        &payload(0x3700_0703, 0, 64),
    ));
    let channel = plane.view(RID_PA).is_some_and(|v| !v.dead);
    let admission = plane.admission_revision(RID_PA).is_ok();
    let member = member_networks(&ctx, RID_PA).await;
    println!("networks={published:?} pa_channel_alive={channel} pa_admission={admission} tap->pa_forwarded={sent_count} member={member:?}");
    assert_eq!(
        names,
        BTreeSet::from([NETWORK_A, NETWORK_B]),
        "network rejoined through 37 without a snapshot not published"
    );
    assert!(!pa_published);
    assert_eq!(
        sent_count, 0,
        "a peer removed during the outage receives frames after a rejoin through 37 without a snapshot"
    );
    assert!(
        !channel,
        "a peer removed during the outage kept its channel"
    );
    assert!(
        !admission,
        "a peer removed during the outage kept admission"
    );
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejoin_via_37_without_snapshot_restores_legitimate_member() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0x3700_0801).await;
    drop_control(&ctx).await;
    b.with_state(|e| {
        e.count_value.remove(&NID_A);
        e.join_via_37 = true;
        e.join_37_without_snapshot = true;
    });
    install_session_simulating_reconnect(&ctx, &b).await;
    ctx.rejoin_networks().await;
    resume_pump(&ctx).await;
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    wait_member(&ctx, RID_PS, &[NID_A, NID_B]).await;
    let published = memberships(&ctx).await;
    let pa_published = published
        .iter()
        .any(|(name, links)| name == NETWORK_A && links.contains(&RID_PA));
    let admission = plane.admission_revision(RID_PA).is_ok();
    println!(
        "networks={published:?} pa_admission={admission} member={:?}",
        member_networks(&ctx, RID_PA).await
    );
    assert!(
        pa_published,
        "a legitimate member of A not republished after a rejoin through 37 without a snapshot"
    );
    assert!(
        admission,
        "a legitimate member of A without admission after a rejoin through 37 without a snapshot"
    );
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn broadcast_after_leave_does_not_reach_revoked_link() {
    let b = default_broker();
    let (ctx, _context_guard) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    let mut pb = open_channel(&plane, RID_PB, VIP_PB)
        .await
        .expect("channel PB");
    let mut ps = open_channel(&plane, RID_PS, VIP_PS)
        .await
        .expect("channel PS");
    let broadcast_frame = NodeAddr::new([0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb], [224, 0, 0, 251]);
    let local_node = plane.local_node();
    let before = plane.from_local(&frame(
        broadcast_frame,
        local_node,
        &payload(0xBC00_0001, 0, 64),
    ));
    for remote in [&mut pa, &mut pb, &mut ps] {
        let frame_bytes = tokio::time::timeout(Duration::from_secs(5), remote.receive_frame())
            .await
            .expect("broadcast before the leave")
            .expect("channel open");
        assert_eq!(seed_of(&frame_bytes), Some(0xBC00_0001));
    }
    assert!(is_success(&leave_network(&ctx, NETWORK_A).await));
    wait_networks(&ctx, &[NETWORK_B]).await;
    wait_member(&ctx, RID_PS, &[NID_B]).await;
    let after = plane.from_local(&frame(
        broadcast_frame,
        local_node,
        &payload(0xBC00_0002, 0, 64),
    ));
    for remote in [&mut pb, &mut ps] {
        let frame_bytes = tokio::time::timeout(Duration::from_secs(5), remote.receive_frame())
            .await
            .expect("broadcast after the leave")
            .expect("channel open");
        assert_eq!(seed_of(&frame_bytes), Some(0xBC00_0002));
    }
    let received = tokio::time::timeout(Duration::from_millis(500), pa.receive_frame()).await;
    let pa_new =
        matches!(&received, Ok(Some(frame_bytes)) if seed_of(frame_bytes) == Some(0xBC00_0002));
    println!("BROADCAST before={before} after={after} pa_received_new={pa_new}");
    assert_eq!(before, 3);
    assert_eq!(
        after, 2,
        "a broadcast after leaving A reached one channel too many"
    );
    assert!(!pa_new, "PA received a new broadcast after revocation");
    ctx.tear_down_plane().await;
}

async fn create(ctx: &DaemonContext, name: &str, password: &str) -> IpcResponse {
    ctx.handle(IpcCommand::CreateNetwork {
        network_name: name.to_string(),
        password: password.to_string(),
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_sends_name_and_verifier_and_records_only_after_confirmation() {
    let b = default_broker();
    let (ctx, _g) = daemon_no_broker(&b).await;
    let r = create(&ctx, "network-created", "password-created").await;
    assert!(is_success(&r), "{r:?}");
    let creations = b.with_state(|e| e.creations.clone());
    assert_eq!(creations.len(), 1, "{creations:?}");
    let (name, with_descriptor, verifier) = &creations[0];
    assert_eq!(name, "network-created");
    assert!(*with_descriptor);
    assert!(*verifier > 36, "verifier {verifier}");
    assert!(broker_networks(&ctx)
        .await
        .contains(&"network-created".to_string()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_with_active_session_sends_full_descriptor() {
    let b = default_broker();
    let (ctx, _g) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    let r = create(&ctx, "network-created-2", "password-created-2").await;
    assert!(is_success(&r), "{r:?}");
    let creations = b.with_state(|e| e.creations.clone());
    assert_eq!(creations.len(), 1, "{creations:?}");
    assert!(creations[0].1 && creations[0].2 > 36, "{creations:?}");
    assert!(broker_networks(&ctx)
        .await
        .contains(&"network-created-2".to_string()));
    assert!(broker_networks(&ctx).await.contains(&NETWORK_A.to_string()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_refused_by_broker_does_not_record_network() {
    let b = default_broker();
    b.with_state(|e| e.creation = CreationMode::Refuse);
    let (ctx, _g) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    let r = create(&ctx, "network-refused", "password-refused").await;
    assert!(!is_success(&r), "{r:?}");
    assert!(!ctx
        .joined_networks
        .lock()
        .await
        .iter()
        .any(|n| n == "network-refused"));
    assert!(!broker_networks(&ctx)
        .await
        .contains(&"network-refused".to_string()));
    assert_ne!(
        ipc_active_network(&ctx).await.as_deref(),
        Some("network-refused")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_without_broker_reply_does_not_report_success() {
    let b = default_broker();
    b.with_state(|e| e.creation = CreationMode::Silence);
    let (ctx, _g) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    let r = create(&ctx, "network-silent", "password-silent").await;
    assert!(!is_success(&r), "{r:?}");
    assert!(!ctx
        .joined_networks
        .lock()
        .await
        .iter()
        .any(|n| n == "network-silent"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn create_uses_short_id_with_context_equal_to_id() {
    let b = default_broker();
    let (ctx, _g) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    for index in 0..3 {
        let r = create(&ctx, &format!("network-id-{index}"), "password-id").await;
        assert!(is_success(&r), "{r:?}");
    }
    let ids = b.with_state(|e| e.creation_ids.clone());
    assert_eq!(ids.len(), 3, "{ids:?}");
    for (id, context) in &ids {
        assert!(
            *id != 0 && *id <= u64::from(u32::MAX),
            "id {id} outside the range the official broker accepts"
        );
        assert_eq!(u64::from(*context), *id, "the context differs from the id");
    }
}

async fn delete(ctx: &DaemonContext, nid: [u8; 16]) -> IpcResponse {
    ctx.handle(IpcCommand::DeleteNetworkByNid {
        nid: format!("{:032x}", u128::from_le_bytes(nid)),
    })
    .await
}

async fn leave_by_nid(ctx: &DaemonContext, nid: [u8; 16]) -> IpcResponse {
    ctx.handle(IpcCommand::LeaveNetworkByNid {
        nid: format!("{:032x}", u128::from_le_bytes(nid)),
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_refused_for_last_admin_reports_423_and_keeps_network() {
    let b = default_broker();
    b.with_state(|e| e.last_admin = true);
    let (ctx, _g) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    let r = leave_by_nid(&ctx, NID_A).await;
    assert!(matches!(r, IpcResponse::Error { code: 423, .. }), "{r:?}");
    let network_set = broker_networks(&ctx).await;
    assert!(
        network_set.contains(&NETWORK_A.to_string()),
        "{network_set:?}"
    );
    assert!(
        network_set.contains(&NETWORK_B.to_string()),
        "{network_set:?}"
    );
    assert_eq!(ctx.network_passwords.lock().await.len(), 2);
    assert!(!ctx.presence.lock().await.left_networks.contains(&NID_A));
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    assert!(
        plane.admission_revision(RID_PA).is_ok(),
        "a leave refusal revoked A's peer"
    );
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0x3900_0423).await;
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_sends_action_7_and_removes_only_deleted_network() {
    let b = default_broker();
    b.with_state(|e| e.last_admin = true);
    let (ctx, _g) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let plane = plane_of(&ctx).await;
    let mut pa = open_channel(&plane, RID_PA, VIP_PA)
        .await
        .expect("channel PA");
    let mut pb = open_channel(&plane, RID_PB, VIP_PB)
        .await
        .expect("channel PB");
    let mut ps = open_channel(&plane, RID_PS, VIP_PS)
        .await
        .expect("channel PS");
    round_trip(&plane, &mut pa, node_of(VIP_PA), 0x3900_0701).await;
    let r = delete(&ctx, NID_A).await;
    assert!(is_success(&r), "{r:?}");
    wait_networks(&ctx, &[NETWORK_B]).await;
    wait_member(&ctx, RID_PS, &[NID_B]).await;
    assert!(
        plane.admission_revision(RID_PA).is_err(),
        "A's exclusive peer kept admission after the removal"
    );
    assert!(plane.admission_revision(RID_PB).is_ok());
    assert!(plane.admission_revision(RID_PS).is_ok());
    let local_node = plane.local_node();
    assert_eq!(
        plane.from_local(&frame(
            node_of(VIP_PA),
            local_node,
            &payload(0x3900_0702, 0, 64)
        )),
        0
    );
    round_trip(&plane, &mut pb, node_of(VIP_PB), 0x3900_0703).await;
    round_trip(&plane, &mut ps, node_of(VIP_PS), 0x3900_0704).await;
    assert_eq!(
        *ctx.joined_networks.lock().await,
        vec![NETWORK_B.to_string()]
    );
    assert_eq!(ctx.network_passwords.lock().await.len(), 1);
    drop(pa);
    let log = b.with_state(|e| e.log.clone());
    assert!(
        log.iter()
            .any(|(_, l)| l.contains("action=Some(7)") && l.contains("refused=false")),
        "{log:?}"
    );
    assert!(
        !log.iter().any(|(_, l)| l.contains("action=Some(3)")),
        "{log:?}"
    );
    ctx.tear_down_plane().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_network_delete_does_not_reach_broker() {
    let b = default_broker();
    let (ctx, _g) = daemon_no_broker(&b).await;
    join_a_and_b(&ctx).await;
    let r = delete(&ctx, [0x77; 16]).await;
    assert!(!is_success(&r), "{r:?}");
    let log = b.with_state(|e| e.log.clone());
    assert!(
        !log.iter().any(|(_, l)| l.contains("action=Some(7)")),
        "{log:?}"
    );
    let network_set = broker_networks(&ctx).await;
    assert!(
        network_set.contains(&NETWORK_A.to_string())
            && network_set.contains(&NETWORK_B.to_string()),
        "{network_set:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_publishes_peer_names_vips_and_own_identity() {
    let b = default_broker();
    let (ctx, _g) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    let IpcResponse::PresenceSnapshot {
        peers,
        memberships,
        own_rid,
        own_name,
        ..
    } = ctx.presence_snapshot().await
    else {
        panic!("snapshot");
    };
    assert_eq!(own_rid, Some(OWN_RID));
    assert_eq!(own_name.as_deref(), Some("test-node"));
    let pa = peers.iter().find(|p| p.rid == RID_PA).expect("peer A");
    assert_eq!(pa.name.as_deref(), Some(format!("peer-{RID_PA}").as_str()));
    assert_eq!(pa.vip.as_deref(), Some("26.37.0.11"));
    assert!(
        memberships.iter().all(|m| !m.peers.contains(&OWN_RID)),
        "{memberships:?}"
    );
    assert!(peers.iter().all(|p| p.rid != OWN_RID));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn snapshot_measures_broker_heartbeat_round_trip() {
    let b = default_broker();
    let (ctx, _g) = daemon_no_broker(&b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    let done = Instant::now() + Duration::from_secs(20);
    let rtt = loop {
        let IpcResponse::PresenceSnapshot { broker_rtt_us, .. } = ctx.presence_snapshot().await
        else {
            panic!("snapshot");
        };
        if let Some(rtt) = broker_rtt_us {
            break rtt;
        }
        assert!(Instant::now() < done, "heartbeat without a measurement");
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert!(rtt > 0 && rtt < 5_000_000, "{rtt}");
    let tap_down = ctx.handle(IpcCommand::SwitchPower { enable: false }).await;
    assert!(is_success(&tap_down), "{tap_down:?}");
    let IpcResponse::PresenceSnapshot { broker_rtt_us, .. } = ctx.presence_snapshot().await else {
        panic!("snapshot");
    };
    assert_eq!(broker_rtt_us, None);
}
