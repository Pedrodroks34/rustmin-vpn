use rustmin_vpn::client::control_flow::ControlSession;
use rustmin_vpn::peer::channel::{
    HandshakeSide, Mac, PeerChannel, PeerMessage, PeerRandomDraw, MAX_RECORD_LEN, SERVICE_VERSION,
};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::protocol::control::{ClientOp, ServerOp};
use rustmin_vpn::protocol::tlv::{TlvEncoder, TlvMessage, TlvTag};
use rustmin_vpn::session::secure_session::{
    accept_server, Authenticator, PrivateKey, PublicKey, SecureSession, ShCredential,
};
use std::collections::HashMap;
use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const CLIENT_DIRECTION: TlvTag = TlvTag(0x0100_031f);
const SERVER_DIRECTION: TlvTag = TlvTag(0x0100_0320);
const TAG_SERVER_ID: TlvTag = TlvTag(0x0100_025b);
const TAG_SNAPSHOT: TlvTag = TlvTag(0x0000_1316);
const TAG_VIP: TlvTag = TlvTag(0x0100_0305);
const TAG_COMPANION: TlvTag = TlvTag(0x0900_0305);

const RID_OPENER: u64 = 5_000_001;
const RID_RESPONDER: u64 = 5_000_002;
const VIP_OPENER: [u8; 4] = [26, 0, 0, 1];
const VIP_RESPONDER: [u8; 4] = [26, 0, 0, 2];
const CREDENTIAL: &[u8] = b"harness-test-password";
const NODE_NAME: &str = "proof-node";

const MAGIC: &[u8; 8] = b"PEERPROF";
const ETHERTYPE: u16 = 0x88b5;
const BODY: usize = 32;
const HEADER: usize = 61;

fn mac_of(vip: [u8; 4]) -> Mac {
    [0x02, 0x1a, vip[0], vip[1], vip[2], vip[3]]
}

fn sha256(data: &[u8]) -> Vec<u8> {
    openssl::hash::hash(openssl::hash::MessageDigest::sha256(), data)
        .expect("sha256")
        .to_vec()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn mark() -> String {
    std::env::var("PEER_PROOF_TAG").unwrap_or_else(|_| format!("pid{}", std::process::id()))
}

fn file(name: &str) -> String {
    format!("target/test-output/peer_broker/{name}-{}.txt", mark())
}

fn body_of(direction: u8, seq: u32) -> Vec<u8> {
    (0..BODY as u8)
        .map(|i| direction.wrapping_add(i).wrapping_add(seq as u8))
        .collect()
}

fn build_frame(own: Mac, another: Mac, direction: u8, seq: u32) -> Vec<u8> {
    let body_bytes = body_of(direction, seq);
    let mut frame = Vec::with_capacity(HEADER + BODY);
    frame.extend_from_slice(&another);
    frame.extend_from_slice(&own);
    frame.extend_from_slice(&ETHERTYPE.to_be_bytes());
    frame.extend_from_slice(MAGIC);
    frame.push(direction);
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&(BODY as u16).to_be_bytes());
    frame.extend_from_slice(&sha256(&body_bytes));
    frame.extend_from_slice(&body_bytes);
    frame
}

struct Verified {
    direction: u8,
    length: usize,
    summary: String,
}

fn verify_frame(
    frame: &[u8],
    expected_direction: u8,
    sender: Mac,
    destination: Mac,
) -> Result<Verified, String> {
    if frame.len() != HEADER + BODY {
        return Err(format!(
            "unexpected length: {} (expected {})",
            frame.len(),
            HEADER + BODY
        ));
    }
    if frame[0..6] != destination {
        return Err(format!("wrong destination MAC: {:02x?}", &frame[0..6]));
    }
    if frame[6..12] != sender {
        return Err(format!("wrong source MAC: {:02x?}", &frame[6..12]));
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE {
        return Err("wrong ethertype".into());
    }
    if &frame[14..22] != MAGIC {
        return Err("wrong magic".into());
    }
    let direction = frame[22];
    if direction != expected_direction {
        return Err("unexpected direction".into());
    }
    let seq = u32::from_be_bytes(frame[23..27].try_into().unwrap());
    let n = u16::from_be_bytes([frame[27], frame[28]]) as usize;
    if n != BODY {
        return Err(format!("unexpected body size: {n}"));
    }
    let body_bytes = &frame[HEADER..];
    let summary = sha256(body_bytes);
    if frame[29..61] != summary[..] {
        return Err("the SHA-256 digest does not match".into());
    }
    if body_bytes != body_of(direction, seq).as_slice() {
        return Err("the body does not match the known pattern".into());
    }
    Ok(Verified {
        direction,
        length: frame.len(),
        summary: hex(&sha256(frame)),
    })
}

fn side(own_rid: u64, other_rid: u64, vip: [u8; 4], secret: Vec<u8>) -> HandshakeSide {
    let other_vip = if own_rid == RID_RESPONDER {
        VIP_OPENER
    } else {
        VIP_RESPONDER
    };
    HandshakeSide {
        own_rid,
        peer_rid: other_rid,
        peer_vip: other_vip,
        mac: mac_of(vip),
        secret: PeerSecret::new(secret).expect("broker secret"),
    }
}

fn split(s: TcpStream) -> (TcpStream, TcpStream) {
    let w = s.try_clone().expect("try_clone");
    (s, w)
}

fn buffers() -> (Vec<u8>, Vec<u8>) {
    (vec![0u8; MAX_RECORD_LEN], vec![0u8; MAX_RECORD_LEN])
}

fn msg_login_complete(server_id: u32) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::LoginComplete as u32)
        .expect("encoder");
    enc.int32(TAG_SERVER_ID, server_id).expect("encoder");
    enc.into_inner()
}

fn msg_networks(vip: [u8; 4], companion: [u8; 16]) -> Vec<u8> {
    let mut enc = TlvEncoder::new();
    enc.message(SERVER_DIRECTION, ServerOp::Networks as u32)
        .expect("encoder");
    enc.open(TAG_SNAPSHOT).expect("open snapshot");
    enc.int32(TAG_VIP, u32::from_be_bytes(vip))
        .expect("encoder");
    enc.buffer(TAG_COMPANION, &companion).expect("encoder");
    let _ = enc.close();
    enc.into_inner()
}

fn client_opcode(plain: &[u8]) -> u32 {
    let msg = TlvMessage::parse(plain).expect("client login is not valid TLV");
    msg.get_u32(CLIENT_DIRECTION).expect("login without opcode")
}

fn login_target_rid(plain: &[u8]) -> Option<u64> {
    let msg = TlvMessage::parse(plain).ok()?;
    msg.get_u64(TlvTag(0x0200_030B))
}

type PeerSecrets = Arc<Mutex<HashMap<(u64, u64), Vec<u8>>>>;

fn peer_secret(map: &PeerSecrets, a: u64, b: u64) -> Vec<u8> {
    let the_key = if a < b { (a, b) } else { (b, a) };
    let mut m = map.lock().expect("lock");
    m.entry(the_key).or_insert_with(|| {
        let mut s = vec![0u8; 40];
        openssl::rand::rand_bytes(&mut s).expect("rand");
        s
    });
    m.get(&the_key).cloned().expect("peer secret")
}

fn run_harness() -> Result<(), String> {
    let _ = std::fs::create_dir_all("target/test-output/peer_broker");
    let pid = std::process::id();
    let port: u16 = std::env::var("PEER_PROOF_PORT")
        .expect("PEER_PROOF_PORT missing")
        .parse()
        .expect("invalid port");
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();

    let rsa = openssl::rsa::Rsa::generate(1536).map_err(|e| e.to_string())?;
    let module = rsa.n().to_vec();
    let private_key = Arc::new(PrivateKey::from_rsa(rsa));
    std::fs::write(file("modulus"), hex(&module)).map_err(|e| e.to_string())?;
    std::fs::write(file("port"), format!("{port}\n")).map_err(|e| e.to_string())?;
    println!("HARNESS pid={pid} listening 127.0.0.1:{port} t={}", now());

    let links: PeerSecrets = Arc::new(Mutex::new(HashMap::new()));
    let mut handles = Vec::new();

    for index in 0..2 {
        let (stream, origin_addr) = listener.accept().map_err(|e| e.to_string())?;
        let links = links.clone();
        println!("HARNESS pid={pid} session {index} from {origin_addr}");
        let private_ref = Arc::clone(&private_key);
        handles.push(std::thread::spawn(move || {
            serve_session(
                stream,
                index,
                RID_OPENER,
                RID_RESPONDER,
                &private_ref,
                &links,
                origin_addr,
            )
        }));
    }

    for h in handles {
        match h.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => return Err(format!("harness session: {e}")),
            Err(_) => return Err("the thread of the harness panicked".into()),
        }
    }
    println!("HARNESS pid={pid} DONE t={}", now());
    Ok(())
}

fn serve_session(
    stream: TcpStream,
    index: usize,
    rid_a: u64,
    rid_b: u64,
    private_key: &PrivateKey,
    links: &PeerSecrets,
    origin_addr: std::net::SocketAddr,
) -> Result<(), String> {
    let pid = std::process::id();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(std::time::Duration::from_secs(30)))
        .map_err(|e| e.to_string())?;
    let (r, w) = split(stream);

    let mut secret_b = [0u8; 64];
    openssl::rand::rand_bytes(&mut secret_b).expect("rand");
    let mut salt = [0u8; 16];
    openssl::rand::rand_bytes(&mut salt).expect("rand");
    let auth = Authenticator {
        secret_bytes: Box::new(move |_purpose, _ident| {
            Some(ShCredential::Password(CREDENTIAL.to_vec()))
        }),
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
    .map_err(|e| format!("accept_server({origin_addr}): {e}"))?;
    println!(
        "HARNESS pid={pid} session {index}: handshake ok proposal={} id={}",
        accepts.purpose, accepts.id
    );
    let mut session: SecureSession<TcpStream, TcpStream> = accepts.session;

    let login1 = session.receive().map_err(|e| e.to_string())?;
    let op1 = client_opcode(&login1);
    if op1 != ClientOp::Login as u32 {
        return Err(format!("first message has opcode {op1}, expected Login"));
    }
    session
        .send(&msg_login_complete(0x0c1d))
        .map_err(|e| e.to_string())?;
    session
        .send(&msg_networks([26, 0, 0, 1], [0xfd; 16]))
        .map_err(|e| e.to_string())?;
    println!("HARNESS pid={pid} session {index}: LoginComplete + Networks sent");

    let login2 = session.receive().map_err(|e| e.to_string())?;
    let op2 = client_opcode(&login2);
    if op2 != ClientOp::Login as u32 {
        return Err(format!("second message has opcode {op2}, expected Login"));
    }
    let target = login_target_rid(&login2).ok_or("login of purpose 5 without target_rid")?;
    if target != rid_a && target != rid_b {
        return Err(format!("target {target} is not a known peer"));
    }
    let cid = ((rid_a.max(rid_b)) << 8) ^ target ^ (index as u64);
    let secret = peer_secret(links, target, if target == rid_a { rid_b } else { rid_a });
    let nc = rustmin_vpn::protocol::control::NewConnection {
        cid: cid | 1,
        rid: target,
        secret: PeerSecret::new(secret).expect("broker secret"),
    };
    session.send(&nc.as_bytes()).map_err(|e| e.to_string())?;
    println!(
        "HARNESS pid={pid} session {index}: NewConnection to rid={target} cid={} t={}",
        cid | 1,
        now()
    );

    let _ = session.receive();
    println!("HARNESS pid={pid} session {index}: closed t={}", now());
    Ok(())
}

fn get_material(addr: &str, rid: u64, other_rid: u64) -> Result<Vec<u8>, String> {
    let pid = std::process::id();
    let module_hex = std::fs::read_to_string(file("modulus")).map_err(|e| e.to_string())?;
    let module = {
        let b = module_hex.trim();
        (0..b.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&b[i..i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let the_key = PublicKey::init(&module).map_err(|e| format!("harness key: {e}"))?;

    let mut session =
        ControlSession::open_at(addr, 4, rid, CREDENTIAL, &the_key).map_err(|e| e.to_string())?;
    println!("CLIENT pid={pid} rid={rid} control session open");

    session
        .send_login_attach(NODE_NAME, 0)
        .map_err(|e| format!("attach: {e}"))?;
    println!("CLIENT pid={pid} rid={rid} ATTACHED online");

    let nc = session
        .request_peer_connection(NODE_NAME, other_rid)
        .map_err(|e| format!("broker: {e}"))?;
    println!(
        "CLIENT pid={pid} rid={rid} NEW_CONNECTION cid={} target_rid={} secret_len={}",
        nc.cid,
        nc.rid,
        nc.secret.len()
    );
    if nc.rid != other_rid {
        return Err(format!(
            "NewConnection for rid={}, expected {}",
            nc.rid, other_rid
        ));
    }
    if nc.secret.len() < 6 {
        return Err("the secret of the broker is too short".into());
    }
    Ok(nc.secret.expose().to_vec())
}

fn run_acceptor() -> Result<(), String> {
    let pid = std::process::id();
    let control: String = std::env::var("PEER_PROOF_CONTROL").expect("PEER_PROOF_CONTROL");
    let port: u16 = std::env::var("PEER_PROOF_LISTEN")
        .expect("PEER_PROOF_LISTEN")
        .parse()
        .expect("port");

    let secret = get_material(&control, RID_RESPONDER, RID_OPENER)?;
    println!(
        "ACCEPTOR pid={pid} MATERIAL_FROM_BROKER len={}",
        secret.len()
    );

    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let published_port = listener.local_addr().map_err(|e| e.to_string())?.port();
    std::fs::write(file("listening"), format!("{published_port}\n")).map_err(|e| e.to_string())?;
    let (stream, origin_addr) = listener.accept().map_err(|e| e.to_string())?;
    println!("ACCEPTOR pid={pid} connection from {origin_addr}");
    let (r, w) = split(stream);

    let draw = PeerRandomDraw::generate().unwrap();
    let t0 = Instant::now();
    let (rx, tx) = buffers();
    let l = side(RID_RESPONDER, RID_OPENER, VIP_RESPONDER, secret);
    let mut channel =
        PeerChannel::accept(r, w, rx, tx, &l, &draw).map_err(|e| format!("handshake: {e}"))?;
    println!(
        "ACCEPTOR pid={pid} HANDSHAKE_OK ms={} version={} mac_peer={}",
        t0.elapsed().as_millis(),
        channel.version,
        hex(&channel.peer_mac)
    );
    assert_eq!(channel.version, SERVICE_VERSION);
    assert_eq!(channel.peer_mac, mac_of(VIP_OPENER));

    let received = loop {
        match channel.receive() {
            Ok(Some(PeerMessage::Keepalive(s))) => {
                channel.reply_keepalive(s).map_err(|e| e.to_string())?;
                println!("ACCEPTOR pid={pid} KEEPALIVE_ANSWERED seq={s}");
            }
            Ok(Some(PeerMessage::Frames(frame))) => break frame,
            Ok(Some(o)) => return Err(format!("unexpected message: {o:?}")),
            Ok(None) => return Err("the channel closed before the frame".into()),
            Err(e) => return Err(format!("receive: {e}")),
        }
    };
    if received.len() != 1 {
        return Err(format!("expected 1 frame, got {}", received.len()));
    }
    let v = verify_frame(
        &received[0],
        b'A',
        mac_of(VIP_OPENER),
        mac_of(VIP_RESPONDER),
    )?;
    println!(
        "ACCEPTOR pid={pid} RECEIVED_A_TO_B dir={} bytes={} sha256={}",
        v.direction as char, v.length, v.summary
    );

    let response = build_frame(mac_of(VIP_RESPONDER), mac_of(VIP_OPENER), b'B', 1);
    channel
        .send_frames(&[&response])
        .map_err(|e| e.to_string())?;
    println!(
        "ACCEPTOR pid={pid} SENT_B_TO_A bytes={} sha256={} t={}",
        response.len(),
        hex(&sha256(&response)),
        now()
    );

    loop {
        match channel.receive() {
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) => break,
        }
    }
    println!("ACCEPTOR pid={pid} DONE t={}", now());
    Ok(())
}

fn run_opener() -> Result<(), String> {
    let pid = std::process::id();
    let control: String = std::env::var("PEER_PROOF_CONTROL").expect("PEER_PROOF_CONTROL");

    let secret = get_material(&control, RID_OPENER, RID_RESPONDER)?;
    println!("OPENER pid={pid} MATERIAL_FROM_BROKER len={}", secret.len());

    let mut port: Option<u16> = None;
    for _ in 0..400 {
        if let Ok(t) = std::fs::read_to_string(file("listening")) {
            if let Ok(p) = t.trim().parse::<u16>() {
                port = Some(p);
                break;
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(25));
    }
    let port = port.ok_or_else(|| "the acceptor did not publish its port".to_string())?;

    let stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let (r, w) = split(stream);
    let draw = PeerRandomDraw::generate().unwrap();
    let t0 = Instant::now();
    let (rx, tx) = buffers();
    let l = side(RID_OPENER, RID_RESPONDER, VIP_OPENER, secret);
    let mut channel =
        PeerChannel::open(r, w, rx, tx, &l, &draw).map_err(|e| format!("handshake: {e}"))?;
    println!(
        "OPENER pid={pid} HANDSHAKE_OK ms={} version={} mac_peer={}",
        t0.elapsed().as_millis(),
        channel.version,
        hex(&channel.peer_mac)
    );
    assert_eq!(channel.version, SERVICE_VERSION);
    assert_eq!(channel.peer_mac, mac_of(VIP_RESPONDER));

    let seq = channel.request_keepalive().map_err(|e| e.to_string())?;
    println!("OPENER pid={pid} KEEPALIVE_REQUEST seq={seq}");

    let send = build_frame(mac_of(VIP_OPENER), mac_of(VIP_RESPONDER), b'A', 1);
    channel.send_frames(&[&send]).map_err(|e| e.to_string())?;
    println!(
        "OPENER pid={pid} SENT_A_TO_B bytes={} sha256={} t={}",
        send.len(),
        hex(&sha256(&send)),
        now()
    );

    let received = loop {
        match channel.receive() {
            Ok(Some(PeerMessage::KeepaliveReply(s))) => {
                println!("OPENER pid={pid} KEEPALIVE_ANSWERED seq={s}");
                assert_eq!(s, seq, "keepalive sequence mismatch");
            }
            Ok(Some(PeerMessage::Frames(frame))) => break frame,
            Ok(Some(o)) => return Err(format!("unexpected message: {o:?}")),
            Ok(None) => return Err("the channel closed before the reply".into()),
            Err(e) => return Err(format!("receive: {e}")),
        }
    };
    if received.len() != 1 {
        return Err(format!("expected 1 frame, got {}", received.len()));
    }
    let v = verify_frame(
        &received[0],
        b'B',
        mac_of(VIP_RESPONDER),
        mac_of(VIP_OPENER),
    )?;
    println!(
        "OPENER pid={pid} RECEIVED_B_TO_A dir={} bytes={} sha256={}",
        v.direction as char, v.length, v.summary
    );
    println!("OPENER pid={pid} DONE t={}", now());
    Ok(())
}

#[test]
fn bidirectional_proof_with_broker_material() {
    match std::env::var("PEER_PROOF_ROLE").as_deref() {
        Ok("harness") => {
            run_harness().expect("harness failed");
            return;
        }
        Ok("acceptor") => {
            run_acceptor().expect("responder process failed");
            return;
        }
        Ok("opener") => {
            run_opener().expect("opener process failed");
            return;
        }
        _ => {}
    }

    let exe = std::env::current_exe().expect("current_exe");
    let mark = format!("pid{}-{}", std::process::id(), now());
    std::env::set_var("PEER_PROOF_TAG", &mark);
    for f in ["modulus", "port", "listening"] {
        let _ = std::fs::remove_file(file(f));
    }

    let control_port = 0u16;
    let peer_port = 0u16;
    let _control = format!("127.0.0.1:{control_port}");
    println!("PARENT pid={} mark={mark} t={}", std::process::id(), now());

    let start = Instant::now();

    let mut f_harness = Command::new(&exe)
        .env("PEER_PROOF_ROLE", "harness")
        .env("PEER_PROOF_TAG", &mark)
        .env("PEER_PROOF_PORT", control_port.to_string())
        .args(["--nocapture", "--test-threads=1"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn harness");

    let wait = |device: &str, limit: usize| -> bool {
        for _ in 0..limit {
            if std::fs::read_to_string(device).is_ok() {
                return true;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        false
    };
    if !wait(&file("port"), 400) {
        let _ = f_harness.kill();
        panic!("harness did not publish the control port");
    }
    let control_port: u16 = std::fs::read_to_string(file("port"))
        .expect("published port")
        .trim()
        .parse()
        .expect("invalid published port");
    let control = format!("127.0.0.1:{control_port}");
    println!("PARENT control at {control}");

    let mut f_acceptor = Command::new(&exe)
        .env("PEER_PROOF_ROLE", "acceptor")
        .env("PEER_PROOF_TAG", &mark)
        .env("PEER_PROOF_CONTROL", &control)
        .env("PEER_PROOF_LISTEN", peer_port.to_string())
        .args(["--nocapture", "--test-threads=1"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn responder");

    let mut f_opener = Command::new(&exe)
        .env("PEER_PROOF_ROLE", "opener")
        .env("PEER_PROOF_TAG", &mark)
        .env("PEER_PROOF_CONTROL", &control)
        .env("PEER_PROOF_LISTEN", peer_port.to_string())
        .args(["--nocapture", "--test-threads=1"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn opener");

    let mut log_text = String::new();
    for (name, child) in [
        ("harness", &mut f_harness),
        ("acceptor", &mut f_acceptor),
        ("opener", &mut f_opener),
    ] {
        let status = child.wait().expect("wait");
        let mut buf = String::new();
        if let Some(out) = child.stdout.as_mut() {
            let _ = out.read_to_string(&mut buf);
        }
        println!("--- child {name} pid={} status={status} ---", child.id());
        println!("{buf}");
        log_text.push_str(&buf);
        log_text.push('\n');
        assert!(status.success(), "child {name} failed: {status:?}");
    }

    assert!(
        log_text.matches("NEW_CONNECTION cid=").count() >= 2,
        "both clients must receive NewConnection"
    );
    assert!(
        log_text.matches("MATERIAL_FROM_BROKER len=").count() >= 2,
        "both clients must use the broker material"
    );
    assert!(
        log_text.contains("ATTACHED online"),
        "clients did not attach"
    );
    assert!(log_text.contains("HANDSHAKE_OK"), "no peer handshake");
    assert!(log_text.contains("SENT_A_TO_B"), "nothing sent A->B");
    assert!(log_text.contains("RECEIVED_A_TO_B"), "no A->B receive");
    assert!(log_text.contains("SENT_B_TO_A"), "nothing sent B->A");
    assert!(log_text.contains("RECEIVED_B_TO_A"), "no B->A receive");
    assert!(
        log_text.contains("ACCEPTOR") && log_text.contains("DONE"),
        "responder did not finish"
    );
    assert!(
        log_text.contains("OPENER") && log_text.contains("DONE"),
        "opener did not finish"
    );

    println!(
        "PROOF BROKER-BACKED DONE ms={} t={}",
        start.elapsed().as_millis(),
        now()
    );
}
