use rustmin_vpn::peer::channel::{
    HandshakeSide, Mac, PeerChannel, PeerMessage, PeerRandomDraw, MAX_RECORD_LEN, SERVICE_VERSION,
};
use rustmin_vpn::peer::secret::PeerSecret;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAGIC: &[u8; 8] = b"PEERPROF";
const ETHERTYPE: u16 = 0x88b5;
const BODY: usize = 32;
const HEADER: usize = 61;

const RID_OPENER: u64 = 5_000_001;
const RID_RESPONDER: u64 = 5_000_002;
const VIP_OPENER: [u8; 4] = [26, 0, 0, 1];
const VIP_RESPONDER: [u8; 4] = [26, 0, 0, 2];
const SECRET: &[u8] = b"secret-new-connection";

fn mark_run() -> String {
    std::env::var("PEER_PROOF_TAG").unwrap_or_else(|_| format!("pid{}", std::process::id()))
}

fn port_file() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("rustmin-port-{}.txt", mark_run()))
}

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
    let n = u16::try_from(body_bytes.len()).expect("the body fits in u16");
    frame.extend_from_slice(&n.to_be_bytes());
    frame.extend_from_slice(&sha256(&body_bytes));
    frame.extend_from_slice(&body_bytes);
    frame
}

struct Verified {
    direction: u8,
    seq: u32,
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
        return Err(format!(
            "unexpected direction: {} (expected {})",
            direction as char, expected_direction as char
        ));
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
    let expected = body_of(direction, seq);
    if body_bytes != expected.as_slice() {
        return Err("the body does not match the known pattern".into());
    }
    Ok(Verified {
        direction,
        seq,
        length: frame.len(),
        summary: hex(&sha256(frame)),
    })
}

fn side(own_rid: u64, other_rid: u64, vip: [u8; 4]) -> HandshakeSide {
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
        secret: PeerSecret::new(SECRET.to_vec()).expect("test secret"),
    }
}

fn split(s: TcpStream) -> (TcpStream, TcpStream) {
    let w = s.try_clone().expect("try_clone");
    (s, w)
}

fn buffers() -> (Vec<u8>, Vec<u8>) {
    (vec![0u8; MAX_RECORD_LEN], vec![0u8; MAX_RECORD_LEN])
}

fn run_acceptor() -> Result<(), String> {
    let pid = std::process::id();
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let mut f = std::fs::File::create(port_file()).map_err(|e| e.to_string())?;
    writeln!(f, "{port}").map_err(|e| e.to_string())?;
    drop(f);

    println!("ACCEPTOR pid={pid} listening 127.0.0.1:{port} t={}", now());
    let (stream, origin_addr) = listener.accept().map_err(|e| e.to_string())?;
    println!("ACCEPTOR pid={pid} connection from {origin_addr}");
    let (r, w) = split(stream);

    let draw = PeerRandomDraw::generate().unwrap();
    let l = side(RID_RESPONDER, RID_OPENER, VIP_RESPONDER);
    let t0 = Instant::now();
    let (rx, tx) = buffers();
    let mut channel =
        PeerChannel::accept(r, w, rx, tx, &l, &draw).map_err(|e| format!("handshake: {e}"))?;
    println!(
        "ACCEPTOR pid={pid} HANDSHAKE_OK ms={} version={} mac_peer={}",
        t0.elapsed().as_millis(),
        channel.version,
        hex(&channel.peer_mac)
    );
    assert_eq!(
        channel.version, SERVICE_VERSION,
        "unexpected negotiated version"
    );
    assert_eq!(
        channel.peer_mac,
        mac_of(VIP_OPENER),
        "wrong MAC of the peer"
    );

    let received = loop {
        match channel.receive() {
            Ok(Some(PeerMessage::Keepalive(s))) => {
                channel
                    .reply_keepalive(s)
                    .map_err(|e| format!("responder_keepalive: {e}"))?;
                println!("ACCEPTOR pid={pid} KEEPALIVE_ANSWERED seq={s}");
            }
            Ok(Some(PeerMessage::Frames(frame))) => break frame,
            Ok(Some(other_value)) => {
                return Err(format!(
                    "unexpected message before the frame: {other_value:?}"
                ))
            }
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
        "ACCEPTOR pid={pid} RECEIVED_A_TO_B dir={} seq={} bytes={} sha256={}",
        v.direction as char, v.seq, v.length, v.summary
    );

    let response = build_frame(mac_of(VIP_RESPONDER), mac_of(VIP_OPENER), b'B', 1);
    channel
        .send_frames(&[&response])
        .map_err(|e| format!("send_frames: {e}"))?;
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

fn run_opener(port: u16) -> Result<(), String> {
    let pid = std::process::id();
    let stream = TcpStream::connect(("127.0.0.1", port)).map_err(|e| e.to_string())?;
    let (r, w) = split(stream);

    let draw = PeerRandomDraw::generate().unwrap();
    let l = side(RID_OPENER, RID_RESPONDER, VIP_OPENER);
    let t0 = Instant::now();
    let (rx, tx) = buffers();
    let mut channel =
        PeerChannel::open(r, w, rx, tx, &l, &draw).map_err(|e| format!("handshake: {e}"))?;
    println!(
        "OPENER pid={pid} HANDSHAKE_OK ms={} version={} mac_peer={}",
        t0.elapsed().as_millis(),
        channel.version,
        hex(&channel.peer_mac)
    );
    assert_eq!(
        channel.version, SERVICE_VERSION,
        "unexpected negotiated version"
    );
    assert_eq!(
        channel.peer_mac,
        mac_of(VIP_RESPONDER),
        "wrong MAC of the peer"
    );

    let seq = channel
        .request_keepalive()
        .map_err(|e| format!("request_keepalive: {e}"))?;
    println!("OPENER pid={pid} KEEPALIVE_REQUEST seq={seq}");

    let send = build_frame(mac_of(VIP_OPENER), mac_of(VIP_RESPONDER), b'A', 1);
    channel
        .send_frames(&[&send])
        .map_err(|e| format!("send_frames: {e}"))?;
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
            Ok(Some(other_value)) => return Err(format!("unexpected message: {other_value:?}")),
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
        "OPENER pid={pid} RECEIVED_B_TO_A dir={} seq={} bytes={} sha256={}",
        v.direction as char, v.seq, v.length, v.summary
    );
    println!("OPENER pid={pid} DONE t={}", now());
    Ok(())
}

#[test]
fn bidirectional_proof_two_processes() {
    match std::env::var("PEER_PROOF_ROLE").as_deref() {
        Ok("acceptor") => {
            run_acceptor().expect("responder process failed");
            return;
        }
        Ok("opener") => {
            let port: u16 = std::env::var("PEER_PROOF_PORT")
                .expect("PEER_PROOF_PORT missing")
                .parse()
                .expect("invalid port");
            run_opener(port).expect("opener process failed");
            return;
        }
        _ => {}
    }

    let exe = std::env::current_exe().expect("current_exe");
    let _ = std::fs::remove_file(port_file());
    let mark = format!("pid{}-{}", std::process::id(), now());
    std::env::set_var("PEER_PROOF_TAG", &mark);
    println!("PARENT pid={} binary={}", std::process::id(), exe.display());
    let start = Instant::now();

    let mut child_acceptor = Command::new(&exe)
        .env("PEER_PROOF_ROLE", "acceptor")
        .env("PEER_PROOF_TAG", &mark)
        .args(["--nocapture", "--test-threads=1"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn responder");

    let port = {
        let mut attempts = 0;
        loop {
            if let Ok(txt) = std::fs::read_to_string(port_file()) {
                if let Ok(p) = txt.trim().parse::<u16>() {
                    break p;
                }
            }
            if attempts > 400 {
                let _ = child_acceptor.kill();
                panic!("the responder did not publish its port within 10 s");
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
            attempts += 1;
        }
    };
    println!("PARENT port of the acceptor = {port}");

    let mut child_opener = Command::new(&exe)
        .env("PEER_PROOF_ROLE", "opener")
        .env("PEER_PROOF_TAG", &mark)
        .env("PEER_PROOF_PORT", port.to_string())
        .args(["--nocapture", "--test-threads=1"])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn opener");

    let mut log_text = String::new();
    for (name, child) in [
        ("acceptor", &mut child_acceptor),
        ("opener", &mut child_opener),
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

    assert!(log_text.contains("HANDSHAKE_OK"), "no complete handshake");
    assert!(
        log_text.contains("KEEPALIVE_REQUEST"),
        "no keepalive request"
    );
    assert!(
        log_text.contains("KEEPALIVE_ANSWERED"),
        "no keepalive reply"
    );
    assert!(log_text.contains("SENT_A_TO_B"), "nothing sent A->B");
    assert!(log_text.contains("RECEIVED_A_TO_B"), "no A->B receive");
    assert!(log_text.contains("SENT_B_TO_A"), "nothing sent B->A");
    assert!(log_text.contains("RECEIVED_B_TO_A"), "no B->A receive");
    assert!(log_text.contains("ACCEPTOR pid="), "no responder process");
    assert!(
        log_text.matches("DONE").count() >= 2,
        "both sides must finish (seen {})",
        log_text.matches("DONE").count()
    );
    assert!(log_text.contains("OPENER pid="), "no opener process");

    println!(
        "PROOF BOTH_WAYS DONE ms={} t={}",
        start.elapsed().as_millis(),
        now()
    );
}
