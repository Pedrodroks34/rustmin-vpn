//! `PeerChannel` is the only thing between a frame and the wire. The first tests read the
//! sources, the last ones look at the bytes that a transport carries.

use rustmin_vpn::daemon::ipc::{IpcCommand, IpcHandler, IpcResponse};
use rustmin_vpn::daemon::Daemon;
use rustmin_vpn::peer::channel::{
    mac_for_vip, HandshakeSide, PeerChannel, PeerMessage, PeerRandomDraw, MAX_RECORD_LEN,
};
use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept, udp_direct_connect};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::transport::enet_adapter::EnetAdapter;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Barrier, Mutex};

fn source_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

/// Every Rust file at `path`, relative to `src/`, without files that hold only tests.
fn production_files(path: &str) -> Vec<PathBuf> {
    fn collect(path: &Path, files: &mut Vec<PathBuf>) {
        if path.is_dir() {
            for entry in std::fs::read_dir(path).unwrap() {
                collect(&entry.unwrap().path(), files);
            }
        } else if path.extension().is_some_and(|e| e == "rs") {
            let name = path.file_stem().unwrap().to_string_lossy().into_owned();
            if !name.ends_with("_tests") && !name.starts_with("tests") {
                files.push(path.to_path_buf());
            }
        }
    }
    let mut files = Vec::new();
    collect(&source_root().join(path), &mut files);
    assert!(!files.is_empty(), "{path} has no source file");
    files
}

/// The lines before the first test module, without comments.
fn production_lines(file: &Path) -> Vec<(usize, String)> {
    let text = std::fs::read_to_string(file).unwrap();
    let mut lines = Vec::new();
    let mut previous_is_test_gate = false;
    for (number, line) in text.lines().enumerate() {
        let code = line.split("//").next().unwrap().trim_end();
        let is_module = code.starts_with("mod ") && code.ends_with('{');
        if previous_is_test_gate && is_module {
            break;
        }
        previous_is_test_gate = code == "#[cfg(test)]";
        lines.push((number + 1, code.to_string()));
    }
    lines
}

fn find(paths: &[&str], refused: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for file in paths.iter().flat_map(|path| production_files(path)) {
        for (number, line) in production_lines(&file) {
            if let Some(word) = refused.iter().find(|word| line.contains(**word)) {
                found.push(format!("{}:{number}: {word}", file.display()));
            }
        }
    }
    found
}

/// The live path never builds a cipher and never seals a record on its own.
#[test]
fn the_live_path_has_no_cipher_of_its_own() {
    let found = find(
        &[
            "datapath.rs",
            "orchestration",
            "peer/link.rs",
            "peer/direct_tcp.rs",
            "peer/direct_udp.rs",
            "relay",
            "transport",
            "daemon",
        ],
        &[
            "record_cipher",
            "RecordCipher",
            "ChannelCipher",
            "openssl::symm",
            "openssl::cipher",
            "openssl::aes",
            "enable_encryption",
            "enable_cipher",
            "install_cipher",
            "send_secure",
            "receive_secure",
            "send_encrypted",
            "PeerManager",
            "SessionManager",
        ],
    );
    assert!(found.is_empty(), "{found:#?}");
}

/// One file uses the block cipher and one more uses the record cipher for peers, one for the
/// control session.
#[test]
fn each_primitive_has_one_implementation() {
    let users = |word: &str| -> Vec<String> {
        let mut files: Vec<String> = production_files("")
            .into_iter()
            .filter(|file| {
                production_lines(file)
                    .iter()
                    .any(|(_, line)| line.contains(word))
            })
            .map(|file| {
                let file = file.strip_prefix(source_root()).unwrap();
                file.to_string_lossy().into_owned()
            })
            .collect();
        files.sort();
        files
    };
    assert_eq!(users("aes_256_cbc"), ["crypto/record_cipher.rs"]);
    assert_eq!(users("RecordCipher"), ["crypto/record_cipher.rs"]);
    assert_eq!(
        users("ChannelCipher"),
        [
            "crypto/record_cipher.rs",
            "peer/channel.rs",
            "session/secure_session.rs"
        ]
    );
    assert_eq!(users("mod_exp"), ["session/secure_session.rs"]);
    assert_eq!(users("public_encrypt"), ["session/secure_session.rs"]);
    assert_eq!(
        users("PeerChannel::open"),
        ["peer/link.rs"],
        "another way into the peer channel"
    );
    assert_eq!(
        users("PeerChannel::accept"),
        ["peer/link.rs"],
        "another way into the peer channel"
    );
}

/// A malformed record or a library failure must end one channel, not the daemon.
#[test]
fn cryptographic_code_does_not_panic_on_purpose() {
    let found = find(
        &["crypto", "session/secure_session.rs", "peer/channel.rs"],
        &[
            ".unwrap()",
            ".expect(",
            "assert!(",
            "assert_eq!(",
            "assert_ne!(",
            "panic!(",
            "unreachable!(",
            "todo!(",
            "unimplemented!(",
        ],
    );
    assert!(found.is_empty(), "{found:#?}");
}

/// These commands once opened a transport and a cipher outside `PeerChannel`. Their form stays
/// part of the socket contract, but they do nothing.
#[tokio::test]
async fn commands_that_bypassed_the_peer_channel_are_refused() {
    let mut config = rustmin_vpn::config::Config::default();
    config.interface.mock_mode = true;
    let daemon = Daemon::new(config);
    let context = daemon.context();
    let (rid, nid) = (970_003, [7; 16]);
    context.handle(IpcCommand::AddPeer { rid, nid }).await;
    for command in [
        IpcCommand::ConnectPeer {
            rid,
            nid,
            addr: "127.0.0.1:9".to_string(),
        },
        IpcCommand::InitiatePeerHandshake { rid },
        IpcCommand::SendPeerData {
            rid,
            data: vec![1; 60],
        },
    ] {
        let answer = context.handle(command).await;
        assert!(
            matches!(answer, IpcResponse::Error { code: 501, .. }),
            "{answer:?}"
        );
    }
    match context.handle(IpcCommand::PeerSessionStatus { rid }).await {
        IpcResponse::PeerSessionStatus {
            state,
            transport_type,
            ..
        } => assert_eq!((state.as_str(), transport_type), ("Disconnected", None)),
        other => panic!("expected the state of the peer, got {other:?}"),
    }
}

const RIDS: [u64; 2] = [970_001, 970_002];
const VIPS: [[u8; 4]; 2] = [[26, 7, 0, 1], [26, 7, 0, 2]];
const FRAMES: usize = 16;

fn side(own: usize) -> HandshakeSide {
    HandshakeSide {
        own_rid: RIDS[own],
        peer_rid: RIDS[1 - own],
        peer_vip: VIPS[1 - own],
        mac: mac_for_vip(VIPS[own]),
        secret: PeerSecret::new(b"synthetic-capture-test".to_vec()).unwrap(),
    }
}

fn known_frame() -> Vec<u8> {
    b"KNOWN-PLAINTEXT!".repeat(60)
}

#[derive(Clone, Default)]
struct Wire(Arc<Mutex<Vec<u8>>>);

struct Tapped<W> {
    inner: W,
    wire: Wire,
}

impl<W: Write> Write for Tapped<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.wire.0.lock().unwrap().extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Runs the handshake and sends the known frame both ways. Returns what both sides wrote.
fn carry<R, W>(opener: (R, W), acceptor: (R, W)) -> Vec<u8>
where
    R: Read + Send + 'static,
    W: Write + Send + 'static,
{
    let wire = Wire::default();
    // Both sides keep the transport open until the other one has read everything.
    let finished = Arc::new(Barrier::new(2));
    let sides = [opener, acceptor].into_iter().enumerate();
    let sides: Vec<_> = sides
        .map(|(own, (r, inner))| {
            let (wire, finished) = (wire.clone(), finished.clone());
            std::thread::spawn(move || {
                let w = Tapped { inner, wire };
                let buffer = || vec![0u8; MAX_RECORD_LEN];
                let draw = PeerRandomDraw::generate().unwrap();
                let mut channel = if own == 0 {
                    PeerChannel::open(r, w, buffer(), buffer(), &side(own), &draw)
                } else {
                    PeerChannel::accept(r, w, buffer(), buffer(), &side(own), &draw)
                }
                .unwrap();
                let frame = known_frame();
                for _ in 0..FRAMES {
                    channel.send_frame(&frame).unwrap();
                }
                for _ in 0..FRAMES {
                    match channel.receive().unwrap() {
                        Some(PeerMessage::Frames(frames)) => assert_eq!(frames, [&frame[..]]),
                        other => panic!("expected the frame, got {other:?}"),
                    }
                }
                finished.wait();
            })
        })
        .collect();
    for side in sides {
        side.join().unwrap();
    }
    let bytes = wire.0.lock().unwrap().clone();
    bytes
}

fn assert_no_plaintext(wire: &[u8]) {
    let frame = known_frame();
    assert!(
        wire.len() > 2 * FRAMES * frame.len(),
        "the frames did not cross the tapped transport"
    );
    assert!(
        !wire.windows(8).any(|window| window == &frame[..8]),
        "a part of a frame crossed the transport in clear"
    );
}

/// The relay and direct TCP both give the channel a TCP stream.
#[test]
fn a_tcp_or_relay_stream_carries_no_plaintext() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let a = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (b, _) = listener.accept().unwrap();
    let wire = carry((a.try_clone().unwrap(), a), (b.try_clone().unwrap(), b));
    assert_no_plaintext(&wire);
}

/// The adapter answers `WouldBlock` when it has nothing. A link waits for more, and so does this.
struct Waiting<R>(R);

impl<R: Read> Read for Waiting<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            match self.0.read(buf) {
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        && std::time::Instant::now() < deadline => {}
                result => return result,
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enet_transport_carries_no_plaintext() {
    let probe = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = probe.local_addr().unwrap();
    drop(probe);
    let nonce = random_nonce().unwrap();
    let (a, b) = tokio::join!(
        udp_direct_accept(address, 0, 0, 0, nonce),
        udp_direct_connect(address, 0, 0, 0, nonce),
    );
    let halves = |channel| {
        let (reader, writer) = EnetAdapter::new(channel).split();
        (Waiting(reader), writer)
    };
    let (a, b) = (halves(a.unwrap()), halves(b.unwrap()));
    let wire = tokio::task::spawn_blocking(move || carry(a, b))
        .await
        .unwrap();
    assert_no_plaintext(&wire);
}
