//! The complete peer handshake against a peer that does not follow it. The scripted side uses
//! the real SH messages and changes one value; the side under test is `PeerChannel` itself.

use openssl::bn::{BigNum, BigNumRef};
use rustmin_vpn::peer::channel::{
    mac_for_vip, HandshakeError, HandshakeSide, PeerChannel, PeerMessage, PeerRandomDraw,
    MAX_RECORD_LEN,
};
use rustmin_vpn::peer::direct_udp::{random_nonce, udp_direct_accept, udp_direct_connect};
use rustmin_vpn::peer::secret::PeerSecret;
use rustmin_vpn::session::secure_session::{ShClient, ShError, ShServer};
use rustmin_vpn::transport::enet_adapter::{EnetAdapter, EnetReader, EnetWriter};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

const OPENER_RID: u64 = 990_001;
const RESPONDER_RID: u64 = 990_002;
const OPENER_VIP: [u8; 4] = [26, 9, 0, 1];
const RESPONDER_VIP: [u8; 4] = [26, 9, 0, 2];
const SECRET: &[u8] = b"synthetic-offer-secret";
const WRONG_SECRET: &[u8] = b"synthetic-other-secret";
const FRAME: &[u8] = b"frame that only an authenticated peer may see";

/// Position of the value in a message with one record: index record, then the record header.
const VALUE_AT: usize = 12;

fn opener_side(secret: &[u8]) -> HandshakeSide {
    HandshakeSide {
        own_rid: OPENER_RID,
        peer_rid: RESPONDER_RID,
        peer_vip: RESPONDER_VIP,
        mac: mac_for_vip(OPENER_VIP),
        secret: PeerSecret::new(secret.to_vec()).unwrap(),
    }
}

fn responder_side(secret: &[u8]) -> HandshakeSide {
    HandshakeSide {
        own_rid: RESPONDER_RID,
        peer_rid: OPENER_RID,
        peer_vip: OPENER_VIP,
        mac: mac_for_vip(RESPONDER_VIP),
        secret: PeerSecret::new(secret.to_vec()).unwrap(),
    }
}

/// Everything the side under test wrote.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Capture {
    /// Splits the bytes into `u32be(length) ‖ body` records; a rest would be a broken record.
    fn records(&self) -> Vec<Vec<u8>> {
        let bytes = self.0.lock().unwrap();
        let mut rest = &bytes[..];
        let mut records = Vec::new();
        while !rest.is_empty() {
            let (length, after) = rest.split_first_chunk().expect("whole record header");
            let (body, after) = after.split_at(u32::from_be_bytes(*length) as usize);
            records.push(body.to_vec());
            rest = after;
        }
        records
    }

    /// The handshake steps written in clear. Panics if anything else was written, such as the
    /// sealed marker that starts the encrypted part.
    fn steps(&self) -> Vec<u32> {
        self.records()
            .iter()
            .map(|record| {
                assert_eq!(
                    record[..4],
                    [0x10, 0, 0, 4],
                    "a record is not an SH message"
                );
                u32::from_be_bytes(record[4..8].try_into().unwrap())
            })
            .collect()
    }
}

struct Recording<W> {
    inner: W,
    capture: Capture,
}

impl<W: Write> Write for Recording<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.capture.0.lock().unwrap().extend_from_slice(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn buffer() -> Vec<u8> {
    vec![0; MAX_RECORD_LEN]
}

fn open<R: Read, W: Write>(r: R, w: W, secret: &[u8]) -> Result<PeerChannel<R, W>, HandshakeError> {
    let draw = PeerRandomDraw::generate()?;
    PeerChannel::open(r, w, buffer(), buffer(), &opener_side(secret), &draw)
}

fn accept<R: Read, W: Write>(
    r: R,
    w: W,
    secret: &[u8],
) -> Result<PeerChannel<R, W>, HandshakeError> {
    let draw = PeerRandomDraw::generate()?;
    PeerChannel::accept(r, w, buffer(), buffer(), &responder_side(secret), &draw)
}

/// The other side may have refused and closed already, so a failed write is not an error here.
fn send_record(w: &mut impl Write, body: &[u8]) {
    let mut record = (body.len() as u32).to_be_bytes().to_vec();
    record.extend_from_slice(body);
    let _ = w.write_all(&record).and_then(|()| w.flush());
}

/// `None` when the other side closed instead of answering.
fn read_record(r: &mut impl Read) -> Option<Vec<u8>> {
    let mut length = [0u8; 4];
    r.read_exact(&mut length).ok()?;
    let mut body = vec![0u8; u32::from_be_bytes(length) as usize];
    r.read_exact(&mut body).ok()?;
    Some(body)
}

/// Same message with another value in its only record.
fn with_value(message: &[u8], value: &[u8]) -> Vec<u8> {
    let mut changed = message[..VALUE_AT].to_vec();
    changed[9..VALUE_AT].copy_from_slice(&(value.len() as u32).to_be_bytes()[1..]);
    changed.extend_from_slice(value);
    changed
}

/// What the scripted peer changes. Each function gets the honest message and returns the one
/// that goes on the wire.
#[derive(Clone, Copy)]
struct Script<'a> {
    group: &'a dyn Fn(&[u8]) -> Vec<u8>,
    public: &'a dyn Fn(&[u8]) -> Vec<u8>,
    proof: &'a dyn Fn(&[u8]) -> Vec<u8>,
}

fn honest(message: &[u8]) -> Vec<u8> {
    message.to_vec()
}

const HONEST: Script = Script {
    group: &honest,
    public: &honest,
    proof: &honest,
};

/// Opener role of the scripted peer, up to SH-5. Returns whether SH-6 arrived.
fn scripted_opener(r: &mut impl Read, w: &mut impl Write, script: &Script) -> bool {
    let mut client = ShClient::new(RESPONDER_RID, SECRET, &[0x21; 64]).unwrap();
    let mut out = vec![0u8; 4096];
    let mut hello = [0u8; 20];
    send_record(w, client.hello(&mut hello));
    let Some(sh2) = read_record(r) else {
        return false;
    };
    let n = client.group(&sh2, &mut out).unwrap();
    send_record(w, &(script.public)(&out[..n]));
    let Some(sh4) = read_record(r) else {
        return false;
    };
    let n = client.public(&sh4, &mut out).unwrap();
    send_record(w, &(script.proof)(&out[..n]));
    read_record(r).is_some()
}

/// Responder role of the scripted peer, up to SH-6. Returns the record that followed SH-6.
fn scripted_responder(r: &mut impl Read, w: &mut impl Write, script: &Script) -> Option<Vec<u8>> {
    let mut server = ShServer::new(&[0x43; 64]).unwrap();
    let mut out = vec![0u8; 4096];
    server.hello(&read_record(r)?).unwrap();
    let n = server
        .offer_password(SECRET, &[0x65; 16], &mut out)
        .unwrap();
    send_record(w, &(script.group)(&out[..n]));
    let sh3 = read_record(r)?;
    let n = server.public(&sh3, &mut out).unwrap();
    send_record(w, &(script.public)(&out[..n]));
    let sh5 = read_record(r)?;
    let (sh6, _) = server.finish(&sh5, &mut out).unwrap();
    send_record(w, &(script.proof)(&sh6));
    read_record(r)
}

/// The result of the acceptor under test and the steps it wrote.
fn accept_from(script: &Script) -> (HandshakeError, Vec<u32>) {
    let (local, mut remote) = UnixStream::pair().unwrap();
    let capture = Capture::default();
    let writer = Recording {
        inner: local.try_clone().unwrap(),
        capture: capture.clone(),
    };
    let acceptor = std::thread::spawn(move || accept(local, writer, SECRET).map(drop));
    let answered = scripted_opener(&mut remote.try_clone().unwrap(), &mut remote, script);
    drop(remote);
    let error = acceptor.join().unwrap().expect_err("the peer was accepted");
    assert!(!answered, "SH-6 was sent to a peer without a proof");
    (error, capture.steps())
}

fn open_to(script: &Script) -> (HandshakeError, Vec<u32>) {
    let (local, mut remote) = UnixStream::pair().unwrap();
    let capture = Capture::default();
    let writer = Recording {
        inner: local.try_clone().unwrap(),
        capture: capture.clone(),
    };
    let opener = std::thread::spawn(move || open(local, writer, SECRET).map(drop));
    let next = scripted_responder(&mut remote.try_clone().unwrap(), &mut remote, script);
    drop(remote);
    let error = opener.join().unwrap().expect_err("the peer was accepted");
    assert!(next.is_none(), "the opener went on after the refusal");
    (error, capture.steps())
}

fn exchange<R1, W1, R2, W2>(mut a: PeerChannel<R1, W1>, mut b: PeerChannel<R2, W2>)
where
    R1: Read,
    W1: Write,
    R2: Read,
    W2: Write,
{
    for _ in 0..2 {
        a.send_frame(FRAME).unwrap();
        b.send_frame(FRAME).unwrap();
        for message in [a.receive(), b.receive()] {
            match message.unwrap() {
                Some(PeerMessage::Frames(frames)) => assert_eq!(frames, [FRAME]),
                other => panic!("expected the frame, got {other:?}"),
            }
        }
    }
}

/// A new attempt, with the same offer secret and new random values.
fn legitimate_handshake_succeeds() {
    let (a, b) = UnixStream::pair().unwrap();
    let opener = std::thread::spawn(move || open(a.try_clone().unwrap(), a, SECRET));
    let accepted = accept(b.try_clone().unwrap(), b, SECRET).unwrap();
    exchange(opener.join().unwrap().unwrap(), accepted);
}

/// Public values that no honest peer sends. The group is read from a real SH-2.
fn refused_public_values() -> Vec<(&'static str, Vec<u8>)> {
    let mut server = ShServer::new(&[1; 64]).unwrap();
    let mut hello = [0u8; 20];
    let mut out = vec![0u8; 4096];
    ShClient::new(1, SECRET, &[1; 64])
        .unwrap()
        .hello(&mut hello);
    server.hello(&hello).unwrap();
    server.offer_password(SECRET, &[1; 16], &mut out).unwrap();
    let n = BigNum::from_slice(&out[VALUE_AT..VALUE_AT + 192]).unwrap();
    assert_eq!(n.num_bits(), 1536);
    let sum = |a: &BigNumRef, b: &BigNumRef| {
        let mut r = BigNum::new().unwrap();
        r.checked_add(a, b).unwrap();
        r.to_vec()
    };
    let mut padded_two = vec![0u8; 193];
    padded_two[192] = 2;
    vec![
        ("0 in one byte", vec![0]),
        ("0 in the full length", vec![0; 192]),
        ("N", n.to_vec()),
        ("N + 1", sum(&n, &BigNum::from_u32(1).unwrap())),
        ("2N", sum(&n, &n)),
        ("a valid number in 193 bytes", padded_two),
        ("4096 bytes", vec![0x11; 4096]),
        ("no bytes", Vec::new()),
    ]
}

/// `BadPublic` for a value outside the group, `Malformed` for a record that cannot hold one.
fn is_refused_value(error: &HandshakeError) -> bool {
    matches!(
        error,
        HandshakeError::Authentication(ShError::BadPublic | ShError::Malformed)
    )
}

#[test]
fn the_acceptor_refuses_public_values_outside_the_group() {
    for (name, value) in refused_public_values() {
        let (error, steps) = accept_from(&Script {
            public: &|message| with_value(message, &value),
            ..HONEST
        });
        assert!(is_refused_value(&error), "{name}: {error:?}");
        assert_eq!(steps, [2], "{name}: nothing may follow the refusal");
        legitimate_handshake_succeeds();
    }
}

#[test]
fn the_opener_refuses_public_values_outside_the_group() {
    for (name, value) in refused_public_values() {
        let (error, steps) = open_to(&Script {
            public: &|message| with_value(message, &value),
            ..HONEST
        });
        assert!(is_refused_value(&error), "{name}: {error:?}");
        assert_eq!(steps, [1, 3], "{name}: nothing may follow the refusal");
        legitimate_handshake_succeeds();
    }
}

#[test]
fn the_opener_refuses_another_group() {
    type Change = (&'static str, fn(&mut Vec<u8>));
    const GENERATOR_AT: usize = VALUE_AT + 192;
    let changes: [Change; 6] = [
        ("one bit of N", |m| m[VALUE_AT + 100] ^= 1),
        ("N without its last byte", |m| {
            m.remove(GENERATOR_AT - 1);
            m[11] = 191;
        }),
        ("N with one byte more", |m| {
            m.insert(GENERATOR_AT, 0);
            m[11] = 193;
        }),
        ("g = 2", |m| m[GENERATOR_AT + 4] = 2),
        ("g in two bytes", |m| {
            m.insert(GENERATOR_AT + 5, 0);
            m[GENERATOR_AT + 3] = 2;
        }),
        ("no group at all", |m| m.truncate(8)),
    ];
    for (name, change) in changes {
        let (error, steps) = open_to(&Script {
            group: &|message| {
                let mut message = message.to_vec();
                change(&mut message);
                message
            },
            ..HONEST
        });
        assert!(
            matches!(
                error,
                HandshakeError::Authentication(ShError::BadGroup | ShError::Malformed)
            ),
            "{name}: {error:?}"
        );
        assert_eq!(steps, [1], "{name}: nothing may follow the refusal");
    }
    legitimate_handshake_succeeds();
}

#[test]
fn a_changed_proof_is_refused_by_both_sides() {
    let flipped = |message: &[u8]| {
        let mut message = message.to_vec();
        message[VALUE_AT + 7] ^= 0x10;
        message
    };
    let truncated = |message: &[u8]| with_value(message, &message[VALUE_AT..VALUE_AT + 19]);
    let zeros = |message: &[u8]| with_value(message, &[0; 20]);
    type Change<'a> = (&'a str, &'a dyn Fn(&[u8]) -> Vec<u8>);
    let changes: [Change; 3] = [
        ("one bit", &flipped),
        ("19 bytes", &truncated),
        ("zeros", &zeros),
    ];
    for (name, proof) in changes {
        let script = Script { proof, ..HONEST };
        let bad_proof = |error: &HandshakeError| {
            matches!(error, HandshakeError::Authentication(ShError::BadProof))
        };
        let (error, steps) = accept_from(&script);
        assert!(bad_proof(&error), "{name}: {error:?}");
        assert_eq!(steps, [2, 4], "{name}: no SH-6 for a wrong proof");
        let (error, steps) = open_to(&script);
        assert!(bad_proof(&error), "{name}: {error:?}");
        assert_eq!(
            steps,
            [1, 3, 5],
            "{name}: no sealed record for a wrong proof"
        );
    }
    legitimate_handshake_succeeds();
}

/// Both sides are `PeerChannel`. The one that checks first reports the wrong proof, the other
/// one sees the closed transport, and neither writes a sealed record.
#[test]
fn a_wrong_secret_on_either_side_ends_both() {
    for (opener_secret, acceptor_secret) in [(WRONG_SECRET, SECRET), (SECRET, WRONG_SECRET)] {
        let (a, b) = UnixStream::pair().unwrap();
        let (from_opener, from_acceptor) = (Capture::default(), Capture::default());
        let opener_writer = Recording {
            inner: a.try_clone().unwrap(),
            capture: from_opener.clone(),
        };
        let acceptor_writer = Recording {
            inner: b.try_clone().unwrap(),
            capture: from_acceptor.clone(),
        };
        let opener = std::thread::spawn(move || open(a, opener_writer, opener_secret).map(drop));
        let refusal = accept(b, acceptor_writer, acceptor_secret)
            .map(drop)
            .expect_err("the acceptor took a wrong secret");
        assert!(
            matches!(refusal, HandshakeError::Authentication(ShError::BadProof)),
            "{refusal:?}"
        );
        opener
            .join()
            .unwrap()
            .expect_err("the opener took a wrong secret");
        assert_eq!(from_acceptor.steps(), [2, 4]);
        assert_eq!(from_opener.steps(), [1, 3, 5]);
        legitimate_handshake_succeeds();
    }
}

/// An SH-1 for another identity gets no salt and no group.
#[test]
fn another_identity_gets_no_answer() {
    let (local, mut remote) = UnixStream::pair().unwrap();
    let acceptor =
        std::thread::spawn(move || accept(local.try_clone().unwrap(), local, SECRET).map(drop));
    let mut hello = [0u8; 20];
    let mut client = ShClient::new(OPENER_RID, SECRET, &[7; 64]).unwrap();
    send_record(&mut remote, client.hello(&mut hello));
    assert!(read_record(&mut remote).is_none());
    assert!(matches!(
        acceptor.join().unwrap(),
        Err(HandshakeError::WrongIdentity)
    ));
}

/// Direct TCP and the relay hand a plain byte stream to the same functions.
#[test]
fn the_checks_hold_over_a_tcp_stream() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mut remote = TcpStream::connect(address).unwrap();
    let (local, _) = listener.accept().unwrap();
    let acceptor =
        std::thread::spawn(move || accept(local.try_clone().unwrap(), local, SECRET).map(drop));
    let answered = scripted_opener(
        &mut remote.try_clone().unwrap(),
        &mut remote,
        &Script {
            public: &|message| with_value(message, &[0]),
            ..HONEST
        },
    );
    assert!(!answered);
    assert!(matches!(
        acceptor.join().unwrap(),
        Err(HandshakeError::Authentication(ShError::BadPublic))
    ));

    let a = TcpStream::connect(address).unwrap();
    let (b, _) = listener.accept().unwrap();
    let opener = std::thread::spawn(move || open(a.try_clone().unwrap(), a, SECRET));
    let accepted = accept(b.try_clone().unwrap(), b, SECRET).unwrap();
    exchange(opener.join().unwrap().unwrap(), accepted);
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

type EnetHalves = (Waiting<EnetReader>, EnetWriter);

async fn enet_pair() -> (EnetHalves, EnetHalves) {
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
    (halves(a.unwrap()), halves(b.unwrap()))
}

/// The ENET adapter is a byte stream for the peer channel, so the same checks apply.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_checks_hold_over_the_enet_adapter() {
    let ((lr, lw), (mut rr, mut rw)) = enet_pair().await;
    let acceptor = tokio::task::spawn_blocking(move || accept(lr, lw, SECRET).map(drop));
    // The script ends when the acceptor drops its half; the test does not wait for it.
    let _scripted = tokio::task::spawn_blocking(move || {
        scripted_opener(
            &mut rr,
            &mut rw,
            &Script {
                public: &|message| with_value(message, &[0]),
                ..HONEST
            },
        )
    });
    let refusal = acceptor.await.unwrap();
    assert!(
        matches!(
            refusal,
            Err(HandshakeError::Authentication(ShError::BadPublic))
        ),
        "{refusal:?}"
    );

    let ((ar, aw), (br, bw)) = enet_pair().await;
    let opener = tokio::task::spawn_blocking(move || open(ar, aw, SECRET));
    let acceptor = tokio::task::spawn_blocking(move || accept(br, bw, SECRET));
    let (opened, accepted) = (opener.await.unwrap(), acceptor.await.unwrap());
    tokio::task::spawn_blocking(move || exchange(opened.unwrap(), accepted.unwrap()))
        .await
        .unwrap();
}
