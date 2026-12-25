use crate::crypto::record_cipher::{self, ChannelCipher};
use crate::Result;
use openssl::bn::{BigNum, BigNumContext, BigNumRef};
use openssl::error::ErrorStack;
use openssl::pkey::{Private, Public};
use openssl::rand::rand_bytes;
use openssl::rsa::{Padding, Rsa};
use openssl::sha::{sha1, Sha1};
use std::io::{Read, Write};
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const MARKER: [u8; 4] = [3, 0, 0, 0];
pub const MESSAGE_LENGTH: usize = 76;
pub const SECRET_LENGTH: usize = 64;

pub const PURPOSE_REGISTER: u32 = 3;
pub const PURPOSE_ATTACH: u32 = 4;
pub const PURPOSE_BROKER: u32 = 5;

#[derive(Debug, Error)]
pub enum SecureSessionError {
    #[error("end of the stream between records")]
    EndOfStream,
    #[error("the read stopped before the record: {0}")]
    ReadTimeout(std::io::Error),
    #[error("invalid marker: expected {expected:?}, received {received:?}")]
    BadMarker {
        expected: [u8; 4],
        received: Vec<u8>,
    },
    #[error("the echo of the marker does not match")]
    BadEcho,
    #[error("invalid size of the RSA block: expected {expected}, received {actual}")]
    InvalidBlockSize { expected: usize, actual: usize },
    #[error("RSA PKCS#1 v1.5 decryption failed: {0}")]
    RsaDecryptionFailed(String),
    #[error("RSA PKCS#1 v1.5 encryption failed: {0}")]
    RsaEncryptionFailed(String),
    #[error("invalid format of the PKCS#1 block")]
    BadBlock,
    #[error("invalid constants in the RSA plaintext")]
    InvalidPlaintextConstants,
    #[error("invalid purpose: {0}")]
    InvalidPurpose(u32),
    #[error("invalid size of the decrypted plaintext: expected {expected}, received {actual}")]
    InvalidDecryptedPlaintextSize { expected: usize, actual: usize },
    #[error("OpenSSL I/O error: {0}")]
    OpenSsl(String),
    #[error("record refused: {0}")]
    Record(#[from] record_cipher::Error),
}

impl From<ErrorStack> for SecureSessionError {
    fn from(e: ErrorStack) -> Self {
        Self::OpenSsl(e.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Purpose {
    Register = 3,
    Attach = 4,
    Broker = 5,
}

/// 76-byte message: `u32le 3 ‖ u32le 0x4B ‖ u32le purpose ‖ Z` (§3.2).
/// K0 is `Z[0:32]`.
pub fn bootstrap_message(purpose: u32, z: &[u8; SECRET_LENGTH]) -> Zeroizing<[u8; MESSAGE_LENGTH]> {
    let mut m = Zeroizing::new([0u8; MESSAGE_LENGTH]);
    m[0..4].copy_from_slice(&3u32.to_le_bytes());
    m[4..8].copy_from_slice(&0x4Bu32.to_le_bytes());
    m[8..12].copy_from_slice(&purpose.to_le_bytes());
    m[12..].copy_from_slice(z);
    m
}

/// K0: the first 32 bytes of the shared secret.
fn record_key(secret: &[u8]) -> Result<&[u8; record_cipher::KEY_SIZE], SecureSessionError> {
    secret.first_chunk().ok_or(SecureSessionError::BadBlock)
}

/// Modulus of the official server: 192 bytes, 1536 bits.
const OFFICIAL_MODULUS_HEX: &str = concat!(
    "e5a22d757626a24793eccf9574b33e3c8a77c2fd468a44ab335095be04336584",
    "d9f47a9728f07478b161d3a004fca4fd36da5f28d436c51bcd0baa515909fc2a",
    "3697941554747892e205cc165e53d7758175738a4350f22583b2f415aabe3810",
    "b5fc60d3958c257523355152c0fca6b6167864514af08b0a0017c76d69d54dff",
    "12b63cd7b3d83da7d13315dad870e6f4813a0c58a4d0a7e4d783a4dc2d3b3fa7",
    "1528549a71c415e02428cf75626d1ef8a7bc654d44efbc249bd5e3ac1dbbba0d",
);

/// Server RSA public key, `e = 65537`. The official key has a 1536-bit modulus.
pub struct PublicKey {
    rsa: Rsa<Public>,
    len: usize,
}

impl PublicKey {
    pub fn init(n: &[u8]) -> Result<Self, SecureSessionError> {
        if n.len() < 87 || n.len() > 1024 || n[0] == 0 || n[n.len() - 1] & 1 == 0 {
            return Err(SecureSessionError::BadBlock);
        }
        let rsa = Rsa::from_public_components(BigNum::from_slice(n)?, BigNum::from_u32(65537)?)?;
        let len = rsa.size() as usize;
        Ok(Self { rsa, len })
    }

    pub fn official() -> Result<Self, SecureSessionError> {
        Self::init(&BigNum::from_hex_str(OFFICIAL_MODULUS_HEX)?.to_vec())
    }

    pub fn padding_length(&self) -> usize {
        self.len - MESSAGE_LENGTH - 3
    }

    /// PKCS#1 v1.5 type 2: `int(00 02 ‖ PS ‖ 00 ‖ M)^e mod n`.
    /// `ps` supplies the padding bytes, which must be non-zero. `out` has the key length.
    pub fn encrypt(
        &self,
        msg: &[u8; MESSAGE_LENGTH],
        ps: &[u8],
        out: &mut [u8],
    ) -> Result<(), SecureSessionError> {
        if ps.len() != self.padding_length() || ps.contains(&0) {
            return Err(SecureSessionError::BadBlock);
        }
        if out.len() != self.len {
            return Err(SecureSessionError::InvalidBlockSize {
                expected: self.len,
                actual: out.len(),
            });
        }

        let mut em = Zeroizing::new(vec![0u8; self.len]);
        em[1] = 2;
        em[2..2 + ps.len()].copy_from_slice(ps);
        em[self.len - MESSAGE_LENGTH..].copy_from_slice(msg);
        self.rsa
            .public_encrypt(&em, out, Padding::NONE)
            .map_err(|e| SecureSessionError::RsaEncryptionFailed(e.to_string()))?;
        Ok(())
    }
}

/// Server side of the bootstrap. Only the emulated servers of the tests use it.
pub struct PrivateKey {
    rsa: Rsa<Private>,
    len: usize,
}

impl PrivateKey {
    pub fn from_rsa(rsa: Rsa<Private>) -> Self {
        let len = rsa.size() as usize;
        Self { rsa, len }
    }

    pub fn decrypt(&self, block: &[u8]) -> Result<Bootstrap, SecureSessionError> {
        let k = self.len;
        if block.len() != k || k < MESSAGE_LENGTH + 11 {
            return Err(SecureSessionError::InvalidBlockSize {
                expected: k,
                actual: block.len(),
            });
        }

        let mut pt = Zeroizing::new(vec![0u8; k]);
        self.rsa
            .private_decrypt(block, &mut pt, Padding::NONE)
            .map_err(|e| SecureSessionError::RsaDecryptionFailed(e.to_string()))?;

        // `pt` is the full EM (00 02 PS 00 M); the PKCS#1 padding is stripped manually.
        if pt[0] != 0 || pt[1] != 2 {
            return Err(SecureSessionError::BadBlock);
        }
        let sep = pt[2..]
            .iter()
            .position(|&b| b == 0)
            .ok_or(SecureSessionError::BadBlock)?
            + 2;
        if sep < 10 {
            return Err(SecureSessionError::BadBlock);
        }
        let m = &pt[sep + 1..];
        if m.len() != MESSAGE_LENGTH {
            return Err(SecureSessionError::BadBlock);
        }

        let const_val = u32::from_le_bytes([m[0], m[1], m[2], m[3]]);
        if const_val != 3 {
            return Err(SecureSessionError::InvalidPlaintextConstants);
        }
        let len_val = u32::from_le_bytes([m[4], m[5], m[6], m[7]]);
        if len_val != 0x4B {
            return Err(SecureSessionError::InvalidPlaintextConstants);
        }

        let purpose = u32::from_le_bytes([m[8], m[9], m[10], m[11]]);
        match purpose {
            PURPOSE_REGISTER | PURPOSE_ATTACH | PURPOSE_BROKER => {}
            _ => return Err(SecureSessionError::InvalidPurpose(purpose)),
        }

        let mut boot = Bootstrap {
            purpose,
            z: [0u8; SECRET_LENGTH],
        };
        boot.z.copy_from_slice(&m[12..]);
        Ok(boot)
    }
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Bootstrap {
    pub purpose: u32,
    pub z: [u8; SECRET_LENGTH],
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SessionRandomDraw {
    pub z: [u8; SECRET_LENGTH],
    pub ps: Vec<u8>,
    pub a: [u8; SECRET_LENGTH],
}

impl SessionRandomDraw {
    pub fn new(key: &PublicKey) -> Result<Self> {
        let mut draw = Self {
            z: [0u8; SECRET_LENGTH],
            ps: vec![0u8; key.padding_length()],
            a: [0u8; SECRET_LENGTH],
        };
        for part in [&mut draw.z[..], &mut draw.ps, &mut draw.a] {
            rand_bytes(part).map_err(SecureSessionError::from)?;
        }
        for b in &mut draw.ps {
            if *b == 0 {
                *b = 1;
            }
        }
        Ok(draw)
    }
}

pub enum ShCredential {
    Password(Vec<u8>),
    Verifier { salt: Vec<u8>, v: Vec<u8> },
}

pub struct Authenticator {
    pub secret_bytes: Box<dyn Fn(u32, u64) -> Option<ShCredential> + Send>,
}

pub struct AcceptedSession<R: Read, W: Write> {
    pub session: SecureSession<R, W>,
    pub purpose: u32,
    pub id: u64,
}

/// Bytes of the current record already read, so that a read timeout can be resumed.
#[derive(Default)]
struct FrameProgress {
    header: [u8; 4],
    filled: usize,
    started: Option<Instant>,
}

const FRAME_GROWTH: usize = 64 * 1024;

/// A read timeout alone never ends for a sender that delivers one byte at a time.
const FRAME_DEADLINE: Duration = Duration::from_secs(30);

fn read_some<R: Read>(r: &mut R, buf: &mut [u8]) -> Result<usize, SecureSessionError> {
    loop {
        match r.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                return Err(SecureSessionError::ReadTimeout(e));
            }
            Err(e) => return Err(SecureSessionError::OpenSsl(e.to_string())),
        }
    }
}

/// Reads part of one record and enforces its total time, counted from its first byte.
fn read_part<R: Read>(
    r: &mut R,
    buf: &mut [u8],
    started: &mut Option<Instant>,
) -> Result<usize, SecureSessionError> {
    let read = read_some(r, buf);
    if started.is_some_and(|started| started.elapsed() > FRAME_DEADLINE) {
        return Err(SecureSessionError::OpenSsl(
            "incomplete record at the deadline".into(),
        ));
    }
    if matches!(read, Ok(n) if n > 0) {
        started.get_or_insert_with(Instant::now);
    }
    read
}

/// Same layout as `read_frame`. The buffer follows the bytes received, never the announced
/// length, and a `ReadTimeout` keeps the progress for the next call.
fn resume_frame<R: Read>(
    r: &mut R,
    progress: &mut FrameProgress,
    buf: &mut Vec<u8>,
    limit: usize,
) -> Result<usize, SecureSessionError> {
    let header_len = progress.header.len();
    while progress.filled < header_len {
        let n = read_part(
            r,
            &mut progress.header[progress.filled..],
            &mut progress.started,
        )?;
        if n == 0 {
            return Err(if progress.filled == 0 {
                SecureSessionError::EndOfStream
            } else {
                SecureSessionError::OpenSsl("truncated record".into())
            });
        }
        progress.filled += n;
    }
    let len = u32::from_be_bytes(progress.header) as usize;
    if len == 0 || len > limit {
        return Err(SecureSessionError::BadMarker {
            expected: [0; 4],
            received: vec![],
        });
    }
    while progress.filled < header_len + len {
        let at = progress.filled - header_len;
        if at == buf.len() {
            buf.resize((at + FRAME_GROWTH).min(limit), 0);
        }
        let end = len.min(buf.len());
        let n = read_part(r, &mut buf[at..end], &mut progress.started)?;
        if n == 0 {
            return Err(SecureSessionError::OpenSsl("truncated record".into()));
        }
        progress.filled += n;
    }
    *progress = FrameProgress::default();
    Ok(len)
}

/// Frame layout: `u32be` length ‖ body.
fn read_frame<'a, R: Read>(
    r: &'a mut R,
    buf: &'a mut [u8],
) -> Result<&'a [u8], SecureSessionError> {
    let mut started = None;
    let mut len_buf = [0u8; 4];
    match read_part(r, &mut len_buf, &mut started)? {
        0 => return Err(SecureSessionError::EndOfStream),
        n => read_rest(r, &mut len_buf[n..], &mut started)?,
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > buf.len() {
        return Err(SecureSessionError::BadMarker {
            expected: [0; 4],
            received: vec![],
        });
    }
    read_rest(r, &mut buf[..len], &mut started)?;
    Ok(&buf[..len])
}

/// Inside a record a timeout is fatal: `read_frame` keeps no progress to resume.
fn read_rest<R: Read>(
    r: &mut R,
    mut buf: &mut [u8],
    started: &mut Option<Instant>,
) -> Result<(), SecureSessionError> {
    while !buf.is_empty() {
        match read_part(r, buf, started) {
            Ok(0) => return Err(SecureSessionError::OpenSsl("truncated record".into())),
            Ok(n) => buf = &mut buf[n..],
            Err(SecureSessionError::ReadTimeout(e)) => {
                return Err(SecureSessionError::OpenSsl(e.to_string()));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_frame<W: std::io::Write>(w: &mut W, body: &[u8]) -> Result<(), SecureSessionError> {
    let mut len_buf = [0u8; 4];
    len_buf.copy_from_slice(&(body.len() as u32).to_be_bytes());
    w.write_all(&len_buf)
        .map_err(|e| SecureSessionError::OpenSsl(e.to_string()))?;
    w.write_all(body)
        .map_err(|e| SecureSessionError::OpenSsl(e.to_string()))?;
    Ok(())
}

pub struct SecureSession<R: std::io::Read, W: std::io::Write> {
    pub(crate) r: R,
    w: W,
    cipher: ChannelCipher,
    write_failed: bool,
    rx: Vec<u8>,
    limit: usize,
    progress: FrameProgress,
}

impl<R: std::io::Read, W: std::io::Write> SecureSession<R, W> {
    fn new(r: R, w: W, rx: Vec<u8>, k0: &[u8; record_cipher::KEY_SIZE]) -> Self {
        Self {
            r,
            w,
            cipher: ChannelCipher::new(k0),
            write_failed: false,
            rx,
            limit: record_cipher::MAX_HANDSHAKE_FRAME,
            progress: FrameProgress::default(),
        }
    }

    pub fn close(&mut self) -> Result<(), SecureSessionError> {
        self.w
            .flush()
            .map_err(|e| SecureSessionError::OpenSsl(e.to_string()))?;
        Ok(())
    }

    /// After a failed write nothing more is sent: the other side may have part of a record.
    /// What it sent before stays readable, because it can be a removal that must be applied.
    pub fn send(&mut self, plain: &[u8]) -> Result<(), SecureSessionError> {
        if self.write_failed {
            return Err(record_cipher::Error::Ended.into());
        }
        let mut sealed = vec![0u8; record_cipher::sealed_len(plain.len())];
        sealed[..plain.len()].copy_from_slice(plain);
        self.cipher.seal_in_place(&mut sealed, plain.len())?;
        let sent = write_frame(&mut self.w, &sealed).and_then(|()| {
            self.w
                .flush()
                .map_err(|e| SecureSessionError::OpenSsl(e.to_string()))
        });
        self.write_failed = sent.is_err();
        sent
    }

    /// Only `ReadTimeout` and `EndOfStream` leave the session as it was.
    pub fn receive(&mut self) -> Result<Vec<u8>, SecureSessionError> {
        let len = match resume_frame(&mut self.r, &mut self.progress, &mut self.rx, self.limit) {
            Ok(len) => len,
            Err(e) => {
                if !matches!(
                    e,
                    SecureSessionError::ReadTimeout(_) | SecureSessionError::EndOfStream
                ) {
                    self.cipher.end();
                }
                return Err(e);
            }
        };
        let mut body = self.rx[..len].to_vec();
        if self.rx.len() > FRAME_GROWTH {
            self.rx.truncate(FRAME_GROWTH);
            self.rx.shrink_to_fit();
        }
        let len = self.cipher.open(&mut body)?.len();
        body.truncate(len);
        Ok(body)
    }

    fn complete(&mut self, key: &[u8]) -> Result<(), SecureSessionError> {
        self.cipher.rekey(record_key(key)?)?;
        self.limit = record_cipher::MAX_FRAME;
        Ok(())
    }
}

pub fn open_client<R: Read, W: Write>(
    mut r: R,
    mut w: W,
    rx: Vec<u8>,
    _tx: Vec<u8>,
    session_key: &PublicKey,
    purpose_code: u32,
    id: u64,
    password_bytes: &[u8],
    draw: &SessionRandomDraw,
) -> Result<SecureSession<R, W>, SecureSessionError> {
    let mut client = ShClient::new(id, password_bytes, &draw.a)
        .map_err(|e| SecureSessionError::OpenSsl(format!("ShClient::new: {e}")))?;

    write_frame(&mut w, &MARKER)?;

    let msg = bootstrap_message(purpose_code, &draw.z);
    let mut block_bytes = vec![0u8; session_key.len];
    session_key.encrypt(&msg, &draw.ps, &mut block_bytes)?;
    write_frame(&mut w, &block_bytes)?;
    w.flush()
        .map_err(|e| SecureSessionError::OpenSsl(e.to_string()))?;

    if read_frame(&mut r, &mut [0u8; MARKER.len()])? != MARKER {
        return Err(SecureSessionError::BadEcho);
    }

    let mut s = SecureSession::new(r, w, rx, record_key(&draw.z)?);

    let mut b1 = [0u8; 20];
    let sh1 = client.hello(&mut b1);
    s.send(sh1)?;

    let mut b3 = vec![0u8; 500];
    let sh2 = s.receive()?;
    let sh3_len = client
        .group(&sh2, &mut b3)
        .map_err(|e| SecureSessionError::OpenSsl(format!("group: {e}")))?;
    s.send(&b3[..sh3_len])?;

    let mut b5 = vec![0u8; 500];
    let sh4 = s.receive()?;
    let sh5_len = client
        .public(&sh4, &mut b5)
        .map_err(|e| SecureSessionError::OpenSsl(format!("public: {e}")))?;
    s.send(&b5[..sh5_len])?;

    let sh6 = s.receive()?;
    let key = client
        .finish(&sh6)
        .map_err(|e| SecureSessionError::OpenSsl(format!("finish: {e}")))?;
    s.complete(&key[..])?;

    Ok(s)
}

/// Server side of a control session. The daemon never calls it; the tests use it to emulate
/// the control server and the broker.
pub fn accept_server<R: Read, W: Write>(
    mut r: R,
    mut w: W,
    rx: Vec<u8>,
    _tx: Vec<u8>,
    session_key: &PrivateKey,
    auth: &Authenticator,
    salt: &[u8],
    b_secret: &[u8; SECRET_LENGTH],
) -> Result<AcceptedSession<R, W>, SecureSessionError> {
    let mut mk = [0u8; MARKER.len()];
    let marker = read_frame(&mut r, &mut mk)?;
    if marker != MARKER {
        return Err(SecureSessionError::BadMarker {
            expected: MARKER,
            received: marker.to_vec(),
        });
    }

    let mut blk = vec![0u8; 4096];
    let body = read_frame(&mut r, &mut blk)?;
    let boot = session_key.decrypt(body)?;

    write_frame(&mut w, &MARKER)?;
    w.flush()
        .map_err(|e| SecureSessionError::OpenSsl(e.to_string()))?;

    let mut s = SecureSession::new(r, w, rx, record_key(&boot.z)?);

    let mut srv = ShServer::new(b_secret)
        .map_err(|e| SecureSessionError::OpenSsl(format!("ShServer::new: {e}")))?;
    let id = srv
        .hello(&s.receive()?)
        .map_err(|e| SecureSessionError::OpenSsl(format!("hello: {e}")))?;

    let seg = (auth.secret_bytes)(boot.purpose, id)
        .ok_or(SecureSessionError::OpenSsl("unknown identity".into()))?;

    let mut b2 = vec![0u8; record_cipher::MAX_HANDSHAKE_FRAME];
    let sh2_len = match seg {
        ShCredential::Password(pw) => srv
            .offer_password(&pw, salt, &mut b2)
            .map_err(|e| SecureSessionError::OpenSsl(format!("offer_password: {e}")))?,
        ShCredential::Verifier { salt, v } => srv
            .offer_verifier(&salt, &v, &mut b2)
            .map_err(|e| SecureSessionError::OpenSsl(format!("offer_verifier: {e}")))?,
    };
    s.send(&b2[..sh2_len])?;

    let mut b4 = vec![0u8; record_cipher::MAX_HANDSHAKE_FRAME];
    let sh3 = s.receive()?;
    let sh4_len = srv
        .public(&sh3, &mut b4)
        .map_err(|e| SecureSessionError::OpenSsl(format!("public: {e}")))?;
    s.send(&b4[..sh4_len])?;

    let mut b6 = vec![0u8; record_cipher::MAX_HANDSHAKE_FRAME];
    let sh5 = s.receive()?;
    let (reply, key) = srv
        .finish(&sh5, &mut b6)
        .map_err(|e| SecureSessionError::OpenSsl(format!("finish: {e}")))?;
    s.send(&reply)?;
    s.complete(&key[..])?;

    Ok(AcceptedSession {
        session: s,
        purpose: boot.purpose,
        id,
    })
}

/// 1536-bit SRP-6a group constants (§8.1).
pub const SRP_PRIME_LENGTH: usize = 192;
pub const SRP_KEY_LENGTH: usize = 40;
pub const SRP_PROOF_LENGTH: usize = 20;

const SRP_GENERATOR: u8 = 5;

/// `k = H(N ‖ PAD(g))`, precomputed.
const SRP_MULTIPLIER_HEX: &str = "7b12a483fe77c3ed56e5a4dd8e7acc4fe7ec1233";
/// `H(N) ⊕ H(g)`, precomputed.
const SRP_GROUP_HASH: [u8; 20] = [
    0x11, 0x51, 0x65, 0x52, 0xb2, 0x7c, 0xd3, 0x64, 0xa4, 0xea, 0x23, 0xde, 0x2b, 0x72, 0xfe, 0x6e,
    0xb3, 0x40, 0xce, 0x54,
];

#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShTag {
    Index = 0x10000000,
    Identity = 0x20000000,
    Prime = 0x30000000,
    Generator = 0x40000000,
    Salt = 0x50000000,
    Public = 0x60000000,
    Proof = 0x70000000,
}

#[derive(Debug, Error)]
pub enum ShError {
    #[error("malformed SH message")]
    Malformed,
    #[error("the other side refused the connection")]
    Rejected,
    #[error("invalid SRP group")]
    BadGroup,
    #[error("public value outside of the domain (0 < x < N, u ≠ 0)")]
    BadPublic,
    #[error("wrong M1 or M2 proof")]
    BadProof,
    #[error("weak password (less than 6 bytes §8.5)")]
    WeakPassword,
    #[error("degenerate hash")]
    Degenerate,
    #[error("invalid size of the secret (expected {expected}, received {actual})")]
    BadBlockSize { expected: usize, actual: usize },
    #[error("output buffer too short for an SH message")]
    ShortBuffer,
    #[error("cryptographic library failure")]
    Library,
}

impl From<ErrorStack> for ShError {
    fn from(_: ErrorStack) -> Self {
        Self::Library
    }
}

/// A secret number that is cleared on drop. OpenSSL uses its constant-time exponentiation when
/// it is an exponent.
struct SecretNum(BigNum);

impl SecretNum {
    fn new() -> Result<Self, ErrorStack> {
        BigNum::new().map(Self)
    }

    fn from_bytes(bytes: &[u8]) -> Result<Self, ErrorStack> {
        let mut number = BigNum::from_slice(bytes)?;
        number.set_const_time();
        Ok(Self(number))
    }
}

impl std::ops::Deref for SecretNum {
    type Target = BigNumRef;

    fn deref(&self) -> &BigNumRef {
        &self.0
    }
}

impl Drop for SecretNum {
    fn drop(&mut self) {
        self.0.clear();
    }
}

/// Arithmetic modulo the 1536-bit prime of the protocol.
struct Group {
    n: BigNum,
    g: BigNum,
    k: BigNum,
}

impl Group {
    fn new() -> Result<Self, ErrorStack> {
        Ok(Self {
            n: BigNum::from_hex_str(PRIME_HEX_STR)?,
            g: BigNum::from_u32(u32::from(SRP_GENERATOR))?,
            k: BigNum::from_hex_str(SRP_MULTIPLIER_HEX)?,
        })
    }

    fn pow(&self, base: &BigNumRef, exponent: &BigNumRef) -> Result<SecretNum, ErrorStack> {
        let mut r = SecretNum::new()?;
        r.0.mod_exp(base, exponent, &self.n, &mut *BigNumContext::new()?)?;
        Ok(r)
    }

    fn mul(&self, a: &BigNumRef, b: &BigNumRef) -> Result<SecretNum, ErrorStack> {
        let mut r = SecretNum::new()?;
        r.0.mod_mul(a, b, &self.n, &mut *BigNumContext::new()?)?;
        Ok(r)
    }

    fn add(&self, a: &BigNumRef, b: &BigNumRef) -> Result<SecretNum, ErrorStack> {
        let mut r = SecretNum::new()?;
        r.0.mod_add(a, b, &self.n, &mut *BigNumContext::new()?)?;
        Ok(r)
    }

    fn sub(&self, a: &BigNumRef, b: &BigNumRef) -> Result<SecretNum, ErrorStack> {
        let mut r = SecretNum::new()?;
        r.0.mod_sub(a, b, &self.n, &mut *BigNumContext::new()?)?;
        Ok(r)
    }

    /// `v = g^x mod N`.
    fn verifier(&self, x: &[u8; 20]) -> Result<SecretNum, ShError> {
        let x = SecretNum::from_bytes(x)?;
        if x.num_bits() == 0 {
            return Err(ShError::Degenerate);
        }
        Ok(self.pow(&self.g, &x)?)
    }

    /// A public value of the other side: `0 < x < N`.
    fn read_public(&self, wire: &[u8]) -> Result<BigNum, ShError> {
        if wire.len() > SRP_PRIME_LENGTH {
            return Err(ShError::BadPublic);
        }
        let x = BigNum::from_slice(wire)?;
        if x.num_bits() == 0 || x >= self.n {
            return Err(ShError::BadPublic);
        }
        Ok(x)
    }
}

/// SRP verifier of a password, big-endian without leading zeros.
pub(crate) fn password_verifier(
    id: u64,
    password: &[u8],
    salt: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ShError> {
    let v = Group::new()?.verifier(&compute_x(id, password, salt))?;
    Ok(Zeroizing::new(v.to_vec()))
}

pub struct ShClient {
    id: u64,
    password: Zeroizing<Vec<u8>>,
    secret: Zeroizing<Vec<u8>>,
    x: Zeroizing<[u8; 20]>,
    a_wire: Vec<u8>,
    m1_start: Vec<u8>,
    m2: Zeroizing<[u8; SRP_PROOF_LENGTH]>,
    key: Zeroizing<[u8; SRP_KEY_LENGTH]>,
    state: ShClientState,
}

impl std::fmt::Debug for ShClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShClient")
            .field("id", &self.id)
            .field("password", &"<redacted>")
            .field("state", &self.state)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShClientState {
    Hello,
    Group,
    Public,
    Finish,
    Done,
}

fn check_secret(secret_bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, ShError> {
    if secret_bytes.is_empty() || secret_bytes.len() > SECRET_LENGTH {
        return Err(ShError::BadBlockSize {
            expected: SECRET_LENGTH,
            actual: secret_bytes.len(),
        });
    }
    Ok(Zeroizing::new(secret_bytes.to_vec()))
}

impl ShClient {
    pub fn new(id: u64, password: &[u8], secret_bytes: &[u8]) -> Result<Self, ShError> {
        if password.len() < 6 {
            return Err(ShError::WeakPassword);
        }
        Ok(Self {
            id,
            password: Zeroizing::new(password.to_vec()),
            secret: check_secret(secret_bytes)?,
            x: Zeroizing::new([0u8; 20]),
            a_wire: Vec::new(),
            m1_start: Vec::new(),
            m2: Zeroizing::new([0u8; SRP_PROOF_LENGTH]),
            key: Zeroizing::new([0u8; SRP_KEY_LENGTH]),
            state: ShClientState::Hello,
        })
    }

    pub fn hello<'a>(&'a mut self, out: &'a mut [u8; 20]) -> &'a [u8] {
        self.state = ShClientState::Group;
        // SH-1 carries the raw little-endian `id`; the pair swap is used only when
        // computing `x`.
        out[0..4].copy_from_slice(&(ShTag::Index as u32 | 4).to_be_bytes());
        out[4..8].copy_from_slice(&1u32.to_be_bytes());
        out[8..12].copy_from_slice(&(ShTag::Identity as u32 | 8).to_be_bytes());
        out[12..20].copy_from_slice(&self.id.to_le_bytes());
        out
    }

    pub fn group(&mut self, sh2: &[u8], out: &mut [u8]) -> Result<usize, ShError> {
        if self.state != ShClientState::Group {
            return Err(ShError::Malformed);
        }
        let (prime, generator, salt) = decode_sh2(sh2)?;
        let group = Group::new()?;
        if !same_slice(prime, &group.n.to_vec()) || generator != [SRP_GENERATOR] {
            return Err(ShError::BadGroup);
        }
        self.x = compute_x(self.id, &self.password, salt);
        self.a_wire = group
            .pow(&group.g, &*SecretNum::from_bytes(&self.secret)?)?
            .to_vec();
        self.m1_start = proof_start(self.id, salt);
        let mut at = encode_index(out, 3)?;
        at += encode_record(&mut out[at..], ShTag::Public, &self.a_wire)?;
        self.state = ShClientState::Public;
        Ok(at)
    }

    pub fn public(&mut self, sh4: &[u8], out: &mut [u8]) -> Result<usize, ShError> {
        if self.state != ShClientState::Public {
            return Err(ShError::Malformed);
        }
        let b_wire = decode_single_record(sh4, 4, ShTag::Public)?;
        let group = Group::new()?;
        let b = group.read_public(&b_wire)?;
        let u = scramble(&self.a_wire, &b_wire)?;

        // S = (B - k·v)^a · ((B - k·v)^u)^x mod N
        let kv = group.mul(&group.k, &*group.verifier(&self.x)?)?;
        let base = group.sub(&b, &kv)?;
        let base_u = group.pow(&base, &*BigNum::from_slice(&u)?)?;
        let s = group.mul(
            &*group.pow(&base, &*SecretNum::from_bytes(&self.secret)?)?,
            &*group.pow(&base_u, &*SecretNum::from_bytes(&self.x[..])?)?,
        )?;
        self.key = derive_session_key(&s);
        let (m1, m2) = proofs(&self.m1_start, &self.a_wire, &b_wire, &self.key);
        self.m2 = m2;
        let mut at = encode_index(out, 5)?;
        at += encode_record(&mut out[at..], ShTag::Proof, &m1[..])?;
        self.state = ShClientState::Finish;
        Ok(at)
    }

    pub fn finish(&mut self, sh6: &[u8]) -> Result<Zeroizing<[u8; SRP_KEY_LENGTH]>, ShError> {
        if self.state != ShClientState::Finish {
            return Err(ShError::Malformed);
        }
        let m2 = decode_single_record(sh6, 6, ShTag::Proof)?;
        if !same_slice(&m2, &self.m2[..]) {
            return Err(ShError::BadProof);
        }
        self.state = ShClientState::Done;
        Ok(self.key.clone())
    }
}

pub struct ShServer {
    id: u64,
    v: Option<SecretNum>,
    secret: Zeroizing<Vec<u8>>,
    m1_start: Vec<u8>,
    m1: Zeroizing<[u8; SRP_PROOF_LENGTH]>,
    m2: Zeroizing<[u8; SRP_PROOF_LENGTH]>,
    key: Zeroizing<[u8; SRP_KEY_LENGTH]>,
    state: ShServerState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ShServerState {
    Hello,
    Offer,
    Public,
    Finish,
    Done,
}

const MAX_SALT_LENGTH: usize = 0x2800;

impl ShServer {
    pub fn new(secret_bytes: &[u8]) -> Result<Self, ShError> {
        Ok(Self {
            id: 0,
            v: None,
            secret: check_secret(secret_bytes)?,
            m1_start: Vec::new(),
            m1: Zeroizing::new([0u8; SRP_PROOF_LENGTH]),
            m2: Zeroizing::new([0u8; SRP_PROOF_LENGTH]),
            key: Zeroizing::new([0u8; SRP_KEY_LENGTH]),
            state: ShServerState::Hello,
        })
    }

    pub fn hello(&mut self, sh1: &[u8]) -> Result<u64, ShError> {
        if self.state != ShServerState::Hello {
            return Err(ShError::Malformed);
        }
        let identity = decode_identity(sh1)?;
        // SH-1 carries the raw little-endian `id`.
        self.id = u64::from_le_bytes(identity);
        self.state = ShServerState::Offer;
        Ok(self.id)
    }

    pub fn offer_password(
        &mut self,
        password_bytes: &[u8],
        salt: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ShError> {
        let group = Group::new()?;
        let v = group.verifier(&compute_x(self.id, password_bytes, salt))?;
        self.offer(group, v, salt, out)
    }

    pub fn offer_verifier(
        &mut self,
        salt: &[u8],
        v_bytes: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ShError> {
        let group = Group::new()?;
        let v = SecretNum(group.read_public(v_bytes)?);
        self.offer(group, v, salt, out)
    }

    fn offer(
        &mut self,
        group: Group,
        v: SecretNum,
        salt: &[u8],
        out: &mut [u8],
    ) -> Result<usize, ShError> {
        if self.state != ShServerState::Offer {
            return Err(ShError::Malformed);
        }
        if salt.is_empty() || salt.len() > MAX_SALT_LENGTH {
            return Err(ShError::Malformed);
        }
        self.v = Some(v);
        self.m1_start = proof_start(self.id, salt);
        // SH-2: index=2, records: prime, generator, salt
        let mut at = encode_index(out, 2)?;
        at += encode_record(&mut out[at..], ShTag::Prime, &group.n.to_vec())?;
        at += encode_record(&mut out[at..], ShTag::Generator, &[SRP_GENERATOR])?;
        at += encode_record(&mut out[at..], ShTag::Salt, salt)?;
        self.state = ShServerState::Public;
        Ok(at)
    }

    pub fn public(&mut self, sh3: &[u8], out: &mut [u8]) -> Result<usize, ShError> {
        if self.state != ShServerState::Public {
            return Err(ShError::Malformed);
        }
        let a_wire = decode_single_record(sh3, 3, ShTag::Public)?;
        let group = Group::new()?;
        let a = group.read_public(&a_wire)?;
        let v = self.v.as_ref().ok_or(ShError::Malformed)?;
        let secret = SecretNum::from_bytes(&self.secret)?;

        // B = k·v + g^b mod N
        let b = group.add(&*group.mul(&group.k, v)?, &*group.pow(&group.g, &secret)?)?;
        let b_wire = b.to_vec();
        let u = scramble(&a_wire, &b_wire)?;

        // S = (A · v^u)^b mod N
        let v_u = group.pow(v, &*BigNum::from_slice(&u)?)?;
        let s = group.pow(&*group.mul(&a, &v_u)?, &secret)?;
        self.key = derive_session_key(&s);

        // M1 = H(m1_start ‖ A ‖ B ‖ K), M2 = H(A ‖ M1 ‖ K)
        (self.m1, self.m2) = proofs(&self.m1_start, &a_wire, &b_wire, &self.key);

        // SH-4: index=4, record: public
        let mut at = encode_index(out, 4)?;
        at += encode_record(&mut out[at..], ShTag::Public, &b_wire)?;
        self.state = ShServerState::Finish;
        Ok(at)
    }

    pub fn finish(
        &mut self,
        sh5: &[u8],
        out: &mut [u8],
    ) -> Result<(Vec<u8>, Zeroizing<[u8; SRP_KEY_LENGTH]>), ShError> {
        if self.state != ShServerState::Finish {
            return Err(ShError::Malformed);
        }
        let m1 = decode_single_record(sh5, 5, ShTag::Proof)?;
        if !same_slice(&m1, &self.m1[..]) {
            return Err(ShError::BadProof);
        }
        // SH-6: index=6, record: proof
        let mut at = encode_index(out, 6)?;
        at += encode_record(&mut out[at..], ShTag::Proof, &self.m2[..])?;
        self.state = ShServerState::Done;
        Ok((out[..at].to_vec(), self.key.clone()))
    }
}

fn decode_identity(sh1: &[u8]) -> Result<[u8; 8], ShError> {
    if sh1.len() < 4 {
        return Err(ShError::Malformed);
    }
    let at = decode_index(sh1, 1)?;
    if sh1.len() < at + 12 {
        return Err(ShError::Malformed);
    }
    let h = u32::from_be_bytes([sh1[at], sh1[at + 1], sh1[at + 2], sh1[at + 3]]);
    if h & 0xFF000000 != ShTag::Identity as u32 {
        return Err(ShError::Malformed);
    }
    let len = (h & 0x00FFFFFF) as usize;
    if len != 8 || sh1.len() < at + 4 + 8 {
        return Err(ShError::Malformed);
    }
    let mut identity = [0u8; 8];
    identity.copy_from_slice(&sh1[at + 4..at + 12]);
    Ok(identity)
}

/// H(N) ⊕ H(g) ‖ H(I) ‖ salt
fn proof_start(id: u64, salt: &[u8]) -> Vec<u8> {
    [&SRP_GROUP_HASH[..], &sha1(&identity_bytes(id)), salt].concat()
}

fn identity_bytes(id: u64) -> [u8; 8] {
    let le = id.to_le_bytes();
    let mut out = [0u8; 8];
    for i in 0..4 {
        out[2 * i] = le[2 * i + 1];
        out[2 * i + 1] = le[2 * i];
    }
    out
}

/// `x = H(salt ‖ H(I ‖ ':' ‖ password))`
fn compute_x(id: u64, password: &[u8], salt: &[u8]) -> Zeroizing<[u8; 20]> {
    let mut inner = Sha1::new();
    inner.update(&identity_bytes(id));
    inner.update(b":");
    inner.update(password);
    let inner = Zeroizing::new(inner.finish());
    let mut outer = Sha1::new();
    outer.update(salt);
    outer.update(&inner[..]);
    Zeroizing::new(outer.finish())
}

/// `K = H(S ‖ u32be 0) ‖ H(S ‖ u32be 1)`, with S without leading zeros.
fn derive_session_key(s: &SecretNum) -> Zeroizing<[u8; SRP_KEY_LENGTH]> {
    let premaster = Zeroizing::new(s.to_vec());
    let mut out = Zeroizing::new([0u8; SRP_KEY_LENGTH]);
    for (part, i) in out.as_chunks_mut::<20>().0.iter_mut().zip(0u32..) {
        let mut h = Sha1::new();
        h.update(&premaster);
        h.update(&i.to_be_bytes());
        part.copy_from_slice(&Zeroizing::new(h.finish())[..]);
    }
    out
}

type Proof = Zeroizing<[u8; SRP_PROOF_LENGTH]>;

/// M1 = H(m1_start ‖ A ‖ B ‖ K), M2 = H(A ‖ M1 ‖ K)
fn proofs(
    m1_start: &[u8],
    a_wire: &[u8],
    b_wire: &[u8],
    key: &[u8; SRP_KEY_LENGTH],
) -> (Proof, Proof) {
    let mut h1 = Sha1::new();
    for part in [m1_start, a_wire, b_wire, key] {
        h1.update(part);
    }
    let m1 = Zeroizing::new(h1.finish());
    let mut h2 = Sha1::new();
    for part in [a_wire, &m1[..], key] {
        h2.update(part);
    }
    (m1, Zeroizing::new(h2.finish()))
}

/// `u = H(PAD(A) ‖ PAD(B))`, both values padded to 192 bytes.
fn scramble(a_wire: &[u8], b_wire: &[u8]) -> Result<[u8; SRP_PROOF_LENGTH], ShError> {
    let mut buf = [0u8; SRP_PRIME_LENGTH * 2];
    let (a_field, b_field) = buf.split_at_mut(SRP_PRIME_LENGTH);
    for (field, wire) in [(a_field, a_wire), (b_field, b_wire)] {
        let start = SRP_PRIME_LENGTH
            .checked_sub(wire.len())
            .ok_or(ShError::BadPublic)?;
        field[start..].copy_from_slice(wire);
    }
    check_scramble(sha1(&buf))
}

/// With `u = 0` the session key would not depend on the password.
fn check_scramble(u: [u8; SRP_PROOF_LENGTH]) -> Result<[u8; SRP_PROOF_LENGTH], ShError> {
    if u == [0u8; SRP_PROOF_LENGTH] {
        return Err(ShError::BadPublic);
    }
    Ok(u)
}

fn decode_index(msg: &[u8], want: u32) -> Result<usize, ShError> {
    if msg.len() < 8 {
        return Err(ShError::Malformed);
    }
    let h = u32::from_be_bytes([msg[0], msg[1], msg[2], msg[3]]);
    if h >> 24 != (ShTag::Index as u32 >> 24) || (h & 0x00FFFFFF) != 4 {
        return Err(ShError::Malformed);
    }
    let index = u32::from_be_bytes([msg[4], msg[5], msg[6], msg[7]]);
    if index == 0 && msg.len() == 8 {
        return Err(ShError::Rejected);
    }
    if index != want {
        return Err(ShError::Malformed);
    }
    Ok(8)
}

fn decode_sh2(sh2: &[u8]) -> Result<(&[u8], &[u8], &[u8]), ShError> {
    if sh2.len() < 8 {
        return Err(ShError::Malformed);
    }
    let mut at = decode_index(sh2, 2)?;
    let mut prime = None;
    let mut generator = None;
    let mut salt = None;
    while at < sh2.len() {
        if sh2.len() - at < 4 {
            return Err(ShError::Malformed);
        }
        let h = u32::from_be_bytes([sh2[at], sh2[at + 1], sh2[at + 2], sh2[at + 3]]);
        let tag = h >> 24;
        let len = (h & 0x00FFFFFF) as usize;
        if !(1..=SRP_PRIME_LENGTH).contains(&len) || at + 4 + len > sh2.len() {
            return Err(ShError::Malformed);
        }
        let value = &sh2[at + 4..at + 4 + len];
        match tag {
            0x30 => prime = Some(value),
            0x40 => generator = Some(value),
            0x50 => salt = Some(value),
            _ => return Err(ShError::Malformed),
        }
        at += 4 + len;
    }
    Ok((
        prime.ok_or(ShError::Malformed)?,
        generator.ok_or(ShError::Malformed)?,
        salt.ok_or(ShError::Malformed)?,
    ))
}

fn decode_single_record(msg: &[u8], want_index: u32, want_tag: ShTag) -> Result<Vec<u8>, ShError> {
    if msg.len() < 8 {
        return Err(ShError::Malformed);
    }
    let mut at = decode_index(msg, want_index)?;
    while at < msg.len() {
        if msg.len() - at < 4 {
            return Err(ShError::Malformed);
        }
        let h = u32::from_be_bytes([msg[at], msg[at + 1], msg[at + 2], msg[at + 3]]);
        let len = (h & 0x00FFFFFF) as usize;
        if !(1..=SRP_PRIME_LENGTH).contains(&len) || at + 4 + len > msg.len() {
            return Err(ShError::Malformed);
        }
        let value = &msg[at + 4..at + 4 + len];
        if h & 0xFF000000 == want_tag as u32 {
            return Ok(value.to_vec());
        }
        at += 4 + len;
    }
    Err(ShError::Malformed)
}

fn encode_record(out: &mut [u8], tag: ShTag, value: &[u8]) -> Result<usize, ShError> {
    let end = 4 + value.len();
    let out = out.get_mut(..end).ok_or(ShError::ShortBuffer)?;
    let header = tag as u32 | (value.len() as u32 & 0x00FFFFFF);
    out[..4].copy_from_slice(&header.to_be_bytes());
    out[4..].copy_from_slice(value);
    Ok(end)
}

fn encode_index(out: &mut [u8], index: u32) -> Result<usize, ShError> {
    encode_record(out, ShTag::Index, &index.to_be_bytes())
}

const PRIME_HEX_STR: &str = "e634471e75f2d76a0a3f5e252c5a6efb48edad645d31d9ecbc400416e14f5c6c2ed378602d6eb8e9478b99e6474932393538b4be7177e0e05d3aaed17b5ae87aa20f3dad37af019518f45b6dde76b2bfdfb140f379cc15383b304b7975b907967553cd6fdaf08d68832b603120430a501067d21beb2ce2275a20036a2dc80f1c9d3ab9221afd5baceda5c2a31077c54fc6f274aaeba17ddd0b5c68f4f8e751a890a58648147a82e6f4f532ccdc939a12942799a713500e17dd4f6ff216cd54c7";

fn same_slice(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && openssl::memcmp::eq(a, b)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_encode(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn hex_decode(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn prime_bytes() -> Vec<u8> {
        hex_decode(PRIME_HEX_STR)
    }

    fn read_public_value(wire: &[u8]) -> Result<BigNum, ShError> {
        Group::new()?.read_public(wire)
    }

    #[test]
    fn a_record_that_never_ends_is_not_resumed() {
        let late = Instant::now().checked_sub(FRAME_DEADLINE + Duration::from_secs(1));
        let mut byte = [0u8; 1];
        let next = read_part(&mut &b"x"[..], &mut byte, &mut late.clone());
        assert!(matches!(next, Err(SecureSessionError::OpenSsl(_))));
        let mut progress = FrameProgress {
            header: [0, 0, 1, 0],
            filled: 4,
            started: late,
        };
        let resumed = resume_frame(&mut &b"xy"[..], &mut progress, &mut Vec::new(), 1024);
        assert!(matches!(resumed, Err(SecureSessionError::OpenSsl(_))));
    }

    #[test]
    fn test_bootstrap_message_records_purpose() {
        let mut z = [0u8; SECRET_LENGTH];
        for (i, b) in z.iter_mut().enumerate() {
            *b = 0x40 + i as u8;
        }
        let m = bootstrap_message(PURPOSE_REGISTER, &z);
        assert_eq!(&m[0..4], &3u32.to_le_bytes());
        assert_eq!(&m[4..8], &0x4Bu32.to_le_bytes());
        assert_eq!(&m[8..12], &3u32.to_le_bytes());
        assert_eq!(&m[12..], &z);
    }

    #[test]
    fn test_public_key_official_padding_length() {
        let key = PublicKey::official().unwrap();
        assert_eq!(key.padding_length(), 113);
    }

    #[test]
    fn the_bootstrap_block_with_the_official_key_matches_the_fixed_vector() {
        let key = PublicKey::official().unwrap();
        assert_eq!(key.rsa.n().num_bits(), 1536);
        let mut z = [0u8; SECRET_LENGTH];
        for (i, b) in z.iter_mut().enumerate() {
            *b = 0x40 + i as u8;
        }
        let ps: Vec<u8> = (0..113).map(|i| ((37 * i + 11) % 255 + 1) as u8).collect();
        let mut out = [0u8; 192];
        key.encrypt(&bootstrap_message(PURPOSE_REGISTER, &z), &ps, &mut out)
            .unwrap();
        assert_eq!(
            hex_encode(&out),
            "34c563e866acfd3b9e60c5a051ef80ae4f3a358fd4bd2c54f7accd6423474999f724107c471e2f287b1aafb6c4a635141f26bfffef59f85e67b39872970a359763ce2b594eb53e6040409348808d26f988cd309f756fee8138bc344050ec31b33875796b7438a367addac788078438e3a6d88fb96226a9836b0c211295ab354c6c215947e368b782871087ca5ce64f53b88de4ebed8a7545a66707077ecca65de3326311c12972c9ef3c8689c153e827067654f663b63b2f83c918dd45bda419"
        );
    }

    #[test]
    fn a_block_with_the_size_of_the_official_key_roundtrips() {
        const TEST_N: &str = "d16eb85104ef6711915c6fd31fa6dc461e76120f5ebf54e756b33e898adf91eaffd304a313d4fde50d8e7d19d1220634447f99e846efe19b2cd1c5156a6652d7bcde397fab1e58469e61acd1e77b8ea912aa43b171a092506ca0b07e41a6c20fd70866da7c37a42b22be95fd097ec6636f85c3a7aa503a20720ceabd90dfac7c51a280cfbab6aac7c1781f9e06b9b99afdb30441546c9fa631ee8cfade1dc2856d22e25332e128066368a7df0e11d7b4119c401d167ef66fdaeb0864a36300cb";
        const TEST_D: &str = "979df557ca1fdad910080078b28065156a36060b1487a55ab91c9898906e1c4029a645c41db6637c705d085a2959dd6df76cfd29f838ef761c735c9f8d60b876b0a79caebd5e01805666d5eb3c0eea0fa2909ae31a24a9e8094c2799afc39ed6f36df08fe4acfd104cf43b8017a3a3877c9f699547cc26d934467353965f781913dfa89b09cd66ba1094667dc89ad19c415e4316dcb41725f5be10a51776868cc1baa60b713cfc37e632f5087edd2870ef60e84dd672e60bdbdd1c36fbb497b9";
        let rsa = openssl::rsa::RsaPrivateKeyBuilder::new(
            BigNum::from_hex_str(TEST_N).unwrap(),
            BigNum::from_u32(65537).unwrap(),
            BigNum::from_hex_str(TEST_D).unwrap(),
        )
        .unwrap()
        .build();
        let private = PrivateKey::from_rsa(rsa);
        let public = PublicKey::init(&hex_decode(TEST_N)).unwrap();
        let draw = SessionRandomDraw::new(&public).unwrap();
        let message = bootstrap_message(PURPOSE_ATTACH, &draw.z);
        let mut block = [0u8; 192];
        public.encrypt(&message, &draw.ps, &mut block).unwrap();
        let boot = private.decrypt(&block).unwrap();
        assert_eq!(boot.purpose, PURPOSE_ATTACH);
        assert_eq!(boot.z, draw.z);

        assert!(private.decrypt(&block[..191]).is_err());
        block[100] ^= 1;
        assert!(private.decrypt(&block).is_err());
    }

    #[test]
    fn bad_buffers_are_errors_and_not_panics() {
        let key = PublicKey::official().unwrap();
        let draw = SessionRandomDraw::new(&key).unwrap();
        let message = bootstrap_message(PURPOSE_ATTACH, &draw.z);
        for size in [0, 191, 193] {
            assert!(matches!(
                key.encrypt(&message, &draw.ps, &mut vec![0u8; size]),
                Err(SecureSessionError::InvalidBlockSize { expected: 192, .. })
            ));
        }
        assert!(key
            .encrypt(&message, &draw.ps[1..], &mut [0u8; 192])
            .is_err());
        assert!(key.encrypt(&message, &[0u8; 113], &mut [0u8; 192]).is_err());

        for size in [0, SECRET_LENGTH + 1] {
            assert!(matches!(
                ShServer::new(&vec![7u8; size]),
                Err(ShError::BadBlockSize { .. })
            ));
        }
        for size in [0, 4, 7, 8, 11] {
            let mut out = vec![0u8; size];
            let at = encode_index(&mut out, 1).unwrap_or(0);
            assert!(matches!(
                encode_record(&mut out[at..], ShTag::Proof, &[0u8; SRP_PROOF_LENGTH]),
                Err(ShError::ShortBuffer)
            ));
        }
        assert!(matches!(
            scramble(&[1u8; SRP_PRIME_LENGTH + 1], &[1]),
            Err(ShError::BadPublic)
        ));
    }

    #[test]
    fn a_zero_scrambling_parameter_is_refused() {
        assert!(matches!(
            check_scramble([0u8; SRP_PROOF_LENGTH]),
            Err(ShError::BadPublic)
        ));
        let mut smallest = [0u8; SRP_PROOF_LENGTH];
        smallest[SRP_PROOF_LENGTH - 1] = 1;
        assert_eq!(check_scramble(smallest).unwrap(), smallest);
    }

    #[test]
    fn secrets_are_wiped_on_drop() {
        fn wiped<T: ZeroizeOnDrop>() {}
        wiped::<SessionRandomDraw>();
        wiped::<Bootstrap>();
        wiped::<Zeroizing<[u8; SRP_KEY_LENGTH]>>();

        let mut draw = SessionRandomDraw::new(&PublicKey::official().unwrap()).unwrap();
        draw.zeroize();
        assert_eq!(draw.z, [0u8; SECRET_LENGTH]);
        assert_eq!(draw.a, [0u8; SECRET_LENGTH]);
        assert!(draw.ps.is_empty());

        let mut number = SecretNum::from_bytes(&[0x5a; 32]).unwrap();
        assert_eq!(number.num_bits(), 255);
        number.0.clear();
        assert_eq!(number.num_bits(), 0);
    }

    /// One frame of the other side, sealed with `peer`.
    fn frame(peer: &mut record_cipher::RecordCipher, plain: &[u8]) -> Vec<u8> {
        let mut body = vec![0u8; record_cipher::sealed_len(plain.len())];
        peer.seal(plain, &mut body).unwrap();
        [&(body.len() as u32).to_be_bytes()[..], &body].concat()
    }

    #[test]
    fn a_damaged_record_ends_the_session() {
        let key = [9u8; 32];
        let mut peer = record_cipher::RecordCipher::init(&key);
        let first = frame(&mut peer, b"first");
        let mut second = frame(&mut peer, b"second");
        second[4] ^= 1;
        let input = [first, second, frame(&mut peer, b"third")].concat();
        let mut session =
            SecureSession::new(std::io::Cursor::new(input), Vec::new(), Vec::new(), &key);
        assert_eq!(session.receive().unwrap(), b"first");
        session.send(b"reply").unwrap();
        let written = session.w.len();

        assert!(matches!(
            session.receive(),
            Err(SecureSessionError::Record(_))
        ));
        assert!(
            matches!(
                session.receive(),
                Err(SecureSessionError::Record(record_cipher::Error::Ended))
            ),
            "the intact record after a damaged one must not be delivered"
        );
        assert!(matches!(
            session.send(b"after the error"),
            Err(SecureSessionError::Record(record_cipher::Error::Ended))
        ));
        assert_eq!(session.w.len(), written);
    }

    /// Takes ten bytes and then fails.
    struct Broken(Vec<u8>);

    impl Write for Broken {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.0.len() >= 10 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            let n = buf.len().min(5);
            self.0.extend_from_slice(&buf[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn nothing_is_sent_after_a_message_that_could_not_be_sent() {
        for message in [&b""[..], b"part of this record is lost"] {
            let mut session =
                SecureSession::new(&b""[..], Broken(Vec::new()), Vec::new(), &[9u8; 32]);
            assert!(session.send(message).is_err());
            let written = session.w.0.len();
            assert!(matches!(
                session.send(b"next"),
                Err(SecureSessionError::Record(record_cipher::Error::Ended))
            ));
            assert_eq!(session.w.0.len(), written);
        }
    }

    /// The broker can send a removal and close. The next request then fails, but the removal
    /// must still be read.
    #[test]
    fn records_received_before_a_failed_write_stay_readable() {
        let key = [9u8; 32];
        let mut peer = record_cipher::RecordCipher::init(&key);
        let input = [frame(&mut peer, b"removal"), frame(&mut peer, b"second")].concat();
        let mut session = SecureSession::new(&input[..], Broken(Vec::new()), Vec::new(), &key);
        assert!(session.send(b"request on a closed connection").is_err());
        assert_eq!(session.receive().unwrap(), b"removal");
        assert_eq!(session.receive().unwrap(), b"second");
        assert!(session.send(b"next").is_err());
    }

    /// Gives one byte per call and a timeout before each of them.
    struct Trickle {
        input: std::vec::IntoIter<u8>,
        ready: bool,
    }

    impl Read for Trickle {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.ready = !self.ready;
            if self.ready {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            match self.input.next() {
                Some(byte) => {
                    buf[0] = byte;
                    Ok(1)
                }
                None => Ok(0),
            }
        }
    }

    #[test]
    fn records_that_arrive_byte_by_byte_are_delivered_once() {
        let key = [9u8; 32];
        let mut peer = record_cipher::RecordCipher::init(&key);
        let records = [&b"first"[..], b"second", &[0xcc; 300]];
        let input: Vec<u8> = records.iter().flat_map(|r| frame(&mut peer, r)).collect();
        let reader = Trickle {
            input: input.into_iter(),
            ready: false,
        };
        let mut session = SecureSession::new(reader, Vec::new(), Vec::new(), &key);
        let mut received = Vec::new();
        loop {
            match session.receive() {
                Ok(record) => received.push(record),
                Err(SecureSessionError::ReadTimeout(_)) => {}
                Err(SecureSessionError::EndOfStream) => break,
                Err(e) => panic!("{e:?}"),
            }
        }
        assert_eq!(received, records);
    }

    #[test]
    fn a_record_above_the_limit_is_refused_by_its_length() {
        let key = [9u8; 32];
        let length = (record_cipher::MAX_HANDSHAKE_FRAME as u32 + 1).to_be_bytes();
        let mut session = SecureSession::new(&length[..], Vec::new(), Vec::new(), &key);
        assert!(matches!(
            session.receive(),
            Err(SecureSessionError::BadMarker { .. })
        ));
        assert!(session.rx.is_empty(), "nothing is allocated for it");
    }

    #[test]
    fn a_short_marker_is_refused_on_both_sides() {
        let short = [0u8, 0, 0, 1, 3];
        let key = PublicKey::official().unwrap();
        let draw = SessionRandomDraw::new(&key).unwrap();
        let client = open_client(
            &short[..],
            std::io::sink(),
            Vec::new(),
            Vec::new(),
            &key,
            PURPOSE_ATTACH,
            1,
            b"strong-password",
            &draw,
        );
        assert!(matches!(client.err(), Some(SecureSessionError::BadEcho)));

        let server = accept_server(
            &short[..],
            std::io::sink(),
            Vec::new(),
            Vec::new(),
            &PrivateKey::from_rsa(Rsa::generate(1536).unwrap()),
            &Authenticator {
                secret_bytes: Box::new(|_, _| None),
            },
            &[1u8; 16],
            &[2u8; SECRET_LENGTH],
        );
        assert!(matches!(
            server.err(),
            Some(SecureSessionError::BadMarker { .. })
        ));
    }

    #[test]
    fn group_constants_follow_from_n_and_g() {
        let group = Group::new().unwrap();
        assert_eq!(group.n.num_bits(), 1536);
        let hn = sha1(&prime_bytes());
        let hg = sha1(&[SRP_GENERATOR]);
        let xor: Vec<u8> = hn.iter().zip(hg).map(|(a, b)| a ^ b).collect();
        assert_eq!(xor, SRP_GROUP_HASH);
        let mut padded = prime_bytes();
        padded.extend_from_slice(&[0u8; SRP_PRIME_LENGTH - 1]);
        padded.push(SRP_GENERATOR);
        assert_eq!(hex_encode(&sha1(&padded)), SRP_MULTIPLIER_HEX);
    }

    #[test]
    fn identity_bytes_swap_each_pair() {
        assert_eq!(
            hex_encode(&identity_bytes(0x0123456789abcdef)),
            "cdef89ab45670123"
        );
        assert_eq!(hex_encode(&identity_bytes(777)), "0309000000000000");
        assert_eq!(
            hex_encode(&identity_bytes(0x0000010000a1b2c3)),
            "b2c300a101000000"
        );
    }

    #[test]
    fn password_hash_and_verifier_match_the_fixed_vectors() {
        let salt = hex_decode("0f1e2d3c4b5a69788796a5b4c3d2e1f0");
        let cases = [
            (
                1u64,
                "e70eca85d88b2d3784529ec305530674dc059cb0",
                "7660a469b7748e8b3f9f43dc028ab25c30940bc7c9eb2019faf9b3d62d247d828f7fc96e8810f9b410534ea975132286962f5ebd18b0df17e3080061b07dd58e276fa89d4e503f7c966bd20b4ce95667f5caf178e8d86b7cd79428cbb35fefdb96e94ac98a22403e5d7e94e837c1bd8bba6a293c72baa279085e8b3e174c681257cf3366aa76b84fec6f0129926df970342ad5c152aa371d5136ea40d82358acd738fec615afe0a8b0641e512b62d33514cf28e8a00257d317a567c630c8871d",
            ),
            (
                777,
                "6bf48654f72b8533085b3cc5c3a22b332abc18c9",
                "078145f2bb10cbf19e403cdd8df4b2703769dd983dc244f1015c8798c80278371ebc5a70baa541a7d355bec4ed8b32d20e9b6e3183db11c0a9159af3d2c47f61655ebfecd3199ba5292555955f29fdd57e79fd2c98810ba4924ac7f1b9b3dd38b2b2f279792311559307fce69ade6e9b70f5fd01a316d024e30b8de3fe0d67cf0d0a97eb2aafd49ffad193f814ea03694d9eb9ee10b0c513ff6bbb8be91c913fd5586ae1bbaff976d14a7ec776b60a8947f851a7ad8ebc17afc1e342ef756218",
            ),
            (
                1000,
                "4fab6534126fcb60081ccc6862d46ccdc8b0572c",
                "8dfb56315fe5293e09d636b4dd44a9bf8db9985796b60e738c26130b4624675c9771887d6d913cd05f1edbe480a1392fd4b18262b732da7bc268dd30d5f8a63d16d6af4a063d2f314e87c3c7b57a152bc4dbd9985fcbf172f7a826c24b5ca1a55df6232ade7881daadf835b79cbea6affb8eaa2c1af2c466fd63efddc231bd6adecab7f341e368e1cdf1f0faefd747c88fdcf9e348ba634ec00948c388ef046f65858c0a20a199e2864b9a0ce9ad3755ff47b55d2ffe47144864eeb1ec746991",
            ),
        ];
        for (id, x, v) in cases {
            assert_eq!(hex_encode(&compute_x(id, b"rpassword", &salt)[..]), x);
            let verifier = password_verifier(id, b"rpassword", &salt).unwrap();
            assert_eq!(hex_encode(&verifier), v);
        }
    }

    #[test]
    fn test_server_decrypts_client_block() {
        // A generated key pair: the fixed official key would need all eight CRT parameters
        // for from_private_components.
        let rsa = Rsa::generate(2048).unwrap();
        let n_bn = rsa.n();
        let n = n_bn.to_vec();
        let priv_key = PrivateKey::from_rsa(rsa);
        let pub_n = n;
        let pub_key = PublicKey::init(&pub_n).unwrap();

        let mut z = [0u8; SECRET_LENGTH];
        for (i, b) in z.iter_mut().enumerate() {
            *b = (i * 3 + 1) as u8;
        }
        let pad_len = pub_key.padding_length();
        let mut ps_vec = vec![0u8; pad_len];
        for (i, b) in ps_vec.iter_mut().enumerate() {
            *b = (i % 250 + 1) as u8;
        }

        let m = bootstrap_message(PURPOSE_ATTACH, &z);
        let mut out = vec![0u8; pub_key.len];
        pub_key.encrypt(&m, &ps_vec, &mut out).unwrap();

        let boot = priv_key.decrypt(&out).unwrap();
        assert_eq!(boot.purpose, PURPOSE_ATTACH);
        assert_eq!(boot.z, z);

        let mut corrupted = out.clone();
        corrupted[100] ^= 1;
        assert!(priv_key.decrypt(&corrupted).is_err());

        assert!(priv_key.decrypt(&out[0..pub_key.len - 1]).is_err());
    }

    #[test]
    fn test_invalid_keys() {
        let all_ff = vec![0xFFu8; 86];
        assert!(PublicKey::init(&all_ff).is_err());

        let n = hex_decode(OFFICIAL_MODULUS_HEX);
        let mut n_with_zero = vec![0u8];
        n_with_zero.extend_from_slice(&n);
        assert!(PublicKey::init(&n_with_zero).is_err());

        let short = vec![0x01u8; 10];
        assert!(PublicKey::init(&short).is_err());

        let mut even = n;
        even[191] ^= 1;
        assert!(PublicKey::init(&even).is_err());
    }

    #[test]
    fn test_sh_client_hello_format() {
        let mut secret_bytes = [0u8; 64];
        for (i, b) in secret_bytes.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let mut client = ShClient::new(0x1234567890abcdef, b"password", &secret_bytes).unwrap();
        let mut out = [0u8; 20];
        let output = client.hello(&mut out);
        assert_eq!(output.len(), 20);
        // SH-1: index=1, record: identity(8 bytes)
        // Bytes 0-3: index = 0x00000001
        // Bytes 4-7: header = tag(0x20) | len(8) = 0x20000008
        // Bytes 8-15: identity as raw little-endian.
        // The pair swap applies only when computing `x`.
        let le = 0x1234567890abcdefu64.to_le_bytes();
        assert_eq!(
            &output[0..8],
            &[0x10, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01]
        );
        assert_eq!(&output[8..12], &[0x20, 0x00, 0x00, 0x08]);
        assert_eq!(&output[12..20], &le);
    }

    #[test]
    fn test_sh_client_rejects_short_password() {
        let mut secret_bytes = [0u8; 64];
        for (i, b) in secret_bytes.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let result = ShClient::new(1, b"abc", &secret_bytes);
        assert!(matches!(result, Err(ShError::WeakPassword)));
    }

    #[test]
    fn test_sh_client_debug_does_not_leak_password() {
        let mut secret_bytes = [0u8; 64];
        for (i, b) in secret_bytes.iter_mut().enumerate() {
            *b = (i + 1) as u8;
        }
        let cli = ShClient::new(42, b"very-secret-password", &secret_bytes)
            .expect("valid handshake client");
        let text = format!("{cli:?}");
        assert!(text.contains("redacted"), "the debug text leaked: {text}");
        assert!(
            !text.contains("very-secret-password"),
            "debug leaked the password"
        );
        assert!(text.contains("42"), "the id must stay visible");
    }

    #[test]
    fn test_compute_x_is_deterministic_and_bound_to_rid() {
        let salt = [0xa5u8; 16];
        let a = compute_x(7, b"same-password", &salt);
        let b = compute_x(7, b"same-password", &salt);
        assert_eq!(a, b, "x must be deterministic");
        let c = compute_x(8, b"same-password", &salt);
        assert_ne!(
            a, c,
            "x must bind the rid: another rid's password does not match"
        );
    }

    #[test]
    fn test_public_values_outside_the_group_are_rejected() {
        let n = BigNum::from_hex_str(PRIME_HEX_STR).unwrap();
        let mut above = n.to_owned().unwrap();
        above.add_word(1).unwrap();
        let mut below = n.to_owned().unwrap();
        below.sub_word(1).unwrap();

        for wire in [vec![], vec![0], n.to_vec(), above.to_vec()] {
            assert!(
                matches!(read_public_value(&wire), Err(ShError::BadPublic)),
                "a public value outside 0 < x < N must be rejected"
            );
        }
        assert_eq!(n.to_vec().len(), SRP_PRIME_LENGTH);
        assert!(read_public_value(&[1]).is_ok());
        assert_eq!(read_public_value(&below.to_vec()).unwrap(), below);
    }

    #[test]
    fn handshake_errors_have_their_own_text() {
        assert!(matches!(
            ShError::Malformed.to_string().as_str(),
            "malformed SH message"
        ));
        assert!(matches!(
            ShError::Rejected.to_string().as_str(),
            "the other side refused the connection"
        ));
        assert!(matches!(
            ShError::BadGroup.to_string().as_str(),
            "invalid SRP group"
        ));
        assert!(matches!(
            ShError::BadPublic.to_string().as_str(),
            "public value outside of the domain (0 < x < N, u ≠ 0)"
        ));
        assert!(matches!(
            ShError::BadProof.to_string().as_str(),
            "wrong M1 or M2 proof"
        ));
        assert!(matches!(
            ShError::WeakPassword.to_string().as_str(),
            "weak password (less than 6 bytes §8.5)"
        ));
        assert!(matches!(
            ShError::Degenerate.to_string().as_str(),
            "degenerate hash"
        ));
    }

    #[test]
    fn test_sh2_parsing() {
        // SH-2: index=2, records: prime(192 bytes), generator(1 byte), salt(16 bytes)
        let prime = prime_bytes();
        let mut sh2 = vec![0u8; 8 + 196 + 5 + 20];
        let mut at = 0;
        at += encode_index(&mut sh2[at..], 2).unwrap();
        at += encode_record(&mut sh2[at..], ShTag::Prime, &prime).unwrap();
        at += encode_record(&mut sh2[at..], ShTag::Generator, &[5u8]).unwrap();
        let salt: [u8; 16] = [1; 16];
        encode_record(&mut sh2[at..], ShTag::Salt, &salt).unwrap();

        let (p, g, s) = decode_sh2(&sh2).unwrap();
        assert_eq!(p, prime.as_slice());
        assert_eq!(g, &[5u8]);
        assert_eq!(s, &salt);
    }

    #[test]
    fn client_refuses_steps_out_of_order() {
        let mut out = vec![0u8; 4096];
        let mut client = ShClient::new(2, b"strong-password", &[7u8; 64]).unwrap();
        client.hello(&mut [0u8; 20]);
        let mut finish = vec![0u8; 64];
        let mut at = encode_index(&mut finish, 6).unwrap();
        at += encode_record(&mut finish[at..], ShTag::Proof, &[0u8; 20]).unwrap();
        finish.truncate(at);
        assert!(matches!(client.finish(&finish), Err(ShError::Malformed)));

        let mut group = vec![0u8; 512];
        let mut at = encode_index(&mut group, 2).unwrap();
        at += encode_record(&mut group[at..], ShTag::Prime, &prime_bytes()).unwrap();
        at += encode_record(&mut group[at..], ShTag::Generator, &[5u8]).unwrap();
        at += encode_record(&mut group[at..], ShTag::Salt, &[1u8; 16]).unwrap();
        group.truncate(at);
        client.group(&group, &mut out).unwrap();
        assert!(
            matches!(client.group(&group, &mut out), Err(ShError::Malformed)),
            "a repeated step lets the server test one more password guess"
        );
    }

    #[test]
    fn client_messages_match_the_fixed_vector() {
        let salt = hex_decode("f602216dad5bfe08f3374b9c0ccd3b0b9657b85111f6ad8ec52a2984abaafd7c");
        let exponent = hex_decode("1234567890abcdef1234567890abd3ef");
        let id: u64 = 0xf1af08fe8fe3503f;
        let password_bytes: &[u8] = b"abcdef\x00";

        let mut cli = ShClient::new(id, password_bytes, &exponent).unwrap();

        cli.hello(&mut [0u8; 20]);
        let mut sh2 = vec![0u8; 8 + 4 + 192 + 5 + 4 + salt.len()];
        let mut at = 0;
        at += encode_index(&mut sh2[at..], 2).unwrap();
        at += encode_record(&mut sh2[at..], ShTag::Prime, &prime_bytes()).unwrap();
        at += encode_record(&mut sh2[at..], ShTag::Generator, &[5u8]).unwrap();
        at += encode_record(&mut sh2[at..], ShTag::Salt, &salt).unwrap();
        sh2.truncate(at);

        let mut b3 = vec![0u8; 4096];
        let n3 = cli.group(&sh2, &mut b3).unwrap();
        assert_eq!(
            hex_encode(&b3[..n3]),
            "1000000400000003600000c051ba66b7ccb0c953a773bfe61b08d3a309d55b44be5f3b93b433170d667b3c6176e8b2d8cd504d9a28e1bd4e55e72dc50b7aafcc63861a3f3827d68b275ef0f498515dab61b8ced3ce0ab0a8cdccde4eb778c22b00b953d07536515601b6e2e7e36c92863199bc5647186eeb3a8415411754647b10ce89b5e247ba8d1a78249d03661e00cbcccd0147d40a781bf2897a59c4a399a7fc8c9da14173eba63a18cd4e53d2bc1032988ab1edf17c2710260d575faf7aeede7881db16256b549225a3",
            "the public value of the client"
        );

        let sh4 = hex_decode("1000000400000004600000c07935788f8ddf85f07ae3dfe92ec3ca527b20a03452793e860e61ed10a5bdade03d71bcbdd69a8be76e38d9a76663f1a114ce861b59503d55ab5cca92cdb481abab4e68102422d1316750e6a4435319c3372d750c974c29db631d886fc9585f4928a64684d12c8b2b1cae0c729d0a6101bc6b9e442c9c220d6bedbb6f6884efa3ff4c7a1abc231a2bdda23ccc6e4b598fbe001cb734da65d5104d3611fddd421ca93937e8fb44a33204e70316495dc92b8b3ee409aeb45f9eefde963dd5c0e938");
        let mut b5 = vec![0u8; 4096];
        let n5 = cli.public(&sh4, &mut b5).unwrap();
        assert_eq!(
            hex_encode(&b5[..n5]),
            "1000000400000005700000146d8acf8f262567d93eb98d52df4fa3bb74e25615",
            "the proof of the client"
        );
    }

    #[test]
    fn test_sh_index_and_record_encoding() {
        let mut cli = ShClient::new(2, b"0123456789:;<=>?@ABCDEFGHIJKLMNOP", &[7u8; 64]).unwrap();
        let mut b1 = [0u8; 20];
        let sh1 = cli.hello(&mut b1);
        assert_eq!(sh1.len(), 20, "SH-1 must be exactly 20 bytes");
        assert_eq!(
            &sh1[0..8],
            &[0x10, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01],
            "the index goes in record 0x10000000 with a 4-byte value, not as a raw u32be"
        );
        assert_eq!(&sh1[8..12], &[0x20, 0x00, 0x00, 0x08]);
        assert_eq!(&sh1[12..20], &2u64.to_le_bytes());

        let rejection = [0x10, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00];
        assert!(
            matches!(decode_sh2(&rejection), Err(ShError::Rejected)),
            "the official server's failure message must become Rejected, not Malformed"
        );

        let without_record = [0x00, 0x00, 0x00, 0x01];
        assert!(matches!(
            decode_sh2(&without_record),
            Err(ShError::Malformed)
        ));
    }

    #[test]
    fn test_sh4_parsing() {
        // SH-4: index=4, record: public(32 bytes)
        let public: [u8; 32] = [2; 32];
        let mut sh4 = vec![0u8; 8 + 4 + public.len()];
        let mut at = 0;
        at += encode_index(&mut sh4[at..], 4).unwrap();
        encode_record(&mut sh4[at..], ShTag::Public, &public).unwrap();

        let p = decode_single_record(&sh4, 4, ShTag::Public).unwrap();
        assert_eq!(p, public.to_vec());
    }

    #[test]
    fn test_sh6_parsing() {
        // SH-6: index=6, record: proof(20 bytes)
        let proof: [u8; 20] = [3; 20];
        let mut sh6 = vec![0u8; 8 + 4 + proof.len()];
        let mut at = 0;
        at += encode_index(&mut sh6[at..], 6).unwrap();
        encode_record(&mut sh6[at..], ShTag::Proof, &proof).unwrap();

        let p = decode_single_record(&sh6, 6, ShTag::Proof).unwrap();
        assert_eq!(p, proof.to_vec());
    }

    #[test]
    fn test_sh_handshake_full_client_server() {
        // Vectors from spec 01 §13 (V5, V6, V9).
        let id: u64 = 0x000001a2b3c4d5e6;
        let password_bytes = b"0123456789:;<=>?@ABCDEFGHIJKLMNOP";
        let mut secret_bytes = [0u8; 64];
        for (i, b) in secret_bytes.iter_mut().enumerate() {
            *b = (0x46 + i as u8) % 255 + 1;
        }

        let mut client = ShClient::new(id, password_bytes, &secret_bytes).unwrap();
        let mut server = ShServer::new(&secret_bytes).unwrap();

        let mut sh1_buf = [0u8; 20];
        client.hello(&mut sh1_buf);

        let received_id = server.hello(&sh1_buf).unwrap();
        assert_eq!(received_id, id);

        let salt: [u8; 16] = [
            0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2,
            0xe1, 0xf0,
        ];
        let mut sh2_buf = vec![0u8; 500];
        let sh2_len = server
            .offer_password(password_bytes, &salt, &mut sh2_buf)
            .unwrap();

        let mut sh3_buf = vec![0u8; 500];
        let sh3_len = client.group(&sh2_buf[..sh2_len], &mut sh3_buf).unwrap();

        let mut sh4_buf = vec![0u8; 500];
        let sh4_len = server.public(&sh3_buf[..sh3_len], &mut sh4_buf).unwrap();

        let mut sh5_buf = vec![0u8; 500];
        let sh5_len = client.public(&sh4_buf[..sh4_len], &mut sh5_buf).unwrap();

        let mut sh6_buf = vec![0u8; 500];
        let (sh6_bytes, k_server) = server.finish(&sh5_buf[..sh5_len], &mut sh6_buf).unwrap();

        let k_client = client.finish(&sh6_bytes).unwrap();

        assert_eq!(k_client, k_server);
        assert_eq!(k_client.len(), SRP_KEY_LENGTH);
    }

    /// Regression: the client exponent is the whole secret. `BigNum::from_slice` reads
    /// big-endian, so trimming trailing zeros changed A while the session key used the
    /// whole secret, and the proofs failed for about 1 in 256 handshakes.
    #[test]
    fn test_sh_handshake_with_secret_ending_in_zero() {
        let id: u64 = 0x000001a2b3c4d5e6;
        let password_bytes = b"0123456789:;<=>?@ABCDEFGHIJKLMNOP";
        let salt: [u8; 16] = [
            0x0f, 0x1e, 0x2d, 0x3c, 0x4b, 0x5a, 0x69, 0x78, 0x87, 0x96, 0xa5, 0xb4, 0xc3, 0xd2,
            0xe1, 0xf0,
        ];
        for zeros in 1..=4usize {
            let mut secret_bytes = [0u8; 64];
            for (i, b) in secret_bytes.iter_mut().enumerate() {
                *b = (0x46 + i as u8) % 255 + 1;
            }
            for b in secret_bytes.iter_mut().skip(64 - zeros) {
                *b = 0;
            }

            let mut client = ShClient::new(id, password_bytes, &secret_bytes).unwrap();
            let mut server = ShServer::new(&secret_bytes).unwrap();

            let mut sh1_buf = [0u8; 20];
            client.hello(&mut sh1_buf);
            assert_eq!(server.hello(&sh1_buf).unwrap(), id);

            let mut sh2_buf = vec![0u8; 500];
            let sh2_len = server
                .offer_password(password_bytes, &salt, &mut sh2_buf)
                .unwrap();

            let mut sh3_buf = vec![0u8; 500];
            let sh3_len = client.group(&sh2_buf[..sh2_len], &mut sh3_buf).unwrap();

            let mut sh4_buf = vec![0u8; 500];
            let sh4_len = server.public(&sh3_buf[..sh3_len], &mut sh4_buf).unwrap();

            let mut sh5_buf = vec![0u8; 500];
            let sh5_len = client.public(&sh4_buf[..sh4_len], &mut sh5_buf).unwrap();

            let mut sh6_buf = vec![0u8; 500];
            let (sh6_bytes, k_server) = server.finish(&sh5_buf[..sh5_len], &mut sh6_buf).unwrap();
            let k_client = client.finish(&sh6_bytes).unwrap();

            assert_eq!(
                k_client, k_server,
                "a handshake with {zeros} trailing zero(s) in the secret must complete"
            );
        }
    }

    /// Both programs of the session, with fixed random values, against a recorded transcript of
    /// the documented protocol. Only the RSA block differs, because the test has its own key.
    #[test]
    fn a_whole_session_matches_the_fixed_transcript() {
        use std::os::unix::net::UnixStream;

        const PASSWORD: &[u8] = b"0123456789:;<=>?@ABCDEFGHIJKLMNO";
        const DEVICE: u64 = 0x000001a2b3c4d5e6;
        // The wording belongs to the recorded transcript.
        const REQUEST: &[u8] = b"PRIMEIRO REGISTRO APOS REKEY (C->S)";
        const REPLY: &[u8] = b"resposta do servidor apos rekey";
        const FROM_CLIENT: [&str; 4] = [
            "000000208f145e3b77b88c46940491f40d2844d2b016da453baf5d818f5894cbc4924423",
            "000000e0d9b848d77e782608031343b8e1eadc97ddf2aa825da2eee86e1e2a61db48687863897167280aaf2db872a873926593e32c97c825b13251c6989fe0dba8bde6ee3c9dd6a6b0df21920a003753f7d64bb937e14b0591a95ab22ed291e5da37218cda1a2854d2d3dd4c653b658adb7475cafeb6bfbfa353d8fd6411ac2f17ca066883727abf8f21afe7b2b489af766fd61c6a3710ba181a62aaceb8efb98c35d0ecd201c2cf6231274e305a6adfd698caf47949f66c2f59230b140b67d76bd4068dfdc6209d9c8b888350a02fa9a606185eb7587c50cda54735cf2cf22a8106eda3",
            "00000030d97f64debc675dcaecfd0241132248f9094fba77800cf8377f11e7781f07f3c8dbb00b38f2169c3d8fc90c08be04285e",
            "000000307d2d06cbf7215ce0d015b927e70eb962ab33de65bbb61e6c99b06460e564a14a79e50b82e7ffbada12a5c5b32fcfa224",
        ];
        const FROM_SERVER: [&str; 4] = [
            "000000f0c3a1866162a02351b278ae834233b0ab640c5a3ae695c03ce32c012e97c04d67cf2304fe66093b92121c304d4219407a87d5d48e41e4603d248b0a5d27cf7671b27dafdb0cefe5773bbac10b8533d374cee6c8cc4ead1ab853350f8410d2fd1a99ebceb947bafe2a711d5863f65938d7187197fa6d0d92e258e68e7af7f149488bb583bc64a96290610f8b4bf1c13f4521dd8c1b8f2f23a7bd7c2f13a352532804107ae8c520122dc833efea2fac87b713365f31f7c814b1a5880a44862fbb696b03f685eb0c1d487d402fa0d64756847f0bb4739d6378786eb8608251401e3cb13532af88603a16ce9bd262c014783a",
            "000000e051b2566a273aa7fe756d783f03b838226a59ffa5806a67a0e47dae0182296351ffdc4f81b1eedeaff9a23a152a2272057ebfa31f27806e1ae15a17c9f54e0b09d2a5217c9529f3ec0d731565d0a8654dea31d0af23f0558db1605644cc6230fc436032fae3e5d6dce7fd6046d7072fca5e3c41d886312e9d1a329906db36ce12ab1c28daea0c8568116855455a76e12129a71c909ecec9a2eae6568c7133b0a02db6a0336faaadf959c4011242cac1bfb395a0b36f8edf7be2024d3e03dccfeb1e8eb38532e32ef8afcc464927ce89796f6f043aa7667dde4905a180b3a48eb1",
            "00000030c8f3d4c9ec6174c77b2628551212d978f271f4fae3d78b341e3250f8096c4067f721ea1ca14782a4ae72639c6952ef51",
            "000000302cb348d38c3978a58e682a74ae7e6c8795d4ef2a35ad6524d499bf8f467ec639f50e42c52eecc5e3cd14ccdbca2bb10d",
        ];

        struct Recorded<'a>(UnixStream, &'a mut Vec<u8>);
        impl Write for Recorded<'_> {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                let n = self.0.write(buf)?;
                self.1.extend_from_slice(&buf[..n]);
                Ok(n)
            }
            fn flush(&mut self) -> std::io::Result<()> {
                self.0.flush()
            }
        }

        fn secret(hex: &str) -> [u8; SECRET_LENGTH] {
            let value = hex_decode(hex);
            let mut out = [0u8; SECRET_LENGTH];
            out[SECRET_LENGTH - value.len()..].copy_from_slice(&value);
            out
        }

        let private = Rsa::generate(1536).unwrap();
        let public = PublicKey::init(&private.n().to_vec()).unwrap();
        let mut draw = SessionRandomDraw::new(&public).unwrap();
        draw.z = std::array::from_fn(|i| 0x40 + i as u8);
        draw.a = secret("46fce31724633f6e4182a42f478798246bdda36cb9f85daa6f83cf02ce5c3791");
        let b = secret("69b4b55ced7f34b91ba41804cbfaf7189690e95932f28ea03b1b20126629d8ca");
        let salt = hex_decode("c0ffee00112233445566778899aabbcc");

        let (near, far) = UnixStream::pair().unwrap();
        for side in [&near, &far] {
            side.set_read_timeout(Some(std::time::Duration::from_secs(20)))
                .unwrap();
        }
        let (mut from_client, mut from_server) = (Vec::new(), Vec::new());
        std::thread::scope(|scope| {
            let recorded = Recorded(far.try_clone().unwrap(), &mut from_server);
            scope.spawn(move || {
                let auth = Authenticator {
                    secret_bytes: Box::new(|_, id| {
                        (id == DEVICE).then(|| ShCredential::Password(PASSWORD.to_vec()))
                    }),
                };
                let key = PrivateKey::from_rsa(private);
                let mut accepted = accept_server(
                    far,
                    recorded,
                    Vec::new(),
                    Vec::new(),
                    &key,
                    &auth,
                    &salt,
                    &b,
                )
                .unwrap();
                assert_eq!(accepted.session.receive().unwrap(), REQUEST);
                accepted.session.send(REPLY).unwrap();
            });
            let recorded = Recorded(near.try_clone().unwrap(), &mut from_client);
            let mut session = open_client(
                near,
                recorded,
                Vec::new(),
                Vec::new(),
                &public,
                PURPOSE_ATTACH,
                DEVICE,
                PASSWORD,
                &draw,
            )
            .unwrap();
            session.send(REQUEST).unwrap();
            assert_eq!(session.receive().unwrap(), REPLY);
        });

        let marker = 4 + MARKER.len();
        let block = 4 + public.len;
        assert_eq!(
            hex_encode(&from_client[marker + block..]),
            FROM_CLIENT.concat()
        );
        assert_eq!(hex_encode(&from_server[marker..]), FROM_SERVER.concat());
    }
}

#[test]
fn clean_eof_requires_record_boundary() {
    let mut buf = [0; 8];
    assert!(matches!(
        read_frame(&mut &[][..], &mut buf),
        Err(SecureSessionError::EndOfStream)
    ));
    for n in 1..5 {
        let frame = [0, 0, 0, 1, 42];
        assert!(matches!(
            read_frame(&mut &frame[..n], &mut buf),
            Err(SecureSessionError::OpenSsl(_))
        ));
    }
}
