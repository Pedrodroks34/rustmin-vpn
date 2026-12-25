use crate::crypto::record_cipher::{self, ChannelCipher};
use crate::session::secure_session::{ShClient, ShError, ShServer};
use crate::Result;
use std::sync::{Arc, Mutex, MutexGuard};
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const MAX_RECORD_LEN: usize = 65536;
pub const MAX_PLAINTEXT: usize = 65527;
pub const MARKER: [u8; 4] = [0xef, 0xbe, 0xad, 0xde];
pub const GUID_LEN: usize = 16;
pub const SALT_LEN: usize = 16;
pub const SERVICE_VERSION: u32 = 8;
pub const MIN_SERVICE_VERSION: u32 = 5;

pub const SH1_TIMEOUT_SECS: u64 = 25;
pub const RECORD_TIMEOUT_SECS: u64 = 10;
pub const KEEPALIVE_INTERVAL_SECS: u64 = 15;
pub const IDLE_TIMEOUT_SECS: u64 = 65;
pub const PING_TIMEOUT_MS: u64 = 3000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tag;
impl Tag {
    pub const VERSION: u32 = 0x01000302;
    pub const MAC: u32 = 0x09000304;
    pub const RID: u32 = 0x020001E1;
    pub const STATUS: u32 = 0x02000303;
}

pub type Mac = [u8; 6];

pub fn mac_for_vip(vip: [u8; 4]) -> Mac {
    [0x02, 0x1a, vip[0], vip[1], vip[2], vip[3]]
}

pub fn is_unicast_mac(m: Mac) -> bool {
    m[0] & 1 == 0
}

pub struct HandshakeSide {
    pub own_rid: u64,
    pub peer_rid: u64,
    pub peer_vip: [u8; 4],
    pub mac: Mac,
    pub secret: crate::peer::secret::PeerSecret,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PeerRandomDraw {
    pub sh_secret: Vec<u8>,
    pub guid: [u8; GUID_LEN],
    pub salt: [u8; SALT_LEN],
}

impl PeerRandomDraw {
    pub fn generate() -> Result<Self, HandshakeError> {
        let mut draw = Self {
            sh_secret: vec![0u8; 64],
            guid: [0u8; GUID_LEN],
            salt: [0u8; SALT_LEN],
        };
        for part in [&mut draw.sh_secret[..], &mut draw.guid, &mut draw.salt] {
            openssl::rand::rand_bytes(part).map_err(|_| HandshakeError::NoRandomBytes)?;
        }
        // GUID version 4
        draw.guid[7] = (draw.guid[7] & 0x0f) | 0x40;
        draw.guid[8] = (draw.guid[8] & 0x3f) | 0x80;
        Ok(draw)
    }
}

#[derive(Debug, Error)]
pub enum HandshakeError {
    #[error("wrong identity")]
    WrongIdentity,
    #[error("wrong marker")]
    WrongMarker,
    #[error("wrong guid")]
    WrongGuid,
    #[error("malformed service")]
    MalformedService,
    #[error("invalid version")]
    InvalidVersion,
    #[error("invalid mac")]
    InvalidMac,
    #[error("wrong rid")]
    WrongRid,
    #[error("service refused")]
    ServiceRefused,
    #[error("wrong confirmation")]
    WrongConfirmation,
    #[error("no random bytes from the system")]
    NoRandomBytes,
    #[error("record buffers are too small")]
    BufferTooSmall,
    #[error("peer authentication failed: {0}")]
    Authentication(#[from] ShError),
    #[error("record refused: {0}")]
    Record(#[from] record_cipher::Error),
}

#[derive(Debug, Error)]
pub enum DataError {
    #[error("short record")]
    ShortRecord,
    #[error("malformed frames")]
    MalformedFrames,
    #[error("malformed keepalive")]
    MalformedKeepalive,
    #[error("record refused: {0}")]
    Record(#[from] record_cipher::Error),
}

#[derive(Debug, Error)]
pub enum SendError {
    #[error("invalid frame")]
    InvalidFrame,
    #[error("the channel ended")]
    ChannelEnded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S1 {
    pub version: u32,
    pub mac: Mac,
    pub rid: u64,
}

pub struct S2 {
    pub version: u32,
    pub mac: Mac,
}

pub struct S3 {
    pub status: u64,
    pub version: u32,
}

#[derive(Debug, Clone)]
pub enum PeerMessage {
    Frames(Vec<Vec<u8>>),
    Keepalive(u32),
    KeepaliveReply(u32),
    File(Vec<u8>),
    Unknown(u16),
}

#[derive(Debug, Clone)]
pub struct FrameBatch {
    pub frames: Vec<Vec<u8>>,
}

pub struct PeerChannel<R: std::io::Read, W: std::io::Write> {
    r: R,
    w: W,
    cc: Arc<Mutex<ChannelCipher>>,
    rx: Vec<u8>,
    tx: Vec<u8>,
    pub peer_mac: Mac,
    pub version: u32,
    seq: u32,
}

impl<R: std::io::Read, W: std::io::Write> PeerChannel<R, W> {
    /// Opener: SH client against the responder's identity; sends marker, GUID and S1 without
    /// waiting, then checks S2 and sends S3.
    pub fn open(
        mut r: R,
        mut w: W,
        mut rx: Vec<u8>,
        tx: Vec<u8>,
        side: &HandshakeSide,
        draw: &PeerRandomDraw,
    ) -> Result<Self, HandshakeError> {
        if rx.len() < MAX_RECORD_LEN || tx.len() < MAX_RECORD_LEN {
            return Err(HandshakeError::BufferTooSmall);
        }
        if !is_unicast_mac(side.mac) {
            return Err(HandshakeError::InvalidMac);
        }
        let mut cli = ShClient::new(side.peer_rid, side.secret.expose(), &draw.sh_secret)?;
        let mut b1 = [0u8; 20];
        let sh1 = cli.hello(&mut b1);
        send_plain(&mut w, sh1)?;
        let mut b3 = vec![0u8; record_cipher::MAX_HANDSHAKE_FRAME];
        let sh2 = receive_plain(&mut r, &mut rx)?;
        let sh3_len = cli.group(&sh2, &mut b3)?;
        send_plain(&mut w, &b3[..sh3_len])?;
        let mut b5 = vec![0u8; record_cipher::MAX_HANDSHAKE_FRAME];
        let sh4 = receive_plain(&mut r, &mut rx)?;
        let sh5_len = cli.public(&sh4, &mut b5)?;
        send_plain(&mut w, &b5[..sh5_len])?;
        let sh6 = receive_plain(&mut r, &mut rx)?;
        let cc = session_cipher(&cli.finish(&sh6)?[..])?;
        let mut s = Self {
            r,
            w,
            cc,
            rx,
            tx,
            peer_mac: [0u8; 6],
            version: 0,
            seq: 0,
        };

        s.seal(&MARKER)?;
        s.seal(&draw.guid)?;
        let mut b_s1 = [0u8; 42];
        let s1_bytes = build_s1(side, &mut b_s1);
        s.seal(s1_bytes)?;
        s.w.flush().map_err(|_| HandshakeError::MalformedService)?;
        let s2 = parse_s2(&s.open_record()?)?;
        s.peer_mac = s2.mac;
        s.version = s2.version.min(SERVICE_VERSION);
        let mut b_s3 = [0u8; 28];
        let s3_bytes = build_s3(s.version, &mut b_s3);
        s.seal(s3_bytes)?;
        s.w.flush().map_err(|_| HandshakeError::MalformedService)?;
        Ok(s)
    }

    /// Responder: password SH server that requires its own RID in SH-1; checks marker, GUID and
    /// S1, answers S2 and checks S3.
    pub fn accept(
        mut r: R,
        mut w: W,
        mut rx: Vec<u8>,
        tx: Vec<u8>,
        side: &HandshakeSide,
        draw: &PeerRandomDraw,
    ) -> Result<Self, HandshakeError> {
        if rx.len() < MAX_RECORD_LEN || tx.len() < MAX_RECORD_LEN {
            return Err(HandshakeError::BufferTooSmall);
        }
        if !is_unicast_mac(side.mac) {
            return Err(HandshakeError::InvalidMac);
        }
        if side.secret.len() < 6 {
            return Err(HandshakeError::InvalidMac);
        }
        let mut srv = ShServer::new(&draw.sh_secret)?;
        let id = srv
            .hello(&receive_plain(&mut r, &mut rx)?)
            .map_err(|_| HandshakeError::WrongIdentity)?;
        if id != side.own_rid {
            return Err(HandshakeError::WrongIdentity);
        }
        let mut b2 = vec![0u8; record_cipher::MAX_HANDSHAKE_FRAME];
        let sh2_len = srv.offer_password(side.secret.expose(), &draw.salt, &mut b2)?;
        send_plain(&mut w, &b2[..sh2_len])?;
        let mut b4 = vec![0u8; record_cipher::MAX_HANDSHAKE_FRAME];
        let sh3 = receive_plain(&mut r, &mut rx)?;
        let sh4_len = srv.public(&sh3, &mut b4)?;
        send_plain(&mut w, &b4[..sh4_len])?;
        let mut b6 = vec![0u8; record_cipher::MAX_HANDSHAKE_FRAME];
        let sh5 = receive_plain(&mut r, &mut rx)?;
        let (sh6, key) = srv.finish(&sh5, &mut b6)?;
        send_plain(&mut w, &sh6)?;

        let cc = session_cipher(&key[..])?;
        let mut s = Self {
            r,
            w,
            cc,
            rx,
            tx,
            peer_mac: [0u8; 6],
            version: 0,
            seq: 0,
        };

        if s.open_record()? != MARKER {
            return Err(HandshakeError::WrongMarker);
        }
        let guid = s.open_record()?;
        if guid.len() != GUID_LEN {
            return Err(HandshakeError::WrongGuid);
        }
        let s1 = parse_s1(&s.open_record()?)?;
        if s1.rid != side.peer_rid {
            return Err(HandshakeError::WrongRid);
        }
        s.peer_mac = s1.mac;
        s.version = s1.version.min(SERVICE_VERSION);
        let mut b_s2 = [0u8; 42];
        let s2_bytes = build_s2(s.version, side.mac, &mut b_s2);
        s.seal(s2_bytes)?;
        s.w.flush().map_err(|_| HandshakeError::MalformedService)?;
        let s3 = parse_s3(&s.open_record()?)?;
        if s3.status != 0 || s3.version != s.version {
            return Err(HandshakeError::WrongConfirmation);
        }
        Ok(s)
    }

    fn seal(&mut self, plain: &[u8]) -> Result<(), HandshakeError> {
        seal_record(&self.cc, &mut self.tx, &mut self.w, plain)
    }

    fn open_record(&mut self) -> Result<Vec<u8>, HandshakeError> {
        open_record_from(&self.cc, &mut self.rx, &mut self.r)
    }

    pub fn send_frame(&mut self, frame: &[u8]) -> Result<(), SendError> {
        self.send_frames(&[frame])
    }

    pub fn send_frames(&mut self, frames: &[&[u8]]) -> Result<(), SendError> {
        send_frames_to(&self.cc, &mut self.tx, &mut self.w, frames)
    }

    pub fn request_keepalive(&mut self) -> Result<u32, SendError> {
        self.seq = self.next_sequence();
        self.send_keepalive(3, self.seq)?;
        Ok(self.seq)
    }

    pub fn next_sequence(&self) -> u32 {
        if self.seq == u32::MAX {
            1
        } else {
            self.seq + 1
        }
    }

    pub fn reply_keepalive(&mut self, seq: u32) -> Result<(), SendError> {
        self.send_keepalive(7, seq)
    }

    fn send_keepalive(&mut self, kind: u16, seq: u32) -> Result<(), SendError> {
        let mut p = [0u8; 6];
        p[0..2].copy_from_slice(&kind.to_be_bytes());
        p[2..6].copy_from_slice(&seq.to_be_bytes());
        self.seal(&p).map_err(|_| SendError::ChannelEnded)?;
        end_on_error(&self.cc, self.w.flush()).map_err(|_| SendError::ChannelEnded)
    }

    pub fn receive(&mut self) -> Result<Option<PeerMessage>, DataError> {
        receive_from(&self.cc, &mut self.rx, &mut self.r)
    }

    pub fn split(self) -> (WriteHalf<W>, ReadHalf<R>) {
        let Self {
            r,
            w,
            cc,
            rx,
            tx,
            peer_mac,
            version,
            ..
        } = self;
        (
            WriteHalf {
                cc: cc.clone(),
                w,
                tx,
                seq: 0,
            },
            ReadHalf {
                cc,
                r,
                rx,
                peer_mac,
                version,
            },
        )
    }
}

/// The record key is the first 32 bytes of the SRP session key.
fn session_cipher(key: &[u8]) -> Result<Arc<Mutex<ChannelCipher>>, HandshakeError> {
    let k0 = key.first_chunk().ok_or(record_cipher::Error::BadLength)?;
    Ok(Arc::new(Mutex::new(ChannelCipher::new(k0))))
}

fn lock_cipher(cc: &Mutex<ChannelCipher>) -> MutexGuard<'_, ChannelCipher> {
    match cc.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    }
}

/// Ends the channel in both directions when `result` is an error: after a record that was
/// written or read only in part, no later record can be trusted.
fn end_on_error<T, E>(cc: &Mutex<ChannelCipher>, result: Result<T, E>) -> Result<T, E> {
    if result.is_err() {
        lock_cipher(cc).end();
    }
    result
}

/// Seals the first `len` bytes of `tx` and writes `u32be(sealed_len) ‖ sealed`. The record
/// reaches the wire only after sealing.
///
/// The cipher lock is held only around the cipher, never around I/O: the read half blocks in
/// `read_exact`, and holding the lock there would deadlock the write half silently.
fn write_sealed<W: std::io::Write>(
    cc: &Mutex<ChannelCipher>,
    tx: &mut [u8],
    w: &mut W,
    len: usize,
) -> Result<(), HandshakeError> {
    let sealed = lock_cipher(cc).seal_in_place(tx, len)?;
    end_on_error(
        cc,
        write_all_with_retry(w, &(sealed.len() as u32).to_be_bytes())
            .and_then(|()| write_all_with_retry(w, sealed)),
    )
}

fn seal_record<W: std::io::Write>(
    cc: &Mutex<ChannelCipher>,
    tx: &mut [u8],
    w: &mut W,
    plain: &[u8],
) -> Result<(), HandshakeError> {
    if plain.is_empty() || record_cipher::sealed_len(plain.len()) > tx.len() {
        return Err(HandshakeError::MalformedService);
    }
    tx[..plain.len()].copy_from_slice(plain);
    write_sealed(cc, tx, w, plain.len())
}

fn open_record_from<R: std::io::Read>(
    cc: &Mutex<ChannelCipher>,
    rx: &mut [u8],
    r: &mut R,
) -> Result<Vec<u8>, HandshakeError> {
    let max = MAX_RECORD_LEN.min(rx.len());
    let mut len_buf = [0u8; 4];
    read_exact_with_retry(r, &mut len_buf).map_err(|_| HandshakeError::MalformedService)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max {
        return Err(HandshakeError::MalformedService);
    }
    let mut body = vec![0u8; len];
    read_exact_with_retry(r, &mut body).map_err(|_| HandshakeError::MalformedService)?;
    let len = lock_cipher(cc).open(&mut body)?.len();
    body.truncate(len);
    Ok(body)
}

fn send_frames_to<W: std::io::Write>(
    cc: &Mutex<ChannelCipher>,
    tx: &mut [u8],
    w: &mut W,
    frames: &[&[u8]],
) -> Result<(), SendError> {
    if frames.is_empty() {
        return Err(SendError::InvalidFrame);
    }
    let mut len: usize = 2;
    for frame in frames {
        if frame.len() < MIN_FRAME_LEN || frame.len() > MAX_PEER_FRAME_LEN {
            return Err(SendError::InvalidFrame);
        }
        len += 8 + frame.len();
    }
    if len > MAX_PLAINTEXT || record_cipher::sealed_len(len) > tx.len() {
        return Err(SendError::InvalidFrame);
    }
    let p = &mut tx[..len];
    p[0..2].copy_from_slice(&0u16.to_be_bytes());
    let mut i = 2;
    for frame in frames {
        write_frame_entry(p, i, frame);
        i += 8 + frame.len();
    }
    write_sealed(cc, tx, w, len).map_err(|_| SendError::ChannelEnded)?;
    end_on_error(cc, w.flush()).map_err(|_| SendError::ChannelEnded)
}

/// `Ok(None)`: the peer closed the transport between two records.
fn receive_from<R: std::io::Read>(
    cc: &Mutex<ChannelCipher>,
    rx: &mut [u8],
    r: &mut R,
) -> Result<Option<PeerMessage>, DataError> {
    let mut len_buf = [0u8; 4];
    match r.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(_) => return Err(DataError::ShortRecord),
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    end_on_error(cc, receive_body(cc, rx.len(), r, len)).map(Some)
}

fn receive_body<R: std::io::Read>(
    cc: &Mutex<ChannelCipher>,
    max: usize,
    r: &mut R,
    len: usize,
) -> Result<PeerMessage, DataError> {
    if len == 0 || len > max {
        return Err(DataError::ShortRecord);
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)
        .map_err(|_| DataError::ShortRecord)?;
    let plain = lock_cipher(cc).open(&mut body)?;
    decode(plain)
}

/// The two halves share the cipher without mixing state: sealing uses only `enc_iv`, opening
/// only `dec_iv`.
pub struct WriteHalf<W: std::io::Write> {
    cc: Arc<Mutex<ChannelCipher>>,
    w: W,
    tx: Vec<u8>,
    seq: u32,
}

impl<W: std::io::Write> WriteHalf<W> {
    pub(crate) fn map_transport<T: std::io::Write>(self, map: impl FnOnce(W) -> T) -> WriteHalf<T> {
        WriteHalf {
            cc: self.cc,
            w: map(self.w),
            tx: self.tx,
            seq: self.seq,
        }
    }

    pub fn send_frame(&mut self, frame: &[u8]) -> Result<(), SendError> {
        self.send_frames(&[frame])
    }

    pub fn send_frames(&mut self, frames: &[&[u8]]) -> Result<(), SendError> {
        send_frames_to(&self.cc, &mut self.tx, &mut self.w, frames)
    }

    pub fn request_keepalive(&mut self) -> Result<u32, SendError> {
        self.seq = self.next_sequence();
        self.send_keepalive(3, self.seq)?;
        Ok(self.seq)
    }

    pub fn next_sequence(&self) -> u32 {
        if self.seq == u32::MAX {
            1
        } else {
            self.seq + 1
        }
    }

    pub fn reply_keepalive(&mut self, seq: u32) -> Result<(), SendError> {
        self.send_keepalive(7, seq)
    }

    fn send_keepalive(&mut self, kind: u16, seq: u32) -> Result<(), SendError> {
        let mut p = [0u8; 6];
        p[0..2].copy_from_slice(&kind.to_be_bytes());
        p[2..6].copy_from_slice(&seq.to_be_bytes());
        seal_record(&self.cc, &mut self.tx, &mut self.w, &p)
            .map_err(|_| SendError::ChannelEnded)?;
        end_on_error(&self.cc, self.w.flush()).map_err(|_| SendError::ChannelEnded)
    }

    pub fn seal(&mut self, plain: &[u8]) -> Result<(), HandshakeError> {
        seal_record(&self.cc, &mut self.tx, &mut self.w, plain)
    }
}

pub struct ReadHalf<R: std::io::Read> {
    cc: Arc<Mutex<ChannelCipher>>,
    r: R,
    rx: Vec<u8>,
    pub peer_mac: Mac,
    pub version: u32,
}

impl<R: std::io::Read> ReadHalf<R> {
    pub fn receive(&mut self) -> Result<Option<PeerMessage>, DataError> {
        receive_from(&self.cc, &mut self.rx, &mut self.r)
    }

    pub fn open_record(&mut self) -> Result<Vec<u8>, HandshakeError> {
        open_record_from(&self.cc, &mut self.rx, &mut self.r)
    }
}

fn write_all_with_retry<W: std::io::Write>(w: &mut W, buf: &[u8]) -> Result<(), HandshakeError> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(RECORD_TIMEOUT_SECS);
    let mut rest = buf;
    while !rest.is_empty() {
        if std::time::Instant::now() >= deadline {
            return Err(HandshakeError::MalformedService);
        }
        match w.write(rest) {
            Ok(0) => return Err(HandshakeError::MalformedService),
            Ok(n) => rest = &rest[n..],
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(HandshakeError::MalformedService),
        }
    }
    Ok(())
}

fn send_plain<W: std::io::Write>(w: &mut W, msg: &[u8]) -> Result<(), HandshakeError> {
    let mut len_buf = [0u8; 4];
    len_buf.copy_from_slice(&(msg.len() as u32).to_be_bytes());
    write_all_with_retry(w, &len_buf)?;
    write_all_with_retry(w, msg)?;
    w.flush().map_err(|_| HandshakeError::MalformedService)?;
    Ok(())
}

fn read_exact_with_retry<R: std::io::Read>(
    r: &mut R,
    buf: &mut [u8],
) -> Result<(), HandshakeError> {
    let mut filled = 0;
    let mut empty_reads = 0;
    while filled < buf.len() {
        match r.read(&mut buf[filled..]) {
            Ok(0) => return Err(HandshakeError::MalformedService),
            Ok(n) => {
                filled += n;
                empty_reads = 0;
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                empty_reads += 1;
                if empty_reads > 20_000 {
                    return Err(HandshakeError::MalformedService);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(HandshakeError::MalformedService),
        }
    }
    Ok(())
}

fn receive_plain<R: std::io::Read>(r: &mut R, rx: &mut [u8]) -> Result<Vec<u8>, HandshakeError> {
    let mut len_buf = [0u8; 4];
    read_exact_with_retry(r, &mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > rx.len() {
        return Err(HandshakeError::MalformedService);
    }
    let mut body = vec![0u8; len];
    read_exact_with_retry(r, &mut body)?;
    Ok(body)
}

fn write_frame_entry(p: &mut [u8], i: usize, frame: &[u8]) {
    p[i..i + 4].copy_from_slice(&0u32.to_le_bytes());
    p[i + 4..i + 8].copy_from_slice(&(frame.len() as u32).to_le_bytes());
    p[i + 8..i + 8 + frame.len()].copy_from_slice(frame);
}

fn build_s1<'a>(side: &'a HandshakeSide, buf: &'a mut [u8]) -> &'a [u8] {
    let mut at = 0;
    // VERSION tag: length=4, tag=0x01000302
    buf[at..at + 4].copy_from_slice(&4u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::VERSION.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&SERVICE_VERSION.to_be_bytes());
    at += 4;
    // Tag MAC: length=6, tag=0x09000304
    buf[at..at + 4].copy_from_slice(&6u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::MAC.to_be_bytes());
    at += 4;
    buf[at..at + 6].copy_from_slice(&side.mac);
    at += 6;
    // Tag RID: length=8, tag=0x020001E1
    buf[at..at + 4].copy_from_slice(&8u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::RID.to_be_bytes());
    at += 4;
    buf[at..at + 8].copy_from_slice(&side.own_rid.to_be_bytes());
    at += 8;
    &buf[..at]
}

fn build_s2(version: u32, mac: Mac, buf: &mut [u8]) -> &[u8] {
    let mut at = 0;
    // Tag STATUS: length=8, tag=0x02000303, value=0
    buf[at..at + 4].copy_from_slice(&8u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::STATUS.to_be_bytes());
    at += 4;
    buf[at..at + 8].copy_from_slice(&0u64.to_be_bytes());
    at += 8;
    // VERSION tag: length=4, tag=0x01000302
    buf[at..at + 4].copy_from_slice(&4u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::VERSION.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&version.to_be_bytes());
    at += 4;
    // Tag MAC: length=6, tag=0x09000304
    buf[at..at + 4].copy_from_slice(&6u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::MAC.to_be_bytes());
    at += 4;
    buf[at..at + 6].copy_from_slice(&mac);
    at += 6;
    &buf[..at]
}

fn build_s3(version: u32, buf: &mut [u8]) -> &[u8] {
    let mut at = 0;
    // Tag STATUS: length=8, tag=0x02000303, value=0
    buf[at..at + 4].copy_from_slice(&8u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::STATUS.to_be_bytes());
    at += 4;
    buf[at..at + 8].copy_from_slice(&0u64.to_be_bytes());
    at += 8;
    // VERSION tag: length=4, tag=0x01000302
    buf[at..at + 4].copy_from_slice(&4u32.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&Tag::VERSION.to_be_bytes());
    at += 4;
    buf[at..at + 4].copy_from_slice(&version.to_be_bytes());
    at += 4;
    &buf[..at]
}

fn check_version_and_mac(version: u32, mac: Mac) -> Result<(), HandshakeError> {
    if version.min(SERVICE_VERSION) < MIN_SERVICE_VERSION {
        return Err(HandshakeError::InvalidVersion);
    }
    if !is_unicast_mac(mac) {
        return Err(HandshakeError::InvalidMac);
    }
    Ok(())
}

fn field<const N: usize>(p: &[u8], at: usize) -> Result<[u8; N], HandshakeError> {
    p.get(at..)
        .and_then(|rest| rest.first_chunk())
        .copied()
        .ok_or(HandshakeError::MalformedService)
}

fn be_u32(p: &[u8], at: usize) -> Result<u32, HandshakeError> {
    field(p, at).map(u32::from_be_bytes)
}

fn parse_s1(p: &[u8]) -> Result<S1, HandshakeError> {
    if p.len() != 42 {
        return Err(HandshakeError::MalformedService);
    }
    let len1 = be_u32(p, 0)?;
    if len1 != 4 {
        return Err(HandshakeError::MalformedService);
    }
    let tag1 = be_u32(p, 4)?;
    if tag1 != Tag::VERSION {
        return Err(HandshakeError::MalformedService);
    }
    let version = be_u32(p, 8)?;
    let len2 = be_u32(p, 12)?;
    if len2 != 6 {
        return Err(HandshakeError::MalformedService);
    }
    let tag2 = be_u32(p, 16)?;
    if tag2 != Tag::MAC {
        return Err(HandshakeError::MalformedService);
    }
    let mac: Mac = field(p, 20)?;
    let len3 = be_u32(p, 26)?;
    if len3 != 8 {
        return Err(HandshakeError::MalformedService);
    }
    let tag3 = be_u32(p, 30)?;
    if tag3 != Tag::RID {
        return Err(HandshakeError::MalformedService);
    }
    let rid = u64::from_be_bytes(field(p, 34)?);
    check_version_and_mac(version, mac)?;
    Ok(S1 { version, mac, rid })
}

fn parse_s2(p: &[u8]) -> Result<S2, HandshakeError> {
    if p.len() != 42 {
        return Err(HandshakeError::MalformedService);
    }
    let len1 = be_u32(p, 0)?;
    if len1 != 8 {
        return Err(HandshakeError::MalformedService);
    }
    let tag1 = be_u32(p, 4)?;
    if tag1 != Tag::STATUS {
        return Err(HandshakeError::MalformedService);
    }
    let status = u64::from_be_bytes(field(p, 8)?);
    if status != 0 {
        return Err(HandshakeError::ServiceRefused);
    }
    let len2 = be_u32(p, 16)?;
    if len2 != 4 {
        return Err(HandshakeError::MalformedService);
    }
    let tag2 = be_u32(p, 20)?;
    if tag2 != Tag::VERSION {
        return Err(HandshakeError::MalformedService);
    }
    let version = be_u32(p, 24)?;
    let len3 = be_u32(p, 28)?;
    if len3 != 6 {
        return Err(HandshakeError::MalformedService);
    }
    let tag3 = be_u32(p, 32)?;
    if tag3 != Tag::MAC {
        return Err(HandshakeError::MalformedService);
    }
    let mac: Mac = field(p, 36)?;
    check_version_and_mac(version, mac)?;
    Ok(S2 { version, mac })
}

fn parse_s3(p: &[u8]) -> Result<S3, HandshakeError> {
    if p.len() != 28 {
        return Err(HandshakeError::MalformedService);
    }
    let len1 = be_u32(p, 0)?;
    if len1 != 8 {
        return Err(HandshakeError::MalformedService);
    }
    let tag1 = be_u32(p, 4)?;
    if tag1 != Tag::STATUS {
        return Err(HandshakeError::MalformedService);
    }
    let status = u64::from_be_bytes(field(p, 8)?);
    let len2 = be_u32(p, 16)?;
    if len2 != 4 {
        return Err(HandshakeError::MalformedService);
    }
    let tag2 = be_u32(p, 20)?;
    if tag2 != Tag::VERSION {
        return Err(HandshakeError::MalformedService);
    }
    let version = be_u32(p, 24)?;
    Ok(S3 { status, version })
}

/// The three service messages without a handshake around them, for the fuzz targets.
#[doc(hidden)]
pub fn parse_service_message(step: u8, p: &[u8]) -> Result<(), HandshakeError> {
    match step {
        1 => parse_s1(p).map(drop),
        2 => parse_s2(p).map(drop),
        3 => parse_s3(p).map(drop),
        _ => Err(HandshakeError::MalformedService),
    }
}

/// The `u16be` kind at the start of every data-phase record (§8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Frames = 0,
    Keepalive = 3,
    KeepaliveReply = 7,
    /// File transfer between two instances of this client; official peers ignore it (§8.1).
    File = 0x4c46,
}

pub const MIN_FRAME_LEN: usize = 14;
pub const MAX_PEER_FRAME_LEN: usize = 65535;
pub const PEER_FRAME_HEADER_LEN: usize = 8;

pub fn decode(p: &[u8]) -> Result<PeerMessage, DataError> {
    let (kind, body) = p.split_first_chunk().ok_or(DataError::ShortRecord)?;
    let kind = u16::from_be_bytes(*kind);
    match kind {
        0 => {
            // The whole record is validated before any frame is delivered.
            if body.is_empty() {
                return Err(DataError::MalformedFrames);
            }
            let mut rest = body;
            let mut frames = Vec::new();
            while !rest.is_empty() {
                let (flags, after) = rest
                    .split_first_chunk::<4>()
                    .ok_or(DataError::MalformedFrames)?;
                let (len, after) = after
                    .split_first_chunk::<4>()
                    .ok_or(DataError::MalformedFrames)?;
                let len = u32::from_le_bytes(*len) as usize;
                if *flags != [0; 4]
                    || !(MIN_FRAME_LEN..=MAX_PEER_FRAME_LEN).contains(&len)
                    || len > after.len()
                {
                    return Err(DataError::MalformedFrames);
                }
                let (frame, after) = after.split_at(len);
                frames.push(frame.to_vec());
                rest = after;
            }
            Ok(PeerMessage::Frames(frames))
        }
        3 | 7 => {
            let seq: [u8; 4] = body.try_into().map_err(|_| DataError::MalformedKeepalive)?;
            let seq = u32::from_be_bytes(seq);
            if kind == 3 {
                Ok(PeerMessage::Keepalive(seq))
            } else {
                Ok(PeerMessage::KeepaliveReply(seq))
            }
        }
        0x4c46 => Ok(PeerMessage::File(body.to_vec())),
        _ => Ok(PeerMessage::Unknown(kind)),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn interrupted_read_preserves_prefix_already_read() {
        let mut steps = [Ok(b'A'), Err(std::io::ErrorKind::Interrupted), Ok(b'B')].into_iter();
        struct StepReader<F>(F);
        impl<F: FnMut(&mut [u8]) -> std::io::Result<usize>> std::io::Read for StepReader<F> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                (self.0)(buf)
            }
        }
        let mut reader = StepReader(|buf: &mut [u8]| {
            buf[0] = steps.next().expect("read step")?;
            Ok(1)
        });
        let mut data = [0; 2];
        super::read_exact_with_retry(&mut reader, &mut data).unwrap();
        assert_eq!(&data, b"AB");
    }

    use super::*;

    #[test]
    fn resumed_write_preserves_bytes_already_sent() {
        struct ResumableWriter(Vec<u8>, usize);
        impl std::io::Write for ResumableWriter {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.1 += 1;
                match self.1 {
                    6 => Err(std::io::ErrorKind::WouldBlock.into()),
                    7 => Err(std::io::ErrorKind::Interrupted.into()),
                    _ => {
                        self.0.push(buf[0]);
                        Ok(1)
                    }
                }
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut output = ResumableWriter(Vec::new(), 0);
        let sender = Mutex::new(ChannelCipher::new(&[7; 32]));
        let receiver = Mutex::new(ChannelCipher::new(&[7; 32]));
        let mut buffer = vec![0; MAX_RECORD_LEN];
        for id in [1, 2] {
            output.1 = 0;
            send_frames_to(&sender, &mut buffer, &mut output, &[&[id; 14]]).unwrap();
        }
        let mut input = output.0.as_slice();
        for id in [1, 2] {
            let message = receive_from(&receiver, &mut buffer, &mut input).unwrap();
            assert!(
                matches!(message, Some(PeerMessage::Frames(frame)) if frame == vec![vec![id; 14]])
            );
        }
        assert!(input.is_empty());
    }

    #[test]
    fn test_mac_for_vip() {
        let mac = mac_for_vip([10, 20, 30, 40]);
        assert_eq!(mac, [0x02, 0x1a, 10, 20, 30, 40]);
        assert!(is_unicast_mac(mac));
        assert!(!is_unicast_mac([0x01, 0x00, 0x00, 0x00, 0x00, 0x00]));
    }

    #[test]
    fn the_first_service_message_has_its_documented_layout() {
        let side = HandshakeSide {
            own_rid: 0x1234567890abcdef,
            peer_rid: 0xfedcba0987654321,
            peer_vip: [10, 20, 30, 40],
            mac: [0x02, 0x1a, 10, 20, 30, 40],
            secret: crate::peer::secret::PeerSecret::new(b"testpassword".to_vec())
                .expect("test secret"),
        };
        let mut buf = [0u8; 42];
        let s1_bytes = build_s1(&side, &mut buf);
        assert_eq!(s1_bytes.len(), 42);
        // VERSION tag: length=4, tag=0x01000302, value=8
        assert_eq!(&s1_bytes[0..4], &4u32.to_be_bytes());
        assert_eq!(&s1_bytes[4..8], &0x01000302u32.to_be_bytes());
        assert_eq!(&s1_bytes[8..12], &8u32.to_be_bytes());
        // MAC tag: length=6, tag=0x09000304
        assert_eq!(&s1_bytes[12..16], &6u32.to_be_bytes());
        assert_eq!(&s1_bytes[16..20], &0x09000304u32.to_be_bytes());
        assert_eq!(&s1_bytes[20..26], &[0x02, 0x1a, 10, 20, 30, 40]);
        // RID tag: length=8, tag=0x020001E1
        assert_eq!(&s1_bytes[26..30], &8u32.to_be_bytes());
        assert_eq!(&s1_bytes[30..34], &0x020001E1u32.to_be_bytes());
        assert_eq!(&s1_bytes[34..42], &0x1234567890abcdefu64.to_be_bytes());
    }

    #[test]
    fn the_first_service_message_is_parsed() {
        let mut buf = [0u8; 42];
        buf[0..4].copy_from_slice(&4u32.to_be_bytes());
        buf[4..8].copy_from_slice(&0x01000302u32.to_be_bytes());
        buf[8..12].copy_from_slice(&8u32.to_be_bytes());
        buf[12..16].copy_from_slice(&6u32.to_be_bytes());
        buf[16..20].copy_from_slice(&0x09000304u32.to_be_bytes());
        buf[20..26].copy_from_slice(&[0x02, 0x1a, 10, 20, 30, 40]);
        buf[26..30].copy_from_slice(&8u32.to_be_bytes());
        buf[30..34].copy_from_slice(&0x020001E1u32.to_be_bytes());
        buf[34..42].copy_from_slice(&0x1234567890abcdefu64.to_be_bytes());

        let s1 = parse_s1(&buf).unwrap();
        assert_eq!(s1.version, 8);
        assert_eq!(s1.mac, [0x02, 0x1a, 10, 20, 30, 40]);
        assert_eq!(s1.rid, 0x1234567890abcdef);
    }

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Reference vectors of the three service messages (§5.4).
    #[test]
    fn service_messages_match_the_reference_vectors() {
        let side = HandshakeSide {
            own_rid: 5000001,
            peer_rid: 5000002,
            peer_vip: [26, 40, 50, 60],
            mac: [0x02, 0x1a, 0x1a, 0x0a, 0x14, 0x1e],
            secret: crate::peer::secret::PeerSecret::new(b"synthetic".to_vec()).unwrap(),
        };
        let peer_mac = [0x02, 0x1a, 0x1a, 0x28, 0x32, 0x3c];
        let s1 = hex(
            "0000000401000302000000080000000609000304021a1a0a141e00000008020001e100000000004c4b41",
        );
        let s2 = hex(
            "000000080200030300000000000000000000000401000302000000080000000609000304021a1a28323c",
        );
        let s3 = hex("00000008020003030000000000000000000000040100030200000008");

        let mut buf = [0u8; 64];
        assert_eq!(build_s1(&side, &mut buf), s1);
        assert_eq!(build_s2(8, peer_mac, &mut buf), s2);
        assert_eq!(build_s3(8, &mut buf), s3);

        let parsed = parse_s1(&s1).unwrap();
        assert_eq!(
            (parsed.version, parsed.mac, parsed.rid),
            (8, side.mac, 5000001)
        );
        let parsed = parse_s2(&s2).unwrap();
        assert_eq!((parsed.version, parsed.mac), (8, peer_mac));
        let parsed = parse_s3(&s3).unwrap();
        assert_eq!((parsed.status, parsed.version), (0, 8));

        for (step, whole) in [(1, &s1), (2, &s2), (3, &s3)] {
            for len in 0..whole.len() {
                assert!(parse_service_message(step, &whole[..len]).is_err());
            }
            let mut longer = whole.clone();
            longer.push(0);
            assert!(parse_service_message(step, &longer).is_err());
            assert!(parse_service_message(step, whole).is_ok());
        }
        assert!(parse_service_message(4, &s3).is_err());
    }

    #[test]
    fn s2_with_a_status_or_a_group_mac_is_refused() {
        let mut buf = [0u8; 64];
        let mut refused = build_s2(8, [0x02, 0x1a, 1, 2, 3, 4], &mut buf).to_vec();
        refused[15] = 1;
        assert!(matches!(
            parse_s2(&refused),
            Err(HandshakeError::ServiceRefused)
        ));
        let group = build_s2(8, [0x03, 0x1a, 1, 2, 3, 4], &mut buf);
        assert!(matches!(parse_s2(group), Err(HandshakeError::InvalidMac)));
    }

    #[test]
    fn malformed_keepalives_are_refused() {
        for record in [
            &[0u8, 3][..],
            &[0, 3, 0, 0, 0],
            &[0, 7, 0, 0, 0, 1, 0],
            &[0],
            &[],
        ] {
            assert!(decode(record).is_err());
        }
        assert!(matches!(
            decode(&[0, 3, 0, 0, 0, 1]),
            Ok(PeerMessage::Keepalive(1))
        ));
        assert!(matches!(
            decode(&[0, 7, 0, 0, 0, 1]),
            Ok(PeerMessage::KeepaliveReply(1))
        ));
    }

    #[test]
    fn test_decode_frames() {
        let mut p = Vec::new();
        p.extend_from_slice(&0u16.to_be_bytes()); // kind=0
                                                  // Frame 1: flags=0, len=14, data="hello\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        p.extend_from_slice(&0u32.to_le_bytes()); // flags
        p.extend_from_slice(&14u32.to_le_bytes()); // len
        p.extend_from_slice(b"hello\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        // Frame 2: flags=0, len=14, data="world\x00\x00\x00\x00\x00\x00\x00\x00\x00"
        p.extend_from_slice(&0u32.to_le_bytes()); // flags
        p.extend_from_slice(&14u32.to_le_bytes()); // len
        p.extend_from_slice(b"world\x00\x00\x00\x00\x00\x00\x00\x00\x00");

        let msg = decode(&p).unwrap();
        match msg {
            PeerMessage::Frames(frame) => {
                assert_eq!(frame.len(), 2);
                assert_eq!(frame[0], b"hello\x00\x00\x00\x00\x00\x00\x00\x00\x00");
                assert_eq!(frame[1], b"world\x00\x00\x00\x00\x00\x00\x00\x00\x00");
            }
            _ => panic!("expected Frames"),
        }
    }

    #[test]
    fn test_frame_entry_little_endian() {
        let mut p = vec![0u8; 2 + 8 + 14];
        p[0..2].copy_from_slice(&0u16.to_be_bytes());
        write_frame_entry(&mut p, 2, b"hello\x00\x00\x00\x00\x00\x00\x00\x00\x00");
        assert_eq!(&p[2..6], &0u32.to_le_bytes());
        assert_eq!(&p[6..10], &14u32.to_le_bytes());
        let msg = decode(&p).unwrap();
        match msg {
            PeerMessage::Frames(frame) => {
                assert_eq!(frame[0], b"hello\x00\x00\x00\x00\x00\x00\x00\x00\x00")
            }
            _ => panic!("expected Frames"),
        }
    }

    #[test]
    fn test_decode_keepalive() {
        let mut p = Vec::new();
        p.extend_from_slice(&3u16.to_be_bytes()); // kind=keepalive
        p.extend_from_slice(&42u32.to_be_bytes()); // seq=42

        let msg = decode(&p).unwrap();
        match msg {
            PeerMessage::Keepalive(seq) => assert_eq!(seq, 42),
            _ => panic!("expected Keepalive"),
        }
    }

    #[test]
    fn test_decode_keepalive_reply() {
        let mut p = Vec::new();
        p.extend_from_slice(&7u16.to_be_bytes()); // kind=reply
        p.extend_from_slice(&100u32.to_be_bytes()); // seq=100

        let msg = decode(&p).unwrap();
        match msg {
            PeerMessage::KeepaliveReply(seq) => assert_eq!(seq, 100),
            _ => panic!("expected KeepaliveReply"),
        }
    }

    #[test]
    fn test_check_version_and_mac() {
        // Valid: version 8, unicast MAC
        assert!(check_version_and_mac(8, [0x02, 0x00, 0x00, 0x00, 0x00, 0x00]).is_ok());
        // Invalid: version 4 < 5
        assert!(check_version_and_mac(4, [0x02, 0x00, 0x00, 0x00, 0x00, 0x00]).is_err());
        // Invalid: multicast MAC
        assert!(check_version_and_mac(8, [0x01, 0x00, 0x00, 0x00, 0x00, 0x00]).is_err());
    }

    #[test]
    fn test_random_draw_generate() {
        let s = PeerRandomDraw::generate().unwrap();
        assert_eq!(s.sh_secret.len(), 64);
        assert_eq!(s.guid.len(), 16);
        assert_eq!(s.salt.len(), 16);
        // GUID version 4 check
        assert_eq!(s.guid[7] & 0xf0, 0x40);
        assert_eq!(s.guid[8] & 0xc0, 0x80);
    }

    #[cfg(unix)]
    #[test]
    fn test_bidirectional_channel_over_socket_pair() {
        use std::os::unix::net::UnixStream;
        use std::thread;

        let (a, b) = UnixStream::pair().unwrap();
        let a_w = a.try_clone().unwrap();
        let b_w = b.try_clone().unwrap();

        let acceptor_side = HandshakeSide {
            own_rid: 5000002,
            peer_rid: 5000001,
            peer_vip: [26, 0, 0, 1],
            mac: mac_for_vip([26, 0, 0, 2]),
            secret: crate::peer::secret::PeerSecret::new(b"new-connection-secret".to_vec())
                .expect("test secret"),
        };
        let opener_side = HandshakeSide {
            own_rid: 5000001,
            peer_rid: 5000002,
            peer_vip: [26, 0, 0, 2],
            mac: mac_for_vip([26, 0, 0, 1]),
            secret: crate::peer::secret::PeerSecret::new(b"new-connection-secret".to_vec())
                .expect("test secret"),
        };

        let responder = thread::spawn(move || {
            let draw = PeerRandomDraw::generate().unwrap();
            let mut channel = PeerChannel::accept(
                b,
                b_w,
                vec![0u8; MAX_RECORD_LEN],
                vec![0u8; MAX_RECORD_LEN],
                &acceptor_side,
                &draw,
            )
            .unwrap();

            match channel.receive().unwrap().unwrap() {
                PeerMessage::Frames(frames) => {
                    assert_eq!(frames, vec![b"frame-from-opener".to_vec()]);
                }
                _ => panic!("expected frames from the opener"),
            }
            let received_seq = match channel.receive().unwrap().unwrap() {
                PeerMessage::Keepalive(seq) => seq,
                _ => panic!("expected a keepalive request from the opener"),
            };
            channel.send_frames(&[b"frame-from-acceptor"]).unwrap();
            channel.reply_keepalive(received_seq).unwrap();
            channel
        });

        let draw = PeerRandomDraw::generate().unwrap();
        let mut channel = PeerChannel::open(
            a,
            a_w,
            vec![0u8; MAX_RECORD_LEN],
            vec![0u8; MAX_RECORD_LEN],
            &opener_side,
            &draw,
        )
        .unwrap();
        assert_eq!(channel.version, SERVICE_VERSION);
        assert_eq!(channel.peer_mac, mac_for_vip([26, 0, 0, 2]));

        channel.send_frames(&[b"frame-from-opener"]).unwrap();
        let seq = channel.request_keepalive().unwrap();
        match channel.receive().unwrap().unwrap() {
            PeerMessage::Frames(frames) => {
                assert_eq!(frames, vec![b"frame-from-acceptor".to_vec()]);
            }
            _ => panic!("expected frames from the acceptor"),
        }
        match channel.receive().unwrap().unwrap() {
            PeerMessage::KeepaliveReply(echoed) => assert_eq!(echoed, seq),
            _ => panic!("expected a keepalive reply"),
        }

        let responder = responder.join().unwrap();
        assert_eq!(responder.version, SERVICE_VERSION);
        assert_eq!(responder.peer_mac, mac_for_vip([26, 0, 0, 1]));
    }

    #[cfg(unix)]
    #[test]
    fn test_accept_keeps_authenticated_unicast_mac_that_differs_from_derived() {
        use std::os::unix::net::UnixStream;
        use std::thread;

        let (a, b) = UnixStream::pair().unwrap();
        let a_w = a.try_clone().unwrap();
        let b_w = b.try_clone().unwrap();

        let acceptor_side = HandshakeSide {
            own_rid: 5000002,
            peer_rid: 5000001,
            peer_vip: [26, 0, 0, 1],
            mac: mac_for_vip([26, 0, 0, 2]),
            secret: crate::peer::secret::PeerSecret::new(b"new-connection-secret".to_vec())
                .expect("test secret"),
        };
        let opener_side = HandshakeSide {
            own_rid: 5000001,
            peer_rid: 5000002,
            peer_vip: [26, 0, 0, 2],
            mac: [0x02, 0x1a, 0xde, 0xad, 0xbe, 0xef],
            secret: crate::peer::secret::PeerSecret::new(b"new-connection-secret".to_vec())
                .expect("test secret"),
        };

        let responder = thread::spawn(move || {
            let draw = PeerRandomDraw::generate().unwrap();
            PeerChannel::accept(
                b,
                b_w,
                vec![0u8; MAX_RECORD_LEN],
                vec![0u8; MAX_RECORD_LEN],
                &acceptor_side,
                &draw,
            )
        });

        let draw = PeerRandomDraw::generate().unwrap();
        let opener = PeerChannel::open(
            a,
            a_w,
            vec![0u8; MAX_RECORD_LEN],
            vec![0u8; MAX_RECORD_LEN],
            &opener_side,
            &draw,
        );

        let opener = opener.unwrap();
        let acceptor = responder.join().unwrap().unwrap();
        assert_ne!(opener_side.mac, mac_for_vip([26, 0, 0, 1]));
        assert_eq!(acceptor.peer_mac, opener_side.mac);
        assert_eq!(opener.peer_mac, mac_for_vip([26, 0, 0, 2]));
    }

    #[test]
    fn test_s1_rejects_multicast_mac() {
        let mut buf = [0u8; 42];
        let side = HandshakeSide {
            own_rid: 5000001,
            peer_rid: 5000002,
            peer_vip: [26, 0, 0, 2],
            mac: [1, 0, 0, 0, 0, 1],
            secret: crate::peer::secret::PeerSecret::new(b"new-connection-secret".to_vec())
                .expect("test secret"),
        };
        assert!(matches!(
            parse_s1(build_s1(&side, &mut buf)),
            Err(HandshakeError::InvalidMac)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn test_accept_rejects_unauthorized_rid() {
        use std::os::unix::net::UnixStream;
        use std::thread;

        let (a, b) = UnixStream::pair().unwrap();
        let a_w = a.try_clone().unwrap();
        let b_w = b.try_clone().unwrap();

        let acceptor_side = HandshakeSide {
            own_rid: 5000002,
            peer_rid: 5000001,
            peer_vip: [26, 0, 0, 1],
            mac: mac_for_vip([26, 0, 0, 2]),
            secret: crate::peer::secret::PeerSecret::new(b"new-connection-secret".to_vec())
                .expect("test secret"),
        };
        let opener_side = HandshakeSide {
            own_rid: 9999999,
            peer_rid: 5000002,
            peer_vip: [26, 0, 0, 1],
            mac: mac_for_vip([26, 0, 0, 1]),
            secret: crate::peer::secret::PeerSecret::new(b"new-connection-secret".to_vec())
                .expect("test secret"),
        };

        let responder = thread::spawn(move || {
            let draw = PeerRandomDraw::generate().unwrap();
            PeerChannel::accept(
                b,
                b_w,
                vec![0u8; MAX_RECORD_LEN],
                vec![0u8; MAX_RECORD_LEN],
                &acceptor_side,
                &draw,
            )
        });

        let draw = PeerRandomDraw::generate().unwrap();
        let opener = PeerChannel::open(
            a,
            a_w,
            vec![0u8; MAX_RECORD_LEN],
            vec![0u8; MAX_RECORD_LEN],
            &opener_side,
            &draw,
        );

        let error = match responder.join().unwrap() {
            Ok(_) => panic!("a foreign rid must be rejected"),
            Err(e) => e,
        };
        assert!(
            matches!(error, HandshakeError::WrongRid),
            "expected WrongRid, got {error:?}"
        );
        let _ = opener;
    }

    /// The error of an acceptor whose opener knows the secret but sends these service records.
    #[cfg(unix)]
    fn refusal_of_service_records(records: [Vec<u8>; 4]) -> HandshakeError {
        use std::os::unix::net::UnixStream;

        const SECRET: &[u8] = b"synthetic-offer-secret";
        let (mut a, b) = UnixStream::pair().unwrap();
        let acceptor = std::thread::spawn(move || {
            let side = HandshakeSide {
                own_rid: 5000002,
                peer_rid: 5000001,
                peer_vip: [26, 0, 0, 1],
                mac: mac_for_vip([26, 0, 0, 2]),
                secret: crate::peer::secret::PeerSecret::new(SECRET.to_vec()).unwrap(),
            };
            let buffer = || vec![0u8; MAX_RECORD_LEN];
            let draw = PeerRandomDraw::generate().unwrap();
            PeerChannel::accept(b.try_clone().unwrap(), b, buffer(), buffer(), &side, &draw)
                .map(drop)
        });

        let mut rx = vec![0u8; MAX_RECORD_LEN];
        let mut out = vec![0u8; MAX_RECORD_LEN];
        let mut client = ShClient::new(5000002, SECRET, &[7u8; 64]).unwrap();
        send_plain(&mut a, client.hello(&mut [0u8; 20])).unwrap();
        let sh2 = receive_plain(&mut a, &mut rx).unwrap();
        let n = client.group(&sh2, &mut out).unwrap();
        send_plain(&mut a, &out[..n]).unwrap();
        let sh4 = receive_plain(&mut a, &mut rx).unwrap();
        let n = client.public(&sh4, &mut out).unwrap();
        send_plain(&mut a, &out[..n]).unwrap();
        let key = client
            .finish(&receive_plain(&mut a, &mut rx).unwrap())
            .unwrap();
        let cc = session_cipher(&key[..]).unwrap();
        for record in &records[..3] {
            // The acceptor may have closed after an earlier record.
            let _ = seal_record(&cc, &mut out, &mut a, record);
        }
        if open_record_from(&cc, &mut rx, &mut a).is_ok() {
            seal_record(&cc, &mut out, &mut a, &records[3]).unwrap();
        }
        acceptor.join().unwrap().expect_err("the peer was accepted")
    }

    #[cfg(unix)]
    #[test]
    fn an_authenticated_opener_must_still_send_the_right_records() {
        let side = HandshakeSide {
            own_rid: 5000001,
            peer_rid: 5000002,
            peer_vip: [26, 0, 0, 2],
            mac: mac_for_vip([26, 0, 0, 1]),
            secret: crate::peer::secret::PeerSecret::new(b"not used here".to_vec()).unwrap(),
        };
        let right = || {
            [
                MARKER.to_vec(),
                vec![9u8; GUID_LEN],
                build_s1(&side, &mut [0u8; 42]).to_vec(),
                build_s3(SERVICE_VERSION, &mut [0u8; 28]).to_vec(),
            ]
        };

        let mut records = right();
        records[0][0] ^= 1;
        let error = refusal_of_service_records(records);
        assert!(matches!(error, HandshakeError::WrongMarker), "{error:?}");

        let mut records = right();
        records[1].pop();
        let error = refusal_of_service_records(records);
        assert!(matches!(error, HandshakeError::WrongGuid), "{error:?}");

        let mut records = right();
        records[3] = build_s3(SERVICE_VERSION - 1, &mut [0u8; 28]).to_vec();
        let error = refusal_of_service_records(records);
        assert!(
            matches!(error, HandshakeError::WrongConfirmation),
            "another version than the agreed one: {error:?}"
        );

        let mut records = right();
        records[3][15] = 1;
        let error = refusal_of_service_records(records);
        assert!(
            matches!(error, HandshakeError::WrongConfirmation),
            "a status: {error:?}"
        );
    }

    /// Test the receive path with a pre-built encrypted record
    #[test]
    fn test_receive_decodes_frames() {
        // Use the test key from A.3 test vectors (32 bytes exactly)
        let key = [
            0xea, 0x6c, 0xf5, 0x83, 0x26, 0xf4, 0x53, 0x5f, 0x91, 0xd8, 0xb5, 0x5e, 0xdc, 0x58,
            0x83, 0xed, 0x48, 0xed, 0xad, 0x64, 0x5d, 0x31, 0xd9, 0xec, 0xbc, 0x40, 0x04, 0x16,
            0xe1, 0x4f, 0x5c, 0x6c,
        ];

        let mut cc = ChannelCipher::new(&key);

        let mut plain = Vec::new();
        plain.extend_from_slice(&0u16.to_be_bytes());
        plain.extend_from_slice(&0u32.to_le_bytes());
        plain.extend_from_slice(&14u32.to_le_bytes());
        plain.extend_from_slice(b"hello\x00\x00\x00\x00\x00\x00\x00\x00\x00");

        let sealed_len = record_cipher::sealed_len(plain.len());
        let mut sealed = vec![0u8; sealed_len];
        sealed[..plain.len()].copy_from_slice(&plain);
        cc.seal_in_place(&mut sealed, plain.len()).unwrap();

        let mut buf = vec![];
        buf.extend_from_slice(&(sealed_len as u32).to_be_bytes());
        buf.extend_from_slice(&sealed);

        let rx = vec![0u8; 65536];
        let tx = vec![0u8; 65536];
        let mut channel = PeerChannel {
            r: std::io::Cursor::new(buf),
            w: std::io::sink(),
            cc: Arc::new(Mutex::new(cc)),
            rx,
            tx,
            peer_mac: [0u8; 6],
            version: 8,
            seq: 0,
        };

        let msg = channel.receive().unwrap().unwrap();
        match msg {
            PeerMessage::Frames(frame) => {
                assert_eq!(frame.len(), 1);
                assert_eq!(frame[0], b"hello\x00\x00\x00\x00\x00\x00\x00\x00\x00");
            }
            _ => panic!("expected Frames"),
        }
    }
}
