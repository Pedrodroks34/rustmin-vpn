use crate::Result;
use std::io::{self, Read, Write};
use std::net::SocketAddr;
use std::net::TcpStream;
use std::time::Duration;
use thiserror::Error;

/// First 4 bytes of the direct-connection preamble (§4.4), confirmed byte for byte against
/// spec 03 vector A.1.
pub const PREAMBLE_SIGNATURE: [u8; 4] = [0x00, 0x14, 0x00, 0x01];

/// signature (4) + rid (8) + cid (8) + sid (4).
pub const PREAMBLE_SIZE: usize = 24;

/// Responder reply: u32be checksum (§4.5).
pub const RESPONSE_SIZE: usize = 4;

/// §4.3.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// §4.3.
pub const CANDIDATE_TIMEOUT: Duration = Duration::from_secs(3);
/// §4.6.
pub const PREAMBLE_TIMEOUT: Duration = Duration::from_secs(3);
/// §4.6.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const CRC_POLYNOMIAL: u32 = 0x04C1_1DB7;

/// `T[v] = (v · x³²) mod P(x)`.
const CRC_TABLE: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut v = 0usize;
    while v < 256 {
        let mut r = (v as u32) << 24;
        let mut i = 0;
        while i < 8 {
            r = if r & 0x8000_0000 != 0 {
                (r << 1) ^ CRC_POLYNOMIAL
            } else {
                r << 1
            };
            i += 1;
        }
        t[v] = r;
        v += 1;
    }
    t
};

/// Checksum of spec 03 §4.5 and spec 04 §6.3: the register starts at 0xFFFFFFFF, each byte
/// enters the low 8 bits after the shift, the top byte indexes the table, and the result is
/// complemented. Confirmed against the spec vectors (`123456789` → 0xb995a485).
pub fn crc32_msb_first(data: &[u8]) -> u32 {
    let mut r: u32 = 0xFFFF_FFFF;
    for &b in data {
        r = ((r << 8) | b as u32) ^ CRC_TABLE[(r >> 24) as usize];
    }
    !r
}

#[derive(Debug, Error)]
pub enum DirectTcpError {
    #[error("direct connection preamble too short: expected {PREAMBLE_SIZE} bytes, received {0}")]
    PreambleTruncated(usize),
    #[error("invalid preamble signature: expected {:02x?}, received {:02x?}", PREAMBLE_SIGNATURE, .0)]
    PreambleBadSignature([u8; 4]),
    #[error("wrong rendezvous checksum: received {:02x?}", .0)]
    WrongChecksum([u8; RESPONSE_SIZE]),
    #[error("the received preamble does not meet the conditions of §4.6")]
    PreambleInvalid,
    #[error("timeout on the direct connection")]
    Timeout,
    #[error("I/O error on the direct connection: {0}")]
    Io(#[from] std::io::Error),
}

impl From<tokio::time::error::Elapsed> for DirectTcpError {
    fn from(_: tokio::time::error::Elapsed) -> Self {
        DirectTcpError::Timeout
    }
}

/// Direct-TCP rendezvous preamble (§4.4): sent in clear, without length prefix, right after
/// connect and before the `u32be ‖ payload` record stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Preamble {
    pub rid: u64,
    /// Broker connection id (≠ 0).
    pub cid: u64,
    /// Initiator SID from its own LoginComplete (≠ 0).
    pub sid: u32,
}

impl Preamble {
    /// §4.4: all integers big-endian.
    pub fn to_bytes(&self) -> [u8; PREAMBLE_SIZE] {
        let mut b = [0u8; PREAMBLE_SIZE];
        b[0..4].copy_from_slice(&PREAMBLE_SIGNATURE);
        b[4..12].copy_from_slice(&self.rid.to_be_bytes());
        b[12..20].copy_from_slice(&self.cid.to_be_bytes());
        b[20..24].copy_from_slice(&self.sid.to_be_bytes());
        b
    }

    /// §4.6: fails unless the signature matches.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PREAMBLE_SIZE {
            return Err(DirectTcpError::PreambleTruncated(bytes.len()).into());
        }
        if bytes[0..4] != PREAMBLE_SIGNATURE {
            return Err(DirectTcpError::PreambleBadSignature([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ])
            .into());
        }
        Ok(Self {
            rid: u64::from_be_bytes(bytes[4..12].try_into().unwrap()),
            cid: u64::from_be_bytes(bytes[12..20].try_into().unwrap()),
            sid: u32::from_be_bytes(bytes[20..24].try_into().unwrap()),
        })
    }
}

/// §4.5: checksum of preamble bytes 4..24, `u32be`.
pub fn preamble_response(p: &[u8; PREAMBLE_SIZE]) -> [u8; RESPONSE_SIZE] {
    crc32_msb_first(&p[4..]).to_be_bytes()
}

/// §4.6: signature; RID is the peer of the CID and ≠ 0; CID is the offer's and ≠ 0; SID ≠ 0
/// (its value is not compared).
pub fn preamble_is_valid(p: &[u8; PREAMBLE_SIZE], peer_rid: u64, cid: u64) -> bool {
    if p[0..4] != PREAMBLE_SIGNATURE {
        return false;
    }
    let rid = u64::from_be_bytes(p[4..12].try_into().unwrap());
    let c = u64::from_be_bytes(p[12..20].try_into().unwrap());
    let sid = u32::from_be_bytes(p[20..24].try_into().unwrap());
    rid != 0 && rid == peer_rid && c != 0 && c == cid && sid != 0
}

/// Ordering groups (§4.3): 0 public IPv4, 1 public IPv6, 2 private IPv4
/// (10/8, 172.16/12, 192.168/16, loopback, 169.254/16), 3 private IPv6 (ULA, loopback, Teredo).
/// IPv4-mapped IPv6 is classified as IPv4 (§4.2).
pub fn candidate_group(ip: std::net::IpAddr) -> u8 {
    let ip = match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => std::net::IpAddr::V6(v6),
        },
        v4 => v4,
    };
    match ip {
        std::net::IpAddr::V4(b) => {
            let o = b.octets();
            let private = o[0] == 10
                || (o[0] == 172 && o[1] & 0xf0 == 16)
                || (o[0] == 192 && o[1] == 168)
                || o[0] == 127
                || (o[0] == 169 && o[1] == 254);
            if private {
                2
            } else {
                0
            }
        }
        std::net::IpAddr::V6(b) => {
            let o = b.octets();
            let private = o[0] & 0xfe == 0xfc
                || b.is_loopback()
                || (o[0] == 0x20 && o[1] == 0x01 && o[2] == 0 && o[3] == 0);
            if private {
                3
            } else {
                1
            }
        }
    }
}

/// §4.2 exception: loopback candidates are used only when the control route is loopback.
pub fn candidate_is_loopback(ip: std::net::IpAddr) -> bool {
    ip.to_canonical().is_loopback()
}

/// §4.2 and §4.3: drops loopback (unless the control route is loopback) and interleaves the
/// groups one by one so a public candidate never waits for a private one. Invalid candidates
/// are already filtered by the control parser.
pub fn order_candidates(
    candidates: &[std::net::SocketAddr],
    loopback_route: bool,
) -> Vec<std::net::SocketAddr> {
    let mut groups: [Vec<std::net::SocketAddr>; 4] =
        [Vec::new(), Vec::new(), Vec::new(), Vec::new()];
    for c in candidates {
        if candidate_is_loopback(c.ip()) && !loopback_route {
            continue;
        }
        let g = candidate_group(c.ip()) as usize;
        if groups[g].len() < crate::protocol::control::MAX_CANDIDATES {
            groups[g].push(*c);
        }
    }
    let mut ordered = Vec::new();
    for i in 0.. {
        let mut any = false;
        for g in groups.iter_mut() {
            if i < g.len() {
                ordered.push(g[i]);
                any = true;
            }
        }
        if !any {
            break;
        }
    }
    ordered
}

/// Blocking dialer (§4.4 and §4.6). Returns the raw socket, which then carries the
/// `u32be ‖ payload` record stream used directly by the peer handshake, without reframing.
pub fn tcp_direct_dial_blocking(
    addr: SocketAddr,
    rid: u64,
    cid: u64,
    sid: u32,
    connect_timeout: Duration,
    preamble_timeout: Duration,
) -> Result<std::net::TcpStream> {
    let mut stream =
        TcpStream::connect_timeout(&addr, connect_timeout).map_err(DirectTcpError::Io)?;
    stream.set_nodelay(true).map_err(DirectTcpError::Io)?;
    stream
        .set_read_timeout(Some(preamble_timeout))
        .map_err(DirectTcpError::Io)?;
    stream
        .set_write_timeout(Some(preamble_timeout))
        .map_err(DirectTcpError::Io)?;

    let preamble = Preamble { rid, cid, sid }.to_bytes();
    stream.write_all(&preamble).map_err(DirectTcpError::Io)?;
    stream.flush().map_err(DirectTcpError::Io)?;

    let mut response = [0u8; RESPONSE_SIZE];
    stream
        .read_exact(&mut response)
        .map_err(DirectTcpError::Io)?;
    if response != preamble_response(&preamble) {
        return Err(DirectTcpError::WrongChecksum(response).into());
    }
    Ok(stream)
}

pub enum PreambleSeen {
    Absent,
    Valid,
    Invalid,
}

pub struct PrefixedReader<R> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R> PrefixedReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            prefix: Vec::new(),
            pos: 0,
            inner,
        }
    }

    pub fn with_prefix(inner: R, prefix: Vec<u8>) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }

    pub fn wrap(inner: R) -> Self {
        Self::new(inner)
    }
}

impl<R: Read> Read for PrefixedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.len());
            buf[..n].copy_from_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

pub fn read_bytes_with_retry<R: Read>(
    r: &mut R,
    buf: &mut [u8],
    deadline: std::time::Instant,
) -> io::Result<usize> {
    let mut filled = 0;
    while filled < buf.len() {
        if std::time::Instant::now() >= deadline {
            break;
        }
        match r.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(filled)
}

pub fn write_all_with_wait<W: Write>(w: &mut W, buf: &[u8]) -> io::Result<()> {
    let mut filled = 0;
    let mut empty_writes = 0u32;
    while filled < buf.len() {
        match w.write(&buf[filled..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "nothing written in the preamble answer",
                ))
            }
            Ok(n) => {
                filled += n;
                empty_writes = 0;
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                empty_writes += 1;
                if empty_writes > 20_000 {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "the preamble answer would not fit in the queue",
                    ));
                }
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub fn accept_optional_preamble<R: Read, W: Write>(
    r: R,
    w: &mut W,
    peer_rid: u64,
    cid: u64,
    timeout: Duration,
) -> Result<(PrefixedReader<R>, PreambleSeen)> {
    let deadline = std::time::Instant::now() + timeout;
    let mut r = r;
    let mut signature = [0u8; 4];
    let received = read_bytes_with_retry(&mut r, &mut signature, deadline)?;
    if received == 0 {
        return Ok((PrefixedReader::new(r), PreambleSeen::Absent));
    }
    if signature[..received] != PREAMBLE_SIGNATURE {
        return Ok((
            PrefixedReader::with_prefix(r, signature[..received].to_vec()),
            PreambleSeen::Absent,
        ));
    }
    let mut buf = [0u8; PREAMBLE_SIZE];
    buf[..4].copy_from_slice(&signature);
    let remaining = read_bytes_with_retry(&mut r, &mut buf[4..], deadline)?;
    if remaining != PREAMBLE_SIZE - 4 {
        return Ok((
            PrefixedReader::with_prefix(r, buf[..4 + remaining].to_vec()),
            PreambleSeen::Absent,
        ));
    }
    if !preamble_is_valid(&buf, peer_rid, cid) {
        return Ok((
            PrefixedReader::with_prefix(r, buf.to_vec()),
            PreambleSeen::Invalid,
        ));
    }
    write_all_with_wait(w, &preamble_response(&buf))?;
    w.flush()?;
    Ok((PrefixedReader::new(r), PreambleSeen::Valid))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_mapped_loopback_is_loopback() {
        for ip in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert!(candidate_is_loopback(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["192.168.0.10", "::ffff:192.168.0.10", "2001:db8::1"] {
            assert!(!candidate_is_loopback(ip.parse().unwrap()), "{ip}");
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn test_preamble_roundtrip() {
        let preamble = Preamble {
            rid: 0x1234567890abcdef,
            cid: 0xfedcba9876543210,
            sid: 0x0a0b0c0d,
        };
        let bytes = preamble.to_bytes();
        assert_eq!(bytes.len(), PREAMBLE_SIZE);
        assert_eq!(&bytes[0..4], &PREAMBLE_SIGNATURE);
        let decoded = Preamble::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, preamble);
    }

    #[test]
    fn the_preamble_matches_the_fixed_vector() {
        let preamble = Preamble {
            rid: 5000001,
            cid: 0x1122334455667788,
            sid: 7,
        };
        let bytes = preamble.to_bytes();
        assert_eq!(
            bytes,
            [
                0x00, 0x14, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x4c, 0x4b, 0x41, 0x11, 0x22,
                0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x00, 0x00, 0x07,
            ]
        );
        let decoded = Preamble::from_bytes(&bytes).unwrap();
        assert_eq!(decoded, preamble);
    }

    #[test]
    fn test_preamble_reference_vector_appendix_c() {
        let preamble = Preamble {
            rid: 0x0000_014a_2b3c_4d5e,
            cid: 0x1122_3344_5566_7788,
            sid: 0xc1d,
        };
        let bytes = preamble.to_bytes();
        let expected: [u8; PREAMBLE_SIZE] = hex(concat!(
            "00140001",
            "0000014a2b3c4d5e",
            "1122334455667788",
            "00000c1d"
        ))[..PREAMBLE_SIZE]
            .try_into()
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn test_crc32_msb_first_reference_vectors() {
        assert_eq!(crc32_msb_first(b""), 0x0000_0000);
        assert_eq!(crc32_msb_first(b"123456789"), 0xb995_a485);
        assert_eq!(crc32_msb_first(&[0x01]), 0xb1f7_404a);
        assert_eq!(crc32_msb_first(&[0xff, 0xff, 0xff, 0xff]), 0xc704_dd7b);
        assert_eq!(crc32_msb_first(&[0u8; 20]), 0xb1d9_abf0);
        assert_eq!(crc32_msb_first(&[0, 0, 0, 0]), 0x38fb_2284);
        assert_eq!(crc32_msb_first(b"a"), 0xb1f7_402a);
    }

    #[test]
    fn test_preamble_response_reference_vectors() {
        let a1 = Preamble {
            rid: 5000001,
            cid: 0x1122334455667788,
            sid: 7,
        }
        .to_bytes();
        assert_eq!(preamble_response(&a1), [0x04, 0xc3, 0x27, 0xa5]);

        let app_c = Preamble {
            rid: 0x0000_014a_2b3c_4d5e,
            cid: 0x1122_3344_5566_7788,
            sid: 0xc1d,
        }
        .to_bytes();
        assert_eq!(preamble_response(&app_c), [0xf9, 0x77, 0x2e, 0x67]);
    }

    #[test]
    fn test_preamble_is_valid_conditions() {
        let rid: u64 = 5000001;
        let cid: u64 = 0x1122334455667788;
        let good = Preamble { rid, cid, sid: 7 }.to_bytes();
        assert!(preamble_is_valid(&good, rid, cid));

        let mut x = good;
        x[1] = 0x15;
        assert!(!preamble_is_valid(&x, rid, cid));
        assert!(!preamble_is_valid(&good, rid + 1, cid));
        assert!(!preamble_is_valid(&good, rid, cid + 1));
        assert!(!preamble_is_valid(
            &Preamble { rid, cid, sid: 0 }.to_bytes(),
            rid,
            cid
        ));
        assert!(!preamble_is_valid(
            &Preamble {
                rid: 0,
                cid,
                sid: 7
            }
            .to_bytes(),
            0,
            cid
        ));
        assert!(!preamble_is_valid(
            &Preamble {
                rid,
                cid: 0,
                sid: 7
            }
            .to_bytes(),
            rid,
            0
        ));
        assert!(preamble_is_valid(
            &Preamble {
                rid,
                cid,
                sid: 0xffffffff
            }
            .to_bytes(),
            rid,
            cid
        ));
    }

    #[test]
    fn partial_signature_adds_no_bytes() {
        struct OneByteThenSilence(bool);
        impl Read for OneByteThenSilence {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if std::mem::replace(&mut self.0, true) {
                    return Err(std::io::ErrorKind::WouldBlock.into());
                }
                buf[0] = PREAMBLE_SIGNATURE[0];
                Ok(1)
            }
        }
        let (mut reader, seen) = accept_optional_preamble(
            OneByteThenSilence(false),
            &mut std::io::sink(),
            7,
            9,
            Duration::from_millis(30),
        )
        .unwrap();
        assert!(matches!(seen, PreambleSeen::Absent));
        let mut buf = [0xffu8; 8];
        assert_eq!(reader.read(&mut buf).unwrap(), 1);
        assert_eq!(buf[0], PREAMBLE_SIGNATURE[0]);
    }

    #[test]
    fn test_preamble_rejects_wrong_signature() {
        let mut bytes = Preamble {
            rid: 1,
            cid: 2,
            sid: 3,
        }
        .to_bytes();
        bytes[0] = 0x00;
        bytes[1] = 0x00;
        assert!(Preamble::from_bytes(&bytes).is_err());
    }

    #[test]
    fn test_preamble_rejects_wrong_length() {
        let bytes = Preamble {
            rid: 1,
            cid: 2,
            sid: 3,
        }
        .to_bytes();
        assert!(Preamble::from_bytes(&bytes[..PREAMBLE_SIZE - 1]).is_err());
        assert!(Preamble::from_bytes(&[]).is_err());
    }

    #[test]
    fn the_dialer_and_the_optional_preamble_agree_over_loopback() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (rid, cid) = (5000001u64, 0x1122334455667788u64);

        let acceptor = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let (mut reader, seen) =
                accept_optional_preamble(stream, &mut writer, rid, cid, PREAMBLE_TIMEOUT).unwrap();
            assert!(matches!(seen, PreambleSeen::Valid));
            let mut record = [0u8; 6];
            reader.read_exact(&mut record).unwrap();
            record
        });

        let mut client =
            tcp_direct_dial_blocking(addr, rid, cid, 7, CONNECT_TIMEOUT, PREAMBLE_TIMEOUT).unwrap();
        let record = b"\x00\x03\x00\x00\x00\x01";
        client.write_all(record).unwrap();
        assert_eq!(acceptor.join().unwrap(), *record);
    }

    struct FakeReader {
        chunks: Vec<Vec<u8>>,
        stalls: Vec<usize>,
        chunk: usize,
        stall: usize,
        remaining: usize,
    }

    impl FakeReader {
        fn new(chunks: Vec<Vec<u8>>, stalls: Vec<usize>) -> Self {
            Self {
                chunks,
                stalls,
                chunk: 0,
                stall: 0,
                remaining: 0,
            }
        }
    }

    impl Read for FakeReader {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let due = self.stalls.get(self.chunk).copied().unwrap_or(0);
            if self.stall < due {
                self.stall += 1;
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "no data"));
            }
            let current = match self.chunks.get(self.chunk) {
                None => return Ok(0),
                Some(p) => p,
            };
            let n = (current.len() - self.remaining).min(buf.len());
            buf[..n].copy_from_slice(&current[self.remaining..self.remaining + n]);
            self.remaining += n;
            if self.remaining == current.len() {
                self.chunk += 1;
                self.remaining = 0;
                self.stall = 0;
            }
            Ok(n)
        }
    }

    fn preamble_of(rid: u64, cid: u64, sid: u32) -> [u8; PREAMBLE_SIZE] {
        Preamble { rid, cid, sid }.to_bytes()
    }

    #[test]
    fn test_optional_preamble_whole_in_one_read() {
        let pre = preamble_of(7, 9, 11);
        let sh = [0x00, 0x00, 0x00, 0x9c, 0xde, 0xad, 0xbe, 0xef];
        let mut stream = pre.to_vec();
        stream.extend_from_slice(&sh);
        let mut w: Vec<u8> = Vec::new();
        let (mut reader, seen) = accept_optional_preamble(
            FakeReader::new(vec![stream], vec![]),
            &mut w,
            7,
            9,
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(seen, PreambleSeen::Valid));
        assert_eq!(w, preamble_response(&pre).to_vec());
        let mut received = [0u8; 8];
        reader
            .read_exact(&mut received)
            .expect("the SH bytes must remain intact");
        assert_eq!(&received, &sh);
    }

    #[test]
    fn test_optional_preamble_byte_by_byte() {
        let pre = preamble_of(7, 9, 11);
        let chunks: Vec<Vec<u8>> = pre.iter().map(|b| vec![*b]).collect();
        let mut w: Vec<u8> = Vec::new();
        let (mut reader, seen) = accept_optional_preamble(
            FakeReader::new(chunks, vec![3, 3, 3, 3]),
            &mut w,
            7,
            9,
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(seen, PreambleSeen::Valid));
        assert_eq!(w, preamble_response(&pre).to_vec());
        let mut n = 0;
        let mut buf = [0u8; 4];
        while let Ok(k) = reader.read(&mut buf) {
            if k == 0 {
                break;
            }
            n += k;
        }
        assert_eq!(n, 0, "the preamble must leave no remainder");
    }

    #[test]
    fn test_optional_preamble_crosses_message_boundaries() {
        let pre = preamble_of(7, 9, 11);
        let sh = [0x00, 0x00, 0x00, 0x9c, 0x11, 0x22, 0x33, 0x44];
        let first = pre[..13].to_vec();
        let mut second = pre[13..].to_vec();
        second.extend_from_slice(&sh[..4]);
        let third = sh[4..].to_vec();
        let mut w: Vec<u8> = Vec::new();
        let (mut reader, seen) = accept_optional_preamble(
            FakeReader::new(vec![first, second, third], vec![2, 2]),
            &mut w,
            7,
            9,
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(seen, PreambleSeen::Valid));
        let mut received = [0u8; 8];
        reader.read_exact(&mut received).expect("SH intact");
        assert_eq!(&received, &sh);
    }

    #[test]
    fn test_optional_preamble_partial_with_delay() {
        let pre = preamble_of(7, 9, 11);
        let mut w: Vec<u8> = Vec::new();
        let (mut reader, seen) = accept_optional_preamble(
            FakeReader::new(vec![pre[..6].to_vec(), pre[6..].to_vec()], vec![4, 1]),
            &mut w,
            7,
            9,
            Duration::from_secs(2),
        )
        .unwrap();
        assert!(matches!(seen, PreambleSeen::Valid));
        assert_eq!(w, preamble_response(&pre).to_vec());
        let mut n = 0;
        let mut buf = [0u8; 4];
        while let Ok(k) = reader.read(&mut buf) {
            if k == 0 {
                break;
            }
            n += k;
        }
        assert_eq!(n, 0);
    }

    #[test]
    fn test_optional_preamble_bad_signature_returns_everything() {
        let sh = [0x00, 0x00, 0x00, 0x9c, 0xaa, 0xbb];
        let mut w: Vec<u8> = Vec::new();
        let (mut reader, seen) = accept_optional_preamble(
            FakeReader::new(vec![sh.to_vec()], vec![2]),
            &mut w,
            7,
            9,
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(seen, PreambleSeen::Absent));
        assert!(w.is_empty(), "nothing is written without a preamble");
        let mut received = vec![0u8; sh.len()];
        reader
            .read_exact(&mut received)
            .expect("nothing may be lost");
        assert_eq!(&received, &sh);
    }

    #[test]
    fn test_optional_preamble_absent_returns_bytes_read() {
        let sh = [0x00, 0x14, 0x00, 0x9c, 0x01, 0x02, 0x03, 0x04];
        let mut w: Vec<u8> = Vec::new();
        let (mut reader, seen) = accept_optional_preamble(
            FakeReader::new(vec![sh.to_vec()], vec![]),
            &mut w,
            7,
            9,
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(seen, PreambleSeen::Absent));
        let mut received = vec![0u8; sh.len()];
        reader
            .read_exact(&mut received)
            .expect("nothing may be lost");
        assert_eq!(&received, &sh);
    }

    #[test]
    fn test_optional_preamble_wrong_rid_gets_no_response() {
        let pre = preamble_of(7, 9, 11);
        let mut w: Vec<u8> = Vec::new();
        let (mut reader, seen) = accept_optional_preamble(
            FakeReader::new(vec![pre.to_vec()], vec![]),
            &mut w,
            8,
            9,
            Duration::from_secs(1),
        )
        .unwrap();
        assert!(matches!(seen, PreambleSeen::Invalid));
        assert!(w.is_empty());
        let mut received = [0u8; PREAMBLE_SIZE];
        reader
            .read_exact(&mut received)
            .expect("the invalid preamble comes back intact");
        assert_eq!(received, pre);
    }

    #[test]
    fn test_optional_preamble_truncated_returns_what_arrived() {
        let pre = preamble_of(7, 9, 11);
        let mut w: Vec<u8> = Vec::new();
        let (mut reader, seen) = accept_optional_preamble(
            FakeReader::new(vec![pre[..17].to_vec()], vec![]),
            &mut w,
            7,
            9,
            Duration::from_millis(50),
        )
        .unwrap();
        assert!(matches!(seen, PreambleSeen::Absent));
        assert!(w.is_empty());
        let mut received = [0u8; 17];
        reader
            .read_exact(&mut received)
            .expect("the truncated bytes come back");
        assert_eq!(&received, &pre[..17]);
    }

    #[test]
    fn test_optional_preamble_empty_does_not_block_sh() {
        let mut w: Vec<u8> = Vec::new();
        let (mut reader, seen) = accept_optional_preamble(
            FakeReader::new(vec![], vec![5]),
            &mut w,
            7,
            9,
            Duration::from_millis(50),
        )
        .unwrap();
        assert!(matches!(seen, PreambleSeen::Absent));
        assert!(w.is_empty());
        assert_eq!(reader.read(&mut [0u8; 4]).unwrap(), 0);
    }

    #[test]
    fn test_optional_preamble_wouldblock_keeps_sh_bytes() {
        let pre = preamble_of(7, 9, 11);
        let sh = [0x00, 0x00, 0x00, 0x9c, 0x77];
        let mut first = pre[..10].to_vec();
        let mut second = pre[10..].to_vec();
        second.extend_from_slice(&sh);
        let mut w: Vec<u8> = Vec::new();
        let (mut reader, seen) = accept_optional_preamble(
            FakeReader::new(vec![first.clone(), second], vec![6, 6, 6, 6]),
            &mut w,
            7,
            9,
            Duration::from_secs(2),
        )
        .unwrap();
        first.clear();
        assert!(matches!(seen, PreambleSeen::Valid));
        let mut received = vec![0u8; sh.len()];
        reader.read_exact(&mut received).expect("SH intact");
        assert_eq!(&received, &sh);
    }

    #[test]
    fn test_prefixed_reader_returns_prefix_before_inner() {
        let inner = b"inner".to_vec();
        let mut reader = PrefixedReader::with_prefix(&inner[..], b"pre".to_vec());
        let mut all = Vec::new();
        let mut buf = [0u8; 2];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => all.extend_from_slice(&buf[..n]),
                Err(_) => break,
            }
        }
        assert_eq!(all, b"preinner".to_vec());
    }
}
