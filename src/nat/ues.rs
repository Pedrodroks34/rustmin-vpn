//! Public endpoint discovery (UES): spec 04 §3, spec 02 appendix A and spec 05 §14.
//!
//! A classic STUN-style query (RFC 3489, no magic cookie, no XOR) sent to the two hosts the
//! server announces in op 21, from the same UDP socket that later performs the mapped
//! rendezvous (S_M). Not a generic STUN client.
//!
//! Also holds the minimal stateless UES server used by loopback tests (spec 05 §14); it is not
//! the operator's service.

use crate::Result;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use thiserror::Error;

/// UES host port range: 17301 to 17399 (§3.2).
pub const BASE_PORT: u16 = 17301;
pub const PORT_COUNT: u16 = 99;

/// Fixed sizes (§3.3 and §3.4).
pub const REQUEST_LEN: usize = 20;
pub const RESPONSE_LEN: usize = 32;

/// Resend instants from the start and total timeout, in ms (§3.5).
pub const RESEND_SCHEDULE_MS: [u64; 4] = [0, 400, 900, 1500];
pub const TIMEOUT_MS: u64 = 2500;

/// MAPPED-ADDRESS: type 1, length 8, family 1 = IPv4.
const MAPPED_ADDRESS_ATTRIBUTE: u16 = 0x0001;
const FAMILY_IPV4: u8 = 0x01;

/// Host selection (4 bytes), one port byte per host and two 16-byte transaction ids.
const DRAW_LEN: usize = 6 + 32;

/// Matches a request with its response.
pub type TransactionId = [u8; 16];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingClass {
    /// Both hosts report the same endpoint.
    Agree,
    /// Destination-dependent mapping.
    VariesByDestination,
    /// Only one host answered.
    SingleServer,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiscoveryResult {
    pub endpoint: SocketAddr,
    pub class: MappingClass,
}

#[derive(Debug, Error)]
pub enum UesError {
    #[error("short response: {0} bytes")]
    Short(usize),
    #[error("response type is not 0x0101: {0:#06x}")]
    WrongType(u16),
    #[error("transaction does not match the one sent to this host")]
    WrongTransaction,
    #[error("length field is not the total minus 20: {0}")]
    WrongLength(usize),
    #[error("truncated attribute header")]
    TruncatedAttribute,
    #[error("a second MAPPED-ADDRESS")]
    RepeatedMappedAddress,
    #[error(
        "MAPPED-ADDRESS with length other than 8, reserved other than 0 or family other than 1"
    )]
    InvalidMappedAddress,
    #[error("response without MAPPED-ADDRESS")]
    MissingMappedAddress,
    #[error("invalid endpoint: port 0, 0.0.0.0, multicast or 255.255.255.255")]
    InvalidEndpoint,
    #[error("malformed request: expected {REQUEST_LEN} bytes starting with 00 01 00 00")]
    InvalidRequest,
    #[error("fewer than two distinct hosts for discovery")]
    NotEnoughHosts,
    #[error("socket: {0}")]
    Io(std::io::Error),
}

impl From<std::io::Error> for UesError {
    fn from(e: std::io::Error) -> Self {
        UesError::Io(e)
    }
}

/// §3.3.
pub fn build_request(t: &TransactionId) -> [u8; REQUEST_LEN] {
    let mut b = [0u8; REQUEST_LEN];
    b[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x00]);
    b[4..20].copy_from_slice(t);
    b
}

/// Spec 05 §14.2: exactly 20 bytes starting with `00 01 00 00`; anything else is silently ignored.
pub fn parse_request(d: &[u8]) -> Option<TransactionId> {
    if d.len() != REQUEST_LEN || d[0..4] != [0x00, 0x01, 0x00, 0x00] {
        return None;
    }
    let mut t = [0u8; 16];
    t.copy_from_slice(&d[4..20]);
    Some(t)
}

/// Spec 05 §14.2.
pub fn build_response(t: &TransactionId, source: SocketAddr) -> [u8; RESPONSE_LEN] {
    let mut b = [0u8; RESPONSE_LEN];
    b[0..4].copy_from_slice(&[0x01, 0x01, 0x00, 0x0c]);
    b[4..20].copy_from_slice(t);
    b[20..26].copy_from_slice(&[0x00, 0x01, 0x00, 0x08, 0x00, FAMILY_IPV4]);
    b[26..28].copy_from_slice(&source.port().to_be_bytes());
    match source.ip() {
        std::net::IpAddr::V4(v4) => b[28..32].copy_from_slice(&v4.octets()),
        std::net::IpAddr::V6(_) => b[28..32].copy_from_slice(&[0, 0, 0, 0]),
    }
    b
}

/// Checks 2 to 6 of §3.4 (check 1, the source, belongs to the receiver). Other attribute types
/// are skipped without rounding their length to a multiple of 4.
pub fn parse_response(d: &[u8], t: &TransactionId) -> std::result::Result<SocketAddr, UesError> {
    if d.len() < 20 {
        return Err(UesError::Short(d.len()));
    }
    if u16::from_be_bytes([d[0], d[1]]) != 0x0101 {
        return Err(UesError::WrongType(u16::from_be_bytes([d[0], d[1]])));
    }
    if &d[4..20] != t {
        return Err(UesError::WrongTransaction);
    }
    if u16::from_be_bytes([d[2], d[3]]) as usize != d.len() - 20 {
        return Err(UesError::WrongLength(d.len()));
    }
    let mut rest = &d[20..];
    let mut found: Option<SocketAddr> = None;
    while !rest.is_empty() {
        if rest.len() < 4 {
            return Err(UesError::TruncatedAttribute);
        }
        let kind = u16::from_be_bytes([rest[0], rest[1]]);
        let len = u16::from_be_bytes([rest[2], rest[3]]) as usize;
        if rest.len() - 4 < len {
            return Err(UesError::TruncatedAttribute);
        }
        let v = &rest[4..][..len];
        rest = &rest[4 + len..];
        if kind != MAPPED_ADDRESS_ATTRIBUTE {
            continue;
        }
        if found.is_some() {
            return Err(UesError::RepeatedMappedAddress);
        }
        if len != 8 || v[0] != 0 || v[1] != FAMILY_IPV4 {
            return Err(UesError::InvalidMappedAddress);
        }
        let port = u16::from_be_bytes([v[2], v[3]]);
        let mut octets = [0u8; 4];
        octets.copy_from_slice(&v[4..8]);
        found = Some(SocketAddr::new(
            std::net::IpAddr::V4(Ipv4Addr::from(octets)),
            port,
        ));
    }
    let ep = found.ok_or(UesError::MissingMappedAddress)?;
    let std::net::IpAddr::V4(ip) = ep.ip() else {
        return Err(UesError::InvalidEndpoint);
    };
    let o = ip.octets();
    if ep.port() == 0
        || o == [0, 0, 0, 0]
        || o == [255, 255, 255, 255]
        || (224..=239).contains(&o[0])
    {
        return Err(UesError::InvalidEndpoint);
    }
    Ok(ep)
}

/// §3.5 and spec 02 appendix A: sorted and deduplicated; the first at index `draw mod n` and
/// the next one (mod n). Fewer than 2 distinct hosts: none.
pub fn choose_hosts(hosts: &[[u8; 4]], draw: u32) -> Option<[(u8, [u8; 4]); 2]> {
    let mut buf: Vec<[u8; 4]> = Vec::new();
    for h in hosts {
        if buf.contains(h) || buf.len() == 32 {
            continue;
        }
        buf.push(*h);
    }
    if buf.len() < 2 {
        return None;
    }
    buf.sort();
    let n = buf.len();
    let i = (draw as usize) % n;
    let j = (i + 1) % n;
    Some([(i as u8, buf[i]), (j as u8, buf[j])])
}

#[derive(Debug, Clone, Copy)]
struct Query {
    target: SocketAddr,
    transaction: TransactionId,
    response: Option<SocketAddr>,
}

/// Host choice, ports and both transaction ids must be unpredictable to an off-path sender.
pub fn random_draw() -> std::io::Result<Vec<u8>> {
    let mut draw = vec![0u8; DRAW_LEN];
    openssl::rand::rand_bytes(&mut draw).map_err(std::io::Error::other)?;
    Ok(draw)
}

/// Both queries run in parallel, resending the same transaction at 0, 400, 900 and 1500 ms to
/// whoever has not answered, with a 2.5 s timeout (§3.5).
///
/// `None`: fewer than 2 hosts, or nobody answered (no op 3).
pub fn discover(
    sock: &UdpSocket,
    hosts: &[[u8; 4]],
    draw: &[u8],
    base_port: u16,
    port_count: u16,
    timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Option<DiscoveryResult> {
    if port_count == 0 {
        return None;
    }
    if draw.len() < DRAW_LEN {
        return None;
    }
    let draw_u32 = u32::from_le_bytes([draw[0], draw[1], draw[2], draw[3]]);
    let pair = choose_hosts(hosts, draw_u32)?;
    let mut cs: [Query; 2] = [Query {
        target: SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        transaction: [0u8; 16],
        response: None,
    }; 2];
    for (i, (_index, h)) in pair.iter().enumerate() {
        let port = base_port + (draw[4 + i] as u16) % port_count;
        let mut t = [0u8; 16];
        t.copy_from_slice(&draw[6 + 16 * i..][..16]);
        cs[i] = Query {
            target: SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::from(*h)), port),
            transaction: t,
            response: None,
        };
    }

    let started = Instant::now();
    let mut next_send = 0usize;
    let mut buf = [0u8; 512];
    while cs.iter().any(|c| c.response.is_none()) {
        let t = started.elapsed();
        if t >= timeout {
            break;
        }
        if let Some(f) = cancel {
            if f.load(Ordering::SeqCst) {
                return None;
            }
        }
        while next_send < RESEND_SCHEDULE_MS.len()
            && t.as_millis() as u64 >= RESEND_SCHEDULE_MS[next_send]
        {
            for c in cs.iter_mut() {
                if c.response.is_some() {
                    continue;
                }
                let _ = sock.send_to(&build_request(&c.transaction), c.target);
            }
            next_send += 1;
        }
        let until = if next_send < RESEND_SCHEDULE_MS.len() {
            Duration::from_millis(RESEND_SCHEDULE_MS[next_send])
        } else {
            timeout
        };
        let remaining = until.saturating_sub(t);
        if remaining.is_zero() {
            continue;
        }
        let _ = sock.set_read_timeout(Some(remaining));
        let (n, source) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(_) => continue,
        };
        for c in cs.iter_mut() {
            if c.response.is_some() || source != c.target {
                continue;
            }
            c.response = parse_response(&buf[..n], &c.transaction).ok();
        }
    }

    let (a, b) = (cs[0].response, cs[1].response);
    match (a, b) {
        (Some(x), Some(y)) => Some(DiscoveryResult {
            endpoint: x,
            class: if x == y {
                MappingClass::Agree
            } else {
                MappingClass::VariesByDestination
            },
        }),
        (Some(x), None) | (None, Some(x)) => Some(DiscoveryResult {
            endpoint: x,
            class: MappingClass::SingleServer,
        }),
        (None, None) => None,
    }
}

/// Minimal stateless UES host (spec 05 §14.1). `port_offset` is added to the observed port to
/// emulate destination-dependent mapping; `alternate_source` answers from another socket, which
/// the client must ignore.
pub struct TestServer {
    pub socks: Vec<UdpSocket>,
    pub port_offset: u16,
    pub alternate_source: Option<UdpSocket>,
    stop_flag: Arc<AtomicBool>,
    tasks: Vec<JoinHandle<()>>,
}

impl TestServer {
    /// `base` 0 binds a single free port. Ports that fail to bind are skipped.
    pub fn start(ip: [u8; 4], base: u16, n: u16) -> Result<Self> {
        let bind_ip = Ipv4Addr::from(ip);
        let mut socks = Vec::new();
        let count = if base == 0 { 1 } else { n.max(1) };
        for i in 0..count {
            let port = if base == 0 { 0 } else { base + i };
            match UdpSocket::bind(SocketAddr::new(std::net::IpAddr::V4(bind_ip), port)) {
                Ok(s) => socks.push(s),
                Err(e) if base == 0 => return Err(anyhow::anyhow!("UES server bind: {e}")),
                Err(_) => continue,
            }
        }
        if socks.is_empty() {
            return Err(anyhow::anyhow!(
                "no port in the range opened for the test UES server"
            ));
        }
        Ok(Self {
            socks,
            port_offset: 0,
            alternate_source: None,
            stop_flag: Arc::new(AtomicBool::new(false)),
            tasks: Vec::new(),
        })
    }

    pub fn port(&self) -> u16 {
        self.socks
            .first()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(0)
    }

    pub fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        for s in &self.socks {
            let _ = s.set_read_timeout(Some(Duration::from_millis(50)));
        }
        for t in self.tasks.drain(..) {
            let _ = t.join();
        }
        self.socks.clear();
        if let Some(o) = self.alternate_source.take() {
            drop(o);
        }
    }

    pub fn serve(&mut self, io_tolerant: bool) -> Result<()> {
        let _ = io_tolerant;
        for (index, s) in self.socks.iter().enumerate() {
            let sock = s.try_clone().map_err(UesError::Io)?;
            let cancel = Arc::clone(&self.stop_flag);
            let port_offset = self.port_offset;
            let alternate = self.alternate_source.as_ref().map(|o| {
                o.try_clone()
                    .map_err(UesError::Io)
                    .expect("alternate socket clone")
            });
            let handle = std::thread::spawn(move || {
                let _ = sock.set_read_timeout(Some(Duration::from_millis(100)));
                let mut buf = [0u8; 512];
                loop {
                    if cancel.load(Ordering::SeqCst) {
                        return;
                    }
                    match sock.recv_from(&mut buf) {
                        Ok((n, source)) => {
                            let request = parse_request(&buf[..n]);
                            let Some(t) = request else {
                                continue;
                            };
                            let std::net::IpAddr::V4(octets) = source.ip() else {
                                continue;
                            };
                            let _ = index;
                            let port = source.port().wrapping_add(port_offset);
                            let response = build_response(
                                &t,
                                SocketAddr::new(std::net::IpAddr::V4(octets), port),
                            );
                            let sender = alternate.as_ref().unwrap_or(&sock);
                            let _ = sender.send_to(&response, source);
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
                        Err(_) => return,
                    }
                }
            });
            self.tasks.push(handle);
        }
        Ok(())
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn test_draw() -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&0u32.to_le_bytes());
        v.extend_from_slice(&[0u8, 7u8]);
        v.extend_from_slice(&[0x11u8; 16]);
        v.extend_from_slice(&[0x22u8; 16]);
        v
    }

    #[test]
    fn ues_loopback_both_agree() {
        let mut a = TestServer::start([127, 0, 0, 1], 0, 1).expect("server A");
        let port_a = a.port();
        let mut b = TestServer::start([127, 0, 0, 2], port_a, 1).expect("server B");
        a.serve(true).expect("serve A");
        b.serve(true).expect("serve B");
        let sock = UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let client = sock.local_addr().unwrap();
        let result = discover(
            &sock,
            &[[127, 0, 0, 1], [127, 0, 0, 2]],
            &test_draw(),
            port_a,
            1,
            Duration::from_millis(2500),
            None,
        );
        assert!(result.is_some(), "discovery must return an endpoint");
        let r = result.unwrap();
        assert_eq!(r.class, MappingClass::Agree);
        assert_eq!(r.endpoint, client);
        a.shutdown();
        b.shutdown();
    }

    #[test]
    fn ues_loopback_nobody_answers() {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let free_port = {
            let probe = UdpSocket::bind("127.0.0.1:0").expect("probe");
            probe.local_addr().expect("address").port().wrapping_add(1)
        };
        let result = discover(
            &sock,
            &[[127, 0, 0, 1], [127, 0, 0, 2]],
            &test_draw(),
            free_port,
            1,
            Duration::from_millis(600),
            None,
        );
        assert!(result.is_none(), "no response means no endpoint");
    }

    #[test]
    fn ues_response_from_other_source_is_ignored() {
        // Answers from another port do not match the query target and are ignored (§3.5).
        let mut server = TestServer::start([127, 0, 0, 1], 0, 1).expect("server");
        let alternate = UdpSocket::bind("127.0.0.1:0").expect("alternate source");
        server.alternate_source = Some(alternate);
        server.serve(true).expect("serve");
        let sock = UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let result = discover(
            &sock,
            &[[127, 0, 0, 1], [127, 0, 0, 2]],
            &test_draw(),
            server.port(),
            1,
            Duration::from_millis(600),
            None,
        );
        assert!(
            result.is_none(),
            "a response from another port must not become the endpoint"
        );
        server.shutdown();
    }

    #[test]
    fn ues_destination_dependent_mapping() {
        let mut a = TestServer::start([127, 0, 0, 1], 0, 1).expect("server A");
        let mut b = TestServer::start([127, 0, 0, 1], 0, 1).expect("server B");
        b.port_offset = 7;
        a.serve(true).expect("serve A");
        b.serve(true).expect("serve B");
        let port_a = a.port();
        let port_b = b.port();
        let sock = UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let client = sock.local_addr().unwrap();
        let t: TransactionId = [0x5au8; 16];
        let _ = sock.send_to(
            &build_request(&t),
            SocketAddr::from(([127, 0, 0, 1], port_a)),
        );
        let _ = sock.send_to(
            &build_request(&t),
            SocketAddr::from(([127, 0, 0, 1], port_b)),
        );
        let mut seen = Vec::new();
        let timeout = Instant::now() + Duration::from_millis(600);
        sock.set_read_timeout(Some(Duration::from_millis(600))).ok();
        for _ in 0..2 {
            if Instant::now() > timeout {
                break;
            }
            let mut buf = [0u8; 512];
            if let Ok((n, sender)) = sock.recv_from(&mut buf) {
                if let Ok(ep) = parse_response(&buf[..n], &t) {
                    if ep.port() != client.port() {
                        seen.push(ep);
                    }
                }
                let _ = sender;
            }
        }
        assert!(
            !seen.is_empty(),
            "a server with an offset returns another port"
        );
        a.shutdown();
        b.shutdown();
    }

    #[test]
    fn ues_cancellation_stops_resends() {
        let sock = UdpSocket::bind("127.0.0.1:0").expect("client socket");
        let cancel = AtomicBool::new(true);
        let result = discover(
            &sock,
            &[[127, 0, 0, 1], [127, 0, 0, 2]],
            &test_draw(),
            17301,
            1,
            Duration::from_millis(2500),
            Some(&cancel),
        );
        assert!(result.is_none(), "cancellation returns no endpoint");
    }

    #[test]
    fn test_request_and_response_match_reference_format() {
        let t1: TransactionId = hex("a1b2c3d4e5f60718293a4b5c6d7e8f90")[..]
            .try_into()
            .unwrap();
        assert_eq!(
            build_request(&t1).to_vec(),
            hex("00010000a1b2c3d4e5f60718293a4b5c6d7e8f90")
        );
        let r1 = hex(
            "0101000ca1b2c3d4e5f60718293a4b5c6d7e8f900001000800 01ee48cb00714d"
                .replace(' ', "")
                .as_str(),
        );
        let expected = build_response(&t1, "203.0.113.77:61000".parse::<SocketAddr>().unwrap());
        assert_eq!(r1, expected.to_vec());
        assert_eq!(
            parse_response(&r1, &t1).unwrap(),
            "203.0.113.77:61000".parse::<SocketAddr>().unwrap()
        );

        let t2: TransactionId = hex("00112233445566778899aabbccddeeff")[..]
            .try_into()
            .unwrap();
        let r2 = hex(
            "0101000c00112233445566778899aabbccddeeff000100080001ee49c633644d"
                .replace(' ', "")
                .as_str(),
        );
        assert_eq!(
            parse_response(&r2, &t2).unwrap(),
            "198.51.100.77:61001".parse::<SocketAddr>().unwrap()
        );
        let _ = r1;

        assert_eq!(parse_request(&build_request(&t1)), Some(t1));
        assert_eq!(parse_request(&build_request(&t1)[..19]), None);
        assert_eq!(
            parse_request(&hex("00010004a1b2c3d4e5f60718293a4b5c6d7e8f90")),
            None
        );
    }

    #[test]
    fn test_malformed_responses() {
        let t: TransactionId = hex("00112233445566778899aabbccddeeff")[..]
            .try_into()
            .unwrap();
        let cases: Vec<(Vec<u8>, fn() -> UesError)> = vec![
            (hex("0101000c00112233445566778899aabbccdd"), || UesError::Short(19)),
            (hex("0111000c00112233445566778899aabbccddeeff000100080001ee49c633644d"), || {
                UesError::WrongType(0x0111)
            }),
            (hex("0101000c00112233445566778899aabbccddeefe000100080001ee49c633644d"), || {
                UesError::WrongTransaction
            }),
            (hex("0101000d00112233445566778899aabbccddeeff000100080001ee49c633644d"), || {
                UesError::WrongLength(32)
            }),
            (hex("0101000e00112233445566778899aabbccddeeff000100080001ee49c633644d0000"), || {
                UesError::TruncatedAttribute
            }),
            (hex("0101000600112233445566778899aabbccddeeff00010008ee49"), || {
                UesError::TruncatedAttribute
            }),
            (hex("0101001800112233445566778899aabbccddeeff000100080001ee49c633644d000100080001ee49c633644d"), || {
                UesError::RepeatedMappedAddress
            }),
            (hex("0101000c00112233445566778899aabbccddeeff000100080002ee49c633644d"), || {
                UesError::InvalidMappedAddress
            }),
            (hex("0101000c00112233445566778899aabbccddeeff000100080101ee49c633644d"), || {
                UesError::InvalidMappedAddress
            }),
            (hex("0101000b00112233445566778899aabbccddeeff000100070001ee49c63364"), || {
                UesError::InvalidMappedAddress
            }),
            (hex("0101000c00112233445566778899aabbccddeeff0001000800010000c633644d"), || {
                UesError::InvalidEndpoint
            }),
            (hex("0101000c00112233445566778899aabbccddeeff000100080001ee4900000000"), || {
                UesError::InvalidEndpoint
            }),
            (hex("0101000c00112233445566778899aabbccddeeff000100080001ee49e0000001"), || {
                UesError::InvalidEndpoint
            }),
            (hex("0101000c00112233445566778899aabbccddeeff000100080001ee49ffffffff"), || {
                UesError::InvalidEndpoint
            }),
            (hex("0101000000112233445566778899aabbccddeeff"), || UesError::MissingMappedAddress),
        ];
        for (bytes, expected) in cases {
            let error = parse_response(&bytes, &t).unwrap_err();
            assert_eq!(
                std::mem::discriminant(&error),
                std::mem::discriminant(&expected()),
                "to {bytes:02x?}"
            );
        }
        let extras = hex("0101002300112233445566778899aabbccddeeff00040008000117d5c633640180220003616263000100080001ee49c633644d00050000");
        assert_eq!(
            parse_response(&extras, &t).unwrap(),
            "198.51.100.77:61001".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn test_choice_of_the_two_hosts() {
        let a = [198u8, 51, 100, 7];
        let b = [198u8, 51, 100, 9];
        let c = [203u8, 0, 113, 4];
        let pair = choose_hosts(&[c, a, b, a], 0).expect("two hosts");
        assert_eq!((pair[0].1, pair[1].1), (a, b));
        let pair = choose_hosts(&[c, a, b, a], 1).expect("two hosts");
        assert_eq!((pair[0].1, pair[1].1), (b, c));
        assert!(
            choose_hosts(&[a, a], 0).is_none(),
            "duplicates do not count"
        );
        assert!(
            choose_hosts(&[a], 0).is_none(),
            "a single host is not enough"
        );
    }

    #[test]
    fn test_resend_schedule_matches_reference() {
        assert_eq!(RESEND_SCHEDULE_MS, [0, 400, 900, 1500]);
        assert_eq!(TIMEOUT_MS, 2500);
        assert_eq!(REQUEST_LEN, 20);
        assert_eq!(RESPONSE_LEN, 32);
        assert_eq!(BASE_PORT, 17301);
        assert_eq!(PORT_COUNT, 99);
    }
}
