use crate::transport::{ChannelConfig, EnetChannel};
use crate::Result;
use openssl::rand::rand_bytes;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;
use thiserror::Error;

/// Maximum announced candidates per attempt (§5.5).
pub const MAX_ADMITTED_CANDIDATES: usize = 32;
/// Maximum learned ports per candidate IP (§5.5).
pub const MAX_LEARNED_PORTS: usize = 8;

/// UDP punch datagram size (§5.1), confirmed byte for byte against spec 04 §5.
pub const PUNCH_SIZE: usize = 7;

/// Punch markers (§5.1).
pub const PUNCH_PROBE: u8 = b'P';
pub const PUNCH_ACK: u8 = b'A';
pub const PUNCH_CHOSEN: u8 = b'C';

/// §4.3.
pub const CANDIDATE_TIMEOUT: Duration = Duration::from_secs(3);
/// §5.4.
pub const RENDEZVOUS_TIMEOUT: Duration = Duration::from_secs(14);
/// §4.6.
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PunchRole {
    /// Sends P, answers A to each P, takes the source of C and sends CONNECT.
    Initiator,
    /// Sends P, answers C to the first admitted P/A and takes that source.
    Acceptor,
}

/// Lasts until the peer channel is ready (§5.4 and §6.12).
pub const RENDEZVOUS_WINDOW: Duration = Duration::from_secs(14);
/// P rounds: every 100 ms for the first 2 s, then every 250 ms (§5.4).
pub const INITIAL_INTERVAL_MS: u64 = 100;
pub const ROUND_INTERVAL_MS: u64 = 250;
pub const INITIAL_PHASE_MS: u64 = 2000;

/// Acceptor nonce (§4.5): 16 random bits; 0 becomes 1.
pub fn random_nonce() -> Result<u16> {
    let mut b = [0u8; 2];
    rand_bytes(&mut b).map_err(|e| DirectUdpError::Io(e.to_string()))?;
    let n = u16::from_le_bytes(b);
    Ok(if n == 0 { 1 } else { n })
}

/// Never a candidate (spec 04 §4.1 and §4.6): unspecified, multicast, 255.255.255.255,
/// 0.0.0.0/8 and IPv6 link-local.
pub fn is_forbidden(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 0 || (o[0] >= 224 && o[0] <= 239) || o == [255, 255, 255, 255]
        }
        IpAddr::V6(v6) => {
            let by = v6.octets();
            by.iter().all(|&x| x == 0) || by[0] == 0xff || (by[0] == 0xfe && (by[1] & 0xc0) == 0x80)
        }
    }
}

pub fn is_loopback(addr: SocketAddr) -> bool {
    match addr.ip() {
        IpAddr::V4(v4) => v4.octets()[0] == 127,
        IpAddr::V6(v6) => {
            let by = v6.octets();
            by[0..15].iter().all(|&x| x == 0) && by[15] == 1
        }
    }
}

pub fn same_ip(a: SocketAddr, b: SocketAddr) -> bool {
    match (a.ip(), b.ip()) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x == y,
        (IpAddr::V6(x), IpAddr::V6(y)) => x == y,
        _ => false,
    }
}

/// Local candidates for op 28 (§4.1): only the route IP with the socket port; empty for a
/// forbidden IP or port zero.
pub fn local_candidates(route: SocketAddr, port: u16) -> Vec<SocketAddr> {
    if is_forbidden(route) || port == 0 {
        return Vec::new();
    }
    vec![SocketAddr::new(route.ip(), port)]
}

#[derive(Debug, Error)]
pub enum DirectUdpError {
    #[error("UDP punch too short: expected {PUNCH_SIZE} bytes, received {0}")]
    PunchTruncated(usize),
    #[error("invalid nonce: expected {0}, received another one")]
    PunchBadNonce(u16),
    #[error("port zero in the punch: the remote or the local port is zero")]
    PunchZeroPort,
    #[error("invalid punch marker: {0}")]
    PunchBadMarker(u8),
    #[error("the peer refused the direct UDP connection")]
    PeerRefused,
    #[error("timeout on the direct UDP connection")]
    Timeout,
    #[error("I/O error on the direct UDP connection: {0}")]
    Io(String),
}

/// UDP punch datagram (§5.1): nonce + remote port + local port + marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Punch {
    /// ≠ 0.
    pub nonce: u16,
    /// Destination port as addressed by the sender.
    pub remote_port: u16,
    /// Bound port of the sending socket, not the NAT-mapped one.
    pub local_port: u16,
    pub marker: u8,
}

impl Punch {
    pub fn to_bytes(&self) -> [u8; PUNCH_SIZE] {
        let mut b = [0u8; PUNCH_SIZE];
        b[0..2].copy_from_slice(&self.nonce.to_be_bytes());
        b[2..4].copy_from_slice(&self.remote_port.to_be_bytes());
        b[4..6].copy_from_slice(&self.local_port.to_be_bytes());
        b[6] = self.marker;
        b
    }

    /// §5.2.
    pub fn from_bytes(bytes: &[u8], nonce: u16) -> Result<Self> {
        if bytes.len() != PUNCH_SIZE {
            return Err(DirectUdpError::PunchTruncated(bytes.len()).into());
        }
        let received_nonce = u16::from_be_bytes(bytes[0..2].try_into().unwrap());
        if received_nonce != nonce {
            return Err(DirectUdpError::PunchBadNonce(received_nonce).into());
        }
        let remote_port = u16::from_be_bytes(bytes[2..4].try_into().unwrap());
        let local_port = u16::from_be_bytes(bytes[4..6].try_into().unwrap());
        if remote_port == 0 || local_port == 0 {
            return Err(DirectUdpError::PunchZeroPort.into());
        }
        let marker_byte = bytes[6];
        if marker_byte != PUNCH_PROBE && marker_byte != PUNCH_ACK && marker_byte != PUNCH_CHOSEN {
            return Err(DirectUdpError::PunchBadMarker(marker_byte).into());
        }
        Ok(Self {
            nonce,
            remote_port,
            local_port,
            marker: marker_byte,
        })
    }
}

/// Source admission for UDP rendezvous (§5.5): an announced candidate or an already learned
/// port is admitted; a new port of a candidate IP is learned, up to 8; anything else is ignored.
#[derive(Debug, Clone, Default)]
pub struct Admission {
    candidates: std::vec::Vec<std::net::SocketAddr>,
    learned: std::vec::Vec<std::net::SocketAddr>,
}

impl Admission {
    pub fn new() -> Self {
        Self {
            candidates: Vec::with_capacity(MAX_ADMITTED_CANDIDATES),
            learned: Vec::with_capacity(MAX_LEARNED_PORTS),
        }
    }

    pub fn add(&mut self, c: std::net::SocketAddr) {
        if self.candidates.contains(&c) {
            return;
        }
        if self.candidates.len() >= MAX_ADMITTED_CANDIDATES {
            return;
        }
        self.candidates.push(c);
    }

    pub fn admit(&mut self, source: std::net::SocketAddr) -> bool {
        if self.candidates.contains(&source) {
            return true;
        }
        if self.learned.contains(&source) {
            return true;
        }
        if self.learned.len() >= MAX_LEARNED_PORTS {
            return false;
        }
        if self.candidates.iter().any(|x| x.ip() == source.ip()) {
            self.learned.push(source);
            return true;
        }
        false
    }

    pub fn candidates(&self) -> &[std::net::SocketAddr] {
        &self.candidates
    }

    pub fn learned(&self) -> &[std::net::SocketAddr] {
        &self.learned
    }
}

/// UDP punch rendezvous attempt (§5).
pub struct UdpAttempt {
    pub socket: tokio::net::UdpSocket,
    pub role: PunchRole,
    pub nonce: u16,
    pub admission: Admission,
    pub chosen: Option<std::net::SocketAddr>,
    pub heard: bool,
}

impl UdpAttempt {
    pub fn new(socket: tokio::net::UdpSocket, role: PunchRole, nonce: u16) -> Result<Self> {
        if nonce == 0 {
            return Err(DirectUdpError::PunchBadNonce(0).into());
        }
        Ok(Self {
            socket,
            role,
            nonce,
            admission: Admission::new(),
            chosen: None,
            heard: false,
        })
    }

    /// Filters invalid candidates (§4.6 and §5.5).
    pub fn add_candidate(&mut self, addr: std::net::SocketAddr) -> bool {
        let Ok(local) = self.socket.local_addr() else {
            return false;
        };
        if local.is_ipv4() != addr.is_ipv4() {
            return false;
        }
        let ip = addr.ip();
        // Never a candidate (§4.1 and §4.6): unspecified, multicast, 255.255.255.255, 0.0.0.0/8
        // and IPv6 link-local.
        match ip {
            std::net::IpAddr::V4(v4) => {
                let octets = v4.octets();
                if octets[0] == 0
                    || (octets[0] >= 224 && octets[0] <= 239)
                    || octets == [255, 255, 255, 255]
                {
                    return false;
                }
            }
            std::net::IpAddr::V6(v6) => {
                let bytes = v6.octets();
                if bytes.iter().all(|&b| b == 0)
                    || bytes[0] == 0xff
                    || (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80)
                {
                    return false;
                }
            }
        }
        if addr.port() == 0 {
            return false;
        }
        self.admission.add(addr);
        true
    }

    pub async fn punch_round(&mut self) -> Result<()> {
        let targets: Vec<std::net::SocketAddr> = self
            .admission
            .candidates()
            .iter()
            .chain(self.admission.learned().iter())
            .copied()
            .collect();
        for target in targets {
            let punch = Punch {
                nonce: self.nonce,
                remote_port: target.port(),
                local_port: self.socket.local_addr()?.port(),
                marker: PUNCH_PROBE,
            };
            if let Err(error) = self.socket.send_to(&punch.to_bytes(), &target).await {
                tracing::debug!(%target, %error, "punch probe not sent");
            }
        }
        Ok(())
    }

    /// Anything that is not a valid punch for this attempt is ignored: the socket also receives
    /// late UES responses and unrelated traffic.
    pub async fn receive_punch(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<(Punch, std::net::SocketAddr)>> {
        let mut buf = [0u8; PUNCH_SIZE + 1];
        match tokio::time::timeout(timeout, self.socket.recv_from(&mut buf)).await {
            Ok(Ok((n, source))) => Ok(Punch::from_bytes(&buf[..n], self.nonce)
                .ok()
                .map(|p| (p, source))),
            Ok(Err(e)) => Err(DirectUdpError::Io(e.to_string()).into()),
            Err(_) => Ok(None),
        }
    }

    pub async fn send_punch(
        &mut self,
        target: std::net::SocketAddr,
        marker_byte: u8,
    ) -> Result<()> {
        let punch = Punch {
            nonce: self.nonce,
            remote_port: target.port(),
            local_port: self.socket.local_addr()?.port(),
            marker: marker_byte,
        };
        self.socket.send_to(&punch.to_bytes(), &target).await?;
        Ok(())
    }

    /// Punch rendezvous (§5): P rounds every 100 ms for the first 2 s, then every 250 ms, until
    /// the window expires or an endpoint is chosen.
    pub async fn rendezvous(
        &mut self,
        candidates: &[std::net::SocketAddr],
        window: Duration,
    ) -> Result<Option<std::net::SocketAddr>> {
        if self.nonce == 0 {
            return Err(DirectUdpError::PunchBadNonce(0).into());
        }

        for &c in candidates {
            self.add_candidate(c);
        }
        if self.admission.candidates().is_empty() {
            return Err(DirectUdpError::PeerRefused.into());
        }

        let start = tokio::time::Instant::now();
        let mut source_rejected = false;
        let mut next_round = start;
        let initial_phase_end = start + Duration::from_millis(INITIAL_PHASE_MS);

        loop {
            let now = tokio::time::Instant::now();
            let remaining = window.saturating_sub(now.duration_since(start));
            if remaining <= Duration::from_secs(0) {
                return Err(DirectUdpError::Timeout.into());
            }

            if now >= next_round {
                self.punch_round().await?;
                next_round = now
                    + if now < initial_phase_end {
                        Duration::from_millis(INITIAL_INTERVAL_MS)
                    } else {
                        Duration::from_millis(ROUND_INTERVAL_MS)
                    };
            }

            let wait = std::cmp::min(next_round.duration_since(now), remaining);
            match self.receive_punch(wait).await? {
                Some((p, source)) => {
                    // §5.5.
                    if !self.admission.admit(source) {
                        if !source_rejected {
                            tracing::debug!("valid punch from an IP that is not a candidate");
                            source_rejected = true;
                        }
                        continue;
                    }
                    self.heard = true;

                    match self.role {
                        PunchRole::Initiator => match p.marker {
                            PUNCH_PROBE => {
                                self.send_punch(source, PUNCH_ACK).await?;
                            }
                            PUNCH_ACK => {}
                            PUNCH_CHOSEN => {
                                self.chosen = Some(source);
                                return Ok(self.chosen);
                            }
                            _ => unreachable!(),
                        },
                        PunchRole::Acceptor => {
                            if p.marker == PUNCH_CHOSEN {
                                // The acceptor ignores C (§5.5).
                                continue;
                            }
                            self.send_punch(source, PUNCH_CHOSEN).await?;
                            self.chosen = Some(source);
                            return Ok(self.chosen);
                        }
                    }
                }
                None => {
                    continue;
                }
            }
        }
    }

    /// ENET over the chosen UDP endpoint (§6): the connector sends CONNECT, the server waits for
    /// VERIFY.
    pub async fn connect_enet(
        self,
        target: std::net::SocketAddr,
        _config: crate::transport::ChannelConfig,
    ) -> Result<EnetChannel> {
        let role = match self.role {
            PunchRole::Initiator => crate::transport::enet_channel::EnetRole::Connector,
            PunchRole::Acceptor => crate::transport::enet_channel::EnetRole::Server,
        };
        self.socket.connect(target).await?;
        let mut channel = EnetChannel::prepare(
            self.socket,
            role,
            crate::transport::enet_channel::EnetOptions::default(),
        );
        channel.start_with_pump(role).await?;
        channel
            .wait_connected(std::time::Instant::now() + HANDSHAKE_TIMEOUT)
            .await?;
        Ok(channel)
    }
}

/// Initiator side (§5 and §6).
pub async fn udp_direct_connect(
    addr: SocketAddr,
    _rid: u64,
    _cid: u64,
    _sid: u32,
    nonce: u16,
) -> Result<EnetChannel> {
    let socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await?;

    let mut t = UdpAttempt::new(socket, PunchRole::Initiator, nonce)?;
    t.add_candidate(addr);

    let chosen = t.rendezvous(&[addr], RENDEZVOUS_WINDOW).await?;
    let target = chosen.ok_or(DirectUdpError::PeerRefused)?;

    t.connect_enet(target, ChannelConfig::default()).await
}

/// Acceptor side (§5 and §6): waits for the initiator's P, answers C, then starts ENET.
pub async fn udp_direct_accept(
    addr: SocketAddr,
    _rid: u64,
    _cid: u64,
    _sid: u32,
    nonce: u16,
) -> Result<EnetChannel> {
    let socket = tokio::net::UdpSocket::bind(addr).await?;

    let mut t = UdpAttempt::new(socket, PunchRole::Acceptor, nonce)?;

    let mut buf = [0u8; PUNCH_SIZE];
    let chosen = loop {
        let result = tokio::time::timeout(RENDEZVOUS_TIMEOUT, t.socket.recv_from(&mut buf)).await;
        match result {
            Ok(Ok((n, source))) => {
                if n != PUNCH_SIZE {
                    continue;
                }
                match Punch::from_bytes(&buf[..PUNCH_SIZE], nonce) {
                    Ok(p) if p.marker == PUNCH_PROBE => {
                        t.add_candidate(source);
                        t.heard = true;
                        // Answer C to the first admitted P.
                        let punch = Punch {
                            nonce,
                            remote_port: source.port(),
                            local_port: t.socket.local_addr()?.port(),
                            marker: PUNCH_CHOSEN,
                        };
                        t.socket.send_to(&punch.to_bytes(), &source).await?;
                        break source;
                    }
                    _ => continue,
                }
            }
            _ => return Err(DirectUdpError::Timeout.into()),
        }
    };

    t.connect_enet(chosen, ChannelConfig::default()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_admission_adds_candidates_without_duplicates() {
        let mut a = Admission::new();
        let c1: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let c2: std::net::SocketAddr = "[2001:db8::1]:40000".parse().unwrap();
        a.add(c1);
        a.add(c1);
        a.add(c2);
        assert_eq!(a.candidates().len(), 2);
    }

    #[test]
    fn test_admission_candidate_limit() {
        let mut a = Admission::new();
        for i in 0..MAX_ADMITTED_CANDIDATES {
            let addr: std::net::SocketAddr = format!("198.51.100.{}:40000", i + 1).parse().unwrap();
            a.add(addr);
        }
        assert_eq!(a.candidates().len(), MAX_ADMITTED_CANDIDATES);
        let extra: std::net::SocketAddr = "198.51.100.99:40000".parse().unwrap();
        a.add(extra);
        assert_eq!(a.candidates().len(), MAX_ADMITTED_CANDIDATES);
    }

    #[test]
    fn test_admission_admits_exact_candidate() {
        let mut a = Admission::new();
        let c1: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        a.add(c1);
        assert!(a.admit(c1));
    }

    #[test]
    fn test_admission_rejects_unknown_ip() {
        let mut a = Admission::new();
        let c1: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        a.add(c1);
        let other: std::net::SocketAddr = "198.51.100.8:40000".parse().unwrap();
        assert!(!a.admit(other));
    }

    #[test]
    fn test_admission_learns_new_ports_of_same_ip() {
        let mut a = Admission::new();
        let base: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        a.add(base);

        for i in 0..MAX_LEARNED_PORTS {
            let addr: std::net::SocketAddr = format!("198.51.100.7:{}", 50000 + i).parse().unwrap();
            assert!(a.admit(addr));
        }
        assert_eq!(a.learned().len(), MAX_LEARNED_PORTS);

        let ninth: std::net::SocketAddr = "198.51.100.7:60000".parse().unwrap();
        assert!(!a.admit(ninth));

        let already_learned: std::net::SocketAddr = "198.51.100.7:50003".parse().unwrap();
        assert!(a.admit(already_learned));
        let exact: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        assert!(a.admit(exact));
    }

    #[test]
    fn test_punch_roundtrip() {
        let punch = Punch {
            nonce: 0x5a3c,
            remote_port: 40000,
            local_port: 51515,
            marker: PUNCH_PROBE,
        };
        let bytes = punch.to_bytes();
        assert_eq!(bytes.len(), PUNCH_SIZE);
        assert_eq!(&bytes[0..2], &0x5a3cu16.to_be_bytes());
        assert_eq!(&bytes[2..4], &40000u16.to_be_bytes());
        assert_eq!(&bytes[4..6], &51515u16.to_be_bytes());
        assert_eq!(bytes[6], PUNCH_PROBE);

        let decoded = Punch::from_bytes(&bytes, 0x5a3c).unwrap();
        assert_eq!(decoded.nonce, punch.nonce);
        assert_eq!(decoded.remote_port, punch.remote_port);
        assert_eq!(decoded.local_port, punch.local_port);
        assert_eq!(decoded.marker, punch.marker);
    }

    #[test]
    fn test_punch_rejects_invalid_nonce() {
        let punch = Punch {
            nonce: 0x5a3c,
            remote_port: 40000,
            local_port: 51515,
            marker: PUNCH_PROBE,
        };
        let bytes = punch.to_bytes();
        let result = Punch::from_bytes(&bytes, 0x0000);
        assert!(result.is_err());
    }

    #[test]
    fn test_punch_rejects_wrong_marker() {
        let punch = Punch {
            nonce: 0x5a3c,
            remote_port: 40000,
            local_port: 51515,
            marker: b'X',
        };
        let bytes = punch.to_bytes();
        let result = Punch::from_bytes(&bytes, 0x5a3c);
        assert!(result.is_err());
    }

    #[test]
    fn test_punch_rejects_zero_port() {
        let mut punch = Punch {
            nonce: 0x5a3c,
            remote_port: 0,
            local_port: 51515,
            marker: PUNCH_PROBE,
        };
        let bytes = punch.to_bytes();
        let result = Punch::from_bytes(&bytes, 0x5a3c);
        assert!(result.is_err());

        punch.remote_port = 40000;
        punch.local_port = 0;
        let bytes = punch.to_bytes();
        let result = Punch::from_bytes(&bytes, 0x5a3c);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn test_attempt_rejects_zero_nonce() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let result = UdpAttempt::new(socket, PunchRole::Initiator, 0);
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn ipv6_candidate_does_not_break_ipv4_round() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = UdpAttempt::new(socket, PunchRole::Initiator, 0x5a3c).unwrap();
        assert!(!t.add_candidate("[2001:db8::1]:40000".parse().unwrap()));
        assert!(t.add_candidate(target.local_addr().unwrap()));
        t.punch_round().await.unwrap();
        let mut bytes = [0; PUNCH_SIZE + 1];
        let n = tokio::time::timeout(Duration::from_secs(1), target.recv(&mut bytes))
            .await
            .unwrap()
            .unwrap();
        let punch = Punch::from_bytes(&bytes[..n], 0x5a3c).unwrap();
        assert_eq!(punch.marker, PUNCH_PROBE);
    }

    #[tokio::test]
    async fn test_attempt_adds_valid_candidate() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = UdpAttempt::new(socket, PunchRole::Initiator, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        assert!(t.add_candidate(addr));
        assert_eq!(t.admission.candidates().len(), 1);
    }

    #[tokio::test]
    async fn test_attempt_rejects_multicast() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = UdpAttempt::new(socket, PunchRole::Initiator, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "224.0.0.1:40000".parse().unwrap();
        assert!(!t.add_candidate(addr));
        assert_eq!(t.admission.candidates().len(), 0);
    }

    #[tokio::test]
    async fn test_attempt_rejects_broadcast() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = UdpAttempt::new(socket, PunchRole::Initiator, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "255.255.255.255:40000".parse().unwrap();
        assert!(!t.add_candidate(addr));
        assert_eq!(t.admission.candidates().len(), 0);
    }

    #[tokio::test]
    async fn test_attempt_rejects_zero_network() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = UdpAttempt::new(socket, PunchRole::Initiator, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "0.0.0.0:40000".parse().unwrap();
        assert!(!t.add_candidate(addr));
        assert_eq!(t.admission.candidates().len(), 0);
    }

    #[tokio::test]
    async fn test_attempt_rejects_zero_port() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = UdpAttempt::new(socket, PunchRole::Initiator, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "198.51.100.7:0".parse().unwrap();
        assert!(!t.add_candidate(addr));
        assert_eq!(t.admission.candidates().len(), 0);
    }

    #[tokio::test]
    async fn test_attempt_accepts_global_ipv6() {
        let socket = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let mut t = UdpAttempt::new(socket, PunchRole::Initiator, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "[2001:db8::1]:40000".parse().unwrap();
        assert!(t.add_candidate(addr));
        assert_eq!(t.admission.candidates().len(), 1);
    }

    #[tokio::test]
    async fn test_attempt_rejects_ipv6_link_local() {
        let socket = tokio::net::UdpSocket::bind("[::1]:0").await.unwrap();
        let mut t = UdpAttempt::new(socket, PunchRole::Initiator, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "[fe80::1]:40000".parse().unwrap();
        assert!(!t.add_candidate(addr));
        assert_eq!(t.admission.candidates().len(), 0);
    }

    #[tokio::test]
    async fn test_rendezvous_without_candidates_returns_peer_refused() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = UdpAttempt::new(socket, PunchRole::Initiator, 0x5a3c).unwrap();
        let result = t.rendezvous(&[], Duration::from_secs(1)).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn unrelated_datagrams_do_not_abort_the_rendezvous() {
        const NONCE: u16 = 0x5a3c;
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let destination = socket.local_addr().unwrap();
        let stranger = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        for noise in [vec![0u8; 32], vec![0; PUNCH_SIZE], vec![1], Vec::new()] {
            stranger.send_to(&noise, destination).await.unwrap();
        }
        let chosen = Punch {
            nonce: NONCE,
            remote_port: destination.port(),
            local_port: peer_addr.port(),
            marker: PUNCH_CHOSEN,
        };
        peer.send_to(&chosen.to_bytes(), destination).await.unwrap();

        let mut attempt = UdpAttempt::new(socket, PunchRole::Initiator, NONCE).unwrap();
        let outcome = attempt
            .rendezvous(&[peer_addr], Duration::from_secs(3))
            .await;
        assert_eq!(outcome.unwrap(), Some(peer_addr));
    }

    #[tokio::test]
    async fn test_rendezvous_times_out_without_punches() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut t = UdpAttempt::new(socket, PunchRole::Initiator, 0x5a3c).unwrap();
        let addr: std::net::SocketAddr = "198.51.100.7:40000".parse().unwrap();
        t.add_candidate(addr);
        let result = t.rendezvous(&[addr], Duration::from_millis(100)).await;
        assert!(result.is_err());
    }

    #[test]
    fn test_random_nonce_never_zero() {
        for _ in 0..64 {
            let n = random_nonce().unwrap();
            assert_ne!(n, 0);
        }
    }

    #[test]
    fn test_forbidden_rejects_multicast() {
        assert!(is_forbidden("224.0.0.1:40000".parse().unwrap()));
        assert!(is_forbidden("239.255.255.255:40000".parse().unwrap()));
    }

    #[test]
    fn test_forbidden_rejects_broadcast_and_zero() {
        assert!(is_forbidden("255.255.255.255:40000".parse().unwrap()));
        assert!(is_forbidden("0.0.0.0:40000".parse().unwrap()));
    }

    #[test]
    fn test_forbidden_accepts_private() {
        assert!(!is_forbidden("192.168.1.1:40000".parse().unwrap()));
        assert!(!is_forbidden("10.0.0.1:40000".parse().unwrap()));
        assert!(!is_forbidden("172.16.0.1:40000".parse().unwrap()));
    }

    #[test]
    fn test_forbidden_rejects_ipv6_link_local() {
        assert!(is_forbidden("[fe80::1]:40000".parse().unwrap()));
        assert!(is_forbidden("[::]:40000".parse().unwrap()));
    }

    #[test]
    fn test_loopback_detects_ipv4_and_ipv6() {
        assert!(is_loopback("127.0.0.1:40000".parse().unwrap()));
        assert!(is_loopback("[::1]:40000".parse().unwrap()));
        assert!(!is_loopback("192.168.1.1:40000".parse().unwrap()));
    }

    #[test]
    fn test_same_ip_ignores_port() {
        assert!(same_ip(
            "192.168.1.1:40000".parse().unwrap(),
            "192.168.1.1:50000".parse().unwrap(),
        ));
        assert!(!same_ip(
            "192.168.1.1:40000".parse().unwrap(),
            "192.168.1.2:40000".parse().unwrap(),
        ));
    }

    #[test]
    fn test_local_candidates_returns_ip_with_new_port() {
        let r = local_candidates("192.168.1.20:0".parse().unwrap(), 50000);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0], "192.168.1.20:50000".parse().unwrap());
    }

    #[test]
    fn test_local_candidates_empty_for_forbidden() {
        assert!(local_candidates("224.0.0.1:50000".parse().unwrap(), 50000).is_empty());
        assert!(local_candidates("192.168.1.1:50000".parse().unwrap(), 0).is_empty());
    }
}
