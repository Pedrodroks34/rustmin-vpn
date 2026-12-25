use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PingFailure {
    NotPermitted,
    SourceUnavailable,
    NoReply,
    System(String),
}

struct IcmpSocket(libc::c_int);

impl Drop for IcmpSocket {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

fn address(ip: Ipv4Addr) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    }
}

fn last_os_failure() -> PingFailure {
    let error = std::io::Error::last_os_error();
    match error.raw_os_error() {
        Some(libc::EACCES | libc::EPERM) => PingFailure::NotPermitted,
        Some(libc::EADDRNOTAVAIL) => PingFailure::SourceUnavailable,
        _ => PingFailure::System(error.to_string()),
    }
}

pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for pair in data.chunks(2) {
        let word = if pair.len() == 2 {
            u16::from_be_bytes([pair[0], pair[1]])
        } else {
            u16::from_be_bytes([pair[0], 0])
        };
        sum += u32::from(word);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn echo_request(sequence: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![8, 0, 0, 0, 0, 0];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(payload);
    let sum = checksum(&packet);
    packet[2..4].copy_from_slice(&sum.to_be_bytes());
    packet
}

pub fn reply_matches(response: &[u8], sequence: u16, payload: &[u8]) -> bool {
    response.len() >= 8 + payload.len()
        && response[0] == 0
        && response[6..8] == sequence.to_be_bytes()
        && &response[8..8 + payload.len()] == payload
}

pub fn measure(
    source: Ipv4Addr,
    destination: Ipv4Addr,
    deadline: Duration,
    sequence: u16,
) -> Result<Duration, PingFailure> {
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMP,
        )
    };
    if fd < 0 {
        return Err(last_os_failure());
    }
    let socket = IcmpSocket(fd);
    let local = address(source);
    let size = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
    if unsafe { libc::bind(socket.0, (&local as *const libc::sockaddr_in).cast(), size) } != 0 {
        return Err(last_os_failure());
    }
    let payload: [u8; 16] = *b"rustmin-gui-rtt1";
    let packet = echo_request(sequence, &payload);
    let remote = address(destination);
    let start = Instant::now();
    let sent = unsafe {
        libc::sendto(
            socket.0,
            packet.as_ptr().cast(),
            packet.len(),
            0,
            (&remote as *const libc::sockaddr_in).cast(),
            size,
        )
    };
    if sent < 0 {
        return Err(last_os_failure());
    }
    let mut buffer = [0u8; 256];
    loop {
        let remaining = deadline.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Err(PingFailure::NoReply);
        }
        let mut pollfd = libc::pollfd {
            fd: socket.0,
            events: libc::POLLIN,
            revents: 0,
        };
        let timeout_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as libc::c_int;
        let ready = unsafe { libc::poll(&mut pollfd, 1, timeout_ms) };
        if ready < 0 {
            let failure = last_os_failure();
            if std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(failure);
        }
        if ready == 0 {
            return Err(PingFailure::NoReply);
        }
        let mut from_addr = address(Ipv4Addr::UNSPECIFIED);
        let mut from_len = size;
        let bytes_read = unsafe {
            libc::recvfrom(
                socket.0,
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                0,
                (&mut from_addr as *mut libc::sockaddr_in).cast(),
                &mut from_len,
            )
        };
        if bytes_read < 0 {
            return Err(last_os_failure());
        }
        let from_destination =
            from_addr.sin_addr.s_addr == u32::from_ne_bytes(destination.octets());
        if from_destination && reply_matches(&buffer[..bytes_read as usize], sequence, &payload) {
            return Ok(start.elapsed());
        }
    }
}
