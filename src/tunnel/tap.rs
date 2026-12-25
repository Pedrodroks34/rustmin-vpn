use crate::Result;
use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::io::unix::AsyncFd;
use tokio::io::Interest;
use tokio::sync::mpsc;
use tracing::info;

const TUNSETIFF: u64 = 0x400454ca;
pub(crate) const IDLE_READ_INTERVAL: Duration = Duration::from_secs(1);
const ETHERNET_MAX_FRAME_LEN: usize = 1514;
const ETHERNET_HEADER_LEN: usize = 14;
const ARP_PAYLOAD_LEN: usize = 28;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_ARP: u16 = 0x0806;
const ARP_OP_REQUEST: u16 = 1;
const ARP_OP_REPLY: u16 = 2;
const MAC_ZERO: [u8; 6] = [0; 6];
const IP_BROADCAST: [u8; 4] = [255, 255, 255, 255];
const IP_NETWORK_BROADCAST: [u8; 4] = [26, 255, 255, 255];
const MAX_NEIGHBORS: usize = 1024;
const MAX_LOCAL_REPLIES: usize = 16;

type IfReq = libc::ifreq;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub fn from_vip(vip: [u8; 4]) -> Self {
        Self([0x02, 0x1a, vip[0], vip[1], vip[2], vip[3]])
    }

    pub fn is_multicast(&self) -> bool {
        self.0[0] & 0x01 != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ip4(pub [u8; 4]);

impl Ip4 {
    pub fn broadcast() -> Self {
        Self(IP_BROADCAST)
    }

    pub fn same_network(&self, other: &Ip4) -> bool {
        self.0[0] == 26 && other.0[0] == 26
    }
}

#[derive(Debug, Clone)]
pub struct TapConfig {
    pub name: String,
    pub vip: [u8; 4],
    pub mac: Option<[u8; 6]>,
    pub ipv6: Option<[u8; 16]>,
    pub ipv6_prefix_len: u8,
    pub group_routes: bool,
    pub attach_existing: bool,
}

impl Default for TapConfig {
    fn default() -> Self {
        Self {
            name: "radminvpn0".to_string(),
            vip: [26, 0, 0, 1],
            mac: None,
            ipv6: None,
            ipv6_prefix_len: 128,
            group_routes: false,
            attach_existing: false,
        }
    }
}

pub fn is_valid_name(name: &str) -> bool {
    if name.is_empty() || name.len() >= 16 {
        return false;
    }
    if name == "." || name == ".." {
        return false;
    }
    name.bytes()
        .all(|c| c > 0x20 && c < 0x7f && c != b'/' && c != b':')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ArpOp {
    Request = 1,
    Reply = 2,
}

#[derive(Debug, Clone)]
pub struct ArpPacket {
    pub sender_mac: Mac,
    pub sender_ip: Ip4,
    pub target_mac: Mac,
    pub target_ip: Ip4,
    pub op: ArpOp,
}

fn parse_arp(frame: &[u8]) -> Option<ArpPacket> {
    if frame.len() < ETHERNET_HEADER_LEN + ARP_PAYLOAD_LEN {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETHERTYPE_ARP {
        return None;
    }
    let arp = &frame[ETHERNET_HEADER_LEN..][..ARP_PAYLOAD_LEN];
    let op = u16::from_be_bytes([arp[6], arp[7]]);
    Some(ArpPacket {
        sender_mac: Mac(arp[8..14].try_into().ok()?),
        sender_ip: Ip4(arp[14..18].try_into().ok()?),
        target_mac: Mac(arp[18..24].try_into().ok()?),
        target_ip: Ip4(arp[24..28].try_into().ok()?),
        op: match op {
            1 => ArpOp::Request,
            2 => ArpOp::Reply,
            _ => return None,
        },
    })
}

fn arp_request(own_mac: Mac, vip: Ip4, target_ip_addr: Ip4) -> [u8; ARP_PAYLOAD_LEN] {
    let mut p = [0u8; ARP_PAYLOAD_LEN];
    p[0..2].copy_from_slice(&0u16.to_be_bytes());
    p[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    p[4] = 6;
    p[5] = 4;
    p[6..8].copy_from_slice(&ARP_OP_REQUEST.to_be_bytes());
    p[8..14].copy_from_slice(&own_mac.0);
    p[14..18].copy_from_slice(&vip.0);
    p[18..24].copy_from_slice(&MAC_ZERO);
    p[24..28].copy_from_slice(&target_ip_addr.0);
    p
}

fn arp_reply(
    own_mac: Mac,
    vip: Ip4,
    target_mac_addr: Mac,
    target_ip_addr: Ip4,
) -> [u8; ARP_PAYLOAD_LEN] {
    let mut p = [0u8; ARP_PAYLOAD_LEN];
    p[0..2].copy_from_slice(&0u16.to_be_bytes());
    p[2..4].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
    p[4] = 6;
    p[5] = 4;
    p[6..8].copy_from_slice(&ARP_OP_REPLY.to_be_bytes());
    p[8..14].copy_from_slice(&own_mac.0);
    p[14..18].copy_from_slice(&vip.0);
    p[18..24].copy_from_slice(&target_mac_addr.0);
    p[24..28].copy_from_slice(&target_ip_addr.0);
    p
}

fn write_ethernet_header(out: &mut [u8], dst: Mac, src: Mac, ethertype: u16) {
    out[0..6].copy_from_slice(&dst.0);
    out[6..12].copy_from_slice(&src.0);
    out[12..14].copy_from_slice(&ethertype.to_be_bytes());
}

fn ethernet_destination(frame: &[u8]) -> Option<Mac> {
    if frame.len() < 6 {
        return None;
    }
    Some(Mac(frame[0..6].try_into().ok()?))
}

fn ethernet_source(frame: &[u8]) -> Option<Mac> {
    if frame.len() < 12 {
        return None;
    }
    Some(Mac(frame[6..12].try_into().ok()?))
}

fn ipv4_from_frame(frame: &[u8]) -> Option<(Ip4, Ip4, &[u8])> {
    if frame.len() < ETHERNET_HEADER_LEN + 20 {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETHERTYPE_IPV4 {
        return None;
    }
    let ip = &frame[ETHERNET_HEADER_LEN..];
    let source = Ip4(ip[12..16].try_into().ok()?);
    let destination = Ip4(ip[16..20].try_into().ok()?);
    let header_len = (ip[0] & 0x0f) as usize * 4;
    if header_len < 20 {
        return None;
    }
    let payload = ip.get(header_len..)?;
    Some((source, destination, payload))
}

fn multicast_mac(destination: Ip4) -> Option<Mac> {
    if destination.0[0] < 224 || destination.0[0] > 239 {
        return None;
    }
    Some(Mac([
        0x01,
        0x00,
        0x5e,
        destination.0[1] & 0x7f,
        destination.0[2],
        destination.0[3],
    ]))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Neighbor {
    pub ip: Ip4,
    pub mac: Option<Mac>,
    pub wait: u8,
}

impl Default for Neighbor {
    fn default() -> Self {
        Self {
            ip: Ip4([0, 0, 0, 0]),
            mac: None,
            wait: 0,
        }
    }
}

/// Bridges Ethernet frames from the engine to IP packets of a layer-3 interface.
pub struct L3Bridge {
    pub own_mac: Mac,
    pub vip: Ip4,
    pub neighbors: [Neighbor; MAX_NEIGHBORS],
    pub local_replies: [[u8; ARP_PAYLOAD_LEN]; MAX_LOCAL_REPLIES],
    pub first_local: usize,
    pub local_count: usize,
}

impl L3Bridge {
    pub fn init(own_mac: Mac, vip: Ip4) -> Self {
        Self {
            own_mac,
            vip,
            neighbors: core::array::from_fn(|_| Neighbor::default()),
            local_replies: [[0; ARP_PAYLOAD_LEN]; MAX_LOCAL_REPLIES],
            first_local: 0,
            local_count: 0,
        }
    }

    pub fn from_ip(&mut self, packet: &[u8], out: &mut [u8]) -> Option<usize> {
        if packet.len() < 20 {
            return None;
        }
        let (_, dst, _payload) = ipv4_from_frame(packet)?;
        let total = packet.len();
        if total > ETHERNET_MAX_FRAME_LEN - ETHERNET_HEADER_LEN
            || out.len() < ETHERNET_HEADER_LEN + total
        {
            return None;
        }
        let dst_mac = multicast_mac(dst).or_else(|| self.resolve(dst))?;
        write_ethernet_header(out, dst_mac, self.own_mac, ETHERTYPE_IPV4);
        out[ETHERNET_HEADER_LEN..][..total].copy_from_slice(packet);
        Some(ETHERNET_HEADER_LEN + total)
    }

    pub fn to_ip<'a>(&mut self, frame: &'a [u8]) -> Option<&'a [u8]> {
        if frame.len() > ETHERNET_MAX_FRAME_LEN {
            return None;
        }
        if let Some(arp) = parse_arp(frame) {
            self.learn(arp.sender_ip, arp.sender_mac);
            if arp.op == ArpOp::Request && arp.target_ip == self.own_ip() {
                self.enqueue_local(arp_reply(
                    self.own_mac,
                    self.vip,
                    arp.sender_mac,
                    arp.sender_ip,
                ));
            }
            return None;
        }
        let dst = ethernet_destination(frame)?;
        if dst != self.own_mac && !dst.is_multicast() {
            return None;
        }
        let (source, _, payload) = ipv4_from_frame(frame)?;
        self.learn(source, ethernet_source(frame)?);
        Some(payload)
    }

    pub fn next_local(&mut self, out: &mut [u8]) -> Option<usize> {
        if self.local_count == 0 || out.len() < ARP_PAYLOAD_LEN {
            return None;
        }
        out[..ARP_PAYLOAD_LEN].copy_from_slice(&self.local_replies[self.first_local]);
        self.first_local = (self.first_local + 1) % MAX_LOCAL_REPLIES;
        self.local_count -= 1;
        Some(ARP_PAYLOAD_LEN)
    }

    pub fn has_local(&self) -> bool {
        self.local_count != 0
    }

    fn own_ip(&self) -> Ip4 {
        self.vip
    }

    fn enqueue_local(&mut self, frame: [u8; ARP_PAYLOAD_LEN]) {
        if self.local_count == MAX_LOCAL_REPLIES {
            return;
        }
        self.local_replies[(self.first_local + self.local_count) % MAX_LOCAL_REPLIES] = frame;
        self.local_count += 1;
    }

    fn learn(&mut self, ip: Ip4, mac: Mac) {
        if !ip.same_network(&ip) || ip == self.own_ip() || ip == Ip4(IP_NETWORK_BROADCAST) {
            return;
        }
        if mac.is_multicast() || mac == Mac(MAC_ZERO) {
            return;
        }
        self.slot_mut(ip).mac = Some(mac);
    }

    fn resolve(&mut self, ip: Ip4) -> Option<Mac> {
        if !ip.same_network(&ip) || ip == self.own_ip() {
            return None;
        }
        let idx = self.slot_index(ip);
        let v = &self.neighbors[idx];
        if v.ip == ip {
            return v.mac;
        }
        self.neighbors[idx].ip = ip;
        let v = &self.neighbors[idx];
        if v.wait == 0 {
            self.enqueue_local(arp_request(self.own_mac, self.vip, ip));
        }
        None
    }

    fn slot_mut(&mut self, ip: Ip4) -> &mut Neighbor {
        let h =
            ((u32::from_be_bytes(ip.0).wrapping_mul(0x9e3779b1)) >> 22) as usize % MAX_NEIGHBORS;
        for i in 0..8 {
            let idx = (h + i) % MAX_NEIGHBORS;
            let v = &self.neighbors[idx];
            if v.ip == ip || v.ip == Ip4([0, 0, 0, 0]) {
                return &mut self.neighbors[idx];
            }
        }
        &mut self.neighbors[h]
    }

    fn slot_index(&self, ip: Ip4) -> usize {
        let h =
            ((u32::from_be_bytes(ip.0).wrapping_mul(0x9e3779b1)) >> 22) as usize % MAX_NEIGHBORS;
        for i in 0..8 {
            let idx = (h + i) % MAX_NEIGHBORS;
            let v = &self.neighbors[idx];
            if v.ip == ip || v.ip == Ip4([0, 0, 0, 0]) {
                return idx;
            }
        }
        h
    }
}

#[derive(Debug, Error)]
pub enum TapError {
    #[error(
        "no permission for the TAP interface: root or the capability CAP_NET_ADMIN is needed ({0})"
    )]
    PermissionDenied(String),
    #[error("the device file /dev/net/tun was not found: {0}")]
    DeviceNotFound(String),
    #[error("the ioctl TUNSETIFF failed: {0}")]
    IoctlFailed(String),
    #[error("I/O error on the TAP interface: {0}")]
    Io(#[from] std::io::Error),
    #[error("the simulated interface is disconnected")]
    MockDisconnected,
}

pub struct LinuxTap {
    name: String,
    async_fd: AsyncFd<File>,
}

impl LinuxTap {
    pub fn inherited(fd: i32) -> Result<Self> {
        use std::os::fd::FromRawFd;
        anyhow::ensure!(fd >= 3, "invalid TAP descriptor");
        let dup_fd = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
        if dup_fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let file = unsafe { File::from_raw_fd(dup_fd) };
        let mut ifr: IfReq = unsafe { std::mem::zeroed() };
        if unsafe { libc::ioctl(dup_fd, libc::TUNGETIFF, &mut ifr) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let flags = unsafe { ifr.ifr_ifru.ifru_flags } as u16 as i32;
        let required = libc::IFF_TAP | libc::IFF_NO_PI;
        anyhow::ensure!(
            flags & (required | libc::IFF_VNET_HDR) == required,
            "expected a TAP interface without PI or VNET headers"
        );
        let mode = unsafe { libc::fcntl(dup_fd, libc::F_GETFL) };
        anyhow::ensure!(
            mode >= 0 && mode & libc::O_NONBLOCK != 0,
            "the TAP descriptor needs O_NONBLOCK"
        );
        let name = unsafe { std::ffi::CStr::from_ptr(ifr.ifr_name.as_ptr()) }
            .to_str()?
            .to_owned();
        Ok(Self {
            name,
            async_fd: unsafe { AsyncFd::register(file) }?,
        })
    }

    pub fn open(dev_name: &str) -> std::result::Result<Self, TapError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")
            .map_err(|e| match e.kind() {
                std::io::ErrorKind::PermissionDenied => TapError::PermissionDenied(e.to_string()),
                std::io::ErrorKind::NotFound => TapError::DeviceNotFound(e.to_string()),
                _ => TapError::Io(e),
            })?;

        let fd = file.as_raw_fd();

        let mut ifr: IfReq = unsafe { std::mem::zeroed() };
        ifr.ifr_ifru.ifru_flags = (libc::IFF_TAP | libc::IFF_NO_PI) as libc::c_short;

        let name_bytes = dev_name.as_bytes();
        let max_len = ifr.ifr_name.len() - 1;
        let len = name_bytes.len().min(max_len);

        for (i, &b) in name_bytes[..len].iter().enumerate() {
            ifr.ifr_name[i] = b as libc::c_char;
        }

        let res = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut ifr) };
        if res < 0 {
            let last_err = std::io::Error::last_os_error();
            if last_err.raw_os_error() == Some(libc::EPERM)
                || last_err.raw_os_error() == Some(libc::EACCES)
            {
                return Err(TapError::PermissionDenied(last_err.to_string()));
            }
            return Err(TapError::IoctlFailed(last_err.to_string()));
        }

        let assigned_name = unsafe {
            std::ffi::CStr::from_ptr(ifr.ifr_name.as_ptr())
                .to_string_lossy()
                .into_owned()
        };

        info!("Linux TAP interface created: {}", assigned_name);

        let async_fd = unsafe { AsyncFd::register(file) }
            .map_err(|e| TapError::Io(std::io::Error::other(e.to_string())))?;
        Ok(Self {
            name: assigned_name,
            async_fd,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub async fn read_frame(&self, buf: &mut [u8]) -> std::result::Result<usize, TapError> {
        // A deleted interface raises EPOLLERR alone, and `readable()` does not wake for it.
        let interest = Interest::READABLE | Interest::ERROR;
        loop {
            // The kernel wakes the reader just before it detaches a deleted interface. A read in
            // between finds nothing and no event follows, so an idle reader also looks by itself.
            let ready = tokio::time::timeout(IDLE_READ_INTERVAL, self.async_fd.ready(interest));
            let guard = ready.await.ok().transpose()?;
            let fd = self.async_fd.get_ref().as_raw_fd();
            let ret = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };

            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    if let Some(mut guard) = guard {
                        guard.clear_ready();
                    }
                    continue;
                }
                return Err(TapError::Io(err));
            }

            return Ok(ret as usize);
        }
    }

    pub async fn write_frame(&self, frame: &[u8]) -> std::result::Result<usize, TapError> {
        loop {
            let mut guard = self.async_fd.writable().await?;
            let fd = self.async_fd.get_ref().as_raw_fd();
            let ret =
                unsafe { libc::write(fd, frame.as_ptr() as *const libc::c_void, frame.len()) };

            if ret < 0 {
                let err = std::io::Error::last_os_error();
                if err.kind() == std::io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                return Err(TapError::Io(err));
            }

            return Ok(ret as usize);
        }
    }
}

pub struct MockTap {
    tx: mpsc::Sender<Vec<u8>>,
    rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
    injected_tx: mpsc::Sender<Vec<u8>>,
    outbound_rx: tokio::sync::Mutex<mpsc::Receiver<Vec<u8>>>,
}

impl MockTap {
    pub fn new() -> (Self, Arc<MockTapEndpoint>) {
        let (to_kernel_tx, to_kernel_rx) = mpsc::channel(128);
        let (from_kernel_tx, from_kernel_rx) = mpsc::channel(128);

        let device = Self {
            tx: from_kernel_tx.clone(),
            rx: tokio::sync::Mutex::new(to_kernel_rx),
            injected_tx: to_kernel_tx,
            outbound_rx: tokio::sync::Mutex::new(from_kernel_rx),
        };

        let endpoint = Arc::new(MockTapEndpoint {
            send_to_tap: device.injected_tx.clone(),
        });

        (device, endpoint)
    }

    pub async fn read_frame(&self, buf: &mut [u8]) -> std::result::Result<usize, TapError> {
        let mut rx = self.rx.lock().await;
        let frame = rx.recv().await.ok_or(TapError::MockDisconnected)?;
        let len = frame.len().min(buf.len());
        buf[..len].copy_from_slice(&frame[..len]);
        Ok(len)
    }

    pub async fn write_frame(&self, frame: &[u8]) -> std::result::Result<usize, TapError> {
        self.tx
            .send(frame.to_vec())
            .await
            .map_err(|_| TapError::MockDisconnected)?;
        Ok(frame.len())
    }

    pub async fn recv_outbound(&self) -> Option<Vec<u8>> {
        let mut rx = self.outbound_rx.lock().await;
        rx.recv().await
    }

    pub async fn inject_inbound(&self, frame: Vec<u8>) -> Result<()> {
        self.injected_tx
            .send(frame)
            .await
            .map_err(|_| anyhow::anyhow!("Mock TAP channel closed"))?;
        Ok(())
    }
}

pub struct MockTapEndpoint {
    send_to_tap: mpsc::Sender<Vec<u8>>,
}

impl MockTapEndpoint {
    pub async fn inject_frame(&self, frame: Vec<u8>) -> Result<()> {
        self.send_to_tap
            .send(frame)
            .await
            .map_err(|_| anyhow::anyhow!("Mock TAP closed"))?;
        Ok(())
    }
}

pub enum AnyTap {
    Linux(LinuxTap),
    Mock(MockTap),
}

impl AnyTap {
    pub async fn read_frame(&self, buf: &mut [u8]) -> std::result::Result<usize, TapError> {
        match self {
            AnyTap::Linux(t) => t.read_frame(buf).await,
            AnyTap::Mock(m) => m.read_frame(buf).await,
        }
    }

    pub async fn write_frame(&self, frame: &[u8]) -> std::result::Result<usize, TapError> {
        match self {
            AnyTap::Linux(t) => t.write_frame(frame).await,
            AnyTap::Mock(m) => m.write_frame(frame).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_lost_event_does_not_stop_the_reader() {
        let (socket, sender) = std::os::unix::net::UnixDatagram::pair().unwrap();
        socket.set_nonblocking(true).unwrap();
        let file = File::from(std::os::fd::OwnedFd::from(socket));
        let tap = LinuxTap {
            name: "lost-event".to_string(),
            // SAFETY: `tap` owns the descriptor and keeps it open for as long as it is registered.
            async_fd: unsafe { AsyncFd::register(file) }.unwrap(),
        };
        sender.send(b"frame").unwrap();
        // The event is used up, as when the reader looks too early.
        tap.async_fd.readable().await.unwrap().clear_ready();
        let mut buf = [0u8; 64];
        let read = tokio::time::timeout(3 * IDLE_READ_INTERVAL, tap.read_frame(&mut buf)).await;
        assert_eq!(read.expect("the reader must look again").unwrap(), 5);
    }

    #[tokio::test]
    async fn test_mock_tap_read_write() {
        let (tap, endpoint) = MockTap::new();

        let test_eth_frame = vec![
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08, 0x00,
            0x45, 0x00, 0x00, 0x28,
        ];

        endpoint.inject_frame(test_eth_frame.clone()).await.unwrap();

        let mut read_buf = [0u8; 1514];
        let n = tap.read_frame(&mut read_buf).await.unwrap();
        assert_eq!(&read_buf[..n], &test_eth_frame[..]);

        let reply = vec![0x00, 0x01, 0x02, 0x03];
        tap.write_frame(&reply).await.unwrap();
        let outbound = tap.recv_outbound().await.unwrap();
        assert_eq!(outbound, reply);
    }

    #[test]
    fn ipv4_header_longer_than_the_frame_is_rejected() {
        let own = Mac([2, 0, 0, 0, 0, 1]);
        let mut bridge = L3Bridge::init(own, Ip4([26, 0, 0, 1]));
        for version_ihl in [0x4f, 0x40] {
            let mut frame = [0u8; ETHERNET_HEADER_LEN + 20];
            frame[..6].copy_from_slice(&own.0);
            frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
            frame[ETHERNET_HEADER_LEN] = version_ihl;
            assert!(bridge.to_ip(&frame).is_none());
        }
    }

    #[test]
    fn test_is_valid_name() {
        assert!(is_valid_name("radminvpn0"));
        assert!(is_valid_name("tap%d"));
        assert!(is_valid_name("a"));
        assert!(is_valid_name("123456789012345"));
        assert!(!is_valid_name(""));
        assert!(!is_valid_name("1234567890123456"));
        assert!(!is_valid_name("radmin vpn"));
        assert!(!is_valid_name("radmin/vpn"));
        assert!(!is_valid_name("radmin:0"));
        assert!(!is_valid_name("."));
        assert!(!is_valid_name(".."));
    }

    #[test]
    fn test_mac_from_vip() {
        let mac = Mac::from_vip([26, 10, 20, 30]);
        assert_eq!(mac.0, [0x02, 0x1a, 0x1a, 0x0a, 0x14, 0x1e]);
    }

    #[test]
    fn test_mac_from_vip_matches_peer_channel() {
        let vip = [26, 10, 20, 30];
        assert_eq!(
            Mac::from_vip(vip).0,
            crate::peer::channel::mac_for_vip(vip),
            "the bridge and the peer channel must derive the same MAC from the VIP"
        );
    }

    #[test]
    fn test_mac_from_vip_keeps_all_octets() {
        for vip in [[26u8, 1, 2, 3], [26, 99, 200, 1], [26, 0, 0, 250]] {
            assert_eq!(Mac::from_vip(vip).0[2..], vip, "vip {vip:?} lost");
        }
    }

    #[test]
    fn test_bridge_answers_arp_and_learns_neighbors() {
        let own_mac = Mac::from_vip([26, 40, 50, 60]);
        let sender_ip_addr = Ip4([26, 10, 20, 30]);
        let sender_mac_addr = Mac::from_vip([26, 10, 20, 30]);

        let arp_payload = arp_request(sender_mac_addr, sender_ip_addr, Ip4([26, 40, 50, 60]));
        let expected_reply = arp_reply(
            own_mac,
            Ip4([26, 40, 50, 60]),
            sender_mac_addr,
            sender_ip_addr,
        );

        let mut frame = [0u8; ETHERNET_MAX_FRAME_LEN];
        write_ethernet_header(&mut frame, Mac([0xff; 6]), sender_mac_addr, ETHERTYPE_ARP);
        frame[ETHERNET_HEADER_LEN..][..ARP_PAYLOAD_LEN].copy_from_slice(&arp_payload);
        let total = ETHERNET_HEADER_LEN + ARP_PAYLOAD_LEN;

        let mut bridge = L3Bridge::init(own_mac, Ip4([26, 40, 50, 60]));
        let mut out = [0u8; ETHERNET_MAX_FRAME_LEN];

        let result = bridge.to_ip(&frame[..total]);
        assert!(result.is_none());
        let n = bridge.next_local(&mut out).unwrap();
        assert_eq!(n, ARP_PAYLOAD_LEN);

        let mut reply_frame = [0u8; ETHERNET_MAX_FRAME_LEN];
        write_ethernet_header(&mut reply_frame, sender_mac_addr, own_mac, ETHERTYPE_ARP);
        reply_frame[ETHERNET_HEADER_LEN..][..ARP_PAYLOAD_LEN].copy_from_slice(&expected_reply);
        let _reply_total = ETHERNET_HEADER_LEN + ARP_PAYLOAD_LEN;
        assert_eq!(
            &out[..n],
            &reply_frame[ETHERNET_HEADER_LEN..][..ARP_PAYLOAD_LEN]
        );
        assert!(!bridge.has_local());
    }

    #[test]
    fn test_bridge_ip_packet_for_host_learns_mac() {
        let own_mac = Mac::from_vip([26, 40, 50, 60]);
        let source_mac = Mac::from_vip([26, 10, 20, 30]);

        let mut frame = [0u8; ETHERNET_MAX_FRAME_LEN];
        write_ethernet_header(&mut frame, own_mac, source_mac, ETHERTYPE_IPV4);
        let ip_packet = b"HTTP/1.1 200 OK";
        let ip_header = [
            0x45, 0x00, 0x00, 0x1c, 0x00, 0x01, 0x00, 0x00, 0x40, 0x01, 0x00, 0x00, 26, 10, 20, 30,
            26, 40, 50, 60,
        ];
        let mut body = [0u8; 35];
        body[..20].copy_from_slice(&ip_header);
        body[20..].copy_from_slice(ip_packet);
        let total = ETHERNET_HEADER_LEN + body.len();
        frame[ETHERNET_HEADER_LEN..][..body.len()].copy_from_slice(&body);

        let mut bridge = L3Bridge::init(own_mac, Ip4([26, 40, 50, 60]));

        let result = bridge.to_ip(&frame[..total]);
        assert!(result.is_some());
        assert_eq!(result.unwrap(), ip_packet);
        assert!(!bridge.has_local());
    }

    #[test]
    fn test_bridge_unknown_destination_returns_no_mac() {
        let own_mac = Mac::from_vip([26, 40, 50, 60]);
        let _target_ip = Ip4([26, 0, 1, 1]);

        let mut bridge = L3Bridge::init(own_mac, Ip4([26, 40, 50, 60]));
        let mut out = [0u8; ETHERNET_MAX_FRAME_LEN];

        let ip_packet = [0u8; 20];

        let result = bridge.from_ip(&ip_packet, &mut out);
        assert!(result.is_none());
        assert!(!bridge.has_local());
    }
}

#[cfg(test)]
mod abi_tests {
    use super::*;

    #[test]
    #[cfg(all(target_os = "linux", target_pointer_width = "64"))]
    fn ifreq_has_kernel_size_and_flags_offset() {
        assert_eq!(std::mem::size_of::<IfReq>(), 40);
        assert_eq!(std::mem::offset_of!(IfReq, ifr_name), 0);
        assert_eq!(std::mem::offset_of!(IfReq, ifr_ifru), 16);
    }

    #[tokio::test]
    #[ignore = "requires /dev/net/tun and CAP_NET_ADMIN"]
    async fn open_tap_device_with_privileges() {
        let tap = LinuxTap::open("radtst0").expect("TAP must open with privileges");
        assert_eq!(tap.name(), "radtst0");
    }
}
