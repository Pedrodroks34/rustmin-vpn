use crate::Result;
use std::net::Ipv4Addr;

pub const ETH_HEADER_LEN: usize = 14;
pub const MAX_FRAME_LEN: usize = 1514;
pub const MIN_FRAME_LEN: usize = 14;
pub const PEER_FRAME_HEADER_LEN: usize = 8;
pub const MAX_PEER_FRAME_LEN: usize = 65535;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
pub const IPV6_HEADER_LEN: usize = 40;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub type Mac = [u8; 6];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodeAddr {
    pub mac: Mac,
    pub vip: [u8; 4],
}

impl NodeAddr {
    pub fn new(mac: Mac, vip: [u8; 4]) -> Self {
        Self { mac, vip }
    }
}

#[derive(Debug, Clone)]
pub struct Ipv4Header {
    pub version_ihl: u8,
    pub dscp_ecn: u8,
    pub total_length: u16,
    pub identification: u16,
    pub flags_fragment: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub source: Ipv4Addr,
    pub destination: Ipv4Addr,
}

pub fn mac_for_vip(vip: [u8; 4]) -> Mac {
    [0x02, 0x1a, vip[0], vip[1], vip[2], vip[3]]
}

/// The IPv6 address that belongs to a virtual IPv4 address: `fdfd::` and its four bytes.
pub fn ipv6_for_vip(vip: [u8; 4]) -> [u8; 16] {
    let mut address = [0; 16];
    address[..2].copy_from_slice(&[0xfd, 0xfd]);
    address[12..].copy_from_slice(&vip);
    address
}

pub fn vip_for_ipv6(address: [u8; 16]) -> Option<[u8; 4]> {
    let vip = [address[12], address[13], address[14], address[15]];
    (address == ipv6_for_vip(vip)).then_some(vip)
}

pub const MAC_BROADCAST: Mac = [0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
pub const MAC_ZERO: Mac = [0; 6];
pub const ARP_PAYLOAD_LEN: usize = 28;

/// IPv4 multicast MAC: 01:00:5e followed by the low 23 bits of the group address.
pub fn group_mac_for_ip(ip: [u8; 4]) -> Option<Mac> {
    if ip[0] & 0xf0 != 0xe0 {
        return None;
    }
    Some([0x01, 0x00, 0x5e, ip[1] & 0x7f, ip[2], ip[3]])
}

pub fn ipv4_destination(frame: &[u8]) -> Option<[u8; 4]> {
    if frame.len() < ETH_HEADER_LEN + 20 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return None;
    }
    Some([
        frame[ETH_HEADER_LEN + 16],
        frame[ETH_HEADER_LEN + 17],
        frame[ETH_HEADER_LEN + 18],
        frame[ETH_HEADER_LEN + 19],
    ])
}

pub fn arp_target_ip(frame: &[u8]) -> Option<[u8; 4]> {
    if frame.len() < ETH_HEADER_LEN + ARP_PAYLOAD_LEN {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_ARP {
        return None;
    }
    Some([
        frame[ETH_HEADER_LEN + 24],
        frame[ETH_HEADER_LEN + 25],
        frame[ETH_HEADER_LEN + 26],
        frame[ETH_HEADER_LEN + 27],
    ])
}

/// Rejects ARP whose hardware/protocol descriptor is not Ethernet/IPv4 or whose op is not 1 or 2.
/// Returns `(sender_mac, sender_ip, target_ip, op)`.
pub fn parse_arp(frame: &[u8]) -> Option<(Mac, [u8; 4], [u8; 4], u16)> {
    if frame.len() < ETH_HEADER_LEN + 28 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_ARP {
        return None;
    }
    let a = &frame[ETH_HEADER_LEN..];
    let hw = u16::from_be_bytes([a[0], a[1]]);
    let proto = u16::from_be_bytes([a[2], a[3]]);
    if hw != 1 || proto != 0x0800 || a[4] != 6 || a[5] != 4 {
        return None;
    }
    let op = u16::from_be_bytes([a[6], a[7]]);
    if op != 1 && op != 2 {
        return None;
    }
    let sender_mac: Mac = a[8..14].try_into().ok()?;
    let sender_ip: [u8; 4] = a[14..18].try_into().ok()?;
    let target_ip: [u8; 4] = a[24..28].try_into().ok()?;
    Some((sender_mac, sender_ip, target_ip, op))
}

/// RFC 1071 Internet checksum: 0 when the checksum carried in the header is correct.
pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub fn is_group(mac: Mac) -> bool {
    mac[0] & 0x01 != 0
}

pub fn destination_mac(frame: &[u8]) -> Mac {
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[0..6]);
    mac
}

pub fn source_mac(frame: &[u8]) -> Mac {
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[6..12]);
    mac
}

pub fn write_ethernet_header(buf: &mut [u8], destination: Mac, source: Mac, ethertype: u16) {
    buf[0..6].copy_from_slice(&destination);
    buf[6..12].copy_from_slice(&source);
    buf[12..14].copy_from_slice(&ethertype.to_be_bytes());
}

pub fn write_ipv4_header(
    buf: &mut [u8],
    source: [u8; 4],
    destination: [u8; 4],
    protocol: u8,
    payload_len: usize,
) {
    let total_len = 20 + payload_len;
    buf[0] = 0x45;
    buf[1] = 0;
    buf[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    buf[4..6].copy_from_slice(&0u16.to_be_bytes());
    buf[6..8].copy_from_slice(&0u16.to_be_bytes());
    buf[8] = 64;
    buf[9] = protocol;
    buf[10..12].copy_from_slice(&0u16.to_be_bytes());
    buf[12..16].copy_from_slice(&source);
    buf[16..20].copy_from_slice(&destination);
}

pub fn parse_ipv4(frame: &[u8]) -> Result<(Ipv4Header, &[u8]), crate::Error> {
    if frame.len() < ETH_HEADER_LEN + 20 {
        return Err(anyhow::anyhow!("frame too short for IPv4"));
    }
    let ip_start = ETH_HEADER_LEN;
    let ip_bytes = &frame[ip_start..ip_start + 20];
    let ihl = (ip_bytes[0] & 0x0F) as usize * 4;
    if ihl < 20 || frame.len() < ETH_HEADER_LEN + ihl {
        return Err(anyhow::anyhow!("invalid IPv4 header"));
    }
    let header = Ipv4Header {
        version_ihl: ip_bytes[0],
        dscp_ecn: ip_bytes[1],
        total_length: u16::from_be_bytes([ip_bytes[2], ip_bytes[3]]),
        identification: u16::from_be_bytes([ip_bytes[4], ip_bytes[5]]),
        flags_fragment: u16::from_be_bytes([ip_bytes[6], ip_bytes[7]]),
        ttl: ip_bytes[8],
        protocol: ip_bytes[9],
        checksum: u16::from_be_bytes([ip_bytes[10], ip_bytes[11]]),
        source: Ipv4Addr::new(ip_bytes[12], ip_bytes[13], ip_bytes[14], ip_bytes[15]),
        destination: Ipv4Addr::new(ip_bytes[16], ip_bytes[17], ip_bytes[18], ip_bytes[19]),
    };
    let payload = &frame[ETH_HEADER_LEN + ihl..];
    Ok((header, payload))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_header_addresses_are_read_from_their_own_bytes() {
        let mut frame: Vec<u8> = (1..=14).collect();
        assert_eq!(destination_mac(&frame), [1, 2, 3, 4, 5, 6]);
        assert_eq!(source_mac(&frame), [7, 8, 9, 10, 11, 12]);
        write_ethernet_header(&mut frame, [0xaa; 6], [0xbb; 6], ETHERTYPE_ARP);
        assert_eq!(destination_mac(&frame), [0xaa; 6]);
        assert_eq!(source_mac(&frame), [0xbb; 6]);
        assert_eq!(frame[12..], [0x08, 0x06]);
        assert_eq!((MIN_FRAME_LEN, MAX_FRAME_LEN), (14, 1514));
    }
}
