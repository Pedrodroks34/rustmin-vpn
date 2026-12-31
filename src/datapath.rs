//! Routing invariants: frames are classified per peer with no MAC-to-peer cache,
//! unicast goes only to the peer that owns the VIP, and a group frame received
//! from a peer is never forwarded to another peer (the only loop protection).

use crate::ethernet::{
    self, ipv6_for_vip, vip_for_ipv6, Mac, NodeAddr, ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6,
    ETH_HEADER_LEN, IPV6_HEADER_LEN,
};
use crate::peer::link::{PeerLink, PeerLinkParams};
use crate::peer::secret::PeerSecret;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::time::timeout;
use tracing::{debug, info, warn};

pub const TAP_STALL_TIMEOUT: Duration = Duration::from_secs(2);
// Otherwise this limit would end every read before the reader looks by itself.
const _: () =
    assert!(crate::tunnel::tap::IDLE_READ_INTERVAL.as_millis() < TAP_STALL_TIMEOUT.as_millis());

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameTarget {
    Discard,
    All,
    /// A zero field does not restrict: zero `vip` is MAC-only unicast, zero `mac`
    /// is an ARP broadcast for that VIP.
    Node {
        vip: Option<[u8; 4]>,
        mac: Option<Mac>,
    },
}

impl FrameTarget {
    pub fn accepts(&self, node: &NodeAddr) -> bool {
        match self {
            FrameTarget::Discard => false,
            FrameTarget::All => true,
            FrameTarget::Node { vip, mac } => {
                vip.is_none_or(|v| v == node.vip) && mac.is_none_or(|m| m == node.mac)
            }
        }
    }
}

pub fn classify(frame: &[u8], sender: &NodeAddr) -> FrameTarget {
    if frame.len() < ethernet::MIN_FRAME_LEN || frame.len() > ethernet::MAX_FRAME_LEN {
        return FrameTarget::Discard;
    }
    let destination = ethernet::destination_mac(frame);
    if ethernet::source_mac(frame) != sender.mac {
        return FrameTarget::Discard;
    }
    let group = ethernet::is_group(destination);
    let ether_type = u16::from_be_bytes([frame[12], frame[13]]);

    match ether_type {
        ETHERTYPE_IPV4 => {
            let (header, _) = match valid_ipv4(frame) {
                Some(v) => v,
                None => return FrameTarget::Discard,
            };
            if header.source.octets() != sender.vip {
                return FrameTarget::Discard;
            }
            let dst_ip = header.destination.octets();
            if let Some(g) = ipv4_group_mac(dst_ip) {
                if group && destination == g {
                    return FrameTarget::All;
                }
                return FrameTarget::Discard;
            }
            if group {
                return FrameTarget::Discard;
            }
            FrameTarget::Node {
                vip: Some(dst_ip),
                mac: if destination != ethernet::MAC_ZERO {
                    Some(destination)
                } else {
                    None
                },
            }
        }
        ETHERTYPE_ARP => {
            let (sender_mac, sender_ip, target_ip, _op) = match ethernet::parse_arp(frame) {
                Some(v) => v,
                None => return FrameTarget::Discard,
            };
            if sender_ip != sender.vip || sender_mac != sender.mac {
                return FrameTarget::Discard;
            }
            if !group {
                return FrameTarget::Node {
                    vip: Some(target_ip),
                    mac: if destination != ethernet::MAC_ZERO {
                        Some(destination)
                    } else {
                        None
                    },
                };
            }
            if destination != ethernet::MAC_BROADCAST {
                return FrameTarget::Discard;
            }
            if target_ip == sender_ip {
                return FrameTarget::All;
            }
            FrameTarget::Node {
                vip: Some(target_ip),
                mac: None,
            }
        }
        ETHERTYPE_IPV6 => classify_ipv6(frame, sender).unwrap_or(FrameTarget::Discard),
        _ => FrameTarget::Discard,
    }
}

/// The same rule as for IPv4 and ARP: a peer speaks only for its own addresses. Link-local
/// addresses do not follow from the VIP, so nothing can check them and they are dropped.
fn classify_ipv6(frame: &[u8], sender: &NodeAddr) -> Option<FrameTarget> {
    const TCP: u8 = 6;
    const UDP: u8 = 17;
    const FRAGMENT: u8 = 44;
    const ICMP: u8 = 58;

    let destination = ethernet::destination_mac(frame);
    let packet = frame.get(ETH_HEADER_LEN..)?;
    let header = packet.get(..IPV6_HEADER_LEN)?;
    let length = u16::from_be_bytes([header[4], header[5]]) as usize;
    let payload = packet.get(IPV6_HEADER_LEN..IPV6_HEADER_LEN + length)?;
    let source: [u8; 16] = header[8..24].try_into().ok()?;
    let target: [u8; 16] = header[24..40].try_into().ok()?;
    if header[0] >> 4 != 6 || source != ipv6_for_vip(sender.vip) {
        return None;
    }
    // Any other header could hide a neighbor message. Linux ignores one in fragments (RFC 6980).
    let solicited = match header[6] {
        TCP | UDP | FRAGMENT => None,
        ICMP => solicited_address(payload, sender)?,
        _ => return None,
    };
    if target[0] == 0xff {
        let group = [0x33, 0x33, target[12], target[13], target[14], target[15]];
        if destination != group {
            return None;
        }
        return Some(match solicited {
            Some(address) => FrameTarget::Node {
                vip: Some(vip_for_ipv6(address)?),
                mac: None,
            },
            None => FrameTarget::All,
        });
    }
    if ethernet::is_group(destination) {
        return None;
    }
    Some(FrameTarget::Node {
        vip: Some(vip_for_ipv6(target)?),
        mac: (destination != ethernet::MAC_ZERO).then_some(destination),
    })
}

/// `None` for a message that would let a peer take an address or a route of others. Otherwise the
/// address that a neighbor solicitation asks for.
fn solicited_address(message: &[u8], sender: &NodeAddr) -> Option<Option<[u8; 16]>> {
    const ROUTER_SOLICITATION: u8 = 133;
    const ROUTER_ADVERTISEMENT: u8 = 134;
    const SOLICITATION: u8 = 135;
    const ADVERTISEMENT: u8 = 136;
    const REDIRECT: u8 = 137;
    const SOURCE_MAC: u8 = 1;
    const TARGET_MAC: u8 = 2;

    let kind = *message.first()?;
    match kind {
        ROUTER_SOLICITATION | ROUTER_ADVERTISEMENT | REDIRECT => return None,
        SOLICITATION | ADVERTISEMENT => {}
        _ => return Some(None),
    }
    let address: [u8; 16] = message.get(8..24)?.try_into().ok()?;
    if kind == ADVERTISEMENT && address != ipv6_for_vip(sender.vip) {
        return None;
    }
    let mut options = &message[24..];
    while !options.is_empty() {
        let size = *options.get(1)? as usize * 8;
        if size == 0 {
            return None;
        }
        let option = options.get(..size)?;
        if matches!(option[0], SOURCE_MAC | TARGET_MAC) && option[2..8] != sender.mac {
            return None;
        }
        options = &options[size..];
    }
    Some((kind == SOLICITATION).then_some(address))
}

pub fn checksum(payload: &[u8]) -> u16 {
    ethernet::checksum(payload)
}

pub fn accepts_ingress(frame: &[u8], peer: &NodeAddr, local_node: &NodeAddr) -> bool {
    if frame.len() < ethernet::MIN_FRAME_LEN || frame.len() > ethernet::MAX_FRAME_LEN {
        return false;
    }
    classify(frame, peer).accepts(local_node)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn node(mac: [u8; 6], vip: [u8; 4]) -> NodeAddr {
        NodeAddr::new(mac, vip)
    }

    pub fn ip_frame(src_mac: Mac, dst_mac: Mac, src_ip: [u8; 4], dst_ip: [u8; 4]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&20u16.to_be_bytes());
        ip[8] = 64;
        ip[12..16].copy_from_slice(&src_ip);
        ip[16..20].copy_from_slice(&dst_ip);
        let ck = checksum(&ip);
        ip[10..12].copy_from_slice(&ck.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame
    }

    fn arp_frame(
        src_mac: Mac,
        dst_mac: Mac,
        src_ip: [u8; 4],
        target_ip: [u8; 4],
        op: u16,
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&0x0806u16.to_be_bytes());
        frame.extend_from_slice(&1u16.to_be_bytes());
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.push(6);
        frame.push(4);
        frame.extend_from_slice(&op.to_be_bytes());
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&src_ip);
        frame.extend_from_slice(&[0u8; 6]);
        frame.extend_from_slice(&target_ip);
        frame
    }

    pub const MAC_A: Mac = [0x02, 0x1a, 26, 0, 0, 1];
    const MAC_B: Mac = [0x02, 0x1a, 26, 0, 0, 2];
    pub const VIP_A: [u8; 4] = [26, 0, 0, 1];
    const VIP_B: [u8; 4] = [26, 0, 0, 2];

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn revocation_rejects_old_delivery_after_readmission() {
        use crate::tunnel::tap::{AnyTap, MockTap};
        let (tap, _) = MockTap::new();
        let device = Arc::new(AnyTap::Mock(tap));
        let plane = DataPlane::new(
            node(MAC_B, VIP_B),
            5002,
            Arc::new(LocalTap {
                device: device.clone(),
                mtu: 1500,
            }),
        );
        let peer = node(MAC_A, VIP_A);
        let revision = plane.admission_revision(5001).unwrap();
        let old_delivery =
            plane.peer_delivery(5001, peer, revision, Arc::new(AtomicBool::new(false)));
        let frame = ip_frame(MAC_A, [1, 0, 94, 0, 2, 60], VIP_A, [224, 0, 2, 60]);
        let barrier = plane.active_deliveries.read().await;
        let revoke = plane.revoke_admission(5001);
        tokio::pin!(revoke);
        assert!(timeout(Duration::from_millis(10), &mut revoke)
            .await
            .is_err());
        drop(barrier);
        revoke.await;
        assert!(plane.admission_revision(5001).is_err());
        plane.restore_admission(5001);
        let revision = plane.admission_revision(5001).unwrap();
        let current = plane.peer_delivery(5001, peer, revision, Arc::new(AtomicBool::new(false)));

        let expected = frame.clone();
        tokio::task::spawn_blocking(move || {
            assert!(!old_delivery(&frame));
            assert!(current(&frame));
        })
        .await
        .unwrap();
        let AnyTap::Mock(tap) = device.as_ref() else {
            unreachable!()
        };
        assert_eq!(tap.recv_outbound().await, Some(expected));
        assert_eq!(plane.counters.frames_written.load(Ordering::Relaxed), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_delivery_survives_a_revocation_in_any_order() {
        use crate::tunnel::tap::{AnyTap, MockTap};
        const PEERS: usize = 3;
        let (tap, _) = MockTap::new();
        let device = Arc::new(AnyTap::Mock(tap));
        let plane = DataPlane::new(
            node(MAC_B, VIP_B),
            5002,
            Arc::new(LocalTap {
                device: device.clone(),
                mtu: 1500,
            }),
        );
        let AnyTap::Mock(tap) = device.as_ref() else {
            unreachable!()
        };
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut below = move |limit: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % limit as u64) as usize
        };
        let frame = ip_frame(MAC_A, [1, 0, 94, 0, 2, 60], VIP_A, [224, 0, 2, 60]);
        let mut admitted = [true; PEERS];
        let mut deliveries = Vec::new();
        let (mut accepted, mut refused) = (0u64, 0u64);

        for _ in 0..1500 {
            let peer = below(PEERS);
            let rid = peer as u64 + 1;
            match below(6) {
                0 => {
                    plane.revoke_admission(rid).await;
                    admitted[peer] = false;
                    for (owner, revoked, _) in deliveries.iter_mut() {
                        *revoked |= *owner == peer;
                    }
                }
                1 | 2 => {
                    plane.restore_admission(rid);
                    admitted[peer] = true;
                }
                _ => {
                    let revision = plane.admission_revision(rid);
                    assert_eq!(revision.is_ok(), admitted[peer]);
                    if let Ok(revision) = revision {
                        let open = Arc::new(AtomicBool::new(false));
                        let delivery = plane.peer_delivery(rid, node(MAC_A, VIP_A), revision, open);
                        deliveries.push((peer, false, delivery));
                    }
                }
            }
            if deliveries.is_empty() {
                continue;
            }
            let (_, revoked, delivery) = &deliveries[below(deliveries.len())];
            let (delivery, sent) = (delivery.clone(), frame.clone());
            let delivered = tokio::task::spawn_blocking(move || delivery(&sent))
                .await
                .unwrap();
            assert_eq!(delivered, !revoked);
            if delivered {
                assert_eq!(tap.recv_outbound().await.as_ref(), Some(&frame));
                accepted += 1;
            } else {
                refused += 1;
            }
            assert_eq!(
                plane.counters.frames_written.load(Ordering::Relaxed),
                accepted
            );
            if deliveries.len() > 40 {
                deliveries.remove(0);
            }
        }
        assert!(accepted > 100 && refused > 100, "{accepted} {refused}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delivery_uses_only_authenticated_mac_from_first_record() {
        use crate::peer::channel::{HandshakeSide, PeerChannel, PeerRandomDraw, MAX_RECORD_LEN};
        use crate::tunnel::tap::{AnyTap, MockTap};
        use std::os::unix::net::UnixStream;
        let (tap, _) = MockTap::new();
        let device = Arc::new(AnyTap::Mock(tap));
        let plane = DataPlane::new(
            node(MAC_B, VIP_B),
            5002,
            Arc::new(LocalTap {
                device: device.clone(),
                mtu: 1500,
            }),
        );
        let (a, b) = UnixStream::pair().unwrap();
        let authenticated_mac = [2, 80, 132, 236, 70, 117];
        let secret = PeerSecret::new(vec![9; 32]).unwrap();
        let side = HandshakeSide {
            own_rid: 5001,
            peer_rid: 5002,
            peer_vip: VIP_B,
            mac: authenticated_mac,
            secret: secret.clone(),
        };
        let expected = arp_frame(authenticated_mac, MAC_B, VIP_A, VIP_B, 2);
        let sent = expected.clone();
        let opener = tokio::task::spawn_blocking(move || {
            let mut channel = PeerChannel::open(
                a.try_clone().unwrap(),
                a,
                vec![0; MAX_RECORD_LEN],
                vec![0; MAX_RECORD_LEN],
                &side,
                &PeerRandomDraw::generate().unwrap(),
            )
            .unwrap();
            let impostor = arp_frame(MAC_A, MAC_B, VIP_A, VIP_B, 2);
            let group = [224, 0, 2, 60];
            let group_mac = [1, 0, 94, 0, 2, 60];
            let forged_multicast = ip_frame(authenticated_mac, group_mac, VIP_B, group);
            let multicast = ip_frame(authenticated_mac, group_mac, VIP_A, group);
            let broadcast = ip_frame(authenticated_mac, ethernet::MAC_BROADCAST, VIP_A, [255; 4]);
            channel
                .send_frames(&[&impostor, &forged_multicast, &sent, &multicast, &broadcast])
                .unwrap();
        });
        plane
            .accept_link(b.try_clone().unwrap(), b, 5001, VIP_A, secret)
            .await
            .unwrap();
        opener.await.unwrap();
        let AnyTap::Mock(tap) = device.as_ref() else {
            unreachable!()
        };
        let received = timeout(Duration::from_secs(2), tap.recv_outbound())
            .await
            .unwrap();
        assert_eq!(received, Some(expected));
        for (mac, ip) in [
            ([1, 0, 94, 0, 2, 60], [224, 0, 2, 60]),
            (ethernet::MAC_BROADCAST, [255; 4]),
        ] {
            assert_eq!(
                timeout(Duration::from_secs(2), tap.recv_outbound())
                    .await
                    .unwrap(),
                Some(ip_frame(authenticated_mac, mac, VIP_A, ip)),
            );
        }
        assert_eq!(plane.counters().invalid_frames.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn unicast_ip_to_peer_vip_goes_only_to_it() {
        let frame = ip_frame(MAC_A, MAC_B, VIP_A, VIP_B);
        let d = classify(&frame, &node(MAC_A, VIP_A));
        assert_eq!(
            d,
            FrameTarget::Node {
                vip: Some(VIP_B),
                mac: Some(MAC_B)
            },
            "a unicast IPv4 frame must name the VIP and the MAC of the target"
        );
        assert!(d.accepts(&node(MAC_B, VIP_B)));
        assert!(!d.accepts(&node(MAC_A, VIP_A)));
    }

    #[test]
    fn arp_for_target_vip_goes_only_to_its_owner() {
        let frame = arp_frame(MAC_A, ethernet::MAC_BROADCAST, VIP_A, [26, 0, 0, 9], 1);
        assert_eq!(
            classify(&frame, &node(MAC_A, VIP_A)),
            FrameTarget::Node {
                vip: Some([26, 0, 0, 9]),
                mac: None
            },
            "a broadcast ARP names the VIP of the target and does not limit the MAC"
        );
    }

    #[test]
    fn gratuitous_arp_goes_to_all() {
        let frame = arp_frame(MAC_A, ethernet::MAC_BROADCAST, VIP_A, VIP_A, 1);
        assert_eq!(
            classify(&frame, &node(MAC_A, VIP_A)),
            FrameTarget::All,
            "a gratuitous ARP (target == sender) goes to every peer"
        );
    }

    #[test]
    fn unicast_arp_reply_names_the_peer() {
        let frame = arp_frame(MAC_B, MAC_A, VIP_B, VIP_A, 2);
        assert_eq!(
            classify(&frame, &node(MAC_B, VIP_B)),
            FrameTarget::Node {
                vip: Some(VIP_A),
                mac: Some(MAC_A)
            },
            "the ARP reply is unicast: it names the asker's VIP and MAC"
        );
    }

    #[test]
    fn arp_to_non_broadcast_multicast_is_dropped() {
        let group = ethernet::group_mac_for_ip([239, 1, 2, 3]).expect("group");
        let frame = arp_frame(MAC_A, group, VIP_A, VIP_B, 1);
        assert_eq!(
            classify(&frame, &node(MAC_A, VIP_A)),
            FrameTarget::Discard,
            "a group destination that is neither broadcast nor the exact mapping"
        );
    }

    #[test]
    fn broadcast_arp_for_target_vip_names_the_vip() {
        let frame = arp_frame(MAC_A, ethernet::MAC_BROADCAST, VIP_A, VIP_B, 1);
        assert_eq!(
            classify(&frame, &node(MAC_A, VIP_A)),
            FrameTarget::Node {
                vip: Some(VIP_B),
                mac: None
            },
            "a broadcast ARP names the VIP of the target and does not limit the MAC"
        );
    }

    #[test]
    fn ip_multicast_with_correct_group_mac_goes_to_all() {
        let group = ethernet::group_mac_for_ip([239, 1, 2, 3]).expect("group");
        let frame = ip_frame(MAC_A, group, VIP_A, [239, 1, 2, 3]);
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::All);
    }

    #[test]
    fn ip_multicast_with_wrong_mac_is_dropped() {
        let frame = ip_frame(MAC_A, MAC_B, VIP_A, [239, 1, 2, 3]);
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::Discard);
    }

    #[test]
    fn ingress_ipv4_from_other_vip_is_dropped() {
        let frame = ip_frame(MAC_B, MAC_A, [26, 0, 0, 9], VIP_A);
        assert!(!accepts_ingress(
            &frame,
            &node(MAC_B, VIP_B),
            &node(MAC_A, VIP_A)
        ));
        assert_eq!(classify(&frame, &node(MAC_B, VIP_B)), FrameTarget::Discard);
    }

    #[test]
    fn ingress_ipv4_from_the_peer_itself_is_accepted() {
        let frame = ip_frame(MAC_B, MAC_A, VIP_B, VIP_A);
        assert!(accepts_ingress(
            &frame,
            &node(MAC_B, VIP_B),
            &node(MAC_A, VIP_A)
        ));
    }

    #[test]
    fn limited_ipv4_broadcast_goes_to_all() {
        let frame = ip_frame(MAC_A, ethernet::MAC_BROADCAST, VIP_A, [255, 255, 255, 255]);
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::All);
        assert!(accepts_ingress(
            &frame,
            &node(MAC_A, VIP_A),
            &node(MAC_B, VIP_B)
        ));
    }

    #[test]
    fn network_ipv4_broadcast_goes_to_all() {
        let frame = ip_frame(MAC_A, ethernet::MAC_BROADCAST, VIP_A, [26, 255, 255, 255]);
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::All);
    }

    #[test]
    fn ipv4_broadcast_with_unicast_mac_is_dropped() {
        let frame = ip_frame(MAC_A, MAC_B, VIP_A, [255, 255, 255, 255]);
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::Discard);
    }

    #[test]
    fn directed_broadcast_of_other_network_is_dropped() {
        let frame = ip_frame(MAC_A, ethernet::MAC_BROADCAST, VIP_A, [10, 255, 255, 255]);
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::Discard);
    }

    #[test]
    fn frame_with_foreign_source_is_dropped() {
        let frame = ip_frame(MAC_B, MAC_A, VIP_A, VIP_B);
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::Discard);
    }

    #[test]
    fn ip_with_bad_checksum_is_dropped() {
        let mut frame = ip_frame(MAC_A, MAC_B, VIP_A, VIP_B);
        frame[ethernet::ETH_HEADER_LEN + 10] ^= 0xff;
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::Discard);
    }

    #[test]
    fn out_of_bounds_frame_is_dropped() {
        let mut frame = ip_frame(MAC_A, MAC_B, VIP_A, VIP_B);
        frame.truncate(13);
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::Discard);
        let mut frame = ip_frame(MAC_A, MAC_B, VIP_A, VIP_B);
        frame.extend_from_slice(&[0u8; 1500]);
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::Discard);
    }

    #[test]
    fn ingress_requires_peer_source() {
        let frame = ip_frame(MAC_B, MAC_A, VIP_B, VIP_A);
        assert!(accepts_ingress(
            &frame,
            &node(MAC_B, VIP_B),
            &node(MAC_A, VIP_A)
        ));
        assert!(!accepts_ingress(
            &frame,
            &node(MAC_A, VIP_A),
            &node(MAC_A, VIP_A)
        ));
    }

    #[test]
    fn ip_group_covers_block() {
        assert_eq!(
            group_mac_for_ip([239, 1, 2, 3]),
            Some([0x01, 0x00, 0x5e, 0x01, 0x02, 0x03])
        );
        assert_eq!(
            group_mac_for_ip([224, 0, 0, 251]),
            Some([0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb])
        );
        assert_eq!(group_mac_for_ip([26, 0, 0, 2]), None);
    }

    #[test]
    fn checksum_is_zero_for_valid_header() {
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&20u16.to_be_bytes());
        ip[12..16].copy_from_slice(&VIP_A);
        ip[16..20].copy_from_slice(&VIP_B);
        let ck = checksum(&ip);
        ip[10..12].copy_from_slice(&ck.to_be_bytes());
        assert_eq!(checksum(&ip), 0, "the sum over the whole header must be 0");
        ip[16] ^= 0xff;
        assert_ne!(checksum(&ip), 0, "a swapped destination must fail");
    }

    #[test]
    fn ipv4_with_wrong_version_is_dropped() {
        let mut frame = ip_frame(MAC_A, MAC_B, VIP_A, VIP_B);
        frame[14] = 0x65;
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::Discard);
    }

    #[test]
    fn ipv4_with_ihl_below_5_is_dropped() {
        let mut frame = ip_frame(MAC_A, MAC_B, VIP_A, VIP_B);
        frame[14] = 0x41;
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::Discard);
    }

    #[test]
    fn other_ethertypes_are_dropped() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&MAC_B);
        frame.extend_from_slice(&MAC_A);
        frame.extend_from_slice(&0x8100u16.to_be_bytes());
        frame.extend_from_slice(&[0u8; 46]);
        assert_eq!(classify(&frame, &node(MAC_A, VIP_A)), FrameTarget::Discard);
    }

    fn ipv6_frame(to: Mac, source: [u8; 16], target: [u8; 16], next: u8, body: &[u8]) -> Vec<u8> {
        let mut frame = [&to[..], &MAC_A, &[0x86, 0xdd, 0x60, 0, 0, 0]].concat();
        frame.extend_from_slice(&(body.len() as u16).to_be_bytes());
        frame.extend_from_slice(&[next, 64]);
        frame.extend_from_slice(&source);
        frame.extend_from_slice(&target);
        frame.extend_from_slice(body);
        frame
    }

    #[test]
    fn ipv6_follows_the_rule_of_ipv4() {
        let (a, b) = (ipv6_for_vip(VIP_A), ipv6_for_vip(VIP_B));
        let mut link_local = [0; 16];
        link_local[..2].copy_from_slice(&[0xfe, 0x80]);
        let mut every_node = [0; 16];
        (every_node[0], every_node[1], every_node[15]) = (0xff, 2, 1);
        let every_mac = [0x33, 0x33, 0, 0, 0, 1];
        let target = |frame: &[u8]| classify(frame, &node(MAC_A, VIP_A));
        let to_b = FrameTarget::Node {
            vip: Some(VIP_B),
            mac: Some(MAC_B),
        };
        for next in [6, 17, 44] {
            assert_eq!(target(&ipv6_frame(MAC_B, a, b, next, &[0; 8])), to_b);
        }
        assert_eq!(target(&ipv6_frame(MAC_B, a, b, 58, &[128, 0, 0, 0])), to_b);
        assert_eq!(
            target(&ipv6_frame(every_mac, a, every_node, 17, &[0; 8])),
            FrameTarget::All
        );
        let mut other_version = ipv6_frame(MAC_B, a, b, 17, &[0; 8]);
        other_version[ETH_HEADER_LEN] = 0x40;
        let whole = ipv6_frame(MAC_B, a, b, 17, &[0; 8]);
        for refused in [
            ipv6_frame(MAC_B, b, b, 17, &[0; 8]),
            ipv6_frame(MAC_B, link_local, b, 17, &[0; 8]),
            ipv6_frame(MAC_B, [0; 16], b, 17, &[0; 8]),
            ipv6_frame(MAC_B, a, link_local, 17, &[0; 8]),
            ipv6_frame(every_mac, a, b, 17, &[0; 8]),
            ipv6_frame(MAC_B, a, every_node, 17, &[0; 8]),
            ipv6_frame(MAC_B, a, b, 0, &[58, 0, 0, 0, 0, 0, 0, 0]),
            ipv6_frame(MAC_B, a, b, 60, &[58, 0, 0, 0, 0, 0, 0, 0]),
            ipv6_frame(MAC_B, a, b, 58, &[]),
            other_version,
            whole[..whole.len() - 1].to_vec(),
            whole[..ETH_HEADER_LEN + IPV6_HEADER_LEN - 1].to_vec(),
        ] {
            assert_eq!(target(&refused), FrameTarget::Discard, "{refused:02x?}");
        }
    }

    #[test]
    fn a_peer_cannot_take_an_ipv6_neighbor_or_route_of_others() {
        let (a, b) = (ipv6_for_vip(VIP_A), ipv6_for_vip(VIP_B));
        let message = |kind: u8, address: [u8; 16], option: u8, mac: Mac| {
            [
                &[kind, 0, 0, 0, 0, 0, 0, 0][..],
                &address,
                &[option, 1],
                &mac,
            ]
            .concat()
        };
        let mut group = [0; 16];
        (group[0], group[1], group[11], group[12]) = (0xff, 2, 1, 0xff);
        group[13..].copy_from_slice(&b[13..]);
        let group_mac = [0x33, 0x33, 0xff, b[13], b[14], b[15]];
        let target = |frame: &[u8]| classify(frame, &node(MAC_A, VIP_A));

        let ask = message(135, b, 1, MAC_A);
        assert_eq!(
            target(&ipv6_frame(group_mac, a, group, 58, &ask)),
            FrameTarget::Node {
                vip: Some(VIP_B),
                mac: None
            },
            "only the owner of the address gets the question"
        );
        let answer = message(136, a, 2, MAC_A);
        assert!(target(&ipv6_frame(MAC_B, a, b, 58, &answer)).accepts(&node(MAC_B, VIP_B)));
        for refused in [
            message(135, b, 1, MAC_B),
            message(136, b, 2, MAC_A),
            message(136, a, 2, MAC_B),
            message(133, a, 1, MAC_A),
            message(134, a, 1, MAC_A),
            message(137, a, 2, MAC_A),
            answer[..23].to_vec(),
            answer[..answer.len() - 1].to_vec(),
            [&answer[..24], &[2, 0, 0, 0, 0, 0, 0, 0]].concat(),
        ] {
            let frame = ipv6_frame(MAC_B, a, b, 58, &refused);
            assert_eq!(target(&frame), FrameTarget::Discard, "{refused:02x?}");
        }
    }
}

pub fn group_mac_for_ip(ip: [u8; 4]) -> Option<Mac> {
    ethernet::group_mac_for_ip(ip)
}

const IPV4_LIMITED_BROADCAST: [u8; 4] = [255, 255, 255, 255];
const IPV4_NETWORK_BROADCAST: [u8; 4] = [26, 255, 255, 255];

fn ipv4_group_mac(ip: [u8; 4]) -> Option<Mac> {
    if ip == IPV4_LIMITED_BROADCAST || ip == IPV4_NETWORK_BROADCAST {
        return Some(ethernet::MAC_BROADCAST);
    }
    group_mac_for_ip(ip)
}

fn valid_ipv4(frame: &[u8]) -> Option<(ethernet::Ipv4Header, &[u8])> {
    ethernet::parse_ipv4(frame)
        .ok()
        .and_then(|(header, payload)| {
            let ip = frame.get(ETH_HEADER_LEN..ETH_HEADER_LEN + 20)?;
            if ip[0] >> 4 != 4 {
                return None;
            }
            let ihl = (ip[0] & 0x0f) as usize * 4;
            if ihl < 20 || frame.len() < ETH_HEADER_LEN + ihl {
                return None;
            }
            let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
            if total < ihl || frame.len() < ETH_HEADER_LEN + total {
                return None;
            }
            if checksum(&frame[ETH_HEADER_LEN..ETH_HEADER_LEN + ihl]) != 0 {
                return None;
            }
            Some((header, payload))
        })
}

pub struct LocalTap {
    pub device: Arc<crate::tunnel::tap::AnyTap>,
    pub mtu: usize,
}

#[derive(Debug, thiserror::Error)]
#[error("the TAP write timed out")]
struct TapWriteTimeout;

fn is_tap_down(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<crate::tunnel::tap::TapError>()
            .is_some_and(|tap| matches!(tap, crate::tunnel::tap::TapError::Io(io) if io.raw_os_error() == Some(libc::EIO)))
            || cause
                .downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.raw_os_error() == Some(libc::EIO))
    })
}

fn account_tap_write(outcome: Result<()>, counters: &DataPlaneCounters, rid: u64) -> bool {
    match outcome {
        Ok(()) => {
            counters.frames_written.fetch_add(1, Ordering::Relaxed);
            true
        }
        Err(e) => {
            counters.tap_drops.fetch_add(1, Ordering::Relaxed);
            if e.is::<TapWriteTimeout>() {
                debug!(rid, "TAP busy: dropped only this frame");
                true
            } else if is_tap_down(&e) {
                debug!(rid, "TAP down: dropped only this frame");
                true
            } else {
                warn!(rid, error = %e, "failed to write the frame to the TAP");
                false
            }
        }
    }
}

#[cfg(test)]
#[test]
fn tap_timeout_drops_frame_without_closing_link() {
    let counters = DataPlaneCounters::default();
    assert!(account_tap_write(Err(TapWriteTimeout.into()), &counters, 1));
    assert!(account_tap_write(Ok(()), &counters, 1));
    assert!(!account_tap_write(
        Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into()),
        &counters,
        1,
    ));
    assert_eq!(counters.frames_written.load(Ordering::Relaxed), 1);
    assert_eq!(counters.tap_drops.load(Ordering::Relaxed), 2);
}

#[cfg(test)]
#[test]
fn tap_down_drops_frame_without_closing_link() {
    let counters = DataPlaneCounters::default();
    let tap_down: anyhow::Error =
        crate::tunnel::tap::TapError::Io(std::io::Error::from_raw_os_error(libc::EIO)).into();
    assert!(account_tap_write(Err(tap_down), &counters, 1));
    let closed: anyhow::Error =
        crate::tunnel::tap::TapError::Io(std::io::Error::from_raw_os_error(libc::EBADF)).into();
    assert!(!account_tap_write(Err(closed), &counters, 1));
    assert_eq!(counters.tap_drops.load(Ordering::Relaxed), 2);
}

impl LocalTap {
    pub async fn write_frame(&self, frame: &[u8]) -> Result<()> {
        if frame.len() < ethernet::MIN_FRAME_LEN || frame.len() > MAX_TAP_WRITE_LEN {
            anyhow::bail!(
                "frame outside 14..={} bytes: {}",
                MAX_TAP_WRITE_LEN,
                frame.len()
            );
        }
        let n = timeout(TAP_STALL_TIMEOUT, self.device.write_frame(frame))
            .await
            .map_err(|_| TapWriteTimeout)??;
        anyhow::ensure!(
            n == frame.len(),
            "incomplete TAP write: {n} of {}",
            frame.len()
        );
        Ok(())
    }
}

pub const MAX_TAP_WRITE_LEN: usize = 1514;

#[derive(Debug, Default)]
pub struct DataPlaneCounters {
    pub frames_read: AtomicU64,
    pub frames_written: AtomicU64,
    pub frames_dispatched: AtomicU64,
    pub frames_delivered: AtomicU64,
    pub tap_drops: AtomicU64,
    pub link_drops: AtomicU64,
    pub invalid_frames: AtomicU64,
    pub tap_stalls: AtomicU64,
}

/// Serialized over IPC: the JSON field names are part of the contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerLinkSnapshot {
    #[serde(default, rename = "rota")]
    pub route: Option<String>,
    pub rid: u64,
    #[serde(rename = "rid_proprio")]
    pub own_rid: u64,
    #[serde(rename = "mac_peer")]
    pub peer_mac: Mac,
    pub vip: [u8; 4],
    #[serde(rename = "versao")]
    pub version: u32,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    #[serde(rename = "descartados")]
    pub drops: u64,
    #[serde(default, rename = "fila_ocupacao")]
    pub queue_occupancy: u64,
    #[serde(default, rename = "fila_pico_observado")]
    pub peak_queue_occupancy: u64,
    #[serde(default, rename = "fila_cheia")]
    pub full_queue_drops: u64,
    #[serde(default, rename = "fila_fechada")]
    pub closed_queue_drops: u64,
    #[serde(rename = "morto")]
    pub dead: bool,
    /// Last round trip measured with the keepalive of the peer protocol.
    #[serde(default)]
    pub rtt_us: Option<u64>,
    #[serde(default)]
    pub connected_ms: u64,
}

/// What the connection manager reads from a live link.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LinkObservation {
    pub rid: u64,
    pub route: Option<&'static str>,
    pub since: Instant,
    pub rtt: Option<(u64, Duration)>,
}

/// Each link runs its own threads.
pub const MAX_PEER_LINKS: usize = 128;

/// Which peers may have a link. Every admission and every revocation takes a new number, so work
/// that began under an earlier one is refused even if the peer was admitted again.
#[derive(Default)]
struct Admission {
    members_only: bool,
    last_revision: u64,
    peers: HashMap<u64, (u64, bool)>,
}

impl Admission {
    fn current(&self, rid: u64) -> (u64, bool) {
        let unknown = (0, !self.members_only);
        self.peers.get(&rid).copied().unwrap_or(unknown)
    }

    fn next_revision(&mut self) -> u64 {
        self.last_revision += 1;
        self.last_revision
    }

    fn revoke(&mut self, rid: u64) {
        let revision = self.next_revision();
        if self.members_only {
            self.peers.remove(&rid);
        } else {
            self.peers.insert(rid, (revision, false));
        }
    }

    fn admit(&mut self, rid: u64) {
        if self.current(rid).1 {
            return;
        }
        let revision = self.next_revision();
        self.peers.insert(rid, (revision, true));
    }
}

pub struct DataPlane {
    local_node: std::sync::Mutex<NodeAddr>,
    /// Not constant: learned after login, and the plane exists before that.
    /// Freezing it would make every peer handshake use rid 0 and be rejected.
    pub own_rid: AtomicU64,
    pub tap: Arc<LocalTap>,
    links: std::sync::Mutex<HashMap<u64, PeerLink>>,
    admission: Arc<std::sync::Mutex<Admission>>,
    active_deliveries: Arc<tokio::sync::RwLock<()>>,
    counters: Arc<DataPlaneCounters>,
    closing: Arc<AtomicBool>,
    max_links: usize,
}

impl DataPlane {
    pub fn new(local_node: NodeAddr, own_rid: u64, tap: Arc<LocalTap>) -> Self {
        Self {
            local_node: std::sync::Mutex::new(local_node),
            own_rid: AtomicU64::new(own_rid),
            tap,
            links: std::sync::Mutex::new(HashMap::new()),
            admission: Arc::default(),
            active_deliveries: Arc::new(tokio::sync::RwLock::new(())),
            counters: Arc::new(DataPlaneCounters::default()),
            closing: Arc::new(AtomicBool::new(false)),
            max_links: MAX_PEER_LINKS,
        }
    }

    /// Refuses every peer until `restore_admission` names it. Without this, only a revoked peer is
    /// refused: that is for a plane whose caller chose the peer itself.
    pub(crate) fn for_members_only(self) -> Self {
        self.admission
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .members_only = true;
        self
    }

    pub fn local_node(&self) -> NodeAddr {
        *self.local_node.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_local_node(&self, new: NodeAddr) {
        *self.local_node.lock().unwrap_or_else(|e| e.into_inner()) = new;
    }

    pub(crate) fn own_vip(&self) -> [u8; 4] {
        self.local_node().vip
    }

    pub fn current_own_rid(&self) -> u64 {
        self.own_rid.load(Ordering::SeqCst)
    }

    /// `0` never overwrites a known rid.
    pub fn set_own_rid(&self, rid: u64) {
        if rid != 0 {
            self.own_rid.store(rid, Ordering::SeqCst);
        }
    }

    pub fn rids(&self) -> Vec<u64> {
        let links = self.lock_links();
        let mut rids: Vec<u64> = links.keys().copied().collect();
        rids.sort_unstable();
        rids
    }

    pub fn view(&self, rid: u64) -> Option<PeerLinkSnapshot> {
        let links = self.lock_links();
        links.get(&rid).map(|p| PeerLinkSnapshot {
            route: p.route.map(str::to_owned),
            rid: p.rid,
            own_rid: p.own_rid,
            peer_mac: p.peer_mac,
            vip: p.vip,
            version: p.version,
            rx_bytes: p.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: p.tx_bytes.load(Ordering::Relaxed),
            drops: p.dropped.load(Ordering::Relaxed),
            queue_occupancy: p.queue_occupancy(),
            peak_queue_occupancy: p.peak_queue_occupancy(),
            full_queue_drops: p.full_queue_drops(),
            closed_queue_drops: p.closed_queue_drops(),
            dead: p.is_dead(),
            rtt_us: p.health.last().map(|(_, rtt)| rtt.as_micros() as u64),
            connected_ms: p.since.elapsed().as_millis() as u64,
        })
    }

    pub(crate) fn live_links(&self) -> Vec<LinkObservation> {
        self.lock_links()
            .values()
            .filter(|link| !link.is_dead())
            .map(observe)
            .collect()
    }

    fn lock_links(&self) -> std::sync::MutexGuard<'_, HashMap<u64, PeerLink>> {
        match self.links.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        }
    }

    pub fn counters(&self) -> Arc<DataPlaneCounters> {
        self.counters.clone()
    }

    pub fn closing(&self) -> bool {
        self.closing.load(Ordering::Relaxed)
    }

    pub fn close(&self) {
        self.closing.store(true, Ordering::SeqCst);
    }

    fn peer_delivery(
        &self,
        rid: u64,
        peer: NodeAddr,
        revision: u64,
        channel_closing: Arc<AtomicBool>,
    ) -> crate::peer::link::FrameDelivery {
        let tap = self.tap.clone();
        let local_node = self.local_node();
        let counters = self.counters.clone();
        let admission = self.admission.clone();
        let active_deliveries = self.active_deliveries.clone();
        let handle = tokio::runtime::Handle::current();
        Arc::new(move |frame: &[u8]| -> bool {
            if !accepts_ingress(frame, &peer, &local_node) {
                counters.invalid_frames.fetch_add(1, Ordering::Relaxed);
                debug!(rid, bytes = frame.len(), "ingress frame rejected");
                return true;
            }
            handle.block_on(async {
                let _delivery_guard = active_deliveries.read().await;
                let current = admission
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .current(rid);
                !channel_closing.load(Ordering::Acquire)
                    && current == (revision, true)
                    && account_tap_write(tap.write_frame(frame).await, &counters, rid)
            })
        })
    }

    pub async fn open_link<R, W>(
        &self,
        r: R,
        w: W,
        remote_rid: u64,
        remote_vip: [u8; 4],
        secret: PeerSecret,
    ) -> Result<u64>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        self.open_link_with_route(r, w, remote_rid, remote_vip, secret, None)
            .await
    }

    pub(crate) async fn open_link_with_route<R, W>(
        &self,
        r: R,
        w: W,
        remote_rid: u64,
        remote_vip: [u8; 4],
        secret: PeerSecret,
        route: Option<&'static str>,
    ) -> Result<u64>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let revision = self.admission_revision(remote_rid)?;
        let args = PeerLinkParams {
            own_rid: self.current_own_rid(),
            peer_rid: remote_rid,
            own_vip: self.local_node().vip,
            peer_vip: remote_vip,
            secret,
        };
        self.negotiate_link(
            r,
            w,
            crate::peer::link::HandshakeRole::Opener,
            args,
            revision,
            route,
            None,
        )
        .await
    }

    pub async fn accept_link<R, W>(
        &self,
        r: R,
        w: W,
        remote_rid: u64,
        remote_vip: [u8; 4],
        secret: PeerSecret,
    ) -> Result<u64>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let revision = self.admission_revision(remote_rid)?;
        self.accept_link_with_route(r, w, remote_rid, remote_vip, secret, revision, None, None)
            .await
    }

    pub(crate) async fn accept_link_with_route<R, W>(
        &self,
        r: R,
        w: W,
        remote_rid: u64,
        remote_vip: [u8; 4],
        secret: PeerSecret,
        revision: u64,
        route: Option<&'static str>,
        replaces_before: Option<Instant>,
    ) -> Result<u64>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let args = PeerLinkParams {
            own_rid: self.current_own_rid(),
            peer_rid: remote_rid,
            own_vip: self.local_node().vip,
            peer_vip: remote_vip,
            secret,
        };
        self.negotiate_link(
            r,
            w,
            crate::peer::link::HandshakeRole::Responder,
            args,
            revision,
            route,
            replaces_before,
        )
        .await
    }

    pub(crate) async fn negotiate_link<R, W>(
        &self,
        r: R,
        w: W,
        role: crate::peer::link::HandshakeRole,
        args: PeerLinkParams,
        revision: u64,
        route: Option<&'static str>,
        replaces_before: Option<Instant>,
    ) -> Result<u64>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let (channel, closing) = PeerLink::negotiate(r, w, role, &args).await?;
        self.register_negotiated_channel(
            channel,
            args.own_rid,
            args.peer_rid,
            args.peer_vip,
            closing,
            revision,
            route,
            replaces_before,
        )
    }

    pub(crate) fn admission_revision(&self, rid: u64) -> Result<u64> {
        let admission = self.admission.lock().unwrap_or_else(|e| e.into_inner());
        let (revision, allowed) = admission.current(rid);
        anyhow::ensure!(allowed, "the peer lost network authorization");
        Ok(revision)
    }

    pub(crate) async fn revoke_admission(&self, rid: u64) {
        {
            let mut admission = self.admission.lock().unwrap_or_else(|e| e.into_inner());
            admission.revoke(rid);
            self.remove(rid);
        }
        drop(self.active_deliveries.write().await);
    }

    pub(crate) fn restore_admission(&self, rid: u64) {
        self.admission
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .admit(rid);
    }

    /// `replaces_before` is when the offer of this channel arrived. An older live link gives way
    /// to it, because an authorized peer only negotiates again after it gave up that link or to
    /// change the transport. A link that is newer than the offer stays: of two connections that
    /// were negotiated at the same time only the first counts.
    pub(crate) fn register_negotiated_channel<R, W>(
        &self,
        channel: crate::peer::channel::PeerChannel<crate::peer::link::CancellableReader<R>, W>,
        own_rid: u64,
        rid: u64,
        vip: [u8; 4],
        closing: Arc<AtomicBool>,
        revision: u64,
        route: impl Into<Option<&'static str>>,
        replaces_before: impl Into<Option<Instant>>,
    ) -> Result<u64>
    where
        R: Read + Send + 'static,
        W: Write + Send + 'static,
    {
        let admission = self.admission.lock().unwrap_or_else(|e| e.into_inner());
        let current = admission.current(rid);
        anyhow::ensure!(current == (revision, true), "peer admission changed");
        let mut links = self.lock_links();
        anyhow::ensure!(
            !self.closing() && self.current_own_rid() == own_rid,
            "data plane changed during the negotiation"
        );
        let replaces_before = replaces_before.into();
        anyhow::ensure!(
            !links.get(&rid).is_some_and(|link| !link.is_dead()
                && replaces_before.is_none_or(|offered| link.since >= offered)),
            "peer {rid} is already registered"
        );
        let others = links
            .iter()
            .filter(|(other, link)| **other != rid && !link.is_dead());
        anyhow::ensure!(
            vip != self.own_vip() && !others.clone().any(|(_, link)| link.vip == vip),
            "VIP {vip:?} already belongs to another node"
        );
        anyhow::ensure!(
            others.count() < self.max_links,
            "limit of {} peer links reached",
            self.max_links
        );
        let channel_closing = closing.clone();
        let mut link = PeerLink::start_channel(channel, own_rid, rid, vip, closing, |mac| {
            Some(self.peer_delivery(rid, NodeAddr::new(mac, vip), revision, channel_closing))
        });
        link.route = route.into();
        links.insert(rid, link);
        Ok(rid)
    }

    pub fn register(&self, link: PeerLink) -> u64 {
        let rid = link.rid;
        info!(
            rid,
            mac = ?link.peer_mac,
            vip = ?link.vip,
            version = link.version,
            "peer link registered in the data plane"
        );
        self.lock_links().insert(rid, link);
        rid
    }

    pub fn remove(&self, rid: u64) -> Option<PeerLink> {
        self.lock_links().remove(&rid)
    }

    pub fn link(&self, rid: u64) -> Option<PeerLinkSnapshot> {
        self.view(rid)
    }

    pub fn from_local(&self, frame: &[u8]) -> usize {
        if self.closing() {
            return 0;
        }
        let destination = classify(frame, &self.local_node());
        if destination == FrameTarget::Discard {
            self.counters.invalid_frames.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let mut links = self.lock_links();
        let targets: Vec<u64> = links
            .iter()
            .filter(|(_, p)| !p.is_dead() && destination.accepts(&NodeAddr::new(p.peer_mac, p.vip)))
            .map(|(rid, _)| *rid)
            .collect();
        if targets.is_empty() {
            return 0;
        }
        let mut sent_count = 0usize;
        for rid in targets {
            if let Some(link) = links.get_mut(&rid) {
                if link.enqueue(frame.to_vec()) {
                    sent_count += 1;
                    self.counters
                        .frames_dispatched
                        .fetch_add(1, Ordering::Relaxed);
                } else {
                    self.counters.link_drops.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        sent_count
    }

    pub fn reap_dead(&self) -> Vec<u64> {
        self.reap_dead_links().iter().map(|link| link.rid).collect()
    }

    pub(crate) fn reap_dead_links(&self) -> Vec<LinkObservation> {
        let mut dead = Vec::new();
        self.lock_links().retain(|_, link| {
            if link.is_dead() {
                dead.push(observe(link));
                false
            } else {
                true
            }
        });
        dead
    }

    /// A read error closes the plane so the daemon never reports a healthy plane
    /// over a dead interface.
    pub fn spawn_tap_reader(
        self: Arc<Self>,
        running: Arc<AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        let tap = self.tap.clone();
        let counters = self.counters.clone();
        let plane = self.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; tap.mtu + 64];
            loop {
                if !running.load(Ordering::SeqCst) || plane.closing() {
                    break;
                }
                match timeout(TAP_STALL_TIMEOUT, tap.device.read_frame(&mut buf)).await {
                    Ok(Ok(n)) => {
                        counters.frames_read.fetch_add(1, Ordering::Relaxed);
                        if n > 0 {
                            plane.from_local(&buf[..n]);
                        }
                    }
                    Ok(Err(e)) => {
                        warn!(error = %e, "TAP read failed: stopping the reader");
                        plane.close();
                        break;
                    }
                    Err(_) => {
                        counters.tap_stalls.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        })
    }
}

fn observe(link: &PeerLink) -> LinkObservation {
    LinkObservation {
        rid: link.rid,
        route: link.route,
        since: link.since,
        rtt: link.health.last(),
    }
}

#[cfg(test)]
mod from_local_tests {
    use super::*;
    use crate::ethernet::Mac;

    pub const MAC_A: Mac = [0x02, 0x1a, 26, 0, 0, 1];
    pub const MAC_B: Mac = [0x02, 0x1a, 26, 0, 0, 2];
    pub const VIP_A: [u8; 4] = [26, 0, 0, 1];
    pub const VIP_B: [u8; 4] = [26, 0, 0, 2];

    fn node(mac: [u8; 6], vip: [u8; 4]) -> NodeAddr {
        NodeAddr::new(mac, vip)
    }

    fn ip_frame(src_mac: Mac, dst_mac: Mac, src_ip: [u8; 4], dst_ip: [u8; 4]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&20u16.to_be_bytes());
        ip[8] = 64;
        ip[12..16].copy_from_slice(&src_ip);
        ip[16..20].copy_from_slice(&dst_ip);
        let ck = checksum(&ip);
        ip[10..12].copy_from_slice(&ck.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame
    }

    fn test_local_tap() -> Arc<LocalTap> {
        let (tap, _endpoint) = crate::tunnel::tap::MockTap::new();
        Arc::new(LocalTap {
            device: Arc::new(crate::tunnel::tap::AnyTap::Mock(tap)),
            mtu: 1500,
        })
    }

    async fn negotiate_link(plane: &DataPlane, rid: u64, vip: [u8; 4]) -> Result<u64> {
        use crate::peer::link::{split_tcp, PeerLinkParams};
        let secret = PeerSecret::new(vec![9; 32]).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0")?;
        let near = std::net::TcpStream::connect(listener.local_addr()?)?;
        let (r, w) = split_tcp(listener.accept()?.0)?;
        let remote = tokio::spawn(PeerLink::accept(
            r,
            w,
            PeerLinkParams {
                own_rid: rid,
                peer_rid: 1,
                own_vip: vip,
                peer_vip: VIP_A,
                secret: secret.clone(),
            },
        ));
        let (r, w) = split_tcp(near)?;
        let opened = plane.open_link(r, w, rid, vip, secret).await;
        if let Ok(Ok(link)) = remote.await {
            std::mem::forget(link);
        }
        opened
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn links_are_bounded_and_keep_one_vip_each() {
        let mut plane = DataPlane::new(node(MAC_A, VIP_A), 1, test_local_tap());
        plane.max_links = 2;
        assert!(
            negotiate_link(&plane, 5001, VIP_A).await.is_err(),
            "own VIP"
        );
        negotiate_link(&plane, 5001, [26, 0, 0, 11]).await.unwrap();
        assert!(
            negotiate_link(&plane, 5002, [26, 0, 0, 11]).await.is_err(),
            "VIP of another peer"
        );
        negotiate_link(&plane, 5002, [26, 0, 0, 12]).await.unwrap();
        assert!(
            negotiate_link(&plane, 5003, [26, 0, 0, 13]).await.is_err(),
            "limit"
        );
        plane.remove(5002);
        negotiate_link(&plane, 5003, [26, 0, 0, 13])
            .await
            .expect("a closed link frees its place");
        assert_eq!(plane.rids().len(), 2);
        plane.close();
        plane.remove(5001);
        plane.remove(5003);
    }

    #[test]
    fn from_local_rejects_frame_from_foreign_source() {
        let plane = DataPlane::new(node(MAC_A, VIP_A), 1, test_local_tap());
        let sent_count = plane.from_local(&ip_frame(MAC_B, MAC_A, VIP_B, VIP_A));
        assert_eq!(
            sent_count, 0,
            "a frame whose source is not this node must not leave through from_local (anti-reflection)"
        );
    }

    #[test]
    fn from_local_without_links_dispatches_nothing() {
        let plane = DataPlane::new(node(MAC_A, VIP_A), 1, test_local_tap());
        let sent_count = plane.from_local(&ip_frame(MAC_A, MAC_B, VIP_A, VIP_B));
        assert_eq!(sent_count, 0, "without peers there is no destination");
        assert_eq!(
            plane.counters().frames_dispatched.load(Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn from_local_drops_invalid_frame_before_any_send() {
        let plane = DataPlane::new(node(MAC_A, VIP_A), 1, test_local_tap());
        let garbage = vec![0x00u8; 4];
        assert_eq!(plane.from_local(&garbage), 0);
        assert_eq!(
            plane.counters().invalid_frames.load(Ordering::Relaxed),
            1,
            "an invalid frame must count as invalid, not as dispatched"
        );
    }

    #[test]
    fn from_local_does_not_count_dispatch_when_closed() {
        let plane = DataPlane::new(node(MAC_A, VIP_A), 1, test_local_tap());
        plane.close();
        let sent_count = plane.from_local(&ip_frame(MAC_A, MAC_B, VIP_A, VIP_B));
        assert_eq!(sent_count, 0, "a closed plane does not dispatch");
        assert_eq!(
            plane.counters().frames_dispatched.load(Ordering::Relaxed),
            0
        );
    }
}
