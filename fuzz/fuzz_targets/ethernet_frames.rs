#![no_main]
use libfuzzer_sys::fuzz_target;
use rustmin_vpn::datapath::{accepts_ingress, classify, FrameTarget};
use rustmin_vpn::ethernet::{self, NodeAddr};
use rustmin_vpn::tunnel::{Ip4, L3Bridge, Mac};

fn node(mac: [u8; 6], vip: [u8; 4]) -> NodeAddr {
    NodeAddr { mac, vip }
}

fuzz_target!(|data: &[u8]| {
    let peer = node([2, 0x50, 26, 1, 2, 3], [26, 1, 2, 3]);
    let local = node([2, 0x50, 26, 9, 9, 9], [26, 9, 9, 9]);
    if accepts_ingress(data, &peer, &local) {
        assert_eq!(ethernet::source_mac(data), peer.mac, "source MAC spoofing");
        match u16::from_be_bytes([data[12], data[13]]) {
            0x0800 => assert_eq!(data[26..30], peer.vip, "source IPv4 spoofing"),
            0x0806 => {
                assert_eq!(data[22..28], peer.mac, "ARP sender MAC spoofing");
                assert_eq!(data[28..32], peer.vip, "ARP sender IPv4 spoofing");
            }
            other => panic!("EtherType {other:#06x} must not reach the TAP"),
        }
    }
    if let FrameTarget::Node { vip: None, mac: None } = classify(data, &peer) {
        panic!("a unicast frame without a destination");
    }
    let _ = ethernet::parse_arp(data);
    let _ = ethernet::parse_ipv4(data);
    let mut bridge = L3Bridge::init(Mac(local.mac), Ip4(local.vip));
    let mut out = [0u8; 2048];
    let _ = bridge.to_ip(data);
    let _ = bridge.from_ip(data, &mut out);
    while bridge.next_local(&mut out).is_some() {}
});
