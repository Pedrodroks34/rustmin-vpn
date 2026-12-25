use rustmin_vpn::client::identity::DeviceIdentity;
use rustmin_vpn::daemon::ipc::IpcCommand;
use rustmin_vpn::datapath::accepts_ingress;
use rustmin_vpn::ethernet::{self, NodeAddr};
use rustmin_vpn::protocol::framing::{FrameParser, FramedPacket};
use rustmin_vpn::protocol::tlv::{TlvMessage, TlvRecord};

const CASES: u64 = 20_000;

struct Generator(u64);

impl Generator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, limit: usize) -> usize {
        (self.next() % limit as u64) as usize
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }

    fn bytes(&mut self, max: usize) -> Vec<u8> {
        let len = self.below(max + 1);
        (0..len).map(|_| self.next() as u8).collect()
    }

    fn pick<T: Copy>(&mut self, options: &[T]) -> T {
        options[self.below(options.len())]
    }

    fn mostly<T: Copy>(&mut self, usual: T, others: &[T]) -> T {
        if self.chance(4) {
            self.pick(others)
        } else {
            usual
        }
    }
}

fn for_each_case(cases: u64, mut check: impl FnMut(&mut Generator)) {
    for case in 1..=cases {
        let mut generator = Generator(case.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let result =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check(&mut generator)));
        if let Err(cause) = result {
            eprintln!("failing case: {case}");
            std::panic::resume_unwind(cause);
        }
    }
}

fn node(last: u8) -> NodeAddr {
    let vip = [26, 7, 7, last];
    NodeAddr::new(ethernet::mac_for_vip(vip), vip)
}

struct Fields {
    destination_mac: [u8; 6],
    source_mac: [u8; 6],
    sender_mac: [u8; 6],
    source_ip: [u8; 4],
    destination_ip: [u8; 4],
}

fn ipv4_frame(fields: &Fields, payload: &[u8]) -> Vec<u8> {
    let mut frame = vec![0u8; 34];
    ethernet::write_ethernet_header(
        &mut frame,
        fields.destination_mac,
        fields.source_mac,
        0x0800,
    );
    ethernet::write_ipv4_header(
        &mut frame[14..],
        fields.source_ip,
        fields.destination_ip,
        17,
        payload.len(),
    );
    let sum = ethernet::checksum(&frame[14..34]);
    frame[24..26].copy_from_slice(&sum.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

fn arp_frame(fields: &Fields, operation: u16) -> Vec<u8> {
    let mut frame = vec![0u8; 14];
    ethernet::write_ethernet_header(
        &mut frame,
        fields.destination_mac,
        fields.source_mac,
        0x0806,
    );
    frame.extend_from_slice(&[0, 1, 8, 0, 6, 4]);
    frame.extend_from_slice(&operation.to_be_bytes());
    frame.extend_from_slice(&fields.sender_mac);
    frame.extend_from_slice(&fields.source_ip);
    frame.extend_from_slice(&[0; 6]);
    frame.extend_from_slice(&fields.destination_ip);
    frame
}

#[test]
fn accepted_frames_always_name_the_peer_as_their_source() {
    let (peer, local, other) = (node(2), node(1), node(3));
    let macs = [peer.mac, local.mac, other.mac, [0xff; 6], [0; 6]];
    let vips = [peer.vip, local.vip, other.vip, [255; 4], [224, 0, 2, 60]];
    let (mut accepted, mut refused) = (0u32, 0u32);
    for_each_case(CASES, |g| {
        let fields = Fields {
            destination_mac: g.mostly(local.mac, &macs),
            source_mac: g.mostly(peer.mac, &macs),
            sender_mac: g.mostly(peer.mac, &macs),
            source_ip: g.mostly(peer.vip, &vips),
            destination_ip: g.mostly(local.vip, &vips),
        };
        let is_arp = g.chance(2);
        let frame = if is_arp {
            arp_frame(&fields, g.pick(&[1, 2]))
        } else {
            let payload = g.bytes(64);
            ipv4_frame(&fields, &payload)
        };
        if !accepts_ingress(&frame, &peer, &local) {
            refused += 1;
            return;
        }
        accepted += 1;
        assert_eq!(fields.source_mac, peer.mac);
        assert_eq!(fields.source_ip, peer.vip);
        assert!(!is_arp || fields.sender_mac == peer.mac);
        assert_ne!(fields.destination_mac, other.mac);
        assert_ne!(fields.destination_ip, other.vip);
    });
    assert!(accepted > 1000, "only {accepted} frames were accepted");
    assert!(refused > 1000, "only {refused} frames were refused");
}

#[test]
fn stream_framing_does_not_depend_on_how_the_bytes_arrive() {
    for_each_case(CASES / 10, |g| {
        let mut sent = Vec::new();
        let mut stream = Vec::new();
        for _ in 0..1 + g.below(6) {
            let mut payload = g.bytes(300);
            payload.push(g.next() as u8);
            stream.extend(FramedPacket::new(payload.clone()).unwrap().to_bytes());
            sent.push(payload);
        }
        let mut parser = FrameParser::new();
        let mut received = Vec::new();
        let mut rest = stream.as_slice();
        while !rest.is_empty() {
            let (chunk, tail) = rest.split_at(1 + g.below(rest.len()));
            received.extend(parser.feed(chunk).unwrap().into_iter().map(|f| f.payload));
            rest = tail;
        }
        assert_eq!(received, sent);
        assert_eq!(parser.buffered_len(), 0);
        parser.finish().unwrap();
    });
}

#[test]
fn tlv_records_are_read_back_unchanged_and_never_past_their_end() {
    let mut parsed = 0u32;
    for_each_case(CASES, |g| {
        let value = g.bytes(24);
        let mut encoded = (value.len() as u32).to_be_bytes().to_vec();
        encoded.extend_from_slice(&(g.next() as u32).to_be_bytes());
        encoded.extend_from_slice(&value);
        let own_len = encoded.len();
        encoded.extend(g.bytes(16));

        if let Ok((record, used)) = TlvRecord::parse(&encoded) {
            parsed += 1;
            assert_eq!(used, own_len);
            assert_eq!(record.try_to_bytes().unwrap(), encoded[..own_len]);
        }
        assert!(TlvRecord::parse(&encoded[..g.below(own_len)]).is_err());
    });
    assert!(parsed > 100, "only {parsed} records were valid");
}

#[test]
fn damaged_tlv_messages_are_refused_or_stay_within_their_input() {
    for_each_case(CASES, |g| {
        let mut encoded = Vec::new();
        for _ in 0..1 + g.below(4) {
            let value = g.bytes(12);
            encoded.extend_from_slice(&(value.len() as u32).to_be_bytes());
            encoded.extend_from_slice(&(g.next() as u32).to_be_bytes());
            encoded.extend_from_slice(&value);
        }
        for _ in 0..g.below(4) {
            let at = g.below(encoded.len());
            encoded[at] = g.next() as u8;
        }
        if let Ok(message) = TlvMessage::parse(&encoded) {
            assert!(message.encoded_len() <= encoded.len());
        }
    });
}

#[test]
fn ipc_commands_survive_the_round_trip_and_reject_truncation() {
    for_each_case(CASES / 10, |g| {
        let text: String = (0..g.below(40))
            .filter_map(|_| char::from_u32(g.next() as u32 % 0x3000))
            .collect();
        let command = match g.below(6) {
            0 => IpcCommand::SwitchPower {
                enable: g.chance(2),
            },
            1 => IpcCommand::JoinNetwork {
                network_name: text.clone(),
                password: text,
            },
            2 => IpcCommand::SearchNetworks {
                query: text,
                cursor: g.next(),
            },
            3 => IpcCommand::ManageNetworkKick {
                nid: u128::from(g.next()) << 64 | u128::from(g.next()),
                target_rid: g.next(),
            },
            4 => IpcCommand::SendPeerData {
                rid: g.next(),
                data: g.bytes(200),
            },
            _ => IpcCommand::LeaveNetworkByNid { nid: text },
        };
        let bytes = command.serialize().unwrap();
        assert_eq!(IpcCommand::deserialize(&bytes).unwrap(), command);
        assert!(IpcCommand::deserialize(&bytes[..g.below(bytes.len())]).is_err());
    });
}

#[test]
fn a_stored_identity_is_read_back_unchanged() {
    for_each_case(CASES / 10, |g| {
        let name: String = (0..1 + g.below(30))
            .filter_map(|_| char::from_u32(g.next() as u32 % 0x3000))
            .collect();
        let mut credential = g.bytes(64);
        credential.extend_from_slice(&[1; 6]);
        let mut companion = [0u8; 16];
        companion.iter_mut().for_each(|b| *b = g.next() as u8);
        companion[0] |= 1;
        let identity = DeviceIdentity {
            rid: 1001 + g.next() / 2,
            vip: [26, g.next() as u8, g.next() as u8, 1 + g.below(250) as u8],
            server: [192, 0, 2, g.next() as u8],
            name,
            companion,
            credential,
            legacy_credential: g.chance(2).then(|| vec![7; 8]),
        };
        if !DeviceIdentity::is_valid_name(&identity.name) {
            return;
        }
        let mut stored = Vec::new();
        identity.write_to(&mut stored).unwrap();
        let read = DeviceIdentity::parse(std::str::from_utf8(&stored).unwrap());
        assert!(read.is_ok_and(|read| read == identity));
    });
}
