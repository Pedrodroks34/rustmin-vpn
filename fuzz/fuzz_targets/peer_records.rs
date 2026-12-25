#![no_main]
use libfuzzer_sys::fuzz_target;
use rustmin_vpn::peer::channel::{
    decode, parse_service_message, PeerMessage, MAX_PEER_FRAME_LEN, MIN_FRAME_LEN,
};
use rustmin_vpn::peer::direct_tcp::Preamble;
use rustmin_vpn::peer::direct_udp::Punch;

fuzz_target!(|data: &[u8]| {
    if let Ok(PeerMessage::Frames(frames)) = decode(data) {
        assert!(!frames.is_empty());
        for frame in frames {
            assert!((MIN_FRAME_LEN..=MAX_PEER_FRAME_LEN).contains(&frame.len()));
        }
    }
    for step in 1..=3 {
        let _ = parse_service_message(step, data);
    }
    let _ = Preamble::from_bytes(data);
    if let [a, b, rest @ ..] = data {
        let _ = Punch::from_bytes(rest, u16::from_be_bytes([*a, *b]));
    }
});
