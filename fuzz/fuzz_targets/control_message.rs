#![no_main]
use libfuzzer_sys::fuzz_target;
use rustmin_vpn::protocol::control::{ip_from_text, ServerMessage};
use rustmin_vpn::protocol::tlv::TlvMessage;
use rustmin_vpn::session::control::{ControlEvent, ControlStateMachine};

fuzz_target!(|data: &[u8]| {
    if let Ok(message) = TlvMessage::parse(data) {
        let encoded = message.try_to_bytes().expect("a parsed message re-encodes");
        assert_eq!(
            TlvMessage::parse(&encoded).expect("the re-encoding parses").try_to_bytes().unwrap(),
            encoded
        );
    }
    if let Ok(message) = ServerMessage::from_bytes(data) {
        let _ = (message.opcode(), message.broker_cid(), message.short_name());
        let _ = format!("{message:?}");
        let mut machine = ControlStateMachine::new();
        assert!(
            machine.handle_event(ControlEvent::ServerMessage(message)).is_err(),
            "server messages are refused before the session is active"
        );
    }
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = ip_from_text(text);
    }
});
