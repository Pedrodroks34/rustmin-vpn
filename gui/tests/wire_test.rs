use rustmin_gui::backend::wire::{
    decode_response, encode_request, handshake_bytes, parse_handshake, IpcCommand, IpcResponse,
    HANDSHAKE_SIZE, MAX_REQUEST, MAX_RESPONSE,
};

#[test]
fn handshake_has_25_bytes_with_the_contract_magic() {
    let b = handshake_bytes(4242);
    assert_eq!(b.len(), HANDSHAKE_SIZE);
    assert_eq!(u32::from_le_bytes([b[0], b[1], b[2], b[3]]), 0x0000_0004);
    assert_eq!(u32::from_le_bytes([b[4], b[5], b[6], b[7]]), 0x0000_0001);
    assert_eq!(u32::from_le_bytes([b[8], b[9], b[10], b[11]]), 4242);
    assert_eq!(u32::from_le_bytes([b[12], b[13], b[14], b[15]]), 0);
    assert_eq!(
        u32::from_le_bytes([b[16], b[17], b[18], b[19]]),
        0x0000_0080
    );
    assert_eq!(
        u32::from_le_bytes([b[20], b[21], b[22], b[23]]),
        0x0000_0001
    );
    assert_eq!(b[24], 0x01);
    assert!(parse_handshake(&b).is_ok());
}

#[test]
fn handshake_rejected_for_wrong_magic() {
    let mut b = handshake_bytes(1);
    b[0] = 0x99;
    assert!(parse_handshake(&b).is_err());

    let short: [u8; 24] = handshake_bytes(1)[..24].try_into().unwrap();
    assert!(parse_handshake(&short).is_err());
}

#[test]
fn query_status_request_has_the_contract_format() {
    let bytes = encode_request(&IpcCommand::QueryStatus).unwrap();
    assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), 0x03f6);
    let size = u32::from_le_bytes([bytes[2], bytes[3], bytes[4], bytes[5]]) as usize;
    assert_eq!(size, bytes.len() - 6);
    let body = std::str::from_utf8(&bytes[6..]).unwrap();
    assert_eq!(
        body, "\"QueryStatus\"",
        "the daemon writes a variant without fields as a plain string"
    );
}

#[test]
fn command_id_matches_the_contract_table() {
    assert_eq!(
        IpcCommand::SwitchPower { enable: true }.command_id(),
        0x03ec
    );
    assert_eq!(
        IpcCommand::JoinNetwork {
            network_name: "home".to_string(),
            password: "fixture-not-a-credential".to_string()
        }
        .command_id(),
        0x03ed
    );
    assert_eq!(
        IpcCommand::CreateNetwork {
            network_name: "home".to_string(),
            password: "fixture-not-a-credential".to_string()
        }
        .command_id(),
        0x03ee
    );
    assert_eq!(IpcCommand::Disconnect.command_id(), 0x03ef);
    assert_eq!(
        IpcCommand::LeaveNetwork { network_id: 1 }.command_id(),
        0x03f0
    );
    assert_eq!(IpcCommand::EnumNetworks.command_id(), 0x03f1);
    assert_eq!(IpcCommand::GetNodeInfo { node_id: 1 }.command_id(), 0x03f2);
    assert_eq!(IpcCommand::QueryStatus.command_id(), 0x03f6);
    assert_eq!(
        IpcCommand::SearchNetworks {
            query: String::new(),
            cursor: 0
        }
        .command_id(),
        0x03f8
    );
    assert_eq!(IpcCommand::ListPeers.command_id(), 0x03ff);
    assert_eq!(
        IpcCommand::PeerSessionStatus { rid: 1 }.command_id(),
        0x0400
    );
    assert_eq!(
        IpcCommand::InitiatePeerHandshake { rid: 1 }.command_id(),
        0x0401
    );
    assert_eq!(IpcCommand::DataPlaneStatus.command_id(), 0x0406);
    assert_eq!(IpcCommand::NodeAddress.command_id(), 0x0407);
    assert_eq!(IpcCommand::PeerDetail { rid: 1 }.command_id(), 0x0408);
    assert_eq!(
        IpcCommand::ConnectPeerViaBroker { rid: 1 }.command_id(),
        0x0409
    );
}

#[test]
fn connect_peer_via_broker_request_has_the_daemon_format() {
    let cmd = IpcCommand::ConnectPeerViaBroker { rid: 123_456_789 };
    let bytes = encode_request(&cmd).unwrap();
    assert_eq!(
        u16::from_le_bytes([bytes[0], bytes[1]]),
        0x0409,
        "the id must be IpcCommandId::ConectarParViaBroker of the daemon"
    );
    let body = std::str::from_utf8(&bytes[6..]).unwrap();
    assert_eq!(
        body, r#"{"ConectarParViaBroker":{"rid":123456789}}"#,
        "the form must be the tagged variant that the daemon decodes"
    );
    assert_eq!(cmd.name(), "ConectarParViaBroker");
}

#[test]
fn daemon_error_decodes_with_code_and_message() {
    let raw = br#"{"Error":{"code":503,"message":"data plane not available"}}"#;
    let r = decode_response(raw).unwrap();
    assert_eq!(
        r,
        IpcResponse::Error {
            code: 503,
            message: "data plane not available".to_string()
        }
    );
}

#[test]
fn status_decodes_and_keeps_optional_fields() {
    let raw = br#"{"Status":{"connected":true,"virtual_ip":"26.100.200.1","active_network":"home","peers_online":3}}"#;
    let r = decode_response(raw).unwrap();
    match r {
        IpcResponse::Status {
            connected,
            virtual_ip,
            active_network,
            peers_online,
        } => {
            assert!(connected);
            assert_eq!(virtual_ip.as_deref(), Some("26.100.200.1"));
            assert_eq!(active_network.as_deref(), Some("home"));
            assert_eq!(peers_online, 3);
        }
        _ => panic!("unexpected answer"),
    }
}

#[test]
fn status_decodes_with_new_control_session_field() {
    let raw = br#"{"Status":{"connected":true,"virtual_ip":null,"active_network":null,"peers_online":0,"control_session":"SessionActive"}}"#;
    let r = decode_response(raw).unwrap();
    match r {
        IpcResponse::Status {
            connected,
            peers_online,
            ..
        } => {
            assert!(connected);
            assert_eq!(peers_online, 0);
        }
        _ => panic!("unexpected answer"),
    }
}

#[test]
fn status_with_missing_vip_decodes_as_none() {
    let raw = br#"{"Status":{"connected":false,"virtual_ip":null,"active_network":null,"peers_online":0}}"#;
    let r = decode_response(raw).unwrap();
    match r {
        IpcResponse::Status {
            connected,
            virtual_ip,
            peers_online,
            ..
        } => {
            assert!(!connected);
            assert!(virtual_ip.is_none());
            assert_eq!(peers_online, 0);
        }
        _ => panic!("unexpected answer"),
    }
}

#[test]
fn oversized_response_is_rejected() {
    assert!(decode_response(&[0u8; MAX_RESPONSE + 1]).is_err());
    assert!(decode_response(&[0u8; MAX_RESPONSE]).is_err());
}

#[test]
fn garbage_returns_protocol_error_not_panic() {
    assert!(decode_response(b"not json").is_err());
    assert!(decode_response(b"").is_err());
}

#[test]
fn request_over_the_limit_is_rejected_with_message() {
    let cmd = IpcCommand::CreateNetwork {
        network_name: "x".repeat(MAX_REQUEST),
        password: "y".to_string(),
    };
    let error = encode_request(&cmd).expect_err("must be over the limit");
    assert!(error.contains("the request is over"), "got: {error}");
}
