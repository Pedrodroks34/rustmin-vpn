use rustmin_vpn::relay::tcp::{
    Hello, PairingResponse, TcpRelayError, Ticket, HELLO_KIND, HELLO_LEN, HELLO_PARAMETER,
    PAIRED_RESPONSE_KIND, TICKET_LEN, TICKET_RELAY_PORT,
};
use std::time::Duration;

#[test]
fn relay_port_matches_reference() {
    assert_eq!(TICKET_RELAY_PORT, 17302);
}

#[test]
fn ticket_and_hello_sizes_match_reference() {
    assert_eq!(TICKET_LEN, 256);
    assert_eq!(HELLO_LEN, 288, "the body of the hello has 288 bytes");
    assert_eq!(HELLO_LEN, HELLO_BODY_SIZE);
    assert_eq!(
        HELLO_LEN + 4,
        292,
        "with the 4-byte length, it is 292 on the wire"
    );
}

const HELLO_BODY_SIZE: usize = 12 + 12 + 8 + TICKET_LEN;

#[test]
fn hello_carries_kind_param_and_256_byte_ticket() {
    let ticket = Ticket([0x5a; TICKET_LEN]);
    let hello = Hello {
        kind: HELLO_KIND,
        parameter: HELLO_PARAMETER,
        ticket,
    };
    let bytes = hello.to_bytes();
    assert_eq!(bytes.len(), HELLO_LEN);
    assert_eq!(hello.ticket.len(), TICKET_LEN);
}

#[test]
fn refused_pairing_is_typed() {
    let refusal = TcpRelayError::PairingRefused(3);
    let text = refusal.to_string();
    assert!(text.contains("refused"), "got: {text}");
    assert!(text.contains('3'), "the refusal type must appear: {text}");
}

#[test]
fn accepted_pairing_differs_from_refusal() {
    let accepted = PairingResponse {
        kind: PAIRED_RESPONSE_KIND,
    };
    assert!(accepted.is_paired(), "kind 2 means paired");

    let refused = PairingResponse { kind: 3 };
    assert!(!refused.is_paired(), "type 3 means refusal");
}

#[test]
fn pairing_response_survives_roundtrip() {
    let accepted = PairingResponse {
        kind: PAIRED_RESPONSE_KIND,
    };
    let back = PairingResponse::from_bytes(&accepted.to_bytes()).unwrap();
    assert_eq!(back.kind, PAIRED_RESPONSE_KIND);
    assert!(back.is_paired());
}

#[tokio::test]
async fn unreachable_relay_returns_typed_error_never_success() {
    let ticket = Ticket([0x5a; TICKET_LEN]);
    let destination = "127.0.0.1:1";
    let result = rustmin_vpn::relay::tcp::relay_connect_raw(
        destination,
        &ticket,
        Duration::from_millis(400),
    )
    .await;
    let error = result
        .map(|_| ())
        .expect_err("a nonexistent relay must not pair");
    let text = error.to_string().to_lowercase();
    assert!(
        text.contains("refused")
            || text.contains("timeout")
            || text.contains("the time for the relay"),
        "unexpected error: {text}"
    );
}
