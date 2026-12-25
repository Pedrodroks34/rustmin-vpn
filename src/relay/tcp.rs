use crate::Result;
use std::time::Duration;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const TICKET_RELAY_PORT: u16 = 17302;
pub const TICKET_LEN: usize = 256;
pub const HELLO_KIND: u32 = 1;
pub const HELLO_PARAMETER: u32 = 2;
pub const HELLO_LEN: usize = 12 + 12 + 8 + TICKET_LEN;

#[derive(Debug, Error)]
pub enum TcpRelayError {
    #[error("malformed hello: expected type=1 parameter=2 ticket=256 bytes")]
    MalformedHello,
    #[error("malformed pairing answer: 0x010001DF expected")]
    MalformedResponse,
    #[error("the relay refused the pairing: type={0}")]
    PairingRefused(u32),
    #[error("the time for the relay is over")]
    Timeout,
    #[error("I/O error on the relay: {0}")]
    Io(std::io::Error),
}

impl Ticket {
    pub fn try_from_bytes(bytes: &[u8]) -> std::result::Result<Self, TcpRelayError> {
        if bytes.len() != TICKET_LEN {
            return Err(TcpRelayError::MalformedHello);
        }
        let mut b = [0u8; TICKET_LEN];
        b.copy_from_slice(bytes);
        Ok(Self(b))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ticket(pub [u8; TICKET_LEN]);

impl Ticket {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }
}

pub const PAIRED_RESPONSE_KIND: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PairingResponse {
    pub kind: u32,
}

impl PairingResponse {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoder = crate::protocol::tlv::TlvEncoder::new();
        encoder
            .int32(crate::protocol::control::TAG_RELAY_KIND, self.kind)
            .expect("response kind");
        encoder.into_inner()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TcpRelayError> {
        let msg = crate::protocol::tlv::TlvMessage::parse(bytes)
            .map_err(|_| TcpRelayError::MalformedResponse)?;
        let kind = msg
            .get_u32(crate::protocol::control::TAG_RELAY_KIND)
            .ok_or(TcpRelayError::MalformedResponse)?;
        Ok(Self { kind })
    }

    pub fn is_paired(&self) -> bool {
        self.kind == PAIRED_RESPONSE_KIND
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hello {
    pub kind: u32,
    pub parameter: u32,
    pub ticket: Ticket,
}

impl Hello {
    pub fn from_ticket(ticket: &Ticket) -> Self {
        Self {
            kind: HELLO_KIND,
            parameter: HELLO_PARAMETER,
            ticket: ticket.clone(),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut encoder = crate::protocol::tlv::TlvEncoder::new();
        encoder
            .int32(crate::protocol::control::TAG_RELAY_KIND, self.kind)
            .expect("hello kind");
        encoder
            .int32(
                crate::protocol::control::TAG_RELAY_PARAMETER,
                self.parameter,
            )
            .expect("hello parameter");
        encoder
            .buffer(crate::protocol::control::TAG_TICKET, &self.ticket.0)
            .expect("hello ticket");
        encoder.into_inner()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, TcpRelayError> {
        let msg = crate::protocol::tlv::TlvMessage::parse(bytes)
            .map_err(|_| TcpRelayError::MalformedHello)?;
        let kind = msg
            .get_u32(crate::protocol::control::TAG_RELAY_KIND)
            .ok_or(TcpRelayError::MalformedHello)?;
        let parameter = msg
            .get_u32(crate::protocol::control::TAG_RELAY_PARAMETER)
            .ok_or(TcpRelayError::MalformedHello)?;
        let ticket = msg
            .get_buffer(crate::protocol::control::TAG_TICKET)
            .ok_or(TcpRelayError::MalformedHello)?;
        if ticket.len() != TICKET_LEN {
            return Err(TcpRelayError::MalformedHello);
        }
        let arr: [u8; TICKET_LEN] = ticket
            .to_vec()
            .try_into()
            .map_err(|_| TcpRelayError::MalformedHello)?;
        Ok(Self {
            kind,
            parameter,
            ticket: Ticket(arr),
        })
    }
}

pub const MAX_RELAY_RESPONSE_LEN: usize = 4096;

/// Pairs with the relay and returns the **raw** socket halves.
///
/// The relay is a byte channel: only the hello and the pairing response are framed
/// (`u32be ‖ body`); afterwards the socket carries peer-protocol bytes unframed.
pub async fn relay_connect_raw(
    addr: &str,
    ticket: &Ticket,
    timeout: Duration,
) -> Result<(std::net::TcpStream, std::net::TcpStream)> {
    let mut stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| TcpRelayError::Timeout)??;

    let hello = Hello::from_ticket(ticket).to_bytes();
    let mut frame = Vec::with_capacity(4 + hello.len());
    frame.extend_from_slice(&(hello.len() as u32).to_be_bytes());
    frame.extend_from_slice(&hello);
    tokio::time::timeout(timeout, stream.write_all(&frame))
        .await
        .map_err(|_| TcpRelayError::Timeout)??;

    let mut header = [0u8; 4];
    tokio::time::timeout(timeout, stream.read_exact(&mut header))
        .await
        .map_err(|_| TcpRelayError::Timeout)??;
    let body = u32::from_be_bytes(header) as usize;
    if body == 0 || body > MAX_RELAY_RESPONSE_LEN {
        return Err(TcpRelayError::MalformedResponse.into());
    }
    let mut response = vec![0u8; body];
    tokio::time::timeout(timeout, stream.read_exact(&mut response))
        .await
        .map_err(|_| TcpRelayError::Timeout)??;
    check_pairing(&response)?;

    let reader = stream.into_std()?;
    reader.set_nonblocking(false)?;
    reader.set_read_timeout(Some(timeout))?;
    reader.set_write_timeout(Some(timeout))?;
    let writer = reader.try_clone()?;
    Ok((reader, writer))
}

pub fn check_pairing(payload: &[u8]) -> Result<(), TcpRelayError> {
    let response = PairingResponse::from_bytes(payload)?;
    if !response.is_paired() {
        return Err(TcpRelayError::PairingRefused(response.kind));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_has_the_reference_tlv_layout() {
        let mut ticket = [0u8; TICKET_LEN];
        for (i, b) in ticket.iter_mut().enumerate() {
            *b = i as u8;
        }
        let ticket = Ticket(ticket);
        let hello = Hello::from_ticket(&ticket);
        let bytes = hello.to_bytes();

        let mut expected = Vec::new();
        expected.extend_from_slice(&4u32.to_be_bytes());
        expected.extend_from_slice(&crate::protocol::control::TAG_RELAY_KIND.0.to_be_bytes());
        expected.extend_from_slice(&HELLO_KIND.to_be_bytes());
        expected.extend_from_slice(&4u32.to_be_bytes());
        expected.extend_from_slice(
            &crate::protocol::control::TAG_RELAY_PARAMETER
                .0
                .to_be_bytes(),
        );
        expected.extend_from_slice(&HELLO_PARAMETER.to_be_bytes());
        expected.extend_from_slice(&(TICKET_LEN as u32).to_be_bytes());
        expected.extend_from_slice(&crate::protocol::control::TAG_TICKET.0.to_be_bytes());
        expected.extend_from_slice(&ticket.0);
        assert_eq!(bytes.len(), 288, "12 + 12 + 8 + 256 bytes of TLV body");
        assert_eq!(bytes, expected, "the hello must be TLV, not raw bytes");

        let decoded = Hello::from_bytes(&bytes).expect("round trip");
        assert_eq!(decoded, hello);
    }

    #[test]
    fn pairing_response_requires_kind_2() {
        let paired = PairingResponse {
            kind: PAIRED_RESPONSE_KIND,
        }
        .to_bytes();
        assert!(check_pairing(&paired).is_ok(), "kind 2 is paired");

        for refused_kind in [1u32, 3, 99] {
            let body = PairingResponse { kind: refused_kind }.to_bytes();
            let error =
                check_pairing(&body).expect_err(&format!("kind {refused_kind} must be a refusal"));
            assert!(
                matches!(error, TcpRelayError::PairingRefused(t) if t == refused_kind),
                "unexpected error: {error}"
            );
        }
    }

    #[test]
    fn pairing_response_rejects_garbage() {
        assert!(check_pairing(&[]).is_err(), "empty is not a response");
        assert!(
            check_pairing(&[0u8; 4]).is_err(),
            "truncated is not a response"
        );
    }

    #[test]
    fn malformed_hello_error() {
        let err = Hello::from_bytes(&[0u8; 10]).unwrap_err();
        assert!(matches!(err, TcpRelayError::MalformedHello));
    }
}
