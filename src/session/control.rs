//! States of the control session that the daemon reports. The connection itself belongs to
//! `client::control_flow`; nothing here reads or writes a socket.

use crate::protocol::control::ServerMessage;
use std::time::{Duration, Instant};
use thiserror::Error;
use tracing::debug;

pub const CONTROL_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
pub const CONTROL_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
pub const CONTROL_MAX_RECONNECT_ATTEMPTS: u32 = 3;

#[derive(Debug, Error)]
pub enum ControlSessionError {
    #[error("the control connection is closed for good")]
    Closed,

    #[error("invalid operation in the current state: {state:?}")]
    InvalidState { state: ControlConnectionState },

    #[error("the control connection is not active or not encrypted (current state: {state:?})")]
    NotActive { state: ControlConnectionState },

    #[error("I/O failure on the connection: {0}")]
    Io(String),

    #[error("unexpected control message in state {state:?}: op={op}")]
    UnexpectedMessage {
        state: ControlConnectionState,
        op: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ControlConnectionState {
    Disconnected,
    Connecting,
    ConnectedUnencrypted,
    VersionExchange,
    SrpHandshake,
    SessionActive,
    Failed(String),
    Closed,
}

#[derive(Debug, Clone)]
pub enum ControlEvent {
    Connect { addr: String },
    VersionExchanged,
    SrpEstablished,
    ServerMessage(ServerMessage),
    KeepaliveSent,
    KeepaliveAckReceived,
    ErrorOccurred { reason: String },
    DisconnectRequested,
    CloseRequested,
    IdleTimeout,
}

#[derive(Debug, Clone)]
pub enum ControlTransition {
    None,
    ChangeState { new_state: ControlConnectionState },
    Fail { reason: String },
    Close,
}

pub struct ControlStateMachine {
    state: ControlConnectionState,
    last_activity: Instant,
    keepalive_due: Instant,
    reconnect_attempts: u32,
}

impl Default for ControlStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl ControlStateMachine {
    pub fn new() -> Self {
        Self {
            state: ControlConnectionState::Disconnected,
            last_activity: Instant::now(),
            keepalive_due: Instant::now() + CONTROL_KEEPALIVE_INTERVAL,
            reconnect_attempts: 0,
        }
    }

    pub fn state(&self) -> &ControlConnectionState {
        &self.state
    }

    pub fn is_active(&self) -> bool {
        self.state == ControlConnectionState::SessionActive
    }

    pub fn reconnect_attempts(&self) -> u32 {
        self.reconnect_attempts
    }

    pub fn handle_event(
        &mut self,
        event: ControlEvent,
    ) -> Result<Vec<ControlTransition>, ControlSessionError> {
        let mut transitions = Vec::new();

        match event {
            ControlEvent::Connect { addr: _ } => {
                let current = self.state.clone();
                match current {
                    ControlConnectionState::Disconnected
                    | ControlConnectionState::Failed(_)
                    | ControlConnectionState::Closed => {}
                    _ => {
                        return Err(ControlSessionError::InvalidState { state: current });
                    }
                }
                transitions.push(ControlTransition::ChangeState {
                    new_state: ControlConnectionState::Connecting,
                });
            }
            ControlEvent::VersionExchanged => {
                let current = self.state.clone();
                // `Connecting` is accepted: the TCP socket is already connected when the version
                // exchange starts.
                if current != ControlConnectionState::ConnectedUnencrypted
                    && current != ControlConnectionState::Connecting
                {
                    return Err(ControlSessionError::InvalidState { state: current });
                }
                transitions.push(ControlTransition::ChangeState {
                    new_state: ControlConnectionState::VersionExchange,
                });
            }
            ControlEvent::SrpEstablished => {
                let current = self.state.clone();
                // `VersionExchange` is accepted: there is no event for the start of the handshake.
                if current != ControlConnectionState::SrpHandshake
                    && current != ControlConnectionState::VersionExchange
                {
                    return Err(ControlSessionError::InvalidState { state: current });
                }
                transitions.push(ControlTransition::ChangeState {
                    new_state: ControlConnectionState::SessionActive,
                });
                self.last_activity = Instant::now();
                self.keepalive_due = Instant::now() + CONTROL_KEEPALIVE_INTERVAL;
                self.reconnect_attempts = 0;
            }
            ControlEvent::ServerMessage(msg) => {
                let current = self.state.clone();
                if !self.is_active() && current != ControlConnectionState::SrpHandshake {
                    // During the SRP handshake control messages arrive as raw handshake payload.
                    return Err(ControlSessionError::UnexpectedMessage {
                        state: current,
                        op: msg.opcode(),
                    });
                }
                let handled = self.handle_server_message(&msg, &mut transitions)?;
                if !handled {
                    return Err(ControlSessionError::UnexpectedMessage {
                        state: current,
                        op: msg.opcode(),
                    });
                }
                self.last_activity = Instant::now();
            }
            ControlEvent::KeepaliveSent => {
                if !self.is_active() {
                    return Err(ControlSessionError::NotActive {
                        state: self.state.clone(),
                    });
                }
                self.keepalive_due = Instant::now() + CONTROL_KEEPALIVE_INTERVAL;
            }
            ControlEvent::KeepaliveAckReceived => {
                self.last_activity = Instant::now();
            }
            ControlEvent::ErrorOccurred { reason } => {
                transitions.push(ControlTransition::Fail { reason });
            }
            ControlEvent::DisconnectRequested => {
                let current = self.state.clone();
                if current == ControlConnectionState::Closed {
                    return Err(ControlSessionError::Closed);
                }
                transitions.push(ControlTransition::ChangeState {
                    new_state: ControlConnectionState::Disconnected,
                });
            }
            ControlEvent::CloseRequested => {
                transitions.push(ControlTransition::Close);
            }
            ControlEvent::IdleTimeout => {
                if self.is_active() {
                    transitions.push(ControlTransition::ChangeState {
                        new_state: ControlConnectionState::Failed(
                            "idle timeout of the control session".to_string(),
                        ),
                    });
                }
            }
        }

        Ok(transitions)
    }

    pub fn apply_transition(
        &mut self,
        transition: ControlTransition,
    ) -> Result<Option<ControlSessionError>, ControlSessionError> {
        match transition {
            ControlTransition::None => Ok(None),
            ControlTransition::ChangeState { new_state } => {
                self.state = new_state;
                Ok(None)
            }
            ControlTransition::Fail { reason } => {
                self.state = ControlConnectionState::Failed(reason.clone());
                Err(ControlSessionError::Io(reason))
            }
            ControlTransition::Close => {
                self.state = ControlConnectionState::Closed;
                Ok(None)
            }
        }
    }

    pub fn is_keepalive_due(&self) -> bool {
        self.is_active() && Instant::now() >= self.keepalive_due
    }

    pub fn is_idle_timeout(&self) -> bool {
        self.is_active() && self.last_activity.elapsed() >= CONTROL_IDLE_TIMEOUT
    }

    pub fn increment_reconnect(&mut self) {
        self.reconnect_attempts = self.reconnect_attempts.saturating_add(1);
    }

    pub fn can_reconnect(&self) -> bool {
        self.reconnect_attempts < CONTROL_MAX_RECONNECT_ATTEMPTS
    }

    fn handle_server_message(
        &self,
        msg: &ServerMessage,
        transitions: &mut Vec<ControlTransition>,
    ) -> Result<bool, ControlSessionError> {
        match msg {
            ServerMessage::Heartbeat(_) => Ok(true),
            ServerMessage::LoginComplete(lc) => {
                debug!(
                    "LoginComplete: server_id={:?}, ues_hosts={}",
                    lc.server_id,
                    lc.ues.len()
                );
                Ok(true)
            }
            ServerMessage::Registered(reg) => {
                debug!(
                    "Registered: rid={}, vip={}.{}.{}.{}",
                    reg.rid, reg.vip[0], reg.vip[1], reg.vip[2], reg.vip[3]
                );
                Ok(true)
            }
            ServerMessage::SessionClosed(_closed) => {
                transitions.push(ControlTransition::ChangeState {
                    new_state: ControlConnectionState::Failed(
                        "the server ended the session".to_string(),
                    ),
                });
                Ok(true)
            }
            ServerMessage::Redirect(redirect) => {
                let addr = Some(format!(
                    "{}.{}.{}.{}",
                    redirect.ip[0], redirect.ip[1], redirect.ip[2], redirect.ip[3]
                ));
                transitions.push(ControlTransition::ChangeState {
                    new_state: ControlConnectionState::Failed(format!(
                        "redirect to {}",
                        addr.as_deref().unwrap_or("unknown")
                    )),
                });
                Ok(true)
            }
            ServerMessage::Refusal(refusal) => {
                debug!("server refusal: target={}", refusal.rid);
                Ok(true)
            }
            ServerMessage::Networks(_)
            | ServerMessage::Chats(_)
            | ServerMessage::ChatEvents(_)
            | ServerMessage::ChatReply(_) => Ok(true),
            ServerMessage::NetworksChanges(_) => Ok(true),
            ServerMessage::JoinApproved(_) => Ok(true),
            ServerMessage::NetworkResponse(resp) => {
                debug!(
                    "NetworkResponse: action={:?}, id={}, error={:?}",
                    resp.action, resp.id, resp.error_code
                );
                Ok(true)
            }
            ServerMessage::JoinStep(_) => Ok(true),
            ServerMessage::PublicNetworks(_) => Ok(true),
            ServerMessage::NewConnection(nc) => {
                debug!("NewConnection: cid={}, rid={}", nc.cid, nc.rid);
                Ok(true)
            }
            ServerMessage::TcpCandidates(_) => Ok(true),
            ServerMessage::MappedEndpoint(_) => Ok(true),
            ServerMessage::RelayOffer(or) => {
                debug!(
                    "RelayOffer: cid={}, host={}, port={}",
                    or.cid,
                    or.destination.ip(),
                    or.destination.port()
                );
                Ok(true)
            }
            ServerMessage::UdpCandidates(_) => Ok(true),
            ServerMessage::Message(_) => Ok(true),
            ServerMessage::Unknown(_) => Ok(true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::control::{
        build_login_payload, CloseReason, ErrorCode, Heartbeat, LoginComplete, Networks,
        NewConnection, Redirect, Refusal, RelayOffer, ServerOp, SessionClosed,
    };

    #[test]
    fn test_state_machine_new_disconnected() {
        let sm = ControlStateMachine::new();
        assert_eq!(*sm.state(), ControlConnectionState::Disconnected);
        assert!(!sm.is_active());
        assert_eq!(sm.reconnect_attempts(), 0);
        assert!(sm.can_reconnect());
    }

    #[test]
    fn test_transition_connect_then_disconnected() {
        let mut sm = ControlStateMachine::new();

        let transitions = sm
            .handle_event(ControlEvent::Connect {
                addr: "127.0.0.1:17301".to_string(),
            })
            .unwrap();
        assert_eq!(transitions.len(), 1);
        assert!(matches!(
            transitions[0],
            ControlTransition::ChangeState {
                new_state: ControlConnectionState::Connecting
            }
        ));

        sm.apply_transition(transitions[0].clone()).unwrap();
        assert_eq!(*sm.state(), ControlConnectionState::Connecting);

        // Disconnect from Connecting is allowed
        let transitions = sm.handle_event(ControlEvent::DisconnectRequested).unwrap();
        assert!(matches!(
            transitions[0],
            ControlTransition::ChangeState {
                new_state: ControlConnectionState::Disconnected
            }
        ));
        sm.apply_transition(transitions[0].clone()).unwrap();
        assert_eq!(*sm.state(), ControlConnectionState::Disconnected);
    }

    #[test]
    fn test_transition_connect_in_session_active_fails() {
        let mut sm = ControlStateMachine::new();

        // Go directly to SessionActive
        let transitions = sm
            .handle_event(ControlEvent::Connect {
                addr: "127.0.0.1:17301".to_string(),
            })
            .unwrap();
        sm.apply_transition(transitions[0].clone()).unwrap(); // Connecting

        let transitions = sm.handle_event(ControlEvent::VersionExchanged).unwrap();
        sm.apply_transition(transitions[0].clone()).unwrap(); // VersionExchange

        // VersionExchange -> SrpHandshake is not a valid transition in handle_event
        // SrpHandshake -> SessionActive requires SrpEstablished
        // So let's just test that Connect in SessionActive fails
        let transitions = sm.handle_event(ControlEvent::SrpEstablished).unwrap();
        sm.apply_transition(transitions[0].clone()).unwrap(); // SessionActive

        let err = sm
            .handle_event(ControlEvent::Connect {
                addr: "127.0.0.1:17301".to_string(),
            })
            .unwrap_err();
        assert!(matches!(err, ControlSessionError::InvalidState { .. }));
    }

    #[test]
    fn test_transition_srp_established_from_wrong_state_fails() {
        let mut sm = ControlStateMachine::new();

        // SrpEstablished should fail from Disconnected
        let err = sm.handle_event(ControlEvent::SrpEstablished).unwrap_err();
        assert!(matches!(err, ControlSessionError::InvalidState { .. }));
    }

    #[test]
    fn test_transition_keepalive_requires_active() {
        let mut sm = ControlStateMachine::new();

        let err = sm.handle_event(ControlEvent::KeepaliveSent).unwrap_err();
        assert!(matches!(err, ControlSessionError::NotActive { .. }));
    }

    #[test]
    fn test_transition_disconnect_from_closed_fails() {
        let mut sm = ControlStateMachine::new();

        let transitions = sm.handle_event(ControlEvent::CloseRequested).unwrap();
        assert!(matches!(transitions[0], ControlTransition::Close));
        sm.apply_transition(transitions[0].clone()).unwrap();

        let err = sm
            .handle_event(ControlEvent::DisconnectRequested)
            .unwrap_err();
        assert!(matches!(err, ControlSessionError::Closed));
    }

    #[test]
    fn test_transition_close_from_any_state() {
        let mut sm = ControlStateMachine::new();

        let transitions = sm
            .handle_event(ControlEvent::Connect {
                addr: "127.0.0.1:17301".to_string(),
            })
            .unwrap();
        sm.apply_transition(transitions[0].clone()).unwrap();

        let transitions = sm.handle_event(ControlEvent::CloseRequested).unwrap();
        assert!(matches!(transitions[0], ControlTransition::Close));
        sm.apply_transition(transitions[0].clone()).unwrap();
    }

    #[test]
    fn test_error_occurred_transitions_to_failed() {
        let mut sm = ControlStateMachine::new();

        let transitions = sm
            .handle_event(ControlEvent::ErrorOccurred {
                reason: "connection lost".to_string(),
            })
            .unwrap();
        assert!(
            matches!(transitions[0], ControlTransition::Fail { ref reason } if reason == "connection lost")
        );

        let result = sm.apply_transition(transitions[0].clone());
        assert!(result.is_err());
        assert!(matches!(*sm.state(), ControlConnectionState::Failed(_)));
    }

    #[test]
    fn test_can_reconnect_after_failure() {
        let mut sm = ControlStateMachine::new();

        assert!(sm.can_reconnect());
        assert_eq!(sm.reconnect_attempts(), 0);

        sm.increment_reconnect();
        assert_eq!(sm.reconnect_attempts(), 1);
        assert!(sm.can_reconnect());

        sm.increment_reconnect();
        sm.increment_reconnect();
        assert_eq!(sm.reconnect_attempts(), 3);
        assert!(!sm.can_reconnect());
    }

    #[test]
    fn test_keepalive_due_and_idle_timeout() {
        let mut sm = ControlStateMachine::new();

        // Not active: keepalive not due, no idle timeout
        assert!(!sm.is_keepalive_due());
        assert!(!sm.is_idle_timeout());

        // Go to SessionActive
        let transitions = sm
            .handle_event(ControlEvent::Connect {
                addr: "127.0.0.1:17301".to_string(),
            })
            .unwrap();
        sm.apply_transition(transitions[0].clone()).unwrap();
        let transitions = sm.handle_event(ControlEvent::VersionExchanged).unwrap();
        sm.apply_transition(transitions[0].clone()).unwrap();
        let transitions = sm.handle_event(ControlEvent::SrpEstablished).unwrap();
        sm.apply_transition(transitions[0].clone()).unwrap();

        assert!(sm.is_active());
        assert!(!sm.is_keepalive_due()); // just set
        assert!(!sm.is_idle_timeout());
    }

    #[test]
    fn test_handle_server_message_heartbeat() {
        let sm = ControlStateMachine::new();
        let mut transitions = Vec::new();

        let hb = ServerMessage::Heartbeat(Heartbeat { timestamp: 1000 });
        let result = sm.handle_server_message(&hb, &mut transitions);
        assert!(result.is_ok());
        assert!(result.unwrap());
        assert!(transitions.is_empty());
    }

    #[test]
    fn test_handle_server_message_session_closed() {
        let sm = ControlStateMachine::new();
        let mut transitions = Vec::new();

        let closed = ServerMessage::SessionClosed(SessionClosed {
            reason: Some(CloseReason::OtherInstance),
        });
        let result = sm.handle_server_message(&closed, &mut transitions);
        assert!(result.is_ok());
        assert_eq!(transitions.len(), 1);
        let ControlTransition::ChangeState { new_state } = &transitions[0] else {
            panic!("expected ChangeState transition");
        };
        assert_eq!(
            new_state,
            &ControlConnectionState::Failed("the server ended the session".to_string())
        );
    }

    #[test]
    fn test_handle_server_message_redirect() {
        let sm = ControlStateMachine::new();
        let mut transitions = Vec::new();

        let redir = ServerMessage::Redirect(Redirect {
            ip: [148, 113, 190, 78],
        });
        let result = sm.handle_server_message(&redir, &mut transitions);
        assert!(result.is_ok());
        assert_eq!(transitions.len(), 1);
        let ControlTransition::ChangeState { new_state } = &transitions[0] else {
            panic!("expected ChangeState transition");
        };
        assert!(matches!(new_state, ControlConnectionState::Failed(_)));
        if let ControlConnectionState::Failed(s) = new_state {
            assert!(s.contains("148.113.190.78"));
        }
    }

    #[test]
    fn test_handle_server_message_refusal() {
        let sm = ControlStateMachine::new();
        let mut transitions = Vec::new();

        let rec = ServerMessage::Refusal(Refusal {
            rid: 0x0000010000abcdef,
            reason: ErrorCode::Forbidden,
        });
        let result = sm.handle_server_message(&rec, &mut transitions);
        assert!(result.is_ok());
        assert!(result.unwrap());
        assert!(transitions.is_empty());
    }

    #[test]
    fn test_handle_server_message_networks() {
        let sm = ControlStateMachine::new();
        let mut transitions = Vec::new();

        let nets = ServerMessage::Networks(Networks {
            vip: None,
            companion: None,
            networks_list: vec![],
            peers: vec![],
            memberships: vec![],
        });
        let result = sm.handle_server_message(&nets, &mut transitions);
        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[test]
    fn test_handle_server_message_new_connection() {
        let sm = ControlStateMachine::new();
        let mut transitions = Vec::new();

        let nc = ServerMessage::NewConnection(NewConnection {
            cid: 42,
            rid: 100,
            secret: crate::peer::secret::PeerSecret::new(vec![0u8; 6]).expect("test secret"),
        });
        let result = sm.handle_server_message(&nc, &mut transitions);
        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[test]
    fn test_handle_server_message_relay_offer() {
        let sm = ControlStateMachine::new();
        let mut transitions = Vec::new();

        let or = ServerMessage::RelayOffer(RelayOffer {
            cid: 7,
            destination: "203.0.113.5:17302".parse().unwrap(),
            ticket: vec![0x42u8; 256],
        });
        let result = sm.handle_server_message(&or, &mut transitions);
        assert!(result.is_ok());
        assert!(result.unwrap());
    }

    #[test]
    fn test_server_message_opcode() {
        assert_eq!(
            ServerMessage::Heartbeat(Heartbeat { timestamp: 0 }).opcode(),
            ServerOp::Heartbeat as u32
        );
        assert_eq!(
            ServerMessage::LoginComplete(LoginComplete {
                rid: 0,
                server_id: Some(0xc1d),
                vip: None,
                companion: None,
                ues: vec![],
            })
            .opcode(),
            ServerOp::LoginComplete as u32
        );
        assert_eq!(
            ServerMessage::SessionClosed(SessionClosed {
                reason: Some(CloseReason::Generic),
            })
            .opcode(),
            ServerOp::SessionClosed as u32
        );
        assert_eq!(
            ServerMessage::Redirect(Redirect { ip: [0, 0, 0, 0] }).opcode(),
            ServerOp::Redirect as u32
        );
        assert_eq!(
            ServerMessage::Refusal(Refusal {
                rid: 0,
                reason: ErrorCode::Generic,
            })
            .opcode(),
            ServerOp::Refusal as u32
        );
        assert_eq!(
            ServerMessage::NewConnection(NewConnection {
                cid: 0,
                rid: 0,
                secret: crate::peer::secret::PeerSecret::new(vec![1u8; 6]).expect("test secret"),
            })
            .opcode(),
            ServerOp::NewConnection as u32
        );
        assert_eq!(
            ServerMessage::RelayOffer(RelayOffer {
                cid: 0,
                destination: "0.0.0.0:0".parse().unwrap(),
                ticket: vec![],
            })
            .opcode(),
            ServerOp::RelayOffer as u32
        );
        assert_eq!(
            ServerMessage::Networks(Networks {
                vip: None,
                companion: None,
                networks_list: vec![],
                peers: vec![],
                memberships: vec![],
            })
            .opcode(),
            ServerOp::Networks as u32
        );
        assert_eq!(ServerMessage::Unknown(vec![]).opcode(), 0);
    }

    #[test]
    fn test_build_login_payload_register() {
        let payload = build_login_payload("Bancada-07", 3, 0, None).unwrap();
        assert!(!payload.is_empty());
        assert_eq!(payload.len(), 136);
    }

    #[test]
    fn test_build_login_payload_attach() {
        let payload = build_login_payload("Bancada-07", 4, 42, None).unwrap();
        assert!(!payload.is_empty());
        assert!(payload.len() > 136);
    }

    #[test]
    fn test_build_login_payload_broker() {
        let payload = build_login_payload("Bancada-07", 5, 17, Some(0x00000123456789AB)).unwrap();
        assert!(!payload.is_empty());
        assert!(payload.len() > 136);
    }

    #[test]
    fn test_build_login_payload_invalid_name() {
        let long_name = "x".repeat(1000);
        let result = build_login_payload(&long_name, 3, 0, None);
        assert!(result.is_err());
    }

    #[test]
    fn test_transition_idle_timeout_when_active() {
        let mut sm = ControlStateMachine::new();

        // Go to SessionActive
        let transitions = sm
            .handle_event(ControlEvent::Connect {
                addr: "127.0.0.1:17301".to_string(),
            })
            .unwrap();
        sm.apply_transition(transitions[0].clone()).unwrap();
        let transitions = sm.handle_event(ControlEvent::VersionExchanged).unwrap();
        sm.apply_transition(transitions[0].clone()).unwrap();
        let transitions = sm.handle_event(ControlEvent::SrpEstablished).unwrap();
        sm.apply_transition(transitions[0].clone()).unwrap();

        assert!(sm.is_active());
        // Idle timeout should not trigger immediately after activity
        assert!(!sm.is_idle_timeout());
    }

    #[test]
    fn test_duplicate_disconnect_from_disconnected() {
        let mut sm = ControlStateMachine::new();

        // Disconnect from Disconnected is allowed (goes to Disconnected)
        let transitions = sm.handle_event(ControlEvent::DisconnectRequested).unwrap();
        assert!(matches!(
            transitions[0],
            ControlTransition::ChangeState {
                new_state: ControlConnectionState::Disconnected
            }
        ));
    }

    #[test]
    fn test_reconnect_after_failed() {
        let mut sm = ControlStateMachine::new();

        // Fail the session
        let transitions = sm
            .handle_event(ControlEvent::ErrorOccurred {
                reason: "handshake failed".to_string(),
            })
            .unwrap();
        let _ = sm.apply_transition(transitions[0].clone());

        assert!(matches!(*sm.state(), ControlConnectionState::Failed(_)));
        assert!(sm.can_reconnect());

        // Reconnect after failure
        let transitions = sm
            .handle_event(ControlEvent::Connect {
                addr: "127.0.0.1:17301".to_string(),
            })
            .unwrap();
        assert!(matches!(
            transitions[0],
            ControlTransition::ChangeState {
                new_state: ControlConnectionState::Connecting
            }
        ));
    }

    #[test]
    fn test_session_close_reason_from_u32() {
        assert_eq!(CloseReason::from(0), CloseReason::Generic);
        assert_eq!(CloseReason::from(1), CloseReason::OtherInstance);
        assert_eq!(CloseReason::from(2), CloseReason::Disconnected);
        assert_eq!(CloseReason::from(3), CloseReason::Failure);
        assert!(matches!(CloseReason::from(99), CloseReason::Unknown(99)));
    }
}
