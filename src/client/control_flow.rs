use crate::client::identity::DeviceIdentity;
use crate::client::interrupt::{ControlStreams, RegisteredStream};
use crate::protocol::chat::{ChatCommand, ChatReply};
use crate::protocol::control::{
    build_login_payload, ClientOp, CloseReason, JoinContinuation, JoinRequest, NetworkActionCode,
    NetworkChange, NetworkResponse, NewConnection, PublicNetworks, PublicSearch, ServerMessage,
    ServerOp, CLIENT_DIRECTION, MAX_SELECTOR,
};
use crate::protocol::tlv::TlvEncoder;
use crate::session::secure_session;
use crate::session::secure_session::{PublicKey, SessionRandomDraw};
use crate::Result;
use std::collections::VecDeque;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

pub const OFFICIAL_HOST: &str = "148.113.190.78";
pub const OFFICIAL_PORT: u16 = 17301;
pub const CONTROL_TIMEOUT: Duration = Duration::from_secs(20);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Bound of a whole registration, whatever the server sends in between.
pub const REGISTER_TIMEOUT: Duration = Duration::from_secs(60);
/// Messages kept while a request waits for its own answer.
const MAX_PENDING_MESSAGES: usize = 4096;
const MAX_PENDING_BYTES: usize = 32 * 1024 * 1024;
pub const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(10);
/// Fixed password the official client uses for the purpose 3 bootstrap.
pub const REGISTER_PASSWORD: &[u8] = b"rpassword";

pub struct UdpPresence {
    pub socket: std::net::UdpSocket,
    hosts: Vec<[u8; 4]>,
    random_draw: Vec<u8>,
    last: Option<std::time::Instant>,
    interval: Duration,
}

impl UdpPresence {
    pub fn new(hosts: &[[u8; 4]]) -> std::io::Result<Self> {
        let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
        socket.set_read_timeout(Some(Duration::from_secs(3)))?;
        Ok(Self {
            socket,
            hosts: hosts.to_vec(),
            random_draw: crate::nat::ues::random_draw()?,
            last: None,
            interval: Duration::from_secs(20),
        })
    }

    pub fn step(&mut self) -> Option<std::net::SocketAddr> {
        if self.hosts.len() < 2 {
            return None;
        }
        if self
            .last
            .map(|t| t.elapsed() < self.interval)
            .unwrap_or(false)
        {
            return None;
        }
        let r = crate::nat::ues::discover(
            &self.socket,
            &self.hosts,
            &self.random_draw,
            17351,
            16,
            Duration::from_secs(3),
            None,
        );
        self.last = Some(std::time::Instant::now());
        self.random_draw = crate::nat::ues::random_draw().ok()?;
        r.map(|r| r.endpoint)
    }
}

#[derive(Debug, Error)]
pub enum ControlFlowError {
    #[error("TCP connection failed: {0}")]
    TcpConnect(String),
    #[error("control session failed: {0}")]
    Session(String),
    /// The stream or the membership state can no longer be trusted: a new session is needed.
    #[error("control session failed: {0}")]
    SessionLost(String),
    #[error("control session failed: the server ended the session: {0:?}")]
    ClosedByServer(Option<CloseReason>),
    #[error("I/O error: {0}")]
    Io(String),
    #[error("encryption error: {0}")]
    Crypto(String),
    #[error("unexpected message from the server: op={op}")]
    UnexpectedMessage { op: u32 },
    #[error("the server redirected to {addr:?}")]
    RedirectRequested { addr: Option<String> },
    #[error("the server refused: {0}")]
    Refused(crate::protocol::control::ErrorCode),
    #[error("the server refused the registration")]
    RegistrationRejected,
    #[error("identity not found: run `rustmin register` first")]
    IdentityNotFound,
    #[error("the identity file could not be read or written: {0}")]
    IdentityFile(String),
}

impl ControlFlowError {
    pub fn ends_session(&self) -> bool {
        matches!(
            self,
            ControlFlowError::SessionLost(_)
                | ControlFlowError::ClosedByServer(_)
                | ControlFlowError::RedirectRequested { .. }
        )
    }

    pub fn identity_replaced(&self) -> bool {
        matches!(
            self,
            ControlFlowError::ClosedByServer(Some(CloseReason::OtherInstance))
        )
    }
}

#[derive(Clone, Copy)]
pub enum JoinAccess<'a> {
    Password(&'a str),
    /// Waits for an administrator of the network.
    Ask,
    /// A public network of the official service.
    Public,
}

/// What the server keeps to check the password of a network. It allows guesses of the password.
pub(crate) fn password_verifier(name: &str, password: &str) -> Result<Vec<u8>, ControlFlowError> {
    let identity = crate::sh::network_id(name)
        .map_err(|e| ControlFlowError::Session(format!("invalid network name: {e}")))?;
    let mut nul_terminated_password =
        zeroize::Zeroizing::new(Vec::with_capacity(password.len() + 1));
    nul_terminated_password.extend_from_slice(password.as_bytes());
    nul_terminated_password.push(0);
    let mut salt = [0u8; crate::sh::VERIFIER_SALT_LENGTH];
    openssl::rand::rand_bytes(&mut salt).map_err(|e| ControlFlowError::Crypto(e.to_string()))?;
    let mut blob = [0u8; crate::sh::MAX_VERIFIER_BLOB];
    let size = crate::sh::verifier_blob(identity, &nul_terminated_password, &salt, &mut blob)
        .map_err(|e| ControlFlowError::Crypto(e.to_string()))?;
    Ok(blob[..size].to_vec())
}

/// The caller sees the stream before the handshake, so it can register it for interruption. All
/// addresses of a name share one time limit.
pub fn connect_control(addr: &str) -> Result<TcpStream, ControlFlowError> {
    let mut last = ControlFlowError::TcpConnect(format!("{addr}: no address"));
    let addresses: Vec<_> = addr
        .to_socket_addrs()
        .map_err(|e| ControlFlowError::TcpConnect(e.to_string()))?
        .collect();
    let deadline = std::time::Instant::now() + CONNECT_TIMEOUT;
    for (address, left) in addresses.iter().zip((1..=addresses.len() as u32).rev()) {
        // `connect_timeout` refuses zero.
        let share = deadline.saturating_duration_since(std::time::Instant::now()) / left;
        match TcpStream::connect_timeout(address, share.max(Duration::from_millis(1))) {
            Ok(stream) => {
                stream
                    .set_read_timeout(Some(CONTROL_TIMEOUT))
                    .map_err(|e| ControlFlowError::Io(e.to_string()))?;
                stream
                    .set_write_timeout(Some(CONTROL_TIMEOUT))
                    .map_err(|e| ControlFlowError::Io(e.to_string()))?;
                return Ok(stream);
            }
            Err(e) => last = ControlFlowError::TcpConnect(e.to_string()),
        }
    }
    Err(last)
}

pub fn attach_address(identity: &DeviceIdentity) -> String {
    format!(
        "{}:{}",
        std::net::Ipv4Addr::from(identity.server),
        OFFICIAL_PORT
    )
}

impl From<secure_session::SecureSessionError> for ControlFlowError {
    fn from(e: secure_session::SecureSessionError) -> Self {
        ControlFlowError::Session(e.to_string())
    }
}

pub struct ControlSession {
    pub session: secure_session::SecureSession<TcpStream, TcpStream>,
    online: bool,
    server_id: Option<u32>,
    ues: Vec<[u8; 4]>,
    pending: VecDeque<ServerMessage>,
    pending_bytes: usize,
    last_message_bytes: usize,
    heartbeats_due: u32,
    unreadable_messages: u64,
    registration: Option<RegisteredStream>,
}

impl ControlSession {
    fn from_session(session: secure_session::SecureSession<TcpStream, TcpStream>) -> Self {
        Self {
            session,
            online: false,
            server_id: None,
            ues: Vec::new(),
            pending: VecDeque::new(),
            pending_bytes: 0,
            last_message_bytes: 0,
            heartbeats_due: 0,
            unreadable_messages: 0,
            registration: None,
        }
    }

    /// The registration lives as long as the session.
    pub fn with_registration(mut self, registration: RegisteredStream) -> Self {
        self.registration = Some(registration);
        self
    }

    fn push_pending(&mut self, msg: ServerMessage) -> Result<(), ControlFlowError> {
        let bytes = self.pending_bytes.saturating_add(self.last_message_bytes);
        if self.pending.len() >= MAX_PENDING_MESSAGES || bytes > MAX_PENDING_BYTES {
            return Err(ControlFlowError::SessionLost(
                "too many pending messages from the server".to_string(),
            ));
        }
        self.pending_bytes = bytes;
        self.pending.push_back(msg);
        Ok(())
    }

    pub fn ues_hosts(&self) -> &[[u8; 4]] {
        &self.ues
    }

    fn receive_message(&mut self) -> Result<ServerMessage, ControlFlowError> {
        let plaintext = self
            .session
            .receive()
            .map_err(|e| ControlFlowError::SessionLost(e.to_string()))?;
        self.last_message_bytes = plaintext.len();
        match ServerMessage::from_bytes(&plaintext) {
            Ok(msg) => {
                if matches!(msg, ServerMessage::Heartbeat(_)) {
                    self.heartbeats_due = self.heartbeats_due.saturating_sub(1);
                }
                if matches!(
                    msg,
                    ServerMessage::Networks(_)
                        | ServerMessage::NetworksChanges(_)
                        | ServerMessage::NetworkResponse(_)
                ) {
                    let chats = crate::protocol::chat::listed_chats(&plaintext);
                    if !chats.is_empty() {
                        self.push_pending(ServerMessage::Chats(chats))?;
                    }
                }
                Ok(msg)
            }
            Err(e) if ServerMessage::carries_membership(&plaintext) => {
                Err(ControlFlowError::SessionLost(e.to_string()))
            }
            Err(e) => {
                self.unreadable_messages += 1;
                if self.unreadable_messages.is_power_of_two() {
                    tracing::warn!(
                        error = %e,
                        total = self.unreadable_messages,
                        "unreadable broker message ignored"
                    );
                }
                Ok(ServerMessage::Unknown(Vec::new()))
            }
        }
    }

    fn process_message(&mut self, msg: ServerMessage) -> Result<(), ControlFlowError> {
        match msg {
            ServerMessage::Networks(n) => {
                if n.carries_own_vip() {
                    self.online = true;
                }
                self.push_pending(ServerMessage::Networks(n))
            }
            ServerMessage::LoginComplete(lc) => {
                self.server_id = lc.server_id;
                if !lc.ues.is_empty() {
                    self.ues = lc.ues.clone();
                }
                Ok(())
            }
            ServerMessage::Redirect(r) => Err(ControlFlowError::RedirectRequested {
                addr: Some(format!("{}.{}.{}.{}", r.ip[0], r.ip[1], r.ip[2], r.ip[3])),
            }),
            ServerMessage::SessionClosed(e) => Err(ControlFlowError::ClosedByServer(e.reason)),
            ServerMessage::Unknown(_) => Ok(()),
            other => self.push_pending(other),
        }
    }

    pub fn is_online(&self) -> bool {
        self.online
    }

    pub fn server_id(&self) -> Option<u32> {
        self.server_id
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn attach_networks(&self) -> Option<&[crate::protocol::control::Network]> {
        self.pending.iter().rev().find_map(|message| match message {
            ServerMessage::Networks(snapshot) => Some(snapshot.networks_list.as_slice()),
            _ => None,
        })
    }

    pub fn take_pending(&mut self) -> Option<ServerMessage> {
        let msg = self.pending.pop_front();
        if self.pending.is_empty() {
            self.pending_bytes = 0;
        }
        msg
    }

    /// A removal of this device that the broker sent before it accepted the join again is
    /// already superseded; applying it later would undo the join.
    pub(crate) fn discard_superseded_removals(&mut self, nid: [u8; 16], own_rid: u64) {
        for msg in &mut self.pending {
            if let ServerMessage::NetworksChanges(changes) = msg {
                changes.changes.retain(|change| match change {
                    NetworkChange::NetworkDeleted(deleted) => *deleted != nid,
                    NetworkChange::MemberRemoved(removed) => {
                        removed.nid != nid || removed.target != own_rid
                    }
                    _ => true,
                });
            }
        }
    }

    pub fn receive_one(&mut self) -> Result<(), ControlFlowError> {
        let msg = self.receive_message()?;
        self.process_message(msg)
    }
    pub fn open_register(
        addr: &str,
        name: &str,
        streams: &ControlStreams,
    ) -> Result<(Self, DeviceIdentity), ControlFlowError> {
        let stream = connect_control(addr)?;
        let _registration = streams
            .register(&stream)
            .map_err(|e| ControlFlowError::Io(e.to_string()))?;

        let key = PublicKey::official().map_err(|e| ControlFlowError::Session(e.to_string()))?;
        let random_draw =
            SessionRandomDraw::new(&key).map_err(|e| ControlFlowError::Session(e.to_string()))?;
        let selector = random_selector();

        let session = secure_session::open_client(
            stream
                .try_clone()
                .map_err(|e| ControlFlowError::Io(e.to_string()))?,
            stream,
            vec![0u8; 65536],
            vec![0u8; 65536],
            &key,
            3,
            selector,
            REGISTER_PASSWORD,
            &random_draw,
        )?;

        let mut cs = Self::from_session(session);

        let payload = build_login_payload(name, 3, 0, None)
            .map_err(|e| ControlFlowError::Session(e.to_string()))?;
        cs.session
            .send(&payload)
            .map_err(|e| ControlFlowError::Session(e.to_string()))?;

        let start = std::time::Instant::now();
        loop {
            if start.elapsed() > REGISTER_TIMEOUT {
                return Err(ControlFlowError::Session(
                    "timeout while waiting for the registration".to_string(),
                ));
            }
            let plaintext = cs
                .session
                .receive()
                .map_err(|e| ControlFlowError::Session(e.to_string()))?;
            let msg = ServerMessage::from_bytes(&plaintext)
                .map_err(|e| ControlFlowError::Session(e.to_string()))?;
            match msg {
                ServerMessage::Registered(reg) => {
                    // The server already bound this identity: a name that the identity
                    // file cannot hold must not lose it.
                    let assigned = if DeviceIdentity::is_valid_name(&reg.name) {
                        reg.name
                    } else {
                        name.to_string()
                    };
                    let identity = DeviceIdentity {
                        rid: reg.rid,
                        vip: reg.vip,
                        server: reg.home_server,
                        name: assigned,
                        companion: reg.companion,
                        credential: reg.credential,
                        legacy_credential: reg.legacy_credential,
                    };
                    return Ok((cs, identity));
                }
                ServerMessage::Redirect(r) => {
                    return Err(ControlFlowError::RedirectRequested {
                        addr: Some(format!("{}.{}.{}.{}", r.ip[0], r.ip[1], r.ip[2], r.ip[3])),
                    });
                }
                ServerMessage::SessionClosed(_) => {
                    return Err(ControlFlowError::RegistrationRejected);
                }
                ServerMessage::LoginComplete(_)
                | ServerMessage::Heartbeat(_)
                | ServerMessage::Message(_)
                | ServerMessage::Networks(_)
                | ServerMessage::NetworkResponse(_)
                | ServerMessage::JoinStep(_)
                | ServerMessage::NetworksChanges(_)
                | ServerMessage::Refusal(_)
                | ServerMessage::PublicNetworks(_)
                | ServerMessage::NewConnection(_)
                | ServerMessage::TcpCandidates(_)
                | ServerMessage::MappedEndpoint(_)
                | ServerMessage::RelayOffer(_)
                | ServerMessage::UdpCandidates(_)
                | ServerMessage::ChatReply(_)
                | ServerMessage::ChatEvents(_)
                | ServerMessage::Chats(_)
                | ServerMessage::Unknown(_) => {}
            }
        }
    }

    pub fn open_at(
        addr: &str,
        purpose: u32,
        id: u64,
        password: &[u8],
        key: &PublicKey,
    ) -> Result<Self, ControlFlowError> {
        Self::open_over(connect_control(addr)?, purpose, id, password, key)
    }

    pub fn open_over(
        stream: TcpStream,
        purpose: u32,
        id: u64,
        password: &[u8],
        key: &PublicKey,
    ) -> Result<Self, ControlFlowError> {
        let random_draw =
            SessionRandomDraw::new(key).map_err(|e| ControlFlowError::Session(e.to_string()))?;

        let session = secure_session::open_client(
            stream
                .try_clone()
                .map_err(|e| ControlFlowError::Io(e.to_string()))?,
            stream,
            vec![0u8; 65536],
            vec![0u8; 65536],
            key,
            purpose,
            id,
            password,
            &random_draw,
        )?;

        Ok(Self::from_session(session))
    }

    pub fn open_attach(identity: &DeviceIdentity) -> Result<Self, ControlFlowError> {
        Self::open_at(
            &attach_address(identity),
            4,
            identity.rid,
            &identity.credential,
            &PublicKey::official().map_err(|e| ControlFlowError::Session(e.to_string()))?,
        )
    }

    pub fn send_login_attach(
        &mut self,
        name: &str,
        latency_ms: u32,
    ) -> Result<(), ControlFlowError> {
        let payload = build_login_payload(name, 4, latency_ms, None)
            .map_err(|e| ControlFlowError::Session(e.to_string()))?;
        self.session
            .send(&payload)
            .map_err(|e| ControlFlowError::Session(e.to_string()))?;

        self.online = false;
        self.server_id = None;
        let mut first = true;
        for _ in 0..32 {
            let msg = self.receive_message()?;
            match msg {
                ServerMessage::LoginComplete(lc) => {
                    self.server_id = lc.server_id;
                    if !lc.ues.is_empty() {
                        self.ues = lc.ues.clone();
                    }
                }
                ServerMessage::Networks(n) => {
                    if first {
                        return Err(ControlFlowError::UnexpectedMessage {
                            op: ServerOp::Networks as u32,
                        });
                    }
                    if n.carries_own_vip() {
                        self.online = true;
                        self.push_pending(ServerMessage::Networks(n))?;
                        return Ok(());
                    }
                    self.push_pending(ServerMessage::Networks(n))?;
                }
                ServerMessage::Redirect(r) => {
                    return Err(ControlFlowError::RedirectRequested {
                        addr: Some(format!("{}.{}.{}.{}", r.ip[0], r.ip[1], r.ip[2], r.ip[3])),
                    });
                }
                ServerMessage::SessionClosed(e) => {
                    return Err(ControlFlowError::ClosedByServer(e.reason));
                }
                other => {
                    if first {
                        return Err(ControlFlowError::UnexpectedMessage { op: other.opcode() });
                    }
                    self.push_pending(other)?;
                }
            }
            first = false;
        }
        Err(ControlFlowError::Session(
            "the session did not get online: no snapshot with the own VIP was received".to_string(),
        ))
    }

    pub fn send_broker(&mut self, payload: &[u8]) -> Result<(), ControlFlowError> {
        self.session
            .send(payload)
            .map_err(|e| ControlFlowError::SessionLost(e.to_string()))
    }

    pub fn data_ready(&self) -> bool {
        self.wait_readable(Duration::ZERO)
    }

    fn wait_readable(&self, window: Duration) -> bool {
        let mut poll_fd = libc::pollfd {
            fd: self.session.r.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let milliseconds = i32::try_from(window.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: `poll_fd` is one valid descriptor entry that outlives the call.
        let n = unsafe { libc::poll(&mut poll_fd, 1, milliseconds) };
        n > 0
    }

    pub fn local_ip(&self) -> Result<std::net::IpAddr, ControlFlowError> {
        self.session
            .r
            .local_addr()
            .map(|a| a.ip())
            .map_err(|e| ControlFlowError::Io(e.to_string()))
    }

    pub(crate) fn search_public_networks(
        &mut self,
        search: &PublicSearch,
        window: Duration,
    ) -> Result<PublicNetworks, ControlFlowError> {
        let payload = search
            .encode()
            .map_err(|error| ControlFlowError::Session(error.to_string()))?;
        self.send_broker(&payload)?;
        let start = std::time::Instant::now();
        while start.elapsed() < window {
            if !self.wait_readable(Duration::from_millis(100)) {
                continue;
            }
            match self.receive_message()? {
                ServerMessage::PublicNetworks(found) if found.id == search.id => return Ok(found),
                other => self.process_message(other)?,
            }
        }
        Err(ControlFlowError::Session(
            "timeout while waiting for the public networks".into(),
        ))
    }

    pub fn await_network_response(
        &mut self,
        window: Duration,
    ) -> Result<Option<NetworkResponse>, ControlFlowError> {
        let deadline = std::time::Instant::now() + window;
        loop {
            if std::time::Instant::now() > deadline {
                return Ok(None);
            }
            match self.receive_message()? {
                ServerMessage::NetworkResponse(r) => return Ok(Some(r)),
                other => {
                    self.process_message(other)?;
                }
            }
        }
    }

    pub(crate) fn manage_network(
        &mut self,
        request: &crate::protocol::control::ManageNetworkRequest,
        window: Duration,
    ) -> Result<crate::protocol::control::NetworkResponseOutcome, ControlFlowError> {
        let payload = request
            .encode_management()
            .map_err(|error| ControlFlowError::Session(error.to_string()))?;
        self.send_broker(&payload)?;
        let start = std::time::Instant::now();
        while start.elapsed() < window {
            if !self.data_ready() {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            let message = self.receive_message()?;
            if let ServerMessage::NetworkResponse(response) = &message {
                if let Some(outcome) = response.check_management(request) {
                    return Ok(outcome);
                }
            }
            self.process_message(message)?;
        }
        Err(ControlFlowError::Session(
            "timeout while waiting for the confirmation".into(),
        ))
    }

    pub(crate) fn chat(
        &mut self,
        command: &ChatCommand,
        request_id: u64,
        context: u32,
        window: Duration,
    ) -> Result<ChatReply, ControlFlowError> {
        let payload = command
            .encode(request_id, context)
            .map_err(|error| ControlFlowError::Session(error.to_string()))?;
        self.send_broker(&payload)?;
        let start = std::time::Instant::now();
        while start.elapsed() < window {
            if !self.wait_readable(Duration::from_millis(100)) {
                continue;
            }
            match self.receive_message()? {
                ServerMessage::ChatReply(reply) if reply.answers(command, request_id, context) => {
                    return Ok(reply);
                }
                other => self.process_message(other)?,
            }
        }
        Err(ControlFlowError::Session(
            "timeout while waiting for the confirmation".into(),
        ))
    }

    pub(crate) fn create_network(
        &mut self,
        name: &str,
        password: &str,
        request_id: u64,
        window: Duration,
    ) -> Result<crate::protocol::control::NetworkResponseOutcome, ControlFlowError> {
        let verifier = password_verifier(name, password)?;
        if request_id == 0 || request_id > u64::from(u32::MAX) {
            return Err(ControlFlowError::Session("request id out of range".into()));
        }
        let context = request_id as u32;
        let creation = crate::protocol::control::NetworkCreation {
            id: request_id,
            context,
            name: name.to_string(),
            verifier,
        };
        let payload = creation
            .encode()
            .map_err(|e| ControlFlowError::Session(e.to_string()))?;
        let request = crate::protocol::control::ManageNetworkRequest {
            action: crate::protocol::control::NetworkActionCode::Create,
            request_id,
            context,
            nid: [0; 16],
            name: name.to_string(),
            rid: None,
            enable: None,
            settings: None,
        };
        self.send_broker(&payload)?;
        let start = std::time::Instant::now();
        while start.elapsed() < window {
            if !self.data_ready() {
                std::thread::sleep(Duration::from_millis(20));
                continue;
            }
            let message = self.receive_message()?;
            if let ServerMessage::NetworkResponse(response) = &message {
                if let Some(outcome) = response.check_creation(&request) {
                    return Ok(outcome);
                }
                tracing::info!(
                    action_code = ?response.action,
                    id_sent = request.request_id,
                    id_received = response.id,
                    id_matches = response.id == request.request_id,
                    context_present = response.context.is_some(),
                    context_matches = response.context == Some(request.context),
                    error = ?response.error_code,
                    network_present = response.network.is_some(),
                    name_matches = response.network.as_ref().is_some_and(|r| r.name == request.name),
                    role_present = response.network.as_ref().is_some_and(|r| r.role.is_some()),
                    snapshot_present = response.snapshot.is_some(),
                    "network response received during creation did not match the request"
                );
            } else {
                tracing::info!(
                    message = message.short_name(),
                    "message received during creation"
                );
            }
            self.process_message(message)?;
        }
        Err(ControlFlowError::Session(
            "timeout while waiting for the confirmation of the new network".into(),
        ))
    }

    pub fn next_offer(&mut self, window: Duration) -> Option<NewConnection> {
        let deadline = std::time::Instant::now() + window;
        loop {
            if std::time::Instant::now() > deadline {
                return None;
            }
            match self.receive_message() {
                Ok(ServerMessage::NewConnection(nc)) => return Some(nc),
                Ok(other_message) => {
                    let _ = self.process_message(other_message);
                }
                Err(_) => return None,
            }
        }
    }

    /// The SH proof uses the network id (CRC-64 over the UTF-16LE name) instead of
    /// the rid, and the password as UTF-8 with a trailing NUL.
    pub fn join_network(
        &mut self,
        name: &str,
        access: JoinAccess<'_>,
    ) -> Result<NetworkResponse, ControlFlowError> {
        let identity = crate::sh::network_id(name)
            .map_err(|e| ControlFlowError::Session(format!("invalid network name: {e}")))?;
        let mut hello = None;
        let mut sh = None;
        if let JoinAccess::Password(password) = access {
            // One allocation of the full size: growing would leave a copy that nobody wipes.
            let mut password_buf = zeroize::Zeroizing::new(Vec::with_capacity(password.len() + 1));
            password_buf.extend_from_slice(password.as_bytes());
            password_buf.push(0);
            let mut secret = zeroize::Zeroizing::new([0u8; 64]);
            openssl::rand::rand_bytes(&mut secret[..])
                .map_err(|e| ControlFlowError::Crypto(e.to_string()))?;
            let mut proof =
                crate::session::secure_session::ShClient::new(identity, &password_buf, &secret[..])
                    .map_err(|e| ControlFlowError::Session(format!("SH of the network: {e}")))?;
            let mut hello_buf = [0u8; 20];
            hello = Some(proof.hello(&mut hello_buf).to_vec());
            sh = Some(proof);
        }
        let private_network = sh.is_some();

        let mut id_buf = [0u8; 8];
        openssl::rand::rand_bytes(&mut id_buf)
            .map_err(|e| ControlFlowError::Crypto(e.to_string()))?;
        let id = u64::from_le_bytes(id_buf) | 1;
        let mut seq_buf = [0u8; 4];
        openssl::rand::rand_bytes(&mut seq_buf)
            .map_err(|e| ControlFlowError::Crypto(e.to_string()))?;
        let sequence = (u32::from_le_bytes(seq_buf) | 1).max(1);

        let mut buf = vec![0u8; 4096];
        let request = JoinRequest {
            name: name.to_string(),
            public: matches!(access, JoinAccess::Public),
            hello,
            id,
            sequence,
        };
        let payload = request
            .encode(&mut buf)
            .map_err(|e| ControlFlowError::Session(e.to_string()))?
            .to_vec();
        self.send_broker(&payload)?;

        let mut proven = false;
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            if std::time::Instant::now() > deadline {
                return Err(ControlFlowError::Session(
                    "timeout while joining the network".to_string(),
                ));
            }
            let msg = self.receive_message()?;
            match msg {
                // A late answer to an earlier request that was given up.
                ServerMessage::JoinStep(step) if step.id != 0 && !same_request(step.id, id) => {}
                ServerMessage::JoinStep(step) => {
                    if let Some(code) = step.refused {
                        return Err(ControlFlowError::Refused(code));
                    }
                    let Some(sh) = sh.as_mut() else {
                        return Err(ControlFlowError::Session(
                            "the server started a password proof that was not asked for"
                                .to_string(),
                        ));
                    };
                    if step.blob.len() < 8 {
                        return Err(ControlFlowError::Session(
                            "join step without an SH blob".to_string(),
                        ));
                    }
                    let h = u32::from_be_bytes([
                        step.blob[0],
                        step.blob[1],
                        step.blob[2],
                        step.blob[3],
                    ]);
                    if h >> 24 != 0x10 {
                        return Err(ControlFlowError::Session(
                            "SH blob without an index record".to_string(),
                        ));
                    }
                    let index = u32::from_be_bytes([
                        step.blob[4],
                        step.blob[5],
                        step.blob[6],
                        step.blob[7],
                    ]);
                    match index {
                        0 => {
                            return Err(ControlFlowError::Session(
                                "the server refused the SH proof: wrong password".to_string(),
                            ));
                        }
                        2 => {
                            let mut b3 = vec![0u8; 4096];
                            let n3 = sh
                                .group(&step.blob, &mut b3)
                                .map_err(|e| ControlFlowError::Session(format!("SH-3: {e}")))?;
                            let cont = JoinContinuation {
                                blob: b3[..n3].to_vec(),
                                sequence,
                            };
                            let mut cont_buf = vec![0u8; 4096];
                            let payload = cont
                                .encode(&mut cont_buf)
                                .map_err(|e| ControlFlowError::Session(e.to_string()))?
                                .to_vec();
                            self.send_broker(&payload)?;
                        }
                        4 => {
                            let mut b5 = vec![0u8; 4096];
                            let n5 = sh
                                .public(&step.blob, &mut b5)
                                .map_err(|e| ControlFlowError::Session(format!("SH-5: {e}")))?;
                            let cont = JoinContinuation {
                                blob: b5[..n5].to_vec(),
                                sequence,
                            };
                            let mut cont_buf = vec![0u8; 4096];
                            let payload = cont
                                .encode(&mut cont_buf)
                                .map_err(|e| ControlFlowError::Session(e.to_string()))?
                                .to_vec();
                            self.send_broker(&payload)?;
                        }
                        6 => {
                            sh.finish(&step.blob)
                                .map_err(|e| ControlFlowError::Session(format!("SH-6: {e}")))?;
                            proven = true;
                        }
                        other => {
                            return Err(ControlFlowError::Session(format!(
                                "unexpected SH index from the server: {other}"
                            )));
                        }
                    }
                }
                // Without a password only the answer says if this device waits for an administrator.
                ServerMessage::Networks(n) if private_network => {
                    if let Some(network) = n
                        .networks_list
                        .iter()
                        .find(|network| network.name == name)
                        .cloned()
                    {
                        if !proven {
                            return Err(ControlFlowError::Session(
                                "the network was confirmed before the proof of the server"
                                    .to_string(),
                            ));
                        }
                        self.online = true;
                        self.push_pending(ServerMessage::Networks(n))?;
                        let mut response = NetworkResponse::empty();
                        response.action = NetworkActionCode::Join;
                        response.id = id;
                        response.network = Some(network);
                        return Ok(response);
                    }
                    self.push_pending(ServerMessage::Networks(n))?;
                }
                ServerMessage::NetworksChanges(nc) if private_network => {
                    if let Some(network) = nc.changes.iter().find_map(|change| match change {
                        crate::protocol::control::NetworkChange::NetworkUpsert(network)
                            if network.name == name =>
                        {
                            Some(crate::protocol::control::Network {
                                nid: network.nid,
                                name: network.name.clone(),
                                role: network.role,
                                options: network.options,
                                flags: Default::default(),
                            })
                        }
                        _ => None,
                    }) {
                        if !proven {
                            return Err(ControlFlowError::Session(
                                "the network was confirmed before the proof of the server"
                                    .to_string(),
                            ));
                        }
                        self.online = true;
                        self.push_pending(ServerMessage::NetworksChanges(nc))?;
                        let mut response = NetworkResponse::empty();
                        response.action = NetworkActionCode::Join;
                        response.id = id;
                        response.network = Some(network);
                        return Ok(response);
                    }
                    self.push_pending(ServerMessage::NetworksChanges(nc))?;
                }
                ServerMessage::NetworkResponse(r) => {
                    if r.action != NetworkActionCode::Join || !same_request(r.id, id) {
                        self.push_pending(ServerMessage::NetworkResponse(r))?;
                        continue;
                    }
                    if let Some(error) = r.error_code {
                        return Err(ControlFlowError::Refused(error));
                    }
                    if private_network && !proven {
                        return Err(ControlFlowError::Session(
                            "the answer came before the proof of the server".to_string(),
                        ));
                    }
                    self.online = true;
                    let mut r = r;
                    r.network = r.network_for_join(name);
                    if let Some(confirmation) = r.reconciliation_confirmation() {
                        self.push_pending(ServerMessage::NetworkResponse(confirmation))?;
                    }
                    return Ok(r);
                }
                ServerMessage::SessionClosed(e) => {
                    return Err(ControlFlowError::ClosedByServer(e.reason));
                }
                other_message => {
                    self.push_pending(other_message)?;
                }
            }
        }
    }

    pub fn send_keepalive(&mut self) -> Result<(), ControlFlowError> {
        if self.probe_keepalive(CONTROL_TIMEOUT)? {
            return Ok(());
        }
        Err(ControlFlowError::Session(
            "no valid answer from the server to the heartbeat".to_string(),
        ))
    }

    /// `false` when the server did not answer within the window; the late answer is not taken
    /// for the answer to the next probe.
    pub fn probe_keepalive(&mut self, window: Duration) -> Result<bool, ControlFlowError> {
        let mut encoder = TlvEncoder::new();
        encoder
            .message(CLIENT_DIRECTION, ClientOp::Heartbeat as u32)
            .map_err(|e| ControlFlowError::Session(e.to_string()))?;
        self.send_broker(&encoder.into_inner())?;
        self.heartbeats_due = self.heartbeats_due.saturating_add(1);
        let start = std::time::Instant::now();
        loop {
            let remaining = window.saturating_sub(start.elapsed());
            if remaining.is_zero() || !self.wait_readable(remaining) {
                return Ok(false);
            }
            let msg = self.receive_message()?;
            if matches!(msg, ServerMessage::Heartbeat(_)) {
                if self.heartbeats_due == 0 {
                    return Ok(true);
                }
                continue;
            }
            self.process_message(msg)?;
        }
    }

    pub fn request_relay(
        &mut self,
        cid: u64,
    ) -> Result<crate::protocol::control::RelayOffer, ControlFlowError> {
        if cid == 0 {
            return Err(ControlFlowError::Session(
                "relay request without the cid of the negotiation".to_string(),
            ));
        }
        let mut encoder = TlvEncoder::new();
        encoder
            .message(CLIENT_DIRECTION, ClientOp::RelayRequest as u32)
            .map_err(|e| ControlFlowError::Session(e.to_string()))?;
        encoder
            .int64(crate::protocol::control::TAG_CID, cid)
            .map_err(|e| ControlFlowError::Session(e.to_string()))?;
        let request = encoder.into_inner();
        self.session
            .send(&request)
            .map_err(|e| ControlFlowError::Session(e.to_string()))?;
        for _ in 0..32 {
            let msg = self.receive_message()?;
            if let ServerMessage::RelayOffer(offer) = msg {
                if offer.cid != cid {
                    return Err(ControlFlowError::Session(format!(
                        "the relay offer for cid {} does not match the request {}",
                        offer.cid, cid
                    )));
                }
                return Ok(offer);
            }
            self.process_message(msg)?;
        }
        Err(ControlFlowError::Session(
            "relay request without a relay offer from the server".to_string(),
        ))
    }

    pub fn take_new_connection(
        &mut self,
        rid: u64,
    ) -> Option<crate::protocol::control::NewConnection> {
        let at = self.pending.iter().position(
            |msg| matches!(msg, ServerMessage::NewConnection(offer) if offer.rid == rid),
        )?;
        match self.pending.remove(at) {
            Some(ServerMessage::NewConnection(offer)) => Some(offer),
            _ => None,
        }
    }

    pub fn request_peer_connection(
        &mut self,
        name: &str,
        rid: u64,
    ) -> Result<crate::protocol::control::NewConnection, ControlFlowError> {
        let payload = build_login_payload(name, 5, 0, Some(rid))
            .map_err(|e| ControlFlowError::Session(e.to_string()))?;
        self.session
            .send(&payload)
            .map_err(|e| ControlFlowError::Session(e.to_string()))?;

        for _ in 0..32 {
            let msg = self.receive_message()?;
            if let ServerMessage::NewConnection(nc) = msg {
                if nc.rid != rid {
                    return Err(ControlFlowError::Session(format!(
                        "NewConnection for rid {} does not match the request {}",
                        nc.rid, rid
                    )));
                }
                if nc.cid == 0 {
                    return Err(ControlFlowError::Session(
                        "NewConnection with cid zero".to_string(),
                    ));
                }
                if !(crate::protocol::control::MIN_SECRET_LEN
                    ..=crate::protocol::control::MAX_SECRET_LEN)
                    .contains(&nc.secret.len())
                {
                    return Err(ControlFlowError::Session(format!(
                        "NewConnection with a secret of {} bytes (expected {}..={})",
                        nc.secret.len(),
                        crate::protocol::control::MIN_SECRET_LEN,
                        crate::protocol::control::MAX_SECRET_LEN
                    )));
                }
                return Ok(nc);
            }
            self.process_message(msg)?;
        }
        Err(ControlFlowError::Session(
            "connection request without a NewConnection from the server".to_string(),
        ))
    }
}

pub fn register_flow(
    addr: &str,
    name: &str,
    data_dir: &Path,
    streams: &ControlStreams,
) -> Result<DeviceIdentity, ControlFlowError> {
    let mut address = addr.to_string();
    for _ in 0..4 {
        match ControlSession::open_register(&address, name, streams) {
            Ok((cs, identity)) => {
                drop(cs);
                save_identity(data_dir, &identity)?;
                return Ok(identity);
            }
            Err(ControlFlowError::RedirectRequested { addr: Some(ip) }) => {
                address = format!("{ip}:{OFFICIAL_PORT}");
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(ControlFlowError::Session(
        "too many redirects (spec 01 §10.2: at most 3)".to_string(),
    ))
}

pub fn attach_flow(data_dir: &Path) -> Result<ControlSession, ControlFlowError> {
    let identity = load_identity(data_dir)?;
    let mut cs = ControlSession::open_attach(&identity)?;
    cs.send_login_attach(&identity.name, 0)?;
    Ok(cs)
}

const IDENTITY_FILE: &str = "identity";
/// Name used up to package 0.1.0-7.
const LEGACY_IDENTITY_FILE: &str = "identidade.txt";

/// Path of the identity file, after renaming a legacy one.
/// If the rename fails, the legacy path is returned: an existing identity must never look
/// missing, because the daemon would then register a new device.
pub fn identity_path(data_dir: &Path) -> PathBuf {
    let path = data_dir.join(IDENTITY_FILE);
    let legacy = data_dir.join(LEGACY_IDENTITY_FILE);
    if fs::symlink_metadata(&path).is_ok() || fs::symlink_metadata(&legacy).is_err() {
        return path;
    }
    match fs::rename(&legacy, &path) {
        Ok(()) => path,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => path,
        Err(e) => {
            tracing::warn!(error = %e, "could not rename the legacy identity file");
            legacy
        }
    }
}

/// Written atomically with mode 0600: the credential is a long-lived secret.
pub fn save_identity(data_dir: &Path, identity: &DeviceIdentity) -> Result<(), ControlFlowError> {
    if let Ok(meta) = fs::symlink_metadata(data_dir) {
        if meta.file_type().is_symlink() {
            return Err(ControlFlowError::IdentityFile(
                "the identity directory must not be a symlink".to_string(),
            ));
        }
    }
    let existed = data_dir.exists();
    fs::create_dir_all(data_dir).map_err(|e| ControlFlowError::IdentityFile(e.to_string()))?;
    #[cfg(unix)]
    if !existed {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700))
            .map_err(|e| ControlFlowError::IdentityFile(e.to_string()))?;
    }
    let path = data_dir.join(IDENTITY_FILE);
    let tmp = data_dir.join(format!(
        ".identity.{}.{}.tmp",
        std::process::id(),
        next_tmp_id()
    ));
    let outcome = (|| -> Result<(), ControlFlowError> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|e| ControlFlowError::IdentityFile(e.to_string()))?;
        let mut text = String::new();
        text.push_str(&format!("rid={}\n", identity.rid));
        text.push_str(&format!(
            "vip={}.{}.{}.{}\n",
            identity.vip[0], identity.vip[1], identity.vip[2], identity.vip[3]
        ));
        text.push_str(&format!(
            "servidor={}.{}.{}.{}\n",
            identity.server[0], identity.server[1], identity.server[2], identity.server[3]
        ));
        text.push_str(&format!("nome={}\n", identity.name));
        text.push_str(&format!("companion={}\n", hex_encode(&identity.companion)));
        text.push_str(&format!(
            "credencial={}\n",
            hex_encode(&identity.credential)
        ));
        if let Some(legacy) = &identity.legacy_credential {
            text.push_str(&format!("legada={}\n", hex_encode(legacy)));
        }
        file.write_all(text.as_bytes())
            .map_err(|e| ControlFlowError::IdentityFile(e.to_string()))?;
        file.sync_all()
            .map_err(|e| ControlFlowError::IdentityFile(e.to_string()))?;
        std::fs::rename(&tmp, &path).map_err(|e| ControlFlowError::IdentityFile(e.to_string()))?;
        match fs::remove_file(data_dir.join(LEGACY_IDENTITY_FILE)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                tracing::warn!(error = %e, "could not remove the legacy identity file");
            }
            _ => {}
        }
        #[cfg(unix)]
        {
            let dir = std::fs::File::open(data_dir)
                .map_err(|e| ControlFlowError::IdentityFile(e.to_string()))?;
            dir.sync_all()
                .map_err(|e| ControlFlowError::IdentityFile(e.to_string()))?;
        }
        Ok(())
    })();
    if outcome.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    outcome
}

fn next_tmp_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

pub fn load_identity(data_dir: &Path) -> Result<DeviceIdentity, ControlFlowError> {
    let path = identity_path(data_dir);
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = opts.open(&path).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => ControlFlowError::IdentityNotFound,
        _ => ControlFlowError::IdentityFile(e.to_string()),
    })?;
    let metadata = file
        .metadata()
        .map_err(|e| ControlFlowError::IdentityFile(e.to_string()))?;
    if !metadata.is_file() {
        return Err(ControlFlowError::IdentityFile(
            "the identity is not a regular file".to_string(),
        ));
    }
    if metadata.len() > 16384 {
        return Err(ControlFlowError::IdentityFile(
            "the identity file is too large".to_string(),
        ));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)
        .map_err(|e| ControlFlowError::IdentityFile(e.to_string()))?;
    DeviceIdentity::parse(&text).map_err(|e| ControlFlowError::IdentityFile(e.to_string()))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{:02x}", b));
    }
    out
}

fn random_selector() -> u64 {
    (rand::random::<u64>() % MAX_SELECTOR) + 1
}

impl From<std::net::AddrParseError> for ControlFlowError {
    fn from(e: std::net::AddrParseError) -> Self {
        ControlFlowError::TcpConnect(e.to_string())
    }
}

impl From<std::io::Error> for ControlFlowError {
    fn from(e: std::io::Error) -> Self {
        ControlFlowError::Io(e.to_string())
    }
}

/// The official server returns only the lower half of the number in the steps of a join.
fn same_request(answered: u64, asked: u64) -> bool {
    answered as u32 == asked as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_random_selector_range() {
        for _ in 0..100 {
            let s = random_selector();
            assert!((1..=MAX_SELECTOR).contains(&s));
        }
    }

    #[test]
    fn inbound_discovery_draws_are_random() {
        let hosts = [[127, 0, 0, 1], [127, 0, 0, 2]];
        let first = UdpPresence::new(&hosts).unwrap().random_draw;
        let second = UdpPresence::new(&hosts).unwrap().random_draw;
        assert_eq!(first.len(), 38);
        assert_ne!(first, second, "transaction ids must not be predictable");
    }

    #[test]
    fn only_a_missing_identity_file_reports_not_found() {
        let dir = std::env::temp_dir().join(format!(
            "radmin-identity-{}-{}",
            std::process::id(),
            next_tmp_id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let missing = load_identity(&dir);
        fs::write(dir.join(IDENTITY_FILE), "rid=1").unwrap();
        let corrupt = load_identity(&dir);
        fs::remove_file(dir.join(IDENTITY_FILE)).unwrap();
        fs::create_dir(dir.join(IDENTITY_FILE)).unwrap();
        let directory = load_identity(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(matches!(missing, Err(ControlFlowError::IdentityNotFound)));
        assert!(matches!(corrupt, Err(ControlFlowError::IdentityFile(_))));
        assert!(matches!(directory, Err(ControlFlowError::IdentityFile(_))));
    }

    #[test]
    fn test_identity_parse_write_roundtrip() {
        let original = DeviceIdentity {
            rid: 1001,
            vip: [26, 43, 60, 77],
            server: [203, 0, 113, 4],
            name: "Bancada-07".to_string(),
            companion: hex_decode("fdfd000000000000000000001a2b3c4d")
                .try_into()
                .unwrap(),
            credential: hex_decode(
                "a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf",
            ),
            legacy_credential: None,
        };
        let mut buf = Vec::new();
        original.write_to(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let parsed = DeviceIdentity::parse(&text).unwrap();
        assert_eq!(original, parsed);
    }

    #[test]
    fn test_identity_with_legacy_credential() {
        let original = DeviceIdentity {
            rid: 1001,
            vip: [26, 43, 60, 77],
            server: [203, 0, 113, 4],
            name: "Bancada-07".to_string(),
            companion: [
                0xfd, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1a, 0x2b, 0x3c, 0x4d,
            ],
            credential: vec![1, 2, 3, 4, 5, 6],
            legacy_credential: Some(vec![7, 8, 9]),
        };
        let mut buf = Vec::new();
        original.write_to(&mut buf).unwrap();
        let text = String::from_utf8(buf).unwrap();
        let parsed = DeviceIdentity::parse(&text).unwrap();
        assert_eq!(original, parsed);
    }

    #[test]
    fn test_identity_rejects_duplicates() {
        let text = "rid=1001\nrid=1002\nvip=26.0.0.1\nservidor=203.0.113.4\nnome=x\ncompanion=0102030405060708090a0b0c0d0e0f10\ncredencial=010203040506\n";
        assert!(DeviceIdentity::parse(text).is_err());
    }

    #[test]
    fn test_identity_rejects_invalid_values() {
        let base = "vip=26.0.0.1\nservidor=203.0.113.4\nnome=x\ncompanion=0102030405060708090a0b0c0d0e0f10\ncredencial=010203040506\n";
        assert!(DeviceIdentity::parse(&format!("rid=1000\n{base}")).is_err());
        assert!(DeviceIdentity::parse(
            &format!("rid=1001\n{base}").replace("26.0.0.1", "10.0.0.1")
        )
        .is_err());
        assert!(
            DeviceIdentity::parse(&format!("rid=1001\n{base}").replace("nome=x", "nome=")).is_err()
        );
        assert!(DeviceIdentity::parse(
            &format!("rid=1001\n{base}").replace("credencial=010203040506", "credencial=0102")
        )
        .is_err());
    }

    #[test]
    fn test_identity_debug_and_display_hide_credential() {
        let id = DeviceIdentity {
            rid: 1001,
            vip: [26, 43, 60, 77],
            server: [203, 0, 113, 4],
            name: "x".to_string(),
            companion: [1u8; 16],
            credential: b"super-secret".to_vec(),
            legacy_credential: Some(b"legacy-secret".to_vec()),
        };
        let debug = format!("{id:?}");
        let display = format!("{id}");
        for text in [debug, display] {
            assert!(!text.contains("super-secret"));
            assert!(!text.contains("legacy-secret"));
            assert!(text.contains("<redacted>"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn test_identity_persistence_permissions_and_roundtrip() {
        use std::os::unix::fs::PermissionsExt;
        let dir =
            std::env::temp_dir().join(format!("radmin-identity-perms-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let id = DeviceIdentity {
            rid: 1001,
            vip: [26, 43, 60, 77],
            server: [203, 0, 113, 4],
            name: "x".to_string(),
            companion: [1u8; 16],
            credential: b"super-secret".to_vec(),
            legacy_credential: None,
        };
        save_identity(&dir, &id).unwrap();
        let file = dir.join(IDENTITY_FILE);
        let perms = std::fs::metadata(&file).unwrap().permissions();
        assert_eq!(perms.mode() & 0o777, 0o600);
        assert_eq!(
            std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let parsed = load_identity(&dir).unwrap();
        assert_eq!(id, parsed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_legacy_identity_file_is_renamed_and_kept() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!(
            "radmin-identity-legacy-{}-{}",
            std::process::id(),
            next_tmp_id()
        ));
        let mut identity = DeviceIdentity {
            rid: 1002,
            vip: [26, 43, 60, 78],
            server: [203, 0, 113, 4],
            name: "x".to_string(),
            companion: [1u8; 16],
            credential: b"super-secret".to_vec(),
            legacy_credential: None,
        };
        save_identity(&dir, &identity).unwrap();
        let current = dir.join(IDENTITY_FILE);
        let legacy = dir.join(LEGACY_IDENTITY_FILE);
        fs::rename(&current, &legacy).unwrap();

        assert_eq!(load_identity(&dir).unwrap(), identity);
        assert!(!legacy.exists());
        assert_eq!(
            fs::metadata(&current).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // The current file wins over a leftover, and a save removes the leftover.
        fs::write(&legacy, "rid=1").unwrap();
        assert_eq!(load_identity(&dir).unwrap(), identity);
        identity.rid = 1003;
        save_identity(&dir, &identity).unwrap();
        assert!(!legacy.exists());
        assert_eq!(load_identity(&dir).unwrap(), identity);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_legacy_identity_never_looks_missing() {
        let dir = std::env::temp_dir().join(format!(
            "radmin-identity-bad-legacy-{}-{}",
            std::process::id(),
            next_tmp_id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let legacy = dir.join(LEGACY_IDENTITY_FILE);
        fs::write(&legacy, "rid=1").unwrap();
        let corrupt = load_identity(&dir);
        fs::remove_file(dir.join(IDENTITY_FILE)).unwrap();
        std::os::unix::fs::symlink("/etc/hostname", &legacy).unwrap();
        let link = load_identity(&dir);
        fs::remove_dir_all(&dir).unwrap();
        assert!(matches!(corrupt, Err(ControlFlowError::IdentityFile(_))));
        assert!(matches!(link, Err(ControlFlowError::IdentityFile(_))));
    }

    fn hex_decode(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
