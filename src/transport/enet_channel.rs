use crate::protocol::framing::FramedPacket;
use crate::transport::{ChannelConfig, PeerTransport};
use crate::Result;
use async_trait::async_trait;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

const HEADER_SIZE: usize = 8;
const HEADER_SHORT_SIZE: usize = 6;
const MTU: usize = 1400;
const MIN_MTU: u16 = 576;
const MAX_FRAGMENTS: u32 = 128;
const MAX_MESSAGE: usize = 65536;
const RELIABLE_FLAG: u8 = 0x80;
const MAX_COMMANDS: usize = 32;
const CONTROL_CHANNEL: u8 = 0xFF;

/// Keepalive PING interval while the connection is idle (§6.8).
const PING_INTERVAL_MS: i64 = 1000;
const DATA_CHANNEL: u8 = 0;
const SEND_WINDOW: u32 = 256;
const RECEIVE_WINDOW: u32 = 512;
const MAX_HELD: u32 = 256;
const MAX_REASSEMBLIES: u32 = 16;
const STATE_POLL: Duration = Duration::from_millis(50);

const COMMAND_SIZES: [usize; 13] = [0, 8, 40, 36, 8, 4, 6, 8, 24, 8, 12, 16, 0];

/// ENET channel timeouts (§6.9 and §6.12, all in ms).
#[derive(Debug, Clone, Copy)]
pub struct EnetTimeouts {
    pub retransmit_ms: i64,
    pub max_transmissions: u32,
    pub alive_ms: i64,
    pub command_limit_ms: i64,
    pub lifetime_ms: i64,
    pub full_resend_ms: i64,
}

impl Default for EnetTimeouts {
    fn default() -> Self {
        Self {
            retransmit_ms: 400,
            max_transmissions: 20,
            alive_ms: 5000,
            command_limit_ms: 35_000,
            lifetime_ms: 35_000,
            full_resend_ms: 10,
        }
    }
}

/// §6.7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnetState {
    Waiting,
    Verifying,
    Connected,
    Closed,
}

/// §6.7.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnetRole {
    Connector,
    Server,
}

#[derive(Debug, Clone, Default)]
pub struct EnetOptions {
    pub timeouts: EnetTimeouts,
}

/// Reliable command sent and not yet acknowledged (§6.9).
#[derive(Debug, Clone)]
struct PendingCommand {
    channel_id: u8,
    seq: u16,
    command: Vec<u8>,
    queued_ms: i64,
    last_sent_ms: i64,
    transmissions: u32,
}

/// Complete out-of-order message waiting for its turn (§6.10).
#[derive(Debug, Clone)]
struct HeldMessage {
    start_seq: u16,
    advance: u16,
    bytes: Vec<u8>,
}

/// Fragmented message being reassembled (§6.11).
#[derive(Debug, Clone)]
struct Reassembly {
    start_seq: u16,
    fragment_count: u32,
    total: u32,
    buf: Vec<u8>,
    received: Vec<bool>,
    offsets: Vec<u32>,
    sizes: Vec<u32>,
    n: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EnetCommandType {
    Acknowledge = 1,
    Connect = 2,
    VerifyConnect = 3,
    Disconnect = 4,
    Ping = 5,
    SendReliable = 6,
    SendUnreliable = 7,
    SendFragment = 8,
    SendUnsequenced = 9,
    BandwidthLimit = 10,
    ThrottleConfigure = 11,
}

#[derive(Debug, Clone)]
pub struct EnetHeader {
    pub peer_id: u16,
    pub sent_time: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct EnetCommand {
    pub kind: EnetCommandType,
    pub reliable: bool,
    pub channel_id: u8,
    pub seq: u16,
    pub fixed: Vec<u8>,
    pub bytes: Vec<u8>,
}

fn trace_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("RADMIN_ENET_TRACE").is_some())
}

macro_rules! trace {
    ($msg:expr) => {
        if trace_enabled() {
            eprintln!("ENET_TRACE {}", $msg);
        }
    };
}

#[derive(Debug, thiserror::Error)]
pub enum EnetError {
    #[error("short datagram: {0}")]
    ShortDatagram(usize),
    #[error("wrong checksum")]
    Checksum,
    #[error("no commands")]
    NoCommands,
    #[error("invalid command")]
    InvalidCommand,
    #[error("truncated command")]
    TruncatedCommand,
    #[error("truncated data")]
    TruncatedData,
    #[error("too many commands")]
    TooManyCommands,
    #[error("reliable command without sentTime")]
    ReliableWithoutSentTime,
    #[error("socket: {0}")]
    Io(#[from] std::io::Error),
    #[error("timeout")]
    Timeout,
    #[error("channel closed")]
    Closed,
}

impl From<anyhow::Error> for EnetError {
    fn from(e: anyhow::Error) -> Self {
        EnetError::Io(std::io::Error::other(e))
    }
}

/// Everything an ICMP message can raise on a connected socket. Its sender is not authenticated.
/// After EMSGSIZE the kernel knows the path MTU and fragments the retransmission.
fn is_transient_socket_error(error: &std::io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::ECONNREFUSED
                | libc::ECONNRESET
                | libc::EHOSTDOWN
                | libc::EHOSTUNREACH
                | libc::EMSGSIZE
                | libc::ENETUNREACH
                | libc::ENONET
                | libc::ENOPROTOOPT
                | libc::EPROTO
        )
    )
}

/// A connected UDP socket reports an earlier unreachable ICMP on the next call. The datagram
/// counts as lost: retransmission and the lifetime limit decide whether the peer is gone.
async fn send_datagram(sock: &UdpSocket, datagram: &[u8]) -> std::io::Result<()> {
    match sock.send(datagram).await {
        Err(e) if !is_transient_socket_error(&e) => Err(e),
        _ => Ok(()),
    }
}

fn crc32_checksum(data: &[u8]) -> u32 {
    crate::peer::direct_tcp::crc32_msb_first(data)
}

fn read_u16_be(data: &[u8]) -> u16 {
    u16::from_be_bytes([data[0], data[1]])
}

fn read_u32_be(data: &[u8]) -> u32 {
    u32::from_be_bytes([data[0], data[1], data[2], data[3]])
}

/// Milliseconds since a fixed process-wide epoch. `Instant::now().elapsed()` would always be
/// about zero and no connection timeout would ever fire.
fn now_ms() -> i64 {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    EPOCH.get_or_init(Instant::now).elapsed().as_millis() as i64
}

#[derive(Debug, Default)]
struct EnetStats {
    retransmissions: u64,
    duplicates: u64,
    out_of_order: u64,
    pending_peak: usize,
    queue_peak: usize,
    next_report_ms: i64,
}

#[derive(Debug)]
pub struct EnetConnection {
    sock: std::sync::Arc<UdpSocket>,
    role: EnetRole,
    options: EnetOptions,

    state: EnetState,
    close_reason: Option<EnetError>,
    started_ms: i64,
    connect_id: u32,
    peer_id: u16,
    connect_seen: bool,
    remote_connect_id: u32,
    mtu: u16,
    stats: Option<EnetStats>,
    data_seq: u16,
    control_seq: u16,
    next_ping_ms: i64,
    pending: Vec<PendingCommand>,
    delivered: u16,
    held: Vec<HeldMessage>,
    reassemblies: Vec<Reassembly>,
    queue: Vec<Vec<u8>>,
    last_rx_ms: i64,

    state_changed: tokio::sync::broadcast::Sender<()>,
    notify: std::sync::Arc<tokio::sync::Notify>,
    pump_alive: std::sync::Arc<AtomicBool>,
}

const NO_PEER_ID: u16 = 0x7FFF;
const OWN_PEER_ID: u16 = 0;
const DEFAULT_MTU: u16 = 1400;

impl EnetConnection {
    pub fn prepare(sock: UdpSocket, role: EnetRole, options: EnetOptions) -> Self {
        let now = now_ms();
        let connect_id = rand::random();
        let (state_changed, _) = tokio::sync::broadcast::channel(16);

        Self {
            sock: std::sync::Arc::new(sock),
            role,
            options,
            state: EnetState::Waiting,
            close_reason: None,
            started_ms: now,
            connect_id,
            peer_id: NO_PEER_ID,
            connect_seen: false,
            remote_connect_id: 0,
            mtu: DEFAULT_MTU,
            stats: (std::env::var_os("RADMIN_ENET_STATS").as_deref()
                == Some(std::ffi::OsStr::new("1")))
            .then(EnetStats::default),
            data_seq: 0,
            control_seq: 1,
            next_ping_ms: 0,
            pending: Vec::new(),
            delivered: 0,
            held: Vec::new(),
            reassemblies: Vec::new(),
            queue: Vec::new(),
            last_rx_ms: now,
            state_changed,
            notify: std::sync::Arc::new(tokio::sync::Notify::new()),
            pump_alive: std::sync::Arc::new(AtomicBool::new(false)),
        }
    }

    pub async fn wait_connected(&self, deadline: std::time::Instant) -> Result<(), EnetError> {
        loop {
            if self.state == EnetState::Closed {
                return Err(EnetError::Closed);
            }
            if self.state != EnetState::Waiting {
                return Ok(());
            }
            let remaining = deadline.duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(EnetError::Timeout);
            }
            let mut state_changed = self.state_changed.subscribe();
            tokio::select! {
                _ = state_changed.recv() => {}
                _ = tokio::time::sleep(remaining.min(STATE_POLL)) => {}
            }
        }
    }

    /// The connector sends CONNECT immediately (§6.7).
    pub async fn start(&mut self, role: EnetRole) -> Result<(), anyhow::Error> {
        self.role = role;

        if role == EnetRole::Connector {
            let mut connect_buf = [0u8; 40];
            connect_buf[0] = RELIABLE_FLAG | EnetCommandType::Connect as u8;
            connect_buf[1] = CONTROL_CHANNEL;
            connect_buf[2] = 0;
            connect_buf[3] = 1;
            // params: peer_id=0, mtu=1400, window=32768, channels=1, incoming_bandwidth=0,
            // outgoing_bandwidth=0, throttle=[5000,2,2]
            connect_buf[4..6].copy_from_slice(&0u16.to_be_bytes());
            connect_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
            connect_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
            connect_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
            connect_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
            connect_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
            connect_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
            connect_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
            connect_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
            connect_buf[36..40].copy_from_slice(&self.connect_id.to_be_bytes());

            self.enqueue(CONTROL_CHANNEL, 1, &connect_buf).await?;
        }

        Ok(())
    }

    pub fn is_connected(&self) -> bool {
        self.state == EnetState::Connected
    }

    pub fn debug_state(&self) -> EnetState {
        self.state
    }

    pub fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        self.sock.local_addr()
    }

    pub fn tear_down(&mut self) {
        self.set_state(EnetState::Closed);
        self.close_reason = Some(EnetError::Closed);
        self.disable_pump();
    }

    fn set_state(&mut self, next_state: EnetState) {
        if self.state != next_state {
            trace!(format!("state {:?} -> {:?}", self.state, next_state));
        }
        self.state = next_state;
        if next_state == EnetState::Closed {
            self.emit_stats(now_ms());
        }
        let _ = self.state_changed.send(());
    }

    pub fn enable_pump(&mut self) -> bool {
        if self.pump_alive.load(Ordering::SeqCst) {
            return false;
        }
        self.pump_alive.store(true, Ordering::SeqCst);
        true
    }

    pub fn pump_alive(&self) -> bool {
        self.pump_alive.load(Ordering::SeqCst)
    }

    fn disable_pump(&mut self) {
        self.pump_alive.store(false, Ordering::SeqCst);
        self.notify.notify_one();
    }

    fn timestamp(&self) -> u16 {
        (now_ms() - self.started_ms) as u16
    }
    pub fn clone_socket(&self) -> std::sync::Arc<UdpSocket> {
        std::sync::Arc::clone(&self.sock)
    }

    pub async fn send_message(&mut self, msg: &[u8]) -> Result<(), EnetError> {
        let datagrams = self.build_datagrams(msg)?;
        for datagram in datagrams {
            send_datagram(&self.sock, &datagram).await?;
        }
        Ok(())
    }

    fn fits_in_window(&self, len: usize) -> Result<bool, EnetError> {
        if self.state == EnetState::Closed {
            return Err(EnetError::Closed);
        }
        if len == 0 || len > MAX_MESSAGE {
            return Err(EnetError::InvalidCommand);
        }
        let in_flight = self
            .pending
            .iter()
            .find(|p| p.channel_id == DATA_CHANNEL)
            .map_or(0, |p| u32::from(self.data_seq.wrapping_sub(p.seq)) + 1);
        Ok(in_flight + commands_needed(len, self.mtu) <= SEND_WINDOW)
    }

    fn build_datagrams(&mut self, msg: &[u8]) -> Result<Vec<Vec<u8>>, EnetError> {
        if !self.fits_in_window(msg.len())? {
            return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock).into());
        }
        let start_seq = self.data_seq.wrapping_add(1);
        let k = commands_needed(msg.len(), self.mtu);
        let f = u32::from(self.mtu) - (HEADER_SIZE as u32 + 24);
        let mut buf = [0u8; MTU];
        let mut datagrams = Vec::with_capacity(k as usize);
        for i in 0..k {
            let cmd = if k == 1 {
                build_reliable(&mut buf, start_seq, msg)
            } else {
                let (fr, size) = Fragment::for_index(start_seq, msg.len() as u32, f, i);
                build_fragment(&mut buf, fr, &msg[fr.offset as usize..][..size as usize])
            };
            datagrams.push(build_datagram(self.peer_id, Some(self.timestamp()), cmd)?);
        }
        let now = now_ms();
        for datagram in &datagrams {
            self.data_seq = self.data_seq.wrapping_add(1);
            self.pending.push(PendingCommand {
                channel_id: DATA_CHANNEL,
                seq: self.data_seq,
                command: datagram[HEADER_SIZE..].to_vec(),
                queued_ms: now,
                last_sent_ms: now,
                transmissions: 1,
            });
        }
        self.record_pending_peak();
        Ok(datagrams)
    }

    /// §6.14.
    pub async fn process_datagram(&mut self, d: &[u8]) -> Result<(), EnetError> {
        if self.state == EnetState::Closed {
            return Ok(());
        }
        let (hdr, body) = match parse_header(d) {
            Ok(h) => h,
            Err(_) => return Ok(()),
        };
        let peer_seen = hdr.peer_id;
        let peer_ok = peer_seen == OWN_PEER_ID
            || (self.role == EnetRole::Server
                && peer_seen == NO_PEER_ID
                && body.first() == Some(&(RELIABLE_FLAG | EnetCommandType::Connect as u8)));
        if !peer_ok {
            trace!(format!(
                "filtered datagram peer_id={} ours={} adopted={} role={:?} state={:?}",
                hdr.peer_id, OWN_PEER_ID, self.peer_id, self.role, self.state
            ));
            return Ok(());
        }
        let rx_time = hdr.sent_time;
        let cmds = match parse_commands(hdr, body, &mut [0u8; MAX_COMMANDS * 40]) {
            Ok(cmds) => cmds,
            Err(error) => {
                trace!(format!("undecodable datagram dropped: {error}"));
                return Ok(());
            }
        };
        if peer_seen == NO_PEER_ID && cmds.len() != 1 {
            return Ok(());
        }
        let until = d.len().min(48);
        trace!(format!(
            "raw datagram [{}]",
            d[..until]
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        ));
        trace!(format!(
            "datagram peer_id={} commands={} body={} state={:?}",
            peer_seen,
            cmds.len(),
            body.len(),
            self.state
        ));
        for c in &cmds {
            trace!(format!(
                "command kind={:?} channel={} seq={} reliable={} bytes={}",
                c.kind,
                c.channel_id,
                c.seq,
                c.reliable,
                c.bytes.len()
            ));
        }
        self.last_rx_ms = now_ms();
        for cmd in &cmds {
            match self.handle_command(cmd, rx_time).await {
                Ok(()) => {}
                Err(EnetError::Io(e)) => return Err(EnetError::Io(e)),
                // Anyone who sees the address can send a command: an invalid one never ends
                // the channel.
                Err(error) => {
                    trace!(format!("invalid command dropped: {error}"));
                    return Ok(());
                }
            }
            if self.state == EnetState::Closed {
                return Ok(());
            }
        }
        Ok(())
    }

    /// §6.14.
    async fn handle_command(
        &mut self,
        cmd: &EnetCommand,
        rx_time: Option<u16>,
    ) -> Result<(), EnetError> {
        let reliable = cmd.reliable;
        let channel_id = cmd.channel_id;
        let seq = cmd.seq;
        match cmd.kind {
            EnetCommandType::Acknowledge => {
                let ack_seq = cmd.u16_at(4)?;
                trace!(format!(
                    "raw ack[{}] read_seq={} channel={} state={:?} role={:?}",
                    cmd.fixed
                        .iter()
                        .map(|x| format!("{x:02x}"))
                        .collect::<Vec<_>>()
                        .join(" "),
                    ack_seq,
                    channel_id,
                    self.state,
                    self.role
                ));
                if self.role == EnetRole::Connector
                    && self.state == EnetState::Waiting
                    && channel_id == CONTROL_CHANNEL
                    && ack_seq == 1
                {
                    return Ok(());
                }
                if self.remove_pending(channel_id, ack_seq)
                    && self.role == EnetRole::Server
                    && channel_id == CONTROL_CHANNEL
                    && ack_seq == 1
                    && self.state == EnetState::Verifying
                {
                    self.set_state(EnetState::Connected);
                }
            }
            EnetCommandType::Connect => self.handle_connect(cmd).await?,
            EnetCommandType::VerifyConnect => self.handle_verify(cmd)?,
            EnetCommandType::Disconnect => {
                if channel_id != CONTROL_CHANNEL {
                    return Err(EnetError::InvalidCommand);
                }
                self.set_state(EnetState::Closed);
                self.close_reason = Some(EnetError::Closed);
            }
            EnetCommandType::Ping
            | EnetCommandType::SendUnreliable
            | EnetCommandType::SendUnsequenced
            | EnetCommandType::BandwidthLimit
            | EnetCommandType::ThrottleConfigure => {}
            EnetCommandType::SendReliable => {
                if channel_id != DATA_CHANNEL || !reliable {
                    return Err(EnetError::InvalidCommand);
                }
                if cmd.bytes.is_empty() {
                    return Err(EnetError::InvalidCommand);
                }
                if self.state == EnetState::Waiting || !self.receive_reliable(seq, &cmd.bytes) {
                    return Ok(());
                }
            }
            EnetCommandType::SendFragment => {
                if channel_id != DATA_CHANNEL || !reliable {
                    return Err(EnetError::InvalidCommand);
                }
                let start_seq = cmd.u16_at(4)?;
                if self.state == EnetState::Waiting
                    || !self.receive_fragment(start_seq, &cmd.fixed, &cmd.bytes)?
                {
                    return Ok(());
                }
            }
        }
        if reliable {
            if let Some(t) = rx_time {
                self.acknowledge(channel_id, seq, t).await;
            }
        }
        Ok(())
    }

    /// CONNECT on the server side (§6.7).
    async fn handle_connect(&mut self, cmd: &EnetCommand) -> Result<(), EnetError> {
        if self.role != EnetRole::Server {
            return Err(EnetError::InvalidCommand);
        }
        if !cmd.reliable
            || cmd.channel_id != CONTROL_CHANNEL
            || u16::from_be_bytes(cmd.fixed[2..4].try_into().unwrap()) != 1
        {
            return Err(EnetError::InvalidCommand);
        }
        let requested_peer_id = u16::from_be_bytes(cmd.fixed[4..6].try_into().unwrap());
        let mtu = u16::from_be_bytes(cmd.fixed[6..8].try_into().unwrap());
        let connect_id = u32::from_be_bytes(cmd.fixed[36..40].try_into().unwrap());
        if requested_peer_id >= NO_PEER_ID {
            return Err(EnetError::InvalidCommand);
        }
        if self.connect_seen {
            if connect_id != self.remote_connect_id {
                return Err(EnetError::InvalidCommand);
            }
            if requested_peer_id != self.peer_id {
                return Err(EnetError::InvalidCommand);
            }
            return Ok(());
        }
        self.connect_seen = true;
        self.peer_id = requested_peer_id;
        self.remote_connect_id = connect_id;
        self.mtu = mtu.clamp(MIN_MTU, DEFAULT_MTU);
        let mut verify_buf = [0u8; 36];
        verify_buf[0] = RELIABLE_FLAG | EnetCommandType::VerifyConnect as u8;
        verify_buf[1] = CONTROL_CHANNEL;
        verify_buf[2] = 0;
        verify_buf[3] = 1;
        verify_buf[4..6].copy_from_slice(&OWN_PEER_ID.to_be_bytes());
        verify_buf[6..8].copy_from_slice(&self.mtu.to_be_bytes());
        verify_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        verify_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        verify_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        verify_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        verify_buf[24..36].copy_from_slice(&cmd.fixed[24..36]);
        self.enqueue(CONTROL_CHANNEL, 1, &verify_buf).await?;
        if self.state == EnetState::Waiting {
            self.set_state(EnetState::Verifying);
        }
        Ok(())
    }

    /// VERIFY_CONNECT on the connector side (§6.7).
    fn handle_verify(&mut self, cmd: &EnetCommand) -> Result<(), EnetError> {
        if self.role != EnetRole::Connector {
            return Err(EnetError::InvalidCommand);
        }
        if !cmd.reliable
            || cmd.channel_id != CONTROL_CHANNEL
            || u16::from_be_bytes(cmd.fixed[2..4].try_into().unwrap()) != 1
        {
            return Err(EnetError::InvalidCommand);
        }
        let peer_id = cmd.u16_at(4)?;
        let mtu = cmd.u16_at(6)?;
        if peer_id >= NO_PEER_ID {
            return Err(EnetError::InvalidCommand);
        }
        if self.state == EnetState::Connected && self.peer_id == peer_id {
            return Ok(());
        }
        if self.state != EnetState::Waiting
            || !self
                .pending
                .iter()
                .any(|p| p.channel_id == CONTROL_CHANNEL && p.seq == 1)
        {
            return Err(EnetError::InvalidCommand);
        }
        self.peer_id = peer_id;
        self.mtu = self.mtu.min(mtu.max(MIN_MTU));
        self.remove_pending(CONTROL_CHANNEL, 1);
        self.set_state(EnetState::Connected);
        Ok(())
    }

    /// SEND_RELIABLE (§6.10). Returns whether to acknowledge.
    fn receive_reliable(&mut self, seq: u16, bytes: &[u8]) -> bool {
        let d = seq.wrapping_sub(self.delivered);
        if d == 0 || d > 0x8000 || self.is_held(seq) {
            if let Some(e) = &mut self.stats {
                e.duplicates += 1;
            }
            return true;
        }
        if d > RECEIVE_WINDOW as u16 {
            return false;
        }
        if !self.has_room(d) {
            return false;
        }
        let copy = bytes.to_vec();
        if d == 1 {
            self.deliver(copy, 1);
            return true;
        }
        if let Some(e) = &mut self.stats {
            e.out_of_order += 1;
        }
        self.held.push(HeldMessage {
            start_seq: seq,
            advance: 1,
            bytes: copy,
        });
        true
    }

    /// SEND_FRAGMENT (§6.11).
    fn receive_fragment(
        &mut self,
        start_seq: u16,
        fixed: &[u8],
        bytes: &[u8],
    ) -> Result<bool, EnetError> {
        let fragment_count = read_u32_be(&fixed[8..]);
        let number = read_u32_be(&fixed[12..]);
        let total = read_u32_be(&fixed[16..]);
        let offset = read_u32_be(&fixed[20..]);
        if !(1..=MAX_FRAGMENTS).contains(&fragment_count)
            || number >= fragment_count
            || read_u16_be(&fixed[2..]) != start_seq.wrapping_add(number as u16)
            || !(1..=MAX_MESSAGE as u32).contains(&total)
            || offset > total
            || bytes.is_empty()
            || bytes.len() > (total - offset) as usize
        {
            return Err(EnetError::InvalidCommand);
        }
        let d = start_seq.wrapping_sub(self.delivered);
        if d == 0 || d > 0x8000 || self.is_held(start_seq) {
            if let Some(e) = &mut self.stats {
                e.duplicates += 1;
            }
            return Ok(true);
        }
        if u32::from(d) + fragment_count - 1 > RECEIVE_WINDOW {
            return Ok(false);
        }
        let idx = match self
            .reassemblies
            .iter()
            .position(|r| r.start_seq == start_seq)
        {
            Some(idx) => idx,
            None => {
                if !self.has_room(d)
                    || (self.reassemblies.len() >= MAX_REASSEMBLIES as usize && d != 1)
                {
                    return Ok(false);
                }
                let idx = self.reassemblies.len();
                self.reassemblies.push(Reassembly {
                    start_seq,
                    fragment_count,
                    total,
                    buf: vec![0; total as usize],
                    received: vec![false; fragment_count as usize],
                    offsets: vec![0; fragment_count as usize],
                    sizes: vec![0; fragment_count as usize],
                    n: 0,
                });
                idx
            }
        };
        let r = &mut self.reassemblies[idx];
        let i = number as usize;
        if r.fragment_count != fragment_count || r.total != total {
            return Err(EnetError::InvalidCommand);
        }
        if r.received[i] {
            if let Some(e) = &mut self.stats {
                e.duplicates += 1;
            }
            return Ok(true);
        }
        if let Some(e) = &mut self.stats {
            if d != 1 || r.received[..i].contains(&false) {
                e.out_of_order += 1;
            }
        }
        r.buf[offset as usize..][..bytes.len()].copy_from_slice(bytes);
        r.received[i] = true;
        r.offsets[i] = offset;
        r.sizes[i] = bytes.len() as u32;
        r.n += 1;
        if r.n < fragment_count {
            return Ok(true);
        }
        let r = self.reassemblies.swap_remove(idx);
        let mut sum = 0;
        for (offset, size) in r.offsets.iter().zip(&r.sizes) {
            if *offset != sum {
                return Err(EnetError::InvalidCommand);
            }
            sum += size;
        }
        if sum != total {
            return Err(EnetError::InvalidCommand);
        }
        let advance = fragment_count as u16;
        if d == 1 {
            self.deliver(r.buf, advance);
        } else {
            self.held.push(HeldMessage {
                start_seq,
                advance,
                bytes: r.buf,
            });
        }
        Ok(true)
    }

    /// Next in-order message goes to the queue, `delivered` advances and any held messages that
    /// follow are released in order.
    fn deliver(&mut self, msg: Vec<u8>, advance: u16) {
        self.queue.push(msg);
        self.delivered = self.delivered.wrapping_add(advance);
        loop {
            let found = self
                .held
                .iter()
                .position(|g| g.start_seq == self.delivered.wrapping_add(1));
            match found {
                Some(i) => {
                    let g = self.held.remove(i);
                    self.queue.push(g.bytes);
                    self.delivered = self.delivered.wrapping_add(g.advance);
                }
                None => break,
            }
        }
        if let Some(e) = &mut self.stats {
            e.queue_peak = e.queue_peak.max(self.queue.len());
        }
        // A message can overtake a reassembly that never completed.
        let delivered = self.delivered;
        let is_ahead = |seq: u16| (1..=0x8000).contains(&seq.wrapping_sub(delivered));
        self.held.retain(|g| is_ahead(g.start_seq));
        self.reassemblies.retain(|r| is_ahead(r.start_seq));
    }

    fn is_held(&self, seq: u16) -> bool {
        self.held.iter().any(|g| g.start_seq == seq)
    }

    fn has_room(&self, distance: u16) -> bool {
        let reserved = self.held.len() + self.queue.len() + self.reassemblies.len();
        reserved + usize::from(distance != 1) < MAX_HELD as usize
    }

    fn remove_pending(&mut self, channel_id: u8, seq: u16) -> bool {
        if let Some(pos) = self
            .pending
            .iter()
            .position(|p| p.channel_id == channel_id && p.seq == seq)
        {
            self.pending.remove(pos);
            let _ = self.state_changed.send(());
            return true;
        }
        false
    }

    /// Records a reliable command as pending and sends it immediately.
    async fn enqueue(&mut self, channel_id: u8, seq: u16, command: &[u8]) -> Result<(), EnetError> {
        let now = now_ms();
        let datagram = build_datagram(self.peer_id, Some(self.timestamp()), command)?;
        self.pending.push(PendingCommand {
            channel_id,
            seq,
            command: command.to_vec(),
            queued_ms: now,
            last_sent_ms: now,
            transmissions: 1,
        });
        self.record_pending_peak();
        send_datagram(&self.sock, &datagram).await?;
        Ok(())
    }

    async fn acknowledge(&mut self, channel_id: u8, seq: u16, received_time: u16) {
        trace!(format!("ack sent channel={channel_id} seq={seq}"));
        let ack = build_ack(channel_id, seq, received_time);
        if let Ok(datagram) = build_datagram(self.peer_id, Some(self.timestamp()), &ack) {
            let _ = send_datagram(&self.sock, &datagram).await;
        }
    }

    fn record_pending_peak(&mut self) {
        if let Some(e) = &mut self.stats {
            e.pending_peak = e.pending_peak.max(self.pending.len());
        }
    }

    fn emit_stats(&mut self, now: i64) {
        let Some(e) = &mut self.stats else {
            return;
        };
        if now < e.next_report_ms && self.state != EnetState::Closed {
            return;
        }
        e.next_report_ms = now + 10_000;
        eprintln!(
            "ENET_STATS retrans={} dup={} out_of_order={} pending={} peak={} rx_peak={} elapsed_ms={} local_port={}",
            e.retransmissions, e.duplicates, e.out_of_order, self.pending.len(),
            e.pending_peak, e.queue_peak, now - self.started_ms, self.sock.local_addr().map_or(0, |addr| addr.port())
        );
    }

    async fn check_timers(&mut self) {
        if self.state == EnetState::Closed {
            return;
        }
        let now = now_ms();
        self.emit_stats(now);
        let limits = self.options.timeouts;
        if self.state == EnetState::Connected && now >= self.next_ping_ms {
            self.control_seq = self.control_seq.wrapping_add(1);
            let seq = self.control_seq.max(2);
            self.control_seq = seq;
            let ping = build_ping(seq);
            if let Err(e) = self.enqueue(CONTROL_CHANNEL, seq, &ping).await {
                self.set_state(EnetState::Closed);
                self.close_reason = Some(e);
                return;
            }
            self.next_ping_ms = now + PING_INTERVAL_MS;
        }
        if now - self.last_rx_ms > limits.lifetime_ms {
            self.set_state(EnetState::Closed);
            self.close_reason = Some(EnetError::Timeout);
            return;
        }
        for i in 0..self.pending.len() {
            let p = &self.pending[i];
            if now - p.last_sent_ms < limits.retransmit_ms {
                continue;
            }
            if now - p.queued_ms >= limits.command_limit_ms
                || (p.transmissions >= limits.max_transmissions
                    && now - self.last_rx_ms > limits.alive_ms)
            {
                self.set_state(EnetState::Closed);
                self.close_reason = Some(EnetError::Timeout);
                return;
            }
            let send_result = match build_datagram(self.peer_id, Some(self.timestamp()), &p.command)
            {
                Ok(d) => send_datagram(&self.sock, &d).await.map_err(EnetError::Io),
                Err(e) => Err(e.into()),
            };
            if let Err(e) = send_result {
                self.set_state(EnetState::Closed);
                self.close_reason = Some(e);
                return;
            }
            self.pending[i].last_sent_ms = now_ms();
            self.pending[i].transmissions += 1;
            if let Some(e) = &mut self.stats {
                e.retransmissions += 1;
            }
        }
    }

    /// How long the pump may wait on the socket (until the next retransmission).
    fn next_wait(&self) -> Duration {
        let now = now_ms();
        let mut e = self.options.timeouts.retransmit_ms;
        if self.state == EnetState::Connected {
            e = e.min(self.next_ping_ms - now);
        }
        for p in &self.pending {
            let v = p.last_sent_ms + self.options.timeouts.retransmit_ms - now;
            if v < e {
                e = v;
            }
        }
        Duration::from_millis(e.max(0) as u64)
    }

    pub async fn pump_loop(
        sock: std::sync::Arc<UdpSocket>,
        connection: std::sync::Arc<tokio::sync::Mutex<EnetConnection>>,
    ) {
        let mut buf = [0u8; 65536];
        loop {
            let next_wait = {
                let mut c = connection.lock().await;
                c.check_timers().await;
                if c.state == EnetState::Closed {
                    c.disable_pump();
                    return;
                }
                c.next_wait()
            };
            match tokio::time::timeout(next_wait, sock.recv(&mut buf)).await {
                Ok(Ok(n)) => {
                    let mut c = connection.lock().await;
                    let previous = c.queue.len();
                    let result = c.process_datagram(&buf[..n]).await;
                    match result {
                        Ok(()) if c.queue.len() > previous => c.notify.notify_one(),
                        Ok(()) => {}
                        Err(err) => {
                            if c.state != EnetState::Closed {
                                c.set_state(EnetState::Closed);
                                c.close_reason = Some(err);
                            }
                            c.disable_pump();
                            return;
                        }
                    }
                }
                Ok(Err(e)) => {
                    if is_transient_socket_error(&e) {
                        // Port-unreachable ICMP is transient while the other side restarts, but it
                        // must not hide the peer's death: without checking timers here, a channel
                        // whose peer vanished and whose application keeps writing never closes.
                        let mut c = connection.lock().await;
                        c.check_timers().await;
                        drop(c);
                        let delay = {
                            let c = connection.lock().await;
                            c.next_wait().max(Duration::from_millis(50))
                        };
                        tokio::time::sleep(delay).await;
                        continue;
                    }
                    let mut c = connection.lock().await;
                    if c.state != EnetState::Closed {
                        c.set_state(EnetState::Closed);
                        c.close_reason = Some(EnetError::Io(e));
                    }
                    c.disable_pump();
                    return;
                }
                Err(_) => continue,
            }
        }
    }
}

#[derive(Debug)]
pub struct EnetChannel {
    connection: std::sync::Arc<tokio::sync::Mutex<EnetConnection>>,
    sock: std::sync::Arc<UdpSocket>,
    notify: std::sync::Arc<tokio::sync::Notify>,
    pump_alive: std::sync::Arc<AtomicBool>,
    pump: Option<tokio::task::JoinHandle<()>>,
}

impl EnetChannel {
    fn from_connection(connection: EnetConnection) -> Self {
        let sock = std::sync::Arc::clone(&connection.sock);
        let notify = std::sync::Arc::clone(&connection.notify);
        let pump_alive = std::sync::Arc::clone(&connection.pump_alive);
        Self {
            connection: std::sync::Arc::new(tokio::sync::Mutex::new(connection)),
            sock,
            notify,
            pump_alive,
            pump: None,
        }
    }

    pub fn prepare(sock: UdpSocket, role: EnetRole, options: EnetOptions) -> Self {
        Self::from_connection(EnetConnection::prepare(sock, role, options))
    }

    pub async fn from_socket(socket: UdpSocket, config: ChannelConfig) -> Result<Self> {
        Ok(Self::from_connection(
            EnetConnection::from_socket(socket, config).await?,
        ))
    }

    pub async fn start_with_pump(&mut self, role: EnetRole) -> Result<(), anyhow::Error> {
        if self.pump.is_some() {
            return Ok(());
        }
        {
            let mut c = self.connection.lock().await;
            c.start(role).await?;
            c.enable_pump();
        }
        let connection = std::sync::Arc::clone(&self.connection);
        let sock = std::sync::Arc::clone(&self.sock);
        self.pump = Some(tokio::spawn(EnetConnection::pump_loop(sock, connection)));
        Ok(())
    }

    pub async fn wait_connected(&self, deadline: std::time::Instant) -> Result<(), EnetError> {
        loop {
            let mut state_changed = {
                let c = self.connection.lock().await;
                if c.state == EnetState::Closed {
                    return Err(EnetError::Closed);
                }
                if c.state != EnetState::Waiting {
                    return Ok(());
                }
                c.state_changed.subscribe()
            };
            let remaining = deadline.duration_since(std::time::Instant::now());
            if remaining.is_zero() {
                return Err(EnetError::Timeout);
            }
            tokio::select! {
                _ = state_changed.recv() => {}
                _ = tokio::time::sleep(remaining.min(STATE_POLL)) => {}
            }
        }
    }

    async fn next_queued(&mut self) -> Result<Option<FramedPacket>> {
        let mut c = self.connection.lock().await;
        if !c.queue.is_empty() {
            let bytes = c.queue.remove(0);
            return Ok(Some(FramedPacket::new(bytes)?));
        }
        if c.state == EnetState::Closed || !c.pump_alive() {
            return Err(EnetError::Closed.into());
        }
        Ok(None)
    }

    pub(crate) async fn try_send(&mut self, bytes: &[u8]) -> Result<bool> {
        let datagrams = {
            let mut c = self.connection.lock().await;
            if !c.fits_in_window(bytes.len())? {
                return Ok(false);
            }
            c.build_datagrams(bytes)?
        };
        for datagram in datagrams {
            trace!(format!(
                "out bytes={} datagram={}",
                bytes.len(),
                datagram.len()
            ));
            send_datagram(&self.sock, &datagram).await?;
        }
        Ok(true)
    }

    async fn send_bytes(&mut self, bytes: &[u8]) -> Result<()> {
        while !self.try_send(bytes).await? {
            let mut state_changed = {
                let c = self.connection.lock().await;
                if c.fits_in_window(bytes.len())? {
                    continue;
                }
                c.state_changed.subscribe()
            };
            if self.pump.is_none() {
                return Err(std::io::Error::from(std::io::ErrorKind::WouldBlock).into());
            }
            let _ = state_changed.recv().await;
        }
        Ok(())
    }

    async fn receive_queued(&mut self) -> Result<FramedPacket> {
        loop {
            if let Some(frame) = self.next_queued().await? {
                return Ok(frame);
            }
            self.notify.notified().await;
        }
    }

    pub async fn tear_down(&mut self) {
        {
            let mut c = self.connection.lock().await;
            c.tear_down();
        }
        self.pump_alive.store(false, Ordering::SeqCst);
        self.notify.notify_one();
        if let Some(pump) = self.pump.as_ref() {
            pump.abort();
        }
    }

    pub async fn close(&mut self) -> Result<()> {
        self.tear_down().await;
        Ok(())
    }
}

impl Drop for EnetChannel {
    fn drop(&mut self) {
        self.pump_alive.store(false, Ordering::SeqCst);
        self.notify.notify_one();
        if let Some(pump) = self.pump.as_ref() {
            pump.abort();
        }
    }
}

#[async_trait]
impl PeerTransport for EnetChannel {
    async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        self.send_bytes(&payload).await
    }

    async fn receive(&mut self) -> Result<FramedPacket> {
        if self.pump.is_some() {
            self.receive_queued().await
        } else {
            let mut c = self.connection.lock().await;
            c.receive().await
        }
    }
}

impl EnetConnection {
    /// Connects as the ENET connector (§6.7).
    pub async fn connect(addr: &str, _config: ChannelConfig) -> Result<Self> {
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect(addr).await?;
        let mut c = Self::prepare(socket, EnetRole::Connector, EnetOptions::default());
        c.start(EnetRole::Connector).await?;
        Ok(c)
    }

    /// Server mode.
    pub async fn from_socket(socket: UdpSocket, _config: ChannelConfig) -> Result<Self> {
        let mut c = Self::prepare(socket, EnetRole::Server, EnetOptions::default());
        c.start(EnetRole::Server).await?;
        Ok(c)
    }

    /// Sends a message on channel 0.
    pub async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        self.send_message(&payload).await?;
        Ok(())
    }

    pub async fn receive(&mut self) -> Result<FramedPacket> {
        if !self.queue.is_empty() {
            let data = self.queue.remove(0);
            return Ok(FramedPacket::new(data)?);
        }
        if self.state == EnetState::Closed {
            return Err(EnetError::Closed.into());
        }
        let mut buf = [0u8; 65536];
        let n = self.sock.recv(&mut buf).await?;
        let (hdr, body) = parse_header(&buf[..n])?;
        let mut out_buf = [0u8; MAX_COMMANDS * 40];
        let cmds = parse_commands(hdr, body, &mut out_buf)?;
        for cmd in cmds {
            if cmd.kind == EnetCommandType::SendReliable && !cmd.bytes.is_empty() {
                return Ok(FramedPacket::new(cmd.bytes)?);
            }
        }
        Err(EnetError::Closed.into())
    }

    pub async fn receive_queued(&mut self) -> Result<FramedPacket> {
        loop {
            if !self.queue.is_empty() {
                let bytes = self.queue.remove(0);
                return Ok(FramedPacket::new(bytes)?);
            }
            if self.state == EnetState::Closed || !self.pump_alive() {
                return Err(EnetError::Closed.into());
            }
            self.notify.notified().await;
        }
    }

    pub async fn receive_framed(&mut self) -> Result<FramedPacket> {
        if self.pump_alive() {
            self.receive_queued().await
        } else {
            self.receive().await
        }
    }

    /// One pump iteration, for tests.
    pub async fn poll_recv(&mut self) -> Result<(), EnetError> {
        let mut buf = [0u8; 65536];
        match tokio::time::timeout(Duration::from_millis(10), self.sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                eprintln!(
                    "DEBUG poll_recv: self={:p} local={:?} received from {:?} len={}",
                    self as *const Self,
                    self.sock.local_addr().ok(),
                    src,
                    n
                );
                self.process_datagram(&buf[..n]).await
            }
            Ok(Err(e)) => Err(EnetError::Io(e)),
            Err(_) => Ok(()),
        }
    }

    pub async fn close(&mut self) -> Result<()> {
        self.tear_down();
        Ok(())
    }

    pub fn config(&self) -> &ChannelConfig {
        static DEFAULT: std::sync::OnceLock<ChannelConfig> = std::sync::OnceLock::new();
        DEFAULT.get_or_init(ChannelConfig::default)
    }
}

/// §6.2.
fn parse_header(d: &[u8]) -> Result<(EnetHeader, &[u8]), EnetError> {
    if d.len() < HEADER_SIZE {
        return Err(EnetError::ShortDatagram(d.len()));
    }
    let stored_crc = read_u32_be(&d[0..4]);
    let mut zeroed = d.to_vec();
    zeroed[0..4].copy_from_slice(&[0, 0, 0, 0]);
    let calc_crc = crc32_checksum(&zeroed);
    if stored_crc != calc_crc {
        return Err(EnetError::Checksum);
    }
    let pid = read_u16_be(&d[4..6]);
    if pid & 0x8000 != 0 {
        if d.len() < HEADER_SIZE {
            return Err(EnetError::ShortDatagram(d.len()));
        }
        Ok((
            EnetHeader {
                peer_id: pid & 0x7FFF,
                sent_time: Some(read_u16_be(&d[6..8])),
            },
            &d[8..],
        ))
    } else {
        Ok((
            EnetHeader {
                peer_id: pid,
                sent_time: None,
            },
            &d[6..],
        ))
    }
}

/// Delimits every command in the datagram (§6.5).
fn parse_commands(
    hdr: EnetHeader,
    body: &[u8],
    _out: &mut [u8],
) -> Result<Vec<EnetCommand>, EnetError> {
    if body.is_empty() {
        return Err(EnetError::NoCommands);
    }
    let mut rest = body;
    let mut n = 0;
    let mut encoded_commands = Vec::new();
    while !rest.is_empty() {
        if n >= MAX_COMMANDS {
            return Err(EnetError::TooManyCommands);
        }
        if rest.len() < 4 {
            return Err(EnetError::TruncatedCommand);
        }
        let b = rest[0];
        if b & 0x70 != 0 {
            return Err(EnetError::InvalidCommand);
        }
        let t = b & 0x0F;
        if t == 0 || t as usize >= COMMAND_SIZES.len() {
            return Err(EnetError::InvalidCommand);
        }
        let fixed = COMMAND_SIZES[t as usize];
        if rest.len() < fixed {
            return Err(EnetError::TruncatedCommand);
        }
        let reliable = b & RELIABLE_FLAG != 0;
        if reliable && hdr.sent_time.is_none() {
            return Err(EnetError::ReliableWithoutSentTime);
        }
        let dl: usize = match t {
            6 => read_u16_be(&rest[4..6]) as usize,
            7..=9 => read_u16_be(&rest[6..8]) as usize,
            _ => 0,
        };
        if rest.len() - fixed < dl {
            return Err(EnetError::TruncatedData);
        }
        let kind = match t {
            1 => EnetCommandType::Acknowledge,
            2 => EnetCommandType::Connect,
            3 => EnetCommandType::VerifyConnect,
            4 => EnetCommandType::Disconnect,
            5 => EnetCommandType::Ping,
            6 => EnetCommandType::SendReliable,
            7 => EnetCommandType::SendUnreliable,
            8 => EnetCommandType::SendFragment,
            9 => EnetCommandType::SendUnsequenced,
            10 => EnetCommandType::BandwidthLimit,
            11 => EnetCommandType::ThrottleConfigure,
            _ => return Err(EnetError::InvalidCommand),
        };
        encoded_commands.push(EnetCommand {
            kind,
            reliable,
            channel_id: rest[1],
            seq: read_u16_be(&rest[2..4]),
            fixed: rest[..fixed].to_vec(),
            bytes: rest[fixed..fixed + dl].to_vec(),
        });
        rest = &rest[fixed + dl..];
        n += 1;
    }
    Ok(encoded_commands)
}

impl EnetCommand {
    fn u16_at(&self, off: usize) -> Result<u16, EnetError> {
        if self.fixed.len() < off + 2 {
            return Err(EnetError::TruncatedCommand);
        }
        Ok(u16::from_be_bytes([self.fixed[off], self.fixed[off + 1]]))
    }
}

/// §6.3.
fn build_datagram(
    peer_id: u16,
    sent_time: Option<u16>,
    encoded_commands: &[u8],
) -> Result<Vec<u8>> {
    let h = if sent_time.is_some() {
        HEADER_SIZE
    } else {
        HEADER_SHORT_SIZE
    };
    let mut buf = vec![0u8; h + encoded_commands.len()];
    if let Some(t) = sent_time {
        buf[4..6].copy_from_slice(&(peer_id | 0x8000).to_be_bytes());
        buf[6..8].copy_from_slice(&t.to_be_bytes());
    } else {
        buf[4..6].copy_from_slice(&peer_id.to_be_bytes());
    }
    buf[h..].copy_from_slice(encoded_commands);
    let crc = crc32_checksum(&buf);
    buf[0..4].copy_from_slice(&crc.to_be_bytes());
    Ok(buf)
}

/// SEND_RELIABLE (§6.6).
fn build_reliable<'a>(buf: &'a mut [u8], seq: u16, bytes: &[u8]) -> &'a [u8] {
    let len = COMMAND_SIZES[6] + bytes.len();
    let c = &mut buf[..len];
    c[0] = RELIABLE_FLAG | EnetCommandType::SendReliable as u8;
    c[1] = DATA_CHANNEL;
    c[2..4].copy_from_slice(&seq.to_be_bytes());
    c[4..6].copy_from_slice(&(bytes.len() as u16).to_be_bytes());
    c[6..].copy_from_slice(bytes);
    &c[..len]
}

/// SEND_FRAGMENT (§6.6).
fn build_fragment<'a>(buf: &'a mut [u8], fr: Fragment, bytes: &[u8]) -> &'a [u8] {
    let len = 24 + bytes.len();
    let c = &mut buf[..len];
    c[0] = RELIABLE_FLAG | EnetCommandType::SendFragment as u8;
    c[1] = DATA_CHANNEL;
    c[2..4].copy_from_slice(&fr.seq.to_be_bytes());
    c[4..6].copy_from_slice(&fr.start_seq.to_be_bytes());
    c[6..8].copy_from_slice(&(bytes.len() as u16).to_be_bytes());
    c[8..12].copy_from_slice(&fr.fragment_count.to_be_bytes());
    c[12..16].copy_from_slice(&fr.number.to_be_bytes());
    c[16..20].copy_from_slice(&fr.total.to_be_bytes());
    c[20..24].copy_from_slice(&fr.offset.to_be_bytes());
    c[24..].copy_from_slice(bytes);
    &c[..len]
}

/// Reliable keepalive PING on the control channel (§6.8), as the official peer sends when the
/// connection is idle.
fn build_ping(seq: u16) -> [u8; 4] {
    let mut b = [0u8; 4];
    b[0] = RELIABLE_FLAG | EnetCommandType::Ping as u8;
    b[1] = CONTROL_CHANNEL;
    b[2..4].copy_from_slice(&seq.to_be_bytes());
    b
}

fn build_ack(channel_id: u8, seq: u16, received_time: u16) -> Vec<u8> {
    let mut b = vec![0u8; 8];
    b[0] = EnetCommandType::Acknowledge as u8;
    b[1] = channel_id;
    b[2..4].copy_from_slice(&0u16.to_be_bytes());
    b[4..6].copy_from_slice(&seq.to_be_bytes());
    b[6..8].copy_from_slice(&received_time.to_be_bytes());
    b
}

/// Number of commands a `len`-byte message takes with this MTU (§6.11).
fn commands_needed(len: usize, mtu: u16) -> u32 {
    let f = mtu as usize - (HEADER_SIZE + 24);
    if len <= f {
        1
    } else {
        len.div_ceil(f) as u32
    }
}

/// SEND_FRAGMENT fields (§6.6).
#[derive(Debug, Clone, Copy)]
struct Fragment {
    seq: u16,
    start_seq: u16,
    fragment_count: u32,
    number: u32,
    total: u32,
    offset: u32,
}

impl Fragment {
    fn for_index(start_seq: u16, total: u32, f: u32, i: u32) -> (Fragment, u32) {
        let n = total.div_ceil(f);
        let off = i * f;
        let size = f.min(total - off);
        (
            Fragment {
                seq: start_seq.wrapping_add(i as u16),
                start_seq,
                fragment_count: n,
                number: i,
                total,
                offset: off,
            },
            size,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_raised_by_icmp_are_transient() {
        for code in [
            libc::ECONNREFUSED,
            libc::EHOSTDOWN,
            libc::EHOSTUNREACH,
            libc::EMSGSIZE,
            libc::ENETUNREACH,
            libc::ENONET,
            libc::ENOPROTOOPT,
            libc::EPROTO,
        ] {
            assert!(is_transient_socket_error(
                &std::io::Error::from_raw_os_error(code)
            ));
        }
        assert!(!is_transient_socket_error(
            &std::io::Error::from_raw_os_error(libc::EBADF)
        ));
    }

    #[test]
    fn test_enet_header_roundtrip() {
        let peer_id: u16 = 1234;
        let sent_time: u16 = 5678;
        let ack = build_ack(DATA_CHANNEL, 1, sent_time);
        let datagram = build_datagram(peer_id, Some(sent_time), &ack).unwrap();
        assert!(datagram.len() >= HEADER_SIZE + ack.len());
        let (header, _) = parse_header(&datagram).unwrap();
        assert_eq!(header.peer_id, peer_id);
        assert_eq!(header.sent_time, Some(sent_time));
    }

    #[test]
    fn test_enet_command_encoding() {
        let mut connect_buf = [0u8; 40];
        connect_buf[0] = RELIABLE_FLAG | EnetCommandType::Connect as u8;
        connect_buf[1] = CONTROL_CHANNEL;
        connect_buf[2] = 0;
        connect_buf[3] = 1;
        connect_buf[4..6].copy_from_slice(&0u16.to_be_bytes());
        connect_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        connect_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        connect_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        connect_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        connect_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[36..40].copy_from_slice(&0x12345678u32.to_be_bytes());
        let datagram = build_datagram(0, Some(0), &connect_buf).unwrap();
        let commands = parse_commands(
            EnetHeader {
                peer_id: NO_PEER_ID,
                sent_time: Some(0),
            },
            &datagram[8..],
            &mut [0u8; MAX_COMMANDS * 40],
        )
        .unwrap();
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].kind, EnetCommandType::Connect);
        assert_eq!(commands[0].channel_id, CONTROL_CHANNEL);
        assert_eq!(commands[0].seq, 1);
        assert!(commands[0].reliable);
    }

    #[test]
    fn test_enet_ack_command() {
        let ack = build_ack(DATA_CHANNEL, 42, 999);
        assert_eq!(ack.len(), 8);
        assert_eq!(ack[0], EnetCommandType::Acknowledge as u8);
        assert_eq!(ack[1], DATA_CHANNEL);
        assert_eq!(read_u16_be(&ack[4..6]), 42);
        assert_eq!(read_u16_be(&ack[6..8]), 999);
    }

    #[test]
    fn test_commands_needed() {
        let f = DEFAULT_MTU as usize - (HEADER_SIZE + 24);
        assert_eq!(f, 1368);
        assert_eq!(commands_needed(3000, DEFAULT_MTU), 3);
    }

    #[tokio::test]
    async fn test_reliable_in_order_delivery() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = EnetConnection::prepare(sock, EnetRole::Connector, EnetOptions::default());
        c.state = EnetState::Connected;
        c.peer_id = 1;

        let mut cmd_buf = [0u8; 6 + 5];
        cmd_buf[0] = RELIABLE_FLAG | EnetCommandType::SendReliable as u8;
        cmd_buf[1] = DATA_CHANNEL;
        cmd_buf[2..4].copy_from_slice(&1u16.to_be_bytes());
        cmd_buf[4..6].copy_from_slice(&5u16.to_be_bytes());
        cmd_buf[6..].copy_from_slice(b"hello");
        let datagram = build_datagram(0, Some(0), &cmd_buf).unwrap();
        c.process_datagram(&datagram).await.unwrap();

        assert_eq!(c.queue.len(), 1);
        assert_eq!(c.queue[0], b"hello");
        assert_eq!(c.delivered, 1);
    }

    #[tokio::test]
    async fn undecodable_datagrams_are_dropped_without_side_effects() {
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        sock.connect(peer_addr).await.unwrap();
        let mut c = EnetConnection::prepare(sock, EnetRole::Server, EnetOptions::default());
        for body in [&[0x0cu8, 0, 0, 0][..], &[0x86, 0, 0, 1][..], &[0x70][..]] {
            let datagram = build_datagram(OWN_PEER_ID, Some(1), body).unwrap();
            assert!(c.process_datagram(&datagram).await.is_ok());
        }
        assert_eq!(c.state, EnetState::Waiting);
    }

    #[tokio::test]
    async fn a_refused_send_is_left_to_retransmission() {
        let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = closed.local_addr().unwrap();
        drop(closed);
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(peer_addr).await.unwrap();
        let mut c = EnetConnection::prepare(
            sock,
            EnetRole::Connector,
            EnetOptions {
                timeouts: EnetTimeouts {
                    retransmit_ms: 1,
                    ..EnetTimeouts::default()
                },
            },
        );
        c.start(EnetRole::Connector).await.unwrap();
        for _ in 0..5 {
            tokio::time::sleep(Duration::from_millis(5)).await;
            c.check_timers().await;
        }
        assert_ne!(c.state, EnetState::Closed);
        assert_eq!(
            c.pending.len(),
            1,
            "CONNECT stays pending for retransmission"
        );
    }

    #[tokio::test]
    async fn test_out_of_order_delivery() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = EnetConnection::prepare(sock, EnetRole::Connector, EnetOptions::default());
        c.state = EnetState::Connected;
        c.peer_id = 1;
        c.delivered = 10;

        let mut cmd_buf = [0u8; 6 + 4];
        cmd_buf[0] = RELIABLE_FLAG | EnetCommandType::SendReliable as u8;
        cmd_buf[1] = DATA_CHANNEL;
        cmd_buf[2..4].copy_from_slice(&12u16.to_be_bytes());
        cmd_buf[4..6].copy_from_slice(&4u16.to_be_bytes());
        cmd_buf[6..10].copy_from_slice(b"last");
        let datagram = build_datagram(0, Some(0), &cmd_buf).unwrap();
        c.process_datagram(&datagram).await.unwrap();
        assert_eq!(c.queue.len(), 0);
        assert_eq!(c.held.len(), 1);

        let mut cmd_buf2 = [0u8; 6 + 2];
        cmd_buf2[0] = RELIABLE_FLAG | EnetCommandType::SendReliable as u8;
        cmd_buf2[1] = DATA_CHANNEL;
        cmd_buf2[2..4].copy_from_slice(&11u16.to_be_bytes());
        cmd_buf2[4..6].copy_from_slice(&2u16.to_be_bytes());
        cmd_buf2[6..8].copy_from_slice(b"go");
        let datagram = build_datagram(0, Some(0), &cmd_buf2).unwrap();
        c.process_datagram(&datagram).await.unwrap();
        assert_eq!(c.queue.len(), 2);
        assert_eq!(c.queue[0], b"go");
        assert_eq!(c.queue[1], b"last");
        assert_eq!(c.delivered, 12);
        assert_eq!(c.held.len(), 0);
    }

    #[tokio::test]
    async fn retransmission_preserves_fragment_sequence_and_window() {
        let remote = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let remote_addr = remote.local_addr().unwrap();
        sock.connect(remote_addr).await.unwrap();
        let mut c = EnetConnection::prepare(sock, EnetRole::Connector, EnetOptions::default());
        c.state = EnetState::Connected;
        c.peer_id = OWN_PEER_ID;
        c.stats = Some(EnetStats::default());
        c.next_ping_ms = i64::MAX;
        c.data_seq = u16::MAX - 1;
        let original = c.build_datagrams(&[0x42; 3000]).unwrap();
        assert_eq!(c.data_seq, 1);
        for seq in [1, u16::MAX, 1] {
            let ack = build_ack(DATA_CHANNEL, seq, 0);
            let d = build_datagram(OWN_PEER_ID, None, &ack).unwrap();
            c.process_datagram(&d).await.unwrap();
        }
        assert_eq!(c.pending.len(), 1);
        assert_eq!(c.pending[0].seq, 0);
        let mut buf = [0; MTU];
        for attempt in 2..=4 {
            c.pending[0].last_sent_ms -= c.options.timeouts.retransmit_ms;
            c.check_timers().await;
            let n = tokio::time::timeout(Duration::from_secs(1), remote.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(buf[HEADER_SIZE..n], original[1][HEADER_SIZE..]);
            assert_eq!(c.data_seq, 1);
            assert_eq!(c.pending.len(), 1);
            assert_eq!(c.pending[0].transmissions, attempt);
        }
        let e = c.stats.as_ref().unwrap();
        assert_eq!(e.retransmissions, 3);
        assert_eq!(e.pending_peak, 3);
        for _ in 2..SEND_WINDOW {
            c.build_datagrams(b"x").unwrap();
            assert!(c.remove_pending(DATA_CHANNEL, c.data_seq));
        }
        assert!(!c.fits_in_window(1).unwrap());
        assert!(c.build_datagrams(b"x").is_err());
        assert_eq!(c.pending.len(), 1);
        assert!(c.remove_pending(DATA_CHANNEL, 0));
        assert!(c.fits_in_window(MAX_MESSAGE).unwrap());
    }

    #[tokio::test]
    async fn bounded_queue_reserves_room_for_fragments_and_gap() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = EnetConnection::prepare(sock, EnetRole::Connector, EnetOptions::default());
        let mut buf = [0; MTU];
        c.stats = Some(EnetStats::default());
        for i in [1, 1, 0] {
            let (fr, _) = Fragment::for_index(2, 2, 1, i);
            let cmd = build_fragment(&mut buf, fr, &[i as u8]);
            assert!(c.receive_fragment(2, cmd, &cmd[24..]).unwrap());
            if i == 1 {
                for seq in 4..=MAX_HELD as u16 + 1 {
                    assert!(c.receive_reliable(seq, b"x"));
                }
                assert!(!c.receive_reliable(MAX_HELD as u16 + 2, b"x"));
            }
        }
        assert!(c.receive_reliable(1, b"a"));
        assert_eq!(c.queue.len(), MAX_HELD as usize);
        assert_eq!(c.queue[1], [0, 1]);
        let e = c.stats.as_ref().unwrap();
        assert_eq!(e.queue_peak, MAX_HELD as usize);
        assert_eq!(e.duplicates, u64::from(MAX_HELD) - 1);
        assert_eq!(e.out_of_order, u64::from(MAX_HELD));
        let next = c.delivered.wrapping_add(1);
        assert!(!c.receive_reliable(next, b"x"));
        c.queue.remove(0);
        assert!(c.receive_reliable(next, b"x"));
    }

    #[tokio::test]
    async fn an_overtaken_reassembly_is_freed() {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = EnetConnection::prepare(sock, EnetRole::Connector, EnetOptions::default());
        let mut buf = [0; MTU];
        // The sequence numbers pass their highest value on the way.
        c.delivered = u16::MAX - MAX_HELD as u16;
        for step in 1..=2 * MAX_HELD as u16 {
            let seq = c.delivered.wrapping_add(1);
            assert_eq!(seq, (u16::MAX - MAX_HELD as u16).wrapping_add(step));
            let (fr, _) = Fragment::for_index(seq, 2, 1, 0);
            let cmd = build_fragment(&mut buf, fr, b"f");
            assert!(c.receive_fragment(seq, cmd, &cmd[24..]).unwrap());
            assert!(c.receive_reliable(seq, b"x"), "sequence {seq}");
            assert!(c.reassemblies.is_empty(), "sequence {seq}");
            c.queue.clear();
        }
    }

    #[tokio::test]
    async fn test_fragment_reassembly() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut c = EnetConnection::prepare(sock, EnetRole::Connector, EnetOptions::default());
        c.state = EnetState::Connected;
        c.peer_id = 1;
        c.delivered = 99;

        let payload: Vec<u8> = (0..3000).map(|i| (i % 256) as u8).collect();
        let f = (DEFAULT_MTU as u32) - (HEADER_SIZE as u32 + 24);

        for i in [2u32, 0, 1] {
            let (fr, size) = Fragment::for_index(100, payload.len() as u32, f, i);
            let mut cmd_buf = [0u8; 24 + 1400];
            let cmd = build_fragment(
                &mut cmd_buf,
                fr,
                &payload[fr.offset as usize..][..size as usize],
            );
            let datagram = build_datagram(0, Some(0), cmd).unwrap();
            c.process_datagram(&datagram).await.unwrap();
        }

        assert_eq!(c.queue.len(), 1);
        assert_eq!(c.queue[0], payload);
        assert_eq!(c.delivered, 102);
    }

    #[tokio::test]
    async fn test_handshake_server_connect() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect("127.0.0.1:9999").await.unwrap();
        let mut c = EnetConnection::prepare(sock, EnetRole::Server, EnetOptions::default());

        let mut connect_buf = [0u8; 40];
        connect_buf[0] = RELIABLE_FLAG | EnetCommandType::Connect as u8;
        connect_buf[1] = CONTROL_CHANNEL;
        connect_buf[2] = 0;
        connect_buf[3] = 1;
        connect_buf[4..6].copy_from_slice(&3u16.to_be_bytes());
        connect_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        connect_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        connect_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        connect_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        connect_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[36..40].copy_from_slice(&0xabcdef01u32.to_be_bytes());
        let datagram = build_datagram(NO_PEER_ID, Some(0), &connect_buf).unwrap();
        c.process_datagram(&datagram).await.unwrap();

        assert_eq!(c.state, EnetState::Verifying);
        assert_eq!(
            c.peer_id, 3,
            "the server adopts the outgoingPeerID requested by the connector"
        );
        assert_eq!(c.remote_connect_id, 0xabcdef01);
    }

    #[tokio::test]
    async fn test_server_ignores_reserved_outgoing_peer_id() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect("127.0.0.1:9999").await.unwrap();
        let mut c = EnetConnection::prepare(sock, EnetRole::Server, EnetOptions::default());
        let mut connect_buf = [0u8; 40];
        connect_buf[0] = RELIABLE_FLAG | EnetCommandType::Connect as u8;
        connect_buf[1] = CONTROL_CHANNEL;
        connect_buf[2] = 0;
        connect_buf[3] = 1;
        connect_buf[4..6].copy_from_slice(&NO_PEER_ID.to_be_bytes());
        connect_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        connect_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        connect_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        connect_buf[36..40].copy_from_slice(&0xabcdef01u32.to_be_bytes());
        let datagram = build_datagram(NO_PEER_ID, Some(0), &connect_buf).unwrap();
        c.process_datagram(&datagram).await.unwrap();
        assert_eq!(c.peer_id, NO_PEER_ID, "the peer_id must not be adopted");
        assert_eq!(c.state, EnetState::Waiting);
        assert!(c.pending.is_empty() && !c.connect_seen);
    }

    #[tokio::test]
    async fn test_handshake_connector_verify() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect("127.0.0.1:9999").await.unwrap();
        let mut c = EnetConnection::prepare(sock, EnetRole::Connector, EnetOptions::default());
        c.state = EnetState::Waiting;
        c.peer_id = NO_PEER_ID;

        let mut connect_buf = [0u8; 40];
        connect_buf[0] = RELIABLE_FLAG | EnetCommandType::Connect as u8;
        connect_buf[1] = CONTROL_CHANNEL;
        connect_buf[2] = 0;
        connect_buf[3] = 1;
        connect_buf[4..6].copy_from_slice(&0u16.to_be_bytes());
        connect_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        connect_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        connect_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        connect_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        connect_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[36..40].copy_from_slice(&c.connect_id.to_be_bytes());
        c.enqueue(CONTROL_CHANNEL, 1, &connect_buf).await.unwrap();

        let mut verify_buf = [0u8; 36];
        verify_buf[0] = RELIABLE_FLAG | EnetCommandType::VerifyConnect as u8;
        verify_buf[1] = CONTROL_CHANNEL;
        verify_buf[2] = 0;
        verify_buf[3] = 1;
        verify_buf[4..6].copy_from_slice(&5u16.to_be_bytes());
        verify_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        verify_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        verify_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        verify_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        verify_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        verify_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        verify_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        verify_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        let spurious = build_datagram(5, Some(0), &verify_buf).unwrap();
        c.process_datagram(&spurious).await.unwrap();
        assert_eq!(c.state, EnetState::Waiting);
        let ack = build_ack(CONTROL_CHANNEL, 1, 0);
        let early = build_datagram(OWN_PEER_ID, None, &ack).unwrap();
        c.process_datagram(&early).await.unwrap();
        verify_buf[6..8].copy_from_slice(&900u16.to_be_bytes());
        let datagram = build_datagram(OWN_PEER_ID, Some(0), &verify_buf).unwrap();
        c.process_datagram(&datagram).await.unwrap();
        c.process_datagram(&datagram).await.unwrap();
        assert_eq!(c.mtu, 900);
        assert!(c.pending.is_empty());
        assert_eq!(c.state, EnetState::Connected);
        assert_eq!(c.peer_id, 5);
    }

    #[tokio::test]
    async fn test_enet_handshake_loopback() {
        let connector_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();

        let connector_addr = connector_sock.local_addr().unwrap();
        let server_addr = server_sock.local_addr().unwrap();

        connector_sock.connect(server_addr).await.unwrap();
        server_sock.connect(connector_addr).await.unwrap();

        let mut connector =
            EnetConnection::prepare(connector_sock, EnetRole::Connector, EnetOptions::default());
        let mut server =
            EnetConnection::prepare(server_sock, EnetRole::Server, EnetOptions::default());

        connector.start(EnetRole::Connector).await.unwrap();

        let mut connector_buf = [0u8; 65536];
        let mut server_buf = [0u8; 65536];

        let n = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            server.sock.recv(&mut server_buf),
        )
        .await
        .expect("timeout waiting for CONNECT")
        .expect("receive error");
        server.process_datagram(&server_buf[..n]).await.unwrap();

        assert_eq!(server.state, EnetState::Verifying);

        assert_eq!(
            server.pending.len(),
            1,
            "server must have 1 pending (VERIFY_CONNECT) after CONNECT"
        );

        let n = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            connector.sock.recv(&mut connector_buf),
        )
        .await
        .expect("timeout waiting for VERIFY_CONNECT")
        .expect("receive error");
        connector
            .process_datagram(&connector_buf[..n])
            .await
            .unwrap();

        assert_eq!(connector.state, EnetState::Connected);
        assert_ne!(connector.peer_id, NO_PEER_ID);

        let n = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            server.sock.recv(&mut server_buf),
        )
        .await
        .expect("timeout waiting for ACK")
        .expect("receive error");

        server.process_datagram(&server_buf[..n]).await.unwrap();

        assert_eq!(
            server.pending.len(),
            0,
            "server must have 0 pending after ACK"
        );

        assert_eq!(server.state, EnetState::Connected);
        assert_eq!(
            server.peer_id, 0,
            "the connector requests OWN_PEER_ID=0 and the server adopts it"
        );
    }

    #[tokio::test]
    async fn test_enet_handshake_truncated_is_ignored() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut server = EnetConnection::prepare(sock, EnetRole::Server, EnetOptions::default());

        // Truncated CONNECT: connect_id is missing.
        let mut connect_buf = [0u8; 36];
        connect_buf[0] = RELIABLE_FLAG | EnetCommandType::Connect as u8;
        connect_buf[1] = CONTROL_CHANNEL;
        connect_buf[2] = 0;
        connect_buf[3] = 1;
        connect_buf[4..6].copy_from_slice(&3u16.to_be_bytes());
        connect_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        connect_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        connect_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        connect_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        connect_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        connect_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        connect_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        let datagram = build_datagram(NO_PEER_ID, Some(0), &connect_buf).unwrap();

        server.process_datagram(&datagram).await.unwrap();
        assert_eq!(server.state, EnetState::Waiting);
        assert!(!server.connect_seen, "a truncated CONNECT must be ignored");
        assert!(server.pending.is_empty());
    }

    #[tokio::test]
    async fn test_enet_handshake_invalid_command_for_state() {
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut connector =
            EnetConnection::prepare(sock, EnetRole::Connector, EnetOptions::default());

        let mut verify_buf = [0u8; 36];
        verify_buf[0] = RELIABLE_FLAG | EnetCommandType::VerifyConnect as u8;
        verify_buf[1] = CONTROL_CHANNEL;
        verify_buf[2] = 0;
        verify_buf[3] = 1;
        verify_buf[4..6].copy_from_slice(&5u16.to_be_bytes());
        verify_buf[6..8].copy_from_slice(&1400u16.to_be_bytes());
        verify_buf[8..12].copy_from_slice(&32768u32.to_be_bytes());
        verify_buf[12..16].copy_from_slice(&1u32.to_be_bytes());
        verify_buf[16..20].copy_from_slice(&0u32.to_be_bytes());
        verify_buf[20..24].copy_from_slice(&0u32.to_be_bytes());
        verify_buf[24..28].copy_from_slice(&5000u32.to_be_bytes());
        verify_buf[28..32].copy_from_slice(&2u32.to_be_bytes());
        verify_buf[32..36].copy_from_slice(&2u32.to_be_bytes());
        let datagram = build_datagram(OWN_PEER_ID, Some(0), &verify_buf).unwrap();

        connector.process_datagram(&datagram).await.unwrap();
        assert_eq!(connector.state, EnetState::Waiting);
        assert_eq!(connector.peer_id, NO_PEER_ID);
    }
}
