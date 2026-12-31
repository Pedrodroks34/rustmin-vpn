pub use crate::orchestration::policy::TransportMode;
use crate::Result;
use bytes::BufMut;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::broadcast;
use tracing::{debug, error, info, warn};

pub const IPC_HANDSHAKE_SIZE: usize = 25;
pub const IPC_DEFAULT_MAGIC: u32 = 0x00000004;
pub const IPC_DEFAULT_FLAGS: u32 = 0x00000001;
pub const IPC_DEFAULT_BUF_SIZE: u32 = 0x00000080;
pub const IPC_DEFAULT_VERSION: u32 = 0x00000001;
pub const IPC_STATUS_READY: u8 = 0x01;
pub const IPC_MAX_PAYLOAD: usize = 8 * 1024 * 1024;
pub const IPC_MAX_COMMAND_PAYLOAD: usize = 64 * 1024;

pub fn resolve_socket_path() -> PathBuf {
    if let Ok(p) = std::env::var("RUSTMIN_SOCKET") {
        if !p.is_empty() {
            return PathBuf::from(p);
        }
    }
    let system_path = PathBuf::from(crate::SYSTEM_SOCKET_PATH);
    if system_path.exists() {
        return system_path;
    }
    if unsafe { libc::geteuid() } == 0 {
        return system_path;
    }
    user_socket_path(
        std::env::var_os("XDG_RUNTIME_DIR"),
        unsafe { libc::getuid() },
        Path::is_dir,
    )
    .unwrap_or(system_path)
}

/// Only a directory that belongs to this user is acceptable for a daemon without systemd: in a
/// shared one such as `/tmp` another user could create the path first and impersonate the daemon.
fn user_socket_path(
    runtime_dir: Option<std::ffi::OsString>,
    uid: u32,
    is_dir: impl Fn(&Path) -> bool,
) -> Option<PathBuf> {
    let runtime_dir = runtime_dir
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .or_else(|| Some(PathBuf::from(format!("/run/user/{uid}"))).filter(|dir| is_dir(dir)))?;
    Some(runtime_dir.join("rustmin-vpn/daemon.sock"))
}

#[derive(Debug, Error)]
pub enum IpcError {
    #[error("IPC handshake too short: expected 25 bytes, received {0}")]
    HandshakeTruncated(usize),
    #[error("invalid IPC magic: expected 0x{expected:08x}, received 0x{actual:08x}")]
    InvalidMagic { expected: u32, actual: u32 },
    #[error("incompatible version of the IPC handshake: expected {expected}, received {actual}")]
    VersionMismatch { expected: u32, actual: u32 },
    #[error("unknown IPC command code: 0x{0:04x}")]
    UnknownCommand(u16),
    #[error("I/O error on the IPC socket: {0}")]
    Io(#[from] std::io::Error),
    #[error("the other side of the IPC socket disconnected early")]
    Disconnected,
    #[error("serialization error: {0}")]
    Serialization(String),
    #[error(
        "the socket {path} belongs to uid {uid}, which is neither the Rustmin VPN service nor this user"
    )]
    UntrustedServer { path: PathBuf, uid: u32 },
    #[error("the directory {0} is not safe for the IPC socket: its owner must be this user or root, and other users must not be able to write to it")]
    UnsafeSocketDirectory(PathBuf),
    #[error("no permission to use {0}: only members of the group rustmin-vpn can control the VPN. Add your user with `sudo usermod -aG rustmin-vpn \"$USER\"`, then log out and in again")]
    AccessDenied(PathBuf),
    #[error("no permission to use {0}: your user is already in the group rustmin-vpn, but this session started before and keeps the groups it had then. Log out and in again, or restart the computer. `id -nG` shows the groups of this session")]
    SessionWithoutGroup(PathBuf),
    #[error("the service at {0} closed the connection: this user may not control the VPN, or too many programs use it")]
    Refused(PathBuf),
    #[error("another daemon already answers on {0}")]
    SocketInUse(PathBuf),
    #[error("{0} exists and is not a socket")]
    NotASocket(PathBuf),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IpcHandshake {
    pub magic: u32,
    pub flags: u32,
    pub client_pid: u32,
    pub reserved: u32,
    pub buf_size: u32,
    pub version: u32,
    pub status: u8,
}

impl Default for IpcHandshake {
    fn default() -> Self {
        Self {
            magic: IPC_DEFAULT_MAGIC,
            flags: IPC_DEFAULT_FLAGS,
            client_pid: std::process::id(),
            reserved: 0,
            buf_size: IPC_DEFAULT_BUF_SIZE,
            version: IPC_DEFAULT_VERSION,
            status: IPC_STATUS_READY,
        }
    }
}

impl IpcHandshake {
    pub fn new(pid: u32) -> Self {
        Self {
            client_pid: pid,
            ..Default::default()
        }
    }

    pub fn to_bytes(&self) -> [u8; IPC_HANDSHAKE_SIZE] {
        let mut buf = [0u8; IPC_HANDSHAKE_SIZE];
        buf[0..4].copy_from_slice(&self.magic.to_le_bytes());
        buf[4..8].copy_from_slice(&self.flags.to_le_bytes());
        buf[8..12].copy_from_slice(&self.client_pid.to_le_bytes());
        buf[12..16].copy_from_slice(&self.reserved.to_le_bytes());
        buf[16..20].copy_from_slice(&self.buf_size.to_le_bytes());
        buf[20..24].copy_from_slice(&self.version.to_le_bytes());
        buf[24] = self.status;
        buf
    }

    pub fn parse(buf: &[u8]) -> std::result::Result<Self, IpcError> {
        if buf.len() < IPC_HANDSHAKE_SIZE {
            return Err(IpcError::HandshakeTruncated(buf.len()));
        }

        let magic = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        if magic != IPC_DEFAULT_MAGIC {
            return Err(IpcError::InvalidMagic {
                expected: IPC_DEFAULT_MAGIC,
                actual: magic,
            });
        }

        let flags = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let client_pid = u32::from_le_bytes(buf[8..12].try_into().unwrap());
        let reserved = u32::from_le_bytes(buf[12..16].try_into().unwrap());
        let buf_size = u32::from_le_bytes(buf[16..20].try_into().unwrap());
        let version = u32::from_le_bytes(buf[20..24].try_into().unwrap());
        let status = buf[24];

        if version != IPC_DEFAULT_VERSION {
            return Err(IpcError::VersionMismatch {
                expected: IPC_DEFAULT_VERSION,
                actual: version,
            });
        }

        Ok(Self {
            magic,
            flags,
            client_pid,
            reserved,
            buf_size,
            version,
            status,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u16)]
pub enum IpcCommandId {
    SwitchPower = 0x03ec,
    JoinNetwork = 0x03ed,
    CreateNetwork = 0x03ee,
    Disconnect = 0x03ef,
    LeaveNetwork = 0x03f0,
    EnumNetworks = 0x03f1,
    GetNodeInfo = 0x03f2,
    QueryStatus = 0x03f6,
    ManageNetwork = 0x03f7,
    SearchNetworks = 0x03f8,
    ManageNetworkKick = 0x03f9,
    ManageNetworkPromote = 0x03fa,
    ManageNetworkDemote = 0x03fb,
    ManageNetworkDelete = 0x03fc,
    AddPeer = 0x03fd,
    RemovePeer = 0x03fe,
    ListPeers = 0x03ff,
    PeerSessionStatus = 0x0400,
    InitiatePeerHandshake = 0x0401,
    SendPeerData = 0x0402,
    ConnectPeer = 0x0403,
    OpenPeerLink = 0x0404,
    ClosePeerLink = 0x0405,
    DataPlaneStatus = 0x0406,
    NodeAddress = 0x0407,
    PeerDetail = 0x0408,
    ConnectPeerViaBroker = 0x0409,
    PresenceSnapshot = 0x0410,
    OutboundAttempts = 0x040a,
    SetPeerTransport = 0x0411,
    RenameDevice = 0x0412,
    ReadChat = 0x0413,
    SendChatMessage = 0x0414,
    OpenPrivateChat = 0x0415,
    JoinWithoutPassword = 0x0416,
    ManageNetworkApprove = 0x0417,
    ManageNetworkMute = 0x0418,
    UpdateNetwork = 0x0419,
    SwitchNetwork = 0x041a,
    BlockUser = 0x041b,
    EditChatMessage = 0x041c,
    DeleteChatMessage = 0x041d,
    ReportChatMessage = 0x041e,
    SetFirewall = 0x041f,
}

impl IpcCommandId {
    pub fn from_u16(val: u16) -> Option<Self> {
        match val {
            0x03ec => Some(Self::SwitchPower),
            0x03ed => Some(Self::JoinNetwork),
            0x03ee => Some(Self::CreateNetwork),
            0x03ef => Some(Self::Disconnect),
            0x03f0 => Some(Self::LeaveNetwork),
            0x03f1 => Some(Self::EnumNetworks),
            0x03f2 => Some(Self::GetNodeInfo),
            0x03f6 => Some(Self::QueryStatus),
            0x03f7 => Some(Self::ManageNetwork),
            0x03f8 => Some(Self::SearchNetworks),
            0x03f9 => Some(Self::ManageNetworkKick),
            0x03fa => Some(Self::ManageNetworkPromote),
            0x03fb => Some(Self::ManageNetworkDemote),
            0x03fc => Some(Self::ManageNetworkDelete),
            0x03fd => Some(Self::AddPeer),
            0x03fe => Some(Self::RemovePeer),
            0x03ff => Some(Self::ListPeers),
            0x0400 => Some(Self::PeerSessionStatus),
            0x0401 => Some(Self::InitiatePeerHandshake),
            0x0402 => Some(Self::SendPeerData),
            0x0403 => Some(Self::ConnectPeer),
            0x0404 => Some(Self::OpenPeerLink),
            0x0405 => Some(Self::ClosePeerLink),
            0x0406 => Some(Self::DataPlaneStatus),
            0x0407 => Some(Self::NodeAddress),
            0x0408 => Some(Self::PeerDetail),
            0x0409 => Some(Self::ConnectPeerViaBroker),
            0x0410 => Some(Self::PresenceSnapshot),
            0x040a => Some(Self::OutboundAttempts),
            0x0411 => Some(Self::SetPeerTransport),
            0x0412 => Some(Self::RenameDevice),
            0x0413 => Some(Self::ReadChat),
            0x0414 => Some(Self::SendChatMessage),
            0x0415 => Some(Self::OpenPrivateChat),
            0x0416 => Some(Self::JoinWithoutPassword),
            0x0417 => Some(Self::ManageNetworkApprove),
            0x0418 => Some(Self::ManageNetworkMute),
            0x0419 => Some(Self::UpdateNetwork),
            0x041a => Some(Self::SwitchNetwork),
            0x041b => Some(Self::BlockUser),
            0x041c => Some(Self::EditChatMessage),
            0x041d => Some(Self::DeleteChatMessage),
            0x041e => Some(Self::ReportChatMessage),
            0x041f => Some(Self::SetFirewall),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum NetworkAction {
    Create = 1,
    Join = 2,
    Leave = 3,
    Kick = 4,
    Delete = 7,
    PromoteAdmin = 8,
    DemoteAdmin = 9,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicNetwork {
    pub name: String,
    pub member_count: u32,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcCommand {
    SwitchPower {
        enable: bool,
    },
    JoinNetwork {
        network_name: String,
        password: String,
    },
    CreateNetwork {
        network_name: String,
        password: String,
    },
    Disconnect,
    LeaveNetwork {
        network_id: u64,
    },
    LeaveNetworkByNid {
        nid: String,
    },
    DeleteNetworkByNid {
        nid: String,
    },
    EnumNetworks,
    GetNodeInfo {
        node_id: u64,
    },
    QueryStatus,
    ManageNetwork {
        action: NetworkAction,
        network_id: u128,
        target_rid: Option<u64>,
        password: Option<String>,
    },
    SearchNetworks {
        query: String,
        cursor: u64,
    },
    ManageNetworkKick {
        nid: u128,
        target_rid: u64,
    },
    ManageNetworkPromote {
        nid: u128,
        target_rid: u64,
    },
    ManageNetworkDemote {
        nid: u128,
        target_rid: u64,
    },
    ManageNetworkDelete {
        nid: u128,
    },
    AddPeer {
        rid: u64,
        nid: [u8; 16],
    },
    RemovePeer {
        rid: u64,
    },
    ListPeers,
    PeerSessionStatus {
        rid: u64,
    },
    InitiatePeerHandshake {
        rid: u64,
    },
    SendPeerData {
        rid: u64,
        data: Vec<u8>,
    },
    ConnectPeer {
        rid: u64,
        nid: [u8; 16],
        addr: String,
    },
    #[serde(rename = "ConectarPar")]
    OpenPeerLink {
        addr: String,
        rid: u64,
        #[serde(rename = "rid_proprio")]
        own_rid: u64,
        vip: [u8; 4],
        #[serde(rename = "segredo")]
        secret: Vec<u8>,
        #[serde(rename = "escutar")]
        listen: bool,
    },
    #[serde(rename = "DesconectarPar")]
    ClosePeerLink {
        rid: u64,
    },
    #[serde(rename = "ConectarParViaBroker")]
    ConnectPeerViaBroker {
        rid: u64,
    },
    #[serde(rename = "EstadoConexoes")]
    OutboundAttempts,
    PresenceSnapshot,
    #[serde(rename = "EstadoPlano")]
    DataPlaneStatus,
    NodeAddress,
    PeerDetail {
        rid: u64,
    },
    SetPeerTransport {
        rid: u64,
        mode: TransportMode,
    },
    /// The name of this device, for every member of its networks.
    RenameDevice {
        name: String,
    },
    /// The last messages, which are read after this. With `older`, the server first adds earlier
    /// ones.
    ReadChat {
        chat: u64,
        older: bool,
    },
    SendChatMessage {
        chat: u64,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<u64>,
    },
    /// Answers with the messages of the private chat with this device.
    OpenPrivateChat {
        rid: u64,
    },
    /// Joins a public network of the official service, or asks the administrators of another one.
    JoinWithoutPassword {
        network_name: String,
        public: bool,
    },
    ManageNetworkApprove {
        nid: u128,
        target_rid: u64,
    },
    /// Only about the chat of the network.
    ManageNetworkMute {
        nid: u128,
        target_rid: u64,
        mute: bool,
    },
    UpdateNetwork {
        nid: u128,
        ask_to_join: bool,
        closed: bool,
        /// Only to change it.
        password: Option<String>,
    },
    /// Turns one network off or on for this device, which stays a member.
    SwitchNetwork {
        nid: u128,
        enable: bool,
    },
    /// Stops or allows the chat messages of a device.
    BlockUser {
        rid: u64,
        block: bool,
    },
    EditChatMessage {
        chat: u64,
        message: u64,
        text: String,
    },
    DeleteChatMessage {
        chat: u64,
        message: u64,
    },
    /// `text` may be empty.
    ReportChatMessage {
        chat: u64,
        message: u64,
        reason: crate::protocol::chat::ReportReason,
        text: String,
    },
    SetFirewall {
        rules: crate::firewall::FirewallRules,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttemptSummary {
    pub rid: u64,
    #[serde(rename = "estado")]
    pub state: String,
    #[serde(rename = "transporte")]
    pub transport: Option<String>,
    #[serde(rename = "falha")]
    pub failure: Option<String>,
    #[serde(rename = "segundos")]
    pub seconds: u64,
}

/// Only the kind: a command can hold a password.
impl std::fmt::Debug for IpcCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IpcCommand({:?})", self.command_id())
    }
}

impl IpcCommand {
    pub fn command_id(&self) -> IpcCommandId {
        match self {
            Self::SwitchPower { .. } => IpcCommandId::SwitchPower,
            Self::JoinNetwork { .. } => IpcCommandId::JoinNetwork,
            Self::CreateNetwork { .. } => IpcCommandId::CreateNetwork,
            Self::Disconnect => IpcCommandId::Disconnect,
            Self::LeaveNetwork { .. }
            | Self::LeaveNetworkByNid { .. }
            | Self::DeleteNetworkByNid { .. } => IpcCommandId::LeaveNetwork,
            Self::EnumNetworks => IpcCommandId::EnumNetworks,
            Self::GetNodeInfo { .. } => IpcCommandId::GetNodeInfo,
            Self::QueryStatus => IpcCommandId::QueryStatus,
            Self::ManageNetwork { .. } => IpcCommandId::ManageNetwork,
            Self::SearchNetworks { .. } => IpcCommandId::SearchNetworks,
            Self::ManageNetworkKick { .. } => IpcCommandId::ManageNetworkKick,
            Self::ManageNetworkPromote { .. } => IpcCommandId::ManageNetworkPromote,
            Self::ManageNetworkDemote { .. } => IpcCommandId::ManageNetworkDemote,
            Self::ManageNetworkDelete { .. } => IpcCommandId::ManageNetworkDelete,
            Self::AddPeer { .. } => IpcCommandId::AddPeer,
            Self::RemovePeer { .. } => IpcCommandId::RemovePeer,
            Self::ListPeers => IpcCommandId::ListPeers,
            Self::PeerSessionStatus { .. } => IpcCommandId::PeerSessionStatus,
            Self::InitiatePeerHandshake { .. } => IpcCommandId::InitiatePeerHandshake,
            Self::SendPeerData { .. } => IpcCommandId::SendPeerData,
            Self::ConnectPeer { .. } => IpcCommandId::ConnectPeer,
            Self::OpenPeerLink { .. } => IpcCommandId::OpenPeerLink,
            Self::ClosePeerLink { .. } => IpcCommandId::ClosePeerLink,
            Self::ConnectPeerViaBroker { .. } => IpcCommandId::ConnectPeerViaBroker,
            Self::OutboundAttempts => IpcCommandId::OutboundAttempts,
            Self::PresenceSnapshot => IpcCommandId::PresenceSnapshot,
            Self::DataPlaneStatus => IpcCommandId::DataPlaneStatus,
            Self::NodeAddress => IpcCommandId::NodeAddress,
            Self::PeerDetail { .. } => IpcCommandId::PeerDetail,
            Self::SetPeerTransport { .. } => IpcCommandId::SetPeerTransport,
            Self::RenameDevice { .. } => IpcCommandId::RenameDevice,
            Self::ReadChat { .. } => IpcCommandId::ReadChat,
            Self::SendChatMessage { .. } => IpcCommandId::SendChatMessage,
            Self::OpenPrivateChat { .. } => IpcCommandId::OpenPrivateChat,
            Self::JoinWithoutPassword { .. } => IpcCommandId::JoinWithoutPassword,
            Self::ManageNetworkApprove { .. } => IpcCommandId::ManageNetworkApprove,
            Self::ManageNetworkMute { .. } => IpcCommandId::ManageNetworkMute,
            Self::UpdateNetwork { .. } => IpcCommandId::UpdateNetwork,
            Self::SwitchNetwork { .. } => IpcCommandId::SwitchNetwork,
            Self::BlockUser { .. } => IpcCommandId::BlockUser,
            Self::EditChatMessage { .. } => IpcCommandId::EditChatMessage,
            Self::DeleteChatMessage { .. } => IpcCommandId::DeleteChatMessage,
            Self::ReportChatMessage { .. } => IpcCommandId::ReportChatMessage,
            Self::SetFirewall { .. } => IpcCommandId::SetFirewall,
        }
    }

    pub fn serialize(&self) -> Result<Vec<u8>> {
        let payload = serde_json::to_vec(self)?;
        let mut buf = Vec::with_capacity(6 + payload.len());
        buf.put_u16_le(self.command_id() as u16);
        buf.put_u32_le(payload.len() as u32);
        buf.extend_from_slice(&payload);
        Ok(buf)
    }

    pub fn deserialize(buf: &[u8]) -> Result<Self> {
        if buf.len() < 6 {
            return Err(anyhow::anyhow!("truncated IPC buffer (< 6 bytes)"));
        }
        let raw_id = u16::from_le_bytes(buf[0..2].try_into().unwrap());
        let _cmd_id = IpcCommandId::from_u16(raw_id).ok_or(IpcError::UnknownCommand(raw_id))?;
        let len = u32::from_le_bytes(buf[2..6].try_into().unwrap()) as usize;
        if len > IPC_MAX_COMMAND_PAYLOAD {
            return Err(anyhow::anyhow!(
                "IPC command payload of {} bytes is over the limit of {}",
                len,
                IPC_MAX_COMMAND_PAYLOAD
            ));
        }
        if buf.len() < 6 + len {
            return Err(anyhow::anyhow!(
                "truncated IPC command payload: expected {}, available {}",
                len,
                buf.len() - 6
            ));
        }
        let cmd = serde_json::from_slice(&buf[6..6 + len])?;
        Ok(cmd)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Presence {
    Unknown,
    Online,
    Offline,
    Stale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Channel {
    Absent,
    Negotiating,
    Authenticated,
    Reconnecting,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresencePeer {
    pub rid: u64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub vip: Option<String>,
    pub listed: bool,
    pub presence: Presence,
    pub channel: Channel,
    pub route: Option<String>,
    pub traffic: Option<PeerTraffic>,
    pub last_error: Option<String>,
    /// Last round trip of the live link, measured with the keepalive of the peer protocol.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connected_ms: Option<u64>,
    #[serde(default)]
    pub policy: PeerPolicy,
    /// This device does not want its chat messages.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
}

/// How the daemon treats the connection with one peer.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerPolicy {
    #[serde(default)]
    pub mode: TransportMode,
    /// The user closed the connection: the daemon does not open it again by itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub paused: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dialing: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub failures: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_in_ms: Option<u64>,
    /// What this daemon observed on its own connections. A transport without an entry was not
    /// measured.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub measurements: Vec<TransportMeasurement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportMeasurement {
    pub transport: String,
    pub rtt_us: Option<u64>,
    pub spread_us: Option<u64>,
    pub samples: u32,
    pub age_ms: Option<u64>,
    /// Consecutive recent connections that were lost within a minute.
    pub early_losses: u32,
}

/// What the members may reach on this computer, as far as this program decides it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallState {
    pub mode: crate::firewall::FirewallMode,
    #[serde(default)]
    pub ports: Vec<crate::firewall::PortRule>,
    /// False for an installation from before the firewall, until the user chooses.
    pub decided: bool,
    /// The firewall of the system decides too.
    #[serde(default)]
    pub system: Option<crate::firewall::SystemFirewall>,
    /// Whether it has a rule that lets this interface in. Not always known.
    #[serde(default)]
    pub system_allows: Option<bool>,
}

/// The state of the VPN beyond "the interface is up".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnState {
    /// What the user chose. It differs from `powered` while the interface cannot be opened.
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub control: ControlPhase,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlPhase {
    #[default]
    Off,
    Connecting,
    Online,
    /// The server did not answer; the daemon tries again.
    Waiting,
    /// Another device uses this identity.
    Replaced,
}

fn is_zero(value: &u32) -> bool {
    *value == 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Membership {
    pub name: String,
    pub nid: String,
    pub id: u64,
    pub peers: Vec<u64>,
    #[serde(default)]
    pub role: MemberRole,
    #[serde(default)]
    pub ask_to_join: bool,
    #[serde(default)]
    pub closed: bool,
    #[serde(default)]
    pub public: bool,
    /// This device may not write in the chat.
    #[serde(default)]
    pub muted: bool,
    /// This device turned the network off.
    #[serde(default)]
    pub off: bool,
    /// Members with something to say about them. `peers` has every authorized one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub members: Vec<MemberState>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberRole {
    #[default]
    Unknown,
    /// Asked to join and waits for an administrator.
    Pending,
    Member,
    Admin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberState {
    pub rid: u64,
    pub name: Option<String>,
    pub role: MemberRole,
    #[serde(default)]
    pub muted: bool,
    #[serde(default)]
    pub off: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTraffic {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatSummary {
    pub id: u64,
    /// The name of the network or of the other device.
    pub name: String,
    /// The network of this chat. A private chat has `rid` instead.
    pub nid: Option<String>,
    pub rid: Option<u64>,
    pub unread: bool,
    /// Changes with every change of the messages.
    pub revision: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChatEntryKind {
    Text,
    Created,
    Joined,
    Left,
    Muted,
    Unmuted,
    Other,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatEntry {
    pub id: u64,
    /// Milliseconds since 1970, from the clock of the server.
    pub sent_ms: u64,
    pub author: u64,
    pub own: bool,
    /// Unknown for a device that is in none of the networks any more.
    pub name: Option<String>,
    pub kind: ChatEntryKind,
    pub text: String,
    pub reply_to: Option<u64>,
    pub edited: bool,
    pub deleted: bool,
    /// The author is blocked, so there is no text.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
}

/// The text is private.
impl std::fmt::Debug for ChatEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ChatEntry")
            .field(&self.id)
            .field(&self.kind)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcResponse {
    Success {
        message: String,
    },
    Error {
        code: u32,
        message: String,
    },
    Status {
        connected: bool,
        virtual_ip: Option<String>,
        active_network: Option<String>,
        peers_online: usize,
        #[serde(default)]
        control_session: Option<String>,
    },
    PresenceSnapshot {
        powered: bool,
        control_session: Option<String>,
        active_network: Option<String>,
        #[serde(default)]
        active_network_id: Option<u64>,
        #[serde(default)]
        network_ids: std::collections::BTreeMap<String, u64>,
        #[serde(default)]
        memberships: Vec<Membership>,
        networks: Vec<String>,
        peers: Vec<PresencePeer>,
        virtual_ip: Option<String>,
        virtual_mac: Option<crate::ethernet::Mac>,
        #[serde(rename = "plano")]
        plane: Option<serde_json::Value>,
        #[serde(default)]
        own_rid: Option<u64>,
        #[serde(default)]
        own_name: Option<String>,
        #[serde(default)]
        broker_rtt_us: Option<u64>,
        #[serde(default)]
        vpn: VpnState,
        #[serde(default)]
        chats: Vec<ChatSummary>,
        /// An older daemon has none.
        #[serde(default)]
        firewall: Option<FirewallState>,
    },
    ChatMessages {
        chat: u64,
        /// The server can have earlier messages.
        more: bool,
        revision: u64,
        messages: Vec<ChatEntry>,
    },
    NetworkList {
        networks: Vec<String>,
    },
    NodeInfo {
        node_id: u64,
        virtual_ip: Option<String>,
        online: bool,
    },
    NetworkSearchResults {
        networks: Vec<PublicNetwork>,
        next_cursor: u64,
    },
    NetworkActionResult {
        success: bool,
        message: String,
        network_id: Option<u128>,
    },
    PeerList {
        peers: Vec<u64>,
    },
    PeerSessionStatus {
        rid: u64,
        state: String,
        transport_type: Option<String>,
    },
    #[serde(rename = "ConexoesEstado")]
    OutboundAttempts {
        #[serde(rename = "conexoes")]
        attempts: Vec<AttemptSummary>,
    },
    NodeAddress {
        virtual_ip: Option<String>,
        virtual_mac: Option<crate::ethernet::Mac>,
        plane_operational: bool,
    },
    PeerDetail {
        rid: u64,
        session_state: Option<String>,
        transport_type: Option<String>,
        data_plane: Option<crate::datapath::PeerLinkSnapshot>,
        plane_operational: bool,
    },
    #[serde(rename = "PlanoEstado")]
    DataPlaneStatus {
        tap: String,
        #[serde(rename = "rid_proprio")]
        own_rid: u64,
        #[serde(rename = "pares")]
        links: Vec<crate::datapath::PeerLinkSnapshot>,
        #[serde(rename = "quadros_lidos")]
        frames_read: u64,
        #[serde(rename = "quadros_escritos")]
        frames_written: u64,
        #[serde(rename = "quadros_despachados")]
        frames_dispatched: u64,
        #[serde(rename = "arquivos_invalidos")]
        invalid_frames: u64,
        #[serde(rename = "descartados_par")]
        link_drops: u64,
        #[serde(rename = "descartados_tap")]
        tap_drops: u64,
    },
}

impl IpcResponse {
    pub fn serialize(&self) -> Result<Vec<u8>> {
        let payload = serde_json::to_vec(self)?;
        let mut buf = Vec::with_capacity(4 + payload.len());
        buf.put_u32_le(payload.len() as u32);
        buf.extend_from_slice(&payload);
        Ok(buf)
    }

    pub fn deserialize(buf: &[u8]) -> Result<Self> {
        if buf.len() < 4 {
            return Err(anyhow::anyhow!("truncated IPC answer (< 4 bytes)"));
        }
        let len = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
        if len > IPC_MAX_PAYLOAD {
            return Err(anyhow::anyhow!(
                "IPC answer payload of {} bytes is over the limit of {}",
                len,
                IPC_MAX_PAYLOAD
            ));
        }
        if buf.len() < 4 + len {
            return Err(anyhow::anyhow!(
                "truncated IPC answer payload: expected {}, available {}",
                len,
                buf.len() - 4
            ));
        }
        let resp = serde_json::from_slice(&buf[4..4 + len])?;
        Ok(resp)
    }
}

pub trait IpcHandler: Send + Sync + 'static {
    fn handle(
        &self,
        cmd: IpcCommand,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + '_>>;
}

pub const IPC_MAX_CLIENTS: usize = 32;
pub const IPC_MAX_CLIENTS_PER_UID: usize = 16;
/// Slots that only root can use, so that the VPN can be turned off when the others are taken.
const IPC_ROOT_RESERVED_CLIENTS: usize = 4;
const IPC_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
const IPC_ACCEPT_ERROR_PAUSE: std::time::Duration = std::time::Duration::from_millis(100);
const IPC_ACCESS_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(5);
const IPC_ACCESS_CACHE_ENTRIES: usize = 64;
const IPC_REJECTION_LOG_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);
const IPC_SERVICE_USER: &str = "rustmin-vpn";
const IPC_SERVICE_GROUP: &str = "rustmin-vpn";
pub const IPC_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
pub const IPC_IDLE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
pub const IPC_GROUP_ENV: &str = "RUSTMIN_IPC_GROUP";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpcAccess {
    pub owner_uid: u32,
    pub group: Option<(String, u32)>,
}

impl IpcAccess {
    pub fn from_env() -> Self {
        let owner_uid = unsafe { libc::geteuid() };
        let group = std::env::var(IPC_GROUP_ENV)
            .ok()
            .filter(|name| !name.is_empty())
            .and_then(|name| match group_id(&name) {
                Some(gid) => Some((name, gid)),
                None => {
                    error!(group = %name, "IPC group not found; only the daemon user and root can use the socket");
                    None
                }
            });
        Self { owner_uid, group }
    }

    /// The kernel refuses other users before this process sees them. The user id of each client is checked too.
    pub fn socket_mode(&self) -> u32 {
        if self.group.is_some() {
            0o660
        } else {
            0o600
        }
    }

    pub fn allows(&self, uid: u32) -> bool {
        if uid == 0 || uid == self.owner_uid {
            return true;
        }
        match &self.group {
            Some((_, gid)) => user_in_group(uid, *gid),
            None => false,
        }
    }
}

fn with_growing_buffer<T>(
    mut lookup: impl FnMut(&mut Vec<libc::c_char>) -> Result<Option<T>, i32>,
) -> Option<T> {
    let mut buffer = vec![0 as libc::c_char; 16 * 1024];
    loop {
        match lookup(&mut buffer) {
            Ok(found) => return found,
            Err(libc::ERANGE) if buffer.len() < 1024 * 1024 => {
                let doubled = buffer.len() * 2;
                buffer.resize(doubled, 0);
            }
            Err(_) => return None,
        }
    }
}

fn group_id(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    with_growing_buffer(|buffer| {
        let mut group: libc::group = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::group = std::ptr::null_mut();
        let status = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                &mut group,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            )
        };
        match status {
            0 => Ok((!result.is_null()).then_some(group.gr_gid)),
            code => Err(code),
        }
    })
}

fn user_id(name: &str) -> Option<u32> {
    let name = std::ffi::CString::new(name).ok()?;
    with_growing_buffer(|buffer| {
        let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let status = unsafe {
            libc::getpwnam_r(
                name.as_ptr(),
                &mut passwd,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            )
        };
        match status {
            0 => Ok((!result.is_null()).then_some(passwd.pw_uid)),
            code => Err(code),
        }
    })
}

fn user_in_group(uid: u32, gid: u32) -> bool {
    with_growing_buffer(|buffer| {
        let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                &mut passwd,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            )
        };
        if status != 0 {
            return Err(status);
        }
        if result.is_null() {
            return Ok(Some(false));
        }
        if passwd.pw_gid == gid {
            return Ok(Some(true));
        }
        let mut groups = vec![0 as libc::gid_t; 256];
        loop {
            let mut count = groups.len() as libc::c_int;
            let found = unsafe {
                libc::getgrouplist(
                    passwd.pw_name,
                    passwd.pw_gid,
                    groups.as_mut_ptr(),
                    &mut count,
                )
            };
            if found >= 0 {
                groups.truncate(count.max(0) as usize);
                return Ok(Some(groups.contains(&gid)));
            }
            let wanted = (count.max(0) as usize).max(groups.len() * 2);
            if wanted > 65_536 {
                return Ok(Some(false));
            }
            groups.resize(wanted, 0);
        }
    })
    .unwrap_or(false)
}

/// Remembers recent account lookups: a local user without access can connect in a loop, and each
/// lookup may read files or query a directory service.
struct AccessCache {
    access: IpcAccess,
    recent: HashMap<u32, (bool, Instant)>,
}

impl AccessCache {
    fn new(access: IpcAccess) -> Self {
        Self {
            access,
            recent: HashMap::new(),
        }
    }

    async fn allows(&mut self, uid: u32) -> bool {
        if uid == 0 || uid == self.access.owner_uid {
            return true;
        }
        if let Some((allowed, checked)) = self.recent.get(&uid) {
            if checked.elapsed() < IPC_ACCESS_CACHE_TTL {
                return *allowed;
            }
        }
        let access = self.access.clone();
        let allowed = tokio::task::spawn_blocking(move || access.allows(uid))
            .await
            .unwrap_or(false);
        if self.recent.len() >= IPC_ACCESS_CACHE_ENTRIES {
            self.recent.clear();
        }
        self.recent.insert(uid, (allowed, Instant::now()));
        allowed
    }
}

#[derive(Default)]
struct RejectionLog {
    last: Option<Instant>,
    suppressed: u64,
}

impl RejectionLog {
    fn record(&mut self, uid: Option<u32>, reason: &str) {
        if self
            .last
            .is_some_and(|last| last.elapsed() < IPC_REJECTION_LOG_INTERVAL)
        {
            self.suppressed += 1;
            return;
        }
        let suppressed = std::mem::take(&mut self.suppressed);
        self.last = Some(Instant::now());
        warn!(?uid, suppressed, "IPC client rejected: {reason}");
    }
}

#[derive(Default, Clone)]
struct ClientSlots(Arc<std::sync::Mutex<HashMap<u32, usize>>>);

struct ClientSlot {
    slots: ClientSlots,
    uid: u32,
}

impl ClientSlots {
    fn take(&self, uid: u32) -> Option<ClientSlot> {
        let mut used = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let total: usize = used.values().sum();
        let own = used.get(&uid).copied().unwrap_or(0);
        let refused = if uid == 0 {
            total >= IPC_MAX_CLIENTS + IPC_ROOT_RESERVED_CLIENTS
        } else {
            total >= IPC_MAX_CLIENTS || own >= IPC_MAX_CLIENTS_PER_UID
        };
        if refused {
            return None;
        }
        used.insert(uid, own + 1);
        Some(ClientSlot {
            slots: self.clone(),
            uid,
        })
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut used = self.slots.0.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(count) = used.get_mut(&self.uid) {
            *count -= 1;
            if *count == 0 {
                used.remove(&self.uid);
            }
        }
    }
}

async fn write_bounded(stream: &mut UnixStream, bytes: &[u8]) -> std::io::Result<()> {
    tokio::time::timeout(IPC_WRITE_TIMEOUT, stream.write_all(bytes))
        .await
        .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
}

/// serde quotes the offending value, which may be a password in the wrong field.
fn describe_malformed(error: &crate::Error) -> String {
    match error.downcast_ref::<serde_json::Error>() {
        Some(e) => format!("{:?} at column {}", e.classify(), e.column()),
        None => error.to_string(),
    }
}

fn socket_directory_is_safe(owner: u32, mode: u32, euid: u32) -> bool {
    let writable_by_others = mode & 0o022 != 0;
    let sticky = mode & 0o1000 != 0;
    (owner == euid || owner == 0) && (!writable_by_others || sticky)
}

fn remove_stale_socket(path: &Path) -> Result<()> {
    let kind = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata.file_type(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if !kind.is_socket() {
        return Err(IpcError::NotASocket(path.to_path_buf()).into());
    }
    let probe = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    probe.set_nonblocking(true)?;
    match probe.connect(&socket2::SockAddr::unix(path)?) {
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
            Ok(std::fs::remove_file(path)?)
        }
        _ => Err(IpcError::SocketInUse(path.to_path_buf()).into()),
    }
}

pub struct IpcServer {
    socket_path: PathBuf,
    listener: Option<UnixListener>,
    access: IpcAccess,
    bound: Option<(u64, u64)>,
}

impl IpcServer {
    pub fn new<P: AsRef<Path>>(socket_path: P) -> Self {
        Self {
            socket_path: socket_path.as_ref().to_path_buf(),
            listener: None,
            access: IpcAccess::from_env(),
            bound: None,
        }
    }

    pub fn with_access(mut self, access: IpcAccess) -> Self {
        self.access = access;
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn bind(&mut self) -> Result<()> {
        if let Some(parent) = self
            .socket_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            if !parent.exists() {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(parent)?;
            }
            // Whoever can replace entries here could swap the socket for a link before the
            // permission change below, or impersonate the daemon.
            let metadata = std::fs::metadata(parent)?;
            if !socket_directory_is_safe(metadata.uid(), metadata.mode(), unsafe {
                libc::geteuid()
            }) {
                return Err(IpcError::UnsafeSocketDirectory(parent.to_path_buf()).into());
            }
        }
        remove_stale_socket(&self.socket_path)?;

        let listener = UnixListener::bind(&self.socket_path)?;
        let metadata = std::fs::symlink_metadata(&self.socket_path)?;
        self.bound = Some((metadata.dev(), metadata.ino()));
        // The service runs with this group, so its socket has it already. The system call filter of the service forbids chown.
        if let Some((_, gid)) = &self.access.group {
            if metadata.gid() != *gid {
                std::os::unix::fs::chown(&self.socket_path, None, Some(*gid))?;
            }
        }
        std::fs::set_permissions(
            &self.socket_path,
            std::fs::Permissions::from_mode(self.access.socket_mode()),
        )?;

        self.listener = Some(listener);
        info!("IPC server listening on {:?}", self.socket_path);
        Ok(())
    }

    fn remove_own_socket(&mut self) {
        let Some(bound) = self.bound.take() else {
            return;
        };
        let still_ours = std::fs::symlink_metadata(&self.socket_path)
            .is_ok_and(|metadata| (metadata.dev(), metadata.ino()) == bound);
        if still_ours {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    pub async fn run_loop<H: IpcHandler>(
        mut self,
        handler: Arc<H>,
        mut shutdown_rx: broadcast::Receiver<()>,
    ) -> Result<()> {
        if self.listener.is_none() {
            self.bind()?;
        }
        let Some(listener) = self.listener.take() else {
            return Err(anyhow::anyhow!("the IPC listener is not initialized"));
        };

        info!("IPC processing loop started");

        let mut clients = tokio::task::JoinSet::new();
        let mut access = AccessCache::new(self.access.clone());
        let mut rejections = RejectionLog::default();
        let slots = ClientSlots::default();
        loop {
            tokio::select! {
                _ = clients.join_next(), if !clients.is_empty() => {}
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((mut stream, _addr)) => {
                            let peer_uid = stream.peer_cred().ok().map(|cred| cred.uid());
                            let Some(uid) = peer_uid else {
                                rejections.record(None, "no peer credentials");
                                continue;
                            };
                            if !access.allows(uid).await {
                                rejections.record(peer_uid, "not authorized");
                                continue;
                            }
                            let Some(slot) = slots.take(uid) else {
                                rejections.record(peer_uid, "too many clients");
                                continue;
                            };
                            let handler_clone = handler.clone();
                            clients.spawn(async move {
                                let _slot = slot;
                                let mut handshake_buf = [0u8; IPC_HANDSHAKE_SIZE];
                                match tokio::time::timeout(
                                    IPC_HANDSHAKE_TIMEOUT,
                                    stream.read_exact(&mut handshake_buf),
                                )
                                .await
                                {
                                    Ok(Ok(_)) => {}
                                    Ok(Err(e)) => {
                                        warn!("failed to read the IPC client handshake: {}", e);
                                        return;
                                    }
                                    Err(_) => {
                                        warn!("IPC client handshake timed out");
                                        return;
                                    }
                                }
                                if let Err(e) = IpcHandshake::parse(&handshake_buf) {
                                    warn!("invalid IPC client handshake: {}", e);
                                    return;
                                }
                                let server_hs = IpcHandshake::new(std::process::id());
                                if let Err(e) = write_bounded(&mut stream, &server_hs.to_bytes()).await {
                                    warn!("failed to answer the IPC handshake: {}", e);
                                    return;
                                }

                                loop {
                                    let mut cmd_header = [0u8; 6];
                                    let read_result = match tokio::time::timeout(IPC_IDLE_TIMEOUT, stream.read_exact(&mut cmd_header)).await {
                                        Ok(outcome) => outcome,
                                        Err(_) => {
                                            debug!("IPC client idle; closing");
                                            break;
                                        }
                                    };
                                    match read_result {
                                        Ok(_) => {},
                                        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                                            debug!("IPC client disconnected");
                                            break;
                                        }
                                        Err(e) => {
                                            debug!("IPC client read error: {}", e);
                                            break;
                                        }
                                    }

                                    let payload_len = u32::from_le_bytes([cmd_header[2], cmd_header[3], cmd_header[4], cmd_header[5]]) as usize;
                                    if payload_len > IPC_MAX_COMMAND_PAYLOAD {
                                        warn!(payload_len, "IPC command larger than the limit; closing the client");
                                        let err_resp = IpcResponse::Error {
                                            code: 413,
                                            message: "IPC command too large".to_string(),
                                        };
                                        if let Ok(b) = err_resp.serialize() {
                                            let _ = write_bounded(&mut stream, &b).await;
                                        }
                                        break;
                                    }
                                    let mut payload = vec![0u8; payload_len];
                                    let read_result = tokio::time::timeout(IPC_HANDSHAKE_TIMEOUT, stream.read_exact(&mut payload)).await;
                                    if let Err(e) = read_result.unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into())) {
                                        warn!("failed to read the IPC command payload: {}", e);
                                        break;
                                    }

                                    let mut full_cmd = Vec::with_capacity(6 + payload_len);
                                    full_cmd.extend_from_slice(&cmd_header);
                                    full_cmd.extend_from_slice(&payload);

                                    let cmd = match IpcCommand::deserialize(&full_cmd) {
                                        Ok(c) => c,
                                        Err(e) => {
                                            let e = describe_malformed(&e);
                                            warn!("malformed IPC command: {}", e);
                                            let err_resp = IpcResponse::Error {
                                                code: 400,
                                                message: format!("Invalid command: {}", e),
                                            };
                                            if let Ok(b) = err_resp.serialize() {
                                                let _ = write_bounded(&mut stream, &b).await;
                                            }
                                            continue;
                                        }
                                    };

                                    let resp = handler_clone.handle(cmd).await;
                                    match resp.serialize() {
                                        Ok(resp_bytes) => {
                                            if let Err(e) = write_bounded(&mut stream, &resp_bytes).await {
                                                warn!("failed to send the IPC response: {}", e);
                                                break;
                                            }
                                        }
                                        Err(e) => {
                                            error!("failed to serialize the IPC response: {}", e);
                                            break;
                                        }
                                    }
                                }
                            });
                        }
                        Err(e) => {
                            warn!("failed to accept an IPC connection: {}", e);
                            tokio::time::sleep(IPC_ACCEPT_ERROR_PAUSE).await;
                        }
                    }
                }
                _ = shutdown_rx.recv() => {
                    info!("IPC shutdown signal received; stopping the server");
                    break;
                }
            }
        }

        clients.shutdown().await;
        self.remove_own_socket();
        Ok(())
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        self.remove_own_socket();
    }
}

fn server_uid_is_trusted(server: u32, own: u32, service: impl FnOnce() -> Option<u32>) -> bool {
    server == 0 || server == own || service() == Some(server)
}

/// Which refusal to report. The kernel checks the groups of this process, which a session fixes at
/// login, while `usermod` changes the account database at once. A member whose session is older
/// must log in again; running `usermod` once more changes nothing.
fn access_error(socket_path: &Path, in_service_group: bool) -> IpcError {
    if in_service_group {
        IpcError::SessionWithoutGroup(socket_path.to_path_buf())
    } else {
        IpcError::AccessDenied(socket_path.to_path_buf())
    }
}

/// What the account database says, not what this session carries.
fn own_user_in_service_group() -> bool {
    let uid = unsafe { libc::geteuid() };
    group_id(IPC_SERVICE_GROUP).is_some_and(|gid| user_in_group(uid, gid))
}

pub struct IpcClient {
    stream: UnixStream,
    server_handshake: IpcHandshake,
}

impl IpcClient {
    pub async fn connect<P: AsRef<Path>>(socket_path: P) -> Result<Self> {
        let socket_path = socket_path.as_ref();
        let mut stream =
            UnixStream::connect(socket_path)
                .await
                .map_err(|error| match error.kind() {
                    std::io::ErrorKind::PermissionDenied => {
                        access_error(socket_path, own_user_in_service_group())
                    }
                    _ => IpcError::Io(error),
                })?;
        // Commands carry network passwords, so the owner of the socket is checked first.
        let server_uid = stream.peer_cred()?.uid();
        if !server_uid_is_trusted(server_uid, unsafe { libc::geteuid() }, || {
            user_id(IPC_SERVICE_USER)
        }) {
            return Err(IpcError::UntrustedServer {
                path: socket_path.to_path_buf(),
                uid: server_uid,
            }
            .into());
        }

        let my_handshake = IpcHandshake::new(std::process::id());
        // The service closes the connection of a client that it does not accept.
        let refused = |error: std::io::Error| match error.kind() {
            std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe => IpcError::Refused(socket_path.to_path_buf()),
            _ => IpcError::Io(error),
        };
        write_bounded(&mut stream, &my_handshake.to_bytes())
            .await
            .map_err(refused)?;

        let mut server_buf = [0u8; IPC_HANDSHAKE_SIZE];
        tokio::time::timeout(IPC_HANDSHAKE_TIMEOUT, stream.read_exact(&mut server_buf))
            .await
            .map_err(|_| IpcError::Io(std::io::ErrorKind::TimedOut.into()))?
            .map_err(refused)?;
        let server_handshake = IpcHandshake::parse(&server_buf)?;

        Ok(Self {
            stream,
            server_handshake,
        })
    }

    pub fn server_pid(&self) -> u32 {
        self.server_handshake.client_pid
    }

    pub async fn send_command(&mut self, cmd: &IpcCommand) -> Result<IpcResponse> {
        let bytes = cmd.serialize()?;
        self.stream.write_all(&bytes).await?;

        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf).await?;
        let payload_len = u32::from_le_bytes(len_buf) as usize;
        if payload_len > IPC_MAX_PAYLOAD {
            return Err(anyhow::anyhow!(
                "IPC answer of {} bytes is over the limit of {}",
                payload_len,
                IPC_MAX_PAYLOAD
            ));
        }

        let mut payload = vec![0u8; payload_len];
        self.stream.read_exact(&mut payload).await?;

        let mut complete_buf = Vec::with_capacity(4 + payload_len);
        complete_buf.extend_from_slice(&len_buf);
        complete_buf.extend_from_slice(&payload);

        IpcResponse::deserialize(&complete_buf)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::control::NetworksChanges;

    #[test]
    fn test_ipc_handshake_serialization_roundtrip() {
        let handshake = IpcHandshake::new(12345);
        let bytes = handshake.to_bytes();
        assert_eq!(bytes.len(), IPC_HANDSHAKE_SIZE);

        let parsed = IpcHandshake::parse(&bytes).unwrap();
        assert_eq!(parsed.magic, IPC_DEFAULT_MAGIC);
        assert_eq!(parsed.flags, IPC_DEFAULT_FLAGS);
        assert_eq!(parsed.client_pid, 12345);
        assert_eq!(parsed.buf_size, IPC_DEFAULT_BUF_SIZE);
        assert_eq!(parsed.version, IPC_DEFAULT_VERSION);
        assert_eq!(parsed.status, IPC_STATUS_READY);
    }

    #[test]
    fn test_ipc_handshake_invalid_magic_rejected() {
        let mut bytes = IpcHandshake::new(100).to_bytes();
        bytes[0] = 0xff;
        let err = IpcHandshake::parse(&bytes).unwrap_err();
        match err {
            IpcError::InvalidMagic { expected, actual } => {
                assert_eq!(expected, IPC_DEFAULT_MAGIC);
                assert_eq!(actual, 0x000000ff);
            }
            _ => panic!("Expected InvalidMagic"),
        }
    }

    #[test]
    fn test_ipc_command_serialization_roundtrip() {
        let cmd = IpcCommand::JoinNetwork {
            network_name: "MyNetwork".to_string(),
            password: "fixture-not-a-credential".to_string(),
        };
        let bytes = cmd.serialize().unwrap();
        let parsed = IpcCommand::deserialize(&bytes).unwrap();
        assert_eq!(cmd, parsed);

        let cmd2 = IpcCommand::SwitchPower { enable: true };
        let bytes2 = cmd2.serialize().unwrap();
        let parsed2 = IpcCommand::deserialize(&bytes2).unwrap();
        assert_eq!(cmd2, parsed2);
    }

    #[test]
    fn test_ipc_response_serialization_roundtrip() {
        let resp = IpcResponse::Status {
            connected: true,
            virtual_ip: Some("26.12.34.56".to_string()),
            active_network: Some("TestNet".to_string()),
            peers_online: 5,
            control_session: Some("SessionActive".to_string()),
        };
        let bytes = resp.serialize().unwrap();
        let parsed = IpcResponse::deserialize(&bytes).unwrap();
        assert_eq!(resp, parsed);
    }

    struct MockHandler;
    impl IpcHandler for MockHandler {
        fn handle(
            &self,
            cmd: IpcCommand,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + '_>> {
            Box::pin(async move {
                match cmd {
                    IpcCommand::QueryStatus => IpcResponse::Status {
                        connected: true,
                        virtual_ip: Some("26.1.2.3".to_string()),
                        active_network: Some("HomeMock".to_string()),
                        peers_online: 2,
                        control_session: None,
                    },
                    IpcCommand::JoinNetwork { network_name, .. } => IpcResponse::Success {
                        message: format!("Connected to {}", network_name),
                    },
                    IpcCommand::EnumNetworks => IpcResponse::NetworkList {
                        networks: vec!["HomeMock".to_string()],
                    },
                    IpcCommand::GetNodeInfo { node_id } => IpcResponse::NodeInfo {
                        node_id,
                        virtual_ip: Some("26.1.2.99".to_string()),
                        online: true,
                    },
                    _ => IpcResponse::Success {
                        message: "OK".to_string(),
                    },
                }
            })
        }
    }

    #[tokio::test]
    async fn bind_does_not_restrict_preexisting_shared_directory() {
        use std::os::unix::fs::PermissionsExt;
        let root_dir =
            std::env::temp_dir().join(format!("radmin_ipc_perms_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_dir);
        std::fs::create_dir_all(&root_dir).expect("test root");

        let shared_dir = root_dir.join("compartilhado");
        std::fs::create_dir_all(&shared_dir).expect("compartilhado");
        std::fs::set_permissions(&shared_dir, std::fs::Permissions::from_mode(0o755))
            .expect("initial mode");
        let before = std::fs::metadata(&shared_dir)
            .expect("metadata before")
            .permissions()
            .mode()
            & 0o777;

        let sock = shared_dir.join("daemon.sock");
        let mut server = IpcServer::new(&sock);
        server.bind().expect("bind");

        let after = std::fs::metadata(&shared_dir)
            .expect("metadata after")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            after, before,
            "a pre-existing directory is not ours to restrict"
        );

        let sock_mode = std::fs::metadata(&sock)
            .expect("metadata of the socket")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(sock_mode, 0o600, "the IPC socket stays restricted");

        let own = root_dir.join("created_by_daemon");
        let sock2 = own.join("daemon.sock");
        let mut server2 = IpcServer::new(&sock2);
        server2.bind().expect("bind in our own directory");
        let mode = std::fs::metadata(&own)
            .expect("own metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o700,
            "the directory that we create is restricted to us"
        );
        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[tokio::test]
    async fn test_ipc_server_client_full_lifecycle_and_multiclient() {
        let temp_dir = std::env::temp_dir();
        let sock_path = temp_dir.join(format!("radmin_test_ipc_mc_{}.sock", std::process::id()));

        let server = IpcServer::new(&sock_path);
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);

        let srv_sock_path = sock_path.clone();
        let handler = Arc::new(MockHandler);

        let server_handle = tokio::spawn(async move {
            server.run_loop(handler, shutdown_rx).await.unwrap();
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut client1 = IpcClient::connect(&srv_sock_path).await.unwrap();
        assert_eq!(client1.server_pid(), std::process::id());

        let resp1 = client1
            .send_command(&IpcCommand::QueryStatus)
            .await
            .unwrap();
        match resp1 {
            IpcResponse::Status {
                connected,
                virtual_ip,
                ..
            } => {
                assert!(connected);
                assert_eq!(virtual_ip, Some("26.1.2.3".to_string()));
            }
            _ => panic!("Unexpected response"),
        }

        let mut client2 = IpcClient::connect(&srv_sock_path).await.unwrap();
        let resp2 = client2
            .send_command(&IpcCommand::JoinNetwork {
                network_name: "NewNetwork".to_string(),
                password: "fixture-not-a-credential".to_string(),
            })
            .await
            .unwrap();

        match resp2 {
            IpcResponse::Success { message } => assert_eq!(message, "Connected to NewNetwork"),
            _ => panic!("Unexpected response"),
        }

        shutdown_tx.send(()).unwrap();
        server_handle.await.unwrap();

        assert!(!sock_path.exists());
    }

    #[test]
    fn test_manage_network_kick_roundtrip() {
        let cmd = IpcCommand::ManageNetworkKick {
            nid: 0x1234567890abcdef1234567890abcdef,
            target_rid: 42,
        };
        let bytes = cmd.serialize().unwrap();
        let parsed = IpcCommand::deserialize(&bytes).unwrap();
        assert_eq!(cmd, parsed);
        assert_eq!(parsed.command_id(), IpcCommandId::ManageNetworkKick);
    }

    #[test]
    fn test_search_networks_roundtrip() {
        let cmd = IpcCommand::SearchNetworks {
            query: "test".to_string(),
            cursor: 0,
        };
        let bytes = cmd.serialize().unwrap();
        let parsed = IpcCommand::deserialize(&bytes).unwrap();
        assert_eq!(cmd, parsed);
        assert_eq!(parsed.command_id(), IpcCommandId::SearchNetworks);
    }

    #[test]
    fn test_networks_changes_from_daemon() {
        let changes = NetworksChanges {
            changes: vec![],
            dropped: 0,
            first_error: None,
        };
        assert_eq!(changes.changes.len(), 0);
        assert_eq!(changes.dropped, 0);
        assert_eq!(changes.first_error, None);
    }

    #[test]
    fn test_node_address_roundtrip_and_next_free_ids() {
        let cmd = IpcCommand::NodeAddress;
        assert_eq!(cmd.command_id(), IpcCommandId::NodeAddress);
        assert_eq!(cmd.command_id() as u16, 0x0407);
        let bytes = cmd.serialize().unwrap();
        let parsed = IpcCommand::deserialize(&bytes).unwrap();
        assert_eq!(cmd, parsed);

        let cmd = IpcCommand::PeerDetail { rid: 77 };
        assert_eq!(cmd.command_id(), IpcCommandId::PeerDetail);
        assert_eq!(cmd.command_id() as u16, 0x0408);
        let bytes = cmd.serialize().unwrap();
        let parsed = IpcCommand::deserialize(&bytes).unwrap();
        assert_eq!(cmd, parsed);
    }

    #[test]
    fn test_node_address_and_peer_detail_response_roundtrip() {
        let resp = IpcResponse::NodeAddress {
            virtual_ip: Some("26.100.200.1".to_string()),
            virtual_mac: Some([0x02, 0x1a, 26, 100, 200, 1]),
            plane_operational: true,
        };
        let bytes = resp.serialize().unwrap();
        assert_eq!(IpcResponse::deserialize(&bytes).unwrap(), resp);

        let no_address = IpcResponse::NodeAddress {
            virtual_ip: None,
            virtual_mac: None,
            plane_operational: false,
        };
        let bytes = no_address.serialize().unwrap();
        assert_eq!(IpcResponse::deserialize(&bytes).unwrap(), no_address);

        let without_link = IpcResponse::PeerDetail {
            rid: 5,
            session_state: None,
            transport_type: None,
            data_plane: None,
            plane_operational: false,
        };
        let bytes = without_link.serialize().unwrap();
        assert_eq!(IpcResponse::deserialize(&bytes).unwrap(), without_link);
    }

    #[test]
    fn a_member_with_an_older_session_is_told_to_log_in_again() {
        let path = Path::new("/run/rustmin-vpn/daemon.sock");

        let stranger = access_error(path, false).to_string();
        assert!(stranger.contains("usermod"), "{stranger}");
        assert!(!stranger.contains("already in the group"), "{stranger}");

        let member = access_error(path, true).to_string();
        assert!(member.contains("already in the group"), "{member}");
        // Running `usermod` again changes nothing for a user who is already a member.
        assert!(!member.contains("usermod"), "{member}");
        assert!(
            member.to_lowercase().contains("log out and in again"),
            "{member}"
        );
    }

    #[test]
    fn ipc_access_allows_owner_and_root_and_rejects_strangers() {
        let access = IpcAccess {
            owner_uid: 4242,
            group: None,
        };
        assert!(access.allows(0));
        assert!(access.allows(4242));
        assert!(!access.allows(4243));
        assert_eq!(access.socket_mode(), 0o600);
    }

    #[test]
    fn ipc_access_group_opens_the_socket_to_the_group_and_checks_membership() {
        let access = IpcAccess {
            owner_uid: 4242,
            group: Some(("group-missing".to_string(), 987_654)),
        };
        assert_eq!(access.socket_mode(), 0o660);
        assert!(!access.allows(4243));
        assert!(access.allows(4242));
    }

    #[test]
    fn ipc_access_group_accepts_a_member_by_primary_group() {
        let uid = unsafe { libc::getuid() };
        let gid = unsafe { libc::getgid() };
        let access = IpcAccess {
            owner_uid: uid.wrapping_add(1),
            group: Some(("g".to_string(), gid)),
        };
        assert!(access.allows(uid));
    }

    #[tokio::test]
    async fn ipc_server_rejects_unauthorized_uid_before_handshake() {
        let sock_path =
            std::env::temp_dir().join(format!("radmin_test_ipc_auth_{}.sock", std::process::id()));
        let uid = unsafe { libc::geteuid() };
        let server = IpcServer::new(&sock_path).with_access(IpcAccess {
            owner_uid: uid.wrapping_add(1),
            group: None,
        });
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let path = sock_path.clone();
        let handle =
            tokio::spawn(async move { server.run_loop(Arc::new(MockHandler), shutdown_rx).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        if uid != 0 {
            let error = IpcClient::connect(&path).await.err().expect("refused");
            assert!(
                matches!(error.downcast_ref(), Some(IpcError::Refused(_))),
                "unauthorized uid: {error}"
            );
        }
        let _ = shutdown_tx.send(());
        let _ = handle.await;
    }

    fn private_test_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("radmin_ipc_{label}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[tokio::test]
    async fn a_socket_for_a_group_is_closed_to_other_users() {
        let dir = private_test_dir("group");
        let path = dir.join("daemon.sock");
        let gid = unsafe { libc::getegid() };
        let mut server = IpcServer::new(&path).with_access(IpcAccess {
            owner_uid: unsafe { libc::geteuid() },
            group: Some(("g".to_string(), gid)),
        });
        server.bind().unwrap();
        let metadata = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o660);
        assert_eq!(metadata.gid(), gid);
        drop(server);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    async fn raw_client(path: &Path) -> std::io::Result<UnixStream> {
        let mut stream = UnixStream::connect(path).await?;
        stream
            .write_all(&IpcHandshake::new(std::process::id()).to_bytes())
            .await?;
        let mut answer = [0u8; IPC_HANDSHAKE_SIZE];
        stream.read_exact(&mut answer).await?;
        Ok(stream)
    }

    #[test]
    fn only_root_this_user_or_the_service_can_be_the_server() {
        assert!(server_uid_is_trusted(0, 1000, || None));
        assert!(server_uid_is_trusted(1000, 1000, || None));
        assert!(server_uid_is_trusted(970, 1000, || Some(970)));
        assert!(!server_uid_is_trusted(1001, 1000, || Some(970)));
        assert!(!server_uid_is_trusted(1001, 1000, || None));
    }

    #[test]
    fn a_socket_directory_must_not_be_replaceable_by_other_users() {
        assert!(socket_directory_is_safe(1000, 0o700, 1000));
        assert!(socket_directory_is_safe(0, 0o755, 1000));
        assert!(socket_directory_is_safe(0, 0o1777, 1000));
        assert!(!socket_directory_is_safe(1001, 0o755, 1000));
        assert!(!socket_directory_is_safe(1000, 0o770, 1000));
        assert!(!socket_directory_is_safe(0, 0o777, 1000));
    }

    #[test]
    fn the_user_socket_never_falls_back_to_a_shared_directory() {
        let path = |dir: Option<&str>, exists: bool| {
            user_socket_path(dir.map(Into::into), 1000, |_| exists)
        };
        assert_eq!(
            path(Some("/run/user/1000"), false),
            Some("/run/user/1000/rustmin-vpn/daemon.sock".into())
        );
        assert_eq!(
            path(None, true),
            Some("/run/user/1000/rustmin-vpn/daemon.sock".into())
        );
        assert_eq!(path(Some("relative"), false), None);
        assert_eq!(path(None, false), None);
    }

    #[tokio::test]
    async fn root_keeps_a_way_in_when_the_slots_are_taken() {
        let slots = ClientSlots::default();
        let mut held = Vec::new();
        for uid in [1000, 1001] {
            for _ in 0..IPC_MAX_CLIENTS_PER_UID {
                held.push(slots.take(uid).unwrap());
            }
            assert!(slots.take(uid).is_none());
        }
        assert!(slots.take(1002).is_none());
        let root = slots.take(0);
        assert!(root.is_some());
        drop(held);
        assert!(slots.take(1000).is_some());
    }

    #[tokio::test]
    async fn bind_refuses_a_directory_other_users_can_write_to() {
        let dir = private_test_dir("open_dir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let mut server = IpcServer::new(dir.join("daemon.sock"));
        assert!(server.bind().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bind_keeps_a_live_socket_and_foreign_files() {
        let dir = private_test_dir("live");
        let path = dir.join("daemon.sock");
        let mut first = IpcServer::new(&path);
        first.bind().unwrap();
        let mut second = IpcServer::new(&path);
        assert!(second.bind().is_err(), "a live socket was taken over");
        drop(second);
        assert!(path.exists(), "the refused server removed the live socket");
        drop(first);
        assert!(!path.exists());

        std::fs::write(&path, b"not a socket").unwrap();
        let mut third = IpcServer::new(&path);
        assert!(third.bind().is_err());
        drop(third);
        assert_eq!(std::fs::read(&path).unwrap(), b"not a socket");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn bind_replaces_a_stale_socket() {
        let dir = private_test_dir("stale");
        let path = dir.join("daemon.sock");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(path.exists());
        let mut server = IpcServer::new(&path);
        server.bind().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn one_user_cannot_take_every_client_slot() {
        let dir = private_test_dir("quota");
        let path = dir.join("daemon.sock");
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let server = IpcServer::new(&path).with_access(IpcAccess {
            owner_uid: unsafe { libc::geteuid() },
            group: None,
        });
        let handle =
            tokio::spawn(async move { server.run_loop(Arc::new(MockHandler), shutdown_rx).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut held = Vec::new();
        for _ in 0..IPC_MAX_CLIENTS {
            if let Ok(stream) = raw_client(&path).await {
                held.push(stream);
            }
        }
        if unsafe { libc::geteuid() } != 0 {
            assert!(held.len() < IPC_MAX_CLIENTS, "{} slots taken", held.len());
        }
        assert!(held.len() >= 12);
        held.clear();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(raw_client(&path).await.is_ok(), "slots were not released");
        let _ = shutdown_tx.send(());
        let _ = handle.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn malformed_command_error_does_not_repeat_its_values() {
        let dir = private_test_dir("malformed");
        let path = dir.join("daemon.sock");
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let server = IpcServer::new(&path);
        let handle =
            tokio::spawn(async move { server.run_loop(Arc::new(MockHandler), shutdown_rx).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut stream = raw_client(&path).await.unwrap();
        let body = br#"{"JoinNetwork":{"network_name":"x","password":918273645}}"#;
        let mut frame = (IpcCommandId::JoinNetwork as u16).to_le_bytes().to_vec();
        frame.extend_from_slice(&(body.len() as u32).to_le_bytes());
        frame.extend_from_slice(body);
        stream.write_all(&frame).await.unwrap();
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).await.unwrap();
        let mut answer = vec![0u8; u32::from_le_bytes(len) as usize];
        stream.read_exact(&mut answer).await.unwrap();
        let answer = String::from_utf8(answer).unwrap();
        assert!(answer.contains("400"), "{answer}");
        assert!(!answer.contains("918273645"), "{answer}");
        let _ = shutdown_tx.send(());
        let _ = handle.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    struct LargeAnswer;
    impl IpcHandler for LargeAnswer {
        fn handle(
            &self,
            _cmd: IpcCommand,
        ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + '_>> {
            Box::pin(async {
                IpcResponse::Success {
                    message: "x".repeat(4 * 1024 * 1024),
                }
            })
        }
    }

    #[tokio::test]
    async fn a_client_that_does_not_read_is_disconnected() {
        let dir = private_test_dir("slow_reader");
        let path = dir.join("daemon.sock");
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let server = IpcServer::new(&path);
        let handle =
            tokio::spawn(async move { server.run_loop(Arc::new(LargeAnswer), shutdown_rx).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut stream = raw_client(&path).await.unwrap();
        stream
            .write_all(&IpcCommand::QueryStatus.serialize().unwrap())
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(7)).await;
        let mut received = Vec::new();
        let read = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            stream.read_to_end(&mut received),
        )
        .await;
        assert!(read.is_ok(), "the server still holds the stuck client");
        assert!(received.len() < 4 * 1024 * 1024);
        let _ = shutdown_tx.send(());
        let _ = handle.await;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn ipc_server_refuses_oversized_command_without_allocating_it() {
        let sock_path =
            std::env::temp_dir().join(format!("radmin_test_ipc_big_{}.sock", std::process::id()));
        let server = IpcServer::new(&sock_path);
        let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
        let path = sock_path.clone();
        let handle =
            tokio::spawn(async move { server.run_loop(Arc::new(MockHandler), shutdown_rx).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let mut stream = UnixStream::connect(&path).await.unwrap();
        stream
            .write_all(&IpcHandshake::new(std::process::id()).to_bytes())
            .await
            .unwrap();
        let mut hs = [0u8; IPC_HANDSHAKE_SIZE];
        stream.read_exact(&mut hs).await.unwrap();
        let mut header = vec![0x10, 0x04];
        header.extend_from_slice(&u32::MAX.to_le_bytes());
        stream.write_all(&header).await.unwrap();
        let mut len = [0u8; 4];
        stream.read_exact(&mut len).await.unwrap();
        let mut body = vec![0u8; u32::from_le_bytes(len) as usize];
        stream.read_exact(&mut body).await.unwrap();
        let mut full = len.to_vec();
        full.extend_from_slice(&body);
        let resp = IpcResponse::deserialize(&full).unwrap();
        assert!(
            matches!(resp, IpcResponse::Error { code: 413, .. }),
            "{resp:?}"
        );
        let mut rest = [0u8; 1];
        assert_eq!(
            stream.read(&mut rest).await.unwrap(),
            0,
            "server kept the oversized client open"
        );
        let _ = shutdown_tx.send(());
        let _ = handle.await;
    }
}
