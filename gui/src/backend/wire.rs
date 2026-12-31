use serde::{Deserialize, Serialize};

pub const HANDSHAKE_SIZE: usize = 25;
pub const DEFAULT_MAGIC: u32 = 0x0000_0004;
pub const DEFAULT_FLAGS: u32 = 0x0000_0001;
pub const DEFAULT_BUF_SIZE: u32 = 0x0000_0080;
pub const DEFAULT_VERSION: u32 = 0x0000_0001;
pub const STATUS_READY: u8 = 0x01;

pub const MAX_REQUEST: usize = 64 * 1024;
pub const MAX_RESPONSE: usize = 8 * 1024 * 1024;

pub const CMD_SWITCH_POWER: u16 = 0x03ec;
pub const CMD_JOIN_NETWORK: u16 = 0x03ed;
pub const CMD_CREATE_NETWORK: u16 = 0x03ee;
pub const CMD_DISCONNECT: u16 = 0x03ef;
pub const CMD_LEAVE_NETWORK: u16 = 0x03f0;
pub const CMD_ENUM_NETWORKS: u16 = 0x03f1;
pub const CMD_GET_NODE_INFO: u16 = 0x03f2;
pub const CMD_QUERY_STATUS: u16 = 0x03f6;
pub const CMD_SEARCH_NETWORKS: u16 = 0x03f8;
pub const CMD_KICK: u16 = 0x03f9;
pub const CMD_PROMOTE: u16 = 0x03fa;
pub const CMD_DEMOTE: u16 = 0x03fb;
pub const CMD_LIST_PEERS: u16 = 0x03ff;
pub const CMD_PEER_SESSION_STATUS: u16 = 0x0400;
pub const CMD_INITIATE_PEER_HANDSHAKE: u16 = 0x0401;
pub const CMD_CLOSE_PEER_LINK: u16 = 0x0405;
pub const CMD_DATA_PLANE_STATUS: u16 = 0x0406;
pub const CMD_NODE_ADDRESS: u16 = 0x0407;
pub const CMD_PEER_DETAIL: u16 = 0x0408;
pub const CMD_CONNECT_PEER_VIA_BROKER: u16 = 0x0409;
pub const CMD_PRESENCE_SNAPSHOT: u16 = 0x0410;
pub const CMD_SET_PEER_TRANSPORT: u16 = 0x0411;
pub const CMD_RENAME_DEVICE: u16 = 0x0412;
pub const CMD_READ_CHAT: u16 = 0x0413;
pub const CMD_SEND_CHAT_MESSAGE: u16 = 0x0414;
pub const CMD_OPEN_PRIVATE_CHAT: u16 = 0x0415;
pub const CMD_JOIN_WITHOUT_PASSWORD: u16 = 0x0416;
pub const CMD_APPROVE: u16 = 0x0417;
pub const CMD_MUTE: u16 = 0x0418;
pub const CMD_UPDATE_NETWORK: u16 = 0x0419;
pub const CMD_SWITCH_NETWORK: u16 = 0x041a;
pub const CMD_BLOCK_USER: u16 = 0x041b;
pub const CMD_EDIT_CHAT_MESSAGE: u16 = 0x041c;
pub const CMD_DELETE_CHAT_MESSAGE: u16 = 0x041d;
pub const CMD_REPORT_CHAT_MESSAGE: u16 = 0x041e;
pub const CMD_SET_FIREWALL: u16 = 0x041f;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcCommand {
    SwitchPower {
        enable: bool,
    },
    QueryStatus,
    PresenceSnapshot,
    GetNodeInfo {
        node_id: u64,
    },
    NodeAddress,
    EnumNetworks,
    JoinNetwork {
        network_name: String,
        password: String,
    },
    /// A public network, or a request to the administrators of another one.
    JoinWithoutPassword {
        network_name: String,
        public: bool,
    },
    CreateNetwork {
        network_name: String,
        password: String,
    },
    UpdateNetwork {
        nid: u128,
        ask_to_join: bool,
        closed: bool,
        password: Option<String>,
    },
    SwitchNetwork {
        nid: u128,
        enable: bool,
    },
    ManageNetworkApprove {
        nid: u128,
        target_rid: u64,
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
    ManageNetworkMute {
        nid: u128,
        target_rid: u64,
        mute: bool,
    },
    BlockUser {
        rid: u64,
        block: bool,
    },
    SetFirewall {
        rules: FirewallRules,
    },
    LeaveNetwork {
        network_id: u64,
    },
    LeaveNetworkByNid {
        nid: String,
    },
    DeleteNetworkByNid {
        nid: String,
    },
    SearchNetworks {
        query: String,
        cursor: u64,
    },
    Disconnect,
    ListPeers,
    PeerSessionStatus {
        rid: u64,
    },
    PeerDetail {
        rid: u64,
    },
    InitiatePeerHandshake {
        rid: u64,
    },
    #[serde(rename = "DesconectarPar")]
    ClosePeerLink {
        rid: u64,
    },
    SetPeerTransport {
        rid: u64,
        mode: TransportMode,
    },
    RenameDevice {
        name: String,
    },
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
    EditChatMessage {
        chat: u64,
        message: u64,
        text: String,
    },
    DeleteChatMessage {
        chat: u64,
        message: u64,
    },
    ReportChatMessage {
        chat: u64,
        message: u64,
        reason: ReportReason,
        text: String,
    },
    OpenPrivateChat {
        rid: u64,
    },
    #[serde(rename = "ConectarParViaBroker")]
    ConnectPeerViaBroker {
        rid: u64,
    },
    #[serde(rename = "EstadoPlano")]
    DataPlaneStatus,
}

/// Only the kind: a command can hold a password or a private message.
impl std::fmt::Debug for IpcCommand {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "IpcCommand({:#06x})", self.command_id())
    }
}

impl IpcCommand {
    pub fn command_id(&self) -> u16 {
        match self {
            Self::SwitchPower { .. } => CMD_SWITCH_POWER,
            Self::QueryStatus => CMD_QUERY_STATUS,
            Self::PresenceSnapshot => CMD_PRESENCE_SNAPSHOT,
            Self::GetNodeInfo { .. } => CMD_GET_NODE_INFO,
            Self::NodeAddress => CMD_NODE_ADDRESS,
            Self::EnumNetworks => CMD_ENUM_NETWORKS,
            Self::JoinNetwork { .. } => CMD_JOIN_NETWORK,
            Self::CreateNetwork { .. } => CMD_CREATE_NETWORK,
            Self::LeaveNetwork { .. }
            | Self::LeaveNetworkByNid { .. }
            | Self::DeleteNetworkByNid { .. } => CMD_LEAVE_NETWORK,
            Self::SearchNetworks { .. } => CMD_SEARCH_NETWORKS,
            Self::JoinWithoutPassword { .. } => CMD_JOIN_WITHOUT_PASSWORD,
            Self::UpdateNetwork { .. } => CMD_UPDATE_NETWORK,
            Self::SwitchNetwork { .. } => CMD_SWITCH_NETWORK,
            Self::ManageNetworkApprove { .. } => CMD_APPROVE,
            Self::ManageNetworkKick { .. } => CMD_KICK,
            Self::ManageNetworkPromote { .. } => CMD_PROMOTE,
            Self::ManageNetworkDemote { .. } => CMD_DEMOTE,
            Self::ManageNetworkMute { .. } => CMD_MUTE,
            Self::BlockUser { .. } => CMD_BLOCK_USER,
            Self::SetFirewall { .. } => CMD_SET_FIREWALL,
            Self::Disconnect => CMD_DISCONNECT,
            Self::ListPeers => CMD_LIST_PEERS,
            Self::PeerSessionStatus { .. } => CMD_PEER_SESSION_STATUS,
            Self::PeerDetail { .. } => CMD_PEER_DETAIL,
            Self::InitiatePeerHandshake { .. } => CMD_INITIATE_PEER_HANDSHAKE,
            Self::ConnectPeerViaBroker { .. } => CMD_CONNECT_PEER_VIA_BROKER,
            Self::ClosePeerLink { .. } => CMD_CLOSE_PEER_LINK,
            Self::SetPeerTransport { .. } => CMD_SET_PEER_TRANSPORT,
            Self::RenameDevice { .. } => CMD_RENAME_DEVICE,
            Self::ReadChat { .. } => CMD_READ_CHAT,
            Self::SendChatMessage { .. } => CMD_SEND_CHAT_MESSAGE,
            Self::EditChatMessage { .. } => CMD_EDIT_CHAT_MESSAGE,
            Self::DeleteChatMessage { .. } => CMD_DELETE_CHAT_MESSAGE,
            Self::ReportChatMessage { .. } => CMD_REPORT_CHAT_MESSAGE,
            Self::OpenPrivateChat { .. } => CMD_OPEN_PRIVATE_CHAT,
            Self::DataPlaneStatus => CMD_DATA_PLANE_STATUS,
        }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::SwitchPower { .. } => "SwitchPower",
            Self::QueryStatus => "QueryStatus",
            Self::PresenceSnapshot => "PresenceSnapshot",
            Self::GetNodeInfo { .. } => "GetNodeInfo",
            Self::NodeAddress => "NodeAddress",
            Self::EnumNetworks => "EnumNetworks",
            Self::JoinNetwork { .. } => "JoinNetwork",
            Self::CreateNetwork { .. } => "CreateNetwork",
            Self::LeaveNetwork { .. } | Self::LeaveNetworkByNid { .. } => "LeaveNetwork",
            Self::DeleteNetworkByNid { .. } => "DeleteNetworkByNid",
            Self::SearchNetworks { .. } => "SearchNetworks",
            Self::JoinWithoutPassword { .. } => "JoinWithoutPassword",
            Self::UpdateNetwork { .. } => "UpdateNetwork",
            Self::SwitchNetwork { .. } => "SwitchNetwork",
            Self::ManageNetworkApprove { .. } => "ManageNetworkApprove",
            Self::ManageNetworkKick { .. } => "ManageNetworkKick",
            Self::ManageNetworkPromote { .. } => "ManageNetworkPromote",
            Self::ManageNetworkDemote { .. } => "ManageNetworkDemote",
            Self::ManageNetworkMute { .. } => "ManageNetworkMute",
            Self::BlockUser { .. } => "BlockUser",
            Self::SetFirewall { .. } => "SetFirewall",
            Self::Disconnect => "Disconnect",
            Self::ListPeers => "ListPeers",
            Self::PeerSessionStatus { .. } => "PeerSessionStatus",
            Self::PeerDetail { .. } => "PeerDetail",
            Self::InitiatePeerHandshake { .. } => "InitiatePeerHandshake",
            Self::ConnectPeerViaBroker { .. } => "ConectarParViaBroker",
            Self::ClosePeerLink { .. } => "DesconectarPar",
            Self::SetPeerTransport { .. } => "SetPeerTransport",
            Self::RenameDevice { .. } => "RenameDevice",
            Self::ReadChat { .. } => "ReadChat",
            Self::SendChatMessage { .. } => "SendChatMessage",
            Self::EditChatMessage { .. } => "EditChatMessage",
            Self::DeleteChatMessage { .. } => "DeleteChatMessage",
            Self::ReportChatMessage { .. } => "ReportChatMessage",
            Self::OpenPrivateChat { .. } => "OpenPrivateChat",
            Self::DataPlaneStatus => "EstadoPlano",
        }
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
pub struct Membership {
    pub name: String,
    pub nid: String,
    pub id: u64,
    pub peers: Vec<u64>,
    #[serde(flatten)]
    pub standing: Standing,
}

/// What this device is in a network, and what an older service does not say.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Standing {
    pub role: MemberRole,
    pub ask_to_join: bool,
    pub closed: bool,
    pub public: bool,
    /// This device may not write in the chat.
    pub muted: bool,
    /// This device turned the network off.
    pub off: bool,
    /// Members with something to say about them. `peers` has every one that can be reached.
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
pub struct PublicNetwork {
    pub name: String,
    pub member_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportReason {
    Other,
    Spam,
    Violence,
    ChildAbuse,
    Pornography,
    PersonalDetails,
    IllegalDrugs,
    Copyright,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallMode {
    /// Members get answers and nothing else.
    Protected,
    /// The same, and the ports that the user chose are open.
    Custom,
    Unrestricted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortProtocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortRule {
    pub protocol: PortProtocol,
    pub first: u16,
    pub last: u16,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRules {
    pub mode: FirewallMode,
    pub ports: Vec<PortRule>,
}

/// A firewall of the computer that decides too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemFirewall {
    Ufw,
    Firewalld,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallState {
    #[serde(flatten)]
    pub rules: FirewallRules,
    /// False for an installation from before the firewall, until the user chooses.
    pub decided: bool,
    #[serde(default)]
    pub system: Option<SystemFirewall>,
    /// Whether it has a rule that lets the VPN in. Not always known.
    #[serde(default)]
    pub system_allows: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEvidence {
    pub rid: u64,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub vip: Option<String>,
    pub listed: bool,
    pub presence: Presence,
    pub channel: Channel,
    pub route: Option<String>,
    #[serde(default)]
    pub traffic: Option<PeerTraffic>,
    pub last_error: Option<String>,
    #[serde(default)]
    pub rtt_us: Option<u64>,
    #[serde(default)]
    pub connected_ms: Option<u64>,
    #[serde(default)]
    pub policy: PeerPolicy,
    /// This device does not want its chat messages.
    #[serde(default)]
    pub blocked: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransportMode {
    #[default]
    Automatic,
    Tcp,
    Enet,
    Relay,
}

impl TransportMode {
    pub const ALL: [Self; 4] = [Self::Automatic, Self::Tcp, Self::Enet, Self::Relay];

    /// The name that the daemon gives to the route of this mode.
    pub fn route(self) -> Option<&'static str> {
        match self {
            Self::Automatic => None,
            Self::Tcp => Some("TCP"),
            Self::Enet => Some("ENET"),
            Self::Relay => Some("relay"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerPolicy {
    #[serde(default)]
    pub mode: TransportMode,
    #[serde(default)]
    pub paused: bool,
    #[serde(default)]
    pub dialing: bool,
    #[serde(default)]
    pub failures: u32,
    #[serde(default)]
    pub retry_in_ms: Option<u64>,
    #[serde(default)]
    pub measurements: Vec<TransportMeasurement>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransportMeasurement {
    pub transport: String,
    #[serde(default)]
    pub rtt_us: Option<u64>,
    #[serde(default)]
    pub early_losses: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VpnState {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub control: ControlPhase,
    #[serde(default)]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlPhase {
    #[default]
    Off,
    Connecting,
    Online,
    Waiting,
    Replaced,
}

/// A chat of a network, with `nid`, or a private one, with `rid`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatSummary {
    pub id: u64,
    pub name: String,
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
    #[serde(other)]
    Other,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatEntry {
    pub id: u64,
    pub sent_ms: u64,
    pub author: u64,
    pub own: bool,
    pub name: Option<String>,
    pub kind: ChatEntryKind,
    pub text: String,
    pub reply_to: Option<u64>,
    pub edited: bool,
    pub deleted: bool,
    /// The author is blocked, so there is no text.
    #[serde(default)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerTraffic {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaneCounters {
    #[serde(rename = "quadros_lidos")]
    pub frames_read: u64,
    #[serde(rename = "quadros_escritos")]
    pub frames_written: u64,
    #[serde(rename = "quadros_despachados")]
    pub frames_dispatched: u64,
    #[serde(rename = "quadros_invalidos", alias = "arquivos_invalidos")]
    pub frames_invalid: u64,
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
        peers_online: u32,
    },
    PresenceSnapshot {
        control_session: Option<String>,
        active_network: Option<String>,
        #[serde(default)]
        active_network_id: Option<u64>,
        #[serde(default)]
        network_ids: std::collections::BTreeMap<String, u64>,
        #[serde(default)]
        memberships: Vec<Membership>,
        powered: bool,
        peers: Vec<PeerEvidence>,
        virtual_ip: Option<String>,
        virtual_mac: Option<[u8; 6]>,
        networks: Vec<String>,
        #[serde(rename = "plano")]
        data_plane: Option<PlaneCounters>,
        #[serde(default)]
        own_rid: Option<u64>,
        #[serde(default)]
        own_name: Option<String>,
        #[serde(default)]
        broker_rtt_us: Option<u64>,
        /// Missing in the answer of a daemon without transport control.
        #[serde(default)]
        vpn: Option<VpnState>,
        #[serde(default)]
        chats: Vec<ChatSummary>,
        /// Missing in the answer of a daemon without a firewall.
        #[serde(default)]
        firewall: Option<FirewallState>,
    },
    ChatMessages {
        chat: u64,
        more: bool,
        revision: u64,
        messages: Vec<ChatEntry>,
    },
    NodeInfo {
        node_id: u64,
        virtual_ip: Option<String>,
        online: bool,
    },
    NodeAddress {
        virtual_ip: Option<String>,
        virtual_mac: Option<[u8; 6]>,
        plane_operational: bool,
    },
    NetworkList {
        networks: Vec<String>,
    },
    NetworkActionResult {
        success: bool,
        message: String,
        network_id: Option<u128>,
    },
    NetworkSearchResults {
        networks: Vec<PublicNetwork>,
        next_cursor: u64,
    },
    PeerList {
        peers: Vec<u64>,
    },
    PeerSessionStatus {
        rid: u64,
        state: String,
        transport: Option<String>,
    },
    PeerDetail {
        rid: u64,
        session_state: Option<String>,
        transport_type: Option<String>,
        data_plane: serde_json::Value,
        plane_operational: bool,
    },
    #[serde(rename = "EstadoPlano")]
    DataPlaneStatus {
        #[serde(rename = "plano")]
        data_plane: serde_json::Value,
    },
}

pub fn handshake_bytes(pid: u32) -> [u8; HANDSHAKE_SIZE] {
    let mut b = [0u8; HANDSHAKE_SIZE];
    b[0..4].copy_from_slice(&DEFAULT_MAGIC.to_le_bytes());
    b[4..8].copy_from_slice(&DEFAULT_FLAGS.to_le_bytes());
    b[8..12].copy_from_slice(&pid.to_le_bytes());
    b[12..16].copy_from_slice(&0u32.to_le_bytes());
    b[16..20].copy_from_slice(&DEFAULT_BUF_SIZE.to_le_bytes());
    b[20..24].copy_from_slice(&DEFAULT_VERSION.to_le_bytes());
    b[24] = STATUS_READY;
    b
}

pub fn parse_handshake(bytes: &[u8]) -> std::result::Result<(), String> {
    if bytes.len() != HANDSHAKE_SIZE {
        return Err(format!("handshake with {} bytes, expected 25", bytes.len()));
    }
    let magic = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if magic != DEFAULT_MAGIC {
        return Err(format!("handshake magic {magic:#x}, expected 0x4"));
    }
    Ok(())
}

pub fn encode_request(cmd: &IpcCommand) -> std::result::Result<Vec<u8>, String> {
    let body = serde_json::to_vec(cmd).map_err(|e| e.to_string())?;
    if body.len() > MAX_REQUEST {
        return Err(format!("the request is over {} bytes", MAX_REQUEST));
    }
    let mut out = Vec::with_capacity(6 + body.len());
    out.extend_from_slice(&cmd.command_id().to_le_bytes());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

pub fn decode_response(bytes: &[u8]) -> std::result::Result<IpcResponse, String> {
    if bytes.len() > MAX_RESPONSE {
        return Err(format!("the answer is over {} bytes", MAX_RESPONSE));
    }
    serde_json::from_slice(bytes).map_err(|e| e.to_string())
}
