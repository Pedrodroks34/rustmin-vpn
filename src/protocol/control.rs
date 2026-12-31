use crate::protocol::chat::{ChatEvents, ChatReply, ListedChat};
use crate::protocol::tlv::{TlvEncoder, TlvMessage, TlvRecord, TlvTag};
use crate::Result;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, SocketAddr};
use thiserror::Error;

pub const TAG_CLIENT_VERSION: TlvTag = TlvTag(0x010001d8);
pub const TAG_MACHINE_ID: TlvTag = TlvTag(0x010001db);
pub const TAG_VIRTUAL_IPV4: TlvTag = TlvTag(0x010001de);
pub const TAG_SESSION_TOKEN: TlvTag = TlvTag(0x010001df);
pub const TAG_PEER_STATUS: TlvTag = TlvTag(0x0100032b);
pub const TAG_MEMBER_COUNT: TlvTag = TlvTag(0x010001e3);
pub const TAG_NETWORK_ID: TlvTag = TlvTag(0x020001d5);
pub const TAG_TIMESTAMP: TlvTag = TlvTag(0x020001e1);
pub const TAG_RSA_PUBLIC_KEY: TlvTag = TlvTag(0x090001ca);
pub const TAG_NETWORK_NAME: TlvTag = TlvTag(0x090001dc);
pub const TAG_PASSWORD_HASH: TlvTag = TlvTag(0x090001dd);
pub const TAG_VIRTUAL_IPV6: TlvTag = TlvTag(0x090001e0);
pub const TAG_NODE_ID: TlvTag = TlvTag(0x02000008);
pub const CLIENT_DIRECTION: TlvTag = TlvTag(0x0100031f);
pub const SERVER_DIRECTION: TlvTag = TlvTag(0x01000320);
pub const TAG_MANAGE_NETWORK: TlvTag = TlvTag(0x0100031f);
pub const TAG_NETWORK_RESPONSE: TlvTag = TlvTag(0x01000320);
pub const TAG_NETWORK_ACTION: TlvTag = TlvTag(0x0100030c);
pub const TAG_MANAGE_CONTAINER: TlvTag = TlvTag(0x00001319);
pub const TAG_NETWORK_RESPONSE_CONTAINER: TlvTag = TlvTag(0x0000131a);
pub const TAG_NETWORK_CONTAINER: TlvTag = TlvTag(0x00001315);
pub const TAG_SNAPSHOT_CONTAINER: TlvTag = TlvTag(0x00001316);
pub const TAG_REQUEST_ID: TlvTag = TlvTag(0x02000340);
pub const TAG_CONTEXT: TlvTag = TlvTag(0x0100034a);
pub const TAG_NID: TlvTag = TlvTag(0x0D000309);
pub const TAG_RID: TlvTag = TlvTag(0x020001e1);
pub const TAG_ROLE: TlvTag = TlvTag(0x0100030a);
pub const TAG_REASON: TlvTag = TlvTag(0x010001d2);
pub const TAG_ERROR_CODE: TlvTag = TlvTag(0x010001d2);
pub const TAG_SERVER_ID: TlvTag = TlvTag(0x0100025b);
pub const TAG_ACTION: TlvTag = TlvTag(0x0100030c);
pub const TAG_NETWORK_DISPLAY_NAME: TlvTag = TlvTag(0x03000306);
pub const TAG_NETWORK_MEMBER_COUNT: TlvTag = TlvTag(0x01000341);
pub const TAG_CHANGES: TlvTag = TlvTag(0x0000131F);
pub const TAG_MEMBER_UPSERT: TlvTag = TlvTag(0x0000131E);
pub const TAG_NETWORK_UPSERT: TlvTag = TlvTag(0x00001323);
pub const TAG_MEMBERSHIP: TlvTag = TlvTag(0x00001318);
pub const TAG_PEER_ENTRY: TlvTag = TlvTag(0x00001317);
pub const TAG_MEMBER_REMOVED: TlvTag = TlvTag(0x0000131D);
pub const TAG_NETWORK_DELETED: TlvTag = TlvTag(0x0000132E);
pub const TAG_PRESENCE_CHANGE: TlvTag = TlvTag(0x00001366);
pub const TAG_MEMBER_RENAMED: TlvTag = TlvTag(0x0000132D);
pub const TAG_RESULT: TlvTag = TlvTag(0x00001334);
pub const TAG_QUERY: TlvTag = TlvTag(0x00001332);
pub const TAG_CURSOR: TlvTag = TlvTag(0x0200030F);
pub const TAG_PUBLIC_NETWORK: TlvTag = TlvTag(0x00001333);
pub const TAG_JOIN_REQUEST: TlvTag = TlvTag(0x0000131C);
pub const TAG_PUBLIC: TlvTag = TlvTag(0x0B00033F);
pub const TAG_SH_BLOB: TlvTag = TlvTag(0x0A00030E);
pub const TAG_SEQUENCE: TlvTag = TlvTag(0x010003BE);
pub const TAG_JOIN_STATUS: TlvTag = TlvTag(0x02000303);
pub const TAG_DESCRIPTOR: TlvTag = TlvTag(0x00001314);
pub const TAG_ASK_TO_JOIN: TlvTag = TlvTag(0x0B000308);
pub const TAG_CLOSED: TlvTag = TlvTag(0x0B000323);
pub const TAG_PASSWORD_CHANGED: TlvTag = TlvTag(0x0B00031C);
pub const TAG_ENABLED: TlvTag = TlvTag(0x0B000316);
pub const TAG_NETWORK_FLAGS: TlvTag = TlvTag(0x010003A3);
pub const TAG_MEMBER_FLAGS: TlvTag = TlvTag(0x010003A4);
pub const TAG_NETWORK_SETTINGS: TlvTag = TlvTag(0x00001329);
pub const TAG_BLOCKED_CHANGE: TlvTag = TlvTag(0x00001355);
pub const TAG_VERIFIER: TlvTag = TlvTag(0x0A000307);
pub const TAG_CANDIDATES: TlvTag = TlvTag(0x01000317);
pub const TAG_IP_ENDPOINT: TlvTag = TlvTag(0x01000318);
pub const TAG_ENDPOINT_PORT: TlvTag = TlvTag(0x01000319);
pub const TAG_RELAY_HOST: TlvTag = TlvTag(0x030001CB);
pub const TAG_RELAY_PORT: TlvTag = TlvTag(0x010001CC);
pub const TAG_TICKET: TlvTag = TlvTag(0x090001CA);
pub const TAG_NONCE: TlvTag = TlvTag(0x0100020A);
pub const TAG_MESSAGE: TlvTag = TlvTag(0x0100031e);
pub const TAG_REDIRECT: TlvTag = TlvTag(0x00001238);
pub const TAG_SERVER_ADDRESS: TlvTag = TlvTag(0x00001234);
pub const TAG_SERVER_TEXT: TlvTag = TlvTag(0x030001C9);
pub const TAG_SECRET: TlvTag = TlvTag(0x0A0001CD);
pub const TAG_CID: TlvTag = TlvTag(0x020001C1);
pub const TAG_UES_HOSTS: TlvTag = TlvTag(0x00001340);
pub const TAG_CONNECTION_OFFER: TlvTag = TlvTag(0x00001235);
pub const TAG_RELAY_OFFER: TlvTag = TlvTag(0x0000123F);
pub const RELAY_TICKET_LEN: usize = 256;
pub const TAG_RELAY_KIND: TlvTag = TlvTag(0x010001DF);
pub const TAG_RELAY_PARAMETER: TlvTag = TlvTag(0x0100032B);
pub const TAG_IDENTITY_CONTAINER: TlvTag = TlvTag(0x00001233);
pub const TAG_VIP: TlvTag = TlvTag(0x01000305);
pub const TAG_COMPANION: TlvTag = TlvTag(0x09000305);
pub const TAG_UES_HOST: TlvTag = TlvTag(0x0E00036C);

// Login tags (op 20, spec §6.2).
pub const TAG_LOGIN_PROFILE_A: TlvTag = TlvTag(0x010003E0);
pub const TAG_LOGIN_PROFILE_B: TlvTag = TlvTag(0x0100023B);
pub const TAG_LOGIN_PROFILE_C: TlvTag = TlvTag(0x0100025A);
pub const TAG_IDENTIFICATION: TlvTag = TlvTag(0x0000122F);
pub const TAG_NODE_NAME: TlvTag = TlvTag(0x03000304);
pub const TAG_PRESENCE: TlvTag = TlvTag(0x010003A0);
/// The older form of the presence. The official program reads it when the other is missing.
pub const TAG_ONLINE: TlvTag = TlvTag(0x0B00037E);
/// Grows with each message of changes. This client does not need it.
pub const TAG_CHANGE_NUMBER: TlvTag = TlvTag(0x010003A6);
pub const TAG_VERSION: TlvTag = TlvTag(0x00001286);
pub const TAG_COMPONENT: TlvTag = TlvTag(0x010001EC);
pub const TAG_CLIENT_VERSION_TEXT: TlvTag = TlvTag(0x030001ED);
pub const TAG_OS_PROFILE: TlvTag = TlvTag(0x00001331);
pub const TAG_LATENCY: TlvTag = TlvTag(0x01000343);
pub const TAG_TARGET_RID: TlvTag = TlvTag(0x0200030B);
pub const TAG_CONNECTION_OPTION: TlvTag = TlvTag(0x01000377);

// Candidate and mapped-endpoint tags used by ops 2, 3, 6, 7, 28 and 29. The candidate IP
// is UTF-16 text, like the login name (§2.4).
pub const TAG_TCP_LISTENERS: TlvTag = TlvTag(0x00001230);
pub const TAG_TCP_CANDIDATES: TlvTag = TlvTag(0x00001236);
pub const TAG_CANDIDATE: TlvTag = TlvTag(0x0000127D);
pub const TAG_CANDIDATE_IP: TlvTag = TlvTag(0x030001C2);
pub const TAG_CANDIDATE_PORT: TlvTag = TlvTag(0x010001C3);
pub const TAG_CANDIDATE_MARK: TlvTag = TlvTag(0x0B000360);
pub const TAG_UDP_CANDIDATES: TlvTag = TlvTag(0x0000127B);
pub const TAG_REMOTE_UDP_CANDIDATES: TlvTag = TlvTag(0x0000127C);
pub const TAG_MAPPED_ENDPOINT: TlvTag = TlvTag(0x00001231);
pub const TAG_REMOTE_ENDPOINT: TlvTag = TlvTag(0x00001237);
pub const TAG_MAPPED_IP: TlvTag = TlvTag(0x030001C4);
pub const TAG_MAPPED_PORT: TlvTag = TlvTag(0x010001C5);
pub const TAG_MAPPING_A: TlvTag = TlvTag(0x0B0001DC);
pub const TAG_MAPPING_B: TlvTag = TlvTag(0x0B0001DB);

/// Maximum number of candidates a broker message carries.
pub const MAX_CANDIDATES: usize = 32;

// The registration selector ranges from 1 to MAX_SELECTOR (spec 01 §10.1).
pub const MAX_SELECTOR: u64 = 1000;

// Fixed login values (§6.2).
pub const LOGIN_PROFILE_A_VALUE: u32 = 11;
pub const LOGIN_PROFILE_B_VALUE: u32 = 31;
pub const LOGIN_PROFILE_C_VALUE: u32 = 0;
pub const COMPONENT_VALUE: u32 = 8;
pub const CLIENT_VERSION_STRING: &str = "2.1.4951.1";
pub const CONNECTION_OPTION_VALUE: u32 = 0;

// OS profile (0x1331): ten tag/value fields, in the order the official installation sends them.
pub const OS_PROFILE_FIELDS: [(u32, u32); 10] = [
    (0x01000337, 10),     // OS major version
    (0x01000338, 0),      // OS minor version
    (0x01000339, 19045),  // build
    (0x0100033A, 0),      // service pack
    (0x0B00033B, 0),      // flag
    (0x0B00039F, 1),      // flag
    (0x010003C8, 0),      // ?
    (0x010003C9, 0x8664), // architecture (AMD64)
    (0x0B00033C, 1),      // flag (64 bits)
    (0x010003DC, 1),      // ?
];

pub fn build_login_payload(
    name: &str,
    purpose: u32,
    latency_ms: u32,
    target_rid: Option<u64>,
) -> Result<Vec<u8>, crate::protocol::tlv::TlvError> {
    let mut enc = TlvEncoder::new();
    enc.message(CLIENT_DIRECTION, ClientOp::Login as u32)?;
    enc.int32(TAG_LOGIN_PROFILE_A, LOGIN_PROFILE_A_VALUE)?;
    enc.open(TAG_IDENTIFICATION)?;
    enc.int32(TAG_LOGIN_PROFILE_B, LOGIN_PROFILE_B_VALUE)?;
    enc.int32(TAG_LOGIN_PROFILE_C, LOGIN_PROFILE_C_VALUE)?;
    enc.text(TAG_NODE_NAME, name)?;
    enc.close()?;
    enc.open(TAG_VERSION)?;
    enc.int32(TAG_COMPONENT, COMPONENT_VALUE)?;
    enc.text(TAG_CLIENT_VERSION_TEXT, CLIENT_VERSION_STRING)?;
    enc.close()?;
    match purpose {
        3 => {}
        4 => {
            enc.open(TAG_OS_PROFILE)?;
            for &(tag, value) in &OS_PROFILE_FIELDS {
                if tag >> 24 == 0x0B {
                    enc.flag(TlvTag(tag), value != 0)?;
                } else {
                    enc.int32(TlvTag(tag), value)?;
                }
            }
            enc.close()?;
            if latency_ms != 0 {
                enc.int32(TAG_LATENCY, latency_ms)?;
            }
        }
        5 => {
            if latency_ms != 0 {
                enc.int32(TAG_LATENCY, latency_ms)?;
            }
            if let Some(rid) = target_rid {
                enc.int64(TAG_TARGET_RID, rid)?;
            }
            enc.int32(TAG_CONNECTION_OPTION, CONNECTION_OPTION_VALUE)?;
        }
        _ => {}
    }
    Ok(enc.into_inner())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum ClientOp {
    TcpCandidates = 2,
    MappedEndpoint = 3,
    Heartbeat = 4,
    Login = 20,
    RelayRequest = 22,
    UdpCandidates = 28,
    JoinNetwork = 39,
    SearchNetworks = 43,
    ChatCommand = 48,
    ManageNetwork = 52,
}

impl From<u32> for ClientOp {
    fn from(v: u32) -> Self {
        match v {
            2 => ClientOp::TcpCandidates,
            3 => ClientOp::MappedEndpoint,
            4 => ClientOp::Heartbeat,
            20 => ClientOp::Login,
            22 => ClientOp::RelayRequest,
            28 => ClientOp::UdpCandidates,
            39 => ClientOp::JoinNetwork,
            43 => ClientOp::SearchNetworks,
            48 => ClientOp::ChatCommand,
            52 => ClientOp::ManageNetwork,
            _ => ClientOp::ManageNetwork,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum ServerOp {
    TcpCandidates = 6,
    MappedEndpoint = 7,
    Registered = 8,
    Ignore = 9,
    Message,
    NewConnection = 11,
    Redirect = 12,
    SessionClosed = 16,
    Heartbeat = 17,
    LoginComplete = 21,
    RelayOffer = 23,
    UdpCandidates = 29,
    NetworkResponse = 37,
    Networks = 38,
    JoinStep = 40,
    NetworksChanges = 41,
    JoinApproved = 42,
    Refusal = 44,
    PublicNetworks = 45,
    ChatReply = 47,
    ChatEvents = 48,
}

impl From<u32> for ServerOp {
    fn from(v: u32) -> Self {
        match v {
            6 => ServerOp::TcpCandidates,
            7 => ServerOp::MappedEndpoint,
            8 => ServerOp::Registered,
            9 => ServerOp::Ignore,
            11 => ServerOp::NewConnection,
            12 => ServerOp::Redirect,
            16 => ServerOp::SessionClosed,
            17 => ServerOp::Heartbeat,
            21 => ServerOp::LoginComplete,
            23 => ServerOp::RelayOffer,
            29 => ServerOp::UdpCandidates,
            37 => ServerOp::NetworkResponse,
            38 => ServerOp::Networks,
            40 => ServerOp::JoinStep,
            41 => ServerOp::NetworksChanges,
            42 => ServerOp::JoinApproved,
            44 => ServerOp::Refusal,
            45 => ServerOp::PublicNetworks,
            47 => ServerOp::ChatReply,
            48 => ServerOp::ChatEvents,
            _ => ServerOp::Ignore,
        }
    }
}

pub fn hash_network_password(password: &str) -> [u8; 20] {
    openssl::sha::sha1(password.as_bytes())
}

#[derive(Debug, Error)]
pub enum ControlProtocolError {
    #[error("required tag missing: 0x{0:08x}")]
    MissingRequiredTag(u32),
    #[error("invalid TLV type for tag 0x{tag:08x}: expected {expected}")]
    InvalidTagType { tag: u32, expected: &'static str },
    #[error("invalid size for an IPv4 address: expected 4 bytes, found {0}")]
    InvalidIpv4Length(usize),
    #[error("invalid UTF-8 in the network name: {0}")]
    Utf8Error(#[from] std::string::FromUtf8Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum PeerStatus {
    Offline = 1,
    Online = 2,
    Connecting = 3,
    Unknown(u32),
}

impl From<u32> for PeerStatus {
    fn from(val: u32) -> Self {
        match val {
            1 => Self::Offline,
            2 => Self::Online,
            3 => Self::Connecting,
            other => Self::Unknown(other),
        }
    }
}

impl From<PeerStatus> for u32 {
    fn from(status: PeerStatus) -> Self {
        match status {
            PeerStatus::Offline => 1,
            PeerStatus::Online => 2,
            PeerStatus::Connecting => 3,
            PeerStatus::Unknown(v) => v,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum NetworkActionCode {
    Create = 1,
    Join = 2,
    Leave = 3,
    Kick = 4,
    ApproveMember = 5,
    UpdateNetwork = 6,
    Delete = 7,
    PromoteAdmin = 8,
    DemoteAdmin = 9,
    RenameDevice = 10,
    SwitchNetwork = 11,
    Unknown(u32),
}

impl From<u32> for NetworkActionCode {
    fn from(val: u32) -> Self {
        match val {
            1 => Self::Create,
            2 => Self::Join,
            3 => Self::Leave,
            4 => Self::Kick,
            5 => Self::ApproveMember,
            6 => Self::UpdateNetwork,
            7 => Self::Delete,
            8 => Self::PromoteAdmin,
            9 => Self::DemoteAdmin,
            10 => Self::RenameDevice,
            11 => Self::SwitchNetwork,
            other => Self::Unknown(other),
        }
    }
}

impl From<NetworkActionCode> for u32 {
    fn from(action: NetworkActionCode) -> Self {
        match action {
            NetworkActionCode::Create => 1,
            NetworkActionCode::Join => 2,
            NetworkActionCode::Leave => 3,
            NetworkActionCode::Kick => 4,
            NetworkActionCode::ApproveMember => 5,
            NetworkActionCode::UpdateNetwork => 6,
            NetworkActionCode::Delete => 7,
            NetworkActionCode::PromoteAdmin => 8,
            NetworkActionCode::DemoteAdmin => 9,
            NetworkActionCode::RenameDevice => 10,
            NetworkActionCode::SwitchNetwork => 11,
            NetworkActionCode::Unknown(v) => v,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum NetworkRole {
    Pending = 0,
    Member = 1,
    Admin = 2,
    Unknown(u32),
}

impl From<u32> for NetworkRole {
    fn from(val: u32) -> Self {
        match val {
            0 => Self::Pending,
            1 => Self::Member,
            2 => Self::Admin,
            other => Self::Unknown(other),
        }
    }
}

impl From<NetworkRole> for u32 {
    fn from(role: NetworkRole) -> Self {
        match role {
            NetworkRole::Pending => 0,
            NetworkRole::Member => 1,
            NetworkRole::Admin => 2,
            NetworkRole::Unknown(v) => v,
        }
    }
}

/// The codes 7 to 25 were seen with the official service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum ErrorCode {
    Generic = 1,
    NotFound = 2,
    NotMember = 3,
    Forbidden = 5,
    /// Also the answer for a network that does not exist: the service does not tell them apart.
    PasswordNeeded = 7,
    NoSuchPublicNetwork = 9,
    NetworkClosed = 15,
    NameTaken = 16,
    LastAdmin = 19,
    AccessDenied = 20,
    NoSuchMember = 25,
    Unknown(u32),
}

impl From<u32> for ErrorCode {
    fn from(val: u32) -> Self {
        match val {
            1 => Self::Generic,
            2 => Self::NotFound,
            3 => Self::NotMember,
            5 => Self::Forbidden,
            7 => Self::PasswordNeeded,
            9 => Self::NoSuchPublicNetwork,
            15 => Self::NetworkClosed,
            16 => Self::NameTaken,
            19 => Self::LastAdmin,
            20 => Self::AccessDenied,
            25 => Self::NoSuchMember,
            other => Self::Unknown(other),
        }
    }
}

impl std::fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::PasswordNeeded => {
                "this network does not exist, or it cannot be joined without the password"
            }
            Self::NoSuchPublicNetwork => "there is no public network with this name",
            Self::NetworkClosed => "the network is closed to new members",
            Self::NameTaken => "the name of the network is already in use",
            Self::LastAdmin => "this device is the last administrator of the network",
            Self::AccessDenied => "only an administrator of the network can do this",
            Self::NoSuchMember => "this device is not a member of the network",
            other => return write!(f, "error {other:?}"),
        })
    }
}

/// What the administrators of a network chose.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkOptions {
    /// A device can ask to join without the password, and an administrator approves it.
    pub ask_to_join: bool,
    pub closed: bool,
    /// One of the gaming networks of the official service, which anybody can join.
    pub public: bool,
}

/// How one device is in one network.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberFlags {
    pub muted: bool,
    /// The device turned this network off for itself and stays a member.
    pub off: bool,
}

/// The flags of a network record: the options, and how this device is in it. Bit 5 is there only in
/// the answers to a creation and a join, and its meaning is not known.
fn network_flags(bits: u32) -> (NetworkOptions, MemberFlags) {
    (
        NetworkOptions {
            ask_to_join: bits & 1 != 0,
            closed: bits & 2 != 0,
            public: bits & 4 != 0,
        },
        MemberFlags {
            muted: bits & 8 != 0,
            off: bits & 0x10 != 0,
        },
    )
}

fn raw_network_flags(fields: &[(u32, Vec<u8>)]) -> (NetworkOptions, MemberFlags) {
    if let Some(bits) = raw_find(fields, TAG_NETWORK_FLAGS.0).and_then(raw_u32_val) {
        return network_flags(bits);
    }
    let flag =
        |tag: TlvTag| raw_find(fields, tag.0).is_some_and(|value| value.iter().any(|b| *b != 0));
    let options = NetworkOptions {
        ask_to_join: flag(TAG_ASK_TO_JOIN),
        closed: flag(TAG_CLOSED),
        public: flag(TAG_PUBLIC),
    };
    (options, MemberFlags::default())
}

/// The official service leaves the field out when no flag is set, also when it was set before.
fn raw_member_flags(fields: &[(u32, Vec<u8>)]) -> MemberFlags {
    let bits = raw_find(fields, TAG_MEMBER_FLAGS.0)
        .and_then(raw_u32_val)
        .unwrap_or(0);
    MemberFlags {
        muted: bits & 1 != 0,
        off: bits & 2 != 0,
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub nid: [u8; 16],
    pub name: String,
    pub role: Option<NetworkRole>,
    pub options: NetworkOptions,
    pub flags: MemberFlags,
}

impl Network {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let nid_bytes = msg
            .get_buffer(TAG_NID)
            .ok_or_else(|| anyhow::anyhow!("network without tag nid 0x0D000309"))?;
        if nid_bytes.len() != 16 {
            return Err(anyhow::anyhow!(
                "network nid with {} bytes (expected 16)",
                nid_bytes.len()
            ));
        }
        let mut nid = [0u8; 16];
        nid.copy_from_slice(nid_bytes);

        let name_wire = msg
            .get_buffer(TAG_NETWORK_DISPLAY_NAME)
            .ok_or_else(|| anyhow::anyhow!("network without tag network name 0x03000306"))?;
        let name = network_name_from_wire(name_wire)?;

        let role = msg.get_u32(TAG_ROLE).map(NetworkRole::from);
        let (options, flags) = network_flags(msg.get_u32(TAG_NETWORK_FLAGS).unwrap_or(0));

        Ok(Self {
            nid,
            name,
            role,
            options,
            flags,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkResponseOutcome {
    Refused(ErrorCode),
    Created(Network),
    Completed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkResponse {
    pub action: NetworkActionCode,
    pub id: u64,
    pub context: Option<u32>,
    pub error_code: Option<ErrorCode>,
    pub nid: Option<[u8; 16]>,
    pub rid: Option<u64>,
    pub network: Option<Network>,
    pub snapshot: Option<Networks>,
}

impl NetworkResponse {
    pub fn reconciliation_confirmation(&self) -> Option<Self> {
        if self.snapshot.is_some() {
            return Some(self.clone());
        }
        let network = self.network.clone()?;
        Some(Self {
            snapshot: Some(Networks {
                vip: None,
                companion: None,
                networks_list: vec![network],
                peers: Vec::new(),
                memberships: Vec::new(),
            }),
            ..self.clone()
        })
    }

    pub fn network_for_join(&self, name: &str) -> Option<Network> {
        self.network
            .iter()
            .chain(
                self.snapshot
                    .iter()
                    .flat_map(|snapshot| snapshot.networks_list.iter()),
            )
            .find(|network| network.name == name)
            .cloned()
    }

    pub fn empty() -> Self {
        Self {
            action: NetworkActionCode::Join,
            id: 0,
            context: None,
            error_code: None,
            nid: None,
            rid: None,
            network: None,
            snapshot: None,
        }
    }

    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        if msg.get(TAG_NETWORK_RESPONSE_CONTAINER).is_none() {
            return Err(anyhow::anyhow!(
                "op 37 without the container 0x0000131A of the network answer"
            ));
        }
        let container = extract_container(msg, TAG_NETWORK_RESPONSE_CONTAINER)?;

        let action = container
            .get_u32(TAG_NETWORK_ACTION)
            .ok_or_else(|| anyhow::anyhow!("answer 37 without tag action 0x0100030C"))?;
        let id = container
            .get_u64(TAG_REQUEST_ID)
            .ok_or_else(|| anyhow::anyhow!("answer 37 without tag request id 0x02000340"))?;
        if id == 0 {
            return Err(anyhow::anyhow!("answer 37 with request id zero"));
        }

        let context = container
            .get_u32(TAG_CONTEXT)
            .map(|c| {
                if c == 0 {
                    Err(anyhow::anyhow!("answer 37 with context zero"))
                } else {
                    Ok(c)
                }
            })
            .transpose()?;

        let error_code = container.get_u32(TAG_REASON).map(ErrorCode::from);

        // An approval repeats the member record, and new settings repeat the settings.
        let nested = extract_container(&container, TAG_MEMBERSHIP)
            .or_else(|_| extract_container(&container, TAG_NETWORK_SETTINGS))
            .ok();
        let subject = nested.as_ref().unwrap_or(&container);
        let nid = subject
            .get_buffer(TAG_NID)
            .map(|b| {
                if b.len() != 16 {
                    return Err(anyhow::anyhow!(
                        "answer 37 with a nid of {} bytes (expected 16)",
                        b.len()
                    ));
                }
                let mut nid = [0u8; 16];
                nid.copy_from_slice(b);
                if nid.iter().all(|&x| x == 0) {
                    return Err(anyhow::anyhow!("answer 37 with nid zero"));
                }
                Ok(nid)
            })
            .transpose()?;

        let rid = subject
            .get_u64(TAG_RID)
            .map(|r| if r == 0 { None } else { Some(r) })
            .unwrap_or(None);

        let network = extract_container(&container, TAG_NETWORK_CONTAINER)
            .ok()
            .and_then(|m| Network::from_tlv(&m).ok());

        let snapshot = if container.get(TAG_SNAPSHOT_CONTAINER).is_some() {
            Some(Networks::from_tlv(&container)?)
        } else {
            None
        };

        Ok(Self {
            action: NetworkActionCode::from(action),
            id,
            context,
            error_code,
            nid,
            rid,
            network,
            snapshot,
        })
    }

    pub fn check_creation(&self, request: &ManageNetworkRequest) -> Option<NetworkResponseOutcome> {
        if self.id != request.request_id {
            return None;
        }
        if self.action != NetworkActionCode::Create {
            return None;
        }
        match (self.context, request.context) {
            (Some(ctx), request_ctx) if ctx == request_ctx => {}
            _ => return None,
        }
        if let Some(error_code) = self.error_code {
            return Some(NetworkResponseOutcome::Refused(error_code));
        }
        let network = self.network.as_ref()?;
        if network.name != request.name || network.role.is_none() {
            return None;
        }
        Some(NetworkResponseOutcome::Created(network.clone()))
    }

    pub fn check_management(
        &self,
        request: &ManageNetworkRequest,
    ) -> Option<NetworkResponseOutcome> {
        if self.id != request.request_id {
            return None;
        }
        if self.action != request.action {
            return None;
        }
        match (self.context, request.context) {
            (Some(ctx), request_ctx) if ctx == request_ctx => {}
            _ => return None,
        }
        if let Some(error_code) = self.error_code {
            return Some(NetworkResponseOutcome::Refused(error_code));
        }
        if request.action == NetworkActionCode::RenameDevice {
            return Some(NetworkResponseOutcome::Completed);
        }
        let nid = self.nid?;
        if nid != request.nid {
            return None;
        }
        if let Some(target) = request.rid {
            match self.rid {
                Some(rid) if rid == target => {}
                _ => return None,
            }
        }
        Some(NetworkResponseOutcome::Completed)
    }
}

fn extract_container(msg: &TlvMessage, tag: TlvTag) -> Result<TlvMessage> {
    let raw = msg
        .get_buffer(tag)
        .ok_or_else(|| anyhow::anyhow!("container 0x{:08x} missing", tag.0))?;
    TlvMessage::parse(raw).map_err(|e| anyhow::anyhow!("container 0x{:08x} invalid: {}", tag.0, e))
}

pub struct NetworkSettings {
    pub ask_to_join: bool,
    pub closed: bool,
    /// Only for a new password. It allows guesses of the password.
    pub verifier: Option<Vec<u8>>,
}

/// Most actions are about the network `nid`. The name of this device belongs to no network:
/// `RenameDevice` sends `name` and no `nid`.
pub struct ManageNetworkRequest {
    pub action: NetworkActionCode,
    pub request_id: u64,
    pub context: u32,
    pub nid: [u8; 16],
    pub name: String,
    pub rid: Option<u64>,
    pub enable: Option<bool>,
    pub settings: Option<NetworkSettings>,
}

impl ManageNetworkRequest {
    pub fn encode_management(&self) -> Result<Vec<u8>> {
        let rename = self.action == NetworkActionCode::RenameDevice;
        anyhow::ensure!(
            self.request_id != 0 && self.context != 0 && (rename || self.nid != [0; 16]),
            "invalid identity or correlation of the management request"
        );
        let mut enc = crate::protocol::tlv::TlvEncoder::new();
        enc.message(CLIENT_DIRECTION, 52)?;
        enc.open(TAG_MANAGE_CONTAINER)?;
        enc.int32(TAG_NETWORK_ACTION, self.action.into())?;
        enc.int64(TAG_REQUEST_ID, self.request_id)?;
        enc.int32(TAG_CONTEXT, self.context)?;
        if let Some(settings) = &self.settings {
            enc.open(TAG_NETWORK_SETTINGS)?;
            enc.guid(TAG_NID, &self.nid)?;
            enc.flag(TAG_ASK_TO_JOIN, settings.ask_to_join)?;
            enc.flag(TAG_CLOSED, settings.closed)?;
            enc.flag(TAG_PASSWORD_CHANGED, settings.verifier.is_some())?;
            if let Some(verifier) = &settings.verifier {
                enc.blob(TAG_VERIFIER, verifier)?;
            }
            enc.close()?;
        } else if rename {
            enc.text(TAG_NODE_NAME, &self.name)?;
        } else {
            enc.guid(TAG_NID, &self.nid)?;
        }
        if let Some(rid) = self.rid {
            enc.int64(TAG_RID, rid)?;
        }
        if let Some(enable) = self.enable {
            enc.flag(TAG_ENABLED, enable)?;
        }
        enc.close()?;
        Ok(enc.into_inner())
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ControlMessage {
    Login {
        client_version: u32,
        machine_id: u32,
        session_token: u32,
    },
    LoginResponse {
        session_token: u32,
        virtual_ip: Ipv4Addr,
        node_id: u64,
    },
    JoinNetwork {
        network_name: String,
        password_hash: Vec<u8>,
    },
    LeaveNetwork {
        network_id: u64,
    },
    NetworkInfo {
        network_id: u64,
        name: String,
        member_count: u32,
    },
    PeerInfo {
        node_id: u64,
        virtual_ip: Ipv4Addr,
        status: PeerStatus,
        last_seen_ms: u64,
    },
    Keepalive {
        session_token: u32,
        timestamp_ms: u64,
    },
    ManageNetwork {
        action: NetworkActionCode,
        request_id: u64,
        context: u32,
        nid: [u8; 16],
        role: NetworkRole,
        rid: Option<u64>,
    },
    ManageNetworkResponse {
        action: NetworkActionCode,
        request_id: u64,
        context: u32,
        nid: [u8; 16],
        role: NetworkRole,
        rid: Option<u64>,
        success: bool,
    },
}

/// Only the kind: a join holds the hash of the password.
impl std::fmt::Debug for ControlMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ControlMessage({:?})", std::mem::discriminant(self))
    }
}

impl ControlMessage {
    pub fn to_tlv(&self) -> TlvMessage {
        let mut msg = TlvMessage::new();
        match self {
            Self::Login {
                client_version,
                machine_id,
                session_token,
            } => {
                msg.add_u32(TAG_CLIENT_VERSION, *client_version);
                msg.add_u32(TAG_MACHINE_ID, *machine_id);
                msg.add_u32(TAG_SESSION_TOKEN, *session_token);
            }
            Self::LoginResponse {
                session_token,
                virtual_ip,
                node_id,
            } => {
                msg.add_u32(TAG_SESSION_TOKEN, *session_token);
                msg.add_u32(TAG_VIRTUAL_IPV4, virtual_ip.to_bits());
                msg.add_u64(TAG_NODE_ID, *node_id);
            }
            Self::JoinNetwork {
                network_name,
                password_hash,
            } => {
                msg.add_buffer(TAG_NETWORK_NAME, network_name.as_bytes().to_vec());
                msg.add_buffer(TAG_PASSWORD_HASH, password_hash.clone());
            }
            Self::LeaveNetwork { network_id } => {
                msg.add_u64(TAG_NETWORK_ID, *network_id);
            }
            Self::NetworkInfo {
                network_id,
                name,
                member_count,
            } => {
                msg.add_u64(TAG_NETWORK_ID, *network_id);
                msg.add_buffer(TAG_NETWORK_NAME, name.as_bytes().to_vec());
                msg.add_u32(TAG_MEMBER_COUNT, *member_count);
            }
            Self::PeerInfo {
                node_id,
                virtual_ip,
                status,
                last_seen_ms,
            } => {
                msg.add_u64(TAG_NODE_ID, *node_id);
                msg.add_u32(TAG_VIRTUAL_IPV4, virtual_ip.to_bits());
                msg.add_u32(TAG_PEER_STATUS, (*status).into());
                msg.add_u64(TAG_TIMESTAMP, *last_seen_ms);
            }
            Self::Keepalive {
                session_token,
                timestamp_ms,
            } => {
                msg.add_u32(TAG_SESSION_TOKEN, *session_token);
                msg.add_u64(TAG_TIMESTAMP, *timestamp_ms);
            }
            Self::ManageNetwork {
                action,
                request_id,
                context,
                nid,
                role,
                rid,
            } => {
                msg.add_u32(TAG_MANAGE_NETWORK, 52);
                msg.add_u32(TAG_NETWORK_ACTION, (*action).into());
                msg.add_u64(TAG_REQUEST_ID, *request_id);
                msg.add_u32(TAG_CONTEXT, *context);
                msg.add(TlvRecord::new_raw(TAG_NID, nid.to_vec()));
                msg.add_u32(TAG_ROLE, (*role).into());
                if let Some(rid) = rid {
                    msg.add_u64(TAG_RID, *rid);
                }
            }
            Self::ManageNetworkResponse {
                action,
                request_id,
                context,
                nid,
                role,
                rid,
                success,
            } => {
                msg.add_u32(TAG_NETWORK_RESPONSE, 37);
                msg.add_u32(TAG_NETWORK_ACTION, (*action).into());
                msg.add_u64(TAG_REQUEST_ID, *request_id);
                msg.add_u32(TAG_CONTEXT, *context);
                msg.add(TlvRecord::new_raw(TAG_NID, nid.to_vec()));
                msg.add_u32(TAG_ROLE, (*role).into());
                if let Some(rid) = rid {
                    msg.add_u64(TAG_RID, *rid);
                }
                msg.add_u32(TlvTag(0x01000312), if *success { 1 } else { 0 });
            }
        }
        msg
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.to_tlv().to_bytes()
    }

    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        if let (Some(token), Some(ts)) =
            (msg.get_u32(TAG_SESSION_TOKEN), msg.get_u64(TAG_TIMESTAMP))
        {
            if msg.records.len() == 2 {
                return Ok(Self::Keepalive {
                    session_token: token,
                    timestamp_ms: ts,
                });
            }
        }

        if let (Some(ver), Some(mach), Some(token)) = (
            msg.get_u32(TAG_CLIENT_VERSION),
            msg.get_u32(TAG_MACHINE_ID),
            msg.get_u32(TAG_SESSION_TOKEN),
        ) {
            return Ok(Self::Login {
                client_version: ver,
                machine_id: mach,
                session_token: token,
            });
        }

        if let (Some(token), Some(ip_bits), Some(node_id)) = (
            msg.get_u32(TAG_SESSION_TOKEN),
            msg.get_u32(TAG_VIRTUAL_IPV4),
            msg.get_u64(TAG_NODE_ID),
        ) {
            return Ok(Self::LoginResponse {
                session_token: token,
                virtual_ip: Ipv4Addr::from_bits(ip_bits),
                node_id,
            });
        }

        if let (Some(node_id), Some(ip_bits), Some(st), Some(ts)) = (
            msg.get_u64(TAG_NODE_ID),
            msg.get_u32(TAG_VIRTUAL_IPV4),
            msg.get_u32(TAG_PEER_STATUS),
            msg.get_u64(TAG_TIMESTAMP),
        ) {
            return Ok(Self::PeerInfo {
                node_id,
                virtual_ip: Ipv4Addr::from_bits(ip_bits),
                status: PeerStatus::from(st),
                last_seen_ms: ts,
            });
        }

        if let (Some(name_bytes), Some(pwd)) = (
            msg.get_buffer(TAG_NETWORK_NAME),
            msg.get_buffer(TAG_PASSWORD_HASH),
        ) {
            let network_name = String::from_utf8(name_bytes.to_vec())?;
            return Ok(Self::JoinNetwork {
                network_name,
                password_hash: pwd.to_vec(),
            });
        }

        if let Some(net_id) = msg.get_u64(TAG_NETWORK_ID) {
            if msg.records.len() == 1 {
                return Ok(Self::LeaveNetwork { network_id: net_id });
            }
        }

        if let (Some(net_id), Some(name_bytes)) = (
            msg.get_u64(TAG_NETWORK_ID),
            msg.get_buffer(TAG_NETWORK_NAME),
        ) {
            let members = msg
                .get_u32(TAG_MEMBER_COUNT)
                .or_else(|| msg.get_u32(TAG_PEER_STATUS))
                .unwrap_or(0);
            let name = String::from_utf8(name_bytes.to_vec())?;
            return Ok(Self::NetworkInfo {
                network_id: net_id,
                name,
                member_count: members,
            });
        }

        if let (Some(action), Some(req_id), Some(context), Some(nid_bytes), Some(role)) = (
            msg.get_u32(TAG_NETWORK_ACTION),
            msg.get_u64(TAG_REQUEST_ID),
            msg.get_u32(TAG_CONTEXT),
            msg.get_buffer(TAG_NID),
            msg.get_u32(TAG_ROLE),
        ) {
            if req_id == 0 {
                return Err(anyhow::anyhow!("request id must not be zero"));
            }
            if context == 0 {
                return Err(anyhow::anyhow!("the context must not be zero"));
            }
            if nid_bytes.iter().all(|&b| b == 0) {
                return Err(anyhow::anyhow!("nid must not be zero"));
            }
            if let Some(rid) = msg.get_u64(TAG_RID) {
                if rid == 0 {
                    return Err(anyhow::anyhow!("rid must not be zero when it is present"));
                }
            }
            let mut nid = [0u8; 16];
            nid.copy_from_slice(nid_bytes);
            let rid = msg.get_u64(TAG_RID);
            let action = NetworkActionCode::from(action);
            let role = NetworkRole::from(role);
            if msg.get_u32(TAG_NETWORK_RESPONSE).is_some() {
                let success = msg.get_u32(TlvTag(0x01000312)).unwrap_or(0) != 0;
                return Ok(Self::ManageNetworkResponse {
                    action,
                    request_id: req_id,
                    context,
                    nid,
                    role,
                    rid,
                    success,
                });
            }
            return Ok(Self::ManageNetwork {
                action,
                request_id: req_id,
                context,
                nid,
                role,
                rid,
            });
        }

        Err(anyhow::anyhow!(
            "The TLV message does not match any known control pattern"
        ))
    }

    pub fn parse(payload: &[u8]) -> Result<Self> {
        let tlv = TlvMessage::parse(payload)?;
        Self::from_tlv(&tlv)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicNetwork {
    pub name: String,
    pub member_total: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicNetworks {
    pub id: u64,
    pub cursor: u64,
    pub networks_list: Vec<PublicNetwork>,
}

/// More than the official service ever sent in one answer.
pub const MAX_PUBLIC_NETWORKS: usize = 1000;

impl PublicNetworks {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let message = raw_records(bytes)?;
        let result = raw_find(&message, TAG_RESULT.0)
            .ok_or_else(|| anyhow::anyhow!("public networks without tag result 0x00001334"))?;
        let result = raw_records(result)?;
        let number = |tag: TlvTag| raw_find(&result, tag.0).and_then(raw_u64_val);
        let id = number(TAG_REQUEST_ID)
            .ok_or_else(|| anyhow::anyhow!("public networks without tag request id 0x02000340"))?;
        let networks_list = result
            .iter()
            .filter(|(tag, _)| *tag == TAG_PUBLIC_NETWORK.0)
            .take(MAX_PUBLIC_NETWORKS)
            .filter_map(|(_, bytes)| {
                let fields = raw_records(bytes).ok()?;
                let name = raw_find(&fields, TAG_NETWORK_DISPLAY_NAME.0)?;
                Some(PublicNetwork {
                    name: network_name_from_wire(name).ok()?,
                    member_total: raw_find(&fields, TAG_NETWORK_MEMBER_COUNT.0)
                        .and_then(raw_u32_val)?,
                })
            })
            .collect();
        Ok(Self {
            id,
            cursor: number(TAG_CURSOR).unwrap_or(0),
            networks_list,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicSearch {
    pub id: u64,
    pub cursor: u64,
    pub text_value: String,
}

impl PublicSearch {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = TlvEncoder::new();
        out.message(CLIENT_DIRECTION, ClientOp::SearchNetworks as u32)?;
        out.open(TAG_QUERY)?;
        out.int64(TAG_REQUEST_ID, self.id)?;
        out.int64(TAG_CURSOR, self.cursor)?;
        out.text(TAG_NETWORK_DISPLAY_NAME, &self.text_value)?;
        out.close()?;
        Ok(out.into_inner())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NetworkChange {
    MemberUpsert(MemberUpsert),
    NetworkUpsert(NetworkUpsert),
    RoleEvent(RoleEvent),
    MemberRemoved(MemberRemoved),
    NetworkDeleted([u8; 16]),
    Presence {
        rid: u64,
        presence: u32,
    },
    MemberRenamed {
        rid: u64,
        name: String,
    },
    /// This device blocked the messages of that one, or stopped it.
    Blocked {
        rid: u64,
        blocked: bool,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberUpsert {
    pub nid: [u8; 16],
    pub rid: u64,
    pub role: Option<NetworkRole>,
    pub flags: MemberFlags,
    pub peer: Option<PeerInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkUpsert {
    pub nid: [u8; 16],
    pub name: String,
    pub role: Option<NetworkRole>,
    pub options: NetworkOptions,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleEvent {
    pub target: u64,
    pub author: Option<u64>,
    pub nid: [u8; 16],
    pub role: Option<NetworkRole>,
    pub flags: MemberFlags,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberRemoved {
    pub target: u64,
    pub author: Option<u64>,
    pub nid: [u8; 16],
}

/// The presence is a set of bits. Only these two are known.
pub const PRESENCE_ONLINE: u32 = 1;
pub const PRESENCE_BLOCKED: u32 = 2;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    pub rid: u64,
    pub name: String,
    pub vip: Option<[u8; 4]>,
    pub server: Option<[u8; 4]>,
    pub presence: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworksChanges {
    pub changes: Vec<NetworkChange>,
    pub dropped: u32,
    pub first_error: Option<u32>,
}

impl NetworksChanges {
    pub fn has_network(&self, name: &str) -> bool {
        self.changes.iter().any(|m| match m {
            NetworkChange::NetworkUpsert(r) => r.name == name,
            _ => false,
        })
    }

    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let changes_bytes = msg
            .get_buffer(TAG_CHANGES)
            .ok_or_else(|| anyhow::anyhow!("changes without tag 0x0000131F"))?;
        let changes_records = raw_records(changes_bytes)?;
        let mut changes = Vec::new();
        let mut dropped: u32 = 0;
        let mut first_error: Option<u32> = None;
        for (tag, bytes) in changes_records {
            // An unreadable addition grants nothing, so it is skipped. An unreadable removal
            // must fail the message: skipping it would keep a revoked member authorized.
            let addition = if tag == TAG_MEMBER_UPSERT.0 {
                Some(
                    raw_records(&bytes)
                        .and_then(|fields| parse_member_upsert_raw(&fields))
                        .map(NetworkChange::MemberUpsert),
                )
            } else if tag == TAG_NETWORK_UPSERT.0 || tag == TAG_NETWORK_SETTINGS.0 {
                Some(
                    raw_records(&bytes)
                        .and_then(|fields| parse_network_upsert_raw(&fields))
                        .map(NetworkChange::NetworkUpsert),
                )
            } else if tag == TAG_MEMBERSHIP.0 {
                Some(
                    raw_records(&bytes)
                        .and_then(|fields| parse_role_event_raw(&fields))
                        .map(NetworkChange::RoleEvent),
                )
            } else if tag == TAG_PRESENCE_CHANGE.0 {
                Some(raw_records(&bytes).and_then(|fields| parse_presence_raw(&fields)))
            } else if tag == TAG_MEMBER_RENAMED.0 {
                Some(raw_records(&bytes).and_then(|fields| parse_member_renamed_raw(&fields)))
            } else if tag == TAG_BLOCKED_CHANGE.0 {
                Some(
                    raw_records(&bytes).and_then(|fields| match parse_presence_raw(&fields)? {
                        NetworkChange::Presence { rid, presence } => Ok(NetworkChange::Blocked {
                            rid,
                            blocked: presence & PRESENCE_BLOCKED != 0,
                        }),
                        other => Ok(other),
                    }),
                )
            } else {
                None
            };
            if let Some(parsed) = addition {
                match parsed {
                    Ok(change) => changes.push(change),
                    Err(_) => {
                        dropped = dropped.saturating_add(1);
                        first_error.get_or_insert(tag);
                    }
                }
            } else if tag == TAG_MEMBER_REMOVED.0 {
                changes.push(NetworkChange::MemberRemoved(parse_member_removed_raw(
                    &raw_records(&bytes)?,
                )?));
            } else if tag == TAG_NETWORK_DELETED.0 {
                let nid = match <[u8; 16]>::try_from(bytes.as_slice()) {
                    Ok(nid) => nid,
                    Err(_) => raw_find(&raw_records(&bytes)?, TAG_NID.0)
                        .and_then(|nid| nid.try_into().ok())
                        .ok_or_else(|| anyhow::anyhow!("deleted network without a valid nid"))?,
                };
                changes.push(NetworkChange::NetworkDeleted(nid));
            } else if tag != TAG_CHANGE_NUMBER.0 {
                dropped = dropped.saturating_add(1);
            }
        }
        Ok(Self {
            changes,
            dropped,
            first_error,
        })
    }
}

fn parse_presence_raw(fields: &[(u32, Vec<u8>)]) -> Result<NetworkChange> {
    let rid = raw_u64_val(
        raw_find(fields, TAG_RID.0)
            .ok_or_else(|| anyhow::anyhow!("presence without rid 0x020001E1"))?,
    )
    .ok_or_else(|| anyhow::anyhow!("presence with an invalid rid"))?;
    let presence = raw_u32_val(
        raw_find(fields, TAG_PRESENCE.0)
            .ok_or_else(|| anyhow::anyhow!("change without presence 0x010003A0"))?,
    )
    .ok_or_else(|| anyhow::anyhow!("invalid presence"))?;
    Ok(NetworkChange::Presence { rid, presence })
}

fn parse_member_renamed_raw(fields: &[(u32, Vec<u8>)]) -> Result<NetworkChange> {
    let rid = raw_find(fields, TAG_RID.0)
        .and_then(raw_u64_val)
        .ok_or_else(|| anyhow::anyhow!("new name without a valid rid 0x020001E1"))?;
    let name = raw_find(fields, TAG_NODE_NAME.0)
        .ok_or_else(|| anyhow::anyhow!("new name without name 0x03000304"))?;
    Ok(NetworkChange::MemberRenamed {
        rid,
        name: display_name_from_wire(name),
    })
}

fn parse_member_upsert_raw(fields: &[(u32, Vec<u8>)]) -> Result<MemberUpsert> {
    let nid_bytes = raw_find(fields, TAG_NID.0)
        .ok_or_else(|| anyhow::anyhow!("member update without nid 0x0D000309"))?;
    if nid_bytes.len() != 16 {
        return Err(anyhow::anyhow!(
            "member update nid with {} bytes (expected 16)",
            nid_bytes.len()
        ));
    }
    let mut nid = [0u8; 16];
    nid.copy_from_slice(nid_bytes);
    let rid = raw_u64_val(
        raw_find(fields, TAG_RID.0)
            .ok_or_else(|| anyhow::anyhow!("member update without rid 0x020001E1"))?,
    )
    .ok_or_else(|| anyhow::anyhow!("member update with an invalid rid"))?;
    let role = raw_find(fields, TAG_ROLE.0)
        .and_then(raw_u32_val)
        .map(NetworkRole::from);
    let peer = if raw_find(fields, TAG_VIP.0).is_some() {
        Some(PeerInfo::from_raw(fields)?)
    } else {
        None
    };
    Ok(MemberUpsert {
        nid,
        rid,
        role,
        flags: raw_member_flags(fields),
        peer,
    })
}

fn parse_network_upsert_raw(fields: &[(u32, Vec<u8>)]) -> Result<NetworkUpsert> {
    let nid_bytes = raw_find(fields, TAG_NID.0)
        .ok_or_else(|| anyhow::anyhow!("network update without nid 0x0D000309"))?;
    if nid_bytes.len() != 16 {
        return Err(anyhow::anyhow!(
            "network update nid with {} bytes (expected 16)",
            nid_bytes.len()
        ));
    }
    let mut nid = [0u8; 16];
    nid.copy_from_slice(nid_bytes);
    let name_on_wire = raw_find(fields, TAG_NETWORK_DISPLAY_NAME.0)
        .ok_or_else(|| anyhow::anyhow!("network update without network name 0x03000306"))?;
    let name = network_name_from_wire(name_on_wire)
        .unwrap_or_else(|_| display_name_from_wire(name_on_wire));
    let role = raw_find(fields, TAG_ROLE.0)
        .and_then(raw_u32_val)
        .map(NetworkRole::from);
    Ok(NetworkUpsert {
        nid,
        name,
        role,
        options: raw_network_flags(fields).0,
    })
}

fn parse_role_event_raw(fields: &[(u32, Vec<u8>)]) -> Result<RoleEvent> {
    let target = raw_u64_val(
        raw_find(fields, TAG_RID.0)
            .ok_or_else(|| anyhow::anyhow!("role event without target 0x020001E1"))?,
    )
    .ok_or_else(|| anyhow::anyhow!("role event with an invalid target"))?;
    let author = raw_find(fields, TAG_RID.0).and_then(raw_u64_val);
    let nid_bytes = raw_find(fields, TAG_NID.0)
        .ok_or_else(|| anyhow::anyhow!("role event without nid 0x0D000309"))?;
    if nid_bytes.len() != 16 {
        return Err(anyhow::anyhow!(
            "role event nid with {} bytes (expected 16)",
            nid_bytes.len()
        ));
    }
    let mut nid = [0u8; 16];
    nid.copy_from_slice(nid_bytes);
    let role = raw_find(fields, TAG_ROLE.0)
        .and_then(raw_u32_val)
        .map(NetworkRole::from);
    Ok(RoleEvent {
        target,
        author,
        nid,
        role,
        flags: raw_member_flags(fields),
    })
}

fn parse_member_removed_raw(fields: &[(u32, Vec<u8>)]) -> Result<MemberRemoved> {
    let target = raw_u64_val(
        raw_find(fields, TAG_RID.0)
            .ok_or_else(|| anyhow::anyhow!("removed member without target 0x020001E1"))?,
    )
    .ok_or_else(|| anyhow::anyhow!("removed member with an invalid target"))?;
    let author = raw_find(fields, TAG_RID.0).and_then(raw_u64_val);
    let nid_bytes = raw_find(fields, TAG_NID.0)
        .ok_or_else(|| anyhow::anyhow!("removed member without nid 0x0D000309"))?;
    if nid_bytes.len() != 16 {
        return Err(anyhow::anyhow!(
            "removed member nid with {} bytes (expected 16)",
            nid_bytes.len()
        ));
    }
    let mut nid = [0u8; 16];
    nid.copy_from_slice(nid_bytes);
    Ok(MemberRemoved {
        target,
        author,
        nid,
    })
}

impl PeerInfo {
    pub fn from_raw(fields: &[(u32, Vec<u8>)]) -> Result<Self> {
        let rid = raw_u64_val(
            raw_find(fields, TAG_RID.0)
                .ok_or_else(|| anyhow::anyhow!("peer without rid 0x020001E1"))?,
        )
        .ok_or_else(|| anyhow::anyhow!("peer with an invalid rid"))?;
        let name_on_wire = raw_find(fields, TAG_NODE_NAME.0)
            .ok_or_else(|| anyhow::anyhow!("peer without name 0x03000304"))?;
        let name = display_name_from_wire(name_on_wire);
        let vip = raw_find(fields, TAG_VIP.0)
            .and_then(raw_u32_val)
            .map(u32::to_be_bytes);
        let server =
            raw_find(fields, TAG_SERVER_TEXT.0).and_then(|wire| wire_text_to_ip4(wire).ok());
        let presence = raw_find(fields, TAG_PRESENCE.0)
            .and_then(raw_u32_val)
            .or_else(|| {
                let online = raw_find(fields, TAG_ONLINE.0).and_then(raw_u32_val)?;
                Some(if online == 0 { 0 } else { PRESENCE_ONLINE })
            });
        Ok(Self {
            rid,
            name,
            vip,
            server,
            presence,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct Counter {
    value: u64,
}

impl Counter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn next_id(&mut self) -> u64 {
        self.value = self.value.wrapping_add(1);
        self.value
    }
}

pub const MAX_NAME_UNITS: usize = 64;

/// Maximum size of a join request (op 39), spec 02 §7.9.1.
pub const MAX_JOIN_REQUEST_LEN: usize =
    12 + 8 + (8 + 2 * MAX_NAME_UNITS + 2) + 12 + (8 + 20) + 16 + 12;

/// The virtual network is `26.0.0.0/8`; its first and last addresses never belong to a node.
pub fn is_assignable_vip(vip: [u8; 4]) -> bool {
    vip[0] == 26 && vip != [26, 0, 0, 0] && vip != [26, 255, 255, 255]
}

/// Checks a network name typed by a user before it reaches the wire or the log.
pub fn is_valid_network_name(name: &str) -> bool {
    !name.trim().is_empty()
        && name.encode_utf16().count() <= MAX_NAME_UNITS
        && !name.chars().any(char::is_control)
}

pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME_UNITS * 3 {
        return Err(anyhow::anyhow!("invalid name"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinRequest {
    pub name: String,
    pub public: bool,
    /// Starts the proof of the password. Without it, the request waits for an administrator.
    pub hello: Option<Vec<u8>>,
    pub id: u64,
    pub sequence: u32,
}

impl JoinRequest {
    pub fn encode<'a>(&self, buf: &'a mut [u8]) -> Result<&'a [u8]> {
        let mut writer = TlvEncoder::new();
        writer.message(CLIENT_DIRECTION, ClientOp::JoinNetwork as u32)?;
        writer.open(TAG_JOIN_REQUEST)?;
        writer.text(TAG_NETWORK_DISPLAY_NAME, &self.name)?;
        writer.flag(TAG_PUBLIC, self.public)?;
        if let Some(h) = &self.hello {
            writer.blob(TAG_SH_BLOB, h)?;
        }
        writer.int64(TAG_REQUEST_ID, self.id)?;
        writer.int32(TAG_SEQUENCE, self.sequence)?;
        writer.close()?;
        let encoded = writer.into_inner();
        let len = encoded.len().min(buf.len());
        buf[..len].copy_from_slice(&encoded);
        Ok(&buf[..len])
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinContinuation {
    pub blob: Vec<u8>,
    pub sequence: u32,
}

impl std::fmt::Debug for JoinContinuation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinContinuation")
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}

impl JoinContinuation {
    pub fn encode<'a>(&self, buf: &'a mut [u8]) -> Result<&'a [u8]> {
        let mut writer = TlvEncoder::new();
        writer.message(CLIENT_DIRECTION, ClientOp::JoinNetwork as u32)?;
        writer.open(TAG_JOIN_REQUEST)?;
        writer.blob(TAG_SH_BLOB, &self.blob)?;
        writer.int32(TAG_SEQUENCE, self.sequence)?;
        writer.close()?;
        let encoded = writer.into_inner();
        let len = encoded.len().min(buf.len());
        buf[..len].copy_from_slice(&encoded);
        Ok(&buf[..len])
    }
}

/// The verifier allows guesses of the password, so there is no `Debug`.
pub struct NetworkCreation {
    pub id: u64,
    pub context: u32,
    pub name: String,
    pub verifier: Vec<u8>,
}

impl NetworkCreation {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut writer = TlvEncoder::new();
        writer.message(CLIENT_DIRECTION, ClientOp::ManageNetwork as u32)?;
        writer.open(TAG_MANAGE_CONTAINER)?;
        writer.int32(TAG_ACTION, u32::from(NetworkActionCode::Create))?;
        writer.int64(TAG_REQUEST_ID, self.id)?;
        writer.int32(TAG_CONTEXT, self.context)?;
        writer.open(TAG_DESCRIPTOR)?;
        writer.flag(TAG_ASK_TO_JOIN, false)?;
        writer.text(TAG_NETWORK_DISPLAY_NAME, &self.name)?;
        writer.blob(TAG_VERIFIER, &self.verifier)?;
        writer.close()?;
        writer.close()?;
        Ok(writer.into_inner())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinResponse {
    pub id: u64,
    pub context: u32,
    pub nid: [u8; 16],
    pub outcome: JoinOutcome,
}

impl JoinResponse {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let id = msg
            .get_u64(TAG_REQUEST_ID)
            .ok_or_else(|| anyhow::anyhow!("network answer without id"))?;
        let context = msg
            .get_u32(TAG_CONTEXT)
            .ok_or_else(|| anyhow::anyhow!("network answer without context"))?;
        let nid_bytes = msg
            .get_buffer(TAG_NID)
            .ok_or_else(|| anyhow::anyhow!("network answer without nid"))?;
        if nid_bytes.len() != 16 {
            return Err(anyhow::anyhow!("invalid nid"));
        }
        let mut nid = [0u8; 16];
        nid.copy_from_slice(nid_bytes);
        let outcome = if let Some(success) = msg.get_u32(TlvTag(0x01000312)) {
            if success != 0 {
                JoinOutcome::Completed
            } else if let Some(code) = msg.get_u32(TAG_ERROR_CODE) {
                JoinOutcome::Refused(ErrorCode::from(code))
            } else {
                JoinOutcome::Refused(ErrorCode::Generic)
            }
        } else if let Some(code) = msg.get_u32(TAG_ERROR_CODE) {
            JoinOutcome::Refused(ErrorCode::from(code))
        } else {
            JoinOutcome::Completed
        };
        Ok(Self {
            id,
            context,
            nid,
            outcome,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum JoinOutcome {
    Refused(ErrorCode),
    Created(Network),
    Completed,
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinStep {
    pub id: u64,
    pub sequence: u32,
    pub refused: Option<ErrorCode>,
    pub blob: Vec<u8>,
}

impl std::fmt::Debug for JoinStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinStep")
            .field("id", &self.id)
            .field("sequence", &self.sequence)
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Heartbeat {
    pub timestamp: u64,
}

impl Heartbeat {
    pub fn encode<'a>(&self, buf: &'a mut [u8]) -> Result<&'a [u8]> {
        let mut writer = TlvEncoder::new();
        writer.message(CLIENT_DIRECTION, ClientOp::Heartbeat as u32)?;
        writer.int64(TAG_TIMESTAMP, self.timestamp)?;
        let encoded = writer.into_inner();
        let len = encoded.len().min(buf.len());
        buf[..len].copy_from_slice(&encoded);
        Ok(&buf[..len])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionClosed {
    pub reason: Option<CloseReason>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u32)]
pub enum CloseReason {
    Generic = 0,
    OtherInstance = 1,
    Disconnected = 2,
    Failure = 3,
    Unknown(u32),
}

impl From<u32> for CloseReason {
    fn from(v: u32) -> Self {
        match v {
            0 => CloseReason::Generic,
            1 => CloseReason::OtherInstance,
            2 => CloseReason::Disconnected,
            3 => CloseReason::Failure,
            other => CloseReason::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Redirect {
    pub ip: [u8; 4],
}

impl Redirect {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let redirection = msg
            .get_buffer(TAG_REDIRECT)
            .ok_or_else(|| anyhow::anyhow!("redirect without its record"))?;
        let redirection = TlvMessage::parse(redirection)?;
        let address = redirection
            .get_buffer(TAG_SERVER_ADDRESS)
            .ok_or_else(|| anyhow::anyhow!("redirect without server address"))?;
        let address = TlvMessage::parse(address)?;
        let server = address
            .get_buffer(TAG_SERVER_TEXT)
            .ok_or_else(|| anyhow::anyhow!("redirect without server"))?;
        let ip = wire_text_to_ip4(server)?;
        Ok(Self { ip })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refusal {
    pub rid: u64,
    pub reason: ErrorCode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerMessage {
    LoginComplete(LoginComplete),
    Networks(Networks),
    NetworksChanges(NetworksChanges),
    Heartbeat(Heartbeat),
    SessionClosed(SessionClosed),
    Redirect(Redirect),
    NetworkResponse(NetworkResponse),
    JoinStep(JoinStep),
    Refusal(Refusal),
    PublicNetworks(PublicNetworks),
    NewConnection(NewConnection),
    TcpCandidates(TcpCandidates),
    MappedEndpoint(MappedEndpoint),
    RelayOffer(RelayOffer),
    UdpCandidates(UdpCandidates),
    Message(ServerNotice),
    Registered(Registered),
    ChatReply(ChatReply),
    ChatEvents(ChatEvents),
    /// The chats named in the message that follows it.
    Chats(Vec<ListedChat>),
    Unknown(Vec<u8>),
}

impl ServerMessage {
    pub fn short_name(&self) -> &'static str {
        match self {
            ServerMessage::LoginComplete(_) => "LoginComplete",
            ServerMessage::Networks(_) => "Networks",
            ServerMessage::NetworksChanges(_) => "NetworksChanges",
            ServerMessage::Heartbeat(_) => "Heartbeat",
            ServerMessage::SessionClosed(_) => "SessionClosed",
            ServerMessage::Redirect(_) => "Redirect",
            ServerMessage::NetworkResponse(_) => "NetworkResponse",
            ServerMessage::JoinStep(_) => "JoinStep",
            ServerMessage::Refusal(_) => "Refusal",
            ServerMessage::PublicNetworks(_) => "PublicNetworks",
            ServerMessage::NewConnection(_) => "NewConnection",
            ServerMessage::TcpCandidates(_) => "TcpCandidates",
            ServerMessage::MappedEndpoint(_) => "MappedEndpoint",
            ServerMessage::RelayOffer(_) => "RelayOffer",
            ServerMessage::UdpCandidates(_) => "UdpCandidates",
            ServerMessage::Message(_) => "Message",
            ServerMessage::Registered(_) => "Registered",
            ServerMessage::ChatReply(_) => "ChatReply",
            ServerMessage::ChatEvents(_) => "ChatEvents",
            ServerMessage::Chats(_) => "Chats",
            ServerMessage::Unknown(_) => "Unknown",
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let msg = TlvMessage::parse(bytes)?;
        let opcode = msg
            .get_u32(SERVER_DIRECTION)
            .ok_or_else(|| anyhow::anyhow!("no server opcode"))?;
        match ServerOp::from(opcode) {
            ServerOp::Registered => Ok(ServerMessage::Registered(Registered::from_tlv(&msg)?)),
            ServerOp::LoginComplete => {
                Ok(ServerMessage::LoginComplete(LoginComplete::from_tlv(&msg)?))
            }
            ServerOp::Networks => Ok(ServerMessage::Networks(Networks::from_tlv(&msg)?)),
            ServerOp::NetworksChanges | ServerOp::JoinApproved => Ok(
                ServerMessage::NetworksChanges(NetworksChanges::from_tlv(&msg)?),
            ),
            ServerOp::Heartbeat => Ok(ServerMessage::Heartbeat(Heartbeat {
                timestamp: msg.get_u64(TAG_TIMESTAMP).unwrap_or(0),
            })),
            ServerOp::SessionClosed => Ok(ServerMessage::SessionClosed(SessionClosed {
                reason: msg.get_u32(TAG_REASON).map(CloseReason::from),
            })),
            ServerOp::Redirect => Ok(ServerMessage::Redirect(Redirect::from_tlv(&msg)?)),
            ServerOp::NetworkResponse => Ok(ServerMessage::NetworkResponse(
                NetworkResponse::from_tlv(&msg)?,
            )),
            ServerOp::JoinStep => {
                let cont = extract_container(&msg, TAG_JOIN_REQUEST)
                    .or_else(|_| extract_container(&msg, TAG_NETWORK_RESPONSE_CONTAINER));
                let target = cont.as_ref().unwrap_or(&msg);
                Ok(ServerMessage::JoinStep(JoinStep {
                    id: target.get_u64(TAG_REQUEST_ID).unwrap_or(0),
                    sequence: target.get_u32(TAG_SEQUENCE).unwrap_or(0),
                    // The upper half was 6 in every refusal. The lower half is the code.
                    refused: target
                        .get_u64(TAG_JOIN_STATUS)
                        .filter(|status| *status != 0)
                        .map(|status| ErrorCode::from(status as u32)),
                    blob: target.get_buffer(TAG_SH_BLOB).unwrap_or(&[]).to_vec(),
                }))
            }
            ServerOp::Refusal => Ok(ServerMessage::Refusal(Refusal {
                rid: msg.get_u64(TAG_RID).unwrap_or(0),
                reason: msg
                    .get_u32(TAG_ERROR_CODE)
                    .map(ErrorCode::from)
                    .unwrap_or(ErrorCode::Generic),
            })),
            ServerOp::PublicNetworks => Ok(ServerMessage::PublicNetworks(
                PublicNetworks::from_bytes(bytes)?,
            )),
            ServerOp::NewConnection => {
                Ok(ServerMessage::NewConnection(NewConnection::from_tlv(&msg)?))
            }
            ServerOp::TcpCandidates => {
                Ok(ServerMessage::TcpCandidates(TcpCandidates::from_tlv(&msg)?))
            }
            ServerOp::MappedEndpoint => Ok(ServerMessage::MappedEndpoint(
                MappedEndpoint::from_tlv(&msg)?,
            )),
            ServerOp::RelayOffer => Ok(ServerMessage::RelayOffer(RelayOffer::from_tlv(&msg)?)),
            ServerOp::UdpCandidates => {
                Ok(ServerMessage::UdpCandidates(UdpCandidates::from_tlv(&msg)?))
            }
            ServerOp::Message => Ok(ServerMessage::Message(ServerNotice::from_tlv(&msg)?)),
            ServerOp::ChatReply => Ok(ServerMessage::ChatReply(ChatReply::from_bytes(bytes)?)),
            ServerOp::ChatEvents => Ok(ServerMessage::ChatEvents(ChatEvents::from_bytes(bytes)?)),
            ServerOp::Ignore => Ok(ServerMessage::Unknown(bytes.to_vec())),
        }
    }

    /// Whether an unreadable message with this opcode may hide a membership change.
    pub(crate) fn carries_membership(bytes: &[u8]) -> bool {
        TlvMessage::parse(bytes)
            .ok()
            .and_then(|msg| msg.get_u32(SERVER_DIRECTION))
            .is_none_or(|opcode| {
                matches!(
                    ServerOp::from(opcode),
                    ServerOp::Networks
                        | ServerOp::NetworksChanges
                        | ServerOp::NetworkResponse
                        | ServerOp::JoinApproved
                )
            })
    }

    pub fn broker_cid(&self) -> Option<u64> {
        match self {
            ServerMessage::NewConnection(nc) => Some(nc.cid),
            ServerMessage::RelayOffer(or) => Some(or.cid),
            _ => None,
        }
    }

    pub fn opcode(&self) -> u32 {
        match self {
            ServerMessage::LoginComplete(_) => ServerOp::LoginComplete as u32,
            ServerMessage::Networks(_) => ServerOp::Networks as u32,
            ServerMessage::NetworksChanges(_) => ServerOp::NetworksChanges as u32,
            ServerMessage::Heartbeat(_) => ServerOp::Heartbeat as u32,
            ServerMessage::SessionClosed(_) => ServerOp::SessionClosed as u32,
            ServerMessage::Redirect(_) => ServerOp::Redirect as u32,
            ServerMessage::Registered(_) => ServerOp::Registered as u32,
            ServerMessage::NetworkResponse(_) => ServerOp::NetworkResponse as u32,
            ServerMessage::JoinStep(_) => ServerOp::JoinStep as u32,
            ServerMessage::Refusal(_) => ServerOp::Refusal as u32,
            ServerMessage::PublicNetworks(_) => ServerOp::PublicNetworks as u32,
            ServerMessage::NewConnection(_) => ServerOp::NewConnection as u32,
            ServerMessage::TcpCandidates(_) => ServerOp::TcpCandidates as u32,
            ServerMessage::MappedEndpoint(_) => ServerOp::MappedEndpoint as u32,
            ServerMessage::RelayOffer(_) => ServerOp::RelayOffer as u32,
            ServerMessage::UdpCandidates(_) => ServerOp::UdpCandidates as u32,
            ServerMessage::Message(_) => ServerOp::Message as u32,
            ServerMessage::ChatReply(_) => ServerOp::ChatReply as u32,
            ServerMessage::ChatEvents(_) => ServerOp::ChatEvents as u32,
            ServerMessage::Chats(_) | ServerMessage::Unknown(_) => 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginComplete {
    pub rid: u64,
    pub server_id: Option<u32>,
    pub vip: Option<[u8; 4]>,
    pub companion: Option<[u8; 16]>,
    pub ues: Vec<[u8; 4]>,
}

impl LoginComplete {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let server_id = match msg.get_u32(TAG_SERVER_ID) {
            Some(0) => return Err(anyhow::anyhow!("login complete with server id zero")),
            other => other,
        };
        let mut ues = Vec::new();
        if let Some(container) = msg.get_buffer(TAG_UES_HOSTS) {
            let list = TlvMessage::parse(container)?;
            let records_list = list.get_all(TAG_UES_HOST);
            if records_list.len() > 32 {
                return Err(anyhow::anyhow!(
                    "login complete with more than 32 UES hosts"
                ));
            }
            for record in records_list {
                let bytes = record.as_bytes();
                if bytes.is_empty() || bytes[bytes.len() - 1] != 0 {
                    return Err(anyhow::anyhow!("UES host without the NUL terminator"));
                }
                let text_value = &bytes[..bytes.len() - 1];
                if text_value.is_empty()
                    || text_value.len() > 15
                    || text_value.iter().any(|&b| b == 0 || b >= 0x80)
                {
                    return Err(anyhow::anyhow!("invalid UES host"));
                }
                let text_value = std::str::from_utf8(text_value)?;
                let ip = parse_ipv4_strict(text_value)?;
                if ip == [0, 0, 0, 0]
                    || ip == [255, 255, 255, 255]
                    || ip[0] == 127
                    || (224..=239).contains(&ip[0])
                {
                    return Err(anyhow::anyhow!("forbidden UES host"));
                }
                if !ues.contains(&ip) {
                    ues.push(ip);
                }
            }
        }
        Ok(Self {
            rid: 0,
            server_id,
            vip: None,
            companion: None,
            ues,
        })
    }
}

fn parse_ipv4_strict(text_value: &str) -> Result<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut count = 0usize;
    for part in text_value.split('.') {
        if count == 4 || part.is_empty() || part.len() > 3 {
            return Err(anyhow::anyhow!("invalid IPv4"));
        }
        if part.len() > 1 && part.starts_with('0') {
            return Err(anyhow::anyhow!("IPv4 with a leading zero"));
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(anyhow::anyhow!("IPv4 with an invalid digit"));
        }
        out[count] = part
            .parse::<u8>()
            .map_err(|_| anyhow::anyhow!("invalid IPv4"))?;
        count += 1;
    }
    if count != 4 {
        return Err(anyhow::anyhow!("invalid IPv4"));
    }
    Ok(out)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registered {
    pub rid: u64,
    pub vip: [u8; 4],
    pub name: String,
    pub companion: [u8; 16],
    pub credential: Vec<u8>,
    pub home_server: [u8; 4],
    pub legacy_credential: Option<Vec<u8>>,
}

impl std::fmt::Debug for Registered {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registered")
            .field("rid", &self.rid)
            .field("vip", &self.vip)
            .field("name", &self.name)
            .field("home_server", &self.home_server)
            .finish_non_exhaustive()
    }
}

impl Registered {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let identity_container = msg
            .get_buffer(TAG_IDENTITY_CONTAINER)
            .ok_or_else(|| anyhow::anyhow!("registered without identity 0x00001233"))?;
        let identity_msg = TlvMessage::parse(identity_container)?;
        let rid = identity_msg
            .get_u64(TAG_RID)
            .ok_or_else(|| anyhow::anyhow!("registered without rid 0x020001e1"))?;
        if rid <= 1000 {
            return Err(anyhow::anyhow!(
                "registered rid inside the range of the selectors"
            ));
        }
        let companion = identity_msg
            .get_buffer(TAG_COMPANION)
            .ok_or_else(|| anyhow::anyhow!("registered without companion 0x09000305"))?;
        if companion.len() != 16 {
            return Err(anyhow::anyhow!(
                "registered companion with {} bytes",
                companion.len()
            ));
        }
        let mut companion_arr = [0u8; 16];
        companion_arr.copy_from_slice(companion);
        if companion_arr.iter().all(|&b| b == 0) {
            return Err(anyhow::anyhow!("registered companion is zero"));
        }
        let credential = identity_msg
            .get_buffer(TlvTag(0x0A0001C8))
            .ok_or_else(|| anyhow::anyhow!("registered without credential 0x0a0001c8"))?;
        if !(6..=4096).contains(&credential.len()) {
            return Err(anyhow::anyhow!(
                "registered credential with {} bytes",
                credential.len()
            ));
        }
        let vip = identity_msg
            .get_u32(TAG_VIP)
            .ok_or_else(|| anyhow::anyhow!("registered without vip 0x01000305"))?;
        let vip_arr = vip.to_be_bytes();
        if !is_assignable_vip(vip_arr) {
            return Err(anyhow::anyhow!("registered vip outside of 26.0.0.0/8"));
        }
        let name = wire_text_to_utf8(
            identity_msg
                .get_buffer(TlvTag(0x03000304))
                .ok_or_else(|| anyhow::anyhow!("registered without node name 0x03000304"))?,
        )?;
        let home_server = wire_text_to_ip4(
            identity_msg
                .get_buffer(TlvTag(0x030001E2))
                .ok_or_else(|| anyhow::anyhow!("registered without origin server 0x030001e2"))?,
        )?;
        let legacy_credential = identity_msg
            .get_buffer(TlvTag(0x0A0001C7))
            .map(|b| b.to_vec());
        if let Some(legacy) = &legacy_credential {
            if legacy.len() > 4096 {
                return Err(anyhow::anyhow!("registered legacy credential is too large"));
            }
        }
        Ok(Self {
            rid,
            vip: vip_arr,
            name,
            companion: companion_arr,
            credential: credential.to_vec(),
            home_server,
            legacy_credential,
        })
    }
}

/// A name that breaks the text rules must not hide the member or network that carries it.
pub(super) fn display_name_from_wire(wire: &[u8]) -> String {
    let body = wire.strip_suffix(&[0, 1]).unwrap_or(wire);
    let units = body
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_be_bytes(*pair))
        .take(crate::protocol::tlv::MAX_TEXT_UNITS);
    std::char::decode_utf16(units)
        .map(|unit| match unit {
            Ok(c) if !c.is_control() => c,
            _ => char::REPLACEMENT_CHARACTER,
        })
        .collect()
}

fn network_name_from_wire(bytes: &[u8]) -> Result<String> {
    wire_text_to_utf8(bytes).or_else(|_| {
        let name = std::str::from_utf8(bytes)
            .map_err(|e| anyhow::anyhow!("the network name is neither wire text nor UTF-8: {e}"))?;
        if name
            .chars()
            .any(|c| (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)))
        {
            return Err(anyhow::anyhow!("network name with a control character"));
        }
        Ok(name.to_owned())
    })
}

fn wire_text_to_utf8(wire: &[u8]) -> Result<String> {
    if wire.len() < 2 || wire.len() > 8192 || !wire.len().is_multiple_of(2) {
        return Err(anyhow::anyhow!("text with an invalid size"));
    }
    if wire[wire.len() - 2] != 0 || wire[wire.len() - 1] != 1 {
        return Err(anyhow::anyhow!("text without the terminator 0x0001"));
    }
    let units: Vec<u16> = wire[..wire.len() - 2]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    for unit in &units {
        let cp = *unit as u32;
        if cp < 0x20 || (0x7f..=0x9f).contains(&cp) {
            return Err(anyhow::anyhow!("text with a control character"));
        }
    }
    let text_value = std::char::decode_utf16(units.iter().copied())
        .map(|r| r.map_err(|_| anyhow::anyhow!("invalid UTF-16")))
        .collect::<Result<String, _>>()?;
    Ok(text_value)
}

fn wire_text_to_ip4(wire: &[u8]) -> Result<[u8; 4]> {
    let text_value = wire_text_to_utf8(wire)?;
    let mut out = [0u8; 4];
    let mut count = 0usize;
    for part in text_value.split('.') {
        if count == 4 || part.is_empty() || part.len() > 3 {
            return Err(anyhow::anyhow!("invalid IPv4"));
        }
        if part.len() > 1 && part.starts_with('0') {
            return Err(anyhow::anyhow!("IPv4 with a leading zero"));
        }
        if !part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(anyhow::anyhow!("IPv4 with an invalid digit"));
        }
        out[count] = part
            .parse::<u8>()
            .map_err(|_| anyhow::anyhow!("invalid IPv4"))?;
        count += 1;
    }
    if count != 4 {
        return Err(anyhow::anyhow!("invalid IPv4"));
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkMembership {
    pub rid: u64,
    pub nid: [u8; 16],
    pub role: Option<NetworkRole>,
    pub flags: MemberFlags,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Networks {
    pub vip: Option<[u8; 4]>,
    pub companion: Option<[u8; 16]>,
    pub networks_list: Vec<Network>,
    pub peers: Vec<PeerInfo>,
    pub memberships: Vec<NetworkMembership>,
}

impl Networks {
    pub fn has_network(&self, name: &str) -> bool {
        self.networks_list.iter().any(|r| r.name == name)
    }

    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let mut vip = None;
        let mut companion = None;
        let mut networks_list = Vec::new();
        let mut peers = Vec::new();
        let mut memberships = Vec::new();
        if let Some(snapshot) = msg.get_buffer(TAG_SNAPSHOT_CONTAINER) {
            let snapshot_raw = snapshot.to_vec();
            let snapshot = TlvMessage::parse(&snapshot_raw)?;
            if let Some(value) = snapshot.get_u32(TAG_VIP) {
                let bytes = value.to_be_bytes();
                if bytes[0] != 26 {
                    return Err(anyhow::anyhow!("snapshot vip outside of 26.0.0.0/8"));
                }
                vip = Some(bytes);
            }
            if let Some(value) = snapshot.get_buffer(TAG_COMPANION) {
                if value.len() != 16 {
                    return Err(anyhow::anyhow!("snapshot with an invalid companion"));
                }
                let mut bytes = [0u8; 16];
                bytes.copy_from_slice(value);
                companion = Some(bytes);
            }
            if vip.is_some() && companion.is_none() {
                return Err(anyhow::anyhow!("snapshot vip without companion"));
            }
            for (tag, value) in raw_records(&snapshot_raw)? {
                match tag {
                    t if t == TAG_NETWORK_CONTAINER.0 => {
                        let entries = raw_records(&value)?;
                        let nid_raw = raw_find(&entries, TAG_NID.0)
                            .ok_or_else(|| anyhow::anyhow!("network without nid 0x0D000309"))?;
                        if nid_raw.len() != 16 {
                            return Err(anyhow::anyhow!(
                                "network with a nid of {} bytes",
                                nid_raw.len()
                            ));
                        }
                        let mut nid = [0u8; 16];
                        nid.copy_from_slice(nid_raw);
                        let name_on_wire = raw_find(&entries, TAG_NETWORK_DISPLAY_NAME.0)
                            .ok_or_else(|| anyhow::anyhow!("network without name 0x03000306"))?;
                        let name = wire_text_to_utf8(name_on_wire)
                            .unwrap_or_else(|_| display_name_from_wire(name_on_wire));
                        let role = raw_find(&entries, TAG_ROLE.0)
                            .and_then(raw_u32_val)
                            .map(NetworkRole::from);
                        let (options, flags) = raw_network_flags(&entries);
                        networks_list.push(Network {
                            nid,
                            name,
                            role,
                            options,
                            flags,
                        });
                    }
                    t if t == TAG_PEER_ENTRY.0 => {
                        if let Ok(peer) =
                            raw_records(&value).and_then(|entries| PeerInfo::from_raw(&entries))
                        {
                            peers.push(peer);
                        }
                    }
                    t if t == TAG_MEMBERSHIP.0 => {
                        let entries = raw_records(&value)?;
                        let nid_raw = raw_find(&entries, TAG_NID.0)
                            .ok_or_else(|| anyhow::anyhow!("membership without nid"))?;
                        if nid_raw.len() != 16 {
                            continue;
                        }
                        let mut nid = [0u8; 16];
                        nid.copy_from_slice(nid_raw);
                        let rid = raw_find(&entries, TAG_RID.0)
                            .and_then(raw_u64_val)
                            .ok_or_else(|| anyhow::anyhow!("membership without rid"))?;
                        let role = raw_find(&entries, TAG_ROLE.0)
                            .and_then(raw_u32_val)
                            .map(NetworkRole::from);
                        memberships.push(NetworkMembership {
                            nid,
                            rid,
                            role,
                            flags: raw_member_flags(&entries),
                        });
                    }
                    _ => {}
                }
            }
        }
        Ok(Self {
            vip,
            companion,
            networks_list,
            peers,
            memberships,
        })
    }

    pub fn carries_own_vip(&self) -> bool {
        self.vip.is_some()
    }
}

pub const MIN_SECRET_LEN: usize = 6;
pub const MAX_SECRET_LEN: usize = 1024;

#[derive(Clone, PartialEq, Eq)]
pub struct NewConnection {
    pub cid: u64,
    pub rid: u64,
    pub secret: crate::peer::secret::PeerSecret,
}

impl std::fmt::Debug for NewConnection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewConnection")
            .field("cid", &self.cid)
            .field("rid", &self.rid)
            .field("secret", &"<secret redacted>")
            .finish()
    }
}

impl NewConnection {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let cid = msg
            .get_u64(TAG_CID)
            .ok_or_else(|| anyhow::anyhow!("new connection without cid"))?;
        if cid == 0 {
            return Err(anyhow::anyhow!("new connection with cid zero"));
        }
        let offer = msg
            .get_buffer(TAG_CONNECTION_OFFER)
            .ok_or_else(|| anyhow::anyhow!("new connection without the offer"))?;
        let offer = TlvMessage::parse(offer)?;
        let rid = offer
            .get_u64(TAG_RID)
            .ok_or_else(|| anyhow::anyhow!("new connection without rid in the offer"))?;
        if rid == 0 {
            return Err(anyhow::anyhow!("new connection with rid zero"));
        }
        let secret = offer
            .get_buffer(TAG_SECRET)
            .ok_or_else(|| anyhow::anyhow!("new connection without a secret in the offer"))?
            .to_vec();
        let secret = crate::peer::secret::PeerSecret::new(secret)
            .map_err(|e| anyhow::anyhow!("new connection with an invalid secret: {e}"))?;
        Ok(Self { cid, rid, secret })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        use crate::protocol::tlv::TlvEncoder;
        let mut msg = TlvEncoder::new();
        msg.message(SERVER_DIRECTION, ServerOp::NewConnection as u32)
            .expect("new connection opcode");
        msg.int64(TAG_CID, self.cid).expect("new connection cid");
        msg.open(TAG_CONNECTION_OFFER)
            .expect("open new connection offer");
        msg.int64(TAG_RID, self.rid).expect("new connection rid");
        msg.blob(TAG_SECRET, self.secret.expose())
            .expect("new connection secret");
        let _ = msg.close();
        msg.into_inner()
    }
}

/// Candidate IP as text (§2.4): dotted IPv4 or RFC 5952 IPv6 without zone; IPv4-mapped IPv6 becomes IPv4 (§8.6).
pub fn ip_to_text(ip: &std::net::IpAddr) -> String {
    match ip {
        std::net::IpAddr::V4(v4) => v4.to_string(),
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.to_string(),
            None => v6.to_string(),
        },
    }
}

pub fn ip_from_text(text_value: &str) -> Option<std::net::IpAddr> {
    text_value.trim().parse().ok()
}

/// Protocol text is UTF-16 big-endian terminated by `00 01`; that form is tried first and plain
/// UTF-8 is the fallback.
fn text_from_record(reg: &TlvRecord) -> Option<String> {
    let bytes = reg.as_bytes();
    if bytes.is_empty() {
        return None;
    }
    if bytes.len().is_multiple_of(2) {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u16::from_be_bytes([p[0], p[1]]))
            .collect();
        if let Ok(text_value) = String::from_utf16(&units) {
            let t = text_value.trim_end_matches('\u{1}');
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    let s = std::str::from_utf8(bytes).ok()?;
    let t = s.trim_end_matches('\0');
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

/// Accepts whatever TLV type the u32 arrived with.
fn u32_from_record(reg: &TlvRecord) -> Option<u32> {
    reg.as_u32()
        .or_else(|| reg.as_bytes().try_into().ok().map(u32::from_be_bytes))
}

/// Writes one candidate endpoint (IP as text plus port) inside the already open container.
fn write_candidate(
    enc: &mut crate::protocol::tlv::TlvEncoder,
    tag_ip: TlvTag,
    tag_port: TlvTag,
    addr: &SocketAddr,
) -> Result<(), anyhow::Error> {
    enc.open(TAG_CANDIDATE)?;
    enc.text(tag_ip, &ip_to_text(&addr.ip()))?;
    enc.int32(tag_port, addr.port() as u32)?;
    enc.close()?;
    Ok(())
}

fn usable_endpoint(ip: std::net::IpAddr, port_number: u32) -> Option<SocketAddr> {
    let port = u16::try_from(port_number).ok().filter(|p| *p != 0)?;
    let endpoint = SocketAddr::new(ip.to_canonical(), port);
    (!crate::peer::direct_udp::is_forbidden(endpoint)).then_some(endpoint)
}

/// Each `TAG_CANDIDATE` record is an endpoint with IP text and port; an invalid candidate is
/// skipped on its own (§8.6).
fn read_candidates(content: &[u8], tag_ip: TlvTag, tag_port: TlvTag) -> Vec<SocketAddr> {
    let Ok(inner) = crate::protocol::tlv::TlvMessage::parse(content) else {
        return Vec::new();
    };
    inner
        .get_all(TAG_CANDIDATE)
        .iter()
        .filter_map(|reg| {
            let body = crate::protocol::tlv::TlvMessage::parse(reg.as_bytes()).ok()?;
            let text_value = body.get(tag_ip).and_then(text_from_record)?;
            let ip = ip_from_text(&text_value)?;
            let port_number = body.get(tag_port).and_then(u32_from_record)?;
            usable_endpoint(ip, port_number)
        })
        .collect()
}

/// Op 2 (§8.4): without listeners it is the initiator request; with 1 to 32 it is the acceptor announcement.
pub fn build_tcp_candidates(cid: u64, listeners: &[SocketAddr]) -> Result<Vec<u8>, anyhow::Error> {
    if cid == 0 {
        return Err(anyhow::anyhow!(
            "the cid of the tcp request must not be zero"
        ));
    }
    if listeners.len() > MAX_CANDIDATES {
        return Err(anyhow::anyhow!(
            "tcp request with more than {MAX_CANDIDATES} listeners"
        ));
    }
    for l in listeners {
        if l.port() == 0 {
            return Err(anyhow::anyhow!("listener with port zero"));
        }
    }
    let mut enc = crate::protocol::tlv::TlvEncoder::new();
    enc.message(CLIENT_DIRECTION, ClientOp::TcpCandidates as u32)?;
    enc.int64(TAG_CID, cid)?;
    if !listeners.is_empty() {
        enc.open(TAG_TCP_LISTENERS)?;
        for l in listeners {
            write_candidate(&mut enc, TAG_CANDIDATE_IP, TAG_CANDIDATE_PORT, l)?;
        }
        enc.close()?;
    }
    Ok(enc.into_inner())
}

/// Op 28 (§8.4): 1 to 32 local UDP candidates and, on the acceptor only, the operation nonce.
pub fn build_udp_announcement(
    cid: u64,
    local_addrs: &[SocketAddr],
    nonce: Option<u16>,
) -> Result<Vec<u8>, anyhow::Error> {
    if cid == 0 {
        return Err(anyhow::anyhow!(
            "the cid of the udp announcement must not be zero"
        ));
    }
    if let Some(n) = nonce {
        if n == 0 {
            return Err(anyhow::anyhow!(
                "the nonce of the udp announcement must not be zero"
            ));
        }
    }
    if local_addrs.is_empty() || local_addrs.len() > MAX_CANDIDATES {
        return Err(anyhow::anyhow!(
            "the udp announcement needs 1 to {MAX_CANDIDATES} candidates"
        ));
    }
    for l in local_addrs {
        if l.port() == 0 {
            return Err(anyhow::anyhow!("udp candidate with port zero"));
        }
    }
    let mut enc = crate::protocol::tlv::TlvEncoder::new();
    enc.message(CLIENT_DIRECTION, ClientOp::UdpCandidates as u32)?;
    enc.int64(TAG_CID, cid)?;
    enc.open(TAG_UDP_CANDIDATES)?;
    for l in local_addrs {
        write_candidate(&mut enc, TAG_CANDIDATE_IP, TAG_CANDIDATE_PORT, l)?;
    }
    if let Some(n) = nonce {
        enc.int32(TAG_NONCE, n as u32)?;
    }
    enc.close()?;
    Ok(enc.into_inner())
}

/// Op 3 (§8.4): mapped UDP endpoint learned from UES. Both mapping flags are zero; the nonce is
/// sent only by the acceptor.
pub fn build_mapped_announcement(
    cid: u64,
    ip: std::net::Ipv4Addr,
    port_number: u16,
    nonce: Option<u16>,
) -> Result<Vec<u8>, anyhow::Error> {
    if cid == 0 {
        return Err(anyhow::anyhow!(
            "the cid of the mapped endpoint must not be zero"
        ));
    }
    if port_number == 0 {
        return Err(anyhow::anyhow!(
            "the port of the mapped endpoint must not be zero"
        ));
    }
    if let Some(n) = nonce {
        if n == 0 {
            return Err(anyhow::anyhow!(
                "the nonce of the mapped endpoint must not be zero"
            ));
        }
    }
    let mut enc = crate::protocol::tlv::TlvEncoder::new();
    enc.message(CLIENT_DIRECTION, ClientOp::MappedEndpoint as u32)?;
    enc.int64(TAG_CID, cid)?;
    enc.open(TAG_MAPPED_ENDPOINT)?;
    enc.text(TAG_MAPPED_IP, &ip.to_string())?;
    enc.int32(TAG_MAPPED_PORT, port_number as u32)?;
    enc.flag(TAG_MAPPING_A, false)?;
    enc.flag(TAG_MAPPING_B, false)?;
    if let Some(n) = nonce {
        enc.int32(TAG_NONCE, n as u32)?;
    }
    enc.close()?;
    Ok(enc.into_inner())
}

/// Op 22 (§8.4): only the CID. The answer is op 23 with this side's ticket; the official service
/// does not send op 23 unsolicited (§8.5).
pub fn build_relay_request(cid: u64) -> Result<Vec<u8>, anyhow::Error> {
    if cid == 0 {
        return Err(anyhow::anyhow!(
            "the cid of the relay request must not be zero"
        ));
    }
    let mut enc = crate::protocol::tlv::TlvEncoder::new();
    enc.message(CLIENT_DIRECTION, ClientOp::RelayRequest as u32)?;
    enc.int64(TAG_CID, cid)?;
    Ok(enc.into_inner())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpCandidates {
    pub cid: u64,
    pub candidates: Vec<SocketAddr>,
}

impl TcpCandidates {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let cid = msg
            .get_u64(TAG_CID)
            .ok_or_else(|| anyhow::anyhow!("tcp candidates without cid"))?;
        let candidates = match msg.get_buffer(TAG_TCP_CANDIDATES) {
            Some(content) => read_candidates(content, TAG_CANDIDATE_IP, TAG_CANDIDATE_PORT),
            None => Vec::new(),
        };
        Ok(Self { cid, candidates })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut enc = crate::protocol::tlv::TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::TcpCandidates as u32)
            .expect("tcp candidates opcode");
        enc.int64(TAG_CID, self.cid).expect("tcp candidates cid");
        if !self.candidates.is_empty() {
            enc.open(TAG_TCP_CANDIDATES).expect("candidates container");
            for c in &self.candidates {
                write_candidate(&mut enc, TAG_CANDIDATE_IP, TAG_CANDIDATE_PORT, c)
                    .expect("tcp candidate");
            }
            enc.close().expect("close tcp candidates");
        }
        enc.into_inner()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MappedEndpoint {
    pub cid: u64,
    pub endpoint: SocketAddr,
    pub nonce: Option<u16>,
}

impl MappedEndpoint {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let cid = msg
            .get_u64(TAG_CID)
            .ok_or_else(|| anyhow::anyhow!("endpoint without cid"))?;
        // A cid of 0 invalidates the whole message.
        if cid == 0 {
            anyhow::bail!("mapped endpoint with cid 0");
        }
        let (endpoint, nonce) = match msg.get_buffer(TAG_REMOTE_ENDPOINT) {
            Some(content) => {
                // In op 7 the IP and port sit directly in the container, without the candidate wrapper.
                let inner = crate::protocol::tlv::TlvMessage::parse(content)
                    .map_err(|e| anyhow::anyhow!("malformed remote endpoint: {e}"))?;
                let text_value = inner.get(TAG_MAPPED_IP).and_then(text_from_record);
                let port_number = inner
                    .get(TAG_MAPPED_PORT)
                    .and_then(u32_from_record)
                    .unwrap_or(0);
                // A valid nonce is 1..=65535; 0 and 65536+ mean absent. An out-of-range nonce must
                // not wrap to 0 through the cast.
                let nonce = inner
                    .get(TAG_NONCE)
                    .and_then(u32_from_record)
                    .filter(|v| (1..=u16::MAX as u32).contains(v))
                    .map(|v| v as u16);
                // A missing IP or one in a forbidden class yields the null endpoint 0.0.0.0:0, which
                // consumers filter by port; otherwise 0.0.0.0:61001 would enter the punch list.
                let endpoint = text_value
                    .as_deref()
                    .and_then(ip_from_text)
                    .and_then(|ip| usable_endpoint(ip, port_number))
                    .unwrap_or_else(|| "0.0.0.0:0".parse().expect("null address"));
                (endpoint, nonce)
            }
            None => ("0.0.0.0:0".parse().expect("null address"), None),
        };
        Ok(Self {
            cid,
            endpoint,
            nonce,
        })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut enc = crate::protocol::tlv::TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::MappedEndpoint as u32)
            .expect("mapped endpoint opcode");
        enc.int64(TAG_CID, self.cid).expect("mapped endpoint cid");
        enc.open(TAG_REMOTE_ENDPOINT)
            .expect("remote endpoint container");
        enc.text(TAG_MAPPED_IP, &ip_to_text(&self.endpoint.ip()))
            .expect("mapped ip");
        enc.int32(TAG_MAPPED_PORT, self.endpoint.port() as u32)
            .expect("mapped port");
        if let Some(n) = self.nonce {
            enc.int32(TAG_NONCE, n as u32)
                .expect("mapped endpoint nonce");
        }
        enc.close().expect("close remote endpoint");
        enc.into_inner()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayOffer {
    pub cid: u64,
    pub destination: SocketAddr,
    pub ticket: Vec<u8>,
}

impl std::fmt::Debug for RelayOffer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayOffer")
            .field("cid", &self.cid)
            .field("destination", &self.destination)
            .finish_non_exhaustive()
    }
}

impl RelayOffer {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let cid = msg
            .get_u64(TAG_CID)
            .ok_or_else(|| anyhow::anyhow!("relay offer without cid"))?;
        if cid == 0 {
            return Err(anyhow::anyhow!("relay offer with cid zero"));
        }
        let offer = msg
            .get_buffer(TAG_RELAY_OFFER)
            .ok_or_else(|| anyhow::anyhow!("relay offer without offer record 0x0000123F"))?;
        let offer = TlvMessage::parse(offer)?;
        let host_wire = offer
            .get_buffer(TAG_RELAY_HOST)
            .ok_or_else(|| anyhow::anyhow!("relay offer without relay host 0x030001CB"))?;
        let host = wire_text_to_ip4(host_wire)?;
        let port_number = offer
            .get_u32(TAG_RELAY_PORT)
            .ok_or_else(|| anyhow::anyhow!("relay offer without relay port 0x010001CC"))?;
        if port_number == 0 || port_number > u16::MAX as u32 {
            return Err(anyhow::anyhow!(
                "relay offer with port {port_number} outside of 1..=65535"
            ));
        }
        let ticket = offer
            .get_buffer(TAG_TICKET)
            .ok_or_else(|| anyhow::anyhow!("relay offer without ticket 0x090001CA"))?
            .to_vec();
        if ticket.len() != RELAY_TICKET_LEN {
            return Err(anyhow::anyhow!(
                "relay offer with a ticket of {} bytes (expected {})",
                ticket.len(),
                RELAY_TICKET_LEN
            ));
        }
        let destination =
            std::net::SocketAddr::from((std::net::Ipv4Addr::from(host), port_number as u16));
        Ok(Self {
            cid,
            destination,
            ticket,
        })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        use crate::protocol::tlv::TlvEncoder;
        let mut msg = TlvEncoder::new();
        msg.int64(TAG_CID, self.cid).expect("relay offer cid");
        msg.open(TAG_RELAY_OFFER).expect("open relay offer");
        msg.text(TAG_RELAY_HOST, &self.destination.ip().to_string())
            .expect("relay host");
        msg.int32(TAG_RELAY_PORT, self.destination.port() as u32)
            .expect("relay port");
        msg.buffer(TAG_TICKET, &self.ticket).expect("relay ticket");
        let _ = msg.close();
        msg.into_inner()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UdpCandidates {
    pub cid: u64,
    pub candidates: Vec<SocketAddr>,
    pub nonce: Option<u16>,
}

impl UdpCandidates {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let cid = msg
            .get_u64(TAG_CID)
            .ok_or_else(|| anyhow::anyhow!("udp candidates without cid"))?;
        // The official server may send op 29 with only the opcode and CID, without 0x127C.
        let (candidates, nonce) = match msg.get_buffer(TAG_REMOTE_UDP_CANDIDATES) {
            Some(content) => {
                let inner = crate::protocol::tlv::TlvMessage::parse(content)
                    .map_err(|e| anyhow::anyhow!("malformed remote udp candidates: {e}"))?;
                (
                    read_candidates(content, TAG_CANDIDATE_IP, TAG_CANDIDATE_PORT),
                    inner.get(TAG_NONCE).and_then(u32_from_record),
                )
            }
            None => (Vec::new(), None),
        };
        Ok(Self {
            cid,
            candidates,
            nonce: nonce
                .and_then(|v| u16::try_from(v).ok())
                .filter(|v| *v != 0),
        })
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        let mut enc = crate::protocol::tlv::TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::UdpCandidates as u32)
            .expect("udp candidates opcode");
        enc.int64(TAG_CID, self.cid).expect("udp candidates cid");
        if !self.candidates.is_empty() {
            enc.open(TAG_REMOTE_UDP_CANDIDATES)
                .expect("udp candidates container");
            for c in &self.candidates {
                write_candidate(&mut enc, TAG_CANDIDATE_IP, TAG_CANDIDATE_PORT, c)
                    .expect("udp candidate");
            }
            if let Some(nonce) = self.nonce {
                enc.int32(TAG_NONCE, nonce as u32)
                    .expect("udp candidates nonce");
            }
            enc.close().expect("close udp candidates");
        }
        enc.into_inner()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerNotice {
    pub text_value: String,
}

impl ServerNotice {
    pub fn from_tlv(msg: &TlvMessage) -> Result<Self> {
        let text_bytes = msg
            .get_buffer(TAG_MESSAGE)
            .ok_or_else(|| anyhow::anyhow!("message without text"))?;
        let text_value = String::from_utf8(text_bytes.to_vec())?;
        Ok(Self { text_value })
    }
}

pub(crate) fn raw_records(buf: &[u8]) -> Result<Vec<(u32, Vec<u8>)>> {
    let mut out = Vec::new();
    let mut input = buf;
    while !input.is_empty() {
        if input.len() < 8 {
            return Err(anyhow::anyhow!("raw tlv truncated in the header"));
        }
        let len = u32::from_be_bytes(input[0..4].try_into().unwrap()) as usize;
        let tag = u32::from_be_bytes(input[4..8].try_into().unwrap());
        if input.len() < 8 + len {
            return Err(anyhow::anyhow!("raw tlv truncated in the value"));
        }
        if out.len() >= crate::protocol::tlv::MAX_RECORDS {
            return Err(anyhow::anyhow!("raw tlv with too many records"));
        }
        out.push((tag, input[8..8 + len].to_vec()));
        input = &input[8 + len..];
    }
    Ok(out)
}

pub(crate) fn raw_find(records: &[(u32, Vec<u8>)], tag: u32) -> Option<&[u8]> {
    records
        .iter()
        .find(|(t, _)| *t == tag)
        .map(|(_, b)| b.as_slice())
}

pub(super) fn raw_u32_val(bytes: &[u8]) -> Option<u32> {
    if bytes.len() == 4 {
        Some(u32::from_be_bytes(bytes.try_into().unwrap()))
    } else {
        None
    }
}

pub(super) fn raw_u64_val(bytes: &[u8]) -> Option<u64> {
    if bytes.len() == 8 {
        Some(u64::from_be_bytes(bytes.try_into().unwrap()))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::TlvType;

    fn raw_u32(tag: u32, val: u32) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&4u32.to_be_bytes());
        b.extend_from_slice(&tag.to_be_bytes());
        b.extend_from_slice(&val.to_be_bytes());
        b
    }

    fn raw_u64(tag: u32, val: u64) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&8u32.to_be_bytes());
        b.extend_from_slice(&tag.to_be_bytes());
        b.extend_from_slice(&val.to_be_bytes());
        b
    }

    fn raw_buffer(tag: u32, val: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&(val.len() as u32).to_be_bytes());
        b.extend_from_slice(&tag.to_be_bytes());
        b.extend_from_slice(val);
        b
    }

    #[test]
    fn test_login_message_roundtrip() {
        let msg = ControlMessage::Login {
            client_version: 0x02010495, // 2.1.4951
            machine_id: 0x00aabbcc,
            session_token: 1,
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_login_response_roundtrip() {
        let msg = ControlMessage::LoginResponse {
            session_token: 42,
            virtual_ip: Ipv4Addr::new(26, 12, 34, 56),
            node_id: 0x0102030405060708,
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_join_network_roundtrip() {
        let hash = hash_network_password("secret123");
        assert_eq!(hash.len(), 20); // SHA-1 / CALG_SHA1 0x8004
        let msg = ControlMessage::JoinNetwork {
            network_name: "NetFriends".to_string(),
            password_hash: hash.to_vec(),
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_peer_info_roundtrip() {
        let msg = ControlMessage::PeerInfo {
            node_id: 0xdeadbeefcafebabe,
            virtual_ip: Ipv4Addr::new(26, 100, 200, 1),
            status: PeerStatus::Online,
            last_seen_ms: 1700000000000,
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_keepalive_roundtrip() {
        let msg = ControlMessage::Keepalive {
            session_token: 99,
            timestamp_ms: 1730480000000,
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_management_op_code_constants() {
        assert_eq!(TAG_MANAGE_NETWORK.0, 0x0100031f);
        assert_eq!(TAG_NETWORK_RESPONSE.0, 0x01000320);
        assert_eq!(TAG_NETWORK_ACTION.0, 0x0100030c);
        assert_eq!(TAG_MANAGE_CONTAINER.0, 0x00001319);
        assert_eq!(TAG_MANAGE_NETWORK.tlv_type(), TlvType::U32);
        assert_eq!(TAG_NETWORK_ACTION.tlv_type(), TlvType::U32);
        assert_eq!(TAG_REQUEST_ID.tlv_type(), TlvType::U64);
        assert_eq!(TAG_CONTEXT.tlv_type(), TlvType::U32);
        assert_eq!(TAG_NID.tlv_type(), TlvType::Guid);
        assert_eq!(TAG_RID.tlv_type(), TlvType::U64);
        assert_eq!(TAG_ROLE.tlv_type(), TlvType::U32);
    }

    #[test]
    fn test_network_action_enum_mapping() {
        assert_eq!(NetworkActionCode::from(1), NetworkActionCode::Create);
        assert_eq!(NetworkActionCode::from(2), NetworkActionCode::Join);
        assert_eq!(NetworkActionCode::from(3), NetworkActionCode::Leave);
        assert_eq!(NetworkActionCode::from(4), NetworkActionCode::Kick);
        assert_eq!(NetworkActionCode::from(7), NetworkActionCode::Delete);
        assert_eq!(NetworkActionCode::from(8), NetworkActionCode::PromoteAdmin);
        assert_eq!(NetworkActionCode::from(9), NetworkActionCode::DemoteAdmin);
        assert_eq!(NetworkActionCode::from(99), NetworkActionCode::Unknown(99));
        assert_eq!(u32::from(NetworkActionCode::Create), 1);
        assert_eq!(u32::from(NetworkActionCode::DemoteAdmin), 9);
    }

    #[test]
    fn test_network_role_enum_mapping() {
        assert_eq!(NetworkRole::from(0), NetworkRole::Pending);
        assert_eq!(NetworkRole::from(1), NetworkRole::Member);
        assert_eq!(NetworkRole::from(2), NetworkRole::Admin);
        assert_eq!(NetworkRole::from(99), NetworkRole::Unknown(99));
        assert_eq!(u32::from(NetworkRole::Pending), 0);
        assert_eq!(u32::from(NetworkRole::Admin), 2);
    }

    #[test]
    fn test_management_network_roundtrip() {
        let mut nid = [0u8; 16];
        nid[0] = 0xab;
        let msg = ControlMessage::ManageNetwork {
            action: NetworkActionCode::Create,
            request_id: 42,
            context: 7,
            nid,
            role: NetworkRole::Member,
            rid: None,
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_management_response_roundtrip() {
        let mut nid = [0u8; 16];
        nid[5] = 0xcd;
        let msg = ControlMessage::ManageNetworkResponse {
            action: NetworkActionCode::PromoteAdmin,
            request_id: 42,
            context: 7,
            nid,
            role: NetworkRole::Admin,
            rid: Some(100),
            success: true,
        };

        let bytes = msg.to_bytes();
        let parsed = ControlMessage::parse(&bytes).unwrap();
        assert_eq!(msg, parsed);
    }

    #[test]
    fn test_management_validation_rejects_zero_request_id() {
        let mut nid = [0u8; 16];
        nid[0] = 0x01;
        let msg = ControlMessage::ManageNetwork {
            action: NetworkActionCode::Create,
            request_id: 0,
            context: 7,
            nid,
            role: NetworkRole::Member,
            rid: None,
        };
        let bytes = msg.to_bytes();
        assert!(ControlMessage::parse(&bytes).is_err());
    }

    #[test]
    fn test_management_validation_rejects_zero_context() {
        let mut nid = [0u8; 16];
        nid[0] = 0x01;
        let msg = ControlMessage::ManageNetwork {
            action: NetworkActionCode::Create,
            request_id: 42,
            context: 0,
            nid,
            role: NetworkRole::Member,
            rid: None,
        };
        let bytes = msg.to_bytes();
        assert!(ControlMessage::parse(&bytes).is_err());
    }

    #[test]
    fn test_management_validation_rejects_zero_nid() {
        let msg = ControlMessage::ManageNetwork {
            action: NetworkActionCode::Create,
            request_id: 42,
            context: 7,
            nid: [0u8; 16],
            role: NetworkRole::Member,
            rid: None,
        };
        let bytes = msg.to_bytes();
        assert!(ControlMessage::parse(&bytes).is_err());
    }

    #[test]
    fn test_management_validation_rejects_zero_rid_when_present() {
        let mut nid = [0u8; 16];
        nid[0] = 0x01;
        let msg = ControlMessage::ManageNetwork {
            action: NetworkActionCode::Kick,
            request_id: 42,
            context: 7,
            nid,
            role: NetworkRole::Member,
            rid: Some(0),
        };
        let bytes = msg.to_bytes();
        assert!(ControlMessage::parse(&bytes).is_err());
    }

    fn wire_text(text: &str) -> Vec<u8> {
        let mut wire: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
        wire.extend([0, 1]);
        wire
    }

    /// The layouts of the search are the ones that the official service took and sent.
    #[test]
    fn the_search_of_public_networks() {
        let search = PublicSearch {
            id: 7,
            cursor: 3,
            text_value: "né".to_string(),
        };
        let sent = raw_records(&search.encode().unwrap()).unwrap();
        assert_eq!(sent[0], (CLIENT_DIRECTION.0, vec![0, 0, 0, 43]));
        assert_eq!(sent[1].0, 0x1332);
        assert_eq!(
            raw_records(&sent[1].1).unwrap(),
            [
                (0x02000340, 7u64.to_be_bytes().to_vec()),
                (0x0200030F, 3u64.to_be_bytes().to_vec()),
                (0x03000306, wire_text("né")),
            ]
        );

        let found = |name: &[u8], total: u32| {
            let mut fields = raw_u32(0x01000341, total);
            fields.extend(raw_buffer(0x03000306, name));
            raw_buffer(0x1333, &fields)
        };
        let mut result = raw_u64(0x02000340, 7);
        result.extend(raw_u64(0x0200030F, 9));
        result.extend(raw_u32(0x01000341, 150));
        result.extend(found(&wire_text("Game A"), 163));
        result.extend(found(&[0, 7, 0, 1], 5));
        result.extend(found(&wire_text("Game B"), 2));
        let mut answer = raw_u32(SERVER_DIRECTION.0, 45);
        answer.extend(raw_buffer(0x1334, &result));
        let ServerMessage::PublicNetworks(read) = ServerMessage::from_bytes(&answer).unwrap()
        else {
            panic!("not the public networks");
        };
        assert_eq!((read.id, read.cursor), (7, 9));
        let names: Vec<_> = read
            .networks_list
            .iter()
            .map(|n| (n.name.as_str(), n.member_total))
            .collect();
        assert_eq!(names, [("Game A", 163), ("Game B", 2)]);
    }

    #[test]
    fn a_network_record_says_what_its_administrators_chose() {
        let record = |tag: u32, more: Vec<u8>| {
            let mut fields = raw_buffer(TAG_NID.0, &[3; 16]);
            fields.extend(more);
            fields.extend(raw_buffer(0x03000306, &wire_text("net")));
            raw_buffer(tag, &fields)
        };
        let mut role = raw_u32(TAG_ROLE.0, 0);
        role.extend(raw_u32(0x010003A3, 0x31));
        let snapshot = raw_buffer(0x1316, &record(0x1315, role));
        let networks = Networks::from_tlv(&TlvMessage::parse(&snapshot).unwrap()).unwrap();
        let network = &networks.networks_list[0];
        assert_eq!(network.role, Some(NetworkRole::Pending));
        assert!(network.options.ask_to_join && !network.options.closed);
        assert!(network.flags.off && !network.flags.muted);

        // The same, with one field for each option, and what a member did for itself.
        let mut changes = record(0x1329, raw_buffer(0x0B000323, &[1]));
        let mut member = raw_buffer(TAG_NID.0, &[3; 16]);
        member.extend(raw_u64(TAG_RID.0, 5));
        member.extend(raw_u64(TAG_RID.0, 6));
        member.extend(raw_u32(TAG_ROLE.0, 1));
        member.extend(raw_u32(0x010003A4, 2));
        changes.extend(raw_buffer(0x1318, &member));
        let mut blocked = raw_u64(TAG_RID.0, 5);
        blocked.extend(raw_u32(0x010003A0, 2));
        changes.extend(raw_buffer(0x1355, &blocked));
        let mut deleted = raw_buffer(TAG_NID.0, &[3; 16]);
        deleted.extend(raw_u64(TAG_RID.0, 6));
        changes.extend(raw_buffer(0x132E, &deleted));
        let message = raw_buffer(0x131F, &changes);
        let read = NetworksChanges::from_tlv(&TlvMessage::parse(&message).unwrap()).unwrap();
        assert_eq!(read.dropped, 0);
        let [NetworkChange::NetworkUpsert(network), NetworkChange::RoleEvent(member), blocked, deleted] =
            read.changes.as_slice()
        else {
            panic!("other changes: {read:?}");
        };
        assert!(network.options.closed && !network.options.ask_to_join);
        assert_eq!(member.target, 5);
        assert!(member.flags.off && !member.flags.muted);
        assert_eq!(
            *blocked,
            NetworkChange::Blocked {
                rid: 5,
                blocked: true
            }
        );
        assert_eq!(*deleted, NetworkChange::NetworkDeleted([3; 16]));
    }

    #[test]
    fn a_management_answer_can_hold_its_subject_in_a_nested_record() {
        let mut request = ManageNetworkRequest {
            action: NetworkActionCode::ApproveMember,
            request_id: 7,
            context: 8,
            nid: [3; 16],
            name: String::new(),
            rid: Some(5),
            enable: None,
            settings: None,
        };
        let answer = |action: u32, tag: u32, rid: Option<u64>| {
            let mut subject = raw_buffer(TAG_NID.0, &[3; 16]);
            if let Some(rid) = rid {
                subject.extend(raw_u64(TAG_RID.0, rid));
            }
            let mut body = raw_u32(TAG_NETWORK_ACTION.0, action);
            body.extend(raw_u64(TAG_REQUEST_ID.0, 7));
            body.extend(raw_u32(TAG_CONTEXT.0, 8));
            body.extend(raw_buffer(tag, &subject));
            let message = raw_buffer(0x131A, &body);
            NetworkResponse::from_tlv(&TlvMessage::parse(&message).unwrap()).unwrap()
        };
        assert_eq!(
            answer(5, 0x1318, Some(5)).check_management(&request),
            Some(NetworkResponseOutcome::Completed)
        );
        assert_eq!(
            answer(5, 0x1318, Some(6)).check_management(&request),
            None,
            "the answer is about another device"
        );
        request.action = NetworkActionCode::UpdateNetwork;
        request.rid = None;
        request.settings = Some(NetworkSettings {
            ask_to_join: true,
            closed: false,
            verifier: Some(vec![1, 2]),
        });
        assert_eq!(
            answer(6, 0x1329, None).check_management(&request),
            Some(NetworkResponseOutcome::Completed)
        );
        let sent = raw_records(&request.encode_management().unwrap()).unwrap();
        let body = raw_records(&sent[1].1).unwrap();
        assert_eq!(body.last().unwrap().0, 0x1329);
        let tags: Vec<_> = raw_records(&body.last().unwrap().1)
            .unwrap()
            .iter()
            .map(|(tag, _)| *tag)
            .collect();
        assert_eq!(
            tags,
            [0x0D000309, 0x0B000308, 0x0B000323, 0x0B00031C, 0x0A000307]
        );
    }

    #[test]
    fn test_networks_changes_from_tlv() {
        let mut nid = [0u8; 16];
        nid[0] = 0xab;
        let up_inner: Vec<u8> = raw_buffer(0x0D000309, &nid)
            .into_iter()
            .chain(raw_u64(0x020001E1, 100))
            .chain(raw_u32(0x0100030A, 1))
            .collect();
        let mut nid2 = [0u8; 16];
        nid2[1] = 0xcd;
        let event_inner: Vec<u8> = raw_u64(0x020001E1, 200)
            .into_iter()
            .chain(raw_buffer(0x0D000309, &nid2))
            .chain(raw_u32(0x0100030A, 2))
            .collect();
        let deleted_inner = vec![0x11u8; 16];
        let changes_container: Vec<u8> = raw_buffer(0x0000131E, &up_inner)
            .into_iter()
            .chain(raw_buffer(0x00001318, &event_inner))
            .chain(raw_buffer(0x0000132E, &deleted_inner))
            .collect();
        let msg_bytes = raw_buffer(0x0000131F, &changes_container);
        let msg = TlvMessage::parse(&msg_bytes).unwrap();
        let parsed = NetworksChanges::from_tlv(&msg).unwrap();
        assert_eq!(parsed.changes.len(), 3);
        assert_eq!(parsed.dropped, 0);
        assert_eq!(parsed.first_error, None);
    }

    #[test]
    fn an_approval_brings_the_members_like_a_change() {
        let mut member = raw_buffer(TAG_NID.0, &[3; 16]);
        member.extend(raw_u64(TAG_RID.0, 100));
        member.extend(raw_u32(TAG_ROLE.0, 2));
        let mut message = raw_u32(SERVER_DIRECTION.0, 42);
        message.extend(raw_buffer(0x131F, &raw_buffer(0x131E, &member)));
        let ServerMessage::NetworksChanges(read) = ServerMessage::from_bytes(&message).unwrap()
        else {
            panic!("not a change");
        };
        assert!(matches!(
            read.changes.as_slice(),
            [NetworkChange::MemberUpsert(m)] if m.rid == 100 && m.role == Some(NetworkRole::Admin)
        ));
    }

    #[test]
    fn an_offer_does_not_print_its_secret() {
        let offer = NewConnection {
            cid: 7,
            rid: 8,
            secret: crate::peer::secret::PeerSecret::new(b"synthetic-offer".to_vec()).unwrap(),
        };
        let text = format!("{offer:?}");
        assert!(text.contains("redacted"), "{text}");
        assert!(!text.contains("synthetic-offer"), "{text}");
    }

    #[test]
    fn test_registered_reference_vector() {
        let bytes = hex("0000000401000320000000080000009a0000123300000008020001e10000014a2b3c4d5e00000004010003051a2b3c4d000000160300030400420061006e0063006100640061002d0030003700010000001009000305fdfd000000000000000000001a2b3c4d000000200a0001c8a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf00000018030001e2003200300033002e0030002e003100310033002e00340001");
        let msg = TlvMessage::parse(&bytes).unwrap();
        let reg = Registered::from_tlv(&msg).unwrap();
        assert_eq!(reg.rid, 0x0000014a2b3c4d5e);
        assert_eq!(reg.vip, [26, 43, 60, 77]);
        assert_eq!(reg.name, "Bancada-07");
        assert_eq!(reg.home_server, [203, 0, 113, 4]);
        assert_eq!(
            reg.companion,
            hex("fdfd000000000000000000001a2b3c4d").as_slice()
        );
        assert_eq!(
            reg.credential,
            hex("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf")
        );
    }

    #[test]
    fn test_login_complete_reference_vector() {
        let bytes = hex("000000040100032000000015000000040100025b00000c1d00000028000013400000000c0e00036c3230332e302e3131332e35000000000c0e00036c3230332e302e3131332e3600");
        let msg = TlvMessage::parse(&bytes).unwrap();
        let lc = LoginComplete::from_tlv(&msg).unwrap();
        assert_eq!(lc.server_id, Some(0xc1d));
        assert_eq!(lc.ues, vec![[203, 0, 113, 5], [203, 0, 113, 6]]);
    }

    #[test]
    fn test_networks_reference_vector() {
        let bytes = hex("0000000401000320000000260000010e0000131600000004010003051a2b3c4d0000001009000305fdfd000000000000000000001a2b3c4d0000003c00001315000000100d0003095f3a9c10e2b74d0a8c6e11f0a2b3c4d50000001003000306004f0066006900630069006e00610001000000040100030a00000002000000620000131700000008020001e10000010000abcdef0000001203000304004e006f007400650062006f006f006b000100000004010003051a0a0b0c00000018030001c9003200300033002e0030002e003100310033002e0034000100000004010003a000000001000000340000131800000008020001e10000010000abcdef000000100d0003095f3a9c10e2b74d0a8c6e11f0a2b3c4d5000000040100030a00000001");
        let msg = TlvMessage::parse(&bytes).unwrap();
        let networks = Networks::from_tlv(&msg).unwrap();
        assert!(networks.carries_own_vip());
        assert_eq!(networks.vip, Some([26, 43, 60, 77]));
        assert_eq!(
            networks.companion,
            Some(hex("fdfd000000000000000000001a2b3c4d").try_into().unwrap())
        );
    }

    #[test]
    fn test_login_payload_reference_vector_register() {
        let expected = hex("000000040100031f0000001400000004010003e00000000b000000360000122f000000040100023b0000001f000000040100025a00000000000000160300030400420061006e0063006100640061002d0030003700010000002a0000128600000004010001ec0000000800000016030001ed0032002e0031002e0034003900350031002e00310001");
        let actual = build_login_payload("Bancada-07", 3, 0, None).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_login_payload_reference_vector_attach() {
        let expected = hex("000000040100031f0000001400000004010003e00000000b000000360000122f000000040100023b0000001f000000040100025a00000000000000160300030400420061006e0063006100640061002d0030003700010000002a0000128600000004010001ec0000000800000016030001ed0032002e0031002e0034003900350031002e00310001000000780000133100000004010003370000000a000000040100033800000000000000040100033900004a65000000040100033a00000000000000040b00033b00000000000000040b00039f0000000100000004010003c80000000000000004010003c900008664000000040b00033c0000000100000004010003dc0000000100000004010003430000002a");
        let actual = build_login_payload("Bancada-07", 4, 42, None).unwrap();
        assert_eq!(actual, expected);
    }

    #[test]
    fn test_heartbeat_reference_vector() {
        let mut enc = TlvEncoder::new();
        enc.message(CLIENT_DIRECTION, ClientOp::Heartbeat as u32)
            .unwrap();
        assert_eq!(enc.into_inner(), hex("000000040100031f00000004"));
    }

    #[test]
    fn out_of_range_integers_are_not_truncated() {
        for (wire, expected) in [(0x2b67, Some(0x2b67)), (0x1_0000, None), (0, None)] {
            let mut enc = TlvEncoder::new();
            enc.message(SERVER_DIRECTION, ServerOp::UdpCandidates as u32)
                .unwrap();
            enc.int64(TAG_CID, 9).unwrap();
            enc.open(TAG_REMOTE_UDP_CANDIDATES).unwrap();
            enc.int32(TAG_NONCE, wire).unwrap();
            enc.close().unwrap();
            let ServerMessage::UdpCandidates(decoded) =
                ServerMessage::from_bytes(&enc.into_inner()).unwrap()
            else {
                panic!("expected op 29");
            };
            assert_eq!(decoded.nonce, expected, "{wire:#x}");
        }
        let mut enc = TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::JoinStep as u32)
            .unwrap();
        enc.open(TAG_JOIN_REQUEST).unwrap();
        enc.int64(TAG_REQUEST_ID, 1).unwrap();
        enc.int32(TAG_SEQUENCE, 1).unwrap();
        enc.int64(TAG_JOIN_STATUS, 0x1_0000_0000).unwrap();
        enc.close().unwrap();
        let ServerMessage::JoinStep(step) = ServerMessage::from_bytes(&enc.into_inner()).unwrap()
        else {
            panic!("expected the join step");
        };
        assert!(step.refused.is_some());
    }

    #[test]
    fn test_op41_presence_uses_member_state() {
        let event = |tag, value| {
            let mut entries = raw_u64(TAG_RID.0, 5002);
            entries.extend(raw_u32(tag, value));
            let mut encoded = raw_u32(SERVER_DIRECTION.0, ServerOp::NetworksChanges as u32);
            encoded.extend(raw_buffer(TAG_CHANGES.0, &raw_buffer(0x00001366, &entries)));
            ServerMessage::from_bytes(&encoded)
        };
        for presence in [0, 1, 5] {
            let ServerMessage::NetworksChanges(nc) = event(0x010003A0, presence).unwrap() else {
                panic!("expected op 41");
            };
            assert_eq!(
                nc.changes,
                [NetworkChange::Presence {
                    rid: 5002,
                    presence
                }]
            );
        }
        let ServerMessage::NetworksChanges(unreadable) = event(TAG_PEER_STATUS.0, 0).unwrap()
        else {
            panic!("expected op 41");
        };
        assert!(unreadable.changes.is_empty());
        assert_eq!(unreadable.dropped, 1);
    }

    #[test]
    fn test_op41_member_upsert_reads_peer_from_flat_body() {
        let mut nid = [0u8; 16];
        for (i, b) in nid.iter_mut().enumerate() {
            *b = 0x5f + i as u8;
        }
        let notebook_text = {
            let mut u: Vec<u8> = "Notebook2"
                .encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect();
            u.extend_from_slice(&[0x00, 0x01]);
            u
        };
        let server_text = {
            let mut u: Vec<u8> = "203.0.113.4"
                .encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect();
            u.extend_from_slice(&[0x00, 0x01]);
            u
        };
        let up_inner: Vec<u8> = raw_buffer(TAG_NID.0, &nid)
            .into_iter()
            .chain(raw_u32(TAG_ROLE.0, 1))
            .chain(raw_u64(TAG_RID.0, 0x0000_0100_00ab_cdef))
            .chain(raw_buffer(TAG_NODE_NAME.0, &notebook_text))
            .chain(raw_u32(TAG_VIP.0, 0x1a0a_0b0c))
            .chain(raw_buffer(TAG_SERVER_TEXT.0, &server_text))
            .chain(raw_u32(TAG_PRESENCE.0, 1))
            .collect();
        let msg_bytes: Vec<u8> = raw_u32(SERVER_DIRECTION.0, ServerOp::NetworksChanges as u32)
            .into_iter()
            .chain(raw_buffer(
                TAG_CHANGES.0,
                &raw_buffer(TAG_MEMBER_UPSERT.0, &up_inner),
            ))
            .collect();

        let msg = ServerMessage::from_bytes(&msg_bytes).expect("valid op 41");
        let ServerMessage::NetworksChanges(nc) = msg else {
            panic!("expected NetworksChanges");
        };
        assert_eq!(nc.changes.len(), 1, "the change must not be dropped");
        let NetworkChange::MemberUpsert(up) = &nc.changes[0] else {
            panic!("expected MemberUpsert, got {:?}", nc.changes[0]);
        };
        assert_eq!(up.rid, 0x0000_0100_00ab_cdef);
        assert_eq!(up.nid, nid);
        let peer = up
            .peer
            .as_ref()
            .expect("the peer must be read from the body");
        assert_eq!(peer.rid, 0x0000_0100_00ab_cdef);
        assert_eq!(peer.name, "Notebook2");
        assert_eq!(peer.vip, Some([0x1a, 0x0a, 0x0b, 0x0c]));
        assert_eq!(peer.server, Some([203, 0, 113, 4]));
        assert_eq!(peer.presence, Some(1));
    }

    #[test]
    fn test_op41_upsert_without_vip_has_no_peer() {
        let mut nid = [0u8; 16];
        for (i, b) in nid.iter_mut().enumerate() {
            *b = 0x11 + i as u8;
        }
        let up_inner: Vec<u8> = raw_buffer(TAG_NID.0, &nid)
            .into_iter()
            .chain(raw_u64(TAG_RID.0, 42))
            .collect();
        let msg_bytes: Vec<u8> = raw_u32(SERVER_DIRECTION.0, ServerOp::NetworksChanges as u32)
            .into_iter()
            .chain(raw_buffer(
                TAG_CHANGES.0,
                &raw_buffer(TAG_MEMBER_UPSERT.0, &up_inner),
            ))
            .collect();

        let msg = ServerMessage::from_bytes(&msg_bytes).expect("valid op 41");
        let ServerMessage::NetworksChanges(nc) = msg else {
            panic!("expected NetworksChanges");
        };
        let NetworkChange::MemberUpsert(up) = &nc.changes[0] else {
            panic!("expected MemberUpsert");
        };
        assert!(up.peer.is_none(), "without 0x01000305 there is no peer");
    }

    #[test]
    fn test_op23_relay_offer_anonymity_and_256_byte_ticket() {
        let host_text = {
            let mut u: Vec<u8> = "203.0.113.7"
                .encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect();
            u.extend_from_slice(&[0x00, 0x01]);
            u
        };
        let mut ticket = Vec::with_capacity(RELAY_TICKET_LEN);
        for i in 0..RELAY_TICKET_LEN {
            ticket.push((i % 251) as u8);
        }
        let offer_inner: Vec<u8> = raw_buffer(TAG_RELAY_HOST.0, &host_text)
            .into_iter()
            .chain(raw_u32(TAG_RELAY_PORT.0, 17302))
            .chain(raw_buffer(TAG_TICKET.0, &ticket))
            .collect();
        let msg_bytes: Vec<u8> = raw_u64(TAG_CID.0, 0x0102_0304_0506_0708)
            .into_iter()
            .chain(raw_buffer(TAG_RELAY_OFFER.0, &offer_inner))
            .collect();

        let msg_bytes: Vec<u8> = raw_u32(SERVER_DIRECTION.0, ServerOp::RelayOffer as u32)
            .into_iter()
            .chain(msg_bytes)
            .collect();
        let msg = ServerMessage::from_bytes(&msg_bytes).expect("valid op 23");
        let ServerMessage::RelayOffer(o) = msg else {
            panic!("expected RelayOffer");
        };
        assert_eq!(o.cid, 0x0102_0304_0506_0708);
        assert_eq!(o.destination.port(), 17302);
        assert_eq!(
            o.destination.ip(),
            std::net::IpAddr::V4([203, 0, 113, 7].into())
        );
        assert_eq!(o.ticket.len(), RELAY_TICKET_LEN);
        assert_eq!(o.ticket, ticket);
    }

    #[test]
    fn test_op23_rejects_255_byte_ticket() {
        let host_text = {
            let mut u: Vec<u8> = "10.0.0.1"
                .encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect();
            u.extend_from_slice(&[0x00, 0x01]);
            u
        };
        let ticket = vec![0x7bu8; RELAY_TICKET_LEN - 1];
        let offer_inner: Vec<u8> = raw_buffer(TAG_RELAY_HOST.0, &host_text)
            .into_iter()
            .chain(raw_u32(TAG_RELAY_PORT.0, 17302))
            .chain(raw_buffer(TAG_TICKET.0, &ticket))
            .collect();
        let msg_bytes: Vec<u8> = raw_u64(TAG_CID.0, 7)
            .into_iter()
            .chain(raw_buffer(TAG_RELAY_OFFER.0, &offer_inner))
            .collect();
        let msg = TlvMessage::parse(&msg_bytes).expect("valid structure");
        let error_code = RelayOffer::from_tlv(&msg).expect_err("255 bytes must be refused");
        assert!(
            error_code.to_string().contains("expected 256"),
            "{error_code}"
        );
    }

    #[test]
    fn test_op23_rejects_port_zero() {
        let host_text = {
            let mut u: Vec<u8> = "10.0.0.1"
                .encode_utf16()
                .flat_map(u16::to_be_bytes)
                .collect();
            u.extend_from_slice(&[0x00, 0x01]);
            u
        };
        let offer_inner: Vec<u8> = raw_buffer(TAG_RELAY_HOST.0, &host_text)
            .into_iter()
            .chain(raw_u32(TAG_RELAY_PORT.0, 0))
            .chain(raw_buffer(TAG_TICKET.0, &vec![1u8; RELAY_TICKET_LEN]))
            .collect();
        let msg_bytes: Vec<u8> = raw_u64(TAG_CID.0, 7)
            .into_iter()
            .chain(raw_buffer(TAG_RELAY_OFFER.0, &offer_inner))
            .collect();
        let msg = TlvMessage::parse(&msg_bytes).expect("valid structure");
        assert!(RelayOffer::from_tlv(&msg).is_err(), "port 0 is invalid");
    }

    #[test]
    fn test_op23_roundtrip_through_container() {
        let original = RelayOffer {
            cid: 99,
            destination: std::net::SocketAddr::from((
                std::net::Ipv4Addr::new(198, 51, 100, 9),
                17302,
            )),
            ticket: vec![0xab; RELAY_TICKET_LEN],
        };
        let bytes = original.as_bytes();
        let bytes: Vec<u8> = raw_u32(SERVER_DIRECTION.0, ServerOp::RelayOffer as u32)
            .into_iter()
            .chain(bytes)
            .collect();
        let msg = ServerMessage::from_bytes(&bytes).expect("valid round trip");
        let ServerMessage::RelayOffer(round_trip) = msg else {
            panic!("expected RelayOffer");
        };
        assert_eq!(round_trip.cid, original.cid);
        assert_eq!(round_trip.destination, original.destination);
        assert_eq!(round_trip.ticket, original.ticket);
    }

    #[test]
    fn test_op41_unknown_tag_is_not_read() {
        let factory_tag: u32 = 0x0100_031B;
        let ref_peer: u32 = 0x0000_1317;
        assert_eq!(factory_tag & 0xFF00_0000, 0x0100_0000);
        assert_eq!(ref_peer & 0xFF00_0000, 0x0000_0000);
        assert_ne!(factory_tag, ref_peer);
    }

    #[test]
    fn test_redirect_nested_container() {
        let mut enc = TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::Redirect as u32)
            .expect("opcode");
        enc.open(TAG_REDIRECT).expect("open redirect");
        enc.open(TAG_SERVER_ADDRESS).expect("open address");
        enc.text(TAG_SERVER_TEXT, "203.0.113.9")
            .expect("server text");
        let _ = enc.close();
        let _ = enc.close();
        let bytes = enc.into_inner();

        let red = ServerMessage::from_bytes(&bytes).expect("valid redirect");
        match red {
            ServerMessage::Redirect(r) => assert_eq!(r.ip, [203, 0, 113, 9]),
            other_one => panic!("expected Redirect, got {other_one:?}"),
        }
    }

    #[test]
    fn test_redirect_refused_without_container() {
        let mut enc = TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::Redirect as u32)
            .expect("opcode");
        let bytes = enc.into_inner();
        assert!(Redirect::from_tlv(&TlvMessage::parse(&bytes).expect("valid")).is_err());
    }

    #[test]
    fn test_redirect_does_not_mistake_opcode_for_address() {
        let mut enc = TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::Redirect as u32)
            .expect("opcode");
        enc.open(TAG_REDIRECT).expect("open");
        enc.open(TAG_SERVER_ADDRESS).expect("open address");
        enc.text(TAG_SERVER_TEXT, "10.0.0.1").expect("text");
        let _ = enc.close();
        let _ = enc.close();
        let bytes = enc.into_inner();
        let msg = TlvMessage::parse(&bytes).expect("valid");
        assert_eq!(
            msg.get_u32(CLIENT_DIRECTION),
            None,
            "the client direction must not carry the address"
        );
        assert!(Redirect::from_tlv(&msg).is_ok());
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    const TEST_CID: u64 = 0x1122_3344_5566_7788;

    fn utf16(text_value: &str) -> Vec<u8> {
        let mut v = Vec::new();
        for u in text_value.encode_utf16() {
            v.extend_from_slice(&u.to_be_bytes());
        }
        v.extend_from_slice(&[0, 1]);
        v
    }

    #[test]
    fn test13_13_tcp_request_without_listeners() {
        let bytes = build_tcp_candidates(TEST_CID, &[]).expect("plain tcp request");
        assert_eq!(
            bytes,
            hex("000000040100031f0000000200000008020001c111223344556677 88"
                .replace(' ', "")
                .as_str())
        );
    }

    #[test]
    fn test13_13_tcp_request_with_listener() {
        let listener = "198.51.100.20:40123"
            .parse::<std::net::SocketAddr>()
            .unwrap();
        let bytes = build_tcp_candidates(TEST_CID, &[listener]).expect("tcp announcement");
        let mut want = hex(concat!(
            "00000004",
            "0100031f",
            "00000002",
            "00000008",
            "020001c1",
            "1122334455667788",
            "00000038",
            "00001230",
            "00000030",
            "0000127d",
            "0000001c",
            "030001c2"
        ));
        want.extend_from_slice(&utf16("198.51.100.20"));
        want.extend_from_slice(&hex("00000004010001c300009cbb"));
        assert_eq!(bytes, want);
    }

    #[test]
    fn test13_13_udp_announcement_with_nonce() {
        let local = "198.51.100.20:51000"
            .parse::<std::net::SocketAddr>()
            .unwrap();
        let bytes =
            build_udp_announcement(TEST_CID, &[local], Some(0x2b67)).expect("udp announcement");
        let mut want = hex(concat!(
            "00000004",
            "0100031f",
            "0000001c",
            "00000008",
            "020001c1",
            "1122334455667788",
            "00000044",
            "0000127b",
            "00000030",
            "0000127d",
            "0000001c",
            "030001c2"
        ));
        want.extend_from_slice(&utf16("198.51.100.20"));
        want.extend_from_slice(&hex("00000004010001c30000c738"));
        want.extend_from_slice(&hex("000000040100020a00002b67"));
        assert_eq!(bytes, want);
    }

    #[test]
    fn test13_13_udp_announcement_without_nonce() {
        let local = "198.51.100.20:51000"
            .parse::<std::net::SocketAddr>()
            .unwrap();
        let bytes =
            build_udp_announcement(TEST_CID, &[local], None).expect("initiator udp announcement");
        let mut want = hex(concat!(
            "00000004",
            "0100031f",
            "0000001c",
            "00000008",
            "020001c1",
            "1122334455667788",
            "00000038",
            "0000127b",
            "00000030",
            "0000127d",
            "0000001c",
            "030001c2"
        ));
        want.extend_from_slice(&utf16("198.51.100.20"));
        want.extend_from_slice(&hex("00000004010001c30000c738"));
        assert_eq!(bytes, want);
    }

    #[test]
    fn test13_13_mapped_announcement() {
        let bytes = build_mapped_announcement(
            TEST_CID,
            std::net::Ipv4Addr::new(198, 51, 100, 77),
            61001,
            Some(0x2b67),
        )
        .expect("mapped announcement");
        let mut want = hex(concat!(
            "00000004",
            "0100031f",
            "00000003",
            "00000008",
            "020001c1",
            "1122334455667788",
            "00000054",
            "00001231",
            "0000001c",
            "030001c4"
        ));
        want.extend_from_slice(&utf16("198.51.100.77"));
        want.extend_from_slice(&hex(concat!(
            "00000004", "010001c5", "0000ee49", "00000004", "0b0001dc", "00000000", "00000004",
            "0b0001db", "00000000", "00000004", "0100020a", "00002b67"
        )));
        assert_eq!(bytes, want);
    }

    #[test]
    fn test_tcp_candidates_roundtrip_reference_format() {
        let cid = TEST_CID;
        let one = "198.51.100.20:40123"
            .parse::<std::net::SocketAddr>()
            .unwrap();
        let two = "203.0.113.4:41000".parse::<std::net::SocketAddr>().unwrap();
        let original = TcpCandidates {
            cid,
            candidates: vec![one, two],
        };
        let bytes = original.as_bytes();
        let msg = TlvMessage::parse(&bytes).expect("valid");
        let round_trip = TcpCandidates::from_tlv(&msg).expect("round trip");
        assert_eq!(round_trip, original);
    }

    #[test]
    fn unusable_candidates_are_skipped_and_mapped_addresses_normalized() {
        let mut enc = crate::protocol::tlv::TlvEncoder::new();
        for (ip, port) in [
            ("198.51.100.20", 65_536 + 22),
            ("198.51.100.20", 0),
            ("0.0.0.0", 40_000),
            ("224.0.0.1", 40_000),
            ("::ffff:198.51.100.21", 40_001),
            ("198.51.100.20", 40_002),
        ] {
            enc.open(TAG_CANDIDATE).unwrap();
            enc.text(TAG_CANDIDATE_IP, ip).unwrap();
            enc.int32(TAG_CANDIDATE_PORT, port).unwrap();
            enc.close().unwrap();
        }
        let candidates = read_candidates(&enc.into_inner(), TAG_CANDIDATE_IP, TAG_CANDIDATE_PORT);
        let expected: Vec<SocketAddr> = ["198.51.100.21:40001", "198.51.100.20:40002"]
            .iter()
            .map(|a| a.parse().unwrap())
            .collect();
        assert_eq!(candidates, expected);
    }

    #[test]
    fn test_tcp_candidates_without_container_is_empty() {
        let mut enc = crate::protocol::tlv::TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::TcpCandidates as u32)
            .unwrap();
        enc.int64(TAG_CID, TEST_CID).unwrap();
        let msg = TlvMessage::parse(&enc.into_inner()).unwrap();
        let decoded = TcpCandidates::from_tlv(&msg).unwrap();
        assert!(decoded.candidates.is_empty());
    }

    #[test]
    fn test_udp_candidates_roundtrip_and_without_container() {
        let cid = TEST_CID;
        let one = "198.51.100.20:51000"
            .parse::<std::net::SocketAddr>()
            .unwrap();
        let original = UdpCandidates {
            cid,
            candidates: vec![one],
            nonce: Some(0x2b67),
        };
        let msg = TlvMessage::parse(&original.as_bytes()).unwrap();
        assert_eq!(UdpCandidates::from_tlv(&msg).unwrap(), original);

        let mut enc = crate::protocol::tlv::TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::UdpCandidates as u32)
            .unwrap();
        enc.int64(TAG_CID, cid).unwrap();
        let msg = TlvMessage::parse(&enc.into_inner()).unwrap();
        let decoded = UdpCandidates::from_tlv(&msg).unwrap();
        assert!(decoded.candidates.is_empty() && decoded.nonce.is_none());
    }

    #[test]
    fn test_mapped_endpoint_roundtrip() {
        let original = MappedEndpoint {
            cid: TEST_CID,
            endpoint: "198.51.100.77:61001".parse().unwrap(),
            nonce: Some(0x2b67),
        };
        let msg = TlvMessage::parse(&original.as_bytes()).unwrap();
        assert_eq!(MappedEndpoint::from_tlv(&msg).unwrap(), original);
    }

    #[test]
    fn test_constructors_reject_invalid_material() {
        assert!(build_tcp_candidates(0, &[]).is_err());
        assert!(build_udp_announcement(0, &["1.2.3.4:5".parse().unwrap()], None).is_err());
        assert!(build_udp_announcement(TEST_CID, &["1.2.3.4:0".parse().unwrap()], None).is_err());
        assert!(
            build_mapped_announcement(TEST_CID, std::net::Ipv4Addr::new(1, 2, 3, 4), 0, None)
                .is_err()
        );
        assert!(build_mapped_announcement(
            TEST_CID,
            std::net::Ipv4Addr::new(1, 2, 3, 4),
            5000,
            Some(0)
        )
        .is_err());
    }
}

#[cfg(test)]
mod leave_confirmation_tests {
    use super::*;

    #[test]
    fn join_response_carries_snapshot_with_wire_text_name() {
        let nid = [0x3a; 16];
        let mut enc = crate::protocol::tlv::TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::NetworkResponse as u32)
            .unwrap();
        enc.open(TAG_NETWORK_RESPONSE_CONTAINER).unwrap();
        enc.int32(TAG_NETWORK_ACTION, 2).unwrap();
        enc.int64(TAG_REQUEST_ID, 9).unwrap();
        enc.open(TAG_SNAPSHOT_CONTAINER).unwrap();
        enc.open(TAG_NETWORK_CONTAINER).unwrap();
        enc.guid(TAG_NID, &nid).unwrap();
        enc.text(TAG_NETWORK_DISPLAY_NAME, "café net").unwrap();
        enc.int32(TAG_ROLE, 1).unwrap();
        enc.close().unwrap();
        enc.open(TAG_PEER_ENTRY).unwrap();
        enc.int64(TAG_RID, 77).unwrap();
        enc.int32(TAG_VIP, 0x1a01_0203).unwrap();
        enc.text(TAG_NODE_NAME, "peer").unwrap();
        enc.close().unwrap();
        enc.open(TAG_MEMBERSHIP).unwrap();
        enc.guid(TAG_NID, &nid).unwrap();
        enc.int64(TAG_RID, 77).unwrap();
        enc.close().unwrap();
        enc.close().unwrap();
        enc.close().unwrap();
        let ServerMessage::NetworkResponse(response) =
            ServerMessage::from_bytes(&enc.into_inner()).unwrap()
        else {
            panic!("op 37 not recognized");
        };
        let snapshot = response.snapshot.clone().expect("snapshot of op 37");
        assert_eq!(snapshot.memberships.len(), 1);
        assert_eq!(snapshot.peers.len(), 1);
        let network = response
            .network_for_join("café net")
            .expect("requested network in the snapshot");
        assert_eq!((network.nid, network.name.as_str()), (nid, "café net"));
        assert!(response.network_for_join("other").is_none());
    }

    #[test]
    fn direct_network_and_upsert_decode_wire_text() {
        let nid = [0x4b; 16];
        let mut enc = crate::protocol::tlv::TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::NetworkResponse as u32)
            .unwrap();
        enc.open(TAG_NETWORK_RESPONSE_CONTAINER).unwrap();
        enc.int32(TAG_NETWORK_ACTION, 1).unwrap();
        enc.int64(TAG_REQUEST_ID, 5).unwrap();
        enc.open(TAG_NETWORK_CONTAINER).unwrap();
        enc.guid(TAG_NID, &nid).unwrap();
        enc.text(TAG_NETWORK_DISPLAY_NAME, "created").unwrap();
        enc.close().unwrap();
        enc.close().unwrap();
        let ServerMessage::NetworkResponse(response) =
            ServerMessage::from_bytes(&enc.into_inner()).unwrap()
        else {
            panic!("op 37 not recognized");
        };
        assert_eq!(
            response.network.as_ref().map(|r| r.name.as_str()),
            Some("created")
        );
        assert!(response.snapshot.is_none());
        let confirmation = response
            .reconciliation_confirmation()
            .expect("synthetic confirmation");
        let partial = confirmation.snapshot.expect("partial snapshot");
        assert_eq!(partial.networks_list.len(), 1);
        assert!(partial.memberships.is_empty() && partial.peers.is_empty());
        assert!(NetworkResponse::empty()
            .reconciliation_confirmation()
            .is_none());
        assert!(network_name_from_wire(b"ok\x07").is_err());
        assert_eq!(network_name_from_wire(b"raw").unwrap(), "raw");

        let mut enc = crate::protocol::tlv::TlvEncoder::new();
        enc.message(SERVER_DIRECTION, ServerOp::NetworksChanges as u32)
            .unwrap();
        enc.open(TAG_CHANGES).unwrap();
        enc.open(TAG_NETWORK_UPSERT).unwrap();
        enc.guid(TAG_NID, &nid).unwrap();
        enc.text(TAG_NETWORK_DISPLAY_NAME, "new").unwrap();
        enc.close().unwrap();
        enc.close().unwrap();
        let ServerMessage::NetworksChanges(nc) =
            ServerMessage::from_bytes(&enc.into_inner()).unwrap()
        else {
            panic!("op 41 not recognized");
        };
        assert!(nc.has_network("new"), "{:?}", nc.changes);
    }

    #[test]
    fn rename_sends_only_the_name_and_confirms_only_correlated_response() {
        let request = ManageNetworkRequest {
            action: NetworkActionCode::RenameDevice,
            request_id: 17,
            context: 42,
            nid: [0; 16],
            name: "né ✓".to_string(),
            rid: None,
            enable: None,
            settings: None,
        };
        let encoded = request.encode_management().unwrap();
        let message = TlvMessage::parse(&encoded).unwrap();
        assert_eq!(message.get_u32(CLIENT_DIRECTION), Some(52));
        let management = extract_container(&message, TAG_MANAGE_CONTAINER).unwrap();
        assert_eq!(management.get_u32(TAG_NETWORK_ACTION), Some(10));
        assert_eq!(management.get_u64(TAG_REQUEST_ID), Some(17));
        assert_eq!(management.get_u32(TAG_CONTEXT), Some(42));
        assert!(management.get_buffer(TAG_NID).is_none());
        assert_eq!(
            management.get_buffer(TAG_NODE_NAME),
            Some([0, b'n', 0, 0xe9, 0, b' ', 0x27, 0x13, 0, 1].as_slice())
        );

        let mut response = NetworkResponse {
            action: NetworkActionCode::from(10),
            id: 17,
            context: Some(42),
            ..NetworkResponse::empty()
        };
        assert_eq!(
            response.check_management(&request),
            Some(NetworkResponseOutcome::Completed)
        );
        response.context = Some(43);
        assert_eq!(response.check_management(&request), None);
        response.context = Some(42);
        response.id = 18;
        assert_eq!(response.check_management(&request), None);
        response.id = 17;
        response.action = NetworkActionCode::Leave;
        assert_eq!(response.check_management(&request), None);
        response.action = NetworkActionCode::RenameDevice;
        response.error_code = Some(ErrorCode::from(5));
        assert_eq!(
            response.check_management(&request),
            Some(NetworkResponseOutcome::Refused(ErrorCode::from(5)))
        );
    }

    /// The record of a device that asks to join says "online" in the older form. The approval
    /// that follows has no presence at all.
    #[test]
    fn the_older_field_says_whether_a_new_member_is_online() {
        let presence = |online: Option<bool>, bits: Option<u32>| {
            let mut enc = crate::protocol::tlv::TlvEncoder::new();
            enc.message(SERVER_DIRECTION, 41).unwrap();
            enc.open(TAG_CHANGES).unwrap();
            enc.int32(TAG_CHANGE_NUMBER, 7).unwrap();
            enc.open(TAG_MEMBER_UPSERT).unwrap();
            enc.guid(TAG_NID, &[7; 16]).unwrap();
            enc.int64(TAG_RID, 5).unwrap();
            enc.text(TAG_NODE_NAME, "new").unwrap();
            enc.int32(TAG_VIP, 0x1a0a_0b0c).unwrap();
            if let Some(online) = online {
                enc.flag(TAG_ONLINE, online).unwrap();
            }
            if let Some(bits) = bits {
                enc.int32(TAG_PRESENCE, bits).unwrap();
            }
            enc.close().unwrap();
            enc.close().unwrap();
            let ServerMessage::NetworksChanges(read) =
                ServerMessage::from_bytes(&enc.into_inner()).unwrap()
            else {
                panic!("op 41 not recognized");
            };
            assert_eq!(read.dropped, 0, "the number of the change is known");
            let [NetworkChange::MemberUpsert(member)] = read.changes.as_slice() else {
                panic!("expected one member");
            };
            member.peer.as_ref().unwrap().presence
        };
        assert_eq!(presence(Some(true), None), Some(PRESENCE_ONLINE));
        assert_eq!(presence(Some(false), None), Some(0));
        assert_eq!(presence(Some(true), Some(2)), Some(PRESENCE_BLOCKED));
        assert_eq!(presence(None, None), None);
    }

    #[test]
    fn a_new_name_of_a_member_is_read_and_an_unreadable_one_is_skipped() {
        let mut enc = crate::protocol::tlv::TlvEncoder::new();
        enc.message(SERVER_DIRECTION, 41).unwrap();
        enc.open(TAG_CHANGES).unwrap();
        enc.open(TAG_MEMBER_RENAMED).unwrap();
        enc.text(TAG_NODE_NAME, "no rid").unwrap();
        enc.close().unwrap();
        enc.open(TAG_MEMBER_RENAMED).unwrap();
        enc.int64(TAG_RID, 5).unwrap();
        enc.text(TAG_NODE_NAME, "new name").unwrap();
        enc.close().unwrap();
        enc.close().unwrap();
        let ServerMessage::NetworksChanges(read) =
            ServerMessage::from_bytes(&enc.into_inner()).unwrap()
        else {
            panic!("op 41 not recognized");
        };
        assert_eq!(
            read.changes,
            [NetworkChange::MemberRenamed {
                rid: 5,
                name: "new name".to_string()
            }]
        );
        assert_eq!(read.dropped, 1);
    }

    #[test]
    fn leave_uses_broker_nid_and_confirms_only_correlated_response() {
        let request = ManageNetworkRequest {
            action: NetworkActionCode::Leave,
            request_id: 17,
            context: 42,
            nid: [0xa7; 16],
            name: "test network".to_string(),
            rid: None,
            enable: None,
            settings: None,
        };
        let encoded = request.encode_management().unwrap();
        let message_text = TlvMessage::parse(&encoded).unwrap();
        assert_eq!(message_text.get_u32(CLIENT_DIRECTION), Some(52));
        assert!(message_text.get(TAG_NID).is_none());
        let management = extract_container(&message_text, TAG_MANAGE_CONTAINER).unwrap();
        assert_eq!(management.get_u32(TAG_NETWORK_ACTION), Some(3));
        assert_eq!(management.get_u64(TAG_REQUEST_ID), Some(17));
        assert_eq!(management.get_u32(TAG_CONTEXT), Some(42));
        assert_eq!(management.get_buffer(TAG_NID), Some(request.nid.as_slice()));

        let mut response = NetworkResponse {
            action: NetworkActionCode::Leave,
            id: 17,
            context: Some(42),
            nid: Some(request.nid),
            ..NetworkResponse::empty()
        };
        assert_eq!(
            response.check_management(&request),
            Some(NetworkResponseOutcome::Completed)
        );
        response.context = Some(43);
        assert_eq!(response.check_management(&request), None);
        response.context = Some(42);
        response.nid = None;
        assert_eq!(response.check_management(&request), None);
        response.nid = Some([0xab; 16]);
        assert_eq!(response.check_management(&request), None);
    }
}
