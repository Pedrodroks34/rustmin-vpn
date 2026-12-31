mod chat;
mod connections;
mod firewall;
pub mod ipc;
mod power;

use crate::client::control_flow::{ControlFlowError, JoinAccess, HEARTBEAT_INTERVAL};
use crate::client::interrupt::ControlStreams;
use crate::peer::registry::PeerRegistry;
use crate::protocol::control::{
    ManageNetworkRequest, MemberFlags, NetworkActionCode, NetworkChange, NetworkOptions,
    NetworkResponse, NetworkResponseOutcome, NetworkRole, NetworkSettings, NetworksChanges,
    PRESENCE_BLOCKED, PRESENCE_ONLINE,
};
use crate::session::control::{ControlEvent, ControlStateMachine, ControlTransition};
use crate::tunnel::{Tunnel, TunnelConfig};
use crate::Result;
use ipc::{IpcCommand, IpcHandler, IpcResponse, IpcServer};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, Mutex};
use tracing::{debug, error, info, warn};

const MAX_EXPECTED_LINKS: usize = 32;
const EXPECTED_LINK_TIMEOUT: Duration = Duration::from_secs(120);
const CONTROL_STEP: Duration = Duration::from_millis(500);
const MAX_CONTROL_BACKOFF: Duration = Duration::from_secs(30);
const MAX_MESSAGES_PER_STEP: usize = 64;
const MAX_READ_TIME_PER_STEP: Duration = Duration::from_millis(250);
const KEEPALIVE_WINDOW: Duration = Duration::from_secs(3);
const MAX_MISSED_KEEPALIVES: u32 = 3;
const RELAY_PAIRING_TIMEOUT: Duration = Duration::from_secs(8);
/// Pairing and then the handshake. The peer can wait up to 20 s for its direct paths before it opens.
const RELAY_ACCEPT_TIMEOUT: Duration = Duration::from_secs(35);
const _: () = assert!(
    RELAY_ACCEPT_TIMEOUT.as_secs()
        > RELAY_PAIRING_TIMEOUT.as_secs() + crate::peer::link::LINK_HANDSHAKE_TIMEOUT.as_secs()
);
const DIAL_REPLY_WINDOW: Duration = Duration::from_millis(4500);
const TASK_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(3);
const TAP_RELEASE_TIMEOUT: Duration = Duration::from_secs(1);
const SLOT_RELEASE_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_MANUAL_PEERS: usize = 4096;
const MAX_KNOWN_MEMBERS: usize = 16 * 1024;
const MAX_NETWORKS: usize = 1024;
const MAX_MEMBER_RECORDS: usize = 64 * 1024;
const MAX_LEFT_NETWORKS: usize = 4096;
/// Members that no control session confirmed for this long lose their authorization.
const MAX_UNCONFIRMED: Duration = Duration::from_secs(60 * 60);
/// The members of a network can follow the answer to a join one by one.
const RECONCILE_GRACE: Duration = Duration::from_secs(5);
/// A new login decides about contradictory membership messages, at most this often.
const RECONCILE_INTERVAL: Duration = Duration::from_secs(60);
/// Used once a login showed that such messages can be partial lists.
const RECONCILE_INTERVAL_PARTIAL: Duration = Duration::from_secs(10 * 60);
/// A login that lasted this long says that the service works.
const STABLE_SESSION: Duration = Duration::from_secs(60);
/// Peers close a link that is silent for this long, also while this computer is suspended.
const LINK_IDLE_LIMIT: Duration = Duration::from_secs(crate::peer::channel::IDLE_TIMEOUT_SECS);
const RESUME_THRESHOLD: Duration = Duration::from_secs(5);

#[derive(Clone)]
struct OfferMaterial {
    registered_at: Instant,
    vip: [u8; 4],
    secret: crate::peer::secret::PeerSecret,
    cid: u64,
    generation: u64,
}

pub struct ActiveControl {
    pub session: crate::client::control_flow::ControlSession,
    pub identity: crate::client::identity::DeviceIdentity,
}

struct RelayAcceptance {
    rid: u64,
    task: tokio::task::JoinHandle<()>,
}

pub struct InboundAcceptance {
    rid: u64,
    pub inbound: crate::orchestration::inbound::InboundCandidates,
    pub task: tokio::task::JoinHandle<()>,
}

const CRC64_WE_TABLE: [u64; 256] = {
    let mut table = [0u64; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u64;
        let mut j = 0usize;
        while j < 8 {
            if crc & 1 == 1 {
                crc = (crc >> 1) ^ 0x42F0E1EBA9EA3693;
            } else {
                crc >>= 1;
            }
            j += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

fn crc64_we(data: &[u8]) -> u64 {
    let mut crc: u64 = 0xFFFFFFFFFFFFFFFF;
    for &byte in data {
        let index = ((crc ^ byte as u64) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC64_WE_TABLE[index];
    }
    crc ^ 0xFFFFFFFFFFFFFFFF
}

fn network_id_from_name(name: &str) -> u64 {
    let mut utf16_bytes = Vec::new();
    for c in name.encode_utf16() {
        utf16_bytes.push((c & 0xFF) as u8);
        utf16_bytes.push((c >> 8) as u8);
    }
    crc64_we(&utf16_bytes)
}

fn count_live_links(plane: &Option<Arc<crate::datapath::DataPlane>>) -> usize {
    let Some(plane) = plane.as_ref() else {
        return 0;
    };
    plane
        .rids()
        .iter()
        .filter(|rid| plane.view(**rid).is_some_and(|view| !view.dead))
        .count()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonState {
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed,
}

#[derive(Default)]
struct PresenceEvidence {
    network: Option<(u64, String)>,
    broker_networks: std::collections::BTreeMap<String, [u8; 16]>,
    networks_at_loss: std::collections::BTreeMap<String, [u8; 16]>,
    left_networks: std::collections::BTreeSet<[u8; 16]>,
    members: std::collections::BTreeMap<u64, MemberEvidence>,
    /// Every member record of the server, also of those that are not authorized: `members` has only
    /// the authorized ones.
    records: std::collections::BTreeMap<([u8; 16], u64), MemberRecord>,
    details: std::collections::BTreeMap<[u8; 16], NetworkDetails>,
    blocked: std::collections::BTreeSet<u64>,
    /// Networks joined by name on one session generation.
    joined_on_session: (u64, std::collections::BTreeSet<String>),
    /// Session whose login snapshot was applied.
    snapshot_generation: u64,
    /// Boot time, which also counts while the computer is suspended. Runs for as long as a
    /// member of an earlier session is not confirmed.
    unconfirmed_since: Option<Duration>,
    /// Memberships that a later message left out, and since when. The RID 0 stands for the
    /// network itself.
    contested: std::collections::BTreeMap<(u64, [u8; 16]), Doubt>,
    last_reconcile: Option<Instant>,
    partial_lists_seen: bool,
}

/// A membership that only the next login decides.
struct Doubt {
    since: Instant,
    /// False for a leave without an answer. Only a list that left the membership out shows that
    /// the service sends incomplete lists.
    left_out: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum JoinOrigin {
    User,
    Rejoin { select: bool },
}

impl PresenceEvidence {
    /// Forgets the lowest id at the limit: a late message could then show that network again until
    /// the next login.
    fn mark_left(&mut self, nid: [u8; 16]) {
        self.left_networks.insert(nid);
        if self.left_networks.len() > MAX_LEFT_NETWORKS {
            if let Some(other) = self.left_networks.iter().find(|n| **n != nid).copied() {
                self.left_networks.remove(&other);
            }
        }
    }

    fn end_unconfirmed_time(&mut self, generation: u64) {
        if self.members.values().all(|m| m.generation == generation) {
            self.unconfirmed_since = None;
        }
    }

    fn forget_records_of(&mut self, nid: &[u8; 16]) {
        self.records.retain(|(network, _), _| network != nid);
        self.details.remove(nid);
    }

    fn peers_of(
        &mut self,
        rid: u64,
    ) -> impl Iterator<Item = &mut crate::protocol::control::PeerInfo> {
        self.records
            .iter_mut()
            .filter(move |((_, member), _)| *member == rid)
            .filter_map(|(_, record)| record.peer.as_mut())
    }

    /// Whoever only asked to join has no chat there yet.
    fn chat_networks(&self) -> std::collections::BTreeMap<String, [u8; 16]> {
        let mut networks = self.broker_networks.clone();
        networks.retain(|_, nid| {
            self.details
                .get(nid)
                .is_none_or(|d| d.role != Some(NetworkRole::Pending))
        });
        networks
    }

    /// This device has no part in the network now, so nobody in it is authorized through it.
    fn inactive(&self, nid: &[u8; 16]) -> bool {
        self.details.get(nid).is_some_and(NetworkDetails::inactive)
    }

    fn remove_links_for(&mut self, nid: &[u8; 16]) -> Vec<u64> {
        let mut removed = Vec::new();
        self.members.retain(|rid, member| {
            if member.networks.remove(nid) && member.networks.is_empty() {
                removed.push(*rid);
                return false;
            }
            true
        });
        removed
    }

    fn reconcile_due(&mut self) -> bool {
        let known: std::collections::BTreeSet<_> = self.broker_networks.values().collect();
        let members = &self.members;
        self.contested.retain(|(rid, nid), _| match rid {
            0 => known.contains(nid),
            _ => members
                .get(rid)
                .is_some_and(|member| member.networks.contains(nid)),
        });
        let interval = if self.partial_lists_seen {
            RECONCILE_INTERVAL_PARTIAL
        } else {
            RECONCILE_INTERVAL
        };
        self.contested
            .values()
            .any(|doubt| doubt.since.elapsed() >= RECONCILE_GRACE)
            && self
                .last_reconcile
                .is_none_or(|at| at.elapsed() >= interval)
    }

    fn keep_confirmed_members(
        &mut self,
        generation: u64,
        mut confirmed: impl FnMut(u64, &[u8; 16]) -> bool,
    ) -> Vec<u64> {
        let mut removed = Vec::new();
        self.members.retain(|rid, member| {
            if member.generation == generation {
                return true;
            }
            member.networks.retain(|nid| confirmed(*rid, nid));
            if member.networks.is_empty() {
                removed.push(*rid);
                return false;
            }
            true
        });
        removed
    }
}

/// How this device is in a network, and what its administrators chose.
#[derive(Clone, Copy, Default)]
struct NetworkDetails {
    role: Option<NetworkRole>,
    flags: MemberFlags,
    options: NetworkOptions,
}

impl NetworkDetails {
    fn inactive(&self) -> bool {
        self.flags.off
            || matches!(
                self.role,
                Some(NetworkRole::Pending | NetworkRole::Unknown(_))
            )
    }
}

struct MemberRecord {
    role: Option<NetworkRole>,
    flags: MemberFlags,
    peer: Option<crate::protocol::control::PeerInfo>,
}

/// Somebody who only asked to join is listed too. A device that turned the network off is a member
/// that must not be reached through it.
fn authorizes(role: Option<NetworkRole>, flags: MemberFlags) -> bool {
    matches!(role, Some(NetworkRole::Member | NetworkRole::Admin)) && !flags.off
}

fn member_role(role: Option<NetworkRole>) -> ipc::MemberRole {
    match role {
        Some(NetworkRole::Pending) => ipc::MemberRole::Pending,
        Some(NetworkRole::Member) => ipc::MemberRole::Member,
        Some(NetworkRole::Admin) => ipc::MemberRole::Admin,
        Some(NetworkRole::Unknown(_)) | None => ipc::MemberRole::Unknown,
    }
}

struct MemberEvidence {
    generation: u64,
    networks: std::collections::BTreeSet<[u8; 16]>,
    presence: Option<u32>,
}

pub struct DaemonContext {
    pub connected: AtomicBool,
    official_target: Mutex<Option<(crate::orchestration::DialTarget, bool)>>,
    official_mode: AtomicBool,
    pub virtual_ip: Mutex<Option<Ipv4Addr>>,
    pub active_network: Mutex<Option<String>>,
    pub joined_networks: Mutex<Vec<String>>,
    network_change_lock: Mutex<()>,
    /// Serializes power transitions. Its holder never takes `network_change_lock`, whose
    /// holder may power off.
    power_lock: Mutex<()>,
    /// Bumped on every power transition: work started before one never installs after it.
    power_epoch: AtomicU64,
    power_off_requests: AtomicU64,
    /// Set for good when the daemon stops: no request may power on again.
    stopping: AtomicBool,
    control_streams: ControlStreams,
    registration_streams: ControlStreams,
    /// Networks lost with the previous session still have to be joined or revoked.
    rejoin_due: AtomicBool,
    dials: Mutex<std::collections::HashMap<u64, connections::Dial>>,
    relay_accepts: Mutex<std::collections::HashMap<u64, RelayAcceptance>>,
    /// Links opened by address and secret skip the broker authorization. Only test code
    /// enables them.
    pub manual_links_enabled: AtomicBool,
    pub tunnel: Mutex<Option<Tunnel>>,
    pub config: crate::config::Config,
    /// Lock order: this slot before `presence`.
    pub control_session_slot: Mutex<Option<ActiveControl>>,
    pub inbound_accepts: Mutex<std::collections::HashMap<u64, InboundAcceptance>>,
    pub forced_identity: Mutex<Option<crate::client::identity::DeviceIdentity>>,
    pub control_key_modulus: Mutex<Option<Vec<u8>>>,
    pub control_state: Mutex<Option<ControlStateMachine>>,
    pub control_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub control_was_active: AtomicBool,
    /// Bumped on every control session and every loss. A newer generation never
    /// authorizes material received by an older one.
    pub session_generation: Arc<std::sync::atomic::AtomicU64>,
    /// Another instance took over this identity (op 16, reason 1): no automatic
    /// reconnect.
    pub session_replaced: AtomicBool,
    pub network_passwords: Mutex<std::collections::BTreeMap<String, zeroize::Zeroizing<String>>>,
    presence: Mutex<PresenceEvidence>,
    pub roster: Mutex<std::collections::HashMap<u64, crate::protocol::control::PeerInfo>>,
    pub peer_manager: Mutex<PeerRegistry>,
    pub plane: Arc<Mutex<Option<Arc<crate::datapath::DataPlane>>>>,
    pub orchestrator: Arc<crate::orchestration::TransportOrchestrator>,
    pub own_rid: Mutex<u64>,
    pub own_name: Mutex<Option<String>>,
    /// One change of the name at a time: the last answer of the server and the file agree.
    renaming: Mutex<()>,
    chats: std::sync::Mutex<chat::Chats>,
    pub broker_rtt_us_atomic: AtomicU64,
    pub tap_reader: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub reaper: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub connection_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    pub link_listener: Mutex<Option<Arc<tokio::net::TcpListener>>>,
    pub accept_tasks:
        Mutex<std::collections::HashMap<std::net::SocketAddr, tokio::task::JoinHandle<()>>>,
    pub armed_accept_loops: Arc<std::sync::atomic::AtomicUsize>,
    connections: connections::Connections,
    /// The daemon keeps the VPN in the state that the user chose: it restores the power, logs in
    /// and connects to the authorized peers without a request.
    automatic: bool,
    power_state: Option<power::PowerState>,
    power_wanted: tokio::sync::watch::Sender<bool>,
    power_lost: tokio::sync::Notify,
    attaching: AtomicBool,
    vpn_error: std::sync::Mutex<Option<String>>,
    last_login: std::sync::Mutex<Option<(Instant, u32)>>,
    state_dir: Option<PathBuf>,
    firewall: std::sync::Mutex<firewall::FirewallControl>,
    expected_links: Arc<Mutex<std::collections::HashMap<u64, OfferMaterial>>>,
    request_counter: AtomicU64,
    self_ref: Mutex<Weak<DaemonContext>>,
}

impl DaemonContext {
    fn next_request_id(&self) -> u64 {
        loop {
            let id = self
                .request_counter
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_add(1);
            if id != 0 {
                return id;
            }
        }
    }

    /// Runs one management request. `None` means that the session cannot carry it now.
    async fn manage_on_broker(
        &self,
        action: NetworkActionCode,
        nid: [u8; 16],
        rid: Option<u64>,
        generation: Option<u64>,
    ) -> Result<crate::protocol::control::NetworkResponseOutcome> {
        let name = self
            .presence
            .lock()
            .await
            .broker_networks
            .iter()
            .find(|(_, current)| **current == nid)
            .map(|(name, _)| name.clone())
            .unwrap_or_default();
        self.request_management(action, nid, name, rid, generation)
            .await
    }

    async fn request_management(
        &self,
        action: NetworkActionCode,
        nid: [u8; 16],
        name: String,
        rid: Option<u64>,
        generation: Option<u64>,
    ) -> Result<crate::protocol::control::NetworkResponseOutcome> {
        let request = crate::protocol::control::ManageNetworkRequest {
            action,
            request_id: 0,
            context: 0,
            nid,
            name,
            rid,
            enable: None,
            settings: None,
        };
        self.send_management(request, generation).await
    }

    async fn send_management(
        &self,
        mut request: crate::protocol::control::ManageNetworkRequest,
        generation: Option<u64>,
    ) -> Result<crate::protocol::control::NetworkResponseOutcome> {
        request.request_id = self.next_request_id();
        request.context = (request.request_id as u32).max(1);
        let (action, nid, rid) = (request.action, request.nid, request.rid);
        let mut slot = self.control_session_slot.lock().await;
        if generation.is_some_and(|g| g != self.session_generation.load(Ordering::SeqCst)) {
            anyhow::bail!("the control session changed");
        }
        // Loaded before the check: a power-off that comes later invalidates this generation.
        let current = self.session_generation.load(Ordering::SeqCst);
        anyhow::ensure!(
            self.connected.load(Ordering::SeqCst),
            "the VPN was turned off"
        );
        let Some(active_control) = slot.as_mut() else {
            anyhow::bail!("There is no control connection");
        };
        let outcome = tokio::task::block_in_place(|| {
            active_control
                .session
                .manage_network(&request, Duration::from_secs(10))
        });
        if let Ok(answer) = &outcome {
            self.apply_earlier_messages(&mut active_control.session, current, None)
                .await;
            if let (NetworkResponseOutcome::Completed, Some(enable)) = (answer, request.enable) {
                self.apply_switch(current, nid, enable).await;
            }
            let kicked = rid.filter(|_| {
                action == NetworkActionCode::Kick
                    && matches!(
                        answer,
                        crate::protocol::control::NetworkResponseOutcome::Completed
                    )
            });
            if let Some(target) = kicked {
                let removal = NetworksChanges {
                    changes: vec![NetworkChange::MemberRemoved(
                        crate::protocol::control::MemberRemoved {
                            nid,
                            target,
                            author: None,
                        },
                    )],
                    dropped: 0,
                    first_error: None,
                };
                self.apply_discovery(current, &removal).await;
            }
        }
        self.drop_ended_session(&mut slot, current, &outcome).await;
        Ok(outcome?)
    }

    /// The supervision task sees the empty slot, records the loss and reconnects. What the
    /// session delivered before it ended still counts: it can hold a revocation.
    async fn drop_ended_session<T>(
        &self,
        slot: &mut Option<ActiveControl>,
        generation: u64,
        outcome: &std::result::Result<T, ControlFlowError>,
    ) {
        let Err(error) = outcome else {
            return;
        };
        if !error.ends_session() {
            return;
        }
        if error.identity_replaced() {
            self.session_replaced.store(true, Ordering::SeqCst);
        }
        if let Some(active_control) = slot.as_mut() {
            let session = &mut active_control.session;
            tokio::task::block_in_place(|| {
                let start = Instant::now();
                for _ in 0..MAX_MESSAGES_PER_STEP {
                    if start.elapsed() > MAX_READ_TIME_PER_STEP
                        || !session.data_ready()
                        || session.receive_one().is_err()
                    {
                        return;
                    }
                }
            });
            self.apply_earlier_messages(session, generation, None).await;
        }
        *slot = None;
    }

    async fn manage_member(
        &self,
        action: NetworkActionCode,
        nid: u128,
        target_rid: u64,
        done: &str,
        failed: &str,
    ) -> IpcResponse {
        let outcome = self
            .manage_on_broker(action, nid.to_le_bytes(), Some(target_rid), None)
            .await;
        Self::management_answer(outcome, nid, done, failed)
    }

    fn management_answer(
        outcome: Result<NetworkResponseOutcome>,
        nid: u128,
        done: &str,
        failed: &str,
    ) -> IpcResponse {
        let (success, message) = match outcome {
            Ok(NetworkResponseOutcome::Completed) => (true, done.to_string()),
            Ok(NetworkResponseOutcome::Refused(code)) => {
                (false, format!("{failed}: the server refused: {code}"))
            }
            Ok(NetworkResponseOutcome::Created(_)) => (
                false,
                format!("{failed}: unexpected answer from the server"),
            ),
            Err(e) => (false, format!("{failed}: {e}")),
        };
        IpcResponse::NetworkActionResult {
            success,
            message,
            network_id: Some(nid),
        }
    }

    async fn update_network(
        &self,
        nid: u128,
        ask_to_join: bool,
        closed: bool,
        password: Option<zeroize::Zeroizing<String>>,
    ) -> IpcResponse {
        let _change = self.network_change_lock.lock().await;
        let refusal = |code, message: &str| IpcResponse::Error {
            code,
            message: message.to_string(),
        };
        if password.as_ref().is_some_and(|p| p.len() < 6) {
            return refusal(
                400,
                "The password of the network must have at least 6 characters",
            );
        }
        let wire_nid = nid.to_le_bytes();
        let name = self
            .presence
            .lock()
            .await
            .broker_networks
            .iter()
            .find(|(_, known)| **known == wire_nid)
            .map(|(name, _)| name.clone());
        let Some(name) = name else {
            return refusal(404, "This device is not a member of the network");
        };
        let verifier = match &password {
            Some(password) => match tokio::task::block_in_place(|| {
                crate::client::control_flow::password_verifier(&name, password)
            }) {
                Ok(verifier) => Some(verifier),
                Err(e) => return refusal(500, &format!("The network was not changed: {e}")),
            },
            None => None,
        };
        let request = ManageNetworkRequest {
            action: NetworkActionCode::UpdateNetwork,
            request_id: 0,
            context: 0,
            nid: wire_nid,
            name: name.clone(),
            rid: None,
            enable: None,
            settings: Some(NetworkSettings {
                ask_to_join,
                closed,
                verifier,
            }),
        };
        let outcome = self.send_management(request, None).await;
        if let (Ok(NetworkResponseOutcome::Completed), Some(password)) = (&outcome, password) {
            // Used to join again when the server lost the membership.
            if let Some(stored) = self.network_passwords.lock().await.get_mut(&name) {
                *stored = password;
            }
        }
        Self::management_answer(
            outcome,
            nid,
            "The settings of the network were changed",
            "The network was not changed",
        )
    }

    /// The links must not wait for the message that follows the confirmation.
    async fn apply_switch(&self, generation: u64, nid: [u8; 16], enable: bool) {
        let mut evidence = self.presence.lock().await;
        if generation != self.session_generation.load(Ordering::SeqCst) {
            return;
        }
        let mut manager = self.peer_manager.lock().await;
        let flags = evidence.details.get(&nid).map(|details| MemberFlags {
            off: !enable,
            ..details.flags
        });
        self.record_own_role(&mut evidence, &mut manager, generation, nid, None, flags)
            .await;
    }

    async fn switch_network(&self, nid: u128, enable: bool) -> IpcResponse {
        let request = ManageNetworkRequest {
            action: NetworkActionCode::SwitchNetwork,
            request_id: 0,
            context: 0,
            nid: nid.to_le_bytes(),
            name: String::new(),
            rid: None,
            enable: Some(enable),
            settings: None,
        };
        let outcome = self.send_management(request, None).await;
        let (done, failed) = if enable {
            ("The network is on", "The network could not be turned on")
        } else {
            (
                "The network is off for this device",
                "The network could not be turned off",
            )
        };
        Self::management_answer(outcome, nid, done, failed)
    }

    async fn search_networks(&self, query: &str, cursor: u64) -> IpcResponse {
        let query = query.trim();
        if query.encode_utf16().count() > crate::protocol::control::MAX_NAME_UNITS
            || query.chars().any(char::is_control)
        {
            return IpcResponse::Error {
                code: 400,
                message: "The search text has up to 64 characters".to_string(),
            };
        }
        let search = crate::protocol::control::PublicSearch {
            id: self.next_request_id(),
            cursor,
            text_value: query.to_string(),
        };
        let mut slot = self.control_session_slot.lock().await;
        let generation = self.session_generation.load(Ordering::SeqCst);
        let connected = self.connected.load(Ordering::SeqCst);
        let Some(active_control) = slot.as_mut().filter(|_| connected) else {
            return IpcResponse::Error {
                code: 503,
                message: "There is no connection to the server".to_string(),
            };
        };
        let outcome = tokio::task::block_in_place(|| {
            active_control
                .session
                .search_public_networks(&search, Duration::from_secs(10))
        });
        if outcome.is_ok() {
            self.apply_earlier_messages(&mut active_control.session, generation, None)
                .await;
        }
        self.drop_ended_session(&mut slot, generation, &outcome)
            .await;
        match outcome {
            Ok(found) => IpcResponse::NetworkSearchResults {
                networks: found
                    .networks_list
                    .into_iter()
                    .map(|network| ipc::PublicNetwork {
                        name: network.name,
                        member_count: network.member_total,
                    })
                    .collect(),
                next_cursor: found.cursor,
            },
            Err(e) => IpcResponse::Error {
                code: 504,
                message: format!("The server did not answer the search: {e}"),
            },
        }
    }

    async fn join_without_password(&self, name: &str, public: bool) -> IpcResponse {
        let _change = self.network_change_lock.lock().await;
        let epoch = match self.admit_network_request(name).await {
            Ok(epoch) => epoch,
            Err(refusal) => return *refusal,
        };
        let refusal = |code, message: String| IpcResponse::Error { code, message };
        if let Some(other) = self.network_id_conflict(name).await {
            return refusal(
                409,
                format!("the id derived from '{name}' is already in use by the network '{other}'"),
            );
        }
        if self
            .presence
            .lock()
            .await
            .broker_networks
            .contains_key(name)
        {
            return refusal(409, "This device is already in the network".to_string());
        }
        let access = if public {
            JoinAccess::Public
        } else {
            JoinAccess::Ask
        };
        match self
            .join_over_session(epoch, name, access, JoinOrigin::User)
            .await
        {
            Ok((_, false)) => refusal(409, "The control session changed while joining".to_string()),
            Ok((response, true)) => {
                self.fix_identity_after_join().await;
                let waits = response
                    .network
                    .is_some_and(|network| network.role == Some(NetworkRole::Pending));
                IpcResponse::Success {
                    message: if waits {
                        format!("An administrator of '{name}' must approve this device")
                    } else {
                        format!("Joined network '{name}'")
                    },
                }
            }
            Err(e) => refusal(500, format!("The network could not be joined: {e}")),
        }
    }

    /// The server keeps the name, and a login with another one does not change it. The file
    /// follows only what the server confirmed.
    async fn rename_device(&self, name: &str) -> IpcResponse {
        use crate::client::{control_flow, identity::DeviceIdentity};
        use crate::protocol::control::NetworkResponseOutcome;
        let refusal = |code, message: String| IpcResponse::Error { code, message };
        let name = name.trim();
        if !DeviceIdentity::is_valid_new_name(name) {
            return refusal(
                400,
                "Invalid device name: use 1 to 64 characters, without control characters"
                    .to_string(),
            );
        }
        let _one_at_a_time = self.renaming.lock().await;
        if !self.connected.load(Ordering::SeqCst) {
            return refusal(
                503,
                "The VPN is off: turn it on before you change the name".to_string(),
            );
        }
        // Read first: a file that cannot be used must not leave the server with another name.
        let forced = self.forced_identity.lock().await.is_some();
        let dir = self.identity_dir();
        let stored = if forced {
            None
        } else {
            match tokio::task::block_in_place(|| control_flow::load_identity(&dir)) {
                Ok(identity) => Some(identity),
                Err(e) => return refusal(500, format!("The name was not changed: {e}")),
            }
        };
        let outcome = self
            .request_management(
                NetworkActionCode::RenameDevice,
                [0; 16],
                name.to_string(),
                None,
                None,
            )
            .await;
        match outcome {
            Ok(NetworkResponseOutcome::Completed) => {}
            Ok(NetworkResponseOutcome::Refused(code)) => {
                return refusal(409, format!("the server refused the new name: {code}"));
            }
            Ok(NetworkResponseOutcome::Created(_)) => {
                return refusal(502, "unexpected answer from the server".to_string());
            }
            Err(e) => {
                return refusal(503, format!("The server did not confirm the new name: {e}"));
            }
        }
        info!("name of this device changed");
        // The file goes first: the session can be busy for a while, and a login does not bring
        // the name back.
        let saved = match stored {
            Some(mut identity) => {
                identity.name = name.to_string();
                tokio::task::block_in_place(|| control_flow::save_identity(&dir, &identity))
            }
            None => Ok(()),
        };
        *self.own_name.lock().await = Some(name.to_string());
        if let Some(identity) = self.forced_identity.lock().await.as_mut() {
            identity.name = name.to_string();
        }
        if let Some(active) = self.control_session_slot.lock().await.as_mut() {
            active.identity.name = name.to_string();
        }
        if let Err(e) = saved {
            return refusal(
                500,
                format!("The server has the new name, but this computer did not save it: {e}"),
            );
        }
        IpcResponse::Success {
            message: "The name of this device was changed".to_string(),
        }
    }

    /// Never hold the tunnel lock while reading the TAP: it would block shutdown.
    fn start_tap_reader(
        plane: Arc<crate::datapath::DataPlane>,
        running: Arc<AtomicBool>,
    ) -> tokio::task::JoinHandle<()> {
        plane.spawn_tap_reader(running)
    }

    async fn start_reaper(
        &self,
        plane: Arc<crate::datapath::DataPlane>,
    ) -> tokio::task::JoinHandle<()> {
        let weak = self.self_ref.lock().await.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(1));
            loop {
                interval.tick().await;
                if plane.closing() {
                    // A detached task: powering off aborts and awaits this one.
                    tokio::spawn(async move {
                        if let Some(ctx) = weak.upgrade() {
                            ctx.power_off_failed_plane(plane).await;
                        }
                    });
                    break;
                }
                let dead = plane.reap_dead_links();
                let Some(ctx) = weak.upgrade() else {
                    return;
                };
                for link in &dead {
                    warn!(
                        rid = link.rid,
                        route = link.route,
                        lived = ?link.since.elapsed(),
                        "peer link removed from routing: channel closed"
                    );
                    ctx.orchestrator.forget_finished(link.rid);
                }
                // The peer closes the old link when the handshake of its replacement ends there,
                // which can be before the end here. That is not a loss. Finished attempts were
                // forgotten above, so a peer that accepts and closes at once still counts.
                let lost: Vec<_> = dead
                    .iter()
                    .filter(|link| !ctx.orchestrator.in_handshake(link.rid))
                    .copied()
                    .collect();
                ctx.connections.observe(&plane.live_links(), &lost);
                if !dead.is_empty() {
                    ctx.connections.wake.notify_one();
                }
                ctx.end_direct_retries(&plane).await;
                let expired: Vec<u64> = {
                    let mut e = ctx.expected_links.lock().await;
                    let before: Vec<u64> = e.keys().copied().collect();
                    e.retain(|_, m| m.registered_at.elapsed() < EXPECTED_LINK_TIMEOUT);
                    before
                        .into_iter()
                        .filter(|rid| !e.contains_key(rid))
                        .collect()
                };
                for rid in expired {
                    debug!(rid, "pending link offer expired and removed");
                }
            }
        })
    }

    fn control_backoff(attempt: u32) -> Duration {
        let step = 1u32 << attempt.min(5);
        Duration::from_secs(step as u64).min(MAX_CONTROL_BACKOFF)
    }

    pub async fn offer_link_from_broker(
        &self,
        nc: &crate::protocol::control::NewConnection,
    ) -> Result<bool> {
        let generation = self.session_generation.load(Ordering::SeqCst);
        self.register_offer(nc, generation).await
    }

    async fn register_offer(
        &self,
        nc: &crate::protocol::control::NewConnection,
        generation: u64,
    ) -> Result<bool> {
        let own_rid = *self.own_rid.lock().await;
        if nc.rid == 0 || nc.rid == own_rid {
            return Ok(false);
        }
        let maybe_plane = self.plane.lock().await.clone();
        let Some(plane) = maybe_plane else {
            debug!(rid = nc.rid, "broker offer without a data plane: ignored");
            return Ok(false);
        };
        // A live link does not refuse an offer: a peer that restarted or changed its network
        // offers again long before the old link times out here. The new link replaces the old
        // one only after it authenticated.

        // Read before the VIP: a change of the VIP admits the peer again under a new revision.
        let Ok(revision) = plane.admission_revision(nc.rid) else {
            debug!(
                rid = nc.rid,
                "broker offer for a peer without membership: ignored"
            );
            return Ok(false);
        };
        let vip = match self.roster.lock().await.get(&nc.rid).and_then(|p| p.vip) {
            Some(vip) => vip,
            None => {
                debug!(
                    rid = nc.rid,
                    cid = nc.cid,
                    "broker offer for a rid outside the roster: ignored"
                );
                return Ok(false);
            }
        };
        let secret = nc.secret.clone();

        let mut expected = self.expected_links.lock().await;
        expected.retain(|_, m| m.registered_at.elapsed() < EXPECTED_LINK_TIMEOUT);
        if expected.values().any(|m| m.cid == nc.cid) {
            warn!(
                rid = nc.rid,
                cid = nc.cid,
                "broker offer ignored: one is already pending for this cid"
            );
            return Ok(false);
        }
        // The peer dials again only after it gave up the earlier connection.
        if let Some(previous) = expected.remove(&nc.rid) {
            debug!(
                rid = nc.rid,
                previous_cid = previous.cid,
                cid = nc.cid,
                "newer broker offer replaces the pending one"
            );
        }
        if expected.len() >= MAX_EXPECTED_LINKS && !self.evict_idle_offer(&mut expected).await {
            warn!(
                rid = nc.rid,
                "broker offer ignored: {} of {} pending",
                expected.len(),
                MAX_EXPECTED_LINKS
            );
            return Ok(false);
        }
        // Also when the earlier offer is no longer pending: its acceptance may be negotiating.
        self.cancel_acceptances(nc.rid, false).await;
        // A loss of the session or a revocation clears the offers after it changes these, so an
        // offer that passes here is seen by it.
        if generation != self.session_generation.load(Ordering::SeqCst)
            || plane.admission_revision(nc.rid).ok() != Some(revision)
        {
            debug!(
                rid = nc.rid,
                cid = nc.cid,
                "broker offer is out of date: ignored"
            );
            return Ok(false);
        }
        expected.insert(
            nc.rid,
            OfferMaterial {
                registered_at: Instant::now(),
                vip,
                secret,
                cid: nc.cid,
                generation,
            },
        );
        drop(expected);

        let address = self
            .link_listener
            .lock()
            .await
            .clone()
            .map(|l| l.local_addr().map(|a| a.to_string()).unwrap_or_default())
            .unwrap_or_default();
        info!(
            rid = nc.rid,
            cid = nc.cid,
            vip = ?vip,
            address = %address,
            "broker offer registered; waiting for the peer"
        );
        Ok(true)
    }

    /// Offers whose acceptance already ended only wait for a relay fallback.
    async fn evict_idle_offer(
        &self,
        expected: &mut std::collections::HashMap<u64, OfferMaterial>,
    ) -> bool {
        let inbound = self.inbound_accepts.lock().await;
        let relayed = self.relay_accepts.lock().await;
        let idle = expected
            .iter()
            .filter(|(_, m)| !inbound.contains_key(&m.cid) && !relayed.contains_key(&m.cid))
            .min_by_key(|(_, m)| m.registered_at)
            .map(|(rid, _)| *rid);
        idle.is_some_and(|rid| expected.remove(&rid).is_some())
    }

    /// With `wait`, no acceptance of the peer registers a link after this returns.
    async fn cancel_acceptances(&self, rid: u64, wait: bool) {
        let mut tasks = Vec::new();
        {
            let mut inbound = self.inbound_accepts.lock().await;
            let cancelled = inbound.extract_if(|_, acceptance| acceptance.rid == rid);
            tasks.extend(cancelled.map(|(_, acceptance)| acceptance.task));
        }
        {
            let mut relayed = self.relay_accepts.lock().await;
            let cancelled = relayed.extract_if(|_, acceptance| acceptance.rid == rid);
            tasks.extend(cancelled.map(|(_, acceptance)| acceptance.task));
        }
        for task in &tasks {
            task.abort();
        }
        if wait {
            for task in tasks {
                let _ = tokio::time::timeout(TASK_SHUTDOWN_TIMEOUT, task).await;
            }
        }
    }

    /// A direct path won: the peer does not open the relay any more, and the wait for it would
    /// keep the peer busy.
    async fn cancel_relay_acceptance(&self, cid: u64) {
        if let Some(acceptance) = self.relay_accepts.lock().await.remove(&cid) {
            acceptance.task.abort();
        }
    }

    /// Pairing and handshake wait for a remote party, so they never run in the supervision
    /// task, which also applies revocations.
    async fn start_relay_acceptance(self: &Arc<Self>, offer: crate::protocol::control::RelayOffer) {
        let cid = offer.cid;
        let rid = {
            let expected = self.expected_links.lock().await;
            expected
                .iter()
                .find(|(_, m)| m.cid == cid)
                .map(|(rid, _)| *rid)
        };
        let Some(rid) = rid else {
            debug!(
                cid,
                "relay offer without a pending offer for this cid: ignored"
            );
            return;
        };
        if !self
            .connections
            .accepts(rid, crate::orchestration::policy::Transport::Relay)
        {
            debug!(
                cid,
                rid, "relay offer outside the chosen transport: ignored"
            );
            return;
        }
        let mut acceptances = self.relay_accepts.lock().await;
        if !self.connected.load(Ordering::SeqCst)
            || acceptances.contains_key(&cid)
            || acceptances.len() >= MAX_EXPECTED_LINKS
        {
            return;
        }
        let ctx = Arc::clone(self);
        let task = tokio::spawn(async move {
            let accepted = ctx.receive_relay_offer(&offer);
            if tokio::time::timeout(RELAY_ACCEPT_TIMEOUT, accepted)
                .await
                .is_err()
            {
                warn!(cid, rid, "relay acceptance ran out of time");
            }
            ctx.relay_accepts.lock().await.remove(&cid);
            ctx.connections.wake.notify_one();
        });
        acceptances.insert(cid, RelayAcceptance { rid, task });
    }

    pub async fn receive_relay_offer(&self, o: &crate::protocol::control::RelayOffer) {
        let Some(plane) = self.plane.lock().await.clone() else {
            return;
        };
        let material = {
            let expected = self.expected_links.lock().await;
            let generation = self.session_generation.load(Ordering::SeqCst);
            expected
                .iter()
                .find(|(_, m)| m.cid == o.cid && m.generation == generation)
                .and_then(|(rid, m)| {
                    plane
                        .admission_revision(*rid)
                        .ok()
                        .map(|revision| (*rid, m.registered_at, generation, revision))
                })
        };
        let Some((rid, registered_at, generation, revision)) = material else {
            debug!(
                cid = o.cid,
                "relay offer without a pending offer for this cid: ignored"
            );
            return;
        };

        let destination = o.destination.to_string();
        let ticket = match crate::relay::tcp::Ticket::try_from_bytes(&o.ticket) {
            Ok(t) => t,
            Err(e) => {
                warn!(cid = o.cid, error = %e, "relay ticket has an invalid format");
                return;
            }
        };
        let paired = tokio::time::timeout(
            RELAY_PAIRING_TIMEOUT,
            crate::relay::tcp::relay_connect_raw(&destination, &ticket, RELAY_PAIRING_TIMEOUT),
        )
        .await
        .unwrap_or_else(|_| Err(anyhow::anyhow!("the pairing timed out")))
        .and_then(|(reader, writer)| {
            crate::peer::link::apply_link_timeouts(&reader)?;
            crate::peer::link::apply_link_timeouts(&writer)?;
            Ok((reader, writer))
        });
        let (reader, writer) = match paired {
            Ok(link) => link,
            Err(e) => {
                warn!(cid = o.cid, destination = %destination, error = %e, "relay did not pair");
                return;
            }
        };
        let material = {
            let mut expected = self.expected_links.lock().await;
            if self.session_generation.load(Ordering::SeqCst) != generation
                || !expected.get(&rid).is_some_and(|m| {
                    m.cid == o.cid
                        && m.registered_at == registered_at
                        && m.generation == generation
                        && m.registered_at.elapsed() < EXPECTED_LINK_TIMEOUT
                })
                || plane.admission_revision(rid).ok() != Some(revision)
            {
                return;
            }
            expected.remove(&rid)
        };
        let Some(material) = material else {
            return;
        };
        let args = crate::peer::link::PeerLinkParams {
            own_rid: plane.current_own_rid(),
            peer_rid: rid,
            own_vip: plane.own_vip(),
            peer_vip: material.vip,
            secret: material.secret,
        };
        match plane
            .negotiate_link(
                reader,
                writer,
                // The side that starts the connection opens the handshake, as on the direct paths.
                crate::peer::link::HandshakeRole::Responder,
                args,
                revision,
                Some("relay"),
                Some(registered_at),
            )
            .await
        {
            Ok(_) => {
                info!(
                    cid = o.cid,
                    rid,
                    destination = %destination,
                    "peer link established over the relay"
                );
                self.inbound_connected(rid);
            }
            Err(e) => warn!(cid = o.cid, rid, error = %e, "handshake over the relay failed"),
        }
    }

    pub fn control_was_active(&self) -> bool {
        self.control_was_active.load(Ordering::SeqCst)
    }

    pub async fn control_state_label(&self) -> Option<String> {
        let machine = self.control_state.lock().await;
        machine.as_ref().map(|m| format!("{:?}", m.state()))
    }

    pub async fn control_session_active(&self) {
        let _evidence = self.presence.lock().await;
        self.mark_control_active().await;
    }

    async fn mark_control_active(&self) {
        self.session_generation.fetch_add(1, Ordering::SeqCst);
        self.activate_control().await;
    }

    async fn activate_control(&self) {
        self.control_was_active.store(true, Ordering::SeqCst);
        let mut machine = self.control_state.lock().await;
        let Some(m) = machine.as_mut() else {
            return;
        };
        for event in [
            ControlEvent::Connect {
                addr: String::new(),
            },
            ControlEvent::VersionExchanged,
            ControlEvent::SrpEstablished,
        ] {
            if let Ok(transitions) = m.handle_event(event) {
                for t in transitions {
                    let _ = m.apply_transition(t);
                }
            }
        }
    }

    pub async fn control_session_failed(&self, reason: &str) {
        let generation = self.session_generation.load(Ordering::SeqCst);
        self.record_control_loss(generation, reason, false).await;
    }

    async fn record_control_loss(&self, generation: u64, reason: &str, replaced: bool) -> bool {
        let mut slot = self.control_session_slot.lock().await;
        let mut evidence = self.presence.lock().await;
        self.record_loss(&mut slot, &mut evidence, generation, reason, replaced)
            .await
    }

    async fn record_loss(
        &self,
        slot: &mut Option<ActiveControl>,
        evidence: &mut PresenceEvidence,
        generation: u64,
        reason: &str,
        replaced: bool,
    ) -> bool {
        if generation != self.session_generation.load(Ordering::SeqCst) {
            return false;
        }
        if replaced {
            self.session_replaced.store(true, Ordering::SeqCst);
        }
        self.control_was_active.store(false, Ordering::SeqCst);
        self.session_generation.fetch_add(1, Ordering::SeqCst);
        let previous_networks = std::mem::take(&mut evidence.broker_networks);
        evidence.networks_at_loss.extend(previous_networks);
        evidence.unconfirmed_since.get_or_insert_with(boot_time);
        *slot = None;
        for (_, acceptance) in self.inbound_accepts.lock().await.drain() {
            acceptance.task.abort();
        }
        for (_, acceptance) in self.relay_accepts.lock().await.drain() {
            acceptance.task.abort();
        }
        let offers = self.pending_offers().await;
        if offers > 0 {
            self.expected_links.lock().await.clear();
            self.roster.lock().await.clear();
            warn!(
                offers,
                "pending link offers dropped: the control session that authorized them is gone"
            );
        }
        let mut machine = self.control_state.lock().await;
        let Some(m) = machine.as_mut() else {
            return true;
        };
        let _ = m.handle_event(ControlEvent::ErrorOccurred {
            reason: reason.to_string(),
        });
        let _ = m.apply_transition(ControlTransition::Fail {
            reason: reason.to_string(),
        });
        true
    }

    async fn start_control_supervision(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            if let Some(ctx) = weak.upgrade() {
                ctx.supervise_control().await;
            }
        })
    }

    async fn supervise_control(self: Arc<Self>) {
        let mut interval = tokio::time::interval(CONTROL_STEP);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut next_keepalive = Instant::now();
        let mut missed_keepalives = 0u32;
        let mut more = false;
        let mut suspended = suspended_time();
        loop {
            if !more {
                interval.tick().await;
            }
            if !self.connected.load(Ordering::SeqCst) {
                return;
            }
            if self.automatic && self.needs_session().await {
                self.attach_session(true).await;
            }
            let slept = suspended_time().saturating_sub(suspended);
            if slept >= RESUME_THRESHOLD {
                suspended += slept;
                self.resumed(slept).await;
                next_keepalive = Instant::now();
                missed_keepalives = MAX_MISSED_KEEPALIVES - 1;
            }
            let probe = Instant::now() >= next_keepalive;
            if probe {
                next_keepalive = Instant::now() + HEARTBEAT_INTERVAL;
            }
            more = self.control_step(probe, &mut missed_keepalives).await;
            self.revoke_unconfirmed(MAX_UNCONFIRMED).await;
            self.reconcile_membership().await;
            if self.rejoin_due.swap(false, Ordering::SeqCst) {
                self.rejoin_networks().await;
            }
        }
    }

    async fn needs_session(&self) -> bool {
        !self.control_was_active()
            && !self.session_replaced.load(Ordering::SeqCst)
            && self.control_session_slot.lock().await.is_none()
    }

    /// The other ends kept their clocks while this computer was suspended.
    async fn resumed(&self, slept: Duration) {
        info!(
            ?slept,
            "the computer was suspended: checking the connections"
        );
        if slept >= LINK_IDLE_LIMIT {
            if let Some(plane) = self.plane.lock().await.clone() {
                for rid in plane.rids() {
                    plane.remove(rid);
                    self.orchestrator.forget_finished(rid);
                }
            }
        }
        self.connections.retry_soon(None);
    }

    /// Logs in again when a message contradicted the known membership: whether such a message is
    /// a complete list is not known, but the snapshot of a login is.
    async fn reconcile_membership(self: &Arc<Self>) {
        let mut slot = self.control_session_slot.lock().await;
        if slot.is_none() {
            return;
        }
        let mut evidence = self.presence.lock().await;
        if !evidence.reconcile_due() {
            return;
        }
        evidence.last_reconcile = Some(Instant::now());
        info!(
            contested = evidence.contested.len(),
            "membership messages disagree: logging in again to confirm the members"
        );
        let generation = self.session_generation.load(Ordering::SeqCst);
        let reason = "confirmation of the memberships";
        self.record_loss(&mut slot, &mut evidence, generation, reason, false)
            .await;
        drop(evidence);
        drop(slot);
        self.attach_session(true).await;
    }

    /// Ends the authorization of members that no control session confirmed for `limit`.
    async fn revoke_unconfirmed(&self, limit: Duration) {
        let mut evidence = self.presence.lock().await;
        if evidence
            .unconfirmed_since
            .is_none_or(|since| boot_time().saturating_sub(since) < limit)
        {
            return;
        }
        let generation = self.session_generation.load(Ordering::SeqCst);
        let revoked = evidence.keep_confirmed_members(generation, |_, _| false);
        evidence.end_unconfirmed_time(generation);
        if !revoked.is_empty() {
            warn!(
                members = revoked.len(),
                "authorization ended: no control session confirmed these members"
            );
        }
        for rid in revoked {
            self.peer_manager.lock().await.remove_peer(rid);
            self.revoke_peer_authorization(rid).await;
        }
    }

    fn set_vpn_error(&self, error: Option<String>) {
        *self.vpn_error.lock().unwrap_or_else(|e| e.into_inner()) = error;
    }

    /// An accepted link came from the peer, but the peer may be the end that is gone when it is
    /// lost: the automatic mode then dials from here.
    fn inbound_connected(&self, rid: u64) {
        if self.automatic {
            self.connections.connected(rid);
        }
    }

    /// Messages are applied before the slot is released: a join that starts later never
    /// races with a removal that was read earlier. Returns whether more data is waiting.
    async fn control_step(self: &Arc<Self>, probe: bool, missed_keepalives: &mut u32) -> bool {
        let mut slot = self.control_session_slot.lock().await;
        let generation = self.session_generation.load(Ordering::SeqCst);
        let mut failure = None;
        let mut messages = Vec::new();
        let mut more = false;
        match slot.as_mut() {
            Some(active_control) => {
                let session = &mut active_control.session;
                let outcome =
                    tokio::task::block_in_place(|| -> std::result::Result<(), ControlFlowError> {
                        if probe {
                            let start = Instant::now();
                            let answered = session.probe_keepalive(KEEPALIVE_WINDOW)?;
                            *missed_keepalives = if answered { 0 } else { *missed_keepalives + 1 };
                            let micros = if answered {
                                (start.elapsed().as_micros() as u64).max(1)
                            } else {
                                0
                            };
                            self.broker_rtt_us_atomic.store(micros, Ordering::SeqCst);
                        }
                        let start = Instant::now();
                        for _ in 0..MAX_MESSAGES_PER_STEP {
                            if !session.data_ready() {
                                return Ok(());
                            }
                            if start.elapsed() > MAX_READ_TIME_PER_STEP {
                                break;
                            }
                            session.receive_one()?;
                        }
                        more = session.data_ready();
                        Ok(())
                    });
                while let Some(message) = session.take_pending() {
                    messages.push(message);
                }
                if let Err(e) = outcome {
                    if e.identity_replaced() {
                        self.session_replaced.store(true, Ordering::SeqCst);
                    }
                    failure = Some(e.to_string());
                } else if *missed_keepalives >= MAX_MISSED_KEEPALIVES {
                    failure = Some("no answer from the server to the heartbeat".to_string());
                }
            }
            None if self.control_was_active() => {
                failure = Some("the control channel is not active".to_string());
            }
            None => return false,
        }
        for message in messages {
            self.apply_server_message(generation, message).await;
        }
        let Some(reason) = failure else {
            return more;
        };
        *missed_keepalives = 0;
        self.broker_rtt_us_atomic.store(0, Ordering::SeqCst);
        let was_active = self.control_was_active();
        let replaced = self.session_replaced.load(Ordering::SeqCst);
        warn!(error = %reason, replaced, "control session lost");
        let recorded = if was_active {
            let mut evidence = self.presence.lock().await;
            self.record_loss(&mut slot, &mut evidence, generation, &reason, replaced)
                .await
        } else {
            *slot = None;
            false
        };
        drop(slot);
        if recorded && replaced {
            self.set_vpn_error(Some(reason));
            // Whoever uses this identity now decides about its networks.
            self.revoke_unconfirmed(Duration::ZERO).await;
        } else if recorded {
            self.attach_session(false).await;
        }
        false
    }

    async fn apply_server_message(
        self: &Arc<Self>,
        generation: u64,
        message: crate::protocol::control::ServerMessage,
    ) {
        use crate::protocol::control::ServerMessage;
        if generation != self.session_generation.load(Ordering::SeqCst) {
            return;
        }
        let candidate_cid = match &message {
            ServerMessage::UdpCandidates(c) => Some(c.cid),
            ServerMessage::MappedEndpoint(e) => Some(e.cid),
            _ => None,
        };
        if let Some(cid) = candidate_cid {
            if let Some(acceptance) = self.inbound_accepts.lock().await.get_mut(&cid) {
                acceptance.inbound.forward(&message);
            }
        }
        match message {
            ServerMessage::Networks(snapshot) => {
                self.apply_network_snapshot(generation, snapshot, true)
                    .await;
            }
            ServerMessage::NetworkResponse(NetworkResponse {
                action: NetworkActionCode::Join,
                error_code: None,
                snapshot: Some(snapshot),
                ..
            }) => {
                self.apply_network_snapshot(generation, snapshot, false)
                    .await;
            }
            ServerMessage::NetworksChanges(changes) => {
                if changes.dropped > 0 {
                    warn!(
                        dropped = changes.dropped,
                        first = ?changes.first_error,
                        "unreadable membership additions skipped"
                    );
                }
                self.apply_discovery(generation, &changes).await;
            }
            ServerMessage::Heartbeat(_) => {
                if let Some(m) = self.control_state.lock().await.as_mut() {
                    let _ = m.handle_event(ControlEvent::KeepaliveAckReceived);
                }
            }
            ServerMessage::NewConnection(nc) => match self.decide_offer(&nc).await {
                connections::OfferDecision::Accept => self.accept_offer(nc, generation).await,
                connections::OfferDecision::Hold => {
                    debug!(
                        rid = nc.rid,
                        cid = nc.cid,
                        "offer held: our own dial goes first"
                    );
                }
                connections::OfferDecision::Ignore(reason) => {
                    debug!(rid = nc.rid, cid = nc.cid, reason, "offer ignored");
                }
            },
            ServerMessage::RelayOffer(offer) => self.start_relay_acceptance(offer).await,
            ServerMessage::Chats(listed) => self.chats().list(listed),
            ServerMessage::ChatEvents(events) => {
                let own_rid = *self.own_rid.lock().await;
                let blocked = self.presence.lock().await.blocked.clone();
                self.chats().apply(events, own_rid, &blocked);
            }
            _ => {}
        }
    }

    /// Waits in short steps, so that a session attached by a join is supervised at once.
    async fn wait_backoff(&self, backoff: Duration) -> bool {
        // Clients that lost the service together do not come back together.
        let backoff = backoff + backoff.mul_f64(rand::random_range(0.0..0.5));
        let start = Instant::now();
        while start.elapsed() < backoff {
            tokio::time::sleep(CONTROL_STEP.min(backoff)).await;
            if !self.connected.load(Ordering::SeqCst)
                || self.session_replaced.load(Ordering::SeqCst)
                || self
                    .control_session_slot
                    .try_lock()
                    .is_ok_and(|slot| slot.is_some())
            {
                return false;
            }
        }
        true
    }

    /// How many sessions in a row ended soon after the login, with the one that just ended.
    fn short_sessions(&self) -> u32 {
        let last = self.last_login.lock().unwrap_or_else(|e| e.into_inner());
        match *last {
            Some((at, earlier)) if at.elapsed() < STABLE_SESSION => earlier.saturating_add(1),
            _ => 0,
        }
    }

    fn record_login(&self, short_sessions: u32) {
        let mut last = self.last_login.lock().unwrap_or_else(|e| e.into_inner());
        *last = Some((Instant::now(), short_sessions));
    }

    /// Logs in until it works, another request logged in, or the VPN is switched off.
    async fn attach_session(self: &Arc<Self>, at_once: bool) {
        // A service that accepts a login and then ends it is asked less and less often.
        let short_sessions = if at_once { 0 } else { self.short_sessions() };
        let mut attempt = short_sessions;
        let mut wait = !at_once;
        loop {
            if wait && !self.wait_backoff(Self::control_backoff(attempt)).await {
                return;
            }
            wait = true;
            let address = format!("{}:{}", self.config.server.address, self.config.server.port);
            let outcome = self.attach_once().await;
            match outcome {
                Ok(Attached::New) => {
                    self.record_login(short_sessions);
                    self.set_vpn_error(None);
                    self.fix_identity_after_join().await;
                    self.apply_login_messages().await;
                    self.rejoin_networks().await;
                    if short_sessions == 0 {
                        self.connections.retry_soon(None);
                    }
                    info!(%address, attempt, "control session established");
                    return;
                }
                Ok(Attached::Already) => return,
                Err(e) if !self.automatic && e.is::<MissingIdentity>() => {
                    warn!(error = %e, "identity missing: control session reconnect stopped");
                    return;
                }
                Err(e)
                    if e.downcast_ref::<ControlFlowError>()
                        .is_some_and(ControlFlowError::identity_replaced) =>
                {
                    warn!(error = %e, "another device uses this identity");
                    self.session_replaced.store(true, Ordering::SeqCst);
                    self.set_vpn_error(Some(e.to_string()));
                    self.revoke_unconfirmed(Duration::ZERO).await;
                    return;
                }
                Err(e) => {
                    attempt += 1;
                    self.set_vpn_error(Some(e.to_string()));
                    warn!(
                        %address,
                        attempt,
                        backoff = ?Self::control_backoff(attempt),
                        error = %e,
                        "control session not established"
                    );
                    self.revoke_unconfirmed(MAX_UNCONFIRMED).await;
                }
            }
        }
    }

    async fn attach_once(&self) -> Result<Attached> {
        let forced_identity = self.forced_identity.lock().await.clone();
        let identity = match forced_identity {
            Some(identity) => identity,
            None => tokio::task::block_in_place(|| {
                crate::client::control_flow::load_identity(&self.identity_dir())
            })
            .map_err(|e| MissingIdentity(e.to_string()))?,
        };
        *self.own_name.lock().await = Some(identity.name.clone());
        let mut slot = self.control_session_slot.lock().await;
        if slot.is_some() {
            return Ok(Attached::Already);
        }
        let epoch = self.power_epoch.load(Ordering::SeqCst);
        let mut attached = None;
        self.attach_control(&mut attached, identity, epoch).await?;
        self.adopt_session(&mut slot, attached).await;
        Ok(Attached::New)
    }

    /// The snapshot of the login is already queued: applied now, the rejoin knows which networks
    /// the server still lists.
    async fn apply_login_messages(self: &Arc<Self>) {
        let mut slot = self.control_session_slot.lock().await;
        let generation = self.session_generation.load(Ordering::SeqCst);
        let mut messages = Vec::new();
        if let Some(active) = slot.as_mut() {
            while let Some(message) = active.session.take_pending() {
                messages.push(message);
            }
        }
        for message in messages {
            self.apply_server_message(generation, message).await;
        }
    }

    async fn reset_control_machine(&self) {
        let mut machine = self.control_state.lock().await;
        *machine = Some(ControlStateMachine::new());
    }

    async fn rejoin_networks(&self) {
        let _change = self.network_change_lock.lock().await;
        let epoch = self.power_epoch.load(Ordering::SeqCst);
        let generation = self.session_generation.load(Ordering::SeqCst);
        // A join that attached this session already confirmed its own network, and the server
        // still has the memberships that it lists.
        let (joined_generation, confirmed, listed) = {
            let evidence = self.presence.lock().await;
            let (joined_generation, confirmed) = evidence.joined_on_session.clone();
            (
                joined_generation,
                confirmed,
                evidence.broker_networks.clone(),
            )
        };
        let mut names = self.joined_networks.lock().await.clone();
        names.retain(|name| {
            (joined_generation != generation || !confirmed.contains(name))
                && !listed.contains_key(name)
        });
        let preferred = self.active_network.lock().await.clone();
        for name in names {
            if !self.control_was_active()
                || generation != self.session_generation.load(Ordering::SeqCst)
            {
                return;
            }
            if self.control_session_slot.lock().await.is_none() {
                return;
            }
            let password = self.network_passwords.lock().await.get(&name).cloned();
            let Some(password) = password else {
                warn!(network = %name, "network has no stored password: rejoin from the interface");
                continue;
            };
            let origin = JoinOrigin::Rejoin {
                select: preferred.as_deref() == Some(name.as_str()),
            };
            match self
                .join_over_session(epoch, &name, JoinAccess::Password(&password), origin)
                .await
            {
                Ok((response, recorded)) => {
                    if response.error_code.is_some() {
                        warn!(
                            network = %name,
                            error = ?response.error_code,
                            "network rejoin failed after reconnect"
                        );
                    } else {
                        if !recorded {
                            return;
                        }
                        self.fix_identity_after_join().await;
                        info!(network = %name, "network rejoined after reconnect");
                    }
                }
                Err(e) => {
                    warn!(network = %name, error = %e, "network rejoin failed after reconnect");
                }
            }
        }
        // Without a session nothing can be confirmed: the next one reconciles.
        let mut confirmed_networks: std::collections::BTreeSet<_> =
            match self.control_session_slot.lock().await.as_ref() {
                Some(active_control) => active_control
                    .session
                    .attach_networks()
                    .into_iter()
                    .flatten()
                    .map(|network| network.nid)
                    .collect(),
                None => return,
            };
        let mut evidence_entry = self.presence.lock().await;
        if generation != self.session_generation.load(Ordering::SeqCst) {
            return;
        }
        confirmed_networks.extend(evidence_entry.broker_networks.values().copied());
        let previous_networks: std::collections::BTreeSet<_> =
            std::mem::take(&mut evidence_entry.networks_at_loss)
                .into_values()
                .collect();
        let mut unconfirmed = Vec::new();
        for nid in previous_networks.difference(&confirmed_networks) {
            unconfirmed.extend(evidence_entry.remove_links_for(nid));
        }
        unconfirmed.extend(
            evidence_entry
                .keep_confirmed_members(generation, |_, nid| confirmed_networks.contains(nid)),
        );
        evidence_entry.end_unconfirmed_time(generation);
        for rid in unconfirmed {
            self.peer_manager.lock().await.remove_peer(rid);
            self.revoke_peer_authorization(rid).await;
        }
        if !evidence_entry
            .network
            .as_ref()
            .is_some_and(|(current, _)| *current == generation)
        {
            let network = evidence_entry.broker_networks.keys().next().cloned();
            evidence_entry.network = network.as_ref().map(|name| (generation, name.clone()));
            *self.active_network.lock().await = network;
        }
    }

    /// Closes the plane and its links first, then waits for the tasks that still hold it.
    pub async fn tear_down_plane(&self) {
        self.official_target.lock().await.take();
        let plane = self.plane.lock().await.take();
        if let Some(plane) = plane {
            plane.close();
            for rid in plane.rids() {
                plane.remove(rid);
            }
        }
        let mut tasks = Vec::new();
        tasks.extend(self.tap_reader.lock().await.take());
        tasks.extend(self.reaper.lock().await.take());
        tasks.extend(self.connection_task.lock().await.take());
        tasks.extend(self.control_task.lock().await.take());
        tasks.extend(self.accept_tasks.lock().await.drain().map(|(_, task)| task));
        tasks.extend(self.dials.lock().await.drain().map(|(_, dial)| dial.task));
        tasks.extend(
            self.inbound_accepts
                .lock()
                .await
                .drain()
                .map(|(_, acceptance)| acceptance.task),
        );
        tasks.extend(
            self.relay_accepts
                .lock()
                .await
                .drain()
                .map(|(_, acceptance)| acceptance.task),
        );
        for task in &tasks {
            task.abort();
        }
        self.connections.powered_off();
        *self.tunnel.lock().await = None;
        *self.link_listener.lock().await = None;
        self.expected_links.lock().await.clear();
        let deadline = tokio::time::Instant::now() + TASK_SHUTDOWN_TIMEOUT;
        for task in tasks {
            if tokio::time::timeout_at(deadline, task).await.is_err() {
                warn!("a daemon task did not stop in time");
                break;
            }
        }
        self.orchestrator.forget_all();
    }

    /// Requested by the user, who wins over every automatic start.
    async fn switch_off(&self) -> Result<()> {
        self.power_wanted.send_replace(false);
        self.end_power(true).await
    }

    /// The daemon stops: the choice of the user stays stored for the next start.
    async fn shut_down(&self) {
        let _ = self.end_power(false).await;
    }

    /// The VPN is off afterwards in any case. An error means that the choice was not stored.
    async fn end_power(&self, by_user: bool) -> Result<()> {
        // Counted before the wait, so that a power-on requested later is not refused.
        self.power_off_requests.fetch_add(1, Ordering::SeqCst);
        let _power = self.power_lock.lock().await;
        let stored = if by_user {
            self.choose_power(false)
        } else {
            Ok(())
        };
        self.power_off().await;
        if by_user {
            self.connections.forget_pauses();
            self.set_vpn_error(None);
        }
        stored
    }

    async fn power_off_failed_plane(&self, plane: Arc<crate::datapath::DataPlane>) {
        let _power = self.power_lock.lock().await;
        let current = self
            .plane
            .lock()
            .await
            .as_ref()
            .is_some_and(|current| Arc::ptr_eq(current, &plane));
        drop(plane);
        if current {
            error!("virtual interface failed: powering off");
            self.power_off().await;
            self.set_vpn_error(Some("the virtual interface failed".to_string()));
        }
    }

    /// Needs `power_lock`. Forwarding stops before anything that can wait for the broker.
    async fn power_off(&self) {
        self.connected.store(false, Ordering::SeqCst);
        self.power_epoch.fetch_add(1, Ordering::SeqCst);
        self.control_streams.interrupt();
        let tap = self
            .plane
            .lock()
            .await
            .as_ref()
            .map(|plane| Arc::downgrade(&plane.tap));
        self.tear_down_plane().await;
        self.reset_presence().await;
        *self.virtual_ip.lock().await = None;
        *self.active_network.lock().await = None;
        self.forget_network_password().await;
        if let Some(mut machine) = self.control_state.lock().await.take() {
            let _ = machine.handle_event(ControlEvent::CloseRequested);
        }
        // A holder that is still connecting never installs a session: the epoch changed.
        if let Ok(mut slot) =
            tokio::time::timeout(SLOT_RELEASE_TIMEOUT, self.control_session_slot.lock()).await
        {
            *slot = None;
        }
        // Link threads keep the interface open until they notice the shutdown, and a power-on
        // before that would find the interface busy.
        let deadline = Instant::now() + TAP_RELEASE_TIMEOUT;
        while tap.as_ref().is_some_and(|tap| tap.strong_count() > 0) && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // An interface that is still open keeps its rules. The next start replaces them.
        if tap.is_none_or(|tap| tap.strong_count() == 0) {
            self.lower_firewall();
        }
        self.power_lost.notify_one();
    }

    /// The interface needs the VIP that the server assigned, so a new device registers first.
    async fn switch_on(&self) -> IpcResponse {
        let requests = self.power_off_requests.load(Ordering::SeqCst);
        if !self.connected.load(Ordering::SeqCst) && !self.config.interface.mock_mode {
            let _change = self.network_change_lock.lock().await;
            if let Err(e) = self.load_or_register_identity().await {
                warn!(error = %e, "no device identity: the VPN stays off");
                return IpcResponse::Error {
                    code: 503,
                    message: format!("The identity of this device could not be obtained: {e}"),
                };
            }
        }
        let _power = self.power_lock.lock().await;
        if !self.connected.load(Ordering::SeqCst)
            && requests != self.power_off_requests.load(Ordering::SeqCst)
        {
            return IpcResponse::Error {
                code: 409,
                message: "the VPN was turned off before it was completely on".to_string(),
            };
        }
        // Not stored: the VPN works now and stays off after the next start.
        let _ = self.choose_power(true);
        // Only the user may take the identity back from another device.
        if !self.connected.load(Ordering::SeqCst) {
            self.session_replaced.store(false, Ordering::SeqCst);
        }
        self.power_on().await
    }

    /// Needs `power_lock`.
    async fn power_on(&self) -> IpcResponse {
        if self.stopping.load(Ordering::SeqCst) {
            return IpcResponse::Error {
                code: 503,
                message: "the daemon is stopping".to_string(),
            };
        }
        if self.connected.load(Ordering::SeqCst) {
            return IpcResponse::Success {
                message: "The daemon is already connected".to_string(),
            };
        }
        let Some(context_ref) = self.self_ref.lock().await.upgrade() else {
            error!("daemon context dropped before the network task");
            return IpcResponse::Error {
                code: 500,
                message: "the internal state of the daemon is not available".to_string(),
            };
        };
        info!("SwitchPower(true): connecting tunnel and session");
        let assigned_ip = if self.config.interface.mock_mode {
            Ipv4Addr::new(26, 100, 200, 1)
        } else {
            let identity =
                self.forced_identity.lock().await.clone().or_else(|| {
                    crate::client::control_flow::load_identity(&self.identity_dir()).ok()
                });
            match identity {
                Some(id) => {
                    *self.own_rid.lock().await = id.rid;
                    *self.own_name.lock().await = Some(id.name);
                    Ipv4Addr::from(id.vip)
                }
                None => {
                    return IpcResponse::Error {
                        code: 503,
                        message: "this device has no identity yet".to_string(),
                    }
                }
            }
        };
        // A request that outlived the last power-off may have left something behind.
        self.reset_presence().await;
        *self.virtual_ip.lock().await = Some(assigned_ip);

        let vip_bytes = assigned_ip.octets();
        let interface_mac = crate::ethernet::mac_for_vip(vip_bytes);
        let t_cfg = TunnelConfig {
            local_ip: Some(assigned_ip.to_string()),
            mac_address: Some(interface_mac),
            mock_mode: self.config.interface.mock_mode,
            interface_name: self.config.interface.interface_name.clone(),
            ..Default::default()
        };
        // Before the interface, which must not be open to the members for a moment.
        if let Err(e) = self.raise_firewall() {
            error!(error = %e, "no firewall: the interface stays closed");
            *self.virtual_ip.lock().await = None;
            return IpcResponse::Error {
                code: 501,
                message: format!("The firewall of the interface could not be set: {e}"),
            };
        }
        let mut t = Tunnel::new(t_cfg);
        if let Err(e) = t.open() {
            warn!("TAP interface open warning (requires root): {}", e);
        }
        *self.tunnel.lock().await = Some(t);
        let interface_real = {
            let guard = self.tunnel.lock().await;
            guard
                .as_ref()
                .map(|t| t.config().interface_name.clone())
                .unwrap_or_default()
        };
        let mac_matches = self
            .tunnel
            .lock()
            .await
            .as_ref()
            .map(|t| t.config().mock_mode)
            .unwrap_or(false)
            || crate::tunnel::netlink::InterfaceConfigurator::current_mac(&interface_real)
                .map(|m| m == interface_mac)
                .unwrap_or(false);

        let tap = {
            let mut guard = self.tunnel.lock().await;
            guard.as_mut().and_then(|t| t.take_device())
        };
        if let Some(device_handle) = tap {
            if !mac_matches {
                error!(
                    expected_mac = ?interface_mac,
                    "interface MAC is not derived from the VIP: classification would drop every local frame; data plane stays down"
                );
                *self.tunnel.lock().await = None;
                *self.virtual_ip.lock().await = None;
                return IpcResponse::Error {
                    code: 501,
                    message: format!(
                        "the interface {} did not get the MAC {:02x?} derived from the VIP",
                        interface_real, interface_mac
                    ),
                };
            }
            let own_rid = *self.own_rid.lock().await;
            let vip = assigned_ip.octets();
            let name = match &device_handle {
                crate::tunnel::tap::AnyTap::Linux(t) => t.name().to_string(),
                crate::tunnel::tap::AnyTap::Mock(_) => "mock".to_string(),
            };
            let local_node = crate::ethernet::NodeAddr::new(crate::ethernet::mac_for_vip(vip), vip);
            let mtu = self
                .tunnel
                .lock()
                .await
                .as_ref()
                .map(|t| t.config().mtu as usize)
                .unwrap_or(1500);
            let tap_local = Arc::new(crate::datapath::LocalTap {
                device: Arc::new(device_handle),
                mtu,
            });
            let mut plane = crate::datapath::DataPlane::new(local_node, own_rid, tap_local);
            if !self.manual_links_enabled.load(Ordering::SeqCst) {
                plane = plane.for_members_only();
            }
            let plane = Arc::new(plane);
            *self.plane.lock().await = Some(plane.clone());
            info!(
                interface = %name,
                vip = ?vip,
                mac = ?local_node.mac,
                "data plane operational"
            );
            let reader = Self::start_tap_reader(plane.clone(), Arc::new(AtomicBool::new(true)));
            *self.tap_reader.lock().await = Some(reader);
            let reaper = self.start_reaper(plane.clone()).await;
            *self.reaper.lock().await = Some(reaper);
            let manager = self.start_connection_manager().await;
            *self.connection_task.lock().await = Some(manager);
        } else {
            warn!("TAP did not open: the data plane stays down and is not reported healthy");
            *self.tunnel.lock().await = None;
            *self.virtual_ip.lock().await = None;
            return IpcResponse::Error {
                code: 501,
                message: "the TAP interface did not open: there is no data plane".to_string(),
            };
        }

        *self.control_state.lock().await = Some(ControlStateMachine::new());

        self.rejoin_due.store(false, Ordering::SeqCst);
        self.power_epoch.fetch_add(1, Ordering::SeqCst);
        self.connected.store(true, Ordering::SeqCst);
        self.set_vpn_error(None);
        let supervision = context_ref.start_control_supervision().await;
        *self.control_task.lock().await = Some(supervision);
        IpcResponse::Success {
            message: format!("Connected with IP {}", assigned_ip),
        }
    }

    pub(crate) async fn install_official_plane(&self, plane: Arc<crate::datapath::DataPlane>) {
        *self.virtual_ip.lock().await = Some(plane.own_vip().into());
        *self.own_rid.lock().await = plane.current_own_rid();
        *self.plane.lock().await = Some(plane);
        self.official_mode.store(true, Ordering::SeqCst);
        self.connected.store(true, Ordering::SeqCst);
        *self.connection_task.lock().await = Some(self.start_connection_manager().await);
    }

    pub(crate) async fn authorize_official_target(
        &self,
        target: Option<(crate::orchestration::DialTarget, bool)>,
    ) {
        *self.official_target.lock().await = target;
    }

    pub async fn connect_peer_via_broker(&self, rid: u64) -> Result<&'static str> {
        let transport = self.negotiate_peer_via_broker(rid, false).await?;
        self.connections.connected(rid);
        Ok(transport)
    }

    /// `direct_retry`: a connection over the relay may be replaced by a direct one.
    async fn negotiate_peer_via_broker(
        &self,
        rid: u64,
        direct_retry: bool,
    ) -> Result<&'static str> {
        use crate::orchestration::AttemptFailure;
        let maybe_plane = self.plane.lock().await.clone();
        let Some(plane) = maybe_plane else {
            self.orchestrator
                .record_failure(rid, AttemptFailure::NoCandidates);
            return Err(anyhow::anyhow!("no data plane: turn the interface on"));
        };
        let mut policy = self.connections.dial_policy(rid);
        let live = plane.link(rid).filter(|link| !link.dead);
        // A live link is only replaced by the transport that the user chose, or by a direct path
        // instead of the relay.
        let transport = live
            .as_ref()
            .and_then(|link| link.route.as_deref())
            .and_then(crate::orchestration::policy::Transport::from_route);
        let chosen = transport.is_some_and(|transport| !policy.mode.allows(transport));
        policy.direct_only = direct_retry
            && !chosen
            && transport == Some(crate::orchestration::policy::Transport::Relay);
        let replaces = chosen || policy.direct_only;
        if live.is_some() && !replaces {
            return Err(anyhow::anyhow!("peer {rid} is already connected"));
        }
        // Read before the roster: a VIP that changes afterwards invalidates this revision.
        let revision = plane.admission_revision(rid)?;
        let (target, enet_only) = if self.official_mode.load(Ordering::SeqCst) {
            let (target, enet_only) = self
                .official_target
                .lock()
                .await
                .clone()
                .filter(|(target, _)| target.rid == rid)
                .ok_or_else(|| {
                    anyhow::anyhow!("peer {rid} is not authorized in the official roster")
                })?;
            (target, enet_only)
        } else {
            let (server, vip) = {
                let roster = self.roster.lock().await;
                let info = roster.get(&rid).ok_or_else(|| {
                    anyhow::anyhow!("peer {rid} is not in the roster of the network")
                })?;
                (
                    info.server
                        .ok_or_else(|| anyhow::anyhow!("peer {rid} has no server in the roster"))?,
                    info.vip
                        .ok_or_else(|| anyhow::anyhow!("peer {rid} has no VIP in the roster"))?,
                )
            };
            let own_rid = *self.own_rid.lock().await;
            if own_rid == 0 {
                return Err(anyhow::anyhow!(
                    "own rid unknown: the control session has not given it yet"
                ));
            }
            let (name, credential) = {
                let control = self.control_session_slot.lock().await;
                match control.as_ref() {
                    Some(active_control) => {
                        anyhow::ensure!(
                            active_control.identity.rid == own_rid,
                            "the identity of the control session does not match the plane"
                        );
                        (
                            active_control.identity.name.clone(),
                            active_control.identity.credential.clone(),
                        )
                    }
                    None => (
                        self.config.identity.device_id.clone(),
                        self.config.identity.password.clone().into_bytes(),
                    ),
                }
            };
            let server_key_modulus = self
                .control_key_modulus
                .lock()
                .await
                .clone()
                .unwrap_or_default();
            let target = crate::orchestration::DialTarget {
                rid,
                vip,
                server,
                port: crate::orchestration::CONTROL_PORT,
                own_rid,
                name,
                credential,
                server_key_modulus,
                relay_only: false,
                is_acceptor: false,
                prefer_direct: false,
            };
            info!(
                rid,
                source = "rust",
                replaces,
                "offer requested from the broker"
            );
            (target, false)
        };
        let orch = Arc::clone(&self.orchestrator);
        orch.allow_new_attempt(rid);
        if enet_only {
            policy.mode = crate::orchestration::policy::TransportMode::Enet;
        }
        info!(rid, mode = policy.mode.name(), "connecting to the peer");
        let (_, transport) = orch
            .connect_admitted(&plane, target, revision, policy)
            .await?;
        Ok(transport)
    }

    pub async fn open_peer_link(
        &self,
        addr: String,
        rid: u64,
        own_rid: u64,
        vip: [u8; 4],
        secret: Vec<u8>,
        listen: bool,
    ) -> Result<()> {
        self.open_peer_link_with_cid(addr, rid, own_rid, vip, secret, listen, 0)
            .await
    }

    pub async fn open_peer_link_with_cid(
        &self,
        addr: String,
        rid: u64,
        own_rid: u64,
        vip: [u8; 4],
        secret: Vec<u8>,
        listen: bool,
        cid: u64,
    ) -> Result<()> {
        let plane = self
            .plane
            .lock()
            .await
            .clone()
            .ok_or_else(|| anyhow::anyhow!("the data plane is not running"))?;
        plane.set_own_rid(own_rid);
        let secret = crate::peer::secret::PeerSecret::new(secret)
            .map_err(|e| anyhow::anyhow!("secret outside of 6..=1024 bytes: {e:?}"))?;

        if listen {
            let existing = self.link_listener.lock().await.clone();
            let listener = match existing {
                Some(l)
                    if l.local_addr().map(|a| a.to_string()).ok().as_deref()
                        == Some(addr.as_str()) =>
                {
                    info!(address_text = %addr, "link listener already active: reusing the socket");
                    l
                }
                _ => Arc::new(
                    tokio::net::TcpListener::bind(&addr)
                        .await
                        .map_err(|e| anyhow::anyhow!("listen on {addr}: {e}"))?,
                ),
            };
            let real = listener
                .local_addr()
                .map_err(|e| anyhow::anyhow!("address of the listener: {e}"))?;

            let mut expected = self.expected_links.lock().await;
            expected.retain(|_, m| m.registered_at.elapsed() < EXPECTED_LINK_TIMEOUT);
            if expected.len() >= MAX_EXPECTED_LINKS {
                return Err(anyhow::anyhow!(
                    "there are {} expected peers, the maximum is {}; wait until one expires or is accepted",
                    expected.len(),
                    MAX_EXPECTED_LINKS
                ));
            }
            if expected.contains_key(&rid) {
                return Err(anyhow::anyhow!(
                    "there is already a pending offer for rid {}: a second offer for the same rid is refused and does not replace the first one",
                    rid
                ));
            }
            expected.insert(
                rid,
                OfferMaterial {
                    registered_at: Instant::now(),
                    vip,
                    secret,
                    cid,
                    generation: self.session_generation.load(Ordering::SeqCst),
                },
            );
            drop(expected);

            info!(address_text = %real, rid, vip = ?vip, "data plane listening for the peer link");
            *self.link_listener.lock().await = Some(Arc::clone(&listener));
            *self.own_rid.lock().await = own_rid;
            self.arm_link_accept(Arc::clone(&listener)).await;
            return Err(anyhow::anyhow!(
                "peer listener active on {} for rid {}, waiting for the connection of the peer; no peer is connected yet",
                real,
                rid
            ));
        }

        let stream = tokio::net::TcpStream::connect(&addr)
            .await
            .map_err(|e| anyhow::anyhow!("connect {addr}: {e}"))?;
        let (r, w) = crate::peer::link::split_tcp(stream.into_std()?)?;
        let stored_secret = secret.clone();
        plane
            .open_link_with_route(r, w, rid, vip, secret, Some("TCP"))
            .await
            .map_err(|e| anyhow::anyhow!("peer link refused: {e}"))?;
        self.guard_own_rid(own_rid).await;
        self.connections.keep_direct_target(
            rid,
            connections::DirectTarget {
                addr,
                own_rid,
                vip,
                secret: stored_secret,
            },
        );
        Ok(())
    }

    pub async fn forget_network_password(&self) {
        self.network_passwords.lock().await.clear();
    }

    pub async fn forget_password_for(&self, name: &str) {
        self.network_passwords.lock().await.remove(name);
    }

    pub(crate) fn forget_connection(&self, rid: u64) {
        self.connections.revoked(rid);
    }

    pub async fn pending_reconnects(&self) -> usize {
        self.connections.wanted().len()
    }

    async fn guard_own_rid(&self, own_rid: u64) {
        if own_rid != 0 {
            *self.own_rid.lock().await = own_rid;
        }
    }

    pub async fn accept_pending_link(&self, rid: u64, vip: [u8; 4]) -> Result<u64> {
        let plane = self
            .plane
            .lock()
            .await
            .clone()
            .ok_or_else(|| anyhow::anyhow!("the data plane is not running"))?;
        let listener = self
            .link_listener
            .lock()
            .await
            .clone()
            .ok_or_else(|| anyhow::anyhow!("there is no peer listener"))?;

        let (generation, cid, registered_at, revision) = {
            let expected = self.expected_links.lock().await;
            let generation = self.session_generation.load(Ordering::SeqCst);
            let material = expected
                .get(&rid)
                .filter(|m| {
                    m.generation == generation && m.registered_at.elapsed() < EXPECTED_LINK_TIMEOUT
                })
                .ok_or_else(|| anyhow::anyhow!("no current server material for rid {rid}"))?;
            (
                generation,
                material.cid,
                material.registered_at,
                plane.admission_revision(rid)?,
            )
        };
        let _ = vip;

        let (stream, source) = listener
            .accept()
            .await
            .map_err(|e| anyhow::anyhow!("accept peer: {e}"))?;
        let (r, w) = crate::peer::link::split_tcp(stream.into_std()?)?;
        info!(source = %source, "peer link arrived on the listener");

        let material = {
            let mut expected = self.expected_links.lock().await;
            anyhow::ensure!(
                generation == self.session_generation.load(Ordering::SeqCst)
                    && expected.get(&rid).is_some_and(|m| {
                        m.generation == generation
                            && m.cid == cid
                            && m.registered_at == registered_at
                            && m.registered_at.elapsed() < EXPECTED_LINK_TIMEOUT
                    })
                    && plane.admission_revision(rid).ok() == Some(revision),
                "the expected offer for rid {rid} is no longer current"
            );
            expected
                .remove(&rid)
                .ok_or_else(|| anyhow::anyhow!("server material used up for rid {rid}"))?
        };

        let args = crate::peer::link::PeerLinkParams {
            own_rid: plane.current_own_rid(),
            peer_rid: rid,
            own_vip: plane.own_vip(),
            peer_vip: material.vip,
            secret: material.secret,
        };
        plane
            .negotiate_link(
                r,
                w,
                crate::peer::link::HandshakeRole::Responder,
                args,
                revision,
                Some("TCP"),
                None,
            )
            .await
            .map_err(|e| anyhow::anyhow!("peer link refused: {e}"))
    }

    async fn arm_link_accept(&self, listener: Arc<tokio::net::TcpListener>) {
        let key = match listener.local_addr() {
            Ok(a) => a,
            Err(e) => {
                warn!(error = %e, "link listener has no address: accept loop not armed");
                return;
            }
        };
        {
            let tasks = self.accept_tasks.lock().await;
            if let Some(h) = tasks.get(&key) {
                if !h.is_finished() {
                    return;
                }
            }
        }

        let plane_ref = Arc::clone(&self.plane);
        let expected = Arc::clone(&self.expected_links);
        let ctx_generation = Arc::clone(&self.session_generation);
        let closing_now = plane_ref
            .lock()
            .await
            .as_ref()
            .map(|p| p.closing())
            .unwrap_or(true);
        if closing_now {
            info!("plane closing: accept loop not armed");
            return;
        }

        let counter = Arc::clone(&self.armed_accept_loops);
        let task_plane_ref = Arc::clone(&plane_ref);
        let handle = tokio::spawn(async move {
            counter.fetch_add(1, Ordering::SeqCst);
            let outbound_counter = counter;
            loop {
                let maybe_plane = task_plane_ref.lock().await.clone();
                let Some(plane) = maybe_plane else {
                    info!("data plane closed: accept loop stopped");
                    outbound_counter.fetch_sub(1, Ordering::SeqCst);
                    return;
                };
                if plane.closing() {
                    info!("plane closing: accept loop stopped");
                    outbound_counter.fetch_sub(1, Ordering::SeqCst);
                    return;
                }

                let Ok((stream, source)) = listener.accept().await else {
                    info!("link listener closed: accept loop stopped");
                    outbound_counter.fetch_sub(1, Ordering::SeqCst);
                    return;
                };
                let split_stream = match stream.into_std() {
                    Ok(s) => crate::peer::link::split_tcp(s).ok(),
                    Err(e) => {
                        warn!(source = %source, error = %e, "invalid link stream; ignored");
                        continue;
                    }
                };
                let Some((r, w)) = split_stream else {
                    warn!(source = %source, "invalid link stream; ignored");
                    continue;
                };

                let candidates: Vec<u64> = {
                    let mut e = expected.lock().await;
                    let generation = ctx_generation.load(Ordering::SeqCst);
                    e.retain(|_, m| {
                        m.registered_at.elapsed() < EXPECTED_LINK_TIMEOUT
                            && m.generation == generation
                    });
                    let mut list: Vec<(u64, Instant)> =
                        e.iter().map(|(rid, m)| (*rid, m.registered_at)).collect();
                    list.sort_by_key(|(_, registered_at)| *registered_at);
                    list.into_iter().map(|(rid, _)| rid).collect()
                };

                if candidates.is_empty() {
                    warn!(
                        source = %source,
                        "link connection without matching broker material; refused"
                    );
                    drop((r, w));
                    continue;
                }

                let rid = candidates[0];
                let material = {
                    let mut expected = expected.lock().await;
                    let generation = ctx_generation.load(Ordering::SeqCst);
                    expected
                        .remove(&rid)
                        .filter(|m| {
                            m.generation == generation
                                && m.registered_at.elapsed() < EXPECTED_LINK_TIMEOUT
                        })
                        .and_then(|material| {
                            plane
                                .admission_revision(rid)
                                .ok()
                                .map(|revision| (material, revision))
                        })
                };
                let Some((material, revision)) = material else {
                    warn!(
                        rid,
                        "broker material vanished before accept; connection dropped"
                    );
                    continue;
                };
                let cid = material.cid;
                let args = crate::peer::link::PeerLinkParams {
                    own_rid: plane.current_own_rid(),
                    peer_rid: rid,
                    own_vip: plane.own_vip(),
                    peer_vip: material.vip,
                    secret: material.secret.clone(),
                };
                match plane
                    .negotiate_link(
                        r,
                        w,
                        crate::peer::link::HandshakeRole::Responder,
                        args,
                        revision,
                        Some("TCP"),
                        None,
                    )
                    .await
                {
                    Ok(_) => {
                        info!(source = %source, rid, cid, "peer link accepted on the listener")
                    }
                    Err(e) => {
                        let mut expected = expected.lock().await;
                        if plane.admission_revision(rid).ok() == Some(revision)
                            && !plane.closing()
                            && plane.link(rid).is_none_or(|link| link.dead)
                            && material.generation == ctx_generation.load(Ordering::SeqCst)
                            && material.registered_at.elapsed() < EXPECTED_LINK_TIMEOUT
                        {
                            expected.entry(rid).or_insert(material);
                        }
                        warn!(
                            source = %source,
                            rid,
                            error = %e,
                            "peer channel refused; listener keeps serving"
                        );
                        continue;
                    }
                }
            }
        });
        let mut guard = self.accept_tasks.lock().await;
        guard.insert(key, handle);
    }

    pub fn armed_accept_loops(&self) -> usize {
        self.armed_accept_loops.load(Ordering::SeqCst)
    }

    pub async fn pending_offers(&self) -> usize {
        self.expected_links.lock().await.len()
    }

    async fn record_membership(
        &self,
        generation: u64,
        name: &str,
        network: Option<crate::protocol::control::Network>,
        password: Option<String>,
        select_network: bool,
    ) -> bool {
        let mut evidence = self.presence.lock().await;
        if generation != self.session_generation.load(Ordering::SeqCst)
            || !self.connected.load(Ordering::SeqCst)
        {
            return false;
        }
        if !self.control_was_active() {
            self.reset_control_machine().await;
            self.activate_control().await;
        }
        if evidence.joined_on_session.0 != generation {
            evidence.joined_on_session = (generation, Default::default());
        }
        evidence.joined_on_session.1.insert(name.to_owned());
        if let Some(network) =
            network.filter(|network| network.name == name && network.nid != [0; 16])
        {
            evidence.left_networks.remove(&network.nid);
            evidence.contested.remove(&(0, network.nid));
            if network.role.is_some() || !evidence.details.contains_key(&network.nid) {
                let details = NetworkDetails {
                    role: network.role,
                    flags: network.flags,
                    options: network.options,
                };
                let mut manager = self.peer_manager.lock().await;
                self.record_details(
                    &mut evidence,
                    &mut manager,
                    generation,
                    network.nid,
                    details,
                )
                .await;
            }
            evidence.broker_networks.insert(network.name, network.nid);
        }
        if let Some(password) = password {
            let mut network_set = self.joined_networks.lock().await;
            if !network_set.iter().any(|network| network == name) {
                network_set.push(name.to_owned());
            }
            self.network_passwords
                .lock()
                .await
                .insert(name.to_owned(), zeroize::Zeroizing::new(password));
        }
        if select_network {
            evidence.network = Some((
                self.session_generation.load(Ordering::SeqCst),
                name.to_owned(),
            ));
            *self.active_network.lock().await = Some(name.to_owned());
        }
        true
    }

    async fn reset_presence(&self) {
        let mut evidence = self.presence.lock().await;
        self.broker_rtt_us_atomic.store(0, Ordering::SeqCst);
        self.control_was_active.store(false, Ordering::SeqCst);
        self.session_generation.fetch_add(1, Ordering::SeqCst);
        *evidence = PresenceEvidence::default();
        self.chats().clear();
        self.roster.lock().await.clear();
        *self.peer_manager.lock().await = PeerRegistry::new();
    }

    async fn apply_confirmed_leave(&self, name: &str, nid: [u8; 16]) {
        let mut evidence_entry = self.presence.lock().await;
        let generation = self.session_generation.load(Ordering::SeqCst);
        let same_nid = evidence_entry
            .broker_networks
            .get(name)
            .is_none_or(|current| *current == nid);
        if same_nid {
            evidence_entry.broker_networks.remove(name);
        }
        evidence_entry.mark_left(nid);
        self.chats().forget_network(&nid);
        evidence_entry
            .networks_at_loss
            .retain(|_, previous| *previous != nid);
        evidence_entry.forget_records_of(&nid);
        for rid in evidence_entry.remove_links_for(&nid) {
            self.peer_manager.lock().await.remove_peer(rid);
            self.revoke_peer_authorization(rid).await;
        }
        if same_nid {
            self.forget_membership(&mut evidence_entry, generation, name)
                .await;
        } else {
            self.forget_network_intent(name).await;
        }
    }

    async fn forget_membership(
        &self,
        evidence_entry: &mut PresenceEvidence,
        generation: u64,
        name: &str,
    ) {
        self.forget_network_intent(name).await;
        let mut active = self.active_network.lock().await;
        if active.as_deref() == Some(name) {
            *active = evidence_entry.broker_networks.keys().next().cloned();
            evidence_entry.network = active.as_ref().map(|network| (generation, network.clone()));
        }
    }

    async fn forget_network_intent(&self, name: &str) {
        self.joined_networks
            .lock()
            .await
            .retain(|network| network != name);
        self.forget_password_for(name).await;
    }

    async fn apply_network_snapshot(
        &self,
        generation: u64,
        snapshot: crate::protocol::control::Networks,
        complete: bool,
    ) {
        let peers: std::collections::HashMap<_, _> = snapshot
            .peers
            .into_iter()
            .map(|peer| (peer.rid, peer))
            .collect();
        let network_set: std::collections::HashSet<_> = snapshot
            .networks_list
            .iter()
            .map(|network| network.nid)
            .collect();
        let own_details = |network: &crate::protocol::control::Network| NetworkDetails {
            role: network.role,
            flags: network.flags,
            options: network.options,
        };
        let inactive: std::collections::HashSet<_> = snapshot
            .networks_list
            .iter()
            .filter(|network| own_details(network).inactive())
            .map(|network| network.nid)
            .collect();
        let associated: std::collections::HashSet<_> = snapshot
            .memberships
            .iter()
            .filter(|a| authorizes(a.role, a.flags) && !inactive.contains(&a.nid))
            .map(|a| (a.rid, a.nid))
            .collect();
        {
            let mut evidence_entry = self.presence.lock().await;
            if generation != self.session_generation.load(Ordering::SeqCst) {
                return;
            }
            let login = complete && evidence_entry.snapshot_generation != generation;
            if login {
                evidence_entry.records.clear();
                evidence_entry.details.clear();
                evidence_entry.blocked.clear();
            }
            let mut listed_networks = Vec::new();
            for network in snapshot.networks_list.into_iter().take(MAX_NETWORKS) {
                if evidence_entry.left_networks.contains(&network.nid) {
                    continue;
                }
                let mut manager = self.peer_manager.lock().await;
                self.record_details(
                    &mut evidence_entry,
                    &mut manager,
                    generation,
                    network.nid,
                    own_details(&network),
                )
                .await;
                listed_networks.push((network.name, network.nid));
            }
            if login {
                evidence_entry.snapshot_generation = generation;
                evidence_entry.broker_networks = listed_networks.into_iter().collect();
                let contested = std::mem::take(&mut evidence_entry.contested);
                let still_listed = contested.iter().any(|((rid, nid), doubt)| {
                    doubt.left_out
                        && match rid {
                            0 => network_set.contains(nid),
                            _ => associated.contains(&(*rid, *nid)),
                        }
                });
                if still_listed && !evidence_entry.partial_lists_seen {
                    info!("the login still lists a membership that a later message left out");
                    evidence_entry.partial_lists_seen = true;
                }
            } else {
                let own_rid = *self.own_rid.lock().await;
                for (name, nid) in listed_networks {
                    let networks = &mut evidence_entry.broker_networks;
                    if networks.len() < MAX_NETWORKS || networks.contains_key(&name) {
                        networks.insert(name, nid);
                    }
                }
                // This list can be older than a leave without an answer, so that doubt stays.
                evidence_entry.contested.retain(|(rid, nid), doubt| {
                    *rid != 0 || !doubt.left_out || !network_set.contains(nid)
                });
                let mut contested = Vec::new();
                if complete {
                    let known = evidence_entry.broker_networks.values();
                    let missing = known.filter(|nid| !network_set.contains(*nid));
                    contested.extend(missing.map(|nid| (0, *nid)));
                }
                let rosters: std::collections::HashSet<_> =
                    snapshot.memberships.iter().map(|a| a.nid).collect();
                for (rid, member) in &evidence_entry.members {
                    if *rid == own_rid || member.generation != generation {
                        continue;
                    }
                    let missing = member.networks.iter().filter(|nid| {
                        // The answer to a join can come without a member list.
                        (complete || rosters.contains(*nid)) && !associated.contains(&(*rid, **nid))
                    });
                    contested.extend(missing.map(|nid| (*rid, *nid)));
                }
                if !contested.is_empty() {
                    debug!(
                        contested = contested.len(),
                        complete, "message leaves out known memberships"
                    );
                    for membership in contested {
                        let doubt = evidence_entry.contested.entry(membership);
                        doubt
                            .or_insert_with(|| Doubt {
                                since: Instant::now(),
                                left_out: true,
                            })
                            .left_out = true;
                    }
                }
            }
        }
        let changes_list: Vec<_> = snapshot
            .memberships
            .into_iter()
            .filter(|a| network_set.contains(&a.nid))
            .filter_map(|a| {
                let peer = peers.get(&a.rid)?.clone();
                Some(NetworkChange::MemberUpsert(
                    crate::protocol::control::MemberUpsert {
                        nid: a.nid,
                        rid: a.rid,
                        role: a.role,
                        flags: a.flags,
                        peer: Some(peer),
                    },
                ))
            })
            .collect();
        if !changes_list.is_empty() {
            debug!(
                members = changes_list.len(),
                complete, "broker snapshot roster"
            );
            let changes = NetworksChanges {
                changes: changes_list,
                dropped: 0,
                first_error: None,
            };
            self.apply_discovery(generation, &changes).await;
        }
        self.reconcile_prior_generation_members(generation, &network_set, &associated)
            .await;
    }

    async fn reconcile_prior_generation_members(
        &self,
        generation: u64,
        listed_network_names: &std::collections::HashSet<[u8; 16]>,
        associated: &std::collections::HashSet<(u64, [u8; 16])>,
    ) {
        let mut evidence_entry = self.presence.lock().await;
        if generation != self.session_generation.load(Ordering::SeqCst) {
            return;
        }
        let removed = evidence_entry.keep_confirmed_members(generation, |rid, nid| {
            !listed_network_names.contains(nid) || associated.contains(&(rid, *nid))
        });
        evidence_entry.end_unconfirmed_time(generation);
        for rid in removed {
            self.peer_manager.lock().await.remove_peer(rid);
            self.revoke_peer_authorization(rid).await;
        }
    }

    async fn revoke_peer_authorization(&self, rid: u64) {
        let plane = self.plane.lock().await.clone();
        if let Some(plane) = plane {
            plane.revoke_admission(rid).await;
        }
        self.roster.lock().await.remove(&rid);
        self.connections.revoked(rid);
        self.cancel_dial(rid).await;
        self.orchestrator.forget(rid);
        self.expected_links.lock().await.remove(&rid);
        self.cancel_acceptances(rid, false).await;
    }

    async fn presence_snapshot(&self) -> IpcResponse {
        use crate::orchestration::AttemptState;
        use ipc::{Channel, PeerTraffic, Presence, PresencePeer};

        let evidence = self.presence.lock().await;
        let generation = self.session_generation.load(Ordering::SeqCst);
        let powered = self.connected.load(Ordering::SeqCst);
        let control_session = self
            .control_state
            .lock()
            .await
            .as_ref()
            .map(|m| match m.state() {
                crate::session::control::ControlConnectionState::Failed(_) => "Failed".to_string(),
                state => format!("{state:?}"),
            });
        let control_active = powered && control_session.as_deref() == Some("SessionActive");
        let active_network = self.active_network.lock().await.clone().filter(|name| {
            control_active
                && evidence
                    .network
                    .as_ref()
                    .is_some_and(|(g, n)| *g == generation && n == name)
        });
        let active_network_id = active_network
            .as_deref()
            .filter(|name| evidence.broker_networks.contains_key(*name))
            .map(network_id_from_name);
        let network_ids = if control_active {
            evidence
                .broker_networks
                .keys()
                .map(|name| (name.clone(), network_id_from_name(name)))
                .collect()
        } else {
            Default::default()
        };
        let own_rid = *self.own_rid.lock().await;
        let memberships = if control_active {
            evidence
                .broker_networks
                .iter()
                .map(|(name, nid)| {
                    (
                        name,
                        nid,
                        evidence.details.get(nid).copied().unwrap_or_default(),
                    )
                })
                .map(|(name, nid, details)| ipc::Membership {
                    role: member_role(details.role),
                    ask_to_join: details.options.ask_to_join,
                    closed: details.options.closed,
                    public: details.options.public,
                    muted: details.flags.muted,
                    off: details.flags.off,
                    members: evidence
                        .records
                        .range((*nid, 0)..=(*nid, u64::MAX))
                        .filter(|(_, r)| {
                            r.role != Some(NetworkRole::Member) || r.flags != Default::default()
                        })
                        .map(|((_, rid), r)| ipc::MemberState {
                            rid: *rid,
                            name: r.peer.as_ref().map(|p| p.name.clone()),
                            role: member_role(r.role),
                            muted: r.flags.muted,
                            off: r.flags.off,
                        })
                        .collect(),
                    name: name.clone(),
                    nid: format!("{:032x}", u128::from_le_bytes(*nid)),
                    id: network_id_from_name(name),
                    peers: evidence
                        .members
                        .iter()
                        .filter(|(rid, m)| {
                            **rid != own_rid
                                && m.generation == generation
                                && m.networks.contains(nid)
                        })
                        .map(|(rid, _)| *rid)
                        .collect(),
                })
                .collect()
        } else {
            Vec::new()
        };
        let networks = if control_active && !evidence.broker_networks.is_empty() {
            evidence.broker_networks.keys().cloned().collect()
        } else {
            active_network.iter().cloned().collect()
        };
        let plane = self
            .plane
            .lock()
            .await
            .clone()
            .filter(|p| powered && !p.closing());
        let virtual_ip = if plane.is_some() {
            self.virtual_ip.lock().await.map(|ip| ip.to_string())
        } else {
            None
        };
        let virtual_mac = plane.as_ref().map(|p| p.local_node().mac);
        let stats = plane.as_ref().map(|p| {
            let m = p.counters();
            serde_json::json!({
                "quadros_lidos": m.frames_read.load(Ordering::Relaxed),
                "quadros_escritos": m.frames_written.load(Ordering::Relaxed),
                "quadros_despachados": m.frames_dispatched.load(Ordering::Relaxed),
                "quadros_invalidos": m.invalid_frames.load(Ordering::Relaxed),
            })
        });
        let own_name = if powered {
            self.own_name.lock().await.clone()
        } else {
            None
        };
        let roster = self.roster.lock().await.clone();
        let wanted = self.connections.wanted();
        let dialing: std::collections::BTreeSet<_> = self
            .dials
            .lock()
            .await
            .iter()
            .filter(|(_, dial)| !dial.task.is_finished())
            .map(|(rid, _)| *rid)
            .collect();
        let inbound: std::collections::BTreeSet<_> = self
            .inbound_accepts
            .lock()
            .await
            .values()
            .map(|acceptance| acceptance.rid)
            .collect();
        let mut rids = std::collections::BTreeSet::new();
        if powered {
            rids.extend(evidence.members.keys().copied());
            rids.extend(wanted);
            rids.extend(self.orchestrator.views().into_iter().map(|v| v.rid));
            if let Some(p) = &plane {
                rids.extend(p.rids());
            }
            rids.remove(&own_rid);
        }
        let peers = rids
            .into_iter()
            .map(|rid| {
                let member = evidence.members.get(&rid);
                let listed = control_active && member.is_some_and(|m| m.generation == generation);
                let presence = match member.and_then(|m| m.presence) {
                    Some(_) if !listed => Presence::Stale,
                    Some(bits) if bits & PRESENCE_ONLINE != 0 => Presence::Online,
                    Some(_) => Presence::Offline,
                    None => Presence::Unknown,
                };
                let live = plane.as_ref().and_then(|p| p.view(rid)).filter(|v| !v.dead);
                let attempt = self.orchestrator.view(rid);
                let mut status = self.connections.status(rid);
                status.policy.dialing = dialing.contains(&rid);
                let channel = if live.is_some() {
                    Channel::Authenticated
                } else if plane.is_some() && status.recovering {
                    Channel::Reconnecting
                } else if listed && plane.is_some() && inbound.contains(&rid) {
                    Channel::Negotiating
                } else {
                    match attempt.as_ref().map(|a| a.state) {
                        Some(AttemptState::Retrying) => Channel::Reconnecting,
                        Some(AttemptState::Failed) => Channel::Failed,
                        Some(
                            AttemptState::Pending
                            | AttemptState::Resolving
                            | AttemptState::DirectConnecting
                            | AttemptState::RelayConnecting
                            | AttemptState::Authenticating,
                        ) => Channel::Negotiating,
                        _ => Channel::Absent,
                    }
                };
                let route = live.as_ref().and_then(|v| v.route.clone());
                let info = roster.get(&rid);
                PresencePeer {
                    rid,
                    name: info.map(|i| i.name.clone()).filter(|n| !n.is_empty()),
                    vip: info
                        .and_then(|i| i.vip)
                        .map(|v| Ipv4Addr::from(v).to_string()),
                    listed,
                    presence,
                    channel,
                    route,
                    rtt_us: live.as_ref().and_then(|v| v.rtt_us),
                    connected_ms: live.as_ref().map(|v| v.connected_ms),
                    policy: status.policy,
                    traffic: live.map(|v| PeerTraffic {
                        rx_bytes: v.rx_bytes,
                        tx_bytes: v.tx_bytes,
                    }),
                    last_error: attempt.and_then(|a| a.failure),
                    blocked: evidence.blocked.contains(&rid),
                }
            })
            .collect();
        IpcResponse::PresenceSnapshot {
            powered,
            control_session,
            active_network,
            active_network_id,
            network_ids,
            memberships,
            networks,
            peers,
            virtual_ip,
            virtual_mac,
            plane: stats,
            own_rid: (powered && own_rid != 0).then_some(own_rid),
            own_name,
            broker_rtt_us: match self.broker_rtt_us_atomic.load(Ordering::SeqCst) {
                0 => None,
                micros if control_active => Some(micros),
                _ => None,
            },
            vpn: self.vpn_state(powered, control_active),
            firewall: Some(self.firewall_state()),
            chats: if control_active {
                self.chats().summaries(&evidence.chat_networks())
            } else {
                Vec::new()
            },
        }
    }

    fn vpn_state(&self, powered: bool, control_active: bool) -> ipc::VpnState {
        use ipc::ControlPhase;
        let error = self
            .vpn_error
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        ipc::VpnState {
            enabled: powered || *self.power_wanted.borrow(),
            control: if !powered {
                ControlPhase::Off
            } else if control_active {
                ControlPhase::Online
            } else if self.session_replaced.load(Ordering::SeqCst) {
                ControlPhase::Replaced
            } else if self.attaching.load(Ordering::SeqCst) || (self.automatic && error.is_none()) {
                ControlPhase::Connecting
            } else if error.is_some() {
                ControlPhase::Waiting
            } else {
                ControlPhase::Off
            },
            error,
        }
    }

    async fn drop_network(
        &self,
        evidence: &mut PresenceEvidence,
        manager: &mut PeerRegistry,
        generation: u64,
        nid: &[u8; 16],
    ) {
        evidence.mark_left(*nid);
        self.chats().forget_network(nid);
        evidence
            .networks_at_loss
            .retain(|_, previous| previous != nid);
        let mut dropped_networks = Vec::new();
        evidence.broker_networks.retain(|name, current| {
            if current == nid {
                dropped_networks.push(name.clone());
                return false;
            }
            true
        });
        evidence.forget_records_of(nid);
        for rid in evidence.remove_links_for(nid) {
            manager.remove_peer(rid);
            self.revoke_peer_authorization(rid).await;
        }
        for name in dropped_networks {
            self.forget_membership(evidence, generation, &name).await;
        }
    }

    /// Frames are routed and filtered by VIP, so one address belongs to one peer: the latest
    /// claim wins, and a link opened for another address is closed.
    async fn record_roster_entry(&self, mut peer: crate::protocol::control::PeerInfo) {
        let own_vip = self.virtual_ip.lock().await.map(|ip| ip.octets());
        if let Some(vip) = peer.vip {
            if !crate::protocol::control::is_assignable_vip(vip) || own_vip == Some(vip) {
                warn!(
                    rid = peer.rid,
                    ?vip,
                    "peer with an unusable VIP: not reachable"
                );
                peer.vip = None;
            }
        }
        let mut displaced = Vec::new();
        {
            let mut roster = self.roster.lock().await;
            let previous = roster.get(&peer.rid).and_then(|known| known.vip);
            if previous.is_some() && previous != peer.vip {
                displaced.push(peer.rid);
            }
            if let Some(vip) = peer.vip {
                for (rid, known) in roster.iter_mut() {
                    if *rid != peer.rid && known.vip == Some(vip) {
                        warn!(
                            rid = *rid,
                            claimed_by = peer.rid,
                            ?vip,
                            "VIP moved to another peer"
                        );
                        known.vip = None;
                        displaced.push(*rid);
                    }
                }
            }
            roster.insert(peer.rid, peer);
        }
        for rid in displaced {
            self.close_previous_vip(rid).await;
        }
    }

    /// The peer keeps its authorization, but nothing negotiated for its earlier VIP survives. It
    /// is admitted again last: until then no pending work can read a valid revision.
    async fn close_previous_vip(&self, rid: u64) {
        let plane = self.plane.lock().await.clone();
        if let Some(plane) = plane {
            let member = plane.admission_revision(rid).is_ok();
            plane.revoke_admission(rid).await;
            self.cancel_vip_work(rid).await;
            if member {
                plane.restore_admission(rid);
            }
        } else {
            self.cancel_vip_work(rid).await;
        }
    }

    async fn cancel_vip_work(&self, rid: u64) {
        self.cancel_dial(rid).await;
        self.expected_links.lock().await.remove(&rid);
        self.cancel_acceptances(rid, false).await;
    }

    /// Keeps the record of the server, and gives or ends the authorization that follows from it.
    async fn record_member(
        &self,
        evidence: &mut PresenceEvidence,
        manager: &mut PeerRegistry,
        generation: u64,
        m: &crate::protocol::control::MemberUpsert,
    ) {
        let key = (m.nid, m.rid);
        if evidence.records.len() >= MAX_MEMBER_RECORDS && !evidence.records.contains_key(&key) {
            warn!(rid = m.rid, "member ignored: too many member records");
            return;
        }
        let observed = m.peer.as_ref().and_then(|p| p.presence);
        if observed.is_some_and(|bits| bits & PRESENCE_BLOCKED != 0)
            && evidence.blocked.len() < MAX_KNOWN_MEMBERS
        {
            evidence.blocked.insert(m.rid);
        }
        let known = evidence.records.remove(&key).and_then(|old| old.peer);
        let record = MemberRecord {
            role: m.role,
            flags: m.flags,
            peer: m.peer.clone().or(known),
        };
        evidence.records.insert(key, record);
        if !authorizes(m.role, m.flags) || evidence.inactive(&m.nid) {
            self.end_membership(evidence, manager, m.rid, &m.nid).await;
            return;
        }
        if evidence.members.len() >= MAX_KNOWN_MEMBERS && !evidence.members.contains_key(&m.rid) {
            warn!(rid = m.rid, "member ignored: too many known members");
            return;
        }
        if manager.get(m.rid).is_none() {
            manager.add_peer(m.rid, m.nid);
        }
        evidence.contested.remove(&(m.rid, m.nid));
        let entry = evidence
            .members
            .entry(m.rid)
            .or_insert_with(|| MemberEvidence {
                generation,
                networks: Default::default(),
                presence: observed,
            });
        if entry.generation != generation {
            entry.generation = generation;
            entry.networks.clear();
            entry.presence = observed;
        } else if observed.is_some() {
            entry.presence = observed;
        }
        entry.networks.insert(m.nid);
        if let Some(plane) = self.plane.lock().await.as_ref() {
            plane.restore_admission(m.rid);
        }
        if let Some(peer) = &m.peer {
            manager.peer_discovered(m.rid);
            self.record_roster_entry(peer.clone()).await;
        }
    }

    /// The device stays reachable through another shared network.
    async fn end_membership(
        &self,
        evidence: &mut PresenceEvidence,
        manager: &mut PeerRegistry,
        rid: u64,
        nid: &[u8; 16],
    ) {
        if let Some(entry) = evidence.members.get_mut(&rid) {
            entry.networks.remove(nid);
            if !entry.networks.is_empty() {
                return;
            }
        }
        evidence.members.remove(&rid);
        manager.remove_peer(rid);
        self.revoke_peer_authorization(rid).await;
    }

    /// What the message leaves out stays as it was.
    async fn record_own_role(
        &self,
        evidence: &mut PresenceEvidence,
        manager: &mut PeerRegistry,
        generation: u64,
        nid: [u8; 16],
        role: Option<NetworkRole>,
        flags: Option<MemberFlags>,
    ) {
        if let Some(mut details) = evidence.details.get(&nid).copied() {
            details.role = role.or(details.role);
            details.flags = flags.unwrap_or(details.flags);
            self.record_details(evidence, manager, generation, nid, details)
                .await;
        }
    }

    /// How this device is in a network. The authorization of its members begins and ends with it.
    async fn record_details(
        &self,
        evidence: &mut PresenceEvidence,
        manager: &mut PeerRegistry,
        generation: u64,
        own_nid: [u8; 16],
        details: NetworkDetails,
    ) {
        if evidence.details.len() >= MAX_NETWORKS && !evidence.details.contains_key(&own_nid) {
            return;
        }
        let before = evidence.inactive(&own_nid);
        evidence.details.insert(own_nid, details);
        if before == details.inactive() {
            return;
        }
        let members: Vec<_> = evidence
            .records
            .iter()
            .filter(|((nid, _), _)| *nid == own_nid)
            .map(
                |((nid, rid), record)| crate::protocol::control::MemberUpsert {
                    nid: *nid,
                    rid: *rid,
                    role: record.role,
                    flags: record.flags,
                    peer: record.peer.clone(),
                },
            )
            .collect();
        for member in &members {
            self.record_member(evidence, manager, generation, member)
                .await;
        }
    }

    async fn apply_discovery(&self, generation: u64, changes: &NetworksChanges) {
        let mut evidence = self.presence.lock().await;
        if generation != self.session_generation.load(Ordering::SeqCst) {
            return;
        }
        let own_rid = *self.own_rid.lock().await;
        let mut manager = self.peer_manager.lock().await;
        for change in &changes.changes {
            match change {
                NetworkChange::NetworkUpsert(r) => {
                    if evidence.left_networks.contains(&r.nid) {
                        continue;
                    }
                    let mut details = evidence.details.get(&r.nid).copied().unwrap_or_default();
                    details.role = r.role.or(details.role);
                    details.options = r.options;
                    self.record_details(&mut evidence, &mut manager, generation, r.nid, details)
                        .await;
                    let known = evidence.broker_networks.contains_key(&r.name);
                    if !known && evidence.broker_networks.len() >= MAX_NETWORKS {
                        warn!("network ignored: too many known networks");
                    } else {
                        evidence.broker_networks.insert(r.name.clone(), r.nid);
                    }
                }
                NetworkChange::NetworkDeleted(nid) => {
                    self.drop_network(&mut evidence, &mut manager, generation, nid)
                        .await;
                }
                NetworkChange::MemberUpsert(m) => {
                    if m.rid == 0 || evidence.left_networks.contains(&m.nid) {
                        continue;
                    }
                    if m.rid == own_rid {
                        self.record_own_role(
                            &mut evidence,
                            &mut manager,
                            generation,
                            m.nid,
                            m.role,
                            None,
                        )
                        .await;
                    } else {
                        self.record_member(&mut evidence, &mut manager, generation, m)
                            .await;
                    }
                }
                // A new role, or a network that this device or a member turned on or off. The
                // record has no address, so an unknown device stays unknown.
                NetworkChange::RoleEvent(event) => {
                    let peer = evidence
                        .records
                        .get(&(event.nid, event.target))
                        .map(|record| record.peer.clone());
                    if own_rid != 0 && event.target == own_rid {
                        self.record_own_role(
                            &mut evidence,
                            &mut manager,
                            generation,
                            event.nid,
                            event.role,
                            Some(event.flags),
                        )
                        .await;
                    } else if let Some(peer) = peer {
                        let member = crate::protocol::control::MemberUpsert {
                            nid: event.nid,
                            rid: event.target,
                            role: event.role,
                            flags: event.flags,
                            peer,
                        };
                        self.record_member(&mut evidence, &mut manager, generation, &member)
                            .await;
                    }
                }
                NetworkChange::Blocked { rid, blocked } => {
                    if !*blocked {
                        evidence.blocked.remove(rid);
                    } else if evidence.blocked.len() < MAX_KNOWN_MEMBERS {
                        evidence.blocked.insert(*rid);
                    }
                }
                // The server tells a kicked member about its own removal.
                NetworkChange::MemberRemoved(r) if own_rid != 0 && r.target == own_rid => {
                    self.drop_network(&mut evidence, &mut manager, generation, &r.nid)
                        .await;
                }
                NetworkChange::MemberRemoved(r) => {
                    evidence.records.remove(&(r.nid, r.target));
                    self.end_membership(&mut evidence, &mut manager, r.target, &r.nid)
                        .await;
                }
                NetworkChange::Presence { rid, presence } => {
                    for peer in evidence.peers_of(*rid) {
                        peer.presence = Some(*presence);
                    }
                    if let Some(member) = evidence
                        .members
                        .get_mut(rid)
                        .filter(|entry| entry.generation == generation)
                    {
                        if member.presence != Some(*presence) {
                            self.connections.retry_soon(Some(*rid));
                        }
                        member.presence = Some(*presence);
                    }
                    if *rid != 0 && manager.get(*rid).is_some() {
                        manager.peer_discovered(*rid);
                    }
                }
                NetworkChange::MemberRenamed { rid, name } => {
                    for peer in evidence.peers_of(*rid) {
                        peer.name.clone_from(name);
                    }
                    if let Some(peer) = self.roster.lock().await.get_mut(rid) {
                        peer.name.clone_from(name);
                    }
                }
            }
        }
        self.connections.wake.notify_one();
    }

    /// The derived 64-bit id can collide. Refusing a join whose id already belongs
    /// to another network keeps the wire nid and `LeaveNetwork` off the wrong network.
    pub async fn network_id_conflict(&self, network_name: &str) -> Option<String> {
        let target = network_id_from_name(network_name);
        let mut nets = self.known_networks().await;
        nets.retain(|name| name != network_name);
        for other_message in nets {
            if network_id_from_name(&other_message) == target {
                return Some(other_message);
            }
        }
        None
    }

    /// The networks that the server lists, and the ones to join again when it does not.
    async fn known_networks(&self) -> Vec<String> {
        let mut names: std::collections::BTreeSet<String> = {
            let evidence = self.presence.lock().await;
            evidence.broker_networks.keys().cloned().collect()
        };
        names.extend(self.joined_networks.lock().await.iter().cloned());
        names.into_iter().collect()
    }

    async fn fix_identity_after_join(&self) {
        let Some(plane) = self.plane.lock().await.clone() else {
            return;
        };
        let identity = {
            let control_guard = self.control_session_slot.lock().await;
            control_guard.as_ref().map(|a| a.identity.clone())
        };
        let Some(id) = identity else {
            return;
        };
        let vip = Ipv4Addr::from(id.vip);
        plane.set_own_rid(id.rid);
        plane.set_local_node(crate::ethernet::NodeAddr::new(
            crate::ethernet::mac_for_vip(vip.octets()),
            vip.octets(),
        ));
        *self.own_rid.lock().await = id.rid;
        let previous = self.virtual_ip.lock().await.replace(vip);
        if previous != Some(vip) && !self.config.interface.mock_mode {
            if let Some(t) = self.tunnel.lock().await.as_ref() {
                let name = t.config().interface_name.clone();
                if !name.is_empty() {
                    use crate::tunnel::netlink::InterfaceConfigurator;
                    let mac = crate::ethernet::mac_for_vip(vip.octets());
                    let configured =
                        InterfaceConfigurator::set_mac_address(&name, mac).and_then(|()| {
                            InterfaceConfigurator::set_ip_and_netmask(
                                &name,
                                vip,
                                Ipv4Addr::new(255, 0, 0, 0),
                            )
                        });
                    if let Err(e) = configured {
                        error!(error = %e, "interface keeps an address of another identity");
                    }
                    let ipv6 = previous
                        .map_or(Ok(()), |old| {
                            InterfaceConfigurator::change_ipv6(&name, old.octets(), false)
                        })
                        .and_then(|()| {
                            InterfaceConfigurator::change_ipv6(&name, vip.octets(), true)
                        });
                    if let Err(e) = ipv6 {
                        warn!(error = %e, "the interface has no virtual IPv6 address");
                    }
                }
            }
        }
    }

    fn identity_dir(&self) -> PathBuf {
        if let Some(dir) = &self.state_dir {
            return dir.clone();
        }
        Daemon::default_state_dir()
    }

    async fn ensure_identity(&self) -> Result<crate::client::identity::DeviceIdentity> {
        let identity = self.load_or_register_identity().await?;
        *self.own_name.lock().await = Some(identity.name.clone());
        Ok(identity)
    }

    async fn load_or_register_identity(&self) -> Result<crate::client::identity::DeviceIdentity> {
        if let Some(id) = self.forced_identity.lock().await.clone() {
            return Ok(id);
        }
        let data_dir = self.identity_dir();
        let device = self.config.identity.device_id.clone();
        let server = format!("{}:{}", self.config.server.address, self.config.server.port);
        tokio::task::block_in_place(move || -> Result<_> {
            use crate::client::control_flow::{load_identity, register_flow, ControlFlowError};
            match load_identity(&data_dir) {
                Err(ControlFlowError::IdentityNotFound) => {
                    info!("no device identity yet: registering this device");
                    Ok(register_flow(
                        &server,
                        &device,
                        &data_dir,
                        &self.registration_streams,
                    )?)
                }
                loaded => Ok(loaded?),
            }
        })
    }

    /// With an active session, join without attaching again: a second attach with
    /// the same identity drops the first on the server. The membership is recorded before the
    /// slot is released, so a removal that follows the answer is applied after it. Returns
    /// whether it was recorded.
    async fn join_over_session(
        &self,
        epoch: u64,
        network: &str,
        access: JoinAccess<'_>,
        origin: JoinOrigin,
    ) -> Result<(NetworkResponse, bool)> {
        let identity = self.ensure_identity().await?;
        let own_rid = identity.rid;
        let mut slot = self.control_session_slot.lock().await;
        let (active_control, generation) = self.session_for(&mut slot, identity, epoch).await?;
        let session = &mut active_control.session;
        let outcome = tokio::task::block_in_place(|| session.join_network(network, access));
        let mut recorded = false;
        if let Ok(response) = &outcome {
            let joined = response.network.as_ref().map(|network| network.nid);
            let joined = joined.filter(|_| response.error_code.is_none());
            if let Some(nid) = joined {
                session.discard_superseded_removals(nid, own_rid);
            }
            self.apply_earlier_messages(session, generation, joined)
                .await;
            if response.error_code.is_none() {
                let waits = response
                    .network
                    .as_ref()
                    .is_some_and(|network| network.role == Some(NetworkRole::Pending));
                let (password, select) = match (origin, access) {
                    (JoinOrigin::User, JoinAccess::Password(password)) => {
                        (Some(password.to_string()), true)
                    }
                    (JoinOrigin::User, _) => (None, !waits),
                    (JoinOrigin::Rejoin { select }, _) => (None, select),
                };
                recorded = self
                    .record_membership(
                        generation,
                        network,
                        response.network.clone(),
                        password,
                        select,
                    )
                    .await;
            }
        }
        self.drop_ended_session(&mut slot, generation, &outcome)
            .await;
        Ok((outcome?, recorded))
    }

    async fn create_network_on_broker(
        &self,
        epoch: u64,
        network: &str,
        password: &str,
    ) -> Result<(crate::protocol::control::NetworkResponseOutcome, bool)> {
        let identity = self.ensure_identity().await?;
        let mut slot = self.control_session_slot.lock().await;
        let (active_control, generation) = self.session_for(&mut slot, identity, epoch).await?;
        let request_id = loop {
            let id = self.next_request_id();
            if id <= u64::from(u32::MAX) {
                break id;
            }
            self.request_counter.store(0, Ordering::Relaxed);
        };
        let outcome = tokio::task::block_in_place(|| {
            active_control.session.create_network(
                network,
                password,
                request_id,
                std::time::Duration::from_secs(15),
            )
        });
        let mut recorded = false;
        if let Ok(outcome) = &outcome {
            let created = match outcome {
                crate::protocol::control::NetworkResponseOutcome::Created(created) => Some(created),
                _ => None,
            };
            self.apply_earlier_messages(
                &mut active_control.session,
                generation,
                created.map(|created| created.nid),
            )
            .await;
            if let Some(created) = created {
                recorded = self
                    .record_membership(
                        generation,
                        network,
                        Some(created.clone()),
                        Some(password.to_string()),
                        true,
                    )
                    .await;
            }
        }
        self.drop_ended_session(&mut slot, generation, &outcome)
            .await;
        Ok((outcome?, recorded))
    }

    /// Messages queued before an answer describe the state before it. Applied after the new
    /// membership is recorded, an old complete snapshot would erase it.
    async fn apply_earlier_messages(
        &self,
        session: &mut crate::client::control_flow::ControlSession,
        generation: u64,
        joined: Option<[u8; 16]>,
    ) {
        let Some(ctx) = self.self_ref.lock().await.upgrade() else {
            return;
        };
        if let Some(nid) = joined {
            let mut evidence = self.presence.lock().await;
            if generation == self.session_generation.load(Ordering::SeqCst) {
                evidence.left_networks.remove(&nid);
            }
        }
        while let Some(message) = session.take_pending() {
            ctx.apply_server_message(generation, message).await;
        }
    }

    async fn session_for<'a>(
        &self,
        slot: &'a mut Option<ActiveControl>,
        identity: crate::client::identity::DeviceIdentity,
        epoch: u64,
    ) -> Result<(&'a mut ActiveControl, u64)> {
        self.ensure_powered(epoch)?;
        if slot.is_none() {
            let mut attached = None;
            self.attach_control(&mut attached, identity, epoch).await?;
            self.adopt_session(slot, attached).await;
        }
        // Loaded before the check: a power-off that comes later invalidates this generation.
        let generation = self.session_generation.load(Ordering::SeqCst);
        if let Err(e) = self.ensure_powered(epoch) {
            *slot = None;
            return Err(e);
        }
        let active_control = slot
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("login not available"))?;
        Ok((active_control, generation))
    }

    /// Every attached session is supervised from here on, even when the request that attached it
    /// is refused: its snapshot already lets peers link. What a lost session had confirmed is
    /// reconciled by the rejoin.
    async fn adopt_session(
        &self,
        slot: &mut Option<ActiveControl>,
        attached: Option<ActiveControl>,
    ) {
        let mut evidence = self.presence.lock().await;
        if !self.connected.load(Ordering::SeqCst) {
            return;
        }
        if self.control_was_active() {
            let generation = self.session_generation.load(Ordering::SeqCst);
            let reason = "the control channel is not active";
            self.record_loss(slot, &mut evidence, generation, reason, false)
                .await;
        }
        *slot = attached;
        self.session_replaced.store(false, Ordering::SeqCst);
        self.reset_control_machine().await;
        self.chats().new_session();
        self.activate_control().await;
        self.rejoin_due.store(true, Ordering::SeqCst);
    }

    fn ensure_powered(&self, epoch: u64) -> Result<()> {
        anyhow::ensure!(
            self.connected.load(Ordering::SeqCst)
                && self.power_epoch.load(Ordering::SeqCst) == epoch,
            "the VPN was turned off"
        );
        Ok(())
    }

    /// Installs a new session and starts a new session generation.
    async fn attach_control(
        &self,
        slot: &mut Option<ActiveControl>,
        identity: crate::client::identity::DeviceIdentity,
        epoch: u64,
    ) -> Result<()> {
        use crate::client::control_flow::{attach_address, connect_control, ControlSession};
        use crate::session::secure_session::PublicKey;
        self.ensure_powered(epoch)?;
        let _attaching = SetWhile::new(&self.attaching);
        let modulus = self.control_key_modulus.lock().await.clone();
        let session = tokio::task::block_in_place(|| -> Result<ControlSession> {
            let key = match modulus {
                Some(modulus) => {
                    PublicKey::init(&modulus).map_err(|e| anyhow::anyhow!("control key: {e}"))?
                }
                None => PublicKey::official()?,
            };
            let stream = connect_control(&attach_address(&identity))?;
            // Registered before the check: a power-off that comes later interrupts the stream.
            let registration = self.control_streams.register(&stream)?;
            self.ensure_powered(epoch)?;
            let mut session =
                ControlSession::open_over(stream, 4, identity.rid, &identity.credential, &key)?
                    .with_registration(registration);
            session.send_login_attach(&identity.name, 0)?;
            Ok(session)
        })?;
        self.ensure_powered(epoch)?;
        self.session_generation.fetch_add(1, Ordering::SeqCst);
        *slot = Some(ActiveControl { session, identity });
        Ok(())
    }

    /// The caller may hold the control session, so only the spawned task uses it. Candidates
    /// that arrive during the discovery wait in the acceptance.
    async fn start_inbound_acceptance(
        self: &Arc<Self>,
        nc: crate::protocol::control::NewConnection,
    ) {
        let Some(plane) = self.plane.lock().await.clone() else {
            return;
        };
        // Read before the VIP: a change of the VIP admits the peer again under a new revision.
        let Ok(revision) = plane.admission_revision(nc.rid) else {
            return;
        };
        let Some(vip) = self.roster.lock().await.get(&nc.rid).and_then(|p| p.vip) else {
            return;
        };
        let (cid, rid) = (nc.cid, nc.rid);
        let offered = Instant::now();
        let mut acceptances = self.inbound_accepts.lock().await;
        if !self.connected.load(Ordering::SeqCst)
            || !self
                .connections
                .accepts(rid, crate::orchestration::policy::Transport::Enet)
            || plane.closing()
            || plane.admission_revision(rid).ok() != Some(revision)
            || acceptances.contains_key(&cid)
            || acceptances.len() >= MAX_EXPECTED_LINKS
        {
            return;
        }
        let (inbound, candidates) = crate::orchestration::inbound::InboundCandidates::new(cid);
        let correlation = inbound.correlation();
        let generation = self.session_generation.load(Ordering::SeqCst);
        let ctx = Arc::clone(self);
        let task = tokio::spawn(async move {
            let accepted = async {
                let announcement = ctx.announce_inbound(generation, cid).await?;
                crate::orchestration::inbound::accept_inbound(
                    plane,
                    tokio::net::UdpSocket::from_std(announcement.socket)?,
                    announcement.nonce,
                    nc,
                    crate::orchestration::inbound::AdmittedPeer { vip, revision },
                    (candidates, announcement.local, correlation),
                    offered,
                )
                .await
            }
            .await;
            match accepted {
                Ok(()) => {
                    info!(cid, "inbound acceptance registered in the data plane");
                    ctx.inbound_connected(rid);
                    let mut expected = ctx.expected_links.lock().await;
                    if expected.get(&rid).is_some_and(|m| m.cid == cid) {
                        expected.remove(&rid);
                    }
                    drop(expected);
                    ctx.cancel_relay_acceptance(cid).await;
                }
                Err(e) => debug!(cid, error = %e, "inbound acceptance ended without a link"),
            }
            ctx.inbound_accepts.lock().await.remove(&cid);
            ctx.connections.wake.notify_one();
        });
        acceptances.insert(cid, InboundAcceptance { rid, inbound, task });
    }

    async fn announce_inbound(
        &self,
        generation: u64,
        cid: u64,
    ) -> Result<crate::orchestration::inbound::UdpAnnouncement> {
        let (hosts, local_ip) = {
            let slot = self.control_session_slot.lock().await;
            let Some(active_control) = slot.as_ref() else {
                anyhow::bail!("the control session is not available");
            };
            (
                active_control.session.ues_hosts().to_vec(),
                active_control.session.local_ip()?,
            )
        };
        let announcement = tokio::task::spawn_blocking(move || {
            crate::orchestration::inbound::prepare_announcement(&hosts, local_ip, cid)
        })
        .await??;
        let mut slot = self.control_session_slot.lock().await;
        anyhow::ensure!(
            generation == self.session_generation.load(Ordering::SeqCst),
            "the control session changed"
        );
        let Some(active_control) = slot.as_mut() else {
            anyhow::bail!("the control session is not available");
        };
        tokio::task::block_in_place(|| -> Result<()> {
            for message in &announcement.messages {
                active_control.session.send_broker(message)?;
            }
            Ok(())
        })?;
        Ok(announcement)
    }

    /// Checks shared by joining and creating. Returns the power epoch of the request.
    async fn admit_network_request(
        &self,
        network_name: &str,
    ) -> std::result::Result<u64, Box<IpcResponse>> {
        let refusal = |code, message: &str| {
            Box::new(IpcResponse::Error {
                code,
                message: message.to_string(),
            })
        };
        if network_name.trim().is_empty() {
            return Err(refusal(400, "The name of the network must not be empty"));
        }
        if !crate::protocol::control::is_valid_network_name(network_name) {
            return Err(refusal(
                400,
                "Invalid network name: use up to 64 characters, without control characters",
            ));
        }
        let epoch = self.power_epoch.load(Ordering::SeqCst);
        if !self.connected.load(Ordering::SeqCst) {
            return Err(refusal(
                503,
                "The VPN is off: turn it on before you join or create a network",
            ));
        }
        Ok(epoch)
    }
}

impl IpcHandler for DaemonContext {
    fn handle(
        &self,
        cmd: IpcCommand,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = IpcResponse> + Send + '_>> {
        let is_connected = self.connected.load(Ordering::SeqCst);

        Box::pin(async move {
            match cmd {
                IpcCommand::PresenceSnapshot => self.presence_snapshot().await,
                IpcCommand::QueryStatus => {
                    let plane = self.plane.lock().await.clone();
                    let vip_str = match plane {
                        Some(_) => self.virtual_ip.lock().await.map(|ip| ip.to_string()),
                        None => None,
                    };
                    let net = self.active_network.lock().await.clone();
                    let peers_online = count_live_links(&plane);
                    let session = self.control_state_label().await;
                    IpcResponse::Status {
                        connected: is_connected,
                        virtual_ip: vip_str,
                        active_network: net,
                        peers_online,
                        control_session: session,
                    }
                }
                IpcCommand::SwitchPower { enable: true } => self.switch_on().await,
                IpcCommand::SwitchPower { enable: false } | IpcCommand::Disconnect => {
                    info!("power-off command received");
                    match self.switch_off().await {
                        Ok(()) => IpcResponse::Success {
                            message: "The VPN is off".to_string(),
                        },
                        Err(e) => IpcResponse::Error {
                            code: 500,
                            message: format!(
                                "the VPN was turned off, but the choice was not saved, and it can come back when the service starts again: {e}"
                            ),
                        },
                    }
                }
                IpcCommand::JoinNetwork {
                    network_name,
                    password,
                } => {
                    let _change = self.network_change_lock.lock().await;
                    info!("JoinNetwork command received: {:?}", network_name);
                    let epoch = match self.admit_network_request(&network_name).await {
                        Ok(epoch) => epoch,
                        Err(refusal) => return *refusal,
                    };
                    if password.trim().is_empty() {
                        return IpcResponse::Error {
                            code: 400,
                            message: "The password of the network must not be empty".to_string(),
                        };
                    }
                    if let Some(other_message) = self.network_id_conflict(&network_name).await {
                        warn!(
                            network = %network_name,
                            conflicts_with = %other_message,
                            "derived id in use by another network: join refused"
                        );
                        return IpcResponse::Error {
                            code: 409,
                            message: format!(
                                "the id derived from '{network_name}' is already in use by the network '{other_message}': two different names give the same id because network_id_from_name drops the high byte of each UTF-16 unit. Leave '{other_message}' first, and then you can join."
                            ),
                        };
                    }

                    let generation = self.session_generation.load(Ordering::SeqCst);
                    {
                        let mut evidence = self.presence.lock().await;
                        // Whoever waits for an administrator can still use the password.
                        if self.control_was_active()
                            && generation == self.session_generation.load(Ordering::SeqCst)
                            && evidence.chat_networks().contains_key(&network_name)
                        {
                            evidence.network = Some((generation, network_name.clone()));
                            *self.active_network.lock().await = Some(network_name);
                            return IpcResponse::Success {
                                message: "The network is already active".to_string(),
                            };
                        }
                    }
                    match self
                        .join_over_session(
                            epoch,
                            &network_name,
                            JoinAccess::Password(&password),
                            JoinOrigin::User,
                        )
                        .await
                    {
                        Ok((response, recorded)) => {
                            if response.error_code.is_some() {
                                return IpcResponse::Error {
                                    code: 500,
                                    message: format!(
                                        "The network could not be joined: error {:?}",
                                        response.error_code
                                    ),
                                };
                            }
                            if !recorded {
                                return IpcResponse::Error {
                                    code: 409,
                                    message: "The control session changed while joining"
                                        .to_string(),
                                };
                            }
                            self.fix_identity_after_join().await;
                            IpcResponse::Success {
                                message: format!("Joined network '{}'", network_name),
                            }
                        }
                        Err(e) => IpcResponse::Error {
                            code: 500,
                            message: format!("The network could not be joined: {}", e),
                        },
                    }
                }
                IpcCommand::CreateNetwork {
                    network_name,
                    password,
                } => {
                    let _change = self.network_change_lock.lock().await;
                    info!("CreateNetwork command received: {:?}", network_name);
                    let epoch = match self.admit_network_request(&network_name).await {
                        Ok(epoch) => epoch,
                        Err(refusal) => return *refusal,
                    };
                    if password.len() < 6 {
                        return IpcResponse::Error {
                            code: 400,
                            message: "The password of the network must have at least 6 characters"
                                .to_string(),
                        };
                    }
                    if let Some(other_message) = self.network_id_conflict(&network_name).await {
                        return IpcResponse::Error {
                            code: 409,
                            message: format!(
                                "the id derived from '{network_name}' is already in use by the network '{other_message}'"
                            ),
                        };
                    }
                    let (outcome, recorded) = match self
                        .create_network_on_broker(epoch, &network_name, &password)
                        .await
                    {
                        Ok(created) => created,
                        Err(e) => {
                            return IpcResponse::Error {
                                code: 504,
                                message: format!(
                                    "The server did not confirm the new network in time; it may have been created anyway: {e}"
                                ),
                            };
                        }
                    };
                    match outcome {
                        crate::protocol::control::NetworkResponseOutcome::Created(network) => {
                            info!(nid = %u128::from_le_bytes(network.nid), "network creation confirmed by the broker");
                            if !recorded {
                                return IpcResponse::Error {
                                    code: 409,
                                    message: "The server created the network, but the control session changed before it was registered here; it appears again when you join it"
                                        .to_string(),
                                };
                            }
                            self.fix_identity_after_join().await;
                            IpcResponse::Success {
                                message: format!(
                                    "Network '{}' created and confirmed by the server",
                                    network_name
                                ),
                            }
                        }
                        crate::protocol::control::NetworkResponseOutcome::Refused(code_value) => {
                            IpcResponse::Error {
                                code: 409,
                                message: format!(
                                    "The server refused to create the network: {code_value}"
                                ),
                            }
                        }
                        crate::protocol::control::NetworkResponseOutcome::Completed => {
                            IpcResponse::Error {
                                code: 502,
                                message: "Unexpected answer from the server to the new network"
                                    .to_string(),
                            }
                        }
                    }
                }
                command @ (IpcCommand::LeaveNetwork { .. }
                | IpcCommand::LeaveNetworkByNid { .. }
                | IpcCommand::DeleteNetworkByNid { .. }) => {
                    let delete = matches!(command, IpcCommand::DeleteNetworkByNid { .. });
                    let requested_nid = match &command {
                        IpcCommand::LeaveNetworkByNid { nid }
                        | IpcCommand::DeleteNetworkByNid { nid } => {
                            if nid.len() != 32 || !nid.bytes().all(|byte| byte.is_ascii_hexdigit())
                            {
                                return IpcResponse::Error {
                                    code: 400,
                                    message: "Invalid NID".into(),
                                };
                            }
                            let Ok(value) = u128::from_str_radix(nid, 16) else {
                                return IpcResponse::Error {
                                    code: 400,
                                    message: "Invalid NID".into(),
                                };
                            };
                            if value == 0 {
                                return IpcResponse::Error {
                                    code: 400,
                                    message: "Invalid NID".into(),
                                };
                            }
                            Some(value.to_le_bytes())
                        }
                        _ => None,
                    };

                    let _change = self.network_change_lock.lock().await;
                    if self.control_session_slot.lock().await.is_none() {
                        return IpcResponse::Error {
                            code: 503,
                            message: "The control session is not available".to_string(),
                        };
                    }

                    let generation = self.session_generation.load(Ordering::SeqCst);
                    let (name, nid) = {
                        let evidence_entry = self.presence.lock().await;
                        let mut network_set =
                            evidence_entry.broker_networks.iter().filter(|(name, nid)| {
                                match &command {
                                    IpcCommand::LeaveNetwork { network_id } => {
                                        network_id_from_name(name) == *network_id
                                    }
                                    _ => requested_nid.as_ref() == Some(*nid),
                                }
                            });
                        match (network_set.next(), network_set.next()) {
                            (Some((name, nid)), None) => (name.clone(), Some(*nid)),
                            _ => (String::new(), None),
                        }
                    };
                    let Some(nid) = nid else {
                        return IpcResponse::Error {
                            code: 409,
                            message: "The NID of the network is not available in the current state of the server"
                                .to_string(),
                        };
                    };
                    let action = if delete {
                        NetworkActionCode::Delete
                    } else {
                        NetworkActionCode::Leave
                    };
                    let result = self
                        .manage_on_broker(action, nid, None, Some(generation))
                        .await;

                    match result {
                        Ok(crate::protocol::control::NetworkResponseOutcome::Completed) => {
                            info!(
                                delete,
                                nid = %u128::from_le_bytes(nid),
                                "leave confirmed by the broker"
                            );
                        }
                        Ok(crate::protocol::control::NetworkResponseOutcome::Refused(
                            crate::protocol::control::ErrorCode::LastAdmin,
                        )) => {
                            info!(delete, "leave refused by the broker: last administrator");
                            return IpcResponse::Error {
                                code: 423,
                                message: "the server refused: this identity is the last administrator of the network; it only disappears from the list when you delete the network"
                                    .to_string(),
                            };
                        }
                        Ok(crate::protocol::control::NetworkResponseOutcome::Refused(code)) => {
                            info!(delete, %code, "leave refused by the broker");
                            return IpcResponse::Error {
                                code: 409,
                                message: format!("the server refused: {code}"),
                            };
                        }
                        other => {
                            info!(delete, outcome = ?other, "leave not confirmed by the broker");
                            if other.is_err() {
                                // The server may have done it: a later login must not join again.
                                self.forget_password_for(&name).await;
                                let mut evidence = self.presence.lock().await;
                                evidence.contested.entry((0, nid)).or_insert_with(|| Doubt {
                                    since: Instant::now(),
                                    left_out: false,
                                });
                            }
                            return IpcResponse::Error {
                                code: 503,
                                message: format!(
                                    "The server did not confirm that this device left: {other:?}"
                                ),
                            };
                        }
                    }
                    self.apply_confirmed_leave(&name, nid).await;
                    IpcResponse::Success {
                        message: "The server confirmed that this device left".to_string(),
                    }
                }
                IpcCommand::EnumNetworks => IpcResponse::NetworkList {
                    networks: self.known_networks().await,
                },
                IpcCommand::GetNodeInfo { node_id } => {
                    let online = self.connected.load(Ordering::SeqCst);
                    let plane = self.plane.lock().await.clone();
                    let virtual_ip = match plane {
                        Some(_) => self.virtual_ip.lock().await.map(|ip| ip.to_string()),
                        None => None,
                    };
                    IpcResponse::NodeInfo {
                        node_id,
                        virtual_ip,
                        online,
                    }
                }
                IpcCommand::ManageNetwork {
                    action,
                    network_id,
                    target_rid: _,
                    password: _,
                } => {
                    info!(
                        "ManageNetwork command received: action {:?}, network {:x}",
                        action, network_id
                    );
                    IpcResponse::NetworkActionResult {
                        success: false,
                        message:
                            "old command without effect on the server: use the command with the NID of the network"
                                .to_string(),
                        network_id: Some(network_id),
                    }
                }
                IpcCommand::SearchNetworks { query, cursor } => {
                    self.search_networks(&query, cursor).await
                }
                IpcCommand::JoinWithoutPassword {
                    network_name,
                    public,
                } => self.join_without_password(&network_name, public).await,
                IpcCommand::ManageNetworkApprove { nid, target_rid } => {
                    self.manage_member(
                        NetworkActionCode::ApproveMember,
                        nid,
                        target_rid,
                        "The device is now a member of the network",
                        "The device could not be approved",
                    )
                    .await
                }
                IpcCommand::ManageNetworkMute {
                    nid,
                    target_rid,
                    mute,
                } => self.mute_member(nid.to_le_bytes(), target_rid, mute).await,
                IpcCommand::UpdateNetwork {
                    nid,
                    ask_to_join,
                    closed,
                    password,
                } => {
                    let password = password.map(zeroize::Zeroizing::new);
                    self.update_network(nid, ask_to_join, closed, password)
                        .await
                }
                IpcCommand::SwitchNetwork { nid, enable } => self.switch_network(nid, enable).await,
                IpcCommand::BlockUser { rid, block } => self.block_user(rid, block).await,
                IpcCommand::EditChatMessage {
                    chat,
                    message,
                    text,
                } => self.change_chat_message(chat, message, Some(&text)).await,
                IpcCommand::DeleteChatMessage { chat, message } => {
                    self.change_chat_message(chat, message, None).await
                }
                IpcCommand::ReportChatMessage {
                    chat,
                    message,
                    reason,
                    text,
                } => self.report_message(chat, message, reason, &text).await,
                IpcCommand::ManageNetworkKick { nid, target_rid } => {
                    self.manage_member(
                        NetworkActionCode::Kick,
                        nid,
                        target_rid,
                        "Member removed from the network",
                        "The member could not be removed",
                    )
                    .await
                }
                IpcCommand::ManageNetworkPromote { nid, target_rid } => {
                    self.manage_member(
                        NetworkActionCode::PromoteAdmin,
                        nid,
                        target_rid,
                        "Member is now an administrator of the network",
                        "The member could not be made an administrator",
                    )
                    .await
                }
                IpcCommand::ManageNetworkDemote { nid, target_rid } => {
                    self.manage_member(
                        NetworkActionCode::DemoteAdmin,
                        nid,
                        target_rid,
                        "Member is no longer an administrator of the network",
                        "The member could not be made a normal member",
                    )
                    .await
                }
                IpcCommand::ManageNetworkDelete { nid } => {
                    let deletion = IpcCommand::DeleteNetworkByNid {
                        nid: format!("{nid:032x}"),
                    };
                    let (success, message) = match self.handle(deletion).await {
                        IpcResponse::Success { .. } => (true, format!("Network {nid:x} deleted")),
                        IpcResponse::Error { message, .. } => (
                            false,
                            format!("The network could not be deleted: {message}"),
                        ),
                        other => (
                            false,
                            format!("The network could not be deleted: {other:?}"),
                        ),
                    };
                    IpcResponse::NetworkActionResult {
                        success,
                        message,
                        network_id: Some(nid),
                    }
                }
                IpcCommand::AddPeer { rid, nid } => {
                    let mut manager = self.peer_manager.lock().await;
                    if manager.get(rid).is_none() && manager.list_peers().len() >= MAX_MANUAL_PEERS
                    {
                        return IpcResponse::Error {
                            code: 429,
                            message: format!("the limit of {MAX_MANUAL_PEERS} peers is reached"),
                        };
                    }
                    manager.add_peer(rid, nid);
                    IpcResponse::Success {
                        message: format!("Peer {} added", rid),
                    }
                }
                IpcCommand::RemovePeer { rid } => {
                    self.peer_manager.lock().await.remove_peer(rid);
                    IpcResponse::Success {
                        message: format!("Peer {} removed", rid),
                    }
                }
                IpcCommand::ListPeers => {
                    let peers = self.peer_manager.lock().await.list_peers();
                    IpcResponse::PeerList { peers }
                }
                IpcCommand::PeerSessionStatus { rid } => {
                    let known = self.peer_manager.lock().await.get(rid).copied();
                    IpcResponse::PeerSessionStatus {
                        rid,
                        state: known
                            .map(|peer| format!("{:?}", peer.state))
                            .unwrap_or_else(|| "not found".to_string()),
                        transport_type: None,
                    }
                }
                IpcCommand::OpenPeerLink { .. }
                    if !self.manual_links_enabled.load(Ordering::SeqCst) =>
                {
                    IpcResponse::Error {
                        code: 403,
                        message: "manual peer refused: only the server authorizes peers"
                            .to_string(),
                    }
                }
                IpcCommand::OpenPeerLink {
                    addr,
                    rid,
                    own_rid,
                    vip,
                    secret,
                    listen,
                } => match self
                    .open_peer_link(addr, rid, own_rid, vip, secret, listen)
                    .await
                {
                    Ok(()) => IpcResponse::Success {
                        message: format!("peer link {rid} established in the data plane"),
                    },
                    Err(e) => IpcResponse::Error {
                        code: 502,
                        message: format!("The peer link could not be established: {e}"),
                    },
                },
                IpcCommand::ConnectPeerViaBroker { rid } => self.dial_via_broker(rid).await,
                IpcCommand::SetPeerTransport { rid, mode } => {
                    self.set_peer_transport(rid, mode).await
                }
                IpcCommand::RenameDevice { name } => self.rename_device(&name).await,
                IpcCommand::SetFirewall { rules } => self.set_firewall(rules).await,
                IpcCommand::ReadChat { chat, older } => self.read_chat(chat, older).await,
                IpcCommand::SendChatMessage {
                    chat,
                    text,
                    reply_to,
                } => self.send_chat_message(chat, &text, reply_to).await,
                IpcCommand::OpenPrivateChat { rid } => self.open_private_chat(rid).await,
                IpcCommand::OutboundAttempts => {
                    let attempts = self
                        .orchestrator
                        .views()
                        .into_iter()
                        .map(|v| crate::daemon::ipc::AttemptSummary {
                            rid: v.rid,
                            state: v.state.to_string(),
                            transport: v.transport.map(|t| t.to_string()),
                            failure: v.failure,
                            seconds: v.seconds as u64,
                        })
                        .collect();
                    IpcResponse::OutboundAttempts { attempts }
                }
                IpcCommand::ClosePeerLink { rid } => {
                    let plane = self.plane.lock().await.clone();
                    let Some(plane) = plane else {
                        return IpcResponse::Error {
                            code: 503,
                            message: "the data plane is not running".to_string(),
                        };
                    };
                    let known = plane.view(rid).is_some() || self.knows_peer(rid).await;
                    let planned = known && self.connections.pause(rid);
                    let dialing = self.cancel_dial(rid).await;
                    self.expected_links.lock().await.remove(&rid);
                    self.cancel_acceptances(rid, true).await;
                    self.orchestrator.forget(rid);
                    if plane.remove(rid).is_some() || planned || dialing {
                        IpcResponse::Success {
                            message: format!("peer link {rid} disconnected"),
                        }
                    } else {
                        IpcResponse::Error {
                            code: 404,
                            message: format!("peer link {rid} is not in the data plane"),
                        }
                    }
                }
                IpcCommand::DataPlaneStatus => {
                    let plane = self.plane.lock().await.clone();
                    let Some(plane) = plane else {
                        return IpcResponse::Error {
                            code: 503,
                            message: "the data plane is not running".to_string(),
                        };
                    };
                    let counters = plane.counters();
                    let tap = self
                        .tunnel
                        .lock()
                        .await
                        .as_ref()
                        .map(|t| t.config().interface_name.clone())
                        .unwrap_or_else(|| "mock".to_string());
                    IpcResponse::DataPlaneStatus {
                        tap,
                        own_rid: plane.current_own_rid(),
                        links: plane.rids().iter().filter_map(|r| plane.view(*r)).collect(),
                        frames_read: counters.frames_read.load(Ordering::SeqCst),
                        frames_written: counters.frames_written.load(Ordering::SeqCst),
                        frames_dispatched: counters.frames_dispatched.load(Ordering::SeqCst),
                        invalid_frames: counters.invalid_frames.load(Ordering::SeqCst),
                        link_drops: counters.link_drops.load(Ordering::SeqCst),
                        tap_drops: counters.tap_drops.load(Ordering::SeqCst),
                    }
                }
                IpcCommand::NodeAddress => {
                    let plane = self.plane.lock().await.clone();
                    let virtual_ip = match &plane {
                        Some(_) => self.virtual_ip.lock().await.map(|ip| ip.to_string()),
                        None => None,
                    };
                    let virtual_mac = plane.as_ref().map(|p| p.local_node().mac);
                    let plane_operational = plane.is_some();
                    IpcResponse::NodeAddress {
                        virtual_ip,
                        virtual_mac,
                        plane_operational,
                    }
                }
                IpcCommand::PeerDetail { rid } => {
                    let plane = self.plane.lock().await.clone();
                    let plane_operational = plane.is_some();
                    let data_plane = plane.as_ref().and_then(|p| p.view(rid));
                    let known = self.peer_manager.lock().await.get(rid).copied();
                    IpcResponse::PeerDetail {
                        rid,
                        session_state: known.map(|peer| format!("{:?}", peer.state)),
                        transport_type: None,
                        data_plane,
                        plane_operational,
                    }
                }
                // These drove a second transport cipher outside `PeerChannel`. A link starts only
                // with `ConnectPeerViaBroker`, and frames come only from the interface.
                IpcCommand::ConnectPeer { .. }
                | IpcCommand::InitiatePeerHandshake { .. }
                | IpcCommand::SendPeerData { .. } => IpcResponse::Error {
                    code: 501,
                    message: "command not supported".to_string(),
                },
            }
        })
    }
}

pub struct Daemon {
    state: DaemonState,
    context: Arc<DaemonContext>,
    socket_path: PathBuf,
    shutdown_tx: broadcast::Sender<()>,
    ipc_task: Option<tokio::task::JoinHandle<()>>,
    power_task: Option<tokio::task::JoinHandle<()>>,
}

/// The device has no identity file that can be read.
#[derive(Debug, thiserror::Error)]
#[error("identity not available: {0}")]
struct MissingIdentity(String);

enum Attached {
    New,
    Already,
}

/// Holds a flag up until the end of the scope.
struct SetWhile<'a>(&'a AtomicBool);

impl<'a> SetWhile<'a> {
    fn new(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::SeqCst);
        Self(flag)
    }
}

impl Drop for SetWhile<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Total time that this computer spent suspended: only one of the two clocks counts it.
fn read_clock(clock: libc::clockid_t) -> Option<Duration> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `time` is a valid timespec that outlives the call.
    let status = unsafe { libc::clock_gettime(clock, &mut time) };
    (status == 0).then(|| Duration::new(time.tv_sec as u64, time.tv_nsec as u32))
}

fn boot_time() -> Duration {
    read_clock(libc::CLOCK_BOOTTIME).unwrap_or_default()
}

fn suspended_time() -> Duration {
    match (
        read_clock(libc::CLOCK_BOOTTIME),
        read_clock(libc::CLOCK_MONOTONIC),
    ) {
        (Some(boot), Some(monotonic)) => boot.saturating_sub(monotonic),
        _ => Duration::ZERO,
    }
}

impl Daemon {
    /// Does only what it is asked to. `with_state_dir` makes the daemon of the installed service.
    pub fn new(config: crate::config::Config) -> Self {
        Self::build(config, None)
    }

    /// Keeps the choice of the user in `dir`, next to the device identity, and works without a
    /// frontend: it switches the VPN on after a restart, logs in and connects to the peers.
    pub fn with_state_dir(config: crate::config::Config, dir: PathBuf) -> Self {
        Self::build(config, Some(dir))
    }

    /// Where the installed service keeps its state.
    pub fn default_state_dir() -> PathBuf {
        std::env::var_os("STATE_DIRECTORY")
            .filter(|value| !value.is_empty())
            .and_then(|value| std::env::split_paths(&value).next())
            .unwrap_or_else(crate::config::user_data_dir)
    }

    fn build(config: crate::config::Config, state_dir: Option<PathBuf>) -> Self {
        let (shutdown_tx, _) = broadcast::channel(4);
        let socket_path = crate::daemon::ipc::resolve_socket_path();

        let context = Arc::new(DaemonContext {
            connected: AtomicBool::new(false),
            official_target: Mutex::new(None),
            official_mode: AtomicBool::new(false),
            virtual_ip: Mutex::new(None),
            active_network: Mutex::new(None),
            joined_networks: Mutex::new(Vec::new()),
            network_change_lock: Mutex::new(()),
            power_lock: Mutex::new(()),
            power_epoch: AtomicU64::new(0),
            power_off_requests: AtomicU64::new(0),
            stopping: AtomicBool::new(false),
            control_streams: ControlStreams::default(),
            registration_streams: ControlStreams::default(),
            rejoin_due: AtomicBool::new(false),
            dials: Mutex::new(std::collections::HashMap::new()),
            relay_accepts: Mutex::new(std::collections::HashMap::new()),
            manual_links_enabled: AtomicBool::new(false),
            tunnel: Mutex::new(None),
            config,
            control_session_slot: Mutex::new(None),
            inbound_accepts: Mutex::new(std::collections::HashMap::new()),
            forced_identity: Mutex::new(None),
            control_key_modulus: Mutex::new(None),
            control_state: Mutex::new(None),
            control_task: Mutex::new(None),
            control_was_active: AtomicBool::new(false),
            session_generation: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            session_replaced: AtomicBool::new(false),
            network_passwords: Mutex::new(Default::default()),
            presence: Mutex::new(PresenceEvidence::default()),
            roster: Mutex::new(std::collections::HashMap::new()),
            peer_manager: Mutex::new(PeerRegistry::new()),
            plane: Arc::new(Mutex::new(None)),
            orchestrator: Arc::new(crate::orchestration::TransportOrchestrator::new()),
            own_rid: Mutex::new(0),
            own_name: Mutex::new(None),
            renaming: Mutex::new(()),
            chats: Default::default(),
            broker_rtt_us_atomic: AtomicU64::new(0),
            tap_reader: Mutex::new(None),
            reaper: Mutex::new(None),
            link_listener: Mutex::new(None),
            accept_tasks: Mutex::new(std::collections::HashMap::new()),
            connection_task: Mutex::new(None),
            armed_accept_loops: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            connections: Default::default(),
            automatic: state_dir.is_some(),
            power_state: state_dir.clone().map(power::PowerState::new),
            power_wanted: tokio::sync::watch::Sender::new(false),
            power_lost: tokio::sync::Notify::new(),
            attaching: AtomicBool::new(false),
            vpn_error: std::sync::Mutex::new(None),
            last_login: std::sync::Mutex::new(None),
            state_dir,
            firewall: Default::default(),
            expected_links: Arc::new(Mutex::new(std::collections::HashMap::new())),
            request_counter: AtomicU64::new(0),
            self_ref: Mutex::new(Weak::new()),
        });
        if let Ok(mut sr) = context.self_ref.try_lock() {
            *sr = Arc::downgrade(&context);
        }

        Self {
            state: DaemonState::Stopped,
            context,
            socket_path,
            shutdown_tx,
            ipc_task: None,
            power_task: None,
        }
    }

    pub fn with_ipc_socket(mut self, path: PathBuf) -> Self {
        self.socket_path = path;
        self
    }

    pub async fn start(&mut self) -> Result<()> {
        self.state = DaemonState::Starting;
        self.context.stopping.store(false, Ordering::SeqCst);
        self.context.registration_streams.reopen();
        info!("starting the Rustmin VPN daemon");

        let mut server = IpcServer::new(&self.socket_path);
        if let Err(e) = server.bind() {
            self.state = DaemonState::Stopped;
            return Err(e);
        }
        // Before the first command: it could open the interface or change the choice.
        if let Some(dir) = &self.context.state_dir {
            *self.context.firewall() = firewall::FirewallControl::load(dir.clone());
        }
        let handler = self.context.clone();
        let shutdown_rx = self.shutdown_tx.subscribe();

        let handle = tokio::spawn(async move {
            if let Err(e) = server.run_loop(handler, shutdown_rx).await {
                error!("fatal IPC server error: {}", e);
            }
        });

        self.ipc_task = Some(handle);
        if let Some(state) = &self.context.power_state {
            self.context.power_wanted.send_replace(state.enabled());
            self.power_task = Some(tokio::spawn(self.context.clone().keep_power()));
        }
        self.state = DaemonState::Running;
        info!("Rustmin VPN daemon running");
        Ok(())
    }

    pub async fn stop(&mut self) -> Result<()> {
        self.state = DaemonState::Stopping;
        info!("stopping the Rustmin VPN daemon");
        self.context.stopping.store(true, Ordering::SeqCst);
        let _ = self.shutdown_tx.send(());
        // Before the IPC server ends: a request in progress can wait long for the broker.
        self.context.registration_streams.close();
        if let Some(task) = self.power_task.take() {
            task.abort();
            let _ = task.await;
        }
        self.context.shut_down().await;

        if let Some(task) = self.ipc_task.take() {
            let _ = task.await;
        }

        self.state = DaemonState::Stopped;
        info!("daemon stopped");
        Ok(())
    }

    pub fn state(&self) -> DaemonState {
        self.state
    }

    pub fn config(&self) -> &crate::config::Config {
        &self.context.config
    }

    pub fn context(&self) -> Arc<DaemonContext> {
        self.context.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use ipc::IpcClient;

    #[test]
    fn test_control_backoff_schedule() {
        assert_eq!(DaemonContext::control_backoff(0), Duration::from_secs(1));
        assert_eq!(DaemonContext::control_backoff(1), Duration::from_secs(2));
        assert_eq!(DaemonContext::control_backoff(2), Duration::from_secs(4));
        assert_eq!(DaemonContext::control_backoff(3), Duration::from_secs(8));
        assert_eq!(DaemonContext::control_backoff(4), Duration::from_secs(16));
        assert_eq!(DaemonContext::control_backoff(5), Duration::from_secs(30));
        assert_eq!(DaemonContext::control_backoff(9), Duration::from_secs(30));
    }

    #[tokio::test]
    async fn test_duplicate_offer_for_same_rid_is_rejected() {
        let mut cfg = crate::config::Config::default();
        cfg.interface.mock_mode = true;
        let d = Daemon::new(cfg);
        let ctx = d.context();
        ctx.manual_links_enabled.store(true, Ordering::SeqCst);
        ctx.handle(IpcCommand::SwitchPower { enable: true }).await;

        let done = std::time::Instant::now() + Duration::from_secs(5);
        while ctx.plane.lock().await.is_none() && std::time::Instant::now() < done {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let command = IpcCommand::OpenPeerLink {
            addr: "127.0.0.1:0".to_string(),
            rid: 930_101,
            own_rid: 930_100,
            vip: [26, 100, 200, 21],
            secret: b"secret-offer".to_vec(),
            listen: true,
        };
        let first = ctx.handle(command.clone()).await;
        assert!(
            matches!(first, IpcResponse::Error { code: 502, .. }),
            "listen must not report an established peer: {first:?}"
        );
        let second = ctx.handle(command).await;
        match second {
            IpcResponse::Error { message, .. } => assert!(
                message.contains("already a pending offer"),
                "a second offer for the same rid must be refused: {message}"
            ),
            other_message => panic!("the second offer should have been refused: {other_message:?}"),
        }
    }

    #[tokio::test]
    async fn manual_accept_rejects_prior_generation_material() -> Result<()> {
        let mut cfg = crate::config::Config::default();
        cfg.interface.mock_mode = true;
        let daemon = Daemon::new(cfg);
        let ctx = daemon.context();
        ctx.handle(IpcCommand::SwitchPower { enable: true }).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        *ctx.link_listener.lock().await = Some(Arc::new(listener));
        let rid = 930_201;
        let vip = [26, 100, 200, 22];
        ctx.expected_links.lock().await.insert(
            rid,
            OfferMaterial {
                registered_at: Instant::now(),
                vip,
                secret: crate::peer::secret::PeerSecret::new(b"secret-fixture".to_vec())?,
                cid: 41,
                generation: ctx.session_generation.load(Ordering::SeqCst) - 1,
            },
        );

        let result = tokio::time::timeout(
            Duration::from_millis(200),
            ctx.accept_pending_link(rid, vip),
        )
        .await
        .map_err(|_| {
            anyhow::anyhow!(
                "the accept kept waiting for TCP with material from an earlier generation"
            )
        })?;
        assert!(result.is_err());
        ctx.tear_down_plane().await;
        Ok(())
    }

    fn test_frame(
        dst_mac: [u8; 6],
        src_mac: [u8; 6],
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        marker: u8,
    ) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(20u16 + 8).to_be_bytes());
        ip[8] = 64;
        ip[9] = 17;
        ip[12..16].copy_from_slice(&src_ip);
        ip[16..20].copy_from_slice(&dst_ip);
        let ck = crate::datapath::checksum(&ip);
        ip[10..12].copy_from_slice(&ck.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(&[marker; 8]);
        frame
    }

    struct RevocationScenario {
        ctx: Arc<DaemonContext>,
        plane: Arc<crate::datapath::DataPlane>,
        remote: crate::peer::link::PeerLink,
        rid: u64,
        nid: [u8; 16],
        peer_vip: [u8; 4],
        peer_mac: crate::ethernet::Mac,
        generation: u64,
    }

    async fn scenario() -> RevocationScenario {
        use crate::peer::link::{split_tcp, PeerLink, PeerLinkParams};
        use crate::protocol::control::{MemberUpsert, PeerInfo};
        let mut cfg = crate::config::Config::default();
        cfg.interface.mock_mode = true;
        let daemon = Daemon::new(cfg);
        let ctx = daemon.context();
        ctx.handle(IpcCommand::SwitchPower { enable: true }).await;
        if let Some(supervision) = ctx.control_task.lock().await.take() {
            supervision.abort();
            let _ = supervision.await;
        }
        ctx.control_session_active().await;
        let done = std::time::Instant::now() + Duration::from_secs(5);
        while ctx.plane.lock().await.is_none() && std::time::Instant::now() < done {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let plane = ctx.plane.lock().await.clone().expect("data plane");
        let generation = ctx.session_generation.load(Ordering::SeqCst);
        let rid = 960_001u64;
        let nid = [7u8; 16];
        let peer_vip = [26, 0, 0, 77];
        let change = NetworkChange::MemberUpsert(MemberUpsert {
            nid,
            rid,
            role: Some(NetworkRole::Member),
            flags: Default::default(),
            peer: Some(PeerInfo {
                rid,
                name: "node-a".into(),
                vip: Some(peer_vip),
                server: None,
                presence: Some(1),
            }),
        });
        ctx.apply_discovery(
            generation,
            &NetworksChanges {
                changes: vec![change],
                dropped: 0,
                first_error: None,
            },
        )
        .await;

        let secret = || crate::peer::secret::PeerSecret::new(b"secret-peer-a".to_vec()).unwrap();
        let local_node = plane.local_node();
        let own_rid_value = plane.current_own_rid();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, w) = split_tcp(s.into_std().unwrap()).unwrap();
            PeerLink::accept(
                r,
                w,
                PeerLinkParams {
                    own_rid: rid,
                    peer_rid: own_rid_value,
                    own_vip: peer_vip,
                    peer_vip: local_node.vip,
                    secret: secret(),
                },
            )
            .await
            .unwrap()
        });
        let s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (r, w) = split_tcp(s.into_std().unwrap()).unwrap();
        plane
            .open_link(r, w, rid, peer_vip, secret())
            .await
            .unwrap();
        let remote = remote.await.unwrap();
        let peer_mac = plane.view(rid).unwrap().peer_mac;
        RevocationScenario {
            ctx,
            plane,
            remote,
            rid,
            nid,
            peer_vip,
            peer_mac,
            generation,
        }
    }

    async fn tap_receives(plane: &crate::datapath::DataPlane, ms: u64) -> Option<Vec<u8>> {
        match &*plane.tap.device {
            crate::tunnel::tap::AnyTap::Mock(m) => {
                tokio::time::timeout(Duration::from_millis(ms), m.recv_outbound())
                    .await
                    .ok()
                    .flatten()
            }
            _ => panic!("expected MockTap"),
        }
    }

    #[tokio::test]
    async fn member_removed_from_last_network_revokes_channel() {
        use crate::protocol::control::MemberRemoved;
        let mut c = scenario().await;
        let local_node = c.plane.local_node();

        let pre_out = test_frame(c.peer_mac, local_node.mac, local_node.vip, c.peer_vip, 0xA1);
        assert_eq!(
            c.plane.from_local(&pre_out),
            1,
            "pre-revocation: TAP -> peer must deliver"
        );
        let got = tokio::time::timeout(Duration::from_secs(3), c.remote.receive_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, pre_out);
        let pre_in = test_frame(local_node.mac, c.peer_mac, c.peer_vip, local_node.vip, 0xB1);
        assert!(c.remote.enqueue(pre_in.clone()));
        assert_eq!(
            tap_receives(&c.plane, 3000).await.as_deref(),
            Some(pre_in.as_slice()),
            "pre-revocation: peer -> TAP"
        );

        let removal = NetworkChange::MemberRemoved(MemberRemoved {
            target: c.rid,
            author: None,
            nid: c.nid,
        });
        c.ctx
            .apply_discovery(
                c.generation,
                &NetworksChanges {
                    changes: vec![removal],
                    dropped: 0,
                    first_error: None,
                },
            )
            .await;

        let after_out = test_frame(c.peer_mac, local_node.mac, local_node.vip, c.peer_vip, 0xA2);
        let sent_count = c.plane.from_local(&after_out);
        let channel_alive = c.plane.view(c.rid).is_some_and(|v| !v.dead);
        let admission = c.plane.admission_revision(c.rid).is_ok();
        let after_in = test_frame(local_node.mac, c.peer_mac, c.peer_vip, local_node.vip, 0xB2);
        let _ = c.remote.enqueue(after_in);
        let delivered_to_tap = tap_receives(&c.plane, 1500).await.is_some();
        let remote_saw =
            tokio::time::timeout(Duration::from_millis(1500), c.remote.receive_frame())
                .await
                .ok()
                .flatten()
                .is_some();
        eprintln!("after the revocation: sent_to_peer={sent_count} channel_alive={channel_alive} admission={admission} peer_reached_tap={delivered_to_tap} tap_reached_peer={remote_saw}");
        assert_eq!(sent_count, 0, "TAP -> revoked peer is still forwarded");
        assert!(!remote_saw, "revoked peer received a new frame");
        assert!(
            !delivered_to_tap,
            "revoked peer still injects frames into the TAP"
        );
        assert!(
            !channel_alive,
            "the channel of the revoked peer is still registered"
        );
        assert!(!admission, "revoked peer admission is still allowed");
        c.ctx.tear_down_plane().await;
    }

    async fn new_peer(
        c: &RevocationScenario,
        rid: u64,
        nid: [u8; 16],
        vip: [u8; 4],
    ) -> (crate::peer::link::PeerLink, crate::ethernet::Mac) {
        use crate::peer::link::{split_tcp, PeerLink, PeerLinkParams};
        use crate::protocol::control::{MemberUpsert, PeerInfo};
        let change = NetworkChange::MemberUpsert(MemberUpsert {
            nid,
            rid,
            role: Some(NetworkRole::Member),
            flags: Default::default(),
            peer: Some(PeerInfo {
                rid,
                name: "f1b".into(),
                vip: Some(vip),
                server: None,
                presence: Some(1),
            }),
        });
        c.ctx
            .apply_discovery(
                c.generation,
                &NetworksChanges {
                    changes: vec![change],
                    dropped: 0,
                    first_error: None,
                },
            )
            .await;
        let secret = || crate::peer::secret::PeerSecret::new(b"secret-peer-b".to_vec()).unwrap();
        let local_node = c.plane.local_node();
        let own_rid_value = c.plane.current_own_rid();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let remote = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let (r, w) = split_tcp(s.into_std().unwrap()).unwrap();
            PeerLink::accept(
                r,
                w,
                PeerLinkParams {
                    own_rid: rid,
                    peer_rid: own_rid_value,
                    own_vip: vip,
                    peer_vip: local_node.vip,
                    secret: secret(),
                },
            )
            .await
            .unwrap()
        });
        let s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (r, w) = split_tcp(s.into_std().unwrap()).unwrap();
        c.plane.open_link(r, w, rid, vip, secret()).await.unwrap();
        let remote = remote.await.unwrap();
        let mac = c.plane.view(rid).unwrap().peer_mac;
        (remote, mac)
    }

    async fn apply(c: &RevocationScenario, change: NetworkChange) {
        c.ctx
            .apply_discovery(
                c.generation,
                &NetworksChanges {
                    changes: vec![change],
                    dropped: 0,
                    first_error: None,
                },
            )
            .await;
    }

    #[tokio::test]
    async fn duplicate_removal_keeps_unrelated_peer_and_allows_reauthorization() {
        use crate::protocol::control::{MemberRemoved, MemberUpsert, PeerInfo};
        let c = scenario().await;
        let local_node = c.plane.local_node();
        let rid_b = 960_002u64;
        let vip_b = [26, 0, 0, 78];
        let (mut remote_b, mac_b) = new_peer(&c, rid_b, c.nid, vip_b).await;

        let removal = || {
            NetworkChange::MemberRemoved(MemberRemoved {
                target: c.rid,
                author: None,
                nid: c.nid,
            })
        };
        apply(&c, removal()).await;
        apply(&c, removal()).await;

        assert!(
            c.plane.view(c.rid).is_none(),
            "the removed peer channel must leave the plane"
        );
        assert!(
            c.plane.admission_revision(c.rid).is_err(),
            "the admission is revoked"
        );
        assert!(
            c.plane.view(rid_b).is_some_and(|v| !v.dead),
            "unrelated peer preserved"
        );

        let to_b = test_frame(mac_b, local_node.mac, local_node.vip, vip_b, 0xC1);
        assert_eq!(
            c.plane.from_local(&to_b),
            1,
            "the traffic to the kept peer goes on"
        );
        let got = tokio::time::timeout(Duration::from_secs(3), remote_b.receive_frame())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, to_b);
        let from_b = test_frame(local_node.mac, mac_b, vip_b, local_node.vip, 0xC2);
        assert!(remote_b.enqueue(from_b.clone()));
        assert_eq!(
            tap_receives(&c.plane, 3000).await.as_deref(),
            Some(from_b.as_slice())
        );

        let IpcResponse::PresenceSnapshot { peers, .. } = c.ctx.presence_snapshot().await else {
            panic!("snapshot")
        };
        assert!(
            peers
                .iter()
                .all(|p| p.rid != c.rid || p.channel != ipc::Channel::Authenticated),
            "IPC must not publish an authenticated channel for a removed peer: {peers:?}"
        );

        let up = NetworkChange::MemberUpsert(MemberUpsert {
            nid: c.nid,
            rid: c.rid,
            role: Some(NetworkRole::Member),
            flags: Default::default(),
            peer: Some(PeerInfo {
                rid: c.rid,
                name: "node-a".into(),
                vip: Some(c.peer_vip),
                server: None,
                presence: Some(1),
            }),
        });
        apply(&c, up).await;
        assert!(
            c.plane.admission_revision(c.rid).is_ok(),
            "reauthorization restores admission"
        );
        c.ctx.tear_down_plane().await;
    }

    #[tokio::test]
    async fn deleted_network_revokes_only_peers_without_other_network() {
        use crate::protocol::control::{MemberUpsert, PeerInfo};
        let c = scenario().await;
        let rid_b = 960_002u64;
        let vip_b = [26, 0, 0, 78];
        let other_message = [9u8; 16];
        let (_remote_b, _mac_b) = new_peer(&c, rid_b, c.nid, vip_b).await;
        apply(
            &c,
            NetworkChange::MemberUpsert(MemberUpsert {
                nid: other_message,
                rid: rid_b,
                role: Some(NetworkRole::Member),
                flags: Default::default(),
                peer: Some(PeerInfo {
                    rid: rid_b,
                    name: "f1b".into(),
                    vip: Some(vip_b),
                    server: None,
                    presence: Some(1),
                }),
            }),
        )
        .await;
        apply(&c, NetworkChange::NetworkDeleted(c.nid)).await;
        assert!(
            c.plane.view(c.rid).is_none(),
            "F2: a peer only in the removed network loses its channel"
        );
        assert!(c.plane.admission_revision(c.rid).is_err());
        assert!(
            c.plane.view(rid_b).is_some_and(|v| !v.dead),
            "F2: a peer with another network survives"
        );
        assert!(c.plane.admission_revision(rid_b).is_ok());
        c.ctx.tear_down_plane().await;
    }

    #[tokio::test]
    async fn m06_m07_confirmed_leave_keeps_shared_peer_and_revokes_on_last_network() {
        use crate::protocol::control::{MemberRemoved, MemberUpsert, PeerInfo};
        let c = scenario().await;
        let rid_b = 960_003u64;
        let vip_b = [26, 0, 0, 79];
        let other_message = [0x5Au8; 16];
        let (_remote_b, _mac_b) = new_peer(&c, rid_b, c.nid, vip_b).await;
        let member_b = |nid| {
            NetworkChange::MemberUpsert(MemberUpsert {
                nid,
                rid: rid_b,
                role: Some(NetworkRole::Member),
                flags: Default::default(),
                peer: Some(PeerInfo {
                    rid: rid_b,
                    name: "m06".into(),
                    vip: Some(vip_b),
                    server: None,
                    presence: Some(1),
                }),
            })
        };
        apply(&c, member_b(other_message)).await;
        c.ctx.apply_confirmed_leave("HomeA", c.nid).await;
        assert!(
            c.plane.view(c.rid).is_none(),
            "a peer only in A loses its channel"
        );
        assert!(c.plane.admission_revision(c.rid).is_err());
        assert!(
            c.plane.view(rid_b).is_some_and(|v| !v.dead),
            "a shared peer survives through B"
        );
        assert!(c.plane.admission_revision(rid_b).is_ok());
        apply(
            &c,
            NetworkChange::MemberUpsert(MemberUpsert {
                nid: c.nid,
                rid: c.rid,
                role: Some(NetworkRole::Member),
                flags: Default::default(),
                peer: Some(PeerInfo {
                    rid: c.rid,
                    name: "m14".into(),
                    vip: Some(c.peer_vip),
                    server: None,
                    presence: Some(1),
                }),
            }),
        )
        .await;
        assert!(
            c.plane.admission_revision(c.rid).is_err(),
            "a stale event from the left network does not reauthorize"
        );
        let removal = || {
            NetworkChange::MemberRemoved(MemberRemoved {
                target: rid_b,
                author: None,
                nid: other_message,
            })
        };
        apply(&c, removal()).await;
        assert!(
            c.plane.view(rid_b).is_none(),
            "removing the last membership revokes the channel"
        );
        assert!(c.plane.admission_revision(rid_b).is_err());
        apply(&c, removal()).await;
        assert!(
            c.plane.admission_revision(rid_b).is_err(),
            "a duplicate removal stays revoked"
        );
        c.ctx.tear_down_plane().await;
    }

    #[tokio::test]
    async fn m15_late_negotiation_does_not_register_channel_after_revocation() {
        use crate::peer::link::{split_tcp, PeerLink, PeerLinkParams};
        use crate::protocol::control::{MemberRemoved, MemberUpsert, PeerInfo};
        let c = scenario().await;
        let rid_c = 960_004u64;
        let vip_c = [26, 0, 0, 80];
        apply(
            &c,
            NetworkChange::MemberUpsert(MemberUpsert {
                nid: c.nid,
                rid: rid_c,
                role: Some(NetworkRole::Member),
                flags: Default::default(),
                peer: Some(PeerInfo {
                    rid: rid_c,
                    name: "m15".into(),
                    vip: Some(vip_c),
                    server: None,
                    presence: Some(1),
                }),
            }),
        )
        .await;
        let local_node = c.plane.local_node();
        let own_rid_value = c.plane.current_own_rid();
        let secret = || crate::peer::secret::PeerSecret::new(b"secret-peer-c".to_vec()).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
        let remote = tokio::spawn(async move {
            let (s, _) = listener.accept().await.unwrap();
            let _ = release_rx.await;
            let (r, w) = split_tcp(s.into_std().unwrap()).unwrap();
            PeerLink::accept(
                r,
                w,
                PeerLinkParams {
                    own_rid: rid_c,
                    peer_rid: own_rid_value,
                    own_vip: vip_c,
                    peer_vip: local_node.vip,
                    secret: secret(),
                },
            )
            .await
        });
        let plane = c.plane.clone();
        let opening = tokio::spawn(async move {
            let s = tokio::net::TcpStream::connect(addr).await.unwrap();
            let (r, w) = split_tcp(s.into_std().unwrap()).unwrap();
            plane.open_link(r, w, rid_c, vip_c, secret()).await
        });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !opening.is_finished(),
            "the negotiation must be pending before the revocation"
        );
        apply(
            &c,
            NetworkChange::MemberRemoved(MemberRemoved {
                target: rid_c,
                author: None,
                nid: c.nid,
            }),
        )
        .await;
        assert!(c.plane.admission_revision(rid_c).is_err());
        let _ = release_tx.send(());
        let outcome = tokio::time::timeout(Duration::from_secs(10), opening)
            .await
            .unwrap()
            .unwrap();
        assert!(
            outcome.is_err(),
            "an open finished after revocation must not register"
        );
        assert!(
            c.plane.view(rid_c).is_none(),
            "no channel registered for a revoked peer"
        );
        let _ = remote.await;
        assert!(
            c.plane.view(c.rid).is_some_and(|v| !v.dead),
            "unrelated peer preserved"
        );
        c.ctx.tear_down_plane().await;
    }

    #[tokio::test]
    async fn selective_leave_keeps_other_network_password_and_rejoin() {
        let mut cfg = crate::config::Config::default();
        cfg.interface.mock_mode = true;
        let daemon = Daemon::new(cfg);
        let ctx = daemon.context();
        ctx.handle(IpcCommand::SwitchPower { enable: true }).await;
        ctx.control_session_active().await;
        let generation = ctx.session_generation.load(Ordering::SeqCst);
        let (nid_a, nid_b) = ([0xA1u8; 16], [0xB2u8; 16]);
        {
            let mut ev = ctx.presence.lock().await;
            ev.broker_networks.insert("HomeA".into(), nid_a);
            ev.broker_networks.insert("HomeB".into(), nid_b);
            ev.network = Some((generation, "HomeA".into()));
        }
        *ctx.joined_networks.lock().await = vec!["HomeA".into(), "HomeB".into()];
        *ctx.active_network.lock().await = Some("HomeA".into());
        {
            let mut passwords = ctx.network_passwords.lock().await;
            passwords.insert("HomeA".into(), zeroize::Zeroizing::new("password-a".into()));
            passwords.insert("HomeB".into(), zeroize::Zeroizing::new("password-b".into()));
        }
        ctx.apply_confirmed_leave("HomeA", nid_a).await;
        assert_eq!(*ctx.joined_networks.lock().await, vec!["HomeB".to_string()]);
        assert_eq!(ctx.active_network.lock().await.as_deref(), Some("HomeB"));
        {
            let passwords = ctx.network_passwords.lock().await;
            assert!(!passwords.contains_key("HomeA"));
            assert_eq!(
                passwords.get("HomeB").map(|s| s.as_str()),
                Some("password-b")
            );
        }
        {
            let ev = ctx.presence.lock().await;
            assert!(
                ev.broker_networks.contains_key("HomeB")
                    && !ev.broker_networks.contains_key("HomeA")
            );
            assert!(ev.left_networks.contains(&nid_a) && !ev.left_networks.contains(&nid_b));
        }
        ctx.apply_confirmed_leave("HomeB", nid_b).await;
        assert!(ctx.network_passwords.lock().await.is_empty());
        assert!(ctx.joined_networks.lock().await.is_empty());
    }

    #[tokio::test]
    async fn duplicate_join_updates_active_network() {
        let c = scenario().await;
        let nid_b = [0xB2; 16];
        {
            let mut evidence = c.ctx.presence.lock().await;
            evidence.broker_networks.insert("HomeA".into(), c.nid);
            evidence.broker_networks.insert("HomeB".into(), nid_b);
            evidence.network = Some((c.generation, "HomeB".into()));
        }
        *c.ctx.active_network.lock().await = Some("HomeB".into());
        *c.ctx.joined_networks.lock().await = vec!["HomeA".into(), "HomeB".into()];
        let response = c
            .ctx
            .handle(IpcCommand::JoinNetwork {
                network_name: "HomeA".into(),
                password: "password-fixture".into(),
            })
            .await;
        assert!(
            matches!(response, IpcResponse::Success { .. }),
            "{response:?}"
        );
        let IpcResponse::PresenceSnapshot {
            active_network,
            memberships,
            ..
        } = c.ctx.presence_snapshot().await
        else {
            panic!("snapshot expected");
        };
        assert_eq!(active_network.as_deref(), Some("HomeA"));
        assert_eq!(memberships.len(), 2);
        c.ctx.tear_down_plane().await;
    }

    #[tokio::test]
    async fn deleted_network_removes_rejoin_and_rejects_late_upsert() {
        let c = scenario().await;
        {
            let mut evidence = c.ctx.presence.lock().await;
            evidence.broker_networks.insert("HomeA".into(), c.nid);
            evidence.broker_networks.insert("HomeB".into(), [0xB2; 16]);
            evidence.network = Some((c.generation, "HomeA".into()));
        }
        *c.ctx.active_network.lock().await = Some("HomeA".into());
        *c.ctx.joined_networks.lock().await = vec!["HomeA".into(), "HomeB".into()];
        c.ctx.network_passwords.lock().await.insert(
            "HomeA".into(),
            zeroize::Zeroizing::new("password-fixture".into()),
        );
        apply(&c, NetworkChange::NetworkDeleted(c.nid)).await;
        apply(
            &c,
            NetworkChange::MemberUpsert(crate::protocol::control::MemberUpsert {
                nid: c.nid,
                rid: c.rid,
                role: Some(NetworkRole::Member),
                flags: Default::default(),
                peer: None,
            }),
        )
        .await;
        assert_eq!(*c.ctx.joined_networks.lock().await, ["HomeB"]);
        assert!(!c.ctx.network_passwords.lock().await.contains_key("HomeA"));
        assert!(c.plane.admission_revision(c.rid).is_err());
        let IpcResponse::PresenceSnapshot {
            active_network,
            memberships,
            ..
        } = c.ctx.presence_snapshot().await
        else {
            panic!("snapshot expected");
        };
        assert_eq!(active_network.as_deref(), Some("HomeB"));
        assert_eq!(memberships.len(), 1);
        c.ctx.tear_down_plane().await;
    }

    #[tokio::test]
    async fn leave_confirmed_in_prior_generation_does_not_return_to_rejoin() {
        let c = scenario().await;
        *c.ctx.joined_networks.lock().await = vec!["HomeA".into(), "HomeB".into()];
        c.ctx.network_passwords.lock().await.insert(
            "HomeA".into(),
            zeroize::Zeroizing::new("password-fixture".into()),
        );
        c.ctx.reset_presence().await;
        {
            let mut evidence = c.ctx.presence.lock().await;
            evidence.broker_networks.insert("HomeA".into(), c.nid);
            evidence.broker_networks.insert("HomeB".into(), [0xB2; 16]);
        }
        c.ctx.apply_confirmed_leave("HomeA", c.nid).await;
        assert_eq!(*c.ctx.joined_networks.lock().await, ["HomeB"]);
        assert!(!c.ctx.network_passwords.lock().await.contains_key("HomeA"));
        let evidence = c.ctx.presence.lock().await;
        assert!(evidence.broker_networks.contains_key("HomeB"));
        assert!(!evidence.broker_networks.contains_key("HomeA"));
        assert!(evidence.left_networks.contains(&c.nid));
        drop(evidence);
        c.ctx.tear_down_plane().await;
    }

    #[tokio::test]
    async fn snapshot_publishes_memberships_per_network_with_stable_nid() {
        use crate::protocol::control::{MemberUpsert, PeerInfo};
        let c = scenario().await;
        let nid_b = [0x5Bu8; 16];
        {
            let mut ev = c.ctx.presence.lock().await;
            ev.broker_networks.insert("HomeA".into(), c.nid);
            ev.broker_networks.insert("HomeB".into(), nid_b);
        }
        apply(
            &c,
            NetworkChange::MemberUpsert(MemberUpsert {
                nid: nid_b,
                rid: c.rid,
                role: Some(NetworkRole::Member),
                flags: Default::default(),
                peer: Some(PeerInfo {
                    rid: c.rid,
                    name: "p".into(),
                    vip: Some(c.peer_vip),
                    server: None,
                    presence: Some(1),
                }),
            }),
        )
        .await;
        let IpcResponse::PresenceSnapshot { memberships, .. } = c.ctx.presence_snapshot().await
        else {
            panic!("snapshot expected");
        };
        assert_eq!(memberships.len(), 2);
        let a = memberships.iter().find(|m| m.name == "HomeA").unwrap();
        let b = memberships.iter().find(|m| m.name == "HomeB").unwrap();
        assert_eq!(a.peers, vec![c.rid]);
        assert_eq!(b.peers, vec![c.rid]);
        assert_eq!(b.nid, format!("{:032x}", u128::from_le_bytes(nid_b)));
        assert_ne!(a.nid, b.nid);
        c.ctx.apply_confirmed_leave("HomeA", c.nid).await;
        let IpcResponse::PresenceSnapshot { memberships, .. } = c.ctx.presence_snapshot().await
        else {
            panic!("snapshot expected");
        };
        assert_eq!(memberships.len(), 1);
        assert_eq!(memberships[0].name, "HomeB");
        assert_eq!(memberships[0].peers, vec![c.rid]);
        c.ctx.tear_down_plane().await;
    }

    #[tokio::test]
    async fn presence_snapshot_rejects_prior_generation_events_and_closures() {
        use crate::protocol::control::{MemberUpsert, PeerInfo};
        use ipc::{Channel, Presence};

        let mut cfg = crate::config::Config::default();
        cfg.interface.mock_mode = true;
        let daemon = Daemon::new(cfg);
        let ctx = daemon.context();
        ctx.handle(IpcCommand::SwitchPower { enable: true }).await;
        ctx.control_session_active().await;
        let old = ctx.session_generation.load(Ordering::SeqCst);
        assert!(ctx.record_control_loss(old, "closed", false).await);
        ctx.reset_control_machine().await;
        ctx.control_session_active().await;
        let current = ctx.session_generation.load(Ordering::SeqCst);
        let changes = |change| NetworksChanges {
            changes: vec![change],
            dropped: 0,
            first_error: None,
        };
        ctx.apply_discovery(
            current,
            &changes(NetworkChange::MemberUpsert(MemberUpsert {
                nid: [1; 16],
                rid: 42,
                role: Some(NetworkRole::Member),
                flags: Default::default(),
                peer: Some(PeerInfo {
                    rid: 42,
                    name: "fixture".to_owned(),
                    vip: None,
                    server: None,
                    presence: None,
                }),
            })),
        )
        .await;
        let IpcResponse::PresenceSnapshot { peers, .. } = ctx.presence_snapshot().await else {
            panic!("expected snapshot");
        };
        assert!(peers[0].listed);
        assert_eq!(peers[0].presence, Presence::Unknown);
        assert_eq!(peers[0].channel, Channel::Absent);
        ctx.apply_discovery(
            current,
            &changes(NetworkChange::Presence {
                rid: 42,
                presence: 1,
            }),
        )
        .await;
        ctx.apply_discovery(
            old,
            &changes(NetworkChange::Presence {
                rid: 42,
                presence: 0,
            }),
        )
        .await;
        assert!(
            !ctx.record_control_loss(old, "late old closure", false)
                .await
        );
        let IpcResponse::PresenceSnapshot {
            control_session,
            peers,
            ..
        } = ctx.presence_snapshot().await
        else {
            panic!("expected snapshot");
        };
        assert_eq!(control_session.as_deref(), Some("SessionActive"));
        assert_eq!(peers[0].presence, Presence::Online);
        assert_eq!(peers[0].channel, Channel::Absent);
        assert_eq!(peers[0].route, None);

        ctx.apply_discovery(
            current,
            &changes(NetworkChange::Presence {
                rid: 42,
                presence: 0,
            }),
        )
        .await;
        let IpcResponse::PresenceSnapshot { peers, .. } = ctx.presence_snapshot().await else {
            panic!("expected snapshot");
        };
        assert_eq!(peers[0].presence, Presence::Offline);
        assert_eq!(peers[0].channel, Channel::Absent);

        assert!(
            ctx.record_control_loss(current, "current closure", false)
                .await
        );
        let IpcResponse::PresenceSnapshot {
            control_session,
            peers,
            ..
        } = ctx.presence_snapshot().await
        else {
            panic!("expected snapshot");
        };
        assert_eq!(control_session.as_deref(), Some("Failed"));
        assert!(!peers[0].listed);
        assert_eq!(peers[0].presence, Presence::Stale);
    }

    #[tokio::test]
    async fn test_status_exposes_control_session_state() {
        let mut cfg = crate::config::Config::default();
        cfg.interface.mock_mode = true;
        let d = Daemon::new(cfg);
        let ctx = d.context();
        ctx.handle(IpcCommand::SwitchPower { enable: true }).await;
        let response = ctx.handle(IpcCommand::QueryStatus).await;
        match response {
            IpcResponse::Status {
                control_session, ..
            } => {
                let state = control_session.expect("the session state must appear");
                assert_ne!(
                    state, "SessionActive",
                    "without an active control channel the state must not be SessionActive"
                );
            }
            other_message => panic!("unexpected response: {other_message:?}"),
        }
    }

    #[tokio::test]
    async fn test_control_session_failure_becomes_failed_state() {
        let mut cfg = crate::config::Config::default();
        cfg.interface.mock_mode = true;
        let d = Daemon::new(cfg);
        let ctx = d.context();
        ctx.handle(IpcCommand::SwitchPower { enable: true }).await;
        ctx.control_session_failed("loss of the control channel")
            .await;
        let state = ctx.control_state_label().await.expect("machine built");
        assert!(state.starts_with("Failed"), "expected Failed, got {state}");
        assert!(
            !ctx.control_was_active(),
            "a failed session does not count as active"
        );
    }

    #[tokio::test]
    async fn test_reestablished_session_returns_to_active() {
        let mut cfg = crate::config::Config::default();
        cfg.interface.mock_mode = true;
        let d = Daemon::new(cfg);
        let ctx = d.context();
        ctx.handle(IpcCommand::SwitchPower { enable: true }).await;
        ctx.control_session_failed("loss").await;
        ctx.control_session_active().await;
        let state = ctx.control_state_label().await.expect("machine built");
        assert_eq!(state, "SessionActive");
        assert!(ctx.control_was_active());
    }

    #[tokio::test]
    async fn start_reports_a_socket_that_is_already_served() {
        let path =
            std::env::temp_dir().join(format!("radmin_daemon_twice_{}.sock", std::process::id()));
        let mut first = Daemon::new(crate::config::Config::default()).with_ipc_socket(path.clone());
        first.start().await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut second =
            Daemon::new(crate::config::Config::default()).with_ipc_socket(path.clone());
        assert!(second.start().await.is_err());
        let mut client = IpcClient::connect(&path).await.unwrap();
        assert!(client.send_command(&IpcCommand::QueryStatus).await.is_ok());
        first.stop().await.unwrap();
    }

    #[tokio::test]
    async fn test_daemon_ipc_integration() {
        let temp_dir = std::env::temp_dir();
        let sock_path = temp_dir.join(format!("radmin_daemon_test_{}.sock", std::process::id()));

        let mut cfg = crate::config::Config::default();
        cfg.interface.mock_mode = true;
        let mut daemon = Daemon::new(cfg).with_ipc_socket(sock_path.clone());
        daemon.start().await.unwrap();
        assert_eq!(daemon.state(), DaemonState::Running);

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut client = IpcClient::connect(&sock_path).await.unwrap();

        let resp = client.send_command(&IpcCommand::QueryStatus).await.unwrap();
        match resp {
            IpcResponse::Status { connected, .. } => assert!(!connected),
            other => panic!("Expected Status, got {:?}", other),
        }

        let resp_power = client
            .send_command(&IpcCommand::SwitchPower { enable: true })
            .await
            .unwrap();
        match resp_power {
            IpcResponse::Success { message } => {
                assert!(message.contains("Connected with IP"));
                let resp2 = client.send_command(&IpcCommand::QueryStatus).await.unwrap();
                match resp2 {
                    IpcResponse::Status {
                        connected,
                        virtual_ip,
                        ..
                    } => {
                        assert!(connected);
                        assert!(virtual_ip.is_some());
                    }
                    other => panic!("Expected Status, got {:?}", other),
                }
            }
            other => panic!("Expected Success, got {:?}", other),
        }

        daemon.stop().await.unwrap();
        assert_eq!(daemon.state(), DaemonState::Stopped);
        assert!(!sock_path.exists());
    }

    #[test]
    fn test_network_id_from_name() {
        let id = network_id_from_name("lan-party-2026");
        assert_ne!(id, 0);
        let id2 = network_id_from_name("Test Network \u{03a9}");
        assert_ne!(id2, 0);
        assert_ne!(id, id2);
        let id3 = network_id_from_name("test");
        assert_ne!(id3, 0);
        assert_ne!(id3, id);
        assert_ne!(id3, id2);
    }

    /// Vectors of the production function: if the formula changes, this fails
    /// before any existing network id silently changes.
    #[test]
    fn production_network_id_vectors() {
        assert_eq!(network_id_from_name("my-network"), 0xd263_f695_80aa_a646);
        assert_eq!(network_id_from_name("other-network"), 0xcf09_56b6_50d6_253a);
        assert_eq!(network_id_from_name(""), 0);
        assert_eq!(network_id_from_name("a"), network_id_from_name("a"));
        assert_ne!(network_id_from_name("a"), network_id_from_name("b"));
        assert_ne!(network_id_from_name("a"), network_id_from_name("A"));
        assert_ne!(network_id_from_name("cafe"), network_id_from_name("café"));
    }

    #[tokio::test]
    async fn real_network_id_collision_is_blocked_on_join() {
        let a = "AAAAAA";
        let b = "\u{6d66}\u{5395}\u{c396}\u{85a0}AA";
        assert_eq!(
            network_id_from_name(a),
            network_id_from_name(b),
            "the pair must actually collide in the production algorithm"
        );

        let mut cfg = crate::config::Config::default();
        cfg.interface.mock_mode = true;
        let d = Daemon::new(cfg);
        let ctx = d.context();
        ctx.handle(IpcCommand::SwitchPower { enable: true }).await;
        ctx.joined_networks.lock().await.push(a.to_string());
        assert_eq!(ctx.network_id_conflict(b).await, Some(a.to_string()));
        assert_eq!(ctx.network_id_conflict("other-name").await, None);

        let response = ctx
            .handle(ipc::IpcCommand::JoinNetwork {
                network_name: b.to_string(),
                password: "secret-network".to_string(),
            })
            .await;
        match response {
            ipc::IpcResponse::Error { code, .. } => assert_eq!(code, 409),
            other_message => {
                panic!("the colliding join should have been refused: {other_message:?}")
            }
        }
    }

    #[tokio::test]
    async fn broker_connection_releases_finished_record_without_channel() {
        let mut cfg = crate::config::Config::default();
        cfg.interface.mock_mode = true;
        let daemon = Daemon::new(cfg);
        let ctx = daemon.context();
        assert!(matches!(
            ctx.handle(IpcCommand::SwitchPower { enable: true }).await,
            IpcResponse::Success { .. }
        ));
        *ctx.own_rid.lock().await = 961_100;
        let in_progress = |r: &IpcResponse| {
            matches!(r, IpcResponse::Error { message, .. }
                if message.contains("an attempt to connect to rid"))
        };
        for rid in [961_101u64, 961_102] {
            ctx.plane
                .lock()
                .await
                .as_ref()
                .unwrap()
                .restore_admission(rid);
            ctx.roster.lock().await.insert(
                rid,
                crate::protocol::control::PeerInfo {
                    rid,
                    name: format!("peer-{rid}"),
                    vip: Some([26, 0, 0, 7]),
                    server: Some([127, 0, 0, 1]),
                    presence: None,
                },
            );
        }

        let disconnected = 961_101;
        ctx.orchestrator.record_failure(
            disconnected,
            crate::orchestration::AttemptFailure::NoCandidates,
        );
        ctx.orchestrator.mark(
            disconnected,
            crate::orchestration::AttemptState::ConnectedEnet,
        );
        ctx.handle(IpcCommand::ClosePeerLink { rid: disconnected })
            .await;
        let response = tokio::time::timeout(
            Duration::from_secs(30),
            ctx.handle(IpcCommand::ConnectPeerViaBroker { rid: disconnected }),
        )
        .await
        .expect("the new connection finishes");
        assert!(
            !in_progress(&response),
            "after DesconectarPar the new connection must not be refused as in progress: {response:?}"
        );

        let protected = 961_102;
        ctx.orchestrator.record_failure(
            protected,
            crate::orchestration::AttemptFailure::NoCandidates,
        );
        ctx.orchestrator.mark(
            protected,
            crate::orchestration::AttemptState::Authenticating,
        );
        let response = ctx
            .handle(IpcCommand::ConnectPeerViaBroker { rid: protected })
            .await;
        assert!(
            in_progress(&response),
            "an in-progress attempt stays protected: {response:?}"
        );
        ctx.handle(IpcCommand::SwitchPower { enable: false }).await;
    }

    #[tokio::test]
    async fn broker_reconnect_retries_and_allows_cancel_without_link() {
        let mut cfg = crate::config::Config::default();
        cfg.interface.mock_mode = true;
        let daemon = Daemon::new(cfg);
        let ctx = daemon.context();
        assert!(matches!(
            ctx.handle(IpcCommand::SwitchPower { enable: true }).await,
            IpcResponse::Success { .. }
        ));
        let rid = 960_778;
        ctx.connections.connected(rid);
        ctx.connections.wake.notify_one();
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if ctx.connections.status(rid).policy.failures > 0 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the worker must try even without a live channel");
        ctx.handle(IpcCommand::ClosePeerLink { rid }).await;
        assert!(ctx.connections.wanted().is_empty());
        ctx.handle(IpcCommand::SwitchPower { enable: false }).await;
    }

    #[tokio::test]
    async fn test_ipc_starts_broker_connection_and_exposes_state() {
        let temp_dir = std::env::temp_dir();
        let sock_path = temp_dir.join(format!("radmin_test_broker_{}.sock", std::process::id()));

        let cfg = crate::config::Config::default();
        let mut daemon = Daemon::new(cfg).with_ipc_socket(sock_path.clone());
        daemon.start().await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut client = IpcClient::connect(&sock_path).await.unwrap();

        let resp = client
            .send_command(&IpcCommand::ConnectPeerViaBroker { rid: 960_777 })
            .await
            .unwrap();
        match resp {
            IpcResponse::Error { code, .. } => assert_eq!(code, 503),
            other => panic!("Expected Error 503, got {other:?}"),
        }

        let resp = client
            .send_command(&IpcCommand::OutboundAttempts)
            .await
            .unwrap();
        match resp {
            IpcResponse::OutboundAttempts { attempts } => {
                assert!(attempts.is_empty(), "a VPN that is off starts no attempt");
            }
            other => panic!("Expected ConexoesEstado, got {other:?}"),
        }

        daemon.stop().await.unwrap();
        assert!(!sock_path.exists());
    }

    #[tokio::test]
    async fn test_public_search_handler() {
        let temp_dir = std::env::temp_dir();
        let sock_path = temp_dir.join(format!("radmin_test_search_{}.sock", std::process::id()));

        let cfg = crate::config::Config::default();
        let mut daemon = Daemon::new(cfg).with_ipc_socket(sock_path.clone());
        daemon.start().await.unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut client = IpcClient::connect(&sock_path).await.unwrap();
        let resp = client
            .send_command(&IpcCommand::SearchNetworks {
                query: "test".to_string(),
                cursor: 0,
            })
            .await
            .unwrap();

        match resp {
            IpcResponse::Error { code, .. } => assert_eq!(code, 503),
            other => panic!("there is no session, but the answer is {other:?}"),
        }

        daemon.stop().await.unwrap();
        assert!(!sock_path.exists());
    }

    #[tokio::test]
    async fn test_peer_manager_add_remove_via_ipc() {
        let temp_dir = std::env::temp_dir();
        let sock_path = temp_dir.join(format!("radmin_test_peer_ar_{}.sock", std::process::id()));

        let cfg = crate::config::Config::default();
        let mut daemon = Daemon::new(cfg).with_ipc_socket(sock_path.clone());
        daemon.start().await.unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut client = IpcClient::connect(&sock_path).await.unwrap();

        let resp = client
            .send_command(&IpcCommand::AddPeer {
                rid: 42,
                nid: [1u8; 16],
            })
            .await
            .unwrap();
        assert!(matches!(resp, IpcResponse::Success { .. }));

        let resp = client.send_command(&IpcCommand::ListPeers).await.unwrap();
        match resp {
            IpcResponse::PeerList { peers } => assert_eq!(peers, vec![42]),
            other => panic!("Expected PeerList, got {:?}", other),
        }

        let resp = client
            .send_command(&IpcCommand::RemovePeer { rid: 42 })
            .await
            .unwrap();
        assert!(matches!(resp, IpcResponse::Success { .. }));

        let resp = client.send_command(&IpcCommand::ListPeers).await.unwrap();
        match resp {
            IpcResponse::PeerList { peers } => assert!(peers.is_empty()),
            other => panic!("Expected an empty PeerList, got {:?}", other),
        }

        daemon.stop().await.unwrap();
        assert!(!sock_path.exists());
    }

    #[tokio::test]
    async fn test_peer_session_status() {
        let temp_dir = std::env::temp_dir();
        let sock_path = temp_dir.join(format!("radmin_test_peer_ss_{}.sock", std::process::id()));

        let cfg = crate::config::Config::default();
        let mut daemon = Daemon::new(cfg).with_ipc_socket(sock_path.clone());
        daemon.start().await.unwrap();

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let mut client = IpcClient::connect(&sock_path).await.unwrap();

        let _ = client
            .send_command(&IpcCommand::AddPeer {
                rid: 7,
                nid: [7u8; 16],
            })
            .await
            .unwrap();

        let resp = client
            .send_command(&IpcCommand::PeerSessionStatus { rid: 7 })
            .await
            .unwrap();
        match resp {
            IpcResponse::PeerSessionStatus {
                rid,
                state,
                transport_type,
            } => {
                assert_eq!(rid, 7);
                assert_eq!(state, "Disconnected");
                assert_eq!(transport_type, None);
            }
            other => panic!("Expected PeerSessionStatus, got {:?}", other),
        }

        let resp = client
            .send_command(&IpcCommand::InitiatePeerHandshake { rid: 7 })
            .await
            .unwrap();
        assert!(matches!(resp, IpcResponse::Error { .. }));

        let resp = client
            .send_command(&IpcCommand::PeerSessionStatus { rid: 7 })
            .await
            .unwrap();
        match resp {
            IpcResponse::PeerSessionStatus {
                rid,
                state,
                transport_type,
            } => {
                assert_eq!(rid, 7);
                assert_eq!(state, "Disconnected");
                assert_eq!(transport_type, None);
            }
            other => panic!("Expected PeerSessionStatus, got {:?}", other),
        }

        daemon.stop().await.unwrap();
        assert!(!sock_path.exists());
    }
}

#[cfg(test)]
mod membership_reconnect_tests;
