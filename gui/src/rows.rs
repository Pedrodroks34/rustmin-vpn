//! The rows of the list of networks and members, and the row that the keyboard is on.

use std::collections::HashMap;
use std::time::Instant;

use crate::backend::wire::{MemberRole, MemberState, TransportMode};
use crate::labels::{self, pick};
use crate::preferences::Language;
use crate::presenter::{PeerDisplayState, PeerView, View};
use crate::service_text::explain;
use crate::session::SessionState;

/// A command for a peer that waits for its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerCommand {
    Connect,
    Disconnect,
    Transport,
}

/// At most one command for each peer is on the way. The last transport that was chosen
/// meanwhile is sent after the answer, so the last click wins.
#[derive(Debug, Default)]
pub struct PendingCommands {
    running: HashMap<u64, (PeerCommand, Option<TransportMode>)>,
    next_transport: HashMap<u64, TransportMode>,
}

impl PendingCommands {
    /// False when another command for this peer still waits for its answer.
    pub fn start(&mut self, rid: u64, command: PeerCommand) -> bool {
        if self.running.contains_key(&rid) {
            return false;
        }
        self.running.insert(rid, (command, None));
        true
    }

    /// True when the change can be sent now. Else the last choice waits for the running command.
    pub fn choose_transport(&mut self, rid: u64, mode: TransportMode) -> bool {
        match self.running.get(&rid) {
            None => {
                self.running
                    .insert(rid, (PeerCommand::Transport, Some(mode)));
                true
            }
            Some((_, on_the_way)) => {
                if *on_the_way == Some(mode) {
                    self.next_transport.remove(&rid);
                } else {
                    self.next_transport.insert(rid, mode);
                }
                false
            }
        }
    }

    /// The transport that was asked for last, while the service does not show it yet.
    pub fn wanted_transport(&self, rid: u64) -> Option<TransportMode> {
        let on_the_way = || self.running.get(&rid).and_then(|(_, mode)| *mode);
        self.next_transport.get(&rid).copied().or_else(on_the_way)
    }

    /// The transport to send now, if one was chosen while the command was on the way.
    pub fn finish(&mut self, rid: u64) -> Option<TransportMode> {
        self.running.remove(&rid);
        self.next_transport.remove(&rid)
    }

    pub fn get(&self, rid: u64) -> Option<PeerCommand> {
        self.running.get(&rid).map(|(command, _)| *command)
    }
}

/// What can be done with a peer now. The row, its menu and the details ask the same function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerActions {
    pub connect: bool,
    pub disconnect: bool,
    pub measure: bool,
    pub choose_transport: bool,
}

pub fn peer_actions(view: &View, peer: &PeerView) -> PeerActions {
    use PeerDisplayState as State;
    let live = view.networks_live;
    let linked = peer.state.authenticated();
    let dialing = peer.policy.dialing;
    PeerActions {
        connect: live
            && match peer.state {
                State::NoChannel | State::Paused | State::Failed => true,
                State::Retrying | State::Reconnecting => !dialing,
                _ => false,
            },
        disconnect: linked
            || (live
                && matches!(
                    peer.state,
                    State::Connecting | State::Reconnecting | State::Retrying
                )),
        measure: linked && view.vip.is_some() && peer.vip.is_some(),
        choose_transport: live && view.transport_control && peer.state != State::Removed,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RowKind {
    #[default]
    Network,
    Peer,
    Note,
    /// Shows the members that are hidden because they are offline.
    ShowOffline,
    /// Listed by the server, and not to be reached through this network: somebody who asked to
    /// join, or a member who turned it off.
    Outside,
}

/// What this device may do in a network, and what is known there about a member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rights {
    /// This device is an administrator of the network, and the server can be asked.
    pub administer: bool,
    /// This device waits for an administrator, or the member of the row does.
    pub waiting: bool,
    pub administrator: bool,
    pub muted: bool,
    pub blocked: bool,
    pub off: bool,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct Row {
    pub kind: RowKind,
    pub network: String,
    /// The network of the row. Its name can go to another one while a menu is open.
    pub nid: String,
    pub expanded: bool,
    pub count_label: String,
    pub short_count: String,
    pub rid: Option<u64>,
    pub name: String,
    pub vip: String,
    pub state: i32,
    pub label: String,
    pub short_label: String,
    pub latency: String,
    pub hint: String,
    pub selected: bool,
    pub dimmed: bool,
    pub actions: PeerActions,
    pub rights: Rights,
    /// What `rights` says, in words. Empty for an ordinary member.
    pub note: String,
    pub mode: i32,
    /// The command that waits for its answer.
    pub pending: Option<PeerCommand>,
}

pub struct ListOptions<'a> {
    pub language: Language,
    pub compact: bool,
    pub search: &'a str,
    pub connected_only: bool,
    pub show_offline: bool,
    pub expanded: &'a HashMap<String, bool>,
    /// The same while a search or a filter is active. It starts with every network open, so that
    /// nothing that was found stays hidden.
    pub expanded_in_results: &'a HashMap<String, bool>,
    pub selected: Option<u64>,
    pub pending: &'a PendingCommands,
    pub instant: Instant,
}

/// What the list says when it has no rows. The numbers are those of `Ui.list-empty-state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmptyList {
    HasRows = 0,
    Loading = 1,
    NoService = 2,
    NoNetwork = 3,
    NothingFound = 4,
    NobodyConnected = 5,
    /// The networks are not known, because there is no session.
    NotKnown = 6,
}

pub fn is_expanded(expanded: &HashMap<String, bool>, network: &str) -> bool {
    expanded.get(network).copied().unwrap_or(true)
}

/// Only a part of the members is listed.
pub fn is_filtered(search: &str, connected_only: bool) -> bool {
    connected_only || !search.trim().is_empty()
}

pub fn build(view: &View, options: &ListOptions) -> Vec<Row> {
    let language = options.language;
    let live = view.networks_live;
    let search = options.search.trim().to_lowercase();
    let filtered = is_filtered(options.search, options.connected_only);
    let expanded = if filtered {
        options.expanded_in_results
    } else {
        options.expanded
    };
    let found = |p: &PeerView| {
        search.is_empty()
            || p.name.to_lowercase().contains(&search)
            || p.vip.as_deref().is_some_and(|v| v.contains(&search))
    };
    let mut rows = Vec::new();
    for network in &view.networks {
        let mut members: Vec<&PeerView> = network
            .peers
            .iter()
            .filter_map(|rid| view.peer(*rid))
            .collect();
        members.retain(|p| found(p));
        if options.connected_only {
            members.retain(|p| p.state.authenticated());
        }
        let mut outside: Vec<&MemberState> = network
            .standing
            .members
            .iter()
            .filter(|m| !network.peers.contains(&m.rid) && Some(m.rid) != view.own_rid)
            .filter(|m| m.role == MemberRole::Pending || m.off)
            .filter(|m| !options.connected_only && outside_name(m).to_lowercase().contains(&search))
            .collect();
        // A heading without members would only be in the way of what was asked for.
        if filtered && members.is_empty() && outside.is_empty() {
            continue;
        }
        let expanded = is_expanded(expanded, &network.name);
        let total = network.peers.len();
        let standing = &network.standing;
        let waiting = standing.role == MemberRole::Pending;
        let own = Rights {
            administer: live && network.nid.is_some() && standing.role == MemberRole::Admin,
            waiting,
            off: standing.off,
            muted: standing.muted,
            ..Default::default()
        };
        let requests = outside
            .iter()
            .filter(|m| m.role == MemberRole::Pending)
            .count();
        rows.push(Row {
            kind: RowKind::Network,
            network: network.name.clone(),
            nid: network.nid.clone().unwrap_or_default(),
            expanded,
            rights: own,
            note: network_note(language, own, requests),
            count_label: if waiting || standing.off {
                String::new()
            } else if live && total > 0 {
                format!(
                    "{} online",
                    labels::count_of(language, network.online, total)
                )
            } else {
                labels::members(language, total)
            },
            short_count: if waiting || standing.off {
                String::new()
            } else if live && total > 0 {
                format!("{}/{total}", network.online)
            } else {
                total.to_string()
            },
            ..Default::default()
        });
        if !expanded {
            continue;
        }
        let note = |kind, name: String| Row {
            kind,
            network: network.name.clone(),
            name,
            ..Default::default()
        };
        if network.peers.is_empty() && outside.is_empty() {
            let text = if waiting {
                pick(
                    language,
                    "An administrator of the network has to accept your request.",
                    "Um administrador da rede precisa aceitar o seu pedido.",
                )
            } else if standing.off {
                pick(
                    language,
                    "This network is turned off on this computer.",
                    "Esta rede está desligada neste computador.",
                )
            } else if options.compact {
                pick(
                    language,
                    "No other members yet.",
                    "Nenhum outro membro ainda.",
                )
            } else {
                pick(
                    language,
                    "No other members yet. Share the network name and password to invite people.",
                    "Nenhum outro membro ainda. Compartilhe o nome e a senha da rede para convidar pessoas.",
                )
            };
            rows.push(note(RowKind::Note, text.to_string()));
        }
        // Without a session every member is unknown, and hiding all of them would say nothing.
        let hide_offline = !options.show_offline && live;
        let before = members.len();
        if hide_offline {
            members.retain(|p| p.state.online());
        }
        let hidden = before - members.len();
        members.sort_by_cached_key(|p| (p.state.sort_priority(), p.name.to_lowercase(), p.rid));
        // Somebody who waits for an answer comes first.
        outside.sort_by_cached_key(|m| (m.role != MemberRole::Pending, outside_name(m), m.rid));
        rows.extend(outside.into_iter().map(|m| {
            let rights = Rights {
                administer: own.administer,
                ..member_rights(m)
            };
            Row {
                kind: RowKind::Outside,
                network: network.name.clone(),
                nid: network.nid.clone().unwrap_or_default(),
                rid: Some(m.rid),
                name: outside_name(m),
                label: if rights.waiting {
                    pick(language, "wants to join", "quer entrar").into()
                } else {
                    pick(language, "turned this network off", "desligou esta rede").into()
                },
                rights,
                ..Default::default()
            }
        }));
        rows.extend(members.into_iter().map(|p| {
            let row = peer_row(view, p, options);
            let rights = Rights {
                administer: own.administer,
                blocked: p.blocked,
                ..network.member(p.rid).map(member_rights).unwrap_or_default()
            };
            Row {
                network: network.name.clone(),
                nid: network.nid.clone().unwrap_or_default(),
                note: member_note(language, rights),
                rights,
                ..row
            }
        }));
        if hidden > 0 {
            let text = match language {
                Language::PtBr => format!("+ {hidden} offline (mostrar)"),
                Language::En => format!("+ {hidden} offline (show)"),
            };
            rows.push(note(RowKind::ShowOffline, text));
        }
    }
    // The service keeps a connection for some time while the server is away. A window that was
    // opened since then knows the member, but no network.
    let mut unlisted: Vec<&PeerView> = view
        .unlisted
        .iter()
        .filter_map(|rid| view.peer(*rid))
        .filter(|p| found(p))
        .collect();
    if !unlisted.is_empty() {
        let title = pick(
            language,
            "Connections that still work",
            "Conexões que ainda funcionam",
        );
        rows.push(Row {
            kind: RowKind::Note,
            name: title.to_string(),
            ..Default::default()
        });
        unlisted.sort_by_cached_key(|p| (p.name.to_lowercase(), p.rid));
        rows.extend(unlisted.into_iter().map(|p| peer_row(view, p, options)));
    }
    rows
}

fn outside_name(member: &MemberState) -> String {
    member
        .name
        .clone()
        .unwrap_or_else(|| format!("#{}", member.rid))
}

fn member_rights(member: &MemberState) -> Rights {
    Rights {
        waiting: member.role == MemberRole::Pending,
        administrator: member.role == MemberRole::Admin,
        muted: member.muted,
        off: member.off,
        ..Default::default()
    }
}

fn member_note(language: Language, rights: Rights) -> String {
    let notes = [
        (rights.administrator, "administrator", "administrador"),
        (rights.muted, "muted", "silenciado"),
        (rights.blocked, "blocked", "bloqueado"),
    ];
    let notes: Vec<_> = notes
        .into_iter()
        .filter(|(on, ..)| *on)
        .map(|(_, en, pt)| pick(language, en, pt))
        .collect();
    notes.join(", ")
}

fn network_note(language: Language, own: Rights, requests: usize) -> String {
    if own.waiting {
        return pick(language, "waiting for approval", "aguardando aprovação").into();
    }
    if own.off {
        return pick(language, "turned off", "desligada").into();
    }
    match (requests, language) {
        (0, _) => String::new(),
        (1, Language::En) => "1 request to join".into(),
        (n, Language::En) => format!("{n} requests to join"),
        (1, Language::PtBr) => "1 pedido para entrar".into(),
        (n, Language::PtBr) => format!("{n} pedidos para entrar"),
    }
}

fn peer_row(view: &View, p: &PeerView, options: &ListOptions) -> Row {
    let language = options.language;
    let known = view.networks_live || p.state.authenticated();
    let latency = p.latency_now(options.instant);
    Row {
        kind: RowKind::Peer,
        rid: Some(p.rid),
        name: p.name.clone(),
        vip: p.vip.clone().unwrap_or_else(|| "—".into()),
        state: p.state.index(),
        label: peer_label(language, view, p).to_string(),
        short_label: if known {
            labels::peer_state_short(language, p.state).to_string()
        } else {
            String::new()
        },
        latency: latency.map(labels::ms).unwrap_or_default(),
        hint: peer_hint(language, view, p),
        selected: options.selected == Some(p.rid),
        dimmed: !known || matches!(p.state, PeerDisplayState::Removed) || !p.state.online(),
        actions: peer_actions(view, p),
        rights: Rights {
            blocked: p.blocked,
            ..Default::default()
        },
        mode: p.policy.mode as i32,
        pending: options.pending.get(p.rid),
        ..Default::default()
    }
}

/// Without a session, only a link that still works has a state to show.
pub fn peer_label(language: Language, view: &View, p: &PeerView) -> &'static str {
    if view.networks_live || p.state.authenticated() {
        labels::peer_state_label(language, p.state)
    } else {
        pick(language, "No data", "Sem dados")
    }
}

/// Why a peer is in its state. Empty when the state says it all.
pub fn peer_hint(language: Language, view: &View, p: &PeerView) -> String {
    let error = p
        .error
        .as_deref()
        .map(|error| labels::capitalized(&explain(language, error).text))
        .unwrap_or_default();
    if !view.networks_live {
        return if p.state.authenticated() {
            pick(
                language,
                "This connection still works. The server has not confirmed the list of members yet.",
                "Esta conexão ainda funciona. O servidor ainda não confirmou a lista de membros.",
            )
        } else if view.session.state == SessionState::Online {
            pick(
                language,
                "Waiting for the list of members",
                "Aguardando a lista de membros",
            )
        } else {
            pick(
                language,
                "No live data while the VPN is not connected",
                "Sem dados ao vivo enquanto a VPN não está conectada",
            )
        }
        .to_string();
    }
    let note = match p.state {
        PeerDisplayState::Unknown => pick(
            language,
            "The server has not said whether this member is online",
            "O servidor não informou se este membro está online",
        )
        .to_string(),
        PeerDisplayState::NoChannel => pick(
            language,
            "Online, but not connected to this computer",
            "Online, mas não conectado a este computador",
        )
        .to_string(),
        _ => labels::connection_note(language, p).unwrap_or_default(),
    };
    match (note.is_empty(), error.is_empty()) {
        (true, _) => error,
        (_, true) => note,
        _ => format!("{note}\n{error}"),
    }
}

pub fn empty_list(view: &View, rows: &[Row], search: &str) -> EmptyList {
    let state = view.session.state;
    if state == SessionState::Loading {
        EmptyList::Loading
    } else if !state.service_answers() {
        EmptyList::NoService
    } else if !rows.is_empty() {
        EmptyList::HasRows
    } else if !view.networks.is_empty() {
        if search.trim().is_empty() {
            EmptyList::NobodyConnected
        } else {
            EmptyList::NothingFound
        }
    } else if view.networks_known {
        EmptyList::NoNetwork
    } else {
        EmptyList::NotKnown
    }
}

/// What a row stands for. The list is sorted again when a peer connects, and the keyboard must
/// stay on the same peer.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RowKey {
    Network(String),
    Peer(String, u64),
    Note(String),
}

impl RowKey {
    fn of(row: &Row) -> Self {
        match (row.kind, row.rid) {
            (RowKind::Network, _) => Self::Network(row.network.clone()),
            (RowKind::Peer | RowKind::Outside, Some(rid)) => Self::Peer(row.network.clone(), rid),
            _ => Self::Note(row.network.clone()),
        }
    }
}

#[derive(Debug, Default)]
pub struct Cursor {
    key: Option<RowKey>,
    index: usize,
}

impl Cursor {
    pub fn index(&self) -> usize {
        self.index
    }

    /// Finds the row again after the list changed. A row that is gone leaves the cursor where it
    /// was, or on its network when that one was closed.
    pub fn follow(&mut self, rows: &[Row]) {
        let Some(key) = &self.key else {
            self.index = 0;
            return;
        };
        let find = |key: &RowKey| rows.iter().position(|row| RowKey::of(row) == *key);
        let network = match key {
            RowKey::Network(name) | RowKey::Peer(name, _) | RowKey::Note(name) => name.clone(),
        };
        let closed = || {
            let heading = find(&RowKey::Network(network))?;
            (!rows[heading].expanded).then_some(heading)
        };
        self.index = find(key)
            .or_else(closed)
            .unwrap_or_else(|| self.index.min(rows.len().saturating_sub(1)));
        self.key = rows.get(self.index).map(RowKey::of);
    }

    /// The keyboard comes to the list. The first time it starts at the selected member.
    pub fn enter(&mut self, rows: &[Row]) {
        if self.key.is_none() {
            let selected = rows.iter().position(|row| row.selected);
            self.point(rows, selected.unwrap_or(0));
        }
    }

    pub fn point(&mut self, rows: &[Row], index: usize) {
        self.index = index.min(rows.len().saturating_sub(1));
        self.key = rows.get(self.index).map(RowKey::of);
    }

    pub fn move_by(&mut self, rows: &[Row], delta: i64) {
        let last = rows.len().saturating_sub(1) as i64;
        let index = (self.index as i64).saturating_add(delta).clamp(0, last);
        self.point(rows, index as usize);
    }

    pub fn row<'a>(&self, rows: &'a [Row]) -> Option<&'a Row> {
        rows.get(self.index)
    }
}
