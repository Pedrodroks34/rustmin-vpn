use super::client::{send_once, ClientError};
use super::trust::{own_user_in_group, CONTROL_GROUP};
use super::types::*;
use super::wire::{Channel, IpcCommand, IpcResponse, PlaneCounters, Presence};
use std::collections::{HashSet, VecDeque};
use std::path::Path;

const MAX_EVENTS: usize = 40;

pub struct PollConfig {
    pub path: String,
    pub use_mock: bool,
    pub interval: std::time::Duration,
}

pub async fn poll_once(config: &PollConfig, events: &mut VecDeque<String>) -> DaemonSnapshot {
    poll(config, events).await
}

pub fn availability_after(error: &ClientError) -> DaemonAvailability {
    availability_with(error, || own_user_in_group(CONTROL_GROUP))
}

/// A socket that does not open means that this session has no group. `usermod` puts the user in the account database at
/// once, but a session keeps the groups it started with, so a member whose session is older needs a new login, not the
/// group again. A refused user outside the control group needs the group. The service also closes the connection when it
/// has too many clients, and then the user can only wait.
pub fn availability_with(
    error: &ClientError,
    in_control_group: impl FnOnce() -> Option<bool>,
) -> DaemonAvailability {
    match error {
        ClientError::Unavailable { .. } => DaemonAvailability::NoDaemon,
        ClientError::NoPermission => match in_control_group() {
            Some(true) => DaemonAvailability::NeedsNewSession,
            Some(false) | None => DaemonAvailability::NeedsPrivilege,
        },
        ClientError::Refused => match in_control_group() {
            Some(false) => DaemonAvailability::NeedsPrivilege,
            Some(true) | None => DaemonAvailability::Unavailable,
        },
        ClientError::Lost { .. } | ClientError::Timeout => DaemonAvailability::Unavailable,
        ClientError::UntrustedServer { .. } => DaemonAvailability::UntrustedServer,
        ClientError::Handshake { .. } | ClientError::Wire { .. } | ClientError::Daemon { .. } => {
            DaemonAvailability::Error
        }
    }
}

async fn poll(config: &PollConfig, events: &mut VecDeque<String>) -> DaemonSnapshot {
    if config.use_mock {
        let snap = super::mock::MockDaemon::new().mock_snapshot();
        push(
            events,
            "MOCK active: no real data of the service was read".to_string(),
        );
        let mut snap = snap;
        snap.events = events.iter().cloned().collect();
        return snap;
    }

    let path = Path::new(&config.path);

    let result = send_once(path, &IpcCommand::PresenceSnapshot).await;
    let Ok(IpcResponse::PresenceSnapshot {
        control_session,
        active_network,
        active_network_id,
        network_ids,
        memberships,
        powered,
        peers,
        virtual_ip,
        virtual_mac,
        networks,
        data_plane,
        own_rid,
        own_name,
        broker_rtt_us,
        vpn,
        mut chats,
        firewall,
    }) = result
    else {
        let (availability, reason) = match result {
            Err(e) => (availability_after(&e), e.to_string()),
            Ok(_) => (
                DaemonAvailability::Error,
                "unexpected answer to the state request".into(),
            ),
        };
        push(events, reason.clone());
        return DaemonSnapshot {
            availability,
            failure: Some(reason),
            events: events.iter().cloned().collect(),
            ..DaemonSnapshot::loading()
        };
    };

    let phase = match control_session.as_deref() {
        Some("SessionActive") => ControlSessionPhase::Connected,
        Some("Connecting" | "ConnectedUnencrypted" | "VersionExchange" | "SrpHandshake") => {
            ControlSessionPhase::Connecting
        }
        Some(state) if state == "Failed" || state.starts_with("Failed(") => {
            ControlSessionPhase::Failed
        }
        _ => ControlSessionPhase::Disconnected,
    };
    let node_mac = virtual_mac.as_ref().map(format_mac);
    let no_address = Address::Unavailable {
        reason: UnavailableReason::NoDataPlane,
    };
    let vip = virtual_ip.map_or_else(|| no_address.clone(), |ip| Address::Known { ip, mac: None });
    let vmac = node_mac.clone().map_or(no_address, |mac| Address::Known {
        ip: String::new(),
        mac: Some(mac),
    });
    let peers_online = peers
        .iter()
        .filter(|p| p.presence == Presence::Online)
        .count() as u64;
    let peers = peers
        .into_iter()
        .map(|peer| {
            let listing = if peer.listed && peer.presence == Presence::Stale {
                "listed before"
            } else if peer.listed {
                "listed"
            } else {
                "not in the current list"
            };
            let presence = match peer.presence {
                Presence::Unknown => "presence unknown",
                Presence::Online => "online",
                Presence::Offline => "offline",
                Presence::Stale => "presence out of date",
            };
            let channel = match peer.channel {
                Channel::Absent => "no channel",
                Channel::Negotiating => "connecting",
                Channel::Authenticated => "channel authenticated",
                Channel::Reconnecting => "reconnecting",
                Channel::Failed => "channel failed",
            };
            if let Some(error) = &peer.last_error {
                push(events, format!("Peer {} — {error}", peer.rid));
            }
            let peer_networks: Vec<&str> = memberships
                .iter()
                .filter(|m| m.peers.contains(&peer.rid))
                .map(|m| m.name.as_str())
                .collect();
            let suffix = if peer_networks.is_empty() {
                String::new()
            } else {
                format!(" · networks: {}", peer_networks.join(", "))
            };
            let authenticated = peer.channel == Channel::Authenticated;
            Peer {
                rid: peer.rid,
                state: format!("{listing} · {presence} · {channel}{suffix}"),
                transport: peer.route.filter(|route| {
                    authenticated && matches!(route.as_str(), "TCP" | "ENET" | "relay")
                }),
                name: peer.name.as_deref().map(super::format::display_name),
                vip: peer.vip,
                listed: peer.listed,
                presence: peer.presence,
                channel: peer.channel,
                rx_bytes: peer.traffic.filter(|_| authenticated).map(|t| t.rx_bytes),
                tx_bytes: peer.traffic.filter(|_| authenticated).map(|t| t.tx_bytes),
                error: peer.last_error.clone(),
                rtt_us: peer.rtt_us.filter(|_| authenticated),
                connected_ms: peer.connected_ms.filter(|_| authenticated),
                policy: peer.policy,
                blocked: peer.blocked,
            }
        })
        .collect();

    let mut networks: Vec<Network> = if memberships.is_empty() {
        networks
            .into_iter()
            .map(|name| Network {
                nid: None,
                peers: Vec::new(),
                id: network_ids.get(&name).copied().or_else(|| {
                    (active_network.as_deref() == Some(name.as_str()))
                        .then_some(active_network_id)
                        .flatten()
                }),
                name,
                owned: true,
                standing: Default::default(),
            })
            .collect()
    } else {
        memberships
            .into_iter()
            .map(|mut membership| {
                for member in &mut membership.standing.members {
                    let name = member.name.as_deref().map(super::format::display_name);
                    member.name = name.filter(|name| !name.trim().is_empty());
                }
                Network {
                    id: Some(membership.id),
                    nid: Some(membership.nid),
                    name: membership.name,
                    owned: true,
                    peers: membership.peers,
                    standing: membership.standing,
                }
            })
            .collect()
    };
    name_apart(&mut networks);
    for chat in &mut chats {
        // The same name as in the list of the networks, where a number tells two apart.
        let network = networks
            .iter()
            .find(|n| n.nid.is_some() && n.nid == chat.nid);
        chat.name = match network {
            Some(network) => network.name.clone(),
            None => super::format::display_name(&chat.name),
        };
    }
    chats.sort_by_cached_key(|chat| (chat.rid.is_some(), chat.name.to_lowercase(), chat.id));

    DaemonSnapshot {
        availability: DaemonAvailability::Ready,
        phase,
        powered,
        active_network,
        active_network_id,
        networks,
        peers,
        vip,
        vmac,
        node_mac,
        peers_online,
        traffic: data_plane.as_ref().map(read_traffic),
        failure: None,
        events: events.iter().cloned().collect(),
        updated_at: super::format::utc_clock(),
        own_name,
        own_rid,
        rtt_broker_us: broker_rtt_us,
        transport_control: vpn.is_some(),
        vpn: vpn.unwrap_or_default(),
        chats,
        firewall,
    }
}

/// The name of a network comes from whoever created it. Without its invisible characters it can be
/// equal to another one, and then a number tells them apart. The numbers can change when such a
/// network comes or goes, so a command must use the id.
fn name_apart(networks: &mut [Network]) {
    let mut order: Vec<usize> = (0..networks.len()).collect();
    order.sort_by(|a, b| networks[*a].nid.cmp(&networks[*b].nid));
    let mut taken = HashSet::new();
    for index in order {
        let shown = super::format::display_name(&networks[index].name);
        let shown = if shown.trim().is_empty() {
            "?".to_string()
        } else {
            shown
        };
        let mut name = shown.clone();
        let mut number = 1;
        while !taken.insert(name.clone()) {
            number += 1;
            name = format!("{shown} ({number})");
        }
        networks[index].name = name;
    }
}

fn format_mac(m: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        m[0], m[1], m[2], m[3], m[4], m[5]
    )
}

fn read_traffic(data_plane: &PlaneCounters) -> Traffic {
    Traffic {
        frames_read: data_plane.frames_read,
        frames_written: data_plane.frames_written,
        frames_dispatched: data_plane.frames_dispatched,
        frames_invalid: data_plane.frames_invalid,
    }
}

fn push(events: &mut VecDeque<String>, content: String) {
    if events.iter().any(|x| *x == content) {
        return;
    }
    events.push_front(content);
    while events.len() > MAX_EVENTS {
        events.pop_back();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_member_of_the_group_is_told_to_log_in_again() {
        let fresh = availability_with(&ClientError::NoPermission, || Some(true));
        assert_eq!(fresh, DaemonAvailability::NeedsNewSession);
        for stranger in [Some(false), None] {
            let state = availability_with(&ClientError::NoPermission, || stranger);
            assert_eq!(state, DaemonAvailability::NeedsPrivilege);
        }
        let busy = availability_with(&ClientError::Refused, || Some(true));
        assert_eq!(busy, DaemonAvailability::Unavailable);
    }

    #[test]
    fn a_name_with_invisible_characters_cannot_pass_for_another_network() {
        let network = |nid: &str, name: &str| Network {
            id: None,
            nid: Some(nid.to_string()),
            name: name.to_string(),
            owned: true,
            peers: Vec::new(),
            standing: Default::default(),
        };
        let mut networks = [
            network("30", "ho\u{200b}me"),
            network("10", "home"),
            network("20", "\u{202e}home\u{feff}"),
            network("40", "\u{2060}"),
            network("50", "home (2)"),
        ];
        name_apart(&mut networks);
        let names: Vec<&str> = networks.iter().map(|n| n.name.as_str()).collect();
        assert_eq!(names, ["home (3)", "home", "home (2)", "?", "home (2) (2)"]);
    }
}
