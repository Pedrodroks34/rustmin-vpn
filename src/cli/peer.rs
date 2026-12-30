//! `rustmin peer`: the connections with the members of the networks.

use super::{is_access_problem, printable};
use crate::daemon::ipc::{
    resolve_socket_path, Channel, ControlPhase, IpcClient, IpcCommand, IpcResponse, Presence,
    PresencePeer, TransportMeasurement, TransportMode, VpnState,
};
use crate::orchestration::policy::Transport;
use clap::Subcommand;

#[derive(Subcommand, Debug)]
pub enum PeerCommands {
    #[command(about = "List the peers of your networks, with state, transport and latency")]
    List,
    #[command(about = "Show one peer: connection, transport mode and measurements")]
    Show {
        #[arg(help = "Number (RID), virtual IP or name")]
        peer: String,
    },
    #[command(about = "Show or choose the transport of a peer")]
    Transport {
        #[arg(help = "Number (RID), virtual IP or name")]
        peer: String,
        #[arg(help = "auto, tcp, enet or relay. Without a value, only show it")]
        mode: Option<TransportMode>,
    },
    #[command(about = "Connect to a peer now")]
    Connect {
        #[arg(help = "Number (RID), virtual IP or name")]
        peer: String,
    },
    #[command(about = "Close the connection to a peer until you ask for it again")]
    Disconnect {
        #[arg(help = "Number (RID), virtual IP or name")]
        peer: String,
    },
}

pub async fn run(command: PeerCommands) -> crate::Result<()> {
    let mut client = match IpcClient::connect(&resolve_socket_path()).await {
        Ok(client) => client,
        Err(e) if is_access_problem(&e) => return Err(e),
        Err(_) => anyhow::bail!("the Rustmin VPN daemon is not running"),
    };
    let (peers, vpn) = snapshot(&mut client).await?;
    let (rid, request, done) = match command {
        PeerCommands::List => {
            if peers.is_empty() {
                println!("No known peer ({}).", control_text(&vpn));
            }
            for peer in &peers {
                println!("{}", line(peer));
            }
            return Ok(());
        }
        PeerCommands::Show { peer } | PeerCommands::Transport { peer, mode: None } => {
            print!("{}", details(find(&peers, &peer)?));
            return Ok(());
        }
        PeerCommands::Transport {
            peer,
            mode: Some(mode),
        } => {
            let peer = find(&peers, &peer)?;
            for warning in warnings(peer, mode) {
                println!("! {warning}");
            }
            let rid = peer.rid;
            (
                rid,
                IpcCommand::SetPeerTransport { rid, mode },
                transport_text(peer, mode),
            )
        }
        PeerCommands::Connect { peer } => {
            let rid = find(&peers, &peer)?.rid;
            (
                rid,
                IpcCommand::ConnectPeerViaBroker { rid },
                format!("Request to connect to peer {rid} accepted."),
            )
        }
        PeerCommands::Disconnect { peer } => {
            let rid = find(&peers, &peer)?.rid;
            (
                rid,
                IpcCommand::ClosePeerLink { rid },
                format!("Connection to peer {rid} closed. It stays closed until you connect again or turn the VPN off and on."),
            )
        }
    };
    match client.send_command(&request).await? {
        IpcResponse::Success { .. } => {
            println!("✓ {done}");
            // Only an addition: the daemon has already done what was asked.
            if let Ok((peers, _)) = snapshot(&mut client).await {
                if let Some(peer) = peers.iter().find(|peer| peer.rid == rid) {
                    println!("{}", line(peer));
                }
            }
            Ok(())
        }
        IpcResponse::Error { message, .. } => anyhow::bail!("{}", printable(&message)),
        _ => anyhow::bail!("unexpected answer from the daemon"),
    }
}

pub(super) async fn snapshot(
    client: &mut IpcClient,
) -> crate::Result<(Vec<PresencePeer>, VpnState)> {
    match client.send_command(&IpcCommand::PresenceSnapshot).await? {
        IpcResponse::PresenceSnapshot { peers, vpn, .. } => Ok((peers, vpn)),
        IpcResponse::Error { message, .. } => anyhow::bail!("{}", printable(&message)),
        _ => anyhow::bail!("unexpected answer from the daemon"),
    }
}

pub(super) fn control_text(vpn: &VpnState) -> String {
    let phase = match vpn.control {
        ControlPhase::Off => "no session with the server",
        ControlPhase::Connecting => "logging in to the server",
        ControlPhase::Online => "logged in to the server",
        ControlPhase::Waiting => "no answer from the server; the daemon tries again",
        ControlPhase::Replaced => "another device uses this identity",
    };
    match &vpn.error {
        Some(error) => format!("{phase}: {}", printable(error)),
        None => phase.to_string(),
    }
}

/// A name chosen by another person must not select a peer when it is not unique.
pub(super) fn find<'a>(peers: &'a [PresencePeer], wanted: &str) -> crate::Result<&'a PresencePeer> {
    let rid = wanted.parse::<u64>().ok();
    if let Some(peer) = peers
        .iter()
        .find(|p| Some(p.rid) == rid || p.vip.as_deref() == Some(wanted))
    {
        return Ok(peer);
    }
    let mut named = peers.iter().filter(|p| {
        p.name
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(wanted))
    });
    match (named.next(), named.next()) {
        (Some(peer), None) => Ok(peer),
        (Some(_), Some(_)) => {
            anyhow::bail!("more than one peer has this name: use the number or the IP")
        }
        _ => anyhow::bail!("peer not found: see `rustmin peer list`"),
    }
}

fn state_text(peer: &PresencePeer) -> &'static str {
    match peer.channel {
        Channel::Authenticated => "connected",
        Channel::Negotiating => "connecting",
        Channel::Reconnecting => "reconnecting",
        _ if peer.policy.paused => "closed by you",
        _ if peer.policy.dialing => "connecting",
        _ if peer.presence == Presence::Offline => "offline",
        Channel::Failed => "failed",
        Channel::Absent => "not connected",
    }
}

fn route_text(route: &str) -> &str {
    match route {
        "TCP" => "direct TCP",
        "ENET" => "ENET (direct UDP)",
        "relay" => "relay",
        other => other,
    }
}

fn millis(micros: Option<u64>) -> String {
    match micros {
        Some(micros) => format!("{:.1} ms", micros as f64 / 1000.0),
        None => "not measured".to_string(),
    }
}

fn line(peer: &PresencePeer) -> String {
    let mut text = format!(
        "{:<12} {:<16} {:<24} {}",
        peer.rid,
        peer.vip.as_deref().unwrap_or("-"),
        printable(peer.name.as_deref().unwrap_or("-")),
        state_text(peer)
    );
    if let Some(route) = &peer.route {
        text += &format!(" · {} · {}", route_text(route), millis(peer.rtt_us));
    }
    if peer.policy.mode != TransportMode::Automatic {
        text += &format!(" · mode {}", peer.policy.mode.name());
    }
    text
}

fn details(peer: &PresencePeer) -> String {
    let mut lines = vec![
        format!("Peer:            {}", peer.rid),
        format!(
            "Name:            {}",
            printable(peer.name.as_deref().unwrap_or("-"))
        ),
        format!("Virtual IP:      {}", peer.vip.as_deref().unwrap_or("-")),
        format!("State:           {}", state_text(peer)),
        format!(
            "Transport:       {}",
            peer.route.as_deref().map_or("none", route_text)
        ),
        format!("Mode:            {}", peer.policy.mode.name()),
        format!("Latency now:     {}", millis(peer.rtt_us)),
    ];
    if let Some(connected) = peer.connected_ms {
        lines.push(format!("Connected for:   {} s", connected / 1000));
    }
    if peer.policy.failures > 0 {
        lines.push(format!(
            "Failures:        {} in a row",
            peer.policy.failures
        ));
    }
    if let Some(retry) = peer.policy.retry_in_ms {
        lines.push(format!("Next attempt:    in {} s", retry.div_ceil(1000)));
    }
    if let Some(error) = &peer.last_error {
        lines.push(format!("Last error:      {}", printable(error)));
    }
    lines.push("Measured on this computer:".to_string());
    for (transport, label) in [("TCP", "direct TCP"), ("ENET", "ENET"), ("relay", "relay")] {
        let measured =
            measurement(peer, transport).map_or("not measured".to_string(), measured_text);
        lines.push(format!("  {label:<11} {measured}"));
    }
    lines.join("\n") + "\n"
}

fn measurement<'a>(peer: &'a PresencePeer, transport: &str) -> Option<&'a TransportMeasurement> {
    let mut known = peer.policy.measurements.iter();
    known.find(|m| m.transport == transport)
}

fn measured_text(m: &TransportMeasurement) -> String {
    let mut text = match m.rtt_us {
        Some(_) => format!(
            "{} (variation {}, {} samples, {} s ago)",
            millis(m.rtt_us),
            millis(m.spread_us),
            m.samples,
            m.age_ms.unwrap_or(0) / 1000
        ),
        None => "not measured".to_string(),
    };
    if m.early_losses > 0 {
        text += &format!("; lost soon after connecting {}x", m.early_losses);
    }
    text
}

fn transport_text(peer: &PresencePeer, mode: TransportMode) -> String {
    let text = format!("Transport mode of peer {}: {}.", peer.rid, mode.name());
    let current = peer.route.as_deref().and_then(Transport::from_route);
    match current {
        Some(current) if !mode.allows(current) => {
            text + " The current connection stays until the new one is ready."
        }
        _ => text,
    }
}

/// What the user should know before the change. Nothing here is a guess.
fn warnings(peer: &PresencePeer, mode: TransportMode) -> Vec<String> {
    let current = peer.route.as_deref();
    let wanted = match mode {
        TransportMode::Automatic => return Vec::new(),
        TransportMode::Tcp => "TCP",
        TransportMode::Enet => "ENET",
        TransportMode::Relay => "relay",
    };
    let mut warnings = Vec::new();
    let measured = measurement(peer, wanted);
    if let Some(current) = current.filter(|current| *current != wanted) {
        warnings.push(format!(
            "connection now: {} ({}); requested: {} ({})",
            route_text(current),
            millis(peer.rtt_us),
            route_text(wanted),
            millis(measured.and_then(|m| m.rtt_us))
        ));
        warnings.push("the change can interrupt the traffic for some seconds".to_string());
    }
    if let Some(lost) = measured.filter(|m| m.early_losses > 0) {
        warnings.push(format!(
            "this transport was lost soon after connecting, {} time(s) in a row",
            lost.early_losses
        ));
    }
    if mode == TransportMode::Relay {
        warnings
            .push("the traffic goes through a relay server of the official service".to_string());
    } else {
        warnings.push("in this mode there is no other path if this transport fails".to_string());
    }
    warnings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(rid: u64, name: &str) -> PresencePeer {
        serde_json::from_value(serde_json::json!({
            "rid": rid, "name": name, "vip": format!("26.0.0.{rid}"), "listed": true,
            "presence": "online", "channel": "authenticated", "route": "ENET",
            "traffic": null, "last_error": null, "rtt_us": 31_000,
        }))
        .unwrap()
    }

    #[test]
    fn a_name_that_is_not_unique_selects_nobody() {
        let peers = [peer(1, "home"), peer(2, "Home"), peer(3, "office")];
        assert_eq!(find(&peers, "2").unwrap().rid, 2);
        assert_eq!(find(&peers, "26.0.0.3").unwrap().rid, 3);
        assert_eq!(find(&peers, "office").unwrap().rid, 3);
        assert!(find(&peers, "home").is_err());
        assert!(find(&peers, "9").is_err());
    }

    #[test]
    fn a_change_of_the_transport_says_that_the_old_connection_stays() {
        let connected = peer(1, "home");
        assert!(transport_text(&connected, TransportMode::Tcp).contains("stays until"));
        assert!(!transport_text(&connected, TransportMode::Enet).contains("stays until"));
        assert!(!transport_text(&connected, TransportMode::Automatic).contains("stays until"));
    }

    #[test]
    fn missing_measurements_are_named_as_missing() {
        let text = details(&peer(1, "home"));
        assert!(text.contains("Latency now:     31.0 ms"));
        assert_eq!(text.matches("not measured").count(), 3);
        let warnings = warnings(&peer(1, "home"), TransportMode::Tcp).join("\n");
        assert!(warnings.contains("requested: direct TCP (not measured)"));
        assert!(warnings.contains("interrupt"));
        assert!(super::warnings(&peer(1, "home"), TransportMode::Automatic).is_empty());
    }

    #[test]
    fn a_name_cannot_inject_terminal_sequences() {
        let text = line(&peer(1, "x\u{1b}[2Jy\u{202e}"));
        assert!(!text.contains('\u{1b}') && !text.contains('\u{202e}'));
    }
}
