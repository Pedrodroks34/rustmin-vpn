//! `rustmin firewall`: what the members of the networks may reach on this computer.

use super::is_access_problem;
use crate::daemon::ipc::{resolve_socket_path, FirewallState, IpcClient, IpcCommand, IpcResponse};
use crate::firewall::{FirewallMode, FirewallRules, PortProtocol, PortRule, SystemFirewall};
use clap::Subcommand;
use std::io::{BufRead, IsTerminal, Write};

#[derive(Subcommand, Debug)]
pub enum FirewallCommands {
    #[command(about = "Show what the members of your networks may reach on this computer")]
    Show,
    #[command(
        about = "Recommended. Members get answers and may ping, and cannot open a connection to this computer"
    )]
    Protected,
    #[command(about = "Protected, with these ports open for the members. For games and servers")]
    Ports {
        #[arg(
            required = true,
            value_name = "PORT[-PORT]/tcp|udp",
            value_parser = port_rule,
            help = "For example 25565/tcp or 27015-27030/udp. The list replaces the earlier one"
        )]
        ports: Vec<PortRule>,
    },
    #[command(about = "Filter nothing. Members reach every service that this computer offers")]
    Unrestricted {
        #[arg(long, help = "Do not ask")]
        yes: bool,
    },
}

fn port_rule(text: &str) -> Result<PortRule, String> {
    let problem = || "write it like 25565/tcp or 27015-27030/udp".to_string();
    let (ports, protocol) = text.split_once('/').ok_or_else(problem)?;
    let protocol = match protocol {
        "tcp" => PortProtocol::Tcp,
        "udp" => PortProtocol::Udp,
        _ => return Err(problem()),
    };
    let (first, last) = ports.split_once('-').unwrap_or((ports, ports));
    let number = |text: &str| text.parse::<u16>().map_err(|_| problem());
    let (first, last) = (number(first)?, number(last)?);
    if first == 0 || first > last {
        return Err(problem());
    }
    Ok(PortRule {
        protocol,
        first,
        last,
    })
}

pub async fn run(command: FirewallCommands) -> crate::Result<()> {
    let mut client = match IpcClient::connect(&resolve_socket_path()).await {
        Ok(client) => client,
        Err(e) if is_access_problem(&e) => return Err(e),
        Err(_) => anyhow::bail!("the Rustmin VPN daemon is not running"),
    };
    let current = match client.send_command(&IpcCommand::PresenceSnapshot).await? {
        IpcResponse::PresenceSnapshot {
            firewall: Some(firewall),
            ..
        } => firewall,
        _ => anyhow::bail!("the daemon is older than this program and has no firewall"),
    };
    let rules = match command {
        FirewallCommands::Show => {
            print!("{}", details(&current));
            return Ok(());
        }
        // The ports stay in the list for the next time.
        FirewallCommands::Protected => FirewallRules {
            mode: FirewallMode::Protected,
            ports: current.ports,
        },
        FirewallCommands::Ports { ports } => FirewallRules {
            mode: FirewallMode::Custom,
            ports,
        },
        FirewallCommands::Unrestricted { yes } => {
            if !yes && !confirmed()? {
                anyhow::bail!("nothing changed");
            }
            FirewallRules {
                mode: FirewallMode::Unrestricted,
                ports: current.ports,
            }
        }
    };
    let chosen = FirewallState {
        mode: rules.mode,
        ports: rules.ports.clone(),
        decided: true,
        system: current.system,
        system_allows: current.system_allows,
    };
    match client
        .send_command(&IpcCommand::SetFirewall { rules })
        .await?
    {
        IpcResponse::Success { .. } => {
            print!("{}", details(&chosen));
            Ok(())
        }
        IpcResponse::Error { message, .. } => anyhow::bail!(message),
        _ => anyhow::bail!("unexpected answer of the daemon"),
    }
}

fn confirmed() -> crate::Result<bool> {
    let input = std::io::stdin();
    if !input.is_terminal() {
        anyhow::bail!("this opens the computer to every member: add --yes to confirm");
    }
    eprint!("Every member of your networks will reach every service of this computer. Type yes: ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    input.lock().read_line(&mut answer)?;
    Ok(answer.trim() == "yes")
}

pub(super) fn details(state: &FirewallState) -> String {
    let mode = match (state.mode, state.decided) {
        (FirewallMode::Protected, _) => "protected: members cannot open connections here",
        (FirewallMode::Custom, _) => "protected, with open ports",
        (FirewallMode::Unrestricted, true) => "unrestricted: this program filters nothing",
        (FirewallMode::Unrestricted, false) => {
            "not chosen yet: this program filters nothing. 'rustmin firewall protected' is recommended"
        }
    };
    let mut text = format!("Firewall:        {mode}\n");
    if state.mode == FirewallMode::Custom {
        let ports: Vec<String> = state.ports.iter().map(PortRule::to_string).collect();
        text += &format!("Open ports:      {}\n", ports.join(" "));
    }
    // Before the choice nothing is filtered here, so nobody should open the other firewall.
    let lets_in = state.decided && state.mode != FirewallMode::Protected;
    let system = state.system.filter(|_| lets_in).map(system_command);
    text += &match (system, state.system_allows) {
        (None, _) | (_, Some(true)) => String::new(),
        (Some((name, command)), Some(false)) => format!(
            "Warning:         {name} is active and has no rule for the VPN. Members cannot reach what you opened here, unless another rule of {name} allows it. Run once:\n  {command}\n"
        ),
        (Some((name, command)), None) => format!(
            "{name} is active and decides too. To leave the decision for this interface to Rustmin VPN, run once:\n  {command}\n"
        ),
    };
    text
}

/// The interface keeps the rules of this program when the firewall of the system lets it pass.
fn system_command(system: SystemFirewall) -> (&'static str, &'static str) {
    match system {
        SystemFirewall::Ufw => ("UFW", "sudo ufw allow in on rustmin0"),
        SystemFirewall::Firewalld => (
            "firewalld",
            "sudo firewall-cmd --permanent --zone=trusted --change-interface=rustmin0 && sudo firewall-cmd --zone=trusted --change-interface=rustmin0",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_written_as_they_are_read() {
        for text in ["1/tcp", "25565/tcp", "27015-27030/udp", "1-65535/udp"] {
            assert_eq!(port_rule(text).unwrap().to_string(), text);
        }
        for text in [
            "",
            "25565",
            "/tcp",
            "0/tcp",
            "65536/udp",
            "9-1/tcp",
            "1-/tcp",
            "-5/tcp",
            "5/TCP",
            "5/icmp",
            "a/tcp",
            "1-2-3/tcp",
        ] {
            assert!(port_rule(text).is_err(), "{text}");
        }
    }

    #[test]
    fn the_firewall_of_the_system_is_named_when_it_matters() {
        let state = |mode, decided| FirewallState {
            mode,
            ports: vec![port_rule("25565/tcp").unwrap()],
            decided,
            system: Some(SystemFirewall::Ufw),
            system_allows: None,
        };
        let shown = details(&state(FirewallMode::Protected, true));
        assert!(!shown.contains("ufw") && !shown.contains("25565"));
        let shown = details(&state(FirewallMode::Custom, true));
        assert!(shown.contains("sudo ufw allow in on rustmin0") && shown.contains("25565/tcp"));
        assert!(!shown.contains("Warning"), "the rules of UFW are not known");
        let shown = details(&state(FirewallMode::Unrestricted, false));
        assert!(shown.contains("recommended") && !shown.contains("ufw"));

        let known = |allows| {
            details(&FirewallState {
                system_allows: Some(allows),
                ..state(FirewallMode::Custom, true)
            })
        };
        assert!(known(false).contains("Warning:         UFW is active and has no rule"));
        assert!(known(false).contains("sudo ufw allow in on rustmin0"));
        assert!(!known(true).to_lowercase().contains("ufw"));
    }
}
