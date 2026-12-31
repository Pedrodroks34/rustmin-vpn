//! `rustmin network`: the public networks, and the administration of the own ones. The server
//! decides who may do it.

use super::{is_access_problem, password_input, peer, printable};
use crate::daemon::ipc::{
    resolve_socket_path, IpcClient, IpcCommand, IpcResponse, MemberRole, Membership, PresencePeer,
};
use clap::Subcommand;

const MEMBER: &str = "Number (RID), virtual IP or name of the member";

#[derive(Subcommand, Debug)]
pub enum NetworkCommands {
    #[command(about = "Search the public gaming networks of the official service")]
    Search {
        #[arg(default_value = "", help = "Part of the name")]
        text: String,
    },
    #[command(about = "Show the settings of a network and its administrators and applicants")]
    Show { network: String },
    #[command(about = "Let a device that asked to join into the network")]
    Approve {
        network: String,
        #[arg(help = MEMBER)]
        member: String,
    },
    #[command(about = "Remove a member, or refuse a device that asked to join")]
    Remove {
        network: String,
        #[arg(help = MEMBER)]
        member: String,
    },
    #[command(about = "Make a member an administrator")]
    Promote {
        network: String,
        #[arg(help = MEMBER)]
        member: String,
    },
    #[command(about = "Make an administrator a normal member")]
    Demote {
        network: String,
        #[arg(help = MEMBER)]
        member: String,
    },
    #[command(about = "Stop the messages of a member in the chat of the network")]
    Mute {
        network: String,
        #[arg(help = MEMBER)]
        member: String,
    },
    #[command(about = "Allow the messages of a member again")]
    Unmute {
        network: String,
        #[arg(help = MEMBER)]
        member: String,
    },
    #[command(about = "Change the settings of a network")]
    Set {
        network: String,
        #[arg(
            long,
            value_name = "true|false",
            help = "Accept requests to join without the password"
        )]
        requests: Option<bool>,
        #[arg(long, value_name = "true|false", help = "Accept no new member")]
        closed: Option<bool>,
        #[arg(long, help = "Change the password. The terminal asks for the new one")]
        new_password: bool,
        #[arg(
            long,
            requires = "new_password",
            help = "Read the new password from the standard input"
        )]
        password_stdin: bool,
    },
    #[command(about = "Turn a network on for this device")]
    On { network: String },
    #[command(about = "Turn a network off for this device, which stays a member")]
    Off { network: String },
}

pub async fn run(command: NetworkCommands) -> crate::Result<()> {
    let mut client = match IpcClient::connect(&resolve_socket_path()).await {
        Ok(client) => client,
        Err(e) if is_access_problem(&e) => return Err(e),
        Err(_) => anyhow::bail!("the Rustmin VPN daemon is not running"),
    };
    if let NetworkCommands::Search { text } = command {
        let query = IpcCommand::SearchNetworks {
            query: text,
            cursor: 0,
        };
        return match client.send_command(&query).await? {
            IpcResponse::NetworkSearchResults { networks, .. } => {
                for network in &networks {
                    println!("{:>6}  {}", network.member_count, printable(&network.name));
                }
                println!(
                    "{} public networks. To join one: rustmin join --public --network NAME",
                    networks.len()
                );
                Ok(())
            }
            other => Err(refused(other)),
        };
    }
    let (memberships, peers) = match client.send_command(&IpcCommand::PresenceSnapshot).await? {
        IpcResponse::PresenceSnapshot {
            memberships, peers, ..
        } => (memberships, peers),
        other => return Err(refused(other)),
    };
    let request = match command {
        NetworkCommands::Search { .. } => return Ok(()),
        NetworkCommands::Show { network } => {
            print!("{}", details(find(&memberships, &network)?, &peers));
            return Ok(());
        }
        NetworkCommands::Approve { network, member } => {
            let (nid, target_rid) = member_of(&memberships, &peers, &network, &member)?;
            IpcCommand::ManageNetworkApprove { nid, target_rid }
        }
        NetworkCommands::Remove { network, member } => {
            let (nid, target_rid) = member_of(&memberships, &peers, &network, &member)?;
            IpcCommand::ManageNetworkKick { nid, target_rid }
        }
        NetworkCommands::Promote { network, member } => {
            let (nid, target_rid) = member_of(&memberships, &peers, &network, &member)?;
            IpcCommand::ManageNetworkPromote { nid, target_rid }
        }
        NetworkCommands::Demote { network, member } => {
            let (nid, target_rid) = member_of(&memberships, &peers, &network, &member)?;
            IpcCommand::ManageNetworkDemote { nid, target_rid }
        }
        NetworkCommands::Mute { network, member } => {
            let (nid, target_rid) = member_of(&memberships, &peers, &network, &member)?;
            IpcCommand::ManageNetworkMute {
                nid,
                target_rid,
                mute: true,
            }
        }
        NetworkCommands::Unmute { network, member } => {
            let (nid, target_rid) = member_of(&memberships, &peers, &network, &member)?;
            IpcCommand::ManageNetworkMute {
                nid,
                target_rid,
                mute: false,
            }
        }
        NetworkCommands::Set {
            network,
            requests,
            closed,
            new_password,
            password_stdin,
        } => {
            let known = find(&memberships, &network)?;
            anyhow::ensure!(
                requests.is_some() || closed.is_some() || new_password,
                "nothing to change: use --requests, --closed or --new-password"
            );
            IpcCommand::UpdateNetwork {
                nid: number(known)?,
                ask_to_join: requests.unwrap_or(known.ask_to_join),
                closed: closed.unwrap_or(known.closed),
                password: new_password
                    .then(|| password_input::read(password_stdin))
                    .transpose()?,
            }
        }
        NetworkCommands::On { network } => IpcCommand::SwitchNetwork {
            nid: number(find(&memberships, &network)?)?,
            enable: true,
        },
        NetworkCommands::Off { network } => IpcCommand::SwitchNetwork {
            nid: number(find(&memberships, &network)?)?,
            enable: false,
        },
    };
    match client.send_command(&request).await? {
        IpcResponse::Success { message }
        | IpcResponse::NetworkActionResult {
            success: true,
            message,
            ..
        } => {
            println!("✓ {}.", printable(&message));
            Ok(())
        }
        other => Err(refused(other)),
    }
}

fn refused(answer: IpcResponse) -> anyhow::Error {
    match answer {
        IpcResponse::Error { message, .. } | IpcResponse::NetworkActionResult { message, .. } => {
            anyhow::anyhow!("{}", printable(&message))
        }
        _ => anyhow::anyhow!("unexpected answer from the daemon"),
    }
}

fn find<'a>(memberships: &'a [Membership], name: &str) -> crate::Result<&'a Membership> {
    memberships
        .iter()
        .find(|network| network.name == name)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "this device is not in that network. See 'rustmin list' and 'rustmin status'"
            )
        })
}

fn number(network: &Membership) -> crate::Result<u128> {
    Ok(u128::from_str_radix(&network.nid, 16)?)
}

/// Only a device of this network: a name that somebody has in another one is not meant.
fn member_of(
    memberships: &[Membership],
    peers: &[PresencePeer],
    network: &str,
    member: &str,
) -> crate::Result<(u128, u64)> {
    let network = find(memberships, network)?;
    // An applicant is not a peer yet.
    let listed: Vec<u64> = network
        .members
        .iter()
        .filter(|m| m.rid.to_string() == member || m.name.as_deref() == Some(member))
        .map(|m| m.rid)
        .collect();
    let here: Vec<PresencePeer> = peers
        .iter()
        .filter(|peer| network.peers.contains(&peer.rid))
        .cloned()
        .collect();
    let rid = match (listed.as_slice(), peer::find(&here, member)) {
        ([], found) => found?.rid,
        ([rid], Ok(peer)) if peer.rid == *rid => *rid,
        ([rid], Err(_)) if !here.iter().any(|p| p.name.as_deref() == Some(member)) => *rid,
        _ => anyhow::bail!("more than one device has this name: use the number"),
    };
    Ok((number(network)?, rid))
}

fn details(network: &Membership, peers: &[PresencePeer]) -> String {
    let yes = |value: bool| if value { "yes" } else { "no" };
    let role = match network.role {
        MemberRole::Admin => "administrator",
        MemberRole::Member => "member",
        MemberRole::Pending => "waits for the approval of an administrator",
        MemberRole::Unknown => "not known",
    };
    let mut lines = vec![
        format!("Network:             {}", printable(&network.name)),
        format!("This device:         {role}"),
        format!("On for this device:  {}", yes(!network.off)),
        format!("Public network:      {}", yes(network.public)),
        format!("Requests to join:    {}", yes(network.ask_to_join)),
        format!("Closed to new ones:  {}", yes(network.closed)),
        format!("Members reachable:   {}", network.peers.len()),
    ];
    for member in &network.members {
        let known = peers.iter().find(|peer| peer.rid == member.rid);
        let name = member
            .name
            .as_deref()
            .or_else(|| known.and_then(|peer| peer.name.as_deref()));
        let mut state = vec![match member.role {
            MemberRole::Admin => "administrator",
            MemberRole::Pending => "asks to join",
            MemberRole::Member | MemberRole::Unknown => "member",
        }];
        if member.muted {
            state.push("muted in the chat");
        }
        if member.off {
            state.push("turned the network off");
        }
        lines.push(format!(
            "  {:>10}  {}: {}",
            member.rid,
            printable(name.unwrap_or("-")),
            state.join(", ")
        ));
    }
    lines.join("\n") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_member_is_found_only_in_its_network() {
        let memberships: Vec<Membership> = serde_json::from_value(serde_json::json!([
            {"name": "home", "nid": "0a", "id": 1, "peers": [5, 6], "role": "admin",
             "members": [{"rid": 7, "name": "new", "role": "pending"},
                         {"rid": 8, "name": "ana", "role": "pending"}]},
            {"name": "work", "nid": "0b", "id": 2, "peers": [9]},
        ]))
        .unwrap();
        let peers: Vec<PresencePeer> = [(5, "ana"), (6, "bob"), (9, "eve")]
            .iter()
            .map(|(rid, name)| {
                serde_json::from_value(serde_json::json!({
                    "rid": rid, "name": name, "vip": null, "listed": true, "presence": "online",
                    "channel": "absent", "route": null, "traffic": null, "last_error": null,
                }))
                .unwrap()
            })
            .collect();
        let found = |member: &str| member_of(&memberships, &peers, "home", member).ok();
        assert_eq!(found("bob"), Some((10, 6)));
        assert_eq!(found("new"), Some((10, 7)));
        assert_eq!(found("8"), Some((10, 8)));
        assert_eq!(found("5"), Some((10, 5)));
        assert_eq!(found("ana"), None, "a member and an applicant have it");
        assert_eq!(found("eve"), None, "a member of another network");
        assert!(member_of(&memberships, &peers, "Home", "bob").is_err());
        let text = details(&memberships[0], &peers);
        assert!(text.contains("new: asks to join"));
        // What an older service does not say is not guessed.
        assert!(details(&memberships[1], &peers).contains("not known"));
    }
}
