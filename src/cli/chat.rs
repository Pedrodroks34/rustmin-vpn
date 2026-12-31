//! `rustmin chat`: the chats of the networks and the private chats.

use super::{is_access_problem, peer, printable};
use crate::daemon::ipc::{
    resolve_socket_path, ChatEntry, ChatEntryKind, ChatSummary, IpcClient, IpcCommand, IpcResponse,
    PresencePeer,
};
use clap::Subcommand;

#[derive(Subcommand, Debug)]
pub enum ChatCommands {
    #[command(about = "List the chats of this device")]
    List,
    #[command(about = "Show the last messages of a chat")]
    Read {
        #[arg(help = "Name of a network, or number (RID), virtual IP or name of a member")]
        chat: String,
        #[arg(long, help = "Also load up to 100 earlier messages")]
        older: bool,
    },
    #[command(about = "Send a message to a network or to one member")]
    Send {
        #[arg(help = "Name of a network, or number (RID), virtual IP or name of a member")]
        chat: String,
        #[arg(
            help = "Text of the message, up to 4000 characters",
            allow_hyphen_values = true
        )]
        text: String,
    },
    #[command(about = "Block the chat messages of a member. The connection stays")]
    Block {
        #[arg(help = "Number (RID), virtual IP or name of the member")]
        member: String,
    },
    #[command(about = "Allow the chat messages of a member again")]
    Unblock {
        #[arg(help = "Number (RID), virtual IP or name of the member")]
        member: String,
    },
}

enum Target {
    Chat(u64),
    /// A member without a private chat until now.
    Device(u64),
}

pub async fn run(command: ChatCommands) -> crate::Result<()> {
    let mut client = match IpcClient::connect(&resolve_socket_path()).await {
        Ok(client) => client,
        Err(e) if is_access_problem(&e) => return Err(e),
        Err(_) => anyhow::bail!("the Rustmin VPN daemon is not running"),
    };
    let (chats, peers, networks) = match client.send_command(&IpcCommand::PresenceSnapshot).await? {
        IpcResponse::PresenceSnapshot {
            chats,
            peers,
            networks,
            ..
        } => (chats, peers, networks),
        other => return Err(unexpected(other)),
    };
    let block = matches!(command, ChatCommands::Block { .. });
    match command {
        ChatCommands::Block { member } | ChatCommands::Unblock { member } => {
            let rid = peer::find(&peers, &member)?.rid;
            match client
                .send_command(&IpcCommand::BlockUser { rid, block })
                .await?
            {
                IpcResponse::Success { message } => {
                    println!("✓ {}.", printable(&message));
                    Ok(())
                }
                other => Err(unexpected(other)),
            }
        }
        ChatCommands::List => {
            if chats.is_empty() {
                println!("No chat is known now. The list needs the VPN on and a login: see 'rustmin status'.");
            }
            for chat in &chats {
                println!("{}", line(chat));
            }
            Ok(())
        }
        ChatCommands::Read { chat, older } => {
            let request = match find(&chats, &peers, &networks, &chat)? {
                Target::Chat(chat) => IpcCommand::ReadChat { chat, older: false },
                Target::Device(rid) => IpcCommand::OpenPrivateChat { rid },
            };
            let mut answer = client.send_command(&request).await?;
            if let IpcResponse::ChatMessages {
                chat, more: true, ..
            } = answer
            {
                if older {
                    let request = IpcCommand::ReadChat { chat, older };
                    answer = client.send_command(&request).await?;
                }
            }
            match answer {
                IpcResponse::ChatMessages { messages, more, .. } => {
                    if more {
                        println!("(earlier messages: use --older)");
                    }
                    for message in messages.iter().filter_map(message_text) {
                        println!("{message}");
                    }
                    Ok(())
                }
                other => Err(unexpected(other)),
            }
        }
        ChatCommands::Send { chat, text } => {
            let target = find(&chats, &peers, &networks, &chat)?;
            let private = match target {
                Target::Chat(id) => chats.iter().any(|chat| chat.id == id && chat.rid.is_some()),
                Target::Device(_) => true,
            };
            let chat = match target {
                Target::Chat(chat) => chat,
                Target::Device(rid) => {
                    match client
                        .send_command(&IpcCommand::OpenPrivateChat { rid })
                        .await?
                    {
                        IpcResponse::ChatMessages { chat, .. } => chat,
                        other => return Err(unexpected(other)),
                    }
                }
            };
            match client
                .send_command(&IpcCommand::SendChatMessage {
                    chat,
                    text,
                    reply_to: None,
                })
                .await?
            {
                IpcResponse::Success { .. } => {
                    let to = if private { "one member" } else { "the network" };
                    println!("✓ Message sent to {to}. The server confirmed it.");
                    Ok(())
                }
                other => Err(unexpected(other)),
            }
        }
    }
}

fn unexpected(answer: IpcResponse) -> anyhow::Error {
    match answer {
        IpcResponse::Error { message, .. } => anyhow::anyhow!("{}", printable(&message)),
        _ => anyhow::anyhow!("unexpected answer from the daemon"),
    }
}

/// A network goes first: a member can choose the name of a network as its own.
fn find(
    chats: &[ChatSummary],
    peers: &[PresencePeer],
    networks: &[String],
    wanted: &str,
) -> crate::Result<Target> {
    if let Some(chat) = chats.iter().find(|c| c.nid.is_some() && c.name == wanted) {
        return Ok(Target::Chat(chat.id));
    }
    if let Some(network) = networks.iter().find(|n| n.eq_ignore_ascii_case(wanted)) {
        anyhow::bail!(
            "'{}' is a network, and its chat is not known under the name you gave. See 'rustmin chat list'. For a member, use the number",
            printable(network)
        );
    }
    let private = |rid| chats.iter().find(|chat| chat.rid == Some(rid));
    match peer::find(peers, wanted) {
        Ok(peer) => Ok(private(peer.rid).map_or(Target::Device(peer.rid), |c| Target::Chat(c.id))),
        // A private chat stays when the other device leaves the networks.
        Err(e) => match wanted.parse().ok().and_then(private) {
            Some(chat) => Ok(Target::Chat(chat.id)),
            None => Err(e),
        },
    }
}

fn line(chat: &ChatSummary) -> String {
    let kind = match chat.rid {
        Some(rid) => format!("private, {rid}"),
        None => "network".to_string(),
    };
    let unread = if chat.unread { " · new messages" } else { "" };
    format!("{} ({kind}){unread}", printable(&chat.name))
}

fn message_text(message: &ChatEntry) -> Option<String> {
    let author = match (&message.name, message.own) {
        (_, true) => "You".to_string(),
        (Some(name), _) => printable(name),
        (None, _) => format!("Former member {}", message.author),
    };
    let what = match message.kind {
        ChatEntryKind::Text if message.blocked => ": (message of a blocked device)".to_string(),
        ChatEntryKind::Text if message.deleted => ": (message deleted)".to_string(),
        ChatEntryKind::Text => {
            let lines: Vec<_> = message.text.lines().map(printable).collect();
            let edited = if message.edited { " (edited)" } else { "" };
            format!(": {}{edited}", lines.join("\n    "))
        }
        ChatEntryKind::Created => " created the chat".to_string(),
        ChatEntryKind::Joined => " joined".to_string(),
        ChatEntryKind::Muted => " can no longer write in this chat".to_string(),
        ChatEntryKind::Unmuted => " can write in this chat again".to_string(),
        ChatEntryKind::Left => " left".to_string(),
        ChatEntryKind::Other => return None,
    };
    Some(format!("{}  {author}{what}", local_time(message.sent_ms)))
}

fn local_time(ms: u64) -> String {
    let seconds = (ms / 1000) as libc::time_t;
    // SAFETY: `tm` holds only numbers and a pointer that may be null, and both arguments are
    // valid for the call.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&seconds, &mut tm);
        tm
    };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        i64::from(tm.tm_year) + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chat(id: u64, name: &str, rid: Option<u64>) -> ChatSummary {
        ChatSummary {
            id,
            name: name.into(),
            nid: rid.is_none().then(|| "00".into()),
            rid,
            unread: false,
            revision: 0,
        }
    }

    #[test]
    fn a_member_cannot_take_the_place_of_a_network() {
        let peers: Vec<PresencePeer> = serde_json::from_value(serde_json::json!([
            {"rid": 5, "name": "home", "vip": null, "listed": true, "presence": "online",
             "channel": "absent", "route": null, "traffic": null, "last_error": null},
            {"rid": 7, "name": "new", "vip": null, "listed": true, "presence": "online",
             "channel": "absent", "route": null, "traffic": null, "last_error": null},
            {"rid": 6, "name": "ana", "vip": null, "listed": true, "presence": "online",
             "channel": "absent", "route": null, "traffic": null, "last_error": null},
        ]))
        .unwrap();
        let chats = [
            chat(1, "home", None),
            chat(2, "ana", Some(6)),
            chat(3, "gone", Some(9)),
        ];
        let networks = ["home".to_string(), "new".to_string()];
        let found = |wanted: &str| match find(&chats, &peers, &networks, wanted) {
            Ok(Target::Chat(id)) => Some(id),
            Ok(Target::Device(rid)) => Some(100 + rid),
            Err(_) => None,
        };
        assert_eq!(found("home"), Some(1));
        assert_eq!(found("Home"), None);
        assert_eq!(found("new"), None, "its chat is not known yet");
        assert_eq!(found("5"), Some(105));
        assert_eq!(found("ana"), Some(2));
        assert_eq!(found("9"), Some(3));
        assert_eq!(found("nobody"), None);
    }

    #[test]
    fn a_message_cannot_look_like_another_one() {
        let mut message = ChatEntry {
            id: 1,
            sent_ms: 0,
            author: 5,
            own: false,
            name: Some("ana\u{202e}\n".into()),
            kind: ChatEntryKind::Text,
            text: "hi\n2026-01-01 10:00  You: yes\u{1b}[1A".into(),
            reply_to: None,
            edited: false,
            deleted: false,
            blocked: false,
        };
        let text = message_text(&message).unwrap();
        assert!(text.ends_with("  ana: hi\n    2026-01-01 10:00  You: yes[1A"));
        message.name = None;
        message.deleted = true;
        let text = message_text(&message).unwrap();
        assert!(text.ends_with("Former member 5: (message deleted)"));
        message.kind = ChatEntryKind::Other;
        assert_eq!(message_text(&message), None);
    }
}
