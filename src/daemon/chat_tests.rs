//! The chat from the server to the socket.

use super::*;
use crate::daemon::ipc::{ChatEntry, ChatEntryKind, ChatSummary};
use crate::protocol::chat::tests::{events, read_command, reply, text};
use crate::protocol::chat::{ChatCommand, ChatMessage, ChatReply};

/// The first byte of the network is the number of its chat.
const CHAT_A: u64 = 0xA7;
const PRIVATE: u64 = 900;

/// The chats of the local server. A network without messages has no chat here.
#[derive(Default)]
pub(in super::super) struct ChatServer {
    pub(super) messages: BTreeMap<u64, Vec<ChatMessage>>,
    refuse: Option<u32>,
    silent: bool,
    pub(super) commands: Vec<ChatCommand>,
}

impl ChatServer {
    pub(in super::super) fn list_network(&self, enc: &mut TlvEncoder, nid: &[u8; 16]) {
        let chat = u64::from(nid[0]);
        if let Some(newest) = self.messages.get(&chat).and_then(|m| m.last()) {
            enc.int64(TlvTag(0x0200_0381), chat).unwrap();
            enc.int64(TlvTag(0x0200_0383), newest.id).unwrap();
        }
    }

    fn change(&mut self, chat: u64, id: u64, with: impl FnOnce(&mut ChatMessage)) -> ChatMessage {
        let messages = self.messages.get_mut(&chat).unwrap();
        let message = messages.iter_mut().find(|m| m.id == id).unwrap();
        with(message);
        message.clone()
    }

    pub(in super::super) fn answer(&mut self, message: &[u8]) -> Vec<Vec<u8>> {
        let (request_id, context, command) = read_command(message);
        self.commands.push(command.clone());
        if self.silent {
            return Vec::new();
        }
        let mut answer = ChatReply {
            request_id,
            context,
            error: self.refuse.unwrap_or(0),
            command: None,
            chat: None,
            message_id: None,
            messages: Vec::new(),
        };
        if answer.error != 0 {
            return vec![reply(&answer)];
        }
        match command {
            ChatCommand::OpenPrivate { rid } => {
                let messages = vec![text(PRIVATE, 5 << 22, rid, "psst")];
                self.messages.insert(PRIVATE, messages.clone());
                answer.chat = Some(PRIVATE);
                answer.messages = messages;
                vec![reply(&answer)]
            }
            ChatCommand::Send {
                chat, text: sent, ..
            } => {
                let messages = self.messages.entry(chat).or_default();
                let id = messages.last().map_or(0, |m| m.id) + (1 << 22);
                let message = text(chat, id, OWN_RID, &sent);
                messages.push(message.clone());
                answer.message_id = Some(id);
                vec![events(&[message]), reply(&answer)]
            }
            ChatCommand::Older {
                chat,
                before,
                inclusive,
            } => {
                let mut found: Vec<_> = self.messages[&chat]
                    .iter()
                    .filter(|m| m.id < before || inclusive && m.id == before)
                    .cloned()
                    .collect();
                answer.messages = found.split_off(found.len().saturating_sub(100));
                vec![reply(&answer)]
            }
            ChatCommand::Edit {
                chat,
                message,
                text,
            } => vec![
                events(&[self.change(chat, message, |m| (m.text, m.edited) = (text, true))]),
                reply(&answer),
            ],
            ChatCommand::Delete { chat, message } => vec![
                events(&[self.change(chat, message, |m| {
                    (m.text, m.deleted) = (String::new(), true);
                })]),
                reply(&answer),
            ],
            ChatCommand::Mute { .. } | ChatCommand::Block { .. } | ChatCommand::Report { .. } => {
                vec![reply(&answer)]
            }
        }
    }
}

fn with_history(count: u64) -> Broker {
    let b = default_broker();
    b.with_state(|e| {
        let messages = (1..=count).map(|n| text(CHAT_A, n << 22, RID_PA, &format!("message {n}")));
        e.chat.messages.insert(CHAT_A, messages.collect());
    });
    b
}

async fn joined(b: &Broker) -> (Arc<DaemonContext>, ContextGuard) {
    let (ctx, guard) = daemon_no_broker(b).await;
    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    wait_member(&ctx, RID_PA, &[NID_A]).await;
    (ctx, guard)
}

async fn chats(ctx: &DaemonContext) -> Vec<ChatSummary> {
    match ctx.presence_snapshot().await {
        IpcResponse::PresenceSnapshot { chats, .. } => chats,
        other => panic!("{other:?}"),
    }
}

async fn read(ctx: &DaemonContext, chat: u64, older: bool) -> (Vec<ChatEntry>, bool) {
    match ctx.handle(IpcCommand::ReadChat { chat, older }).await {
        IpcResponse::ChatMessages { messages, more, .. } => (messages, more),
        other => panic!("{other:?}"),
    }
}

async fn send(ctx: &DaemonContext, chat: u64, text: &str) -> Option<u32> {
    let text = text.to_string();
    match ctx
        .handle(IpcCommand::SendChatMessage {
            chat,
            text,
            reply_to: None,
        })
        .await
    {
        IpcResponse::Success { .. } => None,
        IpcResponse::Error { code, .. } => Some(code),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_history_loads_in_parts_and_new_messages_join_it() {
    let b = with_history(150);
    let (ctx, _guard) = joined(&b).await;
    let listed = chats(&ctx).await;
    assert_eq!(listed.len(), 1);
    assert_eq!((listed[0].id, &*listed[0].name), (CHAT_A, NETWORK_A));
    assert!(!listed[0].unread, "messages from before are not new");

    let (messages, more) = read(&ctx, CHAT_A, false).await;
    assert_eq!((messages.len(), more), (100, true));
    assert_eq!(messages[99].text, "message 150");
    assert_eq!(messages[99].name.as_deref(), Some("peer-3700011"));
    assert_eq!(messages[99].kind, ChatEntryKind::Text);
    assert_eq!(messages[99].sent_ms, 1_640_995_200_000 + 150);
    let (messages, more) = read(&ctx, CHAT_A, true).await;
    assert_eq!((messages.len(), more), (150, true));
    let (messages, more) = read(&ctx, CHAT_A, true).await;
    assert_eq!((messages.len(), more), (150, false));
    let asked = b.with_state(|e| e.chat.commands.len());

    b.push_message(events(&[text(CHAT_A, 151 << 22, RID_PB, "live")]));
    wait_until("the new message", Duration::from_secs(5), async || {
        chats(&ctx).await[0].unread
    })
    .await;
    let (messages, _) = read(&ctx, CHAT_A, false).await;
    assert_eq!(messages.last().unwrap().text, "live");
    assert!(!chats(&ctx).await[0].unread);
    assert_eq!(
        b.with_state(|e| e.chat.commands.len()),
        asked,
        "what is here is not loaded again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_is_sent_once_and_a_refusal_is_told() {
    let b = with_history(1);
    let (ctx, _guard) = joined(&b).await;
    assert_eq!(send(&ctx, CHAT_A, "  hé\nyou  ").await, None);
    let (messages, _) = read(&ctx, CHAT_A, false).await;
    assert_eq!(messages.len(), 2, "with the history from before");
    let (messages, _) = read(&ctx, CHAT_A, false).await;
    let own: Vec<_> = messages.iter().filter(|m| m.own).collect();
    assert_eq!(own.len(), 1);
    assert_eq!(own[0].text, "hé\nyou");
    assert!(!chats(&ctx).await[0].unread);

    let sent = b.with_state(|e| e.chat.commands.len());
    assert_eq!(send(&ctx, CHAT_A, " \n ").await, Some(400));
    assert_eq!(send(&ctx, CHAT_A, &"é".repeat(4001)).await, Some(400));
    assert_eq!(send(&ctx, CHAT_A + 1, "hi").await, Some(404));
    assert_eq!(b.with_state(|e| e.chat.commands.len()), sent);

    for (error, code) in [(1033, 403), (1037, 503), (7, 409)] {
        b.with_state(|e| e.chat.refuse = Some(error));
        assert_eq!(send(&ctx, CHAT_A, "hi").await, Some(code));
    }
    assert_eq!(
        read(&ctx, CHAT_A, false).await.0.len(),
        messages.len(),
        "a refused message is not shown"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_private_chat_opens_with_a_member_only() {
    let b = with_history(1);
    let (ctx, _guard) = joined(&b).await;
    let open = async |rid| ctx.handle(IpcCommand::OpenPrivateChat { rid }).await;
    assert!(matches!(
        open(999).await,
        IpcResponse::Error { code: 404, .. }
    ));
    assert!(b.with_state(|e| e.chat.commands.is_empty()));
    let IpcResponse::ChatMessages { chat, messages, .. } = open(RID_PA).await else {
        panic!("not opened");
    };
    assert_eq!((chat, &*messages[0].text), (PRIVATE, "psst"));
    assert_eq!(messages[0].name.as_deref(), Some("peer-3700011"));
    let listed = chats(&ctx).await;
    assert_eq!(listed.last().unwrap().rid, Some(RID_PA));
    assert_eq!(send(&ctx, PRIVATE, "hi").await, None);
    open(RID_PA).await;
    let opened = |c: &ChatCommand| matches!(c, ChatCommand::OpenPrivate { .. });
    assert_eq!(
        b.with_state(|e| e.chat.commands.iter().filter(|c| opened(c)).count()),
        1
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_chat_ends_with_the_network_and_with_the_vpn() {
    let b = with_history(3);
    let (ctx, _guard) = joined(&b).await;
    read(&ctx, CHAT_A, false).await;
    assert!(is_success(&leave_network(&ctx, NETWORK_A).await));
    assert!(chats(&ctx).await.is_empty());
    b.push_message(events(&[text(CHAT_A, 9 << 22, RID_PA, "late")]));
    assert_eq!(send(&ctx, CHAT_A, "hi").await, Some(404));

    assert!(is_success(&join(&ctx, NETWORK_A, PASSWORD_A).await));
    wait_until("the chat again", Duration::from_secs(5), async || {
        !chats(&ctx).await.is_empty()
    })
    .await;
    read(&ctx, CHAT_A, false).await;
    assert!(is_success(&power(&ctx, false).await));
    assert!(chats(&ctx).await.is_empty());
    let answer = ctx
        .handle(IpcCommand::ReadChat {
            chat: CHAT_A,
            older: false,
        })
        .await;
    assert!(matches!(answer, IpcResponse::Error { code: 404, .. }));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_does_not_answer_does_not_end_the_session() {
    let b = with_history(1);
    let (ctx, _guard) = joined(&b).await;
    let session = b.session();
    b.with_state(|e| e.chat.silent = true);
    assert_eq!(send(&ctx, CHAT_A, "hi").await, Some(504));
    b.with_state(|e| e.chat.silent = false);
    assert_eq!(send(&ctx, CHAT_A, "again").await, None);
    assert_eq!(b.session(), session);
}
