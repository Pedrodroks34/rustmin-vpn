//! The chats of the networks and of single devices. The server keeps the history. The daemon
//! keeps the last messages in memory and never writes them to disk.

use super::ipc::{ChatEntry, ChatEntryKind, ChatSummary};
use super::*;
use crate::protocol::chat::{
    self, ChatCommand, ChatEvents, ChatMessage, ChatOwner, ChatReply, ListedChat, MessageKind,
    ReportReason,
};
use std::collections::BTreeMap;

const MAX_CHATS: usize = 1024;
/// One answer has up to 100 messages of up to 4000 characters. With the limits for a new request,
/// an answer always fits, and so does the whole chat in one answer on the socket.
const MAX_MESSAGES: usize = 1000;
const MAX_MESSAGES_TO_LOAD: usize = 900;
const MAX_CHAT_BYTES: usize = 3 * 1024 * 1024;
const MAX_CHAT_BYTES_TO_LOAD: usize = 1024 * 1024;
const MAX_TOTAL_BYTES: usize = 16 * 1024 * 1024;
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);

const ERROR_MUTED: u32 = 1033;
const ERROR_MAINTENANCE: u32 = 1037;

struct Chat {
    owner: ChatOwner,
    newest: Option<u64>,
    /// Without gaps, and the last one is the newest of the chat.
    messages: BTreeMap<u64, ChatMessage>,
    bytes: usize,
    /// The server was asked for what came before the first live message.
    loaded: bool,
    first_reached: bool,
    unread: bool,
    revision: u64,
}

impl Chat {
    fn insert(&mut self, message: ChatMessage) {
        self.bytes += message.text.len();
        if let Some(previous) = self.messages.insert(message.id, message) {
            self.bytes -= previous.text.len();
        }
        while self.messages.len() > MAX_MESSAGES || self.bytes > MAX_CHAT_BYTES {
            let Some((_, oldest)) = self.messages.pop_first() else {
                break;
            };
            self.bytes -= oldest.text.len();
            self.first_reached = false;
        }
    }

    fn forget_messages(&mut self) {
        self.messages.clear();
        self.bytes = 0;
        self.loaded = false;
        self.first_reached = false;
    }

    /// Whether the server can have older messages, and there is room for them.
    fn more(&self) -> bool {
        self.newest.is_some()
            && !self.first_reached
            && self.messages.len() < MAX_MESSAGES_TO_LOAD
            && self.bytes < MAX_CHAT_BYTES_TO_LOAD
    }

    /// Where a request continues the messages at their old end, and whether it starts with the
    /// message there.
    fn next_request(&self) -> Option<(u64, bool)> {
        let oldest = self.messages.keys().next().copied();
        self.more()
            .then_some((oldest.or(self.newest)?, oldest.is_none()))
    }
}

#[derive(Default)]
pub(super) struct Chats {
    chats: BTreeMap<u64, Chat>,
    revision: u64,
}

impl Chats {
    fn touch(&mut self, chat: u64) {
        self.revision += 1;
        if let Some(entry) = self.chats.get_mut(&chat) {
            entry.revision = self.revision;
        }
    }

    pub(super) fn list(&mut self, listed: Vec<ListedChat>) {
        for item in listed {
            if let Some(known) = self.chats.get_mut(&item.chat) {
                known.owner = item.owner;
                if item.newest <= known.newest {
                    continue;
                }
                // Messages arrived while there was no session: the ones here have a gap now.
                known.unread = true;
                known.newest = item.newest;
                known.forget_messages();
            } else if self.chats.len() < MAX_CHATS {
                self.chats.insert(
                    item.chat,
                    Chat {
                        owner: item.owner,
                        newest: item.newest,
                        messages: BTreeMap::new(),
                        bytes: 0,
                        loaded: false,
                        first_reached: false,
                        unread: false,
                        revision: 0,
                    },
                );
            } else {
                warn!("chat ignored: too many known chats");
                continue;
            }
            self.touch(item.chat);
        }
    }

    pub(super) fn apply(
        &mut self,
        events: ChatEvents,
        own_rid: u64,
        blocked: &std::collections::BTreeSet<u64>,
    ) {
        self.list(events.opened);
        for message in events.messages {
            let silent = blocked.contains(&message.author);
            self.message(message, own_rid, silent);
        }
        for chat in events.left {
            self.chats.remove(&chat);
        }
    }

    fn message(&mut self, message: ChatMessage, own_rid: u64, silent: bool) {
        let id = message.chat;
        // A message says nothing about whose chat it is, so an unknown chat stays unknown.
        let Some(chat) = self.chats.get_mut(&id) else {
            return;
        };
        let known = chat.messages.contains_key(&message.id);
        // Not by the number: an own message, or the list that names the newest one, can be first.
        let unread = !known
            && !silent
            && !message.edited
            && !message.deleted
            && message.kind == MessageKind::Text
            && message.author != own_rid;
        chat.unread |= unread;
        if chat.newest.is_none_or(|newest| message.id > newest) {
            chat.newest = Some(message.id);
        } else if !known
            && chat.newest != Some(message.id)
            && chat
                .messages
                .keys()
                .next()
                .is_none_or(|oldest| message.id < *oldest)
        {
            // It comes with the history.
            if unread {
                self.touch(id);
            }
            return;
        }
        chat.insert(message);
        self.touch(id);
        self.limit_total(id);
    }

    /// The answer to `next_request`.
    fn history(&mut self, id: u64, before: u64, inclusive: bool, messages: Vec<ChatMessage>) {
        // The chat can have changed since the request, and then the answer would leave a gap.
        let expected = |chat: &&mut Chat| chat.next_request() == Some((before, inclusive));
        let Some(chat) = self.chats.get_mut(&id).filter(expected) else {
            return;
        };
        let mut older = false;
        for message in messages {
            if message.chat == id && (message.id < before || inclusive && message.id == before) {
                older |= message.id < before;
                chat.insert(message);
            }
        }
        chat.loaded = true;
        chat.first_reached = !older
            || chat
                .messages
                .first_key_value()
                .is_some_and(|(_, oldest)| oldest.kind == MessageKind::Created);
        self.touch(id);
        self.limit_total(id);
    }

    /// A chat without messages asks the server again when somebody reads it.
    fn limit_total(&mut self, current: u64) {
        if self.chats.values().map(|chat| chat.bytes).sum::<usize>() > MAX_TOTAL_BYTES {
            for (id, chat) in &mut self.chats {
                if *id != current {
                    chat.forget_messages();
                }
            }
        }
    }

    pub(super) fn forget_network(&mut self, nid: &[u8; 16]) {
        self.chats
            .retain(|_, chat| chat.owner != ChatOwner::Network(*nid));
    }

    pub(super) fn clear(&mut self) {
        self.chats.clear();
    }

    /// Changes and deletions that were made without a session are only in the history.
    pub(super) fn new_session(&mut self) {
        let ids: Vec<u64> = self.chats.keys().copied().collect();
        for id in ids {
            if let Some(chat) = self.chats.get_mut(&id) {
                chat.forget_messages();
            }
            self.touch(id);
        }
    }

    /// Only networks of this device have a chat here, whatever the server listed before.
    pub(super) fn summaries(&self, networks: &BTreeMap<String, [u8; 16]>) -> Vec<ChatSummary> {
        self.chats
            .iter()
            .filter_map(|(id, chat)| {
                let (name, nid, rid) = match &chat.owner {
                    ChatOwner::Network(nid) => {
                        let (name, _) = networks.iter().find(|(_, known)| *known == nid)?;
                        let nid = format!("{:032x}", u128::from_le_bytes(*nid));
                        (name.clone(), Some(nid), None)
                    }
                    ChatOwner::Device { rid, name } => (name.clone(), None, Some(*rid)),
                };
                Some(ChatSummary {
                    id: *id,
                    name,
                    nid,
                    rid,
                    unread: chat.unread,
                    revision: chat.revision,
                })
            })
            .collect()
    }
}

fn refusal(code: u32, message: impl Into<String>) -> IpcResponse {
    IpcResponse::Error {
        code,
        message: message.into(),
    }
}

impl DaemonContext {
    pub(super) fn chats(&self) -> std::sync::MutexGuard<'_, Chats> {
        self.chats.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `accept` runs before any later message of the server is applied, so the two never mix.
    async fn chat_request<T>(
        &self,
        command: &ChatCommand,
        accept: impl FnOnce(&mut Chats, ChatReply) -> T,
    ) -> std::result::Result<T, Box<IpcResponse>> {
        let request_id = self.next_request_id();
        let context = (request_id as u32).max(1);
        let mut slot = self.control_session_slot.lock().await;
        let generation = self.session_generation.load(Ordering::SeqCst);
        let offline = || Box::new(refusal(503, "There is no connection to the server"));
        if !self.connected.load(Ordering::SeqCst) {
            return Err(offline());
        }
        let active_control = slot.as_mut().ok_or_else(offline)?;
        let outcome = tokio::task::block_in_place(|| {
            active_control
                .session
                .chat(command, request_id, context, REPLY_TIMEOUT)
        });
        self.drop_ended_session(&mut slot, generation, &outcome)
            .await;
        let answer = match outcome {
            // A power off has cleared the chats.
            _ if !self.connected.load(Ordering::SeqCst) => Err(offline()),
            Ok(reply) if reply.error == 0 => Ok(accept(&mut self.chats(), reply)),
            Ok(reply) => Err(Box::new(match reply.error {
                ERROR_MUTED => refusal(403, "You are muted in this chat"),
                ERROR_MAINTENANCE => refusal(503, "The chat is under maintenance"),
                code => refusal(409, format!("The server refused the chat request: {code}")),
            })),
            Err(e) => Err(Box::new(refusal(
                504,
                format!("The server did not confirm the chat request: {e}"),
            ))),
        };
        if let Some(active_control) = slot.as_mut() {
            self.apply_earlier_messages(&mut active_control.session, generation, None)
                .await;
        }
        answer
    }

    /// Whether the chat belongs to a device or to a network of now.
    async fn knows_chat(&self, chat: u64) -> bool {
        let networks = self.presence.lock().await.chat_networks();
        self.chats()
            .summaries(&networks)
            .iter()
            .any(|known| known.id == chat)
    }

    async fn administers_chat(&self, chat: u64) -> bool {
        let owner = self.chats().chats.get(&chat).map(|c| c.owner.clone());
        let Some(ChatOwner::Network(nid)) = owner else {
            return false;
        };
        let evidence = self.presence.lock().await;
        let role = evidence.details.get(&nid).and_then(|d| d.role);
        role == Some(NetworkRole::Admin)
    }

    /// The messages that are here. The server is asked the first time, or for older ones.
    pub(super) async fn read_chat(&self, id: u64, older: bool) -> IpcResponse {
        if !self.knows_chat(id).await {
            return refusal(404, "This chat does not exist");
        }
        let request = self
            .chats()
            .chats
            .get(&id)
            .filter(|chat| older || !chat.loaded)
            .and_then(Chat::next_request);
        if let Some((before, inclusive)) = request {
            let request = ChatCommand::Older {
                chat: id,
                before,
                inclusive,
            };
            let accept = |chats: &mut Chats, reply: ChatReply| {
                chats.history(id, before, inclusive, reply.messages);
            };
            if let Err(answer) = self.chat_request(&request, accept).await {
                return *answer;
            }
        }
        self.chat_messages(id).await
    }

    async fn chat_messages(&self, id: u64) -> IpcResponse {
        let own_rid = *self.own_rid.lock().await;
        let own_name = self.own_name.lock().await.clone();
        let blocked = self.presence.lock().await.blocked.clone();
        let roster = self.roster.lock().await.clone();
        let mut chats = self.chats();
        let Some(chat) = chats.chats.get_mut(&id) else {
            return refusal(404, "This chat does not exist");
        };
        chat.unread = false;
        let name_of = |rid: u64| match &chat.owner {
            _ if rid == own_rid => own_name.clone(),
            ChatOwner::Device { rid: other, name } if *other == rid => Some(name.clone()),
            _ => roster.get(&rid).map(|peer| peer.name.clone()),
        };
        IpcResponse::ChatMessages {
            chat: id,
            more: chat.more(),
            revision: chat.revision,
            messages: chat
                .messages
                .values()
                .map(|message| ChatEntry {
                    id: message.id,
                    sent_ms: chat::sent_at_ms(message.id),
                    author: message.author,
                    own: message.author == own_rid,
                    name: name_of(message.author).filter(|name| !name.is_empty()),
                    kind: match message.kind {
                        MessageKind::Text => ChatEntryKind::Text,
                        MessageKind::Created => ChatEntryKind::Created,
                        MessageKind::Joined => ChatEntryKind::Joined,
                        MessageKind::Left => ChatEntryKind::Left,
                        MessageKind::Muted => ChatEntryKind::Muted,
                        MessageKind::Unmuted => ChatEntryKind::Unmuted,
                        MessageKind::Other => ChatEntryKind::Other,
                    },
                    text: if blocked.contains(&message.author) {
                        String::new()
                    } else {
                        message.text.clone()
                    },
                    blocked: blocked.contains(&message.author),
                    reply_to: message.reply_to,
                    edited: message.edited,
                    deleted: message.deleted,
                })
                .collect(),
        }
    }

    async fn text_for_chat(
        &self,
        id: u64,
        text: &str,
    ) -> std::result::Result<String, Box<IpcResponse>> {
        let text = text.trim();
        if text.is_empty() || text.encode_utf16().count() > chat::MAX_TEXT_CHARS {
            return Err(Box::new(refusal(400, "A message has 1 to 4000 characters")));
        }
        if !self.knows_chat(id).await {
            return Err(Box::new(refusal(404, "This chat does not exist")));
        }
        Ok(chat::clean_text(text))
    }

    /// `text` replaces the one of the message. `None` deletes the message. The server sends the
    /// changed message to everybody, also to this device.
    pub(super) async fn change_chat_message(
        &self,
        id: u64,
        message: u64,
        text: Option<&str>,
    ) -> IpcResponse {
        let command = match text {
            Some(text) => match self.text_for_chat(id, text).await {
                Ok(text) => ChatCommand::Edit {
                    chat: id,
                    message,
                    text,
                },
                Err(answer) => return *answer,
            },
            None if self.knows_chat(id).await => ChatCommand::Delete { chat: id, message },
            None => return refusal(404, "This chat does not exist"),
        };
        let own_rid = *self.own_rid.lock().await;
        let deletes = text.is_none();
        let administrator = deletes && self.administers_chat(id).await;
        let allowed = self.chats().chats.get(&id).is_some_and(|chat| {
            chat.messages.get(&message).is_some_and(|m| {
                (m.author == own_rid || administrator) && m.kind == MessageKind::Text && !m.deleted
            })
        });
        if !allowed && deletes {
            return refusal(
                403,
                "Only an administrator can delete the message of another member",
            );
        }
        if !allowed {
            return refusal(403, "Only an own message can be changed");
        }
        let done = match text {
            Some(_) => "Message changed",
            None => "Message deleted",
        };
        self.chat_order(&command, done).await
    }

    pub(super) async fn report_message(
        &self,
        id: u64,
        message: u64,
        reason: ReportReason,
        text: &str,
    ) -> IpcResponse {
        let text = text.trim();
        if text.encode_utf16().count() > chat::MAX_TEXT_CHARS {
            return refusal(400, "The text of a report has up to 4000 characters");
        }
        let own_rid = *self.own_rid.lock().await;
        let of_others = self.chats().chats.get(&id).is_some_and(|chat| {
            chat.messages
                .get(&message)
                .is_some_and(|m| m.author != own_rid && m.kind == MessageKind::Text && !m.deleted)
        });
        if !of_others {
            return refusal(403, "Only a message of another device can be reported");
        }
        let command = ChatCommand::Report {
            message,
            reason,
            text: chat::clean_text(text),
        };
        self.chat_order(&command, "Message reported to the operator of the service")
            .await
    }

    async fn chat_order(&self, command: &ChatCommand, done: &str) -> IpcResponse {
        match self.chat_request(command, |_, _| ()).await {
            Ok(()) => IpcResponse::Success {
                message: done.to_string(),
            },
            Err(answer) => *answer,
        }
    }

    pub(super) async fn block_user(&self, rid: u64, block: bool) -> IpcResponse {
        if rid == 0 || rid == *self.own_rid.lock().await {
            return refusal(400, "This device cannot be blocked");
        }
        let done = if block {
            "The chat messages of this device are blocked"
        } else {
            "The chat messages of this device are allowed again"
        };
        self.chat_order(&ChatCommand::Block { rid, block }, done)
            .await
    }

    pub(super) async fn mute_member(&self, nid: [u8; 16], rid: u64, mute: bool) -> IpcResponse {
        let chat = self
            .chats()
            .chats
            .iter()
            .find(|(_, chat)| chat.owner == ChatOwner::Network(nid))
            .map(|(id, _)| *id);
        let Some(chat) = chat else {
            return refusal(404, "This chat does not exist");
        };
        let done = if mute {
            "The member can no longer write in the chat of the network"
        } else {
            "The member can write in the chat of the network again"
        };
        self.chat_order(&ChatCommand::Mute { chat, rid, mute }, done)
            .await
    }

    pub(super) async fn send_chat_message(
        &self,
        id: u64,
        text: &str,
        reply_to: Option<u64>,
    ) -> IpcResponse {
        let text = match self.text_for_chat(id, text).await {
            Ok(text) => text,
            Err(answer) => return *answer,
        };
        let own_rid = *self.own_rid.lock().await;
        let command = ChatCommand::Send {
            chat: id,
            text: text.clone(),
            reply_to,
        };
        // The server also sends the message back as an event, which replaces this one.
        let accept = |chats: &mut Chats, reply: ChatReply| {
            if let Some(message_id) = reply.message_id {
                let message = ChatMessage {
                    chat: id,
                    id: message_id,
                    author: own_rid,
                    kind: MessageKind::Text,
                    text,
                    reply_to,
                    edited: false,
                    deleted: false,
                };
                chats.message(message, own_rid, false);
            }
        };
        match self.chat_request(&command, accept).await {
            Ok(()) => IpcResponse::Success {
                message: "Message sent".to_string(),
            },
            Err(answer) => *answer,
        }
    }

    pub(super) async fn open_private_chat(&self, rid: u64) -> IpcResponse {
        let known = self.chats().chats.iter().find_map(|(id, chat)| {
            matches!(chat.owner, ChatOwner::Device { rid: other, .. } if other == rid)
                .then_some(*id)
        });
        if let Some(id) = known {
            return self.read_chat(id, false).await;
        }
        let name = self.roster.lock().await.get(&rid).map(|p| p.name.clone());
        let member = self.presence.lock().await.members.contains_key(&rid);
        let Some(name) = name.filter(|_| member && rid != 0) else {
            return refusal(404, "This device is in none of your networks");
        };
        let accept = |chats: &mut Chats, reply: ChatReply| {
            let chat = reply.chat.filter(|chat| *chat != 0)?;
            chats.list(vec![ListedChat {
                chat,
                owner: ChatOwner::Device { rid, name },
                newest: reply.messages.iter().map(|message| message.id).max(),
            }]);
            Some(chat)
        };
        match self
            .chat_request(&ChatCommand::OpenPrivate { rid }, accept)
            .await
        {
            Ok(Some(chat)) => self.read_chat(chat, false).await,
            Ok(None) => refusal(502, "unexpected answer from the server"),
            Err(answer) => *answer,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::chat::tests::text;

    const OWN: u64 = 1;
    const OTHER: u64 = 2;
    const NID: [u8; 16] = [3; 16];

    fn listed(newest: Option<u64>) -> Vec<ListedChat> {
        vec![ListedChat {
            chat: 7,
            owner: ChatOwner::Network(NID),
            newest,
        }]
    }

    fn event(message: ChatMessage) -> ChatEvents {
        ChatEvents {
            messages: vec![message],
            ..Default::default()
        }
    }

    fn ids(chats: &Chats) -> Vec<u64> {
        chats.chats[&7].messages.keys().copied().collect()
    }

    #[test]
    fn the_messages_never_have_a_gap() {
        let mut chats = Chats::default();
        chats.list(listed(Some(50)));
        // Only the end of the history is known: a change of an older message waits for it.
        chats.apply(
            event(text(7, 40, OTHER, "changed")),
            OWN,
            &Default::default(),
        );
        assert!(ids(&chats).is_empty());
        chats.apply(event(text(7, 60, OTHER, "live")), OWN, &Default::default());
        assert_eq!(ids(&chats), [60]);
        assert_eq!(chats.chats[&7].next_request(), Some((60, false)));
        chats.history(
            7,
            60,
            false,
            vec![text(7, 40, OTHER, "a"), text(7, 50, OWN, "b")],
        );
        assert_eq!(ids(&chats), [40, 50, 60]);
        chats.apply(
            event(text(7, 40, OTHER, "changed")),
            OWN,
            &Default::default(),
        );
        assert_eq!(chats.chats[&7].messages[&40].text, "changed");

        // Another device wrote while a request for older ones was on its way.
        chats.history(7, 60, false, vec![text(7, 30, OTHER, "late answer")]);
        assert_eq!(ids(&chats), [40, 50, 60]);

        // The same session lists the chat again, then another one that missed messages does.
        chats.list(listed(Some(60)));
        assert_eq!(ids(&chats), [40, 50, 60]);
        chats.chats.get_mut(&7).unwrap().unread = false;
        chats.list(listed(Some(90)));
        assert!(ids(&chats).is_empty());
        assert!(chats.chats[&7].unread);
        assert_eq!(chats.chats[&7].next_request(), Some((90, true)));

        chats.history(7, 90, true, vec![text(7, 90, OTHER, "before the change")]);
        let revision = chats.chats[&7].revision;
        chats.new_session();
        chats.list(listed(Some(90)));
        assert_eq!(chats.chats[&7].next_request(), Some((90, true)));
        assert!(chats.chats[&7].revision > revision);
    }

    #[test]
    fn the_history_ends_at_the_creation_or_at_an_empty_answer() {
        let mut chats = Chats::default();
        chats.list(listed(Some(50)));
        let mut created = text(7, 10, OTHER, "");
        created.kind = MessageKind::Created;
        chats.history(7, 50, true, vec![created, text(7, 50, OTHER, "a")]);
        assert!(!chats.chats[&7].more());

        chats.list(listed(Some(80)));
        chats.history(7, 80, true, vec![text(7, 80, OTHER, "a")]);
        assert!(!chats.chats[&7].more());
        // The answer to another request changes nothing.
        chats.history(7, 80, false, vec![text(8, 70, OTHER, "a")]);
        assert_eq!(ids(&chats), [80]);
    }

    #[test]
    fn only_a_new_text_of_another_device_is_unread() {
        let unread = |change: fn(&mut ChatMessage)| {
            let mut chats = Chats::default();
            chats.list(listed(Some(50)));
            let mut message = text(7, 60, OTHER, "a");
            change(&mut message);
            chats.apply(event(message), OWN, &Default::default());
            chats.chats[&7].unread
        };
        assert!(unread(|_| {}));
        assert!(!unread(|m| m.author = OWN));
        // The list can name the newest message before its event comes.
        assert!(unread(|m| m.id = 50));
        assert!(unread(|m| m.id = 40), "behind an own one that came first");
        assert!(!unread(|m| m.edited = true));
        assert!(!unread(|m| m.deleted = true));
        assert!(!unread(|m| m.kind = MessageKind::Joined));
    }

    #[test]
    fn the_memory_for_messages_has_a_limit() {
        let mut chats = Chats::default();
        chats.list(listed(None));
        let mut other = listed(None);
        other[0].chat = 8;
        chats.list(other);
        let long = "a".repeat(16_000);
        for id in 1..=1500 {
            chats.apply(event(text(7, id, OTHER, &long)), OWN, &Default::default());
            chats.apply(event(text(8, id, OTHER, "short")), OWN, &Default::default());
        }
        let chat = &chats.chats[&7];
        assert!(chat.bytes <= MAX_CHAT_BYTES && !chat.more());
        assert_eq!(
            chat.bytes,
            chat.messages.values().map(|m| m.text.len()).sum::<usize>()
        );
        assert_eq!(chat.messages.keys().next_back(), Some(&1500));
        assert_eq!(chats.chats[&8].messages.len(), MAX_MESSAGES);

        for number in 100..1200 {
            let mut more = listed(None);
            more[0].chat = number;
            chats.list(more);
            chats.apply(
                event(text(number, 1, OTHER, &long)),
                OWN,
                &Default::default(),
            );
        }
        assert_eq!(chats.chats.len(), MAX_CHATS);
        let total: usize = chats.chats.values().map(|chat| chat.bytes).sum();
        assert!(total <= MAX_TOTAL_BYTES);
    }

    #[test]
    fn a_chat_is_shown_only_for_a_network_of_now() {
        let mut chats = Chats::default();
        chats.list(listed(None));
        chats.apply(
            event(text(9, 1, OTHER, "unknown chat")),
            OWN,
            &Default::default(),
        );
        let networks = BTreeMap::from([("net".to_string(), NID)]);
        assert_eq!(chats.summaries(&networks).len(), 1);
        assert!(chats.summaries(&BTreeMap::new()).is_empty());
        chats.forget_network(&NID);
        assert!(chats.chats.is_empty());
    }
}
