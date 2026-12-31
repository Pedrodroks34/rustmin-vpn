//! The chat of a network and the private chats. See `docs/PROTOCOL.md`, "Chat".

use super::control::{
    display_name_from_wire, raw_find, raw_records, raw_u32_val, raw_u64_val, ClientOp,
    CLIENT_DIRECTION, TAG_CHANGES, TAG_CONTEXT, TAG_ERROR_CODE, TAG_NETWORK_RESPONSE_CONTAINER,
    TAG_NID, TAG_NODE_NAME, TAG_PEER_ENTRY, TAG_REQUEST_ID, TAG_RID, TAG_SNAPSHOT_CONTAINER,
};
use super::tlv::{TlvEncoder, TlvError, TlvTag};
use crate::Result;
use serde::{Deserialize, Serialize};

const TAG_CHAT: TlvTag = TlvTag(0x02000381);
const TAG_MESSAGE_ID: TlvTag = TlvTag(0x02000383);
const TAG_COMMAND_TYPE: TlvTag = TlvTag(0x01000380);
const TAG_KIND: TlvTag = TlvTag(0x01000382);
const TAG_LOCAL_ID: TlvTag = TlvTag(0x01000384);
const TAG_FLAGS: TlvTag = TlvTag(0x01000387);
const TAG_TEXT: TlvTag = TlvTag(0x0E000386);
const TAG_CHANGED_AT: TlvTag = TlvTag(0x04000389);
const TAG_DIRECTION: TlvTag = TlvTag(0x01000397);
const TAG_REPORT_REASON: TlvTag = TlvTag(0x010003C2);
const TAG_INCLUSIVE: TlvTag = TlvTag(0x0B00039E);
const TAG_COMMAND: TlvTag = TlvTag(0x00001348);
const TAG_COMMAND_BODY: TlvTag = TlvTag(0x00001352);
const TAG_REPLY: u32 = 0x00001349;
const TAG_REPLY_BODY: u32 = 0x00001351;
const TAG_EVENTS: u32 = 0x0000134C;
const TAG_CHAT_MESSAGE: u32 = 0x00001346;
const TAG_PRIVATE_CHAT: u32 = 0x00001347;
const TAG_CHAT_LEFT: u32 = 0x00001357;

const FLAG_DELETED: u32 = 1;
const DIRECTION_OLDER: u32 = 0;
/// 2022-01-01T00:00:00Z, the start of the clock in the message ids.
const ID_EPOCH_MS: u64 = 1_640_995_200_000;

/// In characters, as in the official window.
pub const MAX_TEXT_CHARS: usize = 4000;

#[derive(Clone, PartialEq, Eq)]
pub enum ChatCommand {
    /// Opens the private chat with a device, or finds the one that exists.
    OpenPrivate {
        rid: u64,
    },
    Send {
        chat: u64,
        text: String,
        reply_to: Option<u64>,
    },
    /// Up to 100 messages before `before`, oldest first.
    Older {
        chat: u64,
        before: u64,
        inclusive: bool,
    },
    Edit {
        chat: u64,
        message: u64,
        text: String,
    },
    Delete {
        chat: u64,
        message: u64,
    },
    /// Stops or allows the messages of a member in the chat of a network.
    Mute {
        chat: u64,
        rid: u64,
        mute: bool,
    },
    /// Stops or allows the messages of a device for this one.
    Block {
        rid: u64,
        block: bool,
    },
    /// Tells the operator of the service about a message. `text` may be empty.
    Report {
        message: u64,
        reason: ReportReason,
        text: String,
    },
}

/// The numbers are those of the official program.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportReason {
    Other = 0,
    Spam = 1,
    Violence = 2,
    ChildAbuse = 3,
    Pornography = 4,
    PersonalDetails = 5,
    IllegalDrugs = 6,
    Copyright = 7,
}

impl ChatCommand {
    fn code(&self) -> u32 {
        match self {
            Self::OpenPrivate { .. } => 0,
            Self::Send { .. } => 2,
            Self::Edit { .. } => 3,
            Self::Delete { .. } => 4,
            Self::Mute { mute: true, .. } => 5,
            Self::Mute { mute: false, .. } => 6,
            Self::Block { block: true, .. } => 7,
            Self::Block { block: false, .. } => 8,
            Self::Older { .. } => 9,
            Self::Report { .. } => 13,
        }
    }

    pub fn encode(&self, request_id: u64, context: u32) -> std::result::Result<Vec<u8>, TlvError> {
        let mut out = TlvEncoder::new();
        out.message(CLIENT_DIRECTION, ClientOp::ChatCommand as u32)?;
        out.open(TAG_COMMAND)?;
        out.int64(TAG_REQUEST_ID, request_id)?;
        out.int32(TAG_CONTEXT, context)?;
        out.open(TAG_COMMAND_BODY)?;
        out.int32(TAG_COMMAND_TYPE, self.code())?;
        match self {
            Self::OpenPrivate { rid } | Self::Block { rid, .. } => out.int64(TAG_RID, *rid)?,
            Self::Mute { chat, rid, .. } => {
                out.int64(TAG_RID, *rid)?;
                out.int64(TAG_CHAT, *chat)?;
            }
            Self::Edit {
                chat,
                message,
                text,
            } => {
                out.int64(TAG_CHAT, *chat)?;
                out.int64(TAG_MESSAGE_ID, *message)?;
                out.blob(TAG_TEXT, &wire_text(text))?;
            }
            Self::Delete { chat, message } => {
                out.int64(TAG_CHAT, *chat)?;
                out.int64(TAG_MESSAGE_ID, *message)?;
            }
            Self::Send {
                chat,
                text,
                reply_to,
            } => {
                out.int64(TAG_CHAT, *chat)?;
                out.int32(TAG_LOCAL_ID, context)?;
                if let Some(message) = reply_to {
                    out.int64(TAG_MESSAGE_ID, *message)?;
                }
                out.blob(TAG_TEXT, &wire_text(text))?;
            }
            Self::Report {
                message,
                reason,
                text,
            } => {
                out.int64(TAG_MESSAGE_ID, *message)?;
                if !text.is_empty() {
                    out.blob(TAG_TEXT, &wire_text(text))?;
                }
                out.int32(TAG_REPORT_REASON, *reason as u32)?;
            }
            Self::Older {
                chat,
                before,
                inclusive,
            } => {
                out.int64(TAG_CHAT, *chat)?;
                out.int64(TAG_MESSAGE_ID, *before)?;
                out.int32(TAG_DIRECTION, DIRECTION_OLDER)?;
                if *inclusive {
                    out.flag(TAG_INCLUSIVE, true)?;
                }
            }
        }
        out.close()?;
        out.close()?;
        Ok(out.into_inner())
    }
}

fn wire_text(text: &str) -> Vec<u8> {
    let mut wire = text.as_bytes().to_vec();
    wire.push(0);
    wire
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageKind {
    Text,
    Created,
    Joined,
    Left,
    Muted,
    Unmuted,
    Other,
}

/// No `Debug`: the text is private.
#[derive(Clone, PartialEq, Eq)]
pub struct ChatMessage {
    pub chat: u64,
    pub id: u64,
    pub author: u64,
    pub kind: MessageKind,
    pub text: String,
    pub reply_to: Option<u64>,
    pub edited: bool,
    pub deleted: bool,
}

impl std::fmt::Debug for ChatMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChatMessage")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("text", &"<text redacted>")
            .finish_non_exhaustive()
    }
}

impl ChatMessage {
    fn from_raw(fields: &[(u32, Vec<u8>)]) -> Result<Self> {
        let mut ids = numbers(fields, TAG_MESSAGE_ID);
        let kind = match raw_find(fields, TAG_KIND.0).and_then(raw_u32_val) {
            Some(0) => MessageKind::Text,
            Some(1) => MessageKind::Created,
            Some(3) => MessageKind::Muted,
            Some(4) => MessageKind::Unmuted,
            Some(138) => MessageKind::Joined,
            Some(139) => MessageKind::Left,
            Some(_) => MessageKind::Other,
            None => return Err(anyhow::anyhow!("chat message without a kind")),
        };
        let deleted = raw_find(fields, TAG_FLAGS.0)
            .and_then(raw_u32_val)
            .is_some_and(|flags| flags & FLAG_DELETED != 0);
        let text = match raw_find(fields, TAG_TEXT.0) {
            Some(wire) if !deleted => text_from_wire(wire),
            _ => String::new(),
        };
        Ok(Self {
            chat: number(fields, TAG_CHAT)
                .ok_or_else(|| anyhow::anyhow!("chat message without a chat"))?,
            id: ids
                .next()
                .ok_or_else(|| anyhow::anyhow!("chat message without an id"))?,
            reply_to: ids.next(),
            // An event about a member names who did it first, and then the member.
            author: match kind {
                MessageKind::Text | MessageKind::Created => number(fields, TAG_RID),
                _ => numbers(fields, TAG_RID).last(),
            }
            .unwrap_or(0),
            kind,
            text,
            edited: !deleted && raw_find(fields, TAG_CHANGED_AT.0).is_some(),
            deleted,
        })
    }
}

/// The 42 upper bits of a message id are the milliseconds since the start of 2022.
pub fn sent_at_ms(id: u64) -> u64 {
    (id >> 22) + ID_EPOCH_MS
}

/// Whom a chat belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatOwner {
    Network([u8; 16]),
    Device { rid: u64, name: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListedChat {
    pub chat: u64,
    pub owner: ChatOwner,
    pub newest: Option<u64>,
}

impl ListedChat {
    fn from_raw(tag: u32, fields: &[(u32, Vec<u8>)]) -> Option<Self> {
        let owner = if tag == TAG_PRIVATE_CHAT {
            let device = raw_records(raw_find(fields, TAG_PEER_ENTRY.0)?).ok()?;
            ChatOwner::Device {
                rid: number(&device, TAG_RID).filter(|rid| *rid != 0)?,
                name: display_name_from_wire(raw_find(&device, TAG_NODE_NAME.0)?),
            }
        } else {
            ChatOwner::Network(raw_find(fields, TAG_NID.0)?.try_into().ok()?)
        };
        Some(Self {
            chat: number(fields, TAG_CHAT).filter(|chat| *chat != 0)?,
            owner,
            newest: number(fields, TAG_MESSAGE_ID).filter(|id| *id != 0),
        })
    }
}

/// The chats that a list of networks, a change of them or the answer to a join brings along.
pub fn listed_chats(message: &[u8]) -> Vec<ListedChat> {
    fn collect(records: &[(u32, Vec<u8>)], depth: usize, found: &mut Vec<ListedChat>) {
        for (tag, value) in records {
            let holder = [
                TAG_SNAPSHOT_CONTAINER.0,
                TAG_CHANGES.0,
                TAG_NETWORK_RESPONSE_CONTAINER.0,
            ]
            .contains(tag);
            // A container has no type in its tag.
            if tag >> 24 != 0 {
                continue;
            }
            let Ok(fields) = raw_records(value) else {
                continue;
            };
            if holder && depth > 0 {
                collect(&fields, depth - 1, found);
            } else if let Some(chat) = ListedChat::from_raw(*tag, &fields) {
                found.push(chat);
            }
        }
    }
    let mut found = Vec::new();
    if let Ok(records) = raw_records(message) {
        collect(&records, 2, &mut found);
    }
    found
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatReply {
    pub request_id: u64,
    pub context: u32,
    /// 0 when the server did what was asked.
    pub error: u32,
    pub command: Option<u32>,
    pub chat: Option<u64>,
    pub message_id: Option<u64>,
    pub messages: Vec<ChatMessage>,
}

impl ChatReply {
    pub(super) fn from_bytes(message: &[u8]) -> Result<Self> {
        let records = raw_records(message)?;
        let reply = raw_records(
            raw_find(&records, TAG_REPLY)
                .ok_or_else(|| anyhow::anyhow!("chat answer without a body"))?,
        )?;
        let body = match raw_find(&reply, TAG_REPLY_BODY) {
            Some(body) => raw_records(body)?,
            None => Vec::new(),
        };
        Ok(Self {
            request_id: number(&reply, TAG_REQUEST_ID)
                .ok_or_else(|| anyhow::anyhow!("chat answer without a request id"))?,
            context: raw_find(&reply, TAG_CONTEXT.0)
                .and_then(raw_u32_val)
                .ok_or_else(|| anyhow::anyhow!("chat answer without a context"))?,
            error: raw_find(&reply, TAG_ERROR_CODE.0)
                .and_then(raw_u32_val)
                .ok_or_else(|| anyhow::anyhow!("chat answer without a result"))?,
            command: raw_find(&body, TAG_COMMAND_TYPE.0).and_then(raw_u32_val),
            chat: number(&body, TAG_CHAT),
            message_id: number(&body, TAG_MESSAGE_ID),
            messages: messages(&body),
        })
    }

    pub fn answers(&self, command: &ChatCommand, request_id: u64, context: u32) -> bool {
        self.request_id == request_id
            && self.context == context
            && self.command.is_none_or(|code| code == command.code())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChatEvents {
    /// New, edited and deleted messages.
    pub messages: Vec<ChatMessage>,
    pub opened: Vec<ListedChat>,
    pub left: Vec<u64>,
}

impl ChatEvents {
    pub(super) fn from_bytes(message: &[u8]) -> Result<Self> {
        let records = raw_records(message)?;
        let events = raw_records(
            raw_find(&records, TAG_EVENTS)
                .ok_or_else(|| anyhow::anyhow!("chat events without a body"))?,
        )?;
        let of = |wanted: u32| {
            events
                .iter()
                .filter(move |(tag, _)| *tag == wanted)
                .filter_map(|(_, value)| raw_records(value).ok())
        };
        Ok(Self {
            messages: messages(&events),
            opened: of(TAG_PRIVATE_CHAT)
                .filter_map(|fields| ListedChat::from_raw(TAG_PRIVATE_CHAT, &fields))
                .collect(),
            left: of(TAG_CHAT_LEFT)
                .filter_map(|fields| number(&fields, TAG_CHAT))
                .collect(),
        })
    }
}

/// One message that cannot be read does not hide the others.
fn messages(records: &[(u32, Vec<u8>)]) -> Vec<ChatMessage> {
    records
        .iter()
        .filter(|(tag, _)| *tag == TAG_CHAT_MESSAGE)
        .filter_map(|(_, value)| ChatMessage::from_raw(&raw_records(value).ok()?).ok())
        .collect()
}

fn numbers(fields: &[(u32, Vec<u8>)], wanted: TlvTag) -> impl Iterator<Item = u64> + '_ {
    fields
        .iter()
        .filter(move |(tag, _)| *tag == wanted.0)
        .filter_map(|(_, value)| raw_u64_val(value))
}

fn number(fields: &[(u32, Vec<u8>)], wanted: TlvTag) -> Option<u64> {
    numbers(fields, wanted).next()
}

fn text_from_wire(wire: &[u8]) -> String {
    let body = wire.strip_suffix(&[0]).unwrap_or(wire);
    clean_text(&String::from_utf8_lossy(body))
}

/// Other people write this text: only line breaks and tabs stay of the control characters.
pub fn clean_text(text: &str) -> String {
    text.replace("\r\n", "\n")
        .chars()
        .take(MAX_TEXT_CHARS)
        .map(|c| match c {
            '\r' => '\n',
            '\n' | '\t' => c,
            c if c.is_control() => char::REPLACEMENT_CHARACTER,
            c => c,
        })
        .collect()
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::protocol::control::{ServerMessage, SERVER_DIRECTION, TAG_NETWORK_CONTAINER};

    fn encoded(op: u32, fill: impl FnOnce(&mut TlvEncoder)) -> Vec<u8> {
        let mut out = TlvEncoder::new();
        out.message(SERVER_DIRECTION, op).unwrap();
        fill(&mut out);
        out.into_inner()
    }

    pub(crate) fn put_message(out: &mut TlvEncoder, message: &ChatMessage) {
        out.open(TlvTag(TAG_CHAT_MESSAGE)).unwrap();
        out.int64(TAG_CHAT, message.chat).unwrap();
        out.int32(
            TAG_KIND,
            match message.kind {
                MessageKind::Text => 0,
                MessageKind::Created => 1,
                MessageKind::Joined => 138,
                MessageKind::Left => 139,
                MessageKind::Muted => 3,
                MessageKind::Unmuted => 4,
                MessageKind::Other => 77,
            },
        )
        .unwrap();
        out.int64(TAG_MESSAGE_ID, message.id).unwrap();
        if let Some(id) = message.reply_to {
            out.int64(TAG_MESSAGE_ID, id).unwrap();
        }
        out.int64(TAG_RID, message.author).unwrap();
        if message.deleted {
            out.int32(TAG_FLAGS, FLAG_DELETED).unwrap();
        } else if message.kind == MessageKind::Text {
            out.blob(TAG_TEXT, &[message.text.as_bytes(), &[0]].concat())
                .unwrap();
        }
        if message.edited || message.deleted {
            out.record(TAG_CHANGED_AT, &[0; 8]).unwrap();
        }
        out.close().unwrap();
    }

    pub(crate) fn text(chat: u64, id: u64, author: u64, text: &str) -> ChatMessage {
        ChatMessage {
            chat,
            id,
            author,
            kind: MessageKind::Text,
            text: text.to_string(),
            reply_to: None,
            edited: false,
            deleted: false,
        }
    }

    pub(crate) fn events(messages: &[ChatMessage]) -> Vec<u8> {
        encoded(48, |out| {
            out.open(TlvTag(TAG_EVENTS)).unwrap();
            for message in messages {
                put_message(out, message);
            }
            out.close().unwrap();
        })
    }

    pub(crate) fn reply(answer: &ChatReply) -> Vec<u8> {
        encoded(47, |out| {
            out.open(TlvTag(TAG_REPLY)).unwrap();
            out.int64(TAG_REQUEST_ID, answer.request_id).unwrap();
            out.int32(TAG_CONTEXT, answer.context).unwrap();
            out.int32(TAG_ERROR_CODE, answer.error).unwrap();
            out.open(TlvTag(TAG_REPLY_BODY)).unwrap();
            if let Some(command) = answer.command {
                out.int32(TAG_COMMAND_TYPE, command).unwrap();
            }
            for (tag, value) in [(TAG_CHAT, answer.chat), (TAG_MESSAGE_ID, answer.message_id)] {
                if let Some(value) = value {
                    out.int64(tag, value).unwrap();
                }
            }
            for message in &answer.messages {
                put_message(out, message);
            }
            out.close().unwrap();
            out.close().unwrap();
        })
    }

    /// What a server reads: request id, context and command.
    pub(crate) fn read_command(message: &[u8]) -> (u64, u32, ChatCommand) {
        let records = raw_records(message).unwrap();
        let outer = raw_records(raw_find(&records, TAG_COMMAND.0).unwrap()).unwrap();
        let body = raw_records(raw_find(&outer, TAG_COMMAND_BODY.0).unwrap()).unwrap();
        let chat = number(&body, TAG_CHAT).unwrap_or(0);
        let command = match raw_find(&body, TAG_COMMAND_TYPE.0)
            .and_then(raw_u32_val)
            .unwrap()
        {
            0 => ChatCommand::OpenPrivate {
                rid: number(&body, TAG_RID).unwrap(),
            },
            2 => ChatCommand::Send {
                chat,
                text: text_from_wire(raw_find(&body, TAG_TEXT.0).unwrap()),
                reply_to: number(&body, TAG_MESSAGE_ID),
            },
            3 => ChatCommand::Edit {
                chat,
                message: number(&body, TAG_MESSAGE_ID).unwrap(),
                text: text_from_wire(raw_find(&body, TAG_TEXT.0).unwrap()),
            },
            4 => ChatCommand::Delete {
                chat,
                message: number(&body, TAG_MESSAGE_ID).unwrap(),
            },
            code @ (5 | 6) => ChatCommand::Mute {
                chat,
                rid: number(&body, TAG_RID).unwrap(),
                mute: code == 5,
            },
            code @ (7 | 8) => ChatCommand::Block {
                rid: number(&body, TAG_RID).unwrap(),
                block: code == 7,
            },
            13 => ChatCommand::Report {
                message: number(&body, TAG_MESSAGE_ID).unwrap(),
                reason: match raw_find(&body, TAG_REPORT_REASON.0) {
                    Some([0, 0, 0, 1]) => ReportReason::Spam,
                    Some([0, 0, 0, 3]) => ReportReason::ChildAbuse,
                    other => panic!("reason {other:?}"),
                },
                text: raw_find(&body, TAG_TEXT.0).map_or_else(String::new, |raw| {
                    String::from_utf8(raw[..raw.len() - 1].to_vec()).unwrap()
                }),
            },
            9 => ChatCommand::Older {
                chat,
                before: number(&body, TAG_MESSAGE_ID).unwrap(),
                inclusive: raw_find(&body, TAG_INCLUSIVE.0).is_some(),
            },
            other => panic!("chat command {other}"),
        };
        let context = raw_find(&outer, TAG_CONTEXT.0)
            .and_then(raw_u32_val)
            .unwrap();
        (number(&outer, TAG_REQUEST_ID).unwrap(), context, command)
    }

    #[test]
    fn a_command_has_the_fields_in_the_official_order() {
        let command = ChatCommand::Send {
            chat: 7,
            text: "é".into(),
            reply_to: Some(6),
        };
        let records = raw_records(&command.encode(9, 5).unwrap()).unwrap();
        assert_eq!(records[0], (CLIENT_DIRECTION.0, vec![0, 0, 0, 48]));
        let outer = raw_records(raw_find(&records, TAG_COMMAND.0).unwrap()).unwrap();
        assert_eq!(number(&outer, TAG_REQUEST_ID), Some(9));
        let body = raw_records(raw_find(&outer, TAG_COMMAND_BODY.0).unwrap()).unwrap();
        assert_eq!(
            body,
            [
                (TAG_COMMAND_TYPE.0, vec![0, 0, 0, 2]),
                (TAG_CHAT.0, vec![0, 0, 0, 0, 0, 0, 0, 7]),
                (TAG_LOCAL_ID.0, vec![0, 0, 0, 5]),
                (TAG_MESSAGE_ID.0, vec![0, 0, 0, 0, 0, 0, 0, 6]),
                (TAG_TEXT.0, vec![0xC3, 0xA9, 0]),
            ]
        );
        let history = ChatCommand::Older {
            chat: 7,
            before: 3,
            inclusive: true,
        };
        let records = raw_records(&history.encode(9, 5).unwrap()).unwrap();
        let outer = raw_records(raw_find(&records, TAG_COMMAND.0).unwrap()).unwrap();
        let body = raw_records(raw_find(&outer, TAG_COMMAND_BODY.0).unwrap()).unwrap();
        let tags: Vec<_> = body.iter().map(|(tag, _)| *tag).collect();
        assert_eq!(
            tags,
            [0x01000380, 0x02000381, 0x02000383, 0x01000397, 0x0B00039E]
        );
        let report = ChatCommand::Report {
            message: 6,
            reason: ReportReason::ChildAbuse,
            text: "x".into(),
        };
        let records = raw_records(&report.encode(9, 5).unwrap()).unwrap();
        let outer = raw_records(raw_find(&records, TAG_COMMAND.0).unwrap()).unwrap();
        assert_eq!(
            raw_records(raw_find(&outer, TAG_COMMAND_BODY.0).unwrap()).unwrap(),
            [
                (TAG_COMMAND_TYPE.0, vec![0, 0, 0, 13]),
                (TAG_MESSAGE_ID.0, vec![0, 0, 0, 0, 0, 0, 0, 6]),
                (TAG_TEXT.0, vec![b'x', 0]),
                (TAG_REPORT_REASON.0, vec![0, 0, 0, 3]),
            ]
        );
    }

    #[test]
    fn events_bring_messages_of_every_kind() {
        let mut answer = text(7, 1 << 22, 20, "hello\u{1b}[31m\nthere");
        answer.reply_to = Some(4);
        let mut deleted = text(7, 6, 20, "");
        deleted.deleted = true;
        let mut unknown = text(7, 8, 20, "");
        unknown.kind = MessageKind::Other;
        let bytes = events(&[answer.clone(), deleted.clone(), unknown.clone()]);
        let ServerMessage::ChatEvents(read) = ServerMessage::from_bytes(&bytes).unwrap() else {
            panic!("not chat events");
        };
        answer.text = "hello\u{FFFD}[31m\nthere".into();
        assert_eq!(read.messages, [answer, deleted, unknown]);
        assert_eq!(sent_at_ms(1 << 22), ID_EPOCH_MS + 1);
    }

    /// Both devices are in the record: who created the chat, or approved the member, is the first.
    #[test]
    fn a_notice_names_the_device_that_it_is_about() {
        let about = |kind: u32| {
            let bytes = encoded(48, |out| {
                out.open(TlvTag(TAG_EVENTS)).unwrap();
                out.open(TlvTag(TAG_CHAT_MESSAGE)).unwrap();
                out.int64(TAG_CHAT, 7).unwrap();
                out.int32(TAG_KIND, kind).unwrap();
                out.int64(TAG_MESSAGE_ID, 5).unwrap();
                out.int64(TAG_RID, 20).unwrap();
                out.int64(TAG_RID, 21).unwrap();
                out.close().unwrap();
                out.close().unwrap();
            });
            let message = ChatEvents::from_bytes(&bytes).unwrap().messages.remove(0);
            (message.kind, message.author)
        };
        assert_eq!(about(1), (MessageKind::Created, 20));
        assert_eq!(about(3), (MessageKind::Muted, 21));
        assert_eq!(about(4), (MessageKind::Unmuted, 21));
        assert_eq!(about(138), (MessageKind::Joined, 21));
    }

    #[test]
    fn an_unreadable_message_does_not_hide_the_next_one() {
        let good = text(7, 5, 20, "ok");
        let bytes = encoded(48, |out| {
            out.open(TlvTag(TAG_EVENTS)).unwrap();
            out.open(TlvTag(TAG_CHAT_MESSAGE)).unwrap();
            out.int64(TAG_CHAT, 7).unwrap();
            out.close().unwrap();
            out.record(TlvTag(TAG_CHAT_MESSAGE), &[1, 2, 3]).unwrap();
            put_message(out, &good);
            out.close().unwrap();
        });
        assert_eq!(ChatEvents::from_bytes(&bytes).unwrap().messages, [good]);
        assert!(ChatEvents::from_bytes(&encoded(48, |_| {})).is_err());
    }

    #[test]
    fn a_reply_belongs_to_one_request() {
        let command = ChatCommand::OpenPrivate { rid: 3 };
        let sent = ChatReply {
            request_id: 9,
            context: 5,
            error: 1033,
            command: Some(0),
            chat: Some(7),
            message_id: Some(4),
            messages: vec![text(7, 4, 20, "hi")],
        };
        let read = ChatReply::from_bytes(&reply(&sent)).unwrap();
        assert_eq!(read, sent);
        assert!(read.answers(&command, 9, 5));
        assert!(!read.answers(&command, 8, 5));
        assert!(!read.answers(&command, 9, 6));
        let other = ChatCommand::Send {
            chat: 7,
            text: "hi".into(),
            reply_to: None,
        };
        assert!(!read.answers(&other, 9, 5));
    }

    #[test]
    fn the_list_of_networks_brings_the_chats() {
        let bytes = encoded(38, |out| {
            out.open(TAG_SNAPSHOT_CONTAINER).unwrap();
            out.open(TAG_NETWORK_CONTAINER).unwrap();
            out.guid(TAG_NID, &[3; 16]).unwrap();
            out.int64(TAG_CHAT, 7).unwrap();
            out.int64(TAG_MESSAGE_ID, 70).unwrap();
            out.int64(TAG_MESSAGE_ID, 60).unwrap();
            out.close().unwrap();
            // Without a chat, as an older server could send it.
            out.open(TAG_NETWORK_CONTAINER).unwrap();
            out.guid(TAG_NID, &[4; 16]).unwrap();
            out.close().unwrap();
            out.open(TlvTag(TAG_PRIVATE_CHAT)).unwrap();
            out.int64(TAG_CHAT, 8).unwrap();
            out.open(TAG_PEER_ENTRY).unwrap();
            out.int64(TAG_RID, 20).unwrap();
            out.record(TAG_NODE_NAME, &[0, b'P', 0, 1]).unwrap();
            out.close().unwrap();
            out.close().unwrap();
            out.close().unwrap();
        });
        assert_eq!(
            listed_chats(&bytes),
            [
                ListedChat {
                    chat: 7,
                    owner: ChatOwner::Network([3; 16]),
                    newest: Some(70),
                },
                ListedChat {
                    chat: 8,
                    owner: ChatOwner::Device {
                        rid: 20,
                        name: "P".into()
                    },
                    newest: None,
                },
            ]
        );
    }

    #[test]
    fn the_text_is_never_in_the_debug_output() {
        assert!(!format!("{:?}", text(1, 2, 3, "secret")).contains("secret"));
    }
}
