//! The page of the chats: which one is open, its messages and the text that is not sent yet.

use super::*;
use rustmin_gui::backend::wire::{ChatEntry, ChatEntryKind, ChatSummary};
use std::collections::HashSet;

/// The limit of the service, in the units that the server counts.
const MAX_TEXT: usize = 4000;
const MAX_QUOTE: usize = 120;

#[derive(Clone)]
pub(super) enum Request {
    Read { chat: u64, older: bool },
    Open { rid: u64 },
    Send { chat: u64, text: String },
}

pub(super) struct Messages {
    pub chat: u64,
    pub more: bool,
    pub revision: u64,
    pub entries: Vec<ChatEntry>,
}

pub(super) type Answer = Result<Option<Messages>, Failure>;

#[derive(Default)]
pub(super) struct ChatPage {
    /// As the last live session said. They stay on the screen while the server is away.
    chats: Vec<ChatSummary>,
    open: Option<u64>,
    messages: Option<Messages>,
    reading: Option<u64>,
    /// The member whose private chat was asked for.
    opening: Option<u64>,
    sending: bool,
    /// A change of a chat that could not be read. It is not asked for again by itself.
    failed: Option<(u64, u64)>,
    error: Option<Failure>,
    drafts: HashMap<u64, String>,
    /// The field gets the keyboard once it can be used.
    focus: bool,
    /// Chats with new messages that the desktop has already told about.
    told: HashSet<u64>,
}

impl ChatPage {
    fn summary(&self, id: u64) -> Option<&ChatSummary> {
        self.chats.iter().find(|chat| chat.id == id)
    }
}

pub(super) async fn ask(path: &str, request: &Request) -> Answer {
    let command = match request.clone() {
        Request::Read { chat, older } => IpcCommand::ReadChat { chat, older },
        Request::Open { rid } => IpcCommand::OpenPrivateChat { rid },
        Request::Send { chat, text } => IpcCommand::SendChatMessage { chat, text },
    };
    match send_once(Path::new(path), &command).await {
        Ok(IpcResponse::ChatMessages {
            chat,
            more,
            revision,
            messages,
        }) => Ok(Some(Messages {
            chat,
            more,
            revision,
            entries: messages,
        })),
        Ok(other) => done(other).map(|()| None),
        Err(error) => Err(Failure::from(&error)),
    }
}

impl Controller {
    fn ask_chat(&self, request: Request) {
        (self.outside.run)(self.endpoint(), Job::Chat(request));
    }

    fn chat_is_live(&self) -> bool {
        self.view
            .as_ref()
            .is_some_and(|view| view.networks_live && view.networks_known)
    }

    /// The open chat, when somebody can see it.
    fn chat_in_view(&self) -> Option<u64> {
        self.chat.open.filter(|_| self.chat_page_in_view())
    }

    fn chat_page_in_view(&self) -> bool {
        self.window_visible
            && !self.main_window.window().is_minimized()
            && self.prefs.mode == WindowMode::Full
            && self.ui().get_page() == page::CHAT
    }

    /// After every answer of the service.
    pub(super) fn follow_chats(&mut self) {
        let live = self.chat_is_live();
        let Some(snap) = self.last_snapshot.as_ref().filter(|_| live) else {
            return;
        };
        self.chat.chats = snap.chats.clone();
        let seen = self.chat_in_view();
        let mut told = std::mem::take(&mut self.chat.told);
        // A chat that is missing for a moment is not new when it comes back.
        told.retain(|id| self.chat.summary(*id).is_none_or(|chat| chat.unread));
        for chat in self.chat.chats.iter().filter(|chat| chat.unread) {
            if Some(chat.id) != seen && told.insert(chat.id) && self.prefs.notifications {
                let what = if chat.rid.is_some() {
                    self.text("New message from", "Nova mensagem de")
                } else {
                    self.text("New message in", "Nova mensagem em")
                };
                (self.outside.notify)(&format!("{what} {}", chat.name));
            }
        }
        self.chat.told = told;
        self.read_chat();
        self.render_chat();
    }

    /// Asks for the messages of the open chat when the ones here are not the last ones.
    pub(super) fn read_chat(&mut self) {
        let live = self.chat_is_live();
        if let ([only], None, None) = (&self.chat.chats[..], self.chat.open, self.chat.opening) {
            // Nothing to choose. After an error the person wanted another chat, and must not write
            // in this one by mistake.
            let only = only.id;
            if self.chat_page_in_view() && self.chat.error.is_none() {
                self.change_chat(Some(only));
            }
        }
        let Some(chat) = self
            .chat_in_view()
            .filter(|_| live)
            .and_then(|id| self.chat.summary(id))
        else {
            return;
        };
        let (id, revision) = (chat.id, chat.revision);
        let known = |m: &Messages| m.chat == id && m.revision == revision;
        let current = !chat.unread && self.chat.messages.as_ref().is_some_and(known);
        if current || self.chat.reading == Some(id) || self.chat.failed == Some((id, revision)) {
            return;
        }
        self.chat.reading = Some(id);
        self.ask_chat(Request::Read {
            chat: id,
            older: false,
        });
    }

    pub(super) fn read_older(&mut self) {
        let live = self.chat_is_live();
        if let Some(id) = self.chat.open.filter(|_| live) {
            if self.chat.reading.is_none() {
                self.chat.reading = Some(id);
                self.chat.error = None;
                self.ask_chat(Request::Read {
                    chat: id,
                    older: true,
                });
                self.render_chat();
            }
        }
    }

    pub(super) fn retry_chat(&mut self) {
        self.chat.failed = None;
        self.chat.error = None;
        self.read_chat();
        self.render_chat();
    }

    fn change_chat(&mut self, id: Option<u64>) {
        let ui = self.ui();
        let draft = ui.get_chat_draft();
        if let Some(open) = self.chat.open.filter(|_| !draft.is_empty()) {
            self.chat.drafts.insert(open, draft.into());
        }
        let draft = id.and_then(|id| self.chat.drafts.remove(&id));
        self.ui().set_chat_draft(draft.unwrap_or_default().into());
        self.chat.open = id;
        self.chat.messages = None;
        self.chat.opening = None;
        self.chat.failed = None;
        self.chat.error = None;
    }

    pub(super) fn open_chat(&mut self, id: u64) {
        if self.chat.open != Some(id) {
            self.change_chat(Some(id));
        }
        self.chat.focus = true;
        self.go_to_page(page::CHAT);
    }

    pub(super) fn open_network_chat(&mut self, network: &str) {
        let nid = self
            .last_snapshot
            .as_ref()
            .and_then(|snap| snap.networks.iter().find(|n| n.name == network))
            .and_then(|network| network.nid.as_ref());
        let chat = nid.and_then(|nid| {
            let mut chats = self.chat.chats.iter();
            chats.find(|chat| chat.nid.as_ref() == Some(nid))
        });
        match chat.map(|chat| chat.id) {
            Some(id) => self.open_chat(id),
            None => {
                let text = self.text(
                    "The chat of this network is not known yet.",
                    "O chat desta rede ainda não é conhecido.",
                );
                self.show_toast(text.into(), 1);
            }
        }
    }

    pub(super) fn open_private_chat(&mut self, rid: u64) {
        let known = self.chat.chats.iter().find(|chat| chat.rid == Some(rid));
        if let Some(id) = known.map(|chat| chat.id) {
            self.open_chat(id);
            return;
        }
        if self.chat.opening != Some(rid) {
            self.change_chat(None);
            self.chat.opening = Some(rid);
            self.ask_chat(Request::Open { rid });
        }
        self.go_to_page(page::CHAT);
    }

    pub(super) fn send_chat(&mut self, text: &str) {
        let text = text.trim();
        let live = self.chat_is_live();
        let Some(chat) = self.chat.open.filter(|_| live && !self.chat.sending) else {
            return;
        };
        if text.is_empty() {
            return;
        }
        if text.encode_utf16().count() > MAX_TEXT {
            self.chat.error = Some(Failure {
                cause: Cause::Refused(400),
                text: "A message has 1 to 4000 characters".into(),
            });
        } else {
            self.chat.sending = true;
            self.chat.error = None;
            self.ui().set_chat_draft(SharedString::new());
            self.ask_chat(Request::Send {
                chat,
                text: text.into(),
            });
        }
        self.render_chat();
    }

    pub(super) fn receive_chat(&mut self, request: Request, answer: Answer) {
        match request {
            Request::Read { chat, older } => {
                if self.chat.reading == Some(chat) {
                    self.chat.reading = None;
                }
                if self.chat.open == Some(chat) {
                    match answer {
                        Ok(messages) => self.show_messages(messages, older),
                        Err(failure) => {
                            if !older {
                                let revision = self.chat.summary(chat).map(|chat| chat.revision);
                                self.chat.failed = revision.map(|revision| (chat, revision));
                            }
                            self.chat.error = Some(failure);
                        }
                    }
                }
            }
            Request::Open { rid } => {
                if self.chat.opening != Some(rid) {
                    return;
                }
                self.chat.opening = None;
                match answer {
                    Ok(messages) => {
                        self.chat.open = messages.as_ref().map(|messages| messages.chat);
                        self.show_messages(messages, false);
                        self.chat.focus = true;
                    }
                    Err(failure) => self.chat.error = Some(failure),
                }
            }
            Request::Send { chat, text } => {
                self.chat.sending = false;
                if let Err(failure) = answer {
                    self.give_back(chat, text);
                    if self.chat.open == Some(chat) {
                        self.chat.error = Some(failure);
                    } else {
                        let what = self.text("Message not sent", "Mensagem não enviada");
                        let reason = failure.reason(self.language());
                        self.show_toast(format!("{what}: {reason}"), 2);
                    }
                }
            }
        }
        self.render_chat();
    }

    /// A text that did not arrive goes back to its field, before what was written meanwhile.
    fn give_back(&mut self, chat: u64, text: String) {
        let join = |later: &str| match later {
            "" => text.clone(),
            later => format!("{text} {later}"),
        };
        if self.chat.open == Some(chat) {
            let ui = self.ui();
            ui.set_chat_draft(join(&ui.get_chat_draft()).into());
        } else {
            let later = self.chat.drafts.remove(&chat).unwrap_or_default();
            self.chat.drafts.insert(chat, join(&later));
        }
    }

    fn show_messages(&mut self, messages: Option<Messages>, older: bool) {
        self.ui().set_chat_grew_above(older);
        self.chat.messages = messages;
        self.chat.failed = None;
        self.chat.error = None;
    }

    pub(super) fn render_chat(&mut self) {
        let language = self.language();
        let ui = self.ui();
        ui.set_chat_unread(self.chat.chats.iter().filter(|chat| chat.unread).count() as i32);
        if !self.window_visible || ui.get_page() != page::CHAT {
            return;
        }
        let rows = self.chat.chats.iter().map(|chat| ChatRow {
            id: chat.id.to_string().into(),
            name: chat.name.clone().into(),
            private: chat.rid.is_some(),
            unread: chat.unread,
            selected: self.chat.open == Some(chat.id),
        });
        update_model(&self.models.chat_rows, rows.collect());
        let open = self.chat.open.and_then(|id| self.chat.summary(id));
        let messages = self.chat.messages.as_ref().filter(|_| open.is_some());
        let lines = messages.map(|m| lines(language, &m.entries));
        update_model(&self.models.chat_lines, lines.unwrap_or_default());
        let waits = self.chat.opening.is_some() || self.chat.reading.is_some();
        ui.set_chat(ChatState {
            id: open
                .map(|chat| chat.id.to_string())
                .unwrap_or_default()
                .into(),
            name: open
                .map(|chat| chat.name.clone())
                .unwrap_or_default()
                .into(),
            private: open.is_some_and(|chat| chat.rid.is_some()),
            more: messages.is_some_and(|m| m.more),
            loading: waits && self.chat.error.is_none(),
            sending: self.chat.sending,
            can_send: open.is_some() && self.chat_is_live(),
            can_retry: self.chat.failed.is_some(),
            error: match &self.chat.error {
                Some(failure) => failure.reason(language).into(),
                None => SharedString::new(),
            },
        });
        if self.chat.focus && ui.get_chat().can_send {
            ui.set_chat_focus_counter(ui.get_chat_focus_counter().wrapping_add(1));
            self.chat.focus = false;
        }
    }
}

fn author(language: Language, message: &ChatEntry) -> String {
    match &message.name {
        _ if message.own => pick(language, "You", "Você").into(),
        Some(name) => display_name(name),
        None => pick(language, "Former member", "Ex-membro").into(),
    }
}

/// The line breaks stay. Other characters without a picture could hide a part of the text.
fn shown_text(language: Language, message: &ChatEntry) -> String {
    if message.deleted {
        return pick(language, "Message deleted", "Mensagem apagada").into();
    }
    let lines: Vec<_> = message.text.lines().map(strip_display_controls).collect();
    lines.join("\n")
}

fn lines(language: Language, entries: &[ChatEntry]) -> Vec<ChatLine> {
    let mut shown = Vec::new();
    let mut previous_day = None;
    let mut previous_author = None;
    for message in entries {
        let notice = match message.kind {
            ChatEntryKind::Text => None,
            ChatEntryKind::Created => Some(pick(language, "created the chat", "criou o chat")),
            ChatEntryKind::Joined => Some(pick(language, "joined", "entrou")),
            ChatEntryKind::Left => Some(pick(language, "left", "saiu")),
            ChatEntryKind::Other => continue,
        };
        let timestamp = UNIX_EPOCH + Duration::from_millis(message.sent_ms);
        let (time, date, day) = local_time(timestamp);
        let separator = if previous_day == Some(day) {
            String::new()
        } else {
            previous_author = None;
            day_text(language, timestamp)
        };
        previous_day = Some(day);
        let speaker = author(language, message);
        let quoted = message.reply_to.filter(|_| !message.deleted).map(|id| {
            match entries.binary_search_by_key(&id, |m| m.id) {
                Ok(at) => {
                    let text = shown_text(language, &entries[at]).replace('\n', " ");
                    let text: String = text.chars().take(MAX_QUOTE).collect();
                    format!("{}: {text}", author(language, &entries[at]))
                }
                Err(_) => pick(language, "Earlier message", "Mensagem anterior").into(),
            }
        });
        let same_author = previous_author == Some(message.author);
        previous_author = notice.is_none().then_some(message.author);
        let edited = if message.edited && !message.deleted {
            pick(language, "edited", "editada")
        } else {
            ""
        };
        let time = time.get(..5).unwrap_or(&time);
        shown.push(ChatLine {
            notice: notice.is_some(),
            author: match notice {
                None if !same_author => speaker.clone().into(),
                _ => SharedString::new(),
            },
            own: message.own,
            muted: message.deleted,
            quote: quoted.unwrap_or_default().into(),
            content: match notice {
                Some(what) => format!("{speaker} {what}").into(),
                None => shown_text(language, message).into(),
            },
            speaker: speaker.into(),
            time_text: format!("{edited} {time}").trim_start().into(),
            full_date: format!("{date} {time}").into(),
            separator: separator.into(),
        });
    }
    shown
}
