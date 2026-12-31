//! Portuguese text for the English messages of the service.
//!
//! The service answers in English only. `service_text_pt.tsv` gives the Portuguese text of each
//! message, where `{}` stands for a variable part. A test of the root crate compares the table
//! with the source of the service.

use std::sync::LazyLock;

use crate::preferences::Language;

const TABLE: &str = include_str!("service_text_pt.tsv");
/// Much more than any reason of the service. A longer text is shown as it is.
const MAX_TEXT: usize = 2048;
/// A reason can hold another reason.
const MAX_DEPTH: usize = 10;

struct Entry {
    english: Vec<&'static str>,
    portuguese: Vec<&'static str>,
    fixed: usize,
}

/// The entries with the most fixed text come first, so that the most exact one wins.
static ENTRIES: LazyLock<Vec<Entry>> = LazyLock::new(|| {
    let mut entries: Vec<Entry> = TABLE
        .lines()
        .filter_map(|line| line.split_once('\t'))
        .map(|(english, portuguese)| {
            let english: Vec<_> = english.split("{}").collect();
            Entry {
                fixed: english.iter().map(|part| part.len()).sum(),
                english,
                portuguese: portuguese.split("{}").collect(),
            }
        })
        .filter(|entry| entry.english.len() == entry.portuguese.len())
        .collect();
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.fixed));
    entries
});

/// Text of the service in the language of the window. An unknown text is shown as it is.
pub fn service_text(language: Language, text: &str) -> String {
    match language {
        Language::En => text.to_string(),
        Language::PtBr if text.len() > MAX_TEXT => text.to_string(),
        Language::PtBr => translate(text, 0).unwrap_or_else(|| text.to_string()),
    }
}

/// A failure that people meet often, with a short text of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    WrongPassword,
    NoSuchNetwork,
    NameTaken,
    LastAdministrator,
    NotRegistered,
    InterfaceFailed,
    ServiceLost,
    ServiceSilent,
    ServerUnreachable,
    NeedsPassword,
    NetworkClosed,
    NotAdministrator,
    NotMember,
    Forbidden,
    ServerSilent,
    MemberSilent,
    NoPath,
    ServerRefusedMember,
    OtherSideRefused,
    ServerClosed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explained {
    pub reason: Option<Reason>,
    pub text: String,
}

/// Fixed parts of the English texts. The server names its codes, so the name of the code is
/// enough where more than one message can carry it. The first part that fits wins.
const KNOWN: [(&str, Reason); 27] = [
    ("wrong password", Reason::WrongPassword),
    (
        "or it cannot be joined without the password",
        Reason::NeedsPassword,
    ),
    (
        "there is no public network with this name",
        Reason::NoSuchNetwork,
    ),
    ("error NotFound", Reason::NoSuchNetwork),
    (
        "the network is closed to new members",
        Reason::NetworkClosed,
    ),
    (
        "the name of the network is already in use",
        Reason::NameTaken,
    ),
    ("error Forbidden", Reason::Forbidden),
    (
        "only an administrator of the network",
        Reason::NotAdministrator,
    ),
    (
        "this device is not a member of the network",
        Reason::NotMember,
    ),
    ("is the last administrator", Reason::LastAdministrator),
    ("has no identity yet", Reason::NotRegistered),
    ("the TAP interface did not open", Reason::InterfaceFailed),
    ("the virtual interface failed", Reason::InterfaceFailed),
    ("the service ended the connection", Reason::ServiceLost),
    ("the service is not available at", Reason::ServiceLost),
    ("the service did not answer in time", Reason::ServiceSilent),
    ("TCP connection failed", Reason::ServerUnreachable),
    (
        "no answer from the server to the heartbeat",
        Reason::ServerSilent,
    ),
    (
        "no valid answer from the server to the heartbeat",
        Reason::ServerSilent,
    ),
    ("no path confirmed the channel", Reason::NoPath),
    ("the time for the relay is over", Reason::NoPath),
    ("the pairing timed out", Reason::MemberSilent),
    (
        "the server refused the connection to the peer",
        Reason::ServerRefusedMember,
    ),
    (
        "the server refused the connection (op 44)",
        Reason::ServerRefusedMember,
    ),
    (
        "the peer refused the direct UDP connection",
        Reason::OtherSideRefused,
    ),
    (
        "the other side refused the connection",
        Reason::OtherSideRefused,
    ),
    // Only a connection to the server ends in this way. Either side can be the one that ended it.
    ("end of the stream between records", Reason::ServerClosed),
];

/// The short text of a frequent failure, else the whole text of the service.
pub fn explain(language: Language, text: &str) -> Explained {
    // This text starts with names that people chose, and a name can hold any of the parts.
    let names_first = text.starts_with("the id derived from '");
    let reason = KNOWN
        .iter()
        .find(|(part, _)| !names_first && text.contains(part))
        .map(|(_, reason)| *reason);
    let Some(known) = reason else {
        return Explained {
            reason,
            text: service_text(language, text),
        };
    };
    let (en, pt) = match known {
        Reason::WrongPassword => ("Wrong password.", "Senha incorreta."),
        Reason::NoSuchNetwork => (
            "This network does not exist. Check the name.",
            "Esta rede não existe. Confira o nome.",
        ),
        Reason::NameTaken => (
            "A network with this name already exists.",
            "Já existe uma rede com esse nome.",
        ),
        Reason::LastAdministrator => (
            "You are the last administrator of this network.",
            "Você é o último administrador desta rede.",
        ),
        Reason::NotRegistered => (
            "This computer is not registered yet. Turn the VPN off and on.",
            "Este computador ainda não foi registrado. Desligue e ligue a VPN.",
        ),
        Reason::InterfaceFailed => (
            "The network interface could not be opened.",
            "Não foi possível abrir a interface de rede.",
        ),
        Reason::ServiceLost => (
            "The VPN service stopped answering.",
            "O serviço da VPN parou de responder.",
        ),
        Reason::ServiceSilent => (
            "The VPN service did not answer in time.",
            "O serviço da VPN não respondeu a tempo.",
        ),
        Reason::ServerUnreachable => (
            "The server could not be reached. Check the internet connection.",
            "Não foi possível contatar o servidor. Confira a conexão com a internet.",
        ),
        // The server gives the same answer for both.
        Reason::NeedsPassword => (
            "This network does not exist, or it only accepts the password.",
            "Esta rede não existe ou só aceita entrada com a senha.",
        ),
        Reason::NetworkClosed => (
            "This network is closed to new members.",
            "Esta rede está fechada para novos membros.",
        ),
        Reason::NotAdministrator => (
            "Only an administrator of the network can do this.",
            "Só um administrador da rede pode fazer isso.",
        ),
        Reason::NotMember => (
            "This device is not a member of the network.",
            "Este dispositivo não é membro da rede.",
        ),
        Reason::Forbidden => (
            "The server does not allow this.",
            "O servidor não permite isso.",
        ),
        Reason::ServerSilent => (
            "The server stopped answering.",
            "O servidor parou de responder.",
        ),
        Reason::MemberSilent => (
            "The other computer did not answer in time.",
            "O outro computador não respondeu a tempo.",
        ),
        Reason::NoPath => (
            "No connection worked, direct or through a relay.",
            "Nenhuma conexão funcionou, nem direta nem por relay.",
        ),
        Reason::ServerRefusedMember => (
            "The server refused the connection to this member.",
            "O servidor recusou a conexão com este membro.",
        ),
        Reason::OtherSideRefused => (
            "The other side refused the connection.",
            "O outro lado recusou a conexão.",
        ),
        Reason::ServerClosed => (
            "The connection to the server was closed.",
            "A conexão com o servidor foi encerrada.",
        ),
    };
    let text = if language == Language::PtBr { pt } else { en };
    Explained {
        reason,
        text: text.to_string(),
    }
}

fn translate(text: &str, depth: usize) -> Option<String> {
    if depth >= MAX_DEPTH || text.is_empty() {
        return None;
    }
    let inner = |part: &str| translate(part, depth + 1).unwrap_or_else(|| part.to_string());
    for entry in ENTRIES.iter() {
        let Some(values) = captures(&entry.english, text) else {
            continue;
        };
        let mut output = String::new();
        for (index, part) in entry.portuguese.iter().enumerate() {
            if index > 0 {
                let value = values[index - 1];
                // A quoted value is a name that a person chose.
                if entry.english[index - 1].ends_with('\'') {
                    output.push_str(value);
                } else {
                    output.push_str(&inner(value));
                }
            }
            output.push_str(part);
        }
        return Some(output);
    }
    // "what failed: why". A part that the table does not have stays as it is.
    let (what, why) = text.split_once(": ")?;
    let known = ENTRIES
        .iter()
        .find(|entry| entry.english.len() == 1 && entry.english[0] == what)
        .map(|entry| entry.portuguese[0]);
    let reason = translate(why, depth + 1);
    if known.is_none() && reason.is_none() {
        return None;
    }
    Some(format!(
        "{}: {}",
        known.unwrap_or(what),
        reason.as_deref().unwrap_or(why)
    ))
}

/// The variable parts of `text`, when it has the fixed parts in this order and nothing else.
fn captures<'a>(fixed: &[&str], text: &'a str) -> Option<Vec<&'a str>> {
    let (first, others) = fixed.split_first()?;
    let mut rest = text.strip_prefix(first)?;
    let Some((last, middle)) = others.split_last() else {
        return rest.is_empty().then(Vec::new);
    };
    rest = rest.strip_suffix(last)?;
    let mut values = Vec::with_capacity(others.len());
    let mut opened_by = *first;
    for part in middle {
        let (value, after) = rest.split_once(part)?;
        if crosses_a_reason(opened_by, value) {
            return None;
        }
        values.push(value);
        rest = after;
        opened_by = part;
    }
    if !last.is_empty() && crosses_a_reason(opened_by, rest) {
        return None;
    }
    values.push(rest);
    Some(values)
}

/// `: ` starts a reason. Text after it belongs to another message, not to a value in the middle
/// of this one. Only a value in quotes or brackets can hold it.
fn crosses_a_reason(opened_by: &str, value: &str) -> bool {
    value.contains(": ") && !opened_by.ends_with(['\'', '('])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pt(text: &str) -> String {
        service_text(Language::PtBr, text)
    }

    #[test]
    fn every_line_of_the_table_is_used() {
        let mut seen = std::collections::BTreeSet::new();
        for line in TABLE.lines() {
            let (english, portuguese) = line.split_once('\t').expect("two columns");
            assert!(!english.is_empty() && !portuguese.is_empty(), "{line}");
            assert!(!portuguese.contains('\t'), "{line}");
            assert_eq!(
                english.matches("{}").count(),
                portuguese.matches("{}").count(),
                "{line}"
            );
            assert!(seen.insert(english), "twice: {english}");
        }
        assert_eq!(ENTRIES.len(), seen.len());
    }

    #[test]
    fn a_message_gets_its_own_translation() {
        for line in TABLE.lines() {
            let (english, portuguese) = line.split_once('\t').expect("two columns");
            assert_eq!(
                pt(&english.replace("{}", "7")),
                portuguese.replace("{}", "7"),
                "{line}"
            );
        }
    }

    #[test]
    fn a_reason_inside_a_message_is_translated_too() {
        assert_eq!(
            pt("The connection could not be started: an attempt to connect to rid 7 is already running"),
            "Falha ao iniciar a conexão: já há uma tentativa de conexão em curso para o rid 7"
        );
        assert_eq!(
            pt("no path confirmed the channel: the time for the relay is over"),
            "nenhum caminho confirmou o canal: prazo do relay excedido"
        );
        assert_eq!(
            pt("The member could not be removed: the control session is not available"),
            "Falha ao remover membro: a sessão de controle não está disponível"
        );
        assert_eq!(pt("Peer 7 — peer closed"), "Par 7 — peer fechou");
    }

    #[test]
    fn a_part_without_a_line_does_not_stop_the_translation() {
        assert_eq!(
            pt("control session failed: OpenSSL I/O error: group: the other side refused the connection"),
            "sessão de controle falhou: erro de I/O do OpenSSL: group: outro lado rejeitou a conexão"
        );
        assert_eq!(
            pt("daemon[503]: the VPN is off"),
            "daemon[503]: a VPN está desligada"
        );
        assert_eq!(
            pt("peer handshake: something else: 9 is already connected"),
            "handshake de peer: something else: 9 is already connected"
        );
    }

    #[test]
    fn a_value_does_not_take_text_of_another_message() {
        assert_eq!(
            pt("peer handshake: peer 9 is already connected"),
            "handshake de peer: o par 9 já está conectado"
        );
        assert_eq!(
            pt("network interface 'a: b' not found"),
            "interface de rede 'a: b' não encontrada"
        );
    }

    #[test]
    fn a_name_in_quotes_stays_as_it_is() {
        assert_eq!(
            pt("Joined network 'invalid name'"),
            "Entrou na rede 'invalid name' com sucesso"
        );
    }

    #[test]
    fn an_unknown_text_and_the_english_window_show_the_original() {
        assert_eq!(pt("something new: 12"), "something new: 12");
        assert_eq!(pt("a VPN está desligada"), "a VPN está desligada");
        assert_eq!(pt(""), "");
        assert_eq!(
            service_text(Language::En, "the VPN is off"),
            "the VPN is off"
        );
        assert_eq!(pt("the VPN is off"), "a VPN está desligada");
    }

    #[test]
    fn frequent_failures_have_a_short_text() {
        let join = "The network could not be joined: control session failed: ";
        for (text, reason, portuguese) in [
            (
                format!("{join}the server refused the SH proof: wrong password"),
                Reason::WrongPassword,
                "Senha incorreta.",
            ),
            (
                format!("{join}the server refused: there is no public network with this name"),
                Reason::NoSuchNetwork,
                "Esta rede não existe. Confira o nome.",
            ),
            (
                format!("{join}the server refused: the network is closed to new members"),
                Reason::NetworkClosed,
                "Esta rede está fechada para novos membros.",
            ),
            (
                "The member was not removed: the server refused: only an administrator of the network can do this".to_string(),
                Reason::NotAdministrator,
                "Só um administrador da rede pode fazer isso.",
            ),
            (
                "The server refused to create the network: the name of the network is already in use".to_string(),
                Reason::NameTaken,
                "Já existe uma rede com esse nome.",
            ),
            (
                "transport: read from the server: end of the stream between records".to_string(),
                Reason::ServerClosed,
                "A conexão com o servidor foi encerrada.",
            ),
        ] {
            let explained = explain(Language::PtBr, &text);
            assert_eq!(explained.reason, Some(reason), "{text}");
            assert_eq!(explained.text, portuguese);
            assert!(!explain(Language::En, &text).text.contains("SH"));
        }
        let other = explain(Language::PtBr, "the VPN is off");
        assert_eq!(other.reason, None);
        assert_eq!(other.text, "a VPN está desligada");
    }

    #[test]
    fn a_hostile_text_ends_quickly() {
        let nested = "peer handshake: ".repeat(100);
        assert!(pt(&nested).starts_with("handshake de peer: "));
        let long = "x".repeat(MAX_TEXT + 1);
        assert_eq!(pt(&long), long);
        assert_eq!(pt("'é' — ç: \u{0}"), "'é' — ç: \u{0}");
    }
}
