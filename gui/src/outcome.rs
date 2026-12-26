//! What the window says when a command did not work.

use crate::backend::client::ClientError;
use crate::backend::format::display_name;
use crate::labels::{self, capitalized, pick};
use crate::preferences::Language;
use crate::service_text::{explain, Reason};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The service answered with this code.
    Refused(u32),
    /// The command may still end in the service.
    Timeout,
    Unreachable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub cause: Cause,
    /// English, as the service wrote it. The history keeps it, because the language can change.
    pub text: String,
}

impl From<&ClientError> for Failure {
    fn from(error: &ClientError) -> Self {
        let (cause, text) = match error {
            ClientError::Daemon { code, message } => (Cause::Refused(*code), message.clone()),
            ClientError::Timeout => (Cause::Timeout, error.to_string()),
            ClientError::UntrustedServer { .. } => (
                Cause::Unreachable,
                labels::untrusted_daemon(Language::En).to_string(),
            ),
            other => (Cause::Unreachable, other.to_string()),
        };
        Self { cause, text }
    }
}

impl Failure {
    /// The command may have worked, or may still work, so nothing may claim a failure. Not only
    /// the window stops waiting: the service gives up on the server before that, and says so.
    pub fn undecided(&self, command: NetworkCommand) -> bool {
        let sent = self.sent();
        match (self.cause, command) {
            (Cause::Timeout, _) => true,
            (Cause::Refused(504), NetworkCommand::Create) => sent,
            (Cause::Refused(409), NetworkCommand::Create) => self.created_elsewhere(),
            (Cause::Refused(500), NetworkCommand::Join) => {
                self.text.contains("timeout while joining the network")
            }
            (Cause::Refused(503), NetworkCommand::Leave | NetworkCommand::Delete) => {
                sent && self
                    .text
                    .contains("did not confirm that this device left: Err(")
            }
            _ => false,
        }
    }

    /// The server may have the new name of this device already.
    fn rename_undecided(&self) -> bool {
        self.cause == Cause::Timeout
            || (self.sent() && self.text.contains("did not confirm the new name"))
    }

    /// False when the text says that the request did not reach the server.
    fn sent(&self) -> bool {
        // The same codes also cover a request that was never sent, because the login failed. "The
        // server ended the session" is not here: it can also come after the request was sent.
        const NEVER_SENT: [&str; 6] = [
            "TCP connection failed",
            "the VPN was turned off",
            "the server refused",
            "the identity file",
            "There is no control connection",
            "the control session changed",
        ];
        !NEVER_SENT.iter().any(|part| self.text.contains(part))
    }

    /// The server has the new network, but the service could not add it to its list.
    fn created_elsewhere(&self) -> bool {
        self.text.starts_with("The server created the network, but")
    }

    pub fn reason(&self, language: Language) -> String {
        explain(language, &self.text).text
    }

    /// The peer has no link any more, which is what a disconnect asks for.
    pub fn already_closed(&self) -> bool {
        self.cause == Cause::Refused(404)
    }

    /// The service cannot leave the network without deleting it.
    pub fn needs_delete(&self) -> bool {
        self.cause == Cause::Refused(423)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PowerMessage {
    pub title: &'static str,
    pub body: String,
    /// The command may still work, so the text must not claim a failure.
    pub undecided: bool,
    /// The message is about a VPN that did not turn on or off. It is old news once it has.
    pub until_powered: Option<bool>,
}

pub fn power_failed(language: Language, on: bool, failure: &Failure) -> PowerMessage {
    let still = pick(
        language,
        "The service has not finished yet. The window shows the result when it comes.",
        "O serviço ainda não terminou. A janela mostra o resultado quando ele chegar.",
    );
    let (title, body, undecided) = match (on, failure.cause) {
        (true, Cause::Timeout) => (
            pick(language, "Still turning on", "Ainda ligando"),
            still.to_string(),
            true,
        ),
        (false, Cause::Timeout) => (
            pick(language, "Still turning off", "Ainda desligando"),
            still.to_string(),
            true,
        ),
        // The daemon turned the VPN off, and only the choice was not stored.
        (false, Cause::Refused(500)) => (
            pick(language, "The VPN is off", "A VPN foi desligada"),
            pick(
                language,
                "The choice was not saved. The VPN can come back when the service restarts.",
                "A escolha não foi salva. A VPN pode voltar quando o serviço reiniciar.",
            )
            .to_string(),
            false,
        ),
        (true, _) => (
            pick(
                language,
                "Couldn't turn the VPN on",
                "Não foi possível ligar a VPN",
            ),
            capitalized(&failure.reason(language)),
            false,
        ),
        (false, _) => (
            pick(
                language,
                "Couldn't turn the VPN off",
                "Não foi possível desligar a VPN",
            ),
            capitalized(&failure.reason(language)),
            false,
        ),
    };
    // After the code 500 the VPN is off as asked, and the message is still true then.
    let reached = !on && failure.cause == Cause::Refused(500);
    PowerMessage {
        title,
        body,
        undecided,
        until_powered: (!reached).then_some(on),
    }
}

/// The VPN was turned off to sign in again, and did not come back.
pub fn power_cycle_failed(language: Language, failure: &Failure) -> PowerMessage {
    PowerMessage {
        title: pick(language, "The VPN is off now", "A VPN está desligada agora"),
        body: capitalized(&failure.reason(language)),
        undecided: false,
        until_powered: Some(true),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkCommand {
    Join,
    Create,
    Leave,
    Delete,
}

pub fn network_failed(
    language: Language,
    command: NetworkCommand,
    name: &str,
    failure: &Failure,
) -> String {
    if command == NetworkCommand::Create && failure.created_elsewhere() {
        return match language {
            Language::PtBr => format!("O servidor criou {name}, mas ela ainda não está na sua lista. Entre nela com a mesma senha."),
            _ => format!("The server created {name}, but it is not in your list yet. Join it with the same password."),
        };
    }
    if failure.undecided(command) {
        return pick(
            language,
            "The server has not answered yet. It may still finish: check the list before you try again.",
            "O servidor ainda não respondeu. O pedido ainda pode terminar: confira a lista antes de tentar de novo.",
        )
        .to_string();
    }
    let explained = explain(language, &failure.text);
    // These say it all, and repeating the name of the network would only make them longer.
    if matches!(
        explained.reason,
        Some(
            Reason::WrongPassword | Reason::NoSuchNetwork | Reason::NameTaken | Reason::NetworkFull
        )
    ) {
        return explained.text;
    }
    let what = match (command, language) {
        (NetworkCommand::Join, Language::PtBr) => format!("Não foi possível entrar em {name}."),
        (NetworkCommand::Join, _) => format!("Couldn't join {name}."),
        (NetworkCommand::Create, Language::PtBr) => format!("Não foi possível criar {name}."),
        (NetworkCommand::Create, _) => format!("Couldn't create {name}."),
        (NetworkCommand::Leave, Language::PtBr) => format!("Não foi possível sair de {name}."),
        (NetworkCommand::Leave, _) => format!("Couldn't leave {name}."),
        (NetworkCommand::Delete, Language::PtBr) => format!("O servidor não excluiu {name}."),
        (NetworkCommand::Delete, _) => format!("The server did not delete {name}."),
    };
    if explained.reason == Some(Reason::LastAdministrator) {
        return what;
    }
    format!("{what} {}", capitalized(&explained.text))
}

/// What to say about a new name that was not confirmed, and if the server can have it anyway.
pub fn rename_failed(language: Language, failure: &Failure) -> (String, bool) {
    if failure.rename_undecided() {
        let text = pick(
            language,
            "The server has not confirmed the new name. It may have it already: send the name again to be sure.",
            "O servidor não confirmou o novo nome. Ele pode já ter mudado: envie o nome de novo para ter certeza.",
        );
        return (text.to_string(), true);
    }
    let reason = capitalized(&failure.reason(language));
    if failure.text.starts_with("The server has the new name, but") {
        return (reason, false);
    }
    let what = pick(
        language,
        "Couldn't change the name.",
        "Não foi possível trocar o nome.",
    );
    (format!("{what} {reason}"), false)
}

/// The limits that the daemon applies to the name of this device.
pub fn invalid_device_name(language: Language, name: &str) -> Option<String> {
    if display_name(name).trim().is_empty() {
        return Some(pick(language, "Enter a name.", "Digite um nome.").to_string());
    }
    name_limit(language, name)
}

fn name_limit(language: Language, name: &str) -> Option<String> {
    // The service counts as Windows does, where some characters take two places.
    (name.encode_utf16().count() > 64 || name.chars().any(char::is_control)).then(|| {
        pick(
            language,
            "The name can have up to 64 characters.",
            "O nome pode ter até 64 caracteres.",
        )
        .to_string()
    })
}

/// The limits that the daemon applies, checked before the password leaves the window.
pub fn invalid_network_request(
    language: Language,
    name: &str,
    new_password: Option<&str>,
) -> Option<String> {
    if name.trim().is_empty() {
        return Some(
            pick(
                language,
                "Enter the name of the network.",
                "Digite o nome da rede.",
            )
            .to_string(),
        );
    }
    if let Some(problem) = name_limit(language, name) {
        return Some(problem);
    }
    if new_password.is_some_and(|password| password.len() < 6) {
        return Some(
            pick(
                language,
                "The password must have at least 6 characters.",
                "A senha precisa de pelo menos 6 caracteres.",
            )
            .to_string(),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(code: u32, text: &str) -> Failure {
        Failure {
            cause: Cause::Refused(code),
            text: text.to_string(),
        }
    }

    #[test]
    fn a_timeout_never_claims_a_failure() {
        let late = Failure::from(&ClientError::Timeout);
        for language in [Language::En, Language::PtBr] {
            for on in [true, false] {
                assert!(power_failed(language, on, &late).undecided);
            }
            let text = network_failed(language, NetworkCommand::Join, "casa", &late);
            assert!(!text.contains("Couldn't") && !text.contains("possível"));
        }
    }

    #[test]
    fn a_choice_that_was_not_saved_is_not_a_failed_power_off() {
        let failure = refused(500, "the VPN was turned off, but the choice was not saved");
        assert_eq!(
            power_failed(Language::En, false, &failure).title,
            "The VPN is off"
        );
        assert_eq!(
            power_failed(Language::En, true, &failure).title,
            "Couldn't turn the VPN on"
        );
    }

    #[test]
    fn a_refused_join_says_one_thing() {
        let wrong = refused(
            503,
            "The network could not be joined: control session failed: the server refused the SH proof: wrong password",
        );
        assert_eq!(
            network_failed(Language::PtBr, NetworkCommand::Join, "casa", &wrong),
            "Senha incorreta."
        );
        let off = refused(409, "the VPN is off");
        assert_eq!(
            network_failed(Language::PtBr, NetworkCommand::Join, "casa", &off),
            "Não foi possível entrar em casa. A VPN está desligada"
        );
        assert!(
            !network_failed(Language::En, NetworkCommand::Join, "casa", &off).contains("password")
        );
    }

    #[test]
    fn a_lost_service_never_shows_an_empty_path() {
        let lost = Failure::from(&ClientError::Lost {
            reason: "early eof".into(),
        });
        assert_eq!(
            lost.reason(Language::En),
            "The VPN service stopped answering."
        );
    }

    #[test]
    fn the_limits_of_the_service_are_checked_first() {
        let check = |name: &str, password| invalid_network_request(Language::En, name, password);
        assert_eq!(check("casa", Some("123456")), None);
        assert_eq!(check("casa", None), None);
        assert!(check("casa", Some("12345")).is_some());
        assert!(check(&"é".repeat(64), None).is_none());
        assert!(check(&"é".repeat(65), None).is_some());
        assert!(check("a\u{7}b", None).is_some());
        assert!(check(&"\u{1f600}".repeat(32), None).is_none());
        assert!(check(&"\u{1f600}".repeat(33), None).is_some());
        for blank in ["", "  ", "\t"] {
            assert_eq!(
                check(blank, Some("123456")).as_deref(),
                Some("Enter the name of the network.")
            );
        }
    }

    #[test]
    fn a_result_that_the_service_could_not_confirm_is_not_a_failure() {
        let create = refused(
            504,
            "The server did not confirm the new network in time; it may have been created anyway: control session failed: timeout while waiting",
        );
        let leave = refused(
            503,
            "The server did not confirm that this device left: Err(Session(\"timeout while waiting for the confirmation\"))",
        );
        for (command, failure) in [
            (NetworkCommand::Create, &create),
            (NetworkCommand::Leave, &leave),
            (NetworkCommand::Delete, &leave),
        ] {
            assert!(failure.undecided(command));
            for language in [Language::En, Language::PtBr] {
                let text = network_failed(language, command, "casa", failure);
                assert!(!text.contains("Couldn't") && !text.contains("possível"));
                assert!(!text.contains("Err("), "{text}");
            }
        }
        let never_sent = refused(
            504,
            "The server did not confirm the new network in time; it may have been created anyway: TCP connection failed: Network is unreachable (os error 101)",
        );
        assert!(!never_sent.undecided(NetworkCommand::Create));
        let no_session = refused(
            503,
            "The server did not confirm that this device left: Err(There is no control connection)",
        );
        assert!(!no_session.undecided(NetworkCommand::Leave));
        let created = refused(409, "The server created the network, but the control session changed before it was registered here; it appears again when you join it");
        assert!(created.undecided(NetworkCommand::Create));
        let text = network_failed(Language::En, NetworkCommand::Create, "casa", &created);
        assert!(text.starts_with("The server created casa") && text.contains("Join it"));
        let ended = refused(
            503,
            "The server did not confirm that this device left: Err(control session failed: the server ended the session: Closed)",
        );
        assert!(ended.undecided(NetworkCommand::Leave) && ended.undecided(NetworkCommand::Delete));
        let in_use = refused(
            409,
            "the id derived from 'a' is already in use by the network 'b'",
        );
        assert!(!in_use.undecided(NetworkCommand::Create));
        let joining = refused(
            500,
            "control session failed: timeout while joining the network",
        );
        assert!(joining.undecided(NetworkCommand::Join));
        let forbidden = refused(
            503,
            "The server did not confirm that this device left: Ok(Refused(Forbidden))",
        );
        assert!(!forbidden.undecided(NetworkCommand::Leave));
        assert_eq!(
            network_failed(Language::En, NetworkCommand::Leave, "casa", &forbidden),
            "Couldn't leave casa. The server does not allow this."
        );
    }
}
