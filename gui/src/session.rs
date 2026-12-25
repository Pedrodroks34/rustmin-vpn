//! The state of the VPN in one typed value. The window, the tray, the mark and the notices are
//! all built from it, so they cannot disagree.

use crate::backend::types::{DaemonAvailability, DaemonSnapshot};
use crate::backend::wire::ControlPhase;
use crate::labels::{self, pick};
use crate::preferences::Language;
use crate::presenter::{vpn_status_of, VpnStatus};
use crate::service_text::explain;

pub const START_COMMAND: &str = "sudo systemctl start rustmin-vpn";
pub const GROUP_COMMAND: &str = "sudo usermod -aG rustmin-vpn \"$USER\"";
/// Shows the groups of the running session, which can be older than the account database.
pub const GROUPS_COMMAND: &str = "id -nG";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionState {
    Loading,
    ServiceStopped,
    ServiceRefused,
    /// The user is in the group `rustmin-vpn`, but this session started before and needs a new login.
    SessionWithoutGroup,
    ServiceSilent,
    ServiceFaulty,
    ServiceUntrusted,
    Off,
    TurningOn,
    TurningOff,
    /// The VPN is wanted, but the last attempt to open it failed. The service tries again.
    StartFailed,
    NotRegistered,
    SigningIn,
    Reconnecting,
    /// The last login failed. The service has already planned the next one.
    Waiting,
    IdentityTaken,
    /// An older service that does not say what it does next.
    SignInFailed,
    /// An older service without a network.
    NoNetwork,
    Online,
}

/// Indexes of `Theme.tone`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Good = 0,
    Warning = 1,
    Bad = 2,
    Info = 3,
    Neutral = 4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    None,
    TurnOn,
    TurnOff,
    /// Off and on again. It closes every connection, so the window asks first.
    PowerCycle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeText {
    pub tone: Tone,
    pub title: String,
    pub detail: String,
    pub action: Action,
    pub action_label: String,
}

/// Why the service cannot be used, and what the person can do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProblemText {
    pub title: String,
    pub body: String,
    pub command: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub state: SessionState,
    /// The English text of the service.
    pub reason: Option<String>,
    pub powered: bool,
    /// The user wants the VPN on, even while the service cannot open the interface.
    pub wanted: bool,
    pub vip: Option<String>,
}

impl SessionState {
    pub const ALL: [Self; 19] = [
        Self::Loading,
        Self::ServiceStopped,
        Self::ServiceRefused,
        Self::SessionWithoutGroup,
        Self::ServiceSilent,
        Self::ServiceFaulty,
        Self::ServiceUntrusted,
        Self::Off,
        Self::TurningOn,
        Self::TurningOff,
        Self::StartFailed,
        Self::NotRegistered,
        Self::SigningIn,
        Self::Reconnecting,
        Self::Waiting,
        Self::IdentityTaken,
        Self::SignInFailed,
        Self::NoNetwork,
        Self::Online,
    ];

    /// `was_online` says that this window has seen a session since the VPN was turned on.
    pub fn of(snap: &DaemonSnapshot, was_online: bool) -> Self {
        match snap.availability {
            DaemonAvailability::Ready => {}
            DaemonAvailability::Loading => return Self::Loading,
            DaemonAvailability::NoDaemon => return Self::ServiceStopped,
            DaemonAvailability::NeedsPrivilege => return Self::ServiceRefused,
            DaemonAvailability::NeedsNewSession => return Self::SessionWithoutGroup,
            DaemonAvailability::Unavailable => return Self::ServiceSilent,
            DaemonAvailability::Error => return Self::ServiceFaulty,
            DaemonAvailability::UntrustedServer => return Self::ServiceUntrusted,
        }
        match vpn_status_of(snap) {
            VpnStatus::Loading | VpnStatus::NoDaemon => Self::Loading,
            VpnStatus::Off => Self::Off,
            VpnStatus::TurningOn if snap.powered => Self::SigningIn,
            VpnStatus::TurningOn => match snap.vpn.error.as_deref() {
                Some(reason) if reason.contains("has no identity yet") => Self::NotRegistered,
                Some(_) => Self::StartFailed,
                None => Self::TurningOn,
            },
            VpnStatus::SigningIn if was_online => Self::Reconnecting,
            VpnStatus::SigningIn => Self::SigningIn,
            VpnStatus::Failed => match snap.vpn.control {
                ControlPhase::Waiting => Self::Waiting,
                ControlPhase::Replaced => Self::IdentityTaken,
                _ => Self::SignInFailed,
            },
            VpnStatus::NoNetwork => Self::NoNetwork,
            VpnStatus::Online => Self::Online,
        }
    }

    /// The coarse state, which selects the approved mark.
    pub fn status(self) -> VpnStatus {
        match self {
            Self::Loading => VpnStatus::Loading,
            Self::ServiceStopped
            | Self::ServiceRefused
            | Self::SessionWithoutGroup
            | Self::ServiceSilent
            | Self::ServiceFaulty
            | Self::ServiceUntrusted => VpnStatus::NoDaemon,
            Self::Off | Self::TurningOff => VpnStatus::Off,
            Self::TurningOn => VpnStatus::TurningOn,
            Self::SigningIn | Self::Reconnecting => VpnStatus::SigningIn,
            Self::StartFailed
            | Self::NotRegistered
            | Self::Waiting
            | Self::IdentityTaken
            | Self::SignInFailed => VpnStatus::Failed,
            Self::NoNetwork => VpnStatus::NoNetwork,
            Self::Online => VpnStatus::Online,
        }
    }

    /// The service answers this window.
    pub fn service_answers(self) -> bool {
        !matches!(self.status(), VpnStatus::Loading | VpnStatus::NoDaemon)
    }

    /// The state is expected to change by itself in a moment.
    pub fn busy(self) -> bool {
        matches!(
            self,
            Self::Loading
                | Self::TurningOn
                | Self::TurningOff
                | Self::SigningIn
                | Self::Reconnecting
        )
    }

    pub fn tone(self) -> Tone {
        match self {
            Self::Online => Tone::Good,
            Self::Loading | Self::Off | Self::TurningOff => Tone::Neutral,
            Self::NoNetwork => Tone::Info,
            Self::TurningOn
            | Self::SigningIn
            | Self::Reconnecting
            | Self::Waiting
            | Self::StartFailed
            | Self::NotRegistered
            | Self::SessionWithoutGroup
            | Self::ServiceSilent => Tone::Warning,
            Self::ServiceStopped
            | Self::ServiceRefused
            | Self::ServiceFaulty
            | Self::ServiceUntrusted
            | Self::IdentityTaken
            | Self::SignInFailed => Tone::Bad,
        }
    }

    pub fn label(self, language: Language) -> &'static str {
        let (en, pt) = match self {
            Self::Loading => ("Loading", "Carregando"),
            Self::ServiceStopped => ("Service stopped", "Serviço parado"),
            Self::ServiceRefused => ("No permission", "Sem permissão"),
            Self::SessionWithoutGroup => ("Log in again", "Entre de novo"),
            Self::ServiceSilent => ("Service not answering", "Serviço sem resposta"),
            Self::ServiceFaulty => ("Service error", "Erro no serviço"),
            Self::ServiceUntrusted => ("Unknown service", "Serviço desconhecido"),
            Self::Off => ("Off", "Desligada"),
            Self::TurningOn => ("Turning on", "Ligando"),
            Self::TurningOff => ("Turning off", "Desligando"),
            Self::StartFailed => ("Couldn't start", "Não ligou"),
            Self::NotRegistered => ("Not registered", "Sem registro"),
            Self::SigningIn => ("Connecting to the server", "Conectando ao servidor"),
            Self::Reconnecting => ("Reconnecting", "Reconectando"),
            Self::Waiting => ("No server", "Sem servidor"),
            Self::IdentityTaken => ("Used elsewhere", "Em uso em outro lugar"),
            Self::SignInFailed => ("Connection failed", "Falha na conexão"),
            Self::NoNetwork => ("No network", "Sem rede"),
            Self::Online => ("Online", "Online"),
        };
        pick(language, en, pt)
    }

    /// The first field of the status bar.
    pub fn server_line(self, language: Language) -> &'static str {
        let (en, pt) = match self {
            Self::Online => ("Server: connected", "Servidor: conectado"),
            Self::SigningIn => ("Server: connecting", "Servidor: conectando"),
            Self::Reconnecting => ("Server: reconnecting", "Servidor: reconectando"),
            Self::Waiting => (
                "Server: not reachable, trying again",
                "Servidor: sem contato, tentando de novo",
            ),
            Self::IdentityTaken => (
                "Server: identity used on another device",
                "Servidor: identidade em uso em outro dispositivo",
            ),
            Self::SignInFailed => ("Server: connection failed", "Servidor: falha na conexão"),
            Self::NoNetwork => (
                "Server: no session (join a network)",
                "Servidor: sem sessão (entre em uma rede)",
            ),
            Self::Off => ("VPN is off", "VPN desligada"),
            Self::TurningOn => ("Turning the VPN on", "Ligando a VPN"),
            Self::TurningOff => ("Turning the VPN off", "Desligando a VPN"),
            Self::StartFailed => ("The VPN did not start", "A VPN não ligou"),
            Self::NotRegistered => ("Not registered", "Sem registro"),
            Self::Loading => ("Loading", "Carregando"),
            Self::ServiceStopped
            | Self::ServiceRefused
            | Self::SessionWithoutGroup
            | Self::ServiceSilent
            | Self::ServiceFaulty
            | Self::ServiceUntrusted => ("VPN service unavailable", "Serviço da VPN indisponível"),
        };
        pick(language, en, pt)
    }

    pub fn problem(self, language: Language) -> Option<ProblemText> {
        let (title, body, command) = match self {
            Self::ServiceStopped => (
                pick(language, "The VPN service is stopped", "O serviço da VPN está parado"),
                pick(
                    language,
                    "Start it with this command. The window connects by itself.",
                    "Inicie com este comando. A janela se conecta sozinha.",
                ),
                START_COMMAND,
            ),
            Self::ServiceRefused => (
                pick(
                    language,
                    "Your user has no access to the VPN service",
                    "Seu usuário não tem acesso ao serviço da VPN",
                ),
                pick(
                    language,
                    "Only members of the group rustmin-vpn can control the VPN. Add your user with this command, then log out and in again.",
                    "Só membros do grupo rustmin-vpn podem controlar a VPN. Adicione seu usuário com este comando, depois saia da sessão e entre de novo.",
                ),
                GROUP_COMMAND,
            ),
            Self::SessionWithoutGroup => (
                pick(
                    language,
                    "Log out and in again to use the VPN",
                    "Saia da sessão e entre de novo para usar a VPN",
                ),
                pick(
                    language,
                    "Your user is already in the group rustmin-vpn, but a session keeps the groups it had when it started. Log out and in again, or restart the computer. This command shows the groups of this session.",
                    "Seu usuário já está no grupo rustmin-vpn, mas uma sessão mantém os grupos que tinha ao iniciar. Saia da sessão e entre de novo, ou reinicie o computador. Este comando mostra os grupos desta sessão.",
                ),
                GROUPS_COMMAND,
            ),
            Self::ServiceSilent => (
                pick(
                    language,
                    "The VPN service did not answer",
                    "O serviço da VPN não respondeu",
                ),
                pick(
                    language,
                    "It may be busy. The window keeps trying.",
                    "Ele pode estar ocupado. A janela continua tentando.",
                ),
                "",
            ),
            Self::ServiceFaulty => (
                pick(
                    language,
                    "The VPN service answered with an error",
                    "O serviço da VPN respondeu com um erro",
                ),
                pick(
                    language,
                    "The window and the service may have different versions. Restart the service after an update.",
                    "A janela e o serviço podem ter versões diferentes. Reinicie o serviço depois de uma atualização.",
                ),
                "",
            ),
            Self::ServiceUntrusted => (
                pick(
                    language,
                    "This is not the VPN service",
                    "Este não é o serviço da VPN",
                ),
                labels::untrusted_daemon(language),
                "",
            ),
            _ => return None,
        };
        Some(ProblemText {
            title: title.into(),
            body: body.into(),
            command,
        })
    }
}

impl Session {
    /// The state while a power command of the user waits for its result.
    pub fn with_request(mut self, power_on: Option<bool>) -> Self {
        if let Some(on) = power_on {
            if self.state.service_answers() {
                self.state = if on {
                    SessionState::TurningOn
                } else {
                    SessionState::TurningOff
                };
                self.reason = None;
            }
        }
        self
    }

    pub fn can_toggle(&self) -> bool {
        self.state.service_answers()
    }

    /// Why nobody can join or create a network now. Empty when it is possible.
    pub fn blocked(&self, language: Language) -> &'static str {
        if !self.state.service_answers() {
            pick(
                language,
                "The VPN service is not available",
                "O serviço da VPN não está disponível",
            )
        } else if !self.powered {
            pick(language, "Turn the VPN on first", "Ligue a VPN primeiro")
        } else {
            ""
        }
    }

    /// The address is valid only while the interface is open.
    pub fn address(&self) -> Option<&str> {
        self.vip.as_deref().filter(|_| self.powered)
    }

    /// One sentence that completes the label. Empty when the label says it all.
    pub fn hint(&self, language: Language) -> String {
        let fixed = match self.state {
            SessionState::Online => {
                pick(language, "Connected to the server", "Conectado ao servidor")
            }
            SessionState::Off => pick(language, "The VPN is off", "A VPN está desligada"),
            SessionState::TurningOn => pick(
                language,
                "The first time, the server registers this computer, which can take a minute.",
                "Na primeira vez, o servidor registra este computador, o que pode levar um minuto.",
            ),
            SessionState::NoNetwork => pick(
                language,
                "The VPN is on. Join a network to sign in to the server.",
                "A VPN está ligada. Entre em uma rede para conectar ao servidor.",
            ),
            SessionState::Reconnecting => pick(
                language,
                "The connection to the server was lost. A new login is running.",
                "A conexão com o servidor caiu. Um novo acesso está em andamento.",
            ),
            _ => {
                return self
                    .state
                    .problem(language)
                    .map(|problem| problem.title)
                    .or_else(|| self.notice(language).map(|n| join(&n.title, &n.detail)))
                    .unwrap_or_default()
            }
        };
        fixed.to_string()
    }

    fn reason_text(&self, language: Language) -> String {
        self.reason
            .as_deref()
            .map(|reason| labels::capitalized(&explain(language, reason).text))
            .unwrap_or_default()
    }

    /// What the person should know, with the action that helps.
    pub fn notice(&self, language: Language) -> Option<NoticeText> {
        let keeps_trying = pick(
            language,
            "The service keeps trying by itself.",
            "O serviço tenta de novo sozinho.",
        );
        let turn_off = pick(language, "Turn off", "Desligar");
        let (tone, title, detail, action, action_label) = match self.state {
            SessionState::Off => (
                Tone::Info,
                pick(language, "The VPN is off", "A VPN está desligada"),
                pick(
                    language,
                    "Turn it on to connect to your networks.",
                    "Ligue para se conectar às suas redes.",
                )
                .to_string(),
                Action::TurnOn,
                pick(language, "Turn on", "Ligar"),
            ),
            SessionState::StartFailed => (
                Tone::Warning,
                pick(
                    language,
                    "The VPN could not be turned on",
                    "Não foi possível ligar a VPN",
                ),
                join(&self.reason_text(language), keeps_trying),
                Action::TurnOff,
                turn_off,
            ),
            SessionState::NotRegistered => (
                Tone::Warning,
                pick(
                    language,
                    "This computer is not registered yet",
                    "Este computador ainda não foi registrado",
                ),
                pick(
                    language,
                    "Turn the VPN off and on again to register it.",
                    "Desligue e ligue a VPN para registrar.",
                )
                .to_string(),
                Action::TurnOff,
                turn_off,
            ),
            SessionState::Waiting => (
                Tone::Warning,
                pick(
                    language,
                    "No connection to the server",
                    "Sem conexão com o servidor",
                ),
                join(&self.reason_text(language), keeps_trying),
                Action::None,
                "",
            ),
            SessionState::IdentityTaken => (
                Tone::Bad,
                pick(
                    language,
                    "Another device is using this identity",
                    "Outro dispositivo está usando esta identidade",
                ),
                pick(
                    language,
                    "Only one device can use it at a time.",
                    "Só um dispositivo pode usá-la por vez.",
                )
                .to_string(),
                Action::PowerCycle,
                pick(language, "Use on this computer", "Usar neste computador"),
            ),
            SessionState::SignInFailed => (
                Tone::Bad,
                pick(
                    language,
                    "Connection to the server failed",
                    "Falha na conexão com o servidor",
                ),
                self.reason_text(language),
                Action::PowerCycle,
                pick(language, "Try again", "Tentar de novo"),
            ),
            SessionState::NoNetwork => (
                Tone::Info,
                pick(language, "No network joined", "Nenhuma rede"),
                pick(
                    language,
                    "Join or create a network to connect to the server and to its members.",
                    "Entre em uma rede ou crie uma para conectar ao servidor e aos membros.",
                )
                .to_string(),
                Action::None,
                "",
            ),
            _ => return None,
        };
        Some(NoticeText {
            tone,
            title: title.to_string(),
            detail,
            action,
            action_label: action_label.to_string(),
        })
    }

    pub fn tray_hint(&self, language: Language) -> String {
        let label = self.state.label(language);
        match self.address() {
            Some(address) if self.state == SessionState::Online => {
                format!("{} — {label} — {address}", crate::brand::NAME)
            }
            _ => format!("{} — {label}", crate::brand::NAME),
        }
    }
}

fn join(first: &str, second: &str) -> String {
    match (first.trim(), second.trim()) {
        ("", text) | (text, "") => text.to_string(),
        (first, second) if first.ends_with(['.', '!', '?']) => format!("{first} {second}"),
        (first, second) => format!("{first}. {second}"),
    }
}
