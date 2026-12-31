use crate::backend::wire::{MemberRole, Standing, TransportMode};
use crate::outcome::{Cause, Failure, NetworkCommand};
use crate::preferences::Language;
use crate::presenter::{ActivityEvent, EventKind, PeerDisplayState, PeerView};
use crate::rows::PeerCommand;
use crate::service_text::explain;
use std::io::ErrorKind;
use std::time::Duration;

/// The text of the window in its language.
pub fn pick(language: Language, en: &'static str, pt: &'static str) -> &'static str {
    if language == Language::PtBr {
        pt
    } else {
        en
    }
}

pub fn peer_state_label(language: Language, state: PeerDisplayState) -> &'static str {
    let (en, pt) = match state {
        PeerDisplayState::Offline => ("Offline", "Offline"),
        PeerDisplayState::Unknown => ("Unknown", "Incerto"),
        PeerDisplayState::NoChannel => ("Not connected", "Não conectado"),
        PeerDisplayState::Connecting => ("Connecting", "Conectando"),
        PeerDisplayState::DirectTcp => ("Direct TCP", "TCP direto"),
        PeerDisplayState::DirectEnet => ("Direct ENET", "ENET direto"),
        PeerDisplayState::Relay => ("Relay", "Relay"),
        PeerDisplayState::Reconnecting => ("Reconnecting", "Reconectando"),
        PeerDisplayState::Failed => ("Failed", "Falhou"),
        PeerDisplayState::Removed => ("Removed", "Removido"),
        PeerDisplayState::Retrying => ("Trying again", "Tentando de novo"),
        PeerDisplayState::Paused => ("Closed by you", "Fechada por você"),
        PeerDisplayState::Connected => ("Connected", "Conectado"),
    };
    pick(language, en, pt)
}

/// A short word beside the symbol in the compact window, because symbols and colours alone are
/// hard to tell apart.
pub fn peer_state_short(language: Language, state: PeerDisplayState) -> &'static str {
    let (en, pt) = match state {
        PeerDisplayState::DirectTcp => ("TCP", "TCP"),
        PeerDisplayState::DirectEnet => ("ENET", "ENET"),
        PeerDisplayState::Relay => ("Relay", "Relay"),
        PeerDisplayState::Connected => ("Linked", "Ligado"),
        PeerDisplayState::Connecting | PeerDisplayState::Reconnecting => {
            ("Connecting", "Conectando")
        }
        PeerDisplayState::Retrying => ("Retrying", "Tentando"),
        PeerDisplayState::Failed => ("Failed", "Falhou"),
        PeerDisplayState::Paused => ("Closed", "Fechada"),
        PeerDisplayState::NoChannel => ("No link", "Sem link"),
        PeerDisplayState::Offline => ("Offline", "Offline"),
        PeerDisplayState::Unknown => ("Unknown", "Incerto"),
        PeerDisplayState::Removed => ("Removed", "Removido"),
    };
    pick(language, en, pt)
}

pub fn mode_label(language: Language, mode: TransportMode) -> &'static str {
    match mode {
        TransportMode::Automatic if language == Language::PtBr => "Automático",
        TransportMode::Automatic => "Automatic",
        TransportMode::Tcp => "TCP",
        TransportMode::Enet => "ENET",
        TransportMode::Relay => "relay",
    }
}

/// What this computer measured on a transport. Nothing is estimated.
fn measured(peer: &PeerView, mode: TransportMode) -> Option<Duration> {
    let route = mode.route()?;
    let known = peer.policy.measurements.iter();
    known
        .filter(|m| m.transport == route)
        .find_map(|m| m.rtt_us)
        .map(Duration::from_micros)
        .or_else(|| peer.rtt.filter(|_| peer.raw_route == route))
}

fn observed(language: Language, peer: &PeerView, mode: TransportMode) -> String {
    match measured(peer, mode) {
        Some(rtt) => ms(rtt),
        None if language == Language::PtBr => "não medida".to_string(),
        None => "not measured".to_string(),
    }
}

/// The transport in use, when the chosen one is another.
fn waiting_change(peer: &PeerView, chosen: TransportMode) -> Option<TransportMode> {
    let wanted = chosen.route()?;
    if !peer.state.authenticated() || peer.raw_route == wanted {
        return None;
    }
    TransportMode::ALL
        .into_iter()
        .find(|mode| mode.route() == Some(peer.raw_route.as_str()))
}

pub fn transport_note(language: Language, peer: &PeerView) -> String {
    let measured = measured_note(language, peer);
    let chosen = peer.policy.mode;
    let Some(current) = waiting_change(peer, chosen) else {
        return measured;
    };
    let from = mode_label(language, current);
    let to = mode_label(language, chosen);
    let pt = language == Language::PtBr;
    // Seen with the official client: it does not answer to a new connection while one that it
    // started is alive. A disconnect helps, but then only the chosen transport is tried.
    let waiting = match (peer.policy.failures, pt) {
        (0, false) => format!("Changing to {to}. The connection still uses {from}."),
        (0, true) => format!("Mudando para {to}. A conexão ainda usa {from}."),
        (_, false) => format!("The change to {to} has not worked so far. The connection still uses {from}. To try without it, disconnect and connect again. If that fails, choose Automatic."),
        (_, true) => format!("A mudança para {to} não funcionou até agora. A conexão ainda usa {from}. Para tentar sem ela, desconecte e conecte de novo. Se não der certo, escolha Automático."),
    };
    format!("{waiting}\n{measured}")
}

fn measured_note(language: Language, peer: &PeerView) -> String {
    let latencies: Vec<String> = TransportMode::ALL[1..]
        .iter()
        .filter_map(|mode| {
            let rtt = measured(peer, *mode)?;
            Some(format!("{} {}", mode_label(language, *mode), ms(rtt)))
        })
        .collect();
    if latencies.is_empty() {
        return pick(
            language,
            "No latency was measured with this member yet.",
            "Nenhuma latência foi medida com este membro ainda.",
        )
        .to_string();
    }
    format!(
        "{} {}",
        pick(language, "Measured latency:", "Latência medida:"),
        latencies.join(" · ")
    )
}

/// When the service tries again. A time that has passed means at the next opportunity.
fn next_attempt(language: Language, retry_in_ms: Option<u64>) -> String {
    let pt = language == Language::PtBr;
    match retry_in_ms.map(|ms| ms.div_ceil(1000)) {
        None | Some(0) => pick(
            language,
            "The next attempt starts soon.",
            "A próxima tentativa começa em breve.",
        )
        .to_string(),
        Some(s) if s < 90 && pt => format!("Próxima tentativa em {s} s."),
        Some(s) if s < 90 => format!("Next attempt in {s} s."),
        Some(s) if pt => format!("Próxima tentativa em {} min.", s.div_ceil(60)),
        Some(s) => format!("Next attempt in {} min.", s.div_ceil(60)),
    }
}

/// What the service does next with a peer that is not connected.
pub fn connection_note(language: Language, peer: &PeerView) -> Option<String> {
    let next = || next_attempt(language, peer.policy.retry_in_ms);
    match peer.state {
        PeerDisplayState::Retrying => Some(format!(
            "{} {}",
            pick(
                language,
                "The last attempt did not work.",
                "A última tentativa não funcionou.",
            ),
            next()
        )),
        PeerDisplayState::Paused => Some(
            pick(
                language,
                "You closed this connection. It returns when you connect or restart the VPN.",
                "Você fechou esta conexão. Ela volta quando você conectar ou religar a VPN.",
            )
            .to_string(),
        ),
        PeerDisplayState::Reconnecting => Some(
            pick(
                language,
                "Apps that use this connection may need to reconnect.",
                "Aplicativos que usam esta conexão podem precisar se reconectar.",
            )
            .to_string(),
        ),
        PeerDisplayState::Removed => Some(
            pick(
                language,
                "This computer is no longer in a network with you.",
                "Este computador não está mais em uma rede com você.",
            )
            .to_string(),
        ),
        _ => None,
    }
}

/// Shown before a change that replaces a live connection.
pub fn transport_warning(
    language: Language,
    peer: &PeerView,
    mode: TransportMode,
) -> Option<String> {
    let wanted = mode.route()?;
    let current = waiting_change(peer, mode)?;
    let now = observed(language, peer, current);
    let then = observed(language, peer, mode);
    let from = mode_label(language, current);
    let to = mode_label(language, mode);
    let losses = peer.policy.measurements.iter();
    let unstable = losses
        .filter(|m| m.transport == wanted)
        .any(|m| m.early_losses > 0);
    let mut lines = Vec::new();
    if language == Language::PtBr {
        lines.push(format!(
            "Agora: {from}, latência {now}. Escolhido: {to}, latência {then}."
        ));
        lines.push("A troca pode interromper jogos e aplicativos por alguns segundos.".into());
        if unstable {
            lines.push(format!("{to} caiu logo depois de conectar da última vez."));
        }
        lines.push(if mode == TransportMode::Relay {
            "O tráfego vai passar por um servidor do serviço oficial.".into()
        } else {
            format!("A conexão atual fica até {to} funcionar. Depois, só {to} é usado.")
        });
    } else {
        lines.push(format!(
            "Now: {from}, latency {now}. Chosen: {to}, latency {then}."
        ));
        lines.push("The change can interrupt games and apps for a few seconds.".into());
        if unstable {
            lines.push(format!("{to} was lost right after it connected last time."));
        }
        lines.push(if mode == TransportMode::Relay {
            "Traffic will go through a server of the official service.".into()
        } else {
            format!("The present connection stays until {to} works. After that, only {to} is used.")
        });
    }
    Some(lines.join("\n"))
}

pub fn untrusted_daemon(language: Language) -> &'static str {
    pick(
        language,
        "The process answering on this socket is not the VPN service. Nothing was sent to it.",
        "O processo que atende neste socket não é o serviço da VPN. Nada foi enviado a ele.",
    )
}

pub fn event_text(language: Language, e: &ActivityEvent) -> String {
    let s = e.subject.as_str();
    let detail = e.detail.as_deref().unwrap_or("");
    let state = e.state.map(|x| peer_state_label(language, x)).unwrap_or("");
    let (en, pt) = match e.kind {
        EventKind::VpnTurnedOn => ("VPN turned on", "VPN ligada"),
        EventKind::VpnTurnedOff => ("VPN turned off", "VPN desligada"),
        EventKind::VpnInterrupted => (
            "The VPN stopped, and the service tries to restore it{reason}",
            "A VPN parou, e o serviço tenta restaurar{reason}",
        ),
        EventKind::ServerConnected => ("Connected to the server", "Conectado ao servidor"),
        EventKind::ServerLost => (
            "Lost connection to the server{reason}",
            "Conexão com o servidor perdida{reason}",
        ),
        EventKind::ServerUnreachable => (
            "Couldn't connect to the server{reason}",
            "Não foi possível conectar ao servidor{reason}",
        ),
        EventKind::JoinedNetwork => ("Joined {s}", "Entrou em {s}"),
        EventKind::LeftNetwork => ("Left {s}", "Saiu de {s}"),
        EventKind::DeletedNetwork => ("Deleted {s}", "Excluiu {s}"),
        EventKind::CreatedNetwork => ("Created {s}", "Criou {s}"),
        EventKind::PeerOnline => ("{s} is online", "{s} ficou online"),
        EventKind::PeerOffline => ("{s} went offline", "{s} ficou offline"),
        EventKind::ChannelEstablished => {
            ("Connected to {s} ({state})", "Conectado a {s} ({state})")
        }
        EventKind::ChannelLost => ("Connection to {s} dropped", "Conexão com {s} caiu"),
        EventKind::PeerDisconnected => ("You disconnected {s}", "Você desconectou {s}"),
        EventKind::TransportChanged => ("{s} switched to {state}", "{s} passou para {state}"),
        EventKind::ConnectionFailed => (
            "Couldn't connect to {s}{reason}",
            "Não foi possível conectar a {s}{reason}",
        ),
        EventKind::OperationFailed => match operation(language, s) {
            Some(text) => {
                return format!("{text}{}", failure_reason(language, detail));
            }
            None => ("{s} failed{reason}", "{s} falhou{reason}"),
        },
        EventKind::DaemonLost => ("VPN service unavailable", "Serviço da VPN indisponível"),
        EventKind::DaemonBack => ("VPN service available", "Serviço da VPN disponível"),
    };
    let reason = failure_reason(language, detail);
    // The name of a person or a network goes in last, so that it is never read as a template.
    pick(language, en, pt)
        .replace("{state}", state)
        .replace("{reason}", &reason)
        .replacen("{s}", s, 1)
}

pub fn bytes(value: u64) -> String {
    let v = value as f64;
    if v < 1024.0 {
        format!("{value} B")
    } else if v < 1024.0 * 1024.0 {
        format!("{:.1} KB", v / 1024.0)
    } else if v < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MB", v / 1024.0 / 1024.0)
    } else {
        format!("{:.2} GB", v / 1024.0 / 1024.0 / 1024.0)
    }
}

pub fn rate(bytes_per_s: f64) -> String {
    if !bytes_per_s.is_finite() || bytes_per_s < 0.0 {
        return "—".into();
    }
    format!("{}/s", bytes(bytes_per_s.round() as u64))
}

pub fn ms(d: Duration) -> String {
    let ms = d.as_secs_f64() * 1000.0;
    if ms < 1.0 {
        "<1 ms".into()
    } else if ms < 10.0 {
        format!("{ms:.1} ms")
    } else {
        format!("{} ms", ms.round() as u64)
    }
}

pub fn connected_for(language: Language, d: Duration) -> String {
    let s = d.as_secs();
    let pt = language == Language::PtBr;
    if s < 60 {
        if pt {
            format!("há {s} s")
        } else {
            format!("for {s} s")
        }
    } else if s < 3600 {
        if pt {
            format!("há {} min", s / 60)
        } else {
            format!("for {} min", s / 60)
        }
    } else if pt {
        format!("há {} h {} min", s / 3600, (s % 3600) / 60)
    } else {
        format!("for {} h {} min", s / 3600, (s % 3600) / 60)
    }
}

pub fn count_of(language: Language, n: usize, m: usize) -> String {
    if language == Language::PtBr {
        format!("{n} de {m}")
    } else {
        format!("{n} of {m}")
    }
}

pub fn members(language: Language, n: usize) -> String {
    match (language, n) {
        (Language::PtBr, 0) => "nenhum outro membro".into(),
        (Language::PtBr, 1) => "1 membro".into(),
        (Language::PtBr, _) => format!("{n} membros"),
        (Language::En, 0) => "no other members".into(),
        (Language::En, 1) => "1 member".into(),
        (Language::En, _) => format!("{n} members"),
    }
}

pub fn in_networks(language: Language, n: usize) -> String {
    match (language, n) {
        (Language::PtBr, 1) => "em 1 rede".into(),
        (Language::PtBr, _) => format!("em {n} redes"),
        (Language::En, 1) => "in 1 network".into(),
        (Language::En, _) => format!("in {n} networks"),
    }
}

pub fn median_of(language: Language, n: usize) -> String {
    match (language, n) {
        (Language::PtBr, 1) => "de 1 conexão".into(),
        (Language::PtBr, _) => format!("típica de {n} conexões"),
        (Language::En, 1) => "of 1 connection".into(),
        (Language::En, _) => format!("typical of {n} connections"),
    }
}

pub fn through_relay(language: Language, n: usize) -> String {
    match (language, n) {
        (Language::PtBr, 0) => "nenhuma por relay".into(),
        (Language::PtBr, _) => format!("{n} por relay"),
        (Language::En, 0) => "none through a relay".into(),
        (Language::En, _) => format!("{n} through a relay"),
    }
}

fn failure_reason(language: Language, detail: &str) -> String {
    if detail.is_empty() {
        String::new()
    } else {
        format!(": {}", explain(language, detail).text)
    }
}

/// The reasons of the service start with a small letter, because they can follow a colon.
pub fn capitalized(text: &str) -> String {
    let mut letters = text.chars();
    match letters.next() {
        Some(first) => first.to_uppercase().chain(letters).collect(),
        None => String::new(),
    }
}

/// Why a file could not be read or written. The text of the system follows in brackets, because
/// it is what a search for help needs.
pub fn file_problem(language: Language, kind: ErrorKind, text: &str) -> String {
    let (en, pt) = match kind {
        ErrorKind::NotFound => (
            "the file or the folder does not exist",
            "o arquivo ou a pasta não existe",
        ),
        ErrorKind::PermissionDenied => ("no permission", "sem permissão"),
        ErrorKind::IsADirectory => (
            "a folder is in the place of the file",
            "há uma pasta no lugar do arquivo",
        ),
        ErrorKind::NotADirectory | ErrorKind::AlreadyExists => (
            "a file is in the place of the folder",
            "há um arquivo no lugar da pasta",
        ),
        ErrorKind::StorageFull | ErrorKind::QuotaExceeded => {
            ("the disk is full", "o disco está cheio")
        }
        ErrorKind::ReadOnlyFilesystem => ("the disk is read-only", "o disco só permite leitura"),
        _ => return text.to_string(),
    };
    format!("{} ({text})", pick(language, en, pt))
}

/// The history keeps what failed as a key and a name, because the language can change.
const OPERATIONS: [(&str, &str, &str); 10] = [
    (
        "power-on",
        "Couldn't turn the VPN on",
        "Não foi possível ligar a VPN",
    ),
    (
        "power-off",
        "Couldn't turn the VPN off",
        "Não foi possível desligar a VPN",
    ),
    (
        "power-saved",
        "The VPN is off, but the choice was not saved",
        "A VPN foi desligada, mas a escolha não foi salva",
    ),
    (
        "join",
        "Couldn't join {s}",
        "Não foi possível entrar em {s}",
    ),
    (
        "ask",
        "Couldn't ask to join {s}",
        "Não foi possível pedir para entrar em {s}",
    ),
    (
        "create",
        "Couldn't create {s}",
        "Não foi possível criar {s}",
    ),
    (
        "leave",
        "Couldn't leave {s}",
        "Não foi possível sair de {s}",
    ),
    (
        "delete",
        "Couldn't delete {s}",
        "Não foi possível excluir {s}",
    ),
    (
        "disconnect",
        "Couldn't disconnect {s}",
        "Não foi possível desconectar {s}",
    ),
    (
        "transport",
        "Couldn't change the connection to {s}",
        "Não foi possível trocar a conexão com {s}",
    ),
];

fn operation(language: Language, subject: &str) -> Option<String> {
    let (key, name) = subject.split_once(':')?;
    let (_, en, pt) = OPERATIONS.iter().find(|(known, _, _)| *known == key)?;
    Some(pick(language, en, pt).replacen("{s}", name, 1))
}

/// A power command that did not work, for the history. Nothing for one that may still work.
pub fn power_operation(on: bool, failure: &Failure) -> Option<(String, Option<String>)> {
    match (on, failure.cause) {
        (_, Cause::Timeout) => None,
        (false, Cause::Refused(500)) => Some(("power-saved:".into(), None)),
        (true, _) => Some(("power-on:".into(), Some(failure.text.clone()))),
        (false, _) => Some(("power-off:".into(), Some(failure.text.clone()))),
    }
}

pub fn network_operation(command: NetworkCommand, name: &str) -> String {
    let key = match command {
        NetworkCommand::Join => "join",
        NetworkCommand::Ask => "ask",
        NetworkCommand::Create => "create",
        NetworkCommand::Leave => "leave",
        NetworkCommand::Delete => "delete",
    };
    format!("{key}:{name}")
}

pub fn peer_operation(command: PeerCommand, name: &str) -> String {
    let key = match command {
        PeerCommand::Transport => "transport",
        PeerCommand::Connect | PeerCommand::Disconnect => "disconnect",
    };
    format!("{key}:{name}")
}

/// The text and the tone after a network command that worked.
pub fn network_done(language: Language, command: NetworkCommand, name: &str) -> (String, i32) {
    let (en, pt, tone) = match command {
        NetworkCommand::Join => ("Joined {s}", "Entrou em {s}", 0),
        NetworkCommand::Ask => (
            "Asked to join {s}. An administrator has to accept it",
            "Pediu para entrar em {s}. Um administrador precisa aceitar",
            0,
        ),
        NetworkCommand::Create => ("Created {s}", "Criou {s}", 0),
        NetworkCommand::Leave => ("Left {s}", "Saiu de {s}", 4),
        NetworkCommand::Delete => ("Deleted {s}", "Excluiu {s}", 4),
    };
    (pick(language, en, pt).replacen("{s}", name, 1), tone)
}

/// A network command that is still on the way.
pub fn network_busy(language: Language, command: NetworkCommand, name: &str) -> String {
    let (en, pt) = match command {
        NetworkCommand::Join => ("Joining {s}…", "Entrando em {s}…"),
        NetworkCommand::Ask => ("Asking to join {s}…", "Pedindo para entrar em {s}…"),
        NetworkCommand::Create => ("Creating {s}…", "Criando {s}…"),
        NetworkCommand::Leave => ("Leaving {s}…", "Saindo de {s}…"),
        NetworkCommand::Delete => ("Deleting {s}…", "Excluindo {s}…"),
    };
    pick(language, en, pt).replacen("{s}", name, 1)
}

pub fn peer_command_failed(
    language: Language,
    command: PeerCommand,
    name: &str,
    reason: &str,
) -> String {
    let (en, pt) = match command {
        PeerCommand::Connect => ("Couldn't connect to {s}", "Não foi possível conectar a {s}"),
        PeerCommand::Disconnect => (
            "Couldn't disconnect {s}",
            "Não foi possível desconectar {s}",
        ),
        PeerCommand::Transport => (
            "Couldn't change the connection to {s}",
            "Não foi possível trocar a conexão com {s}",
        ),
    };
    format!(
        "{}: {reason}",
        pick(language, en, pt).replacen("{s}", name, 1)
    )
}

/// The window stopped waiting for the answer, but the service may still do it.
pub fn peer_command_undecided(language: Language, command: PeerCommand, name: &str) -> String {
    let (en, pt) = match command {
        PeerCommand::Connect => ("Still connecting to {s}", "Ainda conectando a {s}"),
        PeerCommand::Disconnect => ("Still disconnecting {s}", "Ainda desconectando {s}"),
        PeerCommand::Transport => (
            "Still changing the connection to {s}",
            "Ainda trocando a conexão com {s}",
        ),
    };
    let then = pick(
        language,
        "The list shows how it ends.",
        "A lista mostra como termina.",
    );
    format!(
        "{}. {then}",
        pick(language, en, pt).replacen("{s}", name, 1)
    )
}

pub fn leave_warning(language: Language, members: usize, standing: &Standing) -> String {
    if standing.role == MemberRole::Pending {
        return pick(
            language,
            "This takes back your request to join.",
            "Isto retira o seu pedido para entrar.",
        )
        .to_string();
    }
    let again = if standing.public {
        pick(
            language,
            "You can join this public network again at any time.",
            "Você pode entrar de novo nesta rede pública quando quiser.",
        )
    } else {
        pick(
            language,
            "To rejoin you'll need the network password.",
            "Para voltar, vai precisar da senha da rede.",
        )
    };
    let closes = match (language, members) {
        (_, 0) => return again.to_string(),
        (Language::PtBr, 1) => "A conexão com o outro membro desta rede fecha.".to_string(),
        (Language::PtBr, n) => format!("As conexões com os {n} membros desta rede fecham."),
        (Language::En, 1) => {
            "The connection to the other member of this network closes.".to_string()
        }
        (Language::En, n) => format!("The connections to the {n} members of this network close."),
    };
    let shared = pick(
        language,
        "Members of another network with you stay connected.",
        "Quem também está em outra rede com você continua conectado.",
    );
    format!("{closes} {shared} {again}")
}

pub fn more_changes(language: Language, n: usize) -> String {
    match (language, n) {
        (Language::PtBr, 1) => "Mais 1 mudança na janela".into(),
        (Language::PtBr, _) => format!("Mais {n} mudanças na janela"),
        (Language::En, 1) => "1 more change in the window".into(),
        (Language::En, _) => format!("{n} more changes in the window"),
    }
}

pub fn theme_name(language: Language, preset: usize) -> &'static str {
    const NAMES: [(&str, &str); 7] = [
        ("Violet", "Violeta"),
        ("Glass", "Vidro"),
        ("Forest", "Floresta"),
        ("Ocean", "Oceano"),
        ("Radar", "Radar"),
        ("Terminal", "Terminal"),
        ("Graphite", "Grafite"),
    ];
    let (en, pt) = NAMES[preset.min(NAMES.len() - 1)];
    pick(language, en, pt)
}
