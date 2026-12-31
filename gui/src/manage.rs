//! Members, networks and the firewall: what an administrator changes, the search of public
//! networks, and what the members of a network may reach on this computer.

use super::*;
use rustmin_gui::backend::wire::{
    FirewallMode, FirewallRules, FirewallState, MemberRole, PortRule, PublicNetwork, ReportReason,
    SystemFirewall,
};
use rustmin_gui::outcome::ManageCommand;
use std::collections::BTreeSet;

/// The entries of the menu of a member, in the order of `Ui.manage-member`.
const MEMBER_COMMANDS: [ManageCommand; 9] = [
    ManageCommand::Approve,
    ManageCommand::Refuse,
    ManageCommand::Remove,
    ManageCommand::Promote,
    ManageCommand::Demote,
    ManageCommand::Mute,
    ManageCommand::Unmute,
    ManageCommand::Block,
    ManageCommand::Unblock,
];

/// In the order of the menu of a message, with its words in English and Portuguese.
pub(super) const REASONS: [(ReportReason, &str, &str); 8] = [
    (ReportReason::Spam, "Spam", "Spam"),
    (ReportReason::Violence, "Violence", "Violência"),
    (ReportReason::ChildAbuse, "Child abuse", "Abuso infantil"),
    (ReportReason::Pornography, "Pornography", "Pornografia"),
    (
        ReportReason::PersonalDetails,
        "Personal details",
        "Dados pessoais",
    ),
    (
        ReportReason::IllegalDrugs,
        "Illegal drugs",
        "Drogas ilegais",
    ),
    (ReportReason::Copyright, "Copyright", "Direitos autorais"),
    (ReportReason::Other, "Other", "Outro"),
];

/// How to get into a network.
pub(super) enum Access {
    Password(String),
    /// An administrator has to accept the request.
    Ask,
    /// Everybody may join.
    Public,
}

/// What an open question of the window is about.
pub(super) enum Question {
    Remove {
        nid: u128,
        rid: u64,
        name: String,
    },
    DeleteMessage {
        chat: u64,
        message: u64,
    },
    Report {
        chat: u64,
        message: u64,
        reason: ReportReason,
    },
    Unrestricted,
}

#[derive(Default)]
pub(super) struct Management {
    question: Option<Question>,
    /// Commands on the way, so that a second click does not send one again.
    running: Vec<(ManageCommand, (u128, u64))>,
    found: Vec<PublicNetwork>,
    /// The search on the way. Only the answer to the last one is shown.
    searching: Option<String>,
    ports_problem: String,
    /// Requests to join that the desktop has already told about.
    told: BTreeSet<(String, u64)>,
}

fn network_number(nid: &str) -> Option<u128> {
    u128::from_str_radix(nid, 16).ok()
}

/// The service gives every device this address beside the one of IPv4.
pub(super) fn ipv6_of(vip: &str) -> Option<String> {
    let [a, b, c, d] = vip.parse::<Ipv4Addr>().ok()?.octets();
    let high = u16::from_be_bytes([a, b]);
    let low = u16::from_be_bytes([c, d]);
    let address = std::net::Ipv6Addr::new(0xfdfd, 0, 0, 0, 0, 0, high, low);
    Some(address.to_string())
}

fn mode_index(state: &FirewallState) -> i32 {
    match state.rules.mode {
        _ if !state.decided => -1,
        FirewallMode::Protected => 0,
        FirewallMode::Custom => 1,
        FirewallMode::Unrestricted => 2,
    }
}

impl Controller {
    fn network_by_nid(&self, nid: &str) -> Option<&Network> {
        let snap = self.last_snapshot.as_ref()?;
        let same = |network: &&Network| network.nid.as_deref() == Some(nid);
        snap.networks.iter().find(same)
    }

    /// Sends a command once. With `in_dialog` the open dialog waits for the answer.
    fn manage(
        &mut self,
        command: ManageCommand,
        subject: String,
        ipc: IpcCommand,
        in_dialog: bool,
    ) {
        // Two members can have the same name.
        let target = match &ipc {
            IpcCommand::ManageNetworkApprove { nid, target_rid }
            | IpcCommand::ManageNetworkKick { nid, target_rid }
            | IpcCommand::ManageNetworkPromote { nid, target_rid }
            | IpcCommand::ManageNetworkDemote { nid, target_rid }
            | IpcCommand::ManageNetworkMute {
                nid, target_rid, ..
            } => (*nid, *target_rid),
            IpcCommand::SwitchNetwork { nid, .. } | IpcCommand::UpdateNetwork { nid, .. } => {
                (*nid, 0)
            }
            IpcCommand::BlockUser { rid: id, .. }
            | IpcCommand::ReportChatMessage { message: id, .. } => (0, *id),
            _ => (0, 0),
        };
        if self.management.running.contains(&(command, target)) {
            return;
        }
        self.management.running.push((command, target));
        if in_dialog {
            self.set_dialog(DialogState {
                pending: true,
                undecided: false,
                error: SharedString::new(),
                ..self.dialog.clone()
            });
        }
        let request = WorkerRequest::Manage {
            command,
            subject,
            target,
            dialog: in_dialog.then_some(self.dialog_number),
        };
        self.send(request, ipc);
        self.render_firewall();
    }

    pub(super) fn managed(
        &mut self,
        command: ManageCommand,
        subject: String,
        target: (u128, u64),
        dialog: Option<u64>,
        result: Result<(), Failure>,
    ) {
        let language = self.language();
        let own_dialog = dialog == Some(self.dialog_number);
        self.management
            .running
            .retain(|running| *running != (command, target));
        match result {
            Ok(()) => {
                if own_dialog {
                    self.close_dialog();
                }
                self.show_toast(command.done(language, &subject), 0);
            }
            Err(failure) => {
                let (text, undecided) = command.failed(language, &subject, &failure);
                if own_dialog {
                    self.main_window.invoke_clear_passwords();
                    self.dialog_error(text);
                    self.set_dialog(DialogState {
                        undecided,
                        ..self.dialog.clone()
                    });
                } else {
                    self.show_toast(text, if undecided { 1 } else { 2 });
                }
            }
        }
        self.wake.notify_one();
        self.render_firewall();
    }

    fn name_in_network(&self, nid: &str, rid: u64) -> String {
        let listed = self
            .network_by_nid(nid)
            .and_then(|network| network.standing.members.iter().find(|m| m.rid == rid))
            .and_then(|member| member.name.clone());
        listed.unwrap_or_else(|| self.peer_name(rid))
    }

    pub(super) fn manage_member(&mut self, nid: &str, rid: u64, command: i32) {
        let command = usize::try_from(command)
            .ok()
            .and_then(|index| MEMBER_COMMANDS.get(index));
        let Some(command) = command.copied() else {
            return;
        };
        let name = self.name_in_network(nid, rid);
        if let ManageCommand::Block | ManageCommand::Unblock = command {
            let block = command == ManageCommand::Block;
            self.manage(command, name, IpcCommand::BlockUser { rid, block }, false);
            return;
        }
        let Some(nid) = network_number(nid) else {
            return;
        };
        let target_rid = rid;
        let ipc = match command {
            ManageCommand::Approve => IpcCommand::ManageNetworkApprove { nid, target_rid },
            ManageCommand::Refuse => IpcCommand::ManageNetworkKick { nid, target_rid },
            ManageCommand::Promote => IpcCommand::ManageNetworkPromote { nid, target_rid },
            ManageCommand::Demote => IpcCommand::ManageNetworkDemote { nid, target_rid },
            ManageCommand::Mute | ManageCommand::Unmute => IpcCommand::ManageNetworkMute {
                nid,
                target_rid,
                mute: command == ManageCommand::Mute,
            },
            _ => {
                let (heading, body) = match self.language() {
                    Language::PtBr => (
                        format!("Remover {name} da rede?"),
                        "As conexões com esse membro por esta rede fecham. Quem tem a senha pode entrar de novo: troque a senha nos ajustes da rede se não quiser isso.",
                    ),
                    Language::En => (
                        format!("Remove {name} from the network?"),
                        "The connections to this member through this network close. Whoever has the password can join again: change the password in the settings of the network if you don't want that.",
                    ),
                };
                let button = self.text("Remove member", "Remover membro");
                let question = Question::Remove { nid, rid, name };
                self.ask_first(question, heading, body, button);
                return;
            }
        };
        self.manage(command, name, ipc, false);
    }

    pub(super) fn ask_first(
        &mut self,
        question: Question,
        heading: String,
        body: &str,
        button: &str,
    ) {
        let kind = match question {
            Question::Report { .. } => dialog_kind::REPORT,
            _ => dialog_kind::QUESTION,
        };
        self.open_dialog(DialogState {
            kind,
            heading: heading.into(),
            body: body.into(),
            confirm_label: button.into(),
            ..Default::default()
        });
        self.management.question = Some(question);
    }

    /// `text` is what the user wrote in the dialog of a report.
    pub(super) fn confirm_question(&mut self, text: &str) {
        let asked = [dialog_kind::QUESTION, dialog_kind::REPORT].contains(&self.dialog.kind);
        if self.dialog.pending || !asked {
            return;
        }
        match self.management.question {
            Some(Question::Remove { nid, rid, ref name }) => {
                let ipc = IpcCommand::ManageNetworkKick {
                    nid,
                    target_rid: rid,
                };
                self.manage(ManageCommand::Remove, name.clone(), ipc, true);
            }
            Some(Question::DeleteMessage { chat, message }) => {
                self.close_dialog();
                self.delete_message(chat, message);
            }
            Some(Question::Report {
                chat,
                message,
                reason,
            }) => {
                let ipc = IpcCommand::ReportChatMessage {
                    chat,
                    message,
                    reason,
                    text: text.trim().to_string(),
                };
                self.manage(ManageCommand::Report, String::new(), ipc, true);
            }
            Some(Question::Unrestricted) => {
                self.set_firewall(FirewallMode::Unrestricted, None, true);
            }
            None => {}
        }
    }

    pub(super) fn switch_network(&mut self, nid: &str, enable: bool) {
        let Some(name) = self.network_by_nid(nid).map(|n| n.name.clone()) else {
            return;
        };
        let Some(nid) = network_number(nid) else {
            return;
        };
        let command = if enable {
            ManageCommand::SwitchOn
        } else {
            ManageCommand::SwitchOff
        };
        self.manage(
            command,
            name,
            IpcCommand::SwitchNetwork { nid, enable },
            false,
        );
    }

    pub(super) fn open_network_settings(&mut self, nid: &str) {
        let Some(network) = self.network_by_nid(nid) else {
            return;
        };
        let (name, standing) = (network.name.clone(), network.standing.clone());
        let heading = match self.language() {
            Language::PtBr => format!("Ajustes de {name}"),
            Language::En => format!("Settings of {name}"),
        };
        self.open_dialog(DialogState {
            kind: dialog_kind::NETWORK_SETTINGS,
            heading: heading.into(),
            target: nid.into(),
            name: name.into(),
            asks: standing.ask_to_join,
            closed: standing.closed,
            ..Default::default()
        });
    }

    pub(super) fn save_network_settings(&mut self, asks: bool, closed: bool, password: String) {
        if self.dialog.pending || self.dialog.kind != dialog_kind::NETWORK_SETTINGS {
            return;
        }
        let name = self.dialog.name.to_string();
        let password = Some(password).filter(|password| !password.is_empty());
        if let Some(password) = &password {
            let problem =
                outcome::invalid_network_request(self.language(), &name, Some(password.as_str()));
            if let Some(problem) = problem {
                self.dialog_error(problem);
                return;
            }
        }
        let Some(nid) = network_number(&self.dialog.target) else {
            return;
        };
        let ipc = IpcCommand::UpdateNetwork {
            nid,
            ask_to_join: asks,
            closed,
            password,
        };
        self.manage(ManageCommand::UpdateNetwork, name, ipc, true);
    }

    pub(super) fn open_search(&mut self) {
        let heading = self.text("Public networks", "Redes públicas");
        let body = self.text(
            "Everybody can find and join these networks. You don't know who their members are.",
            "Qualquer pessoa pode achar estas redes e entrar nelas. Você não sabe quem são os membros.",
        );
        self.open_dialog(DialogState {
            kind: dialog_kind::SEARCH,
            heading: heading.into(),
            body: body.into(),
            ..Default::default()
        });
        self.search_networks("");
    }

    pub(super) fn search_networks(&mut self, text: &str) {
        let text = text.trim().to_string();
        self.management.searching = Some(text.clone());
        self.management.found.clear();
        self.show_found(true, String::new());
        (self.outside.run)(self.endpoint(), Job::Search(text));
    }

    pub(super) fn receive_search(
        &mut self,
        text: &str,
        answer: Result<Vec<PublicNetwork>, Failure>,
    ) {
        if self.management.searching.as_deref() != Some(text) {
            return;
        }
        self.management.searching = None;
        let error = match answer {
            Ok(found) => {
                self.management.found = found;
                String::new()
            }
            Err(failure) => labels::capitalized(&failure.reason(self.language())),
        };
        self.show_found(false, error);
    }

    fn show_found(&self, loading: bool, error: String) {
        let language = self.language();
        let rows = self.management.found.iter().map(|network| {
            let name = display_name(&network.name);
            FoundNetwork {
                members: labels::members(language, network.member_count as usize).into(),
                listed: self.listed(&name),
                name: name.into(),
            }
        });
        update_model(&self.models.found, rows.collect());
        let ui = self.ui();
        ui.set_searching(loading);
        ui.set_search_error(error.into());
    }

    pub(super) fn join_public(&mut self, index: i32) {
        let found = usize::try_from(index)
            .ok()
            .and_then(|index| self.management.found.get(index));
        if let Some(name) = found.map(|network| network.name.clone()) {
            self.enter_network(NetworkCommand::Join, &name, Access::Public);
        }
    }

    fn firewall_state(&self) -> Option<&FirewallState> {
        self.last_snapshot.as_ref()?.firewall.as_ref()
    }

    /// Whether the user opened something for the members, and UFW has no rule that lets them in.
    pub(super) fn ufw_rule_missing(&self) -> bool {
        self.firewall_state().is_some_and(|state| {
            state.decided
                && state.rules.mode != FirewallMode::Protected
                && state.system == Some(SystemFirewall::Ufw)
                && state.system_allows == Some(false)
        })
    }

    /// Whether an installation from before the firewall still has none.
    pub(super) fn firewall_undecided(&self) -> bool {
        self.firewall_state().is_some_and(|state| !state.decided)
    }

    pub(super) fn choose_firewall(&mut self, mode: i32) {
        match mode {
            0 => self.set_firewall(FirewallMode::Protected, None, false),
            1 => self.set_firewall(FirewallMode::Custom, None, false),
            2 => {
                let heading = self.text("Open this computer?", "Abrir este computador?");
                let body = self.text(
                    "Every member of your networks can then try to reach every program on this computer that waits for connections, such as shared folders and remote access. In a public network anybody can be a member.",
                    "Qualquer membro das suas redes poderá tentar alcançar todo programa deste computador que espera conexões, como pastas compartilhadas e acesso remoto. Em uma rede pública, qualquer pessoa pode ser membro.",
                );
                let button = self.text("Open without limits", "Abrir sem limites");
                self.ask_first(Question::Unrestricted, heading.to_string(), body, button);
            }
            _ => {}
        }
    }

    pub(super) fn choose_ports(&mut self, text: &str) {
        let problem = outcome::invalid_ports(self.language(), text);
        self.management.ports_problem = problem.unwrap_or_default();
        if let (true, Ok(ports)) = (
            self.management.ports_problem.is_empty(),
            outcome::read_ports(text),
        ) {
            self.set_firewall(FirewallMode::Custom, Some(ports), false);
        }
        self.render_firewall();
    }

    /// Without new ports, the ones that were chosen before stay for another time.
    fn set_firewall(&mut self, mode: FirewallMode, ports: Option<Vec<PortRule>>, in_dialog: bool) {
        let known = self
            .firewall_state()
            .map(|state| state.rules.ports.clone())
            .unwrap_or_default();
        let rules = FirewallRules {
            mode,
            ports: ports.unwrap_or(known),
        };
        self.manage(
            ManageCommand::Firewall,
            String::new(),
            IpcCommand::SetFirewall { rules },
            in_dialog,
        );
    }

    pub(super) fn render_firewall(&self) {
        let ui = self.ui();
        let Some(state) = self.firewall_state() else {
            ui.set_firewall(FirewallInfo::default());
            return;
        };
        let mode = mode_index(state);
        // The firewall of the computer decides too, and only its owner may change it. After the
        // command it leaves the decision about this interface to the service.
        let deciding = state.system.filter(|_| state.system_allows != Some(true));
        let (system, command) = match deciding {
            Some(SystemFirewall::Ufw) => ("UFW", "sudo ufw allow in on rustmin0"),
            Some(SystemFirewall::Firewalld) => (
                "firewalld",
                "sudo firewall-cmd --permanent --zone=trusted --change-interface=rustmin0 && sudo firewall-cmd --zone=trusted --change-interface=rustmin0",
            ),
            None => ("", ""),
        };
        let running = &self.management.running;
        ui.set_firewall(FirewallInfo {
            shown: true,
            mode,
            ports: outcome::ports_text(&state.rules.ports).into(),
            system: system.into(),
            command: command.into(),
            missing_rule: self.ufw_rule_missing(),
            pending: running.iter().any(|(c, _)| *c == ManageCommand::Firewall),
            error: self.management.ports_problem.clone().into(),
        });
    }

    /// Nobody can answer a request to join that nobody has seen.
    pub(super) fn tell_requests(&mut self) {
        let Some(view) = self.view.as_ref().filter(|view| view.networks_live) else {
            return;
        };
        let mut waiting = BTreeSet::new();
        let mut notices = Vec::new();
        for network in &view.networks {
            let (Some(nid), MemberRole::Admin) = (&network.nid, network.standing.role) else {
                continue;
            };
            let mut new = Vec::new();
            for member in &network.standing.members {
                if member.role != MemberRole::Pending {
                    continue;
                }
                let key = (nid.clone(), member.rid);
                if !self.management.told.contains(&key) {
                    new.push(member.name.clone());
                }
                waiting.insert(key);
            }
            // One notice for a network, however many people ask.
            let who = match &new[..] {
                [] => continue,
                [Some(name)] => name.clone(),
                [None] => self.text("Somebody", "Alguém").to_string(),
                many => match self.language() {
                    Language::PtBr => format!("{} pessoas", many.len()),
                    Language::En => format!("{} people", many.len()),
                },
            };
            notices.push(match (self.language(), new.len()) {
                (Language::PtBr, 1) => format!("{who} quer entrar em {}", network.name),
                (Language::PtBr, _) => format!("{who} querem entrar em {}", network.name),
                (Language::En, 1) => format!("{who} wants to join {}", network.name),
                (Language::En, _) => format!("{who} want to join {}", network.name),
            });
        }
        self.management.told = waiting;
        if self.prefs.notifications {
            for notice in notices {
                (self.outside.notify)(&notice);
            }
        }
    }

    pub(super) fn copy_ipv6(&mut self, vip: &str) {
        if let Some(address) = ipv6_of(vip) {
            self.copy(&address);
        }
    }

    pub(super) fn open_shared_folders(&mut self, vip: &str) {
        let Ok(address) = vip.parse::<Ipv4Addr>() else {
            return;
        };
        if !(self.outside.open)(&format!("smb://{address}/")) {
            let text = self.text(
                "Couldn't open the file manager (xdg-open).",
                "Não foi possível abrir o gerenciador de arquivos (xdg-open).",
            );
            self.show_toast(text.to_string(), 2);
        }
    }
}
