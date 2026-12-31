//! The real window and its controller, without a screen and without a service. The commands that
//! the window would send are kept here, and the test gives the answers.

use super::*;
use i_slint_backend_testing::{
    init_no_event_loop, mock_elapsed_time, AccessibleRole, ElementHandle, ElementQuery,
};
use rustmin_gui::backend::types::{Address, ControlSessionPhase, DaemonAvailability, Peer};
use rustmin_gui::backend::wire::{
    Channel, ChatEntry, ChatEntryKind, ChatSummary, ControlPhase, FirewallMode, FirewallRules,
    FirewallState, MemberRole, MemberState, PortProtocol, PortRule, Presence, PublicNetwork,
    ReportReason, SystemFirewall,
};
use slint::platform::{Key, PointerEventButton, WindowEvent};
use std::cell::Cell;

struct Bench {
    window: MainWindow,
    channel: WorkerChannel,
    jobs: Rc<RefCell<Vec<Job>>>,
    notices: Rc<RefCell<Vec<String>>>,
    opened: Rc<RefCell<Vec<String>>>,
    quits: Rc<Cell<u32>>,
    // Its tasks never run, because nobody drives it.
    _runtime: tokio::runtime::Runtime,
}

impl Bench {
    fn new() -> Self {
        Self::with(Preferences::default())
    }

    fn with(prefs: Preferences) -> Self {
        init_no_event_loop();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let window = MainWindow::new().unwrap();
        let (tx, rx) = mpsc::channel();
        let channel = WorkerChannel { tx };
        let jobs = Rc::new(RefCell::new(Vec::new()));
        let notices = Rc::new(RefCell::new(Vec::new()));
        let quits = Rc::new(Cell::new(0));
        let (sent, told, ended) = (jobs.clone(), notices.clone(), quits.clone());
        let opened = Rc::new(RefCell::new(Vec::new()));
        let asked = opened.clone();
        register_callbacks(&window);
        let prefs = Preferences {
            language: Language::En,
            measure_latency: false,
            ..prefs
        };
        let mut controller = Controller::new(Parts {
            main_window: window.clone_strong(),
            outside: Outside {
                run: Box::new(move |_, job| sent.borrow_mut().push(job)),
                notify: Box::new(move |text| told.borrow_mut().push(text.to_string())),
                open: Box::new(move |address| {
                    asked.borrow_mut().push(address.to_string());
                    true
                }),
                quit: Box::new(move || ended.set(ended.get() + 1)),
            },
            tray: None,
            rx,
            channel: channel.clone(),
            runtime: runtime.handle().clone(),
            endpoint: Arc::new(Mutex::new(Endpoint {
                path: "/nowhere/daemon.sock".into(),
                number: 0,
            })),
            interval: Arc::new(AtomicU64::new(1)),
            wake: Arc::new(tokio::sync::Notify::new()),
            prefs,
            preferences_path: None,
        });
        controller.apply_language();
        controller.apply_preferences_to_ui();
        controller.apply_theme();
        controller.refresh();
        CONTROLLER.with(|c| *c.borrow_mut() = Some(controller));
        window.show().unwrap();
        let bench = Self {
            window,
            channel,
            jobs,
            notices,
            opened,
            quits,
            _runtime: runtime,
        };
        bench.resize(1180.0, 760.0);
        bench
    }

    fn ui(&self) -> Ui<'_> {
        self.window.global::<Ui>()
    }

    fn resize(&self, width: f32, height: f32) {
        let size = slint::LogicalSize::new(width, height);
        self.window.window().set_size(size);
        self.settle();
    }

    /// Lets the handlers of changed properties and the short animations run.
    fn settle(&self) {
        for _ in 0..4 {
            mock_elapsed_time(Duration::from_millis(60));
        }
    }

    fn wait(&self, milliseconds: u64) {
        mock_elapsed_time(Duration::from_millis(milliseconds));
        self.settle();
    }

    fn see(&self, snap: &DaemonSnapshot) {
        self.channel
            .tx
            .send(WorkerMessage::Snap {
                snap: Box::new(snap.clone()),
                asked_at: Instant::now(),
                endpoint: 0,
            })
            .unwrap();
        drain();
        self.settle();
    }

    /// The answer of the service to the oldest command that waits.
    fn answer(&self, response: Result<(), Failure>) {
        let request = match self.jobs.borrow_mut().remove(0) {
            Job::Command(request, _) => request,
            Job::PowerCycle(cycle) => WorkerRequest::PowerCycle {
                turned_off: true,
                stopped: !cycle.end(),
            },
            Job::Chat(_) | Job::Search(_) => panic!("not a command"),
        };
        self.channel
            .tx
            .send(WorkerMessage::Response {
                request,
                result: response,
                answered_at: Instant::now(),
                endpoint: 0,
            })
            .unwrap();
        drain();
        self.settle();
    }

    fn key(&self, text: impl Into<SharedString>) {
        let text = text.into();
        let window = self.window.window();
        window.dispatch_event(WindowEvent::KeyPressed { text: text.clone() });
        window.dispatch_event(WindowEvent::KeyReleased { text });
        self.settle();
    }

    fn with_control(&self, text: &str) {
        let window = self.window.window();
        let control: SharedString = Key::Control.into();
        window.dispatch_event(WindowEvent::KeyPressed {
            text: control.clone(),
        });
        self.key(text);
        window.dispatch_event(WindowEvent::KeyReleased { text: control });
        self.settle();
    }

    fn all(&self, role: AccessibleRole, label: &str) -> Vec<ElementHandle> {
        ElementQuery::from_root(&self.window)
            .match_accessible_role(role)
            .match_accessible_label(label)
            .find_all()
    }

    fn button(&self, label: &str) -> ElementHandle {
        let mut found = self.all(AccessibleRole::Button, label);
        assert_eq!(found.len(), 1, "buttons with the text {label:?}");
        found.remove(0)
    }

    fn click(&self, element: &ElementHandle) {
        element.mock_single_click(PointerEventButton::Left);
        self.settle();
    }

    fn click_at(&self, x: f32, y: f32) {
        let position = slint::LogicalPosition::new(x, y);
        let window = self.window.window();
        let button = PointerEventButton::Left;
        window.dispatch_event(WindowEvent::PointerMoved { position });
        window.dispatch_event(WindowEvent::PointerPressed { position, button });
        window.dispatch_event(WindowEvent::PointerReleased { position, button });
    }

    fn commands(&self) -> Vec<IpcCommand> {
        let jobs = self.jobs.borrow();
        jobs.iter()
            .filter_map(|job| match job {
                Job::Command(_, command) => Some(command.clone()),
                Job::PowerCycle(_) | Job::Chat(_) | Job::Search(_) => None,
            })
            .collect()
    }

    fn history(&self) -> Vec<EventKind> {
        let mut kinds = Vec::new();
        with_controller(|c| kinds = c.presenter.events_since(0).map(|e| e.kind).collect());
        kinds
    }

    fn dialog(&self) -> DialogState {
        self.ui().get_dialog()
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        CONTROLLER.with(|c| *c.borrow_mut() = None);
    }
}

fn middle(element: &ElementHandle) -> (f32, f32) {
    let (at, size) = (element.absolute_position(), element.size());
    (at.x + size.width / 2.0, at.y + size.height / 2.0)
}

fn member(rid: u64, channel: Channel) -> Peer {
    let mut peer = Peer::minimal(rid);
    peer.name = Some(format!("peer-{rid:03}"));
    peer.vip = Some(format!("192.0.2.{rid}"));
    peer.listed = true;
    peer.presence = Presence::Online;
    peer.channel = channel;
    if channel == Channel::Authenticated {
        peer.transport = Some("TCP".into());
    }
    peer
}

fn online(names: &[&str], peers: Vec<Peer>) -> DaemonSnapshot {
    let mut snap = DaemonSnapshot::loading();
    snap.availability = DaemonAvailability::Ready;
    snap.phase = ControlSessionPhase::Connected;
    snap.powered = true;
    snap.vpn.enabled = true;
    snap.vpn.control = ControlPhase::Online;
    snap.transport_control = true;
    snap.own_rid = Some(1);
    let members: Vec<u64> = peers.iter().map(|peer| peer.rid).collect();
    snap.networks = names
        .iter()
        .map(|name| Network {
            id: None,
            nid: Some(format!("{name}-nid")),
            name: name.to_string(),
            owned: false,
            peers: members.clone(),
            standing: Default::default(),
        })
        .collect();
    snap.peers = peers;
    snap
}

fn turned_off() -> DaemonSnapshot {
    let mut snap = online(&[], Vec::new());
    snap.phase = ControlSessionPhase::Disconnected;
    snap.powered = false;
    snap.vpn.enabled = false;
    snap.vpn.control = ControlPhase::Off;
    snap
}

fn refused(code: u32, message: &str) -> Failure {
    Failure::from(&ClientError::Daemon {
        code,
        message: message.into(),
    })
}

fn without_answer() -> Failure {
    Failure::from(&ClientError::Timeout)
}

#[test]
fn clicks_that_were_meant_to_leave_never_delete_the_network() {
    let bench = Bench::new();
    bench.see(&online(&["home"], vec![member(2, Channel::Absent)]));
    bench.ui().invoke_open_leave("home".into());
    bench.settle();
    let leave = bench.button("Leave network");
    let (x, y) = middle(&leave);
    bench.click(&leave);
    assert!(matches!(
        bench.commands()[..],
        [IpcCommand::LeaveNetworkByNid { .. }]
    ));
    bench.answer(Err(refused(423, "last administrator")));
    assert!(bench.dialog().delete_mode);

    // The second click of a double click, and an impatient third one.
    for _ in 0..3 {
        bench.click_at(x, y);
        bench.settle();
    }
    bench.ui().invoke_confirm_leave(false);
    let delete = bench.button("Delete network");
    assert_eq!(delete.accessible_enabled(), Some(false));
    delete.invoke_accessible_default_action();
    assert!(bench.commands().is_empty());

    let tick = "Delete this network for all members";
    bench.wait(1000);
    bench.click(&bench.all(AccessibleRole::Switch, tick)[0]);
    bench.click(&bench.button("Delete network"));
    assert!(matches!(
        bench.commands()[..],
        [IpcCommand::DeleteNetworkByNid { .. }]
    ));
    bench.answer(Err(refused(503, "the VPN is off")));

    // Another time the question starts without the tick.
    bench.key(Key::Escape);
    assert_eq!(bench.dialog().kind, dialog_kind::NONE);
    with_controller(|c| c.offer_delete("home".into(), Some("home-nid".into())));
    bench.settle();
    let delete = bench.button("Delete network");
    assert_eq!(delete.accessible_enabled(), Some(false));
}

#[test]
fn a_failure_while_the_window_is_hidden_waits_for_the_user() {
    let bench = Bench::with(Preferences {
        notifications: true,
        ..Preferences::default()
    });
    bench.see(&turned_off());
    bench.ui().invoke_toggle_power();
    with_controller(Controller::hide_window);
    bench.answer(Err(refused(
        500,
        "the TUN device could not be opened: busy",
    )));
    assert_eq!(bench.dialog().kind, dialog_kind::NONE);
    assert!(bench.history().contains(&EventKind::OperationFailed));
    assert_eq!(bench.notices.borrow().len(), 1, "{:?}", bench.notices);
    with_controller(Controller::show_window);
    assert_eq!(bench.dialog().kind, dialog_kind::MESSAGE);
    assert!(!bench.dialog().body.is_empty());

    // A new command makes the old result worthless.
    bench.ui().invoke_close_dialog();
    bench.see(&turned_off());
    bench.ui().invoke_toggle_power();
    with_controller(Controller::hide_window);
    bench.answer(Err(refused(500, "busy")));
    bench.see(&turned_off());
    with_controller(Controller::toggle_power);
    bench.answer(Ok(()));
    with_controller(Controller::show_window);
    assert_eq!(bench.dialog().kind, dialog_kind::NONE);
}

#[test]
fn a_password_goes_away_with_the_window_and_does_not_come_back() {
    let bench = Bench::new();
    bench.see(&online(&["home"], Vec::new()));
    let is_ready = || bench.button("Join network").accessible_enabled() == Some(true);
    let type_password = || {
        for letter in ["s", "e", "c", "r", "e", "t"] {
            bench.key(letter);
        }
    };
    bench.with_control("j");
    for letter in ["w", "o", "r", "k", "\n"] {
        bench.key(letter);
    }
    type_password();
    assert!(is_ready());
    with_controller(Controller::hide_window);
    with_controller(Controller::show_window);
    bench.settle();
    assert_eq!(bench.dialog().kind, dialog_kind::JOIN, "the dialog stays");
    assert!(!is_ready(), "the password is gone");
    bench.with_control("z");
    assert!(!is_ready(), "and undo does not bring it back");

    // The same after a refusal of the server.
    type_password();
    bench.click(&bench.button("Join network"));
    assert_eq!(bench.commands().len(), 1);
    bench.answer(Err(refused(500, "wrong password")));
    bench.with_control("z");
    assert!(!is_ready());
    assert!(!bench.dialog().error.is_empty());
}

#[test]
fn the_name_of_this_device_is_changed_from_the_settings() {
    let bench = Bench::new();
    let named = |name: &str| {
        let mut snap = online(&["home"], Vec::new());
        snap.own_name = Some(name.to_string());
        snap
    };
    let asked = |name: &str| IpcCommand::RenameDevice { name: name.into() };
    let mut off = turned_off();
    off.own_name = Some("old".to_string());
    bench.see(&off);
    bench.ui().invoke_go_to_page(page::SETTINGS);
    bench.settle();
    let button = || bench.button("Change name");
    assert_eq!(button().accessible_enabled(), Some(false), "the VPN is off");

    // The field starts with the current name, selected, so typing replaces it.
    bench.see(&named("old"));
    bench.click(&button());
    assert_eq!(bench.dialog().kind, dialog_kind::RENAME);
    assert_eq!(bench.dialog().name, "old");
    for letter in ["n", "e", "w", " ", "\n"] {
        bench.key(letter);
    }
    assert!(bench.dialog().pending);
    bench.key("\n");
    assert_eq!(bench.commands(), [asked("new")], "sent once");

    // A server that is silent may have the name already. The same request can go again.
    let silent =
        "The server did not confirm the new name: timeout while waiting for the confirmation";
    bench.answer(Err(refused(503, silent)));
    assert!(bench.dialog().undecided && !bench.dialog().pending);
    bench.key("\n");
    assert_eq!(bench.commands(), [asked("new")]);
    bench.answer(Err(refused(
        409,
        "the server refused the new name: error Forbidden",
    )));
    assert!(!bench.dialog().undecided && !bench.dialog().error.is_empty());
    // The members see the new name already, so this is not "couldn't change".
    bench.key("\n");
    let unsaved = "The server has the new name, but this computer did not save it: disk full";
    bench.answer(Err(refused(500, unsaved)));
    assert_eq!(bench.dialog().error, unsaved);
    bench.key("\n");
    bench.answer(Ok(()));
    assert_eq!(bench.dialog().kind, dialog_kind::NONE);
    assert!(bench.ui().get_toast().contains("new"));
    bench.see(&named("new"));
    assert_eq!(bench.ui().get_identity().name, "new");

    // The longest name without spaces leaves the button inside the smallest window.
    bench
        .window
        .window()
        .set_size(slint::LogicalSize::new(760.0, 520.0));
    let place = |name: &str| {
        bench.see(&named(name));
        bench.settle();
        let found = button();
        (found.absolute_position().x, found.size().width)
    };
    let (x, width) = place(&"W".repeat(64));
    assert_eq!((x, width), place("new"));
    assert!(x + width <= 760.0, "{x} {width}");

    // Nothing is sent for a name without anything to see or for one that is too long.
    bench.ui().invoke_open_rename();
    for name in ["  ", "\u{200b}", "x".repeat(65).as_str()] {
        bench.ui().invoke_confirm_rename(name.into());
        assert!(!bench.dialog().pending && !bench.dialog().error.is_empty());
    }
    assert!(bench.commands().is_empty());
}

#[test]
fn the_search_shortcut_works_from_every_page() {
    let bench = Bench::new();
    bench.see(&online(&["home"], vec![member(2, Channel::Absent)]));
    for page in [page::NETWORKS, page::CHAT, page::ACTIVITY, page::SETTINGS] {
        bench.ui().invoke_go_to_page(page);
        bench.settle();
        bench.with_control("f");
        assert_eq!(bench.ui().get_page(), page::NETWORKS);
        bench.key("x");
        assert_eq!(bench.ui().get_search(), "x", "from page {page}");
        bench.key(Key::Escape);
        assert_eq!(bench.ui().get_search(), "");
    }
    // Later the page opens without the keyboard in the field.
    bench.ui().invoke_go_to_page(page::ACTIVITY);
    bench.settle();
    bench.ui().invoke_go_to_page(page::NETWORKS);
    bench.settle();
    bench.key("x");
    assert_eq!(bench.ui().get_search(), "");
}

#[test]
fn a_dialog_keeps_the_keyboard_and_gives_it_back() {
    let bench = Bench::new();
    bench.see(&online(&["home"], vec![member(2, Channel::Absent)]));
    for (label, kind) in [("Join", dialog_kind::JOIN), ("Create", dialog_kind::CREATE)] {
        bench.click(&bench.button(label));
        assert_eq!(bench.dialog().kind, kind);
        bench.key(Key::Escape);
        assert_eq!(bench.dialog().kind, dialog_kind::NONE);
        // The button that opened it has the keyboard again.
        bench.key(" ");
        assert_eq!(bench.dialog().kind, kind, "{label}");
        // The page behind changes, and the dialog still answers the keyboard.
        with_controller(|c| c.go_to_page(page::ACTIVITY));
        bench.settle();
        bench.key("a");
        let field = &bench.all(AccessibleRole::TextInput, "Network name")[0];
        assert_eq!(field.accessible_value().as_deref(), Some("a"), "{label}");
        bench.key(Key::Escape);
        assert_eq!(bench.dialog().kind, dialog_kind::NONE);
        bench.ui().invoke_go_to_page(page::NETWORKS);
        bench.settle();
    }
    // The Tab key never stops at a place without a mark: from the page to the first control.
    bench.ui().invoke_go_to_page(page::NETWORKS);
    bench.key(Key::Tab);
    bench.key(Key::Tab);
    bench.key(" ");
    assert_eq!(bench.ui().get_page(), page::CHAT);
}

#[test]
fn a_double_click_in_a_small_window_connects_the_member_under_it() {
    let bench = Bench::new();
    bench.resize(760.0, 560.0);
    let peers = (2..12).map(|rid| member(rid, Channel::Absent)).collect();
    bench.see(&online(&["home"], peers));
    let row = |rid: u64| {
        ElementQuery::from_root(&bench.window)
            .match_accessible_role(AccessibleRole::ListItem)
            .match_predicate(move |e| {
                let label = e.accessible_label().unwrap_or_default();
                label.starts_with(&format!("peer-{rid:03},"))
            })
            .find_first()
            .unwrap()
    };
    let before = row(6).absolute_position().y;
    let y = middle(&row(6)).1;
    bench.click_at(200.0, y);
    bench.settle();
    assert!(bench.ui().get_detail().shown);
    assert_eq!(row(6).absolute_position().y, before, "the rows stay");
    bench.click_at(200.0, y);
    bench.settle();
    assert_eq!(
        bench.commands(),
        [IpcCommand::ConnectPeerViaBroker { rid: 6 }]
    );
}

#[test]
fn the_last_choice_of_the_transport_is_the_one_that_is_sent() {
    let bench = Bench::new();
    bench.see(&online(&["home"], vec![member(2, Channel::Absent)]));
    let choose = |mode: TransportMode| with_controller(|c| c.choose_transport(2, mode));
    choose(TransportMode::Automatic);
    assert!(bench.commands().is_empty(), "it is already in use");
    choose(TransportMode::Tcp);
    choose(TransportMode::Enet);
    choose(TransportMode::Relay);
    let sent = |mode| IpcCommand::SetPeerTransport { rid: 2, mode };
    assert_eq!(bench.commands(), [sent(TransportMode::Tcp)]);
    // The service answers, and then it shows the new choice.
    let shows = |mode| {
        let mut peer = member(2, Channel::Absent);
        peer.policy.mode = mode;
        bench.see(&online(&["home"], vec![peer]));
    };
    bench.answer(Ok(()));
    assert!(
        bench.commands().is_empty(),
        "the service does not show it yet"
    );
    shows(TransportMode::Tcp);
    assert_eq!(bench.commands(), [sent(TransportMode::Relay)]);
    // Back to the first one, while the other is on its way.
    choose(TransportMode::Automatic);
    bench.answer(Ok(()));
    shows(TransportMode::Relay);
    assert_eq!(bench.commands(), [sent(TransportMode::Automatic)]);
    bench.answer(Ok(()));
    shows(TransportMode::Automatic);
    assert!(bench.commands().is_empty());
}

#[test]
fn an_answer_that_did_not_come_is_not_called_a_failure() {
    let bench = Bench::new();
    bench.see(&online(&["home"], vec![member(2, Channel::Absent)]));
    with_controller(|c| c.peer_command(2, PeerCommand::Connect));
    bench.answer(Err(without_answer()));
    assert_eq!(bench.ui().get_toast_tone(), 1);
    assert!(!bench.history().contains(&EventKind::ConnectionFailed));

    let unconfirmed = "The server did not confirm the new network in time; it may have been created anyway: timed out";
    bench.ui().invoke_open_create();
    bench
        .ui()
        .invoke_confirm_create("work".into(), "secret".into(), "secret".into());
    bench.answer(Err(refused(504, unconfirmed)));
    assert!(!bench.dialog().error.is_empty());
    assert!(!bench.history().contains(&EventKind::OperationFailed));
    // It was created after all.
    bench.see(&online(&["home", "work"], vec![member(2, Channel::Absent)]));
    assert_eq!(bench.dialog().kind, dialog_kind::NONE);
    let history = bench.history();
    assert_eq!(
        history.last(),
        Some(&EventKind::CreatedNetwork),
        "{history:?}"
    );
}

#[test]
fn a_second_request_for_a_network_waits_for_the_first() {
    let bench = Bench::new();
    bench.see(&online(&["home"], Vec::new()));
    let join = |name: &str| {
        bench.ui().invoke_open_join();
        bench
            .ui()
            .invoke_confirm_join(name.into(), "secret".into(), false);
    };
    join("work");
    bench.ui().invoke_close_dialog();
    join("work");
    assert_eq!(bench.commands().len(), 1);
    assert!(!bench.dialog().error.is_empty());
    bench.answer(Err(refused(500, "wrong password")));
    assert_eq!(bench.dialog().error, "", "the first one has ended");

    // Names that look the same are the same, and the service gets what was typed.
    join("ho\u{200b}me");
    assert!(bench.dialog().error.contains("already in"));
    for blank in ["", "  ", "\u{200b}"] {
        join(blank);
        assert_eq!(bench.dialog().error, "Enter the name of the network.");
    }
    join(" caf\u{e9}\u{200b} ");
    assert!(matches!(
        &bench.commands()[..],
        [IpcCommand::JoinNetwork { network_name, .. }] if network_name == "caf\u{e9}\u{200b}"
    ));
    assert_eq!(bench.dialog().name, "caf\u{e9}");
}

#[test]
fn only_an_answer_that_means_success_is_one() {
    let action = |success| IpcResponse::NetworkActionResult {
        success,
        network_id: None,
        message: "no".into(),
    };
    assert!(done(action(true)).is_ok());
    let failure = done(action(false)).unwrap_err();
    assert_eq!(
        (failure.cause, &failure.text[..]),
        (Cause::Refused(409), "no")
    );
    assert!(done(IpcResponse::Error {
        code: 500,
        message: "no".into()
    })
    .is_err());
}

#[test]
fn a_restart_of_the_session_is_asked_for_and_finished() {
    let bench = Bench::new();
    let mut taken = online(&["home"], Vec::new());
    taken.phase = ControlSessionPhase::Disconnected;
    taken.vpn.control = ControlPhase::Replaced;
    bench.see(&taken);
    bench.ui().invoke_notice_act();
    assert_eq!(bench.dialog().kind, dialog_kind::POWER_CYCLE);
    // The session came back while the question was open.
    bench.see(&online(&["home"], Vec::new()));
    bench.ui().invoke_confirm_power_cycle();
    assert!(bench.jobs.borrow().is_empty());

    bench.see(&taken);
    bench.ui().invoke_notice_act();
    bench.ui().invoke_confirm_power_cycle();
    assert!(matches!(bench.jobs.borrow()[..], [Job::PowerCycle(_)]));
    // Closing the program now would leave the VPN off.
    with_controller(Controller::quit);
    assert_eq!(bench.quits.get(), 0);
    bench.answer(Ok(()));
    assert_eq!(bench.quits.get(), 1);
}

#[test]
fn a_late_answer_of_the_service_before_changes_nothing() {
    let bench = Bench::new();
    bench.see(&online(&["home"], vec![member(2, Channel::Authenticated)]));
    with_controller(|c| {
        c.measuring.insert(2, c.presenter.link(2).cloned());
    });
    let latency = |endpoint| WorkerMessage::Latency {
        rid: 2,
        result: Ok(Duration::from_millis(9)),
        timestamp: SystemTime::now(),
        instant: Instant::now(),
        endpoint,
    };
    let measuring = || {
        let mut measuring = false;
        with_controller(|c| measuring = c.measuring.contains_key(&2));
        measuring
    };
    bench.channel.tx.send(latency(7)).unwrap();
    drain();
    assert!(measuring());
    bench.channel.tx.send(latency(0)).unwrap();
    drain();
    assert!(!measuring());
}

#[test]
fn a_failed_measurement_is_not_shown_for_the_next_connection() {
    let bench = Bench::new();
    let connected = |age| {
        let mut peer = member(2, Channel::Authenticated);
        peer.connected_ms = Some(age);
        online(&["home"], vec![peer])
    };
    let start = || {
        with_controller(|c| {
            let link = c.presenter.link(2).cloned();
            c.measuring.insert(2, link);
        });
    };
    let fail = || {
        let message = WorkerMessage::Latency {
            rid: 2,
            result: Err(latency::PingFailure::NoReply),
            timestamp: SystemTime::now(),
            instant: Instant::now(),
            endpoint: 0,
        };
        bench.channel.tx.send(message).unwrap();
        drain();
        bench.settle();
    };
    let note = || bench.ui().get_detail().latency_measured_at.to_string();
    bench.see(&connected(60_000));
    bench.ui().invoke_select_peer("2".into());
    start();
    fail();
    assert!(note().starts_with("Last attempt failed"), "{:?}", note());

    bench.see(&online(&["home"], vec![member(2, Channel::Absent)]));
    bench.see(&connected(100));
    assert_eq!(note(), "");

    // The measurement began on the connection before, and its answer comes late.
    start();
    bench.see(&connected(0));
    bench.see(&online(&["home"], vec![member(2, Channel::Absent)]));
    let mut other = connected(100);
    other.peers[0].transport = Some("ENET".into());
    bench.see(&other);
    fail();
    assert_eq!(note(), "");
}

#[test]
fn a_measurement_remembers_its_connection() {
    let bench = Bench::new();
    let mut snap = online(&["home"], vec![member(2, Channel::Authenticated)]);
    // This computer does not have the address, so nothing is sent.
    snap.vip = Address::Known {
        ip: "192.0.2.1".into(),
        mac: None,
    };
    bench.see(&snap);
    with_controller(|c| {
        c.measure(2);
        let link = c.presenter.link(2).cloned();
        assert!(link.is_some());
        assert_eq!(c.measuring.get(&2), Some(&link));
    });
}

#[test]
fn a_filter_in_the_compact_window_says_that_it_hides_members() {
    let bench = Bench::with(Preferences {
        mode: WindowMode::Compact,
        ..Preferences::default()
    });
    bench.resize(340.0, 480.0);
    let peers = vec![
        member(2, Channel::Authenticated),
        member(3, Channel::Absent),
    ];
    bench.see(&online(&["home"], peers));
    let label = "Connected only  ×";
    assert!(bench.all(AccessibleRole::Button, label).is_empty());
    bench.ui().invoke_connected_filter_changed(true);
    bench.settle();
    let shown = |bench: &Bench| bench.ui().get_list_rows().iter().count();
    assert_eq!(shown(&bench), 2);
    bench.click(&bench.button(label));
    assert_eq!(shown(&bench), 3);
    assert!(bench.all(AccessibleRole::Button, label).is_empty());
}

#[test]
fn a_network_can_be_closed_in_the_results_of_a_search() {
    let bench = Bench::new();
    bench.see(&online(&["home"], vec![member(2, Channel::Absent)]));
    let rows = || bench.ui().get_list_rows().iter().count();
    bench.ui().invoke_toggle_network("home".into());
    assert_eq!(rows(), 1);
    bench.ui().invoke_search_edited("peer".into());
    assert_eq!(rows(), 2, "the result is shown");
    bench.ui().invoke_toggle_network("home".into());
    assert_eq!(rows(), 1);
    bench.ui().invoke_search_edited("peer-0".into());
    assert_eq!(rows(), 2, "another search starts open");
    bench.ui().invoke_search_edited("".into());
    assert_eq!(rows(), 1, "the choice from before is still there");
}

#[test]
fn a_long_name_stays_inside_the_dialog() {
    let bench = Bench::new();
    let name = "n".repeat(63);
    bench.see(&online(&[&name], Vec::new()));
    bench.ui().invoke_open_leave(name.as_str().into());
    bench.settle();
    for (width, height) in [(1180.0, 760.0), (760.0, 520.0)] {
        bench.resize(width, height);
        let close = bench.button("Close");
        let right = close.absolute_position().x + close.size().width;
        let frame = bench.all(AccessibleRole::Groupbox, &format!("Leave {name}?"));
        let edge = frame[0].absolute_position().x + frame[0].size().width;
        assert!(right <= edge, "{right} > {edge} at {width}");
    }
}

#[test]
fn an_answer_at_the_bottom_covers_nothing() {
    for mode in [WindowMode::Full, WindowMode::Compact] {
        std::thread::spawn(move || {
            let bench = Bench::with(Preferences {
                mode,
                ..Preferences::default()
            });
            if mode == WindowMode::Compact {
                bench.resize(340.0, 480.0);
            }
            let peers = (2..60).map(|rid| member(rid, Channel::Absent)).collect();
            bench.see(&online(&["home"], peers));
            let list = |bench: &Bench| {
                let list = bench.all(AccessibleRole::List, "Networks and members");
                list[0].absolute_position().y + list[0].size().height
            };
            let before = list(&bench);
            bench.ui().invoke_copy_text("192.0.2.2".into());
            bench.settle();
            let line = bench.all(AccessibleRole::Text, "Copied: 192.0.2.2");
            assert!(!line.is_empty());
            assert!(line
                .iter()
                .all(|line| line.absolute_position().y >= list(&bench)));
            assert_eq!(list(&bench), before, "a short answer moves nothing");
        })
        .join()
        .unwrap();
    }
}

#[test]
fn every_control_is_large_enough_in_every_theme() {
    let bench = Bench::new();
    let peers = vec![
        member(2, Channel::Authenticated),
        member(3, Channel::Absent),
    ];
    let mut snap = online(&["home"], peers);
    snap.chats = vec![chat(8, "home", None, true, 1)];
    bench.see(&snap);
    bench.ui().invoke_select_peer("3".into());
    let roles = [
        AccessibleRole::Button,
        AccessibleRole::Switch,
        AccessibleRole::Tab,
        AccessibleRole::RadioButton,
        AccessibleRole::Checkbox,
        AccessibleRole::Combobox,
        AccessibleRole::TextInput,
        AccessibleRole::ListItem,
    ];
    let check = |place: &str| {
        let controls: Vec<ElementHandle> = roles
            .iter()
            .flat_map(|role| {
                ElementQuery::from_root(&bench.window)
                    .match_accessible_role(*role)
                    .find_all()
            })
            .collect();
        assert!(controls.len() > 8, "{place}: {}", controls.len());
        for control in controls {
            let size = control.size();
            let what = (control.accessible_role(), control.accessible_label());
            assert!(
                size.width.min(size.height) >= 23.9,
                "{place}, {what:?}: {size:?}"
            );
        }
    };
    for (theme, name) in themes::PRESETS.iter().enumerate() {
        bench.ui().invoke_theme_changed(theme as i32);
        for page in [page::NETWORKS, page::CHAT, page::ACTIVITY, page::SETTINGS] {
            bench.ui().invoke_go_to_page(page);
            bench.settle();
            check(&format!("{name}, page {page}"));
        }
        bench.ui().invoke_go_to_page(page::NETWORKS);
        bench.ui().set_search("peer".into());
        bench.ui().invoke_search_edited("peer".into());
        bench.ui().invoke_open_create();
        bench.settle();
        check(&format!("{name}, dialog"));
        bench.ui().invoke_close_dialog();
        bench.settle();
    }
}

#[test]
fn a_disabled_control_says_why() {
    let bench = Bench::new();
    bench.see(&turned_off());
    let why = "Turn the VPN on first";
    for label in ["Join", "Create", "Connected only"] {
        let button = bench.button(label);
        assert_eq!(button.accessible_enabled(), Some(false), "{label}");
        assert_eq!(button.accessible_description().as_deref(), Some(why));
    }
    let mut stopped = DaemonSnapshot::loading();
    stopped.availability = DaemonAvailability::NoDaemon;
    bench.see(&stopped);
    let power = &bench.all(AccessibleRole::Switch, "VPN")[0];
    assert_eq!(power.accessible_enabled(), Some(false));
    let why = "The VPN service is not available";
    assert_eq!(power.accessible_description().as_deref(), Some(why));
}

#[test]
fn a_large_map_shows_the_member_that_is_clicked() {
    let bench = Bench::new();
    bench.see(&online(&["home"], vec![member(2, Channel::Authenticated)]));
    bench.ui().invoke_go_to_page(page::ACTIVITY);
    bench.settle();
    let symbol = || {
        ElementQuery::from_root(&bench.window)
            .match_accessible_role(AccessibleRole::Button)
            .match_predicate(|e| {
                let label = e.accessible_label().unwrap_or_default();
                label.starts_with("peer-002,")
            })
            .find_first()
            .unwrap()
    };
    for _ in 0..2 {
        bench.click(&symbol());
        assert!(
            bench.ui().get_detail().shown,
            "a second click keeps it open"
        );
    }
    bench.ui().invoke_select_peer("2".into());
    assert!(!bench.ui().get_detail().shown);
}

#[test]
fn a_second_click_in_the_compact_window_does_not_tick_the_deletion() {
    let bench = Bench::with(Preferences {
        mode: WindowMode::Compact,
        ..Preferences::default()
    });
    bench.resize(340.0, 480.0);
    bench.see(&online(&["home"], vec![member(2, Channel::Absent)]));
    with_controller(|c| c.offer_delete("home".into(), Some("home-nid".into())));
    bench.settle();
    let switch = || {
        let tick = "Delete this network for all members";
        bench.all(AccessibleRole::Switch, tick).remove(0)
    };
    bench.click(&switch());
    assert_eq!(switch().accessible_checked(), Some(false));
    bench.wait(1000);
    bench.click(&switch());
    assert_eq!(switch().accessible_checked(), Some(true));
}

#[test]
fn leaving_follows_the_network_and_not_its_name() {
    let bench = Bench::new();
    bench.see(&online(&["home"], Vec::new()));
    bench.ui().invoke_open_leave("home".into());
    // Another network that looks the same comes first now and has the name.
    let mut two = online(&["home (2)", "home"], Vec::new());
    two.networks[0].nid = Some("home-nid".into());
    two.networks[1].nid = Some("another-nid".into());
    bench.see(&two);
    bench.ui().invoke_confirm_leave(false);
    match &bench.commands()[..] {
        [IpcCommand::LeaveNetworkByNid { nid }] => assert_eq!(nid, "home-nid"),
        other => panic!("{} commands", other.len()),
    }
}

#[test]
fn a_power_cycle_goes_on_when_the_service_does_not_answer_in_time() {
    let failed = |cause| {
        Err(Failure {
            cause,
            text: String::new(),
        })
    };
    assert!(may_be_off(&Ok(())));
    assert!(may_be_off(&failed(Cause::Timeout)));
    assert!(may_be_off(&failed(Cause::Refused(500))));
    assert!(!may_be_off(&failed(Cause::Refused(403))));
    assert!(!may_be_off(&failed(Cause::Unreachable)));
}

#[test]
fn a_closed_window_does_not_come_back_while_the_program_ends() {
    let bench = Bench::new();
    let mut taken = online(&["home"], Vec::new());
    taken.phase = ControlSessionPhase::Disconnected;
    taken.vpn.control = ControlPhase::Replaced;
    bench.see(&taken);
    bench.ui().invoke_notice_act();
    bench.ui().invoke_confirm_power_cycle();
    with_controller(|c| {
        c.quit();
        c.set_tray_availability(TrayAvailability::Unavailable);
        assert!(!c.window_visible);
    });
    bench.answer(Ok(()));
    assert_eq!(bench.quits.get(), 1);
}

#[test]
fn the_search_shortcut_keeps_the_keyboard_while_the_vpn_is_off() {
    let bench = Bench::new();
    bench.see(&turned_off());
    for page in [page::ACTIVITY, page::SETTINGS] {
        bench.ui().invoke_go_to_page(page);
        bench.settle();
        bench.with_control("f");
        assert_eq!(bench.ui().get_page(), page::NETWORKS);
        bench.with_control("4");
        assert_eq!(bench.ui().get_page(), page::SETTINGS, "from page {page}");
    }
}

#[test]
fn a_failure_that_is_over_is_not_shown_with_the_window() {
    let bench = Bench::new();
    bench.see(&turned_off());
    with_controller(Controller::put_window_away);
    bench.ui().invoke_toggle_power();
    bench.answer(Err(refused(501, "the TAP interface did not open")));
    with_controller(|c| assert!(c.waiting.is_some()));
    // The service tries again by itself. This device has no network, so there is no session.
    let mut on = online(&[], Vec::new());
    on.phase = ControlSessionPhase::Disconnected;
    bench.see(&on);
    with_controller(Controller::show_window);
    bench.settle();
    assert_eq!(bench.dialog().kind, dialog_kind::NONE);
}

#[test]
fn a_create_without_a_result_is_no_failure_in_the_dialog() {
    let bench = Bench::new();
    bench.see(&online(&["home"], Vec::new()));
    bench.ui().invoke_open_create();
    bench
        .ui()
        .invoke_confirm_create("casa".into(), "secret-1".into(), "secret-1".into());
    bench.answer(Err(refused(
        409,
        "The server created the network, but the control session changed before it was registered here; it appears again when you join it",
    )));
    assert!(bench.dialog().undecided);
    assert!(!bench.history().contains(&EventKind::OperationFailed));
    bench.see(&online(&["casa", "home"], Vec::new()));
    assert_eq!(bench.dialog().kind, dialog_kind::NONE);
    assert!(bench.history().contains(&EventKind::CreatedNetwork));
}

#[test]
fn the_pictures_of_the_themes_follow_the_desktop() {
    let bench = Bench::new();
    let background = || {
        let themes = bench.ui().get_themes();
        themes.row_data(0).unwrap().bg
    };
    let mut seen = Vec::new();
    for scheme in [2, 1, 2] {
        bench.window.invoke_apply_scheme(scheme);
        bench.settle();
        seen.push(background());
    }
    assert_eq!(seen[0], seen[2]);
    assert_ne!(seen[0], seen[1]);
}

#[test]
fn a_change_of_the_transport_is_not_called_connecting() {
    let bench = Bench::new();
    bench.see(&online(&["home"], vec![member(2, Channel::Absent)]));
    bench.ui().invoke_select_peer("2".into());
    bench.settle();
    with_controller(|c| c.send_transport(2, TransportMode::Tcp));
    bench.settle();
    assert_eq!(bench.commands().len(), 1);
    assert!(bench.all(AccessibleRole::Button, "Connecting…").is_empty());
    assert!(!bench.all(AccessibleRole::Button, "Connect").is_empty());
}

#[test]
fn fonts_that_are_known_late_are_used() {
    let bench = Bench::new();
    let fonts = fonts::Fonts {
        interface: "Sans of the desktop".into(),
        monospace: "Mono of the desktop".into(),
    };
    let tx = &bench.channel.tx;
    tx.send(WorkerMessage::Fonts(fonts)).unwrap();
    drain();
    bench.settle();
    let theme = bench.window.global::<Theme>();
    assert_eq!(theme.get_sans_font(), "Sans of the desktop");
    assert_eq!(theme.get_mono_font(), "Mono of the desktop");
}

#[test]
fn turning_off_during_a_power_cycle_wins() {
    let bench = Bench::new();
    let mut taken = online(&["home"], Vec::new());
    taken.phase = ControlSessionPhase::Disconnected;
    taken.vpn.control = ControlPhase::Replaced;
    bench.see(&taken);
    bench.ui().invoke_notice_act();
    bench.ui().invoke_confirm_power_cycle();
    bench.see(&turned_off());
    let button = bench.all(AccessibleRole::Switch, "VPN").remove(0);
    assert_eq!(
        button.accessible_description().as_deref(),
        Some("Turn VPN off")
    );
    button.invoke_accessible_default_action();
    bench.settle();
    with_controller(|c| assert_eq!(c.toggling, Some(false)));
    assert!(!bench.ui().get_identity().can_stop);
    // A second click changes nothing, and closing still waits for the last step.
    bench.ui().invoke_toggle_power();
    with_controller(Controller::quit);
    assert_eq!((bench.jobs.borrow().len(), bench.quits.get()), (1, 0));
    let Job::PowerCycle(cycle) = &bench.jobs.borrow()[0] else {
        panic!("only the cycle runs");
    };
    assert!(cycle.stopped());
}

#[test]
fn between_the_halves_of_a_power_cycle_nothing_offers_to_turn_on() {
    let bench = Bench::new();
    let mut taken = online(&["home"], Vec::new());
    taken.phase = ControlSessionPhase::Disconnected;
    taken.vpn.control = ControlPhase::Replaced;
    bench.see(&taken);
    bench.ui().invoke_notice_act();
    bench.ui().invoke_confirm_power_cycle();
    bench.see(&turned_off());
    for label in ["Turn on", "Turn VPN on"] {
        for page in [page::NETWORKS, page::ACTIVITY] {
            bench.ui().invoke_go_to_page(page);
            bench.settle();
            assert!(bench.all(AccessibleRole::Button, label).is_empty());
        }
    }
    let path = || {
        let mut path = String::new();
        with_controller(|c| path = c.endpoint().path);
        path
    };
    let before = path();
    with_controller(|c| c.change_socket(Some("/run/other.sock".into())));
    assert_eq!(path(), before);
    assert!(!bench.ui().get_socket_error().is_empty());
}

/// Answers "off" at once, and "on" only after an "off" that came later, as the service does.
async fn slow_service(listener: tokio::net::UnixListener, seen: Arc<Mutex<Vec<bool>>>) {
    use rustmin_gui::backend::wire::HANDSHAKE_SIZE;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let turned_off = Arc::new(tokio::sync::Notify::new());
    loop {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut greeting = [0; HANDSHAKE_SIZE];
        client.read_exact(&mut greeting).await.unwrap();
        client.write_all(&greeting).await.unwrap();
        client.read_u16_le().await.unwrap();
        let mut request = vec![0; client.read_u32_le().await.unwrap() as usize];
        client.read_exact(&mut request).await.unwrap();
        let on = String::from_utf8(request).unwrap().contains("true");
        seen.lock().unwrap().push(on);
        let turned_off = turned_off.clone();
        tokio::spawn(async move {
            let answer: &[u8] = if on {
                turned_off.notified().await;
                br#"{"Error":{"code":409,"message":"the VPN was turned off"}}"#
            } else {
                turned_off.notify_waiters();
                br#"{"Success":{"message":"The VPN is off"}}"#
            };
            client.write_u32_le(answer.len() as u32).await.unwrap();
            client.write_all(answer).await.unwrap();
        });
    }
}

#[tokio::test]
async fn a_power_off_is_sent_while_the_service_still_turns_on() {
    let folder = std::env::temp_dir().join(format!("rustmin-gui-cycle-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let path = folder.join("daemon.sock");
    let seen = Arc::new(Mutex::new(Vec::new()));
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    let service = tokio::spawn(slow_service(listener, seen.clone()));
    let cycle = Arc::new(PowerCycle::default());
    let click = async {
        while !seen.lock().unwrap().contains(&true) {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert!(cycle.stop());
    };
    let endpoint = Endpoint {
        path: path.display().to_string(),
        number: 0,
    };
    let job = run_job(&endpoint, Job::PowerCycle(cycle.clone()));
    let both = async { tokio::join!(job, click).0 };
    let message = tokio::time::timeout(Duration::from_secs(10), both)
        .await
        .expect("the power off must not wait for the end of turning on");
    let WorkerMessage::Response {
        request, result, ..
    } = message
    else {
        panic!("another message");
    };
    service.abort();
    std::fs::remove_dir_all(&folder).unwrap();
    assert!(matches!(
        request,
        WorkerRequest::PowerCycle { stopped: true, .. }
    ));
    assert!(result.is_ok());
    assert_eq!(*seen.lock().unwrap(), [false, true, false, false]);
}

#[test]
fn turning_off_when_the_power_cycle_just_ended_is_a_command_of_its_own() {
    let bench = Bench::new();
    let mut taken = online(&["home"], Vec::new());
    taken.phase = ControlSessionPhase::Disconnected;
    taken.vpn.control = ControlPhase::Replaced;
    bench.see(&taken);
    bench.ui().invoke_notice_act();
    bench.ui().invoke_confirm_power_cycle();
    if let Job::PowerCycle(cycle) = &bench.jobs.borrow()[0] {
        assert!(cycle.end());
    }
    bench.ui().invoke_toggle_power();
    assert!(matches!(
        bench.commands()[..],
        [IpcCommand::SwitchPower { enable: false }]
    ));
}

fn chat(id: u64, name: &str, rid: Option<u64>, unread: bool, revision: u64) -> ChatSummary {
    ChatSummary {
        id,
        name: name.into(),
        nid: rid.is_none().then(|| format!("{name}-nid")),
        rid,
        unread,
        revision,
    }
}

fn message(id: u64, author: u64, text: &str) -> ChatEntry {
    ChatEntry {
        id,
        sent_ms: 1_700_000_000_000 + id * 1000,
        author,
        own: author == 1,
        name: Some(format!("peer-{author:03}")),
        kind: ChatEntryKind::Text,
        text: text.into(),
        reply_to: None,
        edited: false,
        deleted: false,
        blocked: false,
    }
}

impl Bench {
    /// The request of the chat that waits for its answer. There is at most one here.
    fn asked_chat(&self) -> Option<chat::Request> {
        let mut jobs = self.jobs.borrow_mut();
        assert!(jobs.len() <= 1, "{} requests", jobs.len());
        match jobs.pop() {
            Some(Job::Chat(request)) => Some(request),
            Some(_) => panic!("another command"),
            None => None,
        }
    }

    fn answer_chat(&self, request: chat::Request, answer: chat::Answer) {
        let message = WorkerMessage::Chat {
            request,
            answer,
            endpoint: 0,
        };
        self.channel.tx.send(message).unwrap();
        drain();
        self.settle();
    }

    fn chat_texts(&self) -> Vec<String> {
        let lines = self.ui().get_chat_lines();
        lines.iter().map(|line| line.content.to_string()).collect()
    }
}

fn page_of(chat: u64, revision: u64, entries: Vec<ChatEntry>) -> chat::Answer {
    Ok(Some(chat::Messages {
        chat,
        more: false,
        revision,
        entries,
    }))
}

#[test]
fn a_chat_is_read_when_somebody_looks_and_only_after_a_change() {
    let bench = Bench::with(Preferences {
        notifications: true,
        ..Preferences::default()
    });
    let mut snap = online(&["home"], vec![member(2, Channel::Absent)]);
    let private = chat(9, "peer-002", Some(2), false, 0);
    snap.chats = vec![chat(8, "home", None, true, 1), private.clone()];
    bench.see(&snap);
    bench.see(&snap);
    assert_eq!(
        *bench.notices.borrow(),
        ["New message in home"],
        "told once"
    );
    assert!(bench.asked_chat().is_none(), "a chat that nobody sees");
    assert_eq!(bench.ui().get_chat_unread(), 1);

    bench.with_control("2");
    assert_eq!(bench.ui().get_page(), page::CHAT);
    assert!(bench.asked_chat().is_none(), "no chat is open yet");
    let row = &bench.all(AccessibleRole::ListItem, "home, Network chat, new messages")[0];
    bench.click(row);
    let request = bench.asked_chat().unwrap();
    assert!(matches!(
        request,
        chat::Request::Read {
            chat: 8,
            older: false
        }
    ));
    let mut old = message(2, 2, "gone");
    old.deleted = true;
    let mut notice = message(3, 3, "");
    notice.kind = ChatEntryKind::Joined;
    let mut other = message(4, 3, "x");
    other.kind = serde_json::from_str("\"of a later version\"").unwrap();
    assert_eq!(other.kind, ChatEntryKind::Other);
    let mut answer = message(5, 1, "two\nlines\u{202e}");
    answer.reply_to = Some(1);
    let mut silenced = message(6, 1, "");
    silenced.kind = ChatEntryKind::Muted;
    let entries = vec![message(1, 2, "hello"), old, notice, other, answer, silenced];
    bench.answer_chat(request, page_of(8, 1, entries));
    assert_eq!(
        bench.chat_texts(),
        [
            "hello",
            "Message deleted",
            "peer-003 joined",
            "two\nlines",
            "You can no longer write in this chat"
        ]
    );
    let lines: Vec<_> = bench.ui().get_chat_lines().iter().collect();
    assert_eq!(lines[0].author, "peer-002");
    assert_eq!(lines[1].author, "", "the same author");
    assert_eq!(lines[3].author, "You");
    assert_eq!(lines[3].quote, "peer-002: hello");

    snap.chats = vec![chat(8, "home", None, false, 1), private.clone()];
    bench.see(&snap);
    assert!(bench.asked_chat().is_none(), "nothing changed");
    snap.chats = vec![chat(8, "home", None, true, 2), private];
    bench.see(&snap);
    let request = bench.asked_chat().unwrap();
    // A failure is shown, and only the person or a new change asks again.
    bench.answer_chat(request, Err(refused(504, "timeout")));
    bench.see(&snap);
    assert!(bench.asked_chat().is_none());
    assert_eq!(bench.chat_texts().len(), 5, "the messages stay");
    bench.click(&bench.button("Try again"));
    assert!(bench.asked_chat().is_some());
    assert_eq!(bench.notices.borrow().len(), 1, "it is on the screen");
}

#[test]
fn a_message_that_was_not_sent_goes_back_to_its_field() {
    let bench = Bench::new();
    let mut snap = online(&["home"], vec![member(2, Channel::Absent)]);
    snap.chats = vec![
        chat(8, "home", None, false, 0),
        chat(9, "peer-002", Some(2), false, 0),
    ];
    bench.see(&snap);
    bench.ui().invoke_open_network_chat("home".into());
    bench.settle();
    let request = bench.asked_chat().unwrap();
    bench.answer_chat(request, page_of(8, 0, Vec::new()));

    // The field has the keyboard at once, and Enter sends.
    for letter in ["h", "i", "\n"] {
        bench.key(letter);
    }
    let request = bench.asked_chat().unwrap();
    assert!(matches!(&request, chat::Request::Send { chat: 8, text, .. } if text == "hi"));
    assert_eq!(bench.ui().get_chat_draft(), "");
    for letter in ["o", "k", "\n"] {
        bench.key(letter);
    }
    assert!(bench.asked_chat().is_none(), "one at a time");
    bench.answer_chat(request, Err(refused(403, "You are muted in this chat")));
    assert_eq!(bench.ui().get_chat_draft(), "hi ok");
    assert_eq!(bench.ui().get_chat().error, "You are muted in this chat");

    // Each chat keeps the text that was not sent.
    bench.ui().invoke_open_private_chat("2".into());
    bench.settle();
    assert_eq!(bench.ui().get_chat_draft(), "");
    let request = bench.asked_chat().unwrap();
    bench.answer_chat(request, page_of(9, 0, Vec::new()));
    bench.ui().invoke_chat_send("x".repeat(4001).into());
    assert!(bench.asked_chat().is_none() && !bench.ui().get_chat().error.is_empty());
    bench.ui().invoke_open_chat("8".into());
    assert_eq!(bench.ui().get_chat_draft(), "hi ok");
    let request = bench.asked_chat().unwrap();

    // So does a change that was refused when another chat was open.
    bench.answer_chat(request, page_of(8, 0, vec![message(2, 1, "mine")]));
    bench.ui().invoke_chat_edit("2".into());
    bench.ui().invoke_chat_send("changed".into());
    let request = bench.asked_chat().unwrap();
    assert!(matches!(&request, chat::Request::Edit { .. }));
    bench.ui().invoke_open_chat("9".into());
    let page = bench.asked_chat().unwrap();
    bench.answer_chat(request, Err(refused(403, "no")));
    bench.answer_chat(page, page_of(9, 0, Vec::new()));
    bench.ui().invoke_open_chat("8".into());
    assert_eq!(bench.ui().get_chat_draft(), "changed hi ok");
    bench.asked_chat().unwrap();

    // Without a session the text stays and nothing is sent. The keys of the window still work.
    bench.see(&turned_off());
    bench.ui().invoke_chat_send("hi".into());
    assert!(bench.asked_chat().is_none());
    assert_eq!(bench.ui().get_chat_draft(), "changed hi ok");
    bench.with_control("1");
    assert_eq!(bench.ui().get_page(), page::NETWORKS);
}

#[test]
fn a_private_chat_opens_from_the_member_also_in_the_compact_window() {
    let bench = Bench::with(Preferences {
        mode: WindowMode::Compact,
        ..Preferences::default()
    });
    let mut snap = online(&["home"], vec![member(2, Channel::Absent)]);
    bench.see(&snap);
    bench.ui().invoke_open_private_chat("2".into());
    bench.settle();
    assert_eq!((bench.ui().get_mode(), bench.ui().get_page()), (0, 3));
    let request = bench.asked_chat().unwrap();
    // A text for one member must not end in the only other chat.
    bench.answer_chat(request, Err(refused(503, "no")));
    snap.chats = vec![chat(8, "home", None, false, 0)];
    bench.see(&snap);
    assert!(bench.asked_chat().is_none());
    assert!(!bench.ui().get_chat().can_send && bench.ui().get_chat().error == "no");

    bench.ui().invoke_open_private_chat("2".into());
    bench.settle();
    let request = bench.asked_chat().unwrap();
    assert!(matches!(request, chat::Request::Open { rid: 2 }));
    bench.answer_chat(request, page_of(9, 1, vec![message(1, 2, "hello")]));
    snap.chats = vec![chat(9, "peer-002", Some(2), false, 1)];
    bench.see(&snap);
    assert!(bench.asked_chat().is_none());
    assert_eq!(bench.ui().get_chat().name, "peer-002");
    assert_eq!(bench.chat_texts(), ["hello"]);
    bench.key("h");
    assert_eq!(
        bench.ui().get_chat_draft(),
        "h",
        "the field has the keyboard"
    );
}

#[test]
fn the_messages_stay_at_the_end_and_a_reader_stays_where_he_is() {
    let bench = Bench::new();
    let mut snap = online(&["home"], Vec::new());
    snap.chats = vec![chat(8, "home", None, false, 1)];
    bench.see(&snap);
    // The only chat opens with the page.
    bench.with_control("2");
    let many = |from: u64| (from..500).map(|id| message(id, 2, &format!("text {id}")));
    let request = bench.asked_chat().unwrap();
    bench.answer_chat(request, page_of(8, 1, many(400).collect()));
    let place = |id: u64| {
        let shown = ElementQuery::from_root(&bench.window)
            .match_accessible_role(AccessibleRole::ListItem)
            .match_predicate(move |e| {
                let label = e.accessible_label().unwrap_or_default();
                label.ends_with(&format!(": text {id}"))
            })
            .find_first();
        shown.unwrap().absolute_position().y
    };
    assert!((500.0..760.0).contains(&place(499)), "{}", place(499));

    let window = bench.window.window();
    window.dispatch_event(WindowEvent::PointerScrolled {
        position: slint::LogicalPosition::new(800.0, 300.0),
        delta_x: 0.0,
        delta_y: 100_000.0,
    });
    bench.wait(500);
    let before = place(401);
    assert!(before > 0.0, "{before}");
    bench.ui().invoke_chat_older();
    let request = bench.asked_chat().unwrap();
    bench.answer_chat(request, page_of(8, 2, many(1).collect()));
    assert!(
        (place(400) - before).abs() < 40.0,
        "{} {before}",
        place(400)
    );
}

const NID: &str = "000000000000000000000000000000a1";

/// This device administers `home`, where member 2 is. `others` are in the wire form.
fn administered(others: Vec<MemberState>) -> DaemonSnapshot {
    let mut snap = online(&["home"], vec![member(2, Channel::Absent)]);
    snap.networks[0].nid = Some(NID.into());
    snap.networks[0].standing.role = MemberRole::Admin;
    snap.networks[0].standing.ask_to_join = true;
    snap.networks[0].standing.members = others;
    snap
}

fn standing(rid: u64, role: MemberRole) -> MemberState {
    MemberState {
        rid,
        name: Some(format!("peer-{rid:03}")),
        role,
        muted: false,
        off: false,
    }
}

#[test]
fn an_administrator_sees_requests_to_join_and_answers_them() {
    let bench = Bench::with(Preferences {
        notifications: true,
        ..Preferences::default()
    });
    let asking = vec![
        standing(7, MemberRole::Pending),
        standing(8, MemberRole::Pending),
    ];
    let snap = administered(asking.clone());
    bench.see(&snap);
    bench.see(&snap);
    assert_eq!(
        *bench.notices.borrow(),
        ["2 people want to join home"],
        "told once"
    );
    assert_eq!(
        bench
            .all(AccessibleRole::ListItem, "peer-007, wants to join")
            .len(),
        1
    );
    let accept = &bench.all(AccessibleRole::Button, "Accept")[0];
    bench.click(accept);
    bench.click(accept);
    assert_eq!(
        bench.commands(),
        [IpcCommand::ManageNetworkApprove {
            nid: 0xa1,
            target_rid: 7
        }],
        "a second click does not ask again"
    );
    bench.answer(Ok(()));
    assert_eq!(bench.ui().get_toast(), "peer-007 is a member now");
    bench.click(&bench.all(AccessibleRole::Button, "Refuse")[1]);
    assert_eq!(
        bench.commands(),
        [IpcCommand::ManageNetworkKick {
            nid: 0xa1,
            target_rid: 8
        }]
    );
    bench.answer(Err(refused(
        409,
        "The network was not changed: the server refused: only an administrator of the network can do this",
    )));
    assert_eq!(
        bench.ui().get_toast(),
        "Couldn't refuse the request of peer-008. Only an administrator of the network can do this."
    );

    // Two people with the same name: both answers are sent.
    let mut twins = asking.clone();
    twins[1].name = twins[0].name.clone();
    bench.see(&administered(twins));
    for accept in &bench.all(AccessibleRole::Button, "Accept") {
        bench.click(accept);
    }
    let approve = |target_rid| IpcCommand::ManageNetworkApprove {
        nid: 0xa1,
        target_rid,
    };
    assert_eq!(bench.commands(), [approve(7), approve(8)]);

    // Other members do not get the buttons, even if the service told about the requests.
    let mut other = administered(asking);
    other.networks[0].standing.role = MemberRole::Member;
    bench.see(&other);
    assert!(bench.all(AccessibleRole::Button, "Accept").is_empty());
}

#[test]
fn a_member_is_removed_only_after_a_question() {
    let bench = Bench::new();
    bench.see(&administered(vec![standing(2, MemberRole::Admin)]));
    bench.ui().invoke_manage_member(NID.into(), "2".into(), 2);
    bench.settle();
    assert_eq!(bench.dialog().kind, dialog_kind::QUESTION);
    // Enter answers the question with the safe button.
    bench.key("\n");
    assert_eq!(bench.dialog().kind, dialog_kind::NONE);
    assert!(bench.commands().is_empty());

    bench.ui().invoke_manage_member(NID.into(), "2".into(), 2);
    bench.settle();
    bench.click(&bench.button("Remove member"));
    bench.ui().invoke_confirm_question("".into());
    let remove = IpcCommand::ManageNetworkKick {
        nid: 0xa1,
        target_rid: 2,
    };
    assert_eq!(bench.commands(), [remove]);
    bench.answer(Err(without_answer()));
    assert!(bench.dialog().undecided && !bench.dialog().pending);
    bench.click(&bench.button("Remove member"));
    // The service gave up on the server. The same is true: nobody knows.
    bench.answer(Err(refused(
        503,
        "The member could not be removed: timeout while waiting for the confirmation",
    )));
    assert!(bench.dialog().undecided && !bench.dialog().pending);
    bench.click(&bench.button("Remove member"));
    bench.answer(Ok(()));
    assert_eq!(bench.dialog().kind, dialog_kind::NONE);

    for (command, expected) in [
        (
            4,
            IpcCommand::ManageNetworkDemote {
                nid: 0xa1,
                target_rid: 2,
            },
        ),
        (
            5,
            IpcCommand::ManageNetworkMute {
                nid: 0xa1,
                target_rid: 2,
                mute: true,
            },
        ),
        (
            7,
            IpcCommand::BlockUser {
                rid: 2,
                block: true,
            },
        ),
    ] {
        bench
            .ui()
            .invoke_manage_member(NID.into(), "2".into(), command);
        assert_eq!(bench.commands(), [expected]);
        bench.answer(Ok(()));
    }
    bench.ui().invoke_manage_member(NID.into(), "2".into(), 99);
    bench
        .ui()
        .invoke_manage_member("no nid".into(), "2".into(), 3);
    assert!(bench.commands().is_empty());
}

#[test]
fn the_settings_of_a_network_keep_the_password_that_is_not_changed() {
    let bench = Bench::new();
    bench.see(&administered(Vec::new()));
    let open = || {
        bench.ui().invoke_open_network_settings(NID.into());
        bench.settle();
    };
    open();
    let toggles = |label: &str| bench.all(AccessibleRole::Switch, label).remove(0);
    let ask = "People can ask to join without the password";
    assert_eq!(toggles(ask).accessible_checked(), Some(true));
    bench.click(&toggles("Closed to new members"));
    bench.click(&bench.button("Save"));
    let update = |password: Option<&str>| IpcCommand::UpdateNetwork {
        nid: 0xa1,
        ask_to_join: true,
        closed: true,
        password: password.map(str::to_string),
    };
    assert_eq!(bench.commands(), [update(None)]);
    bench.answer(Ok(()));
    assert_eq!(bench.dialog().kind, dialog_kind::NONE);
    // The service did not say yet that the network is closed.
    open();
    assert_eq!(
        toggles("Closed to new members").accessible_checked(),
        Some(false)
    );
    bench
        .ui()
        .invoke_confirm_network_settings(true, true, "short".into());
    assert!(!bench.dialog().error.is_empty() && bench.commands().is_empty());
    bench
        .ui()
        .invoke_confirm_network_settings(true, true, "fixture-1".into());
    assert_eq!(bench.commands(), [update(Some("fixture-1"))]);
    bench.answer(Ok(()));
    bench.ui().invoke_switch_network(NID.into(), false);
    assert_eq!(
        bench.commands(),
        [IpcCommand::SwitchNetwork {
            nid: 0xa1,
            enable: false
        }]
    );
}

#[test]
fn a_network_is_joined_without_a_password_by_asking() {
    let bench = Bench::new();
    bench.see(&online(&[], Vec::new()));
    bench.with_control("j");
    let ask = "I don't have the password: ask the administrators";
    bench.click(&bench.all(AccessibleRole::Switch, ask)[0]);
    bench.click(&bench.all(AccessibleRole::TextInput, "Network name")[0]);
    for letter in ["l", "a", "n", "\n"] {
        bench.key(letter);
    }
    assert_eq!(
        bench.commands(),
        [IpcCommand::JoinWithoutPassword {
            network_name: "lan".into(),
            public: false
        }]
    );
    let text = "The network could not be joined: control session failed: the server refused: this network does not exist, or it cannot be joined without the password";
    bench.answer(Err(refused(409, text)));
    assert_eq!(
        bench.dialog().error,
        "This network does not exist, or it only accepts the password."
    );
}

#[test]
fn a_public_network_is_found_and_joined() {
    let bench = Bench::new();
    bench.see(&online(&["home"], Vec::new()));
    let search = || {
        let mut jobs = bench.jobs.borrow_mut();
        assert_eq!(jobs.len(), 1);
        match jobs.pop() {
            Some(Job::Search(text)) => text,
            _ => panic!("another command"),
        }
    };
    let found = |text: &str, names: &[&str]| {
        let networks = names.iter().map(|name| PublicNetwork {
            name: name.to_string(),
            member_count: 3,
        });
        let message = WorkerMessage::Found {
            text: text.into(),
            answer: Ok(networks.collect()),
            endpoint: 0,
        };
        bench.channel.tx.send(message).unwrap();
        drain();
        bench.settle();
    };
    bench.with_control("j");
    bench.click(&bench.button("Search public networks"));
    assert_eq!(search(), "");
    assert_eq!(bench.dialog().kind, dialog_kind::SEARCH);
    bench.key("g");
    bench.key("\n");
    assert_eq!(search(), "g");
    found("", &["late"]);
    assert_eq!(bench.ui().get_found_networks().row_count(), 0);
    found("g", &["home", "games\u{202e}"]);
    let rows: Vec<_> = bench.ui().get_found_networks().iter().collect();
    assert!(rows[0].listed && !rows[1].listed);
    assert_eq!((&*rows[1].name, &*rows[1].members), ("games", "3 members"));

    // The arrows choose a network and Enter joins it. One of the list cannot be joined again.
    bench.key(Key::Tab);
    bench.key("\n");
    assert!(bench.commands().is_empty());
    bench.key(Key::DownArrow);
    bench.key("\n");
    assert_eq!(
        bench.commands(),
        [IpcCommand::JoinWithoutPassword {
            network_name: "games\u{202e}".into(),
            public: true
        }]
    );
    bench.answer(Ok(()));
    assert_eq!(bench.dialog().kind, dialog_kind::NONE);
}

#[test]
fn a_message_is_answered_changed_deleted_and_reported() {
    let bench = Bench::new();
    let mut snap = administered(Vec::new());
    snap.chats = vec![chat(8, "home", None, false, 1)];
    snap.chats[0].nid = Some(NID.into());
    bench.see(&snap);
    bench.with_control("2");
    let entries = || vec![message(1, 2, "hello"), message(2, 1, "mine")];
    let request = bench.asked_chat().unwrap();
    bench.answer_chat(request, page_of(8, 1, entries()));

    bench.key("x");
    bench.ui().invoke_chat_reply("1".into());
    bench.settle();
    assert_eq!(bench.ui().get_chat().compose_text, "peer-002: hello");
    bench.key("\n");
    let request = bench.asked_chat().unwrap();
    assert!(matches!(
        &request,
        chat::Request::Send { chat: 8, text, reply_to: Some(1) } if text == "x"
    ));
    bench.answer_chat(request, page_of(8, 1, entries()));
    assert_eq!(bench.ui().get_chat().compose, 0);

    // A change takes the field, and Escape gives it back with the text from before.
    bench.key("y");
    bench.ui().invoke_chat_edit("1".into());
    bench.settle();
    assert_eq!(bench.ui().get_chat().compose, 0, "of another person");
    bench.ui().invoke_chat_edit("2".into());
    bench.settle();
    assert_eq!(bench.ui().get_chat_draft(), "mine");
    bench.key(Key::Escape);
    assert_eq!(bench.ui().get_chat_draft(), "y");
    bench.ui().invoke_chat_edit("2".into());
    bench.ui().invoke_chat_send("other".into());
    let request = bench.asked_chat().unwrap();
    assert!(matches!(
        &request,
        chat::Request::Edit { chat: 8, message: 2, text } if text == "other"
    ));
    bench.answer_chat(request, page_of(8, 1, entries()));

    bench.ui().invoke_chat_delete("2".into());
    bench.settle();
    assert!(bench.asked_chat().is_none(), "a question first");
    bench.click(&bench.button("Delete message"));
    let request = bench.asked_chat().unwrap();
    assert!(matches!(
        request,
        chat::Request::Delete {
            chat: 8,
            message: 2
        }
    ));
    bench.answer_chat(request, page_of(8, 1, entries()));

    bench.ui().invoke_chat_report("1".into(), 2);
    bench.settle();
    assert!(bench.dialog().body.contains("Child abuse"));
    assert!(bench.dialog().body.contains("Famatech"));
    assert!(bench.commands().is_empty());
    bench.click(&bench.button("Send report"));
    assert_eq!(
        bench.commands(),
        [IpcCommand::ReportChatMessage {
            chat: 8,
            message: 1,
            reason: ReportReason::ChildAbuse,
            text: String::new()
        }]
    );
    bench.answer(Ok(()));

    // The message of a blocked person can still be deleted by an administrator and reported.
    let mut hidden = entries();
    hidden[0].blocked = true;
    snap.chats[0].revision += 1;
    bench.see(&snap);
    let request = bench.asked_chat().unwrap();
    bench.answer_chat(request, page_of(8, 2, hidden));
    let line = bench.ui().get_chat_lines().row_data(0).unwrap();
    assert!(line.muted && !line.deleted && !line.content.contains("hello"));
    let label = format!("{}, {}: {}", line.speaker, line.full_date, line.content);
    bench.all(AccessibleRole::ListItem, &label)[0].invoke_accessible_default_action();
    bench.settle();
    let shown = |label: &str| {
        let mut elements = ElementQuery::from_root(&bench.window)
            .find_all()
            .into_iter();
        elements.any(|element| element.accessible_label().as_deref() == Some(label))
    };
    assert!(shown("Delete message…") && shown("Report message"));
    assert!(!shown("Reply") && !shown("Copy message"));

    // A muted member reads, and does not write. A member does not delete for others.
    assert!(bench.ui().get_chat().administrator);
    snap.networks[0].standing.muted = true;
    snap.networks[0].standing.role = MemberRole::Member;
    bench.see(&snap);
    assert!(!bench.ui().get_chat().administrator);
    assert!(bench.ui().get_chat().muted);
    assert_eq!(
        bench.button("Send").accessible_enabled(),
        Some(false),
        "with a text in the field"
    );
}

fn with_firewall(mode: FirewallMode, decided: bool) -> DaemonSnapshot {
    let mut snap = online(&["home"], Vec::new());
    snap.firewall = Some(FirewallState {
        rules: FirewallRules {
            mode,
            ports: Vec::new(),
        },
        decided,
        system: Some(SystemFirewall::Ufw),
        system_allows: None,
    });
    snap
}

#[test]
fn a_missing_rule_of_ufw_is_told_with_its_command() {
    let bench = Bench::new();
    let with = |mode, decided, allows| {
        let mut snap = with_firewall(mode, decided);
        snap.firewall.as_mut().unwrap().system_allows = allows;
        bench.see(&snap);
    };
    let told = || !bench.all(AccessibleRole::Button, "Show command").is_empty();
    with(FirewallMode::Custom, true, Some(false));
    bench.click(&bench.button("Show command"));
    assert_eq!(bench.ui().get_page(), page::SETTINGS);
    assert!(bench.ui().get_firewall().missing_rule);
    let warning = "UFW has no rule for the VPN";
    assert!(!bench.all(AccessibleRole::Text, warning).is_empty());
    let command = bench.ui().get_firewall().command;
    assert_eq!(command, "sudo ufw allow in on rustmin0");

    // The warning ends by itself after the command, and nothing asks for it again.
    with(FirewallMode::Custom, true, Some(true));
    assert!(bench.all(AccessibleRole::Text, warning).is_empty());
    assert!(bench.ui().get_firewall().command.is_empty());
    bench.with_control("1");
    assert!(!told());

    with(FirewallMode::Unrestricted, true, Some(false));
    assert!(told());
    // Nothing is open, not known, or not chosen: then UFW must not be opened.
    with(FirewallMode::Protected, true, Some(false));
    assert!(!told());
    with(FirewallMode::Custom, true, None);
    assert!(!told() && !bench.ui().get_firewall().missing_rule);
    with(FirewallMode::Unrestricted, false, Some(false));
    assert!(!told() && !bench.ui().get_firewall().missing_rule);
}

#[test]
fn the_firewall_opens_only_after_a_clear_yes() {
    let bench = Bench::new();
    bench.see(&with_firewall(FirewallMode::Unrestricted, false));
    // An installation from before the firewall is told once, on the first page.
    bench.click(&bench.button("Choose"));
    assert_eq!(bench.ui().get_page(), page::SETTINGS);
    assert_eq!(bench.ui().get_firewall().mode, -1);
    let modes = |label: &str| bench.all(AccessibleRole::RadioButton, label).remove(0);
    let set = |mode, ports: Vec<PortRule>| IpcCommand::SetFirewall {
        rules: FirewallRules { mode, ports },
    };
    bench.click(&modes("Protected (recommended)"));
    assert_eq!(bench.commands(), [set(FirewallMode::Protected, Vec::new())]);
    bench.answer(Ok(()));
    bench.see(&with_firewall(FirewallMode::Protected, true));
    assert!(bench.all(AccessibleRole::Button, "Choose").is_empty());

    bench.click(&modes("Unrestricted"));
    assert!(bench.commands().is_empty());
    assert_eq!(bench.dialog().kind, dialog_kind::QUESTION);
    assert_eq!(bench.ui().get_firewall().mode, 0, "the service decides");
    bench.key("\n");
    assert!(bench.commands().is_empty(), "Enter is the safe answer");
    bench.click(&modes("Unrestricted"));
    bench.click(&bench.button("Open without limits"));
    assert_eq!(
        bench.commands(),
        [set(FirewallMode::Unrestricted, Vec::new())]
    );
    bench.answer(Err(refused(
        507,
        "The firewall of the interface could not be set: x",
    )));
    assert!(!bench.dialog().error.is_empty());
    bench.key(Key::Escape);

    bench.see(&with_firewall(FirewallMode::Custom, true));
    assert_eq!(
        bench.ui().get_firewall().command,
        "sudo ufw allow in on rustmin0"
    );
    bench.ui().invoke_firewall_ports_chosen("80/icmp".into());
    assert!(!bench.ui().get_firewall().error.is_empty());
    assert!(bench.commands().is_empty());
    bench
        .ui()
        .invoke_firewall_ports_chosen("27015-27030/udp".into());
    let ports = PortRule {
        protocol: PortProtocol::Udp,
        first: 27015,
        last: 27030,
    };
    assert_eq!(bench.commands(), [set(FirewallMode::Custom, vec![ports])]);
    assert!(bench.ui().get_firewall().error.is_empty());
}

#[test]
fn the_other_address_and_the_shared_folders_come_from_the_address_of_the_member() {
    assert_eq!(
        manage::ipv6_of("26.1.2.3").as_deref(),
        Some("fdfd::1a01:203")
    );
    assert_eq!(manage::ipv6_of("26.1.2"), None);
    let bench = Bench::new();
    bench.ui().invoke_open_shared_folders("26.1.2.3".into());
    bench
        .ui()
        .invoke_open_shared_folders("26.1.2.3/$(id)".into());
    assert_eq!(*bench.opened.borrow(), ["smb://26.1.2.3/"]);
}
