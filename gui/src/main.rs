slint::include_modules!();

use rustmin_gui::artwork::{self, Artwork};
use rustmin_gui::backend::client::{send_once, ClientError};
use rustmin_gui::backend::config::resolve;
use rustmin_gui::backend::format::{display_name, strip_display_controls};
use rustmin_gui::backend::poller::{poll_once, PollConfig};
use rustmin_gui::backend::types::{DaemonSnapshot, Network};
use rustmin_gui::backend::wire::{IpcCommand, IpcResponse, PublicNetwork, TransportMode};
use rustmin_gui::brand::{self, visual_state};
use rustmin_gui::desktop::Appearance;
use rustmin_gui::labels::{self, pick};
use rustmin_gui::motion::{Director, Picture, Surface};
use rustmin_gui::notifications::Notifier;
use rustmin_gui::outcome::{self, Cause, Failure, ManageCommand, NetworkCommand, PowerMessage};
use rustmin_gui::preferences::{
    self, Language, LoadProblem, Preferences, Scheme, SocketPathProblem, StartupMode, WindowMode,
    WindowSize,
};
use rustmin_gui::presenter::{
    ActivityEvent, Category, EventKind, Link, Measurement, PeerView, Presenter, View, VpnStatus,
    MAX_LATENCY_ROUNDS, MAX_SAMPLES,
};
use rustmin_gui::rows::{self, EmptyList, PeerCommand, PendingCommands, RowKind};
use rustmin_gui::service_text::{explain, service_text};
use rustmin_gui::session::{Action, Session, SessionState};
use rustmin_gui::tray::{CloseAction, TrayAvailability};
use rustmin_gui::{desktop, fonts, graph, latency, notifications, single_instance, themes};
use slint::platform::WindowEvent;
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use manage::Access;

const BRAND_MARK_SIDE: f32 = 28.0;
/// How long the window waits for the fonts of the desktop before it opens.
const FONTS_PATIENCE: Duration = Duration::from_secs(1);
const TRAY_START_PROBES: u32 = 20;
const TRAY_HIDE_PROBES: u32 = 3;
const TOAST_TIME: Duration = Duration::from_secs(4);
/// An error takes longer to read, and nothing repeats it.
const ERROR_TOAST_TIME: Duration = Duration::from_secs(9);
/// Networks that the user opened or closed. Nobody has so many.
const MAX_FOLDS: usize = 1024;
/// Fewer samples make a line that looks like a trend and is none.
const MIN_LINE_SAMPLES: usize = 12;

mod chat;
mod manage;

// The elements of the window have names only in a build for debugging.
#[cfg(all(test, debug_assertions))]
mod window_tests;

mod dialog_kind {
    pub const NONE: i32 = 0;
    pub const CREATE: i32 = 1;
    pub const JOIN: i32 = 2;
    pub const LEAVE: i32 = 3;
    pub const MESSAGE: i32 = 4;
    pub const ABOUT: i32 = 5;
    pub const SHORTCUTS: i32 = 6;
    pub const TRANSPORT: i32 = 7;
    pub const POWER_CYCLE: i32 = 8;
    pub const RENAME: i32 = 9;
    pub const SEARCH: i32 = 10;
    pub const NETWORK_SETTINGS: i32 = 11;
    pub const QUESTION: i32 = 12;
    pub const REPORT: i32 = 13;
}

mod page {
    pub const NETWORKS: i32 = 0;
    pub const ACTIVITY: i32 = 1;
    pub const SETTINGS: i32 = 2;
    pub const CHAT: i32 = 3;
}

/// The socket in use. The number changes with it, so that a late answer of the service before
/// cannot be taken for one of the new service.
#[derive(Clone)]
struct Endpoint {
    path: String,
    number: u64,
}

enum WorkerMessage {
    Snap {
        snap: Box<DaemonSnapshot>,
        /// When the question was sent. An older one can still show the state before a command.
        asked_at: Instant,
        endpoint: u64,
    },
    Response {
        request: WorkerRequest,
        result: Result<(), Failure>,
        answered_at: Instant,
        endpoint: u64,
    },
    Latency {
        rid: u64,
        result: Result<Duration, latency::PingFailure>,
        timestamp: SystemTime,
        instant: Instant,
        endpoint: u64,
    },
    Chat {
        request: chat::Request,
        answer: chat::Answer,
        endpoint: u64,
    },
    Found {
        text: String,
        answer: Result<Vec<PublicNetwork>, Failure>,
        endpoint: u64,
    },
    Show,
    TrayProbe(bool),
    /// The tray can be asked for a place for the icon, without a long wait.
    TrayReady,
    Appearance(Appearance),
    /// The desktop said its fonts after the window was there.
    Fonts(fonts::Fonts),
    /// The clipboard of the desktop took the text, or there is none to ask.
    Copied {
        content: String,
        done: bool,
    },
}

#[derive(Clone)]
enum WorkerRequest {
    Power(bool),
    /// Off and on again. The result is the one of the last step that ran.
    PowerCycle {
        turned_off: bool,
        /// The user wanted the VPN off after all, and the last step was that.
        stopped: bool,
    },
    Network {
        command: NetworkCommand,
        name: String,
        nid: Option<String>,
        /// The dialog that asked. Another dialog can be open when the answer comes.
        dialog: u64,
    },
    Peer {
        command: PeerCommand,
        rid: u64,
        name: String,
        mode: Option<TransportMode>,
    },
    /// The new name of this device.
    Rename {
        name: String,
        dialog: u64,
    },
    Manage {
        command: ManageCommand,
        /// The member or the network, for the text of the answer.
        subject: String,
        target: (u128, u64),
        dialog: Option<u64>,
    },
}

/// Work for the service, away from the thread of the window.
enum Job {
    Command(WorkerRequest, IpcCommand),
    /// Off and on again.
    PowerCycle(Arc<PowerCycle>),
    Chat(chat::Request),
    /// Public networks with this text in their names.
    Search(String),
}

/// The VPN is being turned off and on again, and only this program knows the second half. The
/// window can stop it: a power off by the user wins.
#[derive(Default)]
struct PowerCycle {
    state: AtomicU8,
    stopping: tokio::sync::Notify,
}

impl PowerCycle {
    const STOPPED: u8 = 1;
    const ENDED: u8 = 2;

    /// False when it is too late, because the last step was sent and answered.
    fn stop(&self) -> bool {
        let in_time = self.leave_for(Self::STOPPED) != Self::ENDED;
        self.stopping.notify_one();
        in_time
    }

    fn stopped(&self) -> bool {
        self.state.load(Ordering::SeqCst) == Self::STOPPED
    }

    /// False when the user stopped it before.
    fn end(&self) -> bool {
        self.leave_for(Self::ENDED) != Self::STOPPED
    }

    fn leave_for(&self, next: u8) -> u8 {
        let running = 0;
        self.state
            .compare_exchange(running, next, Ordering::SeqCst, Ordering::SeqCst)
            .unwrap_or_else(|other| other)
    }
}

/// What the window asks of the rest of the system. A test puts its own functions here.
struct Outside {
    run: Box<dyn Fn(Endpoint, Job)>,
    notify: Box<dyn Fn(&str)>,
    /// Gives an address to the desktop. False when that is not possible.
    open: Box<dyn Fn(&str) -> bool>,
    quit: Box<dyn Fn()>,
}

#[derive(Clone)]
struct WorkerChannel {
    tx: mpsc::Sender<WorkerMessage>,
}

impl WorkerChannel {
    fn send(&self, message: WorkerMessage) {
        if self.tx.send(message).is_ok() {
            let _ = slint::invoke_from_event_loop(drain);
        }
    }
}

thread_local! {
    static CONTROLLER: RefCell<Option<Controller>> = const { RefCell::new(None) };
}

fn with_controller(f: impl FnOnce(&mut Controller)) {
    CONTROLLER.with(|c| {
        if let Ok(mut guard) = c.try_borrow_mut() {
            if let Some(controller) = guard.as_mut() {
                f(controller);
            }
        }
    });
}

fn drain() {
    let mut retry_later = false;
    CONTROLLER.with(|c| match c.try_borrow_mut() {
        Ok(mut guard) => {
            if let Some(controller) = guard.as_mut() {
                controller.drain();
            }
        }
        Err(_) => retry_later = true,
    });
    if retry_later {
        let _ = slint::invoke_from_event_loop(drain);
    }
}

async fn ask(path: &str, command: &IpcCommand) -> Result<(), Failure> {
    match send_once(Path::new(path), command).await {
        Ok(response) => done(response),
        Err(error) => Err(Failure::from(&error)),
    }
}

/// Only the answer that means success is one.
fn done(response: IpcResponse) -> Result<(), Failure> {
    let (code, message) = match response {
        IpcResponse::Success { .. } | IpcResponse::NetworkActionResult { success: true, .. } => {
            return Ok(())
        }
        IpcResponse::Error { code, message } => (code, message),
        IpcResponse::NetworkActionResult { message, .. } => (409, message),
        _ => {
            let reason = "unexpected answer to the command".to_string();
            return Err(Failure::from(&ClientError::Wire { reason }));
        }
    };
    Err(Failure::from(&ClientError::Daemon { code, message }))
}

/// After the first half of a power cycle. The code 500 says that the VPN is off and only the choice
/// was not saved, which the next command writes again. Without an answer the service may still
/// turn it off, and the user wants a VPN that is on.
fn may_be_off(answer: &Result<(), Failure>) -> bool {
    match answer {
        Ok(()) => true,
        Err(failure) => matches!(failure.cause, Cause::Refused(500) | Cause::Timeout),
    }
}

async fn run_job(endpoint: &Endpoint, job: Job) -> WorkerMessage {
    let path = &endpoint.path;
    let (request, result) = match job {
        Job::Chat(request) => {
            let answer = chat::ask(path, &request).await;
            return WorkerMessage::Chat {
                request,
                answer,
                endpoint: endpoint.number,
            };
        }
        Job::Search(text) => {
            let command = IpcCommand::SearchNetworks {
                query: text.clone(),
                cursor: 0,
            };
            let answer = match send_once(Path::new(path), &command).await {
                Ok(IpcResponse::NetworkSearchResults { networks, .. }) => Ok(networks),
                Ok(other) => done(other).map(|()| Vec::new()),
                Err(error) => Err(Failure::from(&error)),
            };
            return WorkerMessage::Found {
                text,
                answer,
                endpoint: endpoint.number,
            };
        }
        // The command can hold a password. It is gone when this ends.
        Job::Command(request, command) => (request, ask(path, &command).await),
        Job::PowerCycle(cycle) => {
            let off = ask(path, &IpcCommand::SwitchPower { enable: false }).await;
            let turned_off = may_be_off(&off);
            let mut result = if turned_off && !cycle.stopped() {
                let on = ask(path, &IpcCommand::SwitchPower { enable: true });
                tokio::pin!(on);
                tokio::select! {
                    result = &mut on => result,
                    () = cycle.stopping.notified() => {
                        // At once: the service then gives up turning on, which can take long.
                        let _ = ask(path, &IpcCommand::SwitchPower { enable: false }).await;
                        on.await
                    }
                }
            } else {
                off
            };
            let stopped = !cycle.end();
            if stopped {
                // The last command, in case the service read the two in another order.
                result = ask(path, &IpcCommand::SwitchPower { enable: false }).await;
            }
            let request = WorkerRequest::PowerCycle {
                turned_off,
                stopped,
            };
            (request, result)
        }
    };
    WorkerMessage::Response {
        request,
        result,
        answered_at: Instant::now(),
        endpoint: endpoint.number,
    }
}

fn outside(
    runtime: tokio::runtime::Handle,
    channel: WorkerChannel,
    wake: Arc<tokio::sync::Notify>,
) -> Outside {
    let notifier = Notifier::start();
    let opener = runtime.clone();
    Outside {
        run: Box::new(move |endpoint, job| {
            let channel = channel.clone();
            let wake = wake.clone();
            runtime.spawn(async move {
                channel.send(run_job(&endpoint, job).await);
                wake.notify_one();
            });
        }),
        notify: Box::new(move |text| notifier.show(text)),
        open: Box::new(move |address| {
            let child = std::process::Command::new("xdg-open")
                .arg(address)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn();
            // It may be the file manager itself, which stays open after this window.
            child
                .map(|mut child| opener.spawn_blocking(move || child.wait()))
                .is_ok()
        }),
        quit: Box::new(|| {
            let _ = slint::quit_event_loop();
        }),
    }
}

fn local_time(timestamp: SystemTime) -> (String, String, (i32, i32, i32)) {
    let seconds = timestamp
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as libc::time_t)
        .unwrap_or(0);
    // SAFETY: a zeroed `tm` is valid, and both pointers live until the call returns.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe {
        libc::localtime_r(&seconds, &mut tm);
    }
    let time_text = format!("{:02}:{:02}:{:02}", tm.tm_hour, tm.tm_min, tm.tm_sec);
    let date = format!(
        "{:02}/{:02}/{:04}",
        tm.tm_mday,
        tm.tm_mon + 1,
        tm.tm_year + 1900
    );
    (time_text, date, (tm.tm_year, tm.tm_mon, tm.tm_mday))
}

fn day_text(language: Language, timestamp: SystemTime) -> String {
    let now = SystemTime::now();
    let (_, date, day) = local_time(timestamp);
    if day == local_time(now).2 {
        pick(language, "Today", "Hoje").to_string()
    } else if day == local_time(now - Duration::from_secs(86_400)).2 {
        pick(language, "Yesterday", "Ontem").to_string()
    } else {
        date
    }
}

fn sparkline(values: &[f64], capacity: usize) -> String {
    if values.len() < MIN_LINE_SAMPLES.max(capacity / 4) || capacity < 2 {
        return String::new();
    }
    let max_value = values.iter().copied().fold(0.0_f64, f64::max).max(1e-9);
    let step = 118.0 / (capacity - 1) as f64;
    let start = 119.0 - step * (values.len() - 1) as f64;
    let mut output = String::new();
    for (i, v) in values.iter().enumerate() {
        let x = start + step * i as f64;
        let y = 30.0 - (v / max_value).clamp(0.0, 1.0) * 28.0;
        output.push_str(&format!("{}{x:.1} {y:.1} ", if i == 0 { "M" } else { "L" }));
    }
    output
}

fn ping_failure_text(language: Language, failure: &latency::PingFailure) -> String {
    match failure {
        latency::PingFailure::NotPermitted => pick(
            language,
            "this system does not allow unprivileged ping (net.ipv4.ping_group_range)",
            "o sistema não permite ping sem privilégio (net.ipv4.ping_group_range)",
        )
        .to_string(),
        latency::PingFailure::SourceUnavailable => pick(
            language,
            "the virtual IP is not configured on this computer",
            "o IP virtual não está configurado neste computador",
        )
        .to_string(),
        latency::PingFailure::NoReply => {
            pick(language, "no reply within 2 s", "sem resposta em 2 s").to_string()
        }
        latency::PingFailure::System(e) => {
            let what = pick(
                language,
                "the system refused the ping",
                "o sistema recusou o ping",
            );
            format!("{what} ({e})")
        }
    }
}

fn to_slint_color(rgb: themes::Rgb) -> slint::Color {
    slint::Color::from_rgb_u8(rgb.0, rgb.1, rgb.2)
}

fn to_color_set(p: &themes::Palette) -> ColorSet {
    ColorSet {
        bg: to_slint_color(p.bg),
        surface: to_slint_color(p.surface),
        raised: to_slint_color(p.raised),
        border: to_slint_color(p.border),
        border_strong: to_slint_color(p.border_strong),
        text: to_slint_color(p.text),
        muted: to_slint_color(p.muted),
        accent: to_slint_color(p.accent),
        accent_on: to_slint_color(p.accent_on),
        ok: to_slint_color(p.ok),
        warn: to_slint_color(p.warn),
        bad: to_slint_color(p.bad),
        info: to_slint_color(p.info),
        off: to_slint_color(p.off),
        danger_on: to_slint_color(p.danger_on),
        dark: p.is_dark,
    }
}

fn to_shape_set(shape: &themes::Shape, solid: bool) -> ShapeSet {
    ShapeSet {
        mono: shape.mono,
        glass: shape.glass && !solid,
        flush: shape.flush,
        metrics: shape.metrics as i32,
        badges: shape.badges as i32,
        side_map: shape.side_map,
        top_bar: shape.top_bar,
        control: shape.control,
        row: shape.row,
        row_compact: shape.row_compact,
        gap: shape.gap,
        pad: shape.pad,
        r_badge: shape.radii[0],
        r_control: shape.radii[1],
        r_panel: shape.radii[2],
        r_dialog: shape.radii[3],
    }
}

fn to_glass_set(p: &themes::Palette) -> GlassSet {
    let glass = themes::glass(p);
    GlassSet {
        from: to_slint_color(glass.gradient[0]),
        middle: to_slint_color(glass.gradient[1]),
        to: to_slint_color(glass.gradient[2]),
        panel: to_slint_color(p.surface).with_alpha(glass.panel_alpha as f32),
        edge: to_slint_color(p.text).with_alpha(glass.edge_alpha as f32),
    }
}

/// Changes only the rows that differ. A row in the middle that comes or goes does not make the
/// others new, so the view keeps its position and its hover.
fn update_model<T: Clone + PartialEq + 'static>(model: &Rc<VecModel<T>>, rows: Vec<T>) {
    let old = model.row_count();
    let same = |a: usize, b: usize| model.row_data(a).as_ref() == Some(&rows[b]);
    if old != rows.len() {
        let shorter = old.min(rows.len());
        let head = (0..shorter).take_while(|i| same(*i, *i)).count();
        let tail = (0..shorter - head)
            .take_while(|i| same(old - 1 - i, rows.len() - 1 - i))
            .count();
        let added = rows.len() - head - tail;
        let removed = old - head - tail;
        let changed = added.min(removed);
        for (i, value) in rows.iter().enumerate().skip(head).take(changed) {
            model.set_row_data(i, value.clone());
        }
        for _ in changed..removed {
            model.remove(head + changed);
        }
        for (i, value) in rows
            .iter()
            .enumerate()
            .take(head + added)
            .skip(head + changed)
        {
            model.insert(i, value.clone());
        }
        return;
    }
    for (i, value) in rows.into_iter().enumerate() {
        if model.row_data(i).as_ref() != Some(&value) {
            model.set_row_data(i, value);
        }
    }
}

struct Models {
    list_rows: Rc<VecModel<ListRow>>,
    recent: Rc<VecModel<ActivityItem>>,
    activity: Rc<VecModel<ActivityItem>>,
    nodes: Rc<VecModel<GraphNodeItem>>,
    labels: Rc<VecModel<GraphLabel>>,
    themes: Rc<VecModel<ThemePreview>>,
    peer_networks: Rc<VecModel<SharedString>>,
    chat_rows: Rc<VecModel<ChatRow>>,
    chat_lines: Rc<VecModel<ChatLine>>,
    found: Rc<VecModel<FoundNetwork>>,
}

/// A network command that got no answer in time. The list of networks shows how it ended.
struct Undecided {
    command: NetworkCommand,
    name: String,
}

/// What the controller cannot make by itself.
struct Parts {
    main_window: MainWindow,
    outside: Outside,
    tray: Option<Tray>,
    rx: mpsc::Receiver<WorkerMessage>,
    channel: WorkerChannel,
    runtime: tokio::runtime::Handle,
    endpoint: Arc<Mutex<Endpoint>>,
    interval: Arc<AtomicU64>,
    wake: Arc<tokio::sync::Notify>,
    prefs: Preferences,
    preferences_path: Option<PathBuf>,
}

struct Controller {
    main_window: MainWindow,
    outside: Outside,
    tray: Option<Tray>,
    /// The icon exists. A panel that starts later can still show it.
    tray_shown: bool,
    tray_availability: TrayAvailability,
    window_visible: bool,
    rx: mpsc::Receiver<WorkerMessage>,
    channel: WorkerChannel,
    runtime: tokio::runtime::Handle,
    endpoint: Arc<Mutex<Endpoint>>,
    endpoint_number: u64,
    interval: Arc<AtomicU64>,
    wake: Arc<tokio::sync::Notify>,
    prefs: Preferences,
    preferences_path: Option<PathBuf>,
    save_failed: bool,
    appearance: Appearance,
    presenter: Presenter,
    last_snapshot: Option<DaemonSnapshot>,
    view: Option<Rc<View>>,
    expanded_networks: HashMap<String, bool>,
    /// The same for the present search or filter, which starts with every network open.
    expanded_in_results: HashMap<String, bool>,
    selected: Option<u64>,
    rows: Vec<rows::Row>,
    cursor: rows::Cursor,
    search: String,
    connected_only: bool,
    activity_filter: i32,
    peer_filter: Option<u64>,
    activity_since: u64,
    /// The direction that was asked for, until a snapshot asked after the answer shows it.
    toggling: Option<bool>,
    toggle_answered: Option<Instant>,
    power_cycle: Option<Arc<PowerCycle>>,
    quit_after_cycle: bool,
    /// A result that came while the window was hidden.
    waiting: Option<PowerMessage>,
    pending: PendingCommands,
    peers_answered: HashMap<u64, Instant>,
    /// Networks with a command on the way, so that the same request is not sent twice.
    busy_networks: BTreeMap<String, NetworkCommand>,
    undecided: Option<Undecided>,
    known_name: Option<String>,
    /// The peers with a measurement on the way, and the connection on which it began.
    measuring: HashMap<u64, Option<Link>>,
    ping_sequence: u16,
    notified_generation: u64,
    graph_key: Vec<u64>,
    graph_version: i32,
    models: Models,
    chat: chat::ChatPage,
    management: manage::Management,
    toast: slint::Timer,
    dialog: DialogState,
    dialog_number: u64,
    brand: Director,
    artwork: Artwork,
    brand_timer: slint::Timer,
    brand_side: u32,
}

impl Controller {
    /// Connects the models to the window. Nothing is shown before the first `refresh`.
    fn new(parts: Parts) -> Self {
        let models = Models {
            list_rows: Rc::new(VecModel::default()),
            recent: Rc::new(VecModel::default()),
            activity: Rc::new(VecModel::default()),
            nodes: Rc::new(VecModel::default()),
            labels: Rc::new(VecModel::default()),
            themes: Rc::new(VecModel::default()),
            peer_networks: Rc::new(VecModel::default()),
            chat_rows: Rc::new(VecModel::default()),
            chat_lines: Rc::new(VecModel::default()),
            found: Rc::new(VecModel::default()),
        };
        {
            let ui = parts.main_window.global::<Ui>();
            ui.set_list_rows(ModelRc::from(models.list_rows.clone()));
            ui.set_recent(ModelRc::from(models.recent.clone()));
            ui.set_activity(ModelRc::from(models.activity.clone()));
            ui.set_graph_nodes(ModelRc::from(models.nodes.clone()));
            ui.set_graph_labels(ModelRc::from(models.labels.clone()));
            ui.set_themes(ModelRc::from(models.themes.clone()));
            ui.set_chat_rows(ModelRc::from(models.chat_rows.clone()));
            ui.set_chat_lines(ModelRc::from(models.chat_lines.clone()));
            ui.set_found_networks(ModelRc::from(models.found.clone()));
            ui.set_version(env!("CARGO_PKG_VERSION").into());
            ui.set_mode(i32::from(parts.prefs.mode == WindowMode::Compact));
        }
        Self {
            main_window: parts.main_window,
            outside: parts.outside,
            tray_availability: TrayAvailability::at_start(parts.tray.is_some()),
            tray: parts.tray,
            tray_shown: false,
            window_visible: true,
            rx: parts.rx,
            channel: parts.channel,
            runtime: parts.runtime,
            endpoint: parts.endpoint,
            endpoint_number: 0,
            interval: parts.interval,
            wake: parts.wake,
            prefs: parts.prefs,
            preferences_path: parts.preferences_path,
            save_failed: false,
            appearance: Appearance::default(),
            presenter: Presenter::new(),
            last_snapshot: Some(DaemonSnapshot::loading()),
            view: None,
            expanded_networks: HashMap::new(),
            expanded_in_results: HashMap::new(),
            selected: None,
            rows: Vec::new(),
            cursor: rows::Cursor::default(),
            search: String::new(),
            connected_only: false,
            activity_filter: 0,
            peer_filter: None,
            activity_since: 0,
            toggling: None,
            toggle_answered: None,
            power_cycle: None,
            quit_after_cycle: false,
            waiting: None,
            pending: PendingCommands::default(),
            peers_answered: HashMap::new(),
            busy_networks: BTreeMap::new(),
            undecided: None,
            known_name: None,
            measuring: HashMap::new(),
            ping_sequence: 0,
            notified_generation: 0,
            graph_key: Vec::new(),
            graph_version: 0,
            models,
            chat: chat::ChatPage::default(),
            management: manage::Management::default(),
            toast: slint::Timer::default(),
            dialog: DialogState::default(),
            dialog_number: 0,
            brand: Director::new(Instant::now()),
            artwork: Artwork::default(),
            brand_timer: slint::Timer::default(),
            brand_side: 0,
        }
    }

    fn ui(&self) -> Ui<'_> {
        self.main_window.global::<Ui>()
    }

    fn language(&self) -> Language {
        self.prefs.language
    }

    fn text(&self, en: &'static str, pt: &'static str) -> &'static str {
        pick(self.language(), en, pt)
    }

    fn save_preferences(&mut self) {
        let Some(path) = &self.preferences_path else {
            return;
        };
        match preferences::save(path, &self.prefs) {
            Ok(()) => self.save_failed = false,
            Err(_) if self.save_failed => {}
            Err(error) => {
                self.save_failed = true;
                let what = self.text(
                    "Couldn't save the settings",
                    "Não foi possível salvar os ajustes",
                );
                let reason =
                    labels::file_problem(self.language(), error.kind(), &error.to_string());
                self.show_toast(format!("{what}: {reason}"), 2);
            }
        }
    }

    fn drain(&mut self) {
        let mut received_snapshot = false;
        while let Ok(message) = self.rx.try_recv() {
            match message {
                WorkerMessage::Snap {
                    snap,
                    asked_at,
                    endpoint,
                } => {
                    if endpoint == self.endpoint_number {
                        self.apply_snapshot(*snap, asked_at);
                        received_snapshot = true;
                    }
                }
                WorkerMessage::Response {
                    request,
                    result,
                    answered_at,
                    endpoint,
                } => {
                    let cycle_ended = matches!(request, WorkerRequest::PowerCycle { .. });
                    let failed = matches!(&result, Err(f) if f.cause != Cause::Timeout);
                    if endpoint == self.endpoint_number {
                        self.response(request, result, answered_at);
                    }
                    if cycle_ended {
                        self.power_cycle_ended(failed);
                    }
                }
                WorkerMessage::Latency {
                    rid,
                    result,
                    timestamp,
                    instant,
                    endpoint,
                } => {
                    if endpoint == self.endpoint_number {
                        self.receive_latency(rid, result, timestamp, instant);
                    }
                }
                WorkerMessage::Chat {
                    request,
                    answer,
                    endpoint,
                } => {
                    if endpoint == self.endpoint_number {
                        self.receive_chat(request, answer);
                    }
                }
                WorkerMessage::Found {
                    text,
                    answer,
                    endpoint,
                } => {
                    if endpoint == self.endpoint_number {
                        self.receive_search(&text, answer);
                    }
                }
                WorkerMessage::Show => self.show_window(),
                WorkerMessage::TrayProbe(registered) => {
                    self.set_tray_availability(TrayAvailability::after_probe(registered));
                }
                WorkerMessage::TrayReady => self.show_tray(),
                WorkerMessage::Appearance(appearance) => {
                    self.appearance = appearance;
                    self.apply_theme();
                }
                WorkerMessage::Fonts(fonts) => apply_fonts(&self.main_window, fonts),
                WorkerMessage::Copied { content, done } => self.copied_from_tray(&content, done),
            }
        }
        if received_snapshot {
            self.check_minimized();
        }
    }

    fn receive_latency(
        &mut self,
        rid: u64,
        result: Result<Duration, latency::PingFailure>,
        timestamp: SystemTime,
        instant: Instant,
    ) {
        let Some(link) = self.measuring.remove(&rid) else {
            return;
        };
        if link.is_some() && link.as_ref() == self.presenter.link(rid) {
            self.presenter.record_latency(
                rid,
                Measurement {
                    rtt: result.as_ref().ok().copied(),
                    timestamp,
                    instant,
                    failure: result.err(),
                },
            );
        }
        if self.measuring.is_empty() {
            self.presenter.close_latency_round(Instant::now());
        }
        self.refresh();
    }

    fn apply_snapshot(&mut self, snap: DaemonSnapshot, asked_at: Instant) {
        if !self.presenter.accepts(&snap) {
            return;
        }
        self.presenter
            .receive(&snap, SystemTime::now(), Instant::now());
        self.waiting
            .take_if(|message| message.until_powered == Some(snap.powered));
        self.last_snapshot = Some(snap);
        if self.toggle_answered.is_some_and(|at| asked_at >= at) {
            self.toggling = None;
            self.toggle_answered = None;
        }
        let settled: Vec<u64> = self
            .peers_answered
            .iter()
            .filter(|(_, at)| asked_at >= **at)
            .map(|(rid, _)| *rid)
            .collect();
        for rid in settled {
            self.peers_answered.remove(&rid);
            if let Some(mode) = self.pending.finish(rid) {
                self.send_transport(rid, mode);
            }
        }
        self.notify_events();
        self.refresh();
        self.follow_chats();
        self.tell_requests();
        self.settle_undecided();
    }

    /// Builds the view from the last answer again and shows it.
    fn refresh(&mut self) {
        if let Some(snap) = &self.last_snapshot {
            self.view = Some(Rc::new(self.presenter.view(snap, Instant::now())));
        }
        self.render();
    }

    /// The state for the window and the tray. A command of the user on the way comes first.
    fn session(&self) -> Option<Session> {
        self.view
            .as_ref()
            .map(|view| view.session.clone().with_request(self.toggling))
    }

    /// Closes a dialog whose command had no answer in time, once the list shows the result.
    fn settle_undecided(&mut self) {
        let Some(undecided) = &self.undecided else {
            return;
        };
        let Some(view) = self
            .view
            .as_ref()
            .filter(|view| view.networks_live && view.networks_known)
        else {
            return;
        };
        let listed = view.networks.iter().any(|n| n.name == undecided.name);
        let wanted = matches!(
            undecided.command,
            NetworkCommand::Join | NetworkCommand::Ask | NetworkCommand::Create
        );
        if listed == wanted {
            let (command, name) = (undecided.command, undecided.name.clone());
            self.undecided = None;
            self.close_dialog();
            self.network_done(command, &name);
        }
    }

    fn notify_events(&mut self) {
        let since = std::mem::replace(&mut self.notified_generation, self.presenter.generation);
        if !self.prefs.notifications {
            return;
        }
        for text in notifications::texts(self.language(), self.presenter.events_since(since)) {
            (self.outside.notify)(&text);
        }
    }

    /// What the user asked for and did not get, for the history.
    fn record_failure(&mut self, subject: String, detail: Option<String>, rid: Option<u64>) {
        self.presenter.record(ActivityEvent {
            timestamp: SystemTime::now(),
            kind: EventKind::OperationFailed,
            subject,
            detail,
            rid,
            state: None,
            asked: true,
        });
    }

    fn show_toast(&mut self, content: String, tone: i32) {
        let ui = self.ui();
        ui.set_toast(content.into());
        ui.set_toast_tone(tone);
        let weak = self.main_window.as_weak();
        let time = if tone == 2 {
            ERROR_TOAST_TIME
        } else {
            TOAST_TIME
        };
        self.toast
            .start(slint::TimerMode::SingleShot, time, move || {
                if let Some(window) = weak.upgrade() {
                    window.global::<Ui>().set_toast(SharedString::new());
                }
            });
    }

    fn open_dialog(&mut self, dialog: DialogState) {
        self.main_window.invoke_reset_dialog();
        self.dialog_number += 1;
        self.undecided = None;
        self.set_dialog(dialog);
    }

    fn set_dialog(&mut self, dialog: DialogState) {
        self.dialog = dialog.clone();
        self.ui().set_dialog(dialog);
    }

    fn close_dialog(&mut self) {
        self.open_dialog(DialogState::default());
        // The status bar names a command whose dialog is gone.
        self.render();
    }

    fn dialog_error(&mut self, error: String) {
        self.set_dialog(DialogState {
            error: error.into(),
            pending: false,
            undecided: false,
            ..self.dialog.clone()
        });
    }

    /// A result that needs to be read. It does not take the place of an open dialog, and it waits
    /// for a hidden window.
    fn show_message(&mut self, message: PowerMessage) {
        if !self.window_visible {
            self.waiting = Some(message).filter(|message| !message.undecided);
            return;
        }
        if message.undecided || self.dialog.kind != dialog_kind::NONE {
            let tone = if message.undecided { 1 } else { 2 };
            self.show_toast(format!("{}. {}", message.title, message.body), tone);
        } else {
            self.open_dialog(DialogState {
                kind: dialog_kind::MESSAGE,
                heading: message.title.into(),
                body: message.body.into(),
                ..Default::default()
            });
        }
    }

    /// Asks first when the change replaces a live connection. The daemon decides the rest.
    fn choose_transport(&mut self, rid: u64, mode: TransportMode) {
        let language = self.language();
        let Some(peer) = self.view.as_ref().and_then(|view| view.peer(rid)) else {
            return;
        };
        let last_choice = self.pending.wanted_transport(rid);
        if last_choice.unwrap_or(peer.policy.mode) == mode {
            return;
        }
        match labels::transport_warning(language, peer, mode) {
            Some(body) => {
                let route = labels::mode_label(language, mode);
                let heading = match language {
                    Language::PtBr => format!("Usar só {route} com {}?", peer.name),
                    Language::En => format!("Use only {route} with {}?", peer.name),
                };
                self.open_dialog(DialogState {
                    kind: dialog_kind::TRANSPORT,
                    heading: heading.into(),
                    body: body.into(),
                    name: (mode as i32).to_string().into(),
                    target: rid.to_string().into(),
                    confirm_label: self.text("Change connection", "Trocar conexão").into(),
                    ..Default::default()
                });
            }
            None => self.send_transport(rid, mode),
        }
    }

    fn send_transport(&mut self, rid: u64, mode: TransportMode) {
        if self.pending.choose_transport(rid, mode) {
            let request = WorkerRequest::Peer {
                command: PeerCommand::Transport,
                rid,
                name: self.peer_name(rid),
                mode: Some(mode),
            };
            self.send(request, IpcCommand::SetPeerTransport { rid, mode });
        }
        self.refresh();
    }

    fn peer_command(&mut self, rid: u64, command: PeerCommand) {
        // The view decides again: a menu can be older than the state of the peer.
        let allowed = self.view.as_ref().is_some_and(|view| {
            view.peer(rid).is_some_and(|peer| {
                let actions = rows::peer_actions(view, peer);
                match command {
                    PeerCommand::Connect => actions.connect,
                    PeerCommand::Disconnect => actions.disconnect,
                    PeerCommand::Transport => actions.choose_transport,
                }
            })
        });
        if !allowed || !self.pending.start(rid, command) {
            return;
        }
        let ipc = match command {
            PeerCommand::Connect => {
                self.presenter.connect_requested(rid);
                IpcCommand::ConnectPeerViaBroker { rid }
            }
            _ => IpcCommand::ClosePeerLink { rid },
        };
        let name = self.peer_name(rid);
        self.send(
            WorkerRequest::Peer {
                command,
                rid,
                name,
                mode: None,
            },
            ipc,
        );
        self.refresh();
    }

    fn endpoint(&self) -> Endpoint {
        // A poisoned lock still holds a whole value.
        self.endpoint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    fn send(&self, request: WorkerRequest, command: IpcCommand) {
        (self.outside.run)(self.endpoint(), Job::Command(request, command));
    }

    fn response(
        &mut self,
        request: WorkerRequest,
        result: Result<(), Failure>,
        answered_at: Instant,
    ) {
        match request {
            WorkerRequest::PowerCycle { stopped: true, .. } => {
                self.response(WorkerRequest::Power(false), result, answered_at)
            }
            WorkerRequest::Power(on) => {
                self.toggle_answered = Some(answered_at);
                if let Err(failure) = result {
                    let message = outcome::power_failed(self.language(), on, &failure);
                    self.power_failed(on, &failure, message);
                }
            }
            WorkerRequest::PowerCycle { turned_off, .. } => {
                self.toggle_answered = Some(answered_at);
                if let Err(failure) = result {
                    let language = self.language();
                    let message = if turned_off && failure.cause != Cause::Timeout {
                        outcome::power_cycle_failed(language, &failure)
                    } else {
                        outcome::power_failed(language, turned_off, &failure)
                    };
                    self.power_failed(turned_off, &failure, message);
                }
            }
            WorkerRequest::Network {
                command,
                name,
                nid,
                dialog,
            } => {
                self.busy_networks.remove(&name);
                // It speaks of a request that has ended now.
                if self.dialog.error == self.busy_network_text() {
                    self.dialog_error(String::new());
                }
                self.network_response(command, name, nid, dialog, result);
            }
            WorkerRequest::Peer {
                command,
                rid,
                name,
                mode,
            } => {
                self.peers_answered.insert(rid, answered_at);
                self.peer_response(command, rid, &name, mode, result);
            }
            WorkerRequest::Rename { name, dialog } => {
                self.rename_response(&name, dialog, result);
            }
            WorkerRequest::Manage {
                command,
                subject,
                target,
                dialog,
            } => self.managed(command, subject, target, dialog, result),
        }
        if self.window_visible && !self.main_window.window().is_minimized() {
            // The window has just said it.
            self.notified_generation = self.presenter.generation;
        } else {
            self.notify_events();
        }
        self.refresh();
    }

    fn power_failed(&mut self, on: bool, failure: &Failure, message: PowerMessage) {
        if let Some((subject, detail)) = labels::power_operation(on, failure) {
            self.record_failure(subject, detail, None);
        }
        self.show_message(message);
    }

    fn network_done(&mut self, command: NetworkCommand, name: &str) {
        if !matches!(command, NetworkCommand::Leave | NetworkCommand::Delete) {
            self.expanded_networks.insert(name.to_string(), true);
        }
        let (content, tone) = labels::network_done(self.language(), command, name);
        self.show_toast(content, tone);
    }

    fn network_response(
        &mut self,
        command: NetworkCommand,
        name: String,
        nid: Option<String>,
        dialog: u64,
        result: Result<(), Failure>,
    ) {
        let own_dialog = self.dialog_number == dialog;
        let Err(failure) = result else {
            if own_dialog {
                self.close_dialog();
            }
            self.network_done(command, &name);
            return;
        };
        let undecided = failure.undecided(command);
        if !undecided {
            self.presenter.creating.remove(&name);
            self.presenter.deleting.remove(&name);
        }
        if command == NetworkCommand::Leave && failure.needs_delete() && nid.is_some() {
            // Nobody asked for a deletion, so another dialog is not replaced by this question.
            if own_dialog || self.dialog.kind == dialog_kind::NONE {
                self.offer_delete(name, nid);
                return;
            }
        }
        let text = outcome::network_failed(self.language(), command, &name, &failure);
        if !undecided {
            let subject = labels::network_operation(command, &name);
            self.record_failure(subject, Some(failure.text), None);
        }
        if own_dialog {
            self.main_window.invoke_clear_passwords();
            self.dialog_error(text);
            if undecided {
                self.set_dialog(DialogState {
                    undecided: true,
                    ..self.dialog.clone()
                });
                self.undecided = Some(Undecided { command, name });
            }
        } else {
            // The user may be busy with another network by now.
            let text = if text.contains(&name) {
                text
            } else {
                format!("{name}: {text}")
            };
            self.show_toast(text, if undecided { 1 } else { 2 });
        }
    }

    fn rename_device(&mut self, name: &str) {
        if self.dialog.pending || self.dialog.kind != dialog_kind::RENAME {
            return;
        }
        let name = name.trim().to_string();
        if let Some(problem) = outcome::invalid_device_name(self.language(), &name) {
            self.dialog_error(problem);
            return;
        }
        self.set_dialog(DialogState {
            pending: true,
            undecided: false,
            error: SharedString::new(),
            ..self.dialog.clone()
        });
        let request = WorkerRequest::Rename {
            name: name.clone(),
            dialog: self.dialog_number,
        };
        self.send(request, IpcCommand::RenameDevice { name });
    }

    fn rename_response(&mut self, name: &str, dialog: u64, result: Result<(), Failure>) {
        let own_dialog = self.dialog_number == dialog;
        let language = self.language();
        let Err(failure) = result else {
            if own_dialog {
                self.close_dialog();
            }
            let name = display_name(name);
            let content = match language {
                Language::PtBr => format!("Este dispositivo agora se chama {name}"),
                Language::En => format!("This device is now called {name}"),
            };
            self.show_toast(content, 0);
            self.wake.notify_one();
            return;
        };
        let (text, undecided) = outcome::rename_failed(language, &failure);
        if own_dialog {
            self.dialog_error(text);
            self.set_dialog(DialogState {
                undecided,
                ..self.dialog.clone()
            });
        } else {
            self.show_toast(text, if undecided { 1 } else { 2 });
        }
    }

    fn offer_delete(&mut self, name: String, nid: Option<String>) {
        let (heading, body) = match self.language() {
            Language::PtBr => (
                format!("Excluir {name}?"),
                format!("Você é o último administrador de {name}, e o servidor oficial não deixa o último administrador sair. Para tirar a rede da sua lista, só excluindo a rede, o que a remove para todos os membros. Isso não pode ser desfeito."),
            ),
            Language::En => (
                format!("Delete {name}?"),
                format!("You are the last administrator of {name}, and the official server does not let the last administrator leave. The only way to remove it from your list is to delete the network, which removes it for every member. This cannot be undone."),
            ),
        };
        self.open_dialog(DialogState {
            kind: dialog_kind::LEAVE,
            heading: heading.into(),
            body: body.into(),
            name: name.into(),
            target: nid.unwrap_or_default().into(),
            delete_mode: true,
            ..Default::default()
        });
    }

    fn peer_response(
        &mut self,
        command: PeerCommand,
        rid: u64,
        name: &str,
        mode: Option<TransportMode>,
        result: Result<(), Failure>,
    ) {
        let language = self.language();
        let failure = match result {
            Ok(()) => {
                if let Some(mode) = mode {
                    let mode = labels::mode_label(language, mode);
                    let content = match language {
                        Language::PtBr => format!("Conexão com {name}: {mode}"),
                        Language::En => format!("Connection to {name}: {mode}"),
                    };
                    self.show_toast(content, 0);
                }
                return;
            }
            Err(failure) => failure,
        };
        if command == PeerCommand::Disconnect && failure.already_closed() {
            return;
        }
        if failure.cause == Cause::Timeout {
            self.show_toast(labels::peer_command_undecided(language, command, name), 1);
            return;
        }
        if command == PeerCommand::Connect {
            self.presenter
                .connect_refused(rid, name, failure.text.clone(), SystemTime::now());
        } else {
            let subject = labels::peer_operation(command, name);
            self.record_failure(subject, Some(failure.text.clone()), Some(rid));
        }
        let content =
            labels::peer_command_failed(language, command, name, &failure.reason(language));
        self.show_toast(content, 2);
    }

    fn peer_name(&self, rid: u64) -> String {
        self.view
            .as_ref()
            .and_then(|v| v.peer(rid))
            .map(|p| p.name.clone())
            .unwrap_or_else(|| format!("#{rid}"))
    }

    fn measure(&mut self, rid: u64) {
        let Some(view) = &self.view else { return };
        let Some(peer) = view.peer(rid) else { return };
        if !rows::peer_actions(view, peer).measure || self.measuring.contains_key(&rid) {
            return;
        }
        let address = |ip: &Option<String>| ip.as_deref().and_then(|v| v.parse::<Ipv4Addr>().ok());
        let (Some(source), Some(destination)) = (address(&view.vip), address(&peer.vip)) else {
            return;
        };
        let link = self.presenter.link(rid).cloned();
        self.measuring.insert(rid, link);
        self.ping_sequence = self.ping_sequence.wrapping_add(1);
        let sequence = self.ping_sequence;
        let endpoint = self.endpoint_number;
        let channel = self.channel.clone();
        self.runtime.spawn_blocking(move || {
            let result = latency::measure(source, destination, Duration::from_secs(2), sequence);
            channel.send(WorkerMessage::Latency {
                rid,
                result,
                timestamp: SystemTime::now(),
                instant: Instant::now(),
                endpoint,
            });
        });
    }

    /// The panel of the desktop can start after this window.
    fn look_for_tray(&self) {
        if !self.tray_availability.usable() {
            self.probe_tray(1);
        }
    }

    fn latency_round(&mut self) {
        // Nobody reads the numbers of a hidden window. It asks again when it is shown.
        if !self.prefs.measure_latency || !self.window_visible {
            return;
        }
        let targets: Vec<u64> = self
            .view
            .as_ref()
            .filter(|v| v.status == VpnStatus::Online)
            .map(|v| {
                v.peers
                    .values()
                    .filter(|p| p.state.authenticated())
                    .map(|p| p.rid)
                    .collect()
            })
            .unwrap_or_default();
        for rid in targets {
            self.measure(rid);
        }
    }

    fn show_window(&mut self) {
        let was_hidden = !self.window_visible;
        self.window_visible = true;
        self.quit_after_cycle = false;
        if was_hidden {
            self.render();
        }
        let _ = self.main_window.show();
        self.main_window.window().set_minimized(false);
        if was_hidden {
            self.measure_texts_again();
        }
        self.update_tray();
        self.refresh_brand();
        if was_hidden {
            self.look_for_tray();
            self.latency_round();
        }
        if let Some(message) = self.waiting.take() {
            self.show_message(message);
        }
    }

    /// Hiding the window on Wayland drops the sizes of all texts in the renderer without a word
    /// to the layouts, so a label that changed meanwhile keeps its old width. The scale is an
    /// input of every text size, and a change of it makes the layouts ask again.
    fn measure_texts_again(&self) {
        let window = self.main_window.window();
        let scale_factor = window.scale_factor();
        for scale_factor in [scale_factor * 1.001, scale_factor] {
            window.dispatch_event(WindowEvent::ScaleFactorChanged { scale_factor });
        }
    }

    fn hide_window(&mut self) {
        self.save_window_size();
        self.put_window_away();
        self.probe_tray(TRAY_HIDE_PROBES);
    }

    fn put_window_away(&mut self) {
        // Whoever opens the window again may be somebody else.
        self.main_window.invoke_clear_passwords();
        let _ = self.main_window.hide();
        self.window_visible = false;
        self.update_tray();
        self.refresh_brand();
    }

    fn probe_tray(&self, attempts: u32) {
        if self.tray.is_none() {
            return;
        }
        let channel = self.channel.clone();
        let shown = self.tray_shown;
        self.runtime.spawn(async move {
            channel.send(if shown {
                WorkerMessage::TrayProbe(desktop::tray_item_registered(attempts).await)
            } else if desktop::tray_can_be_asked().await {
                WorkerMessage::TrayReady
            } else {
                WorkerMessage::TrayProbe(false)
            });
        });
    }

    fn show_tray(&mut self) {
        if !self.tray_shown {
            self.tray_shown = self.tray.as_ref().is_some_and(|tray| tray.show().is_ok());
        }
        if self.tray_shown {
            self.probe_tray(TRAY_START_PROBES);
        } else {
            self.set_tray_availability(TrayAvailability::Unavailable);
        }
    }

    fn set_tray_availability(&mut self, availability: TrayAvailability) {
        self.tray_availability = availability;
        self.ui().set_tray_available(availability.usable());
        // A program that ends soon needs no window.
        if !self.quit_after_cycle && availability.must_restore_window(self.window_visible) {
            self.show_window();
        }
    }

    fn refresh_brand(&mut self) {
        let window_shown = self.window_visible && !self.main_window.window().is_minimized();
        let side = ((BRAND_MARK_SIDE * self.main_window.window().scale_factor()).round() as u32)
            .clamp(artwork::MIN_WINDOW_SIDE, artwork::MAX_WINDOW_SIDE);
        if side != self.brand_side {
            self.brand_side = side;
            self.brand.invalidate_window();
        }
        let artwork = &mut self.artwork;
        let update = self.brand.refresh(
            window_shown,
            self.tray.is_some(),
            Instant::now(),
            |surface, state| match surface {
                Surface::Window => artwork.timeline(state, side),
                Surface::Tray => artwork.timeline(state, artwork::TRAY_SIDE),
            },
        );
        if let Some(picture) = update.window {
            let image = match picture {
                Picture::Frame { .. } => self.artwork.frame(picture, side).unwrap_or_default(),
                Picture::Symbol(state) => {
                    artwork::symbol(state, self.main_window.global::<Theme>().get_is_dark())
                }
            };
            self.ui().set_brand_mark(image);
        }
        if let (Some(tray), Some(picture)) = (&self.tray, update.tray) {
            let image = self
                .artwork
                .frame(picture, artwork::TRAY_SIDE)
                .unwrap_or_else(artwork::neutral_tray_icon);
            tray.set_mark(image);
        }
        match update.wake_in {
            Some(wake_in) => {
                let whole_milliseconds = wake_in.as_nanos().div_ceil(1_000_000).max(1) as u64;
                self.brand_timer.start(
                    slint::TimerMode::SingleShot,
                    Duration::from_millis(whole_milliseconds),
                    || with_controller(Controller::refresh_brand),
                );
            }
            None => self.brand_timer.stop(),
        }
    }

    fn check_minimized(&mut self) {
        if self
            .tray_availability
            .hides_when_minimized(self.prefs.minimize_to_tray)
            && self.window_visible
            && self.main_window.window().is_minimized()
        {
            self.hide_window();
        }
    }

    fn save_window_size(&mut self) {
        if !self.prefs.remember_size || !self.window_visible {
            return;
        }
        let factor = self.main_window.window().scale_factor();
        let physical = self.main_window.window().size();
        let size = WindowSize {
            width: physical.width as f32 / factor,
            height: physical.height as f32 / factor,
        };
        if size.width < 200.0 || size.height < 200.0 {
            return;
        }
        let known = match self.prefs.mode {
            WindowMode::Full => &mut self.prefs.full_size,
            WindowMode::Compact => &mut self.prefs.compact_size,
        };
        if known.replace(size) != Some(size) {
            self.save_preferences();
        }
    }

    fn apply_window_size(&self) {
        let default_size = match self.prefs.mode {
            WindowMode::Full => WindowSize {
                width: 1180.0,
                height: 760.0,
            },
            WindowMode::Compact => WindowSize {
                width: 340.0,
                height: 480.0,
            },
        };
        let remembered = match self.prefs.mode {
            WindowMode::Full => self.prefs.full_size,
            WindowMode::Compact => self.prefs.compact_size,
        };
        let size = if self.prefs.remember_size {
            remembered.unwrap_or(default_size)
        } else {
            default_size
        };
        self.main_window
            .window()
            .set_size(slint::LogicalSize::new(size.width, size.height));
    }

    fn switch_mode(&mut self) {
        self.save_window_size();
        self.prefs.mode = match self.prefs.mode {
            WindowMode::Full => WindowMode::Compact,
            WindowMode::Compact => WindowMode::Full,
        };
        self.ui().set_search_on_arrival(false);
        self.ui()
            .set_mode(i32::from(self.prefs.mode == WindowMode::Compact));
        // The compact window shows its search field only when it was asked for. A search from
        // the full window must stay visible, or the list would hide members without a reason.
        self.ui().set_compact_search(!self.search.is_empty());
        self.apply_window_size();
        self.save_preferences();
        self.render();
    }

    fn reduced_motion(&self) -> bool {
        self.prefs.reduce_motion || self.appearance.reduced_motion
    }

    fn apply_theme(&mut self) {
        let preset = themes::preset_index(&self.prefs.theme);
        let (dark, light) = (
            themes::palette(preset, true),
            themes::palette(preset, false),
        );
        let shape = themes::shape(preset);
        let solid = self.prefs.reduce_transparency || self.appearance.high_contrast;
        let theme = self.main_window.global::<Theme>();
        theme.set_dark_colors(to_color_set(&dark));
        theme.set_light_colors(to_color_set(&light));
        theme.set_dark_glass(to_glass_set(&dark));
        theme.set_light_glass(to_glass_set(&light));
        theme.set_shape(to_shape_set(&shape, solid));
        theme.set_reduced_motion(self.reduced_motion());
        let scheme = match self.prefs.scheme {
            Scheme::System => 0,
            Scheme::Dark => 1,
            Scheme::Light => 2,
        };
        self.main_window.invoke_apply_scheme(scheme);
        let ui = self.ui();
        ui.set_theme(preset as i32);
        ui.set_scheme(scheme);
        self.brand.set_reduced_motion(self.reduced_motion());
        self.follow_scheme();
        // The list and the map depend on the shape of the theme.
        self.render();
    }

    /// Brings up to date what Rust draws for the dark or the light scheme. With the scheme of the
    /// system, the desktop changes it at any time.
    fn follow_scheme(&mut self) {
        let solid = self.prefs.reduce_transparency || self.appearance.high_contrast;
        let is_dark = self.main_window.global::<Theme>().get_is_dark();
        let language = self.language();
        let previews = (0..themes::PRESETS.len())
            .map(|i| {
                let p = themes::palette(i, is_dark);
                let shape = themes::shape(i);
                let glass = to_glass_set(&p);
                ThemePreview {
                    name: labels::theme_name(language, i).into(),
                    metrics: shape.metrics as i32,
                    flush: shape.flush,
                    glass: shape.glass && !solid,
                    mono: shape.mono,
                    side_map: shape.side_map,
                    radius: shape.radii[2],
                    glass_from: glass.from,
                    glass_middle: glass.middle,
                    glass_to: glass.to,
                    panel: glass.panel,
                    bg: to_slint_color(p.bg),
                    surface: to_slint_color(p.surface),
                    accent: to_slint_color(p.accent),
                    text: to_slint_color(p.text),
                    muted: to_slint_color(p.muted),
                    ok: to_slint_color(p.ok),
                    border: to_slint_color(p.border),
                }
            })
            .collect();
        update_model(&self.models.themes, previews);
        self.brand.invalidate_window();
        self.refresh_brand();
    }

    fn apply_language(&self) {
        let _ = slint::select_bundled_translation(match self.prefs.language {
            Language::PtBr => "pt_BR",
            Language::En => "",
        });
        self.ui()
            .set_language(i32::from(self.prefs.language == Language::En));
    }

    fn apply_preferences_to_ui(&self) {
        let ui = self.ui();
        ui.set_startup_mode(match self.prefs.startup_mode {
            StartupMode::Last => 0,
            StartupMode::Full => 1,
            StartupMode::Compact => 2,
        });
        ui.set_remember_size(self.prefs.remember_size);
        ui.set_minimize_to_tray(self.prefs.minimize_to_tray);
        ui.set_close_to_tray(self.prefs.close_to_tray);
        ui.set_notifications(self.prefs.notifications);
        ui.set_diagnostics(self.prefs.advanced_diagnostics);
        ui.set_show_offline(self.prefs.show_offline);
        ui.set_measure_latency(self.prefs.measure_latency);
        ui.set_reduce_transparency(self.prefs.reduce_transparency);
        ui.set_reduce_motion(self.prefs.reduce_motion);
        ui.set_interval_index(match self.prefs.interval_s {
            2 => 1,
            5 => 2,
            _ => 0,
        });
        ui.set_socket(self.endpoint().path.into());
    }

    /// Another socket is another service, so nothing that was known stays on the screen.
    fn change_socket(&mut self, choice: Option<String>) {
        if self.power_cycle.is_some() {
            // The second half belongs to the service that was turned off.
            let text = self.text(
                "Wait until the VPN is on again.",
                "Espere a VPN ligar de novo.",
            );
            self.ui().set_socket_error(text.into());
            return;
        }
        let path = match &choice {
            Some(path) => path.clone(),
            None => resolve(None).path.display().to_string(),
        };
        self.prefs.socket = choice;
        self.ui().set_socket_error(SharedString::new());
        if self.endpoint().path != path {
            self.endpoint_number += 1;
            let endpoint = Endpoint {
                path,
                number: self.endpoint_number,
            };
            *self
                .endpoint
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = endpoint;
            self.presenter.forget_service();
            self.last_snapshot = Some(DaemonSnapshot::loading());
            self.selected = None;
            self.peer_filter = None;
            self.toggling = None;
            self.toggle_answered = None;
            self.waiting = None;
            self.undecided = None;
            self.expanded_in_results.clear();
            self.pending = PendingCommands::default();
            self.peers_answered.clear();
            self.busy_networks.clear();
            self.known_name = None;
            self.measuring.clear();
            self.chat = chat::ChatPage::default();
            self.management = manage::Management::default();
            self.ui().set_chat_draft(SharedString::new());
        }
        self.save_preferences();
        self.apply_preferences_to_ui();
        self.refresh();
        self.wake.notify_one();
    }

    fn update_tray(&self) {
        let Some(tray) = &self.tray else { return };
        let language = self.language();
        if let Some(session) = self.session() {
            tray.set_state_label(session.state.label(language).into());
            tray.set_address(session.address().unwrap_or_default().into());
            tray.set_powered(session.wanted || self.can_stop_cycle());
            let free = self.toggling.is_none() || self.can_stop_cycle();
            tray.set_can_toggle_power(session.can_toggle() && free);
            tray.set_hint(session.tray_hint(language).into());
        }
        tray.set_window_visible(self.window_visible);
        tray.set_full_mode(self.prefs.mode == WindowMode::Full);
    }

    /// Shows the view. A hidden window is brought up to date when it is shown again.
    fn render(&mut self) {
        let (Some(view), Some(session)) = (self.view.clone(), self.session()) else {
            return;
        };
        self.brand
            .observe(visual_state(Some(session.state.status())), Instant::now());
        self.refresh_brand();
        self.update_tray();
        if let Some(name) = &view.own_name {
            self.known_name = Some(name.clone());
        }
        if !self.window_visible {
            return;
        }
        let page = if self.prefs.mode == WindowMode::Compact {
            page::NETWORKS
        } else {
            self.ui().get_page()
        };
        self.render_session(&view, &session);
        if page == page::NETWORKS {
            self.render_list(&view);
        }
        if self.prefs.mode == WindowMode::Full {
            self.render_detail(&view);
            let preset = themes::preset_index(&self.prefs.theme);
            let beside_list = themes::shape(preset).side_map && self.selected.is_none();
            if page == page::ACTIVITY || (page == page::NETWORKS && beside_list) {
                self.render_graph(&view);
            }
            if page == page::CHAT {
                self.render_chat();
            }
            if page == page::NETWORKS || page == page::ACTIVITY {
                self.render_metrics(&view);
                self.render_activity(page);
            }
        }
    }

    fn render_session(&self, view: &View, session: &Session) {
        let language = self.language();
        let ui = self.ui();
        let answers = session.state.service_answers();
        let name = view
            .own_name
            .clone()
            .or_else(|| self.known_name.clone())
            .filter(|_| answers)
            .unwrap_or_default();
        ui.set_identity(Identity {
            name: name.into(),
            vip: session.address().unwrap_or("—").into(),
            tone: session.state.tone() as i32,
            busy: session.state.busy(),
            usable: answers && !(view.networks.is_empty() && view.unlisted.is_empty()),
            blocked: session.blocked(language).into(),
            live: view.networks_live,
            online: view.status == VpnStatus::Online,
            status_label: session.state.label(language).into(),
            status_hint: session.hint(language).into(),
            powered: session.powered,
            wanted: session.wanted || self.can_stop_cycle(),
            can_toggle_power: session.can_toggle(),
            toggling: self.toggling.is_some(),
            can_stop: self.can_stop_cycle(),
        });
        ui.set_notice(match session.notice(language) {
            // An empty list already says that there is no network, with buttons for it.
            Some(notice) if session.state != SessionState::NoNetwork => Notice {
                shown: true,
                tone: notice.tone as i32,
                content: notice.title.into(),
                detail: notice.detail.into(),
                action_label: notice.action_label.into(),
            },
            None if self.firewall_undecided() => Notice {
                shown: true,
                tone: 1,
                content: self
                    .text(
                        "Members can reach the programs of this computer",
                        "Os membros alcançam os programas deste computador",
                    )
                    .into(),
                detail: self
                    .text(
                        "The VPN has a firewall now. Choose what it lets in.",
                        "A VPN agora tem um firewall. Escolha o que ele deixa entrar.",
                    )
                    .into(),
                action_label: self.text("Choose", "Escolher").into(),
            },
            None if self.ufw_rule_missing() => Notice {
                shown: true,
                tone: 1,
                content: self
                    .text(
                        "UFW has no rule for the VPN",
                        "O UFW não tem regra para a VPN",
                    )
                    .into(),
                detail: self
                    .text(
                        "It is active on this computer, so members may not reach what you opened for them. One command solves it.",
                        "Ele está ativo neste computador, então os membros podem não alcançar o que você abriu para eles. Um comando resolve.",
                    )
                    .into(),
                action_label: self.text("Show command", "Ver comando").into(),
            },
            _ => Notice::default(),
        });
        self.render_firewall();
        ui.set_service(match session.state.problem(language) {
            Some(problem) => ServiceProblem {
                heading: problem.title.into(),
                body: problem.body.into(),
                command: problem.command.into(),
                path: self.endpoint().path.into(),
                detail: match (session.state, &session.reason) {
                    // The heading already says that no answer came.
                    (SessionState::ServiceSilent, Some(reason))
                        if *reason == ClientError::Timeout.to_string() =>
                    {
                        SharedString::new()
                    }
                    (SessionState::ServiceSilent | SessionState::ServiceFaulty, Some(reason)) => {
                        service_text(language, reason).into()
                    }
                    _ => SharedString::new(),
                },
            },
            None => ServiceProblem::default(),
        });
        let m = &view.metrics;
        let rate = |rate: Option<f64>| rate.map(labels::rate).unwrap_or_else(|| "—".into());
        ui.set_status_info(StatusInfo {
            server: session.state.server_line(language).into(),
            server_tone: session.state.tone() as i32,
            rtt: view
                .broker_rtt
                .map(|rtt| {
                    let label = pick(language, "Server latency", "Latência do servidor");
                    format!("{label}: {}", labels::ms(rtt))
                })
                .unwrap_or_default()
                .into(),
            rx: rate(m.rx_rate).into(),
            tx: rate(m.tx_rate).into(),
            busy: match self.busy_networks.iter().next() {
                Some((name, command)) if !self.dialog.pending => {
                    labels::network_busy(language, *command, name)
                }
                _ => String::new(),
            }
            .into(),
            online: if view.networks_live {
                format!("{} online", labels::count_of(language, m.online, m.total))
            } else {
                String::new()
            }
            .into(),
        });
    }

    fn render_metrics(&self, view: &View) {
        // The area is hidden without a session, so there is no old number to replace.
        if !view.networks_live {
            return;
        }
        let language = self.language();
        let ui = self.ui();
        let m = &view.metrics;
        let unavailable = |caption: &str| Metric {
            value: "—".into(),
            caption: caption.into(),
            ..Default::default()
        };
        ui.set_metric_online(Metric {
            value: labels::count_of(language, m.online, m.total).into(),
            caption: labels::in_networks(language, m.networks).into(),
            available: true,
            series: sparkline(&m.online_history, MAX_SAMPLES).into(),
            ..Default::default()
        });
        ui.set_metric_latency(match m.median_latency {
            Some(median) => Metric {
                value: labels::ms(median).into(),
                caption: labels::median_of(language, m.latency_samples).into(),
                available: true,
                series: sparkline(&m.latency_history, MAX_LATENCY_ROUNDS).into(),
                ..Default::default()
            },
            None => unavailable(pick(language, "not measured", "não medida")),
        });
        let nobody = pick(language, "no connections", "sem conexões");
        ui.set_metric_traffic(match (m.rx_rate, m.tx_rate) {
            (Some(rx), Some(tx)) => Metric {
                value: labels::rate(rx + tx).into(),
                caption: format!("↓ {}  ↑ {}", labels::rate(rx), labels::rate(tx)).into(),
                available: true,
                series: sparkline(&m.traffic_history, MAX_SAMPLES).into(),
                ..Default::default()
            },
            _ => unavailable(nobody),
        });
        let linked = m.linked;
        ui.set_metric_direct(if linked > 0 {
            Metric {
                value: labels::count_of(language, m.direct, linked).into(),
                caption: labels::through_relay(language, m.relays).into(),
                available: true,
                direct_bar: m.direct as f32,
                relay_bar: m.relays as f32,
                ..Default::default()
            }
        } else {
            unavailable(nobody)
        });
    }

    fn render_list(&mut self, view: &View) {
        let compact = self.prefs.mode == WindowMode::Compact;
        self.rows = rows::build(
            view,
            &rows::ListOptions {
                language: self.language(),
                compact,
                search: &self.search,
                connected_only: self.connected_only,
                show_offline: self.prefs.show_offline,
                expanded: &self.expanded_networks,
                expanded_in_results: &self.expanded_in_results,
                selected: self.selected,
                pending: &self.pending,
                instant: Instant::now(),
            },
        );
        self.cursor.follow(&self.rows);
        let folds = self.folds();
        let all_collapsed = !view.networks.is_empty()
            && view
                .networks
                .iter()
                .all(|n| !rows::is_expanded(folds, &n.name));
        let empty = rows::empty_list(view, &self.rows, &self.search);
        let shown = if empty == EmptyList::HasRows {
            self.rows.iter().map(to_list_row).collect()
        } else {
            Vec::new()
        };
        update_model(&self.models.list_rows, shown);
        let ui = self.ui();
        ui.set_list_empty_state(empty as i32);
        ui.set_connected_only(self.connected_only);
        ui.set_all_collapsed(all_collapsed);
        self.show_cursor();
    }

    fn show_cursor(&self) {
        let ui = self.ui();
        ui.set_list_cursor(self.cursor.index() as i32);
        let row = self.cursor.row(&self.rows);
        ui.set_list_cursor_is_peer(row.is_some_and(|row| row.kind == RowKind::Peer));
        ui.set_list_cursor_label(match row {
            Some(row) if row.kind == RowKind::Network => {
                let parts = [&row.network, &row.count_label, &row.note];
                let parts: Vec<_> = parts.into_iter().filter(|part| !part.is_empty()).collect();
                parts
                    .iter()
                    .map(|part| part.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
                    .into()
            }
            Some(row) if row.kind == RowKind::Outside => {
                format!("{}, {}", row.name, row.note).into()
            }
            Some(row) if row.kind == RowKind::Peer => {
                format!("{}, {}, {}", row.name, row.vip, row.label).into()
            }
            Some(row) => row.name.clone().into(),
            None => SharedString::new(),
        });
    }

    fn move_cursor(&mut self, delta: i64) {
        self.cursor.move_by(&self.rows, delta);
        self.show_cursor();
        self.scroll_to_cursor();
    }

    fn scroll_to_cursor(&self) {
        let ui = self.ui();
        ui.set_list_scroll_request(ui.get_list_scroll_request().wrapping_add(1));
    }

    /// 1 and -1 are the right and the left arrow, 0 is Enter.
    fn open_row(&mut self, direction: i32) {
        let Some(row) = self.cursor.row(&self.rows).cloned() else {
            return;
        };
        match (row.kind, direction) {
            (RowKind::Network, 1) if row.expanded => self.move_cursor(1),
            (RowKind::Network, -1) if !row.expanded => {}
            (RowKind::Network, _) => self.expand(&row.network, !row.expanded),
            (_, -1) => {
                let heading = self
                    .rows
                    .iter()
                    .position(|r| r.kind == RowKind::Network && r.network == row.network);
                if let Some(index) = heading {
                    self.cursor.point(&self.rows, index);
                    self.show_cursor();
                    self.scroll_to_cursor();
                }
            }
            (RowKind::Peer, 0) => self.select(row.rid),
            (RowKind::ShowOffline, 0) => self.show_offline(true),
            _ => {}
        }
    }

    /// Which networks are open in the list as it is now.
    fn folds(&self) -> &HashMap<String, bool> {
        if rows::is_filtered(&self.search, self.connected_only) {
            &self.expanded_in_results
        } else {
            &self.expanded_networks
        }
    }

    fn folds_mut(&mut self) -> &mut HashMap<String, bool> {
        if rows::is_filtered(&self.search, self.connected_only) {
            &mut self.expanded_in_results
        } else {
            &mut self.expanded_networks
        }
    }

    fn expand(&mut self, network: &str, expanded: bool) {
        if self.folds().len() >= MAX_FOLDS {
            self.folds_mut().clear();
        }
        self.folds_mut().insert(network.to_string(), expanded);
        self.render();
    }

    /// Another search or filter shows other results, with every network open again.
    fn filter(&mut self, search: String, connected_only: bool) {
        if search != self.search || connected_only != self.connected_only {
            self.expanded_in_results.clear();
        }
        self.search = search;
        self.connected_only = connected_only;
        self.render();
    }

    /// A second click on the selected member closes its details.
    fn select(&mut self, rid: Option<u64>) {
        self.selected = rid.filter(|_| rid != self.selected);
        self.render();
    }

    fn show_offline(&mut self, show: bool) {
        self.prefs.show_offline = show;
        self.save_preferences();
        self.apply_preferences_to_ui();
        self.render();
    }

    fn render_detail(&self, view: &View) {
        let peer = self.selected.and_then(|rid| view.peer(rid));
        let detail = peer.map(|p| self.peer_details(view, p));
        self.ui().set_detail(detail.unwrap_or_default());
    }

    fn peer_details(&self, view: &View, p: &PeerView) -> PeerDetails {
        let language = self.language();
        let known = view.networks_live || p.state.authenticated();
        let actions = rows::peer_actions(view, p);
        let connected_for = p
            .authenticated_since
            .and_then(|since| SystemTime::now().duration_since(since).ok())
            .map(|d| labels::connected_for(language, d))
            .unwrap_or_default();
        let (latency, measured) = self.latency_text(p);
        let flow = |rate: Option<f64>, total: Option<u64>| match (rate, total) {
            (Some(rate), Some(total)) => {
                format!("{} · {}", labels::rate(rate), labels::bytes(total))
            }
            (None, Some(total)) => labels::bytes(total),
            _ => "—".to_string(),
        };
        let error = match p.error.as_deref().filter(|_| known) {
            Some(error) => {
                let explained = explain(language, error);
                let text = labels::capitalized(&explained.text);
                if self.prefs.advanced_diagnostics && explained.reason.is_some() {
                    format!("{text}\n{}", service_text(language, error))
                } else {
                    text
                }
            }
            None => String::new(),
        };
        let note = if known {
            labels::connection_note(language, p).unwrap_or_default()
        } else {
            rows::peer_hint(language, view, p)
        };
        let networks: Vec<SharedString> = p.networks.iter().map(|r| r.clone().into()).collect();
        update_model(&self.models.peer_networks, networks);
        PeerDetails {
            shown: true,
            rid: p.rid.to_string().into(),
            name: p.name.clone().into(),
            vip: p.vip.clone().unwrap_or_else(|| "—".into()).into(),
            state: p.state.index(),
            label: rows::peer_label(language, view, p).into(),
            connected_for: connected_for.into(),
            error: error.into(),
            note: note.into(),
            latency: latency.into(),
            latency_measured_at: measured.into(),
            rx: flow(p.rx_rate, p.rx_total).into(),
            tx: flow(p.tx_rate, p.tx_total).into(),
            networks: ModelRc::from(self.models.peer_networks.clone()),
            rid_hex: format!("{:#x} ({})", p.rid, p.rid).into(),
            presence: p.raw_presence.clone().into(),
            channel: p.raw_channel.clone().into(),
            route: Some(p.raw_route.clone())
                .filter(|route| !route.is_empty())
                .unwrap_or_else(|| "—".into())
                .into(),
            can_connect: actions.connect,
            can_disconnect: actions.disconnect,
            can_measure: actions.measure,
            measuring: self.measuring.contains_key(&p.rid),
            mode: p.policy.mode as i32,
            can_choose_transport: actions.choose_transport,
            transport_note: labels::transport_note(language, p).into(),
            command: command_index(self.pending.get(p.rid)),
        }
    }

    /// The latency of a peer and where the number comes from.
    fn latency_text(&self, p: &PeerView) -> (String, String) {
        let language = self.language();
        let Some(rtt) = p.latency_now(Instant::now()) else {
            let failure = p
                .latency
                .as_ref()
                .and_then(|measurement| measurement.failure.as_ref())
                .map(|e| {
                    let reason = ping_failure_text(language, e);
                    let what = pick(language, "Last attempt failed", "Última tentativa falhou");
                    format!("{what}: {reason}")
                });
            return ("—".to_string(), failure.unwrap_or_default());
        };
        let ping = p.latency.as_ref().filter(|m| m.rtt == Some(rtt));
        let source = match ping {
            Some(m) => {
                let (time, _, _) = local_time(m.timestamp);
                match language {
                    Language::PtBr => format!("medida às {time}"),
                    Language::En => format!("measured at {time}"),
                }
            }
            None => pick(
                language,
                "measured on the connection itself",
                "medida na própria conexão",
            )
            .to_string(),
        };
        (labels::ms(rtt), source)
    }

    fn render_activity(&self, page: i32) {
        if page == page::NETWORKS {
            // The details of a member take the place of the last events.
            if !self.ui().get_detail().shown {
                let recent = self
                    .presenter
                    .events()
                    .rev()
                    .take(5)
                    .map(|e| self.activity_item(e, String::new()))
                    .collect();
                update_model(&self.models.recent, recent);
            }
            return;
        }
        let language = self.language();
        let mut activity = Vec::new();
        let mut previous_day = None;
        for e in self.presenter.events_since(self.activity_since).rev() {
            let category = e.kind.category();
            let matches_filter = match self.activity_filter {
                1 => category == Category::Connections,
                2 => category == Category::Networks,
                3 => category == Category::Errors,
                _ => true,
            } && self.peer_filter.is_none_or(|rid| e.rid == Some(rid));
            if !matches_filter {
                continue;
            }
            let day = local_time(e.timestamp).2;
            let separator = if previous_day == Some(day) {
                String::new()
            } else {
                day_text(language, e.timestamp)
            };
            previous_day = Some(day);
            activity.push(self.activity_item(e, separator));
        }
        update_model(&self.models.activity, activity);
        let ui = self.ui();
        ui.set_activity_filter(self.activity_filter);
        ui.set_peer_filter_name(
            self.peer_filter
                .map(|rid| self.peer_name(rid))
                .unwrap_or_default()
                .into(),
        );
    }

    fn render_graph(&mut self, view: &View) {
        let language = self.language();
        let main_window = self.main_window.clone_strong();
        let ui = main_window.global::<Ui>();
        let instant = Instant::now();
        let g = graph::layout(view, self.prefs.show_offline);
        let nodes: Vec<GraphNodeItem> = g
            .nodes
            .iter()
            .filter_map(|n| Some((n, view.peer(n.rid)?)))
            .map(|(n, peer)| GraphNodeItem {
                rid: n.rid.to_string().into(),
                name: n.name.clone().into(),
                x: n.x as f32,
                y: n.y as f32,
                state: n.state.index(),
                extra: if n.other_networks > 0 {
                    format!("+{}", n.other_networks)
                } else {
                    String::new()
                }
                .into(),
                dimmed: n.dimmed,
                selected: self.selected == Some(n.rid),
                label: rows::peer_label(language, view, peer).into(),
                latency: peer
                    .latency_now(instant)
                    .map(labels::ms)
                    .unwrap_or_default()
                    .into(),
                name_zoom: n.name_zoom as f32,
            })
            .collect();
        ui.set_graph_empty_state(match view.status {
            VpnStatus::NoDaemon => 3,
            VpnStatus::Off | VpnStatus::Loading => 2,
            _ if nodes.is_empty() && !view.networks_known => 2,
            _ if nodes.is_empty() => 1,
            _ => 0,
        });
        ui.set_graph_extent(g.extent as f32);
        ui.set_graph_direct_edges(g.direct_edges.into());
        ui.set_graph_relay_edges(g.relay_edges.into());
        update_model(&self.models.nodes, nodes);
        let labels = g.networks.iter().map(|r| GraphLabel {
            name: r.name.clone().into(),
            x: r.x as f32,
            y: r.y as f32,
            across: r.away.0 as f32,
            down: r.away.1 as f32,
        });
        update_model(&self.models.labels, labels.collect());
        // The view is fitted again only when members come or go, so that it keeps still.
        let key: Vec<u64> = g.nodes.iter().map(|n| n.rid).collect();
        if key != self.graph_key {
            self.graph_key = key;
            self.graph_version += 1;
            ui.set_graph_version(self.graph_version);
        }
    }

    fn activity_item(&self, e: &ActivityEvent, separator: String) -> ActivityItem {
        let (time_text, date, _) = local_time(e.timestamp);
        let (glyph, tone) = match e.kind {
            EventKind::VpnTurnedOn => (0, 0),
            EventKind::VpnTurnedOff => (0, 4),
            EventKind::ServerConnected | EventKind::DaemonBack => (1, 0),
            EventKind::ServerLost
            | EventKind::ServerUnreachable
            | EventKind::VpnInterrupted
            | EventKind::DaemonLost
            | EventKind::ConnectionFailed
            | EventKind::OperationFailed => (2, 2),
            EventKind::JoinedNetwork => (3, 3),
            EventKind::LeftNetwork | EventKind::DeletedNetwork => (3, 4),
            EventKind::CreatedNetwork => (4, 3),
            EventKind::PeerOnline => (5, 3),
            EventKind::PeerOffline => (5, 4),
            EventKind::ChannelEstablished => (6, 0),
            EventKind::ChannelLost => (7, 1),
            EventKind::PeerDisconnected => (7, 4),
            EventKind::TransportChanged => (6, 3),
        };
        ActivityItem {
            time_text: time_text.clone().into(),
            full_date: format!("{date} {time_text}").into(),
            content: labels::event_text(self.language(), e).into(),
            glyph,
            tone,
            separator: separator.into(),
            rid: e.rid.map(|r| r.to_string()).unwrap_or_default().into(),
        }
    }

    /// The VPN turns off and on again, and the user did not say yet that it must stay off.
    fn can_stop_cycle(&self) -> bool {
        self.toggling == Some(true) && self.power_cycle.is_some()
    }

    fn toggle_power(&mut self) {
        if self.can_stop_cycle() {
            if self.power_cycle.as_ref().is_some_and(|cycle| cycle.stop()) {
                self.toggling = Some(false);
                self.render();
                return;
            }
            // It just ended, and its answer is on the way. The VPN is on.
            self.power_cycle = None;
            self.toggling = Some(false);
            self.waiting = None;
            self.send(
                WorkerRequest::Power(false),
                IpcCommand::SwitchPower { enable: false },
            );
            self.render();
            return;
        }
        let Some(session) = self.session() else {
            return;
        };
        if self.toggling.is_some() || !session.can_toggle() {
            return;
        }
        let power_on = !session.wanted;
        self.toggling = Some(power_on);
        self.waiting = None;
        self.send(
            WorkerRequest::Power(power_on),
            IpcCommand::SwitchPower { enable: power_on },
        );
        self.render();
    }

    /// The button of the notice. The state decides what it does.
    fn act_on_notice(&mut self) {
        let language = self.language();
        let Some(session) = self.session() else {
            return;
        };
        match session.notice(language).map(|notice| notice.action) {
            Some(Action::TurnOn) if !session.wanted && !self.can_stop_cycle() => {
                self.toggle_power()
            }
            Some(Action::TurnOff) if session.wanted => self.toggle_power(),
            None if self.firewall_undecided() || self.ufw_rule_missing() => {
                self.go_to_page(page::SETTINGS)
            }
            Some(Action::PowerCycle) => self.open_dialog(DialogState {
                kind: dialog_kind::POWER_CYCLE,
                heading: self
                    .text("Sign in again on this computer?", "Entrar de novo neste computador?")
                    .into(),
                body: self
                    .text(
                        "The VPN turns off and on. Every connection closes for a moment, and another device with this identity is signed out.",
                        "A VPN desliga e liga. Todas as conexões fecham por um momento, e outro dispositivo com esta identidade é desconectado.",
                    )
                    .into(),
                confirm_label: self.text("Sign in again", "Entrar de novo").into(),
                ..Default::default()
            }),
            _ => {}
        }
    }

    fn power_cycle(&mut self) {
        let language = self.language();
        // The question can be older than the state: a session that came back must not be cut.
        let needed = self
            .session()
            .and_then(|session| session.notice(language))
            .is_some_and(|notice| notice.action == Action::PowerCycle);
        if self.toggling.is_some() || !needed {
            let text = self.text(
                "Nothing was done: the state of the VPN has changed.",
                "Nada foi feito: o estado da VPN mudou.",
            );
            self.show_toast(text.to_string(), 3);
            return;
        }
        self.toggling = Some(true);
        self.waiting = None;
        let cycle = Arc::new(PowerCycle::default());
        self.power_cycle = Some(cycle.clone());
        (self.outside.run)(self.endpoint(), Job::PowerCycle(cycle));
        self.render();
    }

    fn power_cycle_ended(&mut self, failed: bool) {
        self.power_cycle = None;
        if !std::mem::take(&mut self.quit_after_cycle) {
            return;
        }
        if failed {
            // The VPN is off, and nobody would know why.
            self.show_window();
        } else {
            (self.outside.quit)();
        }
    }

    fn copy(&mut self, content: &str) {
        if content.is_empty() || content == "—" {
            return;
        }
        self.main_window.invoke_copy_to_clipboard(content.into());
        self.show_copied(content);
    }

    fn show_copied(&mut self, content: &str) {
        let what = self.text("Copied", "Copiado");
        // A message of a chat can be long.
        self.show_toast(format!("{what}: {}", display_name(content)), 3);
    }

    /// Wayland gives the clipboard only to the window with the keyboard, and a click in the tray
    /// takes the keyboard away. The desktop can do it for us there.
    fn copy_from_tray(&mut self, content: String) {
        if std::env::var_os("WAYLAND_DISPLAY").is_none_or(|name| name.is_empty()) {
            self.copy(&content);
            return;
        }
        let channel = self.channel.clone();
        self.runtime.spawn(async move {
            let done = desktop::set_clipboard(&content).await;
            channel.send(WorkerMessage::Copied { content, done });
        });
    }

    fn copied_from_tray(&mut self, content: &str, done: bool) {
        if done {
            self.show_copied(content);
            return;
        }
        self.show_window();
        let text = self.text(
            "This desktop doesn't let the tray copy. Use the copy button beside the address.",
            "Esta área de trabalho não deixa a bandeja copiar. Use o botão de copiar ao lado do endereço.",
        );
        self.show_toast(text.to_string(), 2);
    }

    fn listed(&self, name: &str) -> bool {
        self.view
            .as_ref()
            .is_some_and(|view| view.networks.iter().any(|n| n.name == name))
    }

    /// Checks what can be known here, then sends the request once.
    fn enter_network(&mut self, command: NetworkCommand, name: &str, access: Access) {
        let kind = match (command, &access) {
            (NetworkCommand::Create, _) => dialog_kind::CREATE,
            (_, Access::Public) => dialog_kind::SEARCH,
            _ => dialog_kind::JOIN,
        };
        let name = name.trim().to_string();
        // The service gets the name as it was typed. The window compares and shows it as in the
        // list, without characters that nobody can see.
        let shown = display_name(&name);
        let password = match &access {
            Access::Password(password) => Some(password.as_str()),
            Access::Ask | Access::Public => None,
        };
        if self.dialog.pending || self.dialog.kind != kind || password == Some("") {
            return;
        }
        let language = self.language();
        let new_password = password.filter(|_| command == NetworkCommand::Create);
        let checked = if shown.trim().is_empty() { "" } else { &name };
        let problem = if let Some(problem) =
            outcome::invalid_network_request(language, checked, new_password)
        {
            Some(problem)
        } else if self.listed(&shown) {
            Some(match language {
                Language::PtBr => format!("Você já está em {shown}."),
                Language::En => format!("You're already in {shown}."),
            })
        } else if self.busy_networks.contains_key(&shown) {
            Some(self.busy_network_text().to_string())
        } else {
            None
        };
        if let Some(problem) = problem {
            self.dialog_error(problem);
            return;
        }
        let ipc = match access {
            Access::Password(password) if command == NetworkCommand::Create => {
                IpcCommand::CreateNetwork {
                    network_name: name,
                    password,
                }
            }
            Access::Password(password) => IpcCommand::JoinNetwork {
                network_name: name,
                password,
            },
            Access::Ask | Access::Public => IpcCommand::JoinWithoutPassword {
                network_name: name,
                public: matches!(access, Access::Public),
            },
        };
        self.send_network(command, shown, None, ipc);
    }

    fn busy_network_text(&self) -> &'static str {
        self.text(
            "A request for this network is still running.",
            "Um pedido para esta rede ainda está em andamento.",
        )
    }

    fn send_network(
        &mut self,
        command: NetworkCommand,
        name: String,
        nid: Option<String>,
        ipc: IpcCommand,
    ) {
        self.undecided = None;
        // A request without an answer must not give its name to what this one does.
        self.presenter.creating.remove(&name);
        self.presenter.deleting.remove(&name);
        match command {
            NetworkCommand::Create => self.presenter.creating.insert(name.clone()),
            NetworkCommand::Delete => self.presenter.deleting.insert(name.clone()),
            NetworkCommand::Join | NetworkCommand::Ask | NetworkCommand::Leave => false,
        };
        self.busy_networks.insert(name.clone(), command);
        self.set_dialog(DialogState {
            pending: true,
            error: SharedString::new(),
            name: name.clone().into(),
            ..self.dialog.clone()
        });
        let request = WorkerRequest::Network {
            command,
            name,
            nid,
            dialog: self.dialog_number,
        };
        self.send(request, ipc);
    }

    /// `delete_confirmed` is the tick of the user under the question about a deletion.
    fn leave_network(&mut self, delete_confirmed: bool) {
        if self.dialog.pending || self.dialog.kind != dialog_kind::LEAVE {
            return;
        }
        if self.dialog.delete_mode && !delete_confirmed {
            return;
        }
        let name = self.dialog.name.to_string();
        if self.busy_networks.contains_key(&name) {
            self.dialog_error(self.busy_network_text().to_string());
            return;
        }
        let target = Some(self.dialog.target.to_string()).filter(|nid| !nid.is_empty());
        // The name of a network can go to another one while the question is open. Its id cannot.
        let network = self.last_snapshot.as_ref().and_then(|s| {
            let asked = |network: &&Network| match &target {
                Some(nid) => network.nid.as_ref() == Some(nid),
                None => network.nid.is_none() && network.name == name,
            };
            s.networks.iter().find(asked).cloned()
        });
        let request = if self.dialog.delete_mode {
            target.map(|nid| {
                (
                    NetworkCommand::Delete,
                    Some(nid.clone()),
                    IpcCommand::DeleteNetworkByNid { nid },
                )
            })
        } else {
            network.and_then(|network| match (network.nid, network.id) {
                (Some(nid), _) => Some((
                    NetworkCommand::Leave,
                    Some(nid.clone()),
                    IpcCommand::LeaveNetworkByNid { nid },
                )),
                (None, Some(network_id)) => Some((
                    NetworkCommand::Leave,
                    None,
                    IpcCommand::LeaveNetwork { network_id },
                )),
                _ => None,
            })
        };
        let Some((command, nid, ipc)) = request else {
            let error = self.text(
                "This network is not available right now. Turn the VPN on and try again.",
                "Esta rede não está disponível agora. Ligue a VPN e tente de novo.",
            );
            self.dialog_error(error.to_string());
            return;
        };
        self.send_network(command, name, nid, ipc);
    }

    fn go_to_page(&mut self, page: i32) {
        self.ui().set_search_on_arrival(false);
        self.ui().set_page(page);
        if page != page::NETWORKS && self.prefs.mode == WindowMode::Compact {
            self.switch_mode();
        } else {
            self.render();
        }
        self.read_chat();
        self.render_chat();
    }

    fn quit(&mut self) {
        self.save_window_size();
        if self.power_cycle.is_some() {
            // The VPN is off for a moment. Without this program it would stay off.
            self.quit_after_cycle = true;
            self.put_window_away();
            return;
        }
        (self.outside.quit)();
    }
}

/// The command of a member that waits for its answer, for the texts of the buttons.
fn command_index(command: Option<PeerCommand>) -> i32 {
    match command {
        None => 0,
        Some(PeerCommand::Connect) => 1,
        Some(PeerCommand::Disconnect) => 2,
        Some(PeerCommand::Transport) => 3,
    }
}

fn to_list_row(row: &rows::Row) -> ListRow {
    ListRow {
        kind: row.kind as i32,
        network: row.network.clone().into(),
        expanded: row.expanded,
        rid: row.rid.map(|r| r.to_string()).unwrap_or_default().into(),
        name: row.name.clone().into(),
        vip: row.vip.clone().into(),
        state: row.state,
        label: row.label.clone().into(),
        short_label: row.short_label.clone().into(),
        latency: row.latency.clone().into(),
        count_label: row.count_label.clone().into(),
        short_count: row.short_count.clone().into(),
        selected: row.selected,
        dimmed: row.dimmed,
        hint: row.hint.clone().into(),
        can_connect: row.actions.connect,
        can_disconnect: row.actions.disconnect,
        can_measure: row.actions.measure,
        mode: row.mode,
        can_choose_transport: row.actions.choose_transport,
        command: command_index(row.pending),
        nid: row.nid.clone().into(),
        note: row.note.clone().into(),
        can_administer: row.rights.administer,
        waiting: row.rights.waiting,
        administrator: row.rights.administrator,
        muted: row.rights.muted,
        blocked: row.rights.blocked,
        off: row.rights.off,
    }
}

fn with_rid(rid: &str, f: impl FnOnce(&mut Controller, u64)) {
    if let Ok(rid) = rid.parse::<u64>() {
        with_controller(|c| f(c, rid));
    }
}

fn register_callbacks(main_window: &MainWindow) {
    let ui = main_window.global::<Ui>();
    ui.on_toggle_power(|| with_controller(Controller::toggle_power));
    ui.on_notice_act(|| with_controller(Controller::act_on_notice));
    ui.on_switch_mode(|| with_controller(Controller::switch_mode));
    ui.on_go_to_page(|p| with_controller(|c| c.go_to_page(p)));
    ui.on_copy_text(|content| with_controller(|c| c.copy(&content)));
    ui.on_select_peer(|rid| with_controller(|c| c.select(rid.parse::<u64>().ok())));
    ui.on_show_peer(|rid| {
        with_rid(&rid, |c, rid| {
            c.selected = Some(rid);
            c.render();
        })
    });
    ui.on_scheme_switched(|| with_controller(Controller::follow_scheme));
    ui.on_connect(|rid| with_rid(&rid, |c, rid| c.peer_command(rid, PeerCommand::Connect)));
    ui.on_disconnect(|rid| with_rid(&rid, |c, rid| c.peer_command(rid, PeerCommand::Disconnect)));
    ui.on_choose_transport(|rid, mode| {
        let mode = usize::try_from(mode)
            .ok()
            .and_then(|i| TransportMode::ALL.get(i));
        if let Some(mode) = mode {
            with_rid(&rid, |c, rid| c.choose_transport(rid, *mode));
        }
    });
    ui.on_open_chat(|id| with_rid(&id, Controller::open_chat));
    ui.on_open_private_chat(|rid| with_rid(&rid, Controller::open_private_chat));
    ui.on_open_network_chat(|name| with_controller(|c| c.open_network_chat(&name)));
    ui.on_chat_reply(|id| with_rid(&id, Controller::reply_to));
    ui.on_chat_edit(|id| with_rid(&id, Controller::edit_message));
    ui.on_chat_delete(|id| with_rid(&id, Controller::ask_to_delete));
    ui.on_chat_report(|id, reason| with_rid(&id, |c, id| c.ask_to_report(id, reason)));
    ui.on_chat_cancel(|| with_controller(Controller::cancel_compose));
    ui.on_manage_member(|nid, rid, command| {
        with_rid(&rid, |c, rid| c.manage_member(&nid, rid, command))
    });
    ui.on_switch_network(|nid, on| with_controller(|c| c.switch_network(&nid, on)));
    ui.on_open_network_settings(|nid| with_controller(|c| c.open_network_settings(&nid)));
    ui.on_confirm_network_settings(|asks, closed, password| {
        with_controller(|c| c.save_network_settings(asks, closed, password.into()))
    });
    ui.on_confirm_question(|text| with_controller(|c| c.confirm_question(&text)));
    ui.on_open_search(|| with_controller(Controller::open_search));
    ui.on_search_networks(|text| with_controller(|c| c.search_networks(&text)));
    ui.on_join_public(|index| with_controller(|c| c.join_public(index)));
    ui.on_copy_ipv6(|vip| with_controller(|c| c.copy_ipv6(&vip)));
    ui.on_open_shared_folders(|vip| with_controller(|c| c.open_shared_folders(&vip)));
    ui.on_firewall_mode_chosen(|mode| with_controller(|c| c.choose_firewall(mode)));
    ui.on_firewall_ports_chosen(|text| with_controller(|c| c.choose_ports(&text)));
    ui.on_chat_older(|| with_controller(Controller::read_older));
    ui.on_chat_retry(|| with_controller(Controller::retry_chat));
    ui.on_chat_send(|text| with_controller(|c| c.send_chat(&text)));
    ui.on_confirm_transport(|| {
        with_controller(|c| {
            if c.dialog.kind != dialog_kind::TRANSPORT {
                return;
            }
            let rid = c.dialog.target.parse::<u64>();
            let mode = c.dialog.name.parse::<usize>().ok();
            let mode = mode.and_then(|i| TransportMode::ALL.get(i));
            c.close_dialog();
            if let (Ok(rid), Some(mode)) = (rid, mode) {
                c.send_transport(rid, *mode);
            }
        })
    });
    ui.on_confirm_power_cycle(|| {
        with_controller(|c| {
            if c.dialog.kind == dialog_kind::POWER_CYCLE {
                c.close_dialog();
                c.power_cycle();
            }
        })
    });
    ui.on_measure(|rid| {
        with_rid(&rid, |c, rid| {
            c.measure(rid);
            c.render();
        })
    });
    ui.on_toggle_network(|name| {
        with_controller(|c| {
            let expanded = rows::is_expanded(c.folds(), &name);
            c.expand(&name, !expanded);
        })
    });
    ui.on_expand_all(|expanded| {
        with_controller(|c| {
            if let Some(view) = c.view.clone() {
                for network in &view.networks {
                    c.folds_mut().insert(network.name.clone(), expanded);
                }
            }
            c.render();
        })
    });
    ui.on_search_edited(|content| {
        with_controller(|c| c.filter(content.to_string(), c.connected_only))
    });
    ui.on_list_focused(|| {
        with_controller(|c| {
            c.cursor.enter(&c.rows);
            c.show_cursor();
            c.scroll_to_cursor();
        })
    });
    ui.on_list_point(|index| {
        with_controller(|c| {
            c.cursor
                .point(&c.rows, usize::try_from(index).unwrap_or_default());
            c.show_cursor();
        })
    });
    ui.on_list_move(|delta| with_controller(|c| c.move_cursor(i64::from(delta))));
    ui.on_list_open(|direction| with_controller(|c| c.open_row(direction)));
    ui.on_list_copy(|| {
        with_controller(|c| {
            let content = match c.cursor.row(&c.rows) {
                Some(row) if row.kind == RowKind::Peer => row.vip.clone(),
                Some(row) if row.kind == RowKind::Network => row.network.clone(),
                _ => return,
            };
            c.copy(&content);
        })
    });
    ui.on_connected_filter_changed(|v| with_controller(|c| c.filter(c.search.clone(), v)));
    ui.on_show_offline_changed(|v| with_controller(|c| c.show_offline(v)));
    ui.on_open_create(|| {
        with_controller(|c| {
            let heading = c.text("Create network", "Criar rede");
            let body = c.text(
                "The official server registers the network. Share its name and password with the people you want to invite.",
                "O servidor oficial registra a rede. Compartilhe o nome e a senha com quem você quer convidar.",
            );
            c.open_dialog(DialogState {
                kind: dialog_kind::CREATE,
                heading: heading.into(),
                body: body.into(),
                ..Default::default()
            });
        })
    });
    ui.on_open_join(|| {
        with_controller(|c| {
            let heading = c.text("Join network", "Entrar em rede");
            c.open_dialog(DialogState {
                kind: dialog_kind::JOIN,
                heading: heading.into(),
                ..Default::default()
            });
        })
    });
    ui.on_open_leave(|name| {
        with_controller(|c| {
            let network = c
                .view
                .as_ref()
                .and_then(|v| v.networks.iter().find(|r| r.name == name.as_str()));
            let members = network.map_or(0, |r| r.peers.len());
            let standing = network.map(|r| r.standing.clone()).unwrap_or_default();
            let language = c.language();
            let heading = match language {
                Language::PtBr => format!("Sair de {name}?"),
                Language::En => format!("Leave {name}?"),
            };
            let target = c
                .last_snapshot
                .as_ref()
                .and_then(|s| s.networks.iter().find(|r| r.name == name.as_str()))
                .and_then(|network| network.nid.clone());
            c.open_dialog(DialogState {
                kind: dialog_kind::LEAVE,
                heading: heading.into(),
                body: labels::leave_warning(language, members, &standing).into(),
                name: name.clone(),
                target: target.unwrap_or_default().into(),
                ..Default::default()
            });
        })
    });
    ui.on_confirm_create(|name, password, confirmation| {
        with_controller(|c| {
            if password == confirmation {
                c.enter_network(
                    NetworkCommand::Create,
                    &name,
                    Access::Password(password.into()),
                );
            }
        })
    });
    ui.on_confirm_join(|name, password, asks| {
        with_controller(|c| {
            if asks {
                c.enter_network(NetworkCommand::Ask, &name, Access::Ask);
            } else {
                let access = Access::Password(password.into());
                c.enter_network(NetworkCommand::Join, &name, access);
            }
        })
    });
    ui.on_open_rename(|| {
        with_controller(|c| {
            let heading = c.text(
                "Change the name of this device",
                "Trocar o nome deste dispositivo",
            );
            let name = c.ui().get_identity().name;
            c.open_dialog(DialogState {
                kind: dialog_kind::RENAME,
                heading: heading.into(),
                name,
                ..Default::default()
            });
        })
    });
    ui.on_confirm_rename(|name| with_controller(|c| c.rename_device(&name)));
    ui.on_confirm_leave(|sure| with_controller(|c| c.leave_network(sure)));
    ui.on_close_dialog(|| with_controller(Controller::close_dialog));
    register_settings(&ui);
    ui.on_activity_filter_selected(|i| {
        with_controller(|c| {
            c.activity_filter = i;
            c.render();
        })
    });
    ui.on_activity_peer_selected(|rid| {
        with_controller(|c| {
            c.peer_filter = rid.parse::<u64>().ok();
            c.render();
        })
    });
    ui.on_activity_clear(|| {
        with_controller(|c| {
            c.activity_since = c.presenter.generation;
            c.render();
        })
    });
    ui.on_retry(|| with_controller(|c| c.wake.notify_one()));
    ui.on_quit_app(|| with_controller(Controller::quit));
    ui.on_show_in_networks(|rid| {
        with_rid(&rid, |c, rid| {
            c.selected = Some(rid);
            c.ui().set_page(page::NETWORKS);
            if c.prefs.mode == WindowMode::Compact {
                c.switch_mode();
            } else {
                c.render();
            }
        })
    });
    ui.on_show_compact_search(|v| {
        with_controller(|c| {
            c.ui().set_compact_search(v);
            if !v {
                c.ui().set_search(SharedString::new());
                c.filter(String::new(), c.connected_only);
            }
        })
    });
    ui.on_open_shortcuts(|| {
        with_controller(|c| {
            let heading = c.text("Keyboard shortcuts", "Atalhos de teclado");
            c.open_dialog(DialogState {
                kind: dialog_kind::SHORTCUTS,
                heading: heading.into(),
                ..Default::default()
            });
        })
    });
    ui.on_open_about(|| {
        with_controller(|c| {
            let version = env!("CARGO_PKG_VERSION");
            let body = match c.language() {
                Language::PtBr => format!("Versão {version}\nCliente Linux independente. Não é feito, endossado nem suportado pela Famatech.\nLicença: GPL-3.0-only"),
                Language::En => format!("Version {version}\nAn independent Linux client. Not made, endorsed or supported by Famatech.\nLicense: GPL-3.0-only"),
            };
            c.open_dialog(DialogState {
                kind: dialog_kind::ABOUT,
                heading: brand::NAME.into(),
                body: body.into(),
                ..Default::default()
            });
        })
    });
}

fn register_settings(ui: &Ui) {
    ui.on_theme_changed(|i| {
        with_controller(|c| {
            let name = usize::try_from(i).ok().and_then(|i| themes::PRESETS.get(i));
            if let Some(name) = name {
                c.prefs.theme = (*name).to_string();
                c.save_preferences();
                c.apply_theme();
            }
        })
    });
    ui.on_scheme_changed(|i| {
        with_controller(|c| {
            c.prefs.scheme = match i {
                1 => Scheme::Dark,
                2 => Scheme::Light,
                _ => Scheme::System,
            };
            c.save_preferences();
            c.apply_theme();
        })
    });
    ui.on_language_changed(|i| {
        with_controller(|c| {
            c.prefs.language = if i == 1 { Language::En } else { Language::PtBr };
            c.save_preferences();
            c.ui().set_socket_error(SharedString::new());
            c.apply_language();
            c.apply_theme();
        })
    });
    ui.on_startup_mode_changed(|i| {
        with_controller(|c| {
            c.prefs.startup_mode = match i {
                1 => StartupMode::Full,
                2 => StartupMode::Compact,
                _ => StartupMode::Last,
            };
            c.save_preferences();
            c.apply_preferences_to_ui();
        })
    });
    ui.on_preference_toggled(|key, v| {
        with_controller(|c| {
            let tray_usable = c.tray_availability.usable();
            match key.as_str() {
                "remember-size" => c.prefs.remember_size = v,
                "minimize-to-tray" if tray_usable => c.prefs.minimize_to_tray = v,
                "close-to-tray" if tray_usable => c.prefs.close_to_tray = v,
                "notifications" => c.prefs.notifications = v,
                "diagnostics" => c.prefs.advanced_diagnostics = v,
                "show-offline" => c.prefs.show_offline = v,
                "measure-latency" => c.prefs.measure_latency = v,
                "reduce-transparency" => c.prefs.reduce_transparency = v,
                "reduce-motion" => c.prefs.reduce_motion = v,
                _ => return,
            }
            c.save_preferences();
            c.apply_preferences_to_ui();
            c.apply_theme();
        })
    });
    ui.on_interval_changed(|i| {
        with_controller(|c| {
            c.prefs.interval_s = match i {
                1 => 2,
                2 => 5,
                _ => 1,
            };
            c.interval.store(c.prefs.interval_s, Ordering::Relaxed);
            c.save_preferences();
            c.apply_preferences_to_ui();
            c.wake.notify_one();
        })
    });
    ui.on_socket_changed(|path| {
        with_controller(|c| {
            let path = path.trim().to_string();
            match preferences::socket_path_problem(&path) {
                Some(problem) => {
                    let text = socket_problem_text(c.language(), problem);
                    c.ui().set_socket_error(text.into());
                }
                None => c.change_socket(Some(path)),
            }
        })
    });
    ui.on_socket_reset(|| with_controller(|c| c.change_socket(None)));
}

fn socket_problem_text(language: Language, problem: SocketPathProblem) -> &'static str {
    match problem {
        SocketPathProblem::NotAbsolute => pick(
            language,
            "Enter a full path that starts with /.",
            "Digite um caminho completo que comece com /.",
        ),
        SocketPathProblem::TooLong => pick(
            language,
            "The path is too long for a socket (107 bytes at most).",
            "O caminho é longo demais para um socket (no máximo 107 bytes).",
        ),
        SocketPathProblem::Directory => pick(
            language,
            "This path is a folder, not a socket.",
            "Este caminho é uma pasta, não um socket.",
        ),
    }
}

/// Told once at the start, because the window then shows the default settings.
fn settings_problem(language: Language, problem: &LoadProblem) -> PowerMessage {
    let title = pick(
        language,
        "Your settings could not be read",
        "Não foi possível ler seus ajustes",
    );
    let reason = match problem {
        LoadProblem::Kept(_) => String::new(),
        LoadProblem::Untouched { kind, text } => labels::file_problem(language, *kind, text),
        LoadProblem::TooManyCopies => pick(
            language,
            "the folder already has nine copies of settings that were not valid",
            "a pasta já tem nove cópias de ajustes que não eram válidos",
        )
        .to_string(),
    };
    let body = match (problem, language) {
        (LoadProblem::Kept(copy), Language::PtBr) => format!(
            "O arquivo de ajustes não é válido, e a janela usa os valores padrão. Uma cópia do arquivo está em {}.",
            copy.display()
        ),
        (LoadProblem::Kept(copy), Language::En) => format!(
            "The settings file is not valid, and the window uses the default values. A copy of the file is in {}.",
            copy.display()
        ),
        (_, Language::PtBr) => format!(
            "A janela usa os valores padrão e não vai salvar mudanças, para não apagar o arquivo. Motivo: {reason}"
        ),
        (_, Language::En) => format!(
            "The window uses the default values and does not save changes, so that the file is not lost. Reason: {reason}"
        ),
    };
    PowerMessage {
        title,
        body,
        undecided: false,
        until_powered: None,
    }
}

fn register_tray(tray: &Tray) {
    tray.on_toggle_window(|| {
        with_controller(|c| {
            if c.window_visible {
                c.hide_window();
            } else {
                c.show_window();
            }
        })
    });
    tray.on_switch_mode(|| {
        with_controller(|c| {
            c.switch_mode();
            c.show_window();
        })
    });
    tray.on_copy_address(|| {
        with_controller(|c| {
            let address = c
                .session()
                .and_then(|session| session.address().map(ToString::to_string));
            if let Some(address) = address {
                c.copy_from_tray(address);
            }
        })
    });
    tray.on_toggle_power(|| with_controller(Controller::toggle_power));
    tray.on_open_settings(|| {
        with_controller(|c| {
            c.go_to_page(page::SETTINGS);
            c.show_window();
        })
    });
    tray.on_quit(|| with_controller(Controller::quit));
}

async fn poll_service(
    channel: WorkerChannel,
    endpoint: Arc<Mutex<Endpoint>>,
    interval: Arc<AtomicU64>,
    wake: Arc<tokio::sync::Notify>,
) {
    let mut events: VecDeque<String> = VecDeque::new();
    loop {
        let current = endpoint
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        let interval = Duration::from_secs(interval.load(Ordering::Relaxed).clamp(1, 5));
        let config = PollConfig {
            path: current.path,
            use_mock: false,
            interval,
        };
        let asked_at = Instant::now();
        let mut again = false;
        let answer = {
            let poll = poll_once(&config, &mut events);
            tokio::pin!(poll);
            loop {
                tokio::select! {
                    snap = &mut poll => break Some(snap),
                    _ = wake.notified() => {
                        // Nobody waits for the service before.
                        if number_of(&endpoint) != current.number {
                            break None;
                        }
                        again = true;
                    }
                }
            }
        };
        let Some(snap) = answer else { continue };
        channel.send(WorkerMessage::Snap {
            snap: Box::new(snap),
            asked_at,
            endpoint: current.number,
        });
        if again {
            continue;
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = wake.notified() => {}
        }
    }
}

fn number_of(endpoint: &Mutex<Endpoint>) -> u64 {
    endpoint
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .number
}

fn apply_fonts(window: &MainWindow, fonts: fonts::Fonts) {
    let theme = window.global::<Theme>();
    theme.set_sans_font(fonts.interface.into());
    theme.set_mono_font(fonts.monospace.into());
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args_os().nth(1).is_some_and(|a| a == "--version") {
        println!("rustmin-gui {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let listener = match single_instance::acquire_for_session() {
        Ok(single_instance::Instance::Primary(listener)) => Some(listener),
        Ok(single_instance::Instance::AlreadyRunning) => return Ok(()),
        Err(_) => None,
    };

    // The answer takes about as long as the window takes to build, so both run at the same time.
    let (found, fonts) = mpsc::channel();
    let _search = fonts::Search::start(move |fonts| {
        let _ = found.send(fonts);
    });
    let fonts_wanted_until = Instant::now() + FONTS_PATIENCE;

    let mut preferences_path = preferences::default_path();
    let loaded = preferences_path
        .as_deref()
        .map(preferences::load_with_problem)
        .unwrap_or_default();
    if loaded
        .problem
        .as_ref()
        .is_some_and(LoadProblem::forbids_saving)
    {
        preferences_path = None;
    }
    let mut prefs = loaded.prefs.normalized();
    prefs.mode = prefs.startup_window_mode();
    let initial_socket = prefs
        .socket
        .clone()
        .unwrap_or_else(|| resolve(None).path.display().to_string());

    let main_window = MainWindow::new()?;
    let _ = slint::set_xdg_app_id("rustmin-vpn");
    let (tx, rx) = mpsc::channel();
    let channel = WorkerChannel { tx };
    match fonts.recv_timeout(fonts_wanted_until.saturating_duration_since(Instant::now())) {
        Ok(fonts) => apply_fonts(&main_window, fonts),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            // The window opens now and changes its fonts later. This ends with the search.
            let channel = channel.clone();
            std::thread::spawn(move || {
                if let Ok(fonts) = fonts.recv() {
                    channel.send(WorkerMessage::Fonts(fonts));
                }
            });
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => {}
    }
    let tray = Tray::new().ok();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let endpoint = Arc::new(Mutex::new(Endpoint {
        path: initial_socket,
        number: 0,
    }));
    let interval = Arc::new(AtomicU64::new(prefs.interval_s));
    let wake = Arc::new(tokio::sync::Notify::new());

    register_callbacks(&main_window);
    if let Some(tray) = &tray {
        register_tray(tray);
    }

    let controller_parts = Parts {
        main_window: main_window.clone_strong(),
        outside: outside(runtime.handle().clone(), channel.clone(), wake.clone()),
        tray,
        rx,
        channel: channel.clone(),
        runtime: runtime.handle().clone(),
        endpoint: endpoint.clone(),
        interval: interval.clone(),
        wake: wake.clone(),
        prefs,
        preferences_path,
    };
    let mut controller = Controller::new(controller_parts);
    controller.apply_language();
    controller.apply_preferences_to_ui();
    controller.apply_theme();
    controller.apply_window_size();
    controller.refresh();
    if let Some(problem) = &loaded.problem {
        controller.show_message(settings_problem(controller.language(), problem));
    }
    controller.probe_tray(TRAY_START_PROBES);
    CONTROLLER.with(|c| *c.borrow_mut() = Some(controller));

    main_window.window().on_close_requested(|| {
        with_controller(
            |c| match c.tray_availability.close_action(c.prefs.close_to_tray) {
                CloseAction::HideToTray => c.hide_window(),
                CloseAction::Quit => c.quit(),
            },
        );
        slint::CloseRequestResponse::HideWindow
    });

    runtime.spawn(poll_service(channel.clone(), endpoint, interval, wake));
    {
        let channel = channel.clone();
        runtime.spawn(desktop::follow_appearance(move |appearance| {
            channel.send(WorkerMessage::Appearance(appearance));
        }));
    }
    if let Some(listener) = listener {
        std::thread::spawn(move || {
            single_instance::serve(listener, || channel.send(WorkerMessage::Show))
        });
    }

    let round = slint::Timer::default();
    round.start(slint::TimerMode::Repeated, Duration::from_secs(30), || {
        with_controller(|c| {
            c.latency_round();
            c.look_for_tray();
        })
    });
    let first = slint::Timer::default();
    first.start(slint::TimerMode::SingleShot, Duration::from_secs(4), || {
        with_controller(Controller::latency_round)
    });

    main_window.show()?;
    slint::run_event_loop_until_quit()?;
    CONTROLLER.with(|c| *c.borrow_mut() = None);
    runtime.shutdown_timeout(Duration::from_millis(200));
    Ok(())
}
