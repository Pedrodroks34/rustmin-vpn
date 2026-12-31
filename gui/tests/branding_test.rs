use rustmin_gui::apng::{self, Animation};
use rustmin_gui::artwork::{self, Artwork, MAX_CACHED_SEQUENCES, TRAY_SIDE};
use rustmin_gui::backend::types::{
    ControlSessionPhase, DaemonAvailability, DaemonSnapshot, Network, Peer,
};
use rustmin_gui::backend::wire::Channel;
use rustmin_gui::brand::{self, visual_state, VisualState};
use rustmin_gui::desktop::{is_own_item_name, prefers_reduced_motion};
use rustmin_gui::motion::{Director, Picture, Surface, Timeline, Update, PICTURE_INTERVAL};
use rustmin_gui::notifications;
use rustmin_gui::preferences::{self, Language, Preferences};
use rustmin_gui::presenter::{vpn_status_of, VpnStatus};
use rustmin_gui::session::SessionState;
use rustmin_gui::tray::{CloseAction, TrayAvailability};
use std::cell::RefCell;
use std::rc::Rc;
use std::time::{Duration, Instant};

const WINDOW_SIDE: u32 = 28;
const POLL: Duration = Duration::from_secs(1);
const TICK: Duration = Duration::from_millis(1);

struct Stage {
    start: Instant,
    now: Instant,
    director: Director,
    artwork: RefCell<Artwork>,
    window_visible: bool,
    tray_present: bool,
    wake_at: Option<Instant>,
    window: Vec<(Duration, Picture)>,
    tray: Vec<(Duration, Picture)>,
    wakes: usize,
}

impl Stage {
    fn new() -> Self {
        Self::with_artwork(Artwork::default())
    }

    fn with_artwork(artwork: Artwork) -> Self {
        let start = Instant::now();
        let mut stage = Self {
            start,
            now: start,
            director: Director::new(start),
            artwork: RefCell::new(artwork),
            window_visible: true,
            tray_present: true,
            wake_at: None,
            window: Vec::new(),
            tray: Vec::new(),
            wakes: 0,
        };
        stage.refresh();
        stage
    }

    fn refresh(&mut self) -> Update {
        let artwork = &self.artwork;
        let update = self.director.refresh(
            self.window_visible,
            self.tray_present,
            self.now,
            |surface, state| {
                artwork.borrow_mut().timeline(
                    state,
                    match surface {
                        Surface::Window => WINDOW_SIDE,
                        Surface::Tray => TRAY_SIDE,
                    },
                )
            },
        );
        let at = self.now - self.start;
        self.window
            .extend(update.window.map(|picture| (at, picture)));
        self.tray.extend(update.tray.map(|picture| (at, picture)));
        self.wake_at = update.wake_in.map(|wait| self.now + wait.max(TICK));
        update
    }

    fn observe(&mut self, status: VpnStatus) -> Update {
        self.director.observe(visual_state(Some(status)), self.now);
        self.refresh()
    }

    fn advance(&mut self, by: Duration) {
        let end = self.now + by;
        while let Some(wake) = self.wake_at.filter(|wake| *wake <= end) {
            self.now = wake;
            self.wakes += 1;
            self.refresh();
        }
        self.now = end;
    }

    fn forget_history(&mut self) {
        self.window.clear();
        self.tray.clear();
        self.wakes = 0;
    }

    fn shown(&self) -> (Picture, Picture) {
        (
            self.window.last().expect("window picture").1,
            self.tray.last().expect("tray picture").1,
        )
    }

    fn still(&self, state: VisualState, side: u32) -> Picture {
        let timeline = self.artwork.borrow_mut().timeline(state, side).unwrap();
        Picture::Frame {
            state,
            index: timeline.still_index(),
        }
    }

    fn assert_settled(&self, state: VisualState) {
        assert_eq!(
            self.shown(),
            (self.still(state, WINDOW_SIDE), self.still(state, TRAY_SIDE))
        );
        assert_eq!(self.wake_at, None, "{state:?} keeps a timer at rest");
    }
}

fn state_of(picture: Picture) -> VisualState {
    match picture {
        Picture::Frame { state, .. } | Picture::Symbol(state) => state,
    }
}

fn index_of(picture: Picture) -> usize {
    match picture {
        Picture::Frame { index, .. } => index,
        Picture::Symbol(_) => panic!("expected an animation frame"),
    }
}

fn decoded(state: VisualState, side: u32) -> Animation {
    apng::decode(artwork::animation_data(state), side).unwrap()
}

fn ready(powered: bool, phase: ControlSessionPhase, with_network: bool) -> DaemonSnapshot {
    let mut snapshot = DaemonSnapshot::loading();
    snapshot.availability = DaemonAvailability::Ready;
    snapshot.powered = powered;
    snapshot.phase = phase;
    if with_network {
        snapshot.networks = vec![Network {
            id: None,
            nid: Some("nid".into()),
            name: "net".into(),
            owned: false,
            peers: vec![2],
            standing: Default::default(),
        }];
    }
    snapshot
}

#[test]
fn every_observed_session_has_one_visual_state() {
    let expected = [
        (VpnStatus::Loading, VisualState::Neutral),
        (VpnStatus::NoDaemon, VisualState::Failed),
        (VpnStatus::Off, VisualState::Disconnected),
        (VpnStatus::TurningOn, VisualState::Connecting),
        (VpnStatus::SigningIn, VisualState::Connecting),
        (VpnStatus::Online, VisualState::Connected),
        (VpnStatus::Failed, VisualState::Failed),
        (VpnStatus::NoNetwork, VisualState::Disconnected),
    ];
    for (status, state) in expected {
        assert_eq!(visual_state(Some(status)), state, "{status:?}");
    }
    assert_eq!(visual_state(None), VisualState::Neutral);
}

#[test]
fn power_vip_networks_and_peers_never_mean_connected() {
    let mut snapshot = ready(true, ControlSessionPhase::Disconnected, true);
    snapshot.own_rid = Some(1);
    snapshot.own_name = Some("me".into());
    let mut peer = Peer::minimal(2);
    peer.listed = true;
    peer.vip = Some("26.0.0.2".into());
    for channel in [
        Channel::Absent,
        Channel::Negotiating,
        Channel::Authenticated,
        Channel::Reconnecting,
        Channel::Failed,
    ] {
        peer.channel = channel;
        snapshot.peers = vec![peer.clone()];
        for (phase, state) in [
            (ControlSessionPhase::Disconnected, VisualState::Connecting),
            (ControlSessionPhase::Connecting, VisualState::Connecting),
            (ControlSessionPhase::Connected, VisualState::Connected),
            (ControlSessionPhase::Failed, VisualState::Failed),
        ] {
            snapshot.phase = phase;
            assert_eq!(visual_state(Some(vpn_status_of(&snapshot))), state);
        }
    }
    snapshot.powered = false;
    snapshot.phase = ControlSessionPhase::Connected;
    assert_eq!(
        visual_state(Some(vpn_status_of(&snapshot))),
        VisualState::Disconnected
    );
}

#[test]
fn approved_timings_and_final_pauses_survive_decoding() {
    for (state, millis, looping) in [
        (VisualState::Neutral, 1600, false),
        (VisualState::Disconnected, 1000, false),
        (VisualState::Connecting, 1200, true),
        (VisualState::Connected, 1200, false),
        (VisualState::Failed, 1400, false),
    ] {
        for side in [WINDOW_SIDE, TRAY_SIDE, 256] {
            let timeline = Timeline::of(&decoded(state, side)).unwrap();
            let drift = timeline.total().abs_diff(Duration::from_millis(millis));
            assert!(drift < Duration::from_millis(1), "{state:?} {drift:?}");
            assert_eq!(timeline.looping(), looping);
            assert!(timeline.legible_from() < timeline.total() / 2);
        }
    }
    let pause = decoded(VisualState::Connected, 256)
        .frames
        .last()
        .unwrap()
        .duration;
    assert!(pause >= Duration::from_millis(733));
}

#[test]
fn frames_keep_transparency_and_really_differ() {
    for state in VisualState::ALL {
        let animation = decoded(state, TRAY_SIDE);
        assert!(animation.frames.len() > 10, "{state:?}");
        for pair in animation.frames.windows(2) {
            assert_ne!(pair[0].pixels, pair[1].pixels);
        }
        for frame in &animation.frames {
            assert_eq!(frame.pixels.len(), (TRAY_SIDE * TRAY_SIDE * 4) as usize);
            assert_eq!(frame.pixels[3], 0, "the corner is transparent");
            let centre = ((TRAY_SIDE / 2 * TRAY_SIDE + TRAY_SIDE / 2) * 4 + 3) as usize;
            assert_eq!(frame.pixels[centre], 255);
        }
    }
}

#[test]
fn unscaled_first_frame_matches_the_file_pixels() {
    let data = artwork::animation_data(VisualState::Connected);
    let mut reader = png::Decoder::new(std::io::Cursor::new(data))
        .read_info()
        .unwrap();
    let mut raw = vec![0; reader.output_buffer_size().unwrap()];
    reader.next_frame(&mut raw).unwrap();
    let ours = decoded(VisualState::Connected, 256).frames[0]
        .pixels
        .clone();
    for (ours, raw) in ours.as_chunks::<4>().0.iter().zip(raw.as_chunks::<4>().0) {
        assert!(*ours == *raw || (raw[3] == 0 && ours[3] == 0));
    }
}

fn synthetic(frames: &[(png::DisposeOp, png::BlendOp, [u8; 4], [u32; 4])]) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut encoder = png::Encoder::new(&mut bytes, 4, 4);
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_animated(frames.len() as u32, 1).unwrap();
    encoder.set_frame_delay(1, 10).unwrap();
    let mut writer = encoder.write_header().unwrap();
    for (dispose, blend, colour, [x, y, width, height]) in frames {
        writer.set_frame_dimension(*width, *height).unwrap();
        writer.set_frame_position(*x, *y).unwrap();
        writer.set_dispose_op(*dispose).unwrap();
        writer.set_blend_op(*blend).unwrap();
        writer
            .write_image_data(&colour.repeat((width * height) as usize))
            .unwrap();
    }
    writer.finish().unwrap();
    bytes
}

#[test]
fn partial_frames_blend_and_dispose_as_the_format_says() {
    use png::{BlendOp, DisposeOp};
    let full = [0, 0, 4, 4];
    let corner = [1, 1, 2, 2];
    let red = [255, 0, 0, 255];
    let blue = [0, 0, 255, 255];
    let half_green = [0, 255, 0, 128];
    let last = [3, 3, 1, 1];
    let pixel = |animation: &Animation, frame: usize, x: usize, y: usize| {
        animation.frames[frame].pixels[(y * 4 + x) * 4..][..4].to_vec()
    };

    let data = synthetic(&[
        (DisposeOp::None, BlendOp::Source, red, full),
        (DisposeOp::Previous, BlendOp::Source, blue, corner),
        (DisposeOp::Background, BlendOp::Over, half_green, corner),
        (DisposeOp::None, BlendOp::Source, blue, last),
    ]);
    let animation = apng::decode(&data, 4).unwrap();
    assert_eq!(animation.frames.len(), 4);
    assert_eq!(pixel(&animation, 1, 1, 1), blue);
    assert_eq!(pixel(&animation, 1, 0, 0), red);
    assert_eq!(pixel(&animation, 2, 1, 1), [127, 128, 0, 255]);
    assert_eq!(pixel(&animation, 3, 1, 1), [0, 0, 0, 0]);
    assert_eq!(pixel(&animation, 3, 3, 3), blue);
    assert_eq!(pixel(&animation, 3, 0, 0), red);
}

#[test]
fn equal_consecutive_frames_share_one_interval() {
    use png::{BlendOp, DisposeOp};
    let full = [0, 0, 4, 4];
    let red = [255, 0, 0, 255];
    let data = synthetic(&[
        (DisposeOp::None, BlendOp::Source, red, full),
        (DisposeOp::None, BlendOp::Source, red, full),
        (DisposeOp::None, BlendOp::Source, [0; 4], full),
    ]);
    let animation = apng::decode(&data, 4).unwrap();
    assert_eq!(animation.frames.len(), 2);
    assert_eq!(animation.frames[0].duration, Duration::from_millis(200));
}

#[test]
fn damaged_animations_are_errors_not_panics() {
    let data = artwork::animation_data(VisualState::Failed);
    assert!(apng::decode(b"", 32).is_err());
    assert!(apng::decode(&data[..data.len() / 2], 32).is_err());
    assert!(apng::decode(data, 0).is_err());
    assert!(apng::decode(data, 257).is_err());
    assert!(apng::decode(include_bytes!("../ui/icon.svg"), 32).is_err());
    for position in (8..data.len()).step_by(9973) {
        let mut broken = data.to_vec();
        broken[position] ^= 0xff;
        let _ = apng::decode(&broken, 16);
    }
}

#[test]
fn startup_plays_once_and_the_tray_is_never_blank() {
    let mut stage = Stage::new();
    assert_eq!(
        stage.tray,
        [(Duration::ZERO, stage.still(VisualState::Neutral, TRAY_SIDE))]
    );
    stage.advance(Duration::from_millis(1700));
    assert!(stage.window.len() > 20);
    stage.assert_settled(VisualState::Neutral);
    assert_eq!(stage.tray.len(), 1);

    stage.forget_history();
    for _ in 0..60 {
        stage.advance(POLL);
        stage.observe(VpnStatus::Loading);
    }
    assert!(stage.window.is_empty() && stage.tray.is_empty());
    assert_eq!(stage.wakes, 0);
}

#[test]
fn startup_shows_a_legible_first_frame() {
    let stage = Stage::new();
    assert!(
        index_of(stage.window[0].1) > 0,
        "the first file frame is blank"
    );
}

#[test]
fn an_immediate_snapshot_replaces_the_startup() {
    let mut stage = Stage::new();
    stage.advance(Duration::from_millis(5));
    let update = stage.observe(VpnStatus::Online);
    assert_eq!(update.window.map(state_of), Some(VisualState::Connected));
    assert_eq!(update.tray.map(state_of), Some(VisualState::Connected));
    stage.advance(Duration::from_secs(3));
    stage.assert_settled(VisualState::Connected);

    stage.forget_history();
    stage.observe(VpnStatus::Loading);
    stage.advance(Duration::from_secs(3));
    assert_eq!(stage.window.len(), 1, "the startup is not replayed");
    stage.assert_settled(VisualState::Neutral);
}

#[test]
fn full_session_cycle_ends_each_state_on_its_final_frame() {
    let mut stage = Stage::new();
    for (status, state) in [
        (VpnStatus::NoDaemon, VisualState::Failed),
        (VpnStatus::Off, VisualState::Disconnected),
        (VpnStatus::NoNetwork, VisualState::Disconnected),
        (VpnStatus::TurningOn, VisualState::Connecting),
        (VpnStatus::SigningIn, VisualState::Connecting),
        (VpnStatus::Online, VisualState::Connected),
        (VpnStatus::Failed, VisualState::Failed),
        (VpnStatus::TurningOn, VisualState::Connecting),
        (VpnStatus::Online, VisualState::Connected),
        (VpnStatus::Off, VisualState::Disconnected),
    ] {
        stage.observe(status);
        let (window, tray) = stage.shown();
        assert_eq!(
            (state_of(window), state_of(tray)),
            (state, state),
            "{status:?}"
        );
        stage.advance(Duration::from_secs(2));
        if state == VisualState::Connecting {
            assert!(stage.wake_at.is_some());
        } else {
            stage.assert_settled(state);
        }
    }
}

#[test]
fn states_sharing_a_symbol_do_not_restart_the_motion() {
    let mut stage = Stage::new();
    stage.observe(VpnStatus::Off);
    stage.advance(Duration::from_secs(2));
    stage.forget_history();
    stage.observe(VpnStatus::NoNetwork);
    stage.advance(Duration::from_secs(2));
    assert!(stage.window.is_empty() && stage.tray.is_empty());

    stage.observe(VpnStatus::TurningOn);
    stage.advance(Duration::from_millis(500));
    let before = index_of(stage.shown().0);
    stage.observe(VpnStatus::SigningIn);
    stage.advance(Duration::from_millis(20));
    assert!(index_of(stage.shown().0) >= before && before > 20);
}

#[test]
fn repeated_snapshots_do_not_restart_or_republish() {
    let mut polled = Stage::new();
    let mut quiet = Stage::new();
    polled.observe(VpnStatus::Failed);
    quiet.observe(VpnStatus::Failed);
    for _ in 0..200 {
        polled.advance(Duration::from_millis(10));
        polled.observe(VpnStatus::Failed);
    }
    quiet.advance(Duration::from_secs(2));
    assert_eq!(polled.shown(), quiet.shown());
    let indexes: Vec<usize> = polled
        .window
        .iter()
        .skip(1)
        .map(|w| index_of(w.1))
        .collect();
    assert!(indexes.is_sorted_by(|a, b| a < b));
    polled.forget_history();
    for _ in 0..100 {
        polled.advance(POLL);
        polled.observe(VpnStatus::Failed);
    }
    assert!(polled.window.is_empty() && polled.tray.is_empty());
    assert_eq!(polled.wakes, 0);
}

#[test]
fn connecting_loops_without_a_break() {
    let mut stage = Stage::new();
    stage.observe(VpnStatus::SigningIn);
    stage.forget_history();
    stage.advance(Duration::from_millis(3600));
    let indexes: Vec<usize> = stage.window.iter().map(|w| index_of(w.1)).collect();
    let wraps = indexes.windows(2).filter(|pair| pair[1] < pair[0]).count();
    assert!((2..=3).contains(&wraps), "{wraps}");
    assert!(stage.wake_at.is_some());
    // The state can last for hours, and each picture draws the whole window.
    for pair in stage.window.windows(2) {
        assert!(pair[1].0 - pair[0].0 >= PICTURE_INTERVAL);
    }

    let timeline = stage
        .artwork
        .borrow_mut()
        .timeline(VisualState::Connecting, WINDOW_SIDE)
        .unwrap();
    let mut late = Stage::new();
    late.observe(VpnStatus::SigningIn);
    late.now += timeline.total() * 7 + Duration::from_millis(600);
    late.refresh();
    let mut on_time = Stage::new();
    on_time.observe(VpnStatus::SigningIn);
    on_time.now += Duration::from_millis(600);
    on_time.refresh();
    assert_eq!(late.shown().0, on_time.shown().0);
}

#[test]
fn a_new_state_cancels_the_previous_motion() {
    for (first, second) in [
        (VpnStatus::SigningIn, VpnStatus::Off),
        (VpnStatus::Online, VpnStatus::Failed),
        (VpnStatus::Failed, VpnStatus::TurningOn),
        (VpnStatus::TurningOn, VpnStatus::Online),
    ] {
        let mut stage = Stage::new();
        stage.observe(first);
        stage.advance(Duration::from_millis(130));
        let stale_wake = stage.wake_at.unwrap();
        let update = stage.observe(second);
        let expected = visual_state(Some(second));
        assert_eq!(update.window.map(state_of), Some(expected));
        assert_eq!(update.tray.map(state_of), Some(expected));
        stage.forget_history();
        stage.now = stale_wake;
        stage.refresh();
        stage.advance(Duration::from_secs(3));
        for (_, picture) in stage.window.iter().chain(&stage.tray) {
            assert_eq!(state_of(*picture), expected);
        }
    }
}

#[test]
fn a_new_attempt_after_a_failure_restarts_the_ring() {
    let mut stage = Stage::new();
    stage.observe(VpnStatus::TurningOn);
    stage.advance(Duration::from_millis(500));
    stage.observe(VpnStatus::Failed);
    stage.advance(Duration::from_millis(30));
    let update = stage.observe(VpnStatus::TurningOn);
    assert_eq!(update.window.map(index_of), Some(0));
    assert_eq!(update.tray.map(index_of), Some(0));
}

#[test]
fn rapid_reconnection_keeps_no_backlog() {
    let mut stage = Stage::new();
    for _ in 0..50 {
        for status in [VpnStatus::Online, VpnStatus::Failed, VpnStatus::TurningOn] {
            stage.observe(status);
            stage.advance(Duration::from_millis(7));
        }
    }
    stage.observe(VpnStatus::Online);
    stage.advance(Duration::from_secs(2));
    stage.assert_settled(VisualState::Connected);
}

#[test]
fn a_new_theme_redraws_without_resetting_the_time() {
    let mut stage = Stage::new();
    stage.observe(VpnStatus::Online);
    stage.advance(Duration::from_millis(300));
    let before = stage.shown().0;
    stage.forget_history();
    stage.director.invalidate_window();
    let update = stage.refresh();
    assert_eq!(update.window, Some(before));
    assert_eq!(update.tray, None);
}

#[test]
fn the_tray_is_bounded_and_ends_on_the_final_frame_in_time() {
    let mut stage = Stage::new();
    stage.observe(VpnStatus::SigningIn);
    stage.window_visible = false;
    stage.refresh();
    stage.forget_history();
    stage.advance(Duration::from_secs(12));
    assert!(
        (120..=150).contains(&stage.tray.len()),
        "{}",
        stage.tray.len()
    );
    for pair in stage.tray.windows(2) {
        assert!(pair[1].0 - pair[0].0 >= PICTURE_INTERVAL);
        assert_ne!(pair[0].1, pair[1].1);
    }

    for (status, state) in [
        (VpnStatus::Online, VisualState::Connected),
        (VpnStatus::Failed, VisualState::Failed),
        (VpnStatus::Off, VisualState::Disconnected),
    ] {
        let entered = stage.now - stage.start;
        stage.observe(status);
        stage.advance(Duration::from_secs(2));
        let animation = decoded(state, TRAY_SIDE);
        let settled: Duration = animation
            .frames
            .iter()
            .rev()
            .skip(1)
            .map(|f| f.duration)
            .sum();
        let (at, picture) = *stage.tray.last().unwrap();
        assert_eq!(picture, stage.still(state, TRAY_SIDE));
        assert!(at - entered <= settled + TICK * 2, "{state:?}");
        assert_eq!(stage.wake_at, None);
    }
}

#[test]
fn a_hidden_window_costs_nothing_and_returns_to_the_present() {
    let mut stage = Stage::new();
    stage.observe(VpnStatus::Off);
    stage.advance(Duration::from_secs(2));
    stage.window_visible = false;
    stage.tray_present = false;
    stage.forget_history();
    stage.observe(VpnStatus::SigningIn);
    stage.advance(Duration::from_secs(10));
    stage.observe(VpnStatus::Online);
    stage.advance(Duration::from_secs(10));
    assert_eq!(stage.wakes, 0);
    assert!(stage.window.is_empty() && stage.tray.is_empty());

    stage.window_visible = true;
    let update = stage.refresh();
    assert_eq!(
        update.window,
        Some(stage.still(VisualState::Connected, WINDOW_SIDE))
    );
    assert_eq!(update.wake_in, None, "nothing old is replayed");
}

#[test]
fn the_tray_follows_the_session_while_the_window_is_hidden() {
    let mut stage = Stage::new();
    stage.window_visible = false;
    stage.forget_history();
    stage.observe(VpnStatus::SigningIn);
    stage.advance(Duration::from_secs(1));
    stage.observe(VpnStatus::Online);
    stage.advance(Duration::from_secs(2));
    assert!(stage.window.is_empty());
    assert_eq!(
        stage.tray.last().unwrap().1,
        stage.still(VisualState::Connected, TRAY_SIDE)
    );
}

#[test]
fn reduced_motion_publishes_only_the_static_state() {
    let mut stage = Stage::new();
    stage.director.set_reduced_motion(true);
    for status in [
        VpnStatus::Off,
        VpnStatus::SigningIn,
        VpnStatus::Online,
        VpnStatus::Failed,
    ] {
        stage.forget_history();
        stage.observe(status);
        stage.advance(Duration::from_secs(5));
        assert_eq!((stage.window.len(), stage.tray.len()), (1, 1));
        stage.assert_settled(visual_state(Some(status)));
    }
    assert!(prefers_reduced_motion(Some(1), None));
    assert!(prefers_reduced_motion(None, Some("0")));
    assert!(prefers_reduced_motion(Some(0), Some("0.0")));
    assert!(!prefers_reduced_motion(Some(0), Some("1")));
    assert!(!prefers_reduced_motion(None, Some("not a number")));
    assert!(!prefers_reduced_motion(None, None));
}

#[test]
fn a_decode_failure_falls_back_to_the_symbol_of_the_state() {
    let mut stage = Stage::with_artwork(Artwork::with_source(|_| b"not a png"));
    for status in [VpnStatus::SigningIn, VpnStatus::Online, VpnStatus::Failed] {
        stage.forget_history();
        stage.observe(status);
        stage.advance(Duration::from_secs(5));
        let symbol = Picture::Symbol(visual_state(Some(status)));
        assert_eq!(stage.shown(), (symbol, symbol));
        assert_eq!((stage.window.len(), stage.tray.len()), (1, 1));
        assert_eq!(stage.wake_at, None);
    }
    for state in VisualState::ALL {
        for dark in [true, false] {
            assert_eq!(artwork::symbol(state, dark).size(), [64, 64].into());
        }
    }
    let neutral = artwork::neutral_tray_icon().to_rgba8().unwrap();
    assert!(neutral
        .as_bytes()
        .as_chunks::<4>()
        .0
        .iter()
        .any(|pixel| pixel[3] == 255));
}

#[test]
fn the_decoded_cache_stays_bounded() {
    let mut artwork = Artwork::default();
    for side in [28, 42, 56, TRAY_SIDE] {
        for state in VisualState::ALL {
            let timeline: Rc<Timeline> = artwork.timeline(state, side).unwrap();
            let last = Picture::Frame {
                state,
                index: timeline.still_index(),
            };
            assert_eq!(
                artwork.frame(last, side).unwrap().size(),
                [side, side].into()
            );
            assert!(artwork.cached_sequences() <= MAX_CACHED_SEQUENCES);
        }
    }
    assert_eq!(artwork.cached_sequences(), MAX_CACHED_SEQUENCES);
}

#[test]
fn a_missing_tray_keeps_the_window_reachable() {
    let not_created = TrayAvailability::at_start(false);
    let not_shown = TrayAvailability::Unavailable;
    let not_registered = TrayAvailability::after_probe(false);
    for tray in [not_created, not_shown, not_registered] {
        assert!(!tray.usable());
        assert_eq!(tray.close_action(true), CloseAction::Quit);
        assert!(!tray.hides_when_minimized(true));
        assert!(tray.must_restore_window(false));
        assert!(!tray.must_restore_window(true));
    }
    for tray in [
        TrayAvailability::at_start(true),
        TrayAvailability::after_probe(true),
    ] {
        assert_eq!(tray.close_action(true), CloseAction::HideToTray);
        assert_eq!(tray.close_action(false), CloseAction::Quit);
        assert!(tray.hides_when_minimized(true));
        assert!(!tray.hides_when_minimized(false));
        assert!(!tray.must_restore_window(false));
    }
}

#[test]
fn a_session_without_a_tray_keeps_the_saved_preferences() {
    let directory = std::env::temp_dir().join(format!("rustmin-branding-{}", std::process::id()));
    let path = directory.join("settings.json");
    let saved = Preferences {
        close_to_tray: true,
        minimize_to_tray: true,
        ..Preferences::default()
    };
    preferences::save(&path, &saved).unwrap();
    let loaded = preferences::load(&path);
    let tray = TrayAvailability::after_probe(false);
    assert_eq!(tray.close_action(loaded.close_to_tray), CloseAction::Quit);
    preferences::save(&path, &loaded).unwrap();
    let reopened = preferences::load(&path);
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(reopened.close_to_tray && reopened.minimize_to_tray);
    assert_eq!(
        TrayAvailability::after_probe(true).close_action(reopened.close_to_tray),
        CloseAction::HideToTray
    );
}

#[test]
fn only_our_own_tray_item_counts() {
    assert!(is_own_item_name("org.kde.StatusNotifierItem-42-1", 42));
    assert!(!is_own_item_name("org.kde.StatusNotifierItem-421-1", 42));
    assert!(!is_own_item_name("org.kde.StatusNotifierItem-42", 42));
    assert!(!is_own_item_name(":1.42", 42));
}

#[test]
fn the_public_name_is_the_same_everywhere() {
    assert_eq!(brand::NAME, "Rustmin VPN");
    let theme = include_str!("../ui/theme.slint");
    assert!(theme.contains(&format!("out property <string> name: \"{}\";", brand::NAME)));
    let arguments = notifications::arguments("body");
    assert_eq!(arguments[0], "--app-name=Rustmin VPN");
    assert_eq!(arguments[3], "Rustmin VPN");
    let desktop = include_str!("../../packaging/desktop/rustmin-vpn.desktop");
    let names: Vec<&str> = desktop.lines().filter(|l| l.starts_with("Name")).collect();
    assert_eq!(names, ["Name=Rustmin VPN"]);
    for kept in [
        "Exec=rustmin-gui",
        "Icon=rustmin-vpn",
        "StartupWMClass=rustmin-vpn",
    ] {
        assert!(desktop.lines().any(|line| line == kept), "{kept}");
    }
}

#[test]
fn service_problems_keep_distinct_explanations() {
    for language in [Language::En, Language::PtBr] {
        let problems = [
            DaemonAvailability::NoDaemon,
            DaemonAvailability::UntrustedServer,
            DaemonAvailability::NeedsPrivilege,
            DaemonAvailability::NeedsNewSession,
            DaemonAvailability::Unavailable,
            DaemonAvailability::Error,
        ]
        .map(|availability| {
            let mut snapshot = DaemonSnapshot::loading();
            snapshot.availability = availability;
            let state = SessionState::of(&snapshot, false);
            let problem = state.problem(language).expect("an explanation");
            (state.label(language), problem.title, problem.body)
        });
        for (index, problem) in problems.iter().enumerate() {
            assert!(!problem.0.is_empty() && !problem.1.is_empty() && !problem.2.is_empty());
            for other in &problems[..index] {
                assert!(problem.0 != other.0 && problem.1 != other.1 && problem.2 != other.2);
            }
        }
        // Every state has its own word, so the label alone tells them apart.
        let labels: std::collections::HashSet<_> = SessionState::ALL
            .iter()
            .map(|state| state.label(language))
            .collect();
        assert_eq!(labels.len(), SessionState::ALL.len());
    }
}
