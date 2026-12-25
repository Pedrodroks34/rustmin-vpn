use crate::apng::Animation;
use crate::brand::VisualState;
use std::rc::Rc;
use std::time::{Duration, Instant};

/// Between two pictures in the tray, and in the window while an animation repeats without an end.
/// Each picture draws the whole window again, and a server can stay away for hours.
pub const PICTURE_INTERVAL: Duration = Duration::from_millis(80);
const LEGIBLE_SHARE: usize = 4;
const VISIBLE_CHANNEL_DIFFERENCE: u8 = 48;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Surface {
    Window,
    Tray,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Timeline {
    ends: Vec<Duration>,
    looping: bool,
    legible_from: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Sample {
    index: usize,
    next_change: Option<Duration>,
    settles_in: Option<Duration>,
}

impl Timeline {
    pub fn new(durations: &[Duration], looping: bool, legible_from: Duration) -> Option<Self> {
        let ends: Vec<Duration> = durations
            .iter()
            .scan(Duration::ZERO, |end, duration| {
                *end += *duration;
                Some(*end)
            })
            .collect();
        (!ends.last()?.is_zero()).then_some(Self {
            ends,
            looping,
            legible_from,
        })
    }

    pub fn of(animation: &Animation) -> Option<Self> {
        let durations: Vec<Duration> = animation.frames.iter().map(|f| f.duration).collect();
        let legible_from = if animation.looping {
            Duration::ZERO
        } else {
            legible_from(animation)
        };
        Self::new(&durations, animation.looping, legible_from)
    }

    pub fn total(&self) -> Duration {
        self.ends.last().copied().unwrap_or_default()
    }

    pub fn frame_count(&self) -> usize {
        self.ends.len()
    }

    pub fn looping(&self) -> bool {
        self.looping
    }

    pub fn legible_from(&self) -> Duration {
        self.legible_from
    }

    pub fn still_index(&self) -> usize {
        if self.looping {
            0
        } else {
            self.ends.len() - 1
        }
    }

    fn still(&self) -> Sample {
        Sample {
            index: self.still_index(),
            next_change: None,
            settles_in: None,
        }
    }

    fn sample(&self, elapsed: Duration) -> Sample {
        let last = self.ends.len() - 1;
        let position = if self.looping {
            Duration::from_nanos((elapsed.as_nanos() % self.total().as_nanos()) as u64)
        } else {
            elapsed.max(self.legible_from)
        };
        let index = self.ends.partition_point(|end| *end <= position).min(last);
        let moving = self.ends.len() > 1 && (self.looping || index < last);
        let waited = if self.looping { position } else { elapsed };
        Sample {
            index,
            next_change: moving.then(|| self.ends[index].saturating_sub(waited)),
            settles_in: (moving && !self.looping)
                .then(|| self.ends[last - 1].saturating_sub(waited)),
        }
    }
}

fn legible_from(animation: &Animation) -> Duration {
    let (Some(first), Some(last)) = (animation.frames.first(), animation.frames.last()) else {
        return Duration::ZERO;
    };
    let distance = |pixels: &[u8]| {
        pixels
            .as_chunks::<4>()
            .0
            .iter()
            .zip(first.pixels.as_chunks::<4>().0)
            .filter(|(a, b)| {
                a.iter()
                    .zip(b.iter())
                    .any(|(a, b)| a.abs_diff(*b) >= VISIBLE_CHANNEL_DIFFERENCE)
            })
            .count()
    };
    let needed = distance(&last.pixels).div_ceil(LEGIBLE_SHARE);
    animation
        .frames
        .iter()
        .take_while(|frame| distance(&frame.pixels) < needed)
        .map(|frame| frame.duration)
        .sum()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Picture {
    Frame { state: VisualState, index: usize },
    Symbol(VisualState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Update {
    pub window: Option<Picture>,
    pub tray: Option<Picture>,
    pub wake_in: Option<Duration>,
}

pub struct Director {
    state: VisualState,
    entered: Instant,
    opening: bool,
    reduced_motion: bool,
    window: Shown,
    tray: Shown,
}

/// The picture on a surface, and since when.
#[derive(Default)]
struct Shown(Option<(Picture, Instant)>);

impl Shown {
    /// The picture to show now, if it is another one, and when to look again. A new state is
    /// shown at once. The pictures of one state keep the distance of `interval`.
    fn next(
        &mut self,
        picture: Picture,
        next_change: Option<Duration>,
        interval: Duration,
        now: Instant,
    ) -> (Option<Picture>, Option<Duration>) {
        let mut wait = match self.0 {
            Some((shown, since)) if state_of(shown) == state_of(picture) => {
                interval.saturating_sub(now.saturating_duration_since(since))
            }
            _ => Duration::ZERO,
        };
        let is_new = self.0.map(|(shown, _)| shown) != Some(picture);
        if is_new && !wait.is_zero() && next_change.is_some() {
            return (None, Some(wait));
        }
        if is_new {
            self.0 = Some((picture, now));
            wait = interval;
        }
        let due = next_change.map(|next| next.max(wait));
        (is_new.then_some(picture), due)
    }
}

impl Director {
    pub fn new(now: Instant) -> Self {
        Self {
            state: VisualState::Neutral,
            entered: now,
            opening: true,
            reduced_motion: false,
            window: Shown::default(),
            tray: Shown::default(),
        }
    }

    pub fn state(&self) -> VisualState {
        self.state
    }

    pub fn observe(&mut self, state: VisualState, now: Instant) {
        if self.state != state {
            self.state = state;
            self.entered = now;
            self.opening = false;
        }
    }

    pub fn set_reduced_motion(&mut self, reduced: bool) {
        self.reduced_motion = reduced;
    }

    pub fn invalidate_window(&mut self) {
        self.window = Shown::default();
    }

    pub fn refresh(
        &mut self,
        window_visible: bool,
        tray_present: bool,
        now: Instant,
        mut timeline: impl FnMut(Surface, VisualState) -> Option<Rc<Timeline>>,
    ) -> Update {
        let mut update = Update::default();
        if window_visible {
            let timeline = timeline(Surface::Window, self.state);
            let endless = timeline.as_ref().is_some_and(|t| t.looping());
            let interval = if endless {
                PICTURE_INTERVAL
            } else {
                Duration::ZERO
            };
            let (picture, sample) = self.present(Surface::Window, timeline, now);
            let next_change = sample.and_then(|sample| sample.next_change);
            (update.window, update.wake_in) = self.window.next(picture, next_change, interval, now);
        }
        if tray_present {
            let (picture, sample) =
                self.present(Surface::Tray, timeline(Surface::Tray, self.state), now);
            let next_change = sample.and_then(|sample| sample.next_change);
            let due;
            (update.tray, due) = self.tray.next(picture, next_change, PICTURE_INTERVAL, now);
            let settles_in = sample.and_then(|sample| sample.settles_in);
            let due = due.map(|due| settles_in.map_or(due, |settles| due.min(settles)));
            update.wake_in = match (update.wake_in, due) {
                (Some(window), Some(tray)) => Some(window.min(tray)),
                (window, tray) => window.or(tray),
            };
        }
        update
    }

    fn present(
        &self,
        surface: Surface,
        timeline: Option<Rc<Timeline>>,
        now: Instant,
    ) -> (Picture, Option<Sample>) {
        let Some(timeline) = timeline else {
            return (Picture::Symbol(self.state), None);
        };
        let at_rest =
            self.state == VisualState::Neutral && (surface == Surface::Tray || !self.opening);
        let sample = if self.reduced_motion || at_rest {
            timeline.still()
        } else {
            timeline.sample(now.saturating_duration_since(self.entered))
        };
        let picture = Picture::Frame {
            state: self.state,
            index: sample.index,
        };
        (picture, Some(sample))
    }
}

fn state_of(picture: Picture) -> VisualState {
    match picture {
        Picture::Frame { state, .. } | Picture::Symbol(state) => state,
    }
}
