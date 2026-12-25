use crate::apng::{self, Animation};
use crate::brand::VisualState;
use crate::motion::{Picture, Timeline};
use slint::{Image, Rgba8Pixel, SharedPixelBuffer};
use std::collections::VecDeque;
use std::rc::Rc;

pub const TRAY_SIDE: u32 = 64;
pub const MIN_WINDOW_SIDE: u32 = 16;
pub const MAX_WINDOW_SIDE: u32 = 128;
pub const MAX_CACHED_SEQUENCES: usize = 4;

pub type AnimationSource = fn(VisualState) -> &'static [u8];

pub fn animation_data(state: VisualState) -> &'static [u8] {
    match state {
        VisualState::Neutral => include_bytes!("../ui/brand/startup.png"),
        VisualState::Disconnected => include_bytes!("../ui/brand/disconnected.png"),
        VisualState::Connecting => include_bytes!("../ui/brand/connecting.png"),
        VisualState::Connected => include_bytes!("../ui/brand/connected.png"),
        VisualState::Failed => include_bytes!("../ui/brand/failed.png"),
    }
}

pub fn symbol_data(state: VisualState, dark_background: bool) -> &'static [u8] {
    match (state, dark_background) {
        (VisualState::Neutral, true) => include_bytes!("../ui/brand/neutral-on-dark.svg"),
        (VisualState::Neutral, false) => include_bytes!("../ui/brand/neutral-on-light.svg"),
        (VisualState::Disconnected, true) => {
            include_bytes!("../ui/brand/disconnected-on-dark.svg")
        }
        (VisualState::Disconnected, false) => {
            include_bytes!("../ui/brand/disconnected-on-light.svg")
        }
        (VisualState::Connecting, true) => include_bytes!("../ui/brand/connecting-on-dark.svg"),
        (VisualState::Connecting, false) => include_bytes!("../ui/brand/connecting-on-light.svg"),
        (VisualState::Connected, true) => include_bytes!("../ui/brand/connected-on-dark.svg"),
        (VisualState::Connected, false) => include_bytes!("../ui/brand/connected-on-light.svg"),
        (VisualState::Failed, true) => include_bytes!("../ui/brand/failed-on-dark.svg"),
        (VisualState::Failed, false) => include_bytes!("../ui/brand/failed-on-light.svg"),
    }
}

pub fn symbol(state: VisualState, dark_background: bool) -> Image {
    Image::load_from_svg_data(symbol_data(state, dark_background)).unwrap_or_default()
}

pub fn neutral_tray_icon() -> Image {
    Image::load_from_svg_data(include_bytes!("../ui/icon.svg")).unwrap_or_default()
}

struct Sequence {
    timeline: Rc<Timeline>,
    images: Vec<Image>,
}

impl Sequence {
    fn new(animation: &Animation) -> Option<Self> {
        let images = animation
            .frames
            .iter()
            .map(|frame| {
                Image::from_rgba8(SharedPixelBuffer::<Rgba8Pixel>::clone_from_slice(
                    &frame.pixels,
                    animation.side,
                    animation.side,
                ))
            })
            .collect();
        Some(Self {
            timeline: Rc::new(Timeline::of(animation)?),
            images,
        })
    }
}

struct CacheEntry {
    state: VisualState,
    side: u32,
    sequence: Option<Rc<Sequence>>,
}

pub struct Artwork {
    source: AnimationSource,
    cache: VecDeque<CacheEntry>,
}

impl Default for Artwork {
    fn default() -> Self {
        Self::with_source(animation_data)
    }
}

impl Artwork {
    pub fn with_source(source: AnimationSource) -> Self {
        Self {
            source,
            cache: VecDeque::new(),
        }
    }

    pub fn timeline(&mut self, state: VisualState, side: u32) -> Option<Rc<Timeline>> {
        self.sequence(state, side).map(|s| s.timeline.clone())
    }

    pub fn frame(&mut self, picture: Picture, side: u32) -> Option<Image> {
        match picture {
            Picture::Frame { state, index } => {
                self.sequence(state, side)?.images.get(index).cloned()
            }
            Picture::Symbol(_) => None,
        }
    }

    pub fn cached_sequences(&self) -> usize {
        self.cache.len()
    }

    fn sequence(&mut self, state: VisualState, side: u32) -> Option<Rc<Sequence>> {
        let position = self
            .cache
            .iter()
            .position(|entry| entry.state == state && entry.side == side);
        let entry = match position.and_then(|position| self.cache.remove(position)) {
            Some(entry) => entry,
            None => CacheEntry {
                state,
                side,
                sequence: apng::decode((self.source)(state), side)
                    .ok()
                    .and_then(|animation| Sequence::new(&animation))
                    .map(Rc::new),
            },
        };
        let sequence = entry.sequence.clone();
        self.cache.push_back(entry);
        while self.cache.len() > MAX_CACHED_SEQUENCES {
            self.cache.pop_front();
        }
        sequence
    }
}
