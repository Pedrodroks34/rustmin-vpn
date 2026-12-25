use png::{BitDepth, BlendOp, ColorType, Decoder, DisposeOp, Limits};
use std::io::Cursor;
use std::time::Duration;

const MAX_CANVAS_SIDE: u32 = 512;
const MAX_FRAMES: u32 = 240;
const MAX_DECODER_BYTES: usize = 4 * 1024 * 1024;
const CHANNELS: usize = 4;

#[derive(Debug)]
pub enum ApngError {
    Png(png::DecodingError),
    Unsupported(&'static str),
}

impl std::fmt::Display for ApngError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Png(error) => write!(f, "invalid PNG: {error}"),
            Self::Unsupported(reason) => write!(f, "unsupported animation: {reason}"),
        }
    }
}

impl std::error::Error for ApngError {}

impl From<png::DecodingError> for ApngError {
    fn from(error: png::DecodingError) -> Self {
        Self::Png(error)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    pub pixels: Vec<u8>,
    pub duration: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Animation {
    pub side: u32,
    pub frames: Vec<Frame>,
    pub looping: bool,
}

#[derive(Clone, Copy)]
struct Region {
    left: usize,
    top: usize,
    right: usize,
    bottom: usize,
}

impl Region {
    fn union(self, other: Self) -> Self {
        Self {
            left: self.left.min(other.left),
            top: self.top.min(other.top),
            right: self.right.max(other.right),
            bottom: self.bottom.max(other.bottom),
        }
    }
}

struct Canvas {
    side: usize,
    pixels: Vec<u8>,
}

impl Canvas {
    fn row(&self, region: Region, y: usize) -> std::ops::Range<usize> {
        let start = (y * self.side + region.left) * CHANNELS;
        start..start + (region.right - region.left) * CHANNELS
    }

    fn copy(&self, region: Region) -> Vec<u8> {
        (region.top..region.bottom)
            .flat_map(|y| self.pixels[self.row(region, y)].iter().copied())
            .collect()
    }

    fn draw(&mut self, region: Region, source: &[u8], blend: BlendOp) {
        let line = (region.right - region.left) * CHANNELS;
        for (y, source) in (region.top..region.bottom).zip(source.chunks_exact(line)) {
            let range = self.row(region, y);
            let target = &mut self.pixels[range];
            match blend {
                BlendOp::Source => target.copy_from_slice(source),
                BlendOp::Over => {
                    let (under, _) = target.as_chunks_mut::<CHANNELS>();
                    let (over, _) = source.as_chunks::<CHANNELS>();
                    for (under, over) in under.iter_mut().zip(over) {
                        blend_over(under, over);
                    }
                }
            }
        }
    }

    fn clear(&mut self, region: Region) {
        for y in region.top..region.bottom {
            let range = self.row(region, y);
            self.pixels[range].fill(0);
        }
    }
}

fn blend_over(under: &mut [u8; CHANNELS], over: &[u8; CHANNELS]) {
    let over_alpha = u32::from(over[3]);
    let under_weight = u32::from(under[3]) * (255 - over_alpha);
    let total = over_alpha * 255 + under_weight;
    if total == 0 {
        under.fill(0);
        return;
    }
    for channel in 0..3 {
        let sum =
            u32::from(over[channel]) * over_alpha * 255 + u32::from(under[channel]) * under_weight;
        under[channel] = ((sum + total / 2) / total) as u8;
    }
    under[3] = ((total + 127) / 255) as u8;
}

struct Scaler {
    source_side: usize,
    target_side: usize,
    spans: Vec<Vec<(usize, f32)>>,
}

impl Scaler {
    fn new(source_side: usize, target_side: usize) -> Self {
        let ratio = source_side as f64 / target_side as f64;
        let spans = (0..target_side)
            .map(|target| {
                let start = target as f64 * ratio;
                let end = start + ratio;
                (start as usize..source_side.min(end.ceil() as usize))
                    .map(|source| {
                        let covered = end.min((source + 1) as f64) - start.max(source as f64);
                        (source, (covered / ratio) as f32)
                    })
                    .filter(|(_, weight)| *weight > 0.0)
                    .collect()
            })
            .collect();
        Self {
            source_side,
            target_side,
            spans,
        }
    }

    fn targets(&self, start: usize, end: usize) -> std::ops::Range<usize> {
        let first = start * self.target_side / self.source_side;
        let last = (end * self.target_side).div_ceil(self.source_side);
        first..last.min(self.target_side)
    }

    fn update(&self, canvas: &Canvas, region: Region, output: &mut [u8]) {
        for y in self.targets(region.top, region.bottom) {
            for x in self.targets(region.left, region.right) {
                let mut sum = [0.0_f32; CHANNELS];
                for (source_y, weight_y) in &self.spans[y] {
                    for (source_x, weight_x) in &self.spans[x] {
                        let at = (source_y * self.source_side + source_x) * CHANNELS;
                        let pixel = &canvas.pixels[at..at + CHANNELS];
                        let coverage = weight_x * weight_y * f32::from(pixel[3]);
                        for channel in 0..3 {
                            sum[channel] += f32::from(pixel[channel]) * coverage;
                        }
                        sum[3] += coverage;
                    }
                }
                let at = (y * self.target_side + x) * CHANNELS;
                let target = &mut output[at..at + CHANNELS];
                let alpha = sum[3].round() as u8;
                if alpha == 0 {
                    target.fill(0);
                    continue;
                }
                for channel in 0..3 {
                    target[channel] = (sum[channel] / sum[3]).round() as u8;
                }
                target[3] = alpha;
            }
        }
    }
}

pub fn decode(data: &[u8], side: u32) -> Result<Animation, ApngError> {
    let mut decoder = Decoder::new_with_limits(
        Cursor::new(data),
        Limits {
            bytes: MAX_DECODER_BYTES,
        },
    );
    let header = decoder.read_header_info()?;
    if header.width != header.height || header.width == 0 || header.width > MAX_CANVAS_SIDE {
        return Err(ApngError::Unsupported("canvas size"));
    }
    if (header.color_type, header.bit_depth) != (ColorType::Rgba, BitDepth::Eight) {
        return Err(ApngError::Unsupported("pixel format"));
    }
    if side == 0 || side > header.width {
        return Err(ApngError::Unsupported("target size"));
    }
    let mut reader = decoder.read_info()?;
    let info = reader.info();
    let canvas_side = info.width as usize;
    let control = info
        .animation_control
        .ok_or(ApngError::Unsupported("no animation"))?;
    if info.frame_control.is_none() {
        return Err(ApngError::Unsupported("separate default image"));
    }
    if control.num_frames == 0 || control.num_frames > MAX_FRAMES {
        return Err(ApngError::Unsupported("frame count"));
    }

    let scaler = Scaler::new(canvas_side, side as usize);
    let mut canvas = Canvas {
        side: canvas_side,
        pixels: vec![0; canvas_side * canvas_side * CHANNELS],
    };
    let mut buffer = vec![0; canvas.pixels.len()];
    let mut output = vec![0; side as usize * side as usize * CHANNELS];
    let mut disposed: Option<Region> = None;
    let mut frames: Vec<Frame> = Vec::new();

    for index in 0..control.num_frames {
        if index > 0 {
            reader.next_frame_info()?;
        }
        let decoded = reader.next_frame(&mut buffer)?;
        let frame = *reader
            .info()
            .frame_control()
            .ok_or(ApngError::Unsupported("frame without timing"))?;
        let region = Region {
            left: frame.x_offset as usize,
            top: frame.y_offset as usize,
            right: frame.x_offset as usize + frame.width as usize,
            bottom: frame.y_offset as usize + frame.height as usize,
        };
        if region.right > canvas_side || region.bottom > canvas_side {
            return Err(ApngError::Unsupported("frame outside the canvas"));
        }
        let restore = (frame.dispose_op == DisposeOp::Previous).then(|| canvas.copy(region));
        canvas.draw(region, &buffer[..decoded.buffer_size()], frame.blend_op);
        let changed = disposed.map_or(region, |previous| region.union(previous));
        scaler.update(&canvas, changed, &mut output);
        disposed = match (frame.dispose_op, restore) {
            (DisposeOp::None, _) => None,
            (DisposeOp::Previous, Some(pixels)) if index > 0 => {
                canvas.draw(region, &pixels, BlendOp::Source);
                Some(region)
            }
            _ => {
                canvas.clear(region);
                Some(region)
            }
        };

        let denominator = match frame.delay_den {
            0 => 100,
            value => u64::from(value),
        };
        let duration =
            Duration::from_nanos(u64::from(frame.delay_num) * 1_000_000_000 / denominator);
        match frames.last_mut() {
            Some(last) if last.pixels == output => last.duration += duration,
            _ => frames.push(Frame {
                pixels: output.clone(),
                duration,
            }),
        }
    }
    Ok(Animation {
        side,
        frames,
        looping: control.num_plays == 0,
    })
}
