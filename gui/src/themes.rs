#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    pub const fn hex(v: u32) -> Self {
        Self((v >> 16) as u8, (v >> 8) as u8, v as u8)
    }

    pub fn luminance(self) -> f64 {
        fn channel(c: u8) -> f64 {
            let c = f64::from(c) / 255.0;
            if c <= 0.039_28 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * channel(self.0) + 0.7152 * channel(self.1) + 0.0722 * channel(self.2)
    }
}

pub fn contrast(a: Rgb, b: Rgb) -> f64 {
    let (la, lb) = (a.luminance(), b.luminance());
    let (lighter, darker) = if la > lb { (la, lb) } else { (lb, la) };
    (lighter + 0.05) / (darker + 0.05)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Palette {
    pub bg: Rgb,
    pub surface: Rgb,
    pub raised: Rgb,
    pub border: Rgb,
    pub border_strong: Rgb,
    pub text: Rgb,
    pub muted: Rgb,
    pub accent: Rgb,
    pub accent_on: Rgb,
    pub ok: Rgb,
    pub warn: Rgb,
    pub bad: Rgb,
    pub info: Rgb,
    pub off: Rgb,
    pub danger_on: Rgb,
    pub is_dark: bool,
}

pub const PRESETS: [&str; 7] = [
    "violet", "glass", "forest", "ocean", "radar", "terminal", "graphite",
];

const DARK_PALETTES: [[u32; 9]; 7] = [
    [
        0x121019, 0x1a1724, 0x231f30, 0x322c44, 0x6a6184, 0xece9f5, 0xa39cb8, 0x9b7bff, 0x120c24,
    ],
    [
        0x0f141b, 0x161d27, 0x1e2733, 0x2e3a4a, 0x73839a, 0xe8eef6, 0x9aa8ba, 0x7aa7ff, 0x0b1424,
    ],
    [
        0x0f1512, 0x151d18, 0x1c2620, 0x2a382e, 0x5b6f61, 0xe4efe7, 0x96aa9c, 0xa5d16a, 0x08170f,
    ],
    [
        0x0c1419, 0x111c23, 0x17252e, 0x23363f, 0x557080, 0xe2eef3, 0x8fa8b4, 0x38b2d8, 0x04141b,
    ],
    [
        0x14120d, 0x1c1912, 0x252117, 0x3a3323, 0x776b50, 0xf2ecdf, 0xb0a68f, 0xf0a830, 0x1d1405,
    ],
    [
        0x0a0f0b, 0x0f1610, 0x152016, 0x22362a, 0x4f7458, 0xd6f5dc, 0x84a88c, 0x2ee6c9, 0x04140a,
    ],
    [
        0x141517, 0x1b1c1f, 0x232428, 0x34363b, 0x6a6c72, 0xececee, 0xa2a4aa, 0xd8dade, 0x141517,
    ],
];

const LIGHT_PALETTES: [[u32; 9]; 7] = [
    [
        0xf6f4fb, 0xffffff, 0xefecf7, 0xd9d3ea, 0x8a82a3, 0x1d1830, 0x5d5674, 0x6a45e0, 0xffffff,
    ],
    [
        0xf2f5f9, 0xfbfcfe, 0xe9eef5, 0xcfd8e4, 0x7d8a9c, 0x15202d, 0x526174, 0x2f62d6, 0xffffff,
    ],
    [
        0xf3f6f3, 0xffffff, 0xe9efea, 0xcfdcd2, 0x7b8f80, 0x14221a, 0x4f6457, 0x4d7c0f, 0xffffff,
    ],
    [
        0xf1f6f8, 0xffffff, 0xe6eff3, 0xc9dbe3, 0x768f9b, 0x10222b, 0x4b6470, 0x0b7499, 0xffffff,
    ],
    [
        0xf7f5f0, 0xfffdf9, 0xefeadf, 0xddd3bd, 0x958866, 0x241e12, 0x63583f, 0xa35f00, 0xffffff,
    ],
    [
        0xf2f6f2, 0xfbfdfb, 0xe7efe8, 0xc7d8ca, 0x73917a, 0x0f2214, 0x476150, 0x0f766e, 0xffffff,
    ],
    [
        0xf4f4f5, 0xffffff, 0xebebed, 0xd4d4d8, 0x85868d, 0x18181b, 0x55565c, 0x2b2c30, 0xffffff,
    ],
];

const STATUS_DARK: [u32; 5] = [0x3fcf6e, 0xe8b339, 0xf2665c, 0x5aa9f0, 0x8a909a];
const STATUS_LIGHT: [u32; 5] = [0x17733a, 0x8a5900, 0xbd3328, 0x1a64b0, 0x5f6570];

pub fn palette(preset: usize, is_dark: bool) -> Palette {
    let index = preset.min(PRESETS.len() - 1);
    let base = if is_dark {
        DARK_PALETTES[index]
    } else {
        LIGHT_PALETTES[index]
    };
    let status = if is_dark { STATUS_DARK } else { STATUS_LIGHT };
    Palette {
        bg: Rgb::hex(base[0]),
        surface: Rgb::hex(base[1]),
        raised: Rgb::hex(base[2]),
        border: Rgb::hex(base[3]),
        border_strong: Rgb::hex(base[4]),
        text: Rgb::hex(base[5]),
        muted: Rgb::hex(base[6]),
        accent: Rgb::hex(base[7]),
        accent_on: Rgb::hex(base[8]),
        ok: Rgb::hex(status[0]),
        warn: Rgb::hex(status[1]),
        bad: Rgb::hex(status[2]),
        info: Rgb::hex(status[3]),
        off: Rgb::hex(status[4]),
        danger_on: if is_dark {
            Rgb::hex(0x1a0503)
        } else {
            Rgb::hex(0xffffff)
        },
        is_dark,
    }
}

pub fn preset_index(name: &str) -> usize {
    PRESETS.iter().position(|p| *p == name).unwrap_or(0)
}

/// How the numbers above the list are drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metrics {
    Cards,
    Strip,
    Line,
    Monitor,
}

/// How the state of a peer is written in the list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Badges {
    Tinted,
    Plain,
    Brackets,
}

/// How a theme is built, apart from its colours. Sizes are logical pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Shape {
    pub mono: bool,
    pub glass: bool,
    pub flush: bool,
    pub metrics: Metrics,
    pub badges: Badges,
    pub side_map: bool,
    pub top_bar: f32,
    pub control: f32,
    pub row: f32,
    pub row_compact: f32,
    pub gap: f32,
    pub pad: f32,
    /// Badge, control, panel and dialog.
    pub radii: [f32; 4],
}

const STANDARD: Shape = Shape {
    mono: false,
    glass: false,
    flush: false,
    metrics: Metrics::Cards,
    badges: Badges::Tinted,
    side_map: false,
    top_bar: 52.0,
    control: 32.0,
    row: 34.0,
    row_compact: 28.0,
    gap: 10.0,
    pad: 12.0,
    radii: [4.0, 6.0, 8.0, 10.0],
};

pub fn shape(preset: usize) -> Shape {
    match PRESETS[preset.min(PRESETS.len() - 1)] {
        "glass" => Shape {
            glass: true,
            gap: 12.0,
            pad: 14.0,
            radii: [6.0, 8.0, 12.0, 14.0],
            ..STANDARD
        },
        "radar" => Shape {
            metrics: Metrics::Monitor,
            side_map: true,
            top_bar: 48.0,
            control: 30.0,
            row: 30.0,
            gap: 8.0,
            pad: 8.0,
            radii: [3.0, 4.0, 5.0, 8.0],
            ..STANDARD
        },
        "terminal" => Shape {
            mono: true,
            flush: true,
            metrics: Metrics::Line,
            badges: Badges::Brackets,
            top_bar: 40.0,
            control: 28.0,
            row: 24.0,
            row_compact: 24.0,
            gap: 0.0,
            pad: 0.0,
            radii: [0.0; 4],
            ..STANDARD
        },
        "graphite" => Shape {
            flush: true,
            metrics: Metrics::Strip,
            badges: Badges::Plain,
            top_bar: 44.0,
            control: 28.0,
            row: 28.0,
            row_compact: 24.0,
            gap: 0.0,
            pad: 0.0,
            radii: [3.0, 4.0, 0.0, 6.0],
            ..STANDARD
        },
        _ => STANDARD,
    }
}

/// Text in the colour of a state on a selected row, as `Theme.on-selection` in Slint.
pub fn on_selection(p: &Palette, state: Rgb) -> Rgb {
    blend(state, p.text, 0.6)
}

/// A row in the colour of the selection, as `Theme.selected` in Slint.
pub fn selected_row(p: &Palette, under: Rgb) -> Rgb {
    blend(p.accent, under, if p.is_dark { 0.16 } else { 0.12 })
}

/// The part of `over` that covers `under`, from 0 to 1.
pub fn blend(over: Rgb, under: Rgb, alpha: f64) -> Rgb {
    let channel =
        |o: u8, u: u8| (f64::from(o) * alpha + f64::from(u) * (1.0 - alpha)).round() as u8;
    Rgb(
        channel(over.0, under.0),
        channel(over.1, under.1),
        channel(over.2, under.2),
    )
}

/// A gradient inside the window and panels that let it through. The desktop never shows through:
/// no compositor feature is needed, and the contrast can be tested.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Glass {
    pub gradient: [Rgb; 3],
    pub panel_alpha: f64,
    pub edge_alpha: f64,
}

pub fn glass(p: &Palette) -> Glass {
    let (accent, info, panel_alpha) = if p.is_dark {
        (0.34, 0.22, 0.66)
    } else {
        (0.26, 0.20, 0.72)
    };
    Glass {
        gradient: [
            p.bg,
            blend(p.accent, p.bg, accent),
            blend(p.info, p.bg, info),
        ],
        panel_alpha,
        edge_alpha: if p.is_dark { 0.14 } else { 0.18 },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_row_and_control_is_a_large_enough_target() {
        for (preset, name) in PRESETS.iter().enumerate() {
            let s = shape(preset);
            for size in [s.control, s.row, s.row_compact] {
                assert!(size >= 24.0, "{name}: {size}");
            }
        }
    }

    #[test]
    fn themes_with_their_own_look_are_not_only_another_colour() {
        let own = ["glass", "radar", "terminal", "graphite"].map(|n| shape(preset_index(n)));
        for (i, one) in own.iter().enumerate() {
            assert_ne!(*one, STANDARD);
            for other in &own[i + 1..] {
                // More than sizes: how panels, numbers or states are built.
                let built = |s: &Shape| (s.glass, s.mono, s.flush, s.metrics, s.badges, s.side_map);
                assert_ne!(built(one), built(other));
            }
        }
    }

    /// Every surface that a row of the list can lie on.
    fn under_the_list(preset: usize, p: &Palette) -> Vec<Rgb> {
        if shape(preset).glass {
            let look = glass(p);
            let panel = |under| blend(p.surface, under, look.panel_alpha);
            return look.gradient.map(panel).to_vec();
        }
        vec![p.surface]
    }

    #[test]
    fn a_selected_row_is_readable_and_controls_have_a_visible_border() {
        for (preset, name) in PRESETS.iter().enumerate() {
            for is_dark in [true, false] {
                let p = palette(preset, is_dark);
                for under in under_the_list(preset, &p) {
                    let row = selected_row(&p, under);
                    let mut texts = vec![("text", p.text)];
                    if shape(preset).badges != Badges::Tinted {
                        for (state, colour) in [
                            ("ok", p.ok),
                            ("warn", p.warn),
                            ("bad", p.bad),
                            ("info", p.info),
                            ("off", p.off),
                        ] {
                            texts.push((state, on_selection(&p, colour)));
                        }
                    }
                    for (what, colour) in texts {
                        let ratio = contrast(colour, row);
                        assert!(ratio >= 4.5, "{name}, dark {is_dark}, {what}: {ratio:.2}");
                    }
                    let ratio = contrast(p.border_strong, under);
                    assert!(ratio >= 3.0, "{name}, dark {is_dark}, border: {ratio:.2}");
                }
            }
        }
    }

    #[test]
    fn text_on_glass_is_readable_over_every_part_of_the_gradient() {
        for is_dark in [true, false] {
            let p = palette(preset_index("glass"), is_dark);
            let look = glass(&p);
            for under in look.gradient {
                let panel = blend(p.surface, under, look.panel_alpha);
                for (name, colour) in [
                    ("text", p.text),
                    ("muted", p.muted),
                    ("accent", p.accent),
                    ("ok", p.ok),
                    ("warn", p.warn),
                    ("bad", p.bad),
                    ("info", p.info),
                ] {
                    let ratio = contrast(colour, panel);
                    assert!(ratio >= 4.5, "{name} on glass, dark {is_dark}: {ratio:.2}");
                }
            }
        }
    }
}
