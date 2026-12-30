//! **Entropy Oracle** — Physical hardware-entropy TRPG Dice Roller (`COIN`, `D4`..`D100`)
//! + full 64 I-Ching Hexagram Caster powered by RP2040 ROSC + ADC + Morse tap jitter!
//! (`no_std`, zero alloc).

use core::fmt::Write as _;

use embedded_graphics::geometry::{Point, Size};
use embedded_graphics::mono_font::ascii::{FONT_5X8, FONT_6X10, FONT_7X13_BOLD};
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Line, PrimitiveStyle, Rectangle};
use embedded_graphics::text::{Alignment, Baseline, Text, TextStyleBuilder};
use heapless::String;
use sha2::{Digest, Sha256};

use crate::arcade::{GameStep, Rng, SCREEN_W};

const ROLL_TICK_US: u64 = 45_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleMode {
    Coin,
    D4,
    D6,
    D8,
    D10,
    D12,
    D20,
    D100,
    IChing,
}

impl OracleMode {
    const ALL: [Self; 9] = [
        Self::D20,
        Self::D6,
        Self::Coin,
        Self::IChing,
        Self::D4,
        Self::D8,
        Self::D10,
        Self::D12,
        Self::D100,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Coin => "COIN",
            Self::D4 => "D4",
            Self::D6 => "D6",
            Self::D8 => "D8",
            Self::D10 => "D10",
            Self::D12 => "D12",
            Self::D20 => "D20",
            Self::D100 => "D100",
            Self::IChing => "I-CHING",
        }
    }

    fn sides(self) -> u32 {
        match self {
            Self::Coin => 2,
            Self::D4 => 4,
            Self::D6 => 6,
            Self::D8 => 8,
            Self::D10 => 10,
            Self::D12 => 12,
            Self::D20 => 20,
            Self::D100 => 100,
            Self::IChing => 64,
        }
    }
}

pub struct EntropyOracle {
    mode_idx: usize,
    value: Option<u32>,
    roll_frames: u8,
    roll_count: u32,
    heads: u32,
    tails: u32,
    /// I-Ching 6 yao lines cast bottom-to-top (`0` = Yin broken, `1` = Yang solid).
    yao: [u8; 6],
    yao_count: u8,
    last_tick_us: Option<u64>,
    rng: Rng,
}

impl EntropyOracle {
    pub fn new(seed: u32, entropy: &[u8; 32]) -> Self {
        let mut rng = Rng::new(seed);
        rng.mix(u32::from_le_bytes([entropy[0], entropy[1], entropy[2], entropy[3]]));
        Self {
            mode_idx: 0, // Start on iconic D20!
            value: None,
            roll_frames: 0,
            roll_count: 0,
            heads: 0,
            tails: 0,
            yao: [0; 6],
            yao_count: 0,
            last_tick_us: None,
            rng,
        }
    }

    pub fn mode(&self) -> OracleMode {
        OracleMode::ALL[self.mode_idx]
    }

    pub fn value(&self) -> Option<u32> {
        self.value
    }

    pub fn yao_count(&self) -> u8 {
        self.yao_count
    }

    fn sample_hw_u32(&mut self, now_us: u64, entropy: &[u8; 32]) -> u32 {
        let mut h = Sha256::new();
        h.update(entropy);
        h.update(now_us.to_le_bytes());
        h.update(self.rng.next_u32().to_le_bytes());
        h.update(self.roll_count.to_le_bytes());
        let d = h.finalize();
        let v = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
        self.rng.mix(v);
        v
    }

    pub fn on_next_press(&mut self) -> GameStep {
        self.mode_idx = (self.mode_idx + 1) % OracleMode::ALL.len();
        self.value = None;
        self.roll_frames = 0;
        self.yao_count = 0;
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    pub fn on_trigger(&mut self, now_us: u64, entropy: &[u8; 32]) -> GameStep {
        let r = self.sample_hw_u32(now_us, entropy);
        match self.mode() {
            OracleMode::IChing => {
                if self.yao_count >= 6 {
                    // Start a fresh reading with the first line cast immediately!
                    self.yao_count = 0;
                }
                self.yao[self.yao_count as usize] = (r & 1) as u8;
                self.yao_count += 1;
                self.roll_count += 1;
            }
            _ => {
                // Start tumbling animation (~0.35s) before landing on final true-entropy result
                self.roll_frames = 8;
                self.value = Some(1 + (r % self.mode().sides()));
                self.last_tick_us = Some(now_us);
            }
        }
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    pub fn tick(&mut self, now_us: u64, entropy: &[u8; 32]) -> GameStep {
        if self.roll_frames == 0 {
            return GameStep::default();
        }
        let Some(last) = self.last_tick_us else {
            self.last_tick_us = Some(now_us);
            return GameStep::default();
        };
        if now_us.saturating_sub(last) < ROLL_TICK_US {
            return GameStep::default();
        }
        self.last_tick_us = Some(now_us);
        self.roll_frames -= 1;

        let r = self.sample_hw_u32(now_us, entropy);
        let v = 1 + (r % self.mode().sides());
        self.value = Some(v);
        if self.roll_frames == 0 {
            self.roll_count += 1;
            if self.mode() == OracleMode::Coin {
                if v == 1 {
                    self.heads += 1;
                } else {
                    self.tails += 1;
                }
            }
        }
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    fn iching_index(&self) -> usize {
        // Bottom 3 lines = lower trigram (0..7), Top 3 lines = upper trigram (0..7)
        let lower = (self.yao[0] as usize)
            | ((self.yao[1] as usize) << 1)
            | ((self.yao[2] as usize) << 2);
        let upper = (self.yao[3] as usize)
            | ((self.yao[4] as usize) << 1)
            | ((self.yao[5] as usize) << 2);
        // King Wen lookup indexed by [upper][lower]
        (KING_WEN[upper][lower] as usize) - 1
    }

    pub fn render<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let _ = display.clear(BinaryColor::Off);
        let small = MonoTextStyle::new(&FONT_5X8, BinaryColor::On);
        let inv_small = MonoTextStyle::new(&FONT_5X8, BinaryColor::Off);
        let body = MonoTextStyle::new(&FONT_6X10, BinaryColor::On);
        let hero = MonoTextStyle::new(&FONT_7X13_BOLD, BinaryColor::On);
        let left_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Left)
            .build();
        let center_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Center)
            .build();
        let right_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Right)
            .build();

        // Top inverted header bar
        let _ = Rectangle::new(Point::new(0, 0), Size::new(SCREEN_W as u32, 11))
            .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
            .draw(display);
        let _ = Text::with_text_style("ENTROPY ORACLE", Point::new(2, 2), inv_small, left_ts)
            .draw(display);
        let _ = Text::with_text_style(
            self.mode().label(),
            Point::new(SCREEN_W - 2, 2),
            inv_small,
            right_ts,
        )
        .draw(display);

        // Main content area (y=12..53)
        match self.mode() {
            OracleMode::IChing => {
                self.render_iching(display, small, body, left_ts, center_ts);
            }
            OracleMode::D6 => {
                if let Some(v) = self.value {
                    draw_d6_face(display, 50, 14, v);
                    let mut s = String::<12>::new();
                    if self.roll_frames > 0 {
                        let _ = s.push_str("rolling...");
                    } else {
                        let _ = write!(&mut s, "Roll #{}", self.roll_count);
                    }
                    let _ = Text::with_text_style(s.as_str(), Point::new(64, 46), small, center_ts)
                        .draw(display);
                } else {
                    let _ = Text::with_text_style("Tap KEY or OK", Point::new(64, 24), body, center_ts)
                        .draw(display);
                    let _ = Text::with_text_style("to roll HW-RNG D6", Point::new(64, 37), small, center_ts)
                        .draw(display);
                }
            }
            OracleMode::Coin => {
                if let Some(v) = self.value {
                    let face = if v == 1 { "HEADS" } else { "TAILS" };
                    let _ = Rectangle::new(Point::new(26, 16), Size::new(76, 22))
                        .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                        .draw(display);
                    let _ = Text::with_text_style(face, Point::new(64, 21), hero, center_ts)
                        .draw(display);
                    let mut tally = String::<20>::new();
                    let _ = write!(&mut tally, "H:{}  T:{}", self.heads, self.tails);
                    let _ = Text::with_text_style(tally.as_str(), Point::new(64, 43), small, center_ts)
                        .draw(display);
                } else {
                    let _ = Text::with_text_style("Tap KEY or OK", Point::new(64, 24), body, center_ts)
                        .draw(display);
                    let _ = Text::with_text_style("to flip HW-RNG coin", Point::new(64, 37), small, center_ts)
                        .draw(display);
                }
            }
            other => {
                if let Some(v) = self.value {
                    let _ = Rectangle::new(Point::new(34, 15), Size::new(60, 24))
                        .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                        .draw(display);
                    let mut num = String::<8>::new();
                    let _ = write!(&mut num, "{v}");
                    let _ = Text::with_text_style(num.as_str(), Point::new(64, 21), hero, center_ts)
                        .draw(display);
                    let note = if self.roll_frames > 0 {
                        "tumbling..."
                    } else if other == OracleMode::D20 && v == 20 {
                        "! NAT 20 CRIT !"
                    } else if other == OracleMode::D20 && v == 1 {
                        "! NAT 1 FUMBLE !"
                    } else {
                        "ROSC+ADC entropy"
                    };
                    let _ = Text::with_text_style(note, Point::new(64, 43), small, center_ts)
                        .draw(display);
                } else {
                    let mut prompt = String::<20>::new();
                    let _ = write!(&mut prompt, "Roll {} (1..{})", other.label(), other.sides());
                    let _ = Text::with_text_style(prompt.as_str(), Point::new(64, 22), body, center_ts)
                        .draw(display);
                    let _ = Text::with_text_style("Tap KEY or OK", Point::new(64, 37), small, center_ts)
                        .draw(display);
                }
            }
        }

        // Bottom footer
        let _ = Line::new(Point::new(0, 54), Point::new(SCREEN_W - 1, 54))
            .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
            .draw(display);
        let _ = Text::with_text_style("<BACK", Point::new(1, 56), small, left_ts).draw(display);
        let mid = if self.mode() == OracleMode::IChing {
            if self.yao_count >= 6 { "NEW" } else { "CAST" }
        } else {
            "ROLL"
        };
        let _ = Text::with_text_style(mid, Point::new(64, 56), small, center_ts).draw(display);
        let _ = Text::with_text_style("MODE>", Point::new(SCREEN_W - 1, 56), small, right_ts)
            .draw(display);
    }

    fn render_iching<D: DrawTarget<Color = BinaryColor>>(
        &self,
        display: &mut D,
        small: MonoTextStyle<'_, BinaryColor>,
        body: MonoTextStyle<'_, BinaryColor>,
        left_ts: embedded_graphics::text::TextStyle,
        center_ts: embedded_graphics::text::TextStyle,
    ) {
        if self.yao_count == 0 {
            let _ = Text::with_text_style("I-CHING 64", Point::new(64, 18), body, center_ts)
                .draw(display);
            let _ = Text::with_text_style("Tap KEY/OK 6 times", Point::new(64, 31), small, center_ts)
                .draw(display);
            let _ = Text::with_text_style("to cast hexagram", Point::new(64, 41), small, center_ts)
                .draw(display);
            return;
        }

        // Draw 6 yao lines bottom-to-top on the left (x=8..40, y=46 down to 16)
        let fill = PrimitiveStyle::with_fill(BinaryColor::On);
        for i in 0..6u8 {
            let y = 46 - (i as i32) * 6;
            if i < self.yao_count {
                if self.yao[i as usize] == 1 {
                    // Yang (solid bar)
                    let _ = Rectangle::new(Point::new(8, y), Size::new(30, 3))
                        .into_styled(fill)
                        .draw(display);
                } else {
                    // Yin (broken bar)
                    let _ = Rectangle::new(Point::new(8, y), Size::new(12, 3))
                        .into_styled(fill)
                        .draw(display);
                    let _ = Rectangle::new(Point::new(26, y), Size::new(12, 3))
                        .into_styled(fill)
                        .draw(display);
                }
            } else {
                // Pending slot outline
                let _ = Line::new(Point::new(8, y + 1), Point::new(37, y + 1))
                    .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                    .draw(display);
            }
        }

        // Right column: progress or final hexagram reading
        if self.yao_count < 6 {
            let mut s = String::<16>::new();
            let _ = write!(&mut s, "Line {}/6", self.yao_count);
            let _ = Text::with_text_style(s.as_str(), Point::new(46, 20), body, left_ts).draw(display);
            let _ = Text::with_text_style("Tap KEY / OK", Point::new(46, 35), small, left_ts)
                .draw(display);
        } else {
            let idx = self.iching_index();
            let (pinyin, name) = HEXAGRAMS[idx];
            let lower = (self.yao[0] as usize)
                | ((self.yao[1] as usize) << 1)
                | ((self.yao[2] as usize) << 2);
            let upper = (self.yao[3] as usize)
                | ((self.yao[4] as usize) << 1)
                | ((self.yao[5] as usize) << 2);

            let mut hdr = String::<20>::new();
            let _ = write!(&mut hdr, "#{} {}", idx + 1, pinyin);
            let _ = Text::with_text_style(hdr.as_str(), Point::new(44, 16), body, left_ts)
                .draw(display);
            let _ = Text::with_text_style(name, Point::new(44, 29), small, left_ts).draw(display);
            let mut tri = String::<20>::new();
            let _ = write!(&mut tri, "{}/{}", TRIGRAMS[upper], TRIGRAMS[lower]);
            let _ = Text::with_text_style(tri.as_str(), Point::new(44, 41), small, left_ts)
                .draw(display);
        }
    }
}

/// Draw a 28x28 square pixel D6 die face with crisp 4x4 pips.
fn draw_d6_face<D: DrawTarget<Color = BinaryColor>>(display: &mut D, x: i32, y: i32, val: u32) {
    let _ = Rectangle::new(Point::new(x, y), Size::new(28, 28))
        .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
        .draw(display);
    let fill = PrimitiveStyle::with_fill(BinaryColor::On);
    let pip = |d: &mut D, px: i32, py: i32| {
        let _ = Rectangle::new(Point::new(x + px, y + py), Size::new(4, 4))
            .into_styled(fill)
            .draw(d);
    };
    let (l, m, r) = (4, 12, 20);
    let (t, c, b) = (4, 12, 20);
    match val {
        1 => pip(display, m, c),
        2 => {
            pip(display, l, t);
            pip(display, r, b);
        }
        3 => {
            pip(display, l, t);
            pip(display, m, c);
            pip(display, r, b);
        }
        4 => {
            pip(display, l, t);
            pip(display, r, t);
            pip(display, l, b);
            pip(display, r, b);
        }
        5 => {
            pip(display, l, t);
            pip(display, r, t);
            pip(display, m, c);
            pip(display, l, b);
            pip(display, r, b);
        }
        _ => {
            pip(display, l, t);
            pip(display, r, t);
            pip(display, l, c);
            pip(display, r, c);
            pip(display, l, b);
            pip(display, r, b);
        }
    }
}

/// 8 Trigrams indexed by binary `(line0 | line1<<1 | line2<<2)` where 1=Yang, 0=Yin.
const TRIGRAMS: [&str; 8] = [
    "Earth",    // 000 Kun
    "Thunder",  // 001 Zhen
    "Water",    // 010 Kan
    "Lake",     // 011 Dui
    "Mountain", // 100 Gen
    "Fire",     // 101 Li
    "Wind",     // 110 Xun
    "Heaven",   // 111 Qian
];

/// King Wen hexagram number (1..=64) indexed by `[upper_trigram][lower_trigram]`.
#[rustfmt::skip]
const KING_WEN: [[u8; 8]; 8] = [
    [ 2, 24,  7, 19, 15, 36, 46, 11], // Upper Earth (000)
    [16, 51, 40, 54, 62, 55, 32, 34], // Upper Thunder (001)
    [ 8,  3, 29, 60, 39, 63, 48,  5], // Upper Water (010)
    [45, 17, 47, 58, 31, 49, 28, 43], // Upper Lake (011)
    [23, 27,  4, 41, 52, 22, 18, 26], // Upper Mountain (100)
    [35, 21, 64, 38, 56, 30, 50, 14], // Upper Fire (101)
    [20, 42, 59, 61, 53, 37, 57,  9], // Upper Wind (110)
    [12, 25,  6, 10, 33, 13, 44,  1], // Upper Heaven (111)
];

/// All 64 King Wen I-Ching Hexagrams `(Pinyin, Short Title)`.
const HEXAGRAMS: [(&str, &str); 64] = [
    ("Qian", "Creative"),     ("Kun", "Receptive"),     ("Zhun", "Beginnings"),  ("Meng", "Youth Folly"),
    ("Xu", "Waiting"),        ("Song", "Conflict"),     ("Shi", "The Army"),     ("Bi", "Holding"),
    ("XiaoChu", "Small Tame"),("Lu", "Treading"),       ("Tai", "Peace"),        ("Pi", "Standstill"),
    ("TongRen", "Fellowship"),("DaYou", "Great Gain"),  ("Qian", "Modesty"),     ("Yu", "Enthusiasm"),
    ("Sui", "Following"),     ("Gu", "Decay/Repair"),   ("Lin", "Approach"),     ("Guan", "Contemplate"),
    ("ShiHe", "Biting Thru"), ("Bi", "Grace"),          ("Bo", "Splitting"),     ("Fu", "Return"),
    ("WuWang", "Innocence"),  ("DaChu", "Great Tame"),  ("Yi", "Nourishing"),    ("DaGuo", "Great Excess"),
    ("Kan", "The Abysmal"),   ("Li", "Clinging Fire"),  ("Xian", "Influence"),   ("Heng", "Duration"),
    ("Dun", "Retreat"),       ("DaZhuang", "Great Pwr"),("Jin", "Progress"),     ("MingYi", "Darkening"),
    ("JiaRen", "The Family"), ("Kui", "Opposition"),    ("Jian", "Obstruction"), ("Xie", "Deliverance"),
    ("Sun", "Decrease"),      ("Yi", "Increase"),       ("Guai", "Breakthru"),   ("Gou", "Coming Meet"),
    ("Cui", "Gathering"),     ("Sheng", "Pushing Up"),  ("Kun", "Oppression"),   ("Jing", "The Well"),
    ("Ge", "Revolution"),     ("Ding", "The Cauldron"), ("Zhen", "The Arousing"),("Gen", "Stillness"),
    ("Jian", "Development"),  ("GuiMei", "Marrying"),   ("Feng", "Abundance"),   ("Lu", "The Wanderer"),
    ("Xun", "The Gentle"),    ("Dui", "The Joyous"),    ("Huan", "Dispersion"),  ("Jie", "Limitation"),
    ("ZhongFu", "Inner True"),("XiaoGuo", "Small Exc"), ("JiJi", "Complete"),    ("WeiJi", "Not Yet Done"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dice_rolls_in_bounds_and_iching_casts_six_lines() {
        let ent = [0x5Au8; 32];
        let mut o = EntropyOracle::new(7, &ent);
        assert_eq!(o.mode(), OracleMode::D20);
        o.on_trigger(100_000, &ent);
        let mut t = 100_000u64;
        for _ in 0..10 {
            t += ROLL_TICK_US;
            o.tick(t, &ent);
        }
        let v = o.value().unwrap();
        assert!((1..=20).contains(&v));

        // Switch to I-Ching (D20 -> D6 -> Coin -> IChing)
        o.on_next_press();
        o.on_next_press();
        o.on_next_press();
        assert_eq!(o.mode(), OracleMode::IChing);
        for i in 0..6u64 {
            o.on_trigger(t + i * 73_123, &ent);
        }
        assert_eq!(o.yao_count(), 6);
        assert!(o.iching_index() < 64);
    }
}
