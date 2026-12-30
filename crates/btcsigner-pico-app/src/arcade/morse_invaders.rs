//! **Morse Invaders** — Tap International Morse code on the straight key to blast
//! descending UFO pods with a laser turret! (`no_std`, zero alloc).

use core::fmt::Write as _;

use embedded_graphics::geometry::{Point, Size};
use embedded_graphics::mono_font::ascii::{FONT_5X8, FONT_6X10};
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Line, PrimitiveStyle, Rectangle};
use embedded_graphics::text::{Alignment, Baseline, Text, TextStyleBuilder};
use heapless::String;

use crate::arcade::{draw_bitmap, draw_pixel, GameStep, Rng, SCREEN_W};
use crate::debouncer::{Action, Debouncer};
use crate::keyer::{KeyEvent, Keyer};
use crate::morse;

const FRAME_MICROS: u64 = 33_333; // ~30 FPS
const FP: i32 = 16;
const MAX_INVADERS: usize = 5;
const SHIELD_Y: i32 = 51;
const TURRET_X: i32 = 64;
const TURRET_Y: i32 = 52;
const WPM: f64 = 20.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Ready,
    Playing,
    GameOver,
}

#[derive(Clone, Copy)]
struct Invader {
    x: i32,
    y_fp: i32,
    ch: char,
    speed_fp: i32,
}

#[derive(Clone, Copy)]
struct LaserFx {
    target_x: i32,
    target_y: i32,
    ttl: u8,
}

pub struct MorseInvaders {
    phase: Phase,
    rng: Rng,
    invaders: [Option<Invader>; MAX_INVADERS],
    laser: Option<LaserFx>,
    miss_flash: u8,
    score: u32,
    high_score: u32,
    combo: u32,
    kills: u32,
    lives: u8,
    show_hints: bool,
    spawn_ticks: u16,
    tick_count: u32,
    last_tick_us: Option<u64>,
    keyer: Keyer,
    deb: Debouncer,
    seq: String<8>,
    last_decoded: Option<char>,
}

impl MorseInvaders {
    pub fn new(seed: u32, high_score: u32) -> Self {
        Self {
            phase: Phase::Ready,
            rng: Rng::new(seed),
            invaders: [None; MAX_INVADERS],
            laser: None,
            miss_flash: 0,
            score: 0,
            high_score,
            combo: 0,
            kills: 0,
            lives: 3,
            show_hints: true,
            spawn_ticks: 10,
            tick_count: 0,
            last_tick_us: None,
            keyer: Keyer::new(WPM),
            deb: Debouncer::new(),
            seq: String::new(),
            last_decoded: None,
        }
    }

    pub fn phase(&self) -> Phase {
        self.phase
    }

    pub fn score(&self) -> u32 {
        self.score
    }

    pub fn high_score(&self) -> u32 {
        self.high_score
    }

    fn start(&mut self) {
        self.phase = Phase::Playing;
        self.invaders = [None; MAX_INVADERS];
        self.laser = None;
        self.miss_flash = 0;
        self.score = 0;
        self.combo = 0;
        self.kills = 0;
        self.lives = 3;
        self.spawn_ticks = 6;
        self.seq.clear();
        self.last_decoded = None;
        self.keyer = Keyer::new(WPM);
        self.deb = Debouncer::new();
        self.spawn_one();
    }

    fn wave(&self) -> u32 {
        1 + self.kills / 8
    }

    pub fn on_ok_press(&mut self) -> GameStep {
        match self.phase {
            Phase::Ready | Phase::GameOver => {
                self.start();
                GameStep {
                    redraw: true,
                    exit: false,
                }
            }
            Phase::Playing => {
                self.show_hints = !self.show_hints;
                GameStep {
                    redraw: true,
                    exit: false,
                }
            }
        }
    }

    pub fn on_next_press(&mut self) -> GameStep {
        if self.phase == Phase::Playing && !self.seq.is_empty() {
            self.seq.clear();
            return GameStep {
                redraw: true,
                exit: false,
            };
        }
        GameStep::default()
    }

    pub fn tick_morse(&mut self, pressed: bool, now_us: u64, gap_units: u8) -> GameStep {
        self.keyer.char_space_units = u64::from(gap_units);
        self.keyer.word_space_units = u64::from(gap_units);

        if let Some(act) = self.deb.poll(now_us, pressed) {
            match act {
                Action::Down => {
                    if self.phase != Phase::Playing {
                        self.start();
                        return GameStep {
                            redraw: true,
                            exit: false,
                        };
                    }
                    self.keyer.set_pressed(true, now_us);
                }
                Action::Up => {
                    self.keyer.set_pressed(false, now_us);
                }
            }
        }

        if self.phase != Phase::Playing {
            return GameStep::default();
        }

        let mut redraw = false;
        for ev in self.keyer.tick(now_us) {
            match ev {
                KeyEvent::Dit => {
                    let _ = self.seq.push('.');
                    redraw = true;
                }
                KeyEvent::Dah => {
                    let _ = self.seq.push('-');
                    redraw = true;
                }
                KeyEvent::CharSpace | KeyEvent::WordSpace => {
                    if !self.seq.is_empty() {
                        self.fire_seq();
                        redraw = true;
                    }
                }
            }
        }
        GameStep {
            redraw,
            exit: false,
        }
    }

    fn fire_seq(&mut self) {
        let decoded = morse::lookup(self.seq.as_str());
        self.seq.clear();
        let Some(ch) = decoded else {
            self.combo = 0;
            self.miss_flash = 8;
            return;
        };
        self.last_decoded = Some(ch);
        let upper = ch.to_ascii_uppercase();

        // Target the lowest (most urgent) matching invader
        let mut best: Option<(usize, i32)> = None;
        for (i, slot) in self.invaders.iter().enumerate() {
            if let Some(inv) = slot {
                if inv.ch == upper {
                    if best.is_none_or(|(_, by)| inv.y_fp > by) {
                        best = Some((i, inv.y_fp));
                    }
                }
            }
        }

        if let Some((idx, _)) = best {
            let inv = self.invaders[idx].take().unwrap();
            self.laser = Some(LaserFx {
                target_x: inv.x + 6,
                target_y: inv.y_fp / FP + 6,
                ttl: 7,
            });
            self.kills += 1;
            self.combo += 1;
            let mult = if self.show_hints { 1 } else { 2 };
            let pts = (10 + self.combo.min(10) * 2) * mult;
            self.score = self.score.saturating_add(pts);
            if self.score > self.high_score {
                self.high_score = self.score;
            }
            // Keep action brisk: if sky is empty, spawn next invader soon
            if self.invaders.iter().all(|s| s.is_none()) {
                self.spawn_ticks = self.spawn_ticks.min(12);
            }
        } else {
            self.combo = 0;
            self.miss_flash = 8;
        }
    }

    fn pick_char(&mut self) -> char {
        // Wave 1: classic easy 1-2 element letters; Wave 2: full A-Z; Wave 3+: A-Z + 0-9
        let pool: &[u8] = match self.wave() {
            1 => b"ETAIMNSO",
            2 => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            _ => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
        };
        let mut ch = pool[self.rng.range(pool.len() as u32) as usize] as char;
        // Avoid duplicating an already-on-screen letter when possible
        for _ in 0..4 {
            if !self
                .invaders
                .iter()
                .flatten()
                .any(|inv| inv.ch == ch)
            {
                break;
            }
            ch = pool[self.rng.range(pool.len() as u32) as usize] as char;
        }
        ch
    }

    fn spawn_one(&mut self) {
        let Some(idx) = self.invaders.iter().position(|s| s.is_none()) else {
            return;
        };
        let ch = self.pick_char();
        // Pick an X lane (6 lanes across 128 px) without overlapping top invaders
        let mut x = 6 + (self.rng.range(6) as i32) * 19;
        for _ in 0..5 {
            let clash = self
                .invaders
                .iter()
                .flatten()
                .any(|inv| (inv.x - x).abs() < 16 && inv.y_fp < 24 * FP);
            if !clash {
                break;
            }
            x = 6 + (self.rng.range(6) as i32) * 19;
        }
        let base_speed = 2 + (self.wave().min(8) as i32); // 3..10 subpixels/tick (~6..19 px/s)
        self.invaders[idx] = Some(Invader {
            x,
            y_fp: 10 * FP,
            ch,
            speed_fp: base_speed,
        });
    }

    pub fn tick(&mut self, now_us: u64) -> GameStep {
        let Some(last) = self.last_tick_us else {
            self.last_tick_us = Some(now_us);
            return GameStep::default();
        };
        let elapsed = now_us.saturating_sub(last);
        if elapsed < FRAME_MICROS {
            return GameStep::default();
        }
        let steps = (elapsed / FRAME_MICROS).min(3) as u32;
        self.last_tick_us = Some(if elapsed > FRAME_MICROS * 4 {
            now_us
        } else {
            last + u64::from(steps) * FRAME_MICROS
        });

        let mut redraw = false;
        for _ in 0..steps {
            self.tick_count = self.tick_count.wrapping_add(1);
            if self.phase != Phase::Playing {
                if self.phase == Phase::Ready && self.tick_count % 6 == 0 {
                    redraw = true;
                }
                continue;
            }

            redraw = true;
            if let Some(l) = &mut self.laser {
                if l.ttl <= 1 {
                    self.laser = None;
                } else {
                    l.ttl -= 1;
                }
            }
            if self.miss_flash > 0 {
                self.miss_flash -= 1;
            }

            // Descend invaders
            for slot in self.invaders.iter_mut() {
                if let Some(inv) = slot {
                    inv.y_fp += inv.speed_fp;
                    if inv.y_fp / FP + 11 >= SHIELD_Y {
                        *slot = None;
                        self.combo = 0;
                        self.miss_flash = 10;
                        if self.lives > 1 {
                            self.lives -= 1;
                        } else {
                            self.lives = 0;
                            self.phase = Phase::GameOver;
                            break;
                        }
                    }
                }
            }
            if self.phase != Phase::Playing {
                break;
            }

            // Spawn timer
            if self.spawn_ticks > 0 {
                self.spawn_ticks -= 1;
            } else {
                self.spawn_one();
                let wave = self.wave().min(10) as u16;
                self.spawn_ticks = 92u16.saturating_sub(wave * 6).max(32);
            }
        }

        GameStep {
            redraw,
            exit: false,
        }
    }

    fn lowest_invader(&self) -> Option<&Invader> {
        self.invaders
            .iter()
            .flatten()
            .max_by_key(|inv| inv.y_fp)
    }

    pub fn render<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let _ = display.clear(BinaryColor::Off);
        let small = MonoTextStyle::new(&FONT_5X8, BinaryColor::On);
        let inv_small = MonoTextStyle::new(&FONT_5X8, BinaryColor::Off);
        let body = MonoTextStyle::new(&FONT_6X10, BinaryColor::On);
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

        // Top HUD bar (y=0..9)
        let mut score_s = String::<16>::new();
        let _ = write!(&mut score_s, "{:04} W{}", self.score.min(9999), self.wave());
        let _ = Text::with_text_style(score_s.as_str(), Point::new(2, 1), small, left_ts).draw(display);

        if self.combo >= 2 && self.phase == Phase::Playing {
            let mut cs = String::<8>::new();
            let _ = write!(&mut cs, "x{}", self.combo);
            let _ = Text::with_text_style(cs.as_str(), Point::new(66, 1), small, center_ts)
                .draw(display);
        }

        // Lives (3 pixel hearts on top right)
        for i in 0..3u8 {
            let hx = SCREEN_W - 26 + (i as i32) * 8;
            if i < self.lives {
                draw_bitmap(display, hx, 1, 7, &SPRITE_HEART_FULL, BinaryColor::On);
            } else {
                draw_bitmap(display, hx, 1, 7, &SPRITE_HEART_EMPTY, BinaryColor::On);
            }
        }
        let _ = Line::new(Point::new(0, 9), Point::new(SCREEN_W - 1, 9))
            .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
            .draw(display);

        // Ready screen
        if self.phase == Phase::Ready {
            let _ = Text::with_text_style("MORSE INVADERS", Point::new(64, 14), body, center_ts)
                .draw(display);
            // Animated UFO showcase
            let bob = if (self.tick_count / 12) % 2 == 0 { 0 } else { 1 };
            draw_bitmap(display, 26, 27 + bob, 13, &SPRITE_UFO, BinaryColor::On);
            draw_bitmap(display, 89, 28 - bob, 13, &SPRITE_UFO, BinaryColor::On);
            let _ = Text::with_text_style("Tap Morse to ZAP!", Point::new(64, 30), small, center_ts)
                .draw(display);
            let _ = Text::with_text_style("OK:Hint  NXT:Clr", Point::new(64, 41), small, center_ts)
                .draw(display);
            let _ = Line::new(Point::new(0, 54), Point::new(SCREEN_W - 1, 54))
                .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                .draw(display);
            let _ = Text::with_text_style("<BACK", Point::new(1, 56), small, left_ts).draw(display);
            let _ = Text::with_text_style("START", Point::new(64, 56), small, center_ts).draw(display);
            return;
        }

        // Shield horizon line & turret
        let _ = Line::new(Point::new(0, SHIELD_Y), Point::new(SCREEN_W - 1, SHIELD_Y))
            .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
            .draw(display);
        draw_bitmap(display, TURRET_X - 5, TURRET_Y - 4, 11, &SPRITE_TURRET, BinaryColor::On);

        // Draw active invaders (UFO cap + crisp letter pod)
        for inv in self.invaders.iter().flatten() {
            let iy = inv.y_fp / FP;
            draw_bitmap(display, inv.x, iy, 13, &SPRITE_UFO_TOP, BinaryColor::On);
            let mut ch_buf = [0u8; 4];
            let s = inv.ch.encode_utf8(&mut ch_buf);
            let _ = Text::with_text_style(s, Point::new(inv.x + 6, iy + 3), small, center_ts)
                .draw(display);
        }

        // Draw laser beam & spark explosion
        if let Some(l) = self.laser {
            let _ = Line::new(Point::new(TURRET_X, TURRET_Y - 4), Point::new(l.target_x, l.target_y))
                .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                .draw(display);
            let r = (8 - l.ttl) as i32;
            for (dx, dy) in [(-r, -r), (r, -r), (-r, r), (r, r), (0, -r - 1), (0, r + 1)] {
                draw_pixel(display, l.target_x + dx, l.target_y + dy, BinaryColor::On);
            }
        }

        // Bottom console bar (y=55..63): live Morse buffer + optional target hint
        if self.phase == Phase::Playing {
            let mut left_s = String::<12>::new();
            if self.miss_flash > 0 {
                let _ = left_s.push_str("!MISS!");
            } else if !self.seq.is_empty() {
                let _ = left_s.push_str(self.seq.as_str());
            } else if self.keyer.is_key_on() {
                let _ = left_s.push_str("*");
            } else {
                let _ = left_s.push_str("<BACK");
            }
            let _ = Text::with_text_style(left_s.as_str(), Point::new(1, 55), small, left_ts)
                .draw(display);

            if self.show_hints {
                if let Some(lowest) = self.lowest_invader() {
                    if let Some(code) = morse::encode(lowest.ch) {
                        let mut h = String::<12>::new();
                        let _ = write!(&mut h, "{}:{}", lowest.ch, code);
                        let _ = Text::with_text_style(
                            h.as_str(),
                            Point::new(SCREEN_W - 1, 55),
                            small,
                            right_ts,
                        )
                        .draw(display);
                    }
                }
            } else {
                let _ = Text::with_text_style(
                    "2x PRO",
                    Point::new(SCREEN_W - 1, 55),
                    small,
                    right_ts,
                )
                .draw(display);
            }
        } else {
            // Game Over overlay
            let _ = Rectangle::new(Point::new(20, 14), Size::new(88, 32))
                .into_styled(PrimitiveStyle::with_fill(BinaryColor::Off))
                .draw(display);
            let _ = Rectangle::new(Point::new(20, 14), Size::new(88, 32))
                .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                .draw(display);
            let _ = Rectangle::new(Point::new(22, 16), Size::new(84, 9))
                .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                .draw(display);
            let _ = Text::with_text_style("GAME OVER", Point::new(64, 17), inv_small, center_ts)
                .draw(display);
            let mut hi_s = String::<20>::new();
            let _ = write!(&mut hi_s, "SC:{} HI:{}", self.score, self.high_score);
            let _ = Text::with_text_style(hi_s.as_str(), Point::new(64, 29), small, center_ts)
                .draw(display);
            let _ = Text::with_text_style("OK/KEY:RETRY", Point::new(64, 38), small, center_ts)
                .draw(display);
            let _ = Text::with_text_style("<BACK", Point::new(1, 55), small, left_ts).draw(display);
            let _ = Text::with_text_style("RETRY", Point::new(64, 55), small, center_ts).draw(display);
        }
    }
}

#[rustfmt::skip]
const SPRITE_UFO: [u32; 7] = [
    0b0000111110000,
    0b0011111111100,
    0b0110110110110,
    0b1111111111111,
    0b0011100011100,
    0b0010000000100,
    0b0100000000010,
];

#[rustfmt::skip]
const SPRITE_UFO_TOP: [u32; 3] = [
    0b0001111111000,
    0b0111111111110,
    0b1000000000001,
];

#[rustfmt::skip]
const SPRITE_TURRET: [u32; 5] = [
    0b00000100000,
    0b00001110000,
    0b00111111100,
    0b11111111111,
    0b11111111111,
];

#[rustfmt::skip]
const SPRITE_HEART_FULL: [u32; 6] = [
    0b0110110,
    0b1111111,
    0b1111111,
    0b0111110,
    0b0011100,
    0b0001000,
];

#[rustfmt::skip]
const SPRITE_HEART_EMPTY: [u32; 6] = [
    0b0110110,
    0b1001001,
    0b1000001,
    0b0100010,
    0b0010100,
    0b0001000,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn morse_fire_zaps_matching_invader_and_scores() {
        let mut g = MorseInvaders::new(123, 0);
        g.on_ok_press();
        assert_eq!(g.phase(), Phase::Playing);
        // Place an 'E' (.) invader on screen
        g.invaders[0] = Some(Invader {
            x: 40,
            y_fp: 20 * FP,
            ch: 'E',
            speed_fp: 2,
        });
        // Tap a single dit (60 ms) then wait past char gap (600 ms)
        let mut t = 100_000u64;
        g.tick_morse(true, t, 8);
        t += 25_000;
        g.tick_morse(true, t, 8); // debounced Down
        t += 60_000;
        g.tick_morse(false, t, 8);
        t += 25_000;
        g.tick_morse(false, t, 8); // debounced Up -> Dit
        t += 600_000;
        g.tick_morse(false, t, 8); // CharSpace -> fires 'e'
        assert!(g.score() > 0);
        assert!(g.invaders[0].is_none());
    }
}
