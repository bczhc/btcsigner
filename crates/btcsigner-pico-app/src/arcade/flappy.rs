//! **Flappy Bit** — Winged pixel Bitcoin bird flapping through pipes! (`no_std`, zero alloc).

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

const FRAME_MICROS: u64 = 33_333; // ~30 FPS
const FP: i32 = 16;

const BIRD_X: i32 = 28;
const BIRD_W: i32 = 13;
const BIRD_H: i32 = 10;
const GROUND_Y: i32 = 57;

const FLAP_VEL: i32 = -44; // -2.75 px/tick upward
const GRAVITY: i32 = 5; // +0.3125 px/tick^2 downward
const MAX_FALL: i32 = 56;
const PIPE_W: i32 = 12;
const PIPE_SPEED: i32 = 22; // 1.375 px/tick
const PIPE_SPACING: i32 = 54;
const MAX_PIPES: usize = 3;
const GAME_OVER_LOCKOUT: u16 = 12;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Ready,
    Playing,
    GameOver,
}

#[derive(Clone, Copy)]
struct Pipe {
    x_fp: i32,
    gap_y: i32, // top of opening
    gap_h: i32,
    passed: bool,
}

pub struct FlappyGame {
    phase: Phase,
    rng: Rng,
    bird_y_fp: i32,
    bird_vy_fp: i32,
    wing_ticks: u8,
    pipes: [Option<Pipe>; MAX_PIPES],
    ground_scroll: i32,
    score: u32,
    high_score: u32,
    spark_ttl: u8,
    lockout: u16,
    tick_count: u32,
    last_tick_us: Option<u64>,
}

impl FlappyGame {
    pub fn new(seed: u32, high_score: u32) -> Self {
        Self {
            phase: Phase::Ready,
            rng: Rng::new(seed),
            bird_y_fp: 26 * FP,
            bird_vy_fp: 0,
            wing_ticks: 0,
            pipes: [None; MAX_PIPES],
            ground_scroll: 0,
            score: 0,
            high_score,
            spark_ttl: 0,
            lockout: 0,
            tick_count: 0,
            last_tick_us: None,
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

    fn start_run(&mut self) {
        self.phase = Phase::Playing;
        self.bird_y_fp = 26 * FP;
        self.bird_vy_fp = FLAP_VEL;
        self.wing_ticks = 6;
        self.pipes = [None; MAX_PIPES];
        self.score = 0;
        self.spark_ttl = 0;
        self.lockout = 0;
        self.rng.mix(self.tick_count);
        // Seed initial 3 pipes spaced evenly across the right edge
        for i in 0..MAX_PIPES {
            let x = SCREEN_W + 18 + (i as i32) * PIPE_SPACING;
            self.pipes[i] = Some(self.make_pipe(x));
        }
    }

    fn make_pipe(&mut self, x: i32) -> Pipe {
        let gap_h = (25 - (self.score as i32 / 8)).clamp(20, 25);
        let min_top = 8;
        let max_top = GROUND_Y - gap_h - 8;
        let span = (max_top - min_top).max(1) as u32;
        let gap_y = min_top + self.rng.range(span) as i32;
        Pipe {
            x_fp: x * FP,
            gap_y,
            gap_h,
            passed: false,
        }
    }

    pub fn on_flap(&mut self) -> GameStep {
        match self.phase {
            Phase::Ready => {
                self.start_run();
                GameStep {
                    redraw: true,
                    exit: false,
                }
            }
            Phase::Playing => {
                self.bird_vy_fp = FLAP_VEL;
                self.wing_ticks = 6;
                GameStep {
                    redraw: true,
                    exit: false,
                }
            }
            Phase::GameOver => {
                if self.lockout == 0 {
                    self.start_run();
                    GameStep {
                        redraw: true,
                        exit: false,
                    }
                } else {
                    GameStep::default()
                }
            }
        }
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
            match self.phase {
                Phase::Ready => {
                    self.ground_scroll = (self.ground_scroll + 1) % 8;
                    if self.tick_count % 2 == 0 {
                        redraw = true;
                    }
                }
                Phase::GameOver => {
                    if self.lockout > 0 {
                        self.lockout -= 1;
                        if self.lockout == 0 {
                            redraw = true;
                        }
                    }
                }
                Phase::Playing => {
                    self.step_playing();
                    redraw = true;
                }
            }
        }
        GameStep {
            redraw,
            exit: false,
        }
    }

    fn step_playing(&mut self) {
        if self.wing_ticks > 0 {
            self.wing_ticks -= 1;
        }
        if self.spark_ttl > 0 {
            self.spark_ttl -= 1;
        }

        // Bird physics
        self.bird_vy_fp = (self.bird_vy_fp + GRAVITY).min(MAX_FALL);
        self.bird_y_fp += self.bird_vy_fp;
        if self.bird_y_fp < 0 {
            self.bird_y_fp = 0;
            self.bird_vy_fp = 0;
        }

        self.ground_scroll = (self.ground_scroll + 2) % 8;

        // Scroll pipes & recycle off-screen ones
        let speed = PIPE_SPEED + ((self.score as i32) / 5).min(12);
        let mut rightmost = 0;
        for p in self.pipes.iter().flatten() {
            rightmost = rightmost.max(p.x_fp / FP);
        }
        for i in 0..MAX_PIPES {
            if let Some(mut p) = self.pipes[i] {
                p.x_fp -= speed;
                let px = p.x_fp / FP;
                if !p.passed && px + PIPE_W < BIRD_X {
                    p.passed = true;
                    self.score = self.score.saturating_add(1);
                    self.spark_ttl = 6;
                    if self.score > self.high_score {
                        self.high_score = self.score;
                    }
                }
                if px + PIPE_W < -2 {
                    let next_x = (rightmost + PIPE_SPACING).max(SCREEN_W + 6);
                    rightmost = next_x;
                    self.pipes[i] = Some(self.make_pipe(next_x));
                } else {
                    self.pipes[i] = Some(p);
                }
            }
        }

        // Collision check (forgiving 2px inset hitbox)
        let by = self.bird_y_fp / FP;
        if by + BIRD_H - 1 >= GROUND_Y {
            self.bird_y_fp = (GROUND_Y - BIRD_H) * FP;
            self.crash();
            return;
        }
        let bx0 = BIRD_X + 2;
        let bx1 = BIRD_X + BIRD_W - 2;
        let by0 = by + 2;
        let by1 = by + BIRD_H - 2;
        for p in self.pipes.iter().flatten() {
            let px0 = p.x_fp / FP;
            let px1 = px0 + PIPE_W;
            if bx1 > px0 && bx0 < px1 && (by0 < p.gap_y || by1 > p.gap_y + p.gap_h) {
                self.crash();
                return;
            }
        }
    }

    fn crash(&mut self) {
        self.phase = Phase::GameOver;
        self.lockout = GAME_OVER_LOCKOUT;
        if self.score > self.high_score {
            self.high_score = self.score;
        }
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

        // Draw pipes
        for p in self.pipes.iter().flatten() {
            let px = p.x_fp / FP;
            // Top pipe body + lip
            if p.gap_y > 0 {
                let top_h = p.gap_y as u32;
                let _ = Rectangle::new(Point::new(px + 1, 0), Size::new((PIPE_W - 2) as u32, top_h))
                    .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                    .draw(display);
                if p.gap_y >= 4 {
                    let _ = Rectangle::new(
                        Point::new(px, p.gap_y - 4),
                        Size::new(PIPE_W as u32, 4),
                    )
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                    .draw(display);
                }
            }
            // Bottom pipe lip + body
            let bot_y = p.gap_y + p.gap_h;
            if bot_y < GROUND_Y {
                let bot_h = (GROUND_Y - bot_y) as u32;
                let _ = Rectangle::new(
                    Point::new(px + 1, bot_y),
                    Size::new((PIPE_W - 2) as u32, bot_h),
                )
                .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                .draw(display);
                let _ = Rectangle::new(Point::new(px, bot_y), Size::new(PIPE_W as u32, 4))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                    .draw(display);
            }
        }

        // Scrolling diagonal-striped ground
        let _ = Line::new(Point::new(0, GROUND_Y), Point::new(SCREEN_W - 1, GROUND_Y))
            .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
            .draw(display);
        if self.phase == Phase::Playing {
            for x in (0..SCREEN_W).step_by(8) {
                let gx = x - self.ground_scroll;
                for d in 0..3 {
                    draw_pixel(display, gx + d, GROUND_Y + 2 + d, BinaryColor::On);
                }
            }
        }

        // Draw Bird
        let by = if self.phase == Phase::Ready {
            26 + [0, -1, -2, -1, 0, 1, 2, 1][((self.tick_count / 3) as usize) % 8]
        } else {
            self.bird_y_fp / FP
        };
        let sprite = if self.phase == Phase::GameOver {
            &SPRITE_BIRD_DEAD
        } else if self.wing_ticks > 0 || (self.phase == Phase::Ready && (self.tick_count / 6) % 2 == 0) {
            &SPRITE_BIRD_UP
        } else {
            &SPRITE_BIRD_DN
        };
        draw_bitmap(display, BIRD_X, by, BIRD_W, sprite, BinaryColor::On);

        // Score sparkle
        if self.spark_ttl > 0 {
            draw_pixel(display, BIRD_X + 6, by - 3, BinaryColor::On);
            draw_pixel(display, BIRD_X + 10, by - 4, BinaryColor::On);
        }

        // HUD / overlays
        match self.phase {
            Phase::Ready => {
                let _ = Text::with_text_style("FLAPPY BIT", Point::new(64, 4), body, center_ts)
                    .draw(display);
                if self.high_score > 0 {
                    let mut hi = String::<12>::new();
                    let _ = write!(&mut hi, "HI {}", self.high_score);
                    let _ = Text::with_text_style(hi.as_str(), Point::new(126, 2), small, right_ts)
                        .draw(display);
                }
                let _ = Text::with_text_style("KEY / OK : FLAP", Point::new(82, 26), small, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("<BACK", Point::new(1, 56), small, left_ts)
                    .draw(display);
                let _ = Text::with_text_style("START", Point::new(64, 56), small, center_ts)
                    .draw(display);
            }
            Phase::Playing => {
                let mut sc = String::<8>::new();
                let _ = write!(&mut sc, "{}", self.score);
                let w = (sc.len() as i32 * 5 + 6).max(16);
                let x = (SCREEN_W - w) / 2;
                let _ = Rectangle::new(Point::new(x, 1), Size::new(w as u32, 11))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::Off))
                    .draw(display);
                let _ = Rectangle::new(Point::new(x, 1), Size::new(w as u32, 11))
                    .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                    .draw(display);
                let _ = Text::with_text_style(sc.as_str(), Point::new(64, 3), small, center_ts)
                    .draw(display);
            }
            Phase::GameOver => {
                let _ = Rectangle::new(Point::new(22, 12), Size::new(84, 34))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::Off))
                    .draw(display);
                let _ = Rectangle::new(Point::new(22, 12), Size::new(84, 34))
                    .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                    .draw(display);
                let _ = Rectangle::new(Point::new(24, 14), Size::new(80, 9))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                    .draw(display);
                let _ = Text::with_text_style("GAME OVER", Point::new(64, 15), inv_small, center_ts)
                    .draw(display);
                let mut sc = String::<20>::new();
                let _ = write!(&mut sc, "SCORE {:02}  HI {:02}", self.score, self.high_score);
                let _ = Text::with_text_style(sc.as_str(), Point::new(64, 27), small, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("KEY/OK RETRY", Point::new(64, 36), small, center_ts)
                    .draw(display);
                let _ = Rectangle::new(Point::new(0, 56), Size::new(SCREEN_W as u32, 8))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::Off))
                    .draw(display);
                let _ = Text::with_text_style("<BACK", Point::new(1, 56), small, left_ts)
                    .draw(display);
                let _ = Text::with_text_style("RETRY", Point::new(64, 56), small, center_ts)
                    .draw(display);
            }
        }
    }
}

/// Winged Bit Bird (13x10): Wings Up
#[rustfmt::skip]
const SPRITE_BIRD_UP: [u32; 10] = [
    0b0010001110000,
    0b0111011111000,
    0b0111111011100,
    0b0011111111111,
    0b0001111111110,
    0b0011111111111,
    0b0001111111000,
    0b0000111110000,
    0b0000010100000,
    0b0000000000000,
];

/// Winged Bit Bird (13x10): Wings Down
#[rustfmt::skip]
const SPRITE_BIRD_DN: [u32; 10] = [
    0b0000001110000,
    0b0000111111000,
    0b0001111011100,
    0b0011111111111,
    0b0111111111110,
    0b1111111111111,
    0b0110111111000,
    0b0000111110000,
    0b0000010100000,
    0b0000000000000,
];

/// Winged Bit Bird (13x10): Shocked X-eye on Game Over
#[rustfmt::skip]
const SPRITE_BIRD_DEAD: [u32; 10] = [
    0b0000001110000,
    0b0000111010000,
    0b0001111101100,
    0b0011111010111,
    0b0001111111110,
    0b0011111111111,
    0b0001111111000,
    0b0000111110000,
    0b0000010100000,
    0b0000000000000,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flap_lifts_bird_and_gravity_pulls_to_ground() {
        let mut g = FlappyGame::new(7, 0);
        assert_eq!(g.phase(), Phase::Ready);
        g.on_flap();
        assert_eq!(g.phase(), Phase::Playing);
        let y0 = g.bird_y_fp;
        let mut t = 0u64;
        g.tick(t);
        t += FRAME_MICROS;
        g.tick(t);
        assert!(g.bird_y_fp < y0, "flap should move bird upward");
        // Without flapping, bird eventually hits ground -> GameOver
        for _ in 0..80 {
            t += FRAME_MICROS;
            g.tick(t);
        }
        assert_eq!(g.phase(), Phase::GameOver);
    }
}
