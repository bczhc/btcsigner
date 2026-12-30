//! **Brick Breaker** — Classic Arkanoid-style paddle & brick crusher with 3 looping
//! stages (Classic Wall, Bitcoin `B` Fortress, Checkerboard). (`no_std`, zero alloc).

use core::fmt::Write as _;

use embedded_graphics::geometry::{Point, Size};
use embedded_graphics::mono_font::ascii::{FONT_5X8, FONT_6X10};
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Line, PrimitiveStyle, Rectangle};
use embedded_graphics::text::{Alignment, Baseline, Text, TextStyleBuilder};
use heapless::String;

use crate::arcade::{draw_pixel, GameStep, Rng, SCREEN_H, SCREEN_W};

const FRAME_MICROS: u64 = 33_333; // ~30 FPS
const FP: i32 = 16;

const HUD_H: i32 = 10;
const PADDLE_Y: i32 = 59;
const PADDLE_W: i32 = 24;
const PADDLE_H: i32 = 3;
const PADDLE_SPEED: i32 = 56; // 3.5 px/tick
const BALL_SIZE: i32 = 3;

const COLS: usize = 10;
const ROWS: usize = 5;
const BRICK_W: i32 = 11;
const BRICK_H: i32 = 4;
const BRICK_GAP: i32 = 1;
const BRICK_X0: i32 = 4;
const BRICK_Y0: i32 = 13;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Ready,
    Playing,
    Paused,
    GameOver,
}

#[derive(Clone, Copy)]
struct Spark {
    x: i32,
    y: i32,
    ttl: u8,
}

pub struct BreakoutGame {
    phase: Phase,
    rng: Rng,
    paddle_x_fp: i32,
    move_left: bool,
    move_right: bool,
    ball_x_fp: i32,
    ball_y_fp: i32,
    ball_vx_fp: i32,
    ball_vy_fp: i32,
    ball_stuck: bool,
    bricks: [[bool; COLS]; ROWS],
    stage: u8,
    lives: u8,
    score: u32,
    high_score: u32,
    spark: Option<Spark>,
    last_tick_us: Option<u64>,
}

impl BreakoutGame {
    pub fn new(seed: u32, high_score: u32) -> Self {
        let mut g = Self {
            phase: Phase::Ready,
            rng: Rng::new(seed),
            paddle_x_fp: ((SCREEN_W - PADDLE_W) / 2) * FP,
            move_left: false,
            move_right: false,
            ball_x_fp: (SCREEN_W / 2) * FP,
            ball_y_fp: (PADDLE_Y - BALL_SIZE) * FP,
            ball_vx_fp: 22,
            ball_vy_fp: -32,
            ball_stuck: true,
            bricks: [[false; COLS]; ROWS],
            stage: 1,
            lives: 3,
            score: 0,
            high_score,
            spark: None,
            last_tick_us: None,
        };
        g.load_stage(1);
        g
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

    fn load_stage(&mut self, stage: u8) {
        self.stage = stage;
        self.bricks = [[false; COLS]; ROWS];
        match (stage - 1) % 3 {
            0 => {
                // Stage 1: Classic 4-row wall
                for r in 0..4 {
                    for c in 0..COLS {
                        self.bricks[r][c] = true;
                    }
                }
            }
            1 => {
                // Stage 2: Bitcoin 'B' fortress
                #[rustfmt::skip]
                let pat: [&[u8; 10]; 5] = [
                    b".##.####..",
                    b"..###..##.",
                    b"..######..",
                    b"..###..##.",
                    b".##.####..",
                ];
                for r in 0..ROWS {
                    for c in 0..COLS {
                        self.bricks[r][c] = pat[r][c] == b'#';
                    }
                }
            }
            _ => {
                // Stage 3: Diamond & checkerboard
                for r in 0..ROWS {
                    for c in 0..COLS {
                        self.bricks[r][c] = (r + c) % 2 == 0 || r == 2;
                    }
                }
            }
        }
        self.reset_ball_on_paddle();
    }

    fn reset_ball_on_paddle(&mut self) {
        self.ball_stuck = true;
        self.paddle_x_fp = ((SCREEN_W - PADDLE_W) / 2) * FP;
        self.ball_x_fp = self.paddle_x_fp + ((PADDLE_W - BALL_SIZE) / 2) * FP;
        self.ball_y_fp = (PADDLE_Y - BALL_SIZE) * FP;
    }

    fn launch_ball(&mut self) {
        if !self.ball_stuck {
            return;
        }
        self.ball_stuck = false;
        let boost = (i32::from(self.stage.saturating_sub(1)) * 4).min(16);
        let dir = if self.rng.range(2) == 0 { 1 } else { -1 };
        self.ball_vx_fp = dir * (22 + boost / 2);
        self.ball_vy_fp = -(34 + boost);
    }

    fn start_new_game(&mut self) {
        self.phase = Phase::Playing;
        self.score = 0;
        self.lives = 3;
        self.spark = None;
        self.load_stage(1);
        self.launch_ball();
    }

    pub fn set_move(&mut self, left: bool, right: bool) {
        self.move_left = left;
        self.move_right = right;
    }

    pub fn on_back_press(&mut self) -> GameStep {
        match self.phase {
            Phase::Ready | Phase::Paused | Phase::GameOver => GameStep {
                redraw: true,
                exit: true,
            },
            Phase::Playing => GameStep::default(), // smooth left handled by set_move
        }
    }

    pub fn on_next_press(&mut self) -> GameStep {
        GameStep::default() // smooth right handled by set_move
    }

    pub fn on_launch(&mut self) -> GameStep {
        match self.phase {
            Phase::Ready | Phase::GameOver => {
                self.start_new_game();
                GameStep {
                    redraw: true,
                    exit: false,
                }
            }
            Phase::Paused => {
                self.phase = Phase::Playing;
                GameStep {
                    redraw: true,
                    exit: false,
                }
            }
            Phase::Playing => {
                if self.ball_stuck {
                    self.launch_ball();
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

    pub fn on_ok_press(&mut self) -> GameStep {
        match self.phase {
            Phase::Ready | Phase::GameOver => {
                self.start_new_game();
                GameStep {
                    redraw: true,
                    exit: false,
                }
            }
            Phase::Paused => {
                self.phase = Phase::Playing;
                GameStep {
                    redraw: true,
                    exit: false,
                }
            }
            Phase::Playing => {
                if self.ball_stuck {
                    self.launch_ball();
                } else {
                    self.phase = Phase::Paused;
                }
                GameStep {
                    redraw: true,
                    exit: false,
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

        if self.phase != Phase::Playing {
            return GameStep::default();
        }

        for _ in 0..steps {
            self.step_playing();
            if self.phase != Phase::Playing {
                break;
            }
        }
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    fn step_playing(&mut self) {
        if let Some(s) = &mut self.spark {
            if s.ttl <= 1 {
                self.spark = None;
            } else {
                s.ttl -= 1;
            }
        }

        // Paddle movement
        let min_x = 1 * FP;
        let max_x = (SCREEN_W - 1 - PADDLE_W) * FP;
        if self.move_left && !self.move_right {
            self.paddle_x_fp = (self.paddle_x_fp - PADDLE_SPEED).max(min_x);
        } else if self.move_right && !self.move_left {
            self.paddle_x_fp = (self.paddle_x_fp + PADDLE_SPEED).min(max_x);
        }

        if self.ball_stuck {
            self.ball_x_fp = self.paddle_x_fp + ((PADDLE_W - BALL_SIZE) / 2) * FP;
            self.ball_y_fp = (PADDLE_Y - BALL_SIZE) * FP;
            return;
        }

        // Move ball (sub-stepped in half-steps to avoid tunneling through bricks)
        for _ in 0..2 {
            self.ball_x_fp += self.ball_vx_fp / 2;
            self.ball_y_fp += self.ball_vy_fp / 2;

            let bx = self.ball_x_fp / FP;
            let by = self.ball_y_fp / FP;

            // Walls
            if bx <= 1 {
                self.ball_x_fp = 1 * FP;
                self.ball_vx_fp = self.ball_vx_fp.abs();
            } else if bx + BALL_SIZE >= SCREEN_W - 1 {
                self.ball_x_fp = (SCREEN_W - 1 - BALL_SIZE) * FP;
                self.ball_vx_fp = -self.ball_vx_fp.abs();
            }
            if by <= HUD_H {
                self.ball_y_fp = HUD_H * FP;
                self.ball_vy_fp = self.ball_vy_fp.abs();
            }

            // Paddle bounce
            let px = self.paddle_x_fp / FP;
            if self.ball_vy_fp > 0
                && by + BALL_SIZE >= PADDLE_Y
                && by <= PADDLE_Y + PADDLE_H
                && bx + BALL_SIZE >= px
                && bx <= px + PADDLE_W
            {
                self.ball_y_fp = (PADDLE_Y - BALL_SIZE) * FP;
                // Angle based on hit offset (-12..+12 px from paddle center)
                let offset = (bx + BALL_SIZE / 2) - (px + PADDLE_W / 2);
                let boost = (i32::from(self.stage.saturating_sub(1)) * 3).min(12);
                let vx = (offset * 4).clamp(-44, 44);
                self.ball_vx_fp = if vx.abs() < 10 {
                    if offset < 0 { -12 } else { 12 }
                } else {
                    vx
                };
                self.ball_vy_fp = -((34 + boost - (vx.abs() / 6)).max(24));
            }

            // Brick collision
            if self.hit_brick() {
                break;
            }

            // Bottom miss
            if by > SCREEN_H {
                if self.lives > 1 {
                    self.lives -= 1;
                    self.reset_ball_on_paddle();
                } else {
                    self.lives = 0;
                    self.phase = Phase::GameOver;
                }
                return;
            }
        }

        // Check stage clear
        if self.bricks.iter().all(|row| row.iter().all(|&b| !b)) {
            self.score = self.score.saturating_add(100);
            if self.score > self.high_score {
                self.high_score = self.score;
            }
            self.load_stage(self.stage.saturating_add(1));
        }
    }

    fn hit_brick(&mut self) -> bool {
        let bx = self.ball_x_fp / FP;
        let by = self.ball_y_fp / FP;
        for r in 0..ROWS {
            let ry = BRICK_Y0 + (r as i32) * (BRICK_H + BRICK_GAP);
            if by + BALL_SIZE <= ry || by >= ry + BRICK_H {
                continue;
            }
            for c in 0..COLS {
                if !self.bricks[r][c] {
                    continue;
                }
                let rx = BRICK_X0 + (c as i32) * (BRICK_W + BRICK_GAP);
                if bx + BALL_SIZE > rx && bx < rx + BRICK_W {
                    self.bricks[r][c] = false;
                    self.score = self.score.saturating_add(10);
                    if self.score > self.high_score {
                        self.high_score = self.score;
                    }
                    self.spark = Some(Spark {
                        x: rx + BRICK_W / 2,
                        y: ry + BRICK_H / 2,
                        ttl: 5,
                    });
                    // Decide horizontal vs vertical bounce
                    let overlap_l = (bx + BALL_SIZE) - rx;
                    let overlap_r = (rx + BRICK_W) - bx;
                    let overlap_t = (by + BALL_SIZE) - ry;
                    let overlap_b = (ry + BRICK_H) - by;
                    if overlap_l.min(overlap_r) < overlap_t.min(overlap_b) {
                        self.ball_vx_fp = -self.ball_vx_fp;
                    } else {
                        self.ball_vy_fp = -self.ball_vy_fp;
                    }
                    return true;
                }
            }
        }
        false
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

        // Top HUD
        let mut hud = String::<18>::new();
        let _ = write!(&mut hud, "S{} {:04}", self.stage, self.score.min(9999));
        let _ = Text::with_text_style(hud.as_str(), Point::new(2, 1), small, left_ts).draw(display);

        // Lives dots on top right
        for i in 0..3u8 {
            let lx = SCREEN_W - 18 + (i as i32) * 5;
            let st = if i < self.lives {
                PrimitiveStyle::with_fill(BinaryColor::On)
            } else {
                PrimitiveStyle::with_stroke(BinaryColor::On, 1)
            };
            let _ = Rectangle::new(Point::new(lx, 3), Size::new(3, 3))
                .into_styled(st)
                .draw(display);
        }

        // Playfield border (top + left + right)
        let _ = Line::new(Point::new(0, HUD_H - 1), Point::new(SCREEN_W - 1, HUD_H - 1))
            .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
            .draw(display);
        let _ = Line::new(Point::new(0, HUD_H - 1), Point::new(0, SCREEN_H - 1))
            .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
            .draw(display);
        let _ = Line::new(
            Point::new(SCREEN_W - 1, HUD_H - 1),
            Point::new(SCREEN_W - 1, SCREEN_H - 1),
        )
        .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
        .draw(display);

        // Bricks (alternate filled & hollow rows for retro texture!)
        for r in 0..ROWS {
            let ry = BRICK_Y0 + (r as i32) * (BRICK_H + BRICK_GAP);
            let style = if r % 2 == 0 {
                PrimitiveStyle::with_fill(BinaryColor::On)
            } else {
                PrimitiveStyle::with_stroke(BinaryColor::On, 1)
            };
            for c in 0..COLS {
                if self.bricks[r][c] {
                    let rx = BRICK_X0 + (c as i32) * (BRICK_W + BRICK_GAP);
                    let _ = Rectangle::new(Point::new(rx, ry), Size::new(BRICK_W as u32, BRICK_H as u32))
                        .into_styled(style)
                        .draw(display);
                }
            }
        }

        // Shatter spark
        if let Some(s) = self.spark {
            let d = (6 - s.ttl) as i32;
            for (dx, dy) in [(-d, -d), (d, -d), (-d, d), (d, d)] {
                draw_pixel(display, s.x + dx, s.y + dy, BinaryColor::On);
            }
        }

        // Paddle & Ball
        let px = self.paddle_x_fp / FP;
        let _ = Rectangle::new(Point::new(px, PADDLE_Y), Size::new(PADDLE_W as u32, PADDLE_H as u32))
            .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
            .draw(display);
        let _ = Rectangle::new(
            Point::new(self.ball_x_fp / FP, self.ball_y_fp / FP),
            Size::new(BALL_SIZE as u32, BALL_SIZE as u32),
        )
        .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
        .draw(display);

        // Overlays
        match self.phase {
            Phase::Ready => {
                let _ = Rectangle::new(Point::new(10, 35), Size::new(108, 20))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::Off))
                    .draw(display);
                let _ = Rectangle::new(Point::new(10, 35), Size::new(108, 20))
                    .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                    .draw(display);
                let _ = Text::with_text_style("BRICK BREAKER", Point::new(64, 37), body, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("<L  OK:GO/PAUSE  R>", Point::new(64, 46), small, center_ts)
                    .draw(display);
            }
            Phase::Paused => {
                let _ = Rectangle::new(Point::new(22, 24), Size::new(84, 24))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::Off))
                    .draw(display);
                let _ = Rectangle::new(Point::new(22, 24), Size::new(84, 24))
                    .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                    .draw(display);
                let _ = Text::with_text_style("PAUSED", Point::new(64, 27), body, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("<EXIT   OK:GO", Point::new(64, 38), small, center_ts)
                    .draw(display);
            }
            Phase::GameOver => {
                let _ = Rectangle::new(Point::new(18, 20), Size::new(92, 32))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::Off))
                    .draw(display);
                let _ = Rectangle::new(Point::new(18, 20), Size::new(92, 32))
                    .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                    .draw(display);
                let _ = Rectangle::new(Point::new(20, 22), Size::new(88, 9))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                    .draw(display);
                let _ = Text::with_text_style("GAME OVER", Point::new(64, 23), inv_small, center_ts)
                    .draw(display);
                let mut sc = String::<20>::new();
                let _ = write!(&mut sc, "SC:{}  HI:{}", self.score, self.high_score);
                let _ = Text::with_text_style(sc.as_str(), Point::new(64, 34), small, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("<BACK  OK:RETRY", Point::new(64, 43), small, center_ts)
                    .draw(display);
            }
            Phase::Playing => {
                if self.ball_stuck {
                    let _ = Text::with_text_style("OK/KEY:LAUNCH", Point::new(64, 44), small, center_ts)
                        .draw(display);
                }
            }
        }
        let _ = right_ts;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ball_launches_moves_and_pauses_cleanly() {
        let mut g = BreakoutGame::new(11, 0);
        assert_eq!(g.phase(), Phase::Ready);
        g.on_ok_press();
        assert_eq!(g.phase(), Phase::Playing);
        assert!(!g.ball_stuck);
        let y0 = g.ball_y_fp;
        let mut t = 0u64;
        g.tick(t);
        t += FRAME_MICROS;
        g.tick(t);
        assert!(g.ball_y_fp < y0, "ball should travel upward");
        // OK pauses, then BACK exits
        g.on_ok_press();
        assert_eq!(g.phase(), Phase::Paused);
        assert!(g.on_back_press().exit);
    }

    #[test]
    fn ball_bounces_upward_off_paddle() {
        let mut g = BreakoutGame::new(11, 0);
        g.on_ok_press();
        // Position ball just above the paddle moving downward
        g.ball_x_fp = g.paddle_x_fp + (PADDLE_W / 2) * FP;
        g.ball_y_fp = (PADDLE_Y - BALL_SIZE) * FP;
        g.ball_vx_fp = 12;
        g.ball_vy_fp = 32;
        let mut t = 0u64;
        g.tick(t);
        t += FRAME_MICROS;
        g.tick(t);
        assert!(
            g.ball_vy_fp < 0,
            "ball must bounce upward off paddle, got vy={}",
            g.ball_vy_fp
        );
        assert_eq!(g.lives, 3);
    }
}
