//! **Snake** — Classic Nokia-style arcade snake with snappy 2-button relative steering
//! (`BACK` = Turn Left, `NEXT` = Turn Right), Morse Turbo Boost, and timed bonus gems!
//! (`no_std`, zero alloc).

use core::fmt::Write as _;

use embedded_graphics::geometry::{Point, Size};
use embedded_graphics::mono_font::ascii::{FONT_5X8, FONT_6X10};
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{PrimitiveStyle, Rectangle};
use embedded_graphics::text::{Alignment, Baseline, Text, TextStyleBuilder};
use heapless::{String, Vec};

use crate::arcade::{draw_pixel, GameStep, Rng, SCREEN_W};

const GRID_W: i32 = 30;
const GRID_H: i32 = 12;
const CELL: i32 = 4;
const ARENA_X: i32 = 4;
const ARENA_Y: i32 = 12;
const MAX_SNAKE: usize = (GRID_W * GRID_H) as usize;

const BASE_STEP_US: u64 = 155_000;
const MIN_STEP_US: u64 = 75_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Ready,
    Playing,
    Paused,
    GameOver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dir {
    Up,
    Right,
    Down,
    Left,
}

impl Dir {
    fn turn_left(self) -> Self {
        match self {
            Self::Up => Self::Left,
            Self::Left => Self::Down,
            Self::Down => Self::Right,
            Self::Right => Self::Up,
        }
    }

    fn turn_right(self) -> Self {
        match self {
            Self::Up => Self::Right,
            Self::Right => Self::Down,
            Self::Down => Self::Left,
            Self::Left => Self::Up,
        }
    }

    fn delta(self) -> (i32, i32) {
        match self {
            Self::Up => (0, -1),
            Self::Right => (1, 0),
            Self::Down => (0, 1),
            Self::Left => (-1, 0),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Cell {
    x: i8,
    y: i8,
}

pub struct SnakeGame {
    phase: Phase,
    rng: Rng,
    body: Vec<Cell, MAX_SNAKE>,
    dir: Dir,
    /// Queued relative turns (-1 = left, +1 = right), max 2 buffered so rapid U-turns feel crisp.
    turn_queue: Vec<i8, 2>,
    food: Cell,
    bonus: Option<(Cell, u8)>,
    apples_eaten: u32,
    score: u32,
    high_score: u32,
    turbo: bool,
    pulse_tick: u32,
    last_step_us: Option<u64>,
}

impl SnakeGame {
    pub fn new(seed: u32, high_score: u32) -> Self {
        let mut g = Self {
            phase: Phase::Ready,
            rng: Rng::new(seed),
            body: Vec::new(),
            dir: Dir::Right,
            turn_queue: Vec::new(),
            food: Cell { x: 20, y: 6 },
            bonus: None,
            apples_eaten: 0,
            score: 0,
            high_score,
            turbo: false,
            pulse_tick: 0,
            last_step_us: None,
        };
        g.reset_board();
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

    fn reset_board(&mut self) {
        self.body.clear();
        let _ = self.body.push(Cell { x: 10, y: 6 });
        let _ = self.body.push(Cell { x: 9, y: 6 });
        let _ = self.body.push(Cell { x: 8, y: 6 });
        let _ = self.body.push(Cell { x: 7, y: 6 });
        self.dir = Dir::Right;
        self.turn_queue.clear();
        self.bonus = None;
        self.apples_eaten = 0;
        self.score = 0;
        self.food = self.spawn_free_cell();
    }

    fn spawn_free_cell(&mut self) -> Cell {
        for _ in 0..80 {
            let c = Cell {
                x: self.rng.range(GRID_W as u32) as i8,
                y: self.rng.range(GRID_H as u32) as i8,
            };
            if !self.body.contains(&c) && self.bonus.is_none_or(|(b, _)| b != c) {
                return c;
            }
        }
        // Fallback linear scan
        for y in 0..GRID_H as i8 {
            for x in 0..GRID_W as i8 {
                let c = Cell { x, y };
                if !self.body.contains(&c) {
                    return c;
                }
            }
        }
        Cell { x: 0, y: 0 }
    }

    pub fn set_turbo(&mut self, turbo: bool) {
        self.turbo = turbo;
    }

    pub fn on_morse_press(&mut self) -> GameStep {
        if matches!(self.phase, Phase::Ready | Phase::GameOver) {
            self.reset_board();
            self.phase = Phase::Playing;
            self.last_step_us = None;
            return GameStep {
                redraw: true,
                exit: false,
            };
        }
        GameStep::default()
    }

    pub fn on_back_press(&mut self) -> GameStep {
        match self.phase {
            Phase::Ready | Phase::Paused | Phase::GameOver => GameStep {
                redraw: true,
                exit: true,
            },
            Phase::Playing => {
                let _ = self.turn_queue.push(-1);
                GameStep::default()
            }
        }
    }

    pub fn on_next_press(&mut self) -> GameStep {
        if self.phase == Phase::Playing {
            let _ = self.turn_queue.push(1);
        }
        GameStep::default()
    }

    pub fn on_ok_press(&mut self) -> GameStep {
        match self.phase {
            Phase::Ready | Phase::GameOver => {
                self.reset_board();
                self.phase = Phase::Playing;
                self.last_step_us = None;
                GameStep {
                    redraw: true,
                    exit: false,
                }
            }
            Phase::Playing => {
                self.phase = Phase::Paused;
                GameStep {
                    redraw: true,
                    exit: false,
                }
            }
            Phase::Paused => {
                self.phase = Phase::Playing;
                self.last_step_us = None;
                GameStep {
                    redraw: true,
                    exit: false,
                }
            }
        }
    }

    fn step_interval_us(&self) -> u64 {
        let speed_up = u64::from(self.apples_eaten.min(20)) * 3_500;
        let base = BASE_STEP_US.saturating_sub(speed_up).max(MIN_STEP_US);
        if self.turbo {
            (base / 2).max(45_000)
        } else {
            base
        }
    }

    pub fn tick(&mut self, now_us: u64) -> GameStep {
        if self.phase != Phase::Playing {
            return GameStep::default();
        }
        let Some(last) = self.last_step_us else {
            self.last_step_us = Some(now_us);
            return GameStep::default();
        };
        let interval = self.step_interval_us();
        if now_us.saturating_sub(last) < interval {
            return GameStep::default();
        }
        self.last_step_us = Some(now_us);
        self.pulse_tick = self.pulse_tick.wrapping_add(1);
        self.step_snake();
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    fn step_snake(&mut self) {
        if !self.turn_queue.is_empty() {
            let turn = self.turn_queue.remove(0);
            self.dir = if turn < 0 {
                self.dir.turn_left()
            } else {
                self.dir.turn_right()
            };
        }

        let head = self.body[0];
        let (dx, dy) = self.dir.delta();
        let nx = i32::from(head.x) + dx;
        let ny = i32::from(head.y) + dy;

        // Wall collision
        if !(0..GRID_W).contains(&nx) || !(0..GRID_H).contains(&ny) {
            self.phase = Phase::GameOver;
            return;
        }
        let next = Cell {
            x: nx as i8,
            y: ny as i8,
        };

        let ate_food = next == self.food;
        let ate_bonus = self.bonus.is_some_and(|(b, _)| b == next);

        // Self collision (tail vacates unless growing)
        let check_len = if ate_food || ate_bonus {
            self.body.len()
        } else {
            self.body.len().saturating_sub(1)
        };
        if self.body[..check_len].contains(&next) {
            self.phase = Phase::GameOver;
            return;
        }

        // Advance snake body
        if !ate_food && !ate_bonus {
            self.body.pop();
        }
        if self.body.insert(0, next).is_err() {
            // Board completely full — legendary victory!
            self.phase = Phase::GameOver;
            return;
        }

        if ate_food {
            self.apples_eaten += 1;
            self.score = self.score.saturating_add(10);
            self.food = self.spawn_free_cell();
            if self.apples_eaten % 5 == 0 && self.bonus.is_none() {
                let b = self.spawn_free_cell();
                self.bonus = Some((b, 35));
            }
        }
        if ate_bonus {
            self.bonus = None;
            self.score = self.score.saturating_add(50);
        }
        if let Some((b, ttl)) = self.bonus {
            if ttl <= 1 {
                self.bonus = None;
            } else {
                self.bonus = Some((b, ttl - 1));
            }
        }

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

        // Top HUD
        let mut sc = String::<14>::new();
        let _ = write!(&mut sc, "SC:{:04}", self.score.min(9999));
        let _ = Text::with_text_style(sc.as_str(), Point::new(4, 1), small, left_ts).draw(display);

        if let Some((_, ttl)) = self.bonus {
            // Shrinking bonus countdown bar in center HUD
            let bw = (u32::from(ttl) * 26) / 35;
            let _ = Rectangle::new(Point::new(50, 3), Size::new(28, 5))
                .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                .draw(display);
            if bw > 0 {
                let _ = Rectangle::new(Point::new(51, 4), Size::new(bw, 3))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                    .draw(display);
            }
        } else if self.turbo && self.phase == Phase::Playing {
            let _ = Text::with_text_style("TURBO", Point::new(64, 1), small, center_ts)
                .draw(display);
        }

        let mut hi = String::<14>::new();
        let _ = write!(&mut hi, "HI:{:04}", self.high_score.min(9999));
        let _ = Text::with_text_style(hi.as_str(), Point::new(SCREEN_W - 4, 1), small, right_ts)
            .draw(display);

        // Arena frame
        let _ = Rectangle::new(
            Point::new(ARENA_X - 1, ARENA_Y - 1),
            Size::new((GRID_W * CELL + 2) as u32, (GRID_H * CELL + 2) as u32),
        )
        .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
        .draw(display);

        // Pulsing apple
        let fx = ARENA_X + i32::from(self.food.x) * CELL;
        let fy = ARENA_Y + i32::from(self.food.y) * CELL;
        if self.pulse_tick % 2 == 0 {
            draw_pixel(display, fx + 1, fy, BinaryColor::On);
            draw_pixel(display, fx + 2, fy, BinaryColor::On);
            draw_pixel(display, fx, fy + 1, BinaryColor::On);
            draw_pixel(display, fx + 3, fy + 1, BinaryColor::On);
            draw_pixel(display, fx, fy + 2, BinaryColor::On);
            draw_pixel(display, fx + 3, fy + 2, BinaryColor::On);
            draw_pixel(display, fx + 1, fy + 3, BinaryColor::On);
            draw_pixel(display, fx + 2, fy + 3, BinaryColor::On);
        } else {
            let _ = Rectangle::new(Point::new(fx + 1, fy + 1), Size::new(2, 2))
                .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                .draw(display);
        }

        // Bonus diamond gem
        if let Some((b, _)) = self.bonus {
            let bx = ARENA_X + i32::from(b.x) * CELL;
            let by = ARENA_Y + i32::from(b.y) * CELL;
            let _ = Rectangle::new(Point::new(bx, by), Size::new(4, 4))
                .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                .draw(display);
            draw_pixel(display, bx, by, BinaryColor::Off);
            draw_pixel(display, bx + 3, by, BinaryColor::Off);
            draw_pixel(display, bx, by + 3, BinaryColor::Off);
            draw_pixel(display, bx + 3, by + 3, BinaryColor::Off);
        }

        // Snake segments
        for (i, seg) in self.body.iter().enumerate() {
            let sx = ARENA_X + i32::from(seg.x) * CELL;
            let sy = ARENA_Y + i32::from(seg.y) * CELL;
            if i == 0 {
                // Solid head with dark eye pixel
                let _ = Rectangle::new(Point::new(sx, sy), Size::new(4, 4))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                    .draw(display);
                let (ex, ey) = match self.dir {
                    Dir::Right => (sx + 2, sy + 1),
                    Dir::Left => (sx + 1, sy + 1),
                    Dir::Up => (sx + 1, sy + 1),
                    Dir::Down => (sx + 2, sy + 2),
                };
                draw_pixel(display, ex, ey, BinaryColor::Off);
            } else {
                let _ = Rectangle::new(Point::new(sx, sy), Size::new(3, 3))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                    .draw(display);
            }
        }

        // Overlays
        match self.phase {
            Phase::Ready => {
                let _ = Rectangle::new(Point::new(14, 18), Size::new(100, 34))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::Off))
                    .draw(display);
                let _ = Rectangle::new(Point::new(14, 18), Size::new(100, 34))
                    .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                    .draw(display);
                let _ = Text::with_text_style("SNAKE", Point::new(64, 21), body, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("<TURN L    TURN R>", Point::new(64, 33), small, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("OK:GO  KEY:TURBO", Point::new(64, 42), small, center_ts)
                    .draw(display);
            }
            Phase::Paused => {
                let _ = Rectangle::new(Point::new(22, 22), Size::new(84, 24))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::Off))
                    .draw(display);
                let _ = Rectangle::new(Point::new(22, 22), Size::new(84, 24))
                    .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                    .draw(display);
                let _ = Text::with_text_style("PAUSED", Point::new(64, 25), body, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("<EXIT   OK:GO", Point::new(64, 36), small, center_ts)
                    .draw(display);
            }
            Phase::GameOver => {
                let _ = Rectangle::new(Point::new(18, 18), Size::new(92, 34))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::Off))
                    .draw(display);
                let _ = Rectangle::new(Point::new(18, 18), Size::new(92, 34))
                    .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
                    .draw(display);
                let _ = Rectangle::new(Point::new(20, 20), Size::new(88, 9))
                    .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                    .draw(display);
                let _ = Text::with_text_style("GAME OVER", Point::new(64, 21), inv_small, center_ts)
                    .draw(display);
                let mut s = String::<20>::new();
                let _ = write!(&mut s, "LEN:{}  SC:{}", self.body.len(), self.score);
                let _ = Text::with_text_style(s.as_str(), Point::new(64, 32), small, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("<BACK  OK:RETRY", Point::new(64, 41), small, center_ts)
                    .draw(display);
            }
            Phase::Playing => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snake_turns_eats_food_and_grows() {
        let mut g = SnakeGame::new(42, 0);
        g.on_ok_press();
        assert_eq!(g.phase(), Phase::Playing);
        let head = g.body[0];
        // Place food immediately ahead
        g.food = Cell {
            x: head.x + 1,
            y: head.y,
        };
        let len0 = g.body.len();
        let mut t = 0u64;
        g.tick(t);
        t += BASE_STEP_US;
        g.tick(t);
        assert_eq!(g.body.len(), len0 + 1);
        assert_eq!(g.score(), 10);

        // Turn left -> should move Up
        g.on_back_press();
        t += BASE_STEP_US;
        g.tick(t);
        assert_eq!(g.dir, Dir::Up);
    }
}
