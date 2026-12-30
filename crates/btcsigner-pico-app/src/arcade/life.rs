//! **Life Lab** — Conway's Game of Life cellular automaton on a 64x27 toroidal grid
//! (2x2 px cells filling the 128x54 playfield) with iconic presets + hardware entropy soup!
//! (`no_std`, zero alloc).

use core::fmt::Write as _;

use embedded_graphics::geometry::{Point, Size};
use embedded_graphics::mono_font::ascii::FONT_5X8;
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Line, PrimitiveStyle, Rectangle};
use embedded_graphics::text::{Alignment, Baseline, Text, TextStyleBuilder};
use heapless::String;

use crate::arcade::{GameStep, Rng, SCREEN_W};

const ROWS: usize = 27;
const COLS: usize = 64;
const VIEW_Y: i32 = 10;
const STEP_US: u64 = 90_000; // ~11 generations/sec

const PRESET_NAMES: [&str; 6] = [
    "GLIDER GUN",
    "RANDOM SOUP",
    "R-PENTOMINO",
    "PULSAR",
    "SPACESHIPS",
    "ACORN",
];

pub struct LifeLab {
    grid: [u64; ROWS],
    preset: usize,
    generation: u32,
    pop: u32,
    paused: bool,
    last_step_us: Option<u64>,
    rng: Rng,
}

impl LifeLab {
    pub fn new(seed: u32) -> Self {
        let mut lab = Self {
            grid: [0; ROWS],
            preset: 0,
            generation: 0,
            pop: 0,
            paused: false,
            last_step_us: None,
            rng: Rng::new(seed),
        };
        lab.load_preset(0, seed);
        lab
    }

    pub fn generation(&self) -> u32 {
        self.generation
    }

    pub fn population(&self) -> u32 {
        self.pop
    }

    fn set(&mut self, x: usize, y: usize) {
        if x < COLS && y < ROWS {
            self.grid[y] |= 1u64 << x;
        }
    }

    fn count_pop(&self) -> u32 {
        self.grid.iter().map(|r| r.count_ones()).sum()
    }

    fn load_preset(&mut self, idx: usize, seed: u32) {
        self.preset = idx % PRESET_NAMES.len();
        self.grid = [0; ROWS];
        self.generation = 0;
        self.rng.mix(seed);

        match self.preset {
            0 => {
                // Gosper Glider Gun (shifted cleanly into the 64x27 grid)
                let cells: &[(usize, usize)] = &[
                    (1, 5), (1, 6), (2, 5), (2, 6),
                    (11, 5), (11, 6), (11, 7), (12, 4), (12, 8), (13, 3), (13, 9),
                    (14, 3), (14, 9), (15, 6), (16, 4), (16, 8), (17, 5), (17, 6),
                    (17, 7), (18, 6),
                    (21, 3), (21, 4), (21, 5), (22, 3), (22, 4), (22, 5),
                    (23, 2), (23, 6), (25, 1), (25, 2), (25, 6), (25, 7),
                    (35, 3), (35, 4), (36, 3), (36, 4),
                ];
                for &(x, y) in cells {
                    self.set(x + 4, y + 1);
                }
            }
            1 => {
                // Hardware-entropy Random Soup (~32% density)
                for y in 0..ROWS {
                    let lo = self.rng.next_u32();
                    let hi = self.rng.next_u32();
                    let lo2 = self.rng.next_u32();
                    let hi2 = self.rng.next_u32();
                    let a = (u64::from(hi) << 32) | u64::from(lo);
                    let b = (u64::from(hi2) << 32) | u64::from(lo2);
                    // AND of two random bitmasks ≈ 25% density, OR with shifted ≈ 34%
                    self.grid[y] = (a & b) | ((a >> 1) & b & 0x5555_5555_5555_5555);
                }
            }
            2 => {
                // R-Pentomino methuselah (chaotic for 1100+ generations!)
                for &(x, y) in &[(32, 12), (33, 12), (31, 13), (32, 13), (32, 14)] {
                    self.set(x, y);
                }
            }
            3 => {
                // Iconic Period-3 Pulsar
                let q: &[(usize, usize)] = &[
                    (2, 0), (3, 0), (4, 0),
                    (0, 2), (0, 3), (0, 4),
                    (5, 2), (5, 3), (5, 4),
                    (2, 5), (3, 5), (4, 5),
                ];
                let cx = 32usize;
                let cy = 13usize;
                for &(dx, dy) in q {
                    self.set(cx + dx + 1, cy + dy + 1);
                    self.set(cx - dx - 1, cy + dy + 1);
                    self.set(cx + dx + 1, cy - dy - 1);
                    self.set(cx - dx - 1, cy - dy - 1);
                }
            }
            4 => {
                // Lightweight Spaceship (LWSS) squadron flying across the screen
                let lwss: &[(usize, usize)] = &[
                    (1, 0), (4, 0),
                    (0, 1),
                    (0, 2), (4, 2),
                    (0, 3), (1, 3), (2, 3), (3, 3),
                ];
                for &(ox, oy) in &[(4, 3), (24, 11), (44, 19), (14, 19), (38, 4)] {
                    for &(dx, dy) in lwss {
                        self.set((ox + dx) % COLS, (oy + dy) % ROWS);
                    }
                }
            }
            _ => {
                // Acorn methuselah (5206 generations of growth from 7 cells!)
                let acorn: &[(usize, usize)] = &[
                    (1, 0), (3, 1), (0, 2), (1, 2), (4, 2), (5, 2), (6, 2),
                ];
                for &(dx, dy) in acorn {
                    self.set(28 + dx, 12 + dy);
                }
            }
        }
        self.pop = self.count_pop();
    }

    pub fn on_ok_press(&mut self) -> GameStep {
        self.paused = !self.paused;
        self.last_step_us = None;
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    pub fn on_next_press(&mut self, seed: u32) -> GameStep {
        self.load_preset(self.preset + 1, seed);
        self.paused = false;
        self.last_step_us = None;
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    /// Morse key: while paused, steps 1 single generation; while running, injects a live glider!
    pub fn on_morse_inject(&mut self, seed: u32) -> GameStep {
        if self.paused {
            self.step_life();
            return GameStep {
                redraw: true,
                exit: false,
            };
        }
        self.rng.mix(seed);
        let ox = self.rng.range((COLS - 4) as u32) as usize;
        let oy = self.rng.range((ROWS - 4) as u32) as usize;
        let glider: &[(usize, usize)] = &[(1, 0), (2, 1), (0, 2), (1, 2), (2, 2)];
        for &(dx, dy) in glider {
            self.set((ox + dx) % COLS, (oy + dy) % ROWS);
        }
        self.pop = self.count_pop();
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    pub fn tick(&mut self, now_us: u64) -> GameStep {
        if self.paused {
            return GameStep::default();
        }
        let Some(last) = self.last_step_us else {
            self.last_step_us = Some(now_us);
            return GameStep::default();
        };
        if now_us.saturating_sub(last) < STEP_US {
            return GameStep::default();
        }
        self.last_step_us = Some(now_us);
        self.step_life();
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    fn step_life(&mut self) {
        let mut next = [0u64; ROWS];
        for y in 0..ROWS {
            let up = self.grid[(y + ROWS - 1) % ROWS];
            let mid = self.grid[y];
            let dn = self.grid[(y + 1) % ROWS];
            let mut out = 0u64;
            for x in 0..COLS {
                let xl = (x + COLS - 1) & 63;
                let xr = (x + 1) & 63;
                let n = ((up >> xl) & 1)
                    + ((up >> x) & 1)
                    + ((up >> xr) & 1)
                    + ((mid >> xl) & 1)
                    + ((mid >> xr) & 1)
                    + ((dn >> xl) & 1)
                    + ((dn >> x) & 1)
                    + ((dn >> xr) & 1);
                let alive = (mid >> x) & 1 != 0;
                if n == 3 || (alive && n == 2) {
                    out |= 1u64 << x;
                }
            }
            next[y] = out;
        }
        self.grid = next;
        self.generation = self.generation.saturating_add(1);
        self.pop = self.count_pop();
    }

    pub fn render<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let _ = display.clear(BinaryColor::Off);
        let small = MonoTextStyle::new(&FONT_5X8, BinaryColor::On);
        let left_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Left)
            .build();
        let right_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Right)
            .build();

        // Top HUD (y=0..9)
        let title = if self.paused {
            "PAUSED (KEY=STEP)"
        } else {
            PRESET_NAMES[self.preset]
        };
        let _ = Text::with_text_style(title, Point::new(1, 1), small, left_ts).draw(display);

        let mut stat = String::<14>::new();
        let _ = write!(&mut stat, "G:{} P:{}", self.generation % 10000, self.pop);
        let _ = Text::with_text_style(stat.as_str(), Point::new(SCREEN_W - 1, 1), small, right_ts)
            .draw(display);
        let _ = Line::new(Point::new(0, VIEW_Y - 1), Point::new(SCREEN_W - 1, VIEW_Y - 1))
            .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
            .draw(display);

        // 64x27 grid rendered as crisp 2x2 pixel blocks
        let fill = PrimitiveStyle::with_fill(BinaryColor::On);
        for (y, &row) in self.grid.iter().enumerate() {
            if row == 0 {
                continue;
            }
            let py = VIEW_Y + (y as i32) * 2;
            let mut bits = row;
            while bits != 0 {
                let x = bits.trailing_zeros() as i32;
                let _ = Rectangle::new(Point::new(x * 2, py), Size::new(2, 2))
                    .into_styled(fill)
                    .draw(display);
                bits &= bits - 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn glider_gun_advances_and_produces_cells() {
        let mut lab = LifeLab::new(1234);
        assert_eq!(lab.population(), 36);
        let mut t = 0u64;
        lab.tick(t);
        for _ in 0..35 {
            t += STEP_US;
            lab.tick(t);
        }
        assert_eq!(lab.generation(), 35);
        assert!(lab.population() > 36, "glider gun should emit gliders");
    }
}
