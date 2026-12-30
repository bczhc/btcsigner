//! `TOOLS -> Arcade`: Self-contained collection of monochrome 128x64 OLED mini-games
//! and hardware toys (`no_std`, zero wallet/flash coupling).
//!
//! Only the currently active game/toy is boxed on the heap while open and freed
//! immediately upon exiting back to `Ui::Arcade`, keeping `App`'s stack footprint tiny.

pub mod breakout;
pub mod dino;
pub mod donut;
pub mod flappy;
pub mod life;
pub mod miner;
pub mod morse_invaders;
pub mod oracle;
pub mod snake;
pub mod starrun;

use alloc::boxed::Box;
use core::fmt::Write as _;

use embedded_graphics::geometry::Point;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use heapless::String;

use crate::ui;

/// Number of playable games & hardware toys inside `TOOLS -> Arcade`.
pub const ARCADE_ITEMS: usize = 10;

pub const SCREEN_W: i32 = 128;
pub const SCREEN_H: i32 = 64;

/// Side-effect returned from an active game/toy event or frame tick.
#[derive(Default, Clone, Copy)]
pub struct GameStep {
    pub redraw: bool,
    pub exit: bool,
}

impl GameStep {
    pub fn merge(&mut self, other: GameStep) {
        self.redraw |= other.redraw;
        self.exit |= other.exit;
    }
}

/// Tiny deterministic xorshift32 PRNG shared across arcade games/toys.
#[derive(Clone, Copy)]
pub struct Rng(u32);

impl Rng {
    pub fn new(seed: u32) -> Self {
        Self(if seed == 0 { 0xA5A5_1337 } else { seed })
    }

    pub fn mix(&mut self, val: u32) {
        self.0 ^= val.wrapping_mul(0x9E37_79B9);
        if self.0 == 0 {
            self.0 = 0xD140_5EED;
        }
    }

    pub fn next_u32(&mut self) -> u32 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        if x == 0 {
            x = 0x1234_5678;
        }
        self.0 = x;
        x
    }

    pub fn range(&mut self, max: u32) -> u32 {
        if max <= 1 {
            0
        } else {
            self.next_u32() % max
        }
    }
}

/// Mix a 32-bit seed from hardware entropy pool + monotonic microsecond clock.
pub fn seed_from(entropy: &[u8; 32], now_us: u64) -> u32 {
    let a = u32::from_le_bytes([entropy[0], entropy[1], entropy[2], entropy[3]]);
    let b = u32::from_le_bytes([entropy[4], entropy[5], entropy[6], entropy[7]]);
    let lo = now_us as u32;
    let hi = (now_us >> 32) as u32;
    let s = a ^ b.rotate_left(13) ^ lo.wrapping_mul(0x9E37_79B9) ^ hi.rotate_left(7);
    if s == 0 { 0x5EED_CAFE } else { s }
}

/// Draw a clipped single pixel on the 128x64 OLED.
#[inline]
pub fn draw_pixel<D: DrawTarget<Color = BinaryColor>>(
    display: &mut D,
    x: i32,
    y: i32,
    color: BinaryColor,
) {
    if (0..SCREEN_W).contains(&x) && (0..SCREEN_H).contains(&y) {
        let _ = Pixel(Point::new(x, y), color).draw(display);
    }
}

/// Draw a 1-bpp MSB-aligned row bitmap (width up to 32 px), clipped to screen bounds.
pub fn draw_bitmap<D: DrawTarget<Color = BinaryColor>>(
    display: &mut D,
    x: i32,
    y: i32,
    width: i32,
    rows: &[u32],
    color: BinaryColor,
) {
    for (r, &bits) in rows.iter().enumerate() {
        let py = y + r as i32;
        if !(0..SCREEN_H).contains(&py) {
            continue;
        }
        for c in 0..width {
            if ((bits >> (width - 1 - c)) & 1) != 0 {
                let px = x + c;
                if (0..SCREEN_W).contains(&px) {
                    let _ = Pixel(Point::new(px, py), color).draw(display);
                }
            }
        }
    }
}

pub enum ArcadeGame {
    Dino(dino::DinoGame),
    MorseInvaders(morse_invaders::MorseInvaders),
    Flappy(flappy::FlappyGame),
    Breakout(breakout::BreakoutGame),
    Snake(snake::SnakeGame),
    Life(life::LifeLab),
    Donut(donut::Toybox3D),
    Oracle(oracle::EntropyOracle),
    Miner(miner::TinyMiner),
    StarRun(starrun::StarRun3D),
}

/// Top-level Arcade menu & active game container stored inside `App`.
pub struct Arcade {
    pub cursor: usize,
    active_idx: Option<usize>,
    active: Option<Box<ArcadeGame>>,
    /// Session-only RAM high scores (never written to Flash).
    /// Indices correspond to `0..ARCADE_ITEMS`:
    /// 0=Dino, 1=Invaders, 2=Flappy, 3=Breakout, 4=Snake, 8=Miner best zero-bits.
    high_scores: [u32; ARCADE_ITEMS],
    morse_down: bool,
    morse_last_edge_us: u64,
    ok_down: bool,
}

impl Default for Arcade {
    fn default() -> Self {
        Self::new()
    }
}

impl Arcade {
    pub fn new() -> Self {
        Self {
            cursor: 0,
            active_idx: None,
            active: None,
            high_scores: [0; ARCADE_ITEMS],
            morse_down: false,
            morse_last_edge_us: 0,
            ok_down: false,
        }
    }

    pub fn active_game(&self) -> Option<&ArcadeGame> {
        self.active.as_deref()
    }

    pub fn active_game_mut(&mut self) -> Option<&mut ArcadeGame> {
        self.active.as_deref_mut()
    }

    pub fn high_score(&self, idx: usize) -> u32 {
        self.high_scores.get(idx).copied().unwrap_or(0)
    }

    pub fn wants_entropy(&self) -> bool {
        matches!(self.active.as_deref(), Some(ArcadeGame::Oracle(_)))
    }

    /// Launch the currently highlighted Arcade item.
    pub fn open_selected(&mut self, entropy: &[u8; 32], now_us: u64) {
        self.open_item(self.cursor, entropy, now_us);
    }

    pub fn open_item(&mut self, idx: usize, entropy: &[u8; 32], now_us: u64) {
        let idx = idx.min(ARCADE_ITEMS - 1);
        self.cursor = idx;
        self.active_idx = Some(idx);
        self.morse_down = false;
        self.morse_last_edge_us = 0;
        self.ok_down = false;
        let seed = seed_from(entropy, now_us);
        let best = self.high_scores[idx];
        let game = match idx {
            0 => {
                let mut g = dino::DinoGame::new(seed);
                g.set_high_score(best);
                ArcadeGame::Dino(g)
            }
            1 => ArcadeGame::MorseInvaders(morse_invaders::MorseInvaders::new(seed, best)),
            2 => ArcadeGame::Flappy(flappy::FlappyGame::new(seed, best)),
            3 => ArcadeGame::Breakout(breakout::BreakoutGame::new(seed, best)),
            4 => ArcadeGame::Snake(snake::SnakeGame::new(seed, best)),
            5 => ArcadeGame::Life(life::LifeLab::new(seed)),
            6 => ArcadeGame::Donut(donut::Toybox3D::new(seed)),
            7 => ArcadeGame::Oracle(oracle::EntropyOracle::new(seed, entropy)),
            8 => ArcadeGame::Miner(miner::TinyMiner::new(entropy, now_us)),
            _ => ArcadeGame::StarRun(starrun::StarRun3D::new(seed, best)),
        };
        self.active = Some(Box::new(game));
    }

    /// Close any running game and free its boxed state immediately.
    pub fn close_active(&mut self) {
        self.sync_high_score();
        self.active = None;
        self.active_idx = None;
        self.morse_down = false;
        self.ok_down = false;
    }

    fn sync_high_score(&mut self) {
        let Some(idx) = self.active_idx else {
            return;
        };
        let Some(game) = self.active.as_deref() else {
            return;
        };
        let score = match game {
            ArcadeGame::Dino(g) => g.high_score(),
            ArcadeGame::MorseInvaders(g) => g.high_score(),
            ArcadeGame::Flappy(g) => g.high_score(),
            ArcadeGame::Breakout(g) => g.high_score(),
            ArcadeGame::Snake(g) => g.high_score(),
            ArcadeGame::StarRun(g) => g.high_score(),
            ArcadeGame::Life(_)
            | ArcadeGame::Donut(_)
            | ArcadeGame::Oracle(_)
            | ArcadeGame::Miner(_) => 0,
        };
        if score > self.high_scores[idx] {
            self.high_scores[idx] = score;
        }
    }

    pub fn on_back_press(&mut self) -> GameStep {
        let Some(game) = self.active.as_deref_mut() else {
            return GameStep { redraw: true, exit: true };
        };
        let step = match game {
            ArcadeGame::Breakout(g) => g.on_back_press(),
            ArcadeGame::Snake(g) => g.on_back_press(),
            ArcadeGame::StarRun(g) => g.on_back_press(),
            _ => GameStep { redraw: true, exit: true },
        };
        if step.exit {
            self.close_active();
        }
        step
    }

    pub fn on_ok_press(&mut self, now_us: u64, entropy: &[u8; 32]) -> GameStep {
        let Some(game) = self.active.as_deref_mut() else {
            return GameStep::default();
        };
        let step = match game {
            ArcadeGame::Dino(g) => GameStep { redraw: g.trigger_jump(), exit: false },
            ArcadeGame::MorseInvaders(g) => g.on_ok_press(),
            ArcadeGame::Flappy(g) => g.on_flap(),
            ArcadeGame::Breakout(g) => g.on_ok_press(),
            ArcadeGame::Snake(g) => g.on_ok_press(),
            ArcadeGame::Life(g) => g.on_ok_press(),
            ArcadeGame::Donut(g) => g.on_ok_press(),
            ArcadeGame::Oracle(g) => g.on_trigger(now_us, entropy),
            ArcadeGame::Miner(g) => g.on_toggle_throttle(),
            ArcadeGame::StarRun(g) => g.on_ok_press(),
        };
        self.sync_high_score();
        step
    }

    pub fn on_next_press(&mut self, entropy: &[u8; 32], now_us: u64) -> GameStep {
        let Some(game) = self.active.as_deref_mut() else {
            return GameStep::default();
        };
        let step = match game {
            ArcadeGame::Dino(_) => GameStep::default(), // duck handled continuously in on_buttons_state
            ArcadeGame::MorseInvaders(g) => g.on_next_press(),
            ArcadeGame::Flappy(_) => GameStep::default(),
            ArcadeGame::Breakout(g) => g.on_next_press(),
            ArcadeGame::Snake(g) => g.on_next_press(),
            ArcadeGame::Life(g) => g.on_next_press(seed_from(entropy, now_us)),
            ArcadeGame::Donut(g) => g.on_next_press(),
            ArcadeGame::Oracle(g) => g.on_next_press(),
            ArcadeGame::Miner(g) => g.on_reset_block(entropy, now_us),
            ArcadeGame::StarRun(_) => GameStep::default(),
        };
        self.sync_high_score();
        step
    }

    /// Continuous live button held levels (`BACK`, `OK`, `NEXT`).
    pub fn on_buttons_state(&mut self, back: bool, ok: bool, next: bool) -> GameStep {
        self.ok_down = ok;
        let Some(game) = self.active.as_deref_mut() else {
            return GameStep::default();
        };
        match game {
            ArcadeGame::Dino(g) => {
                g.set_jump_held(ok || self.morse_down);
                GameStep {
                    redraw: g.set_duck(next),
                    exit: false,
                }
            }
            ArcadeGame::Breakout(g) => {
                g.set_move(back, next);
                GameStep::default()
            }
            ArcadeGame::Donut(g) => {
                g.set_turbo(self.morse_down);
                GameStep::default()
            }
            ArcadeGame::Snake(g) => {
                g.set_turbo(self.morse_down);
                GameStep::default()
            }
            ArcadeGame::StarRun(g) => {
                g.set_steer(back, next);
                GameStep::default()
            }
            _ => GameStep::default(),
        }
    }

    /// Feed live Morse straight-key level into the active game/toy.
    pub fn on_morse(
        &mut self,
        pressed: bool,
        now_us: u64,
        gap_units: u8,
        entropy: &[u8; 32],
    ) -> GameStep {
        let Some(game) = self.active.as_deref_mut() else {
            return GameStep::default();
        };
        // Morse Invaders uses the full 20 WPM Keyer + dot/dash decoder!
        if let ArcadeGame::MorseInvaders(g) = game {
            let step = g.tick_morse(pressed, now_us, gap_units);
            self.sync_high_score();
            return step;
        }

        // All other games/toys use snappy 8 ms edge-debounced straight-key input.
        const FAST_DEBOUNCE_US: u64 = 8_000;
        let mut step = GameStep::default();
        if pressed != self.morse_down
            && now_us.saturating_sub(self.morse_last_edge_us) >= FAST_DEBOUNCE_US
        {
            self.morse_down = pressed;
            self.morse_last_edge_us = now_us;
            let ok_down = self.ok_down;
            step = match game {
                ArcadeGame::Dino(g) => {
                    g.set_jump_held(pressed || ok_down);
                    GameStep {
                        redraw: pressed && g.trigger_jump(),
                        exit: false,
                    }
                }
                ArcadeGame::Flappy(g) => {
                    if pressed {
                        g.on_flap()
                    } else {
                        GameStep::default()
                    }
                }
                ArcadeGame::Breakout(g) => {
                    if pressed {
                        g.on_launch()
                    } else {
                        GameStep::default()
                    }
                }
                ArcadeGame::Snake(g) => {
                    g.set_turbo(pressed);
                    if pressed {
                        g.on_morse_press()
                    } else {
                        GameStep::default()
                    }
                }
                ArcadeGame::Life(g) => {
                    if pressed {
                        g.on_morse_inject(seed_from(entropy, now_us))
                    } else {
                        GameStep::default()
                    }
                }
                ArcadeGame::Donut(g) => {
                    g.set_turbo(pressed);
                    GameStep::default()
                }
                ArcadeGame::Oracle(g) => {
                    if pressed {
                        g.on_trigger(now_us, entropy)
                    } else {
                        GameStep::default()
                    }
                }
                ArcadeGame::Miner(g) => {
                    if pressed {
                        g.on_boost()
                    } else {
                        GameStep::default()
                    }
                }
                ArcadeGame::StarRun(g) => {
                    if pressed {
                        g.on_fire()
                    } else {
                        GameStep::default()
                    }
                }
                ArcadeGame::MorseInvaders(_) => GameStep::default(),
            };
            self.sync_high_score();
        }
        step
    }

    pub fn tick(&mut self, now_us: u64, entropy: &[u8; 32]) -> GameStep {
        let Some(game) = self.active.as_deref_mut() else {
            return GameStep::default();
        };
        let step = match game {
            ArcadeGame::Dino(g) => GameStep {
                redraw: g.tick(now_us),
                exit: false,
            },
            ArcadeGame::MorseInvaders(g) => g.tick(now_us),
            ArcadeGame::Flappy(g) => g.tick(now_us),
            ArcadeGame::Breakout(g) => g.tick(now_us),
            ArcadeGame::Snake(g) => g.tick(now_us),
            ArcadeGame::Life(g) => g.tick(now_us),
            ArcadeGame::Donut(g) => g.tick(now_us),
            ArcadeGame::Oracle(g) => g.tick(now_us, entropy),
            ArcadeGame::Miner(g) => g.tick(now_us),
            ArcadeGame::StarRun(g) => g.tick(now_us),
        };
        self.sync_high_score();
        step
    }

    pub fn render_menu<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let mut badge = String::<8>::new();
        let _ = write!(&mut badge, "{}/{}", self.cursor + 1, ARCADE_ITEMS);
        ui::begin_frame(display, "ARCADE", badge.as_str());

        let start = self.cursor.saturating_sub(2);
        for slot in 0..3 {
            let idx = start + slot;
            if idx >= ARCADE_ITEMS {
                break;
            }
            let y = 14 + (slot as i32) * 13;
            let selected = idx == self.cursor;
            let mut right = String::<10>::new();
            let hi = self.high_scores[idx];
            let left = match idx {
                0 => {
                    if hi > 0 {
                        let _ = write!(&mut right, "HI {hi}");
                    } else {
                        let _ = right.push_str("runner");
                    }
                    "Dino Run"
                }
                1 => {
                    if hi > 0 {
                        let _ = write!(&mut right, "HI {hi}");
                    } else {
                        let _ = right.push_str("morse");
                    }
                    "Morse Invaders"
                }
                2 => {
                    if hi > 0 {
                        let _ = write!(&mut right, "HI {hi}");
                    } else {
                        let _ = right.push_str("bird");
                    }
                    "Flappy Bit"
                }
                3 => {
                    if hi > 0 {
                        let _ = write!(&mut right, "HI {hi}");
                    } else {
                        let _ = right.push_str("bricks");
                    }
                    "Brick Breaker"
                }
                4 => {
                    if hi > 0 {
                        let _ = write!(&mut right, "HI {hi}");
                    } else {
                        let _ = right.push_str("classic");
                    }
                    "Snake"
                }
                5 => {
                    let _ = right.push_str("cells");
                    "Life Lab"
                }
                6 => {
                    let _ = right.push_str("3d");
                    "3D Toybox"
                }
                7 => {
                    let _ = right.push_str("dice+64");
                    "Entropy Oracle"
                }
                8 => {
                    let _ = right.push_str("sha256");
                    "Tiny Miner"
                }
                _ => {
                    if hi > 0 {
                        let _ = write!(&mut right, "HI {hi}");
                    } else {
                        let _ = right.push_str("3d fly");
                    }
                    "3D StarRun"
                }
            };
            ui::draw_menu_row(display, y, left, right.as_str(), selected);
        }

        let left_nav = if self.cursor == 0 { "<TOOLS" } else { "<UP" };
        let right_nav = if self.cursor + 1 < ARCADE_ITEMS {
            "DOWN>"
        } else {
            ""
        };
        ui::draw_footer(display, left_nav, "PLAY", right_nav);
    }

    pub fn render_active<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let Some(game) = self.active.as_deref() else {
            self.render_menu(display);
            return;
        };
        match game {
            ArcadeGame::Dino(g) => g.render(display),
            ArcadeGame::MorseInvaders(g) => g.render(display),
            ArcadeGame::Flappy(g) => g.render(display),
            ArcadeGame::Breakout(g) => g.render(display),
            ArcadeGame::Snake(g) => g.render(display),
            ArcadeGame::Life(g) => g.render(display),
            ArcadeGame::Donut(g) => g.render(display),
            ArcadeGame::Oracle(g) => g.render(display),
            ArcadeGame::Miner(g) => g.render(display),
            ArcadeGame::StarRun(g) => g.render(display),
        }
    }
}
