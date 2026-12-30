//! Classic monochrome pixel-art Dino Runner mini-game for the 128x64 OLED (`no_std`, zero alloc).
//!
//! Uses pure integer fixed-point physics (1/16 px units) so it runs smoothly at 30 FPS
//! on both the Cortex-M0+ RP2040 hardware and the desktop SDL2 simulator.

use core::fmt::Write as _;

use embedded_graphics::geometry::{Point, Size};
use embedded_graphics::mono_font::ascii::FONT_5X8;
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Line, PrimitiveStyle, Rectangle};
use embedded_graphics::text::{Alignment, Baseline, Text, TextStyleBuilder};
use heapless::String;

/// Screen dimensions.
const SCREEN_W: i32 = 128;
const SCREEN_H: i32 = 64;

/// Ground baseline Y coordinate (feet rest on this row).
const GROUND_Y: i32 = 55;

/// Dino horizontal anchor on screen.
const DINO_X: i32 = 12;

/// Fixed timestep: ~30 FPS (33.33 ms per physics tick).
pub const FRAME_MICROS: u64 = 33_333;

/// Fixed-point scale (1 px = 16 subpixels).
const FP: i32 = 16;

/// Jump impulse & gravity constants in subpixels / tick (and / tick^2).
const JUMP_VEL: i32 = 88; // 5.5 px/tick -> ~26 px peak height
const GRAVITY: i32 = 9; // 0.5625 px/tick^2
const SHORT_HOP_GRAVITY: i32 = 15; // extra gravity when jump released early
const FAST_FALL_GRAVITY: i32 = 28; // slam down when holding duck mid-air
const MAX_FALL_VEL: i32 = -120;

/// Horizontal scroll speed in subpixels / tick.
const BASE_SPEED: i32 = 46; // 2.875 px/tick (~86 px/s)
const MAX_SPEED: i32 = 104; // 6.5 px/tick (~195 px/s)

/// Cooldown ticks after Game Over before a jump press restarts (~360 ms).
const GAME_OVER_LOCKOUT_TICKS: u16 = 11;

/// Jump input buffer window (ticks before landing where pressing jump queues a jump).
const JUMP_BUFFER_TICKS: u8 = 4;

/// Maximum simultaneous obstacles on screen.
const MAX_OBSTACLES: usize = 3;

/// Dino standing / crouching dimensions.
const DINO_STAND_W: i32 = 15;
const DINO_STAND_H: i32 = 16;
const DINO_DUCK_W: i32 = 20;
const DINO_DUCK_H: i32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DinoPhase {
    Ready,
    Playing,
    GameOver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObstacleKind {
    CactusSmall,  // 8x14
    CactusTall,   // 10x18
    CactusDouble, // 16x15
    CactusTriple, // 18x12
    PteroLow,     // 18x12, bottom at y=53 (jump over)
    PteroMid,     // 18x12, bottom at y=44 (duck under or jump over)
    PteroHigh,    // 18x12, bottom at y=35 (safe to run under)
}

impl ObstacleKind {
    const fn size(self) -> (i32, i32) {
        match self {
            Self::CactusSmall => (8, 14),
            Self::CactusTall => (10, 18),
            Self::CactusDouble => (16, 15),
            Self::CactusTriple => (18, 12),
            Self::PteroLow | Self::PteroMid | Self::PteroHigh => (18, 12),
        }
    }

    const fn top_y(self) -> i32 {
        match self {
            Self::CactusSmall => GROUND_Y - 14,
            Self::CactusTall => GROUND_Y - 18,
            Self::CactusDouble => GROUND_Y - 15,
            Self::CactusTriple => GROUND_Y - 12,
            Self::PteroLow => 53 - 12,
            Self::PteroMid => 44 - 12,
            Self::PteroHigh => 35 - 12,
        }
    }

    const fn is_ptero(self) -> bool {
        matches!(self, Self::PteroLow | Self::PteroMid | Self::PteroHigh)
    }

    /// Forgiving collision inset `(left, top, right, bottom)` in pixels.
    const fn hitbox_inset(self) -> (i32, i32, i32, i32) {
        match self {
            Self::CactusSmall => (1, 2, 1, 0),
            Self::CactusTall => (2, 2, 2, 0),
            Self::CactusDouble => (2, 2, 2, 0),
            Self::CactusTriple => (2, 2, 2, 0),
            Self::PteroLow | Self::PteroMid | Self::PteroHigh => (3, 3, 3, 2),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Obstacle {
    x_fp: i32,
    kind: ObstacleKind,
}

#[derive(Debug, Clone, Copy)]
struct Cloud {
    x_fp: i32,
    y: i32,
}

pub struct DinoGame {
    phase: DinoPhase,
    /// Height above ground in subpixels (`>= 0`).
    dino_y_fp: i32,
    /// Vertical velocity in subpixels / tick (`> 0` going up).
    dino_vy_fp: i32,
    /// Whether duck button (`NEXT`) is currently held.
    ducking: bool,
    /// Whether either jump input (`OK` or Morse key) is currently held.
    jump_held: bool,
    /// Buffered jump countdown ticks.
    jump_buffer: u8,
    /// Current scroll speed in subpixels / tick.
    speed_fp: i32,
    /// Distance accumulator in subpixels (score = distance_fp / 160).
    distance_fp: u64,
    score: u32,
    high_score: u32,
    /// Milestone flash ticks remaining (blinks score every 100 pts).
    milestone_flash: u8,
    last_milestone: u32,
    /// Animation frame counter (increments every physics tick).
    tick_count: u32,
    /// Ground scroll offset in pixels.
    ground_scroll_fp: i32,
    /// Game-over restart lockout ticks.
    over_lockout: u16,
    /// Active obstacles.
    obstacles: [Option<Obstacle>; MAX_OBSTACLES],
    /// Distance in subpixels until next obstacle spawns.
    spawn_cooldown_fp: i32,
    /// Drifting background clouds.
    clouds: [Cloud; 2],
    /// Last tick timestamp in microseconds.
    last_tick_us: Option<u64>,
    /// Deterministic xorshift32 PRNG seeded from hardware entropy.
    rng: u32,
}

impl Default for DinoGame {
    fn default() -> Self {
        Self::new(0x5EED_D140)
    }
}

impl DinoGame {
    pub fn new(seed: u32) -> Self {
        let mut g = Self {
            phase: DinoPhase::Ready,
            dino_y_fp: 0,
            dino_vy_fp: 0,
            ducking: false,
            jump_held: false,
            jump_buffer: 0,
            speed_fp: BASE_SPEED,
            distance_fp: 0,
            score: 0,
            high_score: 0,
            milestone_flash: 0,
            last_milestone: 0,
            tick_count: 0,
            ground_scroll_fp: 0,
            over_lockout: 0,
            obstacles: [None; MAX_OBSTACLES],
            spawn_cooldown_fp: 0,
            clouds: [
                Cloud {
                    x_fp: 32 * FP,
                    y: 12,
                },
                Cloud {
                    x_fp: 94 * FP,
                    y: 17,
                },
            ],
            last_tick_us: None,
            rng: if seed == 0 { 0xA5A5_1337 } else { seed },
        };
        g.reset_ready(seed);
        g
    }

    /// Enter the Dino screen from `TOOLS`: reset to Ready while preserving session `high_score`.
    pub fn enter(&mut self, seed: u32) {
        self.reset_ready(seed);
    }

    fn reset_ready(&mut self, seed: u32) {
        self.phase = DinoPhase::Ready;
        self.dino_y_fp = 0;
        self.dino_vy_fp = 0;
        self.ducking = false;
        self.jump_held = false;
        self.jump_buffer = 0;
        self.speed_fp = BASE_SPEED;
        self.distance_fp = 0;
        self.score = 0;
        self.milestone_flash = 0;
        self.last_milestone = 0;
        self.tick_count = 0;
        self.ground_scroll_fp = 0;
        self.over_lockout = 0;
        self.obstacles = [None; MAX_OBSTACLES];
        self.spawn_cooldown_fp = 45 * FP;
        self.last_tick_us = None;
        let mixed = self.rng ^ seed ^ 0x9E37_79B9;
        self.rng = if mixed == 0 { 0xD140_5EED } else { mixed };
    }

    fn start_run(&mut self) {
        self.phase = DinoPhase::Playing;
        self.dino_y_fp = 0;
        self.dino_vy_fp = JUMP_VEL;
        self.jump_buffer = 0;
        self.speed_fp = BASE_SPEED;
        self.distance_fp = 0;
        self.score = 0;
        self.milestone_flash = 0;
        self.last_milestone = 0;
        self.over_lockout = 0;
        self.obstacles = [None; MAX_OBSTACLES];
        self.spawn_cooldown_fp = 56 * FP;
        // Reseed slightly using tick_count so each retry has a new pattern
        self.rng ^= self.tick_count.wrapping_mul(0x45D9_F3B);
        if self.rng == 0 {
            self.rng = 0xCAFE_BABE;
        }
    }

    pub fn phase(&self) -> DinoPhase {
        self.phase
    }

    pub fn score(&self) -> u32 {
        self.score
    }

    pub fn high_score(&self) -> u32 {
        self.high_score
    }

    pub fn set_high_score(&mut self, hi: u32) {
        if hi > self.high_score {
            self.high_score = hi;
        }
    }

    pub fn is_night(&self) -> bool {
        // Classic Chrome Dino day/night cycle: invert for 200 pts every 700 pts
        self.score >= 700 && (self.score % 700) < 200
    }

    /// Update whether any jump input (`OK` or Morse key) is currently held.
    pub fn set_jump_held(&mut self, held: bool) {
        self.jump_held = held;
    }

    /// Update whether duck (`NEXT`) is currently held. Returns `true` if visuals changed.
    pub fn set_duck(&mut self, duck: bool) -> bool {
        if self.ducking != duck {
            self.ducking = duck;
            return true;
        }
        false
    }

    /// Handle a fresh jump press edge (from `OK` or Morse key). Returns `true` if redraw needed.
    pub fn trigger_jump(&mut self) -> bool {
        match self.phase {
            DinoPhase::Ready => {
                self.start_run();
                true
            }
            DinoPhase::Playing => {
                if self.dino_y_fp == 0 {
                    self.dino_vy_fp = JUMP_VEL;
                    self.jump_buffer = 0;
                } else {
                    self.jump_buffer = JUMP_BUFFER_TICKS;
                }
                true
            }
            DinoPhase::GameOver => {
                if self.over_lockout == 0 {
                    self.start_run();
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Advance game simulation based on monotonic microsecond clock `now_us`.
    /// Returns `true` if at least one frame elapsed and the OLED should be redrawn.
    pub fn tick(&mut self, now_us: u64) -> bool {
        let Some(last) = self.last_tick_us else {
            self.last_tick_us = Some(now_us);
            return false;
        };
        let elapsed = now_us.saturating_sub(last);
        if elapsed < FRAME_MICROS {
            return false;
        }
        // Clamp catch-up to at most 3 steps so a big pause never warps obstacles across the screen.
        let steps = (elapsed / FRAME_MICROS).min(3) as u32;
        self.last_tick_us = Some(if elapsed > FRAME_MICROS * 4 {
            now_us
        } else {
            last + u64::from(steps) * FRAME_MICROS
        });

        let mut changed = false;
        for _ in 0..steps {
            changed |= self.step_one_frame();
        }
        changed
    }

    fn step_one_frame(&mut self) -> bool {
        self.tick_count = self.tick_count.wrapping_add(1);

        match self.phase {
            DinoPhase::Ready => {
                // Gentle cloud drift & occasional eye blink on the Ready screen
                self.update_clouds(6);
                // Redraw every 4 ticks (~7.5 FPS) while idle on Ready screen
                self.tick_count % 4 == 0
            }
            DinoPhase::GameOver => {
                if self.over_lockout > 0 {
                    self.over_lockout -= 1;
                    self.over_lockout == 0
                } else {
                    false
                }
            }
            DinoPhase::Playing => {
                self.step_playing();
                true
            }
        }
    }

    fn step_playing(&mut self) {
        // 1. Dino vertical physics
        if self.dino_y_fp > 0 || self.dino_vy_fp > 0 {
            let grav = if self.ducking {
                FAST_FALL_GRAVITY
            } else if self.dino_vy_fp > 0 && !self.jump_held {
                SHORT_HOP_GRAVITY
            } else {
                GRAVITY
            };
            self.dino_y_fp += self.dino_vy_fp;
            self.dino_vy_fp = (self.dino_vy_fp - grav).max(MAX_FALL_VEL);
            if self.dino_y_fp <= 0 {
                self.dino_y_fp = 0;
                self.dino_vy_fp = 0;
            }
        }

        // Consume buffered jump the instant feet touch the ground
        if self.jump_buffer > 0 {
            if self.dino_y_fp == 0 {
                self.dino_vy_fp = JUMP_VEL;
                self.jump_buffer = 0;
            } else {
                self.jump_buffer -= 1;
            }
        }

        // 2. Speed progression & score
        let speed_bonus = ((self.score / 25) as i32).min(MAX_SPEED - BASE_SPEED);
        self.speed_fp = BASE_SPEED + speed_bonus;
        self.distance_fp = self.distance_fp.saturating_add(self.speed_fp as u64);
        let new_score = ((self.distance_fp / 144) as u32).min(99_999);
        if new_score != self.score {
            self.score = new_score;
            if self.score > self.high_score {
                self.high_score = self.score;
            }
            let milestone = self.score / 100;
            if milestone > self.last_milestone && milestone > 0 {
                self.last_milestone = milestone;
                self.milestone_flash = 24; // ~0.8s flashing
            }
        }
        if self.milestone_flash > 0 {
            self.milestone_flash -= 1;
        }

        // 3. Scroll ground & clouds
        self.ground_scroll_fp = (self.ground_scroll_fp + self.speed_fp) % (128 * FP);
        self.update_clouds((self.speed_fp / 4).max(4));

        // 4. Move obstacles & despawn off-screen ones
        for slot in self.obstacles.iter_mut() {
            if let Some(obs) = slot {
                // Pterodactyls fly slightly faster than ground cacti
                let obs_speed = if obs.kind.is_ptero() {
                    self.speed_fp + 5
                } else {
                    self.speed_fp
                };
                obs.x_fp -= obs_speed;
                let (w, _) = obs.kind.size();
                if obs.x_fp + w * FP < 0 {
                    *slot = None;
                }
            }
        }

        // 5. Spawn new obstacles with fair speed-scaled spacing
        self.spawn_cooldown_fp -= self.speed_fp;
        if self.spawn_cooldown_fp <= 0 {
            if let Some(idx) = self.obstacles.iter().position(|s| s.is_none()) {
                let kind = self.pick_obstacle_kind();
                self.obstacles[idx] = Some(Obstacle {
                    x_fp: (SCREEN_W + 2) * FP,
                    kind,
                });
                let (w, _) = kind.size();
                // Minimum gap guarantees jump landing + reaction time even at top speed
                let min_gap_px = 46 + (self.speed_fp * 9) / FP;
                let extra_px = (self.next_rand() % 44) as i32;
                self.spawn_cooldown_fp = (w + min_gap_px + extra_px) * FP;
            }
        }

        // 6. Collision check
        if self.check_collision() {
            self.phase = DinoPhase::GameOver;
            self.over_lockout = GAME_OVER_LOCKOUT_TICKS;
            if self.score > self.high_score {
                self.high_score = self.score;
            }
        }
    }

    fn update_clouds(&mut self, dx_fp: i32) {
        for i in 0..self.clouds.len() {
            self.clouds[i].x_fp -= dx_fp;
            if self.clouds[i].x_fp < -20 * FP {
                let rx = (self.next_rand() % 28) as i32;
                let ry = (self.next_rand() % 18) as i32;
                self.clouds[i].x_fp = (SCREEN_W + 6 + rx) * FP;
                self.clouds[i].y = 12 + ry;
            }
        }
    }

    fn next_rand(&mut self) -> u32 {
        let mut x = self.rng;
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        if x == 0 {
            x = 0x1234_5678;
        }
        self.rng = x;
        x
    }

    fn pick_obstacle_kind(&mut self) -> ObstacleKind {
        let r = self.next_rand() % 100;
        if self.score >= 120 && r < 24 {
            match self.next_rand() % 3 {
                0 => ObstacleKind::PteroMid,
                1 => ObstacleKind::PteroLow,
                _ => ObstacleKind::PteroHigh,
            }
        } else if self.score < 40 {
            // Gentle opening obstacles
            if r % 2 == 0 {
                ObstacleKind::CactusSmall
            } else {
                ObstacleKind::CactusTall
            }
        } else {
            match r % 4 {
                0 => ObstacleKind::CactusSmall,
                1 => ObstacleKind::CactusTall,
                2 => ObstacleKind::CactusDouble,
                _ => ObstacleKind::CactusTriple,
            }
        }
    }

    fn is_crouching_pose(&self) -> bool {
        self.ducking && self.dino_y_fp == 0
    }

    fn check_collision(&self) -> bool {
        let jump_px = self.dino_y_fp / FP;
        let (dx0, dy0, dx1, dy1) = if self.is_crouching_pose() {
            (DINO_X + 3, GROUND_Y - DINO_DUCK_H + 1, DINO_X + DINO_DUCK_W - 3, GROUND_Y - 2)
        } else {
            let top = GROUND_Y - DINO_STAND_H - jump_px;
            (DINO_X + 3, top + 2, DINO_X + DINO_STAND_W - 3, top + DINO_STAND_H - 2)
        };

        for obs in self.obstacles.iter().flatten() {
            let ox = obs.x_fp / FP;
            let oy = obs.kind.top_y();
            let (ow, oh) = obs.kind.size();
            let (il, it, ir, ib) = obs.kind.hitbox_inset();
            let ox0 = ox + il;
            let oy0 = oy + it;
            let ox1 = ox + ow - ir;
            let oy1 = oy + oh - ib;
            if dx0 < ox1 && dx1 > ox0 && dy0 < oy1 && dy1 > oy0 {
                return true;
            }
        }
        false
    }

    /// Render the entire 128x64 Dino Runner scene.
    pub fn render<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let night = self.is_night();
        let bg = if night {
            BinaryColor::On
        } else {
            BinaryColor::Off
        };
        let fg = if night {
            BinaryColor::Off
        } else {
            BinaryColor::On
        };

        let _ = display.clear(bg);

        // 1. Night sky moon & twinkling stars
        if night {
            draw_bitmap(display, 26, 13, 7, &SPRITE_MOON, fg);
            let stars = [(14, 15), (48, 20), (74, 13), (108, 22), (88, 27)];
            for (i, &(sx, sy)) in stars.iter().enumerate() {
                if ((self.tick_count / 6) as usize + i) % 3 != 0 {
                    draw_pixel(display, sx, sy, fg);
                }
            }
        }

        // 2. Parallax clouds
        for c in &self.clouds {
            draw_bitmap(display, c.x_fp / FP, c.y, 16, &SPRITE_CLOUD, fg);
        }

        // 3. Scrolling desert ground line + textured pebbles/bumps
        let _ = Line::new(Point::new(0, GROUND_Y), Point::new(SCREEN_W - 1, GROUND_Y))
            .into_styled(PrimitiveStyle::with_stroke(fg, 1))
            .draw(display);

        let scroll = self.ground_scroll_fp / FP;
        for i in 0..16i32 {
            let x = (i * 9 - (scroll % 9) + 9) % 144 - 8;
            if (0..SCREEN_W).contains(&x) {
                let pat = (i + scroll / 9) & 7;
                match pat {
                    0 | 4 => {
                        draw_pixel(display, x, GROUND_Y + 2, fg);
                        draw_pixel(display, x + 1, GROUND_Y + 2, fg);
                    }
                    2 => {
                        draw_pixel(display, x, GROUND_Y + 4, fg);
                    }
                    5 => {
                        // Tiny terrain bump on horizon
                        draw_pixel(display, x, GROUND_Y - 1, fg);
                        draw_pixel(display, x + 1, GROUND_Y - 1, fg);
                    }
                    6 => {
                        draw_pixel(display, x, GROUND_Y + 3, fg);
                        draw_pixel(display, x + 2, GROUND_Y + 5, fg);
                    }
                    _ => {}
                }
            }
        }

        // 4. Obstacles
        let wing_down = (self.tick_count / 5) % 2 == 1;
        for obs in self.obstacles.iter().flatten() {
            let ox = obs.x_fp / FP;
            let oy = obs.kind.top_y();
            match obs.kind {
                ObstacleKind::CactusSmall => draw_bitmap(display, ox, oy, 8, &SPRITE_CACTUS_S, fg),
                ObstacleKind::CactusTall => draw_bitmap(display, ox, oy, 10, &SPRITE_CACTUS_L, fg),
                ObstacleKind::CactusDouble => draw_bitmap(display, ox, oy, 16, &SPRITE_CACTUS_2, fg),
                ObstacleKind::CactusTriple => draw_bitmap(display, ox, oy, 18, &SPRITE_CACTUS_3, fg),
                ObstacleKind::PteroLow | ObstacleKind::PteroMid | ObstacleKind::PteroHigh => {
                    let sp = if wing_down {
                        &SPRITE_PTERO_DN
                    } else {
                        &SPRITE_PTERO_UP
                    };
                    draw_bitmap(display, ox, oy, 18, sp, fg);
                }
            }
        }

        // 5. Dino sprite
        let jump_px = self.dino_y_fp / FP;
        if self.phase == DinoPhase::GameOver {
            let y = GROUND_Y - DINO_STAND_H - jump_px;
            draw_bitmap(display, DINO_X, y, DINO_STAND_W, &SPRITE_DINO_DEAD, fg);
        } else if self.is_crouching_pose() {
            let y = GROUND_Y - DINO_DUCK_H;
            let sp = if self.phase == DinoPhase::Playing && (self.tick_count / 3) % 2 == 1 {
                &SPRITE_DINO_DUCK_B
            } else {
                &SPRITE_DINO_DUCK_A
            };
            draw_bitmap(display, DINO_X, y, DINO_DUCK_W, sp, fg);
        } else {
            let y = GROUND_Y - DINO_STAND_H - jump_px;
            let sp = if self.phase == DinoPhase::Ready {
                // Blink every ~3 seconds on Ready screen
                if (self.tick_count % 90) >= 84 {
                    &SPRITE_DINO_BLINK
                } else {
                    &SPRITE_DINO_IDLE
                }
            } else if jump_px > 0 {
                &SPRITE_DINO_IDLE
            } else if (self.tick_count / 3) % 2 == 0 {
                &SPRITE_DINO_RUN_A
            } else {
                &SPRITE_DINO_RUN_B
            };
            draw_bitmap(display, DINO_X, y, DINO_STAND_W, sp, fg);
        }

        // 6. Top HUD: score & high score
        let small = MonoTextStyle::new(&FONT_5X8, fg);
        let right_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Right)
            .build();
        let left_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Left)
            .build();
        let center_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Center)
            .build();

        if self.phase == DinoPhase::Ready {
            let _ = Text::with_text_style("DINO RUN", Point::new(2, 1), small, left_ts).draw(display);
        }

        let show_score = self.milestone_flash == 0 || (self.milestone_flash / 4) % 2 == 0;
        let display_score = if self.milestone_flash > 0 {
            self.last_milestone * 100
        } else {
            self.score
        };

        let mut hud = String::<24>::new();
        if self.high_score > 0 {
            let _ = write!(&mut hud, "HI {:05}", self.high_score);
            if self.phase != DinoPhase::Ready {
                if show_score {
                    let _ = write!(&mut hud, " {:05}", display_score);
                } else {
                    let _ = hud.push_str("      ");
                }
            }
        } else if self.phase != DinoPhase::Ready && show_score {
            let _ = write!(&mut hud, "{:05}", display_score);
        }
        if !hud.is_empty() {
            let _ = Text::with_text_style(hud.as_str(), Point::new(SCREEN_W - 2, 1), small, right_ts)
                .draw(display);
        }

        // 7. Contextual overlays
        match self.phase {
            DinoPhase::Ready => {
                let _ = Rectangle::new(Point::new(8, 26), Size::new(112, 10))
                    .into_styled(PrimitiveStyle::with_fill(bg))
                    .draw(display);
                let _ = Text::with_text_style(
                    "KEY/OK:JUMP  NXT:DUCK",
                    Point::new(SCREEN_W / 2, 27),
                    small,
                    center_ts,
                )
                .draw(display);
                let _ = Rectangle::new(Point::new(0, 56), Size::new(SCREEN_W as u32, 8))
                    .into_styled(PrimitiveStyle::with_fill(bg))
                    .draw(display);
                let _ = Text::with_text_style("<BACK", Point::new(1, 56), small, left_ts)
                    .draw(display);
                let _ = Text::with_text_style("START", Point::new(SCREEN_W / 2, 56), small, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("DUCK>", Point::new(SCREEN_W - 1, 56), small, right_ts)
                    .draw(display);
            }
            DinoPhase::GameOver => {
                // Clean bordered Game Over box in the sky area
                let _ = Rectangle::new(Point::new(18, 11), Size::new(92, 26))
                    .into_styled(PrimitiveStyle::with_fill(bg))
                    .draw(display);
                let _ = Rectangle::new(Point::new(18, 11), Size::new(92, 26))
                    .into_styled(PrimitiveStyle::with_stroke(fg, 1))
                    .draw(display);
                let _ = Text::with_text_style(
                    "G A M E  O V E R",
                    Point::new(SCREEN_W / 2, 14),
                    small,
                    center_ts,
                )
                .draw(display);
                draw_bitmap(display, (SCREEN_W - 9) / 2, 25, 9, &SPRITE_REPLAY, fg);

                // Footer hint below ground line
                let _ = Rectangle::new(Point::new(0, 56), Size::new(SCREEN_W as u32, 8))
                    .into_styled(PrimitiveStyle::with_fill(bg))
                    .draw(display);
                let _ = Text::with_text_style("<BACK", Point::new(1, 56), small, left_ts)
                    .draw(display);
                let _ = Text::with_text_style("RETRY", Point::new(SCREEN_W / 2, 56), small, center_ts)
                    .draw(display);
            }
            DinoPhase::Playing => {}
        }
    }
}

#[inline]
fn draw_pixel<D: DrawTarget<Color = BinaryColor>>(
    display: &mut D,
    x: i32,
    y: i32,
    color: BinaryColor,
) {
    if (0..SCREEN_W).contains(&x) && (0..SCREEN_H).contains(&y) {
        let _ = Pixel(Point::new(x, y), color).draw(display);
    }
}

/// Draw a 1-bpp MSB-aligned row bitmap (width up to 32 px).
fn draw_bitmap<D: DrawTarget<Color = BinaryColor>>(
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

// ---------------------------------------------------------------------------
// Hand-crafted 1-bit pixel art sprites (MSB = leftmost pixel of `width`)
// ---------------------------------------------------------------------------

/// Standing T-Rex (15x16): Idle / Jump pose
#[rustfmt::skip]
const SPRITE_DINO_IDLE: [u32; 16] = [
    0b0000000_1111111_0,
    0b000000_111111111,
    0b000000_110111111,
    0b000000_111111111,
    0b000000_111110000,
    0b000000_111111110,
    0b10000_1111110000,
    0b1000_11111111110,
    0b110_111111110010,
    0b111111111110000,
    0b011111111110000,
    0b001111111100000,
    0b000111111000000,
    0b000110011000000,
    0b000110011000000,
    0b000111011100000,
];

/// Standing T-Rex (15x16): Blinking eye on Ready screen
#[rustfmt::skip]
const SPRITE_DINO_BLINK: [u32; 16] = [
    0b0000000_1111111_0,
    0b000000_111111111,
    0b000000_111111111,
    0b000000_111111111,
    0b000000_111110000,
    0b000000_111111110,
    0b10000_1111110000,
    0b1000_11111111110,
    0b110_111111110010,
    0b111111111110000,
    0b011111111110000,
    0b001111111100000,
    0b000111111000000,
    0b000110011000000,
    0b000110011000000,
    0b000111011100000,
];

/// Standing T-Rex (15x16): Run frame A (left foot raised)
#[rustfmt::skip]
const SPRITE_DINO_RUN_A: [u32; 16] = [
    0b0000000_1111111_0,
    0b000000_111111111,
    0b000000_110111111,
    0b000000_111111111,
    0b000000_111110000,
    0b000000_111111110,
    0b10000_1111110000,
    0b1000_11111111110,
    0b110_111111110010,
    0b111111111110000,
    0b011111111110000,
    0b001111111100000,
    0b000111111000000,
    0b000110011000000,
    0b000111011000000,
    0b000000011100000,
];

/// Standing T-Rex (15x16): Run frame B (right foot raised)
#[rustfmt::skip]
const SPRITE_DINO_RUN_B: [u32; 16] = [
    0b0000000_1111111_0,
    0b000000_111111111,
    0b000000_110111111,
    0b000000_111111111,
    0b000000_111110000,
    0b000000_111111110,
    0b10000_1111110000,
    0b1000_11111111110,
    0b110_111111110010,
    0b111111111110000,
    0b011111111110000,
    0b001111111100000,
    0b000111111000000,
    0b000110011000000,
    0b000110011100000,
    0b000111000000000,
];

/// Standing T-Rex (15x16): Shocked wide-eyed Game Over face
#[rustfmt::skip]
const SPRITE_DINO_DEAD: [u32; 16] = [
    0b0000000_1111111_0,
    0b000000_110001111,
    0b000000_110101111,
    0b000000_110001111,
    0b000000_111110000,
    0b000000_111111110,
    0b10000_1111110000,
    0b1000_11111111110,
    0b110_111111110010,
    0b111111111110000,
    0b011111111110000,
    0b001111111100000,
    0b000111111000000,
    0b000110011000000,
    0b000110011000000,
    0b000111011100000,
];

/// Crouching T-Rex (20x10): Run frame A
#[rustfmt::skip]
const SPRITE_DINO_DUCK_A: [u32; 10] = [
    0b000000000000_11111110,
    0b10000_111111111111111,
    0b1100_1111111111011111,
    0b11111111111111111111,
    0b01111111111111000000,
    0b00111111111111111110,
    0b00011111111111000000,
    0b00001100001100000000,
    0b00001110001100000000,
    0b00000000001110000000,
];

/// Crouching T-Rex (20x10): Run frame B
#[rustfmt::skip]
const SPRITE_DINO_DUCK_B: [u32; 10] = [
    0b000000000000_11111110,
    0b10000_111111111111111,
    0b1100_1111111111011111,
    0b11111111111111111111,
    0b01111111111111000000,
    0b00111111111111111110,
    0b00011111111111000000,
    0b00001100001100000000,
    0b00001100001110000000,
    0b00001110000000000000,
];

/// Small Cactus (8x14)
#[rustfmt::skip]
const SPRITE_CACTUS_S: [u32; 14] = [
    0b00011000,
    0b00011000,
    0b00011010,
    0b10011011,
    0b11011011,
    0b11011011,
    0b11011011,
    0b11111011,
    0b01111111,
    0b00011000,
    0b00011000,
    0b00011000,
    0b00011000,
    0b00011000,
];

/// Tall Cactus (10x18)
#[rustfmt::skip]
const SPRITE_CACTUS_L: [u32; 18] = [
    0b0000110000,
    0b0001111000,
    0b0001111000,
    0b1001111000,
    0b1101111001,
    0b1101111011,
    0b1101111011,
    0b1101111011,
    0b1111111011,
    0b0111111111,
    0b0001111111,
    0b0001111000,
    0b0001111000,
    0b0001111000,
    0b0001111000,
    0b0001111000,
    0b0001111000,
    0b0001111000,
];

/// Double Cactus (16x15)
#[rustfmt::skip]
const SPRITE_CACTUS_2: [u32; 15] = [
    0b0001100000000000,
    0b0001100000000000,
    0b1001101000011000,
    0b1101101100011000,
    0b1101101100011010,
    0b1101101101011011,
    0b1111101111011011,
    0b0111111111011111,
    0b0001100001011110,
    0b0001100000011000,
    0b0001100000011000,
    0b0001100000011000,
    0b0001100000011000,
    0b0001100000011000,
    0b0001100000011000,
];

/// Triple Mini Cactus (18x12)
#[rustfmt::skip]
const SPRITE_CACTUS_3: [u32; 12] = [
    0b001000000110000000,
    0b001000001110000100,
    0b101010101110100101,
    0b101010101110101101,
    0b111010101110101111,
    0b011110111111101110,
    0b001000001110000100,
    0b001000001110000100,
    0b001000001110000100,
    0b001000001110000100,
    0b001000001110000100,
    0b001000001110000100,
];

/// Flying Pterodactyl (18x12): Wings Up
#[rustfmt::skip]
const SPRITE_PTERO_UP: [u32; 12] = [
    0b000000010000000000,
    0b000000111000000000,
    0b000001111100000000,
    0b000100111110000000,
    0b001110111111000000,
    0b111111111111100000,
    0b000011111111111100,
    0b000000111111111110,
    0b000000001111110000,
    0b000000000000000000,
    0b000000000000000000,
    0b000000000000000000,
];

/// Flying Pterodactyl (18x12): Wings Down
#[rustfmt::skip]
const SPRITE_PTERO_DN: [u32; 12] = [
    0b000000000000000000,
    0b000000000000000000,
    0b000000000000000000,
    0b000100000000000000,
    0b001110000000000000,
    0b111111111111000000,
    0b000011111111111100,
    0b000000111111111110,
    0b000000111110000000,
    0b000000111100000000,
    0b000000011100000000,
    0b000000001000000000,
];

/// Pixel Cloud (16x6)
#[rustfmt::skip]
const SPRITE_CLOUD: [u32; 6] = [
    0b0000011110000000,
    0b0000100001100000,
    0b0011000000011000,
    0b0100000000000100,
    0b1000000000000010,
    0b0111111111111110,
];

/// Crescent Moon (7x8)
#[rustfmt::skip]
const SPRITE_MOON: [u32; 8] = [
    0b0011100,
    0b0110000,
    0b1110000,
    0b1110000,
    0b1110000,
    0b1110000,
    0b0110000,
    0b0011100,
];

/// Replay Circular Arrow Icon (9x9)
#[rustfmt::skip]
const SPRITE_REPLAY: [u32; 9] = [
    0b001111010,
    0b011000110,
    0b110001110,
    0b110000000,
    0b110000000,
    0b110000011,
    0b110000011,
    0b011000110,
    0b001111100,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jump_physics_reaches_peak_and_lands() {
        let mut g = DinoGame::new(42);
        assert_eq!(g.phase(), DinoPhase::Ready);
        assert!(g.trigger_jump());
        assert_eq!(g.phase(), DinoPhase::Playing);
        g.set_jump_held(true);

        let mut max_y = 0;
        let mut t = 0u64;
        for _ in 0..30 {
            t += FRAME_MICROS;
            g.tick(t);
            max_y = max_y.max(g.dino_y_fp / FP);
        }
        assert!(max_y >= 20 && max_y <= 30, "peak jump height = {max_y}");
        assert_eq!(g.dino_y_fp, 0, "dino should have landed");
        assert!(g.score() > 0);
    }

    #[test]
    fn standing_hits_mid_ptero_but_ducking_clears_it() {
        let mut g = DinoGame::new(7);
        g.start_run();
        g.dino_y_fp = 0;
        g.dino_vy_fp = 0;
        g.obstacles = [
            Some(Obstacle {
                x_fp: (DINO_X + 2) * FP,
                kind: ObstacleKind::PteroMid,
            }),
            None,
            None,
        ];
        g.set_duck(false);
        assert!(g.check_collision(), "standing dino should hit mid ptero");
        g.set_duck(true);
        assert!(!g.check_collision(), "ducking dino should clear mid ptero");
    }

    #[test]
    fn crashing_transitions_to_game_over_and_restarts_after_lockout() {
        let mut g = DinoGame::new(99);
        g.start_run();
        g.dino_y_fp = 0;
        g.dino_vy_fp = 0;
        g.obstacles[0] = Some(Obstacle {
            x_fp: (DINO_X + 6) * FP,
            kind: ObstacleKind::CactusTall,
        });
        let mut t = 0u64;
        g.tick(t);
        t += FRAME_MICROS;
        g.tick(t);
        assert_eq!(g.phase(), DinoPhase::GameOver);
        // Immediate press during lockout is ignored
        assert!(!g.trigger_jump());
        assert_eq!(g.phase(), DinoPhase::GameOver);
        // Wait out lockout
        for _ in 0..=GAME_OVER_LOCKOUT_TICKS {
            t += FRAME_MICROS;
            g.tick(t);
        }
        assert!(g.trigger_jump());
        assert_eq!(g.phase(), DinoPhase::Playing);
    }
}
