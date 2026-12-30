//! **3D StarRun** — First-person 3D perspective wireframe trench runner & laser shooter!
//!
//! Pure integer 3D perspective projection (`no_std`, zero floating point):
//! - Rush down an infinite 3D wireframe canyon with perspective floor/ceiling ribs
//! - Bank & steer smoothly with `BACK` (Left) / `NEXT` (Right)
//! - Blast spinning 3D wireframe drones with **Morse Key** twin converging lasers
//! - Dodge 3D wireframe barrier walls & fly through glowing 3D energy rings!
//! - Press `OK` to Start / Pause (`<EXIT  RESUME`) / Retry.

use core::fmt::Write as _;

use embedded_graphics::geometry::{Point, Size};
use embedded_graphics::mono_font::ascii::{FONT_5X8, FONT_6X10};
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Line, PrimitiveStyle, Rectangle};
use embedded_graphics::text::{Alignment, Baseline, Text, TextStyleBuilder};
use heapless::String;

use crate::arcade::{draw_bitmap, draw_pixel, GameStep, Rng, SCREEN_H, SCREEN_W};

const FRAME_MICROS: u64 = 33_333; // ~30 FPS
const FOV: i32 = 96; // Perspective focal length
const HORIZON_Y: i32 = 27; // Vanishing point Y
const CENTER_X: i32 = 64; // Vanishing point X
const TRENCH_HALF_W: i32 = 96; // World-space trench half-width
const TRENCH_TOP_Y: i32 = -42; // Ceiling world Y relative to camera
const TRENCH_BOT_Y: i32 = 42; // Floor world Y relative to camera
const MAX_Z: i32 = 340;
const NEAR_Z: i32 = 16;
const HIT_Z: i32 = 26;

const MAX_OBJECTS: usize = 6;
const MAX_SPARKS: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Ready,
    Playing,
    Paused,
    GameOver,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ObjKind {
    /// Solid 3D wireframe barrier pillar/wall: must dodge!
    Wall,
    /// Spinning 3D wireframe diamond drone: shoot with lasers (+50) or dodge!
    Drone,
    /// Glowing 3D wireframe energy ring: fly through it (+30)!
    Ring,
}

#[derive(Clone, Copy)]
struct Obj3D {
    x: i32, // World X (-64..+64)
    y: i32, // World Y (-12..+12)
    z: i32, // Depth (NEAR_Z..MAX_Z)
    half_w: i32,
    kind: ObjKind,
    spin: u8,
}

#[derive(Clone, Copy)]
struct Spark3D {
    x: i32,
    y: i32,
    vx: i32,
    vy: i32,
    ttl: u8,
}

pub struct StarRun3D {
    phase: Phase,
    rng: Rng,
    /// Ship world X position (-68..+68).
    ship_x: i32,
    /// Current banking tilt (-8..+8) for cockpit & horizon roll feel.
    bank: i32,
    steer_left: bool,
    steer_right: bool,
    /// Depth scroll phase for rushing trench ribs (0..40).
    trench_scroll: i32,
    /// Active 3D entities in the trench.
    objects: [Option<Obj3D>; MAX_OBJECTS],
    /// 2D screen-space explosion particles.
    sparks: [Option<Spark3D>; MAX_SPARKS],
    /// Twin laser beam flash ticks remaining + target screen point.
    laser_ttl: u8,
    laser_target: Point,
    laser_cooldown: u8,
    /// Damage screen-flash / invulnerability ticks.
    hit_flash: u8,
    /// Ring pickup flash ticks.
    ring_flash: u8,
    shields: u8,
    score: u32,
    high_score: u32,
    kills: u32,
    distance: u32,
    spawn_cd: i32,
    tick_count: u32,
    last_tick_us: Option<u64>,
}

impl StarRun3D {
    pub fn new(seed: u32, high_score: u32) -> Self {
        Self {
            phase: Phase::Ready,
            rng: Rng::new(seed),
            ship_x: 0,
            bank: 0,
            steer_left: false,
            steer_right: false,
            trench_scroll: 0,
            objects: [None; MAX_OBJECTS],
            sparks: [None; MAX_SPARKS],
            laser_ttl: 0,
            laser_target: Point::new(CENTER_X, HORIZON_Y + 4),
            laser_cooldown: 0,
            hit_flash: 0,
            ring_flash: 0,
            shields: 3,
            score: 0,
            high_score,
            kills: 0,
            distance: 0,
            spawn_cd: 18,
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
        self.ship_x = 0;
        self.bank = 0;
        self.objects = [None; MAX_OBJECTS];
        self.sparks = [None; MAX_SPARKS];
        self.laser_ttl = 0;
        self.laser_cooldown = 0;
        self.hit_flash = 0;
        self.ring_flash = 0;
        self.shields = 3;
        self.score = 0;
        self.kills = 0;
        self.distance = 0;
        self.spawn_cd = 10;
        self.rng.mix(self.tick_count);
        // Spawn an inviting opening drone straight ahead!
        self.objects[0] = Some(Obj3D {
            x: 0,
            y: 0,
            z: 260,
            half_w: 22,
            kind: ObjKind::Drone,
            spin: 0,
        });
    }

    pub fn set_steer(&mut self, left: bool, right: bool) {
        self.steer_left = left;
        self.steer_right = right;
    }

    pub fn on_back_press(&mut self) -> GameStep {
        match self.phase {
            Phase::Ready | Phase::Paused | Phase::GameOver => GameStep {
                redraw: true,
                exit: true,
            },
            Phase::Playing => GameStep::default(), // smooth left steering via set_steer
        }
    }

    pub fn on_ok_press(&mut self) -> GameStep {
        match self.phase {
            Phase::Ready | Phase::GameOver => {
                self.start_run();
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
                self.last_tick_us = None;
                GameStep {
                    redraw: true,
                    exit: false,
                }
            }
        }
    }

    /// Fire twin converging 3D lasers (Morse Key). Also starts/resumes from Ready/GameOver!
    pub fn on_fire(&mut self) -> GameStep {
        match self.phase {
            Phase::Ready | Phase::GameOver => {
                self.start_run();
                return GameStep {
                    redraw: true,
                    exit: false,
                };
            }
            Phase::Paused => {
                self.phase = Phase::Playing;
                self.last_tick_us = None;
                return GameStep {
                    redraw: true,
                    exit: false,
                };
            }
            Phase::Playing => {}
        }

        if self.laser_cooldown > 0 {
            return GameStep::default();
        }
        self.laser_ttl = 4;
        self.laser_cooldown = 5;
        self.laser_target = Point::new(CENTER_X, HORIZON_Y + 5);

        // Find the nearest Drone lined up with our crosshair (`|obj.x - ship_x| <= half_w + 16`)
        let mut best: Option<(usize, i32)> = None;
        for (i, slot) in self.objects.iter().enumerate() {
            if let Some(obj) = slot {
                if obj.kind == ObjKind::Drone && obj.z >= HIT_Z && obj.z <= MAX_Z {
                    let dx = (obj.x - self.ship_x).abs();
                    if dx <= obj.half_w + 16 {
                        if best.is_none_or(|(_, bz)| obj.z < bz) {
                            best = Some((i, obj.z));
                        }
                    }
                }
            }
        }

        if let Some((idx, _)) = best {
            let obj = self.objects[idx].take().unwrap();
            let pt = self.project(obj.x, obj.y, obj.z);
            self.laser_target = pt;
            self.spawn_explosion(pt.x, pt.y);
            self.kills += 1;
            self.score = self.score.saturating_add(50);
            if self.score > self.high_score {
                self.high_score = self.score;
            }
        }

        GameStep {
            redraw: true,
            exit: false,
        }
    }

    fn spawn_explosion(&mut self, cx: i32, cy: i32) {
        let dirs: [(i32, i32); 8] = [
            (-3, -2),
            (3, -2),
            (-3, 2),
            (3, 2),
            (0, -3),
            (0, 3),
            (-4, 0),
            (4, 0),
        ];
        for (i, &(vx, vy)) in dirs.iter().enumerate() {
            self.sparks[i] = Some(Spark3D {
                x: cx,
                y: cy,
                vx,
                vy,
                ttl: 8,
            });
        }
    }

    fn speed(&self) -> i32 {
        // Starts at 6 world-units/tick, accelerates smoothly up to 13
        (6 + (self.distance / 220) as i32).min(13)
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
                    // Gently cruise down the empty 3D trench on the title screen!
                    self.trench_scroll = (self.trench_scroll + 4) % 40;
                    redraw = true;
                }
                Phase::Paused | Phase::GameOver => {}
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
        let spd = self.speed();
        self.distance = self.distance.saturating_add(1);
        if self.distance % 10 == 0 {
            self.score = self.score.saturating_add(1);
            if self.score > self.high_score {
                self.high_score = self.score;
            }
        }
        self.trench_scroll = (self.trench_scroll + spd) % 40;

        if self.laser_ttl > 0 {
            self.laser_ttl -= 1;
        }
        if self.laser_cooldown > 0 {
            self.laser_cooldown -= 1;
        }
        if self.hit_flash > 0 {
            self.hit_flash -= 1;
        }
        if self.ring_flash > 0 {
            self.ring_flash -= 1;
        }

        // Smooth ship steering & banking tilt
        if self.steer_left && !self.steer_right {
            self.ship_x = (self.ship_x - 5).max(-66);
            self.bank = (self.bank - 2).max(-6);
        } else if self.steer_right && !self.steer_left {
            self.ship_x = (self.ship_x + 5).min(66);
            self.bank = (self.bank + 2).min(6);
        } else if self.bank > 0 {
            self.bank -= 1;
        } else if self.bank < 0 {
            self.bank += 1;
        }

        // Update explosion sparks
        for slot in self.sparks.iter_mut() {
            if let Some(s) = slot {
                s.x += s.vx;
                s.y += s.vy;
                if s.ttl <= 1 {
                    *slot = None;
                } else {
                    s.ttl -= 1;
                }
            }
        }

        // Advance 3D objects toward camera & resolve collisions at z <= HIT_Z
        for slot in self.objects.iter_mut() {
            let Some(mut obj) = *slot else {
                continue;
            };
            obj.z -= spd;
            obj.spin = obj.spin.wrapping_add(1);

            if obj.z <= HIT_Z {
                let dx = (obj.x - self.ship_x).abs();
                match obj.kind {
                    ObjKind::Ring => {
                        if dx <= obj.half_w + 14 {
                            self.score = self.score.saturating_add(30);
                            if self.score > self.high_score {
                                self.high_score = self.score;
                            }
                            self.ring_flash = 6;
                            *slot = None;
                            continue;
                        }
                    }
                    ObjKind::Wall | ObjKind::Drone => {
                        if dx <= obj.half_w + 6 && self.hit_flash == 0 {
                            self.hit_flash = 16;
                            *slot = None;
                            if self.shields > 1 {
                                self.shields -= 1;
                            } else {
                                self.shields = 0;
                                self.phase = Phase::GameOver;
                            }
                            continue;
                        }
                    }
                }
            }

            if obj.z < NEAR_Z {
                *slot = None;
            } else {
                *slot = Some(obj);
            }
        }

        if self.phase != Phase::Playing {
            return;
        }

        // Spawn new 3D trench obstacles/drones/rings
        self.spawn_cd -= 1;
        if self.spawn_cd <= 0 {
            self.spawn_object();
            let base = (26 - (self.distance / 280) as i32).max(11);
            self.spawn_cd = base + (self.rng.range(9) as i32);
        }
    }

    fn spawn_object(&mut self) {
        let Some(idx) = self.objects.iter().position(|s| s.is_none()) else {
            return;
        };
        // Pick one of 3 crisp lanes: Left (-48), Center (0), Right (+48)
        let lanes = [-48, 0, 48];
        let lane = lanes[self.rng.range(3) as usize];
        let roll = self.rng.range(100);
        let (kind, half_w) = if roll < 42 {
            (ObjKind::Drone, 20)
        } else if roll < 80 {
            (ObjKind::Wall, 26)
        } else {
            (ObjKind::Ring, 22)
        };
        self.objects[idx] = Some(Obj3D {
            x: lane,
            y: 0,
            z: MAX_Z,
            half_w,
            kind,
            spin: self.rng.range(16) as u8,
        });
    }

    /// Project a 3D world point `(wx, wy, wz)` relative to the player camera onto 128x64 screen.
    #[inline]
    fn project(&self, wx: i32, wy: i32, wz: i32) -> Point {
        let z = wz.max(8);
        let rx = wx - self.ship_x;
        // Subtle banking roll tilts screen Y slightly with horizontal offset
        let sx = CENTER_X + (rx * FOV) / z;
        let sy = HORIZON_Y + (wy * FOV) / z + ((rx * self.bank) / (z * 3).max(1));
        Point::new(sx, sy)
    }

    pub fn render<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let invert = self.hit_flash > 11;
        let bg = if invert {
            BinaryColor::On
        } else {
            BinaryColor::Off
        };
        let fg = if invert {
            BinaryColor::Off
        } else {
            BinaryColor::On
        };
        let _ = display.clear(bg);

        let stroke = PrimitiveStyle::with_stroke(fg, 1);

        // 1. 3D Perspective Trench Walls (4 corner rails rushing from horizon to screen edges)
        let corners = [
            (-TRENCH_HALF_W, TRENCH_TOP_Y),
            (TRENCH_HALF_W, TRENCH_TOP_Y),
            (TRENCH_HALF_W, TRENCH_BOT_Y),
            (-TRENCH_HALF_W, TRENCH_BOT_Y),
        ];
        for &(cx, cy) in &corners {
            let p_far = self.project(cx, cy, MAX_Z);
            let p_near = self.project(cx, cy, NEAR_Z);
            let _ = Line::new(p_far, p_near).into_styled(stroke).draw(display);
        }

        // Far horizon box
        let f_tl = self.project(-TRENCH_HALF_W, TRENCH_TOP_Y, MAX_Z);
        let f_tr = self.project(TRENCH_HALF_W, TRENCH_TOP_Y, MAX_Z);
        let f_br = self.project(TRENCH_HALF_W, TRENCH_BOT_Y, MAX_Z);
        let f_bl = self.project(-TRENCH_HALF_W, TRENCH_BOT_Y, MAX_Z);
        let _ = Line::new(f_tl, f_tr).into_styled(stroke).draw(display);
        let _ = Line::new(f_tr, f_br).into_styled(stroke).draw(display);
        let _ = Line::new(f_br, f_bl).into_styled(stroke).draw(display);
        let _ = Line::new(f_bl, f_tl).into_styled(stroke).draw(display);

        // Rushing depth ribs along floor & walls (gives intense 3D forward speed!)
        let mut z = MAX_Z - self.trench_scroll;
        while z > NEAR_Z + 6 {
            let bl = self.project(-TRENCH_HALF_W, TRENCH_BOT_Y, z);
            let br = self.project(TRENCH_HALF_W, TRENCH_BOT_Y, z);
            let tl = self.project(-TRENCH_HALF_W, TRENCH_TOP_Y, z);
            let tr = self.project(TRENCH_HALF_W, TRENCH_TOP_Y, z);
            // Floor rib
            let _ = Line::new(bl, br).into_styled(stroke).draw(display);
            // Left & right vertical wall ribs
            let _ = Line::new(tl, bl).into_styled(stroke).draw(display);
            let _ = Line::new(tr, br).into_styled(stroke).draw(display);
            z -= 40;
        }

        // 2. Render 3D Objects sorted far-to-near (painter's order!)
        let mut order: [(usize, i32); MAX_OBJECTS] = [(0, -1); MAX_OBJECTS];
        let mut n = 0usize;
        for (i, slot) in self.objects.iter().enumerate() {
            if let Some(o) = slot {
                order[n] = (i, o.z);
                n += 1;
            }
        }
        // Tiny insertion sort descending by z
        for i in 1..n {
            let key = order[i];
            let mut j = i;
            while j > 0 && order[j - 1].1 < key.1 {
                order[j] = order[j - 1];
                j -= 1;
            }
            order[j] = key;
        }

        for &(idx, _) in &order[..n] {
            if let Some(obj) = self.objects[idx] {
                self.render_object(display, obj, bg, fg);
            }
        }

        // 3. Explosion sparks
        for s in self.sparks.iter().flatten() {
            draw_pixel(display, s.x, s.y, fg);
            draw_pixel(display, s.x + 1, s.y, fg);
        }

        // 4. Twin converging 3D lasers
        if self.laser_ttl > 0 {
            let _ = Line::new(Point::new(14, SCREEN_H - 2), self.laser_target)
                .into_styled(stroke)
                .draw(display);
            let _ = Line::new(Point::new(SCREEN_W - 15, SCREEN_H - 2), self.laser_target)
                .into_styled(stroke)
                .draw(display);
        }

        // 5. Targeting crosshair & banking starfighter nose/wings at bottom center
        if self.phase == Phase::Playing {
            // Subtle crosshair in center
            let cx = CENTER_X;
            let cy = HORIZON_Y + 5;
            draw_pixel(display, cx - 4, cy, fg);
            draw_pixel(display, cx - 3, cy, fg);
            draw_pixel(display, cx + 3, cy, fg);
            draw_pixel(display, cx + 4, cy, fg);
            draw_pixel(display, cx, cy - 3, fg);
            draw_pixel(display, cx, cy + 3, fg);

            // Banking starfighter silhouette at bottom
            let by = 56;
            let tilt = self.bank / 2;
            let nose = Point::new(CENTER_X, by - 5);
            let lw = Point::new(CENTER_X - 14, by + 3 - tilt);
            let rw = Point::new(CENTER_X + 14, by + 3 + tilt);
            let tail = Point::new(CENTER_X, by + 1);
            let _ = Line::new(nose, lw).into_styled(stroke).draw(display);
            let _ = Line::new(nose, rw).into_styled(stroke).draw(display);
            let _ = Line::new(lw, tail).into_styled(stroke).draw(display);
            let _ = Line::new(rw, tail).into_styled(stroke).draw(display);
        }

        // 6. Top HUD strip (cleared cleanly behind text)
        let _ = Rectangle::new(Point::new(0, 0), Size::new(SCREEN_W as u32, 10))
            .into_styled(PrimitiveStyle::with_fill(bg))
            .draw(display);
        let small = MonoTextStyle::new(&FONT_5X8, fg);
        let inv_small = MonoTextStyle::new(&FONT_5X8, bg);
        let body = MonoTextStyle::new(&FONT_6X10, fg);
        let left_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Left)
            .build();
        let center_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Center)
            .build();

        let mut sc = String::<16>::new();
        if self.ring_flash > 0 {
            let _ = write!(&mut sc, "+30! {:04}", self.score.min(9999));
        } else {
            let _ = write!(&mut sc, "SC:{:04}", self.score.min(9999));
        }
        let _ = Text::with_text_style(sc.as_str(), Point::new(2, 1), small, left_ts).draw(display);

        // Shield hearts on top right
        for i in 0..3u8 {
            let hx = SCREEN_W - 26 + (i as i32) * 8;
            if i < self.shields {
                draw_bitmap(display, hx, 1, 7, &SPRITE_HEART_FULL, fg);
            } else {
                draw_bitmap(display, hx, 1, 7, &SPRITE_HEART_EMPTY, fg);
            }
        }

        // 7. Contextual Overlays
        match self.phase {
            Phase::Ready => {
                let _ = Rectangle::new(Point::new(10, 14), Size::new(108, 38))
                    .into_styled(PrimitiveStyle::with_fill(bg))
                    .draw(display);
                let _ = Rectangle::new(Point::new(10, 14), Size::new(108, 38))
                    .into_styled(PrimitiveStyle::with_stroke(fg, 1))
                    .draw(display);
                let _ = Text::with_text_style("3D STARRUN", Point::new(64, 17), body, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("<STEER L  STEER R>", Point::new(64, 29), small, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("KEY:FIRE  OK:START", Point::new(64, 39), small, center_ts)
                    .draw(display);
            }
            Phase::Paused => {
                let _ = Rectangle::new(Point::new(22, 20), Size::new(84, 24))
                    .into_styled(PrimitiveStyle::with_fill(bg))
                    .draw(display);
                let _ = Rectangle::new(Point::new(22, 20), Size::new(84, 24))
                    .into_styled(PrimitiveStyle::with_stroke(fg, 1))
                    .draw(display);
                let _ = Text::with_text_style("PAUSED", Point::new(64, 23), body, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("<EXIT   OK:GO", Point::new(64, 34), small, center_ts)
                    .draw(display);
            }
            Phase::GameOver => {
                let _ = Rectangle::new(Point::new(18, 16), Size::new(92, 34))
                    .into_styled(PrimitiveStyle::with_fill(bg))
                    .draw(display);
                let _ = Rectangle::new(Point::new(18, 16), Size::new(92, 34))
                    .into_styled(PrimitiveStyle::with_stroke(fg, 1))
                    .draw(display);
                let _ = Rectangle::new(Point::new(20, 18), Size::new(88, 9))
                    .into_styled(PrimitiveStyle::with_fill(fg))
                    .draw(display);
                let _ = Text::with_text_style("GAME OVER", Point::new(64, 19), inv_small, center_ts)
                    .draw(display);
                let mut s = String::<20>::new();
                let _ = write!(&mut s, "SC:{}  HI:{}", self.score, self.high_score);
                let _ = Text::with_text_style(s.as_str(), Point::new(64, 30), small, center_ts)
                    .draw(display);
                let _ = Text::with_text_style("<BACK  OK:RETRY", Point::new(64, 40), small, center_ts)
                    .draw(display);
            }
            Phase::Playing => {}
        }
    }

    fn render_object<D: DrawTarget<Color = BinaryColor>>(
        &self,
        display: &mut D,
        obj: Obj3D,
        bg: BinaryColor,
        fg: BinaryColor,
    ) {
        let stroke = PrimitiveStyle::with_stroke(fg, 1);
        match obj.kind {
            ObjKind::Wall => {
                // Solid occluded 3D barrier block rising from floor with X-bracing
                let tl = self.project(obj.x - obj.half_w, -26, obj.z);
                let br = self.project(obj.x + obj.half_w, TRENCH_BOT_Y, obj.z);
                let w = (br.x - tl.x).max(2) as u32;
                let h = (br.y - tl.y).max(2) as u32;
                let _ = Rectangle::new(tl, Size::new(w, h))
                    .into_styled(PrimitiveStyle::with_fill(bg))
                    .draw(display);
                let _ = Rectangle::new(tl, Size::new(w, h))
                    .into_styled(stroke)
                    .draw(display);
                // Diagonal X brace so solid barriers are unmistakably "DODGE!"
                let _ = Line::new(tl, br).into_styled(stroke).draw(display);
                let _ = Line::new(Point::new(br.x, tl.y), Point::new(tl.x, br.y))
                    .into_styled(stroke)
                    .draw(display);
            }
            ObjKind::Drone => {
                // Spinning 3D TIE-fighter / diamond enemy drone ("SHOOT ME!")
                let c = self.project(obj.x, obj.y, obj.z);
                let rx = ((obj.half_w * FOV) / obj.z.max(8)).max(3);
                let ry = ((18 * FOV) / obj.z.max(8)).max(3);
                let top = Point::new(c.x, c.y - ry);
                let bot = Point::new(c.x, c.y + ry);
                let left = Point::new(c.x - rx, c.y);
                let right = Point::new(c.x + rx, c.y);
                // Diamond fuselage
                let _ = Line::new(top, right).into_styled(stroke).draw(display);
                let _ = Line::new(right, bot).into_styled(stroke).draw(display);
                let _ = Line::new(bot, left).into_styled(stroke).draw(display);
                let _ = Line::new(left, top).into_styled(stroke).draw(display);
                // Side TIE wings
                let _ = Line::new(Point::new(c.x - rx, c.y - ry), Point::new(c.x - rx, c.y + ry))
                    .into_styled(stroke)
                    .draw(display);
                let _ = Line::new(Point::new(c.x + rx, c.y - ry), Point::new(c.x + rx, c.y + ry))
                    .into_styled(stroke)
                    .draw(display);
                // Pulsing core pixel
                if (obj.spin / 3) % 2 == 0 {
                    let _ = Rectangle::new(Point::new(c.x - 1, c.y - 1), Size::new(3, 3))
                        .into_styled(PrimitiveStyle::with_fill(fg))
                        .draw(display);
                }
            }
            ObjKind::Ring => {
                // Glowing octagonal 3D bonus ring ("FLY THROUGH!")
                let c = self.project(obj.x, obj.y, obj.z);
                let r = ((obj.half_w * FOV) / obj.z.max(8)).max(3);
                let d = (r * 7) / 10;
                let pts = [
                    Point::new(c.x, c.y - r),
                    Point::new(c.x + d, c.y - d),
                    Point::new(c.x + r, c.y),
                    Point::new(c.x + d, c.y + d),
                    Point::new(c.x, c.y + r),
                    Point::new(c.x - d, c.y + d),
                    Point::new(c.x - r, c.y),
                    Point::new(c.x - d, c.y - d),
                ];
                for i in 0..8 {
                    let _ = Line::new(pts[i], pts[(i + 1) % 8])
                        .into_styled(stroke)
                        .draw(display);
                }
            }
        }
    }
}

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
    fn laser_blasts_aligned_3d_drone_and_pause_exits() {
        let mut g = StarRun3D::new(7, 0);
        assert_eq!(g.phase(), Phase::Ready);
        g.on_ok_press();
        assert_eq!(g.phase(), Phase::Playing);
        // Opening drone is straight ahead at x=0, z=260 -> firing blasts it!
        assert!(g.on_fire().redraw);
        assert_eq!(g.score(), 50);
        assert!(g.objects[0].is_none());

        // Steering shifts ship_x smoothly
        g.set_steer(true, false);
        let mut t = 0u64;
        g.tick(t);
        t += FRAME_MICROS;
        g.tick(t);
        assert!(g.ship_x < 0);

        // OK pauses, BACK exits
        g.on_ok_press();
        assert_eq!(g.phase(), Phase::Paused);
        assert!(g.on_back_press().exit);
    }
}
