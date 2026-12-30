//! **3D Toybox** — Real-time integer-trig 3D graphics demos for the 128x64 monochrome OLED:
//! 1. **3D Shaded Donut (`donut.c`)** with 4x4 Bayer ordered dithering
//! 2. **3D Spinning Cube + Inner Octahedron** perspective wireframe
//! 3. **3D Starfield Warp** (hold Morse key for hyperdrive boost!)
//! (`no_std`, pure integer fixed-point math — zero floating point!).

use alloc::vec;
use core::fmt::Write as _;

use embedded_graphics::geometry::Point;
use embedded_graphics::mono_font::ascii::FONT_5X8;
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Line, PrimitiveStyle};
use embedded_graphics::text::{Alignment, Baseline, Text, TextStyleBuilder};
use heapless::String;

use crate::arcade::{draw_pixel, GameStep, Rng, SCREEN_H, SCREEN_W};

const FRAME_MICROS: u64 = 33_333; // ~30 FPS

/// 64-entry quarter-wave sine table scaled by 1024 (`sin(2*pi*i/256) * 1024`).
#[rustfmt::skip]
const QUARTER_SIN: [i16; 65] = [
       0,   25,   50,   75,  100,  125,  150,  175,
     200,  224,  249,  273,  297,  321,  345,  368,
     392,  415,  438,  461,  483,  505,  527,  549,
     570,  591,  612,  632,  652,  671,  690,  709,
     727,  745,  762,  779,  795,  811,  826,  841,
     855,  869,  882,  895,  907,  919,  930,  940,
     950,  959,  968,  976,  984,  991,  997, 1002,
    1007, 1012, 1015, 1018, 1021, 1022, 1023, 1024,
    1024,
];

#[inline]
fn sin256(a: u8) -> i32 {
    let q = a >> 6;
    let idx = (a & 63) as usize;
    match q {
        0 => i32::from(QUARTER_SIN[idx]),
        1 => i32::from(QUARTER_SIN[64 - idx]),
        2 => -i32::from(QUARTER_SIN[idx]),
        _ => -i32::from(QUARTER_SIN[64 - idx]),
    }
}

#[inline]
fn cos256(a: u8) -> i32 {
    sin256(a.wrapping_add(64))
}

/// 4x4 Bayer ordered dithering threshold matrix (`0..15`).
#[rustfmt::skip]
const BAYER4: [[i32; 4]; 4] = [
    [ 0,  8,  2, 10],
    [12,  4, 14,  6],
    [ 3, 11,  1,  9],
    [15,  7, 13,  5],
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scene {
    Donut,
    Cube,
    Starfield,
}

impl Scene {
    fn next(self) -> Self {
        match self {
            Self::Donut => Self::Cube,
            Self::Cube => Self::Starfield,
            Self::Starfield => Self::Donut,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Donut => "3D DONUT",
            Self::Cube => "3D CUBE",
            Self::Starfield => "STARFIELD",
        }
    }
}

#[derive(Clone, Copy)]
struct Star {
    x: i32, // -512..512
    y: i32, // -256..256
    z: i32, // 4..256
}

const NUM_STARS: usize = 64;

pub struct Toybox3D {
    scene: Scene,
    angle_a: u16, // 8.8 fixed angle (high byte = 0..255)
    angle_b: u16,
    paused: bool,
    turbo: bool,
    stars: [Star; NUM_STARS],
    rng: Rng,
    last_tick_us: Option<u64>,
}

impl Toybox3D {
    pub fn new(seed: u32) -> Self {
        let mut rng = Rng::new(seed);
        let mut stars = [Star { x: 0, y: 0, z: 128 }; NUM_STARS];
        for s in stars.iter_mut() {
            *s = Self::spawn_star(&mut rng, true);
        }
        Self {
            scene: Scene::Donut,
            angle_a: 24 << 8,
            angle_b: 40 << 8,
            paused: false,
            turbo: false,
            stars,
            rng,
            last_tick_us: None,
        }
    }

    pub fn scene(&self) -> Scene {
        self.scene
    }

    fn spawn_star(rng: &mut Rng, random_z: bool) -> Star {
        let mut x = (rng.range(640) as i32) - 320;
        let y = (rng.range(320) as i32) - 160;
        if x.abs() < 18 && y.abs() < 14 {
            x += 48;
        }
        let z = if random_z {
            20 + (rng.range(236) as i32)
        } else {
            252
        };
        Star { x, y, z }
    }

    pub fn set_turbo(&mut self, turbo: bool) {
        self.turbo = turbo;
    }

    pub fn on_ok_press(&mut self) -> GameStep {
        self.paused = !self.paused;
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    pub fn on_next_press(&mut self) -> GameStep {
        self.scene = self.scene.next();
        self.paused = false;
        GameStep {
            redraw: true,
            exit: false,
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
        let steps = (elapsed / FRAME_MICROS).min(2) as u32;
        self.last_tick_us = Some(if elapsed > FRAME_MICROS * 4 {
            now_us
        } else {
            last + u64::from(steps) * FRAME_MICROS
        });

        if self.paused {
            return GameStep::default();
        }

        let mult: u16 = if self.turbo { 3 } else { 1 };
        for _ in 0..steps {
            self.angle_a = self.angle_a.wrapping_add(440 * mult);
            self.angle_b = self.angle_b.wrapping_add(275 * mult);
            if self.scene == Scene::Starfield {
                let dz = if self.turbo { 14 } else { 5 };
                for i in 0..NUM_STARS {
                    self.stars[i].z -= dz;
                    if self.stars[i].z <= 6 {
                        self.stars[i] = Self::spawn_star(&mut self.rng, false);
                    }
                }
            }
        }
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    pub fn render<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let _ = display.clear(BinaryColor::Off);
        match self.scene {
            Scene::Donut => self.render_donut(display),
            Scene::Cube => self.render_cube(display),
            Scene::Starfield => self.render_starfield(display),
        }

        // Compact top HUD
        let small = MonoTextStyle::new(&FONT_5X8, BinaryColor::On);
        let left_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Left)
            .build();
        let right_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Right)
            .build();

        let _ = Text::with_text_style(self.scene.title(), Point::new(1, 1), small, left_ts)
            .draw(display);

        let mut badge = String::<14>::new();
        if self.paused {
            let _ = badge.push_str("PAUSED  NXT>");
        } else if self.turbo {
            let _ = badge.push_str("WARP!   NXT>");
        } else {
            let _ = write!(&mut badge, "KEY:3x  NXT>");
        }
        let _ = Text::with_text_style(badge.as_str(), Point::new(SCREEN_W - 1, 1), small, right_ts)
            .draw(display);
    }

    /// Integer-math 3D Torus renderer with Z-buffer and 4x4 Bayer ordered dithering.
    fn render_donut<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        const VW: usize = 76;
        const VH: usize = 54;
        const VX0: i32 = (SCREEN_W - VW as i32) / 2;
        const VY0: i32 = 10;

        let mut zbuf = vec![i16::MIN; VW * VH];
        let mut lbuf = vec![-1i8; VW * VH];

        let sa = sin256((self.angle_a >> 8) as u8);
        let ca = cos256((self.angle_a >> 8) as u8);
        let sb = sin256((self.angle_b >> 8) as u8);
        let cb = cos256((self.angle_b >> 8) as u8);

        // R1 = 1.0 (1024), R2 = 2.0 (2048), K2 = 5.0 (5120)
        // Dense integer torus sampling (51x85) for smooth Bayer-dithered shading.
        let mut theta: u16 = 0;
        while theta < 256 {
            let ct = cos256(theta as u8);
            let st = sin256(theta as u8);
            let h = ct + 2048; // R2 + R1*cos(theta) in Q10

            let mut phi: u16 = 0;
            while phi < 256 {
                let cp = cos256(phi as u8);
                let sp = sin256(phi as u8);

                // 3D torus coordinates in Q10
                let sp_h = (sp * h) >> 10;
                let cp_h = (cp * h) >> 10;
                let z = ((sp_h * sa + st * ca) >> 10) + 5120; // > 0
                if z > 512 {
                    let t = (sp_h * ca - st * sa) >> 10;
                    let x = (cp_h * cb - t * sb) >> 10;
                    let y = (cp_h * sb + t * cb) >> 10;

                    // Perspective projection onto 76x54 viewport (fits cleanly with margin)
                    let sx = (VW as i32) / 2 + (x * 40) / z;
                    let sy = (VH as i32) / 2 + (y * 40) / z;

                    if (0..VW as i32).contains(&sx) && (0..VH as i32).contains(&sy) {
                        let ooz = (32767 * 256 / z).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                        let idx = (sy as usize) * VW + (sx as usize);
                        if ooz > zbuf[idx] {
                            zbuf[idx] = ooz;
                            // Lambertian surface normal dot light direction (0, 1, -1)
                            let n1 = (sp * ct) >> 10;
                            let n2 = (cp * ct) >> 10;
                            let lum = (((st * sa - n1 * ca) >> 10) * cb
                                - ((n1 * sa + st * ca) >> 10)
                                - ((n2 * sb) >> 10))
                                >> 6; // roughly -24..+24
                            // Map luminance to 1..15 (keep silhouette subtly visible at lum=1)
                            let shade = ((lum + 12) * 15 / 26).clamp(1, 15) as i8;
                            lbuf[idx] = shade;
                        }
                    }
                }
                phi += 3;
            }
            theta += 5;
        }

        // Flush shaded buffer through 4x4 Bayer ordered dithering
        for y in 0..VH {
            let bayer_row = &BAYER4[y & 3];
            for x in 0..VW {
                let shade = i32::from(lbuf[y * VW + x]);
                if shade >= 0 && shade > bayer_row[x & 3] {
                    draw_pixel(display, VX0 + x as i32, VY0 + y as i32, BinaryColor::On);
                }
            }
        }
    }

    /// 3D perspective wireframe Cube with counter-rotating inner Octahedron.
    fn render_cube<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let a = (self.angle_a >> 8) as u8;
        let b = (self.angle_b >> 8) as u8;
        let sa = sin256(a);
        let ca = cos256(a);
        let sb = sin256(b);
        let cb = cos256(b);

        let project = |vx: i32, vy: i32, vz: i32, sa: i32, ca: i32, sb: i32, cb: i32| -> Point {
            // Rotate Y then X
            let x1 = (vx * cb + vz * sb) >> 10;
            let z1 = (-vx * sb + vz * cb) >> 10;
            let y2 = (vy * ca - z1 * sa) >> 10;
            let z2 = (vy * sa + z1 * ca) >> 10;
            let dist = z2 + 3600;
            let sx = 64 + (x1 * 54) / dist;
            let sy = 38 + (y2 * 54) / dist;
            Point::new(sx, sy)
        };

        // Outer cube vertices (Q10, half-size = 1024)
        let verts: [(i32, i32, i32); 8] = [
            (-1024, -1024, -1024),
            ( 1024, -1024, -1024),
            ( 1024,  1024, -1024),
            (-1024,  1024, -1024),
            (-1024, -1024,  1024),
            ( 1024, -1024,  1024),
            ( 1024,  1024,  1024),
            (-1024,  1024,  1024),
        ];
        let mut pts = [Point::zero(); 8];
        for (i, &(vx, vy, vz)) in verts.iter().enumerate() {
            pts[i] = project(vx, vy, vz, sa, ca, sb, cb);
        }
        let edges: [(usize, usize); 12] = [
            (0, 1), (1, 2), (2, 3), (3, 0),
            (4, 5), (5, 6), (6, 7), (7, 4),
            (0, 4), (1, 5), (2, 6), (3, 7),
        ];
        let stroke = PrimitiveStyle::with_stroke(BinaryColor::On, 1);
        for (i, j) in edges {
            let _ = Line::new(pts[i], pts[j]).into_styled(stroke).draw(display);
        }

        // Inner counter-rotating octahedron
        let sa2 = sin256(a.wrapping_neg());
        let ca2 = cos256(a.wrapping_neg());
        let sb2 = sin256(b.wrapping_mul(2));
        let cb2 = cos256(b.wrapping_mul(2));
        let oct: [(i32, i32, i32); 6] = [
            ( 720,    0,    0),
            (-720,    0,    0),
            (   0,  720,    0),
            (   0, -720,    0),
            (   0,    0,  720),
            (   0,    0, -720),
        ];
        let mut opts = [Point::zero(); 6];
        for (i, &(vx, vy, vz)) in oct.iter().enumerate() {
            opts[i] = project(vx, vy, vz, sa2, ca2, sb2, cb2);
        }
        let o_edges: [(usize, usize); 12] = [
            (0, 2), (0, 3), (0, 4), (0, 5),
            (1, 2), (1, 3), (1, 4), (1, 5),
            (2, 4), (4, 3), (3, 5), (5, 2),
        ];
        for (i, j) in o_edges {
            let _ = Line::new(opts[i], opts[j]).into_styled(stroke).draw(display);
        }
    }

    /// 3D Starfield with speed-stretched warp streaks.
    fn render_starfield<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let stroke = PrimitiveStyle::with_stroke(BinaryColor::On, 1);
        let trail_dz = if self.turbo { 48 } else { 14 };
        for s in &self.stars {
            let sx = 64 + (s.x * 28) / s.z;
            let sy = 36 + (s.y * 28) / s.z;
            if !(0..SCREEN_W).contains(&sx) || !(10..SCREEN_H).contains(&sy) {
                continue;
            }
            if self.turbo || s.z < 120 {
                let pz = s.z + trail_dz;
                let px = 64 + (s.x * 28) / pz;
                let py = 36 + (s.y * 28) / pz;
                let _ = Line::new(Point::new(px, py), Point::new(sx, sy))
                    .into_styled(stroke)
                    .draw(display);
            } else {
                draw_pixel(display, sx, sy, BinaryColor::On);
            }
            // Bright nearby stars get a 2x2 pixel head
            if s.z < 75 {
                draw_pixel(display, sx + 1, sy, BinaryColor::On);
                draw_pixel(display, sx, sy + 1, BinaryColor::On);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sin_lut_is_symmetric_and_scenes_cycle() {
        assert_eq!(sin256(0), 0);
        assert_eq!(sin256(64), 1024);
        assert_eq!(sin256(128), 0);
        assert_eq!(sin256(192), -1024);
        assert_eq!(cos256(0), 1024);

        let mut toy = Toybox3D::new(77);
        assert_eq!(toy.scene(), Scene::Donut);
        toy.on_next_press();
        assert_eq!(toy.scene(), Scene::Cube);
        toy.on_next_press();
        assert_eq!(toy.scene(), Scene::Starfield);
        toy.on_next_press();
        assert_eq!(toy.scene(), Scene::Donut);
    }
}
