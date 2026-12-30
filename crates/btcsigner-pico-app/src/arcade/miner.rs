//! **Tiny Miner** — Real double-SHA-256 Bitcoin block-header solo miner toy!
//!
//! Uses genuine Bitcoin miner **SHA-256 Midstate caching** (pre-hashing the first
//! 64 bytes of the 80-byte block header once, cutting per-nonce compressions from
//! 3 down to 2 for a +50% speedup).
//! - Defaults to **ECO** (throttled ~480 H/s) so the device stays cool and chill.
//! - Press **`OK`** to toggle **MAX** (adaptive full-throttle CPU saturation).
//! - Tap **Morse key** anytime to **SWING** the pickaxe for an instant burst + sparks!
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
use sha2::{Digest, Sha256};

use crate::arcade::{draw_bitmap, draw_pixel, GameStep, SCREEN_W};

/// ECO mode: fixed chill cadence (24 hashes every 50 ms ≈ 480 H/s).
const ECO_TICK_US: u64 = 50_000;
const ECO_HASHES_PER_TICK: u32 = 24;

/// MAX mode: redraw OLED every 120 ms (~8.3 FPS) so ~85% of RP2040 CPU stays in SHA-256d.
const MAX_REDRAW_INTERVAL_US: u64 = 120_000;
/// Adaptive slice bounds (hashes computed per `tick()` call in MAX mode).
const MIN_SLICE: u32 = 16;
const MAX_SLICE: u32 = 65_536;
/// Target loop-slice wall time (`8..14 ms`) keeps buttons responsive (~100 Hz) while saturating CPU.
const TARGET_SLICE_LO_US: u64 = 8_000;
const TARGET_SLICE_HI_US: u64 = 14_000;
/// Refresh rate window for live H/s readout.
const RATE_WINDOW_US: u64 = 350_000;

pub struct TinyMiner {
    header: [u8; 80],
    /// Pre-hashed SHA-256 state of `header[0..64]` (standard Bitcoin miner midstate).
    midstate: Sha256,
    /// Constant tail bytes `header[64..80]` (bytes 12..16 overwritten with `nonce`).
    tail: [u8; 16],
    nonce: u32,
    total_hashes: u64,
    last_hash: [u8; 32],
    best_bits: u32,
    best_hash: [u8; 32],
    best_nonce: u32,
    /// `false` = ECO throttled (default), `true` = MAX full-throttle CPU saturation.
    full_throttle: bool,
    /// Adaptive hashes per `tick()` call in MAX mode.
    slice_hashes: u32,
    /// Smoothed hashes-per-second measurement.
    rate_hps: u64,
    window_hashes: u64,
    window_start_us: Option<u64>,
    last_tick_us: Option<u64>,
    last_redraw_us: Option<u64>,
    just_redrew: bool,
    swing_ttl: u8,
    record_flash: u8,
    anim_frame: u32,
}

impl TinyMiner {
    pub fn new(entropy: &[u8; 32], now_us: u64) -> Self {
        let mut m = Self {
            header: [0u8; 80],
            midstate: Sha256::new(),
            tail: [0u8; 16],
            nonce: 0,
            total_hashes: 0,
            last_hash: [0u8; 32],
            best_bits: 0,
            best_hash: [0u8; 32],
            best_nonce: 0,
            full_throttle: false,
            slice_hashes: 32,
            rate_hps: 0,
            window_hashes: 0,
            window_start_us: None,
            last_tick_us: None,
            last_redraw_us: None,
            just_redrew: false,
            swing_ttl: 0,
            record_flash: 0,
            anim_frame: 0,
        };
        m.seed_header(entropy, now_us);
        m.mine_batch(4);
        m
    }

    pub fn is_full_throttle(&self) -> bool {
        self.full_throttle
    }

    pub fn best_bits(&self) -> u32 {
        self.best_bits
    }

    pub fn total_hashes(&self) -> u64 {
        self.total_hashes
    }

    pub fn rate_hps(&self) -> u64 {
        self.rate_hps
    }

    fn seed_header(&mut self, entropy: &[u8; 32], now_us: u64) {
        self.header[0..4].copy_from_slice(&0x2000_0000u32.to_le_bytes());
        self.header[4..36].copy_from_slice(entropy);
        let mut h = Sha256::new();
        h.update(b"btcsigner-tiny-miner");
        h.update(entropy);
        h.update(now_us.to_le_bytes());
        let merkle = h.finalize();
        self.header[36..68].copy_from_slice(&merkle);
        self.header[68..72].copy_from_slice(&((now_us / 1_000_000) as u32).to_le_bytes());
        self.header[72..76].copy_from_slice(&0x1d00_ffffu32.to_le_bytes());
        self.nonce = 0;
        self.header[76..80].copy_from_slice(&0u32.to_le_bytes());

        // Precompute midstate over the first 64-byte SHA-256 block!
        self.midstate = Sha256::new();
        self.midstate.update(&self.header[..64]);
        self.tail.copy_from_slice(&self.header[64..80]);
    }

    #[inline]
    fn hash_one_midstate(&self, nonce: u32) -> [u8; 32] {
        let mut tail = self.tail;
        tail[12..16].copy_from_slice(&nonce.to_le_bytes());
        let mut h1 = self.midstate.clone();
        h1.update(tail);
        let first = h1.finalize();
        let second = Sha256::digest(first);
        let mut out = [0u8; 32];
        out.copy_from_slice(&second);
        out
    }

    fn mine_batch(&mut self, count: u32) -> bool {
        let mut new_record = false;
        let mut last = self.last_hash;
        for _ in 0..count {
            let hash = self.hash_one_midstate(self.nonce);
            let zbits = leading_zero_bits_be_rev(&hash);
            if zbits > self.best_bits {
                self.best_bits = zbits;
                self.best_hash = hash;
                self.best_nonce = self.nonce;
                self.record_flash = 12;
                new_record = true;
            }
            last = hash;
            self.nonce = self.nonce.wrapping_add(1);
            if self.nonce == 0 {
                let ts = u32::from_le_bytes([
                    self.tail[4],
                    self.tail[5],
                    self.tail[6],
                    self.tail[7],
                ])
                .wrapping_add(1);
                self.tail[4..8].copy_from_slice(&ts.to_le_bytes());
                self.header[68..72].copy_from_slice(&ts.to_le_bytes());
            }
        }
        self.last_hash = last;
        self.total_hashes = self.total_hashes.saturating_add(u64::from(count));
        self.window_hashes = self.window_hashes.saturating_add(u64::from(count));
        new_record
    }

    /// `OK` press: toggle between ECO (throttled) and MAX (full-throttle CPU).
    pub fn on_toggle_throttle(&mut self) -> GameStep {
        self.full_throttle = !self.full_throttle;
        self.slice_hashes = 32;
        self.window_hashes = 0;
        self.window_start_us = None;
        self.last_tick_us = None;
        self.last_redraw_us = None;
        self.just_redrew = true;
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    /// Manual pickaxe swing (Morse key): instant extra burst + sparks!
    pub fn on_boost(&mut self) -> GameStep {
        self.swing_ttl = 5;
        let burst = if self.full_throttle {
            self.slice_hashes.clamp(64, 4_096)
        } else {
            72
        };
        self.mine_batch(burst);
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    pub fn on_reset_block(&mut self, entropy: &[u8; 32], now_us: u64) -> GameStep {
        self.seed_header(entropy, now_us);
        self.total_hashes = 0;
        self.best_bits = 0;
        self.best_hash = [0u8; 32];
        self.best_nonce = 0;
        self.record_flash = 0;
        self.rate_hps = 0;
        self.window_hashes = 0;
        self.window_start_us = None;
        self.last_tick_us = None;
        self.last_redraw_us = None;
        self.just_redrew = true;
        self.mine_batch(4);
        GameStep {
            redraw: true,
            exit: false,
        }
    }

    pub fn tick(&mut self, now_us: u64) -> GameStep {
        let Some(last) = self.last_tick_us else {
            self.last_tick_us = Some(now_us);
            self.last_redraw_us = Some(now_us);
            self.window_start_us = Some(now_us);
            return GameStep::default();
        };

        if !self.full_throttle {
            // ECO mode: fixed chill 20 FPS cadence (24 hashes/frame ≈ 480 H/s)
            if now_us.saturating_sub(last) < ECO_TICK_US {
                return GameStep::default();
            }
            self.last_tick_us = Some(now_us);
            self.anim_frame = self.anim_frame.wrapping_add(1);
            if self.swing_ttl > 0 {
                self.swing_ttl -= 1;
            }
            if self.record_flash > 0 {
                self.record_flash -= 1;
            }
            self.mine_batch(ECO_HASHES_PER_TICK);
            self.update_rate(now_us);
            return GameStep {
                redraw: true,
                exit: false,
            };
        }

        // MAX mode: adaptive full-throttle CPU saturation
        let dt = now_us.saturating_sub(last);
        self.last_tick_us = Some(now_us);

        if !self.just_redrew && dt > 0 {
            if dt < TARGET_SLICE_LO_US {
                let next = if dt < TARGET_SLICE_LO_US / 2 {
                    self.slice_hashes.saturating_mul(2)
                } else {
                    self.slice_hashes.saturating_add((self.slice_hashes / 4).max(8))
                };
                self.slice_hashes = next.min(MAX_SLICE);
            } else if dt > TARGET_SLICE_HI_US {
                let next = if dt > TARGET_SLICE_HI_US * 2 {
                    self.slice_hashes / 2
                } else {
                    self.slice_hashes.saturating_sub((self.slice_hashes / 4).max(8))
                };
                self.slice_hashes = next.max(MIN_SLICE);
            }
        }
        self.just_redrew = false;

        let new_record = self.mine_batch(self.slice_hashes);
        self.update_rate(now_us);

        let due_redraw = self
            .last_redraw_us
            .is_none_or(|r| now_us.saturating_sub(r) >= MAX_REDRAW_INTERVAL_US);

        if due_redraw || new_record {
            self.last_redraw_us = Some(now_us);
            self.just_redrew = true;
            self.anim_frame = self.anim_frame.wrapping_add(1);
            if self.swing_ttl > 0 {
                self.swing_ttl -= 1;
            }
            if self.record_flash > 0 {
                self.record_flash -= 1;
            }
            return GameStep {
                redraw: true,
                exit: false,
            };
        }

        GameStep::default()
    }

    fn update_rate(&mut self, now_us: u64) {
        if let Some(ws) = self.window_start_us {
            let wdt = now_us.saturating_sub(ws);
            if wdt >= RATE_WINDOW_US {
                self.rate_hps = self.window_hashes.saturating_mul(1_000_000) / wdt;
                self.window_hashes = 0;
                self.window_start_us = Some(now_us);
            }
        }
    }

    pub fn render<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let _ = display.clear(BinaryColor::Off);
        let small = MonoTextStyle::new(&FONT_5X8, BinaryColor::On);
        let inv_small = MonoTextStyle::new(&FONT_5X8, BinaryColor::Off);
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

        // Top inverted header with ECO/MAX badge + adaptive H/s / kH/s / MH/s readout
        let _ = Rectangle::new(Point::new(0, 0), Size::new(SCREEN_W as u32, 11))
            .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
            .draw(display);
        let title = if self.full_throttle {
            "MINER [MAX]"
        } else {
            "MINER [ECO]"
        };
        let _ = Text::with_text_style(title, Point::new(2, 2), inv_small, left_ts).draw(display);
        let mut hps = String::<14>::new();
        format_rate(&mut hps, self.rate_hps);
        let _ = Text::with_text_style(hps.as_str(), Point::new(SCREEN_W - 2, 2), inv_small, right_ts)
            .draw(display);

        // Left side: Animated pixel pickaxe striking a Bitcoin ore block!
        let strike = if self.full_throttle {
            self.swing_ttl > 0 || (self.anim_frame % 2) == 1
        } else {
            self.swing_ttl > 0 || (self.anim_frame / 5) % 2 == 1
        };
        if strike {
            draw_bitmap(display, 5, 16, 13, &SPRITE_PICK_DN, BinaryColor::On);
        } else {
            draw_bitmap(display, 5, 14, 13, &SPRITE_PICK_UP, BinaryColor::On);
        }
        draw_bitmap(display, 14, 29, 13, &SPRITE_ORE_BLOCK, BinaryColor::On);
        if self.swing_ttl > 0 || self.record_flash > 0 || (self.full_throttle && strike) {
            draw_pixel(display, 13, 27, BinaryColor::On);
            draw_pixel(display, 18, 25, BinaryColor::On);
            draw_pixel(display, 23, 27, BinaryColor::On);
        }

        // Right side: Best Leading-Zero Bits + Compact Hash Count + Live SHA256d Hex
        let mut best_s = String::<18>::new();
        if self.record_flash > 0 && (self.record_flash % 2) == 0 {
            let _ = write!(&mut best_s, "!NEW BEST {:02}b!", self.best_bits);
        } else {
            let _ = write!(&mut best_s, "BEST: {:02} zero-b", self.best_bits);
        }
        let _ = Text::with_text_style(best_s.as_str(), Point::new(34, 14), small, left_ts)
            .draw(display);

        let mut total_s = String::<18>::new();
        format_total(&mut total_s, self.total_hashes);
        let _ = Text::with_text_style(total_s.as_str(), Point::new(34, 24), small, left_ts)
            .draw(display);

        // Live hash display (top 8 bytes in Bitcoin reversed display order = 16 hex chars)
        let mut live_hex = String::<18>::new();
        for i in 0..8 {
            let b = self.last_hash[31 - i];
            let _ = write!(&mut live_hex, "{b:02x}");
        }
        let _ = Text::with_text_style(live_hex.as_str(), Point::new(34, 34), small, left_ts)
            .draw(display);

        // Best hash preview line across bottom of play area
        let mut best_hex = String::<24>::new();
        let _ = best_hex.push_str("TOP:");
        for i in 0..9 {
            let b = self.best_hash[31 - i];
            let _ = write!(&mut best_hex, "{b:02x}");
        }
        let _ = Text::with_text_style(best_hex.as_str(), Point::new(2, 44), small, left_ts)
            .draw(display);

        // Footer
        let _ = Line::new(Point::new(0, 54), Point::new(SCREEN_W - 1, 54))
            .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
            .draw(display);
        let _ = Text::with_text_style("<BACK", Point::new(1, 56), small, left_ts).draw(display);
        let mid = if self.full_throttle { "OK:ECO" } else { "OK:MAX" };
        let _ = Text::with_text_style(mid, Point::new(64, 56), small, center_ts).draw(display);
        let _ = Text::with_text_style("NEW>", Point::new(SCREEN_W - 1, 56), small, right_ts)
            .draw(display);
    }
}

fn format_rate(out: &mut String<14>, hps: u64) {
    if hps >= 1_000_000 {
        let whole = hps / 1_000_000;
        let frac = (hps % 1_000_000) / 10_000;
        let _ = write!(out, "{whole}.{frac:02} MH/s");
    } else if hps >= 1_000 {
        let whole = hps / 1_000;
        let frac = (hps % 1_000) / 100;
        let _ = write!(out, "{whole}.{frac} kH/s");
    } else {
        let _ = write!(out, "{hps} H/s");
    }
}

fn format_total(out: &mut String<18>, total: u64) {
    if total >= 10_000_000 {
        let whole = total / 1_000_000;
        let frac = (total % 1_000_000) / 10_000;
        let _ = write!(out, "HASH: {whole}.{frac:02}M");
    } else if total >= 100_000 {
        let whole = total / 1_000;
        let frac = (total % 1_000) / 100;
        let _ = write!(out, "HASH: {whole}.{frac}k");
    } else {
        let _ = write!(out, "HASH: {total}");
    }
}

/// Count leading zero bits in Bitcoin's reversed display byte order (`hash[31]` is MSB).
fn leading_zero_bits_be_rev(hash: &[u8; 32]) -> u32 {
    let mut bits = 0u32;
    for &b in hash.iter().rev() {
        if b == 0 {
            bits += 8;
        } else {
            bits += b.leading_zeros();
            break;
        }
    }
    bits
}

/// Pixel Pickaxe (13x12): Raised
#[rustfmt::skip]
const SPRITE_PICK_UP: [u32; 12] = [
    0b0011111100000,
    0b0110001110000,
    0b1100000111000,
    0b1000001101100,
    0b0000011000110,
    0b0000110000010,
    0b0001100000000,
    0b0011000000000,
    0b0110000000000,
    0b1100000000000,
    0b1000000000000,
    0b0000000000000,
];

/// Pixel Pickaxe (13x12): Striking Down
#[rustfmt::skip]
const SPRITE_PICK_DN: [u32; 12] = [
    0b0000000110000,
    0b0000000011000,
    0b0000000001100,
    0b0000000001110,
    0b0000000011110,
    0b0000000110110,
    0b0000001100110,
    0b0000011001100,
    0b0000110011000,
    0b0001100110000,
    0b0011000000000,
    0b0110000000000,
];

/// Pixel Bitcoin Block Ore (13x12)
#[rustfmt::skip]
const SPRITE_ORE_BLOCK: [u32; 12] = [
    0b0011111111100,
    0b0111111111110,
    0b1100101001111,
    0b1101111101111,
    0b1101100110111,
    0b1101111101111,
    0b1101100110111,
    0b1101111101111,
    0b1100101001111,
    0b1111111111111,
    0b0111111111110,
    0b0011111111100,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn midstate_matches_full_double_sha256_bit_for_bit() {
        let ent = [0x42u8; 32];
        let m = TinyMiner::new(&ent, 999_000);
        for nonce in [0u32, 1, 42, 0xDEAD_BEEF, u32::MAX] {
            let mut full = m.header;
            full[76..80].copy_from_slice(&nonce.to_le_bytes());
            let expected = Sha256::digest(Sha256::digest(full));
            let actual = m.hash_one_midstate(nonce);
            assert_eq!(actual.as_slice(), expected.as_slice());
        }
    }

    #[test]
    fn miner_defaults_to_eco_and_ok_toggles_full_throttle() {
        let ent = [0x42u8; 32];
        let mut m = TinyMiner::new(&ent, 0);
        assert!(!m.is_full_throttle(), "should default to ECO throttled");
        assert_eq!(m.total_hashes(), 4);

        // In ECO mode, short 2 ms ticks do not mine until 50 ms passes
        let mut t = 100_000u64;
        m.tick(t);
        t += 2_000;
        assert!(!m.tick(t).redraw);
        assert_eq!(m.total_hashes(), 4);
        t += ECO_TICK_US;
        assert!(m.tick(t).redraw);
        assert_eq!(m.total_hashes(), 4 + u64::from(ECO_HASHES_PER_TICK));

        // OK toggles MAX full-throttle mode -> fast ticks ramp slice_hashes automatically
        m.on_toggle_throttle();
        assert!(m.is_full_throttle());
        let init_slice = m.slice_hashes;
        t += 2_000;
        m.tick(t); // initializes clock after toggle
        t += 2_000;
        m.tick(t);
        t += 2_000;
        m.tick(t);
        t += 2_000;
        m.tick(t);
        assert!(m.slice_hashes > init_slice);

        // OK toggles back to ECO
        m.on_toggle_throttle();
        assert!(!m.is_full_throttle());

        // Resetting clears best_bits & total_hashes cleanly
        m.best_bits = 99;
        m.on_reset_block(&ent, 12345);
        assert!(m.best_bits() < 99);
        assert_eq!(m.total_hashes(), 4);
    }
}
