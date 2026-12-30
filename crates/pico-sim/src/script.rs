//! Headless hardware-accurate script driver for `pico-sim --script <file|->`.
//!
//! Drives the exact `btcsigner-pico-app` state machine through realistic microsecond
//! timing for physical buttons (20ms debounce + 0.8s long-press), GP9 20 WPM Morse
//! straight key, GP5 38kHz NEC infrared frames (including drop/corrupt fault injection),
//! idle timers (2m sleep / 5m auto-lock), and PNG screenshots compatible with `zbarimg`.

use std::fs;
use std::io::{self, BufRead};
use std::path::Path;

use bitcoin::Network;
use btcsigner_core::model::TxJson;
use btcsigner_pico_app::app::{App, StepResult};
use btcsigner_pico_app::morse;
use embedded_graphics::geometry::Size;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::DrawTarget;
use embedded_graphics_simulator::{OutputSettings, SimulatorDisplay};
use sha2::{Digest, Sha256};

use crate::{load_tx_file, sample_os_entropy, sample_sim_adc_entropy, LoadedTx, SimStore};

const IR_CHUNK: usize = 31;

struct Runner<'a> {
    app: &'a mut App,
    store: &'a mut SimStore,
    playlist: &'a mut [LoadedTx],
    display: SimulatorDisplay<BinaryColor>,
    output_settings: &'a OutputSettings,
    now_us: u64,
    cat: btcsigner_pico_app::ui::cat::Animation,
}

impl<'a> Runner<'a> {
    fn new(
        app: &'a mut App,
        store: &'a mut SimStore,
        playlist: &'a mut [LoadedTx],
        output_settings: &'a OutputSettings,
    ) -> Self {
        let mut display = SimulatorDisplay::<BinaryColor>::new(Size::new(128, 64));
        app.render(&mut display);
        // Seed initial idle timestamp at t = 100ms
        let _ = app.tick_idle(100_000);
        let mut cat = btcsigner_pico_app::ui::cat::Animation::default();
        cat.reset(100_000);
        Self {
            cat,
            app,
            store,
            playlist,
            display,
            output_settings,
            now_us: 100_000,
        }
    }

    fn apply_step(&mut self, step: StepResult) {
        crate::check_flash(self.store);
        if let Some((hex, txid)) = step.signed_log {
            println!("[script] signed txid={txid}");
            if txid != "PARTIAL" {
                println!("[script] signed_hex={hex}");
            }
            if let Some(patch) = self.app.signed_patch_text() {
                println!("[script] patch={patch}");
            }
        }
        if let Some(on) = step.display_power {
            if !on {
                let _ = self.display.clear(BinaryColor::Off);
                println!("[script] display_power=OFF");
            } else {
                println!("[script] display_power=ON");
            }
        }
        if step.redraw && !self.app.is_screen_off() {
            self.cat.reset(self.now_us);
            self.app.render(&mut self.display);
        } else if !self.app.is_screen_off() {
            self.cat.tick(&mut self.display, self.app.ui(), self.now_us);
        }
        let mut pending = step.pending_work;
        while pending {
            let work = self.app.run_pending_work();
            pending = work.pending_work;
            if work.redraw && !self.app.is_screen_off() {
                self.app.render(&mut self.display);
            }
        }
        if step.request_reset {
            crate::reset_device(self.app, self.store);
            self.now_us += 200_000;
            let _ = self.app.tick_idle(self.now_us);
            self.cat.reset(self.now_us);
            self.app.render(&mut self.display);
            println!("[script] soft_reset=ok");
        }
    }

    fn feed_hw_entropy_if_needed(&mut self) {
        if self.app.needs_entropy() {
            let mut sample = [0u8; 5];
            sample_os_entropy(&mut sample);
            self.app.feed_entropy(&sample);
            let mut adc_sample = [0u16; 5];
            sample_sim_adc_entropy(&mut adc_sample);
            self.app.feed_adc_entropy(&adc_sample);
        } else if self.app.needs_arcade_entropy() {
            let mut sample = [0u8; 5];
            sample_os_entropy(&mut sample);
            self.app.feed_arcade_entropy(&sample);
            let mut adc_sample = [0u16; 5];
            sample_sim_adc_entropy(&mut adc_sample);
            self.app.feed_arcade_adc_entropy(&adc_sample);
        }
    }

    fn tap_morse_free(&mut self, count: usize) {
        for i in 0..count {
            self.feed_hw_entropy_if_needed();
            let s0 = self.app.tick_morse(true, self.now_us);
            self.apply_step(s0);
            let hold_us = 35_000 + ((i as u64) * 19_421) % 130_000;
            self.now_us += hold_us;
            let s1 = self.app.tick_morse(true, self.now_us);
            self.apply_step(s1);
            self.now_us += 12_000;
            let s2 = self.app.tick_morse(false, self.now_us);
            self.apply_step(s2);
            let gap_us = 40_000 + ((i as u64) * 27_913) % 150_000;
            self.now_us += gap_us;
            let s3 = self.app.tick_morse(false, self.now_us);
            self.apply_step(s3);
        }
    }

    fn press_or_hold(&mut self, btn: &str, hold_ms: u64) -> Result<(), String> {
        let (b, o, n) = match btn {
            "back" | "left" | "gp1" => (true, false, false),
            "ok" | "down" | "enter" | "gp2" => (false, true, false),
            "next" | "right" | "gp3" => (false, false, true),
            other => return Err(format!("unknown button: {other} (expected back|ok|next)")),
        };
        self.feed_hw_entropy_if_needed();
        // Press edge
        let s0 = self.app.poll_buttons(b, o, n, self.now_us, self.store);
        self.apply_step(s0);
        // Step through hold duration in <=25ms increments so debounce (20ms) & long-press (800ms) fire accurately
        let mut remaining_us = hold_ms * 1_000;
        while remaining_us > 0 {
            let dt = remaining_us.min(25_000);
            self.now_us += dt;
            remaining_us -= dt;
            let s = self.app.poll_buttons(b, o, n, self.now_us, self.store);
            self.apply_step(s);
        }
        // Release edge
        self.now_us += 10_000;
        let s1 = self
            .app
            .poll_buttons(false, false, false, self.now_us, self.store);
        self.apply_step(s1);
        self.now_us += 30_000;
        let s2 = self
            .app
            .poll_buttons(false, false, false, self.now_us, self.store);
        self.apply_step(s2);
        Ok(())
    }

    fn tap_morse_pattern(&mut self, pat: &str) -> Result<(), String> {
        let elems: Vec<char> = pat.chars().collect();
        for (i, &ch) in elems.iter().enumerate() {
            let hold_us = match ch {
                '.' => 60_000,
                '-' => 180_000,
                other => return Err(format!("invalid morse symbol '{other}' (expected . or -)")),
            };
            let gap_us = if i + 1 == elems.len() {
                self.app.morse_gap_ms() * 1_000
            } else {
                60_000
            };

            let s0 = self.app.tick_morse(true, self.now_us);
            self.apply_step(s0);
            self.now_us += hold_us;
            let s1 = self.app.tick_morse(false, self.now_us);
            self.apply_step(s1);
            // Debounce confirm release (~30ms)
            self.now_us += 30_000;
            let s2 = self.app.tick_morse(false, self.now_us);
            self.apply_step(s2);
            // Element or character gap
            self.now_us += gap_us;
            let s3 = self.app.tick_morse(false, self.now_us);
            self.apply_step(s3);
        }
        Ok(())
    }

    fn tap_morse_text(&mut self, text: &str) -> Result<(), String> {
        for ch in text.chars() {
            let lower = ch.to_ascii_lowercase();
            let pat = morse::MORSE
                .iter()
                .find(|(_, c)| *c == lower)
                .map(|(p, _)| *p)
                .ok_or_else(|| format!("character '{ch}' not in Morse table"))?;
            self.tap_morse_pattern(pat)?;
        }
        Ok(())
    }

    /// Transmit one NEC IR frame `[seq][data][sha256[..4]]` through `app.tick_ir(...)`,
    /// reproducing the exact 38kHz timing decoded by `IrDecoder` + `FrameRx`.
    fn send_nec_frame(&mut self, seq: u8, data: &[u8], corrupt: bool) {
        let mut frame = Vec::with_capacity(1 + data.len() + 4);
        frame.push(seq);
        frame.extend_from_slice(data);
        let h = Sha256::digest(&frame);
        frame.extend_from_slice(&h[..4]);
        if corrupt {
            let last = frame.len() - 1;
            frame[last] ^= 0xFF;
        }

        // Helper: assert carrier state at current `now_us` then advance `dur_us`.
        let mut emit = |signal: bool, dur_us: u64| {
            let s = self.app.tick_ir(signal, self.now_us);
            self.apply_step(s);
            self.now_us += dur_us;
        };

        // Preamble: 9000us high, 4500us low
        emit(true, 9_000);
        emit(false, 4_500);

        // Bits LSB-first per byte
        for &byte in &frame {
            for bit_i in 0..8 {
                let bit = ((byte >> bit_i) & 1) == 1;
                emit(true, 560);
                emit(false, if bit { 1_690 } else { 560 });
            }
        }
        // Stop pulse + >6ms idle gap so IrDecoder emits DataFragReady
        emit(true, 560);
        emit(false, 8_000);
        // Trigger low-timeout check after >6ms low
        let s = self.app.tick_ir(false, self.now_us);
        self.apply_step(s);
        // Inter-frame gap (100ms)
        self.now_us += 100_000;
    }

    fn load_json_bytes(&self, arg: &str) -> Result<Vec<u8>, String> {
        let trimmed = arg.trim();
        if trimmed.starts_with('{') {
            let tx: TxJson = serde_json::from_str(trimmed)
                .map_err(|e| format!("inline TxJson invalid: {e}"))?;
            return tx
                .to_minified_json()
                .map(|s| s.into_bytes())
                .map_err(|e| e.to_string());
        }
        let loaded = load_tx_file(Path::new(trimmed))?;
        Ok(loaded.minified_json.into_bytes())
    }

    fn cmd_ir_send(&mut self, args: &[&str]) -> Result<(), String> {
        if args.is_empty() {
            return Err("ir-send requires <file.json> [drop=1,2] [corrupt=3]".into());
        }
        let bytes = self.load_json_bytes(args[0])?;
        let chunks = bytes.len().div_ceil(IR_CHUNK);
        if chunks == 0 || chunks > 255 {
            return Err(format!("IR payload size {} B out of range (1..7905)", bytes.len()));
        }
        let mut drops: Vec<u8> = Vec::new();
        let mut corrupts: Vec<u8> = Vec::new();
        for &opt in &args[1..] {
            if let Some(v) = opt.strip_prefix("drop=") {
                for tok in v.split(',').filter(|s| !s.is_empty()) {
                    drops.push(tok.parse::<u8>().map_err(|_| format!("bad drop seq: {tok}"))?);
                }
            } else if let Some(v) = opt.strip_prefix("corrupt=") {
                for tok in v.split(',').filter(|s| !s.is_empty()) {
                    corrupts
                        .push(tok.parse::<u8>().map_err(|_| format!("bad corrupt seq: {tok}"))?);
                }
            } else {
                return Err(format!("unknown ir-send option: {opt}"));
            }
        }
        if !drops.contains(&0) {
            self.send_nec_frame(0, &[chunks as u8], corrupts.contains(&0));
        }
        for (i, part) in bytes.chunks(IR_CHUNK).enumerate() {
            let seq = (i + 1) as u8;
            if drops.contains(&seq) {
                continue;
            }
            self.send_nec_frame(seq, part, corrupts.contains(&seq));
        }
        println!(
            "[script] ir-send done: {} B ({} frames, dropped={:?}, corrupted={:?})",
            bytes.len(),
            chunks,
            drops,
            corrupts
        );
        Ok(())
    }

    fn cmd_ir_resend(&mut self, args: &[&str]) -> Result<(), String> {
        if args.len() < 2 {
            return Err("ir-resend requires <file.json> <seq1,seq2,...>".into());
        }
        let bytes = self.load_json_bytes(args[0])?;
        let chunks = bytes.len().div_ceil(IR_CHUNK);
        for tok in args[1].split(',').filter(|s| !s.is_empty()) {
            let seq = tok
                .parse::<u8>()
                .map_err(|_| format!("bad batch seq: {tok}"))?;
            if seq == 0 {
                self.send_nec_frame(0, &[chunks as u8], false);
            } else {
                let idx = (seq as usize) - 1;
                let start = idx * IR_CHUNK;
                if start >= bytes.len() {
                    return Err(format!("batch {seq} out of range (max {chunks})"));
                }
                let end = (start + IR_CHUNK).min(bytes.len());
                self.send_nec_frame(seq, &bytes[start..end], false);
            }
        }
        println!("[script] ir-resend done: batches={}", args[1]);
        Ok(())
    }

    fn print_state(&self) {
        let net = if self.app.network() == Network::Bitcoin {
            "mainnet"
        } else {
            "testnet4"
        };
        let patch_json = match self.app.signed_patch_text() {
            Some(p) => format!("\"{p}\""),
            None => "null".to_string(),
        };
        println!(
            "{{\"ui\":\"{:?}\",\"network\":\"{}\",\"keys\":{},\"unlocked\":{},\"screenOff\":{},\"timeMs\":{},\"morseGapMs\":{},\"oledBrightness\":{},\"oledRefresh\":{},\"screenOffMins\":{},\"autoLockMins\":{},\"patch\":{}}}",
            self.app.ui(),
            net,
            self.app.key_count(),
            self.app.unlocked_count(),
            self.app.is_screen_off(),
            self.now_us / 1_000,
            self.app.morse_gap_ms(),
            self.app.oled_brightness(),
            self.app.oled_refresh(),
            self.app.screen_off_mins(),
            self.app.auto_lock_mins(),
            patch_json
        );
    }

    fn exec_cmd(&mut self, raw: &str) -> Result<(), String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(());
        }
        let mut parts = trimmed.split_whitespace();
        let Some(cmd) = parts.next() else {
            return Ok(());
        };
        let rest: Vec<&str> = parts.collect();
        match cmd {
            "press" => {
                let btn = rest.first().ok_or("press requires back|ok|next")?;
                let count = rest
                    .get(1)
                    .map(|s| s.parse::<usize>().map_err(|_| format!("bad repeat: {s}")))
                    .transpose()?
                    .unwrap_or(1);
                for _ in 0..count {
                    self.press_or_hold(btn, 50)?;
                }
            }
            "hold" => {
                let btn = rest.first().ok_or("hold requires <back|ok|next> <ms>")?;
                let ms: u64 = rest
                    .get(1)
                    .ok_or("hold requires <ms>")?
                    .parse()
                    .map_err(|_| "invalid hold ms")?;
                self.press_or_hold(btn, ms)?;
            }
            "morse" => {
                let text = trimmed["morse".len()..].trim();
                if text.is_empty() {
                    return Err("morse requires text".into());
                }
                self.tap_morse_text(text)?;
            }
            "morse-raw" => {
                let pat = rest.first().ok_or("morse-raw requires dot/dash pattern")?;
                self.tap_morse_pattern(pat)?;
            }
            "morse-tap" => {
                let count: usize = rest
                    .first()
                    .map(|s| s.parse::<usize>().map_err(|_| format!("bad count: {s}")))
                    .transpose()?
                    .unwrap_or(1);
                self.tap_morse_free(count);
            }
            "ir-send" => self.cmd_ir_send(&rest)?,
            "ir-resend" => self.cmd_ir_resend(&rest)?,
            "inject" => {
                let arg = trimmed["inject".len()..].trim();
                if arg.is_empty() {
                    return Err("inject requires <file.json> or inline JSON".into());
                }
                let bytes = self.load_json_bytes(arg)?;
                let s = self.app.inject_tx_bytes(&bytes);
                self.apply_step(s);
            }
            "playlist" => {
                let n: usize = rest
                    .first()
                    .ok_or("playlist requires 1-based index")?
                    .parse()
                    .map_err(|_| "invalid playlist index")?;
                if n == 0 || n > self.playlist.len() {
                    return Err(format!(
                        "playlist index {n} out of range (1..={})",
                        self.playlist.len()
                    ));
                }
                let bytes = self.playlist[n - 1].minified_json.as_bytes().to_vec();
                let s = self.app.inject_tx_bytes(&bytes);
                self.apply_step(s);
            }
            "wait" => {
                let ms: u64 = rest
                    .first()
                    .ok_or("wait requires <ms>")?
                    .parse()
                    .map_err(|_| "invalid wait ms")?;
                self.now_us = self.now_us.saturating_add(ms * 1_000);
                let s = self.app.tick_idle(self.now_us);
                self.apply_step(s);
            }
            "shot" => {
                let path = rest.first().ok_or("shot requires <out.png>")?;
                if let Some(parent) = Path::new(path).parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = fs::create_dir_all(parent);
                    }
                }
                self.display
                    .to_rgb_output_image(self.output_settings)
                    .save_png(path)
                    .map_err(|e| format!("failed to save {path}: {e}"))?;
                println!("[script] shot={path}");
            }
            "state" => self.print_state(),
            "echo" => {
                let msg = trimmed["echo".len()..].trim();
                println!("{msg}");
            }
            other => return Err(format!("unknown script command: {other}")),
        }
        Ok(())
    }
}

pub fn run_script(
    script_arg: &str,
    app: &mut App,
    store: &mut SimStore,
    playlist: &mut [LoadedTx],
    output_settings: &OutputSettings,
) -> Result<(), String> {
    let mut runner = Runner::new(app, store, playlist, output_settings);
    let lines: Vec<String> = if script_arg == "-" {
        io::stdin()
            .lock()
            .lines()
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("stdin read failed: {e}"))?
    } else {
        fs::read_to_string(script_arg)
            .map_err(|e| format!("failed to read script {script_arg}: {e}"))?
            .lines()
            .map(|s| s.to_string())
            .collect()
    };

    for (line_no, line) in lines.iter().enumerate() {
        let stripped = line.split('#').next().unwrap_or("");
        for stmt in stripped.split(';') {
            if let Err(e) = runner.exec_cmd(stmt) {
                return Err(format!("line {}: {e} (in `{}`)", line_no + 1, stmt.trim()));
            }
        }
    }
    Ok(())
}
