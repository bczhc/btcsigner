//! Platform-independent offline Bitcoin signer state machine & modern 128x64 OLED renderer.
//!
//! Runs identically on RP2040 (`pico/`) and on desktop (`crates/pico-sim/`).
//!
//! Review flow (purely linear 3-button navigation: `NEXT` forward, `BACK` backward,
//! `OK` only to execute final sign on `Confirm`):
//!   `Receiving` --(OK)--> `Review` (SHA-256)
//!     --(NEXT)--> `Summary` (in/out/sign/keep/no-key)
//!     --(NEXT)--> [`SighashWarn` (if non-ALL)]
//!     --(NEXT)--> [`LockTimeWarn` (if lockTime != 0)]
//!     --(NEXT)--> `ReviewOut(0)` -> `ReviewOut(1)` -> ... -> `ReviewOut(N-1)`
//!     --(NEXT)--> [`HighFeeWarn` (if fee > 100k sat or > 10% of input)]
//!     --(NEXT)--> `Confirm` (network + total in/out/fee)
//!     --(OK)  --> `Signed` --(NEXT/OK)--> `Qr`

use alloc::string::String as AString;
use alloc::vec::Vec as AVec;
use core::fmt::Write as _;

use bitcoin::consensus::encode::serialize;
use bitcoin::{Network, ScriptBuf};
use btcsigner_core::hex_util::parse_hex;
use btcsigner_core::patch::sign_to_patch;
use btcsigner_core::script::{inspect_script, ScriptKind};
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::DrawTarget;
use heapless::{String, Vec};
use sha2::{Digest, Sha256};

use crate::arcade::{Arcade, ARCADE_ITEMS};
use crate::bip39::{self, zeroize_bytes};
use crate::debouncer::{Action, Debouncer};
use crate::error::{Error, Result};
use crate::frame_rx::{FrameRx, Verify};
use crate::key::LoadedKey;
use crate::keyer::{KeyEvent, Keyer};
use crate::model::TxJson;
use crate::morse;
use crate::qr;
use crate::sign;
use crate::ui;
use crate::wordlist;

pub const WPM: f64 = 20.0;
const MORSE_UNIT_MS: u64 = (1_200.0 / WPM) as u64;
pub const MAX_KEYS: usize = 8;
pub const MNEMONIC_WORDS: usize = 12;
pub const DEBOUNCE_MICROS: u64 = 20_000;
pub const LONG_PRESS_MICROS: u64 = 800_000;
/// Hold delay before BACK/NEXT auto-repeat kicks in on list/slider screens (400 ms).
pub const REPEAT_DELAY_MICROS: u64 = 400_000;
/// Interval between consecutive auto-repeat steps while held (110 ms ≈ 9 steps/s).
pub const REPEAT_INTERVAL_MICROS: u64 = 110_000;
pub const MAX_PASSPHRASE: usize = 128;

/// Idle duration before turning off the OLED panel (2 minutes) to prevent SSD1306 burn-in.
pub const SCREEN_OFF_MICROS: u64 = 120_000_000;
/// Idle duration before automatically wiping RAM secrets & locking the device (5 minutes).
pub const AUTO_LOCK_MICROS: u64 = 300_000_000;

/// Absolute fee threshold (0.001 BTC = 100,000 sat) that triggers the `! HIGH FEE !` alert.
pub const HIGH_FEE_ABS_SATS: u64 = 100_000;
/// Relative fee threshold (strictly > 10% of total input) that triggers `! HIGH FEE !`.
pub const HIGH_FEE_PCT_NUM: u64 = 10;

/// Offline Key Generator Morse edge-event counts (mixed with microsecond edge timing +
/// RP2040 ROSC + 5-channel ADC thermal/analog noise). Each press & release = 1 event.
pub const KEYGEN_MIN_EVENTS: u8 = 32;
pub const KEYGEN_TARGET_EVENTS: u8 = 128;
/// Maximum number of ADC channels tracked individually for stuck-at health checks.
const ADC_HEALTH_CHANNELS: usize = 5;
/// Number of scrolling timing-jitter bars shown in the KeyGen oscilloscope.
const KEYGEN_WAVE_CAP: usize = 27;

/// P2A (Pay-to-Anchor) outputs above this threshold trigger an elevated warning
/// because P2A outputs are anyone-can-spend (miners can immediately sweep them).
const P2A_WARN_SATS: u64 = 1_000;

const KEY_MENU_ITEMS: usize = 6; // P2WPKH, P2TR, P2PKH, Coordinates, rekey, options
const KEY_OPTIONS: [&str; 5] = [
    "Edit memo",
    "Clear memo",
    "Show words 1+2",
    "Derivation",
    "Delete key",
];
const MEMO_WINDOW: usize = 12;
const TOOLS_MENU_ITEMS: usize = 10; // Network, Key Generator, Morse Gap, Brightness, OLED Refresh, Screen Off, Auto Lock, About, Lock & Wipe, Arcade
const KEYGEN_SAVE_ITEMS: u8 = 3; // Save to Flash, RAM only, Discard

pub use crate::journal::KeyStore;
use crate::journal::{Fault, Keys, LoadStatus, Memo, Settings, Words, MEMO_LEN};

/// Side-effects returned by `App` input methods for the platform shell to execute.
#[derive(Default)]
pub struct StepResult {
    /// Display contents changed; caller should call `app.render(&mut display)` and flush.
    pub redraw: bool,
    /// Flush the display and call `app.run_pending_work()` again while set.
    pub pending_work: bool,
    /// Caller should flush `"restarting..."`, pause ~150ms, then soft-reset.
    pub request_reset: bool,
    /// Newly signed transaction `(hex, txid)` for logging (e.g. defmt / stdout).
    pub signed_log: Option<(AString, String<64>)>,
    /// OLED display power state transition (`Some(false)` = screen off, `Some(true)` = wake).
    pub display_power: Option<bool>,
    /// OLED display brightness preset change (`0..=4`, live preview or saved).
    pub display_brightness: Option<u8>,
    /// OLED SSD1306 `0xD5` (`DisplayClockDiv`) register byte update (live preview or saved).
    pub display_clock_div: Option<u8>,
}

impl StepResult {
    pub fn merge(&mut self, other: StepResult) {
        self.redraw |= other.redraw;
        self.pending_work |= other.pending_work;
        self.request_reset |= other.request_reset;
        if other.signed_log.is_some() {
            self.signed_log = other.signed_log;
        }
        if other.display_power.is_some() {
            self.display_power = other.display_power;
        }
        if other.display_brightness.is_some() {
            self.display_brightness = other.display_brightness;
        }
        if other.display_clock_div.is_some() {
            self.display_clock_div = other.display_clock_div;
        }
    }
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Ui {
    Idle,
    Receiving,
    Review,
    Summary,
    SighashWarn,
    LockTimeWarn,
    ReviewOut { idx: usize },
    HighFeeWarn,
    Confirm,
    Done,
    Signed,
    Qr,
    Tools,
    MorseGap,
    OledBrightness,
    OledRefresh,
    ScreenOffTimeout,
    AutoLockTimeout,
    ConfirmSwitch,
    About,
    Arcade,
    ArcadeGame,
    KeyGenEntropy,
    KeyGenShow,
    KeyGenVerify,
    KeyGenSave,
    Keys,
    KeyDetail,
    KeyOptions,
    EditMemo,
    ClearMemo,
    WordHint,
    KeyFields,
    KeyInfo,
    PathMenu,
    PathEdit,
    PathConfirm,
    UnlockKey,
    ComputingUnlock,
    KeyConfirm,
    AddingKey,
    BadMnemonic,
    Restarting,
}

mod deadlines;
mod derived;
mod paths;
use btcsigner_core::derivation::{Coordinates, Purpose};
use derived::{DerivedKey, SigningKeys};

struct KeyEntry {
    path: Coordinates,
    words: [u16; MNEMONIC_WORDS],
    memo: Memo,
    derived: Option<DerivedKey>,
    ephemeral: bool,
}

impl KeyEntry {
    fn from_words(words: [u16; MNEMONIC_WORDS]) -> Self {
        Self::new_inner(words, false)
    }

    fn from_words_ephemeral(words: [u16; MNEMONIC_WORDS]) -> Self {
        Self::new_inner(words, true)
    }

    fn new_inner(words: [u16; MNEMONIC_WORDS], ephemeral: bool) -> Self {
        Self {
            words,
            path: Coordinates::default(),
            memo: Memo::new(),
            derived: None,
            ephemeral,
        }
    }

    fn clear_derived(&mut self) {
        // Drop in place so DerivedKey::drop wipes the stored secret.
        self.derived = None;
    }

    fn zeroize_words(&mut self) {
        zeroize_string(&mut self.memo);
        for w in self.words.iter_mut() {
            unsafe {
                core::ptr::write_volatile(w, 0);
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

/// Parsed output record for per-output 128x64 review screens.
#[derive(Clone)]
pub struct ReviewOutput {
    pub amount: u64,
    pub kind: ScriptKind,
    pub address: Option<AString>,
    pub op_return_utf8: Option<AString>,
    pub op_return_hex: Option<AString>,
    pub raw_hex_prefix: String<44>,
    pub byte_len: usize,
    /// `true` if this output's `scriptPubKey` matches any unlocked key on this device.
    pub is_self: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TextCase {
    Lower,
    Title,
    Upper,
}

impl TextCase {
    fn label(self) -> &'static str {
        match self {
            Self::Lower => "abc",
            Self::Title => "Abc",
            Self::Upper => "ABC",
        }
    }

    fn next(self, memo: bool) -> Self {
        match self {
            Self::Lower if memo => Self::Title,
            Self::Lower | Self::Title => Self::Upper,
            Self::Upper => Self::Lower,
        }
    }

    fn apply<const N: usize>(self, target: &mut String<N>, seq: &str) {
        match seq {
            "----" => {
                target.pop();
            }
            "........" => zeroize_string(target),
            _ => {
                if let Some(c) = morse::lookup(seq) {
                    let upper = self == Self::Upper
                        || (self == Self::Title && (target.is_empty() || target.ends_with(' ')));
                    let _ = target.push(if upper { c.to_ascii_uppercase() } else { c });
                }
            }
        }
    }
}

#[derive(Default)]
struct ButtonTracker {
    prev_back: bool,
    prev_ok: bool,
    prev_next: bool,
    back_hold_start: Option<u64>,
    back_long_fired: bool,
    back_short_fired: bool,
    back_repeat_ui: Option<Ui>,
    back_next_repeat: u64,
    ok_hold_start: Option<u64>,
    ok_short_fired: bool,
    next_hold_start: Option<(u64, Ui)>,
    next_short_fired: bool,
    next_next_repeat: u64,
}

pub struct App {
    ui: Ui,
    rx: FrameRx,
    rx_errors: Option<(Vec<u8, 32>, Vec<u8, 32>)>,
    keys: Vec<KeyEntry, MAX_KEYS>,
    key_cursor: usize,
    key_menu_cursor: usize,
    option_cursor: usize,
    pending_memo: Memo,
    memo_offset: usize,
    hint_start: Option<u64>,
    editor: paths::Editor,
    key_info_kind: usize,
    key_info_qr: bool,
    confirm_count: u8,
    network: Network,
    review_in_sats: u64,
    review_out_sats: u64,
    review_fee_sats: Option<u64>,
    review_high_fee: bool,
    review_lock_time: u32,
    review_sha: String<24>,
    review_in_count: usize,
    review_out_count: usize,
    review_sign: usize,
    review_part: usize,
    review_script: usize,
    review_keep: usize,
    review_unrec: usize,
    review_is_partial: bool,
    review_non_all_sh: usize,
    review_sh_l1: String<32>,
    review_sh_l2: String<32>,
    review_outputs: AVec<ReviewOutput>,
    done_title: String<24>,
    done_lines: [String<32>; 2],
    bad_mnemonic_title: String<24>,
    signed_raw: AVec<u8>,
    signed_sha: String<16>,
    signed_patch_raw: AVec<u8>,
    signed_patch_sha: String<16>,
    signed_is_partial: bool,
    signed_use_patch: bool,
    signed_slots: usize,
    signed_rem_slots: usize,
    txid: String<64>,
    qr_total: usize,
    qr_index: usize,
    morse_keyer: Keyer,
    settings: Settings,
    pending_gap: u8,
    pending_brightness: u8,
    pending_refresh: u8,
    pending_screen_off: u8,
    pending_auto_lock: u8,
    morse_deb: Debouncer,
    seq: String<16>,
    seq_overflow: bool,
    words: Vec<String<32>, MNEMONIC_WORDS>,
    idx: u8,
    text_case: TextCase,
    passphrase: String<MAX_PASSPHRASE>,
    unlock: Option<bip39::Unlock>,
    btns: ButtonTracker,
    tools_cursor: usize,
    entropy_pool: [u8; 32],
    hw_rosc_ok: bool,
    hw_rosc_prev: Option<u8>,
    hw_rosc_transitions: u64,
    hw_adc_ok: bool,
    hw_adc_prev: [Option<u16>; ADC_HEALTH_CHANNELS],
    hw_adc_transitions: u32,
    keygen_events: u8,
    keygen_morse_raw: bool,
    keygen_morse_down: bool,
    keygen_last_edge_us: Option<u64>,
    keygen_last_dt_us: u64,
    keygen_last_vis_us: u64,
    keygen_wave: Vec<u8, KEYGEN_WAVE_CAP>,
    keygen_words: [u16; MNEMONIC_WORDS],
    keygen_idx: u8,
    keygen_verify_step: u8,
    keygen_verify_cursor: u8,
    keygen_verify_wrong: bool,
    keygen_verify_positions: [u8; 2],
    keygen_verify_options: [[u16; 3]; 2],
    keygen_save_cursor: u8,
    last_activity_us: Option<u64>,
    screen_off: bool,
    wake_swallow: bool,
    morse_wake_swallow: bool,
    arcade_entropy: [u8; 32],
    arcade: Arcade,
}

impl App {
    pub fn boot(network: Network, store: &mut dyn KeyStore) -> core::result::Result<Self, Fault> {
        let (keys, status) = store.load_keys(network)?;
        let mut app = Self::new(keys);
        if store.paths().len() != app.keys.len() {
            return Err(Fault::Damaged);
        }
        for (key, path) in app.keys.iter_mut().zip(store.paths()) {
            key.path = *path;
        }
        for (key, memo) in app.keys.iter_mut().zip(store.memos()) {
            key.memo = memo.clone();
        }
        app.network = network;
        match store.load_settings() {
            Ok(settings) => {
                app.settings = settings;
                app.reset_morse_decoder();
            }
            Err(_) => app.set_done("SETTINGS ERROR", "Using defaults", "Check after reboot"),
        }
        app.show_load_status(status);
        Ok(app)
    }

    fn new(initial_keys: &[Words]) -> Self {
        let mut keys = Vec::new();
        for &w in initial_keys.iter().take(MAX_KEYS) {
            let _ = keys.push(KeyEntry::from_words(w));
        }
        Self {
            ui: Ui::Idle,
            rx: FrameRx::new(),
            rx_errors: None,
            keys,
            key_cursor: 0,
            key_menu_cursor: 0,
            option_cursor: 0,
            pending_memo: Memo::new(),
            memo_offset: 0,
            hint_start: None,
            editor: paths::Editor::default(),
            key_info_kind: 0,
            key_info_qr: false,
            confirm_count: 0,
            network: Network::Bitcoin,
            review_in_sats: 0,
            review_out_sats: 0,
            review_fee_sats: None,
            review_high_fee: false,
            review_lock_time: 0,
            review_sha: String::new(),
            review_in_count: 0,
            review_out_count: 0,
            review_sign: 0,
            review_part: 0,
            review_script: 0,
            review_keep: 0,
            review_unrec: 0,
            review_is_partial: false,
            review_non_all_sh: 0,
            review_sh_l1: String::new(),
            review_sh_l2: String::new(),
            review_outputs: AVec::new(),
            done_title: String::new(),
            done_lines: [String::new(), String::new()],
            bad_mnemonic_title: String::new(),
            signed_raw: AVec::new(),
            signed_sha: String::new(),
            signed_patch_raw: AVec::new(),
            signed_patch_sha: String::new(),
            signed_is_partial: false,
            signed_use_patch: false,
            signed_slots: 0,
            signed_rem_slots: 0,
            txid: String::new(),
            qr_total: 0,
            qr_index: 0,
            morse_keyer: Keyer::new(WPM),
            settings: Settings::default(),
            pending_gap: Settings::default().morse_gap_units,
            pending_brightness: Settings::default().oled_brightness,
            pending_refresh: Settings::default().oled_refresh,
            pending_screen_off: Settings::default().screen_off_mins,
            pending_auto_lock: Settings::default().auto_lock_mins,
            morse_deb: Debouncer::new(),
            seq: String::new(),
            seq_overflow: false,
            words: Vec::new(),
            idx: 0,
            text_case: TextCase::Lower,
            passphrase: String::new(),
            unlock: None,
            btns: ButtonTracker::default(),
            tools_cursor: 0,
            entropy_pool: [0u8; 32],
            hw_rosc_ok: false,
            hw_rosc_prev: None,
            hw_rosc_transitions: 0,
            hw_adc_ok: false,
            hw_adc_prev: [None; ADC_HEALTH_CHANNELS],
            hw_adc_transitions: 0,
            keygen_events: 0,
            keygen_morse_raw: false,
            keygen_morse_down: false,
            keygen_last_edge_us: None,
            keygen_last_dt_us: 0,
            keygen_last_vis_us: 0,
            keygen_wave: Vec::new(),
            keygen_words: [0u16; MNEMONIC_WORDS],
            keygen_idx: 0,
            keygen_verify_step: 0,
            keygen_verify_cursor: 0,
            keygen_verify_wrong: false,
            keygen_verify_positions: [0, 6],
            keygen_verify_options: [[0; 3]; 2],
            keygen_save_cursor: 0,
            last_activity_us: None,
            screen_off: false,
            wake_swallow: false,
            morse_wake_swallow: false,
            arcade_entropy: [0u8; 32],
            arcade: Arcade::new(),
        }
    }

    pub fn ui(&self) -> Ui {
        self.ui
    }

    pub fn network(&self) -> Network {
        self.network
    }

    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    pub fn unlocked_count(&self) -> usize {
        self.keys.iter().filter(|k| k.derived.is_some()).count()
    }

    pub fn review_outputs(&self) -> &[ReviewOutput] {
        &self.review_outputs
    }

    pub fn is_screen_off(&self) -> bool {
        self.screen_off
    }

    /// Simulator/test helper: returns the correct menu cursor (`0..3`) on `Ui::KeyGenVerify`.
    pub fn keygen_verify_correct_cursor(&self) -> Option<u8> {
        if self.ui != Ui::KeyGenVerify {
            return None;
        }
        let step = (self.keygen_verify_step as usize).min(1);
        let pos = self.keygen_verify_positions[step] as usize;
        let expected = self.keygen_words[pos];
        self.keygen_verify_options[step]
            .iter()
            .position(|&w| w == expected)
            .map(|i| i as u8)
    }

    /// Return the current `BTCP1:<HEX>` signature patch string (available after both
    /// full and partial signing, until returning to Idle).
    pub fn signed_patch_text(&self) -> Option<AString> {
        if self.signed_patch_raw.is_empty() {
            return None;
        }
        let mut s = AString::with_capacity(6 + self.signed_patch_raw.len() * 2);
        s.push_str("BTCP1:");
        for &b in &self.signed_patch_raw {
            let _ = write!(&mut s, "{:02X}", b);
        }
        Some(s)
    }

    /// Returns `true` when the offline Key Generator is actively collecting entropy.
    pub fn needs_entropy(&self) -> bool {
        self.ui == Ui::KeyGenEntropy
    }

    /// Returns `true` when an Arcade toy (e.g. Entropy Oracle) wants fresh hardware noise.
    /// Completely isolated from the cryptographic Key Generator entropy pool.
    pub fn needs_arcade_entropy(&self) -> bool {
        self.ui == Ui::ArcadeGame && self.arcade.wants_entropy()
    }

    /// Mix external hardware ROSC / OS RNG noise into the dedicated Arcade entropy pool.
    /// Never reads or modifies the Key Generator `entropy_pool` or its health counters.
    pub fn feed_arcade_entropy(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut h = Sha256::new();
        h.update(self.arcade_entropy);
        h.update(b"btcsigner-arcade-hw");
        h.update(bytes);
        let digest = h.finalize();
        self.arcade_entropy.copy_from_slice(digest.as_slice());
    }

    /// Mix raw 12-bit ADC readings into the dedicated Arcade entropy pool.
    /// Never reads or modifies the Key Generator `entropy_pool` or its health counters.
    pub fn feed_arcade_adc_entropy(&mut self, samples: &[u16]) {
        if samples.is_empty() {
            return;
        }
        let mut h = Sha256::new();
        h.update(self.arcade_entropy);
        h.update(b"btcsigner-arcade-adc");
        for &val in samples {
            h.update(val.to_le_bytes());
        }
        let digest = h.finalize();
        self.arcade_entropy.copy_from_slice(digest.as_slice());
    }

    /// Returns `(rosc_healthy, adc_healthy)` status from hardware entropy health checks.
    pub fn hw_entropy_health(&self) -> (bool, bool) {
        (self.hw_rosc_ok, self.hw_adc_ok)
    }

    /// Mix external hardware ROSC / OS RNG entropy into the SHA-256 entropy pool and
    /// run a stuck-at health check (requires repeated byte transitions).
    pub fn feed_entropy(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let mut h = Sha256::new();
        h.update(self.entropy_pool);
        h.update(b"btcsigner-hw");
        h.update(bytes);
        let digest = h.finalize();
        self.entropy_pool.copy_from_slice(digest.as_slice());

        for &b in bytes {
            // One transition bit per sample, retained for the last 64 bytes.
            self.hw_rosc_transitions = (self.hw_rosc_transitions << 1)
                | u64::from(self.hw_rosc_prev.is_some_and(|prev| prev != b));
            self.hw_rosc_prev = Some(b);
        }
        self.hw_rosc_ok = self.hw_rosc_transitions.count_ones() >= 8;
    }

    /// Mix raw 12-bit ADC readings (e.g. RP2040 on-die temp sensor + floating pins +
    /// VSYS/3 rail) into the SHA-256 entropy pool. Compares each channel against its own
    /// prior reading so static inter-channel DC offsets never pass the health check.
    pub fn feed_adc_entropy(&mut self, samples: &[u16]) {
        if samples.len() != ADC_HEALTH_CHANNELS || samples.iter().any(|&v| v > 4095) {
            self.adc_read_failed();
            return;
        }
        let mut h = Sha256::new();
        h.update(self.entropy_pool);
        h.update(b"btcsigner-adc");
        let mut changed = false;
        for (i, &val) in samples.iter().enumerate() {
            h.update(val.to_le_bytes());
            changed |= self.hw_adc_prev[i].is_some_and(|prev| prev != val);
            self.hw_adc_prev[i] = Some(val);
        }
        let digest = h.finalize();
        self.entropy_pool.copy_from_slice(digest.as_slice());

        // Count distinct rounds with at least one changing channel, not DC offsets.
        self.hw_adc_transitions = (self.hw_adc_transitions << 1) | u32::from(changed);
        self.hw_adc_ok = self.hw_adc_transitions.count_ones() >= 4;
    }

    pub fn adc_read_failed(&mut self) {
        self.hw_adc_ok = false;
        self.hw_adc_prev = [None; ADC_HEALTH_CHANNELS];
        self.hw_adc_transitions = 0;
    }

    /// Periodic ambient refresh trigger for the live KeyGen entropy matrix while
    /// hardware ROSC/ADC noise streams into the pool. Cadence scales with `oled_refresh`.
    pub fn tick_keygen_vis(&mut self, now_us: u64) -> StepResult {
        if self.ui != Ui::KeyGenEntropy || self.screen_off {
            return StepResult::default();
        }
        let interval = Settings::refresh_vis_interval_us(self.settings.oled_refresh);
        if now_us.wrapping_sub(self.keygen_last_vis_us) >= interval {
            self.keygen_last_vis_us = now_us;
            return StepResult {
                redraw: true,
                ..Default::default()
            };
        }
        StepResult::default()
    }

    /// Snapshot all persistent (non-ephemeral) mnemonic word-index arrays.
    pub fn key_words(&self) -> Keys {
        let mut out = Keys::default();
        for k in &self.keys {
            if !k.ephemeral {
                let idx = out.len();
                out.memos[idx] = k.memo.clone();
                out.paths[idx] = k.path;
                let _ = out.push(k.words);
            }
        }
        out
    }

    /// Wipe all unlocked private keys, ephemeral RAM-only keys, passphrase, Morse
    /// word buffer, keygen buffers, and signed transaction bytes.
    pub fn wipe_secrets(&mut self) {
        self.unlock = None;
        zeroize_string(&mut self.pending_memo);
        self.hint_start = None;
        // Clear secrets before removing any entry shifts the remaining keys.
        for key in &mut self.keys {
            key.clear_derived();
        }
        let mut i = 0;
        while i < self.keys.len() {
            if self.keys[i].ephemeral {
                self.keys[i].zeroize_words();
                self.keys.remove(i);
            } else {
                i += 1;
            }
        }
        if self.key_cursor > self.keys.len() {
            self.key_cursor = self.keys.len();
        }
        zeroize_string(&mut self.passphrase);
        for w in self.words.iter_mut() {
            zeroize_string(w);
        }
        self.words.clear();
        zeroize_bytes(&mut self.signed_raw);
        self.signed_raw.clear();
        zeroize_bytes(&mut self.signed_patch_raw);
        self.signed_patch_raw.clear();
        self.review_outputs.clear();
        self.clear_keygen_buffers();
    }

    fn reset_hw_health(&mut self) {
        self.hw_rosc_ok = false;
        self.hw_rosc_prev = None;
        self.hw_rosc_transitions = 0;
        self.adc_read_failed();
    }

    fn clear_keygen_buffers(&mut self) {
        zeroize_bytes(&mut self.entropy_pool);
        for w in self.keygen_words.iter_mut() {
            unsafe {
                core::ptr::write_volatile(w, 0);
            }
        }
        for opts in self.keygen_verify_options.iter_mut() {
            for w in opts.iter_mut() {
                unsafe {
                    core::ptr::write_volatile(w, 0);
                }
            }
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        self.reset_hw_health();
        self.keygen_events = 0;
        self.keygen_morse_raw = false;
        self.keygen_morse_down = false;
        self.keygen_last_edge_us = None;
        self.keygen_last_dt_us = 0;
        self.keygen_wave.clear();
        self.keygen_idx = 0;
        self.keygen_verify_step = 0;
        self.keygen_verify_cursor = 0;
        self.keygen_verify_wrong = false;
        self.keygen_verify_positions = [0, 6];
        self.keygen_save_cursor = 0;
    }

    /// Check inactivity timers:
    /// - After `SCREEN_OFF_MICROS` (2 min), turn off the OLED to prevent burn-in.
    /// - After `AUTO_LOCK_MICROS` (5 min), wipe all RAM secrets and return to `Idle`.
    pub fn tick_idle(&mut self, now_us: u64) -> StepResult {
        let mut res = StepResult::default();
        if matches!(self.ui, Ui::ComputingUnlock | Ui::Restarting) {
            self.last_activity_us = Some(now_us);
            return res;
        }
        if self.ui == Ui::WordHint && now_us.saturating_sub(*self.hint_start.get_or_insert(now_us)) >= 10_000_000 {
            self.ui = Ui::KeyOptions;
            res.redraw = true;
        }
        if self.ui == Ui::ArcadeGame && !self.screen_off {
            let gs = self.arcade.tick(now_us, &self.arcade_entropy);
            if gs.exit {
                self.ui = Ui::Arcade;
            }
            res.redraw |= gs.redraw;
        }
        let Some(last) = self.last_activity_us else {
            self.last_activity_us = Some(now_us);
            return res;
        };
        let idle = now_us.saturating_sub(last);
        // Pause at both ends. Animation must not reset either idle timer.
        let overflow = self.keys.get(self.key_cursor)
            .map_or(0, |key| key.memo.len().saturating_sub(MEMO_WINDOW));
        let offset = if self.ui == Ui::Keys && !self.screen_off && overflow > 0 {
            let tick = (idle / 300_000) as usize % (overflow + 7);
            tick.saturating_sub(3).min(overflow)
        } else {
            0
        };
        if offset != self.memo_offset {
            self.memo_offset = offset;
            res.redraw = true;
        }
        let auto_lock_us = self.auto_lock_micros();
        let screen_off_us = self.screen_off_micros();
        if idle >= auto_lock_us {
            let has_ephemeral = self.keys.iter().any(|k| k.ephemeral);
            let needs_wipe = self.unlocked_count() > 0
                || has_ephemeral
                || !self.passphrase.is_empty()
                || !self.signed_raw.is_empty()
                || self.ui != Ui::Idle;
            if needs_wipe {
                if self.ui == Ui::OledBrightness
                    && self.pending_brightness != self.settings.oled_brightness
                {
                    res.display_brightness = Some(self.settings.oled_brightness);
                }
                if self.ui == Ui::OledRefresh
                    && self.pending_refresh != self.settings.oled_refresh
                {
                    res.display_clock_div = Some(self.oled_clock_div());
                }
                self.wipe_secrets();
                self.rx.reset();
                self.rx_errors = None;
                self.arcade.close_active();
                self.ui = Ui::Idle;
                res.redraw = true;
            }
            if !self.screen_off {
                self.screen_off = true;
                res.display_power = Some(false);
            }
        } else if idle >= screen_off_us && !self.screen_off {
            self.screen_off = true;
            res.display_power = Some(false);
        }
        res
    }

    /// Soft-reset in place (used by PC simulator when handling `request_reset`).
    pub fn soft_reset(&mut self, store: &mut dyn KeyStore) -> core::result::Result<(), Fault> {
        self.wipe_secrets();
        self.clear_key_list();
        *self = Self::boot(Network::Bitcoin, store)?;
        Ok(())
    }

    /// Directly inject an unsigned transaction JSON payload into `FrameRx` (for
    /// desktop simulator / tests), entering `Ui::Receiving`.
    pub fn inject_tx_bytes(&mut self, data: &[u8]) -> StepResult {
        if !matches!(self.ui, Ui::Idle | Ui::Receiving) {
            return StepResult::default();
        }
        let mut res = StepResult {
            redraw: true,
            ..Default::default()
        };
        if self.screen_off {
            self.screen_off = false;
            res.display_power = Some(true);
        }
        if !self.rx.inject_message(data) {
            self.set_done("TX TOO LARGE", "Max 7905 bytes", "Split or reduce inputs");
            return res;
        }
        self.rx_errors = None;
        self.ui = Ui::Receiving;
        res
    }

    /// Simulator/test helper: add a validated 12-word mnemonic directly and persist it.
    pub fn add_mnemonic_indices(
        &mut self,
        indices: [u16; MNEMONIC_WORDS],
        store: &mut dyn KeyStore,
    ) -> core::result::Result<(), &'static str> {
        if self.keys.len() >= MAX_KEYS {
            return Err("key list full");
        }
        if !bip39::verify_checksum_12(&indices) {
            return Err("bad checksum");
        }
        let mut all_words = self.key_words();
        all_words.push(indices).map_err(|_| "key list full")?;
        store.save_record(self.network, &all_words).map_err(|_| "flash save failed")?;
        let entry = KeyEntry::from_words(indices);
        self.keys.push(entry).map_err(|_| "key list full")?;
        Ok(())
    }

    /// Simulator/test helper: unlock key `index` with `passphrase` directly.
    pub fn unlock_key_direct(&mut self, index: usize, passphrase: &str) -> Result<()> {
        if index >= self.keys.len() {
            return Err(Error::msg("key index out of range"));
        }
        let mut mn = String::<128>::new();
        if !wordlist::format_mnemonic(&self.keys[index].words, &mut mn) {
            zeroize_string(&mut mn);
            return Err(Error::msg("bad mnemonic"));
        }
        let mut seed = bip39::mnemonic_to_seed(&mn, passphrase);
        zeroize_string(&mut mn);
        self.keys[index].clear_derived();
        let derived = DerivedKey::derive(&seed, self.network, self.keys[index].path);
        zeroize_bytes(&mut seed);
        self.keys[index].derived = Some(derived?);
        Ok(())
    }

    pub fn listens_for_ir(&self) -> bool {
        matches!(self.ui, Ui::Idle | Ui::Receiving)
    }

    /// Feed one IR receiver sample (`signal` = carrier present, `now_us` in micros).
    pub fn tick_ir(&mut self, signal: bool, now_us: u64) -> StepResult {
        if !self.listens_for_ir() {
            return StepResult::default();
        }
        if self.rx.tick(signal, now_us) {
            return self.ir_received(now_us);
        }
        StepResult::default()
    }

    /// Accept a complete, still unverified frame captured by the GPIO task.
    pub fn receive_ir_frame(&mut self, frame: crate::frame_rx::WireFrame, now_us: u64) -> StepResult {
        if !self.listens_for_ir() {
            return StepResult::default();
        }
        self.rx.accept(frame);
        self.ir_received(now_us)
    }

    fn ir_received(&mut self, now_us: u64) -> StepResult {
        self.last_activity_us = Some(now_us);
        self.rx_errors = None;
        self.ui = Ui::Receiving;
        let mut res = StepResult {
            redraw: true,
            ..Default::default()
        };
        if self.screen_off {
            self.screen_off = false;
            res.display_power = Some(true);
        }
        res
    }

    /// Feed one Morse key sample (`pressed` = key down, `now_us` in micros).
    pub fn tick_morse(&mut self, pressed: bool, now_us: u64) -> StepResult {
        if pressed {
            self.last_activity_us = Some(now_us);
        }
        if self.screen_off {
            if pressed {
                self.screen_off = false;
                self.morse_wake_swallow = true;
                return StepResult {
                    redraw: true,
                    display_power: Some(true),
                    ..Default::default()
                };
            }
            return StepResult::default();
        }
        if self.morse_wake_swallow {
            if !pressed {
                self.morse_wake_swallow = false;
            }
            return StepResult::default();
        }
        match self.ui {
            Ui::AddingKey => self.tick_morse_adding(pressed, now_us),
            Ui::UnlockKey | Ui::EditMemo | Ui::PathEdit => self.tick_morse_text(pressed, now_us),
            Ui::KeyGenEntropy => self.tick_morse_keygen(pressed, now_us),
            Ui::ArcadeGame => {
                let gs = self.arcade.on_morse(
                    pressed,
                    now_us,
                    self.settings.morse_gap_units,
                    &self.arcade_entropy,
                );
                if gs.exit {
                    self.ui = Ui::Arcade;
                }
                StepResult {
                    redraw: gs.redraw,
                    ..Default::default()
                }
            }
            _ => StepResult::default(),
        }
    }

    /// Poll the 3 physical buttons (`BACK`, `OK`, `NEXT`, active-true) with
    /// non-blocking 20 ms debounce, idle screen-wake swallowing, and 0.8 s long-press actions.
    pub fn poll_buttons(
        &mut self,
        back: bool,
        ok: bool,
        next: bool,
        now_us: u64,
        store: &mut dyn KeyStore,
    ) -> StepResult {
        let mut res = StepResult::default();

        let press_back = back && !self.btns.prev_back;
        let release_back = !back && self.btns.prev_back;
        let press_ok = ok && !self.btns.prev_ok;
        let release_ok = !ok && self.btns.prev_ok;
        let press_next = next && !self.btns.prev_next;
        let release_next = !next && self.btns.prev_next;

        self.btns.prev_back = back;
        self.btns.prev_ok = ok;
        self.btns.prev_next = next;

        if back || ok || next {
            self.last_activity_us = Some(now_us);
        }

        // If the OLED is asleep, any button press wakes the display and is swallowed
        // so a blind tap cannot accidentally sign or delete.
        if self.screen_off {
            if press_back || press_ok || press_next {
                self.screen_off = false;
                self.wake_swallow = true;
                self.btns.back_hold_start = None;
                self.btns.back_long_fired = false;
                self.btns.back_short_fired = false;
                self.btns.back_repeat_ui = None;
                self.btns.ok_hold_start = None;
                self.btns.ok_short_fired = false;
                self.btns.next_hold_start = None;
                self.btns.next_short_fired = false;
                res.display_power = Some(true);
                res.redraw = true;
            }
            return res;
        }
        if self.wake_swallow {
            if !back && !ok && !next {
                self.wake_swallow = false;
            }
            return res;
        }

        // BACK: on Idle, long press (0.8s) opens TOOLS;
        // elsewhere, fires immediately once held >=20ms, and auto-repeats on safe
        // list/slider screens after 400ms (braking at index 0 so holding BACK never exits).
        if press_back {
            self.btns.back_hold_start = Some(now_us);
            self.btns.back_long_fired = false;
            self.btns.back_short_fired = false;
            self.btns.back_repeat_ui = None;
        }
        if back {
            if let Some(t0) = self.btns.back_hold_start {
                let held = now_us.wrapping_sub(t0);
                if self.ui == Ui::Idle {
                    if !self.btns.back_long_fired && held >= LONG_PRESS_MICROS {
                        self.btns.back_long_fired = true;
                        self.tools_cursor = 0;
                        self.ui = Ui::Tools;
                        res.redraw = true;
                    }
                } else if !self.btns.back_long_fired && !self.btns.back_short_fired {
                    if held >= DEBOUNCE_MICROS {
                        self.btns.back_short_fired = true;
                        let start_ui = self.ui;
                        res.merge(self.handle_back());
                        if self.ui == start_ui {
                            self.btns.back_repeat_ui = Some(start_ui);
                            self.btns.back_next_repeat = t0.wrapping_add(REPEAT_DELAY_MICROS);
                        }
                    }
                } else if !self.btns.back_long_fired
                    && self.btns.back_repeat_ui == Some(self.ui)
                    && self.can_repeat_back()
                    && now_us.wrapping_sub(self.btns.back_next_repeat) < (u64::MAX / 2)
                {
                    self.btns.back_next_repeat = now_us.wrapping_add(REPEAT_INTERVAL_MICROS);
                    if self.ui == Ui::PathEdit {
                        self.path_move(false, held);
                        res.redraw = true;
                    } else {
                        res.merge(self.handle_back());
                    }
                }
            }
        }
        if release_back {
            self.btns.back_hold_start = None;
            self.btns.back_long_fired = false;
            self.btns.back_short_fired = false;
            self.btns.back_repeat_ui = None;
        }

        // OK: on Idle, long press (0.8s) wipes secrets & requests soft reset;
        // elsewhere, fires once held for >=20ms.
        if press_ok {
            self.btns.ok_hold_start = Some(now_us);
            self.btns.ok_short_fired = false;
        }
        if ok {
            if let Some(t0) = self.btns.ok_hold_start {
                let held = now_us.wrapping_sub(t0);
                if self.ui == Ui::Idle {
                    if held >= LONG_PRESS_MICROS {
                        self.btns.ok_hold_start = None;
                        self.wipe_secrets();
                        self.ui = Ui::Restarting;
                        res.redraw = true;
                        res.request_reset = true;
                    }
                } else if !self.btns.ok_short_fired && held >= DEBOUNCE_MICROS {
                    self.btns.ok_short_fired = true;
                    res.merge(self.handle_ok(store));
                }
            }
        }
        if release_ok {
            self.btns.ok_hold_start = None;
            self.btns.ok_short_fired = false;
        }

        // Text entry needs the release edge to distinguish space from case.
        // Bind each press to its starting screen so it cannot leak into another UI.
        if press_next {
            self.btns.next_hold_start = Some((now_us, self.ui));
            self.btns.next_short_fired = false;
        }
        if let Some((t0, start_ui)) = self.btns.next_hold_start {
            let held = now_us.wrapping_sub(t0);
            if start_ui != self.ui {
                self.btns.next_hold_start = None;
            } else if matches!(start_ui, Ui::UnlockKey | Ui::EditMemo) {
                if held >= LONG_PRESS_MICROS {
                    self.btns.next_hold_start = None;
                    if !self.morse_keyer.is_key_on() {
                        self.finish_text_char();
                        self.text_case = self.text_case.next(start_ui == Ui::EditMemo);
                        res.redraw = true;
                    }
                } else if release_next && held >= DEBOUNCE_MICROS {
                    res.merge(self.handle_next(store));
                }
            } else if next {
                if !self.btns.next_short_fired {
                    if held >= DEBOUNCE_MICROS {
                        self.btns.next_short_fired = true;
                        res.merge(self.handle_next(store));
                        self.btns.next_next_repeat = t0.wrapping_add(REPEAT_DELAY_MICROS);
                    }
                } else if self.can_repeat_next()
                    && now_us.wrapping_sub(self.btns.next_next_repeat) < (u64::MAX / 2)
                {
                    self.btns.next_next_repeat = now_us.wrapping_add(REPEAT_INTERVAL_MICROS);
                    if self.ui == Ui::PathEdit {
                        self.path_move(true, held);
                        res.redraw = true;
                    } else {
                        res.merge(self.handle_next(store));
                    }
                }
            }
        }
        if release_next {
            self.btns.next_hold_start = None;
            self.btns.next_short_fired = false;
        }

        if self.ui == Ui::ArcadeGame {
            let gs = self.arcade.on_buttons_state(back, ok, next);
            if gs.exit {
                self.ui = Ui::Arcade;
            }
            res.redraw |= gs.redraw;
        }

        res
    }

    fn can_repeat_back(&self) -> bool {
        match self.ui {
            Ui::PathEdit => true,
            Ui::Tools => self.tools_cursor > 0,
            Ui::Arcade => self.arcade.cursor > 0,
            Ui::Keys => self.key_cursor > 0,
            Ui::KeyOptions => self.option_cursor > 0,
            Ui::PathMenu => self.editor.row > 0,
            Ui::KeyFields => self.key_info_kind > 0,
            Ui::KeyDetail => {
                self.keys
                    .get(self.key_cursor)
                    .is_some_and(|k| k.derived.is_some())
                    && self.key_menu_cursor > 0
            }
            Ui::MorseGap => self.pending_gap > Settings::MIN_GAP,
            Ui::OledBrightness => self.pending_brightness > 0,
            Ui::OledRefresh => self.pending_refresh > 0,
            Ui::ScreenOffTimeout => self.pending_screen_off > Settings::SCREEN_OFF_PRESETS[0],
            Ui::AutoLockTimeout => self.pending_auto_lock > Settings::AUTO_LOCK_PRESETS[0],
            _ => false,
        }
    }

    fn can_repeat_next(&self) -> bool {
        match self.ui {
            Ui::PathEdit => true,
            Ui::Tools => self.tools_cursor + 1 < TOOLS_MENU_ITEMS,
            Ui::Arcade => self.arcade.cursor + 1 < ARCADE_ITEMS,
            Ui::Keys => self.key_cursor < self.keys.len(),
            Ui::KeyOptions => self.option_cursor + 1 < KEY_OPTIONS.len(),
            Ui::PathMenu => self.editor.row < paths::REVIEW,
            Ui::KeyFields => self.key_info_kind + 1 < self.key_fields().len(),
            Ui::KeyDetail => {
                self.keys
                    .get(self.key_cursor)
                    .is_some_and(|k| k.derived.is_some())
                    && self.key_menu_cursor + 1 < KEY_MENU_ITEMS
            }
            Ui::MorseGap => self.pending_gap < Settings::MAX_GAP,
            Ui::OledBrightness => self.pending_brightness < Settings::MAX_BRIGHTNESS,
            Ui::OledRefresh => self.pending_refresh < Settings::MAX_REFRESH,
            Ui::ScreenOffTimeout => {
                self.pending_screen_off < *Settings::SCREEN_OFF_PRESETS.last().unwrap()
            }
            Ui::AutoLockTimeout => {
                self.pending_auto_lock < *Settings::AUTO_LOCK_PRESETS.last().unwrap()
            }
            _ => false,
        }
    }

    /// Free-form Morse key entropy capture in `Ui::KeyGenEntropy`:
    /// - Every raw GPIO transition (even mechanical contact bounce) silently feeds
    ///   microsecond timing into the SHA-256 pool without inflating progress.
    /// - Each debounced press (`Action::Down`) and release (`Action::Up`) folds both
    ///   absolute timestamp and inter-edge microsecond delta `dt` into the pool, updates
    ///   the live oscilloscope waveform, and advances progress toward 128 events.
    fn tick_morse_keygen(&mut self, pressed: bool, now_us: u64) -> StepResult {
        if pressed != self.keygen_morse_raw {
            self.keygen_morse_raw = pressed;
            let mut h = Sha256::new();
            h.update(self.entropy_pool);
            h.update(b"btcsigner-morse-raw");
            h.update([pressed as u8]);
            h.update(now_us.to_le_bytes());
            let d = h.finalize();
            self.entropy_pool.copy_from_slice(d.as_slice());
        }

        match self.morse_deb.poll(now_us, pressed) {
            Some(Action::Down) => {
                self.keygen_morse_down = true;
                self.push_keygen_morse_edge(true, now_us)
            }
            Some(Action::Up) => {
                self.keygen_morse_down = false;
                self.push_keygen_morse_edge(false, now_us)
            }
            None => StepResult::default(),
        }
    }

    /// Record one debounced Morse key edge (`pressed`: Down/Up) and its microsecond
    /// timing delta into the offline Key Generator entropy pool. Auto-generates at 128 edges.
    pub fn push_keygen_morse_edge(&mut self, pressed: bool, now_us: u64) -> StepResult {
        if self.ui != Ui::KeyGenEntropy {
            return StepResult::default();
        }
        let dt = self
            .keygen_last_edge_us
            .map(|prev| now_us.wrapping_sub(prev))
            .unwrap_or(0);
        self.keygen_last_edge_us = Some(now_us);
        self.keygen_last_dt_us = dt;

        let mut h = Sha256::new();
        h.update(self.entropy_pool);
        h.update(b"btcsigner-morse-ent");
        h.update([pressed as u8, self.keygen_events]);
        h.update(now_us.to_le_bytes());
        h.update(dt.to_le_bytes());
        let digest = h.finalize();
        self.entropy_pool.copy_from_slice(digest.as_slice());

        let jitter = dt ^ (dt >> 7) ^ (dt >> 13);
        let level = ((jitter % 10) as u8) + 2;
        if self.keygen_wave.len() >= KEYGEN_WAVE_CAP {
            self.keygen_wave.remove(0);
        }
        let _ = self.keygen_wave.push(level);

        self.keygen_events = self.keygen_events.saturating_add(1).min(KEYGEN_TARGET_EVENTS);
        self.keygen_last_vis_us = now_us;
        if self.keygen_events >= KEYGEN_TARGET_EVENTS {
            self.finalize_keygen();
        }
        StepResult {
            redraw: true,
            ..Default::default()
        }
    }

    fn keygen_ready(&self) -> bool {
        self.keygen_events >= KEYGEN_MIN_EVENTS && self.hw_rosc_ok && self.hw_adc_ok
    }

    fn finalize_keygen(&mut self) {
        if !self.keygen_ready() {
            return;
        }
        let mut h = Sha256::new();
        h.update(self.entropy_pool);
        h.update(b"btcsigner-bip39-12");
        h.update([self.keygen_events]);
        let mut digest = [0u8; 32];
        digest.copy_from_slice(h.finalize().as_slice());
        let mut ent16 = [0u8; 16];
        ent16.copy_from_slice(&digest[..16]);
        self.keygen_words = bip39::entropy_to_indices_12(&ent16);
        zeroize_bytes(&mut digest);
        zeroize_bytes(&mut ent16);
        zeroize_bytes(&mut self.entropy_pool);
        self.reset_hw_health();
        self.keygen_morse_down = false;
        self.keygen_idx = 0;
        self.keygen_save_cursor = 0;
        self.ui = Ui::KeyGenShow;
    }

    fn setup_keygen_verify(&mut self) {
        let mut h = Sha256::new();
        h.update(b"btcsigner-verify-v1");
        for &w in &self.keygen_words {
            h.update(w.to_le_bytes());
        }
        let d = h.finalize();
        let bytes = d.as_slice();

        let p0 = (bytes[0] % 6) as u8;
        let p1 = 6 + (bytes[1] % 6) as u8;
        self.keygen_verify_positions = [p0, p1];

        for step in 0..2usize {
            let pos = self.keygen_verify_positions[step] as usize;
            let correct = self.keygen_words[pos];
            let base = 2 + step * 8;
            let mut d1 = u16::from_le_bytes([bytes[base], bytes[base + 1]]) % 2048;
            while d1 == correct {
                d1 = (d1 + 17) % 2048;
            }
            let mut d2 = u16::from_le_bytes([bytes[base + 2], bytes[base + 3]]) % 2048;
            while d2 == correct || d2 == d1 {
                d2 = (d2 + 31) % 2048;
            }
            let slot = (bytes[base + 4] % 3) as usize;
            let opts = match slot {
                0 => [correct, d1, d2],
                1 => [d1, correct, d2],
                _ => [d1, d2, correct],
            };
            self.keygen_verify_options[step] = opts;
        }
        self.keygen_verify_step = 0;
        self.keygen_verify_cursor = 0;
        self.keygen_verify_wrong = false;
    }

    fn summary_can_sign(&self) -> bool {
        self.unlocked_count() > 0 && (self.review_sign > 0 || self.review_part > 0)
    }

    /// Run a batch between display flushes. Finish key construction after
    /// the caller has shown the completed PBKDF2 counter.
    pub fn run_pending_work(&mut self) -> StepResult {
        self.run_pending_work_with_cancel(|| false)
    }

    /// Check the latched BACK press between batches and before installing the keys.
    pub fn run_pending_work_with_cancel(
        &mut self,
        mut cancelled: impl FnMut() -> bool,
    ) -> StepResult {
        if self.ui != Ui::ComputingUnlock {
            return StepResult::default();
        }
        if cancelled() {
            return self.handle_back();
        }
        if self.unlock.is_none() {
            let mut mn = String::<128>::new();
            if wordlist::format_mnemonic(&self.keys[self.key_cursor].words, &mut mn) {
                self.unlock = Some(bip39::Unlock::new(&mn, self.passphrase.as_str()));
            }
            zeroize_string(&mut mn);
            self.reset_passphrase();
        }
        let Some(work) = self.unlock.as_mut() else {
            self.set_done("ERROR", "bad mnemonic", "");
            return StepResult { redraw: true, ..Default::default() };
        };
        if work.rounds < bip39::ROUNDS {
            work.advance();
            if cancelled() {
                return self.handle_back();
            }
            return StepResult { redraw: true, pending_work: true, ..Default::default() };
        }
        let res = DerivedKey::derive(work.seed(), self.network, self.keys[self.key_cursor].path);
        self.unlock = None;
        if cancelled() {
            return self.handle_back();
        }
        let key = &mut self.keys[self.key_cursor];
        key.clear_derived();
        match res {
            Ok(derived) => {
                key.derived = Some(derived);
                self.key_menu_cursor = 0;
                self.ui = Ui::KeyDetail;
            }
            Err(_) => {
                self.set_done("ERROR", "bad derived key", "");
            }
        }
        StepResult {
            redraw: true,
            ..Default::default()
        }
    }

    fn clear_key_list(&mut self) {
        for key in &mut self.keys {
            key.zeroize_words();
        }
        self.keys.clear();
        self.key_cursor = 0;
        self.key_menu_cursor = 0;
        self.key_info_kind = 0;
        self.key_info_qr = false;
        self.confirm_count = 0;
    }

    fn toggle_network(&mut self, store: &mut dyn KeyStore) {
        let next = if self.network == Network::Bitcoin {
            Network::Testnet4
        } else {
            Network::Bitcoin
        };
        self.wipe_secrets();
        self.reset_passphrase();
        self.rx.reset();
        self.rx_errors = None;
        let Ok((words, status)) = store.load_keys(next) else {
            // Both the backend and the UI keep the old selection, now locked.
            self.set_done("SWITCH FAILED", "Flash read error", "Network unchanged");
            return;
        };
        self.clear_key_list();
        self.network = next;
        for &entry in words {
            let _ = self.keys.push(KeyEntry::from_words(entry));
        }
        if store.paths().len() != self.keys.len() {
            self.clear_key_list();
            self.flash_error();
            return;
        }
        for (key, path) in self.keys.iter_mut().zip(store.paths()) {
            key.path = *path;
        }
        for (key, memo) in self.keys.iter_mut().zip(store.memos()) {
            key.memo = memo.clone();
        }
        self.ui = Ui::Tools;
        self.show_load_status(status);
    }

    fn show_load_status(&mut self, status: LoadStatus) {
        match status {
            LoadStatus::Normal => {}
            LoadStatus::Recovered => {
                self.set_done("FLASH RECOVERED", "Check keys & backups", "One slot invalid")
            }
            LoadStatus::Legacy => self.set_done(
                "OLD KEY FORMAT",
                "Old: use seed2addr",
                "Save erases old list",
            ),
        }
    }

    /// Silence after key release that commits a character in Morse text input.
    pub fn morse_gap_ms(&self) -> u64 {
        u64::from(self.settings.morse_gap_units) * MORSE_UNIT_MS
    }

    /// Persisted OLED brightness preset (`0..=4`).
    pub fn oled_brightness(&self) -> u8 {
        self.settings.oled_brightness
    }

    /// Persisted SSD1306 `(precharge_phase2, contrast)` tuple for `0xD9` + `0x81`.
    pub fn oled_brightness_params(&self) -> (u8, u8) {
        Settings::brightness_params(self.settings.oled_brightness)
    }

    pub fn oled_brightness_label(&self) -> &'static str {
        Settings::brightness_short_label(self.settings.oled_brightness)
    }

    /// Persisted OLED refresh preset (`0..=3`).
    pub fn oled_refresh(&self) -> u8 {
        self.settings.oled_refresh
    }

    /// Persisted SSD1306 `0xD5` (`DisplayClockDiv`) register byte.
    pub fn oled_clock_div(&self) -> u8 {
        Settings::refresh_clock_div(self.settings.oled_refresh)
    }

    pub fn oled_refresh_label(&self) -> &'static str {
        Settings::refresh_short_label(self.settings.oled_refresh)
    }

    /// Persisted idle OLED sleep timeout in minutes (`1..=30`, default 2).
    pub fn screen_off_mins(&self) -> u8 {
        self.settings.screen_off_mins
    }

    pub fn screen_off_micros(&self) -> u64 {
        u64::from(self.settings.screen_off_mins) * 60_000_000
    }

    /// Persisted idle auto-lock & RAM wipe timeout in minutes (`1..=60`, default 5).
    pub fn auto_lock_mins(&self) -> u8 {
        self.settings.auto_lock_mins
    }

    pub fn auto_lock_micros(&self) -> u64 {
        u64::from(self.settings.auto_lock_mins) * 60_000_000
    }

    fn reset_morse_decoder(&mut self) {
        self.morse_keyer = Keyer::new(WPM);
        // Both space events finish a character. NEXT alone advances a mnemonic word.
        let gap = u64::from(self.settings.morse_gap_units);
        self.morse_keyer.char_space_units = gap;
        self.morse_keyer.word_space_units = gap;
        self.morse_deb = Debouncer::new();
        self.seq.clear();
        self.seq_overflow = false;
    }

    fn reset_morse(&mut self) {
        self.reset_morse_decoder();
        for w in self.words.iter_mut() {
            zeroize_string(w);
        }
        self.words.clear();
        for _ in 0..MNEMONIC_WORDS {
            let _ = self.words.push(String::new());
        }
        self.idx = 0;
    }

    fn reset_passphrase(&mut self) {
        self.text_case = TextCase::Lower;
        self.reset_morse_decoder();
        zeroize_string(&mut self.passphrase);
    }

    pub fn flash_error(&mut self) {
        self.set_done("FLASH ERROR", "Storage unavailable", "OK reboot / GP4 USB");
    }

    fn set_done(&mut self, title: &str, l0: &str, l1: &str) {
        self.done_title.clear();
        let _ = self.done_title.push_str(&title[..title.floor_char_boundary(24)]);
        self.done_lines[0].clear();
        let _ = self.done_lines[0].push_str(&l0[..l0.floor_char_boundary(32)]);
        self.done_lines[1].clear();
        let _ = self.done_lines[1].push_str(&l1[..l1.floor_char_boundary(32)]);
        self.ui = Ui::Done;
    }

    fn save_memo(&mut self, store: &mut dyn KeyStore) {
        let key = &self.keys[self.key_cursor];
        if !key.ephemeral && key.memo != self.pending_memo {
            let mut record = self.key_words();
            let idx = self.keys[..self.key_cursor].iter().filter(|k| !k.ephemeral).count();
            record.memos[idx] = self.pending_memo.clone();
            if store.save_record(self.network, &record).is_err() {
                zeroize_string(&mut self.pending_memo);
                self.set_done("FLASH ERROR", "Memo save failed", "Reboot & check keys");
                return;
            }
        }
        self.keys[self.key_cursor].memo = core::mem::take(&mut self.pending_memo);
        self.reset_morse_decoder();
        self.ui = Ui::KeyDetail;
    }

    /// Direct discrete OK action (also invoked by `poll_buttons`).
    pub fn handle_ok(&mut self, store: &mut dyn KeyStore) -> StepResult {
        let mut res = StepResult::default();
        match self.ui {
            Ui::Idle
            | Ui::Review
            | Ui::SighashWarn
            | Ui::LockTimeWarn
            | Ui::ReviewOut { .. }
            | Ui::HighFeeWarn
            | Ui::About
            | Ui::KeyGenShow
            | Ui::ConfirmSwitch
            | Ui::KeyConfirm
            | Ui::BadMnemonic
            | Ui::ComputingUnlock
            | Ui::Restarting => {}
            Ui::Summary => {
                if !self.summary_can_sign() {
                    self.rx.reset();
                    self.rx_errors = None;
                    self.review_outputs.clear();
                    self.ui = Ui::Keys;
                    res.redraw = true;
                }
            }
            Ui::AddingKey => {
                let idx = self.idx as usize;
                if !self.words[idx].is_empty() {
                    let mut cands: Vec<&str, 4> = Vec::new();
                    wordlist::candidates(self.words[idx].as_str(), &mut cands);
                    if let Some(w) = cands.first().copied() {
                        if self.words[idx].as_str() != w {
                            self.words[idx].clear();
                            let _ = self.words[idx].push_str(w);
                            self.seq.clear();
                            self.seq_overflow = false;
                            res.redraw = true;
                        }
                    }
                }
            }
            Ui::Tools => {
                match self.tools_cursor {
                    0 => {
                        if self.keys.iter().any(|key| key.ephemeral) {
                            self.ui = Ui::ConfirmSwitch;
                        } else {
                            self.toggle_network(store);
                        }
                        res.redraw = true;
                    }
                    1 => {
                        // Retain boot entropy, but require fresh samples for this session.
                        self.reset_hw_health();
                        self.keygen_events = 0;
                        self.keygen_morse_raw = false;
                        self.keygen_morse_down = false;
                        self.keygen_last_edge_us = None;
                        self.keygen_last_dt_us = 0;
                        self.keygen_last_vis_us = 0;
                        self.keygen_wave.clear();
                        self.morse_deb = Debouncer::new();
                        self.keygen_idx = 0;
                        self.keygen_save_cursor = 0;
                        self.ui = Ui::KeyGenEntropy;
                        res.redraw = true;
                    }
                    2 => {
                        self.pending_gap = self.settings.morse_gap_units;
                        self.ui = Ui::MorseGap;
                        res.redraw = true;
                    }
                    3 => {
                        self.pending_brightness = self.settings.oled_brightness;
                        self.ui = Ui::OledBrightness;
                        res.redraw = true;
                    }
                    4 => {
                        self.pending_refresh = self.settings.oled_refresh;
                        self.ui = Ui::OledRefresh;
                        res.redraw = true;
                    }
                    5 => {
                        self.pending_screen_off = self.settings.screen_off_mins;
                        self.ui = Ui::ScreenOffTimeout;
                        res.redraw = true;
                    }
                    6 => {
                        self.pending_auto_lock = self.settings.auto_lock_mins;
                        self.ui = Ui::AutoLockTimeout;
                        res.redraw = true;
                    }
                    7 => {
                        self.ui = Ui::About;
                        res.redraw = true;
                    }
                    8 => {
                        self.wipe_secrets();
                        self.ui = Ui::Restarting;
                        res.redraw = true;
                        res.request_reset = true;
                    }
                    9 => {
                        self.ui = Ui::Arcade;
                        res.redraw = true;
                    }
                    _ => {}
                }
            }
            Ui::Arcade => {
                let now = self.last_activity_us.unwrap_or(0);
                self.arcade.open_selected(&self.arcade_entropy, now);
                self.ui = Ui::ArcadeGame;
                res.redraw = true;
            }
            Ui::ArcadeGame => {
                let now = self.last_activity_us.unwrap_or(0);
                let gs = self.arcade.on_ok_press(now, &self.arcade_entropy);
                if gs.exit {
                    self.ui = Ui::Arcade;
                }
                res.redraw |= gs.redraw;
            }
            Ui::MorseGap => {
                let mut settings = self.settings;
                settings.morse_gap_units = self.pending_gap;
                if settings != self.settings && store.save_settings(settings).is_err() {
                    self.set_done("SETTINGS ERROR", "Save not confirmed", "Check after reboot");
                } else {
                    self.settings = settings;
                    self.reset_morse_decoder();
                    self.ui = Ui::Tools;
                }
                res.redraw = true;
            }
            Ui::OledBrightness => {
                let mut settings = self.settings;
                settings.oled_brightness = self.pending_brightness;
                if settings != self.settings && store.save_settings(settings).is_err() {
                    res.display_brightness = Some(self.settings.oled_brightness);
                    self.set_done("SETTINGS ERROR", "Save not confirmed", "Check after reboot");
                } else {
                    self.settings = settings;
                    res.display_brightness = Some(self.settings.oled_brightness);
                    self.ui = Ui::Tools;
                }
                res.redraw = true;
            }
            Ui::OledRefresh => {
                let mut settings = self.settings;
                settings.oled_refresh = self.pending_refresh;
                if settings != self.settings && store.save_settings(settings).is_err() {
                    res.display_clock_div = Some(self.oled_clock_div());
                    self.set_done("SETTINGS ERROR", "Save not confirmed", "Check after reboot");
                } else {
                    self.settings = settings;
                    res.display_clock_div = Some(self.oled_clock_div());
                    self.ui = Ui::Tools;
                }
                res.redraw = true;
            }
            Ui::ScreenOffTimeout => {
                let mut settings = self.settings;
                settings.screen_off_mins = self.pending_screen_off;
                if settings != self.settings && store.save_settings(settings).is_err() {
                    self.set_done("SETTINGS ERROR", "Save not confirmed", "Check after reboot");
                } else {
                    self.settings = settings;
                    self.ui = Ui::Tools;
                }
                res.redraw = true;
            }
            Ui::AutoLockTimeout => {
                let mut settings = self.settings;
                settings.auto_lock_mins = self.pending_auto_lock;
                if settings != self.settings && store.save_settings(settings).is_err() {
                    self.set_done("SETTINGS ERROR", "Save not confirmed", "Check after reboot");
                } else {
                    self.settings = settings;
                    self.ui = Ui::Tools;
                }
                res.redraw = true;
            }
            Ui::KeyGenEntropy => {
                if self.keygen_events >= KEYGEN_MIN_EVENTS {
                    self.finalize_keygen();
                    res.redraw = true;
                }
            }
            Ui::KeyGenVerify => {
                let step = (self.keygen_verify_step as usize).min(1);
                let pos = self.keygen_verify_positions[step] as usize;
                let chosen = self.keygen_verify_options[step][(self.keygen_verify_cursor as usize).min(2)];
                if chosen == self.keygen_words[pos] {
                    self.keygen_verify_wrong = false;
                    if self.keygen_verify_step == 0 {
                        self.keygen_verify_step = 1;
                        self.keygen_verify_cursor = 0;
                    } else {
                        self.keygen_save_cursor = 0;
                        self.ui = Ui::KeyGenSave;
                    }
                } else {
                    self.keygen_verify_wrong = true;
                }
                res.redraw = true;
            }
            Ui::KeyGenSave => match self.keygen_save_cursor {
                0 => {
                    if self.keys.len() >= MAX_KEYS {
                        self.clear_keygen_buffers();
                        self.set_done("KEY LIST FULL", "Max 8 keys stored", "Delete an old key");
                    } else {
                        let mut all_words = self.key_words();
                        let _ = all_words.push(self.keygen_words);
                        if store.save_record(self.network, &all_words).is_err() {
                            self.clear_keygen_buffers();
                            self.set_done("FLASH ERROR", "Failed to save keys", "Reboot & check keys");
                        } else {
                            let _ = self.keys.push(KeyEntry::from_words(self.keygen_words));
                            self.clear_keygen_buffers();
                            self.key_cursor = self.keys.len() - 1;
                            self.key_menu_cursor = 0;
                            self.ui = Ui::KeyDetail;
                        }
                    }
                    res.redraw = true;
                }
                1 => {
                    if self.keys.len() >= MAX_KEYS {
                        self.clear_keygen_buffers();
                        self.set_done("KEY LIST FULL", "Max 8 keys stored", "Delete an old key");
                    } else {
                        let _ = self.keys.push(KeyEntry::from_words_ephemeral(self.keygen_words));
                        self.clear_keygen_buffers();
                        self.key_cursor = self.keys.len() - 1;
                        self.key_menu_cursor = 0;
                        self.ui = Ui::KeyDetail;
                    }
                    res.redraw = true;
                }
                _ => {
                    self.clear_keygen_buffers();
                    self.ui = Ui::Tools;
                    res.redraw = true;
                }
            },
            Ui::Receiving => match self.rx.verify() {
                Verify::Ok { .. } => {
                    self.rx_errors = None;
                    match build_review(&self.rx, &self.keys, self.network) {
                        Ok(r) => {
                            self.review_in_sats = r.in_sats;
                            self.review_out_sats = r.out_sats;
                            self.review_fee_sats = r.fee_sats;
                            self.review_high_fee = r.high_fee;
                            self.review_lock_time = r.lock_time;
                            self.review_sha = r.sha_s;
                            self.review_in_count = r.in_count;
                            self.review_out_count = r.out_count;
                            self.review_sign = r.sign_count;
                            self.review_part = r.part_count;
                            self.review_script = r.script_count;
                            self.review_keep = r.keep_count;
                            self.review_unrec = r.unrec_count;
                            self.review_is_partial =
                                (r.sign_count > 0 || r.part_count > 0) && (r.part_count > 0 || r.unrec_count > 0);
                            self.review_non_all_sh = r.non_all_sh_count;
                            self.review_sh_l1 = r.sh_l1;
                            self.review_sh_l2 = r.sh_l2;
                            self.review_outputs = r.outputs;
                            self.ui = Ui::Review;
                            res.redraw = true;
                        }
                        Err(e) => {
                            self.set_done("BAD TX", e.as_str(), "");
                            res.redraw = true;
                        }
                    }
                }
                Verify::Errors { bad, missing } => {
                    self.rx_errors = Some((bad, missing));
                    res.redraw = true;
                }
            },
            Ui::Confirm => match do_sign(&self.rx, &self.keys, self.network) {
                Ok(out) => {
                    self.signed_is_partial = out.is_partial;
                    self.signed_use_patch = out.is_partial;
                    self.signed_slots = out.signed_slots;
                    self.signed_rem_slots = out.remaining_slots;
                    self.signed_patch_sha = qr::sha16(&out.patch_raw);
                    self.signed_patch_raw = out.patch_raw;
                    if let Some(full) = out.full_raw {
                        self.signed_sha = qr::sha16(&full);
                        self.signed_raw = full;
                    } else {
                        self.signed_sha.clear();
                        self.signed_raw = AVec::new();
                    }
                    self.txid = out.txid.clone();
                    self.qr_total = self.active_qr_total();
                    self.qr_index = 0;
                    self.ui = Ui::Signed;
                    res.redraw = true;
                    res.signed_log = Some((out.log_text, out.txid));
                }
                Err(e) => {
                    self.set_done("SIGN FAILED", e.as_str(), "");
                    res.redraw = true;
                }
            },
            Ui::Signed => {
                if !self.signed_is_partial {
                    self.signed_use_patch = !self.signed_use_patch;
                    self.qr_total = self.active_qr_total();
                    self.qr_index = 0;
                    res.redraw = true;
                } else {
                    // On partial-sign screen, OK opens QR (same as NEXT) so muscle memory
                    // never accidentally wipes the freshly signed BTCP1 patch.
                    self.qr_index = 0;
                    self.qr_total = self.active_qr_total();
                    self.ui = Ui::Qr;
                    res.redraw = true;
                }
            }
            Ui::Qr => {
                self.clear_signed_and_idle();
                res.redraw = true;
            }
            Ui::Done => {
                self.rx.reset();
                self.rx_errors = None;
                self.review_outputs.clear();
                self.ui = Ui::Idle;
                res.redraw = true;
            }
            Ui::Keys => {
                if self.key_cursor == self.keys.len() {
                    if self.keys.len() >= MAX_KEYS {
                        self.set_done("KEY LIST FULL", "Max 8 keys stored", "Delete an old key");
                    } else {
                        self.reset_morse();
                        self.ui = Ui::AddingKey;
                    }
                } else {
                    self.key_menu_cursor = 0;
                    self.ui = Ui::KeyDetail;
                }
                res.redraw = true;
            }
            Ui::KeyDetail => {
                if self.keys[self.key_cursor].derived.is_none() {
                    self.reset_passphrase();
                    self.ui = Ui::UnlockKey;
                    res.redraw = true;
                } else {
                    match self.key_menu_cursor {
                        0..=2 => {
                            self.key_info_kind = 0;
                            self.ui = Ui::KeyFields;
                            res.redraw = true;
                        }
                        3 => {
                            self.open_paths();
                            res.redraw = true;
                        }
                        4 => {
                            self.reset_passphrase();
                            self.ui = Ui::UnlockKey;
                            res.redraw = true;
                        }
                        5 => {
                            self.option_cursor = 0;
                            self.ui = Ui::KeyOptions;
                            res.redraw = true;
                        }
                        _ => {}
                    }
                }
            }
            Ui::KeyOptions => {
                match self.option_cursor {
                    0 => {
                        self.reset_morse_decoder();
                        self.text_case = TextCase::Title;
                        self.pending_memo = self.keys[self.key_cursor].memo.clone();
                        self.ui = Ui::EditMemo;
                    }
                    1 => self.ui = Ui::ClearMemo,
                    2 => {
                        self.hint_start = self.last_activity_us;
                        self.ui = Ui::WordHint;
                    }
                    3 => self.open_paths(),
                    _ => {
                        self.confirm_count = 3;
                        self.ui = Ui::KeyConfirm;
                    }
                }
                res.redraw = true;
            }
            Ui::EditMemo => {
                if self.text_ready() {
                    self.save_memo(store);
                    res.redraw = true;
                }
            }
            Ui::ClearMemo => {
                zeroize_string(&mut self.pending_memo);
                self.save_memo(store);
                res.redraw = true;
            }
            Ui::WordHint => {
                self.ui = Ui::KeyOptions;
                res.redraw = true;
            }
            Ui::PathMenu | Ui::PathEdit | Ui::PathConfirm => {
                self.path_ok(store);
                res.redraw = true;
            }
            Ui::KeyFields => {
                self.key_info_qr = false;
                self.ui = Ui::KeyInfo;
                res.redraw = true;
            }
            Ui::KeyInfo => {
                self.key_info_qr = !self.key_info_qr;
                res.redraw = true;
            }
            Ui::UnlockKey => {
                if self.text_ready() {
                    self.ui = Ui::ComputingUnlock;
                    res.redraw = true;
                    res.pending_work = true;
                }
            }
        }
        res
    }

    /// Direct discrete BACK action (also invoked by `poll_buttons`).
    pub fn handle_back(&mut self) -> StepResult {
        let mut res = StepResult::default();
        match self.ui {
            Ui::Receiving | Ui::Review => {
                self.rx.reset();
                self.rx_errors = None;
                self.review_outputs.clear();
                self.ui = Ui::Idle;
                res.redraw = true;
            }
            Ui::Summary => {
                self.ui = Ui::Review;
                res.redraw = true;
            }
            Ui::SighashWarn => {
                self.ui = Ui::Summary;
                res.redraw = true;
            }
            Ui::LockTimeWarn => {
                if self.review_non_all_sh > 0 {
                    self.ui = Ui::SighashWarn;
                } else {
                    self.ui = Ui::Summary;
                }
                res.redraw = true;
            }
            Ui::ReviewOut { idx } => {
                if idx > 0 {
                    self.ui = Ui::ReviewOut { idx: idx - 1 };
                } else if self.review_lock_time != 0 {
                    self.ui = Ui::LockTimeWarn;
                } else if self.review_non_all_sh > 0 {
                    self.ui = Ui::SighashWarn;
                } else {
                    self.ui = Ui::Summary;
                }
                res.redraw = true;
            }
            Ui::HighFeeWarn => {
                if !self.review_outputs.is_empty() {
                    self.ui = Ui::ReviewOut {
                        idx: self.review_outputs.len() - 1,
                    };
                } else if self.review_lock_time != 0 {
                    self.ui = Ui::LockTimeWarn;
                } else if self.review_non_all_sh > 0 {
                    self.ui = Ui::SighashWarn;
                } else {
                    self.ui = Ui::Summary;
                }
                res.redraw = true;
            }
            Ui::Confirm => {
                if self.review_high_fee {
                    self.ui = Ui::HighFeeWarn;
                } else if !self.review_outputs.is_empty() {
                    self.ui = Ui::ReviewOut {
                        idx: self.review_outputs.len() - 1,
                    };
                } else if self.review_lock_time != 0 {
                    self.ui = Ui::LockTimeWarn;
                } else if self.review_non_all_sh > 0 {
                    self.ui = Ui::SighashWarn;
                } else {
                    self.ui = Ui::Summary;
                }
                res.redraw = true;
            }
            Ui::Tools => {
                if self.tools_cursor > 0 {
                    self.tools_cursor -= 1;
                } else {
                    self.ui = Ui::Idle;
                }
                res.redraw = true;
            }
            Ui::MorseGap => {
                self.pending_gap = (self.pending_gap - 1).max(Settings::MIN_GAP);
                res.redraw = true;
            }
            Ui::OledBrightness => {
                self.pending_brightness = self.pending_brightness.saturating_sub(1);
                res.display_brightness = Some(self.pending_brightness);
                res.redraw = true;
            }
            Ui::OledRefresh => {
                self.pending_refresh = self.pending_refresh.saturating_sub(1);
                res.display_clock_div = Some(Settings::refresh_clock_div(self.pending_refresh));
                res.redraw = true;
            }
            Ui::ScreenOffTimeout => {
                self.pending_screen_off =
                    Settings::step_preset(&Settings::SCREEN_OFF_PRESETS, self.pending_screen_off, false);
                res.redraw = true;
            }
            Ui::AutoLockTimeout => {
                self.pending_auto_lock =
                    Settings::step_preset(&Settings::AUTO_LOCK_PRESETS, self.pending_auto_lock, false);
                res.redraw = true;
            }
            Ui::About | Ui::ConfirmSwitch => {
                self.ui = Ui::Tools;
                res.redraw = true;
            }
            Ui::Arcade => {
                if self.arcade.cursor > 0 {
                    self.arcade.cursor -= 1;
                } else {
                    self.ui = Ui::Tools;
                }
                res.redraw = true;
            }
            Ui::ArcadeGame => {
                let gs = self.arcade.on_back_press();
                if gs.exit {
                    self.ui = Ui::Arcade;
                }
                res.redraw |= gs.redraw;
            }
            Ui::KeyGenEntropy => {
                self.clear_keygen_buffers();
                self.ui = Ui::Tools;
                res.redraw = true;
            }
            Ui::KeyGenShow => {
                if self.keygen_idx > 0 {
                    self.keygen_idx -= 1;
                } else {
                    self.clear_keygen_buffers();
                    self.ui = Ui::Tools;
                }
                res.redraw = true;
            }
            Ui::KeyGenVerify => {
                if self.keygen_verify_cursor > 0 {
                    self.keygen_verify_cursor -= 1;
                    self.keygen_verify_wrong = false;
                } else {
                    self.keygen_idx = (MNEMONIC_WORDS - 1) as u8;
                    self.keygen_verify_wrong = false;
                    self.ui = Ui::KeyGenShow;
                }
                res.redraw = true;
            }
            Ui::KeyGenSave => {
                if self.keygen_save_cursor > 0 {
                    self.keygen_save_cursor -= 1;
                } else {
                    self.keygen_idx = (MNEMONIC_WORDS - 1) as u8;
                    self.ui = Ui::KeyGenShow;
                }
                res.redraw = true;
            }
            Ui::Signed => {
                self.clear_signed_and_idle();
                res.redraw = true;
            }
            Ui::Qr => {
                if self.qr_index > 0 {
                    self.qr_index -= 1;
                } else {
                    self.ui = Ui::Signed;
                }
                res.redraw = true;
            }
            Ui::AddingKey => {
                if self.idx == 0 {
                    self.reset_morse();
                    self.ui = Ui::Keys;
                } else {
                    self.idx -= 1;
                    self.seq.clear();
                    self.seq_overflow = false;
                }
                res.redraw = true;
            }
            Ui::BadMnemonic => {
                self.seq.clear();
                self.seq_overflow = false;
                self.ui = Ui::AddingKey;
                res.redraw = true;
            }
            Ui::Keys => {
                if self.key_cursor > 0 {
                    self.key_cursor -= 1;
                } else {
                    self.ui = Ui::Idle;
                }
                res.redraw = true;
            }
            Ui::KeyDetail => {
                if self.keys[self.key_cursor].derived.is_some() && self.key_menu_cursor > 0 {
                    self.key_menu_cursor -= 1;
                } else {
                    self.ui = Ui::Keys;
                }
                res.redraw = true;
            }
            Ui::KeyOptions => {
                if self.option_cursor == 0 {
                    self.ui = Ui::KeyDetail;
                } else {
                    self.option_cursor -= 1;
                }
                res.redraw = true;
            }
            Ui::EditMemo | Ui::ClearMemo | Ui::WordHint => {
                zeroize_string(&mut self.pending_memo);
                self.reset_morse_decoder();
                self.ui = Ui::KeyOptions;
                res.redraw = true;
            }
            Ui::PathMenu | Ui::PathEdit | Ui::PathConfirm => {
                self.path_move(false, 0);
                res.redraw = true;
            }
            Ui::KeyFields => {
                if self.key_info_kind == 0 {
                    self.ui = Ui::KeyDetail;
                } else {
                    self.key_info_kind -= 1;
                }
                res.redraw = true;
            }
            Ui::KeyInfo => {
                self.ui = Ui::KeyFields;
                res.redraw = true;
            }
            Ui::ComputingUnlock => {
                self.unlock = None;
                self.reset_passphrase();
                // A press caught during computation must not also exit the input screen.
                self.btns = ButtonTracker::default();
                self.wake_swallow = true;
                self.ui = Ui::UnlockKey;
                res.redraw = true;
            }
            Ui::UnlockKey => {
                self.reset_passphrase();
                self.ui = Ui::KeyDetail;
                res.redraw = true;
            }
            Ui::KeyConfirm => {
                self.ui = Ui::KeyDetail;
                res.redraw = true;
            }
            _ => {}
        }
        res
    }

    /// Direct discrete NEXT action (also invoked by `poll_buttons`).
    pub fn handle_next(&mut self, store: &mut dyn KeyStore) -> StepResult {
        let mut res = StepResult::default();
        match self.ui {
            Ui::Idle => {
                self.ui = Ui::Keys;
                res.redraw = true;
            }
            Ui::Review => {
                self.ui = Ui::Summary;
                res.redraw = true;
            }
            Ui::Summary => {
                if !self.summary_can_sign() {
                    return res;
                }
                if self.review_non_all_sh > 0 {
                    self.ui = Ui::SighashWarn;
                } else if self.review_lock_time != 0 {
                    self.ui = Ui::LockTimeWarn;
                } else if !self.review_outputs.is_empty() {
                    self.ui = Ui::ReviewOut { idx: 0 };
                } else if self.review_high_fee {
                    self.ui = Ui::HighFeeWarn;
                } else {
                    self.ui = Ui::Confirm;
                }
                res.redraw = true;
            }
            Ui::SighashWarn => {
                if self.review_lock_time != 0 {
                    self.ui = Ui::LockTimeWarn;
                } else if !self.review_outputs.is_empty() {
                    self.ui = Ui::ReviewOut { idx: 0 };
                } else if self.review_high_fee {
                    self.ui = Ui::HighFeeWarn;
                } else {
                    self.ui = Ui::Confirm;
                }
                res.redraw = true;
            }
            Ui::LockTimeWarn => {
                if !self.review_outputs.is_empty() {
                    self.ui = Ui::ReviewOut { idx: 0 };
                } else if self.review_high_fee {
                    self.ui = Ui::HighFeeWarn;
                } else {
                    self.ui = Ui::Confirm;
                }
                res.redraw = true;
            }
            Ui::ReviewOut { idx } => {
                if idx + 1 < self.review_outputs.len() {
                    self.ui = Ui::ReviewOut { idx: idx + 1 };
                } else if self.review_high_fee {
                    self.ui = Ui::HighFeeWarn;
                } else {
                    self.ui = Ui::Confirm;
                }
                res.redraw = true;
            }
            Ui::HighFeeWarn => {
                self.ui = Ui::Confirm;
                res.redraw = true;
            }
            Ui::ConfirmSwitch => {
                self.toggle_network(store);
                res.redraw = true;
            }
            Ui::Tools => {
                if self.tools_cursor + 1 < TOOLS_MENU_ITEMS {
                    self.tools_cursor += 1;
                    res.redraw = true;
                }
            }
            Ui::Arcade => {
                if self.arcade.cursor + 1 < ARCADE_ITEMS {
                    self.arcade.cursor += 1;
                    res.redraw = true;
                }
            }
            Ui::ArcadeGame => {
                let now = self.last_activity_us.unwrap_or(0);
                let gs = self.arcade.on_next_press(&self.arcade_entropy, now);
                if gs.exit {
                    self.ui = Ui::Arcade;
                }
                res.redraw |= gs.redraw;
            }
            Ui::MorseGap => {
                self.pending_gap = (self.pending_gap + 1).min(Settings::MAX_GAP);
                res.redraw = true;
            }
            Ui::OledBrightness => {
                self.pending_brightness = (self.pending_brightness + 1).min(Settings::MAX_BRIGHTNESS);
                res.display_brightness = Some(self.pending_brightness);
                res.redraw = true;
            }
            Ui::OledRefresh => {
                self.pending_refresh = (self.pending_refresh + 1).min(Settings::MAX_REFRESH);
                res.display_clock_div = Some(Settings::refresh_clock_div(self.pending_refresh));
                res.redraw = true;
            }
            Ui::ScreenOffTimeout => {
                self.pending_screen_off =
                    Settings::step_preset(&Settings::SCREEN_OFF_PRESETS, self.pending_screen_off, true);
                res.redraw = true;
            }
            Ui::AutoLockTimeout => {
                self.pending_auto_lock =
                    Settings::step_preset(&Settings::AUTO_LOCK_PRESETS, self.pending_auto_lock, true);
                res.redraw = true;
            }
            Ui::KeyGenEntropy => {}
            Ui::KeyGenShow => {
                if (self.keygen_idx as usize) + 1 < MNEMONIC_WORDS {
                    self.keygen_idx += 1;
                } else {
                    self.setup_keygen_verify();
                    self.ui = Ui::KeyGenVerify;
                }
                res.redraw = true;
            }
            Ui::KeyGenVerify => {
                if self.keygen_verify_cursor < 2 {
                    self.keygen_verify_cursor += 1;
                    self.keygen_verify_wrong = false;
                    res.redraw = true;
                }
            }
            Ui::KeyGenSave => {
                if self.keygen_save_cursor + 1 < KEYGEN_SAVE_ITEMS {
                    self.keygen_save_cursor += 1;
                    res.redraw = true;
                }
            }
            Ui::Signed => {
                self.qr_index = 0;
                self.qr_total = self.active_qr_total();
                self.ui = Ui::Qr;
                res.redraw = true;
            }
            Ui::Qr => {
                if self.qr_index + 1 < self.qr_total {
                    self.qr_index += 1;
                    res.redraw = true;
                }
            }
            Ui::Keys => {
                if self.key_cursor < self.keys.len() {
                    self.key_cursor += 1;
                    res.redraw = true;
                }
            }
            Ui::KeyDetail => {
                if self.keys[self.key_cursor].derived.is_some() {
                    if self.key_menu_cursor + 1 < KEY_MENU_ITEMS {
                        self.key_menu_cursor += 1;
                        res.redraw = true;
                    }
                } else {
                    self.option_cursor = 0;
                    self.ui = Ui::KeyOptions;
                    res.redraw = true;
                }
            }
            Ui::KeyOptions => {
                self.option_cursor = (self.option_cursor + 1).min(KEY_OPTIONS.len() - 1);
                res.redraw = true;
            }
            Ui::EditMemo | Ui::UnlockKey => {
                if !self.morse_keyer.is_key_on() {
                    self.finish_text_char();
                    if self.ui == Ui::EditMemo {
                        let _ = self.pending_memo.push(' ');
                    } else {
                        let _ = self.passphrase.push(' ');
                    }
                    res.redraw = true;
                }
            }
            Ui::PathMenu | Ui::PathEdit | Ui::PathConfirm => {
                self.path_move(true, 0);
                res.redraw = true;
            }
            Ui::KeyFields => {
                self.key_info_kind = (self.key_info_kind + 1).min(self.key_fields().len() - 1);
                res.redraw = true;
            }
            Ui::KeyInfo => {
                self.key_info_kind = (self.key_info_kind + 1) % self.key_fields().len();
                res.redraw = true;
            }
            Ui::KeyConfirm => {
                self.confirm_count -= 1;
                if self.confirm_count == 0 {
                    let is_ephemeral = self.keys[self.key_cursor].ephemeral;
                    if !is_ephemeral {
                        let mut all_words = Keys::default();
                        for (i, k) in self.keys.iter().enumerate() {
                            if i != self.key_cursor && !k.ephemeral {
                                let idx = all_words.len();
                                all_words.memos[idx] = k.memo.clone();
                                all_words.paths[idx] = k.path;
                                let _ = all_words.push(k.words);
                            }
                        }
                        if store.save_record(self.network, &all_words).is_err() {
                            self.set_done(
                                "FLASH ERROR",
                                "Failed to save keys",
                                "Reboot & check keys",
                            );
                            res.redraw = true;
                            return res;
                        }
                    }
                    self.keys[self.key_cursor].clear_derived();
                    self.keys[self.key_cursor].zeroize_words();
                    self.keys.remove(self.key_cursor);
                    if self.key_cursor > self.keys.len() {
                        self.key_cursor = self.keys.len();
                    }
                    self.ui = Ui::Keys;
                }
                res.redraw = true;
            }
            Ui::AddingKey => {
                if !self.finalize_word() {
                    return res;
                }
                if self.idx as usize == MNEMONIC_WORDS - 1 {
                    let mut all_words = self.key_words();
                    let Some(indices) = all_words.push_blank() else {
                        self.set_done("KEY LIST FULL", "Max 8 keys stored", "Delete an old key");
                        res.redraw = true;
                        return res;
                    };
                    for (i, w) in self.words.iter().enumerate() {
                        match wordlist::word_to_index(w.as_str()) {
                            Some(idx) => indices[i] = idx,
                            None => {
                                self.bad_mnemonic_title.clear();
                                let _ = self.bad_mnemonic_title.push_str("BAD WORD");
                                self.ui = Ui::BadMnemonic;
                                res.redraw = true;
                                return res;
                            }
                        }
                    }
                    if !bip39::verify_checksum_12(indices) {
                        self.bad_mnemonic_title.clear();
                        let _ = self.bad_mnemonic_title.push_str("BAD CHECKSUM");
                        self.ui = Ui::BadMnemonic;
                        res.redraw = true;
                        return res;
                    }
                    if store.save_record(self.network, &all_words).is_err() {
                        self.set_done("FLASH ERROR", "Failed to save keys", "Reboot & check keys");
                        res.redraw = true;
                        return res;
                    }
                    let _ = self.keys.push(KeyEntry::from_words(all_words[all_words.len() - 1]));
                    self.reset_morse();
                    self.key_cursor = self.keys.len() - 1;
                    self.ui = Ui::Keys;
                } else {
                    self.idx += 1;
                    self.seq.clear();
                    self.seq_overflow = false;
                }
                res.redraw = true;
            }
            _ => {}
        }
        res
    }

    fn tick_morse_adding(&mut self, pressed: bool, now: u64) -> StepResult {
        let mut redraw = false;
        if let Some(action) = self.morse_deb.poll(now, pressed) {
            match action {
                Action::Down => self.morse_keyer.set_pressed(true, now),
                Action::Up => self.morse_keyer.set_pressed(false, now),
            }
        }
        for ev in self.morse_keyer.tick(now) {
            match ev {
                KeyEvent::Dit => {
                    if self.seq.push('.').is_err() {
                        self.seq_overflow = true;
                    }
                    redraw = true;
                }
                KeyEvent::Dah => {
                    if self.seq.push('-').is_err() {
                        self.seq_overflow = true;
                    }
                    redraw = true;
                }
                KeyEvent::CharSpace | KeyEvent::WordSpace => {
                    if !self.seq_overflow {
                        match self.seq.as_str() {
                            "----" => {
                                let _ = self.words[self.idx as usize].pop();
                            }
                            "........" => {
                                zeroize_string(&mut self.words[self.idx as usize]);
                            }
                            _ => {
                                if let Some(c) = morse::lookup(self.seq.as_str()) {
                                    if c.is_ascii_digit() {
                                        let n = (c as u8 - b'0') as usize;
                                        if n >= 1 {
                                            let mut cands: Vec<&str, 4> = Vec::new();
                                            wordlist::candidates(
                                                self.words[self.idx as usize].as_str(),
                                                &mut cands,
                                            );
                                            if let Some(w) = cands.get(n - 1).copied() {
                                                self.words[self.idx as usize].clear();
                                                let _ = self.words[self.idx as usize].push_str(w);
                                            }
                                        }
                                    } else {
                                        let _ = self.words[self.idx as usize].push(c);
                                    }
                                }
                            }
                        }
                    }
                    self.seq.clear();
                    self.seq_overflow = false;
                    redraw = true;
                }
            }
        }
        StepResult {
            redraw,
            ..Default::default()
        }
    }

    fn text_ready(&self) -> bool {
        self.seq.is_empty() && !self.morse_keyer.is_key_on()
    }

    // A short NEXT can arrive before Morse Gap elapses. Commit the preceding
    // character first. The keyer's later space events then see an empty sequence.
    fn finish_text_char(&mut self) {
        if !self.seq_overflow && !self.seq.is_empty() {
            if self.ui == Ui::PathEdit {
                self.editor.morse(self.seq.as_str());
            } else if self.ui == Ui::EditMemo {
                self.text_case.apply(&mut self.pending_memo, self.seq.as_str());
            } else {
                self.text_case.apply(&mut self.passphrase, self.seq.as_str());
            }
        }
        self.seq.clear();
        self.seq_overflow = false;
    }

    fn tick_morse_text(&mut self, pressed: bool, now: u64) -> StepResult {
        let mut redraw = false;
        if let Some(action) = self.morse_deb.poll(now, pressed) {
            match action {
                Action::Down => self.morse_keyer.set_pressed(true, now),
                Action::Up => self.morse_keyer.set_pressed(false, now),
            }
        }
        for ev in self.morse_keyer.tick(now) {
            match ev {
                KeyEvent::Dit => {
                    if self.seq.push('.').is_err() {
                        self.seq_overflow = true;
                    }
                    redraw = true;
                }
                KeyEvent::Dah => {
                    if self.seq.push('-').is_err() {
                        self.seq_overflow = true;
                    }
                    redraw = true;
                }
                KeyEvent::CharSpace | KeyEvent::WordSpace => {
                    self.finish_text_char();
                    redraw = true;
                }
            }
        }
        StepResult {
            redraw,
            ..Default::default()
        }
    }

    fn finalize_word(&mut self) -> bool {
        let idx = self.idx as usize;
        let cur = &self.words[idx];
        if cur.is_empty() {
            return false;
        }
        if wordlist::is_valid(cur.as_str()) {
            return true;
        }
        let mut cands: Vec<&str, 4> = Vec::new();
        wordlist::candidates(cur.as_str(), &mut cands);
        match cands.first().copied() {
            Some(w) => {
                self.words[idx].clear();
                let _ = self.words[idx].push_str(w);
                true
            }
            None => false,
        }
    }

    fn active_qr_total(&self) -> usize {
        if self.signed_use_patch || self.signed_is_partial {
            qr::chunk_count(self.signed_patch_raw.len())
        } else {
            qr::chunk_count(self.signed_raw.len())
        }
    }

    fn clear_signed_and_idle(&mut self) {
        self.rx.reset();
        self.rx_errors = None;
        self.review_outputs.clear();
        zeroize_bytes(&mut self.signed_raw);
        self.signed_raw = AVec::new();
        zeroize_bytes(&mut self.signed_patch_raw);
        self.signed_patch_raw = AVec::new();
        self.signed_is_partial = false;
        self.signed_use_patch = false;
        self.ui = Ui::Idle;
    }

    fn net_badge(&self) -> &'static str {
        if self.network == Network::Bitcoin {
            "MAIN"
        } else {
            "TEST4"
        }
    }

    /// Render the current UI state onto any 128x64 monochrome `DrawTarget`.
    pub fn render<D>(&self, display: &mut D)
    where
        D: DrawTarget<Color = BinaryColor>,
    {
        match self.ui {
            Ui::Idle => self.render_idle(display),
            Ui::Receiving => {
                if let Some((bad, missing)) = &self.rx_errors {
                    render_errors(display, bad, missing);
                } else {
                    render_receiving(display, &self.rx);
                }
            }
            Ui::Review => self.render_review_sha(display),
            Ui::Summary => self.render_summary(display),
            Ui::SighashWarn => self.render_sighash_warn(display),
            Ui::LockTimeWarn => self.render_locktime_warn(display),
            Ui::ReviewOut { idx } => self.render_review_out(display, idx),
            Ui::HighFeeWarn => self.render_high_fee_warn(display),
            Ui::Confirm => self.render_confirm(display),
            Ui::Done => self.render_done(display),
            Ui::Signed => self.render_signed(display),
            Ui::Qr => self.render_qr(display),
            Ui::Tools => self.render_tools(display),
            Ui::MorseGap => self.render_morse_gap(display),
            Ui::OledBrightness => self.render_oled_brightness(display),
            Ui::OledRefresh => self.render_oled_refresh(display),
            Ui::ScreenOffTimeout => self.render_screen_off_timeout(display),
            Ui::AutoLockTimeout => self.render_auto_lock_timeout(display),
            Ui::ConfirmSwitch => {
                ui::begin_frame(display, "SWITCH NETWORK?", self.net_badge());
                ui::text_body_center(display, "Discard RAM keys?", 18);
                ui::text_small_center(display, "Locks all other keys", 34);
                ui::draw_footer(display, "<CANCEL", "", "SWITCH>");
            }
            Ui::About => self.render_about(display),
            Ui::Arcade => self.arcade.render_menu(display),
            Ui::ArcadeGame => self.arcade.render_active(display),
            Ui::KeyGenEntropy => self.render_keygen_entropy(display),
            Ui::KeyGenShow => self.render_keygen_show(display),
            Ui::KeyGenVerify => self.render_keygen_verify(display),
            Ui::KeyGenSave => self.render_keygen_save(display),
            Ui::Keys => self.render_keys(display),
            Ui::KeyDetail => self.render_key_detail(display),
            Ui::KeyOptions => self.render_key_options(display),
            Ui::EditMemo => self.render_edit_memo(display),
            Ui::ClearMemo => {
                ui::begin_frame(display, "CLEAR MEMO?", self.net_badge());
                ui::text_body_center(display, "Remove label only", 25);
                ui::draw_footer_cta(display, "<CANCEL", "CLEAR", "");
            }
            Ui::WordHint => {
                let words = &self.keys[self.key_cursor].words;
                ui::begin_frame(display, "WORDS 1 + 2", "10 sec");
                for (i, &word) in words[..2].iter().enumerate() {
                    ui::text_body_center(display, wordlist::index_to_word(word).unwrap_or("?"), 17 + i as i32 * 16);
                }
                ui::draw_footer_cta(display, "<BACK", "HIDE", "");
            }
            Ui::KeyFields => self.render_key_fields(display),
            Ui::KeyInfo => self.render_key_info(display),
            Ui::PathMenu | Ui::PathEdit | Ui::PathConfirm => self.render_paths(display),
            Ui::UnlockKey => self.render_unlock(display),
            Ui::ComputingUnlock => {
                ui::begin_frame(display, "UNLOCKING", "PBKDF2");
                let n = self.unlock.as_ref().map_or(0, |work| work.rounds);
                let mut progress = String::<24>::new();
                let _ = write!(&mut progress, "{}/{}  {}%", n, bip39::ROUNDS, n * 100 / bip39::ROUNDS);
                ui::cat::running(display, n, bip39::ROUNDS);
                ui::draw_progress_bar(display, 6, 37, 116, 8, n, bip39::ROUNDS);
                ui::text_body_center(display, progress.as_str(), 49);
            }
            Ui::KeyConfirm => self.render_confirm_delete(display),
            Ui::AddingKey => self.render_adding(display),
            Ui::BadMnemonic => {
                ui::begin_frame(display, self.bad_mnemonic_title.as_str(), "BIP39");
                ui::text_body_center(display, "Check 12 words", 20);
                ui::text_small_center(display, "Words kept for editing", 36);
                ui::draw_footer(display, "<EDIT", "", "");
            }
            Ui::Restarting => {
                ui::begin_frame(display, "LOCKING", "WIPE");
                ui::text_hero_center(display, "Restarting...", 25);
            }
        }
    }

    fn render_idle<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "BTCSIGNER", self.net_badge());
        let key_count = self.keys.len();
        let unlocked = self.unlocked_count();

        let mut hero = String::<24>::new();
        let mut sub = String::<28>::new();
        if key_count == 0 {
            let _ = hero.push_str("NO KEY");
            let _ = sub.push_str("KEYS to add");
        } else if unlocked == 0 {
            let _ = write!(&mut hero, "{} LOCKED", key_count);
            let _ = sub.push_str("Unlock to sign");
        } else {
            let _ = write!(&mut hero, "{} READY", unlocked);
            let _ = write!(&mut sub, "{}/{}  IR ready", unlocked, key_count);
        }

        ui::text_hero_at(display, hero.as_str(), 45, 18);
        ui::text_small(display, sub.as_str(), 45 - (sub.len() * 5 / 2) as i32, 37);
        ui::cat::idle(display);

        let center = if unlocked > 0 { "LOCK*" } else { "" };
        ui::draw_footer(display, "TOOLS*", center, "KEYS>");
    }

    fn render_review_sha<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "TX CHECKSUM", self.net_badge());
        ui::text_small_center(display, "SHA-256 (first 16 hex)", 17);

        let sha = self.review_sha.as_str();
        let mut grouped = String::<24>::new();
        if sha.len() >= 16 {
            let _ = write!(&mut grouped, "{} {}", &sha[..8], &sha[8..16]);
        } else {
            let _ = grouped.push_str(sha);
        }
        ui::text_body_center(display, grouped.as_str(), 31);
        ui::draw_footer(display, "<CANCEL", "", "NEXT>");
    }

    fn render_summary<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let mut badge = String::<16>::new();
        let _ = write!(&mut badge, "{}in {}out", self.review_in_count, self.review_out_count);
        ui::begin_frame(display, "TX SUMMARY", badge.as_str());

        let mut l0 = String::<24>::new();
        if self.review_part > 0 {
            let _ = write!(&mut l0, "Sign: {}  Part: {}", self.review_sign, self.review_part);
        } else if self.review_script > 0 {
            let noun = if self.review_script == 1 {
                "script"
            } else {
                "scripts"
            };
            let _ = write!(&mut l0, "Sign: {} ({} {})", self.review_sign, self.review_script, noun);
        } else {
            let _ = write!(&mut l0, "Sign: {}   Keep: {}", self.review_sign, self.review_keep);
        }
        ui::text_body(display, l0.as_str(), 2, 15);

        if self.review_part > 0 || self.review_script > 0 {
            let mut l1 = String::<24>::new();
            let _ = write!(&mut l1, "Keep: {}  NoKey: {}", self.review_keep, self.review_unrec);
            ui::text_body(display, l1.as_str(), 2, 27);
        }

        if self.unlocked_count() == 0 {
            ui::draw_warning_pill(display, "! NO UNLOCKED KEY !", 40);
            ui::draw_footer_cta(display, "<BACK", "KEYS", "");
            return;
        }
        if !self.summary_can_sign() {
            let msg = if self.review_unrec > 0 {
                "! NO MATCHING KEY !"
            } else {
                "! NOTHING TO SIGN !"
            };
            ui::draw_warning_pill(display, msg, 40);
            ui::draw_footer_cta(display, "<BACK", "KEYS", "");
            return;
        }

        if self.review_is_partial {
            ui::draw_warning_pill(display, "PARTIAL SIGN (BTCP1)", 40);
        } else if self.review_unrec > 0 {
            let mut warn = String::<24>::new();
            let _ = write!(&mut warn, "! NO-KEY: {} !", self.review_unrec);
            ui::draw_warning_pill(display, warn.as_str(), 40);
        } else if self.review_lock_time != 0 {
            let mut lt = String::<24>::new();
            let _ = write!(&mut lt, "LockTime: {}", self.review_lock_time);
            ui::text_small(display, lt.as_str(), 2, 41);
        } else if self.review_part > 0 || self.review_script > 0 {
            ui::text_small(display, "All keys matched", 2, 41);
        } else {
            ui::text_small(display, "No-key: 0 (all matched)", 2, 41);
        }

        let right = if self.review_non_all_sh > 0 {
            "!SH>"
        } else if self.review_lock_time != 0 {
            "!LT>"
        } else if !self.review_outputs.is_empty() {
            "OUTS>"
        } else {
            "FEE>"
        };
        ui::draw_footer(display, "<BACK", "", right);
    }

    fn render_sighash_warn<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "! NON-ALL SIGHASH !", "");
        ui::text_body(display, self.review_sh_l1.as_str(), 2, 16);
        if !self.review_sh_l2.is_empty() {
            ui::text_body(display, self.review_sh_l2.as_str(), 2, 28);
        }
        ui::text_small(display, "Verify sighash carefully", 2, 42);
        let right = if self.review_lock_time != 0 {
            "!LT>"
        } else if self.review_outputs.is_empty() {
            "FEE>"
        } else {
            "OUTS>"
        };
        ui::draw_footer(display, "<BACK", "", right);
    }

    fn render_locktime_warn<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "! LOCKTIME SET !", self.net_badge());
        let lt = self.review_lock_time;
        if lt < 500_000_000 {
            let mut l0 = String::<24>::new();
            let _ = write!(&mut l0, "Block #{}", lt);
            ui::text_body_center(display, l0.as_str(), 16);
            ui::draw_warning_pill(display, "TIMELOCKED HEIGHT", 29);
        } else {
            let date = format_unix_utc_date(lt);
            ui::text_body_center(display, date.as_str(), 15);
            let mut l1 = String::<24>::new();
            let _ = write!(&mut l1, "Unix: {}", lt);
            ui::text_small_center(display, l1.as_str(), 29);
        }
        ui::text_small_center(display, "Cannot confirm earlier", 42);
        let right = if self.review_outputs.is_empty() {
            "FEE>"
        } else {
            "OUTS>"
        };
        ui::draw_footer(display, "<BACK", "", right);
    }

    /// Per-output verification screen:
    /// - Top inverted header: `OUT i/N` + semantic tag (`SELF`, `EXT`, `P2A`, `OP_RET`, `!BURN!`, `!UNK!`)
    /// - Amount row + full wrapped address / 3-line OP_RETURN preview / unknown script hex
    /// - 3-zone footer (`<BACK` | (OK disabled) | `NEXT>` / `FEE>`)
    fn render_review_out<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D, idx: usize) {
        let Some(o) = self.review_outputs.get(idx) else {
            return;
        };
        let total = self.review_outputs.len();
        let is_last = idx + 1 >= total;
        let right_nav = if is_last {
            if self.review_high_fee { "!FEE>" } else { "FEE>" }
        } else {
            "NEXT>"
        };

        let mut title = String::<16>::new();
        let _ = write!(&mut title, "OUT {}/{}", idx + 1, total);

        let amt_str = fmt_btc(o.amount);
        let mut amt_line = String::<24>::new();
        let _ = write!(&mut amt_line, "{} BTC", amt_str);

        // Case 1: Pay-to-Anchor (bc1pfeessrawgf / tb1pfees9rn5nz) — anyone-can-spend!
        if o.kind == ScriptKind::P2a {
            let high_amt = o.amount > P2A_WARN_SATS;
            let badge = if high_amt { "!ANYONE!" } else { "P2A ANCHOR" };
            ui::begin_frame(display, title.as_str(), badge);
            draw_output_amount(display, amt_line.as_str(), 14);
            if let Some(addr) = o.address.as_deref() {
                ui::text_body(display, addr, 2, 26);
            }
            if high_amt {
                ui::draw_warning_pill(display, "!ANYONE CAN SPEND!", 40);
            } else {
                ui::text_small(display, "Anchor (anyone-can-spend)", 2, 41);
            }
            ui::draw_footer(display, "<BACK", "", right_nav);
            return;
        }

        // Case 2: Standard address (P2WPKH, P2TR, P2PKH, P2SH, P2WSH)
        if let Some(addr) = o.address.as_deref() {
            let mut badge = String::<16>::new();
            let owner = if o.is_self { "SELF" } else { "EXT" };
            if self.network == Network::Bitcoin {
                let _ = write!(&mut badge, "{} {}", o.kind.name(), owner);
            } else {
                let _ = write!(&mut badge, "{} {} T4", o.kind.name(), owner);
            }
            ui::begin_frame(display, title.as_str(), badge.as_str());

            draw_output_amount(display, amt_line.as_str(), 13);
            if addr.len() <= 42 {
                ui::text_body(display, &addr[..21.min(addr.len())], 1, 26);
                if addr.len() > 21 {
                    ui::text_body(display, &addr[21..], 1, 38);
                }
            } else if addr.len() > 63 {
                // A 40-byte witness program has a 74-character bc1/tb1 address.
                // Use 25 columns so the checksum is always visible.
                ui::text_small(display, &addr[..25], 1, 24);
                ui::text_small(display, &addr[25..50], 1, 33);
                ui::text_small(display, &addr[50..], 1, 42);
            } else {
                // Full 62-char P2TR / P2WSH across 3 crisp 9px-step lines (y=24, 33, 42).
                ui::text_body(display, &addr[..21], 1, 24);
                ui::text_body(display, &addr[21..42], 1, 33);
                ui::text_body(display, &addr[42..], 1, 42);
            }
            ui::draw_footer(display, "<BACK", "", right_nav);
            return;
        }

        // Case 3: OP_RETURN (show up to 60 chars of UTF-8 or 60 hex chars + `...`,
        // and scream `!BURN!` if carrying non-zero BTC!)
        if o.kind == ScriptKind::OpReturn {
            let data_bytes = o
                .op_return_hex
                .as_deref()
                .map(|h| h.len() / 2)
                .unwrap_or(0);
            let mut badge = String::<16>::new();
            if o.amount > 0 {
                let _ = badge.push_str("!BURN BTC!");
            } else {
                if o.op_return_hex.is_some() {
                    let _ = write!(&mut badge, "OP_RET {}B", data_bytes);
                } else {
                    let _ = badge.push_str("OP_RET RAW");
                }
            }
            ui::begin_frame(display, title.as_str(), badge.as_str());

            if o.amount > 0 {
                let mut burn = String::<24>::new();
                let _ = write!(&mut burn, "!BURN {}!", amt_str);
                ui::draw_warning_pill(display, burn.as_str(), 13);
            } else {
                ui::text_small(display, "0 BTC (data output)", 2, 14);
            }

            if let Some(txt) = o.op_return_utf8.as_deref() {
                // Render up to 3 lines x 21 chars (with quotes and `..` on truncation).
                let mut flat = String::<72>::new();
                let _ = flat.push('"');
                let mut truncated = false;
                for ch in txt.chars() {
                    let c = if ch.is_ascii_graphic() || ch == ' ' {
                        ch
                    } else {
                        '.'
                    };
                    if flat.len() >= 60 {
                        truncated = true;
                        break;
                    }
                    let _ = flat.push(c);
                }
                if truncated {
                    let _ = flat.push_str("..");
                } else {
                    let _ = flat.push('"');
                }
                draw_wrapped_3lines(display, flat.as_str(), 24);
            } else if let Some(hex) = o.op_return_hex.as_deref() {
                let mut flat = String::<66>::new();
                if hex.len() > 60 {
                    let _ = flat.push_str(&hex[..59]);
                    let _ = flat.push_str("..");
                } else {
                    let _ = flat.push_str(hex);
                }
                draw_wrapped_3lines(display, flat.as_str(), 24);
            } else {
                let mut raw = String::<48>::new();
                let _ = raw.push_str(o.raw_hex_prefix.as_str());
                if o.byte_len > 21 {
                    let _ = raw.push_str("..");
                }
                draw_wrapped_3lines(display, raw.as_str(), 24);
            }

            ui::draw_footer(display, "<BACK", "", right_nav);
            return;
        }

        // Case 4: Unknown / non-standard scriptPubKey
        ui::begin_frame(display, title.as_str(), "!UNKNOWN!");
        draw_output_amount(display, amt_line.as_str(), 13);
        let mut meta = String::<24>::new();
        let _ = write!(&mut meta, "Raw script ({} B):", o.byte_len);
        ui::text_small(display, meta.as_str(), 2, 25);

        let hex = o.raw_hex_prefix.as_str();
        let truncated = o.byte_len > 21;
        let l1 = &hex[..21.min(hex.len())];
        ui::text_body(display, l1, 1, 34);
        if hex.len() > 21 {
            let mut l2 = String::<24>::new();
            if truncated {
                let take = (hex.len() - 21).min(19);
                let _ = l2.push_str(&hex[21..21 + take]);
                let _ = l2.push_str("..");
            } else {
                let _ = l2.push_str(&hex[21..]);
            }
            ui::text_body(display, l2.as_str(), 1, 44);
        }
        ui::draw_footer(display, "<BACK", "", right_nav);
    }

    fn render_high_fee_warn<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "! HIGH FEE !", self.net_badge());

        let fee = self.review_fee_sats.unwrap_or(0);
        let mut amt = String::<24>::new();
        let _ = write!(&mut amt, "{} BTC", fmt_btc(fee));
        ui::text_body_center(display, amt.as_str(), 15);

        let mut pill = String::<24>::new();
        if self.review_in_sats > 0
            && (fee as u128) * 100 > (self.review_in_sats as u128) * (HIGH_FEE_PCT_NUM as u128)
        {
            let tenths = ((fee as u128) * 1000 / (self.review_in_sats as u128)) as u64;
            let _ = write!(&mut pill, "! {}.{}% OF INPUT !", tenths / 10, tenths % 10);
        } else {
            let _ = write!(&mut pill, "! {} SAT FEE !", fee);
        }
        ui::draw_warning_pill(display, pill.as_str(), 28);
        ui::text_small_center(display, "Check fee before signing", 42);
        ui::draw_footer(display, "<BACK", "", "CONFIRM>");
    }

    fn render_confirm<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        if self.review_high_fee {
            let title = if self.review_is_partial {
                "PARTIAL"
            } else if self.network == Network::Bitcoin {
                "CONFIRM"
            } else {
                "CONFIRM T4"
            };
            ui::begin_frame(display, title, "!HIGH FEE!");
        } else if self.review_is_partial {
            ui::begin_frame(display, "PARTIAL SIGN", self.net_badge());
        } else {
            ui::begin_frame(display, "CONFIRM SIGN", self.net_badge());
        }

        let in_s = fmt_btc(self.review_in_sats);
        let out_s = fmt_btc(self.review_out_sats);
        let mut in_val = String::<24>::new();
        let _ = write!(&mut in_val, "{} BTC", in_s);
        let mut out_val = String::<24>::new();
        let _ = write!(&mut out_val, "{} BTC", out_s);

        ui::text_small(display, "IN", 2, 16);
        if self.review_fee_sats.is_some() {
            draw_confirm_amount(display, in_val.as_str(), 14);
        } else {
            ui::text_body_right(display, "? UNKNOWN", 126, 14);
        }

        ui::text_small(display, "OUT", 2, 29);
        draw_confirm_amount(display, out_val.as_str(), 27);

        ui::text_small(display, "FEE", 2, 42);
        match self.review_fee_sats {
            Some(f) => {
                let mut fee_val = String::<24>::new();
                let _ = write!(&mut fee_val, "{} BTC", fmt_btc(f));
                draw_confirm_amount(display, fee_val.as_str(), 40);
            }
            None => {
                ui::text_body_right(display, "? UNKNOWN", 126, 40);
            }
        }

        ui::draw_footer_cta(display, "<BACK", "SIGN", "");
    }

    fn render_done<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, self.done_title.as_str(), self.net_badge());
        if !self.done_lines[0].is_empty() {
            ui::text_body_center(display, self.done_lines[0].as_str(), 20);
        }
        if !self.done_lines[1].is_empty() {
            ui::text_small_center(display, self.done_lines[1].as_str(), 36);
        }
        ui::draw_footer_cta(display, "", "OK", "");
    }

    fn render_signed<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let mut line = String::<28>::new();
        if self.signed_is_partial {
            ui::begin_frame(display, "PARTIAL SIGN", self.net_badge());
            let _ = write!(&mut line, "Sigs: {}", self.signed_slots);
            ui::text_body(display, line.as_str(), 4, 15);
            line.clear();
            let _ = write!(&mut line, "Rem: {}", self.signed_rem_slots);
            ui::text_body(display, line.as_str(), 4, 27);
            line.clear();
            let _ = write!(&mut line, "BTCP1  QR: {}", self.active_qr_total());
            ui::text_small(display, line.as_str(), 4, 41);
            ui::draw_footer_cta(display, "<HOME", "QR", "");
        } else {
            ui::begin_frame(display, "TX SIGNED", self.net_badge());
            let id = self.txid.as_str();
            if id.len() >= 16 {
                let _ = write!(&mut line, "{} {}", &id[..8], &id[8..16]);
            } else {
                let _ = line.push_str(id);
            }
            ui::text_small(display, line.as_str(), 2, 15);
            let mode = if self.signed_use_patch { "PATCH (BTCP1)" } else { "FULL (BTC1)" };
            ui::text_body(display, mode, 3, 26);
            line.clear();
            let _ = write!(&mut line, "QR:{}  OK=switch", self.active_qr_total());
            ui::text_small(display, line.as_str(), 3, 41);
            ui::draw_footer(display, "<HOME", "MODE", "QR>");
        }
        ui::cat::signed(display);
    }

    fn render_qr<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let use_patch = self.signed_use_patch || self.signed_is_partial;
        let (magic, data, sha, title) = if use_patch {
            (
                qr::QR_PATCH_MAGIC,
                self.signed_patch_raw.as_slice(),
                self.signed_patch_sha.as_str(),
                "PATCH",
            )
        } else {
            (
                qr::QR_MAGIC,
                self.signed_raw.as_slice(),
                self.signed_sha.as_str(),
                "SIGNED",
            )
        };
        let mut payload = String::<256>::new();
        qr::build_payload_with_magic(magic, data, self.qr_index, self.qr_total, sha, &mut payload);
        let mut page = String::<16>::new();
        let _ = write!(&mut page, "{}/{}", self.qr_index + 1, self.qr_total);
        let nav = if self.qr_index + 1 < self.qr_total {
            "NEXT>"
        } else {
            "LAST"
        };
        if let Err(e) = qr::render_lines(
            display,
            payload.as_str(),
            &[title, page.as_str(), "", "OK=done", nav],
        ) {
            ui::begin_frame(display, "QR ERROR", "");
            ui::text_body_center(display, e.as_str(), 26);
            ui::draw_footer(display, "", "OK", "");
        }
    }

    fn render_tools<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "TOOLS", self.net_badge());

        let mut gap = String::<8>::new();
        let _ = write!(&mut gap, "{}ms", self.morse_gap_ms());
        let mut sleep_s = String::<8>::new();
        let _ = write!(&mut sleep_s, "{}m", self.screen_off_mins());
        let mut lock_s = String::<8>::new();
        let _ = write!(&mut lock_s, "{}m", self.auto_lock_mins());
        let start = self.tools_cursor.saturating_sub(2);
        for slot in 0..3 {
            let idx = start + slot;
            if idx >= TOOLS_MENU_ITEMS {
                break;
            }
            let y = 14 + (slot as i32) * 13;
            let selected = idx == self.tools_cursor;
            let (left, right) = match idx {
                0 => (
                    "Network",
                    if self.network == Network::Bitcoin {
                        "MAIN>T4"
                    } else {
                        "T4>MAIN"
                    },
                ),
                1 => ("Key Generator", "offline"),
                2 => ("Morse Gap", gap.as_str()),
                3 => ("Brightness", self.oled_brightness_label()),
                4 => ("OLED Refresh", self.oled_refresh_label()),
                5 => ("Screen Off", sleep_s.as_str()),
                6 => ("Auto Lock", lock_s.as_str()),
                7 => ("About", "info"),
                8 => ("Lock & Wipe", "reboot"),
                _ => ("Arcade", "10 toys"),
            };
            ui::draw_menu_row(display, y, left, right, selected);
        }

        let left_nav = if self.tools_cursor == 0 {
            "<HOME"
        } else {
            "<UP"
        };
        let right_nav = if self.tools_cursor + 1 < TOOLS_MENU_ITEMS {
            "DOWN>"
        } else {
            ""
        };
        ui::draw_footer(display, left_nav, "OPEN", right_nav);
    }

    fn render_morse_gap<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "MORSE GAP", "FLASH");
        ui::text_small_center(display, "Char / word pause", 14);
        let mut gap = String::<8>::new();
        let units = self.pending_gap;
        let _ = write!(&mut gap, "{} ms", u64::from(units) * MORSE_UNIT_MS);
        ui::text_hero_center(display, &gap, 25);
        ui::draw_progress_bar_with_tick(
            display, 8, 42, 112, 7,
            u32::from(units - Settings::MIN_GAP),
            u32::from(Settings::MAX_GAP - Settings::MIN_GAP),
            u32::from(Settings::default().morse_gap_units - Settings::MIN_GAP),
        );
        let left = if units > Settings::MIN_GAP { "<FASTER" } else { "" };
        let right = if units < Settings::MAX_GAP { "SLOWER>" } else { "" };
        let action = if units == self.settings.morse_gap_units { "DONE" } else { "SAVE" };
        ui::draw_footer_cta(display, left, action, right);
    }

    fn render_oled_brightness<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "BRIGHTNESS", "FLASH");
        ui::text_small_center(display, "OLED panel level", 14);
        let level = self.pending_brightness;
        ui::text_hero_center(display, Settings::brightness_hero_label(level), 25);
        ui::draw_progress_bar_with_tick(
            display,
            8,
            42,
            112,
            7,
            u32::from(level),
            u32::from(Settings::MAX_BRIGHTNESS),
            u32::from(Settings::DEFAULT_BRIGHTNESS),
        );
        let left = if level > 0 { "<DIMMER" } else { "" };
        let right = if level < Settings::MAX_BRIGHTNESS {
            "BRIGHTER>"
        } else {
            ""
        };
        let action = if level == self.settings.oled_brightness {
            "DONE"
        } else {
            "SAVE"
        };
        ui::draw_footer_cta(display, left, action, right);
    }

    fn render_oled_refresh<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "OLED REFRESH", "FLASH");
        ui::text_small_center(display, "Panel scan clock", 14);
        let level = self.pending_refresh;
        ui::text_hero_center(display, Settings::refresh_hero_label(level), 25);
        ui::draw_progress_bar_with_tick(
            display,
            8,
            42,
            112,
            7,
            u32::from(level),
            u32::from(Settings::MAX_REFRESH),
            u32::from(Settings::DEFAULT_REFRESH),
        );
        let left = if level > 0 { "<SLOWER" } else { "" };
        let right = if level < Settings::MAX_REFRESH {
            "FASTER>"
        } else {
            ""
        };
        let action = if level == self.settings.oled_refresh {
            "DONE"
        } else {
            "SAVE"
        };
        ui::draw_footer_cta(display, left, action, right);
    }

    fn render_screen_off_timeout<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "SCREEN OFF", "FLASH");
        ui::text_small_center(display, "Idle OLED sleep", 14);
        let mins = self.pending_screen_off;
        let mut val = String::<12>::new();
        let _ = write!(&mut val, "{} min", mins);
        ui::text_hero_center(display, val.as_str(), 25);
        let presets = &Settings::SCREEN_OFF_PRESETS;
        let cur = Settings::preset_index(presets, mins);
        let def = Settings::preset_index(presets, Settings::DEFAULT_SCREEN_OFF_MINS);
        ui::draw_progress_bar_with_tick(
            display,
            8,
            42,
            112,
            7,
            cur as u32,
            (presets.len() - 1) as u32,
            def as u32,
        );
        let left = if mins > presets[0] { "<SHORTER" } else { "" };
        let right = if mins < presets[presets.len() - 1] {
            "LONGER>"
        } else {
            ""
        };
        let action = if mins == self.settings.screen_off_mins {
            "DONE"
        } else {
            "SAVE"
        };
        ui::draw_footer_cta(display, left, action, right);
    }

    fn render_auto_lock_timeout<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "AUTO LOCK", "FLASH");
        ui::text_small_center(display, "Idle wipe & lock", 14);
        let mins = self.pending_auto_lock;
        let mut val = String::<12>::new();
        let _ = write!(&mut val, "{} min", mins);
        ui::text_hero_center(display, val.as_str(), 25);
        let presets = &Settings::AUTO_LOCK_PRESETS;
        let cur = Settings::preset_index(presets, mins);
        let def = Settings::preset_index(presets, Settings::DEFAULT_AUTO_LOCK_MINS);
        ui::draw_progress_bar_with_tick(
            display,
            8,
            42,
            112,
            7,
            cur as u32,
            (presets.len() - 1) as u32,
            def as u32,
        );
        let left = if mins > presets[0] { "<SHORTER" } else { "" };
        let right = if mins < presets[presets.len() - 1] {
            "LONGER>"
        } else {
            ""
        };
        let action = if mins == self.settings.auto_lock_mins {
            "DONE"
        } else {
            "SAVE"
        };
        ui::draw_footer_cta(display, left, action, right);
    }

    fn render_about<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "BTCSIGNER", "ABOUT");
        ui::text_small_center(display, "RP2040 Offline Signer", 16);
        let mut timers = String::<28>::new();
        let _ = write!(
            &mut timers,
            "Sleep: {}m | Lock: {}m",
            self.screen_off_mins(),
            self.auto_lock_mins()
        );
        ui::text_small_center(display, timers.as_str(), 28);
        ui::text_small_center(display, concat!("Git: ", env!("BTCSIGNER_GIT_HASH")), 40);
        ui::draw_footer(display, "<BACK", "", "");
    }

    fn render_keygen_entropy<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let mut badge = String::<12>::new();
        let _ = write!(&mut badge, "{}/{}", self.keygen_events, KEYGEN_TARGET_EVENTS);
        ui::begin_frame(display, "KEY GENERATOR", badge.as_str());

        // Render a separate digest, never the generator's internal state.
        let mut preview = Sha256::new();
        preview.update(b"btcsigner-display");
        preview.update(self.entropy_pool);
        let preview: [u8; 32] = preview.finalize().into();
        ui::draw_entropy_matrix(display, 2, 12, &preview);

        // Right top: 3 hardware/input live telemetry pills (ROSC / ADC / MORSE)
        ui::draw_status_pill(display, 39, 12, 26, 9, "ROSC", self.hw_rosc_ok);
        ui::draw_status_pill(display, 68, 12, 22, 9, "ADC", self.hw_adc_ok);
        ui::draw_status_pill(display, 93, 12, 32, 9, "MORSE", self.keygen_morse_down);

        // Right middle: live Morse timing jitter oscilloscope
        ui::draw_entropy_wave(
            display,
            39,
            22,
            86,
            15,
            self.keygen_wave.as_slice(),
            "Tap Morse key!",
        );

        // Right bottom: live rolling 24-bit pool hash preview + microsecond delta / min hint
        let mut meta = String::<20>::new();
        let _ = write!(
            &mut meta,
            "#{:02X}{:02X}{:02X} ",
            preview[0], preview[1], preview[2]
        );
        if self.keygen_events == 0 {
            let _ = write!(&mut meta, "Min {}", KEYGEN_MIN_EVENTS);
        } else if self.keygen_last_dt_us == 0 {
            let _ = meta.push_str("LIVE");
        } else if self.keygen_last_dt_us < 10_000 {
            let _ = write!(&mut meta, "{}us", self.keygen_last_dt_us);
        } else if self.keygen_last_dt_us < 1_000_000 {
            let tenths_ms = self.keygen_last_dt_us / 100;
            let _ = write!(&mut meta, "{}.{}ms", tenths_ms / 10, tenths_ms % 10);
        } else if self.keygen_last_dt_us < 10_000_000 {
            let hundredths_s = self.keygen_last_dt_us / 10_000;
            let _ = write!(&mut meta, "{}.{:02}s", hundredths_s / 100, hundredths_s % 100);
        } else {
            let _ = meta.push_str(">9.9s");
        }
        ui::text_small(display, meta.as_str(), 39, 38);

        // Bottom: full-width progress bar with 32/128 minimum-unlock milestone tick
        ui::draw_progress_bar_with_tick(
            display,
            2,
            47,
            124,
            6,
            self.keygen_events as u32,
            KEYGEN_TARGET_EVENTS as u32,
            KEYGEN_MIN_EVENTS as u32,
        );

        if !self.hw_rosc_ok || !self.hw_adc_ok {
            let status = match self.hw_entropy_health() {
                (false, false) => "CHECK ROSC+ADC",
                (false, _) => "CHECK ROSC",
                _ => "CHECK ADC",
            };
            ui::draw_footer(display, "<BACK", "", status);
        } else if self.keygen_ready() {
            ui::draw_footer_cta(display, "<BACK", "GEN", "");
        } else {
            ui::draw_footer(display, "<BACK", "", "");
        }
    }

    fn render_keygen_show<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let mut badge = String::<12>::new();
        let _ = write!(&mut badge, "{}/{}", self.keygen_idx + 1, MNEMONIC_WORDS);
        ui::begin_frame(display, "NEW SEED", badge.as_str());

        let word = wordlist::index_to_word(self.keygen_words[self.keygen_idx as usize])
            .unwrap_or("?");
        ui::text_hero_center(display, word, 19);
        ui::text_small_center(display, "Write down on paper", 40);

        let left = if self.keygen_idx == 0 {
            "<CANCEL"
        } else {
            "<PREV"
        };
        let right = if (self.keygen_idx as usize) + 1 == MNEMONIC_WORDS {
            "VERIFY>"
        } else {
            "NEXT>"
        };
        ui::draw_footer(display, left, "", right);
    }

    fn render_keygen_verify<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let step = (self.keygen_verify_step as usize).min(1);
        let word_num = self.keygen_verify_positions[step] + 1;
        let mut title = String::<20>::new();
        let _ = write!(&mut title, "CHECK WORD #{}", word_num);
        let mut badge = String::<12>::new();
        if self.keygen_verify_wrong {
            let _ = badge.push_str("!WRONG!");
        } else {
            let _ = write!(&mut badge, "{}/2", step + 1);
        }
        ui::begin_frame(display, title.as_str(), badge.as_str());

        for idx in 0..3u8 {
            let y = 14 + (idx as i32) * 13;
            let selected = idx == self.keygen_verify_cursor;
            let w = wordlist::index_to_word(self.keygen_verify_options[step][idx as usize])
                .unwrap_or("?");
            ui::draw_menu_row(display, y, w, "", selected);
        }

        let left_nav = if self.keygen_verify_cursor == 0 {
            "<WORDS"
        } else {
            "<UP"
        };
        let right_nav = if self.keygen_verify_cursor < 2 {
            "DOWN>"
        } else {
            ""
        };
        ui::draw_footer(display, left_nav, "PICK", right_nav);
    }

    fn render_keygen_save<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "SAVE NEW KEY?", self.net_badge());
        for idx in 0..KEYGEN_SAVE_ITEMS {
            let y = 14 + (idx as i32) * 13;
            let selected = idx == self.keygen_save_cursor;
            let (left, right) = match idx {
                0 => ("Save to Flash", "persist"),
                1 => ("RAM only", "no flash"),
                _ => ("Discard", "paper"),
            };
            ui::draw_menu_row(display, y, left, right, selected);
        }
        let left_nav = if self.keygen_save_cursor == 0 {
            "<WORDS"
        } else {
            "<UP"
        };
        let right_nav = if self.keygen_save_cursor + 1 < KEYGEN_SAVE_ITEMS {
            "DOWN>"
        } else {
            ""
        };
        ui::draw_footer(display, left_nav, "SELECT", right_nav);
    }

    fn render_keys<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let mut badge = String::<12>::new();
        let _ = write!(&mut badge, "{} {}/{}", self.net_badge(), self.keys.len(), MAX_KEYS);
        ui::begin_frame(display, "KEY MANAGER", badge.as_str());

        let num = self.keys.len();
        let start = self.key_cursor.saturating_sub(2);
        for slot in 0..3 {
            let entry = start + slot;
            if entry > num {
                break;
            }
            let y = 14 + (slot as i32) * 13;
            let selected = entry == self.key_cursor;
            if entry < num {
                let mut left = String::<24>::new();
                let memo = self.keys[entry].memo.as_str();
                if memo.is_empty() {
                    let _ = write!(&mut left, "Key #{}", entry + 1);
                } else {
                    // Both Morse input and Flash decoding restrict memos to ASCII.
                    let offset = if selected { self.memo_offset.min(memo.len()) } else { 0 };
                    let end = (offset + MEMO_WINDOW).min(memo.len());
                    let _ = write!(&mut left, "{}: {}", entry + 1, &memo[offset..end]);
                }
                let right = match (self.keys[entry].ephemeral, self.keys[entry].derived.is_some()) {
                    (true, true) => "RAM",
                    (true, false) => "RAM-L",
                    (false, true) => "RDY",
                    (false, false) => "LCK",
                };
                ui::draw_menu_row(display, y, left.as_str(), right, selected);
            } else {
                ui::draw_menu_row(display, y, "+ Add new key", "", selected);
            }
        }

        let left_nav = if self.key_cursor == 0 { "<HOME" } else { "<UP" };
        let right_nav = if self.key_cursor < num { "DOWN>" } else { "" };
        ui::draw_footer(display, left_nav, "OPEN", right_nav);
    }

    fn render_key_detail<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let entry = &self.keys[self.key_cursor];
        let mut title = String::<20>::new();
        if entry.ephemeral {
            let _ = write!(&mut title, "RAM KEY {}/{}", self.key_cursor + 1, self.keys.len());
        } else {
            let _ = write!(&mut title, "KEY {}/{}", self.key_cursor + 1, self.keys.len());
        }

        let _ = title.push_str(paths::badge(entry.path));
        match &entry.derived {
            Some(d) => {
                ui::begin_frame(display, title.as_str(), self.net_badge());
                let start = self.key_menu_cursor.saturating_sub(2);
                for slot in 0..3 {
                    let idx = start + slot;
                    if idx >= KEY_MENU_ITEMS {
                        break;
                    }
                    let y = 14 + (slot as i32) * 13;
                    let selected = idx == self.key_menu_cursor;
                    let (left, right) = key_menu_parts(idx, d, entry.path);
                    ui::draw_menu_row(display, y, left, right, selected);
                }
                let left_nav = if self.key_menu_cursor == 0 {
                    "<BACK"
                } else {
                    "<UP"
                };
                let right_nav = if self.key_menu_cursor + 1 < KEY_MENU_ITEMS {
                    "DOWN>"
                } else {
                    ""
                };
                ui::draw_footer(display, left_nav, "OPEN", right_nav);
            }
            None => {
                ui::begin_frame(display, title.as_str(), "LOCKED");
                let memo = entry.memo.as_str();
                if memo.is_empty() {
                    ui::text_body_center(display, "No memo", 20);
                } else if memo.len() > 20 {
                    ui::text_body_center(display, &memo[..12], 13);
                    ui::text_body_center(display, &memo[12..], 24);
                } else {
                    ui::text_body_center(display, memo, 20);
                }
                let hint = if entry.ephemeral {
                    "RAM only | Passphrase"
                } else {
                    "Passphrase required"
                };
                ui::text_small_center(display, hint, 36);
                ui::draw_footer_cta(display, "<BACK", "UNLOCK", "MENU>");
            }
        }
    }

    fn render_key_options<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let mut title = String::<16>::new();
        let _ = write!(&mut title, "KEY {} OPTIONS", self.key_cursor + 1);
        ui::begin_frame(display, title.as_str(), self.net_badge());
        let start = self.option_cursor.saturating_sub(2);
        for (i, label) in KEY_OPTIONS.iter().enumerate().skip(start).take(3) {
            ui::draw_menu_row(display, 14 + (i - start) as i32 * 13, label, "", i == self.option_cursor);
        }
        let left = if self.option_cursor == 0 { "<BACK" } else { "<UP" };
        let right = if self.option_cursor + 1 == KEY_OPTIONS.len() { "" } else { "DOWN>" };
        ui::draw_footer(display, left, "OPEN", right);
    }

    fn render_edit_memo<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let mut badge = String::<12>::new();
        let mut shown = self.pending_memo.clone();
        mark_trailing_spaces(&mut shown);
        let memo = shown.as_str();
        let _ = write!(&mut badge, "{} {}/{}", self.text_case.label(), memo.len(), MEMO_LEN);
        ui::begin_frame(display, "EDIT MEMO", badge.as_str());
        if memo.is_empty() {
            ui::text_body_center(display, "Morse input", 19);
        } else {
            ui::text_body(display, &memo[..memo.len().min(12)], 4, 15);
            ui::text_body(display, memo.get(12..).unwrap_or(""), 4, 27);
        }
        let hint = if !self.seq.is_empty() {
            self.seq.as_str()
        } else if self.pending_memo.ends_with(' ') {
            "Ends in space"
        } else if self.keys[self.key_cursor].ephemeral {
            "RAM only"
        } else {
            "Public label, no secrets"
        };
        ui::text_small_center(display, hint, 40);
        let save = if self.text_ready() { "SAVE" } else { "WAIT" };
        ui::draw_footer_cta(display, "<CANCEL", save, "SPC/ABC*");
    }

    fn key_fields(&self) -> &'static [&'static str] {
        if self.key_menu_cursor == 1 {
            &[
                "Address",
                "Public Key",
                "Tweaked Public Key",
                "Derivation Path",
            ]
        } else {
            &["Address", "Public Key", "Derivation Path"]
        }
    }

    fn render_key_fields<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let mut title = String::<20>::new();
        let _ = write!(
            title,
            "KEY {} {}{}",
            self.key_cursor + 1,
            Purpose::ALL[self.key_menu_cursor].name(),
            paths::badge(self.keys[self.key_cursor].path)
        );
        ui::begin_frame(display, &title, self.net_badge());
        let start = self.key_info_kind.saturating_sub(2);
        let fields = self.key_fields();
        for (i, label) in fields.iter().enumerate().skip(start).take(3) {
            ui::draw_menu_row(
                display,
                14 + (i - start) as i32 * 13,
                label,
                "",
                i == self.key_info_kind,
            );
        }
        ui::draw_footer(
            display,
            if self.key_info_kind == 0 {
                "<BACK"
            } else {
                "<UP"
            },
            "OPEN",
            if self.key_info_kind + 1 < fields.len() {
                "DOWN>"
            } else {
                ""
            },
        );
    }

    fn render_key_info<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let entry = &self.keys[self.key_cursor];
        let Some(d) = &entry.derived else { return };
        let i = self.key_menu_cursor;
        let purpose = Purpose::ALL[i];
        let field = self.key_fields()[self.key_info_kind];
        let mut path = String::<40>::new();
        let val = match self.key_info_kind {
            0 => d.addresses[i].as_str(),
            1 => d.public[i].as_str(),
            2 if purpose == Purpose::Taproot => d.tweaked.as_str(),
            _ => {
                let _ = write!(path, "{}", entry.path.path(self.network, purpose));
                path.as_str()
            }
        };
        if self.key_info_qr {
            let mut key = String::<10>::new();
            let _ = write!(key, "K{} {}", self.key_cursor + 1, self.net_badge());
            let (a, b) = match field {
                "Tweaked Public Key" => ("Tweaked", "Public Key"),
                "Derivation Path" => ("Derivation", "Path"),
                _ => (field, ""),
            };
            if let Err(e) = qr::render_lines_low(
                display,
                val,
                &[&key, purpose.name(), a, b, "OK=text", "<BACK NXT>"],
            ) {
                ui::begin_frame(display, "QR ERROR", "");
                ui::text_small_center(display, e.as_str(), 26);
                ui::draw_footer(display, "<BACK", "TEXT", "");
            }
            return;
        }
        if self.key_info_kind == 0 {
            let mut title = String::<20>::new();
            let _ = write!(
                title,
                "KEY {} {}{}",
                self.key_cursor + 1,
                purpose.name(),
                paths::badge(entry.path)
            );
            ui::begin_frame(display, &title, self.net_badge());
        } else {
            ui::begin_frame(display, field, purpose.name());
        }
        if val.len() >= 64 {
            // Four even rows of hex, with the optional SEC prefix on the first row.
            let (prefix, hex) = val.split_at(val.len() - 64);
            for row in 0..4 {
                let mut line = String::<21>::new();
                if row == 0 {
                    let _ = line.push_str(prefix);
                }
                for group in 0..4 {
                    if group != 0 {
                        let _ = line.push(' ');
                    }
                    let start = row * 16 + group * 4;
                    let _ = line.push_str(&hex[start..start + 4]);
                }
                ui::text_body_right(display, &line, 126, 13 + row as i32 * 10);
            }
        } else {
            let lines = val.len().div_ceil(21);
            let y = 13 + ((4 - lines) * 5) as i32;
            for (row, chunk) in val.as_bytes().chunks(21).enumerate() {
                ui::text_body(
                    display,
                    core::str::from_utf8(chunk).unwrap(),
                    1,
                    y + row as i32 * 10,
                );
            }
        }
        ui::draw_footer(display, "<BACK", "QR", "NEXT>");
    }

    fn render_unlock<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let mut badge = String::<16>::new();
        let _ = write!(&mut badge, "{} ", self.text_case.label());
        if self.passphrase.len() >= MAX_PASSPHRASE {
            let _ = badge.push_str("FULL");
        } else {
            let _ = write!(&mut badge, "{}/{}", self.passphrase.len(), MAX_PASSPHRASE);
        }
        let mut title = String::<16>::new();
        let _ = write!(&mut title, "PASS (K{})", self.key_cursor + 1);
        ui::begin_frame(display, title.as_str(), badge.as_str());

        if self.passphrase.is_empty() && self.seq.is_empty() {
            ui::text_body_center(display, "Morse or OK=empty", 20);
            ui::text_small_center(display, "---- del  ........ clr", 38);
        } else {
            let p = self.passphrase.as_str();
            let max_p = if self.seq.is_empty() {
                20
            } else {
                19usize.saturating_sub(self.seq.len())
            };
            let shown = if p.len() > max_p {
                &p[p.len() - max_p..]
            } else {
                p
            };
            let mut l1 = String::<24>::new();
            let _ = l1.push_str(shown);
            mark_trailing_spaces(&mut l1);
            if !self.seq.is_empty() {
                if !shown.is_empty() {
                    let _ = l1.push(' ');
                }
                let _ = l1.push_str(self.seq.as_str());
            }
            ui::text_body(display, l1.as_str(), 2, 20);
            zeroize_string(&mut l1);
            let hint = if p.ends_with(' ') { "Ends in space" } else { "---- del  ........ clr" };
            ui::text_small(display, hint, 2, 40);
        }

        let action = if self.text_ready() { "UNLOCK" } else { "WAIT" };
        ui::draw_footer_cta(display, "<CANCEL", action, "SPC/ABC*");
    }

    fn render_adding<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        let cur = &self.words[self.idx as usize];
        let mut cands: Vec<&str, 4> = Vec::new();
        if !cur.is_empty() {
            wordlist::candidates(cur.as_str(), &mut cands);
        }

        let mut title = String::<16>::new();
        let _ = write!(&mut title, "WORD {}/{}", self.idx + 1, MNEMONIC_WORDS);
        ui::begin_frame(display, title.as_str(), self.net_badge());

        let mut l1: String<32> = String::new();
        if cur.is_empty() {
            if self.seq.is_empty() {
                let _ = l1.push_str("Tap Morse...");
            } else {
                let _ = write!(&mut l1, "{}", self.seq);
            }
        } else if self.seq.is_empty() {
            let _ = l1.push_str(cur.as_str());
        } else {
            let _ = write!(&mut l1, "{} {}", cur, self.seq);
        }
        ui::text_body(display, l1.as_str(), 2, 14);

        let mut c12: String<28> = String::new();
        let mut c34: String<28> = String::new();
        if let Some(c) = cands.first().copied() {
            let _ = write!(&mut c12, "1:{c}");
        }
        if let Some(c) = cands.get(1).copied() {
            let _ = write!(&mut c12, "  2:{c}");
        }
        if let Some(c) = cands.get(2).copied() {
            let _ = write!(&mut c34, "3:{c}");
        }
        if let Some(c) = cands.get(3).copied() {
            let _ = write!(&mut c34, "  4:{c}");
        }
        if !c12.is_empty() {
            ui::text_small(display, c12.as_str(), 2, 30);
        }
        if !c34.is_empty() {
            ui::text_small(display, c34.as_str(), 2, 41);
        }

        let left = if self.idx == 0 { "<CANCEL" } else { "<PREV" };
        let center = if cands.first().is_some_and(|w| *w != cur.as_str()) {
            "FILL"
        } else {
            ""
        };
        let right = if self.idx as usize == MNEMONIC_WORDS - 1 {
            "SAVE>"
        } else {
            "NEXT>"
        };
        ui::draw_footer(display, left, center, right);
    }

    fn render_confirm_delete<D: DrawTarget<Color = BinaryColor>>(&self, display: &mut D) {
        ui::begin_frame(display, "! DELETE KEY !", self.net_badge());
        let mut step = String::<24>::new();
        let _ = write!(&mut step, "Press NEXT x{}", self.confirm_count);
        ui::text_body_center(display, step.as_str(), 20);
        let msg = if self.keys[self.key_cursor].ephemeral {
            "Erases key from RAM"
        } else {
            "Erases key from flash"
        };
        ui::text_small_center(display, msg, 37);
        ui::draw_footer(display, "<NO", "", "YES>");
    }
}

fn draw_confirm_amount<D: DrawTarget<Color = BinaryColor>>(
    display: &mut D,
    val: &str,
    y: i32,
) {
    if val.len() > 17 {
        ui::text_small_right(display, val, 126, y + 2);
    } else {
        ui::text_body_right(display, val, 126, y);
    }
}

fn draw_output_amount<D: DrawTarget<Color = BinaryColor>>(display: &mut D, val: &str, y: i32) {
    if val.len() > 20 {
        ui::text_small(display, val, 2, y + 1);
    } else {
        ui::text_body(display, val, 2, y);
    }
}

/// Convert a Unix timestamp (seconds since 1970-01-01 UTC) to `YYYY-MM-DD UTC`
/// using Howard Hinnant's civil-from-days integer algorithm (`no_std`).
fn format_unix_utc_date(ts: u32) -> String<20> {
    let z = (ts as i64 / 86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    if m <= 2 {
        y += 1;
    }
    let mut s = String::<20>::new();
    let _ = write!(&mut s, "{:04}-{:02}-{:02} UTC", y, m, d);
    s
}

/// Format a batch-number list within `max_chars` without ever slicing a number in half.
/// Overflowing items are summarized with ` +N` after the last complete number.
fn format_batch_list(prefix: &str, items: &[u8], max_chars: usize) -> String<32> {
    let mut out = String::<32>::new();
    let _ = out.push_str(prefix);
    if items.is_empty() {
        let _ = out.push_str("none");
        return out;
    }

    let mut shown = 0usize;
    for (i, &num) in items.iter().enumerate() {
        let mut tok = String::<8>::new();
        let _ = write!(&mut tok, "{}", num);
        let sep_len = if shown > 0 { 1 } else { 0 };
        let rem_after = items.len() - (i + 1);
        let suffix_len = if rem_after == 0 {
            0
        } else {
            let mut suf = String::<8>::new();
            let _ = write!(&mut suf, " +{}", rem_after);
            suf.len()
        };
        if out.len() + sep_len + tok.len() + suffix_len <= max_chars {
            if shown > 0 {
                let _ = out.push(',');
            }
            let _ = out.push_str(tok.as_str());
            shown += 1;
        } else {
            break;
        }
    }

    let rem = items.len() - shown;
    if rem > 0 {
        let _ = write!(&mut out, " +{}", rem);
    }
    out
}

fn draw_wrapped_3lines<D: DrawTarget<Color = BinaryColor>>(display: &mut D, s: &str, y0: i32) {
    let b = s.as_bytes();
    for row in 0..3 {
        let start = row * 21;
        if start >= b.len() {
            break;
        }
        let end = (start + 21).min(b.len());
        if let Ok(chunk) = core::str::from_utf8(&b[start..end]) {
            ui::text_body(display, chunk, 1, y0 + (row as i32) * 9);
        }
    }
}

fn key_menu_parts(idx: usize, d: &DerivedKey, path: Coordinates) -> (&'static str, &str) {
    match idx {
        0..=2 => (Purpose::ALL[idx].name(), &d.addresses[idx][..10]),
        3 => (
            "Derivation",
            if path == Coordinates::default() {
                "Default"
            } else {
                "Custom"
            },
        ),
        4 => ("Rekey", "passphrase"),
        _ => ("Key options", "memo..."),
    }
}

fn render_receiving<D: DrawTarget<Color = BinaryColor>>(display: &mut D, rx: &FrameRx) {
    let mut badge = String::<16>::new();
    match rx.total_frames {
        Some(n) => {
            let _ = write!(&mut badge, "{}/{}", rx.received, n);
        }
        None => {
            let _ = write!(&mut badge, "{}/?", rx.received);
        }
    }
    ui::begin_frame(display, "IR RECEIVE", badge.as_str());

    let max = rx.total_frames.map(|n| n as u32).unwrap_or(0);
    ui::draw_progress_bar(display, 3, 19, 84, 10, rx.received as u32, max);

    let mut info = String::<28>::new();
    match rx.total_frames {
        Some(n) if rx.received as usize >= n as usize => {
            let _ = write!(&mut info, "Got {} frames", n);
        }
        Some(n) => {
            let _ = write!(&mut info, "RX: {} / {}", rx.received, n);
        }
        None => {
            let _ = info.push_str("Waiting header");
        }
    }
    ui::text_small(display, info.as_str(), 4, 36);
    ui::cat::listening(display, rx.received);

    ui::draw_footer_cta(display, "<CANCEL", "VERIFY", "");
}

fn render_errors<D: DrawTarget<Color = BinaryColor>>(
    display: &mut D,
    bad: &Vec<u8, 32>,
    missing: &Vec<u8, 32>,
) {
    let mut badge = String::<16>::new();
    let _ = write!(&mut badge, "B:{} M:{}", bad.len(), missing.len());
    ui::begin_frame(display, "! IR ERRORS !", badge.as_str());

    let l1 = format_batch_list("Bad:  ", bad.as_slice(), 24);
    let l2 = format_batch_list("Miss: ", missing.as_slice(), 24);
    ui::text_small(display, l1.as_str(), 2, 16);
    ui::text_small(display, l2.as_str(), 2, 28);
    ui::text_small(display, "Resend batch then OK", 2, 42);
    ui::cat::startled(display);
    ui::draw_footer_cta(display, "<CANCEL", "RETRY", "");
}

struct SignedOutput {
    full_raw: Option<AVec<u8>>,
    patch_raw: AVec<u8>,
    is_partial: bool,
    signed_slots: usize,
    remaining_slots: usize,
    txid: String<64>,
    log_text: AString,
}

fn do_sign(rx: &FrameRx, keys: &[KeyEntry], network: Network) -> Result<SignedOutput> {
    let json = core::str::from_utf8(rx.message()).map_err(|_| Error::msg("tx not UTF-8"))?;
    let tx_json: TxJson = serde_json::from_str(json).map_err(|_| Error::msg("bad tx JSON"))?;
    let loaded = SigningKeys::load(keys, network)?;
    if loaded.is_empty() {
        return Err(Error::msg("no unlocked key"));
    }

    let patch_out = sign_to_patch(&tx_json, &loaded, &[])?;
    let patch_raw = patch_out.patch.encode()?;

    if patch_out.complete {
        let tx = patch_out.updated_tx_json.to_transaction()?;
        let raw = serialize(&tx);
        let mut hex = AString::with_capacity(raw.len() * 2);
        for &b in &raw {
            let _ = write!(&mut hex, "{:02x}", b);
        }
        let mut txid = String::<64>::new();
        let _ = write!(&mut txid, "{}", tx.compute_txid());
        Ok(SignedOutput {
            full_raw: Some(raw),
            patch_raw,
            is_partial: false,
            signed_slots: patch_out.signed_slots,
            remaining_slots: 0,
            txid,
            log_text: hex,
        })
    } else {
        let log_text = patch_out.patch.encode_text()?;
        let mut txid = String::<64>::new();
        let _ = txid.push_str("PARTIAL");
        Ok(SignedOutput {
            full_raw: None,
            patch_raw,
            is_partial: true,
            signed_slots: patch_out.signed_slots,
            remaining_slots: patch_out.remaining_slots.max(patch_out.remaining_inputs),
            txid,
            log_text,
        })
    }
}

pub fn fmt_btc(sats: u64) -> String<24> {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    let mut s = String::<24>::new();
    let _ = write!(&mut s, "{}.{:08}", whole, frac);
    s
}

struct ReviewInfo {
    in_sats: u64,
    out_sats: u64,
    fee_sats: Option<u64>,
    high_fee: bool,
    lock_time: u32,
    sha_s: String<24>,
    in_count: usize,
    out_count: usize,
    sign_count: usize,
    part_count: usize,
    script_count: usize,
    keep_count: usize,
    unrec_count: usize,
    non_all_sh_count: usize,
    sh_l1: String<32>,
    sh_l2: String<32>,
    outputs: AVec<ReviewOutput>,
}

fn build_review(rx: &FrameRx, keys: &[KeyEntry], network: Network) -> Result<ReviewInfo> {
    let json = core::str::from_utf8(rx.message()).map_err(|_| Error::msg("tx not UTF-8"))?;
    let tx_json: TxJson = serde_json::from_str(json).map_err(|_| Error::msg("bad tx JSON"))?;
    sign::validate_tx_sighashes(&tx_json)?;

    let (total_in, total_out, all_have_amount) = tx_json.checked_totals()?;
    let fee = if all_have_amount {
        let f = total_in
            .checked_sub(total_out)
            .ok_or_else(|| Error::msg("out exceeds in"))?;
        Some(f)
    } else {
        None
    };
    let high_fee = fee.is_some_and(|f| is_high_fee(f, total_in));

    let digest = Sha256::digest(rx.message());
    let bytes = digest.as_slice();
    let mut sha = String::<24>::new();
    for &b in &bytes[..8] {
        let _ = write!(&mut sha, "{:02x}", b);
    }

    let in_count = tx_json.input.len();
    let out_count = tx_json.out.len();
    let loaded = SigningKeys::load(keys, network)?;

    let mut outputs = AVec::with_capacity(tx_json.out.len());
    for o in &tx_json.out {
        let spk_bytes = parse_hex(&o.script_pub_key)
            .map_err(|_| Error::msg("bad output script"))?;
        let spk = ScriptBuf::from_bytes(spk_bytes);
        let info = inspect_script(spk.as_script(), network);
        let is_self = sign::classify_any(spk.as_script(), &loaded).is_some();
        let mut raw_hex_prefix = String::<44>::new();
        for &b in spk.as_bytes().iter().take(21) {
            let _ = write!(&mut raw_hex_prefix, "{:02x}", b);
        }
        outputs.push(ReviewOutput {
            amount: o.amount,
            kind: info.kind,
            address: info.address,
            op_return_utf8: info.op_return_utf8,
            op_return_hex: info.op_return_hex,
            raw_hex_prefix,
            byte_len: info.byte_len,
            is_self,
        });
    }

    let inspections = sign::inspect_inputs(&tx_json, &loaded, network);
    let mut sign_count = 0usize;
    let mut part_count = 0usize;
    let mut script_count = 0usize;
    let mut keep_count = 0usize;
    let mut unrec_count = 0usize;
    for insp in &inspections {
        match &insp.status {
            sign::InputMatchStatus::Signable { input_type, .. } => {
                sign_count += 1;
                if input_type.is_template() {
                    script_count += 1;
                }
            }
            sign::InputMatchStatus::PartialKey { .. } => {
                part_count += 1;
                script_count += 1;
            }
            sign::InputMatchStatus::Satisfied => keep_count += 1,
            sign::InputMatchStatus::MissingKey { .. }
            | sign::InputMatchStatus::Unsupported { .. } => unrec_count += 1,
            sign::InputMatchStatus::InvalidScript { error } => {
                return Err(Error::owned(error.clone()));
            }
        }
    }

    let non_all_list = sign::collect_non_all_sighashes(&tx_json)?;
    let non_all_sh_count = non_all_list.len();
    let mut sh_l1 = String::<32>::new();
    let mut sh_l2 = String::<32>::new();
    for (i, &(idx, sh_code)) in non_all_list.iter().enumerate() {
        let name = sign::sighash_code_short_name(sh_code);
        if i == 0 {
            let _ = write!(&mut sh_l1, "#{idx}:{name}");
        } else if i == 1 {
            let _ = write!(&mut sh_l2, "#{idx}:{name}");
        }
    }
    if non_all_sh_count > 2 {
        sh_l2.clear();
        let _ = write!(&mut sh_l2, "+{} more non-ALL", non_all_sh_count - 1);
    }

    Ok(ReviewInfo {
        in_sats: total_in,
        out_sats: total_out,
        fee_sats: fee,
        high_fee,
        lock_time: tx_json.lock_time,
        sha_s: sha,
        in_count,
        out_count,
        sign_count,
        part_count,
        script_count,
        keep_count,
        unrec_count,
        non_all_sh_count,
        sh_l1,
        sh_l2,
        outputs,
    })
}

fn is_high_fee(fee: u64, total_in: u64) -> bool {
    fee > HIGH_FEE_ABS_SATS
        || (total_in > 0 && (fee as u128) * 100 > (total_in as u128) * (HIGH_FEE_PCT_NUM as u128))
}

/// Only call on a display buffer. Spaces in the actual BIP39 salt are significant.
fn mark_trailing_spaces<const N: usize>(shown: &mut String<N>) {
    let len = shown.len();
    shown.truncate(shown.trim_end_matches(' ').len());
    for _ in shown.len()..len {
        let _ = shown.push('_');
    }
}

fn zeroize_string<const N: usize>(s: &mut String<N>) {
    unsafe {
        zeroize_bytes(s.as_bytes_mut());
    }
    s.clear();
}

#[cfg(test)]
mod tests {
    mod deadlines;
    mod display;
    mod hd;

    use super::*;
    use alloc::vec;
    use btcsigner_core::hex_util::encode_hex;
    use btcsigner_core::model::{TxInJson, TxOutJson};
    use btcsigner_core::script::{build_op_return, P2A_SCRIPT_BYTES};

    #[derive(Default)]
    struct MemStore {
        main: crate::journal::Keys,
        test: crate::journal::Keys,
        selected_test: bool,
        fail_load: bool,
        settings: Settings,
    }

    impl MemStore {
        fn new() -> Self {
            Self::default()
        }

        fn list(&mut self, network: Network) -> &mut crate::journal::Keys {
            match network {
                Network::Bitcoin => &mut self.main,
                Network::Testnet4 => &mut self.test,
                _ => panic!("unsupported network"),
            }
        }
    }

    impl KeyStore for MemStore {
        fn load_settings(&mut self) -> core::result::Result<Settings, Fault> {
            Ok(self.settings)
        }

        fn save_settings(&mut self, settings: Settings) -> core::result::Result<(), Fault> {
            self.settings = settings;
            Ok(())
        }

        fn load_keys(&mut self, network: Network) -> core::result::Result<(&[Words], LoadStatus), Fault> {
            if self.fail_load {
                return Err(Fault::Io);
            }
            self.selected_test = network == Network::Testnet4;
            Ok((self.list(network), LoadStatus::Normal))
        }

        fn paths(&self) -> &[Coordinates] {
            let keys = if self.selected_test {
                &self.test
            } else {
                &self.main
            };
            &keys.paths[..keys.len()]
        }

        fn memos(&self) -> &[Memo] {
            if self.selected_test { &self.test.memos } else { &self.main.memos }
        }

        fn save_record(&mut self, network: Network, keys: &Keys) -> core::result::Result<(), Fault> {
            let mut saved = Keys::default();
            saved.paths = keys.paths;
            saved.memos.clone_from(&keys.memos);
            for &key in keys.iter() {
                saved.push(key)?;
            }
            *self.list(network) = saved;
            Ok(())
        }
    }

    fn abandon_indices() -> [u16; 12] {
        let mut idx = [0u16; 12];
        idx[11] = wordlist::word_to_index("about").unwrap();
        idx
    }

    #[test]
    fn memo_follows_persistent_entry_among_ram_keys_and_duplicates() {
        let mut store = MemStore::new();
        let mut app = App::boot(Network::Bitcoin, &mut store).unwrap();
        let words = abandon_indices();
        app.add_mnemonic_indices(words, &mut store).unwrap();
        assert!(app.keys.push(KeyEntry::from_words_ephemeral(words)).is_ok());
        app.add_mnemonic_indices(words, &mut store).unwrap();
        for (idx, label) in ["first", "volatile", "last"].into_iter().enumerate() {
            app.key_cursor = idx;
            app.ui = Ui::KeyDetail;
            app.handle_next(&mut store);
            assert_eq!(app.ui(), Ui::KeyOptions);
            app.handle_ok(&mut store);
            assert_eq!(app.ui(), Ui::EditMemo);
            app.pending_memo.push_str(label).unwrap();
            app.handle_ok(&mut store);
            assert_eq!(app.keys[idx].memo.as_str(), label);
        }
        assert_eq!(store.main.memos[1].as_str(), "last");
        assert!(store.main.memos[2].is_empty());
        app.key_cursor = 0;
        app.handle_next(&mut store);
        for _ in 1..KEY_OPTIONS.len() {
            app.handle_next(&mut store);
        }
        app.handle_ok(&mut store);
        for _ in 0..2 { app.handle_next(&mut store); }
        assert_eq!(app.key_count(), 3);
        app.handle_next(&mut store);
        assert_eq!(app.key_count(), 2);
        app.soft_reset(&mut store).unwrap();
        assert_eq!(app.key_count(), 1);
        assert_eq!(app.keys[0].memo.as_str(), "last");
        app.toggle_network(&mut store);
        app.add_mnemonic_indices(words, &mut store).unwrap();
        assert!(app.keys[0].memo.is_empty());
        app.toggle_network(&mut store);
        assert_eq!(app.keys[0].memo.as_str(), "last");
    }

    #[test]
    fn switch_locks_keys_confirms_ram_discard_and_scopes_deletion() {
        let mut store = MemStore::new();
        let mut app = App::boot(Network::Bitcoin, &mut store).unwrap();
        let main = abandon_indices();
        let test = bip39::entropy_to_indices_12(&[11; 16]);
        app.add_mnemonic_indices(main, &mut store).unwrap();
        app.unlock_key_direct(0, "pass").unwrap();
        app.ui = Ui::Tools;
        app.handle_ok(&mut store);
        assert_eq!(app.network(), Network::Testnet4);
        assert_eq!(app.key_count(), 0);
        assert_eq!(app.unlocked_count(), 0);

        for (cursor, words) in [(0, test), (1, bip39::entropy_to_indices_12(&[12; 16]))] {
            app.keygen_words = words;
            app.keygen_save_cursor = cursor;
            app.ui = Ui::KeyGenSave;
            app.handle_ok(&mut store);
            assert_eq!(app.ui(), Ui::KeyDetail);
        }
        assert_eq!(store.test.as_slice(), &[test]);
        app.unlock_key_direct(1, "").unwrap();
        app.ui = Ui::Tools;
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::ConfirmSwitch);
        app.handle_back();
        assert_eq!(app.network(), Network::Testnet4);
        assert_eq!(app.key_count(), 2);
        assert_eq!(app.unlocked_count(), 1);

        app.handle_ok(&mut store);
        app.handle_next(&mut store);
        assert_eq!(app.network(), Network::Bitcoin);
        assert_eq!(app.key_words().as_slice(), &[main]);
        assert_eq!(app.key_cursor, 0);
        assert_eq!(app.unlocked_count(), 0);
        app.handle_ok(&mut store);
        assert_eq!(app.network(), Network::Testnet4);
        assert_eq!(app.key_count(), 1);
        assert_eq!(app.key_words().as_slice(), &[test]);
        app.ui = Ui::KeyConfirm;
        app.confirm_count = 1;
        app.handle_next(&mut store);
        assert!(store.test.is_empty());
        assert_eq!(store.main.as_slice(), &[main]);
    }

    #[test]
    fn failed_switch_keeps_original_network_locked() {
        let mut store = MemStore::new();
        let mut app = App::boot(Network::Bitcoin, &mut store).unwrap();
        app.add_mnemonic_indices(abandon_indices(), &mut store).unwrap();
        app.unlock_key_direct(0, "").unwrap();
        store.fail_load = true;
        app.ui = Ui::Tools;
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::Done);
        assert_eq!(app.network(), Network::Bitcoin);
        assert_eq!(app.unlocked_count(), 0);
        assert_eq!(app.key_words().as_slice(), &[abandon_indices()]);
        assert!(store.test.is_empty());
    }

    #[test]
    fn full_3button_review_outputs_and_sign_flow() {
        let mut store = MemStore::new();
        let mut app = App::new(&[]);
        app.add_mnemonic_indices(abandon_indices(), &mut store)
            .unwrap();
        assert_eq!(app.key_count(), 1);
        assert_eq!(app.unlocked_count(), 0);

        app.unlock_key_direct(0, "").unwrap();
        assert_eq!(app.unlocked_count(), 1);

        let seed = bip39::mnemonic_to_seed(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        );
        let d = DerivedKey::derive(&seed, Network::Bitcoin, Coordinates::default()).unwrap();
        let own_key = LoadedKey::from_secret(d.secrets[0], Network::Bitcoin).unwrap();
        let ext_key = LoadedKey::from_secret([0x42; 32], Network::Bitcoin).unwrap();

        let tx_json = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![TxInJson {
                outpoint_tx_id:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: AString::new(),
                script_sig_items: vec![],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(own_key.p2wpkh_script().as_bytes())),
                prev_amount: Some(100_000_000),
                sighash: None,
            }],
            out: vec![
                TxOutJson {
                    amount: 50_000_000,
                    script_pub_key: encode_hex(ext_key.p2tr_script().as_bytes()),
                },
                TxOutJson {
                    amount: 49_989_760,
                    script_pub_key: encode_hex(own_key.p2wpkh_script().as_bytes()),
                },
                TxOutJson {
                    amount: 240,
                    script_pub_key: encode_hex(&P2A_SCRIPT_BYTES),
                },
                TxOutJson {
                    amount: 0,
                    script_pub_key: encode_hex(
                        build_op_return(b"This is a very long OP_RETURN message that exceeds sixty characters easily for truncation testing!").as_bytes(),
                    ),
                },
            ],
        };

        let raw_json = tx_json.to_minified_json().unwrap();
        assert!(app.inject_tx_bytes(raw_json.as_bytes()).redraw);
        assert_eq!(app.ui(), Ui::Receiving);

        assert!(app.handle_ok(&mut store).redraw);
        assert_eq!(app.ui(), Ui::Review);

        assert!(app.handle_next(&mut store).redraw);
        assert_eq!(app.ui(), Ui::Summary);

        // Output 0: external P2TR
        assert!(app.handle_next(&mut store).redraw);
        assert_eq!(app.ui(), Ui::ReviewOut { idx: 0 });
        assert!(!app.review_outputs()[0].is_self);
        assert_eq!(app.review_outputs()[0].kind, ScriptKind::P2tr);

        // OK must NOT sign while reviewing outputs!
        assert!(!app.handle_ok(&mut store).redraw);
        assert_eq!(app.ui(), Ui::ReviewOut { idx: 0 });

        // Output 1: self P2WPKH
        assert!(app.handle_next(&mut store).redraw);
        assert_eq!(app.ui(), Ui::ReviewOut { idx: 1 });
        assert!(app.review_outputs()[1].is_self);

        // Output 2: P2A bc1pfeessrawgf
        assert!(app.handle_next(&mut store).redraw);
        assert_eq!(app.ui(), Ui::ReviewOut { idx: 2 });
        assert_eq!(app.review_outputs()[2].kind, ScriptKind::P2a);
        assert_eq!(
            app.review_outputs()[2].address.as_deref(),
            Some("bc1pfeessrawgf")
        );

        // Output 3: long OP_RETURN
        assert!(app.handle_next(&mut store).redraw);
        assert_eq!(app.ui(), Ui::ReviewOut { idx: 3 });
        assert_eq!(app.review_outputs()[3].kind, ScriptKind::OpReturn);

        // BACK & NEXT roundtrip to Confirm
        assert!(app.handle_back().redraw);
        assert_eq!(app.ui(), Ui::ReviewOut { idx: 2 });
        app.handle_next(&mut store);
        app.handle_next(&mut store);
        assert_eq!(app.ui(), Ui::Confirm);

        // OK on Confirm signs the transaction
        let signed = app.handle_ok(&mut store);
        assert!(signed.redraw);
        assert!(signed.signed_log.is_some());
        assert_eq!(app.ui(), Ui::Signed);
        assert!(!app.signed_is_partial);
        assert!(!app.signed_use_patch);

        // OK on Signed (when complete) toggles between FULL (BTC1) and PATCH (BTCP1)
        assert!(app.handle_ok(&mut store).redraw);
        assert!(app.signed_use_patch);
        assert!(app.handle_ok(&mut store).redraw);
        assert!(!app.signed_use_patch);

        struct SimFb {
            lit: usize,
        }
        impl embedded_graphics::geometry::OriginDimensions for SimFb {
            fn size(&self) -> embedded_graphics::geometry::Size {
                embedded_graphics::geometry::Size::new(128, 64)
            }
        }
        impl DrawTarget for SimFb {
            type Color = BinaryColor;
            type Error = core::convert::Infallible;
            fn draw_iter<I>(&mut self, pixels: I) -> core::result::Result<(), Self::Error>
            where
                I: IntoIterator<Item = embedded_graphics::Pixel<Self::Color>>,
            {
                for embedded_graphics::Pixel(p, c) in pixels {
                    if p.x >= 0 && p.x < 128 && p.y >= 0 && p.y < 64 && c == BinaryColor::On {
                        self.lit += 1;
                    }
                }
                Ok(())
            }
        }

        let mut fb = SimFb { lit: 0 };
        app.render(&mut fb);
        assert!(fb.lit > 0);

        app.handle_next(&mut store);
        assert_eq!(app.ui(), Ui::Qr);
        fb.lit = 0;
        app.render(&mut fb);
        assert!(fb.lit > 100);

        // Long-press OK on Idle wipes secrets & requests reset
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::Idle);
        let r0 = app.poll_buttons(false, true, false, 1_000_000, &mut store);
        assert!(!r0.request_reset);
        let r1 = app.poll_buttons(false, true, false, 1_900_000, &mut store);
        assert!(r1.request_reset);
        assert_eq!(app.ui(), Ui::Restarting);
        assert_eq!(app.unlocked_count(), 0);
    }

    #[test]
    fn text_next_commits_pending_morse_and_never_adds_a_space_on_hold() {
        let mut store = MemStore::new();
        let mut app = App::new(&[abandon_indices()]);
        app.ui = Ui::KeyDetail;
        app.handle_ok(&mut store);
        assert_eq!(app.text_case, TextCase::Lower);
        app.tick_morse(true, 100_000);
        app.tick_morse(false, 160_000);
        assert!(!app.handle_ok(&mut store).pending_work);
        app.poll_buttons(false, false, true, 200_000, &mut store);
        app.poll_buttons(false, false, false, 250_000, &mut store);
        app.tick_morse(false, 900_000);
        assert_eq!(app.passphrase.as_str(), "e ");

        // A bounce does nothing. The next press spans multiple repeat intervals.
        app.poll_buttons(false, false, true, 910_000, &mut store);
        app.poll_buttons(false, false, false, 915_000, &mut store);
        for t in [1_000_000, 1_100_000, 1_800_000, 2_800_000] {
            app.poll_buttons(false, false, true, t, &mut store);
        }
        app.poll_buttons(false, false, false, 2_900_000, &mut store);
        assert_eq!(app.text_case, TextCase::Upper);
        assert_eq!(app.passphrase.as_str(), "e ");
        app.tick_morse(true, 3_000_000);
        app.tick_morse(false, 3_180_000);
        app.tick_morse(false, 3_800_000);
        app.handle_next(&mut store);
        app.handle_next(&mut store);
        assert_eq!(app.passphrase.as_str(), "e T  ");

        let mut shown = app.passphrase.clone();
        mark_trailing_spaces(&mut shown);
        assert_eq!(shown.as_str(), "e T__");
        assert!(app.handle_ok(&mut store).pending_work);
        while app.run_pending_work().pending_work {}
        // Independent host BIP84 vector for "e T  ".
        let key = app.keys[0].derived.as_ref().unwrap();
        assert_eq!(
            key.public[0].as_str(),
            "023f3bb9fcf0fe65b7b11e71174c0c42c1cf856dd67a33c1fa0b654a1399baca1f"
        );
        assert_eq!(
            key.addresses[0].as_str(),
            "bc1qpvh094666dut3a6k53fnx6agmfqvn7flvqag7k"
        );
        assert!(app.passphrase.is_empty());
        assert_eq!(app.text_case, TextCase::Lower);
        assert_eq!(TextCase::Lower.next(false), TextCase::Upper);
        assert_eq!(TextCase::Upper.next(false), TextCase::Lower);
    }

    #[test]
    fn memo_title_case_obeys_spaces_deletion_and_capacity() {
        let mut buf = Memo::new();
        let title = TextCase::Title;
        title.apply(&mut buf, ".-");
        title.apply(&mut buf, "-...");
        buf.push(' ').unwrap();
        title.apply(&mut buf, "-.-.");
        title.apply(&mut buf, "----");
        title.apply(&mut buf, "-..");
        title.apply(&mut buf, "..--.-");
        assert_eq!(buf.as_str(), "Ab D_");
        title.apply(&mut buf, "........");
        assert!(buf.is_empty());
        let mut app = App::new(&[abandon_indices()]);
        let mut store = MemStore::new();
        app.ui = Ui::KeyOptions;
        app.handle_ok(&mut store);
        assert_eq!(app.text_case, TextCase::Title);
        app.pending_memo.push_str("12345678901234567890123").unwrap();
        app.handle_next(&mut store);
        app.handle_next(&mut store);
        assert_eq!(app.pending_memo.as_str(), "12345678901234567890123 ");
        app.handle_back();
        assert!(app.pending_memo.is_empty());
        assert!(app.keys[0].memo.is_empty());
    }

    #[test]
    fn morse_gap_changes_silence_for_mnemonics_and_passphrases_only() {
        let mut store = MemStore::new();
        let mut app = App::boot(Network::Bitcoin, &mut store).unwrap();
        assert_eq!(app.morse_gap_ms(), 480);
        app.ui = Ui::Tools;
        app.handle_next(&mut store);
        app.handle_next(&mut store);
        for gap in [180, 1200] {
            app.handle_ok(&mut store);
            assert_eq!(app.ui(), Ui::MorseGap);
            for _ in 0..25 {
                if gap == 180 {
                    app.handle_back();
                } else {
                    app.handle_next(&mut store);
                }
            }
            assert_ne!(app.morse_gap_ms(), gap);
            app.handle_ok(&mut store);
            assert_eq!(app.morse_gap_ms(), gap);
            assert_eq!(app.ui(), Ui::Tools);
            app.reset_morse();
            app.ui = Ui::AddingKey;
            app.tick_morse(true, 100_000);
            app.tick_morse(false, 160_000);
            let deadline = 160_000 + gap * 1000;
            app.tick_morse(false, deadline - 1);
            assert!(app.words[0].is_empty());
            app.tick_morse(false, deadline);
            assert_eq!(app.words[0].as_str(), "e");
            assert_eq!(app.idx, 0);

            app.reset_passphrase();
            app.ui = Ui::UnlockKey;
            app.tick_morse(true, 2_000_000);
            app.tick_morse(false, 2_180_000);
            let deadline = 2_180_000 + gap * 1000;
            app.tick_morse(false, deadline - 1);
            assert!(app.passphrase.is_empty());
            app.tick_morse(false, deadline);
            assert_eq!(app.passphrase.as_str(), "t");
            app.ui = Ui::Tools;
        }
    }

    #[test]
    fn oled_brightness_and_refresh_preview_persist_and_revert() {
        let mut store = MemStore::new();
        let mut app = App::boot(Network::Bitcoin, &mut store).unwrap();
        assert_eq!(app.oled_brightness(), 2);
        assert_eq!(app.oled_brightness_params(), (0x2, 0x5F));
        assert_eq!(app.oled_refresh(), 1);
        assert_eq!(app.oled_clock_div(), 0x80);

        // Navigate Tools -> item 3 (Brightness)
        app.ui = Ui::Tools;
        for _ in 0..3 {
            app.handle_next(&mut store);
        }
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::OledBrightness);

        // Step up to MAX (4) -> live preview emits display_brightness = Some(3), Some(4)
        let s1 = app.handle_next(&mut store);
        assert_eq!(s1.display_brightness, Some(3));
        let s2 = app.handle_next(&mut store);
        assert_eq!(s2.display_brightness, Some(4));
        // Clamped at MAX
        let s3 = app.handle_next(&mut store);
        assert_eq!(s3.display_brightness, Some(4));
        // Still unsaved until OK
        assert_eq!(app.oled_brightness(), 2);
        let saved = app.handle_ok(&mut store);
        assert_eq!(saved.display_brightness, Some(4));
        assert_eq!(app.oled_brightness(), 4);
        assert_eq!(app.oled_brightness_params(), (0x2, 0xFF));
        assert_eq!(app.ui(), Ui::Tools);

        // Navigate to item 4 (OLED Refresh)
        app.handle_next(&mut store);
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::OledRefresh);
        let r1 = app.handle_next(&mut store);
        assert_eq!(r1.display_clock_div, Some(0xC0));
        let r2 = app.handle_next(&mut store);
        assert_eq!(r2.display_clock_div, Some(0xF0));
        assert_eq!(app.oled_refresh(), 1);
        let rsave = app.handle_ok(&mut store);
        assert_eq!(rsave.display_clock_div, Some(0xF0));
        assert_eq!(app.oled_refresh(), 3);
        assert_eq!(app.oled_clock_div(), 0xF0);
        assert_eq!(app.ui(), Ui::Tools);

        // KeyGen vis cadence uses 60 ms interval at refresh level 3 (~150 Hz)
        app.ui = Ui::KeyGenEntropy;
        app.keygen_last_vis_us = 1_000_000;
        assert!(!app.tick_keygen_vis(1_059_999).redraw);
        assert!(app.tick_keygen_vis(1_060_000).redraw);

        // Unsaved preview reverts on auto-lock
        app.ui = Ui::OledBrightness;
        app.pending_brightness = 0;
        app.last_activity_us = Some(0);
        let lock = app.tick_idle(AUTO_LOCK_MICROS);
        assert_eq!(app.ui(), Ui::Idle);
        assert_eq!(lock.display_brightness, Some(4));

        // Persisted across reboot
        let rebooted = App::boot(Network::Bitcoin, &mut store).unwrap();
        assert_eq!(rebooted.oled_brightness(), 4);
        assert_eq!(rebooted.oled_refresh(), 3);
    }

    #[test]
    fn screen_off_and_auto_lock_timeouts_apply_and_persist() {
        let mut store = MemStore::new();
        let mut app = App::boot(Network::Bitcoin, &mut store).unwrap();
        assert_eq!(app.screen_off_mins(), 2);
        assert_eq!(app.auto_lock_mins(), 5);

        // Tools -> item 5 (Screen Off): step down to 1 min and save
        app.ui = Ui::Tools;
        for _ in 0..5 {
            app.handle_next(&mut store);
        }
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::ScreenOffTimeout);
        app.handle_back(); // 2 -> 1
        assert_eq!(app.screen_off_mins(), 2); // unsaved until OK
        app.handle_ok(&mut store);
        assert_eq!(app.screen_off_mins(), 1);
        assert_eq!(app.ui(), Ui::Tools);

        // Tools -> item 6 (Auto Lock): step down to 3 min and save
        app.handle_next(&mut store);
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::AutoLockTimeout);
        app.handle_back(); // 5 -> 3
        app.handle_ok(&mut store);
        assert_eq!(app.auto_lock_mins(), 3);
        assert_eq!(app.ui(), Ui::Tools);

        // Verify tick_idle uses custom 1m sleep and 3m lock
        app.add_mnemonic_indices(abandon_indices(), &mut store).unwrap();
        app.unlock_key_direct(0, "").unwrap();
        app.ui = Ui::Idle;
        let t0 = 1_000_000u64;
        assert_eq!(app.tick_idle(t0).display_power, None);
        // 59s: still awake
        assert_eq!(app.tick_idle(t0 + 59_000_000).display_power, None);
        // 60s: OLED sleeps, key still unlocked
        assert_eq!(app.tick_idle(t0 + 60_000_000).display_power, Some(false));
        assert!(app.is_screen_off());
        assert_eq!(app.unlocked_count(), 1);
        // 2m59s: still unlocked
        app.tick_idle(t0 + 179_000_000);
        assert_eq!(app.unlocked_count(), 1);
        // 3m: wiped & locked!
        app.tick_idle(t0 + 180_000_000);
        assert_eq!(app.unlocked_count(), 0);

        // Persisted across reboot
        let rebooted = App::boot(Network::Bitcoin, &mut store).unwrap();
        assert_eq!(rebooted.screen_off_mins(), 1);
        assert_eq!(rebooted.auto_lock_mins(), 3);
    }

    #[test]
    fn hold_back_and_next_repeat_on_menus_and_sliders_but_stop_at_top_and_never_delete() {
        let mut store = MemStore::new();
        let mut app = App::boot(Network::Bitcoin, &mut store).unwrap();
        app.add_mnemonic_indices(abandon_indices(), &mut store).unwrap();

        let hold_btn = |app: &mut App,
                        store: &mut MemStore,
                        back: bool,
                        next: bool,
                        start_us: u64,
                        dur_ms: u64| {
            let mut t = start_us;
            app.poll_buttons(back, false, next, t, store);
            for _ in 0..(dur_ms / 25) {
                t += 25_000;
                app.poll_buttons(back, false, next, t, store);
            }
            t += 25_000;
            app.poll_buttons(false, false, false, t, store);
            t + 25_000
        };

        // 1. Hold NEXT in Tools -> repeats smoothly to the last item (TOOLS_MENU_ITEMS - 1)
        app.ui = Ui::Tools;
        app.tools_cursor = 0;
        let t = hold_btn(&mut app, &mut store, false, true, 100_000, 1_500);
        assert_eq!(app.ui(), Ui::Tools);
        assert_eq!(app.tools_cursor, TOOLS_MENU_ITEMS - 1);

        // 2. Hold BACK in Tools -> repeats up to 0 and BRAKES without exiting to Idle!
        let t = hold_btn(&mut app, &mut store, true, false, t, 1_500);
        assert_eq!(app.ui(), Ui::Tools);
        assert_eq!(app.tools_cursor, 0);

        // 3. Releasing and pressing BACK once at 0 exits cleanly to Idle
        let t = hold_btn(&mut app, &mut store, true, false, t, 50);
        assert_eq!(app.ui(), Ui::Idle);

        // 4. Hold NEXT on MorseGap -> repeats smoothly up to MAX_GAP (1200ms)
        app.ui = Ui::MorseGap;
        app.pending_gap = Settings::default().morse_gap_units;
        let t = hold_btn(&mut app, &mut store, false, true, t, 2_000);
        assert_eq!(app.ui(), Ui::MorseGap);
        assert_eq!(app.pending_gap, Settings::MAX_GAP);

        // 5. Hold BACK on About -> pops back to Tools ONCE and does NOT repeat up Tools!
        app.tools_cursor = 5;
        app.ui = Ui::About;
        let t = hold_btn(&mut app, &mut store, true, false, t, 1_200);
        assert_eq!(app.ui(), Ui::Tools);
        assert_eq!(app.tools_cursor, 5);

        // Hold through both ends of each key submenu. BACK must stop before exiting.
        app.unlock_key_direct(0, "").unwrap();
        app.open_paths();
        let t = hold_btn(&mut app, &mut store, false, true, t, 1_000);
        assert_eq!(app.ui(), Ui::PathMenu);
        assert_eq!(app.editor.row, paths::REVIEW);
        let mut t = hold_btn(&mut app, &mut store, true, false, t, 1_000);
        assert_eq!(app.ui(), Ui::PathMenu);
        assert_eq!(app.editor.row, 0);
        app.handle_back();
        for kind in 0..3 {
            app.key_menu_cursor = kind;
            app.handle_ok(&mut store);
            t = hold_btn(&mut app, &mut store, false, true, t, 1_000);
            assert_eq!(app.ui(), Ui::KeyFields);
            assert_eq!(app.key_info_kind, app.key_fields().len() - 1);
            t = hold_btn(&mut app, &mut store, true, false, t, 1_000);
            assert_eq!(app.ui(), Ui::KeyFields);
            assert_eq!(app.key_info_kind, 0);
            app.handle_back();
            assert_eq!(app.ui(), Ui::KeyDetail);
        }

        // Hold NEXT on KeyConfirm (delete key) -> fires ONCE only, NEVER repeats to delete!
        app.key_cursor = 0;
        app.confirm_count = 3;
        app.ui = Ui::KeyConfirm;
        let _ = hold_btn(&mut app, &mut store, false, true, t, 1_500);
        assert_eq!(app.ui(), Ui::KeyConfirm);
        assert_eq!(app.confirm_count, 2);
        assert_eq!(app.key_count(), 1);
    }

    #[test]
    fn morse_mnemonic_completion_digit_ok_fill_and_next() {
        let mut store = MemStore::new();
        let mut app = App::new(&[]);
        app.handle_next(&mut store); // -> Keys (+ Add new key)
        app.handle_ok(&mut store); // -> AddingKey (word 1/12)
        assert_eq!(app.ui(), Ui::AddingKey);

        let mut t: u64 = 100_000;
        let mut tap = |app: &mut App, hold_ms: u64, gap_ms: u64| {
            app.tick_morse(true, t);
            t += hold_ms * 1_000;
            app.tick_morse(false, t);
            t += 30_000;
            app.tick_morse(false, t);
            t += gap_ms * 1_000;
            app.tick_morse(false, t);
        };

        // Tap 'a' (.-) then 'b' (-...) -> prefix "ab"
        tap(&mut app, 60, 60);
        tap(&mut app, 180, 600);
        tap(&mut app, 180, 60);
        tap(&mut app, 60, 60);
        tap(&mut app, 60, 60);
        tap(&mut app, 60, 600);
        assert_eq!(app.words[0].as_str(), "ab");

        // Tap Morse '4' (....-) -> selects 4th candidate "about"
        tap(&mut app, 60, 60);
        tap(&mut app, 60, 60);
        tap(&mut app, 60, 60);
        tap(&mut app, 60, 60);
        tap(&mut app, 180, 600);
        assert_eq!(app.words[0].as_str(), "about");

        // NEXT advances to word 2/12
        app.handle_next(&mut store);
        assert_eq!(app.idx, 1);

        // Tap 'a' (.-) then OK -> fills candidate #1 ("abandon") WITHOUT advancing!
        tap(&mut app, 60, 60);
        tap(&mut app, 180, 600);
        assert_eq!(app.words[1].as_str(), "a");
        assert!(app.handle_ok(&mut store).redraw);
        assert_eq!(app.words[1].as_str(), "abandon");
        assert_eq!(app.idx, 1);
        // Pressing OK again when already exact is a no-op
        assert!(!app.handle_ok(&mut store).redraw);

        // NEXT advances to word 3/12
        app.handle_next(&mut store);
        assert_eq!(app.idx, 2);

        // Tap 'a' (.-) then NEXT -> auto-completes candidate #1 ("abandon") AND advances
        tap(&mut app, 60, 60);
        tap(&mut app, 180, 600);
        app.handle_next(&mut store);
        assert_eq!(app.words[2].as_str(), "abandon");
        assert_eq!(app.idx, 3);
    }

    #[test]
    fn bip39_entropy_zero_vector_matches_abandon_about() {
        let idx = bip39::entropy_to_indices_12(&[0u8; 16]);
        assert_eq!(idx, abandon_indices());
        assert!(bip39::verify_checksum_12(&idx));
    }

    #[test]
    fn idle_screen_off_wake_swallow_and_auto_lock() {
        let mut store = MemStore::new();
        let mut app = App::new(&[]);
        app.add_mnemonic_indices(abandon_indices(), &mut store)
            .unwrap();
        app.unlock_key_direct(0, "").unwrap();
        assert_eq!(app.unlocked_count(), 1);

        // First tick records initial timestamp.
        let r0 = app.tick_idle(1_000_000);
        assert!(!app.is_screen_off());
        assert_eq!(r0.display_power, None);

        // After 2 minutes -> screen turns off, key still unlocked.
        let r1 = app.tick_idle(1_000_000 + SCREEN_OFF_MICROS);
        assert!(app.is_screen_off());
        assert_eq!(r1.display_power, Some(false));
        assert_eq!(app.unlocked_count(), 1);

        // Pressing NEXT while screen is off wakes OLED and SWALLOWS the press
        // (stays on Idle, does NOT jump to Keys!).
        let wake = app.poll_buttons(false, false, true, 1_000_000 + SCREEN_OFF_MICROS + 50_000, &mut store);
        assert!(!app.is_screen_off());
        assert_eq!(wake.display_power, Some(true));
        assert!(wake.redraw);
        assert_eq!(app.ui(), Ui::Idle);
        // Holding NEXT while still in wake_swallow does nothing
        let held = app.poll_buttons(false, false, true, 1_000_000 + SCREEN_OFF_MICROS + 100_000, &mut store);
        assert!(!held.redraw);
        assert_eq!(app.ui(), Ui::Idle);
        // Release NEXT clears wake_swallow
        app.poll_buttons(false, false, false, 1_000_000 + SCREEN_OFF_MICROS + 120_000, &mut store);

        // Now after 5 minutes of inactivity from last activity -> auto-locks & wipes RAM!
        let lock_t = 1_000_000 + SCREEN_OFF_MICROS + 120_000 + AUTO_LOCK_MICROS;
        let r2 = app.tick_idle(lock_t);
        assert!(app.is_screen_off());
        assert_eq!(r2.display_power, Some(false));
        assert_eq!(app.unlocked_count(), 0);
        assert_eq!(app.key_count(), 1); // persistent key kept on flash
    }

    #[test]
    fn keygen_hw_health_rejects_stuck_sources_and_morse_debounce_ignores_bounce() {
        let mut store = MemStore::new();
        let mut app = App::new(&[]);

        // Stuck-at-zero / constant ROSC must NOT pass health check
        app.feed_entropy(&[0x00; 32]);
        app.feed_entropy(&[0x00; 32]);
        assert_eq!(app.hw_entropy_health(), (false, false));

        // Constant per-channel ADC offsets repeated many times must NOT pass health check
        for _ in 0..10 {
            app.feed_adc_entropy(&[100, 500, 1024, 2048, 3072]);
        }
        assert_eq!(app.hw_entropy_health(), (false, false));

        // Varying ROSC + varying ADC LSBs pass health checks
        app.feed_entropy(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
        app.feed_adc_entropy(&[101, 500, 1025, 2048, 3073]);
        app.feed_adc_entropy(&[100, 501, 1025, 2049, 3073]);
        app.feed_adc_entropy(&[100; 5]);
        app.feed_adc_entropy(&[101; 5]);
        app.feed_adc_entropy(&[102; 5]);
        assert_eq!(app.hw_entropy_health(), (true, true));

        // Enter KeyGen via Tools
        app.poll_buttons(true, false, false, 100_000, &mut store);
        app.poll_buttons(true, false, false, 950_000, &mut store);
        app.poll_buttons(false, false, false, 1_000_000, &mut store);
        app.handle_next(&mut store);
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::KeyGenEntropy);

        // Press with rapid contact bounce (<20ms): counts only 1 Down event, while mutating pool
        let pool_before = app.entropy_pool;
        let r0 = app.tick_morse(true, 1_100_000);
        assert!(r0.redraw);
        assert_eq!(app.keygen_events, 1);
        assert!(app.keygen_morse_down);
        let pool_after_down = app.entropy_pool;
        assert_ne!(pool_before, pool_after_down);

        // Contact bounce within 20ms window must NOT inflate event count, yet still mixes raw edge
        assert!(!app.tick_morse(false, 1_102_000).redraw);
        assert!(!app.tick_morse(true, 1_104_000).redraw);
        assert_eq!(app.keygen_events, 1);
        assert_ne!(app.entropy_pool, pool_after_down);

        // Clean release after >20ms emits Up event -> count = 2
        assert!(!app.tick_morse(true, 1_130_000).redraw);
        let r1 = app.tick_morse(false, 1_160_000);
        assert!(r1.redraw);
        assert_eq!(app.keygen_events, 2);
        assert!(!app.keygen_morse_down);

        // Short-press BACK cancels cleanly back to Tools and wipes pool/health
        app.poll_buttons(true, false, false, 1_200_000, &mut store);
        app.poll_buttons(true, false, false, 1_230_000, &mut store);
        app.poll_buttons(false, false, false, 1_240_000, &mut store);
        assert_eq!(app.ui(), Ui::Tools);
        assert_eq!(app.hw_entropy_health(), (false, false));
        assert_eq!(app.entropy_pool, [0u8; 32]);
    }

    #[test]
    fn stale_or_failed_entropy_blocks_manual_and_automatic_generation() {
        let mut app = App::new(&[]);
        app.ui = Ui::KeyGenEntropy;
        app.feed_entropy(b"varying ROSC bytes");
        for n in 0..5 { app.feed_adc_entropy(&[n; 5]); }
        assert_eq!(app.hw_entropy_health(), (true, true));
        app.feed_entropy(&[0; 65]);
        for _ in 0..33 { app.feed_adc_entropy(&[123; 5]); }
        assert_eq!(app.hw_entropy_health(), (false, false));
        for i in 0..128 {
            app.push_keygen_morse_edge(i % 2 == 0, 1 + i * 50_000);
        }
        assert_eq!(app.ui(), Ui::KeyGenEntropy);
        let mut store = MemStore::new();
        for n in 0..5 { app.feed_adc_entropy(&[n; 5]); }
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::KeyGenEntropy);
        app.feed_adc_entropy(&[4096; 5]);
        app.feed_entropy(b"varying ROSC bytes");
        assert_eq!(app.hw_entropy_health(), (true, false));
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::KeyGenEntropy);
        for n in 0..5 { app.feed_adc_entropy(&[n; 5]); }
        app.push_keygen_morse_edge(true, 7_000_000);
        assert_eq!(app.ui(), Ui::KeyGenShow);
        assert!(bip39::verify_checksum_12(&app.keygen_words));
    }

    #[test]
    fn truncate_diagnostics_only_at_character_boundaries() {
        let mut app = App::new(&[]);
        app.set_done("12345678901234567890123中", "1234567890123456789012345678901🙂", "");
        assert_eq!(app.done_title.len(), 23);
        assert_eq!(app.done_lines[0].len(), 31);
    }

    #[test]
    fn tools_menu_keygen_ram_only_and_high_fee_warn() {
        let mut store = MemStore::new();
        let mut app = App::new(&[]);
        app.feed_entropy(b"test-hardware-rosc-entropy-1234");
        app.feed_adc_entropy(&[1000, 1200, 1400, 1600, 1800]);
        app.feed_adc_entropy(&[1001, 1202, 1399, 1601, 1803]);
        app.feed_adc_entropy(&[100; 5]);
        app.feed_adc_entropy(&[101; 5]);
        app.feed_adc_entropy(&[102; 5]);
        assert_eq!(app.hw_entropy_health(), (true, true));

        // Long-press BACK on Idle opens Tools menu
        app.poll_buttons(true, false, false, 100_000, &mut store);
        app.poll_buttons(true, false, false, 950_000, &mut store);
        app.poll_buttons(false, false, false, 1_000_000, &mut store);
        assert_eq!(app.ui(), Ui::Tools);

        // Item 0: toggle network MAIN -> TEST4 -> MAIN
        assert_eq!(app.network(), Network::Bitcoin);
        app.handle_ok(&mut store);
        assert_eq!(app.network(), Network::Testnet4);
        app.handle_ok(&mut store);
        assert_eq!(app.network(), Network::Bitcoin);

        // Item 1: Key Generator
        app.handle_next(&mut store);
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::KeyGenEntropy);
        assert!(app.needs_entropy());

        assert_eq!(app.hw_entropy_health(), (false, false));
        app.feed_entropy(b"recent-rosc-samples");
        for n in 0..5 { app.feed_adc_entropy(&[n; 5]); }

        // OK before 32 Morse edges does nothing; NEXT also does nothing
        assert!(!app.handle_ok(&mut store).redraw);
        assert!(!app.handle_next(&mut store).redraw);
        assert_eq!(app.ui(), Ui::KeyGenEntropy);

        // Tap Morse key 16 times (= 32 debounced press/release edges)
        let mut t = 2_000_000u64;
        for i in 0..16u64 {
            assert!(app.tick_morse(true, t).redraw);
            t += 45_000 + (i * 7_919) % 80_000;
            app.tick_morse(true, t);
            t += 15_000;
            assert!(app.tick_morse(false, t).redraw);
            t += 50_000 + (i * 11_317) % 90_000;
            app.tick_morse(false, t);
        }
        assert_eq!(app.keygen_events, 32);
        assert_eq!(app.ui(), Ui::KeyGenEntropy);
        // Now OK generates valid 12-word BIP39 mnemonic
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::KeyGenShow);
        assert!(bip39::verify_checksum_12(&app.keygen_words));

        // Walk through 12 words -> KeyGenVerify (2-word spot-check)
        for _ in 0..12 {
            app.handle_next(&mut store);
        }
        assert_eq!(app.ui(), Ui::KeyGenVerify);

        // Wrong pick stays on KeyGenVerify with wrong flag
        let right0 = app.keygen_verify_correct_cursor().unwrap();
        let wrong0 = (right0 + 1) % 3;
        while app.keygen_verify_cursor < wrong0 {
            app.handle_next(&mut store);
        }
        while app.keygen_verify_cursor > wrong0 {
            app.handle_back();
        }
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::KeyGenVerify);
        assert!(app.keygen_verify_wrong);

        // Correct picks for both steps -> KeyGenSave
        for _step in 0..2 {
            let target = app.keygen_verify_correct_cursor().unwrap();
            while app.keygen_verify_cursor < target {
                app.handle_next(&mut store);
            }
            while app.keygen_verify_cursor > target {
                app.handle_back();
            }
            app.handle_ok(&mut store);
        }
        assert_eq!(app.ui(), Ui::KeyGenSave);

        // Pick RAM only (index 1) -> added to app.keys, NOT saved to Flash store!
        app.handle_next(&mut store);
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::KeyDetail);
        assert_eq!(app.key_count(), 1);
        assert_eq!(store.main.len(), 0);
        assert_eq!(app.key_words().len(), 0);

        // Unlock ephemeral key and test High-Fee warning flow
        app.unlock_key_direct(0, "").unwrap();
        let sk = app.keys[0].derived.as_ref().unwrap().secrets[0];
        let own_key = LoadedKey::from_secret(sk, Network::Bitcoin).unwrap();
        let ext_key = LoadedKey::from_secret([0x42; 32], Network::Bitcoin).unwrap();

        // Back to Idle
        app.handle_back(); // Keys
        app.handle_back(); // Idle
        assert_eq!(app.ui(), Ui::Idle);

        let tx_json = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![TxInJson {
                outpoint_tx_id:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: AString::new(),
                script_sig_items: vec![],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(own_key.p2wpkh_script().as_bytes())),
                prev_amount: Some(1_000_000),
                sighash: None,
            }],
            out: vec![TxOutJson {
                amount: 800_000, // fee = 200,000 sat (20% and > 100k sat)
                script_pub_key: encode_hex(ext_key.p2tr_script().as_bytes()),
            }],
        };
        let raw_json = tx_json.to_minified_json().unwrap();
        app.inject_tx_bytes(raw_json.as_bytes());
        app.handle_ok(&mut store); // Review
        app.handle_next(&mut store); // Summary
        app.handle_next(&mut store); // ReviewOut(0)
        app.handle_next(&mut store); // HighFeeWarn!
        assert_eq!(app.ui(), Ui::HighFeeWarn);
        // OK must NOT sign on HighFeeWarn
        assert!(!app.handle_ok(&mut store).redraw);
        assert_eq!(app.ui(), Ui::HighFeeWarn);
        // NEXT advances to Confirm; BACK goes back to HighFeeWarn
        app.handle_next(&mut store);
        assert_eq!(app.ui(), Ui::Confirm);
        app.handle_back();
        assert_eq!(app.ui(), Ui::HighFeeWarn);

        // wipe_secrets removes the ephemeral RAM-only key completely
        app.wipe_secrets();
        assert_eq!(app.key_count(), 0);
    }

    #[test]
    fn end_to_end_two_pico_parallel_out_of_order_multisig_and_qr_reassembly() {
        use btcsigner_core::patch::{apply_sig_patch, SigPatch};
        use btcsigner_core::script::op_push_bytes;

        // Two independent Pico devices: Alice (key A) and Bob (key B), plus offline key C.
        let mut store_a = MemStore::new();
        let mut store_b = MemStore::new();
        let mut pico_a = App::new(&[]);
        let mut pico_b = App::new(&[]);

        let mn_a = abandon_indices();
        let mn_b = bip39::entropy_to_indices_12(&[0x5Au8; 16]);
        pico_a.add_mnemonic_indices(mn_a, &mut store_a).unwrap();
        pico_a.unlock_key_direct(0, "").unwrap();
        pico_b.add_mnemonic_indices(mn_b, &mut store_b).unwrap();
        pico_b.unlock_key_direct(0, "").unwrap();

        let key_a = LoadedKey::from_secret(
            pico_a.keys[0].derived.as_ref().unwrap().secrets[0],
            Network::Bitcoin,
        )
        .unwrap();
        let key_b = LoadedKey::from_secret(
            pico_b.keys[0].derived.as_ref().unwrap().secrets[0],
            Network::Bitcoin,
        )
        .unwrap();
        let key_c = LoadedKey::from_secret([0x33; 32], Network::Bitcoin).unwrap();

        // 2-of-3 P2WSH: OP_2 <pubA> <pubB> <pubC> OP_3 OP_CHECKMULTISIG
        let mut ws_bytes = vec![0x52];
        ws_bytes.extend(op_push_bytes(&key_a.compressed_pubkey_bytes()));
        ws_bytes.extend(op_push_bytes(&key_b.compressed_pubkey_bytes()));
        ws_bytes.extend(op_push_bytes(&key_c.compressed_pubkey_bytes()));
        ws_bytes.push(0x53);
        ws_bytes.push(0xae);
        let ws = ScriptBuf::from_bytes(ws_bytes.clone());
        let p2wsh_spk = ScriptBuf::new_p2wsh(&ws.wscript_hash());

        // Draft D0: slot 1 = @sig:pubA, slot 2 = @sig:pubB
        let draft = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![TxInJson {
                outpoint_tx_id:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: AString::new(),
                script_sig_items: vec![],
                witness: vec![
                    AString::new(),
                    alloc::format!("@sig:{}", key_a.compressed_pubkey_hex()),
                    alloc::format!("@sig:{}", key_b.compressed_pubkey_hex()),
                    encode_hex(&ws_bytes),
                ],
                prev_script_pub_key: Some(encode_hex(p2wsh_spk.as_bytes())),
                prev_amount: Some(1_000_000),
                sighash: None,
            }],
            out: vec![TxOutJson {
                amount: 990_000,
                script_pub_key: encode_hex(key_a.p2wpkh_script().as_bytes()),
            }],
        };
        let draft_json = draft.to_minified_json().unwrap();

        // Helper: drive a Pico through full 3-button review & sign, then reassemble its BTCP1 QR
        // chunks exactly like Android Helper (`MainActivity.kt`) does!
        let sign_and_scan_btcp1 = |pico: &mut App, store: &mut MemStore| -> AString {
            assert!(pico.inject_tx_bytes(draft_json.as_bytes()).redraw);
            assert_eq!(pico.ui(), Ui::Receiving);
            pico.handle_ok(store);
            assert_eq!(pico.ui(), Ui::Review);
            pico.handle_next(store);
            assert_eq!(pico.ui(), Ui::Summary);
            assert!(pico.review_is_partial);
            pico.handle_next(store);
            assert_eq!(pico.ui(), Ui::ReviewOut { idx: 0 });
            pico.handle_next(store);
            assert_eq!(pico.ui(), Ui::Confirm);
            let signed = pico.handle_ok(store);
            assert!(signed.signed_log.is_some());
            assert_eq!(pico.ui(), Ui::Signed);
            assert!(pico.signed_is_partial);
            assert!(pico.signed_use_patch);

            // Enter QR mode via OK (P1-5 fix: OK on PARTIAL SIGN opens QR instead of wiping!)
            pico.handle_ok(store);
            assert_eq!(pico.ui(), Ui::Qr);
            assert_eq!(pico.qr_total, 1, "1 @sig slot must fit in a single BTCP1 QR!");
            assert!(pico.signed_patch_text().is_some());

            let mut payload = String::<256>::new();
            qr::build_payload_with_magic(
                qr::QR_PATCH_MAGIC,
                &pico.signed_patch_raw,
                0,
                pico.qr_total,
                pico.signed_patch_sha.as_str(),
                &mut payload,
            );
            assert!(payload.starts_with("BTCP11/1/"));
            let parts: AVec<&str> = payload.as_str()["BTCP1".len()..].split('/').collect();
            assert_eq!(parts.len(), 4);
            let raw_bytes = parse_hex(parts[3]).unwrap();
            assert_eq!(qr::sha16(&raw_bytes).as_str(), parts[2]);
            alloc::format!("BTCP1:{}", parts[3])
        };

        // 1. Bob (second @sig slot!) signs FIRST on D0
        let btcp1_bob = sign_and_scan_btcp1(&mut pico_b, &mut store_b);

        // 2. Alice (first @sig slot!) signs in PARALLEL on the exact same D0
        let btcp1_alice = sign_and_scan_btcp1(&mut pico_a, &mut store_a);

        // 3. Host/Web merges Bob's patch FIRST -> partial (slot 2 filled, slot 1 still @sig:pubA)
        let after_bob = apply_sig_patch(&draft, &SigPatch::decode_text(&btcp1_bob).unwrap()).unwrap();
        assert!(!after_bob.complete);
        assert_eq!(after_bob.remaining_slots, 1);
        assert!(after_bob.tx_json.input[0].witness[1].starts_with("@sig:"));
        assert!(!after_bob.tx_json.input[0].witness[2].starts_with("@sig:"));

        // 4. Host/Web merges Alice's patch -> COMPLETE & produces broadcastable raw tx hex!
        let after_alice =
            apply_sig_patch(&after_bob.tx_json, &SigPatch::decode_text(&btcp1_alice).unwrap())
                .unwrap();
        assert!(after_alice.complete);
        assert_eq!(after_alice.remaining_slots, 0);
        assert!(after_alice.signed_hex.is_some());
        assert!(after_alice.txid.is_some());

        // 5. Tampering with output amount rejects the patch via tx_fp8
        let mut tampered = draft.clone();
        tampered.out[0].amount -= 1;
        assert!(apply_sig_patch(&tampered, &SigPatch::decode_text(&btcp1_bob).unwrap()).is_err());
    }

    #[test]
    fn format_batch_list_never_slices_numbers_and_counts_overflow() {
        assert_eq!(format_batch_list("Bad:  ", &[], 24).as_str(), "Bad:  none");
        assert_eq!(
            format_batch_list("Bad:  ", &[3, 5, 7], 24).as_str(),
            "Bad:  3,5,7"
        );
        let many: [u8; 15] = [1, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 27];
        let s = format_batch_list("Miss: ", &many, 24);
        assert!(s.len() <= 24, "len {} > 24: {s}", s.len());
        assert!(s.ends_with(" +8"), "expected +8 suffix, got: {s}");
        assert_eq!(s.as_str(), "Miss: 1,2,4,6,8,10,12 +8");

        // 3-digit batch numbers must never be clipped mid-number
        let big: [u8; 6] = [100, 132, 188, 205, 240, 255];
        let s2 = format_batch_list("Bad:  ", &big, 24);
        assert!(s2.len() <= 24, "len {} > 24: {s2}", s2.len());
        assert_eq!(s2.as_str(), "Bad:  100,132,188,205 +2");
    }

    #[test]
    fn locktime_warn_and_no_unlocked_key_early_block() {
        assert_eq!(format_unix_utc_date(1_999_999_999).as_str(), "2033-05-18 UTC");
        assert_eq!(format_unix_utc_date(1_700_000_000).as_str(), "2023-11-14 UTC");

        let mut store = MemStore::new();
        let mut app = App::new(&[]);
        app.add_mnemonic_indices(abandon_indices(), &mut store)
            .unwrap();

        let seed = bip39::mnemonic_to_seed(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "",
        );
        let d = DerivedKey::derive(&seed, Network::Bitcoin, Coordinates::default()).unwrap();
        let own_key = LoadedKey::from_secret(d.secrets[0], Network::Bitcoin).unwrap();
        let ext_key = LoadedKey::from_secret([0x42; 32], Network::Bitcoin).unwrap();

        let tx_json = TxJson {
            version: 2,
            lock_time: 1_999_999_999,
            input: vec![TxInJson {
                outpoint_tx_id:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                outpoint_index: 0,
                sequence: 0xffff_fffe,
                script_sig: AString::new(),
                script_sig_items: vec![],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(own_key.p2wpkh_script().as_bytes())),
                prev_amount: Some(1_000_000),
                sighash: None,
            }],
            out: vec![TxOutJson {
                amount: 990_000,
                script_pub_key: encode_hex(ext_key.p2tr_script().as_bytes()),
            }],
        };
        let raw_json = tx_json.to_minified_json().unwrap();

        // With 0 unlocked keys, Summary blocks NEXT and OK jumps straight to Keys!
        app.inject_tx_bytes(raw_json.as_bytes());
        app.handle_ok(&mut store); // Review
        app.handle_next(&mut store); // Summary
        assert_eq!(app.ui(), Ui::Summary);
        assert!(!app.handle_next(&mut store).redraw);
        assert_eq!(app.ui(), Ui::Summary);
        assert!(app.handle_ok(&mut store).redraw);
        assert_eq!(app.ui(), Ui::Keys);

        // Unlock key and re-inject: Summary -> LockTimeWarn -> ReviewOut(0) -> Confirm
        app.unlock_key_direct(0, "").unwrap();
        app.handle_back(); // Idle
        app.inject_tx_bytes(raw_json.as_bytes());
        app.handle_ok(&mut store); // Review
        app.handle_next(&mut store); // Summary
        app.handle_next(&mut store); // LockTimeWarn!
        assert_eq!(app.ui(), Ui::LockTimeWarn);
        // OK does not sign on LockTimeWarn
        assert!(!app.handle_ok(&mut store).redraw);
        app.handle_next(&mut store);
        assert_eq!(app.ui(), Ui::ReviewOut { idx: 0 });
        app.handle_back();
        assert_eq!(app.ui(), Ui::LockTimeWarn);
        app.handle_back();
        assert_eq!(app.ui(), Ui::Summary);
    }

    #[test]
    fn arcade_submenu_launches_all_games_and_respects_auto_lock() {
        let mut store = MemStore::new();
        let mut app = App::new(&[]);
        app.feed_entropy(b"keygen-only-secret-entropy-seed-01");
        let keygen_pool_snapshot = app.entropy_pool;
        let health_snapshot = app.hw_entropy_health();

        // Feed dedicated Arcade entropy pool and verify KeyGen pool & health stay untouched
        app.feed_arcade_entropy(b"arcade-test-entropy-seed-bytes-01");
        app.feed_arcade_adc_entropy(&[100, 200, 300, 400, 500]);
        assert_eq!(app.entropy_pool, keygen_pool_snapshot);
        assert_eq!(app.hw_entropy_health(), health_snapshot);
        assert_ne!(app.arcade_entropy, [0u8; 32]);
        assert_ne!(app.arcade_entropy, app.entropy_pool);

        // Enter Tools via long-press BACK on Idle
        app.poll_buttons(true, false, false, 100_000, &mut store);
        app.poll_buttons(true, false, false, 950_000, &mut store);
        app.poll_buttons(false, false, false, 1_000_000, &mut store);
        assert_eq!(app.ui(), Ui::Tools);

        // Navigate to Arcade (index 9) and open submenu
        for _ in 0..9 {
            app.handle_next(&mut store);
        }
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::Arcade);

        // Open and exit every single game/toy in Arcade (0..ARCADE_ITEMS)
        let mut t = 1_100_000u64;
        for idx in 0..ARCADE_ITEMS {
            assert_eq!(app.arcade.cursor, idx);
            app.handle_ok(&mut store);
            assert_eq!(app.ui(), Ui::ArcadeGame);
            // Trigger an action + advance a couple ticks to verify zero panics
            app.tick_idle(t);
            t += 60_000;
            app.tick_idle(t);
            // Exit cleanly back to Arcade (Ready screen BACK always exits)
            app.handle_back();
            assert_eq!(app.ui(), Ui::Arcade, "game #{idx} failed to exit on BACK");
            if idx + 1 < ARCADE_ITEMS {
                app.handle_next(&mut store);
            }
        }

        // Open Dino Run (#0), start with Morse key, advance, verify score & auto-lock
        for _ in 0..(ARCADE_ITEMS - 1) {
            app.handle_back();
        }
        assert_eq!(app.arcade.cursor, 0);
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::ArcadeGame);
        assert!(app.tick_morse(true, t + 50_000).redraw);
        app.tick_morse(false, t + 100_000);
        t += 100_000;
        app.tick_idle(t);
        for _ in 0..10 {
            t += crate::dino::FRAME_MICROS;
            assert!(app.tick_idle(t).redraw);
        }
        // Exit back to Arcade -> session high score is recorded!
        app.handle_back();
        assert_eq!(app.ui(), Ui::Arcade);
        assert!(app.arcade.high_score(0) > 0);

        // Re-enter Entropy Oracle (#7) -> uses dedicated arcade entropy, NOT keygen needs_entropy()
        for _ in 0..7 {
            app.handle_next(&mut store);
        }
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::ArcadeGame);
        assert!(!app.needs_entropy());
        assert!(app.needs_arcade_entropy());
        app.handle_ok(&mut store); // trigger a roll
        assert_eq!(app.entropy_pool, keygen_pool_snapshot);

        // Auto-lock still fires and wipes keygen pool + closes arcade game!
        let lock_res = app.tick_idle(t + AUTO_LOCK_MICROS + 100_000);
        assert_eq!(app.ui(), Ui::Idle);
        assert!(app.is_screen_off());
        assert_eq!(lock_res.display_power, Some(false));
        assert!(app.arcade.active_game().is_none());
    }
}
