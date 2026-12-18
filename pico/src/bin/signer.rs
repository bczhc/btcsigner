//! Offline Bitcoin signer.
//!
//! Receives the unsigned transaction over IR (GP5), shows a summary + SHA-256,
//! signs every matching input with the unlocked keys, and outputs the signed
//! transaction via QR chunks (and defmt `info!` over SWD). USB is completely
//! disabled during normal operation (only GP4 enters RP2040 BOOTSEL for flashing).
//!
//! Key manager: holds up to MAX_KEYS BIP39 mnemonics in the last flash sector.
//! A key is added by tapping a 12-word BIP39 mnemonic on the Morse key (GP9,
//! straight key, WPM 20). On boot every key starts locked; selecting a key in
//! the key manager prompts for its BIP39 passphrase to derive the private key
//! into RAM (never persisted to flash).
//!
//! Buttons (active-low, pull-up):
//!   GP1 = back / cancel
//!   GP2 = confirm / OK (middle)
//!   GP3 = next / cycle
//!   GP4 = reset into BOOTSEL

#![no_std]
#![no_main]

extern crate alloc;

use core::fmt::Write as _;

use bitcoin::consensus::encode::serialize;
use bitcoin::{EcdsaSighashType, Network};
use defmt::info;
use embassy_executor::Spawner;
use embassy_rp::bind_interrupts;
use embassy_rp::gpio::{Input, Pull};
use embassy_rp::i2c::{self, I2c, InterruptHandler as I2cInterruptHandler};
use embassy_rp::peripherals::I2C1;
use embassy_time::{Instant, Timer};
use embedded_alloc::LlffHeap as Heap;
use heapless::{String, Vec};
use alloc::string::String as AString;
use alloc::vec::Vec as AVec;
use sha2::{Digest, Sha256};
use ssd1306_async::i2c_interface::I2CDisplayInterface;
use ssd1306_async::prelude::*;
use {defmt_rtt as _, panic_probe as _};

use btcsigner_pico::bip39;
use btcsigner_pico::debouncer::{Action, Debouncer};
use btcsigner_pico::display::{draw, I2cBus, Oled};
use btcsigner_pico::error::{Error, Result};
use btcsigner_pico::frame_rx::{FrameRx, Verify};
use btcsigner_pico::key::LoadedKey;
use btcsigner_pico::keyer::{KeyEvent, Keyer, KeyerMode};
use btcsigner_pico::model::TxJson;
use btcsigner_pico::morse;
use btcsigner_pico::qr;
use embassy_rp::flash::Flash;
use btcsigner_pico::sign;
use btcsigner_pico::storage::{self, BlockingFlash, MAX_KEYS};
use btcsigner_pico::wordlist;

const WPM: f64 = 20.0;
const MNEMONIC_WORDS: u8 = 12;
const LONG_PRESS_MICROS: u64 = 800_000;
const MAX_PASSPHRASE: usize = 128;

#[global_allocator]
static HEAP: Heap = Heap::empty();

bind_interrupts!(struct Irqs {
    I2C1_IRQ => I2cInterruptHandler<I2C1>;
});

#[derive(PartialEq, Clone, Copy)]
enum Ui {
    Idle,
    Receiving,
    Review,
    Summary,
    SighashWarn,
    Confirm,
    Done,
    Signed,
    Qr,
    Keys,
    KeyDetail,
    KeyInfo,
    UnlockKey,
    KeyConfirm,
    AddingKey,
    BadMnemonic,
}

const KEY_MENU_ITEMS: usize = 6; // P2WPKH, P2TR, P2PKH, PubKey, rekey, delete

struct DerivedKey {
    secret: [u8; 32],
    p2wpkh: String<64>,
    p2tr: String<64>,
    p2pkh: String<40>,
    pubkey: String<68>,
}

impl DerivedKey {
    fn from_secret(secret: [u8; 32], network: Network) -> Result<Self> {
        let lk = LoadedKey::from_secret(secret, network)?;
        let mut p2wpkh = String::<64>::new();
        write!(&mut p2wpkh, "{}", lk.p2wpkh_address().expect("compressed")).unwrap();
        let mut p2tr = String::<64>::new();
        write!(&mut p2tr, "{}", lk.p2tr_address().expect("compressed")).unwrap();
        let mut p2pkh = String::<40>::new();
        write!(&mut p2pkh, "{}", lk.p2pkh_address()).unwrap();
        let mut pubkey = String::<68>::new();
        pubkey.push_str(lk.compressed_pubkey_hex().as_str()).unwrap();
        Ok(Self {
            secret,
            p2wpkh,
            p2tr,
            p2pkh,
            pubkey,
        })
    }
}

struct KeyEntry {
    words: [u16; 12],
    label: String<24>,
    derived: Option<DerivedKey>,
}

impl KeyEntry {
    fn from_words(words: [u16; 12]) -> Self {
        let mut label = String::<24>::new();
        let w0 = wordlist::index_to_word(words[0]).unwrap();
        let w1 = wordlist::index_to_word(words[1]).unwrap();
        label.push_str(w0).unwrap();
        label.push(' ').unwrap();
        label.push_str(w1).unwrap();
        Self {
            words,
            label,
            derived: None,
        }
    }

    fn clear_derived(&mut self) {
        if let Some(mut d) = self.derived.take() {
            zeroize_bytes(&mut d.secret);
        }
    }
}

struct App {
    ui: Ui,
    rx: FrameRx,
    keys: Vec<KeyEntry, MAX_KEYS>,
    key_cursor: usize,
    key_menu_cursor: usize,
    key_info_kind: u8,
    key_info_qr: bool,
    confirm_count: u8,
    network: Network,
    review_in: String<32>,
    review_out: String<32>,
    review_fee: String<32>,
    review_sha: String<24>,
    review_in_count: usize,
    review_out_count: usize,
    review_sign: usize,
    review_script: usize,
    review_keep: usize,
    review_unrec: usize,
    review_non_all_sh: usize,
    review_sh_l1: String<32>,
    review_sh_l2: String<32>,
    signed_raw: AVec<u8>,
    signed_sha: String<16>,
    txid: String<64>,
    qr_total: usize,
    qr_index: usize,
    morse_keyer: Keyer,
    morse_deb: Debouncer,
    seq: String<16>,
    seq_overflow: bool,
    words: Vec<String<32>, 12>,
    idx: u8,
    passphrase: String<MAX_PASSPHRASE>,
}

impl App {
    fn new() -> Self {
        Self {
            ui: Ui::Idle,
            rx: FrameRx::new(),
            keys: Vec::new(),
            key_cursor: 0,
            key_menu_cursor: 0,
            key_info_kind: 0,
            key_info_qr: false,
            confirm_count: 0,
            network: Network::Bitcoin,
            review_in: String::new(),
            review_out: String::new(),
            review_fee: String::new(),
            review_sha: String::new(),
            review_in_count: 0,
            review_out_count: 0,
            review_sign: 0,
            review_script: 0,
            review_keep: 0,
            review_unrec: 0,
            review_non_all_sh: 0,
            review_sh_l1: String::new(),
            review_sh_l2: String::new(),
            signed_raw: AVec::new(),
            signed_sha: String::new(),
            txid: String::new(),
            qr_total: 0,
            qr_index: 0,
            morse_keyer: Keyer::new(WPM, KeyerMode::Straight),
            morse_deb: Debouncer::new(),
            seq: String::new(),
            seq_overflow: false,
            words: Vec::new(),
            idx: 0,
            passphrase: String::new(),
        }
    }

    fn reset_morse(&mut self) {
        self.morse_keyer = Keyer::new(WPM, KeyerMode::Straight);
        self.morse_deb = Debouncer::new();
        self.seq.clear();
        self.seq_overflow = false;
        self.words.clear();
        for _ in 0..MNEMONIC_WORDS as usize {
            self.words.push(String::new()).unwrap();
        }
        self.idx = 0;
    }

    fn reset_passphrase(&mut self) {
        self.morse_keyer = Keyer::new(WPM, KeyerMode::Straight);
        self.morse_deb = Debouncer::new();
        self.seq.clear();
        self.seq_overflow = false;
        zeroize_string(&mut self.passphrase);
    }

    fn unlocked_count(&self) -> usize {
        self.keys.iter().filter(|k| k.derived.is_some()).count()
    }

    fn wipe_secrets(&mut self) {
        for k in self.keys.iter_mut() {
            k.clear_derived();
        }
        zeroize_string(&mut self.passphrase);
        zeroize_bytes(&mut self.signed_raw);
        self.signed_raw.clear();
    }

    fn recompute_addresses(&mut self) {
        let net = self.network;
        for k in self.keys.iter_mut() {
            if let Some(d) = k.derived.as_mut() {
                if let Ok(updated) = DerivedKey::from_secret(d.secret, net) {
                    *d = updated;
                }
            }
        }
    }

    fn toggle_network(&mut self) {
        self.network = if self.network == Network::Bitcoin {
            Network::Testnet4
        } else {
            Network::Bitcoin
        };
        self.recompute_addresses();
    }

    async fn handle_ok(&mut self, display: &mut Oled) {
        match self.ui {
            Ui::Idle => {}
            Ui::Review => {}
            Ui::Summary => {}
            Ui::SighashWarn => {}
            Ui::Receiving => match self.rx.verify() {
                Verify::Ok { .. } => match build_review(&self.rx, &self.keys, self.network) {
                    Ok(r) => {
                        self.review_in = r.in_s;
                        self.review_out = r.out_s;
                        self.review_fee = r.fee_s;
                        self.review_sha = r.sha_s;
                        self.review_in_count = r.in_count;
                        self.review_out_count = r.out_count;
                        self.review_sign = r.sign_count;
                        self.review_script = r.script_count;
                        self.review_keep = r.keep_count;
                        self.review_unrec = r.unrec_count;
                        self.review_non_all_sh = r.non_all_sh_count;
                        self.review_sh_l1 = r.sh_l1;
                        self.review_sh_l2 = r.sh_l2;
                        self.ui = Ui::Review;
                        self.draw_review(display).await;
                    }
                    Err(e) => {
                        self.ui = Ui::Done;
                        draw(display, &["bad tx", e.as_str(), "OK=back"]).await;
                    }
                },
                Verify::Errors { bad, missing } => {
                    draw_errors(display, &bad, &missing).await;
                }
            },
            Ui::Confirm => match do_sign(&self.rx, &self.keys, self.network) {
                Ok((raw, hex, txid)) => {
                    info!("signed: {}", hex.as_str());
                    info!("txid: {}", txid.as_str());
                    self.signed_raw = raw;
                    self.signed_sha = qr::sha16(&self.signed_raw);
                    self.txid = txid;
                    self.qr_total = qr::chunk_count(self.signed_raw.len());
                    self.qr_index = 0;
                    self.ui = Ui::Signed;
                    self.draw_signed(display).await;
                }
                Err(e) => {
                    self.ui = Ui::Done;
                    draw(display, &["sign failed", e.as_str(), "OK=back"]).await;
                }
            },
            Ui::Signed => {
                self.rx.reset();
                self.signed_raw = AVec::new();
                self.ui = Ui::Idle;
                draw_idle(display, self.network, self.keys.len(), self.unlocked_count()).await;
            }
            Ui::Qr => {
                self.rx.reset();
                self.signed_raw = AVec::new();
                self.ui = Ui::Idle;
                draw_idle(display, self.network, self.keys.len(), self.unlocked_count()).await;
            }
            Ui::Done => {
                self.rx.reset();
                self.ui = Ui::Idle;
                draw_idle(display, self.network, self.keys.len(), self.unlocked_count()).await;
            }
            Ui::Keys => {
                if self.key_cursor == self.keys.len() {
                    // "+ add" entry selected.
                    if self.keys.len() >= MAX_KEYS {
                        self.ui = Ui::Done;
                        draw(display, &["key list full", "", "OK=back"]).await;
                    } else {
                        self.reset_morse();
                        self.ui = Ui::AddingKey;
                        self.draw_adding(display).await;
                    }
                } else {
                    self.key_menu_cursor = 0;
                    self.ui = Ui::KeyDetail;
                    self.draw_key_detail(display).await;
                }
            }
            Ui::KeyDetail => {
                if self.keys[self.key_cursor].derived.is_none() {
                    self.reset_passphrase();
                    self.ui = Ui::UnlockKey;
                    self.draw_unlock(display).await;
                } else {
                    match self.key_menu_cursor {
                        0..=3 => {
                            self.key_info_kind = self.key_menu_cursor as u8;
                            self.key_info_qr = false;
                            self.ui = Ui::KeyInfo;
                            self.draw_key_info(display).await;
                        }
                        4 => {
                            self.reset_passphrase();
                            self.ui = Ui::UnlockKey;
                            self.draw_unlock(display).await;
                        }
                        5 => {
                            self.confirm_count = 3;
                            self.ui = Ui::KeyConfirm;
                            self.draw_confirm_delete(display).await;
                        }
                        _ => {}
                    }
                }
            }
            Ui::KeyInfo => {
                self.key_info_qr = !self.key_info_qr;
                self.draw_key_info(display).await;
            }
            Ui::UnlockKey => {
                // Commit any pending Morse character before deriving? No — only
                // committed chars in `self.passphrase` are used, matching AddingKey.
                draw(display, &["computing...", "", "", ""]).await;
                let mut mn = String::<128>::new();
                let ok_mn = wordlist::format_mnemonic(&self.keys[self.key_cursor].words, &mut mn);
                if !ok_mn {
                    zeroize_string(&mut mn);
                    self.reset_passphrase();
                    self.ui = Ui::Done;
                    draw(display, &["bad mnemonic", "", "OK=back"]).await;
                    return;
                }
                let mut seed = bip39::mnemonic_to_seed(&mn, self.passphrase.as_str());
                zeroize_string(&mut mn);
                self.reset_passphrase();

                let mut secret = [0u8; 32];
                secret.copy_from_slice(&seed[..32]);
                zeroize_bytes(&mut seed);

                match DerivedKey::from_secret(secret, self.network) {
                    Ok(derived) => {
                        self.keys[self.key_cursor].clear_derived();
                        self.keys[self.key_cursor].derived = Some(derived);
                        self.key_menu_cursor = 0;
                        self.ui = Ui::KeyDetail;
                        self.draw_key_detail(display).await;
                    }
                    Err(_) => {
                        zeroize_bytes(&mut secret);
                        self.ui = Ui::Done;
                        draw(display, &["bad key", "", "OK=back"]).await;
                    }
                }
            }
            Ui::KeyConfirm => {}
            Ui::AddingKey => {}
            Ui::BadMnemonic => {}
        }
    }

    async fn handle_back(&mut self, display: &mut Oled) {
        match self.ui {
            Ui::Receiving | Ui::Review => {
                self.rx.reset();
                self.ui = Ui::Idle;
                draw_idle(display, self.network, self.keys.len(), self.unlocked_count()).await;
            }
            Ui::Summary => {
                self.ui = Ui::Review;
                self.draw_review(display).await;
            }
            Ui::SighashWarn => {
                self.ui = Ui::Summary;
                self.draw_summary(display).await;
            }
            Ui::Confirm => {
                if self.review_non_all_sh > 0 {
                    self.ui = Ui::SighashWarn;
                    self.draw_sighash_warn(display).await;
                } else {
                    self.ui = Ui::Summary;
                    self.draw_summary(display).await;
                }
            }
            Ui::Signed => {
                self.rx.reset();
                self.signed_raw = AVec::new();
                self.ui = Ui::Idle;
                draw_idle(display, self.network, self.keys.len(), self.unlocked_count()).await;
            }
            Ui::Qr => {
                if self.qr_index > 0 {
                    self.qr_index -= 1;
                    self.draw_qr(display).await;
                } else {
                    self.ui = Ui::Signed;
                    self.draw_signed(display).await;
                }
            }
            Ui::AddingKey => {
                if self.idx == 0 {
                    self.reset_morse();
                    self.ui = Ui::Keys;
                    self.draw_keys(display).await;
                } else {
                    self.idx -= 1;
                    self.seq.clear();
                    self.seq_overflow = false;
                    self.draw_adding(display).await;
                }
            }
            Ui::BadMnemonic => {
                // Keep all 12 entered words so the user can step back and fix typos.
                self.seq.clear();
                self.seq_overflow = false;
                self.ui = Ui::AddingKey;
                self.draw_adding(display).await;
            }
            Ui::Keys => {
                if self.key_cursor > 0 {
                    self.key_cursor -= 1;
                    self.draw_keys(display).await;
                } else {
                    self.ui = Ui::Idle;
                    draw_idle(display, self.network, self.keys.len(), self.unlocked_count()).await;
                }
            }
            Ui::KeyDetail => {
                if self.keys[self.key_cursor].derived.is_some() && self.key_menu_cursor > 0 {
                    self.key_menu_cursor -= 1;
                    self.draw_key_detail(display).await;
                } else {
                    self.ui = Ui::Keys;
                    self.draw_keys(display).await;
                }
            }
            Ui::KeyInfo => {
                self.ui = Ui::KeyDetail;
                self.draw_key_detail(display).await;
            }
            Ui::UnlockKey => {
                self.reset_passphrase();
                self.ui = Ui::KeyDetail;
                self.draw_key_detail(display).await;
            }
            Ui::KeyConfirm => {
                self.ui = Ui::KeyDetail;
                self.draw_key_detail(display).await;
            }
            _ => {}
        }
    }

    async fn handle_next(&mut self, display: &mut Oled, flash: &mut BlockingFlash<'_>) {
        match self.ui {
            Ui::Idle => {
                self.ui = Ui::Keys;
                self.draw_keys(display).await;
            }
            Ui::Review => {
                self.ui = Ui::Summary;
                self.draw_summary(display).await;
            }
            Ui::Summary => {
                if self.review_non_all_sh > 0 {
                    self.ui = Ui::SighashWarn;
                    self.draw_sighash_warn(display).await;
                } else {
                    self.ui = Ui::Confirm;
                    self.draw_confirm(display).await;
                }
            }
            Ui::SighashWarn => {
                self.ui = Ui::Confirm;
                self.draw_confirm(display).await;
            }
            Ui::Signed => {
                self.qr_index = 0;
                self.ui = Ui::Qr;
                self.draw_qr(display).await;
            }
            Ui::Qr => {
                if self.qr_index + 1 < self.qr_total {
                    self.qr_index += 1;
                    self.draw_qr(display).await;
                }
            }
            Ui::Keys => {
                if self.key_cursor < self.keys.len() {
                    self.key_cursor += 1;
                }
                self.draw_keys(display).await;
            }
            Ui::KeyDetail => {
                if self.keys[self.key_cursor].derived.is_some() {
                    if self.key_menu_cursor + 1 < KEY_MENU_ITEMS {
                        self.key_menu_cursor += 1;
                    }
                    self.draw_key_detail(display).await;
                } else {
                    self.confirm_count = 3;
                    self.ui = Ui::KeyConfirm;
                    self.draw_confirm_delete(display).await;
                }
            }
            Ui::KeyInfo => {
                self.key_info_kind = (self.key_info_kind + 1) % 4;
                self.key_menu_cursor = self.key_info_kind as usize;
                self.draw_key_info(display).await;
            }
            Ui::KeyConfirm => {
                self.confirm_count -= 1;
                if self.confirm_count == 0 {
                    let mut all_words = Vec::<[u16; 12], MAX_KEYS>::new();
                    for (i, k) in self.keys.iter().enumerate() {
                        if i != self.key_cursor {
                            all_words.push(k.words).unwrap();
                        }
                    }
                    if storage::save_keys(flash, &all_words).is_err() {
                        self.ui = Ui::Done;
                        draw(display, &["flash save failed", "", "OK=back"]).await;
                        return;
                    }
                    self.keys[self.key_cursor].clear_derived();
                    self.keys.remove(self.key_cursor);
                    if self.key_cursor > self.keys.len() {
                        self.key_cursor = self.keys.len();
                    }
                    self.ui = Ui::Keys;
                    self.draw_keys(display).await;
                } else {
                    self.draw_confirm_delete(display).await;
                }
            }
            Ui::AddingKey => {
                if !self.finalize_word() {
                    return;
                }
                if self.idx == MNEMONIC_WORDS - 1 {
                    let mut indices = [0u16; 12];
                    for (i, w) in self.words.iter().enumerate() {
                        match wordlist::word_to_index(w.as_str()) {
                            Some(idx) => indices[i] = idx,
                            None => {
                                self.ui = Ui::BadMnemonic;
                                draw(display, &["bad word", "check 12 words", "", "BACK=edit"]).await;
                                return;
                            }
                        }
                    }
                    if !bip39::verify_checksum_12(&indices) {
                        self.ui = Ui::BadMnemonic;
                        draw(display, &["bad checksum", "check 12 words", "", "BACK=edit"]).await;
                        return;
                    }
                    let mut all_words = Vec::<[u16; 12], MAX_KEYS>::new();
                    for k in self.keys.iter() {
                        all_words.push(k.words).unwrap();
                    }
                    all_words.push(indices).unwrap();
                    if storage::save_keys(flash, &all_words).is_err() {
                        self.ui = Ui::Done;
                        draw(display, &["flash save failed", "", "OK=back"]).await;
                        return;
                    }
                    self.keys
                        .push(KeyEntry::from_words(indices))
                        .ok()
                        .expect("keys vec full");
                    self.reset_morse();
                    self.key_cursor = self.keys.len() - 1;
                    self.ui = Ui::Keys;
                    self.draw_keys(display).await;
                } else {
                    self.idx += 1;
                    self.seq.clear();
                    self.seq_overflow = false;
                    self.draw_adding(display).await;
                }
            }
            _ => {}
        }
    }

    async fn tick_morse(&mut self, pressed: bool, now: u64, display: &mut Oled) {
        if let Some(action) = self.morse_deb.poll(now, pressed) {
            match action {
                Action::Down => self.morse_keyer.set_dit(true, now),
                Action::Up => self.morse_keyer.set_dit(false, now),
            }
        }
        for ev in self.morse_keyer.tick(now) {
            match ev {
                KeyEvent::Dit => {
                    if self.seq.push('.').is_err() {
                        self.seq_overflow = true;
                    }
                    self.draw_adding(display).await;
                }
                KeyEvent::Dah => {
                    if self.seq.push('-').is_err() {
                        self.seq_overflow = true;
                    }
                    self.draw_adding(display).await;
                }
                KeyEvent::CharSpace | KeyEvent::WordSpace => {
                    if !self.seq_overflow {
                        match self.seq.as_str() {
                            "----" => {
                                let _ = self.words[self.idx as usize].pop();
                            }
                            "........" => {
                                self.words[self.idx as usize].clear();
                            }
                            _ => {
                                if let Some(c) = morse::lookup(self.seq.as_str()) {
                                    if c.is_ascii_digit() {
                                        // number = select a candidate to complete the word
                                        let n = (c as u8 - b'0') as usize;
                                        if n >= 1 {
                                            let mut cands: Vec<&str, 4> = Vec::new();
                                            wordlist::candidates(
                                                self.words[self.idx as usize].as_str(),
                                                &mut cands,
                                            );
                                            if let Some(w) = cands.get(n - 1).copied() {
                                                self.words[self.idx as usize].clear();
                                                self.words[self.idx as usize].push_str(w).unwrap();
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
                    self.draw_adding(display).await;
                }
                KeyEvent::KeyOn | KeyEvent::KeyOff => {}
            }
        }
    }

    async fn tick_passphrase(&mut self, pressed: bool, now: u64, display: &mut Oled) {
        if let Some(action) = self.morse_deb.poll(now, pressed) {
            match action {
                Action::Down => self.morse_keyer.set_dit(true, now),
                Action::Up => self.morse_keyer.set_dit(false, now),
            }
        }
        for ev in self.morse_keyer.tick(now) {
            match ev {
                KeyEvent::Dit => {
                    if self.seq.push('.').is_err() {
                        self.seq_overflow = true;
                    }
                    self.draw_unlock(display).await;
                }
                KeyEvent::Dah => {
                    if self.seq.push('-').is_err() {
                        self.seq_overflow = true;
                    }
                    self.draw_unlock(display).await;
                }
                KeyEvent::CharSpace | KeyEvent::WordSpace => {
                    if !self.seq_overflow {
                        match self.seq.as_str() {
                            "----" => {
                                let _ = self.passphrase.pop();
                            }
                            "........" => {
                                zeroize_string(&mut self.passphrase);
                            }
                            _ => {
                                if let Some(c) = morse::lookup(self.seq.as_str()) {
                                    // Capacity is shown in `draw_unlock` (FULL when at MAX_PASSPHRASE).
                                    let _ = self.passphrase.push(c);
                                }
                            }
                        }
                    }
                    self.seq.clear();
                    self.seq_overflow = false;
                    self.draw_unlock(display).await;
                }
                KeyEvent::KeyOn | KeyEvent::KeyOff => {}
            }
        }
    }

    async fn draw_unlock(&self, display: &mut Oled) {
        let mut l0: String<24> = String::new();
        write!(&mut l0, "passphrase (key {})", self.key_cursor + 1).unwrap();

        let mut l1: String<32> = String::new();
        if self.passphrase.is_empty() && self.seq.is_empty() {
            l1.push_str("type or OK=empty").unwrap();
        } else {
            // Keep the tail visible on the 21-char OLED line alongside active Morse dots/dashes.
            let p = self.passphrase.as_str();
            let max_p = if self.seq.is_empty() {
                21
            } else {
                20usize.saturating_sub(self.seq.len())
            };
            let shown = if p.len() > max_p {
                &p[p.len() - max_p..]
            } else {
                p
            };
            if self.seq.is_empty() {
                l1.push_str(shown).unwrap();
            } else if shown.is_empty() {
                l1.push_str(self.seq.as_str()).unwrap();
            } else {
                write!(&mut l1, "{} {}", shown, self.seq).unwrap();
            }
        }

        let mut l2: String<24> = String::new();
        if self.passphrase.is_empty() {
            l2.push_str("len: 0 (empty ok)").unwrap();
        } else if self.passphrase.len() >= MAX_PASSPHRASE {
            write!(&mut l2, "len: {}/{} FULL", self.passphrase.len(), MAX_PASSPHRASE).unwrap();
        } else {
            write!(&mut l2, "len: {}/{}", self.passphrase.len(), MAX_PASSPHRASE).unwrap();
        }

        draw(display, &[l0.as_str(), l1.as_str(), l2.as_str(), "OK=done  BACK=cancel"]).await;
    }

    /// Finalize the current word, using candidate #1 if the buffer isn't a valid
    /// word. Returns false when there is nothing to commit (empty buffer, or a
    /// partial word with no candidates).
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
        match cands.get(0).copied() {
            Some(w) => {
                self.words[idx].clear();
                self.words[idx].push_str(w).unwrap();
                true
            }
            None => false,
        }
    }

    async fn draw_adding(&self, display: &mut Oled) {
        let cur = &self.words[self.idx as usize];
        let mut cands: Vec<&str, 4> = Vec::new();
        if !cur.is_empty() {
            wordlist::candidates(cur.as_str(), &mut cands);
        }

        let mut l0: String<24> = String::new();
        write!(&mut l0, "word {}/{}", self.idx + 1, MNEMONIC_WORDS).unwrap();

        let mut l1: String<64> = String::new();
        if cur.is_empty() {
            if self.seq.is_empty() {
                l1.push_str("type word").unwrap();
            } else {
                write!(&mut l1, "{}", self.seq).unwrap();
            }
        } else {
            write!(&mut l1, "{} {}", cur, self.seq).unwrap();
        }

        let mut c12: String<32> = String::new();
        let mut c34: String<32> = String::new();
        if let Some(c) = cands.get(0).copied() {
            write!(&mut c12, "1 {c}").unwrap();
        }
        if let Some(c) = cands.get(1).copied() {
            write!(&mut c12, "  2 {c}").unwrap();
        }
        if let Some(c) = cands.get(2).copied() {
            write!(&mut c34, "3 {c}").unwrap();
        }
        if let Some(c) = cands.get(3).copied() {
            write!(&mut c34, "  4 {c}").unwrap();
        }

        draw(display, &[l0.as_str(), l1.as_str(), c12.as_str(), c34.as_str()]).await;
    }

    async fn draw_review(&self, display: &mut Oled) {
        draw(display, &[
            "sha256",
            self.review_sha.as_str(),
            "NEXT=summary",
            "BACK=cancel",
        ]).await;
    }

    async fn draw_summary(&self, display: &mut Oled) {
        let mut l0 = String::<32>::new();
        write!(&mut l0, "in {}  out {}", self.review_in_count, self.review_out_count).unwrap();
        let mut l1 = String::<32>::new();
        let mut l2 = String::<32>::new();
        if self.review_script > 0 {
            write!(&mut l1, "sign {} ({} scr)", self.review_sign, self.review_script).unwrap();
            write!(&mut l2, "keep {}  no-key {}", self.review_keep, self.review_unrec).unwrap();
        } else {
            write!(&mut l1, "sign {}  keep {}", self.review_sign, self.review_keep).unwrap();
            write!(&mut l2, "no-key {}", self.review_unrec).unwrap();
        }
        let l3 = if self.review_non_all_sh > 0 {
            "NEXT=!sighash  BACK"
        } else {
            "NEXT=amounts  BACK"
        };
        draw(display, &[l0.as_str(), l1.as_str(), l2.as_str(), l3]).await;
    }

    async fn draw_sighash_warn(&self, display: &mut Oled) {
        draw(display, &[
            "! NON-ALL SIGHASH !",
            self.review_sh_l1.as_str(),
            self.review_sh_l2.as_str(),
            "NEXT=amounts  BACK",
        ]).await;
    }

    async fn draw_confirm(&self, display: &mut Oled) {
        draw(display, &[
            self.review_in.as_str(),
            self.review_out.as_str(),
            self.review_fee.as_str(),
            "OK=sign  BACK=back",
        ]).await;
    }

    async fn draw_signed(&self, display: &mut Oled) {
        let mut t = String::<24>::new();
        write!(&mut t, "txid {}", &self.txid[..16.min(self.txid.len())]).unwrap();
        draw(display, &["signed", t.as_str(), "NEXT=QR  OK=done"]).await;
    }

    async fn draw_qr(&self, display: &mut Oled) {
        let mut payload = String::<256>::new();
        qr::build_payload(
            &self.signed_raw,
            self.qr_index,
            self.qr_total,
            self.signed_sha.as_str(),
            &mut payload,
        );
        let mut label = String::<16>::new();
        write!(&mut label, "{}/{}", self.qr_index + 1, self.qr_total).unwrap();
        if let Err(e) = qr::draw(display, payload.as_str(), label.as_str()).await {
            draw(display, &["qr failed", e.as_str(), "", "OK=done"]).await;
        }
    }

    async fn draw_keys(&self, display: &mut Oled) {
        let num = self.keys.len();
        let start = if self.key_cursor >= 3 { self.key_cursor - 2 } else { 0 };
        let l1 = if start <= num {
            key_entry_line(start, num, self.key_cursor, &self.keys)
        } else {
            String::new()
        };
        let l2 = if start + 1 <= num {
            key_entry_line(start + 1, num, self.key_cursor, &self.keys)
        } else {
            String::new()
        };
        let l3 = if start + 2 <= num {
            key_entry_line(start + 2, num, self.key_cursor, &self.keys)
        } else {
            String::new()
        };
        draw(display, &["key manager", l1.as_str(), l2.as_str(), l3.as_str()]).await;
    }

    async fn draw_key_detail(&self, display: &mut Oled) {
        let entry = &self.keys[self.key_cursor];
        let mut l0: String<24> = String::new();
        match &entry.derived {
            Some(d) => {
                if self.network == Network::Bitcoin {
                    write!(&mut l0, "key {}/{} [ready]", self.key_cursor + 1, self.keys.len())
                        .unwrap();
                } else {
                    write!(&mut l0, "key {}/{} [t4]", self.key_cursor + 1, self.keys.len())
                        .unwrap();
                }
                let start = if self.key_menu_cursor >= 4 {
                    self.key_menu_cursor - 3
                } else {
                    0
                };
                let l1 = key_menu_line(start, self.key_menu_cursor, d);
                let l2 = key_menu_line(start + 1, self.key_menu_cursor, d);
                let l3 = key_menu_line(start + 2, self.key_menu_cursor, d);
                let l4 = key_menu_line(start + 3, self.key_menu_cursor, d);
                draw(display, &[l0.as_str(), l1.as_str(), l2.as_str(), l3.as_str(), l4.as_str()])
                    .await;
            }
            None => {
                write!(&mut l0, "key {}/{} [locked]", self.key_cursor + 1, self.keys.len()).unwrap();
                let mut l1: String<24> = String::new();
                write!(&mut l1, "{} ...", entry.label.as_str()).unwrap();
                draw(display, &[l0.as_str(), l1.as_str(), "OK=unlock", "NEXT=del  BACK=back"]).await;
            }
        }
    }

    async fn draw_key_info(&self, display: &mut Oled) {
        let Some(d) = self.keys[self.key_cursor].derived.as_ref() else {
            return;
        };
        let (title, val): (&str, &str) = match self.key_info_kind {
            0 => ("P2WPKH", d.p2wpkh.as_str()),
            1 => ("P2TR", d.p2tr.as_str()),
            2 => ("P2PKH", d.p2pkh.as_str()),
            _ => ("PubKey", d.pubkey.as_str()),
        };

        if self.key_info_qr {
            let mut r0 = String::<16>::new();
            write!(&mut r0, "key {}/{}", self.key_cursor + 1, self.keys.len()).unwrap();
            let mut r2 = String::<16>::new();
            write!(&mut r2, "{}/4", self.key_info_kind + 1).unwrap();
            if let Err(e) = qr::draw_lines_low(
                display,
                val,
                &[r0.as_str(), title, r2.as_str(), "OK=text", "NEXT BACK"],
            )
            .await
            {
                draw(display, &["qr failed", e.as_str(), "", "BACK=back"]).await;
            }
            return;
        }

        // Full-text view (5 lines x 21 chars; fits P2WPKH/P2TR/P2PKH/PubKey completely).
        let mut l0 = String::<24>::new();
        if val.len() > 63 {
            // 66-char PubKey uses 3 full lines + 3 chars on line 4.
            write!(&mut l0, "{} ({}/4)  OK=QR", title, self.key_info_kind + 1).unwrap();
            let l1 = &val[..21];
            let l2 = &val[21..42];
            let l3 = &val[42..63];
            let mut l4 = String::<24>::new();
            write!(&mut l4, "{}   NEXT  BACK", &val[63..]).unwrap();
            draw(display, &[l0.as_str(), l1, l2, l3, l4.as_str()]).await;
        } else {
            write!(&mut l0, "{} ({}/4)", title, self.key_info_kind + 1).unwrap();
            let l1 = &val[..21.min(val.len())];
            let l2 = if val.len() > 21 {
                &val[21..42.min(val.len())]
            } else {
                ""
            };
            let l3 = if val.len() > 42 { &val[42..] } else { "" };
            draw(display, &[l0.as_str(), l1, l2, l3, "OK=QR  NEXT  BACK"]).await;
        }
    }

    async fn draw_confirm_delete(&self, display: &mut Oled) {
        let mut l = String::<24>::new();
        write!(&mut l, "NEXT x{}", self.confirm_count).unwrap();
        draw(display, &["delete key?", l.as_str(), "", "BACK=no  NEXT=yes"]).await;
    }
}

fn key_menu_line(idx: usize, cursor: usize, d: &DerivedKey) -> String<24> {
    let mut s: String<24> = String::new();
    let mark = if idx == cursor { ">" } else { " " };
    match idx {
        0 => {
            let v = d.p2wpkh.as_str();
            write!(&mut s, "{} P2WPKH {}", mark, &v[..12.min(v.len())]).unwrap();
        }
        1 => {
            let v = d.p2tr.as_str();
            write!(&mut s, "{} P2TR   {}", mark, &v[..12.min(v.len())]).unwrap();
        }
        2 => {
            let v = d.p2pkh.as_str();
            write!(&mut s, "{} P2PKH  {}", mark, &v[..12.min(v.len())]).unwrap();
        }
        3 => {
            let v = d.pubkey.as_str();
            write!(&mut s, "{} PubKey {}", mark, &v[..12.min(v.len())]).unwrap();
        }
        4 => {
            write!(&mut s, "{} rekey", mark).unwrap();
        }
        5 => {
            write!(&mut s, "{} delete", mark).unwrap();
        }
        _ => {}
    }
    s
}

fn key_entry_line(entry: usize, num: usize, cursor: usize, keys: &[KeyEntry]) -> String<24> {
    let mut s: String<24> = String::new();
    let mark = if entry == cursor { ">" } else { " " };
    if entry < num {
        let lbl = keys[entry].label.as_str();
        let max_len = if entry + 1 >= 10 { 14 } else { 15 };
        if keys[entry].derived.is_some() {
            write!(&mut s, "{} {}: *{}", mark, entry + 1, &lbl[..max_len.min(lbl.len())]).unwrap();
        } else {
            write!(&mut s, "{} {}: {}", mark, entry + 1, &lbl[..(max_len + 1).min(lbl.len())])
                .unwrap();
        }
    } else {
        write!(&mut s, "{} add key", mark).unwrap();
    }
    s
}

#[embassy_executor::main]
async fn main(_spawner: Spawner) {
    init_heap();
    let p = embassy_rp::init(Default::default());

    let ir_pin = Input::new(p.PIN_5, Pull::Up);
    let morse_pin = Input::new(p.PIN_9, Pull::Up);
    let btn_back = Input::new(p.PIN_1, Pull::Up);
    let btn_ok = Input::new(p.PIN_2, Pull::Up);
    let btn_next = Input::new(p.PIN_3, Pull::Up);
    let btn_bootsel = Input::new(p.PIN_4, Pull::Up);

    let mut i2c_config = i2c::Config::default();
    i2c_config.frequency = 400_000;
    let i2c: I2cBus = I2c::new_async(p.I2C1, p.PIN_7, p.PIN_6, Irqs, i2c_config);
    let iface = I2CDisplayInterface::new(i2c);
    let mut display: Oled =
        ssd1306_async::Ssd1306::new(iface, DisplaySize128x64, DisplayRotation::Rotate0)
            .into_buffered_graphics_mode();
    _ = display.init().await;

    let mut flash = Flash::new_blocking(p.FLASH);
    let mut app = App::new();
    for words in storage::load_keys(&mut flash) {
        app.keys
            .push(KeyEntry::from_words(words))
            .ok()
            .expect("keys vec full");
    }
    let mut prev_back = false;
    let mut prev_ok = false;
    let mut prev_next = false;
    let mut back_hold_start: Option<u64> = None;
    let mut back_long_fired = false;
    let mut ok_hold_start: Option<u64> = None;

    draw_idle(&mut display, app.network, app.keys.len(), app.unlocked_count()).await;

    loop {
        // IR polling for the unsigned tx.
        if matches!(app.ui, Ui::Idle | Ui::Receiving) {
            let signal = ir_pin.is_low();
            let now = Instant::now().as_micros();
            if app.rx.tick(signal, now) {
                match app.ui {
                    Ui::Idle => {
                        app.ui = Ui::Receiving;
                        draw_receiving(&mut display, &app.rx, "receiving tx").await;
                    }
                    Ui::Receiving => {
                        draw_receiving(&mut display, &app.rx, "receiving tx").await;
                    }
                    _ => {}
                }
            }
        }

        // Morse polling for mnemonic / passphrase entry.
        match app.ui {
            Ui::AddingKey => {
                let now = Instant::now().as_micros();
                let pressed = !morse_pin.is_high();
                app.tick_morse(pressed, now, &mut display).await;
            }
            Ui::UnlockKey => {
                let now = Instant::now().as_micros();
                let pressed = !morse_pin.is_high();
                app.tick_passphrase(pressed, now, &mut display).await;
            }
            _ => {}
        }

        if !btn_bootsel.is_high() {
            enter_bootsel();
        }

        let back = !btn_back.is_high();
        let ok = !btn_ok.is_high();
        let next = !btn_next.is_high();
        let press_back = back && !prev_back;
        let release_back = !back && prev_back;
        let press_ok = ok && !prev_ok;
        let release_ok = !ok && prev_ok;
        let press_next = next && !prev_next;
        prev_back = back;
        prev_ok = ok;
        prev_next = next;

        // BACK: long press toggles network (on Idle), short press = back.
        if press_back {
            back_hold_start = Some(Instant::now().as_micros());
            back_long_fired = false;
        }
        if back && !back_long_fired {
            if let Some(t0) = back_hold_start {
                if Instant::now().as_micros().wrapping_sub(t0) >= LONG_PRESS_MICROS {
                    back_long_fired = true;
                    if app.ui == Ui::Idle {
                        app.toggle_network();
                        draw_idle(&mut display, app.network, app.keys.len(), app.unlocked_count()).await;
                    }
                }
            }
        }
        if release_back {
            let held = back_hold_start
                .map(|t0| Instant::now().as_micros().wrapping_sub(t0))
                .unwrap_or(0);
            if !back_long_fired && held >= 20_000 {
                app.handle_back(&mut display).await;
            }
            back_hold_start = None;
            back_long_fired = false;
        }

        // OK: on Idle, long press wipes RAM secrets and reboots; elsewhere, immediate OK.
        if press_ok {
            if app.ui == Ui::Idle {
                ok_hold_start = Some(Instant::now().as_micros());
            } else {
                Timer::after_millis(20).await;
                if !btn_ok.is_high() {
                    app.handle_ok(&mut display).await;
                }
            }
        }
        if ok && app.ui == Ui::Idle {
            if let Some(t0) = ok_hold_start {
                if Instant::now().as_micros().wrapping_sub(t0) >= LONG_PRESS_MICROS {
                    app.wipe_secrets();
                    draw(&mut display, &["restarting...", "", "", ""]).await;
                    Timer::after_millis(150).await;
                    cortex_m::peripheral::SCB::sys_reset();
                }
            }
        }
        if release_ok || app.ui != Ui::Idle {
            ok_hold_start = None;
        }
        if press_next {
            Timer::after_millis(20).await;
            if !btn_next.is_high() {
                app.handle_next(&mut display, &mut flash).await;
            }
        }

        Timer::after_secs(0).await;
    }
}

fn do_sign(rx: &FrameRx, keys: &[KeyEntry], network: Network) -> Result<(AVec<u8>, AString, String<64>)> {
    let json = core::str::from_utf8(rx.message()).map_err(|_| Error::msg("tx not UTF-8"))?;
    let tx_json: TxJson = serde_json::from_str(json).map_err(|_| Error::msg("bad tx JSON"))?;
    let mut tx = tx_json.to_transaction()?;
    let mut loaded = Vec::<LoadedKey, MAX_KEYS>::new();
    for k in keys {
        if let Some(d) = k.derived.as_ref() {
            loaded
                .push(LoadedKey::from_secret(d.secret, network)?)
                .ok()
                .expect("loaded vec full");
        }
    }
    if loaded.is_empty() {
        return Err(Error::msg("no unlocked key"));
    }
    let outcome = sign::sign_all(&tx_json, &mut tx, &loaded, EcdsaSighashType::All)?;
    if !outcome.unrecognized.is_empty() {
        return Err(Error::msg("key not found"));
    }

    let raw = serialize(&tx);
    let mut hex = AString::with_capacity(raw.len() * 2);
    for &b in &raw {
        write!(&mut hex, "{:02x}", b).unwrap();
    }
    let mut txid = String::<64>::new();
    write!(&mut txid, "{}", tx.compute_txid()).unwrap();
    Ok((raw, hex, txid))
}

fn fmt_btc(sats: u64) -> String<24> {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    let mut s = String::<24>::new();
    write!(&mut s, "{}.{:08}", whole, frac).unwrap();
    s
}

/// Parse the received tx and format review lines: (in, out, fee, sha).
struct ReviewInfo {
    in_s: String<32>,
    out_s: String<32>,
    fee_s: String<32>,
    sha_s: String<24>,
    in_count: usize,
    out_count: usize,
    sign_count: usize,
    script_count: usize,
    keep_count: usize,
    unrec_count: usize,
    non_all_sh_count: usize,
    sh_l1: String<32>,
    sh_l2: String<32>,
}

fn build_review(rx: &FrameRx, keys: &[KeyEntry], network: Network) -> Result<ReviewInfo> {
    let json = core::str::from_utf8(rx.message()).map_err(|_| Error::msg("tx not UTF-8"))?;
    let tx_json: TxJson = serde_json::from_str(json).map_err(|_| Error::msg("bad tx JSON"))?;
    sign::validate_tx_sighashes(&tx_json)?;

    let mut total_in = 0u64;
    let mut all_have_amount = true;
    for input in &tx_json.input {
        match input.prev_amount {
            Some(a) => {
                total_in = total_in
                    .checked_add(a)
                    .ok_or_else(|| Error::msg("in amount overflow"))?;
            }
            None => all_have_amount = false,
        }
    }
    let mut total_out = 0u64;
    for o in &tx_json.out {
        total_out = total_out
            .checked_add(o.amount)
            .ok_or_else(|| Error::msg("out amount overflow"))?;
    }
    let fee = if all_have_amount {
        let f = total_in
            .checked_sub(total_out)
            .ok_or_else(|| Error::msg("out exceeds in"))?;
        Some(f)
    } else {
        None
    };

    let mut in_s = String::<32>::new();
    write!(&mut in_s, "in  {}", fmt_btc(total_in)).unwrap();
    let mut out_s = String::<32>::new();
    write!(&mut out_s, "out {}", fmt_btc(total_out)).unwrap();
    let mut fee_s = String::<32>::new();
    match fee {
        Some(f) => {
            write!(&mut fee_s, "fee {}", fmt_btc(f)).unwrap();
        }
        None => {
            fee_s.push_str("fee ?").unwrap();
        }
    }

    let digest = Sha256::digest(rx.message());
    let bytes = digest.as_slice();
    let mut sha = String::<24>::new();
    for i in 0..8 {
        write!(&mut sha, "{:02x}", bytes[i]).unwrap();
    }

    let in_count = tx_json.input.len();
    let out_count = tx_json.out.len();
    let mut loaded = Vec::<LoadedKey, MAX_KEYS>::new();
    for k in keys {
        if let Some(d) = k.derived.as_ref() {
            loaded
                .push(LoadedKey::from_secret(d.secret, network)?)
                .ok()
                .expect("loaded vec full");
        }
    }
    let inspections = sign::inspect_inputs(&tx_json, &loaded, network);
    let mut sign_count = 0usize;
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
            sign::InputMatchStatus::Satisfied => keep_count += 1,
            sign::InputMatchStatus::MissingKey { .. }
            | sign::InputMatchStatus::PartialKey { .. }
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
            write!(&mut sh_l1, "#{idx}:{name}").unwrap();
        } else if i == 1 {
            write!(&mut sh_l2, "#{idx}:{name}").unwrap();
        }
    }
    if non_all_sh_count > 2 {
        sh_l2.clear();
        write!(&mut sh_l2, "+{} more non-ALL", non_all_sh_count - 1).unwrap();
    }

    Ok(ReviewInfo {
        in_s,
        out_s,
        fee_s,
        sha_s: sha,
        in_count,
        out_count,
        sign_count,
        script_count,
        keep_count,
        unrec_count,
        non_all_sh_count,
        sh_l1,
        sh_l2,
    })
}

async fn draw_idle(display: &mut Oled, network: Network, key_count: usize, unlocked: usize) {
    let mut title = String::<24>::new();
    title.push_str("btcsigner").unwrap();
    if network != Network::Bitcoin {
        title.push_str("[testnet4]").unwrap();
    }
    let mut l: String<24> = String::new();
    if key_count == 0 {
        l.push_str("no key").unwrap();
    } else if unlocked == 0 {
        write!(
            &mut l,
            "{} key{} (locked)",
            key_count,
            if key_count == 1 { "" } else { "s" }
        )
        .unwrap();
    } else {
        write!(
            &mut l,
            "{} key{} ({} ready)",
            key_count,
            if key_count == 1 { "" } else { "s" },
            unlocked
        )
        .unwrap();
    }
    draw(display, &[title.as_str(), l.as_str(), "", "NEXT=keys"]).await;
}

fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn zeroize_string<const N: usize>(s: &mut String<N>) {
    unsafe {
        zeroize_bytes(s.as_bytes_mut());
    }
    s.clear();
}

async fn draw_receiving(display: &mut Oled, rx: &FrameRx, title: &str) {
    let mut l1: String<32> = String::new();
    write!(&mut l1, "frames: {}", rx.received).unwrap();
    let mut l2: String<32> = String::new();
    match rx.total_frames {
        Some(n) => {
            write!(&mut l2, "total: {}", n).unwrap();
        }
        None => {
            l2.push_str("total: ?").unwrap();
        }
    }
    draw(display, &[title, l1.as_str(), l2.as_str(), "OK=done  BACK=cancel"]).await;
}

async fn draw_errors(display: &mut Oled, bad: &Vec<u8, 32>, missing: &Vec<u8, 32>) {
    let mut l1: String<32> = String::new();
    write!(&mut l1, "bad:{} miss:{}", bad.len(), missing.len()).unwrap();
    let mut l2: String<48> = String::new();
    let _ = write!(&mut l2, "bad seqs: {:?}", bad);
    let mut l3: String<48> = String::new();
    let _ = write!(&mut l3, "miss seqs: {:?}", missing);
    draw(display, &["ERRORS", l1.as_str(), l2.as_str(), l3.as_str()]).await;
}

fn enter_bootsel() -> ! {
    embassy_rp::rom_data::reset_to_usb_boot::ptr()(0, 0);
    loop {}
}

fn init_heap() {
    use core::mem::MaybeUninit;
    use core::ptr::addr_of_mut;
    const HEAP_SIZE: usize = 64 * 1024;
    static mut HEAP_MEM: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
    unsafe { HEAP.init(addr_of_mut!(HEAP_MEM) as usize, HEAP_SIZE); }
}
