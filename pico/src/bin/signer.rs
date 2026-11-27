//! Offline Bitcoin signer.
//!
//! Receives the unsigned transaction over IR (GP5), shows a summary + SHA-256,
//! signs every matching input with the stored keys, and outputs the signed hex
//! over USB (CDC-ACM) and via defmt `info!`.
//!
//! Key manager: holds up to MAX_KEYS keys. A key is added by tapping a 12-word
//! BIP39 mnemonic on the Morse key (GP9, straight key, WPM 15). Passphrase is
//! empty. Keys persist in the last flash sector.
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
use bitcoin::{EcdsaSighashType, Network, ScriptBuf};
use defmt::{info, unwrap};
use embassy_executor::Spawner;
use embassy_futures::join::join;
use embassy_rp::bind_interrupts;
use embassy_rp::gpio::{Input, Pull};
use embassy_rp::i2c::{self, I2c, InterruptHandler as I2cInterruptHandler};
use embassy_rp::peripherals::{I2C1, USB};
use embassy_rp::usb::{Driver, InterruptHandler as UsbInterruptHandler};
use embassy_sync::blocking_mutex::raw::ThreadModeRawMutex;
use embassy_sync::signal::Signal;
use embassy_time::{Instant, Timer};
use embassy_usb::class::cdc_acm::{CdcAcmClass, State};
use embassy_usb::{Builder, Config};
use embedded_alloc::LlffHeap as Heap;
use heapless::{String, Vec};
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
use btcsigner_pico::parse_hex;
use btcsigner_pico::keyer::{KeyEvent, Keyer, KeyerMode};
use btcsigner_pico::model::TxJson;
use btcsigner_pico::morse;
use btcsigner_pico::qr;
use embassy_rp::flash::Flash;
use btcsigner_pico::sign;
use btcsigner_pico::storage::{self, BlockingFlash, MAX_KEYS};
use btcsigner_pico::wif2addr;
use btcsigner_pico::wordlist;

const WPM: f64 = 15.0;
const MNEMONIC_WORDS: u8 = 12;
const LONG_PRESS_MICROS: u64 = 800_000;

/// Dev-only test mnemonic, pre-filled into the key-entry screen so it doesn't
/// need to be Morse-typed while developing. REMOVE before any real use.
const DEV_TEST_MNEMONIC: &str =
    "comic build powder erupt mixture clog ticket garlic coyote slight lyrics rocket";

#[global_allocator]
static HEAP: Heap = Heap::empty();

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => UsbInterruptHandler<USB>;
    I2C1_IRQ => I2cInterruptHandler<I2C1>;
});

static TX_OUT: Signal<ThreadModeRawMutex, String<4096>> = Signal::new();

#[derive(PartialEq, Clone, Copy)]
enum Ui {
    Idle,
    Receiving,
    Review,
    Summary,
    Confirm,
    Done,
    Signed,
    Qr,
    Keys,
    KeyDetail,
    KeyConfirm,
    AddingKey,
}

struct KeyEntry {
    secret: [u8; 32],
    addr: String<64>,
}

struct App {
    ui: Ui,
    rx: FrameRx,
    keys: Vec<KeyEntry, MAX_KEYS>,
    key_cursor: usize,
    confirm_count: u8,
    network: Network,
    review_in: String<24>,
    review_out: String<24>,
    review_fee: String<24>,
    review_sha: String<24>,
    review_in_count: usize,
    review_out_count: usize,
    review_sign: usize,
    review_keep: usize,
    review_unrec: usize,
    signed_raw: AVec<u8>,
    signed_sha: String<16>,
    txid: String<64>,
    qr_total: usize,
    qr_index: usize,
    morse_keyer: Keyer,
    morse_deb: Debouncer,
    seq: String<16>,
    words: Vec<String<32>, 12>,
    idx: u8,
}

impl App {
    fn new() -> Self {
        Self {
            ui: Ui::Idle,
            rx: FrameRx::new(),
            keys: Vec::new(),
            key_cursor: 0,
            confirm_count: 0,
            network: Network::Bitcoin,
            review_in: String::new(),
            review_out: String::new(),
            review_fee: String::new(),
            review_sha: String::new(),
            review_in_count: 0,
            review_out_count: 0,
            review_sign: 0,
            review_keep: 0,
            review_unrec: 0,
            signed_raw: AVec::new(),
            signed_sha: String::new(),
            txid: String::new(),
            qr_total: 0,
            qr_index: 0,
            morse_keyer: Keyer::new(WPM, KeyerMode::Straight),
            morse_deb: Debouncer::new(),
            seq: String::new(),
            words: Vec::new(),
            idx: 0,
        }
    }

    fn reset_morse(&mut self) {
        self.morse_keyer = Keyer::new(WPM, KeyerMode::Straight);
        self.morse_deb = Debouncer::new();
        self.seq.clear();
        self.words.clear();
        for _ in 0..MNEMONIC_WORDS as usize {
            let _ = self.words.push(String::new());
        }
        // Dev convenience: pre-fill the test mnemonic (no Morse typing needed).
        for (i, w) in DEV_TEST_MNEMONIC.split_whitespace().enumerate() {
            if i < MNEMONIC_WORDS as usize {
                self.words[i].clear();
                let _ = self.words[i].push_str(w);
            }
        }
        self.idx = 0;
    }

    fn recompute_addresses(&mut self) {
        let net = self.network;
        for k in self.keys.iter_mut() {
            if let Some(addr) = wif2addr::secret_to_p2wpkh(&k.secret, net).ok() {
                k.addr = addr;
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
                        self.review_keep = r.keep_count;
                        self.review_unrec = r.unrec_count;
                        self.ui = Ui::Review;
                        self.draw_review(display).await;
                    }
                    Err(e) => {
                        self.ui = Ui::Done;
                        draw(display, &["bad tx", e.0, "OK=back"]).await;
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
                    TX_OUT.signal(hex);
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
                    draw(display, &["sign failed", e.0, "OK=back"]).await;
                }
            },
            Ui::Signed => {
                self.rx.reset();
                self.signed_raw = AVec::new();
                self.ui = Ui::Idle;
                draw_idle(display, self.network, self.keys.len()).await;
            }
            Ui::Qr => {
                self.rx.reset();
                self.signed_raw = AVec::new();
                self.ui = Ui::Idle;
                draw_idle(display, self.network, self.keys.len()).await;
            }
            Ui::Done => {
                self.rx.reset();
                self.ui = Ui::Idle;
                draw_idle(display, self.network, self.keys.len()).await;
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
                    self.ui = Ui::KeyDetail;
                    self.draw_key_detail(display).await;
                }
            }
            Ui::KeyDetail => {
                self.confirm_count = 3;
                self.ui = Ui::KeyConfirm;
                self.draw_confirm_delete(display).await;
            }
            Ui::KeyConfirm => {}
            Ui::AddingKey => {}
        }
    }

    async fn handle_back(&mut self, display: &mut Oled) {
        match self.ui {
            Ui::Receiving | Ui::Review => {
                self.rx.reset();
                self.ui = Ui::Idle;
                draw_idle(display, self.network, self.keys.len()).await;
            }
            Ui::Summary => {
                self.ui = Ui::Review;
                self.draw_review(display).await;
            }
            Ui::Confirm => {
                self.ui = Ui::Summary;
                self.draw_summary(display).await;
            }
            Ui::Signed => {
                self.rx.reset();
                self.signed_raw = AVec::new();
                self.ui = Ui::Idle;
                draw_idle(display, self.network, self.keys.len()).await;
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
                    self.draw_adding(display).await;
                }
            }
            Ui::Keys => {
                if self.key_cursor > 0 {
                    self.key_cursor -= 1;
                    self.draw_keys(display).await;
                } else {
                    self.ui = Ui::Idle;
                    draw_idle(display, self.network, self.keys.len()).await;
                }
            }
            Ui::KeyDetail => {
                self.ui = Ui::Keys;
                self.draw_keys(display).await;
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
            Ui::KeyDetail => {}
            Ui::KeyConfirm => {
                self.confirm_count -= 1;
                if self.confirm_count == 0 {
                    self.keys.remove(self.key_cursor);
                    let mut secrets = Vec::<[u8; 32], MAX_KEYS>::new();
                    for k in self.keys.iter() {
                        let _ = secrets.push(k.secret);
                    }
                    let _ = storage::save_keys(flash, &secrets);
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
                    // Last word done: derive the key (PBKDF2 is slow, tell the user).
                    draw(display, &["computing...", "", "", ""]).await;
                    let mut mn = String::<512>::new();
                    for (i, w) in self.words.iter().enumerate() {
                        if i > 0 {
                            let _ = mn.push(' ');
                        }
                        let _ = mn.push_str(w.as_str());
                    }
                    let seed = bip39::mnemonic_to_seed(&mn, "");
                    let mut secret = [0u8; 32];
                    secret.copy_from_slice(&seed[..32]);
                    match wif2addr::secret_to_p2wpkh(&secret, self.network) {
                        Ok(addr) => {
                            let _ = self.keys.push(KeyEntry { secret, addr });
                            let mut secrets = Vec::<[u8; 32], MAX_KEYS>::new();
                            for k in self.keys.iter() {
                                let _ = secrets.push(k.secret);
                            }
                            let _ = storage::save_keys(flash, &secrets);
                            self.key_cursor = self.keys.len();
                            self.ui = Ui::Keys;
                            self.draw_keys(display).await;
                        }
                        Err(_) => {
                            self.ui = Ui::Done;
                            draw(display, &["bad key", "", "OK=back"]).await;
                        }
                    }
                } else {
                    self.idx += 1;
                    self.seq.clear();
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
                    let _ = self.seq.push('.');
                    self.draw_adding(display).await;
                }
                KeyEvent::Dah => {
                    let _ = self.seq.push('-');
                    self.draw_adding(display).await;
                }
                KeyEvent::CharSpace | KeyEvent::WordSpace => {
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
                                            let _ = self.words[self.idx as usize].push_str(w);
                                        }
                                    }
                                } else {
                                    let _ = self.words[self.idx as usize].push(c);
                                }
                            }
                        }
                    }
                    self.seq.clear();
                    self.draw_adding(display).await;
                }
                KeyEvent::KeyOn | KeyEvent::KeyOff => {}
            }
        }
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
                let _ = self.words[idx].push_str(w);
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
        let _ = write!(&mut l0, "word {}/{}", self.idx + 1, MNEMONIC_WORDS);

        let mut l1: String<40> = String::new();
        if cur.is_empty() {
            if self.seq.is_empty() {
                let _ = l1.push_str("type word");
            } else {
                let _ = write!(&mut l1, "{}", self.seq);
            }
        } else {
            let _ = write!(&mut l1, "{} {}", cur, self.seq);
        }

        let mut c12: String<24> = String::new();
        let mut c34: String<24> = String::new();
        if let Some(c) = cands.get(0).copied() {
            let _ = write!(&mut c12, "1 {c}");
        }
        if let Some(c) = cands.get(1).copied() {
            let _ = write!(&mut c12, "  2 {c}");
        }
        if let Some(c) = cands.get(2).copied() {
            let _ = write!(&mut c34, "3 {c}");
        }
        if let Some(c) = cands.get(3).copied() {
            let _ = write!(&mut c34, "  4 {c}");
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
        let mut l0 = String::<24>::new();
        let _ = write!(&mut l0, "in {}  out {}", self.review_in_count, self.review_out_count);
        let mut l1 = String::<24>::new();
        let _ = write!(&mut l1, "sign {}  keep {}", self.review_sign, self.review_keep);
        let mut l2 = String::<24>::new();
        let _ = write!(&mut l2, "no-key {}", self.review_unrec);
        draw(display, &[l0.as_str(), l1.as_str(), l2.as_str(), "NEXT=amounts  BACK"]).await;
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
        let _ = write!(&mut t, "txid {}", &self.txid[..16.min(self.txid.len())]);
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
        let _ = write!(&mut label, "{}/{}", self.qr_index + 1, self.qr_total);
        let _ = qr::draw(display, payload.as_str(), label.as_str()).await;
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
        let a = self.keys[self.key_cursor].addr.as_str();
        let (l1, l2) = if a.len() > 21 { (&a[..21], &a[21..]) } else { (a, "") };
        let mut l0: String<24> = String::new();
        let _ = write!(&mut l0, "key {}/{}", self.key_cursor + 1, self.keys.len());
        draw(display, &[l0.as_str(), l1, l2, "OK=del  BACK=back"]).await;
    }

    async fn draw_confirm_delete(&self, display: &mut Oled) {
        let mut l = String::<24>::new();
        let _ = write!(&mut l, "NEXT x{}", self.confirm_count);
        draw(display, &["delete key?", l.as_str(), "", "BACK=no  NEXT=yes"]).await;
    }
}

fn key_entry_line(entry: usize, num: usize, cursor: usize, keys: &[KeyEntry]) -> String<24> {
    let mut s: String<24> = String::new();
    let mark = if entry == cursor { ">" } else { " " };
    if entry < num {
        let a = keys[entry].addr.as_str();
        let _ = write!(&mut s, "{} {}: {}", mark, entry + 1, &a[..16.min(a.len())]);
    } else {
        let _ = write!(&mut s, "{} add key", mark);
    }
    s
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    init_heap();
    let p = embassy_rp::init(Default::default());

    let driver = Driver::new(p.USB, Irqs);
    spawner.spawn(unwrap!(usb_task(driver)));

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
    for secret in storage::load_keys(&mut flash) {
        if let Some(addr) = wif2addr::secret_to_p2wpkh(&secret, app.network).ok() {
            let _ = app.keys.push(KeyEntry { secret, addr });
        }
    }
    let mut prev_back = false;
    let mut prev_ok = false;
    let mut prev_next = false;
    let mut back_hold_start: Option<u64> = None;
    let mut back_long_fired = false;

    draw_idle(&mut display, app.network, app.keys.len()).await;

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

        // Morse polling for the mnemonic.
        if app.ui == Ui::AddingKey {
            let now = Instant::now().as_micros();
            let pressed = !morse_pin.is_high();
            app.tick_morse(pressed, now, &mut display).await;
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
                        draw_idle(&mut display, app.network, app.keys.len()).await;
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

        if press_ok {
            Timer::after_millis(20).await;
            if !btn_ok.is_high() {
                app.handle_ok(&mut display).await;
            }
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

fn do_sign(rx: &FrameRx, keys: &[KeyEntry], network: Network) -> Result<(AVec<u8>, String<4096>, String<64>)> {
    let json = core::str::from_utf8(rx.message()).map_err(|_| Error::msg("tx not UTF-8"))?;
    let tx_json: TxJson = serde_json::from_str(json).map_err(|_| Error::msg("bad tx JSON"))?;
    let mut tx = tx_json.to_transaction()?;
    if keys.is_empty() {
        return Err(Error::msg("no key"));
    }
    let mut loaded = Vec::<LoadedKey, MAX_KEYS>::new();
    for k in keys {
        let _ = loaded.push(LoadedKey::from_secret(k.secret, network)?);
    }
    let outcome = sign::sign_all(&tx_json, &mut tx, &loaded, EcdsaSighashType::All)?;
    if !outcome.unrecognized.is_empty() {
        return Err(Error::msg("key not found"));
    }

    let raw = serialize(&tx);
    let mut hex = String::<4096>::new();
    for &b in &raw {
        let _ = write!(&mut hex, "{:02x}", b);
    }
    let mut txid = String::<64>::new();
    let _ = write!(&mut txid, "{}", tx.compute_txid());
    Ok((raw, hex, txid))
}

fn fmt_btc(sats: u64) -> String<20> {
    let whole = sats / 100_000_000;
    let frac = sats % 100_000_000;
    let mut s = String::<20>::new();
    let _ = write!(&mut s, "{}.{:08}", whole, frac);
    s
}

/// Parse the received tx and format review lines: (in, out, fee, sha).
struct ReviewInfo {
    in_s: String<24>,
    out_s: String<24>,
    fee_s: String<24>,
    sha_s: String<24>,
    in_count: usize,
    out_count: usize,
    sign_count: usize,
    keep_count: usize,
    unrec_count: usize,
}

fn build_review(rx: &FrameRx, keys: &[KeyEntry], network: Network) -> Result<ReviewInfo> {
    let json = core::str::from_utf8(rx.message()).map_err(|_| Error::msg("tx not UTF-8"))?;
    let tx_json: TxJson = serde_json::from_str(json).map_err(|_| Error::msg("bad tx JSON"))?;

    let mut total_in = 0u64;
    let mut all_have_amount = true;
    for input in &tx_json.input {
        match input.prev_amount {
            Some(a) => total_in += a,
            None => all_have_amount = false,
        }
    }
    let total_out: u64 = tx_json.out.iter().map(|o| o.amount).sum();
    let fee = if all_have_amount {
        Some(total_in.saturating_sub(total_out))
    } else {
        None
    };

    let mut in_s = String::<24>::new();
    let _ = write!(&mut in_s, "in  {}", fmt_btc(total_in));
    let mut out_s = String::<24>::new();
    let _ = write!(&mut out_s, "out {}", fmt_btc(total_out));
    let mut fee_s = String::<24>::new();
    match fee {
        Some(f) => {
            let _ = write!(&mut fee_s, "fee {}", fmt_btc(f));
        }
        None => {
            let _ = fee_s.push_str("fee ?");
        }
    }

    let digest = Sha256::digest(rx.message());
    let bytes = digest.as_slice();
    let mut sha = String::<24>::new();
    for i in 0..8 {
        let _ = write!(&mut sha, "{:02x}", bytes[i]);
    }

    let in_count = tx_json.input.len();
    let out_count = tx_json.out.len();
    let mut loaded = Vec::<LoadedKey, MAX_KEYS>::new();
    for k in keys {
        let _ = loaded.push(LoadedKey::from_secret(k.secret, network)?);
    }
    let (sign_count, keep_count, unrec_count) = classify_inputs(&tx_json, &loaded);

    Ok(ReviewInfo {
        in_s,
        out_s,
        fee_s,
        sha_s: sha,
        in_count,
        out_count,
        sign_count,
        keep_count,
        unrec_count,
    })
}

fn classify_inputs(tx_json: &TxJson, keys: &[LoadedKey]) -> (usize, usize, usize) {
    let mut sign = 0;
    let mut keep = 0;
    let mut unrec = 0;
    for input in &tx_json.input {
        match &input.prev_script_pub_key {
            Some(hex) => {
                let spk = ScriptBuf::from_bytes(parse_hex(hex).unwrap_or_default());
                match sign::classify_any(spk.as_script(), keys) {
                    Some(_) => sign += 1,
                    None => unrec += 1,
                }
            }
            None => keep += 1,
        }
    }
    (sign, keep, unrec)
}

async fn draw_idle(display: &mut Oled, network: Network, key_count: usize) {
    let mut title = String::<24>::new();
    let _ = title.push_str("btcsigner");
    if network != Network::Bitcoin {
        let _ = title.push_str("[testnet4]");
    }
    let mut l: String<24> = String::new();
    if key_count == 0 {
        let _ = l.push_str("no key");
    } else {
        let _ = write!(&mut l, "{} key{}", key_count, if key_count == 1 { "" } else { "s" });
    }
    draw(display, &[title.as_str(), l.as_str(), "", "NEXT=keys"]).await;
}

async fn draw_receiving(display: &mut Oled, rx: &FrameRx, title: &str) {
    let mut l1: String<32> = String::new();
    let _ = write!(&mut l1, "frames: {}", rx.received);
    let mut l2: String<32> = String::new();
    match rx.total_frames {
        Some(n) => {
            let _ = write!(&mut l2, "total: {}", n);
        }
        None => {
            let _ = l2.push_str("total: ?");
        }
    }
    draw(display, &[title, l1.as_str(), l2.as_str(), "OK=done  BACK=cancel"]).await;
}

async fn draw_errors(display: &mut Oled, bad: &Vec<u8, 32>, missing: &Vec<u8, 32>) {
    let mut l1: String<32> = String::new();
    let _ = write!(&mut l1, "bad:{} miss:{}", bad.len(), missing.len());
    let mut l2: String<48> = String::new();
    let _ = write!(&mut l2, "bad seqs: {:?}", bad);
    let mut l3: String<48> = String::new();
    let _ = write!(&mut l3, "miss seqs: {:?}", missing);
    draw(display, &["ERRORS", l1.as_str(), l2.as_str(), l3.as_str()]).await;
}

#[embassy_executor::task]
async fn usb_task(driver: Driver<'static, USB>) {
    let mut config = Config::new(0xc0de, 0xcafe);
    config.manufacturer = Some("btcsigner");
    config.product = Some("btcsigner-pico");
    config.max_power = 100;
    config.max_packet_size_0 = 64;

    let mut config_desc = [0u8; 256];
    let mut bos_desc = [0u8; 256];
    let mut msos_desc = [0u8; 256];
    let mut control_buf = [0u8; 64];
    let mut state = State::new();

    let mut builder = Builder::new(
        driver,
        config,
        &mut config_desc,
        &mut bos_desc,
        &mut msos_desc,
        &mut control_buf,
    );
    let class = CdcAcmClass::new(&mut builder, &mut state, 64);
    let mut usb = builder.build();
    let (mut sender, _receiver) = class.split();

    let io_fut = async {
        loop {
            let msg = TX_OUT.wait().await;
            sender.wait_connection().await;
            // CDC bulk packets are max_packet_size bytes; send the hex in
            // chunks. The trailing newline is a short packet that flushes any
            // full-packet remainder to the host.
            let mps = sender.max_packet_size() as usize;
            for chunk in msg.as_bytes().chunks(mps) {
                let _ = sender.write_packet(chunk).await;
            }
            let _ = sender.write_packet(b"\n").await;
        }
    };

    join(usb.run(), io_fut).await;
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
