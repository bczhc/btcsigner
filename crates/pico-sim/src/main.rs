//! Desktop SDL2 simulator for the RP2040 offline Bitcoin signer (`btcsigner-pico-app`).
//!
//! Runs the exact same `no_std` state machine, Morse keyer, BIP39 derivation,
//! Bitcoin signing, and 128x64 `embedded-graphics` renderer as the Pico hardware.

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::Network;
use btcsigner_core::hex_util::encode_hex;
use btcsigner_core::key::LoadedKey;
use btcsigner_core::model::{TxInJson, TxJson, TxOutJson};
use btcsigner_core::script::{build_op_return, P2A_SCRIPT_BYTES};
use btcsigner_pico_app::app::{
    App, KeyStore, StepResult, MAX_KEYS, MNEMONIC_WORDS, SCREEN_OFF_MICROS,
};
use btcsigner_pico_app::bip39;
use btcsigner_pico_app::wordlist;
use embedded_graphics::geometry::Size;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::DrawTarget;
use embedded_graphics_simulator::sdl2::Keycode;
use embedded_graphics_simulator::{
    BinaryColorTheme, OutputSettings, OutputSettingsBuilder, SimulatorDisplay, SimulatorEvent,
    Window,
};

const MAGIC: [u8; 4] = *b"BTCM";
const WORDLIST_LEN: u16 = 2048;
const ENTRY_SIZE: usize = MNEMONIC_WORDS * 2;
const MAX_BUF: usize = 4 + 1 + MAX_KEYS * ENTRY_SIZE;

struct FileKeyStore {
    path: Option<PathBuf>,
    keys: Vec<[u16; MNEMONIC_WORDS]>,
}

impl FileKeyStore {
    fn open(path: Option<PathBuf>) -> Self {
        let keys = path
            .as_ref()
            .and_then(|p| fs::read(p).ok())
            .map(|bytes| decode_flash_buf(&bytes))
            .unwrap_or_default();
        Self { path, keys }
    }

    fn initial_keys(&self) -> &[[u16; MNEMONIC_WORDS]] {
        &self.keys
    }
}

impl KeyStore for FileKeyStore {
    fn save_keys(&mut self, keys: &[[u16; MNEMONIC_WORDS]]) -> Result<(), ()> {
        if keys.len() > MAX_KEYS {
            return Err(());
        }
        self.keys = keys.to_vec();
        if let Some(path) = &self.path {
            let buf = encode_flash_buf(keys);
            fs::write(path, buf).map_err(|_| ())?;
        }
        Ok(())
    }
}

fn decode_flash_buf(buf: &[u8]) -> Vec<[u16; MNEMONIC_WORDS]> {
    let mut keys = Vec::new();
    if buf.len() < 5 || buf[..4] != MAGIC {
        return keys;
    }
    let count = buf[4] as usize;
    if count > MAX_KEYS || buf.len() < 5 + count * ENTRY_SIZE {
        return keys;
    }
    for i in 0..count {
        let base = 5 + i * ENTRY_SIZE;
        let mut entry = [0u16; MNEMONIC_WORDS];
        for w in 0..MNEMONIC_WORDS {
            let idx = u16::from_le_bytes([buf[base + w * 2], buf[base + w * 2 + 1]]);
            if idx >= WORDLIST_LEN {
                return Vec::new();
            }
            entry[w] = idx;
        }
        keys.push(entry);
    }
    keys
}

fn encode_flash_buf(keys: &[[u16; MNEMONIC_WORDS]]) -> [u8; MAX_BUF] {
    let mut buf = [0xFFu8; MAX_BUF];
    buf[..4].copy_from_slice(&MAGIC);
    buf[4] = keys.len() as u8;
    for (i, entry) in keys.iter().enumerate() {
        let base = 5 + i * ENTRY_SIZE;
        for (w, &idx) in entry.iter().enumerate() {
            let bytes = idx.to_le_bytes();
            buf[base + w * 2] = bytes[0];
            buf[base + w * 2 + 1] = bytes[1];
        }
    }
    buf
}

struct Args {
    flash_path: Option<PathBuf>,
    tx_path: Option<PathBuf>,
    mnemonic: Option<String>,
    passphrase: Option<String>,
    dump_screens: Option<PathBuf>,
    demo: bool,
    scale: u32,
    theme_blue: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        flash_path: Some(PathBuf::from(".pico-sim-flash.bin")),
        tx_path: None,
        mnemonic: None,
        passphrase: None,
        dump_screens: None,
        demo: false,
        scale: 5,
        theme_blue: false,
    };

    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--flash" => {
                let v = it.next().ok_or("--flash needs a path")?;
                args.flash_path = Some(PathBuf::from(v));
            }
            "--ephemeral" => {
                args.flash_path = None;
            }
            "--tx" => {
                let v = it.next().ok_or("--tx needs a JSON file path")?;
                args.tx_path = Some(PathBuf::from(v));
            }
            "--mnemonic" => {
                args.mnemonic = Some(it.next().ok_or("--mnemonic needs a 12-word string")?);
            }
            "--passphrase" => {
                args.passphrase = Some(it.next().ok_or("--passphrase needs a string")?);
            }
            "--dump-screens" => {
                let v = it.next().ok_or("--dump-screens needs a directory path")?;
                args.dump_screens = Some(PathBuf::from(v));
            }
            "--demo" => {
                args.demo = true;
                args.flash_path = None;
            }
            "--scale" => {
                let v = it.next().ok_or("--scale needs an integer")?;
                args.scale = v.parse::<u32>().map_err(|_| "invalid --scale")?.clamp(1, 12);
            }
            "--blue" => {
                args.theme_blue = true;
            }
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(args)
}

fn print_help() {
    println!(
        "pico-sim — Desktop SDL2 simulator for the RP2040 btcsigner hardware wallet

Usage:
  cargo run -p pico-sim -- [options]

Options:
  --demo                 Start in ephemeral mode with a test key unlocked + demo tx ready
  --tx <file.json>       Unsigned transaction JSON file (inject on start & with key 'I')
  --dump-screens <dir>   Headlessly render all UI screens to PNGs in <dir> and exit
  --flash <path>         Simulated flash file (default: .pico-sim-flash.bin)
  --ephemeral            Keep simulated flash in RAM only (no disk file)
  --mnemonic \"<12 w>\"    Seed a 12-word BIP39 mnemonic if not already present
  --passphrase \"<p>\"     Auto-unlock key #1 with this passphrase on start
  --scale <1..12>        Pixel scale factor (default: 5 -> 640x320)
  --blue                 Use OLED blue theme instead of white
  -h, --help             Show this help

Controls:
  Left  / Backspace / A  : GP1 (BACK)  — hold 0.8s on Idle for Tools menu
  Down  / Enter     / S  : GP2 (OK)    — hold 0.8s on Idle to wipe RAM & reboot
  Right / D              : GP3 (NEXT)
  Space                  : GP9 (Morse straight key, 20 WPM)
  I                      : Inject --tx JSON into IR FrameRx (works on Idle/Receiving)
  T                      : Inject built-in demo TX (P2TR + P2WPKH self + P2A + OP_RETURN)
  Z                      : Fast-forward idle clock by +2 min (test auto-sleep / auto-lock)
  P                      : Save current 128x64 screen to pico-sim-shot.png
  Esc / Q                : Quit
"
    );
}

fn sample_os_entropy(out: &mut [u8]) {
    if let Ok(mut f) = fs::File::open("/dev/urandom") {
        use std::io::Read;
        if f.read_exact(out).is_ok() {
            return;
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    for (i, b) in out.iter_mut().enumerate() {
        let mut h = RandomState::new().build_hasher();
        h.write_u128(nanos);
        h.write_usize(i);
        *b = h.finish() as u8;
    }
}

fn parse_mnemonic_12(s: &str) -> Result<[u16; MNEMONIC_WORDS], String> {
    let words: Vec<&str> = s.split_whitespace().collect();
    if words.len() != MNEMONIC_WORDS {
        return Err(format!("expected 12 words, got {}", words.len()));
    }
    let mut out = [0u16; MNEMONIC_WORDS];
    for (i, w) in words.iter().enumerate() {
        out[i] = wordlist::word_to_index(w).ok_or_else(|| format!("unknown BIP39 word: {w}"))?;
    }
    if !bip39::verify_checksum_12(&out) {
        return Err("invalid BIP39 checksum".to_string());
    }
    Ok(out)
}

fn build_demo_tx(network: Network) -> Vec<u8> {
    let demo_mn = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let seed = bip39::mnemonic_to_seed(demo_mn, "");
    let mut sk = [0u8; 32];
    sk.copy_from_slice(&seed[..32]);
    let own = LoadedKey::from_secret(sk, network).expect("valid demo key");
    let ext = LoadedKey::from_secret([0x42; 32], network).expect("valid ext key");

    let tx = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![TxInJson {
            outpoint_tx_id:
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            outpoint_index: 0,
            sequence: 0xffff_fffd,
            script_sig: String::new(),
            script_sig_items: vec![],
            witness: vec![],
            prev_script_pub_key: Some(encode_hex(own.p2wpkh_script().as_bytes())),
            prev_amount: Some(100_000_000),
            sighash: None,
        }],
        out: vec![
            TxOutJson {
                amount: 60_000_000,
                script_pub_key: encode_hex(ext.p2tr_script().as_bytes()),
            },
            TxOutJson {
                amount: 39_984_760,
                script_pub_key: encode_hex(own.p2wpkh_script().as_bytes()),
            },
            TxOutJson {
                amount: 240,
                script_pub_key: encode_hex(&P2A_SCRIPT_BYTES),
            },
            TxOutJson {
                amount: 0,
                script_pub_key: encode_hex(
                    build_op_return(b"btcsigner-sim: long OP_RETURN message that exceeds sixty chars cleanly!").as_bytes(),
                ),
            },
        ],
    };
    tx.to_minified_json()
        .expect("serialize demo tx")
        .into_bytes()
}

fn save_screen(
    app: &App,
    display: &mut SimulatorDisplay<BinaryColor>,
    settings: &OutputSettings,
    dir: &Path,
    name: &str,
) {
    app.render(display);
    let path = dir.join(name);
    display
        .to_rgb_output_image(settings)
        .save_png(&path)
        .unwrap_or_else(|e| panic!("failed to save {}: {e}", path.display()));
    println!("  wrote {}", path.display());
}

fn dump_all_screens(dir: &Path, settings: &OutputSettings) {
    fs::create_dir_all(dir).expect("create dump dir");
    let mut display = SimulatorDisplay::<BinaryColor>::new(Size::new(128, 64));
    let mut store = FileKeyStore::open(None);
    let mut app = App::new(&[]);

    let idx = parse_mnemonic_12(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
    )
    .unwrap();
    app.add_mnemonic_indices(idx, &mut store).unwrap();
    app.unlock_key_direct(0, "").unwrap();

    // 1. Idle (1 key ready)
    save_screen(&app, &mut display, settings, dir, "01_idle.png");

    // 2. Key Manager
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "02_keys.png");

    // 3. Key Detail (unlocked menu)
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "03_key_detail.png");

    // 4. Key Info (P2WPKH text) & 5. Key Info (QR)
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "04_key_info_text.png");
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "05_key_info_qr.png");
    app.handle_back(); // -> KeyDetail

    // 6. UnlockKey (Passphrase) via Rekey menu item (idx 4)
    for _ in 0..4 {
        app.handle_next(&mut store);
    }
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "06_unlock.png");
    app.handle_back(); // -> KeyDetail
    app.handle_back(); // -> move up
    for _ in 0..6 {
        app.handle_back();
    }
    // Back on Idle now.

    // Build a comprehensive 6-output TX covering P2TR ext, P2WPKH self, P2A normal,
    // P2A high-value warning, long UTF-8 OP_RETURN, and non-zero OP_RETURN burn!
    // Fee = 100,000,000 - (50M + 49,479,760 + 240 + 500,000 + 0 + 10,000) = 10,000 sat (normal).
    let demo_mn = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let seed = bip39::mnemonic_to_seed(demo_mn, "");
    let mut sk = [0u8; 32];
    sk.copy_from_slice(&seed[..32]);
    let own = LoadedKey::from_secret(sk, Network::Bitcoin).unwrap();
    let ext = LoadedKey::from_secret([0x42; 32], Network::Bitcoin).unwrap();

    let tx = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![TxInJson {
            outpoint_tx_id:
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            outpoint_index: 0,
            sequence: 0xffff_fffd,
            script_sig: String::new(),
            script_sig_items: vec![],
            witness: vec![],
            prev_script_pub_key: Some(encode_hex(own.p2wpkh_script().as_bytes())),
            prev_amount: Some(100_000_000),
            sighash: None,
        }],
        out: vec![
            TxOutJson {
                amount: 50_000_000,
                script_pub_key: encode_hex(ext.p2tr_script().as_bytes()),
            },
            TxOutJson {
                amount: 49_479_760,
                script_pub_key: encode_hex(own.p2wpkh_script().as_bytes()),
            },
            TxOutJson {
                amount: 240,
                script_pub_key: encode_hex(&P2A_SCRIPT_BYTES),
            },
            TxOutJson {
                amount: 500_000,
                script_pub_key: encode_hex(&P2A_SCRIPT_BYTES),
            },
            TxOutJson {
                amount: 0,
                script_pub_key: encode_hex(
                    build_op_return(b"btcsigner-sim: long OP_RETURN message that exceeds sixty characters easily!").as_bytes(),
                ),
            },
            TxOutJson {
                amount: 10_000,
                script_pub_key: encode_hex(build_op_return(b"accidental burn!").as_bytes()),
            },
        ],
    };
    let raw_json = tx.to_minified_json().unwrap();
    app.inject_tx_bytes(raw_json.as_bytes());

    // 7. Receiving
    save_screen(&app, &mut display, settings, dir, "07_receiving.png");
    // 8. Review SHA
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "08_review_sha.png");
    // 9. Summary
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "09_summary.png");
    // 10..15. Each Output screen
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "10_out_p2tr_ext.png");
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "11_out_p2wpkh_self.png");
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "12_out_p2a_anchor.png");
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "13_out_p2a_high_warn.png");
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "14_out_op_return_long.png");
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "15_out_op_return_burn.png");
    // 16. Confirm
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "16_confirm.png");
    // 17. Signed (FULL mode) + 17b. Signed (PATCH mode toggle)
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "17_signed.png");
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "29_signed_patch_mode.png");
    app.handle_ok(&mut store); // back to FULL mode
    // 18. QR
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "18_qr.png");

    // 19. Confirm Delete & 20. AddingKey (with Morse-typed "ab" showing 4 candidates + FILL)
    app.handle_ok(&mut store); // -> Idle
    app.handle_next(&mut store); // -> Keys (cursor=0)
    app.handle_ok(&mut store); // -> KeyDetail
    for _ in 0..5 {
        app.handle_next(&mut store); // -> Delete key
    }
    app.handle_ok(&mut store); // -> KeyConfirm
    save_screen(&app, &mut display, settings, dir, "19_confirm_delete.png");

    app.handle_back(); // -> KeyDetail
    for _ in 0..6 {
        app.handle_back(); // -> Keys (cursor=0)
    }
    app.handle_next(&mut store); // -> + Add new key
    app.handle_ok(&mut store); // -> AddingKey (WORD 1/12)
    // Simulate tapping Morse 'a' (.-) then 'b' (-...) at 20 WPM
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
    // 'a' = . -
    tap(&mut app, 60, 60);
    tap(&mut app, 180, 600);
    // 'b' = - . . .
    tap(&mut app, 180, 60);
    tap(&mut app, 60, 60);
    tap(&mut app, 60, 60);
    tap(&mut app, 60, 600);
    save_screen(&app, &mut display, settings, dir, "20_adding_key_cands.png");

    // 21..26. New screens: Tools, KeyGen (entropy, ready, show, save), About, HighFeeWarn, Confirm HighFee
    app.handle_back(); // -> Keys
    app.handle_back(); // -> Keys cursor 0
    app.handle_back(); // -> Idle
    // Long-press BACK on Idle to enter Tools
    app.poll_buttons(true, false, false, 1_000_000, &mut store);
    app.poll_buttons(true, false, false, 1_900_000, &mut store);
    app.poll_buttons(false, false, false, 1_950_000, &mut store);
    save_screen(&app, &mut display, settings, dir, "21_tools.png");

    // Enter Key Generator (item 1)
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "22_keygen_start.png");

    // Mix 32 deterministic flips -> Ready!
    app.feed_entropy(b"pico-sim-demo-rosc-seed");
    for i in 0..32u64 {
        app.push_keygen_bit((i & 1) == 1 || (i % 3 == 0), 2_000_000 + i * 17_321);
    }
    save_screen(&app, &mut display, settings, dir, "23_keygen_ready.png");

    // Generate -> Word 1/12
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "24_keygen_word.png");

    // Advance through 12 words -> Save choice
    for _ in 0..12 {
        app.handle_next(&mut store);
    }
    save_screen(&app, &mut display, settings, dir, "25_keygen_save.png");

    // Discard -> Tools -> About
    app.handle_next(&mut store);
    app.handle_next(&mut store);
    app.handle_ok(&mut store); // -> Tools
    app.handle_next(&mut store); // item 2
    app.handle_next(&mut store); // item 3 (About)
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "26_about.png");

    // High-fee warning & Confirm with !HIGH FEE! badge
    app.handle_back(); // -> Tools
    for _ in 0..4 {
        app.handle_back(); // -> Idle
    }
    let high_fee_tx = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![TxInJson {
            outpoint_tx_id:
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            outpoint_index: 0,
            sequence: 0xffff_fffd,
            script_sig: String::new(),
            script_sig_items: vec![],
            witness: vec![],
            prev_script_pub_key: Some(encode_hex(own.p2wpkh_script().as_bytes())),
            prev_amount: Some(10_000_000),
            sighash: None,
        }],
        out: vec![TxOutJson {
            amount: 8_480_000, // fee = 1,520,000 sat = 15.2% of input
            script_pub_key: encode_hex(ext.p2tr_script().as_bytes()),
        }],
    };
    let hf_json = high_fee_tx.to_minified_json().unwrap();
    app.inject_tx_bytes(hf_json.as_bytes());
    app.handle_ok(&mut store); // Review
    app.handle_next(&mut store); // Summary
    app.handle_next(&mut store); // ReviewOut(0)
    app.handle_next(&mut store); // HighFeeWarn
    save_screen(&app, &mut display, settings, dir, "27_high_fee_warn.png");
    app.handle_next(&mut store); // Confirm (!HIGH FEE!)
    save_screen(&app, &mut display, settings, dir, "28_confirm_high_fee.png");

    // 30..33. Partial Sign (2-of-3 P2WSH multisig where Pico holds only 1 of 2 @sig keys)
    app.handle_back(); // HighFeeWarn
    app.handle_back(); // ReviewOut(0)
    app.handle_back(); // Summary
    app.handle_back(); // Review
    app.handle_back(); // Idle
    let mut ws_bytes = vec![0x52]; // OP_2
    ws_bytes.extend(btcsigner_core::op_push_bytes(&own.compressed_pubkey_bytes()));
    ws_bytes.extend(btcsigner_core::op_push_bytes(&ext.compressed_pubkey_bytes()));
    ws_bytes.push(0x52); // OP_2
    ws_bytes.push(0xae); // OP_CHECKMULTISIG
    let ws = bitcoin::ScriptBuf::from_bytes(ws_bytes.clone());
    let p2wsh_spk = bitcoin::ScriptBuf::new_p2wsh(&ws.wscript_hash());
    let partial_tx = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![TxInJson {
            outpoint_tx_id:
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            outpoint_index: 0,
            sequence: 0xffff_fffd,
            script_sig: String::new(),
            script_sig_items: vec![],
            witness: vec![
                String::new(),
                format!("@sig:{}", own.compressed_pubkey_hex()),
                format!("@sig:{}", ext.compressed_pubkey_hex()),
                encode_hex(&ws_bytes),
            ],
            prev_script_pub_key: Some(encode_hex(p2wsh_spk.as_bytes())),
            prev_amount: Some(1_000_000),
            sighash: None,
        }],
        out: vec![TxOutJson {
            amount: 990_000,
            script_pub_key: encode_hex(own.p2wpkh_script().as_bytes()),
        }],
    };
    let p_json = partial_tx.to_minified_json().unwrap();
    app.inject_tx_bytes(p_json.as_bytes());
    app.handle_ok(&mut store); // Review
    app.handle_next(&mut store); // Summary (PARTIAL SIGN)
    save_screen(&app, &mut display, settings, dir, "30_partial_summary.png");
    app.handle_next(&mut store); // ReviewOut(0)
    app.handle_next(&mut store); // Confirm (PARTIAL SIGN)
    save_screen(&app, &mut display, settings, dir, "31_partial_confirm.png");
    app.handle_ok(&mut store); // Signed (PARTIAL SIGN)
    save_screen(&app, &mut display, settings, dir, "32_partial_signed.png");
    app.handle_next(&mut store); // QR (BTCP1 1/1)
    save_screen(&app, &mut display, settings, dir, "33_partial_qr.png");
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    let output_settings = OutputSettingsBuilder::new()
        .theme(if args.theme_blue {
            BinaryColorTheme::OledBlue
        } else {
            BinaryColorTheme::OledWhite
        })
        .scale(args.scale)
        .pixel_spacing(0)
        .build();

    if let Some(dir) = &args.dump_screens {
        dump_all_screens(dir, &output_settings);
        return;
    }

    let mut store = FileKeyStore::open(args.flash_path.clone());
    let mut app = App::new(store.initial_keys());
    let mut init_ent = [0u8; 32];
    sample_os_entropy(&mut init_ent);
    app.feed_entropy(&init_ent);

    if args.demo && app.key_count() == 0 {
        let idx = parse_mnemonic_12(
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        )
        .unwrap();
        let _ = app.add_mnemonic_indices(idx, &mut store);
        let _ = app.unlock_key_direct(0, "");
    } else if let Some(mn) = &args.mnemonic {
        match parse_mnemonic_12(mn) {
            Ok(idx) => {
                if !app.key_words().iter().any(|k| k == &idx) {
                    if let Err(e) = app.add_mnemonic_indices(idx, &mut store) {
                        eprintln!("warning: failed to add mnemonic: {e}");
                    }
                }
            }
            Err(e) => {
                eprintln!("error: --mnemonic: {e}");
                std::process::exit(2);
            }
        }
    }

    if let Some(pass) = &args.passphrase {
        if app.key_count() > 0 {
            if let Err(e) = app.unlock_key_direct(0, pass) {
                eprintln!("warning: failed to unlock key #1: {e}");
            }
        }
    }

    if let Some(tx_path) = &args.tx_path {
        match fs::read(tx_path) {
            Ok(bytes) => {
                let _ = app.inject_tx_bytes(&bytes);
            }
            Err(e) => eprintln!("warning: failed to read {}: {e}", tx_path.display()),
        }
    } else if args.demo {
        let demo = build_demo_tx(app.network());
        let _ = app.inject_tx_bytes(&demo);
    }

    let mut display = SimulatorDisplay::<BinaryColor>::new(Size::new(128, 64));
    let mut window = Window::new("btcsigner Pico Simulator (128x64)", &output_settings);

    println!("btcsigner Pico Simulator running.");
    println!("  [Left/Backspace/A] BACK (hold 0.8s on Idle = Tools menu)");
    println!("  [Down/Enter/S]     OK   (hold 0.8s on Idle = wipe & reboot)");
    println!("  [Right/D]          NEXT");
    println!("  [Space]            Morse key (20 WPM)");
    println!("  [I]                Inject --tx JSON file");
    println!("  [T]                Inject demo TX (P2TR + P2WPKH self + P2A + OP_RETURN)");
    println!("  [Z]                Fast-forward idle clock +2 min (test sleep/lock)");
    println!("  [P]                Save current screen to pico-sim-shot.png");
    println!("  [Esc/Q]            Quit");
    if let Some(p) = &args.flash_path {
        println!("  Flash file: {}", p.display());
    } else {
        println!("  Flash mode: ephemeral (RAM only)");
    }

    let start = Instant::now();
    let mut time_offset_us: u64 = 0;
    let mut btn_back = false;
    let mut btn_ok = false;
    let mut btn_next = false;
    let mut btn_morse = false;

    app.render(&mut display);
    window.update(&display);

    'main: loop {
        let mut step = StepResult::default();

        for event in window.events() {
            match event {
                SimulatorEvent::Quit => break 'main,
                SimulatorEvent::KeyDown {
                    keycode, repeat, ..
                } => match keycode {
                    Keycode::Escape | Keycode::Q => break 'main,
                    Keycode::Left | Keycode::Backspace | Keycode::A => btn_back = true,
                    Keycode::Down | Keycode::Return | Keycode::KpEnter | Keycode::S => {
                        btn_ok = true
                    }
                    Keycode::Right | Keycode::D => btn_next = true,
                    Keycode::Space => btn_morse = true,
                    Keycode::I if !repeat => {
                        if let Some(path) = &args.tx_path {
                            match fs::read(path) {
                                Ok(bytes) => {
                                    println!("[sim] injected {} ({} B)", path.display(), bytes.len());
                                    step.merge(app.inject_tx_bytes(&bytes));
                                }
                                Err(e) => eprintln!("[sim] failed to read {}: {e}", path.display()),
                            }
                        } else {
                            println!("[sim] no --tx file specified; pass --tx <file.json> or press T for demo tx");
                        }
                    }
                    Keycode::T if !repeat => {
                        let demo = build_demo_tx(app.network());
                        println!("[sim] injected demo TX ({} B)", demo.len());
                        step.merge(app.inject_tx_bytes(&demo));
                    }
                    Keycode::Z if !repeat => {
                        time_offset_us = time_offset_us.saturating_add(SCREEN_OFF_MICROS);
                        println!("[sim] fast-forwarded idle clock +2 min");
                    }
                    Keycode::P if !repeat => {
                        match display
                            .to_rgb_output_image(&output_settings)
                            .save_png("pico-sim-shot.png")
                        {
                            Ok(()) => println!("[sim] saved pico-sim-shot.png"),
                            Err(e) => eprintln!("[sim] screenshot failed: {e}"),
                        }
                    }
                    _ => {}
                },
                SimulatorEvent::KeyUp { keycode, .. } => match keycode {
                    Keycode::Left | Keycode::Backspace | Keycode::A => btn_back = false,
                    Keycode::Down | Keycode::Return | Keycode::KpEnter | Keycode::S => {
                        btn_ok = false
                    }
                    Keycode::Right | Keycode::D => btn_next = false,
                    Keycode::Space => btn_morse = false,
                    _ => {}
                },
                _ => {}
            }
        }

        let now_us = (start.elapsed().as_micros() as u64).saturating_add(time_offset_us);
        if app.needs_entropy() {
            let mut sample = [0u8; 4];
            sample_os_entropy(&mut sample);
            app.feed_entropy(&sample);
        }
        step.merge(app.tick_morse(btn_morse, now_us));
        step.merge(app.poll_buttons(btn_back, btn_ok, btn_next, now_us, &mut store));
        step.merge(app.tick_idle(now_us));

        if let Some((hex, txid)) = step.signed_log {
            println!("\n[sim] signed txid: {txid}");
            println!("[sim] signed hex:\n{hex}\n");
        }

        if let Some(on) = step.display_power {
            if !on {
                let _ = display.clear(BinaryColor::Off);
                println!("[sim] OLED power OFF (idle screen saver)");
            } else {
                println!("[sim] OLED power ON (woken)");
            }
        }

        if step.redraw && !app.is_screen_off() {
            app.render(&mut display);
        }
        window.update(&display);

        if step.pending_work {
            let work_res = app.run_pending_work();
            if work_res.redraw {
                app.render(&mut display);
                window.update(&display);
            }
        }

        if step.request_reset {
            thread::sleep(Duration::from_millis(200));
            app.soft_reset();
            let mut reseed = [0u8; 32];
            sample_os_entropy(&mut reseed);
            app.feed_entropy(&reseed);
            btn_back = false;
            btn_ok = false;
            btn_next = false;
            btn_morse = false;
            println!("[sim] soft reboot complete (all RAM keys wiped)");
            app.render(&mut display);
            window.update(&display);
        }

        thread::sleep(Duration::from_millis(5));
    }
}
