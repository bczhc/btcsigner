//! Desktop SDL2 simulator for the RP2040 offline Bitcoin signer (`btcsigner-pico-app`).
//!
//! Runs the exact same `no_std` state machine, Morse keyer, BIP39 derivation,
//! Bitcoin signing, and 128x64 `embedded-graphics` renderer as the Pico hardware.

mod script;
mod storage;

use std::collections::hash_map::RandomState;
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bitcoin::Network;
use btcsigner_core::derivation::Coordinates;
use btcsigner_core::hex_util::encode_hex;
use btcsigner_core::key::LoadedKey;
use btcsigner_core::model::{TxInJson, TxJson, TxOutJson};
use btcsigner_core::script::{build_op_return, P2A_SCRIPT_BYTES};
use btcsigner_pico_app::app::{App, StepResult, Ui, MNEMONIC_WORDS, SCREEN_OFF_MICROS};
use btcsigner_pico_app::journal::Journal;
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
use serde::Deserialize;
use storage::SimFlash;

type SimStore = Journal<SimFlash>;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SimConfig {
    #[serde(default)]
    network: Option<String>,
    #[serde(default)]
    ephemeral: Option<bool>,
    #[serde(default)]
    keys: Vec<SimKeyConfig>,
    #[serde(default)]
    txs: Vec<SimTxEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SimKeyConfig {
    mnemonic: String,
    #[serde(default)]
    passphrase: String,
    #[serde(default = "default_true")]
    unlock: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum SimTxEntry {
    Path(String),
    Inline(TxJson),
}

pub(crate) struct LoadedTx {
    pub label: String,
    pub source: Option<PathBuf>,
    pub minified_json: String,
}

struct Args {
    flash_path: Option<PathBuf>,
    config_path: Option<PathBuf>,
    script_path: Option<String>,
    tx_paths: Vec<PathBuf>,
    tx_dir: Option<PathBuf>,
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
        config_path: None,
        script_path: None,
        tx_paths: Vec::new(),
        tx_dir: None,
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
            "--config" => {
                let v = it.next().ok_or("--config needs a JSON config path")?;
                args.config_path = Some(PathBuf::from(v));
            }
            "--script" => {
                let v = it.next().ok_or("--script needs a file path or '-' for stdin")?;
                args.script_path = Some(v);
            }
            "--tx" => {
                let v = it.next().ok_or("--tx needs a JSON file path")?;
                args.tx_paths.push(PathBuf::from(v));
            }
            "--tx-dir" => {
                let v = it.next().ok_or("--tx-dir needs a directory path")?;
                args.tx_dir = Some(PathBuf::from(v));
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
  --demo                 Load crates/pico-sim/demos/demo-config.json (key + 6 demo TX JSONs)
  --config <sim.json>    Load simulator config (network, keys, list of TX JSON files or inline TXs)
  --script <file|->      Headless hardware-accurate script driver (buttons/morse/IR/wait/shot/state)
  --tx <file.json>       Add unsigned TX JSON file to playlist (repeatable)
  --tx-dir <dir>         Load all *.json TX files in <dir> (excluding *-config.json)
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
  T                      : Cycle & inject next TX from loaded playlist (re-reads file on disk)
  1..9                   : Directly inject TX #1..#9 from loaded playlist
  I                      : Re-inject currently selected TX
  Z                      : Fast-forward idle clock by +2 min (test auto-sleep / auto-lock)
  P                      : Save current 128x64 screen to pico-sim-shot.png
  Esc / Q                : Quit
"
    );
}

pub(crate) fn load_tx_file(path: &Path) -> Result<LoadedTx, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let tx: TxJson = serde_json::from_str(&raw)
        .map_err(|e| format!("invalid TxJson in {}: {e}", path.display()))?;
    let minified = tx
        .to_minified_json()
        .map_err(|e| format!("serialize {}: {e}", path.display()))?;
    let label = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    Ok(LoadedTx {
        label,
        source: Some(path.to_path_buf()),
        minified_json: minified,
    })
}

fn load_tx_dir(dir: &Path) -> Result<Vec<LoadedTx>, String> {
    let mut paths: Vec<PathBuf> = fs::read_dir(dir)
        .map_err(|e| format!("failed to read dir {}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| {
            p.extension().and_then(|e| e.to_str()) == Some("json")
                && !p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with("-config.json"))
        })
        .collect();
    paths.sort();
    let mut out = Vec::with_capacity(paths.len());
    for p in paths {
        out.push(load_tx_file(&p)?);
    }
    Ok(out)
}

fn default_demo_config_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("demos")
        .join("demo-config.json")
}

fn inject_playlist_tx(app: &mut App, playlist: &mut [LoadedTx], idx: usize) -> StepResult {
    let total = playlist.len();
    let Some(item) = playlist.get_mut(idx) else {
        return StepResult::default();
    };
    // Re-read from disk if backed by a file so live edits to the JSON file take effect immediately!
    if let Some(src) = &item.source {
        if let Ok(reloaded) = load_tx_file(src) {
            item.minified_json = reloaded.minified_json;
        }
    }
    println!(
        "\n[sim] injected TX [{}/{}] {} ({} B)",
        idx + 1,
        total,
        item.label,
        item.minified_json.len()
    );
    if let Some(src) = &item.source {
        println!("[sim] file: {}", src.display());
    }
    println!("[sim] draft JSON:\n{}", item.minified_json);
    app.inject_tx_bytes(item.minified_json.as_bytes())
}

pub(crate) fn sample_os_entropy(out: &mut [u8]) {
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

pub(crate) fn sample_sim_adc_entropy(out: &mut [u16; 5]) {
    let mut raw = [0u8; 10];
    sample_os_entropy(&mut raw);
    for (i, slot) in out.iter_mut().enumerate() {
        *slot = u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]) & 0x0FFF;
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
    let mut leaves = [[0; 32]; 3];
    Coordinates::default()
        .derive(&seed, network, &mut leaves)
        .unwrap();
    let own = LoadedKey::from_secret(leaves[0], network).expect("valid demo key");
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
    let mut store = Journal::new(SimFlash::open(None).unwrap());
    let mut app = App::boot(Network::Bitcoin, &mut store).unwrap();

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
    save_screen(&app, &mut display, settings, dir, "64_fields.png");
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "04_key_info_text.png");
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "05_key_info_qr.png");
    app.handle_back();
    app.handle_back(); // -> KeyDetail
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    app.handle_next(&mut store);
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "65_taproot_fields.png");
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "66_tweaked_public.png");
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "67_path.png");
    for _ in 0..6 {
        app.handle_back();
    }

    // 6. UnlockKey (Passphrase) via Rekey menu item (idx 4)
    for _ in 0..4 {
        app.handle_next(&mut store);
    }
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "06_unlock.png");
    app.handle_ok(&mut store);
    for _ in 0..8 {
        app.run_pending_work();
    }
    save_screen(&app, &mut display, settings, dir, "42_computing.png");
    while app.run_pending_work().pending_work {}
    for _ in 0..2 {
        app.handle_back();
    }
    // Back on Idle now.

    // Build a comprehensive 6-output TX covering P2TR ext, P2WPKH self, P2A normal,
    // P2A high-value warning, long UTF-8 OP_RETURN, and non-zero OP_RETURN burn!
    // Fee = 100,000,000 - (50M + 49,479,760 + 240 + 500,000 + 0 + 10,000) = 10,000 sat (normal).
    let demo_mn = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let seed = bip39::mnemonic_to_seed(demo_mn, "");
    let mut leaves = [[0; 32]; 3];
    Coordinates::default()
        .derive(&seed, Network::Bitcoin, &mut leaves)
        .unwrap();
    let own = LoadedKey::from_secret(leaves[0], Network::Bitcoin).unwrap();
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
        app.handle_next(&mut store); // -> Key options
    }
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "43_key_options.png");
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "44_edit_memo.png");
    app.handle_back();
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "45_clear_memo.png");
    app.handle_back();
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "46_word_hint.png");
    app.handle_back();
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "68_derivation.png");
    app.handle_ok(&mut store);
    app.handle_next(&mut store);
    save_screen(&app, &mut display, settings, dir, "69_edit_account.png");
    app.handle_ok(&mut store);
    for _ in 0..3 {
        app.handle_next(&mut store);
    }
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "70_confirm_path.png");
    for _ in 0..5 {
        app.handle_back();
    }
    app.handle_ok(&mut store); // Key options
    for _ in 0..4 {
        app.handle_next(&mut store);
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

    // Enter Key Generator (item 1) with simulated ROSC + 5-channel ADC hardware noise active
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    // Entering the generator resets health checks. Supply a baseline and four changes.
    app.feed_entropy(b"pico-sim-demo-rosc-seed-bytes-01");
    for n in 0..5 {
        app.feed_adc_entropy(&[1820 + n, 412 + n, 955 - n, 2104 + n, 3011 - n]);
    }
    assert_eq!(app.hw_entropy_health(), (true, true));
    save_screen(&app, &mut display, settings, dir, "22_keygen_start.png");

    // Simulate 16 varied Morse taps (= 32 edges) + 1 active press (33/128, MORSE pill lit, [GEN] ready!)
    let mut kt: u64 = 2_000_000;
    for i in 0..16u64 {
        app.feed_entropy(b"simulated-rosc");
        app.feed_adc_entropy(&[i as u16; 5]);
        app.tick_morse(true, kt);
        kt += 38_000 + (i * 19_421) % 140_000;
        app.tick_morse(true, kt);
        kt += 12_000;
        app.tick_morse(false, kt);
        kt += 42_000 + (i * 27_913) % 165_000;
        app.tick_morse(false, kt);
    }
    // Hold Morse key down on tap #17 so the live MORSE pill lights up in the screenshot
    app.tick_morse(true, kt + 53_719);
    save_screen(&app, &mut display, settings, dir, "23_keygen_ready.png");
    app.tick_morse(true, kt + 95_000);
    app.tick_morse(false, kt + 120_000);

    // Generate -> Word 1/12
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "24_keygen_word.png");

    // Advance through 12 words -> KeyGenVerify -> KeyGenSave
    for _ in 0..12 {
        app.handle_next(&mut store);
    }
    save_screen(&app, &mut display, settings, dir, "34_keygen_verify.png");
    for _ in 0..2 {
        if let Some(target) = app.keygen_verify_correct_cursor() {
            for _ in 0..target {
                app.handle_next(&mut store);
            }
            app.handle_ok(&mut store);
        }
    }
    save_screen(&app, &mut display, settings, dir, "25_keygen_save.png");

    // Discard -> Tools -> Morse Gap -> Brightness -> OLED Refresh -> Screen Off -> Auto Lock -> About
    app.handle_next(&mut store);
    app.handle_next(&mut store);
    app.handle_ok(&mut store); // -> Tools
    app.handle_next(&mut store); // item 2 (Morse Gap)
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "37_morse_gap.png");
    app.handle_ok(&mut store); // unchanged -> Tools
    app.handle_next(&mut store); // item 3 (Brightness)
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "38_oled_brightness.png");
    app.handle_ok(&mut store); // unchanged -> Tools
    app.handle_next(&mut store); // item 4 (OLED Refresh)
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "39_oled_refresh.png");
    app.handle_ok(&mut store); // unchanged -> Tools
    app.handle_next(&mut store); // item 5 (Screen Off)
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "40_screen_off.png");
    app.handle_ok(&mut store); // unchanged -> Tools
    app.handle_next(&mut store); // item 6 (Auto Lock)
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "41_auto_lock.png");
    app.handle_ok(&mut store); // unchanged -> Tools
    app.handle_next(&mut store); // item 7 (About)
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "26_about.png");
    app.handle_back(); // -> Tools (item 7)
    app.handle_next(&mut store); // item 8 (Lock & Wipe)
    app.handle_next(&mut store); // item 9 (Arcade)
    app.handle_ok(&mut store); // -> Arcade menu (cursor 0)
    save_screen(&app, &mut display, settings, dir, "47_arcade_menu.png");

    let mut dt = 3_000_000u64;
    // 0. Dino Run (Ready -> Playing -> GameOver)
    app.handle_ok(&mut store);
    save_screen(&app, &mut display, settings, dir, "48_dino_ready.png");
    app.handle_ok(&mut store);
    app.tick_idle(dt);
    for _ in 0..34 {
        dt += btcsigner_pico_app::dino::FRAME_MICROS;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "49_dino_playing.png");
    for _ in 0..120 {
        dt += btcsigner_pico_app::dino::FRAME_MICROS;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "50_dino_gameover.png");
    app.handle_back(); // -> Arcade (0)

    // 1. Morse Invaders
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    app.handle_ok(&mut store); // start
    for _ in 0..40 {
        dt += 33_333;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "51_morse_invaders.png");
    app.handle_back(); // -> Arcade (1)

    // 2. Flappy Bit
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    app.handle_ok(&mut store); // start flap
    for _ in 0..24 {
        dt += 33_333;
        app.tick_idle(dt);
    }
    app.handle_ok(&mut store); // mid-air flap
    for _ in 0..6 {
        dt += 33_333;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "52_flappy_bit.png");
    app.handle_back(); // -> Arcade (2)

    // 3. Brick Breaker
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    app.handle_ok(&mut store); // launch
    for _ in 0..20 {
        dt += 33_333;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "53_brick_breaker.png");
    app.handle_ok(&mut store); // pause
    app.handle_back(); // -> Arcade (3)

    // 4. Snake
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    app.handle_ok(&mut store); // start
    for _ in 0..4 {
        dt += 160_000;
        app.tick_idle(dt);
    }
    app.handle_next(&mut store); // turn right
    for _ in 0..3 {
        dt += 160_000;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "54_snake.png");
    app.handle_ok(&mut store); // pause
    app.handle_back(); // -> Arcade (4)

    // 5. Life Lab (Glider Gun)
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    for _ in 0..25 {
        dt += 95_000;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "55_life_lab.png");
    app.handle_back(); // -> Arcade (5)

    // 6. 3D Toybox (Donut, Cube, Starfield)
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    for _ in 0..10 {
        dt += 33_333;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "56_3d_donut.png");
    app.handle_next(&mut store); // -> Cube
    for _ in 0..10 {
        dt += 33_333;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "57_3d_cube.png");
    app.handle_next(&mut store); // -> Starfield
    for _ in 0..10 {
        dt += 33_333;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "58_3d_starfield.png");
    app.handle_back(); // -> Arcade (6)

    // 7. Entropy Oracle (D6 face + I-Ching 64 hexagram)
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    app.handle_next(&mut store); // D20 -> D6
    app.handle_ok(&mut store); // roll D6
    for _ in 0..10 {
        dt += 50_000;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "59_oracle_d6.png");
    app.handle_next(&mut store); // Coin
    app.handle_next(&mut store); // I-Ching
    for _ in 0..6 {
        dt += 71_234;
        app.tick_idle(dt);
        app.handle_ok(&mut store);
    }
    save_screen(&app, &mut display, settings, dir, "60_oracle_iching.png");
    app.handle_back(); // -> Arcade (7)

    // 8. Tiny Miner (ECO default + OK toggles MAX)
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    for _ in 0..12 {
        dt += 55_000;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "61_tiny_miner_eco.png");
    app.handle_ok(&mut store); // toggle MAX full-throttle!
    for _ in 0..10 {
        dt += 15_000;
        app.tick_idle(dt);
    }
    save_screen(&app, &mut display, settings, dir, "62_tiny_miner_max.png");
    app.handle_back(); // -> Arcade (8)

    // 9. 3D StarRun (first-person 3D wireframe trench shooter)
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    app.handle_ok(&mut store); // start
    for _ in 0..18 {
        dt += 33_333;
        app.tick_idle(dt);
    }
    app.tick_morse(true, dt + 10_000); // fire twin converging lasers!
    save_screen(&app, &mut display, settings, dir, "63_3d_starrun.png");
    app.tick_morse(false, dt + 25_000);
    app.handle_ok(&mut store); // pause
    app.handle_back(); // -> Arcade (9)

    // Exit Arcade (9 -> 0 -> Tools) -> Idle
    for _ in 0..10 {
        app.handle_back();
    }
    // High-fee warning & Confirm with !HIGH FEE! badge
    for _ in 0..10 {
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
    app.handle_ok(&mut store); // QR (BTCP1 1/1) — now OK opens QR!
    save_screen(&app, &mut display, settings, dir, "33_partial_qr.png");

    // 35..36. LockTime warning + extreme large BTC Confirm screen
    app.handle_ok(&mut store); // -> Idle
    let lock_tx = TxJson {
        version: 2,
        lock_time: 1_999_999_999,
        input: vec![TxInJson {
            outpoint_tx_id:
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            outpoint_index: 0,
            sequence: 0xffff_fffe,
            script_sig: String::new(),
            script_sig_items: vec![],
            witness: vec![],
            prev_script_pub_key: Some(encode_hex(own.p2wpkh_script().as_bytes())),
            prev_amount: Some(21_000_000_000_000), // 210,000 BTC
            sighash: None,
        }],
        out: vec![TxOutJson {
            amount: 20_999_999_990_000,
            script_pub_key: encode_hex(ext.p2tr_script().as_bytes()),
        }],
    };
    let lock_json = lock_tx.to_minified_json().unwrap();
    app.inject_tx_bytes(lock_json.as_bytes());
    app.handle_ok(&mut store); // Review
    app.handle_next(&mut store); // Summary
    app.handle_next(&mut store); // LockTimeWarn
    save_screen(&app, &mut display, settings, dir, "35_locktime_warn.png");
    app.handle_next(&mut store); // ReviewOut(0)
    app.handle_next(&mut store); // Confirm (210,000 BTC)
    save_screen(&app, &mut display, settings, dir, "36_confirm_large_btc.png");
}

fn seed_device(app: &mut App) {
    let mut init_ent = [0u8; 32];
    sample_os_entropy(&mut init_ent);
    app.feed_entropy(&init_ent);
    let mut init_adc = [0u16; 5];
    for _ in 0..4 {
        sample_sim_adc_entropy(&mut init_adc);
        app.feed_adc_entropy(&init_adc);
    }
    // Seed the dedicated Arcade entropy pool with independent OS samples.
    let mut arcade_ent = [0u8; 32];
    sample_os_entropy(&mut arcade_ent);
    app.feed_arcade_entropy(&arcade_ent);
    sample_sim_adc_entropy(&mut init_adc);
    app.feed_arcade_adc_entropy(&init_adc);
}

fn reset_device(app: &mut App, store: &mut SimStore) {
    if let Err(e) = app.soft_reset(store) {
        eprintln!("error: cannot reload mainnet key storage after reset: {e:?}");
        std::process::exit(2);
    }
    seed_device(app);
}

// As on the Pico, stop after a write with unknown commit status.
fn check_flash(store: &SimStore) {
    if store.needs_reopen() {
        eprintln!("error: simulated flash write failed. Restart and check saved keys");
        std::process::exit(2);
    }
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

    let effective_config = args
        .config_path
        .clone()
        .or_else(|| args.demo.then(default_demo_config_path));

    let loaded_config: Option<(PathBuf, SimConfig)> = if let Some(cfg_path) = effective_config {
        let raw = fs::read_to_string(&cfg_path).unwrap_or_else(|e| {
            eprintln!("error: failed to read config {}: {e}", cfg_path.display());
            std::process::exit(2);
        });
        let cfg: SimConfig = serde_json::from_str(&raw).unwrap_or_else(|e| {
            eprintln!("error: invalid sim config {}: {e}", cfg_path.display());
            std::process::exit(2);
        });
        Some((cfg_path, cfg))
    } else {
        None
    };

    let flash_path = if loaded_config
        .as_ref()
        .and_then(|(_, c)| c.ephemeral)
        .unwrap_or(false)
    {
        None
    } else {
        args.flash_path.clone()
    };

    // Select the network before reading any keys or importing config mnemonics.
    let network = loaded_config
        .as_ref()
        .and_then(|(_, cfg)| cfg.network.as_deref())
        .map_or(Ok(Network::Bitcoin), btcsigner_core::parse_network)
        .unwrap_or_else(|e| {
            eprintln!("error: {e}");
            std::process::exit(2);
        });
    let flash = SimFlash::open(flash_path.as_deref()).unwrap_or_else(|e| {
        eprintln!("error: cannot open simulated flash: {e}");
        std::process::exit(2);
    });
    let mut store = Journal::new(flash);
    let mut app = App::boot(network, &mut store).unwrap_or_else(|e| {
        eprintln!("error: cannot read {network} key storage: {e:?}");
        std::process::exit(2);
    });
    seed_device(&mut app);

    let mut playlist: Vec<LoadedTx> = Vec::new();

    if let Some((cfg_path, cfg)) = &loaded_config {
        for k in &cfg.keys {
            match parse_mnemonic_12(&k.mnemonic) {
                Ok(idx) => {
                    let pos = if let Some(existing) =
                        app.key_words().iter().position(|w| w == &idx)
                    {
                        existing
                    } else {
                        if let Err(e) = app.add_mnemonic_indices(idx, &mut store) {
                            eprintln!("warning: failed to add config key: {e}");
                            continue;
                        }
                        app.key_count() - 1
                    };
                    if k.unlock {
                        if let Err(e) = app.unlock_key_direct(pos, &k.passphrase) {
                            eprintln!("warning: failed to unlock config key #{}: {e}", pos + 1);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("error: invalid mnemonic in {}: {e}", cfg_path.display());
                    std::process::exit(2);
                }
            }
        }
        let base_dir = cfg_path.parent().unwrap_or_else(|| Path::new("."));
        for (i, entry) in cfg.txs.iter().enumerate() {
            match entry {
                SimTxEntry::Path(rel) => {
                    let p = Path::new(rel);
                    let resolved = if p.is_absolute() || p.exists() {
                        p.to_path_buf()
                    } else {
                        base_dir.join(p)
                    };
                    match load_tx_file(&resolved) {
                        Ok(t) => playlist.push(t),
                        Err(e) => eprintln!("warning: {e}"),
                    }
                }
                SimTxEntry::Inline(tx) => match tx.to_minified_json() {
                    Ok(minified_json) => playlist.push(LoadedTx {
                        label: format!("inline #{}", i + 1),
                        source: None,
                        minified_json,
                    }),
                    Err(e) => eprintln!("warning: inline tx #{}: {e}", i + 1),
                },
            }
        }
    }

    if let Some(mn) = &args.mnemonic {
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

    check_flash(&store);
    if let Some(pass) = &args.passphrase {
        if app.key_count() > 0 {
            if let Err(e) = app.unlock_key_direct(0, pass) {
                eprintln!("warning: failed to unlock key #1: {e}");
            }
        }
    }

    if let Some(dir) = &args.tx_dir {
        match load_tx_dir(dir) {
            Ok(items) => playlist.extend(items),
            Err(e) => eprintln!("warning: {e}"),
        }
    }
    for tx_path in &args.tx_paths {
        match load_tx_file(tx_path) {
            Ok(item) => playlist.push(item),
            Err(e) => eprintln!("warning: {e}"),
        }
    }

    if let Some(script_arg) = &args.script_path {
        if let Err(e) = script::run_script(
            script_arg,
            &mut app,
            &mut store,
            &mut playlist,
            &output_settings,
        ) {
            eprintln!("script error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let mut active_tx_idx: usize = 0;
    if !playlist.is_empty() {
        let _ = inject_playlist_tx(&mut app, &mut playlist, active_tx_idx);
    }

    let mut display = SimulatorDisplay::<BinaryColor>::new(Size::new(128, 64));
    let mut window = Window::new("btcsigner Pico Simulator (128x64)", &output_settings);

    println!("\nbtcsigner Pico Simulator running.");
    println!("  [Left/Backspace/A] BACK (hold 0.8s on Idle = Tools menu)");
    println!("  [Down/Enter/S]     OK   (hold 0.8s on Idle = wipe & reboot)");
    println!("  [Right/D]          NEXT");
    println!("  [Space]            Morse key (20 WPM)");
    println!("  [T]                Cycle & inject next TX in playlist");
    println!("  [1..9]             Inject TX #1..#9 directly");
    println!("  [I]                Re-inject active TX (re-reads JSON file)");
    println!("  [Z]                Fast-forward idle clock +2 min (test sleep/lock)");
    println!("  [P]                Save current screen to pico-sim-shot.png");
    println!("  [Esc/Q]            Quit");
    if let Some(p) = &flash_path {
        println!("  Flash file: {}", p.display());
    } else {
        println!("  Flash mode: ephemeral (RAM only)");
    }
    if !playlist.is_empty() {
        println!("  Loaded TX playlist ({}):", playlist.len());
        for (i, item) in playlist.iter().enumerate() {
            println!("    [{}] {}", i + 1, item.label);
        }
    }

    let start = Instant::now();
    let mut cat = btcsigner_pico_app::ui::cat::Animation::default();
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
                    Keycode::Left | Keycode::Backspace | Keycode::A => {
                        btn_back = true;
                        if app.ui() == Ui::ComputingUnlock {
                            step.merge(app.handle_back());
                        }
                    }
                    Keycode::Down | Keycode::Return | Keycode::KpEnter | Keycode::S => {
                        btn_ok = true
                    }
                    Keycode::Right | Keycode::D => btn_next = true,
                    Keycode::Space => btn_morse = true,
                    Keycode::I if !repeat => {
                        if !playlist.is_empty() {
                            step.merge(inject_playlist_tx(&mut app, &mut playlist, active_tx_idx));
                        } else {
                            println!("[sim] playlist empty; pass --tx <file.json>, --tx-dir <dir>, --config <sim.json>, or --demo");
                        }
                    }
                    Keycode::T if !repeat => {
                        if !playlist.is_empty() {
                            active_tx_idx = (active_tx_idx + 1) % playlist.len();
                            step.merge(inject_playlist_tx(&mut app, &mut playlist, active_tx_idx));
                        } else {
                            let demo = build_demo_tx(app.network());
                            println!("[sim] injected built-in fallback demo TX ({} B)", demo.len());
                            step.merge(app.inject_tx_bytes(&demo));
                        }
                    }
                    Keycode::Num1
                    | Keycode::Num2
                    | Keycode::Num3
                    | Keycode::Num4
                    | Keycode::Num5
                    | Keycode::Num6
                    | Keycode::Num7
                    | Keycode::Num8
                    | Keycode::Num9
                        if !repeat =>
                    {
                        let idx = match keycode {
                            Keycode::Num1 => 0,
                            Keycode::Num2 => 1,
                            Keycode::Num3 => 2,
                            Keycode::Num4 => 3,
                            Keycode::Num5 => 4,
                            Keycode::Num6 => 5,
                            Keycode::Num7 => 6,
                            Keycode::Num8 => 7,
                            _ => 8,
                        };
                        if idx < playlist.len() {
                            active_tx_idx = idx;
                            step.merge(inject_playlist_tx(&mut app, &mut playlist, active_tx_idx));
                        }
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
            let mut sample = [0u8; 5];
            sample_os_entropy(&mut sample);
            app.feed_entropy(&sample);
            let mut adc_sample = [0u16; 5];
            sample_sim_adc_entropy(&mut adc_sample);
            app.feed_adc_entropy(&adc_sample);
            step.merge(app.tick_keygen_vis(now_us));
        } else if app.needs_arcade_entropy() {
            let mut sample = [0u8; 5];
            sample_os_entropy(&mut sample);
            app.feed_arcade_entropy(&sample);
            let mut adc_sample = [0u16; 5];
            sample_sim_adc_entropy(&mut adc_sample);
            app.feed_arcade_adc_entropy(&adc_sample);
        }
        step.merge(app.tick_morse(btn_morse, now_us));
        step.merge(app.poll_buttons(btn_back, btn_ok, btn_next, now_us, &mut store));
        check_flash(&store);
        step.merge(app.tick_idle(now_us));
        // Show the initial frame, then process SDL events between unlock batches.
        if app.ui() == Ui::ComputingUnlock && !step.pending_work {
            step.merge(app.run_pending_work());
        }

        if let Some((hex, txid)) = step.signed_log {
            println!("\n[sim] signed txid: {txid}");
            if txid != "PARTIAL" {
                println!("[sim] signed hex:\n{hex}");
            }
            if let Some(patch) = app.signed_patch_text() {
                println!("[sim] BTCP1 patch:\n{patch}\n");
            }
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
            cat.reset(now_us);
            app.render(&mut display);
        } else if !app.is_screen_off() {
            cat.tick(&mut display, app.ui(), now_us);
        }
        window.update(&display);

        if step.request_reset {
            thread::sleep(Duration::from_millis(200));
            reset_device(&mut app, &mut store);
            btn_back = false;
            btn_ok = false;
            btn_next = false;
            btn_morse = false;
            println!("[sim] soft reboot complete (all RAM keys wiped)");
            cat.reset(now_us);
            app.render(&mut display);
            window.update(&display);
        }

        thread::sleep(Duration::from_millis(if step.pending_work { 40 } else { 5 }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use btcsigner_core::patch::{apply_sig_patch, sign_to_patch};

    #[test]
    fn all_demo_configs_and_tx_jsons_validate_and_sign() {
        let cfg_a_path = default_demo_config_path();
        let cfg_a: SimConfig =
            serde_json::from_str(&fs::read_to_string(&cfg_a_path).unwrap()).unwrap();
        assert_eq!(cfg_a.keys.len(), 1);
        assert_eq!(cfg_a.txs.len(), 6);

        let cfg_b_path = cfg_a_path.parent().unwrap().join("cosigner-b-config.json");
        let cfg_b: SimConfig =
            serde_json::from_str(&fs::read_to_string(&cfg_b_path).unwrap()).unwrap();
        assert_eq!(cfg_b.keys.len(), 1);

        let load_key = |k: &SimKeyConfig| {
            let seed = bip39::mnemonic_to_seed(&k.mnemonic, &k.passphrase);
            let mut leaves = [[0; 32]; 3];
            Coordinates::default()
                .derive(&seed, Network::Bitcoin, &mut leaves)
                .unwrap();
            leaves.map(|secret| LoadedKey::from_secret(secret, Network::Bitcoin).unwrap())
        };
        let key_a = load_key(&cfg_a.keys[0]);
        let key_b = load_key(&cfg_b.keys[0]);

        let dir = cfg_a_path.parent().unwrap();
        let txs = load_tx_dir(dir).unwrap();
        assert_eq!(txs.len(), 6);

        for item in &txs {
            let tx_json: TxJson = serde_json::from_str(&item.minified_json).unwrap();
            let out_a = sign_to_patch(&tx_json, &key_a, &[]).unwrap();
            if item.label.contains("partial") {
                assert!(!out_a.complete, "{} should be partial for Key A", item.label);
                let out_b = sign_to_patch(&tx_json, &key_b, &[]).unwrap();
                assert!(!out_b.complete, "{} should be partial for Key B", item.label);
                // Parallel merge: B first, then A -> complete!
                let m1 = apply_sig_patch(&tx_json, &out_b.patch).unwrap();
                assert!(!m1.complete);
                let m2 = apply_sig_patch(&m1.tx_json, &out_a.patch).unwrap();
                assert!(m2.complete, "{} should be complete after A+B", item.label);
                assert!(m2.signed_hex.is_some());
            } else {
                assert!(out_a.complete, "{} should be complete for Key A", item.label);
            }
        }
    }
}
