//! Drive the simulator executable through physical button/IR/Morse events.
use serde_json::Value;
use std::{
    io::Write,
    process::{Command, Stdio},
};

fn simulate(mode: &str, script: &str) -> (Vec<Value>, String) {
    simulate_with(&[mode], script)
}

fn simulate_with(args: &[&str], script: &str) -> (Vec<Value>, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pico-sim"))
        .args(args)
        .args(["--script", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    let log = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{log}");
    let states = log
        .lines()
        .filter(|s| s.starts_with('{'))
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    (states, log)
}

#[test]
fn flash_is_separate_across_switch_reset_and_process_restart() {
    use btcsigner_pico_app::{bip39, wordlist};
    use std::fs;
    let dir = std::env::temp_dir().join(format!("btcsigner-flash-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let flash = dir.join("flash.bin");
    let cfg = dir.join("config.json");
    let args = [
        "--flash",
        flash.to_str().unwrap(),
        "--config",
        cfg.to_str().unwrap(),
    ];
    let configure = |network: &str, range: std::ops::Range<u8>| {
        let keys: Vec<_> = range
            .map(|i| {
                let mnemonic = bip39::entropy_to_indices_12(&[i; 16])
                    .map(|idx| wordlist::index_to_word(idx).unwrap())
                    .join(" ");
                serde_json::json!({"mnemonic": mnemonic, "unlock": i == 0 || i == 8})
            })
            .collect();
        fs::write(
            &cfg,
            serde_json::json!({"network": network, "keys": keys}).to_string(),
        )
        .unwrap();
    };
    configure("mainnet", 0..1);
    let (s, _) = simulate_with(&args, "state\nhold back 900\npress ok\nstate\n");
    assert_eq!(s[0]["unlocked"], 1);
    assert_eq!(s[1]["network"], "testnet4");
    assert_eq!(s[1]["keys"], 0);
    assert_eq!(s[1]["unlocked"], 0);
    let first = fs::read(&flash).unwrap();
    assert_eq!(first.len(), 24576);

    configure("testnet4", 8..16);
    let (s, _) = simulate_with(
        &args,
        "state\nhold ok 900\nstate\nhold back 900\npress ok\nstate\n",
    );
    assert_eq!(s[0]["keys"], 8);
    assert_eq!(s[0]["unlocked"], 1);
    assert_eq!(s[1]["network"], "mainnet");
    assert_eq!(s[1]["keys"], 1);
    assert_eq!(s[1]["unlocked"], 0);
    assert_eq!(s[2]["network"], "testnet4");
    assert_eq!(s[2]["keys"], 8);
    assert_eq!(s[2]["unlocked"], 0);
    let second = fs::read(&flash).unwrap();
    assert_eq!(first[8192..], second[8192..]);

    configure("mainnet", 1..8);
    let (s, _) = simulate_with(&args, "state\nhold back 900\npress ok\nstate\n");
    assert_eq!(s[0]["keys"], 8);
    assert_eq!(s[1]["keys"], 8);
    assert_eq!(second[..8192], fs::read(&flash).unwrap()[..8192]);
    fs::remove_file(flash).unwrap();
    fs::remove_file(cfg).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn morse_memo_scroll_reboot_hint_and_clear() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("btcsigner-memo-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let flash = dir.join("flash.bin");
    let args = ["--flash", flash.to_str().unwrap()];
    let label = "Cold Wallet BTC test-01 ";
    let start = dir.join("start.png");
    let shifted = dir.join("shifted.png");
    let after = dir.join("after.png");
    let script = format!(
        concat!(
            "press next\npress ok\n{}morse ab4\npress next\npress ok\npress next\nstate\npress ok\nstate\n",
            "morse cold\npress next\nmorse wallet\npress next\n",
            "hold next 1000\nmorse btc\npress next\n",
            "hold next 900\nmorse test-01\npress next\n",
            "press ok\npress back\nshot {}\nwait 2100\nshot {}\n",
        ),
        "morse a1\npress next\n".repeat(11),
        start.display(),
        shifted.display()
    );
    let (s, _) = simulate_with(&args, &script);
    assert_eq!(s[0]["ui"], "KeyOptions");
    assert_eq!(s[1]["ui"], "EditMemo");
    assert_ne!(fs::read(&start).unwrap(), fs::read(&shifted).unwrap());
    let stored = fs::read(&flash).unwrap();
    assert!(stored.windows(label.len()).any(|s| s == label.as_bytes()));

    let script = format!(
        "press next\nshot {}\npress ok\npress next\npress next 2\npress ok\nstate\nwait 10100\nstate\npress back\npress ok\nstate\npress back\n",
        after.display()
    );
    let (s, _) = simulate_with(&args, &script);
    assert_eq!(fs::read(&start).unwrap(), fs::read(&after).unwrap());
    assert_eq!(s[0]["ui"], "WordHint");
    assert_eq!(s[1]["ui"], "KeyOptions");
    assert_eq!(s[2]["ui"], "ClearMemo");
    assert_eq!(stored, fs::read(&flash).unwrap());
    let (s, _) = simulate_with(&args, "press next\npress ok\npress next 2\npress ok 2\nstate\n");
    assert_eq!(s[0]["ui"], "KeyDetail");
    assert_eq!(s[0]["keys"], 1);
    assert!(!fs::read(&flash).unwrap().windows(label.len()).any(|s| s == label.as_bytes()));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn morse_gap_persists_across_network_reset_and_restart_on_an_old_image() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("btcsigner-gap-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let flash = dir.join("flash.bin");
    let args = ["--flash", flash.to_str().unwrap()];
    fs::write(&flash, [0xff; 16384]).unwrap();
    let input = format!(
        "press next\npress ok\n{}morse ab4\npress next\nstate\n",
        "morse a1\npress next\n".repeat(11)
    );
    let (s, _) = simulate_with(&args, &input);
    assert_eq!(s[0]["keys"], 1);
    let old = fs::read(&flash).unwrap();
    assert_eq!(old.len(), 16384);
    let menu = "hold back 900\npress next\npress next\npress ok\n";
    let (s, _) = simulate_with(&args, &format!("{menu}press next\nstate\n"));
    assert_eq!(s[0]["ui"], "MorseGap");
    assert_eq!(s[0]["morseGapMs"], 480);
    assert_eq!(fs::read(&flash).unwrap(), old);
    let script = format!(
        "{menu}{}press ok\nstate\npress back\npress back\npress ok\nstate\npress back\nhold ok 900\nstate\n",
        "press next\n".repeat(4)
    );
    let (s, _) = simulate_with(&args, &script);
    assert_eq!(s[0]["ui"], "Tools");
    assert_eq!(s[1]["network"], "testnet4");
    assert_eq!(s[2]["network"], "mainnet");
    assert!(s.iter().all(|state| state["morseGapMs"] == 720));
    let saved = fs::read(&flash).unwrap();
    assert_eq!(saved.len(), 24576);
    assert_eq!(saved[..16384], old);
    let (s, _) = simulate_with(&args, "state\n");
    assert_eq!(s[0]["morseGapMs"], 720);
    assert_eq!(s[0]["oledBrightness"], 2);
    assert_eq!(s[0]["oledRefresh"], 1);
    assert_eq!(s[0]["keys"], 1);

    // Adjust Brightness (item 3 -> MAX = 4), OLED Refresh (item 4 -> ~150Hz = 3),
    // Screen Off (item 5 -> 1m), and Auto Lock (item 6 -> 10m),
    // then verify persistence across reboot and process restart.
    let display_script = "hold back 900\npress next 3\npress ok\nstate\npress next 2\npress ok\nstate\npress next\npress ok\nstate\npress next 2\npress ok\nstate\npress next\npress ok\nstate\npress back\npress ok\nstate\npress next\npress ok\nstate\npress next\npress ok\nstate\nhold ok 900\nstate\n";
    let (s, _) = simulate_with(&args, display_script);
    assert_eq!(s[0]["ui"], "OledBrightness");
    assert_eq!(s[1]["ui"], "Tools");
    assert_eq!(s[1]["oledBrightness"], 4);
    assert_eq!(s[2]["ui"], "OledRefresh");
    assert_eq!(s[3]["ui"], "Tools");
    assert_eq!(s[3]["oledRefresh"], 3);
    assert_eq!(s[4]["ui"], "ScreenOffTimeout");
    assert_eq!(s[5]["ui"], "Tools");
    assert_eq!(s[5]["screenOffMins"], 1);
    assert_eq!(s[6]["ui"], "AutoLockTimeout");
    assert_eq!(s[7]["ui"], "Tools");
    assert_eq!(s[7]["autoLockMins"], 10);
    assert_eq!(s[8]["oledBrightness"], 4);
    assert_eq!(s[8]["oledRefresh"], 3);
    assert_eq!(s[8]["screenOffMins"], 1);
    assert_eq!(s[8]["autoLockMins"], 10);
    assert_eq!(s[8]["morseGapMs"], 720);
    let (s, _) = simulate_with(&args, "state\n");
    assert_eq!(s[0]["oledBrightness"], 4);
    assert_eq!(s[0]["oledRefresh"], 3);
    assert_eq!(s[0]["screenOffMins"], 1);
    assert_eq!(s[0]["autoLockMins"], 10);
    assert_eq!(s[0]["morseGapMs"], 720);
    assert_eq!(s[0]["keys"], 1);
    fs::remove_file(flash).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn switched_device_cannot_sign_with_the_previous_networks_unlocked_key() {
    let (s, log) = simulate(
        "--demo",
        "state\nhold back 900\npress ok\npress back\nir-send demos/01_basic.json\npress ok\npress next\nstate\npress next\nstate\npress ok\nstate\n",
    );
    assert_eq!(s[0]["network"], "mainnet");
    assert_eq!(s[0]["unlocked"], 1);
    assert_eq!(s[1]["network"], "testnet4");
    assert_eq!(s[1]["keys"], 0);
    assert_eq!(s[1]["ui"], "Summary");
    assert_eq!(s[2]["ui"], "Summary");
    assert_eq!(s[3]["ui"], "Keys");
    assert!(s.iter().all(|state| state["patch"].is_null()));
    assert!(!log.contains("signed_hex="));
}

#[test]
fn old_simulator_file_is_refused_and_left_untouched() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("btcsigner-legacy-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let flash = dir.join("flash.bin");
    let mut old = [0xff; 197];
    old[..5].copy_from_slice(b"BTCM\x00");
    fs::write(&flash, old).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_pico-sim"))
        .arg("--flash")
        .arg(&flash)
        .args(["--script", "-"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("new --flash path"));
    assert_eq!(fs::read(&flash).unwrap(), old);
    fs::remove_file(flash).unwrap();
    fs::remove_dir(dir).unwrap();
}

#[test]
fn enter_mnemonic_by_morse_unlock_and_auto_lock() {
    let script = format!(
        "press next\npress ok\n{}morse ab4\npress next\nstate\npress ok\npress ok\nstate\nmorse abc\npress ok\nstate\nwait 310000\nstate\n",
        "morse a1\npress next\n".repeat(11)
    );
    let (states, _) = simulate("--ephemeral", &script);
    assert_eq!(states[0]["keys"], 1);
    assert_eq!(states[0]["unlocked"], 0);
    assert_eq!(states[1]["ui"], "UnlockKey");
    assert_eq!(states[2]["unlocked"], 1);
    assert_eq!(states[3]["ui"], "Idle");
    assert_eq!(states[3]["screenOff"], true);
    assert_eq!(states[3]["unlocked"], 0);
}

#[test]
fn keygen_requires_enough_morse_edges() {
    let (s, _) = simulate(
        "--ephemeral",
        "hold back 900\npress next\npress ok\nmorse-tap 15\npress ok\nstate\nmorse-tap 1\npress ok\nstate\n",
    );
    assert_eq!(s[0]["ui"], "KeyGenEntropy");
    assert_eq!(s[1]["ui"], "KeyGenShow");
}

#[test]
fn ir_retry_review_sign_and_show_qr() {
    let script = format!(
        "ir-send demos/01_basic.json drop=2 corrupt=3\npress ok\nstate\nir-resend demos/01_basic.json 2,3\npress ok\nstate\n{}state\npress ok\nstate\npress next\nstate\n",
        "press next\n".repeat(6)
    );
    let (states, log) = simulate("--demo", &script);
    let names: Vec<_> = states.iter().map(|s| s["ui"].as_str().unwrap()).collect();
    assert_eq!(names, ["Receiving", "Review", "Confirm", "Signed", "Qr"]);
    let hex = log
        .lines()
        .find_map(|s| s.strip_prefix("[script] signed_hex="))
        .unwrap();
    let tx = bitcoin::consensus::deserialize(&btcsigner_core::parse_hex(hex).unwrap()).unwrap();
    let draft = serde_json::from_str(include_str!("../demos/01_basic.json")).unwrap();
    assert!(
        btcsigner_core::verify::audit_transaction(&draft, &tx)
            .unwrap()
            .is_empty()
    );
    let patch =
        btcsigner_core::patch::SigPatch::decode_text(states[3]["patch"].as_str().unwrap()).unwrap();
    assert_eq!(
        btcsigner_core::patch::apply_sig_patch(&draft, &patch)
            .unwrap()
            .signed_hex
            .as_deref(),
        Some(hex)
    );
}

#[test]
fn oled_gallery_renders_distinct_screens() {
    use std::{collections::HashSet, fs};
    let dir = std::env::temp_dir().join(format!("btcsigner-oled-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_pico-sim"))
        .args(["--ephemeral", "--dump-screens"])
        .arg(&dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut images = HashSet::new();
    for item in fs::read_dir(&dir).unwrap() {
        let path = item.unwrap().path();
        let png = fs::read(&path).unwrap();
        assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
        assert!(images.insert(png), "duplicate screen: {path:?}");
        fs::remove_file(path).unwrap();
    }
    fs::remove_dir(dir).unwrap();
    assert!(images.len() >= 46);
}

#[test]
fn idle_animation_sleeps_locks_and_restarts_on_wake() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("btcsigner-cat-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let d = dir.display();
    let script = format!(
        "shot {d}/sit.png\nwait 600\nshot {d}/tail.png\nwait 9400\nshot {d}/nap.png\n\
         wait 16000\nshot {d}/box.png\nstate\nwait 94000\nstate\nshot {d}/off.png\n\
         wait 180000\nstate\nshot {d}/lock.png\npress next\nstate\nshot {d}/wake.png\n"
    );
    let (s, _) = simulate_with(&["--demo", "--ephemeral", "--scale", "1"], &script);
    let shot = |name: &str| fs::read(dir.join(format!("{name}.png"))).unwrap();
    for pair in ["sit", "tail", "nap", "box", "off"].windows(2) {
        assert_ne!(shot(pair[0]), shot(pair[1]));
    }
    assert_eq!(s[0]["screenOff"], false);
    assert_eq!(s[1]["screenOff"], true);
    assert_eq!(s[1]["unlocked"], 1);
    assert_eq!(s[2]["unlocked"], 0);
    assert_eq!(shot("off"), shot("lock"));
    assert_eq!(s[3]["screenOff"], false);
    assert_eq!(s[3]["ui"], "Idle");
    assert_ne!(shot("off"), shot("wake"));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn hd_morse_coordinates_apply_lock_and_restore_after_process_restart() {
    use std::fs;
    let dir = std::env::temp_dir().join(format!("btcsigner-hd-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let flash = dir.join("flash.bin");
    let args = ["--flash", flash.to_str().unwrap()];
    let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let before = dir.join("before.png");
    let after = dir.join("after.png");
    let again = dir.join("again.png");
    let (s, _) = simulate_with(
        &[args[0], args[1], "--mnemonic", words, "--passphrase", ""],
        &format!(
            "press next\npress ok 3\nshot {}\npress back 2\npress next 3\npress ok\nstate\n\
             press ok\nmorse ab\nmorse-raw ..................\nmorse u\nmorse-raw ------\npress ok\n\
             press next\npress ok\nmorse a\npress ok\n\
             press next\npress ok\nmorse 345\npress ok\npress next\npress ok\nstate\n\
             press ok\nstate\npress ok 4\nstate\nshot {}\n",
            before.display(),
            after.display()
        ),
    );
    assert_eq!(s[0]["ui"], "PathMenu");
    assert_eq!(s[1]["ui"], "PathConfirm");
    assert_eq!(s[1]["unlocked"], 1);
    assert_eq!(s[2]["unlocked"], 0);
    assert_eq!(s[3]["ui"], "KeyInfo");
    assert_ne!(fs::read(&before).unwrap(), fs::read(&after).unwrap());
    let bytes = fs::read(&flash).unwrap();
    let slot = bytes[8192..16384]
        .chunks_exact(4096)
        .max_by_key(|s| u64::from_le_bytes(s[4..12].try_into().unwrap()))
        .unwrap();
    assert_eq!(&slot[..4], b"BT4M");
    assert_eq!(slot[30..34], 12u32.to_le_bytes());
    assert_eq!(slot[34..38], (0x8000_0000u32 | 345).to_le_bytes());
    simulate_with(
        &args,
        &format!("press next\npress ok 5\nshot {}\n", again.display()),
    );
    assert_eq!(fs::read(&after).unwrap(), fs::read(&again).unwrap());
    assert_eq!(fs::read(&flash).unwrap(), bytes);
    fs::remove_dir_all(dir).unwrap();
}
