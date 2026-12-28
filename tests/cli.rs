use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

fn sign(json: &str, args: &[&str]) -> Output {
    let wif = include_str!("../crates/pico-sim/demos/README.md")
        .split("WIF: `")
        .nth(1)
        .unwrap()
        .split('`')
        .next()
        .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_btcsigner"))
        .args(["-", "--yes", "--key", wif])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(json.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn cli_warns_about_raw_burn_signs_and_rejects_negative_fees() {
    let mut draft: btcsigner_core::model::TxJson =
        serde_json::from_str(include_str!("../crates/pico-sim/demos/01_basic.json")).unwrap();
    draft.out[3].script_pub_key = "6a01410142".into();
    draft.out[3].amount = 100;
    let out = sign(&draft.to_minified_json().unwrap(), &[]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("BURNS BTC"));
    let hex = text
        .split("(hex) ---\n")
        .nth(1)
        .unwrap()
        .lines()
        .next()
        .unwrap();
    let tx = bitcoin::consensus::deserialize(&btcsigner_core::parse_hex(hex).unwrap()).unwrap();
    assert!(
        btcsigner_core::verify::audit_transaction(&draft, &tx)
            .unwrap()
            .is_empty()
    );
    draft.out[3].amount = 20000;
    let out = sign(&draft.to_minified_json().unwrap(), &[]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("exceeds input total")
    );
}

#[test]
fn cli_partial_leaves_cosigner_slot_open() {
    let draft = include_str!("../crates/pico-sim/demos/03_multisig_partial.json");
    let out = sign(draft, &["--partial"]);
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let partial: btcsigner_core::model::TxJson =
        serde_json::from_str(text.split("(JSON) ---\n").nth(1).unwrap()).unwrap();
    assert!(partial.input[0].witness[1].starts_with("30"));
    assert!(partial.input[0].witness[2].starts_with("@sig:"));
}

#[test]
fn recover_demo_wallet_from_entropy_and_compare_all_three_scripts() {
    fn run(bin: &str, args: &[&str]) -> String {
        let out = Command::new(bin).args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }
    let entropy = "00000000000000000000000000000000";
    let generated = run(env!("CARGO_BIN_EXE_bip39"), &["new", "--entropy", entropy]);
    let phrase = generated.split("mnemonic: ").nth(1).unwrap().trim();
    assert!(run(env!("CARGO_BIN_EXE_bip39"), &["check", phrase]).contains(entropy));
    let wallet = run(env!("CARGO_BIN_EXE_seed2addr"), &[phrase]);
    let wif = wallet
        .lines()
        .find_map(|s| s.strip_prefix("WIF:"))
        .unwrap()
        .trim();
    assert!(include_str!("../crates/pico-sim/demos/README.md").contains(wif));
    let addresses = run(env!("CARGO_BIN_EXE_wif2addr"), &[wif]);
    let draft: btcsigner_core::model::TxJson =
        serde_json::from_str(include_str!("../crates/pico-sim/demos/04_multi_in.json")).unwrap();
    for input in draft.input {
        assert!(addresses.contains(input.prev_script_pub_key.as_deref().unwrap()));
    }
}
