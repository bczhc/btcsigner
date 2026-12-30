use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    process::{Command, Output, Stdio},
    thread,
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
fn cli_rejects_overflow_before_confirmation_or_signing() {
    let mut draft: btcsigner_core::model::TxJson =
        serde_json::from_str(include_str!("../crates/pico-sim/demos/01_basic.json")).unwrap();
    draft.out[0].amount = u64::MAX;
    let out = sign(&draft.to_minified_json().unwrap(), &[]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("out amount overflow"));
    assert!(out.stdout.is_empty());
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
    // The same literal passphrase as the Pico Morse test, including two trailing spaces.
    for (net, address) in [
        ("mainnet", "bc1qxum5ktenxjljtm5h48yd90kww5gdsj5d3ttrfe"),
        ("testnet4", "tb1qxum5ktenxjljtm5h48yd90kww5gdsj5dmdssj2"),
    ] {
        let recovered = run(
            env!("CARGO_BIN_EXE_seed2addr"),
            &[phrase, "--passphrase", "e T  ", "--network", net],
        );
        assert!(
            recovered
                .lines()
                .any(|l| l == format!("P2WPKH:  {address}"))
        );
    }
    let wallet = run(env!("CARGO_BIN_EXE_hdaddr"), &[phrase]);
    let wifs: Vec<_> = wallet
        .lines()
        .filter_map(|s| s.trim().strip_prefix("WIF:").map(str::trim))
        .collect();
    let draft: btcsigner_core::model::TxJson =
        serde_json::from_str(include_str!("../crates/pico-sim/demos/04_multi_in.json")).unwrap();
    assert_eq!(wifs.len(), draft.input.len());
    for (input, wif) in draft.input.iter().zip(wifs) {
        assert!(include_str!("../crates/pico-sim/demos/README.md").contains(wif));
        let addresses = run(env!("CARGO_BIN_EXE_wif2addr"), &[wif]);
        assert!(addresses.contains(input.prev_script_pub_key.as_deref().unwrap()));
    }
}

#[test]
fn cli_key_file_sighash_out_abort_and_warnings() {
    let dir = std::env::temp_dir().join(format!("btcsigner-cli-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let wif = include_str!("../crates/pico-sim/demos/README.md")
        .split("WIF: `")
        .nth(1)
        .unwrap()
        .split('`')
        .next()
        .unwrap();
    let key_file = dir.join("keys.txt");
    fs::write(&key_file, format!("\n  {wif}  \n")).unwrap();

    let mut warnings_draft: btcsigner_core::model::TxJson =
        serde_json::from_str(include_str!("../crates/pico-sim/demos/06_warnings.json")).unwrap();
    warnings_draft.lock_time = 850_000;
    let draft_file = dir.join("warn.json");
    fs::write(&draft_file, warnings_draft.to_pretty_json().unwrap()).unwrap();

    // Without --yes, replying "n" aborts without signing.
    let mut abort_child = Command::new(env!("CARGO_BIN_EXE_btcsigner"))
        .arg(&draft_file)
        .args(["--key-file", key_file.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    abort_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"n\n")
        .unwrap();
    let abort_out = abort_child.wait_with_output().unwrap();
    assert!(abort_out.status.success());
    let abort_text = String::from_utf8(abort_out.stdout).unwrap();
    assert!(abort_text.contains("aborted."));
    assert!(!abort_text.contains("--- signed transaction"));
    assert!(abort_text.contains("High fee:"));
    assert!(abort_text.contains("P2A"));
    assert!(abort_text.contains("BURNS BTC"));
    assert!(abort_text.contains("non-zero lockTime (850000)"));
    assert!(abort_text.contains("non-SIGHASH_ALL"));

    // --sighash allacp + --out writes signed tx hex to disk.
    let out_file = dir.join("signed.hex");
    let mut basic: btcsigner_core::model::TxJson =
        serde_json::from_str(include_str!("../crates/pico-sim/demos/01_basic.json")).unwrap();
    let basic_file = dir.join("basic.json");
    fs::write(&basic_file, basic.to_minified_json().unwrap()).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_btcsigner"))
        .arg(&basic_file)
        .args([
            "--yes",
            "--key-file",
            key_file.to_str().unwrap(),
            "--sighash",
            "allacp",
            "--out",
            out_file.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hex = fs::read_to_string(&out_file).unwrap();
    let tx: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&btcsigner_core::parse_hex(hex.trim()).unwrap()).unwrap();
    basic.input[0].sighash = Some(0x81);
    assert!(
        btcsigner_core::verify::audit_transaction(&basic, &tx)
            .unwrap()
            .is_empty()
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn hdaddr_handles_pico_coordinates_and_rejects_out_of_range_values() {
    let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_hdaddr"))
            .arg(phrase)
            .args(args)
            .output()
            .unwrap()
    };
    let output = run(&["--account", "12", "--change", "1", "--index", "345"]);
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    for purpose in [84, 86, 44] {
        assert!(text.contains(&format!("m/{purpose}'/0'/12'/1/345")));
    }
    assert!(text.contains("bc1qd3q4sqhfyx0phjtsn5y2lfdynyxhu5fns0jjca"));
    for args in [
        ["--change", "2"],
        ["--account", "2147483648"],
        ["--index", "2147483648"],
    ] {
        assert!(!run(&args).status.success());
    }
}

#[test]
fn hdaddr_bip39_and_keygen_binaries() {
    // 1. hdaddr mainnet vector + testnet4 + --salt divergence
    let mnemonic =
        "surface weapon asthma number repeat organ sign human rebel combine wheel paper";
    let main_out = Command::new(env!("CARGO_BIN_EXE_hdaddr"))
        .arg(mnemonic)
        .output()
        .unwrap();
    assert!(main_out.status.success());
    let main_txt = String::from_utf8(main_out.stdout).unwrap();
    assert!(main_txt.contains("KyPC9pbANsGGWpzuT2rESuX1KaKy2q7CgCdhvkKJaXhkuBmLZpUo"));
    assert!(main_txt.contains("bc1qs7jj09npckj66wmmae5rl6davptpe6tuyjzkf5"));

    let t4_out = Command::new(env!("CARGO_BIN_EXE_hdaddr"))
        .args([mnemonic, "--network", "testnet4", "--salt", "my-pass"])
        .output()
        .unwrap();
    assert!(t4_out.status.success());
    let t4_txt = String::from_utf8(t4_out.stdout).unwrap();
    assert!(t4_txt.contains("m/84'/1'/0'/0/0"));
    assert!(t4_txt.contains("tb1q"));

    // 2. bip39 seed official vector, 24-word generation, and invalid checksum rejection
    let seed_out = Command::new(env!("CARGO_BIN_EXE_bip39"))
        .args([
            "seed",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
            "--passphrase",
            "TREZOR",
        ])
        .output()
        .unwrap();
    assert!(seed_out.status.success());
    assert!(
        String::from_utf8(seed_out.stdout)
            .unwrap()
            .contains("c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04")
    );

    let new24 = Command::new(env!("CARGO_BIN_EXE_bip39"))
        .args(["new", "--words", "24"])
        .output()
        .unwrap();
    assert!(new24.status.success());
    let phrase24 = String::from_utf8(new24.stdout)
        .unwrap()
        .split("mnemonic: ")
        .nth(1)
        .unwrap()
        .trim()
        .to_string();
    assert_eq!(phrase24.split_whitespace().count(), 24);
    let chk24 = Command::new(env!("CARGO_BIN_EXE_bip39"))
        .args(["check", &phrase24])
        .output()
        .unwrap();
    assert!(chk24.status.success());

    let bad_chk = Command::new(env!("CARGO_BIN_EXE_bip39"))
        .args([
            "check",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon",
        ])
        .output()
        .unwrap();
    assert!(!bad_chk.status.success());

    // 3. keygen produces a valid 12-word mnemonic whose addresses match the independent host HD implementation
    let mut kg = Command::new(env!("CARGO_BIN_EXE_keygen"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    kg.stdin
        .take()
        .unwrap()
        .write_all(b"deterministic test keyboard entropy 12345\n")
        .unwrap();
    let kg_out = kg.wait_with_output().unwrap();
    assert!(kg_out.status.success());
    let kg_txt = String::from_utf8(kg_out.stdout).unwrap();
    let kg_mnemonic = kg_txt
        .lines()
        .find_map(|l| l.strip_prefix("mnemonic: "))
        .unwrap()
        .trim();
    let kg_p2wpkh = kg_txt
        .lines()
        .find_map(|l| l.strip_prefix("P2WPKH: "))
        .unwrap()
        .trim();
    let kg_p2tr = kg_txt
        .lines()
        .find_map(|l| l.strip_prefix("P2TR:"))
        .unwrap()
        .trim();

    let s2a = Command::new(env!("CARGO_BIN_EXE_hdaddr"))
        .arg(kg_mnemonic)
        .output()
        .unwrap();
    assert!(s2a.status.success());
    let s2a_txt = String::from_utf8(s2a.stdout).unwrap();
    assert!(s2a_txt.contains(kg_p2wpkh));
    assert!(s2a_txt.contains(kg_p2tr));
    assert!(
        s2a_txt.contains(
            kg_txt
                .lines()
                .find_map(|l| l.strip_prefix("P2PKH:"))
                .unwrap()
                .trim()
        )
    );
}

#[test]
fn utxo2json_fetches_from_mock_esplora_and_rejects_bad_inputs() {
    // Build a real transaction to serve from our mock Esplora server.
    let draft: btcsigner_core::model::TxJson =
        serde_json::from_str(include_str!("../crates/pico-sim/demos/01_basic.json")).unwrap();
    let tx = draft.to_transaction().unwrap();
    let txid = tx.compute_txid().to_string();
    let tx_hex = btcsigner_core::encode_hex(&bitcoin::consensus::encode::serialize(&tx));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let expected_path = format!("/tx/{txid}/hex");
    let wrong_txid = "ab".repeat(32);
    let wrong_path = format!("/tx/{wrong_txid}/hex");
    let served_hex = tx_hex.clone();

    let handle = thread::spawn(move || {
        // Two valid requests, an invalid vout and a mismatched txid.
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut req = [0u8; 1024];
            let n = stream.read(&mut req).unwrap_or(0);
            let head = String::from_utf8_lossy(&req[..n]);
            let path = head.split_whitespace().nth(1).unwrap_or("");
            let resp = if path == expected_path || path == wrong_path {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    served_hex.len(),
                    served_hex
                )
            } else {
                "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found"
                    .to_string()
            };
            let _ = stream.write_all(resp.as_bytes());
        }
    });

    let dir = std::env::temp_dir().join(format!("btcsigner-utxo2json-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let utxos_file = dir.join("utxos.txt");
    let out_file = dir.join("unsigned.json");
    fs::write(
        &utxos_file,
        format!("# comment line\n\n{txid}:0\n  {txid}:1  \n"),
    )
    .unwrap();

    let base_url = format!("http://{addr}");
    let run_u2j = |input: &std::path::Path, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_utxo2json"))
            .arg(input)
            .args(["--base-url", &base_url])
            .args(extra)
            .env_remove("http_proxy")
            .env_remove("HTTP_PROXY")
            .env_remove("https_proxy")
            .env_remove("HTTPS_PROXY")
            .env_remove("all_proxy")
            .env_remove("ALL_PROXY")
            .output()
            .unwrap()
    };

    let ok = run_u2j(&utxos_file, &["--out", out_file.to_str().unwrap()]);
    assert!(ok.status.success(), "{}", String::from_utf8_lossy(&ok.stderr));
    let built: btcsigner_core::model::TxJson =
        serde_json::from_str(&fs::read_to_string(&out_file).unwrap()).unwrap();
    assert_eq!(built.input.len(), 2);
    assert_eq!(built.input[0].outpoint_tx_id, txid);
    assert_eq!(built.input[0].prev_amount, Some(draft.out[0].amount));
    assert_eq!(
        built.input[0].prev_script_pub_key.as_deref(),
        Some(draft.out[0].script_pub_key.as_str())
    );
    assert_eq!(built.input[1].outpoint_index, 1);
    assert_eq!(built.input[1].prev_amount, Some(draft.out[1].amount));

    // Out-of-range vout fails cleanly.
    let bad_vout = dir.join("bad_vout.txt");
    fs::write(&bad_vout, format!("{txid}:99\n")).unwrap();
    let err = run_u2j(&bad_vout, &[]);
    assert!(!err.status.success());
    assert!(String::from_utf8_lossy(&err.stderr).contains("vout out of range"));

    let wrong = dir.join("wrong.txt");
    fs::write(&wrong, format!("{wrong_txid}:0\n")).unwrap();
    let err = run_u2j(&wrong, &[]);
    assert!(!err.status.success());
    assert!(String::from_utf8_lossy(&err.stderr).contains("txid mismatch"));
    assert!(err.stdout.is_empty());

    // Malformed line fails before network call.
    let bad_fmt = dir.join("bad_fmt.txt");
    fs::write(&bad_fmt, "not-a-valid-outpoint\n").unwrap();
    let err = run_u2j(&bad_fmt, &[]);
    assert!(!err.status.success());

    handle.join().unwrap();
    fs::remove_dir_all(&dir).unwrap();
}
