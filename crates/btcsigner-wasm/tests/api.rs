use btcsigner_wasm::*;
use serde_json::Value;

fn json(s: String) -> Value {
    serde_json::from_str(&s).unwrap()
}

#[test]
fn estimate_sign_decode_audit_and_extract_prevout() {
    let net = "mainnet";
    let draft = include_str!("../../pico-sim/demos/04_multi_in.json");
    let wif = include_str!("../../pico-sim/demos/README.md")
        .split("WIF: `")
        .nth(1)
        .unwrap()
        .split('`')
        .next()
        .unwrap();
    let keys = serde_json::to_string(&[wif]).unwrap();
    let estimate = json(estimate_tx_json(draft, net).unwrap());
    assert_eq!(
        estimate["canonicalMinified"],
        validate_tx_json(draft).unwrap()
    );
    assert_eq!(estimate["inputs"].as_array().unwrap().len(), 3);
    let dry = json(inspect_wifs_and_tx(draft, &keys, net).unwrap());
    assert_eq!(dry["inputs"].as_array().unwrap().len(), 3);
    let result = json(sign_tx_json(draft, &keys, net, "[]", false).unwrap());
    let hex = result["signedHex"].as_str().unwrap();
    assert_eq!(audit_signed_tx(draft, hex).unwrap(), "[]");
    assert_eq!(
        json(decode_raw_tx_hex(hex, net).unwrap())["decoded"]["txid"],
        result["txid"]
    );
    let out = json(extract_prevout_from_tx_hex(hex, 0, net).unwrap());
    assert_eq!(out["txid"], result["txid"]);
    assert_eq!(out["amount"], 7_500_000);
    let multi = include_str!("../../pico-sim/demos/03_multisig_partial.json");
    let partial = json(sign_partial_tx_json(multi, &keys, net, "[]").unwrap());
    assert_eq!(partial["remainingSlots"], 1);
    assert_eq!(partial["signedSlots"], 1);
}

#[test]
fn testnet_anchor_and_raw_op_return() {
    let address = "tb1pfees9rn5nz";
    let spk = json(address_to_script(address, "testnet4").unwrap());
    assert_eq!(spk["scriptPubKey"], "51024e73");
    assert_eq!(
        json(inspect_script_hex("51024e73", "testnet4").unwrap())["address"],
        address
    );
    for script in ["6a4c0141", "6a01410142", "6a02ff", "6a00"] {
        let info = json(inspect_script_hex(script, "mainnet").unwrap());
        assert_eq!(info["kind"], "OPRETURN");
        assert!(info["opReturnHex"].is_null());
    }
    assert_eq!(
        build_op_return_utf8("中文").unwrap(),
        build_op_return_hex("e4b8ade69687").unwrap()
    );
}

#[test]
fn script_builder_p2sh_p2wsh_qr_and_patch_wasm_api() {
    let opcodes = json(list_script_opcodes().unwrap());
    assert!(opcodes.as_array().unwrap().len() > 50);

    // Compile script steps -> format text -> re-parse text -> exact same hex & addresses.
    let steps = serde_json::json!([
        {"op": "push_int", "value": 144},
        {"op": "push_opcode", "opcode": "OP_CHECKSEQUENCEVERIFY"},
        {"op": "push_opcode", "opcode": "OP_DROP"},
        {"op": "push_slice_utf8", "text": "ok"},
        {"op": "push_slice_hex", "hex": "aabb"}
    ])
    .to_string();
    let compiled = json(compile_script_steps(&steps, "mainnet").unwrap());
    let formatted = format_script_steps(&steps).unwrap();
    let reparsed = json(parse_and_compile_script_text(&formatted, "mainnet").unwrap());
    assert_eq!(reparsed["built"]["scriptHex"], compiled["scriptHex"]);
    assert_eq!(reparsed["built"]["p2wshAddress"], compiled["p2wshAddress"]);
    assert_eq!(reparsed["built"]["p2shAddress"], compiled["p2shAddress"]);

    // Direct script_to_p2sh_p2wsh matches compiled output and flags >520B / >3600B limits.
    let direct = json(
        script_to_p2sh_p2wsh(compiled["scriptHex"].as_str().unwrap(), "mainnet").unwrap(),
    );
    assert_eq!(direct["p2shAddress"], compiled["p2shAddress"]);
    assert_eq!(direct["p2wshAddress"], compiled["p2wshAddress"]);
    assert_eq!(direct["p2shExceeds520"], false);
    assert_eq!(direct["p2wshExceeds3600"], false);

    let big_521 = "51".repeat(521);
    let over_p2sh = json(script_to_p2sh_p2wsh(&big_521, "testnet4").unwrap());
    assert_eq!(over_p2sh["p2shExceeds520"], true);
    assert_eq!(over_p2sh["p2wshExceeds3600"], false);
    assert!(over_p2sh["p2wshAddress"].as_str().unwrap().starts_with("tb1q"));

    let big_3601 = "51".repeat(3601);
    let over_p2wsh = json(script_to_p2sh_p2wsh(&big_3601, "mainnet").unwrap());
    assert_eq!(over_p2wsh["p2wshExceeds3600"], true);

    // QR SVG generation works for compact JSON.
    let svg = render_qr_svg("{\"version\":2,\"in\":[],\"out\":[]}").unwrap();
    assert!(svg.contains("<svg") && svg.contains("</svg>"));

    // BTCP1 patch merge + replay idempotence + verify_saved_partial via WASM API.
    let wifs: Vec<&str> = include_str!("../../pico-sim/demos/README.md")
        .lines()
        .filter_map(|s| s.split_once("WIF: `"))
        .map(|(_, k)| k.trim_end_matches('`'))
        .collect();
    let multi = include_str!("../../pico-sim/demos/03_multisig_partial.json");
    let draft_tx: btcsigner_core::model::TxJson = serde_json::from_str(multi).unwrap();
    let key_a = btcsigner_core::key::LoadedKey::from_wif(wifs[0]).unwrap();
    let key_b = btcsigner_core::key::LoadedKey::from_wif(wifs[1]).unwrap();

    let patch_a = btcsigner_core::patch::sign_to_patch(&draft_tx, &[key_a], &[])
        .unwrap()
        .patch
        .encode_text()
        .unwrap();
    let patch_b = btcsigner_core::patch::sign_to_patch(&draft_tx, &[key_b], &[])
        .unwrap()
        .patch
        .encode_text()
        .unwrap();

    let m1 = json(apply_sig_patch_to_tx_json(multi, &patch_b, "mainnet").unwrap());
    assert_eq!(m1["complete"], false);
    assert_eq!(m1["appliedEntries"], 1);
    let partial_str = m1["txJson"].to_string();

    // Saved partial passes verification via WASM binding.
    verify_saved_partial(multi, &partial_str).unwrap();

    // Replay of patch_b is a no-op (appliedEntries == 0).
    let replay = json(apply_sig_patch_to_tx_json(&partial_str, &patch_b, "mainnet").unwrap());
    assert_eq!(replay["appliedEntries"], 0);
    assert_eq!(replay["complete"], false);

    // Applying patch_a completes the transaction and matches audit.
    let m2 = json(apply_sig_patch_to_tx_json(&partial_str, &patch_a, "mainnet").unwrap());
    assert_eq!(m2["complete"], true);
    let hex = m2["signedHex"].as_str().unwrap();
    assert_eq!(audit_signed_tx(multi, hex).unwrap(), "[]");

    // Partial sign_tx_json with allow_partial=true leaves unmatched inputs reported.
    let only_a = serde_json::to_string(&[wifs[0]]).unwrap();
    let partial_raw = json(sign_tx_json(multi, &only_a, "mainnet", "[]", true).unwrap());
    assert_eq!(partial_raw["outcome"]["unrecognized"], serde_json::json!([0]));

    // Explicit sighash override codes via sign_tx_json.
    let basic = include_str!("../../pico-sim/demos/01_basic.json");
    let custom_sh = json(sign_tx_json(basic, &only_a, "mainnet", "[129]", false).unwrap());
    assert_eq!(custom_sh["outcome"]["signed"][0]["sighashType"], 129);
}
