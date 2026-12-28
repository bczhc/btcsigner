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
