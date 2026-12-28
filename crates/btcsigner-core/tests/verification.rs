use btcsigner_core::{
    key::LoadedKey,
    model::TxJson,
    patch::{PatchEntry, SigPatch, apply_sig_patch, sign_to_patch},
    placeholder::{is_sig_placeholder, parse_sig_placeholder},
    verify::audit_transaction,
};

fn keys() -> Vec<LoadedKey> {
    include_str!("../../pico-sim/demos/README.md")
        .lines()
        .filter_map(|s| s.split_once("WIF: `"))
        .map(|(_, key)| LoadedKey::from_wif(key.trim_end_matches('`')).unwrap())
        .collect()
}

#[test]
fn standard_signatures_must_match_the_draft_even_with_matching_fingerprint() {
    let draft: TxJson =
        serde_json::from_str(include_str!("../../pico-sim/demos/04_multi_in.json")).unwrap();
    let keys = keys();
    let patch = sign_to_patch(&draft, &keys, &[]).unwrap().patch;
    let filled = apply_sig_patch(&draft, &patch).unwrap();
    assert!(filled.complete);
    assert_eq!(filled.applied_entries, 3);
    assert_eq!(
        apply_sig_patch(&filled.tx_json, &patch)
            .unwrap()
            .applied_entries,
        0
    );
    let tx = filled.tx_json.to_transaction().unwrap();
    assert!(audit_transaction(&draft, &tx).unwrap().is_empty());
    for i in 0..3 {
        let mut forged = patch.clone();
        let PatchEntry::FullInput {
            script_sig,
            witness,
            ..
        } = &mut forged.entries[i]
        else {
            panic!()
        };
        if i == 2 {
            script_sig[10] ^= 1;
        } else {
            witness[0][10] ^= 1;
        }
        assert!(apply_sig_patch(&draft, &forged).is_err());
        let mut policy = draft.clone();
        policy.input[i].sighash = Some(2);
        let other = sign_to_patch(&policy, &keys, &[]).unwrap().patch;
        assert_eq!(patch.tx_fp8, other.tx_fp8);
        assert!(apply_sig_patch(&draft, &other).is_err());
        assert!(apply_sig_patch(&policy, &other).is_ok());
        assert!(!audit_transaction(&policy, &tx).unwrap().is_empty());
    }
    let mut forged = patch.clone();
    let PatchEntry::FullInput { witness, .. } = &mut forged.entries[0] else {
        panic!()
    };
    witness[1] = keys[1].public.to_bytes();
    assert!(apply_sig_patch(&draft, &forged).is_err());

    let mut changed = tx.clone();
    changed.version.0 += 1;
    changed.lock_time = bitcoin::absolute::LockTime::from_consensus(42);
    changed.input[0].previous_output.vout += 1;
    changed.input[0].sequence.0 -= 1;
    changed.output[0].value = bitcoin::Amount::ZERO;
    changed.output[0].script_pubkey = bitcoin::ScriptBuf::new();
    changed.output.pop();
    changed.input.pop();
    let issues = audit_transaction(&draft, &changed).unwrap();
    for field in [
        "version",
        "lockTime",
        "inputs.length",
        "outputs.length",
        "in[0].outpoint",
        "in[0].sequence",
        "out[0].amount",
        "out[0].scriptPubKey",
    ] {
        assert!(
            issues.iter().any(|s| s == field),
            "{field} missing in {issues:?}"
        );
    }
    // A filled input with no placeholders is compared as passthrough.
    let mut changed = tx.clone();
    changed.input[0].witness.clear();
    changed.input[2].script_sig = bitcoin::ScriptBuf::new();
    assert_eq!(
        audit_transaction(&filled.tx_json, &changed).unwrap(),
        ["in[0].witness", "in[2].scriptSig"]
    );
}

#[test]
fn template_slot_identity_sighash_and_fixed_items_are_checked() {
    let draft: TxJson = serde_json::from_str(include_str!(
        "../../pico-sim/demos/03_multisig_partial.json"
    ))
    .unwrap();
    let keys = keys();
    let patch = sign_to_patch(&draft, &keys, &[]).unwrap().patch;
    let mut moved = patch.clone();
    let PatchEntry::WitnessSlot { slot_index, .. } = &mut moved.entries[0] else {
        panic!()
    };
    *slot_index = 2;
    assert!(apply_sig_patch(&draft, &moved).is_err());
    let mut changed = draft.clone();
    changed.input[0].witness[1].push_str(":single");
    assert!(apply_sig_patch(&changed, &patch).is_err());
    let mut tx = apply_sig_patch(&draft, &patch)
        .unwrap()
        .tx_json
        .to_transaction()
        .unwrap();
    assert!(audit_transaction(&draft, &tx).unwrap().is_empty());
    let mut witness = tx.input[0].witness.to_vec();
    witness[0].push(1);
    tx.input[0].witness = bitcoin::Witness::from_slice(&witness);
    assert!(!audit_transaction(&draft, &tx).unwrap().is_empty());
}

#[test]
fn non_ascii_prefixes_return_errors_without_panicking() {
    assert!(!is_sig_placeholder("你好"));
    assert!(parse_sig_placeholder(&format!("@sig:{}:a中", keys()[0].public)).is_err());
    assert!(SigPatch::decode_text("abcde中").is_err());
}
