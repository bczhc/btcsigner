//! Adversarial, boundary, and deterministic property/fuzz tests for `btcsigner-core`.

use bitcoin::{EcdsaSighashType, Network, Script, ScriptBuf, Witness};
use btcsigner_core::{
    decode::decode_tx_hex,
    encode_hex,
    fee::estimate_tx,
    key::LoadedKey,
    model::{TxInJson, TxJson, TxOutJson},
    parse_hex,
    patch::{
        PATCH_VERSION, PatchEntry, SigPatch, apply_sig_patch, compute_tx_fp8, sign_to_patch,
        verify_saved_partial,
    },
    placeholder::parse_sig_placeholder,
    script::{
        address_to_script, build_op_return, encode_minimal_push, extract_op_return,
        extract_single_push, op_push_bytes,
    },
    sign::{sign_all, sign_partial_json},
    verify::audit_transaction,
};

/// Tiny deterministic xorshift64* PRNG so property/fuzz runs need zero extra crates.
struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        (self.next_u64() as usize) % bound
    }
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf {
            *b = (self.next_u64() & 0xff) as u8;
        }
    }
}

fn mixed_draft() -> (TxJson, LoadedKey, LoadedKey, LoadedKey) {
    let key_a = LoadedKey::from_secret([0x11; 32], Network::Bitcoin).unwrap();
    let key_b = LoadedKey::from_secret([0x22; 32], Network::Bitcoin).unwrap();
    let key_c = LoadedKey::from_secret([0x33; 32], Network::Bitcoin).unwrap();

    // P2WSH 2-of-3 witnessScript
    let mut ws = vec![0x52];
    ws.extend(op_push_bytes(&key_a.compressed_pubkey_bytes()));
    ws.extend(op_push_bytes(&key_b.compressed_pubkey_bytes()));
    ws.extend(op_push_bytes(&key_c.compressed_pubkey_bytes()));
    ws.push(0x53);
    ws.push(0xae);
    let ws_script = ScriptBuf::from_bytes(ws);
    let p2wsh_spk = ScriptBuf::new_p2wsh(&ws_script.wscript_hash());

    // Legacy P2SH 2-of-2 redeemScript
    let mut rs = vec![0x52];
    rs.extend(op_push_bytes(&key_a.compressed_pubkey_bytes()));
    rs.extend(op_push_bytes(&key_b.compressed_pubkey_bytes()));
    rs.push(0x52);
    rs.push(0xae);
    let rs_script = ScriptBuf::from_bytes(rs);
    let p2sh_spk = ScriptBuf::new_p2sh(&rs_script.script_hash());

    let draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![
            TxInJson {
                outpoint_tx_id: "11".repeat(32),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    String::new(),
                    format!("@sig:{}", key_a.compressed_pubkey_hex()),
                    format!("@sig:{}", key_b.compressed_pubkey_hex()),
                    encode_hex(ws_script.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(p2wsh_spk.as_bytes())),
                prev_amount: Some(100_000),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: "22".repeat(32),
                outpoint_index: 1,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![
                    String::new(),
                    format!("@sig:{}", key_a.compressed_pubkey_hex()),
                    format!("@sig:{}", key_b.compressed_pubkey_hex()),
                    encode_hex(rs_script.as_bytes()),
                ],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(p2sh_spk.as_bytes())),
                prev_amount: Some(80_000),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: "33".repeat(32),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(key_a.p2tr_script().as_bytes())),
                prev_amount: Some(60_000),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: "44".repeat(32),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(key_b.p2pkh_script().as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            },
            // Passthrough input with explicit data
            TxInJson {
                outpoint_tx_id: "55".repeat(32),
                outpoint_index: 2,
                sequence: 0xffff_ffff,
                script_sig: "0151".into(),
                script_sig_items: vec![],
                witness: vec!["abcd".into()],
                prev_script_pub_key: Some("51".into()),
                prev_amount: Some(10_000),
                sighash: None,
            },
        ],
        out: vec![TxOutJson {
            amount: 295_000,
            script_pub_key: encode_hex(key_c.p2wpkh_script().as_bytes()),
        }],
    };
    (draft, key_a, key_b, key_c)
}

#[test]
fn sig_patch_decode_rejects_malformed_truncated_and_fuzz_inputs() {
    let sample = SigPatch {
        version: PATCH_VERSION,
        tx_fp8: [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0],
        entries: vec![
            PatchEntry::WitnessSlot {
                input_index: 0,
                slot_index: 1,
                sig: vec![0x30; 71],
            },
            PatchEntry::ScriptSigSlot {
                input_index: 1,
                slot_index: 2,
                sig: vec![0x30; 72],
            },
            PatchEntry::FullInput {
                input_index: 2,
                script_sig: vec![0x47; 72],
                witness: vec![vec![0xab; 64], vec![0x02; 33]],
            },
        ],
    };

    let raw = sample.encode().unwrap();
    assert_eq!(SigPatch::decode(&raw).unwrap(), sample);
    let text = sample.encode_text().unwrap();
    assert_eq!(SigPatch::decode_text(&text).unwrap(), sample);
    assert_eq!(
        SigPatch::decode_text(&format!("  btcp1:{}  ", &text[6..].to_lowercase())).unwrap(),
        sample
    );

    // Every strict prefix must fail as truncated.
    for len in 0..raw.len() {
        assert!(
            SigPatch::decode(&raw[..len]).is_err(),
            "truncated length {len} unexpectedly decoded"
        );
    }

    // Trailing byte must fail.
    let mut trailing = raw.clone();
    trailing.push(0x00);
    assert!(SigPatch::decode(&trailing).is_err());

    // Wrong version numbers must fail.
    for ver in [0u8, 2, 0x7f, 0xff] {
        let mut bad = raw.clone();
        bad[0] = ver;
        assert!(SigPatch::decode(&bad).is_err());
    }

    // Zero entry count must fail.
    let mut zero_count = raw.clone();
    zero_count[9] = 0;
    assert!(SigPatch::decode(&zero_count).is_err());

    // Unknown entry kind must fail.
    for kind in [0x00u8, 0x04, 0x80, 0xff] {
        let mut bad = raw.clone();
        bad[10] = kind;
        assert!(SigPatch::decode(&bad).is_err());
    }

    // Encode limits.
    assert!(SigPatch {
        version: PATCH_VERSION,
        tx_fp8: [0; 8],
        entries: vec![],
    }
    .encode()
    .is_err());
    assert!(SigPatch {
        version: PATCH_VERSION,
        tx_fp8: [0; 8],
        entries: vec![
            PatchEntry::WitnessSlot {
                input_index: 0,
                slot_index: 0,
                sig: vec![1],
            };
            256
        ],
    }
    .encode()
    .is_err());
    assert!(SigPatch {
        version: PATCH_VERSION,
        tx_fp8: [0; 8],
        entries: vec![PatchEntry::WitnessSlot {
            input_index: 0,
            slot_index: 0,
            sig: vec![1; 256],
        }],
    }
    .encode()
    .is_err());
    assert!(SigPatch {
        version: PATCH_VERSION,
        tx_fp8: [0; 8],
        entries: vec![PatchEntry::FullInput {
            input_index: 0,
            script_sig: vec![],
            witness: vec![vec![]; 256],
        }],
    }
    .encode()
    .is_err());

    // Text decoding errors.
    for bad in [
        "",
        "BTC1:01",
        "BTCP2:01",
        "BTCP1:",
        "BTCP1:zz",
        "BTCP1:0",
        "BTCP1:010203",
        "中BTCP1:01",
    ] {
        assert!(SigPatch::decode_text(bad).is_err(), "accepted {bad:?}");
    }

    // Deterministic fuzzing: 5,000 random and mutated buffers must never panic.
    let mut rng = Rng::new(0x5eed_c0de_cafe_babe);
    let mut buf = Vec::new();
    for i in 0..5_000 {
        if i % 2 == 0 {
            let len = rng.next_usize(300);
            buf.resize(len, 0);
            rng.fill(&mut buf);
        } else {
            buf = raw.clone();
            let flips = 1 + rng.next_usize(4);
            for _ in 0..flips {
                let idx = rng.next_usize(buf.len());
                buf[idx] ^= 1u8 << rng.next_usize(8);
            }
            if rng.next_usize(3) == 0 {
                let new_len = rng.next_usize(buf.len() + 8);
                buf.resize(new_len, 0xaa);
            }
        }
        if let Ok(decoded) = SigPatch::decode(&buf) {
            // Any buffer that decodes must round-trip cleanly.
            let reencoded = decoded.encode().unwrap();
            assert_eq!(SigPatch::decode(&reencoded).unwrap(), decoded);
        }
        let as_text = format!("BTCP1:{}", encode_hex(&buf));
        let _ = SigPatch::decode_text(&as_text);
    }
}

#[test]
fn verify_saved_partial_rejects_every_form_of_tampering() {
    let (draft, key_a, _, _) = mixed_draft();
    let partial = sign_partial_json(&draft, &[key_a], &[]).unwrap().tx_json;
    verify_saved_partial(&draft, &partial).unwrap();

    // Unchanged draft (0 signatures added) must be rejected.
    assert!(verify_saved_partial(&draft, &draft).is_err());

    // 1. Corrupt 1 byte in a filled witness signature.
    let mut bad = partial.clone();
    let mut bytes = parse_hex(&bad.input[0].witness[1]).unwrap();
    bytes[5] ^= 0x01;
    bad.input[0].witness[1] = encode_hex(&bytes);
    assert!(verify_saved_partial(&draft, &bad).is_err());

    // 2. Mutate literal (non-@sig) witness item (NULLDUMMY "" -> "01").
    let mut bad = partial.clone();
    bad.input[0].witness[0] = "01".into();
    assert!(verify_saved_partial(&draft, &bad).is_err());

    // 3. Append extra witness item.
    let mut bad = partial.clone();
    bad.input[0].witness.push("00".into());
    assert!(verify_saved_partial(&draft, &bad).is_err());

    // 4. Mutate unsigned placeholder sighash suffix.
    let mut bad = partial.clone();
    bad.input[0].witness[2].push_str(":none");
    assert!(verify_saved_partial(&draft, &bad).is_err());

    // 5. Mutate filled scriptSig slot.
    let mut bad = partial.clone();
    let mut bytes = parse_hex(&bad.input[1].script_sig_items[1]).unwrap();
    bytes[5] ^= 0x01;
    bad.input[1].script_sig_items[1] = encode_hex(&bytes);
    assert!(verify_saved_partial(&draft, &bad).is_err());

    // 6. Mutate filled P2TR signature.
    let mut bad = partial.clone();
    let mut bytes = parse_hex(&bad.input[2].witness[0]).unwrap();
    bytes[0] ^= 0x80;
    bad.input[2].witness[0] = encode_hex(&bytes);
    assert!(verify_saved_partial(&draft, &bad).is_err());

    // 7. Mutate passthrough input data.
    let mut bad = partial.clone();
    bad.input[4].script_sig = "0152".into();
    assert!(verify_saved_partial(&draft, &bad).is_err());

    // 8. Mutate transaction skeleton fields (output amount / script / lockTime / sequence / version).
    for mutate in [
        (|t: &mut TxJson| t.out[0].amount -= 1) as fn(&mut TxJson),
        |t| t.out[0].script_pub_key = "6a".into(),
        |t| t.lock_time = 1,
        |t| t.version = 1,
        |t| t.input[0].sequence = 0,
        |t| t.input[0].outpoint_index = 9,
    ] {
        let mut bad = partial.clone();
        mutate(&mut bad);
        assert!(verify_saved_partial(&draft, &bad).is_err());
    }
}

#[test]
fn apply_sig_patch_and_audit_enforce_strict_policy_and_atomicity() {
    let (draft, key_a, key_b, _) = mixed_draft();
    let fp = compute_tx_fp8(&draft).unwrap();
    let patch_a = sign_to_patch(&draft, &[key_a], &[]).unwrap().patch;
    let patch_b = sign_to_patch(&draft, &[key_b], &[]).unwrap().patch;

    // Fingerprint mismatch rejected.
    let mut wrong_fp = patch_a.clone();
    wrong_fp.tx_fp8[0] ^= 0xff;
    assert!(apply_sig_patch(&draft, &wrong_fp).is_err());

    // Out-of-range input/slot indices rejected.
    for bad_entry in [
        PatchEntry::WitnessSlot {
            input_index: 99,
            slot_index: 1,
            sig: vec![0x30; 71],
        },
        PatchEntry::WitnessSlot {
            input_index: 0,
            slot_index: 99,
            sig: vec![0x30; 71],
        },
        PatchEntry::ScriptSigSlot {
            input_index: 99,
            slot_index: 1,
            sig: vec![0x30; 71],
        },
        PatchEntry::ScriptSigSlot {
            input_index: 1,
            slot_index: 99,
            sig: vec![0x30; 71],
        },
        PatchEntry::FullInput {
            input_index: 99,
            script_sig: vec![],
            witness: vec![],
        },
    ] {
        let bad = SigPatch {
            version: PATCH_VERSION,
            tx_fp8: fp,
            entries: vec![bad_entry],
        };
        assert!(apply_sig_patch(&draft, &bad).is_err());
    }

    // Conflicting data on an already-filled slot or input must be rejected.
    let after_a = apply_sig_patch(&draft, &patch_a).unwrap().tx_json;
    let mut conflict_w = patch_a.clone();
    if let PatchEntry::WitnessSlot { sig, .. } = &mut conflict_w.entries[0] {
        sig[0] ^= 1;
    }
    assert!(apply_sig_patch(&after_a, &conflict_w).is_err());

    let mut conflict_ss = patch_a.clone();
    if let PatchEntry::ScriptSigSlot { sig, .. } = &mut conflict_ss.entries[1] {
        sig[0] ^= 1;
    }
    assert!(apply_sig_patch(&after_a, &conflict_ss).is_err());

    let mut conflict_full = patch_a.clone();
    if let PatchEntry::FullInput { witness, .. } = &mut conflict_full.entries[2] {
        witness[0][0] ^= 1;
    }
    assert!(apply_sig_patch(&after_a, &conflict_full).is_err());

    // Taproot sighash length mismatch: 65-byte ALL sig must be rejected when DEFAULT (0x00) is expected.
    let mut p2tr_all_draft = draft.clone();
    p2tr_all_draft.input[2].sighash = Some(0x01);
    let key_a2 = LoadedKey::from_secret([0x11; 32], Network::Bitcoin).unwrap();
    let p2tr_all_patch = sign_to_patch(&p2tr_all_draft, &[key_a2], &[]).unwrap().patch;
    assert_eq!(p2tr_all_patch.tx_fp8, fp);
    assert!(apply_sig_patch(&draft, &p2tr_all_patch).is_err());

    // Non-minimal P2PKH scriptSig (using OP_PUSHDATA1 for 71-byte sig) must fail audit & patch.
    let merged = apply_sig_patch(&after_a, &patch_b).unwrap();
    assert!(merged.complete);
    let tx = merged.tx_json.to_transaction().unwrap();
    assert!(audit_transaction(&draft, &tx).unwrap().is_empty());

    let mut bad_p2pkh = tx.clone();
    let mut raw_ss = Vec::new();
    let ops: Vec<Vec<u8>> = tx.input[3]
        .script_sig
        .instructions()
        .map(|i| match i.unwrap() {
            bitcoin::script::Instruction::PushBytes(b) => b.as_bytes().to_vec(),
            _ => panic!(),
        })
        .collect();
    // Encode first push non-minimally with OP_PUSHDATA1 (0x4c).
    raw_ss.push(0x4c);
    raw_ss.push(ops[0].len() as u8);
    raw_ss.extend_from_slice(&ops[0]);
    raw_ss.extend_from_slice(&op_push_bytes(&ops[1]));
    bad_p2pkh.input[3].script_sig = ScriptBuf::from_bytes(raw_ss);
    let issues = audit_transaction(&draft, &bad_p2pkh).unwrap();
    assert!(issues.iter().any(|s| s.contains("in[3]")), "{issues:?}");

    // P2TR input with missing witness must fail audit.
    let mut missing_wit = tx.clone();
    missing_wit.input[2].witness = Witness::new();
    let issues = audit_transaction(&draft, &missing_wit).unwrap();
    assert!(issues.iter().any(|s| s.contains("in[2]")), "{issues:?}");

    // Direct sign_all matches parallel BTCP1 merge byte-for-byte.
    let mut direct_tx = draft.to_transaction().unwrap();
    let k_a = LoadedKey::from_secret([0x11; 32], Network::Bitcoin).unwrap();
    let k_b = LoadedKey::from_secret([0x22; 32], Network::Bitcoin).unwrap();
    sign_all(&draft, &mut direct_tx, &[k_a, k_b], EcdsaSighashType::All).unwrap();
    assert_eq!(direct_tx, tx);
}

#[test]
fn roundtrip_properties_and_parser_fuzz_never_panic() {
    // 1. encode_minimal_push <-> extract_single_push across special values and push boundaries.
    let mut samples: Vec<Vec<u8>> = vec![vec![], vec![0x00], vec![0x80], vec![0x81]];
    for n in 1u8..=17 {
        samples.push(vec![n]);
    }
    for len in [2usize, 32, 75, 76, 255, 256, 520, 65_535] {
        samples.push(vec![0xab; len]);
    }
    for data in samples {
        let encoded = encode_minimal_push(&data);
        let decoded = extract_single_push(Script::from_bytes(&encoded));
        assert_eq!(decoded.as_deref(), Some(data.as_slice()), "len={}", data.len());
    }

    // Malformed single-push scripts must return None without panicking.
    for bad in [
        &[][..],
        &[0x01],
        &[0x02, 0xaa],
        &[0x4c],
        &[0x4c, 0x05, 0xaa],
        &[0x4d, 0x01],
        &[0x4d, 0x05, 0x00, 0xaa],
        &[0x4e, 0x01, 0x00],
        &[0x4e, 0xff, 0xff, 0xff, 0xff, 0x00],
        &[0x51, 0x51],
        &[0xac],
    ] {
        assert_eq!(extract_single_push(Script::from_bytes(bad)), None);
    }

    // 2. build_op_return <-> extract_op_return roundtrip & noncanonical rejections.
    for len in [0usize, 1, 16, 75, 76, 80, 255, 256] {
        let payload: Vec<u8> = (0..len).map(|i| (i & 0xff) as u8).collect();
        let spk = build_op_return(&payload);
        assert_eq!(extract_op_return(spk.as_script()).as_deref(), Some(payload.as_slice()));
    }
    for raw_hex in ["6a00", "6a51", "6a4c0141", "6a01410142", "6a05aa", "51"] {
        let spk = ScriptBuf::from_bytes(parse_hex(raw_hex).unwrap());
        assert_eq!(extract_op_return(spk.as_script()), None, "raw={raw_hex}");
    }

    // 3. estimate_tx rejects overflow & extreme amounts.
    let overflow_tx = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![
            TxInJson {
                outpoint_tx_id: "11".repeat(32),
                outpoint_index: 0,
                sequence: 0xffff_ffff,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![],
                prev_script_pub_key: Some("0014".to_string() + &"22".repeat(20)),
                prev_amount: Some(u64::MAX),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: "22".repeat(32),
                outpoint_index: 0,
                sequence: 0xffff_ffff,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![],
                prev_script_pub_key: Some("0014".to_string() + &"33".repeat(20)),
                prev_amount: Some(100),
                sighash: None,
            },
        ],
        out: vec![TxOutJson {
            amount: u64::MAX,
            script_pub_key: "0014".to_string() + &"44".repeat(20),
        }],
    };
    assert_eq!(estimate_tx(&overflow_tx).unwrap_err().as_str(), "in amount overflow");
    let mut overflow_out = overflow_tx.clone();
    overflow_out.input[0].prev_amount = None;
    overflow_out.out.push(overflow_out.out[0].clone());
    assert_eq!(estimate_tx(&overflow_out).unwrap_err().as_str(), "out amount overflow");

    let mut negative_fee = overflow_tx.clone();
    negative_fee.input[0].prev_amount = Some(1_000);
    negative_fee.input[1].prev_amount = Some(1_000);
    negative_fee.out[0].amount = 5_000;
    let est_neg = estimate_tx(&negative_fee).unwrap();
    assert!(est_neg.output_exceeds_input);
    assert_eq!(est_neg.fee, None);

    let mut unknown_amt = negative_fee;
    unknown_amt.input[1].prev_amount = None;
    let est_unk = estimate_tx(&unknown_amt).unwrap();
    assert!(!est_unk.all_inputs_have_amount);
    assert_eq!(est_unk.fee, None);

    // 4. Deterministic fuzzing of public parsers: never panic on arbitrary bytes/UTF-8.
    let mut rng = Rng::new(0xdead_beef_1337_4242);
    let mut buf = Vec::new();
    for _ in 0..2_000 {
        let len = rng.next_usize(128);
        buf.resize(len, 0);
        rng.fill(&mut buf);
        let lossy = String::from_utf8_lossy(&buf);
        let hex_str = encode_hex(&buf);

        let _ = parse_hex(&lossy);
        let _ = parse_sig_placeholder(&lossy);
        let _ = parse_sig_placeholder(&format!("@sig:{lossy}"));
        let _ = address_to_script(&lossy, Network::Bitcoin);
        let _ = address_to_script(&lossy, Network::Testnet4);
        let _ = decode_tx_hex(&hex_str, Network::Bitcoin);
        let _ = extract_single_push(Script::from_bytes(&buf));
        let _ = extract_op_return(Script::from_bytes(&buf));
    }
}
