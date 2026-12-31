//! One-way import for unsigned PSBT v0. Never infer signing slots or wallet paths.
use std::collections::BTreeSet;

use bitcoin::{Amount, OutPoint, Psbt, ScriptBuf, TxOut, psbt::Input, secp256k1::Secp256k1};
use btcsigner_core::{encode_hex, model::TxJson, sign::validate_tx_sighashes};

fn prevout(input: &Input, point: OutPoint) -> Result<&TxOut, &'static str> {
    if let Some(parent) = &input.non_witness_utxo {
        if parent.compute_txid() != point.txid {
            return Err("前序交易 TXID 不匹配");
        }
        let output = parent
            .output
            .get(point.vout as usize)
            .ok_or("前序输出索引越界")?;
        if input.witness_utxo.as_ref().is_some_and(|w| w != output) {
            return Err("Witness UTXO 与完整前序交易的金额或脚本不一致");
        }
        Ok(output)
    } else {
        input.witness_utxo.as_ref().ok_or("缺少 UTXO 信息")
    }
}

fn unsigned_single_key(input: &Input, point: OutPoint) -> Result<&TxOut, &'static str> {
    if !input.partial_sigs.is_empty()
        || input.tap_key_sig.is_some()
        || !input.tap_script_sigs.is_empty()
        || input.final_script_sig.is_some()
        || input.final_script_witness.is_some()
    {
        return Err("已有签名或最终解锁数据，仅支持未签名的 PSBT");
    }
    if input.redeem_script.is_some() || input.witness_script.is_some() {
        return Err("不支持 redeemScript 或 witnessScript");
    }
    if input.tap_merkle_root.is_some()
        || !input.tap_scripts.is_empty()
        || input
            .tap_key_origins
            .values()
            .any(|(leaves, _)| !leaves.is_empty())
    {
        return Err("仅支持无脚本树的 P2TR 密钥路径");
    }
    if !input.unknown.is_empty() || !input.proprietary.is_empty() {
        return Err("无法识别输入扩展字段的签名要求");
    }

    let output = prevout(input, point)?;
    let script = &output.script_pubkey;
    if script.is_p2pkh() {
        // BIP174: never produce a non-witness signature from a Witness UTXO.
        if input.witness_utxo.is_some() {
            return Err("P2PKH 必须仅提供完整前序交易，不能包含 Witness UTXO");
        }
    } else if !script.is_p2wpkh() && !script.is_p2tr() {
        return Err("仅支持 P2PKH、P2WPKH 和 P2TR 密钥路径输入");
    }
    if let Some(internal) = input.tap_internal_key {
        let expected = ScriptBuf::new_p2tr(&Secp256k1::verification_only(), internal, None);
        if expected != *script {
            return Err("Taproot 内部公钥与前序输出不匹配");
        }
    }
    Ok(output)
}

pub(super) fn import(mut bytes: &[u8]) -> Result<TxJson, String> {
    // deserialize() alone accepts a valid prefix followed by arbitrary bytes.
    let psbt = Psbt::deserialize_from_reader(&mut bytes)
        .map_err(|_| "无法解析，请确认文件是完整的 PSBT v0")?;
    if !bytes.is_empty() {
        return Err("PSBT 末尾有多余数据".into());
    }
    if psbt.version != 0 || !psbt.unknown.is_empty() || !psbt.proprietary.is_empty() {
        return Err("仅支持无全局扩展字段的 PSBT v0".into());
    }
    let tx = &psbt.unsigned_tx;
    if tx.input.is_empty() || tx.output.is_empty() || tx.version.0 <= 0 {
        return Err("交易版本无效或缺少输入、输出".into());
    }
    let mut draft = TxJson::from_transaction(tx);
    let mut seen = BTreeSet::new();
    for (i, (input, dest)) in psbt.inputs.iter().zip(&mut draft.input).enumerate() {
        let point = tx.input[i].previous_output;
        if point.is_null() || !seen.insert(point) {
            return Err(format!("输入 #{} 的前序输出为空或重复", i + 1));
        }
        let output =
            unsigned_single_key(input, point).map_err(|e| format!("输入 #{}：{e}", i + 1))?;
        dest.prev_amount = Some(output.value.to_sat());
        dest.prev_script_pub_key = Some(encode_hex(output.script_pubkey.as_bytes()));
        dest.sighash = input.sighash_type.map(|s| s.to_u32());
        if matches!(dest.sighash, Some(0x03 | 0x83)) && i >= tx.output.len() {
            return Err(format!("输入 #{} 的 SIGHASH_SINGLE 缺少同序号输出", i + 1));
        }
    }
    validate_tx_sighashes(&draft).map_err(|e| e.to_string())?;
    let (total_in, total_out, _) = draft.checked_totals().map_err(|e| e.to_string())?;
    if total_in > Amount::MAX_MONEY.to_sat() || total_out > total_in {
        return Err("交易总金额越界或输出超过输入".into());
    }
    Ok(draft)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{Transaction, Witness, psbt::PsbtSighashType};
    use btcsigner_core::parse_hex;

    // Three distinct outputs from the same synthetic parent, using public demo keys.
    fn mixed() -> Psbt {
        let draft: TxJson =
            serde_json::from_str(include_str!("../../pico-sim/demos/04_multi_in.json")).unwrap();
        let mut tx = draft.to_transaction().unwrap();
        let parent = Transaction {
            output: draft
                .input
                .iter()
                .map(|i| TxOut {
                    value: Amount::from_sat(i.prev_amount.unwrap()),
                    script_pubkey: ScriptBuf::from_bytes(
                        parse_hex(i.prev_script_pub_key.as_ref().unwrap()).unwrap(),
                    ),
                })
                .collect(),
            ..tx.clone()
        };
        for input in &mut tx.input {
            input.previous_output.txid = parent.compute_txid();
        }
        let mut p = Psbt::from_unsigned_tx(tx).unwrap();
        p.inputs[0].witness_utxo = Some(parent.output[0].clone());
        p.inputs[0].non_witness_utxo = Some(parent.clone());
        p.inputs[1].witness_utxo = Some(parent.output[1].clone());
        p.inputs[2].non_witness_utxo = Some(parent);
        p
    }

    #[test]
    fn imports_mixed_inputs_without_wallet_metadata() {
        let mut p = mixed();
        p.unsigned_tx.lock_time = bitcoin::absolute::LockTime::from_consensus(12345);
        p.unsigned_tx.input[0].sequence = bitcoin::Sequence(17);
        p.unsigned_tx.output[0].script_pubkey = ScriptBuf::from_bytes(vec![0x6a, 0x4c, 1, 0xff]);
        p.inputs[0].bip32_derivation.insert(
            "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"
                .parse()
                .unwrap(),
            (Default::default(), "m/84'/0'/0'/0/0".parse().unwrap()),
        );
        p.inputs[1].tap_internal_key = Some(
            "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115"
                .parse()
                .unwrap(),
        );
        for (i, code) in p.inputs.iter_mut().zip([0x83, 0x00, 0x81]) {
            i.sighash_type = Some(PsbtSighashType::from_u32(code));
        }
        let tx = import(&p.serialize()).unwrap();
        assert_eq!(tx.to_transaction().unwrap(), p.unsigned_tx);
        for (i, code) in [0x83, 0x00, 0x81].into_iter().enumerate() {
            let out = &p.inputs[2].non_witness_utxo.as_ref().unwrap().output[i];
            assert_eq!(tx.input[i].prev_amount, Some(out.value.to_sat()));
            assert_eq!(
                tx.input[i].prev_script_pub_key,
                Some(encode_hex(out.script_pubkey.as_bytes()))
            );
            assert_eq!(tx.input[i].sighash, Some(code));
        }
        p.inputs[0].witness_utxo = None;
        assert_eq!(import(&p.serialize()).unwrap(), tx);
    }

    fn rejects(change: impl FnOnce(&mut Psbt), reason: &str) {
        let mut p = mixed();
        change(&mut p);
        let error = import(&p.serialize()).unwrap_err();
        assert!(error.contains(reason), "{error}");
    }

    #[test]
    fn validates_parent_transactions_and_prevouts() {
        rejects(|p| p.inputs[1].witness_utxo = None, "缺少 UTXO");
        rejects(
            |p| {
                p.inputs[0]
                    .non_witness_utxo
                    .as_mut()
                    .unwrap()
                    .output
                    .swap(0, 1)
            },
            "TXID",
        );
        rejects(|p| p.unsigned_tx.input[0].previous_output.vout = 3, "越界");
        rejects(
            |p| p.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::ZERO,
            "不一致",
        );
        rejects(
            |p| p.inputs[0].witness_utxo.as_mut().unwrap().script_pubkey = ScriptBuf::new(),
            "不一致",
        );
        rejects(
            |p| {
                let parent = p.inputs[2].non_witness_utxo.take().unwrap();
                p.inputs[2].witness_utxo = Some(parent.output[2].clone());
            },
            "P2PKH",
        );
        rejects(|p| p.unsigned_tx.input[1].previous_output.vout = 0, "重复");
        rejects(
            |p| p.unsigned_tx.output[1].value = Amount::MAX_MONEY,
            "金额",
        );
    }

    #[test]
    fn rejects_signatures_scripts_and_unsupported_policies() {
        rejects(
            |p| {
                let key = "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"
                    .parse()
                    .unwrap();
                let sig = bitcoin::ecdsa::Signature::from_slice(
                    &parse_hex("300602010102010101").unwrap(),
                )
                .unwrap();
                p.inputs[0].partial_sigs.insert(key, sig);
            },
            "已有签名",
        );
        rejects(
            |p| {
                p.inputs[1].tap_key_sig =
                    Some(bitcoin::taproot::Signature::from_slice(&[1; 64]).unwrap())
            },
            "已有签名",
        );
        rejects(
            |p| p.inputs[0].final_script_witness = Some(Witness::new()),
            "最终解锁",
        );
        rejects(
            |p| p.inputs[2].final_script_sig = Some(ScriptBuf::new()),
            "最终解锁",
        );
        rejects(
            |p| p.inputs[1].witness_script = Some(ScriptBuf::new()),
            "witnessScript",
        );
        rejects(
            |p| {
                p.inputs[1].witness_utxo.as_mut().unwrap().script_pubkey =
                    ScriptBuf::from_bytes(vec![0x51])
            },
            "仅支持",
        );
        rejects(
            |p| p.inputs[1].tap_merkle_root = Some("01".repeat(32).parse().unwrap()),
            "脚本树",
        );
        rejects(
            |p| {
                p.inputs[1].tap_internal_key = Some(
                    "30d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"
                        .parse()
                        .unwrap(),
                )
            },
            "内部公钥",
        );
        rejects(
            |p| p.inputs[0].sighash_type = Some(PsbtSighashType::from_u32(0)),
            "DEFAULT",
        );
        rejects(
            |p| p.inputs[1].sighash_type = Some(PsbtSighashType::from_u32(0x101)),
            "sighash",
        );
        rejects(
            |p| p.inputs[2].sighash_type = Some(PsbtSighashType::from_u32(3)),
            "SINGLE",
        );
    }

    #[test]
    fn consumes_exactly_one_complete_v0_psbt() {
        rejects(|p| p.version = 2, "v0");
        let mut bytes = mixed().serialize();
        assert!(import(&bytes[..bytes.len() - 1]).is_err());
        bytes.push(0);
        assert!(import(&bytes).unwrap_err().contains("多余"));
    }
}
