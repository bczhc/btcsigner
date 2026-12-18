//! Signed weight / vsize / baseSize / witnessSize estimation and dust-limit helpers (`no_std + alloc`).

use alloc::vec::Vec;

use bitcoin::{Script, ScriptBuf};
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::hex_util::parse_hex;
use crate::model::{TxInJson, TxJson};
use crate::placeholder::is_sig_placeholder;
use crate::script::{classify_script, encode_minimal_push, ScriptKind};
use crate::sign::derive_p2sh_segwit_redeem;

/// Conservative DER ECDSA signature + 1-byte sighash size (71-72 bytes with low-R).
const EST_ECDSA_SIG_BYTES: usize = 72;

/// Bitcoin Core standard dust limit (at 3 sat/vB dustRelayFee) by output script type.
/// - OP_RETURN: 0 sat
/// - P2A (Pay-to-Anchor, bc1pfeessrawgf): 240 sat (Bitcoin Core v28+ / BIP 431)
/// - P2WPKH: 294 sat
/// - P2WSH / P2TR: 330 sat
/// - P2SH: 540 sat
/// - P2PKH / other: 546 sat
pub fn dust_limit_sat(script: &Script) -> u64 {
    match classify_script(script) {
        ScriptKind::OpReturn => 0,
        ScriptKind::P2a => 240,
        ScriptKind::P2wpkh => 294,
        ScriptKind::P2wsh | ScriptKind::P2tr => 330,
        ScriptKind::P2sh => 540,
        ScriptKind::P2pk => (8 + varint_len(script.len()) + script.len() as u64 + 148) * 3,
        ScriptKind::P2pkh | ScriptKind::Unknown => 546,
    }
}

pub fn varint_len(n: usize) -> u64 {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxEstimate {
    pub base_size: u64,
    pub witness_size: u64,
    pub total_size: u64,
    pub weight: u64,
    pub vsize: u64,
    pub is_segwit: bool,
    pub has_unknown_input_weight: bool,
    pub total_in: u64,
    pub total_out: u64,
    pub all_inputs_have_amount: bool,
    pub fee: Option<u64>,
    pub output_exceeds_input: bool,
    pub fee_rate_sat_vb: Option<f64>,
    pub input_weights: Vec<u64>,
}

/// Estimate the final signed transaction sizes (base, witness, total, weight, vsize), totals, and fee.
pub fn estimate_tx(tx_json: &TxJson) -> Result<TxEstimate> {
    let mut is_segwit = false;
    let mut has_unknown_input_weight = false;

    let mut parsed_spks: Vec<Option<(ScriptBuf, ScriptKind)>> =
        Vec::with_capacity(tx_json.input.len());
    for inp in &tx_json.input {
        if !inp.witness.is_empty() {
            is_segwit = true;
        }
        match &inp.prev_script_pub_key {
            Some(hex_spk) => {
                let spk = ScriptBuf::from_bytes(parse_hex(hex_spk)?);
                let kind = classify_script(spk.as_script());
                if !inp.has_explicit_unlock()
                    && matches!(
                        kind,
                        ScriptKind::P2wpkh | ScriptKind::P2wsh | ScriptKind::P2tr | ScriptKind::P2a
                    )
                {
                    is_segwit = true;
                }
                parsed_spks.push(Some((spk, kind)));
            }
            None => parsed_spks.push(None),
        }
    }

    // Fixed overhead: version (4B) + locktime (4B) + in_count varint + out_count varint.
    let mut base_size: u64 =
        4 + 4 + varint_len(tx_json.input.len()) + varint_len(tx_json.out.len());
    let mut witness_size: u64 = if is_segwit { 2 } else { 0 }; // marker + flag

    let mut input_weights = Vec::with_capacity(tx_json.input.len());
    let mut total_in: u64 = 0;
    let mut all_inputs_have_amount = true;

    for (inp, spk_opt) in tx_json.input.iter().zip(parsed_spks.iter()) {
        match inp.prev_amount {
            Some(v) => total_in = total_in.saturating_add(v),
            None => all_inputs_have_amount = false,
        }

        let (inp_base, inp_wit) = if inp.has_placeholders() || inp.has_explicit_unlock() {
            explicit_or_template_input_sizes(inp, spk_opt.as_ref(), is_segwit)?
        } else {
            match spk_opt.as_ref().map(|(_, k)| *k) {
                Some(ScriptKind::P2wpkh) => {
                    // Base: txid(32) + vout(4) + scriptSigLen(1) + sequence(4) = 41B.
                    // Witness: count(1) + len(1) + sig(72) + len(1) + pubkey(33) = 108B.
                    (41u64, 108u64)
                }
                Some(ScriptKind::P2tr) => {
                    // Key-path spend:
                    // Base: 41B.
                    // Witness: count(1) + len(1) + sig(64B for SIGHASH_DEFAULT, 65B otherwise) = 66B / 67B.
                    let sig_len = match inp.sighash {
                        None | Some(0x00) => 64u64,
                        Some(_) => 65u64,
                    };
                    (41u64, 2 + sig_len)
                }
                Some(ScriptKind::P2pkh) => {
                    // Base: txid(32) + vout(4) + scriptSigLen(1) + scriptSig(107) + sequence(4) = 148B.
                    (148u64, if is_segwit { 1u64 } else { 0u64 })
                }
                Some(ScriptKind::P2a) => {
                    // Anyone-can-spend empty witness (41B base + 1B empty witness stack).
                    (41u64, if is_segwit { 1u64 } else { 0u64 })
                }
                Some(_) => {
                    has_unknown_input_weight = true;
                    explicit_or_template_input_sizes(inp, spk_opt.as_ref(), is_segwit)?
                }
                None => explicit_or_template_input_sizes(inp, None, is_segwit)?,
            }
        };

        base_size += inp_base;
        witness_size += inp_wit;
        input_weights.push(inp_base * 4 + inp_wit);
    }

    let mut total_out: u64 = 0;
    for out in &tx_json.out {
        total_out = total_out.saturating_add(out.amount);
        let spk_len = parse_hex(&out.script_pub_key)?.len();
        base_size += 8 + varint_len(spk_len) + spk_len as u64;
    }

    let total_size = base_size + witness_size;
    let weight = base_size * 4 + witness_size;
    let vsize = weight.div_ceil(4);
    let output_exceeds_input = all_inputs_have_amount && total_out > total_in;
    let fee = if all_inputs_have_amount && !output_exceeds_input {
        Some(total_in - total_out)
    } else {
        None
    };
    let fee_rate_sat_vb = fee.map(|f| if vsize > 0 { f as f64 / vsize as f64 } else { 0.0 });

    Ok(TxEstimate {
        base_size,
        witness_size,
        total_size,
        weight,
        vsize,
        is_segwit,
        has_unknown_input_weight,
        total_in,
        total_out,
        all_inputs_have_amount,
        fee,
        output_exceeds_input,
        fee_rate_sat_vb,
        input_weights,
    })
}

fn explicit_or_template_input_sizes(
    inp: &TxInJson,
    spk_opt: Option<&(ScriptBuf, ScriptKind)>,
    is_segwit: bool,
) -> Result<(u64, u64)> {
    let script_sig_len: usize = if !inp.script_sig.trim().is_empty() {
        parse_hex(&inp.script_sig)?.len()
    } else if !inp.script_sig_items.is_empty() {
        let mut total = 0usize;
        for item in &inp.script_sig_items {
            if is_sig_placeholder(item) {
                // OP_PUSHBYTES_72 (1B) + 72B DER+sighash
                total += 1 + EST_ECDSA_SIG_BYTES;
            } else {
                let bytes = parse_hex(item)?;
                total += encode_minimal_push(&bytes).len();
            }
        }
        total
    } else if !inp.witness.is_empty() {
        // P2SH-P2WSH / P2SH-P2WPKH with auto-derived redeemScript push in scriptSig.
        if let Some((spk, ScriptKind::P2sh)) = spk_opt {
            if let Ok(redeem) = derive_p2sh_segwit_redeem(spk.as_script(), &inp.witness) {
                encode_minimal_push(redeem.as_bytes()).len()
            } else {
                0
            }
        } else {
            0
        }
    } else {
        0
    };

    let base_bytes = 32 + 4 + varint_len(script_sig_len) + script_sig_len as u64 + 4;
    let mut wit_bytes = 0u64;
    if is_segwit {
        wit_bytes += varint_len(inp.witness.len());
        for item in &inp.witness {
            let len = if is_sig_placeholder(item) {
                EST_ECDSA_SIG_BYTES
            } else {
                parse_hex(item)?.len()
            };
            wit_bytes += varint_len(len) + len as u64;
        }
    }
    Ok((base_bytes, wit_bytes))
}
