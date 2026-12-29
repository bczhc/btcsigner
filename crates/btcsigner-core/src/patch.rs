//! Compact binary signature patch (`BTCP1`) for partial & parallel multisig signing (`no_std + alloc`).
//!
//! Binary layout:
//! - `version`: `u8` (`1`)
//! - `tx_fp8`: `[u8; 8]` — first 8 bytes of SHA-256 over the canonical unsigned transaction skeleton
//!   (version, lockTime, all input outpoints/sequences/prevAmount/prevScriptPubKey, all outputs).
//!   Invariant to JSON formatting and to signatures already filled in other slots, so both
//!   parallel signing and sequential cosigning pass verification.
//! - `count`: `u8` (1..=255)
//! - `entries`: repeated `count` times:
//!   - `0x01` (`WitnessSlot`):   `input_index: u16 LE | slot_index: u16 LE | sig_len: u8 | sig`
//!   - `0x02` (`ScriptSigSlot`): `input_index: u16 LE | slot_index: u16 LE | sig_len: u8 | sig`
//!   - `0x03` (`FullInput`):     `input_index: u16 LE | ss_len: u16 LE | ss | wit_cnt: u8 | (item_len: u16 LE | item)*`

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::str::FromStr;

use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::Hash;
use bitcoin::{ScriptBuf, Txid};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::hex_util::{encode_hex, parse_hex};
use crate::key::LoadedKey;
use crate::model::TxJson;
use crate::placeholder::is_sig_placeholder;
use crate::sign::{analyze_template_input, derive_p2sh_segwit_redeem, sign_partial_json, SlotLocation};
use crate::verify::{verify_slot, verify_standard};

pub const PATCH_VERSION: u8 = 1;
pub const PATCH_TEXT_PREFIX: &str = "BTCP1:";

const KIND_WITNESS_SLOT: u8 = 0x01;
const KIND_SCRIPT_SIG_SLOT: u8 = 0x02;
const KIND_FULL_INPUT: u8 = 0x03;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PatchEntry {
    WitnessSlot {
        input_index: u16,
        slot_index: u16,
        sig: Vec<u8>,
    },
    ScriptSigSlot {
        input_index: u16,
        slot_index: u16,
        sig: Vec<u8>,
    },
    FullInput {
        input_index: u16,
        script_sig: Vec<u8>,
        witness: Vec<Vec<u8>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigPatch {
    pub version: u8,
    pub tx_fp8: [u8; 8],
    pub entries: Vec<PatchEntry>,
}

#[derive(Debug, Clone)]
pub struct SignPatchOutcome {
    pub patch: SigPatch,
    pub updated_tx_json: TxJson,
    pub signed_slots: usize,
    pub remaining_slots: usize,
    pub signed_inputs: usize,
    pub remaining_inputs: usize,
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplyPatchOutcome {
    pub tx_json: TxJson,
    pub applied_entries: usize,
    pub remaining_slots: usize,
    pub remaining_inputs: usize,
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_hex: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub txid: Option<String>,
}

/// Compute the 8-byte canonical unsigned transaction skeleton fingerprint (`tx_fp8`).
///
/// Commits to `version`, `lock_time`, all inputs (`txid`, `vout`, `sequence`, `prevAmount`,
/// `prevScriptPubKey`), and all outputs (`amount`, `scriptPubKey`), excluding `scriptSig`
/// and `witness` so signatures can be merged in parallel or sequentially.
pub fn compute_tx_fp8(tx_json: &TxJson) -> Result<[u8; 8]> {
    let mut h = Sha256::new();
    h.update(b"btcsigner-txfp-v1");
    h.update(tx_json.version.to_le_bytes());
    h.update(tx_json.lock_time.to_le_bytes());
    h.update((tx_json.input.len() as u32).to_le_bytes());
    for (idx, inp) in tx_json.input.iter().enumerate() {
        let txid = Txid::from_str(inp.outpoint_tx_id.trim())
            .map_err(|_| Error::owned(format!("input #{idx}: invalid txid")))?;
        h.update(txid.as_byte_array());
        h.update(inp.outpoint_index.to_le_bytes());
        h.update(inp.sequence.to_le_bytes());
        match inp.prev_amount {
            Some(amt) => {
                h.update([1u8]);
                h.update(amt.to_le_bytes());
            }
            None => h.update([0u8]),
        }
        match inp.prev_script_pub_key.as_deref() {
            Some(hex) => {
                let bytes = parse_hex(hex).map_err(|_| {
                    Error::owned(format!("input #{idx}: invalid prevScriptPubKey hex"))
                })?;
                h.update([1u8]);
                h.update((bytes.len() as u32).to_le_bytes());
                h.update(&bytes);
            }
            None => h.update([0u8]),
        }
    }
    h.update((tx_json.out.len() as u32).to_le_bytes());
    for (idx, out) in tx_json.out.iter().enumerate() {
        h.update(out.amount.to_le_bytes());
        let spk = parse_hex(&out.script_pub_key)
            .map_err(|_| Error::owned(format!("output #{idx}: invalid scriptPubKey hex")))?;
        h.update((spk.len() as u32).to_le_bytes());
        h.update(&spk);
    }
    let digest = h.finalize();
    let mut fp = [0u8; 8];
    fp.copy_from_slice(&digest.as_slice()[..8]);
    Ok(fp)
}

impl SigPatch {
    /// Encode this signature patch into compact binary bytes.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.entries.is_empty() {
            return Err(Error::msg("signature patch contains no entries"));
        }
        if self.entries.len() > 255 {
            return Err(Error::msg("signature patch exceeds 255 entries"));
        }
        let mut out = Vec::with_capacity(10 + self.entries.len() * 80);
        out.push(self.version);
        out.extend_from_slice(&self.tx_fp8);
        out.push(self.entries.len() as u8);

        for entry in &self.entries {
            match entry {
                PatchEntry::WitnessSlot {
                    input_index,
                    slot_index,
                    sig,
                } => {
                    if sig.len() > 255 {
                        return Err(Error::msg("witness slot signature exceeds 255 bytes"));
                    }
                    out.push(KIND_WITNESS_SLOT);
                    out.extend_from_slice(&input_index.to_le_bytes());
                    out.extend_from_slice(&slot_index.to_le_bytes());
                    out.push(sig.len() as u8);
                    out.extend_from_slice(sig);
                }
                PatchEntry::ScriptSigSlot {
                    input_index,
                    slot_index,
                    sig,
                } => {
                    if sig.len() > 255 {
                        return Err(Error::msg("scriptSig slot signature exceeds 255 bytes"));
                    }
                    out.push(KIND_SCRIPT_SIG_SLOT);
                    out.extend_from_slice(&input_index.to_le_bytes());
                    out.extend_from_slice(&slot_index.to_le_bytes());
                    out.push(sig.len() as u8);
                    out.extend_from_slice(sig);
                }
                PatchEntry::FullInput {
                    input_index,
                    script_sig,
                    witness,
                } => {
                    if script_sig.len() > u16::MAX as usize {
                        return Err(Error::msg("scriptSig too large for patch"));
                    }
                    if witness.len() > 255 {
                        return Err(Error::msg("witness item count exceeds 255"));
                    }
                    out.push(KIND_FULL_INPUT);
                    out.extend_from_slice(&input_index.to_le_bytes());
                    out.extend_from_slice(&(script_sig.len() as u16).to_le_bytes());
                    out.extend_from_slice(script_sig);
                    out.push(witness.len() as u8);
                    for item in witness {
                        if item.len() > u16::MAX as usize {
                            return Err(Error::msg("witness item too large for patch"));
                        }
                        out.extend_from_slice(&(item.len() as u16).to_le_bytes());
                        out.extend_from_slice(item);
                    }
                }
            }
        }
        Ok(out)
    }

    /// Decode a compact binary signature patch.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut cur = 0usize;
        let read_u8 = |cur: &mut usize| -> Result<u8> {
            let b = *bytes.get(*cur).ok_or_else(|| Error::msg("truncated patch"))?;
            *cur += 1;
            Ok(b)
        };
        let read_u16 = |cur: &mut usize| -> Result<u16> {
            if *cur + 2 > bytes.len() {
                return Err(Error::msg("truncated patch"));
            }
            let v = u16::from_le_bytes([bytes[*cur], bytes[*cur + 1]]);
            *cur += 2;
            Ok(v)
        };
        let read_slice = |cur: &mut usize, len: usize| -> Result<Vec<u8>> {
            if *cur + len > bytes.len() {
                return Err(Error::msg("truncated patch"));
            }
            let s = bytes[*cur..*cur + len].to_vec();
            *cur += len;
            Ok(s)
        };

        let version = read_u8(&mut cur)?;
        if version != PATCH_VERSION {
            return Err(Error::owned(format!(
                "unsupported signature patch version {version} (expected {PATCH_VERSION})"
            )));
        }
        let fp_slice = read_slice(&mut cur, 8)?;
        let mut tx_fp8 = [0u8; 8];
        tx_fp8.copy_from_slice(&fp_slice);

        let count = read_u8(&mut cur)? as usize;
        if count == 0 {
            return Err(Error::msg("empty signature patch"));
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let kind = read_u8(&mut cur)?;
            match kind {
                KIND_WITNESS_SLOT => {
                    let input_index = read_u16(&mut cur)?;
                    let slot_index = read_u16(&mut cur)?;
                    let len = read_u8(&mut cur)? as usize;
                    let sig = read_slice(&mut cur, len)?;
                    entries.push(PatchEntry::WitnessSlot {
                        input_index,
                        slot_index,
                        sig,
                    });
                }
                KIND_SCRIPT_SIG_SLOT => {
                    let input_index = read_u16(&mut cur)?;
                    let slot_index = read_u16(&mut cur)?;
                    let len = read_u8(&mut cur)? as usize;
                    let sig = read_slice(&mut cur, len)?;
                    entries.push(PatchEntry::ScriptSigSlot {
                        input_index,
                        slot_index,
                        sig,
                    });
                }
                KIND_FULL_INPUT => {
                    let input_index = read_u16(&mut cur)?;
                    let ss_len = read_u16(&mut cur)? as usize;
                    let script_sig = read_slice(&mut cur, ss_len)?;
                    let wit_cnt = read_u8(&mut cur)? as usize;
                    let mut witness = Vec::with_capacity(wit_cnt);
                    for _ in 0..wit_cnt {
                        let item_len = read_u16(&mut cur)? as usize;
                        witness.push(read_slice(&mut cur, item_len)?);
                    }
                    entries.push(PatchEntry::FullInput {
                        input_index,
                        script_sig,
                        witness,
                    });
                }
                _ => {
                    return Err(Error::owned(format!(
                        "unknown signature patch entry kind 0x{kind:02x}"
                    )));
                }
            }
        }
        if cur != bytes.len() {
            return Err(Error::msg("trailing bytes in signature patch"));
        }
        Ok(Self {
            version,
            tx_fp8,
            entries,
        })
    }

    /// Encode as `BTCP1:<UPPER_HEX>` for clipboard / Web / CLI interchange.
    pub fn encode_text(&self) -> Result<String> {
        let raw = self.encode()?;
        Ok(format!("{}{}", PATCH_TEXT_PREFIX, encode_hex(&raw).to_ascii_uppercase()))
    }

    /// Decode a `BTCP1:<HEX>` string (case-insensitive prefix, ignores whitespace).
    pub fn decode_text(text: &str) -> Result<Self> {
        let trimmed = text.trim();
        let rest = if trimmed.get(..PATCH_TEXT_PREFIX.len())
            .is_some_and(|s| s.eq_ignore_ascii_case(PATCH_TEXT_PREFIX))
        {
            &trimmed[PATCH_TEXT_PREFIX.len()..]
        } else {
            return Err(Error::msg("signature patch must start with \"BTCP1:\""));
        };
        let bytes = parse_hex(rest).map_err(|_| Error::msg("invalid hex in BTCP1 patch"))?;
        Self::decode(&bytes)
    }
}

/// Sign every matched `@sig:` slot and standard input in `tx_json` with `keys`,
/// producing a compact [`SigPatch`] containing ONLY the newly created signatures.
pub fn sign_to_patch(
    tx_json: &TxJson,
    keys: &[LoadedKey],
    sighash_codes: &[u32],
) -> Result<SignPatchOutcome> {
    let tx_fp8 = compute_tx_fp8(tx_json)?;
    let partial = sign_partial_json(tx_json, keys, sighash_codes)?;
    if partial.signed_slots == 0 && partial.signed_inputs == 0 {
        return Err(Error::msg("no matching key for any input or @sig slot"));
    }

    let entries = signature_entries(tx_json, &partial.tx_json)?;
    Ok(SignPatchOutcome {
        patch: SigPatch {
            version: PATCH_VERSION,
            tx_fp8,
            entries,
        },
        updated_tx_json: partial.tx_json,
        signed_slots: partial.signed_slots,
        remaining_slots: partial.remaining_slots,
        signed_inputs: partial.signed_inputs,
        remaining_inputs: partial.remaining_inputs,
        complete: partial.complete,
    })
}

fn signature_entries(tx_json: &TxJson, updated: &TxJson) -> Result<Vec<PatchEntry>> {
    let mut entries = Vec::new();
    for (idx, (orig, upd)) in tx_json
        .input
        .iter()
        .zip(updated.input.iter())
        .enumerate()
    {
        if idx > u16::MAX as usize {
            return Err(Error::msg("too many inputs for patch"));
        }
        if orig.has_placeholders() {
            for (wi, (o_item, u_item)) in orig.witness.iter().zip(upd.witness.iter()).enumerate() {
                if o_item != u_item && is_sig_placeholder(o_item) {
                    entries.push(PatchEntry::WitnessSlot {
                        input_index: idx as u16,
                        slot_index: wi as u16,
                        sig: parse_hex(u_item)?,
                    });
                }
            }
            for (si, (o_item, u_item)) in orig
                .script_sig_items
                .iter()
                .zip(upd.script_sig_items.iter())
                .enumerate()
            {
                if o_item != u_item && is_sig_placeholder(o_item) {
                    entries.push(PatchEntry::ScriptSigSlot {
                        input_index: idx as u16,
                        slot_index: si as u16,
                        sig: parse_hex(u_item)?,
                    });
                }
            }
        } else if !orig.has_explicit_unlock() && upd.has_explicit_unlock() {
            let script_sig = parse_hex(&upd.script_sig)?;
            let mut witness = Vec::with_capacity(upd.witness.len());
            for w in &upd.witness {
                witness.push(parse_hex(w)?);
            }
            entries.push(PatchEntry::FullInput {
                input_index: idx as u16,
                script_sig,
                witness,
            });
        }
    }

    if entries.is_empty() {
        return Err(Error::msg("no signatures produced for patch"));
    }

    Ok(entries)
}

/// Replay only the signatures from a stored editor snapshot against the original
/// policy. Reject any other edits, including changes to literal stack items.
pub fn verify_saved_partial(draft: &TxJson, saved: &TxJson) -> Result<()> {
    let patch = SigPatch {
        version: PATCH_VERSION,
        tx_fp8: compute_tx_fp8(draft)?,
        entries: signature_entries(draft, saved)?,
    };
    let mut replay = apply_sig_patch(draft, &patch)?.tx_json;
    // The editor omits sighash once an input has no remaining signing slots.
    for (input, stored) in replay.input.iter_mut().zip(&saved.input) {
        if input.has_explicit_unlock() && !input.has_placeholders() && stored.sighash.is_none() {
            input.sighash = None;
        }
    }
    if &replay != saved {
        return Err(Error::msg("stored partial differs from verified signatures"));
    }
    Ok(())
}

/// Apply a [`SigPatch`] onto a draft `TxJson`.
///
/// Checks the skeleton fingerprint and verifies each new signature against the draft.
/// Supports both parallel and sequential multisig merging (and is idempotent if the same
/// patch is applied twice). When all slots and inputs are satisfied after merging, also
/// serializes the transaction hex and TXID. This does not execute custom scripts.
pub fn apply_sig_patch(tx_json: &TxJson, patch: &SigPatch) -> Result<ApplyPatchOutcome> {
    if patch.version != PATCH_VERSION || patch.entries.is_empty() || patch.entries.len() > 255 {
        return Err(Error::msg("invalid signature patch header"));
    }
    let expected_fp = compute_tx_fp8(tx_json)?;
    if patch.tx_fp8 != expected_fp {
        return Err(Error::owned(format!(
            "patch fingerprint mismatch (patch {}, draft {}): patch belongs to a different transaction",
            encode_hex(&patch.tx_fp8),
            encode_hex(&expected_fp),
        )));
    }

    let base = tx_json.to_transaction()?;
    let check_slot = |ii: usize, si: usize, loc: SlotLocation, sig: &[u8]| -> Result<()> {
        let plan = analyze_template_input(&tx_json.input[ii], None)?;
        let slot = plan.slots.iter()
            .find(|slot| slot.location == loc && slot.slot_index == si)
            .ok_or_else(|| Error::msg("unknown signature slot"))?;
        verify_slot(tx_json, &base, ii, &plan, slot, sig)
            .map_err(|e| Error::owned(format!("input #{ii} slot #{si}: {e}")))
    };
    let mut updated = tx_json.clone();
    let mut applied_entries = 0usize;

    for entry in &patch.entries {
        match entry {
            PatchEntry::WitnessSlot {
                input_index,
                slot_index,
                sig,
            } => {
                let ii = *input_index as usize;
                let si = *slot_index as usize;
                let inp = updated
                    .input
                    .get_mut(ii)
                    .ok_or_else(|| Error::owned(format!("patch input #{ii} out of range")))?;
                let slot = inp
                    .witness
                    .get_mut(si)
                    .ok_or_else(|| Error::owned(format!("input #{ii} witness[{si}] out of range")))?;
                let sig_hex = encode_hex(sig);
                if is_sig_placeholder(slot) {
                    check_slot(ii, si, SlotLocation::Witness, sig)?;
                    *slot = sig_hex;
                    applied_entries += 1;
                } else if slot.eq_ignore_ascii_case(&sig_hex) {
                    // Identical data is a no-op. Never derive new data on a replay.
                    continue;
                } else {
                    return Err(Error::owned(format!(
                        "input #{ii} witness[{si}] is not a @sig placeholder (already filled with different data)"
                    )));
                }
                // Auto-fill P2SH-SegWit redeemScript in scriptSigItems if omitted.
                if inp.script_sig.trim().is_empty() && inp.script_sig_items.is_empty() {
                    if let Some(spk_hex) = inp.prev_script_pub_key.as_deref() {
                        if let Ok(spk_bytes) = parse_hex(spk_hex) {
                            let spk = ScriptBuf::from_bytes(spk_bytes);
                            if spk.is_p2sh() {
                                if let Ok(redeem) =
                                    derive_p2sh_segwit_redeem(spk.as_script(), &inp.witness)
                                {
                                    inp.script_sig_items =
                                        vec![encode_hex(redeem.as_bytes())];
                                }
                            }
                        }
                    }
                }
            }
            PatchEntry::ScriptSigSlot {
                input_index,
                slot_index,
                sig,
            } => {
                let ii = *input_index as usize;
                let si = *slot_index as usize;
                let inp = updated
                    .input
                    .get_mut(ii)
                    .ok_or_else(|| Error::owned(format!("patch input #{ii} out of range")))?;
                let slot = inp.script_sig_items.get_mut(si).ok_or_else(|| {
                    Error::owned(format!("input #{ii} scriptSigItems[{si}] out of range"))
                })?;
                let sig_hex = encode_hex(sig);
                if is_sig_placeholder(slot) {
                    check_slot(ii, si, SlotLocation::ScriptSig, sig)?;
                    *slot = sig_hex;
                    applied_entries += 1;
                } else if slot.eq_ignore_ascii_case(&sig_hex) {
                    continue;
                } else {
                    return Err(Error::owned(format!(
                        "input #{ii} scriptSigItems[{si}] is not a @sig placeholder (already filled with different data)"
                    )));
                }
            }
            PatchEntry::FullInput {
                input_index,
                script_sig,
                witness,
            } => {
                let ii = *input_index as usize;
                let inp = updated
                    .input
                    .get_mut(ii)
                    .ok_or_else(|| Error::owned(format!("patch input #{ii} out of range")))?;
                let ss_hex = encode_hex(script_sig);
                let wit_hex: Vec<String> = witness.iter().map(|w| encode_hex(w)).collect();
                if inp.script_sig_items.is_empty() && inp.has_explicit_unlock()
                    && inp.script_sig.eq_ignore_ascii_case(&ss_hex) && inp.witness == wit_hex
                {
                    continue;
                }
                if !inp.has_explicit_unlock() {
                    verify_standard(tx_json, &base, ii, script_sig, witness)
                        .map_err(|e| Error::owned(format!("input #{ii}: {e}")))?;
                    inp.script_sig = ss_hex;
                    inp.script_sig_items.clear();
                    inp.witness = wit_hex;
                    applied_entries += 1;
                } else {
                    return Err(Error::owned(format!(
                        "input #{ii} already has different unlocking data"
                    )));
                }
            }
        }
    }

    // Count remaining unsigned placeholders / standard inputs.
    let mut remaining_slots = 0usize;
    let mut remaining_inputs = 0usize;
    for inp in &updated.input {
        if inp.has_placeholders() {
            let rem = inp.witness.iter().filter(|w| is_sig_placeholder(w)).count()
                + inp
                    .script_sig_items
                    .iter()
                    .filter(|s| is_sig_placeholder(s))
                    .count();
            remaining_slots += rem;
            remaining_inputs += 1;
        } else if !inp.has_explicit_unlock() && inp.prev_script_pub_key.is_some() {
            remaining_inputs += 1;
        }
    }

    let complete = remaining_slots == 0 && remaining_inputs == 0;
    let (signed_hex, txid) = if complete {
        let tx = updated.to_transaction()?;
        let hex = encode_hex(&serialize(&tx));
        let id = tx.compute_txid().to_string();
        (Some(hex), Some(id))
    } else {
        (None, None)
    };

    Ok(ApplyPatchOutcome {
        tx_json: updated,
        applied_entries,
        remaining_slots,
        remaining_inputs,
        complete,
        signed_hex,
        txid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{TxInJson, TxOutJson};
    use crate::script::op_push_bytes;
    use bitcoin::Network;

    #[test]
    fn parallel_out_of_order_multisig_and_standard_patch_roundtrip() {
        let key_a = LoadedKey::from_secret([0x11; 32], Network::Bitcoin).unwrap();
        let key_b = LoadedKey::from_secret([0x22; 32], Network::Bitcoin).unwrap();
        let key_c = LoadedKey::from_secret([0x33; 32], Network::Bitcoin).unwrap();

        // 2-of-3 P2WSH witnessScript: OP_2 <pubA> <pubB> <pubC> OP_3 OP_CHECKMULTISIG
        let mut ws_bytes = vec![0x52];
        ws_bytes.extend(op_push_bytes(&key_a.compressed_pubkey_bytes()));
        ws_bytes.extend(op_push_bytes(&key_b.compressed_pubkey_bytes()));
        ws_bytes.extend(op_push_bytes(&key_c.compressed_pubkey_bytes()));
        ws_bytes.push(0x53);
        ws_bytes.push(0xae);
        let ws = ScriptBuf::from_bytes(ws_bytes.clone());
        let p2wsh_spk = ScriptBuf::new_p2wsh(&ws.wscript_hash());

        let draft = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![
                // Input #0: 2-of-3 P2WSH with @sig:pubA (slot 1) and @sig:pubB (slot 2)
                TxInJson {
                    outpoint_tx_id:
                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec![
                        String::new(),
                        format!("@sig:{}", key_a.compressed_pubkey_hex()),
                        format!("@sig:{}", key_b.compressed_pubkey_hex()),
                        encode_hex(&ws_bytes),
                    ],
                    prev_script_pub_key: Some(encode_hex(p2wsh_spk.as_bytes())),
                    prev_amount: Some(50_000),
                    sighash: None,
                },
                // Input #1: standard P2TR controlled by key_b (no @sig placeholder!)
                TxInJson {
                    outpoint_tx_id:
                        "0000000000000000000000000000000000000000000000000000000000000002".into(),
                    outpoint_index: 1,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(key_b.p2tr_script().as_bytes())),
                    prev_amount: Some(30_000),
                    sighash: None,
                },
            ],
            out: vec![TxOutJson {
                amount: 79_000,
                script_pub_key: encode_hex(key_a.p2wpkh_script().as_bytes()),
            }],
        };

        // Bob (key_b, second @sig slot + standard P2TR input #1) signs FIRST in parallel!
        let out_b = sign_to_patch(&draft, &[key_b], &[]).unwrap();
        assert!(!out_b.complete);
        assert_eq!(out_b.patch.entries.len(), 2);
        let text_b = out_b.patch.encode_text().unwrap();
        assert!(text_b.starts_with("BTCP1:"));

        // Alice (key_a, first @sig slot) ALSO signs the original draft in parallel!
        let out_a = sign_to_patch(&draft, &[key_a], &[]).unwrap();
        assert!(!out_a.complete);
        assert_eq!(out_a.patch.entries.len(), 1);
        let text_a = out_a.patch.encode_text().unwrap();

        // Merge Bob's patch first -> still incomplete (1 slot remaining)
        let merged_1 = apply_sig_patch(&draft, &SigPatch::decode_text(&text_b).unwrap()).unwrap();
        assert!(!merged_1.complete);
        assert_eq!(merged_1.applied_entries, 2);
        assert_eq!(merged_1.remaining_slots, 1);
        assert_eq!(merged_1.remaining_inputs, 1);
        assert!(merged_1.signed_hex.is_none());

        // Idempotent re-apply of Bob's patch succeeds cleanly
        let merged_1_dup =
            apply_sig_patch(&merged_1.tx_json, &SigPatch::decode_text(&text_b).unwrap()).unwrap();
        assert!(!merged_1_dup.complete);

        // Merge Alice's patch onto merged_1 -> COMPLETE & produces broadcastable raw tx hex!
        let merged_2 =
            apply_sig_patch(&merged_1.tx_json, &SigPatch::decode_text(&text_a).unwrap()).unwrap();
        assert!(merged_2.complete);
        assert_eq!(merged_2.remaining_slots, 0);
        assert_eq!(merged_2.remaining_inputs, 0);
        assert!(merged_2.signed_hex.is_some());
        assert!(merged_2.txid.is_some());

        // Mutating output amount rejects the patch via tx_fp8 mismatch
        let mut tampered = draft.clone();
        tampered.out[0].amount -= 1;
        assert!(apply_sig_patch(&tampered, &SigPatch::decode_text(&text_a).unwrap()).is_err());
    }
}
