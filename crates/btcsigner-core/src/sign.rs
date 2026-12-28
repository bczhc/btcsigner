//! Sighash computation, dry-run input inspection, and signing (`no_std + alloc`).
//!
//! Supports:
//! - Automatic signing: P2WPKH, P2PKH, P2TR (key-path)
//! - `@sig:` placeholder template signing: P2WSH, P2SH, P2SH-P2WSH, P2SH-P2WPKH
//! - Passthrough: already-satisfied inputs (with or without `prevScriptPubKey`)

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use bitcoin::{
    ecdsa::Signature as EcdsaSignature,
    hashes::Hash,
    secp256k1::{Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::Signature as TaprootSignature,
    Address, Amount, EcdsaSighashType, Network, Script, ScriptBuf, Transaction, TxOut, WPubkeyHash,
    Witness,
};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::hex_util::{encode_hex, parse_hex};
use crate::key::{p2tr_tweaked_keypair_from_secret, LoadedKey};
use crate::model::{TxInJson, TxJson};
use crate::placeholder::{
    ecdsa_sighash_symbol, is_sig_placeholder, parse_sig_placeholder, SigPlaceholder,
};
use crate::script::{
    classify_script, encode_minimal_script_sig, extract_single_push, op_push_bytes, ScriptKind,
};

/// Validate a consensus sighash code (`0x00` for P2TR default, plus `0x01/0x02/0x03/0x81/0x82/0x83`).
pub fn parse_sighash_code(code: u32) -> Result<u32> {
    match code {
        0x00 | 0x01 | 0x02 | 0x03 | 0x81 | 0x82 | 0x83 => Ok(code),
        _ => Err(Error::owned(format!(
            "unsupported sighash 0x{code:02x} (allowed: 0x00 [P2TR], 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)"
        ))),
    }
}

/// Parse and strictly validate a standard ECDSA sighash type consensus value.
/// Only the 6 standard ECDSA flags are accepted (`0x01`, `0x02`, `0x03`, `0x81`, `0x82`, `0x83`).
pub fn parse_sighash(code: u32) -> Result<EcdsaSighashType> {
    match code {
        0x00 => Err(Error::msg(
            "SIGHASH_DEFAULT (0x00) is only valid for P2TR (Taproot) inputs",
        )),
        0x01 => Ok(EcdsaSighashType::All),
        0x02 => Ok(EcdsaSighashType::None),
        0x03 => Ok(EcdsaSighashType::Single),
        0x81 => Ok(EcdsaSighashType::AllPlusAnyoneCanPay),
        0x82 => Ok(EcdsaSighashType::NonePlusAnyoneCanPay),
        0x83 => Ok(EcdsaSighashType::SinglePlusAnyoneCanPay),
        _ => Err(Error::owned(format!(
            "unsupported sighash 0x{code:02x} (allowed: 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)"
        ))),
    }
}

/// Parse and strictly validate a standard Taproot (BIP341) sighash type consensus value.
pub fn parse_tap_sighash(code: u32) -> Result<TapSighashType> {
    match code {
        0x00 => Ok(TapSighashType::Default),
        0x01 => Ok(TapSighashType::All),
        0x02 => Ok(TapSighashType::None),
        0x03 => Ok(TapSighashType::Single),
        0x81 => Ok(TapSighashType::AllPlusAnyoneCanPay),
        0x82 => Ok(TapSighashType::NonePlusAnyoneCanPay),
        0x83 => Ok(TapSighashType::SinglePlusAnyoneCanPay),
        _ => Err(Error::owned(format!(
            "unsupported Taproot sighash 0x{code:02x} (allowed: 0x00, 0x01, 0x02, 0x03, 0x81, 0x82, 0x83)"
        ))),
    }
}

/// Concise human-readable label for a standard ECDSA sighash type.
pub fn sighash_short_name(sh: EcdsaSighashType) -> &'static str {
    sighash_code_short_name(sh.to_u32())
}

/// Concise human-readable label for any standard ECDSA or Taproot sighash code.
pub fn sighash_code_short_name(code: u32) -> &'static str {
    match code {
        0x00 => "DEFAULT",
        0x01 => "ALL",
        0x02 => "NONE",
        0x03 => "SINGLE",
        0x81 => "ALL|ACP",
        0x82 => "NONE|ACP",
        0x83 => "SINGLE|ACP",
        _ => "?",
    }
}

/// True when `code` does not commit to all inputs & outputs (i.e. anything other than DEFAULT / ALL).
pub fn is_non_all_sighash(code: u32) -> bool {
    !matches!(code, 0x00 | 0x01)
}

/// Default sighash code for a given script kind (`0x00` for P2TR, `0x01` otherwise).
pub fn default_sighash_for_kind(kind: ScriptKind) -> u32 {
    match kind {
        ScriptKind::P2tr => 0x00,
        _ => 0x01,
    }
}

/// Resolve an input's effective sighash code (`0x00` default for P2TR, `0x01` default for ECDSA).
/// Validates that `0x00` is not used on non-P2TR inputs.
pub fn resolve_input_sighash_code(input: &TxInJson, forced_default: Option<u32>) -> Result<u32> {
    let kind = input
        .prev_script_pub_key
        .as_deref()
        .and_then(|h| parse_hex(h).ok())
        .map(|b| classify_script(ScriptBuf::from_bytes(b).as_script()));

    let code = match (input.sighash, forced_default) {
        (Some(c), _) => parse_sighash_code(c)?,
        (None, Some(d)) => parse_sighash_code(d)?,
        (None, None) => default_sighash_for_kind(kind.unwrap_or(ScriptKind::Unknown)),
    };

    if code == 0x00 && matches!(kind, Some(k) if k != ScriptKind::P2tr) {
        return Err(Error::msg(
            "SIGHASH_DEFAULT (0x00) is only valid for P2TR (Taproot) inputs",
        ));
    }
    Ok(code)
}

/// Resolve an input's effective ECDSA sighash type (`input.sighash` if set, otherwise `default`).
pub fn resolve_input_sighash(
    input: &TxInJson,
    default: EcdsaSighashType,
) -> Result<EcdsaSighashType> {
    match input.sighash {
        Some(code) => parse_sighash(code),
        None => Ok(default),
    }
}

/// Validate all optional `sighash` fields and any `@sig:` template inputs in `tx_json`.
pub fn validate_tx_sighashes(tx_json: &TxJson) -> Result<()> {
    for (idx, input) in tx_json.input.iter().enumerate() {
        if !input.script_sig.trim().is_empty() && !input.script_sig_items.is_empty() {
            return Err(Error::owned(format!(
                "input #{idx}: cannot specify both scriptSig and scriptSigItems"
            )));
        }
        if input.sighash.is_some() {
            resolve_input_sighash_code(input, None)
                .map_err(|e| Error::owned(format!("input #{idx}: {e}")))?;
        }
        if input.has_placeholders() {
            analyze_template_input(input, None)
                .map_err(|e| Error::owned(format!("input #{idx}: {e}")))?;
        }
    }
    Ok(())
}

/// Collect all `(input_index, sighash_code)` pairs across `tx_json` where the effective sighash
/// is non-ALL (neither `0x00` DEFAULT nor `0x01` ALL). Covers both standard inputs and `@sig:`
/// placeholder slots inside custom script templates.
pub fn collect_non_all_sighashes(tx_json: &TxJson) -> Result<Vec<(usize, u32)>> {
    let mut out = Vec::new();
    for (idx, input) in tx_json.input.iter().enumerate() {
        if input.has_placeholders() {
            let plan = analyze_template_input(input, None)
                .map_err(|e| Error::owned(format!("input #{idx}: {e}")))?;
            for slot in &plan.slots {
                let code = slot.sighash.to_u32();
                if is_non_all_sighash(code) && !out.contains(&(idx, code)) {
                    out.push((idx, code));
                }
            }
        } else if !input.has_explicit_unlock() && input.prev_script_pub_key.is_some() {
            let code = resolve_input_sighash_code(input, None)
                .map_err(|e| Error::owned(format!("input #{idx}: {e}")))?;
            if is_non_all_sighash(code) {
                out.push((idx, code));
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum InputType {
    P2wpkh,
    P2pkh,
    P2tr,
    P2wsh,
    P2sh,
    #[serde(rename = "P2SH-P2WSH")]
    P2shP2wsh,
    #[serde(rename = "P2SH-P2WPKH")]
    P2shP2wpkh,
}

impl InputType {
    pub fn name(self) -> &'static str {
        match self {
            InputType::P2wpkh => "P2WPKH",
            InputType::P2pkh => "P2PKH",
            InputType::P2tr => "P2TR",
            InputType::P2wsh => "P2WSH",
            InputType::P2sh => "P2SH",
            InputType::P2shP2wsh => "P2SH-P2WSH",
            InputType::P2shP2wpkh => "P2SH-P2WPKH",
        }
    }

    pub fn is_template(self) -> bool {
        matches!(
            self,
            InputType::P2wsh | InputType::P2sh | InputType::P2shP2wsh | InputType::P2shP2wpkh
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SlotLocation {
    Witness,
    ScriptSig,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct SigSlotInspection {
    pub slot_index: usize,
    pub location: SlotLocation,
    pub pubkey: String,
    pub sighash: u32,
    pub sighash_symbol: String,
    pub key_index: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignResult {
    pub index: usize,
    pub key_index: usize,
    pub input_type: InputType,
    pub address: String,
    pub amount: Option<u64>,
    pub sighash_type: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots_signed: Vec<SigSlotInspection>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignOutcome {
    pub signed: Vec<SignResult>,
    /// Inputs left untouched (already satisfied / passthrough).
    pub kept: Vec<usize>,
    /// Inputs requiring signing that are missing one or more keys (or unsupported).
    pub unrecognized: Vec<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartialSignOutcome {
    pub tx_json: TxJson,
    pub signed_slots: usize,
    pub remaining_slots: usize,
    pub signed_inputs: usize,
    pub remaining_inputs: usize,
    pub complete: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum InputMatchStatus {
    Signable {
        #[serde(rename = "inputType")]
        input_type: InputType,
        #[serde(rename = "keyIndex")]
        key_index: usize,
        address: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        slots: Vec<SigSlotInspection>,
    },
    PartialKey {
        #[serde(rename = "inputType")]
        input_type: InputType,
        address: Option<String>,
        slots: Vec<SigSlotInspection>,
    },
    MissingKey {
        #[serde(rename = "inputType")]
        input_type: InputType,
        address: Option<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        slots: Vec<SigSlotInspection>,
    },
    Satisfied,
    Unsupported {
        #[serde(rename = "scriptKind")]
        script_kind: ScriptKind,
        address: Option<String>,
    },
    InvalidScript {
        error: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InputInspection {
    pub index: usize,
    pub prevout: String,
    pub amount: Option<u64>,
    pub sighash: u32,
    pub status: InputMatchStatus,
}

/// Internal validated plan for a `@sig:` template input.
pub(crate) struct TemplatePlan {
    pub input_type: InputType,
    pub prev_script: ScriptBuf,
    pub kind: TemplateKind,
    pub slots: Vec<TemplateSlot>,
}

pub(crate) enum TemplateKind {
    P2wsh {
        witness_script: ScriptBuf,
    },
    P2sh {
        redeem_script: ScriptBuf,
    },
    P2shP2wsh {
        redeem_script: ScriptBuf,
        witness_script: ScriptBuf,
    },
    P2shP2wpkh {
        redeem_script: ScriptBuf,
    },
}

pub(crate) struct TemplateSlot {
    pub slot_index: usize,
    pub location: SlotLocation,
    pub placeholder: SigPlaceholder,
    pub sighash: EcdsaSighashType,
}

/// Validate and resolve a template input containing one or more `@sig:` placeholders.
///
/// Supported containers: P2WSH, P2SH, P2SH-P2WSH, P2SH-P2WPKH.
/// Bare scripts and P2TR script-path are explicitly rejected.
pub(crate) fn analyze_template_input(
    input: &TxInJson,
    forced_sighash_override: Option<u32>,
) -> Result<TemplatePlan> {
    if !input.script_sig.trim().is_empty() && !input.script_sig_items.is_empty() {
        return Err(Error::msg(
            "cannot specify both scriptSig and scriptSigItems",
        ));
    }

    let hex_spk = input.prev_script_pub_key.as_deref().ok_or_else(|| {
        Error::msg("@sig placeholders require prevScriptPubKey to identify and verify the script")
    })?;
    let prev_script = ScriptBuf::from_bytes(parse_hex(hex_spk)?);
    let spk_kind = classify_script(prev_script.as_script());

    let input_ecdsa_sh = match input.sighash {
        Some(c) => parse_sighash(c)?,
        None => EcdsaSighashType::All,
    };
    let forced_ecdsa = match forced_sighash_override {
        Some(c) => Some(parse_sighash(c)?),
        None => None,
    };

    let resolve_slot_sh = |ph: &SigPlaceholder| -> EcdsaSighashType {
        forced_ecdsa.unwrap_or_else(|| ph.sighash.unwrap_or(input_ecdsa_sh))
    };

    match spk_kind {
        ScriptKind::P2wsh => {
            if !input.script_sig.trim().is_empty() || !input.script_sig_items.is_empty() {
                return Err(Error::msg(
                    "P2WSH input must have empty scriptSig and scriptSigItems",
                ));
            }
            if input.witness.len() < 2 {
                return Err(Error::msg(
                    "P2WSH template requires at least 2 witness items ([..., witnessScript])",
                ));
            }
            let last = input.witness.last().unwrap();
            if is_sig_placeholder(last) {
                return Err(Error::msg(
                    "P2WSH last witness item must be the witnessScript hex, not @sig",
                ));
            }
            let ws_bytes = parse_hex(last)
                .map_err(|_| Error::msg("P2WSH witnessScript (last witness item) has invalid hex"))?;
            let witness_script = ScriptBuf::from_bytes(ws_bytes);
            if ScriptBuf::new_p2wsh(&witness_script.wscript_hash()) != prev_script {
                return Err(Error::msg(
                    "P2WSH witnessScript SHA256 does not match prevScriptPubKey",
                ));
            }
            if input.prev_amount.is_none() {
                return Err(Error::msg("P2WSH signing requires prevAmount"));
            }

            let mut slots = Vec::new();
            for (wi, item) in input.witness[..input.witness.len() - 1].iter().enumerate() {
                if is_sig_placeholder(item) {
                    let ph = parse_sig_placeholder(item)
                        .map_err(|e| Error::owned(format!("witness[{wi}]: {e}")))?;
                    if ph.pubkey_bytes.len() != 33 {
                        return Err(Error::owned(format!(
                            "witness[{wi}]: P2WSH requires 33-byte compressed pubkey (BIP143 standardness)"
                        )));
                    }
                    if let Some(cs) = ph.codesep {
                        if cs >= witness_script.len() {
                            return Err(Error::owned(format!(
                                "witness[{wi}]: cs={cs} out of range for witnessScript ({} bytes)",
                                witness_script.len()
                            )));
                        }
                    }
                    let sighash = resolve_slot_sh(&ph);
                    slots.push(TemplateSlot {
                        slot_index: wi,
                        location: SlotLocation::Witness,
                        placeholder: ph,
                        sighash,
                    });
                } else {
                    parse_hex(item)
                        .map_err(|_| Error::owned(format!("witness[{wi}]: invalid hex")))?;
                }
            }
            if slots.is_empty() {
                return Err(Error::msg("P2WSH template contains no @sig placeholders"));
            }
            Ok(TemplatePlan {
                input_type: InputType::P2wsh,
                prev_script,
                kind: TemplateKind::P2wsh { witness_script },
                slots,
            })
        }

        ScriptKind::P2sh => {
            if !input.witness.is_empty() {
                // Nested SegWit inside P2SH: P2SH-P2WSH or P2SH-P2WPKH.
                if input.script_sig_items.iter().any(|s| is_sig_placeholder(s)) {
                    return Err(Error::msg(
                        "P2SH-SegWit cannot place @sig in scriptSigItems; put @sig placeholders in witness",
                    ));
                }
                let redeem_script = if !input.script_sig_items.is_empty() {
                    if input.script_sig_items.len() != 1 {
                        return Err(Error::msg(
                            "P2SH-SegWit scriptSigItems must contain exactly 1 item (the 0020... or 0014... redeemScript)",
                        ));
                    }
                    ScriptBuf::from_bytes(
                        parse_hex(&input.script_sig_items[0])
                            .map_err(|_| Error::msg("P2SH-SegWit redeemScript has invalid hex"))?,
                    )
                } else if !input.script_sig.trim().is_empty() {
                    let ss = ScriptBuf::from_bytes(
                        parse_hex(&input.script_sig)
                            .map_err(|_| Error::msg("P2SH-SegWit scriptSig has invalid hex"))?,
                    );
                    let pushed = extract_single_push(ss.as_script()).ok_or_else(|| {
                        Error::msg(
                            "P2SH-SegWit scriptSig must be a single push of the witness program",
                        )
                    })?;
                    ScriptBuf::from_bytes(pushed)
                } else {
                    // Auto-derive nested SegWit redeemScript from witness!
                    derive_p2sh_segwit_redeem(&prev_script, &input.witness)?
                };

                if ScriptBuf::new_p2sh(&redeem_script.script_hash()) != prev_script {
                    return Err(Error::msg(
                        "P2SH redeemScript HASH160 does not match prevScriptPubKey",
                    ));
                }
                if input.prev_amount.is_none() {
                    return Err(Error::msg("P2SH-SegWit signing requires prevAmount"));
                }

                if redeem_script.is_p2wsh() {
                    if input.witness.len() < 2 {
                        return Err(Error::msg(
                            "P2SH-P2WSH requires at least 2 witness items ([..., witnessScript])",
                        ));
                    }
                    let last = input.witness.last().unwrap();
                    if is_sig_placeholder(last) {
                        return Err(Error::msg(
                            "P2SH-P2WSH last witness item must be witnessScript hex, not @sig",
                        ));
                    }
                    let ws_bytes = parse_hex(last)
                        .map_err(|_| Error::msg("P2SH-P2WSH witnessScript has invalid hex"))?;
                    let witness_script = ScriptBuf::from_bytes(ws_bytes);
                    if ScriptBuf::new_p2wsh(&witness_script.wscript_hash()) != redeem_script {
                        return Err(Error::msg(
                            "P2SH-P2WSH witnessScript SHA256 does not match redeemScript",
                        ));
                    }
                    let mut slots = Vec::new();
                    for (wi, item) in input.witness[..input.witness.len() - 1].iter().enumerate() {
                        if is_sig_placeholder(item) {
                            let ph = parse_sig_placeholder(item)
                                .map_err(|e| Error::owned(format!("witness[{wi}]: {e}")))?;
                            if ph.pubkey_bytes.len() != 33 {
                                return Err(Error::owned(format!(
                                    "witness[{wi}]: P2SH-P2WSH requires 33-byte compressed pubkey"
                                )));
                            }
                            if let Some(cs) = ph.codesep {
                                if cs >= witness_script.len() {
                                    return Err(Error::owned(format!(
                                        "witness[{wi}]: cs={cs} out of range for witnessScript ({} bytes)",
                                        witness_script.len()
                                    )));
                                }
                            }
                            let sighash = resolve_slot_sh(&ph);
                            slots.push(TemplateSlot {
                                slot_index: wi,
                                location: SlotLocation::Witness,
                                placeholder: ph,
                                sighash,
                            });
                        } else {
                            parse_hex(item)
                                .map_err(|_| Error::owned(format!("witness[{wi}]: invalid hex")))?;
                        }
                    }
                    if slots.is_empty() {
                        return Err(Error::msg("P2SH-P2WSH template contains no @sig placeholders"));
                    }
                    Ok(TemplatePlan {
                        input_type: InputType::P2shP2wsh,
                        prev_script,
                        kind: TemplateKind::P2shP2wsh {
                            redeem_script,
                            witness_script,
                        },
                        slots,
                    })
                } else if redeem_script.is_p2wpkh() {
                    if input.witness.len() != 2 {
                        return Err(Error::msg(
                            "P2SH-P2WPKH requires exactly 2 witness items ([@sig:<pubkey>, <pubkey>])",
                        ));
                    }
                    if !is_sig_placeholder(&input.witness[0]) {
                        return Err(Error::msg(
                            "P2SH-P2WPKH witness[0] must be a @sig:<pubkey> placeholder",
                        ));
                    }
                    if is_sig_placeholder(&input.witness[1]) {
                        return Err(Error::msg(
                            "P2SH-P2WPKH witness[1] must be the compressed pubkey hex, not @sig",
                        ));
                    }
                    let ph = parse_sig_placeholder(&input.witness[0])
                        .map_err(|e| Error::owned(format!("witness[0]: {e}")))?;
                    let pk_item = parse_hex(&input.witness[1])
                        .map_err(|_| Error::msg("P2SH-P2WPKH witness[1] has invalid hex"))?;
                    if ph.pubkey_bytes.len() != 33 || ph.pubkey_bytes != pk_item {
                        return Err(Error::msg(
                            "P2SH-P2WPKH witness[1] must equal the 33-byte compressed pubkey in @sig",
                        ));
                    }
                    if ph.codesep.is_some() {
                        return Err(Error::msg("cs= is not valid for P2SH-P2WPKH"));
                    }
                    if ScriptBuf::new_p2wpkh(&WPubkeyHash::hash(&pk_item)) != redeem_script {
                        return Err(Error::msg(
                            "P2SH-P2WPKH pubkey HASH160 does not match redeemScript",
                        ));
                    }
                    let sighash = resolve_slot_sh(&ph);
                    Ok(TemplatePlan {
                        input_type: InputType::P2shP2wpkh,
                        prev_script,
                        kind: TemplateKind::P2shP2wpkh { redeem_script },
                        slots: vec![TemplateSlot {
                            slot_index: 0,
                            location: SlotLocation::Witness,
                            placeholder: ph,
                            sighash,
                        }],
                    })
                } else {
                    Err(Error::msg(
                        "P2SH with witness only supports P2SH-P2WSH (0020...) or P2SH-P2WPKH (0014...)",
                    ))
                }
            } else {
                // Legacy P2SH
                if !input.script_sig.trim().is_empty() {
                    return Err(Error::msg(
                        "Legacy P2SH templates must use scriptSigItems, not raw scriptSig",
                    ));
                }
                if input.script_sig_items.len() < 2 {
                    return Err(Error::msg(
                        "P2SH template requires at least 2 scriptSigItems ([..., redeemScript])",
                    ));
                }
                let last = input.script_sig_items.last().unwrap();
                if is_sig_placeholder(last) {
                    return Err(Error::msg(
                        "P2SH last scriptSigItem must be the redeemScript hex, not @sig",
                    ));
                }
                let rs_bytes = parse_hex(last).map_err(|_| {
                    Error::msg("P2SH redeemScript (last scriptSigItem) has invalid hex")
                })?;
                let redeem_script = ScriptBuf::from_bytes(rs_bytes);
                if ScriptBuf::new_p2sh(&redeem_script.script_hash()) != prev_script {
                    return Err(Error::msg(
                        "P2SH redeemScript HASH160 does not match prevScriptPubKey",
                    ));
                }

                let mut slots = Vec::new();
                for (si, item) in input.script_sig_items[..input.script_sig_items.len() - 1]
                    .iter()
                    .enumerate()
                {
                    if is_sig_placeholder(item) {
                        let ph = parse_sig_placeholder(item)
                            .map_err(|e| Error::owned(format!("scriptSigItems[{si}]: {e}")))?;
                        if let Some(cs) = ph.codesep {
                            if cs >= redeem_script.len() {
                                return Err(Error::owned(format!(
                                    "scriptSigItems[{si}]: cs={cs} out of range for redeemScript ({} bytes)",
                                    redeem_script.len()
                                )));
                            }
                        }
                        let sighash = resolve_slot_sh(&ph);
                        slots.push(TemplateSlot {
                            slot_index: si,
                            location: SlotLocation::ScriptSig,
                            placeholder: ph,
                            sighash,
                        });
                    } else {
                        parse_hex(item).map_err(|_| {
                            Error::owned(format!("scriptSigItems[{si}]: invalid hex"))
                        })?;
                    }
                }
                if slots.is_empty() {
                    return Err(Error::msg("P2SH template contains no @sig placeholders"));
                }
                Ok(TemplatePlan {
                    input_type: InputType::P2sh,
                    prev_script,
                    kind: TemplateKind::P2sh { redeem_script },
                    slots,
                })
            }
        }

        _ => Err(Error::owned(format!(
            "@sig placeholders are not supported for {} (supported: P2WSH, P2SH, P2SH-P2WSH, P2SH-P2WPKH; bare scripts and P2TR script-path are not supported)",
            spk_kind.name()
        ))),
    }
}

/// Try to auto-derive the nested SegWit `redeemScript` (`0020<sha256>` or `0014<hash160>`)
/// for a P2SH input whose `scriptSig` & `scriptSigItems` were left empty.
pub(crate) fn derive_p2sh_segwit_redeem(
    prev_script: &Script,
    witness: &[String],
) -> Result<ScriptBuf> {
    if witness.len() >= 2 {
        let last = witness.last().unwrap();
        if !is_sig_placeholder(last) {
            if let Ok(ws_bytes) = parse_hex(last) {
                let ws = ScriptBuf::from_bytes(ws_bytes);
                let cand = ScriptBuf::new_p2wsh(&ws.wscript_hash());
                if ScriptBuf::new_p2sh(&cand.script_hash()).as_script() == prev_script {
                    return Ok(cand);
                }
            }
        }
    }
    if witness.len() == 2 && !is_sig_placeholder(&witness[1]) {
        if let Ok(pk_bytes) = parse_hex(&witness[1]) {
            if pk_bytes.len() == 33 {
                let cand = ScriptBuf::new_p2wpkh(&WPubkeyHash::hash(&pk_bytes));
                if ScriptBuf::new_p2sh(&cand.script_hash()).as_script() == prev_script {
                    return Ok(cand);
                }
            }
        }
    }
    Err(Error::msg(
        "P2SH with witness: redeemScript could not be matched to prevScriptPubKey (neither P2SH-P2WSH nor P2SH-P2WPKH)",
    ))
}

fn find_key_for_pubkey(pubkey_bytes: &[u8], keys: &[LoadedKey]) -> Option<usize> {
    keys.iter()
        .position(|k| k.matches_pubkey_bytes(pubkey_bytes))
}

/// Determine whether `key` controls `prev_script` and how to sign it automatically.
pub fn classify(prev_script: &Script, key: &LoadedKey) -> Option<InputType> {
    if key.compressed {
        let p2wpkh = key.p2wpkh_script();
        if prev_script.as_bytes() == p2wpkh.as_bytes() {
            return Some(InputType::P2wpkh);
        }
        let p2tr = key.p2tr_script();
        if prev_script.as_bytes() == p2tr.as_bytes() {
            return Some(InputType::P2tr);
        }
    }
    let p2pkh = key.p2pkh_script();
    if prev_script.as_bytes() == p2pkh.as_bytes() {
        return Some(InputType::P2pkh);
    }
    None
}

/// Find the first key in `keys` that controls `prev_script`, if any.
pub fn classify_any(prev_script: &Script, keys: &[LoadedKey]) -> Option<(usize, InputType)> {
    for (i, key) in keys.iter().enumerate() {
        if let Some(t) = classify(prev_script, key) {
            return Some((i, t));
        }
    }
    None
}

/// Dry-run inspection of every input in `tx_json` against `keys` on `network`.
pub fn inspect_inputs(
    tx_json: &TxJson,
    keys: &[LoadedKey],
    network: Network,
) -> Vec<InputInspection> {
    tx_json
        .input
        .iter()
        .enumerate()
        .map(|(index, input)| {
            let prevout = format!("{}:{}", input.outpoint_tx_id, input.outpoint_index);
            let sighash = resolve_input_sighash_code(input, None).unwrap_or(0x01);

            if input.has_placeholders() {
                let status = match analyze_template_input(input, None) {
                    Err(e) => InputMatchStatus::InvalidScript {
                        error: e.to_string(),
                    },
                    Ok(plan) => {
                        let addr = Address::from_script(plan.prev_script.as_script(), network)
                            .ok()
                            .map(|a| a.to_string());
                        let slots: Vec<SigSlotInspection> = plan
                            .slots
                            .iter()
                            .map(|s| SigSlotInspection {
                                slot_index: s.slot_index,
                                location: s.location,
                                pubkey: s.placeholder.pubkey_hex.clone(),
                                sighash: s.sighash.to_u32(),
                                sighash_symbol: ecdsa_sighash_symbol(s.sighash).to_string(),
                                key_index: find_key_for_pubkey(&s.placeholder.pubkey_bytes, keys),
                            })
                            .collect();
                        let matched = slots.iter().filter(|s| s.key_index.is_some()).count();
                        if matched == slots.len() {
                            InputMatchStatus::Signable {
                                input_type: plan.input_type,
                                key_index: slots[0].key_index.unwrap_or(0),
                                address: addr.unwrap_or_default(),
                                slots,
                            }
                        } else if matched > 0 {
                            InputMatchStatus::PartialKey {
                                input_type: plan.input_type,
                                address: addr,
                                slots,
                            }
                        } else {
                            InputMatchStatus::MissingKey {
                                input_type: plan.input_type,
                                address: addr,
                                slots,
                            }
                        }
                    }
                };
                return InputInspection {
                    index,
                    prevout,
                    amount: input.prev_amount,
                    sighash,
                    status,
                };
            }

            if input.has_explicit_unlock() {
                return InputInspection {
                    index,
                    prevout,
                    amount: input.prev_amount,
                    sighash,
                    status: InputMatchStatus::Satisfied,
                };
            }

            let status = match &input.prev_script_pub_key {
                None => InputMatchStatus::Satisfied,
                Some(hex_spk) => match parse_hex(hex_spk) {
                    Err(e) => InputMatchStatus::InvalidScript {
                        error: e.to_string(),
                    },
                    Ok(bytes) => {
                        let spk = ScriptBuf::from_bytes(bytes);
                        if let Some((key_index, input_type)) = classify_any(spk.as_script(), keys) {
                            let address = match input_type {
                                InputType::P2wpkh => keys[key_index]
                                    .p2wpkh_address()
                                    .expect("compressed")
                                    .to_string(),
                                InputType::P2tr => keys[key_index]
                                    .p2tr_address()
                                    .expect("compressed")
                                    .to_string(),
                                InputType::P2pkh => keys[key_index].p2pkh_address().to_string(),
                                _ => unreachable!(),
                            };
                            InputMatchStatus::Signable {
                                input_type,
                                key_index,
                                address,
                                slots: Vec::new(),
                            }
                        } else {
                            let addr = Address::from_script(spk.as_script(), network)
                                .ok()
                                .map(|a| a.to_string());
                            match classify_script(spk.as_script()) {
                                ScriptKind::P2wpkh => InputMatchStatus::MissingKey {
                                    input_type: InputType::P2wpkh,
                                    address: addr,
                                    slots: Vec::new(),
                                },
                                ScriptKind::P2pkh => InputMatchStatus::MissingKey {
                                    input_type: InputType::P2pkh,
                                    address: addr,
                                    slots: Vec::new(),
                                },
                                ScriptKind::P2tr => InputMatchStatus::MissingKey {
                                    input_type: InputType::P2tr,
                                    address: addr,
                                    slots: Vec::new(),
                                },
                                other => InputMatchStatus::Unsupported {
                                    script_kind: other,
                                    address: addr,
                                },
                            }
                        }
                    }
                },
            };

            InputInspection {
                index,
                prevout,
                amount: input.prev_amount,
                sighash,
                status,
            }
        })
        .collect()
}

/// Sign every signable input (auto-sign or `@sig:` template) in place.
/// Each input uses its own `input.sighash` (and per-slot `@sig:...:<sym>`) if set;
/// otherwise when `default_sighash` is `EcdsaSighashType::All`, P2TR defaults to `0x00`
/// and ECDSA to `0x01`.
pub fn sign_all(
    tx_json: &TxJson,
    tx: &mut Transaction,
    keys: &[LoadedKey],
    default_sighash: EcdsaSighashType,
) -> Result<SignOutcome> {
    if default_sighash == EcdsaSighashType::All {
        sign_all_with_sighash_codes(tx_json, tx, keys, &[])
    } else {
        let codes = vec![default_sighash.to_u32(); tx_json.input.len()];
        sign_all_with_sighash_codes(tx_json, tx, keys, &codes)
    }
}

/// Sign every signable input in place with an explicit `EcdsaSighashType` override per input.
pub fn sign_all_with_sighashes(
    tx_json: &TxJson,
    tx: &mut Transaction,
    keys: &[LoadedKey],
    sighash_types: &[EcdsaSighashType],
) -> Result<SignOutcome> {
    let codes: Vec<u32> = sighash_types.iter().map(|s| s.to_u32()).collect();
    sign_all_with_sighash_codes(tx_json, tx, keys, &codes)
}

struct PendingInputWrite {
    index: usize,
    script_sig: ScriptBuf,
    witness: Witness,
    result: SignResult,
}

/// Sign every signable input in place, allowing explicit raw consensus sighash code overrides.
///
/// Computes all signatures against the unmodified `tx` first, then applies all writes atomically.
pub fn sign_all_with_sighash_codes(
    tx_json: &TxJson,
    tx: &mut Transaction,
    keys: &[LoadedKey],
    sighash_codes: &[u32],
) -> Result<SignOutcome> {
    let mut outcome = SignOutcome::default();
    let mut pending: Vec<PendingInputWrite> = Vec::new();
    let network = keys.first().map(|k| k.network).unwrap_or(Network::Bitcoin);

    for (index, input) in tx_json.input.iter().enumerate() {
        let forced_code = match sighash_codes.get(index).copied() {
            Some(c) => Some(
                parse_sighash_code(c)
                    .map_err(|e| Error::owned(format!("input #{index}: {e}")))?,
            ),
            None => None,
        };

        if input.has_placeholders() {
            let plan = analyze_template_input(input, forced_code)
                .map_err(|e| Error::owned(format!("input #{index}: {e}")))?;

            // All slots must have a matching key for full transaction signing.
            let mut slot_keys = Vec::with_capacity(plan.slots.len());
            let mut missing_any = false;
            for slot in &plan.slots {
                match find_key_for_pubkey(&slot.placeholder.pubkey_bytes, keys) {
                    Some(ki) => slot_keys.push(ki),
                    None => {
                        missing_any = true;
                        break;
                    }
                }
            }
            if missing_any {
                outcome.unrecognized.push(index);
                continue;
            }

            let (script_sig, witness, signed_slots) = compute_template_unlock(
                tx,
                index,
                input,
                &plan,
                &slot_keys,
                keys,
            )?;

            let address = Address::from_script(plan.prev_script.as_script(), network)
                .ok()
                .map(|a| a.to_string())
                .unwrap_or_default();
            let first_sh = signed_slots
                .first()
                .map(|s| s.sighash)
                .unwrap_or(EcdsaSighashType::All.to_u32());
            let first_ki = slot_keys[0];

            pending.push(PendingInputWrite {
                index,
                script_sig,
                witness,
                result: SignResult {
                    index,
                    key_index: first_ki,
                    input_type: plan.input_type,
                    address,
                    amount: input.prev_amount,
                    sighash_type: first_sh,
                    slots_signed: signed_slots,
                },
            });
            continue;
        }

        if input.has_explicit_unlock() {
            outcome.kept.push(index);
            continue;
        }

        match &input.prev_script_pub_key {
            Some(hex_spk) => {
                let sighash_code = match forced_code {
                    Some(c) => c,
                    None => resolve_input_sighash_code(input, None)
                        .map_err(|e| Error::owned(format!("input #{index}: {e}")))?,
                };
                let prev_script = ScriptBuf::from_bytes(parse_hex(hex_spk)?);
                match classify_any(&prev_script, keys) {
                    Some((key_index, input_type)) => {
                        let pw = compute_standard_unlock(
                            tx_json,
                            tx,
                            index,
                            &prev_script,
                            input.prev_amount,
                            &keys[key_index],
                            input_type,
                            sighash_code,
                            key_index,
                        )?;
                        pending.push(pw);
                    }
                    None => outcome.unrecognized.push(index),
                }
            }
            None => outcome.kept.push(index),
        }
    }

    for pw in pending {
        tx.input[pw.index].script_sig = pw.script_sig;
        tx.input[pw.index].witness = pw.witness;
        outcome.signed.push(pw.result);
    }

    Ok(outcome)
}

/// Perform partial (or complete) signing directly on a `TxJson`, returning an updated `TxJson`
/// where all matched `@sig:` slots (and matched auto-sign inputs) are replaced with concrete
/// signatures while unmatched `@sig:` slots remain intact for subsequent cosigners.
pub fn sign_partial_json(
    tx_json: &TxJson,
    keys: &[LoadedKey],
    sighash_codes: &[u32],
) -> Result<PartialSignOutcome> {
    let base_tx = tx_json.to_transaction()?;
    let mut updated = tx_json.clone();
    let mut signed_slots = 0usize;
    let mut remaining_slots = 0usize;
    let mut signed_inputs = 0usize;
    let mut remaining_inputs = 0usize;

    for (index, input) in tx_json.input.iter().enumerate() {
        let forced_code = match sighash_codes.get(index).copied() {
            Some(c) => Some(
                parse_sighash_code(c)
                    .map_err(|e| Error::owned(format!("input #{index}: {e}")))?,
            ),
            None => None,
        };

        if input.has_placeholders() {
            let plan = analyze_template_input(input, forced_code)
                .map_err(|e| Error::owned(format!("input #{index}: {e}")))?;

            let mut input_signed_any = false;
            let mut input_remaining = 0usize;

            for slot in &plan.slots {
                if let Some(ki) = find_key_for_pubkey(&slot.placeholder.pubkey_bytes, keys) {
                    let sig = compute_template_slot_sig(&base_tx, index, input.prev_amount, &plan, slot, &keys[ki])?;
                    let sig_hex = encode_hex(&sig);
                    match slot.location {
                        SlotLocation::Witness => {
                            updated.input[index].witness[slot.slot_index] = sig_hex;
                        }
                        SlotLocation::ScriptSig => {
                            updated.input[index].script_sig_items[slot.slot_index] = sig_hex;
                        }
                    }
                    signed_slots += 1;
                    input_signed_any = true;
                } else {
                    remaining_slots += 1;
                    input_remaining += 1;
                }
            }

            // Ensure P2SH-SegWit auto-derived redeemScript is persisted into scriptSigItems
            // so downstream cosigners or to_transaction() always have the exact redeemScript.
            match &plan.kind {
                TemplateKind::P2shP2wsh { redeem_script, .. }
                | TemplateKind::P2shP2wpkh { redeem_script } => {
                    if updated.input[index].script_sig.trim().is_empty()
                        && updated.input[index].script_sig_items.is_empty()
                    {
                        updated.input[index].script_sig_items =
                            vec![encode_hex(redeem_script.as_bytes())];
                    }
                }
                _ => {}
            }

            if input_signed_any {
                signed_inputs += 1;
            }
            if input_remaining > 0 {
                remaining_inputs += 1;
            }
            continue;
        }

        if input.has_explicit_unlock() {
            continue;
        }

        if let Some(hex_spk) = &input.prev_script_pub_key {
            let sighash_code = match forced_code {
                Some(c) => c,
                None => resolve_input_sighash_code(input, None)
                    .map_err(|e| Error::owned(format!("input #{index}: {e}")))?,
            };
            let prev_script = ScriptBuf::from_bytes(parse_hex(hex_spk)?);
            match classify_any(&prev_script, keys) {
                Some((key_index, input_type)) => {
                    let pw = compute_standard_unlock(
                        tx_json,
                        &base_tx,
                        index,
                        &prev_script,
                        input.prev_amount,
                        &keys[key_index],
                        input_type,
                        sighash_code,
                        key_index,
                    )?;
                    updated.input[index].script_sig = encode_hex(pw.script_sig.as_bytes());
                    updated.input[index].script_sig_items.clear();
                    updated.input[index].witness = pw.witness.iter().map(encode_hex).collect();
                    signed_slots += 1;
                    signed_inputs += 1;
                }
                None => {
                    remaining_inputs += 1;
                }
            }
        }
    }

    let complete = remaining_slots == 0 && remaining_inputs == 0;
    Ok(PartialSignOutcome {
        tx_json: updated,
        signed_slots,
        remaining_slots,
        signed_inputs,
        remaining_inputs,
        complete,
    })
}

fn compute_template_slot_sig(
    tx: &Transaction,
    index: usize,
    amount: Option<u64>,
    plan: &TemplatePlan,
    slot: &TemplateSlot,
    key: &LoadedKey,
) -> Result<Vec<u8>> {
    let digest = template_digest(tx, index, amount, plan, slot)?;
    Ok(sign_ecdsa_sighash(&digest, &key.secret(), slot.sighash))
}

pub(crate) fn template_digest(
    tx: &Transaction,
    index: usize,
    amount: Option<u64>,
    plan: &TemplatePlan,
    slot: &TemplateSlot,
) -> Result<[u8; 32]> {
    let mut cache = SighashCache::new(tx);
    let sighash_bytes = match &plan.kind {
        TemplateKind::P2wsh { witness_script }
        | TemplateKind::P2shP2wsh { witness_script, .. } => {
            let amt = Amount::from_sat(amount.ok_or_else(|| {
                Error::owned(format!("input #{index}: SegWit script signing requires prevAmount"))
            })?);
            let sc_bytes = match slot.placeholder.codesep {
                Some(cs) => &witness_script.as_bytes()[cs..],
                None => witness_script.as_bytes(),
            };
            let sc = Script::from_bytes(sc_bytes);
            let h = cache
                .p2wsh_signature_hash(index, sc, amt, slot.sighash)
                .map_err(|_| Error::msg("p2wsh sighash failed"))?;
            h.to_byte_array()
        }
        TemplateKind::P2shP2wpkh { redeem_script } => {
            let amt = Amount::from_sat(amount.ok_or_else(|| {
                Error::owned(format!("input #{index}: P2SH-P2WPKH signing requires prevAmount"))
            })?);
            let h = cache
                .p2wpkh_signature_hash(index, redeem_script.as_script(), amt, slot.sighash)
                .map_err(|_| Error::msg("p2sh-p2wpkh sighash failed"))?;
            h.to_byte_array()
        }
        TemplateKind::P2sh { redeem_script } => {
            let sc_bytes = match slot.placeholder.codesep {
                Some(cs) => &redeem_script.as_bytes()[cs..],
                None => redeem_script.as_bytes(),
            };
            let sc = Script::from_bytes(sc_bytes);
            let h = cache
                .legacy_signature_hash(index, sc, slot.sighash.to_u32())
                .map_err(|_| Error::msg("p2sh legacy sighash failed"))?;
            h.to_byte_array()
        }
    };

    Ok(sighash_bytes)
}

fn compute_template_unlock(
    tx: &Transaction,
    index: usize,
    input: &TxInJson,
    plan: &TemplatePlan,
    slot_keys: &[usize],
    keys: &[LoadedKey],
) -> Result<(ScriptBuf, Witness, Vec<SigSlotInspection>)> {
    let mut sigs_by_slot: Vec<Vec<u8>> = Vec::with_capacity(plan.slots.len());
    let mut inspections: Vec<SigSlotInspection> = Vec::with_capacity(plan.slots.len());

    for (slot, &ki) in plan.slots.iter().zip(slot_keys.iter()) {
        let sig = compute_template_slot_sig(tx, index, input.prev_amount, plan, slot, &keys[ki])?;
        sigs_by_slot.push(sig);
        inspections.push(SigSlotInspection {
            slot_index: slot.slot_index,
            location: slot.location,
            pubkey: slot.placeholder.pubkey_hex.clone(),
            sighash: slot.sighash.to_u32(),
            sighash_symbol: ecdsa_sighash_symbol(slot.sighash).to_string(),
            key_index: Some(ki),
        });
    }

    match &plan.kind {
        TemplateKind::P2wsh { .. } => {
            let mut witness = Witness::new();
            for (wi, item) in input.witness.iter().enumerate() {
                if let Some(pos) = plan
                    .slots
                    .iter()
                    .position(|s| s.location == SlotLocation::Witness && s.slot_index == wi)
                {
                    witness.push(&sigs_by_slot[pos]);
                } else {
                    witness.push(parse_hex(item)?);
                }
            }
            Ok((ScriptBuf::new(), witness, inspections))
        }
        TemplateKind::P2shP2wsh { redeem_script, .. }
        | TemplateKind::P2shP2wpkh { redeem_script } => {
            let script_sig = encode_minimal_script_sig(&[redeem_script.as_bytes().to_vec()]);
            let mut witness = Witness::new();
            for (wi, item) in input.witness.iter().enumerate() {
                if let Some(pos) = plan
                    .slots
                    .iter()
                    .position(|s| s.location == SlotLocation::Witness && s.slot_index == wi)
                {
                    witness.push(&sigs_by_slot[pos]);
                } else {
                    witness.push(parse_hex(item)?);
                }
            }
            Ok((script_sig, witness, inspections))
        }
        TemplateKind::P2sh { .. } => {
            let mut items: Vec<Vec<u8>> = Vec::with_capacity(input.script_sig_items.len());
            for (si, item) in input.script_sig_items.iter().enumerate() {
                if let Some(pos) = plan
                    .slots
                    .iter()
                    .position(|s| s.location == SlotLocation::ScriptSig && s.slot_index == si)
                {
                    items.push(sigs_by_slot[pos].clone());
                } else {
                    items.push(parse_hex(item)?);
                }
            }
            let script_sig = encode_minimal_script_sig(&items);
            Ok((script_sig, Witness::new(), inspections))
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn compute_standard_unlock(
    tx_json: &TxJson,
    tx: &Transaction,
    index: usize,
    prev_script: &Script,
    amount: Option<u64>,
    key: &LoadedKey,
    input_type: InputType,
    sighash_code: u32,
    key_index: usize,
) -> Result<PendingInputWrite> {
    let (script_sig, witness) = match input_type {
        InputType::P2wpkh | InputType::P2pkh => {
            let sighash_type = parse_sighash(sighash_code)
                .map_err(|e| Error::owned(format!("input #{index}: {e}")))?;
            let sighash = compute_ecdsa_sighash(
                tx,
                index,
                prev_script,
                amount,
                input_type,
                sighash_type,
            )?;
            let signature = sign_ecdsa_sighash(&sighash, &key.secret(), sighash_type);

            match input_type {
                InputType::P2wpkh => {
                    let mut witness = Witness::new();
                    witness.push(&signature);
                    witness.push(key.compressed_pubkey_bytes());
                    (ScriptBuf::new(), witness)
                }
                InputType::P2pkh => {
                    let mut ss = op_push_bytes(&signature);
                    ss.extend(op_push_bytes(&key.pubkey_bytes()));
                    (ScriptBuf::from_bytes(ss), Witness::new())
                }
                _ => unreachable!(),
            }
        }
        InputType::P2tr => {
            let tap_sh = parse_tap_sighash(sighash_code)
                .map_err(|e| Error::owned(format!("input #{index}: {e}")))?;
            let sighash =
                compute_taproot_key_sighash(tx_json, tx, index, prev_script, amount, tap_sh)?;
            let sig_bytes = sign_taproot_key_sighash(&sighash, &key.secret(), tap_sh);

            let mut witness = Witness::new();
            witness.push(sig_bytes);
            (ScriptBuf::new(), witness)
        }
        _ => unreachable!(),
    };

    let address = match input_type {
        InputType::P2wpkh => key.p2wpkh_address().expect("compressed key").to_string(),
        InputType::P2tr => key.p2tr_address().expect("compressed key").to_string(),
        InputType::P2pkh => key.p2pkh_address().to_string(),
        _ => unreachable!(),
    };

    Ok(PendingInputWrite {
        index,
        script_sig,
        witness,
        result: SignResult {
            index,
            key_index,
            input_type,
            address,
            amount,
            sighash_type: sighash_code,
            slots_signed: Vec::new(),
        },
    })
}

pub(crate) fn compute_ecdsa_sighash(
    tx: &Transaction,
    index: usize,
    prev_script: &Script,
    amount: Option<u64>,
    input_type: InputType,
    sighash_type: EcdsaSighashType,
) -> Result<[u8; 32]> {
    let mut cache = SighashCache::new(tx);
    match input_type {
        InputType::P2wpkh => {
            let amount = Amount::from_sat(amount.ok_or_else(|| {
                Error::owned(format!("input #{index}: P2WPKH signing requires prevAmount"))
            })?);
            let h = cache
                .p2wpkh_signature_hash(index, prev_script, amount, sighash_type)
                .map_err(|_| Error::msg("p2wpkh sighash failed"))?;
            Ok(h.to_byte_array())
        }
        InputType::P2pkh => {
            let h = cache
                .legacy_signature_hash(index, prev_script, sighash_type.to_u32())
                .map_err(|_| Error::msg("legacy sighash failed"))?;
            Ok(h.to_byte_array())
        }
        _ => unreachable!(),
    }
}

pub(crate) fn compute_taproot_key_sighash(
    tx_json: &TxJson,
    tx: &Transaction,
    index: usize,
    prev_script: &Script,
    amount: Option<u64>,
    tap_sh: TapSighashType,
) -> Result<[u8; 32]> {
    let mut cache = SighashCache::new(tx);
    let anyonecanpay = matches!(
        tap_sh,
        TapSighashType::AllPlusAnyoneCanPay
            | TapSighashType::NonePlusAnyoneCanPay
            | TapSighashType::SinglePlusAnyoneCanPay
    );

    if anyonecanpay {
        let amt = Amount::from_sat(amount.ok_or_else(|| {
            Error::owned(format!("input #{index}: P2TR signing requires prevAmount"))
        })?);
        let prevout = TxOut {
            value: amt,
            script_pubkey: ScriptBuf::from(prev_script),
        };
        let prevouts = Prevouts::One(index, prevout);
        let h = cache
            .taproot_key_spend_signature_hash(index, &prevouts, tap_sh)
            .map_err(|_| Error::msg("p2tr sighash failed"))?;
        Ok(h.to_byte_array())
    } else {
        let mut all_prevouts = Vec::with_capacity(tx_json.input.len());
        for (i, inp) in tx_json.input.iter().enumerate() {
            let amt = inp.prev_amount.ok_or_else(|| {
                Error::owned(format!(
                    "input #{index}: P2TR signing requires prevAmount on all inputs (missing on input #{i})"
                ))
            })?;
            let spk_hex = inp.prev_script_pub_key.as_deref().ok_or_else(|| {
                Error::owned(format!(
                    "input #{index}: P2TR signing requires prevScriptPubKey on all inputs (missing on input #{i}; use ANYONECANPAY if mixing passthrough inputs)"
                ))
            })?;
            let spk = ScriptBuf::from_bytes(parse_hex(spk_hex)?);
            all_prevouts.push(TxOut {
                value: Amount::from_sat(amt),
                script_pubkey: spk,
            });
        }
        let prevouts = Prevouts::All(&all_prevouts);
        let h = cache
            .taproot_key_spend_signature_hash(index, &prevouts, tap_sh)
            .map_err(|_| Error::msg("p2tr sighash failed"))?;
        Ok(h.to_byte_array())
    }
}

fn sign_ecdsa_sighash(
    sighash: &[u8; 32],
    secret: &SecretKey,
    sighash_type: EcdsaSighashType,
) -> Vec<u8> {
    let msg = Message::from_digest(*sighash);
    let secp = Secp256k1::signing_only();
    let raw = secp.sign_ecdsa(&msg, secret);
    EcdsaSignature {
        signature: raw,
        sighash_type,
    }
    .to_vec()
}

fn sign_taproot_key_sighash(
    sighash: &[u8; 32],
    secret: &SecretKey,
    sighash_type: TapSighashType,
) -> Vec<u8> {
    let msg = Message::from_digest(*sighash);
    let secp = Secp256k1::signing_only();
    let tweaked_kp = p2tr_tweaked_keypair_from_secret(secret);
    let raw = secp.sign_schnorr_no_aux_rand(&msg, &tweaked_kp);
    TaprootSignature {
        signature: raw,
        sighash_type,
    }
    .to_vec()
}
