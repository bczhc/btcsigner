//! Sighash computation, dry-run input inspection, and P2WPKH / P2PKH signing (`no_std + alloc`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use bitcoin::{
    ecdsa::Signature as EcdsaSignature,
    hashes::Hash,
    secp256k1::{Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::Signature as TaprootSignature,
    Address, Amount, EcdsaSighashType, Network, Script, ScriptBuf, Transaction, TxOut, Witness,
};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::hex_util::parse_hex;
use crate::key::{p2tr_tweaked_keypair_from_secret, LoadedKey};
use crate::model::{TxInJson, TxJson};
use crate::script::{classify_script, op_push_bytes, ScriptKind};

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

/// Validate all optional `sighash` fields in `tx_json`.
pub fn validate_tx_sighashes(tx_json: &TxJson) -> Result<()> {
    for (idx, input) in tx_json.input.iter().enumerate() {
        if input.sighash.is_some() {
            resolve_input_sighash_code(input, None)
                .map_err(|e| Error::owned(format!("input #{idx}: {e}")))?;
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum InputType {
    P2wpkh,
    P2pkh,
    P2tr,
}

impl InputType {
    pub fn name(self) -> &'static str {
        match self {
            InputType::P2wpkh => "P2WPKH",
            InputType::P2pkh => "P2PKH",
            InputType::P2tr => "P2TR",
        }
    }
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
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SignOutcome {
    pub signed: Vec<SignResult>,
    /// Inputs left untouched (no `prevScriptPubKey` => already satisfied / passthrough).
    pub kept: Vec<usize>,
    /// Inputs carrying a `prevScriptPubKey` that matches none of the provided keys.
    pub unrecognized: Vec<usize>,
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
    },
    MissingKey {
        #[serde(rename = "inputType")]
        input_type: InputType,
        address: Option<String>,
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

/// Determine whether `key` controls `prev_script` and how to sign it.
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
                                InputType::P2wpkh => {
                                    keys[key_index].p2wpkh_address().expect("compressed").to_string()
                                }
                                InputType::P2tr => {
                                    keys[key_index].p2tr_address().expect("compressed").to_string()
                                }
                                InputType::P2pkh => keys[key_index].p2pkh_address().to_string(),
                            };
                            InputMatchStatus::Signable {
                                input_type,
                                key_index,
                                address,
                            }
                        } else {
                            let addr = Address::from_script(spk.as_script(), network)
                                .ok()
                                .map(|a| a.to_string());
                            match classify_script(spk.as_script()) {
                                ScriptKind::P2wpkh => InputMatchStatus::MissingKey {
                                    input_type: InputType::P2wpkh,
                                    address: addr,
                                },
                                ScriptKind::P2pkh => InputMatchStatus::MissingKey {
                                    input_type: InputType::P2pkh,
                                    address: addr,
                                },
                                ScriptKind::P2tr => InputMatchStatus::MissingKey {
                                    input_type: InputType::P2tr,
                                    address: addr,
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
            let sighash = resolve_input_sighash_code(input, None).unwrap_or(0x01);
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

/// Sign every input that carries a `prevScriptPubKey`, in place.
/// Each input uses its own `input.sighash` if set in JSON; otherwise when `default_sighash` is
/// `EcdsaSighashType::All`, P2TR defaults to `SIGHASH_DEFAULT (0x00)` and ECDSA to `SIGHASH_ALL (0x01)`.
pub fn sign_all(
    tx_json: &TxJson,
    tx: &mut Transaction,
    keys: &[LoadedKey],
    default_sighash: EcdsaSighashType,
) -> Result<SignOutcome> {
    let forced_default = if default_sighash == EcdsaSighashType::All {
        None
    } else {
        Some(default_sighash.to_u32())
    };
    let mut codes = Vec::with_capacity(tx_json.input.len());
    for (idx, input) in tx_json.input.iter().enumerate() {
        let code = resolve_input_sighash_code(input, forced_default)
            .map_err(|e| Error::owned(format!("input #{idx}: {e}")))?;
        codes.push(code);
    }
    sign_all_with_sighash_codes(tx_json, tx, keys, &codes)
}

/// Sign every input that carries a `prevScriptPubKey`, in place, allowing an explicit
/// `EcdsaSighashType` slice to override per-input sighashes.
pub fn sign_all_with_sighashes(
    tx_json: &TxJson,
    tx: &mut Transaction,
    keys: &[LoadedKey],
    sighash_types: &[EcdsaSighashType],
) -> Result<SignOutcome> {
    let codes: Vec<u32> = sighash_types.iter().map(|s| s.to_u32()).collect();
    sign_all_with_sighash_codes(tx_json, tx, keys, &codes)
}

/// Sign every input that carries a `prevScriptPubKey`, in place, allowing explicit raw consensus
/// sighash codes (`0x00` for P2TR default, plus `0x01/0x02/0x03/0x81/0x82/0x83`).
/// If `sighash_codes` is shorter than the input list, remaining inputs fall back to
/// `input.sighash` or the per-script default (`0x00` for P2TR, `0x01` for ECDSA).
pub fn sign_all_with_sighash_codes(
    tx_json: &TxJson,
    tx: &mut Transaction,
    keys: &[LoadedKey],
    sighash_codes: &[u32],
) -> Result<SignOutcome> {
    let mut outcome = SignOutcome::default();
    for (index, input) in tx_json.input.iter().enumerate() {
        let sighash_code = match sighash_codes.get(index).copied() {
            Some(c) => parse_sighash_code(c)
                .map_err(|e| Error::owned(format!("input #{index}: {e}")))?,
            None => resolve_input_sighash_code(input, None)
                .map_err(|e| Error::owned(format!("input #{index}: {e}")))?,
        };
        match &input.prev_script_pub_key {
            Some(hex_spk) => {
                let prev_script = ScriptBuf::from_bytes(parse_hex(hex_spk)?);
                match classify_any(&prev_script, keys) {
                    Some((key_index, input_type)) => {
                        let r = sign_input(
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
                        outcome.signed.push(r);
                    }
                    None => outcome.unrecognized.push(index),
                }
            }
            None => outcome.kept.push(index),
        }
    }
    Ok(outcome)
}

#[allow(clippy::too_many_arguments)]
fn sign_input(
    tx_json: &TxJson,
    tx: &mut Transaction,
    index: usize,
    prev_script: &Script,
    amount: Option<u64>,
    key: &LoadedKey,
    input_type: InputType,
    sighash_code: u32,
    key_index: usize,
) -> Result<SignResult> {
    match input_type {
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
                    tx.input[index].script_sig = ScriptBuf::new();
                    tx.input[index].witness = witness;
                }
                InputType::P2pkh => {
                    let mut script_sig = op_push_bytes(&signature);
                    script_sig.extend(op_push_bytes(&key.pubkey_bytes()));
                    tx.input[index].script_sig = ScriptBuf::from_bytes(script_sig);
                    tx.input[index].witness = Witness::new();
                }
                InputType::P2tr => unreachable!(),
            }
        }
        InputType::P2tr => {
            let tap_sh = parse_tap_sighash(sighash_code)
                .map_err(|e| Error::owned(format!("input #{index}: {e}")))?;
            let sighash = compute_taproot_key_sighash(tx_json, tx, index, prev_script, amount, tap_sh)?;
            let sig_bytes = sign_taproot_key_sighash(&sighash, &key.secret(), tap_sh);

            let mut witness = Witness::new();
            witness.push(sig_bytes);
            tx.input[index].script_sig = ScriptBuf::new();
            tx.input[index].witness = witness;
        }
    }

    let address = match input_type {
        InputType::P2wpkh => key.p2wpkh_address().expect("compressed key").to_string(),
        InputType::P2tr => key.p2tr_address().expect("compressed key").to_string(),
        InputType::P2pkh => key.p2pkh_address().to_string(),
    };

    Ok(SignResult {
        index,
        key_index,
        input_type,
        address,
        amount,
        sighash_type: sighash_code,
    })
}

fn compute_ecdsa_sighash(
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
        InputType::P2tr => unreachable!(),
    }
}

fn compute_taproot_key_sighash(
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

fn sign_ecdsa_sighash(sighash: &[u8; 32], secret: &SecretKey, sighash_type: EcdsaSighashType) -> Vec<u8> {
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
