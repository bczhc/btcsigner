//! Sighash computation, dry-run input inspection, and P2WPKH / P2PKH signing (`no_std + alloc`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use bitcoin::{
    ecdsa::Signature as EcdsaSignature,
    hashes::Hash,
    secp256k1::{Message, Secp256k1, SecretKey},
    sighash::SighashCache,
    Address, Amount, EcdsaSighashType, Network, Script, ScriptBuf, Transaction, Witness,
};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::hex_util::parse_hex;
use crate::key::LoadedKey;
use crate::model::TxJson;
use crate::script::{classify_script, op_push_bytes, ScriptKind};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum InputType {
    P2wpkh,
    P2pkh,
}

impl InputType {
    pub fn name(self) -> &'static str {
        match self {
            InputType::P2wpkh => "P2WPKH",
            InputType::P2pkh => "P2PKH",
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
    pub status: InputMatchStatus,
}

/// Determine whether `key` controls `prev_script` and how to sign it.
pub fn classify(prev_script: &Script, key: &LoadedKey) -> Option<InputType> {
    if key.compressed {
        let p2wpkh = key.p2wpkh_script();
        if prev_script.as_bytes() == p2wpkh.as_bytes() {
            return Some(InputType::P2wpkh);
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
                status,
            }
        })
        .collect()
}

/// Sign every input that carries a `prevScriptPubKey`, in place, using a single sighash type.
pub fn sign_all(
    tx_json: &TxJson,
    tx: &mut Transaction,
    keys: &[LoadedKey],
    sighash_type: EcdsaSighashType,
) -> Result<SignOutcome> {
    let sighashes = alloc::vec![sighash_type; tx_json.input.len()];
    sign_all_with_sighashes(tx_json, tx, keys, &sighashes)
}

/// Sign every input that carries a `prevScriptPubKey`, in place, allowing a distinct
/// `EcdsaSighashType` per input (defaults to `SIGHASH_ALL` if `sighash_types` is shorter).
pub fn sign_all_with_sighashes(
    tx_json: &TxJson,
    tx: &mut Transaction,
    keys: &[LoadedKey],
    sighash_types: &[EcdsaSighashType],
) -> Result<SignOutcome> {
    let mut outcome = SignOutcome::default();
    for (index, input) in tx_json.input.iter().enumerate() {
        let sighash_type = sighash_types
            .get(index)
            .copied()
            .unwrap_or(EcdsaSighashType::All);
        match &input.prev_script_pub_key {
            Some(hex_spk) => {
                let prev_script = ScriptBuf::from_bytes(parse_hex(hex_spk)?);
                match classify_any(&prev_script, keys) {
                    Some((key_index, input_type)) => {
                        let r = sign_input(
                            tx,
                            index,
                            &prev_script,
                            input.prev_amount,
                            &keys[key_index],
                            input_type,
                            sighash_type,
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
    tx: &mut Transaction,
    index: usize,
    prev_script: &Script,
    amount: Option<u64>,
    key: &LoadedKey,
    input_type: InputType,
    sighash_type: EcdsaSighashType,
    key_index: usize,
) -> Result<SignResult> {
    let sighash = compute_sighash(tx, index, prev_script, amount, input_type, sighash_type)?;
    let signature = sign_sighash(&sighash, &key.secret(), sighash_type);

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
    }

    let address = match input_type {
        InputType::P2wpkh => key.p2wpkh_address().expect("compressed key").to_string(),
        InputType::P2pkh => key.p2pkh_address().to_string(),
    };

    Ok(SignResult {
        index,
        key_index,
        input_type,
        address,
        amount,
    })
}

fn compute_sighash(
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
    }
}

fn sign_sighash(sighash: &[u8; 32], secret: &SecretKey, sighash_type: EcdsaSighashType) -> Vec<u8> {
    let msg = Message::from_digest(*sighash);
    let secp = Secp256k1::signing_only();
    let raw = secp.sign_ecdsa(&msg, secret);
    EcdsaSignature {
        signature: raw,
        sighash_type,
    }
    .to_vec()
}
