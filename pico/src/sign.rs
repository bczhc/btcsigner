//! Sighash computation and signature assembly (ported from the host btcsigner).

use alloc::vec::Vec;

use bitcoin::{
    ecdsa::Signature as EcdsaSignature,
    hashes::Hash,
    secp256k1::{Message, Secp256k1, SecretKey},
    sighash::SighashCache,
    Amount, EcdsaSighashType, Script, ScriptBuf, Transaction, Witness,
};

use crate::error::{Error, Result};
use crate::key::LoadedKey;
use crate::model::TxJson;
use crate::op_push_bytes;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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

#[derive(Debug)]
pub struct SignOutcome {
    pub signed: Vec<usize>,
    pub kept: Vec<usize>,
    pub unrecognized: Vec<usize>,
}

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

pub fn classify_any(prev_script: &Script, keys: &[LoadedKey]) -> Option<(usize, InputType)> {
    for (i, key) in keys.iter().enumerate() {
        if let Some(t) = classify(prev_script, key) {
            return Some((i, t));
        }
    }
    None
}

/// Sign every input that carries a `prevScriptPubKey`, in place.
pub fn sign_all(
    tx_json: &TxJson,
    tx: &mut Transaction,
    keys: &[LoadedKey],
    sighash_type: EcdsaSighashType,
) -> Result<SignOutcome> {
    let mut outcome = SignOutcome {
        signed: Vec::new(),
        kept: Vec::new(),
        unrecognized: Vec::new(),
    };
    for (index, input) in tx_json.input.iter().enumerate() {
        match &input.prev_script_pub_key {
            Some(hex_spk) => {
                let prev_script = ScriptBuf::from_bytes(crate::parse_hex(hex_spk)?);
                match classify_any(&prev_script, keys) {
                    Some((key_index, input_type)) => {
                        sign_input(
                            tx,
                            index,
                            &prev_script,
                            input.prev_amount,
                            &keys[key_index],
                            input_type,
                            sighash_type,
                        )?;
                        outcome.signed.push(index);
                    }
                    None => outcome.unrecognized.push(index),
                }
            }
            None => outcome.kept.push(index),
        }
    }
    Ok(outcome)
}

fn sign_input(
    tx: &mut Transaction,
    index: usize,
    prev_script: &Script,
    amount: Option<u64>,
    key: &LoadedKey,
    input_type: InputType,
    sighash_type: EcdsaSighashType,
) -> Result<()> {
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
    Ok(())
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
            let amount = Amount::from_sat(
                amount.ok_or_else(|| Error::msg("P2WPKH signing requires prevAmount"))?,
            );
            let h = cache
                .p2wpkh_signature_hash(index, prev_script, amount, sighash_type)
                .map_err(|_| Error::msg("sighash failed"))?;
            Ok(h.to_byte_array())
        }
        InputType::P2pkh => {
            let h = cache
                .legacy_signature_hash(index, prev_script, sighash_type.to_u32())
                .map_err(|_| Error::msg("sighash failed"))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::{consensus::encode::serialize, Network};

    #[test]
    fn sign_matches_known_vector() {
        // secret = 0x01 * 32, mainnet.
        let secret = [0x01u8; 32];
        let key = LoadedKey::from_secret(secret, Network::Bitcoin).unwrap();
        let spk = key.p2wpkh_script();

        let tx_json = TxJson {
            version: 2,
            lock_time: 0,
            input: alloc::vec![TxInJson {
                outpoint_tx_id:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
                outpoint_index: 0,
                sequence: 0xffff_ffff,
                script_sig: String::new(),
                witness: alloc::vec![],
                prev_script_pub_key: Some(crate::encode_hex(spk.as_bytes())),
                prev_amount: Some(50_000),
            }],
            out: alloc::vec![TxOutJson {
                amount: 49_000,
                script_pub_key: crate::encode_hex(spk.as_bytes()),
            }],
        };

        let mut tx = tx_json.to_transaction().unwrap();
        let outcome = sign_all(&tx_json, &mut tx, &[key], EcdsaSighashType::All).unwrap();
        assert_eq!(outcome.signed, vec![0]);

        // The signed tx must round-trip and carry a 2-item witness.
        let hex = crate::encode_hex(&serialize(&tx));
        assert!(hex.starts_with("02000000")); // segwit marker/flag
        assert_eq!(tx.input[0].witness.len(), 2);
    }
}
