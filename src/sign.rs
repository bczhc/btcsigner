//! Sighash computation and signature assembly for P2WPKH and P2PKH inputs.

use bitcoin::{
    ecdsa::Signature as EcdsaSignature,
    hashes::Hash,
    secp256k1::{Message, Secp256k1, SecretKey},
    sighash::SighashCache,
    Amount, EcdsaSighashType, Script, ScriptBuf, Transaction, Witness,
};

use crate::key::LoadedKey;
use crate::model::TxJson;
use crate::{anyhow, op_push_bytes, Result};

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
pub struct SignResult {
    pub index: usize,
    pub key_index: usize,
    pub input_type: InputType,
    pub address: String,
    pub amount: Option<u64>,
}

#[derive(Debug, Default)]
pub struct SignOutcome {
    pub signed: Vec<SignResult>,
    /// Inputs left untouched (no `prevScriptPubKey` => already satisfied).
    pub kept: Vec<usize>,
    /// Inputs carrying a `prevScriptPubKey` that does not match this key.
    pub unrecognized: Vec<usize>,
}

/// Determine whether the key controls `prev_script` and how to sign it.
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

/// Sign every input that carries a `prevScriptPubKey`, in place, using the
/// first key in `keys` that matches each input.
pub fn sign_all(
    tx_json: &TxJson,
    tx: &mut Transaction,
    keys: &[LoadedKey],
    sighash_type: EcdsaSighashType,
) -> Result<SignOutcome> {
    let mut outcome = SignOutcome::default();
    for (index, input) in tx_json.input.iter().enumerate() {
        match &input.prev_script_pub_key {
            Some(hex_spk) => {
                let prev_script = ScriptBuf::from_bytes(crate::parse_hex(hex_spk)?);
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
            let amount = Amount::from_sat(
                amount.ok_or_else(|| anyhow!("input #{index}: P2WPKH signing requires prevAmount"))?,
            );
            let h = cache.p2wpkh_signature_hash(index, prev_script, amount, sighash_type)?;
            Ok(h.to_byte_array())
        }
        InputType::P2pkh => {
            let h = cache.legacy_signature_hash(index, prev_script, sighash_type.to_u32())?;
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
    use bitcoin::{
        absolute, transaction::Version,
        secp256k1::{self, SecretKey},
        Amount, Network, OutPoint, PrivateKey, ScriptBuf, Sequence, TxIn, TxOut, Txid,
    };

    const SECRET_BYTES: [u8; 32] = [0x01; 32];

    fn test_key() -> LoadedKey {
        let secret = SecretKey::from_slice(&SECRET_BYTES).unwrap();
        let private = PrivateKey::new(secret, Network::Bitcoin); // compressed by default
        LoadedKey::from_wif(&private.to_wif()).unwrap()
    }

    fn tx(prev_script: ScriptBuf, output_value: u64) -> Transaction {
        Transaction {
            version: Version(2),
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::all_zeros(),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence(0xffffffff),
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(output_value),
                script_pubkey: prev_script,
            }],
        }
    }

    fn verify_p2wpkh(tx: &Transaction, prev_script: &Script, amount: u64, flag: EcdsaSighashType) {
        let items: Vec<Vec<u8>> = tx.input[0].witness.iter().map(|x| x.to_vec()).collect();
        assert_eq!(items.len(), 2);
        let sig_with_flag = &items[0];
        let pubkey_bytes = &items[1];
        assert_eq!(
            flag,
            EcdsaSighashType::from_consensus(sig_with_flag[sig_with_flag.len() - 1] as u32)
        );
        let sig = secp256k1::ecdsa::Signature::from_der(&sig_with_flag[..sig_with_flag.len() - 1]).unwrap();
        let mut cache = SighashCache::new(tx);
        let sighash = cache
            .p2wpkh_signature_hash(0, prev_script, Amount::from_sat(amount), flag)
            .unwrap();
        let msg = Message::from_digest(sighash.to_byte_array());
        let pk = secp256k1::PublicKey::from_slice(pubkey_bytes).unwrap();
        secp256k1::Secp256k1::verification_only()
            .verify_ecdsa(&msg, &sig, &pk)
            .unwrap();
    }

    #[test]
    fn sign_and_verify_p2wpkh() {
        let key = test_key();
        let prev_script = key.p2wpkh_script();
        let amount = 50_000;
        let mut tx = tx(prev_script.clone(), amount - 1_000);

        let input_type = classify(prev_script.as_script(), &key).unwrap();
        assert_eq!(input_type, InputType::P2wpkh);

        sign_input(
            &mut tx,
            0,
            prev_script.as_script(),
            Some(amount),
            &key,
            input_type,
            EcdsaSighashType::All,
            0,
        )
        .unwrap();

        assert!(tx.input[0].script_sig.is_empty());
        verify_p2wpkh(&tx, prev_script.as_script(), amount, EcdsaSighashType::All);
    }

    #[test]
    fn sign_and_verify_p2pkh() {
        let key = test_key();
        let prev_script = key.p2pkh_script();
        let amount = 50_000;
        let mut tx = tx(prev_script.clone(), amount - 1_000);

        let input_type = classify(prev_script.as_script(), &key).unwrap();
        assert_eq!(input_type, InputType::P2pkh);

        sign_input(
            &mut tx,
            0,
            prev_script.as_script(),
            Some(amount),
            &key,
            input_type,
            EcdsaSighashType::All,
            0,
        )
        .unwrap();

        // scriptSig should be non-empty and witness empty.
        assert!(!tx.input[0].script_sig.is_empty());
        assert!(tx.input[0].witness.is_empty());

        // Recompute the legacy sighash and verify against the embedded signature.
        let script_sig = tx.input[0].script_sig.as_bytes().to_vec();
        let (sig_with_flag, _) = split_push(script_sig.as_slice());
        let flag = EcdsaSighashType::from_consensus(sig_with_flag[sig_with_flag.len() - 1] as u32);
        let sig = secp256k1::ecdsa::Signature::from_der(&sig_with_flag[..sig_with_flag.len() - 1]).unwrap();

        let cache = SighashCache::new(&tx);
        let sighash = cache
            .legacy_signature_hash(0, prev_script.as_script(), flag.to_u32())
            .unwrap();
        let msg = Message::from_digest(sighash.to_byte_array());
        let pk = secp256k1::PublicKey::from_slice(&key.pubkey_bytes()).unwrap();
        secp256k1::Secp256k1::verification_only()
            .verify_ecdsa(&msg, &sig, &pk)
            .unwrap();
    }

    /// Read the first push op off a script, returning (data, rest).
    fn split_push(script: &[u8]) -> (Vec<u8>, &[u8]) {
        let len = script[0] as usize;
        (script[1..1 + len].to_vec(), &script[1 + len..])
    }
}
