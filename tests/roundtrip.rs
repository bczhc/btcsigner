//! End-to-end round trip: JSON -> sign -> serialize -> deserialize -> verify.

use bitcoin::consensus::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::sighash::SighashCache;
use bitcoin::{Amount, EcdsaSighashType, Network, PrivateKey, Transaction};

use btcsigner::key::LoadedKey;
use btcsigner::model::{TxInJson, TxJson, TxOutJson};
use btcsigner::{encode_hex, sign};

#[test]
fn json_sign_serialize_verify_roundtrip() {
    let secret = SecretKey::from_slice(&[0x01u8; 32]).unwrap();
    let private = PrivateKey::new(secret, Network::Bitcoin);
    let key = LoadedKey::from_wif(&private.to_wif()).unwrap();

    let spk = key.p2wpkh_script();
    let amount = 50_000u64;

    let tx_json = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![TxInJson {
            outpoint_tx_id:
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
            outpoint_index: 0,
            sequence: 0xffff_ffff,
            script_sig: String::new(),
            script_sig_items: vec![],
            witness: vec![],
            prev_script_pub_key: Some(encode_hex(spk.as_bytes())),
            prev_amount: Some(amount),
            sighash: None,
        }],
        out: vec![TxOutJson {
            amount: amount - 1_000,
            script_pub_key: encode_hex(spk.as_bytes()),
        }],
    };

    let mut tx = tx_json.to_transaction().unwrap();
    let outcome = sign::sign_all(&tx_json, &mut tx, &[key], EcdsaSighashType::All).unwrap();
    assert_eq!(outcome.signed.len(), 1);
    assert_eq!(outcome.signed[0].index, 0);

    let hex = encode_hex(&bitcoin::consensus::encode::serialize(&tx));
    let decoded: Transaction = deserialize(&btcsigner::parse_hex(&hex).unwrap()).unwrap();

    // Verify the signature against the re-deserialized transaction.
    let items: Vec<Vec<u8>> = decoded.input[0].witness.iter().map(|x| x.to_vec()).collect();
    assert_eq!(items.len(), 2);
    let sig_with_flag = &items[0];
    let pubkey_bytes = &items[1];
    let flag = EcdsaSighashType::from_consensus(sig_with_flag[sig_with_flag.len() - 1] as u32);
    let sig = bitcoin::secp256k1::ecdsa::Signature::from_der(
        &sig_with_flag[..sig_with_flag.len() - 1],
    )
    .unwrap();
    let mut cache = SighashCache::new(&decoded);
    let sighash = cache
        .p2wpkh_signature_hash(0, spk.as_script(), Amount::from_sat(amount), flag)
        .unwrap();
    let msg = Message::from_digest(sighash.to_byte_array());
    let pk = bitcoin::secp256k1::PublicKey::from_slice(pubkey_bytes).unwrap();
    Secp256k1::verification_only()
        .verify_ecdsa(&msg, &sig, &pk)
        .unwrap();
}
