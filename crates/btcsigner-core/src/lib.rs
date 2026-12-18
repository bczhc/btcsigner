//! `btcsigner-core` — `no_std + alloc` shared Bitcoin transaction, script, and signing core.
//!
//! Used identically by the Host CLI, the Raspberry Pi Pico cold wallet firmware, and the Web WASM app.

#![no_std]

extern crate alloc;

pub mod decode;
pub mod error;
pub mod fee;
pub mod hex_util;
pub mod key;
pub mod model;
pub mod script;
pub mod sign;

use alloc::format;
use alloc::string::String;
use bitcoin::Network;

pub use error::{Error, Result};
pub use hex_util::{encode_hex, parse_hex, sha256_hex};
pub use script::{extract_op_return, op_push_bytes};

/// Format an amount of satoshis as BTC with 8 decimal places.
pub fn fmt_btc(sats: u64) -> String {
    format!("{}.{:08} BTC", sats / 100_000_000, sats % 100_000_000)
}

/// Parse supported network names (`mainnet` | `testnet4`).
pub fn parse_network(s: &str) -> Result<Network> {
    match s.trim().to_ascii_lowercase().as_str() {
        "mainnet" | "bitcoin" => Ok(Network::Bitcoin),
        "testnet4" => Ok(Network::Testnet4),
        other => Err(Error::owned(format!(
            "unsupported network \"{other}\" (supported: mainnet, testnet4)"
        ))),
    }
}

pub fn network_name(n: Network) -> &'static str {
    match n {
        Network::Bitcoin => "mainnet",
        Network::Testnet => "testnet",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
        Network::Testnet4 => "testnet4",
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use alloc::string::{String, ToString};
    use alloc::vec;
    use bitcoin::consensus::encode::serialize;
    use bitcoin::{
        hashes::Hash,
        secp256k1::{self, Message, SecretKey},
        sighash::SighashCache,
        Amount, EcdsaSighashType, Network, PrivateKey,
    };

    use crate::decode::decode_tx_hex;
    use crate::fee::{dust_limit_sat, estimate_tx};
    use crate::hex_util::encode_hex;
    use crate::key::LoadedKey;
    use crate::model::{TxInJson, TxJson, TxOutJson};
    use crate::script::{address_to_script, build_op_return, extract_op_return, ScriptKind};
    use crate::sign::{inspect_inputs, sign_all, InputMatchStatus, InputType};

    fn test_key(network: Network) -> LoadedKey {
        let secret = SecretKey::from_slice(&[0x01; 32]).unwrap();
        let private = PrivateKey::new(secret, network);
        LoadedKey::from_wif_network(&private.to_wif(), network).unwrap()
    }

    #[test]
    fn wif_network_mismatch_rejected() {
        let mainnet_priv = PrivateKey::new(SecretKey::from_slice(&[0x02; 32]).unwrap(), Network::Bitcoin);
        let wif = mainnet_priv.to_wif();
        assert!(LoadedKey::from_wif_network(&wif, Network::Bitcoin).is_ok());
        assert!(LoadedKey::from_wif_network(&wif, Network::Testnet4).is_err());
    }

    #[test]
    fn address_network_mismatch_rejected() {
        let k_main = test_key(Network::Bitcoin);
        let k_t4 = test_key(Network::Testnet4);
        let addr_main = k_main.p2wpkh_address().unwrap().to_string();
        let addr_t4 = k_t4.p2wpkh_address().unwrap().to_string();

        assert!(address_to_script(&addr_main, Network::Bitcoin).is_ok());
        assert!(address_to_script(&addr_main, Network::Testnet4).is_err());
        assert!(address_to_script(&addr_t4, Network::Testnet4).is_ok());
        assert!(address_to_script(&addr_t4, Network::Bitcoin).is_err());
    }

    #[test]
    fn p2a_address_and_dust_limit() {
        let (spk_main, kind_main) = address_to_script("bc1pfeessrawgf", Network::Bitcoin).unwrap();
        assert_eq!(kind_main, ScriptKind::P2a);
        assert_eq!(spk_main.as_bytes(), &[0x51, 0x02, 0x4e, 0x73]);
        assert_eq!(dust_limit_sat(spk_main.as_script()), 240);
        assert!(address_to_script("bc1pfeessrawgf", Network::Testnet4).is_err());

        let (spk_t4, kind_t4) = address_to_script("tb1pfeessrawgf", Network::Testnet4).unwrap();
        assert_eq!(kind_t4, ScriptKind::P2a);
        assert_eq!(spk_t4.as_bytes(), &[0x51, 0x02, 0x4e, 0x73]);
        assert!(address_to_script("tb1pfeessrawgf", Network::Bitcoin).is_err());

        let info_main = crate::script::inspect_script(spk_main.as_script(), Network::Bitcoin);
        assert_eq!(info_main.address.as_deref(), Some("bc1pfeessrawgf"));
        assert_eq!(info_main.kind, ScriptKind::P2a);
    }

    #[test]
    fn p2pk_classified() {
        let key = test_key(Network::Bitcoin);
        let compressed_p2pk = bitcoin::ScriptBuf::new_p2pk(&key.public);
        assert_eq!(crate::script::classify_script(compressed_p2pk.as_script()), ScriptKind::P2pk);
        assert_eq!(dust_limit_sat(compressed_p2pk.as_script()), 576);
    }

    #[test]
    fn script_to_p2sh_and_p2wsh_roundtrip() {
        // OP_TRUE (0x51)
        let redeem = bitcoin::ScriptBuf::from_bytes(vec![0x51]);

        let (p2sh_spk_m, p2sh_addr_m) =
            crate::script::script_to_p2sh(redeem.as_script(), Network::Bitcoin).unwrap();
        assert_eq!(
            p2sh_addr_m,
            bitcoin::Address::p2sh(redeem.as_script(), Network::Bitcoin)
                .unwrap()
                .to_string()
        );
        assert!(p2sh_spk_m.is_p2sh());
        assert_eq!(address_to_script(&p2sh_addr_m, Network::Bitcoin).unwrap().0, p2sh_spk_m);

        let (p2wsh_spk_m, p2wsh_addr_m) =
            crate::script::script_to_p2wsh(redeem.as_script(), Network::Bitcoin).unwrap();
        assert_eq!(
            p2wsh_addr_m,
            bitcoin::Address::p2wsh(redeem.as_script(), Network::Bitcoin).to_string()
        );
        assert!(p2wsh_spk_m.is_p2wsh());
        assert_eq!(address_to_script(&p2wsh_addr_m, Network::Bitcoin).unwrap().0, p2wsh_spk_m);

        let (_, p2sh_addr_t4) =
            crate::script::script_to_p2sh(redeem.as_script(), Network::Testnet4).unwrap();
        assert!(p2sh_addr_t4.starts_with('2'));
        let (_, p2wsh_addr_t4) =
            crate::script::script_to_p2wsh(redeem.as_script(), Network::Testnet4).unwrap();
        assert!(p2wsh_addr_t4.starts_with("tb1q"));
    }

    #[test]
    fn op_return_roundtrip() {
        let msg = b"hello btcsigner";
        let spk = build_op_return(msg);
        assert!(spk.is_op_return());
        assert_eq!(extract_op_return(spk.as_script()).as_deref(), Some(&msg[..]));
        assert_eq!(dust_limit_sat(spk.as_script()), 0);
    }

    #[test]
    fn sign_p2wpkh_and_passthrough_and_estimate() {
        let key = test_key(Network::Bitcoin);
        let other_key = LoadedKey::from_secret([0x02; 32], Network::Bitcoin).unwrap();
        let spk = key.p2wpkh_script();
        let other_spk = other_key.p2wpkh_script();

        let tx_json = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![
                TxInJson {
                    outpoint_tx_id:
                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                            .to_string(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(spk.as_bytes())),
                    prev_amount: Some(50_000),
                    sighash: None,
                },
                TxInJson {
                    outpoint_tx_id:
                        "0000000000000000000000000000000000000000000000000000000000000001"
                            .to_string(),
                    outpoint_index: 1,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    witness: vec!["deadbeef".to_string()],
                    prev_script_pub_key: None,
                    prev_amount: Some(10_000),
                    sighash: None,
                },
                TxInJson {
                    outpoint_tx_id:
                        "0000000000000000000000000000000000000000000000000000000000000002"
                            .to_string(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(other_spk.as_bytes())),
                    prev_amount: Some(20_000),
                    sighash: Some(0x81),
                },
            ],
            out: vec![
                TxOutJson {
                    amount: 78_000,
                    script_pub_key: encode_hex(spk.as_bytes()),
                },
                TxOutJson {
                    amount: 0,
                    script_pub_key: encode_hex(build_op_return(b"hi").as_bytes()),
                },
            ],
        };

        // Dry-run inspection distinguishes Signable / Satisfied / MissingKey
        let insp = inspect_inputs(&tx_json, &[key], Network::Bitcoin);
        assert!(matches!(
            insp[0].status,
            InputMatchStatus::Signable {
                input_type: InputType::P2wpkh,
                key_index: 0,
                ..
            }
        ));
        assert_eq!(insp[1].status, InputMatchStatus::Satisfied);
        assert!(matches!(
            insp[2].status,
            InputMatchStatus::MissingKey {
                input_type: InputType::P2wpkh,
                ..
            }
        ));

        // Estimate fee & vsize
        let est = estimate_tx(&tx_json).unwrap();
        assert!(est.is_segwit);
        assert_eq!(est.total_in, 80_000);
        assert_eq!(est.total_out, 78_000);
        assert_eq!(est.fee, Some(2_000));
        assert!(est.vsize > 150);

        // Sign with both keys and verify P2WPKH + passthrough preservation + per-input sighash
        let key = test_key(Network::Bitcoin);
        let mut tx = tx_json.to_transaction().unwrap();
        let outcome = sign_all(&tx_json, &mut tx, &[key, other_key], EcdsaSighashType::All).unwrap();
        assert_eq!(outcome.signed.len(), 2);
        assert_eq!(outcome.signed[0].sighash_type, 0x01);
        assert_eq!(outcome.signed[1].sighash_type, 0x81);
        assert_eq!(outcome.kept, vec![1]);
        assert!(outcome.unrecognized.is_empty());

        // Verify input #2 signature used SIGHASH_ALL|ANYONECANPAY (0x81)
        let items2: alloc::vec::Vec<alloc::vec::Vec<u8>> =
            tx.input[2].witness.iter().map(|x| x.to_vec()).collect();
        let sig2_with_flag = &items2[0];
        assert_eq!(*sig2_with_flag.last().unwrap(), 0x81);
        let sig2 = secp256k1::ecdsa::Signature::from_der(&sig2_with_flag[..sig2_with_flag.len() - 1])
            .unwrap();
        let mut cache2 = SighashCache::new(&tx);
        let sh2 = cache2
            .p2wpkh_signature_hash(
                2,
                other_spk.as_script(),
                Amount::from_sat(20_000),
                EcdsaSighashType::AllPlusAnyoneCanPay,
            )
            .unwrap();
        let pk2 = secp256k1::PublicKey::from_slice(&items2[1]).unwrap();
        secp256k1::Secp256k1::verification_only()
            .verify_ecdsa(&Message::from_digest(sh2.to_byte_array()), &sig2, &pk2)
            .unwrap();

        // JSON omits `sighash` when None and serializes it when Some
        let json_str = tx_json.to_minified_json().unwrap();
        assert!(json_str.contains("\"sighash\":129"));
        assert!(crate::sign::parse_sighash(0x00).is_err());
        assert!(crate::sign::parse_sighash(0x80).is_err());
        assert_eq!(
            crate::sign::parse_sighash(0x83).unwrap(),
            EcdsaSighashType::SinglePlusAnyoneCanPay
        );

        // Passthrough witness untouched
        assert_eq!(tx.input[1].witness.len(), 1);
        assert_eq!(tx.input[1].witness.nth(0), Some(&[0xde, 0xad, 0xbe, 0xef][..]));

        // Verify signature #0 and decode raw hex
        let items: alloc::vec::Vec<alloc::vec::Vec<u8>> =
            tx.input[0].witness.iter().map(|x| x.to_vec()).collect();
        let sig_with_flag = &items[0];
        let sig = secp256k1::ecdsa::Signature::from_der(&sig_with_flag[..sig_with_flag.len() - 1])
            .unwrap();
        let mut cache = SighashCache::new(&tx);
        let sighash = cache
            .p2wpkh_signature_hash(0, spk.as_script(), Amount::from_sat(50_000), EcdsaSighashType::All)
            .unwrap();
        let msg = Message::from_digest(sighash.to_byte_array());
        let pk = secp256k1::PublicKey::from_slice(&items[1]).unwrap();
        secp256k1::Secp256k1::verification_only()
            .verify_ecdsa(&msg, &sig, &pk)
            .unwrap();

        let raw_hex = encode_hex(&serialize(&tx));
        let decoded = decode_tx_hex(&raw_hex, Network::Bitcoin).unwrap();
        assert_eq!(decoded.inputs.len(), 3);
        assert_eq!(decoded.outputs.len(), 2);
        assert_eq!(decoded.outputs[0].script_kind, ScriptKind::P2wpkh);
        assert_eq!(decoded.outputs[1].script_kind, ScriptKind::OpReturn);
        assert_eq!(decoded.outputs[1].op_return_utf8.as_deref(), Some("hi"));
        // Estimated vsize should be within a few vbytes of actual signed vsize (DER sig length variance 71-72B)
        assert!((est.vsize as i64 - decoded.vsize as i64).abs() <= 4);
    }
}
