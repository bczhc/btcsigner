//! `btcsigner-core` — `no_std + alloc` shared Bitcoin transaction, script, and signing core.
//!
//! Used identically by the Host CLI, the Raspberry Pi Pico cold wallet firmware, and the Web WASM app.

#![no_std]

extern crate alloc;

pub mod decode;
pub mod derivation;
pub mod error;
pub mod fee;
pub mod hex_util;
pub mod key;
pub mod model;
pub mod patch;
pub mod placeholder;
pub mod script;
pub mod sign;
pub mod verify;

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

        let (spk_t4, kind_t4) = address_to_script("tb1pfees9rn5nz", Network::Testnet4).unwrap();
        assert_eq!(kind_t4, ScriptKind::P2a);
        assert_eq!(spk_t4.as_bytes(), &[0x51, 0x02, 0x4e, 0x73]);
        assert!(address_to_script("tb1pfees9rn5nz", Network::Bitcoin).is_err());

        assert!(address_to_script("tb1pfeessrawgf", Network::Testnet4).is_err());
        for (network, expected) in [
            (Network::Bitcoin, "bc1pfeessrawgf"),
            (Network::Testnet4, "tb1pfees9rn5nz"),
            (Network::Regtest, "bcrt1pfeesnyr2tx"),
        ] {
            let info = crate::script::inspect_script(&spk_main, network);
            assert_eq!(crate::script::p2a_address(network), expected);
            assert_eq!(info.address.as_deref(), Some(expected));
            assert_eq!(address_to_script(expected, network).unwrap().0, spk_main);
        }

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
                    script_sig_items: vec![],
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
                    script_sig_items: vec![],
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
                    script_sig_items: vec![],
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

    #[test]
    fn p2tr_key_path_test_vector_and_signing() {
        // User's exact test vector: ec = 0x00..0001, merkle_root = None
        let mut sk_bytes = [0u8; 32];
        sk_bytes[31] = 1;
        let key = LoadedKey::from_secret(sk_bytes, Network::Bitcoin).unwrap();
        let p2tr_addr = key.p2tr_address().unwrap().to_string();
        assert_eq!(
            p2tr_addr,
            "bc1pmfr3p9j00pfxjh0zmgp99y8zftmd3s5pmedqhyptwy6lm87hf5sspknck9"
        );

        let p2tr_spk = key.p2tr_script();
        assert!(p2tr_spk.is_p2tr());
        assert_eq!(
            address_to_script(&p2tr_addr, Network::Bitcoin).unwrap().0,
            p2tr_spk
        );

        // Second key for mixed P2TR + P2WPKH + P2TR(ALL) signing
        let key2 = LoadedKey::from_secret([0x02; 32], Network::Bitcoin).unwrap();
        let p2wpkh_spk = key2.p2wpkh_script();

        let tx_json = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![
                // Input #0: P2TR with omitted sighash => SIGHASH_DEFAULT (0x00, 64-byte sig)
                TxInJson {
                    outpoint_tx_id:
                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                            .to_string(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(p2tr_spk.as_bytes())),
                    prev_amount: Some(50_000),
                    sighash: None,
                },
                // Input #1: P2TR with explicit SIGHASH_ALL (0x01, 65-byte sig)
                TxInJson {
                    outpoint_tx_id:
                        "0000000000000000000000000000000000000000000000000000000000000001"
                            .to_string(),
                    outpoint_index: 1,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(p2tr_spk.as_bytes())),
                    prev_amount: Some(30_000),
                    sighash: Some(0x01),
                },
                // Input #2: P2WPKH mixed in the same tx
                TxInJson {
                    outpoint_tx_id:
                        "0000000000000000000000000000000000000000000000000000000000000002"
                            .to_string(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(p2wpkh_spk.as_bytes())),
                    prev_amount: Some(20_000),
                    sighash: None,
                },
            ],
            out: vec![TxOutJson {
                amount: 99_000,
                script_pub_key: encode_hex(p2tr_spk.as_bytes()),
            }],
        };

        // Dry-run recognizes P2TR as Signable
        let insp = inspect_inputs(&tx_json, &[key], Network::Bitcoin);
        assert!(matches!(
            insp[0].status,
            InputMatchStatus::Signable {
                input_type: InputType::P2tr,
                key_index: 0,
                ..
            }
        ));
        assert_eq!(insp[0].sighash, 0x00);
        assert_eq!(insp[1].sighash, 0x01);

        let est = estimate_tx(&tx_json).unwrap();
        assert!(!est.has_unknown_input_weight);

        let key = LoadedKey::from_secret(sk_bytes, Network::Bitcoin).unwrap();
        let mut tx = tx_json.to_transaction().unwrap();
        let outcome = sign_all(&tx_json, &mut tx, &[key, key2], EcdsaSighashType::All).unwrap();
        assert_eq!(outcome.signed.len(), 3);
        assert_eq!(outcome.signed[0].input_type, InputType::P2tr);
        assert_eq!(outcome.signed[0].sighash_type, 0x00);
        assert_eq!(outcome.signed[1].input_type, InputType::P2tr);
        assert_eq!(outcome.signed[1].sighash_type, 0x01);
        assert_eq!(outcome.signed[2].input_type, InputType::P2wpkh);
        assert_eq!(outcome.signed[2].sighash_type, 0x01);

        // Input #0 witness: single 64-byte Schnorr sig (SIGHASH_DEFAULT)
        assert_eq!(tx.input[0].witness.len(), 1);
        let w0 = tx.input[0].witness.nth(0).unwrap();
        assert_eq!(w0.len(), 64);

        // Input #1 witness: single 65-byte Schnorr sig ending with 0x01 (SIGHASH_ALL)
        assert_eq!(tx.input[1].witness.len(), 1);
        let w1 = tx.input[1].witness.nth(0).unwrap();
        assert_eq!(w1.len(), 65);
        assert_eq!(w1[64], 0x01);

        // Verify both Schnorr signatures with secp256k1 verification_only!
        let verify_secp = secp256k1::Secp256k1::verification_only();
        let key_v = LoadedKey::from_secret(sk_bytes, Network::Bitcoin).unwrap();
        let tweaked_xonly = key_v.p2tr_tweaked_pubkey().to_x_only_public_key();

        let prevouts = [
            bitcoin::TxOut { value: Amount::from_sat(50_000), script_pubkey: p2tr_spk.clone() },
            bitcoin::TxOut { value: Amount::from_sat(30_000), script_pubkey: p2tr_spk.clone() },
            bitcoin::TxOut { value: Amount::from_sat(20_000), script_pubkey: p2wpkh_spk.clone() },
        ];
        let mut cache = SighashCache::new(&tx);

        let sh0 = cache
            .taproot_key_spend_signature_hash(
                0,
                &bitcoin::sighash::Prevouts::All(&prevouts),
                bitcoin::sighash::TapSighashType::Default,
            )
            .unwrap();
        let sig0 = secp256k1::schnorr::Signature::from_slice(w0).unwrap();
        verify_secp
            .verify_schnorr(&sig0, &Message::from_digest(sh0.to_byte_array()), &tweaked_xonly)
            .unwrap();

        let sh1 = cache
            .taproot_key_spend_signature_hash(
                1,
                &bitcoin::sighash::Prevouts::All(&prevouts),
                bitcoin::sighash::TapSighashType::All,
            )
            .unwrap();
        let sig1 = secp256k1::schnorr::Signature::from_slice(&w1[..64]).unwrap();
        verify_secp
            .verify_schnorr(&sig1, &Message::from_digest(sh1.to_byte_array()), &tweaked_xonly)
            .unwrap();

        // Also test P2TR with ANYONECANPAY alongside a passthrough input (no prevScriptPubKey)
        let tx_acp = TxJson {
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
                    script_sig_items: vec![],
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(p2tr_spk.as_bytes())),
                    prev_amount: Some(50_000),
                    sighash: Some(0x81),
                },
                TxInJson {
                    outpoint_tx_id:
                        "0000000000000000000000000000000000000000000000000000000000000003"
                            .to_string(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec!["deadbeef".to_string()],
                    prev_script_pub_key: None,
                    prev_amount: None,
                    sighash: None,
                },
            ],
            out: vec![TxOutJson {
                amount: 49_000,
                script_pub_key: encode_hex(p2tr_spk.as_bytes()),
            }],
        };
        let mut tx2 = tx_acp.to_transaction().unwrap();
        let out2 = sign_all(&tx_acp, &mut tx2, &[key_v], EcdsaSighashType::All).unwrap();
        assert_eq!(out2.signed.len(), 1);
        assert_eq!(out2.kept, vec![1]);
        assert_eq!(tx2.input[0].witness.nth(0).unwrap().len(), 65);
        assert_eq!(tx2.input[0].witness.nth(0).unwrap()[64], 0x81);

        // Cross-check our signing-only TapTweak against rust-bitcoin's Address::p2tr
        // across both even-Y and odd-Y internal public keys (and even/odd tweaked keys).
        let mut saw_even = false;
        let mut saw_odd = false;
        for b in 1u8..=16u8 {
            let mut s = [0u8; 32];
            s[31] = b;
            let k = LoadedKey::from_secret(s, Network::Bitcoin).unwrap();
            let (internal_xonly, parity) = k.public.inner.x_only_public_key();
            if parity == secp256k1::Parity::Even {
                saw_even = true;
            } else {
                saw_odd = true;
            }
            let expected = bitcoin::Address::p2tr(&verify_secp, internal_xonly, None, Network::Bitcoin)
                .to_string();
            assert_eq!(k.p2tr_address().unwrap().to_string(), expected);

            // Also verify Schnorr signature produced by signing-only tweak for both even & odd keys
            let spk_k = k.p2tr_script();
            let single_json = TxJson {
                version: 2,
                lock_time: 0,
                input: vec![TxInJson {
                    outpoint_tx_id:
                        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                            .to_string(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(spk_k.as_bytes())),
                    prev_amount: Some(10_000),
                    sighash: None,
                }],
                out: vec![TxOutJson {
                    amount: 9_000,
                    script_pub_key: encode_hex(spk_k.as_bytes()),
                }],
            };
            let mut single_tx = single_json.to_transaction().unwrap();
            let tweaked_x = k.p2tr_tweaked_pubkey().to_x_only_public_key();
            sign_all(&single_json, &mut single_tx, &[k], EcdsaSighashType::All).unwrap();
            let sig_bytes = single_tx.input[0].witness.nth(0).unwrap();
            assert_eq!(sig_bytes.len(), 64);
            let mut c = SighashCache::new(&single_tx);
            let prev = [bitcoin::TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: spk_k,
            }];
            let sh = c
                .taproot_key_spend_signature_hash(
                    0,
                    &bitcoin::sighash::Prevouts::All(&prev),
                    bitcoin::sighash::TapSighashType::Default,
                )
                .unwrap();
            let sn = secp256k1::schnorr::Signature::from_slice(sig_bytes).unwrap();
            verify_secp
                .verify_schnorr(&sn, &Message::from_digest(sh.to_byte_array()), &tweaked_x)
                .unwrap();
        }
        assert!(saw_even && saw_odd);
    }

    #[test]
    fn p2tr_all_sighash_types_and_boundaries() {
        let verify_secp = secp256k1::Secp256k1::verification_only();
        let mut sk_bytes = [0u8; 32];
        sk_bytes[31] = 7; // arbitrary key
        let key = LoadedKey::from_secret(sk_bytes, Network::Bitcoin).unwrap();
        let spk = key.p2tr_script();
        let tweaked_xonly = key.p2tr_tweaked_pubkey().to_x_only_public_key();

        let spk2 = LoadedKey::from_secret([0x09; 32], Network::Bitcoin)
            .unwrap()
            .p2wpkh_script();

        // 1. Verify all 7 Taproot sighash types with real Schnorr verification
        let cases: &[(Option<u32>, bitcoin::sighash::TapSighashType, usize, bool)] = &[
            (None, bitcoin::sighash::TapSighashType::Default, 64, false),
            (Some(0x00), bitcoin::sighash::TapSighashType::Default, 64, false),
            (Some(0x01), bitcoin::sighash::TapSighashType::All, 65, false),
            (Some(0x02), bitcoin::sighash::TapSighashType::None, 65, false),
            (Some(0x03), bitcoin::sighash::TapSighashType::Single, 65, false),
            (Some(0x81), bitcoin::sighash::TapSighashType::AllPlusAnyoneCanPay, 65, true),
            (Some(0x82), bitcoin::sighash::TapSighashType::NonePlusAnyoneCanPay, 65, true),
            (Some(0x83), bitcoin::sighash::TapSighashType::SinglePlusAnyoneCanPay, 65, true),
        ];

        for &(json_sh, tap_sh, expected_len, is_acp) in cases {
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
                        script_sig_items: vec![],
                        witness: vec![],
                        prev_script_pub_key: Some(encode_hex(spk.as_bytes())),
                        prev_amount: Some(50_000),
                        sighash: json_sh,
                    },
                    TxInJson {
                        outpoint_tx_id:
                            "0000000000000000000000000000000000000000000000000000000000000005"
                                .to_string(),
                        outpoint_index: 1,
                        sequence: 0xffff_fffd,
                        script_sig: String::new(),
                        script_sig_items: vec![],
                        witness: vec![],
                        prev_script_pub_key: Some(encode_hex(spk2.as_bytes())),
                        prev_amount: Some(25_000),
                        sighash: None,
                    },
                ],
                out: vec![
                    TxOutJson {
                        amount: 40_000,
                        script_pub_key: encode_hex(spk.as_bytes()),
                    },
                    TxOutJson {
                        amount: 34_000,
                        script_pub_key: encode_hex(spk2.as_bytes()),
                    },
                ],
            };

            let k = LoadedKey::from_secret(sk_bytes, Network::Bitcoin).unwrap();
            let mut tx = tx_json.to_transaction().unwrap();
            let outcome = sign_all(&tx_json, &mut tx, &[k], EcdsaSighashType::All).unwrap();
            assert_eq!(outcome.signed.len(), 1);
            assert_eq!(outcome.unrecognized, vec![1]);

            let w0 = tx.input[0].witness.nth(0).unwrap();
            assert_eq!(w0.len(), expected_len);
            if expected_len == 65 {
                assert_eq!(w0[64], json_sh.unwrap() as u8);
            }

            let prevouts = [
                bitcoin::TxOut { value: Amount::from_sat(50_000), script_pubkey: spk.clone() },
                bitcoin::TxOut { value: Amount::from_sat(25_000), script_pubkey: spk2.clone() },
            ];
            let mut cache = SighashCache::new(&tx);
            let sighash = if is_acp {
                cache
                    .taproot_key_spend_signature_hash(
                        0,
                        &bitcoin::sighash::Prevouts::One(0, prevouts[0].clone()),
                        tap_sh,
                    )
                    .unwrap()
            } else {
                cache
                    .taproot_key_spend_signature_hash(
                        0,
                        &bitcoin::sighash::Prevouts::All(&prevouts),
                        tap_sh,
                    )
                    .unwrap()
            };
            let sig = secp256k1::schnorr::Signature::from_slice(&w0[..64]).unwrap();
            verify_secp
                .verify_schnorr(&sig, &Message::from_digest(sighash.to_byte_array()), &tweaked_xonly)
                .unwrap();

            // Semantic property checks:
            // - NONE allows mutating outputs without invalidating the signature
            // - ALL invalidates the signature if an output is mutated
            if tap_sh == bitcoin::sighash::TapSighashType::None
                || tap_sh == bitcoin::sighash::TapSighashType::All
            {
                let mut mutated = tx.clone();
                mutated.output[0].value = Amount::from_sat(12_345);
                let mut mc = SighashCache::new(&mutated);
                let msh = mc
                    .taproot_key_spend_signature_hash(
                        0,
                        &bitcoin::sighash::Prevouts::All(&prevouts),
                        tap_sh,
                    )
                    .unwrap();
                let res = verify_secp.verify_schnorr(
                    &sig,
                    &Message::from_digest(msh.to_byte_array()),
                    &tweaked_xonly,
                );
                if tap_sh == bitcoin::sighash::TapSighashType::None {
                    assert!(res.is_ok(), "SIGHASH_NONE should remain valid when outputs change");
                } else {
                    assert!(res.is_err(), "SIGHASH_ALL must fail when outputs change");
                }
            }

            // - ALL|ACP allows appending another input without invalidating input #0's signature
            if tap_sh == bitcoin::sighash::TapSighashType::AllPlusAnyoneCanPay {
                let mut mutated = tx.clone();
                mutated.input.push(mutated.input[1].clone());
                let mut mc = SighashCache::new(&mutated);
                let msh = mc
                    .taproot_key_spend_signature_hash(
                        0,
                        &bitcoin::sighash::Prevouts::One(0, prevouts[0].clone()),
                        tap_sh,
                    )
                    .unwrap();
                verify_secp
                    .verify_schnorr(
                        &sig,
                        &Message::from_digest(msh.to_byte_array()),
                        &tweaked_xonly,
                    )
                    .unwrap();
            }
        }

        // 2. SIGHASH_SINGLE with input_index >= outputs.len() MUST fail under BIP341
        let single_oob = TxJson {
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
                    script_sig_items: vec![],
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(spk2.as_bytes())),
                    prev_amount: Some(10_000),
                    sighash: None,
                },
                TxInJson {
                    outpoint_tx_id:
                        "0000000000000000000000000000000000000000000000000000000000000006"
                            .to_string(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(spk.as_bytes())),
                    prev_amount: Some(50_000),
                    sighash: Some(0x03), // SINGLE at index 1, but only 1 output!
                },
            ],
            out: vec![TxOutJson {
                amount: 49_000,
                script_pub_key: encode_hex(spk.as_bytes()),
            }],
        };
        let mut tx_oob = single_oob.to_transaction().unwrap();
        let k_oob = LoadedKey::from_secret(sk_bytes, Network::Bitcoin).unwrap();
        assert!(sign_all(&single_oob, &mut tx_oob, &[k_oob], EcdsaSighashType::All).is_err());

        // 3. Non-ACP P2TR alongside a passthrough input (no prevScriptPubKey) MUST fail
        let p2tr_plus_passthrough = TxJson {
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
                    script_sig_items: vec![],
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(spk.as_bytes())),
                    prev_amount: Some(50_000),
                    sighash: None, // DEFAULT (non-ACP)
                },
                TxInJson {
                    outpoint_tx_id:
                        "0000000000000000000000000000000000000000000000000000000000000007"
                            .to_string(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec!["deadbeef".to_string()],
                    prev_script_pub_key: None,
                    prev_amount: Some(10_000),
                    sighash: None,
                },
            ],
            out: vec![TxOutJson {
                amount: 59_000,
                script_pub_key: encode_hex(spk.as_bytes()),
            }],
        };
        let mut tx_pp = p2tr_plus_passthrough.to_transaction().unwrap();
        let k_pp = LoadedKey::from_secret(sk_bytes, Network::Bitcoin).unwrap();
        assert!(sign_all(&p2tr_plus_passthrough, &mut tx_pp, &[k_pp], EcdsaSighashType::All).is_err());

        // 4. Non-ACP P2TR alongside another input missing prevAmount MUST fail
        let mut p2tr_missing_amt = p2tr_plus_passthrough.clone();
        p2tr_missing_amt.input[1].prev_script_pub_key = Some(encode_hex(spk2.as_bytes()));
        p2tr_missing_amt.input[1].prev_amount = None;
        let mut tx_ma = p2tr_missing_amt.to_transaction().unwrap();
        let k_ma = LoadedKey::from_secret(sk_bytes, Network::Bitcoin).unwrap();
        assert!(sign_all(&p2tr_missing_amt, &mut tx_ma, &[k_ma], EcdsaSighashType::All).is_err());

        // 5. SIGHASH_DEFAULT (0x00) on P2WPKH MUST fail
        let p2wpkh_sh0 = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![TxInJson {
                outpoint_tx_id:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(spk2.as_bytes())),
                prev_amount: Some(20_000),
                sighash: Some(0x00),
            }],
            out: vec![TxOutJson {
                amount: 19_000,
                script_pub_key: encode_hex(spk2.as_bytes()),
            }],
        };
        assert!(crate::sign::validate_tx_sighashes(&p2wpkh_sh0).is_err());
        let mut tx_sh0 = p2wpkh_sh0.to_transaction().unwrap();
        let k_sh0 = LoadedKey::from_secret([0x09; 32], Network::Bitcoin).unwrap();
        assert!(sign_all(&p2wpkh_sh0, &mut tx_sh0, &[k_sh0], EcdsaSighashType::All).is_err());

        // 6. Uncompressed WIF must NOT derive or match P2TR
        let uncomp_priv =
            PrivateKey::new_uncompressed(SecretKey::from_slice(&sk_bytes).unwrap(), Network::Bitcoin);
        let uncomp_key = LoadedKey::from_wif_network(&uncomp_priv.to_wif(), Network::Bitcoin).unwrap();
        assert!(uncomp_key.p2tr_address().is_none());
        assert!(crate::sign::classify(spk.as_script(), &uncomp_key).is_none());

        // 7. Script-path P2TR (merkle_root = Some(...)) must NOT match key-path LoadedKey
        let (internal_xonly, _) = key.public.inner.x_only_public_key();
        let fake_merkle = bitcoin::TapNodeHash::from_byte_array([0xab; 32]);
        let script_path_addr =
            bitcoin::Address::p2tr(&verify_secp, internal_xonly, Some(fake_merkle), Network::Bitcoin);
        let script_path_spk = script_path_addr.script_pubkey();
        assert!(crate::sign::classify(script_path_spk.as_script(), &key).is_none());
        let sp_tx = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![TxInJson {
                outpoint_tx_id:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(script_path_spk.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            }],
            out: vec![TxOutJson {
                amount: 49_000,
                script_pub_key: encode_hex(spk.as_bytes()),
            }],
        };
        let sp_insp = inspect_inputs(&sp_tx, &[key], Network::Bitcoin);
        assert!(matches!(
            sp_insp[0].status,
            InputMatchStatus::MissingKey {
                input_type: InputType::P2tr,
                ..
            }
        ));

        // 8. Testnet4 P2TR derivation, cross-network rejection, and signing
        let k_t4 = LoadedKey::from_secret(sk_bytes, Network::Testnet4).unwrap();
        let addr_t4 = k_t4.p2tr_address().unwrap().to_string();
        assert!(addr_t4.starts_with("tb1p"));
        assert!(address_to_script(&addr_t4, Network::Testnet4).is_ok());
        assert!(address_to_script(&addr_t4, Network::Bitcoin).is_err());
        let spk_t4 = k_t4.p2tr_script();
        let t4_json = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![TxInJson {
                outpoint_tx_id:
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_string(),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(spk_t4.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            }],
            out: vec![TxOutJson {
                amount: 49_500,
                script_pub_key: encode_hex(spk_t4.as_bytes()),
            }],
        };
        let mut t4_tx = t4_json.to_transaction().unwrap();
        let out_t4 = sign_all(&t4_json, &mut t4_tx, &[k_t4], EcdsaSighashType::All).unwrap();
        assert_eq!(out_t4.signed.len(), 1);
        assert_eq!(out_t4.signed[0].address, addr_t4);
        assert_eq!(t4_tx.input[0].witness.nth(0).unwrap().len(), 64);
    }

    #[test]
    fn placeholder_syntax_and_minimaldata() {
        use crate::placeholder::{
            ecdsa_sighash_symbol, format_sig_placeholder, parse_ecdsa_sighash_symbol,
            parse_sig_placeholder, parse_sighash_code_or_symbol,
        };
        use crate::script::{encode_minimal_push, extract_single_push};

        let key = test_key(Network::Bitcoin);
        let pk_hex = key.compressed_pubkey_hex();

        // Symbolic sighash parsing (canonical + aliases + case-insensitive)
        assert_eq!(parse_ecdsa_sighash_symbol("all").unwrap(), EcdsaSighashType::All);
        assert_eq!(parse_ecdsa_sighash_symbol("NONE").unwrap(), EcdsaSighashType::None);
        assert_eq!(parse_ecdsa_sighash_symbol("single").unwrap(), EcdsaSighashType::Single);
        assert_eq!(
            parse_ecdsa_sighash_symbol("allacp").unwrap(),
            EcdsaSighashType::AllPlusAnyoneCanPay
        );
        assert_eq!(
            parse_ecdsa_sighash_symbol("ALL_ACP").unwrap(),
            EcdsaSighashType::AllPlusAnyoneCanPay
        );
        assert_eq!(
            parse_ecdsa_sighash_symbol("noneacp").unwrap(),
            EcdsaSighashType::NonePlusAnyoneCanPay
        );
        assert_eq!(
            parse_ecdsa_sighash_symbol("single|acp").unwrap(),
            EcdsaSighashType::SinglePlusAnyoneCanPay
        );
        assert!(parse_ecdsa_sighash_symbol("default").is_err());
        assert!(parse_ecdsa_sighash_symbol("0x81").is_err());

        assert_eq!(ecdsa_sighash_symbol(EcdsaSighashType::AllPlusAnyoneCanPay), "allacp");
        assert_eq!(parse_sighash_code_or_symbol("default").unwrap(), 0x00);
        assert_eq!(parse_sighash_code_or_symbol("allacp").unwrap(), 0x81);
        assert_eq!(parse_sighash_code_or_symbol("0x82").unwrap(), 0x82);
        assert_eq!(parse_sighash_code_or_symbol("3").unwrap(), 0x03);

        // Placeholder parse + canonical format
        let ph1 = parse_sig_placeholder(&alloc::format!("@sig:{pk_hex}")).unwrap();
        assert_eq!(ph1.pubkey_hex, pk_hex);
        assert_eq!(ph1.sighash, None);
        assert_eq!(ph1.codesep, None);

        let ph2 = parse_sig_placeholder(&alloc::format!("@SIG:{pk_hex}:ALLACP:cs=12")).unwrap();
        assert_eq!(ph2.sighash, Some(EcdsaSighashType::AllPlusAnyoneCanPay));
        assert_eq!(ph2.codesep, Some(12));
        assert_eq!(
            format_sig_placeholder(&pk_hex, ph2.sighash, ph2.codesep),
            alloc::format!("@sig:{pk_hex}:allacp:cs=12")
        );

        // Invalid placeholders rejected
        assert!(parse_sig_placeholder("@sig:").is_err());
        assert!(parse_sig_placeholder("@sig:deadbeef").is_err());
        assert!(parse_sig_placeholder(&alloc::format!("@sig:{pk_hex}:default")).is_err());
        assert!(parse_sig_placeholder(&alloc::format!("@sig:{pk_hex}:all:none")).is_err());

        // BIP62 MINIMALDATA push encoding + single-push extraction
        assert_eq!(encode_minimal_push(&[]), vec![0x00]);
        assert_eq!(encode_minimal_push(&[0x81]), vec![0x4f]);
        assert_eq!(encode_minimal_push(&[0x01]), vec![0x51]);
        assert_eq!(encode_minimal_push(&[0x10]), vec![0x60]);
        assert_eq!(encode_minimal_push(&[0x00]), vec![0x01, 0x00]);
        assert_eq!(encode_minimal_push(&[0x11]), vec![0x01, 0x11]);

        let pushed = bitcoin::ScriptBuf::from_bytes(encode_minimal_push(&[0xab; 34]));
        assert_eq!(extract_single_push(pushed.as_script()), Some(vec![0xab; 34]));
    }

    #[test]
    fn template_p2wsh_p2sh_nested_and_partial_signing() {
        use crate::sign::{collect_non_all_sighashes, sign_partial_json};

        let verify_secp = secp256k1::Secp256k1::verification_only();
        let key_a = LoadedKey::from_secret([0x11; 32], Network::Bitcoin).unwrap();
        let key_b = LoadedKey::from_secret([0x22; 32], Network::Bitcoin).unwrap();
        let key_c = LoadedKey::from_secret([0x33; 32], Network::Bitcoin).unwrap();
        let pk_a = key_a.compressed_pubkey_hex();
        let pk_b = key_b.compressed_pubkey_hex();
        let pk_c = key_c.compressed_pubkey_hex();

        // 1. P2WSH 2-of-3 multisig: OP_2 <pkA> <pkB> <pkC> OP_3 OP_CHECKMULTISIG
        let mut ws_2of3 = vec![0x52]; // OP_2
        ws_2of3.extend(crate::op_push_bytes(&key_a.compressed_pubkey_bytes()));
        ws_2of3.extend(crate::op_push_bytes(&key_b.compressed_pubkey_bytes()));
        ws_2of3.extend(crate::op_push_bytes(&key_c.compressed_pubkey_bytes()));
        ws_2of3.push(0x53); // OP_3
        ws_2of3.push(0xae); // OP_CHECKMULTISIG
        let ws_2of3_script = bitcoin::ScriptBuf::from_bytes(ws_2of3);
        let p2wsh_spk = bitcoin::ScriptBuf::new_p2wsh(&ws_2of3_script.wscript_hash());

        // 2. Legacy P2SH 2-of-2 multisig: OP_2 <pkA> <pkB> OP_2 OP_CHECKMULTISIG
        let mut rs_2of2 = vec![0x52];
        rs_2of2.extend(crate::op_push_bytes(&key_a.compressed_pubkey_bytes()));
        rs_2of2.extend(crate::op_push_bytes(&key_b.compressed_pubkey_bytes()));
        rs_2of2.push(0x52);
        rs_2of2.push(0xae);
        let rs_2of2_script = bitcoin::ScriptBuf::from_bytes(rs_2of2);
        let p2sh_spk = bitcoin::ScriptBuf::new_p2sh(&rs_2of2_script.script_hash());

        // 3. P2SH-P2WSH (auto-derived redeemScript: empty scriptSig & scriptSigItems!)
        let mut ws_htlc = vec![0x63]; // OP_IF
        ws_htlc.extend(crate::op_push_bytes(&key_b.compressed_pubkey_bytes()));
        ws_htlc.push(0xac); // OP_CHECKSIG
        ws_htlc.push(0x67); // OP_ELSE
        ws_htlc.extend(crate::op_push_bytes(&key_c.compressed_pubkey_bytes()));
        ws_htlc.push(0xac); // OP_CHECKSIG
        ws_htlc.push(0x68); // OP_ENDIF
        let ws_htlc_script = bitcoin::ScriptBuf::from_bytes(ws_htlc);
        let p2sh_p2wsh_redeem = bitcoin::ScriptBuf::new_p2wsh(&ws_htlc_script.wscript_hash());
        let p2sh_p2wsh_spk = bitcoin::ScriptBuf::new_p2sh(&p2sh_p2wsh_redeem.script_hash());

        // 4. P2SH-P2WPKH (auto-derived redeemScript)
        let p2sh_p2wpkh_redeem = key_c.p2wpkh_script();
        let p2sh_p2wpkh_spk = bitcoin::ScriptBuf::new_p2sh(&p2sh_p2wpkh_redeem.script_hash());

        // 5. P2TR key-path + Passthrough WITH prevScriptPubKey (tests BIP341 Prevouts::All coexistence!)
        let p2tr_spk = key_a.p2tr_script();
        let op_true_ws = bitcoin::ScriptBuf::from_bytes(vec![0x51]); // OP_TRUE
        let op_true_p2wsh = bitcoin::ScriptBuf::new_p2wsh(&op_true_ws.wscript_hash());

        let tx_json = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![
                // Input #0: P2WSH 2-of-3 with A (default ALL) + C (symbolic allacp)
                TxInJson {
                    outpoint_tx_id:
                        "1111111111111111111111111111111111111111111111111111111111111111"
                            .to_string(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec![
                        String::new(),
                        alloc::format!("@sig:{pk_a}"),
                        alloc::format!("@sig:{pk_c}:allacp"),
                        encode_hex(ws_2of3_script.as_bytes()),
                    ],
                    prev_script_pub_key: Some(encode_hex(p2wsh_spk.as_bytes())),
                    prev_amount: Some(100_000),
                    sighash: None,
                },
                // Input #1: Legacy P2SH 2-of-2 with scriptSigItems
                TxInJson {
                    outpoint_tx_id:
                        "2222222222222222222222222222222222222222222222222222222222222222"
                            .to_string(),
                    outpoint_index: 1,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![
                        String::new(),
                        alloc::format!("@sig:{pk_a}"),
                        alloc::format!("@sig:{pk_b}:noneacp"),
                        encode_hex(rs_2of2_script.as_bytes()),
                    ],
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(p2sh_spk.as_bytes())),
                    prev_amount: Some(50_000),
                    sighash: None,
                },
                // Input #2: P2SH-P2WSH (OP_IF branch = "01", auto-derived redeemScript)
                TxInJson {
                    outpoint_tx_id:
                        "3333333333333333333333333333333333333333333333333333333333333333"
                            .to_string(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec![
                        alloc::format!("@sig:{pk_b}"),
                        "01".to_string(),
                        encode_hex(ws_htlc_script.as_bytes()),
                    ],
                    prev_script_pub_key: Some(encode_hex(p2sh_p2wsh_spk.as_bytes())),
                    prev_amount: Some(40_000),
                    sighash: None,
                },
                // Input #3: P2SH-P2WPKH (auto-derived redeemScript)
                TxInJson {
                    outpoint_tx_id:
                        "4444444444444444444444444444444444444444444444444444444444444444"
                            .to_string(),
                    outpoint_index: 2,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec![alloc::format!("@sig:{pk_c}"), pk_c.clone()],
                    prev_script_pub_key: Some(encode_hex(p2sh_p2wpkh_spk.as_bytes())),
                    prev_amount: Some(30_000),
                    sighash: None,
                },
                // Input #4: P2TR key-path (non-ACP, requires all prevouts!)
                TxInJson {
                    outpoint_tx_id:
                        "5555555555555555555555555555555555555555555555555555555555555555"
                            .to_string(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec![],
                    prev_script_pub_key: Some(encode_hex(p2tr_spk.as_bytes())),
                    prev_amount: Some(25_000),
                    sighash: None,
                },
                // Input #5: Passthrough WITH prevScriptPubKey & prevAmount (satisfies BIP341 Prevouts::All!)
                TxInJson {
                    outpoint_tx_id:
                        "6666666666666666666666666666666666666666666666666666666666666666"
                            .to_string(),
                    outpoint_index: 0,
                    sequence: 0xffff_fffd,
                    script_sig: String::new(),
                    script_sig_items: vec![],
                    witness: vec![encode_hex(op_true_ws.as_bytes())],
                    prev_script_pub_key: Some(encode_hex(op_true_p2wsh.as_bytes())),
                    prev_amount: Some(5_000),
                    sighash: None,
                },
            ],
            out: vec![TxOutJson {
                amount: 245_000,
                script_pub_key: encode_hex(p2tr_spk.as_bytes()),
            }],
        };

        // Check non-ALL sighash detection across template slots
        let non_all = collect_non_all_sighashes(&tx_json).unwrap();
        assert_eq!(non_all, vec![(0, 0x81), (1, 0x82)]);

        // Dry-run with only Key A -> Input #0 & #1 PartialKey, #4 Signable, #5 Satisfied
        let insp_a = inspect_inputs(&tx_json, &[key_a], Network::Bitcoin);
        assert!(matches!(
            insp_a[0].status,
            InputMatchStatus::PartialKey {
                input_type: InputType::P2wsh,
                ..
            }
        ));
        assert!(matches!(
            insp_a[1].status,
            InputMatchStatus::PartialKey {
                input_type: InputType::P2sh,
                ..
            }
        ));
        assert!(matches!(
            insp_a[2].status,
            InputMatchStatus::MissingKey {
                input_type: InputType::P2shP2wsh,
                ..
            }
        ));
        assert!(matches!(
            insp_a[3].status,
            InputMatchStatus::MissingKey {
                input_type: InputType::P2shP2wpkh,
                ..
            }
        ));
        assert!(matches!(
            insp_a[4].status,
            InputMatchStatus::Signable {
                input_type: InputType::P2tr,
                ..
            }
        ));
        assert_eq!(insp_a[5].status, InputMatchStatus::Satisfied);

        // Estimate vsize before signing
        let est = estimate_tx(&tx_json).unwrap();
        assert!(!est.has_unknown_input_weight);

        // Multi-party partial signing: Party A -> Party B -> Party C!
        let key_a = LoadedKey::from_secret([0x11; 32], Network::Bitcoin).unwrap();
        let part_a = sign_partial_json(&tx_json, &[key_a], &[]).unwrap();
        assert!(!part_a.complete);
        assert_eq!(part_a.signed_slots, 3); // #0[1], #1[1], #4(P2TR)
        assert_eq!(part_a.remaining_slots, 4); // #0[2], #1[2], #2[0], #3[0]

        let part_b = sign_partial_json(&part_a.tx_json, &[key_b], &[]).unwrap();
        assert!(!part_b.complete);
        assert_eq!(part_b.signed_slots, 2); // #1[2], #2[0]
        assert_eq!(part_b.remaining_slots, 2); // #0[2], #3[0]

        // Final signer (Party C) uses sign_all directly (just like Pico / CLI!)
        let mut tx = part_b.tx_json.to_transaction().unwrap();
        let out_c = sign_all(&part_b.tx_json, &mut tx, &[key_c], EcdsaSighashType::All).unwrap();
        assert_eq!(out_c.signed.len(), 2); // #0 and #3
        assert_eq!(out_c.kept, vec![1, 2, 4, 5]);
        assert!(out_c.unrecognized.is_empty());

        assert!(crate::verify::audit_transaction(&tx_json, &tx).unwrap().is_empty());
        let keys = [0x11, 0x22, 0x33].map(|b| LoadedKey::from_secret([b; 32], Network::Bitcoin).unwrap());
        let patch = crate::patch::sign_to_patch(&tx_json, &keys, &[]).unwrap().patch;
        let merged = crate::patch::apply_sig_patch(&tx_json, &patch).unwrap();
        assert_eq!(merged.tx_json.to_transaction().unwrap(), tx);

        // Verify ALL signatures in the final transaction cryptographically!
        let key_a = LoadedKey::from_secret([0x11; 32], Network::Bitcoin).unwrap();
        let key_b = LoadedKey::from_secret([0x22; 32], Network::Bitcoin).unwrap();
        let key_c = LoadedKey::from_secret([0x33; 32], Network::Bitcoin).unwrap();

        let mut cache = SighashCache::new(&tx);

        // Input #0 (P2WSH): sigA (ALL) + sigC (ALL|ACP)
        let w0: alloc::vec::Vec<&[u8]> = tx.input[0].witness.iter().collect();
        assert_eq!(w0.len(), 4);
        assert!(w0[0].is_empty());
        assert_eq!(w0[3], ws_2of3_script.as_bytes());
        assert_eq!(*w0[1].last().unwrap(), 0x01);
        assert_eq!(*w0[2].last().unwrap(), 0x81);
        let sh0_a = cache
            .p2wsh_signature_hash(0, ws_2of3_script.as_script(), Amount::from_sat(100_000), EcdsaSighashType::All)
            .unwrap();
        let sig0_a = secp256k1::ecdsa::Signature::from_der(&w0[1][..w0[1].len() - 1]).unwrap();
        verify_secp
            .verify_ecdsa(&Message::from_digest(sh0_a.to_byte_array()), &sig0_a, &key_a.public.inner)
            .unwrap();
        let sh0_c = cache
            .p2wsh_signature_hash(
                0,
                ws_2of3_script.as_script(),
                Amount::from_sat(100_000),
                EcdsaSighashType::AllPlusAnyoneCanPay,
            )
            .unwrap();
        let sig0_c = secp256k1::ecdsa::Signature::from_der(&w0[2][..w0[2].len() - 1]).unwrap();
        verify_secp
            .verify_ecdsa(&Message::from_digest(sh0_c.to_byte_array()), &sig0_c, &key_c.public.inner)
            .unwrap();

        // Input #1 (Legacy P2SH): scriptSig starts with OP_0 (0x00), verify both ECDSA sigs
        let ss1 = tx.input[1].script_sig.as_bytes();
        assert_eq!(ss1[0], 0x00); // OP_0 NULLDUMMY
        let mut cursor = 1usize;
        let len1_a = ss1[cursor] as usize;
        let raw1_a = &ss1[cursor + 1..cursor + 1 + len1_a];
        cursor += 1 + len1_a;
        let len1_b = ss1[cursor] as usize;
        let raw1_b = &ss1[cursor + 1..cursor + 1 + len1_b];
        assert_eq!(*raw1_a.last().unwrap(), 0x01);
        assert_eq!(*raw1_b.last().unwrap(), 0x82);
        let sh1_a = cache.legacy_signature_hash(1, rs_2of2_script.as_script(), 0x01).unwrap();
        let sig1_a = secp256k1::ecdsa::Signature::from_der(&raw1_a[..raw1_a.len() - 1]).unwrap();
        verify_secp
            .verify_ecdsa(&Message::from_digest(sh1_a.to_byte_array()), &sig1_a, &key_a.public.inner)
            .unwrap();
        let sh1_b = cache.legacy_signature_hash(1, rs_2of2_script.as_script(), 0x82).unwrap();
        let sig1_b = secp256k1::ecdsa::Signature::from_der(&raw1_b[..raw1_b.len() - 1]).unwrap();
        verify_secp
            .verify_ecdsa(&Message::from_digest(sh1_b.to_byte_array()), &sig1_b, &key_b.public.inner)
            .unwrap();

        // Input #2 (P2SH-P2WSH): scriptSig is 35B push of 0020<sha256(ws)>
        assert_eq!(tx.input[2].script_sig.len(), 35);
        assert_eq!(tx.input[2].script_sig.as_bytes()[0], 0x22);
        assert_eq!(&tx.input[2].script_sig.as_bytes()[1..], p2sh_p2wsh_redeem.as_bytes());
        let w2: alloc::vec::Vec<&[u8]> = tx.input[2].witness.iter().collect();
        assert_eq!(w2.len(), 3);
        assert_eq!(w2[1], &[0x01]);
        let sh2_b = cache
            .p2wsh_signature_hash(2, ws_htlc_script.as_script(), Amount::from_sat(40_000), EcdsaSighashType::All)
            .unwrap();
        let sig2_b = secp256k1::ecdsa::Signature::from_der(&w2[0][..w2[0].len() - 1]).unwrap();
        verify_secp
            .verify_ecdsa(&Message::from_digest(sh2_b.to_byte_array()), &sig2_b, &key_b.public.inner)
            .unwrap();

        // Input #3 (P2SH-P2WPKH): scriptSig is 23B push of 0014<hash160(pk)>
        assert_eq!(tx.input[3].script_sig.len(), 23);
        assert_eq!(tx.input[3].script_sig.as_bytes()[0], 0x16);
        assert_eq!(&tx.input[3].script_sig.as_bytes()[1..], p2sh_p2wpkh_redeem.as_bytes());
        let w3: alloc::vec::Vec<&[u8]> = tx.input[3].witness.iter().collect();
        assert_eq!(w3.len(), 2);
        let sh3_c = cache
            .p2wpkh_signature_hash(3, p2sh_p2wpkh_redeem.as_script(), Amount::from_sat(30_000), EcdsaSighashType::All)
            .unwrap();
        let sig3_c = secp256k1::ecdsa::Signature::from_der(&w3[0][..w3[0].len() - 1]).unwrap();
        verify_secp
            .verify_ecdsa(&Message::from_digest(sh3_c.to_byte_array()), &sig3_c, &key_c.public.inner)
            .unwrap();

        // Input #4 (P2TR key-path): Schnorr verified against ALL 6 prevouts!
        let prevouts = [
            bitcoin::TxOut { value: Amount::from_sat(100_000), script_pubkey: p2wsh_spk.clone() },
            bitcoin::TxOut { value: Amount::from_sat(50_000), script_pubkey: p2sh_spk.clone() },
            bitcoin::TxOut { value: Amount::from_sat(40_000), script_pubkey: p2sh_p2wsh_spk.clone() },
            bitcoin::TxOut { value: Amount::from_sat(30_000), script_pubkey: p2sh_p2wpkh_spk.clone() },
            bitcoin::TxOut { value: Amount::from_sat(25_000), script_pubkey: p2tr_spk.clone() },
            bitcoin::TxOut { value: Amount::from_sat(5_000), script_pubkey: op_true_p2wsh.clone() },
        ];
        let sh4 = cache
            .taproot_key_spend_signature_hash(
                4,
                &bitcoin::sighash::Prevouts::All(&prevouts),
                bitcoin::sighash::TapSighashType::Default,
            )
            .unwrap();
        let sig4 = secp256k1::schnorr::Signature::from_slice(tx.input[4].witness.nth(0).unwrap()).unwrap();
        verify_secp
            .verify_schnorr(
                &sig4,
                &Message::from_digest(sh4.to_byte_array()),
                &key_a.p2tr_tweaked_pubkey().to_x_only_public_key(),
            )
            .unwrap();

        // Input #5 (Passthrough): witness preserved untouched
        assert_eq!(tx.input[5].witness.nth(0).unwrap(), op_true_ws.as_bytes());

        // Verify vsize estimation accuracy across all 6 mixed inputs
        let decoded = decode_tx_hex(&encode_hex(&serialize(&tx)), Network::Bitcoin).unwrap();
        assert!(
            (est.vsize as i64 - decoded.vsize as i64).abs() <= 6,
            "estimated vsize {} too far from actual {}",
            est.vsize,
            decoded.vsize
        );

        // Also check single-shot sign_all with all 3 keys produces identical tx!
        let mut tx_oneshot = tx_json.to_transaction().unwrap();
        let out_all = sign_all(&tx_json, &mut tx_oneshot, &[key_a, key_b, key_c], EcdsaSighashType::All).unwrap();
        assert_eq!(out_all.signed.len(), 5);
        assert_eq!(out_all.kept, vec![5]);
        assert_eq!(serialize(&tx), serialize(&tx_oneshot));
    }

    #[test]
    fn template_rejects_bare_script_p2tr_and_mismatches() {
        let key = test_key(Network::Bitcoin);
        let pk_hex = key.compressed_pubkey_hex();
        let uncomp_hex = encode_hex(&key.uncompressed_pubkey_bytes());

        // 1. Bare P2PK with @sig MUST be rejected
        let p2pk_spk = bitcoin::ScriptBuf::new_p2pk(&key.public);
        let bare_json = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![TxInJson {
                outpoint_tx_id:
                    "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![alloc::format!("@sig:{pk_hex}")],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(p2pk_spk.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            }],
            out: vec![TxOutJson {
                amount: 49_000,
                script_pub_key: encode_hex(key.p2wpkh_script().as_bytes()),
            }],
        };
        assert!(crate::sign::validate_tx_sighashes(&bare_json).is_err());

        // 2. P2TR script-path with @sig MUST be rejected
        let p2tr_script_json = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![TxInJson {
                outpoint_tx_id:
                    "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    alloc::format!("@sig:{pk_hex}"),
                    "51".to_string(),
                    "c0".to_string(),
                ],
                prev_script_pub_key: Some(encode_hex(key.p2tr_script().as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            }],
            out: vec![TxOutJson {
                amount: 49_000,
                script_pub_key: encode_hex(key.p2wpkh_script().as_bytes()),
            }],
        };
        assert!(crate::sign::validate_tx_sighashes(&p2tr_script_json).is_err());

        // 3. P2WSH witnessScript SHA256 mismatch MUST be rejected
        let ws = bitcoin::ScriptBuf::from_bytes(vec![0x51]);
        let wrong_ws = bitcoin::ScriptBuf::from_bytes(vec![0x52]);
        let p2wsh_spk = bitcoin::ScriptBuf::new_p2wsh(&ws.wscript_hash());
        let bad_p2wsh = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![TxInJson {
                outpoint_tx_id:
                    "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    alloc::format!("@sig:{pk_hex}"),
                    encode_hex(wrong_ws.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(p2wsh_spk.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            }],
            out: vec![TxOutJson {
                amount: 49_000,
                script_pub_key: encode_hex(key.p2wpkh_script().as_bytes()),
            }],
        };
        assert!(crate::sign::validate_tx_sighashes(&bad_p2wsh).is_err());

        // 4. P2WSH with 65-byte uncompressed pubkey MUST be rejected (BIP143 standardness)
        let uncomp_p2wsh = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![TxInJson {
                outpoint_tx_id:
                    "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    alloc::format!("@sig:{uncomp_hex}"),
                    encode_hex(ws.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(p2wsh_spk.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            }],
            out: vec![TxOutJson {
                amount: 49_000,
                script_pub_key: encode_hex(key.p2wpkh_script().as_bytes()),
            }],
        };
        assert!(crate::sign::validate_tx_sighashes(&uncomp_p2wsh).is_err());

        // 5. P2SH redeemScript HASH160 mismatch MUST be rejected
        let p2sh_spk = bitcoin::ScriptBuf::new_p2sh(&ws.script_hash());
        let bad_p2sh = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![TxInJson {
                outpoint_tx_id:
                    "1111111111111111111111111111111111111111111111111111111111111111".to_string(),
                outpoint_index: 0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![
                    alloc::format!("@sig:{pk_hex}"),
                    encode_hex(wrong_ws.as_bytes()),
                ],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(p2sh_spk.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            }],
            out: vec![TxOutJson {
                amount: 49_000,
                script_pub_key: encode_hex(key.p2wpkh_script().as_bytes()),
            }],
        };
        assert!(crate::sign::validate_tx_sighashes(&bad_p2sh).is_err());
    }
}
