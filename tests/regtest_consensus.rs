//! Independent Bitcoin Core (`bitcoind -regtest`) consensus & script-execution matrix.
//!
//! Every scenario funds real UTXOs on an ephemeral local regtest node, signs spends with
//! `btcsigner-core` (`sign_all`, `sign_all_with_sighash_codes`, `sign_partial_json`, and
//! parallel/sequential `BTCP1` patches), audits the result against the original draft,
//! and verifies acceptance via Bitcoin Core's `testmempoolaccept`, `sendrawtransaction`,
//! and real block mining (`generatetoaddress`).

use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use bitcoin::consensus::encode::serialize;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Address, EcdsaSighashType, Network, PrivateKey, ScriptBuf};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use btcsigner_core::key::LoadedKey;
use btcsigner_core::model::{TxInJson, TxJson, TxOutJson};
use btcsigner_core::patch::{SigPatch, apply_sig_patch, sign_to_patch};
use btcsigner_core::script::{P2A_SCRIPT_BYTES, build_op_return, op_push_bytes};
use btcsigner_core::sign::{sign_all, sign_all_with_sighash_codes, sign_partial_json};
use btcsigner_core::verify::audit_transaction;
use btcsigner_core::{encode_hex, parse_hex};

const RPC_USER: &str = "test";
const RPC_PASS: &str = "test";
// Base64("test:test")
const RPC_AUTH_HEADER: &str = "Basic dGVzdDp0ZXN0";

struct RegtestNode {
    child: Child,
    datadir: PathBuf,
    rpc_url: String,
    agent: ureq::Agent,
    miner: String,
}

impl RegtestNode {
    fn start() -> Option<Self> {
        let bitcoind = Command::new("bitcoind")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .ok()?;
        if !bitcoind.success() {
            return None;
        }

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        let port = listener.local_addr().unwrap().port();
        drop(listener);

        let datadir = std::env::temp_dir().join(format!(
            "btcsigner-regtest-{}-{}",
            std::process::id(),
            port
        ));
        let _ = fs::remove_dir_all(&datadir);
        fs::create_dir_all(&datadir).expect("create regtest datadir");

        let child = Command::new("bitcoind")
            .args([
                "-regtest",
                "-noconf",
                "-server=1",
                "-listen=0",
                "-connect=0",
                "-txindex=1",
                "-fallbackfee=0.0001",
                "-printtoconsole=0",
                &format!("-datadir={}", datadir.display()),
                "-rpcbind=127.0.0.1",
                "-rpcallowip=127.0.0.1",
                &format!("-rpcport={port}"),
                &format!("-rpcuser={RPC_USER}"),
                &format!("-rpcpassword={RPC_PASS}"),
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn bitcoind");

        let agent = ureq::Agent::config_builder()
            .proxy(None)
            .http_status_as_error(false)
            .build()
            .into();

        let mut node = Self {
            child,
            datadir,
            rpc_url: format!("http://127.0.0.1:{port}/"),
            agent,
            miner: String::new(),
        };

        let deadline = Instant::now() + Duration::from_secs(20);
        let mut last_err = String::new();
        while Instant::now() < deadline {
            match node.rpc_raw("getblockchaininfo", json!([])) {
                Ok(_) => {
                    node.rpc("createwallet", json!(["test"]));
                    node.miner = node
                        .rpc("getnewaddress", json!([]))
                        .as_str()
                        .unwrap()
                        .to_string();
                    // 105 blocks so coinbase rewards are mature and block height > 100.
                    node.mine(105);
                    return Some(node);
                }
                Err(e) => last_err = e,
            }
            thread::sleep(Duration::from_millis(100));
        }
        panic!("bitcoind -regtest did not become ready within 20s: {last_err}");
    }

    fn rpc_raw(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({
            "jsonrpc": "1.0",
            "id": "btcsigner-test",
            "method": method,
            "params": params,
        })
        .to_string();
        let mut resp = self
            .agent
            .post(&self.rpc_url)
            .header("Authorization", RPC_AUTH_HEADER)
            .header("Content-Type", "application/json")
            .send(body)
            .map_err(|e| format!("RPC {method} HTTP error: {e}"))?;
        let text = resp
            .body_mut()
            .read_to_string()
            .map_err(|e| format!("RPC {method} read error: {e}"))?;
        let val: Value = serde_json::from_str(&text)
            .map_err(|e| format!("RPC {method} JSON error: {e} (body={text})"))?;
        if !val["error"].is_null() {
            return Err(format!("RPC {method} error: {}", val["error"]));
        }
        Ok(val["result"].clone())
    }

    fn rpc(&self, method: &str, params: Value) -> Value {
        self.rpc_raw(method, params)
            .unwrap_or_else(|e| panic!("{e}"))
    }

    fn mine(&self, blocks: u64) {
        self.rpc("generatetoaddress", json!([blocks, self.miner]));
    }

    fn height(&self) -> u64 {
        self.rpc("getblockchaininfo", json!([]))["blocks"]
            .as_u64()
            .unwrap()
    }

    fn mediantime(&self) -> u64 {
        self.rpc("getblockchaininfo", json!([]))["mediantime"]
            .as_u64()
            .unwrap()
    }

    fn fund_script(&self, spk: &ScriptBuf, sats: u64) -> (String, u32) {
        let addr = Address::from_script(spk.as_script(), Network::Regtest)
            .expect("script must have regtest address")
            .to_string();
        let btc = format!("{:.8}", sats as f64 / 100_000_000.0);
        let txid = self
            .rpc("sendtoaddress", json!([addr, btc]))
            .as_str()
            .unwrap()
            .to_string();
        let tx = self.rpc("getrawtransaction", json!([txid, true]));
        let spk_hex = encode_hex(spk.as_bytes());
        let vout = tx["vout"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["scriptPubKey"]["hex"].as_str() == Some(spk_hex.as_str()))
            .expect("funded output not found")["n"]
            .as_u64()
            .unwrap() as u32;
        (txid, vout)
    }

    fn test_mempool_accept(&self, raw_hex: &str) -> Value {
        let res = self.rpc("testmempoolaccept", json!([[raw_hex]]));
        res.as_array().unwrap()[0].clone()
    }

    fn assert_accepted(&self, label: &str, raw_hex: &str) {
        let entry = self.test_mempool_accept(raw_hex);
        assert_eq!(
            entry["allowed"].as_bool(),
            Some(true),
            "{label}: Bitcoin Core rejected transaction: {entry}"
        );
    }

    fn assert_rejected(&self, label: &str, raw_hex: &str) {
        let entry = self.test_mempool_accept(raw_hex);
        assert_eq!(
            entry["allowed"].as_bool(),
            Some(false),
            "{label}: Bitcoin Core unexpectedly accepted transaction: {entry}"
        );
    }

    fn broadcast_and_mine(&self, label: &str, raw_hex: &str) -> String {
        self.assert_accepted(label, raw_hex);
        let txid = self
            .rpc("sendrawtransaction", json!([raw_hex]))
            .as_str()
            .unwrap()
            .to_string();
        self.mine(1);
        let info = self.rpc("getrawtransaction", json!([txid, true]));
        assert!(
            info["confirmations"].as_u64().unwrap_or(0) >= 1,
            "{label}: transaction was not confirmed in block"
        );
        txid
    }
}

impl Drop for RegtestNode {
    fn drop(&mut self) {
        let _ = self.rpc_raw("stop", json!([]));
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.datadir);
    }
}

fn key(seed: u8) -> LoadedKey {
    LoadedKey::from_secret([seed; 32], Network::Regtest).unwrap()
}

fn uncompressed_key(seed: u8) -> LoadedKey {
    let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
    let privkey = PrivateKey::new_uncompressed(sk, Network::Regtest);
    LoadedKey::from_wif_network(&privkey.to_wif(), Network::Regtest).unwrap()
}

fn std_input(
    txid: String,
    vout: u32,
    spk: &ScriptBuf,
    amount: u64,
    sighash: Option<u32>,
) -> TxInJson {
    TxInJson {
        outpoint_tx_id: txid,
        outpoint_index: vout,
        sequence: 0xffff_fffd,
        script_sig: String::new(),
        script_sig_items: vec![],
        witness: vec![],
        prev_script_pub_key: Some(encode_hex(spk.as_bytes())),
        prev_amount: Some(amount),
        sighash,
    }
}

fn tx_out(amount: u64, spk: &ScriptBuf) -> TxOutJson {
    TxOutJson {
        amount,
        script_pub_key: encode_hex(spk.as_bytes()),
    }
}

/// Encode a minimal CScriptNum push for non-negative integers (CLTV / CSV / small constants).
fn push_script_num(n: u64) -> Vec<u8> {
    if n == 0 {
        return vec![0x00];
    }
    if n <= 16 {
        return vec![0x50 + n as u8];
    }
    let mut bytes = Vec::new();
    let mut v = n;
    while v > 0 {
        bytes.push((v & 0xff) as u8);
        v >>= 8;
    }
    if bytes.last().unwrap() & 0x80 != 0 {
        bytes.push(0x00);
    }
    op_push_bytes(&bytes)
}

fn multisig_script(m: u8, pubkeys: &[Vec<u8>]) -> ScriptBuf {
    assert!((1..=16).contains(&m));
    assert!((1..=16).contains(&pubkeys.len()));
    let mut s = vec![0x50 + m];
    for pk in pubkeys {
        s.extend(op_push_bytes(pk));
    }
    s.push(0x50 + pubkeys.len() as u8);
    s.push(0xae); // OP_CHECKMULTISIG
    ScriptBuf::from_bytes(s)
}

fn sign_and_audit(draft: &TxJson, keys: &[LoadedKey]) -> (bitcoin::Transaction, String) {
    let mut tx = draft.to_transaction().unwrap();
    let outcome = sign_all(draft, &mut tx, keys, EcdsaSighashType::All).unwrap();
    assert!(
        outcome.unrecognized.is_empty(),
        "unrecognized inputs: {:?}",
        outcome.unrecognized
    );
    let issues = audit_transaction(draft, &tx).unwrap();
    assert!(issues.is_empty(), "audit failed: {issues:?}");
    let hex = encode_hex(&serialize(&tx));
    (tx, hex)
}

// -----------------------------------------------------------------------------
// 1. Standard spends, duplicate same-address UTXOs, all output types & bit-flip rejections
// -----------------------------------------------------------------------------
fn scenario_standard_spends_and_all_output_types(node: &RegtestNode) {
    let ka = key(0x11);
    let kb = key(0x22);
    let ku = uncompressed_key(0x44);

    let p2wpkh = ka.p2wpkh_script();
    let p2pkh_c = ka.p2pkh_script();
    let p2pkh_u = ku.p2pkh_script();
    let p2tr = ka.p2tr_script();
    let p2sh = ScriptBuf::new_p2sh(&ScriptBuf::from_bytes(vec![0x51]).script_hash());
    let p2wsh = ScriptBuf::new_p2wsh(&ScriptBuf::from_bytes(vec![0x51]).wscript_hash());
    let p2a = ScriptBuf::from_bytes(P2A_SCRIPT_BYTES.to_vec());

    // Two distinct UTXOs with the exact same P2WPKH scriptPubKey + P2PKH(c) + P2PKH(u) + P2TR(DEFAULT) + P2TR(ALL)
    let (t0, v0) = node.fund_script(&p2wpkh, 100_000);
    let (t1, v1) = node.fund_script(&p2wpkh, 100_000);
    let (t2, v2) = node.fund_script(&p2pkh_c, 100_000);
    let (t3, v3) = node.fund_script(&p2pkh_u, 100_000);
    let (t4, v4) = node.fund_script(&p2tr, 100_000);
    let (t5, v5) = node.fund_script(&p2tr, 100_000);
    node.mine(1);

    let draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![
            std_input(t0, v0, &p2wpkh, 100_000, None),
            std_input(t1, v1, &p2wpkh, 100_000, None),
            std_input(t2, v2, &p2pkh_c, 100_000, None),
            std_input(t3, v3, &p2pkh_u, 100_000, None),
            std_input(t4, v4, &p2tr, 100_000, None),       // Taproot DEFAULT (64B)
            std_input(t5, v5, &p2tr, 100_000, Some(0x01)), // Taproot ALL (65B)
        ],
        // Every standard Bitcoin output type in one transaction!
        out: vec![
            tx_out(100_000, &p2wpkh),
            tx_out(100_000, &p2pkh_c),
            tx_out(100_000, &p2pkh_u),
            tx_out(100_000, &p2sh),
            tx_out(100_000, &p2wsh),
            tx_out(95_000, &kb.p2tr_script()),
            tx_out(240, &p2a),
            tx_out(0, &build_op_return(b"all-output-types-regtest")),
        ],
    };

    let (tx, hex) = sign_and_audit(&draft, &[key(0x11), uncompressed_key(0x44)]);
    assert_eq!(tx.input[4].witness.nth(0).unwrap().len(), 64);
    assert_eq!(tx.input[5].witness.nth(0).unwrap().len(), 65);

    // Negative checks: flipping 1 bit in P2WPKH, P2PKH(u), or P2TR signature must be rejected.
    let mut bad_w = tx.clone();
    let mut w0: Vec<Vec<u8>> = bad_w.input[0].witness.iter().map(|b| b.to_vec()).collect();
    w0[0][8] ^= 0x01;
    bad_w.input[0].witness = bitcoin::Witness::from_slice(&w0);
    node.assert_rejected("tampered P2WPKH sig", &encode_hex(&serialize(&bad_w)));

    let mut bad_u = tx.clone();
    let mut ss = bad_u.input[3].script_sig.as_bytes().to_vec();
    ss[8] ^= 0x01;
    bad_u.input[3].script_sig = ScriptBuf::from_bytes(ss);
    node.assert_rejected("tampered uncompressed P2PKH sig", &encode_hex(&serialize(&bad_u)));

    let mut bad_tr = tx.clone();
    let mut tr_sig = bad_tr.input[4].witness.nth(0).unwrap().to_vec();
    tr_sig[0] ^= 0x01;
    bad_tr.input[4].witness = bitcoin::Witness::from_slice(&[tr_sig]);
    node.assert_rejected("tampered P2TR sig", &encode_hex(&serialize(&bad_tr)));

    node.broadcast_and_mine("standard spends + all output types", &hex);
}

// -----------------------------------------------------------------------------
// 2. All SigHash flags, mixed per-input SigHash in one tx, and SIGHASH_SINGLE boundary
// -----------------------------------------------------------------------------
fn scenario_sighash_matrix_mixed_and_single_boundary(node: &RegtestNode) {
    let ka = key(0x11);
    let p2wpkh = ka.p2wpkh_script();
    let p2pkh = ka.p2pkh_script();
    let p2tr = ka.p2tr_script();

    let (w_tx, w_v) = node.fund_script(&p2wpkh, 100_000);
    let (l_tx, l_v) = node.fund_script(&p2pkh, 100_000);
    let (t_tx, t_v) = node.fund_script(&p2tr, 100_000);
    node.mine(1);

    // Every ECDSA & Taproot sighash code individually across P2WPKH + P2PKH + P2TR.
    for code in [0x01u32, 0x02, 0x03, 0x81, 0x82, 0x83] {
        let draft = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![
                std_input(w_tx.clone(), w_v, &p2wpkh, 100_000, Some(code)),
                std_input(l_tx.clone(), l_v, &p2pkh, 100_000, Some(code)),
                std_input(t_tx.clone(), t_v, &p2tr, 100_000, Some(code)),
            ],
            out: vec![
                tx_out(90_000, &p2wpkh),
                tx_out(90_000, &p2wpkh),
                tx_out(118_000, &p2wpkh),
            ],
        };
        let mut tx = draft.to_transaction().unwrap();
        let res = sign_all_with_sighash_codes(&draft, &mut tx, &[key(0x11)], &[code, code, code])
            .unwrap();
        assert_eq!(res.signed.len(), 3);
        assert!(audit_transaction(&draft, &tx).unwrap().is_empty());
        node.assert_accepted(
            &format!("uniform sighash 0x{code:02x}"),
            &encode_hex(&serialize(&tx)),
        );
    }

    // SIGHASH_SINGLE boundary when input_index >= outputs.len():
    // - Legacy P2PKH & SegWit v0 P2WPKH commit to the famous 0x000...001 hash and Bitcoin Core ACCEPTS.
    for code in [0x03u32, 0x83] {
        let single_oob = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![
                std_input(w_tx.clone(), w_v, &p2wpkh, 100_000, Some(code)),
                std_input(l_tx.clone(), l_v, &p2pkh, 100_000, Some(code)),
            ],
            // Only 1 output -> input #1 has no matching output at index 1!
            out: vec![tx_out(198_000, &p2wpkh)],
        };
        let (_, hex) = sign_and_audit(&single_oob, &[key(0x11)]);
        node.assert_accepted(&format!("ECDSA SIGHASH_SINGLE oob 0x{code:02x}"), &hex);
    }

    // - Taproot BIP341 forbids SIGHASH_SINGLE when input_index >= outputs.len(): signer must refuse.
    let taproot_single_oob = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![
            std_input(w_tx.clone(), w_v, &p2wpkh, 100_000, Some(0x01)),
            std_input(t_tx.clone(), t_v, &p2tr, 100_000, Some(0x03)),
        ],
        out: vec![tx_out(198_000, &p2wpkh)],
    };
    let mut tx_err = taproot_single_oob.to_transaction().unwrap();
    assert!(sign_all(&taproot_single_oob, &mut tx_err, &[key(0x11)], EcdsaSighashType::All).is_err());

    // Mixed per-input sighashes all in ONE mined transaction (all 7 distinct codes!).
    let mut funded = Vec::new();
    let specs = [
        (&p2wpkh, Some(0x01u32)),
        (&p2pkh, Some(0x02)),
        (&p2tr, Some(0x03)),
        (&p2wpkh, Some(0x81)),
        (&p2pkh, Some(0x82)),
        (&p2tr, Some(0x83)),
        (&p2tr, None), // DEFAULT 0x00
    ];
    for (spk, sh) in specs {
        let (txid, vout) = node.fund_script(spk, 50_000);
        funded.push((txid, vout, spk, sh));
    }
    node.mine(1);

    let mixed_sh = TxJson {
        version: 2,
        lock_time: 0,
        input: funded
            .into_iter()
            .map(|(txid, vout, spk, sh)| std_input(txid, vout, spk, 50_000, sh))
            .collect(),
        // 6 outputs so input #2 (SINGLE) and input #5 (SINGLE|ACP) both have matching outputs.
        out: vec![
            tx_out(50_000, &p2wpkh),
            tx_out(50_000, &p2wpkh),
            tx_out(50_000, &p2wpkh),
            tx_out(50_000, &p2wpkh),
            tx_out(50_000, &p2wpkh),
            tx_out(96_000, &p2wpkh),
        ],
    };
    let (_, mixed_hex) = sign_and_audit(&mixed_sh, &[key(0x11)]);
    node.broadcast_and_mine("all 7 sighash types mixed in one tx", &mixed_hex);
}

// -----------------------------------------------------------------------------
// 3. Uncompressed WIF in Legacy P2SH multisig (mixed compressed + uncompressed pubkeys)
// -----------------------------------------------------------------------------
fn scenario_uncompressed_key_in_legacy_p2sh(node: &RegtestNode) {
    let ku = uncompressed_key(0x44);
    let ka = key(0x11);
    assert!(!ku.compressed);
    assert_eq!(ku.pubkey_bytes().len(), 65);

    let rs = multisig_script(2, &[ku.pubkey_bytes(), ka.compressed_pubkey_bytes()]);
    let p2sh_spk = ScriptBuf::new_p2sh(&rs.script_hash());
    let (u0, n0) = node.fund_script(&p2sh_spk, 100_000);
    node.mine(1);

    let draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![TxInJson {
            outpoint_tx_id: u0,
            outpoint_index: n0,
            sequence: 0xffff_fffd,
            script_sig: String::new(),
            script_sig_items: vec![
                String::new(),
                format!("@sig:{}", ku.pubkey_hex()),
                format!("@sig:{}:allacp", ka.compressed_pubkey_hex()),
                encode_hex(rs.as_bytes()),
            ],
            witness: vec![],
            prev_script_pub_key: Some(encode_hex(p2sh_spk.as_bytes())),
            prev_amount: Some(100_000),
            sighash: None,
        }],
        out: vec![tx_out(98_000, &ka.p2wpkh_script())],
    };

    // Parallel BTCP1 merge: compressed key signs first, uncompressed key signs second.
    let pa = sign_to_patch(&draft, &[key(0x11)], &[])
        .unwrap()
        .patch
        .encode_text()
        .unwrap();
    let pu = sign_to_patch(&draft, &[uncompressed_key(0x44)], &[])
        .unwrap()
        .patch
        .encode_text()
        .unwrap();
    let m1 = apply_sig_patch(&draft, &SigPatch::decode_text(&pa).unwrap()).unwrap();
    assert!(!m1.complete);
    let m2 = apply_sig_patch(&m1.tx_json, &SigPatch::decode_text(&pu).unwrap()).unwrap();
    assert!(m2.complete);
    let hex = m2.signed_hex.unwrap();
    let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&parse_hex(&hex).unwrap()).unwrap();
    assert!(audit_transaction(&draft, &tx).unwrap().is_empty());

    node.broadcast_and_mine("legacy P2SH with uncompressed 65B + compressed 33B pubkey", &hex);
}

// -----------------------------------------------------------------------------
// 4. Large scripts crossing OP_PUSHDATA1 (>75B) and OP_PUSHDATA2 (>255B) boundaries
// -----------------------------------------------------------------------------
fn scenario_large_scripts_pushdata1_and_pushdata2(node: &RegtestNode) {
    let keys: Vec<LoadedKey> = (1u8..=8).map(|i| key(0x50 + i)).collect();
    let pks: Vec<Vec<u8>> = keys.iter().map(|k| k.compressed_pubkey_bytes()).collect();
    let pk_hexes: Vec<String> = keys.iter().map(|k| k.compressed_pubkey_hex()).collect();

    // (a) 3-of-5 P2SH multisig: 173 bytes (> 75 B => OP_PUSHDATA1 in scriptSig!)
    let rs_3of5 = multisig_script(3, &pks[..5]);
    assert!(rs_3of5.len() > 75 && rs_3of5.len() <= 255);
    let p2sh_pd1 = ScriptBuf::new_p2sh(&rs_3of5.script_hash());

    // (b) 3-of-5 P2WSH multisig: 173 bytes
    let p2wsh_pd1 = ScriptBuf::new_p2wsh(&rs_3of5.wscript_hash());

    // (c) >255B Legacy P2SH redeemScript (OP_PUSHDATA2 in scriptSig! Keep <= 520B P2SH limit):
    //     <300 bytes> OP_DROP <pk0> OP_CHECKSIG => 3 + 300 + 1 + 34 + 1 = 339 bytes
    let mut rs_big = op_push_bytes(&[0x42; 300]);
    rs_big.push(0x75); // OP_DROP
    rs_big.extend(op_push_bytes(&pks[0]));
    rs_big.push(0xac); // OP_CHECKSIG
    let rs_big = ScriptBuf::from_bytes(rs_big);
    assert!(rs_big.len() > 255 && rs_big.len() <= 520);
    let p2sh_pd2 = ScriptBuf::new_p2sh(&rs_big.script_hash());

    // (d) >255B P2WSH 5-of-8 multisig: 1 + 8*34 + 2 = 275 bytes (>255B varint in witness!)
    let ws_5of8 = multisig_script(5, &pks);
    assert!(ws_5of8.len() > 255);
    let p2wsh_pd2 = ScriptBuf::new_p2wsh(&ws_5of8.wscript_hash());

    let (u0, n0) = node.fund_script(&p2sh_pd1, 100_000);
    let (u1, n1) = node.fund_script(&p2wsh_pd1, 100_000);
    let (u2, n2) = node.fund_script(&p2sh_pd2, 100_000);
    let (u3, n3) = node.fund_script(&p2wsh_pd2, 100_000);
    node.mine(1);

    let draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![
            // Input #0: P2SH 3-of-5 (signers 0, 2, 4)
            TxInJson {
                outpoint_tx_id: u0,
                outpoint_index: n0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![
                    String::new(),
                    format!("@sig:{}", pk_hexes[0]),
                    format!("@sig:{}", pk_hexes[2]),
                    format!("@sig:{}", pk_hexes[4]),
                    encode_hex(rs_3of5.as_bytes()),
                ],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(p2sh_pd1.as_bytes())),
                prev_amount: Some(100_000),
                sighash: None,
            },
            // Input #1: P2WSH 3-of-5 (signers 1, 3, 4)
            TxInJson {
                outpoint_tx_id: u1,
                outpoint_index: n1,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    String::new(),
                    format!("@sig:{}", pk_hexes[1]),
                    format!("@sig:{}", pk_hexes[3]),
                    format!("@sig:{}", pk_hexes[4]),
                    encode_hex(rs_3of5.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(p2wsh_pd1.as_bytes())),
                prev_amount: Some(100_000),
                sighash: None,
            },
            // Input #2: >255B P2SH (OP_PUSHDATA2)
            TxInJson {
                outpoint_tx_id: u2,
                outpoint_index: n2,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![
                    format!("@sig:{}", pk_hexes[0]),
                    encode_hex(rs_big.as_bytes()),
                ],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(p2sh_pd2.as_bytes())),
                prev_amount: Some(100_000),
                sighash: None,
            },
            // Input #3: >255B P2WSH 5-of-8 multisig (signers 0, 2, 4, 6, 7)
            TxInJson {
                outpoint_tx_id: u3,
                outpoint_index: n3,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    String::new(),
                    format!("@sig:{}", pk_hexes[0]),
                    format!("@sig:{}", pk_hexes[2]),
                    format!("@sig:{}", pk_hexes[4]),
                    format!("@sig:{}", pk_hexes[6]),
                    format!("@sig:{}", pk_hexes[7]),
                    encode_hex(ws_5of8.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(p2wsh_pd2.as_bytes())),
                prev_amount: Some(100_000),
                sighash: None,
            },
        ],
        out: vec![tx_out(390_000, &keys[0].p2wpkh_script())],
    };

    // Merge 7 independent parallel BTCP1 patches in scrambled order.
    let mut cur = draft.clone();
    let mut final_hex = None;
    for signer_idx in [7usize, 4, 2, 0, 6, 3, 1] {
        let p = sign_to_patch(&draft, &[key(0x50 + (signer_idx as u8 + 1))], &[])
            .unwrap()
            .patch
            .encode_text()
            .unwrap();
        let res = apply_sig_patch(&cur, &SigPatch::decode_text(&p).unwrap()).unwrap();
        cur = res.tx_json;
        if res.complete {
            final_hex = res.signed_hex;
        }
    }
    let hex = final_hex.expect("all 7 patches should complete the tx");
    let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&parse_hex(&hex).unwrap()).unwrap();
    assert!(audit_transaction(&draft, &tx).unwrap().is_empty());
    node.broadcast_and_mine("large scripts OP_PUSHDATA1 & OP_PUSHDATA2 (P2SH + P2WSH)", &hex);
}

// -----------------------------------------------------------------------------
// 5. Multiple OP_CODESEPARATOR offsets (P2WSH + P2SH-P2WSH standard, Legacy P2SH consensus)
// -----------------------------------------------------------------------------
fn scenario_multiple_op_codeseparator(node: &RegtestNode) {
    let ka = key(0x11);
    let kb = key(0x22);
    let pk_a = ka.compressed_pubkey_hex();
    let pk_b = kb.compressed_pubkey_hex();

    // P2WSH with TWO OP_CODESEPARATORs:
    //   [0] OP_CODESEPARATOR (0xab)  -> cs1 = 1
    //   [1..35] <33B pkA>
    //   [35] OP_CHECKSIGVERIFY (0xad)
    //   [36] OP_CODESEPARATOR (0xab) -> cs2 = 37
    //   [37..71] <33B pkB>
    //   [71] OP_CHECKSIG (0xac)
    let mut ws = vec![0xab];
    ws.extend(op_push_bytes(&ka.compressed_pubkey_bytes()));
    ws.push(0xad); // OP_CHECKSIGVERIFY
    let cs2 = ws.len() + 1;
    ws.push(0xab); // second OP_CODESEPARATOR
    ws.extend(op_push_bytes(&kb.compressed_pubkey_bytes()));
    ws.push(0xac); // OP_CHECKSIG
    let ws = ScriptBuf::from_bytes(ws);
    let p2wsh_cs = ScriptBuf::new_p2wsh(&ws.wscript_hash());

    // P2SH-P2WSH with OP_CODESEPARATOR (standard in SegWit v0!)
    let mut ws_single = vec![0xab];
    ws_single.extend(op_push_bytes(&ka.compressed_pubkey_bytes()));
    ws_single.push(0xac);
    let ws_single = ScriptBuf::from_bytes(ws_single);
    let p2sh_p2wsh_cs = ScriptBuf::new_p2sh(&ScriptBuf::new_p2wsh(&ws_single.wscript_hash()).script_hash());

    // Legacy P2SH with OP_CODESEPARATOR (consensus-valid via block mining, non-standard under CONST_SCRIPTCODE)
    let p2sh_cs = ScriptBuf::new_p2sh(&ws_single.script_hash());

    let (u0, n0) = node.fund_script(&p2wsh_cs, 100_000);
    let (u1, n1) = node.fund_script(&p2sh_p2wsh_cs, 100_000);
    let (u2, n2) = node.fund_script(&p2sh_cs, 100_000);
    node.mine(1);

    let segwit_cs_draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![
            // Stack top is last item before witnessScript: sigA consumed first by CHECKSIGVERIFY, then sigB by CHECKSIG.
            TxInJson {
                outpoint_tx_id: u0,
                outpoint_index: n0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    format!("@sig:{pk_b}:allacp:cs={cs2}"),
                    format!("@sig:{pk_a}:cs=1"),
                    encode_hex(ws.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(p2wsh_cs.as_bytes())),
                prev_amount: Some(100_000),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: u1,
                outpoint_index: n1,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    format!("@sig:{pk_a}:cs=1"),
                    encode_hex(ws_single.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(p2sh_p2wsh_cs.as_bytes())),
                prev_amount: Some(100_000),
                sighash: None,
            },
        ],
        out: vec![tx_out(198_000, &ka.p2wpkh_script())],
    };

    // Negative check 1: wrong cs offset on second signature (cs=1 instead of cs=37) -> Bitcoin Core REJECTS.
    let mut wrong_cs2 = segwit_cs_draft.clone();
    wrong_cs2.input[0].witness[0] = format!("@sig:{pk_b}:allacp:cs=1");
    let (_, wrong_hex1) = sign_and_audit(&wrong_cs2, &[key(0x11), key(0x22)]);
    node.assert_rejected("wrong 2nd OP_CODESEPARATOR offset", &wrong_hex1);

    // Negative check 2: omitted cs=1 on first signature -> Bitcoin Core REJECTS.
    let mut missing_cs1 = segwit_cs_draft.clone();
    missing_cs1.input[0].witness[1] = format!("@sig:{pk_a}");
    let (_, wrong_hex2) = sign_and_audit(&missing_cs1, &[key(0x11), key(0x22)]);
    node.assert_rejected("omitted 1st OP_CODESEPARATOR offset", &wrong_hex2);

    // Positive check: both P2WSH dual-CODESEPARATOR and P2SH-P2WSH CODESEPARATOR pass standard mempool & mine!
    let (_, ok_hex) = sign_and_audit(&segwit_cs_draft, &[key(0x11), key(0x22)]);
    node.broadcast_and_mine("multi OP_CODESEPARATOR (P2WSH + P2SH-P2WSH)", &ok_hex);

    // Legacy P2SH OP_CODESEPARATOR: non-standard in mempool (CONST_SCRIPTCODE), but consensus-valid in a block!
    let legacy_cs_draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![TxInJson {
            outpoint_tx_id: u2,
            outpoint_index: n2,
            sequence: 0xffff_fffd,
            script_sig: String::new(),
            script_sig_items: vec![
                format!("@sig:{pk_a}:cs=1"),
                encode_hex(ws_single.as_bytes()),
            ],
            witness: vec![],
            prev_script_pub_key: Some(encode_hex(p2sh_cs.as_bytes())),
            prev_amount: Some(100_000),
            sighash: None,
        }],
        out: vec![tx_out(98_000, &ka.p2wpkh_script())],
    };
    let (legacy_tx, legacy_hex) = sign_and_audit(&legacy_cs_draft, &[key(0x11)]);
    let block = node.rpc("generateblock", json!([node.miner, [legacy_hex]]));
    assert!(block["hash"].as_str().is_some(), "generateblock rejected legacy OP_CODESEPARATOR: {block}");
    let info = node.rpc("getrawtransaction", json!([legacy_tx.compute_txid().to_string(), true]));
    assert!(info["confirmations"].as_u64().unwrap_or(0) >= 1);
}

// -----------------------------------------------------------------------------
// 6. Absolute CLTV (block height & Unix timestamp) + BIP68 CSV (block & 512s time)
// -----------------------------------------------------------------------------
fn scenario_timelocks_cltv_and_csv(node: &RegtestNode) {
    let ka = key(0x11);
    let kb = key(0x22);
    let kc = key(0x33);

    let target_height = node.height() + 4;

    // (a) Block-height CLTV: <target_height> OP_CLTV OP_DROP <pkA> OP_CHECKSIG
    let mut ws_cltv_h = push_script_num(target_height);
    ws_cltv_h.extend([0xb1, 0x75]); // OP_CLTV OP_DROP
    ws_cltv_h.extend(op_push_bytes(&ka.compressed_pubkey_bytes()));
    ws_cltv_h.push(0xac);
    let ws_cltv_h = ScriptBuf::from_bytes(ws_cltv_h);
    let spk_cltv_h = ScriptBuf::new_p2wsh(&ws_cltv_h.wscript_hash());

    // (b) Block-relative CSV (3 blocks): <3> OP_CSV OP_DROP <pkC> OP_CHECKSIG
    let mut ws_csv_b = push_script_num(3);
    ws_csv_b.extend([0xb2, 0x75]); // OP_CSV OP_DROP
    ws_csv_b.extend(op_push_bytes(&kc.compressed_pubkey_bytes()));
    ws_csv_b.push(0xac);
    let ws_csv_b = ScriptBuf::from_bytes(ws_csv_b);
    let spk_csv_b = ScriptBuf::new_p2wsh(&ws_csv_b.wscript_hash());

    // (c) Unix-timestamp CLTV: <past_mtp> OP_CLTV OP_DROP <pkB> OP_CHECKSIG (lockTime >= 500_000_000)
    let lock_ts = node.mediantime();
    assert!(lock_ts >= 500_000_000);
    let mut ws_cltv_t = push_script_num(lock_ts);
    ws_cltv_t.extend([0xb1, 0x75]);
    ws_cltv_t.extend(op_push_bytes(&kb.compressed_pubkey_bytes()));
    ws_cltv_t.push(0xac);
    let ws_cltv_t = ScriptBuf::from_bytes(ws_cltv_t);
    let spk_cltv_t = ScriptBuf::new_p2wsh(&ws_cltv_t.wscript_hash());

    // (d) Time-relative BIP68 CSV: (1<<22) | 1 = 512 seconds
    let csv_time_seq: u32 = (1 << 22) | 1;
    let mut ws_csv_t = push_script_num(csv_time_seq as u64);
    ws_csv_t.extend([0xb2, 0x75]);
    ws_csv_t.extend(op_push_bytes(&ka.compressed_pubkey_bytes()));
    ws_csv_t.push(0xac);
    let ws_csv_t = ScriptBuf::from_bytes(ws_csv_t);
    let spk_csv_t = ScriptBuf::new_p2wsh(&ws_csv_t.wscript_hash());

    let (uh, nh) = node.fund_script(&spk_cltv_h, 100_000);
    let (ub, nb) = node.fund_script(&spk_csv_b, 100_000);
    let (ut, nt) = node.fund_script(&spk_cltv_t, 100_000);
    let (uct, nct) = node.fund_script(&spk_csv_t, 100_000);
    node.mine(1); // 1 conf -> height is target_height - 3, CSV(3) only has 1 conf!

    let height_and_csv_draft = TxJson {
        version: 2,
        lock_time: target_height as u32,
        input: vec![
            TxInJson {
                outpoint_tx_id: uh,
                outpoint_index: nh,
                sequence: 0xffff_fffe,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    format!("@sig:{}", ka.compressed_pubkey_hex()),
                    encode_hex(ws_cltv_h.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(spk_cltv_h.as_bytes())),
                prev_amount: Some(100_000),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: ub,
                outpoint_index: nb,
                sequence: 3,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    format!("@sig:{}", kc.compressed_pubkey_hex()),
                    encode_hex(ws_csv_b.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(spk_csv_b.as_bytes())),
                prev_amount: Some(100_000),
                sighash: None,
            },
        ],
        out: vec![tx_out(198_000, &ka.p2wpkh_script())],
    };

    // Before target_height & CSV maturity -> rejected!
    let (_, early_hex) = sign_and_audit(&height_and_csv_draft, &[key(0x11), key(0x33)]);
    node.assert_rejected("CLTV + CSV before maturity", &early_hex);

    // Sequence = 0xffffffff disables lockTime -> CLTV fails even after target_height!
    node.mine(3); // Now height == target_height and CSV(3) has 4 confs.
    let mut bad_seq = height_and_csv_draft.clone();
    bad_seq.input[0].sequence = 0xffff_ffff;
    let (_, bad_seq_hex) = sign_and_audit(&bad_seq, &[key(0x11), key(0x33)]);
    node.assert_rejected("CLTV with final sequence 0xffffffff", &bad_seq_hex);

    // Now the exact same early_hex becomes valid and mines!
    node.broadcast_and_mine("block-height CLTV + block-relative CSV", &early_hex);

    // Timestamp CLTV + 512s BIP68 time-relative CSV:
    let time_draft = TxJson {
        version: 2,
        lock_time: lock_ts as u32,
        input: vec![
            TxInJson {
                outpoint_tx_id: ut,
                outpoint_index: nt,
                sequence: 0xffff_fffe,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    format!("@sig:{}", kb.compressed_pubkey_hex()),
                    encode_hex(ws_cltv_t.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(spk_cltv_t.as_bytes())),
                prev_amount: Some(100_000),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: uct,
                outpoint_index: nct,
                sequence: csv_time_seq,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    format!("@sig:{}", ka.compressed_pubkey_hex()),
                    encode_hex(ws_csv_t.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(spk_csv_t.as_bytes())),
                prev_amount: Some(100_000),
                sighash: None,
            },
        ],
        out: vec![tx_out(198_000, &ka.p2wpkh_script())],
    };
    let (_, time_hex) = sign_and_audit(&time_draft, &[key(0x11), key(0x22)]);
    // Before advancing mocktime by 512s -> CSV time lock rejects!
    node.assert_rejected("time-based CSV before 512s MTP elapsed", &time_hex);

    // Advance mocktime by +1200s and mine 11 blocks so MTP advances > 512s.
    let next_time = node.mediantime() + 1_200;
    node.rpc("setmocktime", json!([next_time]));
    node.mine(11);

    // Future lockTime must still be rejected.
    let mut future_lt = time_draft.clone();
    future_lt.lock_time = (node.mediantime() + 10_000) as u32;
    let (_, future_hex) = sign_and_audit(&future_lt, &[key(0x11), key(0x22)]);
    node.assert_rejected("timestamp lockTime in the future", &future_hex);

    // Now time_hex passes & mines!
    node.broadcast_and_mine("timestamp CLTV + 512s BIP68 time-relative CSV", &time_hex);
}

// -----------------------------------------------------------------------------
// 7. P2SH-P2WSH HTLC both branches (OP_IF preimage + OP_ELSE CSV timeout)
// -----------------------------------------------------------------------------
fn scenario_htlc_both_branches(node: &RegtestNode) {
    let ka = key(0x11);
    let kb = key(0x22);
    let preimage = b"btcsigner-htlc-secret-preimage-32";
    let hash: [u8; 32] = Sha256::digest(preimage).into();

    // OP_IF OP_SHA256 <hash> OP_EQUALVERIFY <pkA> OP_CHECKSIG
    // OP_ELSE <2> OP_CSV OP_DROP <pkB> OP_CHECKSIG OP_ENDIF
    let mut ws = vec![0x63, 0xa8]; // OP_IF OP_SHA256
    ws.extend(op_push_bytes(&hash));
    ws.push(0x88); // OP_EQUALVERIFY
    ws.extend(op_push_bytes(&ka.compressed_pubkey_bytes()));
    ws.extend([0xac, 0x67]); // OP_CHECKSIG OP_ELSE
    ws.extend(push_script_num(2));
    ws.extend([0xb2, 0x75]); // OP_CSV OP_DROP
    ws.extend(op_push_bytes(&kb.compressed_pubkey_bytes()));
    ws.extend([0xac, 0x68]); // OP_CHECKSIG OP_ENDIF
    let ws = ScriptBuf::from_bytes(ws);
    let redeem = ScriptBuf::new_p2wsh(&ws.wscript_hash());
    let p2sh_p2wsh = ScriptBuf::new_p2sh(&redeem.script_hash());

    let (u_if, n_if) = node.fund_script(&p2sh_p2wsh, 100_000);
    let (u_else, n_else) = node.fund_script(&p2sh_p2wsh, 100_000);
    node.mine(1);

    // Branch 1: OP_IF preimage spend (auto-derived redeemScript: empty scriptSigItems!)
    let if_draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![TxInJson {
            outpoint_tx_id: u_if,
            outpoint_index: n_if,
            sequence: 0xffff_fffd,
            script_sig: String::new(),
            script_sig_items: vec![],
            witness: vec![
                format!("@sig:{}", ka.compressed_pubkey_hex()),
                encode_hex(preimage),
                "01".to_string(),
                encode_hex(ws.as_bytes()),
            ],
            prev_script_pub_key: Some(encode_hex(p2sh_p2wsh.as_bytes())),
            prev_amount: Some(100_000),
            sighash: None,
        }],
        out: vec![tx_out(98_000, &ka.p2wpkh_script())],
    };
    let (_, if_hex) = sign_and_audit(&if_draft, &[key(0x11)]);
    node.broadcast_and_mine("P2SH-P2WSH HTLC OP_IF preimage branch (auto redeem)", &if_hex);

    // Branch 2: OP_ELSE timeout spend (explicit scriptSigItems=[redeem], after 2 blocks total!)
    let else_draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![TxInJson {
            outpoint_tx_id: u_else,
            outpoint_index: n_else,
            sequence: 2,
            script_sig: String::new(),
            script_sig_items: vec![encode_hex(redeem.as_bytes())],
            witness: vec![
                format!("@sig:{}", kb.compressed_pubkey_hex()),
                String::new(), // empty = OP_FALSE -> OP_ELSE
                encode_hex(ws.as_bytes()),
            ],
            prev_script_pub_key: Some(encode_hex(p2sh_p2wsh.as_bytes())),
            prev_amount: Some(100_000),
            sighash: None,
        }],
        out: vec![tx_out(98_000, &kb.p2wpkh_script())],
    };
    let (_, else_hex) = sign_and_audit(&else_draft, &[key(0x22)]);
    node.broadcast_and_mine("P2SH-P2WSH HTLC OP_ELSE CSV timeout branch (explicit redeem)", &else_hex);
}

// -----------------------------------------------------------------------------
// 8. Version=1 tx, explicit passthrough scripts (P2SH hashlock + P2WSH OP_TRUE + P2A)
// -----------------------------------------------------------------------------
fn scenario_version1_passthrough_and_p2a(node: &RegtestNode) {
    let ka = key(0x11);
    let p2wpkh = ka.p2wpkh_script();
    let p2pkh = ka.p2pkh_script();
    let p2tr = ka.p2tr_script();
    let p2a = ScriptBuf::from_bytes(P2A_SCRIPT_BYTES.to_vec());

    // Version 1 transaction spending P2WPKH + P2PKH + P2TR, creating a P2A anchor output.
    let (v1_0, i0) = node.fund_script(&p2wpkh, 100_000);
    let (v1_1, i1) = node.fund_script(&p2pkh, 100_000);
    let (v1_2, i2) = node.fund_script(&p2tr, 100_000);
    node.mine(1);

    let v1_draft = TxJson {
        version: 1,
        lock_time: 0,
        input: vec![
            std_input(v1_0, i0, &p2wpkh, 100_000, None),
            std_input(v1_1, i1, &p2pkh, 100_000, None),
            std_input(v1_2, i2, &p2tr, 100_000, None),
        ],
        out: vec![
            tx_out(297_000, &p2wpkh),
            tx_out(240, &p2a),
        ],
    };
    let (_, v1_hex) = sign_and_audit(&v1_draft, &[key(0x11)]);
    let v1_txid = node.broadcast_and_mine("version=1 tx creating P2A anchor", &v1_hex);

    // Pure passthrough Legacy P2SH hashlock: OP_SHA256 <hash> OP_EQUAL
    let preimage = b"hashlock-no-sig-passthrough";
    let hash: [u8; 32] = Sha256::digest(preimage).into();
    let mut hl = vec![0xa8];
    hl.extend(op_push_bytes(&hash));
    hl.push(0x87); // OP_EQUAL
    let hl_rs = ScriptBuf::from_bytes(hl);
    let p2sh_hl = ScriptBuf::new_p2sh(&hl_rs.script_hash());
    let (hl_tx, hl_v) = node.fund_script(&p2sh_hl, 50_000);
    node.mine(1);

    // Spend P2WPKH (signed) + P2A (empty-unlock passthrough, no prevScriptPubKey) + P2SH hashlock (scriptSigItems passthrough)
    let pass_draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![
            std_input(v1_txid.clone(), 0, &p2wpkh, 297_000, None),
            TxInJson {
                outpoint_tx_id: v1_txid,
                outpoint_index: 1,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![],
                prev_script_pub_key: None,
                prev_amount: Some(240),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: hl_tx,
                outpoint_index: hl_v,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![encode_hex(preimage), encode_hex(hl_rs.as_bytes())],
                witness: vec![],
                prev_script_pub_key: None,
                prev_amount: Some(50_000),
                sighash: None,
            },
        ],
        out: vec![tx_out(345_000, &p2tr)],
    };
    let (_, pass_hex) = sign_and_audit(&pass_draft, &[key(0x11)]);
    node.broadcast_and_mine("P2WPKH + P2A anchor + P2SH hashlock passthrough", &pass_hex);
}

// -----------------------------------------------------------------------------
// 9. OP_RETURN standardness variants (empty 0B, exact 80B, multi-push raw script)
// -----------------------------------------------------------------------------
fn scenario_op_return_variants(node: &RegtestNode) {
    let ka = key(0x11);
    let p2wpkh = ka.p2wpkh_script();
    let (u0, n0) = node.fund_script(&p2wpkh, 100_000);
    node.mine(1);

    let variants: Vec<(&str, ScriptBuf)> = vec![
        ("bare OP_RETURN (6a)", build_op_return(b"")),
        ("80-byte OP_RETURN", build_op_return(&[0x61; 80])),
        (
            "multi-push raw OP_RETURN (6a01410142)",
            ScriptBuf::from_bytes(parse_hex("6a01410142").unwrap()),
        ),
    ];

    for (name, spk) in variants {
        let draft = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![std_input(u0.clone(), n0, &p2wpkh, 100_000, None)],
            out: vec![tx_out(98_000, &p2wpkh), tx_out(0, &spk)],
        };
        let (_, hex) = sign_and_audit(&draft, &[key(0x11)]);
        node.assert_accepted(name, &hex);
    }
}

// -----------------------------------------------------------------------------
// 10. Kitchen-sink 10-input transaction: ALL input types + parallel BTCP1 + sequential partial
// -----------------------------------------------------------------------------
fn scenario_kitchen_sink_10_inputs_hybrid_cosigning(node: &RegtestNode) {
    let ka = key(0x11);
    let kb = key(0x22);
    let kc = key(0x33);
    let ku = uncompressed_key(0x44);

    let ws_2of3 = multisig_script(
        2,
        &[
            ka.compressed_pubkey_bytes(),
            kb.compressed_pubkey_bytes(),
            kc.compressed_pubkey_bytes(),
        ],
    );
    let p2wsh_2of3 = ScriptBuf::new_p2wsh(&ws_2of3.wscript_hash());

    let rs_2of2 = multisig_script(
        2,
        &[ka.compressed_pubkey_bytes(), kb.compressed_pubkey_bytes()],
    );
    let p2sh_2of2 = ScriptBuf::new_p2sh(&rs_2of2.script_hash());

    // P2SH-P2WSH: OP_IF <B> OP_CHECKSIG OP_ELSE <C> OP_CHECKSIG OP_ENDIF (take OP_ELSE branch!)
    let mut ws_if = vec![0x63];
    ws_if.extend(op_push_bytes(&kb.compressed_pubkey_bytes()));
    ws_if.extend([0xac, 0x67]);
    ws_if.extend(op_push_bytes(&kc.compressed_pubkey_bytes()));
    ws_if.extend([0xac, 0x68]);
    let ws_if = ScriptBuf::from_bytes(ws_if);
    let p2sh_p2wsh = ScriptBuf::new_p2sh(&ScriptBuf::new_p2wsh(&ws_if.wscript_hash()).script_hash());

    let p2sh_p2wpkh = ScriptBuf::new_p2sh(&kb.p2wpkh_script().script_hash());

    let ws_true = ScriptBuf::from_bytes(vec![0x51]);
    let p2wsh_true = ScriptBuf::new_p2wsh(&ws_true.wscript_hash());

    let (u0, n0) = node.fund_script(&ka.p2wpkh_script(), 50_000);
    let (u1, n1) = node.fund_script(&kb.p2pkh_script(), 50_000);
    let (u2, n2) = node.fund_script(&ku.p2pkh_script(), 50_000);
    let (u3, n3) = node.fund_script(&ka.p2tr_script(), 50_000);
    let (u4, n4) = node.fund_script(&kc.p2tr_script(), 50_000);
    let (u5, n5) = node.fund_script(&p2wsh_2of3, 50_000);
    let (u6, n6) = node.fund_script(&p2sh_2of2, 50_000);
    let (u7, n7) = node.fund_script(&p2sh_p2wsh, 50_000);
    let (u8, n8) = node.fund_script(&p2sh_p2wpkh, 50_000);
    let (u9, n9) = node.fund_script(&p2wsh_true, 50_000);
    node.mine(1);

    let draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![
            std_input(u0, n0, &ka.p2wpkh_script(), 50_000, None),
            std_input(u1, n1, &kb.p2pkh_script(), 50_000, Some(0x81)),
            std_input(u2, n2, &ku.p2pkh_script(), 50_000, None),
            std_input(u3, n3, &ka.p2tr_script(), 50_000, None),
            std_input(u4, n4, &kc.p2tr_script(), 50_000, Some(0x01)),
            TxInJson {
                outpoint_tx_id: u5,
                outpoint_index: n5,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    String::new(),
                    format!("@sig:{}", ka.compressed_pubkey_hex()),
                    format!("@sig:{}:allacp", kc.compressed_pubkey_hex()),
                    encode_hex(ws_2of3.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(p2wsh_2of3.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: u6,
                outpoint_index: n6,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![
                    String::new(),
                    format!("@sig:{}", ka.compressed_pubkey_hex()),
                    format!("@sig:{}:noneacp", kb.compressed_pubkey_hex()),
                    encode_hex(rs_2of2.as_bytes()),
                ],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(p2sh_2of2.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: u7,
                outpoint_index: n7,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    format!("@sig:{}", kc.compressed_pubkey_hex()),
                    String::new(), // OP_FALSE -> OP_ELSE branch
                    encode_hex(ws_if.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(p2sh_p2wsh.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: u8,
                outpoint_index: n8,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    format!("@sig:{}", kb.compressed_pubkey_hex()),
                    kb.compressed_pubkey_hex(),
                ],
                prev_script_pub_key: Some(encode_hex(p2sh_p2wpkh.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            },
            // Explicit passthrough WITH prevScriptPubKey & prevAmount (required for Taproot Prevouts::All)
            TxInJson {
                outpoint_tx_id: u9,
                outpoint_index: n9,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![encode_hex(ws_true.as_bytes())],
                prev_script_pub_key: Some(encode_hex(p2wsh_true.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            },
        ],
        out: vec![
            tx_out(490_000, &ka.p2tr_script()),
            tx_out(240, &ScriptBuf::from_bytes(P2A_SCRIPT_BYTES.to_vec())),
            tx_out(0, &build_op_return(b"kitchen-sink-10-inputs")),
        ],
    };

    // Hybrid workflow:
    // 1) A and B sign original draft in parallel via BTCP1 patches.
    let patch_a = sign_to_patch(&draft, &[key(0x11)], &[])
        .unwrap()
        .patch
        .encode_text()
        .unwrap();
    let patch_b = sign_to_patch(&draft, &[key(0x22)], &[])
        .unwrap()
        .patch
        .encode_text()
        .unwrap();
    // 2) Merge B then A.
    let m1 = apply_sig_patch(&draft, &SigPatch::decode_text(&patch_b).unwrap()).unwrap();
    assert!(!m1.complete);
    let m2 = apply_sig_patch(&m1.tx_json, &SigPatch::decode_text(&patch_a).unwrap()).unwrap();
    assert!(!m2.complete);
    // 3) C signs sequentially via sign_partial_json.
    let m3 = sign_partial_json(&m2.tx_json, &[key(0x33)], &[]).unwrap();
    assert!(!m3.complete);
    // 4) Uncompressed U finishes via BTCP1 patch!
    let patch_u = sign_to_patch(&draft, &[uncompressed_key(0x44)], &[])
        .unwrap()
        .patch
        .encode_text()
        .unwrap();
    let m4 = apply_sig_patch(&m3.tx_json, &SigPatch::decode_text(&patch_u).unwrap()).unwrap();
    assert!(m4.complete);

    let hybrid_hex = m4.signed_hex.unwrap();
    let hybrid_tx: bitcoin::Transaction =
        bitcoin::consensus::deserialize(&parse_hex(&hybrid_hex).unwrap()).unwrap();
    assert!(audit_transaction(&draft, &hybrid_tx).unwrap().is_empty());

    // Must match one-shot sign_all byte-for-byte!
    let (_, oneshot_hex) = sign_and_audit(
        &draft,
        &[key(0x11), key(0x22), key(0x33), uncompressed_key(0x44)],
    );
    assert_eq!(hybrid_hex, oneshot_hex);

    node.broadcast_and_mine("kitchen-sink 10-input hybrid parallel+sequential cosigning", &hybrid_hex);
}

// -----------------------------------------------------------------------------
// 11. Same key filling multiple slots with distinct sighashes + 1-of-1 scripts
// -----------------------------------------------------------------------------
fn scenario_same_key_multi_slot_and_single_sig_scripts(node: &RegtestNode) {
    let ka = key(0x11);
    let pk_a = ka.compressed_pubkey_hex();

    // OP_2 <pkA> <pkA> OP_2 OP_CHECKMULTISIG (same key in both slots, different sighashes!)
    let dup_ms = multisig_script(2, &[ka.compressed_pubkey_bytes(), ka.compressed_pubkey_bytes()]);
    let p2wsh_dup = ScriptBuf::new_p2wsh(&dup_ms.wscript_hash());
    let p2sh_dup = ScriptBuf::new_p2sh(&dup_ms.script_hash());

    // 1-of-1 <pkA> OP_CHECKSIG (no NULLDUMMY item)
    let mut single_s = op_push_bytes(&ka.compressed_pubkey_bytes());
    single_s.push(0xac);
    let single_s = ScriptBuf::from_bytes(single_s);
    let p2wsh_1 = ScriptBuf::new_p2wsh(&single_s.wscript_hash());
    let p2sh_1 = ScriptBuf::new_p2sh(&single_s.script_hash());

    let (u0, n0) = node.fund_script(&p2wsh_dup, 50_000);
    let (u1, n1) = node.fund_script(&p2sh_dup, 50_000);
    let (u2, n2) = node.fund_script(&p2wsh_1, 50_000);
    let (u3, n3) = node.fund_script(&p2sh_1, 50_000);
    node.mine(1);

    let draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![
            TxInJson {
                outpoint_tx_id: u0,
                outpoint_index: n0,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![
                    String::new(),
                    format!("@sig:{pk_a}:all"),
                    format!("@sig:{pk_a}:allacp"),
                    encode_hex(dup_ms.as_bytes()),
                ],
                prev_script_pub_key: Some(encode_hex(p2wsh_dup.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: u1,
                outpoint_index: n1,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![
                    String::new(),
                    format!("@sig:{pk_a}:all"),
                    format!("@sig:{pk_a}:noneacp"),
                    encode_hex(dup_ms.as_bytes()),
                ],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(p2sh_dup.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: u2,
                outpoint_index: n2,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![format!("@sig:{pk_a}"), encode_hex(single_s.as_bytes())],
                prev_script_pub_key: Some(encode_hex(p2wsh_1.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            },
            TxInJson {
                outpoint_tx_id: u3,
                outpoint_index: n3,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![format!("@sig:{pk_a}"), encode_hex(single_s.as_bytes())],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(p2sh_1.as_bytes())),
                prev_amount: Some(50_000),
                sighash: None,
            },
        ],
        out: vec![tx_out(196_000, &ka.p2wpkh_script())],
    };

    let patch = sign_to_patch(&draft, &[key(0x11)], &[])
        .unwrap()
        .patch
        .encode_text()
        .unwrap();
    let applied = apply_sig_patch(&draft, &SigPatch::decode_text(&patch).unwrap()).unwrap();
    assert!(applied.complete);
    assert_eq!(applied.applied_entries, 6);
    let hex = applied.signed_hex.unwrap();
    let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&parse_hex(&hex).unwrap()).unwrap();
    assert!(audit_transaction(&draft, &tx).unwrap().is_empty());
    node.broadcast_and_mine("same-key multi-slot + 1-of-1 P2WSH/P2SH via BTCP1", &hex);
}

// -----------------------------------------------------------------------------
// 12. Exact dust-limit thresholds + >252 outputs (3-byte CompactSize varint) & vsize audit
// -----------------------------------------------------------------------------
fn scenario_dust_thresholds_and_260_outputs_varint(node: &RegtestNode) {
    let ka = key(0x11);
    let p2wpkh = ka.p2wpkh_script();
    let p2pkh = ka.p2pkh_script();
    let p2tr = ka.p2tr_script();
    let p2sh = ScriptBuf::new_p2sh(&ScriptBuf::from_bytes(vec![0x51]).script_hash());
    let p2wsh = ScriptBuf::new_p2wsh(&ScriptBuf::from_bytes(vec![0x51]).wscript_hash());
    let p2a = ScriptBuf::from_bytes(P2A_SCRIPT_BYTES.to_vec());

    let (u0, n0) = node.fund_script(&p2wpkh, 500_000);
    node.mine(1);

    // Cross-check our core `dust_limit_sat` against real Bitcoin Core mempool dust rules:
    // dust_limit must be ACCEPTED, dust_limit - 1 must be REJECTED!
    for (name, spk) in [
        ("P2A", &p2a),
        ("P2WPKH", &p2wpkh),
        ("P2WSH", &p2wsh),
        ("P2TR", &p2tr),
        ("P2SH", &p2sh),
        ("P2PKH", &p2pkh),
    ] {
        let limit = btcsigner_core::fee::dust_limit_sat(spk.as_script());
        let ok_draft = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![std_input(u0.clone(), n0, &p2wpkh, 500_000, None)],
            out: vec![tx_out(limit, spk), tx_out(495_000 - limit, &p2wpkh)],
        };
        let (_, ok_hex) = sign_and_audit(&ok_draft, &[key(0x11)]);
        node.assert_accepted(&format!("{name} exact dust limit {limit} sat"), &ok_hex);

        let sub_draft = TxJson {
            version: 2,
            lock_time: 0,
            input: vec![std_input(u0.clone(), n0, &p2wpkh, 500_000, None)],
            out: vec![tx_out(limit - 1, spk), tx_out(495_000 - (limit - 1), &p2wpkh)],
        };
        let (_, sub_hex) = sign_and_audit(&sub_draft, &[key(0x11)]);
        node.assert_rejected(&format!("{name} below dust limit {} sat", limit - 1), &sub_hex);
    }

    // 260 outputs (> 252 => 3-byte 0xfd CompactSize varint!) signed across P2WPKH + P2PKH + P2TR.
    let (u1, n1) = node.fund_script(&p2pkh, 100_000);
    let (u2, n2) = node.fund_script(&p2tr, 100_000);
    node.mine(1);

    let mut outs: Vec<TxOutJson> = (0..259).map(|_| tx_out(1_000, &p2wpkh)).collect();
    outs.push(tx_out(420_000, &p2tr)); // total_out = 679_000, fee = 21_000 across ~8.5 kvB
    let many_out_draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![
            std_input(u0, n0, &p2wpkh, 500_000, None),
            std_input(u1, n1, &p2pkh, 100_000, None),
            std_input(u2, n2, &p2tr, 100_000, None),
        ],
        out: outs,
    };
    let est = btcsigner_core::fee::estimate_tx(&many_out_draft).unwrap();
    let (tx, hex) = sign_and_audit(&many_out_draft, &[key(0x11)]);
    assert!((est.vsize as i64 - tx.vsize() as i64).abs() <= 4);
    node.broadcast_and_mine("260-output 3-byte varint transaction", &hex);
}

// -----------------------------------------------------------------------------
// 13. Pure Legacy non-SegWit tx (txid == wtxid) + real BIP125 RBF mempool replacement
// -----------------------------------------------------------------------------
fn scenario_pure_legacy_and_rbf_replacement(node: &RegtestNode) {
    let ka = key(0x11);
    let kb = key(0x22);
    let ku = uncompressed_key(0x44);

    let rs_2of2 = multisig_script(2, &[ka.compressed_pubkey_bytes(), kb.compressed_pubkey_bytes()]);
    let p2sh = ScriptBuf::new_p2sh(&rs_2of2.script_hash());

    let (u0, n0) = node.fund_script(&ka.p2pkh_script(), 100_000);
    let (u1, n1) = node.fund_script(&ku.p2pkh_script(), 100_000);
    let (u2, n2) = node.fund_script(&p2sh, 100_000);
    node.mine(1);

    // Pure Legacy tx: zero SegWit inputs => no marker/flag bytes, txid == wtxid!
    let legacy_draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![
            std_input(u0, n0, &ka.p2pkh_script(), 100_000, None),
            std_input(u1, n1, &ku.p2pkh_script(), 100_000, None),
            TxInJson {
                outpoint_tx_id: u2,
                outpoint_index: n2,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![
                    String::new(),
                    format!("@sig:{}", ka.compressed_pubkey_hex()),
                    format!("@sig:{}", kb.compressed_pubkey_hex()),
                    encode_hex(rs_2of2.as_bytes()),
                ],
                witness: vec![],
                prev_script_pub_key: Some(encode_hex(p2sh.as_bytes())),
                prev_amount: Some(100_000),
                sighash: None,
            },
        ],
        out: vec![tx_out(295_000, &ka.p2pkh_script())],
    };
    let (legacy_tx, legacy_hex) =
        sign_and_audit(&legacy_draft, &[key(0x11), key(0x22), uncompressed_key(0x44)]);
    assert_eq!(
        legacy_tx.compute_txid().to_string(),
        legacy_tx.compute_wtxid().to_string(),
        "pure legacy tx must have txid == wtxid"
    );
    node.broadcast_and_mine("pure legacy non-segwit tx (P2PKH c+u + P2SH)", &legacy_hex);

    // Real BIP125 RBF replacement in Bitcoin Core mempool:
    let (rbf_tx, rbf_v) = node.fund_script(&ka.p2wpkh_script(), 100_000);
    node.mine(1);

    let tx1_draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![std_input(rbf_tx.clone(), rbf_v, &ka.p2wpkh_script(), 100_000, None)],
        out: vec![tx_out(99_000, &ka.p2wpkh_script())], // fee = 1,000 sat
    };
    let (tx1, tx1_hex) = sign_and_audit(&tx1_draft, &[key(0x11)]);
    let tx1_id = node
        .rpc("sendrawtransaction", json!([tx1_hex]))
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(tx1_id, tx1.compute_txid().to_string());

    // Bump fee to 5,000 sat -> replaces TX1 in mempool and mines!
    let tx2_draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![std_input(rbf_tx, rbf_v, &ka.p2wpkh_script(), 100_000, None)],
        out: vec![tx_out(95_000, &ka.p2wpkh_script())], // fee = 5,000 sat
    };
    let (_, tx2_hex) = sign_and_audit(&tx2_draft, &[key(0x11)]);
    let tx2_id = node.broadcast_and_mine("BIP125 RBF replacement tx", &tx2_hex);
    assert_ne!(tx1_id, tx2_id);
    // Original TX1 must no longer be in mempool or confirmed.
    assert!(node.rpc_raw("getmempoolentry", json!([tx1_id])).is_err());
}

// -----------------------------------------------------------------------------
// 14. Taproot Even-Y & Odd-Y internal pubkey parity + Taproot ANYONECANPAY w/o other prevouts
// -----------------------------------------------------------------------------
fn scenario_taproot_both_parities_and_acp_without_other_prevouts(node: &RegtestNode) {
    use bitcoin::secp256k1::{Keypair, Parity, Secp256k1};

    let secp = Secp256k1::signing_only();
    let mut even_seed = None;
    let mut odd_seed = None;
    for s in 1u8..=255 {
        let sk = SecretKey::from_slice(&[s; 32]).unwrap();
        let (_, parity) = Keypair::from_secret_key(&secp, &sk).x_only_public_key();
        match parity {
            Parity::Even if even_seed.is_none() => even_seed = Some(s),
            Parity::Odd if odd_seed.is_none() => odd_seed = Some(s),
            _ => {}
        }
        if even_seed.is_some() && odd_seed.is_some() {
            break;
        }
    }
    let k_even = key(even_seed.expect("even-Y key"));
    let k_odd = key(odd_seed.expect("odd-Y key"));

    let (u_e, n_e) = node.fund_script(&k_even.p2tr_script(), 100_000);
    let (u_o, n_o) = node.fund_script(&k_odd.p2tr_script(), 100_000);
    let ws_true = ScriptBuf::from_bytes(vec![0x51]);
    let p2wsh_true = ScriptBuf::new_p2wsh(&ws_true.wscript_hash());
    let (u_p, n_p) = node.fund_script(&p2wsh_true, 50_000);
    node.mine(1);

    // Spend BOTH Even-Y (DEFAULT 64B) and Odd-Y (ALL|ACP 65B) alongside a passthrough input
    // that intentionally OMITS prevScriptPubKey & prevAmount — Taproot ANYONECANPAY only needs
    // Prevouts::One, while non-ACP Even-Y requires prevouts on all inputs!
    let even_odd_draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![
            std_input(u_e, n_e, &k_even.p2tr_script(), 100_000, Some(0x81)), // Even-Y ALL|ACP
            std_input(u_o, n_o, &k_odd.p2tr_script(), 100_000, Some(0x81)),  // Odd-Y ALL|ACP
            TxInJson {
                outpoint_tx_id: u_p,
                outpoint_index: n_p,
                sequence: 0xffff_fffd,
                script_sig: String::new(),
                script_sig_items: vec![],
                witness: vec![encode_hex(ws_true.as_bytes())],
                prev_script_pub_key: None,
                prev_amount: None,
                sighash: None,
            },
        ],
        out: vec![tx_out(246_000, &k_odd.p2tr_script())],
    };
    let (_, hex) = sign_and_audit(
        &even_odd_draft,
        &[key(even_seed.unwrap()), key(odd_seed.unwrap())],
    );
    let txid = node.broadcast_and_mine("Taproot Even-Y & Odd-Y ALL|ACP without other prevouts", &hex);

    // Also spend the Odd-Y output using SIGHASH_DEFAULT (64B) to verify default key-path tweak on Odd-Y!
    let odd_default_draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![std_input(txid, 0, &k_odd.p2tr_script(), 246_000, None)],
        out: vec![tx_out(244_000, &k_even.p2tr_script())],
    };
    let (odd_tx, odd_hex) = sign_and_audit(&odd_default_draft, &[key(odd_seed.unwrap())]);
    assert_eq!(odd_tx.input[0].witness.nth(0).unwrap().len(), 64);
    node.broadcast_and_mine("Taproot Odd-Y key-path DEFAULT (64B)", &odd_hex);
}

// -----------------------------------------------------------------------------
// 15. BIP62 SCRIPT_VERIFY_MINIMALDATA across every special push rule in Legacy P2SH
// -----------------------------------------------------------------------------
fn scenario_minimaldata_script_sig_items(node: &RegtestNode) {
    let ka = key(0x11);
    // RedeemScript checks all 6 MINIMALDATA edge items popped in reverse push order:
    //   ""     -> OP_0 (0x00)
    //   "81"   -> OP_1NEGATE (0x4f)
    //   "01"   -> OP_1 (0x51)
    //   "10"   -> OP_16 (0x60)
    //   "00"   -> OP_PUSHBYTES_1 0x00 (must NOT be OP_0!)
    //   "11"   -> OP_PUSHBYTES_1 0x11 (must NOT be OP_1..16!)
    // Then checks <pkA> OP_CHECKSIG.
    let mut rs = Vec::new();
    rs.extend([0x00, 0x88]); // OP_0 OP_EQUALVERIFY
    rs.extend([0x4f, 0x88]); // OP_1NEGATE OP_EQUALVERIFY
    rs.extend([0x51, 0x88]); // OP_1 OP_EQUALVERIFY
    rs.extend([0x60, 0x88]); // OP_16 OP_EQUALVERIFY
    rs.extend([0x01, 0x00, 0x88]); // <0x00> OP_EQUALVERIFY
    rs.extend([0x01, 0x11, 0x88]); // <0x11> OP_EQUALVERIFY
    rs.extend(op_push_bytes(&ka.compressed_pubkey_bytes()));
    rs.push(0xac); // OP_CHECKSIG
    let rs = ScriptBuf::from_bytes(rs);
    let p2sh = ScriptBuf::new_p2sh(&rs.script_hash());

    let (u0, n0) = node.fund_script(&p2sh, 100_000);
    node.mine(1);

    let draft = TxJson {
        version: 2,
        lock_time: 0,
        input: vec![TxInJson {
            outpoint_tx_id: u0,
            outpoint_index: n0,
            sequence: 0xffff_fffd,
            script_sig: String::new(),
            script_sig_items: vec![
                format!("@sig:{}", ka.compressed_pubkey_hex()),
                "11".into(),
                "00".into(),
                "10".into(),
                "01".into(),
                "81".into(),
                String::new(),
                encode_hex(rs.as_bytes()),
            ],
            witness: vec![],
            prev_script_pub_key: Some(encode_hex(p2sh.as_bytes())),
            prev_amount: Some(100_000),
            sighash: None,
        }],
        out: vec![tx_out(98_000, &ka.p2wpkh_script())],
    };

    let (_, hex) = sign_and_audit(&draft, &[key(0x11)]);
    node.broadcast_and_mine("Legacy P2SH BIP62 MINIMALDATA all 6 edge push encodings", &hex);
}

#[test]
fn bitcoind_regtest_consensus_matrix() {
    let Some(node) = RegtestNode::start() else {
        if std::env::var_os("CI_REQUIRE_BITCOIND").is_some() {
            panic!("CI_REQUIRE_BITCOIND is set, but `bitcoind` is not available in PATH");
        }
        eprintln!("skipping regtest consensus test: `bitcoind` not found in PATH");
        return;
    };

    scenario_standard_spends_and_all_output_types(&node);
    scenario_sighash_matrix_mixed_and_single_boundary(&node);
    scenario_uncompressed_key_in_legacy_p2sh(&node);
    scenario_large_scripts_pushdata1_and_pushdata2(&node);
    scenario_multiple_op_codeseparator(&node);
    scenario_timelocks_cltv_and_csv(&node);
    scenario_htlc_both_branches(&node);
    scenario_version1_passthrough_and_p2a(&node);
    scenario_op_return_variants(&node);
    scenario_kitchen_sink_10_inputs_hybrid_cosigning(&node);
    scenario_same_key_multi_slot_and_single_sig_scripts(&node);
    scenario_dust_thresholds_and_260_outputs_varint(&node);
    scenario_pure_legacy_and_rbf_replacement(&node);
    scenario_taproot_both_parities_and_acp_without_other_prevouts(&node);
    scenario_minimaldata_script_sig_items(&node);
}
