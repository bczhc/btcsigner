//! Unified unsigned/partially-signed Bitcoin transaction JSON model.
//!
//! Shared across Host CLI, Pico cold wallet, Android Helper, and Web hot wallet.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str::FromStr;

use bitcoin::{
    absolute, transaction::Version, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Txid, Witness,
};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::hex_util::{encode_hex, parse_hex};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TxJson {
    pub version: u32,
    pub lock_time: u32,
    #[serde(rename = "in")]
    pub input: Vec<TxInJson>,
    pub out: Vec<TxOutJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TxInJson {
    pub outpoint_tx_id: String,
    pub outpoint_index: u32,
    pub sequence: u32,
    pub script_sig: String,
    pub witness: Vec<String>,
    /// Optional: prevout scriptPubKey (hex). Present => this input should be signed.
    /// Omitted => already satisfied / passthrough (keep `scriptSig` and `witness` untouched).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_script_pub_key: Option<String>,
    /// Optional: prevout amount in satoshis (required for P2WPKH signing; also used for fee display).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_amount: Option<u64>,
    /// Optional: per-input ECDSA sighash type (consensus value: 0x01, 0x02, 0x03, 0x81, 0x82, 0x83).
    /// Omitted => default `SIGHASH_ALL` (0x01).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sighash: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TxOutJson {
    pub amount: u64,
    pub script_pub_key: String,
}

impl TxJson {
    /// Convert into a `bitcoin::Transaction`, preserving existing `scriptSig` / `witness`.
    pub fn to_transaction(&self) -> Result<Transaction> {
        let mut input = Vec::with_capacity(self.input.len());
        for (idx, x) in self.input.iter().enumerate() {
            let txid = Txid::from_str(x.outpoint_tx_id.trim())
                .map_err(|_| Error::owned(format!("input #{idx}: invalid txid")))?;
            let script_sig_bytes = parse_hex(&x.script_sig)
                .map_err(|_| Error::owned(format!("input #{idx}: invalid scriptSig hex")))?;
            let mut witness = Witness::new();
            for (wi, item) in x.witness.iter().enumerate() {
                let bytes = parse_hex(item).map_err(|_| {
                    Error::owned(format!("input #{idx} witness #{wi}: invalid hex"))
                })?;
                witness.push(bytes);
            }
            input.push(TxIn {
                previous_output: OutPoint {
                    txid,
                    vout: x.outpoint_index,
                },
                script_sig: ScriptBuf::from_bytes(script_sig_bytes),
                sequence: Sequence(x.sequence),
                witness,
            });
        }

        let mut output = Vec::with_capacity(self.out.len());
        for (idx, x) in self.out.iter().enumerate() {
            let spk_bytes = parse_hex(&x.script_pub_key)
                .map_err(|_| Error::owned(format!("output #{idx}: invalid scriptPubKey hex")))?;
            output.push(TxOut {
                value: Amount::from_sat(x.amount),
                script_pubkey: ScriptBuf::from_bytes(spk_bytes),
            });
        }

        Ok(Transaction {
            version: Version(self.version as i32),
            lock_time: absolute::LockTime::from_consensus(self.lock_time),
            input,
            output,
        })
    }

    /// Construct a `TxJson` from an existing consensus `Transaction`.
    /// All inputs have `prev_script_pub_key = None` (passthrough) until enriched with prevout data.
    pub fn from_transaction(tx: &Transaction) -> Self {
        let input = tx
            .input
            .iter()
            .map(|inp| TxInJson {
                outpoint_tx_id: inp.previous_output.txid.to_string(),
                outpoint_index: inp.previous_output.vout,
                sequence: inp.sequence.0,
                script_sig: encode_hex(inp.script_sig.as_bytes()),
                witness: inp.witness.iter().map(encode_hex).collect(),
                prev_script_pub_key: None,
                prev_amount: None,
                sighash: None,
            })
            .collect();

        let out = tx
            .output
            .iter()
            .map(|o| TxOutJson {
                amount: o.value.to_sat(),
                script_pub_key: encode_hex(o.script_pubkey.as_bytes()),
            })
            .collect();

        TxJson {
            version: tx.version.0 as u32,
            lock_time: tx.lock_time.to_consensus_u32(),
            input,
            out,
        }
    }

    pub fn to_minified_json(&self) -> Result<String> {
        serde_json::to_string(self).map_err(|_| Error::msg("failed to serialize TxJson"))
    }

    pub fn to_pretty_json(&self) -> Result<String> {
        serde_json::to_string_pretty(self).map_err(|_| Error::msg("failed to serialize TxJson"))
    }
}
