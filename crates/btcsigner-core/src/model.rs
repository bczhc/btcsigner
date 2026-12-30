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
use crate::placeholder::{is_sig_placeholder, parse_sig_placeholder};
use crate::script::encode_minimal_script_sig;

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
    #[serde(default)]
    pub script_sig: String,
    /// Optional: push-only Legacy `scriptSig` stack items (hex or `@sig:...` placeholders).
    /// Mutually exclusive with non-empty `scriptSig`. Each item is push-encoded with MINIMALDATA.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub script_sig_items: Vec<String>,
    #[serde(default)]
    pub witness: Vec<String>,
    /// Optional: prevout scriptPubKey (hex). Present => sign this input (or verify template script hash).
    /// Omitted => already satisfied / passthrough (keep `scriptSig` and `witness` untouched).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_script_pub_key: Option<String>,
    /// Optional: prevout amount in satoshis (required for SegWit & P2TR signing; also used for fee display).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_amount: Option<u64>,
    /// Optional: per-input sighash type (consensus value: 0x00 [P2TR], 0x01, 0x02, 0x03, 0x81, 0x82, 0x83).
    /// Omitted => default `0x00` for P2TR, `0x01` for ECDSA.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sighash: Option<u32>,
}

impl TxInJson {
    /// Returns `true` if any item in `witness` or `script_sig_items` is a `@sig:...` placeholder.
    pub fn has_placeholders(&self) -> bool {
        self.witness.iter().any(|w| is_sig_placeholder(w))
            || self.script_sig_items.iter().any(|s| is_sig_placeholder(s))
    }

    /// Returns `true` if explicit unlocking data (`scriptSig`, `scriptSigItems`, or `witness`) is present.
    pub fn has_explicit_unlock(&self) -> bool {
        !self.script_sig.trim().is_empty()
            || !self.script_sig_items.is_empty()
            || !self.witness.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TxOutJson {
    pub amount: u64,
    pub script_pub_key: String,
}

impl TxJson {
    /// Sum known inputs and all outputs in sats. The last flag is false when
    /// the input subtotal is incomplete and cannot be used to display a fee.
    pub fn checked_totals(&self) -> Result<(u64, u64, bool)> {
        let mut total_in = 0u64;
        let mut complete = true;
        for input in &self.input {
            if let Some(amount) = input.prev_amount {
                total_in = total_in
                    .checked_add(amount)
                    .ok_or_else(|| Error::msg("in amount overflow"))?;
            } else {
                complete = false;
            }
        }
        let total_out = self
            .out
            .iter()
            .try_fold(0u64, |sum, o| sum.checked_add(o.amount))
            .ok_or_else(|| Error::msg("out amount overflow"))?;
        Ok((total_in, total_out, complete))
    }

    /// Convert into a `bitcoin::Transaction`, preserving existing `scriptSig` / `witness`.
    /// Any `@sig:...` placeholders are validated and represented as temporary empty slots until signed.
    pub fn to_transaction(&self) -> Result<Transaction> {
        self.checked_totals()?;
        let mut input = Vec::with_capacity(self.input.len());
        for (idx, x) in self.input.iter().enumerate() {
            let txid = Txid::from_str(x.outpoint_tx_id.trim())
                .map_err(|_| Error::owned(format!("input #{idx}: invalid txid")))?;
            if !x.script_sig.trim().is_empty() && !x.script_sig_items.is_empty() {
                return Err(Error::owned(format!(
                    "input #{idx}: cannot specify both scriptSig and scriptSigItems"
                )));
            }

            let script_sig = if !x.script_sig_items.is_empty() {
                let mut has_ph = false;
                let mut decoded_items = Vec::with_capacity(x.script_sig_items.len());
                for (si, item) in x.script_sig_items.iter().enumerate() {
                    if is_sig_placeholder(item) {
                        parse_sig_placeholder(item).map_err(|e| {
                            Error::owned(format!("input #{idx} scriptSigItems[{si}]: {e}"))
                        })?;
                        has_ph = true;
                    } else {
                        let bytes = parse_hex(item).map_err(|_| {
                            Error::owned(format!(
                                "input #{idx} scriptSigItems[{si}]: invalid hex"
                            ))
                        })?;
                        decoded_items.push(bytes);
                    }
                }
                if has_ph {
                    ScriptBuf::new()
                } else {
                    encode_minimal_script_sig(&decoded_items)
                }
            } else {
                let script_sig_bytes = parse_hex(&x.script_sig)
                    .map_err(|_| Error::owned(format!("input #{idx}: invalid scriptSig hex")))?;
                ScriptBuf::from_bytes(script_sig_bytes)
            };

            let mut witness = Witness::new();
            for (wi, item) in x.witness.iter().enumerate() {
                if is_sig_placeholder(item) {
                    parse_sig_placeholder(item).map_err(|e| {
                        Error::owned(format!("input #{idx} witness[{wi}]: {e}"))
                    })?;
                    witness.push([]);
                } else {
                    let bytes = parse_hex(item).map_err(|_| {
                        Error::owned(format!("input #{idx} witness #{wi}: invalid hex"))
                    })?;
                    witness.push(bytes);
                }
            }
            input.push(TxIn {
                previous_output: OutPoint {
                    txid,
                    vout: x.outpoint_index,
                },
                script_sig,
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
                script_sig_items: Vec::new(),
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
