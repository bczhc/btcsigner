//! Transaction JSON model (ported from the host btcsigner).

use alloc::string::String;
use alloc::vec::Vec;
use core::str::FromStr;

use bitcoin::{
    absolute, transaction::Version, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut,
    Txid, Witness,
};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::parse_hex;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxJson {
    pub version: u32,
    pub lock_time: u32,
    #[serde(rename = "in")]
    pub input: Vec<TxInJson>,
    pub out: Vec<TxOutJson>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxInJson {
    pub outpoint_tx_id: String,
    pub outpoint_index: u32,
    pub sequence: u32,
    pub script_sig: String,
    pub witness: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_script_pub_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_amount: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TxOutJson {
    pub amount: u64,
    pub script_pub_key: String,
}

impl TxJson {
    pub fn to_transaction(&self) -> Result<Transaction> {
        let input = self
            .input
            .iter()
            .map(|x| {
                Ok::<_, Error>(TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_str(&x.outpoint_tx_id).map_err(|_| Error::msg("bad txid"))?,
                        vout: x.outpoint_index,
                    },
                    script_sig: ScriptBuf::from_bytes(parse_hex(&x.script_sig)?),
                    sequence: Sequence(x.sequence),
                    witness: {
                        let mut w = Witness::new();
                        for item in &x.witness {
                            w.push(parse_hex(item)?);
                        }
                        w
                    },
                })
            })
            .collect::<Result<Vec<_>>>()?;

        let output = self
            .out
            .iter()
            .map(|x| {
                Ok::<_, Error>(TxOut {
                    value: Amount::from_sat(x.amount),
                    script_pubkey: ScriptBuf::from_bytes(parse_hex(&x.script_pub_key)?),
                })
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(Transaction {
            version: Version(self.version as i32),
            lock_time: absolute::LockTime::from_consensus(self.lock_time),
            input,
            output,
        })
    }
}
