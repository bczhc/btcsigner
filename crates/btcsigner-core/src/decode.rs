//! Raw transaction hex decoding for local verification before broadcast (`no_std + alloc`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use bitcoin::consensus::deserialize;
use bitcoin::{Network, Transaction};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::hex_util::{encode_hex, parse_hex};
use crate::script::{inspect_script, ScriptKind};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedInput {
    pub index: usize,
    pub txid: String,
    pub vout: u32,
    pub sequence: u32,
    pub rbf: bool,
    pub script_sig: String,
    pub script_sig_asm: String,
    pub witness: Vec<String>,
    pub has_signature_data: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedOutput {
    pub index: usize,
    pub amount: u64,
    pub script_pub_key: String,
    pub script_kind: ScriptKind,
    pub script_kind_name: String,
    pub address: Option<String>,
    pub asm: String,
    pub op_return_hex: Option<String>,
    pub op_return_utf8: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecodedTx {
    pub txid: String,
    pub wtxid: String,
    pub version: i32,
    pub lock_time: u32,
    pub size: usize,
    pub base_size: usize,
    pub witness_size: usize,
    pub weight: u64,
    pub vsize: u64,
    pub is_segwit: bool,
    pub total_out: u64,
    pub inputs: Vec<DecodedInput>,
    pub outputs: Vec<DecodedOutput>,
}

/// Decode a raw consensus-serialized transaction hex string.
pub fn decode_tx_hex(tx_hex: &str, network: Network) -> Result<DecodedTx> {
    let bytes = parse_hex(tx_hex)?;
    if bytes.is_empty() {
        return Err(Error::msg("empty transaction hex"));
    }
    let tx: Transaction = deserialize(&bytes)
        .map_err(|e| Error::owned(format!("failed to decode raw transaction: {e}")))?;

    let is_segwit = tx.input.iter().any(|i| !i.witness.is_empty());
    let base_size = tx.base_size();
    let witness_size = bytes.len().saturating_sub(base_size);
    let weight = tx.weight().to_wu();
    let vsize = tx.vsize() as u64;
    let total_out = tx
        .output
        .iter()
        .try_fold(0u64, |acc, o| acc.checked_add(o.value.to_sat()))
        .ok_or_else(|| Error::msg("out amount overflow"))?;

    let inputs = tx
        .input
        .iter()
        .enumerate()
        .map(|(index, inp)| {
            let witness: Vec<String> = inp.witness.iter().map(encode_hex).collect();
            let has_signature_data = !inp.script_sig.is_empty() || !witness.is_empty();
            DecodedInput {
                index,
                txid: inp.previous_output.txid.to_string(),
                vout: inp.previous_output.vout,
                sequence: inp.sequence.0,
                rbf: inp.sequence.0 < 0xffff_fffe,
                script_sig: encode_hex(inp.script_sig.as_bytes()),
                script_sig_asm: inp.script_sig.to_asm_string(),
                witness,
                has_signature_data,
            }
        })
        .collect();

    let outputs = tx
        .output
        .iter()
        .enumerate()
        .map(|(index, out)| {
            let info = inspect_script(out.script_pubkey.as_script(), network);
            DecodedOutput {
                index,
                amount: out.value.to_sat(),
                script_pub_key: encode_hex(out.script_pubkey.as_bytes()),
                script_kind: info.kind,
                script_kind_name: info.kind_name,
                address: info.address,
                asm: info.asm,
                op_return_hex: info.op_return_hex,
                op_return_utf8: info.op_return_utf8,
            }
        })
        .collect();

    Ok(DecodedTx {
        txid: tx.compute_txid().to_string(),
        wtxid: tx.compute_wtxid().to_string(),
        version: tx.version.0,
        lock_time: tx.lock_time.to_consensus_u32(),
        size: bytes.len(),
        base_size,
        witness_size,
        weight,
        vsize,
        is_segwit,
        total_out,
        inputs,
        outputs,
    })
}
