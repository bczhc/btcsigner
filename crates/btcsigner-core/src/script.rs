//! Script, address, and OP_RETURN helpers (`no_std + alloc`).

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str::FromStr;

use bitcoin::address::NetworkUnchecked;
use bitcoin::{Address, Network, Script, ScriptBuf};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::hex_util::encode_hex;

/// Pay-to-Anchor (P2A, BIP 431 / TRUC): `OP_1 OP_PUSHBYTES_2 0x4e73`.
pub const P2A_SCRIPT_BYTES: [u8; 4] = [0x51, 0x02, 0x4e, 0x73];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ScriptKind {
    P2wpkh,
    P2pkh,
    P2pk,
    P2sh,
    P2wsh,
    P2tr,
    P2a,
    OpReturn,
    Unknown,
}

impl ScriptKind {
    pub fn name(self) -> &'static str {
        match self {
            ScriptKind::P2wpkh => "P2WPKH",
            ScriptKind::P2pkh => "P2PKH",
            ScriptKind::P2pk => "P2PK",
            ScriptKind::P2sh => "P2SH",
            ScriptKind::P2wsh => "P2WSH",
            ScriptKind::P2tr => "P2TR",
            ScriptKind::P2a => "P2A",
            ScriptKind::OpReturn => "OP_RETURN",
            ScriptKind::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ScriptInfo {
    pub kind: ScriptKind,
    pub kind_name: String,
    pub address: Option<String>,
    pub asm: String,
    pub op_return_hex: Option<String>,
    pub op_return_utf8: Option<String>,
    pub byte_len: usize,
}

/// Returns true if `script` is the standard Pay-to-Anchor (`OP_1 <0x4e73>`) script.
pub fn is_p2a(script: &Script) -> bool {
    script.as_bytes() == P2A_SCRIPT_BYTES
}

/// Canonical Bech32m address for P2A on `network`.
pub fn p2a_address(network: Network) -> &'static str {
    match network {
        Network::Bitcoin => "bc1pfeessrawgf",
        Network::Regtest => "bcrt1pfeessrawgf",
        Network::Testnet | Network::Testnet4 | Network::Signet => "tb1pfeessrawgf",
    }
}

/// Push-encode `data` the way a Bitcoin script pushes a byte string onto the stack
/// (`OP_PUSHBYTES` / `OP_PUSHDATA1` / `OP_PUSHDATA2` / `OP_PUSHDATA4`).
pub fn op_push_bytes(data: &[u8]) -> Vec<u8> {
    let n = data.len();
    let mut out = Vec::with_capacity(n + 9);
    match n {
        0..=0x4b => out.push(n as u8),
        0x4c..=0xff => {
            out.push(0x4c);
            out.push(n as u8);
        }
        0x100..=0xffff => {
            out.push(0x4d);
            out.extend_from_slice(&(n as u16).to_le_bytes());
        }
        _ => {
            out.push(0x4e);
            out.extend_from_slice(&(n as u32).to_le_bytes());
        }
    }
    out.extend_from_slice(data);
    out
}

/// Push-encode `data` following Bitcoin's BIP 62 `SCRIPT_VERIFY_MINIMALDATA` rule:
/// - `[]` -> `OP_0` (`0x00`)
/// - `[0x81]` -> `OP_1NEGATE` (`0x4f`)
/// - `[1..=16]` -> `OP_1..OP_16` (`0x51..0x60`)
/// - otherwise canonical `OP_PUSHBYTES` / `OP_PUSHDATA1/2/4`.
pub fn encode_minimal_push(data: &[u8]) -> Vec<u8> {
    match data {
        [] => alloc::vec![0x00],
        [0x81] => alloc::vec![0x4f],
        [n] if (1..=16).contains(n) => alloc::vec![0x50 + *n],
        _ => op_push_bytes(data),
    }
}

/// Assemble a push-only Legacy `scriptSig` from stack items using BIP 62 MINIMALDATA encoding.
pub fn encode_minimal_script_sig(items: &[Vec<u8>]) -> ScriptBuf {
    let mut out = Vec::new();
    for item in items {
        out.extend_from_slice(&encode_minimal_push(item));
    }
    ScriptBuf::from_bytes(out)
}

/// If `script` consists of exactly one push-data operation, return the pushed bytes.
pub fn extract_single_push(script: &Script) -> Option<Vec<u8>> {
    let b = script.as_bytes();
    if b.is_empty() {
        return None;
    }
    let op = b[0];
    match op {
        0x00 if b.len() == 1 => Some(Vec::new()),
        0x4f if b.len() == 1 => Some(alloc::vec![0x81]),
        0x51..=0x60 if b.len() == 1 => Some(alloc::vec![op - 0x50]),
        0x01..=0x4b => {
            let n = op as usize;
            if b.len() == 1 + n {
                Some(b[1..].to_vec())
            } else {
                None
            }
        }
        0x4c => {
            let n = *b.get(1)? as usize;
            if b.len() == 2 + n {
                Some(b[2..].to_vec())
            } else {
                None
            }
        }
        0x4d => {
            if b.len() < 3 {
                return None;
            }
            let n = u16::from_le_bytes([b[1], b[2]]) as usize;
            if b.len() == 3 + n {
                Some(b[3..].to_vec())
            } else {
                None
            }
        }
        0x4e => {
            if b.len() < 5 {
                return None;
            }
            let n = u32::from_le_bytes([b[1], b[2], b[3], b[4]]) as usize;
            if b.len() == 5 + n {
                Some(b[5..].to_vec())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Construct a canonical `OP_RETURN` script carrying `data`.
/// If `data` is empty, returns bare `OP_RETURN` (`0x6a`).
pub fn build_op_return(data: &[u8]) -> ScriptBuf {
    if data.is_empty() {
        return ScriptBuf::from_bytes(alloc::vec![0x6a]);
    }
    let mut bytes = Vec::with_capacity(1 + 5 + data.len());
    bytes.push(0x6a); // OP_RETURN
    bytes.extend_from_slice(&op_push_bytes(data));
    ScriptBuf::from_bytes(bytes)
}

/// Extract the pushed data from an `OP_RETURN` script, if any.
pub fn extract_op_return(script: &Script) -> Option<Vec<u8>> {
    if !script.is_op_return() {
        return None;
    }
    let b = script.as_bytes();
    if b.len() <= 1 {
        return None;
    }
    let op = b[1];
    if (1..=75).contains(&op) {
        let n = op as usize;
        if b.len() < 2 + n {
            return None;
        }
        return Some(b[2..2 + n].to_vec());
    }
    if op == 0x4c {
        let n = *b.get(2)? as usize;
        if b.len() < 3 + n {
            return None;
        }
        return Some(b[3..3 + n].to_vec());
    }
    if op == 0x4d {
        if b.len() < 4 {
            return None;
        }
        let n = u16::from_le_bytes([b[2], b[3]]) as usize;
        if b.len() < 4 + n {
            return None;
        }
        return Some(b[4..4 + n].to_vec());
    }
    if op == 0x4e {
        if b.len() < 6 {
            return None;
        }
        let n = u32::from_le_bytes([b[2], b[3], b[4], b[5]]) as usize;
        if b.len() < 6 + n {
            return None;
        }
        return Some(b[6..6 + n].to_vec());
    }
    None
}

/// Classify a `scriptPubKey`.
pub fn classify_script(script: &Script) -> ScriptKind {
    if is_p2a(script) {
        ScriptKind::P2a
    } else if script.is_p2wpkh() {
        ScriptKind::P2wpkh
    } else if script.is_p2pkh() {
        ScriptKind::P2pkh
    } else if script.is_p2pk() {
        ScriptKind::P2pk
    } else if script.is_p2sh() {
        ScriptKind::P2sh
    } else if script.is_p2wsh() {
        ScriptKind::P2wsh
    } else if script.is_p2tr() {
        ScriptKind::P2tr
    } else if script.is_op_return() {
        ScriptKind::OpReturn
    } else {
        ScriptKind::Unknown
    }
}

/// Parse an address and strictly verify it belongs to `network`.
/// Supports standard Bitcoin addresses plus BIP 431 Pay-to-Anchor (`bc1pfeessrawgf` / `tb1pfeessrawgf`).
pub fn address_to_script(addr: &str, network: Network) -> Result<(ScriptBuf, ScriptKind)> {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return Err(Error::msg("empty address"));
    }

    let lower = trimmed.to_ascii_lowercase();
    if lower == "bc1pfeessrawgf" || lower == "tb1pfeessrawgf" || lower == "bcrt1pfeessrawgf" {
        if lower != p2a_address(network) {
            return Err(Error::owned(format!(
                "address network mismatch: expected {}",
                crate::network_name(network)
            )));
        }
        return Ok((ScriptBuf::from_bytes(P2A_SCRIPT_BYTES.to_vec()), ScriptKind::P2a));
    }

    let unchecked = Address::<NetworkUnchecked>::from_str(trimmed)
        .map_err(|e| Error::owned(format!("invalid address: {e}")))?;
    let checked = unchecked.require_network(network).map_err(|_| {
        Error::owned(format!(
            "address network mismatch: expected {}",
            crate::network_name(network)
        ))
    })?;
    let spk = checked.script_pubkey();
    let kind = classify_script(spk.as_script());
    Ok((spk, kind))
}

/// Derive the P2SH `scriptPubKey` (`OP_HASH160 <hash160(script)> OP_EQUAL`) and its address
/// on `network` from a redeem script.
pub fn script_to_p2sh(redeem_script: &Script, network: Network) -> Result<(ScriptBuf, String)> {
    let spk = ScriptBuf::new_p2sh(&redeem_script.script_hash());
    let addr = Address::from_script(spk.as_script(), network)
        .map_err(|e| Error::owned(format!("failed to encode P2SH address: {e}")))?;
    Ok((spk, addr.to_string()))
}

/// Derive the P2WSH `scriptPubKey` (`OP_0 <sha256(script)>`) and its Bech32 address
/// on `network` from a witness script.
pub fn script_to_p2wsh(witness_script: &Script, network: Network) -> Result<(ScriptBuf, String)> {
    let spk = ScriptBuf::new_p2wsh(&witness_script.wscript_hash());
    let addr = Address::from_script(spk.as_script(), network)
        .map_err(|e| Error::owned(format!("failed to encode P2WSH address: {e}")))?;
    Ok((spk, addr.to_string()))
}

/// Inspect a `scriptPubKey` for UI / summary display.
pub fn inspect_script(script: &Script, network: Network) -> ScriptInfo {
    let kind = classify_script(script);
    let address = if kind == ScriptKind::P2a {
        Some(p2a_address(network).to_string())
    } else {
        Address::from_script(script, network)
            .ok()
            .map(|a| a.to_string())
    };
    let op_data = extract_op_return(script);
    let op_return_hex = op_data.as_ref().map(|d| encode_hex(d));
    let op_return_utf8 = op_data
        .as_ref()
        .and_then(|d| core::str::from_utf8(d).ok().map(|s| s.to_string()));
    ScriptInfo {
        kind,
        kind_name: kind.name().to_string(),
        address,
        asm: script.to_asm_string(),
        op_return_hex,
        op_return_utf8,
        byte_len: script.len(),
    }
}
