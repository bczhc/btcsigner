//! Minimal offline Bitcoin signer library.
//!
//! The core signing logic lives here so it can be reused by different front
//! ends (today a CLI, later a small screen on an RPi Pico). `main.rs` is only a
//! thin wrapper around this library.

pub mod bip32;
pub mod bip39;
pub mod key;
pub mod model;
pub mod sign;
pub mod summary;

pub use anyhow::{anyhow, Result};

use bitcoin::Script;

/// Parse a hex string, ignoring all whitespace.
pub fn parse_hex(s: &str) -> Result<Vec<u8>> {
    let filtered: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    Ok(hex::decode(filtered)?)
}

/// Encode bytes as a lowercase hex string.
pub fn encode_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Push-encode `data` the way a script pushes a byte string onto the stack
/// (OP_PUSHBYTES / OP_PUSHDATA1 / OP_PUSHDATA2 / OP_PUSHDATA4).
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

/// Format an amount of satoshis as BTC with 8 decimals.
pub fn fmt_btc(sats: u64) -> String {
    format!("{}.{:08} BTC", sats / 100_000_000, sats % 100_000_000)
}

/// Extract the pushed data from an `OP_RETURN` script, if any.
pub fn extract_op_return(script: &Script) -> Option<Vec<u8>> {
    if !script.is_op_return() {
        return None;
    }
    let b = script.as_bytes();
    if b.len() == 1 {
        return None; // bare OP_RETURN
    }
    let op = b[1];
    // OP_PUSHBYTES_1 ..= OP_PUSHBYTES_75
    if (1..=75).contains(&op) {
        let n = op as usize;
        if b.len() < 2 + n {
            return None;
        }
        return Some(b[2..2 + n].to_vec());
    }
    // OP_PUSHDATA1
    if op == 0x4c {
        let n = *b.get(2)? as usize;
        if b.len() < 3 + n {
            return None;
        }
        return Some(b[3..3 + n].to_vec());
    }
    None
}
