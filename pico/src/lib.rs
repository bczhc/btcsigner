#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod bip39;
pub mod debouncer;
pub mod display;
pub mod error;
pub mod frame_rx;
pub mod infrared;
pub mod key;
pub mod keyer;
pub mod model;
pub mod morse;
pub mod qr;
pub mod sign;
pub mod storage;
pub mod wif2addr;
pub mod wordlist;

use alloc::string::String;
use alloc::vec::Vec;

use crate::error::{Error, Result};

/// Parse a hex string, ignoring all whitespace.
pub fn parse_hex(s: &str) -> Result<Vec<u8>> {
    let filtered: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(filtered).map_err(|_| Error::msg("hex decode failed"))
}

/// Encode bytes as a lowercase hex string.
pub fn encode_hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s = String::new();
    for &b in bytes {
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

/// Push-encode `data` the way a script pushes a byte string onto the stack.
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
