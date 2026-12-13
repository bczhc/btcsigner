//! Hex and SHA-256 helpers (`no_std + alloc`).

use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Parse a hex string, ignoring all ASCII/Unicode whitespace.
pub fn parse_hex(s: &str) -> Result<Vec<u8>> {
    let filtered: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    hex::decode(filtered).map_err(|_| Error::msg("invalid hex string"))
}

/// Encode bytes as a lowercase hex string.
pub fn encode_hex(bytes: &[u8]) -> String {
    hex::encode(bytes)
}

/// Compute SHA-256 of `data` and return 64-char lowercase hex.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}
