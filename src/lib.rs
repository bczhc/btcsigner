//! Minimal offline Bitcoin signer library.
//!
//! Core transaction, script, and signing primitives live in `btcsigner-core`
//! (shared across Host CLI, Pico `no_std` firmware, and Web WASM).

pub mod bip32;
pub mod bip39;
pub mod summary;

pub use anyhow::{anyhow, Result};
pub use btcsigner_core::{
    decode, encode_hex, extract_op_return, fee, fmt_btc, key, model, network_name, op_push_bytes,
    parse_hex, parse_network, placeholder, script, sha256_hex, sign,
};
