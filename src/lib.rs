//! Minimal offline Bitcoin signer library.
//!
//! Core transaction, script, and signing primitives live in `btcsigner-core`
//! (shared across Host CLI, Pico `no_std` firmware, and Web WASM).

pub mod bip32;
pub mod bip39;
pub mod summary;

pub use anyhow::{anyhow, Result};
pub use btcsigner_core::{
    encode_hex, extract_op_return, fmt_btc, key, model, network_name, parse_hex, parse_network,
    placeholder, sign,
};
