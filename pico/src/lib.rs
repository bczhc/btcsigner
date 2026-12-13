#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod bip39;
pub mod debouncer;
pub mod display;
pub mod frame_rx;
pub mod infrared;
pub mod keyer;
pub mod morse;
pub mod qr;
pub mod storage;
pub mod wif2addr;
pub mod wordlist;

pub use btcsigner_core::{encode_hex, error, key, model, op_push_bytes, parse_hex, sign};
