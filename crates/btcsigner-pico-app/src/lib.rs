//! Platform-independent `no_std + alloc` firmware core for the Pico offline Bitcoin signer.
//!
//! Shared identically between the RP2040 hardware target (`pico/`) and the desktop
//! SDL2 simulator (`crates/pico-sim/`).

#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod app;
pub mod arcade;
pub mod bip39;
pub mod debouncer;
pub mod frame_rx;

pub use arcade::dino;
pub mod infrared;
pub mod journal;
pub mod keyer;
pub mod morse;
pub mod qr;
pub mod ui;
pub mod wordlist;

pub use btcsigner_core::{encode_hex, error, key, model, op_push_bytes, parse_hex, sign};
