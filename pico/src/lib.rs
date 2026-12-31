#![cfg_attr(not(test), no_std)]

extern crate alloc;

pub mod display;
pub mod input;
pub mod storage;

pub use btcsigner_pico_app::{app, ui};
