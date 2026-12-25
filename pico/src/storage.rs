//! Persistent mnemonic storage in the last 4 KB flash sector.
//!
//! Layout (all offsets relative to flash start):
//!   `KEY_FLASH_OFFSET + 0..4`    : magic "BTCM"
//!   `KEY_FLASH_OFFSET + 4`       : key count (u8, 0..=MAX_KEYS)
//!   `KEY_FLASH_OFFSET + 5..`     : `count * 24` bytes (each entry = 12 x u16 LE BIP39 word indices)
//!
//! Only the BIP39 mnemonics are persisted; passphrases are never stored and
//! derived private keys live in RAM only.

use embassy_rp::flash::{Blocking, Flash};
use embassy_rp::peripherals::FLASH;
use heapless::Vec;

const FLASH_SIZE: usize = 0x20_0000; // 2 MB
/// Last 4 KB sector of the 2 MB flash (offset from flash start).
pub const KEY_FLASH_OFFSET: u32 = 0x1F_F000;
const SECTOR_SIZE: u32 = 4096;
const MAGIC: [u8; 4] = *b"BTCM";
/// Maximum number of mnemonics the device can hold.
pub const MAX_KEYS: usize = 8;
/// Number of BIP39 words per mnemonic.
pub const MNEMONIC_WORDS: usize = 12;
const WORDLIST_LEN: u16 = 2048;
/// Serialized size of one mnemonic (12 x u16 little-endian).
const ENTRY_SIZE: usize = MNEMONIC_WORDS * 2;
/// magic(4) + count(1) + MAX_KEYS * ENTRY_SIZE bytes.
const MAX_BUF: usize = 4 + 1 + MAX_KEYS * ENTRY_SIZE;

pub type BlockingFlash<'d> = Flash<'d, FLASH, Blocking, FLASH_SIZE>;

pub struct FlashKeyStore<'d>(pub BlockingFlash<'d>);

impl btcsigner_pico_app::app::KeyStore for FlashKeyStore<'_> {
    fn save_keys(&mut self, keys: &[[u16; MNEMONIC_WORDS]]) -> Result<(), ()> {
        save_keys(&mut self.0, keys)
    }
}

/// Load the stored mnemonics (empty when there is no valid sector).
pub fn load_keys(flash: &mut BlockingFlash<'_>) -> Vec<[u16; MNEMONIC_WORDS], MAX_KEYS> {
    let mut keys = Vec::new();
    let mut buf = [0u8; MAX_BUF];
    if flash.blocking_read(KEY_FLASH_OFFSET, &mut buf).is_err() {
        return keys;
    }
    if buf[..4] != MAGIC {
        return keys;
    }
    let count = buf[4] as usize;
    if count > MAX_KEYS {
        return keys;
    }
    for i in 0..count {
        let base = 5 + i * ENTRY_SIZE;
        let mut entry = [0u16; MNEMONIC_WORDS];
        for w in 0..MNEMONIC_WORDS {
            let idx = u16::from_le_bytes([buf[base + w * 2], buf[base + w * 2 + 1]]);
            if idx >= WORDLIST_LEN {
                // Corrupt sector: refuse to return partially valid entries.
                return Vec::new();
            }
            entry[w] = idx;
        }
        keys.push(entry).unwrap();
    }
    keys
}

/// Store all mnemonics (erase the last sector, then write magic + count + entries).
pub fn save_keys(flash: &mut BlockingFlash<'_>, keys: &[[u16; MNEMONIC_WORDS]]) -> Result<(), ()> {
    if keys.len() > MAX_KEYS {
        return Err(());
    }
    let mut buf = [0xFFu8; MAX_BUF];
    buf[..4].copy_from_slice(&MAGIC);
    buf[4] = keys.len() as u8;
    for (i, entry) in keys.iter().enumerate() {
        let base = 5 + i * ENTRY_SIZE;
        for (w, &idx) in entry.iter().enumerate() {
            let bytes = idx.to_le_bytes();
            buf[base + w * 2] = bytes[0];
            buf[base + w * 2 + 1] = bytes[1];
        }
    }
    flash
        .blocking_erase(KEY_FLASH_OFFSET, KEY_FLASH_OFFSET + SECTOR_SIZE)
        .map_err(|_| ())?;
    flash
        .blocking_write(KEY_FLASH_OFFSET, &buf)
        .map_err(|_| ())?;
    Ok(())
}
