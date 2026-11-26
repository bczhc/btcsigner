//! Persistent key storage in the last 4 KB flash sector.
//!
//! Layout (all offsets relative to flash start):
//!   `KEY_FLASH_OFFSET + 0..4`    : magic "BTCK"
//!   `KEY_FLASH_OFFSET + 4`       : key count (u8, 0..=MAX_KEYS)
//!   `KEY_FLASH_OFFSET + 5..`     : `count * 32` bytes (the raw secret keys)

use embassy_rp::flash::{Blocking, Flash};
use embassy_rp::peripherals::FLASH;
use heapless::Vec;

const FLASH_SIZE: usize = 0x20_0000; // 2 MB
/// Last 4 KB sector of the 2 MB flash (offset from flash start).
pub const KEY_FLASH_OFFSET: u32 = 0x1F_F000;
const SECTOR_SIZE: u32 = 4096;
const MAGIC: [u8; 4] = *b"BTCK";
/// Maximum number of keys the device can hold.
pub const MAX_KEYS: usize = 8;
/// magic(4) + count(1) + MAX_KEYS * 32 bytes.
const MAX_BUF: usize = 4 + 1 + MAX_KEYS * 32;

pub type BlockingFlash<'d> = Flash<'d, FLASH, Blocking, FLASH_SIZE>;

/// Load the stored keys (empty when there is no valid sector).
pub fn load_keys(flash: &mut BlockingFlash<'_>) -> Vec<[u8; 32], MAX_KEYS> {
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
        let mut k = [0u8; 32];
        k.copy_from_slice(&buf[5 + i * 32..5 + i * 32 + 32]);
        let _ = keys.push(k);
    }
    keys
}

/// Store all keys (erase the last sector, then write magic + count + keys).
pub fn save_keys(flash: &mut BlockingFlash<'_>, keys: &[[u8; 32]]) -> Result<(), ()> {
    if keys.len() > MAX_KEYS {
        return Err(());
    }
    let mut buf = [0xFFu8; MAX_BUF];
    buf[..4].copy_from_slice(&MAGIC);
    buf[4] = keys.len() as u8;
    for (i, k) in keys.iter().enumerate() {
        buf[5 + i * 32..5 + i * 32 + 32].copy_from_slice(k);
    }
    flash
        .blocking_erase(KEY_FLASH_OFFSET, KEY_FLASH_OFFSET + SECTOR_SIZE)
        .map_err(|_| ())?;
    flash
        .blocking_write(KEY_FLASH_OFFSET, &buf)
        .map_err(|_| ())?;
    Ok(())
}
