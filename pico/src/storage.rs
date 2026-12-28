//! RP2040 adapter for the settings and network-specific key journals (see FLASH.md).
use btcsigner_pico_app::journal::{
    Fault, KEY_STORAGE_SIZE, PAGE, SECTOR_SIZE, STORAGE_SIZE, Sectors,
};
use embassy_rp::flash::{Blocking, Flash};
use embassy_rp::peripherals::FLASH;

const FLASH_SIZE: usize = 0x20_0000;
const SECTOR: u32 = SECTOR_SIZE as u32;
pub struct Storage<'d>(pub Flash<'d, FLASH, Blocking, FLASH_SIZE>);

fn offset(slot: usize, page: usize) -> Result<u32, Fault> {
    if page >= SECTOR_SIZE / PAGE {
        return Err(Fault::Io);
    }
    // New settings sectors precede the original key area. No key migration.
    let base = match slot {
        0..=3 => FLASH_SIZE - KEY_STORAGE_SIZE + slot * SECTOR_SIZE,
        4..=5 => FLASH_SIZE - STORAGE_SIZE + (slot - 4) * SECTOR_SIZE,
        _ => return Err(Fault::Io),
    };
    Ok((base + page * PAGE) as u32)
}

impl Sectors for Storage<'_> {
    fn read(&mut self, slot: usize, page: usize, buf: &mut [u8; PAGE]) -> Result<(), Fault> {
        let offset = offset(slot, page)?;
        self.0.blocking_read(offset, buf).map_err(|_| Fault::Io)
    }

    fn erase(&mut self, slot: usize) -> Result<(), Fault> {
        let offset = offset(slot, 0)?;
        self.0
            .blocking_erase(offset, offset + SECTOR)
            .map_err(|_| Fault::Io)
    }

    fn program(&mut self, slot: usize, page: usize, data: &[u8; PAGE]) -> Result<(), Fault> {
        let offset = offset(slot, page)?;
        self.0.blocking_write(offset, data).map_err(|_| Fault::Io)
    }
}
