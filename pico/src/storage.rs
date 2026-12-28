//! RP2040 adapter for the shared two-sector key journal (see FLASH.md).
use btcsigner_pico_app::{
    app::KeyStore,
    journal::{Fault, Journal, PAGE, Sectors, Words},
};
use embassy_rp::flash::{Blocking, Flash};
use embassy_rp::peripherals::FLASH;

const FLASH_SIZE: usize = 0x20_0000;
const SECTOR: u32 = 4096;
const START: u32 = FLASH_SIZE as u32 - 2 * SECTOR;
pub struct Storage<'d>(pub Flash<'d, FLASH, Blocking, FLASH_SIZE>);

impl Sectors for Storage<'_> {
    fn read(&mut self, slot: usize, page: usize, buf: &mut [u8; PAGE]) -> Result<(), Fault> {
        let offset = START + slot as u32 * SECTOR + (page * PAGE) as u32;
        self.0.blocking_read(offset, buf).map_err(|_| Fault::Io)
    }

    fn erase(&mut self, slot: usize) -> Result<(), Fault> {
        let offset = START + slot as u32 * SECTOR;
        self.0
            .blocking_erase(offset, offset + SECTOR)
            .map_err(|_| Fault::Io)
    }

    fn program(&mut self, slot: usize, page: usize, data: &[u8; PAGE]) -> Result<(), Fault> {
        let offset = START + slot as u32 * SECTOR + (page * PAGE) as u32;
        self.0.blocking_write(offset, data).map_err(|_| Fault::Io)
    }
}

pub struct FlashKeyStore<'d>(pub Journal<Storage<'d>>);

impl KeyStore for FlashKeyStore<'_> {
    fn save_keys(&mut self, keys: &[Words]) -> Result<(), ()> {
        self.0.save(keys).map_err(|_| ())
    }
}
