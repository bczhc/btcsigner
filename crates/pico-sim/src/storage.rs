//! File order follows logical slots. Settings follow the original four key sectors.
use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Seek, SeekFrom, Write},
    path::Path,
};

use btcsigner_pico_app::journal::{
    Fault, KEY_STORAGE_SIZE, PAGE, SECTOR_SIZE, STORAGE_SIZE, Sectors,
};

pub struct SimFlash {
    bytes: Vec<u8>,
    file: Option<File>,
}

impl SimFlash {
    pub fn open(path: Option<&Path>) -> io::Result<Self> {
        let mut bytes = vec![0xff; STORAGE_SIZE];
        let Some(path) = path else {
            return Ok(Self { bytes, file: None });
        };
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = match options.create_new(true).open(path) {
            Ok(mut file) => {
                file.write_all(&bytes)?;
                file.sync_data()?;
                file
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                let mut file = options.create_new(false).open(path)?;
                let len = file.metadata()?.len();
                if len != STORAGE_SIZE as u64 && len != KEY_STORAGE_SIZE as u64 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "expected a 16 or 24 KiB flash image. Keep the old file and use a new --flash path",
                    ));
                }
                file.read_exact(&mut bytes[..len as usize])?;
                file
            }
            Err(e) => return Err(e),
        };
        Ok(Self {
            bytes,
            file: Some(file),
        })
    }

    fn persist(&mut self, offset: usize, len: usize) -> Result<(), Fault> {
        if let Some(file) = &mut self.file {
            // Leave 16 KiB images untouched until the first settings change.
            if offset >= KEY_STORAGE_SIZE
                && file.metadata().map_err(|_| Fault::Io)?.len() == KEY_STORAGE_SIZE as u64
            {
                // Set the final length first so interruption cannot leave a
                // partially appended image that refuses to open on restart.
                file.set_len(STORAGE_SIZE as u64)
                    .and_then(|_| file.seek(SeekFrom::Start(KEY_STORAGE_SIZE as u64)))
                    .and_then(|_| file.write_all(&self.bytes[KEY_STORAGE_SIZE..]))
                    .and_then(|_| file.sync_data())
                    .map_err(|_| Fault::Io)?;
                return Ok(());
            }
            file.seek(SeekFrom::Start(offset as u64))
                .and_then(|_| file.write_all(&self.bytes[offset..offset + len]))
                .and_then(|_| file.sync_data())
                .map_err(|_| Fault::Io)?;
        }
        Ok(())
    }
}

impl Sectors for SimFlash {
    fn read(&mut self, slot: usize, page: usize, buf: &mut [u8; PAGE]) -> Result<(), Fault> {
        let offset = slot * SECTOR_SIZE + page * PAGE;
        buf.copy_from_slice(&self.bytes[offset..offset + PAGE]);
        Ok(())
    }

    fn erase(&mut self, slot: usize) -> Result<(), Fault> {
        let offset = slot * SECTOR_SIZE;
        self.bytes[offset..offset + SECTOR_SIZE].fill(0xff);
        self.persist(offset, SECTOR_SIZE)
    }

    fn program(&mut self, slot: usize, page: usize, data: &[u8; PAGE]) -> Result<(), Fault> {
        let offset = slot * SECTOR_SIZE + page * PAGE;
        for (byte, value) in self.bytes[offset..offset + PAGE].iter_mut().zip(data) {
            *byte &= value;
        }
        self.persist(offset, PAGE)
    }
}
