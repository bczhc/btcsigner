//! Device-wide preferences. Neither network's key journal participates in a save.
use super::{BLANK, CHECKSUM, COMMIT, Fault, Sectors, erase_checked};
use sha2::{Digest, Sha256};

const A: usize = 4;
const B: usize = 5;
const MAGIC: &[u8; 4] = b"CFG1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub morse_gap_units: u8,
}

impl Settings {
    pub const MIN_GAP: u8 = 3;
    pub const MAX_GAP: u8 = 20;

    fn valid(self) -> bool {
        (Self::MIN_GAP..=Self::MAX_GAP).contains(&self.morse_gap_units)
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self { morse_gap_units: 8 }
    }
}

fn read(store: &mut impl Sectors, slot: usize) -> Result<Option<(u64, Settings)>, Fault> {
    let mut page = BLANK;
    store.read(slot, 1, &mut page)?;
    if page != COMMIT {
        return Ok(None);
    }
    store.read(slot, 0, &mut page)?;
    let settings = Settings {
        morse_gap_units: page[12],
    };
    if &page[..4] != MAGIC
        || !settings.valid()
        || Sha256::digest(&page[..CHECKSUM])[..] != page[CHECKSUM..]
    {
        return Ok(None);
    }
    let generation = u64::from_le_bytes(page[4..12].try_into().unwrap());
    Ok(Some((generation, settings)))
}

// Return the latest settings and the inactive slot. Rescan even after an
// ambiguous write error so a retry always leaves the latest good copy alone.
fn current(store: &mut impl Sectors) -> Result<(Settings, u64, usize), Fault> {
    Ok(match (read(store, A)?, read(store, B)?) {
        (None, None) => (Settings::default(), 0, A),
        (Some((a, s)), Some((b, _))) if a > b => (s, a, B),
        (_, Some((b, s))) => (s, b, A),
        (Some((a, s)), None) => (s, a, B),
    })
}

pub(super) fn load(store: &mut impl Sectors) -> Result<Settings, Fault> {
    Ok(current(store)?.0)
}

pub(super) fn save(store: &mut impl Sectors, settings: Settings) -> Result<(), Fault> {
    if !settings.valid() {
        return Err(Fault::Damaged);
    }
    let (previous, generation, target) = current(store)?;
    if settings == previous {
        return Ok(());
    }
    let generation = generation.checked_add(1).ok_or(Fault::Damaged)?;
    let mut page = BLANK;
    page[..4].copy_from_slice(MAGIC);
    page[4..12].copy_from_slice(&generation.to_le_bytes());
    page[12] = settings.morse_gap_units;
    let digest = Sha256::digest(&page[..CHECKSUM]);
    page[CHECKSUM..].copy_from_slice(&digest);

    erase_checked(store, target)?;
    store.program(target, 0, &page)?;
    let mut check = BLANK;
    store.read(target, 0, &mut check)?;
    if check != page {
        return Err(Fault::Io);
    }
    store.program(target, 1, &COMMIT)?;
    if read(store, target)? != Some((generation, settings)) {
        return Err(Fault::Io);
    }
    Ok(())
}
