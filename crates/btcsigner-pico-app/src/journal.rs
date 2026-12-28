//! Two erase sectors, one data page and separate commit and cleanup pages.
//! Page programming never touches the currently committed record.
use crate::{
    app::{MAX_KEYS, MNEMONIC_WORDS},
    bip39,
};
use heapless::Vec;
use sha2::{Digest, Sha256};

pub const PAGE: usize = 256;
pub type Words = [u16; MNEMONIC_WORDS];
pub type Keys = Vec<Words, MAX_KEYS>;
const TAG: &[u8; 4] = b"BTS2";
const CHECKSUM: usize = PAGE - 32;
const COMMIT: [u8; PAGE] = [0; PAGE];
const BLANK: [u8; PAGE] = [0xff; PAGE];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Io,
    Damaged,
    InvalidKeys,
    Cleanup,
}

pub trait Sectors {
    fn read(&mut self, slot: usize, page: usize, buf: &mut [u8; PAGE]) -> Result<(), Fault>;
    fn erase(&mut self, slot: usize) -> Result<(), Fault>;
    fn program(&mut self, slot: usize, page: usize, data: &[u8; PAGE]) -> Result<(), Fault>;
}

struct Record {
    slot: usize,
    generation: u64,
    keys: Keys,
    // A deletion can leave old material even if a torn erase destroys its header.
    purge_previous: bool,
}

fn decode_keys(payload: &[u8]) -> Option<Keys> {
    let count = payload[0] as usize;
    if count > MAX_KEYS {
        return None;
    }
    let mut keys = Keys::new();
    for item in payload[1..].chunks_exact(24).take(count) {
        let mut words = [0; MNEMONIC_WORDS];
        for (word, bytes) in words.iter_mut().zip(item.chunks_exact(2)) {
            *word = u16::from_le_bytes([bytes[0], bytes[1]]);
        }
        if !bip39::verify_checksum_12(&words) {
            return None;
        }
        keys.push(words).ok()?;
    }
    (keys.len() == count).then_some(keys)
}

fn encode(generation: u64, purge: bool, keys: &[Words]) -> Result<[u8; PAGE], Fault> {
    if keys.len() > MAX_KEYS || keys.iter().any(|w| !bip39::verify_checksum_12(w)) {
        return Err(Fault::InvalidKeys);
    }
    let mut data = BLANK;
    data[..4].copy_from_slice(TAG);
    data[4..12].copy_from_slice(&generation.to_le_bytes());
    data[12] = purge as u8;
    data[13] = keys.len() as u8;
    for (dst, word) in data[14..CHECKSUM]
        .chunks_exact_mut(2)
        .zip(keys.iter().flatten())
    {
        dst.copy_from_slice(&word.to_le_bytes());
    }
    let hash = Sha256::digest(&data[..CHECKSUM]);
    data[CHECKSUM..].copy_from_slice(&hash);
    Ok(data)
}

enum Slot {
    Empty,
    Invalid,
    Valid(Record),
}

fn scan(store: &mut impl Sectors, slot: usize) -> Result<Slot, Fault> {
    let mut data = BLANK;
    let mut marker = BLANK;
    store.read(slot, 0, &mut data)?;
    store.read(slot, 1, &mut marker)?;
    if data == BLANK && marker == BLANK {
        return Ok(Slot::Empty);
    }
    // Legacy BTCM was only ever stored in the final physical sector.
    let (generation, purge_previous, payload) =
        if slot == 1 && &data[..4] == b"BTCM" && marker == BLANK {
            (0, false, &data[4..])
        } else if &data[..4] == TAG
            && marker == COMMIT
            && Sha256::digest(&data[..CHECKSUM])[..] == data[CHECKSUM..]
        {
            (
                u64::from_le_bytes(data[4..12].try_into().unwrap()),
                data[12] != 0,
                &data[13..CHECKSUM],
            )
        } else {
            return Ok(Slot::Invalid);
        };
    Ok(match decode_keys(payload) {
        Some(keys) => Slot::Valid(Record {
            slot,
            generation,
            keys,
            purge_previous,
        }),
        None => Slot::Invalid,
    })
}

fn erase_checked(store: &mut impl Sectors, slot: usize) -> Result<(), Fault> {
    store.erase(slot)?;
    let mut done = BLANK;
    store.read(slot, 2, &mut done)?;
    if done != BLANK || !matches!(scan(store, slot)?, Slot::Empty) {
        return Err(Fault::Io);
    }
    Ok(())
}

// Mark cleanup complete before reusing the old sector. Without this marker,
// a later damaged *newer* record could be erased on boot by an old deletion.
fn finish_deletion(store: &mut impl Sectors, slot: usize, other_used: bool) -> Result<(), Fault> {
    let mut done = BLANK;
    store.read(slot, 2, &mut done)?;
    if done != COMMIT {
        if other_used {
            erase_checked(store, 1 - slot)?;
        }
        store.program(slot, 2, &COMMIT)?;
        store.read(slot, 2, &mut done)?;
        if done != COMMIT {
            return Err(Fault::Io);
        }
    }
    Ok(())
}

pub struct Journal<S> {
    store: S,
    current: Option<Record>,
    writable: bool,
    recovered: bool,
}

impl<S: Sectors> Journal<S> {
    pub fn open(mut store: S) -> Result<Self, Fault> {
        let a = scan(&mut store, 0)?;
        let b = scan(&mut store, 1)?;
        let (current, recovered, other_used) = match (a, b) {
            (Slot::Empty, Slot::Empty) => (None, false, false),
            (Slot::Valid(a), Slot::Valid(b)) => {
                if a.generation == b.generation {
                    return Err(Fault::Damaged);
                }
                (
                    Some(if a.generation > b.generation { a } else { b }),
                    false,
                    true,
                )
            }
            (Slot::Valid(r), other) | (other, Slot::Valid(r)) => {
                let invalid = matches!(other, Slot::Invalid);
                (Some(r), invalid, invalid)
            }
            _ => return Err(Fault::Damaged),
        };
        if let Some(r) = &current {
            if r.purge_previous {
                finish_deletion(&mut store, r.slot, other_used).map_err(|_| Fault::Cleanup)?;
            }
        }
        Ok(Self {
            store,
            current,
            writable: true,
            recovered,
        })
    }

    pub fn keys(&self) -> &[Words] {
        self.current.as_ref().map_or(&[], |r| r.keys.as_slice())
    }

    pub fn needs_reopen(&self) -> bool {
        !self.writable
    }

    pub fn recovered(&self) -> bool {
        self.recovered
    }

    pub fn save(&mut self, keys: &[Words]) -> Result<(), Fault> {
        if !self.writable {
            return Err(Fault::Io);
        }
        let (target, generation) = match &self.current {
            None => (0, 1),
            Some(r) => (
                1 - r.slot,
                r.generation.checked_add(1).ok_or(Fault::Damaged)?,
            ),
        };
        let purge = self.keys().iter().any(|k| !keys.contains(k));
        let mut data = encode(generation, purge, keys)?;
        // After an ambiguous I/O failure, require a fresh scan before any further write.
        self.writable = false;
        erase_checked(&mut self.store, target)?;
        self.store.program(target, 0, &data)?;
        let mut readback = BLANK;
        self.store.read(target, 0, &mut readback)?;
        if readback != data {
            return Err(Fault::Io);
        }
        bip39::zeroize_bytes(&mut data);
        bip39::zeroize_bytes(&mut readback);
        self.store.program(target, 1, &COMMIT)?;
        let Slot::Valid(record) = scan(&mut self.store, target)? else {
            return Err(Fault::Io);
        };
        if record.generation != generation || record.keys.as_slice() != keys {
            return Err(Fault::Io);
        }
        self.current = Some(record);
        if purge {
            finish_deletion(&mut self.store, target, true).map_err(|_| Fault::Cleanup)?;
        }
        self.writable = true;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Only the three used pages of each sector. NOR writes can clear bits only.
    #[derive(Clone)]
    struct Flash {
        slots: [[[u8; PAGE]; 3]; 2],
        cut: Option<(usize, usize)>,
        fail_read: bool,
    }

    impl Flash {
        fn blank() -> Self {
            Self {
                slots: [[BLANK; 3]; 2],
                cut: None,
                fail_read: false,
            }
        }

        fn next_cut(&mut self) -> Option<usize> {
            match self.cut {
                Some((0, n)) => {
                    self.cut = None;
                    Some(n)
                }
                Some((op, n)) => {
                    self.cut = Some((op - 1, n));
                    None
                }
                None => None,
            }
        }
    }

    impl Sectors for Flash {
        fn read(&mut self, slot: usize, page: usize, buf: &mut [u8; PAGE]) -> Result<(), Fault> {
            if self.fail_read {
                return Err(Fault::Io);
            }
            *buf = self.slots[slot][page];
            Ok(())
        }
        fn erase(&mut self, slot: usize) -> Result<(), Fault> {
            let cut = self.next_cut();
            self.slots[slot].as_flattened_mut()[..cut.unwrap_or(3 * PAGE)].fill(0xff);
            if cut.is_some() {
                Err(Fault::Io)
            } else {
                Ok(())
            }
        }
        fn program(&mut self, slot: usize, page: usize, data: &[u8; PAGE]) -> Result<(), Fault> {
            let cut = self.next_cut();
            for (dst, src) in self.slots[slot][page]
                .iter_mut()
                .zip(data)
                .take(cut.unwrap_or(PAGE))
            {
                *dst &= src;
            }
            if cut.is_some() {
                Err(Fault::Io)
            } else {
                Ok(())
            }
        }
    }

    fn words(n: u8) -> Words {
        bip39::entropy_to_indices_12(&[n; 16])
    }

    fn interrupt(flash: &Flash, new: &[Words], deletion: bool) {
        let old = Journal::open(flash.clone()).unwrap();
        for op in 0..if deletion { 5 } else { 3 } {
            let len = if op == 0 || op == 3 { 3 * PAGE } else { PAGE };
            for n in [0, 1, 4, 13, 65, 128, 224, 255, len - 1, len] {
                let mut j = Journal::open(flash.clone()).unwrap();
                j.store.cut = Some((op, n));
                assert!(j.save(new).is_err());
                assert!(j.needs_reopen());
                assert_eq!(j.save(new), Err(Fault::Io));
                let reopened = Journal::open(j.store).unwrap();
                let committed = op > 2 || (op == 2 && n == PAGE);
                assert_eq!(
                    reopened.keys(),
                    if committed { new } else { old.keys() },
                    "op={op}, n={n}"
                );
                if deletion && committed {
                    assert_eq!(
                        reopened.store.slots[old.current.as_ref().unwrap().slot],
                        [BLANK; 3]
                    );
                }
            }
        }
    }

    #[test]
    fn power_loss_during_legacy_migration_update_and_deletion() {
        let mut flash = Flash::blank();
        let page = &mut flash.slots[1][0];
        page[..5].copy_from_slice(b"BTCM\x01");
        for (dst, word) in page[5..].chunks_exact_mut(2).zip(words(1)) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        let mut j = Journal::open(flash).unwrap();
        assert_eq!(j.keys(), &[words(1)]);
        interrupt(&j.store, &[words(1), words(2)], false);
        j.save(&[words(1), words(2)]).unwrap();
        interrupt(&j.store, &[words(1), words(2), words(3)], false);
        interrupt(&j.store, &[words(2)], true);
        j.save(&[words(2)]).unwrap();
        let mut j = Journal::open(j.store).unwrap();
        j.save(&[words(2), words(3)]).unwrap();
        j.store.slots[0][0][80] ^= 1;
        let recovered = Journal::open(j.store).unwrap();
        assert!(recovered.recovered());
        assert_eq!(recovered.keys(), &[words(2)]);
        assert_ne!(recovered.store.slots[0][0], BLANK);
    }

    #[test]
    fn invalid_or_unreadable_is_never_treated_as_an_empty_wallet() {
        let mut j = Journal::open(Flash::blank()).unwrap();
        assert!(j.keys().is_empty());
        assert_eq!(j.save(&[words(0); MAX_KEYS + 1]), Err(Fault::InvalidKeys));
        let mut bad = words(1);
        bad[11] ^= 1;
        assert_eq!(j.save(&[bad]), Err(Fault::InvalidKeys));
        j.save(&[words(0); MAX_KEYS]).unwrap();
        assert_eq!(j.keys().len(), MAX_KEYS);
        for i in 0..PAGE {
            let mut flash = j.store.clone();
            flash.slots[0][0][i] ^= 1;
            assert!(matches!(Journal::open(flash), Err(Fault::Damaged)));
        }
        j.store.fail_read = true;
        assert!(matches!(Journal::open(j.store), Err(Fault::Io)));
        let mut flash = Flash::blank();
        flash.slots[1][0][..5].copy_from_slice(b"BTCM\x01");
        assert!(matches!(Journal::open(flash), Err(Fault::Damaged)));
    }
}
