//! Each network has two erase sectors, key and optional memo pages, separate commit and cleanup pages.
//! Each update commits a new record before retiring the previous one.
use crate::{
    app::{MAX_KEYS, MNEMONIC_WORDS},
    bip39,
};
use bitcoin::Network;
use btcsigner_core::derivation::{Coordinates, MAX_CHILD};
use heapless::Vec;
use sha2::{Digest, Sha256};

mod settings;
pub use settings::Settings;

pub const PAGE: usize = 256;
pub type Words = [u16; MNEMONIC_WORDS];
pub const MEMO_LEN: usize = 24;
pub type Memo = heapless::String<MEMO_LEN>;

/// Both the cached record and temporary save/decode lists own their cleanup.
#[derive(Default)]
pub struct Keys {
    words: Vec<Words, MAX_KEYS>,
    pub(crate) paths: [Coordinates; MAX_KEYS],
    pub(crate) memos: [Memo; MAX_KEYS],
}

impl Keys {
    pub(crate) fn push(&mut self, words: Words) -> Result<(), Fault> {
        self.words.push(words).map_err(|_| Fault::InvalidKeys)
    }

    pub(crate) fn push_blank(&mut self) -> Option<&mut Words> {
        self.push([0; MNEMONIC_WORDS]).ok()?;
        self.words.last_mut()
    }
}

impl core::ops::Deref for Keys {
    type Target = Vec<Words, MAX_KEYS>;
    fn deref(&self) -> &Self::Target {
        &self.words
    }
}

impl Drop for Keys {
    fn drop(&mut self) {
        for word in self.words.iter_mut().flatten() {
            unsafe { core::ptr::write_volatile(word, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}

struct SecretPage([u8; PAGE]);

impl Drop for SecretPage {
    fn drop(&mut self) {
        bip39::zeroize_bytes(&mut self.0);
    }
}

pub const SECTOR_SIZE: usize = 4096;
pub const KEY_STORAGE_SIZE: usize = 4 * SECTOR_SIZE;
pub const STORAGE_SIZE: usize = KEY_STORAGE_SIZE + 2 * SECTOR_SIZE;

// Keep slots 0..4 at their existing offsets in the last 16 KiB. Slots 4 and 5
// are device settings and are physically before the keys on the Pico.
fn first_slot(network: Network) -> Result<usize, Fault> {
    match network {
        Network::Testnet4 => Ok(0),
        Network::Bitcoin => Ok(2),
        _ => Err(Fault::Network),
    }
}

fn old_tag(slot: usize) -> &'static [u8; 4] {
    if slot < 2 { b"BT3T" } else { b"BT3M" }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadStatus {
    Normal,
    Recovered,
    Legacy,
}

pub trait KeyStore {
    fn paths(&self) -> &[Coordinates];
    /// A failed selection leaves the previously selected network unchanged.
    fn load_keys(&mut self, network: Network) -> Result<(&[Words], LoadStatus), Fault>;
    fn memos(&self) -> &[Memo];
    fn save_record(&mut self, network: Network, keys: &Keys) -> Result<(), Fault>;
    fn load_settings(&mut self) -> Result<Settings, Fault>;
    fn save_settings(&mut self, settings: Settings) -> Result<(), Fault>;
}
const CHECKSUM: usize = PAGE - 32;
const COMMIT: [u8; PAGE] = [0; PAGE];
const BLANK: [u8; PAGE] = [0xff; PAGE];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    Io,
    Damaged,
    InvalidKeys,
    Network,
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

// BT4 keeps the same 24 bytes per key as BT3. Store the original BIP39
// entropy (the four checksum bits are deterministic), then two LE u32s.
// The high index bit selects change.
fn tag(slot: usize) -> &'static [u8; 4] {
    if slot < 2 { b"BT4T" } else { b"BT4M" }
}

fn decode_bt4(payload: &[u8]) -> Option<Keys> {
    let count = payload[0] as usize;
    if count > MAX_KEYS {
        return None;
    }
    let mut keys = Keys::default();
    for (i, item) in payload[1..].chunks_exact(24).take(count).enumerate() {
        let account = u32::from_le_bytes(item[16..20].try_into().ok()?);
        let index = u32::from_le_bytes(item[20..].try_into().ok()?);
        keys.paths[i] = Coordinates::new(account, index > MAX_CHILD, index & MAX_CHILD)?;
        keys.push(bip39::entropy_to_indices_12(item[..16].try_into().ok()?))
            .ok()?;
    }
    (keys.len() == count).then_some(keys)
}

fn encode(
    data: &mut [u8; PAGE],
    slot: usize,
    generation: u64,
    purge: bool,
    keys: &Keys,
) -> Result<(), Fault> {
    data.fill(0xff);
    data[..4].copy_from_slice(tag(slot));
    data[4..12].copy_from_slice(&generation.to_le_bytes());
    data[12] = purge as u8;
    data[13] = keys.len() as u8;
    for (i, words) in keys.iter().enumerate() {
        let dst = &mut data[14 + i * 24..][..24];
        if !bip39::write_entropy(words, (&mut dst[..16]).try_into().unwrap()) {
            return Err(Fault::InvalidKeys);
        }
        let path = keys.paths[i];
        dst[16..20].copy_from_slice(&path.account().to_le_bytes());
        let index = path.index() | ((path.change() as u32) << 31);
        dst[20..].copy_from_slice(&index.to_le_bytes());
    }
    let hash = Sha256::digest(&data[..CHECKSUM]);
    data[CHECKSUM..].copy_from_slice(&hash);
    Ok(())
}

// Bind the optional memo page to the exact key record (including network,
// generation and order). A torn or damaged label must never hide a valid key.
fn memo_checksum(data: &[u8; PAGE], page: &[u8; PAGE]) -> [u8; 32] {
    Sha256::new()
        .chain_update(&data[CHECKSUM..])
        .chain_update(&page[..CHECKSUM])
        .finalize()
        .into()
}

fn encode_memos(data: &[u8; PAGE], keys: &Keys) -> [u8; PAGE] {
    let mut page = BLANK;
    page[..4].copy_from_slice(b"MEM1");
    for (dst, memo) in page[4..CHECKSUM]
        .chunks_exact_mut(MEMO_LEN)
        .zip(&keys.memos[..keys.len()])
    {
        dst[..memo.len()].copy_from_slice(memo.as_bytes());
    }
    let checksum = memo_checksum(data, &page);
    page[CHECKSUM..].copy_from_slice(&checksum);
    page
}

fn read_memos(data: &[u8; PAGE], page: &[u8; PAGE], keys: &mut Keys) {
    if &page[..4] != b"MEM1" || page[CHECKSUM..] != memo_checksum(data, page) {
        return;
    }
    let count = keys.len();
    for (src, memo) in page[4..CHECKSUM]
        .chunks_exact(MEMO_LEN)
        .zip(&mut keys.memos[..count])
    {
        let n = src.iter().position(|&v| v == 0xff).unwrap_or(MEMO_LEN);
        if src[..n].iter().all(|v| (32..=126).contains(v)) {
            let _ = memo.push_str(core::str::from_utf8(&src[..n]).unwrap());
        }
    }
}

enum Slot {
    Empty,
    Legacy(u64),
    Invalid,
    Valid(Record),
}

fn scan(store: &mut impl Sectors, slot: usize) -> Result<Slot, Fault> {
    let mut page = SecretPage(BLANK);
    let data = &mut page.0;
    let mut marker = BLANK;
    store.read(slot, 0, data)?;
    store.read(slot, 1, &mut marker)?;
    if *data == BLANK && marker == BLANK {
        // A torn erase can leave the old cleanup marker programmed.
        store.read(slot, 2, &mut marker)?;
        if marker == BLANK {
            store.read(slot, 3, &mut marker)?;
        }
        return Ok(if marker == BLANK {
            Slot::Empty
        } else {
            Slot::Invalid
        });
    }
    // Recognize obsolete headers only. Signal manual reimport
    // without exposing any of those words to the application.
    if slot == 3 && &data[..4] == b"BTCM" && marker == BLANK {
        return Ok(Slot::Legacy(0));
    }
    if marker != COMMIT || Sha256::digest(&data[..CHECKSUM])[..] != data[CHECKSUM..] {
        return Ok(Slot::Invalid);
    }
    let generation = u64::from_le_bytes(data[4..12].try_into().unwrap());
    if &data[..4] == old_tag(slot) || (slot >= 2 && &data[..4] == b"BTS2") {
        return Ok(Slot::Legacy(generation));
    }
    let payload = &data[13..CHECKSUM];
    let decoded = if &data[..4] == tag(slot) {
        decode_bt4(payload)
    } else {
        None
    };
    Ok(match decoded {
        Some(mut keys) => {
            store.read(slot, 3, &mut marker)?;
            read_memos(data, &marker, &mut keys);
            Slot::Valid(Record {
                slot,
                generation,
                keys,
                purge_previous: data[12] != 0,
            })
        }
        None => Slot::Invalid,
    })
}

fn erase_checked(store: &mut impl Sectors, slot: usize) -> Result<(), Fault> {
    store.erase(slot)?;
    if !matches!(scan(store, slot)?, Slot::Empty) {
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
            erase_checked(store, slot ^ 1)?;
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
    network: Option<Network>,
    current: Option<Record>,
    writable: bool,
    legacy_slot: Option<usize>,
}

impl<S: Sectors> Journal<S> {
    pub fn new(store: S) -> Self {
        Self {
            store,
            network: None,
            current: None,
            writable: true,
            legacy_slot: None,
        }
    }

    pub fn needs_reopen(&self) -> bool {
        !self.writable
    }

    fn keys(&self) -> &[Words] {
        self.current.as_ref().map_or(&[], |r| r.keys.as_slice())
    }
}

impl<S: Sectors> KeyStore for Journal<S> {
    fn load_settings(&mut self) -> Result<Settings, Fault> {
        settings::load(&mut self.store)
    }

    fn save_settings(&mut self, settings: Settings) -> Result<(), Fault> {
        if !self.writable {
            return Err(Fault::Io);
        }
        settings::save(&mut self.store, settings)
    }

    fn load_keys(&mut self, network: Network) -> Result<(&[Words], LoadStatus), Fault> {
        if !self.writable {
            return Err(Fault::Io);
        }
        let start = first_slot(network)?;
        let a = scan(&mut self.store, start)?;
        let b = scan(&mut self.store, start + 1)?;
        use LoadStatus::*;
        // Keep the newest obsolete record intact until a new network
        // record commits. Never decode its keys into either network.
        let legacy_slot = match (&a, &b) {
            (Slot::Legacy(x), Slot::Legacy(y)) => Some(if x > y { start } else { start + 1 }),
            // A torn erase of an older BTS2 can even retain its commit page.
            (Slot::Legacy(_), Slot::Empty | Slot::Invalid) => Some(start),
            (Slot::Empty | Slot::Invalid, Slot::Legacy(_)) => Some(start + 1),
            _ => None,
        };
        let (current, status, other_used) = match (a, b) {
            (Slot::Empty, Slot::Empty) => (None, Normal, false),
            _ if legacy_slot.is_some() => (None, Legacy, false),
            (Slot::Valid(a), Slot::Valid(b)) => {
                if a.generation == b.generation {
                    return Err(Fault::Damaged);
                }
                (
                    Some(if a.generation > b.generation { a } else { b }),
                    Normal,
                    true,
                )
            }
            (Slot::Valid(r), other) | (other, Slot::Valid(r)) => {
                let used = !matches!(other, Slot::Empty);
                (Some(r), if used { Recovered } else { Normal }, used)
            }
            _ => return Err(Fault::Damaged),
        };
        if let Some(r) = &current {
            if r.purge_previous {
                finish_deletion(&mut self.store, r.slot, other_used).map_err(|_| Fault::Cleanup)?;
            }
        }
        self.network = Some(network);
        self.current = current;
        self.legacy_slot = legacy_slot;
        Ok((self.keys(), status))
    }

    fn paths(&self) -> &[Coordinates] {
        self.current
            .as_ref()
            .map_or(&[], |r| &r.keys.paths[..r.keys.len()])
    }

    fn memos(&self) -> &[Memo] {
        self.current
            .as_ref()
            .map_or(&[], |r| &r.keys.memos[..r.keys.len()])
    }

    fn save_record(&mut self, network: Network, keys: &Keys) -> Result<(), Fault> {
        if !self.writable {
            return Err(Fault::Io);
        }
        if self.network != Some(network) {
            return Err(Fault::Network);
        }
        let (target, generation) = match &self.current {
            None => (
                self.legacy_slot.map_or(first_slot(network)?, |old| old ^ 1),
                1,
            ),
            Some(r) => (
                r.slot ^ 1,
                r.generation.checked_add(1).ok_or(Fault::Damaged)?,
            ),
        };
        let purge = self.legacy_slot.is_some()
            || self.keys().len() > keys.len()
            || self.keys().iter().any(|k| !keys.contains(k))
            || self
                .memos()
                .iter()
                .zip(&keys.memos)
                .any(|(old, new)| !old.is_empty() && old != new);
        {
            let mut data = SecretPage(BLANK);
            encode(&mut data.0, target, generation, purge, keys)?;
            // After an ambiguous I/O failure, require a fresh scan before any further write.
            self.writable = false;
            erase_checked(&mut self.store, target)?;
            self.store.program(target, 0, &data.0)?;
            let mut readback = SecretPage(BLANK);
            self.store.read(target, 0, &mut readback.0)?;
            if readback.0 != data.0 {
                return Err(Fault::Io);
            }
            if keys.memos[..keys.len()].iter().any(|m| !m.is_empty()) {
                let page = encode_memos(&data.0, keys);
                self.store.program(target, 3, &page)?;
                self.store.read(target, 3, &mut readback.0)?;
                if readback.0 != page {
                    return Err(Fault::Io);
                }
            }
        }
        self.store.program(target, 1, &COMMIT)?;
        let Slot::Valid(record) = scan(&mut self.store, target)? else {
            return Err(Fault::Io);
        };
        if record.generation != generation
            || record.keys.as_slice() != keys.as_slice()
            || record.keys.paths != keys.paths
            || record.keys.memos != keys.memos
        {
            return Err(Fault::Io);
        }
        self.current = Some(record);
        self.legacy_slot = None;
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

    fn old_page(slot: usize, generation: u64, words: Words) -> [u8; PAGE] {
        let mut page = BLANK;
        page[..4].copy_from_slice(old_tag(slot));
        page[4..12].copy_from_slice(&generation.to_le_bytes());
        page[12] = 0;
        page[13] = 1;
        for (dst, word) in page[14..].chunks_exact_mut(2).zip(words) {
            dst.copy_from_slice(&word.to_le_bytes());
        }
        let hash = Sha256::digest(&page[..CHECKSUM]);
        page[CHECKSUM..].copy_from_slice(&hash);
        page
    }

    impl Journal<Flash> {
        fn save_keys(&mut self, network: Network, words: &[Words]) -> Result<(), Fault> {
            let mut keys = Keys::default();
            for &entry in words {
                keys.push(entry)?;
            }
            self.save_record(network, &keys)
        }
    }

    // Only the four used pages of each sector. NOR writes can clear bits only.
    #[derive(Clone)]
    struct Flash {
        slots: [[[u8; PAGE]; 4]; 6],
        cut: Option<(usize, usize)>,
        fail_read: bool,
    }

    impl Flash {
        fn blank() -> Self {
            Self {
                slots: [[BLANK; 4]; 6],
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
            self.slots[slot].as_flattened_mut()[..cut.unwrap_or(4 * PAGE)].fill(0xff);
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

    const MAIN: Network = Network::Bitcoin;
    const TEST: Network = Network::Testnet4;

    fn open(store: Flash, network: Network) -> Journal<Flash> {
        let mut j = Journal::new(store);
        j.load_keys(network).unwrap();
        j
    }

    fn interrupt(flash: &Flash, net: Network, new: &[Words], deletion: bool) {
        let old = open(flash.clone(), net);
        let other = first_slot(net).unwrap() ^ 2;
        for op in 0..if deletion { 5 } else { 3 } {
            let len = if op == 0 || op == 3 { 4 * PAGE } else { PAGE };
            for n in [0, 1, 4, 13, 65, 128, 224, 255, len - 1, len] {
                let mut j = open(flash.clone(), net);
                j.store.cut = Some((op, n));
                assert!(j.save_keys(net, new).is_err());
                assert!(j.needs_reopen());
                assert_eq!(j.save_keys(net, new), Err(Fault::Io));
                let reopened = open(j.store, net);
                let committed = op > 2 || (op == 2 && n == PAGE);
                assert_eq!(
                    reopened.keys(),
                    if committed { new } else { old.keys() },
                    "op={op}, n={n}"
                );
                assert_eq!(
                    reopened.store.slots[other..other + 2],
                    flash.slots[other..other + 2]
                );
                if deletion && committed {
                    assert_eq!(
                        reopened.store.slots[old.current.as_ref().unwrap().slot],
                        [BLANK; 4]
                    );
                }
            }
        }
    }

    #[test]
    fn bt3_is_not_loaded_and_bt4_path_edits_are_atomic() {
        for net in [MAIN, TEST] {
            let slot = first_slot(net).unwrap();
            let mut flash = Flash::blank();
            flash.slots[slot][0] = old_page(slot, 7, words(37));
            flash.slots[slot][1] = COMMIT;
            let mut j = Journal::new(flash);
            assert_eq!(j.load_keys(net).unwrap(), (&[][..], LoadStatus::Legacy));
            assert!(j.paths().is_empty());
            let mut keys = Keys::default();
            keys.push(words(37)).unwrap();
            keys.memos[0].push_str("old").unwrap();
            j.save_record(net, &keys).unwrap();
            assert_eq!(j.store.slots[slot], [BLANK; 4]);
            let flash = j.store;
            keys.push(words(37)).unwrap();
            keys.paths[1] = Coordinates::new(1, true, 7).unwrap();
            keys.memos[1].push_str("new").unwrap();
            // Erase, data, memo, then commit. No partially written record can
            // change an existing key's derivation or reorder the new metadata.
            for op in 0..4 {
                for cut in [0, 16, 38, 128, 224, 255, 256] {
                    let mut j = open(flash.clone(), net);
                    j.store.cut = Some((op, cut));
                    assert!(j.save_record(net, &keys).is_err());
                    assert!(j.needs_reopen());
                    let reboot = open(j.store, net);
                    let n = if op == 3 && cut == PAGE { 2 } else { 1 };
                    assert_eq!(reboot.keys(), &keys[..n]);
                    assert_eq!(reboot.paths(), &keys.paths[..n]);
                    assert_eq!(reboot.memos(), &keys.memos[..n]);
                }
            }
            let mut j = open(flash, net);
            j.save_record(net, &keys).unwrap();
            let mut reboot = open(j.store, net);
            assert_eq!(reboot.paths(), &keys.paths[..2]);
            assert_eq!(reboot.memos(), &keys.memos[..2]);
            keys.paths[1] = Coordinates::default();
            reboot.save_record(net, &keys).unwrap();
            assert_eq!(open(reboot.store, net).paths(), &keys.paths[..2]);
        }
    }

    #[test]
    fn all_eight_paths_roundtrip_and_invalid_coordinates_rejected() {
        let mut j = open(Flash::blank(), TEST);
        let mut keys = Keys::default();
        for i in 0..MAX_KEYS {
            keys.push(words(i as u8)).unwrap();
            keys.paths[i] = Coordinates::new(MAX_CHILD - i as u32, i % 2 == 0, MAX_CHILD).unwrap();
        }
        j.save_record(TEST, &keys).unwrap();
        let j = open(j.store, TEST);
        assert_eq!(j.paths(), &keys.paths);
        assert_eq!(j.keys(), keys.as_slice());
        let mut flash = j.store;
        let page = &mut flash.slots[0][0];
        page[30..34].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        let hash = Sha256::digest(&page[..CHECKSUM]);
        page[CHECKSUM..].copy_from_slice(&hash);
        assert!(matches!(
            Journal::new(flash).load_keys(TEST),
            Err(Fault::Damaged)
        ));
    }

    #[test]
    fn settings_survive_torn_writes_and_leave_both_key_pairs_untouched() {
        let mut j = open(Flash::blank(), MAIN);
        j.save_keys(MAIN, &[words(1)]).unwrap();
        j.load_keys(TEST).unwrap();
        j.save_keys(TEST, &[words(2)]).unwrap();
        let keys = j.store.slots[..4].to_vec();
        let mut previous = Settings::default();
        for (units, bright, refresh, sleep, lock) in
            [(3, 0, 0, 1, 1), (20, 4, 3, 30, 60), (7, 1, 2, 10, 15)]
        {
            let next = Settings {
                morse_gap_units: units,
                oled_brightness: bright,
                oled_refresh: refresh,
                screen_off_mins: sleep,
                auto_lock_mins: lock,
            };
            for op in 0..3 {
                let end = if op == 0 { PAGE * 4 } else { PAGE };
                for n in [0, 1, 12, 16, 128, 224, 255, end - 1, end] {
                    let mut cut = Journal::new(j.store.clone());
                    cut.store.cut = Some((op, n));
                    assert!(cut.save_settings(next).is_err());
                    assert!(!cut.needs_reopen());
                    let mut reboot = Journal::new(cut.store);
                    let committed = op == 2 && n == PAGE;
                    assert_eq!(
                        reboot.load_settings().unwrap(),
                        if committed { next } else { previous }
                    );
                    reboot.save_settings(next).unwrap();
                    assert_eq!(reboot.load_settings().unwrap(), next);
                    assert_eq!(reboot.store.slots[..4], keys);
                }
            }
            j.save_settings(next).unwrap();
            assert_eq!(j.store.slots[..4], keys);
            assert_eq!(j.keys(), &[words(2)]);
            previous = next;
        }
        let settings = j.store.slots[4..].to_vec();
        j.save_keys(TEST, &[]).unwrap();
        assert_eq!(j.load_keys(MAIN).unwrap().0, &[words(1)]);
        j.save_keys(MAIN, &[]).unwrap();
        assert_eq!(j.store.slots[4..], settings);
    }

    #[test]
    fn settings_skip_repeated_writes_and_fall_back_on_invalid_records() {
        let mut j = Journal::new(Flash::blank());
        let slow = Settings {
            morse_gap_units: 12,
            oled_brightness: 4,
            oled_refresh: 3,
            screen_off_mins: 15,
            auto_lock_mins: 30,
        };
        let fast = Settings {
            morse_gap_units: 4,
            oled_brightness: 0,
            oled_refresh: 0,
            screen_off_mins: 1,
            auto_lock_mins: 2,
        };
        assert_eq!(j.load_settings().unwrap(), Settings::default());
        j.save_settings(slow).unwrap();
        j.store.cut = Some((0, 0));
        j.save_settings(slow).unwrap();
        assert_eq!(j.store.cut.take(), Some((0, 0)));
        j.save_settings(fast).unwrap();
        j.store.slots[5][0][17] ^= 1;
        assert_eq!(j.load_settings().unwrap(), slow);
        // A valid checksum cannot override supported ranges (gap, brightness, refresh, sleep, lock).
        for (idx, bad_val) in [
            (13, Settings::MAX_BRIGHTNESS + 1),
            (14, Settings::MAX_REFRESH + 1),
            (15, 0),
            (15, Settings::MAX_SCREEN_OFF_MINS + 1),
            (16, 0),
            (16, Settings::MAX_AUTO_LOCK_MINS + 1),
        ] {
            let mut copy = j.store.clone();
            let page = &mut copy.slots[4][0];
            page[idx] = bad_val;
            let hash = Sha256::digest(&page[..CHECKSUM]);
            page[CHECKSUM..].copy_from_slice(&hash);
            assert_eq!(
                Journal::new(copy).load_settings().unwrap(),
                Settings::default(),
                "idx={idx} bad_val={bad_val}"
            );
        }
        // Older CFG1 records with 0xFF in bytes 13..17 upgrade cleanly with defaults.
        let page = &mut j.store.slots[4][0];
        page[12] = 12;
        page[13] = 0xff;
        page[14] = 0xff;
        page[15] = 0xff;
        page[16] = 0xff;
        let hash = Sha256::digest(&page[..CHECKSUM]);
        page[CHECKSUM..].copy_from_slice(&hash);
        assert_eq!(
            j.load_settings().unwrap(),
            Settings {
                morse_gap_units: 12,
                ..Settings::default()
            }
        );
        j.save_settings(fast).unwrap();
        assert_eq!(j.load_settings().unwrap(), fast);
    }

    #[test]
    fn power_loss_and_recovery_stay_within_the_selected_pair() {
        for (net, other) in [(MAIN, TEST), (TEST, MAIN)] {
            let mut j = open(Flash::blank(), other);
            j.save_keys(other, &[words(9)]).unwrap();
            j.load_keys(net).unwrap();
            j.save_keys(net, &[words(1)]).unwrap();
            interrupt(&j.store, net, &[words(1), words(2)], false);
            j.save_keys(net, &[words(1), words(2)]).unwrap();
            interrupt(&j.store, net, &[words(1), words(2), words(3)], false);
            interrupt(&j.store, net, &[words(2)], true);
            j.save_keys(net, &[words(2)]).unwrap();
            let mut j = open(j.store, net);
            j.save_keys(net, &[words(2), words(3)]).unwrap();
            let slot = j.current.as_ref().unwrap().slot;
            j.store.slots[slot][0][80] ^= 1;
            let mut j = Journal::new(j.store);
            let (keys, status) = j.load_keys(net).unwrap();
            assert_eq!(status, LoadStatus::Recovered);
            assert_eq!(keys, &[words(2)]);
            assert_ne!(j.store.slots[slot][0], BLANK);
            assert_eq!(j.load_keys(other).unwrap().0, &[words(9)]);
        }
    }

    #[test]
    fn memo_commit_survives_interruption_and_damaged_memos_do_not_hide_keys() {
        for net in [MAIN, TEST] {
            let mut j = open(Flash::blank(), net);
            let mut keys = Keys::default();
            for i in 0..MAX_KEYS {
                keys.push(words(i as u8)).unwrap();
                keys.memos[i].push_str("abcdefghijklmnopqrstuvwx").unwrap();
            }
            j.save_keys(net, &keys).unwrap(); // previous firmware, page 3 blank
            assert!(j.memos().iter().all(|m| m.is_empty()));
            let old = j.store.clone();
            for op in 0..4 {
                for n in [0, 1, 128, 224, 255, 256] {
                    let mut cut = open(old.clone(), net);
                    cut.store.cut = Some((op, n));
                    assert!(cut.save_record(net, &keys).is_err());
                    let mut reboot = open(cut.store, net);
                    assert_eq!(reboot.keys(), keys.as_slice());
                    if op == 3 && n == PAGE {
                        assert_eq!(reboot.memos(), &keys.memos);
                    } else {
                        assert!(reboot.memos().iter().all(|m| m.is_empty()));
                    }
                    reboot.save_record(net, &keys).unwrap();
                    assert_eq!(open(reboot.store, net).memos(), &keys.memos);
                }
            }
            j.save_record(net, &keys).unwrap();
            let slot = j.current.as_ref().unwrap().slot;
            let previous = j.store.slots[slot][3];
            let mut damaged = j.store.clone();
            damaged.slots[slot][3][9] ^= 1;
            let reboot = open(damaged, net);
            assert_eq!(reboot.keys(), keys.as_slice());
            assert!(reboot.memos().iter().all(|m| m.is_empty()));

            // Editing a memo purges stale labels. Even an erase leaving only
            // page 3 dirty must be retried before marking cleanup complete.
            keys.memos[0].clear();
            j.store.cut = Some((4, 3 * PAGE + 20));
            assert_eq!(j.save_record(net, &keys), Err(Fault::Cleanup));
            let mut reboot = open(j.store, net);
            assert_eq!(reboot.memos(), &keys.memos);
            assert_eq!(reboot.store.slots[slot], [BLANK; 4]);
            reboot.store.slots[slot ^ 1][3] = previous;
            let reboot = open(reboot.store, net);
            assert_eq!(reboot.keys(), keys.as_slice());
            assert!(reboot.memos().iter().all(|m| m.is_empty()));
        }
    }

    #[test]
    fn torn_erase_of_a_previous_deletion_retries_cleanup() {
        for net in [MAIN, TEST] {
            let mut j = open(Flash::blank(), net);
            j.save_keys(net, &[words(1), words(2)]).unwrap();
            j.save_keys(net, &[words(2)]).unwrap();
            let old = j.current.as_ref().unwrap().slot;
            assert_eq!(j.store.slots[old][2], COMMIT);
            for n in [2 * PAGE, 2 * PAGE + 1, 3 * PAGE - 1] {
                let mut torn = open(j.store.clone(), net);
                torn.store.cut = Some((3, n));
                assert_eq!(torn.save_keys(net, &[]), Err(Fault::Cleanup));
                assert_ne!(torn.store.slots[old][2], BLANK);
                let reopened = open(torn.store, net);
                assert!(reopened.keys().is_empty());
                assert_eq!(reopened.store.slots[old], [BLANK; 4]);
                assert_eq!(reopened.store.slots[old ^ 1][2], COMMIT);
            }
        }
    }

    #[test]
    fn legacy_is_never_imported_or_erased_by_switching() {
        for old in [b"BTCM", b"BTS2"] {
            let mut flash = Flash::blank();
            let page = &mut flash.slots[3][0];
            if old == b"BTCM" {
                page[..5].copy_from_slice(b"BTCM\x01");
                for (dst, word) in page[5..].chunks_exact_mut(2).zip(words(1)) {
                    dst.copy_from_slice(&word.to_le_bytes());
                }
            } else {
                *page = old_page(3, 1, words(1));
                page[..4].copy_from_slice(old);
                let hash = Sha256::digest(&page[..CHECKSUM]);
                page[CHECKSUM..].copy_from_slice(&hash);
                flash.slots[3][1] = COMMIT;
            }
            check_interrupted_upgrade(&flash, 3);
            let mut j = Journal::new(flash.clone());
            assert_eq!(j.load_keys(MAIN).unwrap(), (&[][..], LoadStatus::Legacy));
            assert_eq!(j.load_keys(TEST).unwrap(), (&[][..], LoadStatus::Normal));
            j.save_keys(TEST, &[words(2)]).unwrap();
            assert_eq!(j.store.slots[2..], flash.slots[2..]);
            assert_eq!(j.load_keys(MAIN).unwrap().1, LoadStatus::Legacy);
            j.save_keys(MAIN, &[words(3)]).unwrap();
            assert_eq!(j.store.slots[3], [BLANK; 4]);
            assert_eq!(j.load_keys(MAIN).unwrap().0, &[words(3)]);
            assert_eq!(j.load_keys(TEST).unwrap().0, &[words(2)]);
        }
    }

    fn check_interrupted_upgrade(flash: &Flash, latest: usize) {
        // Each prefix before the commit completes must still allow manual reimport.
        for op in 0..3 {
            let end = match op {
                0 => 4 * PAGE,
                1 => PAGE,
                _ => PAGE - 1,
            };
            for n in 0..=end {
                let mut j = open(flash.clone(), MAIN);
                j.store.cut = Some((op, n));
                assert!(j.save_keys(MAIN, &[words(3)]).is_err());
                assert_eq!(j.store.slots[latest], flash.slots[latest]);
                let mut retry = Journal::new(j.store);
                assert_eq!(
                    retry.load_keys(MAIN),
                    Ok((&[][..], LoadStatus::Legacy)),
                    "op={op} n={n}"
                );
                assert_eq!(retry.store.slots[latest], flash.slots[latest]);
                retry.save_keys(MAIN, &[words(4)]).unwrap();
                let reopened = open(retry.store, MAIN);
                assert_eq!(reopened.keys(), &[words(4)]);
                assert_eq!(reopened.store.slots[latest], [BLANK; 4]);
                assert_eq!(reopened.store.slots[..2], flash.slots[..2]);
            }
        }
    }

    #[test]
    fn first_main_save_keeps_newest_legacy_sector_until_commit() {
        for latest in [2, 3] {
            let mut flash = Flash::blank();
            for slot in [2, 3] {
                let generation = if latest == slot { 5 } else { 4 };
                let mut page = old_page(slot, generation, words(1));
                page[..4].copy_from_slice(b"BTS2");
                let hash = Sha256::digest(&page[..CHECKSUM]);
                page[CHECKSUM..].copy_from_slice(&hash);
                flash.slots[slot][0] = page;
                flash.slots[slot][1] = COMMIT;
            }
            check_interrupted_upgrade(&flash, latest);
            let mut j = open(flash, MAIN);
            j.store.cut = Some((3, 128));
            assert_eq!(j.save_keys(MAIN, &[words(3)]), Err(Fault::Cleanup));
            let j = open(j.store, MAIN);
            assert_eq!(j.keys(), &[words(3)]);
            assert_eq!(j.store.slots[latest], [BLANK; 4]);
        }
    }

    #[test]
    fn both_networks_hold_eight_and_reject_misplaced_records() {
        let mut j = open(Flash::blank(), MAIN);
        let main = [words(0); MAX_KEYS];
        let test = [words(1); MAX_KEYS];
        j.save_keys(MAIN, &main).unwrap();
        assert_eq!(j.save_keys(TEST, &main), Err(Fault::Network));
        assert_eq!(j.load_keys(TEST).unwrap().0.len(), 0);
        j.save_keys(TEST, &test).unwrap();
        assert_eq!(j.load_keys(MAIN).unwrap().0, &main);
        assert_eq!(j.load_keys(TEST).unwrap().0, &test);
        j.store.slots[2] = j.store.slots[0];
        assert_eq!(j.load_keys(MAIN), Err(Fault::Damaged));
        assert_eq!(j.keys(), &test);
        assert_eq!(j.save_keys(MAIN, &test), Err(Fault::Network));
        assert_eq!(j.load_keys(Network::Regtest), Err(Fault::Network));
    }

    #[test]
    fn invalid_or_unreadable_is_never_treated_as_an_empty_wallet() {
        let mut j = open(Flash::blank(), MAIN);
        assert!(j.keys().is_empty());
        assert_eq!(
            j.save_keys(MAIN, &[words(0); MAX_KEYS + 1]),
            Err(Fault::InvalidKeys)
        );
        let mut bad = words(1);
        bad[11] ^= 1;
        assert_eq!(j.save_keys(MAIN, &[bad]), Err(Fault::InvalidKeys));
        j.save_keys(MAIN, &[words(0); MAX_KEYS]).unwrap();
        for i in 0..PAGE {
            let mut flash = j.store.clone();
            flash.slots[2][0][i] ^= 1;
            assert!(matches!(
                Journal::new(flash).load_keys(MAIN),
                Err(Fault::Damaged)
            ));
        }
        j.store.fail_read = true;
        assert_eq!(j.load_keys(TEST), Err(Fault::Io));
    }
}
