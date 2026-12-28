//! Device-wide preferences. Neither network's key journal participates in a save.
use super::{BLANK, CHECKSUM, COMMIT, Fault, Sectors, erase_checked};
use sha2::{Digest, Sha256};

const A: usize = 4;
const B: usize = 5;
const MAGIC: &[u8; 4] = b"CFG1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    pub morse_gap_units: u8,
    pub oled_brightness: u8,
    pub oled_refresh: u8,
    pub screen_off_mins: u8,
    pub auto_lock_mins: u8,
}

impl Settings {
    pub const MIN_GAP: u8 = 3;
    pub const MAX_GAP: u8 = 20;
    pub const MAX_BRIGHTNESS: u8 = 4;
    pub const DEFAULT_BRIGHTNESS: u8 = 2;
    pub const MAX_REFRESH: u8 = 3;
    pub const DEFAULT_REFRESH: u8 = 1;
    pub const MIN_SCREEN_OFF_MINS: u8 = 1;
    pub const MAX_SCREEN_OFF_MINS: u8 = 30;
    pub const DEFAULT_SCREEN_OFF_MINS: u8 = 2;
    pub const SCREEN_OFF_PRESETS: [u8; 7] = [1, 2, 3, 5, 10, 15, 30];
    pub const MIN_AUTO_LOCK_MINS: u8 = 1;
    pub const MAX_AUTO_LOCK_MINS: u8 = 60;
    pub const DEFAULT_AUTO_LOCK_MINS: u8 = 5;
    pub const AUTO_LOCK_PRESETS: [u8; 8] = [1, 2, 3, 5, 10, 15, 30, 60];

    fn valid(self) -> bool {
        (Self::MIN_GAP..=Self::MAX_GAP).contains(&self.morse_gap_units)
            && self.oled_brightness <= Self::MAX_BRIGHTNESS
            && self.oled_refresh <= Self::MAX_REFRESH
            && (Self::MIN_SCREEN_OFF_MINS..=Self::MAX_SCREEN_OFF_MINS)
                .contains(&self.screen_off_mins)
            && (Self::MIN_AUTO_LOCK_MINS..=Self::MAX_AUTO_LOCK_MINS).contains(&self.auto_lock_mins)
    }

    pub fn preset_index(presets: &[u8], value: u8) -> usize {
        presets
            .iter()
            .position(|&p| p >= value)
            .unwrap_or(presets.len().saturating_sub(1))
    }

    pub fn step_preset(presets: &[u8], value: u8, forward: bool) -> u8 {
        if forward {
            presets
                .iter()
                .copied()
                .find(|&p| p > value)
                .unwrap_or(*presets.last().unwrap_or(&value))
        } else {
            presets
                .iter()
                .rev()
                .copied()
                .find(|&p| p < value)
                .unwrap_or(*presets.first().unwrap_or(&value))
        }
    }

    /// SSD1306 `(precharge_phase2, contrast)` pair for `0xD9` + `0x81`.
    pub const fn brightness_params(level: u8) -> (u8, u8) {
        match level {
            0 => (0x1, 0x01),
            1 => (0x2, 0x2F),
            2 => (0x2, 0x5F),
            3 => (0x2, 0x9F),
            _ => (0x2, 0xFF),
        }
    }

    pub const fn brightness_short_label(level: u8) -> &'static str {
        match level {
            0 => "Min",
            1 => "Low",
            2 => "Mid",
            3 => "High",
            _ => "Max",
        }
    }

    pub const fn brightness_hero_label(level: u8) -> &'static str {
        match level {
            0 => "DIMMEST",
            1 => "DIM",
            2 => "NORMAL",
            3 => "BRIGHT",
            _ => "MAX",
        }
    }

    /// SSD1306 `0xD5` (`DisplayClockDiv`) register byte: `(fosc << 4) | div`.
    pub const fn refresh_clock_div(level: u8) -> u8 {
        match level {
            0 => 0x00,
            1 => 0x80,
            2 => 0xC0,
            _ => 0xF0,
        }
    }

    /// KeyGen live matrix ambient refresh interval in microseconds (~6..16 FPS).
    pub const fn refresh_vis_interval_us(level: u8) -> u64 {
        match level {
            0 => 160_000,
            1 => 120_000,
            2 => 85_000,
            _ => 60_000,
        }
    }

    pub const fn refresh_short_label(level: u8) -> &'static str {
        match level {
            0 => "~70Hz",
            1 => "~105Hz",
            2 => "~125Hz",
            _ => "~150Hz",
        }
    }

    pub const fn refresh_hero_label(level: u8) -> &'static str {
        match level {
            0 => "~70 Hz",
            1 => "~105 Hz",
            2 => "~125 Hz",
            _ => "~150 Hz",
        }
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            morse_gap_units: 8,
            oled_brightness: Self::DEFAULT_BRIGHTNESS,
            oled_refresh: Self::DEFAULT_REFRESH,
            screen_off_mins: Self::DEFAULT_SCREEN_OFF_MINS,
            auto_lock_mins: Self::DEFAULT_AUTO_LOCK_MINS,
        }
    }
}

fn read(store: &mut impl Sectors, slot: usize) -> Result<Option<(u64, Settings)>, Fault> {
    let mut page = BLANK;
    store.read(slot, 1, &mut page)?;
    if page != COMMIT {
        return Ok(None);
    }
    store.read(slot, 0, &mut page)?;
    // Existing CFG1 records stored 0xFF in newer reserved bytes; decode as defaults on upgrade.
    let settings = Settings {
        morse_gap_units: page[12],
        oled_brightness: if page[13] == 0xff {
            Settings::DEFAULT_BRIGHTNESS
        } else {
            page[13]
        },
        oled_refresh: if page[14] == 0xff {
            Settings::DEFAULT_REFRESH
        } else {
            page[14]
        },
        screen_off_mins: if page[15] == 0xff {
            Settings::DEFAULT_SCREEN_OFF_MINS
        } else {
            page[15]
        },
        auto_lock_mins: if page[16] == 0xff {
            Settings::DEFAULT_AUTO_LOCK_MINS
        } else {
            page[16]
        },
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
    page[13] = settings.oled_brightness;
    page[14] = settings.oled_refresh;
    page[15] = settings.screen_off_mins;
    page[16] = settings.auto_lock_mins;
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
