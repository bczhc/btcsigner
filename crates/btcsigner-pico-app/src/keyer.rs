//! Straight-key Morse keyer timing decoder.
//!
//! Adapted from <https://github.com/bczhc/cw-keyer>.
//!
//! All time values are in **microseconds** (`u64`).

use heapless::Vec as HVec;

/// Maximum number of events emitted per tick.
const EVENTS_CAP: usize = 16;

/// Buffer returned by [`Keyer::tick`].
pub type EventBuf = HVec<KeyEvent, EVENTS_CAP>;

/// Events emitted by the straight-key decoder. Callers drain these from [`Keyer::tick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEvent {
    Dit,
    Dah,
    CharSpace,
    WordSpace,
}

pub struct Keyer {
    pressed: bool,
    inter_element: u64,
    dah_len: u64,
    /// Character-space length in dit units.
    pub char_space_units: u64,
    /// Word-space length in dit units.
    pub word_space_units: u64,
    char_deadline: Option<u64>,
    word_deadline: Option<u64>,
    hold_start: u64,
    events: HVec<KeyEvent, EVENTS_CAP>,
}

impl Keyer {
    /// Create a straight-key decoder at `wpm` words per minute (PARIS timing: 1 dit = 1.2 / wpm s).
    pub fn new(wpm: f64) -> Self {
        let unit = (1_200_000.0 / wpm) as u64;
        Self {
            pressed: false,
            inter_element: unit,
            dah_len: 3 * unit,
            char_space_units: 8,
            word_space_units: 8,
            char_deadline: None,
            word_deadline: None,
            hold_start: 0,
            events: HVec::new(),
        }
    }

    pub(crate) fn deadline(&self) -> Option<u64> {
        self.char_deadline.into_iter().chain(self.word_deadline).min()
    }

    pub fn is_key_on(&self) -> bool {
        self.pressed
    }

    /// Call on a rising (`pressed: true`) or falling (`pressed: false`) edge of the straight key.
    pub fn set_pressed(&mut self, pressed: bool, now: u64) {
        if pressed && !self.pressed {
            self.pressed = true;
            self.char_deadline = None;
            self.word_deadline = None;
            self.hold_start = now;
        } else if !pressed && self.pressed {
            self.pressed = false;
            let elapsed = now - self.hold_start;
            let threshold = self.dah_len * 2 / 3;
            let ev = if elapsed >= threshold {
                KeyEvent::Dah
            } else {
                KeyEvent::Dit
            };
            self.events.push(ev).ok();
            self.char_deadline = Some(now + self.char_space_units * self.inter_element);
            self.word_deadline = Some(now + self.word_space_units * self.inter_element);
        }
    }

    /// Advance deadlines and return all events emitted since the last call.
    pub fn tick(&mut self, now: u64) -> EventBuf {
        if let Some(dl) = self.char_deadline {
            if now >= dl {
                self.events.push(KeyEvent::CharSpace).ok();
                self.char_deadline = None;
            }
        }
        if let Some(dl) = self.word_deadline {
            if now >= dl {
                self.events.push(KeyEvent::WordSpace).ok();
                self.word_deadline = None;
                self.char_deadline = None;
            }
        }
        core::mem::replace(&mut self.events, HVec::new())
    }
}
