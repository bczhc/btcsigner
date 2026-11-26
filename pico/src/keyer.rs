//! Queue-based keyer supporting Iambic A, Iambic B, Ultimatic, and Straight modes.
//!
//! Architecture follows the queue model from didahdit.com.
//!
//! All time values are in **microseconds** (`u64`).

use heapless::{Deque, Vec as HVec};

/// Maximum number of elements queued at once.
const QUEUE_CAP: usize = 8;

/// Maximum number of events emitted per tick.
const EVENTS_CAP: usize = 16;

/// Buffer returned by [`Keyer::tick`].
pub type EventBuf = HVec<KeyEvent, EVENTS_CAP>;

/// Events emitted by the keyer.  Callers drain these from [`Keyer::tick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyEvent {
    KeyOn,
    KeyOff,
    Dit,
    Dah,
    CharSpace,
    WordSpace,
}

impl KeyEvent {
    /// Human-readable label for each event, used for stdout / logging.
    pub fn as_str(self) -> &'static str {
        match self {
            KeyEvent::KeyOn => "key on",
            KeyEvent::KeyOff => "key off",
            KeyEvent::Dit => "dit",
            KeyEvent::Dah => "dah",
            KeyEvent::CharSpace => "char",
            KeyEvent::WordSpace => "word",
        }
    }
}

/// Keyer mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyerMode {
    IambicA,
    IambicB,
    Ultimatic,
    Straight,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Element {
    Dit,
    Dah,
}

impl Element {
    fn opposite(self) -> Self {
        match self {
            Element::Dit => Element::Dah,
            Element::Dah => Element::Dit,
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum PlayState {
    Idle,
    PlayingElement { start: u64, duration: u64 },
    InGap { start: u64 },
}

pub struct Keyer {
    mode: KeyerMode,
    dit_paddle: bool,
    dah_paddle: bool,
    last_pressed: Option<Element>,
    last_queued: Option<Element>,
    squeezed_last_element: bool,
    queue: Deque<Element, QUEUE_CAP>,
    key_on: bool,
    play_state: PlayState,
    inter_element: u64,
    dit_len: u64,
    dah_len: u64,
    /// Character-space length in dit units (standard is 3).
    pub char_space_units: u64,
    /// Word-space length in dit units (standard is 7).
    pub word_space_units: u64,
    char_deadline: Option<u64>,
    word_deadline: Option<u64>,
    straight_hold_start: u64,
    events: HVec<KeyEvent, EVENTS_CAP>,
    add_interleaved_dit: bool,
    add_interleaved_dah: bool,
}

impl Keyer {
    /// Create a new keyer.
    ///
    /// `wpm` is words per minute (standard PARIS timing: 1 dit = 1.2 / wpm s).
    pub fn new(wpm: f64, mode: KeyerMode) -> Self {
        // dit length in microseconds: 1.2 / wpm * 1_000_000
        let unit = (1_200_000.0 / wpm) as u64;
        Self {
            mode,
            dit_paddle: false,
            dah_paddle: false,
            last_pressed: None,
            last_queued: None,
            squeezed_last_element: false,
            queue: Deque::new(),
            key_on: false,
            play_state: PlayState::Idle,
            inter_element: unit,
            dit_len: unit,
            dah_len: 3 * unit,
            char_space_units: 10,
            word_space_units: 10,
            char_deadline: None,
            word_deadline: None,
            straight_hold_start: 0,
            events: HVec::new(),
            add_interleaved_dit: false,
            add_interleaved_dah: false,
        }
    }

    pub fn is_key_on(&self) -> bool {
        self.key_on
    }

    /// Call on a **rising edge** of the dit paddle (physical press).
    ///
    /// Call on a **falling edge** (physical release) with `pressed: false`.
    /// Do **not** call every tick — only when the pin state *changes*.
    ///
    /// `now` is the current time in microseconds.
    pub fn set_dit(&mut self, pressed: bool, now: u64) {
        if self.mode == KeyerMode::Straight {
            let was_any = self.dit_paddle || self.dah_paddle;
            self.dit_paddle = pressed;
            let is_any = self.dit_paddle || self.dah_paddle;
            self.straight_key_update(was_any, is_any, now);
            return;
        }
        self.dit_paddle = pressed;
        if pressed {
            self.last_pressed = Some(Element::Dit);
            if self.add_interleaved_dah && self.dah_paddle {
                self.enqueue(Element::Dah);
                self.add_interleaved_dah = false;
            }
            self.enqueue(Element::Dit);
        } else {
            if self.dah_paddle {
                self.add_interleaved_dah = true;
            } else {
                // all not pressed
                self.add_interleaved_dit = false;
                self.add_interleaved_dah = false;
            }
        }
    }

    /// Call on a **rising edge** of the dah paddle (physical press).
    ///
    /// Call on a **falling edge** (physical release) with `pressed: false`.
    /// Do **not** call every tick — only when the pin state *changes*.
    ///
    /// `now` is the current time in microseconds.
    pub fn set_dah(&mut self, pressed: bool, now: u64) {
        if self.mode == KeyerMode::Straight {
            let was_any = self.dit_paddle || self.dah_paddle;
            self.dah_paddle = pressed;
            let is_any = self.dit_paddle || self.dah_paddle;
            self.straight_key_update(was_any, is_any, now);
            return;
        }
        self.dah_paddle = pressed;
        if pressed {
            self.last_pressed = Some(Element::Dah);
            if self.add_interleaved_dit && self.dit_paddle {
                self.enqueue(Element::Dit);
                self.add_interleaved_dit = false;
            }
            self.enqueue(Element::Dah);
        } else {
            if self.dit_paddle {
                self.add_interleaved_dit = true;
            } else {
                // all not pressed
                self.add_interleaved_dit = false;
                self.add_interleaved_dah = false;
            }
        }
    }

    fn straight_key_update(&mut self, was_any: bool, is_any: bool, now: u64) {
        if is_any && !was_any {
            self.char_deadline = None;
            self.word_deadline = None;
            self.straight_hold_start = now;
            self.key_on = true;
            self.events.push(KeyEvent::KeyOn).ok();
        } else if !is_any && was_any {
            self.key_on = false;
            self.events.push(KeyEvent::KeyOff).ok();

            let elapsed = now - self.straight_hold_start;
            // Threshold: dah length * 2 / 3
            let threshold = self.dah_len * 2 / 3;
            let element = if elapsed >= threshold {
                Element::Dah
            } else {
                Element::Dit
            };
            self.events
                .push(match element {
                    Element::Dit => KeyEvent::Dit,
                    Element::Dah => KeyEvent::Dah,
                })
                .ok();

            self.char_deadline = Some(now + self.char_space_units * self.inter_element);
            self.word_deadline = Some(now + self.word_space_units * self.inter_element);
        }
    }

    /// Advance the state machine. Returns all events that occurred since the
    /// last call.
    pub fn tick(&mut self, now: u64) -> EventBuf {
        if self.mode == KeyerMode::Straight {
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
            return core::mem::replace(&mut self.events, HVec::new());
        }

        let prev = self.key_on;

        match self.play_state {
            PlayState::Idle => {
                self.serve_queue_or_decide(now);
            }
            PlayState::PlayingElement { start, duration } => {
                if now - start >= duration {
                    self.key_on = false;
                    self.play_state = PlayState::InGap { start: now };
                }
            }
            PlayState::InGap { start } => {
                if now - start >= self.inter_element {
                    self.serve_queue_or_decide(now);
                }
            }
        }

        if self.key_on != prev {
            self.events
                .push(if self.key_on {
                    KeyEvent::KeyOn
                } else {
                    KeyEvent::KeyOff
                })
                .ok();
        }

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
                self.char_deadline = None; // word supersedes char
            }
        }

        core::mem::replace(&mut self.events, HVec::new())
    }

    /// Pop an element from the queue and play it, or, if the queue is empty thus it means
    /// the paddle is being held then this function decides which element to play next.
    fn serve_queue_or_decide(&mut self, now: u64) {
        if let Some(element) = self.queue.pop_front() {
            self.start_element(element, now);
            return;
        }

        let squeezing = self.dit_paddle && self.dah_paddle;

        if squeezing {
            match self.mode {
                KeyerMode::Ultimatic => {
                    if let Some(element) = self.last_pressed {
                        self.enqueue(element);
                    }
                }
                KeyerMode::IambicA | KeyerMode::IambicB => {
                    if let Some(ref last) = self.last_queued {
                        self.enqueue(last.opposite());
                    }
                }
                KeyerMode::Straight => unreachable!(),
            }
        } else if self.dit_paddle {
            self.enqueue(Element::Dit);
            self.add_interleaved_dit = false;
        } else if self.dah_paddle {
            self.enqueue(Element::Dah);
            self.add_interleaved_dah = false;
        } else if self.mode == KeyerMode::IambicB && self.squeezed_last_element {
            if let Some(ref last) = self.last_queued {
                self.enqueue(last.opposite());
            }
            self.squeezed_last_element = false;
        } else {
            return;
        }

        if let Some(element) = self.queue.pop_front() {
            self.start_element(element, now);
        }
    }

    fn enqueue(&mut self, element: Element) {
        self.queue.push_back(element).ok();
        self.last_queued = Some(element);
        self.events
            .push(match element {
                Element::Dit => KeyEvent::Dit,
                Element::Dah => KeyEvent::Dah,
            })
            .ok();
    }

    fn start_element(&mut self, element: Element, now: u64) {
        let duration = match element {
            Element::Dit => self.dit_len,
            Element::Dah => self.dah_len,
        };
        self.key_on = true;
        self.play_state = PlayState::PlayingElement {
            start: now,
            duration,
        };
        self.last_queued = Some(element);
        self.squeezed_last_element = self.dit_paddle && self.dah_paddle;

        let end = now + duration;
        self.char_deadline = Some(end + self.char_space_units * self.inter_element);
        self.word_deadline = Some(end + self.word_space_units * self.inter_element);
    }

    pub fn is_idle(&self) -> bool {
        matches!(self.play_state, PlayState::Idle) && self.queue.is_empty()
    }
}
