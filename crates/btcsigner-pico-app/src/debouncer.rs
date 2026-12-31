//! Per-paddle debounce filter with two independent layers.
//!
//! Adapted from <https://github.com/bczhc/cw-keyer>.
//!
//! **Layer 1 — Post-up inhibit (6 ms)**
//! After an up event is emitted, any down arriving within this window is
//! silently dropped.  This catches the "release bounce".
//!
//! **Layer 2 — Minimum press duration (20 ms)**
//! When the first down survives layer 1 the filter immediately echoes it,
//! then starts a timer.  Any up / down events while the timer is running
//! are absorbed (only the *latest* paddle state is remembered).
//! Once the timer expires:
//!
//! - If the paddle is still held → wait for the physical up.
//! - If the paddle has already been released → emit up right away.
//!
//! All times are in **microseconds** (`u64`).
//!
//! ## Usage (polling style, MCU-friendly)
//!
//! ```ignore
//! let mut deb = Debouncer::new();
//! loop {
//!     let now = time_now_us();  // u64, microseconds
//!     let pin = read_gpio();    // true = pressed
//!     if let Some(action) = deb.poll(now, pin) {
//!         match action {
//!             Action::Down => { /* ... */ }
//!             Action::Up   => { /* ... */ }
//!         }
//!     }
//! }
//! ```

// ── constants ─────────────────────────────────────────────────────────

/// Drops any down that arrives within this window after an up
/// (release-bounce suppression).
const POST_UP_INHIBIT: u64 = 6_000; // 6 ms

/// Ensures every press lasts at least this long.
const MIN_DURATION: u64 = 20_000; // 20 ms

// ── public types ─────────────────────────────────────────────────────

/// What the debouncer wants the outside world to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Down,
    Up,
}

/// Per-paddle debounce filter.
///
/// Call [`poll`](Debouncer::poll) on every tick with the current pin state.
/// Internally it detects edges and runs both debounce layers.
pub struct Debouncer {
    /// Layer 1 — post‑up inhibit window.
    last_up: Option<u64>,

    /// Layer 2 — minimum press duration state machine.
    state: State,

    /// Previous physical pin state (for edge detection).
    prev: bool,
}

// ── private ──────────────────────────────────────────────────────────

/// Layer‑2 state machine (minimum press duration).
enum State {
    Idle,
    Debouncing {
        deadline: u64,
        pressed: bool,
    },
    Down,
}

// ── impl ─────────────────────────────────────────────────────────────

impl Debouncer {
    pub fn new() -> Self {
        Self {
            last_up: None,
            state: State::Idle,
            prev: false,
        }
    }

    pub(crate) fn deadline(&self) -> Option<u64> {
        match self.state {
            State::Debouncing { deadline, .. } => Some(deadline),
            _ => None,
        }
    }

    /// Call every tick with the current physical pin state.
    ///
    /// `now` is the current time in **microseconds** (`u64`).  On a PC use
    /// `Instant::elapsed().as_micros() as u64`; on an MCU use a free-running
    /// microsecond counter.
    ///
    /// Returns the action to emit, if any.
    pub fn poll(&mut self, now: u64, pressed: bool) -> Option<Action> {
        let from_timer = self.tick(now);
        let from_edge = if pressed != self.prev {
            self.prev = pressed;
            self.handle(pressed, now)
        } else {
            None
        };
        from_timer.or(from_edge)
    }

    // ── private methods ──────────────────────────────────────────────

    /// Check timer expiry (layer 2).
    fn tick(&mut self, now: u64) -> Option<Action> {
        match self.state {
            State::Debouncing { deadline, pressed } if now >= deadline => match pressed {
                true => {
                    self.state = State::Down;
                    None
                }
                false => {
                    self.last_up = Some(now);
                    self.state = State::Idle;
                    Some(Action::Up)
                }
            },
            _ => None,
        }
    }

    /// Process a pin-level edge.
    fn handle(&mut self, down: bool, now: u64) -> Option<Action> {
        match self.state {
            State::Idle => {
                if !down {
                    return None; // spurious up
                }
                // Layer 1: post-up inhibit.
                if let Some(t_up) = self.last_up {
                    if now - t_up < POST_UP_INHIBIT {
                        return None;
                    }
                }
                self.state = State::Debouncing {
                    deadline: now + MIN_DURATION,
                    pressed: true,
                };
                Some(Action::Down)
            }

            State::Debouncing { deadline, .. } => {
                // Absorb — only remember the latest physical state.
                self.state = State::Debouncing {
                    deadline,
                    pressed: down,
                };
                None
            }

            State::Down => {
                if !down {
                    self.last_up = Some(now);
                    self.state = State::Idle;
                    Some(Action::Up)
                } else {
                    None // redundant down
                }
            }
        }
    }
}
