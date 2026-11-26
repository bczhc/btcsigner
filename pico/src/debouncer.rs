//! Per-paddle debounce filter with two independent layers.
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

// ── cancellation debouncer ──────────────────────────────────────────

/// Cancellation debouncer — when opposite edges arrive too close together
/// they cancel out (bounce pair).  Simpler and cheaper than [`Debouncer`] but
/// adds a 1 ms output delay.
///
/// ## Algorithm
///
/// 1. First edge on the channel → stored as *pending* (not output yet).
/// 2. If the **opposite** edge arrives within `CANCEL_WINDOW` (1 ms), both
///    edges are canceled — that was a bounce pair.
/// 3. If the pending edge survives the window without being canceled, it is
///    flushed and output as a legitimate event.
/// 4. If a **same-direction** edge arrives while pending, the old pending is
///    output first, then the new edge becomes pending.
///
/// All times in **microseconds** (`u64`).
///
/// ## Usage (polling style, same as [`Debouncer`])
///
/// ```ignore
/// let mut deb = CancellationDebouncer::new();
/// loop {
///     let now = time_now_us();
///     let pin = read_gpio();
///     if let Some(action) = deb.poll(now, pin) {
///         // handle Action::Down / Action::Up
///     }
/// }
/// ```
pub struct CancellationDebouncer {
    pending: Option<Pending>,
    prev: bool,
}

struct Pending {
    pressed: bool,
    time: u64,
}

/// Opposite edges within this window cancel each other.
const CANCEL_WINDOW: u64 = 1_000; // 1 ms

impl CancellationDebouncer {
    pub fn new() -> Self {
        Self {
            pending: None,
            prev: false,
        }
    }

    /// Call every tick with the current physical pin state.
    ///
    /// `now` is the current time in **microseconds** (`u64`).
    /// Returns the action to emit, if any.
    pub fn poll(&mut self, now: u64, pressed: bool) -> Option<Action> {
        // 1. Flush expired pending (survived the cancel window → legitimate).
        let flush_action =
            if matches!(&self.pending, Some(p) if now - p.time >= CANCEL_WINDOW) {
                let p = self.pending.take().unwrap();
                Some(if p.pressed { Action::Down } else { Action::Up })
            } else {
                None
            };

        // 2. Edge detection.
        let edge_action = if pressed != self.prev {
            self.prev = pressed;
            match self.pending.take() {
                None => {
                    // No pending — store this edge.
                    self.pending = Some(Pending {
                        pressed,
                        time: now,
                    });
                    None
                }
                Some(p) => {
                    if pressed != p.pressed && now - p.time < CANCEL_WINDOW {
                        // Opposite edge within window → cancel both (bounce).
                        None
                    } else {
                        // Output the old pending, then store the new edge.
                        let old = if p.pressed { Action::Down } else { Action::Up };
                        self.pending = Some(Pending {
                            pressed,
                            time: now,
                        });
                        Some(old)
                    }
                }
            }
        } else {
            None
        };

        flush_action.or(edge_action)
    }
}
