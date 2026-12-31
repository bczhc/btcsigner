//! Absolute wake times for event-driven hosts. Evaluate after dispatching inputs
//! and tick_idle at the same timestamp, before waiting for the next GPIO event.
use super::*;

impl App {
    pub fn next_deadline(&self, now: u64) -> Option<u64> {
        let mut next = None;
        let mut schedule = |at| next = Some(next.map_or(at, |old: u64| old.min(at)));
        let last = self.last_activity_us.unwrap_or(now);
        let lock = last + self.auto_lock_micros();
        if lock > now {
            schedule(lock);
        }
        if !self.screen_off {
            schedule(last + self.screen_off_micros());
            match self.ui {
                Ui::ArcadeGame => schedule(now + 8_000),
                Ui::Keys
                    if self
                        .keys
                        .get(self.key_cursor)
                        .is_some_and(|k| k.memo.len() > MEMO_WINDOW) =>
                {
                    let elapsed = now.saturating_sub(last);
                    schedule(last + (elapsed / 300_000 + 1) * 300_000);
                }
                Ui::AddingKey | Ui::UnlockKey | Ui::EditMemo | Ui::PathEdit | Ui::KeyGenEntropy => {
                    if let Some(t) = self.morse_deb.deadline() {
                        schedule(t);
                    }
                    if self.ui != Ui::KeyGenEntropy {
                        if let Some(t) = self.morse_keyer.deadline() {
                            schedule(t);
                        }
                    }
                }
                _ => {}
            }
        }
        if self.ui == Ui::WordHint {
            schedule(self.hint_start.unwrap_or(now) + 10_000_000);
        }
        if let Some(t) = self.button_deadline() {
            schedule(t);
        }
        next
    }

    fn button_deadline(&self) -> Option<u64> {
        if self.wake_swallow {
            return None;
        }
        let b = &self.btns;
        let back = b.back_hold_start.and_then(|start| {
            if b.back_long_fired {
                None
            } else if self.ui == Ui::Idle {
                Some(start + LONG_PRESS_MICROS)
            } else if !b.back_short_fired {
                Some(start + DEBOUNCE_MICROS)
            } else if b.back_repeat_ui == Some(self.ui) && self.can_repeat_back() {
                Some(b.back_next_repeat)
            } else {
                None
            }
        });
        let ok = b.ok_hold_start.and_then(|start| {
            if self.ui == Ui::Idle {
                Some(start + LONG_PRESS_MICROS)
            } else if !b.ok_short_fired {
                Some(start + DEBOUNCE_MICROS)
            } else {
                None
            }
        });
        let next = b.next_hold_start.and_then(|(start, page)| {
            if page != self.ui {
                None
            } else if matches!(page, Ui::UnlockKey | Ui::EditMemo) {
                Some(start + LONG_PRESS_MICROS)
            } else if !b.next_short_fired {
                Some(start + DEBOUNCE_MICROS)
            } else if self.can_repeat_next() {
                Some(b.next_next_repeat)
            } else {
                None
            }
        });
        back.into_iter().chain(ok).chain(next).min()
    }
}
