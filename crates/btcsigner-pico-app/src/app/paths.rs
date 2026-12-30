//! Path selection is local to the device. No transaction can change it.
use super::*;
use btcsigner_core::derivation::{Coordinates, MAX_CHILD};

const LABELS: [&str; 3] = ["Account", "Change", "Index"];
pub(super) const REVIEW: usize = LABELS.len();

#[derive(Default)]
pub(super) struct Editor {
    pub(super) row: usize,
    values: [u32; 3],
    number: u32,
    typing: bool,
}

impl Editor {
    fn path(&self) -> Coordinates {
        let [a, c, i] = self.values;
        Coordinates::new(a, c == 1, i).expect("bounded controls")
    }

    fn limit(&self) -> u32 {
        if self.row == 1 { 1 } else { MAX_CHILD }
    }

    pub(super) fn morse(&mut self, seq: &str) {
        let digit = match seq {
            "----" => {
                self.number /= 10;
                self.typing = true;
                return;
            }
            "........" => {
                self.number = 0;
                self.typing = false;
                return;
            }
            _ => morse::lookup(seq).and_then(|c| c.to_digit(10)),
        };
        let base = if self.typing { self.number } else { 0 };
        let n = digit.and_then(|d| base.checked_mul(10)?.checked_add(d));
        if let Some(n) = n.filter(|&n| n <= self.limit()) {
            self.number = n;
            self.typing = true;
        }
    }
}

pub(super) fn badge(path: Coordinates) -> &'static str {
    if path == Coordinates::default() {
        ""
    } else {
        " HD*"
    }
}

impl App {
    pub(super) fn open_paths(&mut self) {
        let c = self.keys[self.key_cursor].path;
        self.editor = Editor {
            values: [c.account(), c.change() as u32, c.index()],
            ..Editor::default()
        };
        self.ui = Ui::PathMenu;
    }

    pub(super) fn path_move(&mut self, next: bool, held_us: u64) {
        let e = &mut self.editor;
        match self.ui {
            Ui::PathMenu => {
                if next {
                    e.row = (e.row + 1).min(REVIEW);
                } else if e.row == 0 {
                    self.ui = Ui::KeyDetail;
                } else {
                    e.row -= 1;
                }
            }
            Ui::PathEdit if self.seq.is_empty() && !self.morse_keyer.is_key_on() => {
                e.typing = false;
                let step = match held_us {
                    0..=1_499_999 => 1,
                    1_500_000..=2_999_999 => 10,
                    _ => 100,
                };
                e.number = if next {
                    (e.number + step).min(e.limit())
                } else {
                    e.number.saturating_sub(step)
                };
            }
            Ui::PathConfirm if !next => self.ui = Ui::PathMenu,
            _ => {}
        }
    }

    pub(super) fn path_ok(&mut self, store: &mut dyn KeyStore) {
        match self.ui {
            Ui::PathMenu => match self.editor.row {
                REVIEW => self.ui = Ui::PathConfirm,
                i => {
                    self.reset_morse_decoder();
                    self.editor.number = self.editor.values[i];
                    self.editor.typing = false;
                    self.ui = Ui::PathEdit;
                }
            },
            Ui::PathEdit if self.text_ready() => {
                self.editor.values[self.editor.row] = self.editor.number;
                self.reset_morse_decoder();
                self.ui = Ui::PathMenu;
            }
            Ui::PathConfirm => {
                let path = self.editor.path();
                let key = &self.keys[self.key_cursor];
                if key.path != path {
                    if !key.ephemeral {
                        let mut record = self.key_words();
                        let i = self.keys[..self.key_cursor]
                            .iter()
                            .filter(|k| !k.ephemeral)
                            .count();
                        record.paths[i] = path;
                        if store.save_record(self.network, &record).is_err() {
                            self.wipe_secrets();
                            self.set_done("FLASH ERROR", "Path save failed", "Reboot & check keys");
                            return;
                        }
                    }
                    let key = &mut self.keys[self.key_cursor];
                    key.clear_derived();
                    key.path = path;
                    self.key_menu_cursor = 0;
                }
                self.ui = Ui::KeyDetail;
            }
            _ => {}
        }
    }

    pub(super) fn render_paths<D: DrawTarget<Color = BinaryColor>>(&self, d: &mut D) {
        let e = &self.editor;
        let mut title = String::<20>::new();
        let _ = write!(title, "KEY {} DERIVATION", self.key_cursor + 1);
        match self.ui {
            Ui::PathMenu => {
                ui::begin_frame(d, &title, self.net_badge());
                let start = e.row.saturating_sub(2);
                for i in start..(start + 3).min(REVIEW + 1) {
                    let mut num = String::<12>::new();
                    let (label, value) = match i {
                        REVIEW => ("Review", "Paths >"),
                        1 => (
                            "Change",
                            if e.values[1] == 0 {
                                "0 Receive"
                            } else {
                                "1 Change"
                            },
                        ),
                        i => {
                            let _ = write!(num, "{}", e.values[i]);
                            (LABELS[i], num.as_str())
                        }
                    };
                    ui::draw_menu_row(d, 14 + (i - start) as i32 * 13, label, value, e.row == i);
                }
                let back = if e.row == 0 { "<EXIT" } else { "<UP" };
                ui::draw_footer(
                    d,
                    back,
                    if e.row == REVIEW { "REVIEW" } else { "EDIT" },
                    if e.row < REVIEW { "DOWN>" } else { "" },
                );
            }
            Ui::PathEdit => {
                ui::begin_frame(d, LABELS[e.row], "Morse 0-9");
                let mut num = String::<12>::new();
                let _ = write!(num, "{}", e.number);
                ui::text_hero_center(d, &num, 16);
                let hint = if !self.seq.is_empty() {
                    self.seq.as_str()
                } else if e.row == 1 {
                    if e.number == 0 { "Receive" } else { "Change" }
                } else {
                    "0 .. 2147483647"
                };
                ui::text_small_center(d, hint, 37);
                ui::draw_footer(d, "-", "SET", "+");
            }
            Ui::PathConfirm => {
                let mut header = String::<20>::new();
                let _ = write!(header, "KEY {} APPLY?", self.key_cursor + 1);
                ui::begin_frame(d, &header, self.net_badge());
                let c = e.path();
                let mut path = String::<40>::new();
                for (i, purpose) in Purpose::ALL.into_iter().enumerate() {
                    path.clear();
                    let _ = write!(path, "{}", c.path(self.network, purpose));
                    // 25 columns: six for the address type, a gap, then 18 for the path.
                    let (y, shown) = if path.len() <= 18 {
                        (14 + i as i32 * 13, path.as_str())
                    } else {
                        // Split after coin type. The common tail fits even at both maxima.
                        let (prefix, tail) =
                            path.split_at(path.match_indices('/').nth(2).unwrap().0);
                        if i == 0 {
                            ui::text_small_center(d, "+ shared suffix", 37);
                            ui::text_small_center(d, tail, 45);
                        }
                        (12 + i as i32 * 8, prefix)
                    };
                    ui::text_small(d, purpose.name(), 1, y);
                    ui::text_small(d, shown, 36, y);
                }
                let changed = self.keys[self.key_cursor].path != c;
                ui::draw_footer(d, "<BACK", if changed { "APPLY" } else { "CLOSE" }, "");
            }
            _ => {}
        }
    }
}
