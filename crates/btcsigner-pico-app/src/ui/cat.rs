//! Monochrome sprites. Only the display driver owns the animation clock.
//! No keys, transaction bytes, entropy or persistent state enter this module.

use crate::app::Ui;
use BinaryColor::{Off, On};
use embedded_graphics::{pixelcolor::BinaryColor, prelude::*, primitives::Rectangle};

// Pack the drawings at compile time. Bit zero is the leftmost pixel.
const fn art<const N: usize>(rows: [&str; N]) -> [u32; N] {
    let mut bits = [0; N];
    let mut y = 0;
    while y < N {
        let row = rows[y].as_bytes();
        assert!(row.len() <= 32);
        let mut x = 0;
        while x < row.len() {
            if row[x] == b'#' {
                bits[y] |= 1 << x;
            }
            x += 1;
        }
        y += 1;
    }
    bits
}

fn stamp(
    d: &mut impl DrawTarget<Color = BinaryColor>,
    x: i32,
    y: i32,
    rows: &[u32],
    color: BinaryColor,
) {
    let _ = d.draw_iter(rows.iter().enumerate().flat_map(|(j, &row)| {
        let mut bits = row;
        core::iter::from_fn(move || {
            if bits == 0 {
                return None;
            }
            let i = bits.trailing_zeros();
            bits &= bits - 1;
            Some(Pixel(Point::new(x + i as i32, y + j as i32), color))
        })
    }));
}

const FACE: [u32; 18] = art([
    "....##.............##",
    "....###...........###",
    "...#####.........#####",
    "...##.###.#####.###.##",
    "...##..####.#.####..##",
    "...##.#####.#.#####.##",
    "...#########.#########",
    "..##########.##########",
    "..#####################",
    "..#####################",
    "..#####################",
    "##.###################.##",
    "..#########...#########",
    "..##########.##########",
    "##.#######.#.#.#######.##",
    "....#######.#.#######",
    ".....###############",
    "........#########",
]);
const EYES: [u32; 4] = art(["###.....###", "#.#.....#.#", "###.....###", ".#.......#."]);
const CLOSED: [u32; 2] = art(["#..#....#..#", ".##......##"]);
const BODY: [u32; 11] = art([
    "....###########",
    "...#############",
    "..###############",
    ".#################",
    ".#################",
    "###.###########.###",
    "####.####.####.####",
    "####.####.####.####",
    ".###.####.####.###",
    "..##.####.####.##",
    "......##...##",
]);
const TAIL: [[u32; 13]; 4] = [
    art([
        "..###", ".#####", ".##.##", "....##", "....##", "...###", "...##", "..###", "..##",
        ".###", "###", "###", "##",
    ]),
    art([
        ".....", "....###", "...#####", "...##.##", "......##", ".....###", ".....##", "....###",
        "...###", "..###", "####", "###", "##",
    ]),
    art([
        "",
        "",
        "",
        "",
        ".....###",
        "....#####",
        "....##.##",
        ".......##",
        "......###",
        "....####",
        "#######",
        "#####",
        "##",
    ]),
    art([
        "",
        "",
        "",
        "",
        "",
        "",
        "",
        "......##",
        ".....####",
        ".......##",
        "#########",
        "########",
        "######",
    ]),
];
const Z: [u32; 5] = art(["#####", "...#", "..#", ".#", "#####"]);
const HEART: [u32; 6] = art([".##.##", "#######", "#######", ".#####", "..###", "...#"]);
const BOX: [u32; 12] = art([
    "...##########################",
    "..##..........##...........##",
    ".##..........####...........##",
    "##############..###############",
    "...#........................#",
    "...#..#######.......#..#....#",
    "...#..#######......######...#",
    "...#..#######.......#..#....#",
    "...#................#..#....#",
    "...#........................#",
    "...##########################",
    "....########################",
]);
const STRETCH: [u32; 13] = art([
    "...............###",
    "............#######",
    "...........#########",
    "..........###########",
    ".........############",
    ".......##############",
    ".....################",
    "...##################",
    "###############..####",
    "############.....####",
    "#########.......####",
    "######.........#####",
    "####............###",
]);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Pose {
    Sit(u8, bool),
    Wash(bool),
    Stretch(bool),
    Nap(u8),
    Box(u8),
    Happy(u8),
}

fn pose(page: Ui, tick: u64) -> Pose {
    let tail = [0, 1, 2, 3, 2, 1][(tick / 2 % 6) as usize];
    if page == Ui::Signed {
        return Pose::Happy(tail);
    }
    // A short routine, then doze in the box until the normal screen timeout.
    match tick {
        0..=14 | 25..=29 | 37..=40 => Pose::Sit(tail, matches!(tick, 7 | 27 | 39)),
        15..=24 => Pose::Wash(tick % 4 < 2),
        30..=36 => Pose::Stretch((32..=34).contains(&tick)),
        41..=119 => Pose::Nap((tick / 5 % 4) as u8),
        120..=122 => Pose::Box(0),
        123..=125 => Pose::Box(1),
        _ => Pose::Box(2 + (tick / 6 % 4) as u8),
    }
}

fn face(d: &mut impl DrawTarget<Color = BinaryColor>, x: i32, y: i32, closed: bool) {
    stamp(d, x, y, &FACE, On);
    if closed {
        stamp(d, x + 6, y + 10, &CLOSED, Off);
    } else {
        stamp(d, x + 7, y + 9, &EYES, Off);
    }
}

pub(crate) fn idle(d: &mut impl DrawTarget<Color = BinaryColor>) {
    draw(d, pose(Ui::Idle, 0));
}

pub(crate) fn signed(d: &mut impl DrawTarget<Color = BinaryColor>) {
    draw(d, Pose::Happy(0));
}

fn sit(d: &mut impl DrawTarget<Color = BinaryColor>, tail: u8) {
    stamp(d, 118, 33, &TAIL[tail as usize], On);
    stamp(d, 113, 43, &art(["#....##", "#######", ".######"]), On);
    stamp(d, 97, 36, &BODY, On);
}

fn draw(d: &mut impl DrawTarget<Color = BinaryColor>, pose: Pose) {
    // Align the animated area to SSD1306 pages. Never touch status text or controls.
    let _ = d.fill_solid(&Rectangle::new(Point::new(90, 16), Size::new(38, 32)), Off);
    match pose {
        Pose::Sit(tail, blink) => {
            sit(d, tail);
            face(d, 94, 18, blink);
        }
        Pose::Wash(lick) => {
            sit(d, 3);
            let dy = i32::from(lick) * 2;
            face(d, 92, 18 + dy, true);
            stamp(
                d,
                97,
                37 - dy,
                &art([".####", "######", "######", ".#####", "..####", "...###"]),
                Off,
            );
            stamp(
                d,
                98,
                37 - dy,
                &art([".##", "####", "####", ".###", "..##"]),
                On,
            );
            if lick {
                stamp(d, 102, 35, &art(["##", "##"]), Off);
            }
        }
        Pose::Stretch(low) => {
            stamp(d, 118, 21, &TAIL[0], On);
            stamp(d, 103, 32, &STRETCH, On);
            face(d, 90, if low { 25 } else { 23 }, true);
            stamp(
                d,
                91,
                41,
                &art([
                    ".....#####...####",
                    "...#######..#####",
                    "..#######..#####",
                    ".######..######",
                    "######..######",
                    ".####....####",
                ]),
                On,
            );
        }
        Pose::Nap(n) => {
            stamp(
                d,
                104,
                36 - i32::from(n % 2),
                &art([
                    ".....########",
                    "...############",
                    "..##############",
                    ".################",
                    "##################",
                    "##################",
                    "##################",
                    "##################",
                    ".################",
                    "..##############",
                ]),
                On,
            );
            face(d, 91, 27, true);
            stamp(
                d,
                108,
                41,
                &art([
                    "...#########",
                    "..###########",
                    ".#############",
                    "##############",
                ]),
                Off,
            );
            stamp(
                d,
                108,
                42,
                &art([
                    "...##########",
                    "..############",
                    ".############",
                    "###########",
                ]),
                On,
            );
            if n != 0 {
                stamp(d, 114, 26, &Z, On);
            }
            if n >= 2 {
                stamp(d, 121, 19, &Z, On);
            }
        }
        Pose::Box(n) => {
            let y = [17, 20, 22, 23, 22, 23][n as usize];
            face(d, 96, y, n >= 2);
            let _ = d.fill_solid(&Rectangle::new(Point::new(94, 35), Size::new(30, 12)), Off);
            stamp(d, 93, 35, &BOX, On);
            if n >= 3 {
                stamp(d, 119, 17, &Z, On);
            }
        }
        Pose::Happy(tail) => {
            sit(d, tail);
            stamp(d, 94, 18, &FACE, On);
            stamp(d, 100, 28, &art([".##......##", "#..#....#..#"]), Off);
            stamp(d, 119, 18 + i32::from(tail / 2), &HEART, On);
        }
    }
}

/// Local clock for idle and success screens. Only repaint when the pose changes.
#[derive(Default)]
pub struct Animation {
    start: u64,
    next: u64,
    last: Option<Pose>,
}

impl Animation {
    pub fn reset(&mut self, now: u64) {
        self.start = now;
        self.next = now + 200_000;
        self.last = None;
    }

    pub fn deadline(&self, page: Ui) -> Option<u64> {
        matches!(page, Ui::Idle | Ui::Signed).then_some(self.next)
    }

    pub fn tick(
        &mut self,
        display: &mut impl DrawTarget<Color = BinaryColor>,
        page: Ui,
        now: u64,
    ) -> bool {
        if !matches!(page, Ui::Idle | Ui::Signed) || now < self.next {
            return false;
        }
        let tick = (now - self.start) / 200_000;
        self.next = self.start + (tick + 1) * 200_000;
        let current = pose(page, tick);
        if current == self.last.unwrap_or_else(|| pose(page, 0)) {
            return false;
        }
        self.last = Some(current);
        draw(display, current);
        true
    }
}

// IR updates are tied to complete frames, never to a free-running timer.
pub(crate) fn listening(d: &mut impl DrawTarget<Color = BinaryColor>, activity: bool) {
    stamp(d, 99, 34, &BODY, On);
    face(d, 96, 16 + i32::from(activity), false);
    if activity {
        stamp(d, 91, 18, &art(["#...#", ".#..#", "..#.#"]), On);
    } else {
        stamp(d, 119, 18, &art(["#...#", "#..#.", "#.#.."]), On);
    }
}

pub(crate) fn startled(d: &mut impl DrawTarget<Color = BinaryColor>) {
    stamp(
        d,
        104,
        37,
        &art([
            ".........#..#",
            "..##..#..#..#..#..##",
            "..###..#......#..###",
            "..####.########.####",
            "#.##################.#",
            ".####################",
            "..###...######...###",
            "#####.#.######.#.#####",
            ".####...######...####",
            "..##################",
            ".#########..#########",
            "#.#######.##.#######.#",
            "...######....######",
            ".....############",
        ]),
        On,
    );
}

// Follow the progress bar using its existing sixteen repaints.
pub(crate) fn running(d: &mut impl DrawTarget<Color = BinaryColor>, n: u32, total: u32) {
    let x = 5 + (n * 92 / total) as i32;
    let phase = (n * 16 / total) as usize % 4;
    let y = if phase % 2 == 0 { 15 } else { 16 };
    stamp(
        d,
        x,
        y,
        &art([
            ".............##......##",
            ".............###....###",
            ".............##########",
            ".###........############",
            "#####......#########.###",
            "##..################.####",
            ".....##################.#",
            "......##################",
            "......#################",
            "......##############",
            ".......############",
        ]),
        On,
    );
    const FEET: [[u32; 4]; 4] = [
        art([
            ".....####......#####",
            "...#####.........#####",
            ".#####.............####",
            "###..................##",
        ]),
        art([
            ".......###.....####",
            "......###........###",
            "......###.........###",
            ".......###........###",
        ]),
        art([
            "........###....###",
            ".........###..###",
            "..........######",
            "..........##..##",
        ]),
        art([
            "......####.....####",
            ".....###........###",
            "....###..........###",
            "....##............##",
        ]),
    ];
    stamp(d, x, y + 11, &FEET[phase], On);
    if phase % 2 == 0 && x > 8 {
        stamp(d, x - 3, y + 8, &art(["#####", "", "..##"]), On);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct CheckedRegion(Rectangle);

    impl Dimensions for CheckedRegion {
        fn bounding_box(&self) -> Rectangle {
            Rectangle::new(Point::zero(), Size::new(128, 64))
        }
    }

    impl DrawTarget for CheckedRegion {
        type Color = BinaryColor;
        type Error = core::convert::Infallible;

        fn draw_iter<I: IntoIterator<Item = Pixel<BinaryColor>>>(
            &mut self,
            pixels: I,
        ) -> Result<(), Self::Error> {
            for Pixel(point, _) in pixels {
                assert!(self.0.contains(point), "out-of-bounds cat pixel {point:?}");
            }
            Ok(())
        }
    }

    #[test]
    fn all_frames_respect_their_text_and_progress_margins() {
        let mut area = CheckedRegion(Rectangle::new(Point::new(90, 16), Size::new(38, 32)));
        for tick in 0..160 {
            draw(&mut area, pose(Ui::Idle, tick));
            draw(&mut area, pose(Ui::Signed, tick));
        }
        listening(&mut area, true);
        listening(&mut area, false);
        area.0 = Rectangle::new(Point::new(104, 37), Size::new(24, 16));
        startled(&mut area);
        area.0 = Rectangle::new(Point::new(0, 13), Size::new(128, 24));
        for n in (0..=2048).step_by(128) {
            running(&mut area, n, 2048);
        }
    }

    #[test]
    fn no_timed_redraw_during_review_qr_or_unchanged_poses() {
        let mut area = CheckedRegion(Rectangle::new(Point::new(90, 16), Size::new(38, 32)));
        let mut cat = Animation::default();
        cat.reset(100_000);
        assert!(!cat.tick(&mut area, Ui::Idle, 300_000));
        for page in [
            Ui::Review,
            Ui::ReviewOut { idx: 0 },
            Ui::Confirm,
            Ui::Qr,
            Ui::Receiving,
            Ui::ComputingUnlock,
            Ui::KeyGenEntropy,
            Ui::WordHint,
        ] {
            assert!(!cat.tick(&mut area, page, 500_000));
        }
        assert!(cat.tick(&mut area, Ui::Idle, 500_000));
        assert!(!cat.tick(&mut area, Ui::Idle, 700_000));
        cat.reset(800_000);
        assert!(!cat.tick(&mut area, Ui::Signed, 900_000));
        assert!(cat.tick(&mut area, Ui::Signed, 1_200_000));
    }
}
