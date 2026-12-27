//! Modern monochrome 128x64 OLED UI primitives (`embedded-graphics`, `no_std`).
//!
//! Visual hierarchy designed for 3 physical buttons (Left=BACK, Center=OK, Right=NEXT):
//! - Top inverted header bar (`y = 0..11`, 11px tall, white bg + black `FONT_5X8` text)
//! - Clean 40px content area (`y = 13..52`)
//! - 1px horizontal rule (`y = 54`) + 3-zone spatially aligned footer (`y = 56..63`)

use embedded_graphics::geometry::{Point, Size};
use embedded_graphics::mono_font::ascii::{FONT_5X8, FONT_6X10, FONT_7X13_BOLD};
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{Line, PrimitiveStyle, Rectangle};
use embedded_graphics::text::{Alignment, Baseline, Text, TextStyleBuilder};

pub const WIDTH: i32 = 128;
pub const HEIGHT: i32 = 64;

/// Legacy plain-text helper (kept for `ir-rx` / `morse` test bins and simple fallbacks).
pub fn draw_lines<D>(display: &mut D, lines: &[&str])
where
    D: DrawTarget<Color = BinaryColor>,
{
    let _ = display.clear(BinaryColor::Off);
    let style = MonoTextStyle::new(&FONT_6X10, BinaryColor::On);
    for (i, line) in lines.iter().enumerate() {
        let t = Text::new(line, Point::new(0, (i * 11 + 7) as i32), style);
        let _ = t.draw(display);
    }
}

/// Clear screen and draw an inverted 11px top header bar with left title and optional right badge.
pub fn begin_frame<D>(display: &mut D, title: &str, right_badge: &str)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let _ = display.clear(BinaryColor::Off);
    let _ = Rectangle::new(Point::new(0, 0), Size::new(WIDTH as u32, 11))
        .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
        .draw(display);

    let inv_small = MonoTextStyle::new(&FONT_5X8, BinaryColor::Off);
    let left_style = TextStyleBuilder::new()
        .baseline(Baseline::Top)
        .alignment(Alignment::Left)
        .build();
    let _ = Text::with_text_style(title, Point::new(2, 2), inv_small, left_style).draw(display);

    if !right_badge.is_empty() {
        let right_style = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Right)
            .build();
        let _ = Text::with_text_style(right_badge, Point::new(WIDTH - 2, 2), inv_small, right_style)
            .draw(display);
    }
}

/// Draw the 1px divider at `y = 54` and 3-zone button footer (`BACK` | `OK` | `NEXT`)
/// spatially aligned to the 3 physical buttons (left, middle, right).
pub fn draw_footer<D>(display: &mut D, left: &str, center: &str, right: &str)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let _ = Line::new(Point::new(0, 54), Point::new(WIDTH - 1, 54))
        .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
        .draw(display);

    let small = MonoTextStyle::new(&FONT_5X8, BinaryColor::On);
    if !left.is_empty() {
        let st = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Left)
            .build();
        let _ = Text::with_text_style(left, Point::new(1, 56), small, st).draw(display);
    }
    if !center.is_empty() {
        let st = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Center)
            .build();
        let _ = Text::with_text_style(center, Point::new(WIDTH / 2, 56), small, st).draw(display);
    }
    if !right.is_empty() {
        let st = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Right)
            .build();
        let _ = Text::with_text_style(right, Point::new(WIDTH - 1, 56), small, st).draw(display);
    }
}

/// Draw the 3-zone footer with an inverted highlight pill around the center OK action
/// (used on primary confirmation screens like `CONFIRM SIGN`).
pub fn draw_footer_cta<D>(display: &mut D, left: &str, center_cta: &str, right: &str)
where
    D: DrawTarget<Color = BinaryColor>,
{
    draw_footer(display, left, "", right);
    if !center_cta.is_empty() {
        let w = (center_cta.len() as i32 * 5 + 6).min(64);
        let x = (WIDTH - w) / 2;
        let _ = Rectangle::new(Point::new(x, 55), Size::new(w as u32, 9))
            .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
            .draw(display);
        let inv = MonoTextStyle::new(&FONT_5X8, BinaryColor::Off);
        let st = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Center)
            .build();
        let _ = Text::with_text_style(center_cta, Point::new(WIDTH / 2, 56), inv, st).draw(display);
    }
}

/// Draw `FONT_6X10` text at `(x, y)` using `Baseline::Top`.
pub fn text_body<D>(display: &mut D, text: &str, x: i32, y: i32)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = MonoTextStyle::new(&FONT_6X10, BinaryColor::On);
    let ts = TextStyleBuilder::new()
        .baseline(Baseline::Top)
        .alignment(Alignment::Left)
        .build();
    let _ = Text::with_text_style(text, Point::new(x, y), style, ts).draw(display);
}

/// Draw right-aligned `FONT_6X10` text ending at `right_x`.
pub fn text_body_right<D>(display: &mut D, text: &str, right_x: i32, y: i32)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = MonoTextStyle::new(&FONT_6X10, BinaryColor::On);
    let ts = TextStyleBuilder::new()
        .baseline(Baseline::Top)
        .alignment(Alignment::Right)
        .build();
    let _ = Text::with_text_style(text, Point::new(right_x, y), style, ts).draw(display);
}

/// Draw centered `FONT_6X10` text at `y`.
pub fn text_body_center<D>(display: &mut D, text: &str, y: i32)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = MonoTextStyle::new(&FONT_6X10, BinaryColor::On);
    let ts = TextStyleBuilder::new()
        .baseline(Baseline::Top)
        .alignment(Alignment::Center)
        .build();
    let _ = Text::with_text_style(text, Point::new(WIDTH / 2, y), style, ts).draw(display);
}

/// Draw `FONT_5X8` compact text at `(x, y)` using `Baseline::Top`.
pub fn text_small<D>(display: &mut D, text: &str, x: i32, y: i32)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = MonoTextStyle::new(&FONT_5X8, BinaryColor::On);
    let ts = TextStyleBuilder::new()
        .baseline(Baseline::Top)
        .alignment(Alignment::Left)
        .build();
    let _ = Text::with_text_style(text, Point::new(x, y), style, ts).draw(display);
}

/// Draw right-aligned `FONT_5X8` compact text ending at `right_x`.
pub fn text_small_right<D>(display: &mut D, text: &str, right_x: i32, y: i32)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = MonoTextStyle::new(&FONT_5X8, BinaryColor::On);
    let ts = TextStyleBuilder::new()
        .baseline(Baseline::Top)
        .alignment(Alignment::Right)
        .build();
    let _ = Text::with_text_style(text, Point::new(right_x, y), style, ts).draw(display);
}

/// Draw centered `FONT_5X8` compact text at `y`.
pub fn text_small_center<D>(display: &mut D, text: &str, y: i32)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = MonoTextStyle::new(&FONT_5X8, BinaryColor::On);
    let ts = TextStyleBuilder::new()
        .baseline(Baseline::Top)
        .alignment(Alignment::Center)
        .build();
    let _ = Text::with_text_style(text, Point::new(WIDTH / 2, y), style, ts).draw(display);
}

/// Draw centered `FONT_7X13_BOLD` hero text at `y`.
pub fn text_hero_center<D>(display: &mut D, text: &str, y: i32)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let style = MonoTextStyle::new(&FONT_7X13_BOLD, BinaryColor::On);
    let ts = TextStyleBuilder::new()
        .baseline(Baseline::Top)
        .alignment(Alignment::Center)
        .build();
    let _ = Text::with_text_style(text, Point::new(WIDTH / 2, y), style, ts).draw(display);
}

/// Draw an inverted pill/badge centered at `y` (e.g. warning callout).
pub fn draw_warning_pill<D>(display: &mut D, text: &str, y: i32)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let w = (text.len() as i32 * 5 + 8).min(WIDTH - 4);
    let x = (WIDTH - w) / 2;
    let _ = Rectangle::new(Point::new(x, y), Size::new(w as u32, 10))
        .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
        .draw(display);
    let inv = MonoTextStyle::new(&FONT_5X8, BinaryColor::Off);
    let ts = TextStyleBuilder::new()
        .baseline(Baseline::Top)
        .alignment(Alignment::Center)
        .build();
    let _ = Text::with_text_style(text, Point::new(WIDTH / 2, y + 1), inv, ts).draw(display);
}

/// Draw a selectable menu row (`height = 12px`) with full-width inverted highlight when `selected`.
pub fn draw_menu_row<D>(display: &mut D, y: i32, left: &str, right: &str, selected: bool)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let fg = if selected {
        let _ = Rectangle::new(Point::new(0, y), Size::new(WIDTH as u32, 12))
            .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
            .draw(display);
        BinaryColor::Off
    } else {
        BinaryColor::On
    };

    let body = MonoTextStyle::new(&FONT_6X10, fg);
    let left_ts = TextStyleBuilder::new()
        .baseline(Baseline::Top)
        .alignment(Alignment::Left)
        .build();
    let _ = Text::with_text_style(left, Point::new(3, y + 1), body, left_ts).draw(display);

    if !right.is_empty() {
        let small = MonoTextStyle::new(&FONT_5X8, fg);
        let right_ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Right)
            .build();
        let _ = Text::with_text_style(right, Point::new(WIDTH - 3, y + 2), small, right_ts)
            .draw(display);
    }
}

/// Draw a clean horizontal progress bar (1px border + filled inner bar).
pub fn draw_progress_bar<D>(display: &mut D, x: i32, y: i32, w: u32, h: u32, cur: u32, max: u32)
where
    D: DrawTarget<Color = BinaryColor>,
{
    let _ = Rectangle::new(Point::new(x, y), Size::new(w, h))
        .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
        .draw(display);
    if max > 0 && w > 4 && h > 4 {
        let inner_w = w - 4;
        let clamped = cur.min(max);
        let fill_w = (inner_w * clamped) / max;
        if fill_w > 0 {
            let _ = Rectangle::new(Point::new(x + 2, y + 2), Size::new(fill_w, h - 4))
                .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
                .draw(display);
        }
    }
}

/// Draw a horizontal progress bar with a 1px vertical milestone tick mark at `tick / max`.
pub fn draw_progress_bar_with_tick<D>(
    display: &mut D,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    cur: u32,
    max: u32,
    tick: u32,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    draw_progress_bar(display, x, y, w, h, cur, max);
    if max > 0 && tick > 0 && tick < max && w > 4 && h > 2 {
        let inner_w = w - 4;
        let tx = x + 2 + ((inner_w * tick) / max) as i32;
        let _ = Line::new(Point::new(tx, y), Point::new(tx, y + (h as i32) - 1))
            .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
            .draw(display);
    }
}

/// Draw a compact status pill (`FONT_5X8`): solid inverted when `active`, 1px outline otherwise.
pub fn draw_status_pill<D>(
    display: &mut D,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    label: &str,
    active: bool,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    let fg = if active {
        let _ = Rectangle::new(Point::new(x, y), Size::new(w, h))
            .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
            .draw(display);
        BinaryColor::Off
    } else {
        let _ = Rectangle::new(Point::new(x, y), Size::new(w, h))
            .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
            .draw(display);
        BinaryColor::On
    };
    let style = MonoTextStyle::new(&FONT_5X8, fg);
    let ts = TextStyleBuilder::new()
        .baseline(Baseline::Top)
        .alignment(Alignment::Center)
        .build();
    let _ = Text::with_text_style(label, Point::new(x + (w as i32) / 2, y + 1), style, ts)
        .draw(display);
}

/// Draw a live 34x34px framed 16x16 bitmap of all 256 bits in a SHA-256 entropy pool
/// (each `1` bit renders as a crisp 2x2 white pixel block).
pub fn draw_entropy_matrix<D>(display: &mut D, x: i32, y: i32, pool: &[u8; 32])
where
    D: DrawTarget<Color = BinaryColor>,
{
    let _ = Rectangle::new(Point::new(x, y), Size::new(34, 34))
        .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
        .draw(display);
    let fill = PrimitiveStyle::with_fill(BinaryColor::On);
    for row in 0..16i32 {
        let b0 = pool[(row as usize) * 2];
        let b1 = pool[(row as usize) * 2 + 1];
        let bits = ((b0 as u16) << 8) | (b1 as u16);
        for col in 0..16i32 {
            if ((bits >> (15 - col)) & 1) != 0 {
                let _ = Rectangle::new(Point::new(x + 1 + col * 2, y + 1 + row * 2), Size::new(2, 2))
                    .into_styled(fill)
                    .draw(display);
            }
        }
    }
}

/// Draw a live oscilloscope/sparkline box of recent Morse edge timing jitter bars.
/// Shows `empty_hint` centered inside the box until the first sample arrives.
pub fn draw_entropy_wave<D>(
    display: &mut D,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    bars: &[u8],
    empty_hint: &str,
) where
    D: DrawTarget<Color = BinaryColor>,
{
    let _ = Rectangle::new(Point::new(x, y), Size::new(w, h))
        .into_styled(PrimitiveStyle::with_stroke(BinaryColor::On, 1))
        .draw(display);
    if bars.is_empty() {
        let style = MonoTextStyle::new(&FONT_5X8, BinaryColor::On);
        let ts = TextStyleBuilder::new()
            .baseline(Baseline::Top)
            .alignment(Alignment::Center)
            .build();
        let _ = Text::with_text_style(
            empty_hint,
            Point::new(x + (w as i32) / 2, y + ((h as i32 - 8).max(2) / 2)),
            style,
            ts,
        )
        .draw(display);
        return;
    }
    let inner_h = (h as i32 - 4).max(1);
    let floor_y = y + (h as i32) - 2; // exclusive bottom (last pixel is floor_y - 1)
    let fill = PrimitiveStyle::with_fill(BinaryColor::On);
    let max_bars = ((w as i32 - 4) / 3).max(1) as usize;
    let start = bars.len().saturating_sub(max_bars);
    for (i, &lvl) in bars[start..].iter().enumerate() {
        let bh = (lvl as i32).clamp(1, inner_h);
        let bx = x + 2 + (i as i32) * 3;
        let by = floor_y - bh;
        let _ = Rectangle::new(Point::new(bx, by), Size::new(2, bh as u32))
            .into_styled(fill)
            .draw(display);
    }
}
