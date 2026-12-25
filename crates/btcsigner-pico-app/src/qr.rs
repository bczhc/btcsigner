//! QR code generation and generic `embedded-graphics` 128x64 OLED rendering.
//!
//! The signed transaction is hex-encoded (uppercase) and split into printable
//! chunks. Each QR carries:
//!
//! ```text
//! BTC1<i>/<n>/<sha16>/<HEX>
//! ```
//!
//! - `BTC1`   : magic + protocol version
//! - `<i>/<n>`: 1-based chunk index and total chunk count
//! - `<sha16>`: first 8 bytes of SHA-256(signed tx) as uppercase hex (checksum)
//! - `<HEX>`  : this chunk's bytes as uppercase hex
//!
//! The whole payload stays in QR alphanumeric mode, so it is compact and every
//! QR is human-readable / printable.

use core::fmt::Write as _;

use embedded_graphics::geometry::Size;
use embedded_graphics::mono_font::ascii::FONT_6X10;
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::primitives::{PrimitiveStyle, Rectangle};
use embedded_graphics::text::Text;
use heapless::String;
use qrcodegen_no_heap::{QrCode, QrCodeEcc, Version};
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// Largest QR version that fits a 64 px-tall screen (with quiet zone) after
/// the scale factor below: version 9 = 53x53 modules.
const QR_VERSION_MAX: u8 = 9;
const BUF_LEN: usize = Version::new(QR_VERSION_MAX).buffer_len();

pub const QR_MAGIC: &str = "BTC1";
pub const QR_PATCH_MAGIC: &str = "BTCP1";
/// Raw bytes per QR chunk (rendered as `2 * QR_CHUNK_BYTES` hex chars).
pub const QR_CHUNK_BYTES: usize = 100;

/// How many QR codes `byte_len` bytes split into.
pub fn chunk_count(byte_len: usize) -> usize {
    if byte_len == 0 {
        1
    } else {
        byte_len.div_ceil(QR_CHUNK_BYTES)
    }
}

/// First 8 bytes of SHA-256(data) as uppercase hex (16 chars).
pub fn sha16(data: &[u8]) -> String<16> {
    let d = Sha256::digest(data);
    let bytes = d.as_slice();
    let mut s = String::<16>::new();
    for &b in &bytes[..8] {
        write!(&mut s, "{:02X}", b).unwrap();
    }
    s
}

/// Build the printable payload for chunk `index` (0-based) into `out` using `QR_MAGIC` (`BTC1`).
pub fn build_payload(
    data: &[u8],
    index: usize,
    total: usize,
    sha: &str,
    out: &mut String<256>,
) {
    build_payload_with_magic(QR_MAGIC, data, index, total, sha, out);
}

/// Build the printable payload for chunk `index` (0-based) into `out` with an explicit magic
/// (`BTC1` for full raw transactions, `BTCP1` for compact signature patches).
pub fn build_payload_with_magic(
    magic: &str,
    data: &[u8],
    index: usize,
    total: usize,
    sha: &str,
    out: &mut String<256>,
) {
    out.clear();
    write!(out, "{}{}/{}", magic, index + 1, total).unwrap();
    write!(out, "/{}", sha).unwrap();
    out.push('/').unwrap();
    let start = index * QR_CHUNK_BYTES;
    let end = (start + QR_CHUNK_BYTES).min(data.len());
    for &b in &data[start..end] {
        write!(out, "{:02X}", b).unwrap();
    }
}

/// Encode `payload` and render it on the left 64x64 area (ECC Medium), with
/// `label` drawn in the top-right.
pub fn render<D>(display: &mut D, payload: &str, label: &str) -> Result<()>
where
    D: DrawTarget<Color = BinaryColor>,
{
    render_lines_ecc(display, payload, &[label], QrCodeEcc::Medium)
}

/// Encode `payload` and render it on the left 64x64 area (ECC Medium), with up
/// to 5 short status lines (<=10 chars each) drawn on the right half.
pub fn render_lines<D>(display: &mut D, payload: &str, lines: &[&str]) -> Result<()>
where
    D: DrawTarget<Color = BinaryColor>,
{
    render_lines_ecc(display, payload, lines, QrCodeEcc::Medium)
}

/// Same as [`render_lines`] but uses `QrCodeEcc::Low` so exact-case P2WPKH/P2PKH
/// fit in Version 3 (29x29, 2x2 px/module) and P2TR/PubKey fit in Version 4 (33x33).
pub fn render_lines_low<D>(display: &mut D, payload: &str, lines: &[&str]) -> Result<()>
where
    D: DrawTarget<Color = BinaryColor>,
{
    render_lines_ecc(display, payload, lines, QrCodeEcc::Low)
}

pub fn render_lines_ecc<D>(
    display: &mut D,
    payload: &str,
    lines: &[&str],
    ecc: QrCodeEcc,
) -> Result<()>
where
    D: DrawTarget<Color = BinaryColor>,
{
    let mut temp = [0u8; BUF_LEN];
    let mut out = [0u8; BUF_LEN];
    let qr = QrCode::encode_text(
        payload,
        &mut temp,
        &mut out,
        ecc,
        Version::new(1),
        Version::new(QR_VERSION_MAX),
        None,
        true,
    )
    .map_err(|_| Error::msg("qr encode failed"))?;

    let s = qr.size();
    // Scale modules up so the data area fills the height; keep a small quiet zone.
    let scale = (62 / s).max(1);
    let quiet = (64 - s * scale) / 2;
    let block = s * scale + 2 * quiet;
    let y0 = (64 - block) / 2;

    display
        .clear(BinaryColor::Off)
        .map_err(|_| Error::msg("draw failed"))?;
    // Light background = quiet zone + light modules.
    Rectangle::new(Point::new(0, y0), Size::new(block as u32, block as u32))
        .into_styled(PrimitiveStyle::with_fill(BinaryColor::On))
        .draw(display)
        .map_err(|_| Error::msg("draw failed"))?;
    // Dark modules.
    for my in 0..s {
        for mx in 0..s {
            if qr.get_module(mx, my) {
                let px0 = quiet + mx * scale;
                let py0 = y0 + quiet + my * scale;
                for dy in 0..scale {
                    for dx in 0..scale {
                        Pixel(Point::new(px0 + dx, py0 + dy), BinaryColor::Off)
                            .draw(display)
                            .map_err(|_| Error::msg("draw failed"))?;
                    }
                }
            }
        }
    }

    // Right-side lines (outside the 64x64 QR area).
    let style = MonoTextStyle::new(&FONT_6X10, BinaryColor::On);
    for (i, line) in lines.iter().enumerate() {
        let _ = Text::new(line, Point::new(66, (i * 11 + 7) as i32), style).draw(display);
    }

    Ok(())
}
