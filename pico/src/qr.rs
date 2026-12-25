//! Async SSD1306 flush wrappers over `btcsigner_pico_app::qr`.

pub use btcsigner_pico_app::qr::{build_payload, chunk_count, sha16, QR_CHUNK_BYTES, QR_MAGIC};

use crate::display::Oled;
use crate::error::{Error, Result};

pub async fn draw(display: &mut Oled, payload: &str, label: &str) -> Result<()> {
    btcsigner_pico_app::qr::render(display, payload, label)?;
    display.flush().await.map_err(|_| Error::msg("flush failed"))
}

pub async fn draw_lines(display: &mut Oled, payload: &str, lines: &[&str]) -> Result<()> {
    btcsigner_pico_app::qr::render_lines(display, payload, lines)?;
    display.flush().await.map_err(|_| Error::msg("flush failed"))
}

pub async fn draw_lines_low(display: &mut Oled, payload: &str, lines: &[&str]) -> Result<()> {
    btcsigner_pico_app::qr::render_lines_low(display, payload, lines)?;
    display.flush().await.map_err(|_| Error::msg("flush failed"))
}
