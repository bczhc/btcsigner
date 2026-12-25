//! SSD1306 display helpers (shared by the signer and IR/Morse test bins).

use embassy_rp::i2c::{self, I2c};
use embassy_rp::peripherals::I2C1;
use ssd1306_async::prelude::*;

pub type I2cBus = I2c<'static, I2C1, i2c::Async>;
pub type Oled = ssd1306_async::Ssd1306<
    ssd1306_async::i2c_interface::I2CInterface<I2cBus>,
    DisplaySize128x64,
    ssd1306_async::mode::BufferedGraphicsMode<DisplaySize128x64>,
>;

pub async fn draw(display: &mut Oled, lines: &[&str]) {
    btcsigner_pico_app::ui::draw_lines(display, lines);
    let _ = display.flush().await;
}
