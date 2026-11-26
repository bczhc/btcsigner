//! SSD1306 display helpers (shared by the signer and IR test bins).

use embassy_rp::i2c::{self, I2c};
use embassy_rp::peripherals::I2C1;
use embedded_graphics::mono_font::ascii::FONT_6X10;
use embedded_graphics::mono_font::MonoTextStyle;
use embedded_graphics::pixelcolor::BinaryColor;
use embedded_graphics::prelude::*;
use embedded_graphics::text::Text;
use ssd1306_async::prelude::*;

pub type I2cBus = I2c<'static, I2C1, i2c::Async>;
pub type Oled = ssd1306_async::Ssd1306<
    ssd1306_async::i2c_interface::I2CInterface<I2cBus>,
    DisplaySize128x64,
    ssd1306_async::mode::BufferedGraphicsMode<DisplaySize128x64>,
>;

pub async fn draw(display: &mut Oled, lines: &[&str]) {
    display.clear();
    let style = MonoTextStyle::new(&FONT_6X10, BinaryColor::On);
    for (i, line) in lines.iter().enumerate() {
        // FONT_6X10 baseline is 7px; offset so y=0 is the top edge.
        let t = Text::new(line, Point::new(0, (i * 11 + 7) as i32), style);
        let _ = t.draw(display);
    }
    let _ = display.flush().await;
}
