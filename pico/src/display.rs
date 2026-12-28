//! SSD1306 display helpers (shared by the signer and IR/Morse test bins).

use core::cell::Cell;
use embassy_rp::i2c::{self, I2c};
use embassy_rp::peripherals::I2C1;
use ssd1306_async::i2c_interface::I2CInterface;
use ssd1306_async::prelude::*;
use ssd1306_async::{DataFormat, DisplayError, WriteOnlyDataCommand};

pub type I2cBus = I2c<'static, I2C1, i2c::Async>;
pub type Oled = ssd1306_async::Ssd1306<
    I2CInterface<I2cBus>,
    DisplaySize128x64,
    ssd1306_async::mode::BufferedGraphicsMode<DisplaySize128x64>,
>;

/// I2C display interface wrapper that can inject a pending SSD1306 `0xD5`
/// (`DisplayClockDiv`) command right before the next command or frame transfer.
pub struct SignerDisplayInterface<'a> {
    inner: I2CInterface<I2cBus>,
    pending_clock_div: &'a Cell<Option<u8>>,
}

impl<'a> SignerDisplayInterface<'a> {
    pub fn new(inner: I2CInterface<I2cBus>, pending_clock_div: &'a Cell<Option<u8>>) -> Self {
        Self {
            inner,
            pending_clock_div,
        }
    }

    async fn flush_pending_clock(&mut self) -> Result<(), DisplayError> {
        if let Some(div) = self.pending_clock_div.take() {
            self.inner
                .send_commands(DataFormat::U8(&[0xD5, div]))
                .await?;
        }
        Ok(())
    }
}

impl WriteOnlyDataCommand for SignerDisplayInterface<'_> {
    type Error = DisplayError;

    async fn send_commands(&mut self, cmd: DataFormat<'_>) -> Result<(), Self::Error> {
        self.flush_pending_clock().await?;
        self.inner.send_commands(cmd).await
    }

    async fn send_data(&mut self, buf: DataFormat<'_>) -> Result<(), Self::Error> {
        self.flush_pending_clock().await?;
        self.inner.send_data(buf).await
    }
}

pub type SignerOled<'a> = ssd1306_async::Ssd1306<
    SignerDisplayInterface<'a>,
    DisplaySize128x64,
    ssd1306_async::mode::BufferedGraphicsMode<DisplaySize128x64>,
>;

pub fn brightness_from_level(level: u8) -> Brightness {
    let (precharge, contrast) = btcsigner_pico_app::journal::Settings::brightness_params(level);
    Brightness::custom(precharge, contrast)
}

pub async fn draw(display: &mut Oled, lines: &[&str]) {
    btcsigner_pico_app::ui::draw_lines(display, lines);
    let _ = display.flush().await;
}
