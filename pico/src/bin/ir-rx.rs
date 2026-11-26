//! Receive NEC frames over IR (GP5) and reassemble them into a message.
//! Thin wrapper over `frame_rx::FrameRx` + `display`. GP2 = verify, GP1 = reset.

#![no_std]
#![no_main]

use core::fmt::Write as _;

use defmt::unwrap;
use embassy_executor::Spawner;
use embassy_rp::bind_interrupts;
use embassy_rp::gpio::{Input, Pull};
use embassy_rp::i2c::{self, I2c, InterruptHandler as I2cInterruptHandler};
use embassy_rp::peripherals::{I2C1, USB};
use embassy_rp::usb::{Driver, InterruptHandler as UsbInterruptHandler};
use embassy_time::{Instant, Timer};
use embedded_alloc::LlffHeap as Heap;
use heapless::String;
use log::info;
use sha2::{Digest, Sha256};
use ssd1306_async::i2c_interface::I2CDisplayInterface;
use ssd1306_async::prelude::*;
use {defmt_rtt as _, panic_probe as _};

use btcsigner_pico::display::{draw, I2cBus, Oled};
use btcsigner_pico::frame_rx::{FrameRx, Verify};

#[global_allocator]
static HEAP: Heap = Heap::empty();

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => UsbInterruptHandler<USB>;
    I2C1_IRQ => I2cInterruptHandler<I2C1>;
});

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    init_heap();
    let p = embassy_rp::init(Default::default());

    let driver = Driver::new(p.USB, Irqs);
    spawner.spawn(unwrap!(logger_task(driver)));

    let ir_pin = Input::new(p.PIN_5, Pull::Up);
    let btn_reset = Input::new(p.PIN_1, Pull::Up);
    let btn_done = Input::new(p.PIN_2, Pull::Up);

    let mut i2c_config = i2c::Config::default();
    i2c_config.frequency = 400_000;
    let i2c: I2cBus = I2c::new_async(p.I2C1, p.PIN_7, p.PIN_6, Irqs, i2c_config);
    let iface = I2CDisplayInterface::new(i2c);
    let mut display: Oled =
        ssd1306_async::Ssd1306::new(iface, DisplaySize128x64, DisplayRotation::Rotate0)
            .into_buffered_graphics_mode();
    _ = display.init().await;

    let mut rx = FrameRx::new();
    let mut prev_done = false;
    let mut prev_reset = false;

    draw(&mut display, &["IR RX", "waiting...", "frames: 0"]).await;

    loop {
        let signal = ir_pin.is_low();
        let now = Instant::now().as_micros();
        if rx.tick(signal, now) {
            info!("frame done: received={}, total={:?}", rx.received, rx.total_frames);
            redraw_receiving(&mut display, &rx).await;
        }

        let done = !btn_done.is_high();
        let reset = !btn_reset.is_high();
        let press_done = done && !prev_done;
        let press_reset = reset && !prev_reset;
        prev_done = done;
        prev_reset = reset;

        if press_done {
            Timer::after_millis(20).await;
            if !btn_done.is_high() {
                verify_and_show(&mut display, &rx).await;
            }
        }
        if press_reset {
            Timer::after_millis(20).await;
            if !btn_reset.is_high() {
                rx.reset();
                draw(&mut display, &["IR RX", "waiting...", "frames: 0"]).await;
            }
        }

        Timer::after_secs(0).await;
    }
}

async fn redraw_receiving(display: &mut Oled, rx: &FrameRx) {
    let mut line1: String<32> = String::new();
    let _ = write!(&mut line1, "frames: {}", rx.received);
    let mut line2: String<32> = String::new();
    match rx.total_frames {
        Some(n) => {
            let _ = write!(&mut line2, "total: {}", n);
        }
        None => {
            let _ = line2.push_str("total: ?");
        }
    }
    draw(display, &["IR RX", line1.as_str(), line2.as_str(), "done=GP2  reset=GP1"]).await;
}

async fn verify_and_show(display: &mut Oled, rx: &FrameRx) {
    match rx.verify() {
        Verify::Ok { total_len } => {
            let full_sha = Sha256::digest(rx.message());
            info!("sha256: {}", hex_str::<64>(&full_sha));
            let h = hex_str::<18>(&full_sha[..8]);
            let mut line2: String<32> = String::new();
            let _ = write!(&mut line2, "{} bytes ok", total_len);
            draw(display, &["ALL OK", line2.as_str(), &h[..16], "reset=GP1"]).await;
        }
        Verify::Errors { bad, missing } => {
            let mut line1: String<32> = String::new();
            let _ = write!(&mut line1, "bad:{} miss:{}", bad.len(), missing.len());
            let mut line2: String<48> = String::new();
            let _ = write!(&mut line2, "bad seqs: {:?}", bad);
            let mut line3: String<48> = String::new();
            let _ = write!(&mut line3, "miss seqs: {:?}", missing);
            draw(display, &["ERRORS", line1.as_str(), line2.as_str(), line3.as_str()]).await;
        }
    }
}

fn hex_str<const N: usize>(bytes: &[u8]) -> String<N> {
    let mut s = String::new();
    for &b in bytes {
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

#[embassy_executor::task]
async fn logger_task(driver: Driver<'static, USB>) {
    embassy_usb_logger::run!(1024, log::LevelFilter::Info, driver);
}

fn init_heap() {
    use core::mem::MaybeUninit;
    use core::ptr::addr_of_mut;
    const HEAP_SIZE: usize = 64 * 1024;
    static mut HEAP_MEM: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
    unsafe { HEAP.init(addr_of_mut!(HEAP_MEM) as usize, HEAP_SIZE); }
}
