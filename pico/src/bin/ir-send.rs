//! Send NEC frames over the IR LED (GP8), matching the Android IRTest format:
//! 38kHz carrier, lead 9ms/4.5ms, each byte LSB-first as 560us mark + 560us(0)/1690us(1)
//! space, then a 560us stop bit.

#![no_std]
#![no_main]

use defmt::unwrap;
use embassy_executor::Spawner;
use embassy_rp::bind_interrupts;
use embassy_rp::peripherals::USB;
use embassy_rp::pwm::{Config as PwmConfig, Pwm};
use embassy_rp::usb::{Driver, InterruptHandler};
use embassy_time::Timer;
use log::info;
use {defmt_rtt as _, panic_probe as _};

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => InterruptHandler<USB>;
});

// 38kHz carrier at 125MHz sysclk: 125_000_000 / (TOP+1) ≈ 38_005 Hz.
const TOP: u16 = 3288;
const HALF: u16 = 1644; // ~50% duty

// NEC timing in microseconds.
const MARK: u64 = 560;
const SPACE_0: u64 = 560;
const SPACE_1: u64 = 1690;
const LEADER_MARK: u64 = 9000;
const LEADER_SPACE: u64 = 4500;

fn carrier(pwm: &mut Pwm<'_>, cfg: &mut PwmConfig, on: bool) {
    cfg.compare_a = if on { HALF } else { 0 };
    pwm.set_config(cfg);
}

async fn send_byte(pwm: &mut Pwm<'_>, cfg: &mut PwmConfig, b: u8) {
    for i in 0..8 {
        let bit = (b >> i) & 1;
        carrier(pwm, cfg, true);
        Timer::after_micros(MARK).await;
        carrier(pwm, cfg, false);
        Timer::after_micros(if bit == 1 { SPACE_1 } else { SPACE_0 }).await;
    }
}

async fn send_frame(pwm: &mut Pwm<'_>, cfg: &mut PwmConfig, bytes: &[u8]) {
    // lead code
    carrier(pwm, cfg, true);
    Timer::after_micros(LEADER_MARK).await;
    carrier(pwm, cfg, false);
    Timer::after_micros(LEADER_SPACE).await;

    for &b in bytes {
        send_byte(pwm, cfg, b).await;
    }

    // stop bit
    carrier(pwm, cfg, true);
    Timer::after_micros(MARK).await;
    carrier(pwm, cfg, false);
}

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    let p = embassy_rp::init(Default::default());

    let driver = Driver::new(p.USB, Irqs);
    spawner.spawn(unwrap!(logger_task(driver)));

    let mut cfg = PwmConfig::default();
    cfg.divider = 1.into();
    cfg.top = TOP;
    cfg.compare_a = 0; // carrier off initially
    cfg.enable = true;
    let mut pwm = Pwm::new_output_a(p.PWM_SLICE4, p.PIN_8, PwmConfig::default());
    pwm.set_config(&cfg);

    // Let USB enumerate before the first frame.
    Timer::after_secs(2).await;

    let msg: &[u8] = b"PICO";

    loop {
        info!("sending NEC frame: {} bytes", msg.len());
        send_frame(&mut pwm, &mut cfg, msg).await;
        Timer::after_secs(2).await;
    }
}

#[embassy_executor::task]
async fn logger_task(driver: Driver<'static, USB>) {
    embassy_usb_logger::run!(1024, log::LevelFilter::Info, driver);
}
