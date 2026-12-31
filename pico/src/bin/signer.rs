//! Offline Bitcoin signer (RP2040 hardware shell).
//!
//! All state-machine, Morse/IR decoding, BIP39 derivation, Bitcoin signing, and
//! 128x64 OLED rendering live in the shared `btcsigner-pico-app` crate so this
//! firmware and the desktop SDL2 simulator (`crates/pico-sim/`) execute identical code.
//!
//! Buttons (active-low, pull-up):
//!   GP1 = back / cancel (long press on Idle = Tools menu)
//!   GP2 = confirm / OK  (long press on Idle = wipe RAM & reboot)
//!   GP3 = next / cycle
//!   GP4 = wipe RAM & reset into BOOTSEL
//!   GP5 = IR receiver
//!   GP6/GP7 = I2C1 OLED (SSD1306 128x64)
//!   GP9 = Morse straight key

#![no_std]
#![no_main]

extern crate alloc;

use core::cell::Cell;
use defmt::info;
use embassy_executor::Spawner;
use embassy_futures::poll_once;
use embassy_rp::adc::{self, Adc, Blocking, Channel};
use embassy_rp::bind_interrupts;
use embassy_rp::clocks::RoscRng;
use embassy_rp::flash::Flash;
use embassy_rp::gpio::{Input, Pull};
use embassy_rp::i2c::{self, I2c, InterruptHandler as I2cInterruptHandler};
use embassy_rp::peripherals::I2C1;
use embassy_time::{Instant, Timer};
use embedded_alloc::LlffHeap as Heap;
use ssd1306_async::i2c_interface::I2CDisplayInterface;
use ssd1306_async::prelude::*;
use {defmt_rtt as _, panic_probe as _};

use btcsigner_pico::app::{App, StepResult};
use btcsigner_pico::display::{
    I2cBus, SignerDisplayInterface, SignerOled, brightness_from_level,
};
use btcsigner_pico::storage;

#[global_allocator]
static HEAP: Heap = Heap::empty();

bind_interrupts!(struct Irqs {
    I2C1_IRQ => I2cInterruptHandler<I2C1>;
});

#[embassy_executor::main]
async fn main(_spawner: Spawner) {
    init_heap();
    let p = embassy_rp::init(Default::default());

    let ir_pin = Input::new(p.PIN_5, Pull::Up);
    let morse_pin = Input::new(p.PIN_9, Pull::Up);
    let mut btn_back = Input::new(p.PIN_1, Pull::Up);
    let btn_ok = Input::new(p.PIN_2, Pull::Up);
    let mut btn_next = Input::new(p.PIN_3, Pull::Up);
    let btn_bootsel = Input::new(p.PIN_4, Pull::Up);

    let mut i2c_config = i2c::Config::default();
    i2c_config.frequency = 400_000;
    let i2c: I2cBus = I2c::new_async(p.I2C1, p.PIN_7, p.PIN_6, Irqs, i2c_config);
    let pending_clock_div = Cell::new(None);
    let iface = SignerDisplayInterface::new(I2CDisplayInterface::new(i2c), &pending_clock_div);
    let mut display: SignerOled<'_> =
        ssd1306_async::Ssd1306::new(iface, DisplaySize128x64, DisplayRotation::Rotate0)
            .into_buffered_graphics_mode();
    _ = display.init().await;

    let storage = storage::Storage(Flash::new_blocking(p.FLASH));
    let mut flash = btcsigner_pico_app::journal::Journal::new(storage);
    let mut network = bitcoin::Network::Bitcoin;
    let mut app = loop {
        if let Ok(app) = App::boot(network, &mut flash) {
            break app;
        }
        // A damaged mainnet pair must neither look empty nor force a network change.
        let mainnet = network == bitcoin::Network::Bitcoin;
        let badge = if mainnet { "MAIN" } else { "TEST4" };
        btcsigner_pico::ui::begin_frame(&mut display, "FLASH ERROR", badge);
        btcsigner_pico::ui::text_body_center(&mut display, "Storage unavailable", 18);
        btcsigner_pico::ui::text_small_center(&mut display, "OK reboot / GP4 USB", 34);
        if mainnet {
            btcsigner_pico::ui::text_small_center(&mut display, "NEXT opens TEST4", 46);
        }
        let _ = display.flush().await;
        if !mainnet {
            wait_for_reboot(&btn_ok, &btn_bootsel).await;
        }
        embassy_futures::select::select(wait_for_reboot(&btn_ok, &btn_bootsel), async {
            btn_next.wait_for_high().await;
            btn_next.wait_for_low().await;
            btn_next.wait_for_high().await;
        }).await;
        network = bitcoin::Network::Testnet4;
    };

    // Multi-source hardware entropy collector: RP2040 ROSC ring-oscillator noise
    // interleaved with 5-channel 12-bit ADC noise (on-die thermal sensor + 3 floating
    // analog pins GP26..28 + VSYS/3 power-rail ripple on GP29).
    let mut adc = Adc::new_blocking(p.ADC, adc::Config::default());
    let mut adc_chs = [
        Channel::new_temp_sensor(p.ADC_TEMP_SENSOR),
        Channel::new_pin(p.PIN_26, Pull::None),
        Channel::new_pin(p.PIN_27, Pull::None),
        Channel::new_pin(p.PIN_28, Pull::None),
        Channel::new_pin(p.PIN_29, Pull::None),
    ];

    // Seed the offline Key Generator entropy pool at boot (32 interleaved rounds:
    // 160 decorrelated ROSC bytes + 160 raw 12-bit ADC readings across 5 channels).
    for _ in 0..32 {
        sample_hw_entropy_round(&mut adc, &mut adc_chs, &mut app);
    }
    // Seed the Arcade entropy pool separately with independent hardware samples.
    for _ in 0..8 {
        sample_arcade_entropy_round(&mut adc, &mut adc_chs, &mut app);
    }

    // Apply persisted OLED panel brightness and scan clock immediately after boot.
    pending_clock_div.set(Some(app.oled_clock_div()));
    let _ = display
        .set_brightness(brightness_from_level(app.oled_brightness()))
        .await;

    app.render(&mut display);
    let _ = display.flush().await;

    let mut cat = btcsigner_pico::ui::cat::Animation::default();
    cat.reset(Instant::now().as_micros());
    let mut last_carrier = 0;

    loop {
        if !btn_bootsel.is_high() {
            app.wipe_secrets();
            enter_bootsel();
        }

        let now = Instant::now().as_micros();
        let mut step = StepResult::default();

        // Continuously mix interleaved RP2040 ROSC + 5-channel ADC noise while in KeyGen,
        // and throttle ambient OLED visualization redraws to ~8 FPS (~120 ms).
        if app.needs_entropy() {
            sample_hw_entropy_round(&mut adc, &mut adc_chs, &mut app);
            step.merge(app.tick_keygen_vis(now));
        } else if app.needs_arcade_entropy() {
            sample_arcade_entropy_round(&mut adc, &mut adc_chs, &mut app);
        }

        // IR polling for the unsigned tx.
        let carrier = ir_pin.is_low();
        if carrier {
            last_carrier = now;
        }
        step.merge(app.tick_ir(carrier, now));

        // Morse polling for mnemonic / passphrase entry.
        step.merge(app.tick_morse(!morse_pin.is_high(), now));

        // 3-button polling (non-blocking debounce, wake-swallow, + long presses).
        step.merge(app.poll_buttons(
            !btn_back.is_high(),
            !btn_ok.is_high(),
            !btn_next.is_high(),
            now,
            &mut flash,
        ));

        // A failed write may already have committed. Never sign with stale RAM state.
        if flash.needs_reopen() {
            app.wipe_secrets();
            app.flash_error();
            app.render(&mut display);
            let _ = display.flush().await;
            wait_for_reboot(&btn_ok, &btn_bootsel).await;
        }

        // Auto screen-off (2 min) and auto-lock / wipe (5 min).
        step.merge(app.tick_idle(now));

        if !step.redraw
            && !app.is_screen_off()
            && now.saturating_sub(last_carrier) > 20_000
            && cat.tick(&mut display, app.ui(), now)
        {
            // A new IR preamble may begin during the I2C transfer. Keep sampling
            // until flush finishes, then defer further animation while IR is busy.
            embassy_futures::select::select(display.flush(), async {
                loop {
                    let t = Instant::now().as_micros();
                    let carrier = ir_pin.is_low();
                    if carrier {
                        last_carrier = t;
                    }
                    step.merge(app.tick_ir(carrier, t));
                    Timer::after_micros(80).await;
                }
            })
            .await;
        }

        if let Some((hex, txid)) = step.signed_log {
            info!("signed: {}", hex.as_str());
            info!("txid: {}", txid.as_str());
        }

        if let Some(clock_div) = step.display_clock_div {
            pending_clock_div.set(Some(clock_div));
        }

        if let Some(level) = step.display_brightness {
            let _ = display.set_brightness(brightness_from_level(level)).await;
        }

        // Arm GP1 before the first progress frame. The GPIO interrupt remembers
        // even a tap released during a synchronous batch or OLED transfer.
        let mut back = core::pin::pin!(btn_back.wait_for_low());
        let pressed = step.pending_work && poll_once(back.as_mut()).is_ready();
        if step.redraw && !app.is_screen_off() {
            cat.reset(now);
            app.render(&mut display);
            let _ = display.flush().await;
        }

        if let Some(on) = step.display_power {
            let _ = display.set_display_on(on).await;
        }

        let mut pending = step.pending_work;
        while pending {
            let work = app.run_pending_work_with_cancel(|| {
                pressed || poll_once(back.as_mut()).is_ready()
            });
            pending = work.pending_work;
            if work.redraw {
                app.render(&mut display);
                let _ = display.flush().await;
            }
        }

        if step.request_reset {
            Timer::after_millis(150).await;
            cortex_m::peripheral::SCB::sys_reset();
        }

        Timer::after_secs(0).await;
    }
}

async fn wait_for_reboot(ok: &Input<'_>, bootsel: &Input<'_>) -> ! {
    let mut released = false;
    loop {
        if bootsel.is_low() { enter_bootsel(); }
        if ok.is_high() {
            released = true;
        } else if released {
            cortex_m::peripheral::SCB::sys_reset();
        }
        Timer::after_millis(50).await;
    }
}

fn sample_hw_entropy_round(
    adc: &mut Adc<'_, Blocking>,
    chs: &mut [Channel<'_>; 5],
    app: &mut App,
) {
    let mut adc_vals = [0u16; 5];
    let mut rosc_vals = [0u8; 5];
    for i in 0..5 {
        // Each 12-bit SAR ADC conversion (~2 us) naturally spaces out consecutive ROSC reads.
        let Ok(value) = adc.blocking_read(&mut chs[i]) else {
            app.adc_read_failed();
            return;
        };
        adc_vals[i] = value;
        rosc_vals[i] = RoscRng::next_u8();
    }
    app.feed_entropy(&rosc_vals);
    app.feed_adc_entropy(&adc_vals);
}

fn sample_arcade_entropy_round(
    adc: &mut Adc<'_, Blocking>,
    chs: &mut [Channel<'_>; 5],
    app: &mut App,
) {
    let mut adc_vals = [0u16; 5];
    let mut rosc_vals = [0u8; 5];
    for i in 0..5 {
        rosc_vals[i] = RoscRng::next_u8();
        if let Ok(value) = adc.blocking_read(&mut chs[i]) {
            adc_vals[i] = value;
        }
    }
    app.feed_arcade_entropy(&rosc_vals);
    app.feed_arcade_adc_entropy(&adc_vals);
}

fn enter_bootsel() -> ! {
    embassy_rp::rom_data::reset_to_usb_boot::ptr()(0, 0);
    loop {}
}

fn init_heap() {
    use core::mem::MaybeUninit;
    use core::ptr::addr_of_mut;
    const HEAP_SIZE: usize = 64 * 1024;
    static mut HEAP_MEM: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
    unsafe {
        HEAP.init(addr_of_mut!(HEAP_MEM) as usize, HEAP_SIZE);
    }
}
