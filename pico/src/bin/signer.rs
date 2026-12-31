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
use embassy_futures::select::{select, select4};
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

use btcsigner_pico::app::{App, StepResult, Ui};
use btcsigner_pico::display::{I2cBus, SignerDisplayInterface, SignerOled, brightness_from_level};
use btcsigner_pico::input;
use btcsigner_pico::storage;

#[global_allocator]
static HEAP: Heap = Heap::empty();

bind_interrupts!(struct Irqs {
    I2C1_IRQ => I2cInterruptHandler<I2C1>;
});

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    init_heap();
    let p = embassy_rp::init(Default::default());

    let ir_pin = Input::new(p.PIN_5, Pull::Up);
    let morse_pin = Input::new(p.PIN_9, Pull::Up);
    let mut buttons = input::Buttons {
        back: Input::new(p.PIN_1, Pull::Up),
        ok: Input::new(p.PIN_2, Pull::Up),
        next: Input::new(p.PIN_3, Pull::Up),
        bootsel: Input::new(p.PIN_4, Pull::Up),
    };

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
            wait_for_reboot(&mut buttons.ok, &mut buttons.bootsel).await;
        }
        select(
            wait_for_reboot(&mut buttons.ok, &mut buttons.bootsel),
            async {
                buttons.next.wait_for_high().await;
                buttons.next.wait_for_low().await;
                buttons.next.wait_for_high().await;
            },
        )
        .await;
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

    spawner.spawn(input::infrared(ir_pin).unwrap());
    let mut morse = input::Morse::start(spawner, morse_pin);
    input::listen(app.listens_for_ir());

    let mut cat = btcsigner_pico::ui::cat::Animation::default();
    cat.reset(Instant::now().as_micros());
    let mut last_carrier = 0;
    let mut morse_down = false;
    loop {
        if buttons.bootsel.is_low() {
            app.wipe_secrets();
            enter_bootsel();
        }

        let now = Instant::now().as_micros();
        let mut step = StepResult::default();
        let listening = app.listens_for_ir();
        if app.needs_entropy() {
            sample_hw_entropy_round(&mut adc, &mut adc_chs, &mut app);
            step.merge(app.tick_keygen_vis(now));
        } else if app.needs_arcade_entropy() {
            sample_arcade_entropy_round(&mut adc, &mut adc_chs, &mut app);
        }

        if let Some(t) = input::LAST_CARRIER.try_take() {
            last_carrier = t;
        }
        while let Ok(frame) = input::FRAMES.try_receive() {
            step.merge(app.receive_ir_frame(frame, now));
        }
        let receiving = app.ui() == Ui::Receiving;
        // Retain the actual edge times, including presses during an I2C transfer.
        while let Some((down, at)) = morse.take() {
            // Dispatch any expired silence before a new mark clears it.
            step.merge(app.tick_morse(morse_down, at));
            morse_down = down;
            step.merge(app.tick_morse(down, at));
        }
        step.merge(app.tick_morse(morse_down, now));
        let levels = buttons.levels();
        let [back, ok, next] = levels;
        step.merge(app.poll_buttons(back, ok, next, now, &mut flash));

        // A failed write may already have committed. Never sign with stale RAM state.
        if flash.needs_reopen() {
            app.wipe_secrets();
            app.flash_error();
            app.render(&mut display);
            let _ = display.flush().await;
            wait_for_reboot(&mut buttons.ok, &mut buttons.bootsel).await;
        }
        step.merge(app.tick_idle(now));
        let cancelled_rx = receiving && app.ui() == Ui::Idle;
        if listening != app.listens_for_ir() || cancelled_rx {
            input::listen(app.listens_for_ir());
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

        if step.pending_work {
            unlock(&mut app, &mut display, &mut buttons.back).await;
            // Input typed during unlock cannot become a new passphrase.
            while morse.take().is_some() {}
            morse_down = false;
        }
        if !app.is_screen_off() {
            if step.redraw {
                cat.reset(now);
                app.render(&mut display);
                let _ = display.flush().await;
            } else if now >= last_carrier + 20_000 && cat.tick(&mut display, app.ui(), now) {
                let _ = display.flush().await;
            }
        }
        if let Some(on) = step.display_power {
            let _ = display.set_display_on(on).await;
        }
        if step.request_reset {
            Timer::after_millis(150).await;
            cortex_m::peripheral::SCB::sys_reset();
        }

        // Only active entropy collection needs continuous samples. Otherwise
        // suspend until an input arrives or the earliest UI deadline expires.
        if step.pending_work || app.needs_entropy() || app.needs_arcade_entropy() {
            embassy_futures::yield_now().await;
            continue;
        }
        let animation = cat
            .deadline(app.ui())
            .filter(|_| !app.is_screen_off())
            .map(|t| t.max(last_carrier + 20_000));
        let wake = app.next_deadline(now).into_iter().chain(animation).min();
        select4(
            buttons.wait(levels),
            input::FRAMES.ready_to_receive(),
            morse.wait(),
            input::deadline(wake),
        )
        .await;
    }
}

async fn unlock(app: &mut App, display: &mut SignerOled<'_>, back_pin: &mut Input<'_>) {
    // Keep GP1 armed across synchronous batches, including final derivation.
    let mut back = core::pin::pin!(back_pin.wait_for_low());
    let pressed = poll_once(back.as_mut()).is_ready();
    loop {
        app.render(display);
        let _ = display.flush().await;
        embassy_futures::yield_now().await;
        let work =
            app.run_pending_work_with_cancel(|| pressed || poll_once(back.as_mut()).is_ready());
        if !work.pending_work {
            return;
        }
    }
}

async fn wait_for_reboot(ok: &mut Input<'_>, bootsel: &mut Input<'_>) -> ! {
    select(bootsel.wait_for_low(), async {
        ok.wait_for_high().await;
        ok.wait_for_low().await;
        cortex_m::peripheral::SCB::sys_reset();
    })
    .await;
    enter_bootsel()
}

fn sample_hw_entropy_round(adc: &mut Adc<'_, Blocking>, chs: &mut [Channel<'_>; 5], app: &mut App) {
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
