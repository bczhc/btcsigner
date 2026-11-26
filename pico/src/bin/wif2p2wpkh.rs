//! Compute a WIF -> P2WPKH address on the Pico and print it over USB serial.
//!
//! USB is used as a serial port (CDC-ACM) via `embassy-usb-logger`, so
//! `log::info!` output appears as a serial console on the host.
//!
//! GP4 (active-low button) resets into the USB bootloader (BOOTSEL).

#![no_std]
#![no_main]

use defmt::unwrap;
use embassy_executor::Spawner;
use embassy_rp::bind_interrupts;
use embassy_rp::gpio::{Input, Pull};
use embassy_rp::peripherals::USB;
use embassy_rp::usb::{Driver, InterruptHandler};
use embassy_time::Timer;
use embedded_alloc::LlffHeap as Heap;
use log::info;
use {defmt_rtt as _, panic_probe as _};

use btcsigner_pico::wif2addr::wif_to_p2wpkh;

#[global_allocator]
static HEAP: Heap = Heap::empty();

bind_interrupts!(struct Irqs {
    USBCTRL_IRQ => InterruptHandler<USB>;
});

#[embassy_executor::main]
async fn main(spawner: Spawner) {
    init_heap();

    let p = embassy_rp::init(Default::default());

    let driver = Driver::new(p.USB, Irqs);
    spawner.spawn(unwrap!(logger_task(driver)));

    // GP4: active-low button -> reset into BOOTSEL.
    let bootsel = Input::new(p.PIN_4, Pull::Up);
    spawner.spawn(unwrap!(bootsel_task(bootsel)));

    // Give the host a moment to enumerate the USB serial port.
    Timer::after_secs(2).await;

    let wif = b"KwFfNUhSDaASSAwtG7ssQM1uVX8RgX5GHWnnLfhfiQDigjioWXHH";

    loop {
        info!("wif: {}", core::str::from_utf8(wif).unwrap());
        match wif_to_p2wpkh(wif) {
            Ok(addr) => info!("p2wpkh: {addr}"),
            Err(e) => info!("error: {e}"),
        }
        Timer::after_secs(10).await;
    }
}

/// Watch GP4; on a (debounced) low level, reset into the USB bootloader.
#[embassy_executor::task]
async fn bootsel_task(mut button: Input<'static>) {
    loop {
        button.wait_for_low().await;
        Timer::after_millis(50).await; // debounce
        if button.is_low() {
            enter_bootsel();
        }
    }
}

/// Reboot into the RP2040 USB bootloader (BOOTSEL mode). Never returns.
fn enter_bootsel() -> ! {
    embassy_rp::rom_data::reset_to_usb_boot::ptr()(0, 0);
    loop {} // unreachable; the ROM function resets the chip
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
