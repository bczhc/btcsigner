//! Morse decoder: tap the straight key on GP9, dots/dashes show on screen,
//! and a timeout decodes them into letters to compose text.

#![no_std]
#![no_main]

use core::fmt::Write as _;

use embassy_executor::Spawner;
use embassy_rp::bind_interrupts;
use embassy_rp::gpio::{Input, Pull};
use embassy_rp::i2c::{self, I2c, InterruptHandler as I2cInterruptHandler};
use embassy_rp::peripherals::I2C1;
use embassy_time::{Instant, Timer};
use embedded_alloc::LlffHeap as Heap;
use heapless::String;
use ssd1306_async::i2c_interface::I2CDisplayInterface;
use ssd1306_async::prelude::*;
use {defmt_rtt as _, panic_probe as _};

use btcsigner_pico::debouncer::{Action, Debouncer};
use btcsigner_pico::display::{draw, I2cBus, Oled};
use btcsigner_pico::keyer::{KeyEvent, Keyer, KeyerMode};

#[global_allocator]
static HEAP: Heap = Heap::empty();

bind_interrupts!(struct Irqs {
    I2C1_IRQ => I2cInterruptHandler<I2C1>;
});

const WPM: f64 = 15.0;

/// International Morse table (pattern -> char).
static MORSE: &[(&str, char)] = &[
    // letters
    (".-", 'A'), ("-...", 'B'), ("-.-.", 'C'), ("-..", 'D'), (".", 'E'),
    ("..-.", 'F'), ("--.", 'G'), ("....", 'H'), ("..", 'I'), (".---", 'J'),
    ("-.-", 'K'), (".-..", 'L'), ("--", 'M'), ("-.", 'N'), ("---", 'O'),
    (".--.", 'P'), ("--.-", 'Q'), (".-.", 'R'), ("...", 'S'), ("-", 'T'),
    ("..-", 'U'), ("...-", 'V'), (".--", 'W'), ("-..-", 'X'), ("-.--", 'Y'),
    ("--..", 'Z'),
    // digits
    ("-----", '0'), (".----", '1'), ("..---", '2'), ("...--", '3'), ("....-", '4'),
    (".....", '5'), ("-....", '6'), ("--...", '7'), ("---..", '8'), ("----.", '9'),
    // punctuation
    (".-.-.-", '.'), ("--..--", ','), ("..--..", '?'), ("-.-.--", '!'),
    ("-..-.", '/'), ("-.--.", '('), ("-.--.-", ')'), (".-...", '&'),
    ("---...", ':'), ("-.-.-.", ';'), ("-...-", '='), (".-.-.", '+'),
    ("-....-", '-'), ("..--.-", '_'), (".-..-.", '"'), ("...-..-", '$'),
    (".--.-.", '@'),
];

#[embassy_executor::main]
async fn main(_spawner: Spawner) {
    init_heap();
    let p = embassy_rp::init(Default::default());

    let morse_pin = Input::new(p.PIN_9, Pull::Up);

    let mut i2c_config = i2c::Config::default();
    i2c_config.frequency = 400_000;
    let i2c: I2cBus = I2c::new_async(p.I2C1, p.PIN_7, p.PIN_6, Irqs, i2c_config);
    let iface = I2CDisplayInterface::new(i2c);
    let mut display: Oled =
        ssd1306_async::Ssd1306::new(iface, DisplaySize128x64, DisplayRotation::Rotate0)
            .into_buffered_graphics_mode();
    _ = display.init().await;

    let mut keyer = Keyer::new(WPM, KeyerMode::Straight);
    // Longer than the standard 3/7 so slow tapping does not split letters.
    keyer.char_space_units = 5;
    keyer.word_space_units = 12;
    let mut debouncer = Debouncer::new();
    let mut seq: String<16> = String::new();
    let mut text: String<512> = String::new();

    draw(&mut display, &["morse 15wpm", "tap GP9", "", ""]).await;

    loop {
        let now = Instant::now().as_micros();
        let pressed = !morse_pin.is_high();

        if let Some(action) = debouncer.poll(now, pressed) {
            match action {
                Action::Down => keyer.set_dit(true, now),
                Action::Up => keyer.set_dit(false, now),
            }
        }

        for ev in keyer.tick(now) {
            match ev {
                KeyEvent::Dit => {
                    let _ = seq.push('.');
                    redraw(&mut display, &seq, &text).await;
                }
                KeyEvent::Dah => {
                    let _ = seq.push('-');
                    redraw(&mut display, &seq, &text).await;
                }
                KeyEvent::CharSpace => {
                    decode(&mut seq, &mut text, false);
                    redraw(&mut display, &seq, &text).await;
                }
                KeyEvent::WordSpace => {
                    decode(&mut seq, &mut text, true);
                    redraw(&mut display, &seq, &text).await;
                }
                KeyEvent::KeyOn | KeyEvent::KeyOff => {}
            }
        }

        Timer::after_millis(2).await;
    }
}

fn decode(seq: &mut String<16>, text: &mut String<512>, word_space: bool) {
    if let Some(c) = morse_lookup(seq.as_str()) {
        let _ = text.push(c);
    }
    if word_space {
        let _ = text.push(' ');
    }
    seq.clear();
}

fn morse_lookup(seq: &str) -> Option<char> {
    for &(pat, ch) in MORSE {
        if pat == seq {
            return Some(ch);
        }
    }
    None
}

async fn redraw(display: &mut Oled, seq: &str, text: &str) {
    let mut l0: String<24> = String::new();
    let _ = write!(&mut l0, "seq: {seq}");

    // Show the tail of the composed text (last 40 chars, 2 lines of 20).
    let tail = &text[text.len().saturating_sub(40)..];
    let mut l1: String<22> = String::new();
    let mut l2: String<22> = String::new();
    for (i, c) in tail.chars().enumerate() {
        if i < 20 {
            let _ = l1.push(c);
        } else {
            let _ = l2.push(c);
        }
    }

    draw(display, &[l0.as_str(), l1.as_str(), l2.as_str()]).await;
}

fn init_heap() {
    use core::mem::MaybeUninit;
    use core::ptr::addr_of_mut;
    const HEAP_SIZE: usize = 64 * 1024;
    static mut HEAP_MEM: [MaybeUninit<u8>; HEAP_SIZE] = [MaybeUninit::uninit(); HEAP_SIZE];
    unsafe { HEAP.init(addr_of_mut!(HEAP_MEM) as usize, HEAP_SIZE); }
}
