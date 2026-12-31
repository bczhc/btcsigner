//! Interrupt-driven input. Only the application task owns the UI, keys and flash.
use core::future::pending;

use btcsigner_pico_app::frame_rx::{FrameDecoder, WireFrame};
use embassy_futures::select::{Either, select, select4};
use embassy_rp::gpio::Input;
use embassy_sync::blocking_mutex::raw::CriticalSectionRawMutex as Raw;
use embassy_sync::channel::Channel;
use embassy_sync::signal::Signal;
use embassy_sync::zerocopy_channel as queue;
use embassy_time::{Instant, Timer};
use zeroize::Zeroize;

pub static FRAMES: Channel<Raw, WireFrame, 2> = Channel::new();
pub static LAST_CARRIER: Signal<Raw, u64> = Signal::new();
static LISTEN: Signal<Raw, bool> = Signal::new();

pub fn listen(enabled: bool) {
    // Cancelling reception discards partial frames as well as queued ones.
    FRAMES.clear();
    LAST_CARRIER.reset();
    LISTEN.signal(enabled);
}

pub async fn deadline(at: Option<u64>) {
    match at {
        Some(t) => Timer::at(Instant::from_micros(t)).await,
        None => pending().await,
    }
}

// Wait for the opposite level so a change between sampling and arming the
// interrupt also wakes us. All signer inputs are active low.
async fn changed(pin: &mut Input<'_>, down: bool) {
    if down {
        pin.wait_for_high().await;
    } else {
        pin.wait_for_low().await;
    }
}

type Edge = (bool, u64);
pub struct Morse(queue::Receiver<'static, Raw, Edge>);

impl Morse {
    pub fn start(spawner: embassy_executor::Spawner, pin: Input<'static>) -> Self {
        let slots = cortex_m::singleton!(: [Edge; 32] = [(false, 0); 32]).unwrap();
        let channel = cortex_m::singleton!(: queue::Channel<'static, Raw, Edge> =
            queue::Channel::new(slots))
        .unwrap();
        let (tx, rx) = channel.split();
        spawner.spawn(morse(pin, tx).unwrap());
        Self(rx)
    }

    pub async fn wait(&mut self) {
        // Leave the slot in place until the main task drains the queue.
        self.0.receive().await;
    }

    pub fn take(&mut self) -> Option<Edge> {
        let slot = self.0.try_receive()?;
        let edge = *slot;
        // Do not leave a history of mnemonic/passphrase timings in the ring.
        slot.zeroize();
        self.0.receive_done();
        Some(edge)
    }
}

#[embassy_executor::task]
async fn morse(mut pin: Input<'static>, mut tx: queue::Sender<'static, Raw, Edge>) {
    loop {
        let slot = tx.send().await;
        let pressed = pin.is_low();
        *slot = (pressed, Instant::now().as_micros());
        tx.send_done();
        changed(&mut pin, pressed).await;
    }
}

#[embassy_executor::task]
pub async fn infrared(mut pin: Input<'static>) {
    let mut enabled = LISTEN.wait().await;
    loop {
        if enabled {
            let Either::First(next) = select(LISTEN.wait(), capture(&mut pin)).await else {
                unreachable!()
            };
            enabled = next;
        } else {
            enabled = LISTEN.wait().await;
        }
    }
}

async fn capture(pin: &mut Input<'_>) {
    let mut decoder = FrameDecoder::default();
    loop {
        let carrier = pin.is_low();
        let now = Instant::now().as_micros();
        if carrier {
            LAST_CARRIER.signal(now);
        }
        if let Some(frame) = decoder.tick(carrier, now) {
            FRAMES.send(frame).await;
        }
        // A long mark can begin another preamble. A long space completes a
        // frame even when there is no further edge to wake the receiver.
        let timeout = decoder.deadline();
        select(changed(pin, carrier), deadline(timeout)).await;
        if let Some(t) = timeout.filter(|&t| Instant::now().as_micros() >= t) {
            if let Some(frame) = decoder.tick(carrier, t) {
                FRAMES.send(frame).await;
            }
        }
    }
}

pub struct Buttons {
    pub back: Input<'static>,
    pub ok: Input<'static>,
    pub next: Input<'static>,
    pub bootsel: Input<'static>,
}

impl Buttons {
    pub fn levels(&self) -> [bool; 3] {
        [self.back.is_low(), self.ok.is_low(), self.next.is_low()]
    }

    pub async fn wait(&mut self, [back, ok, next]: [bool; 3]) {
        select4(
            changed(&mut self.back, back),
            changed(&mut self.ok, ok),
            changed(&mut self.next, next),
            self.bootsel.wait_for_low(),
        )
        .await;
    }
}
