//! IR NEC frame reassembly with integrity.
//!
//! Protocol: each NEC frame = [seq(1)] [data(<=31)] [checksum(4)] where
//! checksum = SHA256(seq ++ data)[..4]. Frame seq=0 is a header carrying the
//! total data-frame count. Data for frame `seq` is written at offset
//! `(seq-1)*CHUNK`, so re-receiving a batch overwrites it.

use alloc::boxed::Box;
use heapless::Vec;
use sha2::{Digest, Sha256};

use crate::infrared::{Event, IrDecoder};

pub const CHUNK: usize = 31;
pub const MAX_MSG: usize = 8192;
pub const MAX_SEQ: usize = 256;

pub enum Verify {
    Ok { total_len: usize },
    Errors { bad: Vec<u8, 32>, missing: Vec<u8, 32> },
}

/// One wire frame, including the checksum. Only FrameRx can accept its contents.
#[derive(Default)]
pub struct WireFrame {
    bytes: Vec<u8, 40>,
    overflow: bool,
}

impl WireFrame {
    fn push(&mut self, byte: u8) {
        self.overflow |= self.bytes.push(byte).is_err();
    }
}

/// Small GPIO-side decoder. Message storage and verification stay with the app.
#[derive(Default)]
pub struct FrameDecoder {
    decoder: IrDecoder,
    bit_count: u32,
    cur_byte: u8,
    frame: WireFrame,
}

impl FrameDecoder {
    pub fn deadline(&self) -> Option<u64> {
        self.decoder.deadline()
    }

    pub fn tick(&mut self, signal: bool, now: u64) -> Option<WireFrame> {
        match self.decoder.tick(signal, now)? {
            Event::NewFrameReady => {
                self.bit_count = 0;
                self.cur_byte = 0;
                self.frame = WireFrame::default();
            }
            Event::DecodedBit(b) => {
                self.cur_byte |= (b as u8) << self.bit_count;
                self.bit_count += 1;
                if self.bit_count == 8 {
                    self.frame.push(self.cur_byte);
                    self.cur_byte = 0;
                    self.bit_count = 0;
                }
            }
            Event::DataFragReady => {
                self.bit_count = 0;
                self.cur_byte = 0;
                return Some(core::mem::take(&mut self.frame));
            }
            Event::DecodedUnknown => {}
        }
        None
    }
}

pub struct FrameRx {
    decoder: FrameDecoder,
    pub buf: Box<[u8; MAX_MSG]>,
    data_len: Box<[u8; MAX_SEQ]>,
    status: Box<[u8; MAX_SEQ]>,
    pub total_frames: Option<u8>,
    /// Toggle on every packet, independently of the number of usable batches.
    pub(crate) activity: bool,
}

impl Default for FrameRx {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameRx {
    pub fn new() -> Self {
        Self {
            decoder: FrameDecoder::default(),
            buf: Box::new([0u8; MAX_MSG]),
            data_len: Box::new([0u8; MAX_SEQ]),
            status: Box::new([0u8; MAX_SEQ]),
            total_frames: None,
            activity: false,
        }
    }

    /// Feed one IR sample (`signal` = carrier present, `now` in micros).
    /// Returns true when a full frame just completed.
    pub fn tick(&mut self, signal: bool, now: u64) -> bool {
        let Some(frame) = self.decoder.tick(signal, now) else {
            return false;
        };
        self.accept(frame);
        true
    }

    /// Directly feed a complete message (chunked into `CHUNK`-byte frames with
    /// valid checksums) — used by the desktop simulator and automated tests.
    /// Returns `false` if `msg` is empty or exceeds the 255-frame IR limit (7905 B).
    pub fn inject_message(&mut self, msg: &[u8]) -> bool {
        if msg.is_empty() {
            return false;
        }
        let chunks = msg.len().div_ceil(CHUNK);
        if chunks > 255 || msg.len() > MAX_MSG {
            return false;
        }
        self.reset();
        // Header frame (seq = 0)
        self.feed_raw_frame(0, &[chunks as u8]);
        for (i, part) in msg.chunks(CHUNK).enumerate() {
            self.feed_raw_frame((i + 1) as u8, part);
        }
        true
    }

    /// Feed one pre-framed packet `[seq][data][sha256(seq+data)[..4]]` directly
    /// through the same `accept()` validation path as hardware IR.
    pub fn feed_raw_frame(&mut self, seq: u8, data: &[u8]) {
        let mut frame = WireFrame::default();
        frame.push(seq);
        for &b in data {
            frame.push(b);
        }
        if !frame.overflow {
            let h = Sha256::digest(&frame.bytes);
            for &b in &h[..4] {
                frame.push(b);
            }
        }
        self.accept(frame);
    }

    fn valid_length(&self, seq: u8, len: usize) -> bool {
        (1..=CHUNK).contains(&len)
            && (len == CHUNK || self.total_frames.is_none_or(|n| seq >= n))
    }

    fn verified(&self, seq: u8) -> bool {
        let i = seq as usize;
        self.status[i] == 1 && self.valid_length(seq, self.data_len[i] as usize)
    }

    /// Count distinct usable data slots. A late header establishes the range
    /// and which slot may be shorter than CHUNK.
    pub fn verified_count(&self) -> u8 {
        (1..=self.total_frames.unwrap_or(u8::MAX))
            .filter(|&seq| self.verified(seq))
            .count() as u8
    }

    fn mark_bad(&mut self, seq: u8) {
        // A damaged retransmission must not invalidate an intact copy.
        if self.status[seq as usize] != 1 {
            self.status[seq as usize] = 2;
        }
    }

    /// Verify the checksum and record the frame or mark its sequence as bad.
    pub fn accept(&mut self, packet: WireFrame) {
        self.activity = !self.activity;
        let frame = &packet.bytes;
        if packet.overflow {
            if let Some(&seq) = frame.first() {
                self.mark_bad(seq);
            }
            return;
        }
        if frame.len() < 6 {
            return;
        }
        let seq = frame[0];
        let body = &frame[..frame.len() - 4];
        let checksum = &frame[frame.len() - 4..];
        let h = Sha256::digest(body);
        if &h[..4] != checksum {
            self.mark_bad(seq);
            return;
        }

        if seq == 0 {
            if frame.len() != 6 || frame[1] == 0 {
                self.mark_bad(0);
                return;
            }
            self.status[0] = 1;
            self.total_frames = Some(frame[1]);
        } else {
            let data = &frame[1..frame.len() - 4];
            if !self.valid_length(seq, data.len()) {
                self.mark_bad(seq);
                return;
            }
            let i = seq as usize;
            let start = (i - 1) * CHUNK;
            if start + data.len() > self.buf.len() {
                self.mark_bad(seq);
                return;
            }
            self.buf[start..start + data.len()].copy_from_slice(data);
            self.data_len[i] = data.len() as u8;
            self.status[i] = 1;
        }
    }

    pub fn reset(&mut self) {
        self.decoder = FrameDecoder::default();
        self.total_frames = None;
        self.activity = false;
        for x in self.buf.iter_mut() {
            *x = 0;
        }
        for x in self.data_len.iter_mut() {
            *x = 0;
        }
        for x in self.status.iter_mut() {
            *x = 0;
        }
    }

    /// Verify all expected frames are present, valid, and contiguous (all
    /// non-final frames must be full `CHUNK` bytes so `buf[..total_len]` has
    /// no gaps).
    pub fn verify(&self) -> Verify {
        let mut bad = Vec::new();
        let mut missing = Vec::new();
        let n = self.total_frames.unwrap_or(0);
        for s in 1..=n {
            if self.status[s as usize] == 0 {
                let _ = missing.push(s);
            } else if !self.verified(s) {
                let _ = bad.push(s);
            }
        }
        if n != 0 && bad.is_empty() && missing.is_empty() {
            let total_len = (1..=n).map(|s| self.data_len[s as usize] as usize).sum();
            Verify::Ok { total_len }
        } else {
            Verify::Errors { bad, missing }
        }
    }

    /// The reassembled message (valid only after `verify()` returned `Ok`).
    pub fn message(&self) -> &[u8] {
        let n = self.total_frames.unwrap_or(0);
        let total_len = (1..=n).map(|s| self.data_len[s as usize] as usize).sum();
        &self.buf[..total_len]
    }
}
