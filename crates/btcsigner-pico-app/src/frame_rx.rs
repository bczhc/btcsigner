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

pub struct FrameRx {
    decoder: IrDecoder,
    bit_count: u32,
    cur_byte: u8,
    frame: Vec<u8, 40>,
    frame_overflow: bool,
    pub buf: Box<[u8; MAX_MSG]>,
    data_len: Box<[u8; MAX_SEQ]>,
    status: Box<[u8; MAX_SEQ]>,
    pub total_frames: Option<u8>,
    pub received: u16,
}

impl Default for FrameRx {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameRx {
    pub fn new() -> Self {
        Self {
            decoder: IrDecoder::new(),
            bit_count: 0,
            cur_byte: 0,
            frame: Vec::new(),
            frame_overflow: false,
            buf: Box::new([0u8; MAX_MSG]),
            data_len: Box::new([0u8; MAX_SEQ]),
            status: Box::new([0u8; MAX_SEQ]),
            total_frames: None,
            received: 0,
        }
    }

    /// Feed one IR sample (`signal` = carrier present, `now` in micros).
    /// Returns true when a full frame just completed.
    pub fn tick(&mut self, signal: bool, now: u64) -> bool {
        let mut done = false;
        if let Some(ev) = self.decoder.tick(signal, now) {
            match ev {
                Event::NewFrameReady => {
                    self.bit_count = 0;
                    self.cur_byte = 0;
                    self.frame.clear();
                    self.frame_overflow = false;
                }
                Event::DecodedBit(b) => {
                    self.cur_byte |= (b as u8) << self.bit_count;
                    self.bit_count += 1;
                    if self.bit_count == 8 {
                        if self.frame.push(self.cur_byte).is_err() {
                            self.frame_overflow = true;
                        }
                        self.cur_byte = 0;
                        self.bit_count = 0;
                    }
                }
                Event::DataFragReady => {
                    self.process_frame();
                    self.frame.clear();
                    self.frame_overflow = false;
                    self.bit_count = 0;
                    self.cur_byte = 0;
                    done = true;
                }
                Event::DecodedUnknown => {}
            }
        }
        done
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
    /// through the same `process_frame()` validation path as hardware IR.
    pub fn feed_raw_frame(&mut self, seq: u8, data: &[u8]) {
        self.frame.clear();
        self.frame_overflow = false;
        if self.frame.push(seq).is_err() {
            self.frame_overflow = true;
        }
        for &b in data {
            if self.frame.push(b).is_err() {
                self.frame_overflow = true;
            }
        }
        if !self.frame_overflow {
            let h = Sha256::digest(&self.frame);
            for &b in &h[..4] {
                if self.frame.push(b).is_err() {
                    self.frame_overflow = true;
                }
            }
        }
        self.process_frame();
        self.frame.clear();
        self.frame_overflow = false;
    }

    fn process_frame(&mut self) {
        let frame = &self.frame;
        if self.frame_overflow {
            if let Some(&seq) = frame.first() {
                self.status[seq as usize] = 2;
            }
            return;
        }
        if frame.len() < 6 {
            return;
        }
        let seq = frame[0] as usize;
        if seq >= MAX_SEQ {
            return;
        }
        let body = &frame[..frame.len() - 4];
        let checksum = &frame[frame.len() - 4..];
        let h = Sha256::digest(body);
        if &h[..4] != checksum {
            self.status[seq] = 2;
            return;
        }

        if seq == 0 {
            if frame.len() != 6 {
                self.status[0] = 2;
                return;
            }
            self.status[0] = 1;
            self.total_frames = Some(frame[1]);
        } else {
            let data = &frame[1..frame.len() - 4];
            if data.len() > CHUNK {
                self.status[seq] = 2;
                return;
            }
            let start = (seq - 1) * CHUNK;
            if start + data.len() > self.buf.len() {
                self.status[seq] = 2;
                return;
            }
            self.buf[start..start + data.len()].copy_from_slice(data);
            self.data_len[seq] = data.len() as u8;
            self.status[seq] = 1;
            self.received = self.received.saturating_add(1);
        }
    }

    pub fn reset(&mut self) {
        self.decoder.reset();
        self.frame.clear();
        self.frame_overflow = false;
        self.bit_count = 0;
        self.cur_byte = 0;
        self.total_frames = None;
        self.received = 0;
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
            match self.status[s as usize] {
                0 => {
                    let _ = missing.push(s);
                }
                1 => {
                    if s < n && self.data_len[s as usize] as usize != CHUNK {
                        let _ = bad.push(s);
                    }
                }
                _ => {
                    let _ = bad.push(s);
                }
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
