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
    pub buf: Box<[u8; MAX_MSG]>,
    data_len: Box<[u8; MAX_SEQ]>,
    status: Box<[u8; MAX_SEQ]>,
    pub total_frames: Option<u8>,
    pub received: u16,
}

impl FrameRx {
    pub fn new() -> Self {
        Self {
            decoder: IrDecoder::new(),
            bit_count: 0,
            cur_byte: 0,
            frame: Vec::new(),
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
                }
                Event::DecodedBit(b) => {
                    self.cur_byte |= (b as u8) << self.bit_count;
                    self.bit_count += 1;
                    if self.bit_count == 8 {
                        let _ = self.frame.push(self.cur_byte);
                        self.cur_byte = 0;
                        self.bit_count = 0;
                    }
                }
                Event::DataFragReady => {
                    self.process_frame();
                    self.frame.clear();
                    self.bit_count = 0;
                    self.cur_byte = 0;
                    done = true;
                }
                Event::DecodedUnknown => {}
            }
        }
        done
    }

    fn process_frame(&mut self) {
        let frame = &self.frame;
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
        self.status[seq] = 1;

        if seq == 0 {
            if frame.len() >= 2 {
                self.total_frames = Some(frame[1]);
            }
        } else {
            let data = &frame[1..frame.len() - 4];
            let start = (seq - 1) * CHUNK;
            if start + data.len() <= self.buf.len() {
                self.buf[start..start + data.len()].copy_from_slice(data);
                self.data_len[seq] = data.len() as u8;
            }
            self.received += 1;
        }
    }

    pub fn reset(&mut self) {
        self.decoder.reset();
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

    /// Verify all expected frames are present and valid.
    pub fn verify(&self) -> Verify {
        let mut bad = Vec::new();
        let mut missing = Vec::new();
        let n = self.total_frames.unwrap_or(0);
        for s in 1..=n {
            match self.status[s as usize] {
                0 => {
                    let _ = missing.push(s);
                }
                2 => {
                    let _ = bad.push(s);
                }
                _ => {}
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
