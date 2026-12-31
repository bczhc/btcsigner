//! Cross-platform protocol interop (shared with Android helper) and IR/App robustness tests.

use std::collections::BTreeMap;

use bitcoin::Network;
use btcsigner_core::{encode_hex, parse_hex};
use btcsigner_pico_app::app::{App, Ui};
use btcsigner_pico_app::frame_rx::{CHUNK, FrameDecoder, FrameRx, Verify};
use btcsigner_pico_app::infrared::{Event, IrDecoder};
use btcsigner_pico_app::journal::{Journal, PAGE, SECTOR_SIZE, STORAGE_SIZE, Sectors};
use btcsigner_pico_app::qr;
use heapless::String as HString;
use sha2::{Digest, Sha256};

const VECTORS_TXT: &str = include_str!("../../../tests/vectors/pico_protocol_vectors.txt");

struct VectorSection {
    kind: String,
    name: String,
    fields: BTreeMap<String, String>,
}

fn parse_sections(text: &str) -> Vec<VectorSection> {
    let mut out = Vec::new();
    let mut cur: Option<VectorSection> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(sec) = cur.take() {
                out.push(sec);
            }
            let inner = &line[1..line.len() - 1];
            let (kind, name) = inner.split_once(':').expect("section header KIND:NAME");
            cur = Some(VectorSection {
                kind: kind.to_string(),
                name: name.to_string(),
                fields: BTreeMap::new(),
            });
        } else if let Some((k, v)) = line.split_once('=') {
            cur.as_mut()
                .expect("key=value before section")
                .fields
                .insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    if let Some(sec) = cur {
        out.push(sec);
    }
    out
}

/// Feed an alternating `[mark, space, mark, space, ...]` NEC microsecond pattern
/// (the exact format emitted by Android's `IrProtocol.buildNecPattern`) into `FrameRx::tick`.
fn feed_nec_pattern(rx: &mut FrameRx, pattern: &[u64], now_us: &mut u64) -> bool {
    let mut completed = false;
    for (i, &dur) in pattern.iter().enumerate() {
        let signal = i % 2 == 0;
        if rx.tick(signal, *now_us) {
            completed = true;
        }
        *now_us += dur;
    }
    // Idle low period > 6 ms after stop pulse triggers DataFragReady.
    if rx.tick(false, *now_us) {
        completed = true;
    }
    *now_us += 8_000;
    if rx.tick(false, *now_us) {
        completed = true;
    }
    *now_us += 20_000;
    completed
}

/// Same wake sources as the GPIO task: only edges and decoder deadlines.
fn receive_edges(decoder: &mut FrameDecoder, rx: &mut FrameRx, pulses: &[u64], time: &mut u64) {
    for (i, &duration) in pulses.iter().enumerate() {
        let carrier = i % 2 == 0;
        assert!(decoder.tick(carrier, *time).is_none());
        *time += duration;
        if let Some(t) = decoder.deadline().filter(|&t| t <= *time) {
            assert!(decoder.tick(carrier, t).is_none());
        }
    }
    let end = decoder.deadline().expect("missing frame timeout");
    assert_eq!(end, *time - pulses.last().unwrap() + 6_001);
    rx.accept(decoder.tick(false, end).expect("frame not emitted"));
    assert_eq!(decoder.deadline(), None);
    *time = end + 20_000;
}

fn encode_nec_pulses(frame_bytes: &[u8]) -> Vec<u64> {
    let mut out = vec![9_000, 4_500];
    for &byte in frame_bytes {
        for bit_i in 0..8 {
            let bit = ((byte >> bit_i) & 1) == 1;
            out.push(560);
            out.push(if bit { 1_690 } else { 560 });
        }
    }
    out.push(560);
    out.push(560);
    out
}

#[test]
fn shared_android_pico_ir_and_qr_golden_vectors() {
    let sections = parse_sections(VECTORS_TXT);
    let mut ir_count = 0usize;
    let mut qr_count = 0usize;

    for sec in &sections {
        match sec.kind.as_str() {
            "IR" => {
                ir_count += 1;
                let payload = parse_hex(&sec.fields["payload_hex"]).unwrap();
                let chunks: usize = sec.fields["chunks"].parse().unwrap();
                assert_eq!(payload.len().div_ceil(CHUNK), chunks, "{}", sec.name);

                let digest = Sha256::digest(&payload);
                let hex = encode_hex(&digest);
                let display = format!("{} {}", &hex[..8], &hex[8..16]);
                assert_eq!(display, sec.fields["pico_checksum"], "{}", sec.name);

                let mut rx = FrameRx::new();
                let mut now = 10_000u64;
                let mut gpio = FrameDecoder::default();
                let mut queued = FrameRx::new();
                let mut gpio_time = now;
                for idx in 0..=chunks {
                    let expected_frame = parse_hex(&sec.fields[&format!("frame_{idx}")]).unwrap();
                    let pulses: Vec<u64> = if let Some(raw_nec) = sec.fields.get(&format!("nec_{idx}")) {
                        let parsed: Vec<u64> = raw_nec
                            .split(',')
                            .map(|s| s.parse::<u64>().unwrap())
                            .collect();
                        assert_eq!(parsed, encode_nec_pulses(&expected_frame), "{}", sec.name);
                        parsed
                    } else {
                        encode_nec_pulses(&expected_frame)
                    };
                    receive_edges(&mut gpio, &mut queued, &pulses, &mut gpio_time);
                    assert!(
                        feed_nec_pattern(&mut rx, &pulses, &mut now),
                        "IR vector {} frame {idx} did not complete",
                        sec.name
                    );
                }

                assert!(matches!(queued.verify(), Verify::Ok { .. }));
                assert_eq!(queued.message(), payload.as_slice(), "{}", sec.name);
                match rx.verify() {
                    Verify::Ok { total_len } => {
                        assert_eq!(total_len, payload.len(), "{}", sec.name);
                        assert_eq!(rx.message(), payload.as_slice(), "{}", sec.name);
                    }
                    Verify::Errors { bad, missing } => {
                        panic!("IR vector {} failed verify: bad={bad:?} missing={missing:?}", sec.name);
                    }
                }
            }
            "QR" => {
                qr_count += 1;
                let magic = &sec.fields["magic"];
                let raw = parse_hex(&sec.fields["payload_hex"]).unwrap();
                let total: usize = sec.fields["total"].parse().unwrap();
                assert_eq!(qr::chunk_count(raw.len()), total, "{}", sec.name);

                let sha = qr::sha16(&raw);
                assert_eq!(sha.as_str(), sec.fields["sha16"], "{}", sec.name);

                let mut out = HString::<256>::new();
                for i in 0..total {
                    qr::build_payload_with_magic(magic, &raw, i, total, &sha, &mut out);
                    assert_eq!(
                        out.as_str(),
                        sec.fields[&format!("chunk_{}", i + 1)],
                        "{} chunk {}",
                        sec.name,
                        i + 1
                    );
                }
            }
            other => panic!("unexpected vector section kind: {other}"),
        }
    }

    assert!(ir_count >= 5);
    assert!(qr_count >= 5);
}

fn frame_with_checksum(seq: u8, data: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(1 + data.len() + 4);
    f.push(seq);
    f.extend_from_slice(data);
    let h = Sha256::digest(&f);
    f.extend_from_slice(&h[..4]);
    f
}

#[test]
fn edge_receiver_restarts_on_a_long_mark_and_checks_each_packet() {
    let mut decoder = FrameDecoder::default();
    let mut rx = FrameRx::new();
    let mut now = 0;
    // Interrupt an unfinished byte with a preamble.
    for (carrier, dt) in [(true, 9_000), (false, 4_500), (true, 560), (false, 560)] {
        assert!(decoder.tick(carrier, now).is_none());
        now += dt;
    }
    let header = encode_nec_pulses(&frame_with_checksum(0, &[1]));
    receive_edges(&mut decoder, &mut rx, &header, &mut now);
    let mut data = frame_with_checksum(1, b"test");
    data[2] ^= 1;
    receive_edges(&mut decoder, &mut rx, &encode_nec_pulses(&data), &mut now);
    assert_eq!(rx.verified_count(), 0);
    assert!(matches!(rx.verify(), Verify::Errors { bad, .. } if bad.as_slice() == [1]));
    data[2] ^= 1;
    receive_edges(&mut decoder, &mut rx, &encode_nec_pulses(&data), &mut now);
    assert_eq!(rx.verified_count(), 1);
    // A noisy second transmission must leave the good copy intact.
    data[2] ^= 1;
    receive_edges(&mut decoder, &mut rx, &encode_nec_pulses(&data), &mut now);
    assert_eq!(rx.verified_count(), 1);
    assert!(matches!(rx.verify(), Verify::Ok { total_len: 4 }));
    assert_eq!(rx.message(), b"test");
}

#[test]
fn verified_progress_obeys_late_headers_lengths_and_reset() {
    let mut rx = FrameRx::new();
    rx.feed_raw_frame(1, b"short");
    rx.feed_raw_frame(2, b"tail");
    rx.feed_raw_frame(3, &[3; CHUNK]);
    rx.feed_raw_frame(0, &[2]);
    assert_eq!(rx.verified_count(), 1);
    assert!(matches!(rx.verify(), Verify::Errors { bad, .. } if bad.as_slice() == [1]));
    rx.feed_raw_frame(1, &[1; CHUNK]);
    rx.feed_raw_frame(1, b"short");
    rx.feed_raw_frame(2, &[2; CHUNK + 1]);
    rx.feed_raw_frame(0, &[2]);
    assert_eq!(rx.verified_count(), 2);
    assert!(matches!(rx.verify(), Verify::Ok { total_len: 35 }));
    assert_eq!(&rx.message()[CHUNK..], b"tail");
    rx.reset();
    assert_eq!(rx.verified_count(), 0);
    assert!(rx.total_frames.is_none());
}

#[test]
fn ir_decoder_and_frame_rx_handle_jitter_noise_interruption_and_protocol_errors() {
    // 1. Timing jitter within NEC tolerances (preamble 8200..9800us, bit0 350..1050us, bit1 1250..1900us)
    let payload = b"jitter-tolerant IR payload with 2 full frames!!";
    let chunks = payload.len().div_ceil(CHUNK);
    for (preamble_mark, zero_space, one_space) in [
        (8_200u64, 350u64, 1_250u64),
        (9_800u64, 1_050u64, 1_900u64),
    ] {
        let mut rx = FrameRx::new();
        let mut now = 5_000u64;
        // Inject short noise spikes before real traffic.
        for noise_us in [200u64, 1_500, 7_500] {
            rx.tick(true, now);
            now += noise_us;
            rx.tick(false, now);
            now += 2_000;
        }
        let mut send_jittered = |frame: &[u8]| {
            let mut pat = vec![preamble_mark, 4_500];
            for &b in frame {
                for bit_i in 0..8 {
                    pat.push(560);
                    pat.push(if ((b >> bit_i) & 1) == 1 { one_space } else { zero_space });
                }
            }
            pat.extend_from_slice(&[560, 560]);
            assert!(feed_nec_pattern(&mut rx, &pat, &mut now));
        };
        send_jittered(&frame_with_checksum(0, &[chunks as u8]));
        for (i, part) in payload.chunks(CHUNK).enumerate() {
            send_jittered(&frame_with_checksum((i + 1) as u8, part));
        }
        assert!(matches!(rx.verify(), Verify::Ok { total_len } if total_len == payload.len()));
        assert_eq!(rx.message(), payload);
    }

    // 2. Mid-frame interruption by a new preamble (>8ms high) recovers cleanly.
    let mut dec = IrDecoder::new();
    let mut t = 0u64;
    assert!(matches!(dec.tick(true, t), None));
    t += 9_000;
    assert!(matches!(dec.tick(false, t), Some(Event::NewFrameReady)));
    t += 4_500;
    // Start a bit, then hold high >8ms -> transitions to MaybePreamble, then falling edge emits NewFrameReady.
    dec.tick(true, t);
    t += 8_500;
    dec.tick(true, t);
    t += 500;
    assert!(matches!(dec.tick(false, t), Some(Event::NewFrameReady)));

    // 3. Protocol error cases in FrameRx.
    let mut rx = FrameRx::new();
    // Missing header -> verify fails.
    rx.feed_raw_frame(1, b"hello");
    assert!(matches!(rx.verify(), Verify::Errors { .. }));

    // Header total_frames = 0 -> verify fails.
    rx.reset();
    rx.feed_raw_frame(0, &[0]);
    assert!(matches!(rx.verify(), Verify::Errors { .. }));

    // Non-final chunk shorter than CHUNK (31 B) -> flagged as bad!
    rx.reset();
    rx.feed_raw_frame(0, &[2]);
    rx.feed_raw_frame(1, b"too-short");
    rx.feed_raw_frame(2, b"tail");
    match rx.verify() {
        Verify::Errors { bad, missing } => {
            assert_eq!(bad.as_slice(), &[1]);
            assert!(missing.is_empty());
        }
        Verify::Ok { .. } => panic!("non-final short chunk must fail verify"),
    }

    // Frame overflow (>40 bytes total) marks seq as bad without panicking, and resend repairs it.
    rx.reset();
    rx.feed_raw_frame(0, &[1]);
    rx.feed_raw_frame(1, &[0x41; 45]);
    match rx.verify() {
        Verify::Errors { bad, .. } => assert_eq!(bad.as_slice(), &[1]),
        Verify::Ok { .. } => panic!("overflowed frame must fail verify"),
    }
    rx.feed_raw_frame(1, b"recovered");
    assert!(matches!(rx.verify(), Verify::Ok { total_len: 9 }));
    assert_eq!(rx.message(), b"recovered");

    // Max IR boundary: 7905 bytes (255 * 31) succeeds, empty and 7906 bytes fail.
    assert!(!rx.inject_message(&[]));
    let max_msg = vec![0x5a; 255 * CHUNK];
    assert!(rx.inject_message(&max_msg));
    assert_eq!(rx.verified_count(), 255);
    assert!(matches!(rx.verify(), Verify::Ok { total_len } if total_len == max_msg.len()));
    assert_eq!(rx.message(), max_msg.as_slice());
    let over_msg = vec![0x5a; 255 * CHUNK + 1];
    assert!(!rx.inject_message(&over_msg));
}

#[test]
fn ir_decoder_and_app_never_panic_on_fuzzed_edges_and_malformed_json() {
    // 1. Fuzz IrDecoder + FrameRx with 10,000 random edge transitions.
    let mut rx = FrameRx::new();
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut now = 0u64;
    let mut sig = false;
    for _ in 0..10_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        now += 100 + (state % 12_000);
        sig = !sig;
        rx.tick(sig, now);
    }
    let _ = rx.verify();

    // 2. Malformed / hostile payloads injected into App::inject_tx_bytes must never panic.
    const SECTORS: usize = STORAGE_SIZE / SECTOR_SIZE;
    struct MemFlash([[u8; SECTOR_SIZE]; SECTORS]);
    impl Sectors for MemFlash {
        fn read(&mut self, slot: usize, page: usize, buf: &mut [u8; PAGE]) -> Result<(), btcsigner_pico_app::journal::Fault> {
            let off = page * PAGE;
            buf.copy_from_slice(&self.0[slot][off..off + PAGE]);
            Ok(())
        }
        fn erase(&mut self, slot: usize) -> Result<(), btcsigner_pico_app::journal::Fault> {
            self.0[slot].fill(0xff);
            Ok(())
        }
        fn program(&mut self, slot: usize, page: usize, data: &[u8; PAGE]) -> Result<(), btcsigner_pico_app::journal::Fault> {
            let off = page * PAGE;
            self.0[slot][off..off + PAGE].copy_from_slice(data);
            Ok(())
        }
    }

    let mut journal = Journal::new(MemFlash([[0xff; SECTOR_SIZE]; SECTORS]));
    let mut app = App::boot(Network::Bitcoin, &mut journal).unwrap();

    let deeply_nested = format!("{}{}", "[".repeat(500), "]".repeat(500));
    let huge_amount = format!(
        r#"{{"version":2,"lockTime":0,"in":[{{"outpointTxId":"{}","outpointIndex":0,"sequence":4294967295,"prevAmount":18446744073709551615,"prevScriptPubKey":"0014{}"}}],"out":[{{"amount":18446744073709551615,"scriptPubKey":"0014{}"}}]}}"#,
        "11".repeat(32),
        "22".repeat(20),
        "33".repeat(20)
    );
    let hostile_payloads: Vec<&[u8]> = vec![
        b"",
        b"\xff\xfe\xfd\x80",
        b"{",
        b"null",
        b"{}",
        b"{\"version\":2,\"in\":[],\"out\":[]}",
        deeply_nested.as_bytes(),
        huge_amount.as_bytes(),
    ];

    for payload in hostile_payloads {
        let _ = app.inject_tx_bytes(payload);
        assert!(
            matches!(app.ui(), Ui::Done | Ui::Idle | Ui::Review | Ui::Receiving),
            "unexpected UI {:?}",
            app.ui()
        );
    }
}
