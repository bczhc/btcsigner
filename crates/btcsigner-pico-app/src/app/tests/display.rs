//! Public fixtures only. Compare the actual OLED pixels, then check the signed wire transaction.
use super::*;
use embedded_graphics::framebuffer::Framebuffer;
use embedded_graphics::pixelcolor::raw::{BigEndian, RawU1};

type Oled = Framebuffer<BinaryColor, RawU1, BigEndian, 128, 64, 1024>;

// Use the same font primitives but independent, literal strings and coordinates.
// Ignore only the navigation footer. Report the first differing scan line.
fn expect_display(app: &App, title: &str, badge: &str, body: impl FnOnce(&mut Oled)) {
    let mut expected = Oled::new();
    ui::begin_frame(&mut expected, title, badge);
    body(&mut expected);
    let mut actual = Oled::new();
    app.render(&mut actual);
    for y in 0..54 {
        let row = y * 16..(y + 1) * 16;
        assert_eq!(
            &actual.data()[row.clone()],
            &expected.data()[row],
            "{title} {badge} row {y}"
        );
    }
}

#[test]
fn ir_progress_counts_verified_batches_while_duplicates_move_the_cat() {
    let mut app = App::new(&[]);
    app.ui = Ui::Receiving;
    let check = |app: &App, count: u32, badge: &str, label: &str, activity: bool| {
        expect_display(app, "IR RECEIVE", badge, |fb| {
            ui::draw_progress_bar(fb, 3, 19, 84, 10, count, 10);
            ui::text_body(fb, label, 4, 35);
            ui::cat::listening(fb, activity);
        });
    };
    app.rx.feed_raw_frame(0, &[10]);
    for seq in 1..=8 {
        app.rx.feed_raw_frame(seq, &[seq; crate::frame_rx::CHUNK]);
    }
    check(&app, 8, "8/10", "8 verified", true);
    app.rx.feed_raw_frame(0, &[10]);
    check(&app, 8, "8/10", "8 verified", false);
    for seq in 1..=8 {
        app.rx.feed_raw_frame(seq, &[seq; crate::frame_rx::CHUNK]);
        check(&app, 8, "8/10", "8 verified", seq % 2 != 0);
    }
    app.rx.feed_raw_frame(9, &[9; crate::frame_rx::CHUNK]);
    check(&app, 9, "9/10", "9 verified", true);
    app.rx.feed_raw_frame(10, b"end");
    check(&app, 10, "10/10", "10 verified", false);
    app.rx.feed_raw_frame(10, b"end");
    check(&app, 10, "10/10", "10 verified", true);
}

#[test]
fn path_review_aligns_types_and_preserves_the_full_shared_suffix() {
    let mut store = MemStore::new();
    let mut app = App::new(&[abandon_indices()]);
    let review = |app: &mut App, store: &mut MemStore| {
        app.open_paths();
        for _ in 0..3 {
            app.handle_next(store);
        }
        app.handle_ok(store);
    };
    review(&mut app, &mut store);
    expect_display(&app, "KEY 1 APPLY?", "MAIN", |fb| {
        ui::text_small(fb, "P2WPKH m/84'/0'/0'/0/0", 1, 14);
        ui::text_small(fb, "P2TR   m/86'/0'/0'/0/0", 1, 27);
        ui::text_small(fb, "P2PKH  m/44'/0'/0'/0/0", 1, 40);
    });

    app.network = Network::Testnet4;
    app.keys[0].path = Coordinates::new(2147483647, true, 2147483647).unwrap();
    review(&mut app, &mut store);
    expect_display(&app, "KEY 1 APPLY?", "TEST4", |fb| {
        ui::text_small(fb, "P2WPKH m/84'/1'", 1, 12);
        ui::text_small(fb, "P2TR   m/86'/1'", 1, 20);
        ui::text_small(fb, "P2PKH  m/44'/1'", 1, 28);
        ui::text_small_center(fb, "+ shared suffix", 37);
        ui::text_small_center(fb, "/2147483647'/1/2147483647", 45);
    });
}

#[test]
fn generated_paper_backup_recovers_the_displayed_address_after_reboot() {
    // Synthetic ROSC bytes 0..9, five ADC rounds, 32 timed edges. Independent Python
    // hashlib/struct calculation yields entropy 83c70435b691e6b754ae70b79ba7ba9e.
    // This tests mixing and recovery, not the entropy quality of a physical device.
    let mut store = MemStore::new();
    let mut app = App::new(&[]);
    app.ui = Ui::KeyGenEntropy;
    app.feed_entropy(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    for n in 0..5 {
        app.feed_adc_entropy(&[n; 5]);
    }
    for i in 0..32 {
        app.push_keygen_morse_edge(i % 2 == 0, 100_000 + i * 50_000);
    }
    app.handle_ok(&mut store);
    let paper = "long deal aspect honey bunker forum famous sock resource tag upgrade dice";
    for (i, word) in paper.split_whitespace().enumerate() {
        expect_display(&app, "NEW SEED", &format!("{}/12", i + 1), |fb| {
            ui::text_hero_center(fb, word, 19);
            ui::text_small_center(fb, "Write down on paper", 40);
        });
        app.handle_next(&mut store);
    }
    for _ in 0..2 {
        let choice = app.keygen_verify_correct_cursor().unwrap();
        for _ in 0..choice {
            app.handle_next(&mut store);
        }
        app.handle_ok(&mut store);
    }
    assert_eq!(app.ui(), Ui::KeyGenSave);
    app.handle_ok(&mut store);
    app.soft_reset(&mut store).unwrap();
    assert_eq!(app.key_count(), 1);
    assert_eq!(app.unlocked_count(), 0);
    app.ui = Ui::KeyDetail;
    app.handle_ok(&mut store);
    assert!(app.handle_ok(&mut store).pending_work);
    while app.run_pending_work().pending_work {}
    app.handle_ok(&mut store);
    app.handle_ok(&mut store);
    // Independent BIP32 implementation in src/bip32.rs, m/84'/0'/0'/0/0.
    let address = "bc1ql5te6t8ahkhfem6k83umtymd4gtz5hvt32we59";
    expect_display(&app, "KEY 1 P2WPKH", "MAIN", |fb| {
        ui::text_body(fb, &address[..21], 1, 23);
        ui::text_body(fb, &address[21..], 1, 33);
    });
}

const BASIC: &[u8] = include_bytes!("../../../../pico-sim/demos/01_basic.json");

fn confirmation(app: &App, network: &str, input: &str, fee: &str) {
    expect_display(app, "CONFIRM SIGN", network, |fb| {
        for (label, y, value) in [
            ("IN", 14, input),
            ("OUT", 27, "0.99985000 BTC"),
            ("FEE", 40, fee),
        ] {
            ui::text_small(fb, label, 2, y + 2);
            ui::text_body_right(fb, value, 126, y);
        }
    });
}

#[test]
fn displayed_recipients_amounts_and_fee_match_the_signed_payment() {
    // Addresses from Bitcoin Core bitcoin-tx -json, txid from python-bitcoinlib.
    for (net, badge, external, change, anchor) in [
        (
            Network::Bitcoin,
            "MAIN",
            "bc1p8s5s272f00t406adq60d740al8fhwe3ycdx68vh4ee7u8knx0lsqn8qjka",
            "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
            "bc1pfeessrawgf",
        ),
        (
            Network::Testnet4,
            "TEST4",
            "tb1p8s5s272f00t406adq60d740al8fhwe3ycdx68vh4ee7u8knx0lsqy0kavj",
            "tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl",
            "tb1pfees9rn5nz",
        ),
    ] {
        let mut store = MemStore::new();
        let mut app = App::boot(net, &mut store).unwrap();
        app.add_mnemonic_indices(abandon_indices(), &mut store)
            .unwrap();
        app.unlock_key_direct(0, "").unwrap();
        let mut draft: TxJson = serde_json::from_slice(BASIC).unwrap();
        if net == Network::Testnet4 {
            let test_spk = "0014d0c4a3ef09e997b6e99e397e518fe3e41a118ca1";
            draft.input[0].prev_script_pub_key = Some(test_spk.into());
            draft.out[1].script_pub_key = test_spk.into();
        }
        app.inject_tx_bytes(draft.to_minified_json().unwrap().as_bytes());
        app.handle_ok(&mut store);
        app.handle_next(&mut store);
        app.handle_next(&mut store);
        let suffix = if net == Network::Bitcoin { "" } else { " T4" };
        expect_display(&app, "OUT 1/4", &format!("P2TR EXT{suffix}"), |fb| {
            ui::text_body(fb, "0.60000000 BTC", 2, 13);
            ui::text_body(fb, &external[..21], 1, 24);
            ui::text_body(fb, &external[21..42], 1, 33);
            ui::text_body(fb, &external[42..], 1, 42);
        });
        app.handle_next(&mut store);
        expect_display(&app, "OUT 2/4", &format!("P2WPKH SELF{suffix}"), |fb| {
            ui::text_body(fb, "0.39984760 BTC", 2, 13);
            ui::text_body(fb, &change[..21], 1, 26);
            ui::text_body(fb, &change[21..], 1, 38);
        });
        app.handle_next(&mut store);
        expect_display(&app, "OUT 3/4", "P2A ANCHOR", |fb| {
            ui::text_body(fb, "0.00000240 BTC", 2, 14);
            ui::text_body(fb, anchor, 2, 26);
            ui::text_small(fb, "Anchor (anyone-can-spend)", 2, 41);
        });
        app.handle_next(&mut store);
        expect_display(&app, "OUT 4/4", "OP_RET 71B", |fb| {
            ui::text_small(fb, "0 BTC (data output)", 2, 14);
            let preview = "\"btcsigner-sim: long OP_RETURN message that exceeds sixty ch..";
            ui::text_body(fb, &preview[..21], 1, 24);
            ui::text_body(fb, &preview[21..42], 1, 33);
            ui::text_body(fb, &preview[42..], 1, 42);
        });
        app.handle_next(&mut store);
        confirmation(&app, badge, "1.00000000 BTC", "0.00015000 BTC");
        assert!(!app.inject_tx_bytes(b"{}").redraw);
        app.handle_ok(&mut store);
        let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&app.signed_raw).unwrap();
        assert_eq!(
            tx.compute_txid().to_string(),
            if net == Network::Bitcoin {
                "548132c0f372c0cf271014a9d732a04fd37c4f3f21a556b46a076ec006ef21b3"
            } else {
                "476a7425b0a945aa41558e581b2bfcb6d1b8abdb850a16c83ae7ded93a692ca8"
            }
        );
        assert_eq!(tx.input[0].witness.len(), 2);
        assert_eq!(
            tx.output
                .iter()
                .map(|out| out.value.to_sat())
                .collect::<AVec<_>>(),
            [60_000_000, 39_984_760, 240, 0]
        );
        assert_eq!(
            100_000_000 - tx.output.iter().map(|out| out.value.to_sat()).sum::<u64>(),
            15_000
        );
    }
}

#[test]
fn incomplete_prevouts_never_display_a_subtotal_as_the_total_input() {
    let mut app = App::new(&[abandon_indices()]);
    app.unlock_key_direct(0, "").unwrap();
    let mut draft: TxJson = serde_json::from_slice(BASIC).unwrap();
    let mut passthrough = draft.input[0].clone();
    passthrough.outpoint_index = 1;
    passthrough.prev_amount = None;
    passthrough.prev_script_pub_key = None;
    passthrough.witness = vec!["01".into()];
    draft.input.push(passthrough);
    app.inject_tx_bytes(draft.to_minified_json().unwrap().as_bytes());
    let mut store = MemStore::new();
    app.handle_ok(&mut store);
    for _ in 0..6 {
        app.handle_next(&mut store);
    }
    assert_eq!(app.ui(), Ui::Confirm);
    confirmation(&app, "MAIN", "? UNKNOWN", "? UNKNOWN");
}

#[test]
fn long_witness_address_keeps_its_checksum_visible() {
    // Bitcoin Core bitcoin-tx -json for OP_2 <40 bytes>. The checksum falls after column 63.
    let address = "bc1zgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjzgfpyysjz2073vt";
    let mut draft: TxJson = serde_json::from_slice(BASIC).unwrap();
    draft.out[0].script_pub_key = format!("5228{}", "42".repeat(40));
    let mut store = MemStore::new();
    let mut app = App::new(&[abandon_indices()]);
    app.unlock_key_direct(0, "").unwrap();
    app.inject_tx_bytes(draft.to_minified_json().unwrap().as_bytes());
    app.handle_ok(&mut store);
    app.handle_next(&mut store);
    app.handle_next(&mut store);
    expect_display(&app, "OUT 1/4", "UNKNOWN EXT", |fb| {
        ui::text_body(fb, "0.60000000 BTC", 2, 13);
        ui::text_small(fb, &address[..25], 1, 24);
        ui::text_small(fb, &address[25..50], 1, 33);
        ui::text_small(fb, &address[50..], 1, 42);
    });
}
