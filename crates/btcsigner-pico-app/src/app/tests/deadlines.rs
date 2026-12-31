use super::*;

// Drive only real edges and the deadlines advertised by the application.
#[test]
fn buttons_debounce_repeat_and_stop_without_polling() {
    let mut app = App::new(&[]);
    let mut store = MemStore::new();
    app.poll_buttons(true, false, false, 0, &mut store);
    let t = app.next_deadline(0).unwrap();
    assert_eq!(t, LONG_PRESS_MICROS);
    app.poll_buttons(true, false, false, t, &mut store);
    assert_eq!(app.ui(), Ui::Tools);
    app.poll_buttons(false, false, false, t + 1, &mut store);
    let start = t + 2;
    app.poll_buttons(false, false, true, start, &mut store);
    for (offset, index) in [
        (DEBOUNCE_MICROS, 1),
        (REPEAT_DELAY_MICROS, 2),
        (REPEAT_DELAY_MICROS + REPEAT_INTERVAL_MICROS, 3),
    ] {
        let due = app.next_deadline(start + offset - 1).unwrap();
        assert_eq!(due, start + offset);
        app.poll_buttons(false, false, true, due, &mut store);
        assert_eq!(app.tools_cursor, index);
    }
    app.poll_buttons(false, false, false, start + 600_000, &mut store);
    assert!(app.next_deadline(start + 600_000).unwrap() > start + 1_000_000);
}

#[test]
fn morse_short_pulse_and_silence_finish_a_character() {
    let mut app = App::new(&[abandon_indices()]);
    app.ui = Ui::UnlockKey;
    app.reset_passphrase();
    app.tick_morse(true, 0);
    app.tick_morse(false, 1_000);
    let up = app.next_deadline(1_000).unwrap();
    assert_eq!(up, 20_000);
    app.tick_morse(false, up);
    assert_eq!(app.seq.as_str(), ".");
    let gap = app.next_deadline(up).unwrap();
    assert_eq!(gap, up + app.morse_gap_ms() * 1_000);
    app.tick_morse(false, gap);
    assert_eq!(app.passphrase.as_str(), "e");
    assert_eq!(app.next_deadline(gap), Some(app.screen_off_micros()));
}

#[test]
fn quiet_screen_sleeps_until_lock_and_then_waits_for_input() {
    let mut app = App::new(&[abandon_indices()]);
    app.unlock_key_direct(0, "").unwrap();
    app.ui = Ui::WordHint;
    app.tick_idle(100);
    let hide = app.next_deadline(100).unwrap();
    assert_eq!(hide, 10_000_100);
    assert!(app.tick_idle(hide).redraw);
    assert_eq!(app.ui(), Ui::KeyOptions);
    let off = app.next_deadline(hide).unwrap();
    assert_eq!(off, 100 + app.screen_off_micros());
    assert_eq!(app.tick_idle(off).display_power, Some(false));
    let lock = app.next_deadline(off).unwrap();
    assert_eq!(lock, 100 + app.auto_lock_micros());
    assert_eq!(app.unlocked_count(), 1);
    app.tick_idle(lock);
    assert_eq!(app.unlocked_count(), 0);
    assert_eq!(app.next_deadline(lock), None);
    let mut store = MemStore::new();
    let wake = app.poll_buttons(false, false, true, lock + 1, &mut store);
    assert_eq!(wake.display_power, Some(true));
    assert_eq!(app.ui(), Ui::Idle);
    assert_eq!(
        app.next_deadline(lock + 1),
        Some(lock + 1 + app.screen_off_micros())
    );
}

#[test]
fn memo_and_cat_have_deadlines_only_on_visible_pages() {
    let mut app = App::new(&[abandon_indices()]);
    app.keys[0].memo.push_str("memo exceeds window").unwrap();
    app.ui = Ui::Keys;
    app.tick_idle(0);
    assert_eq!(app.next_deadline(0), Some(300_000));
    app.tick_idle(1_200_000);
    assert_eq!(app.memo_offset, 1);
    assert_eq!(app.next_deadline(1_200_000), Some(1_500_000));
    let mut cat = ui::cat::Animation::default();
    cat.reset(0);
    assert_eq!(cat.deadline(Ui::Keys), None);
    assert_eq!(cat.deadline(Ui::Idle), Some(200_000));
    assert_eq!(cat.deadline(Ui::Signed), Some(200_000));
}

#[test]
fn queued_ir_header_wakes_idle_but_cannot_interrupt_review() {
    fn header() -> crate::frame_rx::WireFrame {
        let mut decoder = crate::frame_rx::FrameDecoder::default();
        let body = [0u8, 1];
        let digest = Sha256::digest(body);
        decoder.tick(true, 0);
        decoder.tick(false, 9_000);
        let mut now = 13_500;
        for byte in body.iter().chain(&digest[..4]) {
            for bit in 0..8 {
                decoder.tick(true, now);
                now += 560;
                decoder.tick(false, now);
                now += if byte & (1 << bit) == 0 { 560 } else { 1_690 };
            }
        }
        decoder.tick(true, now);
        decoder.tick(false, now + 560);
        decoder.tick(false, decoder.deadline().unwrap()).unwrap()
    }

    let mut app = App::new(&[]);
    app.tick_idle(0);
    app.tick_idle(SCREEN_OFF_MICROS);
    assert!(app.is_screen_off());
    let wake = app.receive_ir_frame(header(), SCREEN_OFF_MICROS + 1);
    assert_eq!(wake.display_power, Some(true));
    assert_eq!(app.ui(), Ui::Receiving);
    assert_eq!(app.rx.total_frames, Some(1));
    app.handle_back();
    assert!(app.rx.total_frames.is_none());
    app.ui = Ui::Review;
    let ignored = app.receive_ir_frame(header(), SCREEN_OFF_MICROS + 2);
    assert!(!ignored.redraw);
    assert_eq!(app.ui(), Ui::Review);
    assert!(app.rx.total_frames.is_none());
}
