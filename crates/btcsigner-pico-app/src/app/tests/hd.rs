use super::*;
use btcsigner_core::derivation::{Coordinates, MAX_CHILD};

fn standard(a: u32, c: bool, i: u32) -> Coordinates {
    Coordinates::new(a, c, i).unwrap()
}

#[test]
fn cancelling_unlock_clears_work_and_allows_a_clean_retry() {
    let mut store = MemStore::new();
    let mut app = App::new(&[abandon_indices()]);
    app.ui = Ui::KeyDetail;
    app.handle_ok(&mut store);
    for already_pressed in [true, false] {
        app.passphrase.push_str("discard").unwrap();
        assert!(app.handle_ok(&mut store).pending_work);
        let mut pressed = already_pressed;
        let step = app.run_pending_work_with_cancel(|| core::mem::replace(&mut pressed, true));
        assert!(step.redraw && !step.pending_work);
        assert!(app.passphrase.is_empty() && app.unlock.is_none());
        assert!(!app.run_pending_work().pending_work);
        assert_eq!(app.unlocked_count(), 0);
        app.poll_buttons(true, false, false, 0, &mut store);
        app.poll_buttons(true, false, false, 900_000, &mut store);
        app.poll_buttons(false, false, false, 950_000, &mut store);
        assert_eq!(app.ui(), Ui::UnlockKey);
    }
    app.poll_buttons(false, true, false, 1_000_000, &mut store);
    assert!(app
        .poll_buttons(false, true, false, 1_050_000, &mut store)
        .pending_work);
    while app.run_pending_work().pending_work {}
    assert_eq!(app.ui(), Ui::KeyDetail);
    assert_eq!(
        app.keys[0].derived.as_ref().unwrap().addresses[0].as_str(),
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );
}

#[test]
fn back_during_final_derivation_does_not_replace_the_active_key() {
    let mut store = MemStore::new();
    let mut app = App::new(&[abandon_indices()]);
    app.unlock_key_direct(0, "").unwrap();
    let original = app.keys[0].derived.as_ref().unwrap().addresses.clone();
    app.ui = Ui::KeyDetail;
    app.key_menu_cursor = 4;
    app.handle_ok(&mut store);
    app.passphrase.push_str("replacement").unwrap();
    assert!(app.handle_ok(&mut store).pending_work);
    while app.unlock.as_ref().is_none_or(|w| w.rounds < bip39::ROUNDS) {
        assert!(app.run_pending_work().pending_work);
    }
    let mut pressed = false;
    let step = app.run_pending_work_with_cancel(|| core::mem::replace(&mut pressed, true));
    assert!(step.redraw && !step.pending_work);
    assert_eq!(app.ui(), Ui::UnlockKey);
    assert!(app.unlock.is_none());
    assert_eq!(app.keys[0].derived.as_ref().unwrap().addresses, original);
}

#[test]
fn published_mainnet_vectors_and_script_binding() {
    let mut app = App::new(&[abandon_indices()]);
    app.unlock_key_direct(0, "").unwrap();
    let d = app.keys[0].derived.as_ref().unwrap();
    assert_eq!(
        d.addresses[0].as_str(),
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );
    assert_eq!(
        d.addresses[1].as_str(),
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    );
    assert_eq!(
        d.addresses[2].as_str(),
        "1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA"
    );
    assert_eq!(
        d.public[0].as_str(),
        "0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c"
    );
    assert_eq!(
        d.public[1].as_str(),
        "cc8a4bc64d897bddc5fbc2f670f7a8ba0b386779106cf1223c6fc5d7cd6fc115"
    );
    assert_eq!(
        d.tweaked.as_str(),
        "a60869f0dbcf1dc659c9cecbaf8050135ea9e8cdc487053f1dc6880949dc684c"
    );
    assert_eq!(
        d.public[2].as_str(),
        "03aaeb52dd7494c361049de67cc680e83ebcbbbdbeb13637d92cd845f70308af5e"
    );
    let loaded = SigningKeys::load(&app.keys, app.network).unwrap();
    assert_eq!(loaded.len(), 3);
    for (i, k) in loaded.iter().enumerate() {
        for (j, spk) in [k.p2wpkh_script(), k.p2tr_script(), k.p2pkh_script()]
            .iter()
            .enumerate()
        {
            assert_eq!(
                sign::classify_any(spk, &loaded).map(|v| v.0),
                (i == j).then_some(i)
            );
        }
    }
    app.keys[0].path = standard(0, true, 0);
    app.unlock_key_direct(0, "").unwrap();
    let d = app.keys[0].derived.as_ref().unwrap();
    assert_eq!(
        d.addresses[0].as_str(),
        "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el"
    );
    assert_eq!(
        d.addresses[1].as_str(),
        "bc1p3qkhfews2uk44qtvauqyr2ttdsw7svhkl9nkm9s9c3x4ax5h60wqwruhk7"
    );
}

#[test]
fn editing_is_staged_slot_local_and_survives_reboot_and_network_switch() {
    let mut store = MemStore::new();
    let mut app = App::boot(Network::Bitcoin, &mut store).unwrap();
    app.add_mnemonic_indices(abandon_indices(), &mut store)
        .unwrap();
    app.keys
        .push(KeyEntry::from_words_ephemeral(abandon_indices()))
        .ok()
        .unwrap();
    app.add_mnemonic_indices(abandon_indices(), &mut store)
        .unwrap();
    for i in 0..3 {
        app.unlock_key_direct(i, "").unwrap();
    }
    for i in [1, 2] {
        app.key_cursor = i;
        app.ui = Ui::KeyDetail;
        app.key_menu_cursor = 3;
        app.handle_ok(&mut store);
        for n in [2, 1, 3] {
            app.handle_ok(&mut store);
            for _ in 0..n {
                app.handle_next(&mut store);
            }
            app.handle_ok(&mut store);
            app.handle_next(&mut store);
        }
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::PathConfirm);
        app.handle_back();
        assert_eq!(app.keys[i].path, Coordinates::default());
        assert!(app.keys[i].derived.is_some());
        app.handle_ok(&mut store);
        app.handle_ok(&mut store);
        assert_eq!(app.ui(), Ui::KeyDetail);
        assert_eq!(app.keys[i].path, standard(2, true, 3));
        assert!(app.keys[i].derived.is_none());
        assert!(app.keys[0].derived.is_some());
        assert_eq!(store.main.paths[0], Coordinates::default());
        assert_eq!(store.main.paths[1] == Coordinates::default(), i == 1);
    }
    app.soft_reset(&mut store).unwrap();
    assert_eq!(app.key_count(), 2);
    assert_eq!(app.keys[1].path, standard(2, true, 3));
    app.toggle_network(&mut store);
    app.add_mnemonic_indices(abandon_indices(), &mut store)
        .unwrap();
    assert_eq!(app.keys[0].path, Coordinates::default());
    app.toggle_network(&mut store);
    assert_eq!(app.keys[1].path, standard(2, true, 3));
}

#[test]
fn numeric_morse_accepts_cut_numbers_without_changing_text() {
    for (cut, digit) in "au34567dnt".chars().zip("1234567890".chars()) {
        let seq = morse::encode(cut).unwrap();
        assert_eq!(morse::lookup_digit(seq), digit.to_digit(10));
        assert_eq!(
            morse::lookup_digit(morse::encode(digit).unwrap()),
            digit.to_digit(10)
        );
        assert_eq!(morse::lookup(seq), Some(cut));
    }
    assert_eq!(morse::lookup_digit("-..."), None);
}

#[test]
fn numerical_limits_never_roll_over_or_set_the_hardened_bit() {
    assert!(Coordinates::new(MAX_CHILD + 1, false, 0).is_none());
    assert!(Coordinates::new(0, false, MAX_CHILD + 1).is_none());
    let mut store = MemStore::new();
    let mut app = App::new(&[abandon_indices()]);
    app.open_paths();
    app.handle_ok(&mut store);
    for ch in "2147483648".chars() {
        app.editor.morse(morse::encode(ch).unwrap());
    }
    // The over-limit 8 is ignored. The next 7 still completes the maximum value.
    app.editor.morse(morse::encode('7').unwrap());
    app.handle_ok(&mut store);
    assert_eq!(app.ui(), Ui::PathMenu);
    app.handle_next(&mut store);
    app.handle_ok(&mut store);
    for ch in "12".chars() {
        app.editor.morse(morse::encode(ch).unwrap());
    }
    app.handle_ok(&mut store);
    assert_eq!(app.ui(), Ui::PathMenu);
    for _ in 0..2 {
        app.handle_next(&mut store);
    }
    app.handle_ok(&mut store);
    app.handle_ok(&mut store);
    assert_eq!(app.keys[0].path, standard(MAX_CHILD, true, 0));
}
