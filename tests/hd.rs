//! BIP84 interop test: matches the values produced by OKX for this mnemonic.

use bitcoin::{Network, PrivateKey};

use btcsigner::key::LoadedKey;
use btcsigner::{bip32, bip39};

const MNEMONIC: &str =
    "surface weapon asthma number repeat organ sign human rebel combine wheel paper";

#[test]
fn bip84_matches_okx() {
    let seed = bip39::mnemonic_to_seed(MNEMONIC, "");
    let master = bip32::master_extended(&seed).unwrap();
    let h = bip32::HARDENED;
    let leaf = bip32::derive_path(&master, &[84 + h, h, h, 0, 0]).unwrap();

    let private = PrivateKey::new(leaf.secret, Network::Bitcoin);
    let wif = private.to_wif();
    let key = LoadedKey::from_wif_network(&wif, Network::Bitcoin).unwrap();

    assert_eq!(wif, "KyPC9pbANsGGWpzuT2rESuX1KaKy2q7CgCdhvkKJaXhkuBmLZpUo");
    assert_eq!(
        key.p2wpkh_address().unwrap().to_string(),
        "bc1qs7jj09npckj66wmmae5rl6davptpe6tuyjzkf5"
    );
}

#[test]
fn pico_matches_independent_host_derivation_for_nondefault_coordinates() {
    use btcsigner_core::derivation::{Coordinates, MAX_CHILD};
    let seed = bip39::mnemonic_to_seed(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        " e T  ",
    );
    let root = bip32::master_extended(&seed).unwrap();
    let h = bip32::HARDENED;
    for (network, coin) in [(Network::Bitcoin, 0), (Network::Testnet4, 1)] {
        for (a, c, i) in [(1, 0, 0), (0, 0, 1), (17, 1, 35), (MAX_CHILD, 1, MAX_CHILD)] {
            let coords = Coordinates::new(a, c == 1, i).unwrap();
            let mut leaves = [[0; 32]; 3];
            coords.derive(&seed, network, &mut leaves).unwrap();
            for (purpose, leaf) in [84, 86, 44].into_iter().zip(leaves) {
                let expected =
                    bip32::derive_path(&root, &[purpose + h, coin + h, a + h, c, i]).unwrap();
                assert_eq!(expected.secret.secret_bytes(), leaf);
            }
        }
    }
}
