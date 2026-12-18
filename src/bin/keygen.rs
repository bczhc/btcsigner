//! `keygen` — generate a 12-word BIP39 mnemonic from mixed entropy.
//!
//! Mixes 128 bits of OS RNG entropy with a line of user-supplied random input
//! (typed on stdin), so the resulting mnemonic is unpredictable even if one
//! entropy source is compromised or low-entropy.

use std::io::Write;

use bitcoin::secp256k1::SecretKey;
use bitcoin::{Network, PrivateKey};
use qrcode::render::unicode;
use qrcode::QrCode;
use sha2::{Digest, Sha256};

use btcsigner::key::LoadedKey;
use btcsigner::{anyhow, bip39, Result};

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    // 16 bytes (128 bits) from the OS RNG.
    let mut os = [0u8; 16];
    getrandom::fill(&mut os).map_err(|e| anyhow!("OS RNG failed: {e}"))?;

    // A line of user-supplied random input.
    eprint!("type some random input, then press Enter: ");
    std::io::stderr().flush().ok();
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    let line = line.trim_end_matches(['\n', '\r']);

    if line.is_empty() {
        eprintln!("warning: empty input — entropy comes from the OS RNG only");
    }

    // Mix: entropy[i] = os[i] XOR SHA256(user_input)[i].
    let h = Sha256::digest(line.as_bytes());
    let mut entropy = [0u8; 16];
    for i in 0..16 {
        entropy[i] = os[i] ^ h[i];
    }

    let mnemonic = bip39::entropy_to_mnemonic(&entropy)?;
    println!("mnemonic: {mnemonic}");
    println!();

    // Non-standard key mapping (matches seed2addr and the Pico signer):
    // mnemonic + "" -> seed -> first 32 bytes -> private key.
    let seed = bip39::mnemonic_to_seed(&mnemonic, "");
    let key_bytes: [u8; 32] = seed[..32].try_into().expect("32 bytes");
    let secret = SecretKey::from_slice(&key_bytes)
        .map_err(|_| anyhow!("seed's first half is not a valid ECC scalar"))?;
    let private = PrivateKey::new(secret, Network::Bitcoin);
    let key = LoadedKey::from_wif_network(&private.to_wif(), Network::Bitcoin)?;

    let p2wpkh = key.p2wpkh_address().expect("compressed key").to_string();
    let p2tr = key.p2tr_address().expect("compressed key").to_string();
    let p2pkh = key.p2pkh_address().to_string();

    println!("P2WPKH: {p2wpkh}");
    println!("{}", qr(&p2wpkh)?);
    println!();
    println!("P2TR:   {p2tr}");
    println!("{}", qr(&p2tr)?);
    println!();
    println!("P2PKH:  {p2pkh}");
    println!("{}", qr(&p2pkh)?);

    Ok(())
}

fn qr(text: &str) -> Result<String> {
    let code = QrCode::new(text.as_bytes()).map_err(|_| anyhow!("QR encode failed"))?;
    Ok(code.render::<unicode::Dense1x2>().build())
}
