//! `keygen` — generate a 12-word BIP39 mnemonic from mixed entropy.
//!
//! Mixes 128 bits of OS RNG entropy with a line of user-supplied random input
//! (typed on stdin), so the resulting mnemonic is unpredictable even if one
//! entropy source is compromised or low-entropy.

use std::io::Write;

use bitcoin::Network;
use btcsigner_core::derivation::Coordinates;
use qrcode::QrCode;
use qrcode::render::unicode;
use sha2::{Digest, Sha256};

use btcsigner::key::LoadedKey;
use btcsigner::{Result, anyhow, bip39};

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let path = Coordinates::default();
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

    let seed = bip39::mnemonic_to_seed(&mnemonic, "");
    let mut leaves = [[0u8; 32]; 3];
    path.derive(&seed, Network::Bitcoin, &mut leaves)
        .map_err(|e| anyhow!("{e}"))?;
    let load =
        |secret| LoadedKey::from_secret(secret, Network::Bitcoin).map_err(|e| anyhow!("{e}"));
    let p2wpkh = load(leaves[0])?.p2wpkh_address().unwrap().to_string();
    let p2tr = load(leaves[1])?.p2tr_address().unwrap().to_string();
    let p2pkh = load(leaves[2])?.p2pkh_address().to_string();

    println!("Derivation: BIP84/86/44 mainnet 0'/0/0 (hdaddr)");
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
