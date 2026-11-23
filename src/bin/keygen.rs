//! `keygen` — generate a 12-word BIP39 mnemonic from mixed entropy.
//!
//! Mixes 128 bits of OS RNG entropy with a line of user-supplied random input
//! (typed on stdin), so the resulting mnemonic is unpredictable even if one
//! entropy source is compromised or low-entropy.

use std::io::{Read, Write};

use sha2::{Digest, Sha256};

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
    std::io::stdin().read_to_string(&mut line)?;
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
    println!("{mnemonic}");
    Ok(())
}
