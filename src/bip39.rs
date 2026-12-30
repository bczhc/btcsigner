//! BIP39: mnemonic generation, validation, and seed derivation.
//!
//! Implements the BIP39 spec directly (entropy <-> mnemonic with the embedded
//! English wordlist, and PBKDF2-HMAC-SHA512 seed derivation).

use std::collections::HashMap;
use std::sync::OnceLock;

use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256, Sha512};
use unicode_normalization::UnicodeNormalization;

use crate::{anyhow, Result};

const WORDS: &str = include_str!("../crates/btcsigner-pico-app/src/english.txt");

fn word_to_index() -> &'static HashMap<&'static str, u16> {
    static MAP: OnceLock<HashMap<&'static str, u16>> = OnceLock::new();
    MAP.get_or_init(|| WORDS.lines().enumerate().map(|(i, w)| (w, i as u16)).collect())
}

fn index_to_word() -> &'static Vec<&'static str> {
    static VEC: OnceLock<Vec<&'static str>> = OnceLock::new();
    VEC.get_or_init(|| WORDS.lines().collect())
}

/// Entropy (16/20/24/28/32 bytes) -> mnemonic words.
pub fn entropy_to_mnemonic(entropy: &[u8]) -> Result<String> {
    let ent_bits = entropy.len() * 8;
    if !matches!(ent_bits, 128 | 160 | 192 | 224 | 256) {
        return Err(anyhow!(
            "entropy must be 16/20/24/28/32 bytes (128/160/192/224/256 bits), got {} bytes",
            entropy.len()
        ));
    }
    let cs_bits = ent_bits / 32;
    let hash = Sha256::digest(entropy);
    let total = ent_bits + cs_bits;

    let bit = |i: usize| -> u8 {
        let bi = i / 8;
        let off = 7 - (i % 8);
        let byte = if bi < entropy.len() {
            entropy[bi]
        } else {
            hash[bi - entropy.len()]
        };
        (byte >> off) & 1
    };

    let words = index_to_word();
    let mut out = Vec::new();
    for i in (0..total).step_by(11) {
        let mut idx = 0u16;
        for j in 0..11 {
            idx = (idx << 1) | bit(i + j) as u16;
        }
        out.push(words[idx as usize]);
    }
    Ok(out.join(" "))
}

/// Mnemonic words -> entropy (verifies word count, wordlist, and checksum).
pub fn mnemonic_to_entropy(mnemonic: &str) -> Result<Vec<u8>> {
    let words: Vec<&str> = mnemonic.split_whitespace().collect();
    if !matches!(words.len(), 12 | 15 | 18 | 21 | 24) {
        return Err(anyhow!(
            "mnemonic must have 12/15/18/21/24 words, got {}",
            words.len()
        ));
    }
    let map = word_to_index();
    let total_bits = words.len() * 11;
    let cs_bits = total_bits / 33;
    let ent_bits = total_bits - cs_bits;

    let mut bits = Vec::with_capacity(total_bits);
    for w in &words {
        let idx = *map
            .get(w)
            .ok_or_else(|| anyhow!("word not in BIP39 wordlist: \"{w}\""))?;
        for j in (0..11).rev() {
            bits.push(((idx >> j) & 1) as u8);
        }
    }

    let ent_len = ent_bits / 8;
    let mut entropy = vec![0u8; ent_len];
    for i in 0..ent_bits {
        if bits[i] == 1 {
            entropy[i / 8] |= 1 << (7 - (i % 8));
        }
    }

    let hash = Sha256::digest(&entropy);
    for i in 0..cs_bits {
        let got = bits[ent_bits + i];
        let want = (hash[i / 8] >> (7 - (i % 8))) & 1;
        if got != want {
            return Err(anyhow!("checksum mismatch — not a valid BIP39 mnemonic"));
        }
    }
    Ok(entropy)
}

/// Mnemonic (+ optional passphrase) -> 64-byte seed (PBKDF2-HMAC-SHA512, 2048 rounds).
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> [u8; 64] {
    let mnemonic: String = mnemonic.nfkd().collect();
    let passphrase: String = passphrase.nfkd().collect();
    let salt = format!("mnemonic{passphrase}");
    let mut seed = [0u8; 64];
    pbkdf2_hmac::<Sha512>(mnemonic.as_bytes(), salt.as_bytes(), 2048, &mut seed);
    seed
}
