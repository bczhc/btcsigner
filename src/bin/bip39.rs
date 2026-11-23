//! `bip39` — BIP39 mnemonic generation, validation, and seed derivation.
//!
//! Implements the BIP39 spec directly (entropy <-> mnemonic with the embedded
//! English wordlist, and PBKDF2-HMAC-SHA512 seed derivation), so it stays small
//! and auditable.

use std::collections::HashMap;
use std::sync::OnceLock;

use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256, Sha512};
use unicode_normalization::UnicodeNormalization;

use btcsigner::{anyhow, encode_hex, parse_hex, Result};

const WORDS: &str = include_str!("english.txt");

fn word_to_index() -> &'static HashMap<&'static str, u16> {
    static MAP: OnceLock<HashMap<&'static str, u16>> = OnceLock::new();
    MAP.get_or_init(|| WORDS.lines().enumerate().map(|(i, w)| (w, i as u16)).collect())
}

fn index_to_word() -> &'static Vec<&'static str> {
    static VEC: OnceLock<Vec<&'static str>> = OnceLock::new();
    VEC.get_or_init(|| WORDS.lines().collect())
}

/// Entropy (16/20/24/28/32 bytes) -> mnemonic words.
fn entropy_to_mnemonic(entropy: &[u8]) -> Result<String> {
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

    // Bit `i` of the entropy || checksum-prefix bit string.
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
fn mnemonic_to_entropy(mnemonic: &str) -> Result<Vec<u8>> {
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

    // Verify the trailing checksum bits against SHA256(entropy).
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
fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> [u8; 64] {
    let mnemonic: String = mnemonic.nfkd().collect();
    let passphrase: String = passphrase.nfkd().collect();
    let salt = format!("mnemonic{passphrase}");
    let mut seed = [0u8; 64];
    pbkdf2_hmac::<Sha512>(mnemonic.as_bytes(), salt.as_bytes(), 2048, &mut seed);
    seed
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("new") => cmd_new(&args[1..]),
        Some("seed") => cmd_seed(&args[1..]),
        Some("check") => cmd_check(&args[1..]),
        Some("-h") | Some("--help") | None => {
            print_help();
            Ok(())
        }
        Some(other) => Err(anyhow!("unknown subcommand \"{other}\"")),
    }
}

fn cmd_new(args: &[String]) -> Result<()> {
    let mut words = 12u32;
    let mut entropy_hex: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--words" => {
                words = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("--words needs a value"))?
                    .parse()?;
                i += 1;
            }
            "--entropy" => {
                entropy_hex = Some(
                    args.get(i + 1)
                        .ok_or_else(|| anyhow!("--entropy needs a value"))?
                        .clone(),
                );
                i += 1;
            }
            other => return Err(anyhow!("unexpected argument: {other}")),
        }
        i += 1;
    }

    let entropy: Vec<u8> = match entropy_hex {
        Some(h) => parse_hex(&h)?,
        None => {
            eprintln!(
                "WARNING: generating entropy from the OS RNG. \
                 For real funds, provide --entropy derived from dice / coin flips."
            );
            let size = match words {
                12 => 16,
                15 => 20,
                18 => 24,
                21 => 28,
                24 => 32,
                other => return Err(anyhow!("--words must be 12/15/18/21/24, got {other}")),
            };
            let mut buf = vec![0u8; size];
            getrandom::fill(&mut buf).map_err(|e| anyhow!("OS RNG failed: {e}"))?;
            buf
        }
    };

    let mnemonic = entropy_to_mnemonic(&entropy)?;
    println!("entropy:  {}", encode_hex(&entropy));
    println!("mnemonic: {mnemonic}");
    Ok(())
}

fn cmd_seed(args: &[String]) -> Result<()> {
    let (mnemonic, passphrase) = parse_mnemonic_args(args)?;
    let seed = mnemonic_to_seed(&mnemonic, &passphrase);
    println!("seed: {}", encode_hex(&seed));
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<()> {
    let (mnemonic, _) = parse_mnemonic_args(args)?;
    let entropy = mnemonic_to_entropy(&mnemonic)?;
    println!("valid");
    println!("entropy: {}", encode_hex(&entropy));
    Ok(())
}

/// Split `[mnemonic words ...] [--passphrase <p>]` into (mnemonic, passphrase).
fn parse_mnemonic_args(args: &[String]) -> Result<(String, String)> {
    let mut words = Vec::new();
    let mut passphrase = String::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--passphrase" => {
                passphrase = args
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("--passphrase needs a value"))?
                    .clone();
                i += 1;
            }
            other if !other.starts_with('-') => words.push(other.to_string()),
            other => return Err(anyhow!("unexpected argument: {other}")),
        }
        i += 1;
    }
    if words.is_empty() {
        return Err(anyhow!(
            "provide a mnemonic (e.g. bip39 seed \"abandon abandon ... about\")"
        ));
    }
    Ok((words.join(" "), passphrase))
}

fn print_help() {
    println!(
        "bip39 — BIP39 mnemonic generation, validation, and seed derivation

Usage:
  bip39 new  [--words 12|15|18|21|24] [--entropy <hex>]
      Generate a mnemonic. With --entropy, use that entropy (16/20/24/28/32
      bytes, ideally from dice/coin flips); otherwise use the OS RNG.

  bip39 seed <mnemonic words> [--passphrase <p>]
      Derive the 64-byte BIP39 seed (PBKDF2-HMAC-SHA512, 2048 rounds).

  bip39 check <mnemonic words>
      Validate a mnemonic (word count, wordlist, checksum) and print its entropy.

Examples:
  bip39 new --entropy 00000000000000000000000000000000
  bip39 seed \"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\"
  bip39 check \"legal winner thank year wave sausage worth useful legal winner thank yellow\"
"
    );
}
