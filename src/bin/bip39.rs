//! `bip39` — BIP39 mnemonic generation, validation, and seed derivation.
//! Thin CLI over `btcsigner::bip39`.

use btcsigner::{anyhow, bip39, encode_hex, parse_hex, Result};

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

    let mnemonic = bip39::entropy_to_mnemonic(&entropy)?;
    println!("entropy:  {}", encode_hex(&entropy));
    println!("mnemonic: {mnemonic}");
    Ok(())
}

fn cmd_seed(args: &[String]) -> Result<()> {
    let (mnemonic, passphrase) = parse_mnemonic_args(args)?;
    let seed = bip39::mnemonic_to_seed(&mnemonic, &passphrase);
    println!("seed: {}", encode_hex(&seed));
    Ok(())
}

fn cmd_check(args: &[String]) -> Result<()> {
    let (mnemonic, _) = parse_mnemonic_args(args)?;
    let entropy = bip39::mnemonic_to_entropy(&mnemonic)?;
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
"
    );
}
