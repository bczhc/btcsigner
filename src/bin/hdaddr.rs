//! `hdaddr` — derive addresses + WIFs from a BIP39 mnemonic (+ optional salt).
//!
//! BIP39 seed -> BIP32 master key -> BIP84 (P2WPKH) and BIP44 (P2PKH) leaves.
//! Prints the address and the WIF for each leaf, so the WIFs can be fed
//! straight into `btcsigner`.

use bitcoin::secp256k1::SecretKey;
use bitcoin::{Network, PrivateKey};

use btcsigner::bip32::{self, HARDENED};
use btcsigner::key::LoadedKey;
use btcsigner::{anyhow, bip39, Result};

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

struct Args {
    mnemonic: String,
    salt: String,
    network: Network,
    count: u32,
}

fn parse_args() -> Result<Args> {
    let mut words = Vec::new();
    let mut salt = String::new();
    let mut network = Network::Bitcoin;
    let mut count = 1u32;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--salt" | "--passphrase" => {
                salt = it
                    .next()
                    .ok_or_else(|| anyhow!("{arg} needs a value"))?;
            }
            "--network" => {
                let v = it.next().ok_or_else(|| anyhow!("--network needs a value"))?;
                network = match v.as_str() {
                    "mainnet" => Network::Bitcoin,
                    "testnet4" => Network::Testnet4,
                    other => {
                        return Err(anyhow!(
                            "unsupported network \"{other}\" (supported: mainnet, testnet4)"
                        ))
                    }
                };
            }
            "--count" => {
                count = it
                    .next()
                    .ok_or_else(|| anyhow!("--count needs a value"))?
                    .parse()?;
            }
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            other if !other.starts_with('-') => words.push(other.to_string()),
            other => return Err(anyhow!("unexpected argument: {other}")),
        }
    }
    if words.is_empty() {
        return Err(anyhow!(
            "provide a mnemonic (e.g. hdaddr \"abandon abandon ... about\")"
        ));
    }
    Ok(Args {
        mnemonic: words.join(" "),
        salt,
        network,
        count,
    })
}

fn run() -> Result<()> {
    let args = parse_args()?;

    let seed = bip39::mnemonic_to_seed(&args.mnemonic, &args.salt);
    let master = bip32::master_key(&seed)?;

    // BIP44/BIP84 coin type: 0' for mainnet, 1' for testnet.
    let coin_type = if args.network == Network::Bitcoin { 0 } else { 1 };

    println!("network: {}", network_name(args.network));

    println!("\nBIP84 (P2WPKH):");
    for i in 0..args.count {
        let path = [84 + HARDENED, coin_type + HARDENED, HARDENED, 0, i];
        let leaf = bip32::derive_path(&master, &path)?;
        let key = to_loaded_key(leaf.secret, args.network)?;
        let wif = key.private.to_wif();
        let addr = key.p2wpkh_address().expect("compressed key").to_string();
        print_entry(&path, "P2WPKH", &addr, &wif);
    }

    println!("\nBIP44 (P2PKH):");
    for i in 0..args.count {
        let path = [44 + HARDENED, coin_type + HARDENED, HARDENED, 0, i];
        let leaf = bip32::derive_path(&master, &path)?;
        let key = to_loaded_key(leaf.secret, args.network)?;
        let wif = key.private.to_wif();
        let addr = key.p2pkh_address().to_string();
        print_entry(&path, "P2PKH", &addr, &wif);
    }

    Ok(())
}

fn to_loaded_key(secret: SecretKey, network: Network) -> Result<LoadedKey> {
    let private = PrivateKey::new(secret, network);
    let wif = private.to_wif();
    LoadedKey::from_wif_network(&wif, network)
}

fn print_entry(path: &[u32], kind: &str, addr: &str, wif: &str) {
    let path_str = path
        .iter()
        .map(|&i| {
            if i >= HARDENED {
                format!("{}'", i - HARDENED)
            } else {
                i.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/");
    println!("  m/{path_str}");
    println!("    {kind:<6} {addr}");
    println!("    WIF     {wif}");
}

fn network_name(n: Network) -> &'static str {
    match n {
        Network::Bitcoin => "mainnet",
        Network::Testnet => "testnet",
        Network::Signet => "signet",
        Network::Regtest => "regtest",
        Network::Testnet4 => "testnet4",
    }
}

fn print_help() {
    println!(
        "hdaddr — derive addresses + WIFs from a BIP39 mnemonic (+ salt)

Usage:
  hdaddr <mnemonic words> [--salt <s>] [--network <mainnet|testnet4>] [--count <n>]

Derives the BIP39 seed, the BIP32 master key, and the BIP84 (P2WPKH) and
BIP44 (P2PKH) leaf keys, printing each leaf's address and WIF.

Examples:
  hdaddr \"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\"
  hdaddr \"<12 words>\" --salt my-passphrase --network testnet4 --count 3
"
    );
}
