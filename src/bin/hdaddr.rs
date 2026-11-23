//! `hdaddr` — derive the standard P2WPKH address + WIF from a BIP39 mnemonic.
//!
//! BIP39 seed -> BIP32 master -> BIP84 m/84'/coin'/0'/0/0 (native segwit).
//! This is the address format every modern wallet/exchange uses (OKX, etc.).

use bitcoin::{Network, PrivateKey};

use btcsigner::bip32::{self, HARDENED};
use btcsigner::key::LoadedKey;
use btcsigner::{anyhow, bip39, encode_hex, Result};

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
}

fn parse_args() -> Result<Args> {
    let mut words = Vec::new();
    let mut salt = String::new();
    let mut network = Network::Bitcoin;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--salt" | "--passphrase" => {
                salt = it.next().ok_or_else(|| anyhow!("{arg} needs a value"))?;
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
    })
}

fn run() -> Result<()> {
    let args = parse_args()?;

    let seed = bip39::mnemonic_to_seed(&args.mnemonic, &args.salt);
    let master = bip32::master_extended(&seed)?;

    // BIP44/84 coin type: 0' for mainnet, 1' for testnet.
    let coin_type = if args.network == Network::Bitcoin { 0 } else { 1 };
    let h = HARDENED;

    let leaf = bip32::derive_path(&master, &[84 + h, coin_type + h, h, 0, 0])?;
    let private = PrivateKey::new(leaf.secret, args.network);
    let wif = private.to_wif();
    let key = LoadedKey::from_wif_network(&wif, args.network)?;

    println!("network: {}", network_name(args.network));
    println!("seed:    {}", encode_hex(&seed));
    println!();
    println!("BIP84 m/84'/{}'/0'/0/0  (P2WPKH)", coin_type);
    println!("  WIF:     {wif}");
    println!("  address: {}", key.p2wpkh_address().expect("compressed key"));
    Ok(())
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
        "hdaddr — derive the standard P2WPKH address + WIF from a BIP39 mnemonic

Usage:
  hdaddr <mnemonic words> [--salt <s>] [--network <mainnet|testnet4>]

Derives BIP39 seed -> BIP32 master -> BIP84 m/84'/coin'/0'/0/0 (native segwit),
the address format every modern wallet/exchange uses.

Examples:
  hdaddr \"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\"
  hdaddr \"<12 words>\" --salt my-passphrase --network testnet4
"
    );
}
