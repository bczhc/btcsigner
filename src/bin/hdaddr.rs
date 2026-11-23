//! `hdaddr` — derive a single private key + addresses from a BIP39 mnemonic (+ salt).
//!
//! BIP39 mnemonic -> seed -> BIP32 master key -> one private key (WIF), shown
//! in both P2WPKH and P2PKH form. No HD derivation tree.

use bitcoin::{Network, PrivateKey};

use btcsigner::key::LoadedKey;
use btcsigner::{anyhow, bip32, bip39, encode_hex, Result};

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
    let master = bip32::master_key_material(&seed);
    let secret = bip32::master_key(&seed)?;

    let private = PrivateKey::new(secret, args.network);
    let wif = private.to_wif();
    let key = LoadedKey::from_wif_network(&wif, args.network)?;

    println!("network: {}", network_name(args.network));
    println!("seed:    {}", encode_hex(&seed));
    println!("HMAC-SHA512(\"Bitcoin seed\", seed): {}", encode_hex(&master));
    println!("WIF:     {wif}");
    println!("P2WPKH:  {}", key.p2wpkh_address().expect("compressed key"));
    println!("P2PKH:   {}", key.p2pkh_address());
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
        "hdaddr — derive a private key + addresses from a BIP39 mnemonic (+ salt)

Usage:
  hdaddr <mnemonic words> [--salt <s>] [--network <mainnet|testnet4>]

Derives the BIP39 seed, the BIP32 master key, and prints that single key's
WIF plus its P2WPKH and P2PKH addresses.

Examples:
  hdaddr \"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\"
  hdaddr \"<12 words>\" --salt my-passphrase --network testnet4
"
    );
}
