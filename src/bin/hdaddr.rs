//! Offline recovery of the three standard Pico leaves using host BIP32.
use bitcoin::{Network, PrivateKey};
use btcsigner_core::derivation::{Coordinates, Purpose};

use btcsigner::bip32::{self, HARDENED};
use btcsigner::key::LoadedKey;
use btcsigner::{Result, anyhow, bip39, encode_hex, network_name, parse_network};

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
    coords: Coordinates,
}

fn parse_args() -> Result<Args> {
    let mut words = Vec::new();
    let mut salt = String::new();
    let mut network = Network::Bitcoin;

    let (mut account, mut change, mut index) = (0u32, 0u32, 0u32);
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--salt" | "--passphrase" => {
                salt = it.next().ok_or_else(|| anyhow!("{arg} needs a value"))?;
            }
            "--account" | "--change" | "--index" => {
                let n: u32 = it
                    .next()
                    .ok_or_else(|| anyhow!("{arg} needs a value"))?
                    .parse()?;
                match arg.as_str() {
                    "--account" => account = n,
                    "--change" if n <= 1 => change = n,
                    "--change" => return Err(anyhow!("change must be 0 or 1")),
                    _ => index = n,
                }
            }
            "--network" => {
                let v = it
                    .next()
                    .ok_or_else(|| anyhow!("--network needs a value"))?;
                network = parse_network(&v)?;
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
        coords: Coordinates::new(account, change == 1, index)
            .ok_or_else(|| anyhow!("account and index must be in 0..=2147483647"))?,
    })
}

fn run() -> Result<()> {
    let args = parse_args()?;

    let mnemonic = args
        .mnemonic
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    bip39::mnemonic_to_entropy(&mnemonic)?;
    let seed = bip39::mnemonic_to_seed(&mnemonic, &args.salt);
    let master = bip32::master_extended(&seed)?;

    // BIP44/84 coin type: 0' for mainnet, 1' for testnet.
    let coin_type = if args.network == Network::Bitcoin {
        0
    } else {
        1
    };
    let h = HARDENED;

    println!("network: {}", network_name(args.network));
    println!("seed:    {}", encode_hex(&seed));
    let c = args.coords;
    for purpose in Purpose::ALL {
        let leaf = bip32::derive_path(
            &master,
            &[
                purpose.number() + h,
                coin_type + h,
                c.account() + h,
                c.change() as u32,
                c.index(),
            ],
        )?;
        let private = PrivateKey::new(leaf.secret, args.network);
        let key = LoadedKey::from_secret(leaf.secret.secret_bytes(), args.network)
            .map_err(|e| anyhow!("{e}"))?;
        let address = match purpose {
            Purpose::Segwit => key.p2wpkh_address().unwrap(),
            Purpose::Taproot => key.p2tr_address().unwrap(),
            Purpose::LegacyPkh => key.p2pkh_address(),
        };
        println!(
            "\nBIP{} {}  ({})",
            purpose.number(),
            c.path(args.network, purpose),
            purpose.name()
        );
        println!("  WIF:     {}", private.to_wif());
        println!("  address: {address}");
        if purpose == Purpose::Taproot {
            println!("  Public Key: {}", key.public.inner.x_only_public_key().0);
            println!("  Tweaked Public Key: {}", key.p2tr_tweaked_pubkey());
        } else {
            println!("  Public Key: {}", key.public);
        }
    }
    Ok(())
}

fn print_help() {
    println!(
        "hdaddr — derive BIP84, BIP86 and BIP44 addresses, public keys and WIFs offline

Usage:
  hdaddr <mnemonic words> [--passphrase <s>] [--network mainnet|testnet4]
         [--account <n>] [--change 0|1] [--index <n>]

Defaults to mainnet and 0'/0/0. Prints secret material. For pre-HD Pico keys use seed2addr."
    );
}
