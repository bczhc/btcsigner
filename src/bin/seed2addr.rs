//! `seed2addr` — minimal mnemonic -> one private key -> address.
//!
//! Deliberately non-standard: takes the BIP39 seed (PBKDF2-HMAC-SHA512,
//! 2048 rounds) and uses its FIRST 256 bits directly as the ECC private key.
//! No BIP32, no derivation paths. This is your own fixed mapping; it will not
//! match HD wallets / exchanges.

use bitcoin::secp256k1::SecretKey;
use bitcoin::{Network, PrivateKey};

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
            "provide a mnemonic (e.g. seed2addr \"abandon abandon ... about\")"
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

    // Normalize whitespace so quoted/spaced inputs match Pico's single-space format,
    // and verify the BIP39 wordlist + checksum before deriving any key.
    let normalized_mnemonic: String = args.mnemonic.split_whitespace().collect::<Vec<_>>().join(" ");
    bip39::mnemonic_to_entropy(&normalized_mnemonic)?;

    let seed = bip39::mnemonic_to_seed(&normalized_mnemonic, &args.salt);

    // First 32 bytes (256 bits) of the seed = the ECC private key.
    let key_bytes: [u8; 32] = seed[..32].try_into().expect("32 bytes");
    let secret = SecretKey::from_slice(&key_bytes).map_err(|_| {
        anyhow!(
            "seed's first half is not a valid ECC scalar (astronomically unlikely); \
             use a different mnemonic"
        )
    })?;

    let private = PrivateKey::new(secret, args.network);
    let wif = private.to_wif();
    let key = LoadedKey::from_wif_network(&wif, args.network)?;

    println!("network: {}", network_name(args.network));
    println!("seed:    {}", encode_hex(&seed));
    println!("key:     {}", encode_hex(&key_bytes));
    println!("WIF:     {wif}");
    println!("P2WPKH:  {}", key.p2wpkh_address().expect("compressed key"));
    println!("P2TR:    {}", key.p2tr_address().expect("compressed key"));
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
        "seed2addr — minimal mnemonic -> one private key -> address

Usage:
  seed2addr <mnemonic words> [--salt <s>] [--network <mainnet|testnet4>]

Takes the BIP39 seed (PBKDF2-HMAC-SHA512, 2048 rounds) and uses its first
256 bits directly as the ECC private key. No BIP32, no derivation paths.
Note: this is a non-standard mapping; it will not match HD wallets.

Examples:
  seed2addr \"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about\"
"
    );
}
