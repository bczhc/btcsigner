//! `wif2addr` — derive addresses and scriptPubKeys from WIF private keys.
//!
//! Pure derivation (no signing, no network), so it doubles as a cross-check
//! for an independent implementation: feed it a WIF and compare the printed
//! secret / pubkey / P2WPKH / P2PKH values against the ones you compute
//! elsewhere.

use bitcoin::Network;

use btcsigner::key::LoadedKey;
use btcsigner::{anyhow, encode_hex, Result};

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

struct Args {
    wifs: Vec<String>,
    key_files: Vec<String>,
    network: Network,
}

fn parse_args() -> Result<Args> {
    let mut it = std::env::args().skip(1);
    let mut a = Args {
        wifs: Vec::new(),
        key_files: Vec::new(),
        network: Network::Bitcoin,
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--key" => a.wifs.push(it.next().ok_or_else(|| anyhow!("--key needs a value"))?),
            "--key-file" => a
                .key_files
                .push(it.next().ok_or_else(|| anyhow!("--key-file needs a value"))?),
            "--network" => {
                let v = it.next().ok_or_else(|| anyhow!("--network needs a value"))?;
                a.network = match v.as_str() {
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
            other if !other.starts_with('-') => a.wifs.push(other.to_string()),
            other => return Err(anyhow!("unexpected argument: {other}")),
        }
    }
    Ok(a)
}

fn run() -> Result<()> {
    let args = parse_args()?;

    let mut wifs = args.wifs.clone();
    for f in &args.key_files {
        let content = std::fs::read_to_string(f)?;
        for line in content.lines().map(str::trim).filter(|l| !l.is_empty()) {
            wifs.push(line.to_string());
        }
    }
    if wifs.is_empty() {
        print_help();
        std::process::exit(2);
    }

    let keys: Vec<LoadedKey> = wifs
        .iter()
        .map(|w| LoadedKey::from_wif_network(w, args.network))
        .collect::<btcsigner_core::Result<_>>()?;

    for (i, key) in keys.iter().enumerate() {
        if i > 0 {
            println!();
        }
        print_key(i, key);
    }
    Ok(())
}

fn print_key(i: usize, key: &LoadedKey) {
    let secret = key.secret().secret_bytes();
    println!(
        "#{i}  network={}  compressed={}",
        network_name(key.network),
        key.compressed
    );
    println!("    secret:  {}", encode_hex(&secret));
    println!("    pubkey:  {}", encode_hex(&key.pubkey_bytes()));
    match key.p2wpkh_address() {
        Some(addr) => {
            println!("    P2WPKH:  {addr}");
            println!("    P2WPKH spk: {}", encode_hex(key.p2wpkh_script().as_bytes()));
        }
        None => println!("    P2WPKH:  (unavailable — key is uncompressed)"),
    }
    match key.p2tr_address() {
        Some(addr) => {
            println!("    P2TR:    {addr}");
            println!("    P2TR spk:   {}", encode_hex(key.p2tr_script().as_bytes()));
        }
        None => println!("    P2TR:    (unavailable — key is uncompressed)"),
    }
    println!("    P2PKH:   {}", key.p2pkh_address());
    println!("    P2PKH spk:  {}", encode_hex(key.p2pkh_script().as_bytes()));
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
        "wif2addr — derive P2WPKH / P2PKH addresses from WIF private keys

Usage:
  wif2addr [--network <mainnet|testnet4>] <WIF> [<WIF> ...]
  wif2addr [--network <mainnet|testnet4>] --key <WIF> [--key <WIF> ...]
  wif2addr [--network <mainnet|testnet4>] --key-file <path>   (one WIF per line)

Prints, for each key: the decoded secret, the public key, and the P2WPKH and
P2PKH addresses + scriptPubKeys. Pure derivation only — use it to cross-check
your own WIF→address implementation.
"
    );
}
