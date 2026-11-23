use std::io::{Read, Write};

use bitcoin::consensus::encode::serialize;
use bitcoin::{EcdsaSighashType, Network};

use btcsigner::key::LoadedKey;
use btcsigner::model::TxJson;
use btcsigner::{anyhow, encode_hex, sign, summary, Result};

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

struct Args {
    input: String,
    wif: Option<String>,
    wif_file: Option<String>,
    network: Option<Network>,
    sighash: u32,
    yes: bool,
    out: Option<String>,
}

fn parse_args() -> Result<Args> {
    let mut it = std::env::args().skip(1);
    let mut a = Args {
        input: String::new(),
        wif: None,
        wif_file: None,
        network: None,
        sighash: 1,
        yes: false,
        out: None,
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--key" => a.wif = Some(it.next().ok_or_else(|| anyhow!("--key needs a value"))?),
            "--key-file" => {
                a.wif_file = Some(it.next().ok_or_else(|| anyhow!("--key-file needs a value"))?)
            }
            "--network" => {
                let v = it.next().ok_or_else(|| anyhow!("--network needs a value"))?;
                a.network = Some(parse_network(&v)?);
            }
            "--sighash" => {
                a.sighash = it
                    .next()
                    .ok_or_else(|| anyhow!("--sighash needs a value"))?
                    .parse()?
            }
            "--yes" => a.yes = true,
            "--out" => a.out = Some(it.next().ok_or_else(|| anyhow!("--out needs a value"))?),
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            other if !other.starts_with('-') && a.input.is_empty() => a.input = other.to_string(),
            other => return Err(anyhow!("unexpected argument: {other}")),
        }
    }
    if a.input.is_empty() {
        print_help();
        std::process::exit(2);
    }
    Ok(a)
}

fn run() -> Result<()> {
    let args = parse_args()?;

    let wif = match (&args.wif, &args.wif_file) {
        (Some(w), _) => w.clone(),
        (None, Some(f)) => std::fs::read_to_string(f)?.trim().to_string(),
        (None, None) => return Err(anyhow!("provide --key <WIF> or --key-file <path>")),
    };
    let network = args.network.unwrap_or(Network::Bitcoin);
    let key = LoadedKey::from_wif_network(&wif, network)?;

    let input_text = read_input(&args.input)?;
    let tx_json: TxJson = serde_json::from_str(&input_text)?;
    let mut tx = tx_json.to_transaction()?;

    let sighash_type = EcdsaSighashType::from_consensus(args.sighash);

    print!("{}", summary::build(&tx_json, &tx, &key).render());

    if !args.yes {
        print!("Sign this transaction? [y/N] ");
        std::io::stdout().flush().ok();
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        if !matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("aborted.");
            return Ok(());
        }
    }

    let outcome = sign::sign_all(&tx_json, &mut tx, &key, sighash_type)?;
    for r in &outcome.signed {
        println!("signed input #{} ({})", r.index, r.input_type.name());
    }
    if !outcome.unrecognized.is_empty() {
        eprintln!(
            "warning: inputs {:?} have a prevScriptPubKey that is NOT controlled by this key (left unsigned)",
            outcome.unrecognized
        );
    }

    let tx_hex = encode_hex(&serialize(&tx));
    match &args.out {
        Some(path) => {
            std::fs::write(path, &tx_hex)?;
            println!("wrote signed tx to {path}");
        }
        None => println!("\n--- signed transaction (hex) ---\n{tx_hex}"),
    }
    println!("txid: {}", tx.compute_txid());

    Ok(())
}

fn read_input(path: &str) -> Result<String> {
    if path == "-" {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        Ok(s)
    } else {
        Ok(std::fs::read_to_string(path)?)
    }
}

fn parse_network(s: &str) -> Result<Network> {
    match s {
        "mainnet" => Ok(Network::Bitcoin),
        "testnet4" => Ok(Network::Testnet4),
        other => Err(anyhow!(
            "unsupported network \"{other}\" (supported: mainnet, testnet4)"
        )),
    }
}

fn print_help() {
    println!(
        "btcsigner — minimal offline Bitcoin signer (P2WPKH / P2PKH)

Usage:
  btcsigner <tx.json> --key <WIF> [options]

Arguments:
  <tx.json>          Path to the unsigned transaction JSON, or \"-\" for stdin.

Options:
  --key <WIF>        Private key in WIF format (mainnet/testnet/regtest).
  --key-file <path>  Read the WIF from a file (avoids shell history).
  --network <net>    Network: mainnet (default) or testnet4.
  --sighash <int>    Sighash type as consensus value. Default 1 = SIGHASH_ALL.
  --yes              Sign without the interactive confirmation prompt.
  --out <file>       Write signed tx hex to <file> (default: stdout).
  -h, --help         Show this help.

Input JSON:
  Same shape as bitcoin-tx-builder's transaction JSON, plus two optional
  per-input fields:
    prevScriptPubKey (hex)  — present => sign this input with the key
    prevAmount       (sats) — prevout amount (required for P2WPKH; also for fee)
  Inputs without prevScriptPubKey are treated as already-satisfied and kept.
"
    );
}
