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
    wifs: Vec<String>,
    key_files: Vec<String>,
    network: Option<Network>,
    sighash: Option<u32>,
    partial: bool,
    yes: bool,
    out: Option<String>,
}

fn parse_sighash_flag(raw: &str) -> Result<u32> {
    btcsigner::placeholder::parse_sighash_code_or_symbol(raw)
        .map_err(|e| anyhow!("invalid --sighash: {e}"))
}

fn parse_args() -> Result<Args> {
    let mut it = std::env::args().skip(1);
    let mut a = Args {
        input: String::new(),
        wifs: Vec::new(),
        key_files: Vec::new(),
        network: None,
        sighash: None,
        partial: false,
        yes: false,
        out: None,
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--key" => a.wifs.push(it.next().ok_or_else(|| anyhow!("--key needs a value"))?),
            "--key-file" => a
                .key_files
                .push(it.next().ok_or_else(|| anyhow!("--key-file needs a value"))?),
            "--network" => {
                let v = it.next().ok_or_else(|| anyhow!("--network needs a value"))?;
                a.network = Some(parse_network(&v)?);
            }
            "--sighash" => {
                let v = it.next().ok_or_else(|| anyhow!("--sighash needs a value"))?;
                a.sighash = Some(parse_sighash_flag(&v)?);
            }
            "--partial" => a.partial = true,
            "--yes" => a.yes = true,
            "--out" => a.out = Some(it.next().ok_or_else(|| anyhow!("--out needs a value"))?),
            "-h" | "--help" => {
                print_help();
                std::process::exit(0);
            }
            other if (other == "-" || !other.starts_with('-')) && a.input.is_empty() => {
                a.input = other.to_string()
            }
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

    let mut wifs = args.wifs.clone();
    for f in &args.key_files {
        let content = std::fs::read_to_string(f)?;
        for line in content.lines().map(str::trim).filter(|l| !l.is_empty()) {
            wifs.push(line.to_string());
        }
    }
    if wifs.is_empty() {
        return Err(anyhow!("provide at least one --key <WIF> or --key-file <path>"));
    }
    let network = args.network.unwrap_or(Network::Bitcoin);
    let keys: Vec<LoadedKey> = wifs
        .iter()
        .map(|w| LoadedKey::from_wif_network(w, network))
        .collect::<btcsigner_core::Result<_>>()?;

    let input_text = read_input(&args.input)?;
    let tx_json: TxJson = serde_json::from_str(&input_text)?;
    sign::validate_tx_sighashes(&tx_json)?;
    let mut tx = tx_json.to_transaction()?;

    let forced_sighash = match args.sighash {
        Some(code) => Some(sign::parse_sighash_code(code)?),
        None => None,
    };

    let sum = summary::build(&tx_json, &tx, &keys, forced_sighash);
    print!("{}", sum.render());

    if let summary::FeeInfo::Negative(deficit) = sum.fee {
        return Err(anyhow!(
            "output total ({}) exceeds input total ({}) by {}",
            btcsigner::fmt_btc(sum.total_out),
            btcsigner::fmt_btc(sum.total_in),
            btcsigner::fmt_btc(deficit),
        ));
    }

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

    if args.partial {
        let overrides = match forced_sighash {
            Some(code) => vec![code; tx_json.input.len()],
            None => Vec::new(),
        };
        let partial = sign::sign_partial_json(&tx_json, &keys, &overrides)?;
        let out_json = partial.tx_json.to_pretty_json()?;
        match &args.out {
            Some(path) => {
                std::fs::write(path, &out_json)?;
                println!(
                    "wrote partially-signed JSON to {path} (signed {} slot(s), {} remaining)",
                    partial.signed_slots, partial.remaining_slots
                );
            }
            None => println!("\n--- partially-signed transaction (JSON) ---\n{out_json}"),
        }
        return Ok(());
    }

    let outcome = match forced_sighash {
        Some(code) => {
            let overrides = vec![code; tx_json.input.len()];
            sign::sign_all_with_sighash_codes(&tx_json, &mut tx, &keys, &overrides)?
        }
        None => sign::sign_all(&tx_json, &mut tx, &keys, EcdsaSighashType::All)?,
    };
    for r in &outcome.signed {
        if !r.slots_signed.is_empty() {
            println!(
                "signed input #{} ({}, {} @sig slot(s))",
                r.index,
                r.input_type.name(),
                r.slots_signed.len()
            );
            continue;
        }
        let is_default = matches!(
            (r.input_type, r.sighash_type),
            (sign::InputType::P2tr, 0x00) | (sign::InputType::P2wpkh | sign::InputType::P2pkh, 0x01)
        );
        if is_default {
            println!(
                "signed input #{} with key #{} ({})",
                r.index,
                r.key_index,
                r.input_type.name()
            );
        } else {
            println!(
                "signed input #{} with key #{} ({}, sighash={} 0x{:02x})",
                r.index,
                r.key_index,
                r.input_type.name(),
                sign::sighash_code_short_name(r.sighash_type),
                r.sighash_type
            );
        }
    }
    if !outcome.unrecognized.is_empty() {
        eprintln!(
            "warning: inputs {:?} have a prevScriptPubKey that matches none of the keys (left unsigned)",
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
        "btcsigner — minimal offline Bitcoin signer (P2WPKH / P2PKH / P2TR / P2WSH / P2SH)

Usage:
  btcsigner <tx.json> --key <WIF> [options]

Arguments:
  <tx.json>          Path to the unsigned transaction JSON, or \"-\" for stdin.

Options:
  --key <WIF>        Private key in WIF format. May be repeated to sign inputs
                     controlled by different keys.
  --key-file <path>  Read WIF(s) from a file — one per line. May be repeated.
  --network <net>    Network: mainnet (default) or testnet4.
  --sighash <val>    Override sighash type for all inputs (symbolic: default, all,
                     none, single, allacp, noneacp, singleacp; or decimal / 0x hex).
                     If omitted, uses per-slot/per-input JSON sighash.
  --partial          Output partially-signed JSON (filling matched @sig: slots and
                     preserving remaining @sig: placeholders for cosigners).
  --yes              Sign without the interactive confirmation prompt.
  --out <file>       Write signed tx hex (or partial JSON) to <file>.
  -h, --help         Show this help.

Input JSON:
  Same shape as bitcoin-tx-builder's transaction JSON, plus optional per-input
  fields:
    prevScriptPubKey (hex)  — present => sign this input / verify script hash
    prevAmount       (sats) — prevout amount (required for SegWit & P2TR; also for fee)
    sighash          (int)  — optional sighash flag (default 0x00 P2TR / 0x01 ECDSA)
    scriptSigItems   (list) — optional Legacy scriptSig stack items (hex or @sig:...)
  Custom scripts (P2WSH, P2SH, P2SH-P2WSH, P2SH-P2WPKH) use @sig:<pubkey>[:<sym>]
  placeholders inside witness or scriptSigItems (sym: all/none/single/allacp/noneacp/singleacp).
"
    );
}
