//! `utxo2json` — build the input list for the transaction JSON from a list of UTXOs.
//!
//! This is a **hot-side** tool: it talks to a block explorer API to fetch each
//! outpoint's transaction hex, parses out the prevout `scriptPubKey` + `amount`,
//! and emits the transaction JSON the bitcoin-tx-builder website (and btcsigner)
//! accept — with every input already filled in, so you only add the outputs.

use std::str::FromStr;

use bitcoin::consensus::deserialize;
use bitcoin::{Transaction, Txid};

use btcsigner::model::{TxInJson, TxJson};
use btcsigner::{anyhow, encode_hex, parse_hex, Result};

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

struct Args {
    input: String,
    network: String,
    base_url: Option<String>,
    out: Option<String>,
}

fn parse_args() -> Result<Args> {
    let mut it = std::env::args().skip(1);
    let mut a = Args {
        input: String::new(),
        network: "mainnet".to_string(),
        base_url: None,
        out: None,
    };
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--network" => {
                let v = it.next().ok_or_else(|| anyhow!("--network needs a value"))?;
                if v != "mainnet" && v != "testnet4" {
                    return Err(anyhow!("unsupported network \"{v}\" (mainnet|testnet4)"));
                }
                a.network = v;
            }
            "--base-url" => {
                a.base_url = Some(it.next().ok_or_else(|| anyhow!("--base-url needs a value"))?)
            }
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

    let base_url = args
        .base_url
        .unwrap_or_else(|| match args.network.as_str() {
            "testnet4" => "https://mempool.space/testnet4/api".to_string(),
            _ => "https://mempool.space/api".to_string(),
        });

    let content = std::fs::read_to_string(&args.input)?;
    let entries = parse_entries(&content)?;

    eprintln!("using API: {base_url}");
    let mut inputs: Vec<TxInJson> = Vec::new();
    for (txid, vout) in &entries {
        eprintln!("fetching {txid}:{vout} ...");
        let hex = fetch_tx_hex(&base_url, txid)?;
        let tx: Transaction = deserialize(&parse_hex(&hex)?)?;
        let actual = tx.compute_txid().to_string();
        if actual != *txid {
            return Err(anyhow!("txid mismatch: requested {txid}, received {actual}"));
        }
        let out = tx
            .output
            .get(*vout as usize)
            .ok_or_else(|| anyhow!("{txid}:{vout} — vout out of range (tx has {} outputs)", tx.output.len()))?;
        let spk_hex = encode_hex(out.script_pubkey.as_bytes());
        let amount = out.value.to_sat();
        eprintln!("  -> {amount} sats, scriptPubKey {spk_hex}");
        inputs.push(TxInJson {
            outpoint_tx_id: txid.clone(),
            outpoint_index: *vout,
            sequence: 0xffff_ffff,
            script_sig: String::new(),
            script_sig_items: vec![],
            witness: vec![],
            prev_script_pub_key: Some(spk_hex),
            prev_amount: Some(amount),
            sighash: None,
        });
    }

    let tx_json = TxJson {
        version: 2,
        lock_time: 0,
        input: inputs,
        out: vec![],
    };
    let json = serde_json::to_string_pretty(&tx_json)?;

    match &args.out {
        Some(path) => {
            std::fs::write(path, &json)?;
            eprintln!("wrote {} input(s) to {path}", entries.len());
        }
        None => println!("{json}"),
    }

    Ok(())
}

/// Parse `txid:vout` lines, skipping blank lines and `#` comments.
fn parse_entries(content: &str) -> Result<Vec<(String, u32)>> {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| {
            let (txid, vout) = l
                .rsplit_once(':')
                .ok_or_else(|| anyhow!("bad line (expected `txid:vout`): {l}"))?;
            let txid = Txid::from_str(txid)
                .map_err(|_| anyhow!("bad txid in line: {l}"))?
                .to_string();
            let vout: u32 = vout.parse().map_err(|_| anyhow!("bad vout in line: {l}"))?;
            Ok((txid, vout))
        })
        .collect()
}

fn fetch_tx_hex(base_url: &str, txid: &str) -> Result<String> {
    let url = format!("{base_url}/tx/{txid}/hex");
    let mut resp = ureq::get(&url)
        .call()
        .map_err(|e| anyhow!("GET {url}: {e}"))?;
    let body = resp
        .body_mut()
        .read_to_string()
        .map_err(|e| anyhow!("read {url}: {e}"))?;
    Ok(body)
}

fn print_help() {
    println!(
        "utxo2json — build transaction inputs from a list of UTXOs (hot-side helper)

Usage:
  utxo2json <utxos.txt> [--network <mainnet|testnet4>] [--out <file>]

Arguments:
  <utxos.txt>         Text file with one `txid:vout` per line (blank lines and
                      lines starting with '#' are ignored).

Options:
  --network <net>     Network for the explorer API: mainnet (default) or testnet4.
  --base-url <url>    Override the API base (e.g. a self-hosted mempool.space).
  --out <file>        Write the JSON to <file> (default: stdout).
  -h, --help          Show this help.

Fetches each outpoint's raw tx hex from mempool.space, extracts the prevout
scriptPubKey and amount, and emits the transaction JSON with all inputs filled
(`prevScriptPubKey` / `prevAmount` set). Outputs are left empty — add them in
the tx-builder.
"
    );
}
