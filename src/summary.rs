//! Human-readable summary of what a transaction would sign.
//!
//! This is the data a cold wallet shows before asking the user to approve.
//! The CLI renders it as text; a future Pico front end would render the same
//! struct onto a small screen.

use std::fmt::Write;

use bitcoin::{Address, Network, ScriptBuf, Transaction};

use crate::key::LoadedKey;
use crate::model::TxJson;
use crate::sign::{self, InputType};

pub struct Summary {
    pub network: Network,
    pub key: KeyInfo,
    pub inputs: Vec<InputLine>,
    pub outputs: Vec<OutputLine>,
    pub fee: FeeInfo,
}

pub struct KeyInfo {
    pub p2wpkh: Option<String>,
    pub p2pkh: String,
}

pub struct InputLine {
    pub index: usize,
    pub prevout: String,
    pub status: Status,
    pub address: Option<String>,
    pub amount: Option<u64>,
}

#[derive(Clone, Copy)]
pub enum Status {
    Sign(InputType),
    Kept,
    Unrecognized,
}

pub struct OutputLine {
    pub index: usize,
    pub address: Option<String>,
    pub amount: u64,
    pub op_return: Option<String>,
}

#[derive(Clone, Copy)]
pub enum FeeInfo {
    Known(u64),
    Unknown,
}

pub fn build(tx_json: &TxJson, tx: &Transaction, key: &LoadedKey) -> Summary {
    let inputs = tx_json
        .input
        .iter()
        .enumerate()
        .map(|(i, x)| {
            let status = match &x.prev_script_pub_key {
                Some(hex) => {
                    let spk = ScriptBuf::from_bytes(crate::parse_hex(hex).unwrap_or_default());
                    match sign::classify(&spk, key) {
                        Some(t) => Status::Sign(t),
                        None => Status::Unrecognized,
                    }
                }
                None => Status::Kept,
            };
            let address = match status {
                Status::Sign(InputType::P2wpkh) => key.p2wpkh_address().map(|a| a.to_string()),
                Status::Sign(InputType::P2pkh) => Some(key.p2pkh_address().to_string()),
                _ => None,
            };
            InputLine {
                index: i,
                prevout: format!("{}:{}", x.outpoint_tx_id, x.outpoint_index),
                status,
                address,
                amount: x.prev_amount,
            }
        })
        .collect();

    let outputs = tx
        .output
        .iter()
        .enumerate()
        .map(|(i, o)| {
            let script = o.script_pubkey.as_script();
            let address = Address::from_script(script, key.network)
                .ok()
                .map(|a| a.to_string());
            let op_return = crate::extract_op_return(script)
                .map(|d| String::from_utf8_lossy(&d).into_owned());
            OutputLine {
                index: i,
                address,
                amount: o.value.to_sat(),
                op_return,
            }
        })
        .collect();

    let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    let (total_in, complete) = tx_json.input.iter().fold((0u64, true), |(acc, ok), x| {
        match x.prev_amount {
            Some(v) => (acc + v, ok),
            None => (acc, false),
        }
    });
    let fee = if complete {
        FeeInfo::Known(total_in.saturating_sub(total_out))
    } else {
        FeeInfo::Unknown
    };

    Summary {
        network: key.network,
        key: KeyInfo {
            p2wpkh: key.p2wpkh_address().map(|a| a.to_string()),
            p2pkh: key.p2pkh_address().to_string(),
        },
        inputs,
        outputs,
        fee,
    }
}

impl Summary {
    pub fn render(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "Network: {}", network_name(self.network));
        if let Some(a) = &self.key.p2wpkh {
            let _ = writeln!(s, "Signing key: {a} (P2WPKH)");
        }
        let _ = writeln!(s, "Signing key: {} (P2PKH)", self.key.p2pkh);
        let _ = writeln!(s);

        let _ = writeln!(s, "Inputs ({}):", self.inputs.len());
        for i in &self.inputs {
            let status = match i.status {
                Status::Sign(t) => format!("SIGN {}", t.name()),
                Status::Kept => "keep (already satisfied)".to_string(),
                Status::Unrecognized => "!! NOT THIS KEY".to_string(),
            };
            let addr = i.address.clone().unwrap_or_else(|| "?".to_string());
            let amt = i.amount.map(crate::fmt_btc).unwrap_or_else(|| "?".to_string());
            let _ = writeln!(s, "  #{:<2} {}  [{}]  {}  {}", i.index, i.prevout, status, addr, amt);
        }

        let _ = writeln!(s);
        let _ = writeln!(s, "Outputs ({}):", self.outputs.len());
        for o in &self.outputs {
            let dest = match (&o.address, &o.op_return) {
                (Some(a), _) => a.clone(),
                (None, Some(d)) => format!("OP_RETURN \"{d}\""),
                (None, None) => "unknown script".to_string(),
            };
            let _ = writeln!(s, "  #{:<2} {}  {}", o.index, dest, crate::fmt_btc(o.amount));
        }

        let _ = writeln!(s);
        match self.fee {
            FeeInfo::Known(f) => {
                let _ = writeln!(s, "Fee: {}", crate::fmt_btc(f));
            }
            FeeInfo::Unknown => {
                let _ = writeln!(s, "Fee: unknown (some input amounts missing)");
            }
        }
        s
    }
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
