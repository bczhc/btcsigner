//! Human-readable summary of what a transaction would sign.
//!
//! This is the data a cold wallet shows before asking the user to approve.
//! The CLI renders it as text; a future Pico front end would render the same
//! struct onto a small screen.

use std::fmt::Write;

use bitcoin::{Address, Network, ScriptBuf, Transaction};

use crate::key::LoadedKey;
use crate::model::TxJson;
use crate::sign::{
    self, is_non_all_sighash, sighash_code_short_name, InputType,
};

pub struct Summary {
    pub network: Network,
    pub keys: Vec<KeyInfo>,
    pub inputs: Vec<InputLine>,
    pub outputs: Vec<OutputLine>,
    pub total_in: u64,
    pub total_out: u64,
    pub fee: FeeInfo,
}

pub struct KeyInfo {
    pub index: usize,
    pub p2wpkh: Option<String>,
    pub p2tr: Option<String>,
    pub p2pkh: String,
}

pub struct InputLine {
    pub index: usize,
    pub prevout: String,
    pub status: Status,
    pub address: Option<String>,
    pub amount: Option<u64>,
    pub key_index: Option<usize>,
    pub sighash: Option<u32>,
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

pub fn build(
    tx_json: &TxJson,
    tx: &Transaction,
    keys: &[LoadedKey],
    forced_sighash: Option<u32>,
) -> Summary {
    let network = keys.first().map(|k| k.network).unwrap_or(Network::Bitcoin);

    let inputs = tx_json
        .input
        .iter()
        .enumerate()
        .map(|(i, x)| {
            let (status, address, key_index, sighash) = match &x.prev_script_pub_key {
                Some(hex) => {
                    let sh = forced_sighash.unwrap_or_else(|| {
                        sign::resolve_input_sighash_code(x, None).unwrap_or(0x01)
                    });
                    let spk = ScriptBuf::from_bytes(crate::parse_hex(hex).unwrap_or_default());
                    match sign::classify_any(&spk, keys) {
                        Some((ki, t)) => {
                            let addr = match t {
                                InputType::P2wpkh => keys[ki].p2wpkh_address().map(|a| a.to_string()),
                                InputType::P2tr => keys[ki].p2tr_address().map(|a| a.to_string()),
                                InputType::P2pkh => Some(keys[ki].p2pkh_address().to_string()),
                            };
                            (Status::Sign(t), addr, Some(ki), Some(sh))
                        }
                        None => (Status::Unrecognized, None, None, Some(sh)),
                    }
                }
                None => (Status::Kept, None, None, None),
            };
            InputLine {
                index: i,
                prevout: format!("{}:{}", x.outpoint_tx_id, x.outpoint_index),
                status,
                address,
                amount: x.prev_amount,
                key_index,
                sighash,
            }
        })
        .collect();

    let outputs = tx
        .output
        .iter()
        .enumerate()
        .map(|(i, o)| {
            let script = o.script_pubkey.as_script();
            let address = Address::from_script(script, network)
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

    let key_infos = keys
        .iter()
        .enumerate()
        .map(|(i, k)| KeyInfo {
            index: i,
            p2wpkh: k.p2wpkh_address().map(|a| a.to_string()),
            p2tr: k.p2tr_address().map(|a| a.to_string()),
            p2pkh: k.p2pkh_address().to_string(),
        })
        .collect();

    Summary {
        network,
        keys: key_infos,
        inputs,
        outputs,
        total_in,
        total_out,
        fee,
    }
}

impl Summary {
    pub fn render(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "Network: {}", network_name(self.network));
        let _ = writeln!(s, "Signing keys ({}):", self.keys.len());
        for k in &self.keys {
            match (&k.p2wpkh, &k.p2tr) {
                (Some(w), Some(tr)) => {
                    let _ = writeln!(
                        s,
                        "  #{:<2} {} (P2WPKH) / {} (P2TR) / {} (P2PKH)",
                        k.index, w, tr, k.p2pkh
                    );
                }
                (Some(w), None) => {
                    let _ = writeln!(s, "  #{:<2} {} (P2WPKH) / {} (P2PKH)", k.index, w, k.p2pkh);
                }
                _ => {
                    let _ = writeln!(s, "  #{:<2} {} (P2PKH)", k.index, k.p2pkh);
                }
            }
        }
        let _ = writeln!(s);

        let mut has_non_all_sighash = false;
        let _ = writeln!(s, "Inputs ({}):", self.inputs.len());
        for i in &self.inputs {
            let sh_note = match i.sighash {
                Some(code) if is_non_all_sighash(code) => {
                    has_non_all_sighash = true;
                    format!(
                        " !! SIGHASH={} (0x{:02x})",
                        sighash_code_short_name(code),
                        code
                    )
                }
                Some(0x01) if matches!(i.status, Status::Sign(InputType::P2tr)) => {
                    " [SIGHASH=ALL (0x01)]".to_string()
                }
                _ => String::new(),
            };
            let status = match i.status {
                Status::Sign(t) => match i.key_index {
                    Some(ki) => format!("SIGN {} (key #{ki}){sh_note}", t.name()),
                    None => format!("SIGN {}{sh_note}", t.name()),
                },
                Status::Kept => "keep (already satisfied)".to_string(),
                Status::Unrecognized => format!("!! NO KEY MATCHES{sh_note}"),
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
        let complete = matches!(self.fee, FeeInfo::Known(_));
        let total_in = crate::fmt_btc(self.total_in);
        if complete {
            let _ = writeln!(s, "Total in:  {total_in}");
        } else {
            let _ = writeln!(s, "Total in:  {total_in} (some input amounts missing)");
        }
        let _ = writeln!(s, "Total out: {}", crate::fmt_btc(self.total_out));
        match self.fee {
            FeeInfo::Known(f) => {
                let _ = writeln!(s, "Fee:       {}", crate::fmt_btc(f));
            }
            FeeInfo::Unknown => {
                let _ = writeln!(s, "Fee:       unknown");
            }
        }
        if has_non_all_sighash {
            let _ = writeln!(
                s,
                "\nWARNING: one or more inputs use a non-SIGHASH_ALL flag (verify carefully before signing)!"
            );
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
