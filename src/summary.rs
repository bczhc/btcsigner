//! Human-readable summary of what a transaction would sign.
//!
//! Uses `btcsigner_core::sign::inspect_inputs` directly so CLI, Web, and Pico stay 100% consistent.

use std::fmt::Write;

use bitcoin::{Address, Network, Transaction};

use crate::key::LoadedKey;
use crate::model::TxJson;
use crate::sign::{
    self, is_non_all_sighash, sighash_code_short_name, InputMatchStatus, InputType,
    SigSlotInspection, SlotLocation,
};
use btcsigner_core::script::{inspect_script, ScriptKind};

const HIGH_FEE_ABS_SATS: u64 = 100_000;
const HIGH_FEE_PCT_NUM: u64 = 10;
const P2A_WARN_SATS: u64 = 1_000;

pub struct Summary {
    pub network: Network,
    pub lock_time: u32,
    pub keys: Vec<KeyInfo>,
    pub inputs: Vec<InputLine>,
    pub outputs: Vec<OutputLine>,
    pub total_in: u64,
    pub total_out: u64,
    pub fee: FeeInfo,
}

pub struct KeyInfo {
    pub index: usize,
    pub pubkey_hex: String,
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
    pub slots: Vec<SigSlotInspection>,
}

#[derive(Clone)]
pub enum Status {
    Sign(InputType),
    Partial(InputType),
    Kept,
    Unrecognized,
    Invalid(String),
}

pub struct OutputLine {
    pub index: usize,
    pub address: Option<String>,
    pub amount: u64,
    pub op_return: Option<String>,
    pub is_p2a: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FeeInfo {
    Known(u64),
    Negative(u64),
    Unknown,
}

pub fn build(
    tx_json: &TxJson,
    tx: &Transaction,
    keys: &[LoadedKey],
    forced_sighash: Option<u32>,
) -> Summary {
    let network = keys.first().map(|k| k.network).unwrap_or(Network::Bitcoin);
    let inspections = sign::inspect_inputs(tx_json, keys, network);

    let inputs = inspections
        .into_iter()
        .map(|insp| {
            let eff_sh = forced_sighash.unwrap_or(insp.sighash);
            let (status, address, key_index, sighash, slots) = match insp.status {
                InputMatchStatus::Signable {
                    input_type,
                    key_index,
                    address,
                    mut slots,
                } => {
                    if let Some(fc) = forced_sighash {
                        for s in &mut slots {
                            s.sighash = fc;
                        }
                    }
                    (
                        Status::Sign(input_type),
                        Some(address),
                        Some(key_index),
                        Some(eff_sh),
                        slots,
                    )
                }
                InputMatchStatus::PartialKey {
                    input_type,
                    address,
                    mut slots,
                } => {
                    if let Some(fc) = forced_sighash {
                        for s in &mut slots {
                            s.sighash = fc;
                        }
                    }
                    (Status::Partial(input_type), address, None, Some(eff_sh), slots)
                }
                InputMatchStatus::MissingKey {
                    address,
                    mut slots,
                    ..
                } => {
                    if let Some(fc) = forced_sighash {
                        for s in &mut slots {
                            s.sighash = fc;
                        }
                    }
                    (Status::Unrecognized, address, None, Some(eff_sh), slots)
                }
                InputMatchStatus::Satisfied => (Status::Kept, None, None, None, Vec::new()),
                InputMatchStatus::Unsupported { address, .. } => {
                    (Status::Unrecognized, address, None, Some(eff_sh), Vec::new())
                }
                InputMatchStatus::InvalidScript { error } => {
                    (Status::Invalid(error), None, None, None, Vec::new())
                }
            };
            InputLine {
                index: insp.index,
                prevout: insp.prevout,
                status,
                address,
                amount: insp.amount,
                key_index,
                sighash,
                slots,
            }
        })
        .collect();

    let outputs = tx
        .output
        .iter()
        .enumerate()
        .map(|(i, o)| {
            let script = o.script_pubkey.as_script();
            let info = inspect_script(script, network);
            let address = Address::from_script(script, network)
                .ok()
                .map(|a| a.to_string())
                .or(info.address);
            let op_return = crate::extract_op_return(script)
                .map(|d| String::from_utf8_lossy(&d).escape_debug().to_string())
                .or_else(|| script.is_op_return().then(|| format!("raw 0x{}", crate::encode_hex(script.as_bytes()))));
            OutputLine {
                index: i,
                address,
                amount: o.value.to_sat(),
                op_return,
                is_p2a: info.kind == ScriptKind::P2a,
            }
        })
        .collect();

    let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
    let (total_in, complete) = tx_json.input.iter().fold((0u64, true), |(acc, ok), x| {
        match x.prev_amount {
            Some(v) => (acc.saturating_add(v), ok),
            None => (acc, false),
        }
    });
    let fee = if complete {
        match total_in.checked_sub(total_out) {
            Some(f) => FeeInfo::Known(f),
            None => FeeInfo::Negative(total_out - total_in),
        }
    } else {
        FeeInfo::Unknown
    };

    let key_infos = keys
        .iter()
        .enumerate()
        .map(|(i, k)| KeyInfo {
            index: i,
            pubkey_hex: k.pubkey_hex(),
            p2wpkh: k.p2wpkh_address().map(|a| a.to_string()),
            p2tr: k.p2tr_address().map(|a| a.to_string()),
            p2pkh: k.p2pkh_address().to_string(),
        })
        .collect();

    Summary {
        network,
        lock_time: tx_json.lock_time,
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
        if self.lock_time != 0 {
            let kind = if self.lock_time < 500_000_000 {
                "block height"
            } else {
                "unix timestamp"
            };
            let _ = writeln!(s, "LockTime: {} ({})", self.lock_time, kind);
        }
        let _ = writeln!(s, "Signing keys ({}):", self.keys.len());
        for k in &self.keys {
            match (&k.p2wpkh, &k.p2tr) {
                (Some(w), Some(tr)) => {
                    let _ = writeln!(
                        s,
                        "  #{:<2} {} (P2WPKH) / {} (P2TR) / {} (P2PKH)  [pub: {}]",
                        k.index, w, tr, k.p2pkh, k.pubkey_hex
                    );
                }
                (Some(w), None) => {
                    let _ = writeln!(
                        s,
                        "  #{:<2} {} (P2WPKH) / {} (P2PKH)  [pub: {}]",
                        k.index, w, k.p2pkh, k.pubkey_hex
                    );
                }
                _ => {
                    let _ = writeln!(
                        s,
                        "  #{:<2} {} (P2PKH)  [pub: {}]",
                        k.index, k.p2pkh, k.pubkey_hex
                    );
                }
            }
        }
        let _ = writeln!(s);

        let mut has_non_all_sighash = false;
        let _ = writeln!(s, "Inputs ({}):", self.inputs.len());
        for i in &self.inputs {
            let sh_note = if i.slots.is_empty() {
                match i.sighash {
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
                }
            } else {
                String::new()
            };

            let status = match &i.status {
                Status::Sign(t) if !i.slots.is_empty() => {
                    format!("SIGN {} ({} @sig slot(s))", t.name(), i.slots.len())
                }
                Status::Sign(t) => match i.key_index {
                    Some(ki) => format!("SIGN {} (key #{ki}){sh_note}", t.name()),
                    None => format!("SIGN {}{sh_note}", t.name()),
                },
                Status::Partial(t) => {
                    let matched = i.slots.iter().filter(|sl| sl.key_index.is_some()).count();
                    format!("PARTIAL {} ({matched}/{} @sig matched)", t.name(), i.slots.len())
                }
                Status::Kept => "keep (already satisfied)".to_string(),
                Status::Unrecognized => format!("!! NO KEY MATCHES{sh_note}"),
                Status::Invalid(err) => format!("!! INVALID: {err}"),
            };
            let addr = i.address.clone().unwrap_or_else(|| "?".to_string());
            let amt = i.amount.map(crate::fmt_btc).unwrap_or_else(|| "?".to_string());
            let _ = writeln!(s, "  #{:<2} {}  [{}]  {}  {}", i.index, i.prevout, status, addr, amt);

            for sl in &i.slots {
                let loc = match sl.location {
                    SlotLocation::Witness => "witness",
                    SlotLocation::ScriptSig => "scriptSigItems",
                };
                let key_str = match sl.key_index {
                    Some(ki) => format!("key #{ki}"),
                    None => "MISSING KEY".to_string(),
                };
                let non_all = if is_non_all_sighash(sl.sighash) {
                    has_non_all_sighash = true;
                    format!(" !! SIGHASH={}", sighash_code_short_name(sl.sighash))
                } else {
                    String::new()
                };
                let pk_short = if sl.pubkey.len() > 20 {
                    format!("{}..{}", &sl.pubkey[..10], &sl.pubkey[sl.pubkey.len() - 8..])
                } else {
                    sl.pubkey.clone()
                };
                let _ = writeln!(
                    s,
                    "        {loc}[{}] @sig:{pk_short} ({}) -> {key_str}{non_all}",
                    sl.slot_index, sl.sighash_symbol
                );
            }
        }

        let _ = writeln!(s);
        let _ = writeln!(s, "Outputs ({}):", self.outputs.len());
        let mut warnings: Vec<String> = Vec::new();
        for o in &self.outputs {
            let dest = match (&o.address, &o.op_return) {
                (Some(a), _) => a.clone(),
                (None, Some(d)) => format!("OP_RETURN \"{d}\""),
                (None, None) => "unknown script".to_string(),
            };
            let tag = if o.op_return.is_some() && o.amount > 0 {
                warnings.push(format!(
                    "Output #{} is an OP_RETURN carrying {} (permanently burns BTC)!",
                    o.index,
                    crate::fmt_btc(o.amount)
                ));
                "  !! BURNS BTC"
            } else if o.is_p2a && o.amount > P2A_WARN_SATS {
                warnings.push(format!(
                    "Output #{} is P2A (anyone-can-spend) carrying {}!",
                    o.index,
                    crate::fmt_btc(o.amount)
                ));
                "  !! P2A ANYONE-CAN-SPEND"
            } else if o.is_p2a {
                "  [P2A anchor]"
            } else {
                ""
            };
            let _ = writeln!(
                s,
                "  #{:<2} {}  {}{}",
                o.index,
                dest,
                crate::fmt_btc(o.amount),
                tag
            );
        }

        let _ = writeln!(s);
        let complete = !matches!(self.fee, FeeInfo::Unknown);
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
                if f > HIGH_FEE_ABS_SATS
                    || (self.total_in > 0
                        && (f as u128) * 100 > (self.total_in as u128) * (HIGH_FEE_PCT_NUM as u128))
                {
                    warnings.push(format!("High fee: {}!", crate::fmt_btc(f)));
                }
            }
            FeeInfo::Negative(deficit) => {
                let _ = writeln!(
                    s,
                    "Fee:       INVALID (outputs exceed inputs by {})",
                    crate::fmt_btc(deficit)
                );
            }
            FeeInfo::Unknown => {
                let _ = writeln!(s, "Fee:       unknown");
            }
        }
        if has_non_all_sighash {
            warnings.push(
                "one or more inputs use a non-SIGHASH_ALL flag (verify carefully before signing)!"
                    .to_string(),
            );
        }
        if self.lock_time != 0 {
            warnings.push(format!(
                "non-zero lockTime ({}) is set on this transaction!",
                self.lock_time
            ));
        }
        if !warnings.is_empty() {
            let _ = writeln!(s);
            for w in warnings {
                let _ = writeln!(s, "WARNING: {w}");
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
