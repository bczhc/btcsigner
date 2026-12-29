//! WASM bindings for `btcsigner-core`, powering the static Web hot wallet & tx builder.

mod script_builder;

use bitcoin::consensus::{deserialize, encode::serialize};
use bitcoin::{EcdsaSighashType, ScriptBuf, Transaction};
use btcsigner_core::decode::{decode_tx_hex, DecodedTx};
use btcsigner_core::fee::{dust_limit_sat, estimate_tx, TxEstimate};
use btcsigner_core::key::LoadedKey;
use btcsigner_core::model::TxJson;
use btcsigner_core::patch::{apply_sig_patch, SigPatch};
use btcsigner_core::placeholder::is_sig_placeholder;
use btcsigner_core::script::{
    address_to_script as core_address_to_script, build_op_return, extract_op_return,
    inspect_script, script_to_p2sh, script_to_p2wsh, ScriptKind,
};
use btcsigner_core::sign::{
    collect_non_all_sighashes, default_sighash_for_kind, inspect_inputs, parse_sighash_code,
    sign_all, sign_all_with_sighash_codes, sign_partial_json, validate_tx_sighashes,
    InputInspection, InputMatchStatus, SignOutcome,
};
use btcsigner_core::{encode_hex, parse_hex, parse_network, sha256_hex};
use qrcode::render::svg;
use qrcode::QrCode;
use serde::Serialize;
use wasm_bindgen::prelude::*;

const PICO_IR_CHUNK_BYTES: usize = 31;

#[wasm_bindgen(start)]
pub fn init_panic_hook() {
    console_error_panic_hook::set_once();
}

fn err_js(msg: impl ToString) -> JsValue {
    JsValue::from_str(&msg.to_string())
}

fn to_json<T: Serialize>(v: &T) -> Result<String, JsValue> {
    serde_json::to_string(v).map_err(err_js)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct AddressScriptResult {
    script_pub_key: String,
    kind: ScriptKind,
    kind_name: String,
    dust_limit: u64,
    address: String,
}

#[wasm_bindgen]
pub fn address_to_script(addr: &str, network: &str) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(err_js)?;
    let (spk, kind) = core_address_to_script(addr, net).map_err(err_js)?;
    let info = inspect_script(spk.as_script(), net);
    to_json(&AddressScriptResult {
        script_pub_key: encode_hex(spk.as_bytes()),
        kind,
        kind_name: kind.name().to_string(),
        dust_limit: dust_limit_sat(spk.as_script()),
        address: info.address.unwrap_or_else(|| addr.trim().to_string()),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScriptInspectResult {
    kind: ScriptKind,
    kind_name: String,
    address: Option<String>,
    asm: String,
    op_return_hex: Option<String>,
    op_return_utf8: Option<String>,
    utf8_preview: Option<String>,
    byte_len: usize,
    dust_limit: u64,
}

#[wasm_bindgen]
pub fn inspect_script_hex(script_hex: &str, network: &str) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(err_js)?;
    let bytes = parse_hex(script_hex).map_err(err_js)?;
    let utf8_preview = if !bytes.is_empty() {
        core::str::from_utf8(&bytes)
            .ok()
            .filter(|s| s.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')))
            .map(|s| s.to_string())
    } else {
        None
    };
    let spk = ScriptBuf::from_bytes(bytes);
    let info = inspect_script(spk.as_script(), net);
    to_json(&ScriptInspectResult {
        kind: info.kind,
        kind_name: info.kind_name,
        address: info.address,
        asm: info.asm,
        op_return_hex: info.op_return_hex,
        op_return_utf8: info.op_return_utf8,
        utf8_preview,
        byte_len: info.byte_len,
        dust_limit: dust_limit_sat(spk.as_script()),
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ScriptAddressResult {
    byte_len: usize,
    asm: String,
    p2sh_address: String,
    p2sh_script_pub_key: String,
    p2sh_exceeds_520: bool,
    p2wsh_address: String,
    p2wsh_script_pub_key: String,
    p2wsh_exceeds_3600: bool,
}

#[wasm_bindgen]
pub fn script_to_p2sh_p2wsh(script_hex: &str, network: &str) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(err_js)?;
    let bytes = parse_hex(script_hex).map_err(err_js)?;
    if bytes.is_empty() {
        return Err(err_js("脚本 hex 不能为空"));
    }
    let script = ScriptBuf::from_bytes(bytes);
    let byte_len = script.len();
    let (p2sh_spk, p2sh_address) = script_to_p2sh(script.as_script(), net).map_err(err_js)?;
    let (p2wsh_spk, p2wsh_address) = script_to_p2wsh(script.as_script(), net).map_err(err_js)?;
    to_json(&ScriptAddressResult {
        byte_len,
        asm: script.to_asm_string(),
        p2sh_address,
        p2sh_script_pub_key: encode_hex(p2sh_spk.as_bytes()),
        p2sh_exceeds_520: byte_len > 520,
        p2wsh_address,
        p2wsh_script_pub_key: encode_hex(p2wsh_spk.as_bytes()),
        p2wsh_exceeds_3600: byte_len > 3600,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OpReturnResult {
    script_pub_key: String,
    data_len: usize,
    asm: String,
    exceeds_standard_80: bool,
}

#[wasm_bindgen]
pub fn build_op_return_utf8(text: &str) -> Result<String, JsValue> {
    let data = text.as_bytes();
    let spk = build_op_return(data);
    to_json(&OpReturnResult {
        script_pub_key: encode_hex(spk.as_bytes()),
        data_len: data.len(),
        asm: spk.to_asm_string(),
        exceeds_standard_80: data.len() > 80,
    })
}

#[wasm_bindgen]
pub fn build_op_return_hex(hex_data: &str) -> Result<String, JsValue> {
    let data = parse_hex(hex_data).map_err(err_js)?;
    let spk = build_op_return(&data);
    to_json(&OpReturnResult {
        script_pub_key: encode_hex(spk.as_bytes()),
        data_len: data.len(),
        asm: spk.to_asm_string(),
        exceeds_standard_80: data.len() > 80,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PrevoutResult {
    txid: String,
    vout: u32,
    amount: u64,
    script_pub_key: String,
    kind: ScriptKind,
    kind_name: String,
    address: Option<String>,
}

#[wasm_bindgen]
pub fn extract_prevout_from_tx_hex(
    tx_hex: &str,
    vout: u32,
    network: &str,
) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(err_js)?;
    let bytes = parse_hex(tx_hex).map_err(err_js)?;
    let tx: Transaction = deserialize(&bytes).map_err(err_js)?;
    let out = tx.output.get(vout as usize).ok_or_else(|| {
        err_js(format!(
            "vout {vout} out of range (tx has {} outputs)",
            tx.output.len()
        ))
    })?;
    let info = inspect_script(out.script_pubkey.as_script(), net);
    to_json(&PrevoutResult {
        txid: tx.compute_txid().to_string(),
        vout,
        amount: out.value.to_sat(),
        script_pub_key: encode_hex(out.script_pubkey.as_bytes()),
        kind: info.kind,
        kind_name: info.kind_name,
        address: info.address,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct InputOverview {
    index: usize,
    outpoint: String,
    passthrough: bool,
    template_slots: usize,
    non_all_sighashes: Vec<u32>,
    kind: Option<ScriptKind>,
    kind_name: Option<String>,
    address: Option<String>,
    amount: Option<u64>,
    script_pub_key: Option<String>,
    sighash: Option<u32>,
    weight: u64,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct OutputCheck {
    index: usize,
    amount: u64,
    script_pub_key: String,
    kind: ScriptKind,
    kind_name: String,
    address: Option<String>,
    dust_limit: u64,
    is_dust: bool,
    op_return_data_len: Option<usize>,
    op_return_utf8: Option<String>,
    op_return_hex: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct EstimateReport {
    estimate: TxEstimate,
    inputs: Vec<InputOverview>,
    outputs: Vec<OutputCheck>,
    canonical_minified: String,
    canonical_pretty: String,
    byte_len: usize,
    sha256: String,
    ir_chunk_count: usize,
}

#[wasm_bindgen]
pub fn estimate_tx_json(tx_json_str: &str, network: &str) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(err_js)?;
    let tx_json: TxJson = serde_json::from_str(tx_json_str).map_err(err_js)?;
    validate_tx_sighashes(&tx_json).map_err(err_js)?;
    let estimate = estimate_tx(&tx_json).map_err(err_js)?;
    let all_non_all = collect_non_all_sighashes(&tx_json).map_err(err_js)?;

    let mut inputs = Vec::with_capacity(tx_json.input.len());
    for (index, inp) in tx_json.input.iter().enumerate() {
        let outpoint = format!("{}:{}", inp.outpoint_tx_id, inp.outpoint_index);
        let weight = estimate.input_weights.get(index).copied().unwrap_or(0);
        let template_slots = inp.witness.iter().filter(|w| is_sig_placeholder(w)).count()
            + inp
                .script_sig_items
                .iter()
                .filter(|s| is_sig_placeholder(s))
                .count();
        let is_passthrough =
            template_slots == 0 && (inp.has_explicit_unlock() || inp.prev_script_pub_key.is_none());
        let non_all_sighashes: Vec<u32> = all_non_all
            .iter()
            .filter(|(idx, _)| *idx == index)
            .map(|(_, code)| *code)
            .collect();

        match &inp.prev_script_pub_key {
            Some(spk_hex) => {
                let spk_bytes = parse_hex(spk_hex).map_err(err_js)?;
                let spk = ScriptBuf::from_bytes(spk_bytes);
                let info = inspect_script(spk.as_script(), net);
                inputs.push(InputOverview {
                    index,
                    outpoint,
                    passthrough: is_passthrough,
                    template_slots,
                    non_all_sighashes,
                    kind: Some(info.kind),
                    kind_name: Some(info.kind_name),
                    address: info.address,
                    amount: inp.prev_amount,
                    script_pub_key: Some(spk_hex.clone()),
                    sighash: if is_passthrough {
                        None
                    } else {
                        Some(inp.sighash.unwrap_or_else(|| default_sighash_for_kind(info.kind)))
                    },
                    weight,
                });
            }
            None => {
                inputs.push(InputOverview {
                    index,
                    outpoint,
                    passthrough: true,
                    template_slots: 0,
                    non_all_sighashes: Vec::new(),
                    kind: None,
                    kind_name: None,
                    address: None,
                    amount: inp.prev_amount,
                    script_pub_key: None,
                    sighash: None,
                    weight,
                });
            }
        }
    }

    let mut outputs = Vec::with_capacity(tx_json.out.len());
    for (index, out) in tx_json.out.iter().enumerate() {
        let spk_bytes = parse_hex(&out.script_pub_key).map_err(err_js)?;
        let spk = ScriptBuf::from_bytes(spk_bytes);
        let info = inspect_script(spk.as_script(), net);
        let dust_limit = dust_limit_sat(spk.as_script());
        let is_dust = dust_limit > 0 && out.amount < dust_limit;
        let op_return_data_len = extract_op_return(spk.as_script()).map(|d| d.len());
        outputs.push(OutputCheck {
            index,
            amount: out.amount,
            script_pub_key: out.script_pub_key.clone(),
            kind: info.kind,
            kind_name: info.kind_name,
            address: info.address,
            dust_limit,
            is_dust,
            op_return_data_len,
            op_return_utf8: info.op_return_utf8,
            op_return_hex: info.op_return_hex,
        });
    }

    let canonical_minified = tx_json.to_minified_json().map_err(err_js)?;
    let canonical_pretty = tx_json.to_pretty_json().map_err(err_js)?;
    let byte_len = canonical_minified.len();
    let sha256 = sha256_hex(canonical_minified.as_bytes());
    let ir_chunk_count = if byte_len == 0 {
        0
    } else {
        byte_len.div_ceil(PICO_IR_CHUNK_BYTES)
    };

    to_json(&EstimateReport {
        estimate,
        inputs,
        outputs,
        canonical_minified,
        canonical_pretty,
        byte_len,
        sha256,
        ir_chunk_count,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct KeyLineStatus {
    line_index: usize,
    key_index: Option<usize>,
    valid: bool,
    compressed: Option<bool>,
    pubkey_hex: Option<String>,
    compressed_pubkey_hex: Option<String>,
    p2wpkh: Option<String>,
    p2tr: Option<String>,
    p2pkh: Option<String>,
    error: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DryRunSummary {
    signable: usize,
    partial_key: usize,
    missing_key: usize,
    satisfied: usize,
    unsupported: usize,
    invalid_script: usize,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DryRunReport {
    keys: Vec<KeyLineStatus>,
    inputs: Vec<InputInspection>,
    summary: DryRunSummary,
}

#[wasm_bindgen]
pub fn inspect_wifs_and_tx(
    tx_json_str: &str,
    wifs_json: &str,
    network: &str,
) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(err_js)?;
    let tx_json: TxJson = serde_json::from_str(tx_json_str).map_err(err_js)?;
    let wif_lines: Vec<String> = serde_json::from_str(wifs_json).map_err(err_js)?;

    let mut loaded_keys: Vec<LoadedKey> = Vec::new();
    let mut key_statuses: Vec<KeyLineStatus> = Vec::new();

    for (line_index, raw) in wif_lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        match LoadedKey::from_wif_network(trimmed, net) {
            Ok(k) => {
                let key_index = loaded_keys.len();
                let pubkey_hex = Some(k.pubkey_hex());
                let compressed_pubkey_hex = Some(k.compressed_pubkey_hex());
                let p2wpkh = k.p2wpkh_address().map(|a| a.to_string());
                let p2tr = k.p2tr_address().map(|a| a.to_string());
                let p2pkh = Some(k.p2pkh_address().to_string());
                let compressed = Some(k.compressed);
                loaded_keys.push(k);
                key_statuses.push(KeyLineStatus {
                    line_index,
                    key_index: Some(key_index),
                    valid: true,
                    compressed,
                    pubkey_hex,
                    compressed_pubkey_hex,
                    p2wpkh,
                    p2tr,
                    p2pkh,
                    error: None,
                });
            }
            Err(e) => {
                key_statuses.push(KeyLineStatus {
                    line_index,
                    key_index: None,
                    valid: false,
                    compressed: None,
                    pubkey_hex: None,
                    compressed_pubkey_hex: None,
                    p2wpkh: None,
                    p2tr: None,
                    p2pkh: None,
                    error: Some(e.to_string()),
                });
            }
        }
    }

    let inputs = inspect_inputs(&tx_json, &loaded_keys, net);
    let mut summary = DryRunSummary {
        signable: 0,
        partial_key: 0,
        missing_key: 0,
        satisfied: 0,
        unsupported: 0,
        invalid_script: 0,
    };
    for inp in &inputs {
        match inp.status {
            InputMatchStatus::Signable { .. } => summary.signable += 1,
            InputMatchStatus::PartialKey { .. } => summary.partial_key += 1,
            InputMatchStatus::MissingKey { .. } => summary.missing_key += 1,
            InputMatchStatus::Satisfied => summary.satisfied += 1,
            InputMatchStatus::Unsupported { .. } => summary.unsupported += 1,
            InputMatchStatus::InvalidScript { .. } => summary.invalid_script += 1,
        }
    }

    to_json(&DryRunReport {
        keys: key_statuses,
        inputs,
        summary,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HotSignResult {
    signed_hex: String,
    txid: String,
    wtxid: String,
    outcome: SignOutcome,
    decoded: DecodedTx,
}

#[wasm_bindgen]
pub fn sign_tx_json(
    tx_json_str: &str,
    wifs_json: &str,
    network: &str,
    sighash_codes_json: &str,
    allow_partial: bool,
) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(err_js)?;
    let tx_json: TxJson = serde_json::from_str(tx_json_str).map_err(err_js)?;
    let wif_lines: Vec<String> = serde_json::from_str(wifs_json).map_err(err_js)?;
    let sighash_codes: Vec<u32> = serde_json::from_str(sighash_codes_json).map_err(err_js)?;

    let mut keys: Vec<LoadedKey> = Vec::new();
    for (idx, raw) in wif_lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let k = LoadedKey::from_wif_network(trimmed, net)
            .map_err(|e| err_js(format!("WIF #{}: {e}", idx + 1)))?;
        keys.push(k);
    }

    let mut tx = tx_json.to_transaction().map_err(err_js)?;
    let outcome = if sighash_codes.is_empty() {
        sign_all(&tx_json, &mut tx, &keys, EcdsaSighashType::All).map_err(err_js)?
    } else {
        let codes: Vec<u32> = sighash_codes
            .into_iter()
            .map(parse_sighash_code)
            .collect::<btcsigner_core::Result<_>>()
            .map_err(err_js)?;
        sign_all_with_sighash_codes(&tx_json, &mut tx, &keys, &codes).map_err(err_js)?
    };

    if !allow_partial && !outcome.unrecognized.is_empty() {
        return Err(err_js(format!(
            "unmatched inputs {:?}: missing private key or unsupported script type",
            outcome.unrecognized
        )));
    }

    let signed_hex = encode_hex(&serialize(&tx));
    let decoded = decode_tx_hex(&signed_hex, net).map_err(err_js)?;

    to_json(&HotSignResult {
        signed_hex,
        txid: decoded.txid.clone(),
        wtxid: decoded.wtxid.clone(),
        outcome,
        decoded,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PartialSignResult {
    tx_json: TxJson,
    minified_json: String,
    pretty_json: String,
    signed_slots: usize,
    remaining_slots: usize,
    signed_inputs: usize,
    remaining_inputs: usize,
    complete: bool,
}

#[wasm_bindgen]
pub fn sign_partial_tx_json(
    tx_json_str: &str,
    wifs_json: &str,
    network: &str,
    sighash_codes_json: &str,
) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(err_js)?;
    let tx_json: TxJson = serde_json::from_str(tx_json_str).map_err(err_js)?;
    let wif_lines: Vec<String> = serde_json::from_str(wifs_json).map_err(err_js)?;
    let sighash_codes: Vec<u32> = serde_json::from_str(sighash_codes_json).map_err(err_js)?;

    let mut keys: Vec<LoadedKey> = Vec::new();
    for (idx, raw) in wif_lines.iter().enumerate() {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let k = LoadedKey::from_wif_network(trimmed, net)
            .map_err(|e| err_js(format!("WIF #{}: {e}", idx + 1)))?;
        keys.push(k);
    }

    let codes: Vec<u32> = sighash_codes
        .into_iter()
        .map(parse_sighash_code)
        .collect::<btcsigner_core::Result<_>>()
        .map_err(err_js)?;
    let res = sign_partial_json(&tx_json, &keys, &codes).map_err(err_js)?;
    let minified_json = res.tx_json.to_minified_json().map_err(err_js)?;
    let pretty_json = res.tx_json.to_pretty_json().map_err(err_js)?;
    to_json(&PartialSignResult {
        tx_json: res.tx_json,
        minified_json,
        pretty_json,
        signed_slots: res.signed_slots,
        remaining_slots: res.remaining_slots,
        signed_inputs: res.signed_inputs,
        remaining_inputs: res.remaining_inputs,
        complete: res.complete,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ApplyPatchWasmResult {
    tx_json: TxJson,
    applied_entries: usize,
    remaining_slots: usize,
    remaining_inputs: usize,
    complete: bool,
    signed_hex: Option<String>,
    txid: Option<String>,
    decoded: Option<DecodedTx>,
}

#[wasm_bindgen]
pub fn apply_sig_patch_to_tx_json(
    tx_json_str: &str,
    patch_text: &str,
    network: &str,
) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(err_js)?;
    let tx_json: TxJson = serde_json::from_str(tx_json_str).map_err(err_js)?;
    let patch = SigPatch::decode_text(patch_text).map_err(err_js)?;
    let res = apply_sig_patch(&tx_json, &patch).map_err(err_js)?;
    let decoded = match &res.signed_hex {
        Some(hex) => Some(decode_tx_hex(hex, net).map_err(err_js)?),
        None => None,
    };
    to_json(&ApplyPatchWasmResult {
        tx_json: res.tx_json,
        applied_entries: res.applied_entries,
        remaining_slots: res.remaining_slots,
        remaining_inputs: res.remaining_inputs,
        complete: res.complete,
        signed_hex: res.signed_hex,
        txid: res.txid,
        decoded,
    })
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DecodedWithJson {
    decoded: DecodedTx,
    tx_json: TxJson,
}

#[wasm_bindgen]
pub fn verify_saved_partial(original: &str, saved: &str) -> Result<(), JsValue> {
    let draft = serde_json::from_str(original).map_err(err_js)?;
    let merged = serde_json::from_str(saved).map_err(err_js)?;
    btcsigner_core::patch::verify_saved_partial(&draft, &merged).map_err(err_js)
}

#[wasm_bindgen]
pub fn audit_signed_tx(draft_json: &str, tx_hex: &str) -> Result<String, JsValue> {
    let draft: TxJson = serde_json::from_str(draft_json).map_err(err_js)?;
    let tx: Transaction = deserialize(&parse_hex(tx_hex).map_err(err_js)?).map_err(err_js)?;
    to_json(&btcsigner_core::verify::audit_transaction(&draft, &tx).map_err(err_js)?)
}

#[wasm_bindgen]
pub fn decode_raw_tx_hex(tx_hex: &str, network: &str) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(err_js)?;
    let decoded = decode_tx_hex(tx_hex, net).map_err(err_js)?;
    let bytes = parse_hex(tx_hex).map_err(err_js)?;
    let tx: Transaction = deserialize(&bytes).map_err(err_js)?;
    let tx_json = TxJson::from_transaction(&tx);
    to_json(&DecodedWithJson { decoded, tx_json })
}

#[wasm_bindgen]
pub fn validate_tx_json(tx_json_str: &str) -> Result<String, JsValue> {
    let tx_json: TxJson = serde_json::from_str(tx_json_str).map_err(err_js)?;
    validate_tx_sighashes(&tx_json).map_err(err_js)?;
    let _ = tx_json.to_transaction().map_err(err_js)?;
    tx_json.to_minified_json().map_err(err_js)
}

#[wasm_bindgen]
pub fn render_qr_svg(payload: &str) -> Result<String, JsValue> {
    let code = QrCode::new(payload.as_bytes())
        .map_err(|e| err_js(format!("QR generation failed (payload may be too large): {e}")))?;
    let image = code
        .render::<svg::Color>()
        .min_dimensions(220, 220)
        .quiet_zone(true)
        .dark_color(svg::Color("#111827"))
        .light_color(svg::Color("#ffffff"))
        .build();
    Ok(image)
}

#[wasm_bindgen]
pub fn list_script_opcodes() -> Result<String, JsValue> {
    to_json(&script_builder::list_opcodes())
}

#[wasm_bindgen]
pub fn compile_script_steps(steps_json: &str, network: &str) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(err_js)?;
    let steps: Vec<script_builder::ScriptStep> = serde_json::from_str(steps_json).map_err(err_js)?;
    let built = script_builder::compile_steps(&steps, net).map_err(err_js)?;
    to_json(&built)
}

#[wasm_bindgen]
pub fn format_script_steps(steps_json: &str) -> Result<String, JsValue> {
    let steps: Vec<script_builder::ScriptStep> = serde_json::from_str(steps_json).map_err(err_js)?;
    Ok(script_builder::format_steps_to_text(&steps))
}

#[wasm_bindgen]
pub fn parse_and_compile_script_text(text: &str, network: &str) -> Result<String, JsValue> {
    let net = parse_network(network).map_err(err_js)?;
    let steps = script_builder::parse_script_text(text).map_err(err_js)?;
    let built = script_builder::compile_steps(&steps, net).map_err(err_js)?;
    to_json(&script_builder::ParsedTextResult { steps, built })
}
