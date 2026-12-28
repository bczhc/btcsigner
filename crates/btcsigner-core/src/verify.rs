//! Check signatures against a trusted draft. This does not execute arbitrary Bitcoin scripts.
use alloc::{format, string::String, vec::Vec};
use bitcoin::{
    PublicKey, Script, ScriptBuf, Transaction, ecdsa,
    script::Instruction,
    secp256k1::{Message, Secp256k1, XOnlyPublicKey},
    taproot,
};

use crate::{
    error::{Error, Result},
    model::TxJson,
    parse_hex,
    script::encode_minimal_script_sig,
    sign::{self, InputType, SlotLocation, TemplateKind, TemplatePlan, TemplateSlot},
};

fn verify_ecdsa(raw: &[u8], key: &[u8], expected: u32, digest: [u8; 32]) -> Result<()> {
    let sig =
        ecdsa::Signature::from_slice(raw).map_err(|_| Error::msg("invalid ECDSA signature"))?;
    if sig.sighash_type.to_u32() != expected {
        return Err(Error::msg("sighash differs from draft"));
    }
    let pk = PublicKey::from_slice(key).map_err(|_| Error::msg("invalid public key"))?;
    Secp256k1::verification_only()
        .verify_ecdsa(&Message::from_digest(digest), &sig.signature, &pk.inner)
        .map_err(|_| Error::msg("ECDSA signature verification failed"))
}

pub(crate) fn verify_slot(
    draft: &TxJson,
    tx: &Transaction,
    index: usize,
    plan: &TemplatePlan,
    slot: &TemplateSlot,
    sig: &[u8],
) -> Result<()> {
    let digest = sign::template_digest(tx, index, draft.input[index].prev_amount, plan, slot)?;
    verify_ecdsa(
        sig,
        &slot.placeholder.pubkey_bytes,
        slot.sighash.to_u32(),
        digest,
    )
}

pub(crate) fn verify_standard(
    draft: &TxJson,
    tx: &Transaction,
    index: usize,
    script_sig: &[u8],
    witness: &[Vec<u8>],
) -> Result<()> {
    let input = &draft.input[index];
    let spk = ScriptBuf::from_bytes(parse_hex(
        input
            .prev_script_pub_key
            .as_deref()
            .ok_or_else(|| Error::msg("cannot sign a passthrough input"))?,
    )?);
    let code = sign::resolve_input_sighash_code(input, None)?;
    if spk.is_p2tr() && script_sig.is_empty() && witness.len() == 1 {
        let sig = taproot::Signature::from_slice(&witness[0])
            .map_err(|_| Error::msg("invalid Taproot signature"))?;
        let expected = sign::parse_tap_sighash(code)?;
        if sig.sighash_type != expected || witness[0].len() != if code == 0 { 64 } else { 65 } {
            return Err(Error::msg("Taproot sighash differs from draft"));
        }
        let pk = XOnlyPublicKey::from_slice(&spk.as_bytes()[2..])
            .map_err(|_| Error::msg("invalid Taproot output key"))?;
        let digest =
            sign::compute_taproot_key_sighash(draft, tx, index, &spk, input.prev_amount, expected)?;
        return Secp256k1::verification_only()
            .verify_schnorr(&sig.signature, &Message::from_digest(digest), &pk)
            .map_err(|_| Error::msg("Taproot signature verification failed"));
    }
    let (kind, sig, key) = if spk.is_p2pkh() && witness.is_empty() {
        let mut ops = Script::from_bytes(script_sig).instructions_minimal();
        let (Some(Ok(Instruction::PushBytes(sig))), Some(Ok(Instruction::PushBytes(key))), None) =
            (ops.next(), ops.next(), ops.next())
        else {
            return Err(Error::msg("invalid P2PKH scriptSig"));
        };
        (InputType::P2pkh, sig.as_bytes(), key.as_bytes())
    } else if spk.is_p2wpkh() && script_sig.is_empty() && witness.len() == 2 {
        (
            InputType::P2wpkh,
            witness[0].as_slice(),
            witness[1].as_slice(),
        )
    } else {
        return Err(Error::msg(
            "unexpected unlock data or unsupported standard input",
        ));
    };
    let pk = PublicKey::from_slice(key).map_err(|_| Error::msg("invalid public key"))?;
    let expected_spk = if spk.is_p2pkh() {
        ScriptBuf::new_p2pkh(&pk.pubkey_hash())
    } else {
        ScriptBuf::new_p2wpkh(
            &pk.wpubkey_hash()
                .map_err(|_| Error::msg("expected compressed key"))?,
        )
    };
    if expected_spk != spk {
        return Err(Error::msg("public key does not match prevScriptPubKey"));
    }
    let digest = sign::compute_ecdsa_sighash(
        tx,
        index,
        &spk,
        input.prev_amount,
        kind,
        sign::parse_sighash(code)?,
    )?;
    verify_ecdsa(sig, key, code, digest)
}

// Rebuild the original template using only the signature bytes from the candidate.
// This also checks non-signature data and the exact nested redeemScript push.
fn verify_template(draft: &TxJson, tx: &Transaction, index: usize) -> Result<()> {
    let input = &draft.input[index];
    let actual = &tx.input[index];
    let plan = sign::analyze_template_input(input, None)?;
    let mut expected = input.clone();
    let ops = actual.script_sig.instructions().collect::<Vec<_>>();
    for slot in &plan.slots {
        let i = slot.slot_index;
        let raw = match slot.location {
            SlotLocation::Witness => actual.witness.nth(i),
            SlotLocation::ScriptSig => match ops.get(i) {
                Some(Ok(Instruction::PushBytes(bytes))) => Some(bytes.as_bytes()),
                _ => None,
            },
        }
        .ok_or_else(|| Error::msg("missing signature slot"))?;
        verify_slot(draft, tx, index, &plan, slot, raw)?;
        match slot.location {
            SlotLocation::Witness => expected.witness[i] = crate::encode_hex(raw),
            SlotLocation::ScriptSig => expected.script_sig_items[i] = crate::encode_hex(raw),
        }
    }
    let script = match plan.kind {
        TemplateKind::P2shP2wsh { redeem_script, .. }
        | TemplateKind::P2shP2wpkh { redeem_script } => {
            encode_minimal_script_sig(&[redeem_script.into_bytes()])
        }
        _ => encode_minimal_script_sig(
            &expected
                .script_sig_items
                .iter()
                .map(|s| parse_hex(s))
                .collect::<Result<Vec<_>>>()?,
        ),
    };
    let witness = expected
        .witness
        .iter()
        .map(|s| parse_hex(s))
        .collect::<Result<Vec<_>>>()?;
    if script != actual.script_sig || witness != actual.witness.to_vec() {
        return Err(Error::msg("template scriptSig/witness differs from draft"));
    }
    Ok(())
}

/// Report exact transaction fields which disagree with the draft. Passthrough
/// data is compared byte-for-byte, without claiming to verify its script.
pub fn audit_transaction(draft: &TxJson, tx: &Transaction) -> Result<Vec<String>> {
    let base = draft.to_transaction()?;
    let mut issues = Vec::new();
    if base.version != tx.version {
        issues.push("version".into());
    }
    if base.lock_time != tx.lock_time {
        issues.push("lockTime".into());
    }
    if base.input.len() != tx.input.len() {
        issues.push("inputs.length".into());
    }
    if base.output.len() != tx.output.len() {
        issues.push("outputs.length".into());
    }
    for (i, (a, b)) in base.output.iter().zip(&tx.output).enumerate() {
        if a.value != b.value {
            issues.push(format!("out[{i}].amount"));
        }
        if a.script_pubkey != b.script_pubkey {
            issues.push(format!("out[{i}].scriptPubKey"));
        }
    }
    for (i, (a, b)) in base.input.iter().zip(&tx.input).enumerate() {
        if a.previous_output != b.previous_output {
            issues.push(format!("in[{i}].outpoint"));
        }
        if a.sequence != b.sequence {
            issues.push(format!("in[{i}].sequence"));
        }
        let input = &draft.input[i];
        let result = if input.has_placeholders() {
            verify_template(draft, tx, i)
        } else if input.has_explicit_unlock() || input.prev_script_pub_key.is_none() {
            if a.script_sig != b.script_sig {
                issues.push(format!("in[{i}].scriptSig"));
            }
            if a.witness != b.witness {
                issues.push(format!("in[{i}].witness"));
            }
            continue;
        } else {
            verify_standard(draft, tx, i, b.script_sig.as_bytes(), &b.witness.to_vec())
        };
        if let Err(e) = result {
            issues.push(format!("in[{i}]: {e}"));
        }
    }
    Ok(issues)
}
