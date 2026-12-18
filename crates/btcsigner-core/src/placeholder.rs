//! Signature placeholder (`@sig:...`) parsing and symbolic ECDSA sighash helpers (`no_std + alloc`).
//!
//! Supported placeholder syntax in `witness` or `scriptSigItems`:
//! - `@sig:<pubkey_hex>` — sign with the key matching `<pubkey_hex>`, inheriting the input's sighash (default `all`)
//! - `@sig:<pubkey_hex>:<sighash>` — override sighash symbolically (`all`, `none`, `single`, `allacp`, `noneacp`, `singleacp`)
//! - Optional `:cs=<offset>` — byte offset into `scriptCode` after `OP_CODESEPARATOR` (rarely needed)

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use bitcoin::secp256k1::PublicKey as SecpPublicKey;
use bitcoin::EcdsaSighashType;

use crate::error::{Error, Result};
use crate::hex_util::{encode_hex, parse_hex};

pub const SIG_PLACEHOLDER_PREFIX: &str = "@sig:";

/// Parsed `@sig:...` placeholder item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigPlaceholder {
    /// Raw public key bytes (33-byte compressed or 65-byte uncompressed).
    pub pubkey_bytes: Vec<u8>,
    /// Canonical lowercase hex of `pubkey_bytes`.
    pub pubkey_hex: String,
    /// Explicit per-slot ECDSA sighash override (`None` => inherit input sighash / `ALL`).
    pub sighash: Option<EcdsaSighashType>,
    /// Optional byte offset into `scriptCode` (for scripts using `OP_CODESEPARATOR`).
    pub codesep: Option<usize>,
}

/// Returns `true` if `item` is a `@sig:...` placeholder.
pub fn is_sig_placeholder(item: &str) -> bool {
    let t = item.trim();
    t.len() >= SIG_PLACEHOLDER_PREFIX.len()
        && t[..SIG_PLACEHOLDER_PREFIX.len()].eq_ignore_ascii_case(SIG_PLACEHOLDER_PREFIX)
}

/// Canonical symbolic name for an ECDSA sighash type (used inside `@sig:` placeholders).
pub fn ecdsa_sighash_symbol(sh: EcdsaSighashType) -> &'static str {
    match sh {
        EcdsaSighashType::All => "all",
        EcdsaSighashType::None => "none",
        EcdsaSighashType::Single => "single",
        EcdsaSighashType::AllPlusAnyoneCanPay => "allacp",
        EcdsaSighashType::NonePlusAnyoneCanPay => "noneacp",
        EcdsaSighashType::SinglePlusAnyoneCanPay => "singleacp",
    }
}

/// Canonical symbolic name for a consensus sighash code (`0x00`..`0x83`).
pub fn sighash_code_symbol(code: u32) -> &'static str {
    match code {
        0x00 => "default",
        0x01 => "all",
        0x02 => "none",
        0x03 => "single",
        0x81 => "allacp",
        0x82 => "noneacp",
        0x83 => "singleacp",
        _ => "?",
    }
}

/// Parse a symbolic ECDSA sighash name (case-insensitive).
///
/// Canonical forms: `all`, `none`, `single`, `allacp`, `noneacp`, `singleacp`.
/// Also accepts `_acp` / `|acp` / `+acp` variants for convenience.
pub fn parse_ecdsa_sighash_symbol(s: &str) -> Result<EcdsaSighashType> {
    let lower = s.trim().to_ascii_lowercase();
    match lower.as_str() {
        "all" => Ok(EcdsaSighashType::All),
        "none" => Ok(EcdsaSighashType::None),
        "single" => Ok(EcdsaSighashType::Single),
        "allacp" | "all_acp" | "all|acp" | "all+acp" => Ok(EcdsaSighashType::AllPlusAnyoneCanPay),
        "noneacp" | "none_acp" | "none|acp" | "none+acp" => {
            Ok(EcdsaSighashType::NonePlusAnyoneCanPay)
        }
        "singleacp" | "single_acp" | "single|acp" | "single+acp" => {
            Ok(EcdsaSighashType::SinglePlusAnyoneCanPay)
        }
        "default" => Err(Error::msg(
            "sighash \"default\" (0x00) is only valid for P2TR key-path, not @sig placeholders",
        )),
        _ => Err(Error::owned(format!(
            "unsupported sighash symbol \"{s}\" (allowed: all, none, single, allacp, noneacp, singleacp)"
        ))),
    }
}

/// Parse a sighash value given either symbolically (`default`, `all`, `none`, `single`,
/// `allacp`, `noneacp`, `singleacp`), as `0x` hex, or as decimal.
pub fn parse_sighash_code_or_symbol(raw: &str) -> Result<u32> {
    let s = raw.trim();
    let lower = s.to_ascii_lowercase();
    match lower.as_str() {
        "default" => return Ok(0x00),
        "all" => return Ok(0x01),
        "none" => return Ok(0x02),
        "single" => return Ok(0x03),
        "allacp" | "all_acp" | "all|acp" | "all+acp" => return Ok(0x81),
        "noneacp" | "none_acp" | "none|acp" | "none+acp" => return Ok(0x82),
        "singleacp" | "single_acp" | "single|acp" | "single+acp" => return Ok(0x83),
        _ => {}
    }
    let code = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
            .map_err(|_| Error::owned(format!("invalid sighash hex \"{s}\"")))?
    } else {
        s.parse::<u32>()
            .map_err(|_| Error::owned(format!("invalid sighash \"{s}\" (use all/none/single/allacp/noneacp/singleacp/default or 0x hex)")))?
    };
    crate::sign::parse_sighash_code(code)
}

/// Parse a `@sig:<pubkey_hex>[:<sighash>][:cs=<offset>]` placeholder.
pub fn parse_sig_placeholder(raw: &str) -> Result<SigPlaceholder> {
    let trimmed = raw.trim();
    if !is_sig_placeholder(trimmed) {
        return Err(Error::msg("not a @sig: placeholder"));
    }
    let body = &trimmed[SIG_PLACEHOLDER_PREFIX.len()..];
    let mut parts = body.split(':');
    let pk_part = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::msg("@sig placeholder missing public key hex"))?;

    let pubkey_bytes = parse_hex(pk_part)
        .map_err(|_| Error::owned(format!("@sig placeholder has invalid pubkey hex \"{pk_part}\"")))?;
    if !((pubkey_bytes.len() == 33 && matches!(pubkey_bytes[0], 0x02 | 0x03))
        || (pubkey_bytes.len() == 65 && pubkey_bytes[0] == 0x04))
    {
        return Err(Error::owned(format!(
            "@sig placeholder pubkey must be 33-byte compressed (02/03...) or 65-byte uncompressed (04...), got {} bytes",
            pubkey_bytes.len()
        )));
    }
    // Validate point is on secp256k1 (uses no Secp256k1 verification table).
    SecpPublicKey::from_slice(&pubkey_bytes)
        .map_err(|_| Error::msg("@sig placeholder contains an invalid secp256k1 public key"))?;

    let mut sighash: Option<EcdsaSighashType> = None;
    let mut codesep: Option<usize> = None;

    for part in parts {
        let p = part.trim();
        if p.is_empty() {
            return Err(Error::msg("@sig placeholder has empty trailing segment"));
        }
        if p.len() >= 3 && p[..3].eq_ignore_ascii_case("cs=") {
            if codesep.is_some() {
                return Err(Error::msg("@sig placeholder specifies cs= more than once"));
            }
            let off: usize = p[3..]
                .parse()
                .map_err(|_| Error::owned(format!("invalid @sig codeseparator offset \"{p}\"")))?;
            codesep = Some(off);
        } else {
            if sighash.is_some() {
                return Err(Error::msg("@sig placeholder specifies sighash more than once"));
            }
            sighash = Some(parse_ecdsa_sighash_symbol(p)?);
        }
    }

    Ok(SigPlaceholder {
        pubkey_hex: encode_hex(&pubkey_bytes),
        pubkey_bytes,
        sighash,
        codesep,
    })
}

/// Format a canonical `@sig:...` placeholder string.
pub fn format_sig_placeholder(
    pubkey_hex: &str,
    sighash: Option<EcdsaSighashType>,
    codesep: Option<usize>,
) -> String {
    let mut out = format!("@sig:{}", pubkey_hex.trim().to_ascii_lowercase());
    if let Some(sh) = sighash {
        out.push(':');
        out.push_str(ecdsa_sighash_symbol(sh));
    }
    if let Some(cs) = codesep {
        out.push_str(&format!(":cs={cs}"));
    }
    out
}
