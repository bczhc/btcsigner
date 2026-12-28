//! Strict Rust-`bitcoin` (`ScriptBuf::builder`) script compiler & bidirectional text/step codec.
//!
//! Mirrors `bitcoin::script::Builder` directly:
//! - `push_opcode` -> `Builder::push_opcode(op)`
//! - `push_slice_hex` -> `Builder::push_slice(bytes)`
//! - `push_slice_utf8` -> `Builder::push_slice(text.as_bytes())`
//! - `push_int` -> `Builder::push_int(n)` (minimal CScriptNum encoding)

use bitcoin::opcodes::Opcode;
use bitcoin::script::{Builder, PushBytesBuf};
use bitcoin::{Network, ScriptBuf};
use btcsigner_core::script::{script_to_p2sh, script_to_p2wsh};
use btcsigner_core::{encode_hex, parse_hex};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy)]
struct OpcodeEntry {
    name: &'static str,
    byte: u8,
    aliases: &'static [&'static str],
}

/// Authoritative list of standalone Bitcoin Script opcodes (excluding raw push-length
/// prefixes `0x01..=0x4e`, which are emitted strictly via `push_slice`).
const OPCODES: &[OpcodeEntry] = &[
    // Constants
    OpcodeEntry { name: "OP_0", byte: 0x00, aliases: &["OP_FALSE", "OP_PUSHBYTES_0"] },
    OpcodeEntry { name: "OP_1NEGATE", byte: 0x4f, aliases: &["OP_PUSHNUM_NEG1"] },
    OpcodeEntry { name: "OP_RESERVED", byte: 0x50, aliases: &[] },
    OpcodeEntry { name: "OP_1", byte: 0x51, aliases: &["OP_TRUE", "OP_PUSHNUM_1"] },
    OpcodeEntry { name: "OP_2", byte: 0x52, aliases: &["OP_PUSHNUM_2"] },
    OpcodeEntry { name: "OP_3", byte: 0x53, aliases: &["OP_PUSHNUM_3"] },
    OpcodeEntry { name: "OP_4", byte: 0x54, aliases: &["OP_PUSHNUM_4"] },
    OpcodeEntry { name: "OP_5", byte: 0x55, aliases: &["OP_PUSHNUM_5"] },
    OpcodeEntry { name: "OP_6", byte: 0x56, aliases: &["OP_PUSHNUM_6"] },
    OpcodeEntry { name: "OP_7", byte: 0x57, aliases: &["OP_PUSHNUM_7"] },
    OpcodeEntry { name: "OP_8", byte: 0x58, aliases: &["OP_PUSHNUM_8"] },
    OpcodeEntry { name: "OP_9", byte: 0x59, aliases: &["OP_PUSHNUM_9"] },
    OpcodeEntry { name: "OP_10", byte: 0x5a, aliases: &["OP_PUSHNUM_10"] },
    OpcodeEntry { name: "OP_11", byte: 0x5b, aliases: &["OP_PUSHNUM_11"] },
    OpcodeEntry { name: "OP_12", byte: 0x5c, aliases: &["OP_PUSHNUM_12"] },
    OpcodeEntry { name: "OP_13", byte: 0x5d, aliases: &["OP_PUSHNUM_13"] },
    OpcodeEntry { name: "OP_14", byte: 0x5e, aliases: &["OP_PUSHNUM_14"] },
    OpcodeEntry { name: "OP_15", byte: 0x5f, aliases: &["OP_PUSHNUM_15"] },
    OpcodeEntry { name: "OP_16", byte: 0x60, aliases: &["OP_PUSHNUM_16"] },
    // Flow control
    OpcodeEntry { name: "OP_NOP", byte: 0x61, aliases: &[] },
    OpcodeEntry { name: "OP_VER", byte: 0x62, aliases: &[] },
    OpcodeEntry { name: "OP_IF", byte: 0x63, aliases: &[] },
    OpcodeEntry { name: "OP_NOTIF", byte: 0x64, aliases: &[] },
    OpcodeEntry { name: "OP_VERIF", byte: 0x65, aliases: &[] },
    OpcodeEntry { name: "OP_VERNOTIF", byte: 0x66, aliases: &[] },
    OpcodeEntry { name: "OP_ELSE", byte: 0x67, aliases: &[] },
    OpcodeEntry { name: "OP_ENDIF", byte: 0x68, aliases: &[] },
    OpcodeEntry { name: "OP_VERIFY", byte: 0x69, aliases: &[] },
    OpcodeEntry { name: "OP_RETURN", byte: 0x6a, aliases: &[] },
    // Stack
    OpcodeEntry { name: "OP_TOALTSTACK", byte: 0x6b, aliases: &[] },
    OpcodeEntry { name: "OP_FROMALTSTACK", byte: 0x6c, aliases: &[] },
    OpcodeEntry { name: "OP_2DROP", byte: 0x6d, aliases: &[] },
    OpcodeEntry { name: "OP_2DUP", byte: 0x6e, aliases: &[] },
    OpcodeEntry { name: "OP_3DUP", byte: 0x6f, aliases: &[] },
    OpcodeEntry { name: "OP_2OVER", byte: 0x70, aliases: &[] },
    OpcodeEntry { name: "OP_2ROT", byte: 0x71, aliases: &[] },
    OpcodeEntry { name: "OP_2SWAP", byte: 0x72, aliases: &[] },
    OpcodeEntry { name: "OP_IFDUP", byte: 0x73, aliases: &[] },
    OpcodeEntry { name: "OP_DEPTH", byte: 0x74, aliases: &[] },
    OpcodeEntry { name: "OP_DROP", byte: 0x75, aliases: &[] },
    OpcodeEntry { name: "OP_DUP", byte: 0x76, aliases: &[] },
    OpcodeEntry { name: "OP_NIP", byte: 0x77, aliases: &[] },
    OpcodeEntry { name: "OP_OVER", byte: 0x78, aliases: &[] },
    OpcodeEntry { name: "OP_PICK", byte: 0x79, aliases: &[] },
    OpcodeEntry { name: "OP_ROLL", byte: 0x7a, aliases: &[] },
    OpcodeEntry { name: "OP_ROT", byte: 0x7b, aliases: &[] },
    OpcodeEntry { name: "OP_SWAP", byte: 0x7c, aliases: &[] },
    OpcodeEntry { name: "OP_TUCK", byte: 0x7d, aliases: &[] },
    // Splice & bitwise
    OpcodeEntry { name: "OP_CAT", byte: 0x7e, aliases: &[] },
    OpcodeEntry { name: "OP_SUBSTR", byte: 0x7f, aliases: &[] },
    OpcodeEntry { name: "OP_LEFT", byte: 0x80, aliases: &[] },
    OpcodeEntry { name: "OP_RIGHT", byte: 0x81, aliases: &[] },
    OpcodeEntry { name: "OP_SIZE", byte: 0x82, aliases: &[] },
    OpcodeEntry { name: "OP_INVERT", byte: 0x83, aliases: &[] },
    OpcodeEntry { name: "OP_AND", byte: 0x84, aliases: &[] },
    OpcodeEntry { name: "OP_OR", byte: 0x85, aliases: &[] },
    OpcodeEntry { name: "OP_XOR", byte: 0x86, aliases: &[] },
    OpcodeEntry { name: "OP_EQUAL", byte: 0x87, aliases: &[] },
    OpcodeEntry { name: "OP_EQUALVERIFY", byte: 0x88, aliases: &[] },
    OpcodeEntry { name: "OP_RESERVED1", byte: 0x89, aliases: &[] },
    OpcodeEntry { name: "OP_RESERVED2", byte: 0x8a, aliases: &[] },
    // Arithmetic
    OpcodeEntry { name: "OP_1ADD", byte: 0x8b, aliases: &[] },
    OpcodeEntry { name: "OP_1SUB", byte: 0x8c, aliases: &[] },
    OpcodeEntry { name: "OP_2MUL", byte: 0x8d, aliases: &[] },
    OpcodeEntry { name: "OP_2DIV", byte: 0x8e, aliases: &[] },
    OpcodeEntry { name: "OP_NEGATE", byte: 0x8f, aliases: &[] },
    OpcodeEntry { name: "OP_ABS", byte: 0x90, aliases: &[] },
    OpcodeEntry { name: "OP_NOT", byte: 0x91, aliases: &[] },
    OpcodeEntry { name: "OP_0NOTEQUAL", byte: 0x92, aliases: &[] },
    OpcodeEntry { name: "OP_ADD", byte: 0x93, aliases: &[] },
    OpcodeEntry { name: "OP_SUB", byte: 0x94, aliases: &[] },
    OpcodeEntry { name: "OP_MUL", byte: 0x95, aliases: &[] },
    OpcodeEntry { name: "OP_DIV", byte: 0x96, aliases: &[] },
    OpcodeEntry { name: "OP_MOD", byte: 0x97, aliases: &[] },
    OpcodeEntry { name: "OP_LSHIFT", byte: 0x98, aliases: &[] },
    OpcodeEntry { name: "OP_RSHIFT", byte: 0x99, aliases: &[] },
    OpcodeEntry { name: "OP_BOOLAND", byte: 0x9a, aliases: &[] },
    OpcodeEntry { name: "OP_BOOLOR", byte: 0x9b, aliases: &[] },
    OpcodeEntry { name: "OP_NUMEQUAL", byte: 0x9c, aliases: &[] },
    OpcodeEntry { name: "OP_NUMEQUALVERIFY", byte: 0x9d, aliases: &[] },
    OpcodeEntry { name: "OP_NUMNOTEQUAL", byte: 0x9e, aliases: &[] },
    OpcodeEntry { name: "OP_LESSTHAN", byte: 0x9f, aliases: &[] },
    OpcodeEntry { name: "OP_GREATERTHAN", byte: 0xa0, aliases: &[] },
    OpcodeEntry { name: "OP_LESSTHANOREQUAL", byte: 0xa1, aliases: &[] },
    OpcodeEntry { name: "OP_GREATERTHANOREQUAL", byte: 0xa2, aliases: &[] },
    OpcodeEntry { name: "OP_MIN", byte: 0xa3, aliases: &[] },
    OpcodeEntry { name: "OP_MAX", byte: 0xa4, aliases: &[] },
    OpcodeEntry { name: "OP_WITHIN", byte: 0xa5, aliases: &[] },
    // Crypto
    OpcodeEntry { name: "OP_RIPEMD160", byte: 0xa6, aliases: &[] },
    OpcodeEntry { name: "OP_SHA1", byte: 0xa7, aliases: &[] },
    OpcodeEntry { name: "OP_SHA256", byte: 0xa8, aliases: &[] },
    OpcodeEntry { name: "OP_HASH160", byte: 0xa9, aliases: &[] },
    OpcodeEntry { name: "OP_HASH256", byte: 0xaa, aliases: &[] },
    OpcodeEntry { name: "OP_CODESEPARATOR", byte: 0xab, aliases: &[] },
    OpcodeEntry { name: "OP_CHECKSIG", byte: 0xac, aliases: &[] },
    OpcodeEntry { name: "OP_CHECKSIGVERIFY", byte: 0xad, aliases: &[] },
    OpcodeEntry { name: "OP_CHECKMULTISIG", byte: 0xae, aliases: &[] },
    OpcodeEntry { name: "OP_CHECKMULTISIGVERIFY", byte: 0xaf, aliases: &[] },
    // Locktime & NOPs
    OpcodeEntry { name: "OP_NOP1", byte: 0xb0, aliases: &[] },
    OpcodeEntry {
        name: "OP_CHECKLOCKTIMEVERIFY",
        byte: 0xb1,
        aliases: &["OP_CLTV", "OP_NOP2"],
    },
    OpcodeEntry {
        name: "OP_CHECKSEQUENCEVERIFY",
        byte: 0xb2,
        aliases: &["OP_CSV", "OP_NOP3"],
    },
    OpcodeEntry { name: "OP_NOP4", byte: 0xb3, aliases: &[] },
    OpcodeEntry { name: "OP_NOP5", byte: 0xb4, aliases: &[] },
    OpcodeEntry { name: "OP_NOP6", byte: 0xb5, aliases: &[] },
    OpcodeEntry { name: "OP_NOP7", byte: 0xb6, aliases: &[] },
    OpcodeEntry { name: "OP_NOP8", byte: 0xb7, aliases: &[] },
    OpcodeEntry { name: "OP_NOP9", byte: 0xb8, aliases: &[] },
    OpcodeEntry { name: "OP_NOP10", byte: 0xb9, aliases: &[] },
    OpcodeEntry { name: "OP_CHECKSIGADD", byte: 0xba, aliases: &[] },
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OpcodeInfo {
    pub name: &'static str,
    pub byte: u8,
    pub hex: String,
    pub aliases: &'static [&'static str],
}

pub fn list_opcodes() -> Vec<OpcodeInfo> {
    OPCODES
        .iter()
        .map(|e| OpcodeInfo {
            name: e.name,
            byte: e.byte,
            hex: format!("0x{:02x}", e.byte),
            aliases: e.aliases,
        })
        .collect()
}

pub fn resolve_opcode(raw: &str) -> Result<(Opcode, &'static str, u8), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("opcode 不能为空".to_string());
    }
    let upper = trimmed.to_ascii_uppercase();
    let with_prefix = if upper.starts_with("OP_") {
        upper.clone()
    } else {
        format!("OP_{upper}")
    };

    for entry in OPCODES {
        if entry.name == with_prefix || entry.aliases.iter().any(|&a| a == with_prefix) {
            return Ok((Opcode::from(entry.byte), entry.name, entry.byte));
        }
    }
    Err(format!("未知 opcode: {trimmed}"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ScriptStep {
    PushOpcode { opcode: String },
    PushSliceHex { hex: String },
    PushSliceUtf8 { text: String },
    PushInt { value: i64 },
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BuiltScriptResult {
    pub script_hex: String,
    pub byte_len: usize,
    pub asm: String,
    pub step_bytes: Vec<String>,
    pub p2sh_address: Option<String>,
    pub p2sh_script_pub_key: Option<String>,
    pub p2sh_exceeds_520: bool,
    pub p2wsh_address: Option<String>,
    pub p2wsh_script_pub_key: Option<String>,
    pub p2wsh_exceeds_3600: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedTextResult {
    pub steps: Vec<ScriptStep>,
    pub built: BuiltScriptResult,
}

/// Format a list of `ScriptStep` into canonical, unambiguous line-per-step text syntax:
/// - `PushOpcode` -> `OP_DUP`
/// - `PushSliceHex` -> `<02abcd...>`
/// - `PushSliceUtf8` -> `"hello"`
/// - `PushInt` -> `144`
pub fn format_steps_to_text(steps: &[ScriptStep]) -> String {
    let mut lines = Vec::with_capacity(steps.len());
    for step in steps {
        match step {
            ScriptStep::PushOpcode { opcode } => {
                let s = opcode.trim();
                if let Ok((_, canonical, _)) = resolve_opcode(s) {
                    lines.push(canonical.to_string());
                } else {
                    lines.push(s.to_string());
                }
            }
            ScriptStep::PushSliceHex { hex } => {
                let clean: String = hex
                    .trim()
                    .strip_prefix("0x")
                    .or_else(|| hex.trim().strip_prefix("0X"))
                    .unwrap_or(hex.trim())
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect::<String>()
                    .to_ascii_lowercase();
                lines.push(format!("<{clean}>"));
            }
            ScriptStep::PushSliceUtf8 { text } => {
                lines.push(escape_quoted_utf8(text));
            }
            ScriptStep::PushInt { value } => {
                lines.push(value.to_string());
            }
        }
    }
    lines.join("\n")
}

fn escape_quoted_utf8(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Parse unambiguous script DSL text into `Vec<ScriptStep>`.
///
/// Grammar (whitespace / newline separated; `#` and `//` line comments allowed):
/// - `OP_<NAME>` (case-insensitive) -> `PushOpcode`
/// - `<hex>` or `0x<hex>` -> `PushSliceHex`
/// - `"utf8"` (with `\"`, `\\`, `\n`, `\r`, `\t`) -> `PushSliceUtf8`
/// - signed decimal integer (`0`, `144`, `-1`) -> `PushInt`
pub fn parse_script_text(input: &str) -> Result<Vec<ScriptStep>, String> {
    let mut steps = Vec::new();
    let chars: Vec<char> = input.chars().collect();
    let len = chars.len();
    let mut i = 0usize;
    let mut line = 1usize;

    while i < len {
        let c = chars[i];
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // Comments: `# ...` or `// ...`
        if c == '#' || (c == '/' && i + 1 < len && chars[i + 1] == '/') {
            while i < len && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        // `<hex>` -> PushSliceHex
        if c == '<' {
            let start_line = line;
            i += 1;
            let mut inner = String::new();
            let mut closed = false;
            while i < len {
                let ch = chars[i];
                if ch == '>' {
                    closed = true;
                    i += 1;
                    break;
                }
                if ch == '\n' {
                    line += 1;
                }
                if !ch.is_whitespace() {
                    inner.push(ch);
                }
                i += 1;
            }
            if !closed {
                return Err(format!("第 {start_line} 行: `<...>` 缺少闭合 `>`"));
            }
            let hex_clean = inner
                .strip_prefix("0x")
                .or_else(|| inner.strip_prefix("0X"))
                .unwrap_or(&inner);
            parse_hex(hex_clean)
                .map_err(|e| format!("第 {start_line} 行: `<{inner}>` 无效 hex ({e})"))?;
            steps.push(ScriptStep::PushSliceHex {
                hex: hex_clean.to_ascii_lowercase(),
            });
            continue;
        }
        // `"utf8"` -> PushSliceUtf8
        if c == '"' {
            let start_line = line;
            i += 1;
            let mut text = String::new();
            let mut closed = false;
            while i < len {
                let ch = chars[i];
                if ch == '\\' {
                    i += 1;
                    if i >= len {
                        return Err(format!("第 {start_line} 行: 字符串转义未闭合"));
                    }
                    match chars[i] {
                        '\\' => text.push('\\'),
                        '"' => text.push('"'),
                        'n' => text.push('\n'),
                        'r' => text.push('\r'),
                        't' => text.push('\t'),
                        other => {
                            return Err(format!("第 {start_line} 行: 不支持的转义序列 `\\{other}`"));
                        }
                    }
                    i += 1;
                    continue;
                }
                if ch == '"' {
                    closed = true;
                    i += 1;
                    break;
                }
                if ch == '\n' {
                    line += 1;
                }
                text.push(ch);
                i += 1;
            }
            if !closed {
                return Err(format!("第 {start_line} 行: 字符串缺少闭合 `\"`"));
            }
            steps.push(ScriptStep::PushSliceUtf8 { text });
            continue;
        }

        // Bare token until whitespace or comment / delimiter
        let token_line = line;
        let start = i;
        while i < len {
            let ch = chars[i];
            if ch.is_whitespace() || ch == '#' || ch == '<' || ch == '"' {
                break;
            }
            if ch == '/' && i + 1 < len && chars[i + 1] == '/' {
                break;
            }
            i += 1;
        }
        let token: String = chars[start..i].iter().collect();

        // `0x<hex>` -> PushSliceHex
        if let Some(hex_body) = token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
        {
            parse_hex(hex_body)
                .map_err(|e| format!("第 {token_line} 行: `{token}` 无效 hex ({e})"))?;
            steps.push(ScriptStep::PushSliceHex {
                hex: hex_body.to_ascii_lowercase(),
            });
            continue;
        }

        // `OP_*` -> PushOpcode
        if token.get(..3).is_some_and(|s| s.eq_ignore_ascii_case("OP_")) {
            let (_, canonical, _) = resolve_opcode(&token)
                .map_err(|e| format!("第 {token_line} 行: {e}"))?;
            steps.push(ScriptStep::PushOpcode {
                opcode: canonical.to_string(),
            });
            continue;
        }

        // Signed decimal integer -> PushInt
        let is_int = {
            let s = token.strip_prefix('-').or_else(|| token.strip_prefix('+')).unwrap_or(&token);
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
        };
        if is_int {
            let value = token
                .parse::<i64>()
                .map_err(|e| format!("第 {token_line} 行: 整数 `{token}` 越界 ({e})"))?;
            steps.push(ScriptStep::PushInt { value });
            continue;
        }

        return Err(format!(
            "第 {token_line} 行: 无法识别的 token `{token}`（Opcode 需用 OP_...，Hex 需用 <hex> 或 0x...，文本需用 \"...\"，整数直接写十进制）"
        ));
    }

    Ok(steps)
}

/// Compile `steps` using `bitcoin::script::Builder` directly and derive P2SH / P2WSH addresses.
pub fn compile_steps(steps: &[ScriptStep], network: Network) -> Result<BuiltScriptResult, String> {
    let mut builder = Builder::new();
    let mut step_bytes = Vec::with_capacity(steps.len());

    for (idx, step) in steps.iter().enumerate() {
        let step_num = idx + 1;
        let single_builder = match step {
            ScriptStep::PushOpcode { opcode } => {
                let (op, _, _) =
                    resolve_opcode(opcode).map_err(|e| format!("第 {step_num} 条: {e}"))?;
                builder = builder.push_opcode(op);
                Builder::new().push_opcode(op)
            }
            ScriptStep::PushSliceHex { hex } => {
                let trimmed = hex.trim();
                let body = trimmed
                    .strip_prefix("0x")
                    .or_else(|| trimmed.strip_prefix("0X"))
                    .unwrap_or(trimmed);
                let bytes = parse_hex(body)
                    .map_err(|e| format!("第 {step_num} 条 push_slice(hex): {e}"))?;
                let pb = PushBytesBuf::try_from(bytes)
                    .map_err(|e| format!("第 {step_num} 条 push_slice(hex): 数据过长 ({e})"))?;
                builder = builder.push_slice(pb.as_push_bytes());
                Builder::new().push_slice(pb.as_push_bytes())
            }
            ScriptStep::PushSliceUtf8 { text } => {
                let pb = PushBytesBuf::try_from(text.as_bytes().to_vec())
                    .map_err(|e| format!("第 {step_num} 条 push_slice(UTF-8): 数据过长 ({e})"))?;
                builder = builder.push_slice(pb.as_push_bytes());
                Builder::new().push_slice(pb.as_push_bytes())
            }
            ScriptStep::PushInt { value } => {
                builder = builder.push_int(*value);
                Builder::new().push_int(*value)
            }
        };
        step_bytes.push(encode_hex(single_builder.into_script().as_bytes()));
    }

    let script: ScriptBuf = builder.into_script();
    let byte_len = script.len();
    let script_hex = encode_hex(script.as_bytes());
    let asm = script.to_asm_string();

    if byte_len == 0 {
        return Ok(BuiltScriptResult {
            script_hex,
            byte_len,
            asm,
            step_bytes,
            p2sh_address: None,
            p2sh_script_pub_key: None,
            p2sh_exceeds_520: false,
            p2wsh_address: None,
            p2wsh_script_pub_key: None,
            p2wsh_exceeds_3600: false,
        });
    }

    let (p2sh_spk, p2sh_addr) =
        script_to_p2sh(script.as_script(), network).map_err(|e| e.to_string())?;
    let (p2wsh_spk, p2wsh_addr) =
        script_to_p2wsh(script.as_script(), network).map_err(|e| e.to_string())?;

    Ok(BuiltScriptResult {
        script_hex,
        byte_len,
        asm,
        step_bytes,
        p2sh_address: Some(p2sh_addr),
        p2sh_script_pub_key: Some(encode_hex(p2sh_spk.as_bytes())),
        p2sh_exceeds_520: byte_len > 520,
        p2wsh_address: Some(p2wsh_addr),
        p2wsh_script_pub_key: Some(encode_hex(p2wsh_spk.as_bytes())),
        p2wsh_exceeds_3600: byte_len > 3600,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_push_slice_vs_push_int() {
        // Builder::push_slice([0x01]) emits 0x01 0x01 (OP_PUSHBYTES_1 01), NOT OP_1 (0x51).
        // Builder::push_int(1) emits 0x51 (OP_1).
        // Builder::push_opcode(OP_1) emits 0x51 (OP_1).
        let steps = vec![
            ScriptStep::PushSliceHex { hex: "01".to_string() },
            ScriptStep::PushInt { value: 1 },
            ScriptStep::PushOpcode { opcode: "OP_1".to_string() },
            ScriptStep::PushInt { value: 144 },
            ScriptStep::PushOpcode { opcode: "OP_CSV".to_string() },
            ScriptStep::PushOpcode { opcode: "OP_DROP".to_string() },
            ScriptStep::PushSliceUtf8 { text: "hi".to_string() },
        ];
        let res = compile_steps(&steps, Network::Bitcoin).unwrap();
        assert_eq!(res.step_bytes[0], "0101");
        assert_eq!(res.step_bytes[1], "51");
        assert_eq!(res.step_bytes[2], "51");
        assert_eq!(res.step_bytes[3], "029000");
        assert_eq!(res.step_bytes[4], "b2");
        assert_eq!(res.step_bytes[5], "75");
        assert_eq!(res.step_bytes[6], "026869");
        assert_eq!(res.script_hex, "01015151029000b275026869");
    }

    #[test]
    fn text_and_steps_roundtrip_losslessly() {
        let src = r#"
            # 2-of-2 multisig + CSV example
            144
            OP_CSV
            OP_DROP
            OP_2
            <0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798>
            0x02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5
            OP_2
            OP_CHECKMULTISIG // inline comment
            "a \"quoted\" line\n"
            <>
            -1
        "#;
        let steps = parse_script_text(src).unwrap();
        assert_eq!(steps.len(), 11);
        assert_eq!(steps[1], ScriptStep::PushOpcode { opcode: "OP_CHECKSEQUENCEVERIFY".to_string() });
        assert_eq!(steps[8], ScriptStep::PushSliceUtf8 { text: "a \"quoted\" line\n".to_string() });
        assert_eq!(steps[9], ScriptStep::PushSliceHex { hex: "".to_string() });
        assert_eq!(steps[10], ScriptStep::PushInt { value: -1 });

        let formatted = format_steps_to_text(&steps);
        let reparsed = parse_script_text(&formatted).unwrap();
        assert_eq!(steps, reparsed);

        let r1 = compile_steps(&steps, Network::Bitcoin).unwrap();
        let r2 = compile_steps(&reparsed, Network::Bitcoin).unwrap();
        assert_eq!(r1.script_hex, r2.script_hex);
        assert!(r1.p2sh_address.unwrap().starts_with('3'));
        assert!(r1.p2wsh_address.unwrap().starts_with("bc1q"));
    }

    #[test]
    fn pushdata1_and_pushdata2_match_rust_bitcoin() {
        let data76 = "aa".repeat(76);
        let steps = vec![ScriptStep::PushSliceHex { hex: data76.clone() }];
        let res = compile_steps(&steps, Network::Bitcoin).unwrap();
        assert_eq!(res.script_hex, format!("4c4c{data76}"));

        let data256 = "bb".repeat(256);
        let steps2 = vec![ScriptStep::PushSliceHex { hex: data256.clone() }];
        let res2 = compile_steps(&steps2, Network::Bitcoin).unwrap();
        assert_eq!(res2.script_hex, format!("4d0001{data256}"));
    }

    #[test]
    fn rejects_ambiguous_bare_hex_in_text_mode() {
        assert!(parse_script_text("a中").is_err());
        let err = parse_script_text("deadbeef").unwrap_err();
        assert!(err.contains("无法识别"));
    }
}
