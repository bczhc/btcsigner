//! WIF -> P2WPKH address, no_std + no alloc.
//!
//! base58check decode -> secp256k1 pubkey (k256) -> HASH160 (sha2+ripemd)
//! -> bech32 (BIP173). Everything uses fixed-size buffers / `heapless::String`.

use core::fmt::Write as _;

use heapless::String;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::SecretKey;
use ripemd::Ripemd160;
use sha2::{Digest, Sha256};

const B58: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// Decode a WIF and derive the P2WPKH (bech32) address for its key.
pub fn wif_to_p2wpkh(wif: &[u8]) -> Result<String<64>, &'static str> {
    let (secret, compressed) = decode_wif(wif)?;
    if !compressed {
        return Err("uncompressed WIF (no P2WPKH)");
    }
    let pubkey = pubkey_compressed(&secret)?;
    let h160 = hash160(&pubkey);
    Ok(bech32_encode(b"bc", &h160))
}

/// Derive the P2WPKH address directly from a 32-byte secret key.
pub fn secret_to_p2wpkh(secret: &[u8; 32]) -> Result<String<64>, &'static str> {
    let pubkey = pubkey_compressed(secret)?;
    let h160 = hash160(&pubkey);
    Ok(bech32_encode(b"bc", &h160))
}

fn decode_wif(wif: &[u8]) -> Result<([u8; 32], bool), &'static str> {
    let (raw, len) = b58_decode(wif)?;
    if len != 37 && len != 38 {
        return Err("bad WIF length");
    }
    let data = &raw[..len - 4];
    let checksum = &raw[len - 4..len];
    let dsha = sha256(&sha256(data));
    if &dsha[..4] != checksum {
        return Err("bad WIF checksum");
    }
    if data[0] != 0x80 && data[0] != 0xef {
        return Err("bad WIF version byte");
    }
    let compressed = len == 38 && data[33] == 0x01;
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&data[1..33]);
    Ok((secret, compressed))
}

fn b58_decode(s: &[u8]) -> Result<([u8; 40], usize), &'static str> {
    let mut bytes = [0u8; 40];
    for &c in s {
        let v = B58
            .iter()
            .position(|&b| b == c)
            .ok_or("invalid base58 char")? as u32;
        let mut carry = v;
        for b in bytes.iter_mut().rev() {
            let x = (*b as u32) * 58 + carry;
            *b = x as u8;
            carry = x >> 8;
        }
        if carry != 0 {
            return Err("base58 overflow");
        }
    }

    let leading_ones = s.iter().take_while(|&&c| c == b'1').count();
    let mut start = 0;
    while start < 40 && bytes[start] == 0 {
        start += 1;
    }
    let sig = 40 - start;
    let mut out = [0u8; 40];
    out[leading_ones..leading_ones + sig].copy_from_slice(&bytes[start..]);
    Ok((out, leading_ones + sig))
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let d = Sha256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_slice());
    out
}

fn hash160(data: &[u8]) -> [u8; 20] {
    let sha = Sha256::digest(data);
    let rip = Ripemd160::digest(sha);
    let mut out = [0u8; 20];
    out.copy_from_slice(rip.as_slice());
    out
}

fn pubkey_compressed(secret: &[u8; 32]) -> Result<[u8; 33], &'static str> {
    let sk = SecretKey::from_slice(secret).map_err(|_| "invalid secret key")?;
    let encoded = sk.public_key().to_sec1_point(true);
    let mut out = [0u8; 33];
    out.copy_from_slice(encoded.as_bytes());
    Ok(out)
}

/// bech32 (BIP173, witness v0) encode of a 20-byte program.
fn bech32_encode(hrp: &[u8], program: &[u8; 20]) -> String<64> {
    // convertbits(8 -> 5): 20 bytes -> 32 five-bit groups, no padding.
    let mut data = [0u8; 33];
    data[0] = 0; // witness version 0
    let mut acc = 0u32;
    let mut bits = 0u32;
    let mut di = 1usize;
    for &b in program {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data[di] = ((acc >> bits) & 0x1f) as u8;
            di += 1;
        }
    }

    // hrp_expand(hrp) ++ data
    let mut values = [0u8; 64];
    let mut vi = 0usize;
    for &c in hrp {
        values[vi] = c >> 5;
        vi += 1;
    }
    values[vi] = 0;
    vi += 1;
    for &c in hrp {
        values[vi] = c & 31;
        vi += 1;
    }
    for &d in &data {
        values[vi] = d;
        vi += 1;
    }

    // polymod over (values ++ [0;6]), then ^ 1 (bech32 constant).
    let pm = bech32_polymod(&values[..vi + 6]) ^ 1;

    let mut out: String<64> = String::new();
    let _ = out.write_str(core::str::from_utf8(hrp).unwrap());
    let _ = out.push('1');
    for &d in &data {
        let _ = out.push(BECH32[d as usize] as char);
    }
    for i in 0..6 {
        let c = ((pm >> (5 * (5 - i))) & 0x1f) as u8;
        let _ = out.push(BECH32[c as usize] as char);
    }
    out
}

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk = 1u32;
    for &v in values {
        let top = chk >> 25;
        chk = (chk & 0x1ffffff) << 5 ^ (v as u32);
        for i in 0..5 {
            if (top >> i) & 1 == 1 {
                chk ^= GEN[i];
            }
        }
    }
    chk
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_wif() {
        let wif = b"KwFfNUhSDaASSAwtG7ssQM1uVX8RgX5GHWnnLfhfiQDigjioWXHH";
        let addr = wif_to_p2wpkh(wif).unwrap();
        assert_eq!(addr.as_str(), "bc1q0xcqpzrky6eff2g52qdye53xkk9jxkvrh6yhyw");
    }
}
