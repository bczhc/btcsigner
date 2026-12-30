//! BIP32 hierarchical deterministic key derivation (private keys only).

use bitcoin::secp256k1::{PublicKey, Scalar, Secp256k1, SecretKey};
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;

use crate::{anyhow, Result};

type HmacSha512 = Hmac<Sha512>;

/// Bit set for hardened (private) derivation, e.g. `84' = 84 + HARDENED`.
pub const HARDENED: u32 = 0x8000_0000;

pub struct ExtendedKey {
    pub secret: SecretKey,
    pub chain_code: [u8; 32],
}

/// Full BIP32 master-key material: `HMAC-SHA512("Bitcoin seed", seed)`.
/// The first 32 bytes are the master private key, the last 32 the chain code.
pub fn master_key_material(seed: &[u8]) -> [u8; 64] {
    hmac_sha512(b"Bitcoin seed", seed)
}

/// Derive the BIP32 master private key from a BIP39 seed
/// (the first 32 bytes of [`master_key_material`]).
pub fn master_key(seed: &[u8]) -> Result<SecretKey> {
    let i = master_key_material(seed);
    SecretKey::from_slice(&i[..32]).map_err(|_| anyhow!("invalid master key (IL out of range)"))
}

/// Derive the BIP32 master extended key (private key + chain code).
pub fn master_extended(seed: &[u8]) -> Result<ExtendedKey> {
    let i = master_key_material(seed);
    let secret =
        SecretKey::from_slice(&i[..32]).map_err(|_| anyhow!("invalid master key (IL out of range)"))?;
    let mut chain_code = [0u8; 32];
    chain_code.copy_from_slice(&i[32..]);
    Ok(ExtendedKey { secret, chain_code })
}

/// Derive a private child key: CKDpriv((k, c), index).
pub fn ckd_priv(key: &ExtendedKey, index: u32) -> Result<ExtendedKey> {
    let data: [u8; 37] = if index >= HARDENED {
        let mut d = [0u8; 37];
        d[1..33].copy_from_slice(&key.secret.secret_bytes());
        d[33..].copy_from_slice(&index.to_be_bytes());
        d
    } else {
        let secp = Secp256k1::signing_only();
        let pubkey = PublicKey::from_secret_key(&secp, &key.secret).serialize();
        let mut d = [0u8; 37];
        d[..33].copy_from_slice(&pubkey);
        d[33..].copy_from_slice(&index.to_be_bytes());
        d
    };

    let i = hmac_sha512(&key.chain_code, &data);
    let il: [u8; 32] = i[..32].try_into().expect("32 bytes");
    let tweak = Scalar::from_be_bytes(il).map_err(|_| anyhow!("invalid child (IL >= n)"))?;
    let secret = key
        .secret
        .add_tweak(&tweak)
        .map_err(|_| anyhow!("invalid child (result is 0)"))?;
    let mut chain_code = [0u8; 32];
    chain_code.copy_from_slice(&i[32..]);
    Ok(ExtendedKey { secret, chain_code })
}

/// Derive a key along a BIP32 path given as already-encoded indices
/// (e.g. `m/84'/0'/0'/0/0` = `[84+HARDENED, 0+HARDENED, 0+HARDENED, 0, 0]`).
pub fn derive_path(master: &ExtendedKey, path: &[u32]) -> Result<ExtendedKey> {
    let mut key = ckd_priv(master, path[0])?;
    for &index in &path[1..] {
        key = ckd_priv(&key, index)?;
    }
    Ok(key)
}

fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    let mut mac = HmacSha512::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(data);
    let out = mac.finalize().into_bytes();
    let mut result = [0u8; 64];
    result.copy_from_slice(out.as_slice());
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{encode_hex, parse_hex};

    #[test]
    fn master_key_test_vector_1() {
        // BIP32 test vector 1: seed 000102...0f -> master key e8f32e72...
        let seed = parse_hex("000102030405060708090a0b0c0d0e0f").unwrap();
        let key = master_key(&seed).unwrap();
        assert_eq!(
            encode_hex(&key.secret_bytes()),
            "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
        );
    }
}
