//! BIP32 hierarchical deterministic key derivation (private keys only).
//!
//! We only need the leaf secret keys to build WIFs/addresses, so this tracks
//! `(secret key, chain code)` pairs and skips xprv/xpub serialization.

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

/// Derive the BIP32 master key from a BIP39 seed.
pub fn master_key(seed: &[u8]) -> Result<ExtendedKey> {
    let i = hmac_sha512(b"Bitcoin seed", seed);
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
