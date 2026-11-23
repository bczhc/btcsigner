//! BIP32 master key derivation (the seed -> private key step).
//!
//! To turn a BIP39 seed into a single private key, only the master key is
//! needed: `I = HMAC-SHA512("Bitcoin seed", seed)`, key = `I[..32]`.
//! Child-key derivation (the HD "tree") is intentionally not implemented.

use bitcoin::secp256k1::SecretKey;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;

use crate::{anyhow, Result};

type HmacSha512 = Hmac<Sha512>;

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
    use crate::encode_hex;

    #[test]
    fn master_key_test_vector_1() {
        // BIP32 test vector 1: seed 000102...0f -> master key e8f32e72...
        let seed = hex::decode("000102030405060708090a0b0c0d0e0f").unwrap();
        let key = master_key(&seed).unwrap();
        assert_eq!(
            encode_hex(&key.secret_bytes()),
            "e8f32e723decf4051aefac8e2c93c9c5b214313817cdb01a1494b917c8436b35"
        );
    }
}
