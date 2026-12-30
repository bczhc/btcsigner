//! BIP39 seed derivation and 12-word checksum verification.
//!
//! English BIP39 mnemonics are pure ASCII, so NFKD normalization is a no-op and
//! is skipped here. Per BIP39, the salt is `"mnemonic" + passphrase`.

use heapless::Vec;
use hmac::{Hmac, KeyInit, Mac};
use pbkdf2::pbkdf2_hmac;
use sha2::{Digest, Sha256, Sha512};

/// Volatile-zero a byte slice so secrets are not left behind on stack/RAM.
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(b, 0);
        }
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

/// Convert 128-bit (16-byte) entropy into a valid 12-word BIP39 index array
/// (appending the 4-bit SHA-256 checksum).
pub fn entropy_to_indices_12(entropy: &[u8; 16]) -> [u16; 12] {
    let hash = Sha256::digest(entropy);
    let checksum = hash[0] >> 4; // 4 bits
    let mut indices = [0u16; 12];
    let mut bit_pos = 0usize;
    for slot in &mut indices {
        let mut val = 0u16;
        for _ in 0..11 {
            let bit = if bit_pos < 128 {
                (entropy[bit_pos / 8] >> (7 - (bit_pos % 8))) & 1
            } else {
                let cs_bit = bit_pos - 128; // 0..4
                (checksum >> (3 - cs_bit)) & 1
            };
            val = (val << 1) | (bit as u16);
            bit_pos += 1;
        }
        *slot = val;
    }
    indices
}

/// Verify the 4-bit BIP39 checksum of a 12-word mnemonic (given as 11-bit word indices).
pub fn verify_checksum_12(indices: &[u16; 12]) -> bool {
    let mut entropy = [0u8; 16];
    let valid = write_entropy(indices, &mut entropy);
    zeroize_bytes(&mut entropy);
    valid
}

/// Repack the 128 entropy bits of a mnemonic. Caller owns and wipes the output.
pub(crate) fn write_entropy(indices: &[u16; 12], entropy: &mut [u8; 16]) -> bool {
    entropy.fill(0);
    let mut bit_pos = 0usize;
    for &idx in indices {
        if idx >= 2048 {
            return false;
        }
        for shift in (0..11).rev() {
            let bit = ((idx >> shift) & 1) as u8;
            if bit_pos < 128 && bit == 1 {
                entropy[bit_pos / 8] |= 1 << (7 - (bit_pos % 8));
            }
            bit_pos += 1;
        }
    }
    let hash = Sha256::digest(&*entropy);
    let expected = hash[0] >> 4;
    let actual = (indices[11] & 0x0F) as u8;
    expected == actual
}

/// mnemonic (+ optional passphrase) -> 64-byte seed.
///
/// Panics if `"mnemonic".len() + passphrase.len() > 256` instead of silently
/// truncating the salt.
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> [u8; 64] {
    let mut salt: Vec<u8, 256> = Vec::new();
    salt.extend_from_slice(b"mnemonic").unwrap();
    salt.extend_from_slice(passphrase.as_bytes()).unwrap();
    let mut seed = [0u8; 64];
    pbkdf2_hmac::<Sha512>(mnemonic.as_bytes(), &salt, 2048, &mut seed);
    zeroize_bytes(&mut salt);
    seed
}

pub(crate) const ROUNDS: u32 = 2048;

/// Incremental PBKDF2 for the interactive unlock only. A BIP39 seed is exactly
/// one SHA-512 block of output. Keep the library path above as a reference.
pub(crate) struct Unlock {
    prf: Hmac<Sha512>,
    previous: [u8; 64],
    seed: [u8; 64],
    pub rounds: u32,
}

impl Unlock {
    pub fn new(mnemonic: &str, passphrase: &str) -> Self {
        let prf = Hmac::<Sha512>::new_from_slice(mnemonic.as_bytes()).unwrap();
        let mut first = prf.clone();
        first.update(b"mnemonic");
        first.update(passphrase.as_bytes());
        first.update(&1u32.to_be_bytes());
        let mut u = first.finalize().into_bytes();
        let mut state = Self {
            prf,
            previous: [0; 64],
            seed: [0; 64],
            rounds: 1,
        };
        state.previous.copy_from_slice(&u);
        state.seed.copy_from_slice(&u);
        zeroize_bytes(&mut u);
        state
    }

    pub fn advance(&mut self) {
        let end = ((self.rounds / 128 + 1) * 128).min(ROUNDS);
        while self.rounds < end {
            let mut mac = self.prf.clone();
            mac.update(&self.previous);
            let mut u = mac.finalize().into_bytes();
            self.previous.copy_from_slice(&u);
            for (dst, byte) in self.seed.iter_mut().zip(u.iter()) {
                *dst ^= byte;
            }
            zeroize_bytes(&mut u);
            self.rounds += 1;
        }
    }

    pub fn seed(&self) -> &[u8; 64] {
        assert_eq!(self.rounds, ROUNDS);
        &self.seed
    }
}

impl Drop for Unlock {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.previous);
        zeroize_bytes(&mut self.seed);
        // Hmac and Sha512 also zeroize on drop via their zeroize features.
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_seed_matches_reference_and_bip39_vector() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        for pass in ["", "TREZOR", "test!123", &"x".repeat(128)] {
            let mut work = Unlock::new(mnemonic, pass);
            for n in 1..=16 {
                work.advance();
                assert_eq!(work.rounds, n * 128);
            }
            assert_eq!(work.seed(), &mnemonic_to_seed(mnemonic, pass));
            if pass == "TREZOR" {
                assert_eq!(
                    crate::encode_hex(work.seed()),
                    concat!(
                        "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553",
                        "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04"
                    )
                );
            }
        }
    }
}
