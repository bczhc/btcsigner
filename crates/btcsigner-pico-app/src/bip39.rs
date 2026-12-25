//! BIP39 seed derivation and 12-word checksum verification.
//!
//! English BIP39 mnemonics are pure ASCII, so NFKD normalization is a no-op and
//! is skipped here. Per BIP39, the salt is `"mnemonic" + passphrase`.

use heapless::Vec;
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

/// Verify the 4-bit BIP39 checksum of a 12-word mnemonic (given as 11-bit word indices).
pub fn verify_checksum_12(indices: &[u16; 12]) -> bool {
    let mut entropy = [0u8; 16];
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
    let hash = Sha256::digest(&entropy);
    let expected = hash[0] >> 4;
    let actual = (indices[11] & 0x0F) as u8;
    zeroize_bytes(&mut entropy);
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
