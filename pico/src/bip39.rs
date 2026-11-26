//! BIP39 seed derivation (minimal: mnemonic -> seed only).
//!
//! English BIP39 mnemonics are pure ASCII, so NFKD normalization is a no-op and
//! is skipped here. The passphrase is concatenated to "mnemonic" as the salt.

use heapless::Vec;
use pbkdf2::pbkdf2_hmac;
use sha2::Sha512;

/// mnemonic (+ optional passphrase) -> 64-byte seed.
pub fn mnemonic_to_seed(mnemonic: &str, passphrase: &str) -> [u8; 64] {
    let mut salt: Vec<u8, 256> = Vec::new();
    let _ = salt.extend_from_slice(b"mnemonic");
    let _ = salt.extend_from_slice(passphrase.as_bytes());
    let mut seed = [0u8; 64];
    pbkdf2_hmac::<Sha512>(mnemonic.as_bytes(), &salt, 2048, &mut seed);
    seed
}
