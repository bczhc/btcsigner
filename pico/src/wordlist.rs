//! BIP39 English wordlist: prefix matching and validation.

use heapless::Vec;

static WORDS: &str = include_str!("english.txt");

/// Is `word` a valid BIP39 English word?
pub fn is_valid(word: &str) -> bool {
    WORDS.split_whitespace().any(|w| w == word)
}

/// Collect up to `N` words starting with `prefix` (sorted order).
pub fn candidates<const N: usize>(prefix: &str, out: &mut Vec<&'static str, N>) {
    out.clear();
    for w in WORDS.split_whitespace() {
        if w.starts_with(prefix) {
            if out.push(w).is_err() {
                break;
            }
        }
    }
}
