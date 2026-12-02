//! BIP39 English wordlist: prefix matching, validation, and index conversion.

use heapless::{String, Vec};

static WORDS: &str = include_str!("english.txt");

/// Is `word` a valid BIP39 English word?
pub fn is_valid(word: &str) -> bool {
    word_to_index(word).is_some()
}

/// Return the 0..2048 index of `word` in the BIP39 English wordlist.
pub fn word_to_index(word: &str) -> Option<u16> {
    WORDS
        .split_whitespace()
        .position(|w| w == word)
        .map(|i| i as u16)
}

/// Return the BIP39 English word at `index` (0..2048).
pub fn index_to_word(index: u16) -> Option<&'static str> {
    WORDS.split_whitespace().nth(index as usize)
}

/// Join 12 word indices into a space-separated mnemonic string.
pub fn format_mnemonic(indices: &[u16; 12], out: &mut String<128>) -> bool {
    out.clear();
    for (i, &idx) in indices.iter().enumerate() {
        let Some(w) = index_to_word(idx) else {
            return false;
        };
        if i > 0 && out.push(' ').is_err() {
            return false;
        }
        if out.push_str(w).is_err() {
            return false;
        }
    }
    true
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
