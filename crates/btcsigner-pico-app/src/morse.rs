//! International Morse code table (dot/dash pattern -> character).
//!
//! Letters are lowercase so decoded text matches the BIP39 English wordlist.

pub static MORSE: &[(&str, char)] = &[
    // letters (lowercase)
    (".-", 'a'), ("-...", 'b'), ("-.-.", 'c'), ("-..", 'd'), (".", 'e'),
    ("..-.", 'f'), ("--.", 'g'), ("....", 'h'), ("..", 'i'), (".---", 'j'),
    ("-.-", 'k'), (".-..", 'l'), ("--", 'm'), ("-.", 'n'), ("---", 'o'),
    (".--.", 'p'), ("--.-", 'q'), (".-.", 'r'), ("...", 's'), ("-", 't'),
    ("..-", 'u'), ("...-", 'v'), (".--", 'w'), ("-..-", 'x'), ("-.--", 'y'),
    ("--..", 'z'),
    // digits
    ("-----", '0'), (".----", '1'), ("..---", '2'), ("...--", '3'), ("....-", '4'),
    (".....", '5'), ("-....", '6'), ("--...", '7'), ("---..", '8'), ("----.", '9'),
    // punctuation
    (".-.-.-", '.'), ("--..--", ','), ("..--..", '?'), ("-.-.--", '!'),
    ("-..-.", '/'), ("-.--.", '('), ("-.--.-", ')'), (".-...", '&'),
    ("---...", ':'), ("-.-.-.", ';'), ("-...-", '='), (".-.-.", '+'),
    ("-....-", '-'), ("..--.-", '_'), (".-..-.", '"'), ("...-..-", '$'),
    (".--.-.", '@'),
];

pub fn lookup(seq: &str) -> Option<char> {
    for &(pat, ch) in MORSE {
        if pat == seq {
            return Some(ch);
        }
    }
    None
}

/// Accept cut numbers only in numeric fields. Text input keeps the letters.
pub(crate) fn lookup_digit(seq: &str) -> Option<u32> {
    match lookup(seq)? {
        'a' => Some(1),
        'u' => Some(2),
        'd' => Some(8),
        'n' => Some(9),
        't' => Some(0),
        ch => ch.to_digit(10),
    }
}

pub fn encode(ch: char) -> Option<&'static str> {
    let lower = ch.to_ascii_lowercase();
    for &(pat, c) in MORSE {
        if c == lower {
            return Some(pat);
        }
    }
    None
}
