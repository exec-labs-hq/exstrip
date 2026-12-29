//! Tokenizer and per-token features.
//! This is the only implementation: training reads these features through
//! `exstrip featurize`, so training and inference cannot drift apart.

use std::collections::HashSet;
use std::sync::OnceLock;

/// One lower-case name per line. Used as a model feature here and to draw stand-in names.
pub const FIRST_NAMES: &str = include_str!("../model/first_names.txt");
pub const LAST_NAMES: &str = include_str!("../model/last_names.txt");

/// Hash bucket counts. The model's embedding tables have exactly these sizes.
pub const WORD_BUCKETS: u32 = 30_100;
pub const TRIGRAM_BUCKETS: u32 = 10_000;
/// Longer words are cut off here; 16 trigrams already identify a word well.
pub const MAX_TRIGRAMS: usize = 16;
pub const SHAPE_BITS: usize = 12;

/// A token is a byte range into the original text.
#[derive(Clone, Copy)]
pub struct Token {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Features {
    pub word: u32,
    /// Trigram bucket + 1, so that 0 can mean "empty slot".
    pub trigrams: [u32; MAX_TRIGRAMS],
    /// One bit per shape property, see `shape_bits`.
    pub shape: u16,
}

/// Marks that belong to the letter before them: accents typed separately, vowel signs and
/// viramas of Indian scripts, Arabic and Hebrew points, Thai marks and the zero-width joiners.
/// `is_alphanumeric` is false for many of them, which would cut a name such as "प्रिया" apart.
fn is_combining_mark(c: char) -> bool {
    matches!(c,
        '\u{0300}'..='\u{036F}' | '\u{0483}'..='\u{0489}' | '\u{0591}'..='\u{05BD}' | '\u{05BF}' | '\u{05C1}'
        | '\u{05C2}' | '\u{05C4}' | '\u{05C5}' | '\u{05C7}' | '\u{0610}'..='\u{061A}' | '\u{064B}'..='\u{065F}'
        | '\u{0670}' | '\u{06D6}'..='\u{06DC}' | '\u{06DF}'..='\u{06E4}' | '\u{06E7}' | '\u{06E8}'
        | '\u{06EA}'..='\u{06ED}' | '\u{0D81}'..='\u{0D83}' | '\u{0DCA}'..='\u{0DDF}' | '\u{0DF2}' | '\u{0DF3}'
        | '\u{0E31}' | '\u{0E34}'..='\u{0E3A}' | '\u{0E47}'..='\u{0E4E}' | '\u{1AB0}'..='\u{1AFF}'
        | '\u{1DC0}'..='\u{1DFF}' | '\u{200C}' | '\u{200D}' | '\u{20D0}'..='\u{20FF}' | '\u{FE20}'..='\u{FE2F}')
        // Devanagari to Malayalam share one layout: signs at the start of each block, vowel
        // signs and the virama from 0x3A, vocalic marks at 0x62.
        || (('\u{0900}'..'\u{0D80}').contains(&c) && matches!(u32::from(c) & 0x7F, 0x00..=0x03 | 0x3A..=0x57 | 0x62 | 0x63))
}

/// Runs of letters/digits (with their marks) become one token; every other visible character
/// is its own token.
pub fn tokenize(text: &str) -> Vec<Token> {
    let mut tokens = Vec::with_capacity(text.len() / 5 + 4);
    let mut word_start = None;
    for (i, c) in text.char_indices() {
        if c.is_alphanumeric() {
            word_start.get_or_insert(i);
            continue;
        }
        if word_start.is_some() && is_combining_mark(c) {
            continue;
        }
        if let Some(start) = word_start.take() {
            tokens.push(Token { start, end: i });
        }
        if !c.is_whitespace() {
            tokens.push(Token { start: i, end: i + c.len_utf8() });
        }
    }
    if let Some(start) = word_start {
        tokens.push(Token { start, end: text.len() });
    }
    tokens
}

/// FNV-1a: tiny, stable across platforms, good enough for feature hashing.
#[inline]
pub fn hash(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5, |h, &b| (h ^ u32::from(b)).wrapping_mul(0x0100_0193))
}

/// Computes up to `MAX_TRIGRAMS` hashed character trigrams over `"<{lower}>"` with zero heap allocation.
fn trigram_ids(lower: &str) -> [u32; MAX_TRIGRAMS] {
    // "<" and ">" mark the word boundaries, so prefixes and suffixes get their own trigrams.
    let mut ids = [0; MAX_TRIGRAMS];
    let mut chars = std::iter::once('<').chain(lower.chars()).chain(std::iter::once('>'));
    let (Some(mut c0), Some(mut c1)) = (chars.next(), chars.next()) else {
        return ids;
    };
    let mut buf = [0u8; 12]; // 3 UTF-8 chars <= 12 bytes
    for (slot, c2) in ids.iter_mut().zip(chars) {
        let n0 = c0.encode_utf8(&mut buf[0..4]).len();
        let n1 = c1.encode_utf8(&mut buf[n0..n0 + 4]).len();
        let n2 = c2.encode_utf8(&mut buf[n0 + n1..n0 + n1 + 4]).len();
        *slot = hash(&buf[..n0 + n1 + n2]) % TRIGRAM_BUCKETS + 1;
        c0 = c1;
        c1 = c2;
    }
    ids
}

/// Lower-cased first and last names from `model/first_names.txt` and `model/last_names.txt`.
/// A tiny model cannot know that a lone "Lisa" is a name; this gives it that hint without deciding for it.
fn name_lists() -> &'static [HashSet<&'static str>; 2] {
    static LISTS: OnceLock<[HashSet<&'static str>; 2]> = OnceLock::new();
    LISTS.get_or_init(|| [FIRST_NAMES, LAST_NAMES].map(|list| list.lines().collect()))
}

/// Casing, digits and layout. These carry most of the signal for names never seen in training.
fn shape_bits(text: &str, token: Token, lower: &str) -> u16 {
    let word = &text[token.start..token.end];
    let gap = &text[..token.start];

    let mut first_upper = false;
    let mut alpha_count = 0usize;
    let mut all_alpha_upper = true;
    let mut all_alpha_lower = true;
    let mut any_digit = false;
    let mut all_digit = true;
    let mut any_alnum = false;

    for (idx, c) in word.chars().enumerate() {
        if idx == 0 {
            first_upper = c.is_uppercase();
        }
        if c.is_alphabetic() {
            alpha_count += 1;
            all_alpha_upper &= c.is_uppercase();
            all_alpha_lower &= c.is_lowercase();
            any_alnum = true;
            all_digit = false;
        } else if c.is_ascii_digit() {
            any_digit = true;
            any_alnum = true;
        } else {
            all_digit = false;
            if c.is_alphanumeric() {
                any_alnum = true;
            }
        }
    }

    let lists = name_lists();
    let properties: [bool; SHAPE_BITS] = [
        first_upper,
        alpha_count > 1 && all_alpha_upper,
        alpha_count > 0 && all_alpha_lower,
        any_digit,
        all_digit,
        !any_alnum,
        // Is there a line break since the previous token?
        gap[gap.trim_end().len()..].contains('\n'),
        gap.ends_with(char::is_whitespace),
        word.len() <= 2,
        word.len() >= 8,
        lists[0].contains(lower),
        lists[1].contains(lower),
    ];
    properties.iter().enumerate().fold(0, |bits, (i, &on)| bits | (u16::from(on) << i))
}

pub fn featurize(text: &str, tokens: &[Token]) -> Vec<Features> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut ascii_buf = [0u8; 64];
    for &token in tokens {
        let raw = &text[token.start..token.end];
        let (word, trigrams, shape) = if raw.is_ascii() && raw.len() <= ascii_buf.len() {
            let slice = &mut ascii_buf[..raw.len()];
            slice.copy_from_slice(raw.as_bytes());
            slice.make_ascii_lowercase();
            let lower = std::str::from_utf8(slice).unwrap();
            (hash(lower.as_bytes()) % WORD_BUCKETS, trigram_ids(lower), shape_bits(text, token, lower))
        } else {
            let lower = raw.to_lowercase();
            (hash(lower.as_bytes()) % WORD_BUCKETS, trigram_ids(&lower), shape_bits(text, token, &lower))
        };
        out.push(Features { word, trigrams, shape });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combining_marks_stay_inside_their_word() {
        // Devanagari matras and viramas, and an accent typed as a separate character.
        let text = "प्रिया शर्मा, Jose\u{301} \u{301}x";
        let words: Vec<&str> = tokenize(text).iter().map(|t| &text[t.start..t.end]).collect();
        assert_eq!(words, ["प्रिया", "शर्मा", ",", "Jose\u{301}", "\u{301}", "x"]);
    }

    #[test]
    fn punctuation_splits_words_and_offsets_point_into_text() {
        let text = "Hi José, a@b.io";
        let words: Vec<&str> = tokenize(text).iter().map(|t| &text[t.start..t.end]).collect();
        assert_eq!(words, ["Hi", "José", ",", "a", "@", "b", ".", "io"]);
    }

    #[test]
    fn zero_alloc_trigrams_match_reference_across_scripts() {
        let samples = ["", "a", "priya", "josé", "प्रिया", "hello_world_long_identifier_1234567890"];
        for s in samples {
            let chars: Vec<char> = format!("<{s}>").chars().collect();
            let mut expected = [0u32; MAX_TRIGRAMS];
            for (slot, window) in expected.iter_mut().zip(chars.windows(3)) {
                let tri: String = window.iter().collect();
                *slot = hash(tri.as_bytes()) % TRIGRAM_BUCKETS + 1;
            }
            assert_eq!(trigram_ids(s), expected, "mismatch for {s:?}");
        }
    }
}
