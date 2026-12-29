//! Undoes the tricks that hide personal data from a detector: invisible characters inside a
//! word, look-alike, full-width and "maths" letters, digits of other scripts, HTML entities,
//! URL and JSON escapes. Detection reads this plain copy of the text; every span is then mapped
//! back, so the original bytes, disguise included, are what gets replaced.

use std::borrow::Cow;

pub struct Plain<'a> {
    pub text: Cow<'a, str>,
    /// For each byte of `text`, the input range it came from. Empty when nothing had to
    /// change, and offsets are then simply the input's own.
    source: Vec<(usize, usize)>,
}

impl Plain<'_> {
    /// The input range behind the non-empty plain range `start..end`.
    pub fn original(&self, start: usize, end: usize) -> (usize, usize) {
        if self.source.is_empty() {
            (start, end)
        } else {
            (self.source[start].0, self.source[end - 1].1)
        }
    }
}

pub fn normalize(text: &str) -> Plain<'_> {
    // Almost all text has nothing to undo; then nothing is copied.
    if text.char_indices().all(|(at, c)| step(text, at) == (Some(c), c.len_utf8())) {
        return Plain { text: Cow::Borrowed(text), source: Vec::new() };
    }
    let mut plain = String::with_capacity(text.len());
    let mut source: Vec<(usize, usize)> = Vec::with_capacity(text.len());
    let mut at = 0;
    while at < text.len() {
        let (c, len) = step(text, at);
        match c {
            Some(c) => {
                plain.push(c);
                source.resize(plain.len(), (at, at + len));
            }
            // A dropped character sticks to the one before it, so that a span ending there
            // also takes, say, the accent mark or zero-width space that follows.
            None => {
                if let Some(last) = source.last_mut() {
                    last.1 = at + len;
                }
            }
        }
        at += len;
    }
    Plain { text: Cow::Owned(plain), source }
}

/// The plain character for the input at `at`, and how many bytes of input it takes.
/// `None` when the input only disguises and is dropped.
fn step(text: &str, at: usize) -> (Option<char>, usize) {
    let (c, len) = decode(&text[at..]);
    let space = |c: Option<char>| c.is_none_or(char::is_whitespace);
    let before = text[..at].chars().next_back();
    let dropped = match c {
        // Strokes drawn through or under a letter come after the letter they mark.
        '\u{305}' | '\u{332}'..='\u{338}' => !space(before),
        // Soft hyphen, zero-width and direction marks and joiners show nothing.
        '\u{ad}'
        | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}'
        | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{2069}' => true,
        // The byte order mark also turns up beside spaces on web pages (Wikipedia's
        // "°W\u{feff} /"), where the model has seen it, so only one inside a word is dropped.
        '\u{feff}' => !space(before) && !space(text[at + len..].chars().next()),
        ' ' => spaced_identifier(&text[..at], &text[at + len..]),
        _ => false,
    };
    let c = match latin_lookalike(c) {
        Some(latin) if in_latin_word(text, at) => latin,
        _ => c,
    };
    ((!dropped).then_some(c), len)
}

/// Whether a space between `before` and `after` belongs to a disguised identifier written
/// character-by-character:
///   - A 9+ digit number ("1 5 4 4 7 2 2 8 2", "0 1 0 - 1 2 3 4 - 5 6 7 8",
///     "3 7 9 3   5 1 7 4 4 0   3 7 6 0 2"), or
///   - A spaced email or URL ("l a m i n g o 4 5 6 @ g m a i l . c o m",
///     "h t t p s : / / w w w . e x a m p l e . o r g").
fn spaced_identifier(before: &str, after: &str) -> bool {
    spaced_digit(before, after) || spaced_email_or_url(before, after)
}

/// Whether a space belongs to a spaced-out 9+ digit number (optionally grouped with `-` or
/// multi-space gaps). Shorter lists of digits and ordinary multi-digit numbers are left alone.
fn spaced_digit(before: &str, after: &str) -> bool {
    let prev = before.as_bytes().last().copied();
    let next = after.as_bytes().first().copied();
    // Fast-path exit for almost all spaces in ordinary text.
    let eligible = matches!(
        (prev, next),
        (Some(b'0'..=b'9'), Some(b'0'..=b'9'))
            | (Some(b'0'..=b'9'), Some(b'-'))
            | (Some(b'-'), Some(b'0'..=b'9'))
            | (Some(b' '), Some(b'0'..=b'9'))
            | (Some(b'0'..=b'9'), Some(b' '))
            | (Some(b' '), Some(b' '))
    );
    if !eligible {
        return false;
    }
    // Inside a multi-space group separator ("3 7 9 3   5 1 7 4 4 0"), keep the first space as
    // a single separator and drop only the extra spaces when flanked by a 9+ digit spaced run.
    if prev == Some(b' ') || next == Some(b' ') {
        // Keep the leading space of a 2..=3 space gap; drop subsequent spaces in the gap.
        if prev != Some(b' ') {
            return false;
        }
        // Reject long whitespace runs before trimming, keeping work per byte bounded.
        if before.ends_with("   ") || after.starts_with("   ") {
            return false;
        }
        let left_trim = before.trim_end_matches(' ');
        let right_trim = after.trim_start_matches(' ');
        let gap = (before.len() - left_trim.len()) + 1 + (after.len() - right_trim.len());
        if !(2..=3).contains(&gap) {
            return false;
        }
        let left = single_digits(left_trim.chars().rev());
        let right = single_digits(right_trim.chars());
        return left > 0 && right > 0 && left + right >= 9;
    }
    // Space next to a hyphen: require the other side of the hyphen to be `" "` + single digit.
    let (left, right) = match (prev, next) {
        (Some(b'0'..=b'9'), Some(b'-')) => {
            let Some(rest) = after.strip_prefix("- ") else { return false };
            (single_digits(before.chars().rev()), single_digits(rest.chars()))
        }
        (Some(b'-'), Some(b'0'..=b'9')) => {
            let Some(rest) = before.strip_suffix(" -") else { return false };
            (single_digits(rest.chars().rev()), single_digits(after.chars()))
        }
        _ => (single_digits(before.chars().rev()), single_digits(after.chars())),
    };
    left > 0 && right > 0 && left + right >= 9
}

/// How many single-spaced ASCII digits follow in one direction (counting at most nine),
/// crossing `" - "` or 2..=3 space group separators. Any pair of adjacent digits is part of
/// an ordinary number and ends the run.
fn single_digits(chars: impl Iterator<Item = char>) -> usize {
    let mut chars = chars.peekable();
    let mut count = 0;
    while count < 9 {
        let Some(d) = chars.next() else { break };
        if !d.is_ascii_digit() {
            break;
        }
        match chars.peek().copied() {
            Some(c) if c.is_ascii_digit() => break,
            Some(' ') => {
                chars.next();
                count += 1;
                // Optional `" - "` or 1..=2 extra spaces separating spaced-digit groups.
                if chars.peek() == Some(&'-') {
                    chars.next();
                    if chars.next() != Some(' ') {
                        break;
                    }
                } else {
                    for _ in 0..2 {
                        if chars.peek() == Some(&' ') {
                            chars.next();
                        } else {
                            break;
                        }
                    }
                }
            }
            _ => return count + 1,
        }
    }
    count
}

fn is_spaced_id_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(b, b'.' | b'_' | b'+' | b'-' | b'@' | b':' | b'/' | b'?' | b'=' | b'&' | b'%' | b'#')
}

/// Collect single-character ASCII identifier tokens separated by single spaces into `out`
/// (up to `out.len()`). Stops immediately if two identifier bytes are adjacent (normal words).
fn collect_spaced_id(bytes: &[u8], reverse: bool, out: &mut [u8]) -> usize {
    let mut n = 0;
    let mut i = if reverse { bytes.len() } else { 0 };
    while n < out.len() {
        let b = if reverse {
            if i == 0 {
                break;
            }
            i -= 1;
            bytes[i]
        } else {
            if i >= bytes.len() {
                break;
            }
            let b = bytes[i];
            i += 1;
            b
        };
        if !is_spaced_id_byte(b) {
            break;
        }
        // Check what follows this byte in the scan direction.
        let next = if reverse {
            if i == 0 {
                None
            } else {
                Some(bytes[i - 1])
            }
        } else {
            bytes.get(i).copied()
        };
        match next {
            Some(b'.') if !reverse && bytes.get(i + 1).is_none_or(u8::is_ascii_whitespace) => {
                out[n] = b;
                n += 1;
                break;
            }
            Some(c) if is_spaced_id_byte(c) => break, // part of a 2+ char normal word
            Some(b' ') => {
                out[n] = b;
                n += 1;
                if reverse {
                    i -= 1;
                } else {
                    i += 1;
                }
            }
            _ => {
                out[n] = b;
                n += 1;
                break;
            }
        }
    }
    n
}

/// Whether a single space sits inside a spaced-out email ("a @ b . c o m") or URL
/// ("h t t p s : / / w w w . e x a m p l e . o r g"). Zero heap allocation, O(1) bounded.
fn spaced_email_or_url(before: &str, after: &str) -> bool {
    let (Some(&prev), Some(&next)) = (before.as_bytes().last(), after.as_bytes().first()) else {
        return false;
    };
    if !is_spaced_id_byte(prev) || !is_spaced_id_byte(next) {
        return false;
    }
    // Fast reject: if either immediate neighbor is part of an unspaced 2+ char word.
    if before.len() >= 2 && is_spaced_id_byte(before.as_bytes()[before.len() - 2]) {
        return false;
    }
    if after.len() >= 2
        && is_spaced_id_byte(after.as_bytes()[1])
        && !(after.as_bytes()[1] == b'.' && after.as_bytes().get(2).is_none_or(u8::is_ascii_whitespace))
    {
        return false;
    }
    let mut left_buf = [0u8; 48];
    let mut right_buf = [0u8; 48];
    let left_n = collect_spaced_id(before.as_bytes(), true, &mut left_buf);
    let right_n = collect_spaced_id(after.as_bytes(), false, &mut right_buf);
    if left_n == 0 || right_n == 0 || left_n + right_n < 6 {
        return false;
    }
    let mut combined = [0u8; 96];
    for i in 0..left_n {
        combined[i] = left_buf[left_n - 1 - i];
    }
    combined[left_n..left_n + right_n].copy_from_slice(&right_buf[..right_n]);
    let s = &combined[..left_n + right_n];
    // Spaced email: `local@domain.tld` (at least 1 char before '@', '.' after '@', 2+ char TLD).
    if let Some(at) = s.iter().position(|&b| b == b'@') {
        if at >= 1 && s[at + 1..].iter().position(|&b| b == b'.').is_some_and(|d| d >= 1 && at + 1 + d + 2 < s.len()) {
            return true;
        }
    }
    // Spaced URL: contains `://` followed by a dotted host.
    if let Some(scheme) = s.windows(3).position(|w| w == b"://") {
        if scheme >= 3 && s[scheme + 3..].contains(&b'.') {
            return true;
        }
    }
    false
}

/// Cyrillic and Greek letters that look like Latin ones.
fn latin_lookalike(c: char) -> Option<char> {
    if c.is_ascii() {
        return None; // nearly every character, so keep it cheap
    }
    const LOOKALIKES: &str = "аеорсухіјѕԁАВЕКМНОРСТУХІЈЅοαινΑΒΕΖΗΙΚΜΝΟΡΤΥΧ";
    const LATIN: &str = "aeopcyxijsdABEKMHOPCTYXIJSoaivABEZHIKMNOPTYX";
    LOOKALIKES.chars().zip(LATIN.chars()).find_map(|(look, latin)| (look == c).then_some(latin))
}

/// Whether the letter at `at` sits in a word with Latin letters or in an e-mail address.
/// Only then is it a disguise; a Russian or Greek word is left as it is.
fn in_latin_word(text: &str, at: usize) -> bool {
    // Words and addresses are short; the bound also keeps long unbroken runs linear.
    let around = |part_of: fn(char) -> bool| {
        let before = text[..at].chars().rev().take(64).take_while(move |&c| part_of(c));
        before.chain(text[at..].chars().take(64).take_while(move |&c| part_of(c)))
    };
    around(char::is_alphabetic).any(|c| c.is_ascii_alphabetic()) || around(|c| !c.is_whitespace()).any(|c| c == '@')
}

/// What the start of `rest` (never empty) stands for, and how many bytes of it that takes.
fn decode(rest: &str) -> (char, usize) {
    let escaped = match rest.as_bytes()[0] {
        b'&' => entity(rest),
        b'%' => percent(rest),
        b'\\' => backslash(rest),
        _ => None,
    };
    let (c, len) = escaped.unwrap_or_else(|| {
        let c = rest.chars().next().unwrap_or_default();
        (c, c.len_utf8())
    });
    (plain_char(c), len)
}

/// "&#64;", "&#x40;" and the few named entities that hide addresses and numbers.
fn entity(rest: &str) -> Option<(char, usize)> {
    // Entities are short; looking no further keeps this linear on text full of "&".
    let end = rest.bytes().take(12).position(|b| b == b';')?;
    let name = &rest[1..end];
    let c = match name {
        "commat" => '@',
        "period" => '.',
        "hyphen" => '-',
        "plus" => '+',
        "nbsp" => ' ',
        _ => {
            let number = name.strip_prefix('#')?;
            let code = match number.strip_prefix(['x', 'X']) {
                Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                None => number.parse().ok()?,
            };
            char::from_u32(code)?
        }
    };
    Some((c, end + 1))
}

/// "%40" and friends, only when more of the word follows, so that "50% 40 off" stays as it is.
fn percent(rest: &str) -> Option<(char, usize)> {
    let code = u8::from_str_radix(rest.get(1..3)?, 16).ok()?;
    let c = char::from(code);
    let inside = rest.as_bytes().get(3).is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'%');
    (inside && matches!(c, ' ' | '+' | '-' | '.' | '_' | '@')).then_some((c, 3))
}

/// JSON and source-code escapes: "\u0040" is "@", and "\n", "\t", "\r" are spaces. Without the
/// latter, "\njohn@x.com" in a JSON log would be read as the address "njohn@x.com".
fn backslash(rest: &str) -> Option<(char, usize)> {
    match rest.as_bytes().get(1)? {
        b'n' | b't' | b'r' => Some((' ', 2)),
        b'u' => {
            let code = u32::from_str_radix(rest.get(2..6)?, 16).ok()?;
            Some((char::from_u32(code)?, 6))
        }
        _ => None,
    }
}

/// The everyday form of a character.
fn plain_char(c: char) -> char {
    if c.is_ascii() {
        return c;
    }
    let code = u32::from(c);
    match c {
        // Wide and unbreakable spaces, and hyphen look-alikes (common on web pages). The minus
        // sign stays: it belongs to numbers in maths and coordinates, not to identifiers.
        '\u{a0}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{3000}' => ' ',
        '\u{2010}' | '\u{2011}' => '-',
        // Full-width forms of ASCII.
        '\u{ff01}'..='\u{ff5e}' => char::from_u32(code - 0xfee0).unwrap_or(c),
        // "Maths" letters: 13 alphabets of A-Z a-z, then 5 sets of digits.
        '\u{1d400}'..='\u{1d6a3}' => {
            let letter = ((code - 0x1d400) % 52) as u8;
            char::from(if letter < 26 { b'A' + letter } else { b'a' + letter - 26 })
        }
        '\u{1d7ce}'..='\u{1d7ff}' => char::from(b'0' + ((code - 0x1d7ce) % 10) as u8),
        _ => ascii_digit(c).unwrap_or(c),
    }
}

/// Digits of the scripts whose numbers appear in web text: Arabic, Persian, Devanagari,
/// Bengali, Gurmukhi, Gujarati, Oriya, Tamil, Telugu, Kannada, Malayalam and Thai.
fn ascii_digit(c: char) -> Option<char> {
    const ZEROS: [u32; 12] = [0x660, 0x6f0, 0x966, 0x9e6, 0xa66, 0xae6, 0xb66, 0xbe6, 0xc66, 0xce6, 0xd66, 0xe50];
    let value = ZEROS.iter().map(|&zero| u32::from(c).wrapping_sub(zero)).find(|&value| value < 10)?;
    Some(char::from(b'0' + value as u8))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The plain text, and the input slice behind the first occurrence of `word` in it.
    fn behind<'a>(input: &'a str, word: &str) -> (String, &'a str) {
        let plain = normalize(input);
        let at = plain.text.find(word).expect("word in plain text");
        let (start, end) = plain.original(at, at + word.len());
        (plain.text.to_string(), &input[start..end])
    }

    #[test]
    fn disguises_are_undone_and_map_back_to_the_original_bytes() {
        let cases = [
            ("Jo\u{200b}hn", "John"),
            ("J\u{336}o\u{336}h\u{336}n\u{336}", "John"),
            ("\u{ff2a}\u{ff4f}\u{ff48}\u{ff4e}", "John"),
            ("\u{1d409}\u{1d428}\u{1d421}\u{1d427}", "John"),
            ("a&#64;b&#x2e;com", "a@b.com"),
            ("a%40b.com", "a@b.com"),
            ("a\\u0040b.com", "a@b.com"),
            ("\u{665}\u{662}\u{664}", "524"),
            ("J\u{43e}hn", "John"),
            ("\u{441}\u{43e}\u{440}\u{435}@x.org", "cope@x.org"),
            ("1 5 4 4 7 2 2 8 2", "154472282"),
            ("0 6 4 - 7 5 3 - 5 9 1 6", "064-753-5916"),
            ("4 8 5 4 - 6 2 6 3 - 9 7 3 3 - 5 9 0 8", "4854-6263-9733-5908"),
            ("3 7 9 3   5 1 7 4 4 0   3 7 6 0 2", "3793 517440 37602"),
            ("a @ b . c o", "a@b.co"),
            ("l a m i n g o 4 5 6 @ g m a i l . c o m", "lamingo456@gmail.com"),
            ("h t t p s : / / w w w . e x a m p l e . o r g", "https://www.example.org"),
        ];
        for (input, word) in cases {
            let framed = format!("to {input} now");
            let (plain, original) = behind(&framed, word);
            assert_eq!(plain, format!("to {word} now"), "{input:?}");
            assert_eq!(original, input, "{input:?}");
        }
    }

    #[test]
    fn a_literal_newline_in_json_does_not_stick_to_the_next_word() {
        let (plain, original) = behind(r#"{"note":"mail\njo@x.org"}"#, "jo@x.org");
        assert_eq!(plain, r#"{"note":"mail jo@x.org"}"#);
        assert_eq!(original, "jo@x.org");
    }

    #[test]
    fn any_mix_of_disguises_is_safe() {
        // Every kind of space, escape and invisible character next to every other.
        let parts = ["1", " ", "\u{a0}", "&nbsp;", "\\n", "\u{ad}", "&#", "%4", "\\u00", "é", "\u{43e}", "a", "@", ";"];
        for a in parts {
            for b in parts {
                for c in parts {
                    let text = format!("{a}{b}{c} 2 {b}{a}");
                    let plain = normalize(&text);
                    for (at, ch) in plain.text.char_indices() {
                        let (start, end) = plain.original(at, at + ch.len_utf8());
                        assert!(start < end && text.get(start..end).is_some(), "{text:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn long_whitespace_is_borrowed() {
        let text = format!("1{}2", " ".repeat(1_000_000));
        assert!(matches!(normalize(&text).text, Cow::Borrowed(_)));
    }

    #[test]
    fn ordinary_text_is_left_as_it_is() {
        let accented = "Zoë Ångström (i\u{307}), Москва, Αθήνα, 2010–2015 “ok”, 77°W\u{feff} / −1";
        for text in [
            "",
            "Plain text.",
            "50% 40 off, AT&T; 3 < 4",
            "Pick 1 2 3 4 5 6 7 8 10.",
            "Items 1 - 2 - 3 - 4 are ready.",
            "Use a @ b or x / y in prose.",
            accented,
        ] {
            assert!(matches!(normalize(text).text, Cow::Borrowed(same) if same == text), "{text:?}");
        }
    }
}
