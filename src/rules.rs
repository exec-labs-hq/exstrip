//! Structured identifiers that a pattern (plus a checksum) finds more reliably than a model.
//! Every rule is deliberately high precision; the model covers the loose formats.
//!
//! The patterns only run where they can match (near an '@', or on runs of number characters),
//! because scanning all of the text with each of them is slow.

use regex_lite::Regex;

use crate::secrets::Secrets;

/// Whether the match at text[start..end] really is what the pattern looks for.
type Check = fn(&str, usize, usize) -> bool;

pub struct Rules {
    email: Regex,
    dictated_email: Regex,
    card: Regex,
    ssn: Regex,
    iban: Regex,
    ipv4: Regex,
    phone: Regex,
    extension: Regex,
    secrets: Secrets,
    structured: crate::structured::Structured,
}

fn digits(s: &str) -> impl DoubleEndedIterator<Item = u32> + '_ {
    s.chars().filter_map(|c| c.to_digit(10))
}

/// The fewest digits of a payment card number.
const CARD_DIGITS: usize = 13;

/// A card number can have another number beside it ("order 12 4111 1111 1111 1111"), which the
/// pattern swallows so that the checksum fails. Returns the longest stretch between spaces or
/// hyphens that is a card number. A match has at most 19 digits, so there are few stretches.
fn card_within(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let value = &text[start..end];
    let cuts: Vec<usize> = value.match_indices([' ', '-']).map(|(i, _)| i).collect();
    let starts = std::iter::once(0).chain(cuts.iter().map(|i| i + 1));
    starts
        .flat_map(|s| cuts.iter().copied().chain([value.len()]).map(move |e| (s, e)))
        .filter(|&(s, e)| s < e && digits(&value[s..e]).count() >= CARD_DIGITS && luhn_ok(&value[s..e]))
        .max_by_key(|&(s, e)| e - s)
        .map(|(s, e)| (start + s, start + e))
}

/// Luhn checksum used by payment cards.
pub fn luhn_ok(s: &str) -> bool {
    let sum: u32 = digits(s).rev().enumerate().map(|(i, d)| if i % 2 == 0 { d } else { d * 2 / 10 + d * 2 % 10 }).sum();
    sum.is_multiple_of(10)
}

/// ISO 13616 mod-97 check: move the first four characters to the end, letters count as 10..35.
fn iban_ok(s: &str) -> bool {
    let compact: Vec<char> = s.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.len() < 15 {
        return false;
    }
    let remainder = compact[4..].iter().chain(&compact[..4]).try_fold(0u32, |acc, c| {
        let v = c.to_digit(36)?;
        Some(if v < 10 { (acc * 10 + v) % 97 } else { (acc * 100 + v) % 97 })
    });
    remainder == Some(1)
}

/// Words that mark the dotted number after them as a place in a document or a software version.
const NUMBERING: [&str; 8] = ["section", "sec", "§", "version", "ver", "v", "chapter", "release"];

/// A public address. Loopback, private and broadcast addresses identify nobody and are useful in
/// tickets; section and version numbers look like addresses but are not.
fn public_ipv4(text: &str, start: usize, end: usize) -> bool {
    let parts: Vec<u32> = text[start..end].split('.').filter_map(|p| p.parse().ok()).collect();
    if parts.len() != 4 || parts.iter().any(|&p| p > 255) {
        return false;
    }
    // "8.4.1.3": the few real addresses this small are shared DNS resolvers.
    if parts.iter().all(|&p| p < 10) {
        return false;
    }
    // Part of a longer dotted number such as "10.1.20.3.4".
    let (before, after) = (&text[..start], &text[end..]);
    let longer = before.strip_suffix('.').is_some_and(|b| b.ends_with(|c: char| c.is_ascii_digit()))
        || after.strip_prefix('.').is_some_and(|a| a.starts_with(|c: char| c.is_ascii_digit()));
    let word = before.trim_end_matches([' ', '.', ':', '#']).rsplit(|c: char| !c.is_alphabetic() && c != '§').next();
    if longer || word.is_some_and(|w| NUMBERING.iter().any(|n| w.eq_ignore_ascii_case(n))) {
        return false;
    }
    !matches!((parts[0], parts[1]), (0 | 10 | 127 | 255, _) | (192, 168) | (169, 254) | (172, 16..=31))
}

/// The email rule needs an '@' or a spelled-out "[at]", "(at)" or "{at}".
fn maybe_email(text: &str) -> bool {
    text.contains('@')
        || text.match_indices(['[', '(', '{']).any(|(i, _)| {
            // The same characters as the pattern's \s.
            let after = text[i + 1..].trim_start_matches(['\t', '\n', '\x0b', '\x0c', '\r', ' ']);
            after.get(..2).is_some_and(|w| w.eq_ignore_ascii_case("at"))
        })
}

/// Every character that a card, SSN, IBAN, IPv4 or phone match can consist of. All are ASCII,
/// so a run of them never splits a character.
fn in_number(b: u8) -> bool {
    matches!(b, b'0'..=b'9' | b'A'..=b'Z' | b' ' | b'+' | b'-' | b'.' | b'(' | b')')
}

/// Runs of number characters with at least two digits (the fewest any rule needs), as
/// (start, end, digits). No match can cross the end of a run.
fn number_runs(text: &str) -> Vec<(usize, usize, usize)> {
    let mut runs = Vec::new();
    let mut start = 0;
    for run in text.as_bytes().split(|&b| !in_number(b)) {
        let digits = run.iter().filter(|b| b.is_ascii_digit()).count();
        if digits >= 2 {
            runs.push((start, start + run.len(), digits));
        }
        start += run.len() + 1; // the one byte that ended the run
    }
    runs
}

/// A dictated phone number or identifier. Keep the original byte offsets and
/// never join a list across lines. Require at least one word to avoid treating
/// ordinary numeric strings as phone numbers.
fn dictated_numbers(text: &str, found: &mut Vec<(usize, usize, &'static str)>) {
    const DIGITS: [&str; 11] = ["zero", "oh", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine"];
    let (mut start, mut end, mut count, mut spelled) = (0, 0, 0, false);
    let boundary = |c: char| !c.is_alphanumeric() && c != '_';
    let mut offset = 0;
    // The empty final part flushes a run at the end of the input.
    for part in text.split_inclusive(boundary).chain([""]) {
        let word = part.trim_end_matches(boundary);
        let is_word = DIGITS.iter().any(|d| word.eq_ignore_ascii_case(d));
        let numeric = (1..=4).contains(&word.len()) && word.bytes().all(|b| b.is_ascii_digit());
        if is_word || numeric {
            if count == 0 {
                start = offset;
            }
            end = offset + word.len();
            count += if is_word { 1 } else { word.len() };
            spelled |= is_word;
        }
        offset += part.len();
        let separator = &part[word.len()..];
        if (!word.is_empty() && !is_word && !numeric) || !matches!(separator, " " | "\t" | "-") {
            if count >= 7 && spelled {
                found.push((start, end, "ID"));
            }
            count = 0;
            spelled = false;
        }
    }
}

impl Default for Rules {
    fn default() -> Self {
        Self::new()
    }
}

impl Rules {
    pub fn new() -> Self {
        // These patterns are constants, so a failure here is a programming error.
        let re = |p: &str| Regex::new(p).expect("invalid built-in pattern");
        Rules {
            // Also matches web-scrape disguises: "a [at] b (dot) com" and "a<b>@</b>b.com".
            email: re(concat!(
                r"(?i)[a-z0-9._%+-]+",
                r"(?:<[^<>]{1,20}>)*(?:@|\s*[\[({]\s*at\s*[\])}]\s*)(?:<[^<>]{1,20}>)*",
                r"[a-z0-9-]+(?:(?:\.|\s*[\[({]\s*dot\s*[\])}]\s*)[a-z0-9-]+)+",
            )),
            // Require both spoken separators on the same line. "Meet at example.com"
            // alone is too ambiguous to redact.
            dictated_email: re(concat!(
                r"(?i)[a-z0-9._%+-]+(?:[ \t]+dot[ \t]+[a-z0-9._%+-]+)*[ \t]+at[ \t]+[a-z0-9-]+",
                r"(?:[ \t]+dot[ \t]+[a-z0-9-]+)*[ \t]+dot[ \t]+[a-z]{2,24}\b",
            )),
            card: re(r"\b\d(?:[ -]?\d){12,18}\b"),
            ssn: re(r"\b\d{3}-\d{2}-\d{4}\b"),
            iban: re(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b"),
            ipv4: re(r"\b\d{1,3}(?:\.\d{1,3}){3}\b"),
            // Only international (+CC ...) and North American layouts; bare digit runs are ambiguous.
            phone: re(concat!(
                r"\+\d{1,3}(?:[ .-]?\(?\d{1,5}\)?){2,5}\b",
                r"|(?:\(\d{3}\) ?|\b\d{3}[.-])\d{3}[.-]\d{4}\b",
            )),
            extension: re(r"(?i)^[ \t]*,?[ \t]*(?:ext(?:ension)?\.?|x)[ :=#\t]*\d{1,8}\b"),
            secrets: Secrets::new(),
            structured: crate::structured::Structured::new(),
        }
    }

    /// The card, SSN, IBAN, IPv4 and phone patterns. The number is the fewest digits a match can
    /// have, so that most runs of the text are skipped.
    fn number_rules(&self) -> [(&Regex, &'static str, usize, Check); 5] {
        [
            (&self.card, "ID", CARD_DIGITS, |text, start, end| luhn_ok(&text[start..end])),
            (&self.ssn, "ID", 9, |_, _, _| true),
            (&self.iban, "ID", 2, |text, start, end| iban_ok(&text[start..end])),
            (&self.ipv4, "ID", 4, public_ipv4),
            (&self.phone, "PHONE", 8, |text, start, end| (8..=15).contains(&digits(&text[start..end]).count())),
        ]
    }

    /// Returns (start, end, label) byte ranges.
    pub fn find(&self, text: &str) -> Vec<(usize, usize, &'static str)> {
        let secrets = self.secrets.find(text);
        let mut found = Vec::new();

        self.structured.find(text, &mut found);
        dictated_numbers(text, &mut found);
        if text.as_bytes().windows(3).any(|s| s.eq_ignore_ascii_case(b"dot")) {
            found.extend(self.dictated_email.find_iter(text).map(|m| (m.start(), m.end(), "EMAIL")));
        }
        if maybe_email(text) {
            for m in self.email.find_iter(text) {
                // In "postgres://app:S3cret@db.host" the '@' follows a password, not a mailbox.
                if !secrets.iter().any(|&(s, e)| (s..e).contains(&m.start())) {
                    found.push((m.start(), m.end(), "EMAIL"));
                }
            }
        }

        let runs = number_runs(text);
        for (re, label, min_digits, valid) in self.number_rules() {
            for &(start, end, digits) in &runs {
                if digits < min_digits {
                    continue;
                }
                // The next character is kept, so that \b at the end sees what follows the run.
                let limit = end + text[end..].chars().next().map_or(0, char::len_utf8);
                let mut at = start;
                while let Some(m) = re.find_at(&text[..limit], at) {
                    if valid(text, m.start(), m.end()) {
                        // The numeric prefilter stops at the extension marker. Extend
                        // only a validated phone, keeping its digits out of the length check.
                        let mut end = m.end();
                        if label == "PHONE" {
                            if let Some(ext) = self.extension.find(&text[end..]) {
                                end += ext.end();
                            }
                        }
                        found.push((m.start(), end, label));
                    } else if min_digits == CARD_DIGITS {
                        found.extend(card_within(text, m.start(), m.end()).map(|(s, e)| (s, e, label)));
                    }
                    at = m.end(); // no rule matches an empty string, so this moves on
                }
            }
        }

        found.extend(secrets.into_iter().map(|(start, end)| (start, end, "SECRET")));
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<&str> {
        Rules::new().find(text).iter().map(|&(s, e, _)| &text[s..e]).collect()
    }

    #[test]
    fn dictated_identifiers_keep_offsets_and_boundaries() {
        let value = "Five five five-oh one 23";
        assert_eq!(found(&format!("☎ {value}. End")), [value]);
        assert_eq!(found("zero one two three four five six seven"), ["zero one two three four five six seven"]);
        for text in [
            "one two three four five six",
            "one two three\nfour five six seven",
            "one 202401",
            "someone two three four five six seven",
        ] {
            assert!(found(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn finds_disguised_emails() {
        assert_eq!(found("ping ana [at] mail (dot) org now"), ["ana [at] mail (dot) org"]);
        assert_eq!(found("mail Jo+tag AT example dot co dot uk!"), ["Jo+tag AT example dot co dot uk"]);
        assert!(found("meet at example.com or at noon\ndot org").is_empty());
        assert_eq!(found("ana<b>@</b>mail.org"), ["ana<b>@</b>mail.org"]);
    }

    #[test]
    fn checksums_reject_look_alike_numbers() {
        assert_eq!(found("card 4111 1111 1111 1111"), ["4111 1111 1111 1111"]);
        assert!(found("order 4111 1111 1111 1112").is_empty());
        assert_eq!(found("order 12 4111111111111111 paid"), ["4111111111111111"]);
    }

    #[test]
    fn a_password_in_a_url_is_a_secret_not_an_email() {
        let text = "DATABASE_URL=postgres://app:Wk3yPass9@db.example.com/prod";
        let labels: Vec<_> = Rules::new().find(text).iter().map(|&(s, e, l)| (&text[s..e], l)).collect();
        assert_eq!(labels, [("Wk3yPass9", "SECRET")]);
    }

    /// The shortcuts must not change what is found: compare with running every pattern over the
    /// whole text, on many random mixtures of matches, fragments and separators.
    #[test]
    fn anchored_search_finds_what_a_full_scan_finds() {
        const PIECES: &[&str] = &[
            "4111 1111 1111 1111",
            "+91 98765 43210",
            "(415) 555-0100",
            "GB82 WEST 1234 5698 7654 32",
            "203.45.117.9",
            "8.8.8.8",
            "version ",
            "10.0.0.1",
            "524-71-9930",
            "a@b.co",
            "x [at] y (dot) org",
            "[ At ]",
            "{at}",
            "<b>",
            "7",
            "12",
            "99",
            "0000",
            " ",
            "  ",
            "-",
            ".",
            "(",
            ")",
            "+",
            ",",
            "\n",
            "A",
            "XY",
            "é",
            "word",
        ];
        let rules = Rules::new();
        let full_scan = |text: &str| {
            let mut found = Vec::new();
            rules.structured.find(text, &mut found);
            found.extend(rules.email.find_iter(text).map(|m| (m.start(), m.end(), "EMAIL")));
            for (re, label, min_digits, valid) in rules.number_rules() {
                let matches = re.find_iter(text).filter_map(|m| {
                    let card = || (min_digits == CARD_DIGITS).then(|| card_within(text, m.start(), m.end()))?;
                    valid(text, m.start(), m.end()).then(|| (m.start(), m.end())).or_else(card)
                });
                found.extend(matches.map(|(start, end)| (start, end, label)));
            }
            found
        };
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut random = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % below as u64) as usize
        };
        for _ in 0..3_000 {
            let text: String = (0..random(14)).map(|_| PIECES[random(PIECES.len())]).collect();
            assert_eq!(rules.find(&text), full_scan(&text), "{text:?}");
        }
    }

    #[test]
    fn keeps_local_addresses_versions_and_dates() {
        assert!(found("127.0.0.1 192.168.1.4 v2.14.3 on 2024-01-15 ERR-48291").is_empty());
    }

    #[test]
    fn section_and_version_numbers_are_not_addresses() {
        for text in [
            "section 8.4.1.3",
            "version 3.5.0.1",
            "Version: 14.0.0.25",
            "§ 12.1.3.1",
            "law: 6.1.3.1.",
            "build 10.1.20.3.4",
            "v. 44.12.7.90",
        ] {
            assert!(found(text).is_empty(), "{text}: {:?}", found(text));
        }
        assert_eq!(found("Login from 203.45.117.9."), ["203.45.117.9"]);
        assert_eq!(found("IP: 8.8.4.200, again"), ["8.8.4.200"]);
    }
}
