//! ExStrip: a small PII scrubber for text that is about to become training data.
//!
//!   text ─> normalise ─┬─> rules (emails, cards, ...) ─┐
//!                      └─> tiny CNN (names, ...) ──────┴─> merge ─> sweep repeats ─> surrogates

pub mod crypto;
pub mod features;
pub mod identity;
pub mod learn;
pub mod linker;
pub mod locale;
pub mod model;
pub mod normalize;
pub mod pack;
mod restore;
pub mod rules;
mod secrets;
mod structured;
pub(crate) mod surrogate;
#[cfg(target_arch = "wasm32")]
mod wasm;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use aho_corasick::{AhoCorasick, AhoCorasickKind};
use serde::Serialize;

pub use restore::{restore, restore_map};

use model::{Model, LABELS};
use rules::Rules;
use surrogate::{Original, Surrogates};

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct Span {
    /// Byte offsets into the input text.
    pub start: usize,
    pub end: usize,
    pub label: &'static str,
}

pub struct Scrubber {
    model: Model,
    rules: Rules,
    pack: Option<pack::Pack>,
}

/// How much more likely "not PII" must be before a token is left alone.
/// 0 is a plain argmax. Positive values favour recall, which matters more for privacy.
/// The largest quarter step that met both clean-message and public-prose
/// limits on the V4 development sets.
pub const RECALL_BIAS: f32 = 3.25;

impl Scrubber {
    pub fn new(model_bytes: &[u8]) -> Result<Self, String> {
        Ok(Scrubber { model: Model::load(model_bytes)?, rules: Rules::new(), pack: None })
    }

    pub fn swap_pack(&mut self, pack: Option<pack::Pack>) -> Option<pack::Pack> {
        std::mem::replace(&mut self.pack, pack)
    }

    /// Spans the neural tagger reports: neighbouring tokens with the same label are one span.
    fn model_spans(
        &self,
        text: &str,
        bias: f32,
        fixed: &[Span],
        tokens: &[features::Token],
        states: Option<&mut Vec<[f32; model::HIDDEN]>>,
    ) -> Vec<Span> {
        let scores = self.model.encode(&features::featurize(text, tokens), states);
        let mut spans: Vec<Span> = Vec::new();
        let mut previous = 0;
        let mut cursor = 0;
        for (token, score) in tokens.iter().zip(&scores) {
            // A model span must not bridge two fields or absorb part of a
            // structured value. Both detectors operate on normalized byte offsets.
            while cursor < fixed.len() && fixed[cursor].end <= token.start {
                cursor += 1;
            }
            let next = fixed.get(cursor);
            let email_label = next.is_some_and(|s| {
                s.label == "EMAIL"
                    && s.start > token.end
                    && text[token.start..token.end].eq_ignore_ascii_case("email")
                    && text[token.end..s.start].trim().is_empty()
            });
            if next.is_some_and(|s| s.start < token.end) || email_label || structured::is_label(text, *token) {
                previous = 0;
                continue;
            }
            let (mut best, mut best_score) = (0, score[0] - bias);
            for (label, &s) in score.iter().enumerate().skip(1) {
                if s > best_score {
                    (best, best_score) = (label, s);
                }
            }
            if best != 0 {
                match spans.last_mut() {
                    // Join across spaces only; a line break starts a new entity.
                    Some(last) if previous == best && !text[last.end..token.start].contains('\n') => {
                        last.end = token.end;
                    }
                    _ => spans.push(Span { start: token.start, end: token.end, label: LABELS[best] }),
                }
            }
            previous = best;
        }
        spans.into_iter().filter_map(|span| trim(text, span)).collect()
    }

    /// `sweep` also removes every other copy of a found value; it is off only for ablations.
    pub fn detect(&self, text: &str, bias: f32, sweep_repeats: bool) -> Vec<Span> {
        self.detect_with_pack(text, bias, sweep_repeats, self.pack.as_ref())
    }

    /// Runs detection with an explicit borrowed pack (avoids cloning `Scrubber` or mutating `self`).
    pub fn detect_with_pack(
        &self,
        text: &str,
        bias: f32,
        sweep_repeats: bool,
        extra_pack: Option<&pack::Pack>,
    ) -> Vec<Span> {
        let plain = normalize::normalize(text);
        let tokens = features::tokenize(&plain.text);
        let mut spans = self.analyze_with_pack(&plain.text, &tokens, bias, sweep_repeats, None, extra_pack);
        for span in &mut spans {
            (span.start, span.end) = plain.original(span.start, span.end);
        }
        spans
    }

    /// Runs normalization, core rules, neural CNN, and repeat sweep ONCE, then returns
    /// `(baseline_spans, spans_with_pack)`. Used by `check` to avoid a redundant 2x CNN pass.
    pub fn detect_with_and_without_pack(
        &self,
        text: &str,
        bias: f32,
        sweep_repeats: bool,
        extra_pack: &pack::Pack,
    ) -> (Vec<Span>, Vec<Span>) {
        let plain = normalize::normalize(text);
        let tokens = features::tokenize(&plain.text);
        let core = self.analyze_with_pack(&plain.text, &tokens, bias, sweep_repeats, None, None);
        let mut with_pack = core.clone();
        extra_pack.extend(&plain.text, sweep_repeats, &mut with_pack);
        let mut after = merge(with_pack);
        let mut before = core;
        for span in &mut before {
            (span.start, span.end) = plain.original(span.start, span.end);
        }
        for span in &mut after {
            (span.start, span.end) = plain.original(span.start, span.end);
        }
        (before, after)
    }
    fn analyze(
        &self,
        text: &str,
        tokens: &[features::Token],
        bias: f32,
        sweep_repeats: bool,
        states: Option<&mut Vec<[f32; model::HIDDEN]>>,
    ) -> Vec<Span> {
        self.analyze_with_pack(text, tokens, bias, sweep_repeats, states, self.pack.as_ref())
    }

    pub(crate) fn analyze_with_pack(
        &self,
        text: &str,
        tokens: &[features::Token],
        bias: f32,
        sweep_repeats: bool,
        states: Option<&mut Vec<[f32; model::HIDDEN]>>,
        extra_pack: Option<&pack::Pack>,
    ) -> Vec<Span> {
        // Disguises (zero-width characters, "&#64;", full-width digits ...) are undone before
        // looking. Spans point back into the input, so the disguised bytes are what is replaced.

        let mut spans: Vec<Span> =
            self.rules.find(text).into_iter().map(|(start, end, label)| Span { start, end, label }).collect();
        spans = merge(spans);
        spans.extend(self.model_spans(text, bias, &spans, tokens, states));
        let mut spans = merge(spans);
        if sweep_repeats {
            let repeats = sweep(text, &spans);
            spans.extend(repeats);
        }
        // Sweep separately so a custom rule cannot weaken core coverage or
        // accidentally turn a context-only match into a global identifier.
        if let Some(pack) = extra_pack {
            pack.extend(text, sweep_repeats, &mut spans);
        }
        merge(spans)
    }

    /// Returns the rewritten text and, for every replaced span, its stand-in.
    /// The seed only varies which stand-ins are chosen between documents.
    pub fn scrub(&self, text: &str, seed: u64, bias: f32) -> (String, Vec<(Span, String)>) {
        self.session(seed).scrub(text, bias)
    }

    /// Stateless scrub using an explicit borrowed pack (avoids duplicating `Scrubber` per pack).
    pub fn scrub_with_pack(
        &self,
        text: &str,
        seed: u64,
        bias: f32,
        extra_pack: Option<&pack::Pack>,
    ) -> (String, Vec<(Span, String)>) {
        self.session(seed).scrub_with_pack(text, bias, extra_pack)
    }

    /// For texts about the same people, such as the lines of one log: a value keeps one
    /// stand-in across calls.
    pub fn session(&self, seed: u64) -> Session<'_> {
        Session { scrubber: self, surrogates: Surrogates::new(seed) }
    }
}

pub struct Session<'a> {
    scrubber: &'a Scrubber,
    surrogates: Surrogates,
}

impl Session<'_> {
    pub fn scrub(&mut self, text: &str, bias: f32) -> (String, Vec<(Span, String)>) {
        self.scrub_with_pack(text, bias, self.scrubber.pack.as_ref())
    }

    pub fn scrub_with_pack(
        &mut self,
        text: &str,
        bias: f32,
        extra_pack: Option<&pack::Pack>,
    ) -> (String, Vec<(Span, String)>) {
        let spans = self.scrubber.detect_with_pack(text, bias, true, extra_pack);
        if spans.is_empty() {
            return (text.to_string(), Vec::new());
        }
        let lower = text.to_lowercase();
        let original = Original::new(&lower);
        // Longest names first, so "Priya Nair" decides which part is first and which is last.
        // Surrogates are chosen from the plain values, so "J\u{200b}ohn" and "John" stay one person.
        let value = |s: &Span| normalize::normalize(&text[s.start..s.end]).text.into_owned();
        let mut names: Vec<String> = spans.iter().filter(|s| s.label == "PERSON").map(value).collect();
        names.sort_by_key(|n| std::cmp::Reverse(n.len()));
        names.iter().for_each(|n| self.surrogates.learn_name(n, &original));

        let mut out = String::with_capacity(text.len());
        let mut copied = 0;
        let mut replaced = Vec::new();
        for span in spans {
            let new = self.surrogates.replace(span.label, &value(&span), &original);
            out.push_str(&text[copied..span.start]);
            out.push_str(&new);
            copied = span.end;
            replaced.push((span, new));
        }
        out.push_str(&text[copied..]);
        (out, replaced)
    }
}

/// True for a letter or digit (or accent) of a script that puts spaces between words. Chinese,
/// Japanese, Thai and the like do not, and Korean particles attach straight to names, so a name
/// next to their characters is still a whole word.
pub(crate) fn joins_words(c: char) -> bool {
    (c.is_alphanumeric() || ('\u{0300}'..='\u{036F}').contains(&c))
        && !matches!(c,
            '\u{0E00}'..='\u{0EFF}' // Thai, Lao
            | '\u{0F00}'..='\u{109F}' // Tibetan, Myanmar
            | '\u{1780}'..='\u{17FF}' // Khmer
            | '\u{3000}'..='\u{312F}' // Japanese marks and kana, Bopomofo
            | '\u{31F0}'..='\u{4DBF}' // more kana, CJK extension A
            | '\u{4E00}'..='\u{9FFF}' // CJK ideographs
            | '\u{AC00}'..='\u{D7AF}' // Hangul
            | '\u{F900}'..='\u{FAFF}' // CJK compatibility ideographs
            | '\u{FF66}'..='\u{FF9F}' // half-width kana
            | '\u{20000}'..='\u{3FFFF}' // later CJK extensions
        )
}

/// True if byte position `at` falls inside a word.
pub(crate) fn splits_a_word(text: &str, at: usize) -> bool {
    text[..at].ends_with(joins_words) && text[at..].starts_with(joins_words)
}

/// A span must start and end on a letter or digit: a lone "-" or a stray bracket identifies
/// nobody, and replacing it would only damage the text.
fn trim(text: &str, span: Span) -> Option<Span> {
    let edge = |c: char| !c.is_alphanumeric();
    let value = &text[span.start..span.end];
    let start = span.start + (value.len() - value.trim_start_matches(edge).len());
    let end = span.start + value.trim_end_matches(edge).len();
    (start < end).then_some(Span { start, end, ..span })
}

/// Sorts spans and joins overlapping ones. The span that starts first (and is longest)
/// keeps its label, so a whole email wins over a name found inside it.
fn merge(mut spans: Vec<Span>) -> Vec<Span> {
    spans.sort_by_key(|s| (s.start, std::cmp::Reverse(s.end)));
    let mut out: Vec<Span> = Vec::new();
    for span in spans {
        match out.last_mut() {
            Some(last) if span.start < last.end => last.end = last.end.max(span.end),
            _ => out.push(span),
        }
    }
    out
}

/// A capitalized word of at least three letters.
fn is_name_part(word: &str) -> bool {
    word.len() >= 3 && word.starts_with(char::is_uppercase) && word.chars().all(char::is_alphabetic)
}

/// The sweep copies a lone word only if the detector found at least one in SHARE of its copies.
const SHARE: usize = 3;

/// Once a value is known to be PII, find every other copy of it in the document
/// (quoted replies, signatures), even where the model missed it.
fn sweep(text: &str, spans: &[Span]) -> Vec<Span> {
    if spans.is_empty() {
        return Vec::new();
    }
    let mut full_values = BTreeMap::new();
    let mut name_parts = BTreeSet::new();
    // Lone words other than capitalised names, with how often the detector itself found each.
    let mut lone_words: HashMap<String, usize> = HashMap::new();
    for span in spans {
        let value = &text[span.start..span.end];
        // A lone character would be swept into ordinary words, even a Chinese one.
        if value.len() < 3 || value.chars().nth(1).is_none() {
            continue;
        }
        // Single name parts must match case exactly: "May" the person, not "may" the verb.
        if span.label == "PERSON" {
            name_parts.extend(value.split_whitespace().filter(|p| is_name_part(p)));
            if is_name_part(value) {
                continue;
            }
        }
        // Short codes collide often. Each occurrence needs independent evidence.
        if matches!(span.label, "ID" | "SECRET") && value.len() <= 4 && value.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        // ASCII lower-casing never changes byte offsets.
        let key = value.to_ascii_lowercase();
        if value.chars().all(char::is_alphabetic) {
            *lone_words.entry(key.clone()).or_default() += 1;
        }
        full_values.insert(key, span.label);
    }

    if full_values.is_empty() && name_parts.is_empty() {
        return Vec::new();
    }
    let has_spell = !name_parts.is_empty() && text.as_bytes().windows(5).any(|w| w.eq_ignore_ascii_case(b"spell"));
    let lower = if !full_values.is_empty() || has_spell { Some(text.to_ascii_lowercase()) } else { None };
    let mut found = if let Some(ref lower) = lower {
        let (values, labels): (Vec<String>, Vec<&'static str>) = full_values.into_iter().unzip();
        let mut hits = find_words(lower, &values, |i| labels[i]);
        // A lone word is often a misfire on an ordinary one ("self", "the"), and copying it would
        // blank it all through the text. A real name, the detector mostly finds by itself.
        if !lone_words.is_empty() && !hits.is_empty() {
            let mut copies: HashMap<&str, usize> = HashMap::new();
            for span in &hits {
                *copies.entry(&lower[span.start..span.end]).or_default() += 1;
            }
            hits.retain(|s| {
                let word = &lower[s.start..s.end];
                lone_words.get(word).is_none_or(|&detected| detected * SHARE >= copies[word])
            });
        }
        hits
    } else {
        Vec::new()
    };
    let parts: Vec<&str> = name_parts.into_iter().collect();
    found.extend(find_words(text, &parts, |_| "PERSON"));
    // Only expand a name already detected in this conversation. A spelling
    // prompt alone is insufficient evidence to redact arbitrary initials.
    if has_spell {
        let lower = lower.as_deref().unwrap();
        let mut spellings = Vec::new();
        for part in parts.into_iter().filter(|p| p.is_ascii() && p.len() <= 64) {
            let letters: Vec<_> = part.to_ascii_lowercase().chars().map(|c| c.to_string()).collect();
            spellings.push(letters.join(" "));
            spellings.push(letters.join("-"));
        }
        found.extend(find_words(lower, &spellings, |_| "PERSON"));
    }
    found
}

/// Every whole-word occurrence of any pattern, in a single pass over the text.
fn find_words<P: AsRef<[u8]>>(text: &str, patterns: &[P], label: impl Fn(usize) -> &'static str) -> Vec<Span> {
    if patterns.is_empty() {
        return Vec::new();
    }
    // Fast zero-allocation path for small pattern sets: avoids building an Aho-Corasick NFA
    // (~60 KB alloc) on every document. Bounded by text size so large documents stay O(text.len()).
    if patterns.len() <= 4 || (patterns.len() <= 16 && text.len() <= 16_384) {
        let mut out = Vec::new();
        let mut all_utf8 = true;
        for (idx, pat) in patterns.iter().enumerate() {
            let Ok(needle) = std::str::from_utf8(pat.as_ref()) else {
                all_utf8 = false;
                break;
            };
            if needle.is_empty() {
                continue;
            }
            let mut offset = 0;
            while let Some(pos) = text[offset..].find(needle) {
                let start = offset + pos;
                let end = start + needle.len();
                if !splits_a_word(text, start) && !splits_a_word(text, end) {
                    out.push(Span { start, end, label: label(idx) });
                }
                let step = text[start..].chars().next().map_or(1, char::len_utf8);
                offset = start + step;
            }
        }
        if all_utf8 {
            return out;
        }
    }
    // Not the DFA that `new` picks for a few patterns: building it takes quadratic time for a
    // long value that repeats itself, such as "c.c.c. ... .com".
    // Building fails only for absurdly large pattern sets; the values already found are still removed.
    let Ok(matcher) = AhoCorasick::builder().kind(Some(AhoCorasickKind::ContiguousNFA)).build(patterns) else {
        return Vec::new();
    };
    matcher
        .find_overlapping_iter(text)
        .filter(|m| !splits_a_word(text, m.start()) && !splits_a_word(text, m.end()))
        .map(|m| Span { start: m.start(), end: m.end(), label: label(m.pattern().as_usize()) })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sweep_finds_repeats_but_not_look_alike_words() {
        let text = "May Chen wrote. > may chen said May I ask? Maybe.";
        let known = [Span { start: 0, end: 8, label: "PERSON" }];
        let found: Vec<&str> = sweep(text, &known).iter().map(|s| &text[s.start..s.end]).collect();
        assert!(found.contains(&"may chen"));
        assert!(!found.contains(&"may") && !found.contains(&"Maybe"));
    }

    #[test]
    fn a_single_capitalized_name_does_not_sweep_the_lower_case_word() {
        let text = "Thanks May. You may go, May.";
        let known = [Span { start: 7, end: 10, label: "PERSON" }];
        let found: Vec<usize> = sweep(text, &known).iter().map(|s| s.start).collect();
        assert_eq!(found, [7, 24]);
    }

    #[test]
    fn sweep_finds_repeats_next_to_unspaced_scripts_but_not_lone_lower_case_words() {
        let text = "Priya Nair here. 您好Priya Nair先生. self, self, self and self.";
        let known = [
            Span { start: 0, end: 10, label: "PERSON" },
            Span { start: text.find("self").unwrap(), end: text.find("self").unwrap() + 4, label: "ID" },
        ];
        let found: Vec<&str> = sweep(text, &known).iter().map(|s| &text[s.start..s.end]).collect();
        assert_eq!(found.iter().filter(|f| **f == "Priya Nair").count(), 2, "{found:?}");
        assert!(!found.contains(&"self"));
        // The same word found by the detector at least a third of the time is copied.
        let text = "ask victor. victor said so. victor?";
        let found = sweep(text, &[Span { start: 4, end: 10, label: "PERSON" }]);
        assert_eq!(found.len(), 3);
    }

    #[test]
    fn punctuation_is_trimmed_off_model_spans() {
        let span = |start, end| Span { start, end, label: "PHONE" };
        assert_eq!(trim("|-|", span(1, 2)), None);
        assert_eq!(trim("(415) x", span(0, 5)), Some(span(1, 4)));
    }

    #[test]
    fn overlapping_spans_become_one() {
        let span = |start, end, label| Span { start, end, label };
        let merged = merge(vec![span(3, 6, "PERSON"), span(0, 10, "EMAIL"), span(12, 14, "ID")]);
        assert_eq!(merged, [span(0, 10, "EMAIL"), span(12, 14, "ID")]);
    }
}
