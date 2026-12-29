//! Data-only, additive identifiers. A literal prefix or field marker indexes each
//! bounded matcher. No pack can suppress an existing detection.
use crate::{find_words, normalize, splits_a_word, Span};
use aho_corasick::AhoCorasick;
use regex_lite::Regex;
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    rule: Vec<Spec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    name: String,
    format: String,
    #[serde(default)]
    near: Vec<String>,
    repeat: Option<Repeat>,
    catch: Vec<String>,
    skip: Vec<String>,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Repeat {
    Global,
    Context,
}

struct Rule {
    value: Regex,
    field: bool,
    repeat: Option<Repeat>,
}

pub struct Pack {
    index: AhoCorasick,
    owners: Vec<usize>,
    rules: Vec<Rule>,
}

// Translate only our grammar, escaping every regex metacharacter in literal text.
fn compile(format: &str) -> Result<(String, Regex), String> {
    let mut pattern = String::from("^");
    let mut prefix = String::new();
    let mut width = 0;
    let mut has_slot = false;
    let mut chars = format.chars().peekable();
    while let Some(ch) = chars.next() {
        let slot = match ch {
            '#' => "[0-9]",
            '@' => "[a-zA-Z]",
            '^' => "[A-Z]",
            '?' => "[a-zA-Z0-9]",
            '{' | '}' => return Err("unexpected brace".into()),
            _ => {
                let c = if ch == '\\' { chars.next().ok_or("dangling escape")? } else { ch };
                if !c.is_ascii_graphic() && c != ' ' {
                    return Err("use printable ASCII formats".into());
                }
                if !has_slot {
                    prefix.push(c);
                }
                if r"\.+*?()|[]{}^$".contains(c) {
                    pattern.push('\\');
                }
                pattern.push(c);
                width += 1;
                continue;
            }
        };
        has_slot = true;
        pattern.push_str(slot);
        if chars.next_if_eq(&'{').is_some() {
            let mut range = String::new();
            loop {
                match chars.next() {
                    Some('}') => break,
                    Some(c @ ('0'..='9' | ',')) => range.push(c),
                    _ => return Err("invalid width".into()),
                }
            }
            let (a, b) = range.split_once(',').unwrap_or((&range, &range));
            let number = |s: &str| s.parse::<u8>().map_err(|_| "invalid width");
            let (min, max) = (number(a)?, number(b)?);
            if min == 0 || min > max {
                return Err("invalid width range".into());
            }
            pattern.push_str(&format!("{{{min},{max}}}"));
            width += max as usize;
        } else {
            width += 1;
        }
    }
    if !has_slot || width > 96 {
        return Err("expected bounded format with slots (maximum 96 characters)".into());
    }
    Ok((prefix, Regex::new(&pattern).map_err(|_| "invalid format")?))
}

impl Pack {
    pub fn parse(source: &str) -> Result<Self, String> {
        if source.len() > 65536 {
            return Err("pack exceeds 64 KiB".into());
        }
        let file: File = toml::from_str(source)
            .map_err(|e| format!("invalid pack TOML near byte {}", e.span().map_or(0, |s| s.start)))?;
        if !(1..=128).contains(&file.rule.len()) {
            return Err("expected 1–128 rules".into());
        }
        let mut names = BTreeSet::new();
        let mut keys = vec![];
        let mut owners = vec![];
        let mut rules = vec![];
        for (i, spec) in file.rule.iter().enumerate() {
            if spec.name.trim().is_empty() || spec.name.len() > 64 || !names.insert(&spec.name) {
                return Err(format!("rule {} needs a unique short name", i + 1));
            }
            let (prefix, value) = compile(&spec.format).map_err(|e| format!("rule {}: {e}", i + 1))?;
            let field = !spec.near.is_empty();
            let anchors = if field { &spec.near[..] } else { std::slice::from_ref(&prefix) };
            if anchors.len() > 16
                || anchors.iter().map(|a| a.to_ascii_lowercase()).collect::<BTreeSet<_>>().len() != anchors.len()
                || anchors.iter().any(|a| a.trim().len() < 2 || a.len() > 48 || a.chars().any(char::is_control))
            {
                return Err(format!("rule {} needs a prefix or unique near markers (2–48 bytes)", i + 1));
            }
            keys.extend_from_slice(anchors);
            owners.extend(std::iter::repeat_n(i, anchors.len()));
            rules.push(Rule { value, field, repeat: spec.repeat });
        }
        let index =
            AhoCorasick::builder().ascii_case_insensitive(true).build(keys).map_err(|_| "pack index too large")?;
        let pack = Self { index, owners, rules };
        for (i, spec) in file.rule.iter().enumerate() {
            for (positive, cases) in [(true, &spec.catch), (false, &spec.skip)] {
                if cases.is_empty() {
                    return Err(format!("rule {} requires catch and skip tests", i + 1));
                }
                for (n, case) in cases.iter().enumerate() {
                    let plain = normalize::normalize(case);
                    let mut matched = false;
                    pack.scan(&plain.text, |owner, _| {
                        if owner == i {
                            matched = true;
                        }
                    });
                    if case.trim().is_empty() || positive != matched {
                        return Err(format!(
                            "rule {} failed {} test {}",
                            i + 1,
                            if positive { "catch" } else { "skip" },
                            n + 1
                        ));
                    }
                }
            }
        }
        Ok(pack)
    }

    fn scan(&self, text: &str, mut emit: impl FnMut(usize, Span)) {
        for m in self.index.find_overlapping_iter(text) {
            let i = self.owners[m.pattern().as_usize()];
            let rule = &self.rules[i];
            if splits_a_word(text, m.start()) {
                continue;
            }
            let start = if rule.field {
                let tail = &text[m.end()..];
                let gap = tail.bytes().take(33).take_while(|b| b" \t:=#-".contains(b)).count();
                if !(1..=32).contains(&gap) {
                    continue;
                }
                m.end() + gap
            } else {
                m.start()
            };
            if let Some(hit) = rule.value.find(&text[start..]) {
                let end = start + hit.end();
                if !splits_a_word(text, end) {
                    emit(i, Span { start, end, label: "ID" });
                }
            }
        }
    }

    pub fn matches(&self, text: &str) -> Vec<Span> {
        let mut hits = vec![];
        let plain = normalize::normalize(text);
        self.extend(&plain.text, true, &mut hits);
        for s in &mut hits {
            (s.start, s.end) = plain.original(s.start, s.end);
        }
        crate::merge(hits)
    }

    pub(crate) fn extend(&self, text: &str, sweep: bool, out: &mut Vec<Span>) {
        let mut repeats = BTreeSet::new();
        self.scan(text, |i, span| {
            let rule = &self.rules[i];
            let value = &text[span.start..span.end];
            let global = match rule.repeat {
                Some(Repeat::Global) => true,
                Some(Repeat::Context) => false,
                None => value.len() > 4 || !value.bytes().all(|b| b.is_ascii_digit()),
            };
            if sweep && rule.field && global {
                repeats.insert(value);
            }
            out.push(span);
        });
        if !repeats.is_empty() {
            out.extend(find_words(text, &repeats.into_iter().collect::<Vec<_>>(), |_| "ID"));
        }
    }
}
