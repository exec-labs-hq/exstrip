//! The way back. A text is scrubbed, an assistant writes about the safe version, and `restore`
//! puts the real values into that reply on the user's own machine.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

use aho_corasick::AhoCorasick;

use crate::{splits_a_word, Span};

/// The (stand-in, real value) pairs of a scrubbed text, each once: what `restore` needs.
/// `replaced` is what `Scrubber::scrub` returned for `text`.
pub fn restore_map(text: &str, replaced: &[(Span, String)]) -> Vec<(String, String)> {
    let mut seen = HashSet::new();
    replaced
        .iter()
        .map(|(span, stand_in)| (stand_in.clone(), text[span.start..span.end].to_string()))
        .filter(|pair| seen.insert(pair.clone()))
        .collect()
}

/// Puts real values back where `reply` names their stand-ins. Full names are also restored part
/// by part, because a reply often says only "Maria" for the stand-in "Maria Lopez".
pub fn restore(reply: &str, pairs: &[(String, String)]) -> String {
    let map = meanings(pairs);
    let Ok(matcher) = AhoCorasick::new(map.iter().map(|(stand_in, _)| stand_in)) else {
        return reply.to_string(); // only for absurdly large maps; the reply stays safe
    };
    // Whole words only: the stand-in "Ann" must not turn "Annual" into something else.
    let mut hits: Vec<_> = matcher
        .find_overlapping_iter(reply)
        .filter(|hit| !splits_a_word(reply, hit.start()) && !splits_a_word(reply, hit.end()))
        .collect();
    // At each place the longest stand-in wins, such as a full name over its first part.
    hits.sort_by_key(|hit| (hit.start(), Reverse(hit.end())));

    let mut out = String::with_capacity(reply.len());
    let mut copied = 0;
    for hit in hits {
        if hit.start() >= copied {
            let (stand_in, real) = map[hit.pattern().as_usize()];
            out.push_str(&reply[copied..hit.start()]);
            // A stand-in with two meanings stays, and hides the shorter ones inside it.
            out.push_str(real.unwrap_or(stand_in));
            copied = hit.end();
        }
    }
    out.push_str(&reply[copied..]);
    out
}

/// Each stand-in once with what to put back, from the pairs and from the part-by-part pairs of
/// names. Only names are split: splitting "12 Maple Street" would turn every "Street" in a reply
/// into part of a real address. None marks a stand-in with two meanings, which happens when the
/// maps of several texts are merged: leaving it in the reply is better than guessing.
fn meanings(pairs: &[(String, String)]) -> Vec<(&str, Option<&str>)> {
    let is_name = |s: &str| s.chars().all(|c| c.is_alphabetic() || c.is_whitespace() || ".,'’-".contains(c));
    let mut parts: Vec<(&str, &str)> = Vec::new();
    for (stand_in, real) in pairs {
        if !is_name(stand_in) || !is_name(real) {
            continue;
        }
        let words = |s| <str>::split(s, |c: char| !c.is_alphabetic()).filter(|w| !w.is_empty());
        let (new, old): (Vec<&str>, Vec<&str>) = (words(stand_in).collect(), words(real).collect());
        if new.len() > 1 && new.len() == old.len() {
            // Single letters are initials, which were never replaced.
            parts.extend(new.into_iter().zip(old).filter(|(new, _)| new.chars().count() > 1));
        }
    }
    let mut meanings: HashMap<&str, Option<&str>> = HashMap::new();
    for (stand_in, real) in pairs.iter().map(|(a, b)| (a.as_str(), b.as_str())).chain(parts) {
        if !stand_in.is_empty() {
            let known = meanings.entry(stand_in).or_insert(Some(real));
            // Case alone does not make two meanings: an email keeps one stand-in in any case.
            if known.is_some_and(|k| k.to_lowercase() != real.to_lowercase()) {
                *known = None;
            }
        }
    }
    meanings.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|&(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn full_names_parts_and_possessives_come_back() {
        let map = pairs(&[("Maria Lopez", "Priya Nair"), ("maria@post.example", "priya@acme.in")]);
        let reply = "Dear Maria, Maria Lopez's mail is maria@post.example. Regards, Lopez";
        assert_eq!(restore(reply, &map), "Dear Priya, Priya Nair's mail is priya@acme.in. Regards, Nair");
    }

    #[test]
    fn look_alike_words_are_left_alone() {
        assert_eq!(restore("Annual plan for Ann.", &pairs(&[("Ann", "Zoe")])), "Annual plan for Zoe.");
    }

    #[test]
    fn only_names_are_restored_part_by_part() {
        let map = pairs(&[("412 Maple Street", "12 MG Road")]);
        let reply = "We met on Harbor Street; 412 people attended.";
        assert_eq!(restore(reply, &map), reply);
        assert_eq!(restore("412 Maple Street", &map), "12 MG Road");
    }

    #[test]
    fn a_stand_in_with_two_meanings_is_left_alone() {
        // The maps of two texts, merged: "Maria" and "[SECRET_1]" each mean two things.
        let map = pairs(&[
            ("Maria Lopez", "Priya Nair"),
            ("Maria Smith", "John Roe"),
            ("[SECRET_1]", "hunter2"),
            ("[SECRET_1]", "swordfish"),
        ]);
        let reply = "Maria told Maria Lopez and Maria Smith: [SECRET_1]";
        assert_eq!(restore(reply, &map), "Maria told Priya Nair and John Roe: [SECRET_1]");
    }

    #[test]
    fn stand_ins_next_to_unspaced_scripts_are_restored() {
        let map = pairs(&[("Gregorio", "Priya")]);
        assert_eq!(restore("您好Gregorio先生, Gregorioさん", &map), "您好Priya先生, Priyaさん");
        assert_eq!(restore("Gregorios", &map), "Gregorios");
    }

    #[test]
    fn tags_restore_even_when_glued_to_words() {
        let map = pairs(&[("[SECRET_1]", "s3cr3t")]);
        assert_eq!(restore("Bearer[SECRET_1]x", &map), "Bearers3cr3tx");
    }

    #[test]
    fn a_shorter_stand_in_is_used_where_the_longer_one_splits_a_word() {
        let map = pairs(&[("Maria Lopez", "Priya Nair")]);
        assert_eq!(restore("Maria Lopezz", &map), "Priya Lopezz");
    }
}
