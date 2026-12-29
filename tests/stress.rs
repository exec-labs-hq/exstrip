//! Adversarial inputs: the promises the scrubber keeps on any text.
//! Random documents come from a fixed seed, so every failure can be replayed.

use std::process::Command;
use std::sync::OnceLock;
use std::time::Instant;

use exstrip::{restore, Scrubber, RECALL_BIAS};

const MODEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/model/exstrip-nano.bin");

fn scrubber() -> &'static Scrubber {
    static SCRUBBER: OnceLock<Scrubber> = OnceLock::new();
    SCRUBBER.get_or_init(|| Scrubber::new(&std::fs::read(MODEL).expect("missing model/exstrip-nano.bin")).unwrap())
}

/// Fragments that tend to break tokenizers, offsets and patterns: accents written two ways,
/// scripts whose marks split words, invisible characters, disguises and glued punctuation.
#[rustfmt::skip]
const FRAGMENTS: &[&str] = &[
    "Priya Nair", "PRIYA NAIR", "priya nair", "John Smith", "May", "Will", "O'Brien", "Anne-Marie Dubois",
    "Jos\u{e9} Garc\u{ed}a", "Jose\u{301} Perez", "प\u{94d}रिया", "李小龙", "Мария Иванова", "J. K.", "İstanbul",
    "priya.nair@acme.in", "a [at] b (dot) com", "x<b>@</b>y.org", "+91 98765 43210", "(415) 555-0134",
    "524-71-9930", "4111 1111 1111 1111", "GB82 WEST 1234 5698 7654 32", "ACCT-48291", "203.45.117.9",
    "call", "my name is", "Dear", "Thanks,", "ERR-48291", "v2.14.3", "2024-01-15", "12 Baker Street",
    "\n", "> ", "\t", "\r\n", "@", "[at]", "(dot)", "<x>", ".", ",", "-", "+", "(", ")", "—", "…", "ß",
    "😀", "\0", "\u{200b}", "\u{202e}",
];

/// SplitMix64: enough randomness for test inputs, and the same inputs on every run.
struct Random(u64);

impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % n as u64) as usize
    }

    /// Up to 40 fragments, sometimes glued together with nothing in between.
    fn document(&mut self) -> String {
        let mut text = String::new();
        for _ in 0..self.below(40) {
            text.push_str(FRAGMENTS[self.below(FRAGMENTS.len())]);
            text.push_str([" ", " ", " ", "", "\n"][self.below(5)]);
        }
        text
    }
}

#[test]
fn random_documents_give_valid_spans_and_a_faithful_rewrite() {
    let mut random = Random(1);
    for seed in 0..80 {
        let text = random.document();
        let spans = scrubber().detect(&text, RECALL_BIAS, true);
        let mut end = 0;
        for span in &spans {
            assert!(end <= span.start && span.start < span.end, "overlapping or empty: {spans:?} in {text:?}");
            assert!(text.is_char_boundary(span.start) && text.is_char_boundary(span.end), "{span:?} in {text:?}");
            end = span.end;
        }

        let (safe, replaced) = scrubber().scrub(&text, seed, RECALL_BIAS);
        assert!(replaced.iter().map(|(span, _)| span).eq(&spans));
        // Everything outside the spans comes through byte for byte.
        let mut rebuilt = String::new();
        let mut copied = 0;
        for (span, new) in &replaced {
            rebuilt.push_str(&text[copied..span.start]);
            rebuilt.push_str(new);
            copied = span.end;
        }
        rebuilt.push_str(&text[copied..]);
        assert_eq!(safe, rebuilt);
    }
}

/// A huge bias marks almost every token, which drives every stand-in routine with odd values:
/// emoji, combining marks, NUL, lone punctuation, very long tokens.
#[test]
fn extreme_biases_and_odd_runs_do_not_panic() {
    let runs = ["@", "(at)", "\0", "\u{301}", "😀", "+1 ", "4111 ", "a<b>", "ß ", "1.1.1.", "-", " "];
    for unit in runs {
        let text = format!("{}{}", unit.repeat(100), "A".repeat(500));
        for bias in [-1e9, RECALL_BIAS, 1e9] {
            scrubber().scrub(&text, 0, bias);
        }
    }
}

#[test]
fn a_name_is_found_wherever_it_lands_relative_to_the_window_edge() {
    // The model reads 4096 tokens at a time; a name on that edge must score like any other.
    let found = |filler: usize| -> Vec<String> {
        let text = format!("{}Please contact Priya Nair today. {}", "ok ".repeat(filler), "ok ".repeat(40));
        let spans = scrubber().detect(&text, RECALL_BIAS, false);
        spans.iter().map(|s| text[s.start..s.end].to_string()).collect()
    };
    assert_eq!(found(40), ["Priya Nair"]);
    // With 4093 words in front, the two halves of the name fall into different windows.
    for filler in [4092, 4093, 4094] {
        assert_eq!(found(filler), ["Priya Nair"], "name starting at token {}", filler + 2);
    }
}

#[test]
fn command_line_offsets_count_characters_not_bytes() {
    // Python slices by character, so every multi-byte character before a span must shift it.
    let text = "Ünïcödé 😀 note: mail priya.nair@acme.in — or call +91 98765 43210 ✔";
    let input = concat!(env!("CARGO_TARGET_TMPDIR"), "/offsets.jsonl");
    std::fs::write(input, serde_json::json!({ "text": text }).to_string() + "\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_exstrip")).args(["detect", MODEL, input]).output().unwrap();
    let line: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();

    let chars: Vec<char> = text.chars().collect();
    let at = |v: &serde_json::Value| v.as_u64().unwrap() as usize;
    let from_cli: Vec<String> = line["spans"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| chars[at(&s["start"])..at(&s["end"])].iter().collect())
        .collect();
    let spans = scrubber().detect(text, RECALL_BIAS, true);
    let from_library: Vec<&str> = spans.iter().map(|s| &text[s.start..s.end]).collect();
    assert_eq!(from_cli, from_library);
    assert!(from_library.contains(&"priya.nair@acme.in"));
}

#[test]
fn a_ticket_comes_back_exactly_after_restore() {
    let text = "Hi, I'm Priya Nair (priya.nair@acme.in, +91 98765 43210).\n\
                Ask Tom Becker about ACCT-48291. Thanks, Priya";
    let (safe, replaced) = scrubber().scrub(text, 0, RECALL_BIAS);
    assert!(!safe.contains("Priya") && !safe.contains("48291"), "{safe}");
    let pairs: Vec<(String, String)> =
        replaced.iter().map(|(span, new)| (new.clone(), text[span.start..span.end].to_string())).collect();
    assert_eq!(restore(&safe, &pairs), text);
}

/// The sweep builds a matcher from the values it found. A value that repeats itself, such as
/// "c.c.c. ... x@b.com", made that matcher quadratic to build: 40 000 characters took 90 s.
#[test]
#[cfg_attr(debug_assertions, ignore = "timing test: run with cargo test --release")]
fn a_long_repetitive_value_does_not_stall_the_sweep() {
    let text = format!("mail {}x@b.com please", "c.".repeat(10_000));
    let started = Instant::now();
    let spans = scrubber().detect(&text, RECALL_BIAS, true);
    assert!(spans.iter().any(|s| s.end - s.start > 20_000), "the whole address should be found");
    assert!(started.elapsed().as_secs() < 8, "took {:?}", started.elapsed());
}

const V4: &[u8] = include_bytes!("../model/exstrip-nano.bin");
/// The identity weights at the end of the file: a threshold, then five layers of int8 tensors with one f32 scale each.
const LINKER: usize = 4 + (96 * 32 + 32) + (96 * 32 + 32) + (32 + 1) + (10 * 16 + 16) + (16 * 3 + 3) + 10 * 4;

#[test]
fn v4_fits_the_size_limit_and_refuses_corrupt_files() {
    use exstrip::features::{FIRST_NAMES, LAST_NAMES};
    assert!(V4.len() + FIRST_NAMES.len() + LAST_NAMES.len() <= 1_500_000);
    assert_eq!(&V4[..4], b"EX4D");
    let identity = V4.len() - LINKER;
    for n in [0, 4, identity - 1, identity, identity + 5, V4.len() - 1] {
        assert!(Scrubber::new(&V4[..n]).is_err());
    }
    assert!(Scrubber::new(&[V4, &[0]].concat()).is_err());
    // The threshold and the scale of the first identity tensor.
    for i in [identity, identity + 4] {
        let mut broken = V4.to_vec();
        broken[i..i + 4].copy_from_slice(&f32::NAN.to_le_bytes());
        assert!(Scrubber::new(&broken).is_err());
    }
    // The detector alone still works, without identity.
    assert!(Scrubber::new(&V4[4..identity]).unwrap().identity_session(0).is_err());
    assert!(scrubber().identity_session(0).is_ok());
}

#[test]
fn v3_fuzz_restoration_parity_and_window_edges() {
    let engine = Scrubber::new(V4).unwrap();
    let mut rng = Random(187);
    for i in 0..512 {
        let mut d = rng.document();
        if i < 8 {
            d = format!("{} {d} J\u{200b}ohn Smith, test@example.org", "ok ".repeat(4092 + i));
        }
        let mut scope = engine.identity_session(i as u64).unwrap();
        let (safe, assignments) = scope.protect(&d, RECALL_BIAS);
        let expected = scrubber().detect(&d, RECALL_BIAS, true);
        assert!(assignments.iter().map(|a| &a.span).eq(expected.iter()));
        assert!(assignments
            .iter()
            .all(|a| a.score.is_finite() && a.candidates.len() <= 32 && !d.contains(&a.replacement)));
        assert_eq!(restore(&safe, scope.mappings()), d);
    }
}

#[test]
fn v3_isolated_scopes_and_long_history() {
    let engine = Scrubber::new(V4).unwrap();
    let mut a = engine.identity_session(13).unwrap();
    let mut b = engine.identity_session(14).unwrap();
    let mut turns = vec![];
    for i in 0..512 {
        let text = format!("Please call Priya Nair (staff: EMP-{}). Contact person{i}@example.org.", 10000 + i);
        let (safe, items) = a.protect(&text, RECALL_BIAS);
        assert!(items.iter().all(|x| x.candidates.len() <= 32));
        assert!(!safe.contains("Priya Nair") && !safe.contains("@example.org"));
        turns.push((text, safe));
    }
    let (other, items) = b.protect(&turns[0].0, RECALL_BIAS);
    assert!(items.iter().all(|item| !item.linked));
    assert_ne!(other, turns[0].1);
    assert_eq!(restore(&turns[0].1, b.mappings()), turns[0].1);
    assert_eq!(
        restore(&turns.iter().map(|x| x.1.as_str()).collect::<Vec<_>>().join("\n"), a.mappings()),
        turns.iter().map(|x| x.0.as_str()).collect::<Vec<_>>().join("\n")
    );
}

#[test]
fn v3_conflicting_badges_and_ambiguity_veto_same_spelling() {
    let engine = Scrubber::new(V4).unwrap();
    let mut scope = engine.identity_session(7).unwrap();
    let mut ids = vec![];
    for who in ["John Smith (ID: EMP-12345)", "John Smith (ID: EMP-67890)", "John Smith (disputed)"] {
        let m = engine.mentions(who, &[(0, 10, "PERSON")]).unwrap().pop().unwrap();
        let (id, _, ambiguous, linked) = scope.assign(m);
        assert!(!linked && !ids.contains(&id));
        if who.ends_with("(disputed)") {
            assert!(ambiguous);
        }
        ids.push(id);
    }
}

#[test]
fn v31_honorific_gender_generational_and_left_badge_vetoes() {
    let engine = Scrubber::new(V4).unwrap();
    // 1. Masculine vs feminine honorifics must never merge.
    let mut s1 = engine.identity_session(101).unwrap();
    let m1 = engine.mentions("Mr. Bennet arrived.", &[(0, 10, "PERSON")]).unwrap().pop().unwrap();
    let m2 = engine.mentions("Mrs. Bennet replied.", &[(0, 11, "PERSON")]).unwrap().pop().unwrap();
    let (id1, _, _, _) = s1.assign(m1);
    let (id2, _, _, linked) = s1.assign(m2);
    assert!(!linked && id1 != id2, "Mr. Bennet and Mrs. Bennet must not merge");

    // 2. Generational suffixes Sr vs Jr must never merge.
    let mut s2 = engine.identity_session(102).unwrap();
    let g1 = engine.mentions("John Smith Sr signed.", &[(0, 13, "PERSON")]).unwrap().pop().unwrap();
    let g2 = engine.mentions("John Smith Jr signed.", &[(0, 13, "PERSON")]).unwrap().pop().unwrap();
    let (gid1, _, _, _) = s2.assign(g1);
    let (gid2, _, _, glinked) = s2.assign(g2);
    assert!(!glinked && gid1 != gid2, "Sr and Jr must not merge");

    // 3. Left-context prefix badges must veto conflicting same-name people.
    let mut s3 = engine.identity_session(103).unwrap();
    let b1 = engine.mentions("Badge EMP-11111: Priya Nair logged in.", &[(17, 27, "PERSON")]).unwrap().pop().unwrap();
    let b2 = engine.mentions("Badge EMP-22222: Priya Nair logged out.", &[(17, 27, "PERSON")]).unwrap().pop().unwrap();
    let (bid1, _, _, _) = s3.assign(b1);
    let (bid2, _, _, blinked) = s3.assign(b2);
    assert!(!blinked && bid1 != bid2, "Conflicting left-context badges must not merge");
}

#[test]
fn v32_meic_dt_retains_frequent_anchor_past_32_cluster_cap() {
    let engine = Scrubber::new(V4).unwrap();
    let mut scope = engine.identity_session(202).unwrap();
    // Introduce recurring main participant with badge twice (count = 2).
    let anchor1 =
        engine.mentions("Contact Priya Nair (badge: EMP-77777).", &[(8, 18, "PERSON")]).unwrap().pop().unwrap();
    let (main_id, _, _, _) = scope.assign(anchor1);
    let anchor2 =
        engine.mentions("Priya Nair (badge: EMP-77777) approved.", &[(0, 10, "PERSON")]).unwrap().pop().unwrap();
    let (again_id, _, _, linked) = scope.assign(anchor2);
    assert!(linked && again_id == main_id);

    // Flood with 40 distinct single-mention people (exceeding MAX_CLUSTERS = 32).
    for i in 0..40 {
        let text = format!("Guest{i} Person{i} (badge: EMP-{}) checked in.", 20000 + i);
        let end = text.find(" (badge").unwrap();
        let m = engine.mentions(&text, &[(0, end, "PERSON")]).unwrap().pop().unwrap();
        scope.assign(m);
    }

    // Main recurring participant must still be retained by MEIC-DT SAES and linked cleanly.
    let later = engine
        .mentions("Priya Nair (badge: EMP-77777) closed the ticket.", &[(0, 10, "PERSON")])
        .unwrap()
        .pop()
        .unwrap();
    let (final_id, _, _, final_linked) = scope.assign(later);
    assert!(final_linked && final_id == main_id, "MEIC-DT SAES must retain recurring anchor past 32-cluster cap");
}

#[test]
fn shared_context_does_not_establish_person_identity() {
    let engine = scrubber();
    for suffix in [" (case ID 712346)", " team Sales"] {
        let mut scope = engine.identity_session(10).unwrap();
        let mut ids = Vec::new();
        for name in ["James Smith", "Julia Smith"] {
            let text = format!("{name}{suffix}.");
            let mention = engine.mentions(&text, &[(0, name.len(), "PERSON")]).unwrap().pop().unwrap();
            ids.push(scope.assign(mention).0);
        }
        assert_ne!(ids[0], ids[1]);
        let surname = engine.mentions("Smith", &[(0, 5, "PERSON")]).unwrap().pop().unwrap();
        let (id, _, ambiguous, linked) = scope.assign(surname);
        assert!(ambiguous && !linked && !ids.contains(&id));
    }
}

#[test]
fn v33_unambiguous_partial_person_linking_and_guardrails() {
    let engine = scrubber();

    // 1. Single-person partial, repeated, honorific+surname, and initial+surname mentions link cleanly.
    {
        let mut session = engine.identity_session_with(42, exstrip::locale::Locale::EnIn, true).unwrap();
        let out1 = session
            .strip("Please contact Priya Nair (priya.nair@acme.in, +91 98765 43210). Priya handles our invoices.", 0.0);
        let people1: Vec<_> = out1.assignments.iter().filter(|a| a.span.label == "PERSON").collect();
        assert_eq!(people1.len(), 2, "expected Priya Nair + Priya: {people1:?}");
        assert_eq!(people1[0].entity, people1[1].entity);
        assert!(people1[1].linked && !people1[1].ambiguous);
        let parts: Vec<&str> = people1[0].replacement.split_whitespace().collect();
        assert_eq!(parts.len(), 2);
        assert_eq!(people1[1].replacement, parts[0]);

        // Second call in the same session: repeated given name, Ms. Nair, and P. Nair all link to entity 1.
        let out2 = session.strip(
            "Priya also asked if Ms. Nair needs to send another receipt, or if P. Nair can sign electronically.",
            0.0,
        );
        let people2: Vec<_> = out2.assignments.iter().filter(|a| a.span.label == "PERSON").collect();
        assert_eq!(people2.len(), 3, "expected Priya, Ms. Nair, P. Nair: {people2:?}");
        for p in &people2 {
            assert_eq!(p.entity, people1[0].entity, "expected link to entity 1: {p:?}");
            assert!(p.linked && !p.ambiguous, "expected clean link: {p:?}");
        }
        assert_eq!(people2[0].replacement, parts[0]);
        assert!(
            people2[1].replacement.ends_with(parts[1]),
            "expected surname {}: {}",
            parts[1],
            people2[1].replacement
        );
        assert!(
            people2[2].replacement.ends_with(parts[1]),
            "expected surname {}: {}",
            parts[1],
            people2[2].replacement
        );
    }

    // 2. Reverse order: given name first, then full name refines the same entity.
    {
        let mut session = engine.identity_session_with(42, exstrip::locale::Locale::EnIn, true).unwrap();
        let out = session.strip("Priya handles our invoices. Please contact Priya Nair for a copy.", 0.0);
        let people: Vec<_> = out.assignments.iter().filter(|a| a.span.label == "PERSON").collect();
        assert_eq!(people.len(), 2, "{people:?}");
        assert_eq!(people[0].entity, people[1].entity);
        assert!(people[1].linked && !people[1].ambiguous);
        assert!(people[1].replacement.starts_with(&people[0].replacement));
    }

    // 3. Anti-bridging: a partial anchor ("Priya") in Priya Nair's cluster must never merge "Priya Sharma".
    {
        let mut session = engine.identity_session_with(42, exstrip::locale::Locale::EnIn, true).unwrap();
        let out = session.strip(
            "Priya Nair opened the ticket. Priya uploaded the receipt. Then Priya Sharma joined and Sharma reviewed it.",
            0.0,
        );
        let people: Vec<_> = out.assignments.iter().filter(|a| a.span.label == "PERSON").collect();
        assert_eq!(people.len(), 4, "{people:?}");
        assert_eq!(people[0].entity, people[1].entity);
        assert_ne!(people[0].entity, people[2].entity, "Priya Sharma must not bridge into Priya Nair");
        assert!(!people[2].linked && !people[2].ambiguous);
        assert_eq!(people[2].entity, people[3].entity, "Sharma should link to Priya Sharma");
        assert!(people[3].linked && !people[3].ambiguous);
    }

    // 4. Multi-person ambiguity: two people sharing "Priya" keep a bare "Priya" ambiguous.
    {
        let mut session = engine.identity_session_with(42, exstrip::locale::Locale::EnIn, true).unwrap();
        let out = session.strip("Please contact Priya Nair and Priya Sharma. Priya handles our invoices.", 0.0);
        let people: Vec<_> = out.assignments.iter().filter(|a| a.span.label == "PERSON").collect();
        assert_eq!(people.len(), 3, "{people:?}");
        assert_ne!(people[0].entity, people[1].entity);
        assert!(people[2].ambiguous && !people[2].linked);
        assert_ne!(people[2].entity, people[0].entity);
        assert_ne!(people[2].entity, people[1].entity);
    }

    // 5. Conflicting explicit groups prevent forced structural partial linking.
    {
        let mut scope = engine.identity_session(99).unwrap();
        let m1 = engine.mentions("Priya Nair (team Finance) approved.", &[(0, 10, "PERSON")]).unwrap().pop().unwrap();
        let m2 = engine.mentions("Priya (team Engineering) deployed.", &[(0, 5, "PERSON")]).unwrap().pop().unwrap();
        let (id1, _, _, _) = scope.assign(m1);
        let (id2, _, _, linked) = scope.assign(m2);
        assert!(!linked && id1 != id2, "conflicting teams must not force-link partial name");
    }

    // 6. Sentence-ending "Sir." must not bleed masculine gender onto the next sentence's person.
    {
        let mut scope = engine.identity_session(100).unwrap();
        let m1 = engine.mentions("Yes, Sir. Priya Nair arrived.", &[(10, 20, "PERSON")]).unwrap().pop().unwrap();
        let m2 = engine.mentions("Ms. Nair replied.", &[(0, 8, "PERSON")]).unwrap().pop().unwrap();
        let (id1, _, _, _) = scope.assign(m1);
        let (id2, _, ambig, linked) = scope.assign(m2);
        assert!(linked && !ambig && id1 == id2, "Sir. from prior sentence must not conflict with Ms. Nair");
    }

    // 7. Left-adjacent honorifics ("Mr. Bennet", "Mrs. Bennet") render surnames when NER excludes the title.
    {
        let mut session = engine.identity_session_with(42, exstrip::locale::Locale::EnUs, true).unwrap();
        let out = session.strip("Mr. Bennet arrived early. Mrs. Bennet replied to the invite.", 0.0);
        let people: Vec<_> = out.assignments.iter().filter(|a| a.span.label == "PERSON").collect();
        assert_eq!(people.len(), 2, "{people:?}");
        assert_ne!(people[0].entity, people[1].entity);
        let (_, en_us_last) = exstrip::locale::Locale::EnUs.pools().unwrap();
        for p in &people {
            assert!(
                en_us_last.contains(&p.replacement.as_str()),
                "expected surname after Mr./Mrs., got {:?}",
                p.replacement
            );
        }
    }
}
