use exstrip::{learn::learn, pack::Pack, Scrubber, RECALL_BIAS};

const BADGE: &str = r#"
[[rule]]
name = 'BADGE'
format = 'AB\#^@?#{6,8}'
catch = ['AB#Az4123456','AB#AAZ12345678']
skip = ['AB#az4123456','AB#AAZ123456789','XAB#AAZ123456']
"#;

#[test]
fn bounded_format_and_atomic_validation() {
    let pack = Pack::parse(BADGE).unwrap();
    let text = "🎟 AB#Az4123456 AB#AAZ12345678";
    assert_eq!(pack.matches(text).len(), 2);
    for invalid in ["#{}", "#{0,4}", "#{8,3}", "#{6,8", "#{1,100}", "#*", "#\\"] {
        assert!(Pack::parse(&BADGE.replace("#{6,8}", invalid)).is_err(), "{invalid}");
    }
    assert!(Pack::parse(&BADGE.replace("skip =", "unknown =")).is_err());
    assert!(Pack::parse(&BADGE.replace("XAB#", "AB#")).is_err());
    assert!(Pack::parse(&format!("{BADGE}{BADGE}")).is_err());
    assert!(Pack::parse(&BADGE.replace("catch =", "catch = []\n#")).is_err());
}

#[test]
fn context_policy_and_overrides() {
    for (value, expected) in [("123", 1), ("4821", 1), ("7748291", 2)] {
        let source = learn("CASE", &[value], Some("case")).unwrap();
        let text = format!("case: {value}, later {value}");
        for (policy, count) in [("", expected), ("repeat='context'", 1), ("repeat='global'", 2)] {
            let pack = Pack::parse(&format!("{source}{policy}")).unwrap();
            assert_eq!(pack.matches(&text).len(), count);
            assert!(pack.matches(&format!("case:\n{value}")).is_empty());
            assert!(pack.matches(&format!("showcase: {value}")).is_empty());
        }
    }
}

#[test]
fn disguise_offsets_and_no_loss_on_overlap() {
    let source = learn("BADGE", &["STAFF_927411", "STAFF_000000"], None).unwrap();
    assert!(!source.contains("927411") && !source.contains("STAFF_000000"));
    let text = "🎟 STAFF_１\u{200b}２３４５６, STAFF_123456@example.org";
    let mut gate = Scrubber::new(include_bytes!("../model/exstrip-nano.bin")).unwrap();
    let before = gate.detect(text, RECALL_BIAS, true);
    gate.swap_pack(Some(Pack::parse(&source).unwrap()));
    let after = gate.detect(text, RECALL_BIAS, true);
    assert_eq!(&text[after[0].start..after[0].end], "STAFF_１\u{200b}２３４５６");
    for old in &before {
        assert!(after.iter().any(|s| s.start <= old.start && s.end >= old.end));
    }
    gate.swap_pack(None);
    assert_eq!(before, gate.detect(text, RECALL_BIAS, true));
}

#[test]
fn bundled_packs_load() {
    for source in [
        include_str!("../packs/india.toml"),
        include_str!("../packs/healthcare.toml"),
        include_str!("../packs/finance.toml"),
    ] {
        Pack::parse(source).unwrap();
    }
}

#[test]
fn single_pass_pack_diff_and_shared_arc_pack_match_baseline() {
    use std::sync::Arc;
    let pack = Arc::new(Pack::parse(BADGE).unwrap());
    let mut gate = Scrubber::new(include_bytes!("../model/exstrip-nano.bin")).unwrap();
    let text = "Hi, I'm Priya Nair. Badge AB#Az4123456 and AB#AAZ12345678.";
    let (before_fast, after_fast) = gate.detect_with_and_without_pack(text, RECALL_BIAS, true, &pack);
    let before_ref = gate.detect(text, RECALL_BIAS, true);
    gate.swap_pack(Some(Pack::parse(BADGE).unwrap()));
    let after_ref = gate.detect(text, RECALL_BIAS, true);
    assert_eq!(before_fast, before_ref);
    assert_eq!(after_fast, after_ref);

    let mut session = gate.identity_session_with(42, exstrip::locale::Locale::EnIn, true).unwrap();
    session.set_shared_pack(Some(Arc::clone(&pack)));
    let out = session.strip(text, RECALL_BIAS);
    assert!(!out.text.contains("4123456") && !out.text.contains("12345678"));
}
