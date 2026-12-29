//! Regression tests for the V3 failure modes fixed in V4 and their neighbours.

use std::sync::OnceLock;

use exstrip::identity::Assignment;
use exstrip::{Scrubber, RECALL_BIAS};

fn scrubber() -> &'static Scrubber {
    static SCRUBBER: OnceLock<Scrubber> = OnceLock::new();
    SCRUBBER.get_or_init(|| Scrubber::new(include_bytes!("../model/exstrip-nano.bin")).unwrap())
}

fn found(text: &str) -> Vec<(&str, &str)> {
    let spans = scrubber().detect(text, RECALL_BIAS, true);
    spans.into_iter().map(|s| (&text[s.start..s.end], s.label)).collect()
}

/// What a fresh session decides about each person in the text, in order.
fn people(text: &str) -> Vec<Assignment> {
    let mut session = scrubber().identity_session(0).unwrap();
    session.protect(text, RECALL_BIAS).1.into_iter().filter(|a| a.span.label == "PERSON").collect()
}

#[test]
fn a_sentence_opener_is_not_part_of_a_name() {
    for text in [
        "Priya Nair sent the invoice.\n\nLater, Priya asked for a receipt.",
        "Both Priya and Rohan signed the form.",
        "However, Priya Nair never replied.",
        "The parcel is here.\nThanks,\nPriya",
        "Meanwhile, Dr. Nair closed the case.",
        "Finally Priya called back.",
    ] {
        for (value, label) in found(text) {
            assert_eq!(label, "PERSON", "{text}");
            assert!(value.split(' ').all(|w| ["Priya", "Nair", "Rohan"].contains(&w)), "{value:?} in {text:?}");
        }
    }
}

#[test]
fn a_title_stays_outside_the_name() {
    for title in ["Mr", "Mr.", "Mrs.", "Ms.", "Dr.", "Prof.", "Miss"] {
        for text in [format!("{title} Bennet signed the lease."), format!("We spoke to {title} Bennet on Friday.")] {
            assert_eq!(found(&text), [("Bennet", "PERSON")], "{text}");
        }
    }
}

#[test]
fn a_service_host_is_not_an_email_address() {
    for text in ["postgres://app:s3cret@db.internal:5432/prod", "redis://:hunter22x@cache.internal:6379/0"] {
        for (value, label) in found(text) {
            assert!(
                !value.contains("internal") && !["5432", "6379"].contains(&value),
                "{value:?} as {label} in {text}"
            );
        }
    }
}

#[test]
fn names_in_their_own_script_are_found() {
    for name in ["Мария Иванова", "김민준", "अनिल शर्मा", "Γιώργος Παπαδόπουλος"]
    {
        assert_eq!(found(&format!("Please call {name} about the order.")), [(name, "PERSON")]);
    }
}

#[test]
fn parts_of_one_name_link_without_any_rule() {
    let who = people("Priya Nair opened the ticket. Priya called twice. Ms. Nair wants a refund. P. Nair signed.");
    assert_eq!(who.len(), 4);
    assert!(who[1..].iter().all(|a| a.entity == who[0].entity && a.linked && !a.ambiguous), "{who:?}");
}

#[test]
fn a_name_that_fits_two_people_is_ambiguous() {
    let who = people("Priya Nair opened the ticket. Priya Sharma approved it. Priya called twice.");
    assert_eq!(who.len(), 3);
    assert!(who[0].entity != who[1].entity && who[2].ambiguous && !who[2].linked, "{who:?}");
}

#[test]
fn a_shared_surname_or_first_name_never_merges_two_people() {
    let who = people("Mr. Bennet wrote first. Mrs. Bennet answered him. Mr. Bennet was pleased.");
    assert_eq!(who.len(), 3);
    assert!(who[0].entity != who[1].entity && who[2].entity == who[0].entity, "{who:?}");
    // The bare "Priya" belongs to the first person, and must not pull in the second.
    let who = people("Priya Nair is here. Priya has the key. Priya Sharma is late.");
    assert_eq!(who.len(), 3);
    assert!(who[1].entity == who[0].entity && who[2].entity != who[0].entity && !who[2].linked, "{who:?}");
}
