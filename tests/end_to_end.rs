//! The whole pipeline with the shipped weights.

use exstrip::{Scrubber, RECALL_BIAS};

#[test]
fn headings_are_not_names() {
    let weights = concat!(env!("CARGO_MANIFEST_DIR"), "/model/exstrip-nano.bin");
    let scrubber = Scrubber::new(&std::fs::read(weights).unwrap()).unwrap();
    let titles = ["Notes", "Setup", "Testing", "Results", "Summary", "License", "Tasks", "Roadmap", "Agenda", "Goals"];
    for title in titles {
        let note = format!("# {title}\n\nThe service restarts when the config changes.\n");
        assert_eq!(scrubber.scrub(&note, 0, RECALL_BIAS).0, note);
    }
}

#[test]
fn no_original_value_survives_a_ticket_with_a_quoted_reply() {
    let weights = concat!(env!("CARGO_MANIFEST_DIR"), "/model/exstrip-nano.bin");
    let scrubber = Scrubber::new(&std::fs::read(weights).expect("missing model/exstrip-nano.bin")).unwrap();
    let ticket = "Hi team, I'm Priya Nair and checkout fails with ERR-48291.\n\
                  My account is ACCT-48291, mail priya.nair@acme.in.\n\n\
                  > On Tue, priya nair wrote:\n> still broken";
    let (safe, _) = scrubber.scrub(ticket, 0, RECALL_BIAS);
    for secret in ["priya", "nair", "ACCT-48291"] {
        assert!(!safe.to_lowercase().contains(&secret.to_lowercase()), "{secret} survived: {safe}");
    }
    assert!(safe.contains("ERR-48291"), "the error code must survive: {safe}");
}

#[test]
fn a_status_message_with_nothing_private_is_left_alone() {
    let weights = concat!(env!("CARGO_MANIFEST_DIR"), "/model/exstrip-nano.bin");
    let scrubber = Scrubber::new(&std::fs::read(weights).unwrap()).unwrap();
    for message in ["Meeting moved to 3pm. Agenda unchanged.", "Price rose", "Server restarted", "section 8.4.1.3"] {
        assert_eq!(scrubber.scrub(message, 0, RECALL_BIAS).0, message);
    }
}

#[test]
fn empty_and_odd_input_does_not_panic() {
    let weights = concat!(env!("CARGO_MANIFEST_DIR"), "/model/exstrip-nano.bin");
    let scrubber = Scrubber::new(&std::fs::read(weights).unwrap()).unwrap();
    for text in ["", " \n\t", "@@@", "名前は山田です 📞", "a"] {
        scrubber.scrub(text, 0, RECALL_BIAS);
    }
    assert!(Scrubber::new(b"not a model").is_err());
}

#[test]
fn a_dictated_number_can_be_restored_without_editing_a_section_reference() {
    let scrubber = Scrubber::new(include_bytes!("../model/exstrip-nano.bin")).unwrap();
    let digits = "five five five zero one two three";
    let text = format!("See section 8.4.1.3. Call {digits}.");
    let (safe, changes) = scrubber.scrub(&text, 0, RECALL_BIAS);
    assert!(safe.contains("section 8.4.1.3"), "{safe}");
    assert!(!safe.contains("five") && !safe.contains("three"), "{safe}");
    let pairs: Vec<_> = changes.into_iter().map(|(s, new)| (new, text[s.start..s.end].to_owned())).collect();
    assert_eq!(exstrip::restore(&safe, &pairs), text);
}

#[test]
fn spoken_mailbox_includes_the_entire_local_part() {
    let scrubber = Scrubber::new(include_bytes!("../model/exstrip-nano.bin")).unwrap();
    let text = "Send to avery dot quill at amberbox dot org today.";
    let (safe, changes) = scrubber.scrub(text, 0, RECALL_BIAS);
    for part in ["avery", "quill", "amberbox"] {
        assert!(!safe.contains(part), "{safe}");
    }
    let pairs: Vec<_> = changes.into_iter().map(|(s, new)| (new, text[s.start..s.end].to_owned())).collect();
    assert_eq!(exstrip::restore(&safe, &pairs), text);
}

#[test]
fn speaker_name_keeps_both_parts_private() {
    let scrubber = Scrubber::new(include_bytes!("../model/exstrip-nano.bin")).unwrap();
    let text =
        "Agent: May I have your name?\nCustomer: Gang Tao\nGang: Did you see the update?\nAnkica Skupnjak: Not yet.";
    let (safe, _) = scrubber.scrub(text, 0, RECALL_BIAS);
    assert!(!safe.contains("Ankica") && !safe.contains("Skupnjak"), "{safe}");
    assert!(safe.contains("Did you see the update?"), "{safe}");
}

#[test]
fn mixed_record_preserves_labels_and_restores_exactly() {
    let scrubber = Scrubber::new(include_bytes!("../model/exstrip-nano.bin")).unwrap();
    let text = concat!(
        "🧾 PAN: ABCDE1234F; Aadhaar 2345 6789 0123; IFSC HDFC0000123; ",
        "MAC 00:1A:2B:3C:4D:5Z; IMEI 490154203237518; IPv6 2001:db8::52; ",
        "CVV 123; DOB 1991-08-22; MRN-7748291; Type 2 diabetes; ",
        "Cookie: sess_9f8e7d6c5b4a3210; API token: sk-test-000000000000000000000000; ",
        "Email: dev@example.org @rohan_k_dev, phone: +91 98765 43210."
    );
    let expected = [
        ("ABCDE1234F", "ID"),
        ("2345 6789 0123", "ID"),
        ("HDFC0000123", "ID"),
        ("00:1A:2B:3C:4D:5Z", "MAC"),
        ("490154203237518", "ID"),
        ("2001:db8::52", "IPV6"),
        ("123", "SECRET"),
        ("1991-08-22", "DATE"),
        ("MRN-7748291", "ID"),
        ("Type 2 diabetes", "HEALTH"),
        ("sess_9f8e7d6c5b4a3210", "SECRET"),
        ("sk-test-000000000000000000000000", "SECRET"),
        ("dev@example.org", "EMAIL"),
        ("@rohan_k_dev", "HANDLE"),
        ("+91 98765 43210", "PHONE"),
    ];
    for seed in 0..8 {
        let (safe, edits) = scrubber.scrub(text, seed, RECALL_BIAS);
        let found: Vec<_> = edits.iter().map(|(s, _)| (&text[s.start..s.end], s.label)).collect();
        assert_eq!(found, expected);
        assert!(safe.contains("phone: +91 ") && safe.contains(".example @user"));
        assert_eq!(exstrip::restore(&safe, &exstrip::restore_map(text, &edits)), text);
    }
}

#[test]
fn protected_fields_are_not_name_substrings() {
    let scrubber = Scrubber::new(include_bytes!("../model/exstrip-nano.bin")).unwrap();
    let text = "Schema: Aadhaar, IBAN, IMEI, IFSC, SWIFT, UPI, CVV, EXP, MAC, MRN, KMC.";
    assert!(scrubber.detect(text, RECALL_BIAS, true).is_empty());
    let text = "DOB: 1991-08-22. Email: mac@example.org. API token: sess_123456789abcdef.";
    let (safe, edits) = scrubber.scrub(text, 7, RECALL_BIAS);
    assert!(!safe.contains("mac@example.org"));
    assert_eq!(exstrip::restore(&safe, &exstrip::restore_map(text, &edits)), text);
}

#[test]
fn repeat_risk_and_gstin() {
    let gate = Scrubber::new(include_bytes!("../model/exstrip-nano.bin")).unwrap();
    for (text, expected) in [
        ("CVV: 123. Order: 123.", vec!["123"]),
        ("PIN: 4821. Order: 4821.", vec!["4821"]),
        ("MRN: 7748291 was admitted. Later, 7748291 was discharged.", vec!["7748291", "7748291"]),
        ("GSTIN: 27ABCDE1234F1Z5", vec!["27ABCDE1234F1Z5"]),
    ] {
        let found: Vec<_> = gate.detect(text, RECALL_BIAS, true).iter().map(|s| &text[s.start..s.end]).collect();
        assert_eq!(found, expected, "{text}");
    }
}

#[test]
fn private_routes_and_extensions_preserve_surrounding_text() {
    let gate = Scrubber::new(include_bytes!("../model/exstrip-nano.bin")).unwrap();
    for (label, value) in [
        ("URL", "https://portal.example.org/share/k9B41c237b6d"),
        ("URL", "portal.example.org/invite?token=abc1234567xy"),
        ("PHONE", "+44 20 7123 4567, ext. 456"),
        ("PHONE", "212-555-0123 x802"),
    ] {
        let text = format!("🔗 {value}.");
        let spans = gate.detect(&text, RECALL_BIAS, true);
        assert!(spans.iter().any(|s| s.label == label && &text[s.start..s.end] == value), "{spans:?}");
        let safe = gate.scrub(&text, 1, RECALL_BIAS).0;
        assert!(safe.starts_with("🔗 ") && safe.ends_with('.') && !safe.contains(value));
    }
    let text = "https://docs.example.org/installation/v1.2.3";
    assert!(!gate.detect(text, RECALL_BIAS, true).iter().any(|s| s.label == "URL"));
}

#[test]
fn written_dates_require_context_and_reports_require_treatment() {
    let gate = Scrubber::new(include_bytes!("../model/exstrip-nano.bin")).unwrap();
    for (text, value, label) in [
        ("My birthday is on 12 May 2001.", "12 May 2001", "DATE"),
        ("DOB: October 12th, 1985", "October 12th, 1985", "DATE"),
        ("Date of birth: 16 Sept 1995", "16 Sept 1995", "DATE"),
        ("Patient reports severe pain and uses a patch.", "severe pain", "HEALTH"),
    ] {
        let spans = gate.detect(text, RECALL_BIAS, true);
        assert!(spans.iter().any(|s| s.label == label && &text[s.start..s.end] == value), "{spans:?}");
    }
    let text = "Release on April 14, 2024. Patient reported a lost phone.";
    assert!(!gate.detect(text, RECALL_BIAS, true).iter().any(|s| matches!(s.label, "DATE" | "HEALTH")));
}

#[test]
fn transcript_boundaries_and_spelled_repeats() {
    let gate = Scrubber::new(include_bytes!("../model/exstrip-nano.bin")).unwrap();
    let text = "Caller: My surname is Nair.\nAgent: Please spell it.\nCaller: N-A-I-R.\nEmail a @ b . c o.\nAPI_KEY=exampleA92xc38h3rt7.";
    let found: Vec<_> = gate.detect(text, RECALL_BIAS, true).iter().map(|s| &text[s.start..s.end]).collect();
    assert_eq!(found, ["Nair", "N-A-I-R", "a @ b . c o", "exampleA92xc38h3rt7"]);
}
