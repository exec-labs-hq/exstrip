import pytest

from execlabshq import exstrip

TICKET = "Hi, this is Priya Nair (priya.nair@acme.in, +91 98765 43210). Please call Priya back."
SECRETS = ["Priya", "Nair", "priya.nair@acme.in", "98765 43210"]


def test_protect_hides_and_restore_brings_back():
    safe, pairs = exstrip.protect(TICKET, seed=1)
    assert not [s for s in SECRETS if s in safe]
    assert exstrip.restore(safe, pairs) == TICKET


def test_offsets_are_characters():
    text = "Zoë 😀 wrote from zoe@mail.org"
    spans = exstrip.detect(text)
    assert "zoe@mail.org" in [text[s.start : s.end] for s in spans]


def test_texts_of_one_batch_share_stand_ins():
    safe, pairs = exstrip.protect_many(["Priya Nair joined the call.", "Please ping Priya about it."], seed=3)
    first_name = safe[0].split()[0]
    assert "Priya" not in safe[0] + safe[1]
    assert first_name in safe[1]
    assert exstrip.restore(safe[1], pairs) == "Please ping Priya about it."


def test_empty_and_clean_input():
    assert exstrip.protect("") == ("", [])
    assert exstrip.protect_many([]) == ([], [])
    assert exstrip.protect("The meeting moved to 3pm.") == ("The meeting moved to 3pm.", [])


def test_invalid_unicode_raises():
    with pytest.raises(UnicodeError):
        exstrip.protect("broken \ud800 text")


def test_stateless_batches_and_inline_rules():
    scrubber = exstrip.Scrubber(seed=42, learn_rules={"BADGE": ["STAFF_482910"], "CASE": ["RECD_591234"]})
    raw = "STAFF_481234 RECD_291234"
    safe = scrubber.clean_batch([raw, raw, ""])
    assert safe == scrubber.clean_batch([raw, raw, ""])
    assert safe[0] == scrubber.clean(raw)
    assert safe[0] != safe[1] and safe[2] == ""
    assert all(value not in text for text in safe for value in raw.split())
    assert exstrip.clean_batch([]) == []


@pytest.mark.parametrize("bad", [TICKET, {"text": [TICKET]}])
def test_batch_cannot_silently_scrub_characters_or_keys(bad):
    with pytest.raises(TypeError):
        exstrip.clean_batch(bad)
    with pytest.raises(TypeError):
        exstrip.protect_many(bad)


@pytest.mark.parametrize("bias", [float("nan"), float("inf"), -1, 21])
def test_invalid_threshold_cannot_silently_disable_detection(bias):
    for api in (exstrip.clean, exstrip.protect, exstrip.detect):
        with pytest.raises(ValueError):
            api(TICKET, bias=bias)


def test_domain_case_variants_restore_in_one_conversation():
    text = "Contact: team@example.org or team@EXAMPLE.ORG"
    safe, pairs = exstrip.protect(text, seed=22)
    assert len(pairs) == 2
    assert pairs[0][0].lower() == pairs[1][0].lower()
    assert exstrip.restore(safe, pairs) == text
