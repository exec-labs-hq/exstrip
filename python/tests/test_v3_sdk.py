"""Release-gate tests for the ExStrip V3 Python SDK."""

from __future__ import annotations

import secrets
from pathlib import Path

import pytest

from execlabshq import exstrip


def test_basic_strip_with_indian_locale():
    ex = exstrip("nano", locale="en_IN", seed=42)
    text = (
        "Please contact Abdul Maajith about the invoice.\n\n"
        "Abdul Maajith replied that the payment is complete."
    )
    result = ex.strip(text)

    assert "Abdul" not in result.text
    assert "Maajith" not in result.text
    assert result.stats.spans_detected >= 2

    people = [a for a in result.assignments if a.label == "PERSON"]
    assert len(people) == 2
    # Repeated full name resolves to the same entity and reuses the same synthetic name.
    assert people[0].entity_id == people[1].entity_id
    assert people[1].linked is True
    assert people[0].replacement == people[1].replacement


def test_session_links_corroborated_variants_across_messages():
    ex = exstrip("nano", locale="en_IN", seed=7)
    with ex.session() as session:
        first = session.strip("Please contact Abdul Maajith (team Finance) about the invoice.")
        second = session.strip("Abdul (team Finance) replied that the payment is complete.")
        third = session.strip("Mr. Maajith (team Finance) approved the final document.")

    for res in (first, second, third):
        assert "Abdul" not in res.text
        assert "Maajith" not in res.text

    full_alias = next(a for a in first.assignments if a.label == "PERSON")
    given_alias = next(a for a in second.assignments if a.label == "PERSON")
    surname_alias = next(a for a in third.assignments if a.label == "PERSON")

    synth_first, synth_last = full_alias.replacement.split()
    assert given_alias.entity_id == full_alias.entity_id
    assert given_alias.linked is True
    assert given_alias.replacement == synth_first

    assert surname_alias.entity_id == full_alias.entity_id
    assert surname_alias.linked is True
    assert f"Mr. {synth_last}" in third.text


def test_different_people_same_surname_and_ambiguous_mention():
    ex = exstrip("nano", locale="en_US", seed=19)
    with ex.session() as session:
        r1 = session.strip("James Smith from team Sales opened the ticket.")
        r2 = session.strip("Julia Smith from team Sales reviewed the ticket.")
        r3 = session.strip("Please ask Smith about the ticket.")

    james = next(a for a in r1.assignments if a.label == "PERSON")
    julia = next(a for a in r2.assignments if a.label == "PERSON")
    smith = next(a for a in r3.assignments if a.label == "PERSON")

    # Different people must not merge just because they share a surname and team.
    assert james.entity_id != julia.entity_id
    assert james.replacement != julia.replacement

    # Ambiguous mention must STILL be protected (never left as raw PII) and flagged.
    assert "Smith" not in r3.text
    assert smith.ambiguous is True
    assert smith.linked is False
    assert smith.entity_id not in (james.entity_id, julia.entity_id)
    assert any("Ambiguous" in w for w in r3.warnings)


def test_conflicting_badges_prevent_unsafe_linking():
    ex = exstrip("nano", locale="en_IN", seed=23)
    with ex.session() as session:
        r1 = session.strip("Please call Rohan Kulkarni (badge: EMP-10001).")
        r2 = session.strip("Please call Rohan Kulkarni (badge: EMP-10002).")

    p1 = next(a for a in r1.assignments if a.label == "PERSON")
    p2 = next(a for a in r2.assignments if a.label == "PERSON")
    assert p1.entity_id != p2.entity_id
    assert p2.linked is False


def test_separate_sessions_are_isolated():
    ex = exstrip("nano", locale="en_GB")
    with ex.session() as s1, ex.session() as s2:
        a = s1.strip("Please contact Oliver Bennett.")
        b = s2.strip("Please contact Oliver Bennett.")

    assert "Oliver" not in a.text and "Bennett" not in a.text
    assert "Oliver" not in b.text and "Bennett" not in b.text
    assert all(not item.linked for item in b.assignments)


def test_restore_disabled_by_default_never_creates_database(tmp_path: Path):
    db_path = tmp_path / "should_not_exist.sqlite3"
    ex = exstrip("nano", locale="en_IN", restore=False, storage=db_path)

    with ex.session("ticket-1") as session:
        res = session.strip("Please contact Kavya Deshmukh.")
        assert "Kavya" not in res.text
        with pytest.raises(RuntimeError, match="Restoration is disabled"):
            session.restore(res.text)

    assert not db_path.exists()


def test_encrypted_sqlite_restoration_restart_and_delete(tmp_path: Path):
    db_path = tmp_path / "exstrip.sqlite3"
    key = secrets.token_bytes(32)

    # First lifecycle: strip and persist encrypted mappings.
    with exstrip("nano", locale="en_IN", restore=True, storage=db_path, key=key, seed=31) as ex:
        session = ex.session("support-ticket-184")
        result = session.strip("Please contact Abdul Maajith about the invoice.")
        alias = next(a.replacement for a in result.assignments if a.label == "PERSON")
        assert "Abdul" not in result.text
        session.close()

    # The SQLite file must not store the original PII in plaintext.
    raw_db = db_path.read_bytes()
    assert b"Abdul" not in raw_db
    assert b"Maajith" not in raw_db

    # Second lifecycle (simulated restart): reopen the same session ID and restore an LLM reply.
    with exstrip("nano", locale="en_IN", restore=True, storage=db_path, key=key) as ex2:
        reopened = ex2.session("support-ticket-184")
        llm_reply = f"{alias} should review the invoice."
        assert reopened.restore(llm_reply) == "Abdul Maajith should review the invoice."

        # Deleting the session removes its persisted mappings.
        reopened.delete()

        after_delete = ex2.session("support-ticket-184")
        assert after_delete.restore(llm_reply) == llm_reply
        after_delete.close()

    # Wrong key must fail authentication when attempting to decrypt persisted rows.
    with exstrip("nano", locale="en_IN", restore=True, storage=db_path, key=key, seed=32) as ex3:
        s = ex3.session("ticket-auth-check")
        res = s.strip("Please contact Meera Krishnan.")
        s.close()

    wrong_key = secrets.token_bytes(32)
    with exstrip("nano", locale="en_IN", restore=True, storage=db_path, key=wrong_key) as ex_bad:
        s_bad = ex_bad.session("ticket-auth-check")
        with pytest.raises(ValueError, match="Failed to decrypt"):
            s_bad.restore(res.text)
        s_bad.close()


def test_storage_requires_encryption_key(tmp_path: Path):
    with pytest.raises(ValueError, match="encryption `key` is required"):
        exstrip("nano", restore=True, storage=tmp_path / "nope.sqlite3")


def test_locales_and_packs_validation():
    for locale in ("en_IN", "en_US", "en_GB", "fr_FR"):
        ex = exstrip("nano", locale=locale, seed=5)
        res = ex.strip("Please contact Siddharth Rao.")
        assert "Siddharth" not in res.text

    with pytest.raises(ValueError, match="unsupported locale"):
        exstrip("nano", locale="xx_YY")

    with pytest.raises(ValueError, match="Unsupported model"):
        exstrip("giant")

    # Custom packs work seamlessly with V3 strip().
    india_pack = Path(__file__).resolve().parents[2] / "packs" / "india.toml"
    ex_pack = exstrip("nano", locale="en_IN", pack=india_pack.read_text())
    res = ex_pack.strip("Patient Abdul Maajith, ABHA: 91000000000001")
    assert "Abdul" not in res.text
    assert "91000000000001" not in res.text
