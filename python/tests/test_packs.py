from pathlib import Path

import pytest
from execlabshq import exstrip


def test_learn_pack_is_local_reusable_and_reversible():
    values = ["STAFF_000000", "STAFF_9347739"]
    source = exstrip.learn("BADGE", values)
    assert all(value not in source for value in values)
    assert "#{6,7}" in source
    pack = exstrip.Pack(source)
    text = "🎟 STAFF_104233"
    baseline = exstrip.detect(text)
    assert exstrip.detect(text, pack=pack) == [exstrip.Span(2, len(text), "ID")]
    assert exstrip.detect(text) == baseline
    safe, pairs = exstrip.protect_many([text, text], pack=pack)
    assert safe[0] == safe[1] and "104233" not in safe[0]
    assert exstrip.restore(safe[1], pairs) == text


def test_bad_packs_rejected():
    with pytest.raises(ValueError, match="near"):
        exstrip.learn("RECORD", ["123456"])
    with pytest.raises(ValueError, match="skip"):
        exstrip.Pack(exstrip.learn("BADGE", ["STAFF_932144"]).replace("STAFF_INVALID", "STAFF_777777"))


@pytest.mark.parametrize("name,text,value", [
    ("healthcare", "Accession: QX/2035/8304", "QX/2035/8304"),
    ("finance", "Mandate: QX.1234.5678", "QX.1234.5678"),
])
def test_pack_adds_full_coverage(name, text, value):
    source = (Path(__file__).resolve().parents[2] / "packs" / f"{name}.toml").read_text()
    assert not any(s.start <= text.index(value) and s.end == len(text) for s in exstrip.detect(text))
    safe, pairs = exstrip.protect(text, pack=exstrip.Pack(source))
    assert [original for _, original in pairs] == [value]
    assert exstrip.restore(safe, pairs) == text
