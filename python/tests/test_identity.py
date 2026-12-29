from execlabshq import exstrip


def test_identity_is_opt_in_and_reversible():
    scope = exstrip.IdentitySession(seed=11)
    text = "🙂 Please call Priya Nair (badge: EMP-10001). Email priya@example.org."
    safe, decisions = scope.protect(text)
    assert scope.restore(safe) == text
    assert [(a.start, a.end, a.label) for a in decisions] == list(exstrip.detect(text))
    assert "Priya Nair" not in safe and "@example.org" not in safe
    other = exstrip.IdentitySession(seed=12)
    assert other.restore(safe) == safe
    second, _ = scope.protect("Please call Priya Nair (badge: EMP-10002).")
    assert scope.restore(safe) == text
    assert scope.restore(second) == "Please call Priya Nair (badge: EMP-10002)."


def test_unresolved_and_shared_channels():
    scope = exstrip.IdentitySession()
    text = "Please call John Smith (disputed). Mail desk@example.org."
    safe, items = scope.protect(text)
    assert any(a.ambiguous and not a.linked for a in items)
    assert "John Smith" not in safe
    repeat, next_items = scope.protect("Mail desk@example.org.")
    assert [i.replacement for i in items if i.label == "EMAIL"] == [
        i.replacement for i in next_items if i.label == "EMAIL"
    ]
    assert scope.restore(safe) == text
    assert scope.restore(repeat) == "Mail desk@example.org."
