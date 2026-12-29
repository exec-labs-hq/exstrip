# execlabshq-exstrip

Local-first PII detection, identity-aware replacement, and optional encrypted restoration SDK powered by ExStrip Nano (V4).

Runs entirely offline in-process via a compiled Rust core with an embedded 1.4 MB int8 model — zero network calls and no external services.

## Install

```bash
pip install execlabshq-exstrip
```

Requires Python 3.10+.

## Quickstart

```python
from execlabshq import exstrip

ex = exstrip("nano", locale="en_IN")
result = ex.strip("Please contact Abdul Maajith (abdul.maajith@acme.in, +91 98765 43210).")
print(result.text)
```

## Multi-Message Sessions

```python
from execlabshq import exstrip

ex = exstrip("nano", locale="en_IN")

with ex.session() as session:
    first = session.strip("Please contact Abdul Maajith about the invoice.")
    second = session.strip("Abdul replied that the payment is complete.")
    third = session.strip("Mr. Maajith approved the final document.")

    for item in third.assignments:
        if item.ambiguous:
            print("Review required:", item)
```

## Stateful Session with Encrypted Restoration

Restoration is **disabled by default**. Enable `restore=True` to store RFC 8439 ChaCha20-Poly1305 encrypted mappings in SQLite:

```python
import secrets
from execlabshq import exstrip

with exstrip(
    "nano",
    locale="en_IN",
    restore=True,
    storage="./exstrip.sqlite3",
    key=secrets.token_bytes(32),
) as ex:
    session = ex.session("ticket-184")
    stripped = session.strip("Customer Kavya Deshmukh (kavya.deshmukh@finserve.in) reported an issue.")
    restored = session.restore(llm_reply)
    session.delete()
```

## Local LLM Privacy Proxy

```bash
exstrip-proxy --port 8787
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
```

## Supported Locales

`en_IN`, `en_US`, `en_GB`, `fr_FR`.

## Documentation & Security

- Repository & full documentation: https://github.com/exec-labs-hq/exstrip
- Security policy & limitations: https://github.com/exec-labs-hq/exstrip/blob/main/SECURITY.md
- License: MIT
