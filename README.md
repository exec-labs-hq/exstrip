# ExStrip

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![CI](https://github.com/exec-labs-hq/exstrip/actions/workflows/ci.yml/badge.svg)](https://github.com/exec-labs-hq/exstrip/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/execlabshq-exstrip.svg)](https://pypi.org/project/execlabshq-exstrip/)
[![npm](https://img.shields.io/npm/v/@execlabshq/exstrip.svg)](https://www.npmjs.com/package/@execlabshq/exstrip)

**ExStrip** is a local-first **PII detection, identity-aware replacement, and optional encrypted restoration SDK** for Python and JavaScript (Node.js and Browser).

Both SDKs run the same Rust core and embedded 1.4 MB int8 V4 model (`exstrip-nano`, see [`docs/v4.md`](docs/v4.md)) completely offline with zero network calls.

---

## How It Works

ExStrip keeps three responsibilities separate:

1. **Detection** — Finds people, emails, phone numbers, addresses, identifiers, and secrets using a dilated-CNN + bidirectional minimal GRU + CRF model (`EX4D`) paired with deterministic structured rules.
2. **Identity resolution** — Decides whether person or organization mentions across a document or session refer to the same entity using a learned two-stage linker (`link` / `new` / `ambiguous`) with contradiction vetoes (badges, titles, generational suffixes).
3. **Replacement & optional restoration** — Replaces detected spans with locale-appropriate synthetic values while preserving grammatical variants (`Abdul Maajith` -> `Rohan Kulkarni`, `Abdul` -> `Rohan`, `Mr. Maajith` -> `Mr. Kulkarni`). Restoration is **disabled by default** and opt-in with AEAD-encrypted storage.

```text
  Your App (Python / JS / Browser)
                 │
                 ▼
       exstrip("nano", locale=...)
                 │
        Shared Rust / WASM Core
        ├── Detection (EX4D + structured rules + custom packs)
        ├── Identity resolution (bounded 32-cluster session linker)
        └── Locale-aware synthetic replacement
                 │
        ┌────────┴────────┐
        ▼                 ▼
  restore=False      restore=True (opt-in)
  (default)          AEAD-encrypted SQLite / OPFS
  no DB written      session.restore() / session.delete()
```

The public SDK is built around three concepts:

- `exstrip("nano", ...)` — Load the local model and configuration.
- `ex.session()` — Maintain bounded identity context across related messages.
- `StripResult` — Structured output with `.text`, `.assignments`, `.warnings`, and `.stats`.

---

## Python SDK (`execlabshq-exstrip`)

### Install

```bash
pip install execlabshq-exstrip
```

Or build from source:

```bash
pip install maturin
maturin develop --release --manifest-path python/Cargo.toml
```

### Stateless stripping

```python
from execlabshq import exstrip

ex = exstrip("nano", locale="en_IN")

result = ex.strip(
    "Please contact Abdul Maajith about the invoice.\n\n"
    "Abdul replied that the payment is complete."
)

print(result.text)
# Please contact Rohan Kulkarni about the invoice.
#
# Rohan replied that the payment is complete.
```

### Multi-message sessions

Use `ex.session()` when messages belong to the same conversation or ticket. With `restore=False` (the default), ExStrip keeps only bounded identity context in memory to link later mentions and never writes a reversible mapping table.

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

### Optional encrypted restoration

Enable `restore=True` when you want to send stripped text to an LLM and restore the original values in its reply:

```python
import secrets
from execlabshq import exstrip

key = secrets.token_bytes(32)

with exstrip(
    "nano",
    locale="en_IN",
    restore=True,
    storage="./exstrip.sqlite3",
    key=key,
) as ex:
    session = ex.session("support-ticket-184")
    result = session.strip("Please contact Kavya Deshmukh about the invoice.")

    # Send result.text to an LLM, then restore locally:
    restored = session.restore(llm_response)

    session.close()   # release active session state; keep encrypted DB rows
    session.delete()  # permanently delete persisted mappings for this session
```

Original values in SQLite are encrypted with RFC 8439 ChaCha20-Poly1305 AEAD using a fresh 96-bit random nonce per row, AAD bound to `(session_id, replacement)`, and `0600` file permissions on POSIX.

### Local LLM Privacy Proxy

The Python package also ships `exstrip-proxy`, a loopback-only HTTP proxy that scrubs Anthropic and OpenAI requests (streaming and non-streaming) and restores replies locally:

```bash
exstrip-proxy --port 8787
export ANTHROPIC_BASE_URL=http://127.0.0.1:8787
export OPENAI_BASE_URL=http://127.0.0.1:8787/v1
```

---

## JavaScript & Browser SDK (`@execlabshq/exstrip`)

The JavaScript SDK compiles the exact same Rust V4 core to WebAssembly (`exstrip.wasm`) and runs in both browsers (via a dedicated Web Worker + encrypted OPFS) and Node.js `>= 22.5` (via built-in `node:sqlite` + AES-256-GCM).

### Install

```bash
npm install @execlabshq/exstrip
```

Or build WASM and test from source:

```bash
rustup target add wasm32-unknown-unknown
cd js
npm run build:wasm
npm test
```

### Browser usage (Web Worker + encrypted OPFS)

```javascript
import { exstrip } from "@execlabshq/exstrip";

const ex = await exstrip("nano", {
  locale: "en_IN",
  restore: true,
  storage: "opfs",
});

const session = ex.session("support-ticket-184");
const result = await session.strip("Please contact Abdul Maajith.");
console.log(result.text);

const restored = await session.restore(llmResponse);
await session.close();
await session.delete();
await ex.close();
```

### Node.js usage (encrypted SQLite)

```javascript
import crypto from "node:crypto";
import { exstrip } from "@execlabshq/exstrip";

const ex = await exstrip("nano", {
  locale: "en_IN",
  restore: true,
  storage: "./exstrip.sqlite3",
  key: crypto.randomBytes(32),
});

const session = ex.session("support-ticket-184");
const result = await session.strip("Please contact Meera Krishnan.");
console.log(result.text);

const restored = await session.restore(llmResponse);
await session.close();
await ex.close();
```

---

## Result Structure

Every `strip()` call returns a structured `StripResult`:

- `result.text` — Transformed text with synthetic replacements applied.
- `result.assignments` — List of `Assignment` records (`start`, `end`, `label`, `entity_id`, `score`, `ambiguous`, `linked`, `replacement`).
- `result.warnings` — Operational notices (for example, cluster eviction in long sessions).
- `result.stats` — Counts (`spans_detected`, `entities_assigned`, `linked_mentions`, `ambiguous_mentions`).

`score` is a raw model/linker score, not a calibrated probability. Always inspect `assignment.ambiguous` when entity linkage matters downstream.

---

## Supported Locales

Versioned locale alias packs are embedded at compile time under `model/locales/`:

| Locale | Example synthetic names |
| --- | --- |
| `en_IN` | Ananya Menon, Arjun Sharma, Kavita Iyer |
| `en_US` | Daniel Carter, Emily Brooks, Nathan Miller |
| `en_GB` | Oliver Bennett, Sophie Williams, Callum Hughes |
| `fr_FR` | Camille Martin, Lucas Bernard, Manon Laurent |

---

## Custom Rule Packs & Git Integration

- **Custom rule packs**: Extend detection with declarative, self-tested TOML packs in [`packs/`](packs/README.md) (`india.toml`, `finance.toml`, `healthcare.toml`, `calls.toml`), or infer a pack from examples via `learn_rules` / `exstrip learn`.
- **Pre-commit & GitHub Actions**: Block personal data and secrets from entering git history using [`integrations/exstrip_check.py`](integrations/README.md) and [`integrations/github-actions.yml`](integrations/github-actions.yml).

---

## Known Limitations (Read Before Production Use)

ExStrip is a **first-pass local privacy transformation layer**, not a guarantee of complete anonymization:

- **Identity resolution scope**: ExStrip resolves detected `PERSON` spans (with optional `ORG` context). It does not perform pronoun detection or pronoun coreference.
- **Bounded session memory**: Sessions track up to 32 active identity clusters with up to 3 representative anchors per cluster. Long conversations can evict older low-frequency entities (reported in `result.warnings`).
- **Recall and ambiguity**: Sensitive spans can still be missed (especially in long-form emails, news prose, or mixed-script sentences; see [`docs/v4.md`](docs/v4.md)), valid aliases can split, and distinct people can occasionally merge. Inspect `assignment.ambiguous` and `result.warnings` on high-stakes workflows.
- **Uncertain mentions are still protected**: Even when identity linking is ambiguous, detected PII is still replaced with a provisional synthetic alias rather than left exposed.

---

## Repository Layout

```text
exstrip/
├── src/                  # Shared Rust core (V4 EX4D detector, learned linker, locales, AEAD, CLI, WASM)
├── model/                # Embedded exstrip-nano.bin V4 weights, gazetteers, and locale alias packs
├── python/               # Python SDK (execlabshq-exstrip: PyO3 bindings, encrypted SQLite, proxy, tests)
├── js/                   # JavaScript / Browser SDK (@execlabshq/exstrip: WASM, Worker, OPFS/SQLite, tests)
├── packs/                # Starter TOML identifier packs (india, finance, healthcare, calls)
├── datasets/             # Training and evaluation dataset manifest and fetch scripts
├── integrations/         # Git pre-commit hook and GitHub Actions PII checker
├── docs/                 # Model architecture and benchmark notes (docs/v4.md)
├── scripts/release/      # Release automation helper (used by Makefile release targets)
├── .github/              # CI/release workflows and issue/PR templates
├── tests/                # Rust integration, V4 regression, pack, and adversarial stress tests
└── Makefile              # Lint, test, and release targets
```

## Development

```bash
make lint        # cargo fmt --check, clippy (native + wasm32)
make test        # Rust, Python, and JS/WASM test suites
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for full setup instructions and Conventional Commit PR guidelines, [SECURITY.md](SECURITY.md) for vulnerability reporting and security boundaries, and [CHANGELOG.md](CHANGELOG.md) for release notes.

### Releases

Releases are automated with [`release-please`](https://github.com/googleapis/release-please):

- Pull requests to `main` must use Conventional Commit titles (`feat:`, `fix:`, `docs:`, etc.), enforced by CI.
- Merging `feat:` / `fix:` PRs opens or updates a release PR that bumps `Cargo.toml`, `python/Cargo.toml`, `js/package.json`, and `CHANGELOG.md`.
- Merging the release PR builds and publishes `execlabshq-exstrip` (PyPI) and `@execlabshq/exstrip` (npm) behind environment approval gates.
- For manual dry-runs or explicit version releases, use `make release-dry-run` or `make release TARGET=all VERSION=x.y.z`.

## License

MIT — see [LICENSE](LICENSE).
