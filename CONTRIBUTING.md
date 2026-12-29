# Contributing to ExStrip

Thank you for your interest in contributing to ExStrip.

## Prerequisites

- **Rust** (stable via `rustup`) with `rustfmt`, `clippy`, and the `wasm32-unknown-unknown` target:
  ```bash
  rustup component add rustfmt clippy
  rustup target add wasm32-unknown-unknown
  ```
- **Python 3.10+** (3.12 recommended) with `maturin` and `pytest` (for the Python SDK)
- **Node.js 22.5+** (for the JavaScript/WASM SDK and built-in `node:sqlite` tests)

## Local Development

Clone the repository and run the checks:

```bash
# Rust formatting, clippy (native + WASM), and tests
make lint
make test-rust

# Python SDK (builds the PyO3 extension into your active virtualenv)
python3 -m venv .venv
source .venv/bin/activate
pip install maturin pytest
maturin develop --release --manifest-path python/Cargo.toml
make test-python

# JavaScript & WASM SDK
make test-js

# Git hook / CI PII checker tests
python3 integrations/test_check.py
```

## Repository Structure

- `src/` — Shared Rust core: V4 neural detector, learned identity linker, structured rules, locale packs, AEAD crypto, CLI, and WASM exports.
- `model/` — Embedded `exstrip-nano.bin` V4 weights, detector name gazetteers, and versioned locale alias packs (`model/locales/`).
- `python/` — Python SDK (`execlabshq-exstrip`): PyO3 bindings, `Exstrip` / `Session` / `StripResult`, encrypted SQLite store, and local LLM proxy.
- `js/` — JavaScript & Browser SDK (`@execlabshq/exstrip`): WASM bridge, Web Worker, encrypted OPFS / Node SQLite stores, and TypeScript declarations.
- `packs/` — Declarative, self-tested TOML identifier packs.
- `integrations/` — Pre-commit and GitHub Actions PII/secret checker.
- `tests/` — Rust integration, V4 regression, pack, and adversarial stress tests.

## Pull Request Guidelines

1. **Use Conventional Commits for PR titles (enforced by CI).** Format: `<type>[optional (scope)][optional !]: <description>` — for example `feat(python): add es_ES locale`, `fix(wasm): guard empty input`, or `docs: clarify proxy flags`. Allowed types: `feat`, `fix`, `docs`, `style`, `refactor`, `perf`, `test`, `build`, `ci`, `chore`, `revert`. Releases are automated via `release-please` (use a `Release-As: X.Y.Z` commit footer to request an explicit version).
2. **Keep changes focused.** One bug fix, feature, or documentation improvement per pull request.
2. **Don't duplicate core logic.** Detection, identity resolution, and synthetic replacement live in `src/` so Python and JavaScript stay behaviorally identical.
3. **Preserve security invariants:**
   - `restore=False` must never create a database or persist reversible mappings.
   - Ambiguous person mentions must still be replaced/protected, never left exposed.
   - Never commit real personal data, secrets, or API keys in fixtures or tests. Use synthetic names and reserved RFC 2606 / RFC 5737 / `555-01xx` values.
4. **Add tests.** Include unit or regression tests covering your change and make sure `make lint` and `make test` pass before opening a PR.
5. **Custom rule packs.** Every rule in `packs/*.toml` must include at least one `catch` and one `skip` example verified by the loader.

## Code of Conduct

Participation in this project is governed by our [Code of Conduct](CODE_OF_CONDUCT.md).
