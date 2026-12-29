# Changelog

All notable changes to ExStrip will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.5](https://github.com/exec-labs-hq/exstrip/compare/exstrip-v0.1.4...exstrip-v0.1.5) (2026-12-29)


### Bug Fixes

* **js:** inline worker URL in new Worker() for Vite bundling ([#12](https://github.com/exec-labs-hq/exstrip/issues/12)) ([bcd0c6a](https://github.com/exec-labs-hq/exstrip/commit/bcd0c6af3f796d35691a88e65ecc30a0c9af1fa4))

## [0.1.4](https://github.com/exec-labs-hq/exstrip/compare/exstrip-v0.1.3...exstrip-v0.1.4) (2026-12-29)


### Bug Fixes

* **ci:** inline Python PyPI release jobs into release-please.yml ([#10](https://github.com/exec-labs-hq/exstrip/issues/10)) ([ef35546](https://github.com/exec-labs-hq/exstrip/commit/ef35546916d2ea4365da32663921fb223d0a4706))

## [0.1.3](https://github.com/exec-labs-hq/exstrip/compare/exstrip-v0.1.2...exstrip-v0.1.3) (2026-12-29)


### Bug Fixes

* **ci:** filter Python release artifacts before PyPI publish ([#8](https://github.com/exec-labs-hq/exstrip/issues/8)) ([dcba8fc](https://github.com/exec-labs-hq/exstrip/commit/dcba8fcc0fe4782582d124a5d6954083f2d501c7))

## [0.1.2](https://github.com/exec-labs-hq/exstrip/compare/exstrip-v0.1.1...exstrip-v0.1.2) (2026-12-29)


### Bug Fixes

* **ci:** check inputs.publish directly in reusable release workflows ([#6](https://github.com/exec-labs-hq/exstrip/issues/6)) ([9aa6eeb](https://github.com/exec-labs-hq/exstrip/commit/9aa6eebc068d724d06572f5f7a2e2710dedc8c79))

## [0.1.1](https://github.com/exec-labs-hq/exstrip/compare/exstrip-v0.1.0...exstrip-v0.1.1) (2026-12-29)


### Features

* initial open-source release of ExStrip v0.1.0 ([aec1b6f](https://github.com/exec-labs-hq/exstrip/commit/aec1b6f134605f894c612c8b24aeeb9358c6dca3))


### Documentation

* document automated release workflow and fix contributing list numbering ([#3](https://github.com/exec-labs-hq/exstrip/issues/3)) ([8bbf3f8](https://github.com/exec-labs-hq/exstrip/commit/8bbf3f81f85d202fe8db43a0c7616f3c5a9d69d5))

## [0.1.0] - 2026-12-29

### Added

- **Shared Rust core (`exstrip`)** with the embedded 1.4 MB int8 V4 model (`exstrip-nano.bin`):
  - Dilated-CNN + bidirectional minimal GRU + CRF detector (`EX4D`) paired with deterministic structured rules for emails, phones, cards, IBANs, SSNs, IPs, and secrets.
  - Learned two-stage identity linker (`link` / `new` / `ambiguous`) with contradiction vetoes (badges, titles, generational suffixes).
  - Locale-aware synthetic replacement preserving grammatical variants (`Abdul Maajith` -> `Rohan Kulkarni`, `Abdul` -> `Rohan`, `Mr. Maajith` -> `Mr. Kulkarni`) for `en_IN`, `en_US`, `en_GB`, and `fr_FR`.
  - Zero-dependency RFC 8439 ChaCha20-Poly1305 AEAD implementation for encrypted mapping storage.
  - Declarative, self-tested TOML rule packs (`packs/india.toml`, `packs/finance.toml`, `packs/healthcare.toml`, `packs/calls.toml`) and example-based rule inference (`learn`).
- **Python SDK (`execlabshq-exstrip`)**:
  - Clean `exstrip("nano", locale=...)`, `ex.strip()`, `ex.session()`, and structured `StripResult` / `Assignment` / `StripStats` API.
  - Opt-in AEAD-encrypted SQLite restoration (`restore=True`, `session.restore()`, `session.close()`, `session.delete()`).
  - Local loopback privacy proxy (`exstrip-proxy`) for Anthropic and OpenAI APIs (streaming and non-streaming).
- **JavaScript & Browser SDK (`@execlabshq/exstrip`)**:
  - Same Rust V4 core compiled to WebAssembly with TypeScript declarations.
  - Automatic browser Web Worker offloading and encrypted OPFS restoration storage.
  - Node.js (`>= 22.5`) encrypted SQLite restoration via built-in `node:sqlite` and AES-256-GCM.
- **Git & CI Integration**:
  - Pre-commit hook and GitHub Actions workflow template (`integrations/exstrip_check.py`, `integrations/github-actions.yml`) to block PII and secrets in commits.
