# Security Policy

## Supported Versions

Security fixes are applied to the latest `0.1.x` release on `main`:

| Package | Version | Supported |
| --- | --- | --- |
| `exstrip` (Rust core & CLI) | `0.1.x` | Yes |
| `execlabshq-exstrip` (Python SDK) | `0.1.x` | Yes |
| `@execlabshq/exstrip` (JS / WASM SDK) | `0.1.x` | Yes |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately via [GitHub Security Advisories](https://github.com/exec-labs-hq/exstrip/security/advisories/new).

Include as much of the following as you can:

- Affected package and version (`exstrip`, `execlabshq-exstrip`, or `@execlabshq/exstrip`)
- Steps to reproduce or a minimal proof of concept
- Impact assessment (for example: cryptographic flaw, unintended data persistence, proxy bypass, or memory safety issue)

We aim to acknowledge reports within 3 business days and coordinate a fix and disclosure timeline with you.

## Security Model & Boundaries

ExStrip is designed as a **local-first** privacy transformation SDK:

- **Zero network calls in the core and SDKs.** Detection, identity resolution, and synthetic replacement run entirely in-process (native Rust or WebAssembly). The optional local LLM proxy (`exstrip-proxy`) binds to `127.0.0.1` only, validates the `Host` header against DNS rebinding, refuses redirects, and fails closed if scrubbing fails.
- **No persistence by default.** With `restore=False` (the default), ExStrip never creates a database or writes reversible mappings to disk.
- **Authenticated encryption for opt-in restoration.** When `restore=True` with persistent storage:
  - Python SQLite uses RFC 8439 ChaCha20-Poly1305 AEAD with a fresh 96-bit random nonce per row, AAD bound to `(session_id, replacement)`, parameterized queries, and `0600` file permissions on POSIX.
  - Node.js SQLite and Browser OPFS use AES-256-GCM with a fresh 96-bit random nonce per entry and AAD bound to `(session_id, replacement)`.
  - Key management is the caller's responsibility. Never hardcode keys in source control; rotate keys and call `session.delete()` when retained mappings are no longer needed.
- **Detection is probabilistic, not a legal guarantee.** Missed PII spans (false negatives) are quality/model limitations rather than security vulnerabilities, though we welcome bug reports and regression test cases for systematic misses. Never rely on ExStrip as the sole control for regulated or high-stakes data without reviewing `result.assignments` and `result.warnings`.
