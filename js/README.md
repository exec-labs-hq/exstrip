# @execlabshq/exstrip

Local-first PII detection, identity-aware replacement, and optional encrypted restoration SDK powered by ExStrip Nano (V4 WebAssembly).

Runs entirely offline in browsers (Web Worker + encrypted OPFS) and Node.js `>= 22.5` (built-in `node:sqlite` + AES-256-GCM) with zero network calls.

## Install

```bash
npm install @execlabshq/exstrip
```

## Quickstart (TypeScript / JavaScript)

```ts
import { exstrip } from "@execlabshq/exstrip";

const ex = await exstrip("nano", { locale: "en_IN" });
const result = await ex.strip("Please contact Abdul Maajith (abdul.maajith@acme.in, +91 98765 43210).");
console.log(result.text);
await ex.close();
```

## Browser Usage (Web Worker + Encrypted OPFS)

```ts
import { exstrip } from "@execlabshq/exstrip";

const ex = await exstrip("nano", {
  locale: "en_IN",
  restore: true,
  storage: "opfs",
});

const session = ex.session("ticket-184");
const stripped = await session.strip("Please contact Abdul Maajith.");
const restored = await session.restore(llmReply);
await session.delete();
await ex.close();
```

## Node.js Usage (Encrypted SQLite, Node >= 22.5)

```ts
import crypto from "node:crypto";
import { exstrip } from "@execlabshq/exstrip";

const ex = await exstrip("nano", {
  locale: "en_IN",
  restore: true,
  storage: "./exstrip.sqlite3",
  key: crypto.randomBytes(32),
});

const session = ex.session("ticket-184");
const stripped = await session.strip("Customer Meera Krishnan (meera.krishnan@finserve.in) reported an issue.");
const restored = await session.restore(llmReply);
await session.delete();
await ex.close();
```

## Supported Locales

`en_IN`, `en_US`, `en_GB`, `fr_FR`.

## Documentation & Security

- Repository & full documentation: https://github.com/exec-labs-hq/exstrip
- Security policy & limitations: https://github.com/exec-labs-hq/exstrip/blob/main/SECURITY.md
- License: MIT
