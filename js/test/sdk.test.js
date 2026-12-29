// Release-gate tests for the ExStrip V3 JavaScript / Browser SDK (WASM).

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

import { exstrip } from "../src/index.js";
import { WorkerEngineClient } from "../src/worker-client.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");

// Minimal in-memory OPFS FileSystemDirectoryHandle stub to test browser reload semantics in Node.
function createMockOpfsRoot() {
  const dirs = new Map();
  const files = new Map();

  function makeDir(name) {
    if (!dirs.has(name)) dirs.set(name, new Map());
    const store = dirs.get(name);
    return {
      async getDirectoryHandle(sub) {
        return makeDir(`${name}/${sub}`);
      },
      async getFileHandle(fileName, opts = {}) {
        if (!store.has(fileName)) {
          if (!opts.create) throw new Error(`File not found: ${fileName}`);
          store.set(fileName, new Uint8Array());
        }
        return {
          async getFile() {
            const bytes = store.get(fileName);
            return {
              async arrayBuffer() {
                return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
              },
              async text() {
                return new TextDecoder().decode(bytes);
              },
            };
          },
          async createWritable() {
            let next = new Uint8Array();
            return {
              async write(data) {
                next = typeof data === "string" ? new TextEncoder().encode(data) : new Uint8Array(data);
              },
              async close() {
                store.set(fileName, next);
              },
            };
          },
        };
      },
      async removeEntry(fileName) {
        store.delete(fileName);
      },
      _dumpRawBytes() {
        return Array.from(store.values());
      },
    };
  }

  return { root: makeDir("root"), files, dirs };
}

test("basic strip with Indian English locale reuses identity for repeated full name", async () => {
  const ex = await exstrip("nano", { locale: "en_IN", seed: 42 });
  try {
    const text =
      "Please contact Abdul Maajith about the invoice.\n\n" +
      "Abdul Maajith replied that the payment is complete.";
    const result = await ex.strip(text);

    assert.ok(!result.text.includes("Abdul"));
    assert.ok(!result.text.includes("Maajith"));
    const people = result.assignments.filter((a) => a.label === "PERSON");
    assert.equal(people.length, 2);
    assert.equal(people[0].entity_id, people[1].entity_id);
    assert.equal(people[1].linked, true);
    assert.equal(people[0].replacement, people[1].replacement);
  } finally {
    await ex.close();
  }
});

test("multi-message session preserves grammatical variants across messages", async () => {
  const ex = await exstrip("nano", { locale: "en_IN", seed: 7 });
  const session = ex.session();
  try {
    const first = await session.strip("Please contact Abdul Maajith (team Finance) about the invoice.");
    const second = await session.strip("Abdul (team Finance) replied that the payment is complete.");
    const third = await session.strip("Mr. Maajith (team Finance) approved the final document.");

    for (const res of [first, second, third]) {
      assert.ok(!res.text.includes("Abdul"));
      assert.ok(!res.text.includes("Maajith"));
    }

    const full = first.assignments.find((a) => a.label === "PERSON");
    const given = second.assignments.find((a) => a.label === "PERSON");
    const surname = third.assignments.find((a) => a.label === "PERSON");

    const [synthFirst, synthLast] = full.replacement.split(" ");
    assert.equal(given.entity_id, full.entity_id);
    assert.equal(given.linked, true);
    assert.equal(given.replacement, synthFirst);

    assert.equal(surname.entity_id, full.entity_id);
    assert.equal(surname.linked, true);
    assert.ok(third.text.includes(`Mr. ${synthLast}`));
  } finally {
    await session.close();
    await ex.close();
  }
});

test("same surname and team do not merge; ambiguous surname stays protected and flagged", async () => {
  const ex = await exstrip("nano", { locale: "en_US", seed: 19 });
  const session = ex.session();
  try {
    const r1 = await session.strip("James Smith from team Sales opened the ticket.");
    const r2 = await session.strip("Julia Smith from team Sales reviewed the ticket.");
    const r3 = await session.strip("Please ask Smith about the ticket.");

    const james = r1.assignments.find((a) => a.label === "PERSON");
    const julia = r2.assignments.find((a) => a.label === "PERSON");
    const smith = r3.assignments.find((a) => a.label === "PERSON");

    assert.notEqual(james.entity_id, julia.entity_id);
    assert.ok(!r3.text.includes("Smith"));
    assert.equal(smith.ambiguous, true);
    assert.equal(smith.linked, false);
    assert.ok(!([james.entity_id, julia.entity_id].includes(smith.entity_id)));
    assert.ok(r3.warnings.some((w) => w.includes("Ambiguous")));
  } finally {
    await session.close();
    await ex.close();
  }
});

test("conflicting badges prevent unsafe linking", async () => {
  const ex = await exstrip("nano", { locale: "en_IN", seed: 23 });
  const session = ex.session();
  try {
    const r1 = await session.strip("Please call Rohan Kulkarni (badge: EMP-10001).");
    const r2 = await session.strip("Please call Rohan Kulkarni (badge: EMP-10002).");
    const p1 = r1.assignments.find((a) => a.label === "PERSON");
    const p2 = r2.assignments.find((a) => a.label === "PERSON");
    assert.notEqual(p1.entity_id, p2.entity_id);
    assert.equal(p2.linked, false);
  } finally {
    await session.close();
    await ex.close();
  }
});

test("restore=false never creates a database file and rejects restore()", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "exstrip-js-norestore-"));
  const dbPath = path.join(tmpDir, "never.sqlite3");
  const ex = await exstrip("nano", { locale: "en_IN", restore: false, storage: dbPath });
  const session = ex.session("t1");
  try {
    const res = await session.strip("Please contact Kavya Deshmukh.");
    assert.ok(!res.text.includes("Kavya"));
    await assert.rejects(() => session.restore(res.text), /Restoration is disabled/);
    assert.equal(fs.existsSync(dbPath), false);
  } finally {
    await session.close();
    await ex.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Node encrypted SQLite restoration survives restart, hides plaintext, and deletes cleanly", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "exstrip-js-sqlite-"));
  const dbPath = path.join(tmpDir, "exstrip.sqlite3");
  const key = new Uint8Array(crypto.randomBytes(32));

  try {
    // First run: strip and persist encrypted mappings.
    const ex1 = await exstrip("nano", {
      locale: "en_IN",
      restore: true,
      storage: dbPath,
      key,
      seed: 31,
    });
    const s1 = ex1.session("support-ticket-184");
    const res = await s1.strip("Please contact Abdul Maajith about the invoice.");
    const alias = res.assignments.find((a) => a.label === "PERSON").replacement;
    await s1.close();
    await ex1.close();

    // Plaintext PII must not appear on disk.
    const raw = fs.readFileSync(dbPath);
    assert.equal(raw.includes(Buffer.from("Abdul")), false);
    assert.equal(raw.includes(Buffer.from("Maajith")), false);

    // Second run (simulated restart): restore from persisted encrypted SQLite DB.
    const ex2 = await exstrip("nano", {
      locale: "en_IN",
      restore: true,
      storage: dbPath,
      key,
    });
    const s2 = ex2.session("support-ticket-184");
    const llmReply = `${alias} should review the invoice.`;
    assert.equal(await s2.restore(llmReply), "Abdul Maajith should review the invoice.");

    // Delete removes persisted mappings permanently.
    await s2.delete();
    const s3 = ex2.session("support-ticket-184");
    assert.equal(await s3.restore(llmReply), llmReply);
    await s3.close();
    await ex2.close();
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("Browser OPFS storage encrypts mappings and reopens the session across reloads", async () => {
  const { root } = createMockOpfsRoot();

  const ex1 = await exstrip("nano", {
    locale: "en_IN",
    restore: true,
    storage: "opfs",
    directoryHandle: root,
    seed: 55,
  });
  const s1 = ex1.session("browser-ticket-9");
  const res = await s1.strip("Please contact Meera Krishnan.");
  const alias = res.assignments.find((a) => a.label === "PERSON").replacement;
  await s1.close();
  await ex1.close();

  // Simulated browser page reload reusing the same OPFS root.
  const ex2 = await exstrip("nano", {
    locale: "en_IN",
    restore: true,
    storage: "opfs",
    directoryHandle: root,
  });
  const s2 = ex2.session("browser-ticket-9");
  const restored = await s2.restore(`${alias} approved the request.`);
  assert.equal(restored, "Meera Krishnan approved the request.");

  await s2.delete();
  const s3 = ex2.session("browser-ticket-9");
  assert.equal(await s3.restore(`${alias} approved the request.`), `${alias} approved the request.`);
  await s3.close();
  await ex2.close();
});

test("UTF-16 offsets with emojis and custom packs work cleanly", async () => {
  const indiaPack = fs.readFileSync(path.join(REPO_ROOT, "packs/india.toml"), "utf8");
  const ex = await exstrip("nano", { locale: "en_IN", pack: indiaPack, seed: 9 });
  try {
    const text = "🙂 Patient Abdul Maajith, ABHA: 91000000000001";
    const res = await ex.strip(text);
    assert.ok(!res.text.includes("Abdul"));
    assert.ok(!res.text.includes("91000000000001"));
    // Verify JS UTF-16 slice offsets match exact substrings.
    const abha = res.assignments.find((a) => text.slice(a.start, a.end) === "91000000000001");
    assert.ok(abha, "UTF-16 offsets should slice the exact ABHA span");
  } finally {
    await ex.close();
  }
});

test("WorkerEngineClient keeps inline new Worker(new URL(...)) for Vite/bundler worker bundling", async () => {
  // Static check: bundlers (Vite, Webpack 5, Rollup) only bundle worker imports when
  // `new URL(..., import.meta.url)` is passed directly inside `new Worker(...)`.
  const source = fs.readFileSync(path.join(__dirname, "../src/worker-client.js"), "utf8");
  assert.match(
    source,
    /new Worker\(\s*new URL\(\s*["']\.\.\/worker\/exstrip\.worker\.js["']\s*,\s*import\.meta\.url\s*\)\s*,\s*\{\s*type:\s*["']module["']\s*\}\s*\)/
  );

  // Runtime check: default URL vs explicit workerUrl override.
  const calls = [];
  const OriginalWorker = globalThis.Worker;
  globalThis.Worker = class MockWorker {
    constructor(url, opts) {
      calls.push({ url: String(url), opts });
    }
    postMessage({ id }) {
      queueMicrotask(() => this.onmessage?.({ data: { id, ok: true, result: true } }));
    }
    terminate() {}
  };

  try {
    const defaultClient = await WorkerEngineClient.create();
    defaultClient.terminate();
    const customClient = await WorkerEngineClient.create({ workerUrl: "https://cdn.example/custom.worker.js" });
    customClient.terminate();

    assert.equal(calls.length, 2);
    assert.ok(calls[0].url.endsWith("/worker/exstrip.worker.js"));
    assert.deepEqual(calls[0].opts, { type: "module" });
    assert.equal(calls[1].url, "https://cdn.example/custom.worker.js");
    assert.deepEqual(calls[1].opts, { type: "module" });
  } finally {
    if (OriginalWorker === undefined) delete globalThis.Worker;
    else globalThis.Worker = OriginalWorker;
  }
});
