// Encrypted restoration storage backends for Node.js (built-in SQLite) and Browser (OPFS).
// Uses AES-256-GCM with a unique 96-bit random nonce per entry and AAD binding
// the `(sessionId, replacement)` pair so records cannot be transplanted across sessions.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function makeAad(sessionId, replacement) {
  return encoder.encode(`exstrip:v3:${sessionId}\0${replacement}`);
}

async function normalizeKeyBytes(key) {
  if (key instanceof Uint8Array) {
    if (key.byteLength !== 32) {
      throw new Error("Encryption key Uint8Array must be exactly 32 bytes (256-bit).");
    }
    return key;
  }
  if (typeof key === "string") {
    const trimmed = key.trim();
    if (!trimmed) {
      throw new Error("Encryption key must not be empty.");
    }
    if (/^[0-9a-fA-F]{64}$/.test(trimmed)) {
      const out = new Uint8Array(32);
      for (let i = 0; i < 32; i++) {
        out[i] = parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
      }
      return out;
    }
    const digest = await globalThis.crypto.subtle.digest(
      "SHA-256",
      encoder.encode(`exstrip:v3:key:${trimmed}`)
    );
    return new Uint8Array(digest);
  }
  throw new TypeError("Encryption key must be a 32-byte Uint8Array or non-empty string.");
}

function toBase64(bytes) {
  if (typeof Buffer !== "undefined") {
    return Buffer.from(bytes).toString("base64");
  }
  let binary = "";
  for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
  return btoa(binary);
}

function fromBase64(b64) {
  if (typeof Buffer !== "undefined") {
    return new Uint8Array(Buffer.from(b64, "base64"));
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

async function sessionFileName(sessionId) {
  const hash = await globalThis.crypto.subtle.digest("SHA-256", encoder.encode(sessionId));
  const hex = Array.from(new Uint8Array(hash), (b) => b.toString(16).padStart(2, "0")).join("");
  return `s_${hex}.json`;
}

/**
 * In-memory restoration store (used when `restore: true` without persistent storage).
 */
export class MemoryStore {
  constructor() {
    this._sessions = new Map();
  }

  async saveMappings(sessionId, pairs) {
    if (!pairs.length) return;
    let map = this._sessions.get(sessionId);
    if (!map) {
      map = new Map();
      this._sessions.set(sessionId, map);
    }
    for (const [replacement, original] of pairs) {
      if (!map.has(replacement)) {
        map.set(replacement, original);
      }
    }
  }

  async loadMappings(sessionId) {
    const map = this._sessions.get(sessionId);
    return map ? Array.from(map.entries()) : [];
  }

  async deleteSession(sessionId) {
    this._sessions.delete(sessionId);
  }

  async close() {
    this._sessions.clear();
  }
}

/**
 * AES-256-GCM encrypted SQLite store for Node.js (`node:sqlite` + `node:crypto`).
 */
export class NodeSqliteStore {
  constructor(db, keyBytes, cryptoMod) {
    this._db = db;
    this._key = keyBytes;
    this._crypto = cryptoMod;
    this._closed = false;
  }

  static async open(dbPath, key) {
    if (key == null) {
      throw new Error(
        "An encryption `key` is required when `restore: true` and persistent SQLite storage is used."
      );
    }
    const keyBytes = await normalizeKeyBytes(key);
    const [{ DatabaseSync }, cryptoMod, fs, path] = await Promise.all([
      import("node:sqlite"),
      import("node:crypto"),
      import("node:fs"),
      import("node:path"),
    ]);

    if (dbPath !== ":memory:") {
      const dir = path.dirname(dbPath);
      if (dir && !fs.existsSync(dir)) {
        fs.mkdirSync(dir, { recursive: true });
      }
      if (!fs.existsSync(dbPath)) {
        const fd = fs.openSync(dbPath, "a", 0o600);
        fs.closeSync(fd);
      }
    }

    const db = new DatabaseSync(dbPath);
    if (dbPath !== ":memory:") {
      db.exec("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;");
    }
    db.exec(`
      CREATE TABLE IF NOT EXISTS exstrip_mappings (
        session_id TEXT NOT NULL,
        replacement TEXT NOT NULL,
        nonce BLOB NOT NULL,
        ciphertext BLOB NOT NULL,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (session_id, replacement)
      );
      CREATE INDEX IF NOT EXISTS idx_exstrip_mappings_session
        ON exstrip_mappings (session_id);
    `);
    return new NodeSqliteStore(db, keyBytes, cryptoMod);
  }

  _ensureOpen() {
    if (this._closed) throw new Error("NodeSqliteStore is closed.");
  }

  async saveMappings(sessionId, pairs) {
    if (!pairs.length) return;
    this._ensureOpen();
    const stmt = this._db.prepare(`
      INSERT INTO exstrip_mappings (session_id, replacement, nonce, ciphertext, created_at)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(session_id, replacement) DO NOTHING
    `);
    const now = Date.now();
    for (const [replacement, original] of pairs) {
      const nonce = this._crypto.randomBytes(12);
      const cipher = this._crypto.createCipheriv("aes-256-gcm", this._key, nonce);
      cipher.setAAD(makeAad(sessionId, replacement));
      const enc = Buffer.concat([cipher.update(original, "utf8"), cipher.final(), cipher.getAuthTag()]);
      stmt.run(sessionId, replacement, nonce, enc, now);
    }
  }

  async loadMappings(sessionId) {
    this._ensureOpen();
    const rows = this._db
      .prepare(
        "SELECT replacement, nonce, ciphertext FROM exstrip_mappings WHERE session_id = ? ORDER BY created_at ASC"
      )
      .all(sessionId);

    const pairs = [];
    for (const row of rows) {
      const buf = Buffer.from(row.ciphertext);
      if (buf.length < 16) {
        throw new Error("Failed to decrypt restoration mapping (corrupt ciphertext).");
      }
      const ct = buf.subarray(0, buf.length - 16);
      const tag = buf.subarray(buf.length - 16);
      try {
        const decipher = this._crypto.createDecipheriv("aes-256-gcm", this._key, Buffer.from(row.nonce));
        decipher.setAAD(makeAad(sessionId, row.replacement));
        decipher.setAuthTag(tag);
        const plain = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
        pairs.push([row.replacement, plain]);
      } catch {
        throw new Error("Failed to decrypt restoration mapping (invalid key or tampered database).");
      }
    }
    return pairs;
  }

  async deleteSession(sessionId) {
    this._ensureOpen();
    this._db.prepare("DELETE FROM exstrip_mappings WHERE session_id = ?").run(sessionId);
  }

  async close() {
    if (!this._closed) {
      this._closed = true;
      this._db.close();
    }
  }
}

/**
 * Browser OPFS (Origin Private File System) store with WebCrypto AES-256-GCM encryption.
 * Accepts an optional `directoryHandle` so browser reload behavior can also be verified in tests.
 */
export class OpfsStore {
  constructor(dirHandle, cryptoKey) {
    this._dir = dirHandle;
    this._key = cryptoKey;
  }

  static async open({ key = null, directoryHandle = null } = {}) {
    let root = directoryHandle;
    if (!root) {
      if (typeof navigator === "undefined" || !navigator.storage?.getDirectory) {
        throw new Error("OPFS storage is only available in browser contexts supporting navigator.storage.getDirectory().");
      }
      root = await navigator.storage.getDirectory();
    }
    const dir = await root.getDirectoryHandle("exstrip-v3", { create: true });

    let rawKey;
    if (key != null) {
      rawKey = await normalizeKeyBytes(key);
    } else {
      rawKey = await OpfsStore._loadOrCreateDeviceKey(dir);
    }

    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "raw",
      rawKey,
      { name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"]
    );
    return new OpfsStore(dir, cryptoKey);
  }

  static async _loadOrCreateDeviceKey(dir) {
    try {
      const handle = await dir.getFileHandle("_device.key");
      const file = await handle.getFile();
      const buf = new Uint8Array(await file.arrayBuffer());
      if (buf.byteLength === 32) return buf;
    } catch {
      // Key does not exist yet.
    }
    const fresh = new Uint8Array(32);
    globalThis.crypto.getRandomValues(fresh);
    const handle = await dir.getFileHandle("_device.key", { create: true });
    const writable = await handle.createWritable();
    await writable.write(fresh);
    await writable.close();
    return fresh;
  }

  async _readSessionRecords(sessionId) {
    const name = await sessionFileName(sessionId);
    try {
      const handle = await this._dir.getFileHandle(name);
      const file = await handle.getFile();
      const text = await file.text();
      return text ? JSON.parse(text) : {};
    } catch {
      return {};
    }
  }

  async _writeSessionRecords(sessionId, records) {
    const name = await sessionFileName(sessionId);
    const handle = await this._dir.getFileHandle(name, { create: true });
    const writable = await handle.createWritable();
    await writable.write(JSON.stringify(records));
    await writable.close();
  }

  async saveMappings(sessionId, pairs) {
    if (!pairs.length) return;
    const records = await this._readSessionRecords(sessionId);
    let changed = false;
    for (const [replacement, original] of pairs) {
      if (replacement in records) continue;
      const iv = new Uint8Array(12);
      globalThis.crypto.getRandomValues(iv);
      const encrypted = await globalThis.crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: makeAad(sessionId, replacement) },
        this._key,
        encoder.encode(original)
      );
      records[replacement] = {
        iv: toBase64(iv),
        ct: toBase64(new Uint8Array(encrypted)),
      };
      changed = true;
    }
    if (changed) {
      await this._writeSessionRecords(sessionId, records);
    }
  }

  async loadMappings(sessionId) {
    const records = await this._readSessionRecords(sessionId);
    const pairs = [];
    for (const [replacement, entry] of Object.entries(records)) {
      try {
        const plainBuf = await globalThis.crypto.subtle.decrypt(
          {
            name: "AES-GCM",
            iv: fromBase64(entry.iv),
            additionalData: makeAad(sessionId, replacement),
          },
          this._key,
          fromBase64(entry.ct)
        );
        pairs.push([replacement, decoder.decode(plainBuf)]);
      } catch {
        throw new Error("Failed to decrypt OPFS restoration mapping (invalid key or tampered record).");
      }
    }
    return pairs;
  }

  async deleteSession(sessionId) {
    const name = await sessionFileName(sessionId);
    try {
      await this._dir.removeEntry(name);
    } catch {
      // Already absent.
    }
  }

  async close() {
    // Nothing to release for OPFS handles.
  }
}

export async function createStore({ storage = "memory", key = null, directoryHandle = null } = {}) {
  if (!storage || storage === "memory") {
    return new MemoryStore();
  }
  if (storage === "opfs") {
    return OpfsStore.open({ key, directoryHandle });
  }
  return NodeSqliteStore.open(storage, key);
}
