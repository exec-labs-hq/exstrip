// ExecLabs ExStrip JavaScript / Browser SDK.
// Exposes three primary concepts: exstrip(), Session, and StripResult.

import { WasmEngine } from "./engine.js";
import { createStore } from "./storage.js";
import { WorkerEngineClient } from "./worker-client.js";

export const RECALL_BIAS = 3.25;
export const SUPPORTED_MODELS = Object.freeze(["nano"]);

// Best-effort GC safety net: releases WASM session/pack handles if callers forget close().
const resourceFinalizer =
  typeof FinalizationRegistry !== "undefined"
    ? new FinalizationRegistry(({ engine, kind, id }) => {
        try {
          if (kind === "session" && id) {
            Promise.resolve(engine.closeSession(id)).catch(() => {});
          } else if (kind === "pack" && id && typeof engine.freePack === "function") {
            Promise.resolve(engine.freePack(id)).catch(() => {});
          }
        } catch {
          // Engine already terminated; ignore.
        }
      })
    : null;

function randomSeedString() {
  const bytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(bytes);
  let value = 0n;
  for (const b of bytes) value = (value << 8n) | BigInt(b);
  return value.toString();
}

function randomSessionId() {
  const bytes = new Uint8Array(16);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

function checkBias(bias) {
  if (typeof bias !== "number" || !Number.isFinite(bias) || bias < 0 || bias > 20) {
    throw new RangeError("bias must be a finite number between 0 and 20.");
  }
  return bias;
}

/**
 * Stateful identity session for related messages or documents.
 */
export class Session {
  constructor({ id, engine, locale, bias, restore, store, pack, packId = 0, seed }) {
    this.id = id ?? randomSessionId();
    this.locale = locale;
    this.restoreEnabled = Boolean(restore);
    this._engine = engine;
    this._bias = bias;
    this._store = restore ? store : null;
    this._pack = pack;
    this._packId = packId || 0;
    this._seed = seed != null ? String(seed) : randomSeedString();
    this._handlePromise = null;
    this._finalizerToken = {};
    this._closed = false;
  }

  async _handle() {
    if (this._closed) {
      throw new Error("Session is closed.");
    }
    if (!this._handlePromise) {
      this._handlePromise = Promise.resolve(
        this._engine.createSession({
          locale: this.locale,
          seed: this._seed,
          recordMappings: this.restoreEnabled,
          pack: this._pack,
          packId: this._packId,
        })
      ).then((handle) => {
        if (resourceFinalizer && !this._closed) {
          resourceFinalizer.register(
            this,
            { engine: this._engine, kind: "session", id: handle },
            this._finalizerToken
          );
        }
        return handle;
      });
    }
    return this._handlePromise;
  }

  /**
   * Detect PII, resolve identities, and replace spans using the configured locale.
   */
  async strip(text) {
    const handle = await this._handle();
    const raw = await this._engine.stripSession(handle, text, this._bias);

    if (this.restoreEnabled && this._store && raw.new_mappings?.length) {
      await this._store.saveMappings(this.id, raw.new_mappings);
    }

    return {
      text: raw.text,
      assignments: raw.assignments,
      warnings: raw.warnings,
      stats: raw.stats,
    };
  }

  /**
   * Restore original values in an LLM response using retained encrypted mappings.
   */
  async restore(text) {
    if (this._closed) {
      throw new Error("Session is closed.");
    }
    if (!this.restoreEnabled) {
      throw new Error(
        "Restoration is disabled for this session. Initialize exstrip('nano', { restore: true }) to enable it."
      );
    }
    const pairs = this._store ? await this._store.loadMappings(this.id) : [];
    if (!pairs.length) return text;
    return this._engine.restore(text, pairs);
  }

  /**
   * Release active WASM session resources. Persisted mappings (if any) stay stored.
   */
  async close() {
    if (this._closed) return;
    this._closed = true;
    if (resourceFinalizer) {
      resourceFinalizer.unregister(this._finalizerToken);
    }
    if (this._handlePromise) {
      try {
        const handle = await this._handlePromise;
        await this._engine.closeSession(handle);
      } catch {
        // Session failed to initialize; nothing to release.
      }
      this._handlePromise = null;
    }
  }

  /**
   * Delete all persisted mappings for this session and release active resources.
   */
  async delete() {
    if (this._store) {
      await this._store.deleteSession(this.id);
    }
    await this.close();
  }
}

/**
 * Configured ExStrip client.
 */
export class Exstrip {
  constructor({ model, locale, bias, restore, store, engine, pack, packId = 0, seed }) {
    this.model = model;
    this.locale = locale;
    this.bias = bias;
    this.restoreEnabled = Boolean(restore);
    this._store = store;
    this._engine = engine;
    this._pack = pack;
    this._packId = packId || 0;
    this._seed = seed;
    this._packFinalizerToken = {};
    if (resourceFinalizer && this._packId) {
      resourceFinalizer.register(
        this,
        { engine: this._engine, kind: "pack", id: this._packId },
        this._packFinalizerToken
      );
    }
  }

  /**
   * Strip PII from a single independent document without persisting restoration mappings.
   */
  async strip(text) {
    const ephemeral = new Session({
      engine: this._engine,
      locale: this.locale,
      bias: this.bias,
      restore: false,
      store: null,
      pack: this._pack,
      packId: this._packId,
      seed: this._seed,
    });
    try {
      return await ephemeral.strip(text);
    } finally {
      await ephemeral.close();
    }
  }

  /**
   * Create a stateful identity session for related messages or documents.
   */
  session(sessionId = null) {
    return new Session({
      id: sessionId,
      engine: this._engine,
      locale: this.locale,
      bias: this.bias,
      restore: this.restoreEnabled,
      store: this._store,
      pack: this._pack,
      packId: this._packId,
      seed: this._seed,
    });
  }

  /**
   * Return detected PII/secret spans (UTF-16 offsets) without mutating `text`.
   */
  async detect(text) {
    return this._engine.detect(text, this.bias, this._pack || "", this._packId);
  }

  /**
   * Infer a self-tested TOML rule pack from example identifiers.
   */
  async learn(examples, near = null) {
    return this._engine.learn(examples, near);
  }

  /**
   * Close backing storage, release compiled pack handle, and terminate browser worker if started.
   */
  async close() {
    if (this._packId) {
      if (resourceFinalizer) {
        resourceFinalizer.unregister(this._packFinalizerToken);
      }
      const id = this._packId;
      this._packId = 0;
      if (typeof this._engine.freePack === "function") {
        await this._engine.freePack(id);
      }
    }
    if (this._store) {
      await this._store.close();
    }
    if (typeof this._engine.terminate === "function") {
      this._engine.terminate();
    }
  }
}

/**
 * Load the local ExStrip engine and return a configured client.
 */
export async function exstrip(model = "nano", options = {}) {
  if (model !== "nano") {
    throw new Error(`Unsupported model '${model}'; supported models: ${SUPPORTED_MODELS.join(", ")}`);
  }

  const {
    locale = "en_US",
    restore = false,
    storage = null,
    key = null,
    bias = RECALL_BIAS,
    pack = null,
    seed = null,
    wasm = null,
    useWorker = typeof Worker !== "undefined" && typeof window !== "undefined",
    workerUrl = null,
    directoryHandle = null,
  } = options;

  checkBias(bias);

  const engine = useWorker
    ? await WorkerEngineClient.create({ wasm, workerUrl })
    : await WasmEngine.create(wasm);

  // Compile pack once (if provided) and validate locale eagerly before opening storage.
  const packId =
    pack && typeof engine.compilePack === "function" ? await engine.compilePack(pack) : 0;
  try {
    const probe = await engine.createSession({
      locale,
      seed: "0",
      recordMappings: false,
      pack: packId ? null : pack,
      packId,
    });
    await engine.closeSession(probe);
  } catch (err) {
    if (packId && typeof engine.freePack === "function") {
      await engine.freePack(packId);
    }
    throw err;
  }

  let store = null;
  try {
    store = restore
      ? await createStore({ storage: storage ?? "memory", key, directoryHandle })
      : null;
  } catch (err) {
    if (packId && typeof engine.freePack === "function") {
      await engine.freePack(packId);
    }
    throw err;
  }

  return new Exstrip({
    model,
    locale,
    bias,
    restore,
    store,
    engine,
    pack,
    packId,
    seed,
  });
}

export default exstrip;
