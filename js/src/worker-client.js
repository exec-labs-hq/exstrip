// Browser Web Worker client implementing the same async engine interface as WasmEngine.

export class WorkerEngineClient {
  constructor(worker) {
    this._worker = worker;
    this._nextId = 1;
    this._pending = new Map();

    this._worker.onmessage = ({ data }) => {
      const entry = this._pending.get(data.id);
      if (!entry) return;
      this._pending.delete(data.id);
      if (data.ok) entry.resolve(data.result);
      else entry.reject(new Error(data.error));
    };

    this._worker.onerror = (event) => {
      const err = new Error(event.message || "ExStrip worker encountered an error.");
      for (const { reject } of this._pending.values()) reject(err);
      this._pending.clear();
    };
  }

  static async create({ wasm = null, workerUrl = null } = {}) {
    // Keep `new Worker(new URL(..., import.meta.url), { type: "module" })` inline so
    // Vite, Webpack 5, and Rollup recognize it as a worker entry and bundle its imports.
    const worker = workerUrl
      ? new Worker(workerUrl, { type: "module" })
      : new Worker(new URL("../worker/exstrip.worker.js", import.meta.url), { type: "module" });
    const client = new WorkerEngineClient(worker);
    await client._call("init", { wasm });
    return client;
  }

  _call(type, payload) {
    const id = this._nextId++;
    return new Promise((resolve, reject) => {
      this._pending.set(id, { resolve, reject });
      this._worker.postMessage({ id, type, payload });
    });
  }

  compilePack(packSource) {
    return this._call("pack:compile", { pack: packSource });
  }

  freePack(packId) {
    if (!packId) return Promise.resolve(true);
    return this._call("pack:free", { packId });
  }

  createSession(config) {
    return this._call("session:new", config);
  }

  stripSession(handle, text, bias) {
    return this._call("session:strip", { handle, text, bias });
  }

  closeSession(handle) {
    return this._call("session:close", { handle });
  }

  detect(text, bias, pack = "", packId = 0) {
    return this._call("detect", { text, bias, pack, packId });
  }

  restore(reply, pairs) {
    return this._call("restore", { reply, pairs });
  }

  learn(examples, near = null) {
    return this._call("learn", { examples, near });
  }

  supportedLocales() {
    return this._call("locales", {});
  }

  terminate() {
    this._worker.terminate();
  }
}
