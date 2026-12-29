// Direct WebAssembly bridge to the shared Rust core.
// Runs identically in Node.js, browsers, and Web Workers.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

/**
 * Loads the compiled `exstrip.wasm` bytes from a URL, BufferSource, or default repo path.
 */
export async function loadWasmBytes(wasmSource) {
  if (wasmSource instanceof ArrayBuffer || ArrayBuffer.isView(wasmSource)) {
    return wasmSource;
  }

  // Browser fetch when a URL or string path is provided in a browser/worker context.
  if (typeof window !== "undefined" || typeof self !== "undefined") {
    if (typeof fetch === "function") {
      const target = wasmSource ?? new URL("../wasm/exstrip.wasm", import.meta.url);
      const response = await fetch(target);
      if (!response.ok) {
        throw new Error(`Failed to fetch ExStrip WASM module (${response.status}).`);
      }
      return response.arrayBuffer();
    }
  }

  // Node.js filesystem load with automatic fallback to Cargo's release target directory.
  const { readFile } = await import("node:fs/promises");
  const { fileURLToPath } = await import("node:url");

  if (wasmSource) {
    const filePath = wasmSource instanceof URL ? fileURLToPath(wasmSource) : wasmSource;
    return readFile(filePath);
  }

  const candidates = [
    new URL("../wasm/exstrip.wasm", import.meta.url),
    new URL(/* @vite-ignore */ "../../target/wasm32-unknown-unknown/release/exstrip.wasm", import.meta.url),
  ];

  for (const url of candidates) {
    try {
      return await readFile(fileURLToPath(url));
    } catch {
      // Try next location.
    }
  }

  throw new Error(
    "Could not find exstrip.wasm. Run `npm run build:wasm` in js/ or pass `{ wasm }`."
  );
}

/**
 * Thin wrapper around one instantiated ExStrip WASM module.
 * All guest buffers are freed in `finally` blocks so memory never leaks.
 */
export class WasmEngine {
  constructor(exports) {
    this.wasm = exports;
  }

  static async create(wasmSource) {
    const bytes = await loadWasmBytes(wasmSource);
    const { instance } = await WebAssembly.instantiate(bytes);
    return new WasmEngine(instance.exports);
  }

  // Copy a JS string into WASM linear memory. Caller must dealloc(ptr, len).
  _lend(text) {
    const bytes = encoder.encode(text);
    const ptr = this.wasm.alloc(bytes.length) >>> 0;
    new Uint8Array(this.wasm.memory.buffer, ptr, bytes.length).set(bytes);
    return [ptr, bytes.length];
  }

  // Decode a packed `(ptr << 32 | len)` UTF-8 string from WASM and free it.
  _take(packed) {
    const value = BigInt.asUintN(64, packed);
    const ptr = Number(value >> 32n);
    const len = Number(value & 0xffffffffn);
    const text = decoder.decode(new Uint8Array(this.wasm.memory.buffer, ptr, len));
    this.wasm.dealloc(ptr, len);
    return text;
  }

  _unwrapResult(jsonText) {
    const parsed = JSON.parse(jsonText);
    if (parsed && typeof parsed === "object" && "Err" in parsed) {
      throw new Error(parsed.Err);
    }
    return parsed && typeof parsed === "object" && "Ok" in parsed ? parsed.Ok : parsed;
  }

  compilePack(packSource) {
    if (!packSource || typeof this.wasm.v3_pack_compile !== "function") {
      return 0;
    }
    const [ptr, len] = this._lend(packSource);
    try {
      return this._unwrapResult(this._take(this.wasm.v3_pack_compile(ptr, len)));
    } finally {
      this.wasm.dealloc(ptr, len);
    }
  }

  freePack(packId) {
    if (packId && typeof this.wasm.v3_pack_free === "function") {
      this.wasm.v3_pack_free(packId);
    }
  }

  createSession({ locale = "en_US", seed = "0", recordMappings = false, pack = null, packId = 0 } = {}) {
    const useHandle = Boolean(packId) && typeof this.wasm.v3_pack_compile === "function";
    const payload = JSON.stringify({
      locale,
      seed: String(seed),
      record_mappings: Boolean(recordMappings),
      pack: useHandle ? null : pack || null,
      pack_id: useHandle ? packId : null,
    });
    const [ptr, len] = this._lend(payload);
    try {
      return this._unwrapResult(this._take(this.wasm.v3_session_new(ptr, len)));
    } finally {
      this.wasm.dealloc(ptr, len);
    }
  }

  stripSession(handle, text, bias) {
    const [ptr, len] = this._lend(text);
    try {
      return this._unwrapResult(this._take(this.wasm.v3_session_strip(handle, ptr, len, bias)));
    } finally {
      this.wasm.dealloc(ptr, len);
    }
  }

  closeSession(handle) {
    this.wasm.v3_session_close(handle);
  }

  detect(text, bias, pack = "", packId = 0) {
    if (typeof this.wasm.v3_detect_with_pack_id === "function" && (packId || !pack)) {
      const [tPtr, tLen] = this._lend(text);
      try {
        return this._unwrapResult(
          this._take(this.wasm.v3_detect_with_pack_id(tPtr, tLen, bias, packId || 0))
        );
      } finally {
        this.wasm.dealloc(tPtr, tLen);
      }
    }
    const [tPtr, tLen] = this._lend(text);
    const [pPtr, pLen] = this._lend(pack || "");
    try {
      return this._unwrapResult(this._take(this.wasm.v3_detect(tPtr, tLen, bias, pPtr, pLen)));
    } finally {
      this.wasm.dealloc(tPtr, tLen);
      this.wasm.dealloc(pPtr, pLen);
    }
  }

  restore(reply, pairs) {
    const [rPtr, rLen] = this._lend(reply);
    const [mPtr, mLen] = this._lend(JSON.stringify(pairs));
    try {
      return this._take(this.wasm.restore(rPtr, rLen, mPtr, mLen));
    } finally {
      this.wasm.dealloc(rPtr, rLen);
      this.wasm.dealloc(mPtr, mLen);
    }
  }

  learn(examples, near = null) {
    const payload = JSON.stringify({ examples, near });
    const [ptr, len] = this._lend(payload);
    try {
      return this._unwrapResult(this._take(this.wasm.configure(ptr, len, true)));
    } finally {
      this.wasm.dealloc(ptr, len);
    }
  }

  supportedLocales() {
    return JSON.parse(this._take(this.wasm.v3_supported_locales()));
  }
}
