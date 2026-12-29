// Dedicated Web Worker hosting the ExStrip WASM engine in browsers.
// Keeps UI threads responsive during detection and identity resolution.

import { WasmEngine } from "../src/engine.js";

let enginePromise = null;

async function getEngine(wasmSource) {
  if (!enginePromise) {
    enginePromise = WasmEngine.create(wasmSource);
  }
  return enginePromise;
}

self.onmessage = async ({ data }) => {
  const { id, type, payload } = data;
  try {
    if (type === "init") {
      enginePromise = WasmEngine.create(payload?.wasm);
      await enginePromise;
      self.postMessage({ id, ok: true, result: true });
      return;
    }

    const engine = await getEngine();
    let result;
    if (type === "pack:compile") {
      result = engine.compilePack(payload.pack);
    } else if (type === "pack:free") {
      engine.freePack(payload.packId);
      result = true;
    } else if (type === "session:new") {
      result = engine.createSession(payload);
    } else if (type === "session:strip") {
      result = engine.stripSession(payload.handle, payload.text, payload.bias);
    } else if (type === "session:close") {
      engine.closeSession(payload.handle);
      result = true;
    } else if (type === "detect") {
      result = engine.detect(payload.text, payload.bias, payload.pack, payload.packId || 0);
    } else if (type === "restore") {
      result = engine.restore(payload.reply, payload.pairs);
    } else if (type === "learn") {
      result = engine.learn(payload.examples, payload.near);
    } else if (type === "locales") {
      result = engine.supportedLocales();
    } else {
      throw new Error(`Unknown worker message type: ${type}`);
    }
    self.postMessage({ id, ok: true, result });
  } catch (error) {
    // If WASM traps, discard the instance so the next call re-instantiates cleanly.
    if (error instanceof WebAssembly.RuntimeError) {
      enginePromise = null;
    }
    self.postMessage({ id, ok: false, error: error?.message || String(error) });
  }
};
