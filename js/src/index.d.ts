export type LocaleCode = "en_IN" | "en_US" | "en_GB" | "fr_FR" | "default";

/** Minimal structural type matching browser OPFS `FileSystemDirectoryHandle` without requiring DOM lib types. */
export interface DirectoryHandleLike {
  getDirectoryHandle(name: string, options?: { create?: boolean }): Promise<DirectoryHandleLike>;
  getFileHandle(
    name: string,
    options?: { create?: boolean }
  ): Promise<{
    getFile(): Promise<{ text(): Promise<string>; arrayBuffer(): Promise<ArrayBuffer> }>;
    createWritable(): Promise<{ write(data: string | Uint8Array): Promise<void>; close(): Promise<void> }>;
  }>;
  removeEntry(name: string): Promise<void>;
}

/** Minimal structural type matching standard `URL` instances without requiring DOM or Node lib types. */
export interface UrlLike {
  readonly href: string;
  toString(): string;
}

export interface Span {
  start: number;
  end: number;
  label: string;
}

export interface Assignment {
  start: number;
  end: number;
  label: string;
  entity_id: number;
  score: number;
  ambiguous: boolean;
  linked: boolean;
  replacement: string;
}

export interface StripStats {
  spans_detected: number;
  entities_assigned: number;
  linked_mentions: number;
  ambiguous_mentions: number;
}

export interface StripResult {
  text: string;
  assignments: Assignment[];
  warnings: string[];
  stats: StripStats;
}

export interface ExstripOptions {
  /** Locale alias pool for synthetic names (default: `"en_US"`). */
  locale?: LocaleCode | (string & {});
  /** Enable reversible mapping retention for `session.restore()` (default: `false`). */
  restore?: boolean;
  /** Storage backend when `restore: true`: `"memory"`, `"opfs"` (browser), or a SQLite file path (Node >= 22.5). */
  storage?: "memory" | "opfs" | (string & {}) | null;
  /** 32-byte key or passphrase required for persistent encrypted SQLite storage. */
  key?: Uint8Array | string | null;
  /** Neural recall bias between 0 and 20 (default: `3.25`). */
  bias?: number;
  /** Optional custom TOML rule pack source. */
  pack?: string | null;
  /** Optional deterministic RNG seed for synthetic replacement generation. */
  seed?: number | bigint | string | null;
  /** Optional custom `exstrip.wasm` source (bytes, path, or URL). */
  wasm?: ArrayBuffer | Uint8Array | string | UrlLike | null;
  /** Run WASM in a dedicated Web Worker in browser environments (default: `true` in browsers). */
  useWorker?: boolean;
  /** Optional override URL for `exstrip.worker.js`. */
  workerUrl?: string | UrlLike | null;
  /** Optional OPFS `FileSystemDirectoryHandle` override (useful for testing browser reload behavior). */
  directoryHandle?: DirectoryHandleLike | null;
}

export declare const RECALL_BIAS: number;
export declare const SUPPORTED_MODELS: readonly ["nano"];

export declare class Session {
  readonly id: string;
  readonly locale: string;
  readonly restoreEnabled: boolean;
  /** Detect PII, resolve identities, and apply locale-aware synthetic replacements. */
  strip(text: string): Promise<StripResult>;
  /** Restore original values in text using retained encrypted session mappings. */
  restore(text: string): Promise<string>;
  /** Release active WASM session resources while keeping persisted storage intact. */
  close(): Promise<void>;
  /** Permanently delete persisted mappings for this session and release active resources. */
  delete(): Promise<void>;
}

export declare class Exstrip {
  readonly model: "nano";
  readonly locale: string;
  readonly bias: number;
  readonly restoreEnabled: boolean;
  /** Strip PII from a single independent document without persisting restoration mappings. */
  strip(text: string): Promise<StripResult>;
  /** Create a stateful identity session for related messages or documents. */
  session(sessionId?: string | null): Session;
  /** Return detected PII and secret spans (UTF-16 offsets) without mutating text. */
  detect(text: string): Promise<Span[]>;
  /** Infer a self-tested TOML rule pack from example identifiers. */
  learn(examples: string[], near?: string | null): Promise<string>;
  /** Close backing storage, release compiled pack handle, and terminate browser worker if started. */
  close(): Promise<void>;
}

/** Load the local ExStrip WASM engine and return a configured client. */
export declare function exstrip(model?: "nano", options?: ExstripOptions): Promise<Exstrip>;
export default exstrip;
