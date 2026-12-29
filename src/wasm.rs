//! WebAssembly interface for the ExStrip V3 SDK (Browser and Node.js).
//!
//! Zero wasm-bindgen overhead: a small set of C-ABI functions backed by the
//! embedded `exstrip-nano` model and identity linker.
//!
//! Memory contract: JS allocates input buffers with `alloc(len)`, writes UTF-8
//! bytes, invokes a function, reads the returned `(ptr << 32 | len)` UTF-8 JSON
//! string, and frees both input and output buffers with `dealloc(ptr, len)`.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, OnceLock};

use serde_json::json;

use crate::identity::IdentitySession;
use crate::locale::Locale;
use crate::pack::Pack;
use crate::{restore as put_back, Scrubber, RECALL_BIAS};

/// Maximum live sessions retained in WASM linear memory before LRU eviction.
const MAX_WASM_SESSIONS: usize = 256;
/// Maximum compiled rule packs retained in WASM linear memory before FIFO eviction.
const MAX_WASM_PACKS: usize = 64;

/// The weights are compiled in, so the single .wasm file is the whole product.
static MODEL: &[u8] = include_bytes!("../model/exstrip-nano.bin");

fn base_engine() -> &'static Scrubber {
    static BASE: OnceLock<Scrubber> = OnceLock::new();
    BASE.get_or_init(|| Scrubber::new(MODEL).expect("invalid embedded weights"))
}

struct SessionEntry {
    last_used: u64,
    session: IdentitySession<'static>,
}

thread_local! {
    static LEGACY_PACK: RefCell<Option<Arc<Pack>>> = const { RefCell::new(None) };
    static PACKS: RefCell<HashMap<u32, Arc<Pack>>> = RefCell::new(HashMap::new());
    static PACK_ORDER: RefCell<VecDeque<u32>> = const { RefCell::new(VecDeque::new()) };
    static NEXT_PACK_HANDLE: Cell<u32> = const { Cell::new(1) };
    static SESSIONS: RefCell<HashMap<u32, SessionEntry>> = RefCell::new(HashMap::new());
    static NEXT_HANDLE: Cell<u32> = const { Cell::new(1) };
    static SESSION_TICK: Cell<u64> = const { Cell::new(0) };
}

fn next_tick() -> u64 {
    SESSION_TICK.with(|t| {
        let v = t.get().wrapping_add(1);
        t.set(v);
        v
    })
}

fn alloc_handle<T>(counter: &Cell<u32>, map: &HashMap<u32, T>) -> u32 {
    loop {
        let id = counter.get();
        let next = id.wrapping_add(1);
        counter.set(if next == 0 { 1 } else { next });
        if id != 0 && !map.contains_key(&id) {
            return id;
        }
    }
}

#[derive(serde::Deserialize)]
struct Lesson<'a> {
    examples: Vec<&'a str>,
    near: Option<&'a str>,
}

#[derive(serde::Deserialize)]
struct SessionConfig {
    #[serde(default)]
    locale: Option<String>,
    #[serde(default)]
    seed: Option<String>,
    #[serde(default)]
    record_mappings: bool,
    #[serde(default)]
    pack: Option<String>,
    #[serde(default)]
    pack_id: Option<u32>,
}

/// Converts UTF-8 byte offsets into JavaScript UTF-16 code-unit offsets so
/// `text.slice(start, end)` is exact even when astral Unicode characters appear.
fn utf16_offset_tracker(text: &str) -> impl FnMut(usize) -> usize + '_ {
    let mut byte_at = 0usize;
    let mut utf16_at = 0usize;
    move |byte_end: usize| {
        utf16_at += text[byte_at..byte_end].encode_utf16().count();
        byte_at = byte_end;
        utf16_at
    }
}

/// Validate before replacing the active legacy pack. An empty string clears it.
///
/// # Safety
/// The input must be a live buffer from `alloc`.
#[no_mangle]
pub unsafe extern "C" fn configure(ptr: *const u8, len: usize, teach: bool) -> u64 {
    let bytes = std::slice::from_raw_parts(ptr, len);
    let run = || -> Result<String, String> {
        if teach {
            let lesson: Lesson = serde_json::from_slice(bytes).map_err(|_| "invalid examples")?;
            return crate::learn::learn("CUSTOM_ID", &lesson.examples, lesson.near);
        }
        let source = std::str::from_utf8(bytes).map_err(|_| "expected UTF-8")?;
        let pack = if source.is_empty() { None } else { Some(Arc::new(Pack::parse(source)?)) };
        LEGACY_PACK.with(|slot| *slot.borrow_mut() = pack);
        Ok(String::new())
    };
    into_js(serde_json::to_string(&run()).unwrap())
}

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()).cast()
}

/// # Safety
/// `ptr` and `len` must come from `alloc` or from a returned result, and be freed once.
#[no_mangle]
pub unsafe extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(ptr, len)));
}

/// Compiles and validates a TOML rule pack once, returning `{"Ok": pack_id}` or `{"Err": message}`.
///
/// # Safety
/// `ptr..ptr+len` must be a live buffer from `alloc`.
#[no_mangle]
pub unsafe extern "C" fn v3_pack_compile(ptr: *const u8, len: usize) -> u64 {
    let bytes = std::slice::from_raw_parts(ptr, len);
    let run = || -> Result<u32, String> {
        let source = std::str::from_utf8(bytes).map_err(|_| "expected UTF-8")?;
        let compiled = Arc::new(Pack::parse(source)?);
        let handle = PACKS.with(|map_cell| {
            let mut map = map_cell.borrow_mut();
            PACK_ORDER.with(|order_cell| {
                let mut order = order_cell.borrow_mut();
                while map.len() >= MAX_WASM_PACKS {
                    if let Some(oldest) = order.pop_front() {
                        map.remove(&oldest);
                    } else {
                        break;
                    }
                }
                let id = NEXT_PACK_HANDLE.with(|c| alloc_handle(c, &map));
                map.insert(id, compiled);
                order.push_back(id);
                id
            })
        });
        Ok(handle)
    };
    into_js(serde_json::to_string(&run()).unwrap())
}

/// Releases a previously compiled rule pack handle.
#[no_mangle]
pub extern "C" fn v3_pack_free(handle: u32) {
    PACKS.with(|map| {
        map.borrow_mut().remove(&handle);
    });
    PACK_ORDER.with(|order| {
        order.borrow_mut().retain(|&id| id != handle);
    });
}

/// Creates a V3 identity session and returns JSON `{"Ok": handle}` or `{"Err": message}`.
///
/// # Safety
/// `ptr..ptr+len` must be a live buffer from `alloc`.
#[no_mangle]
pub unsafe extern "C" fn v3_session_new(ptr: *const u8, len: usize) -> u64 {
    let bytes = std::slice::from_raw_parts(ptr, len);
    let run = || -> Result<u32, String> {
        let cfg: SessionConfig = serde_json::from_slice(bytes).map_err(|e| format!("invalid session config: {e}"))?;
        let locale = match cfg.locale.as_deref() {
            Some(code) if !code.trim().is_empty() => code.parse::<Locale>()?,
            _ => Locale::EnUs,
        };
        let seed = match cfg.seed.as_deref() {
            Some(s) if !s.trim().is_empty() => s.trim().parse::<u64>().map_err(|_| "invalid seed")?,
            _ => 0,
        };
        let shared_pack = if let Some(pack_id) = cfg.pack_id.filter(|&id| id != 0) {
            let found = PACKS.with(|map| map.borrow().get(&pack_id).cloned());
            Some(found.ok_or_else(|| "pack handle is invalid or freed".to_string())?)
        } else {
            match cfg.pack.as_deref() {
                Some(src) if !src.trim().is_empty() => Some(Arc::new(Pack::parse(src)?)),
                _ => None,
            }
        };
        let mut session = base_engine().identity_session_with(seed, locale, cfg.record_mappings)?;
        if shared_pack.is_some() {
            session.set_shared_pack(shared_pack);
        }
        let tick = next_tick();
        let handle = SESSIONS.with(|map_cell| {
            let mut map = map_cell.borrow_mut();
            if map.len() >= MAX_WASM_SESSIONS {
                if let Some((&oldest_id, _)) = map.iter().min_by_key(|(_, entry)| entry.last_used) {
                    map.remove(&oldest_id);
                }
            }
            let id = NEXT_HANDLE.with(|c| alloc_handle(c, &map));
            map.insert(id, SessionEntry { last_used: tick, session });
            id
        });
        Ok(handle)
    };
    into_js(serde_json::to_string(&run()).unwrap())
}

/// Runs V3 detection, identity resolution, and locale-aware replacement on `text`.
///
/// # Safety
/// `ptr..ptr+len` must be a live buffer from `alloc`.
#[no_mangle]
pub unsafe extern "C" fn v3_session_strip(handle: u32, ptr: *const u8, len: usize, bias: f32) -> u64 {
    let text = String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len));
    let run = || -> Result<serde_json::Value, String> {
        if !(0.0..=20.0).contains(&bias) || !bias.is_finite() {
            return Err("bias must be between 0 and 20".into());
        }
        let tick = next_tick();
        let output = SESSIONS.with(|map| {
            let mut sessions = map.borrow_mut();
            let entry = sessions.get_mut(&handle).ok_or_else(|| "session is closed or invalid".to_string())?;
            entry.last_used = tick;
            Ok::<_, String>(entry.session.strip(&text, bias))
        })?;

        let mut offset = utf16_offset_tracker(&text);
        let assignments: Vec<serde_json::Value> = output
            .assignments
            .into_iter()
            .map(|a| {
                let start = offset(a.span.start);
                let end = offset(a.span.end);
                json!({
                    "start": start,
                    "end": end,
                    "label": a.span.label,
                    "entity_id": a.entity,
                    "score": a.score,
                    "ambiguous": a.ambiguous,
                    "linked": a.linked,
                    "replacement": a.replacement,
                })
            })
            .collect();

        Ok(json!({
            "text": output.text,
            "assignments": assignments,
            "warnings": output.warnings,
            "stats": output.stats,
            "new_mappings": output.new_mappings,
        }))
    };
    into_js(serde_json::to_string(&run()).unwrap())
}

/// Closes a V3 session and immediately frees its bounded identity state and aliases.
#[no_mangle]
pub extern "C" fn v3_session_close(handle: u32) {
    SESSIONS.with(|map| {
        map.borrow_mut().remove(&handle);
    });
}

fn detect_json(text: &str, bias: f32, pack: Option<&Pack>) -> Result<serde_json::Value, String> {
    if !(0.0..=20.0).contains(&bias) || !bias.is_finite() {
        return Err("bias must be between 0 and 20".into());
    }
    let spans = base_engine().detect_with_pack(text, bias, true, pack);
    let mut offset = utf16_offset_tracker(text);
    let out: Vec<serde_json::Value> = spans
        .into_iter()
        .map(|s| {
            let start = offset(s.start);
            let end = offset(s.end);
            json!({ "start": start, "end": end, "label": s.label })
        })
        .collect();
    Ok(json!(out))
}

/// Detects spans using a pre-compiled `pack_id` (0 = no pack) without reparsing TOML.
///
/// # Safety
/// `text_ptr..text_ptr+text_len` must be a live buffer from `alloc`.
#[no_mangle]
pub unsafe extern "C" fn v3_detect_with_pack_id(text_ptr: *const u8, text_len: usize, bias: f32, pack_id: u32) -> u64 {
    let text = String::from_utf8_lossy(std::slice::from_raw_parts(text_ptr, text_len));
    let run = || -> Result<serde_json::Value, String> {
        let pack = if pack_id == 0 {
            None
        } else {
            let found = PACKS.with(|map| map.borrow().get(&pack_id).cloned());
            Some(found.ok_or_else(|| "pack handle is invalid or freed".to_string())?)
        };
        detect_json(&text, bias, pack.as_deref())
    };
    into_js(serde_json::to_string(&run()).unwrap())
}

/// Detects spans without mutating text. Returns UTF-16 code-unit offsets.
///
/// # Safety
/// Both pointer ranges must be live buffers from `alloc`.
#[no_mangle]
pub unsafe extern "C" fn v3_detect(
    text_ptr: *const u8,
    text_len: usize,
    bias: f32,
    pack_ptr: *const u8,
    pack_len: usize,
) -> u64 {
    let text = String::from_utf8_lossy(std::slice::from_raw_parts(text_ptr, text_len));
    let pack_src = String::from_utf8_lossy(std::slice::from_raw_parts(pack_ptr, pack_len));
    let run = || -> Result<serde_json::Value, String> {
        let pack = if pack_src.trim().is_empty() { None } else { Some(Pack::parse(&pack_src)?) };
        detect_json(&text, bias, pack.as_ref())
    };
    into_js(serde_json::to_string(&run()).unwrap())
}

#[no_mangle]
pub extern "C" fn v3_supported_locales() -> u64 {
    let codes: Vec<&'static str> = Locale::ALL.iter().map(|l| l.code()).collect();
    into_js(serde_json::to_string(&codes).unwrap())
}

/// Legacy single-call scrub returning JSON segments as (pointer << 32 | length).
///
/// # Safety
/// `ptr..ptr+len` must be a live buffer from `alloc`.
#[no_mangle]
pub unsafe extern "C" fn scrub(ptr: *const u8, len: usize, seed: u64) -> u64 {
    let text = String::from_utf8_lossy(std::slice::from_raw_parts(ptr, len));
    let pack = LEGACY_PACK.with(|slot| slot.borrow().clone());
    let (_, replaced) = base_engine().scrub_with_pack(&text, seed, RECALL_BIAS, pack.as_deref());
    let mut segments = Vec::new();
    let mut copied = 0;
    for (span, new) in replaced {
        segments.push(json!({ "t": text[copied..span.start] }));
        segments.push(json!({ "t": text[span.start..span.end], "r": new, "label": span.label }));
        copied = span.end;
    }
    segments.push(json!({ "t": text[copied..] }));
    into_js(json!(segments).to_string())
}

/// Puts the real values back into a reply. A map that is not valid JSON restores nothing.
///
/// # Safety
/// Both ranges must be live buffers from `alloc`.
#[no_mangle]
pub unsafe extern "C" fn restore(reply: *const u8, reply_len: usize, map: *const u8, map_len: usize) -> u64 {
    let reply = String::from_utf8_lossy(std::slice::from_raw_parts(reply, reply_len));
    let pairs: Vec<(String, String)> =
        serde_json::from_slice(std::slice::from_raw_parts(map, map_len)).unwrap_or_default();
    into_js(put_back(&reply, &pairs))
}

/// Hands a string to JS as (pointer << 32 | length); JS frees it with `dealloc`.
fn into_js(text: String) -> u64 {
    let out = text.into_bytes().into_boxed_slice();
    let out_len = out.len() as u64;
    let out_ptr = Box::into_raw(out).cast::<u8>() as u64;
    (out_ptr << 32) | out_len
}
