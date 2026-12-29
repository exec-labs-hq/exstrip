//! Python bindings for ExecLabs ExStrip V3.
//! Model weights and locale alias packs are compiled in so the installed wheel makes zero network requests.

use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use exstrip::crypto::{self, KEY_LEN, NONCE_LEN};
use exstrip::locale::Locale;
use exstrip::Scrubber;
use pyo3::exceptions::PyValueError;
use pyo3::prelude::*;

static MODEL: &[u8] = include_bytes!("../../model/exstrip-nano.bin");

/// Separates texts in a correlated batch (`protect_many`), scrubbed as one document.
/// The neural tagger never joins across line breaks and no deterministic rule matches "\x1f<>".
const BREAK: &str = "\n\n\x1f<>\n\n";

fn scrubber() -> &'static Scrubber {
    static SCRUBBER: OnceLock<Scrubber> = OnceLock::new();
    // An invalid embedded model is a build error; there is nothing to recover from at runtime.
    SCRUBBER.get_or_init(|| Scrubber::new(MODEL).expect("embedded model is invalid"))
}

/// Scrubs texts together so one real value receives one stand-in across all parts of a record
/// or conversation. Returns the safe texts and `(stand-in, real)` pairs for local restoration.
fn protect_together(
    engine: &Scrubber,
    texts: &[String],
    seed: u64,
    bias: f32,
    pack: Option<&exstrip::pack::Pack>,
) -> (Vec<String>, Vec<(String, String)>) {
    let joined = texts.join(BREAK);
    let (_, replaced) = engine.scrub_with_pack(&joined, seed, bias, pack);
    let mut safe = Vec::with_capacity(texts.len());
    let mut pairs = Vec::new();
    let mut known = HashSet::new();
    let (mut start, mut next) = (0, 0);
    for text in texts {
        let end = start + text.len();
        let mut out = String::with_capacity(text.len());
        let mut copied = start;
        while let Some((span, stand_in)) = replaced.get(next).filter(|(span, _)| span.start < end) {
            let (from, to) = (span.start.max(start), span.end.min(end));
            if from < to {
                out.push_str(&joined[copied..from]);
                out.push_str(stand_in);
                copied = to;
                if known.insert(stand_in) {
                    pairs.push((stand_in.clone(), joined[from..to].to_string()));
                }
            }
            if span.end > end {
                break;
            }
            next += 1;
        }
        out.push_str(&joined[copied..end]);
        safe.push(out);
        start = end + BREAK.len();
    }
    (safe, pairs)
}

#[inline]
fn doc_seed_at(seed: u64, index: usize) -> u64 {
    let state = seed.wrapping_add((index as u64).wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let mut z = state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Stateless one-way scrubbing for LLM pre-training corpora and large batches.
/// Parallelizes across CPU cores for batches >= 32 while preserving deterministic per-doc seeds.
fn clean_stateless(
    engine: &Scrubber,
    texts: &[String],
    seed: u64,
    bias: f32,
    pack: Option<&exstrip::pack::Pack>,
) -> Vec<String> {
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get()).min(16);
    if workers > 1 && texts.len() >= 32 {
        let chunk_size = texts.len().div_ceil(workers);
        return std::thread::scope(|s| {
            let handles: Vec<_> = texts
                .chunks(chunk_size)
                .enumerate()
                .map(|(chunk_idx, chunk)| {
                    let base = chunk_idx * chunk_size;
                    s.spawn(move || {
                        chunk
                            .iter()
                            .enumerate()
                            .map(|(i, text)| engine.scrub_with_pack(text, doc_seed_at(seed, base + i), bias, pack).0)
                            .collect::<Vec<_>>()
                    })
                })
                .collect();
            let mut out = Vec::with_capacity(texts.len());
            for h in handles {
                out.extend(h.join().expect("clean_stateless worker panicked"));
            }
            out
        });
    }
    texts.iter().enumerate().map(|(i, text)| engine.scrub_with_pack(text, doc_seed_at(seed, i), bias, pack).0).collect()
}

#[pymodule]
mod _native {
    use super::*;

    #[pymodule_export]
    const RECALL_BIAS: f32 = exstrip::RECALL_BIAS;

    #[pymodule_init]
    fn init(_module: &Bound<'_, PyModule>) -> PyResult<()> {
        // Never echo input text on panic; log only source location.
        std::panic::set_hook(Box::new(|panic| {
            let location = panic.location().map(ToString::to_string).unwrap_or_default();
            eprintln!("exstrip: internal error at {location}");
        }));
        Ok(())
    }

    type Decision = (usize, usize, &'static str, u64, f32, bool, bool, String);
    type StatsTuple = (usize, usize, usize, usize);
    type StripTuple = (String, Vec<Decision>, Vec<String>, StatsTuple, Vec<(String, String)>);

    #[pyclass]
    struct V3Session {
        session: Option<exstrip::identity::IdentitySession<'static>>,
    }

    #[pymethods]
    impl V3Session {
        #[new]
        #[pyo3(signature = (seed, locale="en_US", record_mappings=false, pack_source=None))]
        fn new(
            seed: u64,
            locale: &str,
            record_mappings: bool,
            pack_source: Option<&Bound<'_, PyAny>>,
        ) -> PyResult<Self> {
            let parsed_locale = locale.parse::<Locale>().map_err(PyValueError::new_err)?;
            let shared_pack = match pack_source {
                None => None,
                Some(obj) => {
                    if let Ok(compiled) = obj.extract::<PyRef<'_, Pack>>() {
                        Some(Arc::clone(&compiled.inner))
                    } else if let Ok(src) = obj.extract::<&str>() {
                        if src.trim().is_empty() {
                            None
                        } else {
                            Some(Arc::new(exstrip::pack::Pack::parse(src).map_err(PyValueError::new_err)?))
                        }
                    } else {
                        return Err(PyValueError::new_err("pack_source must be a Pack, str, or None"));
                    }
                }
            };
            let mut session = scrubber()
                .identity_session_with(seed, parsed_locale, record_mappings)
                .map_err(PyValueError::new_err)?;
            if shared_pack.is_some() {
                session.set_shared_pack(shared_pack);
            }
            Ok(Self { session: Some(session) })
        }

        fn strip(&mut self, py: Python<'_>, text: &str, bias: f32) -> PyResult<StripTuple> {
            let Some(session) = self.session.as_mut() else {
                return Err(PyValueError::new_err("session is closed"));
            };
            Ok(py.detach(|| {
                let output = session.strip(text, bias);
                let mut at = 0;
                let mut chars = 0;
                let mut offset = |end: usize| {
                    chars += text[at..end].chars().count();
                    at = end;
                    chars
                };
                let decisions = output
                    .assignments
                    .into_iter()
                    .map(|a| {
                        (
                            offset(a.span.start),
                            offset(a.span.end),
                            a.span.label,
                            a.entity,
                            a.score,
                            a.ambiguous,
                            a.linked,
                            a.replacement,
                        )
                    })
                    .collect();
                let stats = (
                    output.stats.spans_detected,
                    output.stats.entities_assigned,
                    output.stats.linked_mentions,
                    output.stats.ambiguous_mentions,
                );
                (output.text, decisions, output.warnings, stats, output.new_mappings)
            }))
        }

        fn mappings(&self) -> PyResult<Vec<(String, String)>> {
            let Some(session) = self.session.as_ref() else {
                return Err(PyValueError::new_err("session is closed"));
            };
            Ok(session.mappings().to_vec())
        }

        fn close(&mut self) {
            self.session = None;
        }
    }

    #[pyclass]
    struct IdentityScope {
        session: exstrip::identity::IdentitySession<'static>,
    }

    #[pymethods]
    impl IdentityScope {
        #[new]
        fn new(seed: u64) -> PyResult<Self> {
            let session = scrubber().identity_session(seed).map_err(PyValueError::new_err)?;
            Ok(Self { session })
        }

        fn protect(&mut self, py: Python<'_>, text: &str, bias: f32) -> (String, Vec<Decision>) {
            py.detach(|| {
                let (safe, items) = self.session.protect(text, bias);
                let mut at = 0;
                let mut chars = 0;
                let mut offset = |end: usize| {
                    chars += text[at..end].chars().count();
                    at = end;
                    chars
                };
                let result = items
                    .into_iter()
                    .map(|a| {
                        (
                            offset(a.span.start),
                            offset(a.span.end),
                            a.span.label,
                            a.entity,
                            a.score,
                            a.ambiguous,
                            a.linked,
                            a.replacement,
                        )
                    })
                    .collect();
                (safe, result)
            })
        }

        fn mappings(&self) -> Vec<(String, String)> {
            self.session.mappings().to_vec()
        }
    }

    #[pyclass(frozen)]
    struct Pack {
        inner: Arc<exstrip::pack::Pack>,
        source: String,
    }

    #[pymethods]
    impl Pack {
        #[new]
        fn new(source: &str) -> PyResult<Self> {
            let pack = exstrip::pack::Pack::parse(source).map_err(PyValueError::new_err)?;
            Ok(Self { inner: Arc::new(pack), source: source.to_owned() })
        }

        #[getter]
        fn source(&self) -> &str {
            &self.source
        }
    }

    #[pyfunction]
    fn supported_locales() -> Vec<&'static str> {
        Locale::ALL.iter().map(|l| l.code()).collect()
    }

    #[pyfunction]
    fn aead_seal(key: &[u8], nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> PyResult<Vec<u8>> {
        let key: &[u8; KEY_LEN] = key.try_into().map_err(|_| PyValueError::new_err("key must be 32 bytes"))?;
        let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| PyValueError::new_err("nonce must be 12 bytes"))?;
        Ok(crypto::seal(key, nonce, aad, plaintext))
    }

    #[pyfunction]
    fn aead_open(key: &[u8], nonce: &[u8], aad: &[u8], ciphertext: &[u8]) -> PyResult<Vec<u8>> {
        let key: &[u8; KEY_LEN] = key.try_into().map_err(|_| PyValueError::new_err("key must be 32 bytes"))?;
        let nonce: &[u8; NONCE_LEN] = nonce.try_into().map_err(|_| PyValueError::new_err("nonce must be 12 bytes"))?;
        crypto::open(key, nonce, aad, ciphertext).map_err(PyValueError::new_err)
    }

    #[pyfunction]
    fn learn(name: &str, examples: Vec<String>, near: Option<&str>) -> PyResult<String> {
        let values = examples.iter().map(String::as_str).collect::<Vec<_>>();
        exstrip::learn::learn(name, &values, near).map_err(PyValueError::new_err)
    }

    #[pyfunction]
    fn clean(py: Python<'_>, texts: Vec<String>, seed: u64, bias: f32, pack: Option<&Pack>) -> Vec<String> {
        let shared = pack.map(|p| Arc::clone(&p.inner));
        py.detach(|| clean_stateless(scrubber(), &texts, seed, bias, shared.as_deref()))
    }

    #[pyfunction]
    fn protect(
        py: Python<'_>,
        texts: Vec<String>,
        seed: u64,
        bias: f32,
        pack: Option<&Pack>,
    ) -> (Vec<String>, Vec<(String, String)>) {
        let shared = pack.map(|p| Arc::clone(&p.inner));
        py.detach(|| protect_together(scrubber(), &texts, seed, bias, shared.as_deref()))
    }

    /// Returns `(start, end, label)` as Unicode character offsets (matching Python string indexing).
    #[pyfunction]
    fn detect(py: Python<'_>, text: &str, bias: f32, pack: Option<&Pack>) -> Vec<(usize, usize, &'static str)> {
        let shared = pack.map(|p| Arc::clone(&p.inner));
        py.detach(|| {
            let (mut at, mut chars) = (0, 0);
            let mut char_offset = |byte: usize| {
                chars += text[at..byte].chars().count();
                at = byte;
                chars
            };
            let spans = scrubber().detect_with_pack(text, bias, true, shared.as_deref());
            spans.iter().map(|s| (char_offset(s.start), char_offset(s.end), s.label)).collect()
        })
    }

    #[pyfunction]
    fn restore(py: Python<'_>, reply: &str, pairs: Vec<(String, String)>) -> String {
        py.detach(|| exstrip::restore(reply, &pairs))
    }
}
