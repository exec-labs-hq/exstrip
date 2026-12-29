//! Local, streaming CLI workflows. Diagnostics never print document values.
use super::read_docs;
use exstrip::{
    learn::{learn, learn_fields, split_id},
    pack::Pack,
    Scrubber, Span, RECALL_BIAS,
};
use regex_lite::Regex;
use serde_json::json;
use std::{
    collections::{hash_map::RandomState, BTreeMap},
    error::Error,
    fs,
    hash::BuildHasher,
    io::{self, BufRead, Write},
    path::Path,
};

const BATCH_SIZE: usize = 256;
const HLL_P: u32 = 6;
const HLL_M: usize = 1 << HLL_P; // 64 registers
const EXACT_CAP: usize = 8;

/// Fixed-memory distinct estimator: exact up to 8 unique values, then 64-register HyperLogLog.
/// Uses ~136 bytes per shape regardless of corpus size and supports associative parallel merge.
#[derive(Clone)]
struct DistinctCounter {
    exact: [u64; EXACT_CAP],
    exact_len: u8,
    use_hll: bool,
    regs: [u8; HLL_M],
}

impl Default for DistinctCounter {
    fn default() -> Self {
        Self { exact: [0; EXACT_CAP], exact_len: 0, use_hll: false, regs: [0; HLL_M] }
    }
}

impl DistinctCounter {
    #[inline]
    fn add_hll(regs: &mut [u8; HLL_M], hash: u64) {
        let idx = (hash >> (64 - HLL_P)) as usize;
        let rem = (hash << HLL_P) | (1u64 << (HLL_P - 1));
        let rho = (rem.leading_zeros() as u8) + 1;
        if rho > regs[idx] {
            regs[idx] = rho;
        }
    }

    fn promote(&mut self) {
        if !self.use_hll {
            self.use_hll = true;
            for i in 0..self.exact_len as usize {
                Self::add_hll(&mut self.regs, self.exact[i]);
            }
        }
    }

    fn insert(&mut self, hash: u64) {
        if !self.use_hll {
            let n = self.exact_len as usize;
            if self.exact[..n].contains(&hash) {
                return;
            }
            if n < EXACT_CAP {
                self.exact[n] = hash;
                self.exact_len += 1;
                return;
            }
            self.promote();
        }
        Self::add_hll(&mut self.regs, hash);
    }

    fn merge(&mut self, other: &Self) {
        if !self.use_hll && !other.use_hll {
            for &h in &other.exact[..other.exact_len as usize] {
                self.insert(h);
            }
            return;
        }
        self.promote();
        if other.use_hll {
            for (a, &b) in self.regs.iter_mut().zip(&other.regs) {
                if b > *a {
                    *a = b;
                }
            }
        } else {
            for &h in &other.exact[..other.exact_len as usize] {
                Self::add_hll(&mut self.regs, h);
            }
        }
    }

    fn estimate(&self) -> usize {
        if !self.use_hll {
            return self.exact_len as usize;
        }
        let m = HLL_M as f64;
        // Standard HyperLogLog bias-correction constant for m = 64.
        let alpha = 0.709;
        let mut sum = 0.0f64;
        let mut zeros = 0usize;
        for &r in &self.regs {
            if r == 0 {
                zeros += 1;
            }
            sum += 2.0f64.powi(-(r as i32));
        }
        let raw = alpha * m * m / sum;
        let est = if raw <= 2.5 * m && zeros > 0 { m * (m / zeros as f64).ln() } else { raw };
        est.round().max(EXACT_CAP as f64) as usize
    }
}

fn worker_count() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get()).min(16)
}

type Result<T> = std::result::Result<T, Box<dyn Error>>;

pub fn load(path: &str) -> Result<Pack> {
    if fs::metadata(path)?.len() > 65536 {
        return Err("pack exceeds 64 KiB".into());
    }
    Ok(Pack::parse(&fs::read_to_string(path)?)?)
}

fn visit(path: &Path, f: &mut impl FnMut(&str) -> Result<()>) -> Result<()> {
    if path.is_dir() {
        // A stable order makes the first disagreement reproducible.
        let mut entries = fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let kind = entry.file_type()?;
            let child = entry.path();
            if kind.is_dir()
                || (kind.is_file()
                    && matches!(child.extension().and_then(|s| s.to_str()), Some("jsonl" | "txt" | "log")))
            {
                visit(&child, f)?;
            }
        }
    } else if path.extension().is_some_and(|e| e == "jsonl") {
        for doc in read_docs(path.to_str().ok_or("invalid path")?)? {
            f(&doc?.text)?;
        }
    } else {
        for line in io::BufReader::new(fs::File::open(path)?).lines() {
            f(&line?)?;
        }
    }
    Ok(())
}

#[derive(Default)]
struct Stats {
    seen: usize,
    caught: usize,
    partial: usize,
    distinct: DistinctCounter,
    near: BTreeMap<String, usize>,
}

impl Stats {
    fn merge(&mut self, other: Self) {
        self.seen += other.seen;
        self.caught += other.caught;
        self.partial += other.partial;
        self.distinct.merge(&other.distinct);
        for (word, count) in other.near {
            *self.near.entry(word).or_default() += count;
        }
    }
}

// Only show public field words, never arbitrary neighbours from private text.
fn marker(before: &str) -> Option<&'static str> {
    let word = before.trim_end_matches([' ', '\t', ':', '=', '#']).rsplit(|c: char| !c.is_ascii_alphabetic()).next()?;
    [
        "badge",
        "employee",
        "customer",
        "account",
        "error",
        "order",
        "patient",
        "staff",
        "mrn",
        "id",
        "code",
        "ticket",
        "reference",
    ]
    .into_iter()
    .find(|m| m.eq_ignore_ascii_case(word))
}

fn scan_discover_batch(gate: &Scrubber, token: &Regex, key: &RandomState, docs: &[String]) -> BTreeMap<String, Stats> {
    let mut local = BTreeMap::<String, Stats>::new();
    for text in docs {
        let spans = gate.detect(text, RECALL_BIAS, true);
        let mut cursor = 0;
        for m in token.find_iter(text) {
            let Some((prefix, width)) = split_id(m.as_str()) else { continue };
            let near = marker(&text[..m.start()]);
            if prefix.is_empty() && near.is_none() {
                continue;
            }
            let shape = format!("{prefix}{}", "#".repeat(width));
            if local.len() >= 4096 && !local.contains_key(&shape) {
                continue;
            }
            let stats = local.entry(shape).or_default();
            stats.seen += 1;
            stats.distinct.insert(key.hash_one(m.as_str()));
            if let Some(word) = near {
                *stats.near.entry(word.to_owned()).or_default() += 1;
            }
            while cursor < spans.len() && spans[cursor].end <= m.start() {
                cursor += 1;
            }
            if let Some(s) = spans.get(cursor).filter(|s| s.start < m.end()) {
                if s.start <= m.start() && s.end >= m.end() {
                    stats.caught += 1;
                } else {
                    stats.partial += 1;
                }
            }
        }
    }
    local
}

fn flush_discover_batch(
    gate: &Scrubber,
    token: &Regex,
    key: &RandomState,
    batch: &mut Vec<String>,
    shapes: &mut BTreeMap<String, Stats>,
) -> Result<()> {
    if batch.is_empty() {
        return Ok(());
    }
    let workers = worker_count();
    let partials: Vec<BTreeMap<String, Stats>> = if workers > 1 && batch.len() >= 16 {
        let chunk_size = batch.len().div_ceil(workers);
        std::thread::scope(|s| {
            let handles: Vec<_> = batch
                .chunks(chunk_size)
                .map(|chunk| s.spawn(move || scan_discover_batch(gate, token, key, chunk)))
                .collect();
            handles.into_iter().map(|h| h.join().expect("discover worker panicked")).collect()
        })
    } else {
        vec![scan_discover_batch(gate, token, key, batch)]
    };
    batch.clear();
    for partial in partials {
        for (shape, stats) in partial {
            if shapes.len() >= 4096 && !shapes.contains_key(&shape) {
                return Err("shape limit reached, use smaller batches".into());
            }
            shapes.entry(shape).or_default().merge(stats);
        }
    }
    Ok(())
}

fn discover(gate: &Scrubber, path: &str) -> Result<()> {
    let token = Regex::new(r"\b(?:[A-Z]{2,16}[-_/]?)?[0-9]{3,24}\b")?;
    let key = RandomState::new();
    let mut shapes = BTreeMap::<String, Stats>::new();
    let mut batch = Vec::with_capacity(BATCH_SIZE);
    visit(Path::new(path), &mut |text| {
        batch.push(text.to_owned());
        if batch.len() >= BATCH_SIZE {
            flush_discover_batch(gate, &token, &key, &mut batch, &mut shapes)?;
        }
        Ok(())
    })?;
    flush_discover_batch(gate, &token, &key, &mut batch, &mut shapes)?;
    for (shape, s) in shapes {
        if s.seen < 3 {
            continue;
        }
        let near = s.near.into_iter().max_by_key(|(_, n)| *n).map(|(k, _)| k);
        let distinct = s.distinct.estimate();
        let review = if s.caught == s.seen {
            "covered"
        } else if distinct < 3
            || distinct * 20 < s.seen
            || matches!(near.as_deref(), Some("error" | "code"))
            || shape.starts_with("ERR-")
        {
            "likely code"
        } else {
            "review"
        };
        println!(
            "{}",
            json!({"shape":shape,"near":near,"distinct":distinct,"seen":s.seen,"caught":s.caught,
            "partial":s.partial,"missed":s.seen-s.caught-s.partial,"action":review})
        );
    }
    Ok(())
}

#[derive(Default, serde::Serialize)]
struct Diff {
    documents: usize,
    new: usize,
    lost: usize,
    changed: usize,
    unchanged: usize,
}

impl Diff {
    fn add(&mut self, before: &[Span], after: &[Span]) {
        self.documents += 1;
        let mut i = 0;
        for span in after {
            while i < before.len() && before[i].end <= span.start {
                self.lost += 1;
                i += 1;
            }
            let from = i;
            while i < before.len() && before[i].start < span.end {
                if before[i].start < span.start || before[i].end > span.end {
                    self.lost += 1;
                }
                i += 1;
            }
            if from == i {
                self.new += 1;
            } else if before[from] == *span {
                self.unchanged += 1;
            } else {
                self.changed += 1;
            }
        }
        self.lost += before.len() - i;
    }
}

impl Diff {
    fn merge(&mut self, other: Self) {
        self.documents += other.documents;
        self.new += other.new;
        self.lost += other.lost;
        self.changed += other.changed;
        self.unchanged += other.unchanged;
    }
}

fn flush_check_batch(gate: &Scrubber, pack: &Pack, batch: &mut Vec<String>, diff: &mut Diff) {
    if batch.is_empty() {
        return;
    }
    let workers = worker_count();
    if workers > 1 && batch.len() >= 16 {
        let chunk_size = batch.len().div_ceil(workers);
        let partials: Vec<Diff> = std::thread::scope(|s| {
            let handles: Vec<_> = batch
                .chunks(chunk_size)
                .map(|chunk| {
                    s.spawn(move || {
                        let mut local = Diff::default();
                        for text in chunk {
                            let (before, after) = gate.detect_with_and_without_pack(text, RECALL_BIAS, true, pack);
                            local.add(&before, &after);
                        }
                        local
                    })
                })
                .collect();
            handles.into_iter().map(|h| h.join().expect("check worker panicked")).collect()
        });
        for partial in partials {
            diff.merge(partial);
        }
    } else {
        for text in batch.iter() {
            let (before, after) = gate.detect_with_and_without_pack(text, RECALL_BIAS, true, pack);
            diff.add(&before, &after);
        }
    }
    batch.clear();
}

fn check(gate: &Scrubber, pack: Pack, path: &str) -> Result<Diff> {
    let mut diff = Diff::default();
    let mut batch = Vec::with_capacity(BATCH_SIZE);
    visit(Path::new(path), &mut |text| {
        batch.push(text.to_owned());
        if batch.len() >= BATCH_SIZE {
            flush_check_batch(gate, &pack, &mut batch, &mut diff);
        }
        Ok(())
    })?;
    flush_check_batch(gate, &pack, &mut batch, &mut diff);
    if diff.documents == 0 {
        return Err("no input records".into());
    }
    Ok(diff)
}

fn ask(question: &str) -> Result<bool> {
    eprintln!("{question} [yes/no]");
    let mut answer = String::new();
    io::stdin().read_line(&mut answer)?;
    match answer.trim() {
        "yes" | "y" => Ok(true),
        "no" | "n" => Ok(false),
        _ => Err("answer yes or no, no pack saved".into()),
    }
}

// Compare two candidate scopes using the same record boundaries as check.
// Never print the raw context or save inferred field words beyond our public list.
fn refine(name: &str, examples: &[&str], key: &str, path: &str, source: String) -> Result<String> {
    let narrow = Pack::parse(&source)?;
    let numeric = examples[0].as_bytes()[0].is_ascii_digit();
    let broad = if numeric { None } else { Some(Pack::parse(&learn(name, examples, None)?)?) };
    let digits = Regex::new(r"\b[0-9]{3,24}\b")?;
    let widths = examples.iter().map(|s| s.len());
    let range = widths.clone().min().unwrap()..=widths.max().unwrap();
    let mut question = None;
    visit(Path::new(path), &mut |text| {
        if question.is_some() {
            return Ok(());
        }
        let covered = narrow.matches(text);
        let other = |at| {
            let i = covered.partition_point(|s| s.end <= at);
            covered.get(i).is_none_or(|s| s.start > at)
        };
        question = if let Some(pack) = &broad {
            pack.matches(text)
                .into_iter()
                .find(|s| other(s.start))
                .map(|s| marker(&text[..s.start]).unwrap_or("another field"))
        } else {
            digits
                .find_iter(text)
                .filter(|m| range.contains(&m.len()) && other(m.start()))
                .filter_map(|m| marker(&text[..m.start()]))
                .find(|w| !key.eq_ignore_ascii_case(w))
        };
        Ok(())
    })?;
    if let Some(field) = question {
        if numeric {
            if ask(&format!("Protect matching numbers under {field} as well as {key}?"))? {
                return Ok(learn_fields(name, examples, &[key, field])?);
            }
        } else if ask(&format!("Found this format under {field}. Protect it everywhere, including outside {key}?"))? {
            return Ok(learn(name, examples, None)?);
        }
    }
    Ok(source)
}

fn teach(gate: &Scrubber, name: &str, args: &[&str]) -> Result<()> {
    let (mut near, mut data, mut out) = (None, None, None);
    let mut examples = vec![];
    let mut private = String::new();
    let mut args = args.iter().copied();
    while let Some(arg) = args.next() {
        match arg {
            "--examples" => {
                let file = args.next().ok_or("missing examples file")?;
                if fs::metadata(file)?.len() > 65536 {
                    return Err("examples exceed 64 KiB".into());
                }
                private = fs::read_to_string(file)?;
            }
            "--near" => near = Some(args.next().ok_or("missing marker")?),
            "--check" => data = Some(args.next().ok_or("missing corpus")?),
            "--out" => out = Some(args.next().ok_or("missing output path")?),
            _ if arg.starts_with("--") => return Err("unknown learn option".into()),
            _ => examples.push(arg),
        }
    }
    examples.extend(private.lines().map(str::trim).filter(|s| !s.is_empty()));
    let mut source = learn(name, &examples, near)?;
    if let Some(path) = data {
        if let Some(key) = near {
            source = refine(name, &examples, key, path, source)?;
        }
        let result = check(gate, Pack::parse(&source)?, path)?;
        eprintln!("{}", json!(result));
        if result.lost != 0 {
            return Err("coverage regression, no pack saved".into());
        }
    }
    if let Some(path) = out {
        fs::File::create_new(path)?.write_all(source.as_bytes())?;
    } else {
        print!("{source}");
    }
    Ok(())
}

pub fn run(args: &[&str]) -> Result<()> {
    let model = std::env::var_os("EXSTRIP_MODEL")
        .or_else(|| std::env::var_os("CLEANGATE_MODEL"))
        .unwrap_or_else(|| "model/exstrip-nano.bin".into());
    let gate = Scrubber::new(&fs::read(model)?)?;
    match args {
        ["discover", path] => discover(&gate, path),
        ["check", pack, "--data", path] => {
            let result = check(&gate, load(pack)?, path)?;
            println!("{}", json!(result));
            if result.lost != 0 {
                return Err("coverage regression".into());
            }
            Ok(())
        }
        ["learn", name, rest @ ..] => teach(&gate, name, rest),
        _ => Err(concat!(
            "use discover PATH, check PACK --data PATH, or learn NAME EXAMPLES ",
            "[--near FIELD] [--check PATH] [--out PACK]"
        )
        .into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diff_distinguishes_merges_from_losses() {
        let span = |start, end| Span { start, end, label: "ID" };
        let mut diff = Diff::default();
        diff.add(&[span(0, 2), span(3, 5), span(7, 9), span(12, 14)], &[span(0, 5), span(7, 9), span(15, 17)]);
        assert_eq!((diff.new, diff.lost, diff.changed, diff.unchanged), (1, 1, 1, 1));
    }

    #[test]
    fn distinct_counter_exact_small_and_hll_large_with_merge() {
        let key = RandomState::new();
        let mut small = DistinctCounter::default();
        for v in ["A1", "A2", "A1", "A3", "A2"] {
            small.insert(key.hash_one(v));
        }
        assert_eq!(small.estimate(), 3);

        let mut left = DistinctCounter::default();
        let mut right = DistinctCounter::default();
        for i in 0..5_000u64 {
            left.insert(key.hash_one(format!("STAFF_{i:06}")));
        }
        for i in 2_500..10_000u64 {
            right.insert(key.hash_one(format!("STAFF_{i:06}")));
        }
        left.merge(&right);
        let est = left.estimate();
        assert!((6_500..=14_000).contains(&est), "unexpected HLL estimate {est} for 10,000 distinct items");
    }
}
