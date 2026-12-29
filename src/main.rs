//! Command line tool. All offsets in the JSON it reads and writes are character
//! offsets, because that is what Python uses.
//!
//!   exstrip featurize IN.jsonl OUT.bin          training features
//!   exstrip rules  IN.jsonl                     pattern matches only
//!   exstrip detect MODEL IN.jsonl [--bias B] [--no-sweep]   PII spans, one line per document
//!   exstrip labels MODEL IN.jsonl               raw label per token (parity check)
//!   exstrip scrub  MODEL IN.jsonl [--bias B] [--pack FILE]   rewritten documents
//!   exstrip discover PATH
//!   exstrip check PACK --data PATH
//!   exstrip learn NAME --examples FILE [--near FIELD] [--check PATH] [--out PACK]

mod workflow;

use std::error::Error;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Write};

use exstrip::model::{Model, LABELS};
use exstrip::rules::Rules;
use exstrip::{features, Scrubber, RECALL_BIAS};
use serde::Deserialize;
use serde_json::json;

#[derive(Deserialize)]
struct Doc {
    text: String,
    #[serde(default)]
    spans: Vec<GoldSpan>,
}

#[derive(Deserialize)]
struct GoldSpan {
    start: usize,
    end: usize,
    label: String,
}

/// Documents are read one at a time, so memory does not grow with the size of the file.
fn read_docs(path: &str) -> Result<impl Iterator<Item = Result<Doc, String>>, Box<dyn Error>> {
    let lines = BufReader::new(File::open(path)?).lines();
    Ok(lines.enumerate().map(|(number, line)| {
        let line = line.map_err(|e| format!("line {}: {e}", number + 1))?;
        serde_json::from_str(&line).map_err(|e| {
            format!("line {}: not a valid record ({:?} error at column {})", number + 1, e.classify(), e.column())
        })
    }))
}

/// Byte offset of every character, plus the end of the text.
fn char_starts(text: &str) -> Vec<usize> {
    text.char_indices().map(|(i, _)| i).chain([text.len()]).collect()
}

/// Binary layout per document: u32 token count, then per token
/// u32 word, 16 x u32 trigrams, u16 shape, u8 label (matching the EX4D tagger binary format).
/// The top bit of the label marks the first token of a span, so two names in a row stay two names.
fn featurize(input: &str, output: &str) -> Result<(), Box<dyn Error>> {
    let mut out = BufWriter::new(File::create(output)?);
    for doc in read_docs(input)? {
        let doc = doc?;
        let starts = char_starts(&doc.text);
        let tokens = features::tokenize(&doc.text);
        out.write_all(&u32::try_from(tokens.len())?.to_le_bytes())?;
        for (token, f) in tokens.iter().zip(features::featurize(&doc.text, &tokens)) {
            let first_char = starts.partition_point(|&s| s < token.start);
            // Spans with other labels (KEEP, ...) are ordinary "not PII" tokens.
            let span = doc.spans.iter().find(|s| s.start <= first_char && first_char < s.end);
            let label = span.and_then(|s| LABELS.iter().position(|&l| l == s.label)).unwrap_or(0);
            let begins = label != 0 && span.is_some_and(|s| s.start == first_char);
            out.write_all(&f.word.to_le_bytes())?;
            for id in f.trigrams {
                out.write_all(&id.to_le_bytes())?;
            }
            out.write_all(&f.shape.to_le_bytes())?;
            out.write_all(&[u8::try_from(label)? | u8::from(begins) << 7])?;
        }
    }
    out.flush()?;
    Ok(())
}

/// Shared detector and pack options. Only detection may turn off the repeat sweep.
struct Options {
    bias: f32,
    sweep: bool,
    pack: Option<exstrip::pack::Pack>,
}

fn parse_options(mut rest: &[&str]) -> Result<Options, Box<dyn Error>> {
    let mut options = Options { bias: RECALL_BIAS, sweep: true, pack: None };
    loop {
        match rest {
            [] => return Ok(options),
            ["--pack", path, tail @ ..] if options.pack.is_none() => {
                (options.pack, rest) = (Some(workflow::load(path)?), tail)
            }
            ["--bias", value, tail @ ..] => {
                let bias = value.parse().ok().filter(|b| (0.0..=20.0).contains(b));
                (options.bias, rest) = (bias.ok_or("--bias needs a number from 0 to 20")?, tail);
            }
            ["--no-sweep", tail @ ..] => (options.sweep, rest) = (false, tail),
            _ => return Err(format!("unknown option: {}", rest[0]).into()),
        }
    }
}

fn run(args: &[String]) -> Result<(), Box<dyn Error>> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let mut out = BufWriter::new(std::io::stdout().lock());
    match args.as_slice() {
        ["discover" | "check" | "learn", ..] => return workflow::run(&args),
        ["featurize", input, output] => featurize(input, output)?,
        ["detect", model, input, rest @ ..] => {
            let options = parse_options(rest)?;
            let mut scrubber = Scrubber::new(&std::fs::read(model)?)?;
            scrubber.swap_pack(options.pack);
            for doc in read_docs(input)? {
                let doc = doc?;
                let starts = char_starts(&doc.text);
                let char_at = |byte| starts.partition_point(|&s| s < byte);
                let spans: Vec<_> = scrubber
                    .detect(&doc.text, options.bias, options.sweep)
                    .iter()
                    .map(|s| json!({"start": char_at(s.start), "end": char_at(s.end), "label": s.label}))
                    .collect();
                writeln!(out, "{}", json!({ "spans": spans }))?;
            }
        }
        // The patterns alone, so that baselines can be given the very same rules.
        ["rules", input] => {
            let rules = Rules::new();
            for doc in read_docs(input)? {
                let doc = doc?;
                let starts = char_starts(&doc.text);
                let char_at = |byte| starts.partition_point(|&s| s < byte);
                let spans: Vec<_> = rules
                    .find(&doc.text)
                    .into_iter()
                    .map(|(start, end, label)| json!({"start": char_at(start), "end": char_at(end), "label": label}))
                    .collect();
                writeln!(out, "{}", json!({ "spans": spans }))?;
            }
        }
        // Raw model output per token, useful for cross-checking Rust inference parity.
        ["labels", model, input] => {
            let model = Model::load(&std::fs::read(model)?)?;
            for doc in read_docs(input)? {
                let doc = doc?;
                let tokens = features::tokenize(&doc.text);
                let labels: Vec<usize> = model
                    .scores(&features::featurize(&doc.text, &tokens))
                    .iter()
                    .map(|s| (0..s.len()).fold(0, |best, i| if s[i] > s[best] { i } else { best }))
                    .collect();
                writeln!(out, "{}", json!({ "labels": labels }))?;
            }
        }
        ["scrub", model, input, rest @ ..] => {
            let options = parse_options(rest)?;
            if !options.sweep {
                return Err("--no-sweep is for measurements with `detect` only".into());
            }
            let mut scrubber = Scrubber::new(&std::fs::read(model)?)?;
            scrubber.swap_pack(options.pack);
            for (i, doc) in read_docs(input)?.enumerate() {
                // A different seed per document, so stand-ins do not repeat across the corpus.
                // Only "text" is written: other fields could carry PII that was never scanned.
                let (text, _) = scrubber.scrub(&doc?.text, i as u64, options.bias);
                writeln!(out, "{}", json!({ "text": text }))?;
            }
        }
        _ => return Err("usage: exstrip featurize|detect|scrub|discover|learn|check ...".into()),
    }
    out.flush()?;
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(error) = run(&args) {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
