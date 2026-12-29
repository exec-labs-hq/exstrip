//! The token tagger, written out by hand: dilated convolutions, a recurrent layer and a CRF.
//!
//!   word embedding (32) ─┐
//!   mean trigram (32)  ──┼─> linear+ReLU ─> 3 residual dilated convs (1,2,4) ─> residual minGRU,
//!   shape bits (12) ─────┘                  48 channels forward and 48 backward ─> 11 B/I/O scores
//!                                           ─> CRF ─> 6 label scores per token
//!
//! File: the magic `EX4D`, these weights, then the identity weights of src/linker.rs. Every tensor is an
//! f32 scale followed by int8 values. The weights without the magic load as a detector alone.

use crate::features::{Features, SHAPE_BITS, TRIGRAM_BUCKETS, WORD_BUCKETS};
use std::cell::RefCell;

const SCRATCH_MAX_RETAIN: usize = 8192;
const SCRATCH_SHRINK_TO: usize = 2048;

#[derive(Default)]
struct CnnScratch {
    hidden: Vec<[f32; HIDDEN]>,
    next: Vec<[f32; HIDDEN]>,
    gates: Vec<[f32; HIDDEN]>,
    active: Vec<u128>,
    next_active: Vec<u128>,
}

impl CnnScratch {
    fn prepare(&mut self, total: usize) {
        self.hidden.clear();
        self.hidden.resize(total, [0.0; HIDDEN]);
        self.next.clear();
        self.next.resize(total, [0.0; HIDDEN]);
        self.gates.clear();
        self.gates.resize(total, [0.0; HIDDEN]);
        self.active.clear();
        self.active.resize(total, 0u128);
        self.next_active.clear();
        self.next_active.resize(total, 0u128);
    }

    fn maybe_shrink(&mut self) {
        if self.hidden.capacity() > SCRATCH_MAX_RETAIN {
            self.hidden.truncate(SCRATCH_SHRINK_TO);
            self.hidden.shrink_to(SCRATCH_SHRINK_TO);
            self.next.truncate(SCRATCH_SHRINK_TO);
            self.next.shrink_to(SCRATCH_SHRINK_TO);
            self.gates.truncate(SCRATCH_SHRINK_TO);
            self.gates.shrink_to(SCRATCH_SHRINK_TO);
            self.active.truncate(SCRATCH_SHRINK_TO);
            self.active.shrink_to(SCRATCH_SHRINK_TO);
            self.next_active.truncate(SCRATCH_SHRINK_TO);
            self.next_active.shrink_to(SCRATCH_SHRINK_TO);
        }
    }
}

thread_local! {
    static CNN_SCRATCH: RefCell<CnnScratch> = RefCell::new(CnnScratch::default());
}

pub const EMBED: usize = 32;
pub const HIDDEN: usize = 96;
pub const DILATIONS: [usize; 3] = [1, 2, 4];
/// Label 0 is "not PII". The order matches the trained EX4D tagger label table.
pub const LABELS: [&str; 6] = ["O", "PERSON", "EMAIL", "PHONE", "ADDRESS", "ID"];
/// The CRF states: O, B-PERSON, I-PERSON, B-EMAIL, ... Label k begins in state 2k - 1 and goes on in 2k.
const STATES: usize = 1 + 2 * (LABELS.len() - 1);
/// The cost of a transition that cannot happen, such as O to I-PERSON. Finite, so sums stay numbers.
const BLOCKED: f32 = -1e4;
const INPUT: usize = 2 * EMBED + SHAPE_BITS;
/// A long document is scored this many tokens at a time, so memory does not grow with its length.
const WINDOW: usize = 4096;
/// Tokens read on each side of a window and thrown away again. The convolutions see 7 tokens. The recurrent
/// layer has forgotten all but (1 - FORGET)^CONTEXT, or 0.03%, of what is this far away.
const CONTEXT: usize = 256;
/// The least that the recurrent layer forgets per token. Without a floor its gates learn to shut, and the
/// beginning of a long document would still change the scores at its end.
const FORGET: f32 = 1.0 / 32.0;
const PAD: usize = DILATIONS[DILATIONS.len() - 1];

const HALF: usize = HIDDEN / 2;
const _: () = assert!(HIDDEN <= 128 && INPUT <= 128 && HIDDEN.is_multiple_of(16));

/// A register of floats, with the few operations the v1 SIMD hot path needs.
trait Vector: Copy {
    const LANES: usize;
    fn splat(x: f32) -> Self;
    fn load(values: &[f32]) -> Self;
    fn store(self, values: &mut [f32]);
    fn add_mul(self, a: Self, b: Self) -> Self;
    fn add(self, other: Self) -> Self;
    fn relu(self) -> Self;
    fn nonzero(self) -> u32;
}

impl Vector for [f32; 4] {
    const LANES: usize = 4;
    #[inline(always)]
    fn splat(x: f32) -> Self {
        [x; 4]
    }
    #[inline(always)]
    fn load(values: &[f32]) -> Self {
        [values[0], values[1], values[2], values[3]]
    }
    #[inline(always)]
    fn store(self, values: &mut [f32]) {
        values[..4].copy_from_slice(&self);
    }
    #[inline(always)]
    fn add_mul(self, a: Self, b: Self) -> Self {
        if cfg!(target_arch = "aarch64") {
            std::array::from_fn(|i| a[i].mul_add(b[i], self[i]))
        } else {
            std::array::from_fn(|i| self[i] + a[i] * b[i])
        }
    }
    #[inline(always)]
    fn add(self, other: Self) -> Self {
        [self[0] + other[0], self[1] + other[1], self[2] + other[2], self[3] + other[3]]
    }
    #[inline(always)]
    fn relu(self) -> Self {
        [self[0].max(0.0), self[1].max(0.0), self[2].max(0.0), self[3].max(0.0)]
    }
    #[inline(always)]
    fn nonzero(self) -> u32 {
        (0..4).fold(0, |bits, i| bits | (u32::from(self[i] != 0.0) << i))
    }
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
mod wasm_vector {
    use super::Vector;
    use core::arch::wasm32::*;

    impl Vector for v128 {
        const LANES: usize = 4;
        #[inline(always)]
        fn splat(x: f32) -> Self {
            f32x4_splat(x)
        }
        #[inline(always)]
        fn load(values: &[f32]) -> Self {
            unsafe { v128_load(values[..4].as_ptr().cast()) }
        }
        #[inline(always)]
        fn store(self, values: &mut [f32]) {
            unsafe { v128_store(values[..4].as_mut_ptr().cast(), self) }
        }
        #[inline(always)]
        fn add_mul(self, a: Self, b: Self) -> Self {
            f32x4_add(self, f32x4_mul(a, b))
        }
        #[inline(always)]
        fn add(self, other: Self) -> Self {
            f32x4_add(self, other)
        }
        #[inline(always)]
        fn relu(self) -> Self {
            f32x4_max(self, f32x4_splat(0.0))
        }
        #[inline(always)]
        fn nonzero(self) -> u32 {
            u32::from(i32x4_bitmask(f32x4_ne(self, f32x4_splat(0.0))))
        }
    }
}

#[cfg(target_arch = "x86_64")]
mod x86_vectors {
    use super::Vector;
    use core::arch::x86_64::*;

    impl Vector for __m256 {
        const LANES: usize = 8;
        #[inline(always)]
        fn splat(x: f32) -> Self {
            unsafe { _mm256_set1_ps(x) }
        }
        #[inline(always)]
        fn load(values: &[f32]) -> Self {
            unsafe { _mm256_loadu_ps(values[..8].as_ptr()) }
        }
        #[inline(always)]
        fn store(self, values: &mut [f32]) {
            unsafe { _mm256_storeu_ps(values[..8].as_mut_ptr(), self) }
        }
        #[inline(always)]
        fn add_mul(self, a: Self, b: Self) -> Self {
            unsafe { _mm256_fmadd_ps(a, b, self) }
        }
        #[inline(always)]
        fn add(self, other: Self) -> Self {
            unsafe { _mm256_add_ps(self, other) }
        }
        #[inline(always)]
        fn relu(self) -> Self {
            unsafe { _mm256_max_ps(self, _mm256_setzero_ps()) }
        }
        #[inline(always)]
        fn nonzero(self) -> u32 {
            unsafe { _mm256_movemask_ps(_mm256_cmp_ps::<_CMP_NEQ_UQ>(self, _mm256_setzero_ps())) as u32 }
        }
    }

    impl Vector for __m512 {
        const LANES: usize = 16;
        #[inline(always)]
        fn splat(x: f32) -> Self {
            unsafe { _mm512_set1_ps(x) }
        }
        #[inline(always)]
        fn load(values: &[f32]) -> Self {
            unsafe { _mm512_loadu_ps(values[..16].as_ptr()) }
        }
        #[inline(always)]
        fn store(self, values: &mut [f32]) {
            unsafe { _mm512_storeu_ps(values[..16].as_mut_ptr(), self) }
        }
        #[inline(always)]
        fn add_mul(self, a: Self, b: Self) -> Self {
            unsafe { _mm512_fmadd_ps(a, b, self) }
        }
        #[inline(always)]
        fn add(self, other: Self) -> Self {
            unsafe { _mm512_add_ps(self, other) }
        }
        #[inline(always)]
        fn relu(self) -> Self {
            unsafe { _mm512_max_ps(self, _mm512_setzero_ps()) }
        }
        #[inline(always)]
        fn nonzero(self) -> u32 {
            unsafe { u32::from(_mm512_cmp_ps_mask::<_CMP_NEQ_UQ>(self, _mm512_setzero_ps())) }
        }
    }
}

#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
type Baseline = core::arch::wasm32::v128;
#[cfg(not(all(target_arch = "wasm32", target_feature = "simd128")))]
type Baseline = [f32; 4];

#[inline(always)]
fn add_row<V: Vector, const N: usize>(matrix: &[f32], input: &[f32], i: usize, first: usize, sum: &mut [V; N]) {
    let x = V::splat(input[i]);
    let weights = &matrix[i * HIDDEN + first..][..N * V::LANES];
    for (s, w) in sum.iter_mut().zip(weights.chunks_exact(V::LANES)) {
        *s = s.add_mul(x, V::load(w));
    }
}

#[inline(always)]
fn add_active<V: Vector, const N: usize, const TURNS: bool>(
    matrix: &[f32],
    input: &[f32],
    active: u128,
    first: usize,
    sum: &mut [V; N],
    other: &mut [V; N],
) {
    for (base, mut bits) in [(0, active as u64), (64, (active >> 64) as u64)] {
        while bits != 0 {
            add_row(matrix, input, base + bits.trailing_zeros() as usize, first, sum);
            bits &= bits - 1;
            if bits == 0 {
                break;
            }
            let turn = if TURNS { &mut *other } else { &mut *sum };
            add_row(matrix, input, base + bits.trailing_zeros() as usize, first, turn);
            bits &= bits - 1;
        }
    }
}

#[inline(always)]
fn add_matrix<V: Vector, const N: usize, const TURNS: bool>(
    matrix: &[f32],
    input: &[f32],
    active: u128,
    out: &mut [f32],
) {
    for first in (0..HIDDEN).step_by(N * V::LANES) {
        let mut sum = [V::splat(0.0); N];
        let mut other = [V::splat(0.0); N];
        for (v, s) in sum.iter_mut().enumerate() {
            *s = V::load(&out[first + v * V::LANES..]);
        }
        add_active::<V, N, TURNS>(matrix, input, active, first, &mut sum, &mut other);
        for (v, (s, o)) in sum.into_iter().zip(other).enumerate() {
            s.add(o).store(&mut out[first + v * V::LANES..]);
        }
    }
}

#[inline(always)]
fn activate<V: Vector>(out: &mut [f32], residual: Option<&[f32]>) -> u128 {
    let mut active = 0;
    for at in (0..out.len()).step_by(V::LANES) {
        let mut value = V::load(&out[at..]).relu();
        if let Some(residual) = residual {
            value = value.add(V::load(&residual[at..]));
        }
        value.store(&mut out[at..]);
        active |= u128::from(value.nonzero()) << at;
    }
    active
}

/// The state scores of one token. Four sums side by side, because one would wait for itself at every step.
#[inline(always)]
fn state_scores(layer: &Linear, input: &[f32; HIDDEN]) -> [f32; STATES] {
    let mut sums = [[0.0; STATES]; 4];
    sums[0].copy_from_slice(&layer.bias);
    for (x, rows) in input.as_chunks::<4>().0.iter().zip(layer.weights.as_chunks::<STATES>().0.as_chunks::<4>().0) {
        for ((sum, x), row) in sums.iter_mut().zip(x).zip(rows) {
            sum.iter_mut().zip(row).for_each(|(s, w)| *s += x * w);
        }
    }
    std::array::from_fn(|state| sums.iter().map(|sum| sum[state]).sum())
}

/// How far a channel moves to its new value: a piecewise linear sigmoid with a floor. No exp(), and the same
/// bits on every platform.
#[inline(always)]
fn opening(x: f32) -> f32 {
    (x / 6.0 + 0.5).clamp(FORGET, 1.0)
}

/// One step of a minimal GRU over half of the channels: `row` comes in as the candidate and leaves as the state.
#[inline(always)]
fn recur(state: &mut [f32; HALF], gate: &[f32], row: &mut [f32]) {
    for ((h, z), c) in state.iter_mut().zip(gate).zip(row) {
        *h += z * (*c - *h);
        *c = *h;
    }
}

pub(crate) struct Linear {
    pub(crate) weights: Vec<f32>,
    pub(crate) bias: Vec<f32>,
}

struct Conv {
    left: Vec<f32>,
    center: Linear,
    right: Vec<f32>,
}

/// Two minimal GRUs (Feng et al., 2024), one per direction, each over half of the channels:
/// `h[t] = h[t-1] + z[t] * (c[t] - h[t-1])`. Gate and candidate read only the input.
struct MinGru {
    gate: Linear,
    candidate: Linear,
}

pub struct Model {
    pub(crate) identity: Option<crate::linker::Linker>,
    words: Vec<f32>,
    trigrams: Vec<f32>,
    project: Linear,
    convs: Vec<Conv>,
    gru: MinGru,
    output: Linear,
    /// Score of moving from one CRF state to the next, `[from][to]`.
    moves: [[f32; STATES]; STATES],
}

pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
}

impl Reader<'_> {
    pub(crate) fn f32_slice(&mut self, len: usize) -> Result<Vec<f32>, String> {
        let byte_len = len.checked_mul(4).ok_or_else(|| "tensor size overflow".to_string())?;
        if self.bytes.len() < byte_len {
            return Err("model file is truncated".into());
        }
        let (raw, rest) = self.bytes.split_at(byte_len);
        self.bytes = rest;
        let mut out = Vec::with_capacity(len);
        for chunk in raw.as_chunks::<4>().0 {
            let v = f32::from_le_bytes(*chunk);
            if !v.is_finite() {
                return Err("model file contains a non-finite float".into());
            }
            out.push(v);
        }
        Ok(out)
    }

    /// One int8-quantized tensor: an f32 scale followed by `len` int8 values.
    fn tensor(&mut self, len: usize) -> Result<Vec<f32>, String> {
        if self.bytes.len() < 4 + len {
            return Err("model file is truncated".into());
        }
        let (scale, rest) = self.bytes.split_at(4);
        let (values, rest) = rest.split_at(len);
        self.bytes = rest;
        let scale = f32::from_le_bytes([scale[0], scale[1], scale[2], scale[3]]);
        if !(scale * f32::from(i8::MIN)).is_finite() {
            return Err("model file has a weight scale that is not a number".into());
        }
        Ok(values.iter().map(|&v| f32::from(v as i8) * scale).collect())
    }

    pub(crate) fn linear(&mut self, inputs: usize, outputs: usize) -> Result<Linear, String> {
        Ok(Linear { weights: self.tensor(inputs * outputs)?, bias: self.tensor(outputs)? })
    }
}

impl Model {
    pub fn load(bytes: &[u8]) -> Result<Self, String> {
        if let Some(rest) = bytes.strip_prefix(b"EX4D") {
            let mut r = Reader { bytes: rest };
            let mut model = Self::read_detector(&mut r)?;
            model.identity = Some(crate::linker::Linker::read(&mut r)?);
            if !r.bytes.is_empty() {
                return Err("EX4D model file has unexpected trailing bytes".into());
            }
            return Ok(model);
        }
        let mut r = Reader { bytes };
        let model = Self::read_detector(&mut r)?;
        if !r.bytes.is_empty() {
            return Err("model file does not match this build".into());
        }
        Ok(model)
    }

    /// The tagger: the whole file for a detector alone, and the first part of an EX4D file.
    fn read_detector(r: &mut Reader) -> Result<Self, String> {
        let words = r.tensor(WORD_BUCKETS as usize * EMBED)?;
        let trigrams = r.tensor(TRIGRAM_BUCKETS as usize * EMBED)?;
        let project = r.linear(INPUT, HIDDEN)?;
        let mut convs = Vec::new();
        for _ in DILATIONS {
            convs.push(Conv {
                left: r.tensor(HIDDEN * HIDDEN)?,
                center: r.linear(HIDDEN, HIDDEN)?,
                right: r.tensor(HIDDEN * HIDDEN)?,
            });
        }
        let gru = MinGru { gate: r.linear(HIDDEN, HIDDEN)?, candidate: r.linear(HIDDEN, HIDDEN)? };
        let output = r.linear(HIDDEN, STATES)?;
        let learned = r.tensor(STATES * STATES)?;
        let mut moves = [[BLOCKED; STATES]; STATES];
        for (from, row) in moves.iter_mut().enumerate() {
            for (to, score) in row.iter_mut().enumerate().filter(|&(to, _)| can_follow(from, to)) {
                *score = learned[from * STATES + to];
            }
        }
        Ok(Model { identity: None, words, trigrams, project, convs, gru, output, moves })
    }

    #[inline(always)]
    fn embed(&self, f: &Features) -> [f32; INPUT] {
        let mut x = [0.0; INPUT];
        let word = f.word as usize * EMBED;
        x[..EMBED].copy_from_slice(&self.words[word..word + EMBED]);
        let used = f.trigrams.iter().filter(|&&id| id != 0);
        let count = used.clone().count().max(1) as f32;
        let mean = &mut x[EMBED..2 * EMBED];
        for &id in used {
            let start = (id as usize - 1) * EMBED;
            for (m, &v) in mean.iter_mut().zip(&self.trigrams[start..start + EMBED]) {
                *m += v;
            }
        }
        mean.iter_mut().for_each(|m| *m /= count);
        for bit in 0..SHAPE_BITS {
            x[2 * EMBED + bit] = f32::from((f.shape >> bit) & 1);
        }
        x
    }

    /// Returns, for every token, the score of each of the 6 base labels.
    pub fn scores(&self, features: &[Features]) -> Vec<[f32; LABELS.len()]> {
        self.encode(features, None)
    }

    pub(crate) fn encode(
        &self,
        features: &[Features],
        mut states: Option<&mut Vec<[f32; HIDDEN]>>,
    ) -> Vec<[f32; LABELS.len()]> {
        let n = features.len();
        if n == 0 {
            return Vec::new();
        }
        let mut scores = Vec::with_capacity(n);
        if let Some(out) = states.as_mut() {
            out.reserve(n);
        }
        for start in (0..n).step_by(WINDOW) {
            let from = start.saturating_sub(CONTEXT);
            let to = n.min(start + WINDOW + CONTEXT);
            let keep_skip = start - from;
            let keep_len = WINDOW.min(n - start);
            let slice_out = states.as_deref_mut().map(|out| (out, keep_skip, keep_len));
            let window = self.window_scores(&features[from..to], slice_out);
            scores.extend(window.into_iter().skip(keep_skip).take(keep_len));
        }
        scores
    }

    fn window_scores(
        &self,
        features: &[Features],
        states: Option<(&mut Vec<[f32; HIDDEN]>, usize, usize)>,
    ) -> Vec<[f32; LABELS.len()]> {
        // The scratch closure stays out here: inside `forward` it would be compiled without the wider
        // registers whenever the compiler decides not to inline it, which costs a factor of 40.
        CNN_SCRATCH.with(|cell| {
            let scratch = &mut *cell.borrow_mut();
            let scores = self.widest_forward(features, states, scratch);
            scratch.maybe_shrink();
            scores
        })
    }

    fn widest_forward(
        &self,
        features: &[Features],
        states: Option<(&mut Vec<[f32; HIDDEN]>, usize, usize)>,
        scratch: &mut CnnScratch,
    ) -> Vec<[f32; LABELS.len()]> {
        #[cfg(target_arch = "x86_64")]
        {
            if is_x86_feature_detected!("avx512f") {
                return unsafe { self.forward_avx512(features, states, scratch) };
            }
            if is_x86_feature_detected!("avx2") && is_x86_feature_detected!("fma") {
                return unsafe { self.forward_avx2(features, states, scratch) };
            }
        }
        self.forward::<Baseline, { HIDDEN / 8 }, false>(features, states, scratch)
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx512f")]
    fn forward_avx512(
        &self,
        features: &[Features],
        states: Option<(&mut Vec<[f32; HIDDEN]>, usize, usize)>,
        scratch: &mut CnnScratch,
    ) -> Vec<[f32; LABELS.len()]> {
        self.forward::<core::arch::x86_64::__m512, { HIDDEN / 16 }, true>(features, states, scratch)
    }

    #[cfg(target_arch = "x86_64")]
    #[target_feature(enable = "avx2,fma")]
    fn forward_avx2(
        &self,
        features: &[Features],
        states: Option<(&mut Vec<[f32; HIDDEN]>, usize, usize)>,
        scratch: &mut CnnScratch,
    ) -> Vec<[f32; LABELS.len()]> {
        self.forward::<core::arch::x86_64::__m256, { HIDDEN / 8 }, false>(features, states, scratch)
    }

    #[inline(always)]
    fn forward<V: Vector, const N: usize, const TURNS: bool>(
        &self,
        features: &[Features],
        states: Option<(&mut Vec<[f32; HIDDEN]>, usize, usize)>,
        scratch: &mut CnnScratch,
    ) -> Vec<[f32; LABELS.len()]> {
        let n = features.len();
        let total = n + 2 * PAD;
        scratch.prepare(total);
        let CnnScratch { hidden, next, gates, active, next_active } = scratch;

        let every_input = u128::MAX >> (128 - INPUT);
        for (t, f) in (PAD..).zip(features) {
            let input = self.embed(f);
            let out = &mut hidden[t];
            out.copy_from_slice(&self.project.bias);
            add_matrix::<V, N, TURNS>(&self.project.weights, &input, every_input, out);
            active[t] = activate::<V>(out, None);
        }

        for (conv, d) in self.convs.iter().zip(DILATIONS) {
            let rows = &mut next[PAD..PAD + n];
            rows.iter_mut().for_each(|out| out.copy_from_slice(&conv.center.bias));
            for (matrix, from) in [(&conv.center.weights, PAD), (&conv.left, PAD - d), (&conv.right, PAD + d)] {
                for (t, out) in (from..).zip(rows.iter_mut()) {
                    add_matrix::<V, N, TURNS>(matrix, &hidden[t], active[t], out);
                }
            }
            for (t, out) in (PAD..).zip(rows.iter_mut()) {
                next_active[t] = activate::<V>(out, Some(&hidden[t]));
            }
            std::mem::swap(hidden, next);
            std::mem::swap(active, next_active);
        }

        // The recurrent layer. `next` holds the candidates, which turn into the states in place. One
        // matrix at a time, so that it stays in the first-level cache for the whole text.
        let gates = &mut gates[..n];
        let rows = &mut next[PAD..PAD + n];
        for (layer, rows) in [(&self.gru.gate, &mut *gates), (&self.gru.candidate, &mut *rows)] {
            for (t, row) in (PAD..).zip(rows) {
                row.copy_from_slice(&layer.bias);
                add_matrix::<V, N, TURNS>(&layer.weights, &hidden[t], active[t], row);
            }
        }
        let mut state = [0.0; HALF];
        for (gate, row) in gates.iter_mut().zip(rows.iter_mut()) {
            gate.iter_mut().for_each(|z| *z = opening(*z));
            recur(&mut state, &gate[..HALF], &mut row[..HALF]);
        }
        let mut state = [0.0; HALF];
        for (gate, row) in gates.iter().zip(rows.iter_mut()).rev() {
            recur(&mut state, &gate[HALF..], &mut row[HALF..]);
        }

        let mut emissions = vec![[0.0; STATES]; n];
        for ((h, state), emission) in hidden[PAD..PAD + n].iter_mut().zip(rows.iter()).zip(&mut emissions) {
            h.iter_mut().zip(state).for_each(|(h, s)| *h += s);
            *emission = state_scores(&self.output, h);
        }
        if let Some((out, skip, take)) = states {
            let end = (skip + take).min(n);
            out.extend_from_slice(&hidden[PAD + skip..PAD + end]);
        }
        label_scores(&emissions, &self.moves)
    }
}

/// I-X goes on only after B-X or I-X; everything else can follow anything.
fn can_follow(from: usize, to: usize) -> bool {
    to == 0 || to % 2 == 1 || from == to - 1 || from == to
}

/// The larger of two scores. `f32::max` has rules for NaN that keep the loops below from becoming SIMD.
#[inline(always)]
fn larger(a: f32, b: f32) -> f32 {
    if a > b {
        a
    } else {
        b
    }
}

/// Best score of a path into each state, given the scores of the states before it.
#[inline(always)]
fn step(before: &[f32; STATES], moves: &[[f32; STATES]; STATES]) -> [f32; STATES] {
    let mut best = [f32::NEG_INFINITY; STATES];
    for (b, row) in before.iter().zip(moves) {
        for (best, m) in best.iter_mut().zip(row) {
            *best = larger(*best, b + m);
        }
    }
    best
}

/// Only differences between states matter. Taking out the peak keeps the sums small on long texts.
#[inline(always)]
fn settle(scores: &mut [f32; STATES]) {
    let peak = scores.iter().copied().fold(f32::NEG_INFINITY, larger);
    scores.iter_mut().for_each(|s| *s -= peak);
}

/// For every token and label, the score of the best path through the whole window that gives the token
/// this label. Unlike one best path, this keeps a margin per token for `RECALL_BIAS` to act on.
fn label_scores(emissions: &[[f32; STATES]], moves: &[[f32; STATES]; STATES]) -> Vec<[f32; LABELS.len()]> {
    // Transposed once: walking backwards asks for the best next state instead of the best previous one.
    let mut back_moves = [[0.0; STATES]; STATES];
    for (from, row) in moves.iter().enumerate() {
        for (to, &m) in row.iter().enumerate() {
            back_moves[to][from] = m;
        }
    }
    let mut ahead = Vec::with_capacity(emissions.len());
    // A text starts as if "not PII" came before it.
    let mut state = [BLOCKED; STATES];
    state[0] = 0.0;
    for emission in emissions {
        state = step(&state, moves);
        state.iter_mut().zip(emission).for_each(|(s, e)| *s += e);
        settle(&mut state);
        ahead.push(state);
    }
    let mut out = vec![[0.0; LABELS.len()]; emissions.len()];
    let mut behind = [0.0; STATES];
    for (t, out) in out.iter_mut().enumerate().rev() {
        let total: [f32; STATES] = std::array::from_fn(|s| ahead[t][s] + behind[s]);
        out[0] = total[0];
        for (label, score) in out.iter_mut().enumerate().skip(1) {
            *score = larger(total[2 * label - 1], total[2 * label]);
        }
        behind.iter_mut().zip(&emissions[t]).for_each(|(b, e)| *b += e);
        behind = step(&behind, &back_moves);
        settle(&mut behind);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::features::{featurize, tokenize};

    const MODEL: &[u8] = include_bytes!("../model/exstrip-nano.bin");

    fn close(a: &[[f32; LABELS.len()]], b: &[[f32; LABELS.len()]]) -> bool {
        // Only the lead over "not PII" is ever read, so that is what has to agree.
        let lead = |row: &[f32; LABELS.len()], label: usize| row[label] - row[0];
        a.len() == b.len()
            && a.iter().zip(b).all(|(a, b)| (1..LABELS.len()).all(|l| (lead(a, l) - lead(b, l)).abs() < 1e-2))
    }

    #[test]
    fn scoring_in_windows_changes_nothing() {
        let model = Model::load(MODEL).unwrap();
        let text = "Ask Priya Nair to call. Later, she wrote to Mr. Rao.\n".repeat(WINDOW / 6);
        let features = featurize(&text, &tokenize(&text));
        assert!(features.len() > 2 * WINDOW);
        assert!(close(&model.scores(&features), &model.window_scores(&features, None)));
    }

    #[test]
    fn a_broken_weight_scale_is_refused() {
        for scale in [f32::NAN, f32::INFINITY, f32::MAX] {
            let mut bytes = MODEL.to_vec();
            bytes[4..8].copy_from_slice(&scale.to_le_bytes());
            assert!(Model::load(&bytes).is_err(), "{scale} was accepted");
        }
    }

    /// Emissions that only name the states that matter.
    fn emissions(tokens: &[&[(usize, f32)]]) -> Vec<[f32; STATES]> {
        let fill = |states: &&[(usize, f32)]| {
            let mut row = [-20.0; STATES];
            states.iter().for_each(|&(s, x)| row[s] = x);
            row
        };
        tokens.iter().map(fill).collect()
    }

    fn free_moves() -> [[f32; STATES]; STATES] {
        std::array::from_fn(|from| std::array::from_fn(|to| if can_follow(from, to) { 0.0 } else { BLOCKED }))
    }

    #[test]
    fn a_name_cannot_go_on_before_it_begins() {
        // The first token looks like the middle of a name, but nothing came before it.
        let scores = label_scores(
            &emissions(&[&[(0, 0.0), (2, 10.0)], &[(0, 0.0), (1, 4.0)], &[(0, 0.0), (2, 6.0)]]),
            &free_moves(),
        );
        assert!(scores[0][0] > scores[0][1]);
        assert!(scores[1][1] > scores[1][0] && scores[2][1] > scores[2][0]);
    }

    #[test]
    fn later_tokens_and_learned_moves_change_earlier_scores() {
        let e = emissions(&[&[(0, 0.0), (1, -2.0)], &[(0, 0.0), (2, 5.0)]]);
        let mut moves = free_moves();
        let lead = |moves: &_| {
            let scores = label_scores(&e, moves);
            scores[0][1] - scores[0][0]
        };
        // -2 now and 5 next, against 0 and 0.
        assert_eq!(lead(&moves), 3.0);
        moves[1][2] = -4.0;
        assert_eq!(lead(&moves), -1.0);
    }

    #[test]
    fn every_vector_width_gives_the_same_scores() {
        let model = Model::load(MODEL).unwrap();
        let text = "Ask Priya Nair (priya@acme.in, +91 98765 43210) to call Jean-Luc at 12 Elm Street.";
        let features = featurize(text, &tokenize(text));
        let portable = model.forward::<[f32; 4], { HIDDEN / 8 }, false>(&features, None, &mut CnnScratch::default());
        assert!(close(&portable, &model.window_scores(&features, None)));
        #[cfg(target_arch = "x86_64")]
        if is_x86_feature_detected!("avx2") && is_x86_feature_detected!("fma") {
            assert!(close(&portable, &unsafe { model.forward_avx2(&features, None, &mut CnnScratch::default()) }));
        }
    }
}
