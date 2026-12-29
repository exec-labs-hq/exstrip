//! The learned half of identity resolution: which known person is this mention?
//!
//!   per candidate   |a - b|, a * b, 32 pair features ─> 32 ReLU ─> one compatibility score
//!   per mention     the best two scores side by side ─> 16 ReLU ─> link / new person / ambiguous
//!
//! The second step sees the candidates together. "Priya" with one Priya in the session and "Priya"
//! with two look the same to a scorer that reads one pair at a time.

use crate::model::{Linear, Reader, HIDDEN};

/// Facts about one (cluster, mention) pair, see `ClusterState::features`.
pub const FEATURES: usize = 32;
/// Facts about all candidates of one mention, see `summary`.
pub const SUMMARY: usize = 10;
const EMBED: usize = 32;
const SCORE_HIDDEN: usize = 32;
const DECIDE_HIDDEN: usize = 16;

pub(crate) struct Linker {
    projection: Linear,
    score: [Linear; 2],
    decide: [Linear; 2],
    /// A link needs at least this probability. Below it the mention is ambiguous, not merged.
    threshold: f32,
}

/// What the resolver should do with a mention.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Verdict {
    Link,
    New,
    Ambiguous,
}

/// A known person that a mention could refer to.
pub struct Candidate {
    pub id: u64,
    pub features: [f32; FEATURES],
    pub score: f32,
}

/// The parts of the mention itself that the decision reads.
#[derive(Clone, Copy)]
pub struct MentionShape {
    pub single_word: bool,
    pub has_initial: bool,
    pub titled: bool,
}

fn layer<const N: usize>(layer: &Linear, input: &[f32]) -> [f32; N] {
    let mut out = [0.0; N];
    out.copy_from_slice(&layer.bias);
    for (&x, row) in input.iter().zip(layer.weights.as_chunks::<N>().0) {
        for (y, &w) in out.iter_mut().zip(row) {
            *y += x * w;
        }
    }
    out
}

/// Sorts the candidates, best first, and describes the competition between them.
pub fn summary(candidates: &mut [Candidate], shape: MentionShape) -> [f32; SUMMARY] {
    candidates.sort_by(|a, b| b.score.total_cmp(&a.score).then(a.id.cmp(&b.id)));
    let sigmoid = |x: f32| 1.0 / (1.0 + (-x).exp());
    let chance = |i: usize| candidates.get(i).map_or(0.0, |c| sigmoid(c.score));
    let flag = |on: bool| f32::from(u8::from(on));
    let likely = candidates.iter().filter(|c| c.score > 0.0).count();
    [
        chance(0),
        chance(1),
        chance(0) - chance(1),
        candidates.first().map_or(-1.0, |c| (c.score / 8.0).clamp(-1.0, 1.0)),
        likely.min(4) as f32 / 4.0,
        candidates.len().min(4) as f32 / 4.0,
        flag(shape.single_word),
        flag(shape.has_initial),
        flag(shape.titled),
        flag(candidates.first().is_some_and(|c| crate::identity::CORROBORATED.iter().any(|&i| c.features[i] > 0.0))),
    ]
}

impl Linker {
    pub fn read(r: &mut Reader) -> Result<Self, String> {
        let threshold = r.f32_slice(1)?[0];
        if !(0.5..=1.0).contains(&threshold) {
            return Err("invalid identity threshold".into());
        }
        Ok(Linker {
            threshold,
            projection: r.linear(HIDDEN, EMBED)?,
            score: [r.linear(2 * EMBED + FEATURES, SCORE_HIDDEN)?, r.linear(SCORE_HIDDEN, 1)?],
            decide: [r.linear(SUMMARY, DECIDE_HIDDEN)?, r.linear(DECIDE_HIDDEN, 3)?],
        })
    }

    pub fn embed(&self, pool: &[f32; HIDDEN]) -> [f32; EMBED] {
        layer::<EMBED>(&self.projection, pool).map(f32::tanh)
    }

    pub fn score(&self, a: &[f32; EMBED], b: &[f32; EMBED], features: &[f32; FEATURES]) -> f32 {
        let mut input = [0.0; 2 * EMBED + FEATURES];
        for i in 0..EMBED {
            input[i] = (a[i] - b[i]).abs();
            input[EMBED + i] = a[i] * b[i];
        }
        input[2 * EMBED..].copy_from_slice(features);
        let hidden = layer::<SCORE_HIDDEN>(&self.score[0], &input).map(|x| x.max(0.0));
        layer::<1>(&self.score[1], &hidden)[0]
    }

    /// The verdict on a mention and the probability that it belongs to the best candidate.
    pub fn verdict(&self, summary: &[f32; SUMMARY]) -> (Verdict, f32) {
        let hidden = layer::<DECIDE_HIDDEN>(&self.decide[0], summary).map(|x| x.max(0.0));
        let logits = layer::<3>(&self.decide[1], &hidden);
        let top = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
        let odds = logits.map(|x| (x - top).exp());
        let [link, new, _] = odds.map(|x| x / odds.iter().sum::<f32>());
        let verdict = match () {
            () if link >= self.threshold => Verdict::Link,
            () if new >= 0.5 => Verdict::New,
            () => Verdict::Ambiguous,
        };
        (verdict, link)
    }
}
