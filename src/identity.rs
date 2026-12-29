//! Who is who: mentions, what is known about each person so far, and a session that links new
//! mentions to known people. The decisions come from the learned `linker`; the only fixed rules are
//! vetoes on evidence that contradicts itself (two badges, "Mr." and "Mrs.", Sr and Jr).

use crate::{
    features::{self, Token},
    linker::{summary, Candidate, Linker, MentionShape, Verdict, FEATURES},
    locale::Locale,
    model::HIDDEN,
    surrogate::{in_case_of, Original, Surrogates},
    Scrubber, Span,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;

/// The pair features that say "more than a similar name": same words, same badge, same team.
pub(crate) const CORROBORATED: [usize; 3] = [0, 20, 22];

/// Dual-threshold bounded cluster memory limits (MEIC-DT: tau_1 clusters, tau_2 anchors/cluster).
const MAX_CLUSTERS: usize = 32;
const MAX_ANCHORS: usize = 3;
/// Bounded non-person channel cache so long-lived sessions never grow unboundedly.
const MAX_CHANNELS: usize = 2048;

/// Zero-dependency Latin diacritic folding so accented variants (e.g. "José" vs "Jose")
/// normalize identically without bloating the binary with Unicode tables.
#[inline]
fn fold_char(c: char) -> char {
    match c {
        'á' | 'à' | 'â' | 'ä' | 'ã' | 'å' | 'ā' | 'ă' | 'ą' => 'a',
        'é' | 'è' | 'ê' | 'ë' | 'ē' | 'ĕ' | 'ė' | 'ę' | 'ě' => 'e',
        'í' | 'ì' | 'î' | 'ï' | 'ĩ' | 'ī' | 'ĭ' | 'į' | 'ı' => 'i',
        'ó' | 'ò' | 'ô' | 'ö' | 'õ' | 'ø' | 'ō' | 'ŏ' | 'ő' => 'o',
        'ú' | 'ù' | 'û' | 'ü' | 'ũ' | 'ū' | 'ŭ' | 'ů' | 'ű' | 'ų' => 'u',
        'ñ' | 'ń' | 'ņ' | 'ň' => 'n',
        'ç' | 'ć' | 'ĉ' | 'ċ' | 'č' => 'c',
        'ý' | 'ÿ' | 'ŷ' => 'y',
        'ž' | 'ź' | 'ż' => 'z',
        'š' | 'ś' | 'ŝ' | 'ş' | 'ß' => 's',
        'ł' | 'ĺ' | 'ļ' | 'ľ' => 'l',
        'ğ' | 'ĝ' | 'ġ' | 'ģ' => 'g',
        'đ' | 'ð' | 'ď' => 'd',
        'ř' | 'ŕ' | 'ŗ' => 'r',
        'ť' | 'ţ' | 'þ' => 't',
        _ => c,
    }
}

fn fold_lower(s: &str) -> String {
    s.to_lowercase().chars().map(fold_char).collect()
}

fn is_honorific(w: &str) -> bool {
    matches!(
        w,
        "mr" | "ms"
            | "mrs"
            | "miss"
            | "dr"
            | "prof"
            | "sir"
            | "lady"
            | "lord"
            | "rev"
            | "hon"
            | "capt"
            | "gen"
            | "col"
            | "lt"
            | "sgt"
    )
}

/// Distinguish masculine vs feminine honorifics so "Mr. Bennet" and "Mrs. Bennet"
/// (or "Mr. Smith" and "Ms. Smith") are never collapsed into the same entity.
fn honorific_gender(w: &str) -> Option<u8> {
    match w {
        "mr" | "sir" | "lord" => Some(1),
        "mrs" | "ms" | "miss" | "lady" => Some(2),
        _ => None,
    }
}

/// Returns the folded honorific immediately preceding `start` on the same line
/// (e.g. "Mr." before "Bennet"), without crossing newlines or treating sentence-ending
/// non-abbreviated words such as "Sir." as an honorific for the next sentence.
fn left_adjacent_honorific(text: &str, start: usize) -> Option<String> {
    let trimmed = text[..start].trim_end_matches([' ', '\t']);
    let (base, had_dot) = match trimmed.strip_suffix('.') {
        Some(b) => (b, true),
        None => (trimmed, false),
    };
    let prev = base.rsplit(|c: char| !c.is_alphabetic()).next()?;
    let folded = fold_lower(prev);
    if !is_honorific(&folded) {
        return None;
    }
    if had_dot
        && !matches!(
            folded.as_str(),
            "mr" | "mrs" | "ms" | "dr" | "prof" | "rev" | "hon" | "capt" | "gen" | "col" | "lt" | "sgt"
        )
    {
        return None;
    }
    Some(folded)
}

fn parse_generation(w: &str) -> Option<&'static str> {
    match w {
        "jr" | "junior" => Some("jr"),
        "sr" | "senior" => Some("sr"),
        "ii" => Some("ii"),
        "iii" => Some("iii"),
        "iv" => Some("iv"),
        _ => None,
    }
}

fn is_informative(w: &str) -> bool {
    w.chars().count() > 1 && !is_honorific(w) && parse_generation(w).is_none()
}

/// Two spellings at least this close can be one name with a typo ("Priya", "Prya").
const SIMILAR: f32 = 0.72;

/// Is one of the names the initials of the other ("Reserve Bank Group", "RBG")?
fn is_acronym(x: &[String], y: &[String]) -> bool {
    let initials = |words: &[String]| words.iter().filter_map(|w| w.chars().next()).collect::<String>();
    initials(x) == y.concat() || initials(y) == x.concat()
}

/// Normalized Levenshtein similarity in `[0.0, 1.0]` for short name tokens (capped at 32 chars).
fn edit_similarity(a: &str, b: &str) -> f32 {
    if a == b {
        return 1.0;
    }
    let ac: Vec<char> = a.chars().take(32).collect();
    let bc: Vec<char> = b.chars().take(32).collect();
    let (m, n) = (ac.len(), bc.len());
    if m == 0 || n == 0 {
        return 0.0;
    }
    let mut prev: Vec<usize> = (0..=n).collect();
    let mut curr = vec![0usize; n + 1];
    for i in 1..=m {
        curr[0] = i;
        for j in 1..=n {
            let cost = usize::from(ac[i - 1] != bc[j - 1]);
            curr[j] = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    1.0 - (prev[n] as f32 / m.max(n) as f32)
}

fn is_prefix_match(a: &str, b: &str) -> bool {
    let (ac, bc) = (a.chars().count(), b.chars().count());
    ac.min(bc) >= 3 && (a.starts_with(b) || b.starts_with(a))
}

/// True when two multi-word names share a surname and one uses an initial matching the other's
/// given name (e.g. "J. Smith" vs "John Smith", "A. Rao" vs "Arun Rao", "G. W. Bush" vs "George W. Bush").
fn initial_surname_compat(x: &[String], y: &[String]) -> bool {
    if x.len() < 2 || y.len() < 2 || x.last() != y.last() {
        return false;
    }
    let last = x.last().unwrap();
    if !is_informative(last) {
        return false;
    }
    let (xf, yf) = (&x[0], &y[0]);
    if xf == yf {
        return true;
    }
    let (xc, yc) = (xf.chars().next(), yf.chars().next());
    let (xl, yl) = (xf.chars().count(), yf.chars().count());
    xc.is_some() && xc == yc && (xl == 1 || yl == 1)
}

/// True when every core word of the shorter name appears in the longer name (with >= 1 informative word).
fn is_subsequence_name(x: &[String], y: &[String]) -> bool {
    if x.is_empty() || y.is_empty() || x.len() == y.len() {
        return false;
    }
    let (short, long) = if x.len() < y.len() { (x, y) } else { (y, x) };
    short.iter().all(|w| long.contains(w)) && short.iter().any(|w| is_informative(w))
}

fn extract_badge(ctx: &[String]) -> Option<String> {
    ctx.iter()
        .position(|s| matches!(s.as_str(), "id" | "badge" | "staff" | "employee" | "empid" | "userid" | "acct"))
        .filter(|&i| {
            // A transaction or case can have many participants.
            i == 0
                || !matches!(
                    ctx[i - 1].as_str(),
                    "case" | "order" | "ticket" | "project" | "invoice" | "request" | "transaction" | "group" | "team"
                )
        })
        .and_then(|i| {
            let first = ctx.get(i + 1)?;
            // Preserve compound badges such as EMP-10823, EX-12345, ID-9981.
            let value = if matches!(first.as_str(), "emp" | "ex" | "id" | "usr" | "acct" | "staff") {
                if let Some(second) = ctx.get(i + 2) {
                    if second.chars().any(|c| c.is_ascii_digit()) {
                        format!("{first}{second}")
                    } else {
                        first.clone()
                    }
                } else {
                    first.clone()
                }
            } else {
                first.clone()
            };
            value.chars().any(|c| c.is_ascii_digit()).then_some(value)
        })
}

fn extract_attribute(words: &[String], keys: &[&str]) -> Option<String> {
    words
        .windows(2)
        .find(|p| keys.contains(&p[0].as_str()) && !matches!(p[1].as_str(), "the" | "a" | "an" | "of" | "in"))
        .map(|p| p[1].clone())
}

fn tokenize_clause(s: &str, max_words: usize) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric()).filter(|w| !w.is_empty()).take(max_words).map(fold_lower).collect()
}

pub struct Mention {
    pub pool: [f32; HIDDEN],
    pub range: (usize, usize),
    surface: String,
    core_words: Vec<String>,
    kind: String,
    generation: Option<&'static str>,
    honorific_gender: Option<u8>,
    badge: Option<String>,
    group: Option<String>,
    /// The text says that nobody knows who this is ("John Smith (disputed)"). Never linked.
    pub uncertain: bool,
    turn: usize,
    doc_pos: usize,
}

impl Mention {
    fn new(text: &str, tokens: &[Token], states: &[[f32; HIDDEN]], start: usize, end: usize, kind: &str) -> Self {
        Self::new_at(text, tokens, states, start, end, kind, 0, 0)
    }

    #[allow(clippy::too_many_arguments)]
    fn new_at(
        text: &str,
        tokens: &[Token],
        states: &[[f32; HIDDEN]],
        start: usize,
        end: usize,
        kind: &str,
        turn: usize,
        token_offset: usize,
    ) -> Self {
        let lo = tokens.partition_point(|t| t.end <= start);
        let hi = tokens.partition_point(|t| t.start < end);
        let mut pool = [0.0; HIDDEN];
        if lo < hi {
            for (i, x) in pool.iter_mut().enumerate() {
                let mean = states[lo..hi].iter().map(|h| h[i]).sum::<f32>() / (hi - lo) as f32;
                let left = lo.checked_sub(1).map_or(0.0, |j| states[j][i]);
                let right = states.get(hi).map_or(0.0, |h| h[i]);
                *x = (states[lo][i] + states[hi - 1][i] + 2.0 * mean + left + right) / 6.0;
            }
            let scale = (pool.iter().map(|x| x * x).sum::<f32>() / HIDDEN as f32).sqrt().max(1e-6);
            for x in &mut pool {
                *x /= scale;
            }
        }
        let words: Vec<String> = text[start..end]
            .split(|c: char| !c.is_alphanumeric())
            .filter(|s| !s.is_empty())
            .take(12)
            .map(fold_lower)
            .collect();
        let generation = words.iter().rev().find_map(|w| parse_generation(w));
        let honorific_gender = words
            .iter()
            .find_map(|w| honorific_gender(w))
            .or_else(|| left_adjacent_honorific(text, start).and_then(|h| honorific_gender(&h)));
        let mut core_words: Vec<String> =
            words.iter().filter(|w| !is_honorific(w) && parse_generation(w).is_none()).cloned().collect();
        if core_words.is_empty() {
            core_words = words.clone();
        }

        // Bidirectional local clause windows: scan both right tail AND left prefix so
        // "Badge EMP-12345: Priya Nair" and "Priya Nair (badge: EMP-12345)" are both captured.
        let right_slice = &text[end..];
        let mut right_end = 0;
        for (i, c) in right_slice.char_indices().take(80) {
            if matches!(c, '\n' | '.' | ';' | '!' | '?') {
                break;
            }
            right_end = i + c.len_utf8();
        }
        let right_ctx = tokenize_clause(&right_slice[..right_end], 10);

        let left_slice = &text[..start];
        let mut left_start = start;
        for (i, c) in left_slice.char_indices().rev().take(64) {
            if matches!(c, '\n' | '.' | ';' | '!' | '?') {
                break;
            }
            left_start = i;
        }
        let left_ctx = tokenize_clause(&left_slice[left_start..], 10);

        let badge = extract_badge(&right_ctx).or_else(|| extract_badge(&left_ctx));
        let group = extract_attribute(&right_ctx, &["team", "department", "dept", "division", "unit"])
            .or_else(|| extract_attribute(&left_ctx, &["team", "department", "dept", "division", "unit"]));
        let is_unc = |w: &String| {
            matches!(w.as_str(), "disputed" | "unconfirmed" | "unknown" | "unclear" | "unverified" | "ambiguous")
        };
        let uncertain = right_ctx.iter().any(is_unc) || left_ctx.iter().any(is_unc);

        Self {
            surface: text[start..end].to_lowercase(),
            pool,
            range: (lo, hi),
            core_words,
            kind: kind.into(),
            generation,
            honorific_gender,
            badge,
            group,
            uncertain,
            turn,
            doc_pos: token_offset + lo,
        }
    }

    fn set_badge_if_none(&mut self, raw_id: &str) {
        if self.badge.is_some() {
            return;
        }
        let cleaned: String =
            raw_id.chars().filter(|c| c.is_alphanumeric()).map(|c| fold_char(c.to_ascii_lowercase())).collect();
        // Proximity alone cannot establish ownership of a generic ID.
        if ["emp", "staff", "usr"].iter().any(|prefix| cleaned.starts_with(prefix))
            && cleaned.chars().any(|c| c.is_ascii_digit())
        {
            self.badge = Some(cleaned);
        }
    }

    /// Do the two names have anything in common? Spelling only; everything else is for the linker.
    fn resembles(&self, other: &Self) -> bool {
        let (x, y) = (&self.core_words, &other.core_words);
        // Initials alone ("H.", "C-G.E.") name a person only when they are written the same way.
        if !x.iter().any(|w| is_informative(w)) || !y.iter().any(|w| is_informative(w)) {
            return self.surface == other.surface;
        }
        x.iter().any(|w| y.contains(w) && is_informative(w))
            || (x.len() == 1 && y.len() == 1 && edit_similarity(&x[0], &y[0]) >= SIMILAR)
            || (self.kind == "ORG" && is_acronym(x, y))
    }

    pub fn shape(&self) -> MentionShape {
        MentionShape {
            single_word: self.core_words.len() == 1,
            has_initial: self.core_words.iter().any(|w| w.chars().nth(1).is_none()),
            titled: self.honorific_gender.is_some(),
        }
    }

    fn anchor_priority(&self) -> u8 {
        u8::from(self.badge.is_some()) * 4 + u8::from(self.core_words.len() >= 2) * 2 + u8::from(self.group.is_some())
    }
}

impl Scrubber {
    /// Gold spans for training and diagnostic evaluation only. Inputs use original UTF-8 byte offsets.
    pub fn mentions(&self, text: &str, spans: &[(usize, usize, &str)]) -> Result<Vec<Mention>, String> {
        let tokens = features::tokenize(text);
        let mut states = Vec::new();
        self.model.encode(&features::featurize(text, &tokens), Some(&mut states));
        if states.len() != tokens.len() {
            return Err("requires nano CNN".into());
        }
        spans
            .iter()
            .map(|&(a, b, k)| {
                if a >= b || text.get(a..b).is_none() {
                    return Err("invalid span".into());
                }
                Ok(Mention::new(text, &tokens, &states, a, b, k))
            })
            .collect()
    }

    pub fn identity_session(&self, seed: u64) -> Result<IdentitySession<'_>, String> {
        self.identity_session_with(seed, Locale::EnUs, true)
    }

    /// Creates an identity session with an explicit replacement `locale` and
    /// opt-in `record_mappings` flag. When `record_mappings` is `false`, bounded
    /// identity resolution state is maintained across calls without retaining any
    /// reversible original-to-replacement mapping table.
    pub fn identity_session_with(
        &self,
        seed: u64,
        locale: Locale,
        record_mappings: bool,
    ) -> Result<IdentitySession<'_>, String> {
        let linker = self.model.identity.as_ref().ok_or("identity requires an EX4D model")?;
        Ok(IdentitySession {
            engine: self,
            linker,
            seed,
            locale,
            record_mappings,
            serial: 0,
            next: 0,
            turn: 0,
            token_cursor: 0,
            clock: 0,
            evictions: 0,
            clusters: Vec::with_capacity(MAX_CLUSTERS),
            channels: HashMap::new(),
            channels_order: VecDeque::new(),
            aliases: HashMap::new(),
            pairs: Vec::new(),
            seen_pairs: HashSet::new(),
            surrogates: if record_mappings {
                Surrogates::with_locale(seed, locale)
            } else {
                Surrogates::with_locale_bounded(seed, locale, MAX_CHANNELS)
            },
            person_identities: HashMap::new(),
            entity_replacements: HashMap::new(),
            pack: None,
        })
    }
}

struct Anchor {
    mention: Mention,
    seen_at: u64,
}

/// What a session remembers about one person: the most telling mentions, every attribute seen, and
/// the average of the tagger states behind the mentions.
struct ClusterState {
    id: u64,
    kind: String,
    pool: [f32; HIDDEN],
    anchors: Vec<Anchor>,
    badges: Vec<String>,
    groups: Vec<String>,
    generations: Vec<&'static str>,
    honorific_genders: Vec<u8>,
    count: u32,
    last_seen: u64,
    last_position: (usize, usize),
}

/// Adds a value that is not known yet, up to `limit` values.
fn remember<T: PartialEq + Clone>(known: &mut Vec<T>, value: Option<&T>, limit: usize) {
    if let Some(value) = value.filter(|v| known.len() < limit && !known.contains(v)) {
        known.push(value.clone());
    }
}

/// (agrees, only one side known). Two different values are a veto and never get this far.
fn agreement<T: PartialEq>(known: &[T], value: Option<&T>) -> (bool, bool) {
    let agrees = value.is_some_and(|v| known.contains(v));
    (agrees, value.is_some() == known.is_empty())
}

impl ClusterState {
    fn new(id: u64, m: Mention, clock: u64) -> Self {
        let mut cluster = ClusterState {
            id,
            kind: m.kind.clone(),
            pool: [0.0; HIDDEN],
            anchors: Vec::with_capacity(MAX_ANCHORS),
            badges: Vec::new(),
            groups: Vec::new(),
            generations: Vec::new(),
            honorific_genders: Vec::new(),
            count: 0,
            last_seen: clock,
            last_position: (m.turn, m.doc_pos),
        };
        cluster.update(m, clock);
        cluster
    }

    /// Evidence that this cannot be the same person, whatever the names look like.
    fn conflicts(&self, m: &Mention) -> bool {
        fn differs<T: PartialEq>(known: &[T], value: Option<&T>) -> bool {
            value.is_some_and(|v| !known.is_empty() && !known.contains(v))
        }
        self.kind != m.kind
            || differs(&self.badges, m.badge.as_ref())
            || differs(&self.generations, m.generation.as_ref())
            || differs(&self.honorific_genders, m.honorific_gender.as_ref())
    }

    /// Is there any reason to compare the two? Keeps strangers out of the learned scorer.
    fn could_be(&self, m: &Mention) -> bool {
        !self.conflicts(m)
            && (agreement(&self.badges, m.badge.as_ref()).0 || self.anchors.iter().any(|a| a.mention.resembles(m)))
    }

    /// Pair features in the fixed order expected by the trained linker weights. All values are in 0..=1.
    fn features(&self, m: &Mention) -> [f32; FEATURES] {
        let flag = |on: bool| f32::from(u8::from(on));
        let x = &m.core_words;
        let any = |test: &dyn Fn(&[String]) -> bool| flag(self.anchors.iter().any(|a| test(&a.mention.core_words)));
        let best = |score: &dyn Fn(&[String]) -> f32| {
            self.anchors.iter().map(|a| score(&a.mention.core_words)).fold(0.0, f32::max)
        };
        // Only a full name can contradict another full name: "Priya Sharma" is not "Priya Nair".
        let contradicts = |u: &str, v: &str| {
            let spelled_out = u.chars().nth(1).is_some() && v.chars().nth(1).is_some();
            spelled_out && !is_prefix_match(u, v) && edit_similarity(u, v) < SIMILAR
        };
        let (first, last) = (x.first().map_or("", String::as_str), x.last().map_or("", String::as_str));
        let full = |y: &[String]| y.len() >= 2;
        let single = x.len() == 1;
        let (badge, badge_alone) = agreement(&self.badges, m.badge.as_ref());
        let (group, _) = agreement(&self.groups, m.group.as_ref());
        let (gender, gender_alone) = agreement(&self.honorific_genders, m.honorific_gender.as_ref());
        let (generation, generation_alone) = agreement(&self.generations, m.generation.as_ref());
        let (turn, position) = self.last_position;
        [
            any(&|y| x == y),
            flag(self.anchors.iter().any(|a| a.mention.surface == m.surface)),
            any(&|y| x.first() == y.first()),
            any(&|y| x.last() == y.last()),
            any(&|y| initial_surname_compat(x, y)),
            any(&|y| is_subsequence_name(x, y)),
            any(&|y| x.len() == y.len() && x.len() >= 2 && x != y && x.iter().all(|w| y.contains(w))),
            any(&|y| x.iter().any(|w| y.contains(w) && is_informative(w))),
            best(&|y| y.first().map_or(0.0, |w| edit_similarity(first, w))),
            best(&|y| y.last().map_or(0.0, |w| edit_similarity(last, w))),
            any(&|y| y.first().is_some_and(|w| is_prefix_match(first, w))),
            flag(m.kind == "ORG" && self.anchors.iter().any(|a| is_acronym(&a.mention.core_words, x))),
            any(&|y| !single && full(y) && contradicts(first, &y[0])),
            any(&|y| !single && full(y) && contradicts(last, &y[y.len() - 1])),
            any(&|y| single && full(y) && y[0] == first),
            any(&|y| single && full(y) && y[y.len() - 1] == last),
            any(&full),
            flag(!single),
            flag(x.iter().any(|w| w.chars().nth(1).is_none())),
            flag(single && !self.anchors.iter().any(|a| full(&a.mention.core_words))),
            flag(badge),
            flag(badge_alone),
            flag(group),
            flag(m.group.is_some() && !self.groups.is_empty() && !group),
            flag(gender),
            flag(gender_alone),
            flag(generation),
            flag(generation_alone),
            flag(m.kind == "ORG"),
            self.count.min(8) as f32 / 8.0,
            m.doc_pos.abs_diff(position).min(512) as f32 / 512.0,
            m.turn.abs_diff(turn).min(16) as f32 / 16.0,
        ]
    }

    fn update(&mut self, m: Mention, clock: u64) {
        self.count = self.count.saturating_add(1);
        self.last_seen = clock;
        self.last_position = (m.turn, m.doc_pos);
        // A running mean, so that no single sentence decides what a person looks like.
        let share = 1.0 / self.count.min(16) as f32;
        for (mean, x) in self.pool.iter_mut().zip(&m.pool) {
            *mean += share * (x - *mean);
        }
        remember(&mut self.badges, m.badge.as_ref(), 4);
        remember(&mut self.groups, m.group.as_ref(), 4);
        remember(&mut self.generations, m.generation.as_ref(), 4);
        remember(&mut self.honorific_genders, m.honorific_gender.as_ref(), 4);
        // Keep the mentions that say the most, so a bare surname never pushes out a full name.
        let anchor = Anchor { mention: m, seen_at: clock };
        if self.anchors.len() < MAX_ANCHORS {
            self.anchors.push(anchor);
        } else if let Some(worst) = self.anchors.iter_mut().min_by_key(|a| (a.mention.anchor_priority(), a.seen_at)) {
            if anchor.mention.anchor_priority() >= worst.mention.anchor_priority() {
                *worst = anchor;
            }
        }
    }
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct Assignment {
    pub span: Span,
    pub candidates: Vec<u64>,
    pub entity: u64,
    pub score: f32,
    pub ambiguous: bool,
    pub linked: bool,
    pub replacement: String,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct StripStats {
    pub spans_detected: usize,
    pub entities_assigned: usize,
    pub linked_mentions: usize,
    pub ambiguous_mentions: usize,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct StripOutput {
    pub text: String,
    pub assignments: Vec<Assignment>,
    pub warnings: Vec<String>,
    pub stats: StripStats,
    /// Newly created `(replacement, original)` pairs for this call.
    /// Always empty when `record_mappings` is `false`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub new_mappings: Vec<(String, String)>,
}

struct PersonAlias {
    first: String,
    last: String,
    orig_first: Option<String>,
    orig_last: Option<String>,
}

/// A private scope. Dropping it clears both cluster memory and reversible mappings.
pub struct IdentitySession<'a> {
    engine: &'a Scrubber,
    linker: &'a Linker,
    seed: u64,
    locale: Locale,
    record_mappings: bool,
    serial: u64,
    next: u64,
    turn: usize,
    token_cursor: usize,
    clock: u64,
    evictions: usize,
    clusters: Vec<ClusterState>,
    channels: HashMap<(&'static str, String), u64>,
    channels_order: VecDeque<(&'static str, String)>,
    aliases: HashMap<u64, HashMap<String, String>>,
    pairs: Vec<(String, String)>,
    seen_pairs: HashSet<(String, String)>,
    surrogates: Surrogates,
    person_identities: HashMap<u64, PersonAlias>,
    entity_replacements: HashMap<u64, HashMap<String, String>>,
    pack: Option<Arc<crate::pack::Pack>>,
}

impl IdentitySession<'_> {
    pub fn mappings(&self) -> &[(String, String)] {
        &self.pairs
    }

    /// Everyone this mention could be, unscored. Public for linker evaluation/training, like `settle`.
    pub fn candidates(&self, m: &Mention) -> Vec<Candidate> {
        let known = self.clusters.iter().filter(|c| c.could_be(m));
        known.map(|c| Candidate { id: c.id, features: c.features(m), score: 0.0 }).collect()
    }

    /// The average tagger state behind a person's mentions, the other input of the scorer.
    pub fn pool(&self, id: u64) -> Option<&[f32; HIDDEN]> {
        self.clusters.iter().find(|c| c.id == id).map(|c| &c.pool)
    }

    /// Adds a mention to a known person (`Some`) or remembers a new one. Returns the person's id.
    pub fn settle(&mut self, m: Mention, person: Option<u64>) -> u64 {
        self.clock += 1;
        if let Some(cluster) = self.clusters.iter_mut().find(|c| Some(c.id) == person) {
            cluster.update(m, self.clock);
            return cluster.id;
        }
        // Forget whoever was mentioned least, and longest ago, when the memory is full.
        if self.clusters.len() == MAX_CLUSTERS {
            if let Some((idx, _)) = self.clusters.iter().enumerate().min_by_key(|(_, c)| (c.count, c.last_seen)) {
                let evicted = self.clusters.swap_remove(idx);
                self.prune_entity(evicted.id);
                self.evictions = self.evictions.saturating_add(1);
            }
        }
        self.next += 1;
        self.clusters.push(ClusterState::new(self.next, m, self.clock));
        self.next
    }

    pub fn assign(&mut self, m: Mention) -> (u64, f32, bool, bool) {
        self.assign_among(self.candidates(&m), m)
    }

    fn assign_among(&mut self, mut candidates: Vec<Candidate>, m: Mention) -> (u64, f32, bool, bool) {
        let own = self.linker.embed(&m.pool);
        for candidate in &mut candidates {
            let theirs = self.pool(candidate.id).map(|pool| self.linker.embed(pool)).unwrap_or_default();
            candidate.score = self.linker.score(&theirs, &own, &candidate.features);
        }
        let facts = summary(&mut candidates, m.shape());
        let (mut verdict, mut chance) = (Verdict::New, 0.0);
        if !candidates.is_empty() {
            (verdict, chance) = self.linker.verdict(&facts);
        }
        if m.uncertain {
            verdict = Verdict::Ambiguous;
        }
        let id = match verdict {
            Verdict::Link => self.settle(m, Some(candidates[0].id)),
            Verdict::New => self.settle(m, None),
            // An ambiguous mention gets an id of its own and teaches the session nothing.
            Verdict::Ambiguous => {
                self.next += 1;
                self.next
            }
        };
        (id, chance, verdict == Verdict::Ambiguous, verdict == Verdict::Link)
    }

    pub fn protect(&mut self, text: &str, bias: f32) -> (String, Vec<Assignment>) {
        let mut states = Vec::new();
        let plain = crate::normalize::normalize(text);
        let tokens = features::tokenize(&plain.text);
        let normalized = self.engine.analyze(&plain.text, &tokens, bias, true, Some(&mut states));
        let mut out = String::new();
        let has_tags = text.contains("[X");
        let mut assignments = Vec::new();
        let mut cursor = 0;

        // Collect detected ID spans on normalized coordinates so adjacent IDs can corroborate
        // PERSON/ORG mentions even when phrased without an explicit "badge"/"staff" keyword.
        let id_spans: Vec<(usize, usize)> =
            normalized.iter().filter(|s| s.label == "ID").map(|s| (s.start, s.end)).collect();

        for s in &normalized {
            let (start, end) = plain.original(s.start, s.end);
            let span = Span { start, end, label: s.label };
            let raw = &text[span.start..span.end];
            let mut candidates = Vec::new();
            let (entity, score, ambiguous, linked) = if matches!(span.label, "PERSON" | "ORG") {
                let mut mention = Mention::new_at(
                    &plain.text,
                    &tokens,
                    &states,
                    s.start,
                    s.end,
                    s.label,
                    self.turn,
                    self.token_cursor,
                );
                // Attach an immediately adjacent detected ID span on the same line if no keyword badge was found.
                if mention.badge.is_none() {
                    if let Some(&(ia, ib)) = id_spans.iter().find(|&&(ia, ib)| {
                        (ia >= s.end && ia - s.end <= 24 && !plain.text[s.end..ia].contains('\n'))
                            || (s.start >= ib && s.start - ib <= 24 && !plain.text[ib..s.start].contains('\n'))
                    }) {
                        mention.set_badge_if_none(&plain.text[ia..ib]);
                    }
                }
                let known = self.candidates(&mention);
                candidates = known.iter().map(|c| c.id).collect();
                self.assign_among(known, mention)
            } else {
                // Contact channels do not establish ownership.
                let id = self.intern_channel(span.label, raw);
                (id, 0.0, false, false)
            };
            let replacement = if let Some(existing) = self.aliases.get(&entity).and_then(|m| m.get(raw)) {
                existing.clone()
            } else {
                let tag = loop {
                    self.serial += 1;
                    let tag = format!("[X{:x}-{entity}-{}]", self.seed, self.serial);
                    if !has_tags || !text.contains(&tag) {
                        self.pairs.push((tag.clone(), raw.to_owned()));
                        break tag;
                    }
                };
                self.aliases.entry(entity).or_default().insert(raw.to_owned(), tag.clone());
                tag
            };
            out.push_str(&text[cursor..span.start]);
            out.push_str(&replacement);
            cursor = span.end;
            assignments.push(Assignment { span, candidates, entity, score, ambiguous, linked, replacement });
        }
        out.push_str(&text[cursor..]);
        self.turn = self.turn.saturating_add(1);
        self.token_cursor = self.token_cursor.saturating_add(tokens.len() + 16);
        (out, assignments)
    }

    pub fn locale(&self) -> Locale {
        self.locale
    }

    pub fn set_pack(&mut self, pack: Option<crate::pack::Pack>) {
        self.pack = pack.map(Arc::new);
    }

    /// Attaches a pre-compiled shared pack without reparsing TOML or recompiling regexes.
    pub fn set_shared_pack(&mut self, pack: Option<Arc<crate::pack::Pack>>) {
        self.pack = pack;
    }

    fn prune_entity(&mut self, evicted_id: u64) {
        self.person_identities.remove(&evicted_id);
        self.entity_replacements.remove(&evicted_id);
        self.aliases.remove(&evicted_id);
    }

    fn intern_channel(&mut self, label: &'static str, value: &str) -> u64 {
        let key = (label, value.to_owned());
        if let Some(&id) = self.channels.get(&key) {
            return id;
        }
        if self.channels.len() >= MAX_CHANNELS {
            if let Some(oldest) = self.channels_order.pop_front() {
                if let Some(evicted_id) = self.channels.remove(&oldest) {
                    self.prune_entity(evicted_id);
                }
            }
        }
        self.next += 1;
        let id = self.next;
        self.channels.insert(key.clone(), id);
        self.channels_order.push_back(key);
        id
    }

    /// Detects PII, resolves person identities, and replaces every span with
    /// locale-aware synthetic stand-ins while preserving grammatical variants
    /// (full name, given name, honorific + surname, initials, casing).
    ///
    /// Reversible original-to-replacement pairs are recorded ONLY when `record_mappings`
    /// was enabled at session creation (`restore=True`).
    pub fn strip(&mut self, text: &str, bias: f32) -> StripOutput {
        let mut states = Vec::new();
        let plain = crate::normalize::normalize(text);
        let tokens = features::tokenize(&plain.text);
        let active_pack = self.pack.as_deref().or(self.engine.pack.as_ref());
        let normalized =
            self.engine.analyze_with_pack(&plain.text, &tokens, bias, true, Some(&mut states), active_pack);

        if normalized.is_empty() {
            self.turn = self.turn.saturating_add(1);
            self.token_cursor = self.token_cursor.saturating_add(tokens.len() + 16);
            return StripOutput {
                text: text.to_owned(),
                assignments: Vec::new(),
                warnings: Vec::new(),
                stats: StripStats::default(),
                new_mappings: Vec::new(),
            };
        }

        // Build `lower` and `Original` lazily only when a fresh synthetic surrogate is drawn.
        let lower_cell = std::cell::OnceCell::new();
        let original_cell = std::cell::OnceCell::new();
        let get_original = || -> &Original<'_> {
            original_cell.get_or_init(|| {
                let lower = lower_cell.get_or_init(|| text.to_lowercase());
                Original::new(lower)
            })
        };
        let evictions_before = self.evictions;

        let id_spans: Vec<(usize, usize)> =
            normalized.iter().filter(|s| s.label == "ID").map(|s| (s.start, s.end)).collect();

        let mut out = String::with_capacity(text.len());
        let mut assignments = Vec::with_capacity(normalized.len());
        let mut warnings = Vec::new();
        let mut new_mappings = Vec::new();
        let mut unique_entities = HashSet::new();
        let mut linked_mentions = 0usize;
        let mut ambiguous_mentions = 0usize;
        let mut cursor = 0;

        for s in &normalized {
            let (start, end) = plain.original(s.start, s.end);
            let span = Span { start, end, label: s.label };
            let raw = &text[span.start..span.end];
            let norm_raw = &plain.text[s.start..s.end];
            let mut candidates = Vec::new();

            let (entity, score, ambiguous, linked) = if matches!(span.label, "PERSON" | "ORG") {
                let mut mention = Mention::new_at(
                    &plain.text,
                    &tokens,
                    &states,
                    s.start,
                    s.end,
                    s.label,
                    self.turn,
                    self.token_cursor,
                );
                if mention.badge.is_none() {
                    if let Some(&(ia, ib)) = id_spans.iter().find(|&&(ia, ib)| {
                        (ia >= s.end && ia - s.end <= 24 && !plain.text[s.end..ia].contains('\n'))
                            || (s.start >= ib && s.start - ib <= 24 && !plain.text[ib..s.start].contains('\n'))
                    }) {
                        mention.set_badge_if_none(&plain.text[ia..ib]);
                    }
                }
                let known = self.candidates(&mention);
                candidates = known.iter().map(|c| c.id).collect();
                self.assign_among(known, mention)
            } else {
                let id = self.intern_channel(span.label, norm_raw);
                (id, 0.0, false, false)
            };

            let replacement =
                if let Some(existing) = self.entity_replacements.get(&entity).and_then(|m| m.get(norm_raw)) {
                    existing.clone()
                } else if span.label == "PERSON" && !norm_raw.chars().any(char::is_numeric) {
                    let preceded_by_honorific = left_adjacent_honorific(&plain.text, s.start).is_some();
                    self.replace_person_entity(entity, norm_raw, get_original(), !ambiguous, preceded_by_honorific)
                } else {
                    let synth = self.surrogates.replace(span.label, norm_raw, get_original());
                    if !ambiguous {
                        self.entity_replacements.entry(entity).or_default().insert(norm_raw.to_owned(), synth.clone());
                    }
                    synth
                };

            if self.record_mappings {
                let pair = (replacement.clone(), raw.to_owned());
                if self.seen_pairs.insert(pair.clone()) {
                    self.pairs.push(pair.clone());
                    new_mappings.push(pair);
                }
            }

            unique_entities.insert(entity);
            if linked {
                linked_mentions += 1;
            }
            if ambiguous {
                ambiguous_mentions += 1;
                warnings.push(format!(
                    "Ambiguous {} identity at span {}..{} (entity {}): assigned provisional replacement; review recommended.",
                    span.label, span.start, span.end, entity
                ));
            }

            out.push_str(&text[cursor..span.start]);
            out.push_str(&replacement);
            cursor = span.end;
            assignments.push(Assignment { span, candidates, entity, score, ambiguous, linked, replacement });
        }

        out.push_str(&text[cursor..]);
        self.turn = self.turn.saturating_add(1);
        self.token_cursor = self.token_cursor.saturating_add(tokens.len() + 16);

        if self.evictions > evictions_before {
            warnings.push(format!(
                "Identity cluster memory reached its {MAX_CLUSTERS}-entity bound; older low-frequency entities were evicted."
            ));
        }

        let stats = StripStats {
            spans_detected: assignments.len(),
            entities_assigned: unique_entities.len(),
            linked_mentions,
            ambiguous_mentions,
        };

        StripOutput { text: out, assignments, warnings, stats, new_mappings }
    }

    fn replace_person_entity(
        &mut self,
        entity: u64,
        raw: &str,
        original: &Original,
        cache_entity: bool,
        preceded_by_honorific: bool,
    ) -> String {
        if cache_entity {
            if let Some(existing) = self.entity_replacements.get(&entity).and_then(|m| m.get(raw)) {
                return existing.clone();
            }
        }

        let words: Vec<String> = raw
            .split(|c: char| !c.is_alphabetic())
            .filter(|w| !w.is_empty())
            .map(fold_lower)
            .filter(|w| !is_honorific(w) && parse_generation(w).is_none())
            .collect();
        let avoid_first = words.first().map(String::as_str).unwrap_or("");
        let avoid_last = words.last().map(String::as_str).unwrap_or("");

        if !cache_entity {
            // Provisional ambiguous entity is not stored in `clusters`, so never retain it in maps.
            let (first, last) = self.surrogates.next_person_identity(avoid_first, avoid_last, original);
            let mut ephemeral = PersonAlias { first, last, orig_first: None, orig_last: None };
            return format_person_variant(raw, &mut ephemeral, &mut self.surrogates, original, preceded_by_honorific);
        }

        let alias = self.person_identities.entry(entity).or_insert_with(|| {
            let (first, last) = self.surrogates.next_person_identity(avoid_first, avoid_last, original);
            PersonAlias { first, last, orig_first: None, orig_last: None }
        });

        let formatted = format_person_variant(raw, alias, &mut self.surrogates, original, preceded_by_honorific);
        self.entity_replacements.entry(entity).or_default().insert(raw.to_owned(), formatted.clone());
        formatted
    }
}

/// Renders a synthetic person replacement that matches the grammatical shape of `raw`:
/// full name (`Priya Nair` -> `Ananya Menon`), given name (`Priya` -> `Ananya`),
/// honorific + surname (`Ms. Nair` -> `Ms. Menon`), initial + surname (`P. Nair` -> `A. Menon`),
/// and casing (`PRIYA` -> `ANANYA`).
fn format_person_variant(
    raw: &str,
    alias: &mut PersonAlias,
    surrogates: &mut Surrogates,
    original: &Original,
    preceded_by_honorific: bool,
) -> String {
    let pieces: Vec<(&str, &str)> = raw
        .split_inclusive(|c: char| !c.is_alphabetic())
        .map(|piece| {
            let word = piece.trim_end_matches(|c: char| !c.is_alphabetic());
            (word, &piece[word.len()..])
        })
        .collect();

    let mut has_honorific = preceded_by_honorific;
    let mut core_indices = Vec::new();
    for (idx, (word, _)) in pieces.iter().enumerate() {
        if word.is_empty() {
            continue;
        }
        let folded = fold_lower(word);
        if is_honorific(&folded) {
            has_honorific = true;
        } else if parse_generation(&folded).is_none() {
            core_indices.push(idx);
        }
    }

    if core_indices.is_empty() {
        return alias.first.clone();
    }

    let mut out = String::with_capacity(raw.len() + 8);
    let last_core = *core_indices.last().unwrap();
    let first_core = core_indices[0];

    for (idx, (word, sep)) in pieces.iter().enumerate() {
        if word.is_empty() || !core_indices.contains(&idx) {
            out.push_str(word);
            out.push_str(sep);
            continue;
        }

        let folded = fold_lower(word);
        let synth = if core_indices.len() == 1 {
            let use_last = alias.orig_last.as_deref() == Some(folded.as_str())
                || (alias.orig_first.as_deref() != Some(folded.as_str()) && has_honorific);
            if use_last {
                if alias.orig_last.is_none() && folded.chars().count() > 1 {
                    alias.orig_last = Some(folded.clone());
                }
                surrogates.register_name_part(&folded, &alias.last);
                in_case_of(word, &alias.last)
            } else {
                if alias.orig_first.is_none() && folded.chars().count() > 1 {
                    alias.orig_first = Some(folded.clone());
                }
                surrogates.register_name_part(&folded, &alias.first);
                in_case_of(word, &alias.first)
            }
        } else if idx == first_core {
            if word.chars().count() == 1 {
                let init: String = alias.first.chars().take(1).collect();
                in_case_of(word, &init)
            } else {
                if alias.orig_first.is_none() {
                    alias.orig_first = Some(folded.clone());
                }
                surrogates.register_name_part(&folded, &alias.first);
                in_case_of(word, &alias.first)
            }
        } else if idx == last_core {
            if word.chars().count() == 1 {
                let init: String = alias.last.chars().take(1).collect();
                in_case_of(word, &init)
            } else {
                if alias.orig_last.is_none() {
                    alias.orig_last = Some(folded.clone());
                }
                surrogates.register_name_part(&folded, &alias.last);
                in_case_of(word, &alias.last)
            }
        } else if word.chars().count() == 1 {
            // Replace single-letter middle initial with a synthetic initial.
            let init: String = alias.last.chars().take(1).collect();
            in_case_of(word, &init)
        } else {
            let (mid, _) = surrogates.next_person_identity(&folded, "", original);
            surrogates.register_name_part(&folded, &mid);
            in_case_of(word, &mid)
        };

        out.push_str(&synth);
        out.push_str(sep);
    }

    out
}
