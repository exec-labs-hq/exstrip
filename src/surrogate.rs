//! Replaces PII with realistic stand-ins instead of "[REDACTED]".
//! A value maps to the same stand-in everywhere in one document, so "Priya Nair",
//! "Priya" and "priya.nair@..." still read as one person after scrubbing.
//!
//! Privacy rule: a stand-in is drawn from a random stream and is NEVER computed from the
//! real value. Deriving it from the value (for example by hashing) would let anyone with
//! this code brute-force an SSN or a phone number back from its stand-in.
//!
//! Restore rule: two values never share a stand-in, and a stand-in is never something the text
//! already says. `restore` can then tell exactly which real value each one stands for.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::OnceLock;

use crate::joins_words;
use crate::locale::Locale;
use crate::rules::luhn_ok;

/// How often a random stand-in may clash before a numbered tag is used instead.
const DRAWS: usize = 100;

/// Stand-in names: easy to read, from many places, and none of them an ordinary English word,
/// so `restore` cannot mistake the assistant's own words for a person.
const FIRST: &str = "
    Aarav Abena Abigail Adaeze Adebayo Aditya Adrian Ahmed Aisha Akash Akira Alan Albert Alejandra Alejandro Alice
    Amanda Amara Amira Amit Ananya Anders Andrea Andreas Andrew Angela Anil Anita Anjali Anna Anthony Arjun Arthur
    Arun Asha Ashok Astrid Barbara Benjamin Bjorn Brandon Brenda Brian Bruce Bryan Carlos Carmen Caroline
    Catherine Charles Cheryl Chiamaka Chidi Chinedu Christine Christopher Claire Colin Daniel Danielle Darren
    David Deborah Deepak Deepika Dennis Diana Diane Diego Divya Dmitri Donald Donna Dorothy Douglas Dylan Edward
    Eileen Elaine Eleanor Elena Elina Elizabeth Ellen Emeka Emily Emma Eric Esteban Evan Fatima Felix Fernando
    Fiona Folake Francesca Francisco Franz Frederick Gabriel Gabriela Gareth Gaurav Geeta Gemma Geoffrey Gerald
    Gillian Giovanni Giulia Gordon Graham Gregory Greta Hannah Hans Harish Harold Haruka Haruto Hassan Helen
    Henrik Henry Hiroshi Howard Ibrahim Ifeoma Ingrid Irene Isabel Isha Ivan Jacob Jacqueline James Janet Janice
    Jason Javier Jeffrey Jennifer Jeremy Jessica Jiahui Jing Jiwoo Joanna John Jonathan Jorge Joseph Joshua Juan
    Judith Julia Julie Justin Karen Karim Katarina Katherine Kathleen Kavita Keiko Keith Kenji Kenneth Kevin
    Kimberly Kiran Klaus Kofi Krishna Kwame Kyle Lakshmi Lars Laura Lauren Lawrence Layla Leah Leila Leonard
    Leslie Linda Linh Lisa Louis Louise Lucas Lucia Lucy Lukas Magda Manish Manuel Marek Margaret Maria Mariam
    Mariana Marie Marilyn Martha Martin Mateo Matteo Matthew Maureen Meena Megan Mehmet Melanie Melissa Michael
    Michelle Miguel Mikhail Minh Minjun Mohan Molly Mustafa Nadia Nancy Naoki Naomi Natalie Natasha Nathan Neha
    Ngozi Nicholas Nicola Nicole Nigel Nikhil Nikolai Nisha Njeri Nkosana Noah Olga Oliver Olivia Olumide Omar
    Pablo Pamela Patricia Patrick Paul Paula Pedro Peter Philip Piotr Pooja Prakash Pranav Preeti Priya Rachel
    Rafael Rahul Rajesh Rakesh Ralph Ramesh Rania Ravi Raymond Rebecca Reza Ricardo Richard Ritu Robert Rohan
    Rohit Ronald Russell Ruth Ryan Sakura Salma Samantha Samir Samuel Sandra Sanjay Sarah Scott Sean Seojun
    Shannon Sharon Shirley Shreya Simon Sipho Sneha Sofia Sophie Stacey Stanley Stefan Stephanie Stephen Steven
    Stuart Sunil Sunita Suresh Susan Suzanne Svetlana Swati Takeshi Tanvi Tariq Teresa Thabo Thandiwe Thanh
    Theresa Thomas Tiffany Timothy Tomas Tracey Trevor Tunde Valentina Valerie Vanessa Varun Victor Victoria Vijay
    Vikram Vincent Vivek Walter Wanjiru Wayne Wendy William Xiaoming Ximena Xinyi Yasmin Yichen Yuki Yumi Yusuf
    Yvonne Zachary Zainab Zanele Zihan Zofia";
const LAST: &str = "
    Abbas Abubakar Adeleke Adeyemi Agarwal Ahmadi Alvarez Anderson Andersson Bailey Balogun Banerjee Bansal Barnes
    Bauer Bennett Bhat Bianchi Byrne Campbell Castillo Castro Celik Chatterjee Chauhan Chen Cheng Choi Chopra
    Clark Collins Cooper Costa Cruz Danjuma Davies Davis Dawson Delgado Demir Desai Diaz Dlamini Douglas Doyle
    Dubois Durand Edwards Ellis Evans Fernandez Ferrari Ferreira Fischer Fletcher Flores Fraser Gallagher Garcia
    Gibson Gomez Gonzalez Graham Gupta Gutierrez Haddad Hakimi Hamdan Hansen Harris Harrison Hayes Henderson
    Hernandez Hoang Hoffmann Holmes Howard Huang Hughes Hussain Ibekwe Ivanov Iyer Jackson Jansen Jenkins Jensen
    Jeong Jimenez Johansson Johnson Jones Joshi Kamau Kang Kapoor Kaya Kelly Kennedy Khalil Khan Kobayashi Kovacs
    Kowalski Kulkarni Kumar Larsson Lawson Lefebvre Lehmann Leroy Liang Lindberg Lopez MacDonald Mackenzie Mansour
    Martinez Mehta Mendoza Menon Mensah Mishra Mitchell Mokoena Morales Moreau Moreno Morgan Morris Mukherjee
    Muller Murphy Murray Mutua Mwangi Naidu Nair Nakamura Nasser Ndlovu Nelson Nguyen Nielsen Novak Nowak Nwosu
    Okafor Okeke Okonkwo Okoro Oliveira Ortiz Otieno Owusu Palmer Parker Patel Patterson Pereira Perez Perry
    Peterson Petrov Pham Phillips Pillai Popescu Quinn Rahman Ramirez Ramos Reddy Reyes Reynolds Ricci Richardson
    Rivera Roberts Robertson Robinson Rodriguez Rogers Romero Rossi Ruiz Russo Russell Salazar Saleh Sanchez
    Sanders Santos Saxena Schmidt Schneider Schulz Shah Sharma Siddiqui Silva Simmons Simpson Singh Sinha Sithole
    Smirnov Smith Sokolov Souza Srinivasan Stevens Stewart Subramanian Sullivan Suzuki Takahashi Tanaka Thompson
    Thomson Torres Tran Turner Vargas Vasquez Verma Virtanen Wagner Wallace Wang Watanabe Watson Weber Williams
    Wilson Wright Yamamoto Yang Yilmaz Zhang Zhao Zhou Zielinski";

fn name_pool(first: bool) -> &'static [&'static str] {
    static POOLS: OnceLock<[Vec<&'static str>; 2]> = OnceLock::new();
    &POOLS.get_or_init(|| [FIRST, LAST].map(|list| list.split_whitespace().collect()))[usize::from(!first)]
}

/// "PRIYA" gets "MARIA" and "priya" gets "maria", so `restore` puts each spelling back.
pub(crate) fn in_case_of(real: &str, stand_in: &str) -> String {
    let upper = real.chars().any(char::is_uppercase);
    let lower = real.chars().any(char::is_lowercase);
    if lower && !upper {
        stand_in.to_lowercase()
    } else if upper && !lower && real.chars().count() > 1 {
        stand_in.to_uppercase()
    } else {
        stand_in.to_string()
    }
}

const PLACES: &[&str] = &[
    "Maple", "Harbor", "Juniper", "Station", "Orchard", "Granite", "Willow", "Meadow", "Cedar", "Lantern", "Foxglove",
    "Quarry",
];
const STREETS: &[&str] = &["Street", "Road", "Avenue", "Lane", "Court", "Way"];
const MAIL: &[&str] = &["post", "mail", "inbox", "letters", "box", "relay"];

/// The text being scrubbed: no stand-in may be something it already says.
pub struct Original<'a> {
    lower: &'a str,
    /// Runs of letters and digits.
    words: HashSet<&'a str>,
    /// Runs that may also hold dots, such as "10.1.2.3" or "acme.example".
    dotted: HashSet<&'a str>,
}

impl<'a> Original<'a> {
    /// `lower` is the whole text in lower case.
    pub fn new(lower: &'a str) -> Self {
        // The same word boundaries as `restore`, so the two cannot disagree.
        let words = lower.split(|c: char| !joins_words(c)).collect();
        let dotted = lower.split(|c: char| !(joins_words(c) || c == '.')).map(|w| w.trim_matches('.')).collect();
        Original { lower, words, dotted }
    }

    fn says(&self, stand_in: &str) -> bool {
        if stand_in.chars().all(joins_words) {
            return self.words.contains(stand_in);
        }
        // Search the whole text only if every part occurs on its own; that is rare, so this
        // stays fast on long logs full of addresses.
        stand_in
            .split(|c: char| !(joins_words(c) || c == '.'))
            .map(|w| w.trim_matches('.'))
            .all(|w| w.is_empty() || self.dotted.contains(w))
            && self.lower.contains(stand_in)
    }
}

/// Upper-case prefixes that name a kind of ID. Any other letters may be somebody's name.
const KIND_PREFIXES: &[&str] = &["ACCT", "CUST", "EMP", "ID", "REF", "USER"];

pub struct Surrogates {
    /// State of a SplitMix64 generator. It advances per draw.
    state: u64,
    /// Selected locale pool for synthetic name generation.
    locale: Locale,
    /// Optional per-map FIFO cap for long-lived non-reversible sessions (O(1) bounded memory).
    max_cache: Option<usize>,
    /// Lower-cased real name part -> stand-in.
    names: HashMap<String, String>,
    names_order: VecDeque<String>,
    /// (label, real value) -> stand-in, for whole values.
    values: HashMap<(&'static str, String), String>,
    values_order: VecDeque<(&'static str, String)>,
    /// Every stand-in given out, in lower case.
    used: HashSet<String>,
    used_order: VecDeque<String>,
    /// The last number used in a tag such as "[SECRET_3]".
    tags: u64,
}

impl Surrogates {
    pub fn new(seed: u64) -> Self {
        Self::with_locale(seed, Locale::Default)
    }

    pub fn with_locale(seed: u64, locale: Locale) -> Self {
        Surrogates {
            state: seed,
            locale,
            max_cache: None,
            names: HashMap::new(),
            names_order: VecDeque::new(),
            values: HashMap::new(),
            values_order: VecDeque::new(),
            used: HashSet::new(),
            used_order: VecDeque::new(),
            tags: 0,
        }
    }

    /// Creates a bounded-memory surrogate generator for long-lived sessions with `record_mappings=false`.
    pub fn with_locale_bounded(seed: u64, locale: Locale, max_cache: usize) -> Self {
        let mut s = Self::with_locale(seed, locale);
        s.max_cache = Some(max_cache.max(1));
        s
    }

    fn insert_name(&mut self, key: String, synthetic: String) {
        if self.names.contains_key(&key) {
            return;
        }
        if let Some(cap) = self.max_cache {
            while self.names.len() >= cap {
                if let Some(oldest) = self.names_order.pop_front() {
                    self.names.remove(&oldest);
                } else {
                    break;
                }
            }
            self.names_order.push_back(key.clone());
        }
        self.names.insert(key, synthetic);
    }

    fn insert_value(&mut self, key: (&'static str, String), synthetic: String) {
        if let Some(cap) = self.max_cache {
            while self.values.len() >= cap {
                if let Some(oldest) = self.values_order.pop_front() {
                    self.values.remove(&oldest);
                } else {
                    break;
                }
            }
            self.values_order.push_back(key.clone());
        }
        self.values.insert(key, synthetic);
    }

    fn locale_pool(&self, first: bool) -> &'static [&'static str] {
        match self.locale.pools() {
            Some((f, l)) => {
                if first {
                    f
                } else {
                    l
                }
            }
            None => name_pool(first),
        }
    }

    /// Allocates a fresh, collision-free `(first, last)` synthetic identity from the active locale pool.
    pub fn next_person_identity(
        &mut self,
        avoid_first: &str,
        avoid_last: &str,
        original: &Original,
    ) -> (String, String) {
        let first = self.new_name(true, avoid_first, original);
        let last = self.new_name(false, avoid_last, original);
        (first, last)
    }

    /// Registers a mapping from an original lower-cased name part to its synthetic stand-in
    /// so related email addresses can reuse the same synthetic identity.
    pub fn register_name_part(&mut self, orig_lower: &str, synthetic: &str) {
        if orig_lower.chars().count() > 1 {
            self.insert_name(orig_lower.to_string(), synthetic.to_string());
        }
    }

    fn random(&mut self, below: usize) -> usize {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        ((z ^ (z >> 31)) % below as u64) as usize
    }

    fn pick(&mut self, list: &[&'static str]) -> &'static str {
        list[self.random(list.len())]
    }

    /// Reserves `candidate` unless it is taken or the text already says it.
    fn claim(&mut self, candidate: &str, original: &Original) -> bool {
        let lower = candidate.to_lowercase();
        if original.says(&lower) || self.used.contains(&lower) {
            return false;
        }
        if let Some(cap) = self.max_cache {
            let used_cap = cap.saturating_mul(2);
            while self.used.len() >= used_cap {
                if let Some(oldest) = self.used_order.pop_front() {
                    self.used.remove(&oldest);
                } else {
                    break;
                }
            }
            self.used_order.push_back(lower.clone());
        }
        self.used.insert(lower)
    }

    /// A numbered placeholder such as "[SECRET_1]": obviously fake, and always unique.
    fn tag(&mut self, label: &str, original: &Original) -> String {
        loop {
            self.tags += 1;
            let tag = format!("[{label}_{}]", self.tags);
            if self.claim(&tag, original) {
                return tag;
            }
        }
    }

    /// The first draw that can be claimed. If the look-alikes run out (a one-digit ID has
    /// only nine), a numbered tag stands in.
    fn unused(
        &mut self,
        label: &str,
        original: &Original,
        mut draw: impl FnMut(&mut Self) -> Option<String>,
    ) -> String {
        for _ in 0..DRAWS {
            if let Some(candidate) = draw(self) {
                if self.claim(&candidate, original) {
                    return candidate;
                }
            }
        }
        self.tag(label, original)
    }

    /// A pool name that does not give away `real` ("Priyanka" for "Priya" would).
    fn new_name(&mut self, first: bool, real: &str, original: &Original) -> String {
        let pool = self.locale_pool(first);
        self.unused("PERSON", original, |s| {
            let name = s.pick(pool);
            let lower = name.to_lowercase();
            (real.is_empty() || !(lower.contains(real) || real.contains(&lower))).then(|| name.to_string())
        })
    }

    /// Call for every person before rewriting, so that emails can reuse the same stand-ins.
    pub fn learn_name(&mut self, full_name: &str, original: &Original) {
        let parts = full_name.split(|c: char| !c.is_alphabetic()).filter(|p| p.chars().count() > 1);
        for (i, part) in parts.enumerate() {
            let key = part.to_lowercase();
            if !self.names.contains_key(&key) {
                let new = self.new_name(i == 0, &key, original);
                self.insert_name(key, new);
            }
        }
    }

    /// Swaps each letter run that is a known name part; keeps punctuation and casing style.
    fn person(&mut self, name: &str, original: &Original) -> String {
        let mut out = String::new();
        let mut swapped = false;
        for piece in name.split_inclusive(|c: char| !c.is_alphabetic()) {
            let word = piece.trim_end_matches(|c: char| !c.is_alphabetic());
            match self.names.get(&word.to_lowercase()) {
                Some(new) => {
                    out.push_str(&in_case_of(word, new));
                    swapped = true;
                }
                None => out.push_str(word), // single initials such as the "J." in "J. Smith"
            }
            out.push_str(&piece[word.len()..]);
        }
        // Only initials (or a one-character name): swap the whole span instead.
        if !swapped {
            return self.whole("PERSON", name, original);
        }
        out
    }

    fn email(&mut self, address: &str, original: &Original) -> String {
        let local = address.split(['@', '<', '[', '(', '{', ' ']).next().unwrap_or(address);
        // Reuse the owner's stand-in name when the address contains it ("priya.nair@").
        let owners: Vec<&str> = local
            .split(|c: char| !c.is_alphabetic())
            .filter_map(|part| self.names.get(&part.to_lowercase()).map(String::as_str))
            .collect();
        let owners = owners.join(".");
        let first_pool = self.locale_pool(true);
        let last_pool = self.locale_pool(false);
        self.unused("EMAIL", original, |s| {
            // An address with no known owner gets two pool names of its own.
            let user = match owners.as_str() {
                "" => format!("{}.{}", s.pick(first_pool), s.pick(last_pool)),
                known => known.to_string(),
            };
            // ".example" is reserved, so a stand-in can never reach a real mailbox.
            let domain = format!("{}{}", s.pick(PLACES), s.pick(MAIL));
            Some(format!("{user}@{domain}.example").to_lowercase())
        })
    }

    /// Public-looking IPv4 address with valid octets.
    fn ipv4(&mut self) -> String {
        let first = 11 + self.random(89);
        format!("{first}.{}.{}.{}", self.random(256), self.random(256), 1 + self.random(254))
    }

    /// New digits and letters, same length and separators. Only a short upper-case prefix
    /// such as "ACCT-" or "GB" is kept, because it names the kind of ID and not the person.
    fn scramble(&mut self, value: &str) -> String {
        let prefix = value.chars().take_while(char::is_ascii_uppercase).count();
        let prefix = if KIND_PREFIXES.contains(&&value[..prefix]) { prefix } else { 0 };
        let mut out: Vec<char> = Vec::new();
        for (i, c) in value.chars().enumerate() {
            let range = match c {
                _ if i < prefix => None,
                c if c.is_numeric() => Some((b'0', 10)),
                c if c.is_uppercase() => Some((b'A', 26)),
                c if c.is_alphabetic() => Some((b'a', 26)),
                _ => None,
            };
            out.push(match range {
                Some((base, size)) => char::from(base + self.random(size) as u8),
                None => c,
            });
        }
        // A real card number stays checksum-valid, so downstream data keeps the same format.
        let card_like = value.chars().filter(char::is_ascii_digit).count() >= 13;
        if card_like && luhn_ok(value) {
            if let Some(last) = out.iter().rposition(char::is_ascii_digit) {
                for d in '0'..='9' {
                    out[last] = d;
                    if luhn_ok(&out.iter().collect::<String>()) {
                        break;
                    }
                }
            }
        }
        out.into_iter().collect()
    }

    pub fn replace(&mut self, label: &'static str, value: &str, original: &Original) -> String {
        if label == "PERSON" && !value.chars().any(char::is_numeric) {
            return self.person(value, original);
        }
        let stand_in = self.whole(label, value, original);
        // Cache one synthetic mailbox, but preserve uppercase domain variants
        // so restore can distinguish copies of an address in the same record.
        if label == "EMAIL" {
            if let (Some((_, domain)), Some((user, host))) = (value.rsplit_once('@'), stand_in.rsplit_once('@')) {
                return format!("{user}@{}", in_case_of(domain, host));
            }
        }
        stand_in
    }

    /// One stand-in for the whole value, the same every time the value occurs.
    fn whole(&mut self, label: &'static str, value: &str, original: &Original) -> String {
        // An email address means the same in any case; anything else must match exactly.
        let key = (label, if label == "EMAIL" { value.to_lowercase() } else { value.to_string() });
        if let Some(known) = self.values.get(&key) {
            return known.clone();
        }
        let new = match label {
            "PERSON" => self.new_name(true, "", original),
            "EMAIL" => self.email(value, original),
            // A scrambled key could pass for a real one; a tag cannot.
            "URL" | "SECRET" | "HEALTH" | "LOCATION" | "DATE" | "IPV6" | "MAC" => self.tag(label, original),
            "HANDLE" => self.unused(label, original, |s| Some(format!("@user{}", 1000 + s.random(90_000)))),
            "PHONE" if value.starts_with('+') => self.unused(label, original, |s| {
                // Keep explicit dialing prefixes, including compact Indian numbers.
                let digits = value[1..].bytes().take_while(u8::is_ascii_digit).count();
                let keep = match digits {
                    1..=3 => 1 + digits,
                    _ if value.starts_with("+91") => 3,
                    _ if value.starts_with("+1") => 2,
                    _ => 1,
                };
                Some(format!("{}{}", &value[..keep], s.scramble(&value[keep..])))
            }),
            "ADDRESS" => self.unused(label, original, |s| {
                Some(format!("{} {} {}", 12 + s.random(900), s.pick(PLACES), s.pick(STREETS)))
            }),
            _ if value.parse::<std::net::Ipv4Addr>().is_ok() => self.unused(label, original, |s| Some(s.ipv4())),
            // A handle such as "amir.h" is mostly a name; do not keep any of its shape.
            _ if !value.chars().any(|c| c.is_ascii_digit()) => {
                self.unused(label, original, |s| Some(format!("user{}", 1000 + s.random(90_000))))
            }
            _ => self.unused(label, original, |s| Some(s.scramble(value))),
        };
        self.insert_value(key, new.clone());
        new
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nothing() -> Original<'static> {
        Original::new("")
    }

    #[test]
    fn one_person_stays_one_person() {
        let mut s = Surrogates::new(7);
        s.learn_name("Priya Nair", &nothing());
        let full = s.replace("PERSON", "Priya Nair", &nothing());
        let first = s.replace("PERSON", "Priya", &nothing());
        assert!(full.starts_with(&first) && !full.contains("Priya"));
        assert_eq!(s.replace("PERSON", "PRIYA", &nothing()), first.to_uppercase());
        assert!(s.replace("EMAIL", "priya.nair@acme.in", &nothing()).starts_with(&first.to_lowercase()));
    }

    #[test]
    fn different_values_never_share_a_stand_in() {
        let mut s = Surrogates::new(11);
        let letters = |n: usize| [n / 676, n / 26 % 26, n % 26].map(|d| char::from(b'a' + d as u8));
        let names: Vec<String> = (0..2_000).map(|n| format!("Qx{}", String::from_iter(letters(n)))).collect();
        names.iter().for_each(|n| s.learn_name(n, &nothing()));
        let stand_ins: HashSet<String> = names.iter().map(|n| s.replace("PERSON", n, &nothing())).collect();
        assert_eq!(stand_ins.len(), names.len());
    }

    #[test]
    fn a_stand_in_is_never_something_the_text_already_says() {
        // Every one-digit scramble is in the text, so the nine IDs get tags instead.
        let original = Original::new("0 1 2 3 4 5 6 7 8 9");
        let mut s = Surrogates::new(2);
        let ids: HashSet<String> = (1..10).map(|d| s.replace("ID", &d.to_string(), &original)).collect();
        assert!(ids.len() == 9 && ids.iter().all(|id| id.starts_with("[ID_")), "{ids:?}");
        let original = Original::new("您好sofia先生 met 12 maple street");
        assert!(!s.claim("Sofia", &original) && !s.claim("12 Maple Street", &original));
        assert!(s.claim("Sofiya", &original));
    }

    #[test]
    fn secrets_get_numbered_tags() {
        let mut s = Surrogates::new(5);
        let original = Original::new("keys sk-aaa and sk-aaa! also [secret_1]");
        assert_eq!(s.replace("SECRET", "sk-aaa", &original), "[SECRET_2]");
        assert_eq!(s.replace("SECRET", "sk-AAA", &original), "[SECRET_3]");
        assert_eq!(s.replace("SECRET", "sk-aaa", &original), "[SECRET_2]");
    }

    #[test]
    fn the_name_pool_holds_distinct_readable_names() {
        for first in [true, false] {
            let pool = name_pool(first);
            assert_eq!(pool.iter().collect::<HashSet<_>>().len(), pool.len());
            assert!(pool.iter().all(|n| n.len() >= 4 && n.chars().all(|c| c.is_ascii_alphabetic())));
            assert!(pool.iter().all(|n| !PLACES.contains(n) && !STREETS.contains(n)));
        }
    }

    #[test]
    fn stand_ins_reveal_nothing_about_the_real_value() {
        let of = |value| Surrogates::new(3).replace("ID", value, &nothing());
        // Two different numbers give the same stand-in, so it cannot be reversed.
        assert_eq!(of("524-71-9930"), of("101-22-3456"));
    }

    #[test]
    fn identifiers_keep_their_format_but_not_their_content() {
        let mut s = Surrogates::new(1);
        let account = s.replace("ID", "ACCT-48291", &nothing());
        assert!(account.starts_with("ACCT-") && account.len() == 10 && account != "ACCT-48291");
        assert_eq!(account, s.replace("ID", "ACCT-48291", &nothing()));
        assert!(!s.replace("ID", "jmorales_88", &nothing()).contains("morales"));
        assert!(luhn_ok(&s.replace("ID", "4111 1111 1111 1111", &nothing())));
        assert!(s.replace("ID", "203.45.117.9", &nothing()).parse::<std::net::Ipv4Addr>().is_ok());
    }
}
