//! Versioned locale alias packs for synthetic PII replacement.
//!
//! Each locale provides curated first and last name pools embedded at compile time
//! so native and WebAssembly builds require zero filesystem or network access.

use std::str::FromStr;
use std::sync::OnceLock;

const EN_IN_FIRST: &str = include_str!("../model/locales/en_IN/first_names.txt");
const EN_IN_LAST: &str = include_str!("../model/locales/en_IN/last_names.txt");
const EN_US_FIRST: &str = include_str!("../model/locales/en_US/first_names.txt");
const EN_US_LAST: &str = include_str!("../model/locales/en_US/last_names.txt");
const EN_GB_FIRST: &str = include_str!("../model/locales/en_GB/first_names.txt");
const EN_GB_LAST: &str = include_str!("../model/locales/en_GB/last_names.txt");
const FR_FR_FIRST: &str = include_str!("../model/locales/fr_FR/first_names.txt");
const FR_FR_LAST: &str = include_str!("../model/locales/fr_FR/last_names.txt");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Locale {
    /// International mixed pool (backward-compatible default).
    Default,
    /// Indian English (`en_IN`).
    EnIn,
    /// US English (`en_US`).
    #[default]
    EnUs,
    /// UK English (`en_GB`).
    EnGb,
    /// French (`fr_FR`).
    FrFr,
}

impl Locale {
    pub const ALL: &'static [Locale] = &[Locale::EnIn, Locale::EnUs, Locale::EnGb, Locale::FrFr];

    pub fn code(self) -> &'static str {
        match self {
            Locale::Default => "default",
            Locale::EnIn => "en_IN",
            Locale::EnUs => "en_US",
            Locale::EnGb => "en_GB",
            Locale::FrFr => "fr_FR",
        }
    }

    /// Returns `(first_names, last_names)` for this locale, or `None` for `Locale::Default`
    /// (which falls back to the built-in international surrogate pool).
    pub fn pools(self) -> Option<(&'static [&'static str], &'static [&'static str])> {
        static EN_IN: OnceLock<(Vec<&'static str>, Vec<&'static str>)> = OnceLock::new();
        static EN_US: OnceLock<(Vec<&'static str>, Vec<&'static str>)> = OnceLock::new();
        static EN_GB: OnceLock<(Vec<&'static str>, Vec<&'static str>)> = OnceLock::new();
        static FR_FR: OnceLock<(Vec<&'static str>, Vec<&'static str>)> = OnceLock::new();

        let load = |cell: &'static OnceLock<(Vec<&'static str>, Vec<&'static str>)>,
                    f: &'static str,
                    l: &'static str| {
            let (first, last) = cell.get_or_init(|| (f.split_whitespace().collect(), l.split_whitespace().collect()));
            (first.as_slice(), last.as_slice())
        };

        match self {
            Locale::Default => None,
            Locale::EnIn => Some(load(&EN_IN, EN_IN_FIRST, EN_IN_LAST)),
            Locale::EnUs => Some(load(&EN_US, EN_US_FIRST, EN_US_LAST)),
            Locale::EnGb => Some(load(&EN_GB, EN_GB_FIRST, EN_GB_LAST)),
            Locale::FrFr => Some(load(&FR_FR, FR_FR_FIRST, FR_FR_LAST)),
        }
    }
}

impl FromStr for Locale {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().replace('-', "_").to_ascii_lowercase().as_str() {
            "default" | "intl" => Ok(Locale::Default),
            "en_in" => Ok(Locale::EnIn),
            "en_us" | "en" => Ok(Locale::EnUs),
            "en_gb" | "en_uk" => Ok(Locale::EnGb),
            "fr_fr" | "fr" => Ok(Locale::FrFr),
            other => {
                Err(format!("unsupported locale '{other}'; supported locales: en_IN, en_US, en_GB, fr_FR, default"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn parses_supported_locales_and_rejects_unknown() {
        assert_eq!("en_IN".parse::<Locale>().unwrap(), Locale::EnIn);
        assert_eq!("en-in".parse::<Locale>().unwrap(), Locale::EnIn);
        assert_eq!("en_US".parse::<Locale>().unwrap(), Locale::EnUs);
        assert_eq!("en_GB".parse::<Locale>().unwrap(), Locale::EnGb);
        assert_eq!("fr_FR".parse::<Locale>().unwrap(), Locale::FrFr);
        assert!("xx_YY".parse::<Locale>().is_err());
    }

    #[test]
    fn locale_pools_are_unique_and_clean() {
        for &locale in Locale::ALL {
            let (first, last) = locale.pools().expect("named locale has pools");
            assert!(first.len() >= 30, "{} first pool too small", locale.code());
            assert!(last.len() >= 30, "{} last pool too small", locale.code());
            for (kind, pool) in [("first", first), ("last", last)] {
                let unique: HashSet<_> = pool.iter().collect();
                assert_eq!(unique.len(), pool.len(), "duplicate in {} {kind}", locale.code());
                assert!(
                    pool.iter().all(|n| n.len() >= 3 && n.chars().all(|c| c.is_ascii_alphabetic())),
                    "invalid entry in {} {kind}",
                    locale.code()
                );
            }
        }
    }
}
