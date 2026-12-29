//! Structured records. Keep separators and field names outside the value ranges.
//! These are recognition heuristics, not identifier validity checks.
use aho_corasick::AhoCorasick;
use regex_lite::Regex;

type Hit = (usize, usize, &'static str);

struct Field {
    value: Regex,
    label: &'static str,
}

pub(crate) struct Structured {
    prefixes: AhoCorasick,
    fields: Vec<Field>,
    field_for_prefix: Vec<usize>,
    dates: Regex,
    ids: Regex,
    nir: Regex,
    siv_plate: Regex,
    geo: Regex,
    handles: Regex,
    mac: Regex,
    clinical: Regex,
    private_link: Regex,
    postal: Regex,
}

/// Exact French NIR (Numéro de Sécurité Sociale) Mod-97 checksum:
/// `key == 97 - (first_13_digits % 97)` (with Corsica department codes `2A -> 19`, `2B -> 18`).
fn nir_ok(raw: &str) -> bool {
    let mut digits = [0u8; 15];
    let mut n = 0;
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' {
            i += 1;
            continue;
        }
        if n >= 15 {
            return false;
        }
        if n == 6 && (b == b'A' || b == b'a' || b == b'B' || b == b'b') && digits[5] == 2 {
            // Corsica: replace 2A with 19, 2B with 18.
            digits[5] = 1;
            digits[6] = if b == b'A' || b == b'a' { 9 } else { 8 };
            n += 1;
            i += 1;
            continue;
        }
        if !b.is_ascii_digit() {
            return false;
        }
        digits[n] = b - b'0';
        n += 1;
        i += 1;
    }
    if n != 15 {
        return false;
    }
    let mut num: u64 = 0;
    for &d in &digits[..13] {
        num = num * 10 + u64::from(d);
    }
    let key = u64::from(digits[13]) * 10 + u64::from(digits[14]);
    key == 97 - (num % 97)
}

impl Structured {
    pub fn new() -> Self {
        let mut prefixes = Vec::new();
        let mut fields = Vec::new();
        let mut field_for_prefix = Vec::new();
        // Group 1 is the value. Anchor each search at a field marker, so a large
        // prescription or address pattern never runs over the entire document.
        let mut add = |keys: &[&'static str], pattern: &str, label| {
            for key in keys {
                prefixes.push(*key);
                field_for_prefix.push(fields.len());
            }
            fields.push(Field { value: Regex::new(pattern).unwrap(), label });
        };
        // Explicit credential fields in logs, JSON and environment files. Require
        // a complete token so a longer credential cannot leave a visible suffix.
        add(
            &["api_key", "api-key", "apikey", "access_token", "refresh_token", "client_secret", "session_id"],
            r#"^["']?[ \t]*[:=][ \t]*["']?([a-zA-Z0-9_./+~=-]{15,}[a-zA-Z0-9_/+~=-])\.?(?:$|[\s"';,}&\]])"#,
            "SECRET",
        );
        add(&["pin"], r"^[ :=#-]+(\d{4})\b", "SECRET");
        add(&["cvv", "cvc"], r"^[ :=#-]+(\d{3,4})\b", "SECRET");
        // Preserve privacy even when a labeled octet contains a typo.
        add(&["mac"], r"(?i)^(?: address)?[ :=#]+([a-z0-9]{2}(?:[:-][a-z0-9]{2}){5})\b", "MAC");
        add(&["imei"], r"^[ :=#-]+(\d{14,16})\b", "ID");
        add(&["routing"], r"(?i)^(?: number)?[ :=#-]+(\d{9})\b", "ID");
        add(&["swift", "bic"], r"(?i)^[ :=#-]+([a-z]{6}[a-z0-9]{2}(?:[a-z0-9]{3})?)\b", "ID");
        add(&["upi"], r"(?i)^(?: id)?[ :=#-]+([a-z0-9._+-]+@[a-z][a-z0-9.-]*[a-z0-9])\b", "ID");
        add(&["exp", "expiry"], r"^[ :=#-]+((?:0?[1-9]|1[012])[/\-](?:\d{4}|\d{2}))\b", "DATE");
        add(&["aadhaar", "aadhar"], r"(?i)^(?: number| no\.?)?[ :=#-]+(\d{4}[ -]?\d{4}[ -]?\d{4})\b", "ID");
        add(&["pin", "pincode"], r"(?i)^(?: code)?[ :=#-]+([1-9]\d{5})\b", "ID");
        add(&["mrn"], r"(?i)^(?:[ :=#]+)([a-z0-9-]*\d[a-z0-9-]*)\b", "ID");
        add(&["siret"], r"(?i)^(?:[ \t]+(?:n°|no\.?))?[ :=#-]+(\d{3} ?\d{3} ?\d{3} ?\d{5})\b", "ID");
        add(&["siren"], r"(?i)^(?:[ \t]+(?:n°|no\.?))?[ :=#-]+(\d{3} ?\d{3} ?\d{3})\b", "ID");
        add(
            &["passeport"],
            r"(?i)^(?:[ \t]+(?:n°|no\.?))?[ :=#-]+(\d{2}[a-z]{2}\d{5}|[a-z0-9]{2}\d{2}[a-z0-9]{4,8})\b",
            "ID",
        );
        add(&["numéro fiscal", "numero fiscal"], r"(?i)^(?:[ \t]+de[ \t]+r[eé]f[eé]rence)?[ :=#(-]+(\d{13})\b", "ID");
        add(
            &[
                "dob",
                "date of birth",
                "birthdate",
                "birth date",
                "birthday",
                "born",
                "expires",
                "expiry",
                "visit date",
                "admitted",
                "issued",
                "né le",
                "née le",
                "né(e) le",
                "ne le",
                "nee le",
                "date de naissance",
            ],
            r"(?i)^(?: is)?(?: on)?[ :=#-]+(\d{1,4}[-/.]\d{1,2}[-/.]\d{2,4})\b",
            "DATE",
        );
        add(
            &["diagnosis", "medication", "medications", "allergy", "allergies", "prescription"],
            r"^[ \t]*[:=][ \t]*([^,;|\r\n.!?]+)",
            "HEALTH",
        );
        // Require a personal date field for written month names (English and French).
        let month = concat!(
            r"(?:jan(?:uary|vier)?|feb(?:ruary)?|f[eé]v(?:rier)?|mar(?:ch|s)?|apr(?:il)?|avril",
            r"|may|mai|jun(?:e)?|juin|jul(?:y)?|juillet|aug(?:ust)?|ao[uû]t",
            r"|sep(?:t(?:ember|embre)?)?|oct(?:ober|obre)?|nov(?:ember|embre)?|d[eé]c(?:ember|embre)?)\.?"
        );
        let day = r"(?:0?[1-9]|[12]\d|3[01])(?:st|nd|rd|th|er)?";
        add(
            &[
                "dob",
                "date of birth",
                "birthdate",
                "birth date",
                "birthday",
                "born",
                "né le",
                "née le",
                "né(e) le",
                "ne le",
                "nee le",
                "date de naissance",
            ],
            &format!(r"(?i)^(?: is)?(?: on)?[ :=#-]+((?:{day} +{month}|{month} +{day}),? +\d{{4}})\b"),
            "DATE",
        );
        // Bound symptom extraction to a patient report followed by a treatment clause.
        add(
            &["patient reports", "patient reported", "patient describes", "patient has"],
            r"(?i)^[ \t]+([a-z-]+(?: +[a-z-]+){0,5}?) +and +(?:takes|uses|is taking|was prescribed)\b",
            "HEALTH",
        );
        add(&["type"], r"(?i)^([ \t]+(?:1|2|i|ii)[ \t]+diabetes(?: mellitus)?)\b", "HEALTH");
        add(
            &["flat", "apartment", "apt", "unit"],
            r"(?i)^([ .#-]*\d+[a-z]?,[ \t]*[a-z0-9][^;\n\r|:]{1,150}?\b(?:road|rd|street|st|lane|avenue|cross)\b(?:,[ \t]*[a-z]+(?:[ \t]+[a-z]+){0,2}){0,2})",
            "ADDRESS",
        );
        Self {
            prefixes: AhoCorasick::builder().ascii_case_insensitive(true).build(prefixes).unwrap(),
            fields,
            field_for_prefix,
            dates: Regex::new(r"\b(?:\d{4}[-/]\d{2}[-/]\d{2}|\d{2}[-/.]\d{2}[-/.]\d{4})\b").unwrap(),
            ids: Regex::new(concat!(
                r"\b(?:[A-Z]{5}\d{4}[A-Z]|[A-Z]{4}0[A-Z0-9]{6}|[A-Z]{2}-\d{2}-[A-Z]{1,3}-\d{4}",
                r"|(?i:\d{2}[a-z]{5}\d{4}[a-z][a-z0-9]z[a-z0-9])",
                r"|[2-9]\d{3} \d{4} \d{4}|(?i:mrn-\d+|bc1[ac-hj-np-z02-9]{11,71}))\b"
            ))
            .unwrap(),
            // French NIR (15 digits, optionally space-grouped), validated with Mod-97 in `nir_ok`.
            nir: Regex::new(r"\b[12] ?\d{2} ?(?:0[1-9]|1[0-2]|[2-9]\d) ?(?:\d{2}|2[ABab]) ?\d{3} ?\d{3} ?\d{2}\b")
                .unwrap(),
            // French SIV vehicle registration plates (AA-123-AA, excluding I, O, U).
            siv_plate: Regex::new(r"\b[A-HJ-NP-TV-Z]{2}-\d{3}-[A-HJ-NP-TV-Z]{2}\b").unwrap(),
            geo: Regex::new(r"[-+]?\d{1,3}\.\d{3,}[ ]?°").unwrap(),
            handles: Regex::new(r"@[A-Za-z0-9_]+").unwrap(),
            private_link: Regex::new(r"(?i)\b(?:https?://)?(?:[a-z0-9-]+\.)+[a-z]{2,24}/[^\s<>\[\]{}()]+").unwrap(),
            clinical: Regex::new(concat!(
                r"(?i)\b[a-z][a-z-]+ (?:allergy|[0-9]+(?:\.[0-9]+)? *(?:mg|mcg|ml|grams?)",
                r"(?: (?:once |twice |three times )?(?:daily|weekly|nightly))?)\b"
            ))
            .unwrap(),
            postal: Regex::new(r"\b[1-9]\d{5}\b").unwrap(),
            mac: Regex::new(r"(?i)\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b").unwrap(),
        }
    }

    pub fn find(&self, text: &str, out: &mut Vec<Hit>) {
        let mut record = false;
        for hit in self.prefixes.find_overlapping_iter(text) {
            let (start, end) = (hit.start(), hit.end());
            if crate::splits_a_word(text, start) || crate::splits_a_word(text, end) {
                continue;
            }
            let key = &text[start..end];
            record |= ["mrn", "aadhaar", "aadhar", "dob", "date of birth"].iter().any(|k| key.eq_ignore_ascii_case(k));
            let field = &self.fields[self.field_for_prefix[hit.pattern().as_usize()]];
            if let Some(c) = field.value.captures(&text[end..]) {
                let m = c.get(1).unwrap();
                let from =
                    if field.label == "ADDRESS" || key.eq_ignore_ascii_case("type") { start } else { end + m.start() };
                let to = end + m.start() + m.as_str().trim_end().len();
                if from < to {
                    out.push((from, to, field.label));
                }
            }
        }
        if record || ["mg", "mcg", "ml", "gram", "allergy"].iter().any(|s| text.contains(s)) {
            for m in self.clinical.find_iter(text) {
                out.push((m.start(), m.end(), "HEALTH"));
            }
        }
        if out.iter().any(|h| h.2 == "ADDRESS") {
            for m in self.postal.find_iter(text) {
                out.push((m.start(), m.end(), "ID"));
            }
        }
        if record {
            for m in self.dates.find_iter(text) {
                out.push((m.start(), m.end(), "DATE"));
            }
        }
        if text.bytes().any(|b| b.is_ascii_digit()) || text.contains("bc1") {
            for m in self.ids.find_iter(text) {
                // Don't take three groups from a four-group payment card.
                if m.as_str().contains(' ')
                    && text[m.end()..].strip_prefix(' ').is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
                {
                    continue;
                }
                out.push((m.start(), m.end(), "ID"));
            }
            // Even a Corsican NIR needs 14 digits. Avoid a regex pass over
            // ordinary prose and short records that cannot contain one.
            if text.bytes().filter(u8::is_ascii_digit).nth(13).is_some() {
                for m in self.nir.find_iter(text) {
                    if nir_ok(m.as_str()) {
                        out.push((m.start(), m.end(), "ID"));
                    }
                }
            }
            // A plate always contains the literal separator pair -DDD-.
            if text.match_indices('-').any(|(i, _)| text.as_bytes().get(i + 4) == Some(&b'-')) {
                for m in self.siv_plate.find_iter(text) {
                    out.push((m.start(), m.end(), "ID"));
                }
            }
        }
        if text.contains('/') && text.contains('.') {
            for link in self.private_link.find_iter(text) {
                let value = link.as_str().trim_end_matches(['.', ',', ';', '!', '?', '\'', '"']);
                // Keep ordinary documentation and release URLs. Look for opaque
                // identifier segments in paths and query parameter values.
                if value.split_once('/').is_some_and(|(_, path)| {
                    path.split(['/', '?', '=', '&', '#']).any(|part| {
                        part.len() >= 12
                            && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
                            && part.bytes().filter(u8::is_ascii_digit).count() >= 3
                            && part.bytes().filter(u8::is_ascii_alphabetic).count() >= 3
                    })
                }) {
                    out.push((link.start(), link.start() + value.len(), "URL"));
                }
            }
        }
        if text.contains('°') {
            for m in self.geo.find_iter(text) {
                out.push((m.start(), m.end(), "LOCATION"));
            }
        }
        if text.contains('@') {
            for m in self.handles.find_iter(text) {
                if text[..m.start()].chars().next_back().is_none_or(|c| c.is_whitespace() || "([{,:;=\"'".contains(c))
                    && m.len() >= 3
                    && !text[m.end()..]
                        .strip_prefix('.')
                        .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_alphanumeric()))
                {
                    out.push((m.start(), m.end(), "HANDLE"));
                }
            }
        }
        if text.contains(':') || text.contains('-') {
            for m in self.mac.find_iter(text) {
                out.push((m.start(), m.end(), "MAC"));
            }
        }
        if text.contains(':') {
            let mut at = 0;
            for part in text.split(|c: char| !c.is_ascii_hexdigit() && c != ':' && c != '.') {
                let ip = part.trim_end_matches('.');
                if ip.len() >= 3 && ip.len() <= 45 && ip.contains(':') && ip.parse::<std::net::Ipv6Addr>().is_ok() {
                    out.push((at, at + ip.len(), "IPV6"));
                }
                at += part.len() + text[at + part.len()..].chars().next().map_or(0, char::len_utf8);
            }
        }
    }
}

/// Exclude field markers from the neural pass only. Rules still see the
/// entire input, even if a label occurs inside an address or credential.
pub fn is_label(text: &str, token: crate::features::Token) -> bool {
    let word = &text[token.start..token.end];
    let after = &text[token.end..];
    match word {
        "GSTIN" | "PAN" | "Aadhaar" | "Aadhar" | "AADHAAR" | "IFSC" | "SWIFT" | "BIC" | "IBAN" | "UPI" | "IMEI"
        | "CVV" | "CVC" | "MAC" | "MRN" | "DOB" | "KMC" | "EXP" | "PIN" | "SSN" | "IPv6" | "BTC" | "API" | "SIRET"
        | "SIREN" => true,
        "Caller" | "Agent" | "Customer"
            if after.starts_with(':') && (token.start == 0 || text[..token.start].ends_with('\n')) =>
        {
            true
        }
        "Date" | "date" | "DATE" if after.get(..9).is_some_and(|s| s.eq_ignore_ascii_case(" of birth")) => true,
        "Blood" | "blood" if after.starts_with(" group") || after.starts_with(" type") => true,
        "O" | "A" | "B" | "AB" if after.starts_with(['+', '-']) => true,
        "N" | "S" | "E" | "W" => {
            let before = text[..token.start].trim_end();
            before.ends_with('°')
                || before
                    .strip_suffix(',')
                    .is_some_and(|prefix| matches!(prefix.split_whitespace().next_back(), Some("N" | "S" | "E" | "W")))
        }
        "Karnataka" => {
            after.trim_start_matches([' ', ',', '-']).starts_with(|c: char| c.is_ascii_digit())
                || text[..token.start].trim_end().ends_with(',')
        }
        _ if word.len() <= 14 => {
            let next = after.trim_start();
            (next.starts_with([':', '=']) || next.starts_with(|c: char| c.is_ascii_digit()))
                && matches!(
                    word.to_ascii_lowercase().as_str(),
                    "routing"
                        | "passport"
                        | "passeport"
                        | "voter"
                        | "policy"
                        | "phone"
                        | "email"
                        | "address"
                        | "name"
                        | "allergies"
                        | "diagnosis"
                        | "medication"
                        | "allergy"
                        | "patient"
                        | "session"
                        | "token"
                        | "cookie"
                        | "expiry"
                )
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn french_structured_identifiers_and_dobs() {
        let s = Structured::new();
        let text = concat!(
            "Salarié : né(e) le 06 October 1950, né le 27.03.2000, date de naissance : 14 juillet 1988. ",
            "NIR 1 86 09 78 646 101 95, SIRET 048 764 757 00539, SIREN 398947192, ",
            "passeport n° 89YO51287, numéro fiscal de référence (0535211664078), ",
            "véhicule ZM-127-GG."
        );
        let mut hits = Vec::new();
        s.find(text, &mut hits);
        let found: Vec<(&str, &str)> = hits.iter().map(|&(a, b, l)| (&text[a..b], l)).collect();
        for expected in [
            ("06 October 1950", "DATE"),
            ("27.03.2000", "DATE"),
            ("14 juillet 1988", "DATE"),
            ("1 86 09 78 646 101 95", "ID"),
            ("048 764 757 00539", "ID"),
            ("398947192", "ID"),
            ("89YO51287", "ID"),
            ("0535211664078", "ID"),
            ("ZM-127-GG", "ID"),
        ] {
            assert!(found.contains(&expected), "missing {expected:?} in {found:?}");
        }
    }

    #[test]
    fn credentials_require_a_complete_assignment() {
        let s = Structured::new();
        let text = "API_KEY=skLocalToken00001234\n{\"access_token\": \"example.test-1234567==\"}";
        let mut hits = Vec::new();
        s.find(text, &mut hits);
        let values: Vec<_> = hits.iter().map(|&(a, b, label)| (&text[a..b], label)).collect();
        assert_eq!(values, [("skLocalToken00001234", "SECRET"), ("example.test-1234567==", "SECRET")]);
        hits.clear();
        s.find("API_KEY=$API_KEY\nclient_secret: required\napi-key: change this in settings", &mut hits);
        assert!(hits.is_empty());
    }

    #[test]
    fn invalid_nir_checksum_is_rejected() {
        assert!(nir_ok("1 86 09 78 646 101 95"));
        assert!(!nir_ok("1 86 09 78 646 101 94"));
    }
}
