//! Secrets that people paste along with their text: API keys, tokens, private keys, and passwords
//! in URLs or quoted assignments. Only shapes with a fixed, recognisable start are matched, so that
//! ordinary words and code are left alone.
//!
//! Key prefixes and lengths follow the rules of gitleaks (MIT licence, Copyright (c) 2019 Zachary
//! Rice): https://github.com/gitleaks/gitleaks/blob/master/config/gitleaks.toml

use aho_corasick::AhoCorasick;

/// A key is its prefix followed by `min..=max` characters accepted by `body`.
struct Key {
    prefix: &'static str,
    body: fn(u8) -> bool,
    min: usize,
    max: usize,
}

const fn key(prefix: &'static str, body: fn(u8) -> bool, min: usize, max: usize) -> Key {
    Key { prefix, body, min, max }
}

fn alnum(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

fn word(b: u8) -> bool {
    alnum(b) || b == b'_'
}

fn token(b: u8) -> bool {
    word(b) || b == b'-'
}

fn hex(b: u8) -> bool {
    b.is_ascii_hexdigit()
}

fn dotted(b: u8) -> bool {
    token(b) || b == b'.' || b == b'='
}

fn aws(b: u8) -> bool {
    b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b)
}

const KEYS: &[Key] = &[
    // AWS access key ids
    key("AKIA", aws, 16, 16),
    key("ASIA", aws, 16, 16),
    key("ABIA", aws, 16, 16),
    key("ACCA", aws, 16, 16),
    // GitHub and GitLab
    key("ghp_", alnum, 36, 255),
    key("gho_", alnum, 36, 255),
    key("ghu_", alnum, 36, 255),
    key("ghs_", alnum, 36, 255),
    key("ghr_", alnum, 36, 255),
    key("github_pat_", word, 82, 255),
    key("glpat-", token, 20, 255),
    // OpenAI, Anthropic and others that start with "sk-" (also needs a long random stretch)
    key("sk-", token, 20, 255),
    key("sess_", token, 12, 512),
    // Stripe
    key("sk_live_", alnum, 10, 99),
    key("sk_test_", alnum, 10, 99),
    key("rk_live_", alnum, 10, 99),
    key("rk_test_", alnum, 10, 99),
    // Slack tokens and webhooks
    key("xoxa-", token, 20, 255),
    key("xoxb-", token, 20, 255),
    key("xoxe-", token, 20, 255),
    key("xoxp-", token, 20, 255),
    key("xoxr-", token, 20, 255),
    key("xoxs-", token, 20, 255),
    key("xapp-", token, 20, 255),
    key("hooks.slack.com/services/", |b| alnum(b) || b == b'+' || b == b'/', 43, 80),
    // Google
    key("AIza", token, 35, 35),
    key("ya29.", dotted, 30, 2048),
    // Package registries and model hubs
    key("npm_", alnum, 36, 36),
    key("pypi-AgEIcHlwaS5vcmc", token, 50, 1000),
    key("hf_", alnum, 34, 40),
    // Cloud and service providers
    key("SG.", dotted, 60, 80),
    key("SK", hex, 32, 32),
    key("shpat_", hex, 32, 32),
    key("shpss_", hex, 32, 32),
    key("dop_v1_", hex, 64, 64),
    key("dapi", hex, 32, 32),
    key("lin_api_", alnum, 40, 40),
    key("PMAK-", |b| hex(b) || b == b'-', 59, 59),
];

/// Passwords that documentation uses as stand-ins, as in "ftp://user:pwd@host".
const PLACEHOLDERS: [&str; 10] =
    ["password", "passwd", "pass", "pwd", "secret", "token", "mypassword", "my_secret", "yourpassword", "changeme"];

/// Anchors with their own checks. Their index in the matcher comes before the keys.
const SPECIAL: [&str; 10] =
    ["eyJ", "-----BEGIN", "://", "Bearer ", "bearer ", "password", "Password", "PASSWORD", "passwd", "PASSWD"];

pub struct Secrets {
    anchors: AhoCorasick,
}

impl Secrets {
    pub fn new() -> Self {
        let anchors = SPECIAL.iter().copied().chain(KEYS.iter().map(|k| k.prefix));
        // The patterns are constants, so a failure here is a programming error.
        Secrets { anchors: AhoCorasick::new(anchors).expect("invalid built-in secret prefixes") }
    }

    /// Byte ranges of the secrets in `text`, overlapping finds joined into one.
    pub fn find(&self, text: &str) -> Vec<(usize, usize)> {
        let mut found: Vec<(usize, usize)> = Vec::new();
        for hit in self.anchors.find_overlapping_iter(text) {
            let (start, end) = (hit.start(), hit.end());
            // A key or token must not start inside a word: "task-..." does not hold a "sk-" key.
            let before = text.as_bytes()[..start].last().copied().unwrap_or(b' ');
            let inside_word = before.is_ascii_alphanumeric();
            let secret = match hit.pattern().as_usize() {
                // Also not in the middle of a longer token, so no stretch of text is scanned twice.
                0 if !token(before) => jwt(text, start),
                1 => private_key(text, start),
                2 => url_password(text, end),
                3 | 4 if !inside_word => bearer(text, end),
                5..=9 => assigned_password(text, end),
                i if i >= SPECIAL.len() && !inside_word => key_at(text, start, &KEYS[i - SPECIAL.len()]),
                _ => None,
            };
            let Some(secret) = secret else { continue };
            // "Bearer sk-..." is found twice, one hit right after the other: keep one range.
            match found.last_mut() {
                Some(last) if secret.0 < last.1 && last.0 < secret.1 => {
                    *last = (last.0.min(secret.0), last.1.max(secret.1));
                }
                _ => found.push(secret),
            }
        }
        found
    }
}

/// The number of leading bytes of `text[from..]` that `accept` allows, up to `max`.
fn run_length(text: &str, from: usize, accept: fn(u8) -> bool, max: usize) -> usize {
    text.as_bytes()[from..].iter().take(max).take_while(|&&b| accept(b)).count()
}

fn key_at(text: &str, start: usize, key: &Key) -> Option<(usize, usize)> {
    let from = start + key.prefix.len();
    // One past the longest key is enough to know it is too long, and keeps "sk-sk-sk-..." linear.
    let run = run_length(text, from, key.body, key.max + 1);
    // A sentence may end right after the key, and some keys may contain dots.
    let body = text[from..from + run].trim_end_matches('.');
    if !(key.min..=key.max).contains(&body.len()) {
        return None;
    }
    // The key must end here, not run on into characters it cannot contain.
    let ends_cleanly = !text.as_bytes().get(from + run).is_some_and(|&b| word(b));
    // "xxxxxxxx" and the like are placeholders in documentation, not keys.
    let mut seen = [false; 256];
    body.bytes().for_each(|b| seen[usize::from(b)] = true);
    let varied = seen.iter().filter(|&&s| s).count() >= 5;
    // Hyphenated names ("sk-wave-rect-...") have no long random stretch; real keys do.
    let random = key.prefix != "sk-" || body.split(|c: char| !c.is_ascii_alphanumeric()).any(|p| p.len() >= 20);
    let explicit = key.prefix == "sess_" || (key.prefix == "sk-" && body.starts_with("test-"));
    (ends_cleanly && (explicit || (varied && random))).then(|| (start, from + body.len()))
}

/// header.payload.signature in base64url; header and payload are JSON objects, hence "ey".
fn jwt(text: &str, start: usize) -> Option<(usize, usize)> {
    let mut at = start;
    for (part, min) in [10, 8, 10].into_iter().enumerate() {
        if part > 0 {
            if !text[at..].starts_with('.') {
                return None;
            }
            at += 1;
        }
        if part == 1 && !text[at..].starts_with("ey") {
            return None;
        }
        let length = run_length(text, at, token, usize::MAX);
        if length < min {
            return None;
        }
        at += length;
    }
    Some((start, at))
}

/// A whole PEM block. Without an END line (a truncated paste), the base64 lines that follow
/// the header. A header merely mentioned in prose is not a secret.
fn private_key(text: &str, start: usize) -> Option<(usize, usize)> {
    let label_from = start + "-----BEGIN".len();
    // The rest of the header line, e.g. " RSA PRIVATE KEY-----". Bounded, so it stays linear.
    let label_len = text.as_bytes()[label_from..].windows(5).take(100).position(|w| w == b"-----")?;
    let label = &text[label_from..label_from + label_len];
    if label.contains('\n') || !label.contains("PRIVATE KEY") {
        return None;
    }
    let body = label_from + label_len + 5;

    // Base64 has no dashes, so the next "-----" closes the block if the block is complete.
    let next_dashes = text[body..].find("-----").map(|i| body + i);
    if let Some(dashes) = next_dashes {
        if text[dashes..].starts_with("-----END") {
            let after = dashes + "-----END".len();
            if let Some(n) = text.as_bytes()[after..].windows(5).take(100).position(|w| w == b"-----") {
                if text[after..after + n].contains("PRIVATE KEY") {
                    return Some((start, after + n + 5));
                }
            }
        }
    }

    let mut end = None;
    let mut at = body;
    for line in text[body..next_dashes.unwrap_or(text.len())].split_inclusive('\n') {
        let content = line.trim();
        let key_line = content.bytes().all(|b| alnum(b) || b"+/=".contains(&b));
        if key_line && !content.is_empty() && (content.len() >= 16 || end.is_some()) {
            end = Some(at + line.trim_end().len());
        } else if !content.is_empty() {
            break;
        }
        at += line.len();
    }
    end.map(|end| (start, end))
}

/// The password in "scheme://user:password@host". `from` is just after "://".
fn url_password(text: &str, from: usize) -> Option<(usize, usize)> {
    // The "user:password@host" part ends at the path, query or surrounding punctuation.
    let stop = |c: char| c.is_whitespace() || "/?#\"'`<>".contains(c);
    let length: usize = text[from..].chars().take(256).take_while(|&c| !stop(c)).map(char::len_utf8).sum();
    let authority = &text[from..from + length];
    let at = authority.rfind('@')?;
    let colon = authority[..at].find(':')?;
    let password = &authority[colon + 1..at];
    (!is_placeholder(password)).then(|| (from + colon + 1, from + at))
}

/// Stand-ins such as ${DB_PASS}, {password}, <password>, [token] or ****.
fn is_placeholder(password: &str) -> bool {
    password.is_empty()
        || password.starts_with(['$', '{', '<', '%'])
        || password.contains(['[', ']'])
        || password.chars().all(|c| matches!(c, '*' | 'x' | 'X' | '.'))
        || PLACEHOLDERS.iter().any(|w| password.eq_ignore_ascii_case(w))
}

/// The quoted value of `password = "..."`, `"password": "..."` or `DB_PASSWORD='...'`. `from` is
/// just after the word "password". Unquoted values are left alone: "password: reset it" is prose.
fn assigned_password(text: &str, from: usize) -> Option<(usize, usize)> {
    let rest = &text[from..];
    // The name may itself be quoted, as in JSON.
    let rest = rest.strip_prefix(['"', '\'']).unwrap_or(rest).trim_start_matches(' ');
    let rest = rest.strip_prefix(['=', ':'])?;
    let rest = rest.trim_start_matches(['=', '>', ' ']);
    let quote = rest.chars().next().filter(|&c| c == '"' || c == '\'')?;
    let start = text.len() - rest.len() + 1;
    let value = &text[start..start + text[start..].find([quote, '\n'])?];
    let closed = text[start + value.len()..].starts_with(quote);
    // A value with a space is more likely a sentence: password: "must have 8 characters".
    let plausible = (6..=128).contains(&value.len()) && !value.contains(' ') && !is_placeholder(value);
    (closed && plausible).then(|| (start, start + value.len()))
}

/// The token after "Bearer " in an Authorization header (the characters of RFC 6750).
fn bearer(text: &str, from: usize) -> Option<(usize, usize)> {
    let run = run_length(text, from, |b| alnum(b) || b"-._~+/".contains(&b), usize::MAX);
    let value = text[from..from + run].trim_end_matches('.');
    let padding = run_length(text, from + value.len(), |b| b == b'=', usize::MAX);
    // Words after "Bearer" in ordinary prose are short or have no digit.
    let looks_like_token = value.len() >= 20 && value.bytes().any(|b| b.is_ascii_digit());
    looks_like_token.then(|| (from, from + value.len() + padding))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<&str> {
        Secrets::new().find(text).iter().map(|&(s, e)| &text[s..e]).collect()
    }

    /// Test keys are put together at run time, so that no scanner flags this file.
    fn fake(prefix: &str, length: usize) -> String {
        let body: String = "FAKE7key2NOTreal5VALUE3".chars().cycle().take(length).collect();
        format!("{prefix}{body}")
    }

    #[test]
    fn finds_keys_and_tokens() {
        for (prefix, length) in [("ghp_", 36), ("github_pat_", 82), ("glpat-", 20), ("sk-", 40), ("hf_", 34)] {
            let key = fake(prefix, length);
            assert_eq!(found(&format!("export TOKEN={key}.")), [key.as_str()], "{prefix}");
        }
        let aws = format!("{}{}", "AKIA", "IOSFODNN7EXAMPLE");
        assert_eq!(found(&format!("key id: {aws}\n")), [aws.as_str()]);
        let project = fake("sk-proj-", 80);
        assert_eq!(found(&format!("Authorization: Bearer {project}")), [project.as_str()]);
        let opaque = fake("", 32);
        assert_eq!(found(&format!("authorization: bearer {opaque}==")), [format!("{opaque}==")]);
        let jwt = format!("{}.{}.{}", "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiIxMjM0In0", fake("", 43));
        assert_eq!(found(&format!("cookie={jwt};")), [jwt.as_str()]);
    }

    #[test]
    fn finds_private_key_blocks_and_url_passwords() {
        let header = concat!("-----BEGIN ", "RSA PRIVATE KEY-----");
        let footer = concat!("-----END ", "RSA PRIVATE KEY-----");
        let body = fake("", 64);
        let block = format!("{header}\n{body}\n{body}\n{footer}");
        assert_eq!(found(&format!("here:\n{block}\nthanks")), [block.as_str()]);
        // Inside JSON the newlines are written as two characters.
        let escaped = format!("{header}\\n{body}\\n{footer}");
        assert_eq!(found(&format!("\"key\": \"{escaped}\"")), [escaped.as_str()]);
        let truncated = format!("{header}\n{body}\n{body}");
        assert_eq!(found(&format!("{truncated}\n\nIt stops here.")), [truncated.as_str()]);
        assert_eq!(found("postgres://app:S3cr3t!x@db.internal:5432/prod"), ["S3cr3t!x"]);
        assert_eq!(found("redis://:hunter2hunter@10.0.0.5:6379"), ["hunter2hunter"]);
    }

    #[test]
    fn repeated_prefixes_stay_fast() {
        // When every prefix rescanned the rest of the text, these took about a minute.
        let started = std::time::Instant::now();
        for unit in ["-sk-", "-eyJ", "-ya29.", "-----BEGIN PRIVATE KEY-----"] {
            found(&unit.repeat(200_000 / unit.len()));
        }
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }

    #[test]
    fn finds_quoted_password_assignments() {
        assert_eq!(found(r#"password = "Tr0ub4dor&3horse""#), ["Tr0ub4dor&3horse"]);
        assert_eq!(found(r#"{"db_password": "hunter2!x"}"#), ["hunter2!x"]);
        assert_eq!(found("DB_PASSWD='s3cr3t-value' next"), ["s3cr3t-value"]);
        for text in [
            "password: reset it from the settings page",
            r#"password: "must have at least 8 characters""#,
            r#"password = "<your-password>""#,
            r#"password_field = "input#login""#,
            r#"if password == "" then"#,
            r#"Password="unterminated"#,
        ] {
            assert!(found(text).is_empty(), "{text}: {:?}", found(text));
        }
    }

    #[test]
    fn ignores_look_alikes_and_placeholders() {
        let header = concat!("-----BEGIN ", "PRIVATE KEY-----");
        for text in [
            "a task-oriented-and-risk-based-approach-to-operations-management",
            "class=\"sk-wave-rect-animation-delay-for-the-loading-spinner\"",
            "set it to ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx first",
            "postgres://user:${DB_PASSWORD}@host/db and mysql://root:password@localhost",
            "ftp://user:pwd@host, smb://me:mypassword@server, git://[user:[token]]@ref",
            "https://example.com:8080/a?email=b@c.org",
            "git@github.com:org/repo.git",
            "Bearer of bad news, bearer token-based authentication",
            &format!("PEM files start with {header} followed by base64."),
            "-----BEGIN CERTIFICATE-----\nMIIBszCCARwCCQDfake\n-----END CERTIFICATE-----",
            "HELLOAKIAIOSFODNN7EXAMPLE",
            "eyJ.eyJ.sig",
        ] {
            assert!(found(text).is_empty(), "{text}: {:?}", found(text));
        }
    }
}
