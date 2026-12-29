//! Conservative inference for a public schema prefix and a private decimal suffix.
//! Never memorize individual digits, even if all examples share them.
use crate::pack::Pack;

pub fn split_id(value: &str) -> Option<(&str, usize)> {
    let prefix = value.trim_end_matches(|c: char| c.is_ascii_digit());
    let width = value.len() - prefix.len();
    let stem = prefix.strip_suffix(['-', '_', '/']).unwrap_or(prefix);
    if !(3..=24).contains(&width)
        || (!prefix.is_empty() && (!(2..=16).contains(&stem.len()) || !stem.bytes().all(|b| b.is_ascii_uppercase())))
    {
        return None;
    }
    Some((prefix, width))
}

pub fn learn(name: &str, examples: &[&str], near: Option<&str>) -> Result<String, String> {
    learn_fields(name, examples, near.as_slice())
}

pub fn learn_fields(name: &str, examples: &[&str], fields: &[&str]) -> Result<String, String> {
    let schema =
        |s: &str| (2..=48).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphabetic() || b" _-".contains(&b));
    if !schema(name) || fields.iter().any(|&n| !schema(n) || n.trim() != n) {
        return Err("use public schema names with letters, spaces, underscores or hyphens".into());
    }
    let parse = |s| split_id(s).ok_or("expected an optional uppercase prefix and 3–24 digits");
    let (prefix, mut min) = parse(*examples.first().ok_or("supply examples")?)?;
    let mut max = min;
    for &value in examples {
        let (p, width) = parse(value)?;
        if p != prefix {
            return Err("examples have different prefixes".into());
        }
        min = min.min(width);
        max = max.max(width);
    }
    if prefix.is_empty() && fields.is_empty() {
        return Err("digits alone require a nearby field name (--near MRN)".into());
    }
    let slots = if min == max { "#".repeat(min) } else { format!("#{{{min},{max}}}") };
    let mut source = format!("[[rule]]\nname = '{name}'\nformat = '{prefix}{slots}'\n");
    if !fields.is_empty() {
        source.push_str(&format!("near = ['{}']\n", fields.join("', '")));
    }
    let marker = fields.first().map_or(String::new(), |key| format!("{key}: "));
    let mut tests = vec![];
    for width in [min, max] {
        let synthetic = (0..1000)
            .map(|n| format!("{prefix}{n:0width$}"))
            .find(|s| !examples.iter().any(|v| s.contains(v)) && !tests.contains(s))
            .ok_or("could not generate disjoint synthetic tests")?;
        tests.push(synthetic);
    }
    source.push_str(&format!(
        "catch = ['{marker}{}', '{marker}{}']\nskip = ['{marker}{prefix}INVALID']\n",
        tests[0], tests[1]
    ));
    if examples.iter().any(|v| source.contains(v)) {
        return Err("example overlaps generated pack".into());
    }
    Pack::parse(&source)?;
    Ok(source)
}
