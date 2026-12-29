# ExStrip Rule Packs

Rule packs add custom, data-only identifier matchers on top of the core ExStrip
detector. Packs are strictly additive: a pack can never suppress or weaken a core
detection, and every rule must include self-tested `catch` and `skip` examples
that are verified when the pack loads.

## Starter Packs

| Pack | File | Covers |
|---|---|---|
| India | [india.toml](india.toml) | ABHA digital health addresses, Employee UAN numbers |
| Finance | [finance.toml](finance.toml) | Mandate / direct debit references |
| Healthcare | [healthcare.toml](healthcare.toml) | Lab accession / specimen numbers |
| Call transcripts | [calls.toml](calls.toml) | Spoken card fragments and 4-digit PIN/card suffixes |

`finance.toml` and `healthcare.toml` use illustrative local formats — adapt them
to your own identifier schemas before deploying.

## Using Packs in Python

```python
from pathlib import Path
from execlabshq import exstrip

pack_toml = Path("packs/india.toml").read_text()
ex = exstrip("nano", locale="en_IN", pack=pack_toml)

result = ex.strip("Patient Abdul Maajith, ABHA: 91000000000001")
print(result.text)
```

You can also infer a pack directly from synthetic examples:

```python
ex = exstrip(
    "nano",
    locale="en_IN",
    learn_rules={"BADGE": ["STAFF_104233", "STAFF_998120"]},
)
```

## Using Packs in JavaScript

```javascript
import fs from "node:fs";
import { exstrip } from "@execlabshq/exstrip";

const pack = fs.readFileSync("packs/india.toml", "utf8");
const ex = await exstrip("nano", { locale: "en_IN", pack });

const result = await ex.strip("Patient Abdul Maajith, ABHA: 91000000000001");
console.log(result.text);
```

## Using Packs with the CLI

```sh
cargo build --release
./target/release/exstrip discover ./tickets
./target/release/exstrip learn BADGE STAFF_104233 STAFF_998120 --near badge --check ./tickets --out company.toml
./target/release/exstrip check company.toml --data ./tickets
./target/release/exstrip scrub model/exstrip-nano.bin tickets/input.jsonl --pack company.toml > safe.jsonl
```

For sensitive examples, pass `--examples private.txt` instead of positional
arguments so real values stay out of shell history and process listings.

## Writing Custom Rules

```toml
[[rule]]
name = 'LAB_ACCESSION'
format = '^^/####/#{6,8}'
near = ['accession', 'specimen']
repeat = 'global'
catch = ['Accession: QX/2035/000001']
skip = ['Invoice: QX/2035/000001', 'Specimen: pending']
```

| Symbol | Meaning |
|---|---|
| `#` | ASCII digit (`0-9`) |
| `^` | Uppercase ASCII letter (`A-Z`) |
| `@` | ASCII letter (`a-z`, `A-Z`) |
| `?` | ASCII letter or digit |
| `\#` | Literal character (backslash escapes the next char) |
| `#{6,8}` | Bounded repetition (6 to 8 digits) |

Constraints enforced by the loader:

- 1 to 128 uniquely named rules per pack, up to 64 KiB total.
- Formats are printable ASCII, up to 96 expanded characters.
- Each rule needs either a literal prefix or 1 to 16 `near` markers (2 to 48 bytes).
- Every rule requires at least one passing `catch` and one passing `skip` test.
- Short numeric IDs (up to 4 digits) require independent context per occurrence unless overridden with `repeat = 'global'`.
