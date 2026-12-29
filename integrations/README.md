# Keep personal data and secrets out of git

`exstrip_check.py` reads the lines a commit adds and stops the commit if they hold personal
data. It prints the file, line and kind, never the value.

```
git commit ─> pre-commit hook ─> added lines ─> pattern rules (every file) ─────────┬─> nothing: commit
                                      └───────> model, prose files, line by line* ──┘─> found: blocked
                                                                  * only with EXSTRIP_MODEL
```

```
$ git commit -m "add customer export"
data/customers.csv:2: EMAIL
data/customers.csv:2: PHONE
exstrip: 2 finding(s). Remove the value (and rotate a real secret), or put 'exstrip:allow'
on the line of a false alarm. To skip once: git commit --no-verify
```

## Install the hook

In the ExStrip repository, put the binary on your PATH:

```bash
cargo install --locked --path .
```

In the repository to protect:

```bash
cp /path/to/exstrip/integrations/exstrip_check.py "$(git rev-parse --git-path hooks)/pre-commit"
```

To also find names and addresses in prose and data files (`.txt .md .rst .csv .tsv .jsonl
.log .eml`), set the model in your shell profile:

```bash
export EXSTRIP_MODEL=/path/to/exstrip/model/exstrip-nano.bin
```

## What is reported

| Found by | Kinds | Files |
|---|---|---|
| Pattern rules | emails, phone numbers, IDs (cards, SSN, IBAN, public IPv4) | all text files |
| Model (opt-in) | also names, addresses and other IDs | prose and data files only |

Accepted without a word: `@example.com` and `.test` addresses, documentation IP ranges and
555-01xx phone numbers; any line containing `exstrip:allow`; and paths listed in
`.exstripignore` (git pathspecs, one per line):

```
tests/fixtures
*.lock
```

## In CI

Copy `github-actions.yml` to `.github/workflows/`. It checks every commit of a pull request,
so a value that a later commit removed is still reported: it is in the history, so rotate it.
The hook is a convenience that anyone can skip; CI is the enforcement.

## Measured behavior

| Input | Rules only | With the model |
|---|---|---|
| 31k lines of Python (requests, urllib3, click) | 5 findings | code is not given to the model (it would flag 30% of lines) |
| 99 clean status messages, one per line | 0 | 7 lines flagged |
| The same messages as JSONL records | 0 | 1 line flagged |

A commit touching 10 files (200 added lines) takes about 0.25 s, mostly process start-up.

## Limits

- Binary files are not checked (their number is printed). UTF-16 text counts as binary.
- Merge commits are not checked one by one; what they leave in the end is.
- Dotted numbers such as "section 8.4.1.3" or a four-part version look like IP addresses.
- `.exstripignore` is read from the checkout, so review changes to it (for example with CODEOWNERS).

Tests: `cargo build --release && python3 integrations/test_check.py`
