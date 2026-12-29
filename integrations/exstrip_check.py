#!/usr/bin/env python3
"""Block commits that add personal data or secrets.

Only the lines a change adds are checked, with ExStrip's pattern rules. Findings are
printed as file:line and kind, never the value itself.

    git hook    cp integrations/exstrip_check.py "$(git rev-parse --git-path hooks)/pre-commit"
    by hand     python3 integrations/exstrip_check.py                      staged changes
    in CI       python3 integrations/exstrip_check.py --base origin/main   the whole branch

Needs the `exstrip` binary on PATH, or its path in EXSTRIP. EXSTRIP_MODEL=exstrip-nano.bin
also looks for names and addresses, in prose and data files only (see PROSE_SUFFIXES). A line
containing "exstrip:allow" is accepted. .exstripignore lists paths not to check (git
pathspecs, one per line).

Exit status: 0 nothing found, 1 findings, 2 could not check (which also blocks the commit).
"""

import argparse
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import NamedTuple

ALLOW_MARKER = "exstrip:allow"
# Values reserved for documentation belong to nobody (RFC 2606, RFC 5737, NANP 555-01xx).
EXAMPLE_DOMAINS = ("example.com", "example.org", "example.net", "example", "test", "invalid", "localhost")
EXAMPLE_NETWORKS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
FICTIONAL_PHONE = re.compile(r"555[ .-]?01\d\d$")
HUNK = re.compile(rb"^@@ -\S+ \+(\d+)")
# The neural model is trained on prose. On source code it flags about three lines in ten.
PROSE_SUFFIXES = (".txt", ".md", ".rst", ".csv", ".tsv", ".jsonl", ".log", ".eml")


class CheckError(Exception):
    """The check could not run."""


class Finding(NamedTuple):
    path: str
    line: int
    label: str
    value: str  # only compared, never printed
    commit: str = ""  # set when a later commit removed the value again


def git(*args, data=None):
    return subprocess.run(["git", *args], input=data, stdout=subprocess.PIPE, check=True).stdout


def changed_files(diff, excluded):
    """(old blob, new blob, path) of every file that `git diff <diff>` adds or changes."""
    raw = git("diff", "--raw", "-z", "--no-abbrev", "-M", "--diff-filter=ACMRT", *diff, "--", *excluded)
    # NUL-separated output carries any file name unharmed.
    fields = iter(raw.split(b"\0"))
    for header in fields:
        if not header:
            break
        old_mode, new_mode, old_blob, new_blob, status = header.lstrip(b":").split()
        if old_mode == b"160000":  # it was a submodule, so there is no old file to compare with
            old_blob = b"0"
        path = next(fields)
        if status[:1] in (b"R", b"C"):
            path = next(fields)  # renames list the old path first
        if new_mode != b"160000":  # a submodule is a commit, not a file
            yield old_blob.decode(), new_blob.decode(), os.fsdecode(path)


def added_blocks(old_blob, new_blob):
    """(first line number, bytes) of each run of added lines, or None for a binary file."""
    content = git("cat-file", "blob", new_blob)
    if b"\0" in content[:8000]:  # git's own test for a binary file
        return None
    if not old_blob.strip("0"):  # a new file: every line is added
        return [(1, content)]
    # Comparing two blobs needs no file names, and the options override the user's diff settings.
    diff = git("diff", "--unified=0", "--inter-hunk-context=0", "--text", "--no-color", "--no-ext-diff",
               "--no-textconv", old_blob, new_blob)
    added, number = {}, None
    for line in diff.split(b"\n"):  # not splitlines(): git does not end a line at a lone "\r"
        header = HUNK.match(line)
        if header:
            number = int(header[1])
        elif number is not None and line.startswith(b"+"):
            added[number] = line[1:]
            number += 1
    blocks = []
    for number, line in added.items():
        if blocks and blocks[-1][0] + len(blocks[-1][1]) == number:
            blocks[-1][1].append(line)
        else:
            blocks.append((number, [line]))
    # Neighbouring lines stay together, so a private key block is still recognised.
    return [(first, b"\n".join(lines)) for first, lines in blocks]


def is_placeholder(label, value):
    if label == "EMAIL":
        domain = value.rsplit("@", 1)[-1].lower()
        return any(domain == d or domain.endswith("." + d) for d in EXAMPLE_DOMAINS)
    if label == "PHONE":
        return FICTIONAL_PHONE.search(value) is not None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(address in network for network in EXAMPLE_NETWORKS)


def scan(command, blocks, *options):
    """Findings in (path, first line, text) blocks, from one run of the ExStrip CLI."""
    if not blocks:
        return []
    with tempfile.TemporaryDirectory() as scratch:  # readable by this user only, deleted afterwards
        added = os.path.join(scratch, "added.jsonl")
        with open(added, "w", encoding="utf-8") as out:
            out.writelines(json.dumps({"text": text}) + "\n" for _, _, text in blocks)
        # The binary's error messages are dropped, because they could quote the input.
        run = subprocess.run([*command, added, *options], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    results = run.stdout.splitlines()
    if run.returncode != 0 or len(results) != len(blocks):
        raise CheckError(f"`{' '.join(command)}` failed with exit status {run.returncode}")

    findings = []
    for (path, first_line, text), result in zip(blocks, results):
        lines = text.split("\n")
        for span in json.loads(result)["spans"]:  # character offsets, like Python's
            value = text[span["start"] : span["end"]]
            at = text.count("\n", 0, span["start"])
            touched = lines[at : text.count("\n", 0, span["end"]) + 1]
            if any(ALLOW_MARKER in line for line in touched) or is_placeholder(span["label"], value):
                continue
            findings.append(Finding(path, first_line + at, span["label"], value))
    return findings


def model_lines(blocks):
    """The lines the model reads, one document each. On longer inputs its repeat sweep copies a
    single misfire on a common word to every occurrence."""
    return [(path, first + i, line)
            for path, first, text in blocks if path.lower().endswith(PROSE_SUFFIXES)
            for i, line in enumerate(text.split("\n")) if line.strip()]


def check_staged(check):
    findings = check(["--cached"])
    if subprocess.run(["git", "rev-parse", "-q", "--verify", "MERGE_HEAD"], stdout=subprocess.DEVNULL).returncode:
        return findings
    # In a merge, only values that neither side already had are new.
    theirs = {(f.path, f.label, f.value) for f in check(["--cached", "MERGE_HEAD"])}
    return [f for f in findings if (f.path, f.label, f.value) in theirs]


def check_since(base, check):
    """What the range adds in the end, then what a commit on the way added and a later one
    removed: that value is still in the history."""
    empty_tree = git("hash-object", "-t", "tree", "--stdin", data=b"").decode().strip()
    if base.strip("0"):
        start = git("merge-base", base, "HEAD").decode().strip()
        commits = f"{base}..HEAD"
    else:  # CI reports all zeros as the previous commit of a new branch
        start, commits = empty_tree, "HEAD"
    findings = check([start, "HEAD"])
    known = {(f.label, f.value) for f in findings}
    for line in git("rev-list", "--reverse", "--no-merges", "--parents", commits).decode().splitlines():
        commit, *parents = line.split()
        for found in check([parents[0] if parents else empty_tree, commit]):
            if (found.label, found.value) not in known:
                known.add((found.label, found.value))
                findings.append(found._replace(commit=commit[:10]))
    return findings


def exclusions():
    """.exstripignore, at the top of the repository, as git pathspecs."""
    top = os.fsdecode(git("rev-parse", "--show-toplevel").rstrip(b"\n"))
    try:
        with open(os.path.join(top, ".exstripignore"), encoding="utf-8") as ignore:
            patterns = [line.strip() for line in ignore]
    except FileNotFoundError:
        return []
    return [f":(top,exclude){p}" for p in patterns if p and not p.startswith("#")]


def github_annotation(finding, message):
    """A workflow command that marks the line in the pull request (escaped as actions/toolkit does)."""

    def escape(text, extra=""):
        for char in "%\r\n" + extra:  # "%" first, so it does not escape the others' escapes
            text = text.replace(char, f"%{ord(char):02X}")
        return text

    return f"::error file={escape(finding.path, ':,')},line={finding.line},title=ExStrip::{escape(message)}"


def report(findings, github):
    messages = []
    for f in findings:
        history = f" (commit {f.commit}: removed later, but still in history)" if f.commit else ""
        if github:
            messages.append(github_annotation(f, f"{f.label} added{history}"))
        else:
            # A strange file name must not be able to drive the terminal.
            path = f.path if f.path.isprintable() else json.dumps(f.path)
            messages.append(f"{path}:{f.line}: {f.label}{history}")
    # Two values of one kind can share a line.
    print("".join(f"{m}\n" for m in dict.fromkeys(messages)), end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", help="check everything since this commit instead of the staged changes")
    parser.add_argument("--model", default=os.environ.get("EXSTRIP_MODEL"), help="weights, to find names in prose")
    args = parser.parse_args()
    if args.base == "":  # or a CI event without a previous commit would check nothing and pass
        raise CheckError("--base is empty")
    sys.stdout.reconfigure(errors="backslashreplace")  # file names need not be valid UTF-8

    binary = os.environ.get("EXSTRIP") or shutil.which("exstrip")
    if not binary:
        raise CheckError("no `exstrip` on PATH; set EXSTRIP to its path")
    if args.model and not os.path.isfile(args.model):
        raise CheckError(f"no model file at {args.model}")

    excluded = exclusions()
    binaries = set()

    def check(diff):
        blocks = []
        for old_blob, new_blob, path in changed_files(diff, excluded):
            added = added_blocks(old_blob, new_blob)
            if added is None:
                binaries.add(path)
            else:
                blocks += [(path, first, data.decode("utf-8", "replace")) for first, data in added]
        findings = scan([binary, "rules"], blocks)
        if args.model:
            findings += scan([binary, "detect", args.model], model_lines(blocks), "--no-sweep")
        return findings

    findings = check_since(args.base, check) if args.base else check_staged(check)
    findings = list(dict.fromkeys(findings))  # rules and model may both report a value
    report(findings, github=os.environ.get("GITHUB_ACTIONS") == "true")
    sys.stdout.flush()  # findings before the summary
    if binaries:
        print(f"exstrip: {len(binaries)} binary file(s) not checked", file=sys.stderr)
    if not findings:
        return 0
    advice = f"Remove the value (and rotate a real secret), or put '{ALLOW_MARKER}' on the line of a false alarm."
    if not args.base:
        advice += " To skip once: git commit --no-verify"
    print(f"exstrip: {len(findings)} finding(s). {advice}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (CheckError, OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"exstrip: could not check, so blocking: {error}", file=sys.stderr)
        sys.exit(2)
