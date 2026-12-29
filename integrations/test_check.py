"""Tests of exstrip_check.py in throwaway repositories.

    cargo build --release && python3 integrations/test_check.py
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCRIPT = HERE / "exstrip_check.py"
BINARY = os.environ.get("EXSTRIP") or str(HERE.parent / "target" / "release" / "exstrip")
MODEL = str(HERE.parent / "model" / "exstrip-nano.bin")

# Written in two halves, so that this file does not trip the check it tests.
EMAIL = "abdul.maajith@" + "acme.in"
SSN = "524-71-" + "9930"
PHONE = "+91 98450 " + "12345"


class CheckTest(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.repo)
        # Keep the developer's own git settings (hooks path, diff options) out of the tests.
        self.env = dict(os.environ, EXSTRIP=BINARY, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        for name in ("EXSTRIP_MODEL", "GITHUB_ACTIONS"):
            self.env.pop(name, None)
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.com")

    def git(self, *args, check=True):
        run = subprocess.run(["git", *args], cwd=self.repo, env=self.env, capture_output=True, text=True)
        if check and run.returncode:
            self.fail(f"git {args}: {run.stderr}")
        return run

    def write(self, name, text):
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode())

    def stage(self, name, text):
        self.write(name, text)
        self.git("add", "-A")

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "--no-verify", "--allow-empty", "-m", "change")
        return self.git("rev-parse", "HEAD").stdout.strip()

    def check(self, *args, **env):
        command = [sys.executable, str(SCRIPT), *args]
        return subprocess.run(command, cwd=self.repo, env={**self.env, **env}, capture_output=True, text=True)

    def assert_clean(self, run):
        self.assertEqual((run.returncode, run.stdout), (0, ""), run.stderr)

    def test_reports_file_line_and_kind_but_never_the_value(self):
        self.stage("notes.txt", f"hello\nmail {EMAIL}\nssn {SSN}\n\ncall {PHONE}\n")
        run = self.check()
        self.assertEqual(run.returncode, 1, run.stderr)
        found = sorted(run.stdout.splitlines())
        self.assertEqual(found, ["notes.txt:2: EMAIL", "notes.txt:3: ID", "notes.txt:5: PHONE"])
        for secret in (EMAIL, SSN, PHONE, "abdul", "98450"):
            self.assertNotIn(secret, run.stdout + run.stderr)

    def test_only_added_lines_are_checked(self):
        self.stage("a.txt", f"{EMAIL}\ntwo\nthree\nfour\n")
        self.commit()
        self.stage("a.txt", f"{EMAIL}\ntwo, edited\nthree\nfour\n")
        self.assert_clean(self.check())
        self.stage("a.txt", f"{EMAIL}\ntwo, edited\nthree\nssn {SSN}\nfour\n")
        self.assertEqual(self.check().stdout, "a.txt:4: ID\n")
        self.stage("a.txt", "two\n")
        self.assert_clean(self.check())

    def test_a_renamed_file_is_only_checked_for_what_changed(self):
        self.stage("old.txt", f"{EMAIL}\none\ntwo\nthree\nfour\nfive\n")
        self.commit()
        self.git("mv", "old.txt", "new.txt")
        self.assert_clean(self.check())

    def test_awkward_file_names(self):
        names = ["with space.txt", "quo\"te's.txt", "ünïcode.txt", "-dash.txt", ":colon.txt", "new\nline.txt",
                 "[glob]*?.txt", "deep/er/path.txt"]
        for name in names:
            self.write(name, f"ssn {SSN}\n")
        self.git("add", "-A")
        run = self.check()
        self.assertEqual(run.returncode, 1, run.stderr)
        lines = run.stdout.splitlines()
        self.assertEqual(len(lines), len(names))  # a newline in a name must not split its line
        self.assertIn('"new\\nline.txt":1: ID', lines)
        self.assertIn(":colon.txt:1: ID", lines)

    def test_binary_files_are_skipped_with_a_note(self):
        self.stage("image.bin", b"\x89PNG\0\0" + SSN.encode())
        run = self.check()
        self.assert_clean(run)
        self.assertIn("1 binary file(s) not checked", run.stderr)

    def test_allow_marker_and_documentation_values(self):
        self.stage("a.txt", f"{EMAIL}  # exstrip:allow\nalice@example.com bob@mail.test\n"
                            "host 192.0.2.7\ncall (415) 555-0134\nlocal 192.168.1.1\n")
        self.assert_clean(self.check())

    def test_ignore_file(self):
        self.write(".exstripignore", "# fixtures hold made-up people\nfixtures\n*.lock\n")
        self.write("fixtures/people.txt", SSN)
        self.write("web/yarn.lock", SSN)
        self.stage("src/main.txt", SSN)
        self.assertEqual(self.check().stdout, "src/main.txt:1: ID\n")

    def test_the_hook_blocks_the_commit(self):
        hook = self.repo / ".git" / "hooks" / "pre-commit"
        hook.parent.mkdir(exist_ok=True)
        shutil.copy(SCRIPT, hook)
        hook.chmod(0o755)
        self.stage("a.txt", f"ssn {SSN}\n")
        blocked = self.git("commit", "-q", "-m", "leak", check=False)
        self.assertNotEqual(blocked.returncode, 0)
        self.assertIn("a.txt:1: ID", blocked.stdout + blocked.stderr)
        self.stage("a.txt", "nothing private\n")
        self.git("commit", "-q", "-m", "fine")

    def test_ci_finds_a_value_that_a_later_commit_removed(self):
        base = self.commit()
        self.stage("a.txt", f"ssn {SSN}\n")
        leak = self.commit()
        self.stage("a.txt", "removed\n")
        self.stage("b.txt", f"mail {EMAIL}\n")
        self.commit()
        for since in (base, "0" * 40):  # "0" * 40 is what CI sends for a new branch
            run = self.check("--base", since)
            self.assertEqual(run.returncode, 1, run.stderr)
            self.assertEqual(run.stdout.splitlines(), [
                "b.txt:1: EMAIL",
                f"a.txt:1: ID (commit {leak[:10]}: removed later, but still in history)",
            ])

    def test_ci_ignores_what_the_base_branch_brought_in(self):
        base = self.commit()
        self.git("checkout", "-q", "-b", "feature")
        self.stage("mine.txt", "work\n")
        self.commit()
        self.git("checkout", "-q", "main")
        self.stage("theirs.txt", f"ssn {SSN}\n")
        main = self.commit()
        self.git("checkout", "-q", "feature")
        self.git("merge", "-q", "--no-edit", "--no-verify", "main")
        self.stage("mine.txt", "more work\n")
        self.commit()
        self.assert_clean(self.check("--base", main))
        self.assertNotEqual(base, main)

    def test_a_merge_only_reports_what_neither_side_had(self):
        self.stage("shared.txt", "a\nb\nc\n")
        self.commit()
        self.git("checkout", "-q", "-b", "feature")
        self.stage("shared.txt", "a\nfeature\nc\n")
        self.commit()
        self.git("checkout", "-q", "main")
        self.stage("shared.txt", "a\nmain\nc\n")
        self.stage("theirs.txt", f"ssn {SSN}\n")
        self.commit()
        self.git("checkout", "-q", "feature")
        self.git("merge", "-q", "main", check=False)  # conflicts in shared.txt
        self.stage("shared.txt", "a\nresolved\nc\n")
        self.assert_clean(self.check())
        self.stage("shared.txt", f"a\nresolved for {EMAIL}\nc\n")
        self.assertEqual(self.check().stdout, "shared.txt:2: EMAIL\n")

    def test_github_annotations_are_escaped(self):
        self.stage("a,b:c%.txt", f"ssn {SSN}\n")
        run = self.check(GITHUB_ACTIONS="true")
        self.assertEqual(run.stdout, "::error file=a%2Cb%3Ac%25.txt,line=1,title=ExStrip::ID added\n")

    def test_fails_closed(self):
        self.stage("a.txt", "text\n")
        for args, env in (((), {"EXSTRIP": "/no/such/binary"}), ((), {"EXSTRIP_MODEL": "/no/such/model"}),
                          (("--base", ""), {}), (("--base", "no-such-commit"), {})):
            run = self.check(*args, **env)
            self.assertEqual(run.returncode, 2, (args, env))
            self.assertIn("could not check", run.stderr)

    def test_new_labels_pass_through(self):
        # Stands in for a future ExStrip that reports a kind this script has never heard of.
        fake = self.repo / ".git" / "fake-exstrip"
        fake.write_text(f"#!{sys.executable}\nimport json, sys\n"
                        "for _ in open(sys.argv[2]):\n"
                        "    print(json.dumps({'spans': [{'start': 0, 'end': 5, 'label': 'SECRET'}]}))\n")
        fake.chmod(0o755)
        self.stage("key.pem", "-----BEGIN KEY-----\n")
        self.assertEqual(self.check(EXSTRIP=str(fake)).stdout, "key.pem:1: SECRET\n")

    def test_the_model_finds_names_in_prose_only(self):
        line = "Please ask Abdul Maajith about the invoice.\n"
        self.stage("a.md", f"# Notes\n\n{line}")
        self.stage("b.py", f"# {line}")
        self.assert_clean(self.check())
        run = self.check("--model", MODEL)
        self.assertEqual(run.stdout, "a.md:3: PERSON\n", run.stderr)

    def test_a_private_key_block_is_scanned_whole(self):
        # Rules see each run of added lines as one text, so a match may span lines.
        fake = self.repo / ".git" / "fake-exstrip"
        fake.write_text(f"#!{sys.executable}\nimport json, sys\n"
                        "for line in open(sys.argv[2]):\n"
                        "    text = json.loads(line)['text']\n"
                        "    whole = 'BEGIN' in text and 'END' in text\n"
                        "    spans = [{'start': 0, 'end': len(text), 'label': 'SECRET'}] if whole else []\n"
                        "    print(json.dumps({'spans': spans}))\n")
        fake.chmod(0o755)
        self.stage("id_rsa", "-----BEGIN KEY-----\nabc\n-----END KEY-----\n")
        self.assertEqual(self.check(EXSTRIP=str(fake)).stdout, "id_rsa:1: SECRET\n")
        self.stage("id_rsa", "-----BEGIN KEY-----\nabc # exstrip:allow\n-----END KEY-----\n")
        self.assert_clean(self.check(EXSTRIP=str(fake)))  # the marker on any of its lines counts


if __name__ == "__main__":
    unittest.main()
