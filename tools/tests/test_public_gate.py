"""The public-text gate: what a change may not carry into a public repository.

The checker is `violations`, a pure function over one text, so its own tests can feed it built
samples. The banned names are stored reversed and the em-dash is built from its code point, so this
file never holds a banned string and passes its own gate. The ids a text may name are the ones the
spec carries, read from `spec/` at the time of the run and never listed by hand: a plan id with a
prefix nobody thought of is caught because it is absent from the spec.
"""
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = "origin/main"

EM_DASH = chr(0x2014)
# stored reversed: written forward, this file would trip the gate it implements
_BANNED_REVERSED = ("idnere", "nomiad", "sisenmana", "ovyk", "rengiscexe", "edualc", "ciporhtna", "htiw detareneg", "derohtua-oc", "_noisses", "/sresU/")
BANNED = tuple(w[::-1] for w in _BANNED_REVERSED)
# shapes that look like a rule id and are not one (a hash, a curve, a charset)
RULE_ID = re.compile(r"\b[A-Z][0-9A-Z]{0,5}-[0-9]+")
NOT_RULE_IDS = re.compile(r"^(SHA-[0-9]+|P-256|ES-256|UTF-8|ISO-[0-9]+|RFC-[0-9]+)$")
LABEL = re.compile(r"\b(?:SD|M)[0-9]+\b")
MIN_SPEC_IDS = 50


def spec_ids():
    """Every rule-shaped id and label the spec carries. Fewer than MIN_SPEC_IDS means the read is broken."""
    found = set()
    for path in sorted((ROOT / "spec").rglob("*")):
        if path.is_file():
            text = path.read_text(encoding="utf-8", errors="replace")
            found.update(RULE_ID.findall(text))
            found.update(LABEL.findall(text))
    if len(found) < MIN_SPEC_IDS:
        raise RuntimeError("gate broken: %d spec ids read, expected at least %d" % (len(found), MIN_SPEC_IDS))
    return found


def violations(text, allowed):
    """The reasons `text` may not be published, as a list of strings (empty means clean)."""
    found = []
    if EM_DASH in text:
        found.append("em-dash")
    low = text.lower()
    found.extend("banned name: " + w for w in BANNED if w.lower() in low)
    for token in sorted(set(RULE_ID.findall(text)) | set(LABEL.findall(text))):
        if token not in allowed and not NOT_RULE_IDS.match(token):
            found.append("id not in spec: " + token)
    return found


def git(*args):
    done = subprocess.run(["git", "-C", str(ROOT)] + list(args), capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args), done.stderr.strip()))
    return done.stdout


def changed_files():
    """The files this change adds or modifies against origin/main, committed or not, as repo-relative paths.
    A tree with no origin/main (a shallow clone) fails loudly: a gate that sees nothing is not a pass."""
    git("rev-parse", "--verify", "--quiet", BASE + "^{commit}")
    names = git("diff", "--name-only", "--diff-filter=d", BASE).splitlines()
    names += git("ls-files", "--others", "--exclude-standard").splitlines()
    return sorted(set(n for n in names if n))


class Checker(unittest.TestCase):
    ALLOWED = {"SG-02", "CF-08"}

    def test_a_clean_text_has_no_violation(self):
        self.assertEqual(violations("tmp-acme signs for alice, see SG-02 and SHA-256", self.ALLOWED), [])

    def test_every_banned_name_is_found_in_any_case(self):
        for word in BANNED:
            with self.subTest(word=word):
                self.assertTrue(violations("x " + word.upper() + " y", self.ALLOWED))

    def test_an_em_dash_is_found(self):
        self.assertEqual(violations("a " + EM_DASH + " b", self.ALLOWED), ["em-dash"])

    def test_an_id_the_spec_does_not_carry_is_found_whatever_its_prefix(self):
        # built from parts: written whole, this file would carry ids the spec does not
        for token in ("TXT" + "-1", "SYN" + "-4", "QQ" + "-9", "M" + "7", "SD" + "99"):
            with self.subTest(token=token):
                self.assertEqual(violations("see " + token, self.ALLOWED), ["id not in spec: " + token])

    def test_this_file_passes_its_own_gate(self):
        text = Path(__file__).read_text(encoding="utf-8")
        self.assertEqual(violations(text, spec_ids()), [])

    def test_a_broken_spec_read_fails_loudly(self):
        self.assertGreaterEqual(len(spec_ids()), MIN_SPEC_IDS)


class ChangeFiles(unittest.TestCase):
    def test_change_files_hold_no_internal_names(self):
        allowed = spec_ids()
        problems = []
        checked = 0
        for name in changed_files():
            path = ROOT / name
            if path.is_file():
                checked += 1
                for reason in violations(path.read_text(encoding="utf-8", errors="replace"), allowed):
                    problems.append("%s: %s" % (name, reason))
        self.assertEqual(problems, [])
        print("GATE-OK %d files" % checked)

    def test_no_em_dash_in_changed_files(self):
        hits = [n for n in changed_files() if (ROOT / n).is_file()
                and EM_DASH in (ROOT / n).read_text(encoding="utf-8", errors="replace")]
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
