"""The public-text gate: what a change may not carry into a public repository.

The checker is `violations`, a pure function over one text, so its own tests can feed it built
samples. The banned names are stored reversed and the em-dash is built from its code point, so this
file never holds a banned string and passes its own gate. The ids a text may name are the ones the
spec carries, read from `spec/` at the time of the run and never listed by hand: a plan id with a
prefix nobody thought of is caught because it is absent from the spec.
"""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BASE = "origin/main"

EM_DASH = chr(0x2014)
# stored reversed: written forward, this file would trip the gate it implements
_BANNED_REVERSED = ("idnere", "nomiad", "sisenmana", "ovyk", "rengiscexe", "edualc", "ciporhtna", "htiw detareneg", "derohtua-oc", "_noisses")
BANNED = tuple(w[::-1] for w in _BANNED_REVERSED)
# the names that count only at the start of a word: the start of the path of a chat url, which a noun may end in
AT_WORD_START = tuple(w[::-1] for w in ("_noisses",))
# shapes that look like a rule id and are not one (a hash, a curve, a charset)
RULE_ID = re.compile(r"\b[A-Z][0-9A-Z]{0,5}-[0-9]+")
NOT_RULE_IDS = re.compile(r"^(SHA-[0-9]+|P-256|ES-256|UTF-8|ISO-[0-9]+|RFC-[0-9]+)$")
LABEL = re.compile(r"\b(?:SD|M)[0-9]+\b")
# Encoded data is not prose. A hash, a key coordinate and a signature are base64url, which holds `-` and capitals, so one can
# spell an id between two groups (a vector file holds hundreds of them, and a re-pin rewrites every one). The shapes are exact:
# a compact JWS (it starts with the encoding of `{"`), and a token of the whole length of a hash (47, `uEi` and 44 more), a P-256 coordinate (43)
# or an ES256 signature (86). They are cut out before the ids are looked for, so a word is still a word whatever follows it.
ENCODED = re.compile(r"eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*"
                     r"|(?<![A-Za-z0-9_-])(?:uEi[A-Za-z0-9_-]{44}|[A-Za-z0-9_-]{43}|[A-Za-z0-9_-]{86})(?![A-Za-z0-9_-])")
# A vector shows a kid or a hash in its short form, three groups of four characters joined by one space (a rendered line
# of `render`): data derived from the hash, so it can spell an id too. It is cut out of the files a generator writes
# (`is_generated`), where the shape is exact, and never out of prose, where three short words could hide an id.
SHORT_FORM = re.compile(r"(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{4}(?: [A-Za-z0-9_-]{4}){2}(?![A-Za-z0-9_-])")
VECTORS_DIR = "conformance/vectors/"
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


def spells(name, low):
    """Whether the lower-cased text `low` holds the banned `name`: anywhere, or at the start of a word for the names of
    `AT_WORD_START`."""
    return re.search((r"\b" if name in AT_WORD_START else "") + re.escape(name.lower()), low) is not None


def is_generated(name):
    """Whether the repository path `name` is a vector file: written by the generator, not by a person."""
    return name.startswith(VECTORS_DIR) and name.endswith(".json") and "/" not in name[len(VECTORS_DIR):]


def violations(text, allowed, generated=False):
    """The reasons `text` may not be published, as a list of strings (empty means clean). `generated` is true for the
    text of a vector file, whose short forms of a hash are data (`SHORT_FORM`)."""
    found = []
    if EM_DASH in text:
        found.append("em-dash")
    text = ENCODED.sub(" ", text)   # encoded data can spell any four letters: it is cut out before names and ids are read
    if generated:
        text = SHORT_FORM.sub(" ", text)
    low = text.lower()
    found.extend("banned name: " + w for w in BANNED if spells(w, low))
    for token in sorted(set(RULE_ID.findall(text)) | set(LABEL.findall(text))):
        if token not in allowed and not NOT_RULE_IDS.match(token):
            found.append("id not in spec: " + token)
    return found


# the path data of an SVG: drawing commands (`M` and a number is a move), not prose
SVG_PATH_DATA = re.compile(r"""\sd\s*=\s*(?:"[^"]*"|'[^']*')""")

# Gradle's dependency verification metadata, one file, written by Gradle: it lists the coordinates a build resolves. A
# milestone version (a dotted version, a dash, the letter of a milestone and its number) reads as a label and is data.
# Only that version is cut, and only where Gradle writes a coordinate: the `version` of a component and the `name` of an
# artifact, each at the start of its line. Every other byte of the file is read.
VERIFICATION_METADATA = "signer/android/gradle/verification-metadata.xml"
COORDINATE = re.compile(r'^([ \t]*(?:<component group="[^"<>]*" name="[^"<>]*" version="|<artifact name="))([^"<>]*)',
                        re.MULTILINE)
MILESTONE = re.compile(r"(?<![0-9A-Za-z.])[0-9]+(?:\.[0-9]+)+-M[0-9]+(?![0-9A-Za-z])")


def public_text(path, root=ROOT):
    """The text of the file at `path` as the gate reads it, or None when the file is binary (it holds a NUL byte) and has no
    text to scan. An SVG is read without the path data of its `d` attributes, which are drawing commands and spell labels."""
    data = Path(path).read_bytes()
    if b"\x00" in data:
        return None
    text = data.decode("utf-8", errors="replace")
    if Path(path).suffix.lower() == ".svg":
        text = SVG_PATH_DATA.sub(" ", text)
    if Path(path) == Path(root) / VERIFICATION_METADATA:
        text = COORDINATE.sub(lambda found: found.group(1) + MILESTONE.sub(" ", found.group(2)), text)
    return text


def git(*args, root=ROOT):
    done = subprocess.run(["git", "-C", str(root)] + list(args), capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise RuntimeError("git %s failed: %s" % (" ".join(args), done.stderr.strip()))
    return done.stdout


def changed_files(root=ROOT):
    """The files this change adds or modifies since it left origin/main, committed or not, as repo-relative paths.
    The base is the merge-base with origin/main, so a main that moved on since the branch was cut does not put
    its own files in the list. A tree with no origin/main (a shallow clone) fails loudly: a gate that sees nothing
    is not a pass."""
    git("rev-parse", "--verify", "--quiet", BASE + "^{commit}", root=root)
    base = git("merge-base", BASE, "HEAD", root=root).strip()
    names = git("diff", "--name-only", "--diff-filter=d", base, root=root).splitlines()
    names += git("ls-files", "--others", "--exclude-standard", root=root).splitlines()
    return sorted(set(n for n in names if n))


class Checker(unittest.TestCase):
    ALLOWED = {"SG-02", "CF-08"}

    def test_a_clean_text_has_no_violation(self):
        self.assertEqual(violations("tmp-acme signs for alice, see SG-02 and SHA-256", self.ALLOWED), [])

    def test_every_banned_name_is_found_in_any_case(self):
        for word in BANNED:
            with self.subTest(word=word):
                self.assertTrue(violations("x " + word.upper() + " y", self.ALLOWED))

    def test_the_start_of_a_chat_url_is_found_and_a_word_that_ends_in_it_is_not(self):
        """The name is the start of the path of a chat url: it counts at the start of a word, so a word that merely
        ends in it (a noun made of `pos` and the name) is no violation. Built from parts for this file's gate."""
        name = "s" + "ession_"
        for text in (name + "01Abc", "see https://example.org/code/" + name + "01Abc", "(" + name + "x)", "a " + name.upper()):
            with self.subTest(text=text):
                self.assertEqual(violations(text, self.ALLOWED), ["banned name: " + name])
        for text in ("pos" + name + "x", "the pos" + name + "of a key", "x" + name):
            with self.subTest(text=text):
                self.assertEqual(violations(text, self.ALLOWED), [])

    def test_a_banned_name_that_encoded_data_happens_to_spell_is_not_a_name(self):
        """A signature is base64url, so it can spell any four letters. The shapes of `ENCODED` are cut out before the
        names are looked for, as before the ids; a name next to such data is still a name."""
        spelled = BANNED[0]
        signature = "c" * 40 + spelled + "d" * (86 - 40 - len(spelled))
        jws = "eyJhbGciOiJFUzI1NiJ9.eyJ4Ijoic" + "Gx1cyJ9." + signature
        self.assertEqual(len(signature), 86)
        self.assertEqual(violations('"%s"' % jws, self.ALLOWED), [])
        self.assertEqual(violations('"%s" and %s' % (jws, spelled), self.ALLOWED), ["banned name: " + spelled])

    def test_an_em_dash_is_found(self):
        self.assertEqual(violations("a " + EM_DASH + " b", self.ALLOWED), ["em-dash"])

    def test_an_id_the_spec_does_not_carry_is_found_whatever_its_prefix(self):
        # built from parts: written whole, this file would carry ids the spec does not
        for token in ("TXT" + "-1", "SYN" + "-4", "QQ" + "-9", "M" + "7", "SD" + "99"):
            with self.subTest(token=token):
                self.assertEqual(violations("see " + token, self.ALLOWED), ["id not in spec: " + token])

    def test_encoded_data_that_happens_to_spell_an_id_is_not_an_id(self):
        # written in pieces, so that the pieces are no id and this file passes the gate it tests
        jws = "eyJhbGciOiJFUzI1NiJ9.eyJ4Ijoic" + "Gx1cyJ9.I" + "-1Q5LAswer__" + "x" * 20
        hashstr = "uEiCZ4uranb" + "-C" + "-8WTktfqylwF" + "a" * 22
        coordinate = "I" + "-7w0NqGTF_IR" + "b" * 30
        signature = "c" * 40 + "R7cwZnZyms-P" + "-3LAhL5RI7TH" + "d" * 22
        self.assertEqual([len(hashstr), len(coordinate), len(signature)], [47, 43, 86])
        for text in (jws, '{"y":"%s"}' % coordinate, "org %s," % hashstr, '"sig":"%s"' % signature):
            with self.subTest(text=text):
                self.assertEqual(violations(text, self.ALLOWED), [])

    def test_the_short_form_of_a_hash_in_a_vector_that_spells_an_id_is_not_an_id(self):
        """A vector renders a kid or a hash as three groups of four characters joined by one space: data derived from the
        hash, which can spell an id as any encoded text can. The shape is cut out of generated data only; prose is read
        whole, so the same words in a spec line are still an id."""
        shown = "Org: " + "CuT0 E2f0 " + "W" + "-1O" + " Add device"
        escaped = '"text":"%s\\nSigner: abcd"' % shown
        self.assertEqual(violations(escaped, self.ALLOWED, generated=True), [])
        self.assertEqual(violations(shown, self.ALLOWED), ["id not in spec: W" + "-1"])
        token = "TXT" + "-1"
        self.assertEqual(violations("see %s and more" % token, self.ALLOWED, generated=True), ["id not in spec: " + token])

    def test_only_the_files_a_generator_writes_are_generated_data(self):
        self.assertTrue(is_generated("conformance/vectors/rnd.resolve-max-caps-fits.json"))
        for name in ("conformance/vectors/_gen/groups/ppt.py", "spec/profile.md", "conformance/CONTRACT.md",
                     "conformance/vector-ids.json"):
            with self.subTest(name=name):
                self.assertFalse(is_generated(name))

    def test_an_id_in_prose_is_found_whatever_follows_or_surrounds_it(self):
        token = "TXT" + "-1"
        for text in ("see %s." % token, "(%s)" % token, "%s, and more" % token, "%s/SG-02" % token, "%s;" % token,
                     "%s-based" % token, "feat/%s-person-statement" % token, "%s-" % token + "a" * 60):
            with self.subTest(text=text):
                self.assertEqual(violations(text, self.ALLOWED), ["id not in spec: " + token])

    def test_this_file_passes_its_own_gate(self):
        text = Path(__file__).read_text(encoding="utf-8")
        self.assertEqual(violations(text, spec_ids()), [])

    def test_a_broken_spec_read_fails_loudly(self):
        self.assertGreaterEqual(len(spec_ids()), MIN_SPEC_IDS)


class ChangedFilesBase(unittest.TestCase):
    """changed_files on a throwaway repository, so the base rule is tested and not the state of this clone."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.root = Path(self.dir.name)
        self.run_git("init", "-q", "-b", "main")
        self.commit("base.txt")

    def run_git(self, *args):
        env = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null", "PATH": os.environ["PATH"]}
        subprocess.run(["git", "-C", str(self.root), "-c", "user.name=t", "-c", "user.email=t@example.com",
                        "-c", "commit.gpgsign=false"] + list(args), check=True, capture_output=True, env=env)

    def commit(self, name):
        (self.root / name).write_text(name + str(len(list(self.root.iterdir()))), encoding="utf-8")
        self.run_git("add", name)
        self.run_git("commit", "-q", "-m", "add " + name)

    def test_a_main_that_moved_on_adds_none_of_its_files(self):
        self.run_git("checkout", "-q", "-b", "feature")
        self.commit("mine.txt")
        self.run_git("checkout", "-q", "main")
        self.commit("theirs.txt")
        self.commit("base.txt")  # main edits a file the branch never touched
        self.run_git("update-ref", "refs/remotes/origin/main", "main")
        self.run_git("checkout", "-q", "feature")
        self.assertEqual(changed_files(self.root), ["mine.txt"])

    def test_uncommitted_and_untracked_files_count(self):
        self.run_git("update-ref", "refs/remotes/origin/main", "main")
        (self.root / "base.txt").write_text("edited", encoding="utf-8")
        (self.root / "new.txt").write_text("new", encoding="utf-8")
        self.assertEqual(changed_files(self.root), ["base.txt", "new.txt"])

    def test_a_tree_without_origin_main_fails_loudly(self):
        with self.assertRaises(RuntimeError):
            changed_files(self.root)


class PublicText(unittest.TestCase):
    """public_text: the text of a changed file as the gate reads it. A binary file has no text to scan, and the path data of
    an SVG is drawing commands (a letter and numbers), not prose, so a move command is no label."""
    ALLOWED = {"SG-02", "CF-08"}

    def write(self, name, data):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / name
        path.write_bytes(data)
        return path

    def test_a_file_with_a_nul_byte_is_binary_and_is_skipped(self):
        path = self.write("icon.png", b"\x89PNG\r\n\x1a\n\x00\x00 " + ("M" + "288").encode() + b" " + BANNED[0].encode())
        self.assertIsNone(public_text(path))

    def test_a_text_file_without_a_nul_byte_is_read_whole(self):
        body = "plain " + BANNED[0] + " text\n"
        self.assertEqual(public_text(self.write("note.md", body.encode("utf-8"))), body)

    def test_svg_path_data_is_not_a_label(self):
        label = "M" + "288"
        svg = '<svg><path d="%s 40 L1 2 M%s 9"/><path fill="red" d=\'%s 1\'/></svg>' % (label, "1" + "201", label)
        text = public_text(self.write("mark.svg", svg.encode("utf-8")))
        self.assertEqual(violations(text, self.ALLOWED), [])
        self.assertIn('fill="red"', text)

    def test_a_label_or_a_name_in_svg_text_outside_the_path_data_is_still_found(self):
        label = "M" + "288"
        svg = '<svg><title>%s %s</title><path d="%s 40"/></svg>' % (label, BANNED[0], label)
        text = public_text(self.write("mark.svg", svg.encode("utf-8")))
        self.assertEqual(violations(text, self.ALLOWED), ["banned name: " + BANNED[0], "id not in spec: " + label])

    def test_a_d_attribute_outside_an_svg_is_read_whole(self):
        label = "M" + "288"
        text = public_text(self.write("page.html", ('<p d="%s 40"/>' % label).encode("utf-8")))
        self.assertEqual(violations(text, self.ALLOWED), ["id not in spec: " + label])


class DependencyChecksums(unittest.TestCase):
    """Gradle's dependency verification metadata names what a build resolves. A milestone version there is data, cut by
    its exact shape from the attributes that hold a coordinate, in that one file."""
    ALLOWED = {"SG-02", "CF-08"}
    PATH = "signer/android/gradle/verification-metadata.xml"
    # written in pieces, so that this file passes the gate it tests
    LABEL = "M" + "2"
    VERSION = "5.11.0-" + LABEL

    def read(self, body, name=PATH):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body.encode("utf-8"))
        return violations(public_text(path, root=Path(tmp.name)), self.ALLOWED)

    def coordinate(self, name="junit-bom", version=VERSION):
        return ('      <component group="org.junit" name="%s" version="%s">\n'
                '         <artifact name="%s-%s.module">\n' % (name, version, name, version))

    def found(self):
        return ["id not in spec: " + self.LABEL]

    def test_a_milestone_version_of_a_coordinate_is_no_label(self):
        self.assertEqual(self.read(self.coordinate()), [])

    def test_a_label_anywhere_else_in_that_file_is_still_found(self):
        for text in ("<!-- %s -->" % self.LABEL,
                     "<!-- %s -->" % self.VERSION,
                     '      <component group="org.junit" name="junit-bom" version="%s">' % self.LABEL,
                     '      <component group="%s" name="junit-bom" version="1.0">' % self.VERSION,
                     '         <artifact name="notes-%s.module">' % self.LABEL,
                     '         <artifact name="notes-5-%s.module">' % self.LABEL,
                     '            <sha256 value="0" origin="%s"/>' % self.VERSION):
            with self.subTest(text=text):
                self.assertEqual(self.read(self.coordinate() + text + "\n"), self.found())

    def test_a_banned_name_inside_a_coordinate_is_still_found(self):
        self.assertEqual(self.read(self.coordinate(name=BANNED[0])), ["banned name: " + BANNED[0]])

    def test_the_same_coordinate_in_any_other_file_is_still_found(self):
        for name in ("verification-metadata.xml", "gradle/verification-metadata.xml",
                     "other/" + self.PATH, "signer/android/gradle/notes.xml"):
            with self.subTest(name=name):
                self.assertEqual(self.read(self.coordinate(), name=name), self.found())


class ChangeFiles(unittest.TestCase):
    def test_change_files_hold_no_internal_names(self):
        allowed = spec_ids()
        problems = []
        checked = 0
        for name in changed_files():
            path = ROOT / name
            if path.is_file():
                checked += 1
                text = public_text(path)
                if text is None:
                    continue
                for reason in violations(text, allowed, generated=is_generated(name)):
                    problems.append("%s: %s" % (name, reason))
        self.assertEqual(problems, [])
        print("GATE-OK %d files" % checked)

    def test_no_em_dash_in_changed_files(self):
        hits = [n for n in changed_files() if (ROOT / n).is_file() and EM_DASH in (public_text(ROOT / n) or "")]
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
