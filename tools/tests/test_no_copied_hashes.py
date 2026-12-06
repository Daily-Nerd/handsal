"""No tracked source or test spells out a profile hash.

A profile hash moves with every edit of a core file (CF-01). A copy of one in a test or a source is a value that
goes stale at the next spec edit and says so only when the suite that holds it runs. The hashes have owners: the
catalog (`profiles/catalog.json`) for the frozen editions, `tools/manifest.py` for the live core, and the generated
tables of the two signers. Everything else reads them from there.

The guard looks for every production and fixture hash of the catalog and of the live core in every tracked or new
file, except where a hash is data by design: the catalog and its copy in the checker, the pins file, the frozen
editions, the conformance vectors (they embed the hash in their genesis) and the generated regions of the two signer
tables.
"""
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import manifest  # noqa: E402

HASHSTR = re.compile(r"uEi[A-Za-z0-9_-]{44}(?![A-Za-z0-9_-])")

# files and trees that hold hashes as data (written by a tool, or the vectors that embed them)
DATA = (
    "profiles/",
    "conformance/pins.json",
    "conformance/vectors/",
    "checker/python/src/handsal_check/data/",
)
# generated regions: (file, first line of the region, line that ends it); both lines belong to the region
REGIONS = (
    ("signer/apple/Sources/HandsalCore/Profiles.swift", "// handsal:editions begin", "// handsal:editions end"),
    ("signer/windows/core/profiles.rs", "pub const VERSIONS", "}];"),
)


def known(root):
    """Every profile hash a copy could spell: both kinds of every catalog row and of the live core."""
    found = set()
    for row in json.loads((Path(root) / "profiles" / "catalog.json").read_text(encoding="utf-8")):
        found.update((row["production"], row["fixture"]))
    found.update(manifest.profile_hash(kind, root) for kind in manifest.KINDS)
    return found


def outside_regions(rel, text):
    """`text` without the generated region of `rel`, when it has one."""
    for name, begin, end in REGIONS:
        if rel != name:
            continue
        kept, inside = [], False
        for line in text.splitlines():
            if not inside and line.strip().startswith(begin):
                inside = True
            if not inside:
                kept.append(line)
            elif line.strip() == end:
                inside = False
        return "\n".join(kept)
    return text


def copies(root, names):
    """`{path: sorted hashes}` for every file of `names` (repo-relative) that spells a hash of `known(root)`."""
    root, hashes, out = Path(root), known(root), {}
    for rel in names:
        if rel.startswith(DATA) or not (root / rel).is_file():
            continue
        text = outside_regions(rel, (root / rel).read_bytes().decode("utf-8", errors="replace"))
        spelled = sorted(set(HASHSTR.findall(text)) & hashes)
        if spelled:
            out[rel] = spelled
    return out


def tracked(root):
    done = subprocess.run(["git", "-C", str(root), "ls-files", "--cached", "--others", "--exclude-standard"],
                          capture_output=True, text=True, check=True)
    return sorted(set(done.stdout.splitlines()))


class TheTree(unittest.TestCase):
    def test_no_tracked_file_spells_a_profile_hash_outside_its_owners(self):
        self.assertEqual(copies(ROOT, tracked(ROOT)), {})


class TheGuard(unittest.TestCase):
    """The guard is red on a planted literal and quiet where a hash is data. Built in a temp tree, never committed."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        (self.root / "profiles").mkdir()
        self.old = "uEi" + "A" * 44
        self.live = manifest.profile_hash("production", ROOT)
        # a tree of its own: its catalog, and the core files the live hash is computed from
        (self.root / "profiles" / "catalog.json").write_text(json.dumps([
            {"label": "edition-1", "production": self.old, "fixture": "uEi" + "B" * 44, "bundle": "uEi" + "C" * 44, "tag": "v0"}]))
        for rel in manifest.CORE_FILES:
            target = self.root / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / rel).read_bytes())

    def put(self, rel, text):
        target = self.root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        return rel

    def test_a_catalog_hash_in_a_test_is_found(self):
        rel = self.put("signer/tests/draft.rs", 'const PROFILE: &str = "%s";\n' % self.old)
        self.assertEqual(copies(self.root, [rel]), {rel: [self.old]})

    def test_the_live_hash_in_a_script_is_found(self):
        rel = self.put("tools/x.sh", "want=%s\n" % self.live)
        self.assertEqual(copies(self.root, [rel]), {rel: [self.live]})

    def test_the_fixture_hash_is_found_too(self):
        fixture = "uEi" + "B" * 44
        rel = self.put("a/b.swift", 'let p = "%s"\n' % fixture)
        self.assertEqual(copies(self.root, [rel]), {rel: [fixture]})

    def test_a_hash_that_is_no_profile_is_not_found(self):
        rel = self.put("a/b.py", 'x = "uEi%s"\n' % ("Z" * 44))
        self.assertEqual(copies(self.root, [rel]), {})

    def test_a_longer_token_that_starts_with_a_hash_is_not_a_hash(self):
        rel = self.put("a/b.py", 'x = "%sQQ"\n' % self.old)
        self.assertEqual(copies(self.root, [rel]), {})

    def test_the_data_files_and_trees_are_not_scanned(self):
        names = [self.put(rel, "%s\n" % self.old) for rel in
                 ("profiles/edition-1/x.json", "conformance/pins.json", "conformance/vectors/a.json",
                  "checker/python/src/handsal_check/data/profiles/catalog.json")]
        self.assertEqual(copies(self.root, names), {})

    def test_the_generated_region_of_the_swift_table_is_not_scanned_and_the_rest_is(self):
        swift = "signer/apple/Sources/HandsalCore/Profiles.swift"
        inside = "// head\n// handsal:editions begin\n    production: \"%s\",\n// handsal:editions end\n" % self.old
        self.put(swift, inside)
        self.assertEqual(copies(self.root, [swift]), {})
        self.put(swift, inside + 'let stray = "%s"\n' % self.old)
        self.assertEqual(copies(self.root, [swift]), {swift: [self.old]})

    def test_the_generated_region_of_the_rust_table_is_not_scanned_and_the_rest_is(self):
        rust = "signer/windows/core/profiles.rs"
        inside = ('// head\npub const VERSIONS: &[FrozenRow<\'static>] = &[FrozenRow {\n    production: "%s",\n}];\n' % self.old)
        self.put(rust, inside)
        self.assertEqual(copies(self.root, [rust]), {})
        self.put(rust, inside + 'const STRAY: &str = "%s";\n' % self.old)
        self.assertEqual(copies(self.root, [rust]), {rust: [self.old]})


if __name__ == "__main__":
    unittest.main()
