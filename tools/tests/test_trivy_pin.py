"""`tools/release/trivy-pin` names the scanner of the re-scan of published releases: a version and an archive hash.

The two lines are read by name with `sed`, so the file holds exactly those two and nothing else. The hash is the one of
the Linux archive in the vendor's checksum file for that version. The pin file alone owns the version number, so this
test checks the shape of the two lines and holds no copy of a value.
"""
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PIN = ROOT / "tools" / "release" / "trivy-pin"


class ScannerPin(unittest.TestCase):
    def test_the_pin_is_a_version_and_the_hash_of_the_linux_archive(self):
        self.assertRegex(PIN.read_text(encoding="utf-8"), r"\Aversion=[0-9]+\.[0-9]+\.[0-9]+\nlinux_amd64_sha256=[0-9a-f]{64}\n\Z")


if __name__ == "__main__":
    unittest.main()
