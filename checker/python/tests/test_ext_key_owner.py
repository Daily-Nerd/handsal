"""The key of the act object in `ext` has one owner, `envelope.EXT_KEY`: no other module of the checker spells it as a value."""
import ast
import unittest
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src" / "handsal_check"
KEY = "dev.handsal/" + "act"


def spells_the_key(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return any(isinstance(n, ast.Constant) and n.value == KEY for n in ast.walk(tree))


class ExtKeyOwner(unittest.TestCase):
    def test_only_the_envelope_module_spells_the_key(self):
        self.assertEqual(sorted(p.name for p in SRC.glob("*.py") if spells_the_key(p)), ["envelope.py"])


if __name__ == "__main__":
    unittest.main()
