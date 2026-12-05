"""The last release is read from one place, the catalog, and every guard that compares with it names it the same way.

`release_base.LAST_RELEASE` is the tag of the newest catalog row: it moves when the edition cut appends a row, with
no edit anywhere else. The guards that read the release (`identity_guards`, `test_fold_identity`,
`test_fold_differential`, `sync_worlds`) import it; none of them keeps a constant of its own that means the same.
"""
import ast
import json
import unittest
from pathlib import Path

from . import (identity_guards, release_base, release_tree, sync_worlds, test_fold_differential,
               test_fold_identity)

TESTS = Path(__file__).resolve().parent


def module_constants(path):
    """`{name: value node}` of the names a module assigns at its top level."""
    found = {}
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    found[target.id] = node.value
    return found


class Constants(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads(release_base.CATALOG.read_text(encoding="utf-8"))

    def test_the_last_release_is_the_tag_of_the_newest_catalog_row(self):
        self.assertEqual(release_base.LAST_RELEASE, self.rows[-1]["tag"])

    def test_the_pending_edition_is_the_one_after_the_newest_row(self):
        self.assertEqual(release_base.PENDING_EDITION, "edition-%d" % (len(self.rows) + 1))
        self.assertNotIn(release_base.PENDING_EDITION, [row["label"] for row in self.rows])

    def test_a_label_that_is_not_edition_n_is_an_error_not_a_guess(self):
        for rows in ([{"label": "edition-1"}, {"label": "second"}], [{"label": "edition-2"}], []):
            with self.subTest(rows=rows), self.assertRaises(ValueError) as caught:
                release_base.pending_edition(rows)
            self.assertIn("edition-", str(caught.exception))

    def test_the_pending_edition_of_well_formed_rows(self):
        self.assertEqual(release_base.pending_edition([{"label": "edition-1"}, {"label": "edition-2"}]), "edition-3")


class OneName(unittest.TestCase):
    def test_every_guard_holds_the_one_object(self):
        for module in (identity_guards, test_fold_identity, test_fold_differential, sync_worlds):
            with self.subTest(module=module.__name__):
                self.assertIs(module.LAST_RELEASE, release_base.LAST_RELEASE)

    def test_no_test_module_names_the_last_release_a_second_time(self):
        """A module-level `TAG`, or a module-level string equal to the last release, is a second name for it. The
        fixed history of older releases (`LegacyStores.TAGS`, an attribute of a class) is not at module level."""
        wrong = []
        for path in sorted(TESTS.glob("*.py")):
            if path.name == "release_base.py":
                continue
            for name, value in module_constants(path).items():
                same = isinstance(value, ast.Constant) and value.value == release_base.LAST_RELEASE
                if name == "TAG" or same:
                    wrong.append("%s: %s" % (path.name, name))
        self.assertEqual(wrong, [])

    def test_the_differential_base_has_no_second_name_either(self):
        self.assertFalse(hasattr(test_fold_differential, "TAG"))
        self.assertFalse(hasattr(test_fold_identity, "TAG"))
        self.assertFalse(hasattr(sync_worlds, "TAG"))


class Loading(unittest.TestCase):
    def test_the_tree_loader_names_the_package_by_its_tag(self):
        old = release_tree.load(release_base.LAST_RELEASE)
        self.assertEqual(old.__name__, release_tree.name_of(release_base.LAST_RELEASE))
        self.assertEqual(release_tree.name_of("v0.4.2"), "handsal_check_v042")


if __name__ == "__main__":
    unittest.main()
