"""The last release is read from one place, the catalog, and every guard that compares with it names it the same way.

`release_base.LAST_RELEASE` is the tag of the newest catalog row: it moves when the edition cut appends a row, with
no edit anywhere else. The guards that read the release (`identity_guards`, `test_fold_identity`,
`test_fold_differential`, `sync_worlds`) import it; none of them keeps a constant of its own that means the same.
"""
import ast
import json
import unittest
from pathlib import Path
from unittest import mock

from .fold_commands import COMMAND_MODULES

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


class EvaluationChange(unittest.TestCase):
    """The one list of the files an edition rewrites while its tag does not exist is kept with the base release."""

    def test_the_identity_guard_reads_the_list_of_release_base(self):
        self.assertIs(test_fold_identity.EVALUATION_CHANGE, release_base.EVALUATION_CHANGE)

    def test_the_list_is_the_pending_edition_or_none(self):
        change = release_base.EVALUATION_CHANGE
        self.assertTrue(change is None or change["edition"] == release_base.PENDING_EDITION)

    def test_the_list_names_the_modules_that_decide_which_devices_count(self):
        change = release_base.EVALUATION_CHANGE
        self.assertEqual(change["edition"], "edition-5")
        self.assertLessEqual({"state", "tree"}, set(change["files"]))
        self.assertIn("test_fold_differential", change["authority"])


class Loading(unittest.TestCase):
    def test_the_tree_loader_names_the_package_by_its_tag(self):
        old = release_tree.load(release_base.LAST_RELEASE)
        self.assertEqual(old.__name__, release_tree.name_of(release_base.LAST_RELEASE))
        self.assertEqual(release_tree.name_of("v0.4.2"), "handsal_check_v042")


CATALOG_ROWS = [{"label": "edition-1", "tag": "v0.1.0"}, {"label": "edition-2", "tag": "v0.2.0"}]
EDIT = (("resolve", "x", "y"),)
UNKNOWN_ID = "CF-%d" % 99   # a requirement id no heading of the spec defines


def planted(**kw):
    """An `AnswerChange` that is well formed for `CATALOG_ROWS` (its edition is edition-3), with fields replaced."""
    fields = dict(edition="edition-3", command="agree-points", spec_id="CF-16", reason="a reason", edits=EDIT)
    fields.update(kw)
    return release_base.AnswerChange(**fields)


class AnswerChangeProblems(unittest.TestCase):
    """The list of answer changes lasts only until the tag of its edition (the fourth check of the differential)."""

    def problems(self, changes, rows=CATALOG_ROWS, ids=("CF-16", "CF-08")):
        return release_base.answer_change_problems(changes, rows, ids)

    def test_none_is_no_list_and_a_well_formed_entry_has_no_problem(self):
        self.assertEqual(self.problems(None), [])
        self.assertEqual(self.problems((planted(),)), [])

    def test_the_live_list_is_none_or_well_formed(self):
        catalog = json.loads(release_base.CATALOG.read_text(encoding="utf-8"))
        self.assertEqual(release_base.answer_change_problems(release_base.ANSWER_CHANGES, catalog,
                                                             release_base.spec_ids()), [])

    def test_an_empty_tuple_must_be_none(self):
        self.assertEqual(self.problems(()), ["the list is empty: it is None"])

    def test_an_entry_of_an_edition_that_has_a_tag_is_stale(self):
        self.assertEqual(self.problems((planted(edition="edition-2"),)),
                         ["edition-2 has a tag: set ANSWER_CHANGES to None"])

    def test_an_entry_of_an_edition_that_is_not_the_pending_one_is_wrong(self):
        self.assertEqual(self.problems((planted(edition="edition-9"),)),
                         ["edition-9 is not the pending edition edition-3"])

    def test_a_command_outside_the_fold_commands_is_wrong(self):
        self.assertEqual(self.problems((planted(command="sync"),)), ["sync is no fold command of COMMAND_MODULES"])
        self.assertIn("agree-points", COMMAND_MODULES)

    def test_a_spec_id_the_spec_does_not_define_is_wrong(self):
        self.assertEqual(self.problems((planted(spec_id=UNKNOWN_ID),)), ["%s is no requirement of the spec" % UNKNOWN_ID])

    def test_an_entry_without_a_reason_or_without_edits_is_wrong(self):
        self.assertEqual(self.problems((planted(reason=" "),)), ["agree-points: no reason"])
        self.assertEqual(self.problems((planted(edits=()),)), ["agree-points: no edit"])

    def test_every_problem_of_every_entry_is_reported(self):
        wrong = self.problems((planted(spec_id=UNKNOWN_ID), planted(command="sync", reason="")))
        self.assertEqual(len(wrong), 3)

    def test_the_spec_ids_are_the_headings_of_the_spec(self):
        ids = release_base.spec_ids()
        self.assertIn("CF-16", ids)
        self.assertGreater(len(ids), 100)

    def test_no_list_admits_the_plain_release(self):
        with mock.patch.object(release_base, "ANSWER_CHANGES", None):
            self.assertIs(release_base.admitted(), release_tree.load(release_base.LAST_RELEASE))

    def test_the_live_list_is_the_one_entry_of_the_pending_edition_that_reads_the_frontier(self):
        """The edition counts the nodes the walk reaches from each candidate (CF-16 S7): one entry, of `agree-points`,
        rewriting the one function of the release that listed the leaves."""
        (change,) = release_base.ANSWER_CHANGES
        self.assertEqual((change.edition, change.command, change.spec_id),
                         (release_base.PENDING_EDITION, "agree-points", "CF-16"))
        self.assertEqual([edit[0] for edit in change.edits], ["agreepoints"])
        self.assertNotIn("fork.frontier", change.edits[0][2])   # the restatement shares no code with the new tree
        self.assertEqual(release_base.answer_change_problems(
            release_base.ANSWER_CHANGES, json.loads(release_base.CATALOG.read_text(encoding="utf-8")),
            release_base.spec_ids()), [])


class Rewriting(unittest.TestCase):
    """`release_tree.load_rewritten`: edits of the release's source, each text found exactly once."""
    CHOSEN = "        return {x.choose for x in self.at(node) if self.current(x)}"

    def test_a_text_that_is_absent_or_repeated_is_an_error(self):
        for old in ("no such text in the module", "self.epoch"):
            with self.subTest(old=old), self.assertRaises(ValueError):
                release_tree.load_rewritten(release_base.LAST_RELEASE, [("resolve", old, "x")])

    def test_a_module_that_is_not_in_the_release_is_an_error(self):
        with self.assertRaises(ValueError):
            release_tree.load_rewritten(release_base.LAST_RELEASE, [("no_such_module", "x", "y")])

    def test_edits_apply_in_order_each_to_the_text_the_one_before_left(self):
        package = release_tree.load_rewritten(release_base.LAST_RELEASE, [
            ("resolve", self.CHOSEN, "        return set()   # planted"),
            ("resolve", "# planted", "# planted twice")])
        text = Path(release_tree.module(package, "resolve").__file__).read_text(encoding="utf-8")
        self.assertIn("return set()   # planted twice", text)
        self.assertNotIn(self.CHOSEN, text)

    def test_an_edit_of_the_release_leaves_the_release_itself_alone(self):
        release_tree.load_rewritten(release_base.LAST_RELEASE, [("resolve", self.CHOSEN, "        return set()")])
        text = Path(release_tree.module(release_tree.load(release_base.LAST_RELEASE), "resolve").__file__).read_text(
            encoding="utf-8")
        self.assertIn(self.CHOSEN, text)

    def test_load_edited_is_a_rewrite_of_one_edit(self):
        package = release_tree.load_edited(release_base.LAST_RELEASE, "resolve", self.CHOSEN, "        return set()")
        text = Path(release_tree.module(package, "resolve").__file__).read_text(encoding="utf-8")
        self.assertNotIn(self.CHOSEN, text)


if __name__ == "__main__":
    unittest.main()
