"""The catalog check (CF-07, CF-02): every hole in the vector set is reported.

Synthetic trees prove each hole kind is found; the real tree proves the
structural invariants that hold today.
"""
import ast
import contextlib
import io
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))

import check_catalog as cc  # noqa: E402
import extract_vector_ids as ev  # noqa: E402
import manifest  # noqa: E402

SPEC = """\
## 9. Conformance

### CF-07 Coverage rule

Every reason code defined here, except `verifier_unavailable` and `verifier_unexpected`, MUST have at least one vector.

Ordering vectors for VR-02: 1/2 `ord/a-before-b`; 2/3 `ord/b-before-c`; inside 2 `ord/inner`.

Ordering vectors for GP-15: `gen/order-x-before-y`, `gen/order-y-before-z`.

One adjacent pair of GP-15 has no vector: `role_key_class` before `fixture_key` (step 3).

### CF-08 next

## 11. Reason codes

| Code | Where |
|---|---|
| `alpha`, `beta` | step 1 |
| fold error codes (below) | fold |
| `ok` | success |
| `verifier_unavailable`, `verifier_unexpected` | step 9 |

Fold error codes, in GP-15 order where they apply: `gold`, `old_code`; then `silver`.

Retired codes, never reused: `old_code` (gone).

## 12. Vector groups
"""

IDS = ["ord/a-before-b", "ord/b-before-c", "ord/inner", "gen/order-x-before-y",
       "gen/order-y-before-z", "ok/one", "ok/two", "ok/three", "ok/four", "ok/five"]
ANCHORS = {
    "ok/one": '{"reason":"alpha","valid":false}',
    "ok/two": '{"reason":"beta","valid":false}',
    "ok/three": '{"error":"gold"}',
    "ok/four": '{"reason":"silver"}',
    "ok/five": '{"reason":"ok"}',
    "ord/a-before-b": '{"reason":"alpha"}',
    "ord/b-before-c": '{"reason":"beta"}',
    "ord/inner": '{"reason":"beta"}',
    "gen/order-x-before-y": '{"error":"gold"}',
    "gen/order-y-before-z": '{"error":"gold"}',
}


def write_vector(root, name, anchor, file_name=None, owner_signed=False, command="check-act"):
    doc = {"name": name, "command": command, "input": {}}
    if anchor is not None:
        doc["anchor"] = anchor
    fname = file_name or name.replace("/", ".") + ".json"
    folder = Path(root) / "conformance" / "vectors" / ("prod" if owner_signed else "")
    folder.mkdir(exist_ok=True)
    (folder / fname).write_text(json.dumps(doc), encoding="utf-8")


def make_tree(root, ids=IDS, anchors=ANCHORS, pending=()):
    root = Path(root)
    (root / "spec").mkdir()
    (root / "spec" / "profile.md").write_text(SPEC, encoding="utf-8")
    (root / "spec" / "profile-checks.md").write_text("# checks\n", encoding="utf-8")
    (root / "spec" / "profile-display.md").write_text("# display\n", encoding="utf-8")
    (root / "spec" / "profile-interfaces.md").write_text("# part 2\n", encoding="utf-8")
    (root / "spec" / "profile-part3.md").write_text("# part 3\n", encoding="utf-8")
    (root / "spec" / "profile-tests.md").write_text("# tests\n", encoding="utf-8")
    (root / "conformance" / "vectors").mkdir(parents=True)
    listing = {
        "active_count": len(ids), "pending": sorted(pending),
        "ids": sorted(ids), "retired": [], "retired_count": 0,
    }
    (root / "conformance" / "vector-ids.json").write_text(json.dumps(listing), encoding="utf-8")
    for name in ids:
        if name not in pending:
            write_vector(root, name, anchors[name])
    (root / "spec" / "registry.json").write_text(json.dumps({"key_classes": [
        {"id": "apple-se-bio", "status": "active"}]}), encoding="utf-8")
    write_classes(root)


def write_catalog(root, productions, registry=None):
    """`profiles/catalog.json` with one entry per production hash, oldest first (GP-22), and each frozen edition's
    `profiles/<label>/spec/registry.json` (a copy of the tree's registry unless `registry` names the document)."""
    root = Path(root)
    folder = root / "profiles"
    folder.mkdir(exist_ok=True)
    rows = [{"label": "edition-%d" % n, "production": p, "fixture": "uf%d" % n, "bundle": "ub%d" % n,
             "tag": "v%d" % n} for n, p in enumerate(productions, 1)]
    (folder / "catalog.json").write_text(json.dumps(rows), encoding="utf-8")
    text = json.dumps(registry) if registry is not None else (root / "spec" / "registry.json").read_text(encoding="utf-8")
    for row in rows:
        frozen = folder / row["label"] / "spec"
        frozen.mkdir(parents=True, exist_ok=True)
        (frozen / "registry.json").write_text(text, encoding="utf-8")


def kinds(holes):
    return sorted({h.kind for h in holes})


CLASSES = ["membership", "freshness", "validity", "time", "environment", "input", "admission", "capacity", "ok"]
SYNTHETIC_DEFAULT = {"alpha": "validity", "beta": "membership", "gold": "membership", "silver": "membership",
                     "ok": "ok", "verifier_unavailable": "environment", "verifier_unexpected": "environment"}


def write_classes(root, by_command=None, default=None, known_gaps=None):
    """`conformance/reason-classes.json` for a synthetic tree: every code of its spec has a default class."""
    table = {"classes": CLASSES, "default": default or dict(SYNTHETIC_DEFAULT), "by_command": by_command or {}}
    if known_gaps:
        table["known_gaps"] = known_gaps
    (Path(root) / "conformance" / "reason-classes.json").write_text(json.dumps(table), encoding="utf-8")
    return table


def _segment(text):
    """A base64url segment of `text`, as a compact JWS holds one."""
    import base64
    return base64.urlsafe_b64encode(text.encode("utf-8")).rstrip(b"=").decode("ascii")


class Synthetic(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        make_tree(self.tmp)

    def survey(self):
        return cc.survey(self.tmp, steps=3)

    def test_a_complete_tree_has_no_holes(self):
        self.assertEqual(self.survey(), [])

    def test_a_deleted_vector_is_a_missing_file(self):
        (self.tmp / "conformance/vectors/ok.two.json").unlink()
        holes = self.survey()
        self.assertIn(("missing-file", "ok/two"), [(h.kind, h.subject) for h in holes])

    def test_deleting_the_only_defect_vector_uncovers_its_code(self):
        (self.tmp / "conformance/vectors/ok.three.json").unlink()
        got = [(h.kind, h.subject) for h in self.survey()]
        self.assertIn(("code-uncovered", "gold"), got)

    def test_an_uncovered_code_names_the_catalog_rows_that_plan_it(self):
        rows = {"rows": {"ok/three": {"expected": "`gold` fold error", "input": "x"},
                         "ok/other": {"expected": "`silver`", "input": "y"}}}
        (self.tmp / "conformance/effective-rows.json").write_text(json.dumps(rows))
        (self.tmp / "conformance/vectors/ok.three.json").unlink()
        details = {h.subject: h.detail for h in self.survey() if h.kind == "code-uncovered"}
        self.assertIn("ok/three", details["gold"])
        self.assertNotIn("ok/other", details["gold"])
    def test_an_extra_file_is_reported(self):
        write_vector(self.tmp, "ok/extra", '{"reason":"alpha"}')
        self.assertIn(("extra-file", "ok/extra"), [(h.kind, h.subject) for h in self.survey()])

    def test_a_vector_without_anchor_is_reported(self):
        write_vector(self.tmp, "ok/one", None)
        self.assertIn(("no-anchor", "ok/one"), [(h.kind, h.subject) for h in self.survey()])

    def test_a_file_name_that_does_not_match_its_name_is_reported(self):
        (self.tmp / "conformance/vectors/ok.one.json").rename(
            self.tmp / "conformance/vectors/ok.uno.json")
        got = [(h.kind, h.subject) for h in self.survey()]
        self.assertIn(("name-mismatch", "ok.uno.json"), got)

    def test_ordering_vector_alone_does_not_cover_a_code(self):
        # `beta` is in ord/b-before-c, ord/inner and ok/two; drop ok/two.
        (self.tmp / "conformance/vectors/ok.two.json").unlink()
        got = [(h.kind, h.subject) for h in self.survey()]
        self.assertIn(("code-uncovered", "beta"), got)

    def test_excepted_and_retired_codes_need_no_vector(self):
        subjects = [h.subject for h in self.survey() if h.kind == "code-uncovered"]
        for code in ("verifier_unavailable", "verifier_unexpected", "old_code", "ok"):
            self.assertNotIn(code, subjects)

    def test_a_missing_ordering_vector_is_reported(self):
        (self.tmp / "conformance/vectors/ord.b-before-c.json").unlink()
        got = [(h.kind, h.subject) for h in self.survey()]
        self.assertIn(("order-missing", "ord/b-before-c"), got)

    def test_a_pair_without_any_ordering_entry_is_reported(self):
        spec = (self.tmp / "spec/profile.md")
        spec.write_text(spec.read_text().replace("2/3 `ord/b-before-c`; ", ""), encoding="utf-8")
        got = [(h.kind, h.subject) for h in self.survey()]
        self.assertIn(("pair-uncovered", "VR-02 2/3"), got)

    def test_the_gp15_exemption_is_checked_against_the_spec_text(self):
        spec = (self.tmp / "spec/profile.md")
        spec.write_text(spec.read_text().replace("has no vector", "has a vector"), encoding="utf-8")
        with self.assertRaises(cc.CatalogCheckError):
            self.survey()

    def test_count_mismatch_is_reported(self):
        path = self.tmp / "conformance/vector-ids.json"
        doc = json.loads(path.read_text())
        doc["active_count"] += 1
        path.write_text(json.dumps(doc))
        self.assertIn("count-mismatch", kinds(self.survey()))

    def test_duplicate_ids_are_reported(self):
        path = self.tmp / "conformance/vector-ids.json"
        doc = json.loads(path.read_text())
        doc["ids"].append(doc["ids"][0])
        path.write_text(json.dumps(doc))
        self.assertIn("duplicate-id", kinds(self.survey()))

    def test_the_cli_exits_one_with_holes_and_zero_without(self):
        argv = ["--root", str(self.tmp), "--vr02-steps", "3"]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cc.main(argv), 0)
            (self.tmp / "conformance/vectors/ok.two.json").unlink()
            self.assertEqual(cc.main(argv), 1)

    def test_a_tree_without_the_spec_fails_loudly(self):
        (self.tmp / "spec/profile.md").unlink()
        with self.assertRaises(cc.CatalogCheckError):
            self.survey()


class Pending(unittest.TestCase):
    """An id that waits for an owner step is listed in `pending` and is no hole until `--final`."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        extra = {"pro/one": '{"reason":"alpha"}', "pro/two": '{"reason":"beta"}'}
        make_tree(self.tmp, ids=IDS + sorted(extra), anchors={**ANCHORS, **extra},
                  pending=["pro/one", "pro/two"])
        self.pin("uProfileNow")

    def survey(self, final=False):
        return cc.survey(self.tmp, steps=3, final=final)

    def test_a_pending_id_without_a_file_is_no_hole(self):
        self.assertEqual(self.survey(), [])

    def test_the_final_check_makes_every_pending_id_a_hole(self):
        got = [(h.kind, h.subject) for h in self.survey(final=True)]
        self.assertIn(("missing-file", "pro/one"), got)
        self.assertIn(("missing-file", "pro/two"), got)

    def test_a_missing_id_that_is_not_listed_as_pending_is_a_hole(self):
        (self.tmp / "conformance/vectors/ok.one.json").unlink()
        self.assertIn(("missing-file", "ok/one"), [(h.kind, h.subject) for h in self.survey()])

    def test_a_pending_id_that_has_a_file_is_stale(self):
        write_vector(self.tmp, "pro/one", '{"reason":"alpha"}')
        self.assertIn(("pending-stale", "pro/one"), [(h.kind, h.subject) for h in self.survey()])

    def test_a_pending_id_the_owner_signed_is_done_and_no_hole_even_at_the_tag(self):
        self.signed_for("uProfileNow")
        self.assertEqual(self.survey(), [])
        got = [(h.kind, h.subject) for h in self.survey(final=True)]
        self.assertEqual(got, [("missing-file", "pro/two")])

    def test_a_vector_in_the_owner_directory_whose_id_is_not_pending_is_a_hole(self):
        write_vector(self.tmp, "ok/one", '{"reason":"alpha"}', owner_signed=True)
        got = [(h.kind, h.subject) for h in self.survey()]
        self.assertIn(("owner-misplaced", "ok/one"), got)

    def test_the_owner_directory_holds_no_other_kind_of_file_unnoticed(self):
        (self.tmp / "conformance/vectors/prod").mkdir()
        (self.tmp / "conformance/vectors/prod/notes.json").write_text("[]")
        self.assertIn("unreadable", kinds(self.survey()))

    def signed_for(self, *profiles, name="pro/one"):
        """An owner-signed vector whose genesis documents name `profiles`, as the real ones do."""
        doc = {"name": name, "command": "fold", "anchor": '{"reason":"alpha"}',
               "input": {"lineage": [{"doc": {"profile": p}, "sigs": []} for p in profiles]}}
        folder = self.tmp / "conformance/vectors/prod"
        folder.mkdir(exist_ok=True)
        (folder / (name.replace("/", ".") + ".json")).write_text(json.dumps(doc), encoding="utf-8")

    def pin(self, production):
        (self.tmp / "conformance/pins.json").write_text(json.dumps({"production_profile": production}))

    def test_an_owner_signed_vector_naming_the_current_production_profile_is_not_stale(self):
        self.signed_for("uProfileNow")
        self.assertEqual(self.survey(), [])

    def statement_vector(self, profile, name="pro/one", jws=None):
        """An owner-signed person statement (ACT-15): no lineage, the profile it names is in the body of its payload."""
        payload = {"ext": {"dev.handsal/person": {"body": {"profile": profile}}}}
        text = jws or ".".join((_segment("{}"), _segment(json.dumps(payload)), _segment("sig")))
        doc = {"name": name, "command": "check-person", "anchor": '{"reason":"alpha"}', "input": {"jws": text}}
        folder = self.tmp / "conformance/vectors/prod"
        folder.mkdir(exist_ok=True)
        (folder / (name.replace("/", ".") + ".json")).write_text(json.dumps(doc), encoding="utf-8")

    def test_a_person_statement_names_its_profile_in_its_body_and_is_not_stale_when_it_is_current(self):
        self.statement_vector("uProfileNow")
        self.assertEqual(self.survey(), [])
        self.assertEqual(self.stale(), [])

    def test_a_person_statement_of_another_profile_is_stale_like_any_owner_signed_vector(self):
        self.statement_vector("uProfileThen")
        self.assertEqual(self.stale(), [("owner-stale", "pro/one")])
        self.assertIn("uProfileThen", [h.detail for h in self.survey() if h.kind == "owner-stale"][0])

    def test_a_text_that_is_no_statement_names_no_profile_and_never_crashes(self):
        for text in ("", "a.b.c", "not a jws", "x." + _segment("[]") + ".y", "x." + _segment("{") + ".y",
                     "x." + _segment("{}") + ".y", "x." + _segment('{"ext":{"dev.handsal/person":[]}}') + ".y",
                     "x." + _segment('{"ext":{"dev.handsal/act":{"body":{"profile":"uAct"}}}}') + ".y", "x.!!!.y"):
            with self.subTest(text=text):
                self.assertEqual(cc.profiles_named({"input": {"jws": text}}), set())
        self.assertEqual(cc.profiles_named({"input": {"jws": 5}}), set())
        self.statement_vector("uProfileNow", jws="a.b")
        self.assertEqual(self.stale(), [("owner-stale", "pro/one")])      # names no profile: stale, not an error

    def test_an_act_names_the_profiles_of_its_lineage_and_never_one_from_its_text(self):
        both = {"input": {"lineage": [{"doc": {"profile": "uLineage"}}], "jws": "x." + _segment(json.dumps(
            {"ext": {"dev.handsal/person": {"body": {"profile": "uStatement"}}}})) + ".y"}}
        self.assertEqual(cc.profiles_named(both), {"uLineage", "uStatement"})

    def test_the_person_ordering_vectors_are_ordering_vectors(self):   # VR-20 S6
        self.assertTrue(cc._is_ordering("psn/ord-schema-before-method"))
        self.assertFalse(cc._is_ordering("psn/ok"))

    def catalog(self, *productions):
        write_catalog(self.tmp, productions)

    def signed_in_subdirectory(self, label, *profiles, name="pro/one"):
        """A second owner-signed file, in a subdirectory of the owner directory, naming `profiles` in order."""
        doc = {"name": name, "command": "fold", "anchor": '{"reason":"alpha"}',
               "input": {"lineage": [{"doc": {"profile": p}, "sigs": []} for p in profiles]}}
        folder = self.tmp / "conformance/vectors/prod" / label
        folder.mkdir(parents=True, exist_ok=True)
        (folder / (name.replace("/", ".") + ".json")).write_text(json.dumps(doc), encoding="utf-8")

    def stale(self, final=False):
        return [(h.kind, h.subject) for h in self.survey(final=final) if h.kind == "owner-stale"]

    def test_an_owner_signed_vector_naming_a_profile_outside_the_catalog_is_stale(self):   # CF-08 S3
        self.signed_for("uProfileThen")
        self.pin("uProfileNow")
        self.assertEqual(self.stale(), [("owner-stale", "pro/one")])      # before founding: only the current core
        self.catalog("uEdition1")
        self.assertEqual(self.stale(), [("owner-stale", "pro/one")])      # a profile in no entry and not current
        detail = [h.detail for h in self.survey() if h.kind == "owner-stale"][0]
        for text in ("uProfileThen", "uProfileNow", "uEdition1"):
            self.assertIn(text, detail)
        self.assertEqual(self.stale(final=True), [("owner-stale", "pro/one")])

    def test_an_owner_signed_vector_of_an_earlier_edition_is_stale_in_the_tree(self):   # CF-08 S3
        self.pin("uEdition2")
        self.catalog("uEdition1", "uEdition2")
        self.signed_for("uEdition1")
        self.assertEqual(self.stale(), [("owner-stale", "pro/one")])
        self.assertEqual(self.stale(final=True), [("owner-stale", "pro/one")])
        detail = [h.detail for h in self.survey() if h.kind == "owner-stale"][0]
        self.assertIn("belongs to edition-1, it stays in tag v1", detail)
        self.pin("uProfileMovedOn")              # the core moved on: the edition that shipped is an earlier one
        self.catalog("uEdition1")
        self.assertEqual(self.stale(), [("owner-stale", "pro/one")])
        self.signed_for("uProfileMovedOn")
        self.assertEqual(self.stale(), [])

    def test_a_cross_edition_vector_whose_newest_edition_is_current_is_not_stale(self):   # CF-08 S3
        self.pin("uEdition2")
        self.catalog("uEdition1", "uEdition2")
        for named in (("uEdition2",), ("uEdition1", "uEdition2"), ("uEdition2", "uEdition1")):
            with self.subTest(named=named):
                self.signed_for(*named)
                self.assertEqual(self.stale(), [])
                self.assertEqual(self.stale(final=True), [])
        self.pin("uProfileNow")                  # before the current core is frozen as a row
        self.catalog("uEdition1")
        self.signed_for("uEdition1", "uProfileNow")
        self.assertEqual(self.stale(), [])
        self.signed_for("uEdition1")
        self.assertEqual(self.stale(), [("owner-stale", "pro/one")])

    def test_one_file_per_owner_signed_id(self):   # CF-08 S11
        self.pin("uEdition2")
        self.catalog("uEdition1", "uEdition2")
        self.signed_for("uEdition1", "uEdition2")
        self.assertEqual(kinds(self.survey()), [])
        self.signed_in_subdirectory("nested", "uEdition1", "uEdition2")      # a second file for the same id
        holes = [(h.kind, h.subject) for h in self.survey()]
        self.assertIn(("duplicate-id", "pro/one"), holes)
        self.assertNotIn("owner-stale", kinds(self.survey()))                   # both files name the current core
        stale_copy = self.tmp / "conformance/vectors/prod/nested/pro.one.json"
        doc = json.loads(stale_copy.read_text())
        doc["input"]["lineage"] = doc["input"]["lineage"][:1]
        stale_copy.write_text(json.dumps(doc))
        self.assertIn(("duplicate-id", "pro/one"), [(h.kind, h.subject) for h in self.survey()])

    def test_the_release_scripts_write_and_undo_where_the_catalog_check_and_the_bundle_look(self):
        for script in ("prodk.sh", "prodk-undo.sh"):
            text = (ROOT / "tools" / "release" / script).read_text(encoding="utf-8")
            self.assertIn("prod=$repo/" + manifest.OWNER_SIGNED_DIR + "\n", text, script)

    def test_the_stale_vector_is_a_hole_whether_or_not_it_is_the_final_check(self):
        self.signed_for("uProfileThen")
        self.pin("uProfileNow")
        self.assertIn(("owner-stale", "pro/one"), [(h.kind, h.subject) for h in self.survey(final=True)])

    def test_removing_the_stale_vector_makes_its_id_pending_again_and_the_final_check_wants_it(self):
        self.signed_for("uProfileThen")
        self.pin("uProfileNow")
        (self.tmp / "conformance/vectors/prod/pro.one.json").unlink()
        self.assertEqual(self.survey(), [])
        self.assertIn(("missing-file", "pro/one"), [(h.kind, h.subject) for h in self.survey(final=True)])

    def test_an_owner_signed_vector_that_names_no_profile_is_stale(self):
        write_vector(self.tmp, "pro/one", '{"reason":"alpha"}', owner_signed=True)   # input {}: no genesis
        self.assertEqual([(h.kind, h.subject) for h in self.survey()], [("owner-stale", "pro/one")])

    def test_an_owner_signed_vector_that_names_two_profiles_is_stale(self):
        self.signed_for("uProfileNow")
        path = self.tmp / "conformance/vectors/prod/pro.one.json"
        doc = json.loads(path.read_text())
        doc["input"]["lineage"].append({"doc": {"profile": "uProfileThen"}, "sigs": []})
        path.write_text(json.dumps(doc))
        self.assertEqual([(h.kind, h.subject) for h in self.survey()], [("owner-stale", "pro/one")])

    def test_owner_signed_vectors_cannot_be_judged_without_the_pins_file(self):
        self.signed_for("uProfileNow")
        (self.tmp / "conformance/pins.json").unlink()
        with self.assertRaises(cc.CatalogCheckError):
            self.survey()

    def test_without_an_owner_signed_vector_the_pins_file_is_not_needed(self):
        (self.tmp / "conformance/pins.json").unlink()
        self.assertEqual(self.survey(), [])

    def test_the_cli_prints_as_pending_only_the_ids_still_without_a_file(self):
        self.signed_for("uProfileNow")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = cc.main(["--root", str(self.tmp), "--vr02-steps", "3"])
        self.assertEqual(code, 0)
        self.assertIn("pro/two", out.getvalue())
        self.assertNotIn("pro/one", out.getvalue())
        self.assertIn("0 holes, 1 pending", out.getvalue())

    def test_a_pending_id_that_is_no_active_id_is_stale(self):
        path = self.tmp / "conformance/vector-ids.json"
        doc = json.loads(path.read_text())
        doc["pending"].append("ok/nowhere")
        path.write_text(json.dumps(doc))
        self.assertIn(("pending-stale", "ok/nowhere"), [(h.kind, h.subject) for h in self.survey()])

    def test_the_final_check_refuses_a_registry_class_that_is_pending_the_spike(self):
        reg = self.tmp / "spec/registry.json"
        reg.write_text(json.dumps({"key_classes": [{"id": "apple-se-bio", "status": "active"},
                                                    {"id": "win-hello-hw", "status": "pending-spike"}]}))
        self.assertNotIn("class-pending", kinds(self.survey()))
        self.assertIn(("class-pending", "win-hello-hw"), [(h.kind, h.subject) for h in self.survey(final=True)])

    def test_the_cli_final_flag_turns_pending_ids_into_exit_one(self):
        argv = ["--root", str(self.tmp), "--vr02-steps", "3"]
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cc.main(argv), 0)
            self.assertEqual(cc.main(argv + ["--final"]), 1)


class OwnerRun(unittest.TestCase):
    """CF-08 S8, S9: the pending ids are the owner-signed ids, whatever the catalog holds. An id whose precondition the
    tree does not meet is not active, so no switch on the number of editions is left to read."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.owner = ["fix/prodk-one", "prf/prodk-two"]
        anchors = dict(ANCHORS, **{"fix/prodk-one": '{"reason":"alpha"}', "prf/prodk-two": '{"reason":"beta"}',
                                   "prf/built": '{"reason":"alpha"}'})
        make_tree(self.tmp, ids=IDS + self.owner + ["prf/built"], anchors=anchors, pending=self.owner)

    def editions(self, count):
        write_catalog(self.tmp, ["up%d" % n for n in range(1, count + 1)])

    def survey(self, final=False):
        return [(h.kind, h.subject) for h in cc.survey(self.tmp, steps=3, final=final)]

    def test_the_owner_run_ids_are_the_pending_ids(self):   # CF-08 S9
        for count in (0, 1, 2):
            if count:
                self.editions(count)
            self.assertEqual(cc.owner_signed_ids(self.tmp), set(self.owner))
        for name in cc.owner_signed_ids(self.tmp):
            self.assertTrue(name.split("/", 1)[1].startswith("prodk-"), name)

    def test_the_owner_run_is_listed_and_counted_by_the_cli(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(cc.main(["--root", str(self.tmp), "--owner-signed"]), 0)
        self.assertEqual(out.getvalue().splitlines(), sorted(self.owner) + ["2 owner-signed"])

    def test_a_cross_edition_id_the_generator_writes_is_an_ordinary_id(self):
        for count in (0, 1, 2):
            if count:
                self.editions(count)
            self.assertEqual(self.survey(final=True),
                             [("missing-file", "fix/prodk-one"), ("missing-file", "prf/prodk-two")])

    def test_an_id_that_is_not_listed_as_pending_is_a_hole_whatever_the_catalog_holds(self):
        (self.tmp / "conformance/vectors/prf.built.json").unlink()
        self.editions(1)
        self.assertIn(("missing-file", "prf/built"), self.survey())

    def test_a_named_ordering_vector_that_is_not_pending_and_has_no_file_is_still_missing(self):
        (self.tmp / "conformance/vectors/gen.order-x-before-y.json").unlink()
        self.assertIn(("order-missing", "gen/order-x-before-y"), self.survey())

    def test_a_catalog_that_is_not_a_list_fails_loudly(self):
        (self.tmp / "profiles").mkdir()
        (self.tmp / "profiles" / "catalog.json").write_text("{}", encoding="utf-8")
        with self.assertRaises(cc.CatalogCheckError):
            cc.survey(self.tmp, steps=3)


class Wire(unittest.TestCase):
    """GP-23 S4, I3: the catalog check fails an edition whose wire part of the registry differs. The evaluation part
    (the key classes, the fixture-only classes, the policy bounds and the registry's own label) may differ."""

    REGISTRY = {
        "registry_version": "1", "binding": "b1", "enums": {"alg": ["ES256"]},
        "key_classes": [{"id": "apple-se-bio", "status": "active"}],
        "fixture_only": [{"id": "fixture-key"}],
        "methods": [{"method": "approve", "body": "b"}],
        "act_extra_key_types": {"k": "string"},
        "constants": {"MAX_PAYLOAD": "4096", "persons": "9", "relays": "3", "clock_skew_s": "60",
                      "max_validity_s": "10", "max_view_age_s": "20", "max_tip_age_s": "30"},
    }

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        make_tree(self.tmp)
        self.current(self.REGISTRY)

    def current(self, doc):
        (self.tmp / "spec" / "registry.json").write_text(json.dumps(doc), encoding="utf-8")

    def frozen(self, label, doc):
        (self.tmp / "profiles" / label / "spec" / "registry.json").write_text(json.dumps(doc), encoding="utf-8")

    def wire_holes(self):
        return [(h.kind, h.subject) for h in cc.survey(self.tmp, steps=3) if h.kind == "wire-differs"]

    def edited(self, **change):
        doc = json.loads(json.dumps(self.REGISTRY))
        for key, value in change.items():
            doc[key] = value
        return doc

    def test_an_edition_does_not_change_the_wire(self):   # GP-23 S4
        write_catalog(self.tmp, ["up1", "up2"], registry=self.REGISTRY)
        self.assertEqual(self.wire_holes(), [])
        consts = dict(self.REGISTRY["constants"], MAX_PAYLOAD="8192")
        changes = {
            "a wire constant": self.edited(constants=consts),
            "a method": self.edited(methods=[{"method": "approve", "body": "other"}]),
            "an enum": self.edited(enums={"alg": ["ES256", "ES384"]}),
            "the binding": self.edited(binding="b2"),
            "an act key type": self.edited(act_extra_key_types={"k": "number"}),
            "a key nobody classified": self.edited(unclassified="x"),
        }
        for what, doc in changes.items():
            with self.subTest(changed=what):
                self.frozen("edition-2", doc)
                self.assertEqual(self.wire_holes(), [("wire-differs", "edition-2")])
        self.frozen("edition-2", self.REGISTRY)
        self.assertEqual(self.wire_holes(), [])

    def test_the_evaluation_part_may_differ_between_editions(self):
        consts = dict(self.REGISTRY["constants"], persons="12", relays="1", clock_skew_s="5", max_validity_s="1",
                      max_view_age_s="2", max_tip_age_s="3")
        other = self.edited(registry_version="2", constants=consts,
                            key_classes=[{"id": "apple-se-bio", "status": "retired"}, {"id": "new"}],
                            fixture_only=[])
        write_catalog(self.tmp, ["up1", "up2"], registry=self.REGISTRY)
        self.frozen("edition-2", other)
        self.assertEqual(self.wire_holes(), [])

    def test_the_unreleased_current_registry_is_held_to_the_catalog_too(self):
        write_catalog(self.tmp, ["up1"], registry=self.REGISTRY)
        self.current(self.edited(binding="b2"))
        self.assertEqual(self.wire_holes(), [("wire-differs", "spec/registry.json")])

    def test_a_hole_names_what_differs(self):
        write_catalog(self.tmp, ["up1", "up2"], registry=self.REGISTRY)
        self.frozen("edition-2", self.edited(binding="b2", constants=dict(self.REGISTRY["constants"], MAX_PAYLOAD="1")))
        detail = [h.detail for h in cc.survey(self.tmp, steps=3) if h.kind == "wire-differs"][0]
        self.assertIn("binding", detail)
        self.assertIn("constants.MAX_PAYLOAD", detail)

    def test_with_no_edition_there_is_nothing_to_compare(self):
        self.assertEqual(self.wire_holes(), [])

    def test_a_frozen_registry_that_is_missing_or_unreadable_fails_loudly(self):
        write_catalog(self.tmp, ["up1", "up2"], registry=self.REGISTRY)
        path = self.tmp / "profiles" / "edition-2" / "spec" / "registry.json"
        path.write_text("not json", encoding="utf-8")
        with self.assertRaises(cc.CatalogCheckError):
            cc.survey(self.tmp, steps=3)
        path.unlink()
        with self.assertRaises(cc.CatalogCheckError):
            cc.survey(self.tmp, steps=3)

    def test_the_wire_rule_is_the_one_the_checker_projects(self):
        """The two lists live in `registry.py` (the checker) and in the tool: a hidden link made a shown one."""
        tree = ast.parse((ROOT / "checker/python/src/handsal_check/registry.py").read_text(encoding="utf-8"))
        found = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id in ("NOT_WIRE_KEYS", "EVALUATION_CONSTANTS", "EDITION_RULES"):
                    found[node.targets[0].id] = ast.literal_eval(node.value)
        self.assertEqual(set(found), {"NOT_WIRE_KEYS", "EVALUATION_CONSTANTS", "EDITION_RULES"})
        self.assertEqual(found["NOT_WIRE_KEYS"], cc.NOT_WIRE_KEYS)
        self.assertEqual(found["EVALUATION_CONSTANTS"], cc.EVALUATION_CONSTANTS)
        self.assertEqual(found["EDITION_RULES"], cc.EDITION_RULES)

    def test_the_real_registry_has_no_key_the_wire_rule_does_not_know(self):
        doc = json.loads((ROOT / "spec" / "registry.json").read_text(encoding="utf-8"))
        part = cc.wire_part(doc)
        self.assertEqual(sorted(part), sorted(set(doc) - set(cc.NOT_WIRE_KEYS)))
        self.assertEqual(sorted(doc["constants"]),
                         sorted(set(part["constants"]) | set(cc.EVALUATION_CONSTANTS) | set(cc.EDITION_RULES)))

    def test_an_edition_rule_is_outside_the_wire_part(self):
        """ACT-15: the registry of an edition that defines the person statement and the registry of one that does not
        have one wire part, so the catalog check raises no `wire-differs` for it."""
        doc = json.loads((ROOT / "spec" / "registry.json").read_text(encoding="utf-8"))
        self.assertIn("person_statement", doc["constants"])
        older = json.loads(json.dumps(doc))
        del older["constants"]["person_statement"]
        self.assertEqual(cc.wire_part(doc), cc.wire_part(older))
        self.assertNotIn("person_statement", cc.wire_part(doc)["constants"])


class RealTree(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.holes = cc.survey(ROOT)

    def test_the_spec_codes_parse(self):
        spec = manifest.read_profile(ROOT)
        codes, retired, excepted = cc.spec_codes(spec)
        for code in ("jws_shape", "genesis_unsigned", "at_beyond_tip", "witness_missing", "ok"):
            self.assertIn(code, codes)
        self.assertEqual(retired, {"genesis_signer_unknown", "genesis_sig_mismatch", "genesis_head_mismatch"})
        self.assertEqual(excepted, {"verifier_unavailable", "verifier_unexpected", "pin_invalid", "pin_rollback",
                                    "internal", "user_cancel", "key_unavailable", "key_exists", "no_display",
                                    "prompt_refused", "biometric_unavailable", "profile_not_current", "class_pending",
                                    "store_missing", "store_owner", "store_malformed", "store_unavailable",
                                    "store_full", "snapshot_incomplete", "signer_unavailable"})
        self.assertFalse(retired & set(codes))

    def test_the_six_admission_codes_are_checker_codes_with_a_vector_each(self):
        """CF-11, CF-12: the new codes need only-defect vectors. `store_full` from `admit` is the one exception."""
        spec = manifest.read_profile(ROOT)
        codes, _retired, excepted = cc.spec_codes(spec)
        checker = set(cc.checker_codes(spec))
        for code in ("parent_unknown", "already_stored", "act_not_valid", "not_chain_act", "kid_repeated", "not_in_pool"):
            self.assertIn(code, codes)
            self.assertIn(code, checker)
            self.assertNotIn(code, excepted)
        self.assertIn("store_full", excepted)

    def test_the_ordering_lists_parse(self):
        spec = manifest.read_profile(ROOT)
        vr02, gp15 = cc.ordering_vectors(spec)
        self.assertEqual([p for p, _ in vr02 if "/" in p][:2], ["1/2", "2/3"])
        self.assertIn("ord/dup-before-class", [i for _, ids in vr02 for i in ids])
        self.assertEqual(len(gp15), 9)
        # the two cross-edition pairs sit on the one ordering line (CF-07)
        self.assertEqual([i for i in gp15 if str(i).startswith("prf/")],
                         ["prf/order-fixture-before-downgrade", "prf/order-downgrade-before-class"])

    def test_checker_codes_leave_out_the_signer_and_pin_helper_rows(self):
        spec = manifest.read_profile(ROOT)
        got = set(cc.checker_codes(spec))
        for code in ("user_cancel", "schema_refused", "key_exists", "pin_invalid", "pin_rollback", "internal"):
            self.assertNotIn(code, got)
        for code in ("unparseable_input", "malformed_input", "ok", "genesis_unsigned", "verifier_unavailable",
                     "attachment_missing", "local_key_unknown"):
            self.assertIn(code, got)

    def test_anchor_codes_on_disk_can_include_the_ordering_vectors(self):
        with_ord = cc.anchor_codes(ROOT, include_ordering=True)
        without = cc.anchor_codes(ROOT, include_ordering=False)
        self.assertLessEqual(without, with_ord)
        self.assertIn("duplicate_receipt", with_ord)
    def test_no_extra_file_no_missing_anchor_no_name_mismatch_no_count_drift(self):
        bad = [h for h in self.holes
               if h.kind in ("extra-file", "no-anchor", "name-mismatch", "count-mismatch", "duplicate-id")]
        self.assertEqual(bad, [])

    def test_every_ordering_vector_on_disk_and_every_pair_listed(self):
        bad = [h for h in self.holes if h.kind in ("order-missing", "pair-uncovered")]
        self.assertEqual(bad, [])

    def test_the_real_tree_has_no_hole_only_explicit_pending_ids(self):
        self.assertEqual(self.holes, [])

    def test_every_pending_id_is_an_owner_signed_id(self):   # CF-08 S8
        doc = json.loads((ROOT / "conformance/vector-ids.json").read_text())
        self.assertTrue(doc["pending"])
        for ident in doc["pending"]:
            self.assertTrue(ev.is_owner_signed(ident), ident)
        self.assertEqual(doc["pending"], [i for i in doc["ids"] if ev.is_owner_signed(i)])

    def test_the_owner_run_signs_nine_files(self):   # CF-08 S10
        owner = cc.owner_signed_ids(ROOT)
        self.assertEqual(len(owner), 9)
        self.assertEqual(sorted(n for n in owner if n.startswith("prf/")),
                         ["prf/prodk-change-p1-to-p2-ok", "prf/prodk-recheck-p1-epoch-after-repin"])
        self.assertEqual(sorted(n for n in owner if n.startswith("psn/")), ["psn/prodk-person-ok"])

    def test_the_final_check_lists_only_the_production_key_ids_the_owner_has_not_signed(self):
        """What `--final` lists is the owner-signed ids that have no file yet: all of them before the owner step
        and none after it, and never anything else."""
        doc = json.loads((ROOT / "conformance/vector-ids.json").read_text())
        signed = {p.name for p in (ROOT / "conformance/vectors/prod").glob("*.json")} \
            if (ROOT / "conformance/vectors/prod").is_dir() else set()
        unsigned = sorted(n for n in doc["pending"] if n.replace("/", ".") + ".json" not in signed)
        got = [(h.kind, h.subject) for h in cc.survey(ROOT, final=True)]
        self.assertEqual(got, sorted(("missing-file", name) for name in unsigned))
        self.assertIn(len(got), (0, 9))

    def test_the_listing_has_no_conditional_and_no_ship_count(self):
        """One count: every active id ships. A second count would be a place for the two to drift."""
        doc = json.loads((ROOT / "conformance/vector-ids.json").read_text())
        self.assertEqual(set(doc), {"active_count", "ids", "pending", "retired", "retired_count"})


class ClassCensus(unittest.TestCase):
    """Census 3 and 4 of the reason class table (`conformance/reason-classes.json`): every (command, code) a vector
    shows resolves, and every override is shown by a vector, bar the gaps the table itself names."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        make_tree(self.tmp)

    def holes(self):
        return [(h.kind, h.subject) for h in cc.class_holes(self.tmp)]

    def test_a_tree_where_every_observed_pair_resolves_has_no_class_hole(self):
        self.assertEqual(self.holes(), [])

    def test_a_vector_code_the_table_does_not_name_is_unresolved(self):
        write_vector(self.tmp, "ok/ghost", '{"reason":"ghost"}', command="admit")
        self.assertEqual(self.holes(), [("class-unresolved", "admit/ghost")])

    def test_an_override_no_vector_shows_is_a_hole(self):
        write_classes(self.tmp, by_command={"recheck-act": {"alpha": "validity"}})
        self.assertEqual(self.holes(), [("class-override-unshown", "recheck-act/alpha")])

    def test_an_override_a_vector_shows_is_no_hole(self):
        write_classes(self.tmp, by_command={"recheck-act": {"alpha": "membership"}})
        write_vector(self.tmp, "ok/rck", '{"reason":"alpha"}', command="recheck-act")
        self.assertEqual(self.holes(), [])

    def test_a_named_gap_is_no_hole_while_no_vector_shows_the_override(self):
        write_classes(self.tmp, by_command={"compact": {"alpha": "admission"}},
                      known_gaps={"compact/alpha": "its vector waits"})
        self.assertEqual(self.holes(), [])

    def test_a_named_gap_a_vector_now_shows_is_stale(self):
        write_classes(self.tmp, by_command={"compact": {"alpha": "admission"}},
                      known_gaps={"compact/alpha": "its vector waits"})
        write_vector(self.tmp, "ok/cmp", '{"reason":"alpha"}', command="compact")
        self.assertEqual(self.holes(),
                         [("class-gap-stale", "compact/alpha")])

    def test_a_named_gap_that_is_no_override_is_stale(self):
        write_classes(self.tmp, known_gaps={"compact/alpha": "its vector waits"})
        self.assertEqual(self.holes(), [("class-gap-stale", "compact/alpha")])

    def test_the_cli_reports_a_class_hole(self):
        argv = ["--root", str(self.tmp), "--vr02-steps", "3"]
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cc.main(argv), 0)
            write_vector(self.tmp, "ok/ghost", '{"reason":"ghost"}', command="admit")
            (self.tmp / "conformance/vector-ids.json").write_text(json.dumps({
                "active_count": len(IDS) + 1, "pending": [], "ids": sorted(IDS) + ["ok/ghost"],
                "retired": [], "retired_count": 0}), encoding="utf-8")
            self.assertEqual(cc.main(argv), 1)
        self.assertIn("class-unresolved", out.getvalue())

    def test_a_missing_table_is_a_hole_and_not_a_skip(self):
        (self.tmp / "conformance" / "reason-classes.json").unlink()
        self.assertEqual(self.holes(), [("class-table", "conformance/reason-classes.json")])


def table_of(default, by_command=None):
    return {"classes": CLASSES, "default": default, "by_command": by_command or {}}


class ClassAppendOnly(unittest.TestCase):
    """Census 5: a published class never changes. The table of the previous tag is the floor of the current one."""

    PREVIOUS = {"alpha": "validity", "beta": "membership", "ok": "ok"}

    def holes(self, current, previous=None):
        previous = table_of(self.PREVIOUS) if previous is None else previous
        return [(h.kind, h.subject) for h in cc.append_only_holes(current, previous)]

    def test_the_same_table_passes(self):
        self.assertEqual(self.holes(table_of(self.PREVIOUS)), [])

    def test_a_table_that_only_appends_passes(self):
        current = table_of(dict(self.PREVIOUS, gamma="time"), {"compact": {"gamma": "input"}})
        self.assertEqual(self.holes(current), [])

    def test_a_removed_code_is_a_hole(self):
        current = table_of({"alpha": "validity", "ok": "ok"})
        self.assertEqual(self.holes(current), [("class-removed", "beta")])

    def test_a_changed_default_is_a_hole_for_the_default_and_for_every_override_command(self):
        current = table_of(dict(self.PREVIOUS, beta="freshness"), {"admit": {"alpha": "input"}})
        self.assertEqual(sorted(self.holes(current)), [("class-changed", "admit/alpha"),
                                                       ("class-changed", "admit/beta"), ("class-changed", "beta")])

    def test_a_new_override_of_a_published_pair_is_a_hole(self):
        current = table_of(self.PREVIOUS, {"admit": {"beta": "admission"}})
        self.assertEqual(self.holes(current), [("class-changed", "admit/beta")])

    def test_a_removed_override_is_a_hole(self):
        previous = table_of(self.PREVIOUS, {"admit": {"beta": "admission"}})
        self.assertEqual(self.holes(table_of(self.PREVIOUS), previous), [("class-changed", "admit/beta")])


class ClassPrevious(unittest.TestCase):
    """The previous tag's table, or an explicit statement that there is none (never a silent skip)."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        (self.tmp / "conformance").mkdir()

    def git(self, *args):
        base = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false",
                "-c", "tag.gpgsign=false", "-c", "init.defaultBranch=main"]
        subprocess.run(base + list(args), cwd=self.tmp, check=True, capture_output=True)

    def commit(self, table=None, tag=None):
        path = self.tmp / "conformance" / "reason-classes.json"
        if table is not None:
            path.write_text(json.dumps(table), encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-m", "c", "--allow-empty")
        if tag:
            self.git("tag", tag)

    def test_a_tree_that_is_no_git_checkout_says_so(self):
        table, note = cc.previous_class_table(self.tmp)
        self.assertIsNone(table)
        self.assertIn("no previous table", note)
        self.assertIn("not a git checkout", note)

    def test_a_checkout_with_no_earlier_tag_says_so(self):
        self.git("init")
        self.commit(table_of({"ok": "ok"}))
        table, note = cc.previous_class_table(self.tmp)
        self.assertIsNone(table)
        self.assertIn("no previous table", note)
        self.assertIn("no earlier tag", note)

    def test_a_previous_tag_without_a_table_is_the_first_release_and_says_so(self):
        self.git("init")
        self.commit(tag="v1")
        self.commit(table_of({"ok": "ok"}))
        table, note = cc.previous_class_table(self.tmp)
        self.assertIsNone(table)
        self.assertIn("v1 has none", note)
        self.assertIn("first release", note)

    def test_the_previous_tag_table_is_read(self):
        self.git("init")
        first = table_of({"ok": "ok"})
        self.commit(first, tag="v1")
        self.commit(table_of({"ok": "ok", "alpha": "time"}))
        table, note = cc.previous_class_table(self.tmp)
        self.assertEqual(table, first)
        self.assertIn("v1", note)

    def test_a_head_that_is_itself_tagged_compares_with_the_tag_before_it(self):
        self.git("init")
        first = table_of({"ok": "ok"})
        self.commit(first, tag="v1")
        self.commit(table_of({"ok": "ok", "alpha": "time"}), tag="v2")
        table, note = cc.previous_class_table(self.tmp)
        self.assertEqual(table, first)
        self.assertIn("v1", note)

    def test_the_cli_says_there_is_no_previous_table_in_a_tree_without_one(self):
        tree = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tree)
        make_tree(tree)
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cc.main(["--root", str(tree), "--vr02-steps", "3"]), 0)
        self.assertIn("no previous table", out.getvalue())

    def test_the_cli_fails_on_a_class_that_changed_since_the_previous_tag(self):
        self.git("init")
        self.commit(table_of({"ok": "ok", "alpha": "validity"}), tag="v1")
        self.commit()
        make_tree(self.tmp)
        write_classes(self.tmp, default=dict(SYNTHETIC_DEFAULT, alpha="time"))
        # the synthetic tree's own table drives the check; v1 held alpha as validity
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cc.main(["--root", str(self.tmp), "--vr02-steps", "3"]), 1)
        self.assertIn("class-changed", out.getvalue())


class RealClasses(unittest.TestCase):
    def test_the_real_tree_has_no_class_hole(self):
        self.assertEqual(cc.class_holes(ROOT), [])

    def test_the_table_names_no_gap_because_a_vector_shows_every_override(self):
        """`compact` and `agree-points` answer `lineage_broken` as admission, and `cmp/store-original-wrong-org` and
        `agp/lineage-broken-refused` show them: the ledger of overrides without a vector is empty."""
        table = json.loads((ROOT / "conformance" / "reason-classes.json").read_text(encoding="utf-8"))
        self.assertEqual(table.get("known_gaps", {}), {})
        shown = cc.observed_pairs(ROOT)
        for command in ("compact", "agree-points"):
            self.assertIn((command, "lineage_broken"), shown)


if __name__ == "__main__":
    unittest.main()
