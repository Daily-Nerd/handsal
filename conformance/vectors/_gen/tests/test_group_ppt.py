"""Vectors ppt/*: the `agree` points of one person and the view they were read under (CF-17).

`person-points` answers `{points, reason, state}` for the input of `head` and a `person`. The expected points of each row
are written here by name from the sentences of CF-17 (S1 to S7) and read back through the fixture keys; a refusal
carries `null` for the points and the state together. The generator holds the equality with `head` in its own model of
`check-act` (`lib/checkact_model.py`, VR-19): `groups/ppt.py` asks it about the input of every row, minus `person`,
before the row is written, and the guard below is that test. No checker is asked.
"""
import json
import re
import tempfile
import unittest
from pathlib import Path

import generate
from groups import ppt
from lib import base, checkact_model, forge, inputs
from tests import catalog

FX = base.Fixtures(base.fixture_profile())
NOW = base.NOW
IDS = sorted(i for i in generate.shipping_ids() if i.startswith("ppt/"))
ALICES = ("alice", "alice2", "alice3")
MALFORMED = '{"error":"malformed_input"}'
MEMBER = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")   # GP-01
KEYS = {"acts", "lineage", "next", "now", "org", "person", "pin", "synced_at", "tip_statement"}

# name: (person, the devices whose `agree` points are listed, state); reason `ok`
ANSWERS = {
    "ppt/tip-two-devices": ("alice", ("alice", "alice2"), "ok"),
    "ppt/removed-device-excluded": ("alice", ("alice",), "ok"),
    "ppt/unaccepted-class-excluded": ("dave", ("dave",), "ok"),
    "ppt/sign-point-never": ("alice", ALICES, "ok"),
    "ppt/unknown-person-empty": ("zoe", (), "ok"),
    "ppt/no-counting-device-empty": ("bob", (), "ok"),
    "ppt/fork-device-on-every-branch": ("alice", ("alice",), "fork"),
    "ppt/fork-added-on-one-branch-empty": ("dave", (), "fork"),
    "ppt/fork-removed-on-one-branch-gone": ("bob", ("bob",), "fork"),
    "ppt/fork-resolved-equals-tip": ("alice", ("alice", "alice2"), "ok"),
    "ppt/fork-nested-resolve-discarded-branch": ("carol", ("carol",), "fork"),
    "ppt/stale-view": ("alice", ALICES, "stale_view"),
    "ppt/view-in-future": ("alice", ALICES, "view_in_future"),
    "ppt/epoch-superseded": ("alice", ALICES, "epoch_superseded"),
    "ppt/epoch-superseded-with-fork": ("alice", ("alice",), "epoch_superseded"),
    "ppt/witness-not-run-on-stale-view": ("alice", ALICES, "stale_view"),
}
# name: the code of the refusal, null points and null state
REFUSED = {
    "ppt/pin-missing": "pin_missing",
    "ppt/lineage-broken": "lineage_broken",
    "ppt/fold-code-refused": "genesis_unsigned",
    "ppt/witness-missing": "witness_missing",
}
ERRORS = ("ppt/person-input-missing", "ppt/person-malformed")


def points(names):
    found = {(p["x"], p["y"]): p for p in (FX.key(n, "agree").point() for n in names)}
    return [found[k] for k in sorted(found)]


def payload(jws):
    return json.loads(forge.parts(jws)[1])


def methods(acts):
    return [payload(a)["method"].split("local:handsal.")[-1] for a in acts]


def primaries(acts):
    return [a for a in acts if payload(a)["method"] != "local:handsal.act.endorse"]


class Ppt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = catalog.generate_modules(["ppt"], ["ppt"])

    def answer(self, name):
        return json.loads(self.v[name]["anchor"])

    def inp(self, name):
        return self.v[name]["input"]

    # ---- the id set and the shape of every row

    def test_the_group_ids_are_the_twenty_two_of_vector_ids_json(self):
        self.assertEqual(len(IDS), 22)
        self.assertEqual(IDS, sorted(set(ANSWERS) | set(REFUSED) | set(ERRORS)))
        self.assertEqual(sorted(self.v), IDS)
        self.assertNotIn("ppt/extra-key-malformed", IDS)   # an unknown key is ignored, as `head` ignores one (CF-17)

    def test_every_row_is_a_person_points_command_with_the_catalog_code(self):
        for name in IDS:
            self.assertEqual(self.v[name]["command"], "person-points", name)
            out = self.answer(name)
            want = catalog.catalog_code(name)
            self.assertEqual(out.get("error", out.get("reason")), want, name)

    def test_the_points_and_the_state_of_each_row_are_the_ones_its_sentence_names(self):
        for name, (person, devices, state) in ANSWERS.items():
            with self.subTest(name):
                self.assertEqual(self.inp(name)["person"], person)
                self.assertEqual(self.answer(name), {"points": points(devices), "reason": "ok", "state": state})

    def test_a_refusal_has_the_points_and_the_state_null_together(self):
        for name, code in REFUSED.items():
            self.assertEqual(self.v[name]["anchor"], '{"points":null,"reason":"%s","state":null}' % code, name)

    def test_a_missing_or_malformed_person_is_the_error_line(self):
        for name in ERRORS:
            self.assertEqual(self.v[name]["anchor"], MALFORMED, name)
            self.assertEqual(self.v[name]["command"], "person-points", name)

    def test_the_output_line_is_the_jcs_of_the_answer_with_sorted_unique_points(self):
        for name in ANSWERS:
            got = self.answer(name)
            self.assertEqual(self.v[name]["anchor"], json.dumps(got, sort_keys=True, separators=(",", ":")), name)
            keys = [(p["x"], p["y"]) for p in got["points"]]
            self.assertEqual(keys, sorted(set(keys)), name)

    def test_every_input_is_the_conformance_head_input_and_a_person_unless_a_key_is_missing(self):
        for name in IDS:
            got = set(self.inp(name))
            self.assertEqual(got, KEYS - ({"person"} if name == "ppt/person-input-missing" else set()), name)

    def test_no_sign_point_is_listed_and_a_row_lists_only_points_of_its_person(self):   # S1
        sign = {(FX.key(n, "sign").point()["x"], FX.key(n, "sign").point()["y"])
                for n in ("alice", "alice2", "alice3", "bob", "bob2", "carol", "dave", "dave2")}
        for name in ANSWERS:
            listed = {(p["x"], p["y"]) for p in self.answer(name)["points"]}
            self.assertFalse(listed & sign, name)
        self.assertEqual(len(self.answer("ppt/sign-point-never")["points"]), 3)

    # ---- the whole-set guard: the equality of `person-points` and `head` (VR-19), asked of the model of `check-act`

    def test_every_ppt_vector_agrees_with_the_model_of_head(self):
        for name in IDS:
            with self.subTest(name):
                ppt.agree(FX, self.inp(name), self.v[name]["anchor"])

    def test_the_guard_has_teeth(self):
        ok = self.v["ppt/tip-two-devices"]

        def refuses(anchor, name="ppt/tip-two-devices"):
            self.assertRaises(checkact_model.Disagreement, ppt.agree, FX, self.inp(name), anchor)
        ppt.agree(FX, ok["input"], ok["anchor"])
        refuses('{"points":[],"reason":"fork","state":null}')                       # a code where head answers ok
        refuses('{"points":[],"reason":"ok","state":"fork"}')                       # a state where head answers ok
        refuses('{"points":null,"reason":"ok","state":null}')                       # a refusal where head answers ok
        refuses('{"points":[],"reason":"ok","state":"ok"}', "ppt/stale-view")       # ok where the view is stale
        refuses('{"points":[],"reason":"ok","state":"stale_view"}', "ppt/fork-device-on-every-branch")   # fork comes first
        refuses('{"points":[],"reason":"ok","state":"fork"}', "ppt/epoch-superseded-with-fork")         # superseded comes first
        refuses('{"points":null,"reason":"stale_view","state":null}', "ppt/stale-view")   # a view code is a state
        refuses('{"points":[],"reason":"ok","state":"ok"}', "ppt/pin-missing")      # ok where the pin is missing
        refuses('{"points":null,"reason":"lineage_broken","state":null}', "ppt/pin-missing")   # another code
        refuses(MALFORMED)                                                           # an error where the input is whole
        refuses('{"points":[],"reason":"ok","state":"ok"}', "ppt/person-input-missing")   # an answer for a missing person

    # ---- the scenes

    def test_the_tip_rows_differ_from_the_ok_row_by_the_one_fact_the_row_names(self):
        base_row = dict(self.inp("ppt/sign-point-never"))

        def only(name, **change):
            self.assertEqual(self.inp(name), dict(base_row, **change), name)
        only("ppt/stale-view", synced_at=base.shift(NOW, -86401))
        only("ppt/view-in-future", synced_at=base.shift(NOW, 301))
        only("ppt/epoch-superseded", next="yes")

    def test_the_unlisted_person_is_no_member_of_the_original_and_the_one_without_a_device_is(self):   # S2
        members = {m["id"] for m in FX.org["members"]}
        self.assertNotIn(self.inp("ppt/unknown-person-empty")["person"], members)
        self.assertIn(self.inp("ppt/no-counting-device-empty")["person"], members)
        self.assertIn("device.remove", methods(self.inp("ppt/no-counting-device-empty")["acts"]))

    def test_the_removed_and_the_unaccepted_rows_hold_the_device_the_sentence_names(self):   # S1
        acts = self.inp("ppt/removed-device-excluded")["acts"]
        self.assertEqual(methods(primaries(acts)), ["device.add", "device.remove"])
        acts = self.inp("ppt/unaccepted-class-excluded")["acts"]
        added = [payload(a)["ext"]["dev.handsal/act"]["body"] for a in acts
                 if payload(a)["method"] == "local:handsal.device.add"]
        listed = {c["class"] for c in FX.org["policy"]["classes"]}
        self.assertEqual(len(added), 1)
        self.assertNotIn(added[0]["class"], listed)

    def test_the_fork_rows_have_two_children_of_one_node_and_no_resolve_except_where_the_sentence_names_one(self):   # S3
        for name in ("ppt/fork-device-on-every-branch", "ppt/fork-added-on-one-branch-empty",
                     "ppt/fork-removed-on-one-branch-gone", "ppt/epoch-superseded-with-fork"):
            acts = primaries(self.inp(name)["acts"])
            parents = [payload(a)["parent_receipt_hash"] for a in acts]
            self.assertEqual(max(parents.count(p) for p in parents), 2, name)
            self.assertNotIn("chain.resolve", methods(acts), name)

    def test_the_one_branch_rows_name_the_fact_that_is_on_one_branch_only(self):   # S3
        added = self.inp("ppt/fork-added-on-one-branch-empty")["acts"]
        self.assertEqual(sorted(m for m in methods(primaries(added)) if m != "device.add"), ["member.add"])
        removed = self.inp("ppt/fork-removed-on-one-branch-gone")["acts"]
        self.assertEqual(sorted(methods(primaries(removed))), ["device.add", "device.add", "device.remove"])

    def test_the_resolved_row_has_one_resolve_that_chose_one_of_two_children_of_the_root(self):   # S3
        acts = self.inp("ppt/fork-resolved-equals-tip")["acts"]
        resolves = [payload(a) for a in acts if payload(a)["method"] == "local:handsal.chain.resolve"]
        kids = [a for a in acts if payload(a)["method"] == "local:handsal.device.add"
                and payload(a)["parent_receipt_hash"] == FX.org_id]
        self.assertEqual((len(resolves), len(kids)), (1, 2))

    def test_the_nested_row_has_an_unresolved_fork_at_the_root_and_a_resolved_one_below_a_candidate(self):   # S3
        acts = self.inp("ppt/fork-nested-resolve-discarded-branch")["acts"]
        resolves = [payload(a) for a in acts if payload(a)["method"] == "local:handsal.chain.resolve"]
        ids = {inputs.receipt_id(a) for a in primaries(acts)}
        parents = [payload(a)["parent_receipt_hash"] for a in primaries(acts)
                   if payload(a)["method"] != "local:handsal.chain.resolve"]
        self.assertEqual(len(resolves), 1)   # the root fork is unresolved, only the nested one is settled
        self.assertIn(resolves[0]["parent_receipt_hash"], ids)   # below a candidate
        self.assertEqual(parents.count(FX.org_id), 2)
        removes = [a for a in acts if payload(a)["method"] == "local:handsal.device.remove"]
        self.assertEqual(len(removes), 1)   # on the branch the resolve discarded: counted, it would take carol's point out

    def test_the_witness_rows_run_under_the_relay_organization(self):   # S6
        for name in ("ppt/witness-missing", "ppt/witness-not-run-on-stale-view"):
            v = self.inp(name)
            self.assertEqual((v["org"], v["pin"], v["tip_statement"]), (FX.wit_org_id, FX.pin_ok(True), None), name)
        stale = dict(self.inp("ppt/witness-missing"), synced_at=base.shift(NOW, -86401))
        self.assertEqual({k: x for k, x in self.inp("ppt/witness-not-run-on-stale-view").items()},
                         {k: x for k, x in stale.items()})

    def test_the_pin_rows_change_one_thing_of_the_ok_input(self):   # S5
        ok = self.inp("ppt/sign-point-never")
        missing = self.inp("ppt/pin-missing")["pin"]
        self.assertEqual((missing["owner_ok"], missing["reason"]), (False, "pin_missing"))
        self.assertEqual(self.inp("ppt/lineage-broken")["lineage"], [])
        for name, key in (("ppt/pin-missing", "pin"), ("ppt/lineage-broken", "lineage")):
            self.assertEqual({k: x for k, x in self.inp(name).items() if k != key},
                             {k: x for k, x in ok.items() if k != key}, name)
        unsigned = self.inp("ppt/fold-code-refused")["lineage"]
        self.assertEqual([entry["sigs"] for entry in unsigned], [[]])

    def test_the_person_rows_change_only_the_person(self):   # S7
        ok = self.inp("ppt/sign-point-never")
        self.assertEqual(self.inp("ppt/person-input-missing"), {k: x for k, x in ok.items() if k != "person"})
        bad = self.inp("ppt/person-malformed")
        self.assertEqual({k: x for k, x in bad.items() if k != "person"}, {k: x for k, x in ok.items() if k != "person"})
        self.assertIsNone(MEMBER.match(bad["person"]))
        self.assertIsNotNone(MEMBER.match(ok["person"]))


class OneRegistryEntry(unittest.TestCase):
    """The group leaves no trace in the others, and the others leave none in it."""

    def test_ppt_changes_no_other_vector_and_is_the_same_alone_or_after_the_rest(self):
        import importlib
        mods = {n: importlib.import_module("groups." + n) for n in ("hed", "enr", "ppt")}
        ids = generate.shipping_ids()

        def run(names):
            with tempfile.TemporaryDirectory() as d:
                generate.run(d, registry=[mods[n] for n in names], known_ids=ids)
                return {p.name: p.read_bytes() for p in Path(d).glob("*.json")}
        first = run(["ppt", "hed", "enr"])
        rest = run(["hed", "enr"])
        alone = run(["ppt"])
        after = run(["hed", "enr", "ppt"])
        self.assertEqual({k: x for k, x in first.items() if not k.startswith("ppt.")}, rest)
        self.assertEqual({k: x for k, x in first.items() if k.startswith("ppt.")}, alone)
        self.assertEqual(after, first)
        self.assertEqual(len(alone), 22)


if __name__ == "__main__":
    unittest.main()
