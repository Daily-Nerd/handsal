"""Vectors plc/*: where an id stands in the pinned view, and under which view.

`place` answers `{epoch, place, reason, state}` for the input of `head` and an `id`. The place, the epoch and the state of
each row are written here by name from the sentences of the requirement (S1 to S8) and read back from the row's own
input, so a row that names another node than its name says fails. A refusal carries `null` for the epoch, the place and
the state together. The generator holds the agreement with the head rule of VR-12 in its own model of `check-act`
(`lib/checkact_model.py`): `groups/plc.py` asks it about the input of every row before the row is written, and the guard
below is that test. No checker is asked.
"""
import json
import tempfile
import unittest
from pathlib import Path

import generate
from groups import plc
from lib import base, checkact_model, forge, inputs
from tests import catalog

FX = base.Fixtures(base.fixture_profile())
NOW = base.NOW
IDS = sorted(i for i in generate.shipping_ids() if i.startswith("plc/"))
MALFORMED = '{"error":"malformed_input"}'
KEYS = {"acts", "id", "lineage", "next", "now", "org", "pin", "synced_at", "tip_statement"}
FIRST, LAST = "first", "last"   # the epoch an answer names: the one the lineage opens with, the one it ends in

# name: (place, epoch, state); reason `ok`
ANSWERS = {
    "plc/chain-tip": ("chain", FIRST, "ok"),
    "plc/chain-middle": ("chain", FIRST, "ok"),
    "plc/chain-position-zero": ("chain", FIRST, "ok"),
    "plc/earlier-epoch-root": ("earlier_epoch", FIRST, "ok"),
    "plc/earlier-epoch-on-path": ("earlier_epoch", FIRST, "ok"),
    "plc/earlier-epoch-h": ("earlier_epoch", FIRST, "ok"),
    "plc/two-epochs-last-epoch-id": ("chain", LAST, "ok"),
    "plc/earlier-epoch-off-path-unknown": ("unknown", None, "ok"),
    "plc/unknown-id": ("unknown", None, "ok"),
    "plc/unknown-hash-of-another-document": ("unknown", None, "ok"),
    "plc/off-chain-resolve-discarded": ("off_chain", FIRST, "ok"),
    "plc/off-chain-nested-resolve-discarded": ("off_chain", FIRST, "ok"),
    "plc/fork-parent-chain": ("chain", FIRST, "fork"),
    "plc/fork-candidate-off-chain": ("off_chain", FIRST, "fork"),
    "plc/fork-below-candidate-off-chain": ("off_chain", FIRST, "fork"),
    "plc/stale-view": ("chain", FIRST, "stale_view"),
    "plc/view-in-future": ("chain", FIRST, "view_in_future"),
    "plc/epoch-superseded": ("chain", FIRST, "epoch_superseded"),
    "plc/epoch-superseded-with-fork": ("chain", FIRST, "epoch_superseded"),
    "plc/fork-before-stale-view": ("chain", FIRST, "fork"),
    "plc/witness-not-run-on-stale-view": ("chain", FIRST, "stale_view"),
}
# name: the code of the refusal, null epoch, place and state
REFUSED = {
    "plc/pin-missing": "pin_missing",
    "plc/lineage-broken": "lineage_broken",
    "plc/fold-code-refused": "genesis_unsigned",
    "plc/witness-missing": "witness_missing",
}
ERRORS = ("plc/id-input-missing", "plc/id-malformed")


def payload(jws):
    return json.loads(forge.parts(jws)[1])


def methods(acts):
    return [payload(a)["method"].split("local:handsal.")[-1] for a in acts]


def primaries(acts):
    return [a for a in acts if payload(a)["method"] != "local:handsal.act.endorse"]


def parents(acts):
    return {inputs.receipt_id(a): payload(a)["parent_receipt_hash"] for a in primaries(acts)}


class Plc(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.v = catalog.generate_modules(["plc"], ["plc"])

    def answer(self, name):
        return json.loads(self.v[name]["anchor"])

    def inp(self, name):
        return self.v[name]["input"]

    def epoch(self, name, which):
        lineage = self.inp(name)["lineage"]
        return None if which is None else inputs.doc_id(lineage[0 if which == FIRST else -1]["doc"])

    def ids(self, name):
        """Every node id the row's acts hold, in the order of the acts, and the id the row asks about."""
        return [inputs.receipt_id(a) for a in primaries(self.inp(name)["acts"])], self.inp(name)["id"]

    # ---- the id set and the shape of every row

    def test_the_group_ids_are_the_twenty_seven_of_vector_ids_json(self):
        self.assertEqual(len(IDS), 27)
        self.assertEqual(IDS, sorted(set(ANSWERS) | set(REFUSED) | set(ERRORS)))
        self.assertEqual(sorted(self.v), IDS)
        self.assertNotIn("plc/extra-key-malformed", IDS)   # an unknown key is ignored, as `head` ignores one

    def test_every_row_is_a_place_command_with_the_catalog_code(self):
        for name in IDS:
            self.assertEqual(self.v[name]["command"], "place", name)
            out = self.answer(name)
            want = catalog.catalog_code(name)
            self.assertEqual(out.get("error", out.get("reason")), want, name)

    def test_the_place_the_epoch_and_the_state_of_each_row_are_the_ones_its_sentence_names(self):
        for name, (place, which, state) in ANSWERS.items():
            with self.subTest(name):
                self.assertEqual(self.answer(name),
                                 {"epoch": self.epoch(name, which), "place": place, "reason": "ok", "state": state})

    def test_the_epoch_is_null_exactly_where_the_place_is_unknown(self):
        for name in ANSWERS:
            out = self.answer(name)
            self.assertEqual(out["epoch"] is None, out["place"] == "unknown", name)

    def test_a_refusal_has_the_epoch_the_place_and_the_state_null_together(self):
        for name, code in REFUSED.items():
            self.assertEqual(self.v[name]["anchor"], '{"epoch":null,"place":null,"reason":"%s","state":null}' % code, name)

    def test_a_missing_or_malformed_id_is_the_error_line(self):
        for name in ERRORS:
            self.assertEqual(self.v[name]["anchor"], MALFORMED, name)
            self.assertEqual(self.v[name]["command"], "place", name)

    def test_the_output_line_is_the_jcs_of_the_answer_in_key_order(self):
        for name in ANSWERS:
            got = self.answer(name)
            self.assertEqual(self.v[name]["anchor"], json.dumps(got, sort_keys=True, separators=(",", ":")), name)
            self.assertEqual(list(got), ["epoch", "place", "reason", "state"], name)

    def test_every_input_is_the_conformance_head_input_and_an_id_unless_a_key_is_missing(self):
        for name in IDS:
            got = set(self.inp(name))
            self.assertEqual(got, KEYS - ({"id"} if name == "plc/id-input-missing" else set()), name)

    # ---- the whole-set guard: the head rule of VR-12 and the place `chain`, asked of the model of `check-act`

    def test_every_plc_vector_agrees_with_the_model_of_the_head_rule(self):
        for name in IDS:
            with self.subTest(name):
                plc.agree(FX, self.inp(name), self.v[name]["anchor"])

    def test_the_guard_has_teeth(self):
        tip = self.v["plc/chain-tip"]
        off = self.v["plc/fork-candidate-off-chain"]

        def refuses(anchor, name):
            self.assertRaises(checkact_model.Disagreement, plc.agree, FX, self.inp(name), anchor)
        plc.agree(FX, tip["input"], tip["anchor"])
        epoch = FX.org_id
        refuses('{"epoch":"%s","place":"off_chain","reason":"ok","state":"ok"}' % epoch, "plc/chain-tip")   # chain, said off
        refuses('{"epoch":null,"place":"unknown","reason":"ok","state":"ok"}', "plc/chain-tip")
        refuses('{"epoch":"%s","place":"chain","reason":"ok","state":"fork"}' % epoch, "plc/chain-tip")   # state of head
        refuses('{"epoch":"%s","place":"chain","reason":"ok","state":"ok"}' % epoch, "plc/fork-candidate-off-chain")
        refuses('{"epoch":"%s","place":"chain","reason":"ok","state":"fork"}' % epoch, "plc/fork-candidate-off-chain")
        refuses('{"epoch":"%s","place":"chain","reason":"ok","state":"ok"}' % epoch, "plc/stale-view")
        refuses('{"epoch":null,"place":null,"reason":"fork","state":null}', "plc/fork-parent-chain")   # a fork is no refusal
        refuses('{"epoch":null,"place":null,"reason":"pin_owner","state":null}', "plc/pin-missing")     # another code
        refuses('{"epoch":"%s","place":"chain","reason":"ok","state":"ok"}' % epoch, "plc/pin-missing")  # ok, no pin
        refuses('{"epoch":"%s","place":"chain","reason":"ok","state":"ok"}' % epoch, "plc/witness-missing")
        refuses(MALFORMED, "plc/chain-tip")                                              # an error where the input is whole
        refuses('{"epoch":"%s","place":"chain","reason":"ok","state":"ok"}' % epoch, "plc/id-input-missing")
        self.assertEqual(off["input"]["id"], self.inp("plc/fork-candidate-off-chain")["id"])

    # ---- the scenes: the id of a row is the node its name says

    def test_a_chain_row_asks_the_tip_a_middle_primary_and_position_zero(self):   # S1
        acts, asked = self.ids("plc/chain-tip")
        self.assertEqual(len(acts), 3)
        self.assertEqual(asked, acts[-1])
        self.assertEqual(self.ids("plc/chain-middle")[1], self.ids("plc/chain-middle")[0][1])
        self.assertEqual(self.inp("plc/chain-position-zero")["id"], FX.org_id)
        for name in ("plc/chain-tip", "plc/chain-middle", "plc/chain-position-zero"):
            self.assertEqual(len(self.inp(name)["lineage"]), 1, name)

    def test_the_earlier_epoch_rows_ask_the_root_a_position_of_the_path_and_the_head_of_the_change(self):   # S2
        name = "plc/earlier-epoch-root"
        row = self.inp(name)
        self.assertEqual(len(row["lineage"]), 2)
        change = row["lineage"][-1]["doc"]
        acts = [inputs.receipt_id(a) for a in primaries(row["acts"])]
        self.assertEqual(row["id"], inputs.doc_id(row["lineage"][0]["doc"]))
        h = change["head"]
        path, node = [h], parents(row["acts"]).get(h)
        while node is not None and node != FX.org_id:
            path.append(node)
            node = parents(row["acts"]).get(node)
        self.assertIn(h, acts)
        self.assertGreaterEqual(len(path), 2)   # a position strictly between the root and the head exists
        self.assertEqual(self.inp("plc/earlier-epoch-h")["id"], h)
        on_path = self.inp("plc/earlier-epoch-on-path")["id"]
        self.assertIn(on_path, path)
        self.assertNotIn(on_path, (h, FX.org_id))

    def test_the_last_epoch_row_asks_a_position_of_the_last_epoch(self):   # S2
        row = self.inp("plc/two-epochs-last-epoch-id")
        self.assertEqual(len(row["lineage"]), 2)
        last = inputs.doc_id(row["lineage"][-1]["doc"])
        self.assertIn(parents(row["acts"]).get(row["id"]), (last,))   # its parent is the root of the last epoch

    def test_the_unknown_rows_ask_a_node_off_the_path_a_stranger_and_a_document_that_is_not_in_the_lineage(self):   # S3
        row = self.inp("plc/earlier-epoch-off-path-unknown")
        change = row["lineage"][-1]["doc"]
        held = {inputs.receipt_id(a) for a in primaries(row["acts"])}
        self.assertIn(row["id"], held)   # the input holds it
        self.assertEqual(len(row["lineage"]), 2)
        path = [change["head"]]
        while parents(row["acts"]).get(path[-1]) not in (None, FX.org_id):
            path.append(parents(row["acts"])[path[-1]])
        self.assertNotIn(row["id"], path)
        stranger = self.inp("plc/unknown-id")["id"]
        self.assertTrue(base.is_hashstr(stranger))
        self.assertNotIn(stranger, {inputs.receipt_id(a) for a in self.inp("plc/unknown-id")["acts"]})
        other = self.inp("plc/unknown-hash-of-another-document")
        docs = {inputs.doc_id(e["doc"]) for e in other["lineage"]}
        self.assertNotIn(other["id"], docs | {inputs.receipt_id(a) for a in other["acts"]})
        self.assertNotEqual(other["id"], stranger)

    def test_the_discarded_rows_hold_a_resolve_that_chose_the_other_branch_and_state_ok(self):   # S4
        for name in ("plc/off-chain-resolve-discarded", "plc/off-chain-nested-resolve-discarded"):
            row = self.inp(name)
            self.assertEqual(methods(row["acts"]).count("chain.resolve"), 1, name)
            self.assertEqual(self.answer(name)["state"], "ok", name)
            self.assertIn(row["id"], {inputs.receipt_id(a) for a in primaries(row["acts"])}, name)
        deep = self.inp("plc/off-chain-nested-resolve-discarded")
        self.assertGreater(len(parents(deep["acts"])), 2)   # a node below the discarded candidate: "at any depth"

    def test_the_fork_rows_have_two_children_of_one_node_and_no_resolve(self):   # S4
        for name in ("plc/fork-parent-chain", "plc/fork-candidate-off-chain", "plc/fork-below-candidate-off-chain"):
            row = self.inp(name)
            acts = primaries(row["acts"])
            kids = [payload(a)["parent_receipt_hash"] for a in acts]
            self.assertEqual(max(kids.count(p) for p in kids), 2, name)
            self.assertNotIn("chain.resolve", methods(acts), name)
        fork = self.inp("plc/fork-parent-chain")
        self.assertEqual(fork["id"], FX.org_id)
        candidates = [i for i, p in parents(self.inp("plc/fork-candidate-off-chain")["acts"]).items() if p == FX.org_id]
        self.assertIn(self.inp("plc/fork-candidate-off-chain")["id"], candidates)
        below = self.inp("plc/fork-below-candidate-off-chain")
        self.assertIn(parents(below["acts"])[below["id"]], parents(below["acts"]))   # its parent is a node of the bag
        self.assertNotEqual(parents(below["acts"])[below["id"]], FX.org_id)

    def test_the_view_rows_differ_from_the_ok_row_by_the_one_fact_the_row_names(self):   # S5
        base_row = dict(self.inp("plc/chain-tip"))

        def only(name, **change):
            self.assertEqual(self.inp(name), dict(base_row, **change), name)
        only("plc/stale-view", synced_at=base.shift(NOW, -86401))
        only("plc/view-in-future", synced_at=base.shift(NOW, 301))
        only("plc/epoch-superseded", next="yes")

    def test_the_state_order_rows_hold_a_fork_and_one_more_view_fact(self):   # S5
        forked = self.inp("plc/epoch-superseded-with-fork")
        self.assertEqual(forked["next"], "yes")
        self.assertNotIn("chain.resolve", methods(forked["acts"]))
        before = self.inp("plc/fork-before-stale-view")
        self.assertEqual(before["synced_at"], base.shift(NOW, -86401))
        self.assertEqual(before["next"], "no")
        self.assertNotIn("chain.resolve", methods(before["acts"]))
        self.assertEqual(before["id"], FX.org_id)

    def test_the_witness_rows_run_under_the_relay_organization(self):   # S7
        for name in ("plc/witness-missing", "plc/witness-not-run-on-stale-view"):
            v = self.inp(name)
            self.assertEqual((v["org"], v["pin"], v["tip_statement"]), (FX.wit_org_id, FX.pin_ok(True), None), name)
        stale = dict(self.inp("plc/witness-missing"), synced_at=base.shift(NOW, -86401))
        self.assertEqual(self.inp("plc/witness-not-run-on-stale-view"), stale)

    def test_the_pin_rows_change_one_thing_of_the_ok_input(self):   # S6
        ok = self.inp("plc/chain-tip")
        missing = self.inp("plc/pin-missing")["pin"]
        self.assertEqual((missing["owner_ok"], missing["reason"]), (False, "pin_missing"))
        self.assertEqual(self.inp("plc/lineage-broken")["lineage"], [])
        for name, key in (("plc/pin-missing", "pin"), ("plc/lineage-broken", "lineage")):
            self.assertEqual({k: x for k, x in self.inp(name).items() if k != key},
                             {k: x for k, x in ok.items() if k != key}, name)
        unsigned = self.inp("plc/fold-code-refused")["lineage"]
        self.assertEqual([entry["sigs"] for entry in unsigned], [[]])

    def test_the_id_rows_change_only_the_id(self):   # S8
        ok = self.inp("plc/chain-tip")
        self.assertEqual(self.inp("plc/id-input-missing"), {k: x for k, x in ok.items() if k != "id"})
        bad = self.inp("plc/id-malformed")
        self.assertEqual({k: x for k, x in bad.items() if k != "id"}, {k: x for k, x in ok.items() if k != "id"})
        self.assertFalse(base.is_hashstr(bad["id"]))
        self.assertTrue(base.is_hashstr(ok["id"]))


class OneRegistryEntry(unittest.TestCase):
    """The group leaves no trace in the others, and the others leave none in it."""

    def test_plc_changes_no_other_vector_and_is_the_same_alone_or_after_the_rest(self):
        import importlib
        mods = {n: importlib.import_module("groups." + n) for n in ("hed", "ppt", "plc")}
        ids = generate.shipping_ids()

        def run(names):
            with tempfile.TemporaryDirectory() as d:
                generate.run(d, registry=[mods[n] for n in names], known_ids=ids)
                return {p.name: p.read_bytes() for p in Path(d).glob("*.json")}
        first = run(["plc", "hed", "ppt"])
        rest = run(["hed", "ppt"])
        alone = run(["plc"])
        after = run(["hed", "ppt", "plc"])
        self.assertEqual({k: x for k, x in first.items() if not k.startswith("plc.")}, rest)
        self.assertEqual({k: x for k, x in first.items() if k.startswith("plc.")}, alone)
        self.assertEqual(after, first)
        self.assertEqual(len(alone), 27)


if __name__ == "__main__":
    unittest.main()
