"""`place`: where an id stands in the pinned view, and under which view.

Input (conformance build): the input of `head` and an `id`. Output `{epoch, place, reason, state}`: `place` is one of
`chain`, `earlier_epoch`, `off_chain` and `unknown` (`pinned.place`, the one owner of positions), `epoch` is the hash of
the document that opens the epoch the id is in (null exactly when the place is `unknown`) and `state` is the first view
condition `head` would answer (`ok` if none, the one step `person-points` runs). A refusal is
`{epoch: null, place: null, reason: R, state: null}`. Most tests here run `place.run` over the worlds of the `head` tests
(the same pin, store and clock) and hold the answer to `head`, to `check-act` and to `recheck-act`.
"""
import json
import unittest

from handsal_check import checkact, commands, encoding, errors, genesis, head, pinned, place, snapshot, verifier

from .act_builder import FakeVitni, Unavailable, memo
from .checkact_world import NOW, Scenario, at, probe_for
from .fold_world import World
from .store_world import PRODUCTION_ONLY, compacted, later_world, random_store, snap_of
from .test_enrolled import FIXTURE, relay_scenario, stmt
from .test_head import (AB, SKEW, VIEW_AGE, acts_of, at_head, chain_of, run as head_run, two_epoch_world,
                        value as head_value, worlds as head_worlds)
from .test_pinned_place import PROFILES, fold, entries

AC = ("alice", "carol")
UNKNOWN = encoding.hashstr(b"no such node")


def value(s, node_id, **over):
    """The conformance input of `place` for the scenario `s`: the input of `head` and `id`."""
    return {**head_value(s, **over), "id": node_id}


def run(data, vitni=None, production=False):
    inp = place.parse_input(data, conformance_build=True)
    profs, allow_fixture = (PRODUCTION_ONLY, False) if production else (FIXTURE, True)
    return place.run(inp, profs, allow_fixture, memo(vitni))


def ok(kind, epoch, state="ok"):
    return {"epoch": epoch, "place": kind, "reason": "ok", "state": state}


def refusal(code):
    return {"epoch": None, "place": None, "reason": code, "state": None}


def fork_of(w, left, right):
    """Two children of the root: devices `left` and `right`, each added by a quorum."""
    return w.device_add(*left), w.device_add(*right)


class Long:
    """Two epochs. Epoch 0: the root, `p`, `q` (the head H of the change that follows), `r` below H, and `x` beside `p`
    (a fork the change closes). Epoch 1: its root (the change document) and `n`. Its `data` is the conformance input."""

    def __init__(self):
        self.w = World()
        self.p = self.w.device_add("alice2", AB)
        self.q = self.w.device_add("bob2", AB, self.p)
        self.r = self.w.device_add("alice3", AB, self.q)
        self.x = self.w.device_add("alice4", AC)
        self.doc = self.w.change_doc(self.q.id)
        self.later = later_world(self.w, self.doc)
        self.n = self.later.device_add("bob3", AB)
        self.acts = [t for step in (self.p, self.q, self.r, self.x, self.n) for t in step.acts]
        self.epoch0, self.epoch1 = self.w.id, genesis.doc_hash(self.doc)

    def data(self, node_id, **over):
        s = Scenario(self.later)
        return value(s, node_id, acts=self.acts, lineage=entries(self.w, self.doc), org=self.w.id,
                     pin=probe_for(self.doc, self.w.id), **over)


class Chain(unittest.TestCase):
    def test_the_tip_a_middle_primary_and_position_0_are_chain_with_the_org_as_epoch(self):
        s = Scenario()
        steps = chain_of(s.w, 3)
        for node_id in (steps[-1].id, steps[1].id, steps[0].id, s.w.id):
            with self.subTest(id=node_id):
                self.assertEqual(run(value(s, node_id, acts=acts_of(steps))), ok("chain", s.w.id))

    def test_an_empty_chain_has_position_0_only(self):
        s = Scenario()
        self.assertEqual(run(value(s, s.w.id)), ok("chain", s.w.id))
        self.assertEqual(run(value(s, UNKNOWN)), ok("unknown", None))

    def test_the_answer_has_exactly_four_keys_in_the_order_of_the_canonical_form(self):
        s = Scenario()
        self.assertEqual(list(run(value(s, s.w.id))), ["epoch", "place", "reason", "state"])
        self.assertEqual(list(run(value(s, s.w.id, next="yes"))), ["epoch", "place", "reason", "state"])
        self.assertEqual(list(run(value(s, s.w.id, lineage=[]))), ["epoch", "place", "reason", "state"])

    def test_the_epoch_of_a_later_epoch_is_the_hash_of_the_document_that_opens_it(self):
        t = Long()
        for node_id in (t.epoch1, t.n.id):
            with self.subTest(id=node_id):
                self.assertEqual(run(t.data(node_id)), ok("chain", t.epoch1))
        self.assertNotEqual(t.epoch0, t.epoch1)


class EarlierEpoch(unittest.TestCase):
    def test_the_root_a_position_of_the_path_and_the_head_of_the_change_are_earlier_epoch(self):
        t = Long()
        for node_id in (t.w.id, t.p.id, t.q.id):
            with self.subTest(id=node_id):
                self.assertEqual(run(t.data(node_id)), ok("earlier_epoch", t.epoch0))

    def test_a_position_of_the_last_epoch_is_chain_with_the_epoch_of_the_last(self):
        t = Long()
        self.assertEqual(run(t.data(t.n.id)), ok("chain", t.epoch1))

    def test_a_node_of_the_earlier_epoch_below_the_head_or_beside_the_path_is_unknown_even_where_the_input_holds_it(self):
        t = Long()   # CF-14: a store may drop both, so no build answers from either
        for node_id in (t.r.id, t.x.id):
            with self.subTest(id=node_id):
                self.assertEqual(run(t.data(node_id)), ok("unknown", None))

    def test_the_hash_of_a_document_that_is_not_in_the_lineage_is_unknown(self):
        t = Long()
        other = genesis.doc_hash(t.w.change_doc(t.p.id))
        self.assertEqual(run(t.data(other)), ok("unknown", None))

    def test_an_id_no_document_or_act_holds_is_unknown_with_a_null_epoch(self):
        t = Long()
        self.assertEqual(run(t.data(UNKNOWN)), ok("unknown", None))


class OffChain(unittest.TestCase):
    def test_a_branch_a_current_resolve_discarded_is_off_chain_and_a_fork_is_no_refusal(self):
        s = Scenario()
        c1, c2 = fork_of(s.w, ("alice2", AB), ("alice3", AC))
        deep = s.w.device_add("bob2", AB, c2)
        deeper = s.w.device_add("alice4", AB, deep)
        resolve = s.w.resolve(AB, [c1, c2], c1, [deeper])
        acts = c1.acts + c2.acts + deep.acts + deeper.acts + resolve.acts
        self.assertEqual(run(value(s, c1.id, acts=acts)), ok("chain", s.w.id))
        for step in (c2, deep, deeper):
            with self.subTest(discarded=step.id):
                self.assertEqual(run(value(s, step.id, acts=acts)), ok("off_chain", s.w.id))
        # an unresolved fork: the state says so, the fork parent is chain, a candidate and what is below it are off_chain
        t = Scenario()
        a, b = fork_of(t.w, ("alice2", AB), ("alice3", AC))
        below = t.w.device_add("bob2", AB, a)
        both = a.acts + b.acts + below.acts
        self.assertEqual(run(value(t, t.w.id, acts=both)), ok("chain", t.w.id, "fork"))
        for step in (a, b, below):
            with self.subTest(candidate=step.id):
                self.assertEqual(run(value(t, step.id, acts=both)), ok("off_chain", t.w.id, "fork"))

    def test_a_nested_discarded_branch_is_off_chain_at_any_depth(self):
        s = Scenario()
        a, b = s.w.device_add("alice2", AB), s.w.device_add("alice3", AC)
        kept = s.w.device_add("bob2", AB, a, person="bob")
        lost = s.w.device_remove("carol", AB, a)
        resolve = s.w.resolve(AB, [kept, lost], kept, [lost], a)
        acts = a.acts + b.acts + kept.acts + lost.acts + resolve.acts
        self.assertEqual(run(value(s, lost.id, acts=acts)), ok("off_chain", s.w.id, "fork"))
        self.assertEqual(run(value(s, kept.id, acts=acts)), ok("off_chain", s.w.id, "fork"))   # below the fork candidate

    def test_a_resolve_is_no_node_so_its_id_is_unknown(self):
        s = Scenario()
        c1, c2 = fork_of(s.w, ("alice2", AB), ("alice3", AC))
        resolve = s.w.resolve(AB, [c1, c2], c1, [c2])
        self.assertEqual(run(value(s, resolve.id, acts=c1.acts + c2.acts + resolve.acts)), ok("unknown", None))


class States(unittest.TestCase):
    def test_a_stale_view_answers_the_place_of_the_stored_view(self):
        s = Scenario()
        self.assertEqual(run(value(s, s.w.id, synced_at=at(VIEW_AGE + 1))), ok("chain", s.w.id, "stale_view"))
        self.assertEqual(run(value(s, s.w.id, synced_at=at(VIEW_AGE))), ok("chain", s.w.id))

    def test_a_view_in_the_future_answers_the_place_of_the_stored_view(self):
        s = Scenario()
        self.assertEqual(run(value(s, s.w.id, synced_at=at(-SKEW - 1))), ok("chain", s.w.id, "view_in_future"))
        self.assertEqual(run(value(s, s.w.id, synced_at=at(-SKEW))), ok("chain", s.w.id))

    def test_a_successor_the_store_knows_answers_the_place_of_the_pinned_epoch(self):
        s = Scenario()
        step = s.w.device_add("alice2", AB)
        self.assertEqual(run(value(s, step.id, acts=step.acts, next="yes")), ok("chain", s.w.id, "epoch_superseded"))

    def test_the_state_is_the_first_condition_of_the_head_order(self):
        s = Scenario()
        c1, c2 = fork_of(s.w, ("alice2", AB), ("alice3", AC))
        both, stale = c1.acts + c2.acts, at(VIEW_AGE + 1)

        def state(**over):
            return run(value(s, c1.id, **over))["state"]
        self.assertEqual(state(acts=both, synced_at=stale), "fork")
        self.assertEqual(state(acts=both, synced_at=stale, next="yes"), "epoch_superseded")
        self.assertEqual(state(synced_at=stale, next="yes"), "epoch_superseded")
        self.assertEqual(state(synced_at=at(-SKEW - 1), next="no"), "view_in_future")
        # and the one `head` answers, for every world its tests know
        for name, w, over, vitni, production in head_worlds():
            said = head_run(head_value(w, **over), vitni=vitni, production=production)
            got = run(value(w, w.w.id, **over), vitni=vitni, production=production)
            with self.subTest(world=name):
                if said["reason"] in pinned.VIEW_CODES:
                    self.assertEqual((got["state"], got["reason"]), (said["reason"], "ok"))
                elif said["head"] is not None:
                    self.assertEqual((got["state"], got["reason"]), ("ok", "ok"))
                else:
                    self.assertEqual(got, refusal(said["reason"]))

    def test_a_pinned_epoch_that_is_not_the_first_answers_the_place_in_the_last(self):
        t = Long()
        self.assertEqual(run(t.data(t.n.id, next="yes")), ok("chain", t.epoch1, "epoch_superseded"))


class Refusals(unittest.TestCase):
    def test_a_refusal_has_epoch_place_and_state_null(self):
        s = Scenario()
        s.lineage = [{"doc": s.w.doc, "sigs": []}]
        self.assertEqual(run(value(s, s.w.id)), refusal("genesis_unsigned"))

    def test_a_missing_pin_is_the_code_of_head(self):
        s = Scenario()
        gone = {**probe_for(s.w.doc, s.w.id), "bytes_b64": "", "owner_ok": False, "reason": "pin_missing"}
        self.assertEqual(run(value(s, s.w.id, pin=gone)), refusal("pin_missing"))

    def test_a_lineage_that_is_not_the_pins_is_lineage_broken(self):
        other = Scenario(World(name="OTHER"))
        self.assertEqual(run(value(Scenario(), UNKNOWN, lineage=other.lineage)), refusal("lineage_broken"))

    def test_a_fold_code_other_than_fork_is_a_refusal_also_where_the_view_is_superseded(self):
        s = Scenario()
        s.lineage = [{"doc": s.w.doc, "sigs": []}]
        self.assertEqual(run(value(s, s.w.id, next="yes")), refusal("genesis_unsigned"))

    def test_a_verifier_that_cannot_answer_is_a_refusal(self):
        s = Scenario()
        self.assertEqual(run(value(s, s.w.id), vitni=Unavailable()), refusal("verifier_unavailable"))

    def test_every_refusal_of_head_is_a_refusal_here_with_the_same_code(self):
        for name, w, over, vitni, production in head_worlds():
            want = head_run(head_value(w, **over), vitni=vitni, production=production)
            if want["head"] is None and want["reason"] not in pinned.VIEW_CODES:
                with self.subTest(world=name):
                    got = run(value(w, w.w.id, **over), vitni=vitni, production=production)
                    self.assertEqual(got, refusal(want["reason"]))


class Witness(unittest.TestCase):
    """The witness rules run only at `state` `ok` (the witness step after the view)."""

    def test_a_relay_policy_with_no_statement_is_witness_missing_at_a_fresh_view(self):
        s = relay_scenario()
        self.assertEqual(run(value(s, s.w.id), production=True), refusal("witness_missing"))

    def test_a_good_statement_is_ok(self):
        s = relay_scenario()
        self.assertEqual(run(value(s, s.w.id, tip_statement=stmt(s)), production=True), ok("chain", s.w.id))

    def test_the_witness_is_not_run_at_a_stale_view(self):
        s = relay_scenario()
        got = run(value(s, s.w.id, synced_at=at(VIEW_AGE + 1)), production=True)
        self.assertEqual(got, ok("chain", s.w.id, "stale_view"))

    def test_the_witness_is_not_run_at_a_fork_or_a_superseded_epoch(self):
        s = relay_scenario()
        c1, c2 = fork_of(s.w, ("alice2", AB), ("alice3", AC))
        self.assertEqual(run(value(s, s.w.id, acts=c1.acts + c2.acts), production=True), ok("chain", s.w.id, "fork"))
        self.assertEqual(run(value(s, s.w.id, next="yes"), production=True), ok("chain", s.w.id, "epoch_superseded"))

    def test_a_statement_under_a_policy_with_no_witness_is_witness_unexpected_at_a_fresh_view(self):
        s = Scenario()
        self.assertEqual(run(value(s, s.w.id, tip_statement="garbage")), refusal("witness_unexpected"))


class Input(unittest.TestCase):
    def malformed(self, data, conformance_build=True):
        with self.assertRaises(errors.Malformed):
            place.parse_input(data, conformance_build)

    def test_a_valid_input_parses_and_carries_the_id(self):
        s = Scenario()
        inp = place.parse_input(value(s, UNKNOWN), conformance_build=True)
        self.assertEqual(inp.id, UNKNOWN)
        self.assertEqual(place.Input._fields, tuple(
            "acts lineage next now org pin synced_at tip_statement store_reason id".split()))

    def test_a_missing_id_is_malformed(self):
        data = value(Scenario(), UNKNOWN)
        del data["id"]
        self.malformed(data)

    def test_an_id_that_is_not_a_hashstr_is_malformed(self):
        for bad in (None, 5, "", "u", "x" * 48, UNKNOWN[:-1], UNKNOWN + "A", [UNKNOWN], {"id": UNKNOWN}, True):
            with self.subTest(id=bad):
                self.malformed(value(Scenario(), bad))

    def test_every_key_of_head_is_still_required(self):
        for key in ("acts", "lineage", "next", "now", "org", "pin", "synced_at", "tip_statement"):
            data = value(Scenario(), UNKNOWN)
            del data[key]
            with self.subTest(key=key):
                self.malformed(data)

    def test_a_key_that_is_not_in_the_input_is_ignored_as_head_ignores_it(self):
        s = Scenario()
        plain = run(value(s, s.w.id))
        extra = {**value(s, s.w.id), "extra": 1, "person": "alice"}
        self.assertEqual(run(extra), plain)
        self.assertEqual(head_run({**head_value(s), "extra": 1})["reason"], "ok")

    def test_the_input_is_an_object(self):
        self.malformed([])
        self.malformed("x")

    def test_the_production_input_is_org_and_id(self):
        s = Scenario()
        inp = place.parse_input({"org": s.w.id, "id": UNKNOWN}, conformance_build=False)
        self.assertEqual((inp.org, inp.id, inp.pin, inp.now, inp.acts, inp.lineage), (s.w.id, UNKNOWN, None, None, [], []))

    def test_the_production_input_refuses_every_state_key(self):
        s = Scenario()
        extra = {"acts": [], "lineage": s.lineage, "next": "no", "now": NOW, "pin": probe_for(s.w.doc, s.w.id),
                 "synced_at": NOW, "tip_statement": None}
        for key, item in extra.items():
            with self.subTest(key=key):
                self.malformed({"org": s.w.id, "id": UNKNOWN, key: item}, conformance_build=False)

    def test_the_production_input_needs_an_org_and_an_id(self):
        s = Scenario()
        self.malformed({}, conformance_build=False)
        self.malformed({"org": s.w.id}, conformance_build=False)
        self.malformed({"id": UNKNOWN}, conformance_build=False)
        self.malformed({"org": s.w.id, "id": "nope"}, conformance_build=False)
        self.malformed({"org": "nope", "id": UNKNOWN}, conformance_build=False)


class Wired(unittest.TestCase):
    """The one place a command is wired is `commands.table`, and this command is in the table of the conformance build and
    in the one of the production build, never among the handlers the server build has."""

    BUILDS = (commands.Build(conformance=True, allow_fixture=True), commands.Build(conformance=False, allow_fixture=False))

    def test_the_command_is_in_the_table_of_both_builds_and_in_no_admission_handler(self):
        for build in self.BUILDS:
            with self.subTest(conformance=build.conformance):
                self.assertIn("place", commands.table(build, FakeVitni()))
                self.assertNotIn("place", commands.admission_handlers(build))

    def test_the_table_answers_what_the_module_answers(self):
        s = Scenario()
        steps = chain_of(s.w, 3)
        data = value(s, steps[1].id, acts=acts_of(steps))
        table = commands.table(self.BUILDS[0], FakeVitni(), load_profiles=lambda: FIXTURE)
        self.assertEqual(table["place"].handler(data), run(data))

    def test_a_verifier_that_cannot_answer_is_a_refusal_through_the_table(self):
        s = Scenario()
        table = commands.table(self.BUILDS[0], Unavailable(), load_profiles=lambda: FIXTURE)
        self.assertEqual(table["place"].handler(value(s, s.w.id)), refusal("verifier_unavailable"))


def folded_worlds():
    """`(name, scenario, data, vitni, epochs)` of every world of the `head` tests (the `check-act` worlds) whose lineage
    folds under the fixture profile, and the two-epoch worlds. The `data` is the input of `head`."""
    cases = [(name, s, head_value(s, **over), vitni) for name, s, over, vitni, production in head_worlds()
             if not production]   # a relay world is read under the production profile set
    for name, extra in (("two epochs", {}), ("two epochs superseded", dict(next_="yes")),
                        ("two epochs stale", dict(synced_at=at(VIEW_AGE + 1)))):
        s, _, over = two_epoch_world(**extra)
        cases.append((name, s, head_value(s, **over), None))
    out = []
    for name, s, data, vitni in cases:
        inp = head.parse_input(data, conformance_build=True)
        try:
            _, epochs = pinned.folded(inp.pin, inp.org, inp.lineage, inp.acts, PROFILES, True, memo(vitni),
                                      place.render_genesis.render_size, inp.store_reason)
        except (errors.Refused, verifier.VerifierUnavailable):
            continue
        out.append((name, s, data, vitni, epochs))
    return out


def every_id(epochs):
    """Every node id any epoch holds, and one id nothing holds."""
    found = {UNKNOWN}
    for item in epochs:
        item.build()
        found.update(item.nodes)
    return sorted(found)


class Properties(unittest.TestCase):
    def test_place_head_check_act_and_recheck_act_agree_over_every_check_act_world(self):   # VR-12, VR-17
        from .test_pinned_place import rechecked
        seen = set()
        for name, s, data, vitni, epochs in folded_worlds():
            inp = head.parse_input(data, conformance_build=True)
            for node_id in every_id(epochs):
                got = run({**data, "id": node_id}, vitni=vitni)
                kind = pinned.place(epochs, node_id).kind
                with self.subTest(world=name, id=node_id):
                    if got["reason"] != "ok":   # a witness refusal: the view is fresh, and `head` refuses with the same code
                        self.assertEqual(got, refusal(head_run(data, vitni=vitni)["reason"]))
                        continue
                    self.assertEqual(got["place"], kind)
                    self.assertEqual(got["epoch"], None if kind == "unknown" else pinned.place(epochs, node_id).epoch.root.id)
                    # VR-17: recheck-act keeps an act whose head is `chain` or `earlier_epoch`
                    self.assertEqual(rechecked(s, inp, node_id) == "stale_view", kind in ("off_chain", "unknown"))
                    # VR-12: check-act passes the head rule exactly where the place is `chain`, in a fresh view
                    if got["state"] == "ok":
                        decision = s.decision_value(s.decision(head=at_head(node_id), org=data["org"]), org=data["org"],
                                                    **{k: v for k, v in data.items() if k != "org"})
                        checked = checkact.run(checkact.parse_input(decision), FIXTURE, True, memo(vitni))["reason"]
                        self.assertEqual(checked == "ok", kind == "chain", (checked, kind))
                        seen.add((kind, checked))
        self.assertTrue({("chain", "ok"), ("off_chain", "stale_view"), ("unknown", "stale_view")} <= seen, seen)

    def test_head_answers_a_tip_that_place_calls_chain(self):   # one function
        cases = [(name, s, over, vitni, production) for name, s, over, vitni, production in head_worlds()]
        for name, extra in (("two epochs", {}), ("two epochs superseded", dict(next_="yes")),
                            ("two epochs stale", dict(synced_at=at(VIEW_AGE + 1)))):
            s, _, over = two_epoch_world(**extra)
            cases.append((name, s, over, None, False))
        seen = set()
        for name, s, over, vitni, production in cases:
            said = head_run(head_value(s, **over), vitni=vitni, production=production)
            for node_id in (s.w.id, UNKNOWN):
                got = run(value(s, node_id, **over), vitni=vitni, production=production)
                with self.subTest(world=name, id=node_id):
                    self.assertEqual(said["head"] is not None, (got["reason"], got["state"]) == ("ok", "ok"))
            if said["head"] is not None:
                tip = run(value(s, said["head"]["id"], **over), vitni=vitni, production=production)
                with self.subTest(world=name, tip=said["head"]["id"]):
                    self.assertEqual((tip["place"], tip["reason"], tip["state"]), ("chain", "ok", "ok"))
                seen.add("tip")
        self.assertIn("tip", seen)

    def test_a_place_is_the_same_over_the_retained_set_and_the_whole_store(self):   # CF-14
        kinds = set()
        for seed in range(12):
            store = random_store(seed)
            snap = snap_of(store.acts, store.docs, store.org)
            try:
                small = compacted(snap)
            except errors.Refused:
                continue
            index = snapshot.by_hash(snap)
            closed = {e["doc"].get("prev") for e in snap.docs}
            ids = sorted(set(store.ids) | {UNKNOWN})
            for key in index:
                if key in closed:
                    continue
                path = [{"doc": e["doc"], "sigs": e["sigs"]} for e in snapshot.path_to(index, key)]

                def places(from_snap):
                    epochs = fold(path, list(from_snap.acts), PRODUCTION_ONLY)
                    return {i: place.located(epochs, i) for i in ids}
                whole = places(snap)
                self.assertEqual(places(small), whole, (seed, key))
                kinds.update(kind for kind, _ in whole.values())
        self.assertGreaterEqual(kinds, {"chain", "unknown"})
        self.assertTrue({"off_chain", "earlier_epoch"} & kinds)

    def test_the_answer_is_canonical_json_in_the_order_of_the_spec(self):
        s = Scenario()
        text = json.dumps(run(value(s, s.w.id)), separators=(",", ":"))
        self.assertEqual(text, '{"epoch":"%s","place":"chain","reason":"ok","state":"ok"}' % s.w.id)


if __name__ == "__main__":
    unittest.main()
