"""`person-points`: the `agree` points of one person a host may seal to now, and the view they were read under.

Input (conformance build): the input of `head` and a `person`. Output `{points, reason, state}`: `points` is the
intersection, over every node of the frontier of the pinned epoch (`fork.frontier`), of the `agree` points of the
person's devices that count (`state.counts`), and `state` is the first view condition `head` would answer (`ok`
if none). A refusal is `{points: null, reason: R, state: null}`. Most tests here run `personpoints.run` over the
worlds of the `head` tests (the same pin, store and clock) and hold the answer to `head` (`test_head_and_person_points_agree_over_every_head_world`), to `agree-points`
(`test_points_are_a_subset_of_agree_points_active`) and to the tip's own state where there is no fork.
"""
import random
import unittest

from handsal_check import commands, errors, personpoints, pinfile, pinned, render_genesis, state

from .act_builder import FakeVitni, Unavailable, memo
from .checkact_world import NOW, Scenario, at, probe_for
from .fold_world import World
from .genesis_fixtures import point
from .store_world import MEMBERS, POOLS, grow
from .test_agreepoints import go as agree_points_of, pts
from .test_enrolled import FIXTURE, PRODUCTION_ONLY, relay_scenario, stmt
from .test_head import (AB, SKEW, VIEW_AGE, acts_of, chain_of, run as head_run, two_epoch_world, value as head_value,
                        worlds as head_worlds)

AC, BC = ("alice", "carol"), ("bob", "carol")
NOBODY = "zed"   # a member id the fold does not list


def value(s, person="alice", **over):
    """The conformance input of `person-points` for the scenario `s`: the input of `head` and `person`."""
    return {**head_value(s, **over), "person": person}


def run(data, vitni=None, production=False):
    inp = personpoints.parse_input(data, conformance_build=True)
    profs, allow_fixture = (PRODUCTION_ONLY, False) if production else (FIXTURE, True)
    return personpoints.run(inp, profs, allow_fixture, memo(vitni))


def answer(data, **kw):   # `(points, reason, state)`
    got = run(data, **kw)
    return got["points"], got["reason"], got["state"]


def ok(*names, state_="ok"):
    return pts(*names), "ok", state_


def fork_of(w, left, right):
    """Two children of the root: devices `left` and `right`, each added by a quorum."""
    return w.device_add(*left), w.device_add(*right)


class Points(unittest.TestCase):
    def test_a_chain_without_a_fork_answers_the_counting_devices_of_the_person_at_its_tip(self):
        s = Scenario()
        steps = chain_of(s.w, 3)   # alice2, bob2, alice3
        self.assertEqual(answer(value(s, acts=acts_of(steps))), ok("alice", "alice2", "alice3"))
        self.assertEqual(answer(value(s, "bob", acts=acts_of(steps))), ok("bob", "bob2"))

    def test_an_empty_chain_answers_the_devices_of_the_original(self):
        self.assertEqual(answer(value(Scenario())), ok("alice"))

    def test_a_removed_device_is_not_a_point(self):
        s = Scenario()
        added = s.w.device_add("alice2", AB)
        removed = s.w.device_remove("alice2", AB, added)
        self.assertEqual(answer(value(s, acts=added.acts + removed.acts)), ok("alice"))

    def test_a_device_of_a_class_the_policy_does_not_accept_is_not_a_point(self):
        s = Scenario()
        step = s.w.device_add("alice2", AB, cls="test-sw-p256")
        self.assertEqual(answer(value(s, acts=step.acts)), ok("alice"))

    def test_the_sign_point_of_a_device_is_never_a_point(self):
        s = Scenario()
        got = run(value(s, acts=acts_of(chain_of(s.w, 3))))
        sign = {(p["x"], p["y"]) for p in pts_of_sign("alice", "alice2", "alice3")}
        self.assertFalse(sign & {(p["x"], p["y"]) for p in got["points"]})

    def test_the_points_are_unique_and_sorted_by_x_then_y(self):
        s = Scenario()
        got = run(value(s, acts=acts_of(chain_of(s.w, 3))))["points"]
        keys = [(p["x"], p["y"]) for p in got]
        self.assertEqual(keys, sorted(set(keys)))
        self.assertEqual(len(keys), 3)

    def test_a_person_the_fold_does_not_list_answers_the_empty_set(self):
        self.assertEqual(answer(value(Scenario(), NOBODY)), ([], "ok", "ok"))

    def test_a_person_with_no_counting_device_answers_the_empty_set_like_one_the_fold_does_not_list(self):
        s = Scenario()
        gone = s.w.device_remove("bob", AC)
        self.assertEqual(answer(value(s, "bob", acts=gone.acts)), ([], "ok", "ok"))
        self.assertEqual(answer(value(s, NOBODY, acts=gone.acts)), answer(value(s, "bob", acts=gone.acts)))


def pts_of_sign(*names):
    return [{"x": point(name + ".sign")["x"], "y": point(name + ".sign")["y"]} for name in names]


class Fork(unittest.TestCase):
    """An unresolved fork: the intersection over the leaves below its candidates (`state` is `fork`)."""

    def test_a_device_on_every_branch_is_kept(self):
        s = Scenario()
        c1, c2 = fork_of(s.w, ("alice2", AB), ("alice3", AC))
        self.assertEqual(answer(value(s, acts=c1.acts + c2.acts)), ok("alice", state_="fork"))

    def test_a_device_added_on_one_branch_only_is_not_a_point(self):
        s = Scenario()
        c1, c2 = fork_of(s.w, ("bob2", AB), ("alice3", AC))
        self.assertEqual(answer(value(s, "bob", acts=c1.acts + c2.acts)), ok("bob", state_="fork"))

    def test_a_device_removed_on_one_branch_is_gone(self):
        s = Scenario()
        c1, c2 = s.w.device_remove("bob", AC), s.w.device_add("alice3", AC)
        self.assertEqual(answer(value(s, "bob", acts=c1.acts + c2.acts)), ([], "ok", "fork"))

    def test_a_resolve_that_chose_a_branch_answers_the_set_of_its_tip(self):
        s = Scenario()
        c1, c2 = fork_of(s.w, ("alice2", AB), ("alice3", AC))
        resolve = s.w.resolve(AB, [c1, c2], c1, [c2])
        self.assertEqual(answer(value(s, acts=c1.acts + c2.acts + resolve.acts)), ok("alice", "alice2"))

    def test_a_branch_a_current_resolve_discarded_below_a_candidate_adds_nothing(self):
        """The root forks between `a` and `b`; below `a`, a second fork is settled for `kept`, and `lost` removes carol's
        device: counted, it would take that point out of the intersection."""
        s = Scenario()
        a, b = s.w.device_add("alice2", AB), s.w.device_add("alice3", AC)
        kept = s.w.device_add("bob2", AB, a, person="bob")
        lost = s.w.device_remove("carol", AB, a)
        resolve = s.w.resolve(AB, [kept, lost], kept, [lost], a)
        got = answer(value(s, "carol", acts=a.acts + b.acts + kept.acts + lost.acts + resolve.acts))
        self.assertEqual(got, ok("carol", state_="fork"))

    def test_the_same_nested_fork_with_no_resolve_counts_both_branches(self):
        s = Scenario()
        a, b = s.w.device_add("alice2", AB), s.w.device_add("alice3", AC)
        kept = s.w.device_add("bob2", AB, a, person="bob")
        lost = s.w.device_remove("carol", AB, a)
        self.assertEqual(answer(value(s, "carol", acts=a.acts + b.acts + kept.acts + lost.acts)), ([], "ok", "fork"))

    def test_a_fork_with_the_view_superseded_answers_the_same_intersection(self):
        s = Scenario()
        c1, c2 = fork_of(s.w, ("alice2", AB), ("alice3", AC))
        self.assertEqual(answer(value(s, acts=c1.acts + c2.acts, next="yes")), ok("alice", state_="epoch_superseded"))


class States(unittest.TestCase):
    def test_a_stale_view_answers_the_set_of_the_stored_view(self):
        s = Scenario()
        self.assertEqual(answer(value(s, synced_at=at(VIEW_AGE + 1))), ok("alice", state_="stale_view"))
        self.assertEqual(answer(value(s, synced_at=at(VIEW_AGE))), ok("alice"))

    def test_a_view_in_the_future_answers_the_set_of_the_stored_view(self):
        s = Scenario()
        self.assertEqual(answer(value(s, synced_at=at(-SKEW - 1))), ok("alice", state_="view_in_future"))
        self.assertEqual(answer(value(s, synced_at=at(-SKEW))), ok("alice"))

    def test_a_successor_the_store_knows_answers_the_set_of_the_pinned_epoch(self):
        s = Scenario()
        step = s.w.device_add("alice2", AB)
        self.assertEqual(answer(value(s, acts=step.acts, next="yes")), ok("alice", "alice2", state_="epoch_superseded"))

    def test_the_first_condition_of_the_head_order_is_the_state(self):
        s = Scenario()
        c1, c2 = fork_of(s.w, ("alice2", AB), ("alice3", AC))
        both = c1.acts + c2.acts
        stale = at(VIEW_AGE + 1)
        self.assertEqual(answer(value(s, acts=both, synced_at=stale))[2], "fork")
        self.assertEqual(answer(value(s, acts=both, synced_at=stale, next="yes"))[2], "epoch_superseded")
        self.assertEqual(answer(value(s, synced_at=stale, next="yes"))[2], "epoch_superseded")
        self.assertEqual(answer(value(s, synced_at=at(-SKEW - 1), next="no"))[2], "view_in_future")

    def test_a_pinned_epoch_that_is_not_the_first_answers_the_points_of_the_last(self):
        s, w, over = two_epoch_world()
        got = answer({**head_value(s, **over), "person": "bob"})
        self.assertEqual(got, ok("bob", "bob2"))


class Refusals(unittest.TestCase):
    def refused(self, data, code, **kw):
        self.assertEqual(run(data, **kw), {"points": None, "reason": code, "state": None})

    def test_a_refusal_has_both_the_set_and_the_state_null(self):
        s = Scenario()
        s.lineage = [{"doc": s.w.doc, "sigs": []}]
        self.refused(value(s), "genesis_unsigned")

    def test_a_missing_pin_is_the_code_of_head(self):
        s = Scenario()
        gone = {**probe_for(s.w.doc, s.w.id), "bytes_b64": "", "owner_ok": False, "reason": "pin_missing"}
        self.refused(value(s, pin=gone), "pin_missing")

    def test_a_lineage_that_is_not_the_pins_is_lineage_broken(self):
        other = Scenario(World(name="OTHER"))
        self.refused(value(Scenario(), lineage=other.lineage), "lineage_broken")

    def test_a_fold_code_other_than_fork_is_a_refusal(self):
        s = Scenario()
        s.lineage = [{"doc": s.w.doc, "sigs": []}]
        self.refused(value(s, next="yes"), "genesis_unsigned")

    def test_a_verifier_that_cannot_answer_is_a_refusal(self):
        self.refused(value(Scenario()), "verifier_unavailable", vitni=Unavailable())

    def test_every_refusal_of_head_is_a_refusal_here_with_the_same_code(self):
        for name, s, over, vitni, production in head_worlds():
            got, want = run({**head_value(s, **over), "person": "alice"}, vitni=vitni, production=production), \
                head_run(head_value(s, **over), vitni=vitni, production=production)
            if want["head"] is None and want["reason"] not in pinned.VIEW_CODES:
                with self.subTest(world=name):
                    self.assertEqual(got, {"points": None, "reason": want["reason"], "state": None})


class Witness(unittest.TestCase):
    """The witness rules run only at `state` `ok` (VR-19 step 5 after the view)."""

    def test_a_relay_policy_with_no_statement_is_witness_missing_at_a_fresh_view(self):
        s = relay_scenario()
        self.assertEqual(run(value(s), production=True), {"points": None, "reason": "witness_missing", "state": None})

    def test_a_good_statement_is_ok(self):
        s = relay_scenario()
        self.assertEqual(answer(value(s, tip_statement=stmt(s)), production=True), ok("alice"))

    def test_the_witness_is_not_run_at_a_stale_view(self):
        s = relay_scenario()
        self.assertEqual(answer(value(s, synced_at=at(VIEW_AGE + 1)), production=True), ok("alice", state_="stale_view"))

    def test_the_witness_is_not_run_at_a_fork_or_a_superseded_epoch(self):
        s = relay_scenario()
        c1, c2 = fork_of(s.w, ("alice2", AB), ("alice3", AC))
        self.assertEqual(answer(value(s, acts=c1.acts + c2.acts), production=True), ok("alice", state_="fork"))
        self.assertEqual(answer(value(s, next="yes"), production=True), ok("alice", state_="epoch_superseded"))

    def test_a_statement_under_a_policy_with_no_witness_is_witness_unexpected_at_a_fresh_view(self):
        s = Scenario()
        self.assertEqual(run(value(s, tip_statement="garbage")),
                         {"points": None, "reason": "witness_unexpected", "state": None})


class Input(unittest.TestCase):
    def malformed(self, data, conformance_build=True):
        with self.assertRaises(errors.Malformed):
            personpoints.parse_input(data, conformance_build)

    def test_a_valid_input_parses_and_carries_the_person(self):
        inp = personpoints.parse_input(value(Scenario(), "bob"), conformance_build=True)
        self.assertEqual(inp.person, "bob")
        self.assertEqual(personpoints.Input._fields, tuple(
            "acts lineage next now org pin synced_at tip_statement store_reason person".split()))

    def test_a_missing_person_is_malformed(self):
        data = value(Scenario())
        del data["person"]
        self.malformed(data)

    def test_a_person_that_is_not_a_member_id_is_malformed(self):
        for bad in (None, 5, "", "A", "Alice", "x" * 33, ["alice"], "has space", "-ab"):
            with self.subTest(person=bad):
                self.malformed(value(Scenario(), bad))

    def test_every_key_of_head_is_still_required(self):
        for key in ("acts", "lineage", "next", "now", "org", "pin", "synced_at", "tip_statement"):
            data = value(Scenario())
            del data[key]
            with self.subTest(key=key):
                self.malformed(data)

    def test_a_key_that_is_not_in_the_input_is_ignored_as_head_ignores_it(self):
        s = Scenario()
        plain = answer(value(s))
        extra = {**value(s), "extra": 1, "agree": "x"}
        self.assertEqual(answer(extra), plain)
        self.assertEqual(head_run({**head_value(s), "extra": 1})["reason"], "ok")

    def test_the_input_is_an_object(self):
        self.malformed([])
        self.malformed("x")

    def test_the_production_input_is_org_and_person(self):
        s = Scenario()
        inp = personpoints.parse_input({"org": s.w.id, "person": "alice"}, conformance_build=False)
        self.assertEqual((inp.org, inp.person, inp.pin, inp.now, inp.acts, inp.lineage), (s.w.id, "alice", None, None, [], []))

    def test_the_production_input_refuses_every_state_key(self):
        s = Scenario()
        extra = {"acts": [], "lineage": s.lineage, "next": "no", "now": NOW, "pin": probe_for(s.w.doc, s.w.id),
                 "synced_at": NOW, "tip_statement": None}
        for key, item in extra.items():
            with self.subTest(key=key):
                self.malformed({"org": s.w.id, "person": "alice", key: item}, conformance_build=False)

    def test_the_production_input_needs_an_org_and_a_person(self):
        s = Scenario()
        self.malformed({}, conformance_build=False)
        self.malformed({"org": s.w.id}, conformance_build=False)
        self.malformed({"person": "alice"}, conformance_build=False)
        self.malformed({"org": s.w.id, "person": "Alice"}, conformance_build=False)


class Wired(unittest.TestCase):
    """CF-03, CF-08, CF-10: the one place a command is wired is `commands.table`, and this command is in the table of the
    conformance build and in the one of the production build, never among the handlers the server build has."""

    BUILDS = (commands.Build(conformance=True, allow_fixture=True), commands.Build(conformance=False, allow_fixture=False))

    def test_the_command_is_in_the_table_of_both_builds_and_in_no_admission_handler(self):
        for build in self.BUILDS:
            with self.subTest(conformance=build.conformance):
                self.assertIn("person-points", commands.table(build, FakeVitni()))
                self.assertNotIn("person-points", commands.admission_handlers(build))

    def test_the_table_answers_what_the_module_answers(self):
        s = Scenario()
        data = value(s, acts=acts_of(chain_of(s.w, 3)))
        table = commands.table(self.BUILDS[0], FakeVitni(), load_profiles=lambda: FIXTURE)
        self.assertEqual(table["person-points"].handler(data), run(data))

    def test_a_verifier_that_cannot_answer_is_a_refusal_through_the_table(self):
        table = commands.table(self.BUILDS[0], Unavailable(), load_profiles=lambda: FIXTURE)
        self.assertEqual(table["person-points"].handler(value(Scenario())),
                         {"points": None, "reason": "verifier_unavailable", "state": None})


class Properties(unittest.TestCase):
    def test_head_and_person_points_agree_over_every_head_world(self):   # VR-19, the link of the two commands
        seen = set()
        cases = list(head_worlds())
        for name, extra in (("two epochs", {}), ("two epochs superseded", dict(next_="yes")),
                            ("two epochs stale", dict(synced_at=at(VIEW_AGE + 1)))):
            s, _, over = two_epoch_world(**extra)
            cases.append((name, s, over, None, False))
        for name, s, over, vitni, production in cases:
            for person in ("alice", NOBODY):
                with self.subTest(world=name, person=person):
                    said = head_run(head_value(s, **over), vitni=vitni, production=production)
                    got = run(value(s, person, **over), vitni=vitni, production=production)
                    self.assertEqual(said["head"] is not None, got["reason"] == "ok" and got["state"] == "ok")
                    if said["reason"] in pinned.VIEW_CODES:
                        self.assertEqual((got["state"], got["reason"]), (said["reason"], "ok"))
                        self.assertIsNotNone(got["points"])
                    elif said["head"] is None:
                        self.assertEqual(got, {"points": None, "reason": said["reason"], "state": None})
                    seen.add((said["reason"], got["state"]))
        self.assertTrue({("ok", "ok"), ("fork", "fork"), ("epoch_superseded", "epoch_superseded"),
                         ("stale_view", "stale_view"), ("view_in_future", "view_in_future"),
                         ("witness_missing", None), ("genesis_unsigned", None)} <= seen, seen)

    def stores(self, count=80):
        """`(seed, scenario, acts)` of single-epoch stores with forks, resolves and what a store may hold besides."""
        for seed in range(count):
            rng = random.Random(seed)
            w = World()
            acts, _ = grow(w, rng, POOLS[0], rng.randint(4, 12), MEMBERS[0])
            yield seed, Scenario(w), acts

    def test_points_are_a_subset_of_agree_points_active(self):
        forks = nonempty = checked = 0
        for seed, s, acts in self.stores():
            active = {(p["x"], p["y"]) for p in agree_points_of(s.w, acts)["active"]}
            for person in ("alice", "bob", "carol", NOBODY):
                got = run(value(s, person, acts=acts))
                if got["points"] is None:
                    continue
                checked += 1
                listed = {(p["x"], p["y"]) for p in got["points"]}
                self.assertLessEqual(listed, active, msg=(seed, person))
                forks += got["state"] == "fork"
                nonempty += bool(listed)
        self.assertGreater(checked, 150)
        self.assertGreater(forks, 10)       # the stores reach the intersection
        self.assertGreater(nonempty, 100)   # and not only the empty set

    def test_with_no_fork_the_points_are_the_tip_set(self):
        compared = 0
        for seed, s, acts in self.stores():
            for person in ("alice", "bob", "carol", NOBODY):
                got = run(value(s, person, acts=acts))
                if got["state"] != "ok":
                    continue
                epochs = pinned.folded(probe_pin(s), s.w.id, s.lineage, acts, FIXTURE, True, memo(None),
                                        render_genesis.render_size)[1]
                _, node = pinned.tip(epochs, "no")
                tip = sorted((d.agree for d in node.state.devices.values() if d.person == person and state.counts(d)))
                self.assertEqual([(p["x"], p["y"]) for p in got["points"]], tip, msg=(seed, person))
                compared += 1
        self.assertGreater(compared, 50)

    def test_a_point_is_in_the_answer_only_if_it_is_in_the_set_of_every_leaf(self):
        """The intersection from the other side: remove one point from one leaf's world and it leaves the answer."""
        s = Scenario()
        c1, c2 = fork_of(s.w, ("alice2", AB), ("alice3", AC))
        both = answer(value(s, acts=c1.acts + c2.acts))
        self.assertEqual(both, ok("alice", state_="fork"))
        gone = s.w.device_remove("alice", BC, c1)
        again = answer(value(s, acts=c1.acts + c2.acts + gone.acts))
        self.assertEqual(again, ([], "ok", "fork"))


def probe_pin(s):
    return pinfile.Probe.from_json(probe_for(s.w.doc, s.w.id))


if __name__ == "__main__":
    unittest.main()
