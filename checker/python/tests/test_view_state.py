"""The view state of a pinned fold: the one step `head` and the commands that answer under a view share.

`pinned.view_state(epochs, next_, now, synced_at)` runs the fold's tip and the view rules in the order VR-12 gives, and says
which of the four view conditions holds (`epoch_superseded`, `fork`, `view_in_future`, `stale_view`, in that order of
precedence) with the epoch and the node it judged, or none. Any other refusal is not a view condition and passes through.
`rules_time.tip_witness` is the witness half of `act_free_view`: what `head` and `enrolled` check once the view is fresh.
"""
import unittest
from unittest import mock

from handsal_check import errors, head, pinned, render_genesis, rules_time, verifier

from .act_builder import memo
from .checkact_world import NOW, Scenario, at
from .test_enrolled import FIXTURE, PRODUCTION_ONLY, relay_scenario, stmt
from .test_head import AB, SKEW, VIEW_AGE, acts_of, chain_of, two_epoch_world, value, worlds

VIEW_CODES = ("epoch_superseded", "fork", "view_in_future", "stale_view")


def folded(s, over, vitni=None, production=False):
    """`(input, pin, epochs, memo)` of the head input of `s` with `over`, the fold done and nothing after it."""
    inp = head.parse_input(value(s, **over), conformance_build=True)
    profs, fixture = (PRODUCTION_ONLY, False) if production else (FIXTURE, True)
    held = memo(vitni)
    pin, epochs = pinned.folded(inp.pin, inp.org, inp.lineage, inp.acts, profs, fixture, held,
                                render_genesis.render_size, inp.store_reason)
    return inp, pin, epochs, held


def view_of(s, vitni=None, production=False, **over):
    inp, pin, epochs, held = folded(s, over, vitni, production)
    return pinned.view_state(epochs, inp.next, inp.now, inp.synced_at), epochs


def forked():
    s = Scenario()
    c1, c2 = s.w.device_add("alice2", AB), s.w.device_add("alice3", ("alice", "carol"))
    return s, c1.acts + c2.acts


def outcome(call):
    """The code `call` refuses with, or None when it passes."""
    try:
        call()
    except errors.Refused as err:
        return err.code
    return None


class ViewState(unittest.TestCase):
    def test_the_view_codes_are_the_four_conditions_in_precedence_order(self):
        self.assertEqual(pinned.VIEW_CODES, VIEW_CODES)

    def test_a_fresh_view_of_an_open_epoch_has_no_code_and_names_the_epoch_and_the_tip(self):
        s = Scenario()
        steps = chain_of(s.w, 2)
        view, epochs = view_of(s, acts=acts_of(steps))
        self.assertIsNone(view.code)
        self.assertIs(view.epoch, epochs[-1])
        self.assertEqual(view.node.id, steps[-1].id)

    def test_each_view_condition_is_its_own_code(self):
        s, acts = forked()
        for name, scenario, over, code in (
                ("superseded", Scenario(), dict(next="yes"), "epoch_superseded"),
                ("fork", s, dict(acts=acts), "fork"),
                ("in the future", Scenario(), dict(synced_at=at(-SKEW - 1)), "view_in_future"),
                ("stale", Scenario(), dict(synced_at=at(VIEW_AGE + 1)), "stale_view")):
            with self.subTest(name):
                view, _ = view_of(scenario, **over)
                self.assertEqual(view.code, code)

    def test_exactly_on_a_bound_the_view_is_fresh(self):
        for name, over in (("oldest", dict(synced_at=at(VIEW_AGE))), ("furthest ahead", dict(synced_at=at(-SKEW)))):
            with self.subTest(name):
                self.assertIsNone(view_of(Scenario(), **over)[0].code)

    def test_the_first_condition_of_the_four_wins(self):
        s, acts = forked()
        stale, future = at(VIEW_AGE + 1), at(-SKEW - 1)
        for name, scenario, over, code in (
                ("superseded over stale", Scenario(), dict(next="yes", synced_at=stale), "epoch_superseded"),
                ("superseded over future", Scenario(), dict(next="yes", synced_at=future), "epoch_superseded"),
                ("superseded over fork", s, dict(acts=acts, next="yes"), "epoch_superseded"),
                ("fork over stale", s, dict(acts=acts, synced_at=stale), "fork"),
                ("fork over future", s, dict(acts=acts, synced_at=future), "fork"),
                ("fork over stale, superseded", s, dict(acts=acts, next="yes", synced_at=stale), "epoch_superseded")):
            with self.subTest(name):
                self.assertEqual(view_of(scenario, **over)[0].code, code)

    def test_a_fork_has_no_tip_to_name_and_still_names_the_epoch(self):
        s, acts = forked()
        for name, over in (("fork", dict(acts=acts)), ("fork, superseded", dict(acts=acts, next="yes"))):
            with self.subTest(name):
                view, epochs = view_of(s, **over)
                self.assertIsNone(view.node)
                self.assertIs(view.epoch, epochs[-1])

    def test_a_view_condition_that_follows_a_tip_names_the_tip(self):
        s = Scenario()
        steps = chain_of(s.w, 1)
        for name, over in (("superseded", dict(next="yes")), ("stale", dict(synced_at=at(VIEW_AGE + 1))),
                           ("in the future", dict(synced_at=at(-SKEW - 1)))):
            with self.subTest(name):
                view, _ = view_of(s, acts=acts_of(steps), **over)
                self.assertIn(view.code, VIEW_CODES)
                self.assertEqual(view.node.id, steps[-1].id)

    def test_a_refusal_that_is_no_view_condition_passes_through_from_the_tip(self):
        inp, pin, epochs, held = folded(Scenario(), {})
        with mock.patch.object(pinned, "tip", side_effect=errors.Refused("lineage_broken")):
            with self.assertRaises(errors.Refused) as caught:
                pinned.view_state(epochs, inp.next, inp.now, inp.synced_at)
        self.assertEqual(caught.exception.code, "lineage_broken")

    def test_a_refusal_that_is_no_view_condition_passes_through_from_the_view_rules(self):
        inp, pin, epochs, held = folded(Scenario(), {})
        with mock.patch.object(rules_time, "fresh_view", side_effect=errors.Refused("witness_missing")):
            with self.assertRaises(errors.Refused) as caught:
                pinned.view_state(epochs, inp.next, inp.now, inp.synced_at)
        self.assertEqual(caught.exception.code, "witness_missing")

    def test_a_verifier_that_cannot_answer_is_no_view_condition(self):
        inp, pin, epochs, held = folded(Scenario(), {})
        with mock.patch.object(rules_time, "fresh_view", side_effect=verifier.VerifierUnavailable()):
            with self.assertRaises(verifier.VerifierUnavailable):
                pinned.view_state(epochs, inp.next, inp.now, inp.synced_at)


def head_worlds():
    """Every world of the head tests whose fold succeeds, with the two-epoch ones: `(name, input, pin, epochs, memo, built)`."""
    out = []
    extra = [("two epochs", ) + two_epoch_world()[0::2],
             ("two epochs superseded",) + two_epoch_world(next_="yes")[0::2],
             ("two epochs stale",) + two_epoch_world(synced_at=at(VIEW_AGE + 1))[0::2]]
    pending = [(name, s, over, vitni, production) for name, s, over, vitni, production in worlds()]
    pending += [(name, s, over, None, False) for name, s, over in extra]
    for name, s, over, vitni, production in pending:
        try:
            inp, pin, epochs, held = folded(s, over, vitni, production)
        except (errors.Refused, verifier.VerifierUnavailable):
            continue   # a refusal of the pin or of the fold: no view to judge
        out.append((name, inp, pin, epochs, held, production))
    return out


class OverEveryHeadWorld(unittest.TestCase):
    def test_the_worlds_reach_every_view_condition_and_a_witness_failure(self):
        seen = set()
        for name, inp, pin, epochs, held, production in head_worlds():
            view = pinned.view_state(epochs, inp.next, inp.now, inp.synced_at)
            seen.add(view.code or outcome(lambda: rules_time.tip_witness(view.epoch, pin, view.node, inp, held)))
        self.assertTrue(set(VIEW_CODES) | {None, "witness_missing", "behind_witness"} <= seen, seen)

    def test_head_is_the_view_state_then_the_witness(self):
        for name, inp, pin, epochs, held, production in head_worlds():
            with self.subTest(world=name):
                profs, fixture = (PRODUCTION_ONLY, False) if production else (FIXTURE, True)
                got = head.run(inp, profs, fixture, held)
                view = pinned.view_state(epochs, inp.next, inp.now, inp.synced_at)
                code = view.code or outcome(lambda: rules_time.tip_witness(view.epoch, pin, view.node, inp, held))
                self.assertEqual(got["reason"], code or "ok")
                self.assertEqual(got["head"] is None, code is not None)

    def test_the_act_free_view_is_the_fresh_view_then_the_tip_witness(self):
        for name, inp, pin, epochs, held, production in head_worlds():
            epoch = epochs[-1]
            node = pinned.view_state(epochs, "no", inp.now, inp.now).node   # a fork has no tip to judge: skip it
            if node is None:
                continue
            with self.subTest(world=name):
                whole = outcome(lambda: rules_time.act_free_view(epoch, pin, node, inp, held))
                parts = outcome(lambda: (rules_time.fresh_view(epoch, inp.now, inp.synced_at, inp.next),
                                         rules_time.tip_witness(epoch, pin, node, inp, held)))
                self.assertEqual(whole, parts)


class TipWitness(unittest.TestCase):
    def test_the_witness_is_checked_whatever_the_age_of_the_view(self):
        s = relay_scenario()
        inp, pin, epochs, held = folded(s, dict(tip_statement=stmt(s), synced_at=at(VIEW_AGE + 1)), production=True)
        node = pinned.tip(epochs, "no")[1]
        self.assertIsNone(outcome(lambda: rules_time.tip_witness(epochs[-1], pin, node, inp, held)))
        self.assertEqual(outcome(lambda: rules_time.act_free_view(epochs[-1], pin, node, inp, held)), "stale_view")

    def test_a_missing_statement_under_a_relay_policy_is_witness_missing(self):
        s = relay_scenario()
        inp, pin, epochs, held = folded(s, {}, production=True)
        node = pinned.tip(epochs, "no")[1]
        self.assertEqual(outcome(lambda: rules_time.tip_witness(epochs[-1], pin, node, inp, held)), "witness_missing")

    def test_a_verifier_that_cannot_answer_is_not_caught(self):
        inp, pin, epochs, held = folded(Scenario(), {})
        node = pinned.tip(epochs, "no")[1]
        with mock.patch.object(rules_time, "check_statement", side_effect=verifier.VerifierUnavailable()):
            with self.assertRaises(verifier.VerifierUnavailable):
                rules_time.tip_witness(epochs[-1], pin, node, inp, held)


if __name__ == "__main__":
    unittest.main()
