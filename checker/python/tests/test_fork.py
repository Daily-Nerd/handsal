"""T3.31 children, fork and refreeze (FO-24).

Two valid children of one parent are a fork. The walk is recomputed from the whole bag, so the result
does not depend on acts' order, and a quorum that signed two conflicting acts freezes the chain.
"""
import random
import unittest
from unittest import mock

from handsal_check import errors, fork, resolve

from .fold_world import World, ids
from .profile_sets import production_of
from .store_world import opened, random_store, snap_of
from .test_enrolled import FIXTURE


def two_children(w, parent=None):
    c1 = w.device_add("alice2", ("alice", "bob"), parent)
    c2 = w.device_add("alice3", ("alice", "carol"), parent)
    return c1, c2


class Walk(unittest.TestCase):
    def test_a_chain_without_children_ends_at_the_root(self):
        w = World()
        walked = fork.walk(w.epoch())
        self.assertEqual([n.id for n in walked.chain], [w.id])
        self.assertIsNone(walked.fork)

    def test_one_child_is_the_next_node(self):
        w = World()
        a = w.device_add("alice2", ("alice", "bob"))
        b = w.device_add("bob2", ("bob", "alice"), a)
        walked = fork.walk(w.epoch(a, b))
        self.assertEqual([n.id for n in walked.chain], [w.id, a.id, b.id])
        self.assertIsNone(walked.fork)

    def test_two_valid_children_are_a_fork_with_sorted_candidates(self):
        w = World()
        c1, c2 = two_children(w)
        walked = fork.walk(w.epoch(c1, c2))
        self.assertEqual([n.id for n in walked.chain], [w.id])
        self.assertEqual(walked.fork.parent.id, w.id)
        self.assertEqual(walked.fork.candidates, sorted([c1.id, c2.id]))

    def test_the_fork_is_where_the_chain_ends(self):
        w = World()
        a = w.device_add("bob2", ("bob", "alice"))
        c1, c2 = two_children(w, a)
        walked = fork.walk(w.epoch(a, c1, c2))
        self.assertEqual([n.id for n in walked.chain], [w.id, a.id])
        self.assertEqual(walked.fork.parent.id, a.id)

    def test_the_result_does_not_depend_on_the_order_of_acts(self):
        w = World()
        c1, c2 = two_children(w)
        acts = c1.acts + c2.acts
        results = set()
        for seed in range(6):
            random.Random(seed).shuffle(acts)
            walked = fork.walk(w.epoch(*acts))
            results.add((tuple(n.id for n in walked.chain), tuple(walked.fork.candidates)))
        self.assertEqual(len(results), 1)

    def test_one_tricked_signature_cannot_make_a_fork(self):
        w = World()
        honest = w.device_add("alice2", ("alice", "bob"))
        lone = w.device_add("alice3", ("bob",))   # one signer: a tricked touch
        walked = fork.walk(w.epoch(honest, lone))
        self.assertIsNone(walked.fork)
        self.assertEqual([n.id for n in walked.chain], [w.id, honest.id])

    def test_two_valid_removals_of_different_devices_are_a_fork(self):
        w = World(extra=("bob2", "carol2"))
        r1 = w.device_remove("bob2", ("alice", "carol"))
        r2 = w.device_remove("carol2", ("alice", "bob"))
        self.assertEqual(fork.walk(w.epoch(r1, r2)).fork.candidates, sorted([r1.id, r2.id]))

    def test_a_late_endorsement_of_a_stale_proposal_completes_it_and_forks(self):
        w = World()
        a = w.device_add("alice2", ("alice", "bob"))
        stale = w.device_add("alice3", ("alice",), pop=True)               # alone: not valid
        late = w.endorse("carol", stale.primary, w.id)                     # completes it at the old parent
        walked = fork.walk(w.epoch(a, stale.primary, stale.pop, late))
        self.assertEqual(walked.fork.candidates, sorted([a.id, stale.id]))

    def test_nothing_is_a_fork_when_the_stale_proposal_is_never_completed(self):
        w = World()
        a = w.device_add("alice2", ("alice", "bob"))
        stale = w.device_add("alice3", ("alice",), pop=True)
        self.assertIsNone(fork.walk(w.epoch(a, stale.primary, stale.pop)).fork)


class Frontier(unittest.TestCase):
    """The nodes whose states count for an epoch: the one rule that applies the current resolves everywhere."""

    def nested(self):
        """The root forks between `a` and `b`; below `a` a second fork, `kept` against `lost`."""
        w = World()
        a, b = w.device_add("alice2", ("alice", "bob")), w.device_add("alice3", ("alice", "carol"))
        kept = w.device_add("bob2", ("alice", "bob"), a, person="bob")
        lost = w.device_add("bob3", ("alice", "bob"), a, person="bob")
        return w, a, b, kept, lost

    def test_without_a_fork_it_is_the_tip(self):
        w = World()
        a = w.device_add("alice2", ("alice", "bob"))
        b = w.device_add("bob2", ("bob", "alice"), a)
        self.assertEqual([n.id for n in fork.frontier(w.epoch(a, b))], [b.id])
        self.assertEqual([n.id for n in fork.frontier(w.epoch())], [w.id])

    def test_an_unresolved_fork_without_nested_forks_is_the_leaf_below_each_candidate(self):
        w = World()
        c1, c2 = two_children(w)
        below = w.device_add("bob2", ("alice", "bob"), c1, person="bob")
        self.assertEqual({n.id for n in fork.frontier(w.epoch(c1, c2, below))}, {below.id, c2.id})

    def test_a_nested_unresolved_fork_counts_every_branch_of_it(self):
        w, a, b, kept, lost = self.nested()
        self.assertEqual({n.id for n in fork.frontier(w.epoch(a, b, kept, lost))}, {kept.id, lost.id, b.id})

    def test_a_nested_fork_a_current_resolve_settled_follows_only_the_kept_branch(self):
        w, a, b, kept, lost = self.nested()
        resolve = w.resolve(("alice", "bob"), [kept, lost], kept, [lost], a)
        self.assertEqual({n.id for n in fork.frontier(w.epoch(a, b, kept, lost, resolve))}, {kept.id, b.id})

    def test_a_resolved_fork_above_an_unresolved_one_follows_the_chosen_branch_down(self):
        w, a, b, kept, lost = self.nested()
        resolve = w.resolve(("alice", "bob"), [a, b], a, [b])
        self.assertEqual({n.id for n in fork.frontier(w.epoch(a, b, kept, lost, resolve))}, {kept.id, lost.id})

    def test_it_does_not_depend_on_the_order_of_acts(self):
        w, a, b, kept, lost = self.nested()
        resolve = w.resolve(("alice", "bob"), [kept, lost], kept, [lost], a)
        acts = a.acts + b.acts + kept.acts + lost.acts + resolve.acts
        results = set()
        for seed in range(6):
            random.Random(seed).shuffle(acts)
            results.add(frozenset(n.id for n in fork.frontier(w.epoch(*acts))))
        self.assertEqual(results, {frozenset({kept.id, b.id})})


class ChosenDisagree(unittest.TestCase):
    def test_two_chosen_children_raise(self):
        """Two current resolves that choose different children cannot be built from signed bytes (each must
        name the other with evidence that does not exist until the other is signed), and the property test below holds
        it over generated stores. So the walk has no
        branch for it and says so when it meets it. This is the one place a mock stays: it states the impossible
        answer to prove the raise."""
        w = World()
        c1, c2 = two_children(w)
        c3 = w.device_add("alice4", ("alice", "bob"))
        e = w.epoch(c1, c2, c3)
        with mock.patch.object(resolve.Resolves, "chosen", return_value={c1.id, c2.id}):
            with self.assertRaises(RuntimeError):
                fork.walk(e)


class ChosenChildren(unittest.TestCase):
    def test_the_current_resolves_at_a_node_choose_at_most_one_child_in_every_generated_store(self):
        """Over generated stores (with contested resolves) the set `Resolves.chosen` returns at a node is
        never larger than one, so `walk` has no state in which two chosen children disagree. Three floors keep the
        property from passing on stores that do not exercise it. `contested` counts nodes where two applicable
        resolves choose different children: there the rule is under test, and only the currency of a resolve keeps
        `chosen` at one (22 chosen children and 27 such nodes over these 60 seeds). `decided` counts chosen children
        seen, so some resolve is current somewhere. `refused` counts stores whose document the lineage refuses (the
        generator makes some, as the other store tests say; seed 57 is the only one here): they have no epoch to
        read, and a collapse of the generator would show as many of them."""
        decided = contested = refused = 0
        for seed in range(60):
            stored = random_store(seed, production_of(FIXTURE), overrides=True)
            try:
                epochs = opened(snap_of(stored.acts, stored.docs, stored.org))
            except errors.Refused:
                refused += 1
                continue
            for found in epochs.values():
                resolves = resolve.Resolves(found)
                for node in found.nodes.values():
                    chosen = resolves.chosen(node)
                    self.assertLessEqual(len(chosen), 1, "seed %d: %r" % (seed, chosen))
                    decided += len(chosen)
                    contested += len({x.choose for x in resolves.at(node)}) > 1
        self.assertGreaterEqual(decided, 10, "chosen children seen")
        self.assertGreaterEqual(contested, 10, "nodes with two applicable resolves of different choose")
        self.assertLessEqual(refused, 3, "stores the lineage refused")


if __name__ == "__main__":
    unittest.main()
