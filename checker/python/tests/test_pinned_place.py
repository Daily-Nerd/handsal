"""`pinned.place`: where an id is in the folded lineage, the one owner of positions (ACT-08, GP-19, FO-24).

An id is in exactly one of four places, checked in this order: `chain` (the accepted chain of the last epoch, position
0 included, up to the tip, at a fork up to the fork parent), `earlier_epoch` (the path from an earlier epoch's root to
the head H of the change that follows, root and H included), `off_chain` (any other node of the last epoch's act
tree) and `unknown`. `pinned.head`, the locator of `recheck-act`, is its mapping: the first two give the position, the
others are `stale_view`. The tests below hold the places per kind, the partition over every world, the mapping, the
agreement with `recheck-act`, and that a compaction (CF-14) changes no place.
"""
import unittest

from handsal_check import encoding, epoch, errors, fork, genesis, pinned, profiles, verifier
from handsal_check import recheck as recheck_module

from .act_builder import head_of, memo
from .checkact_world import Scenario, probe_for
from .fold_world import World
from .genesis_fixtures import change, policy
from .store_world import PRODUCTION_ONLY, compacted, later_world, random_store, snap_of
from .test_head import chain_of, worlds as head_worlds, value as head_value

PROFILES = profiles.load()
ALL = ("alice", "bob", "carol")
AB = ("alice", "bob")
UNKNOWN = encoding.hashstr(b"no such node")


def fold(lineage, acts, profs=PROFILES):
    """The epochs of `lineage` over `acts`."""
    return epoch.fold_lineage(lineage, acts, profs, True, memo(), lambda doc, previous: None)


def entries(w, *docs):
    return [{"doc": doc, "sigs": w.sigs(doc, ALL)} for doc in (w.doc,) + docs]


def one_epoch(w, steps):
    return fold(entries(w), [text for step in steps for text in step.acts])


class Two:
    """Two epochs: epoch 0 holds the root, `a` (the change's head H), `b` below H, and `x` beside `a`; epoch 1 holds
    its root (the change document) and `n`."""

    def __init__(self):
        self.w = World()
        self.a = self.w.device_add("alice2", AB)
        self.b = self.w.device_add("bob2", AB, self.a)
        self.x = self.w.device_add("alice3", ("alice", "carol"))
        self.doc = self.w.change_doc(self.a.id)
        self.later = later_world(self.w, self.doc)
        self.n = self.later.device_add("bob3", AB)
        self.acts = [t for step in (self.a, self.b, self.x, self.n) for t in step.acts]
        self.epochs = fold(entries(self.w, self.doc), self.acts)


class Kinds(unittest.TestCase):
    def test_the_places_are_these_four_kinds_in_this_order(self):
        self.assertEqual(pinned.PLACES, ("chain", "earlier_epoch", "off_chain", "unknown"))

    def test_a_place_is_a_kind_an_epoch_and_a_node(self):
        w = World()
        got = pinned.place(one_epoch(w, []), w.id)
        self.assertEqual(got._fields, ("kind", "epoch", "node"))

    def test_the_root_is_position_0_of_the_chain(self):
        w = World()
        epochs = one_epoch(w, chain_of(w, 2))
        got = pinned.place(epochs, w.id)
        self.assertEqual((got.kind, got.epoch, got.node), ("chain", epochs[-1], epochs[-1].root))

    def test_every_node_of_the_accepted_chain_is_chain_and_the_tip_too(self):
        w = World()
        steps = chain_of(w, 3)
        epochs = one_epoch(w, steps)
        for step in steps:
            got = pinned.place(epochs, step.id)
            self.assertEqual((got.kind, got.epoch, got.node.id), ("chain", epochs[-1], step.id))

    def test_at_a_fork_the_parent_is_chain_and_each_candidate_and_what_hangs_below_it_is_off_chain(self):
        w = World()
        c1, c2 = w.device_add("alice2", AB), w.device_add("alice3", ("alice", "carol"))
        below = w.device_add("bob2", AB, c1)
        epochs = one_epoch(w, [c1, c2, below])
        self.assertEqual(pinned.place(epochs, w.id).kind, "chain")
        for step in (c1, c2, below):
            got = pinned.place(epochs, step.id)
            self.assertEqual((got.kind, got.epoch, got.node.id), ("off_chain", epochs[-1], step.id))

    def test_the_branch_a_resolve_discarded_is_off_chain_at_any_depth_and_the_chosen_one_is_chain(self):
        w = World()
        c1, c2 = w.device_add("alice2", AB), w.device_add("alice3", ("alice", "carol"))
        deep = w.device_add("bob2", AB, c2)
        deeper = w.device_add("alice4", AB, deep)
        resolve = w.resolve(AB, [c1, c2], c1, [deeper])   # the head of the losing branch is where it ends
        epochs = one_epoch(w, [c1, c2, deep, deeper, resolve])
        self.assertEqual(pinned.place(epochs, c1.id).kind, "chain")
        for step in (c2, deep, deeper):
            self.assertEqual(pinned.place(epochs, step.id).kind, "off_chain", step.id)

    def test_a_resolve_is_no_node_so_its_id_is_unknown(self):
        w = World()
        c1, c2 = w.device_add("alice2", AB), w.device_add("alice3", ("alice", "carol"))
        resolve = w.resolve(AB, [c1, c2], c1, [c2])
        epochs = one_epoch(w, [c1, c2, resolve])
        self.assertEqual(pinned.place(epochs, resolve.id).kind, "unknown")

    def test_an_id_no_document_or_act_holds_is_unknown_with_no_epoch_and_no_node(self):
        w = World()
        got = pinned.place(one_epoch(w, chain_of(w, 1)), UNKNOWN)
        self.assertEqual((got.kind, got.epoch, got.node), ("unknown", None, None))

    def test_in_two_epochs_the_last_epochs_own_root_and_acts_are_chain(self):
        t = Two()
        for node_id in (genesis.doc_hash(t.doc), t.n.id):
            got = pinned.place(t.epochs, node_id)
            self.assertEqual((got.kind, got.epoch), ("chain", t.epochs[1]), node_id)

    def test_the_path_to_the_head_of_the_change_is_earlier_epoch_the_root_and_the_head_included(self):
        t = Two()
        for node_id in (t.w.id, t.a.id):
            got = pinned.place(t.epochs, node_id)
            self.assertEqual((got.kind, got.epoch, got.node.id), ("earlier_epoch", t.epochs[0], node_id))

    def test_an_earlier_node_off_the_path_to_the_head_is_unknown_below_it_and_beside_it(self):
        t = Two()
        for step in (t.b, t.x):
            got = pinned.place(t.epochs, step.id)
            self.assertEqual((got.kind, got.epoch, got.node), ("unknown", None, None), step.id)

    def test_the_epoch_of_an_earlier_epoch_place_is_the_epoch_object_of_that_epoch(self):
        t = Two()
        self.assertIs(pinned.place(t.epochs, t.a.id).epoch, t.epochs[0])
        self.assertIs(pinned.place(t.epochs, t.a.id).node, t.epochs[0].nodes[t.a.id])

    def test_three_epochs_each_earlier_one_is_read_along_the_path_to_its_own_change(self):
        t = Two()
        doc2 = change(t.w.profile, t.w.org, genesis.doc_hash(t.doc), t.n.id, people=ALL, devices=None, pol=policy(),
                      name="D")
        later2 = later_world(t.w, doc2)
        m = later2.device_add("alice4", AB)
        epochs = fold(entries(t.w, t.doc, doc2), t.acts + m.acts)
        self.assertEqual([pinned.place(epochs, i).kind for i in (t.w.id, t.a.id, genesis.doc_hash(t.doc), t.n.id,
                                                                 genesis.doc_hash(doc2), m.id)],
                         ["earlier_epoch", "earlier_epoch", "earlier_epoch", "earlier_epoch", "chain", "chain"])
        self.assertIs(pinned.place(epochs, t.n.id).epoch, epochs[1])


def head_epochs():
    """`(name, epochs)` of every world of `test_head` (the `check-act` worlds) whose lineage folds."""
    from handsal_check import head as head_module, render_genesis
    out = []
    for name, scenario, over, vitni, production in head_worlds():
        if production:
            continue   # a relay world is read under the production profile set: the rest are all one profile set
        inp = head_module.parse_input(head_value(scenario, **over), conformance_build=True)
        try:
            _, epochs = pinned.folded(inp.pin, inp.org, inp.lineage, inp.acts, PROFILES, True, memo(vitni),
                                      render_genesis.render_size, inp.store_reason)
        except (errors.Refused, verifier.VerifierUnavailable):
            continue
        out.append((name, scenario, inp, epochs))
    return out


def every_id(epochs):
    """Every node id any epoch holds, and one id nothing holds."""
    found = {UNKNOWN}
    for item in epochs:
        item.build()
        found.update(item.nodes)
    return sorted(found)


def sets_of(epochs):
    """The three id sets the kinds are defined by, read straight off the folds and the trees: the accepted chain of the
    last epoch, the paths to each change's head, and the nodes of the last epoch."""
    last = epochs[-1]
    last.build()
    chain = {n.id for n in fork.walk(last).chain}
    earlier = set()
    for before, following in zip(epochs, epochs[1:]):
        before.build()
        node = before.nodes[following.doc["head"]]
        while node is not None:
            earlier.add(node.id)
            node = node.parent
    return chain, earlier, set(last.nodes)


class Partition(unittest.TestCase):
    def worlds(self):
        found = [(name, epochs) for name, _, _, epochs in head_epochs()]
        t = Two()
        found.append(("two epochs", t.epochs))
        return found

    def test_there_are_worlds_with_a_fork_a_resolve_and_two_epochs(self):
        names = [name for name, _ in self.worlds()]
        for wanted in ("fork", "resolved fork", "tip of three", "two epochs"):
            self.assertIn(wanted, names)

    def test_every_id_of_every_world_is_in_exactly_one_place_and_position_0_is_a_chain_place(self):
        for name, epochs in self.worlds():
            chain, earlier, nodes = sets_of(epochs)
            self.assertTrue(chain.isdisjoint(earlier), name)
            for node_id in every_id(epochs):
                want = ("chain" if node_id in chain else "earlier_epoch" if node_id in earlier
                        else "off_chain" if node_id in nodes else "unknown")
                self.assertEqual(pinned.place(epochs, node_id).kind, want, (name, node_id))
            self.assertEqual(pinned.place(epochs, epochs[-1].root.id).kind, "chain", name)

    def test_the_node_of_a_place_is_the_node_that_has_the_id_in_the_epoch_it_names(self):
        for name, epochs in self.worlds():
            for node_id in every_id(epochs):
                got = pinned.place(epochs, node_id)
                if got.kind == "unknown":
                    self.assertEqual((got.epoch, got.node), (None, None), name)
                else:
                    self.assertIs(got.epoch.nodes[node_id], got.node, (name, node_id))
                    self.assertEqual(got.node.id, node_id)

    def test_head_is_the_mapping_of_place(self):
        for name, epochs in self.worlds():
            for node_id in every_id(epochs):
                got = pinned.place(epochs, node_id)
                if got.kind in ("chain", "earlier_epoch"):
                    self.assertEqual(pinned.head(epochs, node_id), (got.epoch, got.node), (name, node_id))
                else:
                    with self.assertRaises(errors.Refused) as caught:
                        pinned.head(epochs, node_id)
                    self.assertEqual(caught.exception.code, "stale_view", (name, node_id))


def rechecked(scenario, inp, node_id):
    """The `recheck-act` reason for an act of `alice` that names `node_id` as its head, in the world of `inp`."""
    act = scenario.verdict(head=head_of(node_id))
    value = scenario.value(act, acts=inp.acts, lineage=inp.lineage, org=inp.org, pin=probe_for(inp.lineage[-1]["doc"], inp.org))
    value = {k: v for k, v in value.items() if k not in ("next", "now", "seen", "synced_at", "tip_statement")}
    return recheck_module.run(recheck_module.parse_input(value), PROFILES, True, memo())["reason"]


class AgreesWithRecheck(unittest.TestCase):
    def test_an_act_naming_an_id_is_stale_view_exactly_when_the_place_is_neither_chain_nor_earlier_epoch(self):
        seen = set()
        for name, scenario, inp, epochs in head_epochs():
            for node_id in every_id(epochs):
                kind = pinned.place(epochs, node_id).kind
                seen.add(kind)
                reason = rechecked(scenario, inp, node_id)
                self.assertEqual(reason == "stale_view", kind in ("off_chain", "unknown"), (name, node_id, kind, reason))
        self.assertEqual(seen, {"chain", "off_chain", "unknown"})

    def test_the_same_holds_across_two_epochs(self):
        t = Two()
        scenario = Scenario(t.later)
        inp = type("In", (), {"acts": t.acts, "lineage": entries(t.w, t.doc), "org": t.w.id})
        seen = set()
        for node_id in every_id(t.epochs):
            kind = pinned.place(t.epochs, node_id).kind
            seen.add(kind)
            self.assertEqual(rechecked(scenario, inp, node_id) == "stale_view", kind in ("off_chain", "unknown"), node_id)
        self.assertEqual(seen, {"chain", "earlier_epoch", "unknown"})


class CompactionChangesNoPlace(unittest.TestCase):
    """CF-14: a store keeps every node of its open epoch and the path to H of a closed one, so what `place` answers
    for any id is the same over the store and over what a compaction leaves."""

    SEEDS = range(12)

    def places(self, snap, path, ids):
        epochs = fold(path, list(snap.acts), PRODUCTION_ONLY)
        out = {}
        for node_id in ids:
            got = pinned.place(epochs, node_id)
            out[node_id] = (got.kind, None if got.epoch is None else got.epoch.root.id)
        return out

    def test_place_over_a_generated_store_is_place_over_its_retained_set_for_every_id_and_an_unknown_one(self):
        from handsal_check import snapshot
        kinds = set()
        for seed in self.SEEDS:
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
                before = self.places(snap, path, ids)
                self.assertEqual(self.places(small, path, ids), before, (seed, key))
                kinds.update(kind for kind, _ in before.values())
        self.assertGreaterEqual(kinds, {"chain", "unknown"})
        self.assertTrue({"off_chain", "earlier_epoch"} & kinds)


if __name__ == "__main__":
    unittest.main()
