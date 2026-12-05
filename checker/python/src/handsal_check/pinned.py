"""The pinned fold (VR-02 step 6, GP-13 steps 1 to 4): the one place `check-act`, `recheck-act` and `enrolled` get
the state.

`folded` runs the pin checks and folds the lineage; `tip` and `head` pick the node whose state is judged: the tip
for `check-act` and `enrolled`, the act's own head for `recheck-act`. `fold` is `folded` and then `tip`: it runs
the pin checks (a) to (h) (`pinfile.check`), folds the lineage (`epoch.fold_lineage`) and reads the state at the
tip (`fold_out.view`). It returns `(pin, epochs, tip node)`, or raises Refused with the first failing code, a
fold error and `fork` included. A verifier that cannot answer raises
`VerifierUnavailable`, never a pass. It reads no input object: the caller hands it the probe, the org, the
lineage and the acts, so both commands decide the same thing from the same code. `view_state` is `tip` and the view
rules together, for a command that answers under the view as `head` does.
"""
from collections import namedtuple

from . import epoch, errors, fold_out, pinfile, rules_time, tree

VIEW_CODES = ("epoch_superseded", "fork", "view_in_future", "stale_view")   # in the order they take precedence
ViewState = namedtuple("ViewState", "epoch node code")


def folded(probe, org, lineage, acts, profiles, allow_fixture, vitni, render_size, store_reason=None):
    """`(pin, epochs)`: the pin checks (a) to (h) and the fold of the lineage, before any node is chosen.
    `recheck-act` reads the state at the act's own head, so it stops here and picks the node itself.
    `store_reason` is the production build's store failure, judged at (f) (CF-09, SS11): the one place all three
    commands get the state is also the one place a missing or unreadable store stops them."""
    pin = pinfile.check(probe, org, profiles, pinfile.ends(lineage), allow_fixture, store_reason)
    return pin, epoch.fold_lineage(lineage, acts, profiles, allow_fixture, vitni, render_size)


def tip(epochs, next_):
    """`(last epoch, tip node)`, or Refused with the fold error (`fork` for a frozen bag). `next_` is the store's
    fact that a valid successor of the pin is known: a fork is a verdict about an open tip, and an epoch with a
    successor has none (GP-19: a fork in an old epoch never fails a later one, and the closed epoch takes no act
    that could resolve it), so there the fork is `epoch_superseded`, the answer `sync` gives for the same store.
    Every other fold error keeps its place."""
    found = fold_out.view(epochs, None)   # at the tip the only error is `fork` (`at_beyond_tip` needs an `at`): pinned in test_rules
    if found.error == "fork" and next_ == "yes":
        raise errors.Refused("epoch_superseded")
    if found.error is not None:
        raise errors.Refused(found.error)
    return epochs[-1], found.node


def view_state(epochs, next_, now, synced_at):
    """The `ViewState(epoch, node, code)` of a folded pinned lineage: the last epoch, the tip node of its accepted
    chain, and the first of `VIEW_CODES` that holds (None when the view is fresh). `tip` first, then the view rules
    of VR-12 (`rules_time.fresh_view`): `epoch_superseded` (`next_` is "yes", a fork included), `fork`, then
    `view_in_future` and `stale_view`. A fork has no tip, so `node` is None for `fork` and for `epoch_superseded` of
    a fork. Any other refusal is no view condition and is raised as it is, as is a verifier that cannot answer."""
    epoch_, node = epochs[-1], None
    try:
        epoch_, node = tip(epochs, next_)
        rules_time.fresh_view(epoch_, now, synced_at, next_)
    except errors.Refused as err:
        if err.code not in VIEW_CODES:
            raise
        return ViewState(epoch_, node, err.code)
    return ViewState(epoch_, node, None)


def head(epochs, node_id):
    """`(epoch, node)` of the position an act names as its `head` (ACT-08), or Refused `stale_view`.

    A head is a position in its own epoch, and the lineage proves which epoch that is. In the last epoch it is
    a node of the accepted chain (a fork or later acts beyond it do not change its state, FO-16). In an earlier
    epoch it is a node on the path to the head H of the change that follows, the only part of that epoch the
    lineage continues from (GP-19). Any other id is no position the evidence proves: unknown, on a branch a
    resolve discarded, past a fork parent or past H."""
    node = fold_out.node_by_id(epochs, node_id)
    if node is not None:
        return epochs[-1], node
    for earlier, following in zip(epochs, epochs[1:]):
        earlier.build()
        closing = earlier.nodes.get(following.doc["head"])
        for item in tree.path_from_root(closing):
            if item.id == node_id:
                return earlier, item
    raise errors.Refused("stale_view")


def fold(probe, org, lineage, acts, profiles, allow_fixture, vitni, render_size, next_, store_reason=None):
    """`(pin, epochs, tip node)` for `probe` against the input `org` and `lineage`, or Refused (`next_`: `tip`)."""
    pin, epochs = folded(probe, org, lineage, acts, profiles, allow_fixture, vitni, render_size, store_reason)
    return pin, epochs, tip(epochs, next_)[1]
