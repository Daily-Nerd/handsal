"""The `place` command: where an id stands in the view of the chain this machine holds, and under which view.

`parse_input` turns the command JSON into an `Input` or raises `Malformed`: the input of `head` and an `id`, a hash
string. A key the command does not name is ignored, as `head` ignores one; the state keys of the conformance build are
refused by the production build through the same parser. `run` follows the steps of `head` and `person-points`, the pin
checks and the fold (`pinned.folded`), then the one view state step (`pinned.view_state`), then the witness of the
policy's mode only where the view is `ok` (`rules_time.tip_witness`), then the place of the id (`pinned.place`, the one
owner of positions), and answers `{epoch, place, reason, state}`:

  `place`   `chain`, `earlier_epoch`, `off_chain` or `unknown`, as `pinned.place` decides them
  `epoch`   the hash of the document that opens the epoch the id is in (the root its acts chain to; the org id for the
            first epoch), null exactly when the place is `unknown`
  `state`   the first of `epoch_superseded`, `fork`, `view_in_future` and `stale_view` that `head` would answer, else `ok`
  refusal   `{epoch: null, place: null, reason: R, state: null}` for a pin or store code, a fold error other than `fork`,
            a witness code or `verifier_unavailable`: `null` appears on a refusal only, for the three together

A fork is no refusal: the state says `fork` and the places stand as the fold leaves them.
"""
from collections import namedtuple

from . import errors, head, pinned, render_genesis, rules_time, schema, verifier

Input = namedtuple("Input", head.Input._fields + ("id",))


def parse_input(value, conformance_build=True):
    """The `Input` of the command JSON `value`, or raise Malformed."""
    node_id = value.get("id") if type(value) is dict else None
    if type(node_id) is not str or not schema.is_hashstr(node_id):
        raise errors.Malformed()
    return Input(*head.parse_input(value, conformance_build), node_id)


def located(epochs, node_id):
    """`(place, epoch)` of `node_id` in the folded lineage `epochs`: the kind of `pinned.place` and the hash of the
    document that opens the epoch it is in, None for `unknown`. The one place that shapes the pair."""
    found = pinned.place(epochs, node_id)
    return found.kind, None if found.epoch is None else found.epoch.root.id


def _refusal(code):
    return {"epoch": None, "place": None, "reason": code, "state": None}


def run(inp, profiles, allow_fixture, vitni, render_size=render_genesis.render_size):
    """The `{epoch, place, reason, state}` of `inp`. `vitni` is the memo of the call (CF-05); `allow_fixture` is false for
    the production build (CF-08)."""
    try:
        pin, epochs = pinned.folded(inp.pin, inp.org, inp.lineage, inp.acts, profiles, allow_fixture,
                                    vitni, render_size, inp.store_reason)
        view = pinned.view_state(epochs, inp.next, inp.now, inp.synced_at)
        if view.code is None:   # the witness rules are those of a fresh view: no witness code answers any other state
            rules_time.tip_witness(view.epoch, pin, view.node, inp, vitni)
        kind, epoch = located(epochs, inp.id)
    except errors.Refused as err:
        return _refusal(err.code)
    except verifier.VerifierUnavailable:
        return _refusal("verifier_unavailable")
    return {"epoch": epoch, "place": kind, "reason": "ok", "state": "ok" if view.code is None else view.code}
