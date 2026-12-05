"""The `person-points` command: the `agree` points of one person that a host may seal to now, and the view they were read
under (the view `head` judges).

`parse_input` turns the command JSON into an `Input` or raises `Malformed`: the input of `head` and a `person`, a member
id. A key the command does not name is ignored, as `head` ignores one; the state keys of the conformance build are
refused by the production build through the same parser. `run` follows the steps of `head`, the pin checks and the fold
(`pinned.folded`), then the one view state step (`pinned.view_state`), then the witness of the policy's mode only where
the view is `ok` (`rules_time.tip_witness`), and answers `{points, reason, state}`:

  `state`   the first of `epoch_superseded`, `fork`, `view_in_future` and `stale_view` that `head` would answer, else `ok`
  `points`  the intersection, over every node of the frontier of the pinned epoch (`fork.frontier`), of the `agree`
            points of the devices of that node's state that belong to `person` and count (`state.counts`), unique and
            sorted by `x` and then `y`; `[]` for a person the fold does not list and for one with no counting device
  refusal   `{points: null, reason: R, state: null}` for a pin or store code, a fold error other than `fork`, a witness code
            or `verifier_unavailable`: `null` appears on a refusal only, for both together

A fork is no refusal here and no case of its own: a store without one has a frontier of one node, which is the tip.
"""
from collections import namedtuple

from . import errors, fork, head, pinned, render_genesis, rules_time, schema, state, verifier

Input = namedtuple("Input", head.Input._fields + ("person",))


def parse_input(value, conformance_build=True):
    """The `Input` of the command JSON `value`, or raise Malformed."""
    person = value.get("person") if type(value) is dict else None
    if type(person) is not str or not schema.is_member_id(person):
        raise errors.Malformed()
    return Input(*head.parse_input(value, conformance_build), person)


def _points(epoch, person):
    """The `agree` points the devices of `person` that count share at every node of the frontier of `epoch`."""
    held = [{device.agree for device in node.state.devices.values() if device.person == person and state.counts(device)}
            for node in fork.frontier(epoch)]
    return set.intersection(*held)


def _refusal(code):
    return {"points": None, "reason": code, "state": None}


def run(inp, profiles, allow_fixture, vitni, render_size=render_genesis.render_size):
    """The `{points, reason, state}` of `inp`. `vitni` is the memo of the call (CF-05); `allow_fixture` is false for the
    production build (CF-08)."""
    try:
        pin, epochs = pinned.folded(inp.pin, inp.org, inp.lineage, inp.acts, profiles, allow_fixture,
                                    vitni, render_size, inp.store_reason)
        view = pinned.view_state(epochs, inp.next, inp.now, inp.synced_at)
        if view.code is None:   # the witness rules are those of a fresh view: no witness code answers any other state
            rules_time.tip_witness(view.epoch, pin, view.node, inp, vitni)
        found = _points(view.epoch, inp.person)
    except errors.Refused as err:
        return _refusal(err.code)
    except verifier.VerifierUnavailable:
        return _refusal("verifier_unavailable")
    return {"points": [state.point_obj(point) for point in sorted(found)], "reason": "ok",
            "state": "ok" if view.code is None else view.code}
