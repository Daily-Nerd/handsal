"""Vectors ppt/*: the `agree` points of one person and the view they were read under (CF-17, CF-03, VR-19).

Every row is a conformance `person-points` input `{acts, lineage, next, now, org, person, pin, synced_at, tip_statement}`
(the `head` input and a `person`) and its answer `{"points":A,"reason":"ok","state":S}`, or `{"points":null,"reason":R,
"state":null}` for a refusal, or `{"error":"malformed_input"}`. The common world is ORG at the pinned epoch with a chain
of three valid primaries (alice2, bob2, alice3), `synced_at` = NOW, `next` `"no"`, mode `none` and `tip_statement` null; a
row changes the one thing its name says.

A is stated here by device name from the scene (CF-06): the `agree` points of the devices of the person that count at
every node of the frontier of the last epoch, unique and sorted by `x` then `y`. S is the first view condition `head`
would answer, `ok` if none. The equality with `head` (VR-19) is held by the whole-set guard of SH6: before a row is
written, the generator's own model of `check-act` (`lib/checkact_model.py`) is asked about the input minus `person`, and
the state and the reason of the row must be the ones the model's answer gives (`agree` below). A row the model
contradicts stops generation, so the equality cannot drift between the rows and the spec.

Reused, not copied: the three-primary chain of `hed`, its lifted fork and its relay rows; the fork helpers of `frk` and
the nested resolve of `agp/added-on-branch-a-nested-resolve-discarded`.
"""
import json
import re

from lib import base, chain, checkact_model, inputs, result
from lib.forks import AB, AC, BC, child, removal

NOW = base.NOW
CLASS_NOT_LISTED = "test-sw-p256"   # a class the policy of ORG does not list (KC-03)
MEMBER = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")   # GP-01
VIEW = ("epoch_superseded", "fork", "view_in_future", "stale_view")   # the states `head` has codes for (VR-19 step 5)


def person_input(fx, person, *, wit=False, **override):
    """The conformance `person-points` input: the `head` input and `person`."""
    return dict(inputs.head_input(fx, wit=wit, **override), person=person)


def agree(fx, inp, anchor):
    """The guard for one `person-points` vector: raise `checkact_model.Disagreement` unless the model of `check-act` agrees
    with `anchor`.

    The model is asked about the input without `person`, as `head` would be: a decision signed at the root of the last
    epoch passes steps 6 and 14 exactly where `head` answers a head. So `ok` is state `ok` and reason `ok`, a view code is
    the state with reason `ok`, any other code is the reason with both null (a refusal), and a person that is no member id
    is the error line whatever the rest says. The points are `null` exactly where the state is."""
    person = inp.get("person")
    rest = {k: v for k, v in inp.items() if k != "person"}
    got = checkact_model.run(fx, rest, checkact_model.decision(fx, rest, checkact_model.root(fx, rest)))
    if not (isinstance(person, str) and MEMBER.match(person)) or got == "malformed_input":
        want = ("error", "malformed_input")
    elif got == "ok":
        want = ("ok", "ok")
    elif got in VIEW:
        want = (got, "ok")
    else:
        want = (None, got)
    out = json.loads(anchor)
    if "error" in out:
        have = ("error", out["error"])
    else:
        have = (out["state"], out["reason"])
        if (out["points"] is None) != (out["state"] is None):
            raise checkact_model.Disagreement("points and state are null together: %s" % anchor)
        if (out["state"] is None) == (out["reason"] == "ok"):
            raise checkact_model.Disagreement("a refusal has a code and no state, an answer has `ok`: %s" % anchor)
    if have != want:
        raise checkact_model.Disagreement("person-points says %s, the model of head says %s" % (have, want))
    if want == ("error", "malformed_input") and got not in ("ok", "malformed_input"):
        raise checkact_model.Disagreement("the person alone is the fault of an error row, the model says %s" % got)


def _three(ctx, *, wit=False):
    """A chain of three valid primaries of ORG (or WIT_ORG): alice2, bob2, alice3."""
    c = chain.Chain(ctx.fixtures, wit=wit, ctx=ctx)
    for name in ("alice2", "bob2", "alice3"):
        c.device_add(name, AB)
    return c


def generate(ctx):
    fx, w = ctx.fixtures, ctx.writer

    def points(names):
        found = {}
        for name in names:
            point = fx.key(name, "agree").point()
            found[(point["x"], point["y"])] = point
        return [found[key] for key in sorted(found)]

    def put(name, data, anchor):
        """The guard first, then the file: a row the model of `check-act` contradicts stops generation."""
        agree(fx, data, anchor)
        w.add(name, "person-points", anchor, input=data)

    def row(name, person, devices, state="ok", *, wit=False, **override):
        put(name, person_input(fx, person, wit=wit, **override), result.line(
            {"points": points(devices), "reason": "ok", "state": state}))

    def refused(name, person, code, *, wit=False, **override):
        put(name, person_input(fx, person, wit=wit, **override), result.line(
            {"points": None, "reason": code, "state": None}))

    def malformed(name, data):
        put(name, data, inputs.error_anchor("malformed_input"))

    def fresh():
        return chain.Chain(fx, ctx=ctx)

    three = _three(ctx)
    acts = list(three.acts)
    stale, future = base.shift(NOW, -86401), base.shift(NOW, 301)

    # S1: the devices of the person that count at the tip, and none that do not
    c = fresh()
    c.device_add("alice2", AB)
    row("ppt/tip-two-devices", "alice", ("alice", "alice2"), acts=list(c.acts))
    c = fresh()
    c.device_add("alice2", AB)
    c.device_remove("alice2", BC)
    row("ppt/removed-device-excluded", "alice", ("alice",), acts=list(c.acts))
    c = fresh()
    c.member_add("dave", AB, role="member")   # a member may hold a class the policy does not list; a maintainer may not (KC-08)
    c.device_add("dave2", ("alice", "dave", "bob"), cls=CLASS_NOT_LISTED)
    row("ppt/unaccepted-class-excluded", "dave", ("dave",), acts=list(c.acts))
    row("ppt/sign-point-never", "alice", ("alice", "alice2", "alice3"), acts=acts)

    # S2: a person the fold does not list, and a listed one with no device that counts, answer the same empty set
    row("ppt/unknown-person-empty", "zoe", (), acts=acts)
    c = fresh()
    c.device_remove("bob", AC)
    row("ppt/no-counting-device-empty", "bob", (), acts=list(c.acts))

    # S3: an unresolved fork holds only what every branch holds, and a resolve ends the fork
    c = fresh()
    child(c, "alice2", AB, None)
    child(c, "alice3", AC, None)
    row("ppt/fork-device-on-every-branch", "alice", ("alice",), "fork", acts=list(c.acts))
    c = fresh()
    c.member_add("dave", AB, role="member", parent=None, ok=False, valid=True)   # dave exists on this branch only
    child(c, "bob2", AB, None)
    row("ppt/fork-added-on-one-branch-empty", "dave", (), "fork", acts=list(c.acts))
    c = fresh()
    added = c.device_add("bob2", AB)
    removal(c, "bob2", AC, added)   # one branch removes the added device, the other adds one of alice
    child(c, "alice3", AC, added)
    row("ppt/fork-removed-on-one-branch-gone", "bob", ("bob",), "fork", acts=list(c.acts))
    lifted = fresh()
    first = child(lifted, "alice2", AB, None, applied=True)
    side = child(lifted, "alice3", AB, None)
    lifted.resolve(BC, candidates=sorted((first.id, side.id)), choose=first.id, heads=[side.id], parent=None)
    row("ppt/fork-resolved-equals-tip", "alice", ("alice", "alice2"), acts=list(lifted.acts))
    # the root forks between alice2 and bob2; below alice2 a current resolve keeps bob3 and discards a removal of carol's
    # device, which therefore adds nothing: carol's point stays in the intersection
    c = fresh()
    top = child(c, "alice2", AB, None)
    child(c, "bob2", AB, None)
    kept = child(c, "bob3", AB, top)
    lost = removal(c, "carol", AB, top)
    c.resolve(AB, candidates=[kept.id, lost.id], choose=kept.id, heads=[lost.id], parent=top)
    row("ppt/fork-nested-resolve-discarded-branch", "carol", ("carol",), "fork", acts=list(c.acts))

    # S4: the view, labelled; the set is that of the pinned epoch or the stored view
    row("ppt/stale-view", "alice", ("alice", "alice2", "alice3"), "stale_view", acts=acts, synced_at=stale)
    row("ppt/view-in-future", "alice", ("alice", "alice2", "alice3"), "view_in_future", acts=acts, synced_at=future)
    row("ppt/epoch-superseded", "alice", ("alice", "alice2", "alice3"), "epoch_superseded", acts=acts, next="yes")
    forked = fresh()
    child(forked, "alice2", AB, None)
    child(forked, "bob2", BC, None)
    row("ppt/epoch-superseded-with-fork", "alice", ("alice",), "epoch_superseded", acts=list(forked.acts), next="yes")

    # S5: the pin and the fold, before any view; the code is the one `head` gives
    org = fx.org_id
    refused("ppt/pin-missing", "alice", "pin_missing", acts=acts,
            pin=inputs.probe(org, b"", owner_ok=False, reason="pin_missing"))
    refused("ppt/lineage-broken", "alice", "lineage_broken", acts=acts, lineage=[])
    refused("ppt/fold-code-refused", "alice", "genesis_unsigned", acts=acts, lineage=[{"doc": fx.org, "sigs": []}])

    # S6: the witness rules run at a view that is `ok` and not otherwise
    relay = _three(ctx, wit=True)
    refused("ppt/witness-missing", "alice", "witness_missing", wit=True, acts=list(relay.acts))
    row("ppt/witness-not-run-on-stale-view", "alice", ("alice", "alice2", "alice3"), "stale_view", wit=True,
        acts=list(relay.acts), synced_at=stale)

    # S7: `person` is required and is a member id
    data = person_input(fx, "alice", acts=acts)
    del data["person"]
    malformed("ppt/person-input-missing", data)
    malformed("ppt/person-malformed", person_input(fx, "Alice", acts=acts))
