"""Vectors plc/*: where an id stands in the pinned view, and under which view (CF-18, CF-03, VR-12, VR-19).

Every row is a conformance `place` input `{acts, id, lineage, next, now, org, pin, synced_at, tip_statement}` (the `head`
input and an `id`) and its answer `{"epoch":E,"place":P,"reason":"ok","state":S}`, or `{"epoch":null,"place":null,
"reason":R,"state":null}` for a refusal, or `{"error":"malformed_input"}`. The common world is ORG at the pinned epoch with
a chain of three valid primaries (alice2, bob2, alice3), `synced_at` = NOW, `next` `"no"`, mode `none` and `tip_statement`
null; a row changes the one thing its name says.

P is stated here from the bag the row builds: `chain` for a position of the accepted chain (position 0 included, up to the
fork parent at a fork), `earlier_epoch` for the path from the root of an earlier epoch to the head of the change that follows
it, `off_chain` for any other node of the last epoch's tree, `unknown` for anything else. E is the hash of the document that
opens the epoch the id is in (the org id for the first), null exactly where P is `unknown`. S is the first view condition
`head` would answer, `ok` if none.

The head rule of VR-12 is held by the whole-set guard of SH6: before a row is written, the generator's own model of
`check-act` (`lib/checkact_model.py`) is asked about the input minus `id`, and the state and the reason of the row must be the
ones the model's answer gives, and P is `chain` exactly where the id is a position of the model's accepted chain (`agree`
below). A row the model contradicts stops generation, so the equality of VR-12 and `place` cannot drift between the rows and
the spec.

Reused, not copied: the three-primary chain, the lifted fork, the two epochs and the relay rows of `hed`; the fork helpers of
`frk`; the nested resolve of `ppt`.
"""
import json

from lib import base, chain, checkact_model, epochs, inputs, result
from lib.changes import E0, add, record_sigs
from lib.forks import AB, AC, BC, child

NOW = base.NOW
VIEW = ("epoch_superseded", "fork", "view_in_future", "stale_view")   # the states `head` has codes for (VR-19 step 5)


def place_input(fx, node_id, *, wit=False, **override):
    """The conformance `place` input: the `head` input and `id`."""
    return dict(inputs.head_input(fx, wit=wit, **override), id=node_id)


def agree(fx, inp, anchor):
    """The guard for one `place` vector: raise `checkact_model.Disagreement` unless the model of `check-act` agrees with
    `anchor`.

    The model is asked about the input without `id`: a decision signed at the root of the last epoch passes steps 6 and 14
    exactly where `head` answers a head. So `ok` is state `ok` and reason `ok`, a view code is the state with reason `ok`,
    any other code is the reason with epoch, place and state null (a refusal), and an `id` that is no hash string is the error
    line whatever the rest says. Where the answer is a place, `chain` holds exactly for an id that is a position of the
    model's accepted chain (up to the fork parent at a fork), and `epoch` is null exactly for `unknown`."""
    node_id = inp.get("id")
    rest = {k: v for k, v in inp.items() if k != "id"}
    got = checkact_model.run(fx, rest, checkact_model.decision(fx, rest, checkact_model.root(fx, rest)))
    if not (isinstance(node_id, str) and base.is_hashstr(node_id)) or got == "malformed_input":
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
        if (out["place"] is None) != (out["state"] is None) or (out["place"] is None and out["epoch"] is not None):
            raise checkact_model.Disagreement("epoch, place and state are null together, on a refusal only: %s" % anchor)
        if (out["state"] is None) == (out["reason"] == "ok"):
            raise checkact_model.Disagreement("a refusal has a code and no state, an answer has `ok`: %s" % anchor)
        if out["state"] is not None:
            if out["place"] not in ("chain", "earlier_epoch", "off_chain", "unknown"):
                raise checkact_model.Disagreement("not a place: %s" % anchor)
            if (out["epoch"] is None) != (out["place"] == "unknown"):
                raise checkact_model.Disagreement("the epoch is null exactly where the place is unknown: %s" % anchor)
            positions = checkact_model.chain_positions(fx, rest)
            if positions is None:
                raise checkact_model.Disagreement("the model has no accepted chain for an answered place: %s" % anchor)
            if (out["place"] == "chain") != (node_id in positions):
                raise checkact_model.Disagreement("place %s for an id that is%s a position of the accepted chain: %s"
                                                  % (out["place"], "" if node_id in positions else " not", anchor))
    if have != want:
        raise checkact_model.Disagreement("place says %s, the model of head says %s" % (have, want))
    if want == ("error", "malformed_input") and got not in ("ok", "malformed_input"):
        raise checkact_model.Disagreement("the id alone is the fault of an error row, the model says %s" % got)


def _three(ctx, *, wit=False):
    """A chain of three valid primaries of ORG (or WIT_ORG): alice2, bob2, alice3."""
    c = chain.Chain(ctx.fixtures, wit=wit, ctx=ctx)
    built = [c.device_add(name, AB) for name in ("alice2", "bob2", "alice3")]
    return c, built


def generate(ctx):
    fx, w = ctx.fixtures, ctx.writer
    org = fx.org_id

    def put(name, data, anchor):
        """The guard first, then the file: a row the model of `check-act` contradicts stops generation."""
        agree(fx, data, anchor)
        w.add(name, "place", anchor, input=data)

    def row(name, node_id, place, epoch, state="ok", *, wit=False, **override):
        put(name, place_input(fx, node_id, wit=wit, **override),
            result.line({"epoch": epoch, "place": place, "reason": "ok", "state": state}))

    def refused(name, node_id, code, *, wit=False, **override):
        put(name, place_input(fx, node_id, wit=wit, **override),
            result.line({"epoch": None, "place": None, "reason": code, "state": None}))

    def malformed(name, data):
        put(name, data, inputs.error_anchor("malformed_input"))

    def fresh():
        return chain.Chain(fx, ctx=ctx)

    three, built = _three(ctx)
    acts = list(three.acts)
    tip = built[-1].id
    stale, future = base.shift(NOW, -86401), base.shift(NOW, 301)
    stranger = base.hashstr(b"an id that no document and no act of any row has")

    # S1: the accepted chain, position 0 included
    row("plc/chain-tip", tip, "chain", org, acts=acts)
    row("plc/chain-middle", built[1].id, "chain", org, acts=acts)
    row("plc/chain-position-zero", org, "chain", org)

    # S2: two epochs and a pin at the last. Epoch 0 holds the root, p, q (the head H of the change that follows), r below H
    # and x beside p (a fork the change closes); epoch 1 holds its root (the change document) and n
    e0 = E0(ctx, [add("alice2"), add("bob2")])
    p, q = e0.built[1], e0.built[2]
    r = e0.c.device_add("alice3", AB)
    x = child(e0.c, "carol2", AC, None)
    doc = e0.change(2, carry=("alice", "bob"), new=("grace",))
    lineage = epochs.lineage_with(e0.lineage, doc, epochs.sign_change(fx, doc))
    record_sigs(ctx, lineage[1]["sigs"])
    c1 = chain.Chain(fx, doc=doc, lineage=lineage, ctx=ctx)
    n = c1.device_add("alice4", AB)
    two = dict(acts=e0.c.acts + c1.acts, lineage=lineage, pin=inputs.probe_for(lineage))
    last = inputs.doc_id(doc)
    row("plc/earlier-epoch-root", org, "earlier_epoch", org, **two)
    row("plc/earlier-epoch-on-path", p.id, "earlier_epoch", org, **two)
    row("plc/earlier-epoch-h", q.id, "earlier_epoch", org, **two)
    row("plc/two-epochs-last-epoch-id", n.id, "chain", last, **two)

    # S3: a node of the earlier epoch off the path to H (below it, beside it) is unknown though the input holds it, and so is an
    # id no node has, and the hash of a document that is not in the lineage
    row("plc/earlier-epoch-off-path-unknown", r.id, "unknown", None, **two)
    row("plc/unknown-id", stranger, "unknown", None, acts=acts)
    other = e0.change(1, carry=("alice", "bob"), new=("grace",))   # a change of the same epoch at p: no document of this lineage
    row("plc/unknown-hash-of-another-document", inputs.doc_id(other), "unknown", None, **two)
    assert x.id != r.id   # both are held by `two`: one is below H, the other beside the path

    # S4: a branch a current resolve discarded is off_chain with state ok, at any depth; a fork is no refusal
    c = fresh()
    first = child(c, "alice2", AB, None, applied=True)
    side = child(c, "alice3", AB, None)
    c.resolve(BC, candidates=sorted((first.id, side.id)), choose=first.id, heads=[side.id], parent=None)
    row("plc/off-chain-resolve-discarded", side.id, "off_chain", org, acts=list(c.acts))
    c = fresh()
    top = child(c, "alice2", AB, None, applied=True)
    kept = child(c, "bob2", AB, top, applied=True)
    lost = child(c, "bob3", AB, top)
    deep = child(c, "alice3", AB, lost)
    c.resolve(AB, candidates=sorted((kept.id, lost.id)), choose=kept.id, heads=[deep.id], parent=top)
    row("plc/off-chain-nested-resolve-discarded", deep.id, "off_chain", org, acts=list(c.acts))
    c = fresh()
    a = child(c, "alice2", AB, None)
    b = child(c, "bob2", BC, None)
    below = child(c, "alice3", AB, a)
    forked = list(c.acts)
    row("plc/fork-parent-chain", org, "chain", org, "fork", acts=forked)
    row("plc/fork-candidate-off-chain", a.id, "off_chain", org, "fork", acts=forked)
    row("plc/fork-below-candidate-off-chain", below.id, "off_chain", org, "fork", acts=forked)

    # S5: the state is the first condition of the head order; the place is that of the pinned epoch
    row("plc/stale-view", tip, "chain", org, "stale_view", acts=acts, synced_at=stale)
    row("plc/view-in-future", tip, "chain", org, "view_in_future", acts=acts, synced_at=future)
    row("plc/epoch-superseded", tip, "chain", org, "epoch_superseded", acts=acts, next="yes")
    row("plc/epoch-superseded-with-fork", org, "chain", org, "epoch_superseded", acts=forked, next="yes")
    row("plc/fork-before-stale-view", org, "chain", org, "fork", acts=forked, synced_at=stale)

    # S6: the pin and the fold, before any view; the code is the one `head` gives
    refused("plc/pin-missing", tip, "pin_missing", acts=acts,
            pin=inputs.probe(org, b"", owner_ok=False, reason="pin_missing"))
    refused("plc/lineage-broken", tip, "lineage_broken", acts=acts, lineage=[])
    refused("plc/fold-code-refused", tip, "genesis_unsigned", acts=acts, lineage=[{"doc": fx.org, "sigs": []}])

    # S7: the witness rules run at a view that is `ok` and not otherwise
    relay, relay_built = _three(ctx, wit=True)
    wit_org = fx.wit_org_id
    refused("plc/witness-missing", wit_org, "witness_missing", wit=True, acts=list(relay.acts))
    row("plc/witness-not-run-on-stale-view", wit_org, "chain", wit_org, "stale_view", wit=True, acts=list(relay.acts),
        synced_at=stale)

    # S8: `id` is required and is a hash string
    data = place_input(fx, tip, acts=acts)
    del data["id"]
    malformed("plc/id-input-missing", data)
    malformed("plc/id-malformed", place_input(fx, "not a hash string", acts=acts))
