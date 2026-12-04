"""Identity, the consumer, `inputs_hash` and `outputs_hash` (VR-05, VR-06, VR-07, VR-18): VR-02 steps 11 and 12.

Every step asks `ctx.expected` (`expected.Requested` for a verdict, `expected.Decided` for a decision) and
compares no method string. `identity`: a verdict's `performer_id` is its `recipient`. `request`: a verdict's
`request_id` and `recipient` are the ones the consumer expects (`request_mismatch`), and a decision's `consumer`
is the consumer the verifier is (`consumer_mismatch`). `inputs`: the raw bytes (never re-canonicalized) hash to
`inputs_hash`. `outputs`: a verdict's `outputs_hash` is the hash of the canonical object
`{"request_id": R, "verdict": V}`, a decision's the hash of `{"action": A, "subject": S}` of the words the
CALLER expects, and its body says the same words (VR-18): no consumer compares them again.

VR-07 is the single owner of `outputs_hash`. A mismatch is `outputs_mismatch` for both.
"""
from . import encoding, errors, expected


def identity(ctx):
    """Step 11: for a verdict, `performer_id` equals `recipient` (`identity_mismatch`)."""
    expected.require(ctx.expected).identity(ctx.payload, ctx.act)


def request(ctx):
    """Step 12 (a): what the act names equals what the consumer expects. A verdict: its `request_id` and
    `recipient` (`request_mismatch`). A decision: its `consumer` (`consumer_mismatch`, VR-18)."""
    expected.require(ctx.expected).request(ctx.act)


def inputs(ctx):
    """Step 12 (b): the bytes the consumer holds hash to `inputs_hash` (`inputs_mismatch`)."""
    if encoding.hashstr(expected.require(ctx.expected).held_bytes) != ctx.payload["inputs_hash"]:
        raise errors.Refused("inputs_mismatch")


def outputs(ctx):
    """Step 12 (c): `outputs_hash` is what ACT-09 derives: for a verdict from the verdict and the request
    id, for a decision from the caller's expected `action` and `subject`, which the act's body must also say."""
    want = expected.require(ctx.expected)
    if want.outputs_hash(ctx.payload, ctx.act) != ctx.payload["outputs_hash"]:
        raise errors.Refused("outputs_mismatch")
    if not want.words_match(ctx.act):
        raise errors.Refused("outputs_mismatch")   # the hash is the caller's words, the body must say them too
