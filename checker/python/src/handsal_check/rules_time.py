"""Time rules and view rules (VR-11, VR-12) and the witness step (WT-04, WT-05): VR-02 steps 13 and 14.

All values come from the policy of the current epoch (`freshness`). `now` is the verifier's clock and
`synced_at` the time the consumer last folded its bag. Exactly on a bound is valid in every rule.

time:  `ts_in_future` (ts later than now + clock_skew_s), `bad_expiry` (expires not after ts),
       `validity_too_long` (expires - ts above max_validity_s), `expired` (now >= expires).
view:  `epoch_superseded` first (`next` is "yes": the store holds a valid successor of the pin, whatever the age
       of the view), then `view_in_future` (synced_at later than now + clock_skew_s), `stale_view` (now - synced_at
       above max_view_age_s, or the act's head is not a position of the accepted chain: one rule for a verifier
       that is behind, another branch, another epoch and junk). A head older than the tip is valid.
witness: `witness.check` after the view rules, in every mode: in mode `relay` the view rules still
       run (WT-07).
"""
from collections import namedtuple

from . import errors, schema, tree
from .witness import Context, check as check_statement


def _refuse(code):
    return errors.Refused(code)


class TimeBounds(namedtuple("TimeBounds", "clock_skew_s max_validity_s")):
    """The two numbers the time rule reads, in seconds. The caller says where they come from: an epoch's policy
    for `check-act` (`of_freshness`)."""

    @classmethod
    def of_freshness(cls, freshness):
        """The bounds of a policy's `freshness` (its values are decimal strings)."""
        return cls(int(freshness["clock_skew_s"]), int(freshness["max_validity_s"]))


def check_time(now, ts, expires, bounds):
    """The four checks of VR-11 over the times `now`, `ts` and `expires` and the `bounds`, in order: `ts_in_future`
    (ts later than now + clock_skew_s), `bad_expiry` (expires not after ts), `validity_too_long` (expires - ts above
    max_validity_s), `expired` (now >= expires). Exactly on a bound is valid."""
    now, ts, expires = schema.seconds(now), schema.seconds(ts), schema.seconds(expires)
    if ts > now + bounds.clock_skew_s:
        raise _refuse("ts_in_future")
    if expires <= ts:
        raise _refuse("bad_expiry")
    if expires - ts > bounds.max_validity_s:
        raise _refuse("validity_too_long")
    if now >= expires:
        raise _refuse("expired")


def time(ctx):
    """Step 13."""
    check_time(ctx.inp.now, ctx.payload["ts"], ctx.act["expires"],
               TimeBounds.of_freshness(ctx.epoch.policy["freshness"]))


def fresh_view(epoch, now, synced_at, next_):
    """The view rules of VR-12 that need no act, shared by `check-act` step 14 and `act_free_view`, in order:
    `epoch_superseded` when `next_` is "yes", then `view_in_future` and `stale_view` for the view synced at
    `synced_at` against the epoch's `freshness` and the clock `now`."""
    if next_ == "yes":
        raise _refuse("epoch_superseded")
    freshness = epoch.policy["freshness"]
    now, synced = schema.seconds(now), schema.seconds(synced_at)
    if synced > now + int(freshness["clock_skew_s"]):
        raise _refuse("view_in_future")
    if now - synced > int(freshness["max_view_age_s"]):
        raise _refuse("stale_view")


def tip_witness(epoch, pin, node, inp, vitni):
    """The witness of the epoch's mode (WT-04, WT-05, WT-10) for the statement `inp.tip_statement` against the position
    `node` of the accepted chain, with no view rule before it. `inp` holds `now` and `tip_statement`. The commands
    that answer the view as a label (`person-points`) run it only where the view is fresh; `act_free_view` runs it
    after `fresh_view`."""
    check_statement(inp.tip_statement, Context(epoch, pin.org, pin.genesis, inp.now, tree.positions(node)), vitni)


def act_free_view(epoch, pin, node, inp, vitni):
    """The view of the state at `node` when no act is judged: `fresh_view`, then `tip_witness` (WT-04, WT-05,
    WT-10). The one owner of that order (WT-07) for the callers that hold no act, `enrolled` step 6 and `head`
    step 5. `inp` holds `now`, `synced_at`, `next` and `tip_statement`. `check-act` step 14 keeps its own steps
    (`view`, `witness`), because the act's head sits between the age and the witness there."""
    fresh_view(epoch, inp.now, inp.synced_at, inp.next)
    tip_witness(epoch, pin, node, inp, vitni)


def view(ctx):
    """Step 14, the view rules: the age, then the act's head must be a position of the accepted chain."""
    fresh_view(ctx.epoch, ctx.inp.now, ctx.inp.synced_at, ctx.inp.next)
    if ctx.act["head"]["id"] not in ctx.positions:
        raise _refuse("stale_view")


def witness(ctx):
    """Step 14, the witness rules."""
    check_statement(ctx.inp.tip_statement,
                    Context(ctx.epoch, ctx.pin.org, ctx.pin.genesis, ctx.inp.now, ctx.positions), ctx.vitni)
