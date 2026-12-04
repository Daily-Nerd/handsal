"""Vectors psn/*: `check-person`, and the two other commands that refuse a person statement (ACT-15, VR-20).

Every `psn` row is a `check-person` input over a statement of the generator's own builder (`lib/person.py`), good except for the
one thing the id names. The group also writes the rows of the other components that read a person statement: the `render` rows
of RN-13 (`rnd/person*`), the `emit` row of its draft (`jcs/emit-person`) and the refusals of that draft (`sgn/person-*`). The outcome of a row is stated here and the generator's model of VR-20 must agree before the row is written,
as the render model does for `rnd/*`. Positive acts and every signature that is judged are also sent to both vitni binaries
(CF-06). `psn/prodk-person-ok` is owner-signed (CF-08): the generator never writes it.

Conformance build only: it accepts both profiles, so a statement under a production profile can be judged here; the refusal of
a fixture profile by the production build (`fixture_profile`) is an implementation test (CF-07).
"""
from lib import base, checkrows, emitrows, forge, inputs, person as pm, renderrows, result
from groups.rnd import FULL_REQUEST, LONG_CONSUMER, LONG_SUBJECT

UNKNOWN_PROFILE = base.hashstr(b"an edition no catalog entry lists")
INPUT = "malformed_input"


def _statement_id(jws):
    return base.hashstr(forge.parts(jws)[1])


def add(ctx, name, jws, value, reason, cls=None, *, signers=None, bad=None):
    """Write the `check-person` row `name`. `reason` and `cls` are the row's own statement of the answer; the model must give
    them (and the receipt id of the payload, from step 3 on) before the row is written. `signers` are the devices whose key
    vitni must accept `jws` under (a statement with a good signature), `bad=(signers, reason)` the verdict of vitni on one it
    refuses."""
    if signers:
        ctx.positive(jws, pm.METHOD, signers)
    if bad:
        who, why = bad
        ctx.negative(jws, pm.METHOD, who, why)
    got = pm.model(value)
    want = {"error": INPUT} if reason == INPUT else {
        "claim": pm.CLAIM if reason == "ok" else None, "class": cls, "not_proven": pm.NOT_PROVEN, "reason": reason,
        "receipt_id": got.get("receipt_id")}
    if got != want or (reason not in (INPUT, "jws_shape", "payload_not_canonical_subset") and
                       got["receipt_id"] != _statement_id(jws)):
        raise AssertionError("%s: the model says %r, the row says %r" % (name, got, want))
    ctx.writer.add(name, "check-person", result.line(got), input=value)


def generate(ctx):
    fx = ctx.fixtures
    alice = pm.entry(fx, "alice")
    good = pm.statement(fx, "alice")

    def row(name, jws, reason, cls=None, *, signers=None, bad=None, **over):
        add(ctx, name, jws, pm.check_input(fx, jws, **over), reason, cls, signers=signers, bad=bad)

    # the positive rows (VR-20 S1): one key, three entries of two persons with the signer second, a class the registry
    # does not list (it is the consumer's label and is echoed)
    row("psn/ok", good, "ok", pm.CLASS, signers=["alice"])
    keys = [pm.entry(fx, "bob", "other-class"), alice, pm.entry(fx, "alice2", "third-class")]
    row("psn/ok-several-keys", good, "ok", pm.CLASS, signers=["alice"], keys=keys)
    row("psn/ok-class-not-in-registry", good, "ok", "x-any", signers=["alice"], keys=[pm.entry(fx, "alice", "x-any")])

    # the edges of the time rule (VR-11 with the bounds of ACT-15): exact bounds are valid
    now = base.NOW
    skew = pm.statement(fx, "alice", ts=base.shift(now, pm.CLOCK_SKEW_S))
    row("psn/ts-future-by-skew-ok", skew, "ok", pm.CLASS, signers=["alice"])
    over_skew = pm.statement(fx, "alice", ts=base.shift(now, pm.CLOCK_SKEW_S + 1))
    row("psn/ts-future-by-skew-plus-1", over_skew, "ts_in_future", pm.CLASS, signers=["alice"])
    ts = base.shift(now, -60)
    longest = pm.statement(fx, "alice", ts=ts, expires=base.shift(ts, pm.MAX_VALIDITY_S))
    row("psn/validity-exactly-max-ok", longest, "ok", pm.CLASS, signers=["alice"])
    too_long = pm.statement(fx, "alice", ts=ts, expires=base.shift(ts, pm.MAX_VALIDITY_S + 1))
    row("psn/validity-max-plus-1", too_long, "validity_too_long", pm.CLASS, signers=["alice"])
    same = pm.statement(fx, "alice", ts=ts, expires=ts)
    row("psn/expires-equal-ts", same, "bad_expiry", pm.CLASS, signers=["alice"])
    expires = base.shift(ts, 3600)
    row("psn/one-second-left-ok", good, "ok", pm.CLASS, signers=["alice"], now=base.shift(expires, -1))
    row("psn/expired-at-now", good, "expired", pm.CLASS, signers=["alice"], now=expires)

    # the input is closed and each word has its form (VR-20)
    row("psn/org-input-malformed", good, INPUT, org=fx.org_id)
    row("psn/now-input-missing", good, INPUT, now=pm.DROP)
    row("psn/consumer-input-form-malformed", good, INPUT, consumer="Notes")
    row("psn/action-input-missing", good, INPUT, action=pm.DROP)
    row("psn/subject-input-missing", good, INPUT, subject=pm.DROP)
    row("psn/decision-input-missing", good, INPUT, decision_b64=pm.DROP)

    # the set is the closed object `{keys}` of closed entries (VR-20)
    row("psn/set-missing-malformed", good, INPUT, set=pm.DROP)
    row("psn/set-not-object-malformed", good, INPUT, set=[])
    row("psn/set-extra-key-malformed", good, INPUT, set={"keys": [alice], "x": "y"})
    row("psn/set-entry-extra-key-malformed", good, INPUT, keys=[dict(alice, kid=fx.key("alice").kid)])
    off_curve = dict(alice, sign={"x": alice["sign"]["x"], "y": alice["sign"]["x"]})
    row("psn/set-entry-bad-point-malformed", good, INPUT, keys=[off_curve])
    row("psn/set-duplicate-kid-malformed", good, INPUT, keys=[alice, alice])
    row("psn/set-class-form-malformed", good, INPUT, keys=[dict(alice, **{"class": "Apple"})])
    row("psn/empty-set-unknown-key", good, "unknown_key", signers=None, bad=([], "unknown_key"), keys=[])

    # steps 1 to 5: the form of the statement, in order (VR-20)
    row("psn/jws-shape", "not a jws", "jws_shape")
    blank = pm.statement(fx, "alice", raw_edit=lambda raw: raw.replace(b'"v":"vitni/0.2"', b'"v": "vitni/0.2"'))
    row("psn/payload-not-canonical", blank, "payload_not_canonical_subset")
    for name, other in (("psn/org-decision-schema", fx.decision()), ("psn/verdict-schema", fx.approve()),
                        ("psn/chain-act-schema", fx.device_add("alice2", ["alice", "bob"]).acts[0])):
        row(name, other, "schema")
    wrong_method = pm.statement(fx, "alice", method="local:handsal.decision")
    row("psn/method-unknown", wrong_method, "method_unknown")
    org = pm.statement(fx, "alice", statement_edit=lambda s: s.__setitem__("org", fx.org_id))
    row("psn/statement-has-org-schema", org, "schema")
    head = pm.statement(fx, "alice", statement_edit=lambda s: s.__setitem__("head", {"id": fx.org_id, "kind": "chain"}))
    row("psn/statement-has-head-schema", head, "schema")
    parent = pm.statement(fx, "alice", parent=base.hashstr(b"a parent"))
    row("psn/parent-nonnull-schema", parent, "schema")
    other_kid = pm.statement(fx, "alice", statement_edit=lambda s: s.__setitem__("kid", fx.key("bob").kid))
    row("psn/kid-differs-schema", other_kid, "schema")
    bad_profile = pm.statement(fx, "alice", body_edit=lambda b: b.__setitem__("profile", "not a hash"))
    row("psn/profile-not-hashstr-schema", bad_profile, "schema")
    extra = pm.statement(fx, "alice", body_edit=lambda b: b.__setitem__("x", "y"))
    row("psn/body-extra-key-body-schema", extra, "body_schema")
    grammar = pm.statement(fx, "alice", body_edit=lambda b: b.__setitem__("action", "Ratify ruling"))
    row("psn/action-grammar-body-schema", grammar, "body_schema")

    # step 6: the profile the statement names (VR-20): no edition lists it, or the edition it names has no person statement
    row("psn/profile-mismatch", pm.statement(fx, "alice", profile=UNKNOWN_PROFILE), "profile_mismatch")
    row("psn/profile-older-edition-mismatch", pm.statement(fx, "alice", profile=base.oldest_profile("fixture")),
        "profile_mismatch")

    # step 7: the keys of the set, by kid and by person (VR-03), and a fixture kid under a production profile (GP-18)
    row("psn/kid-not-in-set-unknown-key", good, "unknown_key", bad=(["bob"], "unknown_key"), keys=[pm.entry(fx, "bob")])
    stranger = pm.statement(fx, "alice", performer="bob")
    row("psn/performer-not-set-person-unknown-key", stranger, "unknown_key", pm.CLASS, bad=(["alice"], "unknown_key"))
    production = pm.statement(fx, "alice", profile=base.production_profile())
    row("psn/prod-profile-fixture-kid-unknown", production, "unknown_key", signers=["alice"])
    tampered = forge.tamper(good, lambda payload: payload.__setitem__("ts", base.shift(now, -61)))
    row("psn/bad-signature", tampered, "bad_signature", pm.CLASS, bad=(["alice"], "bad_signature"))
    row("psn/high-s", pm.statement(fx, "alice", high_s=True), "high_s", pm.CLASS, signers=["alice"])

    # step 9: the consumer, the bytes and the words the consumer expects (VR-18)
    row("psn/other-consumer", good, "consumer_mismatch", pm.CLASS, signers=["alice"], consumer="archive")
    row("psn/inputs-mismatch", good, "inputs_mismatch", pm.CLASS, signers=["alice"], content=b"other bytes")
    row("psn/other-action", good, "outputs_mismatch", pm.CLASS, signers=["alice"], action="forget item")
    row("psn/other-subject", good, "outputs_mismatch", pm.CLASS, signers=["alice"], subject="ruling-0002")
    other_outputs = pm.statement(fx, "alice", outputs_hash=base.hashstr(b"other words"))
    row("psn/outputs-hash-mismatch", other_outputs, "outputs_mismatch", pm.CLASS, signers=["alice"])

    # two defects: the earlier step answers (VR-20)
    bad_envelope = {"payload_edit": lambda p: p.__setitem__("status", "FAILED")}
    bad_org = {"statement_edit": lambda s: s.__setitem__("org", fx.org_id)}
    unknown = {"profile": UNKNOWN_PROFILE}
    row("psn/ord-schema-before-method", pm.statement(fx, "alice", method="local:handsal.decision", **bad_envelope),
        "schema")
    row("psn/ord-method-before-statement", pm.statement(fx, "alice", method="local:handsal.decision", **bad_org),
        "method_unknown")
    row("psn/ord-statement-before-profile", pm.statement(fx, "alice", **bad_org, **unknown), "schema")
    row("psn/ord-profile-before-signature",
        forge.tamper(pm.statement(fx, "alice", **unknown), lambda p: p.__setitem__("ts", base.shift(now, -61))),
        "profile_mismatch")
    row("psn/ord-signature-before-consumer", tampered, "bad_signature", pm.CLASS, bad=(["alice"], "bad_signature"),
        consumer="archive")
    row("psn/ord-consumer-before-inputs", good, "consumer_mismatch", pm.CLASS, signers=["alice"], consumer="archive",
        content=b"other bytes")
    row("psn/ord-outputs-before-time", good, "outputs_mismatch", pm.CLASS, signers=["alice"], action="forget item",
        now=expires)

    # the other commands refuse a person statement at their envelope step (ACT-15)
    checkrows.row(ctx, "psn/check-act-refuses-person-schema", good, "schema", method=inputs.DECISION)
    checkrows.recheck_row(ctx, "psn/recheck-act-refuses-person-schema", good, "schema", method=inputs.DECISION)

    generate_render(ctx)
    generate_emit(ctx)


def _render(ctx, name, *, content=base.DECISION_BODY, attached=None, error=None, **kwargs):
    """A `render` row over a person statement (RN-13): the content is attached unless `attached` says other bytes, which
    the statement does not bind."""
    fx = ctx.fixtures
    jws = pm.statement(fx, "alice", content=content, **kwargs)
    renderrows.pos(ctx, jws)
    attachments = {"decision_b64": fx.request_b64(content if attached is None else attached)}
    return renderrows.add(ctx, name, renderrows.render_input(jws, attachments), error)


def generate_render(ctx):
    _render(ctx, "rnd/person")
    _render(ctx, "rnd/person-empty", content=b"")
    # RN-03: the longest consumer, action and subject and the largest block, line 1 is exactly 80 bytes
    _render(ctx, "rnd/prompt-line-max-person", content=FULL_REQUEST, consumer=LONG_CONSUMER,
            action=base.DECISION_ACTION_24, subject=LONG_SUBJECT)
    _render(ctx, "rnd/person-has-org-refused", statement_edit=lambda s: s.__setitem__("org", ctx.fixtures.org_id),
            error="schema")
    _render(ctx, "rnd/person-other-method-unknown", method="local:handsal.decision", error="method_unknown")
    _render(ctx, "rnd/person-decision-attachment-mismatch", attached=b"another content", error="attachment_mismatch")


def generate_emit(ctx):
    """`jcs/emit-person` and the three refusals of the person draft (SG-04): its `fixed` has five members, the profile among
    them; the draft is closed, its body holds no `profile`, and `expires_in_s` stops at the bound of the edition."""
    fx = ctx.fixtures
    inp, jws = emitrows.person_input(fx)
    emitrows.ok(ctx, "jcs/emit-person", inp, jws)
    inp, _jws = emitrows.person_input(fx)
    inp["draft"]["org"] = fx.org_id
    emitrows.refused(ctx, "sgn/person-draft-org-refused", inp, "schema_refused")
    inp, _jws = emitrows.person_input(fx)
    inp["draft"]["body"]["profile"] = fx.profile
    emitrows.refused(ctx, "sgn/person-draft-profile-refused", inp, "schema_refused")
    inp, _jws = emitrows.person_input(fx)
    inp["draft"]["expires_in_s"] = str(pm.MAX_VALIDITY_S + 1)
    emitrows.refused(ctx, "sgn/person-expires-over-max-refused", inp, "schema_refused")
