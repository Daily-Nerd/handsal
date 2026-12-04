"""`check-person` (VR-20): the input, the set and the ordered pipeline of one person statement (ACT-15).

There is no pin, no lineage, no fold and no store. The consumer gives the set of keys it trusts for its people, and a statement
is judged against that set and against the rules of the edition it names. The steps, first failure wins:

  1  `jws.parse`                                         `jws_shape`
  2  `envelope.parse_payload`                            `payload_not_canonical_subset`, `payload_too_large`
  3  `envelope.check_envelope(payload, personform.EXT_KEY)`   `schema`: an act, a verdict and a chain act land here
  4  the method                                          `method_unknown`   (`personform.check_form`)
  5  the statement object, then its body                 `schema`, `body_schema`   (`personform.check_form`)
  6  the profile the body names                          `profile_mismatch`, `fixture_profile`, `profile_mismatch`
                                                         (an edition that defines no `person_statement`)
  7  vitni `verify` over the set                         `unknown_key`, `bad_signature`, `context_mismatch`, ...
  8  `rules.low_s`                                       `high_s`
  9  `rules_hash.request`, `inputs`, `outputs`           `consumer_mismatch`, `inputs_mismatch`, `outputs_mismatch`
  10 `rules_time.check_time` with the edition's bounds   `ts_in_future`, `bad_expiry`, `validity_too_long`, `expired`
  11 `ok`

Steps 8 to 10 are the ones `check-act` runs, called with the value they read; none of them knows which scope it serves.
`receipt_id` is null for steps 1 and 2 and the id of the payload from step 3 on. `class` is null up to step 6 and from step 7 on
the label of the set entry whose kid is the header kid, else null. `claim` is `person_decision` exactly when the reason is `ok`.
The output never has `valid` or `rechecked`, and `not_proven` is always the same four words: what `ok` leaves to the consumer.

`now` is an input of the conformance build only (CF-08): in the production build `parse_input` refuses it and `production.fill`
puts the clock's answer into the input before the pure core runs, once, so this module reads no clock and nothing else.
"""
from collections import namedtuple

from . import (checkact, devicekey, encoding, envelope, errors, jws, personform, pipeline, rules, rules_hash, rules_time,
               schema, verifier)

CLAIM = "person_decision"
NOT_PROVEN = ("class", "enrollment", "replay", "revocation")   # byte order (VR-20)
INPUT_KEYS = frozenset(("action", "consumer", "decision_b64", "jws", "set", "subject"))
ENTRY_KEYS = frozenset(("class", "person", "sign"))

Entry = namedtuple("Entry", "kid cls person sign")   # a key of the set: its kid is derived, never written (ACT-11)
Input = namedtuple("Input", "expected entries jws now")
Held = namedtuple("Held", "expected payload act signature")   # what the shared steps read of a statement (`ctx` there)


def _malformed():
    return errors.Malformed()


def _entry(item):
    """The `Entry` of one member of `set.keys`: closed `{class, person, sign}`, each in its form. Raises Malformed."""
    if type(item) is not dict or set(item) != ENTRY_KEYS:
        raise _malformed()
    if not (schema.is_class_id(item["class"]) and schema.is_member_id(item["person"])
            and devicekey.point_ok(item["sign"])):
        raise _malformed()
    sign = item["sign"]
    return Entry(encoding.thumbprint(sign["x"], sign["y"]), item["class"], item["person"], sign)


def parse_set(value):
    """The entries of the set `{"keys": [...]}`, in order, or raise Malformed. A kid that two entries share is Malformed:
    one key is one entry. An empty list is a valid set, and every statement is then `unknown_key`."""
    if type(value) is not dict or set(value) != {"keys"} or type(value["keys"]) is not list:
        raise _malformed()
    entries = tuple(_entry(item) for item in value["keys"])
    if len({entry.kid for entry in entries}) != len(entries):
        raise _malformed()
    return entries


def parse_input(value, conformance_build=True):
    """The `Input` of the command JSON `value` (VR-20), or raise Malformed. The input is closed: any key but its own, `org`,
    `pin` and `expect_method` included, is Malformed, and `now` is required in the conformance build and refused in production."""
    if type(value) is not dict:
        raise _malformed()
    if set(value) != INPUT_KEYS | ({"now"} if conformance_build else frozenset()):
        raise _malformed()
    if type(value["jws"]) is not str:
        raise _malformed()
    now = None
    if conformance_build:
        now = value["now"]
        if type(now) is not str or not schema.is_time(now):
            raise _malformed()
    return Input(checkact.decided(value), parse_set(value["set"]), value["jws"], now)


def _kept(entries, profile):
    """The entries that count under `profile` (GP-18): under a production profile, a key the named edition lists as a fixture
    kid counts for nothing, as it counts for nothing in a fold. Under a fixture profile every entry is kept."""
    return [entry for entry in entries if profile.fixture or not profile.version.is_fixture_kid(entry.kid)]


def _keys_map(entries):
    """The vitni keys map of VR-03: `{person: {kid: key}}`, every key active."""
    keys = {}
    for entry in entries:
        keys.setdefault(entry.person, {})[entry.kid] = verifier.key_entry(entry.sign, "active")
    return keys


def judge(inp, profile_set, allow_fixture, vitni):
    """The `pipeline.Verdict` for `inp`: the first failing step, or `ok`. `vitni` is the memo of the call (CF-05)."""
    try:
        parsed = jws.parse(inp.jws)
        payload = envelope.parse_payload(parsed.payload)
    except errors.Refused as err:
        return pipeline.Verdict(err.code, None, None)
    receipt = envelope.receipt_id(parsed.payload)
    try:
        envelope.check_envelope(payload, personform.EXT_KEY)
        statement = personform.check_form(payload, parsed.kid)
        profile = profile_set.check_document(statement["body"]["profile"], None, allow_fixture)
        bounds = profile.version.reg.person_statement()
        if bounds is None:   # the edition the statement names defines no person statement (GP-22)
            raise errors.Refused("profile_mismatch")
    except errors.Refused as err:
        return pipeline.Verdict(err.code, receipt, None)
    kept = _kept(inp.entries, profile)
    cls = next((entry.cls for entry in kept if entry.kid == parsed.kid), None)
    held = Held(inp.expected, payload, statement, parsed.signature)
    try:
        reason = verifier.classify(vitni.verify(inp.jws, _keys_map(kept), personform.METHOD))
        if reason != "ok":
            raise errors.Refused(reason)
        rules.low_s(held)
        rules_hash.request(held)
        rules_hash.inputs(held)
        rules_hash.outputs(held)
        rules_time.check_time(inp.now, payload["ts"], statement["expires"], rules_time.TimeBounds(*bounds))
    except errors.Refused as err:
        return pipeline.Verdict(err.code, receipt, cls)
    except verifier.VerifierUnavailable:
        return pipeline.Verdict("verifier_unavailable", receipt, cls)
    return pipeline.Verdict("ok", receipt, cls)


def run(inp, profile_set, allow_fixture, vitni):
    """The result of `check-person` for `inp`: the five keys of VR-20."""
    got = judge(inp, profile_set, allow_fixture, vitni)
    return {"claim": CLAIM if got.reason == "ok" else None, "class": got.cls, "not_proven": list(NOT_PROVEN),
            "reason": got.reason, "receipt_id": got.receipt}
