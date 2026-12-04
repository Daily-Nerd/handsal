"""What the caller expects (VR-01, VR-02 steps 11 and 12): one typed value, never a method string.

The rules it protects:
- a verdict is judged against the request the consumer holds, a decision against the words it expects, and
  the shared steps hold no `if` on the method: the type of the value carries the difference;
- a context that holds neither type is a bug that fails loudly, never a silent default;
- a verdict value has no `action` or `subject`, and a decision value has no `request_id`, so neither can reach
  the other's formula.
"""
import types
import unittest

from handsal_check import checkact, emit, encoding, errors, expected, rules_hash, verifier

from .checkact_world import APPROVE, DECISION, Scenario, b64, check, CONTENT, RAW, REQUEST_ID

HELD = b"held bytes"


def requested():
    return expected.Requested(request_id=REQUEST_ID, recipient="alice", held_bytes=HELD)


def decided():
    return expected.Decided(consumer="notes", action="ratify ruling", subject="ruling-0001", held_bytes=HELD)


def context(value, method="local:handsal.unrelated", **act):
    """The few members of a `Ctx` the hash steps read."""
    payload = {"method": method, "performer_id": "alice", "inputs_hash": encoding.hashstr(HELD),
               "outputs_hash": encoding.hashstr(b"x")}
    body = {"action": "ratify ruling", "consumer": "notes", "subject": "ruling-0001"}
    body.update(act.pop("body", {}))
    return types.SimpleNamespace(expected=value, payload=payload,
                                 act={"body": body, "recipient": "alice", "request_id": REQUEST_ID, **act})


def refusal(step, ctx):
    try:
        step(ctx)
    except errors.Refused as err:
        return err.code
    return None


class Types(unittest.TestCase):
    def test_a_requested_value_has_no_action_or_subject(self):
        self.assertEqual(set(expected.Requested._fields), {"request_id", "recipient", "held_bytes"})

    def test_a_decided_value_has_no_request_id(self):
        self.assertEqual(set(expected.Decided._fields), {"consumer", "action", "subject", "held_bytes"})


class DecidedContext(unittest.TestCase):
    def test_a_wrong_consumer_is_consumer_mismatch_whatever_the_method_string_says(self):
        # no method in the payload names a decision: the type alone decides which rule runs
        ctx = context(decided(), body={"consumer": "archive"})
        self.assertEqual(refusal(rules_hash.request, ctx), "consumer_mismatch")

    def test_the_right_consumer_passes_and_the_performer_is_not_compared_with_a_recipient(self):
        ctx = context(decided())
        ctx.payload["performer_id"] = "anyone"
        self.assertIsNone(refusal(rules_hash.request, ctx))
        self.assertIsNone(refusal(rules_hash.identity, ctx))

    def test_the_outputs_are_the_hash_of_the_expected_action_and_subject(self):
        ctx = context(decided())
        ctx.payload["outputs_hash"] = encoding.hashstr(emit.emit_subset(
            {"action": "ratify ruling", "subject": "ruling-0001"}))
        self.assertIsNone(refusal(rules_hash.outputs, ctx))

    def test_a_body_that_says_other_words_than_the_hash_is_outputs_mismatch(self):
        ctx = context(decided(), body={"subject": "ruling-0002"})
        ctx.payload["outputs_hash"] = encoding.hashstr(emit.emit_subset(
            {"action": "ratify ruling", "subject": "ruling-0001"}))
        self.assertEqual(refusal(rules_hash.outputs, ctx), "outputs_mismatch")

    def test_the_held_bytes_are_the_ones_hashed(self):
        ctx = context(decided())
        self.assertEqual(refusal(rules_hash.inputs, ctx), None)
        ctx.payload["inputs_hash"] = encoding.hashstr(b"other")
        self.assertEqual(refusal(rules_hash.inputs, ctx), "inputs_mismatch")


class RequestedContext(unittest.TestCase):
    def test_another_request_id_or_recipient_is_request_mismatch(self):
        self.assertEqual(refusal(rules_hash.request, context(requested(), request_id="req-99999999")),
                         "request_mismatch")
        self.assertEqual(refusal(rules_hash.request, context(requested(), recipient="bob")), "request_mismatch")
        self.assertIsNone(refusal(rules_hash.request, context(requested())))

    def test_a_performer_that_is_not_the_recipient_is_identity_mismatch(self):
        ctx = context(requested())
        ctx.payload["performer_id"] = "bob"
        self.assertEqual(refusal(rules_hash.identity, ctx), "identity_mismatch")

    def test_the_outputs_name_the_verdict_of_the_payload_method(self):
        ctx = context(requested(), method=APPROVE)
        ctx.payload["outputs_hash"] = encoding.hashstr(emit.emit_subset(
            {"request_id": REQUEST_ID, "verdict": "approve"}))
        self.assertIsNone(refusal(rules_hash.outputs, ctx))
        ctx.payload["outputs_hash"] = encoding.hashstr(emit.emit_subset(
            {"request_id": REQUEST_ID, "verdict": "reject"}))
        self.assertEqual(refusal(rules_hash.outputs, ctx), "outputs_mismatch")


class NeitherType(unittest.TestCase):
    def test_a_context_with_neither_type_raises_type_error_at_every_step(self):
        for value in (None, "local:handsal.decision", object()):
            for step in (rules_hash.identity, rules_hash.request, rules_hash.inputs, rules_hash.outputs):
                with self.assertRaises(TypeError, msg=(value, step.__name__)):
                    step(context(value))

    def test_a_verifier_that_ignores_the_pinned_method_crashes_and_never_answers_ok(self):
        class Careless(verifier.Verifier):
            def verify(self, jws, keys, method):
                return "ok"

        s = Scenario()
        with self.assertRaises(TypeError):
            check(s.value(s.verdict(), expect_method="local:handsal.device.add"), vitni=Careless())


class ParseBuildsTheValue(unittest.TestCase):
    def fields(self, value):
        return checkact.parse_act_fields(value, True)

    def test_a_verdict_expectation_is_a_requested_value(self):
        s = Scenario()
        got = self.fields(s.value(s.verdict()))["expected"]
        self.assertEqual(got, expected.Requested(REQUEST_ID, "alice", RAW))

    def test_a_decision_expectation_is_a_decided_value(self):
        s = Scenario()
        got = self.fields(s.decision_value(s.decision()))["expected"]
        self.assertEqual(got, expected.Decided("notes", "ratify ruling", "ruling-0001", CONTENT))

    def test_any_other_method_expects_nothing(self):
        s = Scenario()
        self.assertIsNone(self.fields(s.value(s.verdict(), expect_method="local:handsal.device.add"))["expected"])

    def test_the_fields_the_value_replaced_are_gone_from_the_input(self):
        for name in ("action", "consumer", "decision_b64", "decision_bytes", "recipient", "request_b64",
                     "request_id", "request_bytes", "subject"):
            self.assertNotIn(name, checkact.ACT_FIELDS.split())
            self.assertNotIn(name, checkact.Input._fields)
        self.assertIn("expected", checkact.ACT_FIELDS.split())

    def test_the_malformed_checks_are_the_same_as_before(self):
        s = Scenario()
        decision = s.decision_value(s.decision())
        for edit in ({"consumer": "Notes"}, {"action": "Ratify"}, {"subject": "a"}, {"decision_b64": "!!"},
                     {"consumer": 7}):
            with self.assertRaises(errors.Malformed, msg=edit):
                self.fields({**decision, **edit})
        for key in ("consumer", "action", "subject", "decision_b64"):
            with self.assertRaises(errors.Malformed, msg=key):
                self.fields({k: v for k, v in decision.items() if k != key})
        verdict = s.value(s.verdict())
        for key in ("request_b64", "request_id", "recipient"):
            with self.assertRaises(errors.Malformed, msg=key):
                self.fields({k: v for k, v in verdict.items() if k != key})
        with self.assertRaises(errors.Malformed):
            self.fields({**verdict, "request_b64": b64(RAW) + "="})


if __name__ == "__main__":
    unittest.main()
