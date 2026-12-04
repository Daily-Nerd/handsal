"""What the caller expects of a human act (VR-01, VR-02 steps 11 and 12), as one typed value.

A verdict is judged against the request the consumer holds, a decision against the words and bytes the consumer
expects. The two values are separate types, each owning the four questions the shared steps ask (`identity`,
`request`, `outputs_hash`, `words_match`) and holding `held_bytes`, so no step compares a method string: the type
of `ctx.expected` is the difference. A `Requested` has no `action` or `subject` to hash, a `Decided` has no
`request_id`, so neither value can reach the other's formula.
"""
from collections import namedtuple

from . import emit, encoding, errors, human


class Requested(namedtuple("Requested", "request_id recipient held_bytes")):
    """What the consumer expects of a verdict: the request id and recipient it asked, and the request bytes."""

    def identity(self, payload, act):
        """A verdict's `performer_id` is the act's `recipient` (`identity_mismatch`)."""
        if payload["performer_id"] != act["recipient"]:
            raise errors.Refused("identity_mismatch")

    def request(self, act):
        """The act names the request and the recipient the consumer expects (`request_mismatch`)."""
        if act["request_id"] != self.request_id or act["recipient"] != self.recipient:
            raise errors.Refused("request_mismatch")

    def outputs_hash(self, payload, act):
        """The hash of `{"request_id": R, "verdict": V}`; V is read out of the payload method (ACT-09)."""
        return encoding.hashstr(emit.emit_subset(
            {"request_id": act["request_id"], "verdict": human.verdict_name(payload["method"])}))

    def words_match(self, act):
        """A verdict says no words besides its request id, which `request` already compared."""
        return True


class Decided(namedtuple("Decided", "consumer action subject held_bytes")):
    """What the consumer expects of a decision: who it is, the words it expects and the decided bytes."""

    def identity(self, payload, act):
        """Nothing to compare: ACT-13 enforces a decision's performer through the vitni keys map."""

    def request(self, act):
        """The decision's `consumer` is the consumer the verifier is (`consumer_mismatch`, VR-18)."""
        if act["body"]["consumer"] != self.consumer:
            raise errors.Refused("consumer_mismatch")

    def outputs_hash(self, payload, act):
        """The hash of `{"action": A, "subject": S}` of the words the CALLER expects."""
        return encoding.hashstr(emit.emit_subset({"action": self.action, "subject": self.subject}))

    def words_match(self, act):
        """The body says the same words the caller expects (VR-18)."""
        return (act["body"]["action"], act["body"]["subject"]) == (self.action, self.subject)


def require(value):
    """`value` when it is one of the two types. Anything else is a bug and fails loudly: it is reachable only
    if the verifier ignored the method pinned at step 9, which would otherwise be silently judged by a default."""
    if not isinstance(value, (Requested, Decided)):
        raise TypeError("the context expects neither a verdict nor a decision: %r" % (value,))
    return value
