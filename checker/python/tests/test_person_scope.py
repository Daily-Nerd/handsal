"""Scope exclusion both ways (ACT-15, VR-20 step 3): no payload of any committed vector is accepted by both commands.

A statement of one person and an act of an organization differ in the one `ext` key their envelope check reads, so each
command refuses the other's payload at its envelope step with `schema`. This test holds the whole corpus to that: every payload
a vector carries passes the envelope check of at most one scope, every `check-act` and `recheck-act` positive is `schema`
under `check-person`, and every `check-person` positive is `schema` under the act envelope check.
"""
import json
import re
import unittest
from pathlib import Path

from handsal_check import encoding, envelope, errors, person, personform, profiles
from . import person_builder as pb
from .act_builder import memo
from .profile_sets import fixture_of

ROOT = Path(__file__).resolve().parents[3]
VECTORS = ROOT / "conformance" / "vectors"
PROFILES = profiles.load()
JWS = re.compile(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
ACT_POSITIVES = ("check-act", "recheck-act")


def strings(value):
    """Every string of a JSON value, keys excluded."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)


def payload_of(text):
    """The payload object of a compact JWS text that holds a canonical one, else None."""
    if not JWS.fullmatch(text):
        return None
    try:
        raw = encoding.b64u_decode(text.split(".")[1])
        return envelope.parse_payload(raw)
    except (ValueError, errors.Refused):
        return None


def accepts(payload, ext_key):
    try:
        envelope.check_envelope(payload, ext_key)
    except errors.Refused:
        return False
    return True


def vectors():
    for path in sorted(VECTORS.glob("*.json")):
        yield json.loads(path.read_text(encoding="utf-8"))


def positive(doc):
    anchor = json.loads(doc["anchor"])
    return anchor.get("reason") == "ok" or anchor.get("claim") == "person_decision" or anchor.get("rechecked") is True


class Corpus(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = list(vectors())

    def test_no_committed_payload_is_accepted_by_both_commands(self):   # ACT-15, VR-20 S10
        seen = 0
        for doc in self.docs:
            for text in strings(doc.get("input")):
                payload = payload_of(text)
                if payload is None:
                    continue
                seen += 1
                with self.subTest(vector=doc["name"]):
                    self.assertFalse(accepts(payload, envelope.EXT_KEY) and accepts(payload, personform.EXT_KEY))
        self.assertGreater(seen, 1000)   # the property reads the corpus: a path that finds nothing is not a pass

    def test_every_check_act_positive_is_schema_under_check_person(self):
        seen = 0
        for doc in self.docs:
            if doc["command"] not in ACT_POSITIVES or not positive(doc):
                continue
            seen += 1
            value = pb.check_input(doc["input"]["jws"])
            with self.subTest(vector=doc["name"]):
                got = person.run(person.parse_input(value), PROFILES, True, memo())
                self.assertEqual((got["reason"], got["claim"]), ("schema", None))
        self.assertGreater(seen, 10)

    def test_every_check_person_positive_is_schema_under_the_act_envelope(self):
        seen = 0
        for doc in self.docs:
            if doc["command"] != "check-person" or not positive(doc):
                continue
            seen += 1
            payload = payload_of(doc["input"]["jws"])
            with self.subTest(vector=doc["name"]):
                self.assertTrue(accepts(payload, personform.EXT_KEY))
                self.assertFalse(accepts(payload, envelope.EXT_KEY))
        self.assertGreater(seen, 5)   # the six positive rows of the group; a property over none is not a pass

    def test_the_form_of_a_built_statement_is_accepted_by_one_scope_only(self):
        payload = payload_of(pb.statement("alice", fixture_of(PROFILES)).jws)
        self.assertTrue(accepts(payload, personform.EXT_KEY))
        self.assertFalse(accepts(payload, envelope.EXT_KEY))


if __name__ == "__main__":
    unittest.main()
