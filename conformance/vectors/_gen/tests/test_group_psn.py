"""Vectors psn/* (ACT-15, VR-20): the rows are the ones the spec names, each anchor is authored by the generator's model and pinned
here against literals, and the model is independent of the checker. The person rows of rnd, jcs and sgn are read in the tests of
those groups.
"""
import json
import re
import unittest
from pathlib import Path

import generate
from lib import base, person as pm
from tests import catalog

GEN = Path(generate.HERE)
REPO = Path(generate.CONFORMANCE).parent
NOT_PROVEN = ["class", "enrollment", "replay", "revocation"]
MALFORMED = "malformed_input"

# psn/* by the reason (or error) each row states, from VR-20 (S1 to S8)
CHECK_PERSON = {
    "ok": ("psn/ok", "psn/ok-several-keys", "psn/ok-class-not-in-registry", "psn/ts-future-by-skew-ok",
           "psn/validity-exactly-max-ok", "psn/one-second-left-ok"),
    MALFORMED: ("psn/org-input-malformed", "psn/now-input-missing", "psn/consumer-input-form-malformed",
                "psn/action-input-missing", "psn/subject-input-missing", "psn/decision-input-missing",
                "psn/set-missing-malformed", "psn/set-not-object-malformed", "psn/set-extra-key-malformed",
                "psn/set-entry-extra-key-malformed", "psn/set-entry-bad-point-malformed",
                "psn/set-duplicate-kid-malformed", "psn/set-class-form-malformed"),
    "jws_shape": ("psn/jws-shape",),
    "payload_not_canonical_subset": ("psn/payload-not-canonical",),
    "schema": ("psn/org-decision-schema", "psn/verdict-schema", "psn/chain-act-schema", "psn/statement-has-org-schema",
               "psn/statement-has-head-schema", "psn/parent-nonnull-schema", "psn/kid-differs-schema",
               "psn/profile-not-hashstr-schema", "psn/ord-schema-before-method", "psn/ord-statement-before-profile"),
    "method_unknown": ("psn/method-unknown", "psn/ord-method-before-statement"),
    "body_schema": ("psn/body-extra-key-body-schema", "psn/action-grammar-body-schema"),
    "profile_mismatch": ("psn/profile-mismatch", "psn/profile-older-edition-mismatch",
                         "psn/ord-profile-before-signature"),
    "unknown_key": ("psn/empty-set-unknown-key", "psn/kid-not-in-set-unknown-key",
                    "psn/performer-not-set-person-unknown-key", "psn/prod-profile-fixture-kid-unknown"),
    "bad_signature": ("psn/bad-signature", "psn/ord-signature-before-consumer"),
    "high_s": ("psn/high-s",),
    "consumer_mismatch": ("psn/other-consumer", "psn/ord-consumer-before-inputs"),
    "inputs_mismatch": ("psn/inputs-mismatch",),
    "outputs_mismatch": ("psn/other-action", "psn/other-subject", "psn/outputs-hash-mismatch",
                         "psn/ord-outputs-before-time"),
    "ts_in_future": ("psn/ts-future-by-skew-plus-1",),
    "bad_expiry": ("psn/expires-equal-ts",),
    "validity_too_long": ("psn/validity-max-plus-1",),
    "expired": ("psn/expired-at-now",),
}
OTHER_COMMANDS = {"psn/check-act-refuses-person-schema": "check-act", "psn/recheck-act-refuses-person-schema": "recheck-act"}


class PersonGroup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = catalog.generate_group("psn", ["psn"])

    def test_the_group_writes_exactly_the_rows_the_spec_names(self):
        named = {n for names in CHECK_PERSON.values() for n in names} | set(OTHER_COMMANDS)
        self.assertEqual(set(self.vectors), named)

    def test_every_check_person_row_states_the_reason_of_its_table_row(self):
        for want, names in CHECK_PERSON.items():
            for name in names:
                with self.subTest(name):
                    vector = self.vectors[name]
                    self.assertEqual(vector["command"], "check-person")
                    anchor = json.loads(vector["anchor"])
                    if want == MALFORMED:
                        self.assertEqual(anchor, {"error": MALFORMED})
                    else:
                        self.assertEqual(sorted(anchor), ["claim", "class", "not_proven", "reason", "receipt_id"])
                        self.assertEqual(anchor["reason"], want)
                        self.assertEqual(anchor["not_proven"], NOT_PROVEN)
                        self.assertEqual(anchor["claim"], "person_decision" if want == "ok" else None)

    def test_the_receipt_is_null_for_steps_one_and_two_and_the_payload_hash_after(self):
        for name, vector in self.vectors.items():
            if vector["command"] != "check-person":
                continue
            anchor = json.loads(vector["anchor"])
            if "error" in anchor:
                continue
            with self.subTest(name):
                if anchor["reason"] in ("jws_shape", "payload_not_canonical_subset"):
                    self.assertIsNone(anchor["receipt_id"])
                else:
                    raw = base._unb64u(vector["input"]["jws"].split(".")[1])
                    self.assertEqual(anchor["receipt_id"], base.hashstr(raw))

    def test_the_class_is_null_before_the_signature_step_and_the_set_label_from_it(self):
        later = {"ok", "unknown_key", "bad_signature", "high_s", "consumer_mismatch", "inputs_mismatch",
                 "outputs_mismatch", "ts_in_future", "bad_expiry", "validity_too_long", "expired"}
        for want, names in CHECK_PERSON.items():
            if want == MALFORMED:
                continue
            for name in names:
                anchor = json.loads(self.vectors[name]["anchor"])
                with self.subTest(name):
                    if want not in later:
                        self.assertIsNone(anchor["class"])
        self.assertEqual(json.loads(self.vectors["psn/ok-class-not-in-registry"]["anchor"])["class"], "x-any")
        self.assertEqual(json.loads(self.vectors["psn/ok"]["anchor"])["class"], "apple-se-bio")
        for name in ("psn/empty-set-unknown-key", "psn/kid-not-in-set-unknown-key", "psn/prod-profile-fixture-kid-unknown"):
            self.assertIsNone(json.loads(self.vectors[name]["anchor"])["class"], name)
        self.assertEqual(json.loads(self.vectors["psn/performer-not-set-person-unknown-key"]["anchor"])["class"],
                         "apple-se-bio")

    def test_every_row_of_the_other_commands_refuses_a_person_statement_at_the_envelope(self):
        for name, command in OTHER_COMMANDS.items():
            with self.subTest(name):
                vector = self.vectors[name]
                self.assertEqual(vector["command"], command)
                anchor = json.loads(vector["anchor"])
                self.assertEqual((anchor["reason"], anchor["class"]), ("schema", None))
                self.assertNotIn("valid" if command == "recheck-act" else "rechecked", anchor)

    def test_the_bounds_of_the_model_are_the_ones_of_the_registry_file(self):
        rule = json.loads((REPO / "spec" / "registry.json").read_text(encoding="utf-8"))["constants"]["person_statement"]
        self.assertEqual((str(pm.CLOCK_SKEW_S), str(pm.MAX_VALIDITY_S)), (rule["clock_skew_s"], rule["max_validity_s"]))

    def test_the_time_rows_sit_on_the_edges(self):
        def times(name):
            vector = self.vectors[name]
            payload = json.loads(base._unb64u(vector["input"]["jws"].split(".")[1]))
            seconds = lambda text: pm._seconds(text)
            expires = payload["ext"]["dev.handsal/person"]["expires"]
            return (seconds(payload["ts"]) - seconds(vector["input"]["now"]),
                    seconds(expires) - seconds(payload["ts"]), seconds(expires) - seconds(vector["input"]["now"]))
        self.assertEqual(times("psn/ts-future-by-skew-ok")[0], 300)
        self.assertEqual(times("psn/ts-future-by-skew-plus-1")[0], 301)
        self.assertEqual(times("psn/validity-exactly-max-ok")[1], 2592000)
        self.assertEqual(times("psn/validity-max-plus-1")[1], 2592001)
        self.assertEqual(times("psn/expires-equal-ts")[1], 0)
        self.assertEqual(times("psn/one-second-left-ok")[2], 1)
        self.assertEqual(times("psn/expired-at-now")[2], 0)

    def test_the_generator_model_is_independent_of_the_checker(self):
        for path in [GEN / "lib" / "person.py", GEN / "groups" / "psn.py"]:
            with self.subTest(path.name):
                self.assertNotRegex(path.read_text(encoding="utf-8"), r"handsal_check|checker/python")


class Stable(unittest.TestCase):
    def test_a_rerun_is_byte_identical(self):
        one = catalog.generate_group("psn", ["psn"])
        two = catalog.generate_group("psn", ["psn"])
        self.assertEqual(one, two)


if __name__ == "__main__":
    unittest.main()
