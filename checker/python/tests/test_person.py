"""`check-person` (VR-20) and the person statement form it reads (ACT-15): the form, the input, the set, every step
in order and the output.

The tests build statements with `person_builder`, which writes the method and the ext key out by hand, so the form is
compared with what the spec says. The verifier is the stand-in of `act_builder`: `GOOD` verifies, `BAD` does not, `HIGH`
is a high S that the stand-in accepts as vitni does and the checker must refuse (VR-04).
"""
import json
import unittest

from handsal_check import emit, encoding, envelope, errors, personform, person, profiles

from . import person_builder as pb
from .act_builder import BAD, HIGH, FakeVitni, Unavailable, kid_of, memo
from .profile_sets import fixture_of, production_of

PROFILES = profiles.load()
FIXTURE, PRODUCTION = fixture_of(PROFILES), production_of(PROFILES)
OLDEST_FIXTURE = PROFILES.editions()[0].fixture   # edition-1: its registry has no `person_statement`
UNKNOWN = encoding.hashstr(b"an edition this build does not implement")
NOT_PROVEN = ["class", "enrollment", "replay", "revocation"]
FORM_DIGEST = "uEiC763D08w2PIOOLQzmV2bAhuboOHcs0yuK4GoeK71auNQ"   # the canonical bytes of the form, hashed


def answer(reason, receipt, cls=None):
    """The whole output of `check-person`: five keys, the claim only with `ok`, the fixed `not_proven`."""
    return {"claim": "person_decision" if reason == "ok" else None, "class": cls, "not_proven": NOT_PROVEN,
            "reason": reason, "receipt_id": receipt}


def run(value, allow_fixture=True, vitni=None, profile_set=PROFILES):
    return person.run(person.parse_input(value), profile_set, allow_fixture, memo(vitni))


def code_of(call, *args):
    try:
        call(*args)
    except errors.Refused as err:
        return err.code
    return None


class FrozenForm(unittest.TestCase):
    def test_the_person_form_is_frozen(self):   # ACT-15 S3
        raw = json.dumps(personform.FORM, sort_keys=True, separators=(",", ":")).encode("utf-8")
        self.assertEqual(len(raw), 299)
        self.assertEqual(encoding.hashstr(raw), FORM_DIGEST)

    def test_the_constants_are_the_ones_the_spec_names(self):
        self.assertEqual((personform.EXT_KEY, personform.METHOD), (pb.EXT_KEY, pb.METHOD))
        self.assertNotEqual(personform.EXT_KEY, envelope.EXT_KEY)


class TheForm(unittest.TestCase):
    """`personform.check_form` is VR-20 steps 4 and 5: the method, then the statement object, then the body."""

    def form(self, **kw):
        made = pb.statement("alice", FIXTURE, **kw)
        payload = json.loads(encoding.b64u_decode(made.jws.split(".")[1]))
        return code_of(personform.check_form, payload, made.kid)

    def test_a_well_formed_statement_has_no_defect(self):
        self.assertIsNone(self.form())

    def test_a_method_that_is_not_the_person_method_is_method_unknown(self):
        self.assertEqual(self.form(method="local:handsal.decision"), "method_unknown")

    def test_the_statement_object_is_closed(self):
        for name, edit in (("org", lambda s: s.__setitem__("org", "x")), ("head", lambda s: s.__setitem__("head", "x")),
                           ("no expires", lambda s: s.pop("expires")), ("no kid", lambda s: s.pop("kid"))):
            with self.subTest(name):
                self.assertEqual(self.form(edit_statement=edit), "schema")

    def test_both_parents_are_null(self):
        self.assertEqual(self.form(parent=encoding.hashstr(b"a parent")), "schema")
        self.assertEqual(self.form(parent_performer="alice"), "schema")

    def test_the_kid_of_the_statement_is_the_header_kid(self):
        made = pb.statement("alice", FIXTURE)
        payload = json.loads(encoding.b64u_decode(made.jws.split(".")[1]))
        self.assertEqual(code_of(personform.check_form, payload, kid_of("bob")), "schema")

    def test_a_time_that_is_no_time_is_schema(self):
        self.assertEqual(self.form(edit_statement=lambda s: s.__setitem__("expires", "tomorrow")), "schema")

    def test_the_body_is_closed_and_its_words_have_their_grammars(self):
        for name, edit in (("extra key", lambda b: b.__setitem__("org", "x")), ("no subject", lambda b: b.pop("subject")),
                           ("action", lambda b: b.__setitem__("action", "Ratify")),
                           ("consumer", lambda b: b.__setitem__("consumer", "Notes")),
                           ("subject", lambda b: b.__setitem__("subject", "x"))):
            with self.subTest(name):
                self.assertEqual(self.form(edit_body=edit), "body_schema")

    def test_a_profile_that_is_no_hashstr_is_schema_not_body_schema(self):   # ACT-07 owns the form of every hashstr
        self.assertEqual(self.form(edit_body=lambda b: b.__setitem__("profile", "not a hash")), "schema")

    def test_schema_is_reported_before_body_schema(self):
        def both(body):
            body["action"] = "Ratify"
            body["profile"] = "not a hash"
        self.assertEqual(self.form(edit_body=both), "schema")


class TheInput(unittest.TestCase):
    """VR-20: a closed object, the set, and the words and bytes the consumer expects."""

    def malformed(self, value, conformance_build=True):
        with self.assertRaises(errors.Malformed):
            person.parse_input(value, conformance_build)

    def setUp(self):
        self.jws = pb.statement("alice", FIXTURE).jws

    def test_the_input_of_each_build_is_parsed(self):
        value = pb.check_input(self.jws)
        got = person.parse_input(value)
        self.assertEqual(got.now, pb.NOW)
        production = {k: v for k, v in value.items() if k != "now"}
        self.assertIsNone(person.parse_input(production, conformance_build=False).now)

    def test_any_other_key_is_malformed(self):
        for key in ("org", "pin", "expect_method", "acts", "lineage", "seen", "recipient"):
            with self.subTest(key):
                self.malformed(dict(pb.check_input(self.jws), **{key: "x"}))

    def test_a_missing_key_is_malformed(self):
        for key in ("action", "consumer", "decision_b64", "jws", "now", "set", "subject"):
            with self.subTest(key):
                self.malformed(pb.check_input(self.jws, **{key: pb.DROP}))

    def test_the_production_input_refuses_now(self):
        self.malformed(pb.check_input(self.jws), conformance_build=False)

    def test_the_words_of_the_consumer_have_their_forms(self):
        for key, bad in (("action", "Ratify"), ("consumer", "Notes"), ("subject", "x"), ("decision_b64", "not base64!"),
                         ("jws", 7), ("now", "tomorrow")):
            with self.subTest(key):
                self.malformed(pb.check_input(self.jws, **{key: bad}))

    def test_the_input_is_an_object(self):
        for value in (None, [], "x", 7):
            with self.subTest(value):
                self.malformed(value)

    def test_the_set_is_the_closed_object_keys(self):
        bad = {"not an object": [], "extra key": {"keys": [], "x": 1}, "no keys": {}, "keys not a list": {"keys": {}}}
        for name, value in bad.items():
            with self.subTest(name):
                self.malformed(pb.check_input(self.jws, set=value))

    def test_an_entry_is_closed_and_each_member_has_its_form(self):
        good = pb.entry("alice")
        cases = {"extra key": dict(good, kid="x"), "no class": {k: v for k, v in good.items() if k != "class"},
                 "class form": dict(good, **{"class": "Apple"}), "person form": dict(good, person="A"),
                 "point extra": dict(good, sign=dict(good["sign"], z="1")),
                 "point off the curve": dict(good, sign={"x": good["sign"]["x"], "y": good["sign"]["x"]}),
                 "not an object": "x"}
        for name, entry in cases.items():
            with self.subTest(name):
                self.malformed(pb.check_input(self.jws, set={"keys": [entry]}))

    def test_two_entries_of_one_key_are_malformed_and_two_persons_of_one_key_too(self):
        self.malformed(pb.check_input(self.jws, keys=[pb.entry("alice"), pb.entry("alice")]))
        self.malformed(pb.check_input(self.jws, keys=[pb.entry("alice"), dict(pb.entry("alice"), person="bob")]))

    def test_the_kid_of_an_entry_is_the_thumbprint_of_its_key(self):
        got = person.parse_input(pb.check_input(self.jws, keys=[pb.entry("alice"), pb.entry("bob")]))
        self.assertEqual([e.kid for e in got.entries], [kid_of("alice"), kid_of("bob")])

    def test_an_empty_set_is_valid_input(self):
        self.assertEqual(person.parse_input(pb.check_input(self.jws, keys=[])).entries, ())

    def test_a_class_the_registry_does_not_list_is_kept_as_it_is(self):
        got = person.parse_input(pb.check_input(self.jws, keys=[pb.entry("alice", cls="x-any")]))
        self.assertEqual(got.entries[0].cls, "x-any")


class Steps(unittest.TestCase):
    """VR-20 steps 1 to 11, one test per code and per defect, and the output of every one of them."""

    def setUp(self):
        self.made = pb.statement("alice", FIXTURE)
        self.jws, self.rid = self.made.jws, self.made.id

    def test_a_valid_statement_is_ok_and_claims_a_person_decision(self):
        self.assertEqual(run(pb.check_input(self.jws)), answer("ok", self.rid, pb.CLASS))

    def test_the_output_has_exactly_five_keys_and_never_valid_or_rechecked(self):
        out = run(pb.check_input(self.jws))
        self.assertEqual(sorted(out), ["claim", "class", "not_proven", "reason", "receipt_id"])
        for reason_jws in (self.jws, "x.y.z"):
            self.assertEqual(sorted(run(pb.check_input(reason_jws))), sorted(out))

    def test_the_class_is_the_label_of_the_set_and_is_never_looked_up(self):
        self.assertEqual(run(pb.check_input(self.jws, keys=[pb.entry("alice", cls="x-any")])),
                         answer("ok", self.rid, "x-any"))

    def test_several_keys_and_the_signer_is_found_by_its_kid(self):
        keys = [pb.entry("bob", cls="other"), pb.entry("alice"), pb.entry("alice2", cls="third")]
        self.assertEqual(run(pb.check_input(self.jws, keys=keys)), answer("ok", self.rid, pb.CLASS))

    def test_step_1_the_jws_shape_has_no_receipt(self):
        self.assertEqual(run(pb.check_input("not a jws")), answer("jws_shape", None))

    def test_step_2_a_payload_that_is_not_canonical_has_no_receipt(self):
        bad = pb.statement("alice", FIXTURE, raw_edit=lambda raw: raw.replace(b'"v":"vitni/0.2"', b'"v": "vitni/0.2"'))
        self.assertEqual(run(pb.check_input(bad.jws)), answer("payload_not_canonical_subset", None))

    def test_step_3_an_organizations_act_is_schema_with_a_receipt(self):
        act = pb.statement("alice", FIXTURE, ext_key="dev.handsal/act")
        self.assertEqual(run(pb.check_input(act.jws)), answer("schema", act.id))

    def test_step_3_the_envelope_is_the_envelope_of_every_act(self):
        for name, edit in (("status", lambda p: p.__setitem__("status", "FAILED")),
                           ("binding", lambda p: p.__setitem__("binding", "mcp")),
                           ("extra key", lambda p: p.__setitem__("org", "x")),
                           ("nonce", lambda p: p.__setitem__("nonce", "x"))):
            with self.subTest(name):
                bad = pb.statement("alice", FIXTURE, edit_payload=edit)
                self.assertEqual(run(pb.check_input(bad.jws))["reason"], "schema")

    def test_step_4_another_method_under_the_person_key_is_method_unknown(self):
        bad = pb.statement("alice", FIXTURE, method="local:handsal.decision")
        self.assertEqual(run(pb.check_input(bad.jws)), answer("method_unknown", bad.id))

    def test_step_5_the_statement_object_is_schema_and_the_body_is_body_schema(self):
        org = pb.statement("alice", FIXTURE, edit_statement=lambda s: s.__setitem__("org", "x"))
        self.assertEqual(run(pb.check_input(org.jws)), answer("schema", org.id))
        extra = pb.statement("alice", FIXTURE, edit_body=lambda b: b.__setitem__("x", "y"))
        self.assertEqual(run(pb.check_input(extra.jws)), answer("body_schema", extra.id))

    def test_step_6_a_profile_no_edition_lists_is_profile_mismatch(self):
        bad = pb.statement("alice", UNKNOWN)
        self.assertEqual(run(pb.check_input(bad.jws)), answer("profile_mismatch", bad.id))

    def test_step_6_an_edition_that_defines_no_person_statement_is_profile_mismatch(self):
        old = pb.statement("alice", OLDEST_FIXTURE)
        self.assertEqual(run(pb.check_input(old.jws)), answer("profile_mismatch", old.id))

    def test_step_6_a_fixture_profile_is_fixture_profile_where_the_build_refuses_it(self):
        self.assertEqual(run(pb.check_input(self.jws), allow_fixture=False), answer("fixture_profile", self.rid))

    def test_step_6_a_production_profile_passes_in_a_build_that_refuses_fixtures(self):
        made = pb.statement("alice", PRODUCTION)
        self.assertEqual(run(pb.check_input(made.jws), allow_fixture=False)["reason"], "unknown_key")   # step 7, not 6

    def test_step_7_a_key_that_is_not_in_the_set_is_unknown_key_with_no_class(self):
        for keys in ([], [pb.entry("bob")]):
            with self.subTest(len(keys)):
                self.assertEqual(run(pb.check_input(self.jws, keys=keys)), answer("unknown_key", self.rid))

    def test_step_7_a_key_held_by_another_person_is_unknown_key_with_its_class(self):
        keys = [dict(pb.entry("alice"), person="bob")]
        self.assertEqual(run(pb.check_input(self.jws, keys=keys)), answer("unknown_key", self.rid, pb.CLASS))

    def test_step_7_a_fixture_kid_under_a_production_profile_counts_for_nothing(self):
        made = pb.statement("alice", PRODUCTION)
        self.assertEqual(run(pb.check_input(made.jws)), answer("unknown_key", made.id))

    def test_step_7_a_fixture_kid_under_a_fixture_profile_is_kept(self):
        self.assertEqual(run(pb.check_input(self.jws))["reason"], "ok")

    def test_step_7_a_key_that_is_no_fixture_kid_counts_under_a_production_profile(self):
        edition = PROFILES.resolve(PRODUCTION).version
        self.assertFalse(edition.is_fixture_kid(pb.OUTSIDE_KID))
        made = pb.statement("alice", PRODUCTION, kid=pb.OUTSIDE_KID)
        out = run(pb.check_input(made.jws, keys=[pb.outside_entry()]), allow_fixture=False)
        self.assertEqual(out, answer("ok", made.id, pb.CLASS))

    def test_step_7_a_bad_signature_has_the_class_of_the_key(self):
        bad = pb.statement("alice", FIXTURE, sig=BAD)
        self.assertEqual(run(pb.check_input(bad.jws)), answer("bad_signature", bad.id, pb.CLASS))

    def test_step_7_the_method_is_pinned_to_the_person_method(self):
        vitni = FakeVitni()
        run(pb.check_input(self.jws), vitni=vitni)
        self.assertEqual([call[2] for call in vitni.calls], [pb.METHOD])

    def test_step_7_the_keys_map_is_the_set_keyed_by_person(self):
        vitni = FakeVitni()
        run(pb.check_input(self.jws, keys=[pb.entry("alice"), pb.entry("bob")]), vitni=vitni)
        keys = json.loads(vitni.calls[0][1])
        self.assertEqual(sorted(keys), ["alice", "bob"])
        self.assertEqual({entry["status"] for person_keys in keys.values() for entry in person_keys.values()},
                         {"active"})

    def test_step_7_a_verifier_that_cannot_answer_is_verifier_unavailable_with_the_class(self):
        self.assertEqual(run(pb.check_input(self.jws), vitni=Unavailable()),
                         answer("verifier_unavailable", self.rid, pb.CLASS))

    def test_step_7_every_answer_of_vitni_is_classified(self):
        class Says(FakeVitni):
            def verify(self, jws_text, keys, method):
                return self.says

        for says, want in (("context_mismatch", "context_mismatch"), ("revoked_key", "revoked_key"),
                           ("anything else", "verifier_unexpected")):
            with self.subTest(says):
                vitni = Says()
                vitni.says = says
                self.assertEqual(run(pb.check_input(self.jws), vitni=vitni)["reason"], want)

    def test_step_8_a_high_s_is_refused_with_the_class(self):
        bad = pb.statement("alice", FIXTURE, sig=HIGH)
        self.assertEqual(run(pb.check_input(bad.jws)), answer("high_s", bad.id, pb.CLASS))

    def test_step_9_the_consumer_the_bytes_and_the_words_in_this_order(self):
        for name, over, reason in (("consumer", dict(consumer="archive"), "consumer_mismatch"),
                                   ("bytes", dict(content=b"other"), "inputs_mismatch"),
                                   ("action", dict(action="forget item"), "outputs_mismatch"),
                                   ("subject", dict(subject="ruling-0002"), "outputs_mismatch")):
            with self.subTest(name):
                self.assertEqual(run(pb.check_input(self.jws, **over)), answer(reason, self.rid, pb.CLASS))

    def test_step_9_an_outputs_hash_that_is_not_the_words_is_outputs_mismatch(self):
        bad = pb.statement("alice", FIXTURE,
                           edit_payload=lambda p: p.__setitem__("outputs_hash", encoding.hashstr(b"other")))
        self.assertEqual(run(pb.check_input(bad.jws)), answer("outputs_mismatch", bad.id, pb.CLASS))

    def test_step_10_each_time_rule_has_its_edge(self):
        bounds = PROFILES.resolve(FIXTURE).version.reg.person_statement()
        self.assertEqual(bounds, (300, 2592000))
        ts = pb.TS
        cases = (
            ("skew edge", dict(), dict(now=pb.shift(ts, -300)), "ok"),
            ("skew plus one", dict(), dict(now=pb.shift(ts, -301)), "ts_in_future"),
            ("expires equal ts", dict(expires=ts), dict(), "bad_expiry"),
            ("validity edge", dict(expires=pb.shift(ts, 2592000)), dict(now=pb.shift(ts, 2591999)), "ok"),
            ("validity plus one", dict(expires=pb.shift(ts, 2592001)), dict(now=pb.shift(ts, 2591999)),
             "validity_too_long"),
            ("one second left", dict(), dict(now=pb.shift(ts, pb.HOUR - 1)), "ok"),
            ("expired at now", dict(), dict(now=pb.shift(ts, pb.HOUR)), "expired"),
        )
        for name, build, over, reason in cases:
            with self.subTest(name):
                made = pb.statement("alice", FIXTURE, **build)
                out = run(pb.check_input(made.jws, **over))
                self.assertEqual(out, answer(reason, made.id, pb.CLASS))

    def test_the_bounds_are_the_ones_of_the_edition_the_statement_names(self):
        wide = person.run(person.parse_input(pb.check_input(self.jws, now=pb.shift(pb.TS, -400))), PROFILES, True,
                          memo())
        self.assertEqual(wide["reason"], "ts_in_future")   # 300 s of skew, never the policy's or a caller's


class Order(unittest.TestCase):
    """Two defects: the earlier step answers (VR-20 steps 1 to 10)."""

    def two(self, first, second):
        """`first` and `second` as `(statement kwargs, input overrides)`; the answer when both defects are there."""
        kw = dict(first[0], **second[0])
        over = dict(first[1], **second[1])
        made = pb.statement("alice", kw.pop("profile", FIXTURE), **kw)
        return run(pb.check_input(made.jws, **over))["reason"]

    def test_the_earlier_step_answers(self):
        envelope_defect = ({"edit_payload": lambda p: p.__setitem__("status", "FAILED")}, {})
        method_defect = ({"method": "local:handsal.decision"}, {})
        statement_defect = ({"edit_statement": lambda s: s.__setitem__("org", "x")}, {})
        profile_defect = ({"profile": UNKNOWN}, {})
        signature_defect = ({"sig": BAD}, {})
        consumer_defect = ({}, {"consumer": "archive"})
        inputs_defect = ({}, {"content": b"other"})
        outputs_defect = ({}, {"action": "forget item"})
        time_defect = ({}, {"now": pb.shift(pb.TS, pb.HOUR)})
        for name, early, late, reason in (
                ("schema before method", envelope_defect, method_defect, "schema"),
                ("method before statement", method_defect, statement_defect, "method_unknown"),
                ("statement before profile", statement_defect, profile_defect, "schema"),
                ("profile before signature", profile_defect, signature_defect, "profile_mismatch"),
                ("signature before consumer", signature_defect, consumer_defect, "bad_signature"),
                ("consumer before inputs", consumer_defect, inputs_defect, "consumer_mismatch"),
                ("inputs before outputs", inputs_defect, outputs_defect, "inputs_mismatch"),
                ("outputs before time", outputs_defect, time_defect, "outputs_mismatch")):
            with self.subTest(name):
                self.assertEqual(self.two(early, late), reason)
                self.assertEqual(self.two(late, early), reason)


class Refusals(unittest.TestCase):
    """What the other scope sends here, and what it never reaches (ACT-15, VR-20 step 3)."""

    def test_an_act_of_the_other_scope_is_schema_at_step_3(self):
        from .act_builder import build, head_of
        from .genesis_fixtures import org as make_org
        org_doc = make_org(FIXTURE)
        org_id = encoding.hashstr(emit.emit_subset(org_doc))
        decision = build("alice", "decision", org=org_id, body={"action": pb.ACTION, "consumer": pb.CONSUMER,
                                                                 "subject": pb.SUBJECT},
                         inputs_hash=encoding.hashstr(pb.CONTENT),
                         outputs_hash=encoding.hashstr(emit.emit_subset({"action": pb.ACTION, "subject": pb.SUBJECT})),
                         head=head_of(org_id), extra={"expires": pb.shift(pb.TS, pb.HOUR)})
        self.assertEqual(run(pb.check_input(decision.jws)), answer("schema", decision.id))
        verdict = build("alice", "request.approve", org=org_id, body={}, inputs_hash=encoding.hashstr(b"x"),
                        head=head_of(org_id), extra={"expires": pb.shift(pb.TS, pb.HOUR), "recipient": "alice",
                                                     "relay": "r.example", "request_id": "req-00000001"})
        self.assertEqual(run(pb.check_input(verdict.jws)), answer("schema", verdict.id))

    def test_a_person_statement_is_schema_for_the_act_envelope_check(self):
        made = pb.statement("alice", FIXTURE)
        payload = json.loads(encoding.b64u_decode(made.jws.split(".")[1]))
        self.assertEqual(code_of(envelope.check_envelope, payload, envelope.EXT_KEY), "schema")
        self.assertIsNone(code_of(envelope.check_envelope, payload, personform.EXT_KEY))


if __name__ == "__main__":
    unittest.main()
