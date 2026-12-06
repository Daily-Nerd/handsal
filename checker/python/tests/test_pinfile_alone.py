"""`pinfile.alone`: is this pin good by itself, steps (a) to (f) with no lineage and no store (GP-05, VR-02 step 6).

`check` is `alone`, then the store's reason, then the lineage comparisons (g) and (h): one owner of the first six
steps, so a command that has a pin and no lineage (`local-keys`) and the commands that have both cannot drift.
"""
import unittest
from unittest import mock

from handsal_check import encoding, errors, org, pinfile

from .genesis_fixtures import org as make_org
from .profile_sets import fixture_of
from .test_pinfile import GENESIS, ORG, PROFILES, SPEC, probe


def answer(value, expected_org=ORG, profs=None, allow_fixture=True):
    """The pin `alone` returns for the probe object `value`, or the code it refuses with."""
    try:
        return pinfile.alone(pinfile.Probe.from_json(value), expected_org, profs or PROFILES, allow_fixture)
    except errors.Refused as err:
        return err.code


def other_org():
    return org.org_id(make_org(fixture_of(PROFILES), name="OTHER"))


class Steps(unittest.TestCase):
    def test_a_good_pin_is_returned(self):
        got = answer(probe())
        self.assertEqual((got.genesis, got.org, got.spec), (GENESIS, ORG, SPEC))

    def test_a_filename_or_a_probe_org_that_is_not_the_expected_org_is_pin_org_mismatch(self):
        self.assertEqual(answer(probe(filename="0" * 64 + ".pin")), "pin_org_mismatch")
        self.assertEqual(answer(probe(org=other_org())), "pin_org_mismatch")
        self.assertEqual(answer(probe(), expected_org=other_org()), "pin_org_mismatch")

    def test_a_probe_that_is_not_owner_ok_answers_its_own_reason(self):
        for reason in ("pin_missing", "pin_owner", "pin_probe_unavailable", "pin_probe_unprotected"):
            self.assertEqual(answer(probe(b"", owner_ok=False, reason=reason)), reason)

    def test_bytes_that_are_no_pin_are_pin_malformed(self):
        self.assertEqual(answer(probe(b"junk")), "pin_malformed")

    def test_a_pin_of_another_org_is_pin_org_mismatch(self):
        self.assertEqual(answer(probe(pinfile.line(GENESIS, other_org(), SPEC))), "pin_org_mismatch")

    def test_a_spec_no_edition_lists_is_profile_mismatch(self):
        self.assertEqual(answer(probe(pinfile.line(GENESIS, ORG, encoding.hashstr(b"another profile")))), "profile_mismatch")

    def test_a_fixture_pin_is_fixture_profile_where_the_build_refuses_it(self):
        self.assertEqual(answer(probe(), allow_fixture=False), "fixture_profile")
        self.assertEqual(answer(probe(), allow_fixture=True).spec, SPEC)

    def test_the_steps_run_in_order(self):
        """(a) before (b) before (c) before (d) before (e) before (f)."""
        self.assertEqual(answer(probe(b"", owner_ok=False, reason="pin_owner", org=other_org())), "pin_org_mismatch")
        self.assertEqual(answer(probe(b"junk", owner_ok=False, reason="pin_owner")), "pin_owner")
        self.assertEqual(answer(probe(b"junk")), "pin_malformed")
        both = pinfile.line(GENESIS, other_org(), encoding.hashstr(b"another profile"))
        self.assertEqual(answer(probe(both)), "pin_org_mismatch")
        unlisted_fixture = pinfile.line(GENESIS, ORG, encoding.hashstr(b"another profile"))
        self.assertEqual(answer(probe(unlisted_fixture), allow_fixture=False), "profile_mismatch")


class NoLineage(unittest.TestCase):
    def test_the_pins_genesis_and_spec_are_not_compared_with_anything(self):
        """A pin that would be `genesis_pin_mismatch` or `pin_spec_mismatch` against a lineage is good alone."""
        stray = pinfile.line(encoding.hashstr(b"a genesis nobody holds"), ORG, SPEC)
        self.assertEqual(answer(probe(stray)).genesis, encoding.hashstr(b"a genesis nobody holds"))

    def test_it_takes_exactly_a_probe_an_org_a_set_and_the_fixture_flag(self):
        with self.assertRaises(TypeError):
            pinfile.alone(pinfile.Probe.from_json(probe()), ORG, PROFILES, True, None)
        with self.assertRaises(TypeError):
            pinfile.alone(pinfile.Probe.from_json(probe()), ORG, PROFILES)


class CheckIsAlonePlusTheRest(unittest.TestCase):
    ENDS = pinfile.Ends(ORG, GENESIS, SPEC)

    def check(self, value=None, ends=ENDS, store_reason=None, allow_fixture=True):
        try:
            return pinfile.check(pinfile.Probe.from_json(value or probe()), ORG, PROFILES, ends, allow_fixture, store_reason)
        except errors.Refused as err:
            return err.code

    def test_check_asks_alone_first_and_nothing_else_decides_the_first_six_steps(self):
        with mock.patch.object(pinfile, "alone", side_effect=errors.Refused("pin_owner")) as asked:
            self.assertEqual(self.check(store_reason="store_missing", ends=None), "pin_owner")
        self.assertEqual(asked.call_count, 1)
        got = pinfile.Pin(GENESIS, ORG, SPEC)
        with mock.patch.object(pinfile, "alone", return_value=got) as asked:
            self.assertIs(pinfile.check(pinfile.Probe.from_json(probe(b"junk")), ORG, PROFILES, self.ENDS, True), got)
        self.assertEqual(asked.call_args.args[1:], (ORG, PROFILES, True))

    def test_the_stores_reason_comes_after_alone_and_before_the_lineage(self):
        self.assertEqual(self.check(store_reason="store_missing"), "store_missing")
        self.assertEqual(self.check(store_reason="store_missing", ends=None), "store_missing")
        self.assertEqual(self.check(probe(b"junk"), store_reason="store_missing"), "pin_malformed")
        self.assertEqual(self.check(store_reason="store_missing", allow_fixture=False), "fixture_profile")

    def test_the_lineage_comparisons_come_last_with_their_codes(self):
        self.assertEqual(self.check(ends=None), "lineage_broken")
        self.assertEqual(self.check(ends=pinfile.Ends(encoding.hashstr(b"x"), GENESIS, SPEC)), "lineage_broken")
        self.assertEqual(self.check(ends=pinfile.Ends(ORG, encoding.hashstr(b"x"), SPEC)), "genesis_pin_mismatch")
        self.assertEqual(self.check(ends=pinfile.Ends(ORG, GENESIS, encoding.hashstr(b"x"))), "pin_spec_mismatch")
        self.assertEqual(self.check().genesis, GENESIS)


if __name__ == "__main__":
    unittest.main()
