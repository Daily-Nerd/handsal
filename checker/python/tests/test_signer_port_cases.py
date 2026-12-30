"""Signer port: every `(exit, line)` of the shared case table gives its typed result.

The table is `conformance/fixtures/signer-port-cases.json`, read through `signer_port_table`. The Rust port's tests
(`signer/windows/tests/signer_port.rs`) read the same file.
Here each case is handed to the port as the answer of a spawned signer, so the cases are proved
against the one contract layer that every adapter goes through. No expected value is written in this file: the table
owns the cases and the results, the port owns the object, and the object of a case that must be accepted is the line
read back.
"""
import copy
import json
import subprocess
import unittest
from unittest import mock

from handsal_check import signer_port

from . import signer_port_table as table

PATH = "/signer/handsal-sign"


def spawned(case):
    """A `subprocess.run` that answers as a signer would that exits `case.exit` with `case.line`."""
    return mock.Mock(return_value=subprocess.CompletedProcess([PATH, case.command], case.exit, stdout=case.line, stderr=b""))


def through_the_port(case):
    """`('object', obj)`, `('key_unavailable', None)` or `('signer_unavailable', None)` for `case`."""
    port = signer_port.SignerCli(PATH, owner_check=lambda path: None)
    with mock.patch.object(signer_port.subprocess, "run", spawned(case)):
        return table.outcome(getattr(port, case.command))


class Table(unittest.TestCase):
    def test_the_table_has_every_shape_of_case_the_contract_names(self):
        cases = table.load()
        self.assertEqual({case.command for case in cases}, {"pubkey", "version", "emit", "sign"})
        for result in json.loads(table.TABLE.read_text(encoding="utf-8"))["results"]:
            self.assertTrue([case for case in cases if case.expect == result], "no case expects %s" % result)
        ids = {case.id for case in cases}
        for needed in ("valid-object", "kid-is-not-the-thumbprint-of-sign", "member-missing", "member-extra",
                       "key-unavailable", "two-lines", "longer-than-any-line-of-the-port",
                       "not-jcs-spaces-after-separators"):
            self.assertIn(needed, ids)
        self.assertTrue([case for case in cases if case.expect == "signer_unavailable" and case.exit not in range(6)],
                        "no case has an exit code that SG-08 does not name")

    def test_a_mis_shaped_table_is_an_error_and_never_a_skipped_case(self):
        good = json.loads(table.TABLE.read_text(encoding="utf-8"))
        first = good["cases"][0]
        broken = {
            "an extra top member": dict(good, more=1),
            "version 2": dict(good, version=2),
            "no cases": dict(good, cases=[]),
            "a case without why": dict(good, cases=[{k: v for k, v in first.items() if k != "why"}]),
            "a case with both line forms": dict(good, cases=[dict(first, line_hex="00")]),
            "a case with no line": dict(good, cases=[{k: v for k, v in first.items() if k != "line"}]),
            "a result no list names": dict(good, cases=[dict(first, expect="fine")]),
            "an exit that is text": dict(good, cases=[dict(first, exit="0")]),
            "an exit that is a boolean": dict(good, cases=[dict(first, exit=True)]),
            "an id used twice": dict(good, cases=[first, copy.deepcopy(first)]),
            "line_hex that is not hex": dict(good, cases=[{k: v for k, v in dict(first, line_hex="zz").items() if k != "line"}]),
        }
        for label, bad in broken.items():
            with self.assertRaises(table.TableError, msg=label):
                table.parse(bad)


def cases_of_the_port():
    return table.offered(signer_port.SignerPort, table.load())


class EveryCase(unittest.TestCase):
    def test_the_port_offers_pubkey_and_every_row_of_it_runs(self):
        # a new call on the port changes this list, and its rows then run below
        self.assertEqual({case.command for case in cases_of_the_port()}, {"pubkey"})

    def test_every_case_gives_its_typed_result(self):
        for case in cases_of_the_port():
            with self.subTest(case.id):
                got, obj = through_the_port(case)
                self.assertEqual(got, case.expect)
                if got == "object":
                    self.assertEqual(json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n", case.line)

    def test_a_refusal_never_carries_an_object_and_an_answer_is_never_a_default(self):
        for case in cases_of_the_port():
            got, obj = through_the_port(case)
            self.assertEqual(obj is None, got != "object", case.id)


if __name__ == "__main__":
    unittest.main()
