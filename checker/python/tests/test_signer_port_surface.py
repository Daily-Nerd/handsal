"""The signer port is a contract over a byte transport (one answer parser, closed command list).

An adapter only moves bytes: `call(command, stdin) -> Raw(exit, line)`. Framing, the JCS form, the exit codes of SG-08,
the closed object of SG-03 and the thumbprint check are done once, in `SignerPort`, so no adapter can skip a check and no
adapter can hand back a parsed object. The commands are the closed list of SG-01, read from the spec here and never
copied; there is no command that signs raw bytes.
"""
import inspect
import re
import subprocess
import unittest
from pathlib import Path
from unittest import mock

from handsal_check import adminpath, signer_port

from . import signer_port_table as table
from .test_signer_port_cases import through_the_port

SPEC = Path(__file__).resolve().parents[3] / "spec" / "profile-part3.md"


def sg01_commands():
    """The commands of SG-01 that every build has: its first sentence, less a command that its parenthesis limits ("only")."""
    text = SPEC.read_text(encoding="utf-8")
    found = re.search(r"^### SG-01 .*?\n\n(.*?)\n", text, re.M | re.S)
    sentence = re.match(r"`handsal-sign <command>`: (.*?)\. ", found[1], re.S)[1]
    names = re.findall(r"`([a-z][a-z-]*)`( \([^)]*only)?", sentence)
    return {name for name, limited in names if not limited}


class InMemory(signer_port.SignerTransport):
    """A transport that answers `(exit, line)` from memory and records what it was asked."""

    def __init__(self, exit, line):
        self.answer = signer_port.Raw(exit, line)
        self.asked = []

    def call(self, command, stdin):
        self.asked.append((command, stdin))
        return self.answer


class Surface(unittest.TestCase):
    def test_the_command_enum_is_the_sg_01_list_and_has_no_raw_bytes_member(self):
        wanted = sg01_commands()
        self.assertTrue(wanted >= {"version", "keygen", "pubkey", "emit", "render", "sign", "agree"}, wanted)
        self.assertEqual({member.value for member in signer_port.Command}, wanted)
        self.assertNotIn("pin-read", {member.value for member in signer_port.Command})   # one host's command
        for member in signer_port.Command:
            self.assertEqual(member.name.lower(), member.value.replace("-", "_"))

    def test_a_transport_has_one_method_and_it_returns_bytes_and_an_exit_code(self):
        public = {name for name, _ in inspect.getmembers(signer_port.SignerTransport, inspect.isfunction)
                  if not name.startswith("_")}
        self.assertEqual(public, {"call"})
        self.assertIs(inspect.signature(signer_port.SignerTransport.call).return_annotation, signer_port.Raw)
        self.assertEqual(signer_port.Raw._fields, ("exit", "line"))
        self.assertEqual(signer_port.Raw.__annotations__, {"exit": int, "line": bytes})
        spawn = {name for name, _ in inspect.getmembers(signer_port.SpawnTransport, inspect.isfunction)
                 if not name.startswith("_")}
        self.assertEqual(spawn, {"call"})
        with self.assertRaises(TypeError):
            signer_port.SignerTransport()   # abstract: only a transport that implements `call` exists

    def test_the_port_calls_only_commands_of_the_list_and_has_no_other_public_method(self):
        names = {member.name.lower() for member in signer_port.Command}
        public = {name for name, _ in inspect.getmembers(signer_port.SignerPort, inspect.isfunction)
                  if not name.startswith("_")}
        self.assertTrue(public <= names, sorted(public - names))
        self.assertIn("pubkey", public)
        for name in public:
            self.assertEqual(list(inspect.signature(getattr(signer_port.SignerPort, name)).parameters)[:1], ["self"])

    def test_a_transport_that_returns_a_parsed_object_is_refused_loudly(self):
        class Parsing(signer_port.SignerTransport):
            def call(self, command, stdin):
                return {"agree": {}, "class": "x", "kid": "k", "sign": {}}

        with self.assertRaises(TypeError):
            signer_port.SignerPort(Parsing()).pubkey()
        for not_bytes in ("{}\n", None, 7):
            transport = InMemory(0, b"")
            transport.answer = signer_port.Raw(0, not_bytes)
            with self.assertRaises(TypeError, msg=repr(not_bytes)):
                signer_port.SignerPort(transport).pubkey()

    def test_the_port_asks_the_transport_for_pubkey_with_no_input(self):
        transport = InMemory(3, b'{"error":"key_unavailable"}\n')
        with self.assertRaises(signer_port.KeyUnavailable):
            signer_port.SignerPort(transport).pubkey()
        self.assertEqual(transport.asked, [(signer_port.Command.PUBKEY, b"")])

    def test_a_transport_that_cannot_move_the_bytes_is_signer_unavailable(self):
        class Failing(signer_port.SignerTransport):
            def call(self, command, stdin):
                raise signer_port.TransportFailure("no signer")

        with self.assertRaises(signer_port.SignerUnavailable):
            signer_port.SignerPort(Failing()).pubkey()


class SameContract(unittest.TestCase):
    def test_an_in_memory_transport_gives_the_result_of_the_spawn_path_for_every_case_of_the_table(self):
        for case in table.offered(signer_port.SignerPort, table.load()):
            with self.subTest(case.id):
                memory = table.outcome(getattr(signer_port.SignerPort(InMemory(case.exit, case.line)), case.command))
                self.assertEqual(memory, through_the_port(case))
                self.assertEqual(memory[0], case.expect)


class Spawn(unittest.TestCase):
    def test_the_spawn_transport_only_moves_bytes_and_checks_the_owner_before_every_spawn(self):
        events = []

        def check(path):
            events.append(("check", path))

        def spawn(argv, **kw):
            events.append(("spawn", argv, kw))
            return subprocess.CompletedProcess(argv, 3, stdout=b"line\n", stderr=b"")

        transport = signer_port.SpawnTransport("/signer/handsal-sign", owner_check=check, timeout=7)
        with mock.patch.object(signer_port.subprocess, "run", spawn):
            got = transport.call(signer_port.Command.PUBKEY, b"")
            self.assertEqual(got, signer_port.Raw(3, b"line\n"))
            transport.call(signer_port.Command.RENDER, b"{}\n")
        self.assertEqual([event[0] for event in events], ["check", "spawn"] * 2)
        _, argv, kw = events[1]
        self.assertEqual((argv, kw["env"], kw["timeout"], kw["stdin"]), (["/signer/handsal-sign", "pubkey"], {}, 7, subprocess.DEVNULL))
        _, argv, kw = events[3]
        self.assertEqual((argv, kw["env"], kw["input"]), (["/signer/handsal-sign", "render"], {}, b"{}\n"))

    def test_a_failed_owner_check_a_spawn_error_and_a_timeout_are_transport_failures_and_nothing_is_spawned_after_a_failed_check(self):
        spawn = mock.Mock()
        failing = signer_port.SpawnTransport("/signer/handsal-sign", owner_check=mock.Mock(side_effect=adminpath.NotAdmin("not_owned", "x")))
        with mock.patch.object(signer_port.subprocess, "run", spawn):
            with self.assertRaises(signer_port.TransportFailure):
                failing.call(signer_port.Command.PUBKEY, b"")
        spawn.assert_not_called()
        for error in (OSError("no"), subprocess.TimeoutExpired("x", 1)):
            transport = signer_port.SpawnTransport("/signer/handsal-sign", owner_check=lambda path: None)
            with mock.patch.object(signer_port.subprocess, "run", mock.Mock(side_effect=error)):
                with self.assertRaises(signer_port.TransportFailure, msg=repr(error)):
                    transport.call(signer_port.Command.PUBKEY, b"")

    def test_the_spawn_path_is_an_absolute_path(self):
        for bad in ("signer", "", None, 3):
            with self.assertRaises(ValueError, msg=repr(bad)):
                signer_port.SpawnTransport(bad)

    def test_the_desktop_port_is_the_port_over_the_spawn_transport(self):
        port = signer_port.SignerCli("/signer/handsal-sign", owner_check=lambda path: None)
        self.assertIsInstance(port, signer_port.SignerPort)
        self.assertIsInstance(port.transport, signer_port.SpawnTransport)
        self.assertEqual(port.path, "/signer/handsal-sign")


if __name__ == "__main__":
    unittest.main()
