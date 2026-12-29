"""`local-keys`: which `{device_kid, org}` pairs this machine can give to `enrolled`.

The pins come first (`probe.list`, then `pinfile.alone` for each), the signer only after every pin is good. The
signer is a double: a shell script in a temporary root that stands for `/`, owned by the current user (the stand-in
for root), handed to `signer_port.SignerCli` through the constructor with its owner check bound to that root. No
test runs the installed signer. The pins are real files in the same root, read by the real `PosixProbe`.
"""
import ast
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from functools import partial
from pathlib import Path
from unittest import mock

from handsal_check import adminpath, encoding, errors, host, localkeys, org, pinfile, probe_posix, profiles, signer_port, store

from .checkact_world import Scenario
from .profile_sets import fixture_of, production_of
from .test_enrolled import production_world, reason, value as enrolled_value

ME = os.getuid()
PROFILES = profiles.load()
SPEC = production_of(PROFILES)
FIXTURE_SPEC = fixture_of(PROFILES)
GENESIS = encoding.hashstr(b"a genesis")
SIGN = {"x": encoding.b64u_encode(bytes(range(32))), "y": encoding.b64u_encode(bytes(range(32, 64)))}
AGREE = {"x": encoding.b64u_encode(bytes(range(64, 96))), "y": encoding.b64u_encode(bytes(range(96, 128)))}
KID = encoding.thumbprint(SIGN["x"], SIGN["y"])
OTHER_SIGN = {"x": encoding.b64u_encode(bytes(range(1, 33))), "y": encoding.b64u_encode(bytes(range(33, 65)))}
DIRS = ("Library", "Application Support", "handsal", "orgs")


def org_id(name):
    return encoding.hashstr(name.encode("ascii"))


def reply(kid=KID, sign=SIGN, agree=AGREE, cls="se", **more):
    """The object `pubkey` prints (SG-03), as a dict."""
    obj = {"agree": agree, "class": cls, "kid": kid, "sign": sign}
    obj.update(more)
    return obj


def line(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


class Machine(unittest.TestCase):
    """A temporary `/` (the pin directories and `bin/handsal-sign`) and a marker directory outside it."""

    def setUp(self):
        holder = tempfile.TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        self.root = os.path.realpath(holder.name)
        os.chmod(self.root, 0o755)
        self.here = os.path.join(self.root, "tree")
        os.mkdir(self.here)
        os.chmod(self.here, 0o755)
        self.pin_dir = self.here
        for name in DIRS:
            self.pin_dir = os.path.join(self.pin_dir, name)
            os.mkdir(self.pin_dir)
            os.chmod(self.pin_dir, 0o755)
        self.bin = os.path.join(self.here, "bin")
        os.mkdir(self.bin)
        os.chmod(self.bin, 0o755)
        self.signer_path = os.path.join(self.bin, "handsal-sign")
        self.marker = os.path.join(self.root, "spawned")   # outside `here`: a signer writes there, the tree stays as it is
        self.env_file = os.path.join(self.root, "env")
        self.out_file = os.path.join(self.root, "out")

    def spawns(self):
        if not os.path.exists(self.marker):
            return 0
        with open(self.marker, encoding="ascii") as handle:
            return handle.read().count("x")

    def pin(self, org_name="a", spec=SPEC, mode=0o644, name=None, raw=None):
        pin_org = org_id(org_name)
        path = os.path.join(self.pin_dir, name or org.pin_filename(pin_org))
        with open(path, "wb") as handle:
            handle.write(pinfile.line(GENESIS, pin_org, spec) if raw is None else raw)
        os.chmod(path, mode)
        return pin_org

    def signer(self, stdout=None, code=0, body="", mode=0o755):
        """Write the double: it notes a spawn, runs `body`, prints `stdout` (a dict or bytes) and exits `code`."""
        data = line(reply()) if stdout is None else (line(stdout) if type(stdout) is dict else stdout)
        with open(self.out_file, "wb") as handle:
            handle.write(data)
        text = "#!/bin/sh\necho x >> '%s'\n%s\n/bin/cat '%s'\nexit %d\n" % (self.marker, body, self.out_file, code)
        with open(self.signer_path, "w", encoding="ascii") as handle:
            handle.write(text)
        os.chmod(self.signer_path, mode)

    def port(self, timeout=10, uid=ME):
        check = partial(adminpath.check_executable, uid=uid, top=self.here)
        return signer_port.SignerCli(self.signer_path, owner_check=check, timeout=timeout)

    def probe(self, uid=ME):
        return probe_posix.PosixProbe(root=self.here, owner_uid=uid)

    def run_with(self, signer=None, probe=None, call=None):
        return localkeys.run({} if call is None else call, probe or self.probe(), signer or self.port(),
                             lambda: PROFILES)

    def good(self):
        self.signer()
        return self.pin("a"), self.pin("b")


class Input(Machine):
    def test_the_input_is_the_empty_object_and_anything_else_is_malformed_input(self):
        self.good()
        listed = mock.Mock(wraps=self.probe())
        self.assertEqual(localkeys.run({}, listed, self.port(), lambda: PROFILES)["reason"], "ok")
        for bad in ({"a": 1}, {"org": org_id("a")}, [], [{}], "", "{}", 0, None, True):
            before = (listed.list.call_count, self.spawns())
            with self.assertRaises(errors.Malformed, msg=repr(bad)):
                localkeys.run(bad, listed, self.port(), lambda: PROFILES)
            self.assertEqual((listed.list.call_count, self.spawns()), before, "nothing is read for %r" % (bad,))


class Pairs(Machine):
    def test_one_pair_per_pinned_org_with_the_one_kid_sorted_by_org(self):
        self.signer()
        for name in ("b", "c", "a"):
            self.pin(name)
        orgs = sorted(org_id(name) for name in "abc")
        want = {"keys": [{"device_kid": KID, "org": each} for each in orgs], "reason": "ok"}
        got = self.run_with()
        self.assertEqual(got, want)
        self.assertEqual(self.spawns(), 1)
        self.assertEqual(json.dumps(got, sort_keys=True), json.dumps(want, sort_keys=True))

    def test_a_name_that_is_no_pin_name_is_ignored(self):
        self.signer()
        kept = self.pin("a")
        pinned = org.pin_filename(kept)
        # other names than the pin's own: a file system that ignores case would make an upper-case copy the pin itself
        for name in (pinned + ".lock", "0" * 64 + ".PIN", "F" * 64 + ".pin", "0" * 63 + ".pin", "0" * 65 + ".pin",
                     "x" * 64 + ".pin", ".pin", "notes.txt", pinned + "~"):
            with open(os.path.join(self.pin_dir, name), "wb") as handle:
                handle.write(b"not a pin")
        os.mkdir(os.path.join(self.pin_dir, "f" * 64 + ".dir"))
        self.assertEqual(self.run_with(), {"keys": [{"device_kid": KID, "org": kept}], "reason": "ok"})

    def test_no_pin_is_pin_missing_and_the_signer_is_not_run(self):
        self.signer()
        self.assertEqual(self.run_with(), {"keys": None, "reason": "pin_missing"})
        with open(os.path.join(self.pin_dir, "readme.lock"), "wb"):
            pass
        self.assertEqual(self.run_with(), {"keys": None, "reason": "pin_missing"})   # a lock is no pin
        os.unlink(os.path.join(self.pin_dir, "readme.lock"))
        os.rmdir(self.pin_dir)   # an absent `orgs` is no pin as well
        self.assertEqual(self.run_with(), {"keys": None, "reason": "pin_missing"})
        self.assertEqual(self.spawns(), 0)


class BadPins(Machine):
    def bad(self, **kw):
        """The answer with two good pins and the one given by `kw` in the middle of the file names."""
        self.signer()
        self.pin("a")
        self.pin("c")
        self.pin("b", **kw)
        got = self.run_with()
        self.assertEqual(self.spawns(), 0, "the signer is not run while a pin is bad")
        return got

    def test_one_bad_pin_refuses_the_whole_answer_with_its_code(self):
        other = org_id("not b")
        cases = {
            "pin_owner": dict(mode=0o664),
            "pin_malformed": dict(raw=b"junk\n"),
            "pin_org_mismatch": dict(name=org.pin_filename(other)),
            "profile_mismatch": dict(spec=encoding.hashstr(b"no such profile")),
            "fixture_profile": dict(spec=FIXTURE_SPEC),
        }
        for code, kw in cases.items():
            for each in os.listdir(self.pin_dir):
                os.unlink(os.path.join(self.pin_dir, each))
            self.assertEqual(self.bad(**kw), {"keys": None, "reason": code}, code)

    def test_the_first_bad_pin_in_file_name_order_decides(self):
        self.signer()
        first, second = sorted((org_id("p"), org_id("q")))
        for order in ((first, "pin_owner", second, "pin_malformed"), (first, "pin_malformed", second, "pin_owner")):
            for each in os.listdir(self.pin_dir):
                os.unlink(os.path.join(self.pin_dir, each))
            for pin_org, code in (order[0:2], order[2:4]):
                path = os.path.join(self.pin_dir, org.pin_filename(pin_org))
                with open(path, "wb") as handle:
                    handle.write(pinfile.line(GENESIS, pin_org, SPEC) if code == "pin_owner" else b"junk\n")
                os.chmod(path, 0o664 if code == "pin_owner" else 0o644)
            self.assertEqual(self.run_with(), {"keys": None, "reason": order[1]})
        self.assertEqual(self.spawns(), 0)


class SignerChecks(Machine):
    def test_a_signer_that_fails_the_owner_check_is_signer_unavailable_and_is_not_spawned(self):
        self.pin("a")
        want = {"keys": None, "reason": "signer_unavailable"}
        # absent
        self.assertEqual(self.run_with(), want)
        self.signer()
        # group or other writable file, no execute bit, a second link, a symlink, another owner
        for mode in (0o775, 0o757, 0o644):
            os.chmod(self.signer_path, mode)
            self.assertEqual(self.run_with(), want, oct(mode))
        os.chmod(self.signer_path, 0o755)
        twin = os.path.join(self.bin, "twin")
        os.link(self.signer_path, twin)
        self.assertEqual(self.run_with(), want)
        os.unlink(twin)
        self.assertEqual(self.run_with(signer=self.port(uid=ME + 1)), want)
        # an ancestor that is writable, or a symlink in its place
        os.chmod(self.bin, 0o775)
        self.assertEqual(self.run_with(), want)
        os.chmod(self.bin, 0o755)
        moved = os.path.join(self.here, "moved")
        os.rename(self.bin, moved)
        os.symlink(moved, self.bin)
        self.assertEqual(self.run_with(), want)
        self.assertEqual(self.spawns(), 0)
        os.unlink(self.bin)
        os.rename(moved, self.bin)
        self.assertEqual(self.run_with()["reason"], "ok")   # the same tree, put right, runs

    def test_the_owner_check_runs_before_every_spawn(self):
        self.good()
        events = []
        real_run = subprocess.run

        def spawn(*args, **kw):
            events.append("spawn")
            return real_run(*args, **kw)

        def check(path):
            events.append("check")
            return adminpath.check_executable(path, ME, self.here)

        port = signer_port.SignerCli(self.signer_path, owner_check=check)
        with mock.patch.object(signer_port.subprocess, "run", spawn):
            for _ in range(3):
                self.assertEqual(self.run_with(signer=port)["reason"], "ok")
        self.assertEqual(events, ["check", "spawn"] * 3)
        failing = signer_port.SignerCli(self.signer_path, owner_check=mock.Mock(side_effect=adminpath.NotAdmin("not_owned", "x")))
        events.clear()
        with mock.patch.object(signer_port.subprocess, "run", spawn):
            self.assertEqual(self.run_with(signer=failing)["reason"], "signer_unavailable")
        self.assertEqual(events, [])

    def test_a_spawn_error_a_timeout_a_bad_exit_and_a_bad_output_are_signer_unavailable(self):
        self.pin("a")
        want = {"keys": None, "reason": "signer_unavailable"}

        def check(label, **kw):
            timeout = kw.pop("timeout", 10)
            self.signer(**kw)
            self.assertEqual(self.run_with(signer=self.port(timeout=timeout)), want, label)

        # spawn error: an interpreter that is not there
        self.signer()
        with open(self.signer_path, "w", encoding="ascii") as handle:
            handle.write("#!/nonexistent/interpreter\n")
        self.assertEqual(self.run_with(), want, "spawn error")
        # timeout
        check("timeout", body="exec /bin/sleep 5", timeout=0.3)
        # an exit code other than 0 and 3
        for code in (1, 2, 4, 5, 64, 127):
            check("exit %d" % code, code=code)
        # exit 3 with anything but the one line
        for text in (b"", b'{"error":"key_exists"}\n', b'{"error":"key_unavailable"}', b'{"error": "key_unavailable"}\n',
                     b'{"error":"key_unavailable","x":1}\n', line(reply()), b'{"error":"key_unavailable"}\n\n'):
            check("exit 3 with %r" % text, code=3, stdout=text)
        # exit 0 with output that is not the object of SG-03, one line and one LF
        good = line(reply())
        for label, text in (
                ("empty", b""),
                ("no LF", good[:-1]),
                ("two lines", good + good),
                ("trailing blank line", good + b"\n"),
                ("not JSON", b"hello\n"),
                ("not UTF-8", b'{"agree":"\xff"}\n'),
                ("an array", b"[]\n"),
                ("over 4096 bytes", good[:-1] + b" " * 4096 + b"\n"),
                ("a duplicate member", good[:-2] + b',"kid":"%s"}\n' % KID.encode()),
                ("an extra member", line(reply(extra=1))),
                ("a member short", line({key: val for key, val in reply().items() if key != "agree"})),
                ("a point of three members", line(reply(sign=dict(SIGN, z="A")))),
                ("a coordinate that is not 32 bytes", line(reply(sign={"x": "AAAA", "y": SIGN["y"]}, kid="K" * 43))),
                ("a non-canonical coordinate", line(reply(agree={"x": AGREE["x"][:-1] + "B", "y": AGREE["y"]}))),
                ("a class that is no class id", line(reply(cls="Bad Class"))),
                ("a kid that is not a string", line(reply(kid=1))),
                ("an error object", b'{"error":"internal"}\n'),
        ):
            check(label, stdout=text)

    def test_a_kid_that_is_not_the_thumbprint_of_sign_is_signer_unavailable(self):
        self.pin("a")
        self.signer(stdout=reply(kid=encoding.thumbprint(OTHER_SIGN["x"], OTHER_SIGN["y"])))
        self.assertEqual(self.run_with(), {"keys": None, "reason": "signer_unavailable"})
        self.signer(stdout=reply(kid="A" * 43))
        self.assertEqual(self.run_with(), {"keys": None, "reason": "signer_unavailable"})
        self.signer(stdout=reply(sign=OTHER_SIGN))   # a kid of another key than the one `sign` holds
        self.assertEqual(self.run_with(), {"keys": None, "reason": "signer_unavailable"})
        self.signer()
        self.assertEqual(self.run_with()["reason"], "ok")

    def test_key_unavailable_passes_through(self):
        pinned = self.pin("a")
        self.signer(stdout=b'{"error":"key_unavailable"}\n', code=3)
        self.assertEqual(self.run_with(), {"keys": None, "reason": "key_unavailable"})
        self.assertEqual(self.spawns(), 1)
        self.signer()
        self.assertEqual(self.run_with(), {"keys": [{"device_kid": KID, "org": pinned}], "reason": "ok"})


class NothingElse(Machine):
    def test_the_signer_runs_with_an_empty_environment_and_the_call_reads_no_store_and_no_clock(self):
        self.good()
        self.signer(body="/usr/bin/env > '%s'" % self.env_file)
        real_run = subprocess.run
        seen = []

        def spawn(argv, **kw):
            seen.append((argv, kw))
            return real_run(argv, **kw)

        elsewhere = {"HANDSAL_SIGN_SOFTWARE_HOME": "/tmp/another-signer", "HOME": "/tmp/home", "PATH": "/tmp/bin"}
        with mock.patch.dict(os.environ, elsewhere), \
                mock.patch.object(signer_port.subprocess, "run", spawn), \
                mock.patch.object(store, "load", side_effect=AssertionError("the store is read")), \
                mock.patch.object(host, "system_now", side_effect=AssertionError("the clock is read")), \
                mock.patch("time.time", side_effect=AssertionError("the clock is read")):
            self.assertEqual(self.run_with()["reason"], "ok")
        (argv, kw), = seen
        self.assertEqual(argv, [self.signer_path, "pubkey"])
        self.assertEqual(kw["env"], {})
        self.assertIs(kw["stdin"], subprocess.DEVNULL)
        self.assertEqual(kw["timeout"], 10)
        with open(self.env_file, encoding="ascii") as handle:
            names = {entry.split("=", 1)[0] for entry in handle.read().splitlines()}
        self.assertEqual(names & set(elsewhere), set(), "no variable of the caller reaches the signer")
        self.assertLessEqual(names, {"PWD", "OLDPWD", "SHLVL", "_"})   # what the shell itself adds

    def test_the_call_writes_nothing(self):
        self.good()

        def snapshot():
            found = {}
            for where, directories, files in os.walk(self.here):
                for name in directories + files:
                    path = os.path.join(where, name)
                    info = os.lstat(path)
                    found[path] = (info.st_mode, info.st_size, info.st_mtime_ns, info.st_ino)
            return found

        before = snapshot()
        for _ in range(2):
            self.assertEqual(self.run_with()["reason"], "ok")
        self.assertEqual(snapshot(), before)

    def test_the_answer_follows_the_signer_and_enrolled_decides_membership(self):
        s = Scenario(production_world())
        pinned = s.w.id
        path = os.path.join(self.pin_dir, org.pin_filename(pinned))
        with open(path, "wb") as handle:
            handle.write(pinfile.line(GENESIS, pinned, SPEC))
        os.chmod(path, 0o644)
        self.signer()
        got = self.run_with()
        self.assertEqual(got, {"keys": [{"device_kid": KID, "org": pinned}], "reason": "ok"})
        # a key that is no device of the org is listed, and `enrolled` answers for it
        pair = got["keys"][0]
        self.assertEqual(reason(enrolled_value(s, device_kid=pair["device_kid"], org=pair["org"]), production=True),
                         (False, "local_key_unknown"))
        # the next call carries what the signer holds then
        self.signer(stdout=reply(kid=encoding.thumbprint(OTHER_SIGN["x"], OTHER_SIGN["y"]), sign=OTHER_SIGN))
        self.assertEqual(self.run_with()["keys"][0]["device_kid"], encoding.thumbprint(OTHER_SIGN["x"], OTHER_SIGN["y"]))


class Platform(Machine):
    def test_a_host_that_is_not_macos_answers_its_probe_code(self):
        self.good()
        never = mock.Mock(spec=signer_port.SignerCli)
        for probe, code in ((host.select_probe("win32", "10"), "pin_probe_unavailable"),
                            (host.select_probe("linux", "5.15.0-microsoft-standard-WSL2"), "pin_probe_unprotected"),
                            (host.select_probe("linux", "6.1.0"), "pin_probe_unavailable")):
            self.assertEqual(localkeys.run({}, probe, never, lambda: PROFILES), {"keys": None, "reason": code})
        never.pubkey.assert_not_called()
        self.assertEqual(self.spawns(), 0)

    def test_the_installed_signer_is_at_the_sg_14_path_on_macos_and_nowhere_else(self):
        self.assertEqual(signer_port.SignerCli.installed("darwin").path, adminpath.BIN["darwin"] + "/handsal-sign")
        for other in ("linux", "win32", "freebsd13"):
            with self.assertRaises(signer_port.SignerUnavailable, msg=other):
                signer_port.SignerCli.installed(other).pubkey()


class Output(Machine):
    def test_a_refusal_is_never_an_empty_list_and_a_success_is_never_null(self):
        self.signer()
        self.assertIsNone(self.run_with()["keys"])   # no pin yet
        self.pin("a")
        got = self.run_with()
        self.assertEqual(sorted(got), ["keys", "reason"])
        self.assertTrue(got["keys"])


LOCALKEYS = Path(__file__).resolve().parents[1] / "src" / "handsal_check" / "localkeys.py"
# the names of a host or an operating system, as a word: no step of `local-keys` may name one (the probe table does)
HOST_WORDS = re.compile(r"\b(darwin|macos|mac os|win32|windows|linux|wsl2?|posix|ios|android|freebsd\d*)\b", re.I)
# the standard library modules that name the host
HOST_MODULES = {"sys", "os", "platform", "sysconfig", "ctypes"}


def host_names_in(source):
    """What `source` says about the host: an import of a module that names it, a read of `.platform` or `.name`, a string that is
    a host name (a docstring counts: a step that is described by an operating system is a step that branches on one)."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            found += ["imports %s" % alias.name for alias in node.names if alias.name.split(".")[0] in HOST_MODULES]
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and (node.module or "").split(".")[0] in HOST_MODULES:
            found.append("imports %s" % node.module)
        elif isinstance(node, ast.Attribute) and node.attr in {"platform", "uname", "system"}:
            found.append("reads .%s" % node.attr)
        elif isinstance(node, ast.Constant) and type(node.value) is str:
            found += ["names %r" % word[0] for word in HOST_WORDS.finditer(node.value)]
    return found


class NoPlatformBranch(unittest.TestCase):
    """CF-19 step 1 is the probe's own code and step 2 lists through the probe: no step names an operating system."""

    def test_the_scan_sees_what_it_forbids(self):
        planted = {
            "import sys\n": "imports sys",
            "from os import path\n": "imports os",
            "ok = sys.platform == 'x'\n": "reads .platform",
            "ok = platform.system()\n": "reads .system",
            "x = 'darwin'\n": "names 'darwin'",
            '"""A host that is not macOS answers."""\n': "names 'macOS'",
            "x = 'WSL2'\n": "names 'WSL2'",
        }
        for source, expected in planted.items():
            self.assertIn(expected, host_names_in(source), source)
        self.assertEqual(host_names_in("from . import core\nx = 'the probe lists'\n"), [])

    def test_local_keys_names_no_operating_system_in_any_step(self):
        self.assertEqual(host_names_in(LOCALKEYS.read_text(encoding="utf-8")), [])


class ProbeTable(Machine):
    """Every host answers through its own probe, and `local-keys` stops there: the signer is never asked and no pin is read."""

    HOSTS = (
        ("win32", "10", "pin_probe_unavailable"),
        ("linux", "5.15.0-microsoft-standard-WSL2", "pin_probe_unprotected"),
        ("ios", "25.0", "pin_probe_unavailable"),
        ("android", "14", "pin_probe_unavailable"),
        ("linux", "6.1.0", "pin_probe_unavailable"),
        ("freebsd14", "14.0", "pin_probe_unavailable"),
        ("a host nobody listed", "1", "pin_probe_unavailable"),
    )

    def test_each_host_answers_the_code_of_its_probe_and_nothing_else_runs(self):
        self.good()
        never = mock.Mock(spec=signer_port.SignerPort)
        for name, release, code in self.HOSTS:
            probe = mock.Mock(wraps=host.select_probe(name, release))
            got = localkeys.run({}, probe, never, lambda: self.fail("no profile is read before the probe answers"))
            self.assertEqual(got, {"keys": None, "reason": code}, name)
            probe.read.assert_not_called()
        never.pubkey.assert_not_called()
        self.assertEqual(self.spawns(), 0)

    def test_the_host_table_gives_the_signer_path_of_the_one_host_that_holds_a_key(self):
        self.assertEqual(host.signer_path("darwin"), adminpath.BIN["darwin"] + "/handsal-sign")
        for name, _, _ in self.HOSTS:
            self.assertIsNone(host.signer_path(name), name)
        self.assertEqual(host.host_signer_path(), host.signer_path(sys.platform))

    def test_the_port_asks_the_host_table_and_names_no_platform_itself(self):
        with mock.patch.object(host, "signer_path", return_value="/elsewhere/handsal-sign") as table:
            self.assertEqual(signer_port.SignerCli.installed("anything").path, "/elsewhere/handsal-sign")
        table.assert_called_once_with("anything")
        with mock.patch.object(host, "signer_path", return_value=None):
            with self.assertRaises(signer_port.SignerUnavailable):
                signer_port.SignerCli.installed("anything").pubkey()
        port_source = (LOCALKEYS.parent / "signer_port.py").read_text(encoding="utf-8")
        self.assertEqual(host_names_in(port_source), [])


if __name__ == "__main__":
    unittest.main()
