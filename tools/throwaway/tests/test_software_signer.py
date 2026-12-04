"""The software signer, driven by the throwaway tool and judged by the checker (conformance proof).

Where Swift exists (macOS) the binary signer/apple/.build/debug/handsal-sign-software must be there: its absence is a
failure with the build command in the message, never a skip and never the unavailable branch. Anywhere else the
tool must say `signer_unavailable` and leave nothing behind.
"""
import base64
import fcntl
import io
import json
import os
import re
import select
import signal
import subprocess
import sys
import tempfile
import termios
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[3]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import genesis_build  # noqa: E402,F401  (first: it pins the checker of this checkout)
from handsal_check import (commands, emit, encoding, envelope, genesis, ijson, org as orgmod, pinfile,  # noqa: E402
                           profiles, verifier)

from .fixture_receipts import Es256Vitni  # noqa: E402

TOOL = TOOLS / "genesis_throwaway.py"
BINARY = ROOT / "signer" / "apple" / ".build" / "debug" / "handsal-sign-software"
LINK = ROOT / "signer" / "apple" / ".build" / "debug" / "handsal-link"
PUBKEYS = ROOT / "tools" / "tests" / "data" / "genesis_pubkeys.json"
BUILD = "sh signer/apple/scripts/test.sh"
HOME = "HANDSAL_SIGN_SOFTWARE_HOME"
PEOPLE = ("alice", "bob", "carol")
CONTENT = b"Ruling 0001: keep the retry limit at three.\n"
DECISION = "local:handsal.decision"
INPUT = {"name": "tmp-acme", "members": [{"id": p, "role": "maintainer"} for p in PEOPLE], "persons": "2",
         "devices": [{"person": p, "label": "throwaway software key " + p} for p in PEOPLE], "relays": ["r.example"]}


def need_binary():
    """The signer binary: on macOS it must exist, and a missing one is a failure that names the build command."""
    if not BINARY.is_file():
        raise AssertionError("the software signer is not built: run `%s` from the repository root" % BUILD)
    return str(BINARY)


def need_link():
    """The link tool, built beside the signer: the same rule."""
    if not LINK.is_file():
        raise AssertionError("the link tool is not built: run `%s` from the repository root" % BUILD)
    return str(LINK)


def run_signer(command, home, value=None):
    """`(status, stdout bytes, stderr bytes)` of one signer command with only its key directory in the environment."""
    stdin = b"" if value is None else emit.emit_result(value)   # the signer reads JCS only
    done = subprocess.run([need_binary(), command], input=stdin, capture_output=True, env={HOME: str(home)}, check=False)
    return done.returncode, done.stdout, done.stderr


def sign(home, draft, attachments=None):
    status, out, err = run_signer("sign", home, {"attachments": attachments or {}, "draft": draft})
    return status, ijson.loads(out), err


def now_text():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def b64(raw):
    return base64.b64encode(raw).decode()


def forms(scalar):
    """Every spelling of a private scalar the scan looks for, as bytes."""
    raw = scalar.to_bytes(32, "big")
    return {"raw": raw, "hex": raw.hex().encode(), "HEX": raw.hex().upper().encode(),
            "base64": base64.b64encode(raw), "base64 unpadded": base64.b64encode(raw).rstrip(b"="),
            "base64url": base64.urlsafe_b64encode(raw), "base64url unpadded": base64.urlsafe_b64encode(raw).rstrip(b"="),
            "decimal": str(scalar).encode()}


def views(data):
    """`data` and what every base64url-looking run inside it decodes to: a scalar inside a JWS segment is aligned
    differently from a scalar written alone."""
    found = [data]
    for run in re.findall(rb"[A-Za-z0-9_-]{22,}", data):
        try:
            found.append(encoding.b64u_decode(run.decode("ascii")))
        except ValueError:
            pass
    return found


def leaks(scalars, *outputs):
    hay = [view for data in outputs for view in views(data)]
    return sorted({name for scalar in scalars for name, needle in forms(scalar).items()
                   if any(needle in view for view in hay)})


class Scan(unittest.TestCase):
    def test_the_scan_sees_every_spelling_of_a_scalar(self):   # the scan is live
        scalar = int.from_bytes(os.urandom(32), "big")
        for name, needle in forms(scalar).items():
            with self.subTest(form=name):
                self.assertIn(name, leaks([scalar], b"before " + needle + b" after"))
        shifted = b"header." + encoding.b64u_encode(b"xy" + scalar.to_bytes(32, "big")).encode() + b".tail"
        self.assertIn("raw", leaks([scalar], shifted))
        self.assertEqual(leaks([scalar], b"nothing to see"), [])


class Platform(unittest.TestCase):
    def mint(self, signer, root):
        value = json.dumps(INPUT).encode()
        return subprocess.run([sys.executable, "-I", str(TOOL), "mint", "--signer", signer, "--keys", str(root / "keys"),
                               str(root / "out")], input=value, capture_output=True, check=False)

    def test_macos_requires_the_binary(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            if sys.platform == "darwin":
                self.assertTrue(BINARY.is_file(), "the software signer is not built: run `%s` from the repository root" % BUILD)
                self.assertTrue(LINK.is_file(), "the link tool is not built: run `%s` from the repository root" % BUILD)
            else:
                done = self.mint(str(BINARY), root)
                self.assertEqual((done.returncode, ijson.loads(done.stdout)), (2, {"error": "signer_unavailable"}))
                self.assertEqual(list(root.iterdir()), [])
                done = self.add_device(root)
                self.assertEqual((done.returncode, ijson.loads(done.stdout)), (2, {"error": "signer_unavailable"}))
                self.assertEqual(list(root.iterdir()), [])

    def add_device(self, root):
        value = {"original": {}, "parent": {"id": encoding.hashstr(b"x"), "performer": None}, "person": "alice",
                 "label": "throwaway software key new", "signers": [str(root / "alice")]}
        return subprocess.run([sys.executable, "-I", str(TOOL), "add-device", "--signer", str(BINARY), "--link", str(LINK),
                               "--key", str(root / "new")], input=json.dumps(value).encode(), capture_output=True, check=False)


def mint_org(root):
    """tmp-acme minted with the signer (`mint --signer --keys`) and assembled by the builder: the one setup both
    test classes below start from. Everything the tests read of it is on the returned object."""
    org = SimpleNamespace(root=root, keys=root / "keys", out=root / "out")
    done = subprocess.run([sys.executable, "-I", str(TOOL), "mint", "--signer", str(BINARY), "--keys", str(org.keys),
                           str(org.out)], input=json.dumps(INPUT).encode(), capture_output=True, check=False)
    org.minted = done
    if done.returncode != 0:
        raise AssertionError("mint failed: %r %r" % (done.stdout, done.stderr))
    org.result = ijson.loads(done.stdout)
    report = io.BytesIO()
    org.vitni = Es256Vitni()
    status = genesis_build.main(["assemble", str(org.out / "draft.json"), *sorted(str(p) for p in org.out.glob("receipt-*.json")),
                                 "--out", str(root / "ceremony")], io.BytesIO(b""), report, org.vitni)
    if status != 0:
        raise AssertionError("assemble failed: %r" % report.getvalue())
    org.original = ijson.loads((root / "ceremony" / "original.json").read_bytes())
    org.lineage = ijson.loads((root / "ceremony" / "lineage.json").read_bytes())["lineage"]
    org.doc = org.original["doc"]
    org.id = genesis.doc_hash(org.doc)
    org.home = {}   # person -> key directory
    org.kid = {}
    for kid, index in org.result["keys"].items():
        person = next(d["person"] for d in org.doc["devices"] if d["kid"] == kid)
        org.home[person], org.kid[person] = org.keys / index, kid
    return org


@unittest.skipUnless(sys.platform == "darwin", "the software signer is built where Swift is: macOS")
class Minted(unittest.TestCase):
    """One minted org, shared by the tests of a class, and the checker's own commands over it."""

    @classmethod
    def setUpClass(cls):
        need_binary()
        cls.tmp = tempfile.TemporaryDirectory()
        org = mint_org(Path(cls.tmp.name))
        cls.root, cls.keys, cls.out, cls.minted, cls.result = org.root, org.keys, org.out, org.minted, org.result
        cls.vitni, cls.original, cls.lineage, cls.doc, cls.org = org.vitni, org.original, org.lineage, org.doc, org.id
        cls.home, cls.kid = org.home, org.kid

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def head(self, acts=()):
        """The head the checker names for the org over the act texts `acts`: the checker's own `head` command
        (VR-19), never test code."""
        value = {"acts": list(acts), "lineage": self.lineage, "next": "no", "now": now_text(), "org": self.org,
                 "pin": self.probe(), "synced_at": now_text(), "tip_statement": None}
        got = commands.table(commands.Build(True, False), self.vitni)["head"].handler(value)
        self.assertEqual(got["reason"], "ok")
        return got["head"]

    def probe(self):
        line = pinfile.line(self.org, self.org, self.doc["profile"])
        return {"bytes_b64": b64(line), "filename": orgmod.pin_filename(self.org), "org": self.org,
                "owner_ok": True, "reason": "ok"}

    def admit(self, item, docs=None, acts=()):
        """`admit` of `item` into a store that holds the original, or into `docs` when given, and the act texts `acts`."""
        table = commands.admission(commands.Build(False, False), self.vitni)
        return table["admit"].handler({"acts": list(acts), "docs": [self.original] if docs is None else docs, "org": self.org, "item": item})


class SoftwareSigner(Minted):
    """The acts the minted keys sign later."""

    def test_mint_asks_the_signer_for_keygen_and_sign(self):
        self.assertEqual(sorted(self.result["keys"].values()), ["0", "1", "2"])
        self.assertEqual(sorted(self.result["signed"]), sorted(self.result["keys"]))
        self.assertEqual(sorted(p.name for p in self.keys.iterdir()), ["0", "1", "2"])
        for home in self.home.values():
            self.assertEqual(sorted(p.name for p in home.iterdir()), ["key.json", "org.json", "prompt.lock"])
        self.assertEqual(sorted(p.name for p in self.out.iterdir()),
                         sorted(["draft.json"] + ["receipt-%s.json" % kid for kid in self.result["signed"]]))
        shown = self.minted.stderr.decode()   # the person sees each render and each key line
        for person in PEOPLE:
            self.assertIn("for %s, class" % person, shown)

    def test_minted_keys_sign_later_with_the_same_kid(self):
        draft = {"method": DECISION, "org": self.org, "head": self.head(), "expires_in_s": "3600",
                 "body": {"action": "ratify ruling", "consumer": "notes", "subject": "ruling-0001"}}
        status, signed, _ = sign(self.home["bob"], draft, {"decision_b64": b64(CONTENT)})
        self.assertEqual(status, 0)
        header = ijson.loads(encoding.b64u_decode(signed["jws"].split(".")[0]))
        self.assertEqual(header["kid"], self.kid["bob"])

    def test_minted_keys_are_bound_to_the_minted_org(self):
        for person, home in self.home.items():
            with self.subTest(person=person):
                self.assertEqual(ijson.loads((home / "org.json").read_bytes()), {"org": self.org, "v": "1"})

    def test_signer_made_receipts_admit_ok(self):   # CF-11
        got = self.admit(self.original, docs=[])
        self.assertEqual((got["reason"], got["store"]), ("ok", self.original))
        argv = verifier.INSTALLED.get(sys.platform)
        try:
            verifier.check_admin_owned(argv[0])
            branch = "an administrator-owned vitni is installed at its fixed path"
        except (TypeError, verifier.VerifierUnavailable):
            branch = "no usable vitni is installed at its fixed path"
        report, out = io.BytesIO(), self.root / "real"
        status = genesis_build.main(["assemble", str(self.out / "draft.json"), *sorted(str(p) for p in self.out.glob("receipt-*.json")),
                                     "--out", str(out)], io.BytesIO(b""), report, verifier.VitniCli.installed())
        result = ijson.loads(report.getvalue())
        if branch.startswith("an"):
            self.assertEqual((status, result["state"]), (0, "complete"), branch)
            item = ijson.loads((out / "original.json").read_bytes())
            real = commands.admission(commands.Build(False, False), verifier.VitniCli.installed())["admit"]
            self.assertEqual(real.handler({"acts": [], "docs": [], "org": self.org, "item": item})["reason"], "ok", branch)
        else:
            self.assertEqual((status, result, out.exists()), (2, {"error": "verifier_unavailable"}, False), branch)

    def removal(self):
        """alice's device.remove of carol's key and bob's endorsement of it, both made by the signer."""
        head = self.head()
        draft = {"method": "local:handsal.device.remove", "org": self.org, "body": {"kid": self.kid["carol"], "person": "carol"},
                 "parent": {"id": head["id"], "performer": None}}
        status, primary, _ = sign(self.home["alice"], draft)
        self.assertEqual(status, 0)
        endorse = {"method": "local:handsal.act.endorse", "org": self.org, "body": {"act": primary["receipt_id"]}, "head": head,
                   "parent": {"id": primary["receipt_id"], "performer": "alice"}}
        status, endorsement, _ = sign(self.home["bob"], endorse, {"act": primary["jws"]})
        self.assertEqual(status, 0)
        return primary, endorsement

    def test_device_remove_with_endorsements_reaches_quorum_and_admits(self):
        primary, endorsement = self.removal()
        alone = self.admit({"act": primary["jws"], "sigs": []})
        self.assertEqual(alone["reason"], "act_not_valid")
        got = self.admit({"act": primary["jws"], "sigs": [endorsement["jws"]]})
        self.assertEqual(got["reason"], "ok")

    def test_check_act_passes_with_the_returned_receipt_id(self):   # SG-06 S2
        draft = {"method": DECISION, "org": self.org, "head": self.head(), "expires_in_s": "3600",
                 "body": {"action": "ratify ruling", "consumer": "notes", "subject": "ruling-0001"}}
        status, signed, _ = sign(self.home["alice"], draft, {"decision_b64": b64(CONTENT)})
        self.assertEqual(status, 0)
        value = {"acts": [], "action": "ratify ruling", "consumer": "notes", "decision_b64": b64(CONTENT),
                 "expect_method": DECISION, "jws": signed["jws"], "lineage": self.lineage, "next": "no", "now": now_text(),
                 "org": self.org, "pin": self.probe(), "seen": [], "subject": "ruling-0001", "synced_at": now_text(),
                 "tip_statement": None}
        got = commands.table(commands.Build(True, False), self.vitni)["check-act"].handler(value)
        self.assertEqual(got, {"class": "apple-se-bio", "reason": "ok", "receipt_id": signed["receipt_id"], "valid": True})

    def refused(self, home, draft, attachments=None):
        status, answer, stderr = sign(home, draft, attachments)
        self.assertEqual((status, answer, stderr), (2, {"error": "identity_mismatch"}, b""))   # nothing shown, nothing signed

    def test_a_foreign_org_act_is_refused_end_to_end(self):
        foreign = encoding.hashstr(b"another org")
        draft = {"method": DECISION, "org": foreign, "head": {"id": foreign, "kind": "chain"}, "expires_in_s": "3600",
                 "body": {"action": "ratify ruling", "consumer": "notes", "subject": "ruling-0001"}}
        self.refused(self.home["alice"], draft, {"decision_b64": b64(CONTENT)})
        with tempfile.TemporaryDirectory() as tmp:   # a key that is not bound yet signs nothing but a tmp genesis
            fresh = Path(tmp) / "fresh"
            status, out, _ = run_signer("keygen", fresh, {"label": "throwaway software key fresh", "person": "alice"})
            self.assertEqual(status, 0)
            pub = ijson.loads(out)
            remove = {"method": "local:handsal.device.remove", "org": self.org, "body": {"kid": self.kid["carol"], "person": "carol"},
                      "parent": {"id": self.org, "performer": None}}
            self.refused(fresh, remove)
            bob = json.loads((ROOT / "tools" / "tests" / "data" / "genesis_pubkeys.json").read_text(encoding="utf-8"))
            spec = {"name": "acme", "members": [{"id": p, "role": "maintainer"} for p in PEOPLE],
                    "devices": [{"person": "alice", "label": "alice mac", "pubkey": pub},
                                {"person": "bob", "label": "bob mac", "pubkey": bob["bob"]},
                                {"person": "carol", "label": "carol mac", "pubkey": bob["carol"]}]}
            made = genesis_build.compose(genesis_build.read_input(spec), profiles.load())
            sign_in = genesis_build.sign_input(made["document"])
            self.refused(fresh, sign_in["draft"], sign_in["attachments"])
            self.assertEqual(sorted(p.name for p in fresh.iterdir()), ["key.json"])   # a refusal binds nothing (no org.json) and takes no lock

    def test_mint_output_carries_no_scalar(self):
        scalars = []
        for home in self.home.values():
            key = json.loads((home / "key.json").read_text(encoding="utf-8"))
            scalars += [int.from_bytes(encoding.b64u_decode(key[name]), "big") for name in ("sign_scalar", "agree_scalar")]
        self.assertEqual(len(scalars), 6)
        files = [p.read_bytes() for p in sorted(self.out.iterdir())]
        draft = {"method": DECISION, "org": self.org, "head": self.head(), "expires_in_s": "3600",
                 "body": {"action": "ratify ruling", "consumer": "notes", "subject": "ruling-0001"}}
        status, out, err = run_signer("sign", self.home["alice"], {"attachments": {"decision_b64": b64(CONTENT)}, "draft": draft})
        self.assertEqual(status, 0)
        keygen = run_signer("pubkey", self.home["alice"])
        self.assertEqual(leaks(scalars, self.minted.stdout, self.minted.stderr, out, err, keygen[1], keygen[2], *files), [])


TERMINAL_TIMEOUT = 120   # seconds a run may take, and again for the terminal to be let go: a hang fails, it never waits


def with_terminal(argv, stdin, timeout=TERMINAL_TIMEOUT):
    """`(CompletedProcess, terminal bytes)` of `argv` run with a controlling terminal of its own, which is where
    handsal-link draws its code. The builder has no terminal logic: the harness gives the whole process tree one.
    `os.openpty` and a new session whose preexec step takes the slave as controlling terminal (TIOCSCTTY; the step
    runs in the child before its descriptors are closed, so the slave needs no `pass_fds`); stdout stays a separate
    pipe, so the result line is never mixed with the drawing (`pty.fork` would put it on the terminal). The thread
    that drains the master starts after the child exists, so the child's setup never runs beside it: the terminal
    buffer is small and the drawing would block. Nothing waits without a bound: a program that does not exit within
    `timeout` seconds, or a process that still holds the terminal that long after it exits, is a failure that
    names it, and the whole process group is killed."""
    master, slave = os.openpty()
    seen, stop, reader, proc = [], threading.Event(), None, None

    def drain():
        while not stop.is_set():
            if not select.select([master], [], [], 0.1)[0]:
                continue
            try:
                data = os.read(master, 65536)
            except OSError:   # EIO: the last process holding the slave is gone
                return
            if not data:
                return
            seen.append(data)

    def kill():
        try:
            os.killpg(proc.pid, signal.SIGKILL)   # the child leads its own session, so its pid is the group
        except ProcessLookupError:
            pass

    try:
        proc = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True, preexec_fn=lambda: fcntl.ioctl(slave, termios.TIOCSCTTY, 0))
        reader = threading.Thread(target=drain)
        reader.start()
        try:
            out, err = proc.communicate(stdin, timeout=timeout)
        except subprocess.TimeoutExpired:
            kill()
            proc.communicate()
            raise AssertionError("%s did not exit within %s seconds: its process group was killed" % (argv[0], timeout)) from None
        os.close(slave)   # the parent's copy, so the last holder going away ends the drain
        slave = None
        reader.join(timeout)
        held = reader.is_alive()
        if held:
            kill()
    finally:
        if slave is not None:
            os.close(slave)
        stop.set()
        if reader is not None:
            reader.join()
        os.close(master)
        if proc is not None and proc.poll() is None:
            kill()
            proc.wait()
    if held:
        raise AssertionError("a process still holds the terminal of %s %s seconds after it exited: its group was killed" % (argv[0], timeout))
    return subprocess.CompletedProcess(argv, proc.returncode, out, err), b"".join(seen)


class Terminal(unittest.TestCase):
    """The harness itself: a hang is a loud failure that names what hung, and nothing is left running."""

    def test_a_program_that_never_exits_fails_loudly_and_is_killed(self):
        began = time.monotonic()
        with self.assertRaises(AssertionError) as caught:
            with_terminal(["sleep", "30"], b"", timeout=1)
        self.assertIn("sleep", str(caught.exception))
        self.assertLess(time.monotonic() - began, 15)

    def test_an_orphan_that_keeps_the_output_open_fails_loudly_and_is_killed(self):
        began = time.monotonic()
        with self.assertRaises(AssertionError) as caught:
            with_terminal(["sh", "-c", "trap '' HUP; sleep 30 &"], b"", timeout=1)   # sh exits, its child ignores the hangup and holds stdout
        self.assertIn("sh", str(caught.exception))
        self.assertLess(time.monotonic() - began, 15)

    def test_a_program_that_ends_returns_its_output_and_the_terminal_bytes(self):
        done, terminal = with_terminal(["sh", "-c", "printf out; printf err >&2; printf tty > /dev/tty"], b"")
        self.assertEqual((done.returncode, done.stdout, done.stderr, terminal), (0, b"out", b"err", b"tty"))


def add_device(org, home, signers, label="throwaway software key new", person="alice", parent=None):
    """`(CompletedProcess, terminal bytes)` of `add-device` for `org` (from `mint_org`): a new key of `person` in
    `home`, the primary by `signers[0]`, endorsements by the others."""
    value = {"original": org.doc, "parent": parent or {"id": org.id, "performer": None}, "person": person, "label": label,
             "signers": [str(path) for path in signers]}
    argv = [sys.executable, "-I", str(TOOL), "add-device", "--signer", need_binary(), "--link", need_link(), "--key", str(home)]
    return with_terminal(argv, json.dumps(value).encode())


class DeviceAdd(Minted):
    """alice gets a second device through the builder, and the checker admits the group."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.new = cls.root / "alice-2"
        cls.done, cls.terminal = add_device(SimpleNamespace(doc=cls.doc, id=cls.org), cls.new, [cls.home["alice"], cls.home["bob"]])
        cls.added = ijson.loads(cls.done.stdout) if cls.done.returncode == 0 else None

    def test_add_device_admits(self):
        self.assertEqual((self.done.returncode, self.added is not None), (0, True), (self.done.stdout, self.done.stderr))
        self.assertEqual(sorted(self.added), ["admit", "kid", "link_code_hash"])
        self.assertEqual(self.admit(self.added["admit"])["reason"], "ok")
        self.assertEqual(ijson.loads((self.new / "org.json").read_bytes()), {"org": self.org, "v": "1"})
        self.assertEqual(self.added["kid"], ijson.loads(run_signer("pubkey", self.new)[1])["kid"])
        self.assertIn(b"Link code", self.terminal)   # the person saw the code on the terminal, not on stdout
        self.assertNotIn(b"Link code", self.done.stdout)
        self.assertEqual(sorted(self.added["admit"]), ["act", "sigs"])
        self.assertEqual(len(self.added["admit"]["sigs"]), 2)   # bob's endorsement, then the new key's own

    def group(self):
        return [self.added["admit"]["act"], *self.added["admit"]["sigs"]]

    def test_the_new_key_signs_an_act_that_admits(self):
        group = self.group()
        head = self.head(acts=group)
        draft = {"method": "local:handsal.device.remove", "org": self.org, "body": {"kid": self.kid["carol"], "person": "carol"},
                 "parent": {"id": head["id"], "performer": "alice"}}
        status, primary, _ = sign(self.new, draft)
        self.assertEqual(status, 0)
        endorse = {"method": "local:handsal.act.endorse", "org": self.org, "body": {"act": primary["receipt_id"]}, "head": head,
                   "parent": {"id": primary["receipt_id"], "performer": "alice"}}
        status, endorsement, _ = sign(self.home["bob"], endorse, {"act": primary["jws"]})
        self.assertEqual(status, 0)
        header = ijson.loads(encoding.b64u_decode(primary["jws"].split(".")[0]))
        self.assertEqual(header["kid"], self.added["kid"])
        alone = self.admit({"act": primary["jws"], "sigs": []}, acts=group)
        self.assertEqual(alone["reason"], "act_not_valid")
        got = self.admit({"act": primary["jws"], "sigs": [endorsement["jws"]]}, acts=group)
        self.assertEqual(got["reason"], "ok")

    def test_add_device_output_carries_no_scalar(self):
        key = json.loads((self.new / "key.json").read_text(encoding="utf-8"))
        scalars = [int.from_bytes(encoding.b64u_decode(key[name]), "big") for name in ("sign_scalar", "agree_scalar")]
        draft = {"method": DECISION, "org": self.org, "head": self.head(acts=self.group()), "expires_in_s": "3600",
                 "body": {"action": "ratify ruling", "consumer": "notes", "subject": "ruling-0001"}}
        status, out, err = run_signer("sign", self.new, {"attachments": {"decision_b64": b64(CONTENT)}, "draft": draft})
        self.assertEqual(status, 0)
        self.assertEqual(leaks(scalars, self.done.stdout, self.done.stderr, self.terminal, out, err), [])


def fabricated(draft, kid, performer, attachments=None):
    """The JWS of an act nobody signed: the signer's own `emit` payload for `draft`, and 64 zero bytes as the
    signature. The signer reads an attached act key-free and only checks that the signature is 64 bytes, so this is
    enough to put a foreign or invented act in front of it. It is never admitted anywhere."""
    fixed = {"kid": kid, "nonce": encoding.hashstr(os.urandom(8)), "performer": performer, "ts": now_text()}
    status, out, _ = run_signer("emit", "/nonexistent", {"attachments": attachments or {}, "draft": draft, "fixed": fixed})
    assert status == 0, out
    payload = bytes.fromhex(ijson.loads(out)["payload_hex"])
    header = emit.emit_subset({"alg": "ES256", "kid": kid})
    return ".".join((encoding.b64u_encode(header), encoding.b64u_encode(payload), encoding.b64u_encode(bytes(64))))


def throwaway_document(name, people=PEOPLE):
    """An original document called `name`, listing the fixture keys of `people` (nobody here holds their scalars)."""
    keys = json.loads(PUBKEYS.read_text(encoding="utf-8"))
    spec = {"name": name, "members": [{"id": p, "role": "maintainer"} for p in people], "persons": "2", "relays": [],
            "devices": [{"person": p, "label": "%s %s" % (name, p), "pubkey": keys[p]} for p in people]}
    return genesis_build.compose(spec, profiles.load())["document"]


class DeviceAddNegatives(Minted):
    """What the signer refuses, with the binary itself: an unbound key signs the endorsement of a device.add that
    names it only if the facts of an entry are all there. Each refusal is exit 2, `identity_mismatch`, nothing
    shown (empty stderr), and no `org.json`. The primaries are fabricated, see `fabricated`."""

    def fresh(self, name):
        """A new unbound key of alice and its public key."""
        home = self.root / name
        status, out, _ = run_signer("keygen", home, {"label": "throwaway software key " + name, "person": "alice"})
        self.assertEqual(status, 0)
        return home, ijson.loads(out)

    def primary(self, org, pub, performer="alice"):
        """`(jws, id, parent)` of a fabricated device.add of `org` that names the key `pub` for alice."""
        body = {**pub, "label": "throwaway software key new", "link_code_hash": encoding.hashstr(b"a link code"), "person": "alice"}
        parent = {"id": org, "performer": None}
        draft = {"body": body, "method": "local:handsal.device.add", "org": org, "parent": parent}
        jws = fabricated(draft, self.kid["alice"], performer)
        return jws, parent

    def endorse(self, org, jws, parent):
        act = ijson.loads(encoding.b64u_decode(jws.split(".")[1]))
        receipt_id = envelope.receipt_id(encoding.b64u_decode(jws.split(".")[1]))
        self.assertEqual(act["performer_id"], "alice")
        return {"body": {"act": receipt_id}, "head": {"id": parent["id"], "kind": "chain"}, "method": "local:handsal.act.endorse",
                "org": org, "parent": {"id": receipt_id, "performer": "alice"}}

    def pop(self, home, org, jws, parent, **attachments):
        return sign(home, self.endorse(org, jws, parent), {"act": jws, **attachments})

    def refused(self, answer):
        status, body, stderr = answer
        self.assertEqual((status, body, stderr), (2, {"error": "identity_mismatch"}, b""))

    def unbound(self, home):
        self.assertFalse((home / "org.json").exists())

    def test_the_facts_of_an_entry_make_the_signer_sign(self):   # the control: every negative below changes one fact
        home, pub = self.fresh("control")
        jws, parent = self.primary(self.org, pub)
        status, signed, _ = self.pop(home, self.org, jws, parent, original=self.doc)
        self.assertEqual(status, 0)
        self.assertEqual(ijson.loads((home / "org.json").read_bytes()), {"org": self.org, "v": "1"})

    def test_pop_with_a_non_tmp_original(self):
        home, pub = self.fresh("non-tmp")
        acme = throwaway_document("acme")
        org = genesis.doc_hash(acme)
        jws, parent = self.primary(org, pub)
        self.refused(self.pop(home, org, jws, parent, original=acme))
        self.unbound(home)

    def test_pop_for_another_kid(self):
        home, _ = self.fresh("another-kid")
        _, other = self.fresh("someone-else")
        jws, parent = self.primary(self.org, other)
        self.refused(self.pop(home, self.org, jws, parent, original=self.doc))
        self.unbound(home)

    def test_pop_without_original(self):
        home, pub = self.fresh("no-original")
        jws, parent = self.primary(self.org, pub)
        self.refused(self.pop(home, self.org, jws, parent))
        self.unbound(home)

    def test_pop_with_a_number_as_original(self):
        # A JSON number never reaches the signer's core: the canonical subset refuses it anywhere in stdin, so it
        # is `schema_refused` at the door. Any other non-object `original` gives the refusal of an entry.
        home, pub = self.fresh("not-an-object")
        jws, parent = self.primary(self.org, pub)
        draft = self.endorse(self.org, jws, parent)
        raw = b'{"attachments":{"act":%s,"original":1},"draft":%s}' % (json.dumps(jws).encode(), emit.emit_result(draft))
        done = subprocess.run([need_binary(), "sign"], input=raw, capture_output=True, env={HOME: str(home)}, check=False)
        self.assertEqual((done.returncode, ijson.loads(done.stdout), done.stderr), (2, {"error": "schema_refused"}, b""))
        for original in ("a document", None, [], {}):
            with self.subTest(original=original):
                self.refused(self.pop(home, self.org, jws, parent, original=original))
        self.unbound(home)

    def test_pop_with_an_original_of_another_org(self):
        home, pub = self.fresh("another-org")
        beta = throwaway_document("tmp-beta")
        jws, parent = self.primary(self.org, pub)
        self.refused(self.pop(home, self.org, jws, parent, original=beta))
        self.unbound(home)

    def test_bound_key_cannot_enter_a_second_org(self):
        home, pub = self.fresh("second-org")
        jws, parent = self.primary(self.org, pub)
        self.assertEqual(self.pop(home, self.org, jws, parent, original=self.doc)[0], 0)
        bound = (home / "org.json").read_bytes()
        beta = throwaway_document("tmp-beta")
        org = genesis.doc_hash(beta)
        jws, parent = self.primary(org, pub)
        self.refused(self.pop(home, org, jws, parent, original=beta))
        self.assertEqual((home / "org.json").read_bytes(), bound)

    def test_tmp_genesis_not_listing_the_key(self):
        home, _ = self.fresh("not-listed")
        doc = throwaway_document("tmp-other")
        sign_in = genesis_build.sign_input(doc)
        self.refused(sign(home, sign_in["draft"], sign_in["attachments"]))
        self.unbound(home)


if __name__ == "__main__":
    unittest.main()
