"""The software signer, driven by the throwaway tool and judged by the checker (conformance proof).

Where Swift exists (macOS) the binary signer/apple/.build/debug/handsal-sign-software must be there: its absence is a
failure with the build command in the message, never a skip and never the unavailable branch. Anywhere else the
tool must say `signer_unavailable` and leave nothing behind.
"""
import base64
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import genesis_build  # noqa: E402,F401  (first: it pins the checker of this checkout)
from handsal_check import (commands, emit, encoding, genesis, ijson, org as orgmod, pinfile, profiles,  # noqa: E402
                           verifier)

from .fixture_receipts import Es256Vitni  # noqa: E402

TOOL = TOOLS / "genesis_throwaway.py"
BINARY = ROOT / "signer" / "apple" / ".build" / "debug" / "handsal-sign-software"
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
            else:
                done = self.mint(str(BINARY), root)
                self.assertEqual((done.returncode, ijson.loads(done.stdout)), (2, {"error": "signer_unavailable"}))
                self.assertEqual(list(root.iterdir()), [])


@unittest.skipUnless(sys.platform == "darwin", "the software signer is built where Swift is: macOS")
class SoftwareSigner(unittest.TestCase):
    """One minted org, shared: mint, assemble, and the acts its keys sign later."""

    @classmethod
    def setUpClass(cls):
        need_binary()
        cls.tmp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.tmp.name)
        cls.keys, cls.out = cls.root / "keys", cls.root / "out"
        done = subprocess.run([sys.executable, "-I", str(TOOL), "mint", "--signer", str(BINARY), "--keys", str(cls.keys),
                               str(cls.out)], input=json.dumps(INPUT).encode(), capture_output=True, check=False)
        cls.minted = done
        if done.returncode != 0:
            raise AssertionError("mint failed: %r %r" % (done.stdout, done.stderr))
        cls.result = ijson.loads(done.stdout)
        report = io.BytesIO()
        cls.vitni = Es256Vitni()
        status = genesis_build.main(["assemble", str(cls.out / "draft.json"), *sorted(str(p) for p in cls.out.glob("receipt-*.json")),
                                     "--out", str(cls.root / "ceremony")], io.BytesIO(b""), report, cls.vitni)
        if status != 0:
            raise AssertionError("assemble failed: %r" % report.getvalue())
        cls.original = ijson.loads((cls.root / "ceremony" / "original.json").read_bytes())
        cls.lineage = ijson.loads((cls.root / "ceremony" / "lineage.json").read_bytes())["lineage"]
        cls.doc = cls.original["doc"]
        cls.org = genesis.doc_hash(cls.doc)
        cls.home = {}   # person -> key directory
        cls.kid = {}
        for kid, index in cls.result["keys"].items():
            person = next(d["person"] for d in cls.doc["devices"] if d["kid"] == kid)
            cls.home[person], cls.kid[person] = cls.keys / index, kid

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def head(self):
        """The head the checker names for the org: the checker's own `head` command (VR-19), never test code."""
        value = {"acts": [], "lineage": self.lineage, "next": "no", "now": now_text(), "org": self.org,
                 "pin": self.probe(), "synced_at": now_text(), "tip_statement": None}
        got = commands.table(commands.Build(True, False), self.vitni)["head"].handler(value)
        self.assertEqual(got["reason"], "ok")
        return got["head"]

    def probe(self):
        line = pinfile.line(self.org, self.org, self.doc["profile"])
        return {"bytes_b64": b64(line), "filename": orgmod.pin_filename(self.org), "org": self.org,
                "owner_ok": True, "reason": "ok"}

    def admit(self, item, docs=None):
        """`admit` of `item` into a store that holds the original, or into `docs` when given."""
        table = commands.admission(commands.Build(False, False), self.vitni)
        return table["admit"].handler({"acts": [], "docs": [self.original] if docs is None else docs, "org": self.org, "item": item})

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


if __name__ == "__main__":
    unittest.main()
