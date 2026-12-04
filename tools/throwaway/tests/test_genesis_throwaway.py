"""The throwaway genesis tool: software keys that sign receipts the checker accepts.

The tool holds no rule. It fills the signer's payload from the checker's own constants, and the checker's reader
decides whether a receipt counts. A test compares against the signer's published bytes or against the checker.
"""
import ast
import contextlib
import importlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

ROOT = Path(__file__).resolve().parents[3]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import genesis_build  # noqa: E402,F401  (first: it pins the checker of this checkout)
import genesis_throwaway  # noqa: E402
from handsal_check import (commands, emit, encoding, genesis, genesis_check, genesis_sigs, ijson,  # noqa: E402
                           pinfile, profiles, render_genesis, verifier)

from . import fixture_receipts  # noqa: E402
from .fixture_receipts import Es256Vitni  # noqa: E402

VECTOR = ROOT / "conformance" / "vectors" / "jcs.emit-genesis-sign-original.json"
PYPROJECT = TOOLS / "throwaway" / "pyproject.toml"
PUBKEYS = ROOT / "tools" / "tests" / "data" / "genesis_pubkeys.json"
SOURCE = TOOLS / "genesis_throwaway.py"
# The order of the P-256 group, written here on its own: the tool's constant is checked against the curve, not
# against itself.
ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def imported_modules(path):
    """The top-level module name of every import in the source at `path` (ast, never a text search)."""
    names = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            names.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module.split(".")[0])
    return names


class Payload(unittest.TestCase):
    def test_emit_payload_equals_the_signer_vector_anchor(self):   # S3.18
        vector = json.loads(VECTOR.read_text(encoding="utf-8"))
        sign_in = {key: vector["input"][key] for key in ("attachments", "draft")}
        raw = fixture_receipts.emit_payload(sign_in, vector["input"]["fixed"])
        self.assertEqual(raw, bytes.fromhex(json.loads(vector["anchor"])["payload_hex"]))

    def test_a_change_document_has_no_payload(self):   # R3.11: originals only
        vector = json.loads(VECTOR.read_text(encoding="utf-8"))
        sign_in = {key: vector["input"][key] for key in ("attachments", "draft")}
        sign_in["attachments"]["document"]["prev"] = "uEiAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        with self.assertRaises(ValueError):
            fixture_receipts.emit_payload(sign_in, vector["input"]["fixed"])


class HighS:
    """A private key that signs like the real one but always answers the high form of S."""

    def __init__(self, inner):
        self.inner = inner

    def public_key(self):
        return self.inner.public_key()

    def sign(self, data, algorithm):
        r, s = decode_dss_signature(self.inner.sign(data, algorithm))
        return encode_dss_signature(r, max(s, ORDER - s))


def org_with(key):
    """A pure document (no validation) that lists `key` and two public test keys, and the signer input for it."""
    keys = json.loads(PUBKEYS.read_text(encoding="utf-8"))
    devices = [{"person": "alice", "label": "alice laptop", "pubkey": key.pubkey()},
               {"person": "bob", "label": "bob mac", "pubkey": keys["bob"]},
               {"person": "carol", "label": "carol mac", "pubkey": keys["carol"]}]
    spec = {"name": "tmp-acme", "members": [{"id": n, "role": "maintainer"} for n in ("alice", "bob", "carol")],
            "devices": devices, "persons": "2", "relays": []}
    doc = genesis_build.new_document(spec, profiles.load())
    return doc, genesis_build.sign_input(doc)


class Signing(unittest.TestCase):
    NONCE = encoding.hashstr(b"a nonce for the tests")
    TS = "2026-11-18T10:00:00Z"

    def forced(self):
        return fixture_receipts.SoftwareKey(HighS(ec.generate_private_key(ec.SECP256R1())),
                                             ec.generate_private_key(ec.SECP256R1()))

    def test_signature_is_low_s_self_verified_and_read_gated(self):   # S3.19
        wire = profiles.load().wire
        for name, key in (("random", fixture_receipts.SoftwareKey.generate()), ("forced high S", self.forced())):
            with self.subTest(key=name):
                message = b"the bytes to sign"
                raw = key.sign(message)
                self.assertEqual(len(raw), 64)
                self.assertTrue(verifier.is_low_s(raw))
                point = key.pubkey()["sign"]
                numbers = ec.EllipticCurvePublicNumbers(int.from_bytes(encoding.b64u_decode(point["x"]), "big"),
                                                        int.from_bytes(encoding.b64u_decode(point["y"]), "big"),
                                                        ec.SECP256R1())
                r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
                numbers.public_key().verify(encode_dss_signature(r, s), message, ec.ECDSA(hashes.SHA256()))
                doc, sign_in = org_with(key)
                made = fixture_receipts.receipt(key, sign_in, "alice", self.TS, self.NONCE, wire)
                doc_hash = genesis.doc_hash(doc)
                act = genesis_sigs.read(made["jws"], doc, doc_hash, doc_hash, wire)
                self.assertIsNotNone(act)
                self.assertEqual(act.kid, key.pubkey()["kid"])

    def test_the_forced_key_really_signs_the_high_form(self):   # the proof that the test above reaches the fold
        inner = ec.generate_private_key(ec.SECP256R1())
        _, s = decode_dss_signature(HighS(inner).sign(b"x", ec.ECDSA(hashes.SHA256())))
        self.assertGreater(s, ORDER // 2)

    def test_a_wrong_group_order_fails_loudly(self):   # the constant is checked at runtime, never trusted
        with mock.patch.object(fixture_receipts, "_N", ORDER - 2):
            with self.assertRaises(RuntimeError):
                self.forced().sign(b"the bytes to sign")

    def test_a_receipt_the_checker_refuses_is_a_runtime_error(self):   # S3.19
        key = fixture_receipts.SoftwareKey.generate()
        _, sign_in = org_with(key)
        with self.assertRaises(RuntimeError):
            fixture_receipts.receipt(key, sign_in, "alice", "yesterday", self.NONCE, profiles.load().wire)

    def test_the_header_is_the_one_exact_form_and_the_id_is_the_payload_hash(self):   # R3.11
        key = fixture_receipts.SoftwareKey.generate()
        _, sign_in = org_with(key)
        made = fixture_receipts.receipt(key, sign_in, "alice", self.TS, self.NONCE, profiles.load().wire)
        header, payload, _ = (encoding.b64u_decode(part) for part in made["jws"].split("."))
        self.assertEqual(header, b'{"alg":"ES256","kid":"%s"}' % key.pubkey()["kid"].encode("ascii"))
        self.assertEqual(made["receipt_id"], encoding.hashstr(payload))
        self.assertEqual(set(made), {"jws", "receipt_id"})

    def test_the_public_key_is_the_checker_shape(self):   # R3.3
        from handsal_check import devicekey
        pub = fixture_receipts.SoftwareKey.generate().pubkey()
        self.assertEqual(set(pub), {"agree", "class", "kid", "sign"})
        self.assertEqual(pub["class"], "apple-se-bio")
        self.assertIsNone(devicekey.defect(pub["kid"], pub["sign"], pub["agree"]))

    def test_the_public_key_has_the_same_shape_as_the_test_data(self):   # the data file holds the same kind of object
        keys = json.loads(PUBKEYS.read_text(encoding="utf-8"))
        made = fixture_receipts.SoftwareKey.generate().pubkey()
        for name, ours in keys.items():
            with self.subTest(key=name):
                self.assertEqual(set(made), set(ours))
                self.assertEqual({k: set(v) for k, v in made.items() if type(v) is dict},
                                 {k: set(v) for k, v in ours.items() if type(v) is dict})
                self.assertEqual(made["class"], ours["class"])
                self.assertEqual(len(made["kid"]), len(ours["kid"]))


class Source(unittest.TestCase):
    def test_no_signing_code_remains_in_mint(self):   # S3.10
        tree = ast.parse(SOURCE.read_text(encoding="utf-8"))
        defined = {node.name for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.ClassDef))}
        self.assertEqual(defined & {"SoftwareKey", "emit_payload", "_point", "receipt"}, set())
        names = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
        names |= {node.id for node in ast.walk(tree) if isinstance(node, ast.Name)}
        gone = {"_N", "DECLARED_CLASS", "generate_private_key", "ECDSA", "SECP256R1", "decode_dss_signature",
                "encode_dss_signature", "derive_private_key", "from_private_bytes", "from_private_numbers",
                "load_pem_private_key", "load_der_private_key", "seed", "randbytes", "is_low_s"}
        self.assertEqual(names & gone, set())
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
                text = node.value.decode("latin-1") if isinstance(node.value, bytes) else node.value
                self.assertIsNone(re.search(r"[0-9a-fA-F]{64}", text), text)

    def test_python_holds_no_class_literal(self):   # the class is the signer's word, read from `version`
        self.assertNotIn("apple-se-bio", SOURCE.read_text(encoding="utf-8"))

PEOPLE = ("alice", "bob", "carol")


class Org:
    """An org of three software devices, validated by the builder core, with a receipt for any of them."""

    NONCE = encoding.hashstr(b"a nonce for the tests")

    def __init__(self):
        self.profile_set = profiles.load()
        self.keys = {p: fixture_receipts.SoftwareKey.generate() for p in PEOPLE}
        spec = {"name": "tmp-acme", "members": [{"id": p, "role": "maintainer"} for p in PEOPLE],
                "devices": [{"person": p, "label": "throwaway software key " + p, "pubkey": k.pubkey()}
                            for p, k in self.keys.items()], "persons": "2", "relays": []}
        self.made = genesis_build.compose(spec, self.profile_set)
        self.doc = self.made["document"]
        self.sign_in = genesis_build.sign_input(self.doc)

    def kid(self, person):
        return self.keys[person].pubkey()["kid"]

    def receipt(self, person, nonce=None):
        return fixture_receipts.receipt(self.keys[person], self.sign_in, person, "2026-11-18T10:00:00Z",
                                         nonce or self.NONCE, self.profile_set.wire)

    @staticmethod
    def file(made):
        return emit.emit_result(made) + b"\n"

    def files(self, *people):
        return {"receipt-%s.json" % p: self.file(self.receipt(p)) for p in people}

    def assemble(self, files, vitni=None):
        return genesis_build.assemble(self.doc, files, self.profile_set, vitni or Es256Vitni())


def resigned(made, signature):
    """`made` with its signature replaced: the same header and payload, so the receipt still names the document."""
    head, body, _ = made["jws"].split(".")
    return {"jws": ".".join((head, body, encoding.b64u_encode(signature))), "receipt_id": made["receipt_id"]}


class Assemble(unittest.TestCase):
    def test_assemble_partial_reports_exact_missing_kid(self):   # S2.3
        org = Org()
        result = org.assemble(org.files("alice", "bob"))
        self.assertEqual((result["state"], result["signed"], result["of"]), ("partial", 2, 3))
        self.assertEqual(result["missing"], [org.kid("carol")])
        self.assertNotIn("pin", result)
        self.assertEqual(set(result["files"].values()), {"counts"})

    def test_assemble_duplicate_kid_counts_once_and_is_named(self):   # S2.4
        org = Org()
        other = encoding.hashstr(b"another nonce")
        files = {"a.json": org.file(org.receipt("alice")), "b.json": org.file(org.receipt("alice", other))}
        result = org.assemble(files)
        self.assertEqual((result["state"], result["signed"]), ("partial", 1))
        self.assertEqual(result["files"], {"a.json": "counts", "b.json": "duplicate_kid"})

    def test_assemble_high_s_and_bad_signature_not_counted(self):   # S2.5
        org = Org()
        good = org.receipt("alice")
        raw = encoding.b64u_decode(good["jws"].rsplit(".", 1)[1])
        r, s = int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big")
        high = resigned(good, r.to_bytes(32, "big") + (ORDER - s).to_bytes(32, "big"))
        self.assertFalse(verifier.is_low_s(encoding.b64u_decode(high["jws"].rsplit(".", 1)[1])))
        bad = resigned(org.receipt("bob"), (1).to_bytes(32, "big") * 2)
        vitni = Es256Vitni()
        result = org.assemble({"high.json": org.file(high), "bad.json": org.file(bad)}, vitni)
        self.assertEqual(result["files"], {"bad.json": "not_counting", "high.json": "not_counting"})
        self.assertEqual((result["state"], result["signed"]), ("unsigned", 0))
        self.assertEqual(vitni.asked, 2)   # both reached vitni; the high S is refused by the checker's rule after

    def test_assemble_never_keys_by_receipt_id(self):   # S2.10
        org = Org()
        shared = encoding.hashstr(b"one id for two receipts")
        same_id = {name: org.file({**org.receipt(person), "receipt_id": shared})
                   for name, person in (("a.json", "alice"), ("b.json", "bob"))}
        self.assertEqual(org.assemble(same_id)["signed"], 2)
        first = org.receipt("alice")
        other_ids = {"a.json": org.file({**first, "receipt_id": encoding.hashstr(b"one")}),
                     "b.json": org.file({**first, "receipt_id": encoding.hashstr(b"two")})}
        result = org.assemble(other_ids)
        self.assertEqual((result["signed"], result["files"]), (1, {"a.json": "counts", "b.json": "duplicate_kid"}))

    def test_assemble_complete_pin_comes_only_from_checker_run(self):   # S2.7
        org = Org()
        files = org.files(*PEOPLE)
        result = org.assemble(files)
        self.assertEqual((result["state"], result["signed"], result["missing"]), ("complete", 3, []))
        self.assertEqual(set(result), {"document_hash", "hash12", "state", "signed", "of", "missing", "files", "pin"})
        sigs = sorted(ijson.loads(files[name])["jws"] for name in files)
        direct = genesis_check.run(genesis_check.GenesisInput([], [{"doc": org.doc, "sigs": sigs}]),
                                   org.profile_set, False, verifier.Memoized(Es256Vitni()))
        self.assertTrue(direct["valid"])
        self.assertEqual(result["pin"], direct["pin"])
        with mock.patch.object(pinfile, "line", return_value=b"marker line\n"):
            self.assertEqual(org.assemble(files)["pin"], "marker line\n")

    def test_a_complete_run_the_checker_refuses_returns_its_reason(self):   # I6: complete is the checker's word
        org = Org()
        refusing = mock.Mock(return_value={"pin": None, "reason": "genesis_unsigned", "valid": False})
        with mock.patch.object(genesis_check, "run", refusing):
            with self.assertRaises(genesis_build.Refusal) as caught:
                org.assemble(org.files(*PEOPLE))
        self.assertEqual(caught.exception.code, "genesis_unsigned")

    def test_assemble_verifier_unavailable_is_never_a_silent_skip(self):   # S2.9
        org = Org()
        with self.assertRaises(genesis_build.Refusal) as caught:
            org.assemble(org.files("alice"), verifier.Absent())
        self.assertEqual(caught.exception.code, "verifier_unavailable")


def run_main(argv, vitni):
    out = io.BytesIO()
    status = genesis_build.main(argv, io.BytesIO(b""), out, vitni)
    return status, ijson.loads(out.getvalue())


class AssembleCli(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.org = Org()
        self.draft = self.dir / "draft.json"
        self.draft.write_bytes(self.org.made["draft_bytes"])

    def receipts(self, *people):
        paths = []
        for name, raw in self.org.files(*people).items():
            (self.dir / name).write_bytes(raw)
            paths.append(str(self.dir / name))
        return paths

    def test_assemble_out_writes_one_ceremony_input_per_device(self):   # S2.8
        out = self.dir / "out"
        status, result = run_main(["assemble", str(self.draft), *self.receipts(*PEOPLE), "--out", str(out)], Es256Vitni())
        self.assertEqual((status, result["state"]), (0, "complete"))
        kids = sorted(d["kid"] for d in self.org.doc["devices"])
        self.assertEqual(sorted(p.name for p in out.iterdir()),
                         sorted(["lineage.json", "original.json"] + ["ceremony-%s.json" % k for k in kids]))
        lineage = ijson.loads((out / "lineage.json").read_bytes())
        self.assertEqual(set(lineage), {"acts", "lineage"})
        self.assertEqual(lineage["acts"], [])
        for kid in kids:
            raw = (out / ("ceremony-%s.json" % kid)).read_bytes()
            value = ijson.loads(raw)
            self.assertEqual(set(value), {"acts", "device_kid", "lineage"})
            self.assertEqual((value["device_kid"], value["lineage"]), (kid, lineage["lineage"]))
            self.assertEqual(raw, emit.emit_subset(value) + b"\n")
        self.assertEqual(lineage["lineage"][0]["sigs"], sorted(lineage["lineage"][0]["sigs"]))
        # the file is a valid `genesis-check` input and the checker gives the same pin
        table = commands.table(commands.Build(False, False), Es256Vitni())
        checked = table["genesis-check"].handler(lineage)
        self.assertEqual((checked["valid"], checked["pin"]), (True, result["pin"]))

    def test_assemble_out_writes_original_json_as_the_first_lineage_element(self):
        out = self.dir / "out"
        status, _ = run_main(["assemble", str(self.draft), *self.receipts(*PEOPLE), "--out", str(out)], Es256Vitni())
        self.assertEqual(status, 0)
        lineage = ijson.loads((out / "lineage.json").read_bytes())["lineage"]
        self.assertEqual((out / "original.json").read_bytes(), emit.emit_subset(lineage[0]) + b"\n")

    def admit(self, item, vitni, org):
        table = commands.admission(commands.Build(False, False), vitni)
        return table["admit"].handler({"acts": [], "docs": [], "org": org, "item": item})

    def test_the_checkers_admit_accepts_original_json_into_an_empty_store(self):   # CF-11 registration
        out = self.dir / "out"
        status, _ = run_main(["assemble", str(self.draft), *self.receipts(*PEOPLE), "--out", str(out)], Es256Vitni())
        self.assertEqual(status, 0)
        item = ijson.loads((out / "original.json").read_bytes())
        got = self.admit(item, Es256Vitni(), genesis.doc_hash(item["doc"]))
        self.assertEqual(got, {"reason": "ok", "store": item})

    def test_admit_of_original_json_with_real_vitni_or_asserts_verifier_unavailable(self):   # CF-11 registration
        argv = verifier.INSTALLED.get(sys.platform)
        try:
            verifier.check_admin_owned(argv[0])
            branch = "an administrator-owned vitni is installed at its fixed path"
        except (TypeError, verifier.VerifierUnavailable):
            branch = "no usable vitni is installed at its fixed path"
        out = self.dir / "out"
        status, result = run_main(["assemble", str(self.draft), *self.receipts(*PEOPLE), "--out", str(out)],
                                  verifier.VitniCli.installed())
        if branch.startswith("an"):
            self.assertEqual((status, result["state"]), (0, "complete"), branch)
            item = ijson.loads((out / "original.json").read_bytes())
            got = self.admit(item, verifier.VitniCli.installed(), genesis.doc_hash(item["doc"]))
            self.assertEqual(got, {"reason": "ok", "store": item}, branch)
        else:
            self.assertEqual((status, result, out.exists()), (2, {"error": "verifier_unavailable"}, False), branch)

    def test_assemble_out_writes_nothing_unless_complete(self):   # R2.6
        out = self.dir / "out"
        status, result = run_main(["assemble", str(self.draft), *self.receipts("alice"), "--out", str(out)], Es256Vitni())
        self.assertEqual((status, result["state"], out.exists()), (0, "partial", False))   # so no original.json either

    def test_assemble_out_never_replaces_a_directory(self):   # R2.6
        out = self.dir / "out"
        out.mkdir()
        status, result = run_main(["assemble", str(self.draft), *self.receipts(*PEOPLE), "--out", str(out)], Es256Vitni())
        self.assertEqual((status, result["error"], list(out.iterdir())), (2, "file_exists", []))

    def test_unavailable_verifiers_give_verifier_unavailable_through_main(self):   # S2.14
        receipts = self.receipts("alice")
        for name, vitni in (("absent", verifier.Absent()),
                            ("missing binary", verifier.VitniCli([sys.executable, "/nonexistent/vitni"], owner_check=None))):
            with self.subTest(verifier=name):
                status, result = run_main(["assemble", str(self.draft), *receipts], vitni)
                self.assertEqual((status, result), (2, {"error": "verifier_unavailable"}))

    def test_assemble_complete_with_real_vitni_or_asserts_verifier_unavailable(self):   # S2.6
        argv = verifier.INSTALLED.get(sys.platform)
        try:
            verifier.check_admin_owned(argv[0])
            branch = "an administrator-owned vitni is installed at its fixed path"
        except (TypeError, verifier.VerifierUnavailable):
            branch = "no usable vitni is installed at its fixed path"
        status, result = run_main(["assemble", str(self.draft), *self.receipts(*PEOPLE)], verifier.VitniCli.installed())
        if branch.startswith("an"):
            self.assertEqual((status, result["state"]), (0, "complete"), branch)
            direct = genesis_check.run(genesis_check.GenesisInput([], [{"doc": self.org.doc, "sigs": sorted(
                ijson.loads(raw)["jws"] for raw in (Path(p).read_bytes() for p in self.receipts(*PEOPLE)))}]),
                self.org.profile_set, False, verifier.Memoized(verifier.VitniCli.installed()))
            self.assertEqual(result["pin"], direct["pin"], branch)
        else:
            self.assertEqual((status, result), (2, {"error": "verifier_unavailable"}), branch)


LABEL = "throwaway software key"
SIGNER_VERSION = '{"class":"apple-se-bio","impl":"handsal-sign-software"}'


class Mint(unittest.TestCase):
    """Throwaway input over software devices, signed by an in-process stand-in for the signer. The stand-in
    records every call, so a refusal can be shown to come before any key exists."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.keys = str(self.root / "keys")
        self.out = str(self.root / "out")
        self.signer = fixture_receipts.FakeSigner()
        self.profile_set = profiles.load()

    def mint(self, value, signer=None):
        return genesis_throwaway.mint(value, self.profile_set, signer or self.signer, self.keys, self.out)

    @staticmethod
    def value(name="tmp-acme", people=PEOPLE, **changes):
        value = {"name": name, "members": [{"id": p, "role": "maintainer"} for p in people],
                 "devices": [{"person": p, "label": "%s %s" % (LABEL, p)} for p in people], "relays": ["r.example"]}
        value.update(changes)
        return value

    def refused(self, value, signer=None):
        with self.assertRaises(genesis_build.Refusal) as caught:
            self.mint(value, signer)
        return caught.exception

    def nothing_made(self):
        return (self.signer.keygens(), Path(self.out).exists(), Path(self.keys).exists())

    def test_name_without_tmp_prefix_is_refused_before_keygen(self):   # S3.1
        refusal = self.refused(self.value(name="acme"))
        self.assertEqual((refusal.code, self.nothing_made()), ("name_not_throwaway", ([], False, False)))

    def test_software_label_without_phrase_is_refused(self):   # S3.2
        value = self.value()
        value["devices"][1]["label"] = "bob laptop"
        refusal = self.refused(value)
        self.assertEqual((refusal.code, refusal.extra, self.nothing_made()), ("label_not_throwaway", {"device": 1}, ([], False, False)))
        value["devices"][1]["label"] = LABEL + " bob"
        self.assertEqual(len(self.mint(value)["receipts"]), 3)

    def test_marker_is_visible_in_render_line_one(self):   # S3.3
        self.assertLessEqual(len(genesis_build.THROWAWAY_PREFIX), 11)
        doc = self.mint(self.value())["document"]
        self.assertIn("tmp-acme", render_genesis.summary(doc, None).splitlines()[0])

    def test_throwaway_three_holders_validates_via_builder_core(self):   # S3.4
        out = self.mint(self.value())
        final = self.value()
        for device, pubkey in zip(final["devices"], self.signer.made):
            device["pubkey"] = pubkey
        core = genesis_build.compose(genesis_build.read_input(final), self.profile_set)
        self.assertEqual(out["draft_bytes"], core["draft_bytes"])
        kids = sorted(pubkey["kid"] for pubkey in self.signer.made)
        self.assertEqual((out["result"]["signed"], out["result"]["unsigned"]), (kids, []))
        self.assertEqual(sorted(out["receipts"]), kids)

    def test_throwaway_two_holders_returns_policy_unreachable(self):   # S3.5
        self.assertEqual(self.refused(self.value(people=("alice", "bob"))).code, "policy_unreachable")

    def test_mixed_org_with_real_pubkey_is_allowed(self):   # S3.6
        real = json.loads(PUBKEYS.read_text(encoding="utf-8"))["carol"]
        value = self.value()
        value["devices"][2] = {"person": "carol", "label": "carol mac", "pubkey": real}
        out = self.mint(value)
        self.assertEqual(len(self.signer.keygens()), 2)
        self.assertEqual((len(out["result"]["signed"]), out["result"]["unsigned"]), (2, [real["kid"]]))
        self.assertIn(real, [{k: d[k] for k in ("agree", "class", "kid", "sign")} for d in out["document"]["devices"]])
        self.assertEqual(sorted(out["result"]["keys"].values()), ["0", "1"])   # one key directory per software device

    def test_two_runs_produce_different_keys(self):   # S3.7
        first = self.mint(self.value())
        shutil.rmtree(self.out)
        shutil.rmtree(self.keys)
        second = self.mint(self.value())
        self.assertEqual(set(first["receipts"]) & set(second["receipts"]), set())
        self.assertNotEqual(first["result"]["draft_hash"], second["result"]["draft_hash"])

    def test_builder_and_throwaway_refuse_each_others_names(self):   # S3.11
        with self.assertRaises(genesis_build.Refusal) as caught:
            genesis_build.build(self.value(devices=[]), self.profile_set)
        self.assertEqual(caught.exception.code, "name_is_throwaway")
        self.assertEqual(self.refused(self.value(name="acme")).code, "name_not_throwaway")
        self.assertEqual(len(self.mint(self.value())["receipts"]), 3)

    def test_throwaway_unknown_input_key_refused(self):   # S3.16
        for key in ("witness", "profile", "classes", "policy", "prev", "extra"):
            with self.subTest(key=key):
                self.assertEqual(self.refused(self.value(**{key: "x"})).code, "malformed_input")
        value = self.value()
        value["devices"][0]["extra"] = "x"
        self.assertEqual(self.refused(value).code, "malformed_input")
        self.assertEqual(self.nothing_made(), ([], False, False))

    def test_every_refusal_before_keygen_never_reaches_the_signer_for_keys(self):
        class Strict(fixture_receipts.FakeSigner):
            def keygen(self, home, label, person):
                raise AssertionError("keygen was reached")

            def sign(self, home, sign_in):
                raise AssertionError("sign was reached")

        for name, value in (("name", self.value(name="acme")), ("shape", self.value(extra="x")),
                            ("label", self.value(devices=[{"person": "alice", "label": "alice laptop"}]))):
            with self.subTest(case=name):
                self.assertIsInstance(self.refused(value, Strict()), genesis_build.Refusal)
                self.assertEqual((Path(self.out).exists(), Path(self.keys).exists()), (False, False))

    def test_a_signer_that_is_not_the_software_one_is_unavailable(self):   # mint never drives the Touch ID signer
        signer = fixture_receipts.FakeSigner(impl="handsal-sign-swift")
        refusal = self.refused(self.value(), signer)
        self.assertEqual((refusal.code, signer.calls, Path(self.out).exists(), Path(self.keys).exists()),
                         ("signer_unavailable", [("version",)], False, False))

    def test_keys_and_dir_are_separate(self):   # extends S3.9
        out = self.mint(self.value())
        keys = Path(self.keys)
        self.assertEqual(keys.stat().st_mode & 0o777, 0o700)
        self.assertEqual(sorted(p.name for p in keys.iterdir()), ["0", "1", "2"])
        self.assertEqual(sorted(out["result"]["keys"].values()), ["0", "1", "2"])
        self.assertEqual(sorted(p.name for p in Path(self.out).iterdir()),
                         sorted(["draft.json"] + ["receipt-%s.json" % kid for kid in out["result"]["signed"]]))

    def test_a_failure_after_keygen_removes_what_the_run_made(self):   # R3.7
        with mock.patch.object(genesis_sigs, "read", return_value=None):   # the checker refuses the signer's receipt
            with self.assertRaises(RuntimeError):
                self.mint(self.value())
        self.assertEqual((len(self.signer.keygens()), Path(self.out).exists(), Path(self.keys).exists()), (3, False, False))
        self.assertEqual(self.refused(self.value(people=("alice", "bob"))).code, "policy_unreachable")
        self.assertEqual((Path(self.out).exists(), Path(self.keys).exists()), (False, False))

    def test_an_existing_directory_is_never_removed_by_a_refused_run(self):
        Path(self.keys).mkdir()
        (Path(self.keys) / "keep.txt").write_text("keep")
        self.assertEqual(self.refused(self.value()).code, "file_exists")
        self.assertEqual(([p.name for p in Path(self.keys).iterdir()], Path(self.out).exists(), self.signer.keygens()),
                         (["keep.txt"], False, []))
        shutil.rmtree(self.keys)
        Path(self.out).mkdir()
        self.assertEqual(self.refused(self.value()).code, "file_exists")
        self.assertEqual((Path(self.out).exists(), Path(self.keys).exists(), self.signer.keygens()), (True, False, []))


class Cli(unittest.TestCase):
    """`main` against a real child process: a script that answers like a signer, so the contract is the wire."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.log = self.root / "log"
        self.keys = self.root / "keys"
        self.out = self.root / "out"

    def script(self, version=SIGNER_VERSION, version_status=0, other='{"error":"identity_mismatch"}', other_status=2,
               mode=0o755, name="signer"):
        path = self.root / name
        path.write_text("#!/bin/sh\necho \"$1\" >> %s\ncase \"$1\" in\n  version) printf '%%s\\n' '%s'; exit %d;;\n"
                        "  *) printf '%%s\\n' '%s'; exit %d;;\nesac\n" % (self.log, version, version_status, other, other_status))
        path.chmod(mode)
        return str(path)

    def calls(self):
        return self.log.read_text().split() if self.log.exists() else []

    def run_main(self, args, value=None):
        stdout, stderr = io.BytesIO(), io.StringIO()
        raw = json.dumps(Mint.value() if value is None else value).encode()
        with contextlib.redirect_stderr(stderr):
            status = genesis_throwaway.main(["mint", *args], io.BytesIO(raw), stdout)
        return status, ijson.loads(stdout.getvalue()), stderr.getvalue()

    def mint(self, signer, keys=None, out=None):
        return self.run_main(["--signer", signer, "--keys", str(keys or self.keys), str(out or self.out)])

    def test_keys_dir_missing_or_relative_is_refused(self):
        signer = self.script()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr), self.assertRaises(SystemExit) as caught:
            genesis_throwaway.main(["mint", "--signer", signer, str(self.out)], io.BytesIO(b"{}"), io.BytesIO())
        self.assertEqual(caught.exception.code, 2)
        self.assertIn("--keys", stderr.getvalue())
        status, result, _ = self.run_main(["--signer", signer, "--keys", "keys", str(self.out)])
        self.assertEqual((status, result), (2, {"error": "keys_not_absolute"}))
        self.assertEqual((self.calls(), self.out.exists(), self.keys.exists()), ([], False, False))   # not even `version`

    def test_existing_keys_dir_is_refused(self):
        self.keys.mkdir()
        (self.keys / "keep.txt").write_text("keep")
        status, result, _ = self.mint(self.script())
        self.assertEqual((status, result["error"], self.calls()), (2, "file_exists", ["version"]))
        self.assertEqual(([p.name for p in self.keys.iterdir()], self.out.exists()), (["keep.txt"], False))

    def test_throwaway_cli_refuses_existing_output_before_keygen(self):   # S3.15
        self.out.mkdir()
        (self.out / "keep.txt").write_text("keep")
        status, result, _ = self.mint(self.script())
        self.assertEqual((status, result["error"], self.calls()), (2, "file_exists", ["version"]))
        self.assertEqual(([p.name for p in self.out.iterdir()], self.keys.exists()), (["keep.txt"], False))

    def test_missing_signer_is_signer_unavailable(self):
        wrong = '{"class":"apple-se-bio","impl":"handsal-sign-swift"}'
        cases = {"relative path": "signer", "missing file": str(self.root / "absent"),
                 "not executable": self.script(mode=0o644, name="plain"),
                 "version exits nonzero": self.script(version_status=1, name="failing"),
                 "version is not json": self.script(version="nope", name="garbled"),
                 "another implementation": self.script(version=wrong, name="other")}
        for name, signer in cases.items():
            with self.subTest(case=name):
                self.log.unlink(missing_ok=True)
                status, result, _ = self.mint(signer)
                self.assertEqual((status, result), (2, {"error": "signer_unavailable"}))
                self.assertEqual((self.out.exists(), self.keys.exists(), [c for c in self.calls() if c != "version"]),
                                 (False, False, []))

    def test_a_refusal_of_the_signer_is_reported_and_leaves_nothing(self):
        status, result, _ = self.mint(self.script())
        self.assertEqual((status, result), (2, {"error": "signer_refused", "signer": "identity_mismatch"}))
        self.assertEqual((self.calls(), self.out.exists(), self.keys.exists()), (["version", "keygen"], False, False))

    def test_an_answer_that_is_not_the_contract_crashes_loudly_and_leaves_nothing(self):
        signer = self.script(other="not json", other_status=0)
        with self.assertRaises(RuntimeError):
            self.mint(signer)
        self.assertEqual((self.out.exists(), self.keys.exists()), (False, False))

    def test_the_signer_runs_with_only_its_home_in_the_environment(self):
        capture = self.root / "env"
        path = self.root / "env-signer"
        path.write_text("#!/bin/sh\ncase \"$1\" in\n  version) printf '%%s\\n' '%s';;\n  *) printf '%%s\\n%%s\\n' \"$HANDSAL_SIGN_SOFTWARE_HOME\" "
                        "\"$LEAK_CANARY\" > %s; printf '%%s\\n' '{\"error\":\"x\"}'; exit 2;;\nesac\n" % (SIGNER_VERSION, capture))
        path.chmod(0o755)
        with mock.patch.dict(os.environ, {"LEAK_CANARY": "inherited"}):
            self.mint(str(path))
        self.assertEqual(capture.read_text().split("\n"), [str(self.keys / "0"), "", ""])

    def test_help_text_states_declared_class_and_never_pin(self):   # S3.12
        done = subprocess.run([sys.executable, "-I", str(SOURCE), "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0)
        for phrase in ("throwaway", "declared, not attested", "never be pinned", "permanent", "acme"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, done.stdout)

    def test_help_names_the_signer_requirement(self):   # S3.22
        done = subprocess.run([sys.executable, "-I", str(SOURCE), "mint", "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0)
        for phrase in ("--signer", "--keys", "handsal-sign-software"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, done.stdout)
        self.assertIn("handsal-sign-software", genesis_throwaway.__doc__)

    def test_the_tool_runs_without_cryptography_and_reaches_signer_unavailable(self):   # S3.17
        code = ("import runpy, sys\nsys.modules['cryptography'] = None\nsys.argv = ['genesis_throwaway.py', 'mint', "
                "'--signer', '/nonexistent/signer', '--keys', %r, %r]\nrunpy.run_path(%r, run_name='__main__')"
                % (str(self.keys), str(self.out), str(SOURCE)))
        done = subprocess.run([sys.executable, "-I", "-c", code], input=json.dumps(Mint.value()).encode(),
                              capture_output=True, check=False)
        self.assertEqual((done.returncode, ijson.loads(done.stdout), done.stderr), (2, {"error": "signer_unavailable"}, b""))
        self.assertEqual(list(self.root.iterdir()), [])

class AddDeviceRefusals(unittest.TestCase):
    """`add-device` against stand-ins for the signer and the link tool. Every refusal comes before a key exists,
    and the stand-ins prove it: a link that fails if called, a signer that records every call."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.key = str(self.root / "new")
        self.signers = [str(self.root / "alice"), str(self.root / "bob")]
        self.signer = fixture_receipts.FakeSigner()
        self.link = fixture_receipts.FakeLink(fail=True)
        self.profile_set = profiles.load()
        self.org = Org()
        self.org_id = genesis.doc_hash(self.org.doc)

    def value(self, **changes):
        value = {"original": self.org.doc, "parent": {"id": self.org_id, "performer": None}, "person": "alice",
                 "label": LABEL + " new", "signers": list(self.signers)}
        value.update(changes)
        return value

    def add(self, value=None, signer=None, link=None):
        return genesis_throwaway.add_device(self.value() if value is None else value, self.profile_set,
                                            signer or self.signer, link or self.link, self.key)

    def refused(self, value=None, signer=None, link=None):
        with self.assertRaises(genesis_build.Refusal) as caught:
            self.add(value, signer, link)
        return caught.exception

    def nothing_made(self):
        return (self.signer.keygens(), self.link.calls, Path(self.key).exists())

    def main(self, args, value=None, signer=None, link=None):
        stdout, stderr = io.BytesIO(), io.StringIO()
        raw = json.dumps(self.value() if value is None else value).encode()
        with mock.patch.object(genesis_throwaway, "Signer", lambda path: signer or self.signer), \
                mock.patch.object(genesis_throwaway, "Link", lambda path: link or self.link), \
                contextlib.redirect_stderr(stderr):
            status = genesis_throwaway.main(["add-device", *args], io.BytesIO(raw), stdout)
        return status, ijson.loads(stdout.getvalue())

    def cli(self, signer="/abs/signer", link="/abs/link", key=None, **kwargs):
        return self.main(["--signer", signer, "--link", link, "--key", self.key if key is None else key], **kwargs)

    def test_wrong_impl(self):
        signer = fixture_receipts.FakeSigner(impl="handsal-sign-swift")
        refusal = self.refused(signer=signer)
        self.assertEqual((refusal.code, signer.calls, self.link.calls, Path(self.key).exists()),
                         ("signer_unavailable", [("version",)], 0, False))

    def test_non_tmp_original(self):
        spec = {"name": "acme", "members": [{"id": p, "role": "maintainer"} for p in PEOPLE], "persons": "2", "relays": [],
                "devices": [{"person": p, "label": p + " mac", "pubkey": k.pubkey()} for p, k in self.org.keys.items()]}
        original = genesis_build.compose(spec, self.profile_set)["document"]
        refusal = self.refused(self.value(original=original))
        self.assertEqual((refusal.code, self.nothing_made()), ("name_not_throwaway", ([], 0, False)))

    def test_a_change_as_original(self):
        change = {**self.org.doc, "prev": encoding.hashstr(b"an earlier document")}
        refusal = self.refused(self.value(original=change))
        self.assertEqual((refusal.code, self.nothing_made()), ("not_original", ([], 0, False)))

    def test_an_original_the_checker_refuses_gives_the_checkers_code(self):
        broken = {**self.org.doc, "v": "0"}
        refusal = self.refused(self.value(original=broken))
        self.assertNotIn(refusal.code, ("not_original", "name_not_throwaway", "malformed_input"))
        self.assertEqual(self.nothing_made(), ([], 0, False))

    def test_bad_label(self):
        refusal = self.refused(self.value(label="alice laptop"))
        self.assertEqual((refusal.code, self.nothing_made()), ("label_not_throwaway", ([], 0, False)))

    def test_relative_key(self):
        status, answer = self.cli(key="new")
        self.assertEqual((status, answer, self.signer.calls, self.link.calls), (2, {"error": "key_not_absolute"}, [], 0))

    def test_relative_signer(self):
        status, answer = self.main(["--signer", "/abs/signer", "--link", "/abs/link", "--key", self.key],
                                   self.value(signers=[self.signers[0], "bob"]))
        self.assertEqual((status, answer, self.signer.calls, self.link.calls),
                         (2, {"error": "key_not_absolute", "signer": 1}, [], 0))
        stdout = io.BytesIO()
        with mock.patch.object(genesis_throwaway, "Link", lambda path: self.link):   # the real Signer judges its own path
            status = genesis_throwaway.main(["add-device", "--signer", "signer", "--link", "/abs/link", "--key", self.key],
                                            io.BytesIO(json.dumps(self.value()).encode()), stdout)
        self.assertEqual((status, ijson.loads(stdout.getvalue()), self.link.calls, Path(self.key).exists()),
                         (2, {"error": "signer_unavailable"}, 0, False))

    def test_relative_link(self):
        stdout = io.BytesIO()
        with mock.patch.object(genesis_throwaway, "Signer", lambda path: self.signer):   # the real Link judges its own path
            status = genesis_throwaway.main(["add-device", "--signer", "/abs/signer", "--link", "link", "--key", self.key],
                                            io.BytesIO(json.dumps(self.value()).encode()), stdout)
        self.assertEqual((status, ijson.loads(stdout.getvalue()), self.signer.keygens(), Path(self.key).exists()),
                         (2, {"error": "link_unavailable"}, [], False))

    def test_existing_home(self):
        Path(self.key).mkdir()
        (Path(self.key) / "keep.txt").write_text("keep")
        status, answer = self.cli()
        self.assertEqual((status, answer, self.signer.calls, self.link.calls), (2, {"error": "key_exists"}, [], 0))
        self.assertEqual([p.name for p in Path(self.key).iterdir()], ["keep.txt"])

    def test_malformed_input(self):
        good = self.value()
        cases = {"not an object": [], "missing signers": {k: v for k, v in good.items() if k != "signers"},
                 "extra name": {**good, "extra": "x"}, "original not an object": {**good, "original": "x"},
                 "parent not closed": {**good, "parent": {"id": self.org_id}}, "parent id not text": {**good, "parent": {"id": 1, "performer": None}},
                 "person not text": {**good, "person": 1}, "label not text": {**good, "label": None},
                 "signers not a list": {**good, "signers": "x"}, "signers empty": {**good, "signers": []},
                 "signer not text": {**good, "signers": [1]}}
        for name, value in cases.items():
            with self.subTest(case=name):
                status, answer = self.cli(value=value)
                self.assertEqual((status, answer, self.signer.calls, self.link.calls), (2, {"error": "malformed_input"}, [], 0))

    def test_a_link_that_refuses_stops_before_the_key(self):
        link = fixture_receipts.FakeLink(refusal=genesis_build.Refusal("link_refused", link="no_display"))
        refusal = self.refused(link=link)
        self.assertEqual((refusal.code, refusal.extra, self.signer.keygens(), Path(self.key).exists()),
                         ("link_refused", {"link": "no_display"}, [], False))

    def test_add_device_help_names_signer_and_link(self):
        done = subprocess.run([sys.executable, "-I", str(SOURCE), "add-device", "--help"], capture_output=True, text=True, check=False)
        self.assertEqual(done.returncode, 0)
        for phrase in ("--signer", "--link", "--key", "handsal-sign-software", "handsal-link"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, done.stdout)
        self.assertIn("add-device", genesis_throwaway.__doc__)

    def test_a_home_made_by_someone_else_in_the_meantime_is_never_removed(self):
        class Racing(fixture_receipts.FakeLink):
            """Another process makes the key directory while the person reads the link code, after the early check."""

            def code(link):
                Path(self.key).mkdir()
                (Path(self.key) / "keep.txt").write_text("keep")
                return super().code()

        try:
            self.add(link=Racing())
        except genesis_build.Refusal as refusal:
            code = refusal.code
        except Exception as crash:   # whatever it is, the directory is judged first
            code = type(crash).__name__
        self.assertEqual([p.name for p in Path(self.key).iterdir()] if Path(self.key).is_dir() else None, ["keep.txt"])
        self.assertEqual((code, self.signer.keygens()), ("key_exists", []))

    def test_failing_pop_removes_home(self):
        class Failing(fixture_receipts.FakeSigner):
            """Signs the primary and the endorsements with canned receipts, and refuses the new key's PoP."""

            def sign(self, home, sign_in):
                self.calls.append(("sign", home))
                if home == key:
                    raise genesis_build.Refusal("signer_refused", signer="identity_mismatch")
                return {"jws": home, "receipt_id": encoding.hashstr(home.encode())}

        key = self.key
        signer = Failing()
        for home in self.signers:
            signer._keys[home] = (fixture_receipts.SoftwareKey.generate(), "x")
            Path(home).mkdir()
            (Path(home) / "key.json").write_text("keep")
        link = fixture_receipts.FakeLink()
        kids = {home: signer.pubkey(home)["kid"] for home in self.signers}
        signer.calls.clear()

        def read(text, wire, org):
            kid = kids.get(text) or signer.made[-1]["kid"]
            method = genesis_throwaway.DEVICE_ADD if text == self.signers[0] else genesis_throwaway.ENDORSE
            return mock.Mock(kid=kid, method=method, id=encoding.hashstr(text.encode()), performer="alice")

        with mock.patch.object(genesis_throwaway.chain, "read", read):
            refusal = self.refused(signer=signer, link=link)
        self.assertEqual((refusal.code, refusal.extra, Path(self.key).exists()), ("signer_refused", {"signer": "identity_mismatch"}, False))
        self.assertEqual([c[0] for c in signer.calls if c[0] not in ("version", "pubkey")],
                         ["keygen", "sign", "sign", "sign"])
        self.assertEqual([(Path(home) / "key.json").read_text() for home in self.signers], ["keep", "keep"])   # signers' homes untouched


class LinkClient(unittest.TestCase):
    """`Link.code()` against scripts that answer like handsal-link: the contract is the wire."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.hash = encoding.hashstr(b"a link code for the tests")

    def script(self, out, status=0, name="link", mode=0o755):
        path = self.root / name
        path.write_text("#!/bin/sh\nprintf '%%s\\n' '%s'\nexit %d\n" % (out, status))
        path.chmod(mode)
        return genesis_throwaway.Link(str(path))

    def test_the_hash_is_the_whole_answer(self):
        self.assertEqual(self.script('{"link_code_hash":"%s"}' % self.hash).code(), self.hash)

    def test_a_refusal_is_reported_with_the_link_word(self):
        with self.assertRaises(genesis_build.Refusal) as caught:
            self.script('{"error":"no_display"}', status=4).code()
        self.assertEqual((caught.exception.code, caught.exception.extra), ("link_refused", {"link": "no_display"}))

    def test_a_tool_that_cannot_run_is_unavailable(self):
        for name, link in (("relative", genesis_throwaway.Link("link")), ("missing", genesis_throwaway.Link(str(self.root / "absent"))),
                           ("not executable", self.script("x", name="plain", mode=0o644))):
            with self.subTest(case=name), self.assertRaises(genesis_build.Refusal) as caught:
                link.code()
            self.assertEqual(caught.exception.code, "link_unavailable")

    def test_any_other_answer_crashes_loudly(self):
        for name, out, status in (("not json", "nope", 0), ("extra name", '{"link_code_hash":"%s","x":"1"}' % self.hash, 0),
                                  ("not a hash", '{"link_code_hash":"abc"}', 0), ("success without hash", '{"error":"x"}', 0),
                                  ("hash with a failing status", '{"link_code_hash":"%s"}' % self.hash, 4), ("silent failure", "", 5)):
            with self.subTest(case=name), self.assertRaises(RuntimeError):
                self.script(out, status=status).code()

    def test_the_tool_runs_with_no_argument_no_stdin_and_an_empty_environment(self):
        capture = self.root / "seen"
        path = self.root / "probe"
        path.write_text("#!/bin/sh\nprintf '%%s|%%s|%%s\\n' \"$#\" \"$LEAK_CANARY\" \"$(cat)\" > %s\n"
                        "printf '%%s\\n' '{\"link_code_hash\":\"%s\"}'\n" % (capture, self.hash))
        path.chmod(0o755)
        with mock.patch.dict(os.environ, {"LEAK_CANARY": "inherited"}):
            self.assertEqual(genesis_throwaway.Link(str(path)).code(), self.hash)
        self.assertEqual(capture.read_text(), "0||\n")


def surface(path):
    """`(modules, uses)` of the checker in the source at `path`: the modules it imports and every `module.attr`."""
    modules, uses = set(), set()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module == "handsal_check":
            modules.update(alias.name for alias in node.names)
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in modules:
            uses.add((node.value.id, node.attr))
    return modules, uses


class ImportSurface(unittest.TestCase):
    """The twin of the builder suite's guard: a checker rename fails here by name, and the throwaway reads the
    checker through the modules of the builder plus the envelope, nothing else."""

    def test_every_checker_name_the_throwaway_uses_exists(self):   # twin of the builder suite's guard
        _, uses = surface(SOURCE)
        self.assertTrue(uses)
        missing = ["handsal_check.%s has no attribute %s" % (module, attr) for module, attr in sorted(uses)
                   if not hasattr(importlib.import_module("handsal_check." + module), attr)]
        self.assertEqual(missing, [])

    def test_the_throwaway_reads_no_more_of_the_checker_than_the_builder_the_envelope_and_the_chain_reader(self):   # twin of the builder suite's guard
        # `chain` reads each receipt the signer returns and `errors` is the checker's refusal type: the two modules
        # add-device needs beyond the draft builder
        self.assertLessEqual(surface(SOURCE)[0], surface(TOOLS / "genesis_build.py")[0] | {"envelope", "chain", "errors"})


class Confinement(unittest.TestCase):
    def test_no_tool_imports_cryptography(self):   # S3.14
        tools = sorted(TOOLS.glob("*.py"))
        self.assertIn("genesis_throwaway.py", [p.name for p in tools])
        self.assertEqual([p.name for p in tools if "cryptography" in imported_modules(p)], [])

    def test_dependencies_match_imports(self):
        project = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
        self.assertEqual(project["project"]["dependencies"], [])   # the tool needs nothing third party
        dev = {re.split(r"[<>=!~\[ ]", spec, maxsplit=1)[0] for spec in project["dependency-groups"]["dev"]}
        local = {"genesis_build", "genesis_throwaway", "handsal_check", "tests"}
        tool = imported_modules(SOURCE) - set(sys.stdlib_module_names) - local
        self.assertEqual(tool, set())
        tested = set()
        for path in sorted((ROOT / "tools" / "throwaway" / "tests").glob("*.py")):
            tested |= imported_modules(path)
        self.assertEqual(tested - set(sys.stdlib_module_names) - local, dev)
        self.assertEqual(project["dependency-groups"]["dev"], ["cryptography>=43"])

if __name__ == "__main__":
    unittest.main()
