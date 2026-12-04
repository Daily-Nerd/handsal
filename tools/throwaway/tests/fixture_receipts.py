"""Receipts made in process, for tests only.

The throwaway tool signs through the software signer and holds no key code. The `assemble` tests need many
receipts on every platform, including high-S and broken ones, and the signer binary exists only where Swift does.
So the receipt maker lives here, next to the other test fixtures, and is tied to the signer's contract by the
vector-anchor test (jcs.emit-genesis-sign-original.json): its payload bytes must equal the signer's published ones.

Import this module after `genesis_build`, which pins the checker of this checkout before any checker module loads.
"""
import json
import os
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from handsal_check import emit, encoding, envelope, genesis, genesis_sigs, jws, profiles, verifier

# The class a software signer declares. The tool reads it from the signer's `version`; only fixtures spell it.
DECLARED_CLASS = "apple-se-bio"
# The order of the P-256 group. It only folds S to the low form; every signature is then checked with is_low_s
# and against the public key, so a wrong value here fails loudly and is never trusted.
_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def emit_payload(sign_in, fixed):
    """The bytes the signer's `emit` writes for the `genesis.sign` original described by `sign_in`
    ({draft, attachments}) and `fixed` ({kid, nonce, performer, ts}). Every constant is the checker's."""
    doc = sign_in["attachments"]["document"]
    draft = sign_in["draft"]
    if doc["prev"] is not None:
        raise ValueError("originals only: a change document needs a head")
    payload = {
        **envelope.CONSTANTS,
        **dict.fromkeys(envelope.NULLS),
        "cost": dict(envelope.COST),
        "ext": {envelope.EXT_KEY: {"body": draft["body"], "kid": fixed["kid"], "org": draft["org"]}},
        "inputs_hash": genesis.doc_hash(doc),
        "method": draft["method"],
        "nonce": fixed["nonce"],
        "outputs_hash": encoding.EMPTY_HASH,
        "parent_performer_id": None,
        "parent_receipt_hash": None,
        "performer_id": fixed["performer"],
        "ts": fixed["ts"],
    }
    return emit.emit_subset(payload)


def _point(public_key):
    numbers = public_key.public_numbers()
    return {"x": encoding.b64u_encode(numbers.x.to_bytes(32, "big")),
            "y": encoding.b64u_encode(numbers.y.to_bytes(32, "big"))}


class SoftwareKey:
    """A device made of two random P-256 keys that live in this process only: the signing key and the agreement
    key. Nothing here prints, stores or reprs a private scalar."""

    def __init__(self, sign_key, agree_key):
        self._sign = sign_key
        self._agree = agree_key

    @classmethod
    def generate(cls):
        return cls(ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1()))

    def pubkey(self):
        """The public half as a document reads it: {agree, class, kid, sign}, the kid derived by the checker."""
        sign = _point(self._sign.public_key())
        return {"agree": _point(self._agree.public_key()), "class": DECLARED_CLASS,
                "kid": encoding.thumbprint(sign["x"], sign["y"]), "sign": sign}

    def sign(self, signing_input):
        """The 64 raw bytes R||S of ES256 over `signing_input`, with the low S the profile counts (VR-04)."""
        r, s = decode_dss_signature(self._sign.sign(signing_input, ec.ECDSA(hashes.SHA256())))
        if s > _N // 2:
            s = _N - s
        raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        if not verifier.is_low_s(raw):
            raise RuntimeError("the signature is not in the low form")
        try:
            self._sign.public_key().verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            raise RuntimeError("the signature does not verify with its own public key") from None
        return raw


def receipt(key, sign_in, person, ts, nonce, wire):
    """The receipt {jws, receipt_id} of `person` and `key` over `sign_in`. It is returned only if the checker's
    key-free reader accepts it as a genesis.sign of this document by this key."""
    kid = key.pubkey()["kid"]
    payload = emit_payload(sign_in, {"kid": kid, "nonce": nonce, "performer": person, "ts": ts})
    signing = (encoding.b64u_encode(emit.emit_subset({"alg": "ES256", "kid": kid})) + "."
               + encoding.b64u_encode(payload))
    jws = signing + "." + encoding.b64u_encode(key.sign(signing.encode("ascii")))
    doc = sign_in["attachments"]["document"]
    act = genesis_sigs.read(jws, doc, genesis.doc_hash(doc), sign_in["draft"]["org"], wire)
    if act is None or act.kid != kid:
        raise RuntimeError("the checker does not read this receipt as a genesis.sign of the document")
    return {"jws": jws, "receipt_id": envelope.receipt_id(payload)}


class Es256Vitni(verifier.Verifier):
    """A test-only stand-in for vitni's verify contract: ES256 over the JWS with `cryptography`, the key and the
    person taken from the map the checker passes, the method pinned. Like vitni it accepts a high S; the profile's
    low-S rule is the checker's, so the tests can show that a high S is not counted."""

    def __init__(self):
        self.asked = 0

    def verify(self, text, keys, method):
        self.asked += 1
        parsed = jws.parse(text)
        payload = json.loads(parsed.payload)
        if payload["method"] != method:
            return "context_mismatch"
        entry = keys.get(payload["performer_id"], {}).get(parsed.kid)
        if entry is None:
            return "unknown_key"
        numbers = ec.EllipticCurvePublicNumbers(int.from_bytes(encoding.b64u_decode(entry["x"]), "big"),
                                                int.from_bytes(encoding.b64u_decode(entry["y"]), "big"), ec.SECP256R1())
        signing = text.rsplit(".", 1)[0].encode("ascii")
        r, s = int.from_bytes(parsed.signature[:32], "big"), int.from_bytes(parsed.signature[32:], "big")
        try:
            numbers.public_key().verify(encode_dss_signature(r, s), signing, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return "bad_signature"
        return "ok"


SIGNER_IMPL = "handsal-sign-software"


class FakeSigner:
    """The software signer's contract (version, keygen, sign) in process, for the unit tests of mint on every
    platform. Keys are SoftwareKey, receipts come from `receipt`, and every call is recorded. It is a stand-in for
    the contract only: the real binary is exercised by test_software_signer.py wherever Swift exists."""

    def __init__(self, impl=SIGNER_IMPL, ts="2026-11-18T10:00:00Z"):
        self.impl = impl
        self.ts = ts
        self.calls = []
        self.made = []      # the public key of every keygen, in call order
        self._keys = {}
        self._wire = profiles.load().wire

    def keygens(self):
        return [call for call in self.calls if call[0] == "keygen"]

    def version(self):
        self.calls.append(("version",))
        return {"class": DECLARED_CLASS, "impl": self.impl}

    def keygen(self, home, label, person):
        self.calls.append(("keygen", home))
        os.makedirs(home, mode=0o700, exist_ok=True)   # like the real one: it makes the directory if absent, and uses one that exists
        key = SoftwareKey.generate()
        self._keys[home] = (key, person)
        self.made.append(key.pubkey())
        return key.pubkey()

    def sign(self, home, sign_in):
        self.calls.append(("sign", home))
        key, person = self._keys[home]
        return receipt(key, sign_in, person, self.ts, encoding.hashstr(secrets.token_bytes(32)), self._wire)

    def pubkey(self, home):
        """The public key of the key kept in `home`, as the signer's `pubkey` answers."""
        self.calls.append(("pubkey", home))
        return self._keys[home][0].pubkey()


class FakeLink:
    """The link tool's contract (`code()`) in process. It records every call, and `fail` makes a call a test failure:
    a refusal that comes before the link code must never reach it."""

    def __init__(self, code=None, refusal=None, fail=False):
        self.hash = code or encoding.hashstr(b"a link code for the tests")
        self.refusal = refusal
        self.fail = fail
        self.calls = 0

    def code(self):
        self.calls += 1
        if self.fail:
            raise AssertionError("the link tool was called")
        if self.refusal is not None:
            raise self.refusal
        return self.hash
