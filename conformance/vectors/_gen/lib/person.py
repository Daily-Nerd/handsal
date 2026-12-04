"""The generator's model of the person statement and of `check-person` (ACT-15, VR-20), written from the spec text.

Independent of every checker (CF-06). It builds a statement with the generator's own emitter and signer, builds the command
input, and states the answer of `check-person` by a second implementation of the eleven steps of VR-20: a row names its expected
reason on its own, and the model must agree before the row is written, as the render model does for `rnd/*`. A signature is
checked here with the generator's own ES256 (`lib/es256.py`), so the model never asks vitni; the two vitni binaries judge every
positive and every negative signature through the context (`generate.py`), which is how the model itself is held to account.

What the spec does not say is not decided here.
"""
import base64
import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path

from . import base, es256, inputs, jcs, keys, p256, result

EXT_KEY = "dev.handsal/person"
METHOD = "local:handsal.person.decision"
CLASS = base.CLASS
NOT_PROVEN = ["class", "enrollment", "replay", "revocation"]   # VR-20: in byte order
CLAIM = "person_decision"
# `person_statement` of the registry of an edition that defines the person statement (section 2.3, ACT-15)
CLOCK_SKEW_S, MAX_VALIDITY_S = 300, 2592000
DROP = inputs.DROP
# a deterministic stand-in for the 32 random bytes of a nonce (ACT-07): a function of the rest of the payload, so a rerun is
# byte-identical (CF-06). A verifier reads its form only.
NONCE_DOMAIN = b"handsal-fixture-person-nonce/v1/"

_FIXTURE_KIDS = Path(__file__).resolve().parents[3] / "fixtures" / "fixture-kids.json"
_CATALOG = Path(__file__).resolve().parents[5] / "profiles" / "catalog.json"
_ENVELOPE = frozenset(
    "action_ref binding cost ext inputs_hash log_policy method nonce outputs_hash parent_performer_id "
    "parent_receipt_hash performer_id reason requester_id status ts v".split())
_COST = {"rail_ref": None, "tokens": "0", "usd_micros": "0", "wall_ms": "0"}
_CONSTANTS = {"v": "vitni/0.2", "binding": "local", "status": "OK", "log_policy": "best_effort"}
_INPUT = frozenset(("action", "consumer", "decision_b64", "jws", "now", "set", "subject"))
_ENTRY = frozenset(("class", "person", "sign"))
_HEADER = re.compile(rb'\{"alg":"ES256","kid":"([A-Za-z0-9_-]{43})"\}')
_B64U = re.compile(r"[A-Za-z0-9_-]*")
_KID = re.compile(r"[A-Za-z0-9_-]{43}")
_MEMBER = re.compile(r"[a-z0-9][a-z0-9-]{1,31}")
_CLASS_ID = re.compile(r"[a-z][a-z0-9-]{0,31}")
_CONSUMER = re.compile(r"[a-z][a-z0-9-]{1,31}")
_SUBJECT = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")
_ACTION = re.compile(r"[a-z]+(?: [a-z]+)*")
_TIME = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")


# ---- the statement ----------------------------------------------------------

def statement(fx, signer, *, profile=None, consumer=base.DECISION_CONSUMER, action=base.DECISION_ACTION,
              subject=base.DECISION_SUBJECT, content=base.DECISION_BODY, ts=None, expires=None, performer=None,
              ext_key=EXT_KEY, method=METHOD, parent=None, parent_performer=None, body_edit=None, statement_edit=None,
              payload_edit=None, raw_edit=None, header_kid=None, high_s=False, key=None, outputs_hash=None):
    """A person statement (ACT-15) by the fixture device `signer`, naming `profile` (the fixture profile by default), ts NOW
    minus 60 s, expires ts plus 3600 s. `body_edit`, `statement_edit` and `payload_edit` change the body, the object under the
    ext key and the envelope before the nonce is derived; `raw_edit` changes the emitted bytes; `header_kid` names another kid
    in the header; `high_s` signs the high form."""
    key = key or fx.key(signer)
    ts = ts or base.shift(base.NOW, -60)
    body = {"action": action, "consumer": consumer, "profile": profile or fx.profile, "subject": subject}
    if body_edit is not None:
        body_edit(body)
    obj = {"body": body, "expires": expires or base.shift(ts, 3600), "kid": key.kid}
    if statement_edit is not None:
        statement_edit(obj)
    payload = {
        "action_ref": None, "binding": "local",
        "cost": dict(_COST), "ext": {ext_key: obj},
        "inputs_hash": base.hashstr(content), "log_policy": "best_effort", "method": method,
        "outputs_hash": outputs_hash or base.hashstr(jcs.emit({"action": action, "subject": subject})),
        "parent_performer_id": parent_performer, "parent_receipt_hash": parent,
        "performer_id": performer or fx.person_of_name(signer), "reason": None, "requester_id": None, "status": "OK",
        "ts": ts, "v": "vitni/0.2",
    }
    if payload_edit is not None:
        payload_edit(payload)
    payload["nonce"] = base.hashstr(hashlib.sha256(NONCE_DOMAIN + jcs.emit(payload)).digest())
    raw = jcs.emit(payload)
    if raw_edit is not None:
        raw = raw_edit(raw)
    header = jcs.emit({"alg": "ES256", "kid": header_kid or key.kid})
    return es256.sign_jws(key.d, header, raw, high_s=high_s)


def entry(fx, name, cls=CLASS):
    """The set entry of the fixture device `name`: its class, its person and its signing key (VR-20)."""
    return {"class": cls, "person": fx.person_of_name(name), "sign": fx.key(name).point()}


def check_input(fx, jws, /, *, keys=None, now=None, consumer=base.DECISION_CONSUMER, action=base.DECISION_ACTION,
                subject=base.DECISION_SUBJECT, content=base.DECISION_BODY, **override):
    """The conformance `check-person` input for `jws`: the words the consumer expects, their bytes, the set (alice's key by
    default) and the clock. An override replaces a key or, with `DROP`, removes it."""
    data = {"action": action, "consumer": consumer, "decision_b64": base64.b64encode(content).decode("ascii"),
            "jws": jws, "now": now or base.NOW, "set": {"keys": [entry(fx, "alice")] if keys is None else list(keys)},
            "subject": subject}
    data.update(override)
    return {name: value for name, value in data.items() if value is not DROP}


def anchor(reason, receipt, cls=None):
    """The anchor line of an answer (VR-20): five keys, the claim only with `ok`, the fixed `not_proven`."""
    return result.line({"claim": CLAIM if reason == "ok" else None, "class": cls, "not_proven": NOT_PROVEN,
                        "reason": reason, "receipt_id": receipt})


# ---- the model of `check-person` --------------------------------------------

class _Malformed(Exception):
    pass


class _Stop(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def _stop(code):
    raise _Stop(code)


def _unb64u(text):
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _canonical_b64u(text):
    """The bytes of canonical base64url `text`, or None (ACT-03)."""
    if not (isinstance(text, str) and _B64U.fullmatch(text)) or len(text) % 4 == 1:
        return None
    raw = _unb64u(text)
    return raw if keys.b64u(raw) == text else None


def _seconds(text):
    return int(datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())


def _is_time(text):
    if not (isinstance(text, str) and _TIME.fullmatch(text)):
        return False
    try:
        _seconds(text)
    except ValueError:
        return False
    return True


def fixture_kids():
    """The kids the current edition lists as fixture kids (GP-18)."""
    return frozenset(json.loads(_FIXTURE_KIDS.read_text(encoding="utf-8")))


def profiles():
    """`{hash: (fixture?, defines the person statement?)}` for every edition this build implements: the frozen editions of the
    catalog define none (their registries are frozen and have no `person_statement`, GP-22), the current core defines it. The
    current core comes last, so at the tag, when it is also a catalog row, it is the one that counts."""
    out = {}
    rows = json.loads(_CATALOG.read_text(encoding="utf-8")) if _CATALOG.is_file() else []
    for row in rows:
        out[row["production"]], out[row["fixture"]] = (False, False), (True, False)
    out[base.production_profile()], out[base.fixture_profile()] = (False, True), (True, True)
    return out


def _parse(inp):
    """The parts of a well-formed input, else `_Malformed` (VR-20)."""
    if not isinstance(inp, dict) or set(inp) != _INPUT:
        raise _Malformed()
    for name, form in (("consumer", _CONSUMER), ("action", _ACTION), ("subject", _SUBJECT)):
        value = inp[name]
        if not (isinstance(value, str) and form.fullmatch(value) and (name != "action" or len(value) <= 24)):
            raise _Malformed()
    try:
        content = base64.b64decode(inp["decision_b64"], validate=True)
    except (ValueError, TypeError):
        raise _Malformed() from None
    if base64.b64encode(content).decode("ascii") != inp["decision_b64"]:
        raise _Malformed()
    if not isinstance(inp["jws"], str) or not _is_time(inp["now"]):
        raise _Malformed()
    given = inp["set"]
    if not (isinstance(given, dict) and set(given) == {"keys"} and isinstance(given["keys"], list)):
        raise _Malformed()
    entries, seen = [], set()
    for item in given["keys"]:
        if not (isinstance(item, dict) and set(item) == _ENTRY):
            raise _Malformed()
        sign = item["sign"]
        if not (isinstance(item["class"], str) and _CLASS_ID.fullmatch(item["class"])
                and isinstance(item["person"], str) and _MEMBER.fullmatch(item["person"])
                and isinstance(sign, dict) and set(sign) == {"x", "y"}
                and all(_canonical_b64u(sign[c]) is not None and len(_unb64u(sign[c])) == 32 for c in "xy")):
            raise _Malformed()
        point = (int.from_bytes(_unb64u(sign["x"]), "big"), int.from_bytes(_unb64u(sign["y"]), "big"))
        if not p256.on_curve(point):
            raise _Malformed()
        kid = keys.thumbprint(sign["x"], sign["y"])
        if kid in seen:
            raise _Malformed()
        seen.add(kid)
        entries.append({"kid": kid, "class": item["class"], "person": item["person"], "point": point})
    return {"words": (inp["consumer"], inp["action"], inp["subject"]), "content": content, "jws": inp["jws"],
            "now": inp["now"], "entries": entries}


def _envelope(payload):
    """VR-02 step 3 for the person key: the 16 keys, the constants, the field forms, and one `ext` key `dev.handsal/person`."""
    if not (isinstance(payload, dict) and set(payload) == _ENVELOPE):
        _stop("schema")
    if any(payload[k] != v for k, v in _CONSTANTS.items()) or payload["cost"] != _COST:
        _stop("schema")
    if any(payload[k] is not None for k in ("reason", "action_ref", "requester_id")):
        _stop("schema")
    if not isinstance(payload["method"], str):
        _stop("schema")
    for name in ("inputs_hash", "outputs_hash", "nonce"):
        if not base.is_hashstr(payload[name]):
            _stop("schema")
    if payload["parent_receipt_hash"] is not None and not base.is_hashstr(payload["parent_receipt_hash"]):
        _stop("schema")
    pp = payload["parent_performer_id"]
    if pp is not None and not (isinstance(pp, str) and _MEMBER.fullmatch(pp)):
        _stop("schema")
    if not (isinstance(payload["performer_id"], str) and _MEMBER.fullmatch(payload["performer_id"])
            and _is_time(payload["ts"])):
        _stop("schema")
    ext = payload["ext"]
    if not (isinstance(ext, dict) and set(ext) == {EXT_KEY} and isinstance(ext[EXT_KEY], dict)):
        _stop("schema")


def _form(payload, header_kid):
    """VR-20 steps 4 and 5: the method, the statement object (`schema`), then the body (`body_schema`)."""
    if payload["method"] != METHOD:
        _stop("method_unknown")
    obj = payload["ext"][EXT_KEY]
    schema_defect = body_defect = False
    if set(obj) != {"body", "expires", "kid"}:
        schema_defect = True
    if "expires" in obj and not _is_time(obj["expires"]):
        schema_defect = True
    if "kid" in obj and not (isinstance(obj["kid"], str) and _KID.fullmatch(obj["kid"])):
        schema_defect = True
    if obj.get("kid") != header_kid:
        schema_defect = True
    if payload["parent_receipt_hash"] is not None or payload["parent_performer_id"] is not None:
        schema_defect = True
    body = obj.get("body")
    if not (isinstance(body, dict) and set(body) == {"action", "consumer", "profile", "subject"}):
        body_defect = True
    else:
        if not base.is_hashstr(body["profile"]):
            schema_defect = True
        for name, form in (("consumer", _CONSUMER), ("action", _ACTION), ("subject", _SUBJECT)):
            if not (isinstance(body[name], str) and form.fullmatch(body[name])
                    and (name != "action" or len(body[name]) <= 24)):
                body_defect = True
    if schema_defect:
        _stop("schema")
    if body_defect:
        _stop("body_schema")
    return obj


def model(inp):
    """The result object of the conformance build's `check-person` for `inp`: `{"error": "malformed_input"}` or the five
    keys of VR-20."""
    try:
        given = _parse(inp)
    except _Malformed:
        return {"error": "malformed_input"}
    receipt, cls = None, None

    def out(reason):
        return {"claim": CLAIM if reason == "ok" else None, "class": cls, "not_proven": list(NOT_PROVEN),
                "reason": reason, "receipt_id": receipt}

    try:
        parts = given["jws"].split(".")
        if len(parts) != 3 or not all(_canonical_b64u(part) is not None for part in parts):
            _stop("jws_shape")
        header, raw, signature = (_canonical_b64u(part) for part in parts)
        found = _HEADER.fullmatch(header)
        if found is None or len(signature) != 64:
            _stop("jws_shape")
        kid = found.group(1).decode("ascii")
        good, _why = jcs.recognize(raw)
        if not good:
            _stop("payload_too_large" if len(raw) > 16384 else "payload_not_canonical_subset")
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            _stop("payload_not_canonical_subset")
        receipt = base.hashstr(raw)
        _envelope(payload)
        obj = _form(payload, kid)
        known = profiles().get(obj["body"]["profile"])
        if known is None:
            _stop("profile_mismatch")
        fixture, defines = known
        if not defines:   # the edition it names has no person statement (GP-22); this model is the conformance build's, so
            _stop("profile_mismatch")   # a fixture hash is never refused here (CF-08)
        kept = [e for e in given["entries"] if fixture or e["kid"] not in fixture_kids()]
        cls = next((e["class"] for e in kept if e["kid"] == kid), None)
        owner = next((e for e in kept if e["kid"] == kid and e["person"] == payload["performer_id"]), None)
        if owner is None:
            _stop("unknown_key")
        message = ("%s.%s" % (parts[0], parts[1])).encode("ascii")
        if not es256.verify(owner["point"], message, signature):
            _stop("bad_signature")
        if not es256.is_low_s(signature):
            _stop("high_s")
        consumer, action, subject = given["words"]
        if obj["body"]["consumer"] != consumer:
            _stop("consumer_mismatch")
        if base.hashstr(given["content"]) != payload["inputs_hash"]:
            _stop("inputs_mismatch")
        words = base.hashstr(jcs.emit({"action": action, "subject": subject}))
        if payload["outputs_hash"] != words or (obj["body"]["action"], obj["body"]["subject"]) != (action, subject):
            _stop("outputs_mismatch")
        now, ts, expires = (_seconds(t) for t in (given["now"], payload["ts"], obj["expires"]))
        if ts > now + CLOCK_SKEW_S:
            _stop("ts_in_future")
        if expires <= ts:
            _stop("bad_expiry")
        if expires - ts > MAX_VALIDITY_S:
            _stop("validity_too_long")
        if now >= expires:
            _stop("expired")
    except _Stop as stop:
        return out(stop.code)
    return out("ok")
