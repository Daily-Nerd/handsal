"""Builders for person statements in tests (ACT-15, VR-20), with a stand-in signature as `act_builder` has.

Nothing here calls a checker validator, and the method and the ext key are written out here and not read from
`personform`: a test of the form compares the checker with what the spec says, not with its own answer. A statement
is valid because of how it is built, and each test breaks exactly one thing.
"""
import base64
from collections import namedtuple
from datetime import datetime, timedelta, timezone

from handsal_check import emit, encoding

from .act_builder import GOOD, kid_of, person_of
from .genesis_fixtures import point

EXT_KEY = "dev.handsal/person"
METHOD = "local:handsal.person.decision"
CLASS = "apple-se-bio"
TS = "2026-01-01T00:00:00Z"
NOW = "2026-01-01T00:30:00Z"   # thirty minutes after TS, inside the validity of an hour
HOUR = 3600
CONSUMER, ACTION, SUBJECT = "notes", "ratify ruling", "ruling-0001"
CONTENT = b"Ruling 0001: keep the retry limit at three.\n"

Statement = namedtuple("Statement", "jws id performer kid")


def shift(time, seconds):
    moved = datetime.strptime(time, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return moved.strftime("%Y-%m-%dT%H:%M:%SZ")


def _segment(raw):
    return encoding.b64u_encode(raw)


def statement(signer, profile, *, consumer=CONSUMER, action=ACTION, subject=SUBJECT, content=CONTENT, ts=TS,
              expires=None, performer=None, sig=GOOD, header_kid=None, method=METHOD, parent=None,
              parent_performer=None, edit_body=None, edit_statement=None, edit_payload=None, ext_key=EXT_KEY,
              raw_edit=None, kid=None):
    """The person statement of the fixture device `signer` (or of the key `kid`), naming `profile`, in stand-in form.

    `edit_body`, `edit_statement` and `edit_payload` change the body, the object under the ext key and the envelope
    before the nonce is derived; `raw_edit` changes the emitted bytes (content the canonical subset cannot hold).
    """
    kid = kid or kid_of(signer)
    body = {"action": action, "consumer": consumer, "profile": profile, "subject": subject}
    if edit_body:
        edit_body(body)
    obj = {"body": body, "expires": expires or shift(ts, HOUR), "kid": kid}
    if edit_statement:
        edit_statement(obj)
    payload = {
        "action_ref": None, "binding": "local",
        "cost": {"rail_ref": None, "tokens": "0", "usd_micros": "0", "wall_ms": "0"},
        "ext": {ext_key: obj}, "inputs_hash": encoding.hashstr(content), "log_policy": "best_effort",
        "method": method,
        "outputs_hash": encoding.hashstr(emit.emit_subset({"action": action, "subject": subject})),
        "parent_performer_id": parent_performer, "parent_receipt_hash": parent,
        "performer_id": performer or person_of(signer), "reason": None, "requester_id": None, "status": "OK",
        "ts": ts, "v": "vitni/0.2",
    }
    payload["nonce"] = encoding.hashstr(emit.emit_subset(payload))
    if edit_payload:
        edit_payload(payload)
    raw = emit.emit_subset(payload)
    if raw_edit:
        raw = raw_edit(raw)
    header = ('{"alg":"ES256","kid":"%s"}' % (header_kid or kid)).encode()
    text = ".".join((_segment(header), _segment(raw), _segment(sig)))
    return Statement(text, encoding.hashstr(raw), payload["performer_id"], kid)


def entry(name, cls=CLASS):
    """The set entry of the fixture device `name`: its class, its person and its signing key."""
    return {"class": cls, "person": person_of(name), "sign": point(name + ".sign")}


# the generator point of P-256: a key on the curve that no fixture lists as a fixture kid
OUTSIDE_POINT = {"x": "axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY", "y": "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"}
OUTSIDE_KID = encoding.thumbprint(OUTSIDE_POINT["x"], OUTSIDE_POINT["y"])


def outside_entry(person="alice", cls=CLASS):
    """The set entry of the key that is no fixture kid."""
    return {"class": cls, "person": person, "sign": dict(OUTSIDE_POINT)}


def check_input(jws, /, *, keys=None, consumer=CONSUMER, action=ACTION, subject=SUBJECT, content=CONTENT, now=NOW,
                **override):
    """The conformance `check-person` input for `jws`: the words the consumer expects, its bytes, its set (alice's
    key by default) and the clock. An override replaces a key, or removes it when its value is `DROP`."""
    value = {"action": action, "consumer": consumer, "decision_b64": base64.b64encode(content).decode("ascii"),
             "jws": jws, "now": now, "set": {"keys": [entry("alice")] if keys is None else list(keys)},
             "subject": subject}
    for key, new in override.items():
        if new is DROP:
            del value[key]
        else:
            value[key] = new
    return value


DROP = object()
