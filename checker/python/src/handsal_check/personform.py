"""The person statement form (ACT-15): the one owner of what a statement of one person with no organization looks like.

A person statement is a JWS over the envelope of ACT-01 whose `ext` holds one key, `dev.handsal/person`, and whose method is
outside ACT-09. `FORM` is the whole of it, and `tests/test_person.py::test_the_person_form_is_frozen` pins its digest, so the
form changes only with a new family (GP-23, I3). `check_form` is VR-20 steps 4 and 5 and is the one reader of the form: the
command (`person`) and the render (`render_attach`) both call it, so they cannot disagree about what a statement is.

The envelope (step 3) is `envelope.check_envelope(payload, EXT_KEY)`: this module names the scope key and the callers pass
it, as every scope does. A statement is not an act: no `org`, no `head`, no lineage, and no act parser reads it.
"""
from . import errors, schema

EXT_KEY = "dev.handsal/person"
METHOD = "local:handsal.person.decision"

# the closed object under the ext key. The body is the decision words of VR-18 plus the profile the statement names:
# `profile` is a hashstr, so a defect of its form is `schema` (ACT-07); the other three are `body_schema` (ACT-10).
NODE = {"keys": {
    "body": {"code": "body_schema", "keys": {
        "action": {"type": "action"}, "consumer": {"type": "consumer_id"}, "profile": {"type": "hashstr"},
        "subject": {"type": "subject_id"}}},
    "expires": {"type": "time"},
    "kid": {"type": "kid"},
}}

FORM = {"ext_key": EXT_KEY, "method": METHOD, "node": NODE}


def check_form(payload, header_kid):
    """VR-20 steps 4 and 5 for a payload whose envelope passed `envelope.check_envelope(payload, EXT_KEY)`: the method
    (`method_unknown`), then the closed object under the ext key with its both-null parents and its `kid` equal to the header
    kid (`schema`), then the body (`body_schema`; `schema` first when both are defective). Returns the object under the key."""
    if payload["method"] != METHOD:
        raise errors.Refused("method_unknown")
    statement = payload["ext"][EXT_KEY]
    found = schema.defects(NODE, statement, None, "schema")   # no list in the node: no registry bound is read
    if payload["parent_receipt_hash"] is not None or payload["parent_performer_id"] is not None:
        found.append("schema")
    if statement.get("kid") != header_kid:
        found.append("schema")
    schema.refuse(found)
    return statement
