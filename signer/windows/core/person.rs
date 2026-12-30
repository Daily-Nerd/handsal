//! The person statement form (ACT-15): a decision of one person with no organization.
//!
//! A person statement is the ACT-01 envelope whose `ext` holds one key, `dev.handsal/person`, and whose
//! method is outside ACT-09. This module is the one owner of its form in the signer: the draft, the
//! signed payload and the render all read the words and the closed object from here, so they cannot
//! disagree about what a statement is. A statement is not an act: no `org`, no `head`, no lineage, and
//! no act parser reads it.
//!
//! Invariants: the closed object is `{body, expires, kid}` with `body` closed to
//! `{action, consumer, profile, subject}`; both parents are null; the object's `kid` is the header kid.
//! Failure modes: `method_unknown` for another method, then `schema` or `body_schema`, as ACT-07 and
//! ACT-10 say.

use crate::acts::{self, Opened, ParsedAct};
use crate::encoding;
use crate::registry::{schema, Form, Registry, SchemaNode};
use crate::value::{Checked, JValue, Refusal};
use std::collections::BTreeMap;

pub const EXT_KEY: &str = "dev.handsal/person";
pub const METHOD: &str = "local:handsal.person.decision";
/// The third line of a person render, where an act shows its `Org` (RN-13).
pub const SCOPE_LINE: &str = "Scope: one person, no organization";

/// The decided words, as a draft carries them: the grammar of the decision body (VR-18).
pub fn words() -> Vec<(&'static str, SchemaNode)> {
    vec![
        ("action", SchemaNode::Leaf(Form::Action)),
        ("consumer", SchemaNode::Leaf(Form::ConsumerId)),
        ("subject", SchemaNode::Leaf(Form::SubjectId)),
    ]
}

/// The closed object under the ext key. `profile` is a hashstr, so its defect is `schema` (ACT-07); a
/// defect of any other body member is `body_schema` (ACT-10).
fn statement_node() -> SchemaNode {
    let mut body = words();
    body.push(("profile", SchemaNode::Leaf(Form::Hashstr)));
    SchemaNode::keys(vec![
        ("body", SchemaNode::Scoped("body_schema", Box::new(SchemaNode::keys(body)))),
        ("expires", SchemaNode::Leaf(Form::Time)),
        ("kid", SchemaNode::Leaf(Form::Kid)),
    ])
}

/// A person statement read once: the JWS, the canonical payload, the envelope, the form. The receipt id is the
/// identity (ACT-12). A statement has no parent.
pub fn parse(text: &str) -> Checked<ParsedAct> {
    let Opened { kid, payload_bytes, value } = acts::open(text)?;
    let payload = value.dict().ok_or(Refusal::new("payload_not_canonical_subset"))?;
    acts::check_envelope(&value, EXT_KEY)?;
    check_form(payload, &kid)?;
    let performer = payload.get("performer_id").and_then(JValue::str).ok_or(Refusal::new("schema"))?.to_string();
    Ok(ParsedAct {
        payload: payload.clone(),
        method: METHOD.to_string(),
        id: encoding::hashstr(&payload_bytes),
        performer,
        parent: None,
    })
}

/// The object under the ext key of a payload whose envelope passed `acts::check_envelope(payload, EXT_KEY)`:
/// the method (`method_unknown`), then the closed object with its both-null parents and its `kid` equal to
/// the header kid (`schema`), then the body (`body_schema`; `schema` first when both are defective).
pub fn check_form<'a>(payload: &'a BTreeMap<String, JValue>, header_kid: &str) -> Checked<&'a BTreeMap<String, JValue>> {
    if payload.get("method").and_then(JValue::str) != Some(METHOD) {
        return Err(Refusal::new("method_unknown"));
    }
    let statement = payload.get("ext").and_then(|e| e.get(EXT_KEY)).ok_or(Refusal::new("schema"))?;
    let mut found = schema::defects(&statement_node(), statement, Registry::standard(), "schema");
    if ["parent_receipt_hash", "parent_performer_id"].iter().any(|k| !payload.get(*k).map_or(true, JValue::is_null)) {
        found.push("schema");
    }
    if statement.get("kid").and_then(JValue::str) != Some(header_kid) {
        found.push("schema");
    }
    schema::refuse(&found)?;
    statement.dict().ok_or(Refusal::new("schema"))
}
