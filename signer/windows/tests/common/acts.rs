//! Chain acts and their endorsements, signed by the signer itself, so no test builds a JWS by hand.

use super::signer::*;
use super::{encoding, hs};
use handsal_core::keybackend::KeyMaterial;
use handsal_core::value::JValue;

use handsal_core::methods::ENDORSE;

pub fn parent() -> String {
    hs("parent")
}

/// `input` with the attachment `name` set.
pub fn attaching(input: &JValue, name: &str, value: JValue) -> JValue {
    let attachments = with(input.get("attachments").unwrap(), name, Some(value));
    with(input, "attachments", Some(attachments))
}

fn point(point: &[u8; 65]) -> JValue {
    obj([("x", js(&encoding::base64url(&point[1..33]))), ("y", js(&encoding::base64url(&point[33..])))])
}

pub fn device_body(key: &KeyMaterial, person: &str) -> JValue {
    obj([
        ("agree", point(&key.agree)),
        ("class", js(CLASS)),
        ("kid", js(&key.kid())),
        ("label", js("laptop")),
        ("link_code_hash", js(&hs("link"))),
        ("person", js(person)),
        ("sign", point(&key.sign)),
    ])
}

pub fn member_body(key: &KeyMaterial, member: &str) -> JValue {
    let device = obj([("agree", point(&key.agree)), ("class", js(CLASS)), ("kid", js(&key.kid())), ("label", js("laptop")), ("sign", point(&key.sign))]);
    obj([("device", device), ("link_code_hash", js(&hs("link"))), ("member", js(member)), ("role", js("member"))])
}

pub fn chain_draft(method: &str, body: JValue, org: &str) -> JValue {
    let above = obj([("id", js(&parent())), ("performer", js("bob"))]);
    obj([("body", body), ("method", js(method)), ("org", js(org)), ("parent", above)])
}

/// A chain act signed by `signer`, as an attachment carries it: its JWS and receipt id.
pub fn primary(signer: &Rig, method: &str, body: JValue, org: &str) -> (String, String) {
    let out = signer.sign(&sign_input(chain_draft(method, body, org), obj([])));
    let answer = result(&out);
    (text_of(&answer, "jws").to_string(), text_of(&answer, "receipt_id").to_string())
}

pub fn endorse_draft(act: &str, parent_id: &str, performer: &str, head: &str, org: &str) -> JValue {
    obj([
        ("body", obj([("act", js(act))])),
        ("head", obj([("id", js(head)), ("kind", js("chain"))])),
        ("method", js(ENDORSE)),
        ("org", js(org)),
        ("parent", obj([("id", js(parent_id)), ("performer", js(performer))])),
    ])
}

/// The `{attachments, draft}` of bob's act endorsed.
pub fn endorsement(act: &(String, String), org: &str) -> JValue {
    let draft = endorse_draft(&act.1, &act.1, "bob", &parent(), org);
    sign_input(draft, obj([("act", js(&act.0))]))
}
