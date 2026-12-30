//! What an act is, as far as a backend's own rule about it is concerned (step 4a of `sign`). The core derives it
//! from the payload it signs and the attachments the render has validated; a caller never supplies it.

use crate::acts::{self, EXT_KEY};
use crate::genesis;
use crate::keybackend::KeyMaterial;
use crate::methods::{self, DEVICE_ADD, ENDORSE, GENESIS_SIGN, MEMBER_ADD};
use crate::person;
use crate::profiles::Profiles;
use crate::value::{Checked, JValue, Refusal};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActScope {
    /// This act is how the signing key enters `org`; `name` is the name of org's original document.
    Entry { org: String, name: String },
    /// Every other act: its method and the org the payload commits to.
    Act { method: String, org: String },
    /// A person statement (ACT-15): it belongs to no org, so no org rule can be about it.
    Person { method: String },
}

fn text<'a>(value: Option<&'a JValue>, key: &str) -> Option<&'a str> {
    value?.get(key)?.str()
}

impl ActScope {
    /// The key enters the org when the act introduces it, and the original document of the org is at hand to give
    /// the org's name. "Introduces" is a fact about this key and this act:
    /// - `genesis.sign`: the attached document lists a device with the key's kid and person;
    /// - `act.endorse`: the attached act is a `device.add` of the key's kid and person, or a `member.add` of the
    ///   key's kid for the key's person, in the org the endorsement is for.
    ///
    /// The original is the attached document of a genesis original, and the `original` attachment otherwise; either
    /// way it must be valid alone and hash to the org. The name is always the original's, never a later document's.
    ///
    /// Total: whatever is missing or malformed gives `Act`. `original` is read only here, so nothing about it can
    /// make the signer refuse or change what it shows or signs. The one error is a payload without its org, which
    /// the build always writes.
    pub(crate) fn derive(method: &str, payload: &JValue, attachments: &JValue, key: &KeyMaterial, profiles: &Profiles) -> Checked<ActScope> {
        // the scope is read from the ext key first: a person payload has no org
        if payload.get("ext").map_or(false, |ext| ext.get(person::EXT_KEY).is_some()) {
            return Ok(ActScope::Person { method: method.to_string() });
        }
        let org = text(payload.get("ext").and_then(|ext| ext.get(EXT_KEY)), "org").ok_or(Refusal::new("internal"))?;
        let document = attachments.get("document");
        let candidate = match document {
            Some(document) if method == GENESIS_SIGN && document.get("prev").map_or(false, JValue::is_null) => Some(document),
            _ => attachments.get("original"),
        };
        let name = candidate.and_then(|original| original_name(original, org, profiles));
        Ok(match name {
            Some(name) if introduces(method, attachments, org, key, profiles) => ActScope::Entry { org: org.to_string(), name },
            _ => ActScope::Act { method: method.to_string(), org: org.to_string() },
        })
    }
}

/// Does this act name `key`'s kid and person as a new device of `org`?
fn introduces(method: &str, attachments: &JValue, org: &str, key: &KeyMaterial, profiles: &Profiles) -> bool {
    let kid = key.kid();
    let is = |value: Option<&JValue>, key_of: &str, want: &str| text(value, key_of) == Some(want);
    match method {
        GENESIS_SIGN => attachments.get("document").and_then(|d| d.get("devices")).and_then(JValue::list).map_or(false, |devices| {
            devices.iter().any(|d| is(Some(d), "kid", &kid) && is(Some(d), "person", &key.person))
        }),
        ENDORSE => {
            let registry = &profiles.current().registry;
            let Some(endorsed) = attachments.get("act").and_then(JValue::str).and_then(|jws| acts::parse(jws, registry, &methods::PRIMARIES, None).ok()) else {
                return false;
            };
            let act = endorsed.payload.get("ext").and_then(|ext| ext.get(EXT_KEY));
            let body = act.and_then(|act| act.get("body"));
            if text(act, "org") != Some(org) {
                return false;
            }
            match endorsed.method.as_str() {
                DEVICE_ADD => is(body, "kid", &kid) && is(body, "person", &key.person),
                MEMBER_ADD => is(body.and_then(|b| b.get("device")), "kid", &kid) && is(body, "member", &key.person),
                _ => false,
            }
        }
        _ => false,
    }
}

/// The name of `candidate` if it is the original document of `org`: no `prev`, valid alone, and its hash is the org.
fn original_name(candidate: &JValue, org: &str, profiles: &Profiles) -> Option<String> {
    if !candidate.get("prev").map_or(false, JValue::is_null) {
        return None;
    }
    let name = candidate.get("name")?.str()?;
    genesis::check_alone_in(candidate, profiles).ok()?;
    (genesis::doc_hash(candidate).ok()? == org).then(|| name.to_string())
}
