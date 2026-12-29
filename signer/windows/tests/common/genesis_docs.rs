//! Genesis documents and synthetic editions for the signer tests, on the builders of `mod.rs`.

use super::signer::{js, obj, sign_input, with};
use super::*;
use handsal_core::genesis;
use handsal_core::keybackend::KeyMaterial;
use handsal_core::profiles::Profiles;

/// Older, then newer: the newer one is current. Neither lists a kid of `POINTS`.
pub struct Editions {
    pub profiles: &'static Profiles,
    pub old: Files,
    pub mid: Option<Files>,
    pub new: Files,
}

fn files(label: &str) -> Files {
    Files::new(label, &registry_with_class(&format!("{label}-hw")), &shipped_kids())
}

impl Editions {
    pub fn two() -> Editions {
        let (old, new) = (files("older"), files("newer"));
        let manifest = old.manifest_bytes();
        let (production, fixture) = (old.production(), old.fixture());
        let table = Profiles::assemble(&[row(&old, &manifest, &production, &fixture)], new.live()).unwrap();
        Editions { profiles: Box::leak(Box::new(table)), old, mid: None, new }
    }

    pub fn three() -> Editions {
        let (old, mid, new) = (files("older"), files("middle"), files("newer"));
        let (first, second) = (old.manifest_bytes(), mid.manifest_bytes());
        let hashes = [old.production(), old.fixture(), mid.production(), mid.fixture()];
        let table = Profiles::assemble(
            &[row(&old, &first, &hashes[0], &hashes[1]), row(&mid, &second, &hashes[2], &hashes[3])],
            new.live(),
        )
        .unwrap();
        Editions { profiles: Box::leak(Box::new(table)), old, mid: Some(mid), new }
    }
}

/// An original named `name` under `profile` whose first device, of alice, is `key` when one is given.
pub fn original(profile: &str, name: &str, key: Option<&KeyMaterial>) -> JValue {
    let owned = key.map(|k| (k.kid(), encoding::base64url(&k.sign[1..33]), encoding::base64url(&k.sign[33..])));
    let first = owned.as_ref().map_or(POINTS[0], |(kid, x, y)| (kid, x, y));
    with(&document_of(profile, "apple-se-bio", first), "name", Some(js(name)))
}

pub fn org_of(document: &JValue) -> String {
    genesis::doc_hash(document).unwrap()
}

/// A change of `previous` (an original) that names `profile`.
pub fn change(previous: &JValue, profile: &str, name: &str, key: Option<&KeyMaterial>) -> JValue {
    let id = org_of(previous);
    let mut doc = original(profile, name, key);
    for (member, value) in [("prev", id.clone()), ("org", id), ("head", hs("the head of the previous epoch"))] {
        doc = with(&doc, member, Some(js(&value)));
    }
    doc
}

/// The `{attachments, draft}` of a `genesis.sign` over `document`, with `previous` attached for a change.
pub fn genesis_input(document: &JValue, previous: Option<&JValue>) -> JValue {
    let org = document.get("org").and_then(JValue::str).map_or_else(|| org_of(document), str::to_string);
    let mut draft = obj([("body", obj([])), ("method", js(handsal_core::methods::GENESIS_SIGN)), ("org", js(&org))]);
    let mut attachments = obj([("document", document.clone())]);
    if let Some(previous) = previous {
        draft = with(&draft, "head", Some(obj([("id", js(&hs("the head of the previous epoch"))), ("kind", js("chain"))])));
        attachments = with(&attachments, "previous", Some(previous.clone()));
    }
    sign_input(draft, attachments)
}
