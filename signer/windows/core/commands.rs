//! The signer commands that need no key backend: `emit` (SG-01) and the draft form of `render`
//! (RN-01, SG-04). Each is a function from one parsed input object to one result object.

use crate::agree;
use crate::cli::{Environment, Identity};
use crate::draft::{self, Drafted, Fixed};
use crate::forms;
use crate::person;
use crate::render::{RenderInput, Rendered};
use crate::render_attach;
use crate::sign;
use crate::value::{Checked, JValue, Refusal};
use std::collections::BTreeSet;

fn refused() -> Refusal {
    Refusal::new("schema_refused")
}

pub(crate) fn closed<'a>(input: &'a JValue, keys: &[&str]) -> Checked<&'a std::collections::BTreeMap<String, JValue>> {
    let top = input.dict().ok_or_else(refused)?;
    let have: BTreeSet<&str> = top.keys().map(String::as_str).collect();
    if have != keys.iter().copied().collect::<BTreeSet<_>>() {
        return Err(refused());
    }
    Ok(top)
}

/// The members of `fixed` that `emit` takes from the caller: an act draft's four, and for a person draft
/// the `profile` it names as well (the signer fills it itself everywhere but here).
const FIXED_ACT: [&str; 4] = ["kid", "nonce", "performer", "ts"];
const FIXED_PERSON: [&str; 5] = ["kid", "nonce", "performer", "profile", "ts"];

/// `emit` (SG-01): `{attachments, draft, fixed}` in, `{payload_hex}` out. It never signs, so the
/// caller may choose `fixed` here and nowhere else: `{kid, nonce, performer, ts}` for an act draft,
/// and also `profile` for a person draft (the hashstr form only; `emit` signs nothing).
pub fn emit(input: &JValue) -> Checked<JValue> {
    let top = closed(input, &["attachments", "draft", "fixed"])?;
    let given = top["fixed"].dict().ok_or_else(refused)?;
    let members: BTreeSet<&str> = given.keys().map(String::as_str).collect();
    if members != FIXED_ACT.into_iter().collect() && members != FIXED_PERSON.into_iter().collect() {
        return Err(refused());
    }
    let text = |key: &str| given[key].str().map(str::to_string).ok_or_else(refused);
    let fixed = Fixed { kid: text("kid")?, nonce: text("nonce")?, performer: text("performer")?, ts: text("ts")? };
    let payload = match (Drafted::read(&top["draft"])?, given.contains_key("profile")) {
        (Drafted::Act(draft), false) => draft::build(&draft, &top["attachments"], &fixed)?,
        (Drafted::Person(draft), true) => draft::build_person(&draft, &top["attachments"], &fixed, &text("profile")?)?,
        _ => return Err(refused()),
    };
    let hex: String = crate::emit::subset(&payload)?.iter().map(|b| format!("{:02x}", b)).collect();
    Ok(JValue::Object([("payload_hex".to_string(), JValue::String(hex))].into()))
}

/// What `render` shows and `sign` signs, built from one draft in one place, so the signer cannot show one thing and
/// sign another.
pub(crate) struct Prepared<K> {
    pub drafted: Drafted,
    pub attachments: JValue,
    /// What `bind` handed back with the identity.
    pub key: K,
    pub method: String,
    pub payload: JValue,
    pub payload_bytes: Vec<u8>,
    pub rendered: Rendered,
}

/// SG-08 steps 1 to 4: the closed object and the draft, the bound key (`bind`), the payload from draft, attachments
/// and the signer's own values, then the render. `before_render` is step 3a, which only `sign` has.
pub(crate) fn prepare<K>(
    input: &JValue,
    environment: &Environment,
    bind: impl FnOnce() -> Checked<(Identity, K)>,
    before_render: impl FnOnce(&str, &JValue) -> Checked<()>,
) -> Checked<Prepared<K>> {
    let top = closed(input, &["attachments", "draft"])?;
    let attachments = top["attachments"].clone();
    let drafted = Drafted::read(&top["draft"])?;
    let (identity, key) = bind()?;
    let fixed = Fixed {
        kid: identity.kid.clone(),
        nonce: environment.nonce()?,
        performer: identity.performer,
        ts: forms::time(environment.now()),
    };
    // A person statement names the current production edition: the signer's own choice, never the caller's.
    let (method, payload) = match &drafted {
        Drafted::Act(act) => (act.method.clone(), draft::build(act, &attachments, &fixed)?),
        Drafted::Person(person_draft) => (
            person::METHOD.to_string(),
            draft::build_person(person_draft, &attachments, &fixed, environment.current_production())?,
        ),
    };
    before_render(&method, &attachments)?;
    let input = RenderInput { attachments, kid: identity.kid, method: method.clone(), payload };
    let rendered = render_attach::render_in(&input, environment.profiles())?;
    let RenderInput { attachments, payload, .. } = input;
    let payload_bytes = crate::emit::subset(&payload)?;
    Ok(Prepared { drafted, attachments, key, method, payload, payload_bytes, rendered })
}

/// `render` (SG-01, SG-04): `{attachments, draft}` in, `{first_line, text}` out: the text of the
/// payload the signer would sign. The signer fills performer, kid, ts and nonce itself, so a key
/// must be bound first.
pub fn render(input: &JValue, environment: &Environment) -> Checked<JValue> {
    let rendered = prepare(input, environment, || Ok((sign::identity(environment)?, ())), |_, _| Ok(()))?.rendered;
    Ok(JValue::Object(
        [("first_line".to_string(), JValue::String(rendered.first_line)), ("text".to_string(), JValue::String(rendered.text))].into(),
    ))
}

/// `agree` (SG-16, SG-08 order): the form of `{context, peer}` first, then the bound key, then the derivation. It
/// needs no prompt, no display and no sensor, and it reads nothing of a signing key.
pub fn agree(input: &JValue, environment: &Environment) -> Checked<JValue> {
    let top = closed(input, &["context", "peer"])?;
    let context = top["context"].str().filter(|c| forms::is_agree_context(c)).ok_or_else(refused)?;
    let peer = agree::point_of(&top["peer"]).ok_or_else(refused)?;
    match environment.signer() {
        Some(signer) => agree::derive(&sign::BackendAgreement::bound(signer)?, &peer, context),
        None => agree::derive(environment.agreement_key().ok_or(Refusal::new("key_unavailable"))?, &peer, context),
    }
}
