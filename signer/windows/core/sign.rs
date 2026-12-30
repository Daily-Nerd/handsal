//! The signer commands that use the key backend: `keygen`, `pubkey` and `sign` (SG-03, SG-04 to SG-08).
//!
//! The sequence of `sign`, each step before the next and every refusal before any prompt:
//!   1. the closed `{attachments, draft}` object and the draft (`schema_refused`, `unsupported_method`)
//!   2. the bound key, of this build's class (`key_unavailable`), and for a verdict the person it is addressed to
//!   3. the payload, checked against its attachments
//!   3a. for a `genesis.sign` only: an original that does not name the current edition is `profile_not_current`
//!       (SG-17). `render` and `emit` never apply it, and a change is never refused for its edition here
//!   4. the render (`render_refused`)
//!   4a. the backend's own rule about the scope of the act (`ActScope`)
//!   5. the display channel (`no_display`), then whether the person can be asked now (`biometric_unavailable`)
//!   6. the prompt guard (`prompt_refused`); only then the render and `Signing as ...`, and one signature
//!   7. DER to raw with a low S, verification with the public key, and the statement read back through the reader
//!      of its own kind. A failure of 7 is `internal` and nothing is output.
//!
//! `commands::prepare` owns steps 1 to 4, so `render` and `sign` cannot derive them differently.

use crate::act_scope::ActScope;
use crate::acts;
use crate::agree::{AgreementKey, Point65, KEY_LENGTH};
use crate::cli::{Environment, Identity, Signer};
use crate::commands;
use crate::der;
use crate::devicekey;
use crate::draft::Drafted;
use crate::encoding;
use crate::forms;
use crate::keybackend::{KeyMaterial, SigningRequest};
use crate::methods::GENESIS_SIGN;
use crate::person;
use crate::render::kid12;
use crate::value::{Checked, JValue, Refusal};

fn internal<E>(_: E) -> Refusal {
    Refusal::new("internal")
}

fn signer(environment: &Environment) -> Checked<&Signer> {
    environment.signer().ok_or(Refusal::new("internal"))
}

/// The bound key, if it is of the class this build makes.
fn bound_key(signer: &Signer) -> Checked<KeyMaterial> {
    let backend = &signer.backend;
    backend.bound()?.filter(|key| key.class == backend.key_class()).ok_or(Refusal::new("key_unavailable"))
}

fn identity_of(key: &KeyMaterial) -> Identity {
    Identity { performer: key.person.clone(), kid: key.kid() }
}

/// Who a draft is prepared for: the bound key's person, or the identity of a build that has no signing key.
pub(crate) fn identity(environment: &Environment) -> Checked<Identity> {
    match environment.signer() {
        Some(signer) => Ok(identity_of(&bound_key(signer)?)),
        None => environment.identity.clone().ok_or(Refusal::new("key_unavailable")),
    }
}

/// The backend's agreement key as the port `agree` derives with.
pub(crate) struct BackendAgreement<'a> {
    signer: &'a Signer,
    public: Point65,
}

impl BackendAgreement<'_> {
    pub(crate) fn bound(signer: &Signer) -> Checked<BackendAgreement<'_>> {
        Ok(BackendAgreement { signer, public: bound_key(signer)?.agree })
    }
}

impl AgreementKey for BackendAgreement<'_> {
    fn public(&self) -> Point65 {
        self.public
    }

    fn agree(&self, peer: &Point65, info: &[u8]) -> Result<[u8; KEY_LENGTH], Refusal> {
        self.signer.backend.agree(peer, info)
    }
}

fn key_line(key: &KeyMaterial) -> String {
    format!("Key {} for {}, class {}\n", kid12(&key.kid()), key.person, key.class)
}

/// `keygen` (SG-03): `{label, person}` in, `{agree, class, kid, sign}` out. The display channel is opened before
/// any key exists, and a pair the profile's key rule refuses is never stored.
pub(crate) fn keygen(input: &JValue, environment: &Environment) -> Checked<JValue> {
    let signer = signer(environment)?;
    let refused = || Refusal::new("schema_refused");
    let top = commands::closed(input, &["label", "person"])?;
    let label = top["label"].str().filter(|l| forms::is_label(l)).ok_or_else(refused)?;
    let person = top["person"].str().filter(|p| forms::is_member_id(p)).ok_or_else(refused)?;
    let display = signer.display.open()?;
    let key = signer.backend.create(label, person, &|made| {
        match devicekey::defect(&made.kid(), &made.sign_value(), &made.agree_value()) {
            None => Ok(()),
            Some(why) => Err(internal(why)),
        }
    })?;
    display.show(&key_line(&key))?;
    Ok(key.result())
}

/// `pubkey` (SG-03): the object `keygen` returned. It shows nothing and opens no channel.
pub(crate) fn pubkey(environment: &Environment) -> Checked<JValue> {
    Ok(bound_key(signer(environment)?)?.result())
}

/// Step 3a (SG-08, SG-17): the attached document of a `genesis.sign` is an original that names the current
/// production profile. A document that is not valid alone is left to the render, which refuses it as
/// `attachment_mismatch`: the attachments come first.
fn require_current_edition(method: &str, attachments: &JValue, environment: &Environment) -> Checked<()> {
    let profiles = environment.profiles();
    let document = match attachments.get("document") {
        Some(document) if method == GENESIS_SIGN && document.get("prev").map_or(false, JValue::is_null) => document,
        _ => return Ok(()),
    };
    if crate::genesis::check_alone_in(document, profiles).is_err() {
        return Ok(());
    }
    match document.get("profile").and_then(JValue::str) {
        Some(hash) if profiles.is_current_production(hash) => Ok(()),
        _ => Err(Refusal::new("profile_not_current")),
    }
}

/// `sign` (SG-04 to SG-07): `{attachments, draft}` in, `{jws, receipt_id}` out.
pub(crate) fn sign(input: &JValue, environment: &Environment) -> Checked<JValue> {
    let signer = signer(environment)?;
    let prepared = commands::prepare(
        input,
        environment,
        || {
            let key = bound_key(signer)?;
            Ok((identity_of(&key), key))
        },
        |method, attachments| require_current_edition(method, attachments, environment),
    )?;
    let key = &prepared.key;
    let scope = ActScope::derive(&prepared.method, &prepared.payload, &prepared.attachments, key, environment.profiles())?;
    signer.backend.authorize(&scope)?;

    let display = signer.display.open()?;
    signer.backend.ready()?;

    let header = format!(r#"{{"alg":"ES256","kid":"{}"}}"#, key.kid());
    let signing_input = format!("{}.{}", encoding::base64url(header.as_bytes()), encoding::base64url(&prepared.payload_bytes));
    let request = SigningRequest::new(signing_input.clone().into_bytes(), prepared.rendered.first_line.clone());
    // the guard first: a refused prompt shows nothing (SG-10)
    let platform = signer.prompts.guarded(environment.now(), || {
        display.show(&prepared.rendered.text)?;
        display.show(&format!("Signing as {} with {}\n", key.person, kid12(&key.kid())))?;
        signer.backend.sign(&request)
    })?;

    let signature = der::to_raw_low_s(&platform).map_err(internal)?;
    if !signer.verify.verify(&key.sign, request.message(), &signature) {
        return Err(Refusal::new("internal"));
    }
    let jws = format!("{}.{}", signing_input, encoding::base64url(&signature));
    // What is emitted must pass the reader and the schema checks a verifier will run.
    let parsed = match &prepared.drafted {
        Drafted::Act(draft) => {
            let registry = &environment.profiles().current().registry;
            acts::parse(&jws, registry, &[draft.method.as_str()], Some(draft.head.is_some()))
        }
        Drafted::Person(_) => person::parse(&jws),
    }
    .map_err(internal)?;
    Ok(JValue::Object([("jws".to_string(), JValue::String(jws)), ("receipt_id".to_string(), JValue::String(parsed.id))].into()))
}
