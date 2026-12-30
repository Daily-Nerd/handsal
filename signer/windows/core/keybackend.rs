//! The key store and signer behind the signer's commands (KC-07, SG-03, SG-05, SG-16), as a port.
//!
//! Owner of: the private keys, which never leave it, and the user verification that guards the signing key. The
//! core owns everything else: the draft, the payload, the render, the DER and low-S rules and the
//! self-verification. A backend creates a key, says which key it holds, and signs the one request the core gives it
//! after a fresh user verification of its own.
//!
//! Invariants:
//! - One key per configuration. `create` never overwrites; a second call is `key_exists`.
//! - `create` hands the new public keys to `accept` before anything is stored, so a refused pair leaves no key.
//! - `sign` needs a fresh user verification on every call and keeps no authentication context.
//! - Only the core can build a `SigningRequest`, and only from a draft it has rendered, so nothing outside can ask
//!   a key to sign bytes of its choosing or skip the render.
//! - `agree` asks nothing of a person, never uses the signing key and returns only the derived bytes.
//!
//! Failure modes, each a `Refusal` with its code of SG-08: `key_exists`, `key_unavailable` (no key, or one the
//! platform will not use), `user_cancel`, `biometric_unavailable`, `internal`.

use crate::act_scope::ActScope;
use crate::agree::{Point65, KEY_LENGTH};
use crate::encoding;
use crate::value::{Checked, JValue};

/// What a backend holds for the one key of this configuration: the person it signs as (bound at keygen), the
/// class, and the two public keys. The `kid` is derived, never stored, so it cannot disagree with the signing key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyMaterial {
    pub class: String,
    pub person: String,
    pub sign: Point65,
    pub agree: Point65,
}

fn coordinate(bytes: &[u8]) -> String {
    encoding::base64url(bytes)
}

fn point_value(point: &Point65) -> JValue {
    JValue::Object(
        [("x".to_string(), JValue::String(coordinate(&point[1..33]))), ("y".to_string(), JValue::String(coordinate(&point[33..])))].into(),
    )
}

impl KeyMaterial {
    pub fn kid(&self) -> String {
        kid_of(&self.sign)
    }

    pub fn sign_value(&self) -> JValue {
        point_value(&self.sign)
    }

    pub fn agree_value(&self) -> JValue {
        point_value(&self.agree)
    }

    /// The `{agree, class, kid, sign}` result of `keygen` and `pubkey` (SG-03).
    pub fn result(&self) -> JValue {
        key_object(&self.class, &self.sign, &self.agree)
    }
}

fn kid_of(sign: &Point65) -> String {
    encoding::thumbprint(&coordinate(&sign[1..33]), &coordinate(&sign[33..]))
}

/// The object of SG-03 for a class and two public points.
pub(crate) fn key_object(class: &str, sign: &Point65, agree: &Point65) -> JValue {
    JValue::Object(
        [
            ("agree".to_string(), point_value(agree)),
            ("class".to_string(), JValue::string(class)),
            ("kid".to_string(), JValue::String(kid_of(sign))),
            ("sign".to_string(), point_value(sign)),
        ]
        .into(),
    )
}

/// One signature the core asks for. A backend reads it and nothing outside the core can make one:
///
/// ```
/// use handsal_core::keybackend::SigningRequest;
/// fn read(request: &SigningRequest) -> (&[u8], &str) {
///     (request.message(), request.prompt())
/// }
/// ```
/// ```compile_fail
/// use handsal_core::keybackend::SigningRequest;
/// let request = SigningRequest::new(Vec::new(), String::new());
/// ```
/// ```compile_fail
/// use handsal_core::keybackend::SigningRequest;
/// let request = SigningRequest { message: Vec::new(), prompt: String::new() };
/// ```
pub struct SigningRequest {
    message: Vec<u8>,
    prompt: String,
}

impl SigningRequest {
    pub(crate) fn new(message: Vec<u8>, prompt: String) -> SigningRequest {
        SigningRequest { message, prompt }
    }

    /// The bytes to sign with ES256: the ASCII of `b64url(header).b64url(payload)`, not yet hashed.
    pub fn message(&self) -> &[u8] {
        &self.message
    }

    /// Line 1 of the render, the text of the platform's prompt (SG-07).
    pub fn prompt(&self) -> &str {
        &self.prompt
    }
}

/// Every backend states its own rule for `authorize`. With it, a backend compiles:
///
/// ```
/// use handsal_core::act_scope::ActScope;
/// use handsal_core::keybackend::{KeyBackend, KeyMaterial, SigningRequest};
/// use handsal_core::value::Checked;
/// struct Store;
/// impl KeyBackend for Store {
///     fn key_class(&self) -> &str { "" }
///     fn bound(&self) -> Checked<Option<KeyMaterial>> { Ok(None) }
///     fn create(&self, _: &str, _: &str, _: &dyn Fn(&KeyMaterial) -> Checked<()>) -> Checked<KeyMaterial> { todo!() }
///     fn sign(&self, _: &SigningRequest) -> Checked<Vec<u8>> { todo!() }
///     fn agree(&self, _: &[u8; 65], _: &[u8]) -> Checked<[u8; 32]> { todo!() }
///     fn authorize(&self, _: &ActScope) -> Checked<()> { Ok(()) }
/// }
/// ```
///
/// Without it, the same backend does not:
///
/// ```compile_fail
/// use handsal_core::keybackend::{KeyBackend, KeyMaterial, SigningRequest};
/// use handsal_core::value::Checked;
/// struct Store;
/// impl KeyBackend for Store {
///     fn key_class(&self) -> &str { "" }
///     fn bound(&self) -> Checked<Option<KeyMaterial>> { Ok(None) }
///     fn create(&self, _: &str, _: &str, _: &dyn Fn(&KeyMaterial) -> Checked<()>) -> Checked<KeyMaterial> { todo!() }
///     fn sign(&self, _: &SigningRequest) -> Checked<Vec<u8>> { todo!() }
///     fn agree(&self, _: &[u8; 65], _: &[u8]) -> Checked<[u8; 32]> { todo!() }
/// }
/// ```
pub trait KeyBackend {
    /// The registry id of the class of key this backend makes.
    fn key_class(&self) -> &str;

    /// The key bound to this configuration, `None` when there is none.
    fn bound(&self) -> Checked<Option<KeyMaterial>>;

    fn create(&self, label: &str, person: &str, accept: &dyn Fn(&KeyMaterial) -> Checked<()>) -> Checked<KeyMaterial>;

    /// ES256 over `request.message()` after a fresh verification whose prompt text is `request.prompt()`, as the
    /// DER `SEQUENCE { r, s }` a platform key store returns. The core converts, normalizes and verifies it.
    fn sign(&self, request: &SigningRequest) -> Checked<Vec<u8>>;

    /// ECDH between the agreement key and `peer` (already checked to be on P-256), then HKDF-SHA-256 with an empty
    /// salt over `info` (`agree::info`). The shared secret stays inside.
    fn agree(&self, peer: &Point65, info: &[u8]) -> Checked<[u8; KEY_LENGTH]>;

    /// Asked before anything is shown: `biometric_unavailable` when the platform cannot verify a person now. A
    /// backend with no such condition keeps this body.
    fn ready(&self) -> Checked<()> {
        Ok(())
    }

    /// Step 4a of `sign`, after the render and before the display: may this key sign this act? Required, with no
    /// default: every backend states its own rule, so a new one cannot inherit "anything goes" by omission.
    fn authorize(&self, scope: &ActScope) -> Checked<()>;
}
