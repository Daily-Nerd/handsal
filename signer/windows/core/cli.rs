//! The signer's command line (SG-01, SG-02, SG-08), as a function from arguments and stdin bytes
//! to one output line and an exit code, so everything it does is testable without a process.
//!
//! Invariants: exactly one JCS line per run (the entry point adds the closing LF), exit codes 0 to
//! 5 only, stdout never carries a render. `version` shows no prompt and reads no stdin; `agree` shows no prompt either. Every other
//! command reads at most one object from stdin through the canonical subset recognizer, bounded by
//! MAX_INPUT (SG-01).
//! Failure modes: every failure is `{"error":code}` with the exit code of SG-08; an error nobody
//! listed is `internal`, exit 5, never a made-up code and never exit 0.
//!
//! `run_conformance` is the entry point of `handsal-sign-conformance` (CF-04). It is the same core
//! with the CF-03 form of `render` and the shipped `emit`: it holds no key, shows no prompt and
//! reads neither the clock nor a random source, because every value its output depends on is in
//! its input.

use crate::agree::AgreementKey;
use crate::commands;
use crate::display::DisplayChannel;
use crate::emit;
use crate::json;
use crate::keybackend::KeyBackend;
use crate::limits::max_input;
use crate::profiles::Profiles;
use crate::prompt_guard::PromptGuard;
use crate::public_verify::PublicVerify;
use crate::registry::Registry;
use crate::render::RenderInput;
use crate::render_attach;
use crate::sign;
use crate::subset;
use crate::value::{Checked, JValue, Refusal};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

/// The person and key a signer is bound to at keygen (SG-03).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    pub performer: String,
    pub kid: String,
}

/// What a platform supplies for a signer that holds a key: all of it or none, so a signer cannot be built with a
/// key and no way to show, verify or guard.
pub struct Signer {
    pub backend: Box<dyn KeyBackend>,
    pub verify: Box<dyn PublicVerify>,
    pub display: Box<dyn DisplayChannel>,
    /// Shared by every environment of one process: the prompt limit is the process's (SG-10).
    pub prompts: Arc<PromptGuard>,
}

/// What the signer owns and a caller never supplies: who it signs as, its clock, its randomness.
pub struct Environment {
    /// An identity with no signing key, for `render` alone. A `signer` takes it from its key instead, and never
    /// holds both. `None` with no signer: `render` answers `key_unavailable`.
    pub identity: Option<Identity>,
    /// The class of a build that names one without a key backend (SG-02). A `signer` is its own owner of the class;
    /// with neither, `version` is `internal`.
    key_class: Option<String>,
    /// The device's agreement key (SG-16), none until a backend supplies it.
    agreement: Option<Box<dyn AgreementKey>>,
    signer: Option<Signer>,
    now: Box<dyn Fn() -> i64>,
    nonce: Box<dyn Fn() -> Checked<String>>,
    /// The editions this signer implements (SG-02, SG-12). The build's own table unless a test injects another.
    profiles: &'static Profiles,
}

impl Environment {
    pub fn new(identity: Option<Identity>, now: Box<dyn Fn() -> i64>, nonce: Box<dyn Fn() -> Checked<String>>) -> Environment {
        Environment { identity, key_class: None, agreement: None, signer: None, now, nonce, profiles: Profiles::standard() }
    }

    /// Replaces the edition table, for a test of a set the build does not embed.
    pub fn with_profiles(mut self, profiles: &'static Profiles) -> Environment {
        self.profiles = profiles;
        self
    }

    /// Names the class of the key backend. A class the registry does not hold is a bug in the backend, so it
    /// stops the process here instead of printing a class no verifier knows.
    pub fn with_key_class(mut self, class: &str) -> Environment {
        assert!(self.signer.is_none(), "the signer's backend names the key class");
        registered(class);
        self.key_class = Some(class.to_string());
        self
    }

    /// Hands the environment the device's agreement key, the one `agree` uses (SG-16).
    pub fn with_agreement_key(mut self, key: Box<dyn AgreementKey>) -> Environment {
        assert!(self.signer.is_none(), "the signer's backend holds the agreement key");
        self.agreement = Some(key);
        self
    }

    /// Makes this a signer with a key. Whatever it replaces must not be set as well: the backend is the one owner
    /// of who signs, the class and the agreement key.
    pub fn with_signer(mut self, signer: Signer) -> Environment {
        assert!(self.identity.is_none() && self.key_class.is_none() && self.agreement.is_none(), "a signer owns its key");
        registered(signer.backend.key_class());
        self.signer = Some(signer);
        self
    }

    pub(crate) fn signer(&self) -> Option<&Signer> {
        self.signer.as_ref()
    }

    /// The editions this signer implements.
    pub(crate) fn profiles(&self) -> &'static Profiles {
        self.profiles
    }

    /// The agreement key, `None` while no key is bound.
    pub fn agreement_key(&self) -> Option<&dyn AgreementKey> {
        self.agreement.as_deref()
    }

    /// A fixed clock and nonce, for tests and for any caller that must be deterministic.
    pub fn fixed(identity: Option<Identity>, now: i64, nonce: String) -> Environment {
        Environment::new(identity, Box::new(move || now), Box::new(move || Ok(nonce.clone())))
    }

    /// No key and no entropy source: this core ships none. A platform's signer supplies the
    /// key and a CSPRNG; in a build without one `render` stops at `key_unavailable` before any nonce is
    /// drawn, and a draw would be `internal`, never a made-up value.
    pub fn unbound() -> Environment {
        let clock = || SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
        Environment::new(None, Box::new(clock), Box::new(|| Err(Refusal::new("internal"))))
    }

    /// The production profile of the newest edition of this environment's table: what a signer creates under
    /// (SG-02). The one source of "the current profile" for every command.
    pub fn current_production(&self) -> &str {
        &self.profiles.current().production
    }

    pub fn now(&self) -> i64 {
        (self.now)()
    }

    pub fn nonce(&self) -> Checked<String> {
        (self.nonce)()
    }
}

/// Whether the registry of this build lists `class` for production. A library whose class it does not list builds
/// no signer with that class and answers as a build with no key backend.
pub fn is_registered(class: &str) -> bool {
    Registry::standard().lookup_class(class, false).is_some()
}

/// A class the registry does not hold is a bug in the backend, so it stops the process here instead of printing a
/// class no verifier knows.
fn registered(class: &str) {
    if !is_registered(class) {
        panic!("key class {} is not in the registry", class);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub exit: i32,
    pub line: Vec<u8>,
}

impl Outcome {
    /// The bytes of stdout: the line and its closing LF.
    pub fn framed(self) -> Vec<u8> {
        let mut line = self.line;
        line.push(b'\n');
        line
    }
}

/// stdin, read once and only when the command needs it. A failed read is `internal`.
pub type ReadStdin<'a> = &'a mut dyn FnMut() -> Checked<Vec<u8>>;

const REFUSED_INPUT: [&str; 9] = [
    "schema_refused",
    "render_refused",
    "attachment_missing",
    "attachment_mismatch",
    "unsupported_method",
    "unsupported_command",
    "identity_mismatch",
    "key_exists",
    "profile_not_current",
];

/// Codes the checker-form renderer and the validators use; the signer says `schema_refused`.
const SCHEMA_LIKE: [&str; 7] =
    ["schema", "body_schema", "malformed_input", "genesis_schema", "payload_not_canonical_subset", "payload_too_large", "jws_shape"];

pub(crate) fn error_line(code: &str) -> Vec<u8> {
    format!("{{\"error\":\"{}\"}}", code).into_bytes()
}

fn error(code: &str, exit: i32) -> Outcome {
    Outcome { exit, line: error_line(code) }
}

/// The codes of SG-08 with their exit codes: the one table, for the signer that states a code and for the port that
/// reads one, and for a library that reads a platform's answer.
pub fn sg08(code: &str) -> Option<(&'static str, i32)> {
    let others = [
        ("user_cancel", 1),
        ("key_unavailable", 3),
        ("no_display", 4),
        ("prompt_refused", 4),
        ("biometric_unavailable", 4),
        ("internal", 5),
    ];
    REFUSED_INPUT.into_iter().map(|refused| (refused, 2)).chain(others).find(|(listed, _)| *listed == code)
}

/// SG-08: the exit code of a refusal. A code nobody listed is `internal`, exit 5.
pub fn outcome_for(refusal: Refusal) -> Outcome {
    let code = refusal.code;
    if let Some((code, exit)) = sg08(code) {
        return error(code, exit);
    }
    if SCHEMA_LIKE.contains(&code) {
        return error("schema_refused", 2);
    }
    match code {
        "method_unknown" => error("unsupported_method", 2),
        _ => error("internal", 5),
    }
}

fn finish(result: Checked<JValue>) -> Outcome {
    match result {
        Ok(value) => Outcome { exit: 0, line: emit::result_line(&value) },
        Err(refusal) => outcome_for(refusal),
    }
}

/// One object from stdin: at most MAX_INPUT bytes, one trailing LF of framing removed, read
/// through the canonical subset recognizer.
fn read_object(bytes: &[u8]) -> Checked<JValue> {
    let refused = || Refusal::new("schema_refused");
    if bytes.len() > max_input() {
        return Err(refused());
    }
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    subset::parse(body, max_input()).map_err(|_| refused())
}

fn version(environment: &Environment) -> Checked<JValue> {
    let class = environment.signer.as_ref().map(|s| s.backend.key_class()).or(environment.key_class.as_deref());
    let class = class.ok_or_else(|| Refusal::new("internal"))?;
    let hashes = environment.profiles.production_hashes();
    Ok(JValue::Object(
        [
            ("class".to_string(), JValue::string(class)),
            ("impl".to_string(), JValue::string("handsal-sign-rust")),
            ("profiles".to_string(), JValue::Array(hashes.iter().map(|h| JValue::string(h)).collect())),
            // the current edition is the last one of `profiles` (SG-02)
            ("spec".to_string(), JValue::string(hashes.last().expect("a profile set lists at least one edition"))),
        ]
        .into(),
    ))
}

fn unsupported_command() -> Outcome {
    outcome_for(Refusal::new("unsupported_command"))
}

/// One command of the signer (SG-01): what the binary prints and exits with.
///
/// The outcome is unjudged. It is public because the binary writes it as it is; a library that embeds the signer
/// MUST read answers through `signer_port::SignerPort`, which checks them (CF-20, CF-22), and must not hand this
/// outcome to an app.
pub fn run(args: &[String], read_stdin: ReadStdin, environment: &Environment) -> Outcome {
    let [command] = args else { return unsupported_command() };
    let mut input = || read_stdin().and_then(|bytes| read_object(&bytes));
    match command.as_str() {
        "version" => finish(version(environment)),
        "emit" => finish(input().and_then(|v| commands::emit(&v))),
        "render" => finish(input().and_then(|v| commands::render(&v, environment))),
        "agree" => finish(input().and_then(|v| commands::agree(&v, environment))),
        // a build with no key backend cannot do this work, and reads nothing
        "keygen" | "pubkey" | "sign" if environment.signer.is_none() => outcome_for(Refusal::new("internal")),
        "keygen" => finish(input().and_then(|v| sign::keygen(&v, environment))),
        "pubkey" => finish(sign::pubkey(environment)),
        "sign" => finish(input().and_then(|v| sign::sign(&v, environment))),
        _ => unsupported_command(),
    }
}

// The conformance entry point

fn checker_error(code: &str) -> Outcome {
    Outcome { exit: 0, line: error_line(code) }
}

/// The CF-03 `render`: `{attachments, kid, method, payload}`. Input that is not I-JSON within the
/// bound is `unparseable_input`, a mistyped input is `malformed_input`, a rule of the profile
/// saying no is `{"error": code}`; every result exits 0.
fn conformance_render(stdin: &[u8]) -> Outcome {
    if stdin.len() > max_input() {
        return checker_error("unparseable_input");
    }
    let Ok(value) = json::parse(stdin) else { return checker_error("unparseable_input") };
    let shape = value.dict().filter(|m| m.len() == 4).and_then(|m| {
        Some(RenderInput {
            attachments: m.get("attachments").filter(|a| a.dict().is_some())?.clone(),
            kid: m.get("kid")?.str()?.to_string(),
            method: m.get("method")?.str()?.to_string(),
            payload: m.get("payload").filter(|p| p.dict().is_some())?.clone(),
        })
    });
    let Some(input) = shape else { return checker_error("malformed_input") };
    match render_attach::render(&input) {
        Ok(rendered) => {
            let result = JValue::Object(
                [("first_line".to_string(), JValue::String(rendered.first_line)), ("text".to_string(), JValue::String(rendered.text))].into(),
            );
            Outcome { exit: 0, line: emit::result_line(&result) }
        }
        Err(refusal) => checker_error(refusal.code),
    }
}

pub fn run_conformance(args: &[String], read_stdin: ReadStdin) -> Outcome {
    let [command] = args else { return unsupported_command() };
    match command.as_str() {
        "render" => match read_stdin() {
            Ok(bytes) => conformance_render(&bytes),
            Err(refusal) => outcome_for(refusal),
        },
        "emit" => finish(read_stdin().and_then(|bytes| read_object(&bytes)).and_then(|v| commands::emit(&v))),
        _ => unsupported_command(),
    }
}
