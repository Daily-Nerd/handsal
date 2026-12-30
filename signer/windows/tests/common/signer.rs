//! What every signer test needs: a software key backend, a recording display, a prompt lock a test can hold, a
//! fixed clock and nonce. The backend lives in the test tree only, so no shipped executable can reach it.

use super::{ecdsa, hs};
use handsal_core::act_scope::ActScope;
use handsal_core::agree::{Point65, KEY_LENGTH};
use handsal_core::cli::{self, Environment, Outcome, Signer};
use handsal_core::display::{Display, DisplayChannel};
use handsal_core::emit;
use handsal_core::encoding;
use handsal_core::json;
use handsal_core::keybackend::{KeyBackend, KeyMaterial, SigningRequest};
use handsal_core::methods;
use handsal_core::person;
use handsal_core::profiles::Profiles;
use handsal_core::prompt_guard::{PromptGuard, PromptLock};
use handsal_core::public_verify::PublicVerify;
use handsal_core::sha256;
use handsal_core::value::{Checked, JValue, Refusal};
use std::any::Any;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

pub const NOW: i64 = 1_794_139_140; // 2026-11-08T11:59:00Z
pub const TS: &str = "2026-11-08T11:59:00Z";
pub const CLASS: &str = "apple-se-bio";
pub const REQUEST_B64: &str = "ZGVwbG95IHYy";
pub const DECISION_B64: &str = "cmF0aWZ5";

pub fn nonce() -> String {
    hs("nonce")
}

pub fn jv(text: &str) -> JValue {
    json::parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e:?}: {text}"))
}

pub fn js(text: &str) -> JValue {
    JValue::string(text)
}

pub fn obj<const N: usize>(members: [(&str, JValue); N]) -> JValue {
    JValue::Object(members.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// `value` with `key` set, or removed for `None`.
pub fn with(value: &JValue, key: &str, member: Option<JValue>) -> JValue {
    let mut members = value.dict().expect("an object").clone();
    match member {
        Some(member) => members.insert(key.to_string(), member),
        None => members.remove(key),
    };
    JValue::Object(members)
}

pub fn head() -> JValue {
    obj([("id", js(&hs("h"))), ("kind", js("chain"))])
}

pub fn verdict_draft_for(recipient: &str, request: &str) -> JValue {
    obj([
        ("body", obj([])),
        ("expires_in_s", js("3600")),
        ("head", head()),
        ("method", js(methods::APPROVE)),
        ("org", js(&hs("org"))),
        ("recipient", js(recipient)),
        ("relay", js("r.example")),
        ("request_id", js(request)),
    ])
}

pub fn verdict_draft() -> JValue {
    verdict_draft_for("alice", "req-00000001")
}

pub fn request_attached() -> JValue {
    obj([("request_b64", js(REQUEST_B64))])
}

pub fn person_draft() -> JValue {
    obj([
        ("body", obj([("action", js("ratify ruling")), ("consumer", js("notes")), ("subject", js("ruling-0001"))])),
        ("expires_in_s", js("3600")),
        ("method", js(person::METHOD)),
    ])
}

pub fn sign_input(draft: JValue, attachments: JValue) -> JValue {
    obj([("attachments", attachments), ("draft", draft)])
}

pub fn verdict_input() -> JValue {
    sign_input(verdict_draft(), request_attached())
}

pub fn keygen_input(label: &str, person: &str) -> JValue {
    obj([("label", js(label)), ("person", js(person))])
}

pub fn error_line(code: &str) -> String {
    format!("{{\"error\":\"{code}\"}}")
}

pub fn line(outcome: &Outcome) -> String {
    String::from_utf8(outcome.line.clone()).unwrap()
}

#[track_caller]
pub fn refused(outcome: &Outcome, exit: i32, code: &str) {
    assert_eq!((outcome.exit, line(outcome).as_str()), (exit, error_line(code).as_str()));
}

#[track_caller]
pub fn result(outcome: &Outcome) -> JValue {
    assert_eq!(outcome.exit, 0, "{}", line(outcome));
    json::parse(&outcome.line).unwrap()
}

pub fn text_of<'a>(value: &'a JValue, key: &str) -> &'a str {
    value.get(key).and_then(JValue::str).unwrap_or_else(|| panic!("no string {key} in {value:?}"))
}

/// The three parts of the `jws` of a successful `sign`.
pub struct Jws {
    pub signing_input: String,
    pub header: Vec<u8>,
    pub payload: Vec<u8>,
    pub signature: [u8; 64],
}

#[track_caller]
pub fn jws_of(outcome: &Outcome) -> Jws {
    let answer = result(outcome);
    let text = text_of(&answer, "jws");
    let parts: Vec<&str> = text.split('.').collect();
    assert_eq!(parts.len(), 3);
    Jws {
        signing_input: format!("{}.{}", parts[0], parts[1]),
        header: encoding::base64url_decode(parts[0]).unwrap(),
        payload: encoding::base64url_decode(parts[1]).unwrap(),
        signature: encoding::base64url_decode(parts[2]).unwrap().try_into().expect("64 bytes"),
    }
}

// MARK: what the person saw and was asked, in order

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Shown(String),
    Prompt(String),
}

/// One log for the display and the key, so a test can say which came first (SG-07).
pub type Log = Arc<Mutex<Vec<Event>>>;

// MARK: the software backend

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Normal,
    HighS,
    Cancel,
    InvalidatedAtSign,
    Invalidated,
    DoubleHash,
    BrokenSignature,
    SensorUnavailable,
}

pub struct Keys {
    pub signing: [u8; 32],
    pub agreement: [u8; 32],
    pub material: KeyMaterial,
}

pub struct State {
    pub mode: Mode,
    pub key: Option<Keys>,
    pub prompts: Vec<String>,
    pub log: Log,
    pub messages: Vec<Vec<u8>>,
    pub authorizations: Vec<ActScope>,
    pub authorize_refusal: Option<&'static str>,
    pub creations: usize,
    pub agreements: usize,
    /// The shared secrets `agree` computed, so the key material scan can look for them.
    pub secrets: Vec<[u8; 32]>,
    pub makes_equal_pair: bool,
    /// The class written into the key `create` stores, when it is not the build's own.
    pub stored_class: Option<String>,
    /// What `sign` hands back instead of a signature.
    pub raw_answer: Option<Vec<u8>>,
}

#[derive(Clone)]
pub struct Software {
    class: String,
    state: Arc<Mutex<State>>,
}

/// A test scalar: the digest of a seed, which is below n for every seed used here.
pub fn scalar(seed: &str) -> [u8; 32] {
    sha256::digest(seed.as_bytes())
}

fn der_integer(value: &[u8]) -> Vec<u8> {
    let start = value.iter().position(|&b| b != 0).unwrap_or(value.len() - 1);
    let mut content = value[start..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    let mut out = vec![0x02, content.len() as u8];
    out.extend(content);
    out
}

/// The form a platform hands back.
pub fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    let body = [der_integer(r), der_integer(s)].concat();
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

fn is_high(s: &[u8; 32]) -> bool {
    let s = handsal_core::devicekey::from_be(s);
    let other = handsal_core::devicekey::sub_mod(&handsal_core::devicekey::N, &s);
    handsal_core::devicekey::less(&other, &s)
}

fn negate(s: &[u8; 32]) -> [u8; 32] {
    use handsal_core::devicekey::{to_be, N};
    // n - s for s below n: the subtraction borrows once and the result is already reduced
    let mut out = [0u8; 32];
    let n = to_be(&N);
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut v = i16::from(n[i]) - i16::from(s[i]) - borrow;
        borrow = i16::from(v < 0);
        if v < 0 {
            v += 256;
        }
        out[i] = v as u8;
    }
    out
}

impl Software {
    pub fn new(class: &str) -> Software {
        Software {
            class: class.to_string(),
            state: Arc::new(Mutex::new(State {
                mode: Mode::Normal,
                key: None,
                prompts: Vec::new(),
                log: Log::default(),
                messages: Vec::new(),
                authorizations: Vec::new(),
                authorize_refusal: None,
                creations: 0,
                agreements: 0,
                secrets: Vec::new(),
                makes_equal_pair: false,
                stored_class: None,
                raw_answer: None,
            })),
        }
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }
}

impl KeyBackend for Software {
    fn key_class(&self) -> &str {
        &self.class
    }

    fn bound(&self) -> Checked<Option<KeyMaterial>> {
        let state = self.state();
        if state.mode == Mode::Invalidated && state.key.is_some() {
            return Err(Refusal::new("key_unavailable"));
        }
        Ok(state.key.as_ref().map(|k| k.material.clone()))
    }

    fn create(&self, label: &str, person: &str, accept: &dyn Fn(&KeyMaterial) -> Checked<()>) -> Checked<KeyMaterial> {
        let mut state = self.state();
        if state.key.is_some() {
            return Err(Refusal::new("key_exists"));
        }
        let signing = scalar(&format!("sign {label} {person} {}", self.class));
        let agreement = if state.makes_equal_pair { signing } else { scalar(&format!("agree {label} {person} {}", self.class)) };
        let material = KeyMaterial {
            class: state.stored_class.clone().unwrap_or_else(|| self.class.clone()),
            person: person.to_string(),
            sign: ecdsa::public_key(&signing),
            agree: ecdsa::public_key(&agreement),
        };
        accept(&material)?;
        state.key = Some(Keys { signing, agreement, material: material.clone() });
        state.creations += 1;
        Ok(material)
    }

    fn sign(&self, request: &SigningRequest) -> Checked<Vec<u8>> {
        let mut state = self.state();
        state.prompts.push(request.prompt().to_string());
        state.log.lock().unwrap().push(Event::Prompt(request.prompt().to_string()));
        state.messages.push(request.message().to_vec());
        match state.mode {
            Mode::Cancel => return Err(Refusal::new("user_cancel")),
            Mode::InvalidatedAtSign => return Err(Refusal::new("key_unavailable")),
            _ => {}
        }
        if let Some(answer) = &state.raw_answer {
            return Ok(answer.clone());
        }
        let key = state.key.as_ref().ok_or(Refusal::new("key_unavailable"))?;
        let message = match state.mode {
            Mode::DoubleHash => sha256::digest(request.message()).to_vec(),
            _ => request.message().to_vec(),
        };
        let (mut r, mut s) = ecdsa::sign(&key.signing, &message);
        if state.mode == Mode::HighS && !is_high(&s) {
            s = negate(&s);
        }
        if state.mode == Mode::BrokenSignature {
            r[31] ^= 1;
        }
        Ok(der(&r, &s))
    }

    fn agree(&self, peer: &Point65, info: &[u8]) -> Result<[u8; KEY_LENGTH], Refusal> {
        let mut state = self.state();
        let key = state.key.as_ref().ok_or(Refusal::new("key_unavailable"))?;
        let (secret, _) = super::p256::multiply(&key.agreement, &peer[1..33], &peer[33..]).ok_or(Refusal::new("internal"))?;
        state.agreements += 1;
        state.secrets.push(secret);
        // not the derivation of SG-16, which `tests/agree.rs` pins: any one-way function of secret and info does here
        Ok(sha256::digest(&[&secret[..], info].concat()))
    }

    fn ready(&self) -> Checked<()> {
        match self.state().mode {
            Mode::SensorUnavailable => Err(Refusal::new("biometric_unavailable")),
            _ => Ok(()),
        }
    }

    fn authorize(&self, scope: &ActScope) -> Checked<()> {
        let mut state = self.state();
        state.authorizations.push(scope.clone());
        match state.authorize_refusal {
            Some(code) => Err(Refusal::new(code)),
            None => Ok(()),
        }
    }
}

// MARK: display, lock, verifier

#[derive(Clone, Default)]
pub struct Recording {
    pub log: Log,
    /// The index of the `show` call that is `no_display`, counted from 0: a channel that closed under the signer.
    pub failing_show: Arc<Mutex<Option<usize>>>,
    shows: Arc<Mutex<usize>>,
    pub opened: Arc<Mutex<usize>>,
    /// No channel: `open` is `no_display`.
    pub missing: Arc<AtomicBool>,
}

struct Screen(Recording);

impl Display for Screen {
    fn show(&self, text: &str) -> Checked<()> {
        let mut shows = self.0.shows.lock().unwrap();
        let this = *shows;
        *shows += 1;
        if *self.0.failing_show.lock().unwrap() == Some(this) {
            return Err(Refusal::new("no_display"));
        }
        self.0.log.lock().unwrap().push(Event::Shown(text.to_string()));
        Ok(())
    }
}

impl DisplayChannel for Recording {
    fn open(&self) -> Checked<Box<dyn Display>> {
        if self.missing.load(Ordering::SeqCst) {
            return Err(Refusal::new("no_display"));
        }
        *self.opened.lock().unwrap() += 1;
        Ok(Box::new(Screen(self.clone())))
    }
}

impl Recording {
    pub fn shown(&self) -> Vec<String> {
        let shown = |event: &Event| match event {
            Event::Shown(text) => Some(text.clone()),
            Event::Prompt(_) => None,
        };
        self.log.lock().unwrap().iter().filter_map(shown).collect()
    }

    pub fn text(&self) -> String {
        self.shown().concat()
    }
}

/// The lock that spans signers: held by at most one holder.
#[derive(Clone, Default)]
pub struct Lock {
    pub held: Arc<AtomicBool>,
    pub broken: Arc<AtomicBool>,
}

pub struct Held(Arc<AtomicBool>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl PromptLock for Lock {
    fn acquire(&self) -> Checked<Box<dyn Any>> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(Refusal::new("internal"));
        }
        if self.held.swap(true, Ordering::SeqCst) {
            return Err(Refusal::new("prompt_refused"));
        }
        Ok(Box::new(Held(self.held.clone())))
    }
}

pub struct SoftwareVerify;

impl PublicVerify for SoftwareVerify {
    fn verify(&self, key: &Point65, message: &[u8], signature: &[u8; 64]) -> bool {
        ecdsa::verify(key, message, signature)
    }
}

// MARK: the rig

/// One signer process: the parts that outlive a run, and the environment built from them.
pub struct Rig {
    pub backend: Software,
    pub display: Recording,
    pub lock: Lock,
    pub prompts: Arc<PromptGuard>,
    pub clock: Arc<AtomicI64>,
    pub profiles: &'static Profiles,
}

impl Rig {
    /// A signer of class `class` with no key yet.
    pub fn unbound(class: &str) -> Rig {
        let lock = Lock::default();
        let backend = Software::new(class);
        let display = Recording { log: backend.state().log.clone(), ..Recording::default() };
        Rig {
            backend,
            display,
            prompts: Arc::new(PromptGuard::new(Box::new(lock.clone()))),
            lock,
            clock: Arc::new(AtomicI64::new(NOW)),
            profiles: Profiles::standard(),
        }
    }

    pub fn of(person: &str) -> Rig {
        let rig = Rig::unbound(CLASS);
        rig.backend.create("laptop", person, &|_| Ok(())).unwrap();
        rig.backend.state().creations = 0;
        rig
    }

    pub fn alice() -> Rig {
        Rig::of("alice")
    }

    pub fn limited(mut self, max: usize) -> Rig {
        self.prompts = Arc::new(PromptGuard::limited(Box::new(self.lock.clone()), max, 60));
        self
    }

    pub fn without_display(self) -> Rig {
        self.display.missing.store(true, Ordering::SeqCst);
        self
    }

    pub fn material(&self) -> KeyMaterial {
        self.backend.state().key.as_ref().expect("a bound key").material.clone()
    }

    pub fn environment(&self) -> Environment {
        let clock = self.clock.clone();
        let nonce = nonce();
        Environment::new(None, Box::new(move || clock.load(Ordering::SeqCst)), Box::new(move || Ok(nonce.clone())))
            .with_profiles(self.profiles)
            .with_signer(Signer {
                backend: Box::new(self.backend.clone()),
                verify: Box::new(SoftwareVerify),
                display: Box::new(self.display.clone()),
                prompts: self.prompts.clone(),
            })
    }

    pub fn run(&self, command: &str, input: Option<&JValue>) -> Outcome {
        let mut read = || {
            let mut bytes = emit::result_line(input.unwrap_or_else(|| panic!("{command} read stdin")));
            bytes.push(b'\n');
            Ok(bytes)
        };
        cli::run(&[command.to_string()], &mut read, &self.environment())
    }

    pub fn sign(&self, input: &JValue) -> Outcome {
        self.run("sign", Some(input))
    }

    /// No prompt was opened and nothing was shown.
    pub fn nothing_asked(&self) -> bool {
        self.backend.state().prompts.is_empty() && self.display.shown().is_empty()
    }
}
