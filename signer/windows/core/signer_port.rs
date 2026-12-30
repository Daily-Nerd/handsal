//! The signer port (CF-20): the contract of a signer's answer, once, over any transport.
//!
//! Owner of every check of an answer: one line and its LF; at exit 0 the closed object of the command in one JCS
//! line, with `kid` the thumbprint of `sign` for a key; else an SG-08 code whose exit code matches, which is a
//! refusal with that code. Anything else, a transport failure included, is an unavailable signer and never a
//! default or a partial answer. `pubkey` has one refusal of its own, `key_unavailable` (SG-03); the shared case
//! table gives every other code there as unavailable.

use crate::agree::Point65;
use crate::cli::{self, Environment};
use crate::emit;
use crate::encoding;
use crate::forms;
use crate::inprocess::InProcess;
use crate::json;
use crate::keybackend;
use crate::ports::{Command, Raw, SignerTransport};
use crate::value::JValue;
use std::collections::BTreeMap;

/// The longest line of a key object or of a refusal.
pub const MAX_LINE: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortError {
    /// the signer refused, with this SG-08 code
    Refused(&'static str),
    /// `signer_unavailable`: no answer that the contract accepts
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub class: String,
    pub implementation: String,
    pub profiles: Vec<String>,
    pub spec: String,
}

/// The answer of `keygen` and `pubkey`, with `kid` checked against `sign`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeys {
    pub class: String,
    pub kid: String,
    pub sign: Point65,
    pub agree: Point65,
}

impl PublicKeys {
    /// The object of SG-03.
    pub fn value(&self) -> JValue {
        keybackend::key_object(&self.class, &self.sign, &self.agree)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed {
    pub jws: String,
    pub receipt_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Text {
    pub first_line: String,
    pub text: String,
}

type Members = BTreeMap<String, JValue>;

/// `value` as an object with exactly `keys`.
fn closed<'a>(value: &'a JValue, keys: &[&str]) -> Option<&'a Members> {
    value.dict().filter(|members| members.len() == keys.len() && keys.iter().all(|k| members.contains_key(*k)))
}

fn string(value: &JValue, is: fn(&str) -> bool) -> Option<String> {
    value.str().filter(|s| is(s)).map(str::to_string)
}

fn any(_: &str) -> bool {
    true
}

fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.len() % 2 == 0 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_jws(text: &str) -> bool {
    text.split('.').count() == 3 && text.split('.').all(|part| encoding::base64url_decode(part).is_some())
}

fn point(value: &JValue) -> Option<Point65> {
    let members = closed(value, &["x", "y"])?;
    let mut out = [4u8; 65];
    for (name, from) in [("x", 1), ("y", 33)] {
        let coordinate = string(&members[name], forms::is_b64u32)?;
        out[from..from + 32].copy_from_slice(&encoding::base64url_decode(&coordinate)?);
    }
    Some(out)
}

fn public_keys(value: &JValue) -> Option<PublicKeys> {
    let members = closed(value, &["agree", "class", "kid", "sign"])?;
    let keys = PublicKeys {
        class: string(&members["class"], forms::is_class_id)?,
        kid: string(&members["kid"], forms::is_b64u32)?,
        sign: point(&members["sign"])?,
        agree: point(&members["agree"])?,
    };
    (keys.value().get("kid").and_then(JValue::str) == Some(&keys.kid)).then_some(keys)
}

/// The one line of `raw` without its LF, when that is what it is.
fn line_of(raw: &Raw) -> Option<&[u8]> {
    raw.line.strip_suffix(b"\n").filter(|line| !line.contains(&b'\n'))
}

/// The value of a line that is exactly one JCS line.
fn value_of(line: &[u8]) -> Option<JValue> {
    json::parse(line).ok().filter(|value| emit::result_line(value) == line)
}

/// The SG-08 code `raw` states, when its bytes are exactly that code's line and its exit code is that code's.
fn refusal(raw: &Raw) -> Option<&'static str> {
    let line = line_of(raw).filter(|_| raw.line.len() <= MAX_LINE)?;
    let value = value_of(line)?;
    let (code, exit) = cli::sg08(value.get("error")?.str()?)?;
    (exit == raw.exit && line == cli::error_line(code)).then_some(code)
}

/// The port hands out typed answers only; its transport cannot be reached:
///
/// ```
/// use handsal_core::cli::Environment;
/// use handsal_core::signer_port::SignerPort;
/// let port = SignerPort::in_process(Environment::unbound());
/// let answer = port.pubkey();
/// ```
/// ```compile_fail
/// use handsal_core::cli::Environment;
/// use handsal_core::signer_port::SignerPort;
/// let port = SignerPort::in_process(Environment::unbound());
/// let transport = &port.transport;
/// ```
pub struct SignerPort {
    transport: Box<dyn SignerTransport>,
}

impl SignerPort {
    pub fn new(transport: Box<dyn SignerTransport>) -> SignerPort {
        SignerPort { transport }
    }

    /// The port over the signer of this process.
    pub fn in_process(environment: Environment) -> SignerPort {
        SignerPort::new(Box::new(InProcess::new(environment)))
    }

    /// Asks for `command` and judges the answer: `read` takes the object of exit 0, `refuses` says which SG-08
    /// codes this command can answer.
    fn ask<T>(&self, command: Command, stdin: &[u8], refuses: fn(&str) -> bool, read: impl FnOnce(&JValue) -> Option<T>) -> Result<T, PortError> {
        let raw = self.transport.call(command, stdin).map_err(|_| PortError::Unavailable)?;
        if raw.exit != 0 {
            return Err(refusal(&raw).filter(|code| refuses(code)).map_or(PortError::Unavailable, PortError::Refused));
        }
        line_of(&raw).and_then(value_of).as_ref().and_then(read).ok_or(PortError::Unavailable)
    }

    fn ask_keys(&self, command: Command, stdin: &[u8], refuses: fn(&str) -> bool) -> Result<PublicKeys, PortError> {
        self.ask(command, stdin, refuses, |value| {
            // a key object is short; its line is bounded like a refusal's
            (emit::result_line(value).len() < MAX_LINE).then(|| public_keys(value)).flatten()
        })
    }

    pub fn version(&self) -> Result<Version, PortError> {
        self.ask(Command::Version, b"", any, |value| {
            let members = closed(value, &["class", "impl", "profiles", "spec"])?;
            let profiles = members["profiles"].list().filter(|l| !l.is_empty())?;
            Some(Version {
                class: string(&members["class"], forms::is_class_id)?,
                implementation: string(&members["impl"], any)?,
                profiles: profiles.iter().map(|p| string(p, forms::is_hashstr)).collect::<Option<_>>()?,
                spec: string(&members["spec"], forms::is_hashstr)?,
            })
        })
    }

    /// `input` is the `{label, person}` object.
    pub fn keygen(&self, input: &[u8]) -> Result<PublicKeys, PortError> {
        self.ask_keys(Command::Keygen, input, any)
    }

    pub fn pubkey(&self) -> Result<PublicKeys, PortError> {
        self.ask_keys(Command::Pubkey, b"", |code| code == "key_unavailable")
    }

    /// The bytes of the payload `emit` wrote, as lowercase hex.
    pub fn emit(&self, input: &[u8]) -> Result<String, PortError> {
        self.ask(Command::Emit, input, any, |value| string(&closed(value, &["payload_hex"])?["payload_hex"], is_hex))
    }

    pub fn render(&self, input: &[u8]) -> Result<Text, PortError> {
        self.ask(Command::Render, input, any, |value| {
            let members = closed(value, &["first_line", "text"])?;
            Some(Text { first_line: string(&members["first_line"], any)?, text: string(&members["text"], any)? })
        })
    }

    pub fn sign(&self, input: &[u8]) -> Result<Signed, PortError> {
        self.ask(Command::Sign, input, any, |value| {
            let members = closed(value, &["jws", "receipt_id"])?;
            Some(Signed { jws: string(&members["jws"], is_jws)?, receipt_id: string(&members["receipt_id"], forms::is_hashstr)? })
        })
    }

    /// The derived key of SG-16, as base64url of 32 bytes.
    pub fn agree(&self, input: &[u8]) -> Result<String, PortError> {
        self.ask(Command::Agree, input, any, |value| string(&closed(value, &["key"])?["key"], forms::is_b64u32))
    }
}
