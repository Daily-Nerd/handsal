//! The core's ports over the calls of the platform.

use crate::platform::Host;
use handsal_core::act_scope::ActScope;
use handsal_core::agree::{Point65, KEY_LENGTH};
use handsal_core::der;
use handsal_core::display::{Display, DisplayChannel};
use handsal_core::encoding;
use handsal_core::keybackend::{KeyBackend, KeyMaterial, SigningRequest};
use handsal_core::prompt_guard::PromptLock;
use handsal_core::public_verify::PublicVerify;
use handsal_core::value::{Checked, Refusal};
use std::any::Any;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::PathBuf;

pub const PROMPT_LOCK_FILE: &str = "prompt.lock";
pub const CREATE_LOCK_FILE: &str = "create.lock";

fn internal<E>(_: E) -> Refusal {
    Refusal::new("internal")
}

fn text(bytes: Vec<u8>) -> Checked<String> {
    String::from_utf8(bytes).map_err(internal)
}

/// An uncompressed point; whether it is on the curve is for the core's key rule and the platform's verifier.
fn point(bytes: &[u8]) -> Checked<Point65> {
    let point: Point65 = bytes.try_into().map_err(internal)?;
    if point[0] != 4 {
        return Err(Refusal::new("internal"));
    }
    Ok(point)
}

/// The nonce of a fresh payload: the hashstr of 32 bytes from the platform's secure random source (ACT-07).
pub(crate) fn nonce(host: Host) -> Checked<String> {
    let [random] = host.values("random", &[])?;
    let random: [u8; 32] = random.try_into().map_err(internal)?;
    Ok(encoding::hashstr(&random))
}

fn directory(host: Host) -> Checked<PathBuf> {
    let [path] = host.values("lock.dir", &[])?;
    Ok(PathBuf::from(text(path)?))
}

extern "C" {
    fn flock(fd: std::ffi::c_int, operation: std::ffi::c_int) -> std::ffi::c_int;
}
// the same values in the headers of Linux, bionic and macOS
const EXCLUSIVE: std::ffi::c_int = 2;
const NO_WAIT: std::ffi::c_int = 4;

/// The lock held until the file is dropped.
fn lock(path: &std::path::Path, operation: std::ffi::c_int) -> std::io::Result<File> {
    let file = File::options().create(true).append(true).open(path)?;
    // SAFETY: the descriptor is open, `file` owns it
    if unsafe { flock(file.as_raw_fd(), operation) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(file)
}

/// The prompt lock every process of one app shares.
pub(crate) struct FileLock(PathBuf);

impl FileLock {
    pub(crate) fn of(host: Host) -> Checked<FileLock> {
        Ok(FileLock(directory(host)?.join(PROMPT_LOCK_FILE)))
    }
}

impl PromptLock for FileLock {
    fn acquire(&self) -> Checked<Box<dyn Any>> {
        match lock(&self.0, EXCLUSIVE | NO_WAIT) {
            Ok(file) => Ok(Box::new(file)),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Err(Refusal::new("prompt_refused")),
            Err(error) => Err(internal(error)),
        }
    }
}

pub(crate) struct Keys {
    host: Host,
    class: &'static str,
}

impl Keys {
    pub(crate) fn new(host: Host, class: &'static str) -> Keys {
        Keys { host, class }
    }
}

impl KeyBackend for Keys {
    fn key_class(&self) -> &str {
        self.class
    }

    fn bound(&self) -> Checked<Option<KeyMaterial>> {
        let record = self.host.ask("key.bound", &[])?;
        if record.is_empty() {
            return Ok(None);
        }
        let [person, class, sign, agree]: [Vec<u8>; 4] = record.try_into().map_err(internal)?;
        Ok(Some(KeyMaterial { class: text(class)?, person: text(person)?, sign: point(&sign)?, agree: point(&agree)? }))
    }

    /// Generate, judge, then commit: the platform stores the record only after `accept`, and until it does there is
    /// no key. One creation at a time, across the processes of the app, so no call discards another's keys.
    fn create(&self, label: &str, person: &str, accept: &dyn Fn(&KeyMaterial) -> Checked<()>) -> Checked<KeyMaterial> {
        let _creating = lock(&directory(self.host)?.join(CREATE_LOCK_FILE), EXCLUSIVE).map_err(internal)?;
        let [sign, agree] = self.host.values("key.generate", &[])?;
        let stored = (|| {
            let made = KeyMaterial { class: self.class.to_string(), person: person.to_string(), sign: point(&sign)?, agree: point(&agree)? };
            accept(&made)?;
            let args: [&[u8]; 5] = [label.as_bytes(), person.as_bytes(), self.class.as_bytes(), &made.sign, &made.agree];
            self.host.ask("key.commit", &args)?;
            Ok(made)
        })();
        if stored.is_err() {
            // the refusal is what is answered; keys left behind are removed by the next creation
            let _ = self.host.ask("key.discard", &[]);
        }
        stored
    }

    fn sign(&self, request: &SigningRequest) -> Checked<Vec<u8>> {
        let [signature] = self.host.values("key.sign", &[request.message(), request.prompt().as_bytes()])?;
        Ok(signature)
    }

    fn agree(&self, peer: &Point65, info: &[u8]) -> Checked<[u8; KEY_LENGTH]> {
        let [key] = self.host.values("key.agree", &[peer, info])?;
        key.try_into().map_err(internal)
    }

    fn ready(&self) -> Checked<()> {
        self.host.ask("key.ready", &[]).map(drop)
    }

    /// A hardware key signs any act its person decides on: the fresh verification is the gate.
    fn authorize(&self, _: &ActScope) -> Checked<()> {
        Ok(())
    }
}

pub(crate) struct Verify(Host);

impl Verify {
    pub(crate) fn new(host: Host) -> Verify {
        Verify(host)
    }
}

impl PublicVerify for Verify {
    fn verify(&self, key: &Point65, message: &[u8], signature: &[u8; 64]) -> bool {
        // anything but the one answer that says yes is a failed verification
        self.0.values("verify", &[key, message, &der::from_raw(signature)]).is_ok_and(|[valid]: [Vec<u8>; 1]| valid == [1])
    }
}

pub(crate) struct Channel(Host);

impl Channel {
    pub(crate) fn new(host: Host) -> Channel {
        Channel(host)
    }
}

/// An open channel; the platform closes its view when this is dropped.
struct Screen(Host);

impl DisplayChannel for Channel {
    fn open(&self) -> Checked<Box<dyn Display>> {
        self.0.ask("display.open", &[])?;
        Ok(Box::new(Screen(self.0)))
    }
}

impl Display for Screen {
    fn show(&self, text: &str) -> Checked<()> {
        self.0.ask("display.show", &[text.as_bytes()]).map(drop)
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        // the answer of the command is decided; closing the view cannot change it
        let _ = self.0.ask("display.close", &[]);
    }
}
