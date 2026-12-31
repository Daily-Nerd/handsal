//! The bridge between a library that embeds the signer and the core: one function of a C ABI.
//!
//! Owner of: the mapping of the core's ports to calls of the platform, and of the port's typed answers to the items
//! of a reply. It owns no rule of its own about drafts, keys, renders or refusals: those are the core's, and the
//! commands are answered through `SignerPort` only (CF-20, CF-22), so no unjudged line leaves this crate.
//!
//! The ABI. Everything that crosses it is a list of byte strings, borrowed for the length of the one call that
//! carries it: nothing is allocated on one side and freed on the other.
//!   request: command, input
//!   reply:   "ok" and the values of the command, or "refused" and an SG-08 code, or "unavailable"
//!   platform call: op, arguments. Its reply: "ok" and values, or an SG-08 code. No reply is `internal`.
//! Every call of the platform is made on the thread of the signer call, before it returns.
//!
//! Failure modes: a platform answer that cannot be read is `internal`; a panic stops the process.

mod platform;
mod ports;

use handsal_core::cli::{self, Environment, Signer};
use handsal_core::ports::Command;
use handsal_core::prompt_guard::PromptGuard;
use handsal_core::signer_port::{PortError, PublicKeys, SignerPort};
use platform::Host;
pub use platform::{Bytes, Platform, Sink};
pub use ports::{CREATE_LOCK_FILE, PROMPT_LOCK_FILE};
use std::ffi::c_void;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// The class of the keys of the Android signer (KC-10). Until the registry lists it, a library of this class holds
/// no signer.
pub const ANDROID_CLASS: &str = "android-keystore-bio";

/// One guard for the life of the process (SG-10), whatever the caller does with its handles.
static GUARD: OnceLock<Arc<PromptGuard>> = OnceLock::new();

fn guard(host: Host) -> Option<Arc<PromptGuard>> {
    if let Some(guard) = GUARD.get() {
        return Some(guard.clone());
    }
    let lock = ports::FileLock::of(host).ok()?;
    Some(GUARD.get_or_init(|| Arc::new(PromptGuard::new(Box::new(lock)))).clone())
}

fn environment(class: &'static str, host: Host) -> Option<Environment> {
    // an unregistered class is a build with no key backend: the core's own refusals, and no key is ever asked for
    if !cli::is_registered(class) {
        return Some(Environment::unbound());
    }
    let clock = || SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let environment = Environment::new(None, Box::new(clock), Box::new(move || ports::nonce(host)));
    Some(environment.with_signer(Signer {
        backend: Box::new(ports::Keys::new(host, class)),
        verify: Box::new(ports::Verify::new(host)),
        display: Box::new(ports::Channel::new(host)),
        prompts: guard(host)?,
    }))
}

type Reply = Vec<Vec<u8>>;

fn values(list: &[&[u8]]) -> Reply {
    list.iter().map(|value| value.to_vec()).collect()
}

fn keys(keys: PublicKeys) -> Reply {
    values(&[keys.class.as_bytes(), keys.kid.as_bytes(), &keys.sign, &keys.agree])
}

fn ask(port: &SignerPort, command: Command, input: &[u8]) -> Result<Reply, PortError> {
    Ok(match command {
        Command::Version => {
            let version = port.version()?;
            let mut out = values(&[version.class.as_bytes(), version.implementation.as_bytes(), version.spec.as_bytes()]);
            out.extend(version.profiles.into_iter().map(String::into_bytes));
            out
        }
        Command::Keygen => keys(port.keygen(input)?),
        Command::Pubkey => keys(port.pubkey()?),
        Command::Emit => values(&[port.emit(input)?.as_bytes()]),
        Command::Render => {
            let text = port.render(input)?;
            values(&[text.first_line.as_bytes(), text.text.as_bytes()])
        }
        Command::Sign => {
            let signed = port.sign(input)?;
            values(&[signed.jws.as_bytes(), signed.receipt_id.as_bytes()])
        }
        Command::Agree => values(&[port.agree(input)?.as_bytes()]),
    })
}

fn answer(class: &'static str, host: Host, request: &[&[u8]]) -> Reply {
    let unavailable = || values(&[b"unavailable"]);
    let [name, input] = request else { return unavailable() };
    let Some(command) = Command::ALL.into_iter().find(|c| c.name().as_bytes() == *name) else { return unavailable() };
    let Some(environment) = environment(class, host) else { return unavailable() };
    match ask(&SignerPort::in_process(environment), command, input) {
        Ok(mut reply) => {
            reply.insert(0, b"ok".to_vec());
            reply
        }
        Err(PortError::Refused(code)) => values(&[b"refused", code.as_bytes()]),
        Err(PortError::Unavailable) => unavailable(),
    }
}

/// One command of the signer whose keys are of `class`. `export_signer!` makes it the ABI of a library.
///
/// # Safety
/// `request` points to `count` items, each valid for `len` bytes, all of them until this returns. `platform` and
/// `reply` are functions of this ABI that accept `context` and `sink`, and read what they are given before they
/// return.
pub unsafe fn signer_call(
    class: &'static str,
    platform: Platform,
    context: *mut c_void,
    request: *const Bytes,
    count: usize,
    sink: *mut c_void,
    reply: Sink,
) {
    // SAFETY: the caller's contract
    let items = unsafe { platform::items(request, count) };
    // SAFETY: the host is used within this call only
    let out = answer(class, unsafe { Host::new(platform, context) }, &items);
    platform::give(&out, sink, reply);
}

/// Defines `handsal_signer_call`, the one symbol a library of the signer exports, for keys of `$class`.
#[macro_export]
macro_rules! export_signer {
    ($class:expr) => {
        /// # Safety
        /// The contract of `handsal_ffi::signer_call`.
        #[no_mangle]
        pub unsafe extern "C" fn handsal_signer_call(
            platform: $crate::Platform,
            context: *mut std::ffi::c_void,
            request: *const $crate::Bytes,
            count: usize,
            sink: *mut std::ffi::c_void,
            reply: $crate::Sink,
        ) {
            // SAFETY: the contract of this function
            unsafe { $crate::signer_call($class, platform, context, request, count, sink, reply) }
        }
    };
}
