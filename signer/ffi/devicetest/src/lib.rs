//! The library of the device test app, and of nothing else: the same bridge with keys of the test class, which no
//! organization ever accepts (KC-07), and the conformance entry point for the `render` and `emit` vectors (CF-04).
//! It exists because the Android class is not in the registry: the shipped library refuses until it is.

use handsal_core::cli;
use handsal_ffi::{Bytes, Sink};
use std::ffi::c_void;

handsal_ffi::export_signer!("test-sw-p256");

/// One run of the conformance executable's entry point: request `command, stdin`, reply the exit code in decimal
/// and the line.
///
/// # Safety
/// The contract of `handsal_ffi::signer_call`, without a platform.
#[no_mangle]
pub unsafe extern "C" fn handsal_conformance_call(request: *const Bytes, count: usize, sink: *mut c_void, reply: Sink) {
    // SAFETY: the contract of this function
    let items: Vec<&[u8]> = (0..count).map(|i| unsafe { (*request.add(i)).as_slice() }).collect();
    let [command, stdin] = items[..] else { return };
    let command = [String::from_utf8_lossy(command).into_owned()];
    let outcome = cli::run_conformance(&command, &mut || Ok(stdin.to_vec()));
    let out = [outcome.exit.to_string().into_bytes(), outcome.line];
    let borrowed = [Bytes::of(&out[0]), Bytes::of(&out[1])];
    // SAFETY: the items live until `reply` returns
    unsafe { reply(sink, borrowed.as_ptr(), borrowed.len()) }
}
