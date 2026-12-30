//! The C side of the ABI: borrowed byte strings in both directions.

use handsal_core::cli;
use handsal_core::value::{Checked, Refusal};
use std::ffi::c_void;

/// A borrowed byte string.
#[repr(C)]
pub struct Bytes {
    pub data: *const u8,
    pub len: usize,
}

impl Bytes {
    pub fn of(bytes: &[u8]) -> Bytes {
        Bytes { data: bytes.as_ptr(), len: bytes.len() }
    }

    /// # Safety
    /// `data` is valid for `len` bytes for as long as the slice is used. It may be null when `len` is 0.
    pub unsafe fn as_slice<'a>(&self) -> &'a [u8] {
        if self.len == 0 {
            &[]
        } else {
            // SAFETY: the caller's contract
            unsafe { std::slice::from_raw_parts(self.data, self.len) }
        }
    }
}

/// Receives a list of items. It reads them before it returns.
pub type Sink = unsafe extern "C" fn(sink: *mut c_void, items: *const Bytes, count: usize);

/// The platform: one call, answered through `reply` before it returns, or not at all.
pub type Platform = unsafe extern "C" fn(context: *mut c_void, call: *const Bytes, count: usize, sink: *mut c_void, reply: Sink);

/// # Safety
/// `list` points to `count` items, valid for as long as the slices are used.
pub(crate) unsafe fn items<'a>(list: *const Bytes, count: usize) -> Vec<&'a [u8]> {
    // SAFETY: the caller's contract
    (0..count).map(|i| unsafe { (*list.add(i)).as_slice() }).collect()
}

pub(crate) fn give(list: &[Vec<u8>], sink: *mut c_void, reply: Sink) {
    let borrowed: Vec<Bytes> = list.iter().map(|item| Bytes::of(item)).collect();
    // SAFETY: the items and their array live until `reply` returns, and `sink` is what came with `reply`
    unsafe { reply(sink, borrowed.as_ptr(), borrowed.len()) }
}

unsafe extern "C" fn copy(sink: *mut c_void, list: *const Bytes, count: usize) {
    // SAFETY: `sink` is the vector `ask` passed, and the items are valid for this call
    unsafe {
        let out = &mut *(sink as *mut Option<Vec<Vec<u8>>>);
        *out = Some(items(list, count).into_iter().map(<[u8]>::to_vec).collect());
    }
}

/// The platform of one signer call. It does not outlive that call.
#[derive(Clone, Copy)]
pub(crate) struct Host {
    platform: Platform,
    context: *mut c_void,
}

impl Host {
    /// # Safety
    /// `platform` accepts `context` for as long as the value and its copies are used.
    pub(crate) unsafe fn new(platform: Platform, context: *mut c_void) -> Host {
        Host { platform, context }
    }

    /// The values the platform answered `op` with, or its refusal. Anything else it could do is `internal`.
    pub(crate) fn ask(&self, op: &str, args: &[&[u8]]) -> Checked<Vec<Vec<u8>>> {
        let call: Vec<Bytes> = std::iter::once(op.as_bytes()).chain(args.iter().copied()).map(Bytes::of).collect();
        let mut answer: Option<Vec<Vec<u8>>> = None;
        // SAFETY: `new`'s contract, and the arguments live until the call returns
        unsafe { (self.platform)(self.context, call.as_ptr(), call.len(), &mut answer as *mut _ as *mut c_void, copy) }
        let mut answer = answer.filter(|a| !a.is_empty()).ok_or(Refusal::new("internal"))?;
        let status = answer.remove(0);
        if status == b"ok" {
            return Ok(answer);
        }
        let code = std::str::from_utf8(&status).ok().and_then(cli::sg08).map_or("internal", |(code, _)| code);
        Err(Refusal::new(code))
    }

    /// The answer of an op that has exactly `N` values.
    pub(crate) fn values<const N: usize>(&self, op: &str, args: &[&[u8]]) -> Checked<[Vec<u8>; N]> {
        self.ask(op, args)?.try_into().map_err(|_| Refusal::new("internal"))
    }
}
