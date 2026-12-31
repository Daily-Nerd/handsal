//! A platform in memory, on the far side of the C ABI: it answers the calls the bridge makes with software keys.
//! Test code only.
#![allow(dead_code)]

#[path = "../../../windows/tests/common/ecdsa.rs"]
pub mod ecdsa;
#[path = "../../../windows/tests/common/p256.rs"]
pub mod p256;

use handsal_core::sha256;
use handsal_ffi::{Bytes, Sink};
use std::collections::HashMap;
use std::ffi::c_void;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::Mutex;

/// The class of the test variant, which the registry lists.
pub const TEST_CLASS: &str = "test-sw-p256";

pub type Items = Vec<Vec<u8>>;

pub fn items(list: &[&[u8]]) -> Items {
    list.iter().map(|item| item.to_vec()).collect()
}

fn ok(values: &[&[u8]]) -> Option<Items> {
    let mut out = vec![b"ok".to_vec()];
    out.extend(values.iter().map(|v| v.to_vec()));
    Some(out)
}

struct Keys {
    sign: [u8; 32],
    agree: [u8; 32],
}

#[derive(Default)]
struct State {
    calls: Vec<String>,
    shown: Vec<String>,
    prompts: Vec<String>,
    pending: Option<Keys>,
    keys: Option<Keys>,
    record: Option<Items>,
    /// What an op answers instead of its own answer. `None` inside: no reply at all.
    replies: HashMap<String, Option<Items>>,
    equal_pair: bool,
    /// Set for a prompt that stays open: it says it is open and waits to be released.
    hold: Option<(Sender<()>, Receiver<()>)>,
}

pub struct Fake {
    state: Mutex<State>,
    pub directory: String,
}

impl Fake {
    /// `name` keeps the lock files of one test apart from those of another.
    pub fn new(name: &str) -> Fake {
        let directory = format!("{}/{name}", env!("CARGO_TARGET_TMPDIR"));
        std::fs::create_dir_all(&directory).unwrap();
        Fake { state: Mutex::default(), directory }
    }

    pub fn calls(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.clone()
    }

    pub fn key_calls(&self) -> Vec<String> {
        self.calls().into_iter().filter(|c| c.starts_with("key.")).collect()
    }

    pub fn shown(&self) -> Vec<String> {
        self.state.lock().unwrap().shown.clone()
    }

    pub fn prompts(&self) -> Vec<String> {
        self.state.lock().unwrap().prompts.clone()
    }

    pub fn reply(&self, op: &str, answer: Option<Items>) {
        self.state.lock().unwrap().replies.insert(op.to_string(), answer);
    }

    pub fn equal_pair(&self) {
        self.state.lock().unwrap().equal_pair = true;
    }

    pub fn hold_the_prompt(&self) -> (Receiver<()>, Sender<()>) {
        let (opened, is_open) = std::sync::mpsc::channel();
        let (release, released) = std::sync::mpsc::channel();
        self.state.lock().unwrap().hold = Some((opened, released));
        (is_open, release)
    }

    fn answer(&self, op: &str, args: &[Vec<u8>]) -> Option<Items> {
        let held = {
            let mut state = self.state.lock().unwrap();
            state.calls.push(op.to_string());
            if op == "key.sign" {
                state.hold.take()
            } else {
                None
            }
        };
        if let Some((opened, released)) = held {
            opened.send(()).unwrap();
            released.recv().unwrap();
        }
        let mut state = self.state.lock().unwrap();
        if let Some(answer) = state.replies.get(op) {
            return answer.clone();
        }
        match op {
            "random" => ok(&[&[7u8; 32]]),
            "lock.dir" => ok(&[self.directory.as_bytes()]),
            "key.ready" | "key.discard" | "display.open" | "display.close" => ok(&[]),
            "key.bound" => match &state.record {
                None => ok(&[]),
                Some(record) => {
                    let mut out = items(&[b"ok"]);
                    out.extend(record.iter().skip(1).cloned());
                    Some(out)
                }
            },
            "key.generate" => {
                if state.record.is_some() {
                    return Some(items(&[b"key_exists"]));
                }
                let sign = sha256::digest(b"sign");
                let agree = if state.equal_pair { sign } else { sha256::digest(b"agree") };
                let out = ok(&[&ecdsa::public_key(&sign), &ecdsa::public_key(&agree)]);
                state.pending = Some(Keys { sign, agree });
                out
            }
            "key.commit" => {
                state.record = Some(args.to_vec());
                state.keys = state.pending.take();
                ok(&[])
            }
            "key.sign" => {
                state.prompts.push(String::from_utf8(args[1].clone()).unwrap());
                let (r, s) = ecdsa::sign(&state.keys.as_ref().expect("a key").sign, &args[0]);
                let raw: [u8; 64] = [r, s].concat().try_into().unwrap();
                ok(&[&handsal_core::der::from_raw(&raw)])
            }
            "key.agree" => ok(&[&sha256::digest(&[&args[0][..], &args[1]].concat())]),
            "verify" => {
                let key: [u8; 65] = args[0].clone().try_into().unwrap();
                let raw = handsal_core::der::to_raw_low_s(&args[2]).expect("the bridge sends DER");
                ok(&[&[u8::from(ecdsa::verify(&key, &args[1], &raw))]])
            }
            "display.show" => {
                state.shown.push(String::from_utf8(args[0].clone()).unwrap());
                ok(&[])
            }
            other => panic!("the bridge asked for an op no platform has: {other}"),
        }
    }
}

/// # Safety
/// `list` points to `count` items that live for this call.
unsafe fn read(list: *const Bytes, count: usize) -> Items {
    (0..count).map(|i| (*list.add(i)).as_slice().to_vec()).collect()
}

pub fn give(list: &[Vec<u8>], sink: *mut c_void, reply: Sink) {
    let borrowed: Vec<Bytes> = list.iter().map(|item| Bytes::of(item)).collect();
    // the items and their array live until `reply` returns
    unsafe { reply(sink, borrowed.as_ptr(), borrowed.len()) }
}

pub unsafe extern "C" fn platform(context: *mut c_void, call: *const Bytes, count: usize, sink: *mut c_void, reply: Sink) {
    let fake = &*(context as *const Fake);
    let call = read(call, count);
    let op = String::from_utf8(call[0].clone()).unwrap();
    if let Some(answer) = fake.answer(&op, &call[1..]) {
        give(&answer, sink, reply);
    }
}

pub unsafe extern "C" fn collect(sink: *mut c_void, list: *const Bytes, count: usize) {
    *(sink as *mut Items) = read(list, count);
}

/// One call of the signer of class `class`, as the C binding makes it.
pub fn call_as(class: &'static str, fake: &Fake, command: &str, input: &str) -> Items {
    let request = [Bytes::of(command.as_bytes()), Bytes::of(input.as_bytes())];
    let mut answer = Items::new();
    unsafe {
        handsal_ffi::signer_call(
            class,
            platform,
            fake as *const Fake as *mut c_void,
            request.as_ptr(),
            request.len(),
            &mut answer as *mut Items as *mut c_void,
            collect,
        )
    }
    answer
}

pub fn call(fake: &Fake, command: &str, input: &str) -> Items {
    call_as(TEST_CLASS, fake, command, input)
}

pub fn text(items: &Items) -> Vec<String> {
    items.iter().map(|i| String::from_utf8_lossy(i).into_owned()).collect()
}

pub const KEYGEN: &str = r#"{"label":"phone","person":"alice"}"#;

pub fn person_input(subject: &str) -> String {
    format!(
        r#"{{"attachments":{{"decision_b64":"cmF0aWZ5"}},"draft":{{"body":{{"action":"ratify ruling","consumer":"notes","subject":"{subject}"}},"expires_in_s":"3600","method":"{}"}}}}"#,
        handsal_core::person::METHOD
    )
}
