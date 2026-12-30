//! The bridge: every answer is the typed result of the signer port, and whatever the platform says that the bridge
//! cannot read is a refusal. Fewer than five prompts in this file: the limit is the process's (tests/guard.rs).

mod support;

use handsal_core::{encoding, json, value::JValue};
use support::*;

fn spec(path: &str) -> String {
    std::fs::read_to_string(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(path)).unwrap()
}

/// The class id of the heading of KC-10.
fn android_class() -> String {
    let profile = spec("spec/profile.md");
    profile.split("### KC-10 The `").nth(1).unwrap().split('`').next().unwrap().to_string()
}

#[test]
fn the_shipped_class_is_the_one_the_spec_gives_android() {
    assert_eq!(handsal_ffi::ANDROID_CLASS, android_class());
}

/// While the registry does not list the Android class, the shipped library is a build with no key backend: every
/// command that needs a key is refused and no key is touched.
#[test]
fn an_unregistered_class_refuses_and_never_reaches_a_key() {
    if handsal_core::cli::is_registered(handsal_ffi::ANDROID_CLASS) {
        // the registry holds the class now, so the refusal is shown with an id that it never will
        return refuses("never-registered");
    }
    refuses(handsal_ffi::ANDROID_CLASS)
}

fn refuses(class: &'static str) {
    let fake = Fake::new("unregistered");
    let answer = |command: &str, input: &str| text(&call_as(class, &fake, command, input));
    for (command, input) in [("version", ""), ("keygen", KEYGEN), ("sign", person_input("ruling-1").as_str())] {
        assert_eq!(answer(command, input), ["refused", "internal"], "{command}");
    }
    // the port gives `pubkey` one refusal of its own, so any other is no answer of a signer (CF-20)
    assert_eq!(answer("pubkey", ""), ["unavailable"]);
    assert_eq!(answer("render", &person_input("ruling-1")), ["refused", "key_unavailable"]);
    assert_eq!(fake.key_calls(), Vec::<String>::new());
    assert!(fake.shown().is_empty());
}

#[test]
fn a_registered_class_makes_a_key_and_signs_through_the_port() {
    let fake = Fake::new("signs");
    assert_eq!(text(&call(&fake, "pubkey", "")), ["refused", "key_unavailable"]);
    let keys = call(&fake, "keygen", KEYGEN);
    assert_eq!(text(&keys)[..2], ["ok", TEST_CLASS]);
    assert_eq!(keys.len(), 5);
    assert_eq!(call(&fake, "pubkey", ""), keys);
    assert_eq!(text(&call(&fake, "keygen", KEYGEN)), ["refused", "key_exists"]);

    let rendered = text(&call(&fake, "render", &person_input("ruling-1")));
    assert_eq!(rendered[0], "ok", "{rendered:?}");
    let signed = text(&call(&fake, "sign", &person_input("ruling-1")));
    assert_eq!((signed[0].as_str(), signed.len()), ("ok", 3), "{signed:?}");
    let parts: Vec<&str> = signed[1].split('.').collect();
    let signature: [u8; 64] = encoding::base64url_decode(parts[2]).unwrap().try_into().unwrap();
    let message = format!("{}.{}", parts[0], parts[1]);
    assert!(ecdsa::verify(&keys[3].clone().try_into().unwrap(), message.as_bytes(), &signature));
    assert_eq!(signed[2], encoding::hashstr(&encoding::base64url_decode(parts[1]).unwrap()));

    // line 1 is the prompt text, whole, and the whole render was shown before it
    assert_eq!(fake.prompts(), [rendered[1].clone()]);
    assert_eq!(fake.shown()[1], rendered[2]);
    let calls = fake.calls();
    let place = |op: &str| calls.iter().rposition(|c| c == op).unwrap();
    assert!(place("display.show") < place("key.sign") && place("key.sign") < place("display.close"), "{calls:?}");
    // the nonce is the hashstr of 32 bytes of the platform's randomness
    let payload = json::parse(&encoding::base64url_decode(parts[1]).unwrap()).unwrap();
    assert_eq!(payload.get("nonce").and_then(JValue::str), Some(encoding::hashstr(&[7u8; 32]).as_str()));
}

#[test]
fn a_pair_the_core_refuses_is_discarded_and_never_stored() {
    let fake = Fake::new("discard");
    fake.equal_pair();
    assert_eq!(text(&call(&fake, "keygen", KEYGEN)), ["refused", "internal"]);
    assert_eq!(fake.key_calls(), ["key.generate", "key.discard"]);
}

#[test]
fn a_failed_commit_discards_the_keys_and_keeps_its_code() {
    let fake = Fake::new("commit");
    fake.reply("key.commit", Some(items(&[b"internal"])));
    assert_eq!(text(&call(&fake, "keygen", KEYGEN)), ["refused", "internal"]);
    assert_eq!(fake.key_calls(), ["key.generate", "key.commit", "key.discard"]);
}

/// A platform code of SG-08 reaches the caller as it is; anything else a platform could say is `internal`.
#[test]
fn a_platform_answer_is_read_strictly() {
    let fake = Fake::new("strict");
    let point = [4u8; 65];
    let bad: [(&str, Option<Items>); 8] = [
        ("no reply", None),
        ("an empty reply", Some(vec![])),
        ("a code SG-08 does not have", Some(items(&[b"sensor_gone"]))),
        ("a short record", Some(items(&[b"ok", b"alice", TEST_CLASS.as_bytes(), &point]))),
        ("a short point", Some(items(&[b"ok", b"alice", TEST_CLASS.as_bytes(), &point[..64], &point]))),
        ("a compressed point", Some(items(&[b"ok", b"alice", TEST_CLASS.as_bytes(), &[2u8; 65], &point]))),
        ("a person that is not text", Some(items(&[b"ok", &[0xff], TEST_CLASS.as_bytes(), &point, &point]))),
        ("a status that is not text", Some(items(&[&[0xff]]))),
    ];
    for (what, answer) in bad {
        fake.reply("key.bound", answer);
        assert_eq!(text(&call(&fake, "render", &person_input("ruling-1"))), ["refused", "internal"], "{what}");
    }
    fake.reply("key.bound", Some(items(&[b"key_unavailable"])));
    assert_eq!(text(&call(&fake, "pubkey", "")), ["refused", "key_unavailable"]);
}

#[test]
fn a_key_of_another_class_is_key_unavailable() {
    let fake = Fake::new("class");
    let point = ecdsa::public_key(&[1u8; 32]);
    fake.reply("key.bound", Some(items(&[b"ok", b"alice", b"apple-se-bio", &point, &point])));
    assert_eq!(text(&call(&fake, "pubkey", "")), ["refused", "key_unavailable"]);
}

#[test]
fn a_platform_with_no_random_bytes_or_no_directory_gives_no_answer_of_its_own() {
    let fake = Fake::new("random");
    fake.reply("random", Some(items(&[b"ok", &[1u8; 31]])));
    assert_eq!(text(&call(&fake, "keygen", KEYGEN))[0], "ok", "keygen draws nothing");
    assert_eq!(text(&call(&fake, "sign", &person_input("ruling-1"))), ["refused", "internal"]);
    assert!(fake.prompts().is_empty());
}

#[test]
fn only_the_commands_of_the_port_are_answered() {
    let fake = Fake::new("commands");
    for command in ["pin-read", "serve", "sign-raw", "", "SIGN"] {
        assert_eq!(text(&call(&fake, command, "")), ["unavailable"], "{command}");
    }
    assert!(fake.key_calls().is_empty());
}

#[test]
fn a_request_that_is_not_command_and_input_is_not_answered() {
    let fake = Fake::new("shape");
    let request = [handsal_ffi::Bytes::of(b"version")];
    let mut answer = Items::new();
    for count in [0, 1] {
        unsafe {
            handsal_ffi::signer_call(
                TEST_CLASS,
                platform,
                &fake as *const Fake as *mut _,
                request.as_ptr(),
                count,
                &mut answer as *mut Items as *mut _,
                collect,
            )
        }
        assert_eq!(text(&answer), ["unavailable"]);
    }
}
