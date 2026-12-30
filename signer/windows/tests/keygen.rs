//! `keygen` and `pubkey` (SG-03) and the contract of a key backend: the twins of the Swift signer's `KeygenTests`
//! and of the contract tests of its `BackendTests`.

mod common;

use common::signer::*;
use handsal_core::agree;
use handsal_core::devicekey;
use handsal_core::encoding;
use handsal_core::keybackend::KeyBackend;
use handsal_core::render::kid12;
use handsal_core::value::{JValue, Refusal};

fn checked_key_set(answer: &JValue) -> String {
    let members: Vec<&str> = answer.dict().unwrap().keys().map(String::as_str).collect();
    assert_eq!(members, ["agree", "class", "kid", "sign"]);
    let kid = text_of(answer, "kid");
    let sign = answer.get("sign").unwrap();
    assert_eq!(kid, encoding::thumbprint(text_of(sign, "x"), text_of(sign, "y")));
    assert_eq!(devicekey::defect(kid, sign, answer.get("agree").unwrap()), None);
    kid.to_string()
}

fn keygen(rig: &Rig, person: &str) -> handsal_core::cli::Outcome {
    rig.run("keygen", Some(&keygen_input("laptop", person)))
}

#[test]
fn keygen_returns_the_thumbprint_and_a_distinct_agreement_key() {
    let rig = Rig::unbound(CLASS);
    let out = keygen(&rig, "alice");
    let answer = result(&out);
    let kid = checked_key_set(&answer);
    assert_eq!(answer.get("class"), Some(&js(CLASS)));
    assert!(line(&out).starts_with(r#"{"agree":{"x":""#) && !line(&out).contains('\n'));
    // another person gets other keys
    let other = result(&keygen(&Rig::unbound(CLASS), "bob"));
    assert_ne!(text_of(&other, "kid"), kid);
}

#[test]
fn a_second_keygen_never_overwrites() {
    let rig = Rig::unbound(CLASS);
    let first = result(&keygen(&rig, "alice"));
    refused(&keygen(&rig, "bob"), 2, "key_exists");
    assert_eq!(rig.backend.state().creations, 1);
    assert_eq!(result(&rig.run("pubkey", None)), first);
}

#[test]
fn an_equal_agreement_key_is_internal_and_leaves_no_key() {
    let rig = Rig::unbound(CLASS);
    rig.backend.state().makes_equal_pair = true;
    refused(&keygen(&rig, "alice"), 5, "internal");
    assert!(rig.backend.state().key.is_none());
    rig.backend.state().makes_equal_pair = false;
    assert_eq!(keygen(&rig, "alice").exit, 0);
    assert_eq!(rig.backend.state().creations, 1);
}

#[test]
fn keygen_input_is_a_closed_object_of_label_and_person() {
    let long = "a".repeat(65);
    let bad = [
        obj([]),
        obj([("label", js("laptop"))]),
        obj([("person", js("alice"))]),
        obj([("label", js("laptop")), ("person", js("alice")), ("extra", JValue::Null)]),
        keygen_input("", "alice"),
        keygen_input(&long, "alice"),
        keygen_input("laptop", "Alice"),
        obj([("label", JValue::Null), ("person", js("alice"))]),
        JValue::Array(Vec::new()),
        js("x"),
    ];
    for input in bad {
        let rig = Rig::unbound(CLASS);
        refused(&rig.run("keygen", Some(&input)), 2, "schema_refused");
        assert!(rig.backend.state().key.is_none());
    }
}

#[test]
fn keygen_shows_the_kid_line_on_the_display_only() {
    for person in ["alice", "carol"] {
        let rig = Rig::unbound(CLASS);
        let out = keygen(&rig, person);
        let answer = result(&out);
        let kid = text_of(&answer, "kid");
        assert_eq!(rig.display.shown(), [format!("Key {} for {person}, class {CLASS}\n", kid12(kid))]);
        assert!(!line(&out).contains("Key ") && !line(&out).contains(&kid12(kid)));
    }
}

/// The line names the new key, so it is written after the key exists: a display that fails then leaves the key,
/// and `pubkey` answers it.
#[test]
fn a_keygen_line_the_display_cannot_show_is_no_display() {
    let rig = Rig::unbound(CLASS);
    *rig.display.failing_show.lock().unwrap() = Some(0);
    refused(&keygen(&rig, "alice"), 4, "no_display");
    assert_eq!(rig.backend.state().creations, 1);
    assert_eq!(rig.run("pubkey", None).exit, 0);
}

#[test]
fn keygen_without_a_display_channel_is_no_display_and_creates_nothing() {
    let rig = Rig::unbound(CLASS).without_display();
    refused(&keygen(&rig, "alice"), 4, "no_display");
    assert!(rig.backend.state().key.is_none());
    assert_eq!(rig.backend.state().creations, 0);
}

#[test]
fn pubkey_returns_the_keygen_object_without_a_prompt() {
    let rig = Rig::unbound(CLASS);
    let made = keygen(&rig, "alice");
    let shown = rig.display.shown();
    let out = rig.run("pubkey", None);
    assert_eq!(out, made);
    assert!(rig.backend.state().prompts.is_empty());
    assert_eq!(rig.display.shown(), shown);
}

#[test]
fn pubkey_without_a_display_channel_gives_the_object_and_shows_nothing() {
    let rig = Rig::alice().without_display();
    checked_key_set(&result(&rig.run("pubkey", None)));
    assert!(rig.nothing_asked());
    assert_eq!(*rig.display.opened.lock().unwrap(), 0);
}

#[test]
fn pubkey_reads_no_stdin_and_needs_a_key() {
    let rig = Rig::unbound(CLASS);
    // `run` with no input panics if the command reads it
    refused(&rig.run("pubkey", None), 3, "key_unavailable");
    assert!(rig.display.shown().is_empty());
}

#[test]
fn version_shows_no_prompt() {
    let rig = Rig::unbound(CLASS).without_display();
    let out = rig.run("version", None);
    let answer = result(&out);
    assert_eq!(answer.get("class"), Some(&js(CLASS)));
    assert_eq!(answer.get("spec"), Some(&js(&rig.profiles.current().production)));
    assert_eq!(rig.backend.state().creations, 0);
    let bound = Rig::alice();
    assert_eq!(bound.run("version", None), out);
    assert!(bound.nothing_asked());
}

/// The device's two keys have two jobs: `agree` reaches the backend's agreement key, never the signing key, and
/// asks nothing of a person (SG-16, KC-09).
#[test]
fn agree_uses_the_backend_agreement_key_without_a_prompt() {
    let rig = Rig::alice().without_display();
    let public = result(&rig.run("pubkey", None));
    let peer = public.get("agree").unwrap().clone();
    let out = rig.run("agree", Some(&obj([("context", js("mail/v1")), ("peer", peer)])));
    assert_eq!(text_of(&result(&out), "key").len(), 43);
    assert_eq!(rig.backend.state().agreements, 1);
    assert!(rig.nothing_asked());
    let none = Rig::unbound(CLASS);
    let input = obj([("context", js("mail/v1")), ("peer", public.get("agree").unwrap().clone())]);
    refused(&none.run("agree", Some(&input)), 3, "key_unavailable");
    assert!(agree::point_of(public.get("agree").unwrap()).is_some());
}

/// A bound key of another class is no key of this build, for `agree` as for every other command (SG-08).
#[test]
fn agree_with_a_key_of_another_class_is_key_unavailable() {
    let peer = result(&Rig::alice().run("pubkey", None)).get("agree").unwrap().clone();
    let foreign = Rig::unbound(CLASS);
    foreign.backend.state().stored_class = Some("another-class".to_string());
    foreign.backend.create("laptop", "alice", &|_| Ok(())).unwrap();
    refused(&foreign.run("agree", Some(&obj([("context", js("mail/v1")), ("peer", peer)]))), 3, "key_unavailable");
    assert_eq!(foreign.backend.state().agreements, 0);
}

// MARK: the backend contract

#[test]
fn a_fresh_backend_holds_no_key() {
    assert_eq!(common::signer::Software::new(CLASS).bound(), Ok(None));
}

#[test]
fn create_binds_the_person_and_the_class_and_returns_both_public_keys() {
    let backend = common::signer::Software::new(CLASS);
    let made = backend.create("laptop", "alice", &|_| Ok(())).unwrap();
    assert_eq!((made.person.as_str(), made.class.as_str()), ("alice", CLASS));
    assert_ne!(made.sign, made.agree);
    assert_eq!(backend.bound(), Ok(Some(made)));
}

#[test]
fn a_refusing_accept_stores_nothing() {
    let backend = common::signer::Software::new(CLASS);
    let refused = backend.create("laptop", "alice", &|_| Err(Refusal::new("internal")));
    assert_eq!(refused, Err(Refusal::new("internal")));
    assert_eq!(backend.bound(), Ok(None));
}

#[test]
fn a_second_create_is_key_exists_and_keeps_the_first() {
    let backend = common::signer::Software::new(CLASS);
    let first = backend.create("laptop", "alice", &|_| Ok(())).unwrap();
    assert_eq!(backend.create("other", "bob", &|_| Ok(())), Err(Refusal::new("key_exists")));
    assert_eq!(backend.bound(), Ok(Some(first)));
}
