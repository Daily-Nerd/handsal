//! `sign` (SG-04 to SG-08, SG-17) with a software key, a recording display and a fixed clock. Each test is the
//! twin of the test of the same meaning in the Swift signer's `SignTests`.

mod common;

use common::genesis_docs::*;
use common::signer::*;
use common::{ecdsa, hs};
use handsal_core::acts;
use handsal_core::commands;
use handsal_core::emit;
use handsal_core::encoding;
use handsal_core::methods;
use handsal_core::person;
use handsal_core::registry::Registry;
use handsal_core::value::JValue;

fn is_low(signature: &[u8; 64]) -> bool {
    let s = handsal_core::devicekey::from_be(&signature[32..]);
    let other = handsal_core::devicekey::sub_mod(&handsal_core::devicekey::N, &s);
    !handsal_core::devicekey::less(&other, &s)
}

/// The test verifier against the published P-256 SHA-256 example of RFC 6979 A.2.5, so a signer test that
/// passes because of it passes for a reason.
#[test]
fn the_test_verifier_accepts_a_published_signature_and_nothing_near_it() {
    let hex = common::p256::hex;
    let key = ecdsa::point65(
        &hex("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"),
        &hex("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"),
    );
    let mut raw = [0u8; 64];
    raw[..32].copy_from_slice(&hex("efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"));
    raw[32..].copy_from_slice(&hex("f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"));
    assert!(ecdsa::verify(&key, b"sample", &raw));
    assert!(!ecdsa::verify(&key, b"Sample", &raw));
    raw[0] ^= 1;
    assert!(!ecdsa::verify(&key, b"sample", &raw));
}

#[test]
fn the_success_output_is_a_jws_and_its_receipt_id() {
    let rig = Rig::alice();
    let out = rig.sign(&verdict_input());
    assert!(!line(&out).contains('\n'));
    let answer = result(&out);
    let members: Vec<&str> = answer.dict().unwrap().keys().map(String::as_str).collect();
    assert_eq!(members, ["jws", "receipt_id"]);
    let parts = jws_of(&out);
    let material = rig.material();
    // ES256 over b64url(header).b64url(payload), raw 64 bytes, low S
    assert!(is_low(&parts.signature));
    assert!(ecdsa::verify(&material.sign, parts.signing_input.as_bytes(), &parts.signature));
    assert_eq!(parts.header, format!(r#"{{"alg":"ES256","kid":"{}"}}"#, material.kid()).into_bytes());
    assert_eq!(text_of(&answer, "receipt_id"), encoding::hashstr(&parts.payload));
    let parsed = acts::parse(text_of(&answer, "jws"), Registry::standard(), &[methods::APPROVE], Some(true)).unwrap();
    assert_eq!((parsed.id.as_str(), parsed.performer.as_str()), (text_of(&answer, "receipt_id"), "alice"));
    assert_eq!(parsed.payload["ts"], js(TS));
    assert_eq!(parsed.payload["nonce"], js(&nonce()));
    let act = &parsed.payload["ext"].get("dev.handsal/act").unwrap();
    assert_eq!(act.get("recipient"), Some(&js("alice")));
    assert_eq!(act.get("expires"), Some(&js("2026-11-08T12:59:00Z")));
}

#[test]
fn a_person_statement_is_signed_with_the_current_profile() {
    let rig = Rig::alice();
    let out = rig.sign(&sign_input(person_draft(), obj([("decision_b64", js(DECISION_B64))])));
    let answer = result(&out);
    let parts = jws_of(&out);
    assert!(is_low(&parts.signature) && ecdsa::verify(&rig.material().sign, parts.signing_input.as_bytes(), &parts.signature));
    // the signer read its own bytes back through the person form, and the profile is the current production one
    let parsed = person::parse(text_of(&answer, "jws")).unwrap();
    assert_eq!((parsed.id.as_str(), parsed.performer.as_str()), (text_of(&answer, "receipt_id"), "alice"));
    let statement = parsed.payload["ext"].get(person::EXT_KEY).unwrap();
    assert_eq!(statement.get("body").unwrap().get("profile"), Some(&js(&rig.profiles.current().production)));
    assert_eq!(statement.get("expires"), Some(&js("2026-11-08T12:59:00Z")));
    assert_eq!(rig.backend.state().authorizations.len(), 1);
    assert!(!rig.display.shown().is_empty());
}

#[test]
fn refusals_come_before_the_key_and_the_display() {
    let no_relay = with(&verdict_draft(), "relay", None);
    // 33 lines of "x"
    let too_long = obj([("request_b64", js(&base64(&"x\n".repeat(33).into_bytes())))]);

    // no key: the form of the draft is step 1, so it wins; what needs the key's person is key_unavailable
    let keyless = Rig::unbound(CLASS);
    refused(&keyless.sign(&sign_input(no_relay, request_attached())), 2, "schema_refused");
    refused(&keyless.sign(&sign_input(verdict_draft(), obj([]))), 3, "key_unavailable");

    // a key and no display: every exit 2 refusal is decided before the display is asked for
    let blind = Rig::alice().without_display();
    for (draft, attachments, code) in [
        (verdict_draft(), obj([]), "attachment_missing"),
        (verdict_draft_for("bob", "req-00000001"), request_attached(), "identity_mismatch"),
        (verdict_draft(), too_long, "render_refused"),
    ] {
        refused(&blind.sign(&sign_input(draft, attachments)), 2, code);
    }
    refused(&blind.sign(&verdict_input()), 4, "no_display");
    assert!(blind.backend.state().prompts.is_empty());

    // no key and no display: the key comes first
    refused(&Rig::unbound(CLASS).without_display().sign(&verdict_input()), 3, "key_unavailable");
}

#[test]
fn the_display_shows_the_render_before_the_prompt() {
    let rig = Rig::alice();
    let out = rig.sign(&verdict_input());
    let rendered = result(&rig.run("render", Some(&verdict_input())));
    let (text, first) = (text_of(&rendered, "text"), text_of(&rendered, "first_line"));
    let kid12 = handsal_core::render::kid12(&rig.material().kid());
    assert_eq!(rig.display.shown(), [text.to_string(), format!("Signing as alice with {kid12}\n")]);
    assert_eq!(rig.backend.state().prompts, [first.to_string()]);
    // in this order: the render, the Signing as line, then the prompt
    let log = rig.backend.state().log.lock().unwrap().clone();
    let signing_as = Event::Shown(format!("Signing as alice with {kid12}\n"));
    assert_eq!(log, [Event::Shown(text.to_string()), signing_as, Event::Prompt(first.to_string())]);
    // never on stdout
    assert!(!line(&out).contains("Method:") && !line(&out).contains(first));
    assert_eq!(first, "APPROVE request req-00000001 (CwmA doEB agBd, 9 bytes)");
}

/// SG-07, SG-08: a render or a `Signing as` line that the person did not get is exit 4, and no key is asked.
#[test]
fn a_display_that_cannot_show_is_no_display_and_no_prompt() {
    for failing in [0, 1] {
        let rig = Rig::alice();
        *rig.display.failing_show.lock().unwrap() = Some(failing);
        refused(&rig.sign(&verdict_input()), 4, "no_display");
        assert!(rig.backend.state().prompts.is_empty(), "show {failing}");
    }
}

#[test]
fn the_sequence_is_not_tied_to_one_input() {
    let rig = Rig::of("bob");
    let out = rig.sign(&sign_input(verdict_draft_for("bob", "req-00000002"), request_attached()));
    let payload = common::signer::jv(std::str::from_utf8(&jws_of(&out).payload).unwrap());
    assert_eq!(payload.get("performer_id"), Some(&js("bob")));
    assert!(rig.display.text().contains("Signing as bob with "));
    assert!(rig.backend.state().prompts[0].starts_with("APPROVE request req-00000002"));
}

#[test]
fn two_signs_in_one_process_show_two_prompts() {
    let rig = Rig::alice();
    let a = rig.sign(&verdict_input());
    let b = rig.sign(&sign_input(verdict_draft_for("alice", "req-00000003"), request_attached()));
    assert!(a.exit == 0 && b.exit == 0 && a != b);
    let prompts = rig.backend.state().prompts.clone();
    assert!(prompts.len() == 2 && prompts[0] != prompts[1]);
    rig.sign(&verdict_input());
    assert_eq!(rig.backend.state().prompts.len(), 3);
}

#[test]
fn a_second_sign_while_a_prompt_is_open_is_refused() {
    let rig = Rig::alice();
    // another signer holds the lock
    rig.lock.held.store(true, std::sync::atomic::Ordering::SeqCst);
    refused(&rig.sign(&verdict_input()), 4, "prompt_refused");
    assert!(rig.nothing_asked());
    rig.lock.held.store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(rig.sign(&verdict_input()).exit, 0);
    assert_eq!(rig.backend.state().prompts.len(), 1);
}

#[test]
fn a_refused_prompt_shows_nothing() {
    let limited = Rig::alice().limited(1);
    assert_eq!(limited.sign(&verdict_input()).exit, 0);
    let shown = limited.display.shown().len();
    refused(&limited.sign(&verdict_input()), 4, "prompt_refused");
    assert_eq!((limited.display.shown().len(), shown), (2, 2));
}

#[test]
fn a_sensor_that_cannot_verify_now_is_biometric_unavailable() {
    let rig = Rig::alice();
    rig.backend.state().mode = Mode::SensorUnavailable;
    refused(&rig.sign(&verdict_input()), 4, "biometric_unavailable");
    assert!(rig.nothing_asked());
    rig.backend.state().mode = Mode::Normal;
    assert_eq!(rig.sign(&verdict_input()).exit, 0);
}

#[test]
fn the_display_then_the_sensor_then_the_guard() {
    let no_display = Rig::alice().without_display();
    no_display.backend.state().mode = Mode::SensorUnavailable;
    refused(&no_display.sign(&verdict_input()), 4, "no_display");
    let both = Rig::alice();
    both.backend.state().mode = Mode::SensorUnavailable;
    both.lock.held.store(true, std::sync::atomic::Ordering::SeqCst);
    refused(&both.sign(&verdict_input()), 4, "biometric_unavailable");
}

#[test]
fn the_prompt_rate_limit_is_refused_as_prompt_refused() {
    let rig = Rig::alice().limited(1);
    assert_eq!(rig.sign(&verdict_input()).exit, 0);
    refused(&rig.sign(&verdict_input()), 4, "prompt_refused");
    assert_eq!(rig.backend.state().prompts.len(), 1);
}

#[test]
fn a_high_s_signature_is_returned_low() {
    let rig = Rig::alice();
    rig.backend.state().mode = Mode::HighS;
    for request in ["req-00000001", "req-00000002", "req-00000003"] {
        let out = rig.sign(&sign_input(verdict_draft_for("alice", request), request_attached()));
        let parts = jws_of(&out);
        assert!(is_low(&parts.signature));
        assert!(ecdsa::verify(&rig.material().sign, parts.signing_input.as_bytes(), &parts.signature));
    }
}

#[test]
fn a_failed_self_verification_is_internal() {
    let rig = Rig::alice();
    rig.backend.state().mode = Mode::BrokenSignature;
    refused(&rig.sign(&verdict_input()), 5, "internal");
}

#[test]
fn a_prehash_computed_twice_is_internal() {
    let rig = Rig::alice();
    rig.backend.state().mode = Mode::DoubleHash;
    refused(&rig.sign(&verdict_input()), 5, "internal");
    rig.backend.state().mode = Mode::Normal;
    assert_eq!(rig.sign(&verdict_input()).exit, 0);
}

/// Whatever a platform hands back that is not one DER signature in range gives no output at all.
#[test]
fn an_answer_that_is_no_der_signature_is_internal() {
    let zero = der(&[1; 32], &[0; 32]);
    let mut trailing = der(&[1; 32], &[1; 32]);
    trailing.push(0);
    for answer in [Vec::new(), vec![1u8; 64], zero, der(&[0xff; 32], &[1; 32]), trailing] {
        let rig = Rig::alice();
        rig.backend.state().raw_answer = Some(answer);
        refused(&rig.sign(&verdict_input()), 5, "internal");
    }
}

#[test]
fn a_cancelled_prompt_is_user_cancel() {
    let rig = Rig::alice();
    rig.backend.state().mode = Mode::Cancel;
    refused(&rig.sign(&verdict_input()), 1, "user_cancel");
    assert_eq!(rig.backend.state().prompts.len(), 1);
}

#[test]
fn a_missing_display_is_no_display() {
    let rig = Rig::alice().without_display();
    refused(&rig.sign(&verdict_input()), 4, "no_display");
    assert!(rig.backend.state().prompts.is_empty());
}

#[test]
fn no_key_is_key_unavailable() {
    let rig = Rig::unbound(CLASS);
    for command in ["render", "sign"] {
        refused(&rig.run(command, Some(&verdict_input())), 3, "key_unavailable");
    }
    assert!(rig.nothing_asked());
}

#[test]
fn a_key_of_another_class_is_key_unavailable() {
    let foreign = Rig::unbound(CLASS);
    foreign.backend.state().stored_class = Some("another-class".to_string());
    handsal_core::keybackend::KeyBackend::create(&foreign.backend, "laptop", "alice", &|_| Ok(())).unwrap();
    for command in ["render", "sign", "pubkey"] {
        refused(&foreign.run(command, Some(&verdict_input())), 3, "key_unavailable");
    }
    assert!(foreign.nothing_asked());
}

#[test]
fn a_key_the_biometrics_invalidated_is_key_unavailable() {
    let at_sign = Rig::alice();
    at_sign.backend.state().mode = Mode::InvalidatedAtSign;
    refused(&at_sign.sign(&verdict_input()), 3, "key_unavailable");
    let known = Rig::alice();
    known.backend.state().mode = Mode::Invalidated;
    for command in ["render", "sign"] {
        refused(&known.run(command, Some(&verdict_input())), 3, "key_unavailable");
    }
    assert!(known.backend.state().prompts.is_empty());
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let mut word = 0u32;
        for i in 0..3 {
            word = word << 8 | u32::from(chunk.get(i).copied().unwrap_or(0));
        }
        for i in 0..4 {
            out.push(if i <= chunk.len() { ALPHABET[(word >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

fn decision_draft() -> JValue {
    obj([
        ("body", obj([("action", js("promote")), ("consumer", js("acme")), ("subject", js("0005-1a2b3c4d5e6f7a8b"))])),
        ("expires_in_s", js("60")),
        ("head", head()),
        ("method", js(methods::DECISION)),
        ("org", js(&hs("org"))),
    ])
}

#[test]
fn a_refused_render_shows_no_prompt() {
    let rig = Rig::alice();
    let wide = obj([("decision_b64", js(&base64(&[b'a'; 2049])))]);
    refused(&rig.sign(&sign_input(decision_draft(), wide)), 2, "render_refused");
    assert!(rig.nothing_asked());
}

#[test]
fn a_request_over_the_block_limit_is_refused_with_no_prompt() {
    let rig = Rig::alice();
    let of = |size: usize| sign_input(verdict_draft(), obj([("request_b64", js(&base64(&vec![b'a'; size])))]));
    refused(&rig.sign(&of(2049)), 2, "render_refused");
    assert!(rig.nothing_asked());
    assert_eq!(rig.sign(&of(2048)).exit, 0);
    assert_eq!(rig.backend.state().prompts.len(), 1);
}

#[test]
fn a_verdict_for_another_person_is_refused_before_any_prompt() {
    let rig = Rig::alice();
    refused(&rig.sign(&sign_input(verdict_draft_for("bob", "req-00000001"), request_attached())), 2, "identity_mismatch");
    assert!(rig.nothing_asked());
}

#[test]
fn a_bad_draft_is_refused_before_any_prompt() {
    let rig = Rig::alice();
    let dated = with(&verdict_draft(), "ts", Some(js(TS)));
    refused(&rig.sign(&sign_input(dated, request_attached())), 2, "schema_refused");
    let zero = with(&verdict_draft(), "expires_in_s", Some(js("0")));
    refused(&rig.sign(&sign_input(zero, request_attached())), 2, "schema_refused");
    assert!(rig.nothing_asked());
}

// MARK: SG-17, an original is signed only under the current edition

fn under(editions: &Editions) -> Rig {
    let mut rig = Rig::alice();
    rig.profiles = editions.profiles;
    rig
}

#[test]
fn a_genesis_sign_over_an_original_of_an_older_edition_is_refused() {
    let editions = Editions::two();
    let rig = under(&editions);
    let older = original(&editions.old.production(), "acme", None);
    refused(&rig.sign(&genesis_input(&older, None)), 2, "profile_not_current");
    // no edition owns the hash, and a fixture profile is not a production profile
    for profile in [hs("no such edition"), editions.new.fixture(), editions.old.fixture()] {
        refused(&rig.sign(&genesis_input(&original(&profile, "acme", None), None)), 2, "profile_not_current");
    }
    assert!(rig.nothing_asked());
}

#[test]
fn a_genesis_sign_over_an_original_of_the_current_edition_is_signed() {
    let editions = Editions::two();
    let rig = under(&editions);
    let out = rig.sign(&genesis_input(&original(&editions.new.production(), "acme", None), None));
    assert_eq!(out.exit, 0, "{}", line(&out));
    assert_eq!(rig.backend.state().prompts.len(), 1);
}

#[test]
fn a_genesis_sign_over_a_change_under_the_previous_edition_is_signed() {
    let editions = Editions::two();
    let rig = under(&editions);
    let previous = original(&editions.old.production(), "acme", None);
    let next = change(&previous, &editions.old.production(), "acme", None);
    let out = rig.sign(&genesis_input(&next, Some(&previous)));
    assert_eq!(out.exit, 0, "{}", line(&out));
    assert_eq!(rig.backend.state().prompts.len(), 1);
}

#[test]
fn a_genesis_sign_over_a_change_to_a_newer_supported_edition_is_signed() {
    let editions = Editions::three();
    let previous = original(&editions.old.production(), "acme", None);
    for newer in [editions.mid.as_ref().unwrap().production(), editions.new.production()] {
        let rig = under(&editions);
        let out = rig.sign(&genesis_input(&change(&previous, &newer, "acme", None), Some(&previous)));
        assert_eq!(out.exit, 0, "{newer}: {}", line(&out));
    }
}

#[test]
fn a_change_naming_an_unknown_edition_is_not_refused_by_sign() {
    let editions = Editions::two();
    let rig = under(&editions);
    let previous = original(&editions.old.production(), "acme", None);
    let next = change(&previous, &hs("a later edition"), "acme", None);
    let out = rig.sign(&genesis_input(&next, Some(&previous)));
    assert_eq!(out.exit, 0, "{}", line(&out));
}

#[test]
fn a_form_defect_is_decided_before_the_profile() {
    let editions = Editions::two();
    let rig = under(&editions);
    let input = genesis_input(&original(&editions.old.production(), "acme", None), None);
    let draft = with(input.get("draft").unwrap(), "body", None);
    refused(&rig.sign(&with(&input, "draft", Some(draft))), 2, "schema_refused");
    assert!(rig.nothing_asked());
}

#[test]
fn an_attachment_defect_is_decided_before_the_profile() {
    let editions = Editions::two();
    let rig = under(&editions);
    let older = original(&editions.old.production(), "acme", None);
    let input = genesis_input(&older, None);
    refused(&rig.sign(&with(&input, "attachments", Some(obj([])))), 2, "attachment_missing");
    let broken = with(&older, "members", Some(JValue::Array(Vec::new())));
    refused(&rig.sign(&genesis_input(&broken, None)), 2, "attachment_mismatch");
    assert!(rig.nothing_asked());
}

/// `render` and `emit` sign nothing and never apply SG-17 (S4).
#[test]
fn render_of_an_original_of_an_older_edition_still_renders() {
    let editions = Editions::two();
    let rig = under(&editions);
    let input = genesis_input(&original(&editions.old.production(), "acme", None), None);
    assert_eq!(rig.run("render", Some(&input)).exit, 0);
    let rendered = commands::render(&input, &rig.environment()).unwrap();
    assert!(!emit::result_line(&rendered).is_empty());
}
