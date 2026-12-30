//! Step 4a of `sign`: the backend is asked once whether its key may sign this act, about a scope the core derives
//! from the payload and the validated attachments. The twins of the Swift signer's `AuthorizeTests`,
//! `ActScopeTests`, `AttachmentSignTests` and `ShippedOutputTests`; the scope is read from what the backend was
//! asked.

mod common;

use common::acts::*;
use common::genesis_docs::*;
use common::signer::*;
use common::{hs, POINTS};
use handsal_core::act_scope::ActScope;
use handsal_core::methods::{self, DEVICE_ADD, DEVICE_REMOVE, ENDORSE, MEMBER_ADD};
use handsal_core::value::JValue;

/// The one scope `authorize` was asked about by the sign of `input`, under the two synthetic editions.
fn scope(rig: &Rig, input: &JValue) -> ActScope {
    rig.backend.state().authorizations.clear();
    let out = rig.sign(input);
    assert_eq!(out.exit, 0, "{}", line(&out));
    let asked = rig.backend.state().authorizations.clone();
    assert_eq!(asked.len(), 1);
    asked[0].clone()
}

fn rig_of(person: &str, editions: &Editions) -> Rig {
    let mut rig = Rig::of(person);
    rig.profiles = editions.profiles;
    rig
}

fn act(method: &str, org: &str) -> ActScope {
    ActScope::Act { method: method.to_string(), org: org.to_string() }
}

fn entry(org: &str, name: &str) -> ActScope {
    ActScope::Entry { org: org.to_string(), name: name.to_string() }
}

// MARK: authorize

#[test]
fn sign_asks_once_with_the_act_scope() {
    let rig = Rig::alice();
    assert_eq!(scope(&rig, &verdict_input()), act(methods::APPROVE, &hs("org")));
}

#[test]
fn a_genesis_sign_asks_with_the_org_and_the_document_name() {
    let editions = Editions::two();
    let rig = rig_of("alice", &editions);
    let document = original(&editions.new.production(), "tmp-acme", Some(&rig.material()));
    assert_eq!(scope(&rig, &genesis_input(&document, None)), entry(&org_of(&document), "tmp-acme"));
}

#[test]
fn authorize_is_never_called_for_the_other_commands() {
    let rig = Rig::alice();
    assert_eq!(rig.run("render", Some(&verdict_input())).exit, 0);
    let fixed = obj([("kid", js(POINTS[0].0)), ("nonce", js(&nonce())), ("performer", js("alice")), ("ts", js(TS))]);
    let emit = obj([("attachments", request_attached()), ("draft", verdict_draft()), ("fixed", fixed)]);
    assert_eq!(rig.run("emit", Some(&emit)).exit, 0);
    assert_eq!(rig.run("pubkey", None).exit, 0);
    let public = result(&rig.run("pubkey", None));
    let agree = obj([("context", js("mail/v1")), ("peer", public.get("agree").unwrap().clone())]);
    assert_eq!(rig.run("agree", Some(&agree)).exit, 0);
    let fresh = Rig::unbound(CLASS);
    assert_eq!(fresh.run("keygen", Some(&keygen_input("laptop", "alice"))).exit, 0);
    assert!(rig.backend.state().authorizations.is_empty() && fresh.backend.state().authorizations.is_empty());
}

#[test]
fn authorize_is_never_called_after_a_refused_render() {
    let rig = Rig::alice();
    // an endorsement with no attached act is refused by the core before the render
    let draft = endorse_draft(&hs("a"), &hs("a"), "bob", &hs("h"), &hs("org"));
    refused(&rig.sign(&sign_input(draft, obj([]))), 2, "attachment_missing");
    assert!(rig.backend.state().authorizations.is_empty());
}

#[test]
fn a_refusal_shows_nothing_and_opens_no_prompt() {
    let rig = Rig::alice();
    rig.backend.state().authorize_refusal = Some("identity_mismatch");
    refused(&rig.sign(&verdict_input()), 2, "identity_mismatch");
    assert!(rig.nothing_asked());
    assert_eq!(rig.backend.state().authorizations.len(), 1);
}

#[test]
fn authorize_runs_before_the_display_is_opened() {
    let headless = Rig::alice().without_display();
    headless.backend.state().authorize_refusal = Some("identity_mismatch");
    refused(&headless.sign(&verdict_input()), 2, "identity_mismatch");
    let allowed = Rig::alice().without_display();
    refused(&allowed.sign(&verdict_input()), 4, "no_display");
    assert_eq!(allowed.backend.state().authorizations.len(), 1);
}

// MARK: the scope

/// The facts of a proof of possession by alice's key, each one a switch. By default every fact holds, and the
/// scope is an entry into the org of a `tmp-acme` original.
struct Pop {
    name: &'static str,
    original: Option<Option<JValue>>,
    org: Option<String>,
    act_org: Option<String>,
    method: &'static str,
    other_key: bool,
    person: &'static str,
}

impl Default for Pop {
    fn default() -> Pop {
        Pop { name: "tmp-acme", original: None, org: None, act_org: None, method: DEVICE_ADD, other_key: false, person: "alice" }
    }
}

/// The scope alice's endorsement gets, and the org it is for.
fn possession(pop: Pop) -> (ActScope, String) {
    let editions = Editions::two();
    let alice = rig_of("alice", &editions);
    let bob = rig_of("bob", &editions);
    let document = original(&editions.new.production(), pop.name, None);
    let org = pop.org.clone().unwrap_or_else(|| org_of(&document));
    let named = if pop.other_key { Rig::of("carol").material() } else { alice.material() };
    let body = if pop.method == DEVICE_REMOVE {
        obj([("kid", js(&named.kid())), ("person", js(pop.person))])
    } else {
        device_body(&named, pop.person)
    };
    let added = primary(&bob, pop.method, body, pop.act_org.as_deref().unwrap_or(&org));
    let mut input = endorsement(&added, &org);
    match pop.original {
        None => input = attaching(&input, "original", document),
        Some(Some(value)) => input = attaching(&input, "original", value),
        Some(None) => {}
    }
    // an endorsement of an act of another org is signed all the same: the signer folds nothing (SG-13)
    (scope(&alice, &input), org)
}

fn is_an_act(result: (ActScope, String)) {
    assert_eq!(result.0, act(ENDORSE, &result.1));
}

#[test]
fn a_person_statement_has_the_person_scope_and_never_the_org_internal_error() {
    let rig = Rig::alice();
    let input = sign_input(person_draft(), obj([("decision_b64", js(DECISION_B64))]));
    assert_eq!(scope(&rig, &input), ActScope::Person { method: handsal_core::person::METHOD.to_string() });
}

#[test]
fn a_genesis_listing_the_key_is_an_entry() {
    let editions = Editions::two();
    let rig = rig_of("alice", &editions);
    let document = original(&editions.new.production(), "acme", Some(&rig.material()));
    assert_eq!(scope(&rig, &genesis_input(&document, None)), entry(&org_of(&document), "acme"));
}

#[test]
fn a_genesis_not_listing_the_key_is_an_act() {
    let editions = Editions::two();
    let rig = rig_of("alice", &editions);
    let document = original(&editions.new.production(), "tmp-acme", None);
    assert_eq!(scope(&rig, &genesis_input(&document, None)), act(methods::GENESIS_SIGN, &org_of(&document)));
}

#[test]
fn a_genesis_listing_the_kid_with_another_person_is_an_act() {
    let editions = Editions::two();
    let rig = rig_of("alice", &editions);
    let listed = original(&editions.new.production(), "tmp-acme", Some(&rig.material()));
    // alice's device under bob's name and bob's under alice's, so the document stays valid alone
    let devices: Vec<JValue> = listed
        .get("devices")
        .and_then(JValue::list)
        .unwrap()
        .iter()
        .map(|device| match text_of(device, "person") {
            "alice" => with(device, "person", Some(js("bob"))),
            "bob" => with(device, "person", Some(js("alice"))),
            _ => device.clone(),
        })
        .collect();
    let document = with(&listed, "devices", Some(JValue::Array(devices)));
    assert_eq!(scope(&rig, &genesis_input(&document, None)), act(methods::GENESIS_SIGN, &org_of(&document)));
}

#[test]
fn a_pop_with_the_original_is_an_entry() {
    let (asked, org) = possession(Pop::default());
    assert_eq!(asked, entry(&org, "tmp-acme"));
}

#[test]
fn the_name_is_the_originals_name_whatever_it_is() {
    let (asked, org) = possession(Pop { name: "acme", ..Pop::default() });
    assert_eq!(asked, entry(&org, "acme"));
}

#[test]
fn a_pop_without_original_is_an_act() {
    is_an_act(possession(Pop { original: Some(None), ..Pop::default() }));
}

#[test]
fn original_as_a_string_gives_act() {
    is_an_act(possession(Pop { original: Some(Some(js("1"))), ..Pop::default() }));
}

#[test]
fn original_of_another_org_is_an_act() {
    let other = original(&Editions::two().new.production(), "tmp-beta", None);
    is_an_act(possession(Pop { original: Some(Some(other)), ..Pop::default() }));
}

#[test]
fn original_that_is_a_change_is_an_act() {
    let editions = Editions::two();
    let first = original(&editions.new.production(), "tmp-acme", None);
    // the org is the hash of the change itself, so only the fact that it is a change can refuse it
    let next = change(&first, &editions.new.production(), "tmp-acme", None);
    is_an_act(possession(Pop { original: Some(Some(next.clone())), org: Some(org_of(&next)), ..Pop::default() }));
}

#[test]
fn original_not_valid_alone_is_an_act() {
    let broken = with(&original(&Editions::two().new.production(), "tmp-acme", None), "devices", Some(JValue::Array(Vec::new())));
    // the org is the hash of the broken document, so only validity can refuse it
    is_an_act(possession(Pop { original: Some(Some(broken.clone())), org: Some(org_of(&broken)), ..Pop::default() }));
}

#[test]
fn a_pop_for_another_kid_is_an_act() {
    is_an_act(possession(Pop { other_key: true, ..Pop::default() }));
}

#[test]
fn a_pop_for_another_person_is_an_act() {
    is_an_act(possession(Pop { person: "carol", ..Pop::default() }));
}

#[test]
fn an_endorsed_act_of_another_org_is_an_act() {
    is_an_act(possession(Pop { act_org: Some(hs("another org")), ..Pop::default() }));
}

#[test]
fn an_endorsed_device_remove_is_an_act() {
    is_an_act(possession(Pop { method: DEVICE_REMOVE, ..Pop::default() }));
}

#[test]
fn a_member_add_for_the_own_key_is_an_entry() {
    let editions = Editions::two();
    let alice = rig_of("alice", &editions);
    let bob = rig_of("bob", &editions);
    let document = original(&editions.new.production(), "tmp-acme", None);
    let org = org_of(&document);
    let asked = |body: JValue| {
        let added = primary(&bob, MEMBER_ADD, body, &org);
        scope(&alice, &attaching(&endorsement(&added, &org), "original", document.clone()))
    };
    assert_eq!(asked(member_body(&alice.material(), "alice")), entry(&org, "tmp-acme"));
    // another member, or another key, is not this key entering
    assert_eq!(asked(member_body(&alice.material(), "carol")), act(ENDORSE, &org));
    assert_eq!(asked(member_body(&Rig::of("carol").material(), "alice")), act(ENDORSE, &org));
}

#[test]
fn a_change_listing_the_key_with_the_original_is_an_entry() {
    let editions = Editions::two();
    let rig = rig_of("alice", &editions);
    let first = original(&editions.new.production(), "tmp-acme", None);
    let listed = change(&first, &editions.new.production(), "tmp-acme", Some(&rig.material()));
    let input = attaching(&genesis_input(&listed, Some(&first)), "original", first.clone());
    assert_eq!(scope(&rig, &input), entry(&org_of(&first), "tmp-acme"));
}

#[test]
fn a_change_without_the_original_is_an_act() {
    let editions = Editions::two();
    let rig = rig_of("alice", &editions);
    let first = original(&editions.new.production(), "tmp-acme", None);
    let listed = change(&first, &editions.new.production(), "tmp-acme", Some(&rig.material()));
    assert_eq!(scope(&rig, &genesis_input(&listed, Some(&first))), act(methods::GENESIS_SIGN, &org_of(&first)));
}

#[test]
fn a_change_renamed_tmp_of_a_non_tmp_original_is_not_tmp() {
    let editions = Editions::two();
    let rig = rig_of("alice", &editions);
    let first = original(&editions.new.production(), "acme", None);
    let renamed = change(&first, &editions.new.production(), "tmp-x", Some(&rig.material()));
    let input = attaching(&genesis_input(&renamed, Some(&first)), "original", first.clone());
    assert_eq!(scope(&rig, &input), entry(&org_of(&first), "acme"));
}

// MARK: the attachments against the draft (SG-13)

/// A chain act signed by alice, as an attachment would carry it.
fn chain_act() -> (String, String) {
    let target = obj([("kid", js(POINTS[2].0)), ("person", js("carol"))]);
    primary(&Rig::alice(), DEVICE_REMOVE, target, &hs("org"))
}

fn signed_by_bob(draft: JValue, attachments: JValue) -> (handsal_core::cli::Outcome, Rig) {
    let rig = Rig::of("bob");
    (rig.sign(&sign_input(draft, attachments)), rig)
}

#[track_caller]
fn refused_before_any_prompt(draft: JValue, attachments: JValue, code: &str) {
    let (out, rig) = signed_by_bob(draft, attachments);
    refused(&out, 2, code);
    assert!(rig.nothing_asked());
}

#[test]
fn a_matching_endorsement_is_signed() {
    let attached = chain_act();
    let draft = endorse_draft(&attached.1, &attached.1, "alice", &parent(), &hs("org"));
    let (out, rig) = signed_by_bob(draft, obj([("act", js(&attached.0))]));
    assert_eq!(out.exit, 0, "{}", line(&out));
    assert_eq!(rig.backend.state().prompts.len(), 1);
    assert!(rig.backend.state().prompts[0].starts_with("Endorse: ") && rig.display.text().starts_with("Endorse: "));
}

#[test]
fn the_act_id_must_be_the_attached_acts() {
    let attached = chain_act();
    let draft = endorse_draft(&hs("other"), &attached.1, "alice", &parent(), &hs("org"));
    refused_before_any_prompt(draft, obj([("act", js(&attached.0))]), "attachment_mismatch");
}

#[test]
fn the_head_must_be_the_attached_acts_parent() {
    let attached = chain_act();
    let draft = endorse_draft(&attached.1, &attached.1, "alice", &hs("elsewhere"), &hs("org"));
    refused_before_any_prompt(draft, obj([("act", js(&attached.0))]), "attachment_mismatch");
}

#[test]
fn the_parent_id_must_be_the_attached_act() {
    let attached = chain_act();
    let draft = endorse_draft(&attached.1, &hs("other"), "alice", &parent(), &hs("org"));
    refused_before_any_prompt(draft, obj([("act", js(&attached.0))]), "attachment_mismatch");
}

#[test]
fn the_parent_performer_must_be_the_attached_acts_performer() {
    let attached = chain_act();
    let draft = endorse_draft(&attached.1, &attached.1, "carol", &parent(), &hs("org"));
    refused_before_any_prompt(draft, obj([("act", js(&attached.0))]), "attachment_mismatch");
}

#[test]
fn an_endorsement_needs_its_act() {
    let attached = chain_act();
    let draft = endorse_draft(&attached.1, &attached.1, "alice", &parent(), &hs("org"));
    refused_before_any_prompt(draft, obj([]), "attachment_missing");
}

#[test]
fn the_attached_act_must_be_a_chain_act() {
    let approve = result(&Rig::alice().sign(&verdict_input()));
    let (jws, id) = (text_of(&approve, "jws"), text_of(&approve, "receipt_id"));
    let draft = endorse_draft(id, id, "alice", &hs("h"), &hs("org"));
    refused_before_any_prompt(draft, obj([("act", js(jws))]), "attachment_mismatch");
}

#[test]
fn a_resolve_needs_its_candidates_and_heads() {
    let (mut a, mut b) = (hs("c1"), hs("c2"));
    if b < a {
        std::mem::swap(&mut a, &mut b);
    }
    let body = obj([
        ("candidates", JValue::Array(vec![js(&a), js(&b)])),
        ("choose", js(&a)),
        ("heads", JValue::Array(vec![js(&hs("h1"))])),
        ("overrides", JValue::Array(Vec::new())),
    ]);
    let above = obj([("id", js(&hs("p"))), ("performer", JValue::Null)]);
    let draft = obj([("body", body), ("method", js(methods::RESOLVE)), ("org", js(&hs("org"))), ("parent", above)]);
    refused_before_any_prompt(draft.clone(), obj([]), "attachment_missing");
    let rig = Rig::of("bob");
    assert_eq!(rig.sign(&sign_input(draft, obj([("heads", JValue::Array(Vec::new()))]))).exit, 2);
    assert!(rig.nothing_asked());
}

// MARK: the output does not depend on an `original` attachment (RN-09)

/// What a person and a verifier get from one input. The signature is random on real hardware, so it is left out.
#[derive(Debug, PartialEq)]
struct Observed {
    render: handsal_core::cli::Outcome,
    signing_input: String,
    shown: Vec<String>,
    prompts: Vec<String>,
}

fn observe(rig: &Rig, input: &JValue) -> Observed {
    let (shown, prompts) = (rig.display.shown().len(), rig.backend.state().prompts.len());
    let render = rig.run("render", Some(input));
    assert_eq!(render.exit, 0, "{}", line(&render));
    let signing_input = jws_of(&rig.sign(input)).signing_input;
    let observed = Observed {
        render,
        signing_input,
        shown: rig.display.shown()[shown..].to_vec(),
        prompts: rig.backend.state().prompts[prompts..].to_vec(),
    };
    assert!(!observed.shown.is_empty() && observed.prompts.len() == 1);
    observed
}

/// Every spelling of the attachment observes what the input without it observes.
fn identical_with_any_original(rig: &Rig, input: &JValue) {
    let profile = rig.profiles.current().production.clone();
    let variants = [
        ("valid", original(&profile, "tmp-acme", None)),
        ("string", js("1")),
        ("null", JValue::Null),
        ("array", JValue::Array(Vec::new())),
        ("empty object", obj([])),
        ("another document", original(&profile, "tmp-beta", None)),
    ];
    let baseline = observe(rig, &attaching(input, "unrelated", js("x")));
    for (name, value) in variants {
        assert_eq!(observe(rig, &attaching(input, "original", value)), baseline, "{name}");
    }
    assert_eq!(observe(rig, input), baseline, "absent");
}

#[test]
fn endorse_output_is_identical_with_any_original() {
    let alice = Rig::alice().limited(100);
    let document = original(&alice.profiles.current().production, "tmp-acme", None);
    let org = org_of(&document);
    let added = primary(&Rig::of("bob"), DEVICE_ADD, device_body(&alice.material(), "alice"), &org);
    identical_with_any_original(&alice, &endorsement(&added, &org));
}

#[test]
fn genesis_sign_output_is_identical_with_any_original() {
    let rig = Rig::alice().limited(100);
    let document = original(&rig.profiles.current().production, "tmp-acme", Some(&rig.material()));
    identical_with_any_original(&rig, &genesis_input(&document, None));
}

#[test]
fn decision_output_is_identical_with_any_original() {
    let rig = Rig::alice().limited(100);
    let draft = obj([
        ("body", obj([("action", js("ratify ruling")), ("consumer", js("notes")), ("subject", js("ruling-0001"))])),
        ("expires_in_s", js("3600")),
        ("head", head()),
        ("method", js(methods::DECISION)),
        ("org", js(&hs("org"))),
    ]);
    identical_with_any_original(&rig, &sign_input(draft, obj([("decision_b64", js(DECISION_B64))])));
}

#[test]
fn a_verdict_is_also_unchanged() {
    identical_with_any_original(&Rig::alice().limited(100), &verdict_input());
}
