//! The platform's verifier, in a process of its own: each sign here spends one of the process's prompts.

mod support;

use support::{call, items, person_input, text, Fake, KEYGEN};

/// The platform's verifier says yes with one value only; a no, or an answer of another shape, hands nothing out.
#[test]
fn a_signature_the_verifier_does_not_accept_is_never_handed_out() {
    let fake = Fake::new("verify");
    assert_eq!(text(&call(&fake, "keygen", KEYGEN))[0], "ok");
    for said in [&[b"ok".as_slice(), &[0]][..], &[b"ok", &[2]], &[b"ok"], &[b"internal"]] {
        fake.reply("verify", Some(items(said)));
        assert_eq!(text(&call(&fake, "sign", &person_input("ruling-1"))), ["refused", "internal"], "{said:?}");
    }
}
