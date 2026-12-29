//! SG-03: no output carries key material. The scan runs over everything every command writes: stdout, the
//! display, the prompt text and the bytes handed to the key.

mod common;

use common::signer::*;
use handsal_core::encoding;

/// Every textual and byte form of `secret` that an output could carry.
fn forms(secret: &[u8]) -> Vec<Vec<u8>> {
    let hex: String = secret.iter().map(|b| format!("{b:02x}")).collect();
    let mut standard = encoding::base64url(secret).replace('-', "+").replace('_', "/");
    while standard.len() % 4 != 0 {
        standard.push('=');
    }
    let texts = [hex.to_uppercase(), hex, standard, encoding::base64url(secret)];
    std::iter::once(secret.to_vec()).chain(texts.into_iter().map(String::into_bytes)).collect()
}

fn leaks(output: &[u8], secret: &[u8]) -> bool {
    forms(secret).iter().any(|form| output.windows(form.len()).any(|window| window == form))
}

#[test]
fn the_scan_sees_every_form() {
    let secret = common::signer::scalar("a secret");
    for form in forms(&secret) {
        let carried = [b"before ".as_slice(), &form, b" after"].concat();
        assert!(leaks(&carried, &secret));
    }
    assert!(!leaks(b"nothing here", &secret));
}

#[test]
fn no_output_carries_key_material() {
    let rig = Rig::unbound(CLASS);
    let mut outputs: Vec<Vec<u8>> = Vec::new();
    let mut take = |out: handsal_core::cli::Outcome| {
        assert_eq!(out.exit, 0, "{}", line(&out));
        outputs.push(out.line);
    };
    take(rig.run("version", None));
    take(rig.run("keygen", Some(&keygen_input("laptop", "alice"))));
    take(rig.run("pubkey", None));
    let fixed = obj([("kid", js(common::POINTS[0].0)), ("nonce", js(&nonce())), ("performer", js("alice")), ("ts", js(TS))]);
    take(rig.run("emit", Some(&obj([("attachments", request_attached()), ("draft", verdict_draft()), ("fixed", fixed)]))));
    take(rig.run("render", Some(&verdict_input())));
    take(rig.sign(&verdict_input()));
    let peer = handsal_core::json::parse(&rig.run("pubkey", None).line).unwrap().get("agree").unwrap().clone();
    take(rig.run("agree", Some(&obj([("context", js("mail/v1")), ("peer", peer)]))));
    outputs.extend(rig.display.shown().into_iter().map(String::into_bytes));
    outputs.extend(rig.backend.state().prompts.iter().map(|p| p.clone().into_bytes()));
    outputs.extend(rig.backend.state().messages.clone());

    let state = rig.backend.state();
    let keys = state.key.as_ref().unwrap();
    let mut secrets = vec![keys.signing, keys.agreement];
    secrets.extend(state.secrets.iter().copied());
    assert_eq!(secrets.len(), 3);
    for output in &outputs {
        for secret in &secrets {
            assert!(!leaks(output, secret), "{}", String::from_utf8_lossy(output));
        }
    }
}
