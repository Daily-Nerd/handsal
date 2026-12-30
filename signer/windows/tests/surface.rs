//! The guards over the source of the signer, each with its negative controls. What the compiler can decide is a
//! `compile_fail` example on the item itself (`cargo test` runs them); these cover what it cannot: a new
//! implementation of a platform port in the shipped code, and a new public function.

mod common;

use common::surface::*;
use handsal_core::cli::{self, Environment};
use std::path::Path;

/// The ports a platform supplies. An implementation in the shipped sources would give a binary a key, a
/// verifier, a display or a lock that no platform provides.
const PORTS: [&str; 4] = ["KeyBackend", "PublicVerify", "DisplayChannel", "PromptLock"];

/// What a source does with a port, if anything.
fn port_uses(source: &str) -> Vec<String> {
    let implemented = impls(source).into_iter().filter_map(|i| i.of).filter(|of| PORTS.contains(&of.as_str()));
    let renamed = PORTS.iter().filter(|port| renames(source, port)).map(|port| format!("{port} as"));
    implemented.chain(renamed).collect()
}

fn shipped() -> Vec<(std::path::PathBuf, String)> {
    let files: Vec<_> = ["core", "src"].iter().flat_map(|dir| rust_files(dir)).collect();
    assert!(files.len() > 20 && files.iter().any(|f| f.parent().unwrap().ends_with("src/bin")));
    files.into_iter().map(|f| (f.clone(), std::fs::read_to_string(f).unwrap())).collect()
}

fn source(path: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(path)).unwrap()
}

#[test]
fn the_shipped_binaries_hold_no_software_backend() {
    for (file, text) in shipped() {
        assert_eq!(port_uses(&text), Vec::<String>::new(), "{}", file.display());
        // a file from outside the two directories would escape this walk
        let read = code(&text);
        assert!(!read.contains("#[path") && !read.contains("include!"), "{}", file.display());
    }
    // and the shipped entry point builds the environment with no signer at all
    assert!(source("src/main.rs").contains("Environment::unbound()"));
    assert!(!source("src/main.rs").contains("with_signer"));
    assert!(!source("src/bin/handsal-sign-conformance.rs").contains("with_signer"));
    let shipped = Environment::unbound();
    for command in ["keygen", "pubkey", "sign"] {
        let mut read = || -> handsal_core::value::Checked<Vec<u8>> { panic!("stdin was read") };
        let out = cli::run(&[command.to_string()], &mut read, &shipped);
        assert_eq!((out.exit, out.line.as_slice()), (5, br#"{"error":"internal"}"#.as_slice()), "{command}");
    }
}

#[test]
fn an_implementation_of_a_port_is_seen_however_it_is_spelled() {
    for planted in [
        "impl KeyBackend for Software {}",
        "struct A;\nimpl crate::public_verify::PublicVerify for AcceptAll { fn f() {} }",
        "impl<T: Fn() -> u8> keybackend::KeyBackend for Wrap<T> where T: Send {}",
        "unsafe impl handsal_core::display::DisplayChannel for &mut Screen {}",
        "mod x { impl<T> ::handsal_core::prompt_guard::PromptLock\n    for Box<T>\nwhere T: Send {} }",
        "use crate::display::DisplayChannel as Channel; impl Channel for Screen {}",
    ] {
        assert!(!port_uses(planted).is_empty(), "{planted}");
    }
    for innocent in [
        "impl PublicKeys { pub fn value(&self) {} }",
        "impl AgreementKey for BackendAgreement<'_> {}",
        "// impl KeyBackend for Software {}\nfn f() {}",
        "/* impl PromptLock for L {} */ const S: &str = \"impl PublicVerify for V {}\";",
        "const R: &str = r#\"impl KeyBackend for X { \"quoted\" }\"#;",
        "fn take(backend: impl KeyBackend) {} struct S { b: Box<dyn KeyBackend> }",
        "pub trait PublicVerify { fn verify(&self); }",
    ] {
        assert!(port_uses(innocent).is_empty(), "{innocent}");
    }
}

/// The public functions of every inherent `impl` of `name` anywhere in the core.
fn methods_of(name: &str) -> Vec<String> {
    let all = shipped();
    all.iter()
        .flat_map(|(_, text)| impls(text))
        .filter(|i| i.of.is_none() && i.on == name)
        .flat_map(|i| i.public_functions())
        .collect()
}

/// A new public way in is a decision: it is added to these lists by hand or not at all. Visibility of what is
/// listed is the compiler's (`compile_fail` examples on `SigningRequest`, `SignerPort` and the crate).
#[test]
fn the_public_functions_of_the_guarded_types_are_these() {
    assert_eq!(methods_of("SigningRequest"), ["message", "prompt"]);
    let port = ["new", "in_process", "version", "keygen", "pubkey", "emit", "render", "sign", "agree"];
    assert_eq!(methods_of("SignerPort"), port);
    // and the files that hold them have no other public function, free ones included
    let mut file = vec!["value"];
    file.extend(port);
    assert_eq!(public_functions(&source("core/signer_port.rs")), file);
    assert_eq!(public_functions(&source("core/inprocess.rs")), Vec::<String>::new());
    assert_eq!(public_functions(&source("core/sign.rs")), Vec::<String>::new());
    assert_eq!(public_functions(&source("core/keybackend.rs")), ["kid", "sign_value", "agree_value", "result", "message", "prompt"]);
}

/// A trait implementation or a derive is a public way in that no `pub fn` shows, and a second caller of the
/// constructor is a second source of signing requests.
#[test]
fn nothing_else_builds_or_opens_the_guarded_types() {
    let mut constructions = Vec::new();
    for (file, text) in shipped() {
        for block in impls(&text) {
            let guarded = ["SigningRequest", "SignerPort"].contains(&block.on.as_str());
            assert!(!(guarded && block.of.is_some()), "{} implements {:?}", file.display(), block.of);
        }
        let found = code(&text).matches("SigningRequest::new(").count();
        constructions.extend(std::iter::repeat(file.file_name().unwrap().to_string_lossy().to_string()).take(found));
    }
    assert_eq!(constructions, ["sign.rs"]);
    for (path, name) in [("core/keybackend.rs", "SigningRequest"), ("core/signer_port.rs", "SignerPort")] {
        assert_eq!(declaration_of(&source(path), name).unwrap(), "pub", "{name}");
    }
}

#[test]
fn a_new_public_function_is_seen_however_it_is_declared() {
    let planted = "pub struct S; impl S { pub async fn raw(&self) {} pub(crate) fn hidden() {} pub const unsafe fn c() {} }";
    assert_eq!(impls(planted)[0].public_functions(), ["raw", "c"]);
    assert_eq!(public_functions("pub fn free() {} // pub fn said() {}\n#[derive(Clone)] pub struct T;"), ["free"]);
    assert_eq!(declaration_of("fn a() {}\n#[derive(Default)]\npub struct T { x: u8 }", "T").unwrap(), "# [ derive ( Default ) ] pub");
}
