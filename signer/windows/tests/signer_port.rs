//! The signer port (CF-20, CF-22): every `(exit, line)` of the shared case table gives its typed result, the command
//! list is the one of SG-01 read from the spec, and the in-process signer is reached through the port only.
//!
//! The table is `conformance/fixtures/signer-port-cases.json`, which the Python contract tests read too. No expected
//! value of `pubkey` is written here: the table owns the cases and the results.

mod common;

use common::signer::*;
use handsal_core::cli::Environment;
use handsal_core::emit;
use handsal_core::json;
use handsal_core::ports::{Command, Raw, SignerTransport, TransportFailure};
use handsal_core::signer_port::{PortError, SignerPort};
use handsal_core::value::JValue;
use std::sync::{Arc, Mutex};

fn repository(path: &str) -> String {
    std::fs::read_to_string(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(path)).unwrap()
}

struct Case {
    id: String,
    command: String,
    exit: i32,
    line: Vec<u8>,
    expect: String,
}

fn cases() -> (Vec<String>, Vec<Case>) {
    let table = json::parse(repository("conformance/fixtures/signer-port-cases.json").as_bytes()).unwrap();
    assert_eq!(table.get("version"), Some(&JValue::Number("1".to_string())));
    let results: Vec<String> = table.get("results").and_then(JValue::list).unwrap().iter().map(|r| r.str().unwrap().to_string()).collect();
    let cases = table.get("cases").and_then(JValue::list).unwrap().iter().map(|case| {
        let text = |key: &str| text_of(case, key).to_string();
        let line = match (case.get("line").and_then(JValue::str), case.get("line_hex").and_then(JValue::str)) {
            (Some(line), None) => line.as_bytes().to_vec(),
            (None, Some(hex)) => (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect(),
            _ => panic!("{}: exactly one of line and line_hex", text("id")),
        };
        let Some(JValue::Number(exit)) = case.get("exit") else { panic!("{}: exit", text("id")) };
        let expect = text("expect");
        assert!(results.contains(&expect), "{}: expect", text("id"));
        Case { id: text("id"), command: text("command"), exit: exit.parse().unwrap(), line, expect }
    });
    let cases: Vec<Case> = cases.collect();
    (results, cases)
}

/// A transport that answers from memory and records what it was asked.
#[derive(Clone)]
struct InMemory {
    answer: Result<Raw, TransportFailure>,
    asked: Arc<Mutex<Vec<(Command, Vec<u8>)>>>,
}

impl InMemory {
    fn of(exit: i32, line: &[u8]) -> InMemory {
        InMemory { answer: Ok(Raw { exit, line: line.to_vec() }), asked: Arc::default() }
    }

    fn port(&self) -> SignerPort {
        SignerPort::new(Box::new(self.clone()))
    }
}

impl SignerTransport for InMemory {
    fn call(&self, command: Command, stdin: &[u8]) -> Result<Raw, TransportFailure> {
        self.asked.lock().unwrap().push((command, stdin.to_vec()));
        self.answer.clone()
    }
}

#[test]
fn every_case_of_the_table_gives_its_typed_result() {
    let (results, cases) = cases();
    for result in &results {
        assert!(cases.iter().any(|c| &c.expect == result), "no case expects {result}");
    }
    let mut wrong = Vec::new();
    for case in &cases {
        assert_eq!(case.command, "pubkey", "{}", case.id);
        let got = match InMemory::of(case.exit, &case.line).port().pubkey() {
            Ok(keys) => {
                let mut line = emit::result_line(&keys.value());
                line.push(b'\n');
                assert_eq!(line, case.line, "{}", case.id);
                "object"
            }
            Err(PortError::Refused("key_unavailable")) => "key_unavailable",
            Err(PortError::Refused(code)) => code,
            Err(PortError::Unavailable) => "signer_unavailable",
        };
        if got != case.expect {
            wrong.push(format!("{}: {got}, not {}", case.id, case.expect));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The commands of SG-01 that every build has: its first sentence, less a command its parenthesis limits.
fn sg01_commands() -> Vec<String> {
    let spec = repository("spec/profile-part3.md");
    let section = spec.split("### SG-01 ").nth(1).unwrap();
    let sentence = section.split("`handsal-sign <command>`: ").nth(1).unwrap().split(". ").next().unwrap();
    let mut names = Vec::new();
    for item in sentence.split(", ") {
        for part in item.split(" and ") {
            let part = part.trim_start_matches("and ");
            if part.contains(" only)") || part.ends_with(" only") {
                continue;
            }
            if let Some(name) = part.split('`').nth(1) {
                names.push(name.to_string());
            }
        }
    }
    names.sort();
    names
}

#[test]
fn the_command_list_is_the_sg_01_list() {
    let wanted = sg01_commands();
    assert!(wanted.len() >= 7 && wanted.iter().any(|n| n == "sign") && !wanted.iter().any(|n| n == "pin-read"), "{wanted:?}");
    let mut have: Vec<String> = Command::ALL.iter().map(|c| c.name().to_string()).collect();
    have.sort();
    assert_eq!(have, wanted);
}

/// One call per command: which command reaches the transport, and with what input.
#[test]
fn each_method_asks_for_its_command_with_the_bytes_it_was_given() {
    let transport = InMemory::of(5, b"{\"error\":\"internal\"}\n");
    let port = transport.port();
    let _ = (port.version(), port.keygen(b"a"), port.pubkey(), port.emit(b"b"), port.render(b"c"), port.sign(b"d"), port.agree(b"e"));
    let asked = transport.asked.lock().unwrap().clone();
    let want: Vec<(Command, Vec<u8>)> = Command::ALL.into_iter().zip(["", "a", "", "b", "c", "d", "e"]).map(|(c, i)| (c, i.into())).collect();
    assert_eq!(asked, want);
}

const HASH: &str = "uEiAD7_QeI6Cy0ShZEGyry70O1Zeh4oIrsEUTnVvg1ypSpQ";
const B64U32: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

fn line_of(value: &JValue) -> Vec<u8> {
    let mut line = emit::result_line(value);
    line.push(b'\n');
    line
}

/// The closed object of every other command: the good one, one member more, one less, and a member of the wrong form.
#[test]
fn the_answer_of_every_command_is_its_closed_object() {
    type Ask = fn(&SignerPort) -> Result<(), PortError>;
    let profiles = JValue::Array(vec![js(HASH)]);
    let table: [(Ask, JValue, &str); 5] = [
        (|p| p.version().map(drop), obj([("class", js(CLASS)), ("impl", js("x")), ("profiles", profiles), ("spec", js(HASH))]), "spec"),
        (|p| p.emit(b"").map(drop), obj([("payload_hex", js("7b7d"))]), "payload_hex"),
        (|p| p.render(b"").map(drop), obj([("first_line", js("APPROVE")), ("text", js("APPROVE\nsecond \u{00e9}\n"))]), "text"),
        (|p| p.sign(b"").map(drop), obj([("jws", js("e30.e30.AA")), ("receipt_id", js(HASH))]), "receipt_id"),
        (|p| p.agree(b"").map(drop), obj([("key", js(B64U32))]), "key"),
    ];
    for (ask, good, member) in table {
        assert_eq!(ask(&InMemory::of(0, &line_of(&good)).port()), Ok(()), "{member}");
        for bad in [with(&good, "more", Some(js("1"))), with(&good, member, None), with(&good, member, Some(JValue::Null))] {
            assert_eq!(ask(&InMemory::of(0, &line_of(&bad)).port()), Err(PortError::Unavailable), "{bad:?}");
        }
        // the same object without its LF, twice, or with a refusal's exit code is no answer
        let line = line_of(&good);
        for (exit, bytes) in [(0, line[..line.len() - 1].to_vec()), (0, line.repeat(2)), (2, line.clone())] {
            assert_eq!(ask(&InMemory::of(exit, &bytes).port()), Err(PortError::Unavailable), "{member} {exit}");
        }
    }
}

/// An SG-08 code whose exit code matches is a refusal with that code; a mismatch is no answer (CF-20).
#[test]
fn a_refusal_needs_the_exit_code_of_its_code() {
    let codes = [
        (1, "user_cancel"),
        (2, "schema_refused"),
        (2, "profile_not_current"),
        (3, "key_unavailable"),
        (4, "prompt_refused"),
        (4, "biometric_unavailable"),
        (4, "no_display"),
        (5, "internal"),
    ];
    for (exit, code) in codes {
        let line = format!("{}\n", error_line(code));
        assert_eq!(InMemory::of(exit, line.as_bytes()).port().sign(b""), Err(PortError::Refused(code)));
        for other in (0..=6).filter(|other| *other != exit) {
            assert_eq!(InMemory::of(other, line.as_bytes()).port().sign(b""), Err(PortError::Unavailable), "{code} {other}");
        }
    }
    let unknown = InMemory::of(2, b"{\"error\":\"made_up\"}\n");
    assert_eq!(unknown.port().sign(b""), Err(PortError::Unavailable));
}

#[test]
fn a_transport_that_cannot_move_the_bytes_is_signer_unavailable() {
    let failing = InMemory { answer: Err(TransportFailure), asked: Arc::default() };
    assert_eq!(failing.port().pubkey().map(drop), Err(PortError::Unavailable));
}

// MARK: the in-process signer

#[test]
fn the_port_over_the_in_process_signer_keygens_signs_and_agrees() {
    let rig = Rig::unbound(CLASS);
    let port = SignerPort::in_process(rig.environment());
    assert_eq!(port.pubkey().map(drop), Err(PortError::Refused("key_unavailable")));
    let made = port.keygen(&line_of(&keygen_input("laptop", "alice"))).unwrap();
    assert_eq!(made.kid, rig.material().kid());
    assert_eq!((made.sign, made.agree), (rig.material().sign, rig.material().agree));
    assert_eq!(port.pubkey().unwrap(), made);
    assert_eq!(port.version().unwrap().spec, rig.profiles.current().production);
    let rendered = port.render(&line_of(&verdict_input())).unwrap();
    let signed = port.sign(&line_of(&verdict_input())).unwrap();
    assert!(handsal_core::encoding::is_hashstr(&signed.receipt_id));
    assert_eq!(rig.backend.state().prompts, [rendered.first_line]);
    let peer = made.value().get("agree").unwrap().clone();
    assert!(port.agree(&line_of(&obj([("context", js("mail/v1")), ("peer", peer)]))).is_ok());
    assert_eq!(port.sign(b"{}\n").map(drop), Err(PortError::Refused("schema_refused")));
}

#[test]
fn a_build_with_no_key_backend_answers_through_the_port_as_the_binary_does() {
    let port = SignerPort::in_process(Environment::unbound());
    assert_eq!(port.version().map(drop), Err(PortError::Refused("internal")));
    assert_eq!(port.sign(b"{}\n").map(drop), Err(PortError::Refused("internal")));
    // pubkey has one refusal of its own, so any other is an unavailable signer (the shared table)
    assert_eq!(port.pubkey().map(drop), Err(PortError::Unavailable));
}

// MARK: the surface

fn source(path: &str) -> String {
    repository(&format!("signer/windows/{path}"))
}

/// No command takes bytes to sign, the adapter cannot be built or called from outside the core, and the port hands
/// out no line.
#[test]
fn an_answer_leaves_the_core_only_through_the_port() {
    let adapter = source("core/inprocess.rs");
    assert!(adapter.contains("pub(crate) struct InProcess"));
    assert!(!adapter.contains("pub struct") && !adapter.contains("pub fn"));
    let port = source("core/signer_port.rs");
    for line in port.lines().filter(|l| l.trim_start().starts_with("pub fn")) {
        assert!(!line.contains("-> Raw") && !line.contains("Vec<u8>"), "{line}");
    }
    assert!(port.contains("    transport: Box<dyn SignerTransport>,"));
}
