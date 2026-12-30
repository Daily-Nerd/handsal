//! What a library that embeds the signer asks of the core before it builds an environment or reads a platform's
//! answer. The class ids and the codes are read from the registry and the spec, never listed here.

use handsal_core::cli::{self, Environment};
use handsal_core::json;
use handsal_core::value::{JValue, Refusal};

fn repository(path: &str) -> String {
    std::fs::read_to_string(std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..").join(path)).unwrap()
}

fn classes(member: &str) -> Vec<String> {
    let registry = json::parse_embedded(repository("spec/registry.json").as_bytes()).unwrap();
    let list = registry.get(member).and_then(JValue::list).unwrap();
    list.iter().map(|class| class.get("id").and_then(JValue::str).unwrap().to_string()).collect()
}

#[test]
fn a_class_is_registered_when_the_registry_lists_it_for_production() {
    for class in classes("key_classes") {
        assert!(cli::is_registered(&class), "{class}");
    }
    // a fixture-only class is no production class, so no signer may be built with it
    for class in classes("fixture_only") {
        assert!(!cli::is_registered(&class), "{class}");
    }
    assert!(!cli::is_registered("no-such-class") && !cli::is_registered(""));
}

/// The environment refuses the same classes `is_registered` does: one owner of the answer.
#[test]
fn an_unregistered_class_still_stops_the_environment() {
    let built = std::panic::catch_unwind(|| Environment::unbound().with_key_class("no-such-class"));
    assert!(built.is_err());
}

#[test]
fn a_refusal_code_gives_the_exit_code_of_the_spec() {
    let spec = repository("spec/profile-part3.md");
    let section = spec.split("### SG-08 Exit codes").nth(1).unwrap().split("There is no partial output").next().unwrap();
    let mut seen = 0;
    for bullet in section.lines().filter(|line| line.starts_with("- ")) {
        let (exit, codes) = bullet[2..].split_once(' ').unwrap();
        // the codes of a bullet are its backticked words outside the parentheses
        let outside = codes.split('(').map(|part| part.split_once(')').map_or(part, |(_, rest)| rest)).collect::<Vec<_>>().concat();
        for code in outside.split('`').skip(1).step_by(2) {
            assert_eq!(cli::sg08(code).map(|(code, exit)| (code.to_string(), exit)), Some((code.to_string(), exit.parse().unwrap())), "{code}");
            assert_eq!(cli::outcome_for(Refusal::new(cli::sg08(code).unwrap().0)).exit.to_string(), exit);
            seen += 1;
        }
    }
    assert!(seen >= 15, "{seen} codes read from SG-08");
    assert_eq!(cli::sg08("no_such_code"), None);
}
