//! GP-22, I6: host rules belong to the release. The code that applies them (the process plumbing of both executables, the
//! executables themselves, and any core module that is a pin probe, a pin writer, a store location, a helper or a display)
//! never asks which edition a document or a pin names, so it reads no profile: it names no profile, edition, registry,
//! policy, genesis or `spec`. The guard reads the source of those files. The set is derived, not listed: the process
//! plumbing, every file under `src/`, and every core module whose name has a host shape, so a new probe module is scanned
//! without an edit here. The Python guard (`test_profile_guard.py`) holds the same rule for the checker.

use std::fs;
use std::path::{Path, PathBuf};

/// A core module with one of these name starts is host code.
const HOST_SHAPES: [&str; 8] = ["probe", "pin_", "store", "helper", "display", "host", "tagged", "signer_transport"];
/// A word that an identifier or a string of host code may not contain.
const FORBIDDEN: [&str; 6] = ["profile", "edition", "registry", "policy", "genesis", "fixture"];

fn manifest() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Source with its `//` comments cut: a comment may explain the rule it obeys. Two slashes inside a string or a raw
/// string are text and cut nothing. A block comment is left in, which can only make the guard stricter.
fn code_of(source: &str) -> String {
    let chars: Vec<char> = source.chars().collect();
    let mut out = String::new();
    let mut i = 0;
    while i < chars.len() {
        let end = match chars[i] {
            '/' if chars.get(i + 1) == Some(&'/') => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                continue;
            }
            '"' => string_end(&chars, i),
            // a quoted double quote opens no string
            '\'' if chars.get(i + 1) == Some(&'"') && chars.get(i + 2) == Some(&'\'') => i + 3,
            _ => i + 1,
        };
        out.extend(&chars[i..end]);
        i = end;
    }
    out
}

/// The index after the string literal whose opening quote is at `open`.
fn string_end(chars: &[char], open: usize) -> usize {
    let hashes = chars[..open].iter().rev().take_while(|&&c| c == '#').count();
    let raw = open > hashes && chars[open - hashes - 1] == 'r';
    let mut i = open + 1;
    while i < chars.len() {
        if !raw && chars[i] == '\\' {
            i += 2;
        } else if chars[i] == '"' && (!raw || chars[i + 1..].iter().take(hashes).filter(|&&c| c == '#').count() == hashes) {
            return i + 1;
        } else {
            i += 1;
        }
    }
    chars.len()
}

/// The identifiers and words of `source`, lowercase.
fn words(source: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut current = String::new();
    for ch in code_of(source).chars().chain(std::iter::once(' ')) {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            current.push(ch.to_ascii_lowercase());
        } else if !current.is_empty() {
            found.push(std::mem::take(&mut current));
        }
    }
    found
}

/// What `source`, the text of a host file, names that GP-22 I6 forbids: each word once.
fn violations(source: &str) -> Vec<String> {
    let mut found: Vec<String> = Vec::new();
    for word in words(source) {
        let bad = word == "spec" || FORBIDDEN.iter().any(|part| word.contains(part));
        if bad && !found.contains(&word) {
            found.push(word);
        }
    }
    found
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()).collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().map_or(false, |e| e == "rs") {
            out.push(path);
        }
    }
}

/// The host files of this crate: the process plumbing, the executables and the core modules of a host shape.
fn host_files() -> Vec<PathBuf> {
    let root = manifest();
    let mut files = vec![root.join("core").join("process.rs")];
    rust_files(&root.join("src"), &mut files);
    let mut core = Vec::new();
    rust_files(&root.join("core"), &mut core);
    for path in core {
        let name = path.file_name().unwrap().to_str().unwrap().to_string();
        if HOST_SHAPES.iter().any(|shape| name.starts_with(shape)) && !files.contains(&path) {
            files.push(path);
        }
    }
    files
}

#[test]
fn the_guard_sees_what_it_forbids() {
    let planted: [(&str, &str); 8] = [
        ("use crate::profiles::Profiles;\n", "profiles"),
        ("let p = Profiles::standard();\n", "profiles"),
        ("use crate::registry;\n", "registry"),
        ("let edition = current();\n", "edition"),
        ("let ok = pin.spec == x;\n", "spec"),
        ("let key = \"profile\";\n", "profile"),
        ("use crate::policy::bounds;\n", "policy"),
        ("fn read(fixture: bool) {}\n", "fixture"),
    ];
    for (source, word) in planted {
        assert!(violations(source).iter().any(|found| found == word || found.contains(word)), "{source}");
    }
    // two slashes inside a string open no comment, whatever follows them
    for source in [
        "let u = \"http://x\"; let p = profile;\n",
        "let u = \"a\\\"//b\"; let p = profile;\n",
        "let u = r\"C:\\\"; let v = \"//\"; let p = profile;\n",
        "let u = r#\"a\"//b\"#; let p = profile;\n",
        "let q = '\"'; let u = \"//\"; let p = profile;\n",
    ] {
        assert!(violations(source).iter().any(|found| found == "profile"), "{source}");
    }
    assert!(violations("let u = \"x\"; // the profile is not read here\n").is_empty());
    // a comment may name what the code does not touch
    assert!(violations("// the profile is not read here\nlet x = 1;\n").is_empty());
    assert!(violations("use std::io::Read;\nfn move_bytes(line: &[u8]) {}\n").is_empty());
}

#[test]
fn the_host_set_has_the_process_plumbing_and_every_executable() {
    let names: Vec<String> = host_files().iter().map(|p| p.strip_prefix(manifest()).unwrap().to_string_lossy().replace('\\', "/")).collect();
    for needed in ["core/process.rs", "src/main.rs", "src/bin/handsal-sign-conformance.rs"] {
        assert!(names.iter().any(|n| n == needed), "{needed} is host code and must be scanned: {names:?}");
    }
}

#[test]
fn no_host_file_reads_a_profile() {
    for path in host_files() {
        let source = fs::read_to_string(&path).unwrap();
        assert_eq!(violations(&source), Vec::<String>::new(), "{}", path.display());
    }
}
