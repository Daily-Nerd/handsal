//! Each library exports the symbols of its list and no other, so a new way into the signer, a raw signing call
//! above all, cannot appear unnoticed. The lists are `exports/`; the Android build holds its libraries to the
//! same files.

use std::path::{Path, PathBuf};
use std::process::Command;

fn here() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn build(manifest: &Path, package: &str, target: &Path) {
    let status = Command::new(env!("CARGO"))
        .args(["build", "--quiet", "--manifest-path"])
        .arg(manifest)
        .args(["--package", package, "--target-dir"])
        .arg(target)
        .status()
        .unwrap();
    assert!(status.success(), "{package}");
}

fn library(target: &Path, name: &str) -> PathBuf {
    target.join("debug").join(format!("{}{name}{}", std::env::consts::DLL_PREFIX, std::env::consts::DLL_SUFFIX))
}

/// The symbols the dynamic linker can find in `library`.
fn exported(library: &Path) -> Vec<String> {
    let mac = cfg!(target_os = "macos");
    let args: &[&str] = if mac { &["-gU"] } else { &["-D", "--defined-only"] };
    let out = Command::new("nm").args(args).arg(library).output().unwrap();
    assert!(out.status.success(), "nm {}", library.display());
    let mut names: Vec<String> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .filter_map(|line| line.split_whitespace().last())
        // Mach-O names carry a leading underscore
        .map(|name| name.strip_prefix('_').filter(|_| mac).unwrap_or(name).to_string())
        .collect();
    names.sort();
    names
}

fn listed(variant: &str) -> Vec<String> {
    let text = std::fs::read_to_string(here().join("exports").join(format!("{variant}.txt"))).unwrap();
    text.lines().map(str::to_string).collect()
}

/// Each builder has a directory of its own under this crate's target. The planted library has the file name of the
/// shipped one: in one directory, either test could read what the other built.
fn target(of: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(of)
}

#[test]
fn each_library_exports_its_list_and_nothing_else() {
    for (variant, name) in [("shipped", "handsal_ffi"), ("devicetest", "handsal_ffi_devicetest")] {
        build(&here().join("Cargo.toml"), &format!("handsal-ffi-{variant}"), &target("exports"));
        assert_eq!(exported(&library(&target("exports"), name)), listed(variant), "{variant}");
    }
}

/// The negative control: the shipped library with one raw signing export added is not its list.
#[test]
fn an_added_raw_signing_export_is_seen() {
    let planted = Path::new(env!("CARGO_TARGET_TMPDIR")).join("planted");
    std::fs::create_dir_all(planted.join("src")).unwrap();
    let manifest = format!(
        "[package]\nname = \"planted\"\nversion = \"0.0.0\"\nedition = \"2021\"\n[workspace]\n\
         [lib]\nname = \"handsal_ffi\"\ncrate-type = [\"cdylib\"]\n[dependencies]\nhandsal-ffi = {{ path = {:?} }}\n",
        here()
    );
    std::fs::write(planted.join("Cargo.toml"), manifest).unwrap();
    let shipped = std::fs::read_to_string(here().join("shipped/src/lib.rs")).unwrap();
    let raw = "#[no_mangle]\npub extern \"C\" fn handsal_sign_raw() {}\n";
    std::fs::write(planted.join("src/lib.rs"), format!("{shipped}{raw}")).unwrap();
    build(&planted.join("Cargo.toml"), "planted", &target("planted-exports"));
    let found = exported(&library(&target("planted-exports"), "handsal_ffi"));
    assert_ne!(found, listed("shipped"));
    assert!(found.contains(&"handsal_sign_raw".to_string()), "{found:?}");
}
