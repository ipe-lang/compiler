//! Every FFI example grants exactly the native crossing it makes.
//!
//! `ipe release` refuses a program that imports a `Rust.<Crate>` module unless
//! its `package.ipe` declares `NativeFfi` (IPE-S0003), so an example missing the
//! grant runs under `ipe dev` and fails the moment a reader releases it. A grant
//! with no crossing is the opposite defect: a capability claim nothing exercises.

use ipe::package_manifest::parse_package_manifest;
use ipe_ir::Capability;

use crate::module_names::{repo_root, text_files};

/// Whether a module imports a `Rust.` module.
fn crosses(source: &str) -> bool {
    source
        .lines()
        .any(|line| line.trim_start().starts_with("import Rust."))
}

#[test]
#[allow(clippy::expect_used)] // an unreadable example must fail the scan, never be skipped
fn ffi_examples_grant_exactly_their_native_crossings() {
    let examples = repo_root().join("examples/ffi");
    let mut crossing = 0usize;
    let mut offences = Vec::new();
    for entry in std::fs::read_dir(&examples).expect("read examples/ffi") {
        let dir = entry.expect("read an examples/ffi entry").path();
        let manifest_path = dir.join("package.ipe");
        if !manifest_path.is_file() {
            continue;
        }
        let crossed = text_files(&dir.join("src"))
            .iter()
            .any(|(_, source)| crosses(source));
        let granted = parse_package_manifest(&manifest_path)
            .expect("parse an example's package.ipe")
            .capabilities
            .contains(&Capability::NativeFfi);
        crossing = crossing.saturating_add(usize::from(crossed));
        if crossed != granted {
            offences.push(format!(
                "{}: imports a `Rust.` module: {crossed}, declares `NativeFfi`: {granted}",
                dir.display()
            ));
        }
    }
    assert!(crossing > 0, "the scan found no example crossing into Rust");
    assert!(
        offences.is_empty(),
        "an example's `NativeFfi` grant does not match its imports:\n{}",
        offences.join("\n")
    );
}
