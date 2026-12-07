//! SEAL: a `comparable` function used at `String` is accepted and builds.
//!
//! `larger : comparable -> comparable -> comparable` is used at `String` and at
//! `Int`. The type gate admits `String` under `comparable` at a generic's use as
//! at a concrete pin, so the emitted ordering bound must not demand `Copy`,
//! which `String` lacks: the clause carries `PartialOrd + Clone`.
//!
//! The emit gate asserts the bound on the emitted signature; under `IPE_E2E=1`
//! the program is built, run, and its stdout matched against `expected.txt`.

use std::path::{Path, PathBuf};

const GOLDEN: &str = "comparable_string_generic";

fn fixture_dir(root: &Path) -> PathBuf {
    root.join("tests").join("golden").join(GOLDEN)
}

/// Emit gate: the ordering generic carries `PartialOrd + Clone` and no `Copy`.
#[test]
fn comparable_string_generic_bound_has_no_copy() {
    let root = crate::support::repo_root();
    let golden_dir = fixture_dir(&root);
    let out = crate::support::scratch_root().join(format!("ipec_{GOLDEN}_emit"));
    e2e_support::scratch::fresh(&out);

    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&golden_dir, &out, &runtime);
    assert!(
        built.is_ok(),
        "{GOLDEN}: ipe dev build must accept a `comparable` function used at \
         `String`, got: {built:?}"
    );

    let emitted = crate::support::read_all_emitted_src(&out);
    let signature = crate::support::emitted_signature(&emitted, "larger");
    assert!(
        signature
            .as_deref()
            .is_some_and(|text| text.contains("PartialOrd") && text.contains("Clone")),
        "{GOLDEN}: `larger`'s clause must carry `PartialOrd + Clone`, got: {signature:?}"
    );
    assert!(
        signature
            .as_deref()
            .is_some_and(|text| !text.contains("Copy")),
        "{GOLDEN}: `larger`'s clause must not carry `Copy`, got: {signature:?}"
    );
}

/// THE SEAL: under `IPE_E2E=1` the emitted crate must build and print each
/// larger value.
#[test]
fn comparable_string_generic_seal_runs() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }

    let root = crate::support::repo_root();
    let dir = fixture_dir(&root);
    let out = crate::support::scratch_root().join(format!("ipec_{GOLDEN}_e2e"));
    e2e_support::scratch::fresh(&out);

    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&dir, &out, &runtime);
    assert!(
        built.is_ok(),
        "{GOLDEN}: ipe dev build must accept the program, got: {built:?}"
    );

    let outcome = crate::support::build_and_run_emitted(GOLDEN, &out);
    crate::support::assert_go_parity(GOLDEN, &dir, &outcome.stdout);
    assert_eq!(outcome.exit_code, Some(0), "{GOLDEN}: must exit 0");
}
