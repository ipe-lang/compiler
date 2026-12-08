//! A record wider than `map8` decodes through a `Config.succeed` pipeline over TOML, YAML and JSON.
//!
//! A `Config` decoder is a `Json.Decode` decoder, so `Json.Decode.Pipeline`'s
//! `required` / `optional` steps feed a ten-field `Config.succeed` constructor
//! one field each. The fixture runs the one decoder on a TOML, a YAML and a
//! JSON document, then on a TOML document missing a required field, which
//! prints the decode error.
//!
//! The load-bearing proof is the SEAL: under `IPE_E2E=1` the emitted crate must
//! `cargo build`, run, and print `expected.txt`.
//!
//! ```text
//! IPE_E2E=1 cargo test -p ipe --test g_fn_pattern golden_config_pipeline_wide
//! ```

use std::path::{Path, PathBuf};

use crate::support::repo_root;

const GOLDEN: &str = "config_pipeline_wide";

fn fixture_dir(root: &Path) -> PathBuf {
    root.join("tests").join("golden").join(GOLDEN)
}

/// The fixture is accepted and re-emits the checked-in `main.rs` byte for byte.
#[test]
fn config_pipeline_wide_emits_byte_identical() {
    let root = repo_root();
    let golden_dir = fixture_dir(&root);
    let out = crate::support::scratch_root().join("ipec_config_pipeline_wide_emit");
    e2e_support::scratch::fresh(&out);

    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&golden_dir, &out, &runtime);
    assert!(
        built.is_ok(),
        "a ten-field `Config.succeed` pipeline must be accepted, got: {built:?}"
    );

    crate::support::assert_emitted_project_matches_golden_dir(&out, &golden_dir);
}

/// THE SEAL: under `IPE_E2E=1` the emitted crate builds, runs, and prints `expected.txt`.
#[test]
fn config_pipeline_wide_builds_and_runs() {
    let root = repo_root();
    let golden_dir = fixture_dir(&root);
    let out = crate::support::scratch_root().join("ipec_config_pipeline_wide_e2e");
    e2e_support::scratch::fresh(&out);

    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&golden_dir, &out, &runtime);
    assert!(built.is_ok(), "{GOLDEN} must be accepted, got: {built:?}");

    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted(GOLDEN, &out);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "the emitted crate must build and exit 0 decoding every document; \
             stdout:\n{}",
            outcome.stdout
        );
        crate::support::assert_go_parity(GOLDEN, &golden_dir, &outcome.stdout);
    }
}
