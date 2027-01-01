//! `Ipe.Json.Decode.keyValuePairs`, `dict`, `maybe` and `map5`, with the
//! `Ipe.Config` names of the same kernels: document order for pairs, sorted
//! traversal for a `Dict`, and refusal of a repeated key or a non-object.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let joined = e2e_support::manifest_dir!().join("..").join("..");
    std::fs::canonicalize(&joined).unwrap_or(joined)
}

fn golden_dir(root: &Path) -> PathBuf {
    root.join("tests")
        .join("golden")
        .join("json_decode_object_keys")
}

/// A program using only `Config` combinators builds the `Json.Decode` kernels and links no TOML/YAML parser.
#[test]
fn json_decode_object_keys_links_no_config_parsers() {
    let root = repo_root();
    let golden = golden_dir(&root);
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("json_decode_object_keys_ipec_out");
    e2e_support::scratch::fresh(&out);

    let runtime = e2e_support::require_runtime().into_path_buf();

    let built = crate::support::build_golden(&golden, &out, &runtime);
    assert!(
        built.is_ok(),
        "ipe dev build must accept the object decoders: {:?}",
        built.err()
    );

    let manifest =
        std::fs::read_to_string(out.join("Cargo.toml")).expect("emitted Cargo.toml must exist");
    assert!(
        !manifest.contains("\"config\"") && !manifest.contains("serde_yaml"),
        "a `Config` combinator must not pull the `config` runtime surface:\n{manifest}"
    );
}

/// The emitted project compiles and prints one result per probe. Gated on `IPE_E2E`.
#[test]
fn json_decode_object_keys_cargo_builds_and_runs() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }

    let root = repo_root();
    let golden = golden_dir(&root);
    let out = crate::support::scratch_root().join("ipec_json_decode_object_keys_e2e");
    e2e_support::scratch::fresh(&out);

    let runtime = e2e_support::require_runtime().into_path_buf();

    let built = crate::support::build_golden(&golden, &out, &runtime);
    assert!(
        built.is_ok(),
        "ipe dev build must succeed for json_decode_object_keys: {:?}",
        built.err()
    );

    let outcome = crate::support::build_and_run_emitted("json_decode_object_keys", &out);
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "json_decode_object_keys binary must exit 0; got {:?} (stdout: {:?})",
        outcome.exit_code,
        outcome.stdout
    );
    assert!(
        outcome
            .stdout
            .contains("b,a,10,2 | 10,2,a,b | b,a,10,2 | refused | refused | 15 | nothing"),
        "object decoders must keep document order, sort a `Dict` and refuse a repeated key; got: {:?}",
        outcome.stdout
    );
}
