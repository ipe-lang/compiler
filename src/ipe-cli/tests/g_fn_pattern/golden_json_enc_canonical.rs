//! `Ipe.Json.Encode.canonical` writes RFC 8785 text and refuses an `Int`
//! beyond `2^53`.

/// The emitted project compiles and prints one result per probe. Gated on `IPE_E2E`.
#[test]
fn json_enc_canonical_cargo_builds_and_runs() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }

    let joined = e2e_support::manifest_dir!().join("..").join("..");
    let root = std::fs::canonicalize(&joined).unwrap_or(joined);
    let golden = root.join("tests").join("golden").join("json_enc_canonical");
    let out = crate::support::scratch_root().join("ipec_json_enc_canonical_e2e");
    e2e_support::scratch::fresh(&out);

    let runtime = e2e_support::require_runtime().into_path_buf();

    let built = crate::support::build_golden(&golden, &out, &runtime);
    assert!(
        built.is_ok(),
        "ipe dev build must succeed for json_enc_canonical: {:?}",
        built.err()
    );

    let outcome = crate::support::build_and_run_emitted("json_enc_canonical", &out);
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "json_enc_canonical binary must exit 0; got {:?} (stdout: {:?})",
        outcome.exit_code,
        outcome.stdout
    );
    assert!(
        outcome
            .stdout
            .contains(r#"{"a":"x&y","b":1} | 2.5 | refused"#),
        "`canonical` must sort keys, keep `&` raw and refuse an inexact `Int`; got: {:?}",
        outcome.stdout
    );
}
