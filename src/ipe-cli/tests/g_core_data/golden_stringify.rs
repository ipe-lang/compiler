//! The interpolable obligation of `{{expr}}` interpolation (the internal
//! `Interpolate : a -> String` renderer) and `Log.*With` attributes.
//!
//! The argument must be one of the closed scalar set `String` / `Int` /
//! `Float` / `Bool` / `Char`, lowered to the runtime's sealed `IpeInterpolate`.
//! A record, custom type or function is refused AT TYPE-CHECK (IPE-T0014,
//! fail-closed), never emitting an `interpolate_to_string::<T>` that `cargo`
//! would reject.
//!
//! Positive case is `IPE_E2E`-gated (build + run). The negative cases are pure
//! ipe compiles (no cargo), so they always run.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let joined = e2e_support::manifest_dir!().join("..").join("..");
    std::fs::canonicalize(&joined).unwrap_or(joined)
}

fn golden_dir(root: &Path, name: &str) -> PathBuf {
    root.join("tests").join("golden").join(name)
}

fn compile_golden(name: &str) -> PathBuf {
    let root = repo_root();
    let golden = golden_dir(&root, name);
    let out = crate::support::scratch_root().join(format!("ipec_{name}_e2e"));
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&golden, &out, &runtime);
    assert!(built.is_ok(), "build failed for {name}: {:?}", built.err());
    out
}

/// Interpolating scalars compiles + runs (`Bool` renders lowercase, the
/// `String.fromBool` form).
#[test]
fn tostring_scalars_run() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    let dir = compile_golden("m_tostring");
    let out = crate::support::build_and_run_emitted("m_tostring", &dir);
    assert_eq!(out.exit_code, Some(0), "got {:?}", out.exit_code);
    assert_eq!(out.stdout.trim(), "42 true 3");
}

/// Interpolating a RECORD and a custom type is refused at ipe check types with
/// IPE-T0014 — never an ipe-accept followed by a `cargo` E0277, and never a
/// `Debug` rendering of the composite. A pure compile — no `IPE_E2E` needed.
#[test]
fn tostring_record_and_adt_are_refused() {
    let root = repo_root();
    let golden = golden_dir(&root, "m_tostring_composite");
    let out = crate::support::scratch_root().join("ipec_m_tostring_composite_refused");
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let code = match crate::support::build_golden(&golden, &out, &runtime) {
        Err(ipe::CliError::Pipeline { diag, .. }) => Some(diag.code()),
        _ => None,
    };
    assert_eq!(
        code,
        Some(ipe_diagnostics::IPE_T0014),
        "interpolating a record / custom type must be refused as not interpolable"
    );
}

/// `Log.infoWith : String -> List a -> Task Error ()` with scalar attrs
/// compiles (the interpolable obligation on the list element) — a pure ipe
/// compile.
#[test]
fn log_info_with_scalar_attrs_compiles() {
    let root = repo_root();
    let golden = golden_dir(&root, "m_log_with");
    let out = crate::support::scratch_root().join("ipec_m_log_with_e2e");
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&golden, &out, &runtime);
    assert!(
        built.is_ok(),
        "Log.infoWith with String attrs must compile: {:?}",
        built.err()
    );
}

/// SEAL-PRESERVING negative gate: interpolating a FUNCTION is rejected at ipe
/// type-check (a function is outside the interpolable scalar set), NOT deferred to
/// a cargo failure. A pure compile — no `IPE_E2E` needed.
#[test]
fn tostring_on_function_is_rejected_at_typecheck() {
    let root = repo_root();
    let golden = golden_dir(&root, "m_tostring_fn_rejected");
    let out = crate::support::scratch_root().join("ipec_m_tostring_fn_rejected_e2e");
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&golden, &out, &runtime);
    assert!(
        built.is_err(),
        "interpolating a function MUST fail at ipec type-check (interpolable obligation), \
         not exit 0 and defer to cargo",
    );
}

/// Builds `debug_log_probe_matrix` under `intent` into a fresh scratch dir.
fn build_debug_log_probe(
    intent: ipe_backend_rust::BuildIntent,
    label: &str,
) -> (PathBuf, Result<(), ipe::CliError>) {
    let golden = golden_dir(&repo_root(), "debug_log_probe_matrix");
    let out = crate::support::scratch_root().join(format!("ipec_debug_log_probe_{label}"));
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let options = ipe::BuildOptions {
        intent,
        ..ipe::BuildOptions::default()
    };
    let built = ipe::build_golden_dir(&golden, &out, &runtime, &options);
    (out, built)
}

/// `Debug.log` over `Char`, `Set`, `Bytes`, `Task`, `Regex`, the server
/// `Request` and the verified `Auth.Principal` is accepted by a development
/// build, and under `IPE_E2E` the emitted crate builds (the SEAL).
#[test]
fn debug_log_accepts_every_probe_leaf_and_builds() {
    let (out, built) = build_debug_log_probe(ipe_backend_rust::BuildIntent::Development, "dev");
    assert!(
        built.is_ok(),
        "Debug.log over every probe leaf must compile in a development build: {:?}",
        built.err()
    );
    crate::support::assert_seal_builds("debug_log_probe_matrix", &out);
}

/// Control: the same fixture under the release posture is refused with
/// IPE-L0140, so the development acceptance is reached through `Debug.log`.
#[test]
fn debug_log_probe_matrix_is_refused_in_release() {
    let (_, built) = build_debug_log_probe(ipe_backend_rust::BuildIntent::Release, "release");
    let code = match built {
        Err(ipe::CliError::Pipeline { diag, .. }) => Some(diag.code().as_str()),
        _ => None,
    };
    assert_eq!(
        code,
        Some("IPE-L0140"),
        "a release build must refuse Debug.log"
    );
}
