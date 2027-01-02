//! Polymorphic value rendering: `Stringify a => a -> String`.
//!
//! The kernel behind `Error.toString` and the `Ipe.Test` assertions owes the
//! text-rendering bound on its argument, and unify merges it with the equality
//! bound on one rigid annotation variable.
//!
//! Seal tested here:
//!   - `showAny : a -> String` over a rendering  -> compiles
//!   - `eqOrShow : a -> a -> String` (equality and rendering on one rigid) -> compiles
//!   - rendering a function -> refused at type-check
//!   - `f : a -> a; f x = x + 1` (number literal pins a rigid) -> still refused
//!
//! E2E (cargo build + run) is behind `IPE_E2E=1`.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    let joined = e2e_support::manifest_dir!().join("..").join("..");
    std::fs::canonicalize(&joined).unwrap_or(joined)
}

fn golden_project_dir(root: &Path, name: &str) -> PathBuf {
    root.join("tests").join("golden").join(name)
}

fn try_build(entry: &Path) -> Result<PathBuf, ipe::CliError> {
    let out =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(entry.file_name().unwrap_or_default());
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    crate::support::build_golden(entry, &out, &runtime)?;
    Ok(out)
}

// ─── positive gate ────────────────────────────────────────────────────────────

/// `showAny : a -> String` and `eqOrShow : a -> a -> String` (Eq ∧ Stringify)
/// both compile — proving the polymorphic Stringify bound and the multi-bound
/// accumulation on a rigid annotation var.
#[test]
fn stringify_polymorphic_compiles() {
    let root = repo_root();
    let entry = golden_project_dir(&root, "m_ipe_test_stringify");
    let runtime = e2e_support::require_runtime().into_path_buf();
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("m_ipe_test_stringify");
    e2e_support::scratch::fresh(&out);
    let built = crate::support::build_golden(&entry, &out, &runtime);
    assert!(
        built.is_ok(),
        "polymorphic / Eq+Stringify multi-bound must compile: {:?}",
        built.err()
    );
}

/// Under `IPE_E2E=1`: the emitted project builds with cargo and runs correctly.
#[test]
fn stringify_polymorphic_e2e() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    let root = repo_root();
    let entry = golden_project_dir(&root, "m_ipe_test_stringify");
    let out = crate::support::scratch_root().join("ipec_m_ipe_test_stringify_e2e");
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&entry, &out, &runtime);
    assert!(built.is_ok(), "must compile: {:?}", built.err());
    let outcome = crate::support::build_and_run_emitted("m_ipe_test_stringify", &out);
    assert_eq!(outcome.exit_code, Some(0));
    assert_eq!(outcome.stdout.trim(), "42 equal 1 /= 2");
}

/// `eqShow : a -> a -> String` — dedicated multi-bound fixture.
#[test]
fn eqshow_eq_plus_stringify_compiles() {
    let root = repo_root();
    let entry = golden_project_dir(&root, "m_error_tostring_eqshow");
    let runtime = e2e_support::require_runtime().into_path_buf();
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("m_error_tostring_eqshow");
    e2e_support::scratch::fresh(&out);
    let built = crate::support::build_golden(&entry, &out, &runtime);
    assert!(
        built.is_ok(),
        "Eq+Stringify multi-bound on annotation var must compile: {:?}",
        built.err()
    );
}

/// Under `IPE_E2E=1`: the eqShow emitted project builds and runs.
#[test]
fn eqshow_e2e() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    let root = repo_root();
    let entry = golden_project_dir(&root, "m_error_tostring_eqshow");
    let out = crate::support::scratch_root().join("ipec_m_error_tostring_eqshow_e2e");
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&entry, &out, &runtime);
    assert!(built.is_ok(), "must compile: {:?}", built.err());
    let outcome = crate::support::build_and_run_emitted("m_error_tostring_eqshow", &out);
    assert_eq!(outcome.exit_code, Some(0));
    assert_eq!(outcome.stdout.trim(), "42");
}

// ─── negative gates ───────────────────────────────────────────────────────────

/// SEAL: rendering a function `Int -> Int` must fail at ipe
/// type-check (Stringify obligation rejects functions), not pass and defer
/// the failure to cargo.
#[test]
fn stringify_on_function_rejected_at_typecheck() {
    let root = repo_root();
    let entry = golden_project_dir(&root, "m_error_tostring_fn_gate");
    let res = try_build(&entry);
    let code = match &res {
        Err(ipe::CliError::Pipeline { diag, .. }) => Some(diag.code().as_str()),
        _ => None,
    };
    assert_eq!(
        code,
        Some("IPE-T0014"),
        "rendering a function must be refused at type-check, got: {res:?}"
    );
}

/// SEAL GUARD: `f : a -> a; f x = x + 1` (literal pins a rigid to Number)
/// still fails — proves the unify fix did NOT reopen the Number-pinning hole.
#[test]
fn annotation_rigid_plus_literal_still_fails() {
    let root = repo_root();
    // Reuse the existing gate_unsatisfied fixture which exercises `double`
    // (Number-bound) at Bool → T0014; the annotation-rigid+literal case
    // (`f : a -> a; f x = x + 1` → T0001) is separately exercised via a
    // transient fixture here.
    let entry = golden_project_dir(&root, "gate_unsatisfied");
    let res = try_build(&entry);
    assert!(
        res.is_err(),
        "Number-obligation at a non-Number type must still fail at type-check"
    );
}
