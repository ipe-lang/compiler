//! `ipe check all` — the one-command project gate.
//!
//! Runs the stages — format, types, lint, docs, build, test — stopping at the
//! first failure. Each stage composes the code path its own command uses, so
//! these tests assert the *composition and reporting*: an unformatted project
//! stops at the format stage, a type-erroring but well-formatted project passes
//! format then stops at the types stage, and a clean project clears every stage
//! (the full pass, which builds and runs tests, is gated on `IPE_E2E=1` so the
//! default `cargo nextest` stays fast and offline). Without `--fix` no stage
//! writes a project file.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

mod support;

type TestResult = Result<(), Box<dyn Error>>;

/// Absolute path to a fixture under this crate's `tests/fixtures/verify`.
fn fixture(name: &str) -> PathBuf {
    support::manifest_dir()
        .join("tests/fixtures/verify")
        .join(name)
}

/// The manifest of every project these tests lay out.
const PACKAGE_IPE: &str = "module Package exposing (package)\n\nimport Ipe.Package exposing (..)\n\n\n\
                           package : Package\npackage =\n    { name = \"verifyproj\" }\n";

/// Lay out the project `dir`: its `package.ipe` and the clean `src/Main.ipe`.
fn write_project(dir: &Path) -> Result<(), Box<dyn Error>> {
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("package.ipe"), PACKAGE_IPE)?;
    std::fs::copy(fixture("clean.ipe"), dir.join("src").join("Main.ipe"))?;
    Ok(())
}

/// Run the built `ipe` binary and capture `(success, stdout, stderr)`.
fn run_ipe(args: &[&str]) -> Result<(bool, String, String), Box<dyn Error>> {
    let out = Command::new(support::ipe_bin()).args(args).output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// Outside a project, every command that needs one refuses with the one
/// missing-manifest error, never as a failed stage.
#[test]
fn outside_a_project_no_stage_is_narrated() -> TestResult {
    let dir =
        crate::support::scratch_root().join(format!("ipe_check_all_empty_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    std::fs::create_dir_all(&dir)?;
    for args in [
        &["check", "all"] as &[&str],
        &["test"],
        &["clean"],
        &["add", "example"],
        &["remove", "example"],
    ] {
        let command = args.join(" ");
        let out = Command::new(support::ipe_bin())
            .args(args)
            .current_dir(&dir)
            .output()?;
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success(), "`ipe {command}` must fail");
        assert!(stderr.contains("IPE-E0004"), "`ipe {command}`: {stderr}");
        assert!(
            !stdout.contains("stage 1/6") && !stdout.contains("Running tests"),
            "`ipe {command}` narrated a stage: {stdout}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

/// An unformatted project stops at the very first stage: `check all` reports the
/// format failure and exits non-zero, never reaches the types stage, and leaves
/// the file as it was.
#[test]
fn unformatted_project_stops_at_the_format_stage() -> TestResult {
    let before = std::fs::read(fixture("unformatted.ipe"))?;
    let (ok, stdout, stderr) = run_ipe(&[
        "check",
        "all",
        &fixture("unformatted.ipe").to_string_lossy(),
    ])?;
    assert_eq!(
        std::fs::read(fixture("unformatted.ipe"))?,
        before,
        "`check all` without `--fix` must not write"
    );
    assert!(!ok, "an unformatted project must exit non-zero");
    assert!(
        stdout.contains("format failed"),
        "the format stage must be reported as failed, got stdout:\n{stdout}"
    );
    assert!(
        stderr.contains("the format stage failed") && stderr.contains("not formatted"),
        "the format stage's own report must be shown, got stderr:\n{stderr}"
    );
    assert!(
        !stdout.contains("stage 2/6"),
        "check all must stop before the types stage, got stdout:\n{stdout}"
    );
    Ok(())
}

/// A well-formatted but type-erroring project passes the format stage, then
/// stops at the types stage, exiting non-zero with the type diagnostic —
/// and never reaches the build stage.
#[test]
fn type_error_project_stops_at_the_types_stage() -> TestResult {
    let dir = crate::support::scratch_root()
        .join(format!("ipe_check_all_type_error_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("package.ipe"), PACKAGE_IPE)?;
    std::fs::copy(fixture("type_error.ipe"), dir.join("src").join("Main.ipe"))?;

    let (ok, stdout, stderr) = run_ipe(&["check", "all", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!ok, "a type-erroring project must exit non-zero");
    assert!(
        stdout.contains("format passed") && stdout.contains("types failed"),
        "format must pass and types must fail, got stdout:\n{stdout}"
    );
    assert!(
        stderr.contains("the types stage failed")
            && stderr.contains("IPE-T0001")
            && stderr.contains("TYPE MISMATCH"),
        "the type diagnostic must be shown, got stderr:\n{stderr}"
    );
    assert!(
        !stdout.contains("stage 3/6"),
        "check all must stop before the lint stage, got stdout:\n{stdout}"
    );
    Ok(())
}

/// A stage failure is a gate result, not a misuse of `check all`: the failing
/// stage's report is shown alone, never the `check all --help` page a raw usage
/// error would trigger.
#[test]
fn stage_failure_does_not_print_the_help_page() -> TestResult {
    let (_, _, stderr) = run_ipe(&[
        "check",
        "all",
        &fixture("unformatted.ipe").to_string_lossy(),
    ])?;
    assert!(
        !stderr.contains("ipe check all [<path>]"),
        "a stage failure must not print the help synopsis, got stderr:\n{stderr}"
    );
    Ok(())
}

/// An unknown flag IS a misuse of `check all`: it exits non-zero and shows the
/// `check all` help page (the uniform "misuse shows help" behaviour).
#[test]
fn unknown_flag_is_misuse_and_shows_help() {
    let args: Vec<String> = vec!["check".to_owned(), "all".to_owned(), "--bogus".to_owned()];
    let result = ipe::run_cli(&args);
    assert!(
        matches!(
            &result,
            Err(ipe::CliError::CommandUsage { command, reason })
                if *command == "check all" && reason.as_str().contains("--bogus")
        ),
        "expected a `check all` command-usage error naming the offending flag, got: {result:?}"
    );
}

/// A clean project with no `tests/Main.ipe` clears every stage and exits 0.
/// Gated on `IPE_E2E=1` because the build stage invokes `cargo` and needs the
/// Ipê runtime — kept out of the default fast, offline test run.
#[test]
fn clean_project_passes_every_stage() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the building check all E2E");
        return Ok(());
    }
    let dir =
        crate::support::scratch_root().join(format!("ipe_check_all_clean_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    write_project(&dir)?;

    let (ok, stdout, stderr) = run_ipe(&["check", "all", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        ok,
        "a clean project must pass every stage, got stderr:\n{stderr}"
    );
    assert!(
        stdout.contains("format passed")
            && stdout.contains("types passed")
            && stdout.contains("lint passed")
            && stdout.contains("docs skipped")
            && stdout.contains("build passed")
            && stdout.contains("test passed")
            && stdout.contains("5 of 6 stages passed, docs skipped"),
        "every stage must be reported as passed, got stdout:\n{stdout}"
    );
    Ok(())
}

/// A project with a passing `tests/Main.ipe` test suite clears the test stage.
/// Gated on `IPE_E2E=1` — the test stage invokes `cargo` and needs the runtime.
#[test]
fn project_with_passing_tests_clears_the_test_stage() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the test-stage E2E");
        return Ok(());
    }
    // A project with src/Main.ipe + tests/Main.ipe (all tests pass).
    let dir = crate::support::scratch_root()
        .join(format!("ipe_check_all_tests_pass_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    write_project(&dir)?;
    std::fs::create_dir_all(dir.join("tests"))?;
    std::fs::copy(
        fixture("tests_pass.ipe"),
        dir.join("tests").join("Main.ipe"),
    )?;

    let (ok, stdout, stderr) = run_ipe(&["check", "all", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        ok,
        "a project with all-passing tests must exit 0, got stderr:\n{stderr}"
    );
    assert!(
        stdout.contains("test passed"),
        "the test stage must be reported as passed, got stdout:\n{stdout}"
    );
    Ok(())
}

/// A `tests/Main.ipe` that imports a module living under `src/Lib/` resolves
/// the code under test: the test stage roots discovery at the project's `src/`
/// tree, not the `tests/` directory, so the standard `src/` + `tests/` layout
/// compiles and runs its tests without an IPE-N0020 module-resolution error.
/// Gated on `IPE_E2E=1` — the test stage invokes `cargo` and needs the runtime.
#[test]
fn test_stage_resolves_src_modules_from_a_sibling_tests_dir() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the cross-directory test-stage E2E");
        return Ok(());
    }
    let dir = crate::support::scratch_root()
        .join(format!("ipe_check_all_src_tests_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    std::fs::create_dir_all(dir.join("src").join("Lib"))?;
    std::fs::create_dir_all(dir.join("tests"))?;
    std::fs::write(dir.join("package.ipe"), PACKAGE_IPE)?;

    // Code under test: src/Lib/Foo.ipe.
    std::fs::write(
        dir.join("src").join("Lib").join("Foo.ipe"),
        "module Lib.Foo exposing (answer)\n\n\nanswer =\n    42\n",
    )?;
    // The project entry uses the library too, so the build stage is realistic.
    std::fs::write(
        dir.join("src").join("Main.ipe"),
        "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.String as String\nimport Lib.Foo as Foo\n\n\nmain =\n    Io.println (String.fromInt Foo.answer)\n",
    )?;
    // The test entry, in the sibling tests/ directory, imports the src/ module.
    std::fs::write(
        dir.join("tests").join("Main.ipe"),
        "module Main exposing (main)\n\nimport Ipe.Test as Test exposing (Test)\nimport Lib.Foo as Foo\n\n\ntests : List Test\ntests =\n    [ Test.test \"library answer\" (\\_ -> Test.equal 42 Foo.answer)\n    ]\n\n\nmain =\n    Test.runMain tests\n",
    )?;

    let (ok, stdout, stderr) = run_ipe(&["check", "all", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !stderr.contains("IPE-N0020"),
        "the test stage must resolve src/Lib/Foo.ipe (no IPE-N0020), got stderr:\n{stderr}"
    );
    assert!(
        ok,
        "a src/+tests/ project whose test imports the code under test must exit 0, got stderr:\n{stderr}"
    );
    assert!(
        stdout.contains("build passed") && stdout.contains("test passed"),
        "build and test stages must pass, got stdout:\n{stdout}"
    );
    Ok(())
}

/// A project with a failing `tests/Main.ipe` test suite fails the test stage
/// and exits non-zero, after the build stage has already passed.
/// Gated on `IPE_E2E=1` — the test stage invokes `cargo` and needs the runtime.
#[test]
fn project_with_failing_tests_fails_the_test_stage() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the test-stage E2E");
        return Ok(());
    }
    let dir = crate::support::scratch_root()
        .join(format!("ipe_check_all_tests_fail_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    write_project(&dir)?;
    std::fs::create_dir_all(dir.join("tests"))?;
    std::fs::copy(
        fixture("tests_fail.ipe"),
        dir.join("tests").join("Main.ipe"),
    )?;

    let (ok, stdout, stderr) = run_ipe(&["check", "all", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !ok,
        "a project with failing tests must exit non-zero, got stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("build passed") && stdout.contains("test failed"),
        "build must pass and test must fail, got stdout:\n{stdout}"
    );
    assert!(
        stderr.contains("the test stage failed"),
        "the test stage's failure must be reported, got stderr:\n{stderr}"
    );
    Ok(())
}

/// Lay out the library project `dir`: a `package.ipe` exposing `Lib` and a
/// `src/Lib.ipe` holding `lib_source`, with no program and no tests.
fn write_library(dir: &Path, lib_source: &str) -> Result<(), Box<dyn Error>> {
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("package.ipe"),
        "module Package exposing (package)\n\nimport Ipe.Package exposing (..)\n\n\n\
         package : Package\npackage =\n    { name = \"verifylib\"\n    , exposedModules = [ \"Lib\" ]\n    }\n",
    )?;
    std::fs::write(dir.join("src").join("Lib.ipe"), lib_source)?;
    Ok(())
}

/// A library clears `check all`: the build stage is skipped with its reason and
/// every other stage runs. With no tests it needs no toolchain, so this runs in
/// the default tier.
#[test]
fn library_passes_with_the_build_stage_skipped() -> TestResult {
    let dir = crate::support::scratch_root()
        .join(format!("ipe_check_all_library_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    write_library(
        &dir,
        "module Lib exposing (double)\n\n\n{-| Twice `n`. -}\ndouble : Int -> Int\ndouble n =\n    n + n\n",
    )?;

    let (ok, stdout, stderr) = run_ipe(&["check", "all", &dir.to_string_lossy()])?;
    let (json_ok, json_out, json_err) =
        run_ipe(&["check", "all", "--json", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(ok, "a clean library must pass, got stderr:\n{stderr}");
    assert!(
        stdout.contains("types passed")
            && stdout.contains("docs passed")
            && stdout.contains("build skipped (a library builds no program)")
            && stdout.contains("test passed")
            && stdout.contains("5 of 6 stages passed, build skipped"),
        "the skipped stage and its reason must be reported, got stdout:\n{stdout}"
    );
    assert!(json_ok, "got stderr:\n{json_err}");
    assert_eq!(
        json_out.trim(),
        r#"{"schema":"ipe.cli.check-all/1","status":"ok","command":"check all","payload":{"result":"passed","stages":5,"skipped":[{"stage":"build","reason":"a library builds no program"}]}}"#
    );
    Ok(())
}

/// Skipping the build never skips type-checking: an ill-typed library module
/// fails `check all` at its types stage.
#[test]
fn ill_typed_library_stops_at_the_types_stage() -> TestResult {
    let dir = crate::support::scratch_root().join(format!(
        "ipe_check_all_library_error_{}",
        std::process::id()
    ));
    e2e_support::scratch::fresh(&dir);
    write_library(
        &dir,
        "module Lib exposing (broken)\n\n\nbroken : Int -> Int\nbroken n =\n    \"not an int\"\n",
    )?;

    let (ok, stdout, stderr) = run_ipe(&["check", "all", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!ok, "an ill-typed library must exit non-zero");
    assert!(
        stdout.contains("types failed") && stderr.contains("IPE-T0001"),
        "got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    Ok(())
}

/// A library whose exposed binding has no doc-comment fails at the docs stage.
#[test]
fn undocumented_library_export_fails_the_docs_stage() -> TestResult {
    let dir = crate::support::scratch_root()
        .join(format!("ipe_check_all_undocumented_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    write_library(
        &dir,
        "module Lib exposing (double)\n\n\ndouble : Int -> Int\ndouble n =\n    n + n\n",
    )?;

    let (ok, stdout, stderr) = run_ipe(&["check", "all", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!ok, "an undocumented export must exit non-zero");
    assert!(
        stdout.contains("docs failed") && stderr.contains("the docs stage failed"),
        "got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(!stdout.contains("stage 5/6"), "got stdout:\n{stdout}");
    Ok(())
}

/// `check all --fix` on an error no fix answers still fails at the types stage
/// and never edits `package.ipe`.
#[test]
fn fix_leaves_an_unfixable_error_failing_the_types_stage() -> TestResult {
    let dir = crate::support::scratch_root()
        .join(format!("ipe_check_all_unfixable_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("package.ipe"), PACKAGE_IPE)?;
    std::fs::copy(fixture("type_error.ipe"), dir.join("src").join("Main.ipe"))?;

    let (ok, stdout, stderr) = run_ipe(&["check", "all", "--fix", &dir.to_string_lossy()])?;
    let manifest = std::fs::read_to_string(dir.join("package.ipe"))?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!ok, "an unfixed error must exit non-zero");
    assert!(
        stdout.contains("types failed") && stderr.contains("IPE-T0001"),
        "got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(manifest, PACKAGE_IPE, "`--fix` must not edit `package.ipe`");
    Ok(())
}
