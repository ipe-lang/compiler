//! `ipe test` — build and run the project's `tests/Main.ipe`.
//!
//! `ipe test` shares its runner with `ipe check all`'s test stage, so these tests
//! assert the command's own contract: human-friendly output (a settled progress
//! line plus the runner's `N passed, M failed` summary) and a machine-readable
//! exit code (0 when every case passes or there is nothing to run, non-zero when
//! a case fails). The building cases invoke `cargo` and need the Ipê runtime, so
//! they are gated on `IPE_E2E=1` to keep the default `cargo nextest` fast and
//! offline; the offline cases (usage, no-test-entry) always run.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;

mod support;

type TestResult = Result<(), Box<dyn Error>>;

/// Absolute path to a fixture under this crate's `tests/fixtures/verify` (shared
/// with the `verify` tests — the same test suites drive both commands).
fn fixture(name: &str) -> PathBuf {
    support::manifest_dir()
        .join("tests/fixtures/verify")
        .join(name)
}

/// The manifest of every project these tests lay out.
const PACKAGE_IPE: &str = "module Package exposing (package)\n\nimport Ipe.Package exposing (..)\n\n\n\
                           package : Package\npackage =\n    { name = \"testproj\" }\n";

/// Lay out the project `dir`: its `package.ipe` and the clean `src/Main.ipe`.
fn write_project(dir: &Path) -> Result<(), Box<dyn Error>> {
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("package.ipe"), PACKAGE_IPE)?;
    std::fs::copy(fixture("clean.ipe"), dir.join("src").join("Main.ipe"))?;
    Ok(())
}

/// The built `ipe` with `cache` as its per-user cache base, `cache/ipe-home` as
/// `IPE_HOME`, and no ambient build-directory pin, so no user or cargo config
/// reaches the run.
fn hermetic_ipe(cache: &Path) -> Command {
    let mut cmd = Command::new(support::ipe_bin());
    cmd.env("XDG_CACHE_HOME", cache)
        .env("IPE_HOME", cache.join("ipe-home"));
    e2e_support::target::clear_target_dir_env(&mut cmd);
    cmd
}

/// Run the built `ipe` binary, hermetic under one cache this binary's tests
/// share, and capture `(success, stdout, stderr)`.
fn run_ipe(args: &[&str]) -> Result<(bool, String, String), Box<dyn Error>> {
    let cache = crate::support::scratch_root().join("ipe_test_command_cache");
    std::fs::create_dir_all(&cache)?;
    let mut cmd = hermetic_ipe(&cache);
    cmd.args(args);
    run_captured(cmd)
}

/// An unexpected flag is a misuse: `ipe test` names the bad option and shows its
/// own help page, exiting non-zero — never running a build. This is offline.
#[test]
fn unexpected_flag_is_misuse_and_shows_help() -> TestResult {
    let (ok, _stdout, stderr) = run_ipe(&["test", "--bogus"])?;
    assert!(!ok, "an unexpected flag must exit non-zero");
    assert!(
        stderr.contains("--bogus") && stderr.contains("ipe test [<path>]"),
        "the misuse must name the flag and show the test help page, got stderr:\n{stderr}"
    );
    Ok(())
}

/// A project with no `tests/Main.ipe` is not an error: `ipe test` reports there
/// is nothing to run and exits 0, without invoking `cargo`. This is offline —
/// the runner short-circuits before any build.
#[test]
fn a_project_with_no_test_entry_reports_nothing_to_run_and_exits_zero() -> TestResult {
    let dir = crate::support::scratch_root().join(format!("ipe_test_none_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    write_project(&dir)?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        ok,
        "a project with no test entry must exit 0, got stderr:\n{stderr}"
    );
    assert!(
        stdout.contains("no tests to run"),
        "the command must report there is nothing to run, got stdout:\n{stdout}"
    );
    Ok(())
}

/// A directory with no `package.ipe` is no project to test: `ipe test` refuses
/// it naming the directory, even with a `tests/Main.ipe` beside a loose entry,
/// and never searches a parent directory. This is offline — the refusal comes
/// before any build.
#[test]
fn a_directory_without_a_manifest_is_refused() -> TestResult {
    let dir =
        crate::support::scratch_root().join(format!("ipe_test_no_manifest_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    write_project(&dir)?;
    std::fs::create_dir_all(dir.join("loose").join("tests"))?;
    std::fs::copy(fixture("clean.ipe"), dir.join("loose").join("Main.ipe"))?;
    std::fs::copy(
        fixture("tests_pass.ipe"),
        dir.join("loose").join("tests").join("Main.ipe"),
    )?;

    let (ok, _stdout, stderr) = run_ipe(&["test", &dir.join("loose").to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!ok, "a directory without a manifest must be refused");
    assert!(
        stderr.contains("IPE-E0004") && stderr.contains("loose"),
        "the refusal must be NoManifest naming the directory, got stderr:\n{stderr}"
    );
    Ok(())
}

/// A project whose every test passes: `ipe test` prints the runner's summary
/// (`1 passed, 0 failed`) and exits 0. Gated on `IPE_E2E=1` — it builds and runs
/// the emitted test binary, needing `cargo` and the runtime.
#[test]
fn a_project_with_passing_tests_exits_zero_with_a_summary() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the passing-test E2E");
        return Ok(());
    }
    let dir = crate::support::scratch_root().join(format!("ipe_test_pass_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    write_project(&dir)?;
    std::fs::create_dir_all(dir.join("tests"))?;
    std::fs::copy(
        fixture("tests_pass.ipe"),
        dir.join("tests").join("Main.ipe"),
    )?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        ok,
        "a project with all-passing tests must exit 0, got stderr:\n{stderr}"
    );
    assert!(
        stdout.contains("passed") && stdout.contains("all tests passed"),
        "the summary and the settled outcome must appear, got stdout:\n{stdout}"
    );
    Ok(())
}

/// A project with a failing test: `ipe test` names the failing case and its
/// reason, prints a summary counting the failure, and exits non-zero. Gated on
/// `IPE_E2E=1` — it builds and runs the emitted test binary.
#[test]
fn a_project_with_a_failing_test_names_it_and_exits_non_zero() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the failing-test E2E");
        return Ok(());
    }
    let dir = crate::support::scratch_root().join(format!("ipe_test_fail_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    write_project(&dir)?;
    std::fs::create_dir_all(dir.join("tests"))?;
    std::fs::copy(
        fixture("tests_fail.ipe"),
        dir.join("tests").join("Main.ipe"),
    )?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !ok,
        "a project with a failing test must exit non-zero, got stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("failed"),
        "the failure must be counted in the summary, got stdout:\n{stdout}"
    );
    assert!(
        stderr.contains("one or more tests failed"),
        "the non-zero verdict must be reported, got stderr:\n{stderr}"
    );
    Ok(())
}

/// A failure message writes each value as Ipê does.
///
/// Record fields are named, a constructor argument that is itself an
/// application is parenthesised, containers use their Ipê syntax and a nested
/// `String` is quoted, so two different values never read the same. Gated on
/// `IPE_E2E=1` — it builds and runs the emitted test binary.
#[test]
fn a_failure_message_writes_values_as_ipe_does() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the failure-rendering E2E");
        return Ok(());
    }
    let dir = fixture_project("ipe_test_fail_render", "tests_fail_render.ipe")?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !ok,
        "failing cases must fail the run, got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for message in [
        "expected Err (E { a = 1, b = 2 }) but got Err (E { a = 1, b = 3 })",
        r#"expected [ "a b" ] but got [ "a", "b" ]"#,
        "expected Just ( -1, [ Just 2 ] ) but got Nothing",
    ] {
        assert!(
            stdout.contains(message),
            "missing {message:?}, got stdout:\n{stdout}\nstderr:\n{stderr}"
        );
    }
    Ok(())
}

/// The property-testing probes all pass.
///
/// Fuzzers built as closure-returning function aliases are accepted and
/// built, a draw over the whole `Int` range never trips, and an 8 192-choice
/// example (and a 256-deep `andThen` nesting) runs without exhausting the
/// stack. Every probe is a case of `tests_fuzz_probes.ipe`, so `ipe test` must
/// pass all nine. Gated on `IPE_E2E=1` — it builds and runs the emitted test
/// binary.
#[test]
fn the_property_testing_probes_all_pass() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the property-testing probes E2E");
        return Ok(());
    }
    let dir = fixture_project("ipe_test_fuzz_probes", "tests_fuzz_probes.ipe")?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        ok,
        "every property-testing probe must pass, got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("9 passed, 0 failed (9 total)"),
        "all nine probes must run and pass, got stdout:\n{stdout}"
    );
    Ok(())
}

/// Every property that holds passes, and the runs ceiling accepts both ends.
///
/// `tests_fuzz_pass.ipe` draws over the whole `Int` range (no `hi - lo`
/// overflow), a negative range, `int`, `float`, a list under its length
/// ceiling, a filter, `andThen`, `maybe`/`oneOf`/`pair`, and runs of `1` and
/// `10000`. Gated on `IPE_E2E=1` — it builds and runs the emitted test binary.
#[test]
fn every_holding_property_passes() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the passing-property E2E");
        return Ok(());
    }
    let dir = fixture_project("ipe_test_fuzz_pass", "tests_fuzz_pass.ipe")?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        ok,
        "every holding property must pass, got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("10 passed, 0 failed (10 total)"),
        "all ten properties must run and pass, got stdout:\n{stdout}"
    );
    Ok(())
}

/// The report lines of the failing test `name` in `stdout`, up to the next failure.
fn failure_block<'a>(stdout: &'a str, name: &str) -> Option<&'a str> {
    let header = format!("  FAIL  {name}\n");
    let start = stdout.find(&header)? + header.len();
    let rest = stdout.get(start..)?;
    rest.get(..rest.find("  FAIL  ").unwrap_or(rest.len()))
}

/// The value printed on the `counterexample:` line of `block`.
fn counterexample(block: &str) -> Option<&str> {
    block
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("counterexample: "))
}

/// Failing properties are refused with their reports, the same on every run.
///
/// Each case of `tests_fuzz_fail.ipe` must fail with its own report:
/// - `runs` of `0` and of `10001` fail, naming the range;
/// - a filter rejecting every value, and an `andThen` nesting without end,
///   fail with too many discarded examples, never a vacuous pass;
/// - a property false for every list shrinks to `[]`, and one false from
///   `1000` shrinks to `1000`;
/// - a shrunk counterexample of a filter keeps the filter;
/// - a property that trips is shrunk and reported, not the end of the binary;
/// - a shrink that would take more than 2000 evaluations stops and says so.
///
/// The whole output is byte-identical across two runs. Gated on `IPE_E2E=1`
/// — it builds and runs the emitted test binary.
#[test]
fn failing_properties_are_refused_with_their_reports() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the failing-property E2E");
        return Ok(());
    }
    let dir = fixture_project("ipe_test_fuzz_fail", "tests_fuzz_fail.ipe")?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let (_, again, _) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !ok,
        "failing properties must fail the run, got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("0 passed, 9 failed (9 total)"),
        "all nine properties must run and fail, got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert_eq!(stdout, again, "a second run must print the same report");

    let block = |name: &str| failure_block(&stdout, name).unwrap_or_default();
    for (name, runs) in [
        ("zero runs are refused", "0"),
        ("runs past the ceiling are refused", "10001"),
    ] {
        assert!(
            block(name).contains(&format!("runs must be between 1 and 10000, got {runs}")),
            "{name}: the range must be named, got stdout:\n{stdout}"
        );
    }
    for name in [
        "a filter that rejects every value fails",
        "an endless andThen nesting fails",
    ] {
        assert!(
            block(name).contains("too many discarded examples"),
            "{name}: the discard ceiling must fail the test, got stdout:\n{stdout}"
        );
    }
    let empty = block("a property false for every list shrinks to the empty list");
    assert_eq!(
        counterexample(empty),
        Some("[]"),
        "every list must shrink to `[]`, got stdout:\n{stdout}"
    );
    assert!(
        empty.contains("seed 0x") && empty.contains("of 100, shrunk in"),
        "the report must name the seed, run and shrink steps, got stdout:\n{stdout}"
    );
    assert_eq!(
        counterexample(block("a property false from 1000 shrinks to 1000")),
        Some("1000"),
        "the counterexample must shrink to the boundary, got stdout:\n{stdout}"
    );
    let filtered = counterexample(block("a shrunk filtered value keeps the filter"))
        .and_then(|value| value.parse::<i64>().ok());
    assert!(
        filtered.is_some_and(|value| value % 2 == 0 && value >= 10),
        "the shrunk value must still pass the filter, got stdout:\n{stdout}"
    );
    let tripped = block("a tripping property is shrunk and reported");
    assert_eq!(
        counterexample(tripped),
        Some("2"),
        "the trip must shrink to its smallest example, got stdout:\n{stdout}"
    );
    assert!(
        tripped.contains("the property raised a runtime error") && tripped.contains("Int overflow"),
        "the trip must be reported as its typed error, got stdout:\n{stdout}"
    );
    assert!(
        block("shrinking stops at its evaluation ceiling")
            .contains("stopped at the limit of 2000 shrink evaluations"),
        "the shrink ceiling must stop and say so, got stdout:\n{stdout}"
    );
    Ok(())
}

/// A runtime trip inside a test unwinds to the entry's catch.
///
/// The test build keeps `panic = "unwind"`, so the trip ends as its typed
/// error printed by the entry, never as an abort. The test computes the naive
/// width `hi - lo` of the whole `Int` range, which overflows `-`. The typed
/// error line (`✗ InvalidInput: Int overflow …`) is printed only after the
/// unwind is caught; under `panic = "abort"` the process dies after the panic
/// hook's log line and that line never appears. The trip ends the whole test
/// binary, so no summary is printed. Gated on `IPE_E2E=1` — it builds and
/// runs the emitted test binary.
#[test]
fn a_trip_inside_a_test_unwinds_to_the_entry_catch() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the test-build unwind E2E");
        return Ok(());
    }
    let dir = fixture_project("ipe_test_trip_unwinds", "tests_trip_unwinds.ipe")?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !ok,
        "a tripping test must fail the run, got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let overflow = "InvalidInput: Int overflow: the result of `-` is outside the 64-bit Int range";
    assert!(
        stderr
            .lines()
            .any(|line| line.contains('✗') && line.contains(overflow)),
        "the trip must end as the entry's typed error, got stderr:\n{stderr}"
    );
    assert!(
        !stdout.contains(" failed ("),
        "a trip ends the test binary before its summary, got stdout:\n{stdout}"
    );
    Ok(())
}

/// A test entry that links the database stdlib and holds a `case` over `Result`.
///
/// `Ipe.Db.Store` pulls in `Ipe.Db.Codec`; `catch_all_arm` is the pattern of the
/// arm that follows `Err _`.
fn db_test_entry(catch_all_arm: &str) -> String {
    format!(
        "module Main exposing (main)

import Ipe.Db.Dsn as Dsn exposing (Connection, ReadOnly)
import Ipe.Db.Store as Store exposing (Store)
import Ipe.Error exposing (Error)
import Ipe.Result as Result exposing (Result(..))
import Ipe.Test as Test exposing (Test)


readAll : Connection ReadOnly -> Store Store.Row -> Task Error (List Store.Row)
readAll conn store =
    Store.allOn conn store


isOk : Result String Int -> Bool
isOk result =
    case result of
        Err _ ->
            False

        {catch_all_arm} ->
            True


tests : List Test
tests =
    [ Test.test \"isOk\" (\\_ -> Test.equal True (isOk (Ok 1))) ]


main =
    Test.runMain tests
"
    )
}

/// Lay out a project whose `tests/Main.ipe` is `test_entry`, returning its root.
fn write_db_test_project(name: &str, test_entry: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = crate::support::scratch_root().join(format!("{name}_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    write_project(&dir)?;
    std::fs::create_dir_all(dir.join("tests"))?;
    std::fs::write(dir.join("tests").join("Main.ipe"), test_entry)?;
    Ok(dir)
}

/// A closed-union catch-all in the test entry is refused with IPE-T0018 at its own arm.
///
/// The refusal is framed against the test file at the `_` arm itself — never
/// against an embedded stdlib module whose byte offsets overlap it. Offline: the
/// refusal happens at type-check, before any `cargo` build.
#[test]
fn a_catch_all_in_the_test_entry_is_refused_at_its_own_arm() -> TestResult {
    let entry = db_test_entry("_");
    let Some(arm_line) = entry
        .lines()
        .position(|l| l.trim_start().starts_with("_ ->"))
        .map(|i| i + 1)
    else {
        return Err("the test entry must contain a `_ ->` arm".into());
    };
    let dir = write_db_test_project("ipe_test_catch_all", &entry)?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !ok,
        "a closed-union catch-all in the test entry must be refused, got stdout:\n{stdout}"
    );
    assert!(
        stderr.contains("IPE-T0018"),
        "the refusal must be IPE-T0018, got stderr:\n{stderr}"
    );
    assert!(
        !stderr.contains("<embedded-stdlib>"),
        "the refusal must not be framed against the embedded stdlib, got stderr:\n{stderr}"
    );
    let location = format!("Main.ipe:{arm_line}:9");
    assert!(
        stderr.contains(&location),
        "the refusal must point at the `_` arm ({location}), got stderr:\n{stderr}"
    );
    Ok(())
}

/// The same entry with an explicit `Ok _` arm passes `ipe test`.
///
/// Linking the database stdlib raises no lint of its own. Gated on `IPE_E2E=1`
/// — it builds and runs the emitted test binary.
#[test]
fn a_test_entry_importing_the_database_stdlib_passes() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the database-stdlib test E2E");
        return Ok(());
    }
    let dir = write_db_test_project("ipe_test_db_clean", &db_test_entry("Ok _"))?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        ok,
        "a test entry importing the database stdlib must pass, got stderr:\n{stderr}"
    );
    assert!(
        stdout.contains("all tests passed"),
        "the settled outcome must appear, got stdout:\n{stdout}"
    );
    Ok(())
}

/// A fresh per-user cache base for one test, under this binary's scratch root.
fn fresh_cache(name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let cache = crate::support::scratch_root().join(format!("{name}_cache_{}", std::process::id()));
    e2e_support::scratch::fresh(&cache);
    std::fs::create_dir_all(&cache)?;
    Ok(cache)
}

/// Lay out a project whose `tests/Main.ipe` is the fixture `tests_fixture`, returning its root.
fn fixture_project(name: &str, tests_fixture: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = crate::support::scratch_root().join(format!("{name}_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    write_project(&dir)?;
    std::fs::create_dir_all(dir.join("tests"))?;
    std::fs::copy(fixture(tests_fixture), dir.join("tests").join("Main.ipe"))?;
    Ok(dir)
}

/// An `ipe test` of `project` with no build-directory pin and `cache` as the per-user cache base.
fn ipe_test_command(project: &Path, cache: &Path) -> Command {
    let mut cmd = hermetic_ipe(cache);
    cmd.arg("test").arg(project);
    cmd
}

/// Run `cmd` to its exit and capture `(success, stdout, stderr)`.
fn run_captured(mut cmd: Command) -> Result<(bool, String, String), Box<dyn Error>> {
    let out = cmd.output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// Every shared scratch build directory under `cache`.
fn scratch_targets(cache: &Path) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let root = cache.join("ipe").join("t");
    let mut found = Vec::new();
    for entry in std::fs::read_dir(&root)? {
        let entry = entry?;
        if entry.file_name().to_string_lossy().starts_with("scratch-") {
            found.push(entry.path());
        }
    }
    Ok(found)
}

/// The one shared scratch build directory under `cache`.
fn the_scratch_target(cache: &Path) -> Result<PathBuf, Box<dyn Error>> {
    let mut targets = scratch_targets(cache)?;
    assert_eq!(
        targets.len(),
        1,
        "exactly one shared scratch build directory must exist, got {targets:?}"
    );
    targets
        .pop()
        .ok_or_else(|| "no shared scratch build directory".into())
}

/// The `[lib] name` of the bundled runtime manifest.
fn runtime_lib_name() -> Result<String, Box<dyn Error>> {
    let manifest =
        std::fs::read_to_string(e2e_support::require_runtime_crate().join("Cargo.toml"))?;
    let mut in_lib = false;
    for line in manifest.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_lib = line == "[lib]";
        } else if in_lib && let Some(value) = line.strip_prefix("name") {
            let name = value
                .trim_start()
                .trim_start_matches('=')
                .trim()
                .trim_matches('"');
            return Ok(name.to_owned());
        }
    }
    Err("the bundled runtime manifest names no `[lib]`".into())
}

/// Every compiled rlib of the library `lib` in `target`'s dev profile.
fn rlibs_of(target: &Path, lib: &str) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let prefix = format!("lib{lib}-");
    let mut found = Vec::new();
    for entry in std::fs::read_dir(target.join("debug").join("deps"))? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with(&prefix) && entry.path().extension().is_some_and(|ext| ext == "rlib") {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// Move the modification time of every file under `dir` a day ahead.
///
/// Every build record then reads as newer than any source written later,
/// which is what a coarse-grained file system makes of two builds within one tick.
fn age_build_records_forward(dir: &Path) -> Result<(), Box<dyn Error>> {
    let ahead = std::time::SystemTime::now() + std::time::Duration::from_hours(24);
    let mut pending = vec![dir.to_path_buf()];
    let mut visited = 0_usize;
    while let Some(next) = pending.pop() {
        visited += 1;
        assert!(visited < 1_000_000, "the build directory is unbounded");
        for entry in std::fs::read_dir(&next)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                std::fs::File::options()
                    .write(true)
                    .open(entry.path())?
                    .set_modified(ahead)?;
            }
        }
    }
    Ok(())
}

/// Two runs of one project share one runtime unit, built once.
///
/// Run 2 builds in the same shared scratch directory as run 1, and the
/// runtime rlib run 1 built is the only one there, untouched by run 2.
#[test]
fn a_second_test_run_reuses_the_runtime_unit_of_the_first() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the runtime reuse E2E");
        return Ok(());
    }
    let cache = fresh_cache("ipe_test_reuse")?;
    let project = fixture_project("ipe_test_reuse", "tests_pass.ipe")?;
    let lib = runtime_lib_name()?;

    let (ok, _, stderr) = run_captured(ipe_test_command(&project, &cache))?;
    assert!(ok, "run 1 must pass, got stderr:\n{stderr}");
    let target = the_scratch_target(&cache)?;
    let first = rlibs_of(&target, &lib)?;
    assert_eq!(
        first.len(),
        1,
        "run 1 must build one runtime rlib, got {first:?}"
    );
    let Some(unit) = first.first() else {
        return Err("run 1 built no runtime rlib".into());
    };
    let built = std::fs::metadata(unit)?.modified()?;

    let (ok, _, stderr) = run_captured(ipe_test_command(&project, &cache))?;
    assert!(ok, "run 2 must pass, got stderr:\n{stderr}");
    let second = rlibs_of(&the_scratch_target(&cache)?, &lib)?;
    assert_eq!(second, first, "run 2 must reuse run 1's runtime rlib");
    assert_eq!(
        std::fs::metadata(unit)?.modified()?,
        built,
        "run 2 must not rebuild the runtime rlib"
    );
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&cache);
    Ok(())
}

/// Cargo keeps two path dependencies apart when only their build metadata differs.
///
/// Two root crates share one build directory, each depending on a crate `dep`
/// of the same source whose versions differ only in `+a` / `+b`. Each gets
/// its own `dep` rlib, so a version stamp keys a runtime unit by content.
#[test]
fn build_metadata_alone_keeps_two_path_dependency_units_apart() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the build-metadata identity E2E");
        return Ok(());
    }
    let base =
        crate::support::scratch_root().join(format!("ipe_test_identity_{}", std::process::id()));
    e2e_support::scratch::fresh(&base);
    let target = base.join("target");
    for tag in ["a", "b"] {
        let root = base.join(format!("root_{tag}"));
        let dep = root.join("dep");
        std::fs::create_dir_all(dep.join("src"))?;
        std::fs::create_dir_all(root.join("src"))?;
        std::fs::write(
            dep.join("Cargo.toml"),
            format!("[package]\nname = \"dep\"\nversion = \"0.1.0+{tag}\"\nedition = \"2024\"\n"),
        )?;
        std::fs::write(dep.join("src").join("lib.rs"), "pub fn one() -> u8 { 1 }\n")?;
        std::fs::write(
            root.join("Cargo.toml"),
            format!(
                "[package]\nname = \"root_{tag}\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n\
                 [workspace]\n\n[dependencies]\ndep = {{ path = \"dep\" }}\n"
            ),
        )?;
        std::fs::write(
            root.join("src").join("main.rs"),
            "fn main() { std::process::exit(i32::from(dep::one()) - 1); }\n",
        )?;
        let mut cmd = Command::new(e2e_support::target::cargo_program());
        cmd.arg("build").arg("--offline").current_dir(&root);
        e2e_support::target::set_target_dir_env(&mut cmd, &target);
        let out = cmd.output()?;
        assert!(
            out.status.success(),
            "root_{tag} must build, got stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let rlibs = rlibs_of(&target, "dep")?;
    let _ = std::fs::remove_dir_all(&base);
    assert_eq!(
        rlibs.len(),
        2,
        "versions differing only in build metadata must build two units, got {rlibs:?}"
    );
    Ok(())
}

/// A failing project run after a passing one on the same directory fails.
///
/// The passing run's build records are moved a day ahead first, so every
/// source the failing run writes reads as older than them; each run builds its
/// runner under its own run key, so the previous runner's verdict is never
/// reused.
#[test]
fn a_failing_run_after_a_passing_one_is_judged_by_its_own_build() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the stale-verdict E2E");
        return Ok(());
    }
    let cache = fresh_cache("ipe_test_stale")?;
    let pass = fixture_project("ipe_test_stale_pass", "tests_pass.ipe")?;
    let fail = fixture_project("ipe_test_stale_fail", "tests_fail.ipe")?;

    let (ok, _, stderr) = run_captured(ipe_test_command(&pass, &cache))?;
    assert!(ok, "the passing project must pass, got stderr:\n{stderr}");
    age_build_records_forward(&the_scratch_target(&cache)?)?;

    let (ok, stdout, _) = run_captured(ipe_test_command(&fail, &cache))?;
    let _ = std::fs::remove_dir_all(&pass);
    let _ = std::fs::remove_dir_all(&fail);
    let _ = std::fs::remove_dir_all(&cache);
    assert!(
        !ok,
        "the failing project must exit non-zero, got stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("failed"),
        "the failing case must be counted, got stdout:\n{stdout}"
    );
    Ok(())
}

/// A project edited to fail after a passing run fails, though no mtime moved forward.
///
/// Run 1 passes; its test entry is then rewritten to fail, given back run 1's
/// modification time, and every build record is moved a day ahead, so nothing
/// a file system timestamp shows tells run 2 the source changed. Run 2 builds
/// under a fresh run key, so cargo recompiles the runner and the edit is judged.
#[test]
fn an_edit_with_its_mtime_pinned_back_is_judged_by_its_own_build() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the pinned-mtime stale-verdict E2E");
        return Ok(());
    }
    let cache = fresh_cache("ipe_test_pinned")?;
    let project = fixture_project("ipe_test_pinned", "tests_pass.ipe")?;
    let entry = project.join("tests").join("Main.ipe");

    let (ok, _, stderr) = run_captured(ipe_test_command(&project, &cache))?;
    assert!(ok, "run 1 must pass, got stderr:\n{stderr}");
    let pinned = std::fs::metadata(&entry)?.modified()?;
    std::fs::copy(fixture("tests_fail.ipe"), &entry)?;
    std::fs::File::options()
        .write(true)
        .open(&entry)?
        .set_modified(pinned)?;
    age_build_records_forward(&the_scratch_target(&cache)?)?;

    let (ok, stdout, _) = run_captured(ipe_test_command(&project, &cache))?;
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&cache);
    assert!(
        !ok,
        "the edited project must exit non-zero, got stdout:\n{stdout}"
    );
    assert!(
        stdout.contains("failed"),
        "the failing case must be counted, got stdout:\n{stdout}"
    );
    Ok(())
}

/// Whether `haystack` holds `needle` anywhere.
fn holds(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// Cargo recompiles a crate whose `env!` value alone changed.
///
/// One crate reading the run-key variable is built twice in one directory under
/// two values, with every build record moved a day ahead in between, so no
/// source or timestamp changed. The second binary carries the second value and
/// not the first: the run key alone forces a fresh test runner.
#[test]
fn a_new_run_key_alone_recompiles_the_runner() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the run-key env-dep E2E");
        return Ok(());
    }
    let base =
        crate::support::scratch_root().join(format!("ipe_test_run_key_{}", std::process::id()));
    e2e_support::scratch::fresh(&base);
    let root = base.join("runner");
    let target = base.join("target");
    std::fs::create_dir_all(root.join("src"))?;
    std::fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"ipe-test\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )?;
    std::fs::write(
        root.join("src").join("main.rs"),
        format!(
            "fn main() {{\n    std::hint::black_box(env!({:?}));\n}}\n",
            ipe_backend_rust::TEST_RUN_KEY_ENV
        ),
    )?;
    let first = "ipe-test-run-key:00000000000000000000000000000001";
    let second = "ipe-test-run-key:00000000000000000000000000000002";
    let mut built = Vec::new();
    for marker in [first, second] {
        let mut cmd = Command::new(e2e_support::target::cargo_program());
        cmd.arg("build")
            .arg("--offline")
            .current_dir(&root)
            .env(ipe_backend_rust::TEST_RUN_KEY_ENV, marker);
        e2e_support::target::set_target_dir_env(&mut cmd, &target);
        let out = cmd.output()?;
        assert!(
            out.status.success(),
            "the runner must build under {marker}, got stderr:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let binary = target
            .join("debug")
            .join(format!("ipe-test{}", std::env::consts::EXE_SUFFIX));
        built.push(std::fs::read(&binary)?);
        age_build_records_forward(&target)?;
    }
    let _ = std::fs::remove_dir_all(&base);
    let [run_1, run_2] = built.as_slice() else {
        return Err("two builds must have run".into());
    };
    assert!(holds(run_1, first.as_bytes()), "build 1 must carry its key");
    assert!(
        holds(run_2, second.as_bytes()),
        "build 2 must carry its own key: cargo must recompile on the key alone"
    );
    assert!(
        !holds(run_2, first.as_bytes()),
        "build 2 must not carry build 1's key"
    );
    Ok(())
}

/// Two projects tested at once on one directory each get their own verdict.
#[test]
fn two_concurrent_test_runs_each_judge_their_own_project() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the concurrent-run E2E");
        return Ok(());
    }
    let cache = fresh_cache("ipe_test_concurrent")?;
    let pass = fixture_project("ipe_test_concurrent_pass", "tests_pass.ipe")?;
    let fail = fixture_project("ipe_test_concurrent_fail", "tests_fail.ipe")?;

    let mut passing = ipe_test_command(&pass, &cache);
    let mut failing = ipe_test_command(&fail, &cache);
    let passing = passing
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let failing = failing
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()?;
    let passed = passing.wait_with_output()?;
    let failed = failing.wait_with_output()?;
    let _ = std::fs::remove_dir_all(&pass);
    let _ = std::fs::remove_dir_all(&fail);
    let _ = std::fs::remove_dir_all(&cache);
    assert!(
        passed.status.success(),
        "the passing project must pass, got stderr:\n{}",
        String::from_utf8_lossy(&passed.stderr)
    );
    assert!(
        !failed.status.success(),
        "the failing project must fail, got stdout:\n{}",
        String::from_utf8_lossy(&failed.stdout)
    );
    Ok(())
}

/// Run 2 replays run 1's lock offline, resolving nothing.
///
/// Run 1 stores its `Cargo.lock` in the directory's lock slot; run 2 runs
/// with the network off, passes, and stores a lock byte-equal to the slot it
/// was seeded from.
#[test]
fn a_second_test_run_replays_the_stored_lock_offline() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the lock-carry E2E");
        return Ok(());
    }
    let cache = fresh_cache("ipe_test_lock")?;
    let project = fixture_project("ipe_test_lock", "tests_pass.ipe")?;

    let (ok, _, stderr) = run_captured(ipe_test_command(&project, &cache))?;
    assert!(ok, "run 1 must pass, got stderr:\n{stderr}");
    let slot = the_scratch_target(&cache)?.join("ipe-test.Cargo.lock");
    let seeded = std::fs::read(&slot)?;

    let mut offline = ipe_test_command(&project, &cache);
    offline.env("CARGO_NET_OFFLINE", "true");
    let (ok, _, stderr) = run_captured(offline)?;
    let stored = std::fs::read(&slot)?;
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&cache);
    assert!(ok, "run 2 must pass offline, got stderr:\n{stderr}");
    assert!(
        stored == seeded,
        "run 2 must build with the lock it was seeded from"
    );
    Ok(())
}

/// A hand-edited `out/` built in the shared directory never stands in for the test runtime.
///
/// After a test run, an `out/` project whose bundled runtime source is edited
/// is built by hand with the shared directory as `CARGO_TARGET_DIR`. Its
/// runtime unit carries the out role, so a second test run keeps its own
/// runtime unit, untouched, beside it and passes.
#[test]
fn a_hand_edited_out_build_never_replaces_the_test_runtime_unit() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the hand-edited out/ E2E");
        return Ok(());
    }
    let cache = fresh_cache("ipe_test_out")?;
    let project = fixture_project("ipe_test_out", "tests_pass.ipe")?;
    let lib = runtime_lib_name()?;

    let (ok, _, stderr) = run_captured(ipe_test_command(&project, &cache))?;
    assert!(ok, "the first test run must pass, got stderr:\n{stderr}");
    let target = the_scratch_target(&cache)?;
    let scratch_units = rlibs_of(&target, &lib)?;
    assert_eq!(
        scratch_units.len(),
        1,
        "one test runtime rlib, got {scratch_units:?}"
    );
    let Some(unit) = scratch_units.first().cloned() else {
        return Err("the first test run built no runtime rlib".into());
    };
    let built = std::fs::metadata(&unit)?.modified()?;

    let out = project.join("out");
    let runtime = e2e_support::require_runtime().into_path_buf();
    let out_project = ipe::RootFixture::main(&std::fs::read_to_string(fixture("clean.ipe"))?)
        .map_err(|e| format!("{e:?}"))?;
    ipe::build_fixture(&out_project, &out, &runtime).map_err(|e| format!("{e:?}"))?;
    let mod_rs = out.join("ipe_runtime_dep").join("src").join("mod.rs");
    let mut source = std::fs::read_to_string(&mod_rs)?;
    source.push_str("\n// edited by hand\n");
    std::fs::write(&mod_rs, source)?;
    std::fs::copy(target.join("ipe-test.Cargo.lock"), out.join("Cargo.lock"))?;
    let mut hand_cmd = Command::new(e2e_support::target::cargo_program());
    hand_cmd.arg("build").current_dir(&out);
    e2e_support::target::set_target_dir_env(&mut hand_cmd, &target);
    let hand = hand_cmd.output()?;
    assert!(
        hand.status.success(),
        "the hand-edited out/ must build, got stderr:\n{}",
        String::from_utf8_lossy(&hand.stderr)
    );

    let (ok, _, stderr) = run_captured(ipe_test_command(&project, &cache))?;
    let units = rlibs_of(&target, &lib)?;
    let reused = std::fs::metadata(&unit)?.modified()?;
    let _ = std::fs::remove_dir_all(&project);
    let _ = std::fs::remove_dir_all(&cache);
    assert!(ok, "the second test run must pass, got stderr:\n{stderr}");
    assert_eq!(
        units.len(),
        2,
        "the out/ runtime unit must stand beside the test one, got {units:?}"
    );
    assert!(
        units.contains(&unit),
        "the test runtime rlib must survive the out/ build, got {units:?}"
    );
    assert_eq!(
        reused, built,
        "the second test run must reuse its own runtime rlib"
    );
    Ok(())
}

/// A test entry that opens an in-memory sqlite database and prints on success.
const MEMORY_OPEN_TEST: &str = "module Main exposing (main)

import Ipe.Db
import Ipe.Db.Location as Location
import Ipe.Error
import Ipe.Io as Io
import Ipe.Task


main : Task Error ()
main =
    Task.andThen (\\_ -> Io.println \"opened\") (Db.open Location.memory)
";

/// A Postgres project's test that opens a sqlite location is refused.
///
/// The test build links the manifest's database driver, so the engine check
/// refuses the in-memory location exactly as the shipped binary does; no
/// server is dialled. Gated on `IPE_E2E=1` — it builds and runs the emitted
/// test binary. Runs in the `e2e` CI job.
#[test]
fn a_postgres_project_test_cannot_open_an_sqlite_location() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the manifest-driver test E2E");
        return Ok(());
    }
    let dir = crate::support::scratch_root()
        .join(format!("ipe_test_postgres_driver_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::create_dir_all(dir.join("tests"))?;
    std::fs::write(
        dir.join("package.ipe"),
        "module Package exposing (package)\n\nimport Ipe.Package exposing (..)\n\n\n\
         package : Package\npackage =\n    { name = \"pgtest\", build = { database = Postgres } }\n",
    )?;
    std::fs::copy(fixture("clean.ipe"), dir.join("src").join("Main.ipe"))?;
    std::fs::write(dir.join("tests").join("Main.ipe"), MEMORY_OPEN_TEST)?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        !ok,
        "a sqlite location must be refused under the manifest's postgres driver, got stdout:\n{stdout}"
    );
    assert!(
        format!("{stdout}{stderr}").contains("this build's driver is"),
        "the refusal must be the runtime's engine check, got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !stdout.contains("opened"),
        "the open must not succeed, got stdout:\n{stdout}"
    );
    Ok(())
}

/// The push test entry: its `@REFUSALS@` line takes one case per bridge refusal.
const PUSH_TEST_ENTRY: &str = r#"module Main exposing (main)

import Ipe.Browser.Push as Push
import Ipe.Browser.Push.Internals as Internals
import Ipe.Error as Error exposing (Error)
import Ipe.Json.Decode as Decode
import Ipe.Json.Encode as Encode
import Ipe.Result as Result exposing (Result(..))
import Ipe.String as String
import Ipe.Test as Test exposing (Test)


outcome : Result Error a -> String
outcome result =
    case result of
        Ok _ ->
            "ok"

        Err err ->
            Error.toString err


replyOutcome : Decode.Decoder (Result Error a) -> String -> String
replyOutcome decoder frame =
    case Decode.decodeString decoder frame of
        Ok result ->
            outcome result

        Err _ ->
            "malformed"


roundTrip : String -> Result String String
roundTrip text =
    Result.mapError Error.toString (Result.map Internals.encodeSubscription (Internals.decodeSubscription text))


badKey : String
badKey =
    Error.toString (Error.invalidInput "a push application key must be a 65-byte uncompressed P-256 point in base64url")


malformed : String
malformed =
    Error.toString (Error.invalidInput "a push subscription text is malformed")


pastCeiling : String
pastCeiling =
    Error.toString (Error.limitExceeded "a push subscription text is past its ceiling")


validKey : String
validKey =
    "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8"


receiver : String
receiver =
    "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"


auth : String
auth =
    "BTBZMqHH6r4Tts7J_aSIgg"


webOpen : String
webOpen =
    "{\"v\":1,\"kind\":\"web\",\"endpoint\":\"https://push.example.net/send/abc\",\"p256dh\":\"" ++ receiver ++ "\",\"auth\":\"" ++ auth ++ "\""


webText : String
webText =
    webOpen ++ "}"


webAmpersand : String
webAmpersand =
    String.replace "/send/abc" "/send/a\\u0026b" webText


apnsText : String
apnsText =
    "{\"v\":1,\"kind\":\"apns\",\"token\":\"" ++ String.repeat 8 "0a1b2c3d" ++ "\",\"env\":\"production\",\"p256dh\":\"" ++ receiver ++ "\",\"auth\":\"" ++ auth ++ "\"}"


fcmText : String
fcmText =
    "{\"v\":1,\"kind\":\"fcm\",\"token\":\"fcmToken:APA91b_x-Y0\",\"p256dh\":\"" ++ receiver ++ "\",\"auth\":\"" ++ auth ++ "\"}"


subscribedFrame : String -> String
subscribedFrame event =
    Encode.encode 0 (Encode.object [ ( "tag", Encode.string "push" ), ( "ok", Encode.bool True ), ( "event", Encode.string event ), ( "subscription", Encode.string webText ) ])


tests : List Test
tests =
    [ Test.suite "applicationKey"
        [ Test.test "a 65-byte point is a key" (\_ -> Test.equal "ok" (outcome (Push.applicationKey validKey)))
        , Test.test "a 64-byte value is refused" (\_ -> Test.equal badKey (outcome (Push.applicationKey "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A")))
        , Test.test "another point tag is refused" (\_ -> Test.equal badKey (outcome (Push.applicationKey "Bf4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8")))
        , Test.test "the standard alphabet is refused" (\_ -> Test.equal badKey (outcome (Push.applicationKey (String.replace "_" "/" validKey))))
        , Test.test "padding is refused" (\_ -> Test.equal badKey (outcome (Push.applicationKey (validKey ++ "="))))
        , Test.test "a second spelling is refused" (\_ -> Test.equal badKey (outcome (Push.applicationKey "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A9")))
        ]
    , Test.suite "subscriptionText"
        [ Test.test "a web subscription round-trips" (\_ -> Test.equal (Ok webText) (roundTrip webText))
        , Test.test "an apns subscription round-trips" (\_ -> Test.equal (Ok apnsText) (roundTrip apnsText))
        , Test.test "an fcm subscription round-trips" (\_ -> Test.equal (Ok fcmText) (roundTrip fcmText))
        , Test.test "another version is refused" (\_ -> Test.equal (Err malformed) (roundTrip (String.replace "\"v\":1" "\"v\":2" webText)))
        , Test.test "an unknown kind is refused" (\_ -> Test.equal (Err malformed) (roundTrip (String.replace "\"kind\":\"web\"" "\"kind\":\"mail\"" webText)))
        , Test.test "an endpoint with an escaped ampersand round-trips" (\_ -> Test.equal (Ok webAmpersand) (roundTrip webAmpersand))
        , Test.test "an endpoint with a bare ampersand is refused" (\_ -> Test.equal (Err malformed) (roundTrip (String.replace "\\u0026" "&" webAmpersand)))
        , Test.test "a plain http endpoint is refused" (\_ -> Test.equal (Err malformed) (roundTrip (String.replace "https://" "http://" webText)))
        , Test.test "a 15-byte secret is refused" (\_ -> Test.equal (Err malformed) (roundTrip (String.replace auth "BTBZMqHH6r4Tts7J_aSI" webText)))
        , Test.test "reordered keys are refused" (\_ -> Test.equal (Err malformed) (roundTrip ("{\"v\":1,\"kind\":\"web\",\"endpoint\":\"https://push.example.net/send/abc\",\"auth\":\"" ++ auth ++ "\",\"p256dh\":\"" ++ receiver ++ "\"}")))
        , Test.test "an extra key is refused" (\_ -> Test.equal (Err malformed) (roundTrip (webOpen ++ ",\"x\":1}")))
        , Test.test "a text under the ceiling is read" (\_ -> Test.equal (Err malformed) (roundTrip (webText ++ " ")))
        , Test.test "a text past the ceiling is refused unread" (\_ -> Test.equal (Err pastCeiling) (roundTrip (webText ++ String.repeat 4096 " ")))
        ]
    , Test.suite "replies"
        [ Test.test "a subscribed reply carries the subscription" (\_ -> Test.equal "ok" (replyOutcome Internals.subscribeReply (subscribedFrame "subscribed")))
        , Test.test "another event is refused" (\_ -> Test.equal "malformed" (replyOutcome Internals.subscribeReply (subscribedFrame "current")))
        , Test.test "an unsubscribed reply succeeds" (\_ -> Test.equal "ok" (replyOutcome Internals.unsubscribeReply "{\"tag\":\"push\",\"ok\":true,\"event\":\"unsubscribed\"}"))
        , Test.test "an untagged reply is refused" (\_ -> Test.equal "malformed" (replyOutcome Internals.unsubscribeReply "{\"ok\":true,\"event\":\"unsubscribed\"}"))
        , Test.test "another capability's reply is refused" (\_ -> Test.equal "malformed" (replyOutcome Internals.unsubscribeReply "{\"tag\":\"notification\",\"ok\":true,\"event\":\"unsubscribed\"}"))
        , Test.test "an unknown refusal code is refused" (\_ -> Test.equal "malformed" (replyOutcome Internals.unsubscribeReply "{\"tag\":\"push\",\"ok\":false,\"error\":\"nope\"}"))
@REFUSALS@        ]
    ]


main =
    Test.runMain tests
"#;

/// The low-level push module's source, as the stdlib compiles it.
const PUSH_INTERNALS_SOURCE: &str = include_str!("../../stdlib/Ipe/Browser/Push/Internals.ipe");

/// Every port event a push reply decoder waits for is an event the glue answers
/// with, and the push modules subscribe to no inbound frame the glue never sends:
/// a reply decoder waiting for an unsent event refuses every answer, and a `Sub`
/// over an unsent frame never fires.
#[test]
fn every_push_event_a_decoder_waits_for_is_one_the_glue_sends() {
    let glue = ipe_runtime_rust::js_port_glue::port_glue_js();
    let mut events = Vec::new();
    for piece in PUSH_INTERNALS_SOURCE.split("reply \"").skip(1) {
        let event = piece.split('"').next().unwrap_or_default();
        assert!(
            glue.contains(&format!("event: \"{event}\"")),
            "the glue never answers the push event {event:?}"
        );
        events.push(event);
    }
    assert_eq!(events, ["subscribed", "current", "unsubscribed"]);
    for source in [
        include_str!("../../stdlib/Ipe/Browser/Push.ipe"),
        PUSH_INTERNALS_SOURCE,
    ] {
        assert!(
            !source.contains("Js.subscribe") && !source.contains("Sub.Sub"),
            "a push inbound subscription has no frame producer in the glue"
        );
    }
}

/// The push sizes and version the stdlib parses by are the ones the runtime
/// glue checks: each is defined once in the Ipê source, with the runtime's value,
/// and each base64url length is the unpadded spelling of its byte length.
#[test]
fn push_stdlib_sizes_are_the_runtime_constants() {
    use ipe_runtime_rust::js_port_glue::{
        PUSH_APPLICATION_KEY_BYTES, PUSH_AUTH_SECRET_BYTES, PUSH_SUBSCRIPTION_VERSION,
    };
    let version = usize::try_from(PUSH_SUBSCRIPTION_VERSION).unwrap_or(usize::MAX);
    for (name, value) in [
        ("subscriptionVersion", version),
        ("pointBytes", PUSH_APPLICATION_KEY_BYTES),
        ("pointChars", (PUSH_APPLICATION_KEY_BYTES * 4).div_ceil(3)),
        ("authSecretBytes", PUSH_AUTH_SECRET_BYTES),
        ("authSecretChars", (PUSH_AUTH_SECRET_BYTES * 4).div_ceil(3)),
    ] {
        let head = format!("\n{name} =\n");
        assert_eq!(
            PUSH_INTERNALS_SOURCE.matches(head.as_str()).count(),
            1,
            "{name}"
        );
        let definition = format!("\n{name} : Int\n{name} =\n    {value}\n");
        assert_eq!(
            PUSH_INTERNALS_SOURCE.matches(definition.as_str()).count(),
            1,
            "{name} must be defined as {value}"
        );
    }
}

/// One test case per bridge refusal, naming the error the runtime defines for it.
fn push_refusal_cases() -> String {
    use ipe_runtime_rust::js_port_glue::native_bridge::{BridgeErrorKind, Reject};
    Reject::ALL
        .iter()
        .map(|reject| {
        let code = reject.as_str();
        let message = reject.message();
        let expected = match reject.error_kind() {
            BridgeErrorKind::PermissionDenied => "Error.permissionDenied".to_owned(),
            BridgeErrorKind::Unavailable => format!("(Error.unavailable \"{message}\")"),
            BridgeErrorKind::InvalidInput => format!("(Error.invalidInput \"{message}\")"),
            BridgeErrorKind::LimitExceeded => format!("(Error.limitExceeded \"{message}\")"),
        };
        format!(
            "        , Test.test \"the {code} refusal\" (\\_ -> Test.equal (Error.toString {expected}) \
             (replyOutcome Internals.unsubscribeReply \"{{\\\"tag\\\":\\\"push\\\",\\\"ok\\\":false,\\\"error\\\":\\\"{code}\\\"}}\"))\n"
        )
        })
        .collect::<Vec<_>>()
        .concat()
}

/// `Ipe.Browser.Push` parses keys and subscription texts in one spelling.
///
/// A malformed key, a second spelling of a subscription and an unknown reply
/// are refused beside a valid neighbour, and every bridge refusal decodes to
/// the error the runtime defines for its code. Gated on `IPE_E2E=1` — it builds
/// and runs the emitted test binary.
#[test]
fn push_parses_one_spelling_and_decodes_every_bridge_refusal() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the push test E2E");
        return Ok(());
    }
    let entry = PUSH_TEST_ENTRY.replace("@REFUSALS@", &push_refusal_cases());
    let dir = write_db_test_project("ipe_test_push", &entry)?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        ok,
        "the push test entry must pass, got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("all tests passed"),
        "the settled outcome must appear, got stdout:\n{stdout}"
    );
    Ok(())
}

/// Each `Ipe.Browser.*.Internals` module: its import alias, its frame tag, the
/// body of one frame its decoders accept, and the decoders it exposes.
const PORT_MODULES: &[(&str, &str, &str, &[&str])] = &[
    (
        "Battery",
        "battery",
        r#""ok":false,"error":"unavailable""#,
        &["inbound"],
    ),
    (
        "Camera",
        "camera",
        r#""ok":false,"error":"cancelled""#,
        &["inbound"],
    ),
    (
        "Channel",
        "channel",
        r#""event":"message","payload":"hello""#,
        &["inbound"],
    ),
    (
        "Clipboard",
        "clipboard",
        r#""ok":false,"error":"denied""#,
        &["inbound"],
    ),
    (
        "Connectivity",
        "connectivity",
        r#""ok":false,"error":"unavailable""#,
        &["inbound"],
    ),
    (
        "FilePicker",
        "file",
        r#""ok":false,"error":"cancelled""#,
        &["inbound"],
    ),
    ("Fullscreen", "fullscreen", r#""event":"ok""#, &["inbound"]),
    (
        "Gamepad",
        "gamepad",
        r#""event":"connected","index":0,"id":"pad""#,
        &["inbound"],
    ),
    (
        "Geolocation",
        "geolocation",
        r#""ok":false,"error":"denied""#,
        &["inbound"],
    ),
    (
        "MediaQuery",
        "media-query",
        r#""ok":false,"error":"unavailable""#,
        &["inbound"],
    ),
    (
        "Microphone",
        "microphone",
        r#""ok":false,"error":"denied""#,
        &["inbound"],
    ),
    (
        "Motion",
        "motion",
        r#""event":"reading","accelX":null,"accelY":null,"accelZ":null,"rotAlpha":null,"rotBeta":null,"rotGamma":null"#,
        &["inbound"],
    ),
    (
        "NetworkInfo",
        "network-info",
        r#""ok":false,"error":"unavailable""#,
        &["inbound"],
    ),
    (
        "Notification",
        "notification",
        r#""ok":false,"error":"denied""#,
        &["inbound", "permissionInbound"],
    ),
    (
        "Orientation",
        "orientation",
        r#""event":"reading","alpha":null,"beta":null,"gamma":null"#,
        &["inbound"],
    ),
    (
        "Permission",
        "permission",
        r#""ok":false,"error":"unavailable","name":"camera""#,
        &["inbound", "(inboundFor PermissionPort.Camera)"],
    ),
    (
        "Push",
        "push",
        r#""ok":false,"error":"denied""#,
        &["subscribeReply", "currentReply", "unsubscribeReply"],
    ),
    (
        "Recorder",
        "recorder",
        r#""event":"started","mime":"audio/webm""#,
        &["inbound"],
    ),
    (
        "ScreenOrientation",
        "screen-orientation",
        r#""event":"ok""#,
        &["inbound"],
    ),
    (
        "Share",
        "share",
        r#""ok":false,"error":"cancelled""#,
        &["inbound"],
    ),
    (
        "Speech",
        "speech",
        r#""ok":false,"error":"unavailable""#,
        &["inbound"],
    ),
    (
        "Storage",
        "storage",
        r#""ok":false,"error":"unavailable""#,
        &["inbound"],
    ),
    (
        "Vibration",
        "vibration",
        r#""ok":false,"error":"unavailable""#,
        &["inbound"],
    ),
    (
        "Visibility",
        "visibility",
        r#""ok":false,"error":"unavailable""#,
        &["inbound"],
    ),
    (
        "WakeLock",
        "wake-lock",
        r#""event":"acquired""#,
        &["inbound"],
    ),
    (
        "WebAuthn",
        "web-authn",
        r#""ok":false,"error":"denied""#,
        &["inbound"],
    ),
];

/// Forged frames no port decoder may accept: untagged denials, a tag of the
/// wrong type, and a tag hidden under `payload`.
const FORGED_FRAMES: &[(&str, &str)] = &[
    ("untagged-denied", r#"{"ok":false,"error":"denied"}"#),
    (
        "untagged-unavailable",
        r#"{"ok":false,"error":"unavailable"}"#,
    ),
    ("numeric-tag", r#"{"tag":1,"ok":false,"error":"denied"}"#),
    (
        "unknown-tag",
        r#"{"tag":"raw","ok":false,"error":"denied"}"#,
    ),
    (
        "payload-tag",
        r#"{"payload":{"tag":"geolocation","ok":true,"lat":1,"lng":1,"accuracy":1}}"#,
    ),
];

/// `text` as an Ipê string literal.
fn ipe_string(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// One `{ label = …, frame = … }` record line of an Ipê frame list.
fn frame_record(first: bool, label: &str, frame: &str) -> String {
    let lead = if first { "[" } else { "," };
    format!(
        "    {lead} {{ label = {}, frame = {} }}\n",
        ipe_string(label),
        ipe_string(frame)
    )
}

/// The test entry that feeds every port decoder every module's frame.
///
/// Each decoder must accept exactly its own module's tagged frame: never the
/// same frame untagged, never another capability's, never a forgery; and
/// `inboundFor` must accept exactly the frame naming its own permission.
fn port_tag_matrix_entry() -> String {
    use ipe_runtime_rust::js_port_glue::PERMISSION_NAMES;
    let mut source = vec![String::from("module Main exposing (main)\n\n")];
    for (alias, ..) in PORT_MODULES {
        source.push(format!(
            "import Ipe.Browser.{alias}.Internals as {alias}Port\n"
        ));
    }
    source.push(String::from(
        "import Ipe.Json.Decode as Decode\n\
         import Ipe.List as List\n\
         import Ipe.Result as Result exposing (Result(..))\n\
         import Ipe.Test as Test exposing (Test)\n\n\n\
         type alias Frame =\n    { label : String, frame : String }\n\n\n\
         accepts : Decode.Decoder a -> String -> Bool\n\
         accepts decoder frame =\n    \
         case Decode.decodeString decoder frame of\n        \
         Ok _ ->\n            True\n\n        \
         Err _ ->\n            False\n\n\n\
         accepted : List Frame -> (String -> Bool) -> List String\n\
         accepted pool accept =\n    \
         List.map (\\f -> f.label) (List.filter (\\f -> accept f.frame) pool)\n\n\n\
         frames : List Frame\nframes =\n",
    ));
    let mut first = true;
    for (_, tag, body, _) in PORT_MODULES {
        source.push(frame_record(
            first,
            tag,
            &format!("{{\"tag\":\"{tag}\",{body}}}"),
        ));
        first = false;
        source.push(frame_record(
            false,
            &format!("{tag}-untagged"),
            &format!("{{{body}}}"),
        ));
    }
    for (label, frame) in FORGED_FRAMES {
        source.push(frame_record(false, label, frame));
    }
    source.push("    ]\n\n\nnames : List Frame\nnames =\n".to_owned());
    let mut first = true;
    for (_, token) in PERMISSION_NAMES {
        let body = format!("\"ok\":false,\"error\":\"unavailable\",\"name\":\"{token}\"");
        source.push(frame_record(
            first,
            token,
            &format!("{{\"tag\":\"permission\",{body}}}"),
        ));
        first = false;
        source.push(frame_record(
            false,
            &format!("{token}-untagged"),
            &format!("{{{body}}}"),
        ));
        source.push(frame_record(
            false,
            &format!("{token}-as-geolocation"),
            &format!("{{\"tag\":\"geolocation\",{body}}}"),
        ));
    }
    source
        .push("    ]\n\n\ntests : List Test\ntests =\n    [ Test.suite \"tag gate\"\n".to_owned());
    let mut first = true;
    for (alias, tag, _, decoders) in PORT_MODULES {
        for decoder in *decoders {
            let lead = if first { "[" } else { "," };
            first = false;
            let expr = decoder.strip_prefix('(').map_or_else(
                || format!("{alias}Port.{decoder}"),
                |applied| format!("({alias}Port.{applied}"),
            );
            source.push(format!(
                "        {lead} Test.test {} (\\_ -> Test.equal [ {} ] (accepted frames (accepts {expr})))\n",
                ipe_string(&format!("{alias}.{decoder}")),
                ipe_string(tag),
            ));
        }
    }
    source.push("        ]\n    , Test.suite \"name gate\"\n".to_owned());
    let mut first = true;
    for (ctor, token) in PERMISSION_NAMES {
        let lead = if first { "[" } else { "," };
        first = false;
        source.push(format!(
            "        {lead} Test.test {} (\\_ -> Test.equal [ {} ] (accepted names (accepts (PermissionPort.inboundFor PermissionPort.{ctor}))))\n\
             \x20       , Test.test {} (\\_ -> Test.equal {} (PermissionPort.nameToken PermissionPort.{ctor}))\n",
            ipe_string(&format!("inboundFor {ctor}")),
            ipe_string(token),
            ipe_string(&format!("nameToken {ctor}")),
            ipe_string(token),
        ));
    }
    source.push("        ]\n    ]\n\n\nmain =\n    Test.runMain tests\n".to_owned());
    source.concat()
}

/// Every port decoder accepts only its own capability's tagged frames.
///
/// Each `Ipe.Browser.*.Internals` decoder is fed every module's accepted frame,
/// tagged and untagged, plus forgeries; it must accept exactly its own module's
/// tagged frame, and `inboundFor` exactly its own permission's. Gated on
/// `IPE_E2E=1` — it builds and runs the emitted test binary.
#[test]
fn every_port_decoder_accepts_only_its_own_tagged_frames() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the port tag matrix E2E");
        return Ok(());
    }
    let dir = write_db_test_project("ipe_test_port_tags", &port_tag_matrix_entry())?;

    let (ok, stdout, stderr) = run_ipe(&["test", &dir.to_string_lossy()])?;
    let _ = std::fs::remove_dir_all(&dir);
    assert!(
        ok,
        "the port tag matrix must pass, got stdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("all tests passed"),
        "the settled outcome must appear, got stdout:\n{stdout}"
    );
    Ok(())
}

/// The matrix covers every `Ipe.Browser.*.Internals` module and every
/// permission constructor, each frame tag once.
#[test]
fn the_port_tag_matrix_covers_every_module_and_permission() {
    let modules: std::collections::BTreeSet<&str> = ipe_stdlib::COMPILED_STD_MODULES
        .iter()
        .filter_map(|m| {
            m.dotted
                .strip_prefix("Ipe.Browser.")
                .and_then(|rest| rest.strip_suffix(".Internals"))
        })
        .filter(|api| !api.contains('.'))
        .collect();
    let matrix: std::collections::BTreeSet<&str> =
        PORT_MODULES.iter().map(|(alias, ..)| *alias).collect();
    assert_eq!(matrix, modules);
    let tags: std::collections::BTreeSet<&str> =
        PORT_MODULES.iter().map(|(_, tag, ..)| *tag).collect();
    assert_eq!(tags.len(), PORT_MODULES.len());
    for (alias, tag, ..) in PORT_MODULES {
        let capability = ipe_kernels::WebCapability::for_browser_module(&["Ipe", "Browser", alias]);
        assert_eq!(
            capability.map(ipe_kernels::WebCapability::as_str),
            Some(*tag),
            "{alias}"
        );
    }
    let entry = port_tag_matrix_entry();
    for (ctor, _) in ipe_runtime_rust::js_port_glue::PERMISSION_NAMES {
        let case = format!(
            "(accepted names (accepts (PermissionPort.inboundFor PermissionPort.{ctor}))))"
        );
        assert_eq!(entry.matches(case.as_str()).count(), 1, "{ctor}");
    }
}

/// Run the built `ipe` binary with `IPE_RUNTIME_VENDORED` set to `value`,
/// capturing `(success, stderr)`.
fn run_ipe_with_vendored_switch(
    args: &[&std::ffi::OsStr],
    value: &str,
) -> Result<(bool, String), Box<dyn Error>> {
    let out = Command::new(support::ipe_bin())
        .args(args)
        .env("IPE_RUNTIME_VENDORED", value)
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// A set `IPE_RUNTIME_VENDORED` outside its `0`/`1` grammar stops the command
/// before it writes anything: `ipe dev build` and `ipe test` both exit non-zero
/// naming the variable and its admitted spellings, and no output is created.
#[test]
fn an_unrecognised_vendored_switch_refuses_before_any_output() -> TestResult {
    let dir = crate::support::scratch_root().join(format!(
        "ipe_vendored_switch_refused_{}",
        std::process::id()
    ));
    e2e_support::scratch::fresh(&dir);
    write_project(&dir)?;
    std::fs::create_dir_all(dir.join("tests"))?;
    std::fs::copy(
        fixture("tests_pass.ipe"),
        dir.join("tests").join("Main.ipe"),
    )?;
    let out = dir.join("refused-out");
    let build = [
        std::ffi::OsStr::new("dev"),
        std::ffi::OsStr::new("build"),
        dir.as_os_str(),
        std::ffi::OsStr::new("--out"),
        out.as_os_str(),
    ];
    let test = [std::ffi::OsStr::new("test"), dir.as_os_str()];
    let mut outcomes = Vec::new();
    for args in [&build[..], &test[..]] {
        for value in ["true", "", " 1"] {
            outcomes.push((
                args.len(),
                value,
                run_ipe_with_vendored_switch(args, value)?,
            ));
        }
    }
    let out_exists = out.exists();
    let _ = std::fs::remove_dir_all(&dir);
    for (arity, value, (ok, stderr)) in &outcomes {
        assert!(
            !ok,
            "IPE_RUNTIME_VENDORED={value:?} must be refused ({arity} args)"
        );
        assert!(
            stderr.contains("IPE_RUNTIME_VENDORED") && stderr.contains("0, 1"),
            "the refusal must name the variable and its spellings, got stderr:\n{stderr}"
        );
    }
    assert!(
        !out_exists,
        "the refusal fires before any output is created"
    );
    Ok(())
}

/// Run `ipe` with `args`, `IPE_RUNTIME_DIR` set to `runtime_dir` when given,
/// and capture `(success, stderr)`, killing it at a deadline.
///
/// A refusal fires before any build or loop; a command still running at the
/// deadline is killed and reported as a success, so the caller's refusal
/// assertion fails rather than hangs.
fn run_ipe_refused_runtime(
    args: &[&std::ffi::OsStr],
    runtime_dir: Option<&Path>,
) -> Result<(bool, String), Box<dyn Error>> {
    let mut cmd = Command::new(support::ipe_bin());
    cmd.args(args)
        .env("NO_COLOR", "1")
        .env_remove("IPE_RUNTIME_DIR")
        .env_remove("IPE_RUNTIME_VENDORED")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    if let Some(dir) = runtime_dir {
        cmd.env("IPE_RUNTIME_DIR", dir);
    }
    let mut child = cmd.spawn()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break Some(status);
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        std::io::Read::read_to_string(&mut pipe, &mut stderr)?;
    }
    Ok((status.is_none_or(|s| s.success()), stderr))
}

/// A runtime root that does not prove is refused on every surface, with the
/// remedy that surface can act on.
///
/// `ipe dev build` and `ipe dev watch` take `--runtime <dir>` and name it;
/// `ipe test` has no `--runtime` and names `IPE_RUNTIME_DIR` alone. Each
/// refusal fires before any build, so this runs offline.
#[test]
fn a_runtime_root_that_does_not_prove_is_refused_with_the_surface_remedy() -> TestResult {
    let dir = crate::support::scratch_root()
        .join(format!("ipe_runtime_root_refused_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    write_project(&dir)?;
    std::fs::create_dir_all(dir.join("tests"))?;
    std::fs::copy(
        fixture("tests_pass.ipe"),
        dir.join("tests").join("Main.ipe"),
    )?;
    let bogus =
        ipe_test_temp::temp_root().join(format!("ipe_runtime_root_bogus_{}", std::process::id()));
    e2e_support::scratch::fresh(&bogus);
    std::fs::create_dir_all(&bogus)?;
    let out = dir.join("refused-out");
    let os = std::ffi::OsStr::new;
    let build = [
        os("dev"),
        os("build"),
        dir.as_os_str(),
        os("--out"),
        out.as_os_str(),
        os("--runtime"),
        bogus.as_os_str(),
    ];
    let watch = [
        os("dev"),
        os("watch"),
        dir.as_os_str(),
        os("--out"),
        out.as_os_str(),
        os("--runtime"),
        bogus.as_os_str(),
    ];
    let test = [os("test"), dir.as_os_str()];
    let with_flag = [
        ("dev build", run_ipe_refused_runtime(&build, None)?),
        ("dev watch", run_ipe_refused_runtime(&watch, None)?),
    ];
    let env_only = run_ipe_refused_runtime(&test, Some(&bogus))?;
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&bogus);
    for (surface, (ok, stderr)) in &with_flag {
        assert!(!ok, "`ipe {surface} --runtime <bogus>` must be refused");
        assert!(
            stderr.contains("not an Ipe runtime crate root") && stderr.contains("--runtime <dir>"),
            "`ipe {surface}` must refuse the root and offer `--runtime`, got stderr:\n{stderr}"
        );
    }
    let (ok, stderr) = &env_only;
    assert!(
        !ok,
        "`ipe test` under a bogus IPE_RUNTIME_DIR must be refused"
    );
    assert!(
        stderr.contains("not an Ipe runtime crate root")
            && stderr.contains("IPE_RUNTIME_DIR")
            && !stderr.contains("--runtime"),
        "`ipe test` must offer IPE_RUNTIME_DIR alone, got stderr:\n{stderr}"
    );
    Ok(())
}

/// A vendored `ipe test` outside any checkout runs on the embedded runtime.
///
/// The project lives under the OS temp root, `IPE_RUNTIME_DIR` is unset and
/// `IPE_HOME` is an empty directory: the tests run and pass, and nothing is
/// written under `IPE_HOME/runtime`. Gated on `IPE_E2E=1` — it builds and runs
/// the emitted test binary.
#[test]
fn a_vendored_test_outside_a_checkout_runs_on_the_embedded_runtime() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the vendored outside-checkout E2E");
        return Ok(());
    }
    let base = ipe_test_temp::temp_root()
        .join(format!("ipe_test_vendored_outside_{}", std::process::id()));
    e2e_support::scratch::fresh(&base);
    let project = base.join("project");
    write_project(&project)?;
    std::fs::create_dir_all(project.join("tests"))?;
    std::fs::copy(
        fixture("tests_pass.ipe"),
        project.join("tests").join("Main.ipe"),
    )?;
    let home = base.join("home");
    std::fs::create_dir_all(&home)?;
    let cache = base.join("cache");
    std::fs::create_dir_all(&cache)?;

    let mut cmd = ipe_test_command(&project, &cache);
    cmd.current_dir(&base)
        .env("IPE_RUNTIME_VENDORED", "1")
        .env("IPE_HOME", &home)
        .env_remove("IPE_RUNTIME_DIR");
    let (ok, stdout, stderr) = run_captured(cmd)?;
    let runtime_written = home.join("runtime").exists();
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        ok,
        "a vendored test run outside a checkout must pass, got stderr:\n{stderr}"
    );
    assert!(
        stdout.contains("all tests passed"),
        "the settled outcome must appear, got stdout:\n{stdout}"
    );
    assert!(
        !runtime_written,
        "a vendored test run must write nothing under IPE_HOME/runtime"
    );
    Ok(())
}

/// The probe line an override's `src/basics.rs` gains, holding `value`.
fn probe_line(value: u32) -> String {
    format!("\npub const IPE_PROBE: u32 = {value};\n")
}

/// Copy the runtime crate `from` to `to`, leaving out the root `tests` and
/// `target` directories the capture skips, and pin its version to this
/// compiler's so the copy stands outside the workspace it inherits from.
fn copy_runtime_crate(from: &Path, to: &Path) -> Result<(), Box<dyn Error>> {
    let mut pending = vec![(from.to_path_buf(), to.to_path_buf(), 0_usize)];
    let mut visited = 0_usize;
    while let Some((src, dst, depth)) = pending.pop() {
        visited += 1;
        assert!(visited < 100_000, "the runtime crate is unbounded");
        std::fs::create_dir_all(&dst)?;
        for entry in std::fs::read_dir(&src)? {
            let entry = entry?;
            let name = entry.file_name();
            if depth == 0 && (name == "tests" || name == "target") {
                continue;
            }
            let kind = entry.file_type()?;
            if kind.is_dir() {
                pending.push((entry.path(), dst.join(&name), depth + 1));
            } else if kind.is_file() {
                std::fs::copy(entry.path(), dst.join(&name))?;
            } else {
                return Err(format!("unexpected entry {}", entry.path().display()).into());
            }
        }
    }
    let manifest = to.join("Cargo.toml");
    let text = std::fs::read_to_string(&manifest)?;
    let pinned = text.replacen(
        "version.workspace = true",
        &format!("version = \"{}\"", env!("CARGO_PKG_VERSION")),
        1,
    );
    assert_ne!(pinned, text, "the runtime manifest inherits its version");
    std::fs::write(&manifest, pinned)?;
    Ok(())
}

/// Every compiled rlib of the library `lib` in any profile of `target`.
fn rlibs_in_any_profile(target: &Path, lib: &str) -> Result<Vec<PathBuf>, Box<dyn Error>> {
    let prefix = format!("lib{lib}-");
    let mut found = Vec::new();
    for profile in ["debug", "release"] {
        let deps = target.join(profile).join("deps");
        if !deps.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&deps)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with(&prefix)
                && entry.path().extension().is_some_and(|ext| ext == "rlib")
            {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    Ok(found)
}

/// An `ipe dev build` of `project` into `out`, building in `target` with
/// `cache/home` as `IPE_HOME`.
fn dev_build_command(
    project: &Path,
    out: &Path,
    cache: &Path,
    target: &e2e_support::target::BuildTarget,
) -> Command {
    let mut cmd = e2e_support::target::ipe_command(&support::ipe_bin(), target);
    cmd.arg("dev")
        .arg("build")
        .arg(project)
        .arg("--out")
        .arg(out)
        .env("XDG_CACHE_HOME", cache)
        .env("IPE_HOME", cache.join("home"))
        .env("CARGO_BUILD_RUSTC_WRAPPER", "")
        .env("RUSTC_WRAPPER", "")
        .env("NO_COLOR", "1");
    cmd
}

/// [`dev_build_command`] run against the override `runtime`, under the emit
/// model `vendored` names.
fn dev_build_with_override(
    project: &Path,
    out: &Path,
    runtime: &Path,
    cache: &Path,
    target: &e2e_support::target::BuildTarget,
    vendored: bool,
) -> Result<(bool, String, String), Box<dyn Error>> {
    let mut cmd = dev_build_command(project, out, cache, target);
    cmd.env("IPE_RUNTIME_DIR", runtime);
    if vendored {
        cmd.env("IPE_RUNTIME_VENDORED", "1");
    } else {
        cmd.env_remove("IPE_RUNTIME_VENDORED");
    }
    run_captured(cmd)
}

/// The one `basics.rs` the emitted crate under `rust` links.
///
/// A vendored crate carries it under `src/ipe_runtime/`. A linked development
/// crate names the shared runtime directory under `home/runtime/`: the one
/// `shared-` entry whose path the crate's manifest holds. Off unix no private
/// shared directory is proven, so the crate bundles its runtime beside it.
fn linked_basics(rust: &Path, home: &Path, vendored: bool) -> Result<PathBuf, Box<dyn Error>> {
    if vendored {
        return Ok(rust.join("src").join("ipe_runtime").join("basics.rs"));
    }
    if !cfg!(unix) {
        return Ok(rust.join("ipe_runtime_dep").join("src").join("basics.rs"));
    }
    let manifest = std::fs::read_to_string(rust.join("Cargo.toml"))?;
    let mut named = Vec::new();
    for entry in std::fs::read_dir(home.join("runtime"))? {
        let path = entry?.path();
        let shared = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("shared-"));
        if shared && path.to_str().is_some_and(|text| manifest.contains(text)) {
            named.push(path);
        }
    }
    match named.as_slice() {
        [dir] => Ok(dir.join("src").join("basics.rs")),
        _ => Err(
            format!("the manifest names {named:?} of the shared directories:\n{manifest}").into(),
        ),
    }
}

/// An override edited with its mtime pinned back is rebuilt from its new bytes.
///
/// Build 1 links the override holding `IPE_PROBE = 1`. The probe is then
/// flipped to `2`, the file given back its old modification time and every
/// build record moved a day ahead, so no timestamp shows the edit. Build 2
/// links `2`, and on the linked model cargo compiles a second runtime unit
/// from a second shared runtime directory: the directory's name and the
/// bundle's version stamp both carry the captured content.
fn an_override_edit_is_rebuilt(name: &str, vendored: bool) -> TestResult {
    let base = ipe_test_temp::temp_root().join(format!("{name}_{}", std::process::id()));
    e2e_support::scratch::fresh(&base);
    let runtime = base.join("override");
    copy_runtime_crate(&e2e_support::require_runtime_crate(), &runtime)?;
    let probed = runtime.join("src").join("basics.rs");
    let original = std::fs::read_to_string(&probed)?;
    std::fs::write(&probed, format!("{original}{}", probe_line(1)))?;
    let project = base.join("project");
    write_project(&project)?;
    let out = base.join("out");
    let cache = base.join("cache");
    std::fs::create_dir_all(&cache)?;
    let target = e2e_support::target::BuildTarget::Isolated(e2e_support::target::isolated(
        e2e_support::target::IsolationReason::FixedPackageName,
    )?);
    let rust = out.join("rust");
    let home = cache.join("home");

    let (ok, _, stderr) =
        dev_build_with_override(&project, &out, &runtime, &cache, &target, vendored)?;
    assert!(ok, "build 1 must succeed, got stderr:\n{stderr}");
    let bundled = linked_basics(&rust, &home, vendored)?;
    assert!(
        vendored || !cfg!(unix) || !rust.join("ipe_runtime_dep").exists(),
        "a linked development build bundles no runtime beside its crate"
    );
    assert!(
        std::fs::read_to_string(&bundled)?.contains(&probe_line(1)),
        "build 1 bundles the override's bytes at {}",
        bundled.display()
    );
    let first = rlibs_in_any_profile(target.path(), "ipe_runtime_rust")?;
    assert_eq!(
        first.len(),
        usize::from(!vendored),
        "build 1 compiles a runtime unit only when linked, got {first:?}"
    );

    let pinned = std::fs::metadata(&probed)?.modified()?;
    std::fs::write(&probed, format!("{original}{}", probe_line(2)))?;
    std::fs::File::options()
        .write(true)
        .open(&probed)?
        .set_modified(pinned)?;
    age_build_records_forward(target.path())?;
    age_build_records_forward(&out)?;

    let (ok, _, stderr) =
        dev_build_with_override(&project, &out, &runtime, &cache, &target, vendored)?;
    assert!(ok, "build 2 must succeed, got stderr:\n{stderr}");
    let rebundled = linked_basics(&rust, &home, vendored)?;
    let text = std::fs::read_to_string(&rebundled)?;
    assert!(
        text.contains(&probe_line(2)) && !text.contains(&probe_line(1)),
        "build 2 links the edited override, never build 1's capture"
    );
    assert!(
        vendored || !cfg!(unix) || rebundled != bundled,
        "the edited override is linked from a directory of its own"
    );
    if !vendored {
        let second = rlibs_in_any_profile(target.path(), "ipe_runtime_rust")?;
        assert!(
            second.len() == 2 && first.iter().all(|rlib| second.contains(rlib)),
            "build 2 compiles a runtime unit of its own, got {second:?} after {first:?}"
        );
    }
    drop(target);
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}

/// A linked `ipe dev build` recompiles an override edited under a pinned mtime.
#[test]
fn a_linked_override_edited_under_a_pinned_mtime_recompiles_the_runtime() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the linked override freshness E2E");
        return Ok(());
    }
    an_override_edit_is_rebuilt("ipe_override_linked", false)
}

/// A vendored `ipe dev build` re-vendors an override edited under a pinned mtime.
#[test]
fn a_vendored_override_edited_under_a_pinned_mtime_is_revendored() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the vendored override freshness E2E");
        return Ok(());
    }
    an_override_edit_is_rebuilt("ipe_override_vendored", true)
}

/// Build the project `base/name`, whose `main` prints `name`, against the
/// embedded runtime, returning the `basics.rs` its crate links.
#[cfg(unix)]
fn dev_build_embedded(
    base: &Path,
    name: &str,
    target: &e2e_support::target::BuildTarget,
) -> Result<PathBuf, Box<dyn Error>> {
    let project = base.join(name);
    write_project(&project)?;
    let main = project.join("src").join("Main.ipe");
    let source = std::fs::read_to_string(&main)?;
    let edited = source.replacen("\"verified\"", &format!("\"{name}\""), 1);
    assert_ne!(edited, source, "the fixture prints the greeting to replace");
    std::fs::write(&main, edited)?;
    let out = base.join(format!("{name}-out"));
    let cache = base.join("cache");
    std::fs::create_dir_all(&cache)?;

    let mut cmd = dev_build_command(&project, &out, &cache, target);
    cmd.env_remove("IPE_RUNTIME_DIR")
        .env_remove("IPE_RUNTIME_VENDORED");
    let (ok, _, stderr) = run_captured(cmd)?;
    assert!(
        ok,
        "the build of {name} must succeed, got stderr:\n{stderr}"
    );

    let rust = out.join("rust");
    assert!(
        !rust.join("ipe_runtime_dep").exists(),
        "a linked development build bundles no runtime beside its crate"
    );
    linked_basics(&rust, &cache.join("home"), false)
}

/// Two projects with the same features, built into one target, share one
/// runtime unit: the second `ipe dev build` leaves the first's rlib alone.
///
/// Both link the embedded runtime from one shared directory under `IPE_HOME`.
/// Off unix each crate bundles its own runtime, so no unit is shared there.
#[cfg(unix)]
#[test]
fn a_second_project_reuses_the_runtime_unit_of_the_first() -> TestResult {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        eprintln!("skipping: set IPE_E2E=1 to run the second-project reuse E2E");
        return Ok(());
    }
    let base =
        ipe_test_temp::temp_root().join(format!("ipe_second_project_{}", std::process::id()));
    e2e_support::scratch::fresh(&base);
    let target = e2e_support::target::BuildTarget::Isolated(e2e_support::target::isolated(
        e2e_support::target::IsolationReason::FixedPackageName,
    )?);

    let first_linked = dev_build_embedded(&base, "first", &target)?;
    let first = rlibs_in_any_profile(target.path(), "ipe_runtime_rust")?;
    let [unit] = first.as_slice() else {
        return Err(format!("the first build compiles one runtime rlib, got {first:?}").into());
    };
    let built = std::fs::metadata(unit)?.modified()?;

    let second_linked = dev_build_embedded(&base, "second", &target)?;
    assert_eq!(
        second_linked, first_linked,
        "both projects link one shared runtime directory"
    );
    let second = rlibs_in_any_profile(target.path(), "ipe_runtime_rust")?;
    assert_eq!(second, first, "the second project reuses the runtime rlib");
    assert_eq!(
        std::fs::metadata(unit)?.modified()?,
        built,
        "the second project must not rebuild the runtime rlib"
    );
    drop(target);
    let _ = std::fs::remove_dir_all(&base);
    Ok(())
}
