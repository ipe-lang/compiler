//! `ipe check lint` (+ `--fix`) — a golden per rule (fixture → findings) plus the
//! `--fix` rewrite and idempotence for the one fixable rule.
//!
//! Each fixture exercises exactly one rule, linted as the `src/Main.ipe` of a
//! fresh project run from its root. The findings assertion pins the rule name
//! and the offending source location; the `--fix` assertion pins the exact
//! rewritten source and that a second `--fix` pass changes nothing.

use std::error::Error;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

mod support;

type TestResult = Result<(), Box<dyn Error>>;

/// A per-test counter so each scratch directory is unique within this process.
static NEXT: AtomicU32 = AtomicU32::new(0);

/// A fresh, empty scratch directory unique to this process and call.
fn scratch(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir =
        crate::support::scratch_root().join(format!("ipe_lint_{tag}_{}_{n}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Absolute path to a fixture under `tests/fixtures/lint`.
fn fixture(name: &str) -> PathBuf {
    support::manifest_dir()
        .join("tests/fixtures/lint")
        .join(name)
}

/// Run `ipe` and capture `(success, stdout, stderr)`.
fn run_ipe(args: &[&str]) -> Result<(bool, String, String), Box<dyn Error>> {
    let out = Command::new(support::ipe_bin()).args(args).output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// Run `ipe` in `dir` with `NO_COLOR=1` and capture `(success, stdout, stderr)`.
fn run_ipe_in(dir: &Path, args: &[&str]) -> Result<(bool, String, String), Box<dyn Error>> {
    let out = Command::new(support::ipe_bin())
        .args(args)
        .current_dir(dir)
        .env("NO_COLOR", "1")
        .output()?;
    Ok((
        out.status.success(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

/// A fresh project holding each `(path under src/, source)` of `modules`, by its canonical path.
fn project(tag: &str, modules: &[(&str, &str)]) -> Result<PathBuf, Box<dyn Error>> {
    let dir = std::fs::canonicalize(scratch(tag)?)?;
    std::fs::write(dir.join("package.ipe"), support::package_ipe(tag))?;
    for (rel, source) in modules {
        let path = dir.join("src").join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, source)?;
    }
    Ok(dir)
}

/// A fresh project whose `src/Main.ipe` is the lint fixture `name`.
fn fixture_project(tag: &str, name: &str) -> Result<PathBuf, Box<dyn Error>> {
    let source = std::fs::read_to_string(fixture(name))?;
    project(tag, &[("Main.ipe", &source)])
}

/// Lint one fixture as its own project's `src/Main.ipe` and return the stdout.
fn lint(fixture_name: &str) -> Result<String, Box<dyn Error>> {
    let dir = fixture_project("rule", fixture_name)?;
    let (_ok, stdout, _stderr) = run_ipe_in(&dir, &["check", "lint"])?;
    Ok(stdout)
}

#[test]
fn prim_param_flags_a_bare_port_int() -> TestResult {
    let out = lint("prim_param.ipe")?;
    assert!(
        out.contains("lint/prim-param"),
        "prim-param must fire:\n{out}"
    );
    assert!(
        out.contains("Ipe.Net.fromInt") && out.contains("Ipe.Net.Port"),
        "prim-param must name the entry seen and the newtype it yields:\n{out}"
    );
    assert!(
        out.contains(":7:"),
        "the finding points at the signature line:\n{out}"
    );
    Ok(())
}

/// The resolver, not the spelling, names the entry: an `Ipe.Path` import under
/// the alias `P` still yields `Ipe.Path.fromString`.
#[test]
fn prim_param_resolves_an_aliased_qualifier() -> TestResult {
    let dir = project(
        "aliased",
        &[(
            "Main.ipe",
            "module Main exposing (open)\n\nimport Ipe.Path as P\nimport Ipe.Result exposing (Result(..))\n\n\n\
             open : String -> Bool\nopen p =\n    case P.fromString p of\n        Ok _ ->\n            True\n\n        Err _ ->\n            False\n",
        )],
    )?;
    let (_ok, out, err) = run_ipe_in(&dir, &["check", "lint"])?;
    assert!(
        out.contains("lint/prim-param") && out.contains("Ipe.Path.fromString"),
        "the aliased entry is resolved:\n{out}{err}"
    );
    assert!(
        out.contains(":7:"),
        "the finding points at the signature line:\n{out}"
    );
    Ok(())
}

/// A same-module function spelled like an entry is not the entry.
#[test]
fn prim_param_ignores_a_local_from_string() -> TestResult {
    let dir = project(
        "local-entry",
        &[(
            "Main.ipe",
            "module Main exposing (open)\n\n\n\
             fromString : String -> Int\nfromString s =\n    0\n\n\n\
             open : String -> Int\nopen p =\n    fromString p\n",
        )],
    )?;
    let (_ok, out, err) = run_ipe_in(&dir, &["check", "lint"])?;
    assert!(
        !out.contains("lint/prim-param"),
        "a local `fromString` is no evidence:\n{out}{err}"
    );
    Ok(())
}

/// A lint over an import cycle reports the cycle's outcome and never panics:
/// the resolver is not demanded on a cyclic graph.
#[test]
fn lint_of_an_import_cycle_does_not_panic() -> TestResult {
    let dir = project(
        "cycle",
        &[
            (
                "Main.ipe",
                "module Main exposing (main)\n\nimport A\n\n\nmain : Int\nmain =\n    A.a\n",
            ),
            (
                "A.ipe",
                "module A exposing (a)\n\nimport Main\n\n\na : Int\na =\n    1\n",
            ),
        ],
    )?;
    let (_ok, out, err) = run_ipe_in(&dir, &["check", "lint"])?;
    assert!(
        !err.contains("panicked") && !out.contains("panicked"),
        "an import cycle must not panic the linter:\n{out}{err}"
    );
    Ok(())
}

/// Whether `ty` is the bare builtin `spelling`: unqualified, one segment, no arguments.
fn is_named(
    interner: &ipe_intern::Interner,
    ty: &ipe_syntax::TypeAnnotation,
    spelling: &str,
) -> bool {
    matches!(
        ty,
        ipe_syntax::TypeAnnotation::TType(qualifier, segments, args)
            if interner.resolve(*qualifier).is_none_or(str::is_empty)
                && args.is_empty()
                && matches!(segments.as_slice(), [only] if interner.resolve(*only) == Some(spelling))
    )
}

/// Every `prim-param` entry is a function its stdlib module declares as taking
/// the entry's bare primitive and yielding the entry's newtype, directly for a
/// unit pick or as the last argument of `Result`/`Maybe` for a parse.
#[test]
fn entries_match_the_stdlib() -> TestResult {
    use ipe_lint::prim_param::{ENTRIES, EntryKind};
    use ipe_syntax::TypeAnnotation;
    for entry in ENTRIES {
        let segments: Vec<String> = entry.module.iter().map(|s| (*s).to_owned()).collect();
        let source = ipe_stdlib::compiled_std_source_segments(&segments)
            .ok_or_else(|| format!("{} is no compiled stdlib module", entry.module.join(".")))?;
        let mut interner = ipe_intern::Interner::new();
        let parsed = ipe_parse::parse_module(source, &mut interner)
            .map_err(|_| format!("{} does not parse", entry.module.join(".")))?;
        let annotation = parsed
            .values
            .iter()
            .find(|value| interner.resolve(value.value.name.value) == Some(entry.function))
            .and_then(|value| value.value.type_annotation.as_ref())
            .ok_or_else(|| {
                format!(
                    "{} has no annotated declaration",
                    entry.qualified_function()
                )
            })?;
        let TypeAnnotation::TLambda(param, result) = &annotation.value else {
            return Err(format!("{} is not a function", entry.qualified_function()).into());
        };
        assert!(
            is_named(&interner, param, entry.bare.spelling()),
            "{} must take a bare `{}`",
            entry.qualified_function(),
            entry.bare.spelling()
        );
        let produced = match (entry.kind, result.as_ref()) {
            (EntryKind::Unit, ty) => is_named(&interner, ty, entry.newtype),
            (EntryKind::Parse, TypeAnnotation::TType(_, wrapper, args)) => {
                matches!(wrapper.as_slice(), [only] if matches!(interner.resolve(*only), Some("Result" | "Maybe")))
                    && args
                        .last()
                        .is_some_and(|ty| is_named(&interner, ty, entry.newtype))
            }
            (EntryKind::Parse, _) => false,
        };
        assert!(
            produced,
            "{} must yield `{}` as its kind {:?} says",
            entry.qualified_function(),
            entry.newtype,
            entry.kind
        );
    }
    Ok(())
}

#[test]
fn adjacent_bools_flags_two_bools() -> TestResult {
    let out = lint("adjacent_bools.ipe")?;
    assert!(
        out.contains("lint/adjacent-bools"),
        "adjacent-bools must fire:\n{out}"
    );
    assert!(
        out.contains("2 adjacent `Bool`"),
        "the message states the run length:\n{out}"
    );
    Ok(())
}

#[test]
fn wrapper_consistency_flags_the_bare_sibling() -> TestResult {
    let out = lint("wrapper_consistency.ipe")?;
    assert!(
        out.contains("lint/wrapper-consistency"),
        "wrapper-consistency must fire:\n{out}"
    );
    assert!(
        out.contains("sibling APIs wrap it as `Port`"),
        "the message names the established wrapper:\n{out}"
    );
    // Only the bare `probe` (line 14) is flagged, not the two consistent siblings.
    assert!(
        out.contains(":14:"),
        "only the bare sibling is flagged:\n{out}"
    );
    Ok(())
}

#[test]
fn unsafe_convention_flags_the_unsafe_call() -> TestResult {
    let out = lint("unsafe_convention.ipe")?;
    assert!(
        out.contains("lint/unsafe-convention"),
        "unsafe-convention must fire:\n{out}"
    );
    assert!(
        out.contains("unsafeFromInt"),
        "the finding names the escape hatch:\n{out}"
    );
    Ok(())
}

#[test]
fn prefer_pipeline_reports_and_fixes() -> TestResult {
    // Report: the rule fires with the pipeline suggestion.
    let out = lint("prefer_pipeline.ipe")?;
    assert!(
        out.contains("lint/prefer-pipeline"),
        "prefer-pipeline must fire:\n{out}"
    );
    assert!(
        out.contains("records |> List.filter live |> List.map fmt"),
        "the suggested pipeline is exact:\n{out}"
    );

    // Fix: the nested call is rewritten to the pipeline, verbatim.
    let dir = fixture_project("fix", "prefer_pipeline.ipe")?;
    let path = dir.join("src/Main.ipe");
    let (ok, stdout, _e) = run_ipe_in(&dir, &["check", "lint", "--fix", "src/Main.ipe"])?;
    assert!(ok, "a warn-only --fix exits 0:\n{stdout}");
    let fixed = std::fs::read_to_string(&path)?;
    assert!(
        fixed.contains("records |> List.filter live |> List.map fmt"),
        "the fix rewrote the nested call:\n{fixed}"
    );
    assert!(
        !fixed.contains("(List.map fmt (List.filter"),
        "the nested form is gone:\n{fixed}"
    );

    // Idempotence: a second --fix pass changes nothing.
    let (_ok2, stdout2, _e2) = run_ipe_in(&dir, &["check", "lint", "--fix", "src/Main.ipe"])?;
    assert!(
        stdout2.contains("no machine-applicable fixes"),
        "re-running --fix finds nothing:\n{stdout2}"
    );
    Ok(())
}

#[test]
fn inline_suppression_silences_a_site() -> TestResult {
    let dir = project(
        "suppress",
        &[(
            "Main.ipe",
            "module Main exposing (render)\n\n-- ipe-lint: allow adjacent-bools\nrender : Bool -> Bool -> String\nrender a b =\n    \"x\"\n",
        )],
    )?;
    let (_ok, stdout, _e) = run_ipe_in(&dir, &["check", "lint", "src/Main.ipe"])?;
    assert!(
        stdout.contains("no findings"),
        "inline suppression silences the only finding:\n{stdout}"
    );
    Ok(())
}

#[test]
fn deny_gate_exits_nonzero() -> TestResult {
    let dir = scratch("gate")?;
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("src/Main.ipe"),
        "module Main exposing (render)\n\nrender : Bool -> Bool -> String\nrender a b =\n    \"x\"\n",
    )?;
    std::fs::write(
        dir.join("package.ipe"),
        "module Package exposing (package)\n\npackage = { name = \"gated\" }\n",
    )?;
    std::fs::write(
        dir.join("lint.ipe"),
        "module Lint exposing (lint)\n\nlint = Lint.config |> Lint.deny \"adjacent-bools\"\n",
    )?;
    let (ok, _stdout, _e) = run_ipe(&["check", "lint", &dir.to_string_lossy()])?;
    assert!(
        !ok,
        "a surviving denied finding fails the gate (non-zero exit)"
    );
    Ok(())
}

#[test]
fn check_lint_without_fix_writes_nothing() -> TestResult {
    let dir = fixture_project("read-only", "prefer_pipeline.ipe")?;
    let main = dir.join("src").join("Main.ipe");
    let before = std::fs::read(&main)?;
    let (ok, stdout, stderr) = run_ipe_in(&dir, &["check", "lint"])?;
    assert!(ok, "a warn-only lint exits 0:\n{stdout}{stderr}");
    assert_eq!(std::fs::read(&main)?, before);
    assert!(!dir.join(".ipe-backup").exists(), "no backup without --fix");
    Ok(())
}

#[test]
fn check_lint_fix_exits_nonzero_while_a_denied_finding_is_left() -> TestResult {
    let dir = project(
        "fix-gate",
        &[(
            "Main.ipe",
            "module Main exposing (render)\n\nrender : Bool -> Bool -> String\nrender a b =\n    \"x\"\n",
        )],
    )?;
    std::fs::write(
        dir.join("lint.ipe"),
        "module Lint exposing (lint)\n\nlint = Lint.config |> Lint.deny \"adjacent-bools\"\n",
    )?;
    let (ok, stdout, stderr) = run_ipe_in(&dir, &["check", "lint", "--fix"])?;
    assert!(!ok, "the exit status is the check's:\n{stdout}{stderr}");
    Ok(())
}

/// A tripped gate under `--json` is one record, its status `error`: the verdict
/// is the record, so nothing else is written on either stream.
#[test]
fn a_tripped_gate_under_json_is_one_error_status_record() -> TestResult {
    let dir = project(
        "gatejson",
        &[(
            "Main.ipe",
            "module Main exposing (render)\n\nrender : Bool -> Bool -> String\nrender a b =\n    \"x\"\n",
        )],
    )?;
    std::fs::write(
        dir.join("lint.ipe"),
        "module Lint exposing (lint)\n\nlint = Lint.config |> Lint.deny \"adjacent-bools\"\n",
    )?;
    let (ok, stdout, stderr) = run_ipe_in(&dir, &["check", "lint", "--json"])?;
    assert!(!ok, "a tripped gate exits non-zero");
    assert!(
        stdout.starts_with(
            "{\"schema\":\"ipe.cli.check-lint/1\",\"status\":\"error\",\"command\":\"check lint\",\"payload\":{"
        ),
        "{stdout}"
    );
    assert!(stdout.contains("\"gate_tripped\":true"), "{stdout}");
    assert_eq!(stdout.lines().count(), 1, "one record:\n{stdout}");
    assert!(stderr.is_empty(), "the record is the verdict:\n{stderr}");
    Ok(())
}

#[test]
fn unknown_rule_in_config_fails_closed() -> TestResult {
    let dir = scratch("badcfg")?;
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("src/Main.ipe"),
        "module Main exposing (main)\n\nmain = 0\n",
    )?;
    std::fs::write(
        dir.join("package.ipe"),
        "module Package exposing (package)\n\npackage = { name = \"badcfg\" }\n",
    )?;
    std::fs::write(
        dir.join("lint.ipe"),
        "module Lint exposing (lint)\n\nlint = Lint.config |> Lint.deny \"no-such-rule\"\n",
    )?;
    let (ok, _stdout, stderr) = run_ipe(&["check", "lint", &dir.to_string_lossy()])?;
    assert!(!ok, "an unknown rule name must fail closed");
    assert!(
        stderr.contains("not a known lint rule"),
        "the rejection names the problem:\n{stderr}"
    );
    Ok(())
}

/// A scratch project with a lint-clean `Main` and a manifest, but no `lint.ipe`.
fn project_without_lint_config(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    let dir = scratch(tag)?;
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("src/Main.ipe"),
        "module Main exposing (main)\n\nmain = 0\n",
    )?;
    std::fs::write(
        dir.join("package.ipe"),
        "module Package exposing (package)\n\npackage = { name = \"refused\" }\n",
    )?;
    Ok(dir)
}

/// Run `ipe check lint <dir>` and require the typed not-a-regular-file refusal for its `lint.ipe`.
#[cfg(unix)]
fn assert_lint_config_refused(dir: &std::path::Path) -> Result<String, Box<dyn Error>> {
    let (ok, _stdout, stderr) = run_ipe(&["check", "lint", &dir.to_string_lossy()])?;
    assert!(!ok, "a non-regular lint.ipe must fail closed:\n{stderr}");
    assert!(
        stderr.contains("lint.ipe") && stderr.contains("not a regular file"),
        "the refusal names lint.ipe as not a regular file:\n{stderr}"
    );
    Ok(stderr)
}

#[test]
fn a_directory_lint_config_is_refused() -> TestResult {
    let dir = project_without_lint_config("cfgdir")?;
    std::fs::create_dir_all(dir.join("lint.ipe"))?;
    #[cfg(unix)]
    assert_lint_config_refused(&dir)?;
    #[cfg(not(unix))]
    {
        let (ok, _stdout, stderr) = run_ipe(&["check", "lint", &dir.to_string_lossy()])?;
        assert!(!ok, "a directory lint.ipe must fail closed:\n{stderr}");
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_symlinked_lint_config_is_refused_not_followed() -> TestResult {
    let dir = project_without_lint_config("cfglink")?;
    let outside = scratch("cfglink_target")?.join("lint.ipe");
    std::fs::write(
        &outside,
        "module Lint exposing (lint)\n\nlint = Lint.config |> Lint.deny \"out-of-root-marker\"\n",
    )?;
    std::os::unix::fs::symlink(&outside, dir.join("lint.ipe"))?;
    let stderr = assert_lint_config_refused(&dir)?;
    assert!(
        !stderr.contains("out-of-root-marker"),
        "the link target is never read:\n{stderr}"
    );
    Ok(())
}

/// Human `ipe check lint <file>` output is the one screen frame.
///
/// The product header, then every line in the two-space gutter; `NO_COLOR` output carries no colour.
#[test]
fn human_output_is_framed_and_guttered() -> TestResult {
    let dir = fixture_project("framed", "prim_param.ipe")?;
    let (_ok, stdout, _e) = run_ipe_in(&dir, &["check", "lint"])?;
    let header = format!(
        "\n  Ipê language - v{} - {}\n",
        env!("CARGO_PKG_VERSION"),
        ipe::style::REPO_URL
    );
    assert!(
        stdout.starts_with(&header),
        "the frame header leads:\n{stdout}"
    );
    for line in stdout.lines().filter(|l| !l.is_empty()) {
        assert!(line.starts_with("  "), "line outside the gutter: {line:?}");
    }
    assert!(
        !stdout.contains('\x1b'),
        "NO_COLOR output is plain:\n{stdout}"
    );
    Ok(())
}

/// `--json` and `--plain` are machine output: never framed, never coloured.
#[test]
fn machine_output_is_never_framed() -> TestResult {
    let dir = fixture_project("machine", "prim_param.ipe")?;
    let (_ok, json, _e) = run_ipe_in(&dir, &["check", "lint", "--json"])?;
    assert!(json.starts_with('{'), "JSON is flush and unframed:\n{json}");
    assert!(!json.contains("Ipê language"), "no header in JSON:\n{json}");
    let (_ok, plain, _e) = run_ipe_in(&dir, &["check", "lint", "--plain"])?;
    assert!(
        !plain.contains("Ipê language"),
        "no header in plain:\n{plain}"
    );
    assert!(
        plain.lines().all(|l| !l.starts_with(' ')),
        "plain lines are flush-left:\n{plain}"
    );
    Ok(())
}

/// `check lint --plain` leads each record with the severity, and the help page says so.
#[test]
fn plain_record_leads_with_the_severity_the_help_names() -> TestResult {
    let dir = fixture_project("plain-fields", "prim_param.ipe")?;
    let (_ok, plain, _e) = run_ipe_in(&dir, &["check", "lint", "--plain"])?;
    assert!(!plain.is_empty(), "the fixture has a finding");
    assert!(
        plain
            .lines()
            .all(|l| matches!(l.split(':').next(), Some("warn" | "deny"))),
        "the first field is the severity:\n{plain}"
    );
    let (ok, help, _e) = run_ipe_in(&dir, &["check", "lint", "--help"])?;
    assert!(ok, "lint --help exits 0:\n{help}");
    assert!(help.contains("severity:file:line:col"), "{help}");
    Ok(())
}

/// A module holding the one fixable `prefer-pipeline` finding.
fn nested_call_module(module: &str) -> String {
    format!(
        "module {module} exposing (report)\n\n\nreport records =\n    String.concat (List.map fmt (List.filter live records))\n"
    )
}

/// A root with `src/Main.ipe` and `src/Helper.ipe`, each holding one fixable finding.
fn two_module_project(tag: &str) -> Result<PathBuf, Box<dyn Error>> {
    project(
        tag,
        &[
            ("Main.ipe", &nested_call_module("Main")),
            ("Helper.ipe", &nested_call_module("Helper")),
        ],
    )
}

/// The `NoManifest` refusal text for `dir`, its remedy chosen by the producer.
fn no_manifest_text(dir: &Path) -> String {
    ipe::CliError::no_manifest(dir.to_path_buf()).to_string()
}

/// A file argument names one module of the current directory's project: every
/// module is read for context, but only the named one's findings are reported,
/// and `--fix` rewrites only its file. A file outside the root is refused with
/// the exact `FileOutsideRoot` text, never linted loose.
#[test]
fn lint_of_a_named_module_reports_and_fixes_only_that_module() -> TestResult {
    let dir = two_module_project("focus")?;
    let main = dir.join("src/Main.ipe");
    let main_before = std::fs::read(&main)?;

    let (_ok, stdout, stderr) = run_ipe_in(&dir, &["check", "lint", "src/Helper.ipe"])?;
    assert!(
        stdout.contains("lint/prefer-pipeline") && stdout.contains("Helper.ipe"),
        "the named module's finding is reported:\n{stdout}{stderr}"
    );
    assert!(
        !stdout.contains("Main.ipe"),
        "no other module's finding is reported:\n{stdout}"
    );

    let (ok, stdout, stderr) = run_ipe_in(&dir, &["check", "lint", "--fix", "src/Helper.ipe"])?;
    assert!(ok, "a warn-only --fix exits 0:\n{stdout}{stderr}");
    let helper = std::fs::read_to_string(dir.join("src/Helper.ipe"))?;
    assert!(
        helper.contains("records |> List.filter live |> List.map fmt"),
        "the named module is fixed:\n{helper}"
    );
    assert_eq!(
        std::fs::read(&main)?,
        main_before,
        "--fix on one module leaves every other module byte-identical"
    );

    let elsewhere = dir
        .parent()
        .ok_or("the scratch project has a parent")?
        .join("elsewhere");
    std::fs::create_dir_all(&elsewhere)?;
    std::fs::write(elsewhere.join("X.ipe"), nested_call_module("X"))?;
    let (ok, stdout, stderr) = run_ipe_in(&dir, &["check", "lint", "../elsewhere/X.ipe"])?;
    let want = format!(
        "error[IPE-E0011]: {} names no module of this project: a file argument must lie under \
         `src/` or `tests/` of the current directory, or be its package.ipe; move the module \
         under `src/`, or name one that is there",
        dir.join("../elsewhere/X.ipe").display()
    );
    assert!(
        !ok && stderr.contains(&want),
        "a file outside the root is refused with the exact text:\nwant: {want}\n{stdout}{stderr}"
    );
    Ok(())
}

/// With no argument, lint reports every module of the root.
#[test]
fn lint_with_no_argument_reports_every_module() -> TestResult {
    let dir = two_module_project("whole")?;
    let (_ok, stdout, stderr) = run_ipe_in(&dir, &["check", "lint"])?;
    assert!(
        stdout.contains("Main.ipe") && stdout.contains("Helper.ipe"),
        "every module's finding is reported:\n{stdout}{stderr}"
    );
    Ok(())
}

/// `ipe check lint` in a subdirectory of a project is refused with the exact
/// `NoManifest` text: the manifest above it is never consulted.
#[test]
fn lint_in_a_subdirectory_of_a_project_is_refused() -> TestResult {
    let dir = two_module_project("subdir")?;
    let src = dir.join("src");
    let (ok, stdout, stderr) = run_ipe_in(&src, &["check", "lint"])?;
    let want = no_manifest_text(&src);
    assert!(
        !ok && stderr.contains(&want),
        "a subdirectory is no root:\nwant: {want}\n{stdout}{stderr}"
    );
    Ok(())
}

/// `ipe check lint` in a directory with no `package.ipe` is refused with the exact
/// `NoManifest` text, never linting the loose files there.
#[test]
fn lint_without_a_manifest_is_refused_naming_the_directory() -> TestResult {
    let dir = std::fs::canonicalize(scratch("nomanifest")?)?;
    std::fs::write(dir.join("Main.ipe"), nested_call_module("Main"))?;
    let (ok, stdout, stderr) = run_ipe_in(&dir, &["check", "lint"])?;
    let want = no_manifest_text(&dir);
    assert!(
        !ok && stderr.contains(&want),
        "no package.ipe is no root:\nwant: {want}\n{stdout}{stderr}"
    );
    Ok(())
}

// ── help / docs / registry agreement ────────────────────────────────────────

/// `ipe check lint --help` names every shipped rule, in registry order, as
/// `` `<name>` — <summary> ``: the one place the help page's prose is pinned
/// against [`ipe_lint::RULES`] instead of hand-synced.
#[test]
fn help_lists_every_rule() -> TestResult {
    let (ok, stdout, _) = run_ipe(&["check", "lint", "--help"])?;
    assert!(ok, "{stdout}");
    let mut pos = 0usize;
    for rule in ipe_lint::RULES {
        let needle = format!("`{}` — {}", rule.name, rule.summary);
        let tail = stdout
            .get(pos..)
            .ok_or_else(|| format!("help text shorter than expected before {needle:?}"))?;
        let found = tail
            .find(&needle)
            .ok_or_else(|| format!("missing or out of order: {needle}\n{stdout}"))?;
        pos += found + needle.len();
    }
    Ok(())
}

/// One row of `docs/guide/lint.md`'s "## The rules" table: the backtick-quoted
/// rule name and the last (Auto-fix) column, both trimmed.
///
/// Only lines shaped like `` | `name` | ... | ... | `` are read, so the header
/// row and the `| --- | --- | --- |` separator are skipped without special
/// cases.
fn parse_rule_table(markdown: &str) -> Vec<(String, String)> {
    markdown
        .lines()
        .filter(|line| line.trim_start().starts_with("| `"))
        .filter_map(|line| {
            let cols: Vec<&str> = line.split('|').map(str::trim).collect();
            let name = cols.get(1).copied()?.trim_matches('`').to_owned();
            let autofix = cols
                .iter()
                .rev()
                .find(|c| !c.is_empty())
                .copied()?
                .to_owned();
            Some((name, autofix))
        })
        .collect()
}

/// `docs/guide/lint.md`'s "## The rules" table lists exactly
/// [`ipe_lint::RULES`], in order, and never claims a fix the registry does not
/// grant: a [`ipe_lint::Fixability::NotFixable`] rule's Auto-fix cell must read
/// `advisory`, never `` ✅ `--fix` ``.
#[test]
fn guide_rule_table_matches_registry() -> TestResult {
    let markdown = std::fs::read_to_string(support::repo_root().join("docs/guide/lint.md"))?;
    let rows = parse_rule_table(&markdown);
    let row_names: Vec<&str> = rows.iter().map(|(name, _)| name.as_str()).collect();
    let registry_names: Vec<&str> = ipe_lint::RULES.iter().map(|r| r.name).collect();
    assert_eq!(
        row_names, registry_names,
        "docs/guide/lint.md's rule table must list exactly ipe_lint::RULES, in order:\n{markdown}"
    );
    for (rule, (name, autofix)) in ipe_lint::RULES.iter().zip(&rows) {
        if matches!(rule.fixability, ipe_lint::Fixability::NotFixable(_)) {
            assert_eq!(
                autofix, "advisory",
                "`{name}` carries no fix in the registry, so the guide must not claim one"
            );
        }
    }
    Ok(())
}

/// `ipe doc lint/<rule>` and `ipe doc lint:<rule>` open the rule's page.
#[test]
fn doc_opens_a_lint_rule_page() -> TestResult {
    let dir = scratch("doc_lint_rule")?;
    for query in ["lint/prefer-pipeline", "lint:prefer-pipeline"] {
        let (ok, stdout, stderr) = run_ipe_in(&dir, &["doc", query])?;
        assert!(ok, "query {query}:\n{stdout}{stderr}");
        assert!(
            stdout.contains("ipe-lint: allow prefer-pipeline"),
            "query {query}:\n{stdout}{stderr}"
        );
    }
    Ok(())
}

/// A module whose `listen` and `render` fire `prim-param` (`listen` parses its
/// `Int` with `Ipe.Net.fromInt`) and `adjacent-bools`, with a same-module caller of each and one fixable
/// `prefer-pipeline` site over the `listen` call.
const SERVER_MODULE: &str = "module Server exposing (listen, render, banner)\n\n\
    import Ipe.Net as Net\nimport Ipe.Result exposing (Result(..))\n\n\n\
    listen : Int -> Int\nlisten port =\n    case Net.fromInt port of\n        Ok _ ->\n            1\n\n        Err _ ->\n            0\n\n\n\
    render : Bool -> Bool -> Int\nrender a b =\n    if a then\n        1\n\n    else if b then\n        2\n\n    else\n        3\n\n\n\
    twice : Int -> Int\ntwice n =\n    n\n\n\n\
    banner : Int -> Int\nbanner n =\n    twice (twice (listen n))\n\n\n\
    summary : Int\nsummary =\n    render True False\n";

/// The program calling `Server` from another module.
const SERVER_MAIN: &str = "module Main exposing (main)\n\n\
    import Ipe.Io as Io\nimport Ipe.String as String\nimport Server\n\n\n\
    main : Task ()\nmain =\n    Io.println (String.fromInt (Server.banner 8080 + Server.render True False))\n";

/// `check lint --fix` writes only local rewrites, so the project it leaves still
/// type-checks: the `prim-param` and `adjacent-bools` findings are advisory,
/// their callers in every module stay as written, and the `prefer-pipeline`
/// sites are rewritten.
#[test]
fn fix_leaves_the_project_type_checking() -> TestResult {
    let dir = project(
        "fix-type-checks",
        &[("Server.ipe", SERVER_MODULE), ("Main.ipe", SERVER_MAIN)],
    )?;
    let (ok, stdout, stderr) = run_ipe_in(&dir, &["check", "lint"])?;
    for rule in ["prim-param", "adjacent-bools", "prefer-pipeline"] {
        assert!(
            stdout.contains(&format!("lint/{rule}")),
            "`{rule}` fires on the fixture:\n{stdout}{stderr}"
        );
    }
    assert!(ok, "a warn-only lint exits 0:\n{stdout}{stderr}");

    let (ok, stdout, stderr) = run_ipe_in(&dir, &["check", "lint", "--fix"])?;
    assert!(ok, "a warn-only --fix exits 0:\n{stdout}{stderr}");
    let server = std::fs::read_to_string(dir.join("src/Server.ipe"))?;
    assert!(
        server.contains("banner n =\n    n |> listen |> twice |> twice\n"),
        "the pipeline site is rewritten, its `listen` argument untouched:\n{server}"
    );
    assert!(
        server.contains("summary =\n    render True False\n"),
        "the `adjacent-bools` caller is left as written:\n{server}"
    );
    let main = std::fs::read_to_string(dir.join("src/Main.ipe"))?;
    assert!(
        main.contains("Server.banner 8080 + Server.render True False"),
        "the cross-module callers are left as written:\n{main}"
    );

    let (ok, stdout, stderr) = run_ipe_in(&dir, &["check", "types"])?;
    assert!(
        ok,
        "the project `check lint --fix` leaves type-checks:\n{stdout}{stderr}\n{server}\n{main}"
    );
    Ok(())
}
