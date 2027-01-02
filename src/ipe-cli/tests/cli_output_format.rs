//! Integration tests for the human-first output model: the `--plain` / `--json`
//! machine forms on the data-producing commands (`capabilities`, `diff`,
//! `version`, `explain` with no code), the reject-both-flags usage error, and
//! the flush-left / stable-schema guarantees pipelines depend on.
//!
//! These run the built binary as a subprocess (with `NO_COLOR=1` so the captured
//! non-terminal output is deterministic plain text) to observe the real streams,
//! exit codes, and byte-level output shape.
#![forbid(unsafe_code)]
// Test fixture setup: a failed `expect` IS the failure signal — the harness
// reports it as the test failure, which is the intended behaviour here.
#![allow(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

mod support;

/// One `ipe` run's observable result.
struct Run {
    ok: bool,
    stdout: String,
    stderr: String,
}

/// Run `ipe <args>` with `NO_COLOR=1`. A spawn failure folds into a non-`ok`
/// result carrying the error on stderr, surfaced through an ordinary assertion.
fn run(args: &[&str]) -> Run {
    match Command::new(support::ipe_bin())
        .args(args)
        .env("NO_COLOR", "1")
        .output()
    {
        Ok(output) => Run {
            ok: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        },
        Err(e) => Run {
            ok: false,
            stdout: String::new(),
            stderr: format!("failed to spawn ipe {args:?}: {e}"),
        },
    }
}

/// A project directory whose inferred capability set is a known, non-empty pair
/// (`network`, `clock`), for the capabilities-form assertions.
fn sample_entry() -> String {
    let dir = capabilities_project().expect("the capabilities fixture project is written");
    dir.to_string_lossy().into_owned()
}

/// The unformatted fixture module, as a loose file for the formatter tests.
fn sample_source() -> PathBuf {
    support::manifest_dir().join("tests/fixtures/capabilities/uses_http_and_clock.ipe")
}

/// Run `ipe <args>` in `dir` with `NO_COLOR=1`, as [`run`] does.
fn run_in(dir: &Path, args: &[&str]) -> Run {
    match Command::new(support::ipe_bin())
        .args(args)
        .current_dir(dir)
        .env("NO_COLOR", "1")
        .output()
    {
        Ok(output) => Run {
            ok: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        },
        Err(e) => Run {
            ok: false,
            stdout: String::new(),
            stderr: format!("failed to spawn ipe {args:?} in {}: {e}", dir.display()),
        },
    }
}

/// The well-typed `hello-world` example project.
fn hello_world() -> PathBuf {
    support::manifest_dir().join("../../examples/shapes/non-tea/hello-world")
}

/// A fresh project whose `src/Main.ipe` is the capabilities fixture using the network and the clock.
fn capabilities_project() -> std::io::Result<PathBuf> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = support::scratch_root().join(format!(
        "capabilities_project_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(dir.join("src"))?;
    fs::write(dir.join("package.ipe"), support::package_ipe("caps"))?;
    fs::copy(
        support::manifest_dir().join("tests/fixtures/capabilities/uses_http_and_clock.ipe"),
        dir.join("src").join("Main.ipe"),
    )?;
    Ok(dir)
}

// ---- version ---------------------------------------------------------------

/// The whole human version output: a blank line, the guttered product header,
/// a blank line — nothing else.
fn framed_header() -> String {
    format!(
        "\n  {}\n\n",
        ipe::style::header_line(env!("CARGO_PKG_VERSION"))
    )
}

#[test]
fn version_default_is_the_framed_header_alone() {
    let r = run(&["version"]);
    assert!(r.ok);
    assert_eq!(
        r.stdout,
        framed_header(),
        "human version is the header between two blank lines and nothing more"
    );
}

#[test]
fn version_flags_print_the_same_framed_header_as_the_command() {
    let command = run(&["version"]);
    for flag in ["--version", "-V"] {
        let r = run(&[flag]);
        assert!(r.ok, "`ipe {flag}` must succeed: {}", r.stderr);
        assert_eq!(
            r.stdout, command.stdout,
            "`ipe {flag}` must print exactly what `ipe version` prints"
        );
        assert_eq!(r.stdout, framed_header());
    }
}

#[test]
fn version_flags_keep_the_machine_forms_unframed() {
    let plain = run(&["version", "--plain"]);
    let json = run(&["version", "--json"]);
    for flag in ["--version", "-V"] {
        assert_eq!(
            run(&[flag, "--plain"]).stdout,
            plain.stdout,
            "`ipe {flag} --plain` must equal `ipe version --plain`"
        );
        assert_eq!(
            run(&[flag, "--json"]).stdout,
            json.stdout,
            "`ipe {flag} --json` must equal `ipe version --json`"
        );
    }
    assert_eq!(plain.stdout, format!("{}\n", env!("CARGO_PKG_VERSION")));
    assert!(
        json.stdout.starts_with('{'),
        "--json is the bare envelope, no frame: {:?}",
        json.stdout
    );
}

#[test]
fn version_refuses_an_extra_positional_with_usage() {
    for args in [
        &["version", "extra"][..],
        &["--version", "extra"][..],
        &["-V", "extra"][..],
    ] {
        let r = run(args);
        assert!(!r.ok, "`ipe {args:?}` must be refused");
        assert!(
            r.stdout.is_empty(),
            "a refused version writes nothing to stdout: {:?}",
            r.stdout
        );
        assert!(
            r.stderr.contains("ipe version"),
            "the refusal shows the version usage: {:?}",
            r.stderr
        );
    }
}

#[test]
fn version_plain_is_the_bare_flush_left_string() {
    let r = run(&["version", "--plain"]);
    assert!(r.ok);
    let out = r.stdout.trim_end();
    assert!(!out.starts_with(' '), "--plain must be flush-left: {out:?}");
    // Exactly the version, nothing else.
    assert_eq!(out, env!("CARGO_PKG_VERSION"));
}

#[test]
fn version_json_carries_the_version_field() {
    let r = run(&["version", "--json"]);
    assert!(r.ok);
    let out = r.stdout.trim();
    assert_eq!(
        out,
        format!(
            "{{\"schema\":\"ipe.cli.version/1\",\"status\":\"ok\",\
             \"command\":\"version\",\"payload\":{{\"version\":\"{}\"}}}}",
            env!("CARGO_PKG_VERSION")
        ),
        "--json must be the shared machine envelope carrying the version payload"
    );
    assert!(!out.starts_with(' '), "--json must be flush-left");
}

// ---- capabilities ----------------------------------------------------------

#[test]
fn capabilities_default_is_human_labelled() {
    let r = run(&["check", "capabilities", &sample_entry()]);
    assert!(r.ok, "stderr: {}", r.stderr);
    // Human form is a guttered, labelled report, not the bare list.
    assert!(
        r.stdout.contains("security capabilit"),
        "human capabilities must be labelled: {:?}",
        r.stdout
    );
    assert!(
        r.stdout
            .lines()
            .all(|l| l.is_empty() || l.starts_with("  ")),
        "human capabilities must be guttered"
    );
}

#[test]
fn capabilities_plain_is_the_bare_scriptable_list() {
    let r = run(&["check", "capabilities", "--plain", &sample_entry()]);
    assert!(r.ok, "stderr: {}", r.stderr);
    // The historical scriptable output: bare names, one per line, flush-left.
    // This is the migration guarantee — pipelines adopt `--plain` unchanged.
    assert_eq!(r.stdout, "network\nclock\n");
}

#[test]
fn capabilities_json_is_a_stable_object() {
    let r = run(&["check", "capabilities", "--json", &sample_entry()]);
    assert!(r.ok, "stderr: {}", r.stderr);
    assert_eq!(
        r.stdout.trim(),
        "{\"schema\":\"ipe.cli.check-capabilities/1\",\"status\":\"ok\",\
         \"command\":\"check capabilities\",\"payload\":{\"capabilities\":[\"network\",\"clock\"],\"serves\":null}}"
    );
}

/// Regression: `ipe check capabilities` with no positional, run inside a project
/// directory (a `package.ipe` present), must resolve the project's entry `.ipe`
/// rather than trying to read the directory itself. The prior bug surfaced as a
/// raw `io error at .: Is a directory` because the bare `.` default was passed
/// straight to the source reader instead of through the same directory→entry
/// resolution `ipe check types` uses.
#[test]
fn capabilities_in_a_project_dir_resolves_the_entry() {
    // A known-valid example project (a `package.ipe` + `src/Main.ipe`). Run
    // `capabilities` with NO positional and the project dir as the working
    // directory, exactly as the bug report did.
    let proj = support::manifest_dir().join("../../examples/shapes/non-tea/hello-world");
    assert!(
        proj.join("package.ipe").is_file(),
        "the hello-world example must exist"
    );
    let r = match Command::new(support::ipe_bin())
        .args(["check", "capabilities"])
        .current_dir(&proj)
        .env("NO_COLOR", "1")
        .output()
    {
        Ok(o) => Run {
            ok: o.status.success(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        },
        Err(e) => Run {
            ok: false,
            stdout: String::new(),
            stderr: format!("spawn failed: {e}"),
        },
    };
    assert!(
        r.ok,
        "capabilities in a project dir must succeed; stderr: {}",
        r.stderr
    );
    // The prior bug surfaced as this raw io error; it must not recur.
    assert!(
        !r.stderr.contains("Is a directory"),
        "the directory-read bug must not recur; stderr: {}",
        r.stderr
    );
    // The human report is framed (opens with a blank line) and names capabilities
    // (either the "pure" line or the "security capabilit…" heading).
    assert!(
        r.stdout.starts_with('\n')
            && (r.stdout.contains("pure") || r.stdout.contains("security capabilit")),
        "capabilities in a project dir must render the framed human report, got: {:?}",
        r.stdout
    );
}

/// Regression sibling of the capabilities bug: `ipe dev build --emit-ir` with no
/// positional, run inside a project dir, must resolve the project's entry `.ipe`
/// (a directory / bare `.` default routed to its `Main.ipe`) rather than reading
/// the directory itself and failing with a raw "Is a directory" io error.
#[test]
fn emit_ir_in_a_project_dir_resolves_the_entry() {
    let proj = support::manifest_dir().join("../../examples/shapes/non-tea/hello-world");
    assert!(
        proj.join("package.ipe").is_file(),
        "the hello-world example must exist"
    );
    let r = match Command::new(support::ipe_bin())
        .args(["dev", "build", "--emit-ir"])
        .current_dir(&proj)
        .env("NO_COLOR", "1")
        .output()
    {
        Ok(o) => Run {
            ok: o.status.success(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        },
        Err(e) => Run {
            ok: false,
            stdout: String::new(),
            stderr: format!("spawn failed: {e}"),
        },
    };
    assert!(
        r.ok,
        "emit-ir in a project dir must succeed; stderr: {}",
        r.stderr
    );
    assert!(
        !r.stderr.contains("Is a directory"),
        "the directory-read bug must not recur; stderr: {}",
        r.stderr
    );
    // The IR dump is machine output: flush-left, unframed, and it names the
    // lowered program tree.
    assert!(
        r.stdout.starts_with("program"),
        "emit-ir must print the lowered IR tree, got: {:?}",
        &r.stdout[..r.stdout.len().min(40)]
    );
}

// ---- ipe doc <key> lookup --------------------------------------------------

/// `ipe explain` is retired — invoking it emits a pointer to `ipe doc`.
#[test]
fn explain_is_retired_and_points_at_doc() {
    let r = run(&["explain"]);
    assert!(!r.ok, "`ipe explain` must exit non-zero");
    assert!(
        r.stderr.contains("ipe doc"),
        "`ipe explain` must mention `ipe doc` in its message, got: {:?}",
        r.stderr
    );
}

/// `ipe doc IPE-L0131` — human output is framed, guttered, and contains the code.
#[test]
fn doc_lookup_diagnostic_human_is_framed_and_guttered() {
    let r = run(&["doc", "IPE-L0131"]);
    assert!(r.ok, "ipe doc IPE-L0131 must succeed: {}", r.stderr);
    assert!(
        r.stdout.starts_with('\n') && r.stdout.ends_with('\n'),
        "lookup output must be framed, got: {:?}",
        &r.stdout[..r.stdout.len().min(40)]
    );
    assert!(
        r.stdout.contains("IPE-L0131"),
        "lookup output must mention the resolved code"
    );
}

/// `ipe doc IPE-L0131 --plain` emits flush-left, ANSI-free text.
#[test]
fn doc_lookup_diagnostic_plain_is_ansi_free() {
    let r = run(&["doc", "IPE-L0131", "--plain"]);
    assert!(r.ok, "ipe doc IPE-L0131 --plain must succeed: {}", r.stderr);
    assert!(!r.stdout.contains('\x1b'), "--plain must not contain ANSI");
    let first = r.stdout.lines().next().unwrap_or_default();
    assert!(
        !first.starts_with("  "),
        "--plain output must be flush-left, got: {first:?}"
    );
}

/// `ipe doc IPE-L0131 --json` emits the `{kind,key,title,body}` object.
#[test]
fn doc_lookup_diagnostic_json_emits_object() {
    let r = run(&["doc", "IPE-L0131", "--json"]);
    assert!(r.ok, "ipe doc IPE-L0131 --json must succeed: {}", r.stderr);
    let out = r.stdout.trim();
    assert!(
        out.starts_with(
            "{\"schema\":\"ipe.cli.doc-entry/1\",\"status\":\"ok\",\"command\":\"doc\",\"payload\":{\"kind\":"
        ),
        "json must be the doc-entry envelope, got: {out:?}"
    );
    assert!(
        out.contains("\"key\":") && out.contains("\"title\":") && out.contains("\"body\":"),
        "json must carry key, title and body fields"
    );
    assert!(
        out.contains("\"diagnostic\""),
        "kind must be diagnostic for IPE-L0131"
    );
}

/// `ipe doc case` — construct lookup renders successfully.
#[test]
fn doc_lookup_construct_renders() {
    let r = run(&["doc", "case"]);
    assert!(r.ok, "ipe doc case must succeed: {}", r.stderr);
    assert!(
        r.stdout.contains("case"),
        "output must mention the resolved construct"
    );
}

/// `ipe doc version` — command lookup renders successfully.
#[test]
fn doc_lookup_command_renders() {
    let r = run(&["doc", "version"]);
    assert!(r.ok, "ipe doc version must succeed: {}", r.stderr);
    assert!(
        r.stdout.contains("version"),
        "output must mention the resolved command"
    );
}

// ---- reject both flags -----------------------------------------------------

#[test]
fn plain_and_json_together_is_a_usage_error_showing_help() {
    for cmd in [
        vec!["version", "--plain", "--json"],
        vec!["check", "capabilities", "--plain", "--json"],
        vec!["doc", "IPE-L0131", "--plain", "--json"],
    ] {
        let r = run(&cmd);
        assert!(!r.ok, "`ipe {cmd:?}` must fail on both flags");
        assert!(r.stdout.is_empty(), "misuse must not write to stdout");
        assert!(
            r.stderr.contains("mutually exclusive"),
            "the reason must name the conflict for {cmd:?}: {}",
            r.stderr
        );
        // Error-shows-help: the command's own page follows the reason.
        let name = cmd.first().copied().unwrap_or_default();
        assert!(
            r.stderr.contains(&format!("ipe {name}")),
            "misuse must show the command's --help for {cmd:?}"
        );
    }
}

#[test]
fn a_repeated_format_flag_is_rejected() {
    let r = run(&["version", "--plain", "--plain"]);
    assert!(!r.ok);
    assert!(r.stderr.contains("more than once"));
}

// ---- diff ------------------------------------------------------------------

/// Write two tiny package trees — the second adds an exposed value, a compatible
/// change — and return their paths for a `diff` in report mode.
fn compatible_pkg_pair(tag: &str) -> (PathBuf, PathBuf) {
    let base = crate::support::scratch_root().join(format!(
        "ipe-fmt-diff-{}-{tag}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let old = base.join("old");
    let new = base.join("new");
    for dir in [&old, &new] {
        std::fs::create_dir_all(dir.join("src")).expect("create temp src dir");
    }
    let v1 = "module Lib exposing (double)\n\n\n\n\
              double : Int -> Int\ndouble n =\n    n + n\n";
    let v2 = "module Lib exposing (double, triple)\n\n\n\n\
              double : Int -> Int\ndouble n =\n    n + n\n\n\n\
              triple : Int -> Int\ntriple n =\n    n + n + n\n";
    std::fs::write(old.join("src").join("Lib.ipe"), v1).expect("write old Lib");
    std::fs::write(new.join("src").join("Lib.ipe"), v2).expect("write new Lib");
    (old, new)
}

#[test]
fn diff_plain_emits_flush_left_records() {
    let (old, new) = compatible_pkg_pair("plain");
    let r = run(&[
        "diff",
        "--plain",
        &old.to_string_lossy(),
        &new.to_string_lossy(),
    ]);
    assert!(r.ok, "stderr: {}", r.stderr);
    // A flush-left `change<TAB>…` row for the added value, then a `bump` verdict.
    assert!(
        r.stdout.lines().any(|l| l.starts_with("change\t")),
        "plain diff must carry a flush-left change record:\n{}",
        r.stdout
    );
    let bump = r
        .stdout
        .lines()
        .find(|l| l.starts_with("bump\t"))
        .unwrap_or_default();
    assert!(
        bump.contains("compatible") && bump.contains("patch"),
        "plain diff must carry a bump verdict record: {bump:?}"
    );
    assert!(
        !r.stdout.lines().any(|l| l.starts_with(' ')),
        "plain diff must be flush-left"
    );
}

#[test]
fn diff_json_is_a_stable_object() {
    let (old, new) = compatible_pkg_pair("json");
    let r = run(&[
        "diff",
        "--json",
        &old.to_string_lossy(),
        &new.to_string_lossy(),
    ]);
    assert!(r.ok, "stderr: {}", r.stderr);
    let out = r.stdout.trim();
    for field in [
        "\"compatibility\":\"compatible\"",
        "\"required\":\"patch\"",
        "\"floor\":",
        "\"changes\":[",
    ] {
        assert!(out.contains(field), "json diff missing {field}:\n{out}");
    }
    assert!(!out.starts_with(' '), "json diff must be flush-left");
}

// ---- gutter + frame: human commands ----------------------------------------

/// `ipe init <dir>` prints a next-steps message: every non-blank line is
/// indented by the two-space gutter and the output opens and closes with a
/// blank line (the frame).
#[test]
fn init_human_output_is_guttered_and_framed() {
    let dir = crate::support::scratch_root().join(format!(
        "ipe-148-init-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    let target = dir.join("my-app");
    let r = run(&["init", &target.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&dir);
    assert!(r.ok, "init must succeed; stderr: {}", r.stderr);
    // Every non-blank stdout line sits in the two-space gutter.
    for line in r.stdout.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            line.starts_with("  "),
            "init output must be guttered, got: {line:?}"
        );
    }
    // The frame: output opens and closes with a blank line.
    assert!(
        r.stdout.starts_with('\n'),
        "init output must open with a newline, got: {:?}",
        &r.stdout[..r.stdout.len().min(20)]
    );
    assert!(
        r.stdout.ends_with('\n'),
        "init output must close with a newline"
    );
}

/// `ipe upgrade --dry-run` is a human-facing confirmation: guttered + framed,
/// flush stdout (not machine output).
#[test]
fn upgrade_dry_run_is_guttered_and_framed() {
    let r = run(&["upgrade", "--dry-run"]);
    assert!(r.ok, "upgrade --dry-run must exit 0; stderr: {}", r.stderr);
    // Every non-blank line is indented by the gutter.
    for line in r.stdout.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            line.starts_with("  "),
            "upgrade --dry-run output must be guttered, got: {line:?}"
        );
    }
    assert!(
        r.stdout.starts_with('\n'),
        "upgrade --dry-run must open with a newline"
    );
    assert!(
        r.stdout.ends_with('\n'),
        "upgrade --dry-run must close with a newline"
    );
    // The actual command is in the output.
    assert!(
        r.stdout.contains("would run:"),
        "upgrade --dry-run must name the command it would run"
    );
}

// ---- upgrade no-prebuilt-binary error rendering ----------------------------

/// A genuine CLI misuse (`ipe upgrade --bad-flag`) must print the `upgrade`
/// command's `--help` page — a bad flag IS misuse, so help is appropriate.
#[test]
fn upgrade_bad_flag_shows_help() {
    let r = run(&["upgrade", "--bad-flag"]);
    assert!(!r.ok, "a bad upgrade flag must exit non-zero");
    // The help page for `upgrade` must appear on stderr.
    assert!(
        r.stderr.contains("upgrade"),
        "bad upgrade flag must print upgrade help; stderr: {}",
        r.stderr
    );
    assert!(
        r.stderr.contains("--dry-run") || r.stderr.contains("Options"),
        "bad upgrade flag must include options/help text; stderr: {}",
        r.stderr
    );
}

// ---- type-check success output ---------------------------------------------

/// `ipe check types` on a well-typed program exits 0 and prints a guttered, framed
/// success confirmation — the human success line must not be flush-left.
#[test]
fn check_success_output_is_guttered_and_framed() {
    // Use the examples tree as a known well-typed source so no fixture is needed.
    let project = hello_world();
    assert!(
        project.join("src/Main.ipe").is_file(),
        "the hello-world example must exist"
    );
    let r = run_in(&project, &["check", "types"]);
    assert!(
        r.ok,
        "check types on a well-typed program must exit 0; stderr: {}",
        r.stderr
    );
    // The success `ok` must be framed (leading newline) and guttered.
    assert!(
        r.stdout.starts_with('\n'),
        "check ok output must open with a newline: {:?}",
        r.stdout
    );
    for line in r.stdout.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            line.starts_with("  "),
            "check ok output must be guttered, got: {line:?}"
        );
    }
}

// ---- login --status output -------------------------------------------------

/// `ipe login --status` when no token is stored must print a guttered
/// "not logged in" message — not flush-left prose.
#[test]
fn login_status_not_logged_in_is_guttered() {
    // Run with a temp HOME so no stored token is found.
    let tmp = crate::support::scratch_root().join(format!(
        "ipe-login-status-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&tmp).expect("create temp HOME");
    let r = match std::process::Command::new(support::ipe_bin())
        .args(["login", "--status"])
        .env("NO_COLOR", "1")
        .env("HOME", &tmp)
        .env_remove("XDG_CONFIG_HOME")
        .output()
    {
        Ok(o) => Run {
            ok: o.status.success(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        },
        Err(e) => Run {
            ok: false,
            stdout: String::new(),
            stderr: format!("spawn failed: {e}"),
        },
    };
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(r.ok, "login --status must exit 0; stderr: {}", r.stderr);
    assert!(
        r.stdout.contains("not logged in"),
        "login --status must report the not-logged-in state; got: {:?}",
        r.stdout
    );
    for line in r.stdout.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            line.starts_with("  "),
            "login --status output must be guttered, got: {line:?}"
        );
    }
    assert!(
        r.stdout.starts_with('\n'),
        "login --status must open with a newline"
    );
}

/// `ipe login --signing-key` without a terminal is refused before any prompt,
/// authorization, or key file: consent cannot be given non-interactively.
#[test]
fn login_signing_key_without_a_terminal_is_refused() {
    let tmp = crate::support::scratch_root().join(format!(
        "ipe-login-signing-key-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos())
    ));
    std::fs::create_dir_all(&tmp).expect("create temp HOME");
    let output = Command::new(support::ipe_bin())
        .args(["login", "--signing-key"])
        .env("NO_COLOR", "1")
        .env("HOME", &tmp)
        .env_remove("XDG_CONFIG_HOME")
        .env_remove("IPE_PUBLISH_SIGNING_KEY")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("spawn ipe");
    let config_dir_created = tmp.join(".config").join("ipe").exists();
    let _ = std::fs::remove_dir_all(&tmp);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "login --signing-key must fail without a terminal"
    );
    assert!(
        stderr.contains("interactive terminal"),
        "the refusal names the missing terminal; got: {stderr:?}"
    );
    assert!(
        !config_dir_created,
        "no key file or config dir is written by a refused setup"
    );
}

/// `CliError::UpgradeNoPrebuilt` must render as a self-contained diagnostic
/// — no `--help` page, no `ipe: ` prefix — because it is an operational
/// failure (the release exists but the CI artifacts are still uploading), not
/// CLI misuse.
#[test]
fn upgrade_no_prebuilt_renders_message_without_help() {
    let err = ipe::CliError::UpgradeNoPrebuilt {
        version: ipe::style::TerminalSafe::sanitize("v9.9.9"),
        platform: ipe::style::TerminalSafe::sanitize("linux-x64"),
    };
    let msg = err.to_string();
    // The message names the version and platform.
    assert!(
        msg.contains("v9.9.9"),
        "UpgradeNoPrebuilt message must name the version; got: {msg:?}"
    );
    assert!(
        msg.contains("linux-x64"),
        "UpgradeNoPrebuilt message must name the platform; got: {msg:?}"
    );
    // The message includes the "still being generated" hint.
    assert!(
        msg.contains("still being generated"),
        "UpgradeNoPrebuilt message must include the generation hint; got: {msg:?}"
    );
    // The message points at building from source.
    assert!(
        msg.contains("cargo install"),
        "UpgradeNoPrebuilt message must point at cargo install; got: {msg:?}"
    );
    // The error MUST NOT contain the `--help` / options block that misuse shows.
    assert!(
        !msg.contains("--dry-run") && !msg.contains("Options:"),
        "UpgradeNoPrebuilt must not include the --help options page; got: {msg:?}"
    );
    // Every non-blank line must be guttered (2-space indent) — same as all
    // other human-facing output.
    for line in msg.lines().filter(|l| !l.trim().is_empty()) {
        assert!(
            line.starts_with("  "),
            "UpgradeNoPrebuilt message must be guttered; got line: {line:?}"
        );
    }
}

// ---- misuse discipline -----------------------------------------------------

/// A representative set of commands whose unknown-flag path must exit non-zero
/// and show that command's `--help` page — never swallow the flag and exit 0.
#[test]
fn unknown_flag_shows_help_and_exits_nonzero() {
    for name in ["check capabilities", "diff", "doc"] {
        let mut argv: Vec<&str> = name.split(' ').collect();
        argv.push("--nope");
        let r = run(&argv);
        assert!(
            !r.ok,
            "`ipe {name} --nope` must exit non-zero, not swallow the flag"
        );
        assert!(
            r.stderr
                .contains(&format!("ipe {name}: unknown flag `--nope`")),
            "`ipe {name} --nope` must use the shared misuse phrasing, got:\n{}",
            r.stderr
        );
    }
}

/// `ipe remove --nope` must reject the flag, not treat it as a package name and
/// exit 0 with "nothing to remove".
#[test]
fn remove_unknown_flag_is_rejected() {
    let r = run(&["remove", "--nope"]);
    assert!(!r.ok, "`ipe remove --nope` must exit non-zero");
    assert!(
        r.stderr.contains("ipe remove: unknown flag `--nope`"),
        "got:\n{}",
        r.stderr
    );
}

/// The top-level unknown-command screen renders fully guttered — every line,
/// header included, carries the shared gutter, so it reads identically to the
/// plain top-level page.
#[test]
fn unknown_command_screen_is_fully_guttered() {
    let r = run(&["frobnicate"]);
    assert!(!r.ok, "an unknown command must exit non-zero");
    let header = format!(
        "\n  {}\n\n",
        ipe::style::header_line(env!("CARGO_PKG_VERSION"))
    );
    assert!(
        r.stderr
            .strip_prefix(&header)
            .is_some_and(|rest| rest.starts_with("  unknown command `frobnicate`")),
        "the product header, then the guttered advice line, must open the screen, got:\n{}",
        r.stderr
    );
    for line in r.stderr.lines().filter(|l| !l.is_empty()) {
        assert!(
            line.starts_with("  "),
            "every non-empty line of the unknown-command screen must be guttered, offending: {line:?}"
        );
    }
}

/// A missing source file renders a styled, actionable message — no `os error N`
/// errno tail, no `io error` jargon.
#[test]
fn missing_file_error_is_styled_without_errno() {
    let project = hello_world();
    let r = run_in(&project, &["check", "types", "src/NoSuchFile.ipe"]);
    assert!(!r.ok, "a missing entry must exit non-zero");
    assert!(
        r.stderr.contains("no such file `") && r.stderr.contains("src/NoSuchFile.ipe`"),
        "styled NotFound message, got:\n{}",
        r.stderr
    );
    assert!(!r.stderr.contains("os error"), "leaks errno:\n{}", r.stderr);
    assert!(
        !r.stderr.contains("io error"),
        "leaks jargon:\n{}",
        r.stderr
    );
}

// ---- JSON uniformity -------------------------------------------------------

/// `ipe doc list --json` is byte-compact — no space after a comma — matching the
/// `capabilities` / `version` compact form.
#[test]
fn doc_list_json_is_compact() {
    let r = run(&["doc", "list", "--json"]);
    assert!(r.ok, "doc list --json must succeed, got:\n{}", r.stderr);
    let line = r.stdout.trim();
    assert!(
        line.starts_with(
            "{\"schema\":\"ipe.cli.doc-list/1\",\"status\":\"ok\",\"command\":\"doc\",\"payload\":{\"modules\":["
        ),
        "shape, got:\n{line}"
    );
    assert!(
        !line.contains(", "),
        "the JSON array must be compact (no comma-space), got:\n{line}"
    );
}

// ---- machine-flag breadth --------------------------------------------------

/// `ipe check format --json` emits one compact `ipe.cli.check-format/1` envelope. A
/// freshly-formatted file is a clean empty array (exit 0); an unformatted file
/// is listed (exit non-zero). Both are byte-compact.
#[test]
fn fmt_check_json_emits_compact_verdict() {
    let dir = crate::support::scratch_root().join(format!("ipe-fmt-json-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let file = dir.join("Main.ipe");

    // Format a copy in place first, so the subsequent `check format` is a clean scan.
    std::fs::copy(sample_source(), &file).expect("seed the fixture");
    let fmt = run(&["check", "format", "--fix", file.to_str().expect("utf8")]);
    assert!(fmt.ok, "seeding format must succeed, got:\n{}", fmt.stderr);

    let clean = run(&["check", "format", "--json", file.to_str().expect("utf8")]);
    assert!(
        clean.ok,
        "a formatted file passes `check format`, got:\n{}",
        clean.stderr
    );
    assert_eq!(
        clean.stdout.trim(),
        "{\"schema\":\"ipe.cli.check-format/1\",\"status\":\"ok\",\"command\":\"check format\",\"payload\":{\"unformatted\":[]}}"
    );

    // Now restore the raw (unformatted) fixture and confirm the verdict lists
    // the file, compact, exit non-zero.
    std::fs::copy(sample_source(), &file).expect("restore the unformatted fixture");
    let dirty = run(&["check", "format", "--json", file.to_str().expect("utf8")]);
    assert!(!dirty.ok, "an unformatted file fails `check format`");
    let line = dirty.stdout.trim();
    assert!(
        line.starts_with(
            "{\"schema\":\"ipe.cli.check-format/1\",\"status\":\"error\",\"command\":\"check format\",\"payload\":{\"unformatted\":[\""
        ) && !line.contains(", "),
        "dirty verdict lists the file, compact, got:\n{line}"
    );
    assert_eq!(line.lines().count(), 1, "one record:\n{line}");
    assert!(
        dirty.stderr.is_empty(),
        "the record is the verdict:\n{}",
        dirty.stderr
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// `--plain --json` together is still rejected on a machine-flag command.
#[test]
fn check_format_rejects_plain_and_json_together() {
    let r = run(&["check", "format", "--plain", "--json"]);
    assert!(!r.ok, "`--plain --json` together must be a usage error");
}

// ---- upgrade --agents ------------------------------------------------------

/// A fresh project directory (a `package.ipe`, no `AGENTS.md`).
fn guide_project(tag: &str) -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = support::scratch_root().join(format!(
        "agents_guide_{tag}_{}_{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    e2e_support::scratch::fresh(&dir);
    fs::create_dir_all(&dir).expect("make the project");
    fs::write(dir.join("package.ipe"), support::package_ipe("guide")).expect("write manifest");
    dir
}

/// Run `ipe <args>` in `dir` with `stdin` piped in, so there is no terminal.
fn run_piped(dir: &Path, args: &[&str], stdin: &str) -> Run {
    use std::io::Write as _;
    let child = Command::new(support::ipe_bin())
        .args(args)
        .current_dir(dir)
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn();
    let output = child.and_then(|mut child| {
        if let Some(mut input) = child.stdin.take() {
            let _ = input.write_all(stdin.as_bytes());
        }
        child.wait_with_output()
    });
    match output {
        Ok(output) => Run {
            ok: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        },
        Err(e) => Run {
            ok: false,
            stdout: String::new(),
            stderr: format!("failed to run ipe {args:?} in {}: {e}", dir.display()),
        },
    }
}

/// Hand-edited guides of each kind, with the phrase naming the kind.
fn hand_edited_guides() -> Vec<(String, &'static str)> {
    let stamped = ipe::agents_guide::rendered();
    let (stamp, body) = stamped.split_once('\n').expect("a stamped guide");
    vec![
        (format!("{stamp}\n{body}edit\n"), "edited by hand"),
        (format!("{body}edit\n"), "no ipe stamp"),
        (
            format!("<!-- ipe-guide:2 whatever -->\n{body}"),
            "unrecognised stamp",
        ),
    ]
}

/// Without a terminal a hand-edited guide is refused, even with `y` on stdin.
#[test]
fn agents_hand_edited_refused_without_terminal() {
    for (guide, phrase) in hand_edited_guides() {
        let dir = guide_project("no_tty");
        fs::write(dir.join("AGENTS.md"), &guide).expect("plant the guide");
        let r = run_piped(&dir, &["upgrade", "--agents"], "y\n");
        assert!(!r.ok, "{phrase}: refused; stdout: {}", r.stdout);
        assert!(r.stderr.contains(phrase), "{phrase}: stderr {}", r.stderr);
        assert!(
            !r.stdout.contains("Back it up"),
            "no question: {}",
            r.stdout
        );
        assert_eq!(fs::read_to_string(dir.join("AGENTS.md")).ok(), Some(guide));
        assert!(
            !dir.join(".ipe-backup").exists(),
            "{phrase}: nothing backed up"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}

/// The guide's bytes with no stamp are the current guide in every output
/// mode: nothing asked, nothing written, exit 0.
#[test]
fn agents_unstamped_asset_is_current() {
    for format in [None, Some("--plain"), Some("--json")] {
        let dir = guide_project("unstamped_asset");
        fs::write(dir.join("AGENTS.md"), ipe::agents_guide::ASSET).expect("plant the guide");
        let mut args = vec!["upgrade", "--agents"];
        args.extend(format);
        let r = run_piped(&dir, &args, "y\n");
        assert!(r.ok, "{format:?}: current; stderr: {}", r.stderr);
        assert!(!r.stdout.contains("Back it up"), "{format:?}: {}", r.stdout);
        assert_eq!(
            fs::read_to_string(dir.join("AGENTS.md")).ok().as_deref(),
            Some(ipe::agents_guide::ASSET)
        );
        assert!(!dir.join(".ipe-backup").exists());
        let _ = fs::remove_dir_all(&dir);
    }
}

/// Machine output never asks and never writes a hand-edited guide.
#[test]
fn agents_hand_edited_machine_never_asks() {
    for format in ["--plain", "--json"] {
        for (guide, phrase) in hand_edited_guides() {
            let dir = guide_project("machine_asks");
            fs::write(dir.join("AGENTS.md"), &guide).expect("plant the guide");
            let r = run_piped(&dir, &["upgrade", "--agents", format], "y\n");
            assert!(!r.ok, "{format} {phrase}: refused");
            assert!(r.stderr.contains(phrase), "{format}: stderr {}", r.stderr);
            assert!(!r.stdout.contains("Back it up"), "{format}: {}", r.stdout);
            assert_eq!(fs::read_to_string(dir.join("AGENTS.md")).ok(), Some(guide));
            assert!(!dir.join(".ipe-backup").exists());
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

/// Outside a project nothing is written, and a legacy manifest is named.
#[test]
fn agents_outside_project_refused() {
    let dir = guide_project("outside");
    fs::remove_file(dir.join("package.ipe")).expect("drop the manifest");
    let r = run_in(&dir, &["upgrade", "--agents"]);
    assert!(!r.ok, "refused outside a project");
    assert!(!dir.join("AGENTS.md").exists());
    fs::write(dir.join("ipe.toml"), "").expect("plant a legacy manifest");
    let r = run_in(&dir, &["upgrade", "--agents"]);
    assert!(!r.ok, "refused beside a legacy manifest");
    assert!(r.stderr.contains("ipe.toml"), "stderr: {}", r.stderr);
    assert!(!dir.join("AGENTS.md").exists());
    let _ = fs::remove_dir_all(&dir);
}

/// `--agents` writes the guide without consulting the release feed.
#[test]
fn agents_never_reaches_the_feed() {
    let dir = guide_project("no_feed");
    let r = match Command::new(support::ipe_bin())
        .args(["upgrade", "--agents"])
        .current_dir(&dir)
        .env("NO_COLOR", "1")
        .env(ipe::UPGRADE_TAG_FILE_ENV, dir.join("absent-tag"))
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("https_proxy", "http://127.0.0.1:9")
        .output()
    {
        Ok(output) => Run {
            ok: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        },
        Err(e) => Run {
            ok: false,
            stdout: String::new(),
            stderr: format!("failed to spawn ipe: {e}"),
        },
    };
    assert!(r.ok, "stderr: {}", r.stderr);
    assert_eq!(
        fs::read_to_string(dir.join("AGENTS.md")).ok(),
        Some(ipe::agents_guide::rendered())
    );
    let _ = fs::remove_dir_all(&dir);
}

/// `--json` is one envelope of the documented payload keys; `--plain` is one line; neither is
/// framed.
#[test]
fn agents_machine_output() {
    let dir = guide_project("machine");
    let r = run_in(&dir, &["upgrade", "--agents", "--json"]);
    assert!(r.ok, "stderr: {}", r.stderr);
    let record: serde_json::Value = serde_json::from_str(&r.stdout).expect("one JSON object");
    assert_eq!(
        record.get("schema"),
        Some(&serde_json::Value::from("ipe.cli.upgrade-agents/1"))
    );
    let json = record.get("payload").expect("an enveloped record");
    let mut keys: Vec<&str> = json
        .as_object()
        .map(|object| object.keys().map(String::as_str).collect())
        .unwrap_or_default();
    keys.sort_unstable();
    assert_eq!(keys, ["backup", "file", "from", "ipe", "outcome"]);
    assert_eq!(
        json.get("outcome"),
        Some(&serde_json::Value::from("created"))
    );
    assert_eq!(
        json.get("file"),
        Some(&serde_json::Value::from("AGENTS.md"))
    );
    let r = run_in(&dir, &["upgrade", "--agents", "--plain"]);
    assert!(r.ok, "stderr: {}", r.stderr);
    assert_eq!(r.stdout, "current\n");
    let _ = fs::remove_dir_all(&dir);
}

/// The upgrade help names the command that refreshes the guide.
#[test]
fn help_upgrade_names_upgrade_hint() {
    let r = run(&["upgrade", "--help"]);
    assert!(
        r.stdout.contains(ipe::agents_guide::UPGRADE_HINT),
        "stdout: {}",
        r.stdout
    );
}

// ---- refusals under a machine format ---------------------------------------

/// `ipe upgrade --dry-run` under a machine format writes the record alone,
/// never the human screen.
#[test]
fn upgrade_dry_run_under_a_machine_format_is_the_record_alone() {
    let json = run(&["upgrade", "--dry-run", "--json"]);
    assert!(json.ok, "stderr: {}", json.stderr);
    assert_eq!(json.stdout.lines().count(), 1, "{}", json.stdout);
    let record: serde_json::Value =
        serde_json::from_str(json.stdout.trim()).expect("one JSON object");
    assert_eq!(
        record.get("schema"),
        Some(&serde_json::Value::from("ipe.cli.upgrade-dry-run/1")),
        "{}",
        json.stdout
    );
    let would_run = record
        .pointer("/payload/wouldRun")
        .and_then(serde_json::Value::as_str)
        .expect("payload.wouldRun is a string");

    let plain = run(&["upgrade", "--dry-run", "--plain"]);
    assert!(plain.ok, "stderr: {}", plain.stderr);
    assert_eq!(plain.stdout, format!("{would_run}\n"));
}

/// `ipe dev build --fix` reports its fixes on stderr: under a machine format
/// stdout carries the build record or nothing.
#[test]
fn dev_build_fix_under_json_keeps_stdout_for_the_record() {
    let dir = support::scratch_root().join(format!("fix_stdout_{}", std::process::id()));
    fs::create_dir_all(dir.join("src")).expect("the fixture tree is created");
    fs::write(dir.join("package.ipe"), support::package_ipe("fixstdout"))
        .expect("the manifest is written");
    fs::write(
        dir.join("src").join("Main.ipe"),
        "module Main exposing (main)\n\nlength : Int\nlength = \"two\"\n\nmain = length\n",
    )
    .expect("the module is written");

    let r = run_in(&dir, &["dev", "build", "--fix", "--json"]);
    assert!(!r.ok, "a type error must be refused");
    assert!(r.stdout.is_empty(), "{}", r.stdout);
    assert!(
        r.stderr.contains("fix: "),
        "the fix report goes to stderr:\n{}",
        r.stderr
    );
}

/// A refusal no command body reaches is still one `ipe.cli.error/1` record on
/// stderr, never the help page or the human frame.
#[test]
fn a_refused_invocation_under_json_is_one_error_record() {
    let cases: [(&[&str], &str); 3] = [
        (&["no-such-command", "--json"], "ipe"),
        (&["clean", "--json", "--no-such-flag"], "clean"),
        (
            &["check", "format", "--json", "--no-such-flag"],
            "check format",
        ),
    ];
    for (args, command) in cases {
        let r = run(args);
        assert!(!r.ok, "{args:?} must be refused");
        assert!(r.stdout.is_empty(), "{args:?}:\n{}", r.stdout);
        assert_eq!(r.stderr.lines().count(), 1, "{args:?}:\n{}", r.stderr);
        let record: serde_json::Value =
            serde_json::from_str(r.stderr.trim()).expect("one JSON object");
        assert_eq!(
            record.get("schema"),
            Some(&serde_json::Value::from("ipe.cli.error/1")),
            "{args:?}:\n{}",
            r.stderr
        );
        assert_eq!(
            record.get("status"),
            Some(&serde_json::Value::from("error"))
        );
        assert_eq!(
            record.get("command"),
            Some(&serde_json::Value::from(command))
        );
    }
}
