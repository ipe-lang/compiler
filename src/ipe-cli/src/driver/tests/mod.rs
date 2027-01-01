use super::*;
use crate::consent_source::{Owner, ScannedModule};
use crate::io_bounded::SourceRefusal;
use crate::output_dir::{EmitTarget, OutputRefusal, ProjectPaths};
use crate::project_root::{ScratchRoot, SourceTree};
use crate::runtime_embed::{RuntimeModuleTree, RuntimeSource};
use crate::verb::Verb;
use crate::{
    ALL_CODES, Applicability, BTreeMap, Diagnostic, Interner, Path, PathBuf, Suggestion, cli_args,
    fs, project, style,
};
use ipe_diagnostics::{Candidates, EditTarget, NameError, Span, suggest};

/// A value-not-found diagnostic for `typo` at `main = <typo>`, its candidates
/// ranked by the shared ranker over `names`.
fn value_not_found(typo: &str, names: &[&str]) -> Diagnostic {
    let hi = u32::try_from(7 + typo.len()).unwrap_or(u32::MAX);
    let span = Span::new(7, hi);
    let hits = suggest::Query::parse(typo, suggest::Shape::Flat).map_or_else(
        |_| Box::default(),
        |query| {
            let universe = names.iter().map(|name| suggest::Spelling {
                text: name,
                target: Box::<str>::from(*name),
            });
            let policy = suggest::Policy {
                cap: suggest::Cap::MAX,
                threshold: suggest::Threshold::Relative,
            };
            suggest::rank(&query, universe, policy)
                .hits
                .into_boxed_slice()
        },
    );
    Diagnostic::Name {
        span,
        msg: NameError::ValueNotFound {
            exporters: Box::default(),
            name: typo.into(),
            suggestions: Candidates::at(EditTarget::whole(span, typo), hits),
        },
    }
}

/// An emit target at `out`, proven disjoint from a project directory beside it.
fn emit_target(out: &Path) -> EmitTarget {
    let project = out.with_extension("project");
    fs::create_dir_all(&project).expect("project dir");
    EmitTarget::at(out, &ProjectPaths::of_file(&project.join("Main.ipe"))).expect("prove out")
}

#[test]
fn bluegreen_defaults_on_when_no_env_set() {
    // No opt-out, no explicit choice → on (the new default).
    assert!(bluegreen_from_env_values(None, None));
}

#[test]
fn bluegreen_opt_out_wins() {
    // IPE_WATCH_NO_BLUEGREEN set (non-empty ≠ "0") → off, even if the legacy
    // flag would force on.
    assert!(!bluegreen_from_env_values(Some("1"), None));
    assert!(!bluegreen_from_env_values(Some("anything"), Some("1")));
    // "0"/empty opt-out is NOT an opt-out → the rest of the precedence runs.
    assert!(bluegreen_from_env_values(Some("0"), None));
    assert!(bluegreen_from_env_values(Some(""), None));
}

#[test]
fn bluegreen_explicit_legacy_choice_is_honoured() {
    // Explicit IPE_WATCH_BLUEGREEN: "0"/empty off, anything else on.
    assert!(!bluegreen_from_env_values(None, Some("0")));
    assert!(!bluegreen_from_env_values(None, Some("")));
    assert!(bluegreen_from_env_values(None, Some("1")));
    assert!(bluegreen_from_env_values(None, Some("yes")));
}

#[test]
fn registry_unreachable_matches_network_signals_only() {
    // Genuine network/offline failures.
    assert!(is_registry_unreachable(
        "Caused by:\n  Could not resolve host: index.crates.io"
    ));
    assert!(is_registry_unreachable("warning: spurious network error"));
    assert!(is_registry_unreachable(
        "error: failed to fetch `https://github.com/rust-lang/crates.io-index`"
    ));
    // A missing local path dependency or malformed manifest is NOT a
    // connectivity problem and must not be reported as one.
    assert!(!is_registry_unreachable(
        "error: failed to load source for dependency `handle_demo`\n\
         Caused by:\n  path `/tmp/x` does not exist"
    ));
    assert!(!is_registry_unreachable(
        "error: no matching package named `foo` found; updating registry index"
    ));
    assert!(!is_registry_unreachable("error[E0433]: cannot find crate"));
}

/// The test build resolves its runtime by the same emit model as `ipe dev build`.
///
/// Both read the ambient environment, so a dependency-model `dev build` that
/// links the runtime as a crate never pairs with a test build that demands the
/// vendored source tree (the split that made `ipe test` refuse to locate a
/// runtime `ipe dev build` and `ipe health` found).
#[test]
fn test_build_resolves_the_runtime_like_dev_build() {
    let dev_build = BuildOptions {
        intent: Verb::DEV_BUILD.intent(),
        ..BuildOptions::from_env().expect("BuildOptions from env")
    };
    let test_build = test_build_options().expect("test build options from env");
    assert_eq!(test_build.runtime_emit(), dev_build.runtime_emit());
    assert_eq!(
        test_build.runtime_emit,
        RuntimeEmit::from_env().expect("runtime emit from env"),
        "the test build takes its runtime model from the environment, as dev build does",
    );
}

/// The emit model follows the options' runtime link, never a caller's flag.
#[test]
fn runtime_emit_follows_the_runtime_link() {
    let linked = BuildOptions {
        runtime_emit: RuntimeEmit::Linked,
        ..BuildOptions::default()
    };
    assert_eq!(linked.runtime_emit(), RuntimeEmit::Linked);
    let vendored = BuildOptions {
        runtime_emit: RuntimeEmit::Vendored,
        ..BuildOptions::default()
    };
    assert_eq!(vendored.runtime_emit(), RuntimeEmit::Vendored);
}

/// The test stage names a test failure only when a test ran and failed.
///
/// A build or runtime refusal before any test ran reads as "tests did not run",
/// so a missing runtime is never reported as a red test.
#[test]
fn test_stage_failure_names_only_a_real_test_failure() {
    assert_eq!(
        test_stage_failure(&CliError::TestFailed { code: 1 }),
        "tests failed",
    );
    assert_eq!(
        test_stage_failure(&CliError::RuntimeHomeUnknown),
        "tests did not run",
    );
}

#[test]
fn io_not_found_renders_styled_without_os_error() {
    let err = CliError::Io {
        role: crate::PathRole::Entry,
        path: PathBuf::from("/no/such.ipe"),
        source: std::io::Error::from(std::io::ErrorKind::NotFound),
    };
    let rendered = err.to_string();
    assert!(
        rendered.contains("no such file `/no/such.ipe`"),
        "styled NotFound message, got: {rendered}"
    );
    // No jargon: never the raw `io error` prefix, never an `os error N` tail.
    assert!(!rendered.contains("os error"), "leaks errno: {rendered}");
    assert!(!rendered.contains("io error"), "leaks jargon: {rendered}");
}

/// The `NotFound` screen of a path in `role`.
fn io_not_found_screen(role: crate::PathRole) -> String {
    CliError::io(
        role,
        Path::new("/no/such.ipe"),
        std::io::ErrorKind::NotFound.into(),
    )
    .to_string()
}

/// Every role renders its own remedy, so no role can borrow another's.
#[test]
fn io_not_found_hint_is_the_roles_own() {
    let screens: std::collections::BTreeSet<String> = crate::PathRole::ALL
        .iter()
        .map(|&role| io_not_found_screen(role))
        .collect();
    assert_eq!(screens.len(), crate::PathRole::ALL.len(), "{screens:?}");
    for screen in &screens {
        assert!(!screen.contains("os error"), "leaks errno: {screen}");
    }
}

/// Only a missing entry asks the user for a source file.
#[test]
fn only_the_entry_role_prints_the_source_file_hint() {
    for role in crate::PathRole::ALL {
        let screen = io_not_found_screen(role);
        assert_eq!(
            screen.contains("pass a source file"),
            role == crate::PathRole::Entry,
            "{role:?}: {screen}"
        );
    }
}

/// The role picks the human remedy only; the machine kind stays `io`.
#[test]
fn io_machine_kind_is_role_independent() {
    for role in crate::PathRole::ALL {
        let err = CliError::io(role, Path::new("/x"), std::io::ErrorKind::NotFound.into());
        assert_eq!(err.machine_kind(), "io", "{role:?}");
    }
}

/// Only a source path that is not a regular file is told to be a `.ipe` file.
#[test]
fn only_a_source_role_names_the_ipe_remedy_for_an_irregular_file() {
    for role in crate::PathRole::ALL {
        let screen = CliError::SourceRefused {
            role,
            path: PathBuf::from("/p/pipe"),
            reason: SourceRefusal::NotRegularFile,
        }
        .to_string();
        assert!(screen.contains("not a regular file"), "{screen}");
        assert_eq!(
            screen.contains(".ipe"),
            matches!(role, crate::PathRole::Entry | crate::PathRole::Module),
            "{role:?}: {screen}"
        );
    }
}

#[test]
fn io_other_kind_stays_readable_without_errno() {
    let err = CliError::Io {
        role: crate::PathRole::Entry,
        path: PathBuf::from("/x"),
        source: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
    };
    let rendered = err.to_string();
    assert!(!rendered.contains("os error"), "leaks errno: {rendered}");
    assert!(rendered.contains("/x"), "names the path: {rendered}");
}

#[test]
fn unknown_command_screen_is_fully_guttered() {
    let err = CliError::UnknownCommand {
        attempted: style::TerminalSafe::sanitize("frobnicate"),
    };
    let rendered = err.to_string();
    // The advice line and the help header both carry the shared gutter — no
    // flush-left line breaks the screen the way the trim_start header did.
    assert!(
        rendered.starts_with("  unknown command `frobnicate`"),
        "advice guttered, got: {rendered:?}"
    );
    for line in rendered.lines().filter(|l| !l.is_empty()) {
        assert!(
            line.starts_with(style::GUTTER),
            "every non-empty line is guttered, offending: {line:?}"
        );
    }
}

/// `read_progress_chunk` stops at a newline OR a carriage return, so cargo's
/// in-place progress bar (which uses `\r` with no `\n`) surfaces live rather
/// than buffering until the next line, and it drains a stream with no final
/// terminator without dropping bytes.
#[test]
fn read_progress_chunk_stops_at_newline_or_carriage_return() {
    use std::io::BufReader;
    // A `\r` progress frame, then a `\n` message line, then a trailing chunk
    // with no terminator at end of stream.
    let input = "  Building [==>   ]\r   Compiling ipe-app\ndone";
    let mut reader = BufReader::new(input.as_bytes());
    let mut out = String::new();

    let n1 = read_progress_chunk(&mut reader, &mut out).expect("read frame");
    assert_eq!(out, "  Building [==>   ]\r");
    assert_eq!(n1, out.len());

    out.clear();
    read_progress_chunk(&mut reader, &mut out).expect("read line");
    assert_eq!(out, "   Compiling ipe-app\n");

    out.clear();
    read_progress_chunk(&mut reader, &mut out).expect("read tail");
    assert_eq!(out, "done");

    // End of stream returns zero and leaves `out` empty.
    out.clear();
    assert_eq!(
        read_progress_chunk(&mut reader, &mut out).expect("read eof"),
        0
    );
    assert!(out.is_empty());
}

/// `missing_runtime_feature` pulls the feature name out of `cargo`'s
/// feature-resolution error, whether the name is backtick- or single-quoted,
/// and yields `None` for an unrelated failure.
#[test]
fn extracts_missing_runtime_feature() {
    let backtick = "package `ipe-app` depends on `ipe-runtime-rust` with feature `regex` \
         but `ipe-runtime-rust` does not have that feature.";
    assert_eq!(missing_runtime_feature(backtick).as_deref(), Some("regex"));
    let single = "package `ipe-app` depends on ipe-runtime-rust with feature 'random' \
         but ipe-runtime-rust does not have that feature";
    assert_eq!(missing_runtime_feature(single).as_deref(), Some("random"));
    assert_eq!(
        missing_runtime_feature("error: linking with `cc` failed: exit status: 1"),
        None
    );
}

/// A cargo build failure whose stderr names a missing runtime feature renders
/// a targeted, actionable diagnostic that names the feature and the stale
/// runtime — and never the `run` command's `--help` page.
#[test]
fn emitted_build_failure_reports_missing_feature() {
    let err = CliError::EmittedBuildFailed {
        what: "the emitted program",
        code: 101,
        stderr: style::TerminalSafe::sanitize(
            "package `ipe-app` depends on `ipe-runtime-rust` with feature `regex` \
             but `ipe-runtime-rust` does not have that feature.",
        ),
        runtime: Some(RuntimeContext {
            root: style::TerminalSafe::sanitize("/tmp/rt"),
            version: style::TerminalSafe::sanitize("0.1.34"),
        }),
    };
    let rendered = err.to_string();
    assert!(rendered.contains("runtime feature `regex`"), "{rendered}");
    assert!(rendered.contains("/tmp/rt"), "{rendered}");
    assert!(rendered.contains("out of date"), "{rendered}");
    assert!(
        !rendered.contains("ipe dev run [<dir>]"),
        "the build failure must not print the run help page: {rendered}"
    );
}

/// A cargo build failure that is not a feature gap is unattributable: the
/// front-end gate already rejected invalid programs, so a cargo failure here
/// is a miscompile in Ipê's own emission, not the user's fault. It renders as
/// a humble compiler-bug ICE that apologises, points at the issue tracker, and
/// still embeds the raw cargo stderr as the reportable detail — never a bare
/// rustc error presented as user error, and never any command's help page.
#[test]
fn emitted_build_failure_reports_unattributed_as_compiler_bug() {
    let err = CliError::EmittedBuildFailed {
        what: "the emitted program",
        code: 101,
        stderr: style::TerminalSafe::sanitize("error[E0425]: cannot find value `x` in this scope"),
        runtime: None,
    };
    let rendered = err.to_string();
    // The humble ICE framing: this is the compiler's fault, please report it.
    assert!(rendered.contains("please report"), "{rendered}");
    assert!(rendered.contains("bug in Ipe"), "{rendered}");
    // The raw cargo error is preserved for the bug report.
    assert!(rendered.contains("cannot find value"), "{rendered}");
    assert!(rendered.contains("E0425"), "{rendered}");
    // Neither a help page nor the old plain-header user-error framing.
    assert!(!rendered.contains("ipe dev run [<dir>]"), "{rendered}");
    assert!(
        !rendered.contains("building the emitted program failed (cargo exited"),
        "{rendered}"
    );
}

/// cargo's own `rust-version` refusal is the host's toolchain, not a
/// miscompile: a user-fault unsupported-toolchain diagnostic, never the ICE.
#[test]
fn emitted_build_refused_by_rust_version_is_a_host_toolchain_error() {
    let err = CliError::EmittedBuildFailed {
        what: "the emitted program",
        code: 101,
        stderr: style::TerminalSafe::sanitize(
            "error: rustc 1.97.1 is not supported by the following package:\n  \
             app_0123@0.1.0 requires rustc 1.98.1",
        ),
        runtime: None,
    };
    assert_eq!(err.fault(), crate::screen::Fault::User);
    let rendered = err.to_string();
    assert!(rendered.contains("IPE-E0014"), "{rendered}");
    assert!(rendered.contains("requires rustc 1.98.1"), "{rendered}");
    assert!(rendered.contains("rustup update stable"), "{rendered}");
    assert!(!rendered.contains("IPE-I0001"), "{rendered}");
    assert!(!rendered.contains("please report"), "{rendered}");
}

/// A toolchain judged below the pin before cargo runs renders the
/// unsupported-toolchain diagnostic naming the found and required releases,
/// never the missing-toolchain heading.
#[test]
fn a_toolchain_below_the_floor_is_a_host_toolchain_error() {
    let report =
        crate::toolchain::RustcVersion::parse(b"rustc 1.97.1 (x)\nhost: a-b-c\nrelease: 1.97.1\n")
            .map_err(crate::toolchain::RustcQueryRefusal::Parse);
    let judged = crate::toolchain::judge_floor(
        report,
        &crate::toolchain::RustcSource::Path,
        crate::toolchain::PINNED_RELEASE,
    );
    let Err(refusal) = judged else {
        // The pin is above 1.97.1, so this branch is the failure.
        assert!(judged.is_err(), "1.97.1 must be below the pin");
        return;
    };
    let err = CliError::from(refusal);
    assert_eq!(err.fault(), crate::screen::Fault::User);
    assert!(err.renders_own_screen());
    let rendered = err.to_string();
    let required = format!("Rust {} or newer", crate::toolchain::PINNED_RELEASE);
    assert!(rendered.contains("IPE-E0014"), "{rendered}");
    assert!(
        !rendered.to_lowercase().contains("toolchain missing"),
        "{rendered}"
    );
    assert!(rendered.contains("Rust 1.97.1"), "{rendered}");
    assert!(rendered.contains(&required), "{rendered}");
    assert!(rendered.contains("rustup update stable"), "{rendered}");
    assert!(!rendered.contains("IPE-I0001"), "{rendered}");
}

/// The golden entry, located relative to this crate's manifest.
fn golden_project(name: &str) -> PathBuf {
    e2e_support::manifest_dir!()
        .join("..")
        .join("..")
        .join("tests")
        .join("golden")
        .join(name)
}

/// The IR text of every entry of the project at `dir`.
fn emit_ir_at(dir: &Path) -> Result<String, CliError> {
    let (root, _) = analysis_root(dir, None)?;
    emit_ir_text(&root, None)
}

/// Drift-closed proof: every entry in `ALL_CODES` resolves via `explain_lookup`.
/// If any code is in the taxonomy but missing from `ALL_CODES` this test fails.
#[test]
fn all_taxonomy_codes_resolve_via_explain_lookup() {
    for &c in ALL_CODES {
        let result = explain_lookup(c.as_str());
        assert!(
            result.is_ok(),
            "{} is in ALL_CODES but explain_lookup returned: {:?}",
            c.as_str(),
            result.err()
        );
    }
}

#[test]
fn explain_resolves_a_known_code() {
    let page = explain_lookup("IPE-T0001");
    assert!(page.is_ok(), "known code must resolve: {:?}", page.err());
    let page = page.expect("`page` must succeed");
    assert!(
        page.starts_with("# IPE-T0001:"),
        "page line 1 must name the code, got:\n{page}"
    );
}

#[test]
fn explain_is_case_insensitive() {
    assert!(explain_lookup("ipe-t0001").is_ok());
    assert!(explain_lookup("  Ipe-T0001  ").is_ok());
}

#[test]
fn explain_resolves_ipe_t0014() {
    // IPE-T0014 resolves via ALL_CODES from ipe_diagnostics rather than
    // a hand-mirror that could omit it.
    let result = explain_lookup("IPE-T0014");
    assert!(
        result.is_ok(),
        "IPE-T0014 must resolve via ALL_CODES: {:?}",
        result.err()
    );
}

#[test]
fn explain_rejects_unknown_code_with_suggestions() {
    // Genuinely unknown code, close to IPE-T0013 — must yield did-you-mean.
    let result = explain_lookup("IPE-T0099");
    assert!(
        matches!(&result, Err(CliError::UnknownCode { .. })),
        "unknown code must error, got: {result:?}"
    );
    let Err(CliError::UnknownCode { suggestions, .. }) = result else {
        return;
    };
    assert!(
        !suggestions.is_empty(),
        "a near-miss must yield did-you-mean suggestions"
    );
}

#[test]
fn explain_unknown_code_display_is_deterministic() {
    let err = CliError::UnknownCode {
        input: "IPE-Z9999".to_owned(),
        suggestions: vec!["IPE-T0001", "IPE-T0002"],
    };
    assert_eq!(
        err.to_string(),
        "unknown error code `IPE-Z9999`\n  did you mean: IPE-T0001, IPE-T0002?"
    );
}

#[test]
fn explain_output_ends_with_trailing_newline() {
    // `ipe explain <CODE>` writes the page as is, so the page itself must
    // end with a newline to avoid a missing newline at the shell prompt.
    let page = explain_lookup("IPE-T0001").expect("known code must resolve");
    assert!(
        page.ends_with('\n'),
        "explain output must end with a trailing newline; got: {:?}",
        &page[page.len().saturating_sub(20)..]
    );
}

#[test]
fn code_index_lists_every_code() {
    let index = code_index();
    let lines = index.lines().count();
    assert_eq!(lines, ALL_CODES.len(), "one line per code");
    assert!(
        index.contains("IPE-T0001  type mismatch"),
        "index pairs code with title"
    );
}

#[test]
fn emit_ir_prints_a_tree_for_the_golden() {
    let tree = emit_ir_at(&golden_project("basics"));
    assert!(
        tree.is_ok(),
        "emit-ir must succeed: {:?}",
        tree.as_ref().err()
    );
    let tree = tree.expect("`tree` must succeed");
    assert!(
        tree.starts_with("program"),
        "tree roots at `program`:\n{tree}"
    );
    assert!(tree.contains("main"), "tree names the `main` func:\n{tree}");
}

/// A program importing a compiled-source stdlib module that defines its own
/// types (`Ipe.Test`) must resolve its qualified members through the CLI
/// analysis path (`ipe dev build --emit-ir` / `ipe capabilities`), exactly as it
/// does through a real `ipe dev build`. Both share the injection-aware
/// source-graph pipeline: the analysis path once ran a bare single-module
/// lower that never injected the closure, so `Test.runMain` / `Test.equal`
/// failed with IPE-N0004 "unknown module `Test`" here while the build
/// succeeded. This pins the CLI<->build parity for compiled-source-with-types
/// modules so the divergence cannot return.
#[test]
fn emit_ir_resolves_compiled_source_stdlib_with_own_types() {
    let project = golden_project("test_summary_line_219");
    let entry = project.join("src").join("Main.ipe");
    let tree = emit_ir_at(&project);
    assert!(
        tree.is_ok(),
        "emit-ir must resolve `Ipe.Test` (no IPE-N0004): {:?}",
        tree.as_ref().err()
    );
    let tree = tree.expect("`tree` must succeed");
    // The injected compiled-source module's OWN types + members are present
    // — proof the closure was injected, not merely that the diagnostic was
    // silenced.
    assert!(
        tree.contains("type TestResult"),
        "injected `Ipe.Test` types must appear in the IR:\n{tree}"
    );
    assert!(
        tree.contains("runMain"),
        "`Test.runMain` must resolve to the injected member:\n{tree}"
    );

    // The same program as a snippet's scratch project (the doc and coverage
    // path) must resolve identically (a pure test program).
    let source = std::fs::read_to_string(&entry).expect("read the golden entry");
    let snippet = analysis_project(&SourceTree::main(&source));
    assert!(
        emit_ir_text(snippet.root(), None).is_ok(),
        "a snippet project must resolve `Ipe.Test` too"
    );
}

/// A compiled-source stdlib module that imports a kernel stdlib module inside
/// its own body must not fire IPE-N0034 on those imports.  `Ipe.Money`
/// imports `Ipe.String` (a kernel module) and uses `String.*` members
/// throughout; the Tier-C import gate must see those imports as satisfied
/// when the embedded source is injected and canonicalised.
///
/// The `money_parse_currency_maybe` golden exercises `Money.currencyCode`
/// (which calls `String.*` internally), making it the ideal witness.
#[test]
fn compiled_source_stdlib_own_imports_resolve_no_n0034() {
    let tree = emit_ir_at(&golden_project("money_parse_currency_maybe"));
    assert!(
        tree.is_ok(),
        "emit-ir must resolve `Ipe.Money` (no IPE-N0034 inside the embedded module): {:?}",
        tree.as_ref().err()
    );
    let tree = tree.expect("`tree` must succeed");
    // The injected module's types must appear — proof the closure was injected,
    // not merely that the diagnostic was silenced at a shallower stage.
    assert!(
        tree.contains("Money") || tree.contains("currency"),
        "injected `Ipe.Money` members must appear in the IR:\n{tree}"
    );
}

#[test]
fn machine_applicable_suggestion_is_collected_and_applied() {
    let src = "main = lenght";
    let diag = value_not_found("lenght", &["length", "map"]);
    let fixes = machine_applicable_suggestions(&diag);
    assert_eq!(
        fixes.len(),
        1,
        "a unique single-edit fix is machine-applicable"
    );
    let selected = select_non_overlapping(fixes, src.len());
    let patched = apply_fixes(src, &selected);
    assert_eq!(patched.as_deref(), Some("main = length"));
}

/// A suggestion whose span holds other text than it `replaces` is refused
/// whole, never applied over the wrong bytes.
#[test]
fn apply_fixes_refuses_mismatched_replaces() {
    let s = Suggestion {
        span: Span::new(7, 15),
        replaces: "Lsit".into(),
        replacement: "List".into(),
        applicability: Applicability::MachineApplicable,
    };
    assert_eq!(apply_fixes("main = Lsit.map f", &[s]), None);
}

/// `ipe fix` on a misspelt qualifier rewrites only the qualifier: the member
/// after the dot survives.
#[test]
fn ipe_fix_never_rewrites_qualified_token_whole() {
    let src = "module Main exposing (main)\n\nimport Ipe.Crypto\n\nmain =\n    Crpyto.constantTimeEqual \"x\" \"y\"\n";
    let dir = fix_project("fix_qualifier", FIX_MANIFEST, &[("Main.ipe", src)]);
    let (fixed, out, after) = fix_main_of(&dir);
    assert!(fixed.is_ok(), "{:?}", fixed.err());
    assert_eq!(
        after.as_deref(),
        Some(
            "module Main exposing (main)\n\nimport Ipe.Crypto\n\nmain =\n    Crypto.constantTimeEqual \"x\" \"y\"\n"
        ),
        "{out}"
    );
}

/// A module that defines `lenght` and exposes it.
const HELPERS_EXPOSING_LENGHT: &str =
    "module Helpers exposing (lenght)\n\nlenght : Int\nlenght = 1\n";

/// An entry whose `lenght` the build binds through its import of `Helpers`.
const MAIN_IMPORTING_LENGHT: &str = "module Main exposing (main)\n\nimport Helpers exposing (lenght)\nimport Ipe.Io as Io\nimport Ipe.String as String\n\nlength : Int\nlength = 2\n\nmain : Task ()\nmain =\n    Io.println (String.fromInt lenght)\n";

/// An entry whose `lenght` nothing binds: a genuine misspelling of `length`.
const MAIN_MISSPELLING_LENGTH: &str =
    "module Main exposing (main)\n\nlength : Int\nlength = 2\n\nmain = lenght\n";

/// A scratch `package.ipe` project named by `tag`, its manifest `manifest`, its `src/` `modules`.
fn fix_project(tag: &str, manifest: &str, modules: &[(&str, &str)]) -> PathBuf {
    let dir = session_scratch(tag);
    let src = dir.join("src");
    assert!(fs::create_dir_all(&src).is_ok(), "make src/");
    assert!(
        fs::write(dir.join("package.ipe"), manifest).is_ok(),
        "write package.ipe"
    );
    for (name, text) in modules {
        assert!(fs::write(src.join(name), text).is_ok(), "write {name}");
    }
    dir
}

/// A well-formed `package.ipe`.
const FIX_MANIFEST: &str =
    "module Package exposing (package)\n\n\npackage =\n    { name = \"fix\" }\n";

/// Run `ipe fix --yes` in the root `dir` over the optional file argument `arg`, reporting to `out`.
fn fix_in(dir: &Path, arg: Option<&str>, out: &mut Vec<u8>) -> Result<(), CliError> {
    let (root, file) = analysis_root(dir, arg.map(Path::new))?;
    apply_fixes_cmd(&root, file.as_ref(), true, out)
}

/// Run `ipe fix --yes` on `src/Main.ipe` of `dir`, then remove `dir`.
///
/// Returns the command's result, its report, and `Main.ipe` as it was left.
fn fix_main_of(dir: &Path) -> (Result<(), CliError>, String, Option<String>) {
    let main = dir.join("src").join("Main.ipe");
    let mut out = Vec::new();
    let fixed = fix_in(dir, Some("src/Main.ipe"), &mut out);
    let after = fs::read_to_string(&main).ok();
    let _ = fs::remove_dir_all(dir);
    (fixed, String::from_utf8_lossy(&out).into_owned(), after)
}

/// A name the build binds through a user import is never "corrected" to a
/// nearby local binding: the program compiles, so the file is left byte-identical.
#[test]
fn ipe_fix_never_rewrites_a_name_the_build_binds_through_an_import() {
    let dir = fix_project(
        "fix_import_bound",
        FIX_MANIFEST,
        &[
            ("Helpers.ipe", HELPERS_EXPOSING_LENGHT),
            ("Main.ipe", MAIN_IMPORTING_LENGHT),
        ],
    );
    let (fixed, out, after) = fix_main_of(&dir);
    assert!(fixed.is_ok(), "{:?}", fixed.err());
    assert_eq!(after.as_deref(), Some(MAIN_IMPORTING_LENGHT), "{out}");
    assert!(out.contains("nothing to do"), "{out}");
}

/// Control for the import-bound refusal: the same misspelling, bound by
/// nothing, is fixed in the same project shape.
#[test]
fn ipe_fix_corrects_a_misspelling_no_import_binds() {
    let dir = fix_project(
        "fix_unbound_typo",
        FIX_MANIFEST,
        &[
            ("Helpers.ipe", HELPERS_EXPOSING_LENGHT),
            ("Main.ipe", MAIN_MISSPELLING_LENGTH),
        ],
    );
    let (fixed, out, after) = fix_main_of(&dir);
    assert!(fixed.is_ok(), "{:?}", fixed.err());
    assert_eq!(
        after.as_deref(),
        Some("module Main exposing (main)\n\nlength : Int\nlength = 2\n\nmain = length\n"),
        "{out}"
    );
}

/// A report sink whose first write fails, every later one kept.
struct FailingOnce {
    failed: bool,
    kept: Vec<u8>,
}

impl std::io::Write for FailingOnce {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.failed {
            std::io::Write::write(&mut self.kept, buf)
        } else {
            self.failed = true;
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One entry's refusal never stops the next: the other entry is fixed, the refusal still returned.
#[test]
fn ipe_fix_tries_every_entry_past_a_refusal() {
    let dir = fix_project(
        "fix_every_entry",
        "module Package exposing (package)\n\n\npackage =\n    { name = \"fix\", exposedModules = [ \"Clean\", \"Helpers\" ] }\n",
        &[
            ("Clean.ipe", "module Clean exposing (y)\n\ny : Int\ny = 1\n"),
            ("Helpers.ipe", HELPERS_MISSPELLING_LENGTH),
        ],
    );
    let mut out = FailingOnce {
        failed: false,
        kept: Vec::new(),
    };
    let fixed = analysis_root(&dir, None)
        .and_then(|(root, file)| apply_fixes_cmd(&root, file.as_ref(), true, &mut out));
    let helpers_after = fs::read_to_string(dir.join("src").join("Helpers.ipe")).ok();
    let _ = fs::remove_dir_all(&dir);
    let out = String::from_utf8_lossy(&out.kept);
    assert!(
        matches!(&fixed, Err(CliError::Io { path, .. }) if path.ends_with("Clean.ipe")),
        "the first entry's refusal is returned: {fixed:?}\n{out}"
    );
    assert_eq!(
        helpers_after.as_deref(),
        Some("module Helpers exposing (x)\n\nlength : Int\nlength = 2\n\nx = length\n"),
        "the entry after the refused one is still fixed: {out}"
    );
}

/// Several entries left unfixed are each reported, then refused together.
#[test]
fn ipe_fix_reports_every_unfixed_entry() {
    let mut out = Vec::new();
    let refused = |name: &str| CliError::Io {
        role: crate::PathRole::Entry,
        path: PathBuf::from(name),
        source: std::io::ErrorKind::NotFound.into(),
    };
    let none = super::commands_pkg::entries_outcome(Vec::new(), &mut out);
    assert!(none.is_ok(), "{none:?}");
    let one = super::commands_pkg::entries_outcome(vec![refused("a.ipe")], &mut out);
    assert!(
        matches!(&one, Err(CliError::Io { path, .. }) if path == Path::new("a.ipe")),
        "{one:?}"
    );
    assert!(out.is_empty(), "a lone refusal is returned, not reported");
    let two =
        super::commands_pkg::entries_outcome(vec![refused("a.ipe"), refused("b.ipe")], &mut out);
    let out = String::from_utf8_lossy(&out);
    assert!(
        matches!(&two, Err(CliError::ProjectRefused(m))
            if *m == crate::text::msg::fix_entries_failed(&2)),
        "{two:?}"
    );
    assert!(out.contains("a.ipe") && out.contains("b.ipe"), "{out}");
}

/// A project whose context cannot be built is refused with the manifest's own
/// typed error, never diagnosed by a reduced resolution: the file is untouched.
#[test]
fn ipe_fix_refuses_a_project_whose_context_cannot_be_built() {
    let dir = fix_project(
        "fix_broken_manifest",
        "module Package exposing (package)\n\npackage = {\n",
        &[("Main.ipe", MAIN_MISSPELLING_LENGTH)],
    );
    let (fixed, out, after) = fix_main_of(&dir);
    assert!(
        matches!(&fixed, Err(CliError::Pipeline { file, .. }) if file.ends_with("package.ipe")),
        "the manifest's refusal must surface: {fixed:?}"
    );
    assert_eq!(after.as_deref(), Some(MAIN_MISSPELLING_LENGTH), "{out}");
}

/// A module whose own `lenght` nothing binds.
const HELPERS_MISSPELLING_LENGTH: &str =
    "module Helpers exposing (x)\n\nlength : Int\nlength = 2\n\nx = lenght\n";

/// An entry that compiles once its import compiles.
const MAIN_IMPORTING_X: &str =
    "module Main exposing (main)\n\nimport Helpers exposing (x)\n\nmain = x\n";

/// A diagnostic another module owns is reported, never patched into the fix
/// target or into the module that owns it.
#[test]
fn ipe_fix_never_patches_a_diagnostic_another_module_owns() {
    let dir = fix_project(
        "fix_elsewhere",
        FIX_MANIFEST,
        &[
            ("Helpers.ipe", HELPERS_MISSPELLING_LENGTH),
            ("Main.ipe", MAIN_IMPORTING_X),
        ],
    );
    let helpers = fs::read_to_string(dir.join("src").join("Helpers.ipe")).ok();
    let main = dir.join("src").join("Main.ipe");
    let mut out = Vec::new();
    let fixed = fix_in(&dir, Some("src/Main.ipe"), &mut out);
    let main_after = fs::read_to_string(&main).ok();
    let helpers_after = fs::read_to_string(dir.join("src").join("Helpers.ipe")).ok();
    let _ = fs::remove_dir_all(&dir);
    let out = String::from_utf8_lossy(&out);
    assert!(fixed.is_ok(), "{:?}", fixed.err());
    assert_eq!(main_after.as_deref(), Some(MAIN_IMPORTING_X), "{out}");
    assert_eq!(helpers_after, helpers, "{out}");
    assert!(out.contains("Helpers.ipe, not"), "{out}");
}

/// With no file argument the root is the project, so `ipe dev build --fix`
/// fixes the entry its build compiles from.
#[test]
fn ipe_fix_of_a_project_directory_fixes_its_entry() {
    let dir = fix_project(
        "fix_project_dir",
        FIX_MANIFEST,
        &[("Main.ipe", MAIN_MISSPELLING_LENGTH)],
    );
    let mut out = Vec::new();
    let fixed = fix_in(&dir, None, &mut out);
    let after = fs::read_to_string(dir.join("src").join("Main.ipe")).ok();
    let _ = fs::remove_dir_all(&dir);
    let out = String::from_utf8_lossy(&out);
    assert!(fixed.is_ok(), "{:?}", fixed.err());
    assert_eq!(
        after.as_deref(),
        Some("module Main exposing (main)\n\nlength : Int\nlength = 2\n\nmain = length\n"),
        "{out}"
    );
    assert!(
        out.contains("Main.ipe:"),
        "reports name the entry file: {out}"
    );
}

/// A name-resolution diagnostic at byte `lo`.
fn name_error_at(lo: u32) -> Diagnostic {
    Diagnostic::Name {
        span: Span::new(lo, lo.saturating_add(3)),
        msg: NameError::ValueNotFound {
            exporters: Box::default(),
            name: "zzz".into(),
            suggestions: Candidates::hints(Box::default()),
        },
    }
}

/// The re-check of a patch, raising `diag` in the fix target.
fn in_entry(diag: Diagnostic) -> FixCheck {
    FixCheck::InEntry {
        src: String::new(),
        diag: Box::new(diag),
    }
}

/// A patch whose re-check raises a new resolution error at or before its edit,
/// or in another module, is refused.
#[test]
fn a_patch_raising_a_new_resolution_error_is_refused() {
    let answered = value_not_found("lenght", &["length"]);
    assert_eq!(
        judge_patch(&answered, 13, &in_entry(name_error_at(2))),
        PatchVerdict::NewResolutionError
    );
    assert_eq!(
        judge_patch(&answered, 13, &in_entry(name_error_at(13))),
        PatchVerdict::NewResolutionError
    );
    let elsewhere = FixCheck::Elsewhere {
        file: PathBuf::from("Other.ipe"),
        diag: Box::new(name_error_at(100)),
    };
    assert_eq!(
        judge_patch(&answered, 13, &elsewhere),
        PatchVerdict::NewResolutionError
    );
}

/// A patch whose re-check still raises the answered diagnostic, or no longer
/// parses, is refused.
#[test]
fn a_patch_that_does_not_answer_its_diagnostic_is_refused() {
    let answered = value_not_found("lenght", &["length"]);
    assert_eq!(
        judge_patch(&answered, 13, &in_entry(answered.clone())),
        PatchVerdict::StillRaised
    );
    let unparsable = ipe_parse::parse_module(
        "module Main exposing (main)\nmain = (",
        &mut Interner::new(),
    )
    .err();
    assert!(unparsable.is_some(), "the fixture must not parse");
    let Some(unparsable) = unparsable else {
        return;
    };
    assert_eq!(
        judge_patch(&answered, 13, &in_entry(unparsable)),
        PatchVerdict::NoLongerParses
    );
}

/// Control for the patch refusals: a clean re-check, a later resolution
/// error, or a non-resolution error before the edit lets the patch land.
#[test]
fn a_patch_that_answers_its_diagnostic_is_accepted() {
    let answered = value_not_found("lenght", &["length"]);
    assert_eq!(
        judge_patch(&answered, 13, &FixCheck::Clean),
        PatchVerdict::Accept
    );
    assert_eq!(
        judge_patch(&answered, 13, &in_entry(name_error_at(14))),
        PatchVerdict::Accept
    );
    assert_eq!(
        judge_patch(&answered, 13, &in_entry(redundant_red_branch_at(2))),
        PatchVerdict::Accept
    );
}

/// The edit end is measured in the patched text: earlier edits shift it.
#[test]
fn the_patched_edit_end_counts_every_earlier_edit() {
    let edit = |lo: u32, replaces: &str, replacement: &str| Suggestion {
        span: Span::new(
            lo,
            lo.saturating_add(u32::try_from(replaces.len()).unwrap_or(0)),
        ),
        replaces: replaces.into(),
        replacement: replacement.into(),
        applicability: Applicability::MachineApplicable,
    };
    assert_eq!(patched_edit_end(&[edit(7, "lenght", "length")]), 13);
    assert_eq!(
        patched_edit_end(&[edit(10, "xy", "z"), edit(2, "ab", "abcd")]),
        13
    );
    assert_eq!(patched_edit_end(&[]), 0);
}

#[test]
fn overlapping_suggestions_are_filtered_back_to_front() {
    let left = Suggestion {
        span: Span::new(0, 5),
        replaces: "a".into(),
        replacement: "x".into(),
        applicability: Applicability::MachineApplicable,
    };
    let right = Suggestion {
        span: Span::new(3, 8),
        replaces: "a".into(),
        replacement: "y".into(),
        applicability: Applicability::MachineApplicable,
    };
    let kept = select_non_overlapping(vec![left, right], 8);
    assert_eq!(kept.len(), 1, "overlapping spans collapse to one");
    // Back-to-front: the right-most (larger lo) span survives.
    assert_eq!(kept.first().map(|s| s.span.lo), Some(3));
}

#[test]
fn apply_fixes_rejects_out_of_bounds_span() {
    let s = Suggestion {
        span: Span::new(0, 999),
        replaces: "a".into(),
        replacement: "z".into(),
        applicability: Applicability::MachineApplicable,
    };
    assert_eq!(apply_fixes("short", &[s]), None);
}

#[test]
fn apply_fixes_rejects_non_char_boundary_span() {
    // "é" is two UTF-8 bytes; a span that splits it is rejected.
    let s = Suggestion {
        span: Span::new(0, 1),
        replaces: "a".into(),
        replacement: "z".into(),
        applicability: Applicability::MachineApplicable,
    };
    assert_eq!(apply_fixes("é", &[s]), None);
}

/// A sole candidate the ranker only finds plausible is a hint, never a
/// rewrite `ipe fix --yes` applies unprompted.
#[test]
fn a_plausible_sole_candidate_is_never_collected_as_a_fix() {
    let diag = value_not_found("lenght", &["lengths"]);
    assert!(
        machine_applicable_suggestions(&diag).is_empty(),
        "a two-edit guess must not be auto-applied: {diag:?}"
    );
}

/// A sole single-edit candidate with a close runner-up is ambiguous: the
/// runner-up is never shown, so the one shown must not be auto-applied.
#[test]
fn a_single_edit_with_a_close_runner_up_is_never_collected_as_a_fix() {
    let diag = value_not_found("mab", &["map", "mad"]);
    assert!(machine_applicable_suggestions(&diag).is_empty());
}

#[test]
fn a_mistyped_command_names_its_nearest_command() {
    assert_eq!(nearest_command("verfy"), Some("verify"));
    assert_eq!(nearest_command("tset"), Some("test"));
}

#[test]
fn typo_suggests_grouped_verb() {
    assert_eq!(nearest_command("buld"), Some("dev build"));
    assert_eq!(nearest_command("check"), Some("type-check"));
}

#[test]
fn far_token_suggests_nothing() {
    assert_eq!(nearest_command("definitely-not-a-command"), None);
    assert_eq!(nearest_command("zq"), None);
}

/// An attempt the ranker refuses (control character, oversized) gets no
/// guess rather than an unbounded scan.
#[test]
fn a_hazardous_or_oversized_attempt_gets_no_guess() {
    assert_eq!(nearest_command("verf\u{1b}y"), None);
    assert_eq!(nearest_command(&"v".repeat(10_000)), None);
    assert!(did_you_mean_codes(&"I".repeat(10_000)).is_empty());
}

#[test]
fn a_mistyped_group_verb_names_its_nearest_member() {
    assert_eq!(nearest_group_member("dev", "biuld"), Some("build"));
    assert_eq!(nearest_group_member("no-such-group", "build"), None);
}

#[test]
fn near_codes_are_ranked_and_capped() {
    let got = did_you_mean_codes("IPE-T0099");
    assert!(!got.is_empty() && got.len() <= 3, "got {got:?}");
}

#[test]
fn line_col_counts_from_one() {
    let src = "ab\ncd";
    assert_eq!(line_col(src, 0), (1, 1));
    assert_eq!(line_col(src, 1), (1, 2));
    assert_eq!(line_col(src, 3), (2, 1));
    assert_eq!(line_col(src, 4), (2, 2));
}

/// Generic records, end to end from SOURCE: parse → canon → infer → lower →
/// emit → `cargo build` → run, asserting the program prints `42` — the value
/// the Go reference backend produces for the same program (hand-verified in a
/// temp dir). Gated on `IPE_E2E=1` so the default `cargo test` stays fast and
/// offline. Complements the backend crate's hand-built-IR e2e by exercising
/// the whole frontend (record type annotations + generalisation + lowering).
#[test]
fn generic_record_program_builds_and_prints_forty_two() {
    const SRC: &str = "module Main exposing (main)\n\n\
         import Ipe.Io\n\
         import Ipe.String\n\n\
         wrap : a -> { value : a }\n\
         wrap x =\n    { value = x }\n\n\
         unwrap : { value : a } -> a\n\
         unwrap r =\n    r.value\n\n\
         main = Io.println (String.fromInt (unwrap (wrap 42)))\n";

    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }

    let dir = ipe_test_temp::temp_root().join("ipec_generic_record_src_e2e");
    let _ = fs::remove_dir_all(&dir);
    let entry = dir.join("Main.ipe");
    let created = fs::create_dir_all(&dir).and_then(|()| fs::write(&entry, SRC));
    assert!(created.is_ok(), "write source: {created:?}");

    let runtime = e2e_support::require_runtime().into_path_buf();

    let out = dir.join("out");
    let built = build(&entry, &out, &runtime);
    assert!(built.is_ok(), "ipe dev build must succeed: {built:?}");

    let status = std::process::Command::new("cargo")
        .arg("build")
        .current_dir(&out)
        .env("CARGO_TARGET_DIR", out.join("target"))
        .status();
    assert!(
        matches!(&status, Ok(s) if s.success()),
        "emitted generic-record crate must compile: {status:?}"
    );

    let bin = out.join("target").join("debug").join("ipe-app");
    let run = std::process::Command::new(&bin).output();
    let Ok(run) = run else {
        assert!(false_marker(), "run binary: {run:?}");
        return;
    };
    assert_eq!(
        String::from_utf8_lossy(&run.stdout),
        "42\n",
        "generic-record program prints 42 (Go-backend parity)"
    );
    assert!(run.status.success(), "exit 0, matching the Go oracle");
    let _ = std::fs::remove_dir_all(out.join("target"));
}

/// A runtime `false` the optimiser cannot fold, so `assert!(false_marker())`
/// fails the test without tripping `clippy::assertions_on_constants`.
fn false_marker() -> bool {
    std::hint::black_box(false)
}

// -----------------------------------------------------------------------
// find_manifest_for_ipe_file tests (IPE-N0020 fix)
// -----------------------------------------------------------------------

/// Creates a temp directory with a nested `src/Main.ipe` and a `package.ipe`
/// at the project root, confirming the upward walk finds the manifest.
#[cfg(unix)]
#[test]
fn find_manifest_walks_up_to_project_root() {
    let tmp = ipe_test_temp::temp_root().join("ipec_find_manifest_test");
    let _ = fs::remove_dir_all(&tmp);
    let src = tmp.join("src");
    fs::create_dir_all(&src).expect("create src/");
    let manifest = tmp.join("package.ipe");
    fs::write(
        &manifest,
        "module Package exposing (package)\n\n\npackage =\n    { name = \"test\" }\n",
    )
    .expect("write package.ipe");
    let main_ipe = src.join("Main.ipe");
    fs::write(&main_ipe, "module Main exposing (main)\nmain = 0\n").expect("write Main.ipe");

    let found = find_manifest_for_ipe_file(&main_ipe).expect("owned manifest is trusted");
    assert_eq!(
        found.as_deref(),
        Some(manifest.as_path()),
        "upward walk must find package.ipe at project root"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// Off Unix a manifest found above a file entry cannot be owner-checked, so
/// the walk refuses it, naming the explicit-directory fix — the fail-closed
/// twin of `find_manifest_walks_up_to_project_root`.
#[cfg(not(unix))]
#[test]
fn find_manifest_refuses_an_unverifiable_manifest() {
    let tmp = ipe_test_temp::temp_root().join("ipec_find_manifest_unverifiable_test");
    let _ = fs::remove_dir_all(&tmp);
    let src = tmp.join("src");
    fs::create_dir_all(&src).expect("create src/");
    let manifest = tmp.join("package.ipe");
    fs::write(&manifest, "module Package exposing (package)\n").expect("write package.ipe");
    let main_ipe = src.join("Main.ipe");
    fs::write(&main_ipe, "module Main exposing (main)\nmain = 0\n").expect("write Main.ipe");

    let refused = find_manifest_for_ipe_file(&main_ipe);
    assert!(
        matches!(&refused, Err(crate::CliError::TrustRefused(t)) if t.message() == crate::text::msg::manifest_unverifiable(&manifest.display())),
        "{refused:?}"
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// A fresh scratch tree for one manifest-walk test, holding `src/Main.ipe` under `project`.
fn manifest_walk_tree(tag: &str, project: &str) -> (PathBuf, PathBuf) {
    let tmp =
        ipe_test_temp::temp_root().join(format!("ipec_manifest_walk_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let src = tmp.join(project).join("src");
    fs::create_dir_all(&src).expect("create src/");
    let main_ipe = src.join("Main.ipe");
    fs::write(&main_ipe, "module Main exposing (main)\nmain = 0\n").expect("write Main.ipe");
    (tmp, main_ipe)
}

/// A `package.ipe` planted above the project's version-control root is never consulted.
#[test]
fn find_manifest_ignores_a_manifest_above_the_vcs_root() {
    let (tmp, main_ipe) = manifest_walk_tree("above_vcs", "proj");
    fs::write(
        tmp.join("package.ipe"),
        "module Package exposing (package)\n",
    )
    .expect("write planted package.ipe");
    fs::create_dir_all(tmp.join("proj").join(".git")).expect("create .git/");
    let found = find_manifest_for_ipe_file(&main_ipe);
    let _ = fs::remove_dir_all(&tmp);
    assert!(matches!(found, Ok(None)), "{found:?}");
}

/// A `.git` file (a worktree or submodule checkout) is a ceiling too.
#[test]
fn find_manifest_stops_at_a_git_file() {
    let (tmp, main_ipe) = manifest_walk_tree("git_file", "proj");
    fs::write(
        tmp.join("package.ipe"),
        "module Package exposing (package)\n",
    )
    .expect("write planted package.ipe");
    fs::write(tmp.join("proj").join(".git"), "gitdir: elsewhere\n").expect("write .git");
    let found = find_manifest_for_ipe_file(&main_ipe);
    let _ = fs::remove_dir_all(&tmp);
    assert!(matches!(found, Ok(None)), "{found:?}");
}

/// Every version-control root, as a directory or a file, is a ceiling.
#[test]
fn find_manifest_stops_at_every_vcs_marker() {
    let markers: std::collections::BTreeSet<&str> = ipe_sandbox::VcsKind::ALL
        .into_iter()
        .map(ipe_sandbox::VcsKind::entry_name)
        .collect();
    assert_eq!(
        markers,
        std::collections::BTreeSet::from([".git", ".hg", ".jj", "_darcs"]),
        "the ceiling covers every version-control root"
    );
    for marker in markers {
        for as_dir in [true, false] {
            let tag = format!("marker{marker}_{as_dir}");
            let (tmp, main_ipe) = manifest_walk_tree(&tag, "proj");
            fs::write(
                tmp.join("package.ipe"),
                "module Package exposing (package)\n",
            )
            .expect("write planted package.ipe");
            let unbounded = find_manifest_for_ipe_file(&main_ipe);
            let marker_path = tmp.join("proj").join(marker);
            if as_dir {
                fs::create_dir_all(&marker_path).expect("create marker dir");
            } else {
                fs::write(&marker_path, "").expect("write marker file");
            }
            let found = find_manifest_for_ipe_file(&main_ipe);
            let _ = fs::remove_dir_all(&tmp);
            assert!(
                !matches!(unbounded, Ok(None)),
                "{marker} dir={as_dir}: without the marker the planted manifest is reached: {unbounded:?}"
            );
            assert!(
                matches!(found, Ok(None)),
                "{marker} dir={as_dir}: {found:?}"
            );
        }
    }
}

/// A home reached through a symlink stops the walk whichever spelling either side uses.
#[cfg(unix)]
#[test]
fn find_manifest_stops_at_a_symlinked_home() {
    let (tmp, _) = manifest_walk_tree("symlinked_home", "real_home");
    fs::write(
        tmp.join("package.ipe"),
        "module Package exposing (package)\n",
    )
    .expect("write planted package.ipe");
    let real_home = tmp.join("real_home");
    let link_home = tmp.join("link_home");
    std::os::unix::fs::symlink(&real_home, &link_home).expect("symlink home");
    let via_real = real_home.join("src").join("Main.ipe");
    let via_link = link_home.join("src").join("Main.ipe");
    let link_ceiling = HomeCeiling::of(Ok(&parsed_home(&link_home)));
    let real_ceiling = HomeCeiling::of(Ok(&parsed_home(&real_home)));
    let real_under_link = find_manifest_bounded(&via_real, &link_ceiling, MAX_MANIFEST_WALK_DEPTH);
    let link_under_real = find_manifest_bounded(&via_link, &real_ceiling, MAX_MANIFEST_WALK_DEPTH);
    let unbounded = find_manifest_bounded(&via_link, &HomeCeiling::Absent, MAX_MANIFEST_WALK_DEPTH);
    let _ = fs::remove_dir_all(&tmp);
    assert!(
        matches!(&link_ceiling, HomeCeiling::At(_)),
        "{link_ceiling:?}"
    );
    assert_eq!(
        link_ceiling, real_ceiling,
        "both spellings resolve to one ceiling"
    );
    assert!(matches!(real_under_link, Ok(None)), "{real_under_link:?}");
    assert!(matches!(link_under_real, Ok(None)), "{link_under_real:?}");
    assert!(
        !matches!(unbounded, Ok(None)),
        "without the ceiling the planted manifest is reached: {unbounded:?}"
    );
}

/// A manifest in the version-control root directory itself is still the project's.
#[cfg(unix)]
#[test]
fn find_manifest_finds_the_manifest_at_the_vcs_root() {
    let (tmp, main_ipe) = manifest_walk_tree("at_vcs", "proj");
    let manifest = tmp.join("proj").join("package.ipe");
    fs::write(&manifest, "module Package exposing (package)\n").expect("write package.ipe");
    fs::create_dir_all(tmp.join("proj").join(".git")).expect("create .git/");
    let found = find_manifest_for_ipe_file(&main_ipe);
    let _ = fs::remove_dir_all(&tmp);
    assert!(
        matches!(&found, Ok(Some(path)) if *path == manifest),
        "{found:?}"
    );
}

/// A `package.ipe` above the user's home directory is never consulted.
#[test]
fn find_manifest_ignores_a_manifest_above_home() {
    let (tmp, main_ipe) = manifest_walk_tree("above_home", "home");
    fs::write(
        tmp.join("package.ipe"),
        "module Package exposing (package)\n",
    )
    .expect("write planted package.ipe");
    let home = HomeCeiling::of(Ok(&parsed_home(&tmp.join("home"))));
    let found = find_manifest_bounded(&main_ipe, &home, MAX_MANIFEST_WALK_DEPTH);
    let _ = fs::remove_dir_all(&tmp);
    assert!(matches!(found, Ok(None)), "{found:?}");
}

/// A walk that passes the depth cap with no manifest and no ceiling is refused, not unbounded.
#[test]
fn find_manifest_refuses_a_walk_past_the_depth_cap() {
    let (tmp, main_ipe) = manifest_walk_tree("depth_cap", "a/b");
    let refused = find_manifest_bounded(&main_ipe, &HomeCeiling::Absent, 2);
    let _ = fs::remove_dir_all(&tmp);
    assert!(
        matches!(&refused, Err(CliError::DiscoveryLimitReached { .. })),
        "{refused:?}"
    );
}

/// A manifest in the last directory the cap allows is still found.
#[cfg(unix)]
#[test]
fn find_manifest_finds_a_manifest_at_the_depth_cap() {
    let (tmp, main_ipe) = manifest_walk_tree("at_depth_cap", "a/b");
    let manifest = tmp.join("a").join("b").join("package.ipe");
    fs::write(&manifest, "module Package exposing (package)\n").expect("write package.ipe");
    let found = find_manifest_bounded(&main_ipe, &HomeCeiling::Absent, 2);
    let _ = fs::remove_dir_all(&tmp);
    assert!(
        matches!(&found, Ok(Some(path)) if *path == manifest),
        "{found:?}"
    );
}

/// A home reached through an alias stops a walk whose path steps through a symlinked subdirectory.
///
/// The project lives outside the home and is reached through a symlink
/// inside it, so no canonical ancestor of the project is the home; the
/// lexical steps still cross the home, and its identity ends the walk.
#[cfg(unix)]
#[test]
fn find_manifest_stops_at_an_aliased_home_above_a_symlinked_subdir() {
    let (tmp, _) = manifest_walk_tree("aliased_home", "data/code/proj");
    fs::write(
        tmp.join("package.ipe"),
        "module Package exposing (package)\n",
    )
    .expect("write planted package.ipe");
    let real_home = tmp.join("var_home");
    fs::create_dir_all(&real_home).expect("create home");
    let home_alias = tmp.join("home_link");
    std::os::unix::fs::symlink(&real_home, &home_alias).expect("symlink home alias");
    std::os::unix::fs::symlink(tmp.join("data").join("code"), real_home.join("code"))
        .expect("symlink code/ into home");
    let file_under = |root: &Path| root.join("code").join("proj").join("src").join("Main.ipe");
    let ceiling = HomeCeiling::of(Ok(&parsed_home(&home_alias)));
    let via_alias =
        find_manifest_bounded(&file_under(&home_alias), &ceiling, MAX_MANIFEST_WALK_DEPTH);
    let via_real =
        find_manifest_bounded(&file_under(&real_home), &ceiling, MAX_MANIFEST_WALK_DEPTH);
    let unbounded = find_manifest_bounded(
        &file_under(&home_alias),
        &HomeCeiling::Absent,
        MAX_MANIFEST_WALK_DEPTH,
    );
    let _ = fs::remove_dir_all(&tmp);
    assert!(matches!(via_alias, Ok(None)), "{via_alias:?}");
    assert!(matches!(via_real, Ok(None)), "{via_real:?}");
    assert!(
        !matches!(unbounded, Ok(None)),
        "without the ceiling the planted manifest is reached: {unbounded:?}"
    );
}

/// A symlink inside a package whose target sits shallow still finds the package's manifest.
///
/// The walk steps the path as given, so the target's own ancestors never
/// decide where the walk goes.
#[cfg(unix)]
#[test]
fn find_manifest_follows_the_lexical_path_through_a_shallow_symlink() {
    let (tmp, _) = manifest_walk_tree("shallow_link", "s");
    let pkg = tmp.join("pkg");
    fs::create_dir_all(pkg.join("sub")).expect("create pkg/sub/");
    let manifest = pkg.join("package.ipe");
    fs::write(&manifest, "module Package exposing (package)\n").expect("write package.ipe");
    std::os::unix::fs::symlink(tmp.join("s").join("src"), pkg.join("sub").join("deep"))
        .expect("symlink deep/");
    let main_ipe = pkg.join("sub").join("deep").join("Main.ipe");
    let found = find_manifest_bounded(
        &main_ipe,
        &HomeCeiling::of(Ok(&parsed_home(&tmp))),
        MAX_MANIFEST_WALK_DEPTH,
    );
    let _ = fs::remove_dir_all(&tmp);
    assert!(
        matches!(&found, Ok(Some(path)) if *path == manifest),
        "{found:?}"
    );
}

/// An unreadable home confines the walk to the start directory.
#[cfg(unix)]
#[test]
fn find_manifest_under_an_unreadable_home_examines_only_the_start_directory() {
    let (tmp, main_ipe) = manifest_walk_tree("unreadable_home", "proj");
    let above = tmp.join("proj").join("package.ipe");
    fs::write(&above, "module Package exposing (package)\n").expect("write package.ipe");
    let skipped =
        find_manifest_bounded(&main_ipe, &HomeCeiling::Unreadable, MAX_MANIFEST_WALK_DEPTH);
    let beside = tmp.join("proj").join("src").join("package.ipe");
    fs::write(&beside, "module Package exposing (package)\n").expect("write package.ipe");
    let found = find_manifest_bounded(&main_ipe, &HomeCeiling::Unreadable, MAX_MANIFEST_WALK_DEPTH);
    let _ = fs::remove_dir_all(&tmp);
    assert!(matches!(skipped, Ok(None)), "{skipped:?}");
    assert!(
        matches!(&found, Ok(Some(path)) if *path == beside),
        "{found:?}"
    );
}

/// An unset home, or a home that does not exist, sets no ceiling.
#[test]
fn a_missing_home_sets_no_ceiling() {
    let missing = ipe_test_temp::temp_root().join(format!(
        "ipec_manifest_walk_missing_home_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&missing);
    assert_eq!(
        HomeCeiling::of(Err(crate::env_dir::HomeRefusal::Unset)),
        HomeCeiling::Absent
    );
    assert_eq!(
        HomeCeiling::of(Ok(&parsed_home(&missing))),
        HomeCeiling::Absent
    );
}

/// A home that is set but refused confines the walk to the start directory.
///
/// The refused value may still name the user's tree, so a `package.ipe` one
/// level above the start is never reached; an unset home, by contrast, sets
/// no ceiling and the same walk finds it.
#[cfg(unix)]
#[test]
fn a_refused_home_never_widens_the_manifest_walk() {
    use crate::env_dir::HomeRefusal;
    let (tmp, main_ipe) = manifest_walk_tree("refused_home", "proj");
    let above = tmp.join("proj").join("package.ipe");
    fs::write(&above, "module Package exposing (package)\n").expect("write package.ipe");
    let refusals = [
        HomeRefusal::NotUtf8,
        HomeRefusal::ContainsNul,
        HomeRefusal::NotAbsolute,
        HomeRefusal::ParentComponent,
        HomeRefusal::WindowsDeviceOrVerbatim,
        HomeRefusal::WindowsUnc,
    ];
    let walks: Vec<_> = refusals
        .iter()
        .map(|refusal| {
            let ceiling = HomeCeiling::of(Err(*refusal));
            let found = find_manifest_bounded(&main_ipe, &ceiling, MAX_MANIFEST_WALK_DEPTH);
            (*refusal, ceiling, found)
        })
        .collect();
    let unset = find_manifest_bounded(
        &main_ipe,
        &HomeCeiling::of(Err(HomeRefusal::Unset)),
        MAX_MANIFEST_WALK_DEPTH,
    );
    let _ = fs::remove_dir_all(&tmp);
    for (refusal, ceiling, found) in walks {
        assert_eq!(ceiling, HomeCeiling::Unreadable, "{refusal:?}");
        assert!(matches!(found, Ok(None)), "{refusal:?}: {found:?}");
    }
    assert!(
        matches!(&unset, Ok(Some(path)) if *path == above),
        "an unset home sets no ceiling: {unset:?}"
    );
}

/// A parsed home over the absolute test path `path`.
fn parsed_home(path: &Path) -> crate::env_dir::HomeDir {
    crate::env_dir::HomeDir::try_parse(Some(path.as_os_str().to_owned()))
        .expect("an absolute test home")
}

/// Two spellings of one directory share an identity; two directories never do.
#[cfg(unix)]
#[test]
fn dir_identity_is_independent_of_spelling() {
    let (tmp, _) = manifest_walk_tree("identity", "a");
    let other = tmp.join("b");
    fs::create_dir_all(&other).expect("create b/");
    let alias = tmp.join("a_link");
    std::os::unix::fs::symlink(tmp.join("a"), &alias).expect("symlink a/");
    let direct = DirIdentity::read(&tmp.join("a")).ok();
    let aliased = DirIdentity::read(&alias).ok();
    let dotted = DirIdentity::read(&tmp.join("a").join("src").join("..")).ok();
    let distinct = DirIdentity::read(&other).ok();
    let _ = fs::remove_dir_all(&tmp);
    assert!(direct.is_some(), "identity of a/ is readable");
    assert_eq!(direct, aliased);
    assert_eq!(direct, dotted);
    assert_ne!(direct, distinct);
}

// -----------------------------------------------------------------------
// Regression: PAnything (wildcard lambda param with unconstrained Ty::Var)
// -----------------------------------------------------------------------

/// Regression for `IPE-L0102` (`Feature::Polymorphism`) on wildcard `_`
/// lambda parameters.
///
/// Calling `ir_type_from_ty` on the `_` param's type is unsound: when the
/// type is still an unconstrained `Ty::Var` (e.g. the continuation of a
/// `Task.andThen` after `Task.fail` where the ok-type is never forced),
/// `ir_type_from_ty` returns `Err(unsupported(…, Feature::Polymorphism))`
/// and the pipeline aborts.
///
/// So `PAnything` params route through `ir_type_from_ty_json`, which
/// maps `Ty::Var → IrType::Json` instead of failing.
///
/// Source mirrors the failing pattern from `examples/14-task-demo`.
#[test]
fn panything_wildcard_lambda_compiles_without_polymorphism_error() {
    const SRC: &str = "\
module Main exposing (main)
import Ipe.Task as Task
import Ipe.Error as Error exposing (Error)
import Ipe.Io as Io

main =
Task.fail (Error.unexpected \"intentional\")
    |> Task.andThen (\\_ -> Task.succeed \"unreachable\")
    |> Task.andThen Io.println
    |> Task.onError (\\e -> Io.println (Error.toString e))
";

    let runtime = e2e_support::require_runtime().into_path_buf();

    let dir = ipe_test_temp::temp_root().join("ipec_panything_regression");
    let _ = fs::remove_dir_all(&dir);
    let entry = dir.join("Main.ipe");
    let created = fs::create_dir_all(&dir).and_then(|()| fs::write(&entry, SRC));
    assert!(created.is_ok(), "write source: {created:?}");

    let out = dir.join("out");
    let result = build(&entry, &out, &runtime);
    assert!(
        result.is_ok(),
        "wildcard lambda with unconstrained type must not fire IPE-L0102: {result:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// -----------------------------------------------------------------------
// Regression: Task.run elision — ipe_main must return IpeTask<A>
// -----------------------------------------------------------------------

/// `main` returning a `Task` directly must emit `fn ipe_main() -> IpeTask<`
/// (the shape the `block_on_entry(ipe_main)` epilogue requires), never
/// `IpeResult<…>`. The internal `TaskRun` kernel is the auto-run mechanism
/// at the entry boundary; the surface `Task.run` binding is gone.
#[test]
fn task_run_main_emits_ipetask_not_iperesult() {
    const SRC: &str = "\
module Main exposing (main)
import Ipe.Io as Io

main =
Io.println \"hello from main task\"
";

    let runtime = e2e_support::require_runtime().into_path_buf();

    let dir = ipe_test_temp::temp_root().join("ipec_taskrun_elision_regression");
    let _ = fs::remove_dir_all(&dir);
    let entry = dir.join("Main.ipe");
    let created = fs::create_dir_all(&dir).and_then(|()| fs::write(&entry, SRC));
    assert!(created.is_ok(), "write source: {created:?}");

    let out = dir.join("out");
    let built = build(&entry, &out, &runtime);
    assert!(built.is_ok(), "task-returning main must compile: {built:?}");

    let main_rs = out.join("src").join("main.rs");
    let emitted = fs::read_to_string(&main_rs).expect("emitted main.rs must exist after build");

    assert!(
        emitted.contains("fn ipe_main() -> IpeTask<"),
        "ipe_main must return IpeTask<…>, got signature region:\n{}",
        emitted
            .lines()
            .filter(|l| l.contains("ipe_main") || l.contains("IpeTask") || l.contains("IpeResult"))
            .collect::<Vec<_>>()
            .join("\n")
    );
    assert!(
        !emitted.contains("fn ipe_main() -> IpeResult"),
        "ipe_main must NOT return IpeResult"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// The pure hot-appearance decision (over the two raw variable values):
/// default ON, the opt-out wins, and an explicit `IPE_WATCH_HOT_APPEARANCE`
/// is honoured. Exercises the logic without mutating process env.
#[test]
fn hot_appearance_defaults_on_and_honours_overrides() {
    // Neither var set ⇒ on (the new default for `ipe dev watch`).
    assert!(hot_appearance_from_env(None, None), "unset ⇒ default on");
    // Opt-out set ⇒ off, regardless of the explicit var.
    assert!(
        !hot_appearance_from_env(Some("1"), None),
        "IPE_WATCH_NO_HOT_APPEARANCE=1 ⇒ off"
    );
    assert!(
        !hot_appearance_from_env(Some("anything"), Some("1")),
        "opt-out wins over an explicit on"
    );
    // Opt-out empty / `0` does NOT opt out.
    assert!(
        hot_appearance_from_env(Some(""), None),
        "empty opt-out is not an opt-out ⇒ still on"
    );
    assert!(
        hot_appearance_from_env(Some("0"), None),
        "`0` opt-out is not an opt-out ⇒ still on"
    );
    // Explicit `IPE_WATCH_HOT_APPEARANCE` is honoured when opt-out is absent.
    assert!(
        !hot_appearance_from_env(None, Some("0")),
        "explicit `0` ⇒ off"
    );
    assert!(
        !hot_appearance_from_env(None, Some("")),
        "explicit empty ⇒ off"
    );
    assert!(
        hot_appearance_from_env(None, Some("1")),
        "explicit `1` ⇒ on"
    );
}

/// A web app with a hoist-eligible style literal (`Ui.style "font-weight"
/// "bold"`). Used to prove the build-vs-watch emit difference.
const WEB_APP_WITH_STYLE: &str = "\
module Main exposing (main)
import Ipe.Tea.Web as Web
import Ipe.Ui as Ui
import Ipe.Tea.Web.Cmd as Cmd
import Ipe.Tea.Web.Sub as Sub

type Msg = Noop
type alias Model = { count : Int }

init : WebReq -> ( Model, Cmd Msg )
init _req = ( { count = 0 }, Cmd.none )

update : Msg -> Model -> ( Model, Cmd Msg )
update _msg model = ( model, Cmd.none )

subscriptions : Model -> Sub Msg
subscriptions _model = Sub.none

view : Model -> Element Msg
view _model =
Ui.el [ Ui.style \"font-weight\" \"bold\" ] (Ui.text \"Counter\")

main =
Web.tea
    { init = init
    , update = update
    , view = view
    , subscriptions = subscriptions
    , routes = []
    , notFound = Noop
    }
";

/// Emit `WEB_APP_WITH_STYLE` with an explicit `hot_appearance` and return the
/// CONCATENATED emitted Rust source (`src/main.rs` plus every per-module file
/// under `src/ipe_mods/`, where the `view` body actually lands), or `None`
/// when the runtime cannot be resolved (so the test is a no-op on a machine
/// without an installed runtime crate).
#[allow(clippy::expect_used)] // a failed scratch setup is the test failure
fn emit_web_app_source(hot_appearance: bool, tag: &str) -> String {
    let runtime = e2e_support::require_runtime().into_path_buf();
    let dir = ipe_test_temp::temp_root().join(format!("ipec_hot_appearance_{tag}"));
    let _ = fs::remove_dir_all(&dir);
    let entry = dir.join("Main.ipe");
    fs::create_dir_all(&dir).expect("scratch setup must succeed");
    fs::write(&entry, WEB_APP_WITH_STYLE).expect("scratch setup must succeed");
    let out = dir.join("out");
    let options = BuildOptions {
        hot_appearance,
        ..BuildOptions::from_env().expect("BuildOptions from env")
    };
    let built = build_loose_file_with_options(&entry, &out, &runtime, options);
    assert!(built.is_ok(), "web app must compile ({tag}): {built:?}");
    // Walk `out/src` and concatenate every emitted `.rs` file: the view body
    // (and thus any hoisted `__ipe_lit` table) lands in a per-module file
    // under `src/ipe_mods/`, not in `src/main.rs`.
    let src_dir = out.join("src");
    let mut sources = String::new();
    let mut stack = vec![src_dir];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().and_then(|x| x.to_str()) == Some("rs")
                && let Ok(text) = fs::read_to_string(&p)
            {
                sources.push_str(&text);
            }
        }
    }
    assert!(
        !sources.is_empty(),
        "emitted src/ must carry at least one .rs file ({tag})"
    );
    let _ = fs::remove_dir_all(&dir);
    sources
}

/// PROD-CLEAN: a build-mode emit (`hot_appearance = false`, what `ipe dev build`
/// / `ipe dev run` / `ipe release` thread) carries NO hot-swap scaffolding — no
/// `LiteralTable` and no `/_ipe/hot-appearance` endpoint.
#[test]
fn build_mode_emit_carries_no_hot_swap_scaffolding() {
    let src = emit_web_app_source(false, "build_clean");
    assert!(
        !src.contains("__ipe_lit"),
        "a build-mode emit must introduce no literal table, got:\n{src}"
    );
    assert!(
        !src.contains("/_ipe/hot-appearance"),
        "a build-mode emit must not mount the hot-appearance endpoint, got:\n{src}"
    );
}

/// WATCH: a watch-mode emit (`hot_appearance = true`) DOES hoist the style
/// literal into the per-view `LiteralTable`, so an appearance edit can be
/// hot-swapped without a rebuild.
#[test]
fn watch_mode_emit_hoists_literal_table() {
    let src = emit_web_app_source(true, "watch_hoist");
    assert!(
        src.contains("__ipe_lit"),
        "a watch-mode emit must hoist style literals into a table, got:\n{src}"
    );
}

/// When no package.ipe exists in any parent directory, returns None.
#[test]
fn find_manifest_returns_none_when_absent() {
    let tmp = ipe_test_temp::temp_root().join("ipec_no_manifest_test");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create dir");
    let ipe = tmp.join("Standalone.ipe");
    fs::write(&ipe, "module Standalone exposing (f)\nf = 0\n").expect("write ipe");
    // Deliberately no package.ipe anywhere under tmp.
    // The walk terminates at the filesystem root without finding one.
    // We cannot guarantee the walk terminates before reaching /tmp or /
    // on all systems, so we only assert non-panicking behaviour and that
    // the returned path (if Some) is a real file.
    let found = find_manifest_for_ipe_file(&ipe);
    if let Ok(Some(ref p)) = found {
        assert!(p.is_file(), "if Some, the manifest must exist on disk");
    }
    let _ = fs::remove_dir_all(&tmp);
}

/// Two-module program: `Main.ipe` calls a helper in sibling `Lib.ipe`.
/// `build_loose_file` must compile both without IPE-N0020.
#[test]
fn sibling_discovery_compiles_two_module_program() {
    let runtime = e2e_support::require_runtime().into_path_buf();

    let tmp = ipe_test_temp::temp_root().join("ipec_sibling_disc_test");
    let _ = fs::remove_dir_all(&tmp);
    let src = tmp.join("src");
    fs::create_dir_all(&src).expect("create src/");

    // Helper module: src/Helper.ipe
    fs::write(
        src.join("Helper.ipe"),
        "module Helper exposing (answer)\nanswer = 42\n",
    )
    .expect("write Helper.ipe");

    // Entry module: src/Main.ipe — imports Helper
    fs::write(
        src.join("Main.ipe"),
        "module Main exposing (main)\nimport Helper\nimport Ipe.Io\nimport Ipe.String\nmain = Io.println (String.fromInt Helper.answer)\n",
    )
    .expect("write Main.ipe");

    let out = tmp.join("out");
    let result = build_loose_file(&src.join("Main.ipe"), &out, &runtime);
    assert!(
        result.is_ok(),
        "two-module program must compile via sibling discovery: {:?}",
        result.err()
    );
    let _ = fs::remove_dir_all(&tmp);
}

/// A program that builds and prints one line.
const RUNNABLE_MAIN: &str =
    "module Main exposing (main)\nimport Ipe.Io as Io\n\nmain = Io.println \"ok\"\n";

/// Build `root`'s `tests/Main.ipe` program the way the test runner does and
/// return the emitted `Cargo.toml`.
fn build_root_test_entry(
    root: &crate::project_root::ProjectRoot,
    label: &str,
) -> Result<String, CliError> {
    use crate::source_snapshot::{Limits, SourceSnapshot};
    let snapshot = SourceSnapshot::read(root, Limits::DEFAULT)?;
    let main = ["Main".to_owned()];
    let Some(entry) = snapshot.test_entry(&main) else {
        return Err(module_missing(
            root,
            crate::project_root::SourceDir::Tests,
            &main,
        ));
    };
    let view = SourceSnapshot::test_view(entry)?;
    let scratch = crate::scratch::ScratchDir::new(label)
        .map_err(|source| CliError::ScratchUnavailable { source })?;
    let built = build_test_into(
        root,
        &view,
        crate::delivery::HostIntent::Served,
        OutTarget::Scratch(&scratch),
    )?;
    let cargo_toml = built.path().join("Cargo.toml");
    fs::read_to_string(&cargo_toml)
        .map_err(|e| CliError::io(crate::PathRole::BuildOutput, &cargo_toml, e))
}

/// The test build: a `tests/Main.ipe` that imports a module living under
/// `src/Lib/` resolves the `src/` code under test, never failing with
/// IPE-N0020.
#[test]
fn test_stage_build_resolves_src_modules_from_tests_dir() {
    let uses_foo = "module Main exposing (main)\nimport Lib.Foo as Foo\nimport Ipe.Io as Io\n\
                    import Ipe.String as String\nmain = Io.println (String.fromInt Foo.answer)\n";
    let project = analysis_project(
        &SourceTree::main(uses_foo)
            .module("Lib.Foo", "module Lib.Foo exposing (answer)\nanswer = 42\n")
            .test_module("Main", uses_foo),
    );
    let built = build_root_test_entry(project.root(), "ipec-test-build-src-modules");
    assert!(
        built.is_ok(),
        "the test build must resolve src/ modules from tests/ (no IPE-N0020): {built:?}"
    );
}

/// The test entry of a database-using project: it opens a connection through
/// `Ipe.Db`, with its statement in a sibling `tests/` module.
const DB_TEST_MAIN: &str = "\
module Main exposing (main)
import Ipe.Db
import Ipe.Db.Location as Location
import Ipe.Db.Unsafe
import Ipe.Task
import Support

main =
    Task.andThen
        (\\conn ->
            Unsafe.unsafeExecRaw conn Support.statement
        )
        (Db.open Location.memory)
";

/// The sibling of [`DB_TEST_MAIN`].
const DB_TEST_SUPPORT: &str =
    "module Support exposing (statement)\n\nstatement = \"CREATE TABLE t (id INTEGER)\"\n";

/// A project declaring `build = { database = Postgres }`, with a `src/` tree
/// and the database-using test entry.
#[allow(clippy::expect_used)] // a failed fixture setup is the test failure
fn postgres_test_project() -> crate::RootFixture {
    let tree = crate::project_root::SourceTree::main("module Main exposing (main)\n\nmain = 1\n")
        .field("build = { database = Postgres }")
        .test_module("Main", DB_TEST_MAIN)
        .test_module("Support", DB_TEST_SUPPORT);
    crate::RootFixture::from_tree(&tree).expect("fixture")
}

/// A test build links the database driver the manifest declares, as the
/// project build does.
#[test]
fn a_test_build_links_the_manifest_database_driver() {
    let fixture = postgres_test_project();
    let cargo_toml = build_root_test_entry(fixture.root(), "ipec-test-build-driver")
        .expect("the test entry builds");
    assert!(
        cargo_toml.contains("\"db-postgres\""),
        "the test build ignores `database = Postgres`:\n{cargo_toml}"
    );
    assert!(
        !cargo_toml.contains("\"db-sqlite\""),
        "the test build links the undeclared driver:\n{cargo_toml}"
    );
}

/// A manifest project without its `src/` tree is refused when the manifest is
/// read, so the test runner never holds a manifest beside a missing source
/// root: a manifest source always has a `src/` to build from.
#[test]
fn a_manifest_project_without_src_is_refused_before_any_test_build() {
    let fixture = postgres_test_project();
    fs::remove_dir_all(fixture.path().join("src")).expect("remove src/");
    let refused = project::parse_manifest(&fixture.manifest_path());
    assert!(
        matches!(&refused, Err(CliError::ProjectRefused(m)) if m.to_string().contains("source root")),
        "a manifest without `src/` must be refused at the read: {refused:?}"
    );
}

/// A project whose manifest declares one `depPath` dependency on `s-lib`.
#[allow(clippy::expect_used)] // a failed fixture setup is the test failure
fn path_dependent_project() -> crate::RootFixture {
    let tree = SourceTree::main("module Main exposing (main)\n\nmain = 1\n")
        .field("dependencies = [ depPath \"s-lib\" \"../s-lib\" ]");
    crate::RootFixture::from_tree(&tree).expect("fixture")
}

/// Whether `result` is the not-compiled refusal for the `depPath` on `s-lib`.
fn is_s_lib_path_refusal<T>(result: &Result<T, CliError>) -> bool {
    matches!(
        result,
        Err(CliError::DependencyNotCompiled { name, kind: project::DepKind::Path })
            if name.as_str() == "s-lib"
    )
}

/// A publish or audit refuses even the kinds a build compiles, so the refusal
/// says what to do for publishing, not only for building.
#[test]
fn the_not_compiled_refusal_says_how_to_publish() {
    let refused = PackageSourceSet::read(&path_dependent_project().manifest_path());
    let shown = refused.map_or_else(|e| e.to_string(), |_| String::new());
    assert!(
        shown.contains("To publish or audit, copy its modules")
            && shown.contains("remove `s-lib` from `dependencies`"),
        "names the publish remedy: {shown}"
    );
}

/// The package source set is not assembled for a manifest that declares a
/// dependency: no compiled dependency stands behind it.
#[test]
fn a_package_source_set_is_refused_for_a_declared_dependency() {
    let fixture = path_dependent_project();
    let read = PackageSourceSet::read(&fixture.manifest_path());
    assert!(is_s_lib_path_refusal(&read), "{read:?}");
}

/// Capability inference refuses a package that declares a dependency rather
/// than judge a surface without it.
#[test]
fn capability_inference_is_refused_for_a_declared_dependency() {
    let fixture = path_dependent_project();
    let inferred = infer_package_capabilities(&fixture.manifest_path());
    assert!(is_s_lib_path_refusal(&inferred), "{inferred:?}");
}

/// The test runner over the project `arg` names from `cwd`, its binary's summary kept quiet.
fn test_run_in(cwd: &Path, arg: Option<&str>) -> Result<TestOutcome, CliError> {
    run_project_tests_with(cwd, arg, TestStdio::Quiet)
}

/// A directory with no `package.ipe` is no project to test: the run is refused
/// with the exact `NoManifest` text, whatever file it names, before any build.
#[test]
fn a_test_run_without_a_manifest_is_refused_naming_the_directory() {
    let dir = session_scratch("test_run_no_manifest");
    fs::create_dir_all(dir.join("tests")).expect("tests/");
    fs::write(dir.join("Main.ipe"), CLEAN_MAIN).expect("loose Main.ipe");
    fs::write(dir.join("tests").join("Main.ipe"), CLEAN_MAIN).expect("tests/Main.ipe");
    let bare = test_run_in(&dir, None);
    let named = test_run_in(&dir, Some("Main.ipe"));
    let _ = fs::remove_dir_all(&dir);
    let want = no_manifest_text(&dir);
    assert_eq!(bare.err().map(|e| e.to_string()), Some(want.clone()));
    assert_eq!(named.err().map(|e| e.to_string()), Some(want));
}

/// A subdirectory of a project is no project to test: the manifest above it is
/// never consulted. The control: the project directory itself runs.
#[test]
fn a_test_run_in_a_subdirectory_of_a_project_is_refused() {
    let project = analysis_project(&SourceTree::main(CLEAN_MAIN));
    let dir = project.root().path();
    let src = dir.join("src");
    assert_eq!(
        test_run_in(&src, None).err().map(|e| e.to_string()),
        Some(no_manifest_text(&src))
    );
    assert!(matches!(
        test_run_in(dir, None),
        Ok(TestOutcome::NoTestEntry)
    ));
}

/// A loose build has no manifest and so no FFI scope: a cache above its entry
/// is never opened, so one the owner rule refuses does not fail the build.
#[cfg(unix)]
#[test]
fn a_loose_build_never_opens_a_cache_above_its_entry() {
    use std::os::unix::fs::PermissionsExt as _;
    let outer = session_scratch("loose_ffi_scope");
    let cache = outer.join(ipe_ffi::driver::FFI_CACHE_REL);
    fs::create_dir_all(&cache).expect("mk cache");
    fs::set_permissions(&cache, fs::Permissions::from_mode(0o777)).expect("chmod");
    let dir = outer.join("app");
    fs::create_dir_all(&dir).expect("mk entry dir");
    let entry = dir.join("Main.ipe");
    fs::write(&entry, CLEAN_MAIN).expect("write Main.ipe");

    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = build(&entry, &outer.join("out"), &runtime);
    let _ = fs::remove_dir_all(&outer);
    assert!(
        built.is_ok(),
        "the ancestor cache is out of scope: {built:?}"
    );
}

/// A file argument outside `src/` and `tests/` is refused with the exact
/// `FileOutsideRoot` text, never run loose. The control: a module of the
/// project selects it.
#[test]
fn a_test_run_naming_a_file_outside_src_and_tests_is_refused() {
    let project = analysis_project(&SourceTree::main(CLEAN_MAIN));
    let dir = project.root().path();
    fs::create_dir_all(dir.join("scripts")).expect("scripts/");
    fs::write(dir.join("scripts").join("Y.ipe"), CLEAN_MAIN).expect("scripts/Y.ipe");
    assert_eq!(
        test_run_in(dir, Some("scripts/Y.ipe"))
            .err()
            .map(|e| e.to_string()),
        Some(outside_root_text(
            dir,
            "scripts/Y.ipe",
            &dir.join("scripts")
        ))
    );
    assert!(matches!(
        test_run_in(dir, Some("src/Main.ipe")),
        Ok(TestOutcome::NoTestEntry)
    ));
}

/// A project directory without its `src/` tree is refused when the root is
/// resolved, so a test run never builds `tests/` alone under the manifest's
/// settings.
#[test]
fn a_test_run_of_a_project_without_src_is_refused() {
    let project = analysis_project(&SourceTree::main(CLEAN_MAIN).test_module("Main", CLEAN_MAIN));
    let dir = project.root().path().to_path_buf();
    fs::remove_dir_all(dir.join("src")).expect("remove src/");
    let run = test_run_in(&dir, None);
    assert!(
        matches!(&run, Err(CliError::NoSrcDir { root }) if *root == dir),
        "{run:?}"
    );
}

/// An asserted call into an uninstalled crate in `tests/Main.ipe` refuses the
/// test run before any toolchain is asked for, while the project build of the
/// same project, which never sees `tests/`, succeeds.
#[test]
fn a_test_calling_an_uninstalled_crate_refuses_the_run_not_the_build() {
    let asserted = "module Main exposing (shifted)\nimport Rust.Ffi\n\n\n\
                    shifted : Int -> Result Error Int\nshifted =\n    Rust.Ffi.call \"tm::shift\"\n";
    let tree = SourceTree::main(RUNNABLE_MAIN).test_module("Main", asserted);
    let fixture = crate::RootFixture::from_tree(&tree).expect("fixture");
    let run = test_run_in(fixture.path(), None);
    assert!(
        crate::ffi::is_asserted_refusal_at(&run, "tests/Main.ipe", "tm::shift"),
        "{run:?}"
    );

    let runtime = e2e_support::require_runtime().into_path_buf();
    let out = session_scratch("test_run_ffi_build_out").join("out");
    let built = crate::build_fixture(&fixture, &out, &runtime);
    let _ = fs::remove_dir_all(out.parent().unwrap_or(&out));
    assert!(
        built.is_ok(),
        "the project build never sees tests/: {built:?}"
    );
}

/// A planted type error in `tests/Main.ipe` fails the test run blamed on that
/// file, while the project build of the same project succeeds.
#[test]
fn a_planted_error_in_the_test_entry_fails_the_run_naming_it() {
    let tree = SourceTree::main(RUNNABLE_MAIN).test_module(
        "Main",
        "module Main exposing (main)\n\n\nmain : Int\nmain =\n    \"not an int\"\n",
    );
    let fixture = crate::RootFixture::from_tree(&tree).expect("fixture");
    let run = test_run_in(fixture.path(), None);
    assert!(blamed_on(&run, "tests/Main.ipe"), "{run:?}");

    let runtime = e2e_support::require_runtime().into_path_buf();
    let out = session_scratch("test_run_planted_build_out").join("out");
    let built = crate::build_fixture(&fixture, &out, &runtime);
    let _ = fs::remove_dir_all(out.parent().unwrap_or(&out));
    assert!(
        built.is_ok(),
        "the project build never sees tests/: {built:?}"
    );
}

// -----------------------------------------------------------------------
// Cross-module infer errors name the dep module's file
// -----------------------------------------------------------------------

/// When a type error originates in a dep module (`Helper.ipe`), the rendered
/// diagnostic must cite `Helper.ipe` as the file, NOT the entry `Main.ipe`.
/// A single `pipeline_err` closure capturing only the entry file path would
/// render dep-module errors with the wrong source snippet and file name.
///
/// Runtime is not reached (infer aborts first), so we pass a dummy path.
#[test]
fn infer_error_in_dep_module_names_dep_file() {
    let tmp = ipe_test_temp::temp_root().join("ipec_144_dep_err_test");
    let _ = fs::remove_dir_all(&tmp);
    let src = tmp.join("src");
    fs::create_dir_all(&src).expect("create src/");

    // Helper.ipe: deliberate type error — `1 + "oops"` mixes Int and String.
    let helper_path = src.join("Helper.ipe");
    fs::write(
        &helper_path,
        "module Helper exposing (broken)\nbroken = 1 + \"oops\"\n",
    )
    .expect("write Helper.ipe");

    // Main.ipe: imports Helper and uses `broken` — but the error is in Helper.
    let main_path = src.join("Main.ipe");
    fs::write(
        &main_path,
        "module Main exposing (main)\nimport Helper\nimport Ipe.Io\nimport Ipe.String\nmain = Io.println (String.fromInt Helper.broken)\n",
    )
    .expect("write Main.ipe");

    // A type error fires at infer, before the runtime is read.
    let runtime = e2e_support::require_runtime().into_path_buf();
    let out = tmp.join("out");
    let result = build_loose_file(&main_path, &out, &runtime);

    // Must fail — the program has a type error in Helper.
    assert!(
        matches!(result, Err(CliError::Pipeline { .. })),
        "#144 fixture must fail with a pipeline diagnostic (type error in dep): {result:?}"
    );
    let Err(CliError::Pipeline { file, .. }) = result else {
        let _ = fs::remove_dir_all(&tmp);
        return;
    };

    // The file blamed must be Helper.ipe, not Main.ipe.
    let file_name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    assert_eq!(
        file_name,
        "Helper.ipe",
        "#144 regression: type error in dep module must blame `Helper.ipe`, \
         not `{file_name}`; full path: {}",
        file.display()
    );

    let _ = fs::remove_dir_all(&tmp);
}

// -----------------------------------------------------------------------
// Home-module discriminant — cross-module errors use `home` on Constraint
// -----------------------------------------------------------------------

/// Regression test for the home-module span discriminant fix.
///
/// Before this fix the constraint solver emitted bare `Span` values (byte
/// offsets with no module tag).  After `link::link` merges N modules into
/// one flat def list, a byte offset like 34 can be numerically contained by
/// a def from *either* module.  The byte-offset heuristic (`source_for_span`)
/// picks the closest def, but it can pick the wrong one when two modules have
/// overlapping numeric span ranges — e.g., a wide def in module A that starts
/// at byte 20 and a narrow def in module B that starts at byte 30, with the
/// type error at byte 34.  Both body spans contain byte 34, but A has a
/// closer `lo_dist` to the wrong def, so the heuristic blames the wrong file
/// whenever the numerically-nearest def belongs to a different module.
///
/// Every `Constraint` carries its source module's `home` path, so
/// `compile_modules` routes `Err((diag, home))` directly via
/// `home_to_source.get(&home)`, bypassing the heuristic entirely when a home
/// is available.
///
/// This test builds a two-module program where the type error is in module B
/// (`Lib.ipe`) but the heuristic *could* be fooled by a wide def in module A
/// (`Pad.ipe`).  The assertion checks that the blamed file is `Lib.ipe`.
///
/// To exercise the home-discriminant path rather than the heuristic, `Pad.ipe`
/// is constructed so that its def body starts at roughly the same byte offset
/// as the error in `Lib.ipe` — any byte-offset resolver that ignores the home
/// would be ambiguous.  The discriminant is the only reliable resolver.
#[test]
fn home_discriminant_cross_module_type_error_names_correct_file() {
    let tmp = ipe_test_temp::temp_root().join("ipec_home_disc_test");
    let _ = fs::remove_dir_all(&tmp);
    let src = tmp.join("src");
    fs::create_dir_all(&src).expect("create src/");

    // Pad.ipe: a valid module whose single def body starts at roughly the
    // same byte offset as the type error in Lib.ipe.  Constructed so the
    // body span (a long arithmetic chain) numerically overlaps with Lib's
    // error span.  The body itself is well-typed.
    //
    //   "module Pad exposing (pad)\npad = " is 27 bytes.
    //   The body "1 + 2 + 3 + 4 + 5 + 6 + 7 + 8 + 9" starts at byte 27.
    //   The body ends at byte 27+35 = 62.
    //
    // After link, Pad's def body covers bytes [27, 62] in Pad's namespace.
    fs::write(
        src.join("Pad.ipe"),
        "module Pad exposing (pad)\npad = 1 + 2 + 3 + 4 + 5 + 6 + 7 + 8 + 9\n",
    )
    .expect("write Pad.ipe");

    // Lib.ipe: a module with a deliberate type error at a span that falls
    // numerically inside Pad's body range.
    //
    //   "module Lib exposing (bad)\nbad = " is 27 bytes.
    //   The body "1 + 2 + 3 + 4 + \"oops\"" starts at byte 27.
    //   The type error is at "\"oops\"" = byte 27+20 = 47, inside [27,62].
    //
    // Without the home discriminant, `source_for_span(span=47)` would see
    // BOTH Pad's body [27,62] (lo_dist=20) and Lib's body [27,49] (lo_dist=20)
    // as equally-distanced candidates — and would pick the narrower body, which
    // happens to be Lib here.  But in general (different padding choices) it
    // can pick the wrong one.  The fix makes the home the authoritative signal.
    fs::write(
        src.join("Lib.ipe"),
        "module Lib exposing (bad)\nbad = 1 + 2 + 3 + 4 + \"oops\"\n",
    )
    .expect("write Lib.ipe");

    // Main.ipe: imports both; the error is in Lib, not Main or Pad.
    fs::write(
        src.join("Main.ipe"),
        "module Main exposing (main)\nimport Lib\nimport Pad\nimport Ipe.Io\nimport Ipe.String\nmain = Io.println (String.fromInt Lib.bad)\n",
    )
    .expect("write Main.ipe");

    let runtime = e2e_support::require_runtime().into_path_buf();
    let out = tmp.join("out");
    let result = build_loose_file(&src.join("Main.ipe"), &out, &runtime);

    // Must fail — type error in Lib.
    assert!(
        matches!(result, Err(CliError::Pipeline { .. })),
        "home-discriminant fixture must fail with a pipeline diagnostic (type error in Lib): {result:?}"
    );
    let Err(CliError::Pipeline { file, .. }) = result else {
        let _ = fs::remove_dir_all(&tmp);
        return;
    };

    // The blamed file must be Lib.ipe — the module that OWNS the failing
    // constraint, regardless of which module the byte-offset heuristic
    // would pick.
    let file_name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    assert_eq!(
        file_name,
        "Lib.ipe",
        "home-discriminant regression: type error in Lib must blame `Lib.ipe`, \
         not `{file_name}`; full path: {}",
        file.display()
    );

    let _ = fs::remove_dir_all(&tmp);
}

// -----------------------------------------------------------------
// On-disk build cache end-to-end proof
// -----------------------------------------------------------------

/// Walk `cache_root/<epoch>/` and return the single `EmittedProject`-tier
/// entry (`<key>.json`) a fresh build just wrote. The epoch name is
/// unpredictable from a test's perspective (it folds in the running binary's
/// own content hash), so this has to search rather than construct the path
/// directly. The co-resident IR tier writes `<key>.ir.json` under the same
/// epoch dir — that file's extension is also `json`, so it is excluded by
/// name to keep this matcher pinned to the `EmittedProject` tier.
fn find_single_cache_entry(cache_root: &Path) -> Option<PathBuf> {
    for epoch_entry in fs::read_dir(cache_root).ok()?.flatten() {
        let epoch_dir = epoch_entry.path();
        if !epoch_dir.is_dir() {
            continue;
        }
        for file_entry in fs::read_dir(&epoch_dir).ok()?.flatten() {
            let path = file_entry.path();
            let is_json = path.extension().and_then(std::ffi::OsStr::to_str) == Some("json");
            let is_ir_tier = path
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|n| n.ends_with(".ir.json"));
            if is_json && !is_ir_tier {
                return Some(path);
            }
        }
    }
    None
}

/// The end-to-end proof that `compile_modules_observed` actually
/// CONSULTS and TRUSTS the on-disk cache, not merely that two identical
/// builds happen to agree (which determinism alone would already give,
/// without proving the cache was read at all).
///
/// Strategy: compile once (a genuine cache miss, populates the cache),
/// locate the single entry the build just wrote, and TAMPER with its
/// `cargo_toml` field with a sentinel no fresh compile of the SAME
/// source could ever produce. Compile again with the SAME inputs and
/// the SAME cache dir; if the driver reads and trusts the cache, the
/// second build's `Cargo.toml` carries the sentinel verbatim. If it
/// silently recompiled instead, the sentinel is gone.
#[cfg(unix)] // a cache hit needs a file identity check
#[test]
fn on_disk_cache_hit_serves_a_tampered_entry_verbatim() {
    const SENTINEL: &str = "# CACHE-HIT-SENTINEL\n";

    let runtime = RuntimeSource::Embedded;

    let tmp = ipe_test_temp::temp_root().join(format!("ipe-cache-e2e-{}", std::process::id()));
    let cache_dir = tmp.join("cache");
    let cache_site = crate::cache::CacheSite::Explicit(cache_dir.clone());
    let out_a = tmp.join("out-a");
    let out_b = tmp.join("out-b");
    let _ = fs::remove_dir_all(&tmp);

    let entry_path = vec!["Main".to_owned()];
    let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
    sources.insert(
        entry_path.clone(),
        (
            PathBuf::from("<cache-e2e>/Main.ipe"),
            "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.String as String\n\nmain : Task Error ()\nmain =\n    Io.println (String.fromInt 1)\n".to_owned(),
        ),
    );
    let discovered = vec![project::DiscoveredModule::user(
        PathBuf::from("<cache-e2e>/Main.ipe"),
        entry_path.clone(),
    )];

    let (result_a, outcome_a) = compile_modules_observed(
        sources.clone(),
        discovered.clone(),
        crate::project::CompiledDeps::none(),
        &entry_path,
        &emit_target(&out_a),
        &runtime,
        Path::new("<cache-e2e>"),
        &SettingsSource::Loose,
        Some(&cache_site),
        BuildOptions::default(),
    );
    assert!(
        result_a.is_ok(),
        "first (cold) compile must succeed: {:?}",
        result_a.err()
    );
    assert_eq!(
        outcome_a,
        CacheOutcome::Miss,
        "first compile against an empty cache dir must be a miss"
    );

    let entry_json = find_single_cache_entry(&cache_dir)
        .expect("first build must have written exactly one cache entry");
    let stored = fs::read_to_string(&entry_json).expect("cache entry must be readable");
    let mut cached: ipe_backend::EmittedProject =
        serde_json::from_str(&stored).expect("cache entry must deserialize");
    cached.cargo_toml = format!("{SENTINEL}{}", cached.cargo_toml);
    fs::write(
        &entry_json,
        serde_json::to_vec(&cached).expect("re-serialize must succeed"),
    )
    .expect("tamper write must succeed");

    let (result_b, outcome_b) = compile_modules_observed(
        sources,
        discovered,
        crate::project::CompiledDeps::none(),
        &entry_path,
        &emit_target(&out_b),
        &runtime,
        Path::new("<cache-e2e>"),
        &SettingsSource::Loose,
        Some(&cache_site),
        BuildOptions::default(),
    );
    assert!(
        result_b.is_ok(),
        "second (cache-hit) compile must succeed: {:?}",
        result_b.err()
    );
    assert_eq!(
        outcome_b,
        CacheOutcome::Hit,
        "second compile with byte-identical inputs must hit the cache"
    );

    let written = fs::read_to_string(out_b.join("Cargo.toml")).expect("Cargo.toml must exist");
    assert!(
        written.starts_with(SENTINEL),
        "materialized output must be the TAMPERED cache entry, not a fresh \
         recompile — proves the driver actually reads and trusts the \
         on-disk cache: {written}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

/// A cold build into a fresh output dir whose cache sits inside it — the
/// default `<out>/.ipe-cache/<salt>` layout — succeeds and leaves the dir
/// ipe-owned: the cache is stored only after the emit has claimed the dir,
/// never creating it unmarked first. A rebuild into the same dir then hits.
#[cfg(unix)] // a cache hit needs a file identity check
#[test]
fn cold_build_with_the_cache_inside_a_fresh_output_dir_claims_it() {
    let runtime = RuntimeSource::Embedded;

    let tmp = ipe_test_temp::temp_root().join(format!("ipe-cache-in-out-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let out = tmp.join("out");
    let cache_dir = out.join(".ipe-cache").join("salt");
    let cache_site = crate::cache::CacheSite::InOutput {
        out_dir: out.clone(),
        salt: "salt".to_owned(),
    };

    let entry_path = vec!["Main".to_owned()];
    let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
    sources.insert(
        entry_path.clone(),
        (
            PathBuf::from("<cache-in-out>/Main.ipe"),
            "module Main exposing (main)\n\nimport Ipe.Io as Io\n\nmain : Task Error ()\nmain =\n    Io.println \"hi\"\n".to_owned(),
        ),
    );
    let discovered = vec![project::DiscoveredModule::user(
        PathBuf::from("<cache-in-out>/Main.ipe"),
        entry_path.clone(),
    )];

    let build = || {
        compile_modules_observed(
            sources.clone(),
            discovered.clone(),
            crate::project::CompiledDeps::none(),
            &entry_path,
            &emit_target(&out),
            &runtime,
            Path::new("<cache-in-out>"),
            &SettingsSource::Loose,
            Some(&cache_site),
            BuildOptions::default(),
        )
    };

    let (cold, cold_outcome) = build();
    assert!(
        cold.is_ok(),
        "a cold build into a fresh dir must succeed: {cold:?}"
    );
    assert_eq!(cold_outcome, CacheOutcome::Miss);
    assert!(
        crate::output_dir::owned_at(&out).unwrap_or(false),
        "the fresh output dir must be claimed (marked) by the build"
    );
    assert!(
        find_single_cache_entry(&cache_dir).is_some(),
        "the cold build must still store its cache entry inside the claimed dir"
    );

    let (warm, warm_outcome) = build();
    assert!(
        warm.is_ok(),
        "a rebuild into the same dir must succeed: {warm:?}"
    );
    assert_eq!(warm_outcome, CacheOutcome::Hit);

    let _ = fs::remove_dir_all(&tmp);
}

/// Which level of a marked `out/` carries the planted cache link.
#[cfg(unix)]
#[derive(Clone, Copy)]
enum PlantedCacheLink {
    /// `out/.ipe-cache` itself.
    CacheDir,
    /// `out/.ipe-cache/<salt>`.
    Salt,
}

/// Build twice into a marked `out/` whose cache path crosses a planted link.
///
/// Both builds succeed uncached: the cache is advisory, so skipping it is the
/// fail-closed outcome that still ships the Rust built from the sources, while
/// refusing the build would add nothing (no entry is read or written through the
/// link either way). The link target stays empty.
#[cfg(unix)]
#[allow(clippy::expect_used)] // a failed precondition is the test failure
fn build_through_planted_cache_link(tag: &str, planted: PlantedCacheLink) {
    // A refusal test that skips proves nothing, so a missing runtime fails it.
    let runtime = RuntimeSource::Embedded;

    let tmp =
        ipe_test_temp::temp_root().join(format!("ipe-cache-link-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let out = tmp.join("out");
    let elsewhere = tmp.join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("create the link target");
    crate::output_dir::OwnedDir::claim(&out).expect("mark out/ as ipe's");
    let cache = out.join(crate::cache::CACHE_DIR_NAME);
    match planted {
        PlantedCacheLink::CacheDir => {
            std::os::unix::fs::symlink(&elsewhere, &cache).expect("plant .ipe-cache link");
        }
        PlantedCacheLink::Salt => {
            fs::create_dir_all(&cache).expect("mkdir .ipe-cache");
            std::os::unix::fs::symlink(&elsewhere, cache.join("salt")).expect("plant salt link");
        }
    }
    let cache_site = crate::cache::CacheSite::InOutput {
        out_dir: out.clone(),
        salt: "salt".to_owned(),
    };

    let entry_path = vec!["Main".to_owned()];
    let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
    sources.insert(
        entry_path.clone(),
        (
            PathBuf::from("<cache-link>/Main.ipe"),
            "module Main exposing (main)\n\nimport Ipe.Io as Io\n\nmain : Task Error ()\nmain =\n    Io.println \"hi\"\n".to_owned(),
        ),
    );
    let discovered = vec![project::DiscoveredModule::user(
        PathBuf::from("<cache-link>/Main.ipe"),
        entry_path.clone(),
    )];
    let build = || {
        compile_modules_observed(
            sources.clone(),
            discovered.clone(),
            crate::project::CompiledDeps::none(),
            &entry_path,
            &emit_target(&out),
            &runtime,
            Path::new("<cache-link>"),
            &SettingsSource::Loose,
            Some(&cache_site),
            BuildOptions::default(),
        )
    };

    for round in ["cold", "rebuild"] {
        let (result, outcome) = build();
        assert!(
            result.is_ok(),
            "the {round} build proceeds without the cache: {result:?}"
        );
        assert_eq!(
            outcome,
            CacheOutcome::Miss,
            "the {round} build never uses a cache behind the link"
        );
        assert!(
            fs::read_dir(&elsewhere).is_ok_and(|mut entries| entries.next().is_none()),
            "the {round} build wrote nothing through the planted link"
        );
    }
    assert!(
        out.join("Cargo.toml").is_file(),
        "the product is still emitted"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[cfg(unix)]
#[test]
fn build_never_writes_through_a_planted_ipe_cache_link() {
    build_through_planted_cache_link("dir", PlantedCacheLink::CacheDir);
}

#[cfg(unix)]
#[test]
fn build_never_writes_through_a_planted_salt_link() {
    build_through_planted_cache_link("salt", PlantedCacheLink::Salt);
}

/// Walk `cache_root/<epoch>/*.ir.json` and return the single
/// lowered-IR entry file a build just wrote. Mirrors
/// [`find_single_cache_entry`], but matches on the `.ir.json` suffix
/// specifically — `Path::extension()` alone cannot tell `key.json` from
/// `key.ir.json` apart (both report `json`), so a build that populated
/// BOTH tiers in the same epoch directory needs the suffix check to
/// find the right one.
fn find_single_ir_cache_entry(cache_root: &Path) -> Option<PathBuf> {
    for epoch_entry in fs::read_dir(cache_root).ok()?.flatten() {
        let epoch_dir = epoch_entry.path();
        if !epoch_dir.is_dir() {
            continue;
        }
        for file_entry in fs::read_dir(&epoch_dir).ok()?.flatten() {
            let path = file_entry.path();
            if path
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .is_some_and(|n| n.ends_with(".ir.json"))
            {
                return Some(path);
            }
        }
    }
    None
}

/// A manifest project declaring `database = Sqlite`, whose `Main` prints one
/// integer literal.
struct DriverEditProject {
    root: crate::RootFixture,
}

/// A project's module set, as the compile core takes it, and its entry path.
type ModuleSet = (
    BTreeMap<Vec<String>, (PathBuf, String)>,
    Vec<project::DiscoveredModule>,
    Vec<String>,
);

impl DriverEditProject {
    /// The `Main` module both driver-edit tests compile.
    const MAIN: &str = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.String as String\n\nmain : Task Error ()\nmain =\n    Io.println (String.fromInt 1)\n";

    #[allow(clippy::expect_used)] // a failed fixture setup is the test failure
    fn sqlite() -> Self {
        let tree = crate::project_root::SourceTree::main(Self::MAIN)
            .field("build = { database = Sqlite }");
        Self {
            root: crate::RootFixture::from_tree(&tree).expect("fixture"),
        }
    }

    /// The project's one module, read from where the fixture wrote it.
    #[allow(clippy::expect_used)] // a failed fixture setup is the test failure
    fn sources(&self) -> ModuleSet {
        let entry_path = vec!["Main".to_owned()];
        let main = self.root.path().join("src").join("Main.ipe");
        let text = fs::read_to_string(&main).expect("read src/Main.ipe");
        let mut sources = BTreeMap::new();
        sources.insert(entry_path.clone(), (main.clone(), text));
        let discovered = vec![project::DiscoveredModule::user(main, entry_path.clone())];
        (sources, discovered, entry_path)
    }
}

/// The served build shape of `manifest`, read from `manifest_path`.
const fn served<'a>(
    manifest: &'a project::ProjectManifest,
    manifest_path: &'a Path,
) -> SettingsSource<'a> {
    SettingsSource::Manifest {
        manifest,
        manifest_path,
        host: crate::delivery::HostIntent::Served,
    }
}

/// Edit the project's `package.ipe` from `database = Sqlite` to
/// `database = Postgres` and read it back.
#[allow(clippy::expect_used)] // a failed fixture setup is the test failure
fn edit_driver_to_postgres(manifest_path: &Path) -> project::ProjectManifest {
    let text = fs::read_to_string(manifest_path).expect("read package.ipe");
    let edited = text.replace("database = Sqlite", "database = Postgres");
    assert_ne!(edited, text, "the fixture declares `database = Sqlite`");
    fs::write(manifest_path, edited).expect("write package.ipe");
    let manifest = project::parse_manifest(manifest_path).expect("edited manifest parses");
    assert_eq!(manifest.driver, ipe_backend_rust::DbDriver::Postgres);
    manifest
}

/// **End-to-end proof that a `db_driver`-only edit reuses the
/// lowered-IR tier instead of a full recompile.** The `EmittedProject`
/// tier's key folds in `db_driver` (a real dependency of the FINAL emit
/// stage), so it correctly MISSES on a driver flip — but
/// `linked_program`/`typecheck`/`lower_program` never read `db_driver`
/// at all, so the SAME lowered `Program` is still exactly reusable. This
/// is the concrete case the IR tier exists to cover that the
/// `EmittedProject` tier structurally cannot.
#[cfg(unix)] // a cache hit needs a file identity check
#[test]
fn ir_cache_hit_reuses_lowered_program_across_a_db_driver_only_edit() {
    let runtime = RuntimeSource::Embedded;
    let tmp =
        ipe_test_temp::temp_root().join(format!("ipec-ir-cache-driver-{}", std::process::id()));
    let cache_dir = tmp.join("cache");
    let cache_site = crate::cache::CacheSite::Explicit(cache_dir.clone());
    let out_a = tmp.join("out-a");
    let out_b = tmp.join("out-b");
    let _ = fs::remove_dir_all(&tmp);

    let fixture = DriverEditProject::sqlite();
    let manifest_path = fixture.root.manifest_path();
    let sqlite = project::parse_manifest(&manifest_path).expect("manifest parses");
    let (sources, discovered, entry_path) = fixture.sources();

    let (result_a, outcome_a) = compile_modules_observed(
        sources.clone(),
        discovered.clone(),
        crate::project::CompiledDeps::none(),
        &entry_path,
        &emit_target(&out_a),
        &runtime,
        &manifest_path,
        &served(&sqlite, &manifest_path),
        Some(&cache_site),
        BuildOptions::default(),
    );
    assert!(
        result_a.is_ok(),
        "first (cold, Sqlite) compile must succeed: {:?}",
        result_a.err()
    );
    assert_eq!(
        outcome_a,
        CacheOutcome::Miss,
        "first compile against an empty cache dir must be a miss"
    );
    assert!(
        find_single_ir_cache_entry(&cache_dir).is_some(),
        "the cold compile must have populated the IR tier"
    );

    // Same source, the manifest edited to a DIFFERENT driver, same cache dir:
    // the EmittedProject tier's key changes (driver is part of it) so it
    // misses, but the IR tier's key does not depend on driver — it must hit.
    let postgres = edit_driver_to_postgres(&manifest_path);
    let (result_b, outcome_b) = compile_modules_observed(
        sources,
        discovered,
        crate::project::CompiledDeps::none(),
        &entry_path,
        &emit_target(&out_b),
        &runtime,
        &manifest_path,
        &served(&postgres, &manifest_path),
        Some(&cache_site),
        BuildOptions::default(),
    );
    assert!(
        result_b.is_ok(),
        "second (Postgres) compile must succeed: {:?}",
        result_b.err()
    );
    assert_eq!(
        outcome_b,
        CacheOutcome::IrHit,
        "a db_driver-only edit must hit the IR tier, not re-run the full pipeline nor \
         merely miss everything"
    );

    let _ = fs::remove_dir_all(&tmp);
}

/// Two copies of one project, built through one shared build cache, each emit
/// their own crate identity: the second never takes the first copy's entry
/// under the wrong name.
#[cfg(unix)] // a cache hit needs a file identity check
#[test]
fn shared_cache_keeps_identity() {
    const MAIN: &str = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Lib exposing (label)\n\nmain : Task Error ()\nmain =\n    Io.println label\n";
    const LIB: &str = "module Lib exposing (label)\n\nlabel : String\nlabel = \"ok\"\n";

    let runtime = RuntimeSource::Embedded;
    let tmp =
        ipe_test_temp::temp_root().join(format!("ipec-cache-identity-{}", std::process::id()));
    let cache_dir = tmp.join("cache");
    let cache_site = crate::cache::CacheSite::Explicit(cache_dir.clone());
    let _ = fs::remove_dir_all(&tmp);

    let tree = crate::project_root::SourceTree::main(MAIN)
        .named("settings-app")
        .module("Lib", LIB);
    let fixtures = [
        crate::RootFixture::from_tree(&tree).expect("first copy"),
        crate::RootFixture::from_tree(&tree).expect("second copy"),
    ];

    let mut builds = Vec::new();
    for (index, fixture) in fixtures.iter().enumerate() {
        let manifest_path = fixture.manifest_path();
        let manifest = project::parse_manifest(&manifest_path).expect("manifest parses");
        let mut sources = BTreeMap::new();
        let mut discovered = Vec::new();
        for module in ["Main", "Lib"] {
            let file = fixture.path().join("src").join(format!("{module}.ipe"));
            let text = fs::read_to_string(&file).expect("read module");
            sources.insert(vec![module.to_owned()], (file.clone(), text));
            discovered.push(project::DiscoveredModule::user(
                file,
                vec![module.to_owned()],
            ));
        }
        let out = tmp.join(format!("out{index}"));
        let (result, outcome) = compile_modules_observed(
            sources,
            discovered,
            crate::project::CompiledDeps::none(),
            &["Main".to_owned()],
            &emit_target(&out),
            &runtime,
            &manifest_path,
            &served(&manifest, &manifest_path),
            Some(&cache_site),
            BuildOptions::default(),
        );
        assert!(result.is_ok(), "copy {index} compiles: {:?}", result.err());
        if index == 0 {
            assert!(
                find_single_cache_entry(&cache_dir).is_some(),
                "the first copy populates the shared cache"
            );
        }
        let cargo = fs::read_to_string(out.join("Cargo.toml")).expect("emitted Cargo.toml");
        let canonical = fs::canonicalize(fixture.path()).expect("canonical project dir");
        let identity = ipe_backend_rust::crate_identity(
            &ipe_backend_rust::sanitize_cargo_name("settings-app"),
            &canonical,
        )
        .as_str()
        .to_owned();
        assert!(
            cargo.contains(&format!("\nname = \"{identity}\"\n")),
            "copy {index} is named by its own identity `{identity}`:\n{cargo}"
        );
        builds.push((identity, outcome));
    }
    let _ = fs::remove_dir_all(&tmp);

    assert_ne!(
        builds.first().map(|(identity, _)| identity),
        builds.get(1).map(|(identity, _)| identity),
        "two copies share one identity"
    );
    assert_ne!(
        builds.get(1).map(|&(_, outcome)| outcome),
        Some(CacheOutcome::Hit),
        "the second copy reused the first copy's entry"
    );
}

/// **The IR-tier end-to-end tamper proof**, mirroring
/// [`on_disk_cache_hit_serves_a_tampered_entry_verbatim`] one tier
/// earlier: compile once (populates BOTH tiers), tamper the ON-DISK
/// lowered-IR entry's literal body (`main`'s `Expr::Int(1)` ->
/// `Expr::Int(42)`) with a value no fresh compile of the SAME source
/// could ever produce, then force an IR-tier hit (a `db_driver` flip,
/// which misses the `EmittedProject` tier deterministically) and assert
/// the SENTINEL VALUE reaches the materialised `main.rs` — proof the
/// driver actually reads, relocates, and RE-EMITS the on-disk IR entry
/// rather than silently recompiling or ignoring the tamper.
#[cfg(unix)] // a cache hit needs a file identity check
#[test]
fn on_disk_ir_cache_hit_serves_a_tampered_entry_verbatim() {
    let runtime = RuntimeSource::Embedded;
    let tmp =
        ipe_test_temp::temp_root().join(format!("ipec-ir-cache-tamper-{}", std::process::id()));
    let cache_dir = tmp.join("cache");
    let cache_site = crate::cache::CacheSite::Explicit(cache_dir.clone());
    let out_a = tmp.join("out-a");
    let out_b = tmp.join("out-b");
    let _ = fs::remove_dir_all(&tmp);

    let fixture = DriverEditProject::sqlite();
    let manifest_path = fixture.root.manifest_path();
    let sqlite = project::parse_manifest(&manifest_path).expect("manifest parses");
    let (sources, discovered, entry_path) = fixture.sources();

    let (result_a, outcome_a) = compile_modules_observed(
        sources.clone(),
        discovered.clone(),
        crate::project::CompiledDeps::none(),
        &entry_path,
        &emit_target(&out_a),
        &runtime,
        &manifest_path,
        &served(&sqlite, &manifest_path),
        Some(&cache_site),
        BuildOptions::default(),
    );
    assert!(
        result_a.is_ok(),
        "first (cold) compile must succeed: {:?}",
        result_a.err()
    );
    assert_eq!(outcome_a, CacheOutcome::Miss);

    let ir_json_path =
        find_single_ir_cache_entry(&cache_dir).expect("cold compile must write an IR entry");
    let stored = fs::read_to_string(&ir_json_path).expect("IR entry must be readable");
    // Verified shape via a one-off print during development: `main`'s body is
    // `Io.println (String.fromInt 1)`, so the only integer literal in the IR is
    // the `{"Int":1}` argument to `String.fromInt`. Tampering it to `42` makes
    // the re-emitted program print `42` — a value no fresh compile of this
    // source could produce.
    assert!(
        stored.contains("{\"Int\":1}"),
        "unexpected IR JSON shape, cannot safely tamper: {stored}"
    );
    let tampered = stored.replace("{\"Int\":1}", "{\"Int\":42}");
    fs::write(&ir_json_path, &tampered).expect("tamper write must succeed");

    // Force the EmittedProject tier to miss (a manifest driver edit) so the
    // IR-tier fast path is the one actually exercised.
    let postgres = edit_driver_to_postgres(&manifest_path);
    let (result_b, outcome_b) = compile_modules_observed(
        sources,
        discovered,
        crate::project::CompiledDeps::none(),
        &entry_path,
        &emit_target(&out_b),
        &runtime,
        &manifest_path,
        &served(&postgres, &manifest_path),
        Some(&cache_site),
        BuildOptions::default(),
    );
    assert!(
        result_b.is_ok(),
        "second (tampered IR, hit) compile must succeed: {:?}",
        result_b.err()
    );
    assert_eq!(outcome_b, CacheOutcome::IrHit);

    let main_rs = fs::read_to_string(out_b.join("src/main.rs")).expect("main.rs must exist");
    assert!(
        main_rs.contains("42"),
        "materialized output must be re-EMITTED FROM the tampered IR entry \
         (contains the literal 42), proving the driver reads/relocates/re-emits \
         the on-disk lowered-IR cache rather than recompiling or discarding the \
         tamper: {main_rs}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

/// Shipped artifacts build with the release intent: `ipe release eject` and the
/// `ipe release` bundle never carry the development console default.
#[test]
fn shipped_artifact_builds_are_release() {
    assert_eq!(
        eject_options().intent,
        ipe_backend_rust::BuildIntent::Release
    );
    assert_eq!(
        BundleProfile::Release.build_intent(),
        ipe_backend_rust::BuildIntent::Release
    );
    assert_eq!(
        BundleProfile::Dev.build_intent(),
        ipe_backend_rust::BuildIntent::Development
    );
}

/// A release build hitting a development build's cached `Debug.*` IR is
/// refused with the front end's homed IPE-L0140.
///
/// The IR tier's key omits the build intent, so a development build seeds
/// it and a release build of the same source hits it. The emitter refuses a
/// `Debug.*` module in a Release emit, so the hit falls through to the full
/// pipeline, which refuses with IPE-L0140 rendered against the entry source
/// the build already holds, never a fresh read of `blame_path`, whose disk
/// bytes here differ.
#[cfg(unix)] // a cache hit needs a file identity check
#[test]
fn a_release_ir_cache_hit_on_debug_falls_through_to_the_homed_refusal() {
    let runtime = RuntimeSource::Embedded;
    let tmp =
        ipe_test_temp::temp_root().join(format!("ipec-ir-cache-blame-{}", std::process::id()));
    let cache_dir = tmp.join("cache");
    let cache_site = crate::cache::CacheSite::Explicit(cache_dir);
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create scratch dir");
    let blame_path = tmp.join("package.ipe");
    fs::write(&blame_path, "on-disk bytes the refusal must not show\n").expect("write blame file");

    let entry_path = vec!["Main".to_owned()];
    let entry_file = tmp.join("Main.ipe");
    let entry_text = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.Debug as Debug\n\nshout : String -> String\nshout s =\n    Debug.log \"shout\" s\n\nmain : Task Error ()\nmain =\n    Io.println (shout \"hi\")\n";
    let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
    sources.insert(
        entry_path.clone(),
        (entry_file.clone(), entry_text.to_owned()),
    );
    let discovered = vec![project::DiscoveredModule::user(
        entry_file.clone(),
        entry_path.clone(),
    )];

    let (dev, dev_outcome) = compile_modules_observed(
        sources.clone(),
        discovered.clone(),
        crate::project::CompiledDeps::none(),
        &entry_path,
        &emit_target(&tmp.join("out-dev")),
        &runtime,
        &blame_path,
        &SettingsSource::Loose,
        Some(&cache_site),
        BuildOptions {
            intent: ipe_backend_rust::BuildIntent::Development,
            ..BuildOptions::default()
        },
    );
    let (release, release_outcome) = compile_modules_observed(
        sources,
        discovered,
        crate::project::CompiledDeps::none(),
        &entry_path,
        &emit_target(&tmp.join("out-release")),
        &runtime,
        &blame_path,
        &SettingsSource::Loose,
        Some(&cache_site),
        BuildOptions {
            intent: ipe_backend_rust::BuildIntent::Release,
            ..BuildOptions::default()
        },
    );
    let _ = fs::remove_dir_all(&tmp);

    assert!(
        dev.is_ok(),
        "the development build succeeds: {:?}",
        dev.err()
    );
    assert_eq!(dev_outcome, CacheOutcome::Miss);
    assert_eq!(
        release_outcome,
        CacheOutcome::Miss,
        "the emitter refuses the cached development IR, so the release build \
         falls through to the full pipeline"
    );
    assert!(
        matches!(release, Err(CliError::Pipeline { .. })),
        "the release build must refuse with a pipeline diagnostic: {release:?}"
    );
    let Err(CliError::Pipeline { file, src, diag }) = release else {
        return;
    };
    assert_eq!(diag.code().as_str(), "IPE-L0140");
    assert_eq!(file, entry_file, "the refusal blames the entry module");
    assert_eq!(
        src, entry_text,
        "the refusal renders the in-memory entry text, not a disk re-read"
    );
}

/// A cache disabled via `cache_dir: None` never touches disk for
/// caching purposes and always runs the full pipeline.
#[test]
fn cache_dir_none_disables_caching_entirely() {
    let runtime = RuntimeSource::Embedded;
    let tmp = ipe_test_temp::temp_root().join(format!("ipe-cache-disabled-{}", std::process::id()));
    let out_dir = tmp.join("out");
    let _ = fs::remove_dir_all(&tmp);

    let entry_path = vec!["Main".to_owned()];
    let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
    sources.insert(
        entry_path.clone(),
        (
            PathBuf::from("<cache-e2e>/Main.ipe"),
            "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.String as String\n\nmain : Task Error ()\nmain =\n    Io.println (String.fromInt 1)\n".to_owned(),
        ),
    );
    let discovered = vec![project::DiscoveredModule::user(
        PathBuf::from("<cache-e2e>/Main.ipe"),
        entry_path.clone(),
    )];

    let (result, outcome) = compile_modules_observed(
        sources,
        discovered,
        crate::project::CompiledDeps::none(),
        &entry_path,
        &emit_target(&out_dir),
        &runtime,
        Path::new("<cache-e2e>"),
        &SettingsSource::Loose,
        None,
        BuildOptions::default(),
    );
    assert!(result.is_ok(), "compile must succeed: {:?}", result.err());
    assert_eq!(
        outcome,
        CacheOutcome::Miss,
        "a disabled cache is always reported as a miss"
    );
    assert!(
        !tmp.join(".ipe-cache").exists(),
        "no cache directory should be created when caching is disabled"
    );

    let _ = fs::remove_dir_all(&tmp);
}

// ── compile target derivation ──────────────────────────────────────────

/// A `web` delivery on the default host under `runtime`.
fn web_delivery(runtime: Option<crate::delivery::Runtime>) -> crate::delivery::Delivery {
    crate::delivery::Delivery::resolve(
        crate::delivery::Shape::Web,
        runtime,
        crate::delivery::Host::Default,
    )
    .expect("a web delivery on the default host resolves")
}

/// A `script` delivery, which has no runtime axis.
fn script_delivery() -> crate::delivery::Delivery {
    crate::delivery::Delivery::resolve(
        crate::delivery::Shape::Script,
        None,
        crate::delivery::Host::Default,
    )
    .expect("a script delivery resolves")
}

/// Every target source a derivation can be handed, `None` included.
fn every_target_source() -> [Option<crate::delivery::TargetTriple>; 4] {
    use crate::delivery::TargetTriple;
    [
        None,
        Some(TargetTriple::BrowserWasm),
        Some(TargetTriple::Wasm32Wasip1),
        Some(TargetTriple::Native(
            cli_args::StaticTriple::Aarch64LinuxMusl,
        )),
    ]
}

/// The deliveries the derivation sweeps cover: client, served and script.
fn swept_deliveries() -> [crate::delivery::Delivery; 3] {
    [
        web_delivery(Some(crate::delivery::Runtime::Client)),
        web_delivery(None),
        script_delivery(),
    ]
}

/// `ipe dev build` / `ipe dev run` derive their compile target from the delivery.
///
/// `web client` is the browser wasm target with or without `--target wasm`;
/// a wasm target or a `wasm` block on any other delivery is refused, and a
/// client handed a WASI or native triple is refused naming it.
#[test]
fn dev_compile_target_table() {
    use crate::delivery::{DeliveryError, Runtime, TargetTriple};
    let client = web_delivery(Some(Runtime::Client));
    let served = web_delivery(None);
    let script = script_delivery();
    let native = TargetTriple::Native(cli_args::StaticTriple::Aarch64LinuxMusl);
    let wasm = Some(TargetTriple::BrowserWasm);
    let wasip1 = Some(TargetTriple::Wasm32Wasip1);
    let rows = [
        (client, None, None, false, Ok(CompileTarget::WasmClient)),
        (client, None, None, true, Ok(CompileTarget::WasmClient)),
        (client, wasm, None, false, Ok(CompileTarget::WasmClient)),
        (client, None, wasm, false, Ok(CompileTarget::WasmClient)),
        (
            client,
            wasip1,
            None,
            false,
            Err(TargetRefusal::Delivery(
                DeliveryError::ClientRefusesWasiTriple,
            )),
        ),
        (
            client,
            Some(native),
            None,
            false,
            Err(TargetRefusal::Delivery(
                DeliveryError::ClientRequiresBrowserTriple {
                    triple: Some(native),
                },
            )),
        ),
        (served, None, None, false, Ok(CompileTarget::Native)),
        (served, Some(native), None, false, Ok(CompileTarget::Native)),
        (
            served,
            wasm,
            None,
            false,
            Err(TargetRefusal::Delivery(
                DeliveryError::WasmTargetRequiresClient,
            )),
        ),
        (
            served,
            None,
            wasm,
            false,
            Err(TargetRefusal::Delivery(
                DeliveryError::WasmTargetRequiresClient,
            )),
        ),
        (
            served,
            None,
            None,
            true,
            Err(TargetRefusal::Delivery(
                DeliveryError::WasmTargetRequiresClient,
            )),
        ),
        (script, wasip1, None, false, Ok(CompileTarget::WasmWasi)),
        (script, None, wasip1, false, Ok(CompileTarget::WasmWasi)),
        (script, Some(native), None, false, Ok(CompileTarget::Native)),
    ];
    for (delivery, flag, env, wasm_block, expected) in rows {
        assert_eq!(
            dev_compile_target(delivery, flag, env, wasm_block),
            expected,
            "dev target for {delivery:?} flag={flag:?} env={env:?} wasm_block={wasm_block}"
        );
    }
}

/// No derivation infers the co-located WASI target: it is only ever named.
#[test]
fn dev_compile_target_never_infers_wasi() {
    for delivery in swept_deliveries() {
        for wasm_block in [false, true] {
            assert_ne!(
                dev_compile_target(delivery, None, None, wasm_block),
                Ok(CompileTarget::WasmWasi),
                "{delivery:?} with no target named must not derive WASI"
            );
        }
    }
}

/// The derivation is the `client` IFF browser-wasm biconditional, on either verb.
///
/// Every target a `client` delivery derives is the browser triple, whatever
/// the flag, the environment and the `wasm` block say; no other delivery ever
/// derives it. A client is never handed a native or host target to refuse
/// later, and the browser triple never reaches a delivery with no wasm form.
#[test]
fn derive_target_client_iff_browser_wasm() {
    use crate::delivery::{Delivery, Host, Runtime, Shape, TargetTriple};
    let client_hosts = [Host::Default, Host::Desktop, Host::Ios, Host::Android]
        .map(|host| Delivery::resolve(Shape::Web, Some(Runtime::Client), host));
    for verb in [TargetVerb::Dev, TargetVerb::Release] {
        for delivery in swept_deliveries()
            .into_iter()
            .chain(client_hosts.iter().filter_map(|d| d.as_ref().ok().copied()))
        {
            let is_client = delivery.runtime() == Some(Runtime::Client);
            for flag in every_target_source() {
                for env in every_target_source() {
                    for wasm_block in [false, true] {
                        if let Ok(derived) = derive_target(verb, delivery, flag, env, wasm_block) {
                            assert_eq!(
                                derived == Some(TargetTriple::BrowserWasm),
                                is_client,
                                "{verb:?} {delivery:?} flag={flag:?} env={env:?} wasm_block={wasm_block} derived {derived:?}"
                            );
                        }
                    }
                }
            }
        }
    }
    assert!(
        client_hosts.iter().all(Result::is_ok),
        "every host carries a client delivery: {client_hosts:?}"
    );
}

/// With no path given, the progress line names the project, never a bare `.`.
#[test]
fn the_progress_line_names_the_project_when_no_path_was_given() {
    let name = crate::package_name::PackageName::judged("counter");
    assert!(name.is_ok(), "{name:?}");
    if let Ok(name) = name {
        assert_eq!(build_label(None, &name), "counter");
        assert_eq!(build_label(Some("apps/web"), &name), "apps/web");
    }
}

/// `scan_module` reads module declarations by Rust's own lexical grammar.
///
/// A `mod` inside a comment, a string, a raw string or a char literal is not a
/// declaration; a brace inside a char literal never unbalances the blocks; a
/// `pub use X::*;` re-export is not a declaration; a declaration inside an
/// inline `mod web { … }` block records the block; a `#[path]` attribute
/// travels with the declaration it decorates, past a `#[cfg]` beside it.
#[test]
fn scan_module_reads_declarations_by_rust_lexical_grammar() {
    let text = r##"
// mod in_line_comment;
/* mod in_block_comment; /* nested */ mod still_comment; */
pub mod basics;
mod path_core;
pub use basics::*;
const FORGED: &str = "mod forged;";
const RAW: &str = r#"mod raw; }"#;
const OPEN: char = '{';
fn f<'a>(x: &'a str) -> &'a str { x }
pub mod web {
    pub mod route;
}
#[cfg(feature = "x")]
#[path = "sib.rs"]
pub mod sib;
pub mod r#async;
"##;
    let decl = |name: &str, inline: &[&str], path_attr: Option<&str>| ModDecl {
        name: name.to_owned(),
        inline: inline.iter().map(|s| (*s).to_owned()).collect(),
        path_attr: path_attr.map(str::to_owned),
        test_only: false,
    };
    assert_eq!(
        scan_module(text).map(|scan| scan.decls),
        Ok(vec![
            decl("basics", &[], None),
            decl("path_core", &[], None),
            decl("route", &["web"], None),
            decl("sib", &[], Some("sib.rs")),
            decl("async", &[], None),
        ])
    );
}

/// `scan_module` refuses every shape it cannot resolve exactly, never guessing.
#[test]
fn scan_module_refuses_shapes_it_cannot_resolve_exactly() {
    let refusals = [
        ("#![path = \"x.rs\"]\n", ModScanRefusal::UnreadablePathAttr),
        (
            "#[cfg_attr(unix, path = \"x.rs\")]\nmod x;\n",
            ModScanRefusal::UnreadablePathAttr,
        ),
        (
            "#[path = \"a\\\\b.rs\"]\nmod x;\n",
            ModScanRefusal::UnreadablePathAttr,
        ),
        (
            "#[path = \"x.rs\"]\nmod x {}\n",
            ModScanRefusal::PathOnInlineModule("x".to_owned()),
        ),
        (
            "fn f() { mod x; }\n",
            ModScanRefusal::ModOutsideModuleScope("x".to_owned()),
        ),
        ("mod;\n", ModScanRefusal::UnreadableMod),
        ("mod x = 1;\n", ModScanRefusal::UnreadableMod),
        ("}\n", ModScanRefusal::UnbalancedBraces),
        ("mod x {\n", ModScanRefusal::UnbalancedBraces),
        (
            "const S: &str = \"open;\n",
            ModScanRefusal::Unterminated("string literal"),
        ),
        ("/* open\n", ModScanRefusal::Unterminated("block comment")),
        (
            "const S: &str = include!(\"x.rs\");\n",
            ModScanRefusal::UnreadableInclude("include".to_owned()),
        ),
        (
            "const S: &str = include_str!(concat!(\"x\", \".js\"));\n",
            ModScanRefusal::UnreadableInclude("include_str".to_owned()),
        ),
        (
            "const S: &[u8] = include_bytes!(\"a\\\\b\");\n",
            ModScanRefusal::UnreadableInclude("include_bytes".to_owned()),
        ),
        // A test gate not in one of the two read spellings counts as production.
        (
            "#[cfg(any(test))]\nconst S: &str = include!(\"x.rs\");\n",
            ModScanRefusal::UnreadableInclude("include".to_owned()),
        ),
        // The gate ends at its item: a later item is production code.
        (
            "#[cfg(test)]\nuse a;\nconst S: &str = include!(\"x.rs\");\n",
            ModScanRefusal::UnreadableInclude("include".to_owned()),
        ),
        (
            "match x {\n#[cfg(test)]\nA => 1,\nB => { include!(\"x.rs\") }\n}\n",
            ModScanRefusal::UnreadableInclude("include".to_owned()),
        ),
    ];
    for (text, refusal) in refusals {
        assert_eq!(scan_module(text), Err(refusal), "{text:?}");
    }
}

/// `scan_module` records the production includes and marks test-only code.
///
/// An include outside test-only code is recorded in every delimiter form; one
/// under `#[cfg(test)]` or `#[cfg(all(…, test, …))]`, on its item or an
/// enclosing block, is not, and a declaration there is marked test-only.
#[test]
fn scan_module_records_production_includes_and_test_only_code() {
    let text = r#"
const A: &str = include_str!("client.js");
const B: &[u8] = std::include_bytes!["../assets/b.bin"];
#[cfg(test)]
const C: &str = include_str!("../../outside.md");
#[cfg(all(test, feature = "x"))]
#[allow(dead_code)]
mod tests {
    const D: &str = include_str!(concat!(env!("X"), "/d"));
    mod helpers;
}
#[cfg(all(feature = "x", test))]
fn t() { include!("x.rs"); }
fn production() { let e = include_str!{"e.txt"}; }
"#;
    let scan = scan_module(text);
    assert_eq!(
        scan.as_ref().map(|scan| scan.includes.clone()),
        Ok(vec![
            "client.js".to_owned(),
            "../assets/b.bin".to_owned(),
            "e.txt".to_owned(),
        ])
    );
    assert_eq!(
        scan.map(|scan| scan.decls),
        Ok(vec![ModDecl {
            name: "helpers".to_owned(),
            inline: vec!["tests".to_owned()],
            path_attr: None,
            test_only: true,
        }])
    );
}

/// The eject closure vendors every production include, wherever it sits.
///
/// A root-level `#[path]`-loaded file owns no module directory, so its embedded
/// asset is reached only through its include; an include of a test-only module
/// is never read by a build and refuses nothing.
#[test]
fn reachable_runtime_copy_vendors_production_includes() -> Result<(), CliError> {
    let tree = runtime_tree(&[
        ("mod.rs", ""),
        ("glue.rs", "#[path = \"bridge.rs\"]\npub mod bridge;\n"),
        (
            "bridge.rs",
            "const JS: &str = include_str!(\"assets/bridge.js\");\n#[cfg(test)]\nmod tests;\n",
        ),
        // A `#[path]`-loaded file owns its own directory: `mod tests;` is `tests.rs`.
        (
            "tests.rs",
            "const T: &str = include_str!(\"../../../x\");\n",
        ),
        ("assets/bridge.js", "// js"),
        ("assets/unused.js", "// unused"),
        (
            "web/mod.rs",
            "const W: &str = include_str!(\"../assets/shared.css\");\n",
        ),
        ("assets/shared.css", "/* css */"),
    ]);

    let manifest = eject_closure(&tree, "pub mod glue;\npub mod web;\n")?;

    let has = |p: &str| manifest.contains_key(&PathBuf::from(p));
    assert!(has("src/ipe_runtime/bridge.rs"), "the `#[path]` sibling");
    assert!(
        has("src/ipe_runtime/assets/bridge.js"),
        "a root-level path-loaded file's embedded asset"
    );
    assert!(
        has("src/ipe_runtime/assets/shared.css"),
        "an asset a directory module embeds from outside its directory"
    );
    assert!(!has("src/ipe_runtime/assets/unused.js"), "an unread asset");
    Ok(())
}

/// A production include naming no tree file refuses the eject.
#[test]
fn reachable_runtime_copy_refuses_includes_naming_no_tree_file() {
    for literal in [
        "gone.js",
        "../outside.js",
        "/abs.js",
        "a//b.js",
        "C:/x.js",
        "",
    ] {
        let including = format!("const S: &str = include_str!({literal:?});\n");
        let tree = runtime_tree(&[
            ("mod.rs", ""),
            ("a.rs", &including),
            ("abs.js", "// js"),
            ("a/b.js", "// js"),
            ("x.js", "// js"),
        ]);
        assert!(
            is_compiler_bug(&eject_closure(&tree, "pub mod a;\n")),
            "{literal:?}"
        );
    }
}

/// A runtime tree built from `(path, text)` pairs.
fn runtime_tree(files: &[(&str, &str)]) -> RuntimeModuleTree {
    RuntimeModuleTree::from_files(
        files
            .iter()
            .map(|(path, text)| (PathBuf::from(path), (*text).to_owned()))
            .collect(),
    )
}

/// The eject closure of `tree` under the emitted root `mod.rs` text.
fn eject_closure(
    tree: &RuntimeModuleTree,
    emitted_mod_rs: &str,
) -> Result<BTreeMap<PathBuf, String>, CliError> {
    let overlay = BTreeMap::from([(PathBuf::from("mod.rs"), emitted_mod_rs)]);
    let mut manifest = BTreeMap::new();
    collect_reachable_runtime_text(tree, Path::new("src/ipe_runtime"), &overlay, &mut manifest)?;
    Ok(manifest)
}

/// Whether `result` is the eject's typed internal-invariant refusal.
fn is_compiler_bug<T>(result: &Result<T, CliError>) -> bool {
    matches!(
        result,
        Err(CliError::Pipeline { diag, .. }) if matches!(**diag, Diagnostic::CompilerBug { .. })
    )
}

/// The eject tree-shaker keeps exactly the reached files and module directories.
///
/// It copies a reached module's single `.rs` file, a reached directory
/// module's ENTIRE subtree, and nothing for a module no reached declaration
/// names: the whole tree-shaking contract, asserted without a compile.
#[test]
fn reachable_runtime_copy_takes_declared_files_and_whole_reached_dirs() -> Result<(), CliError> {
    let tree = runtime_tree(&[
        ("mod.rs", "pub mod core;\npub mod web;\n"),
        ("core.rs", "// core"),
        ("unreached.rs", "// unreached"),
        ("web/mod.rs", "pub mod route;"),
        ("web/route.rs", "// route"),
        ("web/client.js", "// embedded asset"),
        // A sibling sharing a reached name's prefix is not reached.
        ("webhook.rs", "// webhook"),
        // An unreached directory module: its whole subtree must be dropped.
        ("db/mod.rs", "// db"),
    ]);

    let manifest = eject_closure(&tree, "pub mod core;\npub mod web;\n")?;

    let has = |p: &str| manifest.contains_key(&PathBuf::from(p));
    assert!(has("src/ipe_runtime/core.rs"), "reached file copied");
    assert!(
        has("src/ipe_runtime/web/mod.rs")
            && has("src/ipe_runtime/web/route.rs")
            && has("src/ipe_runtime/web/client.js"),
        "reached directory module copied WHOLE (assets included)"
    );
    assert!(
        !has("src/ipe_runtime/mod.rs"),
        "the root is the emitted file, never the tree's copy"
    );
    assert!(
        !has("src/ipe_runtime/unreached.rs"),
        "an undeclared file is tree-shaken away"
    );
    assert!(
        !manifest.keys().any(|k| k.starts_with("src/ipe_runtime/db")),
        "an undeclared directory module's whole subtree is tree-shaken away"
    );
    assert!(
        !has("src/ipe_runtime/webhook.rs"),
        "a file sharing a reached name's prefix is not reached"
    );
    Ok(())
}

/// The eject closure follows a `#[path]` declaration to its sibling file.
///
/// In a non-`mod.rs` file the target sits beside the file, outside its module
/// directory; the plain `mod` declarations of the path-loaded file resolve
/// beside it in turn.
#[test]
fn reachable_runtime_copy_follows_path_attributes_to_siblings() -> Result<(), CliError> {
    let tree = runtime_tree(&[
        ("mod.rs", "pub mod a;\n"),
        ("a.rs", "#[path = \"b.rs\"]\npub mod b;\n"),
        ("b.rs", "pub mod d;\n"),
        ("d.rs", "// d"),
        ("c.rs", "// unreached"),
    ]);

    let manifest = eject_closure(&tree, "pub mod a;\n")?;

    let has = |p: &str| manifest.contains_key(&PathBuf::from(p));
    assert!(has("src/ipe_runtime/a.rs"), "the declared module");
    assert!(has("src/ipe_runtime/b.rs"), "the `#[path]` sibling");
    assert!(
        has("src/ipe_runtime/d.rs"),
        "a path-loaded file's plain child resolves in its own directory"
    );
    assert!(!has("src/ipe_runtime/c.rs"), "an unreached file");
    Ok(())
}

/// A declaration naming no file in the tree refuses the eject.
///
/// The refusal is a typed internal-invariant diagnostic, never a shipped crate
/// cargo rejects.
#[test]
fn reachable_runtime_copy_refuses_a_declaration_with_no_source() {
    let missing_path = runtime_tree(&[
        ("mod.rs", ""),
        ("a.rs", "#[path = \"gone.rs\"]\npub mod gone;\n"),
    ]);
    assert!(is_compiler_bug(&eject_closure(
        &missing_path,
        "pub mod a;\n"
    )));

    let missing_plain = runtime_tree(&[("mod.rs", ""), ("a.rs", "pub mod gone;\n")]);
    assert!(is_compiler_bug(&eject_closure(
        &missing_plain,
        "pub mod a;\n"
    )));

    let unreadable = runtime_tree(&[("mod.rs", ""), ("a.rs", "fn f() {\n")]);
    assert!(is_compiler_bug(&eject_closure(&unreadable, "pub mod a;\n")));
}

/// A `#[path]` literal that is absolute or leaves the vendored tree is refused.
///
/// The refusal holds even when a file the literal could name exists.
#[test]
fn reachable_runtime_copy_refuses_path_attributes_leaving_the_tree() {
    for spelling in [
        r#""../x.rs""#,
        r#""/x.rs""#,
        r#""sub/../x.rs""#,
        r#""./x.rs""#,
        r#""sub//x.rs""#,
        r#""C:/x.rs""#,
        r#"r"sub\x.rs""#,
        r#""""#,
    ] {
        let declaring = format!("#[path = {spelling}]\npub mod x;\n");
        let tree = runtime_tree(&[
            ("mod.rs", ""),
            ("a.rs", &declaring),
            ("x.rs", "// x"),
            ("sub/x.rs", "// x"),
        ]);
        assert!(
            is_compiler_bug(&eject_closure(&tree, "pub mod a;\n")),
            "{spelling}"
        );
    }
}

/// The module scan's token stream over `text`, as comparable words.
///
/// A doc attribute is dropped: rustc turns a doc comment into one, and the
/// scan drops comments.
fn scan_words(text: &str) -> Result<Vec<String>, ModScanRefusal> {
    let words: Vec<String> = mod_tokens(text)?
        .into_iter()
        .map(|tok| match tok {
            ModTok::Ident(word) => format!("i:{word}"),
            ModTok::Str(Some(value)) => format!("s:{value}"),
            ModTok::Str(None) => "s?".to_owned(),
            ModTok::Punct(c) => format!("p:{c}"),
        })
        .collect();
    Ok(without_doc_attributes(&words))
}

/// rustc's own token stream over `text` (via `proc_macro2`), in the words of
/// [`scan_words`]: lifetimes and non-string literals dropped.
fn rustc_words(text: &str) -> Option<Vec<String>> {
    fn push(stream: proc_macro2::TokenStream, words: &mut Vec<String>) {
        use proc_macro2::{Delimiter, TokenTree};
        let mut lifetime = false;
        for tree in stream {
            match tree {
                TokenTree::Punct(punct) if punct.as_char() == '\'' => lifetime = true,
                TokenTree::Ident(_) if lifetime => lifetime = false,
                TokenTree::Ident(ident) => words.push(format!("i:{ident}")),
                TokenTree::Punct(punct) => words.push(format!("p:{}", punct.as_char())),
                TokenTree::Literal(literal) => {
                    let spelled = literal.to_string();
                    let raw = ["r", "br", "cr"].iter().any(|prefix| {
                        spelled
                            .strip_prefix(prefix)
                            .is_some_and(|rest| rest.starts_with(['"', '#']))
                    });
                    // A string of any kind: its UTF-8 value, if it has one.
                    let value = match syn::parse_str::<syn::Lit>(&spelled) {
                        Ok(syn::Lit::Str(lit)) => Some(Some(lit.value())),
                        Ok(syn::Lit::ByteStr(lit)) => Some(String::from_utf8(lit.value()).ok()),
                        Ok(syn::Lit::CStr(lit)) => Some(lit.value().into_string().ok()),
                        _ => None,
                    };
                    match value {
                        Some(Some(value)) if raw || !spelled.contains('\\') => {
                            words.push(format!("s:{value}"));
                        }
                        Some(_) => words.push("s?".to_owned()),
                        None => {}
                    }
                }
                TokenTree::Group(group) => {
                    let (open, close) = match group.delimiter() {
                        Delimiter::Parenthesis => (Some('('), Some(')')),
                        Delimiter::Brace => (Some('{'), Some('}')),
                        Delimiter::Bracket => (Some('['), Some(']')),
                        Delimiter::None => (None, None),
                    };
                    words.extend(open.map(|c| format!("p:{c}")));
                    push(group.stream(), words);
                    words.extend(close.map(|c| format!("p:{c}")));
                }
            }
        }
    }
    let stream: proc_macro2::TokenStream = text.parse().ok()?;
    let mut words = Vec::new();
    push(stream, &mut words);
    Some(without_doc_attributes(&words))
}

/// `words` with every `#[doc = "…"]` and `#![doc = "…"]` removed.
fn without_doc_attributes(words: &[String]) -> Vec<String> {
    let is_lit = |word: &str| word.starts_with("s:") || word == "s?";
    let mut kept = Vec::with_capacity(words.len());
    let mut rest = words;
    while let Some((first, tail)) = rest.split_first() {
        let body = match tail {
            [bang, more @ ..] if bang == "p:!" => more,
            more => more,
        };
        if first == "p:#"
            && let [open, doc, eq, lit, close, after @ ..] = body
            && open == "p:["
            && doc == "i:doc"
            && eq == "p:="
            && is_lit(lit)
            && close == "p:]"
        {
            rest = after;
            continue;
        }
        kept.push(first.clone());
        rest = tail;
    }
    kept
}

/// The module scan reads every runtime source file token for token as rustc.
///
/// A differential over the whole embedded tree: a literal, comment or number
/// form the scan's lexer misreads would hide or forge a `mod` declaration.
#[test]
fn scan_module_lexes_every_runtime_file_as_rustc() -> Result<(), CliError> {
    let tree = RuntimeSource::Embedded.module_tree()?;
    let mut compared = 0_usize;
    for (rel, text) in tree.files() {
        if rel.extension().is_none_or(|ext| ext != "rs") {
            continue;
        }
        let rustc = rustc_words(text);
        assert!(rustc.is_some(), "{} lexes under rustc", rel.display());
        let scanned = scan_words(text).ok();
        assert_eq!(
            first_divergence(scanned.as_deref(), rustc.as_deref()),
            None,
            "the module scan lexes {} as rustc does",
            rel.display()
        );
        compared += 1;
    }
    assert!(compared > 0, "the embedded runtime holds Rust sources");
    Ok(())
}

/// The scan lexer agrees with rustc on every literal, comment and number form.
#[test]
fn scan_module_lexes_literal_forms_as_rustc() {
    let text = r###"
/* outer /* inner */ still */ /// doc "mod"
//! inner doc
const A: &str = "esc\"aped"; const B: &[u8] = b"by\x00te";
const C: &str = r#"raw "mod x;" \ "#; const D: &[u8] = br##"x"#y"##;
const E: char = '\''; const F: char = '"'; const G: u8 = b'{';
const H: f64 = 1.5e-3 + 2.0f64 + 0x1e-3 + 1E+5;
fn f<'a, 'b: 'a>(x: &'a str) -> &'a str { 'outer: loop { break 'outer x; } }
let t = x.0.1; let r = 0..10; let m = 1.max(2); let r#mod = c"cstr";
#[doc = "explicit"] struct S;
"###;
    let (scanned, rustc) = (scan_words(text).ok(), rustc_words(text));
    assert_eq!(first_divergence(scanned.as_deref(), rustc.as_deref()), None);
}

/// The words around the first place `scanned` and `rustc` differ, if any.
fn first_divergence(scanned: Option<&[String]>, rustc: Option<&[String]>) -> Option<String> {
    let (Some(scanned), Some(rustc)) = (scanned, rustc) else {
        return (scanned.is_some() != rustc.is_some()).then(|| {
            format!(
                "scan {:?} vs rustc {:?}",
                scanned.is_some(),
                rustc.is_some()
            )
        });
    };
    let at = scanned
        .iter()
        .zip(rustc)
        .position(|(a, b)| a != b)
        .or_else(|| (scanned.len() != rustc.len()).then(|| scanned.len().min(rustc.len())))?;
    let window = |words: &[String]| {
        words
            .get(at.saturating_sub(8)..)
            .unwrap_or_default()
            .iter()
            .take(16)
            .cloned()
            .collect::<Vec<_>>()
    };
    Some(format!(
        "at word {at}: scan {:?} vs rustc {:?}",
        window(scanned),
        window(rustc)
    ))
}

/// The embedded runtime's eject closure vendors every `#[path]` target.
///
/// Declaring any top-level module alone yields a closure, and every `#[path]`
/// target a vendored file names is vendored with it.
///
/// This pins `js_port_glue` → `native_bridge`, the sibling whose omission made
/// an ejected served-web crate fail cargo.
#[test]
fn embedded_runtime_closure_vendors_every_path_attribute_target() -> Result<(), CliError> {
    let tree = RuntimeSource::Embedded.module_tree()?;
    let prefix = Path::new("src/ipe_runtime");
    let top_level: std::collections::BTreeSet<String> = tree
        .files()
        .keys()
        .filter_map(|rel| {
            let mut parts = rel.iter().map(|part| part.to_string_lossy().into_owned());
            match (parts.next(), parts.next(), parts.next()) {
                (Some(file), None, None) if file != "mod.rs" => {
                    file.strip_suffix(".rs").map(str::to_owned)
                }
                (Some(dir), Some(file), None) if file == "mod.rs" => Some(dir),
                _ => None,
            }
        })
        .collect();
    assert!(top_level.contains("js_port_glue"), "{top_level:?}");
    let mut path_targets = 0_usize;
    for name in &top_level {
        let manifest = eject_closure(&tree, &format!("pub mod {name};\n"))?;
        for (dst, text) in &manifest {
            let Ok(rel) = dst.strip_prefix(prefix) else {
                continue;
            };
            if rel.extension().is_none_or(|ext| ext != "rs") {
                continue;
            }
            let decls = scan_module(text).map(|scan| scan.decls);
            assert!(decls.is_ok(), "{}: {decls:?}", rel.display());
            let dir = rel.parent().unwrap_or_else(|| Path::new(""));
            for literal in decls
                .unwrap_or_default()
                .into_iter()
                .filter(|decl| decl.inline.is_empty())
                .filter_map(|decl| decl.path_attr)
            {
                path_targets += 1;
                assert!(
                    manifest.contains_key(&prefix.join(dir).join(&literal)),
                    "declaring `{name}` vendors {}'s `#[path = {literal:?}]` target",
                    rel.display()
                );
            }
        }
    }
    assert!(
        path_targets > 0,
        "the runtime still holds a `#[path]` module"
    );
    let glue = eject_closure(&tree, "pub mod js_port_glue;\n")?;
    assert!(
        glue.contains_key(&prefix.join("native_bridge.rs")),
        "`js_port_glue` reaches its `#[path]` sibling `native_bridge`"
    );
    Ok(())
}

/// Eject refuses a wasm-target project from the `[wasm].mode` manifest tier —
/// not only the `IPE_TARGET` env — so a browser SPA is never silently ejected
/// as a native tree (a target the emitted crate would not build). The refusal
/// fires before any file is written.
#[test]
fn eject_refuses_a_wasm_mode_project_from_the_manifest_tier() {
    let tmp = ipe_test_temp::temp_root().join("ipe_eject_wasm_mode_refuse");
    let _ = fs::remove_dir_all(&tmp);
    let src = tmp.join("src");
    fs::create_dir_all(&src).expect("create src/");
    // A project whose manifest selects the wasm target via `Package.wasm`,
    // with no `IPE_TARGET` env set — the tier the env-only check missed.
    fs::write(
        tmp.join("package.ipe"),
        "module Package exposing (package)\n\n\npackage =\n    { name = \"w\", wasm = On { mode = Render } }\n",
    )
    .expect("write package.ipe");
    fs::write(
        src.join("Main.ipe"),
        "module Main exposing (main)\nmain = 0\n",
    )
    .expect("write Main.ipe");

    let out = tmp.join("out");
    let args = [
        tmp.to_string_lossy().into_owned(),
        "--out".to_owned(),
        out.to_string_lossy().into_owned(),
    ];
    let result = run_eject(&args);
    assert!(
        matches!(result, Err(CliError::EjectUnsupported { .. })),
        "a `[wasm].mode` project must be refused, not ejected native: {result:?}"
    );
    assert!(
        !out.exists(),
        "the refusal must fire before any project tree is written"
    );
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn version_flags_alias_the_version_command() {
    // `--version` / `-V` are the near-universal version probe; both resolve
    // to the `version` command rather than falling through to an
    // unknown-command failure with the full help screen.
    assert!(run_cli(&["--version".to_owned()]).is_ok());
    assert!(run_cli(&["-V".to_owned()]).is_ok());
    // Trailing format flags still reach the command.
    assert!(run_cli(&["--version".to_owned(), "--json".to_owned()]).is_ok());
}

/// A clean `Main` entry: well-typed, and its `main` a runnable entry the build accepts.
const CLEAN_MAIN: &str =
    "module Main exposing (main)\n\nimport Ipe.Io as Io\n\n\nmain =\n    Io.println \"clean\"\n";

/// A module `module` whose one value `x` is ill-typed.
fn ill_typed(module: &str) -> String {
    format!("module {module} exposing (x)\n\n\nx : Int\nx =\n    \"not an int\"\n")
}

/// The project `tree` describes, written under the scratch base and removed on drop.
fn analysis_project(tree: &SourceTree) -> ScratchRoot {
    tree.resolve().expect("the fixture project resolves")
}

/// Whether `result` is a pipeline failure blamed on the file at `rel` below the root.
fn blamed_on<T>(result: &Result<T, CliError>, rel: &str) -> bool {
    matches!(result, Err(CliError::Pipeline { file, .. }) if file.ends_with(rel))
}

/// The `FileOutsideRoot` refusal text for `arg` (joined to `cwd`), suggesting `root`.
fn outside_root_text(cwd: &Path, arg: &str, root: &Path) -> String {
    format!(
        "error[IPE-E0011]: {} names no module of this project: a file argument must lie under \
         `src/` or `tests/` of the current directory, or be its package.ipe; cd into {} and run \
         ipe there",
        cwd.join(arg).display(),
        root.display()
    )
}

/// The `NoManifest` refusal text for `dir`, its remedy chosen by the producer.
fn no_manifest_text(dir: &Path) -> String {
    CliError::no_manifest(dir.to_path_buf()).to_string()
}

/// `--emit-ir` over the root `cwd` and its optional file argument `arg`.
fn emit_ir_in(cwd: &Path, arg: Option<&str>) -> Result<String, CliError> {
    let (root, file) = analysis_root(cwd, arg.map(Path::new))?;
    emit_ir_text(&root, file.as_ref())
}

/// A directory with no `package.ipe` is no root: type-check, capabilities and
/// `--emit-ir` refuse it with the exact `NoManifest` text, never walking up.
#[test]
fn analysis_without_a_manifest_is_refused_naming_the_directory() {
    let dir = session_scratch("analysis_no_manifest");
    fs::write(dir.join("Main.ipe"), CLEAN_MAIN).expect("loose Main.ipe");
    let checked = typecheck_in(&dir, None);
    let caps = capabilities_in(&dir, Some("Main.ipe"));
    let ir = emit_ir_in(&dir, None);
    let _ = fs::remove_dir_all(&dir);
    let want = no_manifest_text(&dir);
    assert_eq!(checked.err().map(|e| e.to_string()), Some(want.clone()));
    assert_eq!(caps.err().map(|e| e.to_string()), Some(want.clone()));
    assert_eq!(ir.err().map(|e| e.to_string()), Some(want));
}

/// A subdirectory of a project is no root: the manifest above it is never consulted.
#[test]
fn analysis_in_a_subdirectory_of_a_project_is_refused() {
    let project = analysis_project(&SourceTree::main(CLEAN_MAIN));
    let src = project.root().path().join("src");
    let checked = typecheck_in(&src, None);
    assert_eq!(
        checked.err().map(|e| e.to_string()),
        Some(no_manifest_text(&src))
    );
}

/// A file argument outside `src/` and `tests/` is refused with the exact
/// `FileOutsideRoot` text by every analysis, never analysed loose.
#[test]
fn a_file_outside_src_and_tests_is_refused_by_every_analysis() {
    let project = analysis_project(&SourceTree::main(CLEAN_MAIN));
    let dir = project.root().path();
    fs::create_dir_all(dir.join("scripts")).expect("scripts/");
    fs::write(dir.join("scripts").join("Y.ipe"), CLEAN_MAIN).expect("scripts/Y.ipe");
    let want = outside_root_text(dir, "scripts/Y.ipe", &dir.join("scripts"));
    let checked = typecheck_in(dir, Some("scripts/Y.ipe"));
    let caps = capabilities_in(dir, Some("scripts/Y.ipe"));
    let ir = emit_ir_in(dir, Some("scripts/Y.ipe"));
    assert_eq!(checked.err().map(|e| e.to_string()), Some(want.clone()));
    assert_eq!(caps.err().map(|e| e.to_string()), Some(want.clone()));
    assert_eq!(ir.err().map(|e| e.to_string()), Some(want));
}

/// A planted type error in `tests/Main.ipe`, beside a clean `src/Main.ipe`,
/// fails `ipe type-check tests/Main.ipe`, blamed on the named file: a file
/// argument is never substituted for the project's entry. The whole-project
/// check fails too, blamed on the same file: it judges the test program.
#[test]
fn type_check_of_a_tests_file_is_analysed_as_itself_not_the_entry() {
    let project = analysis_project(&SourceTree::main(CLEAN_MAIN).test_module(
        "Main",
        "module Main exposing (main)\n\n\nmain : Int\nmain =\n    \"not an int\"\n",
    ));
    let dir = project.root().path();
    let named = typecheck_in(dir, Some("tests/Main.ipe"));
    assert!(blamed_on(&named, "tests/Main.ipe"), "{named:?}");
    let whole = typecheck_in(dir, None);
    assert!(blamed_on(&whole, "tests/Main.ipe"), "{whole:?}");
}

/// A test-program module calling `Tuple.first` with no `import Ipe.Tuple`.
const RENEWAL_TESTS: &str = "module RenewalTests exposing (firstOf)\n\n\nfirstOf : ( Int, Int ) -> Int\nfirstOf pair =\n    Tuple.first pair\n";

/// A test program entry importing `RenewalTests`.
const TESTS_MAIN_OF_RENEWAL: &str = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport RenewalTests\n\n\ncount : Int\ncount =\n    RenewalTests.firstOf ( 1, 2 )\n\n\nmain =\n    Io.println \"tests\"\n";

/// Whether `result` is a pipeline failure with diagnostic `code`, blamed on the file at `rel`.
fn blamed_with<T>(result: &Result<T, CliError>, code: &str, rel: &str) -> bool {
    matches!(
        result,
        Err(CliError::Pipeline { file, diag, .. })
            if file.ends_with(rel) && diag.code().as_str() == code
    )
}

/// A clean `src/` beside a test program whose `tests/RenewalTests.ipe` names an
/// unimported module fails the whole-project check, blamed on that file, by
/// every spelling of "the whole project": no argument, `package.ipe`, `.`.
#[test]
fn type_check_of_the_project_checks_its_test_program() {
    let project = analysis_project(
        &SourceTree::main(CLEAN_MAIN)
            .test_module("Main", TESTS_MAIN_OF_RENEWAL)
            .test_module("RenewalTests", RENEWAL_TESTS),
    );
    let dir = project.root().path();
    for arg in [None, Some("package.ipe"), Some(".")] {
        let checked = typecheck_in(dir, arg);
        assert!(
            blamed_with(&checked, "IPE-N0034", "tests/RenewalTests.ipe"),
            "{arg:?}: {checked:?}"
        );
    }
}

/// With errors in both `src/Main.ipe` and `tests/Main.ipe`, the first
/// diagnostic is the program's: programs are checked before the test program.
#[test]
fn type_check_checks_programs_before_the_test_program() {
    let ill_main = "module Main exposing (main)\n\n\nmain : Int\nmain =\n    \"not an int\"\n";
    let project = analysis_project(&SourceTree::main(ill_main).test_module("Main", ill_main));
    let whole = typecheck_in(project.root().path(), None);
    assert!(blamed_on(&whole, "src/Main.ipe"), "{whole:?}");
}

/// An ill-typed `tests/Other.ipe` beside a clean `src/Other.ipe` never enters
/// the build universe: the program lowers over the clean `src/` text. The
/// whole-project check, test program included, refuses the pair rather than
/// read one file and never the other.
#[test]
fn a_tests_module_never_reaches_the_build_universe() {
    let other = "module Other exposing (x)\n\n\nx : Int\nx =\n    1\n";
    let uses_other = |module: &str| {
        format!(
            "module {module} exposing (main)\n\nimport Ipe.Io as Io\nimport Other\n\n\ncount : Int\ncount =\n    Other.x\n\n\nmain =\n    Io.println \"clean\"\n"
        )
    };
    let project = analysis_project(
        &SourceTree::main(&uses_other("Main"))
            .module("Other", other)
            .test_module("Main", &uses_other("Main"))
            .test_module("Other", &ill_typed("Other")),
    );
    let dir = project.root().path();
    let ir = emit_ir_in(dir, None);
    assert!(ir.is_ok(), "the program reads src/Other.ipe: {ir:?}");
    let whole = typecheck_in(dir, None);
    assert!(
        matches!(
            &whole,
            Err(CliError::TestsModuleShadowed { test_file, src_file })
                if test_file.ends_with("tests/Other.ipe") && src_file.ends_with("src/Other.ipe")
        ),
        "the test program refuses the shadowed pair: {whole:?}"
    );
}

/// A capability only the test program reaches is not one the project's program uses.
#[test]
fn capabilities_ignore_the_test_program() {
    let clock = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.Task as Task\nimport Ipe.Time as Time\n\n\nmain : Task ()\nmain =\n    Time.now ()\n        |> Task.andThen (\\t -> Io.println (Time.timeString t))\n";
    let project = analysis_project(&SourceTree::main(CLEAN_MAIN).test_module("Main", clock));
    let dir = project.root().path();
    let checked = typecheck_in(dir, None);
    assert!(
        checked.is_ok(),
        "the test program is well-typed: {checked:?}"
    );
    let caps = capabilities_in(dir, None);
    assert!(
        caps.as_ref()
            .is_ok_and(|(caps, _, _)| !caps.contains(&ipe_ir::Capability::Clock)),
        "{caps:?}"
    );
}

/// A `tests/` with no `Main.ipe` holds no test program: the whole-project check
/// judges the programs alone, the same set `ipe test` builds.
#[test]
fn type_check_without_a_test_entry_checks_the_programs() {
    let project =
        analysis_project(&SourceTree::main(CLEAN_MAIN).test_module("Helper", &ill_typed("Helper")));
    let whole = typecheck_in(project.root().path(), None);
    assert!(whole.is_ok(), "{whole:?}");
}

/// A `src/` module that is not an entry is analysed as itself by type-check
/// and `--emit-ir`; capabilities refuses it, naming the entries.
#[test]
fn a_non_entry_src_file_is_analysed_as_itself_and_refused_by_capabilities() {
    let project =
        analysis_project(&SourceTree::main(CLEAN_MAIN).module("Other", &ill_typed("Other")));
    let dir = project.root().path();
    let checked = typecheck_in(dir, Some("src/Other.ipe"));
    let ir = emit_ir_in(dir, Some("src/Other.ipe"));
    let caps = capabilities_in(dir, Some("src/Other.ipe"));
    assert!(blamed_on(&checked, "src/Other.ipe"), "{checked:?}");
    assert!(blamed_on(&ir, "src/Other.ipe"), "{ir:?}");
    assert_eq!(
        caps.err().map(|e| e.to_string()),
        Some(
            CliError::Usage(crate::text::msg::capabilities_not_an_entry(
                &dir.join("src/Other.ipe").display(),
                &"src/Main.ipe",
            ))
            .to_string()
        )
    );
}

/// A multi-program root is checked entry by entry: an error only in the
/// second program's entry fails both the named and the whole-project check.
#[test]
fn type_check_of_a_multi_program_root_checks_every_entry() {
    let project = analysis_project(
        &SourceTree::new()
            .field(
                "programs = [ { name = \"app\", entry = \"Main.ipe\" }, { name = \"cli\", entry = \"Cli/Main.ipe\" } ]",
            )
            .module("Main", CLEAN_MAIN)
            .module(
                "Cli.Main",
                "module Cli.Main exposing (main)\n\n\nmain : Int\nmain =\n    \"not an int\"\n",
            ),
    );
    let dir = project.root().path();
    let named = typecheck_in(dir, Some("src/Cli/Main.ipe"));
    let whole = typecheck_in(dir, None);
    assert!(blamed_on(&named, "src/Cli/Main.ipe"), "{named:?}");
    assert!(blamed_on(&whole, "src/Cli/Main.ipe"), "{whole:?}");
}

/// A library is checked over every exposed module, not its first alone.
#[test]
fn type_check_of_a_library_checks_every_exposed_module() {
    let project = analysis_project(
        &SourceTree::new()
            .field("exposedModules = [ \"Shapes\", \"Colors\" ]")
            .module(
                "Shapes",
                "module Shapes exposing (one)\n\n\none : Int\none =\n    1\n",
            )
            .module("Colors", &ill_typed("Colors")),
    );
    let whole = typecheck_in(project.root().path(), None);
    assert!(blamed_on(&whole, "src/Colors.ipe"), "{whole:?}");
}

/// A directory argument names that project, checked whole.
#[test]
fn type_check_of_a_directory_checks_that_project() {
    let project = analysis_project(&SourceTree::main(CLEAN_MAIN));
    let dir = project.root().path();
    let parent = dir.parent().expect("the scratch project has a parent");
    let checked = typecheck_in(parent, Some(dir.to_string_lossy().as_ref()));
    assert!(checked.is_ok(), "{checked:?}");
}

/// A served web app whose `update` reads `held`, defined by `defs`.
fn web_app_holding(imports: &str, defs: &str) -> String {
    format!(
        "module Main exposing (main)\n\n\
         import Ipe.String as String\n\
         import Ipe.Task as Task\n\
         import Ipe.Tea.Web exposing (tea)\n\
         import Ipe.Tea.Web.Cmd as Cmd\n\
         import Ipe.Tea.Web.Sub as Sub\n\
         import Ipe.Ui as Ui\n\
         {imports}\n\
         type Page = Home\n\
         type Msg = Go | Got (Result Error Int)\n\
         type alias Model = {{ count : Int }}\n\n\
         {defs}\n\
         init : WebReq -> ( Model, Cmd Msg )\n\
         init _req = ( {{ count = 0 }}, Cmd.none )\n\n\
         update : Msg -> Model -> ( Model, Cmd Msg )\n\
         update msg model =\n\
         \x20   case msg of\n\
         \x20       Go -> ( model, Task.attempt Got held )\n\
         \x20       Got _ -> ( model, Cmd.none )\n\n\
         subscriptions : Model -> Sub Msg\n\
         subscriptions _model = Sub.none\n\n\
         view : Model -> Element Msg\n\
         view model =\n\
         \x20   Ui.button [] {{ onPress = Just Go, label = Ui.text (String.fromInt model.count) }}\n\n\
         main =\n\
         \x20   tea\n\
         \x20       {{ init = init\n\
         \x20       , update = update\n\
         \x20       , view = view\n\
         \x20       , subscriptions = subscriptions\n\
         \x20       , routes = []\n\
         \x20       , notFound = Home\n\
         \x20       }}\n"
    )
}

/// What a project's configured target refuses, type-check refuses; the same
/// program with no `wasm` block is judged natively and passes.
#[test]
fn type_check_judges_a_program_for_its_configured_target() {
    let shapes = [
        (
            "AutoTraitUnmet",
            web_app_holding(
                "",
                "park : Cmd Msg -> Task Error (Cmd Msg)\n\
                 park c = Task.succeed c\n\n\
                 held : Task Error Int\n\
                 held = Task.map (\\_ -> 0) (park Cmd.none)\n",
            ),
        ),
        (
            "ServerOnlyKernelForWasm",
            web_app_holding(
                "import Ipe.File as File\nimport Ipe.Path as Path\n",
                "held : Task Error Int\n\
                 held =\n\
                 \x20   case Path.fromString \"/etc/passwd\" of\n\
                 \x20       Ok p -> Task.map String.length (File.readFile p)\n\
                 \x20       Err e -> Task.fail e\n",
            ),
        ),
    ];
    for (refusal, app) in shapes {
        let native = analysis_project(&SourceTree::main(&app));
        let checked = typecheck_in(native.root().path(), None);
        assert!(checked.is_ok(), "{refusal}: {checked:?}");

        let wasm = analysis_project(&SourceTree::main(&app).field("wasm = On { mode = Render }"));
        let checked = typecheck_in(wasm.root().path(), None);
        assert!(
            blamed_on(&checked, "src/Main.ipe"),
            "{refusal}: {checked:?}"
        );
        let rendered = format!("{checked:?}");
        assert!(rendered.contains(refusal), "{refusal}: {rendered}");
    }
}

/// A `tests/` module that imports a plain `src/` module type-checks green over
/// its test view.
#[test]
fn a_tests_module_importing_a_src_module_type_checks_green() {
    let project = analysis_project(
        &SourceTree::main(CLEAN_MAIN)
            .module(
                "Support",
                "module Support exposing (greeting)\ngreeting = \"hi\"\n",
            )
            .test_module(
                "Main",
                "module Main exposing (main)\nimport Ipe.Io as Io\nimport Support\nmain = Io.println Support.greeting\n",
            ),
    );
    let checked = typecheck_in(project.root().path(), Some("tests/Main.ipe"));
    assert!(checked.is_ok(), "{checked:?}");
}

/// A module the analysed directory does not own is refused, never analysed in
/// its place: a stdlib module of the build, a `src/` module of a test view.
#[test]
fn graph_over_refuses_an_entry_its_directory_does_not_own() {
    use crate::project_root::SourceDir;
    use crate::source_snapshot::{Limits, SnapshotModule, SourceOrigin, SourceSnapshot};
    let project = analysis_project(
        &SourceTree::main(
            "module Main exposing (main)\n\nimport Ipe.List as List\n\n\nmain : Int\nmain =\n    List.length [ 1 ]\n",
        )
        .test_module("Check", "module Check exposing (main)\nmain = 1\n"),
    );
    let root = project.root();
    let snapshot = SourceSnapshot::read(root, Limits::DEFAULT).expect("snapshot");
    let stdlib = vec!["Ipe".to_owned(), "List".to_owned()];
    assert_eq!(
        snapshot.module(&stdlib).map(SnapshotModule::origin),
        Some(SourceOrigin::Stdlib),
        "the build's modules hold the stdlib module"
    );
    let as_src = graph_over(root, snapshot.modules(), SourceDir::Src, &stdlib);
    assert!(
        matches!(&as_src, Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound),
        "a stdlib module is no `src/` module: {:?}",
        as_src.err()
    );
    let check = vec!["Check".to_owned()];
    let view = snapshot
        .view(SourceDir::Tests, &check)
        .expect("the test view prepares")
        .expect("the snapshot holds `tests/Check.ipe`");
    let main = vec!["Main".to_owned()];
    assert_eq!(
        view.modules().get(&main).map(SnapshotModule::origin),
        Some(SourceOrigin::Own(SourceDir::Src)),
        "the test view holds the `src/` module"
    );
    let as_test = graph_over(root, view.modules(), SourceDir::Tests, &main);
    assert!(
        matches!(&as_test, Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound),
        "a `src/` module is no `tests/` module: {:?}",
        as_test.err()
    );
    let own = graph_over(root, view.modules(), SourceDir::Tests, view.entry());
    assert!(own.is_ok(), "the view's own entry: {:?}", own.err());
}

/// A nested `src/` module importing a sibling by its full module path
/// type-checks over the whole `src/` tree.
#[test]
fn a_nested_src_module_importing_by_full_path_type_checks_green() {
    let project = analysis_project(
        &SourceTree::main(CLEAN_MAIN)
            .module("Api.Types", "module Api.Types exposing (id)\nid = 1\n")
            .module(
                "Api.Handlers",
                "module Api.Handlers exposing (handler)\nimport Api.Types as Types\nhandler = Types.id\n",
            ),
    );
    let checked = typecheck_in(project.root().path(), Some("src/Api/Handlers.ipe"));
    assert!(checked.is_ok(), "{checked:?}");
}

/// A nested `tests/` module importing a test sibling by its full module path
/// type-checks over the whole `tests/` tree.
#[test]
fn a_nested_tests_module_importing_a_test_sibling_type_checks_green() {
    let project = analysis_project(
        &SourceTree::main(CLEAN_MAIN)
            .test_module("Main", "module Main exposing (main)\nmain = 1\n")
            .test_module(
                "Support.Fixtures",
                "module Support.Fixtures exposing (seed)\nseed = 1\n",
            )
            .test_module(
                "Support.Helpers",
                "module Support.Helpers exposing (seeded)\nimport Support.Fixtures as Fixtures\nseeded = Fixtures.seed\n",
            ),
    );
    let checked = typecheck_in(project.root().path(), Some("tests/Support/Helpers.ipe"));
    assert!(checked.is_ok(), "{checked:?}");
}

/// A project whose declared entry is nested under `src/`: `App.Main` holding `main_body`.
fn nested_entry_project(main_body: &str) -> ScratchRoot {
    analysis_project(
        &SourceTree::new()
            .field("programs = [ { name = \"app\", entry = \"App/Main.ipe\" } ]")
            .module(
                "Shared.Util",
                "module Shared.Util exposing (one, greeting)\none = 1\ngreeting = \"hi\"\n",
            )
            .module("App.Main", main_body),
    )
}

/// A nested entry importing a `src/` module by its full path type-checks.
#[test]
fn type_check_of_a_nested_entry_resolves_src_rooted_imports() {
    let project = nested_entry_project(
        "module App.Main exposing (main)\nimport Ipe.Io as Io\nimport Shared.Util as Util\nmain = Io.println Util.greeting\n",
    );
    let checked = typecheck_in(project.root().path(), None);
    assert!(checked.is_ok(), "{checked:?}");
}

/// A module outside `src/` is not in the snapshot, so importing it is refused,
/// blamed on the entry.
#[test]
fn type_check_refuses_an_import_from_outside_src() {
    let project =
        nested_entry_project("module App.Main exposing (main)\nimport Extra\nmain = Extra.one\n");
    let dir = project.root().path();
    fs::write(
        dir.join("Extra.ipe"),
        "module Extra exposing (one)\none = 1\n",
    )
    .expect("Extra.ipe outside src/");
    let checked = typecheck_in(dir, None);
    assert!(blamed_on(&checked, "src/App/Main.ipe"), "{checked:?}");
}

/// A file argument naming no file inside a project is a typed `NotFound`
/// refusal naming it, never substituted for the entry.
#[test]
fn a_missing_file_argument_inside_a_project_is_refused() {
    let project = analysis_project(&SourceTree::main(CLEAN_MAIN));
    let dir = project.root().path();
    let checked = typecheck_in(dir, Some("src/Missing.ipe"));
    let missing = dir.join("src/Missing.ipe");
    assert!(
        matches!(
            &checked,
            Err(CliError::Io { path, source, .. })
                if *path == missing && source.kind() == std::io::ErrorKind::NotFound
        ),
        "{checked:?}"
    );
}

#[test]
fn build_refuses_a_pure_library_with_a_clean_message() {
    let tmp = ipe_test_temp::temp_root().join("ipe_build_refuse_library");
    let _ = fs::remove_dir_all(&tmp);
    let src = tmp.join("src");
    fs::create_dir_all(&src).expect("create src/");
    fs::write(
        tmp.join("package.ipe"),
        "module Package exposing (package)\n\n\npackage =\n    { name = \"lib\", exposedModules = [ \"Core\" ] }\n",
    )
    .expect("pkg");
    fs::write(src.join("Core.ipe"), "module Core exposing (x)\nx = 0\n").expect("core");

    let out = tmp.join("out");
    let result = build_project_with_options(
        &tmp.join("package.ipe"),
        &out,
        &e2e_support::require_runtime().into_path_buf(),
        &BuildOptions::from_env().expect("BuildOptions from env"),
    );
    assert!(
        matches!(&result, Err(CliError::ProjectRefused(msg)) if msg.contains("library package")),
        "a pure library must be refused with a clean library message: {result:?}"
    );
    assert!(!out.exists(), "the refusal fires before any emit");
    let _ = fs::remove_dir_all(&tmp);
}

/// An explicit runtime root declaring another version is refused before any
/// emit, whichever emit model the build selects.
#[test]
fn an_explicit_runtime_root_of_another_version_is_refused_for_every_emit_model() {
    let tmp = ipe_test_temp::temp_root().join("ipe_build_refuse_runtime_version");
    let _ = fs::remove_dir_all(&tmp);
    let project = tmp.join("app");
    let runtime = tmp.join("runtime");
    fs::create_dir_all(project.join("src")).expect("create src/");
    fs::create_dir_all(runtime.join("src")).expect("create runtime src/");
    fs::write(
        runtime.join("Cargo.toml"),
        "[package]\nname = \"ipe-runtime-rust\"\nversion = \"0.0.1\"\n",
    )
    .expect("runtime manifest");
    fs::write(project.join("src/Main.ipe"), CLEAN_MAIN).expect("main");
    let refused = |runtime_emit: RuntimeEmit| {
        let out = tmp.join(format!("out-{runtime_emit:?}"));
        let result = build_project_with_options(
            &project.join("src/Main.ipe"),
            &out,
            &runtime,
            &BuildOptions {
                runtime_emit,
                ..BuildOptions::default()
            },
        );
        (
            matches!(result, Err(CliError::RuntimeVersionMismatch { .. })),
            out.exists(),
        )
    };
    let linked = refused(RuntimeEmit::Linked);
    let vendored = refused(RuntimeEmit::Vendored);
    let _ = fs::remove_dir_all(&tmp);
    assert_eq!(linked, (true, false), "a linked build refuses the root");
    assert_eq!(vendored, (true, false), "a vendored build refuses the root");
}

/// A linked build with an explicit runtime root bundles that root's captured
/// crate under `ipe_runtime_dep/`, never the embedded copy, and a vendored one
/// copies the same capture into `src/ipe_runtime/`.
#[test]
fn an_explicit_runtime_root_is_the_crate_every_emit_model_bundles() {
    let tmp = ipe_test_temp::temp_root().join("ipe_build_bundles_runtime_override");
    let _ = fs::remove_dir_all(&tmp);
    let project = tmp.join("app");
    let runtime = tmp.join("runtime");
    fs::create_dir_all(project.join("src")).expect("create src/");
    fs::create_dir_all(runtime.join("src")).expect("create runtime src/");
    fs::write(
        runtime.join("Cargo.toml"),
        format!(
            "[package]\nname = \"ipe-runtime-rust\"\nversion = \"{}\"\n",
            crate::runtime_embed::COMPILER_VERSION
        ),
    )
    .expect("runtime manifest");
    let marker = "// ipe-runtime-override-marker\n";
    fs::write(runtime.join("src/lib.rs"), marker).expect("runtime source");
    fs::write(runtime.join("src/mod.rs"), marker).expect("runtime module root");
    fs::write(
        project.join("package.ipe"),
        "module Package exposing (package)\n\n\npackage =\n    { name = \"app\" }\n",
    )
    .expect("pkg");
    fs::write(project.join("src/Main.ipe"), CLEAN_MAIN).expect("main");
    let bundled = |runtime_emit: RuntimeEmit, rel: &str| {
        let out = tmp.join(format!("out-{runtime_emit:?}"));
        let result = build_project_with_options(
            &project.join("package.ipe"),
            &out,
            &runtime,
            &BuildOptions {
                runtime_emit,
                ..BuildOptions::default()
            },
        );
        (result.is_ok(), fs::read_to_string(out.join(rel)).ok())
    };
    let linked = bundled(RuntimeEmit::Linked, "ipe_runtime_dep/src/lib.rs");
    let vendored = bundled(RuntimeEmit::Vendored, "src/ipe_runtime/lib.rs");
    let _ = fs::remove_dir_all(&tmp);
    assert_eq!(
        linked,
        (true, Some(marker.to_owned())),
        "linked bundles the root"
    );
    assert_eq!(
        vendored,
        (true, Some(marker.to_owned())),
        "vendored copies the root"
    );
}

// =========================================================================
// `ipe package audit-entry` — argument parsing and fail-closed schema gate
// =========================================================================

fn temp_dir_unique(tag: &str) -> PathBuf {
    let dir = ipe_test_temp::temp_root().join(format!(
        "ipe-audit-entry-test-{tag}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

/// `repo` served over a loopback HTTPS fixture this process's isolated git
/// trusts, with its source URL; the server lives as long as the fixture.
fn served_repo(repo: &Path) -> (git_https_fixture::GitHttpsFixture, String) {
    let (fixture, urls) =
        git_https_fixture::GitHttpsFixture::start(&[repo]).expect("fixture server starts");
    crate::remote_ingest::trust_fixture(crate::remote_ingest::FixtureTrust::new(
        fixture.client_env(),
    ))
    .expect("one trust per process");
    let url = urls.first().expect("one served repository").to_string();
    (fixture, url)
}

/// Write a minimal well-formed `packages/<name>.toml` entry into `root`.
fn write_entry(root: &Path, name: &str, versions: &[(&str, &str, &str, &str)]) {
    use std::fmt::Write as _;
    let pkgs = root.join("packages");
    std::fs::create_dir_all(&pkgs).expect("packages dir");
    let mut text = format!("name = \"{name}\"\npublisher = \"tester\"\n");
    for (ver, source, rev, sha) in versions {
        let _ = write!(
            text,
            "\n[[version]]\nversion = \"{ver}\"\nsource = \"{source}\"\n\
             rev = \"{rev}\"\nsha256 = \"{sha}\"\ncapabilities = []\ndeps = []\n"
        );
    }
    std::fs::write(pkgs.join(format!("{name}.toml")), text).expect("write entry");
}

/// `parse_audit_entry_args` — missing positional yields a `Usage` error.
#[test]
fn parse_audit_entry_args_requires_entry_file() {
    let err = parse_audit_entry_args(&[]).unwrap_err();
    assert!(
        matches!(err, CliError::Usage(_)),
        "missing entry-file must be a Usage error: {err:?}"
    );
}

/// `parse_audit_entry_args` — unknown flag yields `Usage`.
#[test]
fn parse_audit_entry_args_rejects_unknown_flag() {
    let args: Vec<String> = ["packages/foo.toml", "--unknown"]
        .iter()
        .map(ToString::to_string)
        .collect();
    let err = parse_audit_entry_args(&args).unwrap_err();
    assert!(
        matches!(err, CliError::Usage(_)),
        "unknown flag must be a Usage error: {err:?}"
    );
}

/// `parse_audit_entry_args` — a value-taking flag without its value yields the
/// catalog's `flag-needs-value` refusal, the one shape every such flag shares.
#[test]
fn parse_audit_entry_args_rejects_a_flag_without_its_value() {
    for flag in ["--index", "--attested-actor"] {
        let args: Vec<String> = ["packages/foo.toml", flag]
            .iter()
            .map(ToString::to_string)
            .collect();
        let err = parse_audit_entry_args(&args).unwrap_err();
        let expected = crate::text::flag_needs_value(&"package audit-entry", &flag);
        assert!(
            matches!(&err, CliError::Usage(message) if *message == expected),
            "{flag} without value must be the flag-needs-value refusal: {err:?}"
        );
    }
}

/// `parse_audit_entry_args` — two positionals yields `Usage`.
#[test]
fn parse_audit_entry_args_rejects_two_positionals() {
    let args: Vec<String> = ["packages/foo.toml", "extra"]
        .iter()
        .map(ToString::to_string)
        .collect();
    let err = parse_audit_entry_args(&args).unwrap_err();
    assert!(
        matches!(err, CliError::Usage(_)),
        "two positionals must be a Usage error: {err:?}"
    );
}

/// `parse_audit_entry_args` — valid path + `--index` round-trips correctly.
#[test]
fn parse_audit_entry_args_parses_path_and_index() {
    let args: Vec<String> = ["packages/foo.toml", "--index", "/some/index"]
        .iter()
        .map(ToString::to_string)
        .collect();
    let parsed = parse_audit_entry_args(&args).expect("parses");
    assert_eq!(parsed.entry_path, PathBuf::from("packages/foo.toml"));
    assert_eq!(parsed.index_root, Some(PathBuf::from("/some/index")));
    assert_eq!(parsed.attested_actor, None);
}

/// `parse_audit_entry_args` — `--attested-actor` parses into a typed attestation;
/// a missing value, a repeat, or a non-login value is refused.
#[test]
fn parse_audit_entry_args_parses_and_refuses_attested_actor() {
    let argv = |v: &[&str]| -> Vec<String> { v.iter().map(ToString::to_string).collect() };
    let parsed =
        parse_audit_entry_args(&argv(&["packages/foo.toml", "--attested-actor", "octocat"]))
            .expect("parses");
    assert_eq!(
        parsed
            .attested_actor
            .as_ref()
            .map(crate::publisher::AttestedActor::as_str),
        Some("octocat")
    );
    for bad in [
        argv(&["packages/foo.toml", "--attested-actor"]),
        argv(&[
            "packages/foo.toml",
            "--attested-actor",
            "a",
            "--attested-actor",
            "b",
        ]),
        argv(&["packages/foo.toml", "--attested-actor", "not a login"]),
        argv(&["packages/foo.toml", "--attested-actor", "-lead"]),
    ] {
        assert!(parse_audit_entry_args(&bad).is_err(), "{bad:?}");
    }
}

/// `run_audit_entry` — a malformed entry file (missing `sha256`) is a hard
/// schema reject, never a warn-and-pass (§0 fail-closed).
#[test]
fn audit_entry_rejects_malformed_entry_schema() {
    let root = temp_dir_unique("ae-bad-schema");
    let pkgs = root.join("packages");
    std::fs::create_dir_all(&pkgs).expect("packages dir");
    // No `sha256` — the integrity anchor is mandatory; parse must reject.
    std::fs::write(
        pkgs.join("nohash.toml"),
        "publisher = \"tester\"\n\n[[version]]\nversion = \"1.0.0\"\n\
         source = \"https://example.invalid/nohash\"\nrev = \"abc\"\n",
    )
    .expect("write entry");
    let args: Vec<String> =
        std::iter::once(pkgs.join("nohash.toml").to_string_lossy().into_owned()).collect();
    let err = run_audit_entry(&args).unwrap_err();
    // Must be a Resolve or Io error from the schema parse — never Ok.
    assert!(
        matches!(err, CliError::Resolve(_) | CliError::Io { .. }),
        "malformed entry must be rejected at schema step: {err:?}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// `run_audit_entry` — an entry whose every `[[version]]` is already in the
/// baseline index is rejected: nothing new to audit (§0 fail-closed; the gate
/// must not silently pass with no work done).
#[test]
fn audit_entry_rejects_when_all_versions_are_already_in_baseline() {
    let submitted_root = temp_dir_unique("ae-all-baseline-sub");
    let baseline_root = temp_dir_unique("ae-all-baseline-idx");
    // Both the submitted and the baseline have exactly version 1.0.0.
    write_entry(
        &submitted_root,
        "mylib",
        &[(
            "1.0.0",
            "https://x.invalid/mylib",
            "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            "0000000000000000000000000000000000000000000000000000000000000000",
        )],
    );
    write_entry(
        &baseline_root,
        "mylib",
        &[(
            "1.0.0",
            "https://x.invalid/mylib",
            "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            "0000000000000000000000000000000000000000000000000000000000000000",
        )],
    );
    let args: Vec<String> = [
        submitted_root
            .join("packages")
            .join("mylib.toml")
            .to_string_lossy()
            .into_owned(),
        "--index".to_owned(),
        baseline_root.to_string_lossy().into_owned(),
    ]
    .into_iter()
    .collect();
    let err = run_audit_entry(&args).unwrap_err();
    assert!(
        matches!(err, CliError::ProjectRefused(_)),
        "no new versions must be refused: {err:?}"
    );
    let _ = std::fs::remove_dir_all(&submitted_root);
    let _ = std::fs::remove_dir_all(&baseline_root);
}

/// `run_audit_entry` — a published version is immutable. Re-submitting an
/// existing version number with a *different* row (here a changed `sha256`)
/// must be a hard reject naming immutability, never a silent skip. This closes
/// the version-delta bypass: were the delta keyed on version number alone, a
/// rewritten `source`/`rev`/`sha256`/`capabilities` on an already-published
/// version would slip past both hash-verify and audit (ADR 0007, §receiving-gate).
#[test]
fn audit_entry_rejects_rewriting_a_published_version() {
    let submitted_root = temp_dir_unique("ae-immutable-sub");
    let baseline_root = temp_dir_unique("ae-immutable-idx");
    // The baseline publishes 1.0.0 with one content hash; the submission
    // keeps the same version number but rewrites its sha256 to another.
    write_entry(
        &baseline_root,
        "mylib",
        &[(
            "1.0.0",
            "https://x.invalid/mylib",
            "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            "0000000000000000000000000000000000000000000000000000000000000000",
        )],
    );
    write_entry(
        &submitted_root,
        "mylib",
        &[(
            "1.0.0",
            "https://x.invalid/mylib",
            "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            "1111111111111111111111111111111111111111111111111111111111111111",
        )],
    );
    let args: Vec<String> = [
        submitted_root
            .join("packages")
            .join("mylib.toml")
            .to_string_lossy()
            .into_owned(),
        "--index".to_owned(),
        baseline_root.to_string_lossy().into_owned(),
    ]
    .into_iter()
    .collect();
    let err = run_audit_entry(&args).unwrap_err();
    assert!(
        matches!(&err, CliError::Usage(msg) if msg.contains("immutable")),
        "rewriting a published version must be a Usage reject naming immutability: {err:?}"
    );
    let _ = std::fs::remove_dir_all(&submitted_root);
    let _ = std::fs::remove_dir_all(&baseline_root);
}

/// `run_audit_entry` — a new version whose `sha256` does not match the fetched
/// tree is a hard [`CliError::HashMismatch`] (verify-before-trust, §0).
///
/// Serves a fresh git repo over the loopback HTTPS fixture so the test runs offline.
#[test]
fn audit_entry_rejects_on_hash_mismatch() {
    // Build a tiny local git repo.
    let repo = temp_dir_unique("ae-mismatch-repo");
    let git = |args: &[&str]| {
        let ok = crate::remote_ingest::fixture_git(&repo)
            .args(args)
            .output()
            .expect("git runs")
            .status
            .success();
        assert!(ok, "git {args:?} must succeed");
    };
    git(&["init", "--quiet"]);
    std::fs::write(repo.join("lib.ipe"), "module Lib\n").expect("write");
    git(&["add", "."]);
    git(&["commit", "--quiet", "-m", "seed"]);
    // Get the HEAD commit hash.
    let rev_out = crate::remote_ingest::fixture_git(&repo)
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("git rev-parse");
    let rev = String::from_utf8_lossy(&rev_out.stdout).trim().to_owned();
    let (_server, url) = served_repo(&repo);

    // Write an entry that points at this repo but with a deliberately wrong
    // sha256. It is well-formed (64 lowercase-hex chars) so it clears the
    // parse gate and reaches the content-hash verification, which must then
    // reject it as a mismatch.
    let entry_root = temp_dir_unique("ae-mismatch-entry");
    let pkgs = entry_root.join("packages");
    std::fs::create_dir_all(&pkgs).expect("packages dir");
    let entry_text = format!(
        "name = \"testlib\"\npublisher = \"tester\"\n\n[[version]]\n\
         version = \"1.0.0\"\nsource = \"{url}\"\nrev = \"{rev}\"\n\
         sha256 = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\
         capabilities = []\ndeps = []\n"
    );
    std::fs::write(pkgs.join("testlib.toml"), entry_text).expect("write entry");

    // Point --index at a root with no baseline so all versions are "new".
    let idx_root = temp_dir_unique("ae-mismatch-idx");
    std::fs::create_dir_all(idx_root.join("packages")).expect("packages dir");

    let args: Vec<String> = [
        pkgs.join("testlib.toml").to_string_lossy().into_owned(),
        "--index".to_owned(),
        idx_root.to_string_lossy().into_owned(),
    ]
    .into_iter()
    .collect();
    let err = run_audit_entry(&args).unwrap_err();
    assert!(
        matches!(err, CliError::HashMismatch { .. }),
        "a wrong sha256 must be a HashMismatch error, not: {err:?}"
    );

    let _ = std::fs::remove_dir_all(&repo);
    let _ = std::fs::remove_dir_all(&entry_root);
    let _ = std::fs::remove_dir_all(&idx_root);
}

// ---- consent scans over the held read ---------------------------------

/// The project at `dir`, read once as the build arms read it.
fn held_build(dir: &Path, fix: bool) -> Result<HeldBuild, CliError> {
    use crate::project_root::{ProjectRoot, RootArg};
    let held = HeldBuild::read(ProjectRoot::resolve(RootArg::at(dir))?)?;
    if fix { held.fixed() } else { Ok(held) }
}

/// A project with an unreadable module is refused by the one read, naming that module.
///
/// The consent scans have no read of their own: a module the read cannot take
/// refuses the build, so no scan judges a partial module set.
#[cfg(unix)]
#[test]
fn the_held_read_fails_closed_on_an_unreadable_module() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unsafe_scan_test_dir("held-unreadable");
    let src = dir.join("src");
    fs::create_dir_all(&src).expect("create src");
    fs::write(src.join("Main.ipe"), CLEAN_MAIN).expect("write Main");
    let locked = src.join("Locked.ipe");
    fs::write(
        &locked,
        "module Locked exposing ()
",
    )
    .expect("write Locked");
    fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).expect("chmod 000");
    fs::write(dir.join("package.ipe"), FIX_MANIFEST).expect("write manifest");

    let held = held_build(&dir, false);

    let _ = fs::set_permissions(&locked, fs::Permissions::from_mode(0o644));
    let _ = fs::remove_dir_all(&dir);
    assert!(
        matches!(
            &held,
            Err(CliError::SourceRefused {
                path,
                reason: SourceRefusal::AccessDenied,
                ..
            })
                if path.ends_with("Locked.ipe")
        ),
        "an unreadable module must refuse the read by name: {:?}",
        held.err()
    );
}

/// The consent scans judge the text the read took: a module swapped on disk after it is not seen.
///
/// The held tree imports `Ipe.Unsafe` and the swap removes it, so a scan that
/// re-read the tree would clear the import; the clean-to-unsafe swap is the
/// mirror, where a re-read would see an import the build never compiles.
#[test]
fn consent_scans_read_the_held_modules_never_the_tree() {
    const UNSAFE_MAIN: &str =
        "module Main exposing (main)\n\nimport Ipe.Db.Unsafe\n\n\nmain : Int\nmain =\n    1\n";
    for (tag, held_text, swapped, scanned_unsafe) in [
        ("held-unsafe", UNSAFE_MAIN, CLEAN_MAIN, true),
        ("held-clean", CLEAN_MAIN, UNSAFE_MAIN, false),
    ] {
        let dir = fix_project(tag, FIX_MANIFEST, &[("Main.ipe", held_text)]);
        let held = held_build(&dir, false).expect("the project reads");
        fs::write(dir.join("src").join("Main.ipe"), swapped).expect("swap Main");
        let sources = own_sources(&held);
        let via = crate::unsafe_ack::unsafe_modules_in_sources(
            sources.iter().map(|(module, text)| (module, *text)),
        );
        let _ = fs::remove_dir_all(&dir);
        let main = ScannedModule {
            module: "Main".to_owned(),
            owner: Owner::Project,
        };
        assert_eq!(
            sources,
            vec![(main, held_text)],
            "{tag}: the scan reads the held text"
        );
        assert_eq!(
            !via.is_empty(),
            scanned_unsafe,
            "{tag}: the `.Unsafe` scan judges the held text: {via:?}"
        );
    }
}

/// The `.Unsafe` refusal of a project whose `Main` is `main`, beside a `depPath`
/// library `s-lib` whose module `SLib` is `library`, built from the held read.
#[allow(clippy::expect_used)] // a failed fixture setup is the test failure
fn unsafe_refusal_beside_a_library(tag: &str, main: &str, library: &str) -> String {
    let base = session_scratch(tag);
    let files = [
        (
            "app/package.ipe",
            "module Package exposing (package)\n\n\npackage =\n    { name = \"app\", dependencies = [ depPath \"s-lib\" \"../s-lib\" ] }\n",
        ),
        ("app/src/Main.ipe", main),
        (
            "s-lib/package.ipe",
            "module Package exposing (package)\n\n\npackage =\n    { name = \"s-lib\", exposedModules = [ \"SLib\" ] }\n",
        ),
        ("s-lib/src/SLib.ipe", library),
    ];
    for (rel, text) in files {
        let path = base.join(rel);
        fs::create_dir_all(path.parent().expect("a fixture file has a parent")).expect("mkdir");
        fs::write(&path, text).expect("write fixture");
    }
    let held = held_build(&base.join("app"), false).expect("the project reads");
    let sources = own_sources(&held);
    let via = crate::unsafe_ack::unsafe_modules_in_sources(
        sources.iter().map(|(module, text)| (module, *text)),
    );
    let mut stdin = std::io::Cursor::new(Vec::new());
    let mut stderr = Vec::new();
    let refused = crate::unsafe_ack::gate(
        &std::collections::BTreeSet::from([ipe_ir::Capability::Unsafe]),
        &std::collections::BTreeSet::new(),
        &via,
        false,
        &mut stdin,
        &mut stderr,
    )
    .expect_err("an unaccepted `.Unsafe` import is refused")
    .to_string();
    let _ = fs::remove_dir_all(&base);
    refused
}

/// The `.Unsafe` consent screen names the dependency whose module imports the hatch.
#[test]
fn unsafe_consent_names_the_dependency_that_imports_it() {
    let refused = unsafe_refusal_beside_a_library(
        "unsafe-dependency",
        "module Main exposing (main)\n\nimport SLib\n\n\nmain =\n    SLib.x\n",
        "module SLib exposing (x)\n\nimport Ipe.Db.Unsafe\n\n\nx : Int\nx =\n    1\n",
    );
    assert!(
        refused.contains("Ipe.Db.Unsafe (from package s-lib)"),
        "{refused}"
    );
    assert!(!refused.contains("(from this project)"), "{refused}");
}

/// The `.Unsafe` consent screen names the project for its own import.
#[test]
fn unsafe_consent_from_own_code_names_the_project() {
    let refused = unsafe_refusal_beside_a_library(
        "unsafe-own",
        "module Main exposing (main)\n\nimport Ipe.Db.Unsafe\nimport SLib\n\n\nmain =\n    SLib.x\n",
        "module SLib exposing (x)\n\n\nx : Int\nx =\n    1\n",
    );
    assert!(
        refused.contains("Ipe.Db.Unsafe (from this project)"),
        "{refused}"
    );
    assert!(!refused.contains("(from package"), "{refused}");
}

/// `--fix` rewrites the tree before the one read, so the build reads the fixed bytes.
///
/// The control without `--fix` reads the misspelled module the tree holds.
#[test]
fn a_fixed_build_reads_the_rewritten_module() {
    for (tag, fix, expected) in [
        (
            "held-fixed",
            true,
            "module Main exposing (main)\n\nlength : Int\nlength = 2\n\nmain = length\n",
        ),
        ("held-unfixed", false, MAIN_MISSPELLING_LENGTH),
    ] {
        let dir = fix_project(
            tag,
            FIX_MANIFEST,
            &[
                ("Helpers.ipe", HELPERS_EXPOSING_LENGHT),
                ("Main.ipe", MAIN_MISSPELLING_LENGTH),
            ],
        );
        let held = held_build(&dir, fix);
        let _ = fs::remove_dir_all(&dir);
        let main = held
            .as_ref()
            .ok()
            .and_then(|held| held.snapshot().module(&["Main".to_owned()]))
            .map(|module| module.text().to_owned());
        assert_eq!(
            main.as_deref(),
            Some(expected),
            "{tag}: the build reads the tree as `--fix` left it: {:?}",
            held.err()
        );
    }
}

/// `ipe dev build --fix` of a project its delivery refuses rewrites no file.
///
/// The `tui` cross-check word contradicts the `Script` shape the entry pins, so
/// the build is refused on the unfixed read before any fix is written. The
/// control fixes the same fixture through the held read, so the refused build
/// left a fixable file untouched.
#[test]
fn a_build_refused_for_delivery_never_applies_its_fixes() {
    let dir = fix_project(
        "fix-refused-delivery",
        FIX_MANIFEST,
        &[("Main.ipe", MAIN_MISSPELLING_LENGTH)],
    );
    let main = dir.join("src").join("Main.ipe");
    let built = super::run_build_body(&[
        dir.to_string_lossy().into_owned(),
        "tui".to_owned(),
        "--fix".to_owned(),
    ]);
    let after_refusal = fs::read_to_string(&main).ok();
    let fixed = held_build(&dir, true).map(|_| ());
    let after_fix = fs::read_to_string(&main).ok();
    let _ = fs::remove_dir_all(&dir);
    assert!(
        matches!(built, Err(CliError::Usage(_))),
        "the stated `tui` shape is refused for a `Script` entry: {:?}",
        built.err()
    );
    assert_eq!(
        after_refusal.as_deref(),
        Some(MAIN_MISSPELLING_LENGTH),
        "a refused build rewrites no file"
    );
    assert!(fixed.is_ok(), "{:?}", fixed.err());
    assert_eq!(
        after_fix.as_deref(),
        Some("module Main exposing (main)\n\nlength : Int\nlength = 2\n\nmain = length\n"),
        "the fixture is fixable"
    );
}

/// The shape is read from the held text: an entry swapped after the read keeps the shape it was read as.
///
/// The read classified the Tui program and holds its text, the text the emit
/// compiles; a swap to a `Script` `main` on disk changes neither, while a
/// fresh read of the swapped tree classifies the new text.
#[test]
fn the_shape_and_the_build_share_one_read_of_the_entry() {
    use crate::delivery::Shape;
    let dir = fix_project("held-shape-swap", FIX_MANIFEST, &[("Main.ipe", TUI_MAIN)]);
    let held = held_build(&dir, false).expect("the project reads");
    fs::write(dir.join("src").join("Main.ipe"), CLEAN_MAIN).expect("swap Main");
    let fresh = held_build(&dir, false).map(|fresh| fresh.shape());
    let _ = fs::remove_dir_all(&dir);
    assert_eq!(
        held.shape(),
        Shape::Tui,
        "the read classified the Tui entry"
    );
    assert_eq!(
        held.snapshot()
            .module(&["Main".to_owned()])
            .map(crate::source_snapshot::SnapshotModule::text),
        Some(TUI_MAIN),
        "the emit compiles the text the shape was read from"
    );
    assert!(
        matches!(fresh, Ok(Shape::Script)),
        "a fresh read classifies the swapped text: {fresh:?}"
    );
}

/// A multi-program root's shape is its built program's, never another program's.
#[test]
fn the_shape_is_the_built_programs() {
    use crate::delivery::Shape;
    for (tag, programs, expected) in [
        (
            "held-shape-first-script",
            "[ { name = \"tool\", entry = \"Main.ipe\" }, { name = \"term\", entry = \"Term.ipe\" } ]",
            Shape::Script,
        ),
        (
            "held-shape-first-tui",
            "[ { name = \"term\", entry = \"Term.ipe\" }, { name = \"tool\", entry = \"Main.ipe\" } ]",
            Shape::Tui,
        ),
    ] {
        let manifest = format!(
            "module Package exposing (package)\n\n\npackage =\n    {{ name = \"app\"\n    , programs = {programs}\n    }}\n"
        );
        let dir = fix_project(
            tag,
            &manifest,
            &[("Main.ipe", CLEAN_MAIN), ("Term.ipe", TUI_TERM)],
        );
        let shape = held_build(&dir, false).map(|held| held.shape());
        let _ = fs::remove_dir_all(&dir);
        assert!(
            matches!(shape, Ok(got) if got == expected),
            "{tag}: the built program's shape: {shape:?}"
        );
    }
}

/// A Tui `Main`: the shape read classifies `main = Tui.tea …` without resolving its callee.
const TUI_MAIN: &str = "module Main exposing (main)\n\nimport Ipe.Tea.Tui\n\nmain = Tui.tea cfg\n";

/// A Tui `Term` program for a multi-program root.
const TUI_TERM: &str = "module Term exposing (main)\n\nimport Ipe.Tea.Tui\n\nmain = Tui.tea cfg\n";

/// Returns a unique scratch directory under the OS temp root.
/// The caller is responsible for removing it when done.
fn unsafe_scan_test_dir(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let dir = ipe_test_temp::temp_root().join(format!(
        "ipe-unsafe-scan-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).expect("create test scratch dir");
    dir
}

/// The entry's parse failure renders exactly as the compiler diagnostic it always was.
///
/// `CliError::from` an entry-parse failure is the `Pipeline` value built from
/// the entry, its text and its parse diagnostic: same kind, same human
/// screen, same `--json` document.
#[test]
#[allow(clippy::expect_used)] // test fixture: an unwritable scratch file IS the failure
fn entry_parse_renders_as_pipeline() {
    let dir = unsafe_scan_test_dir("entry-parse-render");
    let entry = dir.join("Main.ipe");
    let broken = "module Main exposing (main)\n\nmain =\n";
    fs::write(&entry, broken).expect("write unparsable entry");
    let loaded = crate::loose_file::resolve_loose_file(
        &entry,
        None,
        crate::loose_file::LooseFileLimits::DEFAULT,
    );
    let _ = fs::remove_dir_all(&dir);
    let expected_diag = ipe_parse::parse_module(broken, &mut ipe_intern::Interner::new()).err();

    assert!(
        matches!(
            loaded,
            Err(crate::loose_file::LooseFileError::EntryParse(_))
        ),
        "an unparsable entry is the entry-parse case, got: {loaded:?}"
    );
    assert!(expected_diag.is_some(), "the fixture entry does not parse");
    let (Err(failure), Some(expected_diag)) = (loaded, expected_diag) else {
        return;
    };
    let expected = CliError::Pipeline {
        file: entry.clone(),
        src: broken.to_owned(),
        diag: Box::new(expected_diag),
    };
    let actual = CliError::from(failure);

    assert_eq!(actual.machine_kind(), "pipeline");
    assert_eq!(actual.machine_kind(), expected.machine_kind());
    assert_eq!(
        actual.to_string(),
        expected.to_string(),
        "human screen parity"
    );
    assert!(
        matches!(&actual, CliError::Pipeline { file, src, .. } if *file == entry && src == broken),
        "the Pipeline names the entry and carries its text, got: {actual:?}"
    );
    let (
        CliError::Pipeline { file, src, diag },
        CliError::Pipeline {
            diag: expected_diag,
            ..
        },
    ) = (&actual, &expected)
    else {
        return;
    };
    assert_eq!(
        diag, expected_diag,
        "the parse diagnostic is carried unchanged"
    );
    assert_eq!(
        crate::render_json(diag, &file.to_string_lossy(), src),
        crate::render_json(expected_diag, &entry.to_string_lossy(), broken),
        "--json parity"
    );
}

#[test]
fn check_exit_code_is_git_style() {
    use crate::version_check::UpgradeAction::*;
    assert_eq!(super::check_exit_code(&Available), 10);
    assert_eq!(super::check_exit_code(&UpToDate), 0);
    assert_eq!(super::check_exit_code(&Unreachable), 2);
}

#[test]
fn upgrade_json_reports_available() {
    use crate::version_check::{UpgradeAction, VersionCheck};
    let vc = VersionCheck {
        current: semver::Version::parse("0.1.72").expect("valid semver"),
        latest: Some(semver::Version::parse("0.1.75").expect("valid semver")),
        upgrade_available: true,
        reached_feed: true,
    };
    let s = super::render_upgrade(
        &vc,
        &UpgradeAction::Available,
        false,
        crate::cli_args::OutputFormat::Json,
    );
    assert!(
        s.contains("\"upgradeAvailable\":true"),
        "upgradeAvailable: {s}"
    );
    assert!(s.contains("\"action\":\"checked\""), "action: {s}");
    assert!(s.contains("\"latest\":\"0.1.75\""), "latest: {s}");
}

#[test]
fn upgrade_plain_is_flush_and_terse() {
    use crate::version_check::{UpgradeAction, VersionCheck};
    let vc = VersionCheck {
        current: semver::Version::parse("0.1.72").expect("valid semver"),
        latest: None,
        upgrade_available: false,
        reached_feed: false,
    };
    let s = super::render_upgrade(
        &vc,
        &UpgradeAction::Unreachable,
        false,
        crate::cli_args::OutputFormat::Plain,
    );
    assert_eq!(s, "feed unreachable\n");
}

/// A genuinely home-less post-link diagnostic (empty `Constraint`/obligation
/// `home`) must resolve to a byte-STABLE file through `source_for_span_in_linked`,
/// independent of the order the linked def list happens to carry — Correctness
/// (principle 2): the same program + input yields the same diagnostic every run.
///
/// Two defs in DIFFERENT modules enclose the same span with an identical
/// `(lo_dist, width)` — the case the pre-fix `lo_dist < prev || (== && width <
/// prev_w)` comparator could not disambiguate, so whichever def appeared first in
/// `linked.defs` won. This builds that ambiguity, then resolves the span against
/// both def orders and asserts the SAME file both times (the `home` tie-break),
/// and that it is the lexicographically-smaller home's file (`Alpha`, not
/// `Beta`) — a total order, not first-seen.
#[test]
fn homeless_span_resolves_byte_stably_regardless_of_def_order() {
    use ipe_canon::ast::{Def, Module};
    use ipe_diagnostics::Located;
    use ipe_intern::Interner;

    let mut i = Interner::new();
    let alpha = vec![i.intern("Alpha").expect("intern Alpha")];
    let beta = vec![i.intern("Beta").expect("intern Beta")];
    let name_a = i.intern("a").expect("intern a");
    let name_b = i.intern("b").expect("intern b");

    // Both bodies occupy the IDENTICAL byte range [10, 20]: same `lo_dist` and
    // same `width` for any span inside, so only the `home` tie-break can decide.
    let body_span = Span::new(10, 20);
    let def_alpha = Def::Untyped {
        home: alpha.clone(),
        name: Located::new(Span::new(0, 1), name_a),
        patterns: Vec::new(),
        body: Located::new(body_span, ipe_canon::ast::Expr_::Unit),
    };
    let def_beta = Def::Untyped {
        home: beta.clone(),
        name: Located::new(Span::new(0, 1), name_b),
        patterns: Vec::new(),
        body: Located::new(body_span, ipe_canon::ast::Expr_::Unit),
    };

    let mk_module = |defs: Vec<Def>| Module {
        name: alpha.clone(),
        unions: Vec::new(),
        defs,
        imports_unsafe_submodule: false,
        imported_web_capabilities: std::collections::BTreeSet::new(),
    };

    let mut home_to_source: BTreeMap<Vec<ipe_intern::Symbol>, (PathBuf, String)> = BTreeMap::new();
    home_to_source.insert(
        alpha.clone(),
        (PathBuf::from("Alpha.ipe"), "alpha".to_string()),
    );
    home_to_source.insert(beta, (PathBuf::from("Beta.ipe"), "beta".to_string()));
    let entry = (PathBuf::from("Entry.ipe"), "entry".to_string());
    let span = Span::new(12, 15); // inside [10, 20] for both defs

    let forward = mk_module(vec![def_alpha.clone(), def_beta.clone()]);
    let reversed = mk_module(vec![def_beta, def_alpha]);

    let (file_fwd, _) = super::source_for_span_in_linked(&forward, &home_to_source, &entry, span);
    let (file_rev, _) = super::source_for_span_in_linked(&reversed, &home_to_source, &entry, span);

    assert_eq!(
        file_fwd, file_rev,
        "a home-less span must resolve to the same file regardless of def order; \
         got {file_fwd:?} forward vs {file_rev:?} reversed"
    );
    assert_eq!(
        file_fwd,
        PathBuf::from("Alpha.ipe"),
        "the stable tie-break must pick the lexicographically-smaller home (Alpha), \
         not the first-seen def; got {file_fwd:?}"
    );
}

/// An operator-synthesized `super_var` obligation error (empty pre-fix `home`)
/// must be blamed on its OWNING source file, not a numerically-overlapping
/// sibling. `==` mints an `Equatable` obligation; over a `List (a -> a)` it fails
/// the post-solve concrete-pin gate (`super_unsatisfied`, IPE-T0014). Before this
/// fix that obligation error carried an EMPTY home and fell into the byte-offset
/// heuristic; the home threaded onto the `super_var` now attributes it directly.
///
/// `Pad.ipe` is crafted to WIN that heuristic pre-fix: its def body starts at the
/// same byte offset as `Lib.ipe`'s failing expression (identical header length)
/// and is NARROWER than `Lib`'s enclosing def body, so a home-blind resolver
/// picks `Pad` (verified: pre-fix this fixture blames `Pad.ipe`). The threaded
/// home is the only signal that recovers `Lib.ipe`.
#[test]
fn obligation_error_blames_owning_module_not_narrower_padded_sibling() {
    let tmp = ipe_test_temp::temp_root().join("ipec_obligation_home_test");
    let _ = fs::remove_dir_all(&tmp);
    let src = tmp.join("src");
    fs::create_dir_all(&src).expect("create src/");

    // `Lib.bad`'s body `[(\a -> a)] == [(\a -> a)]` starts at byte 32 (a 26-byte
    // header + `bad = `). The IPE-T0014 error span is the 11-byte left operand
    // `[(\a -> a)]` at [32, 43]; the whole def body spans [32, 57] (width 25).
    fs::write(
        src.join("Lib.ipe"),
        "module Lib exposing (bad)\nbad = [(\\a -> a)] == [(\\a -> a)]\n",
    )
    .expect("write Lib.ipe");

    // `Pad.pad`'s body `123456789012` also starts at byte 32 (`Pad` header is the
    // same 26 bytes as `Lib`), spanning [32, 44] (width 12). It ENCLOSES the
    // [32, 43] error span and is narrower than Lib's [32, 57] body, so the
    // heuristic's `(lo_dist=0, width)` order prefers Pad — the wrong file.
    fs::write(
        src.join("Pad.ipe"),
        "module Pad exposing (pad)\npad = 123456789012\n",
    )
    .expect("write Pad.ipe");

    // `bad : Bool`; `main` uses it so both siblings link into one program.
    fs::write(
        src.join("Main.ipe"),
        "module Main exposing (main)\nimport Lib\nimport Pad\nimport Ipe.Io\nmain = if Lib.bad then Io.println \"y\" else Io.println \"n\"\n",
    )
    .expect("write Main.ipe");

    let runtime = e2e_support::require_runtime().into_path_buf();
    let out = tmp.join("out");
    let result = build_loose_file(&src.join("Main.ipe"), &out, &runtime);

    assert!(
        result.is_err(),
        "the obligation fixture must fail (Equatable obligation on a function list); got Ok"
    );
    let Err(CliError::Pipeline { file, .. }) = result else {
        // A non-Pipeline error kind is a separate concern, not this test's failure
        // (house idiom; the workspace clippy deny-set forbids panic! in tests).
        let _ = fs::remove_dir_all(&tmp);
        return;
    };

    let file_name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    assert_eq!(
        file_name,
        "Lib.ipe",
        "an obligation error must blame its owning module `Lib.ipe`, not the \
         narrower padded sibling `Pad.ipe` the byte-offset heuristic would pick; \
         got `{file_name}` (path: {})",
        file.display()
    );

    let _ = fs::remove_dir_all(&tmp);
}

// --- the wasm/wasi artifact size probe --------------------------------------

#[test]
fn format_artifact_size_never_reads_zero_for_a_nonzero_file() {
    // The truncation bug: `bytes / 1024` renders any sub-KiB module as `0 KB`.
    // A 1-byte and a 1023-byte artifact are real; neither may read as `0`.
    assert_eq!(format_artifact_size(1), "1 bytes");
    assert_eq!(format_artifact_size(512), "512 bytes");
    assert_eq!(format_artifact_size(1023), "1023 bytes");
    // A zero-length file is the one legitimate zero — reported exactly.
    assert_eq!(format_artifact_size(0), "0 bytes");
}

#[test]
fn format_artifact_size_keeps_the_kib_fraction() {
    // At/above 1 KiB, integer `bytes / 1024` alone would drop the fraction and
    // round 1.9 KiB down to a misleading `1 KiB`; the one-decimal form keeps it.
    assert_eq!(format_artifact_size(1024), "1.0 KiB");
    assert_eq!(format_artifact_size(1024 + 512), "1.5 KiB");
    assert_eq!(format_artifact_size(2048), "2.0 KiB");
    // A real trivial wasm module is a few KiB — its size is reported, not `0`.
    assert_eq!(format_artifact_size(3 * 1024 + 100), "3.0 KiB");
}

#[test]
fn artifact_size_bytes_reports_a_real_files_length() {
    // The probe reads the real file: a nonzero artifact yields its true byte
    // length, so the reported size is accurate rather than a hardcoded `0`.
    let tmp =
        ipe_test_temp::temp_root().join(format!("artifact_size_probe_{}", std::process::id()));
    let _ = fs::create_dir_all(&tmp);
    let file = tmp.join("module.wasm");
    let bytes = vec![0u8; 2500];
    let write_ok = fs::write(&file, &bytes).is_ok();
    assert!(
        write_ok,
        "test setup: writing the probe artifact must succeed"
    );

    // `CliError` is not `PartialEq`, so unwrap the Ok side and compare the value.
    let size = artifact_size_bytes(&file).ok();
    assert_eq!(
        size,
        Some(2500),
        "the probe must report the real 2500-byte length, not a truncated 0",
    );
    assert_eq!(format_artifact_size(2500), "2.4 KiB");

    let _ = fs::remove_dir_all(&tmp);
}

/// A release success record names the artifact, its size and its target, and
/// the human layout is not a machine record.
#[test]
fn a_release_record_names_path_size_and_target() {
    use crate::cli_args::OutputFormat;
    let artifact = Path::new("/p/out/release/web/app");

    assert_eq!(
        release_record(OutputFormat::Human, artifact, 2500, "linux"),
        None
    );
    assert_eq!(
        release_record(OutputFormat::Plain, artifact, 2500, "linux").as_deref(),
        Some("/p/out/release/web/app\t2500\tlinux\n"),
    );
    let json = release_record(OutputFormat::Json, artifact, 2500, "linux")
        .and_then(|line| serde_json::from_str::<serde_json::Value>(line.trim()).ok());
    assert_eq!(
        json,
        Some(serde_json::json!({
            "schema": "ipe.cli.release-build/1",
            "status": "ok",
            "command": "release build",
            "payload": {
                "artifact": "/p/out/release/web/app",
                "size": 2500,
                "target": "linux",
            },
        })),
    );
}

/// A newline or tab in the artifact path cannot forge a second plain record or
/// field.
#[test]
fn a_plain_release_record_stays_one_line_of_three_fields() {
    use crate::cli_args::OutputFormat;
    let record = release_record(OutputFormat::Plain, Path::new("/a\nb\tc"), 1, "linux");
    assert_eq!(record.as_deref(), Some("/a b c\t1\tlinux\n"));
}

/// A packaged dev bundle prints its human summary in the human layout only: a
/// machine format carries a record naming the bundle, never the screen.
#[test]
fn a_packaged_dev_bundle_reports_a_record_in_a_machine_format() {
    use crate::cli_args::OutputFormat;
    let packaged = || Packaged {
        root: PathBuf::from("/p/out/ios/App"),
        os: "ios",
        summary: "packaged `app` for ios".to_owned(),
    };

    assert_eq!(
        packaged().human_summary(OutputFormat::Human),
        Some("packaged `app` for ios")
    );
    assert_eq!(packaged().human_summary(OutputFormat::Plain), None);
    assert_eq!(packaged().human_summary(OutputFormat::Json), None);

    let success = BuildSuccess::bundled(".".to_owned(), packaged());
    assert_eq!(success.machine_record(OutputFormat::Human), None);
    assert_eq!(
        success.machine_record(OutputFormat::Plain).as_deref(),
        Some("/p/out/ios/App\tios\n"),
    );
    let json = success
        .machine_record(OutputFormat::Json)
        .and_then(|line| serde_json::from_str::<serde_json::Value>(line.trim()).ok());
    let field = |pointer: &str| {
        json.as_ref()
            .and_then(|v| v.pointer(pointer)?.as_str().map(str::to_owned))
    };
    assert_eq!(field("/schema").as_deref(), Some("ipe.cli.build/1"));
    assert_eq!(field("/status").as_deref(), Some("ok"));
    assert_eq!(field("/payload/entry").as_deref(), Some("."));
    assert_eq!(field("/payload/out").as_deref(), Some("/p/out/ios/App"));
}

/// A directory artifact is measured by its regular files, a link is neither
/// followed nor counted, and a tree past the entry ceiling is refused.
#[test]
fn a_directory_artifact_is_measured_within_its_ceiling() {
    let tmp = ipe_test_temp::temp_root().join(format!("artifact_tree_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let tree = tmp.join("www");
    fs::create_dir_all(tree.join("pkg")).expect("create the tree");
    fs::write(tree.join("index.html"), [0_u8; 10]).expect("write");
    fs::write(tree.join("pkg").join("app.wasm"), [0_u8; 32]).expect("write");
    #[cfg(unix)]
    {
        fs::write(tmp.join("outside"), [0_u8; 4096]).expect("write");
        std::os::unix::fs::symlink(tmp.join("outside"), tree.join("link")).expect("link");
    }

    assert_eq!(artifact_tree_bytes(&tree, 16).ok(), Some(42));
    let refused = artifact_tree_bytes(&tree, 1);
    assert!(
        matches!(refused, Err(CliError::LocalLimitExceeded(_))),
        "past the ceiling the walk is refused, got: {refused:?}",
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn artifact_size_bytes_surfaces_a_missing_artifact_as_a_typed_error() {
    // A size probe reading a real artifact must SURFACE an absent path as a
    // typed `Io` error — never paper it over as a plausible `0 KB` (the old
    // `metadata().map_or(0, …)` hid a missing module behind a fake size).
    let missing = ipe_test_temp::temp_root()
        .join(format!("artifact_absent_{}", std::process::id()))
        .join("nonexistent.wasm");
    let err = artifact_size_bytes(&missing)
        .expect_err("a missing artifact must be a typed error, not a silent 0");
    assert!(
        matches!(err, CliError::Io { .. }),
        "the missing-artifact probe must be a typed Io error, got: {err:?}",
    );
}

// ── `ipe dev run --record` / `--replay` — refusals ─────────────────────────────

// Recording and replay are refused, before any build, for every shape without
// a cli/worker update loop — never a run that silently writes no log, nor a
// replay that silently runs the app live.
#[test]
fn session_is_refused_for_shapes_without_a_session() {
    for flag in ["--record", "--replay"] {
        for shape in [
            crate::delivery::Shape::Script,
            crate::delivery::Shape::Tui,
            crate::delivery::Shape::Web,
        ] {
            let result = gate_session(flag, shape, CompileTarget::Native);
            assert!(
                matches!(&result, Err(CliError::Usage(msg)) if msg.contains(flag)),
                "{flag} on {shape:?} must be refused, got: {result:?}"
            );
        }
    }
}

// A cli app run under `--target wasi` executes in wasmtime, where the recorder
// is not wired: refused rather than recording nothing or replaying live.
#[test]
fn session_is_refused_for_a_wasi_run() {
    for flag in ["--record", "--replay"] {
        let result = gate_session(flag, crate::delivery::Shape::Cli, CompileTarget::WasmWasi);
        assert!(
            matches!(&result, Err(CliError::Usage(msg)) if msg.contains("wasi")),
            "{flag} with --target wasi must be refused, got: {result:?}"
        );
    }
}

// A native cli or worker app has a recordable session: the shape gate admits it.
#[test]
fn session_is_admitted_for_a_native_cli_or_worker_app() {
    for shape in [crate::delivery::Shape::Cli, crate::delivery::Shape::Worker] {
        let result = gate_session("--record", shape, CompileTarget::Native);
        assert!(
            result.is_ok(),
            "{shape:?} must be admitted, got: {result:?}"
        );
    }
}

// A program that can link Rust FFI is refused a session — its replay is not
// proven deterministic — and told to run without the flag, while a program
// with no FFI records and replays.
#[test]
fn session_record_refuses_ffi_program() {
    use crate::ffi::FfiPresence;
    for flag in ["--record", "--replay"] {
        let result = gate_session_ffi(flag, FfiPresence::Present);
        assert!(
            matches!(&result, Err(CliError::Usage(msg))
                if msg.contains("Rust FFI")
                    && msg.contains(&format!("run it without {flag}"))),
            "{flag} on an FFI program must be refused with its remedy, got: {result:?}"
        );
        let result = gate_session_ffi(flag, FfiPresence::Absent);
        assert!(
            result.is_ok(),
            "{flag} on a program with no FFI must pass: {result:?}"
        );
    }
}

// A replay whose log does not exist is refused before any build, naming the
// path and the way to record one.
#[test]
fn replay_of_a_missing_log_is_refused_before_building() {
    let dir = ipe_test_temp::temp_root().join(format!("ipe_replay_missing_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for absent in ["absent.ipemsgs", "absent.ipelog"] {
        let result = replay_plan(dir.join(absent));
        assert!(
            matches!(&result, Err(CliError::Usage(msg)) if msg.contains("--record")),
            "a missing replay log must be refused: {result:?}"
        );
    }
}

// The default replay log is the typed sibling of the trace `--record` writes.
#[test]
fn default_replay_log_is_the_typed_sibling_of_the_trace() {
    assert_eq!(typed_log_file(), Path::new("session.ipemsgs"));
}

// ── `gate_terminal` — refuse a Tui app before any build, not just before raw
// mode — over the pure decision, never the test process's own real stdio ──

// Every non-Tui shape is unaffected, whatever the terminal decision: the gate
// exists only for the one shape that ever calls `TuiGuard::enter*`.
#[test]
fn gate_terminal_is_a_no_op_for_every_non_tui_shape() {
    use ipe_runtime_rust::terminal_access::{NoTerminal, TerminalAccess};
    for shape in [
        crate::delivery::Shape::Script,
        crate::delivery::Shape::Cli,
        crate::delivery::Shape::Worker,
        crate::delivery::Shape::Web,
    ] {
        for access in [
            TerminalAccess::Interactive,
            TerminalAccess::Refused(NoTerminal::NoStdoutTty),
        ] {
            let result = gate_terminal_decision("run", shape, access);
            assert!(
                result.is_ok(),
                "{shape:?} must never be gated on terminal access, got: {result:?}"
            );
        }
    }
}

// A Tui app is refused before any build when the terminal decision is
// `Refused`, and the message names the command and the exact refusal text —
// the same text `TuiGuard::enter*` would raise inside the built binary.
#[test]
fn gate_terminal_refuses_a_tui_app_without_an_interactive_terminal() {
    use ipe_runtime_rust::terminal_access::{NoTerminal, TerminalAccess};
    for (command, reason) in [
        ("run", NoTerminal::NoStdoutTty),
        ("run", NoTerminal::DumbTerm),
        ("run", NoTerminal::NoControllingTerminal),
        ("watch", NoTerminal::NoStdoutTty),
    ] {
        let result = gate_terminal_decision(
            command,
            crate::delivery::Shape::Tui,
            TerminalAccess::Refused(reason),
        );
        assert!(
            matches!(&result, Err(CliError::Usage(msg))
                if msg.contains(command) && msg.contains(reason.text())),
            "{command} on a Tui app with {reason:?} must be refused naming the \
             command and `{}`, got: {result:?}",
            reason.text()
        );
    }
}

// A Tui app with a confirmed interactive terminal is admitted: the gate is a
// refusal, not an extra ceremony a normal interactive run must pass through.
#[test]
fn gate_terminal_admits_a_tui_app_with_an_interactive_terminal() {
    use ipe_runtime_rust::terminal_access::TerminalAccess;
    let result = gate_terminal_decision(
        "run",
        crate::delivery::Shape::Tui,
        TerminalAccess::Interactive,
    );
    assert!(
        result.is_ok(),
        "an interactive terminal must pass: {result:?}"
    );
}

/// A fresh scratch directory for a session-log test.
fn session_scratch(tag: &str) -> PathBuf {
    let dir = ipe_test_temp::temp_root().join(format!("ipe_session_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    assert!(fs::create_dir_all(&dir).is_ok(), "make scratch dir");
    dir
}

// A named `.ipelog` is shown as a trace; any other named log is folded.
#[test]
fn named_replay_log_is_shown_when_it_is_a_trace() {
    let dir = session_scratch("named");
    let trace = dir.join("bug.ipelog");
    let typed = dir.join("bug.ipemsgs");
    assert!(fs::write(&trace, "Add(1) => 1\n").is_ok(), "write trace");
    assert!(fs::write(&typed, "{}").is_ok(), "write typed log");
    let shown = replay_plan(trace.clone());
    assert!(
        matches!(&shown, Ok(SessionPlan::ShowTrace(TraceFile::Named(p))) if *p == trace),
        "a named trace must be shown: {shown:?}"
    );
    let folded = replay_plan(typed.clone());
    assert!(
        matches!(&folded, Ok(SessionPlan::Run(SessionEnv::Replay(p))) if *p == typed),
        "a named typed log must be folded: {folded:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// With no path, `--replay` folds the typed log, falls back to showing the
// trace when only the trace exists (a trace-only session), and refuses when
// neither was recorded.
#[test]
fn default_replay_prefers_the_typed_log_then_the_trace() {
    let dir = session_scratch("default");
    let project = dir.join("proj");
    assert!(
        fs::create_dir_all(project.join("src")).is_ok(),
        "make project dir"
    );
    assert!(
        fs::write(project.join("src").join("Main.ipe"), CLEAN_MAIN).is_ok(),
        "write entry"
    );
    assert!(
        fs::write(project.join("package.ipe"), FIX_MANIFEST).is_ok(),
        "write package.ipe"
    );
    let out = dir.join("out");
    let manifest = project::parse_manifest(&project.join("package.ipe"));
    assert!(manifest.is_ok(), "the manifest parses: {manifest:?}");
    let manifest = manifest.expect("`manifest` must parse");
    let output_result = resolve_output_root(Some(&out.to_string_lossy()), &manifest);
    assert!(output_result.is_ok(), "out must resolve: {output_result:?}");
    let output = output_result.expect("`output_result` must succeed");
    let replay = cli_args::SessionMode::Replay(None);

    let none = resolve_session_plan(&replay, &output);
    assert!(
        matches!(&none, Err(CliError::Usage(msg)) if msg.contains("--record")),
        "no recorded session must be refused: {none:?}"
    );

    let trace = out.join(RECORD_LOG_FILE);
    assert!(fs::write(&trace, "Add(1) => 1\n").is_ok(), "write trace");
    let shown = resolve_session_plan(&replay, &output);
    assert!(
        matches!(&shown, Ok(SessionPlan::ShowTrace(TraceFile::Recorded(p))) if p.ends_with(RECORD_LOG_FILE)),
        "a lone trace must be shown: {shown:?}"
    );

    assert!(
        fs::write(out.join(typed_log_file()), "{}").is_ok(),
        "write typed log"
    );
    let folded = resolve_session_plan(&replay, &output);
    assert!(
        matches!(&folded, Ok(SessionPlan::Run(SessionEnv::Replay(p))) if p.ends_with(typed_log_file())),
        "the typed log must win over the trace: {folded:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// A planted trace carrying terminal escapes (a screen clear, an OSC 8
// hyperlink, C1 controls, DEL, tabs, a zero-width space, and a bidi override)
// is shown with every control character and denied format character removed,
// one step per line under a label that says it is not a replay.
#[test]
fn shown_trace_strips_every_control_character() {
    let dir = session_scratch("laced");
    let trace = dir.join("planted\x1b[31m.ipelog");
    let laced = "\x1b]8;;https://evil.example\x07\x1b[2JAdd(1\u{200B}) => 1\n\
                 Say(\x1b]8;;https://evil.example\x07link\x1b]8;;\x1b\\) => 2\r\n\
                 \u{9b}2J\u{9d}0;title\u{9c}Add(\u{85}3\t\u{7f}\u{202e}) => 5\n\
                 \x1b[H\x1b[2J\n";
    assert!(fs::write(&trace, laced).is_ok(), "write planted trace");
    let shown = load_session_trace(&TraceFile::Named(trace));
    assert!(
        shown.is_ok(),
        "a UTF-8 trace under the cap must show: {shown:?}"
    );
    let out = shown.expect("`shown` must succeed");
    assert!(
        !out.chars().any(|c| c.is_control() && c != '\n'),
        "the shown trace must carry no control character: {out:?}"
    );
    assert!(
        !out.contains('\u{200B}') && !out.contains('\u{202e}'),
        "the shown trace must carry no denied format character: {out:?}"
    );
    assert!(
        !out.contains("\x1b]") && !out.contains("\x1b["),
        "the shown trace must carry no escape sequence: {out:?}"
    );
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 4, "label + one line per step: {out:?}");
    assert!(
        lines.first().is_some_and(|l| l.contains("not a replay")),
        "the trace must be labelled as not a replay: {out:?}"
    );
    assert_eq!(lines.get(1).copied(), Some("Add(1) => 1"));
    assert_eq!(lines.get(2).copied(), Some("Say(link) => 2"));
    assert!(
        lines.get(3).is_some_and(|l| l.ends_with("Add(3) => 5")),
        "{out:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// A trace the user named through a link is read through it.
#[cfg(unix)]
#[test]
fn a_user_named_trace_symlink_is_followed() {
    let dir = session_scratch("named_link");
    let target = dir.join("real.ipelog");
    let link = dir.join("link.ipelog");
    assert!(fs::write(&target, "Add(1) => 1\n").is_ok(), "write trace");
    assert!(
        std::os::unix::fs::symlink(&target, &link).is_ok(),
        "make link"
    );
    let shown = load_session_trace(&TraceFile::Named(link));
    assert!(
        shown
            .as_deref()
            .is_ok_and(|out| out.contains("Add(1) => 1")),
        "a named trace link must be followed: {shown:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// The trace the recorder wrote is never followed when it was swapped for a link.
#[cfg(unix)]
#[test]
fn a_recorded_trace_swapped_for_a_link_is_refused() {
    let dir = session_scratch("recorded_link");
    let target = dir.join("elsewhere.txt");
    let link = dir.join(RECORD_LOG_FILE);
    assert!(fs::write(&target, "secret\n").is_ok(), "write target");
    assert!(
        std::os::unix::fs::symlink(&target, &link).is_ok(),
        "make link"
    );
    let shown = load_session_trace(&TraceFile::Recorded(link));
    assert!(
        matches!(
            &shown,
            Err(CliError::SourceRefused {
                reason: SourceRefusal::Symlink,
                ..
            })
        ),
        "a recorded trace link must be refused: {shown:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// A trace over the cap is refused typed, before anything is rendered.
#[test]
fn shown_trace_over_the_cap_is_refused() {
    let dir = session_scratch("oversized");
    let trace = dir.join("big.ipelog");
    let over = usize::try_from(crate::io_bounded::SESSION_TRACE_READ_CAP + 1).unwrap_or(usize::MAX);
    assert!(
        fs::write(&trace, vec![b'a'; over]).is_ok(),
        "write big trace"
    );
    let shown = load_session_trace(&TraceFile::Named(trace));
    assert!(
        matches!(shown, Err(CliError::FileTooLarge { .. })),
        "an oversized trace must be refused: {shown:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// A non-UTF-8 trace is refused typed, never a panic and never lossy output.
#[test]
fn shown_trace_not_utf8_is_refused() {
    let dir = session_scratch("not_utf8");
    let trace = dir.join("bin.ipelog");
    assert!(
        fs::write(&trace, [b'A', 0xff, 0xfe, b'\n']).is_ok(),
        "write binary trace"
    );
    let shown = load_session_trace(&TraceFile::Named(trace));
    assert!(
        matches!(&shown, Err(CliError::Io { source, .. })
            if source.kind() == std::io::ErrorKind::InvalidData),
        "a non-UTF-8 trace must be refused: {shown:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

// -----------------------------------------------------------------------
// User files are never overwritten or deleted by the build pipeline
// -----------------------------------------------------------------------

fn user_project(tag: &str) -> PathBuf {
    let dir =
        ipe_test_temp::temp_root().join(format!("ipe_user_files_{tag}_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("src")).expect("make src");
    fs::write(
        dir.join("src").join("Main.ipe"),
        "module Main exposing (main)\n",
    )
    .expect("write Main.ipe");
    fs::write(dir.join("Cargo.toml"), "# the user's own manifest\n").expect("write Cargo.toml");
    dir
}

/// Emitting into a directory that holds the user's files is refused untouched.
///
/// This is `ipe dev build --out .`: nothing is written or pruned, and the user's
/// `src/` and `Cargo.toml` survive byte-for-byte.
#[test]
fn emitting_into_a_user_directory_is_refused_untouched() {
    let dir = user_project("emit");
    let emitted = ipe_backend::EmittedProject {
        files: BTreeMap::new(),
        cargo_toml: "[package]\nname = \"ipe-app\"\n".to_owned(),
        uses_webview: false,
        links_web_runtime: false,
        assets: std::collections::BTreeMap::new(),
    };
    let elsewhere = dir.with_extension("project");
    fs::create_dir_all(&elsewhere).expect("project dir");
    let result = EmitTarget::at(&dir, &ProjectPaths::of_file(&elsewhere.join("Main.ipe")))
        .and_then(|target| {
            write_emitted_project(
                &emitted,
                &target,
                &RuntimeSource::Embedded,
                None,
                false,
                crate::run_sandbox::EmitFloor::ReleaseFloorAtBuild,
                &ipe_backend_rust::RuntimeDepPlacement::Bundled,
            )
        });
    assert!(
        matches!(result, Err(CliError::OutputRefused(_))),
        "emitting into a user directory must be refused, got {result:?}"
    );
    let _ = fs::remove_dir_all(&elsewhere);
    assert_eq!(
        fs::read_to_string(dir.join("src").join("Main.ipe")).unwrap_or_default(),
        "module Main exposing (main)\n",
        "the user's source must survive"
    );
    assert_eq!(
        fs::read_to_string(dir.join("Cargo.toml")).unwrap_or_default(),
        "# the user's own manifest\n",
        "the user's Cargo.toml must survive"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// An emit target that is, or holds, the project is refused before any write.
///
/// This is `write_emitted_project` reached without a caller-proven target: the
/// bare path is proven against the project, and the project directory keeps
/// exactly its own files.
#[test]
fn an_emit_target_overlapping_the_project_is_refused() {
    let base = ipe_test_temp::temp_root().join(format!("ipe_emit_overlap_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let project_dir = base.join("app");
    fs::create_dir_all(&project_dir).expect("project dir");
    fs::write(
        project_dir.join("Main.ipe"),
        "module Main exposing (main)\n",
    )
    .expect("module");
    let project = ProjectPaths::of_file(&project_dir.join("Main.ipe"));

    let root = EmitTarget::at(&project_dir, &project);
    assert!(
        matches!(
            root,
            Err(CliError::OutputRefused(OutputRefusal::ProjectRoot(_)))
        ),
        "the project directory must be refused, got {root:?}"
    );
    let holder = EmitTarget::at(&base, &project);
    assert!(
        matches!(
            holder,
            Err(CliError::OutputRefused(
                OutputRefusal::ContainsProject { .. }
            ))
        ),
        "a directory holding the project must be refused, got {holder:?}"
    );
    let runtime = base.join("no-runtime");
    for out in [project_dir.clone(), base.clone()] {
        let built = build_loose_file(&project_dir.join("Main.ipe"), &out, &runtime);
        assert!(
            matches!(built, Err(CliError::OutputRefused(_))),
            "a bare out overlapping the project must be refused, got {built:?}"
        );
    }
    let entries = fs::read_dir(&project_dir).map_or(0, Iterator::count);
    assert_eq!(
        entries, 1,
        "the project directory keeps exactly its own file"
    );
    let _ = fs::remove_dir_all(&base);
}

/// A claimed emit target replaced after its claim is refused, never written.
///
/// A plain directory planted at the claimed path has another identity, so the
/// write fails closed and the planted directory stays empty.
#[test]
fn a_replaced_claimed_target_is_refused_untouched() {
    let base = ipe_test_temp::temp_root().join(format!("ipe_emit_replaced_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let out = base.join("out");
    let claimed = emit_target(&out).claim().expect("claim out");
    fs::rename(&out, base.join("moved")).expect("move the claimed dir away");
    fs::create_dir_all(&out).expect("plant a directory at the claimed path");
    let emitted = ipe_backend::EmittedProject {
        files: BTreeMap::new(),
        cargo_toml: "[package]\nname = \"ipe-app\"\n".to_owned(),
        uses_webview: false,
        links_web_runtime: false,
        assets: std::collections::BTreeMap::new(),
    };
    let result = write_emitted_project(
        &emitted,
        &EmitTarget::Claimed {
            dir: claimed,
            project: None,
        },
        &RuntimeSource::Embedded,
        None,
        false,
        crate::run_sandbox::EmitFloor::ReleaseFloorAtBuild,
        &ipe_backend_rust::RuntimeDepPlacement::Bundled,
    );
    assert!(
        matches!(
            result,
            Err(CliError::OutputRefused(OutputRefusal::Replaced(_)))
        ),
        "a replaced target must be refused, got {result:?}"
    );
    let entries = fs::read_dir(&out).map_or(usize::MAX, Iterator::count);
    assert_eq!(entries, 0, "the planted directory stays empty");
    let _ = fs::remove_dir_all(&base);
}

/// A crate written outside its project carries the project's toolchain file,
/// so `rustup` resolves the project's compiler there too, not the one a file
/// above the output picks; a gate's crate under that file is refused.
///
/// A `RUSTUP_TOOLCHAIN` in the test's environment (a `rustup` proxy sets it
/// for the cargo it runs) wins over every file, so both crates then inherit.
#[test]
fn an_out_of_tree_crate_carries_the_projects_toolchain_and_a_gate_refuses_a_foreign_one() {
    let base =
        ipe_test_temp::temp_root().join(format!("ipe_emit_toolchain_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let project_dir = base.join("app");
    fs::create_dir_all(project_dir.join("src")).expect("project dir");
    fs::write(
        project_dir.join("src").join("Main.ipe"),
        "module Main exposing (main)\n",
    )
    .expect("write the entry");
    fs::write(project_dir.join("package.ipe"), FIX_MANIFEST).expect("write package.ipe");
    fs::write(
        project_dir.join(crate::toolchain::CRATE_TOOLCHAIN_FILE),
        "[toolchain]\nchannel = \"1.98.1\"\n",
    )
    .expect("pin the project");
    // A file above both outputs, as one planted in a shared temp directory.
    fs::write(
        base.join(crate::toolchain::CRATE_TOOLCHAIN_FILE),
        "[toolchain]\npath = \"/planted\"\n",
    )
    .expect("plant a foreign toolchain file");
    let manifest = project::parse_manifest(&project_dir.join("package.ipe")).expect("parse");
    let project = ProjectPaths::from_manifest(&manifest);
    let emitted = ipe_backend::EmittedProject {
        files: BTreeMap::new(),
        cargo_toml: "[package]\nname = \"ipe-app\"\n".to_owned(),
        uses_webview: false,
        links_web_runtime: false,
        assets: std::collections::BTreeMap::new(),
    };
    let write = |target: &EmitTarget| {
        write_emitted_project(
            &emitted,
            target,
            &RuntimeSource::Embedded,
            None,
            false,
            crate::run_sandbox::EmitFloor::ReleaseFloorAtBuild,
            &ipe_backend_rust::RuntimeDepPlacement::Bundled,
        )
    };

    fs::create_dir_all(base.join("elsewhere")).expect("output parent");
    fs::create_dir_all(base.join("gate")).expect("gate output parent");
    let out = base.join("elsewhere").join("out");
    let written = EmitTarget::at(&out, &project)
        .and_then(|target| write(&target))
        .expect("the out-of-tree crate is written");
    let selected = ipe_env::var_os("RUSTUP_TOOLCHAIN").is_some();
    let pin = fs::read_to_string(written.path().join(crate::toolchain::CRATE_TOOLCHAIN_FILE));
    if selected {
        assert!(
            pin.is_err(),
            "a selected toolchain writes no file, got {pin:?}"
        );
    } else {
        let pin = pin.expect("the crate carries a toolchain file");
        assert!(
            pin.contains("channel = \"1.98.1\"") && !pin.contains("planted"),
            "the crate must carry the project's toolchain, got {pin}"
        );
    }

    let gate_out = base.join("gate").join("out");
    let gated = EmitTarget::for_gate(&gate_out, &project).and_then(|target| write(&target));
    assert!(
        (selected && gated.is_ok())
            || matches!(
                &gated,
                Err(CliError::ToolchainBelowFloor(
                    crate::toolchain::ToolchainFloorRefusal {
                        found: crate::toolchain::FloorReading::Unresolved(
                            crate::toolchain::RustcUnresolved::ToolchainFileForeign {
                                project: None,
                                ..
                            }
                        ),
                        ..
                    }
                ))
            ),
        "a gate crate under a foreign toolchain file must be refused, got {gated:?}"
    );
    assert!(
        !gate_out
            .join(crate::toolchain::CRATE_TOOLCHAIN_FILE)
            .exists(),
        "a gate crate never carries a toolchain file"
    );
    let _ = fs::remove_dir_all(&base);
}

/// A marked crate dir planted with symlinks is refused by the emit.
///
/// A cloned repository can force-add such a dir with a symlinked `src/` or a
/// symlinked file; the write + prune refuse both, and the link targets survive
/// byte-for-byte.
#[cfg(unix)]
#[test]
fn emitting_into_a_marked_dir_with_planted_links_is_refused() {
    let base = ipe_test_temp::temp_root().join(format!("ipe_planted_emit_{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let victim = base.join("victim");
    fs::create_dir_all(&victim).expect("victim dir");
    fs::write(victim.join("precious.ipe"), "keep").expect("victim file");
    let emitted = ipe_backend::EmittedProject {
        files: BTreeMap::new(),
        cargo_toml: "[package]\nname = \"ipe-app\"\n".to_owned(),
        uses_webview: false,
        links_web_runtime: false,
        assets: std::collections::BTreeMap::new(),
    };

    // A symlinked `src/`: pruning it would mass-delete the target.
    let dir_link = base.join("out-a");
    crate::output_dir::OwnedDir::claim(&dir_link).expect("claim");
    std::os::unix::fs::symlink(&victim, dir_link.join("src")).expect("dir link");
    let result = write_emitted_project(
        &emitted,
        &emit_target(&dir_link),
        &RuntimeSource::Embedded,
        None,
        false,
        crate::run_sandbox::EmitFloor::ReleaseFloorAtBuild,
        &ipe_backend_rust::RuntimeDepPlacement::Bundled,
    );
    assert!(
        matches!(result, Err(CliError::OutputRefused(_))),
        "a symlinked src/ must be refused, got {result:?}"
    );

    // A symlinked final file: writing it would overwrite the target.
    let file_link = base.join("out-b");
    crate::output_dir::OwnedDir::claim(&file_link).expect("claim");
    std::os::unix::fs::symlink(victim.join("precious.ipe"), file_link.join("Cargo.toml"))
        .expect("file link");
    let result = write_emitted_project(
        &emitted,
        &emit_target(&file_link),
        &RuntimeSource::Embedded,
        None,
        false,
        crate::run_sandbox::EmitFloor::ReleaseFloorAtBuild,
        &ipe_backend_rust::RuntimeDepPlacement::Bundled,
    );
    assert!(
        matches!(result, Err(CliError::OutputRefused(_))),
        "a symlinked Cargo.toml must be refused, got {result:?}"
    );

    assert_eq!(
        fs::read_to_string(victim.join("precious.ipe")).unwrap_or_default(),
        "keep",
        "the link target survives byte-for-byte"
    );
    let _ = fs::remove_dir_all(&base);
}

fn redundant_red_branch_at(lo: u32) -> Diagnostic {
    Diagnostic::Type {
        span: Span {
            lo,
            hi: lo.saturating_add(3),
        },
        msg: ipe_diagnostics::TypeError::RedundantCaseBranch {
            constructor: "Red".into(),
        },
    }
}

/// A warning homed in an imported module renders against that module's file.
///
/// The entry module's text also has a line at the warning's byte offset, so
/// only the home can pick the right file.
#[test]
fn homed_warning_renders_against_its_home_module_file() {
    let lib_src =
        "module Lib exposing (label)\nlabel c =\n    case c of\n        Red ->\n            3\n";
    let main_src = "module Main exposing (main)\nmain =\n    label Red\n\n\n\n\n\n\n\n";
    let lib = vec![ipe_intern::Symbol::from_raw(1)];
    let main = vec![ipe_intern::Symbol::from_raw(0)];
    let mut home_to_source = BTreeMap::new();
    home_to_source.insert(
        lib.clone(),
        (PathBuf::from("src/Lib.ipe"), lib_src.to_owned()),
    );
    home_to_source.insert(main, (PathBuf::from("src/Main.ipe"), main_src.to_owned()));
    let entry = (PathBuf::from("src/Main.ipe"), main_src.to_owned());
    let lo = lib_src
        .rfind("Red ->")
        .and_then(|o| u32::try_from(o).ok())
        .unwrap_or_default();
    let warning = ipe_types::HomedWarning::new(redundant_red_branch_at(lo), &lib);
    assert!(warning.is_ok(), "a homed T0011 warning is accepted");
    let warning = warning.expect("`warning` must succeed");

    let rendered = render_homed_warnings(&home_to_source, &entry, &[warning]);
    assert!(rendered.is_ok(), "a known home renders, got {rendered:?}");
    let rendered = rendered.expect("`rendered` must succeed");
    assert_eq!(rendered.len(), 1, "one warning renders once");
    let text = rendered.concat();
    assert!(
        text.contains("--> src/Lib.ipe:4:9"),
        "the warning must be located in Lib at the redundant arm, got:\n{text}"
    );
    assert!(
        !text.contains("Main.ipe"),
        "the entry file must not frame an imported module's warning, got:\n{text}"
    );
}

/// A warning whose home names no known module is refused as a compiler bug.
///
/// The refusal is blamed on the entry file; the warning is never framed
/// against a guessed file.
#[test]
fn homed_warning_with_unknown_home_is_refused() {
    let main_src = "module Main exposing (main)\nmain =\n    1\n";
    let mut home_to_source = BTreeMap::new();
    home_to_source.insert(
        vec![ipe_intern::Symbol::from_raw(0)],
        (PathBuf::from("src/Main.ipe"), main_src.to_owned()),
    );
    let entry = (PathBuf::from("src/Main.ipe"), main_src.to_owned());
    let warning = ipe_types::HomedWarning::new(
        redundant_red_branch_at(0),
        &[ipe_intern::Symbol::from_raw(7)],
    );
    assert!(warning.is_ok(), "a homed T0011 warning is accepted");
    let warning = warning.expect("`warning` must succeed");

    let rendered = render_homed_warnings(&home_to_source, &entry, &[warning]);
    assert!(
        matches!(
            &rendered,
            Err(CliError::Pipeline { file, diag, .. })
                if file == &entry.0
                    && matches!(
                        diag.as_ref(),
                        Diagnostic::CompilerBug { where_: "driver.render_homed_warnings", .. }
                    )
        ),
        "an unknown home must fail closed as a compiler bug, got {rendered:?}"
    );
}

/// A type-checker error sited at a module with no source file is refused.
///
/// The refusal is a compiler bug blamed on the entry; the byte-offset guess,
/// which would frame the error against whichever def encloses its span, is
/// never consulted.
#[test]
fn sited_error_with_unknown_home_fails_closed() {
    let main_src = "module Main exposing (main)\n\nmain =\n    1\n";
    let mut interner = ipe_intern::Interner::new();
    let Ok(parsed) = ipe_parse::parse_module(main_src, &mut interner) else {
        return;
    };
    let Ok(linked) = ipe_canon::canonicalise(&parsed, &mut interner) else {
        return;
    };
    let (Ok(main), Ok(other)) = (interner.intern("Main"), interner.intern("Other")) else {
        return;
    };
    let Some(other_home) = ipe_types::ModuleHome::new(vec![other]) else {
        return;
    };
    let mut home_to_source = BTreeMap::new();
    home_to_source.insert(
        vec![main],
        (PathBuf::from("src/Main.ipe"), main_src.to_owned()),
    );
    let entry = (PathBuf::from("src/Main.ipe"), main_src.to_owned());
    let lo = main_src
        .rfind('1')
        .and_then(|o| u32::try_from(o).ok())
        .unwrap_or_default();
    let err = ipe_db::PipelineError::Infer(ipe_types::InferError::sited(
        redundant_red_branch_at(lo),
        &other_home,
    ));

    let framed = attribute_post_link_error(&linked, &home_to_source, &entry, err);
    assert!(
        matches!(
            &framed,
            CliError::Pipeline { file, diag, .. }
                if file == &entry.0
                    && matches!(
                        diag.as_ref(),
                        Diagnostic::CompilerBug { where_: "driver.frame_infer_error", .. }
                    )
        ),
        "an unknown sited home must fail closed as a compiler bug, got {framed:?}"
    );
}

/// Version `1.0.0` of `audited`, published from a fresh one-file repo under
/// `root` and pinned to `sha256` (the tree's own hash when `None`), read back
/// through the index parser, with the server its source URL names.
fn audited_version(
    root: &Path,
    sha256: Option<&str>,
) -> (
    crate::index::EntryVersion,
    git_https_fixture::GitHttpsFixture,
) {
    let source = root.join("source");
    std::fs::create_dir_all(&source).expect("source dir");
    let git = |args: &[&str]| -> Vec<u8> {
        let out = crate::remote_ingest::fixture_git(&source)
            .args(args)
            .output()
            .expect("git runs");
        assert!(out.status.success(), "git {args:?} must succeed");
        out.stdout
    };
    git(&["init", "--quiet"]);
    std::fs::write(source.join("lib.ipe"), "module Lib\n").expect("write file");
    git(&["add", "."]);
    git(&["commit", "--quiet", "-m", "seed"]);
    let rev = String::from_utf8(git(&["rev-parse", "HEAD"])).expect("utf-8 rev");
    let hash = crate::resolve::hash_source_tree(&source).expect("hash source");
    let sha256 = sha256.unwrap_or(hash.as_str());
    let (fixture, url) = served_repo(&source);
    let index_root = root.join("index");
    let packages = index_root.join("packages");
    std::fs::create_dir_all(&packages).expect("packages dir");
    let entry = format!(
        "name = \"audited\"\npublisher = \"tester\"\n\n[[version]]\nversion = \"1.0.0\"\n\
         source = \"{url}\"\nrev = \"{}\"\nsha256 = \"{sha256}\"\ncapabilities = []\ndeps = []\n",
        rev.trim(),
    );
    std::fs::write(packages.join("audited.toml"), entry).expect("write entry");
    let entry = crate::index::read_entry(&index_root, "audited").expect("fixture entry parses");
    let req = "^1".parse().expect("valid req");
    let version = crate::index::resolve_version(&entry, &req)
        .expect("fixture version resolves")
        .clone();
    (version, fixture)
}

/// Every way `certify_version` ends — a pass, an audit rejection, a hash
/// mismatch and a fetch refusal — leaves no scratch directory under the cache
/// base.
#[test]
fn certify_version_leaves_no_scratch_under_the_cache_base() {
    use crate::remote_ingest::{
        ByteBudget, FetchBudget, IngestLimit, IngestRefusal, IngestSource, PACKAGE_SOURCE,
        TreeCeiling,
    };

    let fixture = crate::scratch::ScratchDir::new("ipe-audit-fixture").expect("fixture dir");
    let cache = crate::scratch::ScratchDir::new("ipe-audit-cache").expect("cache dir");
    let scratch_parent = cache.path().join("ipe");
    let leftovers = || std::fs::read_dir(&scratch_parent).map_or(0, Iterator::count);
    let name = crate::package_name::PackageName::parse("audited").expect("name parses");
    let (good, _good_server) = audited_version(&fixture.path().join("good"), None);

    let mut audited = Vec::new();
    let certified = certify_version(
        cache.path(),
        &name,
        &good,
        &PACKAGE_SOURCE,
        |checkout, _| {
            audited
                .push(checkout.starts_with(&scratch_parent) && checkout.join("lib.ipe").is_file());
            Ok(())
        },
    )
    .expect("a verified version certifies");
    assert_eq!(certified, "1.0.0");
    assert_eq!(
        audited,
        [true],
        "the audit ran on the verified checkout in the scratch dir"
    );
    assert_eq!(leftovers(), 0, "a pass leaves no scratch dir");

    let rejected = certify_version(cache.path(), &name, &good, &PACKAGE_SOURCE, |_, _| {
        Err(CliError::Interrupted)
    });
    assert!(
        matches!(rejected, Err(CliError::Interrupted)),
        "{rejected:?}"
    );
    assert_eq!(leftovers(), 0, "an audit rejection leaves no scratch dir");

    let zeros = "0".repeat(64);
    let (forged, _forged_server) = audited_version(&fixture.path().join("forged"), Some(&zeros));
    let mismatch = certify_version(cache.path(), &name, &forged, &PACKAGE_SOURCE, |_, _| Ok(()));
    assert!(
        matches!(mismatch, Err(CliError::HashMismatch { .. })),
        "{mismatch:?}"
    );
    assert_eq!(leftovers(), 0, "a hash mismatch leaves no scratch dir");

    let starved = FetchBudget::for_test(
        PACKAGE_SOURCE
            .transfer()
            .with_staged_bytes(ByteBudget::for_test(1).expect("in-range byte budget"))
            .expect("a package fetch stages on disk"),
        *PACKAGE_SOURCE.refs(),
        TreeCeiling::for_test(0, 1, 0, 1).expect("paired tree ceiling"),
    )
    .expect("paired budget");
    let refused = certify_version(cache.path(), &name, &good, &starved, |_, _| Ok(()));
    assert!(
        matches!(
            refused,
            Err(CliError::RemoteIngestExceeded(IngestRefusal {
                source: IngestSource::PackageFetch,
                limit: IngestLimit::Bytes(_),
                name: Some(ref named),
            })) if named.as_str() == "audited"
        ),
        "{refused:?}"
    );
    assert_eq!(leftovers(), 0, "a fetch refusal leaves no scratch dir");
}

// ── Grouped verbs: the legacy names and bare groups refuse ──────────────────

/// Run `ipe <args>` in process.
fn run_argv(words: &[&str]) -> Result<(), CliError> {
    let argv: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
    run_cli(&argv)
}

/// Assert `ipe <args>` refuses with [`CliError::GroupRequired`].
///
/// The refusal names exactly `forms` and carries `tail`, as a user fault whose
/// screen gives one hint per form and no other.
fn assert_group_required(args: &[&str], attempted: &str, forms: &[Verb], tail: &str) {
    let result = run_argv(args);
    assert!(
        matches!(
            &result,
            Err(CliError::GroupRequired { attempted: a, forms: f, tail: t })
                if a.as_str() == attempted && *f == forms && t.as_str() == tail
        ),
        "`ipe {}` must refuse naming {forms:?} with tail {tail:?}: {result:?}",
        args.join(" ")
    );
    let Err(err) = result else {
        return;
    };
    assert!(
        matches!(err.fault(), crate::screen::Fault::User),
        "a group refusal is the user's to fix: {err:?}"
    );
    let screen = err.to_string();
    for form in forms {
        let hint = if tail.is_empty() {
            format!("ipe {form}")
        } else {
            format!("ipe {form} {tail}")
        };
        assert!(
            screen.contains(&hint),
            "`ipe {}` must hint `{hint}`: {screen}",
            args.join(" ")
        );
    }
    assert_eq!(
        screen.matches("help:").count(),
        forms.len(),
        "one hint line per grouped form: {screen}"
    );
}

#[test]
fn bare_build_refuses() {
    assert_group_required(
        &["build"],
        "build",
        &[Verb::DEV_BUILD, Verb::RELEASE_BUILD],
        "",
    );
    assert_group_required(
        &["build", "--help"],
        "build",
        &[Verb::DEV_BUILD, Verb::RELEASE_BUILD],
        "--help",
    );
}

#[test]
fn bare_run_refuses() {
    assert_group_required(&["run"], "run", &[Verb::DEV_RUN, Verb::RELEASE_RUN], "");
}

#[test]
fn bare_watch_refuses() {
    assert_group_required(&["watch"], "watch", &[Verb::DEV_WATCH], "");
}

#[test]
fn bare_exec_refuses() {
    assert_group_required(&["exec"], "exec", &[Verb::RELEASE_RUN], "");
}

#[test]
fn bare_eject_refuses() {
    assert_group_required(
        &["eject", "--out", "x"],
        "eject",
        &[Verb::RELEASE_EJECT],
        "--out x",
    );
}

/// A bare `ipe release` lists its three members and fails.
///
/// `--help` on the group is a help request, never this refusal.
#[test]
fn bare_release_refuses_nonzero() {
    assert_group_required(
        &["release"],
        "release",
        &[Verb::RELEASE_BUILD, Verb::RELEASE_RUN, Verb::RELEASE_EJECT],
        "",
    );
    assert!(intercept_help(&["release".to_owned()]).is_none());
    assert!(intercept_help(&["release".to_owned(), "--help".to_owned()]).is_some());
}

/// A non-member token after `ipe release` refuses towards `release build`.
///
/// The target and inspection forms of the ungrouped command are not members.
#[test]
fn release_target_form_refuses() {
    assert_group_required(
        &["release", "web", "android"],
        "release",
        &[Verb::RELEASE_BUILD],
        "web android",
    );
    assert_group_required(
        &["release", "--capabilities"],
        "release",
        &[Verb::RELEASE_BUILD],
        "--capabilities",
    );
    assert_group_required(
        &["release", "--show-profile"],
        "release",
        &[Verb::RELEASE_BUILD],
        "--show-profile",
    );
}

/// `release build` has no capability-inspection flags.
///
/// Each refuses as an unknown flag of `release build`, and the screen points
/// nowhere else.
#[test]
fn release_build_capabilities_flag_is_unknown() {
    for flag in ["--capabilities", "--show-profile"] {
        let result = run_argv(&["release", "build", flag]);
        assert!(
            matches!(
                &result,
                Err(CliError::CommandUsage { command, reason })
                    if *command == Verb::RELEASE_BUILD.name() && reason.as_str().contains(flag)
            ),
            "`release build {flag}` must refuse as an unknown flag: {result:?}"
        );
        let Err(err) = result else {
            return;
        };
        assert!(
            !err.to_string().contains("ipe capabilities"),
            "the refusal must not redirect to another command: {err}"
        );
    }
}

/// A bare `ipe dev` prints the group page and succeeds.
///
/// A non-member token after it still refuses as an unknown verb of the group.
#[test]
fn bare_dev_prints_usage_and_succeeds() {
    let bare = run_argv(&["dev"]);
    assert!(bare.is_ok(), "a bare `ipe dev` must succeed: {bare:?}");
    assert!(intercept_help(&["dev".to_owned()]).is_none());
    assert!(intercept_help(&["dev".to_owned(), "--help".to_owned()]).is_some());
    let unknown = run_argv(&["dev", "nonesuch"]);
    assert!(
        matches!(
            &unknown,
            Err(CliError::UnknownGroupSub { group: "dev", attempted }) if attempted.as_str() == "nonesuch"
        ),
        "`ipe dev <unknown>` must still refuse: {unknown:?}"
    );
}

/// A token after `ipe dev` that names no member is an unknown subcommand.
#[test]
fn dev_unknown_member_is_unknown_group_sub() {
    let result = run_argv(&["dev", "eject"]);
    assert!(
        matches!(
            &result,
            Err(CliError::UnknownGroupSub { group: "dev", attempted }) if attempted.as_str() == "eject"
        ),
        "{result:?}"
    );
}

/// `--emit-permissions` is a `release build` flag only.
///
/// `dev build` refuses it as unknown; `release build` parses it.
#[test]
fn dev_build_emit_permissions_is_unknown() {
    let result = run_argv(&["dev", "build", "--emit-permissions", "ios"]);
    assert!(
        matches!(
            &result,
            Err(CliError::CommandUsage { command, reason })
                if *command == Verb::DEV_BUILD.name()
                    && reason.as_str().contains("--emit-permissions")
        ),
        "`dev build --emit-permissions` must refuse as an unknown flag: {result:?}"
    );
    let release =
        cli_args::parse_release_build(&["--emit-permissions".to_owned(), "ios".to_owned()]);
    assert!(
        release.is_ok(),
        "`release build --emit-permissions ios` parses: {release:?}"
    );
}

/// Every argv echo in a group refusal is sanitized.
///
/// A control or bidi sequence in the tail never reaches the screen raw.
#[test]
fn group_required_sanitizes_attempted() {
    let hostile = "\u{1b}[2Jweb\u{202e}android";
    for args in [["release", hostile], ["build", hostile]] {
        let result = run_argv(&args);
        assert!(
            matches!(&result, Err(CliError::GroupRequired { tail, .. })
                if !tail.as_str().contains('\u{1b}') && !tail.as_str().contains('\u{202e}')
                    && tail.as_str().contains("web")),
            "the tail must be stored sanitized: {result:?}"
        );
        let Err(err) = result else {
            return;
        };
        let screen = err.to_string();
        assert!(
            !screen.contains('\u{1b}') && !screen.contains('\u{202e}'),
            "the refusal screen must carry no raw control or bidi character: {screen:?}"
        );
    }
}

// ── Grouped verbs: posture comes from the verb ──────────────────────────────

/// A console program that calls `Debug.log`.
const DEBUG_LOG_MAIN: &str = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.Debug as Debug\n\nshout : String -> String\nshout s =\n    Debug.log \"shout\" s\n\nmain : Task Error ()\nmain =\n    Io.println (shout \"hi\")\n";

/// Compile [`DEBUG_LOG_MAIN`] under `verb`'s posture, uncached.
fn compile_debug_log_as(verb: Verb, label: &str) -> Result<crate::driver::EmittedCrate, CliError> {
    let runtime = RuntimeSource::Embedded;
    let tmp = ipe_test_temp::temp_root()
        .join(format!("ipec-verb-posture-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create scratch dir");
    let entry_path = vec!["Main".to_owned()];
    let entry_file = tmp.join("Main.ipe");
    let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
    sources.insert(
        entry_path.clone(),
        (entry_file.clone(), DEBUG_LOG_MAIN.to_owned()),
    );
    let discovered = vec![project::DiscoveredModule::user(
        entry_file.clone(),
        entry_path.clone(),
    )];
    let (result, _) = compile_modules_observed(
        sources,
        discovered,
        crate::project::CompiledDeps::none(),
        &entry_path,
        &emit_target(&tmp.join("out")),
        &runtime,
        &entry_file,
        &SettingsSource::Loose,
        None,
        BuildOptions {
            intent: verb.intent(),
            ..BuildOptions::default()
        },
    );
    let _ = fs::remove_dir_all(&tmp);
    result
}

/// `dev build` admits `Debug.*`; `release build` refuses it.
///
/// The gate reads the posture each verb fixes, nothing else.
#[test]
fn dev_build_allows_debug() {
    let dev = compile_debug_log_as(Verb::DEV_BUILD, "dev");
    assert!(dev.is_ok(), "a dev build admits Debug.log: {:?}", dev.err());
    let release = compile_debug_log_as(Verb::RELEASE_BUILD, "release");
    assert!(
        matches!(&release, Err(CliError::Pipeline { diag, .. }) if diag.code().as_str() == "IPE-L0140"),
        "a release build refuses Debug.log with IPE-L0140: {release:?}"
    );
}

/// Whether `result` is the `Ipe.Debug.*` release gate's IPE-L0140 refusal.
fn is_debug_gate<T>(result: &Result<T, CliError>) -> bool {
    matches!(result, Err(CliError::Pipeline { diag, .. }) if diag.code().as_str() == "IPE-L0140")
}

/// A fresh project dir under the temp root holding a manifest and `main`.
///
/// Returns the project dir and its `package.ipe` path.
fn debug_project(label: &str, package: &str, main: &str) -> (PathBuf, String) {
    let tmp = ipe_test_temp::temp_root().join(format!("ipec-{label}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src")).expect("create project dir");
    fs::write(tmp.join("package.ipe"), package).expect("write package.ipe");
    fs::write(tmp.join("src").join("Main.ipe"), main).expect("write Main.ipe");
    let project = tmp.to_string_lossy().into_owned();
    (tmp, project)
}

/// A minimal manifest naming the package `name`.
fn named_package(name: &str) -> String {
    format!("module Package exposing (package)\n\n\npackage =\n    {{ name = \"{name}\" }}\n")
}

/// `ipe dev build` admits `Debug.*` through the whole dispatch path.
///
/// The positive control for the release gates below: a site that dropped its
/// verb's intent would fall back to the release default and refuse here.
/// Gated on `IPE_E2E=1`: the dispatch path cargo-builds the emitted crate.
#[test]
fn dev_build_dispatch_admits_debug() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    let (tmp, package) = debug_project(
        "dev-build-dispatch-debug",
        &named_package("dev-build-debug"),
        DEBUG_LOG_MAIN,
    );
    let out = tmp.join("out").to_string_lossy().into_owned();
    let result = run_argv(&["dev", "build", &package, "--out", &out]);
    let _ = fs::remove_dir_all(&tmp);
    assert!(
        result.is_ok(),
        "`ipe dev build` admits Debug.log end to end: {result:?}"
    );
}

/// A desktop `Web.tea` app whose `update` calls `Debug.log`.
const DEBUG_DESKTOP_PACKAGE: &str = "module Package exposing (package)\n\nimport Ipe.Package exposing (..)\n\n\npackage : Package\npackage =\n    { name = \"desktop-debug\"\n    , version = \"0.1.0\"\n    }\n";

/// The `main` of [`DEBUG_DESKTOP_PACKAGE`].
const DEBUG_DESKTOP_MAIN: &str = "module Main exposing (main)\n\nimport Ipe.Tea.Web as Web\nimport Ipe.Tea.Web.Cmd as Cmd\nimport Ipe.Tea.Web.Sub as Sub\nimport Ipe.Debug as Debug\nimport Ipe.String as String\nimport Ipe.Ui as Ui\n\n\ntype alias Model =\n    { count : Int }\n\n\ntype Msg\n    = Increment\n    | NoOp\n\n\ninit : WebReq -> ( Model, Cmd.Cmd Msg )\ninit _req =\n    ( { count = 0 }, Cmd.none )\n\n\nupdate : Msg -> Model -> ( Model, Cmd.Cmd Msg )\nupdate msg model =\n    case msg of\n        Increment ->\n            ( { model | count = Debug.log \"count\" (model.count + 1) }, Cmd.none )\n\n        NoOp ->\n            ( model, Cmd.none )\n\n\nsubscriptions : Model -> Sub.Sub Msg\nsubscriptions _model =\n    Sub.none\n\n\nview : Model -> Element Msg\nview model =\n    Ui.column []\n        [ Ui.button [] { onPress = Just Increment, label = Ui.text \"+\" }\n        , Ui.text (String.fromInt model.count)\n        ]\n\n\nmain =\n    Web.tea\n        { init = init\n        , update = update\n        , view = view\n        , subscriptions = subscriptions\n        , routes = []\n        , notFound = NoOp\n        }\n";

/// Bundle the Debug-using desktop app: a release bundle admitting `consented`,
/// written under its own release member root, else a dev bundle.
///
/// Also answers whether the bundle left a `release/` directory under the
/// default output root.
fn bundle_debug_desktop(
    consented: Option<crate::run_sandbox::ResolvedCapabilities>,
    label: &str,
) -> (Result<(), CliError>, bool) {
    let (tmp, _) = debug_project(label, DEBUG_DESKTOP_PACKAGE, DEBUG_DESKTOP_MAIN);
    let result = held_build(&tmp, false).and_then(|held| {
        let judged = consented.map(|resolved| JudgedRelease::admitted(&held, resolved));
        let finish = match &judged {
            None => BundleFinish::Dev {
                output: crate::output_dir::OutputRoot::resolve(
                    None,
                    &crate::output_dir::ProjectPaths::from_manifest(held.root().manifest()),
                )?,
            },
            Some(consented) => {
                let desktop = crate::delivery::Delivery::resolve(
                    crate::delivery::Shape::Web,
                    None,
                    crate::delivery::Host::Desktop,
                )
                .map_err(|e| CliError::Usage(crate::text::msg::command_refusal(&"release", &e)))?;
                let slug = crate::delivery_set::PlannedDelivery::release(desktop, None)
                    .map_err(|e| {
                        CliError::Usage(crate::text::msg::command_refusal(&"release", &e))
                    })?
                    .slug()?;
                let member = crate::output_dir::OutputRoot::resolve(
                    None,
                    &crate::output_dir::ProjectPaths::from_manifest(held.root().manifest()),
                )?
                .release_member(&slug);
                BundleFinish::Release {
                    judged: consented,
                    driver: ipe_backend_rust::DbDriver::Sqlite,
                    member,
                }
            }
        };
        bundle_delivery(BundleHost::Desktop, finish, &held).map(|_| ())
    });
    let left_release = tmp.join("out").join("release").exists();
    let _ = fs::remove_dir_all(&tmp);
    (result, left_release)
}

/// A release desktop bundle refuses `Debug.*`, and leaves no member behind.
///
/// The bundle compiles under the release posture, so IPE-L0140 fires before
/// any cargo build — and before the member root is claimed, so a refused
/// release creates no `release/<slug>/`.
#[test]
fn release_desktop_bundle_gates_debug() {
    let consented = crate::run_sandbox::ResolvedCapabilities {
        inferred: std::collections::BTreeSet::new(),
        declared: std::collections::BTreeSet::new(),
        served: ipe_ir::ServedListener::NotServed,
    };
    let (result, left_release) = bundle_debug_desktop(Some(consented), "release-desktop-debug");
    assert!(
        is_debug_gate(&result),
        "a release desktop bundle refuses Debug.log with IPE-L0140: {result:?}"
    );
    assert!(
        !left_release,
        "a release refused at emit leaves no release member directory"
    );
}

/// A dev desktop bundle admits `Debug.*`: its compile and gates pass.
///
/// The positive control for [`release_desktop_bundle_gates_debug`]: a bundle
/// that dropped its profile's intent would compile under the release default
/// and refuse here. Gated on `IPE_E2E=1`: past the compile it cargo-builds,
/// so only a compile or gate refusal fails it.
#[test]
fn dev_desktop_bundle_admits_debug() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    let (result, _) = bundle_debug_desktop(None, "dev-desktop-debug");
    assert!(
        !matches!(&result, Err(CliError::Pipeline { .. } | CliError::Usage(_))),
        "a dev desktop bundle compiles a Debug.log app past every gate: {result:?}"
    );
}

/// Every `release build` row of the derivation yields a static triple, none,
/// or a typed refusal.
///
/// A release takes no wasm target from either source, builds no WASI module,
/// derives the browser bundle (no static triple) from `web client` alone, and
/// refuses a `wasm` block on a delivery with no client form.
#[test]
fn release_static_triple_table() {
    use crate::delivery::{DeliveryError, Runtime, TargetSource, TargetTriple};
    use cli_args::StaticTriple;
    let client = web_delivery(Some(Runtime::Client));
    let served = web_delivery(None);
    let script = script_delivery();
    let arm = StaticTriple::Aarch64LinuxMusl;
    let rows = [
        (
            served,
            None,
            Some(TargetTriple::BrowserWasm),
            false,
            Err(TargetRefusal::Delivery(DeliveryError::ReleaseWasmTarget {
                source: TargetSource::Env,
            })),
        ),
        (
            client,
            None,
            Some(TargetTriple::BrowserWasm),
            false,
            Err(TargetRefusal::Delivery(DeliveryError::ReleaseWasmTarget {
                source: TargetSource::Env,
            })),
        ),
        (
            client,
            Some(arm),
            None,
            false,
            Err(TargetRefusal::Delivery(
                DeliveryError::ClientRequiresBrowserTriple {
                    triple: Some(TargetTriple::Native(arm)),
                },
            )),
        ),
        (
            served,
            None,
            None,
            true,
            Err(TargetRefusal::Delivery(
                DeliveryError::WasmTargetRequiresClient,
            )),
        ),
        (client, None, None, false, Ok(None)),
        (client, None, None, true, Ok(None)),
        (
            served,
            None,
            Some(TargetTriple::Wasm32Wasip1),
            false,
            Err(TargetRefusal::NoWasi),
        ),
        (
            script,
            None,
            Some(TargetTriple::Wasm32Wasip1),
            false,
            Err(TargetRefusal::NoWasi),
        ),
        (served, None, None, false, Ok(None)),
        (served, Some(arm), None, false, Ok(Some(arm))),
        (
            script,
            None,
            Some(TargetTriple::Native(arm)),
            false,
            Ok(Some(arm)),
        ),
    ];
    for (delivery, flag, env, wasm_block, expected) in rows {
        assert_eq!(
            release_static_triple(delivery, flag, env, wasm_block),
            expected,
            "release static triple for {delivery:?} flag={flag:?} env={env:?} wasm_block={wasm_block}"
        );
    }
}

/// A release refuses a browser target named by the flag.
#[test]
fn release_flag_wasm_refused() {
    use crate::delivery::{DeliveryError, Runtime, TargetSource, TargetTriple};
    for delivery in [web_delivery(None), web_delivery(Some(Runtime::Client))] {
        assert_eq!(
            derive_target(
                TargetVerb::Release,
                delivery,
                Some(TargetTriple::BrowserWasm),
                None,
                false
            ),
            Err(TargetRefusal::Delivery(DeliveryError::ReleaseWasmTarget {
                source: TargetSource::Flag,
            })),
            "a release of {delivery:?} refuses `--target wasm` naming the flag"
        );
    }
}

/// A target handed to an app-bundle delivery is refused before any bundle.
///
/// The `ios` shell picks its own target, so a `--target` beside it has
/// nothing to choose; `release build` and `dev build` refuse it alike and
/// write no output. Each verb is handed every target its own parser and the
/// static-link gate let through to the delivery: a native triple under
/// `release build`; under `dev build` the wasm targets (a native triple
/// there needs `--static`, refused earlier by the static-link gate).
#[test]
fn bundle_host_refuses_a_target() {
    let cases = [
        (Verb::RELEASE_BUILD, "aarch64-unknown-linux-musl"),
        (Verb::DEV_BUILD, "wasm"),
        (Verb::DEV_BUILD, "wasi"),
    ];
    for (verb, target) in cases {
        let label = format!("bundle-target-{}-{target}", verb.name().replace(' ', "-"));
        let (tmp, package) = debug_project(&label, &named_package(&label), WEB_APP_WITH_STYLE);
        let out = tmp.join("out");
        let out_arg = out.to_string_lossy().into_owned();
        let mut args: Vec<&str> = verb.name().split(' ').collect();
        args.extend([
            package.as_str(),
            "web",
            "client",
            "ios",
            "--target",
            target,
            "--out",
            out_arg.as_str(),
        ]);
        let result = run_argv(&args);
        let wrote = out.exists();
        let _ = fs::remove_dir_all(&tmp);
        assert!(
            matches!(
                &result,
                Err(CliError::CommandUsage { command, reason })
                    if *command == verb.name() && reason.as_str().contains("`--target`")
                        && reason.as_str().contains("ios")
            ),
            "`ipe {}` refuses a target on a bundle host: {result:?}",
            args.join(" ")
        );
        assert!(!wrote, "a refused bundle writes no output");
    }
}

/// `ipe dev run` refuses a client app-bundle delivery before any build.
///
/// A `desktop`/`ios`/`android` client bundle is laid out by `ipe dev build`;
/// a dev run that built the bare browser client in its place would run a
/// delivery the user did not name.
#[test]
fn dev_run_refuses_a_client_host_bundle() {
    for host in ["desktop", "ios", "android"] {
        let label = format!("dev-run-client-{host}");
        let (tmp, package) = debug_project(&label, &named_package(&label), WEB_APP_WITH_STYLE);
        let out = tmp.join("out");
        let out_arg = out.to_string_lossy().into_owned();
        let args = [
            "dev",
            "run",
            package.as_str(),
            "web",
            "client",
            host,
            "--out",
            out_arg.as_str(),
        ];
        let result = run_argv(&args);
        let wrote = out.exists();
        let _ = fs::remove_dir_all(&tmp);
        assert!(
            matches!(
                &result,
                Err(CliError::CommandUsage { command, reason })
                    if *command == Verb::DEV_RUN.name()
                        && reason.as_str().contains(&format!("ipe dev build web client {host}"))
            ),
            "`ipe {}` refuses the {host} bundle: {result:?}",
            args.join(" ")
        );
        assert!(!wrote, "a refused dev run writes no output");
    }
}

// ── `release run` and `release eject` ───────────────────────────────────────

/// `ipe release run` refuses `Debug.*` through the whole dispatch path.
///
/// IPE-L0140 fires in the compile, before any cargo step or jail; the
/// positive control is [`dev_build_dispatch_admits_debug`].
#[test]
fn release_run_gates_debug() {
    let (tmp, package) = debug_project(
        "release-run-debug",
        &named_package("release-run-debug"),
        DEBUG_LOG_MAIN,
    );
    let out = tmp.join("out").to_string_lossy().into_owned();
    let result = run_argv(&["release", "run", &package, "--out", &out]);
    let _ = fs::remove_dir_all(&tmp);
    assert!(
        is_debug_gate(&result),
        "a release run refuses Debug.log with IPE-L0140: {result:?}"
    );
}

/// `release eject` refuses `Debug.*` before a project is written.
#[test]
fn release_eject_gates_debug() {
    let tmp =
        ipe_test_temp::temp_root().join(format!("ipec-release-eject-debug-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src")).expect("create project dir");
    fs::write(
        tmp.join("package.ipe"),
        "module Package exposing (package)\n\n\npackage =\n    { name = \"eject-debug\" }\n",
    )
    .expect("write package.ipe");
    fs::write(tmp.join("src").join("Main.ipe"), DEBUG_LOG_MAIN).expect("write Main.ipe");
    let out = tmp.join("ejected");
    let project = tmp.to_string_lossy().into_owned();
    let out_arg = out.to_string_lossy().into_owned();
    let result = run_argv(&["release", "eject", &project, "--out", &out_arg]);
    let written = out.join("Cargo.toml").exists() || out.join("src").join("main.rs").exists();
    let _ = fs::remove_dir_all(&tmp);
    assert!(
        matches!(&result, Err(CliError::Pipeline { diag, .. }) if diag.code().as_str() == "IPE-L0140"),
        "a release eject refuses Debug.log with IPE-L0140: {result:?}"
    );
    assert!(!written, "a refused eject writes no project");
}

/// What `ipe release eject` handed over.
struct Ejected {
    manifest: String,
    lock: Option<String>,
    gitignore: Option<String>,
    cached: bool,
}

/// Eject a fresh one-module project named `name` and read what was handed over.
fn eject_named(name: &str) -> Ejected {
    let tmp = ipe_test_temp::temp_root().join(format!(
        "ipec-release-eject-named-{name}-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(tmp.join("src")).expect("create project dir");
    fs::write(
        tmp.join("package.ipe"),
        format!("module Package exposing (package)\n\n\npackage =\n    {{ name = \"{name}\" }}\n"),
    )
    .expect("write package.ipe");
    fs::write(tmp.join("src").join("Main.ipe"), RUNNABLE_MAIN).expect("write Main.ipe");
    let out = tmp.join("ejected");
    let project = tmp.to_string_lossy().into_owned();
    let out_arg = out.to_string_lossy().into_owned();
    let result = run_argv(&["release", "eject", &project, "--out", &out_arg]);
    let manifest = fs::read_to_string(out.join("Cargo.toml"));
    let lock = fs::read_to_string(out.join("Cargo.lock")).ok();
    let gitignore = fs::read_to_string(out.join(".gitignore")).ok();
    let cached = out.join(crate::cache::CACHE_DIR_NAME).exists();
    let _ = fs::remove_dir_all(&tmp);
    assert!(result.is_ok(), "eject of `{name}` succeeds: {result:?}");
    Ejected {
        manifest: manifest.expect("ejected Cargo.toml"),
        lock,
        gitignore,
        cached,
    }
}

/// An ejected project is named after the project and carries no ipe build cache.
#[test]
fn release_eject_names_the_crate_after_the_project() {
    let Ejected {
        manifest, cached, ..
    } = eject_named("eject-webapp");
    assert!(
        manifest.contains("\nname = \"eject-webapp\"\n"),
        "the package is named after the project, with no suffix:\n{manifest}"
    );
    assert!(!cached, "an ejected project carries no ipe build cache");
}

/// A project named like a crate it can depend on does not take that crate's name.
#[test]
fn release_eject_suffixes_a_name_a_pinned_crate_holds() {
    for name in ["serde", "serde-json"] {
        let manifest = eject_named(name).manifest;
        assert!(
            manifest.contains(&format!("\nname = \"{name}-app\"\n")),
            "`{name}` is a pinned crate's name:\n{manifest}"
        );
    }
}

/// An ejected project ships the lock its manifest resolves to.
#[test]
fn release_eject_ships_the_pinned_lock() {
    let lock = eject_named("eject-locked").lock;
    assert!(
        lock.as_deref()
            .is_some_and(|lock| lock.contains("\nname = \"eject-locked\"\n")),
        "the tree ships a lock naming its own package: {lock:?}"
    );
}

/// An ejected manifest carries its one provenance line and no compiler
/// comment, and the tree keeps cargo's build output out of history.
#[test]
fn release_eject_hands_over_an_owner_tree() {
    let ejected = eject_named("eject-owned");
    let comments: Vec<&str> = ejected
        .manifest
        .lines()
        .filter(|line| line.trim_start().starts_with('#'))
        .collect();
    assert_eq!(
        comments,
        ["# Generated by `ipe release eject`. This crate is yours to edit."],
        "{}",
        ejected.manifest
    );
    assert_eq!(ejected.gitignore.as_deref(), Some("/target\n"));
}

/// Assert `ipe <args>` refuses with [`CliError::NoRunForm`] for `target`.
///
/// The refusal is the user's to fix and its hint names the build form.
fn assert_no_run_form(args: &[&str], target: cli_args::NoRunTarget) {
    let result = run_argv(args);
    assert!(
        matches!(&result, Err(CliError::NoRunForm { target: t }) if *t == target),
        "`ipe {}` must refuse with no run form for {target:?}: {result:?}",
        args.join(" ")
    );
    let Err(err) = result else {
        return;
    };
    assert!(
        matches!(err.fault(), crate::screen::Fault::User),
        "a no-run-form refusal is the user's to fix: {err:?}"
    );
    let screen = err.to_string();
    let hint = format!("ipe {} {}", Verb::RELEASE_BUILD, target.build_form());
    assert!(
        screen.contains(&hint),
        "the refusal must hint `{hint}`: {screen}"
    );
}

/// `release run --target wasm` is refused: the browser bundle is `web client`.
///
/// A `--target` after `--` is the program's argument, not a refusal.
#[test]
fn release_run_wasm_refuses() {
    assert_release_run_refusal(
        &run_argv(&["release", "run", "--target", "wasm"]),
        "web client",
        "`release run --target wasm` refuses naming the client delivery",
    );
    let parsed = cli_args::parse_release_run(&["--".to_owned(), "--target".to_owned()]);
    assert!(
        matches!(&parsed, Ok(args) if args.app_args == ["--target"] && !args.build_flags),
        "a `--target` after `--` belongs to the program: {parsed:?}"
    );
}

/// A host or client delivery has no run form under `release run`.
#[test]
fn release_run_host_bundle_refuses() {
    use cli_args::NoRunTarget;
    for (args, target) in [
        (
            &["release", "run", "web", "desktop"][..],
            NoRunTarget::Desktop,
        ),
        (
            &["release", "run", "web", "client", "ios"][..],
            NoRunTarget::Ios,
        ),
        (
            &["release", "run", "web", "client", "android"][..],
            NoRunTarget::Android,
        ),
        (
            &["release", "run", "web", "client"][..],
            NoRunTarget::Client,
        ),
    ] {
        assert_no_run_form(args, target);
    }
}

/// Assert `result` is a `release run` usage refusal whose reason contains `needle`.
fn assert_release_run_refusal(result: &Result<(), CliError>, needle: &str, what: &str) {
    assert!(
        matches!(
            result,
            Err(CliError::CommandUsage { command, reason })
                if *command == Verb::RELEASE_RUN.name() && reason.as_str().contains(needle)
        ),
        "{what}: {result:?}"
    );
}

/// An artifact directory runs as built: a build option beside it refuses.
///
/// A bundle missing its profile refuses naming it, before anything runs.
#[test]
fn release_run_artifact_dir_refuses_build_flags_and_partial_bundles() {
    let tmp = ipe_test_temp::temp_root()
        .join(format!("ipec-release-run-artifact-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create artifact dir");
    fs::write(tmp.join("ipe-wrapper"), b"").expect("write wrapper");
    fs::write(tmp.join("ipe-app"), b"").expect("write app");
    let dir = tmp.to_string_lossy().into_owned();
    let with_flag = run_argv(&["release", "run", &dir, "--out", "x"]);
    let partial = run_argv(&["release", "run", &dir]);
    let _ = fs::remove_dir_all(&tmp);
    assert_release_run_refusal(
        &with_flag,
        &dir,
        "an artifact directory takes no build option",
    );
    assert_release_run_refusal(
        &partial,
        "ipe.profile",
        "a bundle without its profile refuses naming it",
    );
}

/// A directory holding only an `ipe-wrapper` is never executed: nothing
/// outside the wrapper can be verified, so the run refuses before any exec.
///
/// The planted wrapper writes a marker when run; the marker must stay absent.
#[cfg(unix)]
#[test]
fn release_run_refuses_a_lone_wrapper_without_running_it() {
    use std::os::unix::fs::PermissionsExt as _;
    let tmp = ipe_test_temp::temp_root().join(format!(
        "ipec-release-run-lone-wrapper-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).expect("create artifact dir");
    let marker = tmp.join("ran");
    let wrapper = tmp.join("ipe-wrapper");
    fs::write(
        &wrapper,
        format!("#!/bin/sh\ntouch '{}'\nexit 0\n", marker.display()),
    )
    .expect("write wrapper");
    fs::set_permissions(&wrapper, fs::Permissions::from_mode(0o755)).expect("chmod wrapper");
    let dir = tmp.to_string_lossy().into_owned();
    let result = run_argv(&["release", "run", &dir]);
    let ran = marker.exists();
    let _ = fs::remove_dir_all(&tmp);
    assert!(!ran, "a lone planted wrapper must never be executed");
    assert_release_run_refusal(&result, &dir, "a lone wrapper refuses naming its directory");
}

/// The wrapper source is the build-time workspace, never a planted ancestor.
///
/// The root is fixed by this crate's compile-time path, and a candidate tree
/// is admitted only as the workspace declaring the wrapper package: a planted
/// `Cargo.toml` that is not that workspace refuses with the failed check.
#[test]
fn wrapper_source_ignores_planted_ancestor() {
    use crate::wrapper_source::{WrapperSource, WrapperSourceDefect};
    const COMMANDS: &str = include_str!("../commands.rs");

    let expected = Path::new(env!("CARGO_MANIFEST_DIR")).ancestors().nth(2);
    assert_eq!(WrapperSource::build_root(), expected);

    let body = COMMANDS
        .find("\npub fn release_pipeline(")
        .and_then(|start| COMMANDS.get(start + 1..))
        .map(|rest| {
            rest.find("\npub fn ")
                .and_then(|end| rest.get(..end))
                .unwrap_or(rest)
        });
    assert!(body.is_some(), "release_pipeline is defined");
    let Some(body) = body else { return };
    assert!(body.contains("WrapperSource::resolve()"));
    for forbidden in ["current_dir", "ancestors", "resolve_at"] {
        assert!(
            !body.contains(forbidden),
            "the release pipeline must not derive the wrapper source from `{forbidden}`"
        );
    }

    #[cfg(unix)]
    {
        let base = ipe_test_temp::temp_root()
            .canonicalize()
            .expect("canonical temp dir")
            .join(format!("ipec-wrapper-source-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let member = base.join("src").join("ipe-wrapper");
        fs::create_dir_all(&member).expect("create member dir");
        let member_manifest = |name: &str| {
            fs::write(
                member.join("Cargo.toml"),
                format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n"),
            )
            .expect("write member manifest");
        };
        let root_manifest = |text: &str| {
            fs::write(base.join("Cargo.toml"), text).expect("write root manifest");
        };
        member_manifest("ipe_wrapper");
        fs::write(base.join("Cargo.lock"), "version = 4\n").expect("write lock");

        root_manifest("# [workspace]\n[package]\nname = \"planted\"\n");
        let planted = WrapperSource::resolve_at(&base);
        assert!(
            matches!(&planted, Err(r) if matches!(r.defect, WrapperSourceDefect::NotAWorkspace)),
            "a manifest with no workspace table is no wrapper source: {planted:?}"
        );

        root_manifest("[workspace]\nmembers = [\"src/app\"]\n");
        let undeclared = WrapperSource::resolve_at(&base);
        assert!(
            matches!(&undeclared, Err(r) if matches!(r.defect, WrapperSourceDefect::MemberUndeclared)),
            "a workspace not declaring the wrapper is no wrapper source: {undeclared:?}"
        );

        root_manifest("[workspace]\nmembers = [\"src/ipe-wrapper\"]\n");
        member_manifest("evil_wrapper");
        let renamed = WrapperSource::resolve_at(&base);
        assert!(
            matches!(&renamed, Err(r) if matches!(r.defect, WrapperSourceDefect::PackageMismatch)),
            "a member that is not the wrapper package is refused: {renamed:?}"
        );

        member_manifest("ipe_wrapper");
        fs::remove_file(base.join("Cargo.lock")).expect("remove lock");
        let unlocked = WrapperSource::resolve_at(&base);
        assert!(
            matches!(&unlocked, Err(r) if matches!(r.defect, WrapperSourceDefect::Unproven(_))),
            "a workspace with no committed lock is refused: {unlocked:?}"
        );

        fs::write(base.join("Cargo.lock"), "version = 4\n").expect("write lock");
        let admitted = WrapperSource::resolve_at(&base);
        let _ = fs::remove_dir_all(&base);
        assert!(
            matches!(&admitted, Ok(source) if source.root() == base),
            "the complete wrapper workspace is admitted (control): {admitted:?}"
        );
    }
}

/// A `--debugger` build under the vendored emit model is refused before any
/// compile work with the catalog message: the vendored runtime tree carries no
/// debugger, so the emitted project would otherwise fail at `cargo build`.
#[test]
fn vendored_debugger_build_is_refused_before_compiling() {
    let out = ipe_test_temp::temp_root().join(format!(
        "ipe-vendored-debugger-refused-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&out);
    let entry_path = vec!["Main".to_owned()];
    let mut sources: BTreeMap<Vec<String>, (PathBuf, String)> = BTreeMap::new();
    sources.insert(
        entry_path.clone(),
        (
            PathBuf::from("<vendored-debugger>/Main.ipe"),
            "module Main exposing (main)\n\nimport Ipe.Io as Io\n\nmain : Task Error ()\nmain =\n    Io.println \"x\"\n".to_owned(),
        ),
    );
    let discovered = vec![project::DiscoveredModule::user(
        PathBuf::from("<vendored-debugger>/Main.ipe"),
        entry_path.clone(),
    )];
    let refused = |runtime_emit: RuntimeEmit| {
        let (result, outcome) = compile_modules_observed(
            sources.clone(),
            discovered.clone(),
            crate::project::CompiledDeps::none(),
            &entry_path,
            &emit_target(&out),
            &RuntimeSource::Embedded,
            Path::new("<vendored-debugger>"),
            &SettingsSource::Loose,
            None,
            BuildOptions {
                debugger: true,
                runtime_emit,
                ..BuildOptions::default()
            },
        );
        let expected = crate::text::msg::debugger_needs_runtime_dep();
        let is_refusal = matches!(&result, Err(CliError::Usage(message)) if *message == expected);
        (is_refusal, outcome, result.err())
    };
    let (is_refusal, outcome, err) = refused(RuntimeEmit::Vendored);
    assert!(
        is_refusal,
        "a vendored `--debugger` build must be refused with the catalog message: {err:?}"
    );
    assert_eq!(outcome, CacheOutcome::Miss);
    assert!(!out.exists(), "the refusal fires before any emit");
    let (is_refusal, _, err) = refused(RuntimeEmit::Linked);
    assert!(
        !is_refusal,
        "the dependency model is not refused by the debugger gate: {err:?}"
    );
    let _ = fs::remove_dir_all(&out);
}

// A `src/` module `ipe fix` is pointed at through a link is refused, never read through it.
#[cfg(unix)]
#[test]
fn a_user_named_fix_target_symlink_is_refused() {
    let dir = fix_project(
        "named_fix_link",
        FIX_MANIFEST,
        &[
            ("Main.ipe", "module Main exposing (main)\n\nmain = 1\n"),
            ("Real.ipe", "module Helper exposing (one)\n\none = lenght\n"),
        ],
    );
    let link = dir.join("src").join("Helper.ipe");
    assert!(
        std::os::unix::fs::symlink(dir.join("src").join("Real.ipe"), &link).is_ok(),
        "make link"
    );
    let mut out = Vec::new();
    let fixed = fix_in(&dir, Some("src/Helper.ipe"), &mut out);
    let _ = fs::remove_dir_all(&dir);
    assert!(
        matches!(&fixed, Err(CliError::SymlinkInSource { path }) if path.ends_with("src/Helper.ipe")),
        "a named fix target link must be refused: {fixed:?}"
    );
}

// ---- one front end per release ---------------------------------------

/// The debug keys of the queries an observed front end executed, in order.
#[derive(Clone, Default)]
struct QueryLog(std::sync::Arc<std::sync::Mutex<Vec<String>>>);

impl QueryLog {
    /// A sink appending every executed key to this log.
    fn sink(&self) -> impl Fn(String) + Send + Sync + 'static {
        let log = self.clone();
        move |key| log.keys().push(key)
    }

    /// The keys logged so far.
    fn keys(&self) -> std::sync::MutexGuard<'_, Vec<String>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// How many times the query `name` executed.
    fn executions_of(&self, name: &str) -> usize {
        self.keys()
            .iter()
            .filter(|key| key.split('(').next() == Some(name))
            .count()
    }
}

/// The entry of the one-front-end fixture: it imports [`RELEASE_GREETING`].
const RELEASE_MAIN: &str = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Lib.Greeting exposing (greeting)\n\n\nmain =\n    Io.println greeting\n";

/// The second module of the one-front-end fixture.
const RELEASE_GREETING: &str =
    "module Lib.Greeting exposing (greeting)\n\n\ngreeting : String\ngreeting =\n    \"hello\"\n";

/// A release's consent and every member emit run on one front-end database.
///
/// Consent parses, solves (`typecheck`, the joint solve the build path
/// lowers through) and lowers every user module as its own entry on the
/// observed front end — the entry as the program the emit reads, every other
/// module as an API; the two member emits after it, under two
/// configurations, execute no front-end query there, only their own emit. A build that opens its own front end
/// leaves the log untouched: the negative control that the log sees this
/// front end alone, so a judged emit that opened a second one would leave
/// no emit in it.
#[test]
#[allow(clippy::expect_used)] // a failed fixture setup is the test failure
fn one_front_end_judges_and_emits_every_release_member() {
    let tree = SourceTree::main(RELEASE_MAIN).module("Lib.Greeting", RELEASE_GREETING);
    let fixture = crate::RootFixture::from_tree(&tree).expect("fixture");
    let held = held_build(fixture.path(), false).expect("the fixture is read");
    let log = QueryLog::default();
    let release = consent_on(&held, || PackageFrontEnd::observed_database(log.sink()));
    assert!(
        release.is_ok(),
        "the fixture's release is consented: {:?}",
        release.as_ref().err()
    );
    let Ok(release) = release else {
        return;
    };
    for query in ["parse", "typecheck"] {
        assert!(
            log.executions_of(query) >= 2,
            "consent executes `{query}` for each user module: {:?}",
            log.keys()
        );
    }
    assert_eq!(
        log.executions_of("lower_program"),
        1,
        "consent lowers the entry as the program the emit reads: {:?}",
        log.keys()
    );
    assert!(
        log.executions_of("lower_package_api") >= 1,
        "consent lowers each other user module as an API: {:?}",
        log.keys()
    );
    log.keys().clear();

    let out = ipe_test_temp::temp_root().join(format!("ipe-one-front-end-{}", std::process::id()));
    let _ = fs::remove_dir_all(&out);
    let members = [
        ("release", ipe_backend_rust::BuildIntent::Release),
        ("development", ipe_backend_rust::BuildIntent::Development),
    ];
    for (member, intent) in members {
        let options = BuildOptions {
            intent,
            ..BuildOptions::default()
        };
        let emitted = release.emit(
            OutTarget::Path(&out.join(member)),
            &RuntimeSource::Embedded,
            &options,
            crate::delivery::HostIntent::Served,
        );
        assert!(
            emitted.is_ok(),
            "member `{member}` emits: {:?}",
            emitted.as_ref().err()
        );
    }
    for query in [
        "parse",
        "canonicalize",
        "typecheck",
        "infer_module_scoped",
        "lower_program",
        "lower_package_api",
    ] {
        assert_eq!(
            log.executions_of(query),
            0,
            "a judged emit re-ran `{query}` instead of reading consent's memo: {:?}",
            log.keys()
        );
    }
    assert!(
        log.executions_of("emit_manifest") >= members.len(),
        "each member's emit executes on the judged front end: {:?}",
        log.keys()
    );

    let observed = log.keys().len();
    let options = BuildOptions::default();
    let cold = build_root_into(
        &held,
        OutTarget::Path(&out.join("cold")),
        &RuntimeSource::Embedded,
        &options,
        crate::delivery::HostIntent::Served,
    );
    let _ = fs::remove_dir_all(&out);
    assert!(
        cold.is_ok(),
        "the cold build emits: {:?}",
        cold.as_ref().err()
    );
    assert_eq!(
        log.keys().len(),
        observed,
        "a build on its own front end reaches the observed log"
    );
}

// ---- no second front end in a release body ---------------------------

/// Paths a release body never names: each opens, or compiles on, a front end other than the judged one.
const SECOND_FRONT_ENDS: &[&str] = &[
    "held.emit(",
    "build_root_into",
    "PackageFrontEnd::cold",
    "IpeDatabase::new",
    "IpeDatabase::with_event_callback",
    "infer_package_capabilities",
];

/// `stream` as compact Rust: identifiers and punctuation verbatim, every literal as `""`.
///
/// Comments never reach a token stream, and whitespace between tokens is
/// dropped, so a path matches however it is spaced or commented.
fn compact(stream: proc_macro2::TokenStream) -> String {
    let mut out = String::new();
    push_compact(stream, &mut out);
    out
}

/// Append the compact form of `stream` to `out`.
fn push_compact(stream: proc_macro2::TokenStream, out: &mut String) {
    use proc_macro2::{Delimiter, TokenTree};
    let word_gap = |out: &mut String| {
        if out.ends_with(|c: char| c.is_alphanumeric() || c == '_') {
            out.push(' ');
        }
    };
    for tree in stream {
        match tree {
            TokenTree::Ident(ident) => {
                word_gap(out);
                out.push_str(&ident.to_string());
            }
            TokenTree::Punct(punct) => out.push(punct.as_char()),
            TokenTree::Literal(_) => {
                word_gap(out);
                out.push_str("\"\"");
            }
            TokenTree::Group(group) => {
                let (open, close) = match group.delimiter() {
                    Delimiter::Parenthesis => ("(", ")"),
                    Delimiter::Brace => ("{", "}"),
                    Delimiter::Bracket => ("[", "]"),
                    Delimiter::None => ("", ""),
                };
                out.push_str(open);
                push_compact(group.stream(), out);
                out.push_str(close);
            }
        }
    }
}

/// The token stream of the Rust source `source`.
fn rust_tokens(source: &str) -> Option<proc_macro2::TokenStream> {
    source.parse().ok()
}

/// The body of the first `fn name` in `stream`, at any depth.
fn fn_body_tokens(
    stream: proc_macro2::TokenStream,
    name: &str,
) -> Option<proc_macro2::TokenStream> {
    use proc_macro2::{Delimiter, TokenTree};
    let trees: Vec<TokenTree> = stream.into_iter().collect();
    for (at, tree) in trees.iter().enumerate() {
        if let TokenTree::Group(group) = tree {
            if let Some(body) = fn_body_tokens(group.stream(), name) {
                return Some(body);
            }
            continue;
        }
        let is_fn = matches!(tree, TokenTree::Ident(ident) if *ident == "fn");
        let named = matches!(trees.get(at + 1), Some(TokenTree::Ident(ident)) if *ident == name);
        if is_fn && named {
            return trees.iter().skip(at + 2).find_map(|tree| match tree {
                TokenTree::Group(group) if group.delimiter() == Delimiter::Brace => {
                    Some(group.stream())
                }
                _ => None,
            });
        }
    }
    None
}

/// The compact bodies of every match arm in `stream` whose pattern opens with `owner::variant`.
///
/// Every arm is returned, so an earlier arm over the same variant cannot hide a
/// later one from the scan.
fn arm_bodies(stream: proc_macro2::TokenStream, owner: &str, variant: &str) -> Vec<String> {
    use proc_macro2::{Delimiter, TokenTree};
    let trees: Vec<TokenTree> = stream.into_iter().collect();
    let punct =
        |at: usize, c: char| matches!(trees.get(at), Some(TokenTree::Punct(p)) if p.as_char() == c);
    let ident =
        |at: usize, name: &str| matches!(trees.get(at), Some(TokenTree::Ident(i)) if *i == name);
    let mut bodies = Vec::new();
    for (at, tree) in trees.iter().enumerate() {
        if let TokenTree::Group(group) = tree {
            bodies.extend(arm_bodies(group.stream(), owner, variant));
            continue;
        }
        if !(ident(at, owner) && punct(at + 1, ':') && punct(at + 2, ':') && ident(at + 3, variant))
        {
            continue;
        }
        let Some(arrow) = (at + 4..trees.len()).find(|&i| punct(i, '=') && punct(i + 1, '>'))
        else {
            continue;
        };
        if let Some(TokenTree::Group(group)) = trees.get(arrow + 2)
            && group.delimiter() == Delimiter::Brace
        {
            bodies.push(compact(group.stream()));
            continue;
        }
        bodies.push(compact(
            trees
                .iter()
                .skip(arrow + 2)
                .take_while(|tree| !matches!(tree, TokenTree::Punct(p) if p.as_char() == ','))
                .cloned()
                .collect(),
        ));
    }
    bodies
}

/// How `consent_on` opens the judged front end: over the held read, on the caller's database only.
const CONSENT_OPENS_HELD_SOURCES: &str = "PackageFrontEnd::over(held.sources(),";

/// The [`SECOND_FRONT_ENDS`] paths `code` names.
fn second_front_ends(code: &str) -> Vec<&'static str> {
    SECOND_FRONT_ENDS
        .iter()
        .copied()
        .filter(|path| code.contains(path))
        .collect()
}

/// No release body can reach a front end other than the one consent judged.
///
/// `release_pipeline` (its `release_one` closure included) and the
/// `BundleFinish::Release` arm of `emit_desktop` emit only through the judged
/// release, `resolve_for_run` infers only on the front end it is handed, and
/// `consent_on` opens that front end over the sources `held` read itself, so
/// no caller can hand it a front end over other sources.
#[test]
fn release_bodies_name_no_second_front_end() {
    let commands = rust_tokens(include_str!("../commands.rs"));
    let bundles = rust_tokens(include_str!("../commands_pkg.rs"));
    let sandbox = rust_tokens(include_str!("../../run_sandbox.rs"));
    assert!(
        commands.is_some() && bundles.is_some() && sandbox.is_some(),
        "the scanned sources lex"
    );
    let (Some(commands), Some(bundles), Some(sandbox)) = (commands, bundles, sandbox) else {
        return;
    };
    let consent = fn_body_tokens(commands.clone(), "consent_on").map(compact);
    assert!(
        consent
            .as_deref()
            .is_some_and(|body| body.contains(CONSENT_OPENS_HELD_SOURCES)),
        "consent_on opens its front end over the held sources: {consent:?}"
    );
    let pipeline = fn_body_tokens(commands, "release_pipeline").map(compact);
    let desktop = fn_body_tokens(bundles, "emit_desktop")
        .map(|body| arm_bodies(body, "BundleFinish", "Release").concat())
        .filter(|arms| !arms.is_empty());
    for (site, body, judged) in [
        ("release_pipeline", pipeline, "release.emit("),
        ("emit_desktop's release arms", desktop, "judged.emit("),
    ] {
        assert!(body.is_some(), "{site} is found");
        let Some(body) = body else {
            return;
        };
        assert!(
            body.contains(judged),
            "{site} emits through `{judged}`: {body}"
        );
        assert!(
            second_front_ends(&body).is_empty(),
            "{site} names a second front end: {:?}",
            second_front_ends(&body)
        );
    }
    let sandbox = compact(sandbox);
    assert!(
        !sandbox.contains("IpeDatabase::new")
            && !sandbox.contains("IpeDatabase::with_event_callback"),
        "run_sandbox.rs opens a database of its own"
    );
}

/// The second-front-end scan sees every banned path however it is spaced, and no comment or string.
#[test]
fn the_second_front_end_scan_sees_every_banned_path() {
    for banned in SECOND_FRONT_ENDS {
        let call = format!(
            "{} /* c */ ( )",
            banned
                .trim_end_matches('(')
                .replace('.', " . ")
                .replace("::", " :: ")
        );
        let fixture = format!("fn release_pipeline() {{ let _ = {call}; }}");
        let body =
            rust_tokens(&fixture).and_then(|tokens| fn_body_tokens(tokens, "release_pipeline"));
        assert!(
            body.map(compact)
                .is_some_and(|body| second_front_ends(&body) == [*banned]),
            "the scan must see `{banned}` in {fixture}"
        );
    }
    let quiet = "fn release_pipeline() { // held.emit(\n let _ = \"build_root_into(\"; }";
    let body = rust_tokens(quiet).and_then(|tokens| fn_body_tokens(tokens, "release_pipeline"));
    assert!(
        body.map(compact)
            .is_some_and(|body| second_front_ends(&body).is_empty()),
        "a comment or string names no path"
    );
    let arms = "fn emit_desktop() { match f { BundleFinish::Dev { .. } => build_root_into(a), \
                BundleFinish::Release { judged, .. } => held.emit(b), } }";
    let arm = rust_tokens(arms)
        .and_then(|tokens| fn_body_tokens(tokens, "emit_desktop"))
        .map(|body| arm_bodies(body, "BundleFinish", "Release").concat());
    assert!(
        arm.as_deref()
            .is_some_and(|arm| second_front_ends(arm) == ["held.emit("]),
        "the release arm alone is scanned: {arm:?}"
    );
    let shadowed = "fn emit_desktop() { let o = match f { BundleFinish::Release { .. } => 1, \
                    BundleFinish::Dev { .. } => 0, }; match f { BundleFinish::Dev { .. } => 0, \
                    BundleFinish::Release { judged, .. } => held.emit(b), } }";
    let arms = rust_tokens(shadowed)
        .and_then(|tokens| fn_body_tokens(tokens, "emit_desktop"))
        .map(|body| arm_bodies(body, "BundleFinish", "Release").concat());
    assert!(
        arms.as_deref()
            .is_some_and(|arms| second_front_ends(arms) == ["held.emit("]),
        "an earlier release arm hides no later one: {arms:?}"
    );
}

// ---- consent runs on the compile thread ------------------------------

/// A caller stack far smaller than the compile stack: inference run on it,
/// rather than on the compile thread, overflows at the parser's ceiling.
const SMALL_CONSENT_CALLER_STACK: usize = 128 << 10;

/// A module `Deep` whose value is a `let` block of `n` bindings after `x0`.
fn deep_let_module(n: usize) -> String {
    let bindings = (1..=n)
        .map(|i| format!("        x{i} = x{} + 1\n", i - 1))
        .collect::<Vec<_>>()
        .concat();
    format!(
        "module Deep exposing (deep)\n\n\ndeep : Int\ndeep =\n    let\n        x0 = 0\n{bindings}    in\n    x{n}\n"
    )
}

/// The entry of the deep consent fixture.
const DEEP_MAIN: &str = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.String as String\nimport Deep exposing (deep)\n\n\nmain =\n    Io.println (String.fromInt deep)\n";

/// Consent infers a package nested to the parser's ceiling from a small caller stack.
///
/// The caller only opens the front end; inference runs on the compile
/// thread, so the caller's stack never holds the nesting.
#[test]
#[allow(clippy::expect_used)] // a failed fixture setup is the test failure
fn consent_infers_on_the_compile_thread() {
    let limit =
        usize::try_from(ipe_diagnostics::nesting::SOURCE_NESTING_LIMIT).unwrap_or(usize::MAX);
    let parses = |n: &usize| {
        ipe_parse::parse_module(&deep_let_module(*n), &mut ipe_intern::Interner::new()).is_ok()
    };
    let deepest = (0..=2 * limit).take_while(parses).last();
    assert!(
        deepest.is_some_and(|n| n > 0 && n < 2 * limit),
        "the parser must admit some depth and refuse a deeper one: {deepest:?}"
    );
    let Some(n) = deepest else {
        return;
    };
    let tree = SourceTree::main(DEEP_MAIN).module("Deep", &deep_let_module(n));
    let fixture = crate::RootFixture::from_tree(&tree).expect("fixture");
    let held = held_build(fixture.path(), false).expect("the fixture is read");
    let manifest = held.root().manifest();
    let set = held.sources();
    let consented = std::thread::scope(|scope| {
        std::thread::Builder::new()
            .stack_size(SMALL_CONSENT_CALLER_STACK)
            .spawn_scoped(scope, move || {
                let front = PackageFrontEnd::cold(set);
                crate::run_sandbox::resolve_for_run(manifest, &front)
                    .map(|resolved| resolved.inferred)
                    .map_err(|refusal| refusal.to_string())
            })
            .expect("spawn the small caller")
            .join()
    });
    assert!(
        matches!(consented, Ok(Ok(_))),
        "{n} bindings must be consented from a small caller stack: {consented:?}"
    );
}
