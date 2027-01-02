//! Integration tests for `ipe init`.
//!
//! The scaffolding tests run unconditionally (no network, no cargo). The
//! build test that verifies the scaffold compiles is gated on `IPE_E2E=1`, in
//! line with the other CLI E2E tests (see `run_subcommand.rs`).

use std::fs;
use std::path::PathBuf;

/// A fresh, unique temp directory for one test (removed first if present).
fn fresh_dir(tag: &str) -> PathBuf {
    let dir =
        std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ipe_init_test_{tag}"));
    e2e_support::scratch::fresh(&dir);
    dir
}

/// `ipe init --force` keeps a linked `AGENTS.md` unread: the link and its
/// target stay as they were and nothing is backed up.
#[cfg(unix)]
#[test]
fn init_force_does_not_follow_linked_agents_md() {
    let dir = fresh_dir("force_linked_agents");
    let target = dir.join("app");
    let outside = dir.join("outside");
    fs::create_dir_all(&target).expect("make target");
    fs::create_dir_all(&outside).expect("make outside");
    let victim = outside.join("victim.md");
    fs::write(&victim, "outside bytes\n").expect("plant the outside file");
    std::os::unix::fs::symlink(&victim, target.join("AGENTS.md")).expect("plant the link");
    let output = std::process::Command::new(e2e_support::cargo_bin!("ipe").into_path_buf())
        .args(["init", "--force"])
        .arg(&target)
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ipe init");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "init --force succeeds; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("kept AGENTS.md (not read: a link)"),
        "stdout: {stdout}"
    );
    assert_eq!(
        fs::read_to_string(&victim).ok().as_deref(),
        Some("outside bytes\n")
    );
    assert_eq!(fs::read_link(target.join("AGENTS.md")).ok(), Some(victim));
    let backups = fs::read_dir(target.join(".ipe-backup")).map_or(0, Iterator::count);
    assert_eq!(backups, 0, "nothing is backed up");
    assert!(
        target.join("package.ipe").is_file(),
        "the rest is scaffolded"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// `ipe init <name>` scaffolds the four project files, with the project name
/// threaded into `package.ipe`.
#[test]
fn init_scaffolds_project_files() {
    let dir = fresh_dir("scaffold");
    let target = dir.join("my-app");
    let args = vec!["init".to_owned(), target.to_string_lossy().into_owned()];
    let result = ipe::run_cli(&args);
    assert!(result.is_ok(), "init must succeed: {result:?}");

    for rel in [
        "package.ipe",
        "src/Main.ipe",
        "README.md",
        ".gitignore",
        "AGENTS.md",
    ] {
        assert!(
            target.join(rel).is_file(),
            "expected scaffold file {rel} to exist"
        );
    }

    let manifest = fs::read_to_string(target.join("package.ipe")).unwrap_or_default();
    assert!(
        manifest.contains("name = \"my-app\""),
        "package.ipe must carry the project name, got:\n{manifest}"
    );

    let main = fs::read_to_string(target.join("src/Main.ipe")).unwrap_or_default();
    assert!(
        main.contains("Ipe.Tea.Web") && main.contains("Increment") && main.contains("Decrement"),
        "Main.ipe must be the Ipe.Tea.Web counter"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// Run `ipe init <target>` as the binary, with no colour and no terminal.
#[allow(clippy::expect_used)] // test helper: a binary that cannot run IS the failure
fn init_binary(target: &std::path::Path) -> std::process::Output {
    std::process::Command::new(e2e_support::cargo_bin!("ipe").into_path_buf())
        .arg("init")
        .arg(target)
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ipe init")
}

/// `ipe init` into a directory name outside the package-name grammar names the
/// package by the derived name, and prints it.
#[test]
fn init_derives_a_package_name_from_a_non_conforming_directory() {
    let dir = fresh_dir("derived_name");
    let target = dir.join("My_Shop.v2");
    let output = init_binary(&target);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "init succeeds; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("so the package is named `my-shop-v2`"),
        "the derived name is printed: {stdout}"
    );
    let manifest = fs::read_to_string(target.join("package.ipe")).unwrap_or_default();
    assert!(
        manifest.contains("name = \"my-shop-v2\""),
        "package.ipe carries the derived name, got:\n{manifest}"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// `ipe init` into a directory name from which no package name derives is
/// refused before anything is written.
#[test]
fn init_refuses_a_directory_name_no_package_name_derives_from() {
    let dir = fresh_dir("underivable_name");
    let target = dir.join("_._");
    let output = init_binary(&target);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "init is refused");
    assert!(
        stderr.contains("no package name can be derived from the directory name `_._`"),
        "the refusal names the directory: {stderr}"
    );
    assert!(
        !target.join("package.ipe").exists(),
        "nothing is scaffolded"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// `ipe init` writes `AGENTS.md` as exactly the stamp line and the embedded guide.
#[test]
fn rendered_is_stamp_plus_asset() {
    let dir = fresh_dir("agents_rendered");
    let target = dir.join("guided");
    let args = vec!["init".to_owned(), target.to_string_lossy().into_owned()];
    assert!(ipe::run_cli(&args).is_ok(), "init must succeed");
    let written = fs::read_to_string(target.join("AGENTS.md")).unwrap_or_default();
    assert_eq!(written, ipe::agents_guide::rendered());
    let (stamp, body) = written.split_once('\n').unwrap_or_default();
    assert!(stamp.starts_with("<!-- ipe-guide:1 ipe "), "{stamp}");
    assert_eq!(body, ipe::agents_guide::ASSET);
    let _ = fs::remove_dir_all(&dir);
}

/// A second `ipe init` on an already-scaffolded directory never clobbers the
/// user's project. In this non-interactive harness (no TTY) it succeeds without
/// prompting and leaves every existing managed file byte-for-byte untouched;
/// `--force` overwrites them.
#[test]
fn init_reconciles_existing_project_without_clobbering() {
    let dir = fresh_dir("guard");
    let target = dir.join("app");
    let target_str = target.to_string_lossy().into_owned();

    let first = ipe::run_cli(&["init".to_owned(), target_str.clone()]);
    assert!(first.is_ok(), "first init must succeed: {first:?}");

    // A user edit to a managed file must survive a bare re-init.
    let main_path = target.join("src").join("Main.ipe");
    let edited = "-- my own program\nmodule Main exposing (main)\n";
    fs::write(&main_path, edited).expect("edit Main.ipe");

    let second = ipe::run_cli(&["init".to_owned(), target_str.clone()]);
    assert!(
        second.is_ok(),
        "re-init in an existing dir must not error (no TTY: it reconciles), got: {second:?}"
    );
    let after = fs::read_to_string(&main_path).unwrap_or_default();
    assert_eq!(
        after, edited,
        "a bare re-init must not overwrite an existing managed file"
    );

    // A missing managed file IS restored by a non-interactive re-init.
    let gitignore = target.join(".gitignore");
    fs::remove_file(&gitignore).expect("remove .gitignore");
    let third = ipe::run_cli(&["init".to_owned(), target_str.clone()]);
    assert!(third.is_ok(), "re-init must succeed: {third:?}");
    assert!(
        gitignore.is_file(),
        "a missing managed file must be restored by re-init"
    );

    // `--force` overwrites even an edited managed file.
    let forced = ipe::run_cli(&["init".to_owned(), target_str, "--force".to_owned()]);
    assert!(forced.is_ok(), "init --force must succeed: {forced:?}");
    let restored = fs::read_to_string(&main_path).unwrap_or_default();
    assert!(
        restored.contains("Increment") && restored.contains("Decrement"),
        "init --force must overwrite the managed file with the scaffold"
    );
    // ...but never destroys the user's version: it is backed up first.
    let backups: Vec<String> = fs::read_dir(target.join("src").join(".ipe-backup"))
        .map(|entries| {
            entries
                .flatten()
                .filter_map(|e| fs::read_to_string(e.path()).ok())
                .collect()
        })
        .unwrap_or_default();
    assert!(
        backups.iter().any(|b| b == edited),
        "init --force must back up the edited Main.ipe before overwriting it"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// A fresh `ipe init` keeps the user's own files already in the target.
///
/// A fresh `ipe init` scaffolds around them and never overwrites one.
#[test]
fn init_keeps_existing_user_files_in_a_fresh_target() {
    let dir = fresh_dir("keep_user_files");
    let target = dir.join("app");
    fs::create_dir_all(&target).expect("make target");
    let readme = target.join("README.md");
    fs::write(&readme, "my notes\n").expect("write user README");

    let result = ipe::run_cli(&["init".to_owned(), target.to_string_lossy().into_owned()]);
    assert!(result.is_ok(), "init must succeed: {result:?}");
    assert_eq!(
        fs::read_to_string(&readme).unwrap_or_default(),
        "my notes\n",
        "a pre-existing README must be kept byte-for-byte"
    );
    assert!(
        target.join("src").join("Main.ipe").is_file(),
        "the scaffold is still written around the kept file"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// `ipe init` with an unrecognised flag returns a command-usage error for
/// `init` — so the caller shows init's help — never a panic.
#[test]
fn init_unknown_flag_returns_usage_error() {
    let result = ipe::run_cli(&["init".to_owned(), "--bogus".to_owned()]);
    assert!(
        matches!(
            &result,
            Err(ipe::CliError::CommandUsage { command, .. }) if *command == "init"
        ),
        "unknown flag must yield a command-usage error, got: {result:?}"
    );
}

/// `ipe check lint --json <target>` reports no finding of any severity: a warning
/// exits 0, so only the empty findings list proves a clean first run.
#[allow(clippy::expect_used)] // test helper: a binary that cannot run IS the failure
fn assert_no_lint_findings(label: &str, target: &str) {
    let output = std::process::Command::new(e2e_support::cargo_bin!("ipe").into_path_buf())
        .args(["check", "lint", "--json", target])
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run ipe check lint");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success() && stdout.contains("\"findings\":[]"),
        "[{label}] a fresh scaffold must have no lint finding, got: {stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Every application shape's fresh scaffold has no lint finding. Driven from
/// `InitShape::ALL` so a newly added shape's template is swept into this proof
/// by the same exhaustiveness guard that binds it into the scaffold-build SEAL.
#[test]
fn init_scaffold_is_lint_clean_for_every_shape() {
    for shape in ipe::init::InitShape::ALL {
        let dir = fresh_dir(&format!("lint_{}", shape.label()));
        let target = dir.join("proj");
        let target_str = target.to_string_lossy().into_owned();

        let init = ipe::run_cli(&[
            "init".to_owned(),
            target_str.clone(),
            "--shape".to_owned(),
            shape.label().to_owned(),
        ]);
        assert!(
            init.is_ok(),
            "[{}] init must succeed: {init:?}",
            shape.label()
        );

        assert_no_lint_findings(shape.label(), &target_str);

        let _ = fs::remove_dir_all(&dir);
    }
}

/// The `--lib` scaffold also has no lint finding.
#[test]
fn init_lib_scaffold_is_lint_clean() {
    let dir = fresh_dir("lint_lib");
    let target = dir.join("libproj");
    let target_str = target.to_string_lossy().into_owned();

    let init = ipe::run_cli(&["init".to_owned(), target_str.clone(), "--lib".to_owned()]);
    assert!(init.is_ok(), "init --lib must succeed: {init:?}");

    assert_no_lint_findings("lib", &target_str);

    let _ = fs::remove_dir_all(&dir);
}

/// The test program the packages guide gives for a fresh `--lib` scaffold
/// type-checks against that scaffold.
#[test]
#[allow(clippy::expect_used)] // a missing block or a failed write fails the test
fn the_packages_guide_test_example_type_checks() {
    let guide = include_str!("../../../docs/guide/getting-started-packages.md");
    let example = guide
        .split("```ipe")
        .skip(1)
        .filter_map(|fenced| fenced.split_once('\n'))
        .filter_map(|(_, body)| body.split_once("```"))
        .map(|(block, _)| block)
        .find(|block| block.contains("import Mypackage"))
        .expect("the guide holds a test program importing the library");

    let dir = fresh_dir("guide_lib_test");
    let target = dir.join("mypackage");
    let target_str = target.to_string_lossy().into_owned();
    let init = ipe::run_cli(&["init".to_owned(), target_str.clone(), "--lib".to_owned()]);
    assert!(init.is_ok(), "init --lib must succeed: {init:?}");
    fs::create_dir_all(target.join("tests")).expect("make tests/");
    fs::write(target.join("tests").join("Main.ipe"), example).expect("write tests/Main.ipe");

    let checked = ipe::run_cli(&["check".to_owned(), "types".to_owned(), target_str]);
    assert!(
        checked.is_ok(),
        "the guide's test program must pass check types, got: {checked:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// E2E (gated on `IPE_E2E=1`): scaffold, `ipe dev build`, and `cargo build` a fresh
/// project of a single shape (or the `--lib` library), asserting THE SEAL —
/// `ipe`-accepts must imply `cargo`-builds. `init_args` are the `ipe init` args
/// after the target; `entry_rel` is the module entry the emitter starts from.
#[allow(clippy::panic)] // a test-environment setup failure fails the test with its cause
fn assert_scaffold_builds(
    runtime_dir: &std::path::Path,
    tag: &str,
    init_args: &[String],
    entry_rel: &std::path::Path,
) {
    let dir = fresh_dir(tag);
    let target = dir.join(tag);

    let mut argv = vec!["init".to_owned(), target.to_string_lossy().into_owned()];
    argv.extend(init_args.iter().cloned());
    let init = ipe::run_cli(&argv);
    assert!(init.is_ok(), "[{tag}] init must succeed: {init:?}");

    let entry = target.join(entry_rel);
    assert!(
        entry.is_file(),
        "[{tag}] scaffold must write the entry module {}",
        entry.display()
    );
    let out_dir = target.join("out");
    let built = ipe::build_project(&target.join("package.ipe"), &out_dir, runtime_dir);
    assert!(
        built.is_ok(),
        "[{tag}] ipe dev build on the scaffold must succeed: {built:?}"
    );

    // THE SEAL: emitted Rust must compile with cargo. A private isolated
    // tree: the test asserts this cold build, not the shared target's reuse.
    let isolated =
        e2e_support::target::isolated(e2e_support::target::IsolationReason::ColdBuildUnderTest);
    let Ok(isolated) = isolated else {
        panic!("[{tag}] isolated build target: {isolated:?}")
    };
    let build_target = e2e_support::target::BuildTarget::Isolated(isolated);
    // The checked build is bounded and refuses any warning from the runtime
    // or the scaffold's app crate.
    let mut cargo = e2e_support::target::cargo_command(&build_target);
    cargo.arg("build");
    let cargo_build = e2e_support::checked_build(cargo, tag, &out_dir);
    assert!(
        cargo_build.is_ok(),
        "[{tag}] cargo build on the emitted scaffold must succeed without warnings \
         (SEAL: ipe-accepts must imply cargo-builds): {cargo_build:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// A library scaffold (`--lib`) has no runnable entry, so the compiler refuses
/// to *build* it and directs the author to `check types` (see
/// `build_pipeline::build_project_with_options`). Its accept-side SEAL is
/// therefore a clean `ipe check types` of the public surface — there is no
/// binary to `cargo build`.
fn assert_library_type_checks(tag: &str, init_args: &[String], entry_rel: &std::path::Path) {
    let dir = fresh_dir(tag);
    let target = dir.join(tag);

    let mut argv = vec!["init".to_owned(), target.to_string_lossy().into_owned()];
    argv.extend(init_args.iter().cloned());
    let init = ipe::run_cli(&argv);
    assert!(init.is_ok(), "[{tag}] init must succeed: {init:?}");

    let entry = target.join(entry_rel);
    assert!(
        entry.is_file(),
        "[{tag}] scaffold must write the entry module {}",
        entry.display()
    );
    let checked = ipe::run_cli(&[
        "check".to_owned(),
        "types".to_owned(),
        target.to_string_lossy().into_owned(),
    ]);
    assert!(
        checked.is_ok(),
        "[{tag}] ipe check types on the library scaffold must succeed \
         (SEAL: ipe-accepts the library's public surface): {checked:?}"
    );

    let _ = fs::remove_dir_all(&dir);
}

/// E2E (gated on `IPE_E2E=1`): EVERY application scaffold shape compiles end to
/// end — `ipe::build_project` emits a Rust project and `cargo build` on it must succeed
/// (THE SEAL) — and the `--lib` library type-checks (a library has no runnable
/// entry to build). Driven from [`ipe::init::InitShape::ALL`] so a
/// newly added shape cannot silently escape the accept-then-build proof: the
/// shape's own compile-time exhaustiveness guard forces it into `ALL`, and this
/// loop then forces it through the SEAL.
#[test]
fn init_scaffold_builds() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }

    let runtime_dir = e2e_support::require_runtime().into_path_buf();

    // Every application shape: `ipe init <target> --shape <shape>`, entry is
    // `src/Main.ipe`. The label doubles as the temp-dir tag.
    let main_rel = PathBuf::from("src").join("Main.ipe");
    for shape in ipe::init::InitShape::ALL {
        assert_scaffold_builds(
            &runtime_dir,
            shape.label(),
            &["--shape".to_owned(), shape.label().to_owned()],
            &main_rel,
        );
    }

    // The library scaffold: `ipe init <target> --lib`. A library has no runnable
    // entry — the compiler refuses to build it and directs to `check types` — so
    // its SEAL is a clean type-check of the public surface. The public module is
    // derived from the project name (`libproj` → `Libproj`), so the entry is
    // `src/Libproj.ipe`.
    assert_library_type_checks(
        "libproj",
        &["--lib".to_owned()],
        &PathBuf::from("src").join("Libproj.ipe"),
    );
}

/// The repository root, two levels above this crate's manifest directory
/// (`<root>/src/ipe-cli`).
fn repo_root() -> PathBuf {
    e2e_support::manifest_dir!().join("..").join("..")
}

/// Every shape name in a Markdown table's first column, in row order: a line
/// shaped like `| **Web** ... |` yields `"Web"`, with any trailing note
/// (` *(default)*`) dropped.
fn table_shape_names(markdown: &str) -> Vec<String> {
    let mut names = Vec::new();
    for line in markdown.lines() {
        let Some(after_bar) = line.strip_prefix("| **") else {
            continue;
        };
        let Some(end) = after_bar.find("**") else {
            continue;
        };
        names.push(after_bar[..end].to_owned());
    }
    names
}

/// `docs/topics/shapes.md`'s shape table never drifts from
/// [`ipe::init::InitShape::ALL`], the single source of truth for which
/// scaffold shapes `ipe init` offers.
///
/// The table is the page's load-bearing content: a reader who counts its rows
/// must get the same answer `ipe init` gives. Rather than hand-sync a shape
/// count into the page's prose, this test extracts every bolded shape name
/// from the table's first column and asserts the sequence equals `ALL`, in
/// order — so a shape added to, removed from, or reordered in `InitShape`
/// fails this test the moment the page falls out of step.
#[test]
fn shapes_doc_table_matches_init_shape_all() -> Result<(), Box<dyn std::error::Error>> {
    let path = repo_root().join("docs/topics/shapes.md");
    let markdown = std::fs::read_to_string(&path)?;

    let found = table_shape_names(&markdown);
    let expected: Vec<String> = ipe::init::InitShape::ALL
        .iter()
        .map(|shape| format!("{shape:?}"))
        .collect();

    assert_eq!(
        found,
        expected,
        "docs/topics/shapes.md's shape table rows must equal InitShape::ALL, \
         in order; read from {}",
        path.display()
    );
    Ok(())
}
