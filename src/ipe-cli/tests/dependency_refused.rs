//! A package that declares an uncompiled dependency is refused by every
//! compiling command, a `depPath` library is compiled under its package
//! boundary, and a project-state refusal never prints a command's help page.
//!
//! Git dependencies are not compiled yet, so `check types`, `dev build`,
//! `test` and `lint` each refuse a manifest that declares one, naming the
//! dependency and its kind, rather than fail later on a module the dependency
//! would have supplied. An index dependency compiles from the tree `ipe.lock`
//! pins in `.ipe/packages`; every fixture here pre-populates that tree, so no
//! test reaches the network. A `depPath` library joins the build: an
//! unusable one is refused naming the dependency, an import of its unlisted
//! module is IPE-N0060 and an import across the boundary is IPE-N0061. `fmt`
//! reads no manifest dependency and keeps working.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

mod support;

/// One `ipe` run: whether it exited 0, and its stderr.
struct Run {
    ok: bool,
    stderr: String,
}

/// Run `ipe <args>` with `NO_COLOR=1`.
fn run(args: &[&str]) -> Run {
    match Command::new(support::ipe_bin())
        .args(args)
        .env("NO_COLOR", "1")
        .output()
    {
        Ok(output) => Run {
            ok: output.status.success(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        },
        Err(e) => Run {
            ok: false,
            stderr: format!("failed to spawn ipe {args:?}: {e}"),
        },
    }
}

/// Run `ipe <args>` with `NO_COLOR=1` from the directory `cwd`.
fn run_in(cwd: &Path, args: &[&str]) -> Run {
    match Command::new(support::ipe_bin())
        .args(args)
        .current_dir(cwd)
        .env("NO_COLOR", "1")
        .output()
    {
        Ok(output) => Run {
            ok: output.status.success(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        },
        Err(e) => Run {
            ok: false,
            stderr: format!("failed to spawn ipe {args:?} in {}: {e}", cwd.display()),
        },
    }
}

/// A fresh directory unique to this process and call.
fn fresh_dir(tag: &str) -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = support::scratch_root().join(format!(
        "ipe_dependency_refused_{tag}_{}_{n}",
        std::process::id()
    ));
    e2e_support::scratch::fresh(&dir);
    dir
}

/// The entry every fixture holds: it imports the module a dependency would supply.
const IMPORTING_MAIN: &str =
    "module Main exposing (main)\n\nimport SLib\n\n\nmain =\n    SLib.value\n";

/// A clean entry that imports nothing.
const PLAIN_MAIN: &str = "module Main exposing (main)\n\nimport Ipe.Io as Io\n\n\nmain : Task Error ()\nmain =\n    Io.println \"ok\"\n";

/// A project under `base` named `project`, whose `package.ipe` record carries
/// `fields` after its name and whose `src/Main.ipe` and `tests/Main.ipe` are `main`.
#[allow(clippy::expect_used)] // a failed fixture write is the test failure
fn project(base: &Path, fields: &str, main: &str) -> PathBuf {
    let dir = base.join("project");
    std::fs::create_dir_all(dir.join("src")).expect("create src/");
    std::fs::create_dir_all(dir.join("tests")).expect("create tests/");
    std::fs::write(
        dir.join("package.ipe"),
        format!(
            "module Package exposing (package)\n\n\npackage =\n    {{ name = \"app\"{fields} }}\n"
        ),
    )
    .expect("write package.ipe");
    std::fs::write(dir.join("src").join("Main.ipe"), main).expect("write src/Main.ipe");
    std::fs::write(dir.join("tests").join("Main.ipe"), main).expect("write tests/Main.ipe");
    dir
}

/// The `package.ipe` field declaring the library `s-lib` beside the project.
const PATH_FIELD: &str = ", dependencies = [ depPath \"s-lib\" \"../s-lib\" ]";

/// Each uncompiled dependency builder as a `package.ipe` field, with the kind word its refusal names.
const UNCOMPILED: [(&str, &str); 1] = [(
    ", dependencies = [ depGit \"s-lib\" \"https://example.invalid/s-lib\" ]",
    "git",
)];

/// Every compiling command, as the arguments before the project directory.
const COMPILING: [&[&str]; 6] = [
    &["check", "types"],
    &["dev", "build"],
    &["dev", "run"],
    &["release", "build"],
    &["test"],
    &["check", "lint"],
];

/// Whether `stderr` holds a command's help page (its `Arguments:` section).
fn shows_help(stderr: &str) -> bool {
    stderr.contains("Arguments:")
}

/// Every compiling command refuses every uncompiled dependency kind, naming
/// the dependency and its kind, before any module is resolved.
#[test]
fn every_compiling_command_refuses_every_uncompiled_dependency_kind() {
    for (field, kind) in UNCOMPILED {
        let base = fresh_dir(kind);
        let dir = project(&base, field, IMPORTING_MAIN);
        let dir_arg = dir.to_string_lossy().into_owned();
        for command in COMPILING {
            let mut args = command.to_vec();
            args.push(&dir_arg);
            let r = run(&args);
            assert!(!r.ok, "{args:?} with a {kind} dependency must fail");
            assert!(
                r.stderr.contains("`s-lib`")
                    && r.stderr.contains(&format!("the {kind} dependency")),
                "{args:?} must name the {kind} dependency `s-lib`:\n{}",
                r.stderr
            );
            assert!(
                !r.stderr.contains("IPE-N0020"),
                "{args:?} must refuse before resolving the dependency's module:\n{}",
                r.stderr
            );
            assert!(
                !shows_help(&r.stderr),
                "{args:?} printed help:\n{}",
                r.stderr
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}

/// Every compiling command refuses a `depPath` naming no directory, naming
/// the dependency, before any module is resolved.
#[test]
fn every_compiling_command_refuses_a_missing_path_library() {
    let base = fresh_dir("missing");
    let dir = project(&base, PATH_FIELD, IMPORTING_MAIN);
    let dir_arg = dir.to_string_lossy().into_owned();
    for command in COMPILING {
        let mut args = command.to_vec();
        args.push(&dir_arg);
        let r = run(&args);
        assert!(!r.ok, "{args:?} with a missing library must fail");
        assert!(
            r.stderr.contains("dependency `s-lib`") && r.stderr.contains("nothing is at"),
            "{args:?} must name the missing library `s-lib`:\n{}",
            r.stderr
        );
        assert!(
            !r.stderr.contains("IPE-N0020"),
            "{args:?} must refuse before resolving the library's module:\n{}",
            r.stderr
        );
        assert!(
            !shows_help(&r.stderr),
            "{args:?} printed help:\n{}",
            r.stderr
        );
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// The library `s-lib` under `base`, its manifest record ending in `extra`, holding `modules` under `src/`.
#[allow(clippy::expect_used)] // a failed fixture write is the test failure
fn library(base: &Path, extra: &str, modules: &[(&str, &str)]) {
    let lib = base.join("s-lib");
    std::fs::create_dir_all(lib.join("src")).expect("create the library");
    std::fs::write(
        lib.join("package.ipe"),
        format!(
            "module Package exposing (package)\n\n\npackage =\n    {{ name = \"s-lib\", exposedModules = [ \"SLib\" ]{extra} }}\n"
        ),
    )
    .expect("write the library manifest");
    for (module, text) in modules {
        let file = lib
            .join("src")
            .join(format!("{}.ipe", module.replace('.', "/")));
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).expect("create the module directory");
        }
        std::fs::write(file, text).expect("write the library module");
    }
}

/// The exposed library module, which imports its internal `SLib.Inner`.
const SLIB: &str = "module SLib exposing (value)\n\nimport SLib.Inner\n\n\nvalue : Int\nvalue =\n    SLib.Inner.one\n";

/// The library's internal module.
const SLIB_INNER: &str = "module SLib.Inner exposing (one)\n\n\none : Int\none =\n    1\n";

/// An entry that uses the exposed library module.
const USING_MAIN: &str = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.String as String\nimport SLib\n\n\nmain : Task Error ()\nmain =\n    Io.println (String.fromInt SLib.value)\n";

/// `check types` of a project with the library `s-lib` holding `modules`, its stderr and status.
fn check_with_library(tag: &str, extra: &str, modules: &[(&str, &str)], main: &str) -> Run {
    let base = fresh_dir(tag);
    library(&base, extra, modules);
    let dir = project(&base, PATH_FIELD, main);
    let r = run(&["check", "types", &dir.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&base);
    r
}

/// `check types --fix` over a project never rewrites a dependency's module,
/// even when that module holds a fixable error.
#[test]
fn check_types_fix_never_writes_a_dependency_module() {
    const BROKEN: &str = "module SLib exposing (value)\n\n\nlength : Int\nlength =\n    2\n\n\nvalue : Int\nvalue =\n    lenght\n";
    let base = fresh_dir("fix_dependency");
    library(&base, "", &[("SLib", BROKEN)]);
    let dir = project(&base, PATH_FIELD, USING_MAIN);
    let r = run(&["check", "types", &dir.to_string_lossy(), "--fix", "--yes"]);
    let after = std::fs::read_to_string(base.join("s-lib").join("src").join("SLib.ipe"));
    let _ = std::fs::remove_dir_all(&base);
    assert!(!r.ok, "the dependency's error is left:\n{}", r.stderr);
    assert_eq!(after.ok().as_deref(), Some(BROKEN));
}

/// A present `depPath` library compiles: the project type-checks against its
/// exposed module, which reaches its own internal module.
#[test]
fn a_present_path_library_type_checks() {
    let r = check_with_library(
        "present",
        "",
        &[("SLib", SLIB), ("SLib.Inner", SLIB_INNER)],
        USING_MAIN,
    );
    assert!(
        r.ok,
        "a project over a usable library must type-check:\n{}",
        r.stderr
    );
}

/// An import of a library module the library does not expose is IPE-N0060.
#[test]
fn an_import_of_an_internal_library_module_is_refused() {
    let main = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.String as String\nimport SLib.Inner\n\n\nmain : Task Error ()\nmain =\n    Io.println (String.fromInt SLib.Inner.one)\n";
    let r = check_with_library(
        "internal",
        "",
        &[("SLib", SLIB), ("SLib.Inner", SLIB_INNER)],
        main,
    );
    assert!(!r.ok, "an internal library module must not be importable");
    assert!(r.stderr.contains("IPE-N0060"), "{}", r.stderr);
}

/// A library module importing a module of the project that depends on it is IPE-N0061.
#[test]
#[allow(clippy::expect_used)] // a failed fixture write is the test failure
fn a_library_importing_its_consumer_is_refused() {
    let reaching =
        "module SLib exposing (value)\n\nimport Helper\n\n\nvalue : Int\nvalue =\n    Helper.one\n";
    let base = fresh_dir("upward");
    library(&base, "", &[("SLib", reaching)]);
    let dir = project(&base, PATH_FIELD, USING_MAIN);
    std::fs::write(
        dir.join("src").join("Helper.ipe"),
        "module Helper exposing (one)\n\n\none : Int\none =\n    1\n",
    )
    .expect("write src/Helper.ipe");
    let r = run(&["check", "types", &dir.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!r.ok, "a library must not import its consumer");
    assert!(r.stderr.contains("IPE-N0061"), "{}", r.stderr);
}

/// A module the library and the project both hold, on the same path.
const HELPER: &str = "module Helper exposing (one)\n\n\none : Int\none =\n    1\n";

/// A library module on the path of a project module is refused naming both files.
///
/// The shared path is not `Main`: a library holding `src/Main.ipe` builds a
/// program and is refused as one first.
#[test]
#[allow(clippy::expect_used)] // a failed fixture write is the test failure
fn a_library_module_on_a_project_module_path_is_refused() {
    let base = fresh_dir("collision");
    library(
        &base,
        "",
        &[
            ("SLib", SLIB),
            ("SLib.Inner", SLIB_INNER),
            ("Helper", HELPER),
        ],
    );
    let dir = project(&base, PATH_FIELD, USING_MAIN);
    std::fs::write(dir.join("src").join("Helper.ipe"), HELPER).expect("write src/Helper.ipe");
    let r = run(&["check", "types", &dir.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!r.ok, "two packages must not share a module path");
    assert!(
        r.stderr.contains("dependency `s-lib`")
            && r.stderr.contains("module `Helper`")
            && !r.stderr.contains("IPE-N0020"),
        "{}",
        r.stderr
    );
}

/// A library that declares dependencies of its own is refused naming it.
#[test]
fn a_library_with_dependencies_is_refused() {
    let r = check_with_library(
        "nested",
        ", dependencies = [ dep \"other\" \"^1.0\" ]",
        &[("SLib", SLIB), ("SLib.Inner", SLIB_INNER)],
        USING_MAIN,
    );
    assert!(!r.ok, "a library with dependencies must be refused");
    assert!(
        r.stderr
            .contains("dependency `s-lib` declares dependencies of its own"),
        "{}",
        r.stderr
    );
}

/// `check format --fix` formats a package that declares a dependency: it
/// compiles nothing.
#[test]
fn check_format_still_formats_a_package_with_a_dependency() {
    let base = fresh_dir("fmt");
    let dir = project(&base, PATH_FIELD, PLAIN_MAIN);
    let r = run(&[
        "check",
        "format",
        "--fix",
        &dir.join("src").to_string_lossy(),
    ]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(r.ok, "formatting must keep working:\n{}", r.stderr);
}

/// A package with no dependency is not refused by the dependency gate.
#[test]
fn a_package_without_dependencies_type_checks() {
    let base = fresh_dir("none");
    let dir = project(&base, "", PLAIN_MAIN);
    let r = run(&["check", "types", &dir.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        r.ok,
        "a dependency-free package must type-check:\n{}",
        r.stderr
    );
}

/// A located manifest refusal and a moved source root are project-state
/// refusals: they name the problem and never print the command's help page.
#[test]
#[allow(clippy::expect_used)] // a failed fixture write is the test failure
fn a_project_state_refusal_prints_no_help() {
    for (tag, field, needle) in [
        (
            "located",
            ", delivery = { browser = { themeColor = \"#000\" } }",
            "`themeColor` is not a browser field",
        ),
        (
            "source-root",
            ", sourceRoot = \"app\"",
            "`sourceRoot` is not a package field",
        ),
        (
            "source-root-absent",
            ", sourceRoot = \"app\"",
            "`sourceRoot` is not a package field",
        ),
    ] {
        let base = fresh_dir(tag);
        let dir = project(&base, field, PLAIN_MAIN);
        // The removed field is refused whether or not the moved root exists.
        if tag == "source-root" {
            std::fs::create_dir_all(dir.join("app")).expect("create the moved root");
        }
        let r = run(&["check", "types", &dir.to_string_lossy()]);
        let _ = std::fs::remove_dir_all(&base);
        assert!(!r.ok, "{tag}: the manifest must be refused");
        assert!(r.stderr.contains(needle), "{tag}: {}", r.stderr);
        assert!(!shows_help(&r.stderr), "{tag}: printed help:\n{}", r.stderr);
    }
}

/// Building a library package, which has no entry, is a project-state refusal:
/// it names the library and never prints the command's help page.
#[test]
#[allow(clippy::expect_used)] // a failed fixture write is the test failure
fn a_library_build_refusal_prints_no_help() {
    let base = fresh_dir("library");
    let dir = project(&base, ", exposedModules = [ \"SLib\" ]", PLAIN_MAIN);
    std::fs::remove_file(dir.join("src").join("Main.ipe")).expect("drop the entry");
    std::fs::write(
        dir.join("src").join("SLib.ipe"),
        "module SLib exposing (value)\n\n\nvalue =\n    1\n",
    )
    .expect("write the library module");
    let r = run(&["dev", "build", &dir.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!r.ok, "a library has no entry to build");
    assert!(
        r.stderr.contains("this is a library package"),
        "{}",
        r.stderr
    );
    assert!(!shows_help(&r.stderr), "printed help:\n{}", r.stderr);
}

/// A directory with no `package.ipe` is a project-state refusal for the
/// commands that need one: each names the missing manifest and never prints
/// the command's help page.
#[test]
#[allow(clippy::expect_used)] // a failed fixture write is the test failure
fn a_missing_manifest_prints_no_help() {
    let base = fresh_dir("no-manifest");
    std::fs::create_dir_all(&base).expect("create the empty directory");
    let path = base.to_string_lossy().into_owned();
    let runs = [
        ("add", run_in(&base, &["add", "somepkg"])),
        ("remove", run_in(&base, &["remove", "somepkg"])),
        ("package audit", run(&["package", "audit", &path])),
    ];
    let _ = std::fs::remove_dir_all(&base);
    for (command, r) in runs {
        assert!(
            !r.ok,
            "{command}: a directory with no manifest must be refused"
        );
        assert!(r.stderr.contains("package.ipe"), "{command}: {}", r.stderr);
        assert!(
            !shows_help(&r.stderr),
            "{command}: printed help:\n{}",
            r.stderr
        );
    }
}

/// Real argument misuse still prints the command's help page, so the
/// no-help assertions above are not vacuous.
/// A path argument naming neither a directory nor a `package.ipe` is argument
/// misuse: `package audit` and `package publish` refuse it with the help page.
#[test]
fn a_path_argument_that_is_not_a_package_prints_help() {
    let base = fresh_dir("not_a_package");
    let missing = base.join("absent");
    let missing_arg = missing.to_string_lossy().into_owned();
    for sub in ["audit", "publish"] {
        let r = run(&["package", sub, &missing_arg]);
        assert!(!r.ok, "`package {sub}` must refuse a missing path");
        assert!(
            shows_help(&r.stderr),
            "`package {sub}` on a path that is no package must print help:\n{}",
            r.stderr
        );
    }
}

#[test]
fn argument_misuse_still_prints_help() {
    let r = run(&["check", "types", "--no-such-flag"]);
    assert!(!r.ok, "an unknown flag must be refused");
    assert!(
        shows_help(&r.stderr),
        "misuse must print help:\n{}",
        r.stderr
    );
}

/// The `package.ipe` field declaring the index dependency `s-lib ^1.0`.
const INDEX_FIELD: &str = ", dependencies = [ dep \"s-lib\" \"^1.0\" ]";

/// The cache entry of `s-lib` 1.0.0 beneath a project.
const CACHE_ENTRY: &str = ".ipe/packages/s-lib-1.0.0";

/// A full commit SHA the fixture locks pin.
const PINNED_REV: &str = "0123456789abcdef0123456789abcdef01234567";

/// A project under `base` declaring `s-lib ^1.0` from the index, whose
/// cached `s-lib` 1.0.0 manifest record carries `fields` after its name and
/// holds `modules` under `src/`. Nothing is locked yet.
#[allow(clippy::expect_used)] // a failed fixture write is the test failure
fn index_project(base: &Path, fields: &str, modules: &[(&str, &str)], main: &str) -> PathBuf {
    let dir = project(base, INDEX_FIELD, main);
    let entry = dir.join(CACHE_ENTRY);
    std::fs::create_dir_all(entry.join("src")).expect("create the cache entry");
    std::fs::write(
        entry.join("package.ipe"),
        format!(
            "module Package exposing (package)\n\n\npackage =\n    {{ name = \"s-lib\"{fields} }}\n"
        ),
    )
    .expect("write the cached manifest");
    for (module, text) in modules {
        let file = entry
            .join("src")
            .join(format!("{}.ipe", module.replace('.', "/")));
        if let Some(parent) = file.parent() {
            std::fs::create_dir_all(parent).expect("create the module directory");
        }
        std::fs::write(file, text).expect("write the cached module");
    }
    dir
}

/// The cached manifest fields of a sound `s-lib` 1.0.0 library.
const LIB_FIELDS: &str = ", version = \"1.0.0\", exposedModules = [ \"SLib\" ]";

/// The modules of a sound `s-lib`.
const LIB_MODULES: [(&str, &str); 2] = [("SLib", SLIB), ("SLib.Inner", SLIB_INNER)];

/// Write `ipe.lock` in `dir` pinning `s-lib` at `version` with origin `kind` to `sha256`.
#[allow(clippy::expect_used)] // a failed fixture write is the test failure
fn write_lock(dir: &Path, version: &str, kind: &str, sha256: &str) {
    let source = if kind == "index" {
        "https://example.com/s-lib.git"
    } else {
        "https://example.invalid/s-lib"
    };
    std::fs::write(
        dir.join("ipe.lock"),
        format!(
            "# ipe.lock\n\n[[package]]\nname = \"s-lib\"\nversion = \"{version}\"\nsource = \"{source}\"\nrev = \"{PINNED_REV}\"\nsha256 = \"{sha256}\"\nkind = \"{kind}\"\n"
        ),
    )
    .expect("write ipe.lock");
}

/// Lock `s-lib` 1.0.0 in `dir` to the hash its cached tree has now.
#[allow(clippy::expect_used)] // a failed hash is the test failure
fn lock_cached(dir: &Path) {
    let sha = ipe::resolve::hash_source_tree(&dir.join(CACHE_ENTRY)).expect("hash the cache");
    write_lock(dir, "1.0.0", "index", sha.as_str());
}

/// A locked, pre-populated index project under a fresh directory, its cached
/// `s-lib` manifest carrying `fields` and holding `modules`.
fn locked_index_project(
    tag: &str,
    fields: &str,
    modules: &[(&str, &str)],
    main: &str,
) -> (PathBuf, PathBuf) {
    let base = fresh_dir(tag);
    let dir = index_project(&base, fields, modules, main);
    lock_cached(&dir);
    (base, dir)
}

/// `stderr` refuses before resolving modules and prints no help page.
fn refused_early(stderr: &str) -> bool {
    !stderr.contains("IPE-N0020") && !shows_help(stderr)
}

/// Positive control: a locked, cached index library compiles, and its
/// exposed module reaches its own internal one.
#[test]
fn a_locked_cached_index_library_type_checks() {
    let (base, dir) = locked_index_project("index-ok", LIB_FIELDS, &LIB_MODULES, USING_MAIN);
    let r = run(&["check", "types", &dir.to_string_lossy()]);
    let lint = run(&["check", "lint", &dir.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(
        r.ok,
        "a locked cached library must type-check:\n{}",
        r.stderr
    );
    assert!(
        lint.ok,
        "lint compiles the cached library too:\n{}",
        lint.stderr
    );
}

/// Every compiling command refuses an index dependency `ipe.lock` does not pin, by name.
#[test]
fn every_compiling_command_refuses_an_unlocked_index_dependency() {
    let base = fresh_dir("unlocked");
    let dir = index_project(&base, LIB_FIELDS, &LIB_MODULES, USING_MAIN);
    let dir_arg = dir.to_string_lossy().into_owned();
    for command in COMPILING {
        let mut args = command.to_vec();
        args.push(&dir_arg);
        let r = run(&args);
        assert!(
            !r.ok,
            "{args:?} with an unlocked index dependency must fail"
        );
        assert!(
            r.stderr.contains("dependency `s-lib` is not in `ipe.lock`"),
            "{args:?}:\n{}",
            r.stderr
        );
        assert!(refused_early(&r.stderr), "{args:?}:\n{}", r.stderr);
    }
    let _ = std::fs::remove_dir_all(&base);
}

/// A lock pinning a version outside the requirement, or a git origin for a
/// `dep`, is refused naming the dependency.
#[test]
fn a_stale_or_mismatched_lock_is_refused() {
    for (tag, version, kind, needle) in [
        (
            "stale",
            "2.0.0",
            "index",
            "which does not satisfy the requirement",
        ),
        ("kind", "1.0.0", "escape", "pins it to a git or path source"),
    ] {
        let base = fresh_dir(tag);
        let dir = index_project(&base, LIB_FIELDS, &LIB_MODULES, USING_MAIN);
        let sha = ipe::resolve::hash_source_tree(&dir.join(CACHE_ENTRY));
        let sha = sha.map(|s| s.as_str().to_owned()).unwrap_or_default();
        write_lock(&dir, version, kind, &sha);
        let r = run(&["check", "types", &dir.to_string_lossy()]);
        let _ = std::fs::remove_dir_all(&base);
        assert!(!r.ok, "{tag}: the lock must be refused");
        assert!(
            r.stderr.contains("dependency `s-lib`") && r.stderr.contains(needle),
            "{tag}:\n{}",
            r.stderr
        );
        assert!(refused_early(&r.stderr), "{tag}:\n{}", r.stderr);
    }
}

/// A command that does not fetch refuses a locked tree absent from the
/// cache, naming its version and `ipe check types`, and creates nothing.
#[test]
#[allow(clippy::expect_used)] // a failed fixture edit is the test failure
fn lint_refuses_an_absent_cached_tree_without_fetching() {
    let (base, dir) = locked_index_project("absent", LIB_FIELDS, &LIB_MODULES, USING_MAIN);
    std::fs::remove_dir_all(dir.join(CACHE_ENTRY)).expect("empty the cache");
    let r = run(&["check", "lint", &dir.to_string_lossy()]);
    let created = dir.join(CACHE_ENTRY).exists();
    let _ = std::fs::remove_dir_all(&base);
    assert!(!r.ok, "a missing locked tree must be refused");
    assert!(
        r.stderr
            .contains("dependency `s-lib` 1.0.0 is locked but not in `.ipe/packages`")
            && r.stderr.contains("`ipe check types`"),
        "{}",
        r.stderr
    );
    assert!(!created, "lint must never fetch");
}

/// `package audit` of `dir`, with no advisory database so nothing reaches the network.
fn audit(dir: &Path) -> Run {
    run(&[
        "package",
        "audit",
        "--no-advisory-db",
        &dir.to_string_lossy(),
    ])
}

/// The audit refuses a locked index tree absent from the cache, naming it.
#[test]
#[allow(clippy::expect_used)] // a failed fixture edit is the test failure
fn package_audit_refuses_an_absent_cached_index_tree() {
    let (base, dir) = locked_index_project("audit-absent", LIB_FIELDS, &LIB_MODULES, USING_MAIN);
    std::fs::remove_dir_all(dir.join(CACHE_ENTRY)).expect("empty the cache");
    let r = audit(&dir);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!r.ok, "a missing locked tree must be refused");
    assert!(
        r.stderr
            .contains("dependency `s-lib` 1.0.0 is locked but not in `.ipe/packages`"),
        "{}",
        r.stderr
    );
}

/// The audit reads each dependency tree only when it hashes to its `ipe.lock` pin.
#[test]
#[allow(clippy::expect_used)] // a failed fixture edit is the test failure
fn package_audit_refuses_a_tampered_cached_index_tree() {
    let (base, dir) = locked_index_project("audit-tamper", LIB_FIELDS, &LIB_MODULES, USING_MAIN);
    std::fs::write(
        dir.join(CACHE_ENTRY).join("src/SLib/Inner.ipe"),
        SLIB_INNER.replace("    1", "    2"),
    )
    .expect("flip a byte");
    let r = audit(&dir);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!r.ok, "a tampered tree must be refused");
    assert!(
        r.stderr
            .contains("no longer matches the sha256 in `ipe.lock`"),
        "{}",
        r.stderr
    );
}

/// A tampering's scratch tag and the edit it makes to a cached tree.
type Tamper = (&'static str, fn(&Path));

/// A cached tree with a module edited, a file added under `src/`, or a file
/// removed after locking no longer hashes to the lock and is refused.
#[test]
#[allow(clippy::expect_used)] // a failed fixture edit is the test failure
fn a_tampered_cached_tree_is_refused() {
    let edits: [Tamper; 3] = [
        ("flipped", |entry| {
            std::fs::write(
                entry.join("src/SLib/Inner.ipe"),
                SLIB_INNER.replace("    1", "    2"),
            )
            .expect("flip a byte");
        }),
        ("added", |entry| {
            std::fs::write(entry.join("src/Extra.ipe"), SLIB_INNER).expect("add a file");
        }),
        ("removed", |entry| {
            std::fs::remove_file(entry.join("src/SLib/Inner.ipe")).expect("remove a file");
        }),
    ];
    for (tag, edit) in edits {
        let (base, dir) = locked_index_project(tag, LIB_FIELDS, &LIB_MODULES, USING_MAIN);
        edit(&dir.join(CACHE_ENTRY));
        let r = run(&["check", "types", &dir.to_string_lossy()]);
        let _ = std::fs::remove_dir_all(&base);
        assert!(!r.ok, "{tag}: a tampered tree must be refused");
        assert!(
            r.stderr.contains("dependency `s-lib` 1.0.0")
                && r.stderr
                    .contains("no longer matches the sha256 in `ipe.lock`"),
            "{tag}:\n{}",
            r.stderr
        );
        assert!(refused_early(&r.stderr), "{tag}:\n{}", r.stderr);
    }
}

/// A cache entry that is a link to a correctly pinned tree is refused: the
/// cache is opened without following links. So is a linked `.ipe`.
#[cfg(unix)]
#[test]
#[allow(clippy::expect_used)] // a failed fixture edit is the test failure
fn a_linked_cache_entry_is_refused() {
    for linked in [CACHE_ENTRY, ".ipe"] {
        let (base, dir) = locked_index_project("linked", LIB_FIELDS, &LIB_MODULES, USING_MAIN);
        let real = base.join("moved");
        std::fs::rename(dir.join(linked), &real).expect("move the tree aside");
        std::os::unix::fs::symlink(&real, dir.join(linked)).expect("link it back");
        let r = run(&["check", "types", &dir.to_string_lossy()]);
        let _ = std::fs::remove_dir_all(&base);
        assert!(
            !r.ok,
            "{linked}: a linked cache must be refused:\n{}",
            r.stderr
        );
        assert!(refused_early(&r.stderr), "{linked}:\n{}", r.stderr);
    }
}

/// A module under a hidden directory of the cached tree is not compiled:
/// importing it is IPE-N0020, so what compiles is within what was hashed.
#[test]
#[allow(clippy::expect_used)] // a failed fixture write is the test failure
fn a_hidden_cached_module_is_not_compiled() {
    let base = fresh_dir("hidden");
    let dir = index_project(&base, LIB_FIELDS, &LIB_MODULES, USING_MAIN);
    let hidden = dir.join(CACHE_ENTRY).join("src/.hidden");
    std::fs::create_dir_all(&hidden).expect("create the hidden directory");
    std::fs::write(
        hidden.join("Secret.ipe"),
        "module Secret exposing (one)\n\n\none : Int\none =\n    1\n",
    )
    .expect("write the hidden module");
    lock_cached(&dir);
    let main = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Secret\n\n\nmain : Task Error ()\nmain =\n    Io.println (String.fromInt Secret.one)\n";
    std::fs::write(dir.join("src").join("Main.ipe"), main).expect("write src/Main.ipe");
    let r = run(&["check", "types", &dir.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!r.ok, "a hidden cached module must not be importable");
    assert!(r.stderr.contains("IPE-N0020"), "{}", r.stderr);
}

/// A cached tree locked to its own hash is still refused when its manifest
/// names another package or version, declares a dependency `ipe.lock` does
/// not pin or Rust crates, or builds a program.
#[test]
fn a_cached_tree_that_is_not_the_locked_library_is_refused() {
    let with_main = [
        ("SLib", SLIB),
        ("SLib.Inner", SLIB_INNER),
        ("Main", PLAIN_MAIN),
    ];
    for (tag, fields, modules, needle) in [
        (
            "version",
            ", version = \"1.0.1\", exposedModules = [ \"SLib\" ]",
            &LIB_MODULES[..],
            "names another package or another version",
        ),
        (
            "deps",
            ", version = \"1.0.0\", exposedModules = [ \"SLib\" ], dependencies = [ dep \"other\" \"^1.0\" ]",
            &LIB_MODULES[..],
            "dependency `other`, which `s-lib` depends on",
        ),
        (
            "native",
            ", version = \"1.0.0\", exposedModules = [ \"SLib\" ], rustDependencies = [ rustDep \"ipe_does_not_exist_xyz_q9z\" \"*\" ]",
            &LIB_MODULES[..],
            "dependency `s-lib` declares Rust crates",
        ),
        (
            "program",
            ", version = \"1.0.0\"",
            &with_main[..],
            "dependency `s-lib` builds a program, not a library",
        ),
    ] {
        let (base, dir) = locked_index_project(tag, fields, modules, USING_MAIN);
        let r = run(&["check", "types", &dir.to_string_lossy()]);
        let _ = std::fs::remove_dir_all(&base);
        assert!(!r.ok, "{tag}: the cached tree must be refused");
        assert!(r.stderr.contains(needle), "{tag}:\n{}", r.stderr);
        assert!(refused_early(&r.stderr), "{tag}:\n{}", r.stderr);
    }
}

/// An import of a cached library module the library does not expose is IPE-N0060.
#[test]
fn an_import_of_an_internal_index_module_is_refused() {
    let main = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport SLib.Inner\n\n\nmain : Task Error ()\nmain =\n    Io.println (String.fromInt SLib.Inner.one)\n";
    let (base, dir) = locked_index_project("index-internal", LIB_FIELDS, &LIB_MODULES, main);
    let r = run(&["check", "types", &dir.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!r.ok, "an internal index module must not be importable");
    assert!(r.stderr.contains("IPE-N0060"), "{}", r.stderr);
}

/// A manifest declaring one dependency past the ceiling is refused naming
/// the first one past it, before `ipe.lock` is read.
#[test]
fn a_manifest_past_the_dependency_ceiling_is_refused() {
    let base = fresh_dir("too-many");
    let deps: Vec<String> = (0..=64)
        .map(|n| format!("dep \"d-{n:03}\" \"^1.0\""))
        .collect();
    let field = format!(", dependencies = [ {} ]", deps.join(", "));
    let dir = project(&base, &field, PLAIN_MAIN);
    let r = run(&["check", "types", &dir.to_string_lossy()]);
    let _ = std::fs::remove_dir_all(&base);
    assert!(!r.ok, "65 dependencies must be refused");
    assert!(
        r.stderr.contains("more than 64 dependencies") && r.stderr.contains("`d-064`"),
        "{}",
        r.stderr
    );
    assert!(refused_early(&r.stderr), "{}", r.stderr);
}
