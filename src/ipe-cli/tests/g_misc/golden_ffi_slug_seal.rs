//! THE SEAL for an installed crate's module slug.
//!
//! A crate's `_bindings.rs` module is named by its slug, the fold of its
//! package name, while its Rust calls name its lib identifier. The default gate
//! proves a crate whose fold is escaped (`Match` folds to the keyword-escaped
//! `match_`) emits under that slug and is called by its lib identifier; the
//! refusal tests prove two crates folding to one slug are refused with
//! IPE-F4416, the first kept, and that a package spelling the reserved
//! asserted-shim namespace, or whose lib identifier no emitted path can write,
//! is refused before anything is cached. Under
//! `IPE_E2E=1` the emitted crate builds against the real `Match` crate and
//! runs, called both by an asserted path and through the imported binding.
//!
//! ```text
//! cargo test -p ipe --test g_misc golden_ffi_slug_seal
//! ```

use std::fs;
use std::path::{Path, PathBuf};

use ipe::RootFixture;
use ipe::project_root::SourceTree;
use ipe_ffi::diag::{Diagnostic, WireDefect};
use ipe_ffi::driver::{FfiCache, install_from_inspection};

/// An inspection document for package `name` with one free function `f: i64 -> i64`.
fn inspection(name: &str) -> String {
    inspection_with_lib(name, &name.replace('-', "_"))
}

/// [`inspection`] of a package `name` whose lib target is `lib`.
fn inspection_with_lib(name: &str, lib: &str) -> String {
    serde_json::json!({
        "schema": ipe_diagnostics::FFI_INSPECTION_SCHEMA,
        "pkg": name,
        "name": name,
        "version": "0.1.0",
        "functions": [{
            "name": "f",
            "params": [{"name": "n", "type": "Int", "ipeType": "Int", "rustType": "i64"}],
            "results": [{"name": "", "type": "Int", "rustType": "i64"}],
            "effect": "pure"
        }],
        "errors": [],
        "transitiveDeps": [{"ident": lib, "name": name, "version": "0.1.0"}]
    })
    .to_string()
}

/// The program calling `Match`'s `f` through its lib identifier.
const MAIN_IPE: &str = "module Main exposing (main)\n\
    import Ipe.Io as Io\n\
    import Ipe.String as String\n\
    import Ipe.Ffi.Rust as Rust\n\n\
    bumped : Int -> Result Error Int\n\
    bumped =\n\
    \x20   Rust.fn \"Match\" \"f\"\n\n\
    main =\n\
    \x20   case bumped 41 of\n\
    \x20       Ok n -> Io.println (\"bumped \" ++ String.fromInt n)\n\
    \x20       Err _ -> Io.println \"err\"\n";

/// The program calling `Match`'s `f` through its imported binding module.
const IMPORT_MAIN_IPE: &str = "module Main exposing (main)\n\
    import Ipe.Io as Io\n\
    import Ipe.String as String\n\
    import Rust.Match as M\n\n\
    main =\n\
    \x20   case M.f 41 of\n\
    \x20       Ok n -> Io.println (\"bumped \" ++ String.fromInt n)\n\
    \x20       Err _ -> Io.println \"err\"\n";

/// A project running `main` and declaring `Match`, its FFI cache seeded with `Match`'s inspection.
#[allow(clippy::expect_used)] // test fixture: a failed write IS the failure
fn match_fixture(main: &str) -> RootFixture {
    let fixture = RootFixture::from_tree(
        &SourceTree::main(main).field("rustDependencies = [ rustDep \"Match\" \"=0.1.0\" ]"),
    )
    .expect("the fixture project must be written and resolved");
    let cache = FfiCache::at_project_root(fixture.path());
    install_from_inspection(&cache, &inspection("Match")).expect("`Match` installs");
    fixture
}

/// The cached file names under the project's FFI cache.
fn cached_names(project_root: &Path) -> Vec<String> {
    let dir = project_root.join(ipe_ffi::driver::FFI_CACHE_REL);
    fs::read_dir(dir).map_or_else(
        |_| Vec::new(),
        |entries| {
            entries
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        },
    )
}

/// Build the `Match` fixture running `main` into a fresh `out_dir`, returning the emitted crate's root.
fn built_match(out_dir: &str, main: &str) -> PathBuf {
    let runtime = e2e_support::require_runtime().into_path_buf();
    let fixture = match_fixture(main);
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(out_dir);
    e2e_support::scratch::fresh(&out);
    let built = ipe::build_fixture(&fixture, &out, &runtime);
    assert!(built.is_ok(), "the `Match` fixture must build: {built:?}");
    out
}

/// `Match` folds to the escaped slug `match_`: its bindings module is `match_`,
/// and its asserted call names the lib identifier `Match`, never the slug.
#[test]
#[allow(clippy::expect_used)] // test fixture: a failed build or read IS the failure
fn an_escaped_slug_names_the_module_and_the_lib_ident_names_the_call() {
    let out = built_match("ffi_slug_seal_out", MAIN_IPE);
    let ffi_rs = fs::read_to_string(out.join("src/ffi.rs")).expect("emitted src/ffi.rs");
    assert!(
        ffi_rs.contains("pub mod match_ {"),
        "the bindings module is the escaped slug:\n{ffi_rs}"
    );
    assert!(
        ffi_rs.contains("::Match::f(arg0)"),
        "the asserted shim calls the lib identifier:\n{ffi_rs}"
    );
    assert!(
        !ffi_rs.contains("::match_::"),
        "no call names the slug as a crate:\n{ffi_rs}"
    );
}

/// SEAL proof under `IPE_E2E=1`: the emitted crate builds against the real
/// `Match` crate under its escaped slug and runs.
#[test]
fn an_escaped_slug_crate_builds_and_runs() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    runs_against_the_real_match("ffi_slug_seal_e2e", MAIN_IPE);
}

/// `import Rust.Match` reaches the wrapper in the escaped `match_` module,
/// whose body calls the crate by its lib identifier.
#[test]
#[allow(clippy::expect_used)] // test fixture: a failed build or read IS the failure
fn an_imported_binding_lives_in_the_escaped_slug_and_calls_the_lib_ident() {
    let out = built_match("ffi_slug_seal_import_out", IMPORT_MAIN_IPE);
    let ffi_rs = fs::read_to_string(out.join("src/ffi.rs")).expect("emitted src/ffi.rs");
    assert!(
        ffi_rs.contains("pub mod match_ {") && ffi_rs.contains("Match::f("),
        "the imported binding lives in the escaped slug and calls the lib identifier:\n{ffi_rs}"
    );
}

/// SEAL proof under `IPE_E2E=1` for the imported binding: the emitted crate
/// builds against the real `Match` crate and runs.
#[test]
fn an_escaped_slug_binding_called_through_its_import_builds_and_runs() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    runs_against_the_real_match("ffi_slug_seal_import_e2e", IMPORT_MAIN_IPE);
}

/// Build `main` against a local `Match` crate whose `f` bumps its argument,
/// and run it: it must print `bumped 42`.
#[allow(clippy::expect_used)] // test fixture: a failed build, write or run IS the failure
fn runs_against_the_real_match(label: &str, main: &str) {
    let out = built_match(&format!("{label}_out"), main);
    let tmp = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("ipec_{label}"));
    e2e_support::scratch::fresh(&tmp);
    let crate_dir = tmp.join("Match");
    fs::create_dir_all(crate_dir.join("src")).expect("mkdir Match");
    fs::write(
        crate_dir.join("Cargo.toml"),
        "[package]\nname = \"Match\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("Match Cargo.toml");
    fs::write(
        crate_dir.join("src/lib.rs"),
        "pub fn f(n: i64) -> i64 { n + 1 }\n",
    )
    .expect("Match lib.rs");
    let manifest_path = out.join("Cargo.toml");
    let manifest = fs::read_to_string(&manifest_path).expect("emitted Cargo.toml");
    assert!(
        manifest.contains("Match = \"=0.1.0\""),
        "the emitted manifest pins `Match`:\n{manifest}"
    );
    let patched = manifest.replace(
        "Match = \"=0.1.0\"",
        &format!("Match = {{ path = {:?} }}", crate_dir.display().to_string()),
    );
    fs::write(&manifest_path, patched).expect("patched Cargo.toml");

    let ran = e2e_support::build_and_run_rust(label, &out);
    assert!(
        ran.is_ok(),
        "{}",
        ran.as_ref().err().map_or("", String::as_str)
    );
    let run = ran.expect("asserted Ok above");
    assert_eq!(run.exit_code, Some(0), "stdout: {}", run.stdout);
    assert!(run.stdout.contains("bumped 42"), "stdout: {}", run.stdout);
    let _ = fs::remove_dir_all(&tmp);
}

/// `a-b` and `a_b` both fold to `a_b`: the second install is refused with
/// IPE-F4416 naming both, and the first stays the slug's occupant.
#[test]
#[allow(clippy::expect_used)] // test fixture: a failed write IS the failure
fn a_second_crate_on_a_held_slug_is_refused_and_the_first_kept() {
    let fixture = RootFixture::main(MAIN_IPE).expect("the fixture project resolves");
    let cache = FfiCache::at_project_root(fixture.path());
    install_from_inspection(&cache, &inspection("a-b")).expect("`a-b` installs");
    let second = install_from_inspection(&cache, &inspection("a_b"));
    let text = second
        .as_ref()
        .err()
        .map(ToString::to_string)
        .unwrap_or_default();
    assert!(
        text.contains("IPE-F4416") && text.contains("a-b") && text.contains("a_b"),
        "the second crate on one slug is refused with IPE-F4416: {second:?}"
    );
    let loaded =
        ipe_ffi::driver::load_catalog(&fixture.path().join(ipe_ffi::driver::FFI_CACHE_REL))
            .expect("the catalog loads");
    let occupants: Vec<String> = loaded
        .iter()
        .map(|c| c.package_name.as_str().to_owned())
        .collect();
    assert_eq!(occupants, ["a-b"], "the first crate stays the occupant");
}

/// A package spelling the reserved asserted-shim namespace is refused before
/// any artifact is cached.
#[test]
#[allow(clippy::expect_used)] // test fixture: a failed write IS the failure
fn a_package_in_the_asserted_shim_namespace_is_refused_before_caching() {
    let fixture = RootFixture::main(MAIN_IPE).expect("the fixture project resolves");
    let cache = FfiCache::at_project_root(fixture.path());
    let refused = install_from_inspection(&cache, &inspection("ipe-asserted-x"));
    let text = refused
        .as_ref()
        .err()
        .map(ToString::to_string)
        .unwrap_or_default();
    assert!(
        text.contains("IPE-F4416") && text.contains("ipe-asserted-x"),
        "the reserved namespace is refused with the slug family's code: {refused:?}"
    );
    let cached = cached_names(fixture.path());
    assert!(
        cached.iter().all(|name| !name.starts_with("ipe_asserted")),
        "nothing is cached under the reserved namespace: {cached:?}"
    );
}

/// A crate whose lib identifier is a Rust keyword or `_`, by its package name
/// or by its declared lib target, is refused before any artifact is cached:
/// no emitted call could name it.
#[test]
#[allow(clippy::expect_used)] // test fixture: a failed write IS the failure
fn a_crate_with_an_unnameable_lib_identifier_is_refused_before_caching() {
    for (package, lib) in [
        ("match", "match"),
        ("gen", "gen"),
        ("self", "self"),
        ("foo", "gen"),
        ("foo", "_"),
    ] {
        let fixture = RootFixture::main(MAIN_IPE).expect("the fixture project resolves");
        let cache = FfiCache::at_project_root(fixture.path());
        let refused = install_from_inspection(&cache, &inspection_with_lib(package, lib));
        assert!(
            matches!(
                &refused,
                Err(Diagnostic::WireMalformed {
                    defect: WireDefect::UnnameableLibIdent { got },
                    ..
                }) if got == lib
            ),
            "package `{package}` with lib `{lib}`: {refused:?}"
        );
        let cached = cached_names(fixture.path());
        assert!(cached.is_empty(), "nothing is cached: {cached:?}");
    }
}
