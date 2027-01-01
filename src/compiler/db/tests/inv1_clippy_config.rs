#![forbid(unsafe_code)]
//! INV-1 (no hidden inputs): the crate's `clippy.toml` keeps every root ban,
//! adds the ambient-input bans, and the proof module names each one.
//!
//! The test reads only through `include_str!`, since the filesystem APIs it
//! guards are banned in this crate's own tests.

#[path = "support/clippy_config.rs"]
mod clippy_config;

use clippy_config::{
    ConfigRefusal, EXPECT_METHOD, EXPECT_TYPE, METHODS_KEY, PROOF_MODULE_DECL, Policy, TYPES_KEY,
    declares_proof_module, is_type_path, kind_of, missing_from, names_method, names_type, parsed,
    policy, proof_line_above,
};

const DB_CONFIG: &str = include_str!("../clippy.toml");
const ROOT_CONFIG: &str = include_str!("../../../../clippy.toml");
const PROOF: &str = include_str!("../src/clippy_paths_resolve.rs");
const LIB: &str = include_str!("../src/lib.rs");

/// The reason every INV-1 entry carries.
const REASON: &str = "INV-1: salsa queries are pure";

/// Every path INV-1 bans in `ipe_db`: 40 methods, then 5 types.
const INV1_PATHS: &[&str] = &[
    "std::fs::read",
    "std::fs::read_to_string",
    "std::fs::read_dir",
    "std::fs::read_link",
    "std::fs::metadata",
    "std::fs::symlink_metadata",
    "std::fs::canonicalize",
    "std::fs::exists",
    "std::fs::write",
    "std::fs::create_dir",
    "std::fs::create_dir_all",
    "std::fs::remove_file",
    "std::fs::remove_dir",
    "std::fs::remove_dir_all",
    "std::fs::rename",
    "std::fs::copy",
    "std::fs::hard_link",
    "std::fs::set_permissions",
    "std::path::Path::exists",
    "std::path::Path::try_exists",
    "std::path::Path::is_file",
    "std::path::Path::is_dir",
    "std::path::Path::is_symlink",
    "std::path::Path::metadata",
    "std::path::Path::symlink_metadata",
    "std::path::Path::read_dir",
    "std::path::Path::read_link",
    "std::path::Path::canonicalize",
    "std::path::absolute",
    "std::env::current_dir",
    "std::env::set_current_dir",
    "std::env::current_exe",
    "std::env::args",
    "std::env::args_os",
    "std::process::id",
    "std::io::stdin",
    "std::time::SystemTime::now",
    "std::time::SystemTime::elapsed",
    "std::time::Instant::now",
    "std::time::Instant::elapsed",
    "std::fs::File",
    "std::fs::OpenOptions",
    "std::fs::DirBuilder",
    "std::fs::ReadDir",
    "std::fs::DirEntry",
];

#[test]
fn the_crate_config_keeps_every_root_policy_line() {
    let root = parsed("the root `clippy.toml`", ROOT_CONFIG);
    let own = parsed("the crate `clippy.toml`", DB_CONFIG);
    let root_entries = root
        .iter()
        .filter(|item| item.array == Some(METHODS_KEY))
        .count();
    assert!(
        root_entries >= 10,
        "the root `clippy.toml` parsed to {root_entries} `{METHODS_KEY}` entries; the \
         superset check would pass on nothing"
    );
    let missing = missing_from(&root, &own);
    assert!(
        missing.is_empty(),
        "the crate `clippy.toml` replaces the root file, so it must repeat every root \
         policy line in the same array; missing: {missing:?}"
    );
}

#[test]
fn a_dropped_or_moved_root_line_is_reported_missing() {
    let entry = "{ path = \"std::process::abort\", reason = \"a\" },";
    let root_text = format!(
        "allow-unwrap-in-tests = true\n{METHODS_KEY} = [\n    {entry}\n]\n{TYPES_KEY} = [\n]\n"
    );
    let dropped_text =
        format!("allow-unwrap-in-tests = true\n{METHODS_KEY} = [\n]\n{TYPES_KEY} = [\n]\n");
    let moved_text = format!(
        "allow-unwrap-in-tests = true\n{METHODS_KEY} = [\n]\n{TYPES_KEY} = [\n    {entry}\n]\n"
    );
    let root = parsed("the synthetic root", &root_text);
    let dropped = parsed("the config that drops the entry", &dropped_text);
    let moved = parsed("the config that moves the entry", &moved_text);
    let lost = Policy {
        array: Some(METHODS_KEY),
        line: entry,
    };
    assert_eq!(missing_from(&root, &dropped), vec![lost]);
    assert_eq!(
        missing_from(&root, &moved),
        vec![lost],
        "an entry moved into another array still counts as missing from its own"
    );
    assert!(missing_from(&root, &root).is_empty());
    assert_eq!(
        policy(""),
        Ok(Vec::new()),
        "an empty config parses to nothing"
    );
}

#[test]
fn a_line_outside_the_closed_set_is_refused() {
    let entry = "{ path = \"std::fs::read\", reason = \"a\" },";
    let unclassified = [
        "allow-unwrap-in-tests=true\n".to_owned(),
        "[[disallowed-methods]]\npath = \"std::fs::read\"\n".to_owned(),
        "[table]\n".to_owned(),
        "\"std::fs::read\",\n".to_owned(),
        format!("{METHODS_KEY} = [\n    \"std::fs::read\",\n]\n"),
        format!("{METHODS_KEY} = [\n    {{ path = \"std::fs::read\" }}\n]\n"),
    ];
    for text in &unclassified {
        let refused = policy(text);
        assert!(
            matches!(refused, Err(ConfigRefusal::Unclassified { .. })),
            "an unclassifiable line parsed: {text:?} -> {refused:?}"
        );
    }
    assert!(matches!(
        policy(&format!("{entry}\n")),
        Err(ConfigRefusal::EntryOutsideArray { line: 1, .. })
    ));
    assert!(matches!(
        policy(&format!(
            "{METHODS_KEY} = [\nallow-unwrap-in-tests = true\n]\n"
        )),
        Err(ConfigRefusal::KeyInsideArray { line: 2, .. })
    ));
    assert!(matches!(
        policy("]\n"),
        Err(ConfigRefusal::CloseOutsideArray { line: 1 })
    ));
    assert!(matches!(
        policy(&format!("{METHODS_KEY} = [\n    {entry}\n")),
        Err(ConfigRefusal::UnclosedArray { key: METHODS_KEY })
    ));
}

#[test]
fn every_inv1_path_is_banned_and_proved() {
    assert_eq!(
        INV1_PATHS.len(),
        45,
        "INV-1 bans 40 methods and 5 types in `ipe_db`"
    );
    let own = parsed("the crate `clippy.toml`", DB_CONFIG);
    let proof_lines: Vec<&str> = PROOF.lines().map(str::trim).collect();
    for path in INV1_PATHS {
        let (array, expect) = kind_of(path);
        let entry = format!("{{ path = \"{path}\", reason = \"{REASON}\" }},");
        let wanted = Policy {
            array: Some(array),
            line: entry.as_str(),
        };
        assert_eq!(
            own.iter().filter(|item| **item == wanted).count(),
            1,
            "the crate `clippy.toml` must hold the INV-1 entry for `{path}` once, in its \
             `{array}` array"
        );
        assert_eq!(
            proof_line_above(&proof_lines, path).as_deref(),
            Some(expect),
            "`clippy_paths_resolve.rs` must name `{path}` with `{expect}` directly above it"
        );
    }
}

#[test]
fn the_proof_holds_one_expectation_per_inv1_path() {
    let types = INV1_PATHS.iter().filter(|p| is_type_path(p)).count();
    let methods = INV1_PATHS.iter().filter(|p| !is_type_path(p)).count();
    assert_eq!(
        PROOF.matches(EXPECT_METHOD).count(),
        methods,
        "one `{EXPECT_METHOD}` per banned method, and no other"
    );
    assert_eq!(
        PROOF.matches(EXPECT_TYPE).count(),
        types,
        "one `{EXPECT_TYPE}` per banned type, and no other"
    );
}

#[test]
fn the_proof_module_is_compiled_unconditionally() {
    assert!(
        declares_proof_module(LIB),
        "`src/lib.rs` must declare `{PROOF_MODULE_DECL}` once, unindented, at the crate \
         root, with no attribute on it; a `#[cfg(..)]` there disables every ban proof"
    );
}

#[test]
fn a_configured_or_nested_proof_module_is_refused() {
    let refused = [
        "",
        "#[cfg(any())]\nmod clippy_paths_resolve;",
        "#[cfg(any())]\n\n// note\nmod clippy_paths_resolve;",
        "#[cfg(\n    any()\n)]\nmod clippy_paths_resolve;",
        "#[cfg(any())] /* note */\nmod clippy_paths_resolve;",
        "#[cfg(any())] mod clippy_paths_resolve;",
        "    mod clippy_paths_resolve;",
        "mod outer {\nmod clippy_paths_resolve;\n}",
        "#[cfg(any())]\nmod outer {\n#![allow(dead_code)]\nmod clippy_paths_resolve;\n}",
        "mod clippy_paths_resolve;\nmod clippy_paths_resolve;",
        "#[cfg(any())] // ;\nmod clippy_paths_resolve;",
        "#![forbid(unsafe_code)] #[cfg(any())]\nmod clippy_paths_resolve;",
    ];
    for lib in refused {
        assert!(
            !declares_proof_module(lib),
            "a configured or nested proof module passed: {lib:?}"
        );
    }
    let accepted = [
        "mod clippy_paths_resolve;",
        "#![forbid(unsafe_code)]\n//! Doc.\n\nmod clippy_paths_resolve;\nmod metadata;",
        "mod a;\nmod clippy_paths_resolve;",
        "mod a {}\n\n// note\nmod clippy_paths_resolve;",
        "mod a; // trailing note\nmod clippy_paths_resolve;",
    ];
    for lib in accepted {
        assert!(
            declares_proof_module(lib),
            "a plain declaration was refused: {lib:?}"
        );
    }
}

#[test]
fn a_path_prefix_is_not_the_path() {
    assert!(names_method(
        "let _ = ::std::fs::read::<String>;",
        "std::fs::read"
    ));
    assert!(names_method(
        "let _ = ::std::env::current_dir;",
        "std::env::current_dir"
    ));
    assert!(!names_method(
        "let _ = ::std::fs::read_dir::<String>;",
        "std::fs::read"
    ));
    assert!(!names_method(
        "let _ = ::std::path::Path::exists;",
        "std::fs::exists"
    ));
    assert!(names_method(
        "let _ = <::a::C as ::std::os::unix::process::CommandExt>::exec;",
        "std::os::unix::process::CommandExt::exec"
    ));
    assert!(!names_method(
        "let _ = <::a::C as ::std::os::unix::process::CommandExt>::exec_naming;",
        "std::os::unix::process::CommandExt::exec"
    ));
    assert!(names_type(
        "let _: Option<::std::fs::File> = None;",
        "std::fs::File"
    ));
    assert!(!names_type(
        "let _: Option<::std::fs::FileType> = None;",
        "std::fs::File"
    ));
}
