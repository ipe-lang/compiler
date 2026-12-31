#![forbid(unsafe_code)]
//! The descriptor floor: the crate's `clippy.toml` keeps every root ban, adds
//! the raw process starts, and the proof module names each `std` one.

#[path = "../../db/tests/support/clippy_config.rs"]
mod clippy_config;

use clippy_config::{
    EXPECT_METHOD, METHODS_KEY, Policy, declares_proof_module, kind_of, missing_from, parsed,
    proof_line_above,
};

const SANDBOX_CONFIG: &str = include_str!("../clippy.toml");
const ROOT_CONFIG: &str = include_str!("../../../../clippy.toml");
const PROOF: &str = include_str!("../src/clippy_paths_resolve.rs");
const LIB: &str = include_str!("../src/lib.rs");

/// The reason every raw-start entry carries.
const REASON: &str = "descriptor floor: a child inherits every descriptor not close-on-exec; \
                      start it through `JailLaunch` or `ipe_runtime_rust::system::spawn_hardened`";

/// The `std` starts this crate can name, each proved to resolve: the path, and
/// whether its entry tolerates a target without it.
const PROVED_STARTS: &[(&str, bool)] = &[
    ("std::process::Command::spawn", false),
    ("std::process::Command::status", false),
    ("std::process::Command::output", false),
    ("std::os::unix::process::CommandExt::exec", true),
    ("std::os::unix::process::CommandExt::pre_exec", true),
];

/// The `tokio` starts, banned ahead of the dependency: the crate has none, so
/// no proof can name them.
const UNPROVED_STARTS: &[&str] = &[
    "tokio::process::Command::spawn",
    "tokio::process::Command::status",
    "tokio::process::Command::output",
    "tokio::process::Command::pre_exec",
];

/// How often the config holds the entry banning `path`, in its array.
fn entries(own: &[Policy<'_>], path: &str, allow_invalid: bool) -> usize {
    let tail = if allow_invalid {
        ", allow-invalid = true"
    } else {
        ""
    };
    let entry = format!("{{ path = \"{path}\", reason = \"{REASON}\"{tail} }},");
    let wanted = Policy {
        array: Some(kind_of(path).0),
        line: entry.as_str(),
    };
    own.iter().filter(|item| **item == wanted).count()
}

#[test]
fn the_crate_config_keeps_every_root_policy_line() {
    let root = parsed("the root `clippy.toml`", ROOT_CONFIG);
    let own = parsed("the crate `clippy.toml`", SANDBOX_CONFIG);
    assert!(
        root.iter().any(|item| item.array == Some(METHODS_KEY)),
        "the root `clippy.toml` parsed to no `{METHODS_KEY}` entry; the superset check \
         would pass on nothing"
    );
    let missing = missing_from(&root, &own);
    assert!(
        missing.is_empty(),
        "the crate `clippy.toml` replaces the root file, so it must repeat every root \
         policy line in the same array; missing: {missing:?}"
    );
}

#[test]
fn every_raw_process_start_is_banned_and_the_std_ones_proved() {
    let own = parsed("the crate `clippy.toml`", SANDBOX_CONFIG);
    let proof_lines: Vec<&str> = PROOF.lines().map(str::trim).collect();
    for &(path, allow_invalid) in PROVED_STARTS {
        assert_eq!(
            entries(&own, path, allow_invalid),
            1,
            "the crate `clippy.toml` must ban `{path}` once"
        );
        assert_eq!(
            proof_line_above(&proof_lines, path).as_deref(),
            Some(EXPECT_METHOD),
            "`clippy_paths_resolve.rs` must name `{path}` with `{EXPECT_METHOD}` directly above it"
        );
    }
    for path in UNPROVED_STARTS {
        assert_eq!(
            entries(&own, path, true),
            1,
            "the crate `clippy.toml` must ban `{path}` once"
        );
    }
}

#[test]
fn the_proof_module_is_compiled_unconditionally() {
    assert!(
        declares_proof_module(LIB),
        "`src/lib.rs` must declare `mod clippy_paths_resolve;` once, unindented, at the \
         crate root, with no attribute on it; a `#[cfg(..)]` there disables every ban proof"
    );
}
