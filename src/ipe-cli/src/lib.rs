#![forbid(unsafe_code)]
//! `ipe` — the command-line driver.
//!
//! Wires the pipeline end to end: read a `.ipe` entry file, run it through
//! [`ipe_parse`] → [`ipe_canon`] → [`ipe_types`] → [`ipe_lower`] → the
//! [`ipe_backend_rust`] emitter, write the emitted Cargo project, and vendor the
//! Ipe runtime module tree into it (a port of the copy step in the Haskell
//! compiler's `Ipe.Generate.Rust.Project`).
//!
//! Generated Rust projects do not depend on the runtime as a Cargo path crate;
//! instead `main.rs` declares `mod ipe_runtime;` and the runtime sources are
//! copied in beside it. The driver therefore must locate
//! `src/runtime/rust/src/` (the in-repo copy) and vendor it under
//! `<out>/src/ipe_runtime/`.
//!
//! Errors are typed ([`CliError`]); no operation panics or unwraps.

pub mod advisory;
pub mod agents_guide;
pub mod api_surface;
pub mod audit;
pub mod audit_native;
mod browser;
pub mod build_plan;
pub mod bundle_www;
mod cache;
mod cargo_step;
pub mod clean;
pub mod cli_args;
pub mod cli_docs;
pub mod cli_transcript;
mod commit_export;
mod compile_stack;
pub mod consent_source;
pub mod contained_path;
pub mod coverage;
pub mod delivery;
pub mod delivery_set;
pub mod dep_library;
pub mod dep_path;
pub mod diff;
pub mod doc;
pub mod doc_bundle;
pub mod doc_fence;
pub(crate) mod doc_index;
pub mod doc_pick;
pub mod doc_search;
pub(crate) mod doc_signature;
pub(crate) mod doc_term;
pub mod doc_terminal;
pub mod doc_type_search;
pub mod env_dir;
pub mod ffi;
mod file_lock;
pub mod fmt;
pub mod frame_reach;
pub mod health;
pub mod help;
pub mod help_page;
pub mod host_toolchain;
pub mod hot_classify;
pub mod index;
pub mod init;
pub mod io_bounded;
pub mod line_grammar;
pub mod lint;
pub mod lockfile;
pub mod login;
mod loopback_http;
pub mod loose_file;
mod lsp;
pub mod machine_output;
pub mod materialize;
pub mod native_ffi_consent;
pub mod net;
pub mod output_dir;
pub mod owner_trust;
pub mod pack;
pub mod package_manifest;
pub mod package_name;
mod path_role;
pub mod pinned_deps;
pub mod pkg;
pub mod program_name;
pub mod progress;
pub mod project;
pub mod project_root;
mod prompt_reply;
pub mod proven_dir;
pub mod publish;
pub mod published_version;
pub mod publisher;
pub mod pwa_icon;
pub mod registry;
pub mod remote_ingest;
pub mod resolve;
pub mod run_sandbox;
pub mod runtime_embed;
pub mod scratch;
pub mod screen;
pub mod secret_file;
pub mod signing;
pub mod solve;
mod source_snapshot;
pub mod ssh_signing_key;
pub mod style;
mod target_dir;
#[cfg(unix)]
mod terminate;
pub mod text;
pub mod threads;
pub mod toolchain;
pub mod unsafe_ack;
pub mod verb;
pub mod version_check;
pub mod wasi_run;
pub mod web_consent;
mod wrapper_manifest;
pub mod wrapper_source;
/// The embedded Ipê standard-library source now lives in the dependency-free
/// [`ipe_stdlib`] leaf crate so the WebAssembly frontend can share one copy.
/// Re-exported here so `crate::stdlib::…` call sites resolve unchanged.
pub use ipe_stdlib as stdlib;
pub use path_role::PathRole;
pub mod watch;

pub(crate) use std::collections::{BTreeMap, BTreeSet};
pub(crate) use std::fs;
pub(crate) use std::io::Write;
pub(crate) use std::path::{Path, PathBuf};

pub(crate) use ipe_diagnostics::{
    ALL_CODES, Applicability, Diagnostic, HelpLine, Suggestion, explain_page, render, render_json,
    title,
};
pub(crate) use ipe_intern::Interner;

// The type checker's interpolable scalar set and the runtime's sealed
// `IpeInterpolate` impl set name the same types in the same order: a drift
// breaks this crate's build instead of reaching an emitted `cargo` E0277.
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the interpolable set drifts from the runtime's sealed impl set, the interpolation SEAL [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    names_eq(
        &ipe_diagnostics::INTERPOLABLE_TYPES,
        &ipe_runtime_rust::stringify::INTERPOLABLE_IPE_TYPES,
    ),
    "the interpolable scalar set must match the runtime's IpeInterpolate impls"
);

// The compiler's show-leaf table and the runtime's show-row table name the
// same leaves with the same policies in the same order, and agree on the
// widest rendered tuple: a leaf the compiler shows is a leaf the runtime
// renders, and a drift on either side breaks this crate's build instead of
// reaching an emitted `cargo` E0277. A rendered text literal escapes with the
// lexer's own table, so what a failure message prints reads back as written.
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the show-leaf table drifts from the runtime's show rows, the stringify SEAL [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    shown_eq(
        &ipe_ir::SHOWN_LEAVES,
        &ipe_runtime_rust::stringify::SHOWN_RUNTIME_TYPES,
    ) && ipe_ir::MAX_SHOWN_TUPLE_ARITY == ipe_runtime_rust::stringify::MAX_SHOWN_TUPLE_ARITY
        && ipe_types::MAX_SHOWN_TUPLE_ARITY == ipe_ir::MAX_SHOWN_TUPLE_ARITY
        && escapes_eq(
            &ipe_syntax::ESCAPES,
            &ipe_runtime_rust::stringify::LITERAL_ESCAPES,
        ),
    "the compiler's show leaves and escapes must match the runtime's"
);

// The compiler admits a leaf into a serialised Model exactly when the runtime
// lists its type as serde, and the runtime pins each listed type to both traits:
// a drift breaks this crate's build instead of reaching an emitted `cargo` E0277.
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the serde leaf list drifts from the runtime's, the serde SEAL [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    names_eq(
        &ipe_ir::SERDE_LEAF_NAMES,
        &ipe_runtime_rust::stringify::SERDE_RUNTIME_TYPES,
    ),
    "the compiler's serde leaves must match the runtime's serde types"
);

/// Ordered element-wise equality of the two literal escape tables.
const fn escapes_eq(syntax: &[(char, char)], runtime: &[(char, char)]) -> bool {
    let (mut left, mut right) = (syntax, runtime);
    loop {
        match (left, right) {
            ([], []) => return true,
            ([(lletter, lvalue), left_rest @ ..], [(rletter, rvalue), right_rest @ ..]) => {
                if *lletter != *rletter || *lvalue != *rvalue {
                    return false;
                }
                left = left_rest;
                right = right_rest;
            }
            _ => return false,
        }
    }
}

/// Ordered element-wise equality of the two show tables, name and policy tag, in one pass.
const fn shown_eq(
    compiler: &[(&str, ipe_ir::ShowPolicy)],
    runtime: &[(&str, ipe_runtime_rust::stringify::ShowPolicy)],
) -> bool {
    let (mut left, mut right) = (compiler, runtime);
    loop {
        match (left, right) {
            ([], []) => return true,
            ([(lname, lpolicy), left_rest @ ..], [(rname, rpolicy), right_rest @ ..]) => {
                if !text::bytes_eq(lname.as_bytes(), rname.as_bytes())
                    || lpolicy.tag() != rpolicy.tag()
                {
                    return false;
                }
                left = left_rest;
                right = right_rest;
            }
            _ => return false,
        }
    }
}

/// Element-wise `&str`-slice equality in a `const` context.
const fn names_eq(a: &[&str], b: &[&str]) -> bool {
    match (a, b) {
        ([], []) => true,
        ([x, a_rest @ ..], [y, b_rest @ ..]) => {
            text::bytes_eq(x.as_bytes(), y.as_bytes()) && names_eq(a_rest, b_rest)
        }
        _ => false,
    }
}

// The resolver's `DbFailure` row and the runtime's `IpeDbFailure` name the
// same nullary constructors at the same dense indices: a constructor the type
// checker accepts in a `case` is a variant the emitted match can name, and a
// drift on either side breaks this crate's build instead of reaching an
// emitted `cargo` E0599 or E0004.
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the canon DbFailure row drifts from the runtime IpeDbFailure variants, the database-failure SEAL [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    nullary_union_eq(
        ipe_canon::builtins::BUILTIN_UNIONS,
        b"DbFailure",
        &ipe_runtime_rust::IpeDbFailure::ROWS,
    ),
    "the canon DbFailure row must match the runtime IpeDbFailure variants"
);

// The same agreement for the `Auth.verifyToken` refusal union: the resolver's
// `AuthError` row and the runtime's `IpeAuthError` name the same nullary
// constructors at the same dense indices.
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the canon AuthError row drifts from the runtime IpeAuthError variants, the token-refusal SEAL [ledger #boundary]
#[allow(clippy::assertions_on_constants)] // the constant IS the tripwire
const _: () = assert!(
    nullary_union_eq(
        ipe_canon::builtins::BUILTIN_UNIONS,
        b"AuthError",
        &ipe_runtime_rust::IpeAuthError::ROWS,
    ),
    "the canon AuthError row must match the runtime IpeAuthError variants"
);

/// Whether the `type_name` row of `unions` lists `runtime`'s
/// `(constructor name, discriminant)` rows in order, each nullary, with its
/// declaration index and its discriminant both equal to its position.
const fn nullary_union_eq(
    unions: &[ipe_canon::builtins::BuiltinUnion],
    type_name: &[u8],
    runtime: &[(&str, usize)],
) -> bool {
    let mut unions = unions;
    let ctors = loop {
        match unions {
            [] => return false,
            [union, rest @ ..] => {
                if text::bytes_eq(union.type_name.as_bytes(), type_name) {
                    break union.ctors;
                }
                unions = rest;
            }
        }
    };
    let (mut left, mut right, mut position) = (ctors, runtime, 0_usize);
    loop {
        match (left, right) {
            ([], []) => return true,
            (
                [(name, index, arity), left_rest @ ..],
                [(variant, discriminant), right_rest @ ..],
            ) => {
                if !text::bytes_eq(name.as_bytes(), variant.as_bytes())
                    || *index != position
                    || *discriminant != position
                    || *arity != 0
                {
                    return false;
                }
                position = match position.checked_add(1) {
                    Some(next) => next,
                    None => return false,
                };
                left = left_rest;
                right = right_rest;
            }
            _ => return false,
        }
    }
}

#[cfg(test)]
mod nullary_union_tests {
    use super::nullary_union_eq;
    use ipe_canon::builtins::BuiltinUnion;

    const fn union(ctors: &'static [(&'static str, usize, usize)]) -> BuiltinUnion {
        BuiltinUnion {
            type_name: "Pair",
            ctors,
            exhaust_union: true,
            qualified_home: None,
        }
    }

    const ROWS: [(&str, usize); 2] = [("First", 0), ("Second", 1)];

    /// The control: a row naming the runtime variants in order agrees.
    #[test]
    fn a_matching_row_agrees() {
        let unions = [union(&[("First", 0, 0), ("Second", 1, 0)])];
        assert!(nullary_union_eq(&unions, b"Pair", &ROWS));
    }

    /// Every drift the build-time assertion exists to catch is a disagreement.
    #[test]
    fn every_drift_disagrees() {
        type Drift<'a> = (&'a [BuiltinUnion], &'a [(&'a str, usize)], &'a str);
        let cases: [Drift; 6] = [
            (
                &[union(&[("Second", 0, 0), ("First", 1, 0)])],
                &ROWS,
                "a reordered row",
            ),
            (
                &[union(&[("First", 0, 0), ("Other", 1, 0)])],
                &ROWS,
                "a renamed constructor",
            ),
            (&[union(&[("First", 0, 0)])], &ROWS, "a shorter canon row"),
            (
                &[union(&[("First", 0, 0), ("Second", 1, 0)])],
                &[("First", 0)],
                "a shorter runtime row",
            ),
            (
                &[union(&[("First", 0, 0), ("Second", 1, 1)])],
                &ROWS,
                "a constructor with a payload",
            ),
            (
                &[union(&[("First", 0, 0), ("Second", 1, 0)])],
                &[("First", 0), ("Second", 2)],
                "a discriminant off its position",
            ),
        ];
        for (unions, runtime, why) in cases {
            assert!(!nullary_union_eq(unions, b"Pair", runtime), "{why}");
        }
    }

    /// A type name no row carries is a disagreement, never a vacuous match.
    #[test]
    fn an_absent_type_name_disagrees() {
        let unions = [union(&[("First", 0, 0), ("Second", 1, 0)])];
        assert!(!nullary_union_eq(&unions, b"Absent", &ROWS));
        assert!(!nullary_union_eq(&[], b"Pair", &[]));
    }
}

mod driver;

pub use driver::{
    AdvisoryVulnerablePayload, BuildOptions, CliError, INSTALL_SH_URL, ManifestHint,
    PackageFrontEnd, PackageSourceSet, RuntimeContext, RuntimeEmit, UPGRADE_TAG_FILE_ENV,
    UPGRADE_WRAPPED_ENV, apply_fixes, bluegreen_enabled, build, build_loose_file,
    build_loose_file_with_options, build_project, build_project_with_options, build_with_options,
    code_index, compile_prepared, create_source_root, emit_ir_text, explain_lookup, front_check,
    hot_appearance_enabled, infer_package_capabilities, infer_package_capabilities_in,
    report_failure, run_cli, run_upgrade, select_non_overlapping, verify_capabilities,
    watch_banner_enabled,
};
#[cfg(any(test, feature = "test-fixtures"))]
pub use driver::{emitted_bin_filename, emitted_bin_name};
#[cfg(any(test, feature = "test-fixtures"))]
pub use project_root::fixture::{
    BuiltFixture, RootFixture, build_fixture, build_fixture_for, build_fixture_with_options,
    build_held_fixture,
};
#[cfg(any(test, feature = "test-fixtures"))]
pub use project_root::golden::build_golden_dir;
// Crate-internal driver items reached as `crate::…` by sibling modules
// (`watch`, `pkg`, …). Kept `pub(crate)` so no originally-private helper widens
// to public API; the block above re-exports the genuine public surface as `pub`.
pub(crate) use driver::{
    DevMarkedCrate, find_manifest_for_ipe_file, read_progress_chunk, read_yes_no,
    read_yes_no_default, run_capabilities, run_fix, run_installer, run_package, run_test,
    run_type_check, run_verify, run_version, write_emitted_project,
};
