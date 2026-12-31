//! A vendored-runtime emit carries the runtime crate's root-level facts.
//!
//! The vendored runtime compiles inside the app crate, so clippy reads the app
//! crate's config, cargo runs the app crate's build script, and only the app
//! crate root takes an inner attribute. The emit therefore carries the runtime's
//! `clippy.toml` and `build.rs` at its root and, in `src/main.rs`, every
//! crate-root attribute of the runtime reading a cfg that script sets. The
//! dependency model needs none of them: the bundled runtime crate keeps its own.

#![forbid(unsafe_code)]

use ipe_backend::{Backend, EmittedProject};
use ipe_backend_rust::{RuntimeContentId, RuntimeDep, RustBackend};
use ipe_intern::Interner;
use ipe_ir::{ModPath, Module, Program, Target};

/// The runtime crate's `clippy.toml`, the byte-exact source of the vendored copy.
const RUNTIME_CLIPPY_TOML: &str = include_str!("../../../../runtime/rust/clippy.toml");

/// The runtime crate's build script, the byte-exact source of the vendored copy.
const RUNTIME_BUILD_RS: &str = include_str!("../../../../runtime/rust/build.rs");

/// The runtime crate root, whose cfg-reading attributes a vendored emit carries.
const RUNTIME_ROOT_RS: &str = include_str!("../../../../runtime/rust/src/mod.rs");

/// Build a body-free single-module `Program` plus the `Interner` that names it.
#[allow(clippy::expect_used)] // a fixed fixture cannot fail
fn minimal_program() -> (Program, Interner) {
    let mut interner = Interner::new();
    #[allow(clippy::expect_used)] // interning a fixed literal cannot fail
    let main = interner.intern("Main").expect("intern");
    let mut program = Program {
        imports_unsafe_submodule: false,
        imported_web_capabilities: std::collections::BTreeSet::new(),
        modules: vec![Module {
            name: ModPath(vec![main]),
            types: vec![],
            funcs: vec![],
            entry: None,
            records: vec![],
            uses_tea: false,
            uses_server: false,
            uses_http: false,
            uses_config: false,
            uses_compression: false,
            uses_csv: false,
            uses_cache: false,
            uses_encoding: false,
            uses_regex: false,
            uses_uuid: false,
            uses_random: false,
            uses_log: false,
            uses_decimal: false,
            uses_char_category: false,
            uses_crypto_core: false,
            uses_secret: false,
            uses_json: false,
            uses_crypto: false,
            uses_jwt: false,
            uses_url: false,
            uses_ui: false,
            uses_web: false,
            uses_tui: false,
            uses_console: false,
            uses_webview: false,
            uses_css: false,
            uses_auth: false,
            uses_principal: false,
            uses_websocket: false,
            uses_email: false,
            uses_locale: false,
            uses_time: false,
            uses_env_public: false,
            uses_db_operator: false,
            uses_debug: false,
            uses_ffi: false,
            uses_async_runtime: false,
        }],
    };
    entry::give_main(&mut program, &mut interner).expect("a `Main` fixture takes a `main`");
    (program, interner)
}

/// Emit the minimal program for `target`, vendored when `dep` is `None`.
#[allow(clippy::expect_used)] // emit-must-succeed is the test's precondition
fn emit(target: Target, dep: Option<RuntimeDep>) -> EmittedProject {
    let (program, interner) = minimal_program();
    RustBackend::new(&interner)
        .with_target(target)
        .with_runtime_dep(dep)
        .emit(&program)
        .expect("emit must succeed for a body-free program")
}

/// The dependency-model emit for `target`.
fn emit_dep_model(target: Target) -> EmittedProject {
    emit(
        target,
        Some(RuntimeDep::bundled(RuntimeContentId::from_digest_bytes(
            [0; 16],
        ))),
    )
}

/// Every runtime crate-root attribute reading a cfg the runtime build script
/// declares, derived from the two runtime files.
fn runtime_root_cfg_attrs() -> Vec<&'static str> {
    let cfgs: Vec<&str> = RUNTIME_BUILD_RS
        .lines()
        .filter_map(|line| line.split_once("rustc-check-cfg=cfg("))
        .filter_map(|(_, rest)| rest.split_once(')').map(|(name, _)| name))
        .collect();
    let attrs: Vec<&str> = RUNTIME_ROOT_RS
        .lines()
        .filter(|line| {
            line.strip_prefix("#![cfg_attr(")
                .and_then(|rest| rest.split_once(','))
                .is_some_and(|(cfg, _)| cfgs.contains(&cfg))
        })
        .collect();
    assert!(
        !attrs.is_empty(),
        "precondition: the runtime crate root reads a build-script cfg of {cfgs:?}"
    );
    attrs
}

/// The native vendored emit carries the runtime `clippy.toml` byte-for-byte at its root.
#[test]
fn native_vendored_emit_carries_runtime_clippy_toml() {
    assert_eq!(
        emit(Target::Native, None)
            .files
            .get("clippy.toml")
            .map(String::as_str),
        Some(RUNTIME_CLIPPY_TOML),
        "a native vendored emit must carry the runtime clippy.toml verbatim"
    );
}

/// The wasm vendored emit carries the runtime `clippy.toml` byte-for-byte at its root.
#[test]
fn wasm_vendored_emit_carries_runtime_clippy_toml() {
    assert_eq!(
        emit(Target::WasmClient, None)
            .files
            .get("clippy.toml")
            .map(String::as_str),
        Some(RUNTIME_CLIPPY_TOML),
        "a wasm vendored emit must carry the runtime clippy.toml verbatim"
    );
}

/// The native vendored emit carries the runtime build script byte-for-byte.
#[test]
fn native_vendored_emit_carries_the_runtime_build_script() {
    assert_eq!(
        emit(Target::Native, None)
            .files
            .get("build.rs")
            .map(String::as_str),
        Some(RUNTIME_BUILD_RS),
        "a native vendored emit must carry the runtime build.rs verbatim"
    );
}

/// The wasm vendored emit carries the runtime build script byte-for-byte.
#[test]
fn wasm_vendored_emit_carries_the_runtime_build_script() {
    assert_eq!(
        emit(Target::WasmClient, None)
            .files
            .get("build.rs")
            .map(String::as_str),
        Some(RUNTIME_BUILD_RS),
        "a wasm vendored emit must carry the runtime build.rs verbatim"
    );
}

/// Each vendored crate root carries every runtime root attribute that reads a
/// build-script cfg.
#[test]
fn vendored_crate_root_carries_every_runtime_root_cfg_attr() {
    for target in [Target::Native, Target::WasmClient] {
        let project = emit(target, None);
        let main = project
            .files
            .get("src/main.rs")
            .map(String::as_str)
            .unwrap_or_default();
        for attr in runtime_root_cfg_attrs() {
            assert!(
                main.lines().any(|line| line == attr),
                "the vendored src/main.rs ({target:?}) must carry `{attr}`:\n{main}"
            );
        }
    }
}

/// A dependency-model emit adds no root `clippy.toml`, build script, or cfg
/// attribute: the runtime dep keeps its own.
#[test]
fn dep_model_emits_carry_no_vendored_root_files() {
    for target in [Target::Native, Target::WasmClient] {
        let project = emit_dep_model(target);
        for path in ["clippy.toml", "build.rs"] {
            assert!(
                !project.files.contains_key(path),
                "a dependency-model emit ({target:?}) must not add a root {path}"
            );
        }
        let main = project
            .files
            .get("src/main.rs")
            .map(String::as_str)
            .unwrap_or_default();
        for attr in runtime_root_cfg_attrs() {
            assert!(
                !main.lines().any(|line| line == attr),
                "a dependency-model src/main.rs ({target:?}) must not carry `{attr}`"
            );
        }
    }
}

#[path = "support/entry.rs"]
mod entry;
