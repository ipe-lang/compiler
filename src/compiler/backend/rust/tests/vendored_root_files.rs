//! A vendored-runtime emit carries the runtime crate's own root facts.
//!
//! The vendored runtime compiles inside the app crate, so the app crate root
//! stands in for the runtime crate root:
//! - clippy reads the app crate's config, so the runtime `clippy.toml` sits at
//!   the emitted root, or every runtime `#[expect(clippy::disallowed_*)]`
//!   escape would be an unfulfilled expectation;
//! - the runtime `build.rs` sits at the emitted root, the one declarer and
//!   setter of the custom cfgs the runtime tests (`ipe_asan`), and no vendored
//!   manifest declares a custom cfg beside it;
//! - every runtime `mod.rs` inner attribute consuming a build-script cfg sits
//!   at the top of `src/main.rs`, since the vendored tree replaces `mod.rs`.
//!
//! The dependency model needs none of these: the bundled runtime crate keeps
//! its own beside its own `Cargo.toml`.

#![forbid(unsafe_code)]

use ipe_backend::Backend;
use ipe_backend_rust::{RuntimeContentId, RuntimeDep, RustBackend};
use ipe_intern::Interner;
use ipe_ir::{ModPath, Module, Program, Target};

/// The runtime crate's `clippy.toml`, the byte-exact source of the vendored copy.
const RUNTIME_CLIPPY_TOML: &str = include_str!("../../../../runtime/rust/clippy.toml");

/// The runtime crate's build script, the byte-exact source of the vendored copy.
const RUNTIME_BUILD_RS: &str = include_str!("../../../../runtime/rust/build.rs");

/// The runtime crate root, whose build-script-cfg attributes a vendored root carries.
const RUNTIME_MOD_RS: &str = include_str!("../../../../runtime/rust/src/mod.rs");

/// Build a body-free single-module `Program` plus the `Interner` that names it.
#[allow(clippy::expect_used)] // a fixed fixture cannot fail
fn minimal_program() -> (Program, Interner) {
    let mut interner = Interner::new();
    #[allow(clippy::expect_used)] // interning a fixed literal cannot fail
    let main = interner.intern("Main").expect("intern");
    let mut program = Program {
        imports_unsafe_submodule: false,
        imported_web_capabilities: std::collections::BTreeSet::new(),
        effect_demands: Vec::new(),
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

/// Emit the minimal program for `target`, vendored when `dep` is `None`, and return its files.
fn emitted_files(
    target: Target,
    dep: Option<RuntimeDep>,
) -> std::collections::BTreeMap<String, String> {
    let (program, interner) = minimal_program();
    #[allow(clippy::expect_used)] // emit-must-succeed is the test's precondition
    let project = RustBackend::new(&interner)
        .with_target(target)
        .with_runtime_dep(dep)
        .emit(&program)
        .expect("emit must succeed for a body-free program");
    project
        .files
        .iter()
        .map(|(path, text)| (path.as_str().to_owned(), text.clone()))
        .collect()
}

/// Emit the minimal program for `target`, vendored when `dep` is `None`, and return the root `clippy.toml`.
fn emitted_root_clippy_toml(target: Target, dep: Option<RuntimeDep>) -> Option<String> {
    emitted_files(target, dep).remove("clippy.toml")
}

/// A dependency-model runtime for the fixture emit.
const fn dep() -> RuntimeDep {
    RuntimeDep::bundled(RuntimeContentId::from_digest_bytes([0; 16]))
}

/// The custom cfg names `build_rs` declares through `cargo::rustc-check-cfg`.
fn build_script_cfgs(build_rs: &str) -> Vec<String> {
    build_rs
        .lines()
        .filter(|l| l.contains("rustc-check-cfg="))
        .flat_map(|l| l.split("cfg(").skip(1))
        .filter_map(|rest| {
            rest.split_once([')', ','])
                .map(|(name, _)| name.trim().to_owned())
        })
        .collect()
}

/// The inner `#![cfg_attr(<cfg>, ..)]` lines of `mod_rs` whose predicate names
/// one of `cfgs`, trimmed.
fn root_cfg_attrs(mod_rs: &str, cfgs: &[String]) -> Vec<String> {
    mod_rs
        .lines()
        .map(str::trim)
        .filter(|line| {
            line.strip_prefix("#![cfg_attr(")
                .and_then(|rest| rest.split_once(','))
                .is_some_and(|(predicate, _)| {
                    predicate
                        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                        .any(|word| cfgs.iter().any(|cfg| cfg == word))
                })
        })
        .map(str::to_owned)
        .collect()
}

/// The runtime crate-root attributes a vendored `src/main.rs` must carry.
fn required_root_attrs() -> Vec<String> {
    let cfgs = build_script_cfgs(RUNTIME_BUILD_RS);
    assert!(
        cfgs.iter().any(|c| c == "ipe_asan"),
        "precondition: the runtime build script declares `ipe_asan`: {cfgs:?}"
    );
    let attrs = root_cfg_attrs(RUNTIME_MOD_RS, &cfgs);
    assert!(
        !attrs.is_empty(),
        "precondition: the runtime crate root consumes a build-script cfg"
    );
    attrs
}

/// The native vendored emit carries the runtime `clippy.toml` byte-for-byte at its root.
#[test]
fn native_vendored_emit_carries_runtime_clippy_toml() {
    let got = emitted_root_clippy_toml(Target::Native, None);
    assert_eq!(
        got.as_deref(),
        Some(RUNTIME_CLIPPY_TOML),
        "a native vendored emit must carry the runtime clippy.toml verbatim"
    );
}

/// The wasm vendored emit carries the runtime `clippy.toml` byte-for-byte at its root.
#[test]
fn wasm_vendored_emit_carries_runtime_clippy_toml() {
    let got = emitted_root_clippy_toml(Target::WasmClient, None);
    assert_eq!(
        got.as_deref(),
        Some(RUNTIME_CLIPPY_TOML),
        "a wasm vendored emit must carry the runtime clippy.toml verbatim"
    );
}

/// A dependency-model emit adds no root `clippy.toml`: the runtime dep keeps its own.
#[test]
fn dep_model_emits_carry_no_root_clippy_toml() {
    for target in [Target::Native, Target::WasmClient] {
        let got = emitted_root_clippy_toml(target, Some(dep()));
        assert!(
            got.is_none(),
            "a dependency-model emit must not add a root clippy.toml"
        );
    }
}

/// Both vendored emits carry the runtime build script byte-for-byte at their root.
#[test]
fn vendored_emits_carry_the_runtime_build_script() {
    for target in [Target::Native, Target::WasmClient] {
        let got = emitted_files(target, None).remove("build.rs");
        assert_eq!(
            got.as_deref(),
            Some(RUNTIME_BUILD_RS),
            "a {target:?} vendored emit must carry the runtime build.rs verbatim"
        );
    }
}

/// Both vendored crate roots carry every runtime crate-root attribute that
/// consumes a build-script cfg, before any item.
#[test]
fn vendored_crate_root_carries_every_runtime_root_cfg_attr() {
    let required = required_root_attrs();
    for target in [Target::Native, Target::WasmClient] {
        let files = emitted_files(target, None);
        #[allow(clippy::expect_used)] // every emit writes its crate root
        let main_rs = files
            .get("src/main.rs")
            .expect("a vendored emit writes src/main.rs");
        let leading: Vec<&str> = main_rs
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .take_while(|line| line.starts_with("#!["))
            .collect();
        for attr in &required {
            assert!(
                leading.contains(&attr.as_str()),
                "a {target:?} vendored src/main.rs must open with `{attr}`; leading inner \
                 attributes: {leading:?}"
            );
        }
    }
}

/// A dependency-model emit carries no root build script and no crate-root
/// attribute of the runtime: the bundled runtime crate keeps both.
#[test]
fn dependency_model_emit_carries_no_root_build_script_or_attr() {
    let required = required_root_attrs();
    for target in [Target::Native, Target::WasmClient] {
        let files = emitted_files(target, Some(dep()));
        assert!(
            !files.contains_key("build.rs"),
            "a {target:?} dependency-model emit must not add a root build.rs"
        );
        for (path, text) in &files {
            for attr in &required {
                assert!(
                    !text.lines().any(|line| line.trim() == attr),
                    "a {target:?} dependency-model emit must not carry `{attr}` ({path})"
                );
            }
        }
    }
}

/// The attribute scan keys on the cfg a predicate names, nested or not.
#[test]
fn root_cfg_attr_scan_reads_the_predicate() {
    let cfgs = build_script_cfgs(
        "println!(\"cargo::rustc-check-cfg=cfg(ipe_asan)\");\nprintln!(\"cargo::rustc-cfg=ipe_asan\");",
    );
    assert_eq!(cfgs, ["ipe_asan"]);
    let mod_rs = "#![cfg_attr(ipe_asan, feature(sanitize))]\n\
                  #![cfg_attr(not(ipe_asan), allow(x))]\n\
                  #![cfg_attr(test, allow(ipe_asan))]\n\
                  #![allow(unused)]\n";
    assert_eq!(
        root_cfg_attrs(mod_rs, &cfgs),
        [
            "#![cfg_attr(ipe_asan, feature(sanitize))]",
            "#![cfg_attr(not(ipe_asan), allow(x))]"
        ]
    );
}

#[path = "support/entry.rs"]
mod entry;
