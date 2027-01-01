//! Layer-3 red-team tests for the wasm security gate: the emitted `Cargo.toml`
//! for a `--target wasm` build MUST NOT contain any server-side dep (`tokio`,
//! `axum`, `sqlx`, `reqwest`) or activate any server-feature flag (`server`,
//! `db`, `live`), and MUST keep the browser-glue entry crate (`wasm-bindgen`)
//! the emitted `#[wasm_bindgen(start)]` references.
//!
//! Two emit shapes are covered:
//!
//!   • the dependency model (the default `ipe dev build --target wasm` shape): the
//!     runtime is a path dependency selected by the `wasm-client` feature floor,
//!     so the security-forbidden crates are absent from the app manifest and
//!     pulled (only their wasm-safe subset) transitively by that feature. The
//!     browser-glue crates (`web-sys`, `js-sys`, …) live in the runtime crate's
//!     own wasm32 `[target]` table, NOT the app manifest.
//!   • the vendored fallback (`IPE_RUNTIME_VENDORED=1`): the closed
//!     `WASM_CARGO_TOML` template declares every dependency non-optional, so the
//!     browser-glue crates appear directly and the forbidden crates are absent by
//!     construction. Its `[features]` table is rendered from the runtime feature
//!     registry, and its `[lints.rust]` check-cfg list names every runtime
//!     feature it leaves off — `server` among them — which cargo cannot select.
//!
//! The checks read the PARSED manifest: every dependency table (top-level and per
//! target), every `package` rename, and the `[features]` table with its `default`
//! and implication lists. A name in a comment or in the check-cfg list is no
//! violation; a forbidden crate or native feature anywhere cargo would select it
//! is. Construction alone is not an asserted contract — a future edit that
//! inadvertently adds one would pass every other test — so this file makes that
//! contract machine-checked over BOTH shapes.

use ipe_backend::Backend;
use ipe_backend_rust::{RuntimeContentId, RuntimeDep, RustBackend};
use ipe_intern::Interner;
use ipe_ir::{ModPath, Module, Program, Target};

/// The emitter refuses a kernel its target has no denotation for.
mod target_kernel_backstop;

/// Build the minimal `Program` + the `Interner` used to construct it.
/// Returns both because `RustBackend` borrows the interner for symbol resolution.
#[allow(clippy::expect_used)] // a fixed fixture cannot fail
fn minimal_wasm_program() -> (Program, Interner) {
    let mut interner = Interner::new();
    #[allow(clippy::expect_used)]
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

/// The dependency-model wasm manifest — the DEFAULT `ipe dev build --target wasm`
/// shape: the app crate declares the runtime as a path dependency feature-gated
/// by the `wasm-client` floor.
fn emit_wasm_dep_cargo_toml() -> String {
    let (program, interner) = minimal_wasm_program();
    #[allow(clippy::expect_used)] // emit-must-succeed is the test's precondition
    RustBackend::new(&interner)
        .with_target(Target::WasmClient)
        .with_runtime_dep(Some(RuntimeDep::bundled(
            RuntimeContentId::from_digest_bytes([0; 16]),
        )))
        .emit(&program)
        .expect("emit must succeed for a body-free wasm dep-model program")
        .cargo_toml
}

/// The vendored-fallback wasm manifest — the closed `WASM_CARGO_TOML` template
/// with every dependency non-optional.
fn emit_wasm_vendored_cargo_toml() -> String {
    let (program, interner) = minimal_wasm_program();
    #[allow(clippy::expect_used)] // emit-must-succeed is the test's precondition
    RustBackend::new(&interner)
        .with_target(Target::WasmClient)
        .emit(&program)
        .expect("emit must succeed for a body-free wasm vendored program")
        .cargo_toml
}

/// Every wasm-forbidden server-side crate — none may appear in EITHER emitted
/// manifest. `tokio`/`mio` need OS threads + epoll; `axum`/`sqlx`/`reqwest` pull
/// them transitively. Their presence would break the `wasm32-unknown-unknown`
/// build (THE SEAL) and, for `sqlx`/`reqwest`, link a credential path.
const FORBIDDEN_CRATES: &[&str] = &["tokio", "axum", "sqlx", "reqwest"];

/// The runtime features no vendored wasm manifest may declare, default or imply:
/// every server, database, network-client, process, desktop and debugger surface
/// the vendored native template declares, each with no browser denotation.
const VENDORED_NATIVE_FEATURES: &[&str] = &[
    "server",
    "web",
    "live",
    "tokio",
    "db",
    "db-sqlite",
    "db-postgres",
    "db-operator",
    "redis_store",
    "http_client",
    "websocket_client",
    "email",
    "tui",
    "webview",
    "webview-shell",
    "debugger",
    "control-wire",
];

/// The runtime features the dep-model wasm manifest may never select: each is a
/// native tokio/axum surface with no wasm denotation.
const DEP_NATIVE_FEATURES: &[&str] = &["server", "web", "db", "async", "http_client"];

/// The dependency-table kinds cargo reads, top-level and per target.
const DEPENDENCY_KINDS: &[&str] = &["dependencies", "dev-dependencies", "build-dependencies"];

/// Every dependency table of `doc`, each with the header naming it.
///
/// A dependency key holding anything but a table is an error, never skipped.
fn dependency_tables(doc: &toml::Table) -> Result<Vec<(String, &toml::Table)>, String> {
    fn as_table(header: String, value: &toml::Value) -> Result<(String, &toml::Table), String> {
        value
            .as_table()
            .ok_or_else(|| format!("{header} is a table"))
            .map(|table| (header, table))
    }
    let mut tables = Vec::new();
    for kind in DEPENDENCY_KINDS {
        if let Some(value) = doc.get(*kind) {
            tables.push(as_table(format!("[{kind}]"), value)?);
        }
    }
    if let Some(targets) = doc.get("target") {
        let targets = targets.as_table().ok_or("`target` is a table")?;
        for (cfg, body) in targets {
            let body = body
                .as_table()
                .ok_or_else(|| format!("`target.{cfg}` is a table"))?;
            for kind in DEPENDENCY_KINDS {
                if let Some(value) = body.get(*kind) {
                    tables.push(as_table(format!("[target.'{cfg}'.{kind}]"), value)?);
                }
            }
        }
    }
    Ok(tables)
}

/// The native names one feature-list entry turns on: a `dep:` crate, the
/// dependency of a `dep/feature` entry, and a feature.
fn entry_violations(entry: &str, native_features: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    if let Some(krate) = entry.strip_prefix("dep:") {
        if FORBIDDEN_CRATES.contains(&krate) {
            found.push(format!("crate `{krate}`"));
        }
    } else if let Some((dep, feature)) = entry.split_once('/') {
        let dep = dep.trim_end_matches('?');
        if FORBIDDEN_CRATES.contains(&dep) {
            found.push(format!("crate `{dep}`"));
        }
        if native_features.contains(&feature) {
            found.push(format!("feature `{feature}`"));
        }
    } else if native_features.contains(&entry) {
        found.push(format!("feature `{entry}`"));
    }
    found
}

/// The string entries of a feature list, or an error naming `owner`.
fn feature_list<'a>(owner: &str, list: &'a toml::Value) -> Result<Vec<&'a str>, String> {
    list.as_array()
        .ok_or_else(|| format!("{owner} lists names"))?
        .iter()
        .map(|entry| {
            entry
                .as_str()
                .ok_or_else(|| format!("{owner} lists only strings"))
        })
        .collect()
}

/// How a wasm manifest reaches a native surface, one line per violation.
///
/// Reads the parsed manifest, so a name in prose or in the `[lints.rust]`
/// check-cfg list (known to rustc, never selectable) is no violation: a
/// forbidden crate under any dependency table by key or `package` rename, a
/// native feature a dependency selects, and a native feature `[features]`
/// declares, lists in `default`, or implies.
fn native_surface(manifest: &str, native_features: &[&str]) -> Result<Vec<String>, String> {
    let doc: toml::Table = manifest
        .parse()
        .map_err(|e| format!("the manifest parses: {e}"))?;
    let mut found = Vec::new();
    for (header, deps) in dependency_tables(&doc)? {
        for (key, spec) in deps {
            if FORBIDDEN_CRATES.contains(&key.as_str()) {
                found.push(format!("{header} names crate `{key}`"));
            }
            if let Some(package) = spec.get("package") {
                let package = package
                    .as_str()
                    .ok_or_else(|| format!("{header} `{key}` names its package as a string"))?;
                if FORBIDDEN_CRATES.contains(&package) {
                    found.push(format!("{header} `{key}` renames crate `{package}`"));
                }
            }
            if let Some(features) = spec.get("features") {
                for entry in feature_list(&format!("{header} `{key}`"), features)? {
                    if native_features.contains(&entry) {
                        found.push(format!("{header} `{key}` selects feature `{entry}`"));
                    }
                }
            }
        }
    }
    if let Some(features) = doc.get("features") {
        let features = features.as_table().ok_or("`features` is a table")?;
        for (name, list) in features {
            if native_features.contains(&name.as_str()) {
                found.push(format!("[features] declares `{name}`"));
            }
            for entry in feature_list(&format!("feature `{name}`"), list)? {
                for what in entry_violations(entry, native_features) {
                    found.push(format!("[features] `{name}` turns on {what}"));
                }
            }
        }
    }
    Ok(found)
}

/// The dep-model wasm manifest keeps `wasm-bindgen` (the `#[wasm_bindgen(start)]`
/// entry macro the app references by path) and selects the runtime's
/// `wasm-client` floor — the browser module set (and its glue crates: `web-sys`,
/// `js-sys`, …) is pulled transitively by that feature, not declared in the app
/// manifest.
#[test]
fn wasm_dep_manifest_keeps_wasm_bindgen_and_selects_wasm_client() {
    let toml = emit_wasm_dep_cargo_toml();
    assert!(
        toml.contains("wasm-bindgen"),
        "wasm dep-model Cargo.toml must declare wasm-bindgen (the entry macro);\ngot:\n{toml}"
    );
    assert!(
        toml.contains("package = \"ipe-runtime-rust\""),
        "wasm dep-model Cargo.toml must declare the ipe_runtime path dependency;\ngot:\n{toml}"
    );
    assert!(
        toml.contains("\"wasm-client\""),
        "wasm dep-model Cargo.toml must select the `wasm-client` floor feature;\ngot:\n{toml}"
    );
}

/// No server-side crate may appear in the dep-model wasm manifest — the app crate
/// declares only the runtime + `wasm-bindgen` + `serde`, and the runtime's
/// `wasm-client` feature graph excludes tokio/axum/sqlx/reqwest entirely.
#[test]
fn wasm_dep_manifest_excludes_server_crates() {
    let toml = emit_wasm_dep_cargo_toml();
    assert_eq!(
        native_surface(&toml, &[]),
        Ok(Vec::new()),
        "wasm dep-model Cargo.toml must name no server-side crate (SEAL breach);\ngot:\n{toml}"
    );
}

/// The dep-model wasm manifest must not select any server-side runtime feature.
/// The `wasm-client` floor is the ONLY feature the app selects; a drift that
/// unioned `web`/`server`/`db` (their native tokio/axum backends) would break the
/// wasm32 build.
#[test]
fn wasm_dep_manifest_selects_only_the_wasm_floor() {
    let toml = emit_wasm_dep_cargo_toml();
    assert_eq!(
        native_surface(&toml, DEP_NATIVE_FEATURES),
        Ok(Vec::new()),
        "wasm dep-model Cargo.toml must select no native runtime feature (a native \
         tokio/axum surface has no wasm denotation);\ngot:\n{toml}"
    );
    let planted = toml.replacen("\"wasm-client\"", "\"wasm-client\", \"server\"", 1);
    assert_ne!(
        planted, toml,
        "precondition: the manifest selects `wasm-client`"
    );
    let found = native_surface(&planted, DEP_NATIVE_FEATURES).unwrap_or_default();
    assert!(
        found
            .iter()
            .any(|line| line.ends_with("selects feature `server`")),
        "a dependency selecting `server` is reported: {found:?}"
    );
}

/// The emitted crate type must be `cdylib` — a native `bin` cannot be loaded by
/// the browser's WebAssembly runtime.
#[test]
fn wasm_dep_manifest_is_cdylib() {
    let toml = emit_wasm_dep_cargo_toml();
    assert!(
        toml.contains("cdylib"),
        "wasm dep-model Cargo.toml must declare crate-type = [\"cdylib\"];\ngot:\n{toml}"
    );
}

/// The emitted manifest must detach from any ancestor workspace so `cargo build
/// --target wasm32-unknown-unknown` inside the emitted dir is hermetic.
#[test]
fn wasm_dep_manifest_detaches_from_workspace() {
    let toml = emit_wasm_dep_cargo_toml();
    assert!(
        toml.contains("[workspace]"),
        "wasm dep-model Cargo.toml must include a bare [workspace] section;\ngot:\n{toml}"
    );
}

// ── the vendored fallback keeps the same security floor ────────────────────

/// The vendored fallback manifest MUST name `wasm-bindgen` and `web-sys` (both
/// direct in the closed template) — without them the `cdylib` produces no JS glue
/// and the runtime sink cannot reach the DOM.
#[test]
fn wasm_vendored_manifest_contains_glue_crates() {
    let toml = emit_wasm_vendored_cargo_toml();
    for want in ["wasm-bindgen", "web-sys"] {
        assert!(
            toml.contains(want),
            "wasm vendored Cargo.toml must declare {want};\ngot:\n{toml}"
        );
    }
}

/// The vendored fallback manifest selects no native surface: no server-side
/// crate under any dependency table, by key or `package` rename, and no
/// [`VENDORED_NATIVE_FEATURES`] name declared, defaulted or implied.
///
/// The `[lints.rust]` check-cfg list names every runtime feature the crate
/// leaves off, `server` and `tokio` among them; rustc knows those names and
/// cargo cannot select them, so they are no violation.
#[test]
fn wasm_vendored_manifest_selects_no_native_surface() {
    let toml = emit_wasm_vendored_cargo_toml();
    assert!(
        toml.contains("\"server\"") && toml.contains("\"tokio\""),
        "precondition: the check-cfg list names the native features the crate leaves off:\n{toml}"
    );
    assert_eq!(
        native_surface(&toml, VENDORED_NATIVE_FEATURES),
        Ok(Vec::new()),
        "wasm vendored Cargo.toml must select no native surface (SEAL breach);\ngot:\n{toml}"
    );
    let planted = [
        (
            format!("{toml}\n[target.'cfg(unix)'.dependencies]\ntokio = \"1\"\n"),
            "[target.'cfg(unix)'.dependencies] names crate `tokio`",
        ),
        (
            toml.replacen(
                "\n[dependencies]\n",
                "\n[dependencies]\nrt = { package = \"tokio\", version = \"1\" }\n",
                1,
            ),
            "[dependencies] `rt` renames crate `tokio`",
        ),
        (
            toml.replacen("\n[features]\n", "\n[features]\nserver = []\n", 1),
            "[features] declares `server`",
        ),
        (
            toml.replacen("\ndefault = [", "\ndefault = [\"server\", ", 1),
            "[features] `default` turns on feature `server`",
        ),
        (
            toml.replacen("\n[features]\n", "\n[features]\nhttp_client = []\n", 1),
            "[features] declares `http_client`",
        ),
        (
            toml.replacen("\ndefault = [", "\ndefault = [\"db-sqlite\", ", 1),
            "[features] `default` turns on feature `db-sqlite`",
        ),
    ];
    for (manifest, want) in &planted {
        assert_ne!(manifest, &toml, "precondition: the fixture plants `{want}`");
        let found = native_surface(manifest, VENDORED_NATIVE_FEATURES);
        assert!(
            found
                .as_ref()
                .is_ok_and(|lines| lines.iter().any(|line| line == want)),
            "a planted native surface is reported as `{want}`: {found:?}"
        );
    }
}

#[path = "support/entry.rs"]
mod entry;
