//! `--target wasm` build gates (spec: `docs/adr/0005-delivery-shapes-runtimes-hosts-targets.md`).
//!
//! Layer 1 — a server-only kernel the client entry reaches fails at compile
//! time with IPE-N0029 (`NameError::ServerOnlyKernelForWasm`), never at cargo
//! time and never as a runtime stub; one only an unreached definition names is
//! neither refused nor emitted. Layer 3 — the emitted wasm project's
//! manifest is the closed cdylib template: no tokio/axum/sqlx/reqwest, no
//! `server`/`db`/`live` feature. The full browser proof (cargo build to
//! `.wasm` + a Playwright interaction) lives in the examples flow
//! (`examples/wasm/counter`).

use std::path::{Path, PathBuf};

use e2e_support::target::{self, BuildTarget, IsolationReason};
use ipe::{BuildOptions, CliError};

fn scratch(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    e2e_support::scratch::fresh(&dir);
    dir
}

/// Like [`scratch`] but appends the process id so concurrent or back-to-back
/// test invocations never share the same output tree.
///
/// Used for tests that spawn an external process (e.g. `cargo check`) that
/// reads from the scratch directory: without isolation a previous invocation's
/// subprocess can still be reading files while a new `scratch` call wipes and
/// rewrites the directory, producing a window where `mod.rs` declares modules
/// whose source files do not yet exist.
fn scratch_isolated(name: &str) -> PathBuf {
    let dir =
        PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}_{}", std::process::id()));
    e2e_support::scratch::fresh(&dir);
    dir
}

#[allow(clippy::expect_used)] // test helper: a failed fixture setup IS the failure
fn write_fixture(source: &str) -> ipe::RootFixture {
    ipe::RootFixture::main(source).expect("write the project fixture")
}

/// The manifest field serving the browser bundle at the base `/app`.
const APP_BASE_FIELD: &str = r#"delivery = { browser = { basePath = "/app" } }"#;

/// A project of `source` whose manifest serves the browser bundle at `/app`.
#[allow(clippy::expect_used)] // a failed fixture write is the test failure
fn write_fixture_at_app_base(source: &str) -> ipe::RootFixture {
    let tree = ipe::project_root::SourceTree::main(source).field(APP_BASE_FIELD);
    ipe::RootFixture::from_tree(&tree).expect("write the project fixture")
}

/// The emitted text after the first `call` in `main_rs`, leading whitespace
/// dropped: the call's first argument opens it.
fn first_arg_of<'a>(main_rs: &'a str, call: &str) -> Option<&'a str> {
    main_rs.split_once(call).map(|(_, rest)| rest.trim_start())
}

fn wasm_options(intent: ipe_backend_rust::BuildIntent) -> BuildOptions {
    BuildOptions {
        target: ipe_ir::Target::WasmClient,
        intent,
        ..BuildOptions::default()
    }
}

fn build_wasm(fixture: &ipe::RootFixture, out: &Path) -> Result<(), CliError> {
    build_wasm_for(fixture, out, ipe_backend_rust::BuildIntent::Release)
}

/// Emit `fixture` for the browser under `intent`.
fn build_wasm_for(
    fixture: &ipe::RootFixture,
    out: &Path,
    intent: ipe_backend_rust::BuildIntent,
) -> Result<(), CliError> {
    let runtime = e2e_support::require_runtime().into_path_buf();
    ipe::build_fixture_with_options(fixture, out, &runtime, &wasm_options(intent)).map(drop)
}

/// Every emitted `.rs` file under `out/src`, concatenated: a function lives in
/// `main.rs` or in a per-module file, so an absence check must read them all.
fn emitted_sources(out: &Path) -> Result<String, Box<dyn std::error::Error>> {
    let mut all = String::new();
    let mut pending = vec![out.join("src")];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let path = entry?.path();
            if path.is_dir() {
                pending.push(path);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                all.push_str(&std::fs::read_to_string(&path)?);
            }
        }
    }
    Ok(all)
}

/// Whether `rustc` lists `wasm32-unknown-unknown`.
///
/// An emitted-crate check under `IPE_E2E` asserts it: `rust-toolchain.toml`
/// pins the target, so its absence is a broken environment, never a skip.
fn wasm32_installed() -> bool {
    std::process::Command::new("rustc")
        .args(["--print", "target-list"])
        .output()
        .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("wasm32-unknown-unknown"))
}

/// `cargo check --target wasm32-unknown-unknown` on the emitted crate at `out`,
/// refusing a failure and every warning the runtime or the app crate prints.
///
/// The check goes through [`e2e_support::checked_build`], so an
/// `unexpected_cfgs` warning (a runtime gate naming a feature the manifest does
/// not know) fails it like a type error. The external `cargo check` builds into
/// `target` — the caller's own isolated tree, reused across every call it makes
/// (e.g. a loop over several fixtures), so the wasm dependency graph compiles
/// once and stays warm within that one test. Paired with the
/// `wasm-external-cargo` serialization group (`.config/nextest.toml`) every
/// caller joins, only one wasm `cargo check` runs at a time, so it never
/// contends the global cargo registry lock with a concurrent build.
///
/// # Errors
/// Returns the build's refusal: cargo's stderr, or every owned warning.
fn cargo_check_wasm(
    label: &str,
    out: &Path,
    runtime: &Path,
    target: &BuildTarget,
) -> Result<String, String> {
    let mut cmd = target::cargo_command(target);
    cmd.args(["check", "--target", "wasm32-unknown-unknown"])
        .env("IPE_RUNTIME_DIR", runtime);
    e2e_support::checked_build(cmd, label, out)
}

/// A pure `Ipe.Ui` TEA app: the smallest program the wasm target accepts.
const PURE_UI_APP: &str = "module Main exposing (main)\n\
         import Ipe.String as String\n\
         import Ipe.Tea.Web exposing (tea)\n\
         import Ipe.Tea.Web.Cmd as Cmd\n\
         import Ipe.Tea.Web.Sub as Sub\n\
         import Ipe.Ui as Ui\n\
         \n\
         type Page = CounterPage\n\
         type Msg = Increment\n\
         type alias Model = { count : Int }\n\
         \n\
         init : WebReq -> ( Model, Cmd Msg )\n\
         init _req = ( { count = 0 }, Cmd.none )\n\
         \n\
         update : Msg -> Model -> ( Model, Cmd Msg )\n\
         update msg model =\n\
         \x20   case msg of\n\
         \x20       Increment -> ( { model | count = model.count + 1 }, Cmd.none )\n\
         \n\
         subscriptions : Model -> Sub Msg\n\
         subscriptions _model = Sub.none\n\
         \n\
         view : Model -> Element Msg\n\
         view model =\n\
         \x20   Ui.button [] { onPress = Just Increment, label = Ui.text (String.fromInt model.count) }\n\
         \n\
         main =\n\
         \x20   tea\n\
         \x20       { init = init\n\
         \x20       , update = update\n\
         \x20       , view = view\n\
         \x20       , subscriptions = subscriptions\n\
         \x20       , routes = []\n\
         \x20       , notFound = CounterPage\n\
         \x20       }\n";

/// Under a `/app` mount base the shell loads `boot.js`, the glue and the
/// module from absolute URLs under the base, so a deep-link reload still boots;
/// no page-relative `./` URL remains. The client entry is handed the same base
/// first (R-6), so its links and `req.path` sit under it too.
#[test]
fn wasm_shell_urls_derive_from_base() -> Result<(), Box<dyn std::error::Error>> {
    let out = build_shell("wasm_shell_app_base", "/app")?;
    let index = std::fs::read_to_string(out.join("www/index.html"))?;
    let boot = std::fs::read_to_string(out.join("www/boot.js"))?;
    assert!(index.contains("src=\"/app/boot.js\""), "{index}");
    assert!(
        boot.contains("import init from \"/app/pkg/ipe_app.js\";"),
        "{boot}"
    );
    assert!(
        boot.contains("module_or_path: \"/app/pkg/ipe_app_bg.wasm\""),
        "{boot}"
    );
    assert!(!index.contains("./"), "{index}");
    assert!(!boot.contains("./"), "{boot}");
    let main_rs = std::fs::read_to_string(out.join("src/main.rs"))?;
    assert!(
        first_arg_of(&main_rs, "ipe_runtime::wasm::wasm_app(")
            .is_some_and(|rest| rest.starts_with("\"/app\",")),
        "the client entry must mount under the manifest's `/app`:\n{main_rs}"
    );
    Ok(())
}

/// A project that declares no browser delivery has its wasm shell at the root.
#[test]
fn a_project_without_browser_delivery_serves_its_shell_at_the_root()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = scratch("wasm_shell_no_delivery_root");
    let fixture = write_fixture(PURE_UI_APP);
    let out = dir.join("out");
    build_wasm(&fixture, &out).map_err(|e| format!("{e:?}"))?;
    let index = std::fs::read_to_string(out.join("www/index.html"))?;
    assert!(index.contains("src=\"/boot.js\""), "{index}");
    Ok(())
}

/// The root mount base keeps the shell URLs at `/`.
#[test]
fn wasm_shell_urls_sit_at_the_root() -> Result<(), Box<dyn std::error::Error>> {
    let out = build_shell("wasm_shell_root_base", "")?;
    let index = std::fs::read_to_string(out.join("www/index.html"))?;
    let boot = std::fs::read_to_string(out.join("www/boot.js"))?;
    assert!(index.contains("src=\"/boot.js\""), "{index}");
    assert!(
        boot.contains("import init from \"/pkg/ipe_app.js\";"),
        "{boot}"
    );
    Ok(())
}

/// Build [`PURE_UI_APP`] for the wasm target under the manifest's
/// `delivery.browser.basePath` `base` (`""` is the root, no field) and return
/// the output directory.
fn build_shell(name: &str, base: &str) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = scratch(name);
    let tree = ipe::project_root::SourceTree::main(PURE_UI_APP);
    let tree = if base.is_empty() {
        tree
    } else {
        tree.field(&format!(
            "delivery = {{ browser = {{ basePath = \"{base}\" }} }}"
        ))
    };
    let fixture = ipe::RootFixture::from_tree(&tree)?;
    let out = dir.join("out");
    let runtime = e2e_support::require_runtime().into_path_buf();
    ipe::build_fixture_with_options(
        &fixture,
        &out,
        &runtime,
        &wasm_options(ipe_backend_rust::BuildIntent::Release),
    )
    .map_err(|e| format!("{e:?}"))?;
    Ok(out)
}

/// The server-side crates no browser manifest may link.
const NATIVE_CRATES: &[&str] = &["tokio", "axum", "sqlx", "reqwest", "rustls"];

/// Every crate `manifest` links: each key and `package` rename of every
/// dependency table, top-level and per target.
fn linked_crates(manifest: &str) -> Result<Vec<String>, String> {
    const KINDS: [&str; 3] = ["dependencies", "dev-dependencies", "build-dependencies"];
    let doc: toml::Table = manifest
        .parse()
        .map_err(|e| format!("manifest parses: {e}"))?;
    let mut scopes = vec![&doc];
    if let Some(targets) = doc.get("target") {
        let targets = targets.as_table().ok_or("`target` is a table")?;
        for body in targets.values() {
            scopes.push(body.as_table().ok_or("each `target.<cfg>` is a table")?);
        }
    }
    let mut linked = Vec::new();
    for scope in scopes {
        for kind in KINDS {
            let Some(deps) = scope.get(kind) else {
                continue;
            };
            for (key, spec) in deps.as_table().ok_or("a dependency table is a table")? {
                linked.push(key.clone());
                if let Some(package) = spec.get("package") {
                    linked.push(package.as_str().ok_or("`package` is a string")?.to_owned());
                }
            }
        }
    }
    Ok(linked)
}

/// `manifest` links no [`NATIVE_CRATES`] entry. Reads the parsed tables, so a
/// name in a comment or in the `[lints.rust]` check-cfg list is no link.
#[allow(clippy::panic)] // test assertion helper: a native link IS the failure
fn assert_links_no_native_crate(manifest: &str) {
    match linked_crates(manifest) {
        Ok(linked) => {
            for absent in NATIVE_CRATES {
                assert!(
                    !linked.iter().any(|name| name == absent),
                    "wasm manifest must not link `{absent}`:\n{manifest}"
                );
            }
        }
        Err(e) => panic!("{e}:\n{manifest}"),
    }
}

/// A crate linked by key, by rename, or under a target table is found; a
/// name only a comment or the check-cfg list spells is not.
#[test]
fn linked_crates_reads_tables_not_text() -> Result<(), String> {
    let manifest = "[dependencies]\nrt = { package = \"tokio\", version = \"1\" }\n\
                    [target.'cfg(unix)'.dependencies]\naxum = \"0.8\"\n\
                    # sqlx is not linked\n\
                    [lints.rust]\nunexpected_cfgs = { level = \"warn\", check-cfg = \
                    ['cfg(feature, values(\"reqwest\"))'] }\n";
    let linked = linked_crates(manifest)?;
    for name in ["rt", "tokio", "axum"] {
        assert!(linked.iter().any(|l| l == name), "{name} in {linked:?}");
    }
    for name in ["sqlx", "reqwest"] {
        assert!(!linked.iter().any(|l| l == name), "{name} in {linked:?}");
    }
    Ok(())
}

/// A pure `Ipe.Ui` TEA app compiles under the wasm target, and the emitted
/// project is the browser cdylib shape (Layer 3: dependency floor).
#[test]
fn pure_ui_app_emits_wasm_project() {
    let dir = scratch("wasm_gate_green");
    let fixture = write_fixture(PURE_UI_APP);
    let out = dir.join("out");
    build_wasm(&fixture, &out).expect("pure Ipe.Ui app must build under --target wasm");

    let manifest = std::fs::read_to_string(out.join("Cargo.toml")).expect("emitted manifest");
    assert!(manifest.contains("crate-type = [\"cdylib\"]"), "{manifest}");
    assert!(manifest.contains("wasm-bindgen"), "{manifest}");
    assert_links_no_native_crate(&manifest);
    let mod_rs =
        std::fs::read_to_string(out.join("src/ipe_runtime/mod.rs")).expect("emitted mod.rs");
    // `task` IS present as of M4 (the module's pure future-combinator half —
    // `Task.map`/`andThen`/… — has no tokio dependency; the tokio-bound half
    // stays `cfg(not(target_arch = "wasm32"))` INSIDE the file — see
    // `task.rs`'s module doc). `live`/`db`/`server` stay genuinely absent —
    // no substitute, no module declared.
    for absent in ["pub mod live;", "pub mod db;", "pub mod server;"] {
        assert!(
            !mod_rs.contains(absent),
            "wasm runtime module set must not declare `{absent}`:\n{mod_rs}"
        );
    }
    assert!(mod_rs.contains("pub mod wasm;"), "{mod_rs}");
    assert!(mod_rs.contains("pub mod task;"), "{mod_rs}");
    // The pure routing module is present (shared with the server; no tokio/axum).
    assert!(mod_rs.contains("pub mod route"), "{mod_rs}");
    // The static browser shell is emitted beside the crate.
    assert!(out.join("www/index.html").is_file());
    assert!(out.join("www/boot.js").is_file());
    let index = std::fs::read_to_string(out.join("www/index.html")).expect("shell");
    assert!(index.contains("wasm-unsafe-eval"), "{index}");
    assert!(
        !index.contains(" 'unsafe-eval'"),
        "no bare JS unsafe-eval token:\n{index}"
    );
}

/// The `ipe_main` return type under `--target wasm` renders as `IpeTask<()>`,
/// not `ipe_runtime::tea::WebApp`.
///
/// `ipe_runtime::tea::WebApp` is a native-only type absent from the
/// `wasm32-unknown-unknown` target; the emitted `ipe_main()` must return
/// `IpeTask<()>` so the deferred `ipe_runtime::wasm::run_start` entry type-checks and
/// `cargo build --target wasm32-unknown-unknown` succeeds. The body correctly
/// calls `ipe_runtime::wasm::wasm_app`; only the declared return type was wrong
/// before the fix in `emit_types.rs`. This test guards that exact regression.
#[test]
fn wasm_web_app_ipe_main_return_type_is_ipe_task() {
    let dir = scratch("wasm_gate_ipe_main_ret");
    let fixture = write_fixture(
        "module Main exposing (main)\n\
         import Ipe.String as String\n\
         import Ipe.Tea.Web exposing (tea)\n\
         import Ipe.Tea.Web.Cmd as Cmd\n\
         import Ipe.Tea.Web.Sub as Sub\n\
         import Ipe.Ui as Ui\n\
         \n\
         type Msg = Increment\n\
         type alias Model = { count : Int }\n\
         \n\
         init : WebReq -> ( Model, Cmd Msg )\n\
         init _req = ( { count = 0 }, Cmd.none )\n\
         \n\
         update : Msg -> Model -> ( Model, Cmd Msg )\n\
         update msg model =\n\
         \x20   case msg of\n\
         \x20       Increment -> ( { model | count = model.count + 1 }, Cmd.none )\n\
         \n\
         subscriptions : Model -> Sub Msg\n\
         subscriptions _model = Sub.none\n\
         \n\
         view : Model -> Element Msg\n\
         view model =\n\
         \x20   Ui.button [] { onPress = Just Increment, label = Ui.text (String.fromInt model.count) }\n\
         \n\
         main =\n\
         \x20   tea\n\
         \x20       { init = init\n\
         \x20       , update = update\n\
         \x20       , view = view\n\
         \x20       , subscriptions = subscriptions\n\
         \x20       , routes = []\n\
         \x20       , notFound = Increment\n\
         \x20       }\n",
    );
    let out = dir.join("out");
    build_wasm(&fixture, &out).expect("Web.tea must emit under --target wasm");

    let main_rs = std::fs::read_to_string(out.join("src/main.rs")).expect("emitted main.rs");

    // The fix: `WebApp` under `WasmClient` renders as `IpeTask<()>`.
    // A regression restores `ipe_runtime::tea::WebApp`, which does not exist
    // on `wasm32-unknown-unknown` and causes E0425 at cargo time.
    assert!(
        main_rs.contains("IpeTask"),
        "`ipe_main` return type must contain `IpeTask` on the wasm target:\n{main_rs}"
    );
    assert!(
        !main_rs.contains("ipe_runtime::tea::WebApp"),
        "`ipe_main` must NOT render the native-only `ipe_runtime::tea::WebApp` \
         on the wasm target (causes E0425 on wasm32):\n{main_rs}"
    );
    // The body must call the wasm entry-point, not the native web_app.
    assert!(
        main_rs.contains("ipe_runtime::wasm::wasm_app"),
        "`ipe_main` body must call `ipe_runtime::wasm::wasm_app` on the wasm target:\n{main_rs}"
    );
    assert!(
        first_arg_of(&main_rs, "ipe_runtime::wasm::wasm_app(")
            .is_some_and(|rest| rest.starts_with("\"\",")),
        "a client served at the root mounts under the empty base:\n{main_rs}"
    );
}

/// A routed `Web.tea`: the Model has a `page` field and `routes` is non-empty.
const ROUTED_APP: &str = "module Main exposing (main)\n\
     import Ipe.String as String\n\
     import Ipe.Tea.Web exposing (tea, route)\n\
     import Ipe.Tea.Web.Cmd as Cmd\n\
     import Ipe.Tea.Web.Sub as Sub\n\
     import Ipe.Ui as Ui\n\
     \n\
     type Page = Home | About\n\
     type Msg = NoOp\n\
     type alias Model = { page : Page, count : Int }\n\
     \n\
     init : WebReq -> ( Model, Cmd Msg )\n\
     init _req = ( { page = Home, count = 0 }, Cmd.none )\n\
     \n\
     update : Msg -> Model -> ( Model, Cmd Msg )\n\
     update msg model =\n\
     \x20   case msg of\n\
     \x20       NoOp -> ( model, Cmd.none )\n\
     \n\
     subscriptions : Model -> Sub Msg\n\
     subscriptions _model = Sub.none\n\
     \n\
     view : Model -> Element Msg\n\
     view _model = Ui.text \"hello\"\n\
     \n\
     main =\n\
     \x20   tea\n\
     \x20       { init = init\n\
     \x20       , update = update\n\
     \x20       , view = view\n\
     \x20       , subscriptions = subscriptions\n\
     \x20       , routes = [ route \"/\" Home, route \"/about\" About ]\n\
     \x20       , notFound = Home\n\
     \x20       }\n";

/// [`ROUTED_APP`] with `onNavigate`, so `set_page` shares `update`.
const ROUTED_ON_NAVIGATE_APP: &str = "module Main exposing (main)\n\
     import Ipe.String as String\n\
     import Ipe.Tea.Web exposing (tea, route)\n\
     import Ipe.Tea.Web.Cmd as Cmd\n\
     import Ipe.Tea.Web.Sub as Sub\n\
     import Ipe.Ui as Ui\n\
     \n\
     type Page = Home | About\n\
     type Msg = Navigate Page\n\
     type alias Model = { page : Page, count : Int }\n\
     \n\
     init : WebReq -> ( Model, Cmd Msg )\n\
     init _req = ( { page = Home, count = 0 }, Cmd.none )\n\
     \n\
     update : Msg -> Model -> ( Model, Cmd Msg )\n\
     update msg model =\n\
     \x20   case msg of\n\
     \x20       Navigate page -> ( { model | page = page }, Cmd.none )\n\
     \n\
     subscriptions : Model -> Sub Msg\n\
     subscriptions _model = Sub.none\n\
     \n\
     view : Model -> Element Msg\n\
     view _model = Ui.text \"hello\"\n\
     \n\
     main =\n\
     \x20   tea\n\
     \x20       { init = init\n\
     \x20       , update = update\n\
     \x20       , view = view\n\
     \x20       , subscriptions = subscriptions\n\
     \x20       , routes = [ route \"/\" Home, route \"/about\" About ]\n\
     \x20       , notFound = Home\n\
     \x20       , onNavigate = Navigate\n\
     \x20       }\n";

/// A routed `Web.tea` (Model has a `page` field, `routes` non-empty) emits
/// `wasm_app_routed` under `--target wasm`. The emitted manifest must have the
/// same closed cdylib shape as the non-routed app, and the emitted `main.rs`
/// must call `wasm_app_routed`, not `wasm_app`.
#[test]
fn routed_web_app_emits_wasm_app_routed() {
    let dir = scratch("wasm_gate_routed");
    let fixture = write_fixture(ROUTED_APP);
    let out = dir.join("out");
    build_wasm(&fixture, &out).expect("routed Web.tea must build under --target wasm");

    let manifest = std::fs::read_to_string(out.join("Cargo.toml")).expect("emitted manifest");
    assert!(manifest.contains("crate-type = [\"cdylib\"]"), "{manifest}");
    assert!(manifest.contains("wasm-bindgen"), "{manifest}");
    assert_links_no_native_crate(&manifest);

    let main_rs = std::fs::read_to_string(out.join("src/main.rs")).expect("emitted main.rs");
    assert!(
        main_rs.contains("wasm_app_routed"),
        "a routed wasm app must call `wasm_app_routed`, got:\n{main_rs}"
    );
    assert!(
        first_arg_of(&main_rs, "wasm_app_routed(").is_some_and(|rest| rest.starts_with("\"\",")),
        "a client served at the root mounts under the empty base:\n{main_rs}"
    );
    assert!(
        !main_rs.contains("WasmRoutedApp"),
        "routed wasm app must not emit a WasmRoutedApp error:\n{main_rs}"
    );

    let mod_rs =
        std::fs::read_to_string(out.join("src/ipe_runtime/mod.rs")).expect("emitted mod.rs");
    assert!(
        mod_rs.contains("pub mod route"),
        "wasm runtime mod.rs must expose `route` for `Route::new`:\n{mod_rs}"
    );
}

/// R-6: a routed client whose manifest serves it at `/app` is handed that base
/// as its entry's first argument, so it locates the address bar below `/app`
/// and commits every page's URL under it.
#[test]
fn routed_web_app_mounts_under_the_manifest_base() {
    let dir = scratch("wasm_gate_routed_app_base");
    let fixture = write_fixture_at_app_base(ROUTED_APP);
    let out = dir.join("out");
    build_wasm(&fixture, &out).expect("routed Web.tea at `/app` must build under --target wasm");

    let main_rs = std::fs::read_to_string(out.join("src/main.rs")).expect("emitted main.rs");
    assert!(
        first_arg_of(&main_rs, "wasm_app_routed(")
            .is_some_and(|rest| rest.starts_with("\"/app\",")),
        "the routed entry must mount under the manifest's `/app`:\n{main_rs}"
    );
}

/// A routed wasm app with `onNavigate` evaluates `update` once and shares it
/// between the runtime entry and the generated `set_page`.
#[test]
fn routed_web_app_with_on_navigate_emits_update_once() {
    let dir = scratch("wasm_gate_routed_on_navigate");
    let fixture = write_fixture(ROUTED_ON_NAVIGATE_APP);
    let out = dir.join("out");
    build_wasm(&fixture, &out)
        .expect("routed Web.tea with onNavigate must build under --target wasm");

    let main_rs = std::fs::read_to_string(out.join("src/main.rs")).expect("emitted main.rs");
    assert_eq!(
        main_rs
            .matches("let __update_shared = ::std::sync::Arc::new(")
            .count(),
        1,
        "onNavigate present ⇒ `update` is emitted once and shared, got:\n{main_rs}"
    );
}

/// THE ROUTED SEAL: a routed `Web.tea` emitted for the browser must
/// `cargo check` for `wasm32-unknown-unknown`. The emitter spells the runtime's
/// `wasm_app_routed` signature (its `RoutedPages` argument and the `set_page`
/// and `render` closures) by hand, so an emitter/runtime drift is an
/// ipe-exit-0-then-cargo-fail only this build can see. Both `set_page` shapes
/// are built: the record update, and the shared `update` an `onNavigate`
/// routes through.
///
/// Each shape builds under both intents, so the development on-set
/// (`dev-posture`) compiles too, and the check refuses every warning, so a
/// runtime gate naming a feature the manifest does not know fails it.
///
/// Gated on `IPE_E2E=1` (needs a working cargo); under it a missing wasm target
/// is a failure, never a skip.
#[test]
#[allow(clippy::expect_used)] // test setup: a failed emit IS the failure
#[allow(clippy::panic)] // a test-environment setup failure fails the test with its cause
fn routed_web_app_compiles_for_wasm() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    assert!(
        wasm32_installed(),
        "IPE_E2E needs the `wasm32-unknown-unknown` target `rust-toolchain.toml` pins"
    );
    let runtime = e2e_support::require_runtime().into_path_buf();
    // ONE isolated tree, reused by every build below: the wasm dependency
    // graph compiles once and stays warm across this test's own loop.
    let isolated = target::isolated(IsolationReason::ForeignTriple);
    let Ok(isolated) = isolated else {
        panic!("isolated build target: {isolated:?}")
    };
    let build_target = BuildTarget::Isolated(isolated);
    for intent in [
        ipe_backend_rust::BuildIntent::Release,
        ipe_backend_rust::BuildIntent::Development,
    ] {
        for (name, source, at_app_base) in [
            ("wasm_routed_seal", ROUTED_APP, false),
            (
                "wasm_routed_on_navigate_seal",
                ROUTED_ON_NAVIGATE_APP,
                false,
            ),
            ("wasm_routed_app_base_seal", ROUTED_APP, true),
        ] {
            let label = format!("{name}_{intent:?}");
            let fixture = if at_app_base {
                write_fixture_at_app_base(source)
            } else {
                write_fixture(source)
            };
            let out = scratch_isolated(&label).join("out");
            build_wasm_for(&fixture, &out, intent)
                .expect("a routed Web.tea must emit under --target wasm");
            let checked = cargo_check_wasm(&label, &out, &runtime, &build_target);
            assert!(
                checked.is_ok(),
                "the emitted routed wasm crate `{label}` must `cargo check` for \
                 wasm32-unknown-unknown without a warning (the emitted \
                 `wasm_app_routed` call must match the runtime signature):\n{}",
                checked.as_ref().err().map_or("", String::as_str)
            );
        }
    }
}

/// Naming a server-only kernel under `--target wasm` is a compile error
/// (IPE-N0029) — the kernel has no denotation, so no secret can gain a
/// client consumer and no cargo-time failure can occur (THE SEAL).
#[test]
#[allow(clippy::panic)] // test assertion: a non-pipeline error variant IS the failure
fn server_only_kernel_fails_at_compile_time() {
    let dir = scratch("wasm_gate_red");
    let fixture = write_fixture(
        "module Main exposing (main)\n\
         import Ipe.File as File\n\
         import Ipe.Path as Path\n\
         import Ipe.Task as Task\n\
         \n\
         main =\n\
         \x20   case Path.fromString \"/etc/passwd\" of\n\
         \x20       Ok p -> File.readFile p\n\
         \x20       Err e -> Task.fail e\n",
    );
    let out = dir.join("out");
    let err = build_wasm(&fixture, &out).expect_err("File.readFile must be denied under wasm");
    let CliError::Pipeline { diag, .. } = err else {
        panic!("expected a pipeline diagnostic, got: {err:?}");
    };
    let rendered = format!("{diag:?}");
    assert!(
        rendered.contains("ServerOnlyKernelForWasm"),
        "expected IPE-N0029 ServerOnlyKernelForWasm, got: {rendered}"
    );
}

/// `Ipe.Process` is a server-only subprocess capability: naming `Process.run`
/// under `--target wasm` is a compile error (IPE-N0029), so no browser bundle
/// can ever spawn a child process and no cargo-time failure can occur (THE
/// SEAL). Sibling of `server_only_kernel_fails_at_compile_time` for the new
/// subprocess axis.
#[test]
#[allow(clippy::panic)] // test assertion: a non-pipeline error variant IS the failure
fn process_run_is_denied_under_wasm() {
    let dir = scratch("wasm_gate_process_red");
    let fixture = write_fixture(
        "module Main exposing (main)\n\
         import Ipe.Process as Process\n\
         import Ipe.Task as Task\n\
         \n\
         main =\n\
         \x20   Process.run \"ls\" []\n",
    );
    let out = dir.join("out");
    let err = build_wasm(&fixture, &out).expect_err("Process.run must be denied under wasm");
    let CliError::Pipeline { diag, .. } = err else {
        panic!("expected a pipeline diagnostic, got: {err:?}");
    };
    let rendered = format!("{diag:?}");
    assert!(
        rendered.contains("ServerOnlyKernelForWasm"),
        "expected IPE-N0029 ServerOnlyKernelForWasm, got: {rendered}"
    );
}

/// The same subprocess program builds cleanly for the native target — the gate
/// is target-keyed, not a global restriction.
#[test]
fn process_run_still_builds_natively() {
    let dir = scratch("wasm_gate_process_native_ok");
    let fixture = write_fixture(
        "module Main exposing (main)\n\
         import Ipe.Process as Process\n\
         import Ipe.Task as Task\n\
         \n\
         main =\n\
         \x20   Process.run \"ls\" []\n",
    );
    let out = dir.join("out");
    let runtime = e2e_support::require_runtime().into_path_buf();
    ipe::build_fixture_with_options(&fixture, &out, &runtime, &BuildOptions::default())
        .expect("native build of Process.run must stay green");
}

/// M5 Layer 2 (IPE-N0030): a client entry that transitively imports a
/// server-classified module (never names the server kernel itself) fails
/// with the EXACT import chain — `Main(client) -> View(shared) ->
/// Data(server: imports File.readFile)` — not just "not allowed". End-to-end
/// through the real multi-module build pipeline (not just the
/// `ipe_canon::module_classify` unit tests).
#[test]
#[allow(clippy::panic)] // test assertion: a non-pipeline error variant IS the failure
fn transitive_server_import_fails_naming_the_exact_chain() {
    let dir = scratch("wasm_gate_transitive_chain");
    let tree = ipe::project_root::SourceTree::new()
        .module(
            "Data",
            "module Data exposing (load)\n\
             import Ipe.File as File\n\
             import Ipe.Path as Path\n\
             import Ipe.Task as Task\n\
             \n\
             load : Task Error String\n\
             load =\n\
             \x20   case Path.fromString \"/etc/passwd\" of\n\
             \x20       Ok p -> File.readFile p\n\
             \x20       Err e -> Task.fail e\n",
        )
        .module(
            "View",
            "module View exposing (forceLink)\n\
             import Data exposing (load)\n\
             import Ipe.Task as Task\n\
             \n\
             forceLink : Task Error String\n\
             forceLink = load\n",
        )
        .module(
            "Main",
            "module Main exposing (main)\n\
             import View exposing (forceLink)\n\
             \n\
             main =\n\
             \x20   forceLink\n",
        );
    let fixture = ipe::RootFixture::from_tree(&tree).expect("write the project fixture");
    let out = dir.join("out");
    let runtime = e2e_support::require_runtime().into_path_buf();
    let err = ipe::build_fixture_with_options(
        &fixture,
        &out,
        &runtime,
        &wasm_options(ipe_backend_rust::BuildIntent::Release),
    )
    .expect_err("View -> Data's File.readFile must be denied transitively");
    let CliError::Pipeline { diag, .. } = err else {
        panic!("expected a pipeline diagnostic, got: {err:?}");
    };
    let rendered = format!("{diag:?}");
    assert!(
        rendered.contains("ServerModuleReachableFromWasmClient"),
        "expected IPE-N0030 ServerModuleReachableFromWasmClient, got: {rendered}"
    );
    assert!(
        rendered.contains("Main(client)")
            && rendered.contains("View(shared)")
            && rendered.contains("Data(server: imports File.readFile)"),
        "expected the exact import chain naming Main -> View -> Data, got: {rendered}"
    );
}

/// Where a client entry both reaches a server module (IPE-N0030) and names a
/// widget-hook file that is absent (IPE-N0044), the reachability refusal is the
/// one reported: the client security gates judge the linked program before the
/// widget-file gate touches the project tree.
#[test]
#[allow(clippy::panic)] // test assertion: a non-pipeline error variant IS the failure
fn server_reachability_precedes_the_missing_widget_file() {
    let dir = scratch("wasm_gate_reachability_before_widget_file");
    let tree = ipe::project_root::SourceTree::new()
        .module(
            "Data",
            "module Data exposing (load)\n\
             import Ipe.File as File\n\
             import Ipe.Path as Path\n\
             import Ipe.Task as Task\n\
             \n\
             load : Task Error String\n\
             load =\n\
             \x20   case Path.fromString \"/etc/passwd\" of\n\
             \x20       Ok p -> File.readFile p\n\
             \x20       Err e -> Task.fail e\n",
        )
        .module(
            "Main",
            "module Main exposing (main)\n\
             import Data exposing (load)\n\
             import Ipe.Ffi.Js.CustomElement as CustomElement\n\
             \n\
             editor : CustomElement Int String\n\
             editor = CustomElement.fromFile \"js/absent.js\"\n\
             \n\
             main =\n\
             \x20   load\n",
        );
    let fixture = ipe::RootFixture::from_tree(&tree).expect("write the project fixture");
    let out = dir.join("out");
    let runtime = e2e_support::require_runtime().into_path_buf();
    let err = ipe::build_fixture_with_options(
        &fixture,
        &out,
        &runtime,
        &wasm_options(ipe_backend_rust::BuildIntent::Release),
    )
    .expect_err("a client entry reaching Data's File.readFile must be refused");
    let CliError::Pipeline { diag, .. } = err else {
        panic!("expected a pipeline diagnostic, got: {err:?}");
    };
    assert_eq!(
        diag.code().as_str(),
        "IPE-N0030",
        "the reachability refusal must precede the widget-file check: {diag:?}"
    );
}

/// A TEA app around [`PURE_UI_APP`]'s shape that also imports `extra_imports`,
/// carries `extra_defs` as top-level definitions, and answers `Increment` with
/// `increment_cmd` (a `Cmd Msg`). `Msg` gains `Got (Result Error Int)`.
fn tea_app(extra_imports: &str, extra_defs: &str, increment_cmd: &str) -> String {
    format!(
        "module Main exposing (main)\n\
         import Ipe.String as String\n\
         import Ipe.Tea.Web exposing (tea)\n\
         import Ipe.Tea.Web.Cmd as Cmd\n\
         import Ipe.Tea.Web.Sub as Sub\n\
         import Ipe.Ui as Ui\n\
         {extra_imports}\
         \n\
         type Page = CounterPage\n\
         type Msg = Increment | Got (Result Error Int)\n\
         type alias Model = {{ count : Int }}\n\
         \n\
         init : WebReq -> ( Model, Cmd Msg )\n\
         init _req = ( {{ count = 0 }}, Cmd.none )\n\
         \n\
         {extra_defs}\
         \n\
         update : Msg -> Model -> ( Model, Cmd Msg )\n\
         update msg model =\n\
         \x20   case msg of\n\
         \x20       Increment -> ( {{ model | count = model.count + 1 }}, {increment_cmd} )\n\
         \x20       Got _ -> ( model, Cmd.none )\n\
         \n\
         subscriptions : Model -> Sub Msg\n\
         subscriptions _model = Sub.none\n\
         \n\
         countLabel : Model -> String\n\
         countLabel model = String.fromInt model.count\n\
         \n\
         view : Model -> Element Msg\n\
         view model =\n\
         \x20   Ui.button [] {{ onPress = Just Increment, label = Ui.text (countLabel model) }}\n\
         \n\
         main =\n\
         \x20   tea\n\
         \x20       {{ init = init\n\
         \x20       , update = update\n\
         \x20       , view = view\n\
         \x20       , subscriptions = subscriptions\n\
         \x20       , routes = []\n\
         \x20       , notFound = CounterPage\n\
         \x20       }}\n"
    )
}

/// The rendered diagnostic of a wasm build that must fail.
fn wasm_refusal(name: &str, source: &str) -> String {
    format!("{:?}", wasm_diagnostic(name, source))
}

/// The diagnostic a wasm build of `source` is refused with.
#[allow(clippy::panic)] // test helper: a build that passes, or a non-pipeline error, IS the failure
fn wasm_diagnostic(name: &str, source: &str) -> ipe_diagnostics::Diagnostic {
    let dir = scratch(name);
    let fixture = write_fixture(source);
    let Err(err) = build_wasm(&fixture, &dir.join("out")) else {
        panic!("{name}: the wasm build must be refused");
    };
    let CliError::Pipeline { diag, .. } = err else {
        panic!("{name}: expected a pipeline diagnostic, got: {err:?}");
    };
    *diag
}

/// The gate judges what the client entry reaches, not what an import links:
/// `Ipe.Task` holds server-only definitions (`linearBackoff` names the
/// `Task_linearBackoff` kernel), yet a client that reaches only `Task.map`,
/// `Task.succeed` and `Task.attempt` builds.
#[test]
fn task_map_and_attempt_build_for_the_client() -> Result<(), Box<dyn std::error::Error>> {
    let dir = scratch("wasm_gate_task_map_attempt");
    let fixture = write_fixture(&tea_app(
        "import Ipe.Task as Task\n",
        "",
        "Task.attempt Got (Task.map (\\n -> n + 1) (Task.succeed model.count))",
    ));
    let out = dir.join("out");
    build_wasm(&fixture, &out).map_err(|e| format!("Ipe.Task must pass the wasm gate: {e:?}"))?;
    let main_rs = std::fs::read_to_string(out.join("src/main.rs"))?;
    assert!(main_rs.contains("fn main_count_label"), "{main_rs}");
    let emitted = emitted_sources(&out)?;
    assert!(!emitted.contains("linear_backoff"), "{emitted}");
    Ok(())
}

/// A server-only kernel behind a same-module helper the entry reaches is
/// refused with IPE-N0029, exactly as if `update` named it.
#[test]
fn server_only_kernel_behind_a_reached_helper_is_refused() {
    let rendered = wasm_refusal(
        "wasm_gate_reached_helper",
        &tea_app(
            "import Ipe.File as File\nimport Ipe.Path as Path\nimport Ipe.Task as Task\n",
            "load : Task Error String\n\
             load =\n\
             \x20   case Path.fromString \"/etc/passwd\" of\n\
             \x20       Ok p -> File.readFile p\n\
             \x20       Err e -> Task.fail e\n",
            "Task.attempt Got (Task.map String.length load)",
        ),
    );
    assert!(
        rendered.contains("ServerOnlyKernelForWasm"),
        "expected IPE-N0029 ServerOnlyKernelForWasm, got: {rendered}"
    );
}

/// A server-only kernel behind a stdlib definition the entry reaches
/// (`File.readFileLimit` wraps the `File_readFileLimit` kernel) is refused.
/// The module layer judges first, so the refusal names the chain into
/// `Ipe.File`.
#[test]
fn server_only_kernel_behind_a_reached_stdlib_definition_is_refused() {
    let rendered = wasm_refusal(
        "wasm_gate_reached_stdlib",
        &tea_app(
            "import Ipe.ByteSize as ByteSize\n\
             import Ipe.File as File\n\
             import Ipe.Path as Path\n\
             import Ipe.Task as Task\n",
            "load : Task Error String\n\
             load =\n\
             \x20   case Path.fromString \"/etc/passwd\" of\n\
             \x20       Ok p -> File.readFileLimit p (ByteSize.kib 1)\n\
             \x20       Err e -> Task.fail e\n",
            "Task.attempt Got (Task.map String.length load)",
        ),
    );
    assert!(
        rendered.contains("ServerModuleReachableFromWasmClient")
            && rendered.contains("Main(client)")
            && rendered.contains("(server: imports File.readFileLimit"),
        "expected IPE-N0030 naming Main -> Ipe.File, got: {rendered}"
    );
}

/// A server-only kernel reached only through a definition the entry never
/// reaches is neither refused nor emitted.
#[test]
fn server_only_kernel_behind_an_unreached_helper_builds_and_is_not_emitted()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = scratch("wasm_gate_unreached_helper");
    let fixture = write_fixture(&tea_app(
        "import Ipe.File as File\nimport Ipe.Path as Path\nimport Ipe.Task as Task\n",
        "unusedLoad : Task Error String\n\
         unusedLoad =\n\
         \x20   case Path.fromString \"/etc/passwd\" of\n\
         \x20       Ok p -> File.readFile p\n\
         \x20       Err e -> Task.fail e\n",
        "Cmd.none",
    ));
    let out = dir.join("out");
    build_wasm(&fixture, &out)
        .map_err(|e| format!("an unreached server-only helper must not refuse: {e:?}"))?;
    let main_rs = std::fs::read_to_string(out.join("src/main.rs"))?;
    assert!(main_rs.contains("fn main_count_label"), "{main_rs}");
    let emitted = emitted_sources(&out)?;
    assert!(!emitted.contains("unused_load"), "{emitted}");
    Ok(())
}

/// THE HYDRATE SEAL (issue #224): the `[wasm] mode = "hydrate"` glue must name
/// the SAME Rust type the emitted `main_from_hydration_state` signature does, so
/// the emitted crate actually compiles for `wasm32-unknown-unknown`.
///
/// This COMPILE-CHECKS the emitted crate rather than string-matching the glue.
/// The regression it guards: the glue used to hardcode `crate::MainHydrationState`
/// on a naming convention the record-alias emitter never honours — the example's
/// `type alias HydrationState = { count : Int }` is emitted structurally as
/// `RecCount`, so the old glue referenced a nonexistent type (E0433) and the
/// crate did not build. The fix threads the renderer-resolved type name into the
/// glue; a reintroduced mismatch fails `cargo check` here.
///
/// Gated on `IPE_E2E=1` (needs a working cargo); under it a missing
/// `wasm32-unknown-unknown` target is a failure, never a skip. The check refuses
/// every warning the runtime or the app crate prints.
#[test]
#[allow(clippy::expect_used)] // test setup: a failed emit IS the failure
#[allow(clippy::panic)] // a test-environment setup failure fails the test with its cause
fn hydrate_glue_type_name_matches_emitted_struct_and_compiles_for_wasm() {
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    assert!(
        wasm32_installed(),
        "IPE_E2E needs the `wasm32-unknown-unknown` target `rust-toolchain.toml` pins"
    );
    let runtime = e2e_support::require_runtime().into_path_buf();

    // Emit the REAL wasm-hydration example (single source of truth): the hydrate
    // mode comes from its own `package.ipe`, never from the build options.
    let manifest = e2e_support::manifest_dir!().join("../../examples/wasm/hydration/package.ipe");
    let out = scratch_isolated("wasm_hydrate_seal").join("out");
    let options = BuildOptions {
        target: ipe_ir::Target::WasmClient,
        ..BuildOptions::default()
    };
    ipe::build_project_with_options(&manifest, &out, &runtime, &options)
        .expect("wasm-hydration must emit under --target wasm mode=hydrate");

    // The emitted glue must name the structurally-emitted struct, not a
    // convention name the emitter never produces.
    let main_rs = std::fs::read_to_string(out.join("src/main.rs")).expect("emitted main.rs");
    assert!(
        !main_rs.contains("crate::MainHydrationState"),
        "the hydrate glue must NOT reference the nonexistent convention type \
         `MainHydrationState` (issue #224):\n{main_rs}"
    );
    assert!(
        main_rs.contains("pub fn hydrate(model_json: &str)"),
        "the hydrate export must be emitted:\n{main_rs}"
    );

    // THE SEAL: the emitted crate must actually compile for wasm. A glue/type
    // name mismatch is an E0433/E0425 here, turning ipe-exit-0 into a hard red.
    let isolated = target::isolated(IsolationReason::ForeignTriple);
    let Ok(isolated) = isolated else {
        panic!("isolated build target: {isolated:?}")
    };
    let build_target = BuildTarget::Isolated(isolated);
    let checked = cargo_check_wasm("wasm_hydrate_seal", &out, &runtime, &build_target);
    assert!(
        checked.is_ok(),
        "the emitted wasm-hydration crate must `cargo check` for wasm32-unknown-unknown \
         without a warning (the hydrate glue and the emitted HydrationState struct must \
         share ONE type name):\n{}",
        checked.as_ref().err().map_or("", String::as_str)
    );
}

/// The same server-only program builds cleanly for the native target — the
/// gate is target-keyed, not a global restriction.
#[test]
fn server_only_kernel_still_builds_natively() {
    let dir = scratch("wasm_gate_native_ok");
    let fixture = write_fixture(
        "module Main exposing (main)\n\
         import Ipe.File as File\n\
         import Ipe.Path as Path\n\
         import Ipe.Task as Task\n\
         \n\
         main =\n\
         \x20   case Path.fromString \"/etc/passwd\" of\n\
         \x20       Ok p -> File.readFile p\n\
         \x20       Err e -> Task.fail e\n",
    );
    let out = dir.join("out");
    let runtime = e2e_support::require_runtime().into_path_buf();
    ipe::build_fixture_with_options(&fixture, &out, &runtime, &BuildOptions::default())
        .expect("native build of the same program must stay green");
}

/// `compile_prepared` admits the target only through the db queries: it runs no
/// canonical gate of its own, demands `target_admission` before type-checking,
/// and demands `admitted_program` before the manifest is emitted.
#[test]
fn compile_prepared_admits_through_the_db_query() {
    let source = include_str!("../src/driver/build_pipeline.rs");
    let body = source
        .split_once("pub fn compile_prepared(")
        .and_then(|(_, rest)| rest.split_once("\n}\n"))
        .map(|(body, _)| body.split_whitespace().collect::<Vec<_>>().join(" "));
    assert!(
        body.is_some(),
        "the body of `compile_prepared` was not found"
    );
    let body = body.unwrap_or_default();
    assert!(
        !body.contains("ipe_canon::target_gate::"),
        "compile_prepared must not run a canonical target gate itself"
    );
    assert!(
        !body.contains("check_client_reachability"),
        "compile_prepared must not run the reachability gate itself"
    );
    let ordered = |first: &str, then: &str| {
        let a = body.find(first);
        let b = body.find(then);
        a.is_some() && b.is_some() && a < b
    };
    assert!(
        ordered("ipe_db::target_admission(", "ipe_db::typecheck("),
        "compile_prepared must demand target_admission before typecheck"
    );
    assert!(
        ordered("ipe_db::admitted_program(", "ipe_db::emit_manifest("),
        "compile_prepared must demand admitted_program before emit_manifest"
    );
}

/// Programs that hand a `Cmd` to something that must send it between threads,
/// each defining `held : Task Error Int`.
const EFFECT_SEND_SHAPES: &[(&str, &str)] = &[
    (
        "kernel",
        "park : Cmd Msg -> Task Error (Cmd Msg)\n\
         park c = Task.succeed c\n\
         \n\
         held : Task Error Int\n\
         held = Task.map (\\_ -> 0) (park Cmd.none)\n",
    ),
    (
        "closure_capture",
        "ignore : Cmd Msg -> Int -> Task Error Int\n\
         ignore _ n = Task.succeed n\n\
         \n\
         later : Cmd Msg -> Task Error Int\n\
         later c = Task.andThen (\\n -> ignore c n) (Task.succeed 0)\n\
         \n\
         held : Task Error Int\n\
         held = later Cmd.none\n",
    ),
];

fn effect_send_app(defs: &str) -> String {
    tea_app("import Ipe.Task as Task\n", defs, "Task.attempt Got held")
}

/// On wasm32 a `Cmd` is not `Send`: a program whose emitted crate would need
/// it to be is refused with IPE-L0168, never left to `cargo build`.
#[test]
fn a_cmd_that_must_cross_threads_is_refused_under_wasm() {
    for (name, defs) in EFFECT_SEND_SHAPES {
        let refused = wasm_diagnostic(&format!("wasm_gate_send_{name}"), &effect_send_app(defs));
        assert_eq!(refused.code().as_str(), "IPE-L0168", "{name}: {refused:?}");
    }
}

/// Natively a `Cmd` is `Send`, so the same programs build.
#[test]
fn a_cmd_that_must_cross_threads_builds_natively() -> Result<(), Box<dyn std::error::Error>> {
    let runtime = e2e_support::require_runtime().into_path_buf();
    for (name, defs) in EFFECT_SEND_SHAPES {
        let dir = scratch(&format!("native_send_{name}"));
        let fixture = write_fixture(&effect_send_app(defs));
        ipe::build_fixture_with_options(
            &fixture,
            &dir.join("out"),
            &runtime,
            &BuildOptions::default(),
        )
        .map_err(|e| format!("{name}: the native build must accept it: {e:?}"))?;
    }
    Ok(())
}

/// A web app applying a lambda, where it is written, that reads a `Cmd`.
fn applied_lambda_reading_a_cmd() -> String {
    tea_app(
        "",
        "pick : Cmd Msg -> Int -> Cmd Msg\n\
         pick c n = n |> (\\_ -> c)\n",
        "pick Cmd.none model.count",
    )
}

/// A lambda applied where it is written is emitted without a closure, so what
/// it reads need not be `Send`.
#[test]
fn an_applied_lambda_reading_a_cmd_passes_ipe() {
    let fixture = write_fixture(&applied_lambda_reading_a_cmd());
    let out = scratch("wasm_gate_applied_lambda_ipe").join("out");
    let built = build_wasm(&fixture, &out);
    assert!(built.is_ok(), "an applied lambda must build: {built:?}");
}

/// The emitted crate of an applied lambda builds for the client (THE SEAL).
#[test]
#[allow(clippy::panic)] // a test-environment setup failure fails the test with its cause
fn an_applied_lambda_reading_a_cmd_builds_for_the_client() -> Result<(), Box<dyn std::error::Error>>
{
    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return Ok(());
    }
    let fixture = write_fixture(&applied_lambda_reading_a_cmd());
    let out = scratch_isolated("wasm_gate_applied_lambda").join("out");
    build_wasm(&fixture, &out).map_err(|e| format!("an applied lambda must build: {e:?}"))?;
    assert!(wasm32_installed(), "IPE_E2E needs the wasm32 target");
    let runtime = e2e_support::require_runtime().into_path_buf();
    let Ok(isolated) = target::isolated(IsolationReason::ForeignTriple) else {
        panic!("isolated build target")
    };
    let checked = cargo_check_wasm(
        "wasm_gate_applied_lambda",
        &out,
        &runtime,
        &BuildTarget::Isolated(isolated),
    );
    assert!(checked.is_ok(), "{checked:?}");
    Ok(())
}
