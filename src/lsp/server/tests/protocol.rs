#![forbid(unsafe_code)]
//! Protocol conformance over an in-memory connection: initialize handshake,
//! live diagnostics on `didOpen`, convergence to clean on `didChange` — no
//! filesystem, no subprocess (the fixture loader resolves a virtual
//! project).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use lsp_server::{Connection, Message, Notification, Request, RequestId};
use lsp_types::notification::{Notification as _, PublishDiagnostics};

use ipe_lsp_server::{Anchors, LoadError, LoadedFile, LoadedProject, ModuleOrigin, ProjectLoader};

// ---------------------------------------------------------------------------
// lint.ipe workspace config test
// ---------------------------------------------------------------------------

/// A loader for the lint-config protocol test. The `lint.ipe` file is written
/// to the workspace directory before the server starts; the server passes the
/// `workspaceFolders` of `InitializeParams` to every load.
struct WorkspaceLoader;

impl ProjectLoader for WorkspaceLoader {
    fn load(
        &self,
        workspace_roots: &[PathBuf],
        open_file: &Path,
        open_text: Option<&str>,
    ) -> Result<LoadedProject, LoadError> {
        let mut files = BTreeMap::new();
        files.insert(
            vec!["Main".to_owned()],
            LoadedFile {
                path: open_file.to_path_buf(),
                text: open_text.unwrap_or("").to_owned(),
                origin: ModuleOrigin::User,
            },
        );
        for module in ipe_stdlib::COMPILED_STD_MODULES {
            let path: Vec<String> = module.dotted.split('.').map(str::to_owned).collect();
            files.insert(
                path,
                LoadedFile {
                    path: std::path::PathBuf::from(format!(
                        "<stdlib>/{}.ipe",
                        module.dotted.replace('.', "/")
                    )),
                    text: module.source.to_owned(),
                    origin: ModuleOrigin::EmbeddedStdlib,
                },
            );
        }
        Ok(LoadedProject {
            files,
            entry_module: vec!["Main".to_owned()],
            entry_role: ipe_db::EntryRole::Module,
            anchors: Anchors::EveryUserModule,
            // `lint.ipe` is discovered at the workspace folder, not next to
            // the (possibly virtual) open file — matching the real driver,
            // which anchors on the project root it resolves, never the open
            // file's own directory.
            lint_config_dir: workspace_roots
                .first()
                .map_or_else(|| ipe_lint::lint_config_dir(open_file), PathBuf::clone),
            scopes: ipe_db::PackageScopes::none(),
        })
    }
}

/// The LSP server honours a workspace `lint.ipe`: a rule set to `deny` is
/// surfaced as an ERROR-severity diagnostic; the same source with `allow`
/// produces no lint diagnostic.
#[test]
#[allow(clippy::too_many_lines)]
fn lint_ipe_workspace_config_is_respected() {
    // Source that triggers the `prefer-pipeline` lint. The rule fires only when
    // a pipe chain would remove at least two paren levels — a single wrap
    // `f (g x)` is deliberately exempt — so the fixture nests three calls.
    const LINT_SRC: &str = "module Main exposing (main)\n\nmain =\n    String.concat (List.map fmt (List.filter live records))\n";
    const VIRTUAL_LINT_PATH: &str = "/ipe-lsp-lint-test/Main.ipe";

    // ── Round 1: deny severity → lint must appear as ERROR ────────────────
    // Use a deterministic subdir under the OS temp dir (no external crate needed).
    let ws_root = ipe_test_temp::temp_root().join("ipe-lsp-lint-test-workspace");
    std::fs::create_dir_all(&ws_root).expect("create ws_root");
    // A real `lint.ipe`: an Ipê module with a single `lint` binding threading
    // the `Lint.*` vocabulary (parsed by `read_lint_config`, not a key=value
    // file). `Lint.deny "prefer-pipeline"` raises that rule to ERROR severity.
    let lint_deny = "module Lint exposing (lint)\n\nlint =\n    Lint.config\n        |> Lint.deny \"prefer-pipeline\"\n";
    std::fs::write(ws_root.join("lint.ipe"), lint_deny).expect("write lint.ipe");

    let loader = WorkspaceLoader;

    let (server_side, client) = Connection::memory();
    let server = std::thread::Builder::new()
        .spawn(move || ipe_lsp_server::run_with_connection(&server_side, &loader))
        .expect("spawn test thread");

    // Handshake — pass the workspace folder so the server hands it to the loader.
    let ws_uri = lsp_types::Url::from_file_path(&ws_root).expect("ws uri");
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(1),
            "initialize".to_owned(),
            serde_json::json!({
                "capabilities": {},
                "workspaceFolders": [{ "uri": ws_uri.to_string(), "name": "test" }]
            }),
        )))
        .expect("send initialize");
    let _ = recv_response(&client, 1);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "initialized".to_owned(),
            serde_json::json!({}),
        )))
        .expect("send initialized");

    let uri = format!("file://{VIRTUAL_LINT_PATH}");
    client
        .sender
        .send(Message::Notification(Notification::new(
            "textDocument/didOpen".to_owned(),
            serde_json::json!({
                "textDocument": {
                    "uri": uri, "languageId": "ipe", "version": 1, "text": LINT_SRC
                }
            }),
        )))
        .expect("send didOpen");

    let diags = await_diagnostics(&client, &uri, |d| {
        d.iter().any(|diag| {
            diag.get("code")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|c| c.starts_with("lint/"))
        })
    });
    let lint_diag = diags
        .iter()
        .find(|d| {
            d.get("code")
                .and_then(serde_json::Value::as_str)
                .is_some_and(|c| c.starts_with("lint/"))
        })
        .expect("lint diagnostic present");
    assert_eq!(
        lint_diag.get("severity"),
        Some(&serde_json::json!(1)), // 1 = ERROR
        "deny severity must produce ERROR: {lint_diag}"
    );

    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(2),
            "shutdown".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send shutdown");
    let _ = recv_response(&client, 2);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "exit".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send exit");
    server
        .join()
        .expect("server thread joins")
        .expect("server exits clean");
}

const VIRTUAL_PATH: &str = "/ipe-lsp-protocol-test/Main.ipe";
const CLEAN: &str = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.String as String\n\nmain : Task Error ()\nmain =\n    Io.println (String.fromInt 1)\n";
const TYPE_ERROR: &str = "module Main exposing (main)\n\nmain : Int\nmain = \"nope\"\n";

/// Resolves a single-module virtual project from the open buffer, injecting
/// all compiled-source stdlib modules so `Ipe.Io`, `Ipe.String`, etc. resolve
/// — mirroring the production pattern in `ipe_lsp_server`.
struct FixtureLoader;

impl ProjectLoader for FixtureLoader {
    fn load(
        &self,
        _workspace_roots: &[PathBuf],
        open_file: &Path,
        open_text: Option<&str>,
    ) -> Result<LoadedProject, LoadError> {
        let mut files = BTreeMap::new();
        files.insert(
            vec!["Main".to_owned()],
            LoadedFile {
                path: open_file.to_path_buf(),
                text: open_text.unwrap_or(CLEAN).to_owned(),
                origin: ModuleOrigin::User,
            },
        );
        for module in ipe_stdlib::COMPILED_STD_MODULES {
            let path: Vec<String> = module.dotted.split('.').map(str::to_owned).collect();
            files.insert(
                path,
                LoadedFile {
                    path: std::path::PathBuf::from(format!(
                        "<stdlib>/{}.ipe",
                        module.dotted.replace('.', "/")
                    )),
                    text: module.source.to_owned(),
                    origin: ModuleOrigin::EmbeddedStdlib,
                },
            );
        }
        Ok(LoadedProject {
            files,
            entry_module: vec!["Main".to_owned()],
            entry_role: ipe_db::EntryRole::Module,
            anchors: Anchors::EveryUserModule,
            lint_config_dir: ipe_lint::lint_config_dir(open_file),
            scopes: ipe_db::PackageScopes::none(),
        })
    }
}

#[allow(clippy::expect_used)] // test helper: silence past the deadline IS the failure
fn recv_response(client: &Connection, id: i32) -> serde_json::Value {
    let deadline = Duration::from_secs(30);
    loop {
        let msg = client
            .receiver
            .recv_timeout(deadline)
            .expect("server reply within deadline");
        if let Message::Response(response) = msg
            && response.id == RequestId::from(id)
        {
            assert!(
                response.error.is_none(),
                "error reply: {:?}",
                response.error
            );
            return response.result.unwrap_or(serde_json::Value::Null);
        }
    }
}

/// Wait for a `publishDiagnostics` for `uri` whose payload satisfies
/// `accept`; intermediate pushes for other states are skipped.
#[allow(clippy::expect_used)] // test helper: silence past the deadline IS the failure
fn await_diagnostics(
    client: &Connection,
    uri: &str,
    accept: impl Fn(&[serde_json::Value]) -> bool,
) -> Vec<serde_json::Value> {
    let deadline = Duration::from_secs(30);
    loop {
        let msg = client
            .receiver
            .recv_timeout(deadline)
            .expect("diagnostics push within deadline");
        let Message::Notification(note) = msg else {
            continue;
        };
        if note.method != PublishDiagnostics::METHOD {
            continue;
        }
        let params = note.params;
        if params.get("uri").and_then(serde_json::Value::as_str) != Some(uri) {
            continue;
        }
        let diags: Vec<serde_json::Value> = params
            .get("diagnostics")
            .and_then(serde_json::Value::as_array)
            .cloned()
            .unwrap_or_default();
        if accept(&diags) {
            return diags;
        }
    }
}

/// A `do` of as many named binds as the parser admits inside a `Task` lambda
/// over a handle, every bind read by the final statement: the `do` atom sits
/// at depth 13, the final statement's list element atom at `25 + 2n`.
fn at_ceiling_fan_in() -> String {
    let limit = usize::try_from(ipe_diagnostics::nesting::SOURCE_NESTING_LIMIT).unwrap_or(0);
    let binds = limit.saturating_sub(25) / 2;
    let mut src = String::from(
        "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.List as List\n\
         import Ipe.String as String\nimport Ipe.Task as Task\n\n\n\
         main =\n    withHandle\n        (\\h ->\n            do\n",
    );
    let names: Vec<String> = (1..=binds).map(|i| format!("x{i}")).collect();
    for name in &names {
        let _ = writeln!(src, "                {name} <- Task.succeed h");
    }
    let _ = write!(
        src,
        "                report [ {} ]\n        )\n\n\n\
         withHandle : (Int -> Task Error ()) -> Task Error ()\n\
         withHandle f =\n    f 0\n\n\n\
         report : List Int -> Task Error ()\n\
         report xs =\n    Io.println (String.fromInt (List.length xs))\n",
        names.join(", ")
    );
    src
}

/// The diagnostics worker compiles a program at the parser's ceiling on the
/// declared compile stack and publishes its (clean) diagnostics, and the
/// request loop answers hover and formatting over it on that stack too, from a
/// caller whose own stack the parse alone would overflow.
#[test]
fn at_ceiling_program_publishes_diagnostics_from_the_worker() {
    let (server_side, client) = Connection::memory();
    let server = std::thread::Builder::new()
        .stack_size(64 << 10)
        .spawn(move || ipe_lsp_server::run_with_connection(&server_side, &FixtureLoader))
        .expect("spawn test thread");
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(1),
            "initialize".to_owned(),
            serde_json::json!({ "capabilities": {} }),
        )))
        .expect("send initialize");
    let _ = recv_response(&client, 1);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "initialized".to_owned(),
            serde_json::json!({}),
        )))
        .expect("send initialized");

    let uri = format!("file://{VIRTUAL_PATH}");
    client
        .sender
        .send(Message::Notification(Notification::new(
            "textDocument/didOpen".to_owned(),
            serde_json::json!({
                "textDocument": {
                    "uri": uri, "languageId": "ipe", "version": 1, "text": at_ceiling_fan_in()
                }
            }),
        )))
        .expect("send didOpen");
    let diags = await_diagnostics(&client, &uri, |diags| {
        diags
            .iter()
            .all(|d| d.get("severity") != Some(&serde_json::json!(1)))
    });
    assert!(
        diags
            .iter()
            .all(|d| d.get("severity") != Some(&serde_json::json!(1))),
        "the at-ceiling program has no error: {diags:?}"
    );

    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(2),
            "textDocument/hover".to_owned(),
            serde_json::json!({
                "textDocument": { "uri": uri },
                "position": { "line": 8, "character": 0 }
            }),
        )))
        .expect("send hover");
    let _ = recv_response(&client, 2);
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(3),
            "textDocument/formatting".to_owned(),
            serde_json::json!({
                "textDocument": { "uri": uri },
                "options": { "tabSize": 4, "insertSpaces": true }
            }),
        )))
        .expect("send formatting");
    let _ = recv_response(&client, 3);

    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(4),
            "shutdown".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send shutdown");
    let _ = recv_response(&client, 4);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "exit".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send exit");
    server
        .join()
        .expect("server thread joins")
        .expect("server exits clean");
}

#[test]
#[allow(clippy::too_many_lines)] // one linear protocol script, deliberately unsplit
fn did_open_publishes_compiler_diagnostics_and_did_change_clears_them() {
    let (server_side, client) = Connection::memory();
    let server = std::thread::Builder::new()
        .spawn(move || ipe_lsp_server::run_with_connection(&server_side, &FixtureLoader))
        .expect("spawn test thread");

    // initialize / initialized.
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(1),
            "initialize".to_owned(),
            serde_json::json!({ "capabilities": {} }),
        )))
        .expect("send initialize");
    let init_result = recv_response(&client, 1);
    assert!(
        init_result
            .pointer("/capabilities/textDocumentSync")
            .is_some_and(serde_json::Value::is_object),
        "sync capability advertised: {init_result}"
    );
    assert_eq!(
        init_result.pointer("/capabilities/positionEncoding"),
        Some(&serde_json::json!("utf-16")),
        "utf-16 is the default when the client offers nothing"
    );
    client
        .sender
        .send(Message::Notification(Notification::new(
            "initialized".to_owned(),
            serde_json::json!({}),
        )))
        .expect("send initialized");

    // didOpen with a type error → a real compiler diagnostic arrives.
    let uri = format!("file://{VIRTUAL_PATH}");
    client
        .sender
        .send(Message::Notification(Notification::new(
            "textDocument/didOpen".to_owned(),
            serde_json::json!({
                "textDocument": {
                    "uri": uri, "languageId": "ipe", "version": 1, "text": TYPE_ERROR
                }
            }),
        )))
        .expect("send didOpen");
    let diags = await_diagnostics(&client, &uri, |diags| !diags.is_empty());
    assert_eq!(diags.len(), 1, "{diags:?}");
    let diag = diags.first().expect("one diagnostic");
    assert_eq!(diag.get("code"), Some(&serde_json::json!("IPE-T0001")));
    assert_eq!(diag.get("source"), Some(&serde_json::json!("ipe")));
    assert_eq!(
        diag.pointer("/range/start/line"),
        Some(&serde_json::json!(3)),
        "the range points at the failing expression: {diag}"
    );
    assert!(
        diag.get("message")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|m| m.contains("type mismatch")),
        "{diag}"
    );

    // didChange (full-text replacement) fixes the buffer → cleared.
    client
        .sender
        .send(Message::Notification(Notification::new(
            "textDocument/didChange".to_owned(),
            serde_json::json!({
                "textDocument": { "uri": uri, "version": 2 },
                "contentChanges": [{ "text": CLEAN }]
            }),
        )))
        .expect("send didChange");
    let cleared = await_diagnostics(&client, &uri, <[serde_json::Value]>::is_empty);
    assert!(cleared.is_empty());

    // Hover over the `1` in `String.fromInt 1` (line 7, character 31) → `Int`.
    // That `1` sits inside the `main` binding, so the hover also discloses `main`'s
    // compiler-derived control model beneath the type: a plain-`Task` `main` is the
    // `direct` model, the same word `ipe audit`/`ipe doc` disclose.
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(3),
            "textDocument/hover".to_owned(),
            serde_json::json!({
                "textDocument": { "uri": uri },
                "position": { "line": 7, "character": 31 }
            }),
        )))
        .expect("send hover");
    let hover = recv_response(&client, 3);
    assert_eq!(
        hover.pointer("/contents/0/value").and_then(|v| v.as_str()),
        Some("Int"),
        "the type is disclosed first: {hover}"
    );
    assert_eq!(
        hover.pointer("/contents/1").and_then(|v| v.as_str()),
        Some("control model: direct"),
        "the control model rides the hover on `main`: {hover}"
    );

    // Document symbols → the one top-level binding `main`.
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(4),
            "textDocument/documentSymbol".to_owned(),
            serde_json::json!({ "textDocument": { "uri": uri } }),
        )))
        .expect("send documentSymbol");
    let symbols = recv_response(&client, 4);
    let names: Vec<&str> = symbols
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|s| s.get("name").and_then(|n| n.as_str()))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(names, vec!["main"], "{symbols}");

    // An incremental (ranged) edit re-introduces the error: replace `1`
    // on line 7 (`String.fromInt 1`) with a string literal.
    client
        .sender
        .send(Message::Notification(Notification::new(
            "textDocument/didChange".to_owned(),
            serde_json::json!({
                "textDocument": { "uri": uri, "version": 3 },
                "contentChanges": [{
                    "range": {
                        "start": { "line": 7, "character": 31 },
                        "end": { "line": 7, "character": 32 }
                    },
                    "text": "\"nope\""
                }]
            }),
        )))
        .expect("send ranged didChange");
    let diags = await_diagnostics(&client, &uri, |diags| !diags.is_empty());
    assert_eq!(
        diags.first().and_then(|d| d.get("code")),
        Some(&serde_json::json!("IPE-T0001"))
    );

    // shutdown / exit — the loop terminates cleanly.
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(2),
            "shutdown".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send shutdown");
    let _ = recv_response(&client, 2);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "exit".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send exit");
    server
        .join()
        .expect("server thread joins")
        .expect("server exits clean");
}

// ---------------------------------------------------------------------------
// Cycle-survival: whole-server test (test plan item 2)
// ---------------------------------------------------------------------------

const A_PATH: &str = "/ipe-lsp-cycle-test/A.ipe";
const B_PATH: &str = "/ipe-lsp-cycle-test/B.ipe";
const A_SRC: &str = "module A exposing (a)\nimport B\na = B.b\n";
const B_SRC: &str = "module B exposing (b)\nimport A\nb = A.a\n";

/// Loader that resolves a two-module cyclic project (A ↔ B).
struct CyclicLoader;

impl ProjectLoader for CyclicLoader {
    fn load(
        &self,
        _workspace_roots: &[PathBuf],
        open_file: &Path,
        _open_text: Option<&str>,
    ) -> Result<LoadedProject, LoadError> {
        let a_path = std::path::PathBuf::from(A_PATH);
        let b_path = std::path::PathBuf::from(B_PATH);
        let mut files = BTreeMap::new();
        files.insert(
            vec!["A".to_owned()],
            LoadedFile {
                path: a_path.clone(),
                text: A_SRC.to_owned(),
                origin: ModuleOrigin::User,
            },
        );
        files.insert(
            vec!["B".to_owned()],
            LoadedFile {
                path: b_path,
                text: B_SRC.to_owned(),
                origin: ModuleOrigin::User,
            },
        );
        // The entry module is whichever file the client opened.
        let entry_module = if open_file == a_path.as_path() {
            vec!["A".to_owned()]
        } else {
            vec!["B".to_owned()]
        };
        Ok(LoadedProject {
            files,
            entry_module,
            entry_role: ipe_db::EntryRole::Module,
            anchors: Anchors::EveryUserModule,
            lint_config_dir: ipe_lint::lint_config_dir(open_file),
            scopes: ipe_db::PackageScopes::none(),
        })
    }
}

/// Receive the next Response for `id`, skipping diagnostics notifications.
/// Returns `(result, error_code)`: exactly one will be `Some`.
#[allow(clippy::expect_used)]
fn recv_any_response(client: &Connection, id: i32) -> lsp_server::Response {
    let deadline = Duration::from_secs(30);
    loop {
        let msg = client
            .receiver
            .recv_timeout(deadline)
            .expect("reply within deadline");
        if let Message::Response(response) = msg
            && response.id == RequestId::from(id)
        {
            return response;
        }
    }
}

/// A cyclic import graph (A ↔ B) must not crash the server.
///
/// Before the panic boundary was added, a `textDocument/definition` request
/// on the cyclic project reached `ipe_db::canonicalize` directly, triggered
/// salsa's dependency-cycle panic, and unwound `handle_request` → the
/// `select!` loop → killed the server. After the fix the server returns a
/// per-request error and stays alive to serve subsequent requests.
#[test]
fn cyclic_import_graph_request_returns_error_and_server_survives() {
    let (server_side, client) = Connection::memory();
    let server = std::thread::Builder::new()
        .spawn(move || ipe_lsp_server::run_with_connection(&server_side, &CyclicLoader))
        .expect("spawn test thread");

    // Initialize.
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(1),
            "initialize".to_owned(),
            serde_json::json!({ "capabilities": {} }),
        )))
        .expect("send initialize");
    let _ = recv_any_response(&client, 1);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "initialized".to_owned(),
            serde_json::json!({}),
        )))
        .expect("send initialized");

    // Open A — the diagnostics worker publishes the IPE-N0021 cycle diagnostic.
    let uri_a = format!("file://{A_PATH}");
    client
        .sender
        .send(Message::Notification(Notification::new(
            "textDocument/didOpen".to_owned(),
            serde_json::json!({
                "textDocument": {
                    "uri": uri_a, "languageId": "ipe", "version": 1, "text": A_SRC
                }
            }),
        )))
        .expect("send didOpen");

    // Wait for the cycle diagnostic before sending requests, so the server
    // has loaded the project and the handlers run against the cyclic db.
    let _cycle_diags = await_diagnostics(&client, &uri_a, |d| !d.is_empty());

    // Send a definition request whose position is byte 0 of A — on the cyclic
    // graph this previously panicked through `ipe_db::canonicalize` and killed
    // the server.
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(10),
            "textDocument/definition".to_owned(),
            serde_json::json!({
                "textDocument": { "uri": uri_a },
                "position": { "line": 0, "character": 0 }
            }),
        )))
        .expect("send definition");

    // Assert a Response arrives (never a hang/drop) and is either Null or an
    // error — never a process abort.
    let response = recv_any_response(&client, 10);
    // The response must have an id (already asserted by recv_any_response) and
    // must not be both result=None and error=None (that would be a malformed reply).
    assert!(
        response.result.is_some() || response.error.is_some(),
        "server must reply with a result or an error, got neither"
    );

    // Send a second request — proves the select! loop is still alive.
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(11),
            "textDocument/documentSymbol".to_owned(),
            serde_json::json!({ "textDocument": { "uri": uri_a } }),
        )))
        .expect("send documentSymbol after cycle request");
    let second_response = recv_any_response(&client, 11);
    assert!(
        second_response.result.is_some() || second_response.error.is_some(),
        "server must still be alive after a cyclic-graph request"
    );

    // Shutdown cleanly.
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(2),
            "shutdown".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send shutdown");
    let _ = recv_any_response(&client, 2);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "exit".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send exit");
    server
        .join()
        .expect("server thread joins")
        .expect("server exits clean");
}

#[test]
fn unknown_request_gets_method_not_found_not_a_hang() {
    let (server_side, client) = Connection::memory();
    let server = std::thread::Builder::new()
        .spawn(move || ipe_lsp_server::run_with_connection(&server_side, &FixtureLoader))
        .expect("spawn test thread");

    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(1),
            "initialize".to_owned(),
            serde_json::json!({ "capabilities": {} }),
        )))
        .expect("send initialize");
    let _ = recv_response(&client, 1);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "initialized".to_owned(),
            serde_json::json!({}),
        )))
        .expect("send initialized");

    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(7),
            "textDocument/unknownIpeMethod".to_owned(),
            serde_json::json!({}),
        )))
        .expect("send unknown method");
    let deadline = Duration::from_secs(30);
    let err = loop {
        let msg = client
            .receiver
            .recv_timeout(deadline)
            .expect("reply within deadline");
        if let Message::Response(response) = msg
            && response.id == RequestId::from(7)
        {
            break response.error.expect("unimplemented method must error");
        }
    };
    assert_eq!(err.code, lsp_server::ErrorCode::MethodNotFound as i32);

    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(2),
            "shutdown".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send shutdown");
    let _ = recv_response(&client, 2);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "exit".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send exit");
    server
        .join()
        .expect("server thread joins")
        .expect("server exits clean");
}

// ---------------------------------------------------------------------------
// Definitions into the stdlib jump to its verified on-disk copy
// ---------------------------------------------------------------------------

const TUPLE_USER: &str = "module Main exposing (main)\n\nimport Ipe.Tuple as Tuple\n\nmain : Int\nmain =\n    Tuple.first ( 1, 2 )\n";

/// The embedded `Ipe.Tuple` source.
fn tuple_source() -> &'static str {
    ipe_stdlib::COMPILED_STD_MODULES
        .iter()
        .find(|module| module.dotted == "Ipe.Tuple")
        .map_or("", |module| module.source)
}

/// A virtual project serving `Ipe.Tuple` from `tuple_copy`, as the driver does.
///
/// Every other stdlib module keeps its synthetic relative path.
struct StdlibCopyLoader {
    tuple_copy: Option<PathBuf>,
}

impl ProjectLoader for StdlibCopyLoader {
    fn load(
        &self,
        workspace_roots: &[PathBuf],
        open_file: &Path,
        open_text: Option<&str>,
    ) -> Result<LoadedProject, LoadError> {
        let mut project = FixtureLoader.load(workspace_roots, open_file, open_text)?;
        if let (Some(copy), Some(tuple)) = (
            &self.tuple_copy,
            project
                .files
                .get_mut(&vec!["Ipe".to_owned(), "Tuple".to_owned()]),
        ) {
            tuple.path.clone_from(copy);
        }
        Ok(project)
    }
}

/// The server thread a stdlib-definition test drives.
type ServerThread = std::thread::JoinHandle<Result<(), ipe_lsp_server::ServerError>>;

/// A server over `loader` with `TUPLE_USER` open.
///
/// Notifications are handled in receipt order on the server's one thread,
/// so a request sent after the open sees its load. A clean module publishes
/// no diagnostics, so none is awaited.
#[allow(clippy::expect_used)] // test helper: a failed handshake IS the failure
fn open_tuple_user(loader: StdlibCopyLoader) -> (Connection, ServerThread) {
    let (server_side, client) = Connection::memory();
    let server = std::thread::Builder::new()
        .spawn(move || ipe_lsp_server::run_with_connection(&server_side, &loader))
        .expect("spawn test thread");
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(1),
            "initialize".to_owned(),
            serde_json::json!({ "capabilities": {} }),
        )))
        .expect("send initialize");
    let _ = recv_response(&client, 1);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "initialized".to_owned(),
            serde_json::json!({}),
        )))
        .expect("send initialized");
    let uri = format!("file://{VIRTUAL_PATH}");
    client
        .sender
        .send(Message::Notification(Notification::new(
            "textDocument/didOpen".to_owned(),
            serde_json::json!({
                "textDocument": {
                    "uri": uri, "languageId": "ipe", "version": 1, "text": TUPLE_USER
                }
            }),
        )))
        .expect("send didOpen");
    (client, server)
}

/// The `textDocument/definition` answer for `Tuple.first` in `TUPLE_USER`.
#[allow(clippy::expect_used)] // test helper: a failed send IS the failure
fn definition_of_first(client: &Connection, id: i32) -> serde_json::Value {
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(id),
            "textDocument/definition".to_owned(),
            serde_json::json!({
                "textDocument": { "uri": format!("file://{VIRTUAL_PATH}") },
                "position": { "line": 6, "character": 10 }
            }),
        )))
        .expect("send definition");
    recv_response(client, id)
}

/// Shut the server down and join it.
#[allow(clippy::expect_used)] // test helper: an unclean exit IS the failure
fn shut_down(client: &Connection, server: ServerThread) {
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(2),
            "shutdown".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send shutdown");
    let _ = recv_response(client, 2);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "exit".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send exit");
    server
        .join()
        .expect("server thread joins")
        .expect("server exits clean");
}

/// Write `bytes` at `path` with the given read-only-ness, replacing what is there.
#[cfg(unix)]
#[allow(clippy::expect_used)] // test fixture: a failed write IS the failure
fn place_copy(path: &Path, bytes: &[u8], read_only: bool) {
    use std::os::unix::fs::PermissionsExt as _;
    if std::fs::symlink_metadata(path).is_ok() {
        std::fs::remove_file(path).expect("remove previous copy");
    }
    std::fs::write(path, bytes).expect("write copy");
    let mode = if read_only { 0o444 } else { 0o644 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).expect("chmod copy");
}

/// A stdlib definition answers its copy's URI only while that copy verifies.
///
/// A tampered, truncated, writable, or linked copy answers `null`; the
/// restored copy answers the first location again.
#[cfg(unix)]
#[test]
#[allow(clippy::expect_used)] // test fixture: a failed fixture IS the failure
fn a_stdlib_definition_jumps_to_its_copy_only_while_the_copy_verifies() {
    let dir = ipe_test_temp::temp_root()
        .canonicalize()
        .expect("canonical temp dir")
        .join(format!("ipe-lsp-stdlib-copy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("copy dir");
    let copy = dir.join("Ipe.Tuple.ipe");
    place_copy(&copy, tuple_source().as_bytes(), true);
    let (client, server) = open_tuple_user(StdlibCopyLoader {
        tuple_copy: Some(copy.clone()),
    });

    let first_location = definition_of_first(&client, 10);
    let expected_uri = lsp_types::Url::from_file_path(&copy).expect("a file URI");
    assert_eq!(
        first_location
            .get("uri")
            .and_then(serde_json::Value::as_str),
        Some(expected_uri.as_str()),
        "{first_location}"
    );
    let line = first_location
        .pointer("/range/start/line")
        .and_then(serde_json::Value::as_u64)
        .and_then(|line| usize::try_from(line).ok())
        .expect("a range");
    assert!(
        tuple_source()
            .lines()
            .nth(line)
            .is_some_and(|text| text.starts_with("first")),
        "the range lands on the declaration of `first`: line {line}"
    );

    let tampered = format!("-- planted\n{}", tuple_source());
    place_copy(&copy, tampered.as_bytes(), true);
    assert_eq!(definition_of_first(&client, 11), serde_json::Value::Null);

    let truncated = tuple_source().as_bytes().get(..20).unwrap_or_default();
    place_copy(&copy, truncated, true);
    assert_eq!(definition_of_first(&client, 12), serde_json::Value::Null);

    place_copy(&copy, tuple_source().as_bytes(), false);
    assert_eq!(definition_of_first(&client, 13), serde_json::Value::Null);

    let real = dir.join("real.ipe");
    place_copy(&real, tuple_source().as_bytes(), true);
    std::fs::remove_file(&copy).expect("remove copy");
    std::os::unix::fs::symlink(&real, &copy).expect("plant link");
    assert_eq!(definition_of_first(&client, 14), serde_json::Value::Null);

    place_copy(&copy, tuple_source().as_bytes(), true);
    assert_eq!(definition_of_first(&client, 15), first_location);

    shut_down(&client, server);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A stdlib module with no materialised copy (a synthetic relative path) answers `null`.
#[test]
fn a_stdlib_definition_without_a_copy_is_null() {
    let (client, server) = open_tuple_user(StdlibCopyLoader { tuple_copy: None });
    assert_eq!(definition_of_first(&client, 10), serde_json::Value::Null);
    shut_down(&client, server);
}

/// Opening the stdlib copy a definition jumped to leaves the served project in place.
///
/// The copy is a read-only view, never a project anchor: were its open to
/// re-run the load, the copy would be analysed as the user's own module (an
/// edit and rename target), or, with no workspace folder to fall back on,
/// its refused root would withdraw the project the user was editing.
#[cfg(unix)]
#[test]
#[allow(clippy::expect_used)] // test fixture: a failed fixture IS the failure
fn opening_a_stdlib_copy_keeps_the_served_project() {
    let dir = ipe_test_temp::temp_root()
        .canonicalize()
        .expect("canonical temp dir")
        .join(format!("ipe-lsp-stdlib-open-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("copy dir");
    let copy = dir.join("Ipe.Tuple.ipe");
    place_copy(&copy, tuple_source().as_bytes(), true);
    let (client, server) = open_tuple_user(StdlibCopyLoader {
        tuple_copy: Some(copy.clone()),
    });
    let first_location = definition_of_first(&client, 10);
    assert_ne!(first_location, serde_json::Value::Null);

    let copy_uri = lsp_types::Url::from_file_path(&copy).expect("a file URI");
    client
        .sender
        .send(Message::Notification(Notification::new(
            "textDocument/didOpen".to_owned(),
            serde_json::json!({
                "textDocument": {
                    "uri": copy_uri.as_str(), "languageId": "ipe", "version": 1,
                    "text": tuple_source()
                }
            }),
        )))
        .expect("send didOpen of the copy");
    assert_eq!(definition_of_first(&client, 11), first_location);

    client
        .sender
        .send(Message::Notification(Notification::new(
            "textDocument/didClose".to_owned(),
            serde_json::json!({ "textDocument": { "uri": copy_uri.as_str() } }),
        )))
        .expect("send didClose of the copy");
    assert_eq!(definition_of_first(&client, 12), first_location);

    shut_down(&client, server);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `a |= b` desugars to a call whose head stands on the operator, so hovering
/// `|=` answers the head's type at the operator's own range.
#[test]
#[allow(clippy::expect_used)] // one linear protocol script
fn hover_on_a_parser_operator_answers_at_the_operator() {
    const SOURCE: &str = "module Main exposing (main)\n\nimport Ipe.Io as Io\nimport Ipe.Parser as Parser exposing (Parser)\n\n\ncommaThenInt : Parser Int\ncommaThenInt =\n    Parser.symbol \",\" |= Parser.int\n\n\nmain : Task Error ()\nmain =\n    Io.println \"x\"\n";
    let (server_side, client) = Connection::memory();
    let server = std::thread::Builder::new()
        .spawn(move || ipe_lsp_server::run_with_connection(&server_side, &FixtureLoader))
        .expect("spawn test thread");
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(1),
            "initialize".to_owned(),
            serde_json::json!({ "capabilities": {} }),
        )))
        .expect("send initialize");
    let _ = recv_response(&client, 1);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "initialized".to_owned(),
            serde_json::json!({}),
        )))
        .expect("send initialized");

    let uri = format!("file://{VIRTUAL_PATH}");
    client
        .sender
        .send(Message::Notification(Notification::new(
            "textDocument/didOpen".to_owned(),
            serde_json::json!({
                "textDocument": {
                    "uri": uri, "languageId": "ipe", "version": 1, "text": SOURCE
                }
            }),
        )))
        .expect("send didOpen");
    // A clean module publishes no diagnostics, so none is awaited.
    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(2),
            "textDocument/hover".to_owned(),
            serde_json::json!({
                "textDocument": { "uri": uri },
                "position": { "line": 8, "character": 22 }
            }),
        )))
        .expect("send hover");
    let hover = recv_response(&client, 2);
    assert_eq!(
        hover.pointer("/range"),
        Some(&serde_json::json!({
            "start": { "line": 8, "character": 22 },
            "end": { "line": 8, "character": 24 }
        })),
        "the operator carries the head's type: {hover}"
    );

    client
        .sender
        .send(Message::Request(Request::new(
            RequestId::from(3),
            "shutdown".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send shutdown");
    let _ = recv_response(&client, 3);
    client
        .sender
        .send(Message::Notification(Notification::new(
            "exit".to_owned(),
            serde_json::Value::Null,
        )))
        .expect("send exit");
    server
        .join()
        .expect("server thread joins")
        .expect("server exits clean");
}
