//! Every emit query admits the build's delivery target first.
//!
//! `target_admission` judges the linked program for the config's target, and
//! `admitted_program` is the one read of the program every emit query makes,
//! so no query yields emitted Rust for a program its target refuses. Each
//! refusal here has a control that drops the guarded element and is admitted.

use ipe_backend_rust::{
    BuildIntent, CrateName, DbDriver, EmitHost, EmitSettings, FrameOriginEntries, MountBase,
    ServedInstall, ServerOrigins,
};
use ipe_db::{BuildConfig, Db as _, IpeDatabase, ModuleOrigin, RustFileId, SourceFile, SourceRoot};
use ipe_diagnostics::{Diagnostic, Family, LowerError, NameError};
use ipe_intern::Symbol;
use ipe_ir::Target;

/// `Main` reaches the server-only `Crypto.sha1` kernel.
const SHA1_MAIN: &str = "module Main exposing (answer, main)\n\n\
    import Ipe.Bytes as Bytes\n\
    import Ipe.Crypto as Crypto\n\
    import Ipe.Task as Task\n\n\
    answer : String\n\
    answer = Crypto.digestToHex (Crypto.sha1 (Bytes.fromString \"x\"))\n\n\
    main : Task Error ()\n\
    main =\n\
    \x20   Task.map (\\_ -> ()) (Task.succeed answer)\n";

/// `Main` reaches the `String.toUpperIn` kernel, outside the WASI floor.
const UPPER_IN_MAIN: &str = "module Main exposing (answer, main)\n\n\
    import Ipe.Locale as Locale\n\
    import Ipe.String as String\n\
    import Ipe.Task as Task\n\n\
    answer : String\n\
    answer =\n\
    \x20   case Locale.fromTag \"tr\" of\n\
    \x20       Just tr -> String.toUpperIn tr \"istanbul\"\n\
    \x20       Nothing -> String.toUpper \"istanbul\"\n\n\
    main : Task Error ()\n\
    main =\n\
    \x20   Task.map (\\_ -> ()) (Task.succeed answer)\n";

/// `Main` reaches only kernels every target admits.
const PLAIN_MAIN: &str = "module Main exposing (answer, main)\n\n\
    import Ipe.String as String\n\
    import Ipe.Task as Task\n\n\
    answer : String\n\
    answer = String.fromInt 41\n\n\
    main : Task Error ()\n\
    main =\n\
    \x20   Task.map (\\_ -> ()) (Task.succeed answer)\n";

/// `Main`'s entry `main` imports `Helper` and reaches its `digest`, so the
/// entry closure leaves `Main` on its way to the denied kernel.
const HELPER_USER: &str = "module Main exposing (main)\n\n\
    import Helper exposing (digest)\n\n\
    main : String\n\
    main = digest\n";

/// `Helper` names the server-only `Crypto.sha1` kernel.
const SHA1_HELPER: &str = "module Helper exposing (digest)\n\n\
    import Ipe.Bytes as Bytes\n\
    import Ipe.Crypto as Crypto\n\n\
    digest : String\n\
    digest = Crypto.digestToHex (Crypto.sha1 (Bytes.fromString \"x\"))\n";

/// `Helper` names no kernel.
const PLAIN_HELPER: &str = "module Helper exposing (digest)\n\n\
    digest : String\n\
    digest = \"x\"\n";

/// `Main` has a type error and reaches `Crypto.sha1`.
const SHA1_AND_TYPE_ERROR: &str = "module Main exposing (answer, broken)\n\n\
    import Ipe.Bytes as Bytes\n\
    import Ipe.Crypto as Crypto\n\n\
    answer : String\n\
    answer = Crypto.digestToHex (Crypto.sha1 (Bytes.fromString \"x\"))\n\n\
    broken : Int\n\
    broken = \"not an int\"\n";

/// `Main` has the same type error and no kernel any target refuses.
const TYPE_ERROR_ONLY: &str = "module Main exposing (broken)\n\n\
    broken : Int\n\
    broken = \"not an int\"\n";

/// `Main` reaches the development-only `Debug.log`.
const DEBUG_MAIN: &str = "module Main exposing (answer, main)\n\n\
    import Ipe.Debug as Debug\n\
    import Ipe.Task as Task\n\n\
    answer : Int\n\
    answer = Debug.log \"answer\" 41\n\n\
    main : Task Error ()\n\
    main =\n\
    \x20   Task.map (\\_ -> ()) (Task.succeed answer)\n";

fn file(db: &IpeDatabase, path: &[&str], text: &str) -> SourceFile {
    SourceFile::new(
        db,
        path.iter().map(|s| (*s).to_owned()).collect(),
        text.to_owned(),
        ModuleOrigin::User,
    )
}

/// A source root of the user `files` and the compiled-source stdlib closure
/// they import.
fn root_of(db: &IpeDatabase, files: &[(&str, SourceFile)]) -> SourceRoot {
    let paths: Vec<([&str; 1], SourceFile)> = files.iter().map(|(n, f)| ([*n], *f)).collect();
    let files: Vec<(&[&str], SourceFile)> = paths.iter().map(|(p, f)| (p.as_slice(), *f)).collect();
    super::std_root::root_with_std(db, &files)
}

/// A build config for `target` and `intent`, every other setting at its
/// default.
fn config(db: &IpeDatabase, target: Target, intent: BuildIntent) -> BuildConfig {
    BuildConfig::new(
        db,
        EmitSettings {
            db_driver: DbDriver::Sqlite,
            ffi: None,
            target,
            wasm_public_env: Vec::new(),
            mount_base: MountBase::root(),
            server_origins: ServerOrigins::none(),
            frame_origins: FrameOriginEntries::none(),
            wasm_hydrate_mode: false,
            runtime_dep: None,
            debugger: false,
            crate_name: CrateName::SingleFile,
            hot_appearance: false,
            host: EmitHost::Served(ServedInstall::Off),
            intent,
        },
    )
}

/// The dotted module path of `home`.
fn dotted(db: &IpeDatabase, home: &[Symbol]) -> String {
    let interner = db.interner().lock();
    home.iter()
        .map(|s| interner.resolve(*s).unwrap_or("?"))
        .collect::<Vec<_>>()
        .join(".")
}

/// One emit query's outcome, its emitted value dropped.
type QueryOutcome = Result<(), (Diagnostic, Vec<Symbol>)>;

/// The result of each of the four emit queries, by query name, with the error
/// kept and the emitted value dropped.
#[allow(clippy::expect_used)] // a test helper: a program that does not lower has no homes to emit
fn every_emit_query(
    db: &IpeDatabase,
    root: SourceRoot,
    entry: SourceFile,
    config: BuildConfig,
) -> Vec<(String, QueryOutcome)> {
    let mut results = vec![
        (
            "emit_manifest".to_owned(),
            ipe_db::emit_manifest(db, root, entry, config)
                .clone()
                .map(drop),
        ),
        (
            "emit_project".to_owned(),
            ipe_db::emit_project(db, root, entry, config)
                .clone()
                .map(drop),
        ),
        (
            "emit_spine_file".to_owned(),
            ipe_db::emit_spine_file(db, root, entry, config)
                .clone()
                .map(drop),
        ),
    ];
    let homes = ipe_db::program_rust_file_ids(db, root, entry)
        .clone()
        .expect("the program lowers");
    assert!(!homes.is_empty(), "the program has at least one home");
    for home in &*homes {
        let id = RustFileId::new(db, home.clone());
        results.push((
            format!("emit_rust_file({})", dotted(db, &home.0)),
            ipe_db::emit_rust_file(db, root, entry, config, id)
                .clone()
                .map(drop),
        ));
    }
    results
}

/// Whether `diag` is the IPE-N0029 server-only kernel refusal.
const fn is_server_only_kernel(diag: &Diagnostic) -> bool {
    matches!(
        diag,
        Diagnostic::Name {
            msg: NameError::ServerOnlyKernelForWasm { .. },
            ..
        }
    )
}

#[test]
fn every_emit_query_refuses_a_denied_kernel_on_wasm_client() {
    let db = IpeDatabase::new();
    let main = file(&db, &["Main"], SHA1_MAIN);
    let root = root_of(&db, &[("Main", main)]);
    let wasm = config(&db, Target::WasmClient, BuildIntent::Release);
    for (query, result) in every_emit_query(&db, root, main, wasm) {
        let refusal = result.err();
        assert!(
            refusal
                .as_ref()
                .is_some_and(|(diag, _)| is_server_only_kernel(diag)),
            "{query} must refuse Crypto.sha1 with IPE-N0029: {refusal:?}"
        );
        assert_eq!(
            refusal.map(|(_, home)| dotted(&db, &home)).as_deref(),
            Some("Main"),
            "{query}: the refusal's home"
        );
    }
    let native = config(&db, Target::Native, BuildIntent::Release);
    for (query, result) in every_emit_query(&db, root, main, native) {
        assert!(result.is_ok(), "{query} under Native: {result:?}");
    }
}

#[test]
fn wasi_admission_refuses_a_kernel_off_the_sealed_floor() {
    let db = IpeDatabase::new();
    let main = file(&db, &["Main"], UPPER_IN_MAIN);
    let root = root_of(&db, &[("Main", main)]);
    let wasi = config(&db, Target::WasmWasi, BuildIntent::Release);
    let refused = ipe_db::emit_manifest(&db, root, main, wasi).clone();
    assert!(
        matches!(&refused, Err((diag, _)) if is_server_only_kernel(diag)),
        "WasmWasi must refuse String.toUpperIn with IPE-N0029: {refused:?}"
    );
    let native = config(&db, Target::Native, BuildIntent::Release);
    let admitted = ipe_db::emit_manifest(&db, root, main, native).clone();
    assert!(admitted.is_ok(), "Native admits it: {admitted:?}");
}

#[test]
fn a_cross_module_route_is_refused_with_the_server_module_home() {
    let db = IpeDatabase::new();
    let main = file(&db, &["Main"], HELPER_USER);
    let helper = file(&db, &["Helper"], SHA1_HELPER);
    let root = root_of(&db, &[("Main", main), ("Helper", helper)]);
    let wasm = config(&db, Target::WasmClient, BuildIntent::Release);
    for (query, result) in [
        (
            "target_admission",
            ipe_db::target_admission(&db, root, main, wasm).clone(),
        ),
        (
            "emit_manifest",
            ipe_db::emit_manifest(&db, root, main, wasm)
                .clone()
                .map(drop),
        ),
    ] {
        let refusal = result.err();
        assert!(
            refusal.as_ref().is_some_and(|(diag, _)| matches!(
                diag,
                Diagnostic::Name {
                    msg: NameError::ServerModuleReachableFromWasmClient { .. },
                    ..
                }
            )),
            "{query} must refuse the server module with IPE-N0030: {refusal:?}"
        );
        assert_eq!(
            refusal.map(|(_, home)| dotted(&db, &home)).as_deref(),
            Some("Helper"),
            "{query}: the refusal's home"
        );
    }

    let plain_helper = file(&db, &["Helper"], PLAIN_HELPER);
    let plain_root = root_of(&db, &[("Main", main), ("Helper", plain_helper)]);
    let admitted = ipe_db::target_admission(&db, plain_root, main, wasm).clone();
    assert!(
        admitted.is_ok(),
        "a kernel-free Helper is admitted: {admitted:?}"
    );
}

#[test]
fn target_admission_precedes_type_errors() {
    let db = IpeDatabase::new();
    let wasm = config(&db, Target::WasmClient, BuildIntent::Release);

    let both = file(&db, &["Main"], SHA1_AND_TYPE_ERROR);
    let root = root_of(&db, &[("Main", both)]);
    let refused = ipe_db::emit_manifest(&db, root, both, wasm).clone();
    assert!(
        matches!(&refused, Err((diag, _)) if is_server_only_kernel(diag)),
        "the target refusal comes before the type error: {refused:?}"
    );

    let typed = file(&db, &["Main"], TYPE_ERROR_ONLY);
    let typed_root = root_of(&db, &[("Main", typed)]);
    let type_error = ipe_db::emit_manifest(&db, typed_root, typed, wasm).clone();
    assert!(
        matches!(&type_error, Err((diag, _)) if diag.code().family() == Family::Type),
        "without the kernel the type error is reported: {type_error:?}"
    );
}

#[test]
fn release_debug_is_refused_by_every_emit_query() {
    let db = IpeDatabase::new();
    let main = file(&db, &["Main"], DEBUG_MAIN);
    let root = root_of(&db, &[("Main", main)]);
    let release = config(&db, Target::Native, BuildIntent::Release);
    for (query, result) in every_emit_query(&db, root, main, release) {
        assert!(
            matches!(
                &result,
                Err((
                    Diagnostic::Lower {
                        msg: LowerError::DevOnlyKernelInProduction { .. },
                        ..
                    },
                    _
                ))
            ),
            "{query} must refuse a release build reaching Debug.log: {result:?}"
        );
    }
    let development = config(&db, Target::Native, BuildIntent::Development);
    for (query, result) in every_emit_query(&db, root, main, development) {
        assert!(result.is_ok(), "{query} under Development: {result:?}");
    }
}

/// The body of the one `pub fn <name>` in `source` (its parameter list or
/// its generics opening right after the name), up to the next top-level `}`.
/// `None` when no such fn, or more than one, is found.
fn query_body<'s>(source: &'s str, name: &str) -> Option<&'s str> {
    let head = format!("pub fn {name}");
    let mut starts = source.match_indices(&head).filter(|(at, _)| {
        source
            .get(at + head.len()..)
            .and_then(|rest| rest.chars().next())
            .is_some_and(|next| next == '(' || next == '<')
    });
    let (start, _) = starts.next()?;
    if starts.next().is_some() {
        return None;
    }
    let rest = source.get(start..)?;
    let end = rest.find("\n}\n")?;
    rest.get(..end)
}

/// The scan finds a generic query's body and refuses a name it cannot pin
/// to one fn, so `emit_queries_read_only_the_admitted_program` cannot pass
/// on a body it never read.
#[test]
fn query_body_finds_generic_fns_and_refuses_ambiguity() {
    let source = "pub fn emit_rust_file<'db>(db: &'db ()) {\n    admitted_program(db);\n}\n\
        pub fn emit_rust_file_ids(db: &()) {\n    folded_program(db);\n}\n";
    assert_eq!(
        query_body(source, "emit_rust_file"),
        Some("pub fn emit_rust_file<'db>(db: &'db ()) {\n    admitted_program(db);")
    );
    assert_eq!(
        query_body(source, "emit_rust"),
        None,
        "a name prefix is no fn"
    );
    let twice = "pub fn a() {\n}\npub fn a() {\n}\n";
    assert_eq!(query_body(twice, "a"), None, "two fns of one name");
}

#[test]
fn emit_queries_read_only_the_admitted_program() {
    let source = include_str!("../../src/lib.rs");
    for name in [
        "emit_project",
        "emit_spine_file",
        "emit_rust_file",
        "emit_manifest",
    ] {
        let body = query_body(source, name);
        assert!(body.is_some(), "the body of `{name}` was not found");
        let body: String = body
            .unwrap_or_default()
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(
            body.contains("admitted_program("),
            "`{name}` must read the program through `admitted_program`"
        );
        assert!(
            !body.contains("folded_program("),
            "`{name}` must not read `folded_program` around admission"
        );
    }
}

/// Plain programs are admitted on every target's emit path, so the refusals
/// above are about the kernel, not the program's shape.
#[test]
fn a_plain_program_is_admitted_on_every_target() {
    let db = IpeDatabase::new();
    let main = file(&db, &["Main"], PLAIN_MAIN);
    let root = root_of(&db, &[("Main", main)]);
    for target in [Target::Native, Target::WasmClient, Target::WasmWasi] {
        let wasm = config(&db, target, BuildIntent::Release);
        let admitted = ipe_db::target_admission(&db, root, main, wasm).clone();
        assert!(admitted.is_ok(), "{target:?}: {admitted:?}");
    }
}

/// `Main` reaches the native-only `Crypto.hmacSha1` kernel.
const HMAC_SHA1_MAIN: &str = "module Main exposing (main, sign)\n\n\
    import Ipe.Bytes as Bytes\n\
    import Ipe.Crypto as Crypto exposing (Key, Mac)\n\
    import Ipe.List as List\n\
    import Ipe.Task as Task\n\n\
    sign : Key -> Mac\n\
    sign key = Crypto.hmacSha1 key (Bytes.fromString \"x\")\n\n\
    main : Task Error ()\n\
    main =\n\
    \x20   Task.map (\\_ -> ()) (Task.succeed (List.map sign []))\n";

#[test]
fn wasm_client_admission_refuses_hmac_sha1() {
    let db = IpeDatabase::new();
    let main = file(&db, &["Main"], HMAC_SHA1_MAIN);
    let root = root_of(&db, &[("Main", main)]);
    let wasm = config(&db, Target::WasmClient, BuildIntent::Release);
    let refused = ipe_db::emit_manifest(&db, root, main, wasm).clone();
    assert!(
        matches!(&refused, Err((Diagnostic::Name {
            msg: NameError::ServerOnlyKernelForWasm { name, .. },
            ..
        }, _)) if &**name == "hmacSha1"),
        "WasmClient must refuse Crypto.hmacSha1 with IPE-N0029: {refused:?}"
    );
    let native = config(&db, Target::Native, BuildIntent::Release);
    let admitted = ipe_db::emit_manifest(&db, root, main, native).clone();
    assert!(
        admitted.is_ok(),
        "Native admits Crypto.hmacSha1: {:?}",
        admitted.err()
    );
}
