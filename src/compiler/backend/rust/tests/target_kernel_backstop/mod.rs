//! The emitter refuses a kernel its target has no denotation for.
//!
//! The target admission gate refuses such a program before emission; this
//! backstop re-judges every kernel site in `EmitCtx::build`, the one context
//! every emission entry builds, so a program that reaches the backend without
//! that gate still emits no Rust naming a runtime symbol the target lacks.
//! The same context refuses a development-only module in a Release emit.

use ipe_backend::Backend;
use ipe_backend_rust::{BuildIntent, RustBackend};
use ipe_diagnostics::{DResult, Diagnostic};
use ipe_intern::{Interner, Symbol};
use ipe_ir::{
    CallPin, Callee, Expr, Func, FuncId, IrType, KernelFn, ModPath, Module, OnFormKind, Program,
    Target,
};

/// The `where_` the backstop's refusal names.
const BACKSTOP: &str = "ipe_backend_rust::target_kernels::refuse_unavailable_site";

const fn module(name: ModPath, funcs: Vec<Func>, entry: Option<FuncId>) -> Module {
    Module {
        name,
        types: vec![],
        funcs,
        entry,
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
        uses_crypto: true,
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
    }
}

/// A program whose `main` body calls `Crypto.sha1`, and its main home.
fn sha1_program(interner: &mut Interner) -> DResult<(Program, ModPath)> {
    let home = ModPath(vec![interner.intern("Main")?]);
    let main: Symbol = interner.intern("main")?;
    let main_fn = Func {
        id: FuncId::from_raw(0),
        name: main,
        home: home.clone(),
        type_params: vec![],
        row_params: vec![],
        params: vec![],
        ret: IrType::Str,
        body: Expr::Call {
            callee: Callee::Kernel(KernelFn::CryptoSha1),
            args: vec![Expr::Str("x".to_owned())],
            pin: CallPin::None,
            on_form: OnFormKind::NotForm,
        },
    };
    let program = Program {
        imports_unsafe_submodule: false,
        imported_web_capabilities: std::collections::BTreeSet::new(),
        effect_demands: Vec::new(),
        modules: vec![module(
            home.clone(),
            vec![main_fn],
            Some(FuncId::from_raw(0)),
        )],
    };
    Ok((program, home))
}

/// Whether `result` failed with the backstop's own refusal.
fn is_backstop<T>(result: &DResult<T>) -> bool {
    matches!(result, Err(Diagnostic::CompilerBug { where_, .. }) if *where_ == BACKSTOP)
}

#[test]
fn the_emitter_refuses_an_unavailable_kernel_on_each_entry() -> DResult<()> {
    let mut interner = Interner::new();
    let (program, home) = sha1_program(&mut interner)?;

    let wasm = RustBackend::new(&interner).with_target(Target::WasmClient);
    let emit = wasm.emit(&program);
    assert!(
        is_backstop(&emit),
        "emit under WasmClient: {:?}",
        emit.err()
    );
    let spine = wasm.emit_spine(&program);
    assert!(
        is_backstop(&spine),
        "emit_spine under WasmClient: {:?}",
        spine.err()
    );
    let file = wasm.emit_module_file(&program, &home);
    assert!(
        is_backstop(&file),
        "emit_module_file under WasmClient: {:?}",
        file.err()
    );

    let native = RustBackend::new(&interner).with_target(Target::Native);
    assert!(!is_backstop(&native.emit(&program)), "emit under Native");
    assert!(
        !is_backstop(&native.emit_spine(&program)),
        "emit_spine under Native"
    );
    assert!(
        !is_backstop(&native.emit_module_file(&program, &home)),
        "emit_module_file under Native"
    );
    Ok(())
}

/// The `where_` the development-only backstop's refusal names.
const DEV_ONLY: &str = "ipe_backend_rust::EmitCtx::build::dev_only";

/// Whether `result` failed with the development-only backstop's refusal.
fn is_dev_only<T>(result: &DResult<T>) -> bool {
    matches!(result, Err(Diagnostic::CompilerBug { where_, .. }) if *where_ == DEV_ONLY)
}

/// A module using `Debug.*` never reaches a Release emit on any entry: the
/// front end's `IPE-L0140` refuses it, and an emit reached without that gate
/// (the IR-cache tier) is refused by `EmitCtx::build`. A development build
/// of the same program is not refused.
#[test]
fn the_emitter_refuses_debug_in_a_release_emit_on_each_entry() -> DResult<()> {
    let mut interner = Interner::new();
    let (mut program, home) = sha1_program(&mut interner)?;
    for module in &mut program.modules {
        module.uses_debug = true;
    }

    let release = RustBackend::new(&interner).with_build_intent(BuildIntent::Release);
    let emit = release.emit(&program);
    assert!(is_dev_only(&emit), "emit under Release: {:?}", emit.err());
    let spine = release.emit_spine(&program);
    assert!(
        is_dev_only(&spine),
        "emit_spine under Release: {:?}",
        spine.err()
    );
    let file = release.emit_module_file(&program, &home);
    assert!(
        is_dev_only(&file),
        "emit_module_file under Release: {:?}",
        file.err()
    );

    let dev = RustBackend::new(&interner).with_build_intent(BuildIntent::Development);
    assert!(!is_dev_only(&dev.emit(&program)), "emit under Development");
    assert!(
        !is_dev_only(&dev.emit_spine(&program)),
        "emit_spine under Development"
    );
    assert!(
        !is_dev_only(&dev.emit_module_file(&program, &home)),
        "emit_module_file under Development"
    );
    Ok(())
}
