//! The `emit_spine` / `emit_module_file` rendering entry points, tested in
//! isolation.
//!
//! These two functions are ADDITIVE — nothing in the public emission path
//! (`RustBackend::emit` → `project::emit_program`) calls them yet. This binary
//! proves they exist, are individually callable, and
//! route items to the two output tiers the design doc §2.1/§2.2 mandates:
//!
//! * `emit_spine` → preamble banner + kernel-wrapper prelude + `fn main()` +
//!   record structs + (for a Db-using program) the `SqlValue`/`SqlField` enum
//!   declarations immediately before the record structs — but NEITHER
//!   module's own `Func`/`EnumDef`.
//! * `emit_module_file(program, &home)` → ONLY that home's `EnumDef`s +
//!   `Func`s, each `pub(crate)`-prefixed, opening with `use crate::*;`.
//!
//! The hand-built `Program`s mirror `tests/golden.rs`'s `build_m0` shape,
//! extended with a second `home` (and, for the Db fixture, the two synthetic
//! `SqlValue`/`SqlField` Prelude built-ins the lowerer injects, carrying the
//! empty canonical home — see design doc §2.2).

use ipe_backend::Backend;
use ipe_backend_rust::RustBackend;
use ipe_diagnostics::DResult;
use ipe_intern::Interner;
use ipe_ir::{EnumDef, Expr, Func, FuncId, IrType, ModPath, Module, Program, TypeDef, Variant};

/// A no-op module with every `uses_*` flag `false` and no items — callers
/// override `types`/`funcs` as needed.
const fn empty_module(name: ModPath) -> Module {
    Module {
        name,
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
    }
}

/// A nullary-variant enum owned by `home`.
fn enum_def(name: ipe_intern::Symbol, variant: ipe_intern::Symbol, home: ModPath) -> EnumDef {
    EnumDef {
        name,
        home,
        type_params: vec![],
        variants: vec![Variant {
            name: variant,
            fields: vec![],
        }],
    }
}

/// A zero-param `-> ()` function returning `()`, owned by `home`: a runnable
/// program entry.
const fn unit_main(id: u32, name: ipe_intern::Symbol, home: ModPath) -> Func {
    Func {
        id: FuncId::from_raw(id),
        name,
        home,
        type_params: vec![],
        row_params: vec![],
        params: vec![],
        ret: IrType::Unit,
        body: Expr::Unit,
    }
}

/// A zero-param `-> Int` function returning `0`, owned by `home`.
const fn int_func(id: u32, name: ipe_intern::Symbol, home: ModPath) -> Func {
    Func {
        id: FuncId::from_raw(id),
        name,
        home,
        type_params: vec![],
        row_params: vec![],
        params: vec![],
        ret: IrType::Int,
        body: Expr::Int(0),
    }
}

/// Two-module program: `Lib` owns `Color`/`libHelper`, `Main` owns
/// `Msg`/`main`. No Db usage — `uses_db` is false.
fn build_two_module(interner: &mut Interner) -> DResult<(Program, ModPath, ModPath)> {
    let lib_mod = interner.intern("Lib")?;
    let main_mod = interner.intern("Main")?;
    let color = interner.intern("Color")?;
    let red = interner.intern("Red")?;
    let msg = interner.intern("Msg")?;
    let increment = interner.intern("Increment")?;
    let lib_helper = interner.intern("libHelper")?;
    let main_fn = interner.intern("main")?;

    let lib_home = ModPath(vec![lib_mod]);
    let main_home = ModPath(vec![main_mod]);

    let mut module = empty_module(main_home.clone());
    module.types = vec![
        TypeDef::Enum(enum_def(color, red, lib_home.clone())),
        TypeDef::Enum(enum_def(msg, increment, main_home.clone())),
    ];
    module.funcs = vec![
        int_func(0, lib_helper, lib_home.clone()),
        unit_main(1, main_fn, main_home.clone()),
    ];
    module.entry = Some(FuncId::from_raw(1));

    Ok((
        Program {
            imports_unsafe_submodule: false,
            imported_web_capabilities: std::collections::BTreeSet::new(),
            effect_demands: Vec::new(),
            modules: vec![module],
        },
        lib_home,
        main_home,
    ))
}

/// Two-module program AS ABOVE, plus the two synthetic `SqlValue`/`SqlField`
/// Prelude built-ins (empty canonical home) the lowerer injects for a
/// Db-using program. Their presence makes the backend's `uses_db` scan fire.
fn build_two_module_db(interner: &mut Interner) -> DResult<(Program, ModPath, ModPath)> {
    let lib_mod = interner.intern("Lib")?;
    let main_mod = interner.intern("Main")?;
    let color = interner.intern("Color")?;
    let red = interner.intern("Red")?;
    let msg = interner.intern("Msg")?;
    let increment = interner.intern("Increment")?;
    let lib_helper = interner.intern("libHelper")?;
    let main_fn = interner.intern("main")?;
    let sqlvalue = interner.intern("SqlValue")?;
    let sqlfield = interner.intern("SqlField")?;
    let sql_string = interner.intern("SqlString")?;
    let set_field = interner.intern("SetField")?;

    let lib_home = ModPath(vec![lib_mod]);
    let main_home = ModPath(vec![main_mod]);
    let empty_home = ModPath(vec![]);

    let mut module = empty_module(main_home.clone());
    // The `uses_db` scan keys off the presence of the SqlValue/SqlField enums.
    module.types = vec![
        TypeDef::Enum(enum_def(color, red, lib_home.clone())),
        TypeDef::Enum(enum_def(msg, increment, main_home.clone())),
        TypeDef::Enum(enum_def(sqlvalue, sql_string, empty_home.clone())),
        TypeDef::Enum(enum_def(sqlfield, set_field, empty_home)),
    ];
    module.funcs = vec![
        int_func(0, lib_helper, lib_home.clone()),
        unit_main(1, main_fn, main_home.clone()),
    ];
    module.entry = Some(FuncId::from_raw(1));

    Ok((
        Program {
            imports_unsafe_submodule: false,
            imported_web_capabilities: std::collections::BTreeSet::new(),
            effect_demands: Vec::new(),
            modules: vec![module],
        },
        lib_home,
        main_home,
    ))
}

#[test]
fn emit_spine_holds_program_wide_content_not_module_items() -> DResult<()> {
    let mut interner = Interner::new();
    let (program, _lib_home, _main_home) = build_two_module(&mut interner)?;
    let backend = RustBackend::new(&interner);

    let spine = backend.emit_spine(&program)?;

    // Program-wide content is present.
    assert!(
        spine.contains("fn main()"),
        "spine must carry the entry point `fn main()`"
    );
    assert!(
        spine.contains(ipe_intern::ERROR_USE_ITEM),
        "spine must carry the fixed kernel-wrapper prelude"
    );

    // Neither module's OWN items appear in the spine.
    assert!(
        !spine.contains("enum LibColor"),
        "Lib's enum must NOT be in the spine"
    );
    assert!(
        !spine.contains("enum MainMsg"),
        "Main's enum must NOT be in the spine"
    );
    assert!(
        !spine.contains("lib_lib_helper") && !spine.contains("fn main_main"),
        "neither module's user funcs may be in the spine"
    );
    Ok(())
}

#[test]
fn emit_module_file_holds_only_that_homes_items_pub_crate_and_barrel() -> DResult<()> {
    let mut interner = Interner::new();
    let (program, lib_home, main_home) = build_two_module(&mut interner)?;
    let backend = RustBackend::new(&interner);

    let lib_file = backend.emit_module_file(&program, &lib_home)?;

    // Opens with the flat-barrel glob import (design doc §2.1).
    assert!(
        lib_file.trim_start().starts_with("use crate::*;"),
        "module file must open with `use crate::*;`, got:\n{lib_file}"
    );
    // Lib's OWN items, pub(crate)-prefixed.
    assert!(
        lib_file.contains("pub(crate) enum LibColor"),
        "Lib's enum must be present, pub(crate)-prefixed, got:\n{lib_file}"
    );
    assert!(
        lib_file.contains("pub(crate) fn lib_lib_helper"),
        "Lib's func must be present, pub(crate)-prefixed, got:\n{lib_file}"
    );
    // NO bare `pub ` item declarations leak through (only `pub(crate)`).
    assert!(
        !lib_file.contains("pub enum ") && !lib_file.contains("pub fn "),
        "module-file items must be pub(crate), never bare pub, got:\n{lib_file}"
    );
    // Main's items must NOT appear in Lib's file.
    assert!(
        !lib_file.contains("MainMsg") && !lib_file.contains("main_main"),
        "Lib's file must contain ONLY Lib's items, got:\n{lib_file}"
    );

    // And the reciprocal for Main's file.
    let main_file = backend.emit_module_file(&program, &main_home)?;
    assert!(
        main_file.contains("pub(crate) enum MainMsg"),
        "Main's enum must be present in Main's file, got:\n{main_file}"
    );
    assert!(
        !main_file.contains("LibColor"),
        "Main's file must NOT contain Lib's enum, got:\n{main_file}"
    );
    Ok(())
}

#[test]
fn emit_spine_carries_sqlvalue_sqlfield_before_record_structs_for_db() -> DResult<()> {
    let mut interner = Interner::new();
    let (program, lib_home, _main_home) = build_two_module_db(&mut interner)?;
    let backend = RustBackend::new(&interner);

    let spine = backend.emit_spine(&program)?;

    // The synthetic Db enums route to Spine (design doc §2.2 fix).
    let sqlvalue_pos = spine
        .find("enum MainSqlValue")
        .expect("SqlValue enum must be declared in the spine");
    let sqlfield_pos = spine
        .find("enum MainSqlField")
        .expect("SqlField enum must be declared in the spine");
    assert!(
        sqlvalue_pos < sqlfield_pos,
        "SqlValue must be declared before SqlField (insertion order)"
    );

    // They must NOT appear in either module file (they belong to Spine only).
    let lib_file = backend.emit_module_file(&program, &lib_home)?;
    assert!(
        !lib_file.contains("SqlValue") && !lib_file.contains("SqlField"),
        "the Db enums must never land in a IpeModule file, got:\n{lib_file}"
    );
    Ok(())
}

/// A split program that only NAMES a `db`-gated type (a `Dsn` parameter, no Db
/// kernel, so no injected `SqlValue` / `SqlField`) turns `uses_db` on through
/// the type-closure fold. The spine must still emit, with no projection impls:
/// both emit paths share the one injected-enum gate, so the split path cannot
/// reach for an enum that was never injected.
#[test]
fn emit_spine_of_a_program_naming_only_a_db_type_has_no_projection() -> DResult<()> {
    let mut interner = Interner::new();
    let (mut program, lib_home, _main_home) = build_two_module(&mut interner)?;
    let dsn_param = interner.intern("dsn")?;
    let takes_dsn = interner.intern("takesDsn")?;
    let mut func = int_func(2, takes_dsn, lib_home);
    func.params = vec![ipe_ir::Param::owned(dsn_param, IrType::Dsn)];
    program
        .modules
        .first_mut()
        .expect("build_two_module returns one module")
        .funcs
        .push(func);
    let backend = RustBackend::new(&interner);

    let spine = backend.emit_spine(&program)?;
    assert!(
        !spine.contains("into_sql_param"),
        "no SqlValue was injected, so no projection impl may be emitted, got:\n{spine}"
    );
    backend.emit(&program)?;
    Ok(())
}

/// The emitted `src/main.rs` of a program whose `main` returns `ret`, laid out
/// over two homes (`split`, the spine) or one (single file); `entry` names
/// `main` as the module's entry.
fn entry_main_rs(ret: &IrType, split: bool, entry: bool) -> DResult<String> {
    let mut interner = Interner::new();
    let (mut program, lib_home, main_home) = build_two_module(&mut interner)?;
    for module in &mut program.modules {
        module.entry = entry.then_some(FuncId::from_raw(1));
        for func in &mut module.funcs {
            if func.id == FuncId::from_raw(1) {
                func.ret = ret.clone();
            }
            if !split && func.home == lib_home {
                func.home = main_home.clone();
            }
        }
        if !split {
            for TypeDef::Enum(e) in &mut module.types {
                e.home = main_home.clone();
            }
        }
    }
    let project = RustBackend::new(&interner).emit(&program)?;
    Ok(project
        .files
        .iter()
        .find(|(path, _)| path.as_str() == "src/main.rs")
        .map(|(_, text)| text.clone())
        .unwrap_or_default())
}

const RUN_BLOCKING_ENTRY: &str = "match run_blocking_entry(ipe_main) {";
const BLOCK_ON_ENTRY: &str = "match block_on_entry(ipe_main) {";

/// Every shape-app leaf `main` returns runs through `run_blocking_entry` in
/// both layouts: the spine and the single file read the one `EntryRun`
/// classification the lowerer admits by, so no leaf the lowerer accepts can
/// reach `block_on_entry`, which `cargo` refuses for a non-future.
#[test]
fn every_shape_leaf_entry_runs_blocking_in_both_layouts() -> DResult<()> {
    for leaf in [
        IrType::WebApp,
        IrType::TuiApp,
        IrType::CliApp,
        IrType::WorkerApp,
    ] {
        for split in [true, false] {
            let main_rs = entry_main_rs(&leaf, split, true)?;
            assert!(
                main_rs.contains(RUN_BLOCKING_ENTRY) && !main_rs.contains(BLOCK_ON_ENTRY),
                "{leaf:?} (split: {split}) must run through `run_blocking_entry`:\n{main_rs}"
            );
        }
    }
    Ok(())
}

/// A task `main` keeps `block_on_entry` in both layouts.
#[test]
fn a_task_entry_blocks_on_in_both_layouts() -> DResult<()> {
    for split in [true, false] {
        let main_rs = entry_main_rs(&IrType::Task(Box::new(IrType::Unit)), split, true)?;
        assert!(
            main_rs.contains(BLOCK_ON_ENTRY) && !main_rs.contains(RUN_BLOCKING_ENTRY),
            "a task entry (split: {split}) must run through `block_on_entry`:\n{main_rs}"
        );
    }
    Ok(())
}

/// A `main` the IR names no entry for is refused in both layouts, for every run
/// form, as a program with no `main` (`IPE-L0136`): a value's spelling never
/// makes it the entry.
#[test]
fn a_main_the_ir_names_no_entry_for_is_refused_with_l0136() {
    for ret in [IrType::WorkerApp, IrType::Unit] {
        for split in [true, false] {
            let got = entry_main_rs(&ret, split, false);
            assert!(
                matches!(
                    got,
                    Err(ipe_diagnostics::Diagnostic::Lower {
                        msg: ipe_diagnostics::LowerError::MissingEntryMain,
                        ..
                    })
                ),
                "a `main` with no IR entry must be refused ({ret:?}, split: {split}): {got:?}"
            );
        }
    }
}

/// A program with no `main` at all is refused at `ipe` time with IPE-L0136
/// in both layouts and through the spine entry point: the epilogue's
/// `fn main` calls `ipe_main`, which such a crate never defines, so emitting
/// it would hand `cargo` an `E0425`.
#[test]
fn a_program_without_main_is_refused_with_l0136() -> DResult<()> {
    for split in [true, false] {
        let mut interner = Interner::new();
        let (mut program, lib_home, main_home) = build_two_module(&mut interner)?;
        let value = interner.intern("value")?;
        for module in &mut program.modules {
            module.entry = None;
            for func in &mut module.funcs {
                if func.id == FuncId::from_raw(1) {
                    func.name = value;
                }
                if !split && func.home == lib_home {
                    func.home = main_home.clone();
                }
            }
        }
        let backend = RustBackend::new(&interner);
        let refused = |got: Option<&ipe_diagnostics::Diagnostic>| {
            matches!(
                got,
                Some(ipe_diagnostics::Diagnostic::Lower {
                    msg: ipe_diagnostics::LowerError::MissingEntryMain,
                    ..
                })
            )
        };
        let emitted = backend.emit(&program);
        assert!(
            refused(emitted.as_ref().err()),
            "emit (split: {split}): {:?}",
            emitted.err()
        );
        let spine = backend.emit_spine(&program);
        assert!(
            refused(spine.as_ref().err()),
            "emit_spine (split: {split}): {:?}",
            spine.err()
        );
        if let Err(diag) = emitted {
            assert_eq!(diag.code(), ipe_diagnostics::IPE_L0136);
        }
    }
    Ok(())
}

/// An IR entry with no run form is refused in both layouts as an `ipe`-time
/// `CompilerBug`, never a crate `cargo` refuses.
#[test]
fn a_non_runnable_entry_is_a_compiler_bug() -> DResult<()> {
    for split in [true, false] {
        let mut interner = Interner::new();
        let (mut program, lib_home, main_home) = build_two_module(&mut interner)?;
        for module in &mut program.modules {
            module.entry = Some(FuncId::from_raw(0));
            if !split {
                for func in &mut module.funcs {
                    if func.home == lib_home {
                        func.home = main_home.clone();
                    }
                }
            }
        }
        let got = RustBackend::new(&interner).emit(&program);
        assert!(
            matches!(
                got,
                Err(ipe_diagnostics::Diagnostic::CompilerBug {
                    where_: "ipe_ir::ProgramEntry::of_root",
                    ..
                })
            ),
            "a non-runnable entry must be refused (split: {split}): {:?}",
            got.as_ref().err()
        );
    }
    Ok(())
}

/// The IR entry, not a spelling, takes the name the epilogue calls: an entry
/// other than `Main.main` renders as `ipe_main`, and `Main.main` renders under
/// its own module-qualified name.
#[test]
fn the_ir_entry_takes_the_entry_name_whatever_its_spelling() -> DResult<()> {
    for split in [true, false] {
        let mut interner = Interner::new();
        let (mut program, lib_home, main_home) = build_two_module(&mut interner)?;
        for module in &mut program.modules {
            module.entry = Some(FuncId::from_raw(0));
            for func in &mut module.funcs {
                if func.id == FuncId::from_raw(0) {
                    func.ret = IrType::Unit;
                    func.body = Expr::Unit;
                }
                if !split && func.home == lib_home {
                    func.home = main_home.clone();
                }
            }
        }
        let project = RustBackend::new(&interner).emit(&program)?;
        let all: String = project
            .files
            .iter()
            .map(|(_, text)| text.as_str())
            .collect();
        assert_eq!(
            all.matches("fn ipe_main(").count(),
            1,
            "exactly the entry is `ipe_main` (split: {split}):\n{all}"
        );
        assert!(
            all.contains("fn main_main("),
            "`Main.main` keeps its own name (split: {split}):\n{all}"
        );
    }
    Ok(())
}
