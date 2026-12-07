//! The program entry a backend fixture needs. `emit` refuses a program whose
//! `Main` defines no `main` (IPE-L0136): its epilogue's `fn main` would call an
//! `ipe_main` the crate never defines. A fixture that is not about the entry
//! gets the smallest runnable one.

#![allow(dead_code)] // each test binary uses the helpers its fixtures need

use ipe_diagnostics::{DResult, Diagnostic};
use ipe_intern::{Interner, Symbol};
use ipe_ir::{Expr, Func, FuncId, IrType, ModPath, Program};

fn fixture_bug(detail: &str) -> Diagnostic {
    Diagnostic::CompilerBug {
        where_: "tests::support::entry",
        detail: detail.to_owned(),
    }
}

/// Intern the `Main` module name and the `main` entry name, so a later
/// [`with_main`] can name the entry through a shared `&Interner`.
#[allow(clippy::expect_used)] // interning two fixed literals cannot fail
pub fn intern_main(interner: &mut Interner) -> Symbol {
    interner.intern("main").expect("intern main");
    interner.intern("Main").expect("intern Main")
}

/// `program` with a `Main.main : ()` entry when no module names one: an
/// existing `Main.main` becomes the entry, else a fresh one is added with the
/// next unused `FuncId`.
///
/// # Errors
/// A program with no `Main` module, which no `main` can live in, or a full
/// `FuncId` space.
pub fn give_main(program: &mut Program, interner: &mut Interner) -> DResult<()> {
    interner.intern("main")?;
    interner.intern("Main")?;
    entry_into(program, interner)
}

/// A copy of `program` carrying a `Main.main` entry, as [`give_main`] adds it,
/// for a fixture holding only a shared `&Interner`; [`intern_main`] must have
/// named `main` and `Main` first.
#[allow(clippy::expect_used)] // a fixture without `Main` is a broken test
pub fn with_main(program: &Program, interner: &Interner) -> Program {
    let mut program = program.clone();
    entry_into(&mut program, interner).expect("a `Main` fixture with `intern_main` takes a `main`");
    program
}

fn entry_into(program: &mut Program, interner: &Interner) -> DResult<()> {
    if program.modules.iter().any(|module| module.entry.is_some()) {
        return Ok(());
    }
    let (Some(main_mod), Some(main_fn)) = (interner.lookup("Main"), interner.lookup("main")) else {
        return Err(fixture_bug("`Main` and `main` are not interned"));
    };
    let home = ModPath(vec![main_mod]);
    let next = program
        .modules
        .iter()
        .flat_map(|module| &module.funcs)
        .map(|func| func.id.as_raw())
        .max()
        .map_or(Some(0), |max| max.checked_add(1));
    let Some(module) = program
        .modules
        .iter_mut()
        .find(|module| module.name == home)
    else {
        return Err(fixture_bug("the fixture has no `Main` module"));
    };
    if let Some(existing) = module.funcs.iter().find(|func| func.name == main_fn) {
        module.entry = Some(existing.id);
        return Ok(());
    }
    let id = FuncId::from_raw(next.ok_or_else(|| fixture_bug("the `FuncId` space is full"))?);
    module.funcs.push(Func {
        id,
        name: main_fn,
        home,
        type_params: vec![],
        row_params: vec![],
        params: vec![],
        ret: IrType::Unit,
        body: Expr::Unit,
    });
    module.entry = Some(id);
    Ok(())
}
