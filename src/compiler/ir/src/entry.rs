//! How the emitted `fn main` runs the program's entry.
//!
//! The one classification of `main`'s lowered return type. The lowerer admits a
//! `main` exactly when [`EntryRun::of`] names a form, and the backend picks the
//! emitted entry line from the same form in every layout, so the admitted set
//! and the emitted set cannot drift apart.

use ipe_diagnostics::{Diagnostic, LowerError, Span};

use crate::{FuncId, IrType, Program};

/// The run form of an entry function.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EntryRun {
    /// A task the runtime drives to completion: `block_on_entry(ipe_main)`.
    Task,
    /// A shape-app handle that owns its event loop:
    /// `run_blocking_entry(ipe_main)`.
    ShapeApp,
}

impl EntryRun {
    /// The run form of an entry returning `ret`, or `None` when no emitted entry
    /// can run it (an `Int`, a `String`, a function, …).
    ///
    /// * `Task(_)` — a `Task Error a`; the run site discards the produced value.
    /// * `Result(Error, _)` — `main = someTask |> Task.run`; the backend re-wraps
    ///   the settled `Result` into a task.
    /// * `Unit` — a synchronous body; the backend wraps it as `task_succeed(())`.
    /// * `WebApp` / `TuiApp` / `CliApp` / `WorkerApp` — shape-app leaves.
    #[must_use]
    pub fn of(ret: &IrType) -> Option<Self> {
        match ret {
            IrType::Task(_) | IrType::Unit => Some(Self::Task),
            IrType::Result(err, _) if matches!(**err, IrType::Error) => Some(Self::Task),
            IrType::WebApp | IrType::TuiApp | IrType::CliApp | IrType::WorkerApp => {
                Some(Self::ShapeApp)
            }
            _ => None,
        }
    }
}

/// The program's one entry: the function the emitted `fn main` runs, and how.
///
/// Parsed once from [`Program`] by [`ProgramEntry::of`]. The emitted entry shim
/// is rendered only from a `ProgramEntry`, so a crate whose `fn main` calls an
/// entry the program does not define has no representation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ProgramEntry {
    func: FuncId,
    run: EntryRun,
}

/// Why a [`Program`] has no runnable entry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EntryRefusal {
    /// No module names an entry: the program has no `main`.
    Missing,
    /// More than one module names an entry.
    Several,
    /// A module's entry id names no function of that module.
    Dangling(FuncId),
    /// The entry function takes parameters or has no run form.
    NotRunnable(FuncId),
}

impl EntryRefusal {
    /// The diagnostic a program root refused for this reason gets.
    ///
    /// [`EntryRefusal::Missing`] is the user's: the program's entry module
    /// defines no `main` (`IPE-L0136`). Every other refusal names a lowered
    /// program lowering never builds (lowering selects one entry, by home, and
    /// refuses a non-runnable `main` itself), so it is a compiler bug.
    #[must_use]
    pub fn diagnostic(self) -> Diagnostic {
        match self {
            Self::Missing => Diagnostic::Lower {
                span: Span::DUMMY,
                msg: LowerError::MissingEntryMain,
            },
            Self::Several | Self::Dangling(_) | Self::NotRunnable(_) => Diagnostic::CompilerBug {
                where_: "ipe_ir::ProgramEntry::of_root",
                detail: format!("the lowered program's entry is refused: {self:?}"),
            },
        }
    }
}

impl ProgramEntry {
    /// The one entry of `program`.
    ///
    /// # Errors
    /// [`EntryRefusal`] unless exactly one module names an entry and that
    /// entry is a parameterless function of the module with a run form.
    pub fn of(program: &Program) -> Result<Self, EntryRefusal> {
        let mut named = program
            .modules
            .iter()
            .filter_map(|m| m.entry.map(|id| (m, id)));
        let (module, id) = match (named.next(), named.next()) {
            (None, _) => return Err(EntryRefusal::Missing),
            (Some(_), Some(_)) => return Err(EntryRefusal::Several),
            (Some(one), None) => one,
        };
        let func = module
            .funcs
            .iter()
            .find(|f| f.id == id)
            .ok_or(EntryRefusal::Dangling(id))?;
        match EntryRun::of(&func.ret) {
            Some(run) if func.params.is_empty() => Ok(Self { func: id, run }),
            _ => Err(EntryRefusal::NotRunnable(id)),
        }
    }

    /// The one entry of a program root: a program the build emits a `fn main` for.
    ///
    /// The single rule both `ipe check types` and emit refuse a program root
    /// by: [`ProgramEntry::of`], each refusal read as
    /// [`EntryRefusal::diagnostic`].
    ///
    /// # Errors
    /// [`EntryRefusal::diagnostic`] of the refusal [`ProgramEntry::of`] gives.
    pub fn of_root(program: &Program) -> Result<Self, Diagnostic> {
        Self::of(program).map_err(EntryRefusal::diagnostic)
    }

    /// The entry function.
    #[must_use]
    pub const fn func(self) -> FuncId {
        self.func
    }

    /// How the emitted `fn main` runs the entry.
    #[must_use]
    pub const fn run(self) -> EntryRun {
        self.run
    }
}

#[cfg(test)]
mod tests {
    use super::{EntryRefusal, EntryRun, ProgramEntry};
    use crate::{Expr, Func, FuncId, IrType, ModPath, Module, Param, Program};
    use ipe_diagnostics::DResult;
    use ipe_intern::{Interner, Symbol};

    fn func(id: u32, name: Symbol, params: Vec<Param>, ret: IrType) -> Func {
        Func {
            id: FuncId::from_raw(id),
            name,
            home: ModPath(vec![]),
            type_params: vec![],
            row_params: vec![],
            params,
            ret,
            body: Expr::Unit,
        }
    }

    fn module(name: Symbol, funcs: Vec<Func>, entry: Option<u32>) -> Module {
        Module {
            name: ModPath(vec![name]),
            types: vec![],
            funcs,
            entry: entry.map(FuncId::from_raw),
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

    fn program(modules: Vec<Module>) -> Program {
        Program {
            imports_unsafe_submodule: false,
            imported_web_capabilities: std::collections::BTreeSet::new(),
            effect_demands: Vec::new(),
            modules,
        }
    }

    /// The one parameterless `Task` entry is the program's entry.
    #[test]
    fn one_runnable_entry_is_the_program_entry() -> DResult<()> {
        let mut i = Interner::new();
        let (main_mod, main) = (i.intern("Main")?, i.intern("main")?);
        let task = IrType::Task(Box::new(IrType::Unit));
        let p = program(vec![module(
            main_mod,
            vec![func(3, main, vec![], task)],
            Some(3),
        )]);
        let entry = ProgramEntry::of(&p);
        assert_eq!(entry.map(ProgramEntry::func), Ok(FuncId::from_raw(3)));
        assert_eq!(entry.map(ProgramEntry::run), Ok(EntryRun::Task));
        Ok(())
    }

    /// A program whose modules name no entry has no `main` to run.
    #[test]
    fn a_program_naming_no_entry_is_missing_its_entry() -> DResult<()> {
        let mut i = Interner::new();
        let (main_mod, x) = (i.intern("Main")?, i.intern("x")?);
        let p = program(vec![module(
            main_mod,
            vec![func(0, x, vec![], IrType::Int)],
            None,
        )]);
        assert_eq!(ProgramEntry::of(&p), Err(EntryRefusal::Missing));
        Ok(())
    }

    /// A program root naming no entry is refused with `IPE-L0136`; any other
    /// refusal of the entry rule is a compiler bug, never a user diagnostic.
    #[test]
    fn of_root_refuses_a_missing_entry_with_l0136() -> DResult<()> {
        let mut i = Interner::new();
        let (main_mod, x) = (i.intern("Main")?, i.intern("x")?);
        let missing = program(vec![module(
            main_mod,
            vec![func(0, x, vec![], IrType::Int)],
            None,
        )]);
        let code = ProgramEntry::of_root(&missing)
            .map(|_| ())
            .map_err(|d| d.code());
        assert_eq!(code, Err(ipe_diagnostics::IPE_L0136));
        for refusal in [
            EntryRefusal::Several,
            EntryRefusal::Dangling(FuncId::from_raw(1)),
        ] {
            assert!(
                matches!(
                    refusal.diagnostic(),
                    ipe_diagnostics::Diagnostic::CompilerBug { .. }
                ),
                "{refusal:?} is a lowering invariant, not a user refusal"
            );
        }
        Ok(())
    }

    /// Two modules each naming an entry leave the emitted `fn main` no one
    /// function to call.
    #[test]
    fn two_entries_are_refused() -> DResult<()> {
        let mut i = Interner::new();
        let (a, b, main) = (i.intern("A")?, i.intern("B")?, i.intern("main")?);
        let p = program(vec![
            module(a, vec![func(0, main, vec![], IrType::Unit)], Some(0)),
            module(b, vec![func(1, main, vec![], IrType::Unit)], Some(1)),
        ]);
        assert_eq!(ProgramEntry::of(&p), Err(EntryRefusal::Several));
        Ok(())
    }

    /// An entry id that names no function of its module is refused, even when
    /// another module defines that id.
    #[test]
    fn a_dangling_entry_is_refused() -> DResult<()> {
        let mut i = Interner::new();
        let (a, b, main) = (i.intern("A")?, i.intern("B")?, i.intern("main")?);
        let p = program(vec![
            module(a, vec![], Some(7)),
            module(b, vec![func(7, main, vec![], IrType::Unit)], None),
        ]);
        assert_eq!(
            ProgramEntry::of(&p),
            Err(EntryRefusal::Dangling(FuncId::from_raw(7)))
        );
        Ok(())
    }

    /// An entry that takes a parameter, or returns a value with no run form,
    /// is not runnable.
    #[test]
    fn a_parameterised_or_value_entry_is_not_runnable() -> DResult<()> {
        let mut i = Interner::new();
        let (main_mod, main, n) = (i.intern("Main")?, i.intern("main")?, i.intern("n")?);
        let task = IrType::Task(Box::new(IrType::Unit));
        let takes = program(vec![module(
            main_mod,
            vec![func(0, main, vec![Param::owned(n, IrType::Int)], task)],
            Some(0),
        )]);
        let value = program(vec![module(
            main_mod,
            vec![func(0, main, vec![], IrType::Int)],
            Some(0),
        )]);
        for p in [takes, value] {
            assert_eq!(
                ProgramEntry::of(&p),
                Err(EntryRefusal::NotRunnable(FuncId::from_raw(0)))
            );
        }
        Ok(())
    }

    #[test]
    fn every_shape_leaf_runs_as_a_shape_app() {
        for leaf in [
            IrType::WebApp,
            IrType::TuiApp,
            IrType::CliApp,
            IrType::WorkerApp,
        ] {
            assert_eq!(EntryRun::of(&leaf), Some(EntryRun::ShapeApp), "{leaf:?}");
        }
    }

    #[test]
    fn task_shapes_run_as_a_task() {
        for ret in [
            IrType::Task(Box::new(IrType::Unit)),
            IrType::Unit,
            IrType::Result(Box::new(IrType::Error), Box::new(IrType::Int)),
        ] {
            assert_eq!(EntryRun::of(&ret), Some(EntryRun::Task), "{ret:?}");
        }
    }

    #[test]
    fn a_value_with_no_effect_has_no_run_form() {
        for ret in [
            IrType::Int,
            IrType::Str,
            IrType::Result(Box::new(IrType::Int), Box::new(IrType::Int)),
        ] {
            assert_eq!(EntryRun::of(&ret), None, "{ret:?}");
        }
    }
}
