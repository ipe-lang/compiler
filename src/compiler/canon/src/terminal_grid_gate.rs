//! Placement of the raw terminal cell grid `Ui.cells` (IPE-L0132 / IPE-L0153).
//!
//! `Ui.cells` paints terminal cells, so a program that links a browser page or a
//! line-oriented view has nowhere to paint it. The judged set is the
//! [`EntryClosure`], the defs the emitted crate is cut down to: a helper no
//! entry reaches is never emitted and is never refused. The surface fact is the
//! lowered program's own, never the entry's shape: a script that mounts a
//! `Web.embed` app serves a browser page too.
//!
//! The backend keeps its own guard at the emit site; this gate runs first and
//! gives the refusal the reference's span, through type-check and build alike.

use ipe_diagnostics::{AppShape, Diagnostic, LowerError, Span};
use ipe_intern::{Interner, Symbol};
use ipe_kernels::StdlibKernel;

use crate::ast::{Expr_, Module};
use crate::reach::{EntryClosure, Roots, def_body, entry_def, walk_expr};

/// The surfaces without a terminal cell grid that the lowered program links.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GridlessSurface {
    /// Neither: a `Ui.cells` reference is admissible.
    Absent,
    /// A browser page (`web` or `webview`).
    Browser,
    /// A line-oriented `Cli.tea` view.
    Line,
    /// Both a line-oriented view and a browser page.
    LineAndBrowser,
}

impl GridlessSurface {
    /// The surface a program with these two link facts has.
    #[must_use]
    pub const fn of(browser: bool, line: bool) -> Self {
        match (browser, line) {
            (false, false) => Self::Absent,
            (true, false) => Self::Browser,
            (false, true) => Self::Line,
            (true, true) => Self::LineAndBrowser,
        }
    }

    /// The refusal a `Ui.cells` reference gets on this surface, if any.
    const fn refusal(self) -> Option<LowerError> {
        match self {
            Self::Absent => None,
            Self::Browser => Some(LowerError::UiCellsInWebShape(AppShape::Web)),
            Self::Line => Some(LowerError::UiCellsInCliShape(AppShape::Cli)),
            Self::LineAndBrowser => Some(LowerError::UiCellsInCliShape(AppShape::Web)),
        }
    }
}

/// Refuse a `Ui.cells` reference the entry of `linked` reaches on a surface with
/// no terminal cell grid.
///
/// A module with no `main` of its own emits no program, so it is not judged.
/// The reference reported is the first in the closure's breadth-first order,
/// the lowest span within its def.
///
/// # Errors
/// IPE-L0132 or IPE-L0153 at the reference's span, with the module path of the
/// def that holds it.
pub fn check_terminal_grid_placement(
    linked: &Module,
    interner: &Interner,
    surface: GridlessSurface,
) -> Result<(), (Diagnostic, Vec<Symbol>)> {
    let Some(msg) = surface.refusal() else {
        return Ok(());
    };
    if entry_def(linked, interner).is_none() {
        return Ok(());
    }
    let closure = EntryClosure::of(linked, interner, Roots::Entry);
    for def in closure.breadth_first().filter_map(|i| linked.defs.get(i)) {
        let mut first: Option<Span> = None;
        walk_expr(def_body(def), &mut |e| {
            if let Expr_::VarKernel {
                id: Some(StdlibKernel::UiCells),
                ..
            } = &e.value
                && first.is_none_or(|seen| (e.span.lo, e.span.hi) < (seen.lo, seen.hi))
            {
                first = Some(e.span);
            }
        });
        if let Some(span) = first {
            return Err((Diagnostic::Lower { span, msg }, def.home().to_vec()));
        }
    }
    Ok(())
}
