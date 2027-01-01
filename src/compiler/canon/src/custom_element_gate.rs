//! Widget-file collection for the `CustomElement.fromFile "<js-path>"` constructor.
//!
//! The constructor's shape gate (single string literal) and its path seal (an
//! all-targets clean + traversal check, reusing `ipe_path_core`) run in canon,
//! where they are pure. The remaining check — that the named JS file actually EXISTS
//! inside the project root — needs the filesystem and the project root, which the
//! salsa canon queries deliberately do not touch (a query keyed on source text
//! must stay a pure function of that text). So this module only COLLECTS the
//! cleaned path of every constructor in a linked program, each with its span and
//! the module that holds it; the build stage that owns the project root turns a
//! missing file into the fail-closed IPE-N0044 (Security #5: a widget cannot
//! register against a file that is not there) and refuses a constructor held by a
//! dependency's module, whose path never names a file of the project.
//!
//! The same walk judges placement: a program that serves no web page refuses
//! every constructor it links with IPE-L0147 ([`check_widget_placement`]). The
//! judged set is the one [`collect_widget_files`] returns, the pre-elimination
//! linked set, because the build ships a registration for every linked
//! constructor whether or not the entry reaches it. The page fact is the
//! lowered program's own, never the entry's shape: a script that mounts a
//! `Web.embed` app serves a browser page too.
//!
//! By construction a `CustomElementCtor` node appears only as the whole body of a
//! `CustomElement`-annotated binding (`resolve::detect_custom_element_constructor`
//! is the sole mint site), but this walk is exhaustive over the expression tree
//! anyway — defence in depth, so a future node placement cannot slip past the
//! existence check.
//!
//! The module also places `Ui.cells` ([`check_ui_cells_placement`]): a raw
//! character grid has no denotation in a browser page (IPE-L0132) or a line
//! view (IPE-L0153). `Ui.cells` emits only when reached, so it is judged over
//! the entry closure, at the reference.

use ipe_diagnostics::{AppShape, DResult, Diagnostic, LowerError, NonWebShape, Span};
use ipe_intern::{Interner, Symbol};
use ipe_kernels::StdlibKernel;

use crate::ast::{CaseBranch, Def, Expr, Expr_, LetBinding, Module};
use crate::reach::{EntryClosure, Roots, def_body, walk_expr};
use crate::shape_runtime::Shape;

/// One `CustomElement.fromFile "<js-path>"` constructor reached in a linked program: its
/// CLEANED, in-project-checked relative path, the module holding it and the span
/// to blame if the file is refused.
#[derive(Clone, Debug)]
pub struct WidgetFile {
    /// The module path of the definition holding the constructor: it decides
    /// which package names the file.
    pub home: Vec<Symbol>,
    /// The cleaned relative path the constructor named, relative to the root of
    /// the package holding [`Self::home`].
    pub cleaned_path: String,
    /// The constructor's source span, for the missing-file diagnostic.
    pub span: Span,
}

/// Every `CustomElement.fromFile` constructor reached in `module`, each carrying the
/// cleaned path and its span. Empty when the program uses no widget.
#[must_use]
pub fn collect_widget_files(module: &Module) -> Vec<WidgetFile> {
    let mut out = Vec::new();
    for def in &module.defs {
        let mut found = Vec::new();
        match def {
            Def::Untyped { body, .. } | Def::Typed { body, .. } => walk(body, &mut found),
        }
        out.extend(found.into_iter().map(|(cleaned_path, span)| WidgetFile {
            home: def.home().to_vec(),
            cleaned_path,
            span,
        }));
    }
    out
}

/// Whether the lowered program can host a custom element: it serves a web page,
/// and so links the `web` runtime module that serves the element's JS.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WidgetHost {
    /// A `Web.tea` entry, or a port listener with a mounted `Web.embed` app.
    Served,
    /// No web page is served, whether or not the `web` runtime is linked.
    Unserved,
}

/// Refuse every `CustomElement.fromFile` constructor in `linked` when the
/// program serves no web page.
///
/// A `CustomElement.node` needs a handle and `fromFile` is the only way to make
/// one, so refusing every constructor also refuses every mount. The first
/// constructor in source order is the one reported, naming the entry's shape.
///
/// # Errors
/// IPE-L0147 at the first constructor's span when `host` is
/// [`WidgetHost::Unserved`] and the entry is not [`Shape::Web`];
/// [`Diagnostic::CompilerBug`] when a [`Shape::Web`] entry serves no page yet
/// holds a constructor, since every Web entry kernel is a web host.
pub fn check_widget_placement(
    linked: &Module,
    entry_shape: Shape,
    host: WidgetHost,
) -> DResult<()> {
    match host {
        WidgetHost::Served => return Ok(()),
        WidgetHost::Unserved => {}
    }
    let Some(widget) = collect_widget_files(linked)
        .into_iter()
        .min_by_key(|widget| (widget.span.lo, widget.span.hi))
    else {
        return Ok(());
    };
    match non_web_shape(entry_shape) {
        Some(shape) => Err(Diagnostic::Lower {
            span: widget.span,
            msg: LowerError::UiWidgetInNonWebShape { shape },
        }),
        None => Err(Diagnostic::CompilerBug {
            where_: "ipe_canon::custom_element_gate::check_widget_placement",
            detail: "a `Web.tea` entry lowered to a program that serves no web page".to_owned(),
        }),
    }
}

/// The surface of the lowered program as far as a raw character grid goes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CellsSurface {
    /// Neither a web nor a line-oriented surface is linked.
    Paintable,
    /// The `web` surface is linked. A desktop webview is a web surface.
    Web,
    /// The line-oriented console surface is linked.
    Cli,
}

/// Refuse a `Ui.cells` reference the entry reaches when `surface` cannot paint a
/// character grid.
///
/// The first such reference in source order is the one reported. With no entry
/// (a library, or a package's whole-API audit) nothing is emitted, so nothing
/// is judged: each program that reaches the reference judges it for itself.
///
/// # Errors
/// IPE-L0132 for [`CellsSurface::Web`] and IPE-L0153 for [`CellsSurface::Cli`],
/// at the reference's span, paired with the module path holding it.
pub fn check_ui_cells_placement(
    linked: &Module,
    interner: &Interner,
    roots: Roots,
    surface: CellsSurface,
) -> Result<(), (Diagnostic, Vec<Symbol>)> {
    let msg = match surface {
        CellsSurface::Paintable => return Ok(()),
        CellsSurface::Web => LowerError::UiCellsInWebShape(AppShape::Web),
        CellsSurface::Cli => LowerError::UiCellsInCliShape(AppShape::Cli),
    };
    if roots.entry_def(linked, interner).is_none() {
        return Ok(());
    }
    let closure = EntryClosure::of(linked, interner, roots);
    let first = closure
        .defs(linked)
        .flat_map(|def| {
            let mut found = Vec::new();
            walk_expr(def_body(def), &mut |e| {
                if matches!(
                    e.value,
                    Expr_::VarKernel {
                        id: Some(StdlibKernel::UiCells),
                        ..
                    }
                ) {
                    found.push((e.span, def.home()));
                }
            });
            found
        })
        .min_by_key(|(span, _)| (span.lo, span.hi));
    match first {
        Some((span, home)) => Err((Diagnostic::Lower { span, msg }, home.to_vec())),
        None => Ok(()),
    }
}

/// The browser-less shape `shape` names, or `None` for the Web shape.
const fn non_web_shape(shape: Shape) -> Option<NonWebShape> {
    match shape {
        Shape::Script => Some(NonWebShape::Script),
        Shape::Tui => Some(NonWebShape::Tui),
        Shape::Cli => Some(NonWebShape::Cli),
        Shape::Worker => Some(NonWebShape::Worker),
        Shape::Web => None,
    }
}

fn walk(e: &Expr, out: &mut Vec<(String, Span)>) {
    match &e.value {
        Expr_::CustomElementCtor(path) => out.push((path.clone(), e.span)),
        Expr_::Call(f, args) => {
            walk(f, out);
            for a in args {
                walk(a, out);
            }
        }
        Expr_::ForeignCall { args, .. } => {
            for a in args {
                walk(a, out);
            }
        }
        Expr_::Case(scrut, branches) => {
            walk(scrut, out);
            for CaseBranch { body, .. } in branches {
                walk(body, out);
            }
        }
        Expr_::Lambda(_, body) => walk(body, out),
        Expr_::Let(bindings, body) => {
            for LetBinding { body: b, .. } in bindings {
                walk(b, out);
            }
            walk(body, out);
        }
        Expr_::If(branches, els) => {
            for (cond, then) in branches {
                walk(cond, out);
                walk(then, out);
            }
            walk(els, out);
        }
        Expr_::Binop { lhs, rhs, .. } => {
            walk(lhs, out);
            walk(rhs, out);
        }
        Expr_::Record(fields) => {
            for (_, v) in fields {
                walk(v, out);
            }
        }
        Expr_::Update(base, fields) => {
            walk(base, out);
            for (_, v) in fields {
                walk(v, out);
            }
        }
        Expr_::Access(base, _) => walk(base, out),
        Expr_::Cons(head, tail) => {
            walk(head, out);
            walk(tail, out);
        }
        Expr_::Tuple(elems) | Expr_::List(elems) => {
            for el in elems {
                walk(el, out);
            }
        }
        // Leaves that carry no sub-expression.
        Expr_::VarLocal(_)
        | Expr_::VarTopLevel { .. }
        | Expr_::VarKernel { .. }
        | Expr_::VarCtor { .. }
        | Expr_::Int(_)
        | Expr_::Float(_)
        | Expr_::Str(_)
        | Expr_::Char(_)
        | Expr_::Unit => {}
    }
}
