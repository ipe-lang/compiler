//! `prim-param` — an exported function takes a bare primitive and parses it inside.
//!
//! `connect : Int -> Task Error Conn` is perfectly sound, and the type checker
//! must accept it. The rule advises only on evidence that the primitive is an
//! unparsed domain value: every use of the parameter in the body is the whole
//! argument of one of the stdlib entry functions in [`ENTRIES`]
//! (`Ipe.Net.fromInt port`, `port |> Ipe.Net.fromInt`, `Ipe.Net.fromInt <| port`).
//! The function then parses on every call what its caller could parse once;
//! taking the domain type moves the parse to the edge.
//!
//! Identity comes from the project resolver, never from a spelling: the entry
//! function is the declaration the resolver bound the callee to, and each use
//! of the parameter is an occurrence the resolver bound to the parameter's own
//! binder. A module without resolution gets no finding. A parameter also used
//! raw gets none either: the function needs the primitive itself.
//!
//! The finding is advisory: the remedy changes an exported signature and makes
//! every caller handle the parse, a design decision no mechanical edit can make.

use std::collections::BTreeMap;

use ipe_diagnostics::{Located, Span};
use ipe_intern::Symbol;
use ipe_syntax::{Expr, Expr_, Pattern_, TypeAnnotation, Value};

use crate::finding::Finding;
use crate::resolved::{Resolved, ResolvedNames};
use crate::rules::{self, Ctx};

/// A bare primitive type an entry function takes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Prim {
    /// The builtin `Int`.
    Int,
    /// The builtin `String`.
    String,
}

impl Prim {
    /// The type's name as written in an annotation.
    #[must_use]
    pub const fn spelling(self) -> &'static str {
        match self {
            Self::Int => "Int",
            Self::String => "String",
        }
    }
}

/// What an entry function does with the primitive it takes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EntryKind {
    /// A fallible parse: the result is the newtype under `Result` or `Maybe`.
    Parse,
    /// A total conversion picking a unit: the result is the newtype itself.
    Unit,
}

/// One stdlib entry function that turns a bare primitive into a domain type.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Entry {
    /// The declaring stdlib module's dotted path segments.
    pub module: &'static [&'static str],
    /// The function's name.
    pub function: &'static str,
    /// The primitive the function takes.
    pub bare: Prim,
    /// The domain type the function produces, declared in [`Entry::module`].
    pub newtype: &'static str,
    /// Whether the function parses or picks a unit.
    pub kind: EntryKind,
}

impl Entry {
    /// The function's qualified name, such as `Ipe.Net.fromInt`.
    #[must_use]
    pub fn qualified_function(&self) -> String {
        format!("{}.{}", self.module.join("."), self.function)
    }

    /// The domain type's qualified name, such as `Ipe.Net.Port`.
    #[must_use]
    pub fn qualified_newtype(&self) -> String {
        format!("{}.{}", self.module.join("."), self.newtype)
    }

    /// Whether the declaration `module.name` is this entry function.
    fn is(&self, module: &[String], name: &str) -> bool {
        self.function == name
            && module.len() == self.module.len()
            && module.iter().zip(self.module).all(|(a, b)| a == b)
    }
}

/// Every stdlib entry function whose application to a parameter is evidence.
pub const ENTRIES: &[Entry] = &[
    Entry {
        module: &["Ipe", "Net"],
        function: "fromInt",
        bare: Prim::Int,
        newtype: "Port",
        kind: EntryKind::Parse,
    },
    Entry {
        module: &["Ipe", "Url"],
        function: "fromString",
        bare: Prim::String,
        newtype: "Url",
        kind: EntryKind::Parse,
    },
    Entry {
        module: &["Ipe", "Path"],
        function: "fromString",
        bare: Prim::String,
        newtype: "Path",
        kind: EntryKind::Parse,
    },
    Entry {
        module: &["Ipe", "Email"],
        function: "parseAddress",
        bare: Prim::String,
        newtype: "EmailAddress",
        kind: EntryKind::Parse,
    },
    Entry {
        module: &["Ipe", "Ui"],
        function: "imageSrc",
        bare: Prim::String,
        newtype: "MediaTarget",
        kind: EntryKind::Parse,
    },
    Entry {
        module: &["Ipe", "Duration"],
        function: "millis",
        bare: Prim::Int,
        newtype: "Duration",
        kind: EntryKind::Unit,
    },
    Entry {
        module: &["Ipe", "Duration"],
        function: "seconds",
        bare: Prim::Int,
        newtype: "Duration",
        kind: EntryKind::Unit,
    },
    Entry {
        module: &["Ipe", "Duration"],
        function: "minutes",
        bare: Prim::Int,
        newtype: "Duration",
        kind: EntryKind::Unit,
    },
];

/// Each occurrence span that is the whole argument of an entry application.
type Evidence = BTreeMap<Span, &'static Entry>;

/// Each binder span with the spans of its occurrences, the binder excluded.
type Occurrences = BTreeMap<Span, Vec<Span>>;

/// One flat operator chain's leading operands, each with the operator after it.
type Chain = [(Expr, Located<Symbol>)];

/// The rule's findings over one module.
#[must_use]
pub fn check(ctx: &Ctx) -> Vec<Finding> {
    let Some(names) = ctx.resolved() else {
        return Vec::new();
    };
    let evidence = evidence(ctx, names);
    if evidence.is_empty() {
        return Vec::new();
    }
    let occurrences = occurrences(names);
    let mut findings = Vec::new();
    for (value, ann) in rules::annotated_values(ctx) {
        if !rules::is_exported(ctx, value.value.name.value) {
            continue;
        }
        let (params, _ret) = rules::flatten_arrow(&ann.value);
        for (pattern, param_ty) in value.value.patterns.iter().zip(params) {
            let Pattern_::PVar(param) = &pattern.value else {
                continue;
            };
            let Some(entry) = sole_entry(&occurrences, &evidence, pattern.span) else {
                continue;
            };
            if is_bare(ctx, param_ty, entry.bare) {
                findings.push(finding(ctx, value, ann.span, ctx.text(*param), entry));
            }
        }
    }
    findings
}

/// The entry the binder at `binder` is applied to at every occurrence.
///
/// The first occurrence in source order names it; `None` when there is no
/// occurrence or one is not the whole argument of an entry application.
fn sole_entry(
    occurrences: &Occurrences,
    evidence: &Evidence,
    binder: Span,
) -> Option<&'static Entry> {
    let spans = occurrences.get(&binder)?;
    let mut entries = spans.iter().map(|span| evidence.get(span).copied());
    let first = entries.next()??;
    entries.all(|entry| entry.is_some()).then_some(first)
}

/// Whether `ty` is the bare builtin `prim`, unqualified and unapplied.
///
/// The parameter is the argument of an entry taking the builtin, so in a
/// well-typed module this spelling names the builtin itself.
fn is_bare(ctx: &Ctx, ty: &TypeAnnotation, prim: Prim) -> bool {
    match ty {
        TypeAnnotation::TType(qualifier, segments, args) => {
            ctx.text(*qualifier).is_empty()
                && args.is_empty()
                && matches!(segments.as_slice(), [only] if ctx.text(*only) == prim.spelling())
        }
        TypeAnnotation::TLambda(..)
        | TypeAnnotation::TVar(_)
        | TypeAnnotation::TUnit
        | TypeAnnotation::TTuple(_)
        | TypeAnnotation::TRecord(_)
        | TypeAnnotation::TRecordOpen(..) => false,
    }
}

/// The advisory finding for parameter `param` of `value`, over its signature.
fn finding(
    ctx: &Ctx,
    value: &Located<Value>,
    signature: Span,
    param: &str,
    entry: &Entry,
) -> Finding {
    let name = ctx.text(value.value.name.value);
    let function = entry.qualified_function();
    let message = match entry.kind {
        EntryKind::Parse => format!(
            "exported `{name}` parses `{param}` with `{function}` inside; take `{}` and let \
             the caller parse",
            entry.qualified_newtype()
        ),
        EntryKind::Unit => format!(
            "exported `{name}` turns `{param}` into a `{newtype}` with `{function}`; take \
             `{newtype}` and let the caller pick the unit",
            newtype = entry.newtype
        ),
    };
    ctx.advisory(
        "prim-param",
        signature,
        message,
        vec!["suppress: `-- ipe-lint: allow prim-param`".to_owned()],
    )
}

/// Group every local occurrence the resolver recorded by the binder it names.
fn occurrences(names: &ResolvedNames) -> Occurrences {
    let mut by_binder = Occurrences::new();
    for (span, resolved) in names.entries() {
        if let Resolved::Local { binder } = resolved
            && span != *binder
        {
            by_binder.entry(*binder).or_default().push(span);
        }
    }
    by_binder
}

/// Every local-variable occurrence that is the whole argument of an entry
/// application: `f x`, `x |> f` or `f <| x`.
fn evidence(ctx: &Ctx, names: &ResolvedNames) -> Evidence {
    let mut found = Evidence::new();
    rules::visit_exprs(ctx, &mut |expr| match &expr.value {
        Expr_::Call(callee, args) => {
            if let [arg] = args.as_slice() {
                record(&mut found, names, callee, arg);
            }
        }
        Expr_::Binops(pairs, last) => chain_evidence(ctx, &mut found, names, pairs, last),
        _ => {}
    });
    found
}

/// The entry applications a flat operator chain spells with `|>` or `<|`.
///
/// `x |> f` counts only when `x` opens the chain and the operator after `f`,
/// if any, is `|>` again; `f <| x` only when `x` closes the chain and the
/// operator before `f`, if any, is `<|` again. Any other neighbour binds
/// tighter and takes `x` or `f` into a larger operand.
fn chain_evidence(
    ctx: &Ctx,
    found: &mut Evidence,
    names: &ResolvedNames,
    pairs: &Chain,
    last: &Expr,
) {
    let op = |i: usize| pairs.get(i).map(|(_, op)| ctx.text(op.value));
    if let Some((arg, _)) = pairs.first()
        && op(0) == Some("|>")
        && matches!(op(1), None | Some("|>"))
    {
        let callee = pairs.get(1).map_or(last, |(operand, _)| operand);
        record(found, names, callee, arg);
    }
    if let Some(at) = pairs.len().checked_sub(1)
        && let Some((callee, _)) = pairs.get(at)
        && op(at) == Some("<|")
        && at
            .checked_sub(1)
            .is_none_or(|before| op(before) == Some("<|"))
    {
        record(found, names, callee, last);
    }
}

/// Record `arg` as evidence when it is a local variable and `callee` resolves
/// to an entry function.
fn record(found: &mut Evidence, names: &ResolvedNames, callee: &Expr, arg: &Expr) {
    if !matches!(arg.value, Expr_::VarLocal(_)) {
        return;
    }
    let Some(Resolved::Decl { module, name }) = names.get(callee.span) else {
        return;
    };
    if let Some(entry) = ENTRIES.iter().find(|entry| entry.is(module, name)) {
        found.insert(arg.span, entry);
    }
}
