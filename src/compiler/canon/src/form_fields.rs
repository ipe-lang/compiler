//! The compiler rule for `Ipe.Ui.Form.fields`.
//!
//! A call of `fields` with one non-empty record expands to `map` and `map2`
//! calls that build the record by field name. The record is a literal written at
//! the call, or a name a `let` binds directly to a literal; a named record is
//! read by field access, so its field values are evaluated once, at the binding.
//! `fields <| record` and `record |> fields` are spellings of that call. Every
//! other use of the name is refused, so no canonical expression references
//! `fields`.

use std::collections::BTreeMap;
use std::rc::Rc;

use ipe_diagnostics::{DResult, Diagnostic, FormFieldsFault, Located, NameError, Span};
use ipe_intern::{Interner, Symbol};
use ipe_syntax as src;
use ipe_syntax::BinOp;

use crate::ast as canon;
use crate::env::{Env, VarHome};
use crate::resolve::{
    ResolveCx, SiteBinder, SynSpan, bare_declaring_module, canonicalise_expr, mint_site_binder,
    qualifier_declaring_module, record_value, reject_duplicate_label,
};
use crate::scope::{ExprTarget, Resolved};

/// The module declaring the rewritten name.
const FORM_MODULE: [&str; 3] = ["Ipe", "Ui", "Form"];

/// The rewritten name.
const FIELDS: &str = "fields";

/// The module of `Ipe.Ui.Form` when `name` resolved to its `fields`.
///
/// Decided on the resolved home, never on the written spelling, and without
/// interning.
fn form_fields_module<'h>(
    name: Symbol,
    home: &'h VarHome,
    interner: &Interner,
) -> Option<&'h [Symbol]> {
    let VarHome::TopLevel(module) = home else {
        return None;
    };
    let is_fields = interner.resolve(name) == Some(FIELDS)
        && module
            .iter()
            .map(|&segment| interner.resolve(segment))
            .eq(FORM_MODULE.map(Some));
    is_fields.then_some(module.as_slice())
}

const fn refusal(span: Span, cause: FormFieldsFault) -> Diagnostic {
    Diagnostic::Name {
        span,
        msg: NameError::FormFieldsMalformed { cause },
    }
}

/// Refuse `fields` as a value. Called where a resolved name becomes an
/// expression, so every use other than the rewritten call reaches it.
///
/// # Errors
///
/// IPE-N0056 when `name` resolved to `Ipe.Ui.Form.fields`.
pub fn reject_value_use(
    name: Symbol,
    home: &VarHome,
    span: Span,
    interner: &Interner,
) -> DResult<()> {
    if form_fields_module(name, home, interner).is_some() {
        return Err(refusal(span, FormFieldsFault::NotCalled));
    }
    Ok(())
}

/// The `Ipe.Ui.Form` module path when `callee` names its `fields`, recording the
/// reference.
fn callee_module(callee: &src::Expr, env: &Env, cx: &mut ResolveCx<'_>) -> Option<Vec<Symbol>> {
    match &callee.value {
        src::Expr_::VarLocal(name) => {
            if env.lookup_local(*name).is_some() {
                return None;
            }
            let Resolved::Found(origin, tier) = env.module_scope.expr.resolve(*name) else {
                return None;
            };
            let ExprTarget::Value(home) = &origin.target else {
                return None;
            };
            let module = form_fields_module(*name, home, cx.interner)?.to_vec();
            let declared_in = bare_declaring_module(origin, tier, env);
            record_value(cx.names, callee.span, *name, home, declared_in);
            Some(module)
        }
        src::Expr_::VarQual(qualifier, name) => {
            let home = env.qual_members(*qualifier)?.get(name)?;
            let module = form_fields_module(*name, home, cx.interner)?.to_vec();
            let declared_in = qualifier_declaring_module(*qualifier, env);
            record_value(cx.names, callee.span, *name, home, declared_in);
            Some(module)
        }
        _ => None,
    }
}

/// Note on `env` the labels of a `let` binding of a plain name to a record
/// literal, the one binding `fields` reads through a name.
pub fn note_record_binding(binding: &src::LetBinding, env: &mut Env) {
    if let (src::Pattern_::PVar(name), src::Expr_::Record(fields)) =
        (&binding.pat.value, &binding.body.value)
    {
        let labels = fields
            .iter()
            .map(|(label, _)| (label.value, label.span))
            .collect();
        env.mark_record_local(*name, labels);
    }
}

/// Where the argument of `fields` takes its field names from.
enum FieldSource<'a> {
    /// A record literal written at the call.
    Written(&'a [(Located<Symbol>, src::Expr)]),
    /// A local a `let` binds to a record literal with these labels.
    Bound {
        name: Symbol,
        labels: Rc<[(Symbol, Span)]>,
    },
}

impl FieldSource<'_> {
    fn is_empty(&self) -> bool {
        match self {
            Self::Written(fields) => fields.is_empty(),
            Self::Bound { labels, .. } => labels.is_empty(),
        }
    }
}

/// Classify the argument of `fields`. A name is resolved by the ordinary path
/// first, so an unknown or ambiguous name keeps its own diagnostic and the
/// reference is recorded.
fn field_source<'a>(
    argument: &'a src::Expr,
    env: &Env,
    cx: &mut ResolveCx<'_>,
) -> DResult<FieldSource<'a>> {
    match &argument.value {
        src::Expr_::Record(fields) => Ok(FieldSource::Written(fields)),
        src::Expr_::VarLocal(_) | src::Expr_::VarQual(..) => {
            if let canon::Expr_::VarLocal(name) = canonicalise_expr(argument, env, cx)?.value
                && let Some(labels) = env.record_local_labels(name)
            {
                let labels = Rc::clone(labels);
                return Ok(FieldSource::Bound { name, labels });
            }
            Err(refusal(argument.span, FormFieldsFault::NotALocalRecord))
        }
        _ => Err(refusal(argument.span, FormFieldsFault::NotARecordLiteral)),
    }
}

/// Rewrite a call of `Form.fields`. `Ok(None)` when the callee is something
/// else, so ordinary resolution proceeds.
///
/// # Errors
///
/// IPE-N0056 unless the call has exactly one non-empty record, written at the
/// call or bound to a name by a `let`; the duplicate-field diagnostic for a
/// label written twice; any error of the argument or of a field value.
pub fn canonicalise_call(
    callee: &src::Expr,
    args: &[src::Expr],
    span: Span,
    env: &Env,
    cx: &mut ResolveCx<'_>,
) -> DResult<Option<canon::Expr_>> {
    let Some(module) = callee_module(callee, env, cx) else {
        return Ok(None);
    };
    let Some((argument, extra)) = args.split_first() else {
        return Err(refusal(callee.span, FormFieldsFault::NotCalled));
    };
    let source = field_source(argument, env, cx)?;
    if let Some(second) = extra.first() {
        return Err(refusal(second.span, FormFieldsFault::ExtraArgument));
    }
    if source.is_empty() {
        return Err(refusal(argument.span, FormFieldsFault::EmptyRecord));
    }
    // The built record sits on the literal only when the literal is written here.
    let (leaves, record_span) = match source {
        FieldSource::Written(fields) => {
            (written_leaves(fields, span, env, cx)?, Some(argument.span))
        }
        FieldSource::Bound { name, labels } => (
            bound_leaves(name, &labels, argument.span, span, env, cx)?,
            None,
        ),
    };
    expand(leaves, record_span, span, module, cx).map(Some)
}

/// The pipes of an operator chain whose two sides are each one operand, keyed by
/// the left operand's index. `ops[i]` sits between operands `i` and `i + 1`.
///
/// # Errors
///
/// [`Diagnostic::CompilerBug`] when the grouping loses an operand.
pub fn single_operand_pipes(ops: &[Located<BinOp>]) -> DResult<BTreeMap<usize, BinOp>> {
    let mut pipes = BTreeMap::new();
    // Each node of the grouping is the operand range it spans.
    ipe_syntax::fixity::climb(
        (0_usize, 0_usize),
        ops.iter()
            .zip(1_usize..)
            .map(|(op, operand)| (*op, (operand, operand))),
        |left, op, right| {
            if left.0 == left.1
                && right.0 == right.1
                && matches!(op.value, BinOp::PipeRight | BinOp::PipeLeft)
            {
                pipes.insert(left.0, op.value);
            }
            Ok((left.0, right.1))
        },
        || Diagnostic::CompilerBug {
            where_: "canon.form_fields.single_operand_pipes",
            detail: "pending stack empty after last() confirmed non-empty".to_owned(),
        },
    )?;
    Ok(pipes)
}

/// Rewrite `record |> fields` or `fields <| record`, where `left` and `right`
/// are the two operands of the pipe `op`. `Ok(None)` when the function side is
/// something else.
///
/// # Errors
///
/// As [`canonicalise_call`].
pub fn canonicalise_pipe(
    left: &src::Expr,
    op: BinOp,
    right: &src::Expr,
    env: &Env,
    cx: &mut ResolveCx<'_>,
) -> DResult<Option<canon::Expr>> {
    let (callee, argument) = match op {
        BinOp::PipeRight => (right, left),
        BinOp::PipeLeft => (left, right),
        _ => return Ok(None),
    };
    let span = Span::new(left.span.lo, right.span.hi);
    let node = canonicalise_call(callee, std::slice::from_ref(argument), span, env, cx)?;
    Ok(node.map(|node| Located::new(span, node)))
}

/// One field of the record.
struct Leaf {
    label: Symbol,
    /// The source span of this field's variable in the built record; `None`
    /// when the label is not written at the call.
    read_span: Option<Span>,
    binder: Symbol,
    form: canon::Expr,
}

/// A subtree of the expansion: the form it reads and the pattern that takes its
/// value apart.
struct Node {
    /// The first leaf's binder, which names the whole subtree's value in the
    /// pairing lambda of its parent.
    binder: Symbol,
    pattern: canon::Pattern,
    form: canon::Expr,
}

/// The builder of the synthesised nodes, each with its own span.
struct Synth {
    spans: SynSpan,
    module: Vec<Symbol>,
    map2: Symbol,
}

impl Synth {
    const fn node<T>(&mut self, value: T) -> Located<T> {
        Located::new(self.spans.fresh(), value)
    }

    /// `value` at its source span, or at a fresh span when it has none.
    const fn place<T>(&mut self, source: Option<Span>, value: T) -> Located<T> {
        match source {
            Some(span) => Located::new(span, value),
            None => self.node(value),
        }
    }

    fn call(&mut self, function: Symbol, args: Vec<canon::Expr>) -> canon::Expr_ {
        let callee = self.node(canon::Expr_::VarTopLevel {
            module: self.module.clone(),
            name: function,
        });
        canon::Expr_::Call(Box::new(callee), args)
    }

    /// The balanced tree over `leaves`, the left side taking `ceil(n / 2)`.
    fn tree(&mut self, mut leaves: Vec<Leaf>) -> DResult<Node> {
        if leaves.len() > 1 {
            let right = leaves.split_off(leaves.len().div_ceil(2));
            let left = self.tree(leaves)?;
            let right = self.tree(right)?;
            return Ok(self.pair(left, right));
        }
        let leaf = leaves.pop().ok_or_else(empty_tree)?;
        Ok(Node {
            binder: leaf.binder,
            pattern: self.node(canon::Pattern_::PVar(leaf.binder)),
            form: leaf.form,
        })
    }

    /// `map2 (\l r -> ( l, r )) left right`.
    fn pair(&mut self, left: Node, right: Node) -> Node {
        let params = vec![
            self.node(canon::Pattern_::PVar(left.binder)),
            self.node(canon::Pattern_::PVar(right.binder)),
        ];
        let elements = vec![
            self.node(canon::Expr_::VarLocal(left.binder)),
            self.node(canon::Expr_::VarLocal(right.binder)),
        ];
        let tuple = self.node(canon::Expr_::Tuple(elements));
        let combine = self.node(canon::Expr_::Lambda(params, Box::new(tuple)));
        let call = self.call(self.map2, vec![combine, left.form, right.form]);
        Node {
            binder: left.binder,
            pattern: self.node(canon::Pattern_::PTuple(vec![left.pattern, right.pattern])),
            form: self.node(call),
        }
    }
}

fn empty_tree() -> Diagnostic {
    Diagnostic::CompilerBug {
        where_: "canon.form_fields",
        detail: "an empty record reached the expansion".to_owned(),
    }
}

/// The leaves of a record written at the call: each field value in place.
fn written_leaves(
    fields: &[(Located<Symbol>, src::Expr)],
    call_span: Span,
    env: &Env,
    cx: &mut ResolveCx<'_>,
) -> DResult<Vec<Leaf>> {
    let mut seen = BTreeMap::new();
    let mut leaves = Vec::with_capacity(fields.len());
    for (index, (label, value)) in fields.iter().enumerate() {
        reject_duplicate_label(&mut seen, label, cx.interner)?;
        let form = canonicalise_expr(value, env, cx)?;
        let binder = mint_site_binder(SiteBinder::FormField(call_span, index), env, cx.interner)?;
        leaves.push(Leaf {
            label: label.value,
            read_span: Some(label.span),
            binder,
            form,
        });
    }
    Ok(leaves)
}

/// The leaves of a `let`-bound record: one access per field. Each access sits on
/// its label in the `let`, so a field that is not a form is reported there. The
/// binding's own canonicalisation has already refused a repeated label.
fn bound_leaves(
    name: Symbol,
    labels: &[(Symbol, Span)],
    argument_span: Span,
    call_span: Span,
    env: &Env,
    cx: &mut ResolveCx<'_>,
) -> DResult<Vec<Leaf>> {
    let mut leaves = Vec::with_capacity(labels.len());
    for (index, &(label, label_span)) in labels.iter().enumerate() {
        let record = Located::new(argument_span, canon::Expr_::VarLocal(name));
        let access = canon::Expr_::Access(Box::new(record), label);
        let binder = mint_site_binder(SiteBinder::FormField(call_span, index), env, cx.interner)?;
        leaves.push(Leaf {
            label,
            read_span: None,
            binder,
            form: Located::new(label_span, access),
        });
    }
    Ok(leaves)
}

/// The `map` and `map2` calls that build the record from `leaves`, the built
/// record at `record_span` when the literal is written at the call.
fn expand(
    mut leaves: Vec<Leaf>,
    record_span: Option<Span>,
    call_span: Span,
    module: Vec<Symbol>,
    cx: &mut ResolveCx<'_>,
) -> DResult<canon::Expr_> {
    let map = cx.interner.intern("map")?;
    let mut synth = Synth {
        spans: SynSpan::resume(cx.syn_next, call_span),
        module,
        map2: cx.interner.intern("map2")?,
    };
    let entries = leaves
        .iter()
        .map(|leaf| {
            let value = canon::Expr_::VarLocal(leaf.binder);
            (leaf.label, synth.place(leaf.read_span, value))
        })
        .collect();
    let record = synth.place(record_span, canon::Expr_::Record(entries));
    let expanded = if leaves.len() > 1 {
        let right = leaves.split_off(leaves.len().div_ceil(2));
        let left = synth.tree(leaves)?;
        let right = synth.tree(right)?;
        let params = vec![left.pattern, right.pattern];
        let build = synth.node(canon::Expr_::Lambda(params, Box::new(record)));
        synth.call(synth.map2, vec![build, left.form, right.form])
    } else {
        let only = synth.tree(leaves)?;
        let build = synth.node(canon::Expr_::Lambda(vec![only.pattern], Box::new(record)));
        synth.call(map, vec![build, only.form])
    };
    cx.syn_next = synth.spans.finish()?;
    Ok(expanded)
}
