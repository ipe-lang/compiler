#![forbid(unsafe_code)]
//! `ipe_lower` — the sequential integration point of the Milestone-0 pipeline.
//!
//! Entry point: [`lower`]. It consumes a name-resolved [`ipe_canon::ast::Module`]
//! together with the [`ipe_types::SolvedTypes`] produced by inference and emits
//! a backend-agnostic [`ipe_ir::Program`]. This is a faithful but narrowed port
//! of the reference compiler's `Ipe.Build.Compile` lowering core plus
//! `Ipe.Build.LowerCtx`:
//!
//! * union declarations → [`ipe_ir::TypeDef::Enum`];
//! * each top-level binding → a [`ipe_ir::Func`] (its `case` body lowered to an
//!   exhaustive [`ipe_ir::Match`] built through the validating
//!   [`ipe_ir::Match::new`], its binops to [`ipe_ir::BinOp`]);
//! * `main` → the module's `entry` function;
//! * kernel references (`Io.println`, `String.fromInt`) → [`ipe_ir::Callee::Kernel`];
//! * top-level references (`Main.update`) → [`ipe_ir::Callee::Func`].
//!
//! Lowering is *type-directed*: every [`ipe_ir::IrType`] slot is filled from the
//! region/binding types in [`ipe_types::SolvedTypes`]. A slot whose region type
//! is absent is an internal-invariant violation and surfaces as
//! [`ipe_diagnostics::Diagnostic::CompilerBug`] — never a panic.

mod capabilities;
mod lower;
mod once_check;
mod or_split;

/// Whole-program capability inference: the exact security-capability set a
/// lowered program exercises. Consumed by `ipe check capabilities` (SP1) and, ahead,
/// by manifest generation (SP2) and sandbox configuration (SP4).
pub use capabilities::{program_capabilities, program_served_listener, program_serves_page};

/// Root-seeded capability reachability: the kernel-derived capabilities a set of
/// root modules reaches, with the home of every reached function. Consumed by
/// the package capability audit.
pub use capabilities::{ReachedCapabilities, capabilities_reached_from};

/// The generated `ipe-ce-<hex16>` custom-element tag for a widget hook at a
/// cleaned, in-project path. The SINGLE definition the lowerer uses to render the
/// `CustomElement.node` view node — re-exported so the build stage that serves the widget
/// asset (and generates its registration glue) mints the identical tag, never a
/// drifting second hash of the same path.
pub use lower::custom_element_tag;

/// Test-only surface: the crate-private TCO analysis/rewrite,
/// re-exported so the integration-test binary can drive them directly. Hidden
/// from the public docs; not part of the stable API.
#[doc(hidden)]
pub use lower::tco_analysis;

/// The root set a lowered program is cut down from: its entry `main`, or
/// its whole API for the package-capability audit.
pub use ipe_canon::reach::Roots;

use ipe_canon::ast as canon;
use ipe_diagnostics::Diagnostic;
use ipe_intern::{Interner, SynthStem};
use ipe_types::SolvedTypes;

/// Lower a canonical module + its solved types into the typed IR.
///
/// `roots` names what the program is cut down from: [`Roots::Entry`] keeps
/// the functions the linked module's own `main` reaches (the program entry,
/// gated by IPE-L0136); [`Roots::WholeApi`] keeps every function and names no
/// entry.
///
/// # Errors
/// * Returns [`ipe_diagnostics::Diagnostic::Lower`] when the input is valid Ipê
///   that the supported subset does not model yet (polymorphism, higher-order values,
///   non-`Task ()` results, extra kernels, non-constructor patterns, …),
///   carrying the offending node's span and its `IPE-L01##` feature.
/// * Returns [`ipe_diagnostics::Diagnostic::CompilerBug`] when an internal
///   invariant is violated — a missing region type for an `IrType` slot, an
///   unresolved scrutinee enum, or a match arm set that fails
///   [`ipe_ir::Match::new`]'s exhaustiveness proof. These are unreachable for
///   well-typed, well-canonicalised input.
#[allow(clippy::too_many_lines)]
pub fn lower(
    m: &canon::Module,
    types: &SolvedTypes,
    interner: &mut Interner,
    source_path: &str,
    source_text: &str,
    roots: Roots,
) -> Result<ipe_ir::Program, (Diagnostic, Vec<ipe_intern::Symbol>)> {
    // Widest callable arity — the ceiling for the eta / capture pools below.
    // Declared first (an item before any statement) so the `homeless` closure
    // that follows does not trip `clippy::items_after_statements`.
    const MAX_CALLEE_ARITY: usize = 16;
    // Pre-lowering setup below (fresh-symbol pool minting + Prelude built-in
    // interning) raises only homeless `CompilerBug`/intern diagnostics — each
    // such `?` is mapped to an EMPTY home via `homeless`, so the driver falls
    // back to its byte-offset heuristic for those (as it already does for
    // homeless type errors). The per-def home attribution that fixes
    // cross-module misattribution lives inside `Lowerer::run`, at the
    // `lower_def` boundary.
    let homeless = |d: Diagnostic| (d, Vec::<ipe_intern::Symbol>::new());
    // Establish the or-pattern normal form first: every pool count and
    // lowering walk below reads the split module.
    let normalized = or_split::normalize(m)?;
    let m: &canon::Module = &normalized;
    // Eta-expansion synthesises fresh closure parameters that must not capture
    // any name free in the supplied arguments. Mint the pool up front through the
    // one `&mut Interner` the entry point owns, so the lowering walk itself stays
    // over a shared `&`; `fresh_symbols` guarantees the names dodge every user
    // identifier (all interned by now) and each other.
    //
    // The eta pool is handed out through a PER-DEF monotonic cursor
    // ([`Lowerer::eta_base`] / [`Lowerer::eta_sym`]): each binding site reserves
    // its block and the cursor only advances within a def, so a nested eta-lambda
    // (a composed higher-order combinator such as `a |> andThen (\x -> b |>
    // andThen …)`) draws DISJOINT names rather than shadowing a still-live outer
    // one. Sizing therefore covers the SUM of eta demand along the deepest nesting
    // path per def, which `module_symbol_pool_counts` bounds; the `MAX_CALLEE_ARITY`
    // floor keeps a single partial-application gap covered in a `main`-only program
    // with no local defs. An overrun fails closed as a `CompilerBug`, never an
    // index panic, never a silent reuse.
    // The widest first-class / partial constructor draws one `eta_` (and, for a
    // hoisted complex arg, one `cap_`) symbol per remaining payload position. A
    // union constructor's arity is uncapped at the language surface, so it — not
    // the `MAX_CALLEE_ARITY` floor, which assumes stdlib-callable residuals — can
    // govern both pool sizes. Fold it into each so a wide first-class constructor
    // never overruns (which would fail closed as a `CompilerBug`, never compile).
    let max_ctor_arity = lower::max_ctor_arity_per_module(m);
    // Every body-derived pool size in ONE module walk, ahead of the mutable
    // mints below (the count is an immutable borrow; the two would otherwise
    // conflict within one `fresh_symbols` expression). Each field equals its
    // former standalone `count_*` / `max_*` walker.
    let pool_counts = lower::module_symbol_pool_counts(m, interner);
    // Mapper wraps and flattened arrows draw eta blocks sized by solved types,
    // which the per-site charges above do not see; reserve both on top.
    let eta_params = interner
        .fresh_symbols(
            SynthStem::Eta,
            pool_counts
                .max_live_eta_params
                .saturating_add(lower::max_mapper_wrap_eta_demand(m, types))
                .saturating_add(lower::max_arrow_eta_demand(m, types))
                .max(max_ctor_arity)
                .max(MAX_CALLEE_ARITY),
        )
        .map_err(homeless)?;
    // `cap_` (the hoisted-argument capture pool) is drawn positionally within a
    // single partial-application site, whose body is a `Call`/`Ctor` over already-
    // lowered args — no nested lowering, so its scope-local reuse is collision-free
    // and its sizing stays the per-module widest arity.
    let cap_params = interner
        .fresh_symbols(
            SynthStem::Cap,
            lower::max_def_arity_per_module(m)
                .max(max_ctor_arity)
                .max(MAX_CALLEE_ARITY),
        )
        .map_err(homeless)?;
    // A destructuring parameter (tuple / record / alias / wildcard) has no single
    // source name; the lowerer gives it a synthetic binder from this pool and
    // (for the destructuring shapes) prepends a `Destructure` to the body. Sized
    // to the TOTAL number of non-variable param sites across every def head AND
    // every (possibly nested) lambda, and handed out through a monotonic cursor
    // so each site gets a GLOBALLY-unique name — a def param and a lambda param
    // inside its body can never collide on `arg_i` (no reliance on shadowing).
    // Minted through the same owned `&mut Interner`.
    let param_binders = interner
        .fresh_symbols(SynthStem::Arg, pool_counts.destructure_param_sites)
        .map_err(homeless)?;
    // One fresh symbol per wildcard `any` occurrence in a typed signature, so
    // `split_typed_sig` never shares one symbol across two occurrences the
    // checker independently pinned to different concrete types.
    let any_param_binders = interner
        .fresh_symbols(SynthStem::AnyParam, lower::count_any_param_sites(m))
        .map_err(homeless)?;
    // The symbol every wildcard `any` lowers to before it is freshened or
    // pinned; no source identifier can spell it.
    let wildcard_marker = lower::WildcardMarker::mint(interner).map_err(homeless)?;
    // One bounded group of fresh binders per `Store.selectToList` /
    // `Store.selectToMaybe` call site, for the concrete per-column decode the
    // intercept emits there.
    let projection_decode_binders = interner
        .fresh_symbols(SynthStem::ProjDecode, pool_counts.projection_decode_sites)
        .map_err(homeless)?;
    // one fresh thunk-binder symbol per syntactic destructure-binder
    // `let` / single-arm product `case` site, consumed only when the bound
    // value's solved type contains a Decoder (the type gate runs post-solve,
    // inside the lowerer; this count is purely syntactic, so it over-counts
    // harmlessly).
    let destructure_thunk_binders = interner
        .fresh_symbols(SynthStem::DestrThunk, pool_counts.destructure_thunk_sites)
        .map_err(homeless)?;
    // C2: one fresh `Vec` payload binder per `case`-arm site that nests a
    // list / cons sub-pattern inside a constructor payload.
    let nested_cons_binders = interner
        .fresh_symbols(SynthStem::NestedCons, pool_counts.nested_cons_payload_sites)
        .map_err(homeless)?;
    // Sibling desugaring: one fresh `String` payload binder per `case`-arm site
    // that nests a string-literal sub-pattern directly inside a constructor
    // payload (`Just "live"`).
    let nested_strlit_binders = interner
        .fresh_symbols(
            SynthStem::NestedStrLit,
            pool_counts.nested_strlit_payload_sites,
        )
        .map_err(homeless)?;
    // One fresh binder per tuple-element position for the tuple-elem-rebind
    // synthesis: a multi-arm `case` on a non-literal tuple scrutinee with
    // direct list / cons columns is rewritten to bind the scrutinee's elements
    // to fresh temps and construct a synthetic literal-tuple scrutinee, enabling
    // the coerced-column backend path. Sized as an upper bound.
    let tuple_elem_binders = interner
        .fresh_symbols(SynthStem::TupleElem, pool_counts.tuple_elem_rebind_sites)
        .map_err(homeless)?;
    // The built-in `Maybe` / `Result` types + constructors are Prelude
    // built-ins (no `type` declaration), so the lowerer needs their symbols to
    // seed the variant-set / arity tables it would otherwise read from
    // `module.unions`. Mint them here through the owned `&mut Interner`.
    //
    // `SqlValue` / `SqlField` are Db Prelude built-ins following the same
    // pattern: they appear in typed Ipê code as if user-declared, but have no
    // `type` declaration in any Ipê source file — the compiler synthesises their
    // `EnumDef`s at lowering time when a Db kernel call is detected.
    let builtins = lower::BuiltinCtors {
        seeded_unions: lower::intern_seeded_unions(interner).map_err(homeless)?,
        just: interner.intern("Just").map_err(homeless)?,
        nothing: interner.intern("Nothing").map_err(homeless)?,
        ok: interner.intern("Ok").map_err(homeless)?,
        err: interner.intern("Err").map_err(homeless)?,
        // ── SqlValue ──────────────────────────────────────────────────────────
        sqlvalue: interner.intern("SqlValue").map_err(homeless)?,
        sql_string: interner.intern("SqlString").map_err(homeless)?,
        sql_int: interner.intern("SqlInt").map_err(homeless)?,
        sql_float: interner.intern("SqlFloat").map_err(homeless)?,
        sql_bool: interner.intern("SqlBool").map_err(homeless)?,
        sql_bytes: interner.intern("SqlBytes").map_err(homeless)?,
        sql_time: interner.intern("SqlTime").map_err(homeless)?,
        sql_decimal: interner.intern("SqlDecimal").map_err(homeless)?,
        sql_money: interner.intern("SqlMoney").map_err(homeless)?,
        sql_null: interner.intern("SqlNull").map_err(homeless)?,
        // ── SqlField ──────────────────────────────────────────────────────────
        sqlfield: interner.intern("SqlField").map_err(homeless)?,
        set_field: interner.intern("SetField").map_err(homeless)?,
        omit_field: interner.intern("OmitField").map_err(homeless)?,
        // ── ProjectionTerm / ProjectionOperand ──────────────────────────
        projection_term: interner.intern("ProjectionTerm").map_err(homeless)?,
        column_term: interner.intern("ColumnTerm").map_err(homeless)?,
        literal_term: interner.intern("LiteralTerm").map_err(homeless)?,
        upper_term: interner.intern("UpperTerm").map_err(homeless)?,
        lower_term: interner.intern("LowerTerm").map_err(homeless)?,
        coalesce_term: interner.intern("CoalesceTerm").map_err(homeless)?,
        arith_term: interner.intern("ArithTerm").map_err(homeless)?,
        projection_operand: interner.intern("ProjectionOperand").map_err(homeless)?,
        operand_column: interner.intern("OperandColumn").map_err(homeless)?,
        operand_literal: interner.intern("OperandLiteral").map_err(homeless)?,
        arith_op: interner.intern("ArithOp").map_err(homeless)?,
        arith_add: interner.intern("ArithAdd").map_err(homeless)?,
        arith_sub: interner.intern("ArithSub").map_err(homeless)?,
        arith_mul: interner.intern("ArithMul").map_err(homeless)?,
        // ── BackoffStrategy ADT ─────────────────────────────────
        backoffstrategy: interner.intern("BackoffStrategy").map_err(homeless)?,
        bs_linear: interner.intern("Linear").map_err(homeless)?,
        bs_linear_with_jitter: interner.intern("LinearWithJitter").map_err(homeless)?,
        bs_exponential: interner.intern("Exponential").map_err(homeless)?,
        bs_exponential_with_jitter: interner.intern("ExponentialWithJitter").map_err(homeless)?,
        kernel_types: ipe_types::Builtins::new(interner).map_err(homeless)?,
    };
    lower::Lowerer::new(
        m,
        types,
        &*interner,
        lower::SymbolPools {
            eta_params,
            cap_params,
            param_binders,
            any_param_binders,
            projection_decode_binders,
            destructure_thunk_binders,
            nested_cons_binders,
            nested_strlit_binders,
            tuple_elem_binders,
            wildcard_marker,
        },
        &builtins,
        source_path,
        source_text,
    )
    .run(roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ipe_diagnostics::{Diagnostic, Feature, LowerError};
    use ipe_ir::{BinOp, Callee, Expr, IrType, KernelFn, Pat, TypeDef};

    /// Structural cross-check: every variant in the SSOT
    /// (`StdlibKernel::ACCESSOR_INTERCEPT_PLACEHOLDERS`) must be recognised by
    /// `is_accessor_intercept_placeholder`, and no other variant may be.
    ///
    /// This makes the predicate–SSOT agreement a compile-time or test-time
    /// invariant rather than a convention enforced only by review.  The lowering
    /// dispatch arms in `lower.rs` enumerate the same variants by kernel family
    /// and arity (those arms cannot be mechanically derived from a slice const —
    /// Rust `match` requires literal/const patterns); they are checked for
    /// correctness by the IPE-L0146 golden test and the
    /// `every_kernel_name_resolves` test in `ipe-runtime-rust`.
    #[test]
    fn accessor_intercept_placeholder_predicate_covers_ssot() {
        use ipe_kernels::StdlibKernel;

        // Every SSOT variant must satisfy the predicate.
        for &k in StdlibKernel::ACCESSOR_INTERCEPT_PLACEHOLDERS {
            assert!(
                k.is_accessor_intercept_placeholder(),
                "{k:?} is in ACCESSOR_INTERCEPT_PLACEHOLDERS but \
                 is_accessor_intercept_placeholder() returned false"
            );
        }

        // No other variant may satisfy the predicate (no phantom members).
        for k in StdlibKernel::ALL {
            let expected = StdlibKernel::ACCESSOR_INTERCEPT_PLACEHOLDERS.contains(k);
            assert_eq!(
                k.is_accessor_intercept_placeholder(),
                expected,
                "{k:?}: predicate={} but SSOT membership={}",
                k.is_accessor_intercept_placeholder(),
                expected
            );
        }
    }

    const GOLDEN: &str = include_str!("../../../../tests/golden/basics/src/Main.ipe");

    /// Parse → canonicalise → infer the golden module, then return the
    /// lowered program alongside the interner. Returns `None` (failing the
    /// caller's assertions) rather than panicking, per the no-panic gate.
    fn lower_golden() -> Option<(ipe_ir::Program, Interner)> {
        let mut i = Interner::new();
        let src = ipe_parse::parse_module(GOLDEN, &mut i).ok()?;
        let m = ipe_canon::canonicalise(&src, &mut i).ok()?;
        let types = ipe_types::infer(&m, &mut i).ok()?;
        let program = lower(&m, &types, &mut i, "", "", Roots::Entry).ok()?;
        Some((program, i))
    }

    fn find_func<'a>(
        module: &'a ipe_ir::Module,
        i: &Interner,
        name: &str,
    ) -> Option<&'a ipe_ir::Func> {
        module
            .funcs
            .iter()
            .find(|f| i.resolve(f.name) == Some(name))
    }

    #[test]
    fn lowers_one_module_with_main_entry() {
        let opt = lower_golden();
        assert!(opt.is_some(), "golden must lower");
        let Some((program, i)) = opt else { return };

        assert_eq!(program.modules.len(), 1);
        let Some(module) = program.modules.first() else {
            return;
        };
        assert_eq!(
            module
                .name
                .0
                .iter()
                .filter_map(|&s| i.resolve(s))
                .collect::<Vec<_>>(),
            vec!["Main"]
        );

        // entry points at the `main` func.
        let Some(main) = find_func(module, &i, "main") else {
            return;
        };
        assert_eq!(module.entry, Some(main.id));
    }

    // A `Msg` enum reached from `main` (via `toLabel`), so dead-type elimination
    // keeps it — the declaration-order lock below needs a *live* enum, since a
    // dead one is correctly pruned from the lowered module.
    const LIVE_ENUM: &str = "module Main exposing (main)\n\
         import Ipe.System as System\n\
         \n\
         type Msg = Increment | Decrement\n\
         \n\
         toLabel : Msg -> String\n\
         toLabel msg =\n\
         \x20   case msg of\n\
         \x20       Increment -> \"inc\"\n\
         \x20       Decrement -> \"dec\"\n\
         \n\
         main =\n\
         \x20   System.setenv \"M\" (toLabel Increment)\n";

    #[test]
    fn lowers_msg_enum_in_declaration_order() {
        let mut i = Interner::new();
        let opt = ipe_parse::parse_module(LIVE_ENUM, &mut i)
            .ok()
            .and_then(|s| ipe_canon::canonicalise(&s, &mut i).ok())
            .and_then(|m| ipe_types::infer(&m, &mut i).ok().map(|t| (m, t)))
            .and_then(|(m, t)| lower(&m, &t, &mut i, "", "", Roots::Entry).ok());
        assert!(opt.is_some(), "live-enum module must lower");
        let Some(program) = opt else { return };
        let Some(module) = program.modules.first() else {
            return;
        };

        assert_eq!(module.types.len(), 1);
        let Some(TypeDef::Enum(en)) = module.types.first() else {
            return;
        };
        assert_eq!(i.resolve(en.name), Some("Msg"));
        let variants: Vec<&str> = en
            .variants
            .iter()
            .filter_map(|v| i.resolve(v.name))
            .collect();
        assert_eq!(variants, vec!["Increment", "Decrement"]);
    }

    #[test]
    fn lowers_update_to_typed_func_with_exhaustive_match() {
        let opt = lower_golden();
        assert!(opt.is_some(), "golden");
        let Some((program, i)) = opt else { return };
        let Some(module) = program.modules.first() else {
            return;
        };

        let Some(update) = find_func(module, &i, "update") else {
            return;
        };

        // params: msg : Enum(Msg), count : Int.
        assert_eq!(update.params.len(), 2);
        let Some(ipe_ir::Param {
            sym: p0, ty: t0, ..
        }) = update.params.first()
        else {
            return;
        };
        let Some(ipe_ir::Param {
            sym: p1, ty: t1, ..
        }) = update.params.get(1)
        else {
            return;
        };
        assert_eq!(i.resolve(*p0), Some("msg"));
        assert!(
            matches!(t0, IrType::Enum { name, args, .. } if i.resolve(*name) == Some("Msg") && args.is_empty())
        );
        assert_eq!(i.resolve(*p1), Some("count"));
        assert_eq!(*t1, IrType::Int);

        // return type : Int.
        assert_eq!(update.ret, IrType::Int);

        // body: an exhaustive match with two arms.
        assert!(
            matches!(&update.body, Expr::Match(_)),
            "update body must be a Match"
        );
        let Expr::Match(m) = &update.body else { return };
        assert!(matches!(m.scrutinee(), Expr::Var(s) if i.resolve(*s) == Some("msg")));
        assert_eq!(m.arms().len(), 2);

        // first arm: Increment -> (count + 1).
        let Some(arm0) = m.arms().first() else { return };
        let ipe_ir::Pat::Ctor { variant, .. } = &arm0.pat else {
            return;
        };
        assert_eq!(i.resolve(*variant), Some("Increment"));
        assert!(matches!(
            &arm0.body,
            Expr::BinOp {
                op: BinOp::IntAdd,
                ..
            }
        ));

        // second arm: Decrement -> (count - 1).
        let Some(arm1) = m.arms().get(1) else { return };
        assert!(matches!(
            &arm1.body,
            Expr::BinOp {
                op: BinOp::IntSub,
                ..
            }
        ));
    }

    #[test]
    fn lowers_main_to_kernel_call_chain() {
        let opt = lower_golden();
        assert!(opt.is_some(), "golden");
        let Some((program, i)) = opt else { return };
        let Some(module) = program.modules.first() else {
            return;
        };

        let Some(main) = find_func(module, &i, "main") else {
            return;
        };
        assert!(main.params.is_empty());
        assert_eq!(main.ret, IrType::Task(Box::new(IrType::Unit)));

        // main = System.setenv "HOME" "x"
        assert!(
            matches!(&main.body, Expr::Call { .. }),
            "main body is a call"
        );
        let Expr::Call { callee, args, .. } = &main.body else {
            return;
        };
        assert_eq!(*callee, Callee::Kernel(KernelFn::SystemSetenv));
        assert_eq!(args.len(), 2);

        // Both args are string literals.
        assert!(matches!(args.first(), Some(Expr::Str(_))));
        assert!(matches!(args.get(1), Some(Expr::Str(_))));
    }

    /// Lower a free-standing module and return the body of `which`.
    fn lower_body(source: &str, which: &str) -> Option<(Expr, Interner)> {
        let mut i = Interner::new();
        let src = ipe_parse::parse_module(source, &mut i).ok()?;
        let m = ipe_canon::canonicalise(&src, &mut i).ok()?;
        let types = ipe_types::infer(&m, &mut i).ok()?;
        let program = lower(&m, &types, &mut i, "", "", Roots::Entry).ok()?;
        let module = program.modules.into_iter().next()?;
        let func = module
            .funcs
            .into_iter()
            .find(|f| i.resolve(f.name) == Some(which))?;
        Some((func.body, i))
    }

    /// Lower a free-standing module and return the whole [`ipe_ir::Func`] of
    /// `which` (so a test can inspect `type_params` / `params` / `ret`).
    fn lower_func(source: &str, which: &str) -> Option<(ipe_ir::Func, Interner)> {
        let mut i = Interner::new();
        let src = ipe_parse::parse_module(source, &mut i).ok()?;
        let m = ipe_canon::canonicalise(&src, &mut i).ok()?;
        let types = ipe_types::infer(&m, &mut i).ok()?;
        let program = lower(&m, &types, &mut i, "", "", Roots::Entry).ok()?;
        let module = program.modules.into_iter().next()?;
        let func = module
            .funcs
            .into_iter()
            .find(|f| i.resolve(f.name) == Some(which))?;
        Some((func, i))
    }

    /// Lower a free-standing module and return the [`ipe_ir::Func`] of `which`,
    /// or the stage that refused it.
    ///
    /// A test reading bounds off the result must fail on the stage, never read
    /// a refusal as "no bound".
    fn lower_func_staged(source: &str, which: &str) -> Result<(ipe_ir::Func, Interner), String> {
        let mut i = Interner::new();
        let src = ipe_parse::parse_module(source, &mut i).map_err(|e| format!("parse: {e:?}"))?;
        let m = ipe_canon::canonicalise(&src, &mut i).map_err(|e| format!("canon: {e:?}"))?;
        let types = ipe_types::infer(&m, &mut i).map_err(|e| format!("infer: {e:?}"))?;
        let program =
            lower(&m, &types, &mut i, "", "", Roots::Entry).map_err(|e| format!("lower: {e:?}"))?;
        let module = program
            .modules
            .into_iter()
            .next()
            .ok_or_else(|| "no module".to_owned())?;
        let func = module
            .funcs
            .into_iter()
            .find(|f| i.resolve(f.name) == Some(which))
            .ok_or_else(|| format!("no func `{which}`"))?;
        Ok((func, i))
    }

    #[test]
    fn tuple_parameter_lowers_to_synthetic_binder_plus_destructure() {
        // `fst (a, b) = a` — the tuple parameter has no single name, so it
        // becomes one synthetic parameter whose tuple type is `(a, b)` and the
        // body opens with a `Destructure` binding `(a, b) = <synthetic>`.
        let opt = lower_func(
            "module Main exposing (fst)\nfst : (a, b) -> a\nfst (a, b) =\n    a\n",
            "fst",
        );
        assert!(opt.is_some(), "fst must lower");
        let Some((func, i)) = opt else { return };
        assert_eq!(func.params.len(), 1, "one (synthetic) parameter");
        assert!(
            matches!(func.params.first(), Some(ipe_ir::Param { ty: IrType::Tuple(es), .. }) if es.len() == 2),
            "the parameter's type is a 2-element tuple, got {:?}",
            func.params.first().map(|ipe_ir::Param { ty: t, .. }| t)
        );
        let Expr::Destructure {
            binder,
            value,
            body,
        } = &func.body
        else {
            assert!(false_marker(), "body is a Destructure, got {:?}", func.body);
            return;
        };
        assert!(
            matches!(binder, Pat::Tuple(es)
                if es.len() == 2
                    && matches!(es.first(), Some(Pat::Var(_)))
                    && matches!(es.get(1), Some(Pat::Var(_)))),
            "binder is `(a, b)`"
        );
        assert!(
            matches!(value.as_ref(), Expr::Var(s) if i.resolve(*s).is_some_and(|n| n.starts_with(SynthStem::Arg.text()))),
            "destructured value is the synthetic parameter"
        );
        assert!(
            matches!(body.as_ref(), Expr::Var(s) if i.resolve(*s) == Some("a")),
            "body returns `a`"
        );
    }

    #[test]
    fn single_arm_tuple_case_lowers_to_a_destructure() {
        // `case (1, 2) of (a, b) -> a + b` is an irrefutable destructure, not an
        // enum match — it lowers to a `Destructure`, not an `Expr::Match`.
        let opt = lower_body(
            "module Main exposing (v)\nv : Int\nv =\n    case (1, 2) of\n        (a, b) -> a + b\n",
            "v",
        );
        assert!(opt.is_some(), "v must lower");
        let Some((body, _i)) = opt else { return };
        let Expr::Destructure {
            binder,
            value,
            body,
        } = &body
        else {
            assert!(false_marker(), "body is a Destructure, got {body:?}");
            return;
        };
        assert!(
            matches!(binder, Pat::Tuple(es) if es.len() == 2),
            "binder is a 2-tuple"
        );
        assert!(
            matches!(value.as_ref(), Expr::Tuple(es) if es.len() == 2),
            "destructured value is the `(1, 2)` tuple"
        );
        assert!(
            matches!(
                body.as_ref(),
                Expr::BinOp {
                    op: BinOp::IntAdd,
                    ..
                }
            ),
            "body is `a + b`"
        );
    }

    #[test]
    fn unit_value_lowers_to_expr_unit() {
        // The `()` argument lowers to `Expr::Unit`.
        let opt = lower_body(
            "module Main exposing (v)\nuseUnit : () -> Int\nuseUnit u =\n    7\nv : Int\nv =\n    useUnit ()\n",
            "v",
        );
        assert!(opt.is_some(), "v must lower");
        let Some((body, _i)) = opt else { return };
        assert!(
            matches!(&body, Expr::Call { args, .. }
                if matches!(args.first(), Some(Expr::Unit))),
            "the call argument is `Expr::Unit`, got {body:?}"
        );
    }

    /// Lower a free-standing module, returning just the lowering diagnostic so a
    /// test can assert a not-yet gap surfaces as a `Diagnostic::Lower`. The
    /// `home` half of `lower`'s error tuple is irrelevant to these single-module
    /// gap assertions, so it is dropped here.
    fn lower_result(source: &str) -> Result<(), Diagnostic> {
        let mut i = Interner::new();
        let src = ipe_parse::parse_module(source, &mut i)?;
        let m = ipe_canon::canonicalise(&src, &mut i)?;
        let types = ipe_types::infer(&m, &mut i)?;
        lower(&m, &types, &mut i, "", "", Roots::Entry)
            .map(|_| ())
            .map_err(|(d, _home)| d)
    }

    /// `module Main` importing `Ipe.Secret`, exposing `key`, with `defs` appended.
    fn secret_module(defs: &str) -> String {
        format!("module Main exposing (key)\n\nimport Ipe.Secret as Secret\n\n\n{defs}")
    }

    /// Whether `result` is the IPE-L0150 committed-literal refusal.
    fn is_secret_literal_refusal(result: &Result<(), Diagnostic>) -> bool {
        matches!(
            result,
            Err(Diagnostic::Lower {
                msg: LowerError::SecretFromStringLiteral,
                ..
            })
        )
    }

    #[test]
    fn secret_from_toplevel_literal_constant_is_refused() {
        let result = lower_result(&secret_module(
            "apiKey : String\napiKey =\n    \"sk_live_toplevel\"\n\n\n\
             key =\n    Secret.fromString apiKey\n",
        ));
        assert!(
            is_secret_literal_refusal(&result),
            "a top-level literal constant sealed by `Secret.fromString` must be IPE-L0150, got {result:?}"
        );
    }

    #[test]
    fn secret_from_constant_built_from_constants_is_refused() {
        let result = lower_result(&secret_module(
            "prefix : String\nprefix =\n    \"sk_live_\"\n\n\n\
             apiKey : String\napiKey =\n    prefix ++ \"joined\"\n\n\n\
             key =\n    Secret.fromString apiKey\n",
        ));
        assert!(
            is_secret_literal_refusal(&result),
            "a constant joined from constants must be IPE-L0150, got {result:?}"
        );
    }

    #[test]
    fn secret_from_let_bound_toplevel_constant_is_refused() {
        let result = lower_result(&secret_module(
            "apiKey : String\napiKey =\n    \"sk_live_letbound\"\n\n\n\
             key =\n    let\n        cred = apiKey\n    in\n    Secret.fromString cred\n",
        ));
        assert!(
            is_secret_literal_refusal(&result),
            "a `let` alias of a top-level literal constant must be IPE-L0150, got {result:?}"
        );
    }

    #[test]
    fn secret_from_empty_toplevel_constant_is_accepted() {
        let result = lower_result(&secret_module(
            "blank : String\nblank =\n    \"\"\n\n\n\
             key =\n    Secret.fromString blank\n",
        ));
        assert!(
            !is_secret_literal_refusal(&result),
            "an empty constant carries no key material and must not be IPE-L0150, got {result:?}"
        );
    }

    #[test]
    fn secret_from_constant_chain_past_fold_budget_is_refused() {
        // Every link is the empty constant, so only the fold ceiling can refuse:
        // a chain longer than the budget is unproven and fails closed.
        let mut chain = String::new();
        for (prev, next) in (0..300).zip(1..301) {
            let (prev, next) = (prev.to_string(), next.to_string());
            for part in [
                "c",
                &next,
                " : String\nc",
                &next,
                " =\n    c",
                &prev,
                "\n\n\n",
            ] {
                chain.push_str(part);
            }
        }
        let result = lower_result(&secret_module(&format!(
            "c0 : String\nc0 =\n    \"\"\n\n\n{chain}key =\n    Secret.fromString c300\n"
        )));
        assert!(
            is_secret_literal_refusal(&result),
            "a constant chain past the fold budget must fail closed as IPE-L0150, got {result:?}"
        );
    }

    #[test]
    fn secret_from_divergent_literal_branches_is_refused() {
        let result = lower_result(&secret_module(
            "key flag =\n    Secret.fromString (if flag then \"sk_live_a\" else \"sk_live_b\")\n",
        ));
        assert!(
            is_secret_literal_refusal(&result),
            "every branch a committed literal is a committed key, got {result:?}"
        );
    }

    #[test]
    fn secret_from_case_with_one_literal_arm_is_refused() {
        let result = lower_result(&secret_module(
            "key n =\n    Secret.fromString\n        (case n of\n            0 ->\n                \"sk_live_a\"\n\n            _ ->\n                \"\"\n        )\n",
        ));
        assert!(
            is_secret_literal_refusal(&result),
            "a `case` whose arms are literals, one non-empty, is a committed key, got {result:?}"
        );
    }

    #[test]
    fn secret_from_all_empty_branches_is_accepted() {
        let result = lower_result(&secret_module(
            "key flag =\n    Secret.fromString (if flag then \"\" else \"\")\n",
        ));
        assert!(
            result.is_ok(),
            "only empty branches carry no key, got {result:?}"
        );
    }

    #[test]
    fn secret_from_inline_let_expression_is_refused() {
        let result = lower_result(&secret_module(
            "key =\n    Secret.fromString\n        (let\n            cred =\n                \"sk_live_inline\"\n         in\n         cred\n        )\n",
        ));
        assert!(
            is_secret_literal_refusal(&result),
            "a `let` expression folding to a literal must be IPE-L0150, got {result:?}"
        );
    }

    #[test]
    fn secret_from_constant_with_let_body_is_refused() {
        let result = lower_result(&secret_module(
            "apiKey : String\napiKey =\n    let\n        prefix =\n            \"sk_live_\"\n    in\n    prefix ++ \"body\"\n\n\n\
             key =\n    Secret.fromString apiKey\n",
        ));
        assert!(
            is_secret_literal_refusal(&result),
            "a constant whose `let` body folds to a literal must be IPE-L0150, got {result:?}"
        );
    }

    #[test]
    fn secret_from_doubling_let_chain_is_refused() {
        // Each binding doubles the previous one; the fold tracks emptiness, not
        // text, so the chain costs one step per binding.
        let mut lets = String::from("        d0 =\n            \"k\"\n\n");
        for (prev, next) in (0..20).zip(1..21) {
            let (prev, next) = (prev.to_string(), next.to_string());
            for part in [
                "        d",
                &next,
                " =\n            d",
                &prev,
                " ++ d",
                &prev,
                "\n\n",
            ] {
                lets.push_str(part);
            }
        }
        let result = lower_result(&secret_module(&format!(
            "key =\n    let\n{lets}    in\n    Secret.fromString d20\n"
        )));
        assert!(
            is_secret_literal_refusal(&result),
            "a doubling literal chain must be IPE-L0150, got {result:?}"
        );
    }

    #[test]
    fn secret_from_case_binder_shadowing_let_literal_is_accepted() {
        let result = lower_result(&secret_module(
            "key x =\n    let\n        k =\n            \"sk_live_outer\"\n    in\n    case x of\n        k ->\n            Secret.fromString k\n",
        ));
        assert!(
            result.is_ok(),
            "a `case` binder shadowing a literal `let` is the runtime value, got {result:?}"
        );
    }

    #[test]
    fn secret_from_case_expression_binder_shadowing_let_literal_is_accepted() {
        let result = lower_result(&secret_module(
            "key x =\n    let\n        k =\n            \"sk_live_outer\"\n    in\n    Secret.fromString\n        (case x of\n            k ->\n                k\n        )\n",
        ));
        assert!(
            result.is_ok(),
            "a folded `case` arm binder shadowing a literal `let` is the runtime value, got {result:?}"
        );
    }

    #[test]
    fn secret_from_case_expression_destructure_shadowing_literal_is_accepted() {
        let result = lower_result(&secret_module(
            "key x =\n    let\n        k =\n            \"sk_live_outer\"\n    in\n    Secret.fromString\n        (case ( x, x ) of\n            ( k, j ) ->\n                k\n        )\n",
        ));
        assert!(
            result.is_ok(),
            "a folded `case` destructure binder shadowing a literal is the runtime value, got {result:?}"
        );
    }

    #[test]
    fn secret_from_lambda_param_shadowing_let_literal_is_accepted() {
        let result = lower_result(&secret_module(
            "key x =\n    let\n        k =\n            \"sk_live_outer\"\n    in\n    (\\k -> Secret.fromString k) x\n",
        ));
        assert!(
            result.is_ok(),
            "a lambda parameter shadowing a literal `let` is the runtime value, got {result:?}"
        );
    }

    #[test]
    fn secret_from_destructure_shadowing_let_literal_is_accepted() {
        let result = lower_result(&secret_module(
            "key x =\n    let\n        k =\n            \"sk_live_outer\"\n    in\n    case ( x, x ) of\n        ( k, j ) ->\n            Secret.fromString k\n",
        ));
        assert!(
            result.is_ok(),
            "a destructure binder shadowing a literal `let` is the runtime value, got {result:?}"
        );
    }

    #[test]
    fn generic_record_signature_lowers_to_generic_struct_field() {
        // `wrap : a -> { value : a }` — the parameter and the record field both
        // lower to `IrType::Generic(a)`, and `wrap` quantifies `[a]`.
        let opt = lower_func(
            "module Main exposing (wrap)\nwrap : a -> { value : a }\nwrap x =\n    { value = x }\n",
            "wrap",
        );
        assert!(opt.is_some(), "wrap must lower");
        let Some((func, i)) = opt else { return };
        // One type parameter, named `a`.
        assert_eq!(func.type_params.len(), 1, "wrap quantifies one type var");
        assert_eq!(
            func.type_params.first().and_then(|(s, _)| i.resolve(*s)),
            Some("a")
        );
        let Some(&(param_sym, bounds)) = func.type_params.first() else {
            return;
        };
        // A structurally-parametric variable carries only the value-semantics `Clone`.
        assert_eq!(
            bounds,
            ipe_ir::BoundSet::UNBOUNDED.with_clone(),
            "wrap's `a` is bounded by `Clone` alone"
        );
        // The single parameter is `IrType::Generic(a)`.
        assert!(
            matches!(func.params.first(), Some(ipe_ir::Param { ty: IrType::Generic(s), .. }) if *s == param_sym),
            "parameter lowers to Generic(a), got {:?}",
            func.params
        );
        // The return type is `{ value : Generic(a) }`.
        let IrType::Record(fields) = &func.ret else {
            assert!(false_marker(), "ret is a record, got {:?}", func.ret);
            return;
        };
        assert!(
            fields
                .values()
                .all(|t| matches!(t, IrType::Generic(s) if *s == param_sym)),
            "record field lowers to Generic(a), got {fields:?}"
        );
    }

    #[test]
    fn record_type_alias_lowers_to_concrete_struct() {
        // `type alias Box a = { value : a }`; `mkBox : Int -> Box Int` expands to
        // a concrete record `{ value : Int }` in the signature.
        let opt = lower_func(
            "module Main exposing (mkBox)\ntype alias Box a = { value : a }\nmkBox : Int -> Box Int\nmkBox n =\n    { value = n }\n",
            "mkBox",
        );
        assert!(opt.is_some(), "mkBox must lower");
        let Some((func, _)) = opt else { return };
        assert!(func.type_params.is_empty(), "mkBox is monomorphic");
        let IrType::Record(fields) = &func.ret else {
            assert!(false_marker(), "ret is a record, got {:?}", func.ret);
            return;
        };
        assert!(
            fields.values().all(|t| matches!(t, IrType::Int)),
            "alias field expands to Int, got {fields:?}"
        );
    }

    #[test]
    fn generic_record_update_is_a_lower_gap() {
        // Updating a generic record needs a `Clone`-bounded type parameter
        // (bounded generics are unsupported) — it surfaces as IPE-L0111, NOT broken Rust.
        let err = lower_result(
            "module Main exposing (setValue)\nsetValue : { value : a } -> a -> { value : a }\nsetValue r x =\n    { r | value = x }\n",
        );
        assert!(
            matches!(
                err,
                Err(Diagnostic::Lower {
                    msg: LowerError::Unsupported(Feature::BoundedRecordUpdate),
                    ..
                })
            ),
            "generic record update must be IPE-L0111, got {err:?}"
        );
    }

    #[test]
    fn monomorphic_record_update_still_lowers() {
        // A concrete record update keeps the b3 behaviour (no gate).
        let opt = lower_body(
            "module Main exposing (moveX)\nmoveX : { x : Int, y : Int } -> { x : Int, y : Int }\nmoveX p =\n    { p | x = 99 }\n",
            "moveX",
        );
        assert!(opt.is_some(), "monomorphic update must lower");
        let Some((body, _)) = opt else { return };
        assert!(
            matches!(&body, Expr::Update { .. }),
            "body is a record update, got {body:?}"
        );
    }

    #[test]
    fn lowers_full_arithmetic_with_precedence() {
        // `2 + 3 * 4` ⇒ Add(2, Mul(3, 4)).
        let opt = lower_body(
            "module Main exposing (v)\nv : Int\nv =\n    2 + 3 * 4\n",
            "v",
        );
        assert!(opt.is_some(), "v must lower");
        let Some((body, _)) = opt else { return };
        assert!(
            matches!(
                &body,
                Expr::BinOp {
                    op: BinOp::IntAdd,
                    ..
                }
            ),
            "body is Add(_, _)"
        );
        let Expr::BinOp { lhs, rhs, .. } = &body else {
            return;
        };
        assert!(matches!(lhs.as_ref(), Expr::Int(2)));
        assert!(
            matches!(
                rhs.as_ref(),
                Expr::BinOp {
                    op: BinOp::IntMul,
                    ..
                }
            ),
            "rhs is Mul(3, 4)"
        );
    }

    #[test]
    fn lowers_comparison_and_boolean_ops() {
        // `n > 10 && n < 100` ⇒ And(Gt(..), Lt(..)).
        let opt = lower_body(
            "module Main exposing (f)\nf : Int -> Bool\nf n =\n    n > 10 && n < 100\n",
            "f",
        );
        assert!(opt.is_some(), "f must lower");
        let Some((body, _)) = opt else { return };
        assert!(
            matches!(&body, Expr::BinOp { op: BinOp::And, .. }),
            "body is And(_, _)"
        );
        let Expr::BinOp { lhs, rhs, .. } = &body else {
            return;
        };
        assert!(matches!(lhs.as_ref(), Expr::BinOp { op: BinOp::Gt, .. }));
        assert!(matches!(rhs.as_ref(), Expr::BinOp { op: BinOp::Lt, .. }));
    }

    #[test]
    fn lowers_multi_binding_let_to_nested_lets() {
        // `let a = 1; b = a in a + b` ⇒ Let a (Let b (Add a b)).
        let opt = lower_body(
            "module Main exposing (v)\nv : Int\nv =\n    let\n        a = 1\n        b = a\n    in\n    a + b\n",
            "v",
        );
        assert!(opt.is_some(), "v must lower");
        let Some((body, i)) = opt else { return };
        let Expr::Let { name, value, body } = &body else {
            assert!(false_marker(), "outer is a Let, got {body:?}");
            return;
        };
        assert_eq!(i.resolve(*name), Some("a"), "outer binds a");
        assert!(matches!(value.as_ref(), Expr::Int(1)), "a = 1");
        // Inner: Let b = (Var a) in (Add a b).
        let Expr::Let {
            name: n2,
            value: v2,
            body: b2,
        } = body.as_ref()
        else {
            assert!(false_marker(), "inner is a Let");
            return;
        };
        assert_eq!(i.resolve(*n2), Some("b"), "inner binds b");
        assert!(
            matches!(v2.as_ref(), Expr::Var(s) if i.resolve(*s) == Some("a")),
            "b = a"
        );
        assert!(
            matches!(
                b2.as_ref(),
                Expr::BinOp {
                    op: BinOp::IntAdd,
                    ..
                }
            ),
            "in-body is a + b"
        );
    }

    #[test]
    fn lowers_inline_let_in_function_body() {
        // `let d = n + n in d` inside a typed function lowers to a single Let.
        let opt = lower_body(
            "module Main exposing (f)\nf : Int -> Int\nf n =\n    let d = n + n in d\n",
            "f",
        );
        assert!(opt.is_some(), "f must lower");
        let Some((body, i)) = opt else { return };
        assert!(
            matches!(&body, Expr::Let { name, .. } if i.resolve(*name) == Some("d")),
            "body is `let d = …`, got {body:?}"
        );
    }

    #[test]
    fn lowers_multi_way_if_to_nested_ifs() {
        // `if n > 0 then 1 else if n < 0 then 2 else 0` ⇒
        // If (n>0) 1 (If (n<0) 2 0): a right-nested chain of binary `If`s.
        let opt = lower_body(
            "module Main exposing (f)\nf : Int -> Int\nf n =\n    if n > 0 then\n        1\n    else if n < 0 then\n        2\n    else\n        0\n",
            "f",
        );
        assert!(opt.is_some(), "f must lower");
        let Some((body, _i)) = opt else { return };
        let Expr::If { cond, then_, else_ } = &body else {
            assert!(false_marker(), "outer is an If, got {body:?}");
            return;
        };
        assert!(
            matches!(cond.as_ref(), Expr::BinOp { op: BinOp::Gt, .. }),
            "outer cond is n > 0"
        );
        assert!(matches!(then_.as_ref(), Expr::Int(1)), "outer then is 1");
        // The else arm is the nested `if n < 0 then 2 else 0`.
        let Expr::If {
            cond: c2,
            then_: t2,
            else_: e2,
        } = else_.as_ref()
        else {
            assert!(false_marker(), "inner else is an If");
            return;
        };
        assert!(
            matches!(c2.as_ref(), Expr::BinOp { op: BinOp::Lt, .. }),
            "inner cond is n < 0"
        );
        assert!(matches!(t2.as_ref(), Expr::Int(2)), "inner then is 2");
        assert!(matches!(e2.as_ref(), Expr::Int(0)), "final else is 0");
    }

    /// A runtime `false` the optimiser cannot fold, so `assert!(false_marker())`
    /// fails the test without tripping `clippy::assertions_on_constants`.
    fn false_marker() -> bool {
        std::hint::black_box(false)
    }

    #[test]
    fn lowers_lambda_to_typed_closure_and_application_to_apply() {
        // `let inc = \x -> x + 1 in inc 41`: the binding value is a typed
        // `Lambda`, and `inc 41` (a local callee) lowers to `Apply`.
        let opt = lower_body(
            "module Main exposing (v)\nv : Int\nv =\n    let inc = \\x -> x + 1 in inc 41\n",
            "v",
        );
        assert!(opt.is_some(), "v must lower");
        let Some((body, i)) = opt else { return };
        let Expr::Let { value, body, .. } = &body else {
            assert!(false_marker(), "outer is a Let, got {body:?}");
            return;
        };
        // The let value is a one-parameter `Int -> Int` lambda.
        assert!(
            matches!(
                value.as_ref(),
                Expr::Lambda { params, ret, .. }
                    if params.len() == 1
                        && params.first().map(|(_, t)| t) == Some(&IrType::Int)
                        && *ret == IrType::Int
            ),
            "inc is a typed Int->Int lambda, got {value:?}"
        );
        // The `in` body applies the local `inc` via Apply.
        assert!(
            matches!(
                body.as_ref(),
                Expr::Apply { func, args }
                    if matches!(func.as_ref(), Expr::Var(s) if i.resolve(*s) == Some("inc"))
                        && args.len() == 1
            ),
            "inc 41 lowers to Apply, got {body:?}"
        );
    }

    #[test]
    fn lowers_inline_capturing_lambda_application() {
        // `let n = 10 in (\x -> x + n) 5`: the inline lambda is the callee, so
        // the application lowers to `Apply` over a `Lambda` (capturing `n`).
        let opt = lower_body(
            "module Main exposing (v)\nv : Int\nv =\n    let n = 10 in (\\x -> x + n) 5\n",
            "v",
        );
        assert!(opt.is_some(), "v must lower");
        let Some((body, _)) = opt else { return };
        let Expr::Let { body, .. } = &body else {
            assert!(false_marker(), "outer is a Let, got {body:?}");
            return;
        };
        assert!(
            matches!(
                body.as_ref(),
                Expr::Apply { func, args }
                    if matches!(func.as_ref(), Expr::Lambda { .. }) && args.len() == 1
            ),
            "applied inline lambda lowers to Apply over a Lambda, got {body:?}"
        );
    }

    #[test]
    fn lowers_remaining_operators() {
        // Cover Sub, Div, Eq, Neq, Le, Ge, Or paths through `binop`.
        for (src_op, want) in [
            ("a - b", BinOp::IntSub),
            ("a / b", BinOp::Div),
            ("a == b", BinOp::Eq),
            ("a /= b", BinOp::Neq),
            ("a <= b", BinOp::Le),
            ("a >= b", BinOp::Ge),
            ("a || b", BinOp::Or),
        ] {
            // Annotate to keep operand/result types concrete for each operator.
            // `/` (fdiv) is Float-typed, matching the backend.
            let sig = match want {
                BinOp::IntSub => "f : Int -> Int -> Int",
                BinOp::Div => "f : Float -> Float -> Float",
                BinOp::Or => "f : Bool -> Bool -> Bool",
                _ => "f : Int -> Int -> Bool",
            };
            let source = format!("module Main exposing (f)\n{sig}\nf a b =\n    {src_op}\n");
            let opt = lower_body(&source, "f");
            assert!(
                matches!(&opt, Some((Expr::BinOp { .. }, _))),
                "{src_op} must lower to a binop"
            );
            let Some((Expr::BinOp { op, .. }, _)) = opt else {
                continue;
            };
            assert_eq!(op, want, "operator {src_op}");
        }
    }

    #[test]
    fn lowers_int_and_float_arithmetic_to_typed_binop_variants() {
        // Int-typed `+`, `-`, `*` must lower to Int-specific wrapping variants.
        for (src_op, want) in [
            ("a + b", BinOp::IntAdd),
            ("a - b", BinOp::IntSub),
            ("a * b", BinOp::IntMul),
        ] {
            let source =
                format!("module Main exposing (f)\nf : Int -> Int -> Int\nf a b =\n    {src_op}\n");
            let opt = lower_body(&source, "f");
            assert!(
                matches!(&opt, Some((Expr::BinOp { .. }, _))),
                "{src_op} must lower to a binop"
            );
            let Some((Expr::BinOp { op, .. }, _)) = opt else {
                continue;
            };
            assert_eq!(op, want, "Int operator {src_op}");
        }
        // Float-typed `+`, `-`, `*` must lower to Float-specific infix variants.
        for (src_op, want) in [
            ("a + b", BinOp::FloatAdd),
            ("a - b", BinOp::FloatSub),
            ("a * b", BinOp::FloatMul),
        ] {
            let source = format!(
                "module Main exposing (f)\nf : Float -> Float -> Float\nf a b =\n    {src_op}\n"
            );
            let opt = lower_body(&source, "f");
            assert!(
                matches!(&opt, Some((Expr::BinOp { .. }, _))),
                "{src_op} must lower to a binop"
            );
            let Some((Expr::BinOp { op, .. }, _)) = opt else {
                continue;
            };
            assert_eq!(op, want, "Float operator {src_op}");
        }
    }

    #[test]
    fn tuple_value_lowers_to_ir_tuple() {
        // `v = (1, 2)` lowers to the IR tuple constructor over two Int literals.
        let opt = lower_body("module Main exposing (v)\nv =\n    (1, 2)\n", "v");
        assert!(
            matches!(&opt, Some((Expr::Tuple(es), _))
                if es.len() == 2
                    && matches!(es.first(), Some(Expr::Int(1)))
                    && matches!(es.get(1), Some(Expr::Int(2)))),
            "v lowers to `Tuple([Int(1), Int(2)])`, got {:?}",
            opt.as_ref().map(|(b, _)| b)
        );
    }

    #[test]
    fn tuple_return_type_lowers_to_ir_tuple_type() {
        // An untyped no-param binding's inferred tuple type flows to the func's
        // IR return type as `IrType::Tuple`.
        let mut i = Interner::new();
        let pipeline = (|| {
            let src =
                ipe_parse::parse_module("module Main exposing (v)\nv =\n    (1, 2)\n", &mut i)
                    .ok()?;
            let m = ipe_canon::canonicalise(&src, &mut i).ok()?;
            let types = ipe_types::infer(&m, &mut i).ok()?;
            lower(&m, &types, &mut i, "", "", Roots::Entry).ok()
        })();
        assert!(pipeline.is_some(), "v must lower");
        let Some(program) = pipeline else { return };
        let Some(module) = program.modules.first() else {
            return;
        };
        let Some(v) = find_func(module, &i, "v") else {
            return;
        };
        assert!(
            matches!(&v.ret, IrType::Tuple(es)
                if es.len() == 2
                    && matches!(es.first(), Some(IrType::Int))
                    && matches!(es.get(1), Some(IrType::Int))),
            "v's IR return type is `(Int, Int)`, got {:?}",
            v.ret
        );
    }

    /// A wildcard `any` in PARAM position (`wrap : any -> Int`) is one declared generic.
    ///
    /// `type_params` is computed from the structurally-used `IrType::Generic`
    /// set of the solved `params + ret`, so the param's generic is declared and
    /// the backend's `GenericScope::rust_name` never meets an unknown one
    /// (IPE-I0001). The wildcard marker is freshened per occurrence by
    /// `split_typed_sig`, so the declared symbol is a minted `anyp_N` name,
    /// never the marker itself. The backend renders `Generic` by TYPE-PARAM
    /// POSITION, not spelling (see `ipe_ir::ir`'s `Generic` doc comment).
    #[test]
    fn any_in_param_position_lowers_without_ice() {
        let opt = lower_func(
            "module Main exposing (wrap)\nwrap : any -> Int\nwrap _ =\n    42\n",
            "wrap",
        );
        assert!(opt.is_some(), "wrap : any -> Int must lower without ICE");
        let Some((func, i)) = opt else { return };

        // Exactly one type_param.
        assert_eq!(
            func.type_params.len(),
            1,
            "type_params must have exactly one entry, got {:?}",
            func.type_params
                .iter()
                .map(|(s, _)| i.resolve(*s))
                .collect::<Vec<_>>()
        );
        let Some((any_sym, _)) = func.type_params.first() else {
            return;
        };

        // The parameter's IrType is Generic(any_sym).
        assert_eq!(func.params.len(), 1, "one parameter");
        let Some(ipe_ir::Param { ty: param_ty, .. }) = func.params.first() else {
            return;
        };
        assert!(
            matches!(param_ty, IrType::Generic(s) if *s == *any_sym),
            "param type must be Generic(any_sym), got {param_ty:?}"
        );
        assert!(
            i.resolve(*any_sym)
                .is_some_and(|n| n.starts_with(SynthStem::AnyParam.text())),
            "the wildcard's generic must be a freshened `anyp_N` symbol, got {:?}",
            i.resolve(*any_sym)
        );

        // Return type is Int (the annotation's explicit return).
        assert_eq!(func.ret, IrType::Int, "return type must be Int");
    }

    /// Two wildcard `any` params lower to two DISTINCT declared `Generic` symbols.
    ///
    /// The checker gives every `any` occurrence a fresh flex UV per occurrence
    /// (`ipe_types::constrain`), so `f : any -> any -> Int` called `f "x" 3` is
    /// well-typed and `ipe` accepts it. Both params lower to the one wildcard
    /// marker, and `split_typed_sig` gives each occurrence its OWN fresh symbol
    /// from `any_param_binders`; `type_params` includes both (unioned in
    /// alongside `free_vars`). One shared generic would emit
    /// `fn main_f<T1>(a: T1, b: T1) -> i64`, and a call passing a `String` and
    /// an `Int` would fail `cargo build` with E0308 despite `ipe` having
    /// accepted the program. The backend renders `IrType::Generic` by
    /// TYPE-PARAM POSITION, not by symbol spelling, so two distinct symbols
    /// give two distinct Rust generics (`fn f<T1, T2>(a: T1, b: T2)`).
    #[test]
    fn any_params_get_distinct_generics_not_a_shared_one() {
        let opt = lower_func(
            "module Main exposing (f)\nf : any -> any -> Int\nf _ _ =\n    0\n",
            "f",
        );
        assert!(
            opt.is_some(),
            "f : any -> any -> Int (two `any` occurrences) must lower"
        );
        let Some((func, i)) = opt else { return };

        assert_eq!(func.params.len(), 2, "two parameters");
        let (Some(ipe_ir::Param { ty: a_ty, .. }), Some(ipe_ir::Param { ty: b_ty, .. })) =
            (func.params.first(), func.params.get(1))
        else {
            return;
        };

        // Both params ARE Generic (this is legitimate structural polymorphism
        // once each occurrence is independent) — but with DISTINCT symbols.
        let (IrType::Generic(a_sym), IrType::Generic(b_sym)) = (a_ty, b_ty) else {
            assert!(
                false_marker(),
                "both params must be IrType::Generic, got a={a_ty:?} b={b_ty:?}"
            );
            return;
        };
        assert_ne!(
            a_sym, b_sym,
            "the two `any` occurrences must NOT share one Generic symbol \
             (fn f<T1>(a:T1,b:T1))"
        );

        // Both fresh symbols must be DECLARED in `type_params` — an emitted
        // Generic with no matching type_params entry is an undeclared Rust
        // generic (invalid emission), the failure mode the type_params-union
        // fix (alongside the fresh-symbol fix) closes.
        let declared: Vec<_> = func.type_params.iter().map(|(s, _)| *s).collect();
        assert!(
            declared.contains(a_sym),
            "param `a`'s Generic symbol must be declared in type_params, got {:?}",
            declared.iter().map(|s| i.resolve(*s)).collect::<Vec<_>>()
        );
        assert!(
            declared.contains(b_sym),
            "param `b`'s Generic symbol must be declared in type_params, got {:?}",
            declared.iter().map(|s| i.resolve(*s)).collect::<Vec<_>>()
        );
        assert_eq!(func.ret, IrType::Int, "return type must be Int");
    }

    /// A union parameter declared as `any` is the enum's own generic, never the wildcard.
    ///
    /// `type Box any = Box any` declares `any`, so the variant's field is
    /// `Generic` of the enum's one type parameter — not the pub/sub
    /// `Dict String String` carrier the wildcard pins to, and not a symbol the
    /// wildcard freshening would rename.
    #[test]
    fn declared_any_generic_is_not_freshened() {
        let mut i = Interner::new();
        let source = "module Main exposing (b)\n\ntype Box any\n    = Box any\n\nb : Box Int\nb =\n    Box 1\n";
        let lowered = (|| {
            let src = ipe_parse::parse_module(source, &mut i).ok()?;
            let m = ipe_canon::canonicalise(&src, &mut i).ok()?;
            let types = ipe_types::infer(&m, &mut i).ok()?;
            lower(&m, &types, &mut i, "", "", Roots::Entry).ok()
        })();
        let enum_def = lowered
            .and_then(|p| p.modules.into_iter().next())
            .and_then(|m| {
                m.types
                    .into_iter()
                    .map(|TypeDef::Enum(e)| e)
                    .find(|e| i.resolve(e.name) == Some("Box"))
            });
        let Some(enum_def) = enum_def else {
            assert!(
                false_marker(),
                "`type Box any = Box any` must lower to an enum"
            );
            return;
        };
        let declared = enum_def.type_params.first().copied();
        assert_eq!(
            declared.and_then(|s| i.resolve(s)),
            Some("any"),
            "the enum's one type parameter is the declared `any`"
        );
        let field = enum_def.variants.first().and_then(|v| v.fields.first());
        assert!(
            matches!((field, declared), (Some(IrType::Generic(f)), Some(d)) if *f == d),
            "the field must be Generic of the declared parameter, got {field:?}"
        );
    }

    // ── Wildcard-`any` row-containment guard ──────────────────────────────────
    //
    // A wildcard-`any` param whose body reads a record field is lowered to a
    // row-generic. The ONLY routable use of that generic in the body is a direct
    // field read; every other flow (let-alias, call-arg, relay through another
    // function) reaches the backend as a bare generic and would cause
    // E0609/E0277 at `cargo build` time. The guard is scheduled AFTER the
    // erasure block so it catches both the explicit-row-annotation path and the
    // wildcard-erasure path.

    /// `let q = p in q.name` — the `any` param is aliased before the field is
    /// read. After erasure `p` is `RowGeneric`; the let-rebind makes `q` flow
    /// as the row value, which escapes direct-access containment.
    #[test]
    fn any_param_let_alias_before_field_read_is_rejected() {
        let err = lower_result(
            "module Main exposing (f)\n\
             f : any -> String\n\
             f p =\n\
             \x20   let\n\
             \x20       q = p\n\
             \x20   in\n\
             \x20   q.name\n",
        );
        assert!(
            matches!(
                err,
                Err(Diagnostic::Lower {
                    msg: LowerError::Unsupported(Feature::RowPolyRecordAnnotation),
                    ..
                })
            ),
            "let-alias of an `any` row param must be IPE-L0131, got {err:?}"
        );
    }

    /// `relay : any -> String; relay x = getField x` — the `any` param is
    /// passed as a call argument to another function. After erasure `x` is
    /// `RowGeneric`; it flows as an argument (escape) rather than only as a
    /// direct field-read receiver.
    #[test]
    fn any_param_passed_as_call_arg_is_rejected() {
        let err = lower_result(
            "module Main exposing (relay)\n\
             getField p = p.name\n\
             relay : any -> String\n\
             relay x =\n\
             \x20   getField x\n",
        );
        assert!(
            matches!(
                err,
                Err(Diagnostic::Lower {
                    msg: LowerError::Unsupported(Feature::RowPolyRecordAnnotation),
                    ..
                })
            ),
            "passing an `any` row param as a call arg must be IPE-L0131, got {err:?}"
        );
    }

    /// `firstName : any -> String; firstName p = snd p p` where `snd a b = a.name`
    /// — the `any` param appears in both argument positions of a two-argument
    /// call. After erasure `p` is `RowGeneric`; the escape guard fires on the
    /// first occurrence (call-arg position is not a direct-access receiver).
    #[test]
    fn any_param_in_two_arg_call_position_is_rejected() {
        let err = lower_result(
            "module Main exposing (firstName)\n\
             snd a b = a.name\n\
             firstName : any -> String\n\
             firstName p =\n\
             \x20   snd p p\n",
        );
        assert!(
            matches!(
                err,
                Err(Diagnostic::Lower {
                    msg: LowerError::Unsupported(Feature::RowPolyRecordAnnotation),
                    ..
                })
            ),
            "an `any` row param in call-arg position must be IPE-L0131, got {err:?}"
        );
    }

    /// The finalized bounds of the generic named `name` in `func`.
    fn generic_bounds(func: &ipe_ir::Func, i: &Interner, name: &str) -> Option<ipe_ir::BoundSet> {
        func.type_params
            .iter()
            .find(|(sym, _)| i.resolve(*sym) == Some(name))
            .map(|(_, bounds)| *bounds)
    }

    /// Whether `name`'s generic `var` in `source` carries `Send + 'static` after lowering.
    fn generic_is_send(source: &str, name: &str, var: &str) -> bool {
        lower_func(source, name)
            .and_then(|(func, i)| generic_bounds(&func, &i, var))
            .is_some_and(|bounds| bounds.has_send() && bounds.has_static())
    }

    /// The generic-key shape: `cardKey` forwards its `card` and `panel`, with a
    /// constructor as the callback, into `onCard`, whose variables sit under a
    /// function parameter. The callee's `Send + 'static` must reach the caller.
    #[test]
    fn forwarder_into_callback_helper_inherits_send() {
        let src = "module Main exposing (cardKey)\n\
                   type KeyAction card panel = ApproveSelected card | RefuseSelected card | Select Int | ConfirmRefuse panel | Ignore\n\
                   cardKey : Maybe card -> Int -> String -> KeyAction card panel\n\
                   cardKey card at key =\n\
                   \x20   case key of\n\
                   \x20       \"a\" -> onCard ApproveSelected card\n\
                   \x20       \"r\" -> onCard RefuseSelected card\n\
                   \x20       \"s\" -> Select at\n\
                   \x20       _ -> Ignore\n\
                   onCard : (card -> KeyAction card panel) -> Maybe card -> KeyAction card panel\n\
                   onCard act card =\n\
                   \x20   case card of\n\
                   \x20       Just drawn -> act drawn\n\
                   \x20       Nothing -> Ignore\n";
        assert!(
            generic_is_send(src, "onCard", "card") && generic_is_send(src, "onCard", "panel"),
            "a generic under a callback parameter must carry `Send + 'static` in the IR"
        );
        assert!(
            generic_is_send(src, "cardKey", "card") && generic_is_send(src, "cardKey", "panel"),
            "`cardKey` instantiates `onCard`'s bounded generics and must inherit `Send + 'static`"
        );
    }

    /// A chain `twice -> tagged -> label` where only `label` takes a callback:
    /// the bound must travel two calls back.
    #[test]
    fn transitive_forwarders_inherit_send() {
        let src = "module Main exposing (twice)\n\
                   label : (x -> Int) -> x -> Int\n\
                   label weigh v =\n\
                   \x20   weigh v + 1\n\
                   tagged : x -> Int\n\
                   tagged v =\n\
                   \x20   label (\\_ -> 1) v\n\
                   twice : x -> Int\n\
                   twice v =\n\
                   \x20   tagged v + tagged v\n";
        assert!(
            generic_is_send(src, "tagged", "x"),
            "`tagged` forwards into `label`'s callback-bound generic"
        );
        assert!(
            generic_is_send(src, "twice", "x"),
            "`twice` reaches `label` only through `tagged` and must still inherit `Send`"
        );
    }

    /// Mutual recursion: `odds` forwards only into `evens`, and `evens` into a
    /// callback-taking helper; both must end the fixpoint bounded.
    #[test]
    fn mutually_recursive_forwarders_inherit_send() {
        let src = "module Main exposing (evens)\n\
                   count : (x -> Int) -> x -> Int\n\
                   count weigh v =\n\
                   \x20   weigh v\n\
                   evens : List x -> Int\n\
                   evens xs =\n\
                   \x20   case xs of\n\
                   \x20       [] -> 0\n\
                   \x20       y :: rest -> count (\\_ -> 1) y + odds rest\n\
                   odds : List x -> Int\n\
                   odds xs =\n\
                   \x20   case xs of\n\
                   \x20       [] -> 0\n\
                   \x20       _ :: rest -> evens rest\n";
        assert!(
            generic_is_send(src, "evens", "x"),
            "`evens` forwards into `count`"
        );
        assert!(
            generic_is_send(src, "odds", "x"),
            "`odds` forwards only into `evens` and must inherit its bound"
        );
    }

    /// A `Task`-returning function's row variable carries `Send + 'static`,
    /// and a caller forwarding that record into it is refused at ipe time.
    ///
    /// The refusal is what keeps a forwarder's clause from missing the bound:
    /// a row value read anywhere but as a field receiver is IPE-L0131. The
    /// fixture reaches `Task` through a kernel qualifier (`Ipe.Process`),
    /// since the single-module harness resolves no compiled-source module.
    #[test]
    fn task_returning_row_variable_inherits_send() {
        let greet = "module Main exposing (greet)\n\
                     import Ipe.Process as Process\n\
                     greet : { r | name : String } -> Task Error String\n\
                     greet rec =\n\
                     \x20   Process.run rec.name []\n";
        let bounds = lower_func_staged(greet, "greet")
            .map(|(func, _)| func.row_params.first().map(|row| row.bounds));
        assert!(
            matches!(bounds, Ok(Some(b)) if b.has_send() && b.has_static()),
            "a `Task`-returning function's row variable must carry `Send + 'static` in the IR, got {bounds:?}"
        );
        let forwarded = lower_result(
            "module Main exposing (greetings)\n\
             import Ipe.Process as Process\n\
             greet : { r | name : String } -> Task Error String\n\
             greet rec =\n\
             \x20   Process.run rec.name []\n\
             greetings : { r | name : String } -> List (Task Error String)\n\
             greetings rec =\n\
             \x20   [ greet rec, greet rec ]\n",
        );
        assert!(
            matches!(
                forwarded,
                Err(Diagnostic::Lower {
                    msg: LowerError::Unsupported(Feature::RowPolyRecordAnnotation),
                    ..
                })
            ),
            "a row value forwarded into another function must be IPE-L0131, got {forwarded:?}"
        );
    }

    /// A forwarder whose callee is bounded only by its return's UI message:
    /// `label` inspects `badge`, whose `msg` needs `'static`.
    ///
    /// `Html` is the builtin type constructor, so the fixture needs no
    /// compiled-source module the single-module harness cannot resolve.
    #[test]
    fn forwarder_into_ui_message_helper_inherits_static() {
        let src = "module Main exposing (label)\n\
                   badge : Maybe msg -> Html msg\n\
                   badge m =\n\
                   \x20   badge m\n\
                   label : Maybe msg -> String\n\
                   label m =\n\
                   \x20   case badge m of\n\
                   \x20       _ ->\n\
                   \x20           \"badge\"\n";
        let msg_bounds = |name: &str| {
            lower_func_staged(src, name).map(|(func, i)| generic_bounds(&func, &i, "msg"))
        };
        let badge = msg_bounds("badge");
        assert!(
            matches!(badge, Ok(Some(b)) if b.has_static()),
            "a UI-carrier message generic must carry `'static` in the IR, got {badge:?}"
        );
        let label = msg_bounds("label");
        assert!(
            matches!(label, Ok(Some(b)) if b.has_static()),
            "`label` instantiates `badge`'s `'static` message and must inherit it, got {label:?}"
        );
    }

    /// A pure generic with no callback, `Task` return, or UI carrier keeps
    /// `Clone` alone: the shape rules never over-bound.
    #[test]
    fn plain_generic_gains_no_auto_trait() {
        let opt = lower_func(
            "module Main exposing (pick)\npick : x -> x -> x\npick a b =\n    a\n",
            "pick",
        );
        let bounds = opt.and_then(|(func, i)| generic_bounds(&func, &i, "x"));
        assert_eq!(
            bounds,
            Some(ipe_ir::BoundSet::UNBOUNDED.with_clone()),
            "a plain generic must stay `Clone`-only"
        );
    }

    /// A runnable entry `main` (a `Task`).
    const RUNNABLE_MAIN: &str = "module Main exposing (main)\nimport Ipe.System as System\n\nmain =\n    System.setenv \"HOME\" \"x\"\n";

    /// A second program's runnable `main`, in module `Cli`.
    const RUNNABLE_CLI: &str = "module Cli exposing (main)\nimport Ipe.System as System\n\nmain =\n    System.setenv \"HOME\" \"y\"\n";

    /// Link `sources` in order into one program demanded at the first
    /// module, then lower it from `roots`.
    fn lower_linked(
        sources: &[&str],
        roots: Roots,
    ) -> Result<(ipe_ir::Program, Interner), Diagnostic> {
        let mut i = Interner::new();
        let mut modules = Vec::with_capacity(sources.len());
        for source in sources {
            let src = ipe_parse::parse_module(source, &mut i)?;
            modules.push(ipe_canon::canonicalise(&src, &mut i)?);
        }
        let entry_name = modules.first().map(|m| m.name.clone()).unwrap_or_default();
        let linked = ipe_canon::link::link(entry_name, modules, &i)?;
        let types = ipe_types::infer(&linked, &mut i)?;
        let program = lower(&linked, &types, &mut i, "", "", roots).map_err(|(d, _home)| d)?;
        Ok((program, i))
    }

    /// The home of `module`'s entry function, as dotted source.
    fn entry_home(module: &ipe_ir::Module, i: &Interner) -> Option<String> {
        let entry = module.entry?;
        let func = module.funcs.iter().find(|f| f.id == entry)?;
        Some(
            func.home
                .0
                .iter()
                .filter_map(|s| i.resolve(*s))
                .collect::<Vec<_>>()
                .join("."),
        )
    }

    /// With another program's `main` linked after the demanded module's own,
    /// the entry is the demanded module's `main`: selected by home, never by
    /// link order, and the other `main` is pruned as unreachable.
    #[test]
    fn entry_is_the_demanded_modules_main() {
        let lowered = lower_linked(&[RUNNABLE_MAIN, RUNNABLE_CLI], Roots::Entry);
        assert!(
            lowered.is_ok(),
            "the web-first pair must lower: {:?}",
            lowered.as_ref().err()
        );
        let Ok((program, i)) = lowered else { return };
        let Some(module) = program.modules.first() else {
            return;
        };
        assert_eq!(entry_home(module, &i).as_deref(), Some("Main"));
        let mains = module
            .funcs
            .iter()
            .filter(|f| i.resolve(f.name) == Some(ipe_canon::reach::ENTRY_NAME))
            .count();
        assert_eq!(mains, 1, "Cli.main is outside the entry's closure");
    }

    /// A non-runnable `main` in the demanded module is refused with IPE-L0136
    /// even when another program's runnable `main` is linked after it.
    #[test]
    fn a_foreign_main_does_not_skip_l0136() {
        let non_runnable = "module Main exposing (main)\n\nmain : Int\nmain =\n    1\n";
        let lowered = lower_linked(&[non_runnable, RUNNABLE_CLI], Roots::Entry);
        assert!(
            matches!(
                lowered,
                Err(Diagnostic::Lower {
                    msg: LowerError::NonEntryMain { .. },
                    ..
                })
            ),
            "the demanded module's own `main` is the gated entry, got {:?}",
            lowered.as_ref().err()
        );
    }

    /// The whole-API roots name no entry, keep every function and gate no
    /// `main`'s shape.
    #[test]
    fn whole_api_roots_name_no_entry() {
        let non_runnable = "module Main exposing (main)\n\nmain : Int\nmain =\n    1\n";
        let lowered = lower_linked(&[non_runnable, RUNNABLE_CLI], Roots::WholeApi);
        assert!(
            lowered.is_ok(),
            "the whole API must lower: {:?}",
            lowered.as_ref().err()
        );
        let Ok((program, i)) = lowered else { return };
        let Some(module) = program.modules.first() else {
            return;
        };
        assert_eq!(module.entry, None);
        let mains = module
            .funcs
            .iter()
            .filter(|f| i.resolve(f.name) == Some(ipe_canon::reach::ENTRY_NAME))
            .count();
        assert_eq!(mains, 2, "every function is an API root");
    }
}
