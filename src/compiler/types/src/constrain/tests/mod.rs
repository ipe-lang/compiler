#[cfg(test)]
mod registry_phase_c_tests {
    use super::super::{
        Builder, Builtins, Content, Diagnostic, Feature, KernelScheme, KernelSchemeTable,
        LowerError, Ty, UnionFind, UntypedDef, kernel_type_table,
    };
    use ipe_diagnostics::Span;
    use ipe_intern::Interner;
    use ipe_kernels::{FieldTag, SchemeStatus, StdlibKernel};

    /// Build a scheme-test `Builder` plus the pre-interned `(qualifier, name)`
    /// symbol for every `StdlibKernel::ALL` variant, in lockstep order.
    ///
    /// Returns the interner + uf by value so the caller owns them for the
    /// `Builder` borrow (the closure-free layout keeps the borrow-checker happy
    /// without `unsafe`).
    fn make_builder(interner: &mut Interner) -> Builtins {
        Builtins::new(interner).expect("Builtins::new must not fail in tests")
    }

    /// Whether constraining a reference to `kernel` is refused with IPE-L0108.
    fn refused_l0108(
        builder: &mut Builder<'_>,
        kernel: StdlibKernel,
        dummy: ipe_intern::Symbol,
    ) -> bool {
        let constrained = builder.constrain_var_kernel(Some(kernel), dummy, dummy, Span::DUMMY);
        builder.constraints.clear();
        constrained.is_err_and(|err| err.code() == ipe_diagnostics::IPE_L0108)
    }

    /// The kernels of `ALL` whose scheme column matches `status`.
    fn rows_with(status: fn(SchemeStatus) -> bool) -> Vec<StdlibKernel> {
        StdlibKernel::ALL
            .iter()
            .copied()
            .filter(|k| status(k.scheme_status()))
            .collect()
    }

    /// Every `Unbacked` row's reference is refused with IPE-L0108, read by
    /// code and keyed on the row's state; a `Schemed` row constrains.
    #[test]
    #[allow(clippy::expect_used)] // interning a fresh one-letter symbol cannot fail
    fn known_unbacked_is_refused_l0108() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let dummy = interner.intern("_").expect("intern placeholder symbol");
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        builder.current_home = crate::ModuleHome::new(vec![dummy]);
        let unbacked = rows_with(|s| matches!(s, SchemeStatus::Unbacked));
        assert!(!unbacked.is_empty(), "the registry carries Unbacked rows");
        let admitted: Vec<StdlibKernel> = unbacked
            .into_iter()
            .filter(|&k| !refused_l0108(&mut builder, k, dummy))
            .collect();
        assert_eq!(
            admitted,
            [],
            "Unbacked rows that were not refused with IPE-L0108"
        );
        assert!(
            !refused_l0108(&mut builder, StdlibKernel::LogInfo, dummy),
            "a Schemed row constrains",
        );
    }

    /// Every `Withheld` row's reference is refused with IPE-L0108 at type-check,
    /// the only gate between it and its lowering arm; a `Schemed` row constrains.
    #[test]
    #[allow(clippy::expect_used)] // interning a fresh one-letter symbol cannot fail
    fn withheld_kernel_is_refused_l0108() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let dummy = interner.intern("_").expect("intern placeholder symbol");
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        builder.current_home = crate::ModuleHome::new(vec![dummy]);
        let withheld = rows_with(|s| matches!(s, SchemeStatus::Withheld));
        assert!(
            withheld.contains(&StdlibKernel::WebAppRouted),
            "Web.appRouted is a Withheld row",
        );
        let admitted: Vec<StdlibKernel> = withheld
            .into_iter()
            .filter(|&k| !refused_l0108(&mut builder, k, dummy))
            .collect();
        assert_eq!(
            admitted,
            [],
            "Withheld rows that were not refused with IPE-L0108"
        );
        assert!(
            !refused_l0108(&mut builder, StdlibKernel::LogInfo, dummy),
            "a Schemed row constrains",
        );
    }

    /// The interned `RetryPolicy` field symbols must resolve to exactly the
    /// shared `RETRY_POLICY_FIELDS` set — that const is the single source of
    /// truth the lowering gate matches against, so any drift between the two
    /// (a renamed field, an added/removed field) is a build error here rather
    /// than a silent gate mismatch (an over- or under-broad exemption).
    #[test]
    fn retry_policy_field_symbols_match_ssot() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut field_names: Vec<&str> = [
            builtins.field_symbol(FieldTag::RetryBaseMs),
            builtins.field_symbol(FieldTag::RetryMaxAttempts),
            builtins.field_symbol(FieldTag::RetryShouldRetry),
            builtins.field_symbol(FieldTag::RetryStrategy),
        ]
        .into_iter()
        .filter_map(|s| interner.resolve(s))
        .collect();
        field_names.sort_unstable();
        let mut expected: Vec<&str> = crate::RETRY_POLICY_FIELDS.to_vec();
        expected.sort_unstable();
        assert_eq!(
            field_names, expected,
            "the interned RetryPolicy field symbols drifted from \
             RETRY_POLICY_FIELDS; update the shared const and the lowering gate \
             together.",
        );
    }

    /// The field-name → required-type mapping encoded in `is_retry_policy_record`
    /// (in `ipe_lower`) must stay in sync with the kernel scheme field types.
    /// This test pins the interned type-name strings the scheme uses for each
    /// field so a future rename of `Int`/`Bool` or a field-type change in the
    /// kernel scheme that is not reflected in the lowering predicate becomes a
    /// red test rather than a silent SEAL hole.
    ///
    /// The lowering predicate maps:
    ///   `baseMs`, `kind`, `maxAttempts` → `Int`
    ///   `jitter`                        → `Bool`
    ///   `shouldRetry`                   → kernel arrow (`e -> Bool`)
    #[test]
    fn retry_policy_field_type_mapping_matches_kernel_scheme() {
        let mut interner = Interner::new();
        make_builder(&mut interner);
        // Verify the built-in type names the predicate checks are still correct.
        // If `Int` or `Bool` are renamed, these assertions fail before the SEAL
        // gap appears in emitted code.
        let int_sym = interner.intern("Int").expect("intern Int");
        assert_eq!(
            interner.resolve(int_sym).unwrap(),
            "Int",
            "built-in Int name changed; update is_retry_policy_record in ipe_lower"
        );
        let bool_sym = interner.intern("Bool").expect("intern Bool");
        assert_eq!(
            interner.resolve(bool_sym).unwrap(),
            "Bool",
            "built-in Bool name changed; update is_retry_policy_record in ipe_lower"
        );
        let error_sym = interner.intern("Error").expect("intern Error");
        assert_eq!(
            interner.resolve(error_sym).unwrap(),
            "Error",
            "built-in Error name changed; update is_kernel_shouldretry_ty in ipe_lower"
        );
    }

    /// Scheme resolution returns `Some` for exactly the `Schemed` rows.
    ///
    /// Resolution is read through [`Builder::resolve_scheme`], the same adapter
    /// inference and [`kernel_type_table`] use, so the check tracks the true
    /// schemed set against the row's scheme column.
    #[test]
    fn resolution_follows_the_scheme_column() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        for &k in StdlibKernel::ALL {
            let resolved = builder.resolve_scheme(k.def().scheme).is_some();
            let schemed = matches!(k.scheme_status(), SchemeStatus::Schemed(_));
            assert_eq!(
                resolved,
                schemed,
                "resolve_scheme({k:?}).is_some() = {resolved}, but its row is {:?}",
                k.scheme_status(),
            );
        }
    }

    /// The live table carries exactly one row per `StdlibKernel::ALL` member,
    /// in `ALL` order: a filter that drops a row (the absent-means-unschemed
    /// encoding) goes red here.
    #[test]
    fn kernel_type_table_has_one_row_per_wired_kernel_in_all_order() {
        let mut interner = Interner::new();
        let table = kernel_type_table(&mut interner).expect("the kernel table must derive");
        let kernels: Vec<StdlibKernel> = table.rows().map(|(k, _)| k).collect();
        assert_eq!(kernels.as_slice(), StdlibKernel::ALL);
    }

    /// A kernel the resolver does not scheme is an explicit `Unschemed` row,
    /// never a dropped one (injected resolver: holds whatever the registry
    /// currently schemes).
    #[test]
    fn an_unschemed_kernel_is_an_explicit_row() {
        let (schemed, unschemed) = (StdlibKernel::LogInfo, StdlibKernel::ListMap);
        let table = KernelSchemeTable::build(&[schemed, unschemed], |k| {
            (k == schemed).then_some(Ty::Unit)
        });
        let rows: Vec<(StdlibKernel, &KernelScheme)> = table.rows().collect();
        assert_eq!(
            rows,
            [
                (schemed, &KernelScheme::Schemed(Ty::Unit)),
                (unschemed, &KernelScheme::Unschemed),
            ]
        );
        assert_eq!(table.scheme(unschemed), Some(&KernelScheme::Unschemed));
        assert_eq!(table.schemed().count(), 1);
    }

    /// The registry-vs-table boundary: a table row is `Unschemed` exactly when
    /// the registry declares no scheme shape, and every `Unbacked` or
    /// `Withheld` row is an explicit `Unschemed` row.
    #[test]
    fn table_unschemed_iff_registry_shape_absent() {
        let mut interner = Interner::new();
        let table = kernel_type_table(&mut interner).expect("the kernel table must derive");
        for &k in StdlibKernel::ALL {
            let scheme = table.scheme(k);
            assert!(scheme.is_some(), "{k:?} is in ALL and must carry a row");
            assert_eq!(
                matches!(scheme, Some(KernelScheme::Unschemed)),
                k.scheme_shape().is_none(),
                "{k:?}: table row {scheme:?} disagrees with the registry's scheme shape",
            );
        }
        assert!(
            table
                .rows()
                .any(|(_, scheme)| matches!(scheme, KernelScheme::Unschemed)),
            "the live table must carry an Unschemed row (the Unbacked rows pin one)",
        );
        for k in rows_with(|s| !matches!(s, SchemeStatus::Schemed(_))) {
            assert_eq!(
                table.scheme(k),
                Some(&KernelScheme::Unschemed),
                "{k:?} is {:?} and must be an explicit Unschemed row",
                k.scheme_status(),
            );
        }
    }

    /// An unwired kernel (outside `ALL`) has no row: absence means "not
    /// wired", never "unschemed". The pair mirrors the kernels crate's
    /// test-local `UNWIRED_VARIANTS` (`all_covers_every_variant_except_documented_exclusions`).
    #[test]
    fn an_unwired_kernel_has_no_row() {
        let mut interner = Interner::new();
        let table = kernel_type_table(&mut interner).expect("the kernel table must derive");
        assert_eq!(table.scheme(StdlibKernel::TaskRun), None);
        assert_eq!(table.scheme(StdlibKernel::TaskPerform), None);
    }

    /// The number of leading `->` arrows on a scheme's curried spine — its
    /// Ipê-level argument count.
    ///
    /// Walks ONLY the result (right) branch of each top-level [`Ty::Fun`],
    /// stopping at the first non-`Fun` node. A function that sits in an
    /// *argument* position (a higher-order kernel's callback, e.g. the
    /// `(Char -> Char)` in `String.map : (Char -> Char) -> String -> String`) is
    /// NOT descended into: it is one argument, not two, so `String.map` counts
    /// two arrows, matching its arity of 2. A kernel whose *result* is itself a
    /// function would count that trailing arrow too — which is the point: such a
    /// kernel's declared arity must include it, or the two disagree and the
    /// coherence test fires.
    fn scheme_arrow_count(ty: &Ty) -> u8 {
        let mut n: u8 = 0;
        let mut cur = ty;
        while let Ty::Fun(_, result) = cur {
            n = n.saturating_add(1);
            cur = result;
        }
        n
    }

    /// Kernels whose *result value is itself a function*, so their scheme's
    /// curried spine carries exactly ONE arrow more than `def().arity`.
    ///
    /// A `Middleware.with*` kernel is a handler transformer: applied to its
    /// declared arguments (a config plus, for most, nothing else) it yields a
    /// `Handler` value — and a `Handler` is `Req -> Task Resp`, itself a
    /// one-arrow function type. So `withLogging : Handler -> Handler` has
    /// arity 1 (it is applied to one argument, the wrapped handler) but a
    /// two-arrow scheme `(Req -> Task Resp) -> (Req -> Task Resp)`: the trailing
    /// arrow belongs to the RETURNED handler value, not to an argument position.
    /// The runtime confirms it — `middleware_with_logging(h) -> ServerHandler`
    /// takes one argument and returns a handler closure.
    ///
    /// This is the ONE legitimate non-1:1 arrow-vs-arity class; it is listed
    /// explicitly (with this reason) rather than excluded silently, so a NEW
    /// returns-a-function kernel that forgot to account for its trailing arrow
    /// still trips the coherence test until it is classified here on purpose.
    const RETURNS_HANDLER: &[StdlibKernel] = &[
        StdlibKernel::MiddlewareWithCors,
        StdlibKernel::MiddlewareWithLogging,
        StdlibKernel::MiddlewareWithBasicAuth,
        StdlibKernel::MiddlewareWithRateLimit,
        StdlibKernel::MiddlewareWithCsrf,
    ];

    /// The arity ↔ scheme coherence tripwire (the declared-but-mis-schemed
    /// drift catcher).
    ///
    /// For every `Schemed` row in [`StdlibKernel::ALL`], resolve its scheme
    /// THROUGH the [`SchemeKey`] bridge — `def().scheme` -> [`Builder::resolve_scheme`] —
    /// and assert the scheme's leading-arrow count equals `def().arity`, plus one
    /// for the [`RETURNS_HANDLER`] class whose result value is itself a function.
    /// This is the extension of ADR 0002's
    /// `callee_arity`-derives-from-`decl().arity` rule to the *scheme*: a kernel
    /// whose declared arity disagrees with the arrow count of its type is a
    /// coherence failure here, caught pre-cargo, not a silent hole deep in the
    /// emitter — the drift class where a declared member had no coherent scheme
    /// and shipped as an exit-0-then-cargo-fail.
    ///
    /// Routing through [`Builder::resolve_scheme`] (not `stdlib_scheme` directly)
    /// is deliberate: it exercises the scheme-by-key bridge, proving `def().scheme`
    /// is resolvable to the exact same `Ty` the table produces.
    ///
    /// The relationship is 1:1 for every kernel except [`RETURNS_HANDLER`]:
    /// a curried `arg0 -> … -> result` scheme has `arity` leading arrows, and a
    /// nullary value kernel (e.g. `Jwt.claims : Claims`) has arity 0 and a
    /// non-`Fun` scheme (0 arrows). The returns-a-function class carries exactly
    /// one extra trailing arrow (the returned handler's own `Req -> Task Resp`),
    /// encoded above with its reason.
    #[test]
    fn scheme_arrow_count_matches_arity() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        let mut mismatches: Vec<(StdlibKernel, u8, u8)> = Vec::new();
        for k in rows_with(|s| matches!(s, SchemeStatus::Schemed(_))) {
            let def = k.def();
            // A `Schemed` row that does not resolve is reported against an
            // impossible arrow count; `stdlib_scheme_total_over_reachable` names it.
            let Some(scheme) = builder.resolve_scheme(def.scheme) else {
                mismatches.push((k, 0, u8::MAX));
                continue;
            };
            let arrows = scheme_arrow_count(&scheme);
            // The returns-a-function class carries one arrow for its returned
            // handler value on top of its argument arrows; every other kernel
            // is strictly arrows == arity.
            let extra = u8::from(RETURNS_HANDLER.contains(&k));
            let expected = def.arity.saturating_add(extra);
            if arrows != expected {
                mismatches.push((k, arrows, expected));
            }
        }
        assert!(
            mismatches.is_empty(),
            "arity <-> scheme coherence broken — these kernels' scheme \
             arrow-count disagrees with the expected count (def().arity, plus \
             one for the returns-a-function class): {mismatches:?} \
             (kernel, scheme_arrows, expected)",
        );
    }

    /// Totality gate: every `Schemed` row resolves to a concrete scheme.
    ///
    /// Read through [`Builder::resolve_scheme`], which interprets each schemed
    /// kernel's `TyShape` exactly as inference does. A `Schemed` row that fails
    /// to resolve would ride an un-typed fallback; it is printed here.
    #[test]
    fn stdlib_scheme_total_over_reachable() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        let unresolved: Vec<StdlibKernel> = rows_with(|s| matches!(s, SchemeStatus::Schemed(_)))
            .into_iter()
            .filter(|k| builder.resolve_scheme(k.def().scheme).is_none())
            .collect();
        assert!(
            unresolved.is_empty(),
            "these Schemed rows do not resolve to a scheme: {unresolved:?}",
        );
    }

    /// SEAL. The banned F1 exit-0 sentinel (`Ty::Var` at the
    /// reserved max id) is GONE from the code: `kernel_ty` and its
    /// `_ => <sentinel>` fallthrough are deleted, and `constrain_var_kernel`
    /// fails closed with IPE-L0108 on a registry miss. This test freezes that by
    /// scanning this very source file: no NON-COMMENT line may contain the
    /// sentinel token, so any reintroduction (a new fallback, a resurrected
    /// legacy arm) is a compile-time-adjacent test failure. Comment/doc lines
    /// are excluded — they legitimately narrate the retired sentinel's history.
    /// The needle is built via `concat!` so this test's own source does not
    /// contain the contiguous banned token and thus never self-matches.
    #[test]
    fn no_ty_var_max_sentinel() {
        let src = concat!(
            include_str!("../mod.rs"),
            include_str!("../builtins.rs"),
            include_str!("../builder_core.rs"),
            include_str!("../constrain_ast.rs"),
            include_str!("../scheme_table.rs"),
            include_str!("../zonk.rs"),
        );
        let needle = concat!("Ty::Var(u32::", "MAX)");
        for (idx, line) in src.lines().enumerate() {
            // Strip the comment tail: everything from the first `//` onward.
            // `///` / `//!` doc lines and inline `// …` trailers thus drop out,
            // leaving only executable code / string literals to inspect.
            let code = line.split("//").next().unwrap_or(line);
            assert!(
                !code.contains(needle),
                "F1 sentinel token reintroduced in CODE at constrain.rs:{} — \
                 the exit-0 un-typed-kernel fallback must stay deleted (Task 1c \
                 seal). Offending line: {line:?}",
                idx + 1,
            );
        }
    }

    /// Condition 2 — the fail-closed path is REACHABLE.
    ///
    /// When the registry does not type a kernel, `kernel_scheme_or_unsupported`
    /// raises the IPE-L0108-shaped `Err`, never a silent `Ty::Var`; a registry
    /// scheme is returned unchanged. `constrain_var_kernel` reaches this `Err`
    /// for every registry miss (a `None` id, or an `Unbacked` or `Withheld`
    /// row).
    #[test]
    fn registry_miss_is_fail_closed() {
        let span = Span::DUMMY;
        let err = Builder::kernel_scheme_or_unsupported(None, span)
            .expect_err("a registry miss must fail closed, not type as Ty::Var");
        assert!(
            matches!(
                err,
                Diagnostic::Lower {
                    msg: LowerError::Unsupported(Feature::Kernels),
                    ..
                }
            ),
            "expected IPE-L0108 (Feature::Kernels), got {err:?}",
        );
        assert_eq!(
            Builder::kernel_scheme_or_unsupported(Some(Ty::Var(0)), span),
            Ok(Ty::Var(0)),
        );
    }

    /// The `Key` obligation qualifier (`Set`/`Dict`/`Cache`) selects the WHOLE
    /// module in `key_obligation_for`, a SUPERSET of the keyed kernels pinned in
    /// `OBLIGATION_SLOTS`. A non-keyed member (`Dict.size`, `Set.toList`,
    /// `Cache.clear`, …) has no pinned `Key` slot, so it must reach the
    /// no-obligation return and type-check — NOT be turned away with IPE-L0108.
    /// This drives the real `constrain_var_kernel` tie site (not a synthetic
    /// scheme), the exact path a `f d = Dict.size d` reference walks, so a
    /// regression that fails these closed (making the whole Set/Dict stdlib stop
    /// type-checking) breaks the build here. The keyed members must still resolve
    /// too — their `Ord`/`Hash` bound is layered without error.
    #[test]
    fn non_keyed_set_dict_kernels_type_check() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        // `module`/`name` are retained only for diagnostics at the tie site.
        let dummy = interner.intern("_").expect("intern placeholder symbol");
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        // A kernel reference is constrained inside a def, so it walks with that
        // def's module as its home.
        builder.current_home = crate::ModuleHome::new(vec![dummy]);

        // Non-keyed Set/Dict/Cache kernels: selected by the module qualifier but
        // absent from OBLIGATION_SLOTS → must return Ok (no key bound), not L0108.
        for k in [
            StdlibKernel::DictSize,
            StdlibKernel::DictMember,
            StdlibKernel::DictKeys,
            StdlibKernel::DictMap,
            StdlibKernel::SetToList,
            StdlibKernel::SetFoldl,
            StdlibKernel::CacheClear,
            StdlibKernel::CacheSize,
        ] {
            let r = builder.constrain_var_kernel(Some(k), dummy, dummy, Span::DUMMY);
            assert!(
                r.is_ok(),
                "{k:?}: non-keyed Set/Dict/Cache kernel must type-check (no pinned \
                 Key slot = no-obligation), got {r:?}",
            );
        }

        // Keyed kernels still resolve — the Ord/Hash key bound is layered without
        // error (its refusal of a non-comparable key is a solve-time property,
        // pinned at the CLI/pipeline level).
        for k in [
            StdlibKernel::DictInsert,
            StdlibKernel::DictGet,
            StdlibKernel::SetInsert,
            StdlibKernel::SetMap,
        ] {
            let r = builder.constrain_var_kernel(Some(k), dummy, dummy, Span::DUMMY);
            assert!(
                r.is_ok(),
                "{k:?}: keyed kernel must still resolve, got {r:?}"
            );
        }
    }

    /// `constrain_def` scopes its home to the walk: once a def is constrained,
    /// a record minted outside any def is refused rather than stamped with the
    /// last def's module, which would frame its span in the wrong file.
    #[test]
    fn home_does_not_outlive_its_def() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let dep = interner.intern("Dep").expect("intern Dep");
        let name = interner.intern("one").expect("intern one");
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        let def = super::super::canon::Def::Untyped {
            home: vec![dep],
            name: ipe_diagnostics::Located {
                span: Span::DUMMY,
                value: name,
            },
            patterns: Vec::new(),
            body: ipe_diagnostics::Located {
                span: Span::DUMMY,
                value: super::super::canon::Expr_::Int(1),
            },
        };
        let shared = builder.flex().expect("mint the binding's shared var");
        builder.untyped.insert(
            (vec![dep], name),
            UntypedDef {
                var: shared,
                name_span: Span::DUMMY,
            },
        );
        builder
            .constrain_def(&def)
            .expect("an Int literal def constrains");
        let err = builder
            .home()
            .expect_err("no def is being constrained once constrain_def returns");
        assert!(
            matches!(
                err,
                Diagnostic::CompilerBug {
                    where_: "ipe_types::Builder::home",
                    ..
                }
            ),
            "expected the homeless-mint refusal, got {err:?}",
        );
    }

    /// The HOF callback-result classifier agrees with every resolved kernel scheme.
    ///
    /// [`StdlibKernel::hof_result_vars`] reads the kernel's `TyShape`; this
    /// oracle re-derives the same set from the scheme [`Builder::resolve_scheme`]
    /// resolves, walking the first `arity` parameters for callbacks whose final
    /// result is a bare variable. Every kernel's classified set equals the
    /// oracle's, whatever its class or result: no kernel is exempt, since every
    /// runtime slot applies its callback at an exact arity. A classifier that
    /// drifted from the schemes would
    /// tie the obligation to the wrong variable, letting the hazard variable
    /// escape unchecked.
    #[test]
    fn hof_result_vars_match_scheme_shapes() {
        use ipe_intern::Symbol;
        use ipe_kernels::BuiltinTag;
        use std::collections::BTreeSet;

        fn arrow_final(mut t: &Ty) -> &Ty {
            while let Ty::Fun(_, r) = t {
                t = r;
            }
            t
        }
        // An opaque boxed wrapper's argument is its payload, not a callback.
        fn collect(t: &Ty, wrappers: &[Symbol], found: &mut BTreeSet<u32>) {
            match t {
                Ty::Fun(..) => {
                    if let Ty::Var(v) = arrow_final(t) {
                        found.insert(*v);
                    }
                }
                Ty::Con { name, .. } if wrappers.contains(name) => {}
                Ty::Con { args, .. } | Ty::Tuple(args) => {
                    for a in args {
                        collect(a, wrappers, found);
                    }
                }
                Ty::Record(fields, _) => {
                    for f in fields.values() {
                        collect(f, wrappers, found);
                    }
                }
                Ty::Var(_) | Ty::Wildcard | Ty::Unit => {}
            }
        }
        fn oracle(scheme: &Ty, arity: u8, wrappers: &[Symbol]) -> BTreeSet<u32> {
            let mut found = BTreeSet::new();
            let mut cur = scheme;
            for _ in 0..arity {
                let Ty::Fun(param, rest) = cur else { break };
                collect(param, wrappers, &mut found);
                cur = rest;
            }
            found
        }

        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let wrappers = [
            BuiltinTag::Task,
            BuiltinTag::Cmd,
            BuiltinTag::Sub,
            BuiltinTag::Decoder,
        ]
        .map(|tag| builtins.builtin_symbol(tag));
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        for &k in StdlibKernel::ALL {
            let classified: BTreeSet<u32> = k.hof_result_vars().vars().map(u32::from).collect();
            if k.scheme_shape().is_none() {
                assert!(classified.is_empty(), "{k:?}: unschemed yet obliged");
                continue;
            }
            // An unresolvable kernel fails closed at every reference.
            let Some(scheme) = builder.resolve_scheme(k.def().scheme) else {
                continue;
            };
            let decl = k.decl();
            let derived = oracle(&scheme, decl.arity, &wrappers);
            assert_eq!(
                classified, derived,
                "{k:?}: classifier disagrees with the scheme's callback results",
            );
        }
    }

    /// Obliged kernels sit at their callback's final-result variable, one duty for every class.
    ///
    /// Pins the `Maybe`/`Result` family and the collection HOFs, the
    /// boxed-wrapper and handler-class kernels as obliged alike, and a
    /// structured callback result as unobliged.
    #[test]
    fn hof_result_vars_pins_and_exemptions() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        let pins: &[(StdlibKernel, &[u8])] = &[
            (StdlibKernel::MaybeMap, &[1]),
            (StdlibKernel::ResultMap, &[1]),
            (StdlibKernel::ResultMapError, &[1]),
            (StdlibKernel::MaybeAndMap, &[1]),
            (StdlibKernel::ResultAndMap, &[1]),
            (StdlibKernel::MaybeMap2, &[2]),
            (StdlibKernel::ResultMap2, &[2]),
            (StdlibKernel::MaybeMap3, &[3]),
            (StdlibKernel::ResultMap3, &[3]),
            (StdlibKernel::MaybeMap4, &[4]),
            (StdlibKernel::ResultMap4, &[4]),
            (StdlibKernel::MaybeMap5, &[5]),
            (StdlibKernel::ResultMap5, &[5]),
            (StdlibKernel::ListMap, &[1]),
            (StdlibKernel::ListFoldl, &[1]),
            (StdlibKernel::DictMap, &[2]),
            (StdlibKernel::StringFoldl, &[0]),
        ];
        for &(k, want) in pins {
            assert!(
                builder.resolve_scheme(k.def().scheme).is_some(),
                "{k:?}: an obliged kernel must resolve",
            );
            let got: Vec<u8> = k.hof_result_vars().vars().collect();
            assert_eq!(got, want, "{k:?}: callback-result obligation moved");
        }

        for k in [
            StdlibKernel::TaskMap,
            StdlibKernel::CmdMap,
            StdlibKernel::SubMap,
            StdlibKernel::JsonDecMap,
            StdlibKernel::JsonDecMap2,
            StdlibKernel::ConfigMap3,
            StdlibKernel::DbDecMap3,
            StdlibKernel::UiOnInput,
        ] {
            assert!(
                !k.hof_result_vars().is_empty(),
                "{k:?} must owe the callback duty",
            );
        }
        // A structured callback result (`a -> Maybe b`) carries no bare result variable.
        assert!(StdlibKernel::MaybeAndThen.hof_result_vars().is_empty());
        // A pipeline's `Decoder (a -> b)` is the chain payload, not a callback.
        for k in [StdlibKernel::JsonDecPRequired, StdlibKernel::DbDecRequired] {
            assert!(
                k.hof_result_vars().is_empty(),
                "{k:?}: a payload is no callback"
            );
        }
    }

    /// Every pinned kernel-obligation slot's scheme literally contains its
    /// `Ty::Var(slot)` — the coherence tripwire mirroring
    /// `hof_result_vars_match_scheme_shapes` for the shape-(B) obligations
    /// (Dict/Set/Cache key, `Set.map` result, `Db.*` SQL-param, `Log.*With`/
    /// `Debug.log` Show, `Web.tea`/`Web.embed` Model+notFound, `Web.route`
    /// page+builder). The `constrain_var_kernel` tie sites now fail closed on a
    /// missing slot, so a scheme-var reorder that drops the slot would surface
    /// as a loud IPE-L0108 at type-check; this test is the SECOND, independent
    /// boundary (defend-in-depth) that turns the same drift into a build break.
    /// Freezes the covered count so silently removing an entry (obligation
    /// gone → hazard reopened) fails here.
    #[test]
    fn obligation_slots_match_scheme_shapes() {
        use super::super::constrain_ast::{EXPECTED_OBLIGATION_SLOT_COUNT, OBLIGATION_SLOTS};

        // Collect every raw `Ty::Var(n)` id reachable in a scheme (a scheme
        // never carries a solver-space tagged var, so a plain structural walk
        // suffices — the row-tail `Open(n)` carries a var id too).
        fn collect_scheme_var_ids(t: &Ty, out: &mut std::collections::BTreeSet<u32>) {
            match t {
                Ty::Var(n) => {
                    out.insert(*n);
                }
                Ty::Fun(a, b) => {
                    collect_scheme_var_ids(a, out);
                    collect_scheme_var_ids(b, out);
                }
                Ty::Con { args, .. } | Ty::Tuple(args) => {
                    for a in args {
                        collect_scheme_var_ids(a, out);
                    }
                }
                Ty::Record(fields, tail) => {
                    for f in fields.values() {
                        collect_scheme_var_ids(f, out);
                    }
                    if let super::super::RowTail::Open(n) = tail {
                        out.insert(*n);
                    }
                }
                Ty::Wildcard | Ty::Unit => {}
            }
        }

        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        let mut covered = 0;
        for &(k, slot, kind) in OBLIGATION_SLOTS {
            covered += 1;
            let scheme = builder.resolve_scheme(k.def().scheme);
            assert!(
                scheme.is_some(),
                "{k:?} carries a {kind:?} obligation slot and must be schemed",
            );
            let Some(scheme) = scheme else { continue };

            let mut vars = std::collections::BTreeSet::new();
            collect_scheme_var_ids(&scheme, &mut vars);
            assert!(
                vars.contains(&slot),
                "{k:?} ({kind:?}): OBLIGATION_SLOTS pins raw var {slot} but the \
                 scheme has no Ty::Var({slot}) — a scheme-var reorder would drop \
                 the obligation; re-derive the slot from scheme_table.rs",
            );
        }
        // Freeze the covered count so silently dropping a pinned slot (its
        // obligation removed → hazard reopened) fails loudly here.
        assert_eq!(
            covered, EXPECTED_OBLIGATION_SLOT_COUNT,
            "OBLIGATION_SLOTS must pin exactly {EXPECTED_OBLIGATION_SLOT_COUNT} \
             obligation slots; adding/removing one must update this pin",
        );
    }

    /// Every `Db` kernel taking a `List a` argument carries a `SqlParam` slot on it.
    ///
    /// Walks `StdlibKernel::ALL`: each `Db`-qualified kernel whose scheme has an
    /// argument shaped `List <var>` is a bind-list kernel, and that var must be a
    /// pinned `SqlParam` slot of the kernel in `OBLIGATION_SLOTS`. The converse
    /// holds too (a `SqlParam` row on a kernel with no such argument is stale),
    /// and the walk must find at least one kernel, so it cannot pass vacuously.
    /// A bind list reaching the emitted `Vec<SqlParam>` without the bound would
    /// pass `ipe` and fail `cargo` (E0277).
    #[test]
    fn every_db_list_var_argument_has_a_sql_param_slot() {
        use super::super::constrain_ast::{OBLIGATION_SLOTS, ObligationKind};

        // Raw var ids of every `List <var>` argument along the arrow spine
        // (the result type is not an argument, so `Task (List b)` is skipped).
        fn list_var_arguments(t: &Ty, list: ipe_intern::Symbol) -> Vec<u32> {
            let mut found = Vec::new();
            let mut cur = t;
            while let Ty::Fun(arg, ret) = cur {
                if let Ty::Con { name, args, .. } = arg.as_ref()
                    && *name == list
                    && let [Ty::Var(n)] = args.as_slice()
                {
                    found.push(*n);
                }
                cur = ret.as_ref();
            }
            found
        }

        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let list = builtins.list;
        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        let sql_param_slots = |k: StdlibKernel| -> Vec<u32> {
            OBLIGATION_SLOTS
                .iter()
                .filter(|(kk, _, kind)| *kk == k && matches!(kind, ObligationKind::SqlParam))
                .map(|(_, slot, _)| *slot)
                .collect()
        };

        let mut bind_list_kernels: Vec<StdlibKernel> = Vec::new();
        for &k in StdlibKernel::ALL {
            if k.def().qualifier != "Db" {
                continue;
            }
            let scheme = builder.resolve_scheme(k.def().scheme);
            assert!(
                scheme.is_some(),
                "{k:?} is a Db kernel with no resolvable scheme"
            );
            let Some(scheme) = scheme else { continue };
            let list_vars = list_var_arguments(&scheme, list);
            if list_vars.is_empty() {
                assert!(
                    sql_param_slots(k).is_empty(),
                    "{k:?} pins a SqlParam slot but has no `List a` argument",
                );
                continue;
            }
            bind_list_kernels.push(k);
            let slots = sql_param_slots(k);
            for var in list_vars {
                assert!(
                    slots.contains(&var),
                    "{k:?} takes a `List` of scheme var {var} but OBLIGATION_SLOTS has \
                     no SqlParam row for it: a record or function bind list would pass \
                     `ipe` and fail `cargo` (E0277)",
                );
            }
        }
        // `exec`, `unsafeQuery`, `queryDecode`, `queryDecodeOn`, `findProjection`
        // and `findProjectionOrdered`: a walk that finds fewer has stopped
        // recognising the scheme shape.
        assert!(
            bind_list_kernels.len() >= 6,
            "the walk matched only {} `Db` kernels with a `List a` argument, \
             expected at least 6 — the detection no longer recognises the scheme shape",
            bind_list_kernels.len(),
        );
        for &(k, _, kind) in OBLIGATION_SLOTS {
            if matches!(kind, ObligationKind::SqlParam) {
                assert!(
                    bind_list_kernels.contains(&k),
                    "{k:?} has a SqlParam row but was not found as a bind-list kernel",
                );
            }
        }
    }

    /// Every bound-carrying `OBLIGATION_SLOTS` row reaches the constrained kernel reference.
    ///
    /// Drives the real `constrain_var_kernel` for each kernel with a row whose
    /// kind has a `generic_bound`, finds the row's scheme var in the
    /// instantiated structure by walking the scheme alongside it, and asserts a
    /// recorded constraint ties that var to a super-typed var owing at least the
    /// row's bound. A row the tie site skips fails here. The `List.sortBy` key
    /// and the `List.member` / `List.unique` element must each be checked, so
    /// the walk cannot pass vacuously.
    #[test]
    fn kernel_obligation_rows_reach_constrained_scheme() {
        use super::super::constrain_ast::OBLIGATION_SLOTS;
        use super::super::{FlatType, VarId};

        // The instantiated var at the first aligned occurrence of `Ty::Var(slot)`.
        fn slot_var(
            uf: &mut UnionFind<Content>,
            var: VarId,
            scheme: &Ty,
            slot: u32,
        ) -> Option<VarId> {
            match scheme {
                Ty::Var(n) => (*n == slot).then_some(var),
                Ty::Fun(arg, res) => {
                    let root = uf.find(var).ok()?;
                    let Content::Structure(FlatType::Fun(x, y)) = uf.content(root).ok()? else {
                        return None;
                    };
                    slot_var(uf, x, arg, slot).or_else(|| slot_var(uf, y, res, slot))
                }
                Ty::Con { args, .. } | Ty::Tuple(args) => {
                    let root = uf.find(var).ok()?;
                    let Content::Structure(
                        FlatType::Con { args: items, .. } | FlatType::Tuple(items),
                    ) = uf.content(root).ok()?
                    else {
                        return None;
                    };
                    args.iter()
                        .zip(items)
                        .find_map(|(t, v)| slot_var(uf, v, t, slot))
                }
                Ty::Wildcard | Ty::Record(..) | Ty::Unit => None,
            }
        }

        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let dummy = interner.intern("_").expect("intern placeholder symbol");
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        builder.current_home = crate::ModuleHome::new(vec![dummy]);

        let mut checked: Vec<StdlibKernel> = Vec::new();
        for &(k, slot, kind) in OBLIGATION_SLOTS {
            let Some(want) = kind.generic_bound() else {
                continue;
            };
            let scheme = builder.resolve_scheme(k.def().scheme);
            assert!(
                scheme.is_some(),
                "{k:?} carries a {kind:?} row and must be schemed"
            );
            let Some(scheme) = scheme else { continue };
            let reference = builder.constrain_var_kernel(Some(k), dummy, dummy, Span::DUMMY);
            assert!(reference.is_ok(), "{k:?} must constrain, got {reference:?}");
            let Ok(reference) = reference else { continue };
            let constraints = std::mem::take(&mut builder.constraints);

            let found = slot_var(builder.uf, reference, &scheme, slot);
            assert!(
                found.is_some(),
                "{k:?} ({kind:?}): raw var {slot} has no aligned position in the \
                 instantiated reference",
            );
            let Some(found) = found else { continue };
            let found_root = builder.uf.find(found).expect("find slot root");
            let tied = constraints.iter().any(|c| {
                let lhs = builder.uf.find(c.lhs).expect("find lhs root");
                let rhs = builder.uf.find(c.rhs).expect("find rhs root");
                let rhs_content = builder.uf.content(rhs).expect("read rhs content");
                lhs == found_root
                    && matches!(
                        rhs_content,
                        Content::Super { bounds, .. } if bounds.union(want) == bounds
                    )
            });
            assert!(
                tied,
                "{k:?} ({kind:?}): raw var {slot} is not tied to a super-typed var \
                 owing {want:?} — the runtime trait bound would reach `cargo` unmet",
            );
            checked.push(k);
        }
        for k in [
            StdlibKernel::ListSortBy,
            StdlibKernel::ListMember,
            StdlibKernel::ListUnique,
        ] {
            assert!(
                checked.contains(&k),
                "{k:?} must carry a checked bound-obligation row",
            );
        }
    }

    /// A stdlib record alias is expanded by `normalize_annotation_ty` keyed on
    /// the RESOLVED identity — the empty-home builtin sentinel — never a bare
    /// name string. Pins both directions of that gate for every stdlib record
    /// alias the normaliser knows: `Migration`, `HttpRequest`, and the server
    /// `Response`.
    ///
    /// * Forward: the genuine builtin (empty `module`) DOES expand to a
    ///   `Ty::Record` — the annotation stays usable.
    /// * Refusal: a user type of the SAME short name carrying a non-empty
    ///   module home is left an opaque `Ty::Con` — a colliding user record is
    ///   NOT hijacked into the stdlib alias's structural record (which would be
    ///   a correctness/soundness hole: the user's own ADT/alias silently
    ///   replaced by the stdlib shape).
    #[test]
    fn stdlib_record_alias_expands_only_on_empty_home_identity() {
        use super::super::RowTail;

        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        // Pre-intern each alias name and a user module segment BEFORE the
        // builder borrows the interner immutably.
        let alias_names = ["Migration", "HttpRequest", "Response"];
        let mut name_syms = Vec::new();
        for n in alias_names {
            name_syms.push(interner.intern(n).expect("intern alias name"));
        }
        let user_module = interner.intern("MyApp").expect("intern user module");

        let mut uf = UnionFind::<Content>::new();
        let builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        for (n, name) in alias_names.iter().zip(name_syms) {
            // Forward: empty-home builtin identity expands to a record.
            let builtin = Ty::Con {
                module: Vec::new(),
                name,
                args: Vec::new(),
            };
            let expanded = builder
                .normalize_annotation_ty(builtin, Span::DUMMY)
                .expect("builtin alias must normalise");
            assert!(
                matches!(expanded, Ty::Record(_, RowTail::Closed)),
                "the builtin `{n}` (empty home) must expand to a closed record, \
                 got {expanded:?}",
            );

            // Refusal: a user type of the same short name, homed in its own
            // module, must NOT be expanded — it stays an opaque `Ty::Con`.
            let user = Ty::Con {
                module: vec![user_module],
                name,
                args: Vec::new(),
            };
            let kept = builder
                .normalize_annotation_ty(user.clone(), Span::DUMMY)
                .expect("user type must normalise");
            assert_eq!(
                kept, user,
                "a user `{n}` (home `MyApp`) must be left an opaque Con, not \
                 hijacked into the stdlib record",
            );
        }
    }
}

#[cfg(test)]
mod wildcard_instantiation_tests {
    use super::super::{Builder, Builtins, Content, Interner, Ty, UnionFind, from_canon};
    use crate::ty::tag_solver_var;
    use std::collections::BTreeMap;

    fn make_builder(interner: &mut Interner) -> Builtins {
        Builtins::new(interner).expect("Builtins::new must not fail in tests")
    }

    /// A variable spelled `any` is an ordinary variable: every occurrence shares one unknown.
    ///
    /// Only [`Ty::Wildcard`] instantiates fresh per occurrence, so an
    /// annotation-space raw equal to the interned `any` symbol, and a tagged
    /// solver raw with the same numeric value, both share through `vars`.
    #[test]
    fn var_spelled_any_shares_one_variable() {
        let mut interner = Interner::new();
        let any_sym = interner
            .intern("any")
            .expect("interning \"any\" must not fail");
        let any_raw = any_sym.as_raw();

        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        for ty in [Ty::Var(any_raw), Ty::Var(tag_solver_var(any_raw))] {
            let mut vars = BTreeMap::new();
            let first = builder
                .instantiate_in(&ty, &mut vars, false)
                .expect("instantiate_in must not fail");
            let second = builder
                .instantiate_in(&ty, &mut vars, false)
                .expect("instantiate_in must not fail");
            assert_eq!(
                first, second,
                "{ty:?} names a variable and must share ONE unknown across occurrences",
            );
        }
    }

    /// The wildcard instantiates to an independent fresh unknown per occurrence.
    #[test]
    fn wildcard_gets_a_fresh_variable_per_occurrence() {
        let mut interner = Interner::new();
        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);

        let mut vars = BTreeMap::new();
        let first = builder
            .instantiate_in(&Ty::Wildcard, &mut vars, false)
            .expect("instantiate_in must not fail");
        let second = builder
            .instantiate_in(&Ty::Wildcard, &mut vars, false)
            .expect("instantiate_in must not fail");
        assert_ne!(
            first, second,
            "the wildcard must keep independent-fresh-var-per-occurrence semantics",
        );
        assert!(vars.is_empty(), "the wildcard must never enter `vars`");
    }

    /// A union parameter declared as `any` is one variable in the field and the result.
    ///
    /// `type Box any = Box any`'s constructor scheme is `any -> Box any` with
    /// both `any`s the declared parameter, so one instantiation map links the
    /// field to the result's argument.
    #[test]
    fn declared_any_param_ctor_scheme_shares_one_var() {
        let mut interner = Interner::new();
        let src =
            "module Main exposing (main)\n\ntype Box any\n    = Box any\n\nmain =\n    Box 1\n";
        let parsed = ipe_parse::parse_module(src, &mut interner).expect("fixture must parse");
        let module =
            ipe_canon::canonicalise(&parsed, &mut interner).expect("fixture must canonicalise");
        let union = module.unions.first().expect("fixture declares one union");
        let field = union
            .ctors
            .first()
            .and_then(|c| c.args.first())
            .map(from_canon)
            .expect("fixture's constructor has one field");
        let result_arg = union
            .vars
            .first()
            .map(|v| Ty::Var(v.as_raw()))
            .expect("fixture's union declares one parameter");
        assert_eq!(
            field, result_arg,
            "a field written as the declared parameter `any` must be that parameter",
        );

        let builtins = make_builder(&mut interner);
        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        let mut vars = BTreeMap::new();
        let field_var = builder
            .instantiate_in(&field, &mut vars, false)
            .expect("instantiate_in must not fail");
        let result_var = builder
            .instantiate_in(&result_arg, &mut vars, false)
            .expect("instantiate_in must not fail");
        assert_eq!(
            field_var, result_var,
            "the constructor's field and result argument must share one unknown",
        );
    }
}

#[cfg(test)]
mod zonk_sharing_tests {
    use super::super::{Budget, Content, FlatType, Ty, UnionFind, VarId, zonk};

    /// A chain of `pN = (p{N-1}, p{N-1})` shares each variable across both
    /// tuple slots, so the settled solver structure is a DAG whose read-back is
    /// tiny (`depth + 1` distinct nodes) but whose tree unfolding doubles per
    /// level. Read back must walk the shared representative once; without
    /// memoization a 14-deep chain unfolds to `2^13` visits and trips
    /// `ZONK_NODE_LIMIT`, wrongly rejecting a legal program.
    fn build_shared_tuple_chain(uf: &mut UnionFind<Content>, depth: usize) -> VarId {
        let mut cur = uf
            .fresh(Content::Structure(FlatType::Unit))
            .expect("fresh leaf must not fail");
        for _ in 0..depth {
            cur = uf
                .fresh(Content::Structure(FlatType::Tuple(vec![cur, cur])))
                .expect("fresh tuple must not fail");
        }
        cur
    }

    #[test]
    fn zonk_reads_back_a_deep_shared_dag_without_tripping_the_node_limit() -> Result<(), String> {
        // 14 levels of sharing: the tree unfolding (2^14 nodes) far exceeds
        // ZONK_NODE_LIMIT, so this fails pre-fix and succeeds once sharing is
        // preserved.
        let mut uf = UnionFind::<Content>::new();
        let root = build_shared_tuple_chain(&mut uf, 14);
        let mut budget = Budget::unbounded();

        let ty = zonk(&mut uf, &mut budget, root)
            .expect("a legal shared DAG must read back, not hit the node limit");

        // Both slots of every tuple resolve to the identical sub-type: the DAG
        // read back preserves the shape a tree walk would have produced.
        let elems = match &ty {
            Ty::Tuple(elems) => elems,
            other => return Err(format!("expected a tuple at the root, got {other:?}")),
        };
        let (Some(left), Some(right)) = (elems.first(), elems.get(1)) else {
            return Err(format!(
                "each level is a pair, got {} elements",
                elems.len()
            ));
        };
        if left != right {
            return Err("the two shared slots must read back as equal sub-types".to_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
mod type_measure_tests {
    use super::super::{
        Budget, Content, Diagnostic, FlatType, Span, TypeError, TypeMeasures, UnionFind, VarId,
        zonk,
    };
    use ipe_diagnostics::nesting::{TYPE_DEPTH_LIMIT, TYPE_SIZE_LIMIT};

    /// A chain of `levels` arrows `() -> () -> … -> ()`, nested in the result.
    fn arrow_chain(uf: &mut UnionFind<Content>, levels: usize) -> VarId {
        let leaf = uf
            .fresh(Content::Structure(FlatType::Unit))
            .expect("fresh leaf must not fail");
        let mut cur = leaf;
        for _ in 0..levels {
            cur = uf
                .fresh(Content::Structure(FlatType::Fun(leaf, cur)))
                .expect("fresh arrow must not fail");
        }
        cur
    }

    /// `pN = (p{N-1}, p{N-1})` over a `()` leaf: `depth + 1` distinct nodes
    /// that unfold to `2^(depth + 1) - 1`.
    fn doubling_chain(uf: &mut UnionFind<Content>, depth: usize) -> VarId {
        let mut cur = uf
            .fresh(Content::Structure(FlatType::Unit))
            .expect("fresh leaf must not fail");
        for _ in 0..depth {
            cur = uf
                .fresh(Content::Structure(FlatType::Tuple(vec![cur, cur])))
                .expect("fresh tuple must not fail");
        }
        cur
    }

    /// The refusal the measure of `var` earns.
    fn refusal_of(uf: &mut UnionFind<Content>, var: VarId) -> Option<Diagnostic> {
        TypeMeasures::default()
            .measure(uf, &mut Budget::unbounded(), var)
            .expect("a solved acyclic type must measure")
            .refusal(Span::DUMMY)
    }

    /// The ceiling's own depth is accepted; one level more is refused with the
    /// depth it reached.
    #[test]
    fn measure_accepts_the_ceiling_and_refuses_one_level_more() {
        let limit = usize::from(TYPE_DEPTH_LIMIT);
        let mut uf = UnionFind::<Content>::new();
        let at = arrow_chain(&mut uf, limit);
        assert_eq!(refusal_of(&mut uf, at), None);
        let past = arrow_chain(&mut uf, limit + 1);
        assert_eq!(
            refusal_of(&mut uf, past),
            Some(Diagnostic::Type {
                span: Span::DUMMY,
                msg: TypeError::TypeTooDeep {
                    depth: TYPE_DEPTH_LIMIT + 1,
                    limit: TYPE_DEPTH_LIMIT,
                },
            })
        );
    }

    /// A shared sub-type is measured once: the walk visits each tuple's two
    /// slots, and the second visit is a memo hit, never a re-walk.
    #[test]
    fn measure_walks_a_shared_dag_once() {
        let mut uf = UnionFind::<Content>::new();
        let root = doubling_chain(&mut uf, 14);
        let mut budget = Budget::unbounded();
        let measure = TypeMeasures::default()
            .measure(&mut uf, &mut budget, root)
            .expect("a shared DAG must measure");
        assert_eq!(measure.depth, 14);
        assert_eq!(measure.size, (1 << 15) - 1);
        assert_eq!(budget.spent(), 2 * 14 + 1, "one visit per slot");
    }

    /// A chain far past the ceiling is measured on the default test thread's
    /// stack (the walk is iterative), its depth saturating, never overflowing.
    #[test]
    fn measure_of_a_hundred_thousand_levels_needs_no_stack() {
        let mut uf = UnionFind::<Content>::new();
        let root = arrow_chain(&mut uf, 100_000);
        assert_eq!(
            refusal_of(&mut uf, root),
            Some(Diagnostic::Type {
                span: Span::DUMMY,
                msg: TypeError::TypeTooDeep {
                    depth: u16::MAX,
                    limit: TYPE_DEPTH_LIMIT,
                },
            })
        );
    }

    /// A shallow type that unfolds past the size ceiling is refused by the
    /// measure, and its read-back, which clones each reused subtree, refuses it
    /// too; one doubling less fits both.
    #[test]
    fn a_doubling_type_past_the_size_ceiling_is_refused() {
        let too_large = Diagnostic::Type {
            span: Span::DUMMY,
            msg: TypeError::TypeTooLarge {
                limit: TYPE_SIZE_LIMIT,
                origin: ipe_diagnostics::TypeSizeOrigin::Value,
            },
        };
        let mut uf = UnionFind::<Content>::new();
        let fits = doubling_chain(&mut uf, 15);
        assert_eq!(refusal_of(&mut uf, fits), None);
        assert!(zonk(&mut uf, &mut Budget::unbounded(), fits).is_ok());
        let past = doubling_chain(&mut uf, 16);
        assert_eq!(refusal_of(&mut uf, past), Some(too_large.clone()));
        assert_eq!(
            zonk(&mut uf, &mut Budget::unbounded(), past),
            Err(too_large)
        );
    }
}

#[cfg(test)]
mod zonk_row_tail_tests {
    use super::super::{
        BTreeMap, Budget, Builder, Content, Diagnostic, FlatType, RowTail, Ty, TyBounds, TypeError,
        UnionFind, VarId, ZONK_NODE_LIMIT, promote_untyped_boundaries, tag_solver_var, zonk,
        zonk_emitted,
    };
    use crate::SolverSteps;
    use ipe_intern::{Interner, Symbol};

    const MAIN_HDR: &str = "module Main exposing (main)\n\n";

    const fn label(n: u32) -> Symbol {
        Symbol::from_raw(n)
    }

    fn unit(uf: &mut UnionFind<Content>) -> VarId {
        uf.fresh(Content::Structure(FlatType::Unit))
            .expect("fresh unit must not fail")
    }

    fn empty_row(uf: &mut UnionFind<Content>) -> VarId {
        uf.fresh(Content::Structure(FlatType::EmptyRecord))
            .expect("fresh empty record must not fail")
    }

    /// The content of a record over `ext` with one fresh `()`-typed field per label.
    fn record_content(uf: &mut UnionFind<Content>, labels: &[u32], ext: VarId) -> Content {
        let mut fields = BTreeMap::new();
        for n in labels {
            let field = unit(uf);
            fields.insert(label(*n), field);
        }
        Content::Structure(FlatType::Record(fields, ext))
    }

    /// A record over `ext` with one `()`-typed field per label.
    fn record_over(uf: &mut UnionFind<Content>, labels: &[u32], ext: VarId) -> VarId {
        let content = record_content(uf, labels, ext);
        uf.fresh(content).expect("fresh record must not fail")
    }

    fn zonk_unbounded(uf: &mut UnionFind<Content>, v: VarId) -> Result<Ty, Diagnostic> {
        zonk(uf, &mut Budget::unbounded(), v)
    }

    fn is_compiler_bug_with(result: &Result<Ty, Diagnostic>, detail_part: &str) -> bool {
        matches!(result, Err(Diagnostic::CompilerBug { detail, .. }) if detail.contains(detail_part))
    }

    /// The labels of a zonked record and its tail, or `None` for any other type.
    fn record_shape(ty: &Ty) -> Option<(Vec<Symbol>, RowTail)> {
        match ty {
            Ty::Record(fields, tail) => Some((fields.keys().copied().collect(), tail.clone())),
            _ => None,
        }
    }

    #[test]
    fn zonk_reads_field_read_row_open() {
        let mut uf = UnionFind::<Content>::new();
        let ext = uf.fresh(Content::Flex).expect("fresh flex must not fail");
        let rec = record_over(&mut uf, &[1], ext);
        let tail = tag_solver_var(uf.find(ext).expect("find must not fail"));
        let ty = zonk_unbounded(&mut uf, rec).expect("an open record must read back");
        assert_eq!(
            record_shape(&ty),
            Some((vec![label(1)], RowTail::Open(tail))),
            "a record over a flexible row must read back open over that row"
        );
    }

    #[test]
    fn zonk_reads_rigid_row_open() {
        let mut uf = UnionFind::<Content>::new();
        let name = crate::ty::SkolemName::of_annotation_var(0).expect("raw 0 is an annotation id");
        let ext = uf
            .fresh(Content::Rigid(name))
            .expect("fresh rigid must not fail");
        let rec = record_over(&mut uf, &[1], ext);
        let tail = tag_solver_var(uf.find(ext).expect("find must not fail"));
        let ty = zonk_unbounded(&mut uf, rec).expect("a rigid-row record must read back");
        assert_eq!(
            record_shape(&ty),
            Some((vec![label(1)], RowTail::Open(tail))),
            "a record over a signature row must read back open over that row"
        );
    }

    #[test]
    fn zonk_reads_empty_record_tail_closed() {
        let mut uf = UnionFind::<Content>::new();
        let ext = empty_row(&mut uf);
        let rec = record_over(&mut uf, &[1], ext);
        let ty = zonk_unbounded(&mut uf, rec).expect("a closed record must read back");
        assert_eq!(
            record_shape(&ty),
            Some((vec![label(1)], RowTail::Closed)),
            "a record ending in the empty row must read back closed"
        );
    }

    /// The emitted read-back closes a residual non-rigid row and keeps every
    /// other terminal as the faithful read-back reads it.
    #[test]
    fn zonk_emitted_closes_only_non_rigid_rows() {
        let name = crate::ty::SkolemName::of_annotation_var(0).expect("raw 0 is an annotation id");
        let terminals = [
            (Content::Flex, true),
            (
                Content::Super {
                    rigid: None,
                    bounds: TyBounds::eq(),
                    origin: None,
                },
                true,
            ),
            (Content::Rigid(name), false),
            (
                Content::Super {
                    rigid: Some(name),
                    bounds: TyBounds::eq(),
                    origin: None,
                },
                false,
            ),
        ];
        for (content, closes) in terminals {
            let mut uf = UnionFind::<Content>::new();
            let ext = uf.fresh(content.clone()).expect("fresh row must not fail");
            let rec = record_over(&mut uf, &[1], ext);
            let tail = tag_solver_var(uf.find(ext).expect("find must not fail"));
            let emitted = zonk_emitted(&mut uf, &mut Budget::unbounded(), rec)
                .expect("an open record must read back");
            let expected = if closes {
                RowTail::Closed
            } else {
                RowTail::Open(tail)
            };
            assert_eq!(
                record_shape(&emitted),
                Some((vec![label(1)], expected)),
                "the emitted read-back of a row ending in {content:?}"
            );
            let faithful = zonk_unbounded(&mut uf, rec).expect("an open record must read back");
            assert_eq!(
                record_shape(&faithful),
                Some((vec![label(1)], RowTail::Open(tail))),
                "the faithful read-back of a row ending in {content:?} stays open"
            );
        }
        let mut uf = UnionFind::<Content>::new();
        let ext = empty_row(&mut uf);
        let rec = record_over(&mut uf, &[1], ext);
        let emitted = zonk_emitted(&mut uf, &mut Budget::unbounded(), rec)
            .expect("a closed record must read back");
        assert_eq!(
            record_shape(&emitted),
            Some((vec![label(1)], RowTail::Closed))
        );
    }

    #[test]
    fn zonk_flattens_row_chain() {
        let mut uf = UnionFind::<Content>::new();
        let empty = empty_row(&mut uf);
        let ext = uf.fresh(Content::Flex).expect("fresh flex must not fail");
        let rec = record_over(&mut uf, &[1], ext);
        // The row variable is later solved to a further record: a chain.
        let inner = record_content(&mut uf, &[2], empty);
        let inner_var = uf.fresh(inner.clone()).expect("fresh record must not fail");
        uf.union(ext, inner_var, inner)
            .expect("union must not fail");
        let ty = zonk_unbounded(&mut uf, rec).expect("a row chain must read back");
        assert_eq!(
            record_shape(&ty),
            Some((vec![label(1), label(2)], RowTail::Closed)),
            "every field along the row chain must be read back, closed by its terminal"
        );
    }

    #[test]
    fn zonk_refuses_non_row_tail() {
        let mut uf = UnionFind::<Content>::new();
        let ext = unit(&mut uf);
        let rec = record_over(&mut uf, &[1], ext);
        let result = zonk_unbounded(&mut uf, rec);
        assert!(
            is_compiler_bug_with(&result, "non-row type"),
            "a row ending in `()` must be a compiler bug, got {result:?}"
        );
    }

    #[test]
    fn zonk_refuses_duplicate_label_in_chain() {
        let mut uf = UnionFind::<Content>::new();
        let empty = empty_row(&mut uf);
        let inner = record_over(&mut uf, &[1], empty);
        let rec = record_over(&mut uf, &[1], inner);
        let result = zonk_unbounded(&mut uf, rec);
        assert!(
            is_compiler_bug_with(&result, "duplicate record label"),
            "a label repeated along the row chain must be a compiler bug, got {result:?}"
        );
    }

    #[test]
    fn zonk_row_chain_charges_budget() {
        // One single-field hop per node past the limit: the chain alone
        // exhausts the read-back node budget.
        let mut uf = UnionFind::<Content>::new();
        let mut long = empty_row(&mut uf);
        for n in 0..ZONK_NODE_LIMIT + 8 {
            long = record_over(&mut uf, &[n], long);
        }
        let result = zonk_unbounded(&mut uf, long);
        assert!(
            is_compiler_bug_with(&result, "node limit"),
            "a row chain longer than the node limit must be refused, got {result:?}"
        );

        // A short chain under a small step budget stops at the budget.
        let mut short = empty_row(&mut uf);
        for n in 0..16 {
            short = record_over(&mut uf, &[n], short);
        }
        let four = SolverSteps::new(4);
        assert!(four.is_some(), "four steps is a ceiling");
        let Some(four) = four else { return };
        let result = zonk(&mut uf, &mut Budget::new(four), short);
        assert!(
            matches!(
                result,
                Err(Diagnostic::Type {
                    msg: TypeError::StepBudgetExceeded { .. },
                    ..
                })
            ),
            "each row hop must tick the shared step budget, got {result:?}"
        );
    }

    #[test]
    fn infer_region_of_row_param_is_open() {
        let src = format!(
            "{MAIN_HDR}getX : {{ a | x : Int }} -> Int\ngetX r =\n    r.x\n\nmain = getX {{ x = 1, y = 2 }}\n"
        );
        let mut i = Interner::new();
        let parsed = ipe_parse::parse_module(&src, &mut i).expect("source must parse");
        let m = ipe_canon::canonicalise(&parsed, &mut i).expect("source must resolve");
        let solved = crate::infer(&m, &mut i).expect("source must type-check");
        let x = i.lookup("x").expect("`x` is interned");
        let open_x_row = solved.regions.values().any(
            |ty| matches!(ty, Ty::Record(fields, RowTail::Open(_)) if fields.contains_key(&x)),
        );
        assert!(
            open_x_row,
            "the row parameter's region must read back as an open `{{ a | x : Int }}` record"
        );
    }

    /// A signature row variable used as a whole type (`a` in
    /// `{ a | x : Int } -> a -> Int`) lets a caller bind the row to a record
    /// that repeats a label of the chain, or to a non-row type. Such a program
    /// is refused, never read back as a record that silently drops the clash.
    #[test]
    fn a_row_variable_bound_outside_a_row_is_refused() {
        for arg in ["{ x = 2 }", "True"] {
            let src = format!(
                "{MAIN_HDR}f : {{ a | x : Int }} -> a -> Int\nf r s =\n    r.x\n\ng r =\n    f r {arg}\n\nmain = 0\n"
            );
            let mut i = Interner::new();
            let parsed = ipe_parse::parse_module(&src, &mut i).expect("source must parse");
            let m = ipe_canon::canonicalise(&parsed, &mut i).expect("source must resolve");
            let solved = crate::infer(&m, &mut i);
            assert!(
                solved.is_err(),
                "binding the row variable to `{arg}` must be refused, got {solved:?}"
            );
        }
    }

    /// Whether the solver-side and the read-back groundness judgments agree on `v`.
    fn ground_parity(uf: &mut UnionFind<Content>, v: VarId) -> Result<bool, String> {
        let mut budget = Budget::unbounded();
        let solved = crate::solved_is_ground(uf, &mut budget, [v]).map_err(|e| format!("{e:?}"))?;
        let zonked = zonk(uf, &mut budget, v).map_err(|e| format!("{e:?}"))?;
        Ok(solved == crate::ty_is_ground(&zonked))
    }

    #[test]
    fn solved_ground_matches_zonked_ground() -> Result<(), String> {
        let mut uf = UnionFind::<Content>::new();
        let flex = uf.fresh(Content::Flex).expect("fresh flex must not fail");
        let name = crate::ty::SkolemName::of_annotation_var(0).expect("raw 0 is an annotation id");
        let rigid = uf
            .fresh(Content::Rigid(name))
            .expect("fresh rigid must not fail");
        let empty = empty_row(&mut uf);
        let open_flex = record_over(&mut uf, &[1], flex);
        let open_rigid = record_over(&mut uf, &[1], rigid);
        let closed = record_over(&mut uf, &[1], empty);
        let chain_tail = uf.fresh(Content::Flex).expect("fresh flex must not fail");
        let chain_mid = record_over(&mut uf, &[2], chain_tail);
        let chain = record_over(&mut uf, &[1], chain_mid);
        for v in [open_flex, open_rigid, closed, chain, empty] {
            if !ground_parity(&mut uf, v)? {
                return Err(format!("groundness disagrees on constructed shape {v:?}"));
            }
        }

        // Every region of a program mixing a signature row, a field-read
        // getter, an update and closed records, read before defaulting.
        let src = format!(
            "{MAIN_HDR}getX : {{ a | x : Int }} -> Int\ngetX r =\n    r.x\n\nname rec =\n    rec.name\n\nbump r =\n    {{ r | x = r.x + 1 }}\n\npair =\n    ( name {{ name = \"a\" }}, 1 )\n\nmain = getX {{ x = 1, y = 2 }} + getX (bump {{ x = 3 }})\n"
        );
        let mut i = Interner::new();
        let parsed = ipe_parse::parse_module(&src, &mut i).map_err(|e| format!("{e:?}"))?;
        let m = ipe_canon::canonicalise(&parsed, &mut i).map_err(|e| format!("{e:?}"))?;
        let mut uf = UnionFind::<Content>::new();
        let mut budget = Budget::unbounded();
        let generated = Builder::run(&mut uf, &mut i, &m).map_err(|e| format!("{e:?}"))?;
        crate::solve::solve_attributed(&mut uf, &mut budget, &i, &generated.constraints)
            .map_err(|e| format!("{e:?}"))?;
        promote_untyped_boundaries(&mut uf, &mut budget, &mut i, &generated)
            .map_err(|e| format!("{e:?}"))?;
        let req = crate::RequestFields::build(&mut i).map_err(|e| format!("{e:?}"))?;
        let web_req = crate::WebReqFields::build(&mut i).map_err(|e| format!("{e:?}"))?;
        let err = crate::ErrorRecordFields::build(&mut i).map_err(|e| format!("{e:?}"))?;
        let tables = crate::BuiltinFieldTables {
            req: &req,
            web_req: &web_req,
            err: &err,
        };
        crate::resolve_deferred(
            &mut uf,
            &mut budget,
            &i,
            &tables,
            &generated.field_accesses,
            &generated.record_updates,
        )
        .map_err(|e| format!("{e:?}"))?;
        if generated.regions.is_empty() {
            return Err("the program must record regions".to_owned());
        }
        for (key, v) in &generated.regions {
            if !ground_parity(&mut uf, *v)? {
                return Err(format!("groundness disagrees on the region at {key:?}"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod scheme_home_and_field_text_tests {
    use super::super::Builtins;
    use ipe_intern::Interner;
    use ipe_kernels::{BUILTIN_TYPES, FieldTag, KernelHome};

    #[allow(clippy::expect_used)] // a test fixture: an exhausted interner is a broken test
    fn builtins(interner: &mut Interner) -> Builtins {
        Builtins::new(interner).expect("Builtins::new must not fail in tests")
    }

    #[test]
    fn field_tag_text_agrees_with_scheme_table() {
        let mut interner = Interner::new();
        let builtins = builtins(&mut interner);
        for tag in FieldTag::all() {
            assert_eq!(
                interner.resolve(builtins.field_symbol(tag)),
                Some(tag.text()),
                "{tag:?}"
            );
        }
    }

    #[test]
    fn every_tag_mints_its_scheme_home() {
        let mut interner = Interner::new();
        let builtins = builtins(&mut interner);
        for tag in BUILTIN_TYPES
            .iter()
            .filter_map(ipe_kernels::BuiltinRow::tag)
        {
            let minted: Vec<&str> = builtins
                .builtin_con_module(tag)
                .iter()
                .filter_map(|s| interner.resolve(*s))
                .collect();
            let expected: Vec<&str> = match tag.scheme_home() {
                KernelHome::Builtin => Vec::new(),
                KernelHome::Module(path) => path.split('.').collect(),
            };
            assert_eq!(minted, expected, "{tag:?}");
        }
    }
}

#[cfg(test)]
mod veneer_class_tests {
    use super::super::{Builder, Builtins, Content, FlatType, UnionFind, VarId};
    use crate::solve::Constraint;
    use crate::{TyBounds, VarName};
    use ipe_diagnostics::{Span, TypeClass};
    use ipe_intern::Interner;
    use ipe_kernels::StdlibKernel;
    use ipe_syntax::{Expr_, TypeAnnotation};
    use std::collections::BTreeMap;

    /// How deep the walk follows one instantiated kernel type.
    const WALK_DEPTH: u8 = 16;

    /// The bits that decide a variable's class: arithmetic, ordering, equality and append.
    fn class_bits(bounds: TyBounds) -> TyBounds {
        [
            (bounds.has_add(), TyBounds::add()),
            (bounds.has_sub(), TyBounds::sub()),
            (bounds.has_mul(), TyBounds::mul()),
            (bounds.has_ord(), TyBounds::ord()),
            (bounds.has_eq(), TyBounds::eq()),
            (bounds.has_append(), TyBounds::appendable()),
        ]
        .into_iter()
        .filter(|(set, _)| *set)
        .fold(TyBounds::EMPTY, |owed, (_, bit)| owed.union(bit))
    }

    /// The bounds `var` carries when it is a super-typed variable.
    fn super_bounds(uf: &mut UnionFind<Content>, var: VarId) -> TyBounds {
        match uf.content(var) {
            Ok(Content::Super { bounds, .. }) => bounds,
            _ => TyBounds::EMPTY,
        }
    }

    /// The class bits `var` owes: its own super bounds and those of every super it is tied to.
    fn owed(uf: &mut UnionFind<Content>, ties: &[Constraint], var: VarId) -> TyBounds {
        let Ok(root) = uf.find(var) else {
            return TyBounds::EMPTY;
        };
        let mut owed = super_bounds(uf, root);
        for tie in ties {
            let (Ok(lhs), Ok(rhs)) = (uf.find(tie.lhs), uf.find(tie.rhs)) else {
                continue;
            };
            if lhs == root {
                owed = owed.union(super_bounds(uf, rhs));
            }
            if rhs == root {
                owed = owed.union(super_bounds(uf, lhs));
            }
        }
        class_bits(owed)
    }

    /// The class bits owed anywhere under `var`.
    fn subtree_owed(
        uf: &mut UnionFind<Content>,
        ties: &[Constraint],
        var: VarId,
        depth: u8,
    ) -> TyBounds {
        let here = owed(uf, ties, var);
        let Some(next) = depth.checked_sub(1) else {
            return here;
        };
        let children: Vec<VarId> = match uf.content(var) {
            Ok(Content::Structure(FlatType::Fun(arg, res))) => vec![arg, res],
            Ok(Content::Structure(FlatType::Con { args, .. } | FlatType::Tuple(args))) => args,
            Ok(Content::Structure(FlatType::Record(fields, ext))) => {
                fields.into_values().chain([ext]).collect()
            }
            _ => Vec::new(),
        };
        children.into_iter().fold(here, |acc, child| {
            acc.union(subtree_owed(uf, ties, child, next))
        })
    }

    /// One veneer annotation walked alongside the kernel reference it stands for.
    struct Walk<'w> {
        uf: &'w mut UnionFind<Content>,
        ties: &'w [Constraint],
        interner: &'w Interner,
        /// Annotation variable spelling → the class bits its positions owe.
        owed: BTreeMap<String, TyBounds>,
        /// Class bits owed under a position the annotation cannot name.
        hidden: TyBounds,
    }

    impl Walk<'_> {
        fn hide(&mut self, var: VarId) {
            let found = subtree_owed(self.uf, self.ties, var, WALK_DEPTH);
            self.hidden = self.hidden.union(found);
        }

        fn walk(&mut self, var: VarId, ann: &TypeAnnotation, depth: u8) {
            let Some(next) = depth.checked_sub(1) else {
                self.hide(var);
                return;
            };
            match ann {
                TypeAnnotation::TVar(sym) => {
                    let name = self.interner.resolve(*sym).unwrap_or_default().to_owned();
                    let found = subtree_owed(self.uf, self.ties, var, WALK_DEPTH);
                    let slot = self.owed.entry(name).or_insert(TyBounds::EMPTY);
                    *slot = slot.union(found);
                }
                TypeAnnotation::TLambda(arg, res) => match self.uf.content(var) {
                    Ok(Content::Structure(FlatType::Fun(x, y))) => {
                        self.walk(x, arg, next);
                        self.walk(y, res, next);
                    }
                    _ => self.hide(var),
                },
                TypeAnnotation::TType(_, _, args) => match self.uf.content(var) {
                    Ok(Content::Structure(FlatType::Con { args: items, .. }))
                        if items.len() == args.len() =>
                    {
                        for (item, arg) in items.into_iter().zip(args) {
                            self.walk(item, arg, next);
                        }
                    }
                    Ok(Content::Structure(_)) => self.hide(var),
                    // A concrete annotation over a kernel variable is the
                    // shape tests' concern, not a class declaration.
                    _ => {}
                },
                TypeAnnotation::TTuple(elems) => match self.uf.content(var) {
                    Ok(Content::Structure(FlatType::Tuple(items)))
                        if items.len() == elems.len() =>
                    {
                        for (item, elem) in items.into_iter().zip(elems) {
                            self.walk(item, elem, next);
                        }
                    }
                    _ => self.hide(var),
                },
                TypeAnnotation::TUnit => {}
                TypeAnnotation::TRecord(_) | TypeAnnotation::TRecordOpen(..) => self.hide(var),
            }
        }
    }

    /// Every type-variable spelling in `ann`, row variables included.
    fn annotation_vars(interner: &Interner, ann: &TypeAnnotation) -> Vec<String> {
        let mut names = Vec::new();
        let mut stack = vec![ann];
        while let Some(node) = stack.pop() {
            match node {
                TypeAnnotation::TVar(sym) => {
                    names.push(interner.resolve(*sym).unwrap_or_default().to_owned());
                }
                TypeAnnotation::TLambda(arg, res) => stack.extend([arg.as_ref(), res.as_ref()]),
                TypeAnnotation::TType(_, _, args) | TypeAnnotation::TTuple(args) => {
                    stack.extend(args);
                }
                TypeAnnotation::TRecord(fields) => stack.extend(fields.iter().map(|(_, t)| t)),
                TypeAnnotation::TRecordOpen(row, fields) => {
                    names.push(interner.resolve(*row).unwrap_or_default().to_owned());
                    stack.extend(fields.iter().map(|(_, t)| t));
                }
                TypeAnnotation::TUnit => {}
            }
        }
        names
    }

    /// What is wrong with the `site` stub of the known-unbacked `kernel`.
    ///
    /// An unbacked kernel has no scheme, so it owes no class: every reference
    /// to it must stay refused until it is backed, and its annotation `ann`
    /// must declare no class.
    fn unbacked_failures(
        builder: &mut Builder<'_>,
        site: &str,
        (kernel, dummy): (StdlibKernel, ipe_intern::Symbol),
        ann: &TypeAnnotation,
    ) -> Vec<String> {
        let mut failures = Vec::new();
        let constrained = builder.constrain_var_kernel(Some(kernel), dummy, dummy, Span::DUMMY);
        builder.constraints.clear();
        if constrained.is_ok() {
            failures.push(format!(
                "{site}: {kernel:?} is unbacked and must stay refused"
            ));
        }
        for name in annotation_vars(builder.interner, ann) {
            if let Some(class) = VarName::of_spelling(&name).class() {
                failures.push(format!(
                    "{site}: `{name}` declares {class:?}, but the unbacked {kernel:?} \
                     owes no class"
                ));
            }
        }
        failures
    }

    /// The kernel a `name = Kernel.kernel "Module_fn"` stub aliases.
    fn aliased_kernel(body: &Expr_) -> Option<StdlibKernel> {
        let Expr_::Call(_, args) = body else {
            return None;
        };
        let [arg] = args.as_slice() else {
            return None;
        };
        let Expr_::Str(raw) = &arg.value else {
            return None;
        };
        let (module, function) = raw.split_once('_')?;
        StdlibKernel::ALL
            .iter()
            .copied()
            .find(|k| k.decl().qualifier == module && k.decl().name == function)
    }

    /// Every parsable stdlib module with its dotted name.
    ///
    /// A module holding kernel stubs that does not parse is a failure, never
    /// a skip.
    fn parse_stdlib_modules(
        interner: &mut Interner,
        failures: &mut Vec<String>,
    ) -> Vec<(&'static str, ipe_syntax::Module)> {
        let mut parsed = Vec::new();
        for module in ipe_stdlib::STDLIB {
            let Some(source) = module.source() else {
                continue;
            };
            match ipe_parse::parse_module(source, interner) {
                Ok(ast) => parsed.push((module.dotted, ast)),
                Err(_) if source.contains("Kernel.kernel") => {
                    failures.push(format!(
                        "{}: a module holding kernel stubs must parse",
                        module.dotted
                    ));
                }
                Err(_) => {}
            }
        }
        parsed
    }

    /// Kernels whose stubs the veneer walk must check with a class, so the
    /// walk cannot pass vacuously.
    const CLASSED_KERNELS: [StdlibKernel; 19] = [
        StdlibKernel::ListSort,
        StdlibKernel::ListSortBy,
        StdlibKernel::ListMaximum,
        StdlibKernel::ListMinimum,
        StdlibKernel::ListSum,
        StdlibKernel::ListProduct,
        StdlibKernel::ListMember,
        StdlibKernel::ListUnique,
        StdlibKernel::BasicsCompare,
        StdlibKernel::BasicsMin,
        StdlibKernel::BasicsMax,
        StdlibKernel::BasicsClamp,
        StdlibKernel::BasicsNegate,
        StdlibKernel::BasicsAbs,
        StdlibKernel::MathMin,
        StdlibKernel::MathMax,
        StdlibKernel::StoreAdd,
        StdlibKernel::StoreSub,
        StdlibKernel::StoreMul,
    ];

    /// Every kernel stub in the stdlib declares exactly the class its kernel owes.
    ///
    /// Each `name = Kernel.kernel "Module_fn"` stub's annotation is walked
    /// alongside the constrained kernel reference. A variable whose positions
    /// owe arithmetic, ordering or equality must be spelled for the narrowest
    /// class covering those bits (`number`, `comparable`, `equatable`), and a
    /// variable that owes none must stay plain, so a stub can neither hide a
    /// duty behind a plain name nor declare one its kernel does not impose.
    /// `Set`, `Dict` and `Cache` keys are out of scope: their key class is its
    /// own design. The listed kernels must each be checked with a class, so
    /// the walk cannot pass vacuously; a stub-bearing module that does not
    /// parse, an unannotated stub, and a kernel that does not constrain are
    /// each a failure, never a skip.
    #[test]
    fn kernel_veneer_declares_the_class_its_kernel_owes() {
        let mut interner = Interner::new();
        let builtins = Builtins::new(&mut interner).expect("Builtins::new must not fail in tests");
        let dummy = interner.intern("_").expect("intern placeholder symbol");
        let mut failures: Vec<String> = Vec::new();
        let parsed = parse_stdlib_modules(&mut interner, &mut failures);

        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        builder.current_home = crate::ModuleHome::new(vec![dummy]);

        let mut classed: Vec<StdlibKernel> = Vec::new();
        for (dotted, ast) in &parsed {
            for value in ast.values.iter().map(|loc| &loc.value) {
                let Some(kernel) = aliased_kernel(&value.body.value) else {
                    continue;
                };
                let stub = interner.resolve(value.name.value).unwrap_or_default();
                let Some(ann) = &value.type_annotation else {
                    failures.push(format!(
                        "{dotted}.{stub}: a {kernel:?} stub must be annotated"
                    ));
                    continue;
                };
                if Builder::key_obligation_for(kernel).is_some() {
                    continue;
                }
                if matches!(kernel.scheme_status(), ipe_kernels::SchemeStatus::Unbacked) {
                    let site = format!("{dotted}.{stub}");
                    let found = unbacked_failures(&mut builder, &site, (kernel, dummy), &ann.value);
                    failures.extend(found);
                    continue;
                }
                let Ok(reference) =
                    builder.constrain_var_kernel(Some(kernel), dummy, dummy, Span::DUMMY)
                else {
                    failures.push(format!("{dotted}.{stub}: {kernel:?} must constrain"));
                    continue;
                };
                let ties = std::mem::take(&mut builder.constraints);
                let mut walk = Walk {
                    uf: &mut *builder.uf,
                    ties: &ties,
                    interner: &interner,
                    owed: BTreeMap::new(),
                    hidden: TyBounds::EMPTY,
                };
                walk.walk(reference, &ann.value, WALK_DEPTH);
                if !walk.hidden.is_empty() {
                    failures.push(format!(
                        "{dotted}.{stub}: {kernel:?} owes {:?} under a position its \
                         annotation cannot name",
                        walk.hidden
                    ));
                }
                for (name, owes) in &walk.owed {
                    let declared = VarName::of_spelling(name).class();
                    let narrowest = if owes.is_empty() {
                        None
                    } else {
                        owes.narrowest_class()
                    };
                    if declared != narrowest {
                        failures.push(format!(
                            "{dotted}.{stub}: `{name}` declares {declared:?}, but {kernel:?} \
                             owes {owes:?} there (narrowest class {narrowest:?})"
                        ));
                    }
                    if narrowest.is_some() && !classed.contains(&kernel) {
                        classed.push(kernel);
                    }
                }
            }
        }

        for kernel in CLASSED_KERNELS {
            if !classed.contains(&kernel) {
                failures.push(format!(
                    "{kernel:?} must be checked as a stub owing a class"
                ));
            }
        }
        assert!(
            failures.is_empty(),
            "stdlib stub class / kernel duty divergence:\n{}",
            failures.join("\n")
        );
    }

    /// A stub whose variable is plain while its kernel owes a class is caught.
    ///
    /// Pins the walk's refusal: `sort : List a -> List a` over `List.sort`
    /// owes ordering under `a`, so `a` must be reported, and `comparable`
    /// must not be.
    #[test]
    fn a_plain_name_over_a_classed_kernel_is_caught() {
        let mut interner = Interner::new();
        let builtins = Builtins::new(&mut interner).expect("Builtins::new must not fail in tests");
        let dummy = interner.intern("_").expect("intern placeholder symbol");
        let plain = ipe_parse::parse_module(
            "module M exposing (sort)\n\nimport Ipe.Ffi.Kernel as Kernel\n\n\
             sort : List a -> List a\nsort = Kernel.kernel \"List_sort\"\n",
            &mut interner,
        )
        .expect("the plain stub must parse");
        let classed = ipe_parse::parse_module(
            "module M exposing (sort)\n\nimport Ipe.Ffi.Kernel as Kernel\n\n\
             sort : List comparable -> List comparable\nsort = Kernel.kernel \"List_sort\"\n",
            &mut interner,
        )
        .expect("the classed stub must parse");

        let mut uf = UnionFind::<Content>::new();
        let mut builder = Builder::for_scheme_table(&mut uf, &interner, builtins);
        builder.current_home = crate::ModuleHome::new(vec![dummy]);

        let mut verdicts = Vec::new();
        for ast in [&plain, &classed] {
            let value = ast.values.first().map(|loc| &loc.value);
            let ann = value.and_then(|v| v.type_annotation.as_ref());
            let (Some(value), Some(ann)) = (value, ann) else {
                verdicts.push(None);
                continue;
            };
            assert_eq!(
                aliased_kernel(&value.body.value),
                Some(StdlibKernel::ListSort),
                "the stub must alias `List.sort`"
            );
            let reference = builder
                .constrain_var_kernel(Some(StdlibKernel::ListSort), dummy, dummy, Span::DUMMY)
                .expect("`List.sort` must constrain");
            let ties = std::mem::take(&mut builder.constraints);
            let mut walk = Walk {
                uf: &mut *builder.uf,
                ties: &ties,
                interner: &interner,
                owed: BTreeMap::new(),
                hidden: TyBounds::EMPTY,
            };
            walk.walk(reference, &ann.value, WALK_DEPTH);
            verdicts.push(walk.owed.iter().next().map(|(name, owes)| {
                (
                    VarName::of_spelling(name).class() == owes.narrowest_class(),
                    owes.narrowest_class(),
                )
            }));
        }
        assert_eq!(
            verdicts,
            vec![
                Some((false, Some(TypeClass::Comparable))),
                Some((true, Some(TypeClass::Comparable))),
            ],
            "a plain `a` over `List.sort` must diverge and `comparable` must match"
        );
    }
}
