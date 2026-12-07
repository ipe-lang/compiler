//! IPE-L0114 ctor-payload-function — Stage 1 lift (function values in
//! `Maybe`/`Result`/user-union constructor payloads) + the T3 `andMap`
//! curried-payload gate + the T4 fn-value-reuse gate.
//!
//! See `docs/adr/0002-codegen-soundness-and-the-seal.md` (Stage 1
//! overview) and `docs/adr/0001-language-semantics-and-types.md` (the
//! two-tier T3 design implemented here).
//!
//! ## What's covered
//!
//! * T1/T2 — a function value DIRECTLY in `Ok`/`Just`/a user union's payload
//!   (declared or laundered through a type variable) is now ACCEPTED.
//! * T3 Tier 2 (primary) — `ipe_types::constrain::constrain_var_kernel` ties
//!   the callback-result scheme-var of EVERY pure higher-order kernel
//!   (`Maybe`/`Result` `map`, `map2..5`, `mapError`, `andMap`, and the
//!   collection HOFs — derived by `StdlibKernel::hof_result_vars`, checked by
//!   `hof_result_vars_match_scheme_shapes` in `ipe_types`) to a
//!   callback-result duty, judged on the solved type at type-check time
//!   (`ipe_types::infer`) BEFORE lowering ever runs. The duty covers the
//!   whole kernel set (a `Result.map` bypass otherwise slips through).
//!   This is a TYPE-LEVEL check, so it survives arbitrary Ipê-level
//!   aliasing by construction. A direct call surfaces as `IPE-T0014`
//!   (`SuperTypeUnsatisfied`, the plain-callback-result duty); a function
//!   reaching the callback through an annotated generic forwarder is refused
//!   where it instantiates the forwarder's generic slot (`IPE-L0107`). Never a
//!   cargo failure.
//! * T3 Tier 1 (backstop) — `reject_hof_callback_function_result`
//!   (`IPE-L0154`), inside `lower_callee` itself (the single funnel every
//!   kernel/top-level reference resolves through). It reads the kernel
//!   reference's solved type against `StdlibKernel::hof_result_vars`, so it
//!   holds independently of Tier 2's wiring; Tier 2 catches the hazard first.
//! * T4 — `reject_fn_value_reuse` (`IPE-L0127`), wired at all FIVE call sites
//!   a fn-carrying binding can originate from: typed/untyped Def params,
//!   let-bindings, match-arm bindings, AND lambda params (the lambda-param
//!   site was the exact gap that caused the first revert-incident, Bug 1).
//!
//! ## Aliasing-shape coverage (T3 fixture matrix)
//!
//! Every shape the incident history found (or the revised design's fixture
//! matrix names) gets its own red (still correctly rejected) fixture, each
//! pinned to the code the front end refuses it with: IPE-T0014 where the
//! kernel reference's own callback result solves to a function, IPE-L0107
//! where a function instantiates a typed forwarder's generic slot:
//!
//! | Shape | Fixture | Observed code |
//! |---|---|---|
//! | Direct call / pipe-desugared | `and_map_curried_stays_gated` | IPE-T0014 |
//! | `let`-bound partial application | `and_map_let_bound_alias_stays_gated` | IPE-T0014 |
//! | Bare, point-free top-level re-export | `and_map_bare_alias_stays_gated` | IPE-T0014 |
//! | Higher-order argument | `and_map_higher_order_arg_stays_gated` | IPE-T0014 |
//! | Record-field extraction | `and_map_record_field_stays_gated` | IPE-T0014 (Tier 2 fires before the pipeline reaches the unrelated IPE-L0107 record-field gate — see the test's own doc comment) |
//! | Annotated generic forwarder | `and_map_forwarder_curried_is_t0014` | IPE-L0107 |
//! | **Annotated DOUBLE forwarder** | `and_map_annotated_double_forwarder_curried` | IPE-L0107 (at `main`'s use of `am2`) |
//! | Annotated double forwarder, SAFE arity-1 payload | `and_map_annotated_double_forwarder_arity1` | ACCEPTED, runs, prints 42 |
//! | Annotated TRIPLE forwarder | `and_map_triple_forwarder_curried` | IPE-L0107 |
//! | Eta-reduced annotated forwarder (`am2 = am1`) | `and_map_eta_reduced_forwarder_curried` | IPE-L0107 |
//! | Unannotated same-module double forwarder | `and_map_untyped_double_forwarder_curried` (+ green twin `…_arity1`) | IPE-L0107 (at `am2`'s use of the typed `am1`; green twin ACCEPTED, runs, prints 42) |
//! | Cross-module UNANNOTATED double forwarder | `and_map_cross_module_untyped_forwarder_curried` | IPE-L0107 |
//! | **`Result.map` curried callback** | `map_curried_stays_gated` (Maybe variant) | IPE-T0014 (`map`/`map2..5`/`mapError` share the same FnOnce-vs-flattened hazard as `andMap`, otherwise reaching cargo as E0277) |
//! | `Maybe.map2` arity-3 callback | `map2_extra_arity_stays_gated` (+ exact-arity green twin) | IPE-T0014 |
//! | `Result.mapError` curried callback | `map_error_curried_stays_gated` (+ arity-1 green twin) | IPE-T0014 |
//! | Bare re-export of `Result.map` | `map_bare_alias_stays_gated` | IPE-T0014 |
//! | **User applicative `map2` via `Result.map`+`andMap`** | `user_map2_via_andmap_stays_gated` | IPE-T0014 (cargo-fails even at a SAFE arity-2 use without the generalized obligation) |
//! | Annotated `map` forwarder, curried | `map_annotated_forwarder_curried_is_t0014` (+ arity-1 green twin) | IPE-L0107 |
//! | `Result.andThen` returning `Ok fn` | `and_then_fn_payload_accepted` | n/a — accepted (`andThen` needs NO obligation, Con-headed callback result; a callback legitimately returning `Ok fn` stays ACCEPTED and computes 42) |
//! | Import alias | *(not constructible)* | n/a (`Result`/`Maybe` are compiler-kernel qualifiers in `ipe-lang`, not backed by an importable Ipe-source module — `crates/ipe_canon/src/resolve.rs`'s fixed kernel-qualifier list — so there is no module to `import … as …`) |
//! | Cross-module annotated wrapper, reused at 2 different arity-1 types | `and_map_cross_module_wrapper_accepted` | design doc's `T3.residual` row — must stay ACCEPTED (proves Tier 2 does not over-reject) | n/a — accepted |

use std::path::{Path, PathBuf};

use ipe::CliError;

fn repo_root() -> PathBuf {
    let joined = e2e_support::manifest_dir!().join("..").join("..");
    std::fs::canonicalize(&joined).unwrap_or(joined)
}

fn fixture_project(root: &Path, name: &str) -> PathBuf {
    root.join("tests").join("golden").join(name)
}

fn fixture_src_dir(root: &Path, name: &str) -> PathBuf {
    root.join("tests").join("golden").join(name)
}

/// Build `name`'s `Main.ipe` and return the diagnostic code if the pipeline
/// rejected it, `None` if it was accepted (or failed for a non-pipeline
/// reason, which the caller's assertion will catch).
fn built_code(root: &Path, name: &str) -> (Result<(), CliError>, PathBuf) {
    let entry = fixture_project(root, name);
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}_emit"));
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    (crate::support::build_golden(&entry, &out, &runtime), out)
}

// ── T1/T2: direct construction now ACCEPTED ─────────────────────────────────

/// `Ok f` holding a function must not trip IPE-L0114 unconditionally, which
/// would make `Result.andMap` unusable. Construction is sound (derive-demotion +
/// generic-bounded runtime `IpeResult` derives).
#[test]
fn result_and_map_fn_payload_accepted() {
    let root = repo_root();
    let (built, out) = built_code(&root, "result_and_map_fn_payload");
    assert!(
        built.is_ok(),
        "Ok f |> Result.andMap must be accepted: {built:?}"
    );

    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("result_and_map_fn_payload", &out);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "exit 0; stdout:\n{}",
            outcome.stdout
        );
        assert_eq!(outcome.stdout.trim(), "3");
    }
}

/// `Just f` holding a function must not trip IPE-L0114 unconditionally, which
/// would make `Maybe.andMap` unusable.
#[test]
fn maybe_and_map_fn_payload_accepted() {
    let root = repo_root();
    let (built, out) = built_code(&root, "maybe_and_map_fn_payload");
    assert!(
        built.is_ok(),
        "Just f |> Maybe.andMap must be accepted: {built:?}"
    );

    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("maybe_and_map_fn_payload", &out);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "exit 0; stdout:\n{}",
            outcome.stdout
        );
        assert_eq!(outcome.stdout.trim(), "42");
    }
}

/// Stage-1 RESIDUAL seal hole: a LET-BOUND constructor-wrapped closure
/// (`let f = Ok (\x -> x + 1)`) later passed to a `Box<dyn Fn>`-expecting
/// position would be a ipe-accept / cargo-reject E0308. The inline pipe form
/// (`Ok (\x…) |> Result.andMap (Ok 2)`) works because the kernel call site
/// supplies the `Box<dyn Fn>` coercion target; a bare `let` binding has none —
/// `Ok` routes to the runtime `IpeResult` enum whose generic arg is inferred
/// from the constructor arg, so `Box::new(closure)` would pin the CONCRETE
/// closure type and the later use against `Box<dyn Fn>` fail to unsize-coerce
/// across the `let` boundary. So the trait-object type is pinned at the lambda's
/// own emission site (`{ let __ipe_fn: Box<dyn Fn(..)->..> = Box::new(closure);
/// __ipe_fn }`), the same technique `emit_func_value` uses for a named fn value.
/// Passing the fn-carrier through a type-annotated function boundary
/// (`applyIt : Result Error (Int -> Int) -> Int`) is what makes the bug
/// reachable — Rust's whole-function inference cannot patch the closure type
/// from the far side of a `fn` call.
#[test]
fn let_bound_fn_payload_accepted() {
    let root = repo_root();
    let (built, out) = built_code(&root, "let_bound_fn_payload");
    assert!(
        built.is_ok(),
        "let f = Ok (\\x -> …) crossing a fn boundary must be accepted: {built:?}"
    );

    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("let_bound_fn_payload", &out);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "exit 0; stdout:\n{}",
            outcome.stdout
        );
        assert_eq!(outcome.stdout.trim(), "42");
    }
}

/// Let-bound seal hole — Maybe variant, exercising the same lambda
/// trait-object-pin through the runtime `IpeMaybe` enum
/// (`let f = Just (\x -> x * 2)`). Must build+run and print `42`.
#[test]
fn let_bound_maybe_fn_payload_accepted() {
    let root = repo_root();
    let (built, out) = built_code(&root, "let_bound_maybe_fn_payload");
    assert!(
        built.is_ok(),
        "let f = Just (\\x -> …) crossing a fn boundary must be accepted: {built:?}"
    );

    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("let_bound_maybe_fn_payload", &out);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "exit 0; stdout:\n{}",
            outcome.stdout
        );
        assert_eq!(outcome.stdout.trim(), "42");
    }
}

/// A DECLARED function-typed constructor payload (`RetryWhen (e -> Bool)`)
/// must not trip IPE-L0114 at the union declaration itself. The
/// derive-demotion fixpoint keeps the emitted enum sound.
#[test]
fn ctor_decl_fn_payload_accepted() {
    let root = repo_root();
    let (built, out) = built_code(&root, "ctor_decl_fn_payload");
    assert!(
        built.is_ok(),
        "declared fn-typed ctor payload must be accepted: {built:?}"
    );

    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("ctor_decl_fn_payload", &out);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "exit 0; stdout:\n{}",
            outcome.stdout
        );
        assert_eq!(outcome.stdout.trim(), "retry");
    }
}

/// T4 sound companion: calling an extracted function value MORE THAN ONCE
/// (callee position) is unlimited — a `Box<dyn Fn>` call borrows, never
/// moves. Must NOT trip the T4 reuse gate.
#[test]
fn fn_extracted_called_twice_accepted() {
    let root = repo_root();
    let (built, out) = built_code(&root, "fn_extracted_called_twice");
    assert!(
        built.is_ok(),
        "calling an extracted fn twice must be accepted: {built:?}"
    );

    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome = crate::support::build_and_run_emitted("fn_extracted_called_twice", &out);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "exit 0; stdout:\n{}",
            outcome.stdout
        );
        assert_eq!(outcome.stdout.trim(), "5");
    }
}

// ── T3: the andMap curried-payload gate — every aliasing shape ─────────────

/// Assert `name`'s `Main.ipe` is refused as IPE-T0014, the unmet
/// plain-callback-result duty: the refusal names the duty whether the curried
/// payload meets the kernel directly or through a forwarder, never a mismatch
/// against a scheme variable, and never a cargo failure.
fn assert_hof_curried_rejected(name: &str) {
    let root = repo_root();
    let (built, _out) = built_code(&root, name);
    let code = match &built {
        Err(CliError::Pipeline { diag, .. }) => Some(diag.code()),
        _ => None,
    };
    assert_eq!(
        code,
        Some(ipe_diagnostics::IPE_T0014),
        "{name}: a curried higher-order-kernel callback must be refused as the \
         plain-callback-result duty (IPE-T0014), got: {built:?}"
    );
}

/// Direct call / pipe-desugared curried call — pre-existing shape, always
/// caught even by the first (buggy) T3 attempts.
#[test]
fn and_map_curried_direct_call_stays_gated() {
    assert_hof_curried_rejected("and_map_curried_stays_gated");
}

/// `let`-bound partial application — revert-incident Bug 2 (2nd revert):
/// `let g = Result.andMap (Ok 1) in g (Ok add3)` bypassed the first T3 fix,
/// which pattern-matched only the direct + pipe-desugared call shapes.
#[test]
fn and_map_curried_let_bound_alias_stays_gated() {
    assert_hof_curried_rejected("and_map_let_bound_alias_stays_gated");
}

/// Bare, point-free top-level re-export — revert-incident Bug 3 (3rd
/// revert): `myAndMap = Result.andMap` … `myAndMap (Ok 1) (Ok add3)` reaches
/// `Result.andMap`'s own reference through `lower_expr`'s bare-value arm,
/// never `lower_call_uniform`'s Call-node arm — the exact gap the revised
/// design closes by re-anchoring the Tier-1 check inside `lower_callee`
/// itself, and by making Tier 2 a genuine type-level obligation that does
/// not depend on lowering-time AST shape at all.
#[test]
fn and_map_curried_bare_alias_stays_gated() {
    assert_hof_curried_rejected("and_map_bare_alias_stays_gated");
}

/// Higher-order argument — `Result.andMap` passed bare as a call ARGUMENT
/// (not a callee), applied to a curried payload by the callee it was passed
/// to.
#[test]
fn and_map_curried_higher_order_arg_stays_gated() {
    assert_hof_curried_rejected("and_map_higher_order_arg_stays_gated");
}

/// Record-field extraction — `{ combiner = Result.andMap }`, later called
/// with a curried payload through the extracted field. Verified: this hits
/// the SAME Tier-2 refusal (`IPE-T0014`) as every other direct-call
/// shape in this matrix — type-checking runs BEFORE lowering, so the T3
/// obligation on `Result.andMap`'s own occurrence (which does not care what
/// larger expression contains it — a record-field initializer is just
/// another position `constrain_var_kernel` sees the same way) fires and
/// rejects the program before the pipeline ever reaches the PRE-EXISTING,
/// unrelated `IPE-L0107` lowering-time gate (first-class function in a
/// record field) that would ALSO have rejected this shape had it gotten
/// that far. Confirmed empirically, not assumed — this is why the fixture
/// matrix table in the module doc comment says "closed by construction",
/// not "closed by IPE-L0107": the closing mechanism is Tier 2, same as
/// every other row.
#[test]
fn and_map_record_field_extraction_stays_gated() {
    assert_hof_curried_rejected("and_map_record_field_stays_gated");
}

/// design doc `T3.residual` fixture: an ANNOTATED wrapper around
/// `Result.andMap`, exported and reused CROSS-MODULE at two DIFFERENT
/// concrete payload types, both individually arity-1-safe. Must stay
/// ACCEPTED — proves the Tier-2 obligation does not over-reject legitimate
/// cross-module reuse (the one precision-loss case the design doc
/// acknowledges is the UNANNOTATED/untyped variant, §3.3 — not this one).
#[test]
fn and_map_cross_module_annotated_wrapper_accepted() {
    let root = repo_root();
    let golden_project = fixture_src_dir(&root, "and_map_cross_module_wrapper_accepted");
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("l0114_and_map_cross_module_wrapper_accepted_emit");
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&golden_project, &out, &runtime);
    assert!(
        built.is_ok(),
        "an annotated andMap wrapper reused cross-module at two arity-1-safe \
         concrete types must be accepted, got: {built:?}"
    );
}

/// The "forwarder" companion of `and_map_cross_module_annotated_wrapper_accepted`:
/// the SAME annotated `andMapAlias` wrapper, this time instantiated at a
/// CURRIED (arity >= 3) payload. The wrapper's signature carries no hidden
/// bound; the function binding its generic `b` at THIS external call site is
/// refused there as IPE-L0107.
#[test]
fn and_map_forwarder_curried_is_refused_at_the_use() {
    let root = repo_root();
    let golden_project = fixture_src_dir(&root, "and_map_forwarder_curried_is_t0014");
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("l0114_and_map_forwarder_curried_is_t0014_emit");
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&golden_project, &out, &runtime);
    let code = match &built {
        Err(CliError::Pipeline { diag, .. }) => Some(diag.code()),
        _ => None,
    };
    assert_eq!(
        code,
        Some(ipe_diagnostics::IPE_L0107),
        "a curried payload through an ANNOTATED andMap forwarder must be \
         refused at the use as IPE-L0107, got: {built:?}"
    );
}

// ── T4: fn-value reuse gate ─────────────────────────────────────────────────

/// A fn-carrying, non-Clone LAMBDA parameter used in two consuming positions
/// inside the lambda's own body. `lower_lambda` builds its own `ir_params`
/// independently of the other four `reject_fn_value_reuse` call sites and must
/// run them through the gate — otherwise this reaches `cargo build` as E0382
/// instead of a clean IPE-L0127. A `Maybe (Int -> Int)` payload is consumed by
/// the `andMap`/`map` kernels as an owned `FnOnce` (`Box`), so it stays on the
/// non-`Clone` `Box` carrier — reuse has no sound rewrite and stays fail-closed.
#[test]
fn lambda_param_reuse_gated() {
    let root = repo_root();
    let (built, _out) = built_code(&root, "lambda_param_reuse_gated");
    let code = match &built {
        Err(CliError::Pipeline { diag, .. }) => Some(diag.code()),
        _ => None,
    };
    assert_eq!(
        code,
        Some(ipe_diagnostics::IPE_L0127),
        "a fn-carrying lambda param used twice (consuming positions) must be \
         rejected with IPE-L0127, got: {built:?}"
    );
}

/// Sound companion: calling the SAME lambda param twice (callee position) is
/// unlimited — proves the Bug 1 fix does not over-reject.
#[test]
fn lambda_param_call_twice_accepted() {
    let root = repo_root();
    let (built, out) = built_code(&root, "lambda_param_call_twice_accepted");
    assert!(
        built.is_ok(),
        "calling a lambda param twice must be accepted: {built:?}"
    );

    if e2e_support::e2e_tier() == e2e_support::Tier::E2e {
        let outcome =
            crate::support::build_and_run_emitted("lambda_param_call_twice_accepted", &out);
        assert_eq!(
            outcome.exit_code,
            Some(0),
            "exit 0; stdout:\n{}",
            outcome.stdout
        );
        assert_eq!(outcome.stdout.trim(), "5");
    }
}

/// A fn-carrying, non-Clone `let`-binding used in two consuming (argument)
/// positions has no sound rewrite: a `Maybe (Int -> Int)` payload is consumed by
/// the `andMap`/`map` kernels as an owned `FnOnce` (`Box`), so it stays on the
/// non-`Clone` `Box` carrier — reuse must stay a clean IPE-L0127, never E0382 at
/// `cargo build`.
#[test]
fn fn_carrier_reuse_gated() {
    let root = repo_root();
    let (built, _out) = built_code(&root, "fn_carrier_reuse_gated");
    let code = match &built {
        Err(CliError::Pipeline { diag, .. }) => Some(diag.code()),
        _ => None,
    };
    assert_eq!(
        code,
        Some(ipe_diagnostics::IPE_L0127),
        "a fn-carrying let-binding used twice (consuming positions) must be \
         rejected with IPE-L0127, got: {built:?}"
    );
}

// ── T3: forwarder-escape family ──

/// Assert `name` is rejected with IPE-L0107: a function instantiating a
/// typed forwarder's generic slot, refused at the use that binds it.
fn assert_rejected_l0107(name: &str) {
    let root = repo_root();
    let (built, _out) = built_code(&root, name);
    let code = match &built {
        Err(CliError::Pipeline { diag, .. }) => Some(diag.code()),
        _ => None,
    };
    assert_eq!(
        code,
        Some(ipe_diagnostics::IPE_L0107),
        "{name}: must be rejected with IPE-L0107 (a function at a forwarder's \
         generic slot), got: {built:?}"
    );
}

/// Build a green fixture, assert acceptance, and (under `IPE_E2E=1`) build the
/// emitted crate and assert its runtime stdout — the exact verification step
/// whose absence let attempts 1-4 ship exit-0-then-cargo-fail bugs.
fn assert_accepted_runs(name: &str, expected_stdout: &str) {
    let root = repo_root();
    let (built, out) = built_code(&root, name);
    assert!(built.is_ok(), "{name}: must be accepted, got: {built:?}");

    if e2e_support::e2e_tier() == e2e_support::Tier::Unit {
        return;
    }
    let outcome = crate::support::build_and_run_emitted(name, &out);
    assert_eq!(
        outcome.exit_code,
        Some(0),
        "{name}: emitted crate must build and exit 0; stdout:\n{}",
        outcome.stdout
    );
    assert_eq!(
        outcome.stdout.trim(),
        expected_stdout,
        "{name}: wrong runtime output"
    );
}

/// An ANNOTATED double forwarder (`am2 x f = am1 x f` over
/// `am1 x f = Result.andMap x f`, both with explicit signatures) applied to
/// an arity-2 payload. Inside each forwarder the kernel's callback result is
/// the rigid `b`, which discharges the callback duty; the function binding
/// `am2`'s `b` at `main`'s use is refused there, never reaching `cargo build`.
#[test]
fn and_map_annotated_double_forwarder_curried_rejected() {
    assert_rejected_l0107("and_map_annotated_double_forwarder_curried");
}

/// The same annotated double forwarder at a SAFE arity-1 payload is
/// accepted, and its emitted crate builds and prints 42: no hidden bound
/// rides the forwarders' signatures, and the curried sibling above stays
/// refused at its use.
#[test]
fn and_map_annotated_double_forwarder_arity1_accepted() {
    assert_accepted_runs("and_map_annotated_double_forwarder_arity1", "42");
}

/// A typed forwarder over `List.map` (`mapIt : (a -> b) -> List a -> List b`)
/// at a plain callback is accepted, and its emitted crate builds and prints
/// `2,3`: the forwarder's signature carries no hidden requirement.
#[test]
fn typed_strict_forwarder_builds_and_runs() {
    assert_accepted_runs("typed_strict_forwarder", "2,3");
}

/// Triple forwarder — escape depth is irrelevant; refused at the outer use.
#[test]
fn and_map_triple_forwarder_curried_rejected() {
    assert_rejected_l0107("and_map_triple_forwarder_curried");
}

/// Eta-reduced annotated forwarder (`am2 = am1`, bare reference) — refused
/// where `main` binds `am2`'s generic slot to a function.
#[test]
fn and_map_eta_reduced_forwarder_curried_rejected() {
    assert_rejected_l0107("and_map_eta_reduced_forwarder_curried");
}

/// Unannotated same-module double forwarder, arity-2 — the untyped `am2`
/// stays monomorphic, so its use of the typed `am1` binds `am1`'s generic
/// slot to the function and is refused there.
#[test]
fn and_map_untyped_double_forwarder_curried_rejected() {
    assert_rejected_l0107("and_map_untyped_double_forwarder_curried");
}

/// GREEN twin: the same unannotated same-module double forwarder at an
/// arity-1 payload stays ACCEPTED and computes 42.
#[test]
fn and_map_untyped_double_forwarder_arity1_accepted() {
    assert_accepted_runs("and_map_untyped_double_forwarder_arity1", "42");
}

/// Cross-module UNANNOTATED double forwarder — Boundary Scheme Promotion
/// quantifies `am2` inside `Lib`, so `Main`'s use instantiates its generic
/// slot at the function and is refused there.
#[test]
fn and_map_cross_module_untyped_forwarder_curried_rejected() {
    let root = repo_root();
    let golden_project = fixture_src_dir(&root, "and_map_cross_module_untyped_forwarder_curried");
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("l0114_and_map_cross_module_untyped_forwarder_curried_emit");
    e2e_support::scratch::fresh(&out);
    let runtime = e2e_support::require_runtime().into_path_buf();
    let built = crate::support::build_golden(&golden_project, &out, &runtime);
    let code = match &built {
        Err(CliError::Pipeline { diag, .. }) => Some(diag.code()),
        _ => None,
    };
    assert_eq!(
        code,
        Some(ipe_diagnostics::IPE_L0107),
        "cross-module unannotated double forwarder at a curried payload must \
         be rejected with IPE-L0107, got: {built:?}"
    );
}

// ── T3: the map/map2..5/mapError family ──────

/// `Maybe.map` with a curried callback — the 13th-shape FAMILY: the 4th
/// attempt gated `andMap` only; `map` shares the identical
/// FnOnce-vs-IR-flattened-closure hazard and reached `cargo build` as E0277.
#[test]
fn map_curried_stays_gated() {
    assert_hof_curried_rejected("map_curried_stays_gated");
}

/// GREEN twin: `Result.map` with an exact-arity-1 callback stays accepted.
#[test]
fn map_fn_arity1_accepted() {
    assert_accepted_runs("map_fn_arity1_accepted", "42");
}

/// `Maybe.map2` with an arity-3 callback (one residual arrow) — rejected.
#[test]
fn map2_extra_arity_stays_gated() {
    assert_hof_curried_rejected("map2_extra_arity_stays_gated");
}

/// GREEN twin: `Maybe.map2` with an exact-arity-2 callback stays accepted —
/// the scheme's own intermediate `b -> v` arrow carries NO obligation, only
/// the final result var does.
#[test]
fn map2_exact_arity_accepted() {
    assert_accepted_runs("map2_exact_arity_accepted", "42");
}

/// `Result.mapError` with a curried callback — the hazard reaches the ERROR
/// channel too.
#[test]
fn map_error_curried_stays_gated() {
    assert_hof_curried_rejected("map_error_curried_stays_gated");
}

/// GREEN twin: `Result.mapError` with an arity-1 callback stays accepted.
#[test]
fn map_error_arity1_accepted() {
    assert_accepted_runs("map_error_arity1_accepted", "e:boom");
}

/// Bug-3 replay on the map family: bare point-free re-export of
/// `Result.map`, applied to a curried callback.
#[test]
fn map_bare_alias_stays_gated() {
    assert_hof_curried_rejected("map_bare_alias_stays_gated");
}

/// A user-written applicative `map2` over `Result.map` + `Result.andMap`.
/// Without the callback duty this cargo-fails as E0277 even at a SAFE arity-2
/// use. Inside `myMap2`, `Result.map`'s callback `f` returns `b -> c`, a
/// function at the definition itself, so the duty refuses the kernel
/// reference there (the workaround is the built-in `Result.map2`).
#[test]
fn user_map2_via_andmap_stays_gated() {
    assert_hof_curried_rejected("user_map2_via_andmap_stays_gated");
}

/// Annotated generic forwarder around `Result.map` at a curried callback —
/// map-family mirror of `and_map_forwarder_curried_is_refused_at_the_use`.
#[test]
fn map_annotated_forwarder_curried_is_refused_at_the_use() {
    assert_rejected_l0107("map_annotated_forwarder_curried_is_t0014");
}

/// GREEN twin: the same annotated map forwarder at an arity-1 callback stays
/// accepted — the forwarder's `b` binds `Int` at the external call site.
#[test]
fn map_annotated_forwarder_arity1_accepted() {
    assert_accepted_runs("map_annotated_forwarder_arity1_accepted", "42");
}

/// Boundary pin: `Result.andThen` carries NO obligation — its callback
/// result is `Con`-headed in the scheme itself (a curried callback is a
/// plain type mismatch), and a callback legitimately returning `Ok fn`
/// (arity-1 inner lambda) is sound end-to-end: the extracted function
/// computes 42. Guards against a future over-eager extension of
/// `StdlibKernel::hof_result_vars` to structurally-protected kernels.
#[test]
fn and_then_fn_payload_accepted() {
    assert_accepted_runs("and_then_fn_payload_accepted", "42");
}

// ── collection-element carrier + element-capability gate ─────────────────────

/// A stored `List (Int -> Int)` of functions is `Clone` (each element on the
/// `Arc<dyn Fn>` carrier), so it can be built, forwarded to a helper, and folded
/// to apply every function — then reused a second time. Builds and prints `37`.
#[test]
fn list_fn_reuse_accepted() {
    assert_accepted_runs("list_fn_reuse", "37");
}

/// A `Dict String (Int -> Int)` dispatch table: the VALUE stores a function on
/// the `Arc` carrier (the KEY stays a comparable `String`), so a looked-up
/// function is projected out and applied. Builds and prints `42`.
#[test]
fn dict_fn_dispatch_accepted() {
    assert_accepted_runs("dict_fn_dispatch", "42");
}

/// Narrowing regression: a function-carrying `List` element is `Clone`
/// (storable), but not comparable — `List.member` needs `==` on the element, so
/// it must fail closed at `ipe` time, never emit Rust `cargo` rejects. The
/// kernel's equality obligation refuses the function element at type-check
/// (IPE-T0001), ahead of the element-capability gate (IPE-L0134). Proves the
/// storable-element carrier flip did NOT open an unsound equality path.
#[test]
fn list_fn_member_stays_gated() {
    let root = repo_root();
    let (built, _out) = built_code(&root, "list_fn_member_gated");
    let code = match &built {
        Err(CliError::Pipeline { diag, .. }) => Some(diag.code()),
        _ => None,
    };
    assert_eq!(
        code,
        Some(ipe_diagnostics::IPE_T0001),
        "`List.member` over a function-carrying element must fail closed with \
         IPE-T0001 (a function is not equatable), got: {built:?}"
    );
}
