//! Drift gate: [`StdlibKernel::runtime_bounds`] equals the bounds the runtime's signatures put on each kernel.
//!
//! The lowerer proves a kernel's runtime bounds at every concrete instance
//! from the table alone, so a runtime `Clone`/`PartialEq`/`Sync` bound the
//! table misses lets `ipe` accept a program whose emitted crate fails
//! `cargo build` with E0277. This test parses every `.rs` file under the
//! runtime source root with `syn` and, for each kernel, reads every bare
//! `pub fn` named its `runtime_fn` — every `cfg` variant (the native and the
//! `wasm` pub/sub, say), taking the union of their bounds so one target's
//! refusal is every target's.
//!
//! * **Forward** — each `Clone`/`PartialEq`/`Eq`/`Sync` bound on a runtime
//!   generic is declared. A generic the runtime also bounds `Ord`,
//!   `PartialOrd` or `Hash` is a `comparable` scheme variable, which the type
//!   checker proves before lowering (every comparable carrier copies,
//!   compares and is shared), so it is skipped; a closure-bound generic
//!   (`F: Fn(..)`) is a function argument, not a value. A `Sync` bound on an
//!   argument listed in [`StdlibKernel::sync_captured_args`] is declared there.
//! * **Positional** — when the runtime function takes exactly the kernel's
//!   arity of parameters, a parameter typed as a bare generic at a scheme
//!   argument that is the variable `v` must find its bounds on `v`'s row. Any
//!   other parameter shape (`Vec<T>`, `Element<M>`, a record expanded into
//!   several parameters) is checked at the set level only; the per-family
//!   refusal tests in `ipe-cli`'s `golden_list_repeat_clone_seal` cover it end
//!   to end. A runtime function taking another count than the arity is
//!   refused unless its call is listed in `REWRITTEN_CALLS` with the count it
//!   takes.
//! * **Reverse** — each declared bound is carried by some runtime generic, so
//!   a stale row fails. A kernel whose `runtime_fn` names no bare `pub fn` (a
//!   template-emitted or intercepted kernel; the runtime crate's
//!   `tests/symbol_resolution.rs` owns that list) must declare no row.

use std::collections::BTreeMap;

use ipe_kernels::{RuntimeBounds, StdlibKernel};

use crate::runtime_agreement::{
    REWRITTEN_CALLS, Scan, Signature, arity_disagreements, declared_on, spells_generic_fn,
    stale_bounds, undeclared_bounds, unread_generics,
};

/// The runtime source as the checker reads it.
fn runtime_scan() -> Result<Scan, String> {
    crate::runtime_agreement::runtime_scan(&crate::runtime_src_root())
}

/// Every bare runtime `pub fn`, by name, with each `cfg` variant's signature.
fn runtime_signatures() -> Result<BTreeMap<String, Vec<Signature>>, String> {
    runtime_scan().map(|scan| scan.signatures)
}

#[test]
fn every_runtime_bound_is_declared() {
    let scan = runtime_scan().expect("the runtime source must parse");
    let failures = undeclared_bounds(&scan);
    assert!(
        failures.is_empty(),
        "a runtime bound is missing from `StdlibKernel::runtime_bounds`:\n{}",
        failures.join("\n")
    );
}

#[test]
fn every_declared_bound_has_a_runtime_generic() {
    let scan = runtime_scan().expect("the runtime source must parse");
    let failures = stale_bounds(&scan);
    assert!(
        failures.is_empty(),
        "a `StdlibKernel::runtime_bounds` row is stale:\n{}",
        failures.join("\n")
    );
}

/// A kernel whose runtime function the scan cannot read has no generic definition there.
///
/// The forward check passes over a kernel whose `runtime_fn` is no bare
/// `pub fn` (a method, a function a macro body defines). Such a function
/// spelled with type parameters anywhere in the runtime source carries bounds
/// the scan never reads, so it is refused here.
#[test]
fn no_unscanned_runtime_fn_is_generic() {
    let scan = runtime_scan().expect("the runtime source must parse");
    let unread = unread_generics(&scan);
    assert!(unread.is_empty(), "{}", unread.join("\n"));
}

#[test]
fn the_generic_spelling_check_reads_both_forms() {
    assert!(spells_generic_fn("pub fn f<T: Clone>(x: T) {}", "f"));
    assert!(spells_generic_fn("pub fn f(x: impl Clone) {}", "f"));
    assert!(!spells_generic_fn("pub fn f(x: i64) {}", "f"));
    assert!(!spells_generic_fn("pub fn fg<T>(x: T) {}", "f"));
}

/// The scan reads real signatures: `list_repeat` is found and its element generic copies.
#[test]
fn the_scan_reads_list_repeat() {
    let scanned = runtime_signatures().expect("the runtime source must parse");
    let repeat = scanned.get(StdlibKernel::ListRepeat.def().runtime_fn);
    assert!(
        repeat.is_some_and(|signatures| {
            signatures.iter().any(|signature| {
                signature
                    .generics
                    .values()
                    .any(|generic| generic.bounds.contains(RuntimeBounds::CLONE))
            })
        }),
        "the scan must find `list_repeat` with a `Clone` element"
    );
    assert!(
        declared_on(StdlibKernel::ListRepeat, 0).contains(RuntimeBounds::CLONE),
        "`List.repeat` copies its element"
    );
}

/// A variable only a record argument carries is reached, not positionally aligned.
#[test]
fn a_record_only_variable_is_reached() {
    let shape = StdlibKernel::TerminalAppScreen
        .scheme_shape()
        .expect("`Terminal.app.screen` has a scheme shape");
    assert!(!ipe_kernels::shape_aligns_var(shape, 0));
    assert!(ipe_kernels::shape_reaches_var(shape, 0));
    assert!(!ipe_kernels::shape_reaches_var(shape, 9));
}

/// A kernel's arity is the parameter count of the runtime function its call reaches.
///
/// `ipe` saturates a kernel call to its registry arity and the backend emits
/// that many arguments, so a runtime function taking another count fails
/// `cargo build` after `ipe` accepted the program. Only the calls listed in
/// [`REWRITTEN_CALLS`] pass a different, pinned count.
#[test]
fn every_kernel_arity_is_its_runtime_parameter_count() {
    let scanned = runtime_signatures().expect("the runtime source must parse");
    let failures = arity_disagreements(&scanned, |kernel| usize::from(kernel.def().arity));
    assert!(
        failures.is_empty(),
        "a kernel's arity disagrees with its runtime function:\n{}",
        failures.join("\n")
    );
}

/// A wrong registry arity is refused, for a uniform call and for a rewritten one alike.
#[test]
fn a_planted_wrong_arity_is_refused() {
    let scanned = runtime_signatures().expect("the runtime source must parse");
    let uniform = arity_disagreements(&scanned, |kernel| {
        let arity = usize::from(kernel.def().arity);
        if kernel == StdlibKernel::StringFromInt {
            arity.saturating_add(1)
        } else {
            arity
        }
    });
    assert!(
        uniform.iter().any(|f| f.starts_with("StringFromInt:")),
        "a wrong uniform arity must be refused: {uniform:?}"
    );
    let rewritten = arity_disagreements(&scanned, |kernel| {
        if kernel == StdlibKernel::TaskLoop {
            4
        } else {
            usize::from(kernel.def().arity)
        }
    });
    assert!(
        rewritten.iter().any(|f| f.starts_with("TaskLoop:")),
        "a rewritten row equal to the arity must be refused: {rewritten:?}"
    );
}

#[test]
fn every_rewritten_row_is_listed_once() {
    for (at, (kernel, _, _)) in REWRITTEN_CALLS.iter().enumerate() {
        let later = REWRITTEN_CALLS
            .iter()
            .skip(at.saturating_add(1))
            .any(|(k, _, _)| k == kernel);
        assert!(!later, "{kernel:?} is listed twice");
    }
}

/// `sends_instances` is exactly "a wasm-visible runtime signature bounds a value generic `Send`".
#[test]
fn every_wasm_send_bound_is_declared() {
    let scanned = runtime_signatures().expect("the runtime source must parse");
    let mut failures = Vec::new();
    for &kernel in StdlibKernel::ALL {
        let sends = scanned
            .get(kernel.def().runtime_fn)
            .is_some_and(|signatures| {
                signatures
                    .iter()
                    .filter(|signature| signature.wasm_visible)
                    .flat_map(|signature| signature.generics.values())
                    .any(|generic| generic.send && !generic.closure)
            });
        if sends != kernel.sends_instances() {
            failures.push(format!("{kernel:?} {sends}"));
        }
    }
    assert!(
        failures.is_empty(),
        "`StdlibKernel::sends_instances` disagrees with the runtime:\n{}",
        failures.join("\n")
    );
}
