//! A `let` never rebinds a name already in scope, and a binding sees only the
//! bindings above it.
//!
//! The refusal covers a name bound earlier in the same `let`, by an outer
//! `let`, by a function or lambda parameter, or by a `case` branch. Sibling
//! scopes, a lambda parameter and a `case` binder stay free to reuse a name.

use std::collections::BTreeMap;

use ipe_canon::canonicalise_module;
use ipe_diagnostics::{DResult, Diagnostic, NameError};
use ipe_intern::Interner;

/// Canonicalise the single module `src`.
fn canonicalise(src: &str) -> DResult<()> {
    let mut interner = Interner::new();
    let parsed = ipe_parse::parse_module(src, &mut interner)?;
    let expected = parsed.name.value.clone();
    canonicalise_module(&parsed, &expected, &BTreeMap::new(), &mut interner).map(|_| ())
}

/// A module whose one definition is `def`.
fn module(def: &str) -> String {
    format!("module Main exposing (..)\n\n{def}\n")
}

#[test]
fn let_rebind_refused() {
    for (def, rebound) in [
        // Earlier in the same `let`.
        (
            "v =\n    let\n        x = 1\n        x = x\n    in\n    x",
            "x",
        ),
        // A function parameter.
        ("f n =\n    let\n        n = n\n    in\n    n", "n"),
        // An outer `let`.
        (
            "v =\n    let\n        x = 1\n    in\n    let\n        x = 2\n    in\n    x",
            "x",
        ),
        // A lambda parameter.
        (
            "f =\n    \\y ->\n        let\n            y = 1\n        in\n        y",
            "y",
        ),
        // A `case` binder.
        (
            "f m =\n    case m of\n        w ->\n            let\n                w = 1\n            in\n            w",
            "w",
        ),
        // A destructuring leaf.
        (
            "v =\n    let\n        a = 1\n        ( a, b ) = ( 2, 3 )\n    in\n    b",
            "a",
        ),
        // A `do` statement.
        (
            "v t =\n    do\n        x = 1\n        x = 2\n        t x",
            "x",
        ),
    ] {
        let result = canonicalise(&module(def));
        assert!(
            matches!(
                &result,
                Err(Diagnostic::Name {
                    msg: NameError::LetRebinding { name, .. },
                    ..
                }) if &**name == rebound
            ),
            "`{def}` rebinds `{rebound}` and must be refused with IPE-N0054, got {result:?}"
        );
    }
}

#[test]
fn let_used_before_bound_refused() {
    for def in [
        // A later binding of the same `let`.
        "v =\n    let\n        y = x\n        x = 5\n    in\n    y",
        // The binding itself.
        "v =\n    let\n        x = x\n    in\n    x",
    ] {
        let result = canonicalise(&module(def));
        assert!(
            matches!(
                &result,
                Err(Diagnostic::Name {
                    msg: NameError::LetUsedBeforeBound { name, .. },
                    ..
                }) if &**name == "x"
            ),
            "`{def}` uses `x` before binding it and must be refused with IPE-N0055, got {result:?}"
        );
    }
}

#[test]
fn a_name_bound_nowhere_stays_not_found() {
    let result = canonicalise(&module(
        "v =\n    let\n        y = missing\n        x = 5\n    in\n    y",
    ));
    assert!(
        matches!(
            &result,
            Err(Diagnostic::Name {
                msg: NameError::ValueNotFound { .. },
                ..
            })
        ),
        "a name no binding introduces stays IPE-N0001, got {result:?}"
    );
}

#[test]
fn reuse_outside_a_let_rebinding_is_accepted() {
    for def in [
        // Sibling scopes.
        "v p =\n    if p then\n        let\n            x = 1\n        in\n        x\n\n    else\n        let\n            x = 2\n        in\n        x",
        // A lambda parameter reusing a `let` name.
        "v =\n    let\n        x = 1\n    in\n    \\x -> x",
        // A `case` binder reusing a parameter.
        "f m =\n    case m of\n        m ->\n            m",
        // A `let` name matching a top-level definition.
        "x =\n    1\n\nv =\n    let\n        x = 2\n    in\n    x",
    ] {
        let result = canonicalise(&module(def));
        assert!(result.is_ok(), "`{def}` must be accepted, got {result:?}");
    }
}
