//! A typed forwarder over a higher-order kernel, used at a function, is refused at the use.
//!
//! `mapIt : (a -> b) -> List a -> List b` over `List.map` type-checks: inside
//! it the kernel's callback result is the rigid `b`, which discharges the
//! callback duty, and its signature carries no hidden bound. A use whose
//! callback returns a function binds `b` to that function, and the
//! generic-slot gate refuses it as IPE-L0107 however the use is spelled.
//! These run the real front end (parse, canonicalise, infer) before lowering,
//! so each case also proves the type checker leaves the use to this gate.

use ipe_diagnostics::{Code, IPE_L0107};
use ipe_intern::Interner;
use ipe_lower::{Roots, lower};

/// The program prefix every case shares: the typed forwarder and a two-argument function.
const PRELUDE: &str = "module Main exposing (main)\n\n\
     import Ipe.Io as Io\n\
     import Ipe.List as List\n\
     import Ipe.String as String\n\n\
     mapIt : (a -> b) -> List a -> List b\n\
     mapIt f xs =\n    List.map f xs\n\n\
     add : Int -> Int -> Int\n\
     add x y =\n    x + y\n\n";

/// What lowering `src` yields: `Ok(None)` when it lowers, `Ok(Some(code))`
/// when it is refused, and `Err(stage)` when an earlier stage refused it.
fn lowered_code(src: &str) -> Result<Option<Code>, &'static str> {
    let mut i = Interner::new();
    let parsed = ipe_parse::parse_module(src, &mut i).map_err(|_| "parse")?;
    let m = ipe_canon::canonicalise(&parsed, &mut i).map_err(|_| "canonicalise")?;
    let types = ipe_types::infer(&m, &mut i).map_err(|_| "infer")?;
    Ok(lower(&m, &types, &mut i, "", "", Roots::Entry)
        .err()
        .map(|(d, _)| d.code()))
}

/// `main` printing the length of `expr`.
fn program(expr: &str) -> String {
    format!("{PRELUDE}main =\n    Io.println (String.fromInt (List.length ({expr})))\n")
}

/// Every spelling of a function reaching the forwarder's `b` is IPE-L0107.
#[test]
fn typed_strict_forwarder_at_a_function_is_refused() {
    let cases = [
        ("named function", program("mapIt add [ 1, 2 ]")),
        ("curried lambda", program("mapIt (\\x y -> x + y) [ 1, 2 ]")),
        ("eta lambda", program("mapIt (\\x -> add x) [ 1, 2 ]")),
        (
            "point-free alias",
            program("let\n        m = mapIt\n    in\n    m add [ 1, 2 ]"),
        ),
        (
            "partial application",
            program("let\n        g = mapIt add\n    in\n    g [ 1, 2 ]"),
        ),
        ("pipeline", program("[ 1, 2 ] |> mapIt add")),
        (
            "reified as a value",
            format!(
                "{PRELUDE}applyTo : ((Int -> Int -> Int) -> List Int -> List (Int -> Int)) -> Int\n\
                 applyTo f =\n    List.length (f add [ 1, 2 ])\n\n\
                 main =\n    Io.println (String.fromInt (applyTo mapIt))\n"
            ),
        ),
    ];
    for (what, src) in cases {
        let got = lowered_code(&src);
        assert_eq!(
            got,
            Ok(Some(IPE_L0107)),
            "{what}: a function at the forwarder's generic slot must be IPE-L0107\n{src}"
        );
    }
}

/// The same forwarder at a plain callback lowers.
#[test]
fn typed_strict_forwarder_at_a_plain_callback_lowers() {
    let src = program("mapIt (\\x -> x + 1) [ 1, 2 ]");
    assert_eq!(lowered_code(&src), Ok(None), "{src}");
}
