//! A function filling a union parameter that a constructor field holds inside
//! an arrow or a `Maybe`/`Result` payload is IPE-L0107: the emitted generic
//! field and the function value disagree, so `cargo` would reject the program.
//! No generic function is involved, so no generic-slot gate sees these.

use ipe_diagnostics::IPE_L0107;

use super::typed_forwarder_generic_slot::lowered_code;

/// The program prefix: a two-argument function to fill the parameter with.
const PRELUDE: &str = "module Main exposing (main)\n\n\
     import Ipe.Io as Io\n\n\
     add : Int -> Int -> Int\n\
     add x y =\n    x + y\n\n";

/// A `main` that prints a constant, after `decls`.
fn program(decls: &str) -> String {
    format!("{PRELUDE}{decls}\n\nmain =\n    Io.println \"ok\"\n")
}

/// Every wrapper shape around the refused position is IPE-L0107.
#[test]
fn a_function_at_a_parameter_under_an_arrow_or_payload_is_refused() {
    let cases = [
        (
            "arrow result",
            "type P a\n    = P (Int -> a)\n\n\
             p : P (Int -> Int)\np =\n    P (\\n -> add n)",
        ),
        (
            "arrow parameter",
            "type P a\n    = P (a -> Int)\n\n\
             p : P (Int -> Int)\np =\n    P (\\_ -> 1)",
        ),
        (
            "arrow inside a record field",
            "type P a\n    = P { run : Int -> a }\n\n\
             p : P (Int -> Int)\np =\n    P { run = \\n -> add n }",
        ),
        (
            "arrow inside a tuple inside a list",
            "type P a\n    = P (List ( Int, Int -> a ))\n\n\
             p : P (Int -> Int)\np =\n    P []",
        ),
        (
            "maybe payload",
            "type P a\n    = P (Maybe a)\n\n\
             p : P (Int -> Int -> Int)\np =\n    P (Just add)",
        ),
        (
            "destructured only",
            "type P a\n    = P (Int -> a)\n    | Q\n\n\
             pick : P (Int -> Int) -> Int\npick x =\n    case x of\n        \
             P g ->\n            g 1 2\n\n        Q ->\n            0",
        ),
        (
            "nested in another union",
            "type P a\n    = P (Int -> a)\n\n\
             type W b\n    = W (P b)\n\n\
             w : W (Int -> Int)\nw =\n    W (P (\\n -> add n))",
        ),
    ];
    let admitted: Vec<_> = cases
        .iter()
        .map(|(what, decls)| (what, program(decls)))
        .filter(|(_, src)| lowered_code(src) != Ok(Some(IPE_L0107)))
        .map(|(what, src)| format!("{what}: {:?}\n{src}", lowered_code(&src)))
        .collect();
    assert!(
        admitted.is_empty(),
        "must be IPE-L0107:\n{}",
        admitted.join("\n")
    );
}

/// Accepted controls: a parameter held directly or in a list, an arrow over
/// concrete types beside the parameter, and a refused position filled with a
/// plain value.
#[test]
fn a_function_at_a_direct_parameter_and_a_plain_value_under_an_arrow_lower() {
    let cases = [
        "type B a\n    = B a (List a)\n\nb : B (Int -> Int -> Int)\nb =\n    B add [ add ]",
        "type P a\n    = P (Int -> a)\n\np : P Int\np =\n    P (\\n -> n)",
        "type F a\n    = F (Int -> Maybe Int) a\n\n\
         f : F (Int -> Int -> Int)\nf =\n    F (\\n -> Just n) add",
    ];
    for decls in cases {
        let src = program(decls);
        assert_eq!(lowered_code(&src), Ok(None), "{src}");
    }
}
