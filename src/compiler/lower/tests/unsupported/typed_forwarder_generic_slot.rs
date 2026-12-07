//! A typed forwarder over a higher-order kernel, used at a function, is refused at the use.
//!
//! `mapIt : (a -> b) -> List a -> List b` over `List.map` type-checks: inside
//! it the kernel's callback result is the rigid `b`, which discharges the
//! callback duty, and its signature carries no hidden bound. A use whose
//! callback returns a function binds `b` to that function, and the
//! generic-slot gate refuses it as IPE-L0107 however the use is spelled.
//! These run the real front end (parse, canonicalise, infer) before lowering,
//! so each case also proves the type checker leaves the use to this gate.

use std::collections::BTreeMap;

use ipe_canon::{ModuleExports, ModuleOrigin, canonicalise_module_with_origin};
use ipe_diagnostics::{Code, IPE_L0107, IPE_L0142};
use ipe_intern::{Interner, Symbol};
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

/// The stdlib stubs the programs import, each a kernel binding exactly as
/// the shipped stdlib declares it.
const STUBS: [(&str, &str); 3] = [
    (
        "Ipe.List",
        "module Ipe.List exposing (map, length)\n\n\
         import Ipe.Ffi.Kernel as Kernel\n\n\
         map : (a -> b) -> List a -> List b\nmap = Kernel.kernel \"List_map\"\n\n\
         length : List a -> Int\nlength = Kernel.kernel \"List_length\"\n",
    ),
    (
        "Ipe.String",
        "module Ipe.String exposing (fromInt)\n\n\
         import Ipe.Ffi.Kernel as Kernel\n\n\
         fromInt : Int -> String\nfromInt = Kernel.kernel \"String_fromInt\"\n",
    ),
    (
        "Ipe.Io",
        "module Ipe.Io exposing (println)\n\n\
         import Ipe.Ffi.Kernel as Kernel\n\n\
         println : String -> Task Error ()\nprintln = Kernel.kernel \"Io_println\"\n",
    ),
];

/// What lowering `src` yields: `Ok(None)` when it lowers, `Ok(Some(code))`
/// when it is refused, and `Err(stage)` when an earlier stage refused it.
///
/// `src` is module `Main`, canonicalised over [`STUBS`] with their
/// embedded-stdlib origin and linked into one program, as a project build
/// links the modules it imports.
fn lowered_code(src: &str) -> Result<Option<Code>, &'static str> {
    let mut i = Interner::new();
    let mut exports: BTreeMap<Vec<Symbol>, ModuleExports> = BTreeMap::new();
    let mut modules = Vec::with_capacity(STUBS.len() + 1);
    for (dotted, source) in STUBS.iter().copied().chain([("Main", src)]) {
        let path = dotted
            .split('.')
            .map(|seg| i.intern(seg))
            .collect::<Result<Vec<Symbol>, _>>()
            .map_err(|_| "intern")?;
        let origin = if dotted == "Main" {
            ModuleOrigin::User
        } else {
            ModuleOrigin::EmbeddedStdlib
        };
        let parsed = ipe_parse::parse_module(source, &mut i).map_err(|_| "parse")?;
        let (module, exported) =
            canonicalise_module_with_origin(&parsed, &path, &exports, origin, &mut i)
                .map_err(|_| "canonicalise")?;
        exports.insert(path, exported);
        modules.push(module);
    }
    let entry = modules.last().map(|m| m.name.clone()).ok_or("no module")?;
    let linked = ipe_canon::link::link(entry, modules, &i).map_err(|_| "link")?;
    let types = ipe_types::infer(&linked, &mut i).map_err(|_| "infer")?;
    Ok(lower(&linked, &types, &mut i, "", "", Roots::Entry)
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

/// A signature's `any` at a strict kernel's callback result type-checks as
/// a generic, so the return-position `any` no argument determines is
/// refused here, at lowering, as IPE-L0142.
#[test]
fn typed_any_at_a_strict_callback_result_is_refused() {
    let src = format!(
        "{PRELUDE}go : List any -> List any\ngo xs =\n    List.map (\\x -> x) xs\n\n\
         main =\n    Io.println (String.fromInt (List.length (go [ 1, 2 ])))\n"
    );
    assert_eq!(lowered_code(&src), Ok(Some(IPE_L0142)), "{src}");
}
