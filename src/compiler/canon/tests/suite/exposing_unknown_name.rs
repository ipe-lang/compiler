//! Every item of a `module` line's `exposing` list names a declaration of that
//! module, or canon refuses it at the item (IPE-N0062).

use std::collections::BTreeMap;

use ipe_canon::{ModuleExports, ModuleOrigin, canonicalise_module_with_origin};
use ipe_diagnostics::{CtorWithheld, DResult, Diagnostic, ExposedFault, NameError};
use ipe_intern::{Interner, Symbol};

const ORIGINS: [ModuleOrigin; 2] = [ModuleOrigin::User, ModuleOrigin::EmbeddedStdlib];

const SHAPES: &str = "module Lib.Shapes exposing (Shape(..), unit)\n\n\
                      type Shape = Circle | Square\n\n\
                      unit : Shape\n\
                      unit = Circle\n";

/// The declarations every subject module shares.
const DECLARATIONS: &str = "type Shape = Circle | Square\n\n\
                            type alias Point = { x : Int }\n\n\
                            greeting : String\n\
                            greeting = \"hi\"\n";

/// Canonicalise `sources` in order under `origin`, each against the exports of
/// every module before it; returns the last module's exports.
fn exports_of(sources: &[&str], origin: ModuleOrigin) -> DResult<Option<ModuleExports>> {
    let mut interner = Interner::new();
    let mut deps: BTreeMap<Vec<Symbol>, ModuleExports> = BTreeMap::new();
    let mut last = None;
    for src in sources {
        let parsed = ipe_parse::parse_module(src, &mut interner)?;
        let expected = parsed.name.value.clone();
        let (_, exports) =
            canonicalise_module_with_origin(&parsed, &expected, &deps, origin, &mut interner)?;
        deps.insert(exports.path.clone(), exports.clone());
        last = Some(exports);
    }
    Ok(last)
}

/// The IPE-N0062 refusal of `sources`: the refused name, the source text at the
/// start of its span, and why.
fn refusal(sources: &[&str], origin: ModuleOrigin) -> Option<(String, bool, ExposedFault)> {
    let subject = sources.last()?;
    let Err(Diagnostic::Name {
        span,
        msg: NameError::ExposedUnknown { name, fault },
    }) = exports_of(sources, origin)
    else {
        return None;
    };
    let at_item = subject
        .get(span.lo as usize..)
        .is_some_and(|rest| rest.starts_with(&*name));
    Some((name.into(), at_item, *fault))
}

/// The subject module under `origin`, in the namespace that origin may declare.
fn subject(origin: ModuleOrigin, exposing: &str) -> String {
    let name = match origin {
        ModuleOrigin::EmbeddedStdlib => "Ipe.Probe",
        _ => "Lib.Probe",
    };
    format!("module {name} exposing ({exposing})\n\n{DECLARATIONS}")
}

#[test]
fn an_undeclared_value_is_refused_at_the_item() {
    for origin in ORIGINS {
        let got = refusal(&[&subject(origin, "greeting, greting")], origin);
        assert!(
            matches!(
                &got,
                Some((name, true, ExposedFault::Absent { suggestions }))
                    if name == "greting" && suggestions.names().any(|n| n == "greeting")
            ),
            "{origin:?}: {got:?}"
        );
    }
}

#[test]
fn an_undeclared_type_is_refused_at_the_item() {
    for origin in ORIGINS {
        let got = refusal(&[&subject(origin, "greeting, Sahpe")], origin);
        assert!(
            matches!(
                &got,
                Some((name, true, ExposedFault::Absent { .. })) if name == "Sahpe"
            ),
            "{origin:?}: {got:?}"
        );
    }
}

#[test]
fn a_constructor_exposed_on_its_own_names_its_type() {
    for origin in ORIGINS {
        let got = refusal(&[&subject(origin, "greeting, Circle")], origin);
        assert!(
            matches!(
                &got,
                Some((name, true, ExposedFault::Constructor { type_name }))
                    if name == "Circle" && &**type_name == "Shape"
            ),
            "{origin:?}: {got:?}"
        );
    }
}

#[test]
fn a_constructor_clause_naming_an_unknown_constructor_is_refused() {
    for origin in ORIGINS {
        let got = refusal(&[&subject(origin, "Shape(Circle, Triangle)")], origin);
        assert!(
            matches!(
                &got,
                Some((name, true, ExposedFault::Constructors(CtorWithheld::Unknown { ctor, .. })))
                    if name == "Shape" && &**ctor == "Triangle"
            ),
            "{origin:?}: {got:?}"
        );
    }
}

#[test]
fn a_constructor_clause_on_an_alias_is_refused() {
    for origin in ORIGINS {
        let got = refusal(&[&subject(origin, "Point(..)")], origin);
        assert!(
            matches!(
                &got,
                Some((name, true, ExposedFault::Constructors(CtorWithheld::Alias)))
                    if name == "Point"
            ),
            "{origin:?}: {got:?}"
        );
    }
}

#[test]
fn exposing_an_imported_type_is_refused() {
    let facade = "module Lib.Facade exposing (Shape)\n\n\
                  import Lib.Shapes exposing (Shape(..))\n";
    let got = refusal(&[SHAPES, facade], ModuleOrigin::User);
    assert!(
        matches!(
            &got,
            Some((name, true, ExposedFault::Imported { from }))
                if name == "Shape" && &**from == "Lib.Shapes"
        ),
        "{got:?}"
    );
}

#[test]
fn exposing_an_imported_value_is_refused() {
    let facade = "module Lib.Facade exposing (unit)\n\n\
                  import Lib.Shapes exposing (unit)\n";
    let got = refusal(&[SHAPES, facade], ModuleOrigin::User);
    assert!(
        matches!(
            &got,
            Some((name, true, ExposedFault::Imported { from }))
                if name == "unit" && &**from == "Lib.Shapes"
        ),
        "{got:?}"
    );
}

#[test]
fn a_list_of_own_declarations_is_accepted() {
    for origin in ORIGINS {
        let got = exports_of(&[&subject(origin, "greeting, Shape(..), Point")], origin);
        assert!(
            matches!(
                &got,
                Ok(Some(exports))
                    if exports.values.len() == 2
                        && exports.types.len() == 1
                        && exports.ctors.len() == 2
                        && exports.aliases.len() == 1
            ),
            "{origin:?}: {got:?}"
        );
    }
}
