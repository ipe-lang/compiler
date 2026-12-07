//! Class gate: `Test.equal` and `Test.notEqual` declare the class their bodies owe.
//!
//! Both bodies compare their two arguments (`==`, `/=`) and render them
//! (`errorToString`), so each argument owes equality and display: the
//! `equatable` class. The annotation must spell one `equatable` variable at
//! both argument positions, so a caller passing a function or two different
//! types is refused at the call, never inside the library body.

use ipe_intern::Interner;
use ipe_syntax::TypeAnnotation;

/// The veneer source, read at compile time so the test is hermetic.
const TEST_IPE: &str = include_str!("../../../../stdlib/Ipe/Test.ipe");

/// The comparing assertions in `Test.ipe`.
const COMPARING: &[&str] = &["equal", "notEqual"];

/// The variable spellings of a two-argument annotation's argument positions.
fn argument_spellings(interner: &Interner, ann: &TypeAnnotation) -> Option<[String; 2]> {
    let TypeAnnotation::TLambda(first, rest) = ann else {
        return None;
    };
    let TypeAnnotation::TLambda(second, _) = rest.as_ref() else {
        return None;
    };
    let spell = |arg: &TypeAnnotation| match arg {
        TypeAnnotation::TVar(sym) => interner.resolve(*sym).map(str::to_owned),
        _ => None,
    };
    Some([spell(first)?, spell(second)?])
}

/// `Test.equal` and `Test.notEqual` spell one `equatable` variable at both arguments.
#[test]
fn comparing_assertions_declare_equatable() {
    let mut interner = Interner::new();
    let module = ipe_parse::parse_module(TEST_IPE, &mut interner)
        .expect("Test.ipe must parse without errors");

    let mut failures: Vec<String> = Vec::new();
    for &fn_name in COMPARING {
        let ann = module
            .values
            .iter()
            .map(|loc| &loc.value)
            .find(|v| interner.resolve(v.name.value) == Some(fn_name))
            .and_then(|v| v.type_annotation.as_ref());
        let Some(ann) = ann else {
            failures.push(format!("{fn_name}: no annotated value in Test.ipe"));
            continue;
        };
        let spellings = argument_spellings(&interner, &ann.value);
        let expected = ["equatable".to_owned(), "equatable".to_owned()];
        if spellings.as_ref() != Some(&expected) {
            failures.push(format!(
                "{fn_name}: argument variables {spellings:?}, expected {expected:?}"
            ));
        }
    }

    assert!(
        failures.is_empty(),
        "Test veneer class divergence:\n{}",
        failures.join("\n")
    );
}
