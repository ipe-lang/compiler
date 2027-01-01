//! An unresolved name is answered with the stdlib modules that export it, when
//! this module does not import them: IPE-N0005 for a qualified member,
//! IPE-N0001 for a bare value.

use std::collections::BTreeMap;

use ipe_canon::{ModuleCatalog, ModuleExports, ModuleOrigin, canonicalise_module_in_project};
use ipe_diagnostics::{DResult, Diagnostic, HelpLine, NameError};
use ipe_intern::{Interner, Symbol};

/// Canonicalise the one-module program `imports` + `decl`.
fn run(imports: &str, decl: &str) -> DResult<()> {
    let src = format!("module Main exposing (..)\n\n{imports}\n\n{decl}\n");
    let mut interner = Interner::new();
    let parsed = ipe_parse::parse_module(&src, &mut interner)?;
    let expected = parsed.name.value.clone();
    let deps: BTreeMap<Vec<Symbol>, &ModuleExports> = BTreeMap::new();
    canonicalise_module_in_project(
        &parsed,
        &expected,
        &deps,
        &ModuleCatalog::new(std::iter::empty()),
        ModuleOrigin::User,
        &mut interner,
    )
    .map(|_| ())
}

/// What the IPE-N0005 refusal of a program says about the missing member.
#[derive(Debug, PartialEq, Eq)]
enum Hint {
    /// The program is not refused with IPE-N0005.
    NotRefused,
    /// The refusal names no other module.
    NoHome,
    /// The refusal names this module and the qualifier its import binds.
    Home(String, String),
}

fn hint(imports: &str, decl: &str) -> Hint {
    match run(imports, decl) {
        Err(Diagnostic::Name {
            msg: NameError::NoSuchMember { elsewhere, .. },
            ..
        }) => elsewhere.map_or(Hint::NoHome, |home| {
            Hint::Home(home.module.into(), home.qualifier.into())
        }),
        _ => Hint::NotRefused,
    }
}

fn home(module: &str, qualifier: &str) -> Hint {
    Hint::Home(module.to_owned(), qualifier.to_owned())
}

#[test]
fn a_member_of_one_compiled_module_names_it() {
    let got = hint("import Ipe.Db as Db", "x =\n    Db.unsafeQuery");
    assert_eq!(got, home("Ipe.Db.Unsafe", "Unsafe"));
}

#[test]
fn a_member_of_one_kernel_module_names_it() {
    let got = hint("import Ipe.Crypto", "x =\n    Crypto.notBefore");
    assert_eq!(got, home("Ipe.Jwt", "Jwt"));
}

#[test]
fn a_type_of_one_module_names_it() {
    let got = hint(
        "import Ipe.Crypto",
        "x : Crypto.Currency -> Int\nx _ =\n    1",
    );
    assert_eq!(got, home("Ipe.Money", "Money"));
}

#[test]
fn a_member_no_module_exports_names_none() {
    let got = hint("import Ipe.Crypto", "x =\n    Crypto.zzzNothing");
    assert_eq!(got, Hint::NoHome);
}

#[test]
fn a_member_two_modules_export_names_none() {
    let got = hint("import Ipe.Crypto", "x =\n    Crypto.map");
    assert_eq!(got, Hint::NoHome);
}

#[test]
fn an_already_imported_module_is_not_offered() {
    let got = hint(
        "import Ipe.Crypto\nimport Ipe.Jwt as Tokens",
        "x =\n    Crypto.notBefore",
    );
    assert_eq!(got, Hint::NoHome);
}

/// The modules an IPE-N0001 refusal of `decl` lists, sorted; `None` when the
/// program is not refused with IPE-N0001.
fn bare_homes(imports: &str, decl: &str) -> Option<Vec<String>> {
    match run(imports, decl) {
        Err(Diagnostic::Name {
            msg: NameError::ValueNotFound { exporters, .. },
            ..
        }) => {
            let mut modules: Vec<String> = exporters
                .iter()
                .map(|home| String::from(&*home.module))
                .collect();
            modules.sort();
            Some(modules)
        }
        _ => None,
    }
}

#[test]
fn a_bare_name_lists_every_module_that_exports_it() {
    let got = bare_homes("", "x =\n    round 2.5");
    assert_eq!(
        got,
        Some(vec!["Ipe.Decimal".to_owned(), "Ipe.Math".to_owned()])
    );
}

#[test]
fn a_bare_name_no_module_exports_lists_none() {
    let got = bare_homes("", "x =\n    zzzNothing");
    assert_eq!(got, Some(Vec::new()));
}

#[test]
fn a_bare_name_of_one_module_lists_it() {
    let got = bare_homes("", "x =\n    notBefore");
    assert_eq!(got, Some(vec!["Ipe.Jwt".to_owned()]));
}

#[test]
fn a_bare_name_with_an_imported_exporter_lists_none() {
    let got = bare_homes("import Ipe.Jwt as Tokens", "x =\n    notBefore");
    assert_eq!(got, Some(Vec::new()));
}

#[test]
fn the_bare_help_writes_each_qualified_name() {
    let help = run("", "x =\n    round 2.5")
        .err()
        .map(|refused| refused.help());
    assert!(
        matches!(
            help.as_deref(),
            Some([HelpLine::Note(note), ..])
                if note.contains("`Math.round` (`import Ipe.Math`)")
                    && note.contains("`Decimal.round` (`import Ipe.Decimal`)")
        ),
        "{help:?}"
    );
}

#[test]
fn the_help_writes_the_import_and_the_qualified_name() {
    let help = run("import Ipe.Crypto", "x =\n    Crypto.notBefore")
        .err()
        .map(|refused| refused.help());
    assert!(
        matches!(
            help.as_deref(),
            Some([HelpLine::Note(note), ..])
                if note.contains("add `import Ipe.Jwt`") && note.contains("`Jwt.notBefore`")
        ),
        "{help:?}"
    );
}
