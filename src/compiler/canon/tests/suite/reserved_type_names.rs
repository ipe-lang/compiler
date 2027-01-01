//! A module cannot declare a type under a reserved built-in name (IPE-N0026),
//! and the code's explain page names every such name.

use std::collections::BTreeMap;

use ipe_canon::{ModuleOrigin, canonicalise_module_with_origin};
use ipe_diagnostics::{Diagnostic, NameError};
use ipe_intern::Interner;

/// The name a user module declaring `declaration` is refused for.
fn reserved_refusal(declaration: &str) -> Option<String> {
    let source = format!("module Lib.Probe exposing (unit)\n\n{declaration}\n\nunit = 1\n");
    let mut interner = Interner::new();
    let parsed = ipe_parse::parse_module(&source, &mut interner).ok()?;
    let expected = parsed.name.value.clone();
    match canonicalise_module_with_origin(
        &parsed,
        &expected,
        &BTreeMap::new(),
        ModuleOrigin::User,
        &mut interner,
    ) {
        Err(Diagnostic::Name {
            msg: NameError::ReservedBuiltinType { name },
            ..
        }) => Some(name.into()),
        _ => None,
    }
}

#[test]
fn a_reserved_name_is_refused_as_a_union_and_as_an_alias() {
    for (declaration, name) in [
        ("type Description = Short | Long", "Description"),
        ("type Request = Request", "Request"),
        ("type alias Description = { text : String }", "Description"),
        ("type alias Request = { path : String }", "Request"),
    ] {
        assert_eq!(
            reserved_refusal(declaration).as_deref(),
            Some(name),
            "{declaration}"
        );
    }
}

#[test]
fn the_explain_page_names_every_reserved_name() {
    let page = ipe_diagnostics::explain_page(ipe_diagnostics::IPE_N0026).unwrap_or_default();
    let missing: Vec<&str> = ipe_kernels::BUILTIN_TYPES
        .iter()
        .filter(|row| row.role().forbids_user_declaration())
        .map(ipe_kernels::BuiltinRow::name)
        .filter(|name| !page.contains(&format!("`{name}`")))
        .collect();
    assert!(missing.is_empty(), "IPE-N0026.md omits {missing:?}");
}
