//! The stdlib members a newcomer reaches for first carry prose that states
//! their contract.

use ipe_docs::stdlib_docs::{ExportDoc, extract_module_doc};
use ipe_stdlib::{COMPILED_STD_MODULES, MODULES};

/// The exports of the embedded module `dotted`.
fn exports(dotted: &str) -> Vec<ExportDoc> {
    let source = MODULES
        .iter()
        .map(|m| (m.name, m.source))
        .chain(COMPILED_STD_MODULES.iter().map(|m| (m.dotted, m.source)))
        .find(|(name, _)| *name == dotted)
        .map(|(_, source)| source);
    assert!(source.is_some(), "{dotted} is not an embedded module");
    source.map_or_else(Vec::new, |src| extract_module_doc(dotted, src).exports)
}

/// The doc of `dotted.name`, empty when the member has none.
fn doc_of(dotted: &str, name: &str) -> String {
    exports(dotted)
        .into_iter()
        .find(|e| e.name == name)
        .and_then(|e| e.doc)
        .unwrap_or_default()
}

#[test]
fn every_test_member_is_documented() {
    let all = exports("Ipe.Test");
    assert!(!all.is_empty(), "Ipe.Test exports nothing");
    let bare: Vec<&str> = all
        .iter()
        .filter(|e| e.doc.is_none())
        .map(|e| e.name.as_str())
        .collect();
    assert!(bare.is_empty(), "Ipe.Test members without prose: {bare:?}");
}

#[test]
fn test_equal_states_which_argument_is_expected() {
    let doc = doc_of("Ipe.Test", "equal");
    assert!(doc.contains("equal expected actual"), "{doc}");
}
