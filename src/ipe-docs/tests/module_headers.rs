//! Every stdlib module opens with prose for its users: the module doc is
//! attached to `module`, no doc comment is stranded above it, and it names no
//! compiler internals.

use ipe_docs::stdlib_docs::extract_module_doc;
use ipe_stdlib::{COMPILED_STD_MODULES, DOC_ONLY_MODULES, MODULES};

/// Words that describe how the compiler builds a module, not how to use it.
const CONTRIBUTOR_TERMS: &[&str] = &[
    "Kernel.kernel",
    "ipe_runtime",
    "kernel-anchored",
    "runtime kernel",
    "first-party proof",
    "for_browser_module",
    "import-derived",
    "seal codec",
    "Rust backend",
    "compiled source",
    "compiled pure",
    "Layer 3",
    "Layer-3",
    "SSOT",
    "load-bearing",
    "Representation note",
    "IPE-L0107",
    "IPE-L0126",
];

/// The one module whose subject is the kernel surface itself.
const KERNEL_SURFACE: &str = "Ipe.Ffi.Kernel";

fn sources() -> impl Iterator<Item = (&'static str, &'static str)> {
    MODULES
        .iter()
        .map(|m| (m.name, m.source))
        .chain(COMPILED_STD_MODULES.iter().map(|m| (m.dotted, m.source)))
        .chain(DOC_ONLY_MODULES.iter().map(|m| (m.dotted, m.source)))
}

/// The text of each doc-comment opener above the `module` declaration.
fn doc_openers_above_module(src: &str) -> impl Iterator<Item = &str> {
    src.lines()
        .take_while(|line| !line.starts_with("module "))
        .filter_map(|line| {
            line.strip_prefix("-- |")
                .or_else(|| line.strip_prefix("{-|"))
        })
        .map(str::trim)
        .filter(|text| !text.is_empty())
}

#[test]
fn every_module_doc_is_attached_and_written_for_users() {
    let mut checked = 0usize;
    let mut failures = Vec::new();
    for (name, src) in sources() {
        checked += 1;
        let Some(doc) = extract_module_doc(name, src).module_doc else {
            failures.push(format!("{name}: no module doc directly above `module`"));
            continue;
        };
        for opener in doc_openers_above_module(src) {
            if !doc.contains(opener) {
                failures.push(format!(
                    "{name}: doc comment cut off by a blank line: {opener}"
                ));
            }
        }
        if name != KERNEL_SURFACE {
            for term in CONTRIBUTOR_TERMS {
                if doc.contains(term) {
                    failures.push(format!("{name}: module doc names `{term}`"));
                }
            }
        }
    }
    assert!(checked >= 100, "only {checked} modules were checked");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn the_codec_intro_shows_how_to_derive_a_record_codec() {
    let derive = sources()
        .find(|(name, _)| *name == "Ipe.Codec")
        .and_then(|(name, src)| extract_module_doc(name, src).module_doc)
        .is_some_and(|doc| doc.contains("Codec.auto"));
    assert!(derive, "the `Ipe.Codec` module doc must show `Codec.auto`");
}
