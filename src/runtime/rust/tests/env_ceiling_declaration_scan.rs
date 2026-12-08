//! Env-ceiling declaration scan: a numeric variable is parsed by the ceiling
//! its registry entry declares, never by one built beside the reader.
//!
//! A `CeilingKey` derives the documented default, the unit and the bound from
//! the one `EnvCeiling` it holds, so `ipe doc` and `docs/reference/env.md`
//! cannot drift from what the reader parses. A reader that builds its own
//! `EnvCeiling::new(…)` or `EnvDuration::new(…)` under a registry name has a
//! second default the registry's text only copies. The scan counts, per file
//! outside `env_registry/`, every production-syntax path naming one of those
//! constructors and asserts the counts equal [`ADMITTED`] exactly: a new
//! reader-side ceiling turns it red.
//!
//! Every `.rs` file under `src/` is parsed with `syn`, so comments and doc
//! attributes are never code, and a `#[cfg(test)]`-proven test-only node is
//! pruned before counting. A macro body is scanned token by token.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;

use proc_macro2::{TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, Expr, Field, FieldValue, ImplItem, Item, Macro, Stmt, TraitItem, Variant,
};

#[path = "support/cfg_scan.rs"]
mod cfg_scan;
use cfg_scan::{cfg_test_only, expr_attrs, impl_item_attrs, item_attrs, trait_item_attrs};

#[path = "support/source_tree.rs"]
mod source_tree;
use source_tree::rust_sources;

/// The ceiling types whose `new` builds a parser for one variable.
const CEILING_TYPES: &[&str] = &["EnvCeiling", "EnvDuration"];

/// The directory that declares every variable, and is not scanned.
const REGISTRY_DIR: &str = "env_registry/";

/// Every admitted reader-side ceiling: file, count.
const ADMITTED: &[(&str, usize)] = &[
    // `IPE_WEB_MAX_BODY_BYTES` carries two defaults, one per reader (32 MiB for
    // `Server.listen`, 5 MiB for `Ipe.Web`'s event route); one registry entry
    // cannot declare both.
    ("server.rs", 1),
    // `EnvDuration::new` builds its own seconds ceiling; `PROCESS_TIMEOUT` is a
    // duration, which no registry key kind declares yet.
    ("system.rs", 2),
    // The client tuning table (the boot block keys its eight ceilings), the
    // second `IPE_WEB_MAX_BODY_BYTES` default, and the `IPE_WEB_TTL` duration.
    ("web/mod.rs", 3),
    // The exporter's names are an enum over registry entries, each with its
    // own default and unit at the call.
    ("web/push_exporter.rs", 1),
];

/// The reader-side ceiling constructors in one file's production syntax.
#[derive(Default, Debug, PartialEq, Eq)]
struct Scan {
    ceilings: usize,
}

impl Scan {
    fn path(&mut self, path: &syn::Path) {
        let mut segments = path.segments.iter().rev();
        let last = segments.next().map(|segment| segment.ident.to_string());
        let owner = segments.next().map(|segment| segment.ident.to_string());
        if last.as_deref() == Some("new")
            && owner.is_some_and(|owner| CEILING_TYPES.contains(&owner.as_str()))
        {
            self.ceilings = self.ceilings.saturating_add(1);
        }
    }

    /// Records every `EnvCeiling :: new` token run in `tokens`, at any depth.
    fn scan_tokens(&mut self, tokens: TokenStream) {
        let mut window: Vec<String> = Vec::new();
        for tree in tokens {
            match tree {
                TokenTree::Group(group) => {
                    window.clear();
                    self.scan_tokens(group.stream());
                }
                TokenTree::Ident(ident) => window.push(ident.to_string()),
                TokenTree::Punct(punct) => window.push(punct.as_char().to_string()),
                TokenTree::Literal(_) => window.clear(),
            }
            if let [.., owner, colon_a, colon_b, new] = window.as_slice()
                && new == "new"
                && colon_a == ":"
                && colon_b == ":"
                && CEILING_TYPES.contains(&owner.as_str())
            {
                self.ceilings = self.ceilings.saturating_add(1);
                window.clear();
            }
        }
    }
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_attribute(&mut self, attr: &'ast Attribute) {
        if attr.path().is_ident("doc") {
            return;
        }
        visit::visit_attribute(self, attr);
    }

    fn visit_item(&mut self, item: &'ast Item) {
        if cfg_test_only(item_attrs(item)) {
            return;
        }
        if let Item::Verbatim(tokens) = item {
            self.scan_tokens(tokens.clone());
        }
        visit::visit_item(self, item);
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if cfg_test_only(impl_item_attrs(item)) {
            return;
        }
        if let ImplItem::Verbatim(tokens) = item {
            self.scan_tokens(tokens.clone());
        }
        visit::visit_impl_item(self, item);
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        if cfg_test_only(trait_item_attrs(item)) {
            return;
        }
        if let TraitItem::Verbatim(tokens) = item {
            self.scan_tokens(tokens.clone());
        }
        visit::visit_trait_item(self, item);
    }

    fn visit_field(&mut self, field: &'ast Field) {
        if !cfg_test_only(&field.attrs) {
            visit::visit_field(self, field);
        }
    }

    fn visit_variant(&mut self, variant: &'ast Variant) {
        if !cfg_test_only(&variant.attrs) {
            visit::visit_variant(self, variant);
        }
    }

    fn visit_arm(&mut self, arm: &'ast Arm) {
        if !cfg_test_only(&arm.attrs) {
            visit::visit_arm(self, arm);
        }
    }

    fn visit_field_value(&mut self, field: &'ast FieldValue) {
        if !cfg_test_only(&field.attrs) {
            visit::visit_field_value(self, field);
        }
    }

    fn visit_stmt(&mut self, stmt: &'ast Stmt) {
        let attrs: &[Attribute] = match stmt {
            Stmt::Local(local) => &local.attrs,
            Stmt::Macro(mac) => &mac.attrs,
            Stmt::Item(_) | Stmt::Expr(..) => &[],
        };
        if !cfg_test_only(attrs) {
            visit::visit_stmt(self, stmt);
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if cfg_test_only(expr_attrs(expr)) {
            return;
        }
        if let Expr::Verbatim(tokens) = expr {
            self.scan_tokens(tokens.clone());
        }
        visit::visit_expr(self, expr);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        self.path(path);
        visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        self.scan_tokens(mac.tokens.clone());
        visit::visit_macro(self, mac);
    }
}

/// The reader-side ceilings in the production syntax of `src`; a source that
/// does not parse fails.
fn scan(name: &str, src: &str) -> Scan {
    let parsed = syn::parse_file(src);
    assert!(
        parsed.is_ok(),
        "{name}: does not parse as Rust, so its ceilings cannot be counted: {:?}",
        parsed.as_ref().err().map(ToString::to_string)
    );
    let mut found = Scan::default();
    if let Ok(file) = &parsed {
        found.visit_file(file);
    }
    found
}

// ---------------------------------------------------------------------------
// Refusals: each shape the scan must count or must not be blinded by.
// ---------------------------------------------------------------------------

#[test]
fn a_reader_side_ceiling_is_counted() {
    let src = r#"
const BODY: crate::system::EnvCeiling = crate::system::EnvCeiling::new(
    crate::env_registry::limits::HTTP_MAX_BODY_BYTES.name(),
    32 * 1024 * 1024,
    crate::system::ZeroCeiling::Refused,
    "decimal byte count",
);
const TTL: EnvDuration = EnvDuration::new("IPE_X", 30, "duration");
"#;
    assert_eq!(scan("fixture", src), Scan { ceilings: 2 });
}

#[test]
fn a_ceiling_built_in_a_macro_body_is_counted() {
    let src = r#"
fn f() {
    let _ = format!("{:?}", EnvCeiling::new("IPE_X", 1, ZeroCeiling::Refused, "count"));
}
"#;
    assert_eq!(scan("fixture", src), Scan { ceilings: 1 });
}

#[test]
fn a_registry_ceiling_and_test_code_are_not_counted() {
    let src = r#"
/// `EnvCeiling::new` is prose here.
const BODY: crate::system::EnvCeiling = crate::env_registry::limits::HTTP_MAX_BODY_BYTES.ceiling();
#[cfg(test)]
mod tests {
    const PROBE: EnvCeiling = EnvCeiling::new("IPE_X", 1, ZeroCeiling::Refused, "count");
}
"#;
    assert_eq!(scan("fixture", src), Scan { ceilings: 0 });
}

#[test]
#[should_panic(expected = "does not parse as Rust")]
fn a_source_that_does_not_parse_fails_the_scan() {
    let _ = scan("fixture", "fn f( { EnvCeiling::new }");
}

// ---------------------------------------------------------------------------
// The scan over the whole runtime source tree.
// ---------------------------------------------------------------------------

/// A numeric variable's ceiling is declared by its registry entry; only the
/// [`ADMITTED`] readers build one of their own.
#[test]
fn reader_side_ceilings_are_only_the_admitted_ones() {
    let root = e2e_support::manifest_dir!().join("src");
    let mut found: BTreeMap<String, usize> = BTreeMap::new();
    for (name, src) in rust_sources(&root) {
        if name.starts_with(REGISTRY_DIR) {
            continue;
        }
        let ceilings = scan(&name, &src).ceilings;
        if ceilings > 0 {
            found.insert(name, ceilings);
        }
    }
    let admitted: BTreeMap<String, usize> = ADMITTED
        .iter()
        .map(|(file, count)| ((*file).to_owned(), *count))
        .collect();
    assert_eq!(
        found, admitted,
        "a numeric variable is parsed by the ceiling its registry entry declares: declare \
         it as a `CeilingKey` in `env_registry/` and read it through `KEY.ceiling()`, so \
         its documented default is the one the reader applies"
    );
}
