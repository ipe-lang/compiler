//! Base scan: the browser client mounts under the base its entry parsed, never
//! under a root nobody chose.
//!
//! Every `.rs` file under `src/wasm/` is parsed with `syn`, and a `#[cfg(...)]`
//! proven test-only removes exactly the node it is attached to. Its production
//! syntax names none of `MountBase::root`, `DecodedPath::parse("")` and
//! `RenderCtx::Unstamped`, so no client render, route or `req.path` falls back
//! to the root; and every `pub fn wasm_*` entry takes the base as its first
//! parameter, `base`, so an emitter that forgets it fails to type-check. A
//! macro body is matched token by token, since the macro decides what its
//! tokens mean. A source that does not parse fails the scan.
#![cfg(not(target_arch = "wasm32"))]

use proc_macro2::TokenStream;
use syn::visit::{self, Visit};
use syn::{
    Arm, Attribute, Expr, ExprCall, Field, FieldValue, FnArg, ImplItem, Item, ItemFn, Lit, Macro,
    Pat, Path, Stmt, TraitItem, UsePath, UseTree, Variant, Visibility,
};

use crate::cfg_scan::{cfg_test_only, expr_attrs, impl_item_attrs, item_attrs, trait_item_attrs};

use crate::source_tree::rust_sources;

/// The root fallbacks, as `(type, member)` path tails, the client never names.
const ROOT_FALLBACKS: &[(&str, &str)] = &[("MountBase", "root"), ("RenderCtx", "Unstamped")];

/// The same fallbacks, and the empty-base parse, as whitespace-free token text.
const ROOT_FALLBACK_TOKENS: &[&str] = &[
    "MountBase::root",
    "RenderCtx::Unstamped",
    "DecodedPath::parse(\"\")",
];

/// Every root fallback and base-less entry one file's production syntax holds.
#[derive(Default)]
struct Scan {
    found: Vec<String>,
}

impl Scan {
    fn scan_tokens(&mut self, tokens: &TokenStream) {
        let text: String = tokens
            .to_string()
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        for needle in ROOT_FALLBACK_TOKENS {
            if text.contains(needle) {
                self.found.push(format!("{needle} in a macro body"));
            }
        }
    }
}

/// Whether `path` ends in `ty::member`.
fn ends_in(path: &Path, ty: &str, member: &str) -> bool {
    let mut tail = path.segments.iter().rev();
    let last = tail.next();
    let before = tail.next();
    matches!((before, last), (Some(b), Some(l)) if b.ident == ty && l.ident == member)
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_item(&mut self, item: &'ast Item) {
        if cfg_test_only(item_attrs(item)) {
            return;
        }
        if let Item::Verbatim(tokens) = item {
            self.scan_tokens(tokens);
        }
        visit::visit_item(self, item);
    }

    fn visit_item_fn(&mut self, item: &'ast ItemFn) {
        let name = item.sig.ident.to_string();
        if matches!(item.vis, Visibility::Public(_)) && name.starts_with("wasm_") {
            let first = item.sig.inputs.first().and_then(|arg| match arg {
                FnArg::Typed(typed) => match &*typed.pat {
                    Pat::Ident(ident) => Some(ident.ident.to_string()),
                    _ => None,
                },
                FnArg::Receiver(_) => None,
            });
            if first.as_deref() != Some("base") {
                self.found
                    .push(format!("entry `{name}` does not take `base` first"));
            }
        }
        visit::visit_item_fn(self, item);
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if cfg_test_only(impl_item_attrs(item)) {
            return;
        }
        if let ImplItem::Verbatim(tokens) = item {
            self.scan_tokens(tokens);
        }
        visit::visit_impl_item(self, item);
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        if cfg_test_only(trait_item_attrs(item)) {
            return;
        }
        if let TraitItem::Verbatim(tokens) = item {
            self.scan_tokens(tokens);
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
            self.scan_tokens(tokens);
        }
        visit::visit_expr(self, expr);
    }

    fn visit_expr_call(&mut self, call: &'ast ExprCall) {
        if let Expr::Path(func) = &*call.func
            && ends_in(&func.path, "DecodedPath", "parse")
            && let Some(Expr::Lit(arg)) = call.args.first()
            && let Lit::Str(text) = &arg.lit
            && text.value().is_empty()
        {
            self.found.push("DecodedPath::parse(\"\")".to_owned());
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_path(&mut self, path: &'ast Path) {
        for (ty, member) in ROOT_FALLBACKS {
            if ends_in(path, ty, member) {
                self.found.push(format!("{ty}::{member}"));
            }
        }
        visit::visit_path(self, path);
    }

    fn visit_use_path(&mut self, used: &'ast UsePath) {
        for (ty, member) in ROOT_FALLBACKS {
            let named = match &*used.tree {
                UseTree::Name(name) => name.ident == member,
                UseTree::Rename(rename) => rename.ident == member,
                UseTree::Path(_) | UseTree::Glob(_) | UseTree::Group(_) => false,
            };
            if used.ident == ty && named {
                self.found.push(format!("use {ty}::{member}"));
            }
        }
        visit::visit_use_path(self, used);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        self.scan_tokens(&mac.tokens);
        visit::visit_macro(self, mac);
    }
}

/// Every root fallback and base-less entry in the production syntax of `src`;
/// a source that does not parse fails.
fn fallbacks(name: &str, src: &str) -> Vec<String> {
    let parsed = syn::parse_file(src);
    assert!(
        parsed.is_ok(),
        "{name}: does not parse as Rust, so it cannot be proven free of root fallbacks: {:?}",
        parsed.as_ref().err().map(ToString::to_string)
    );
    let mut scan = Scan::default();
    if let Ok(file) = parsed {
        scan.visit_file(&file);
    }
    scan.found
}

/// No production syntax under `src/wasm/` falls back to the root, and every
/// entry takes its base first.
#[test]
fn the_wasm_client_never_falls_back_to_the_root() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/wasm");
    let sources = rust_sources(&root);
    assert!(
        sources.iter().any(|(name, _)| name == "mod.rs"),
        "the walk must reach src/wasm/mod.rs"
    );
    let mut entries = 0usize;
    let mut offenders = Vec::new();
    for (name, src) in &sources {
        entries = entries.saturating_add(src.matches("pub fn wasm_").count());
        for found in fallbacks(name, src) {
            offenders.push(format!("src/wasm/{name}: {found}"));
        }
    }
    assert!(entries >= 3, "the scan must reach the three wasm entries");
    assert!(
        offenders.is_empty(),
        "the wasm client must mount under its parsed base:\n{}",
        offenders.join("\n")
    );
}

/// The scan's red proof: each fallback, in code or a macro body, and a
/// base-less entry are found; the same code under `#[cfg(test)]` is not.
#[test]
fn the_scan_finds_every_fallback() {
    let red = [
        "fn f() { let _ = crate::encoding::MountBase::root(); }",
        "fn f() { let _ = DecodedPath::parse(\"\"); }",
        "fn f() { g(&RenderCtx::Unstamped); }",
        "use crate::html::RenderCtx::Unstamped;",
        "fn f() { g(format!(\"{:?}\", MountBase::root())); }",
        "pub fn wasm_app(init: u8) {}",
    ];
    for src in red {
        assert!(!fallbacks("red", src).is_empty(), "{src}");
    }
    let green = [
        "#[cfg(test)] fn f() { let _ = MountBase::root(); }",
        "#[cfg(test)] mod tests { fn f() { g(&RenderCtx::Unstamped); } }",
        "fn f() { let _ = DecodedPath::parse(\"/app\"); }",
        "pub fn wasm_app(base: &'static str, init: u8) {}",
        "fn wasm_helper(init: u8) {}",
    ];
    for src in green {
        assert_eq!(fallbacks("green", src), Vec::<String>::new(), "{src}");
    }
}
