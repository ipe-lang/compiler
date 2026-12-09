//! Secret-debug scan: no runtime type with a derived `Debug` can print a secret.
//!
//! Every `.rs` file under `src/` is parsed with `syn`. A struct or enum whose
//! derive list names `Debug` is checked under two rules:
//!
//! - a named field whose name carries a secret-role word ([`FIELD_WORDS`]:
//!   `headers`, `cookies`, `token`, `password`, `claims`, …) must have a
//!   redacting type;
//! - a struct whose name carries a secret-role word ([`TYPE_WORDS`]:
//!   `Token`, `Secret`, `Credentials`, `Principal`, `Sid`) must give every field
//!   a redacting type.
//!
//! A redacting type is one whose `Debug` never prints its value: `Redacted<_>`,
//! `Secret`, `Key`, or one of those inside `Option`/`Vec`/`Box`/`Arc`. The only
//! other admitted fields are the named entries of [`ALLOWED`], each of which
//! must still match a field the scan read. A type whose layout the emitter fixes
//! writes its `Debug` through `redacting_debug!` instead of deriving it, which
//! takes it out of this scan's reach and into the macro's exhaustive field list.
//!
//! A value's `IpeStringify` text is the second way it prints, so the same walk
//! pins where that text is written. Outside test code, an `impl IpeStringify`
//! written by hand sits only in [`SHOW_IMPL_FILES`]; every other runtime type
//! renders through a `show_row!` row, which lists its leaf and policy in the
//! show table.
//!
//! The compiler backend's sources (`src`, `rust/src`, `rust/templates`) get a
//! positive check: outside test code, every site that renders through `Debug`
//! sits in a function [`DEBUG_SITES`] lists with its exact count and the reason
//! it is never emitted or is sound to emit. A site is one of:
//!
//! - a string, byte-string or C-string literal, macro tokens included, whose
//!   decoded value holds a [`DEBUG_TEXT`] spelling: a `{…:?}` spec (`{:#?}`,
//!   `{x:?}`), `fmt::Debug`, `Debug::fmt` or `dbg!`. The value is read with its
//!   escapes decoded, so `"{:\x3f}"` counts as `"{:?}"`;
//! - a path with a `fmt::Debug` or `Debug::fmt` step (a `use` included),
//!   counted once per path;
//! - a `dbg!` invocation.
//!
//! A new site, or one more in a listed function, fails the scan; so does a
//! listed entry that matches nothing. The removed `Debug` fallback
//! ([`FALLBACK_TEXT`]) is refused at every site, so an emitted field renders
//! through its show row or as a fixed marker.
//!
//! LIMIT: each literal is matched alone. A spelling assembled from pieces at
//! run time (`"{:?"` then `"}"`, a `char` pushed onto a `String`) is not seen.
//!
//! The dev view's reach is pinned by identifier: `DevToken` is named only in
//! `stringify.rs`, and `dev_view` only there and in `debug.rs`, across the
//! runtime sources and every emitted golden, test code and macro bodies
//! included.
//!
//! A node is skipped only when its `cfg` is proven test-only, so an
//! unrecognised shape keeps it scanned.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;

use proc_macro2::{Literal, TokenStream, TokenTree};
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprArray, ExprLit, Fields, GenericArgument, ImplItem, Item, ItemEnum, ItemFn,
    ItemImpl, ItemMod, ItemStruct, Lit, LitByteStr, LitCStr, LitStr, Macro, Pat, Path,
    PathArguments, Token, TraitItem, Type, UsePath, UseTree,
};

// The `cfg` classification shared with the dial and print-macro scans.
#[allow(dead_code)] // the shared module's expression classifier serves the other scans
#[path = "support/cfg_scan.rs"]
mod cfg_scan;
use cfg_scan::{cfg_test_only, impl_item_attrs, item_attrs, trait_item_attrs};

#[path = "support/source_tree.rs"]
mod source_tree;
use source_tree::rust_sources;

// The out-of-line `#[cfg(test)] mod` resolution shared with the `LIKE` scan.
#[allow(dead_code)] // the shared module's declaration readers serve the `LIKE` scan's fixtures
#[path = "support/test_modules.rs"]
mod test_modules;
use test_modules::{production_sources, test_only_files};

/// Field-name words that mark a field as holding secret-role data.
const FIELD_WORDS: &[&str] = &[
    "headers",
    "cookie",
    "cookies",
    "token",
    "tokens",
    "secret",
    "secrets",
    "password",
    "passwd",
    "pass",
    "pw",
    "credential",
    "credentials",
    "authorization",
    "auth",
    "claims",
    "bearer",
    "sid",
    "jti",
    "apikey",
];

/// Type-name words that mark every field of a struct as secret-role data.
const TYPE_WORDS: &[&str] = &[
    "token",
    "secret",
    "credential",
    "credentials",
    "principal",
    "sid",
];

/// Type names whose `Debug` never prints the value they hold.
const REDACTING_TYPES: &[&str] = &["Redacted", "Secret", "Key"];

/// Containers a redacting type stays redacting inside.
const TRANSPARENT_CONTAINERS: &[&str] = &["Option", "Vec", "Box", "Arc"];

/// A field the rules flag whose printed value is not a secret.
struct Allowed {
    file: &'static str,
    ty: &'static str,
    field: &'static str,
    /// Why the field's `Debug` output is safe to print.
    #[allow(dead_code)] // documentation carried with the entry
    why: &'static str,
}

/// Every admitted exception, matched exactly by file, type and field.
const ALLOWED: [Allowed; 1] = [Allowed {
    file: "dsn.rs",
    ty: "Credentials",
    field: "user",
    why: "a DSN user name is an identifier; the password beside it is `Secret`",
}];

/// The runtime files allowed a hand-written `impl IpeStringify`: the trait's
/// own module, which holds the container and primitive rows.
const SHOW_IMPL_FILES: &[&str] = &["stringify.rs"];

/// Text that marks a `Debug` rendering: a `{…:?}` format spec, the
/// `fmt::Debug` trait's name, a call of its `Debug::fmt` method, or `dbg!`.
const DEBUG_TEXT: &[&str] = &["?}", "fmt::Debug", "Debug::fmt", "dbg!"];

/// The removed `Debug` fallback's spellings: refused at every site the scan
/// reads, never admitted by a [`DEBUG_SITES`] entry.
const FALLBACK_TEXT: &[&str] = &["stringify::Wrap", ")).dispatch()"];

/// The function name a site outside every function is listed under.
const NO_FUNC: &str = "-";

/// A backend function whose string literals, macro tokens or paths render a
/// value through `Debug`, `count` times.
struct DebugSite {
    file: &'static str,
    func: &'static str,
    count: usize,
    /// Why the `Debug` text never reaches emitted Rust, or why it is sound there.
    #[allow(dead_code)] // documentation carried with the entry
    why: &'static str,
}

const DIAGNOSTIC: &str = "a compiler diagnostic's text, never emitted";
const EXPR_HEAD: &str = "the head of the divergence report's expression dump, never emitted";
const SCHEMA_HASH: &str =
    "a model-schema hash input from a closed fieldless enum's name, never emitted";
const ENV_NAME_LITERAL: &str = "quotes a public env name into emitted Rust; a `str`'s `Debug` \
     escapes are Rust string-literal escapes";
const SERDE_REFUSAL: &str = "a serde error carrying a path-refusal diagnostic, never emitted";
const BYTES_DEBUG: &str = "a hand-written `Debug` header for a byte carrier that prints its \
     length, side or digest, never its bytes; never emitted";
const CACHE_KEY: &str = "bytes folded into a build-cache key from non-secret emit settings, never \
     emitted";

/// Every backend function that renders through `Debug`, with its exact count, so
/// a new site anywhere (a new function, or one more in a listed function) fails
/// [`the_backend_renders_through_debug_only_at_listed_sites`].
const DEBUG_SITES: &[DebugSite] = &[
    DebugSite {
        file: "rust/src/emit_doc.rs",
        func: "build_binop_chain",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_doc.rs",
        func: "build_call_binop",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_doc.rs",
        func: "build_db_param_call",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_doc.rs",
        func: "expr_head",
        count: 1,
        why: EXPR_HEAD,
    },
    DebugSite {
        file: "rust/src/emit_expr/expr.rs",
        func: "emit_expr_at",
        count: 2,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_expr/ffi.rs",
        func: "callee_name",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_expr/ffi.rs",
        func: "ffi_path",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_expr/func.rs",
        func: "func_value_name",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_expr/kernel_calls.rs",
        func: "emit_db_call",
        count: 2,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_expr/kernel_calls.rs",
        func: "emit_server_call",
        count: 3,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_expr/kernel_calls.rs",
        func: "emit_tea_call",
        count: 3,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_expr/kernel_calls.rs",
        func: "emit_ui_plan",
        count: 7,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_expr/kernel_calls.rs",
        func: "require_input_sub_shape",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_expr/patterns.rs",
        func: "render_pat",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/emit_model_schema.rs",
        func: "hash_ty",
        count: 2,
        why: SCHEMA_HASH,
    },
    DebugSite {
        file: "rust/src/emit_settings.rs",
        func: "fold_key",
        count: 2,
        why: CACHE_KEY,
    },
    DebugSite {
        file: "rust/src/lib.rs",
        func: "match_template",
        count: 2,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/lib.rs",
        func: "resolve_ident",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/preamble.rs",
        func: "anchor_missing",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "anchor_missing",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "append_table",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "assemble_split_manifest",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "async_runtime_cargo_toml",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "check_hydration_state_fields",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "crypto_core_heavy_cargo_toml",
        count: 2,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "db_cargo_toml",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "dev_posture_cargo_toml",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "drop_prelude_section",
        count: 2,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "insert_app_serde_dependency",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "insert_app_serde_json_dependency",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "locale_cargo_toml",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "native_runtime_bindings",
        count: 2,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "program_entry",
        count: 2,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "refuse_lexer_hazards",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "render_env_public_rs",
        count: 1,
        why: ENV_NAME_LITERAL,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "replace_feature_line",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "secret_cargo_toml",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "substitute_dep_manifest_anchors",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "switch_shape_app_entry",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "tui_cargo_toml",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "unclassified_wrapper",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "vendored_tokio_for",
        count: 3,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "wasm_vendored_cargo_toml",
        count: 3,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "web_cargo_toml",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "websocket_cargo_toml",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/project.rs",
        func: "webview_cargo_toml",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/served_install.rs",
        func: NO_FUNC,
        count: 1,
        why: BYTES_DEBUG,
    },
    DebugSite {
        file: "rust/src/static_build.rs",
        func: "staticize_manifest",
        count: 2,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "rust/src/target_kernels.rs",
        func: "refuse_unavailable_site",
        count: 1,
        why: DIAGNOSTIC,
    },
    DebugSite {
        file: "src/lib.rs",
        func: NO_FUNC,
        count: 1,
        why: BYTES_DEBUG,
    },
    DebugSite {
        file: "src/lib.rs",
        func: "deserialize",
        count: 1,
        why: SERDE_REFUSAL,
    },
    DebugSite {
        file: "src/lib.rs",
        func: "validate",
        count: 1,
        why: DIAGNOSTIC,
    },
];

/// What the [`DebugScan`] found in the backend sources.
#[derive(Default)]
struct DebugFindings {
    /// `Debug` renderings per `(file, function)`.
    sites: BTreeMap<(String, String), usize>,
    /// Every `file:function: spelling` of the removed fallback.
    fallback: Vec<String>,
}

/// Records every `Debug` rendering of one backend file outside test code.
///
/// Emitted Rust is built only from the backend's string literals, so the scan
/// reads every literal (macro tokens included) and every path; attributes,
/// doc comments and comments never reach emitted text and are skipped.
struct DebugScan<'a> {
    file: &'a str,
    funcs: Vec<String>,
    found: &'a mut DebugFindings,
}

impl DebugScan<'_> {
    fn func(&self) -> String {
        self.funcs.last().map_or(NO_FUNC, String::as_str).to_owned()
    }

    fn debug_site(&mut self) {
        let key = (self.file.to_owned(), self.func());
        let count = self.found.sites.entry(key).or_insert(0);
        *count = count.saturating_add(1);
    }

    fn fallback(&mut self, spelling: &str) {
        let site = format!("{}:{}: {spelling}", self.file, self.func());
        self.found.fallback.push(site);
    }

    /// Check one literal's decoded value.
    fn text(&mut self, text: &str) {
        if DEBUG_TEXT.iter().any(|needle| text.contains(needle)) {
            self.debug_site();
        }
        for spelling in FALLBACK_TEXT {
            if text.contains(spelling) {
                self.fallback(spelling);
            }
        }
    }

    /// Check a byte-string literal; one char per byte keeps every ASCII needle
    /// matchable whatever the bytes are, with nothing replaced.
    fn bytes(&mut self, bytes: &[u8]) {
        let text: String = bytes.iter().copied().map(char::from).collect();
        self.text(&text);
    }

    /// Check one unparsed literal token by its decoded value.
    fn literal(&mut self, token: Literal) {
        let source = token.to_string();
        match Lit::new(token) {
            Lit::Str(lit) => self.text(&lit.value()),
            Lit::ByteStr(lit) => self.bytes(&lit.value()),
            Lit::CStr(lit) => self.text(&lit.value().to_string_lossy()),
            // `Lit` is `#[non_exhaustive]`; a number, `char`, byte or bool
            // literal holds no format text, and its source is still read.
            _ => self.text(&source),
        }
    }

    /// Check one path's `first::second` steps: a `Debug` step counts the path
    /// once, a fallback step is refused at each spelling.
    fn path(&mut self, names: &[String]) {
        let mut debug = false;
        for step in names.windows(2) {
            if let [first, second] = step {
                match (first.as_str(), second.as_str()) {
                    ("fmt", "Debug") | ("Debug", "fmt") => debug = true,
                    ("stringify", "Wrap") => self.fallback("stringify::Wrap"),
                    _ => {}
                }
            }
        }
        if debug {
            self.debug_site();
        }
    }

    /// Check a macro's unparsed tokens: their literals, `a::b::…` paths and
    /// nested `dbg!` invocations.
    fn tokens(&mut self, stream: TokenStream) {
        let trees: Vec<TokenTree> = stream.into_iter().collect();
        let mut rest = trees.as_slice();
        while let Some((head, tail)) = rest.split_first() {
            rest = tail;
            match head {
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Literal(lit) => self.literal(lit.clone()),
                TokenTree::Ident(first) => {
                    let mut names = vec![first.to_string()];
                    while let [
                        TokenTree::Punct(a),
                        TokenTree::Punct(b),
                        TokenTree::Ident(next),
                        more @ ..,
                    ] = rest
                        && a.as_char() == ':'
                        && b.as_char() == ':'
                    {
                        names.push(next.to_string());
                        rest = more;
                    }
                    let bang =
                        matches!(rest.first(), Some(TokenTree::Punct(p)) if p.as_char() == '!');
                    if names.len() > 1 {
                        self.path(&names);
                    } else if bang && first == "dbg" {
                        self.debug_site();
                    }
                }
                TokenTree::Punct(_) => {}
            }
        }
    }

    /// Walk a function's item with its name as the current site.
    fn within(&mut self, name: String, walk: impl FnOnce(&mut Self)) {
        self.funcs.push(name);
        walk(self);
        self.funcs.pop();
    }
}

/// The last names a `use` tree imports directly below its `fmt::` or
/// `stringify::` prefix.
fn use_leaves(tree: &UseTree) -> Vec<String> {
    match tree {
        UseTree::Name(name) => vec![name.ident.to_string()],
        UseTree::Rename(rename) => vec![rename.ident.to_string()],
        UseTree::Group(group) => group.items.iter().flat_map(use_leaves).collect(),
        UseTree::Path(_) | UseTree::Glob(_) => Vec::new(),
    }
}

impl<'ast> Visit<'ast> for DebugScan<'_> {
    fn visit_attribute(&mut self, _: &'ast Attribute) {}

    fn visit_item(&mut self, node: &'ast Item) {
        if cfg_test_only(item_attrs(node)) {
            return;
        }
        if let Item::Fn(f) = node {
            if !is_test_fn(&f.attrs) {
                self.within(f.sig.ident.to_string(), |scan| {
                    visit::visit_item(scan, node)
                });
            }
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        if cfg_test_only(impl_item_attrs(node)) {
            return;
        }
        if let ImplItem::Fn(f) = node {
            if !is_test_fn(&f.attrs) {
                self.within(f.sig.ident.to_string(), |scan| {
                    visit::visit_impl_item(scan, node);
                });
            }
            return;
        }
        visit::visit_impl_item(self, node);
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        if cfg_test_only(trait_item_attrs(node)) {
            return;
        }
        if let TraitItem::Fn(f) = node {
            if !is_test_fn(&f.attrs) {
                self.within(f.sig.ident.to_string(), |scan| {
                    visit::visit_trait_item(scan, node);
                });
            }
            return;
        }
        visit::visit_trait_item(self, node);
    }

    fn visit_lit_str(&mut self, node: &'ast LitStr) {
        self.text(&node.value());
    }

    fn visit_lit_byte_str(&mut self, node: &'ast LitByteStr) {
        self.bytes(&node.value());
    }

    fn visit_lit_cstr(&mut self, node: &'ast LitCStr) {
        self.text(&node.value().to_string_lossy());
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        visit::visit_macro(self, node);
        if node.path.segments.last().is_some_and(|s| s.ident == "dbg") {
            self.debug_site();
        }
        self.tokens(node.tokens.clone());
    }

    fn visit_path(&mut self, node: &'ast Path) {
        let names: Vec<String> = node.segments.iter().map(|s| s.ident.to_string()).collect();
        self.path(&names);
        visit::visit_path(self, node);
    }

    fn visit_use_path(&mut self, node: &'ast UsePath) {
        let first = node.ident.to_string();
        for second in use_leaves(&node.tree) {
            self.path(&[first.clone(), second]);
        }
        visit::visit_use_path(self, node);
    }
}

/// Every `Debug` rendering and fallback spelling of `sources`.
#[allow(clippy::expect_used)] // an unparsable source must fail the scan, never be skipped
fn debug_findings(sources: &[(String, String)]) -> DebugFindings {
    let mut found = DebugFindings::default();
    let test_only = test_only_files(sources);
    for (name, src) in sources.iter().filter(|(name, _)| !test_only.contains(name)) {
        let tree = syn::parse_file(src).expect("a backend source parses");
        let mut scan = DebugScan {
            file: name,
            funcs: Vec::new(),
            found: &mut found,
        };
        scan.visit_file(&tree);
    }
    found
}

/// Every disagreement between the found `sites` and the `listed` ones: a site
/// no entry lists, a count that differs, or an entry the scan never matched.
fn unlisted_debug_sites(
    sites: &BTreeMap<(String, String), usize>,
    listed: &[DebugSite],
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for ((file, func), count) in sites {
        let entry = listed
            .iter()
            .find(|e| e.file == file.as_str() && e.func == func.as_str());
        match entry {
            Some(e) if e.count == *count => {}
            Some(e) => out.push(format!(
                "{file}:{func}: {count} `Debug` sites, listed {}",
                e.count
            )),
            None => out.push(format!("{file}:{func}: {count} unlisted `Debug` sites")),
        }
    }
    for e in listed {
        let key = (e.file.to_owned(), e.func.to_owned());
        if !sites.contains_key(&key) {
            out.push(format!(
                "{}:{}: stale entry, no `Debug` site",
                e.file, e.func
            ));
        }
    }
    out
}

/// The backend sources the emit scan reads, as `dir/relative-path`.
fn backend_sources() -> Vec<(String, String)> {
    let backend = e2e_support::manifest_dir!().join("../../compiler/backend");
    let mut sources: Vec<(String, String)> = Vec::new();
    for dir in ["src", "rust/src", "rust/templates"] {
        let root = backend.join(dir);
        assert!(root.is_dir(), "the backend tree has no {}", root.display());
        sources.extend(
            rust_sources(&root)
                .into_iter()
                .map(|(name, src)| (format!("{dir}/{name}"), src)),
        );
    }
    sources
}

/// The words of an identifier, split at `_` and at lower-to-upper case changes.
fn words(ident: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in ident.chars() {
        if c == '_' {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// Whether `ident` carries one of `set`'s words.
fn has_word(ident: &str, set: &[&str]) -> bool {
    words(ident).iter().any(|w| set.contains(&w.as_str()))
}

/// Whether one of `attrs` is a `#[derive(…)]` naming `Debug`.
fn derives_debug(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("derive")
            && attr
                .parse_args_with(
                    syn::punctuated::Punctuated::<syn::Path, syn::Token![,]>::parse_terminated,
                )
                .is_ok_and(|paths| {
                    paths
                        .iter()
                        .any(|p| p.segments.last().is_some_and(|s| s.ident == "Debug"))
                })
    })
}

/// Whether `ty`'s `Debug` never prints the value it holds.
fn redacting(ty: &Type) -> bool {
    match ty {
        Type::Path(tp) => tp.path.segments.last().is_some_and(|seg| {
            let name = seg.ident.to_string();
            if REDACTING_TYPES.contains(&name.as_str()) {
                return true;
            }
            if !TRANSPARENT_CONTAINERS.contains(&name.as_str()) {
                return false;
            }
            match &seg.arguments {
                PathArguments::AngleBracketed(args) => {
                    let mut types = args.args.iter().filter_map(|a| match a {
                        GenericArgument::Type(t) => Some(t),
                        _ => None,
                    });
                    types.next().is_some_and(redacting) && types.next().is_none()
                }
                _ => false,
            }
        }),
        Type::Reference(r) => redacting(&r.elem),
        Type::Paren(p) => redacting(&p.elem),
        Type::Group(g) => redacting(&g.elem),
        _ => false,
    }
}

/// One flagged field: `(file, type, field)`.
type Hit = (String, String, String);

/// Collects every flagged field of one file.
struct Scan<'a> {
    file: &'a str,
    hits: Vec<Hit>,
}

impl Scan<'_> {
    /// Check `fields` of the `ty` type; `whole` flags every field, not only
    /// secret-role names.
    fn check(&mut self, ty: &str, fields: &Fields, whole: bool) {
        for (i, field) in fields.iter().enumerate() {
            if cfg_test_only(&field.attrs) {
                continue;
            }
            let name = field
                .ident
                .as_ref()
                .map_or_else(|| i.to_string(), ToString::to_string);
            let named_secret = field
                .ident
                .as_ref()
                .is_some_and(|id| has_word(&id.to_string(), FIELD_WORDS));
            if (whole || named_secret) && !redacting(&field.ty) {
                self.hits.push((self.file.to_owned(), ty.to_owned(), name));
            }
        }
    }
}

impl<'ast> Visit<'ast> for Scan<'_> {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if !cfg_test_only(&node.attrs) {
            visit::visit_item_mod(self, node);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        // A `#[test]` / `#[tokio::test]` function exists only under `test`.
        if !is_test_fn(&node.attrs) && !cfg_test_only(&node.attrs) {
            visit::visit_item_fn(self, node);
        }
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if !cfg_test_only(&node.attrs) {
            visit::visit_item_impl(self, node);
        }
    }

    fn visit_item_struct(&mut self, node: &'ast ItemStruct) {
        if cfg_test_only(&node.attrs) {
            return;
        }
        if derives_debug(&node.attrs) {
            let name = node.ident.to_string();
            self.check(&name, &node.fields, has_word(&name, TYPE_WORDS));
        }
        visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast ItemEnum) {
        if cfg_test_only(&node.attrs) {
            return;
        }
        if derives_debug(&node.attrs) {
            let name = node.ident.to_string();
            for variant in &node.variants {
                if !cfg_test_only(&variant.attrs) {
                    self.check(&name, &variant.fields, false);
                }
            }
        }
        visit::visit_item_enum(self, node);
    }
}

/// Every flagged field of `src`, read as the file `file`.
#[allow(clippy::expect_used)] // an unparsable source must fail the scan, never be skipped
fn hits(file: &str, src: &str) -> Vec<Hit> {
    let tree = syn::parse_file(src).expect("a runtime source parses");
    let mut scan = Scan {
        file,
        hits: Vec::new(),
    };
    scan.visit_file(&tree);
    scan.hits
}

/// Whether `hit` is an [`ALLOWED`] entry.
fn allowed(hit: &Hit) -> bool {
    ALLOWED
        .iter()
        .any(|a| a.file == hit.0 && a.ty == hit.1 && a.field == hit.2)
}

/// No runtime source has a derived `Debug` that prints a secret-role field, and
/// every allowlist entry matches a field the scan flagged.
#[test]
fn no_derived_debug_prints_a_secret() {
    let root = e2e_support::manifest_dir!().join("src");
    let sources = production_sources(rust_sources(&root));
    for required in [
        "server.rs",
        "principal.rs",
        "dsn.rs",
        "secret.rs",
        "redact.rs",
    ] {
        assert!(
            sources.iter().any(|(name, _)| name == required),
            "the source walk did not read {required}"
        );
    }
    let all: Vec<Hit> = sources
        .iter()
        .flat_map(|(name, src)| hits(name, src))
        .collect();
    let violations: Vec<&Hit> = all.iter().filter(|h| !allowed(h)).collect();
    assert_eq!(violations, Vec::<&Hit>::new());
    for entry in &ALLOWED {
        assert!(
            all.iter()
                .any(|h| h.0 == entry.file && h.1 == entry.ty && h.2 == entry.field),
            "stale allowlist entry {}::{}.{}",
            entry.file,
            entry.ty,
            entry.field
        );
    }
}

/// Whether `attrs` mark a `#[test]` / `#[tokio::test]` function.
fn is_test_fn(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"))
}

/// Collects every non-test hand-written `impl IpeStringify` of one file, as
/// `file:Type`.
struct ShowImplScan<'a> {
    file: &'a str,
    hits: Vec<String>,
}

impl<'ast> Visit<'ast> for ShowImplScan<'_> {
    fn visit_item_mod(&mut self, node: &'ast ItemMod) {
        if !cfg_test_only(&node.attrs) {
            visit::visit_item_mod(self, node);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast ItemFn) {
        if !is_test_fn(&node.attrs) && !cfg_test_only(&node.attrs) {
            visit::visit_item_fn(self, node);
        }
    }

    fn visit_item_impl(&mut self, node: &'ast ItemImpl) {
        if cfg_test_only(&node.attrs) {
            return;
        }
        let shows = node.trait_.as_ref().is_some_and(|(path, _)| {
            path.segments
                .last()
                .is_some_and(|seg| seg.ident == "IpeStringify")
        });
        if shows {
            let ty = match &*node.self_ty {
                Type::Path(tp) => tp
                    .path
                    .segments
                    .last()
                    .map_or_else(String::new, |seg| seg.ident.to_string()),
                _ => "<type>".to_owned(),
            };
            self.hits.push(format!("{}:{ty}", self.file));
        }
        visit::visit_item_impl(self, node);
    }
}

/// Every non-test hand-written `impl IpeStringify` of `src`, read as `file`.
#[allow(clippy::expect_used)] // an unparsable source must fail the scan, never be skipped
fn show_impls(file: &str, src: &str) -> Vec<String> {
    let tree = syn::parse_file(src).expect("a runtime source parses");
    let mut scan = ShowImplScan {
        file,
        hits: Vec::new(),
    };
    scan.visit_file(&tree);
    scan.hits
}

/// The hand-written `impl IpeStringify` sites of `sources` outside
/// [`SHOW_IMPL_FILES`].
fn stray_show_impls(sources: &[(String, String)]) -> Vec<String> {
    sources
        .iter()
        .filter(|(name, _)| !SHOW_IMPL_FILES.contains(&name.as_str()))
        .flat_map(|(name, src)| show_impls(name, src))
        .collect()
}

/// Outside test code, a runtime type's `IpeStringify` is a `show_row!` row
/// unless it sits in [`SHOW_IMPL_FILES`], and each listed file still holds one.
#[test]
fn every_runtime_show_impl_is_a_listed_row() {
    let root = e2e_support::manifest_dir!().join("src");
    let sources = production_sources(rust_sources(&root));
    assert_eq!(stray_show_impls(&sources), Vec::<String>::new());
    for file in SHOW_IMPL_FILES {
        let held = sources
            .iter()
            .find(|(name, _)| name == file)
            .map(|(name, src)| show_impls(name, src));
        assert!(
            held.is_some_and(|impls| !impls.is_empty()),
            "stale show-impl file {file}"
        );
    }
}

/// Outside test code, the backend renders through `Debug` only at the
/// [`DEBUG_SITES`] entries, each matched with its exact count, and never spells
/// the removed fallback.
#[test]
fn the_backend_renders_through_debug_only_at_listed_sites() {
    let sources = backend_sources();
    assert!(
        sources
            .iter()
            .any(|(name, _)| name == "rust/src/emit_types.rs"),
        "the backend walk did not read rust/src/emit_types.rs"
    );
    let mut keys: Vec<(&str, &str)> = DEBUG_SITES.iter().map(|e| (e.file, e.func)).collect();
    keys.sort_unstable();
    let listed = keys.len();
    keys.dedup();
    assert_eq!(keys.len(), listed, "a `DEBUG_SITES` entry is listed twice");
    let found = debug_findings(&sources);
    assert_eq!(found.fallback, Vec::<String>::new());
    assert_eq!(
        unlisted_debug_sites(&found.sites, DEBUG_SITES),
        Vec::<String>::new()
    );
}

/// The scan counts a new `Debug` site and refuses the fallback spellings,
/// while test code, attributes and doc comments stay out of its count.
#[test]
fn a_new_backend_debug_site_is_refused() {
    let src = r#"
        //! `{x:?}` in a module doc is never emitted.
        /// `fmt::Debug` in a doc comment is never emitted.
        fn listed(v: &str) -> String { format!("{v:?}") }
        fn offending(v: &str) -> String { let mut s = String::new(); s.push_str(&format!("({v:#?})")); s }
        fn bound<T: std::fmt::Debug>(_: T) {}
        fn fallback(b: &str) -> String { format!("(&ipe_runtime::stringify::Wrap({b})).dispatch()") }
        impl Emit { fn method(&self) -> String { concat!("x", "{:?}").to_owned() } }
        #[allow(clippy::useless_format, reason = "{x:?}")]
        fn attributed() -> String { String::new() }
        #[cfg(test)] mod tests { fn probe(v: &str) -> String { format!("{v:?}") } }
        #[test] fn case() { let _ = format!("{:?}", 1); }
        #[cfg(all(test, feature = "web"))] fn gated(v: &str) -> String { format!("{v:?}") }
        const TOP: &str = "{:?}";
    "#;
    let sources = [("emit.rs".to_owned(), src.to_owned())];
    let found = debug_findings(&sources);
    let sites: Vec<(&str, &str, usize)> = found
        .sites
        .iter()
        .map(|((file, func), count)| (file.as_str(), func.as_str(), *count))
        .collect();
    assert_eq!(
        sites,
        [
            ("emit.rs", "-", 1),
            ("emit.rs", "bound", 1),
            ("emit.rs", "listed", 1),
            ("emit.rs", "method", 1),
            ("emit.rs", "offending", 1),
        ]
    );
    assert_eq!(
        found.fallback,
        [
            "emit.rs:fallback: stringify::Wrap",
            "emit.rs:fallback: )).dispatch()"
        ]
    );
    let listed = [
        DebugSite {
            file: "emit.rs",
            func: "listed",
            count: 1,
            why: DIAGNOSTIC,
        },
        DebugSite {
            file: "emit.rs",
            func: "offending",
            count: 2,
            why: DIAGNOSTIC,
        },
        DebugSite {
            file: "emit.rs",
            func: "gone",
            count: 1,
            why: DIAGNOSTIC,
        },
    ];
    assert_eq!(
        unlisted_debug_sites(&found.sites, &listed),
        [
            "emit.rs:-: 1 unlisted `Debug` sites",
            "emit.rs:bound: 1 unlisted `Debug` sites",
            "emit.rs:method: 1 unlisted `Debug` sites",
            "emit.rs:offending: 1 `Debug` sites, listed 2",
            "emit.rs:gone: stale entry, no `Debug` site",
        ]
    );
}

/// One more `Debug` rendering in a listed function breaks its exact count.
#[test]
fn one_more_debug_site_in_a_listed_function_is_refused() {
    let one = [(
        "emit.rs".to_owned(),
        "fn report(k: &str) -> String { format!(\"kernel {k:?}\") }".to_owned(),
    )];
    let two = [(
        "emit.rs".to_owned(),
        "fn report(k: &str) -> String { format!(\"kernel {k:?}\") + &format!(\"{k:?}\") }"
            .to_owned(),
    )];
    let listed = [DebugSite {
        file: "emit.rs",
        func: "report",
        count: 1,
        why: DIAGNOSTIC,
    }];
    assert_eq!(
        unlisted_debug_sites(&debug_findings(&one).sites, &listed),
        Vec::<String>::new()
    );
    assert_eq!(
        unlisted_debug_sites(&debug_findings(&two).sites, &listed),
        ["emit.rs:report: 2 `Debug` sites, listed 1"]
    );
}

/// The `Debug` sites `files` hold outside test code, as `file:func`.
fn sites_of(files: &[(&str, &str)]) -> Vec<String> {
    let sources: Vec<(String, String)> = files
        .iter()
        .map(|(name, src)| ((*name).to_owned(), (*src).to_owned()))
        .collect();
    debug_findings(&sources)
        .sites
        .keys()
        .map(|(file, func)| format!("{file}:{func}"))
        .collect()
}

/// A probe file with one `Debug` site.
const PROBE: &str = "fn probe(v: &str) -> String { format!(\"{v:?}\") }";

/// A file only an out-of-line `#[cfg(test)] mod` loads is test code, exactly
/// like an inline `#[cfg(test)] mod`: beside a non-root parent, under a
/// `mod.rs`, through `#[path]`, and transitively below another test-only file.
#[test]
fn a_file_only_a_test_module_loads_is_not_scanned() {
    assert_eq!(
        sites_of(&[
            ("rust/src/project.rs", "#[cfg(test)]\nmod helpers;\n"),
            ("rust/src/project/helpers.rs", PROBE),
        ]),
        Vec::<String>::new()
    );
    assert_eq!(
        sites_of(&[
            (
                "src/web/mod.rs",
                "#[cfg(all(test, feature = \"web\"))]\nmod t;\n"
            ),
            ("src/web/t/mod.rs", PROBE),
        ]),
        Vec::<String>::new()
    );
    assert_eq!(
        sites_of(&[
            (
                "src/web/mod.rs",
                "#[cfg(test)]\n#[path = \"../x_test.rs\"]\nmod x;\n"
            ),
            ("src/x_test.rs", PROBE),
        ]),
        Vec::<String>::new()
    );
    assert_eq!(
        sites_of(&[
            ("src/a.rs", "#[cfg(test)]\nmod b;\n"),
            ("src/a/b.rs", "mod c;\n"),
            ("src/a/b/c.rs", PROBE),
        ]),
        Vec::<String>::new()
    );
}

/// A file a production path can also load stays scanned, so its `Debug` site
/// stays red: an unconditional or not-provably-test `mod`, a second production
/// declaration, a `cfg_attr` or a pathed inline parent the resolver does not
/// model, an `include!`, a crate root, and a `..` above the walked root.
#[test]
fn a_file_production_can_load_is_still_scanned() {
    let probe = |file: &str| vec![format!("{file}:probe")];
    assert_eq!(
        sites_of(&[
            ("rust/src/project.rs", "mod helpers;\n"),
            ("rust/src/project/helpers.rs", PROBE),
        ]),
        probe("rust/src/project/helpers.rs")
    );
    assert_eq!(
        sites_of(&[
            ("src/a.rs", "#[cfg(any(test, feature = \"x\"))]\nmod b;\n"),
            ("src/a/b.rs", PROBE),
        ]),
        probe("src/a/b.rs")
    );
    assert_eq!(
        sites_of(&[
            (
                "src/a.rs",
                "#[cfg(test)]\nmod b;\n#[path = \"a/b.rs\"]\nmod b_live;\n",
            ),
            ("src/a/b.rs", PROBE),
        ]),
        probe("src/a/b.rs")
    );
    assert_eq!(
        sites_of(&[
            (
                "src/a.rs",
                "#[cfg(test)]\n#[cfg_attr(feature = \"x\", path = \"other.rs\")]\nmod b;\n",
            ),
            ("src/a/b.rs", PROBE),
        ]),
        probe("src/a/b.rs")
    );
    assert_eq!(
        sites_of(&[
            (
                "src/a.rs",
                "#[path = \"elsewhere\"]\nmod inner {\n    #[cfg(test)]\n    mod b;\n}\n",
            ),
            ("src/a/inner/b.rs", PROBE),
        ]),
        probe("src/a/inner/b.rs")
    );
    assert_eq!(
        sites_of(&[
            (
                "src/a.rs",
                "#[cfg(test)]\nmod b;\nfn live() { include!(\"a/b.rs\"); }\n",
            ),
            ("src/a/b.rs", PROBE),
        ]),
        probe("src/a/b.rs")
    );
    assert_eq!(
        sites_of(&[
            ("src/a.rs", "#[cfg(test)]\n#[path = \"lib.rs\"]\nmod l;\n"),
            ("src/lib.rs", PROBE),
        ]),
        probe("src/lib.rs")
    );
    assert_eq!(
        sites_of(&[
            (
                "web/mod.rs",
                "#[cfg(test)]\n#[path = \"../../t.rs\"]\nmod t;\n"
            ),
            ("t.rs", PROBE),
        ]),
        probe("t.rs")
    );
}

/// A literal is read by its decoded value, so an escaped `{:?}` still counts,
/// and every other way to render through `Debug` counts too: a `Debug::fmt`
/// path or spelling, and `dbg!` as an invocation or a spelling.
#[test]
fn an_escaped_or_other_debug_entry_is_refused() {
    let src = r#"
        fn hex_escape(v: u8) -> String { format!("{:\x3f}", v) }
        fn unicode_escape() -> String { String::from("{:\u{3f}}") }
        fn alternate_escape() -> String { String::from("{v:#\x3f}") }
        fn byte_escape() -> &'static [u8] { b"{:\x3f}" }
        fn cstr_escape() -> &'static CStr { c"{:\x3f}" }
        fn trait_name_escape() -> String { String::from("fmt::Debu\x67") }
        fn method_text() -> String { String::from("Debug::fmt(&v, f)") }
        fn method_path(v: &u8, f: &mut Formatter) -> Result { Debug::fmt(v, f) }
        fn full_path(v: &u8, f: &mut Formatter) -> Result { std::fmt::Debug::fmt(v, f) }
        fn method_in_macro(v: &u8, f: &mut Formatter) -> Vec<Result> { vec![Debug::fmt(v, f)] }
        fn dbg_text() -> String { String::from("dbg!(v)") }
        fn dbg_call(v: u8) -> u8 { dbg!(v) }
        fn dbg_qualified(v: u8) -> u8 { std::dbg!(v) }
        fn dbg_in_macro() -> Vec<u8> { vec![dbg!(1)] }
        fn plain(v: &str) -> String { format!("{v}") }
    "#;
    let sources = [("emit.rs".to_owned(), src.to_owned())];
    let found = debug_findings(&sources);
    let sites: Vec<(&str, usize)> = found
        .sites
        .iter()
        .map(|((_, func), count)| (func.as_str(), *count))
        .collect();
    assert_eq!(
        sites,
        [
            ("alternate_escape", 1),
            ("byte_escape", 1),
            ("cstr_escape", 1),
            ("dbg_call", 1),
            ("dbg_in_macro", 1),
            ("dbg_qualified", 1),
            ("dbg_text", 1),
            ("full_path", 1),
            ("hex_escape", 1),
            ("method_in_macro", 1),
            ("method_path", 1),
            ("method_text", 1),
            ("trait_name_escape", 1),
            ("unicode_escape", 1),
        ]
    );
    assert_eq!(found.fallback, Vec::<String>::new());
}

#[test]
fn a_hand_written_show_impl_outside_the_listed_files_is_refused() {
    let src = "impl IpeStringify for Widget { fn ipe_show(&self) -> String { String::new() } }
        impl<T> crate::stringify::IpeStringify for Holder<T> { fn ipe_show(&self) -> String { String::new() } }
        impl std::fmt::Display for Widget { fn fmt(&self, f: &mut Formatter) -> Result { Ok(()) } }
        show_row!(\"Widget\", Value, [] Widget, |w| w.0.ipe_show());
        #[cfg(test)] mod tests { impl IpeStringify for Probe { fn ipe_show(&self) -> String { String::new() } } }
        #[cfg(all(test, feature = \"tui\"))] impl IpeStringify for Gated { fn ipe_show(&self) -> String { String::new() } }";
    let sources = [
        ("widget.rs".to_owned(), src.to_owned()),
        ("stringify.rs".to_owned(), src.to_owned()),
    ];
    assert_eq!(
        stray_show_impls(&sources),
        ["widget.rs:Widget", "widget.rs:Holder"]
    );
}

/// The flagged fields of a fixture, as `type.field` strings.
fn fixture_hits(src: &str) -> Vec<String> {
    hits("fixture.rs", src)
        .into_iter()
        .map(|(_, ty, field)| format!("{ty}.{field}"))
        .collect()
}

#[test]
fn a_plain_secret_role_field_is_refused() {
    let src = "#[derive(Clone, Debug)]
        pub struct Req { pub path: String, pub headers: HashMap<String, String>, authToken: String }
        #[derive(std::fmt::Debug)]
        enum Ev { Login { password: String }, Tick(i64) }";
    assert_eq!(
        fixture_hits(src),
        ["Req.headers", "Req.authToken", "Ev.password"]
    );
}

#[test]
fn every_field_of_a_secret_role_struct_is_refused() {
    let src = "#[derive(Debug)] struct ApiToken(String);
        #[derive(Debug)] struct SessionSid { raw: String, issued: i64 }";
    assert_eq!(
        fixture_hits(src),
        ["ApiToken.0", "SessionSid.raw", "SessionSid.issued"]
    );
}

#[test]
fn redacting_fields_and_test_only_items_are_admitted() {
    let src = "#[derive(Debug)]
        struct Req { headers: Redacted<HashMap<String, String>>, cookie: crate::redact::Redacted<String>,
                     password: Option<Secret>, tokens: Vec<Secret>, key: Key }
        #[derive(Debug)] struct ApiToken(Redacted<String>);
        struct NoDebug { password: String }
        #[cfg(test)] #[derive(Debug)] struct Fixture { password: String }
        #[cfg(test)] mod tests { #[derive(Debug)] struct Inner { token: String } }
        #[tokio::test] async fn t() { #[derive(Debug)] struct Local { token: String } }
        #[derive(Debug)] struct Passive { passive: String, header: Vec<String> }";
    assert_eq!(fixture_hits(src), Vec::<String>::new());
}

#[test]
fn an_unproven_cfg_keeps_the_item_scanned() {
    let src = "#[cfg(not(test))] #[derive(Debug)] struct A { token: String }
        #[cfg(any(test, feature = \"server\"))] #[derive(Debug)] struct B { cookies: Vec<String> }
        #[derive(Debug)] struct C { token: Option<String> }";
    assert_eq!(fixture_hits(src), ["A.token", "B.cookies", "C.token"]);
}

#[test]
fn a_flagged_field_outside_the_allowlist_is_not_allowed() {
    let user = (
        "dsn.rs".to_owned(),
        "Credentials".to_owned(),
        "user".to_owned(),
    );
    assert!(allowed(&user));
    let elsewhere = (
        "db.rs".to_owned(),
        "Credentials".to_owned(),
        "user".to_owned(),
    );
    assert!(!allowed(&elsewhere));
    let other_field = (
        "dsn.rs".to_owned(),
        "Credentials".to_owned(),
        "host".to_owned(),
    );
    assert!(!allowed(&other_field));
}

/// The runtime files that may name `dev_view`: its definition and its one
/// caller.
const DEV_VIEW_FILES: &[&str] = &["stringify.rs", "debug.rs"];

/// The one runtime file that may name `DevToken`.
const DEV_TOKEN_FILES: &[&str] = &["stringify.rs"];

/// Every identifier of `stream`, macro bodies included, raw prefix stripped.
fn idents(stream: TokenStream, out: &mut Vec<String>) {
    for tree in stream {
        match tree {
            TokenTree::Ident(ident) => {
                let text = ident.to_string();
                out.push(
                    text.strip_prefix("r#")
                        .map_or_else(|| text.clone(), str::to_owned),
                );
            }
            TokenTree::Group(group) => idents(group.stream(), out),
            TokenTree::Punct(_) | TokenTree::Literal(_) => {}
        }
    }
}

/// The identifiers of `src`, test code included.
#[allow(clippy::expect_used)] // an untokenizable source must fail the scan, never be skipped
fn source_idents(src: &str) -> Vec<String> {
    let stream: TokenStream = src.parse().expect("a scanned source tokenizes");
    let mut names = Vec::new();
    idents(stream, &mut names);
    names
}

/// Each `file:ident` of `sources` naming `dev_view` or `DevToken` outside the
/// files allowed to, matched on the exact relative path.
fn stray_dev_view_names(sources: &[(String, String)]) -> Vec<String> {
    let mut stray = Vec::new();
    for (name, src) in sources {
        for ident in source_idents(src) {
            let allowed = match ident.as_str() {
                "dev_view" => DEV_VIEW_FILES,
                "DevToken" => DEV_TOKEN_FILES,
                _ => continue,
            };
            if !allowed.contains(&name.as_str()) {
                stray.push(format!("{name}:{ident}"));
            }
        }
    }
    stray
}

/// `DevToken` is named only in `stringify.rs` and `dev_view` only there and in
/// `debug.rs`, across the runtime sources and every emitted golden, so the dev
/// view has one constructor and one caller.
#[test]
fn dev_view_constructed_only_in_stringify_called_only_in_debug() {
    let runtime = rust_sources(&e2e_support::manifest_dir!().join("src"));
    let golden_root = e2e_support::manifest_dir!().join("../../../tests/golden");
    assert!(
        golden_root.is_dir(),
        "no golden tree at {}",
        golden_root.display()
    );
    let goldens: Vec<(String, String)> = rust_sources(&golden_root)
        .into_iter()
        .map(|(name, src)| (format!("golden/{name}"), src))
        .collect();
    assert!(!goldens.is_empty(), "the golden walk read no file");
    for file in DEV_VIEW_FILES {
        let named = runtime
            .iter()
            .find(|(name, _)| name == file)
            .is_some_and(|(_, src)| source_idents(src).iter().any(|i| i == "dev_view"));
        assert!(named, "stale dev-view file {file}");
    }
    assert_eq!(stray_dev_view_names(&runtime), Vec::<String>::new());
    assert_eq!(stray_dev_view_names(&goldens), Vec::<String>::new());
}

#[test]
fn a_dev_view_name_outside_its_files_is_refused() {
    let src = "use crate::stringify::dev_view as dv;
        fn pointer() -> fn() -> View { crate::stringify::dev_view }
        fn forged() -> View { View::Dev(DevToken(())) }
        fn in_macro() -> String { format!(\"{}\", r#dev_view().tag()) }
        #[cfg(test)] mod tests { fn probe() -> View { dev_view() } }
        fn plain() -> View { View::Shown }";
    let sources = [
        ("server.rs".to_owned(), src.to_owned()),
        ("debug.rs".to_owned(), src.to_owned()),
        ("dom/debug.rs".to_owned(), src.to_owned()),
        ("golden/stringify.rs".to_owned(), src.to_owned()),
    ];
    let mut expected = Vec::new();
    for file in ["server.rs", "dom/debug.rs", "golden/stringify.rs"] {
        for ident in ["dev_view", "dev_view", "DevToken", "dev_view", "dev_view"] {
            expected.push(format!("{file}:{ident}"));
        }
        if file == "server.rs" {
            expected.push("debug.rs:DevToken".to_owned());
        }
    }
    assert_eq!(stray_dev_view_names(&sources), expected);
}

// ─── The credential header-name rule has one home ────────────────────────────

/// The one runtime file that holds the credential header-name rule.
const CREDENTIAL_RULE_FILE: &str = "redact.rs";

/// The rule's whole-name list in [`CREDENTIAL_RULE_FILE`]. Its string elements
/// are the names the scan probes, so a name added to the rule is probed too.
const CREDENTIAL_RULE_LIST: &str = "CREDENTIAL_HEADERS";

/// The source of [`CREDENTIAL_RULE_FILE`], the one place the probed names are
/// read from.
const CREDENTIAL_RULE_SOURCE: &str = include_str!("../src/redact.rs");

/// The string elements of the top-level [`CREDENTIAL_RULE_LIST`] array of
/// `src`: the header names the credential rule lists. A production list naming
/// one outside [`CREDENTIAL_RULE_FILE`] is a second rule, which drifts from the
/// first.
#[allow(clippy::expect_used)] // an unparsable rule file must fail the scan, never be skipped
fn credential_rule_names(src: &str) -> Vec<String> {
    let tree = syn::parse_file(src).expect("the credential rule file parses");
    let names: Vec<String> = tree
        .items
        .iter()
        .find_map(|item| match item {
            Item::Const(list) if list.ident == CREDENTIAL_RULE_LIST => match &*list.expr {
                Expr::Array(array) => Some(
                    array
                        .elems
                        .iter()
                        .filter_map(|elem| match elem {
                            Expr::Lit(ExprLit {
                                lit: Lit::Str(lit), ..
                            }) => Some(lit.value()),
                            _ => None,
                        })
                        .collect(),
                ),
                _ => None,
            },
            _ => None,
        })
        .unwrap_or_default();
    assert!(
        !names.is_empty(),
        "{CREDENTIAL_RULE_FILE} holds no `{CREDENTIAL_RULE_LIST}` array of names"
    );
    names
}

/// A production header-name list outside the rule file that classifies
/// something other than credentials.
struct HeaderList {
    file: &'static str,
    func: &'static str,
    /// Why the list is not a credential rule.
    #[allow(dead_code)] // documentation carried with the entry
    why: &'static str,
}

/// Every admitted header-name list, matched exactly by file and function.
const HEADER_LISTS: [HeaderList; 2] = [
    HeaderList {
        file: "web/console_proxy.rs",
        func: "is_hop_by_hop",
        why: "the RFC 7230 §6.1 hop-by-hop set a proxy strips; `proxy-authorization` is \
              listed there as hop-by-hop, not as a credential",
    },
    HeaderList {
        file: "http_header.rs",
        func: "header_arity",
        why: "the closed header-arity table: `Cookie` and `Set-Cookie` are named only to \
              pick the cookie-jar reading of a repeated header, never to redact or select a \
              credential",
    },
];

/// One header-name list site: `(file, function)`.
type ListSite = (String, String);

/// Collects every production site of one file where a string literal naming a
/// probed header stands as a list element or a pattern alternative.
struct HeaderListScan<'a> {
    file: &'a str,
    probes: &'a [String],
    funcs: Vec<String>,
    hits: Vec<ListSite>,
}

impl HeaderListScan<'_> {
    fn func(&self) -> String {
        self.funcs.last().map_or(NO_FUNC, String::as_str).to_owned()
    }

    fn within(&mut self, name: String, walk: impl FnOnce(&mut Self)) {
        self.funcs.push(name);
        walk(self);
        self.funcs.pop();
    }

    /// Record `text` when it names a probed header, whatever its ASCII case.
    fn probe(&mut self, text: &str) {
        if self
            .probes
            .iter()
            .any(|probe| probe.eq_ignore_ascii_case(text))
        {
            self.hits.push((self.file.to_owned(), self.func()));
        }
    }

    /// Probe every element of a list that is a bare string literal.
    fn elements(&mut self, elems: &Punctuated<Expr, Token![,]>) {
        for elem in elems {
            if let Expr::Lit(ExprLit {
                lit: Lit::Str(lit), ..
            }) = elem
            {
                self.probe(&lit.value());
            }
        }
    }

    /// Probe every string literal token of a `matches!` body, nested groups
    /// included.
    fn tokens(&mut self, stream: TokenStream) {
        for tree in stream {
            match tree {
                TokenTree::Group(group) => self.tokens(group.stream()),
                TokenTree::Literal(token) => {
                    if let Lit::Str(lit) = Lit::new(token) {
                        self.probe(&lit.value());
                    }
                }
                TokenTree::Ident(_) | TokenTree::Punct(_) => {}
            }
        }
    }
}

impl<'ast> Visit<'ast> for HeaderListScan<'_> {
    fn visit_attribute(&mut self, _: &'ast Attribute) {}

    fn visit_item(&mut self, node: &'ast Item) {
        if cfg_test_only(item_attrs(node)) {
            return;
        }
        if let Item::Fn(f) = node {
            if !is_test_fn(&f.attrs) {
                self.within(f.sig.ident.to_string(), |scan| {
                    visit::visit_item(scan, node)
                });
            }
            return;
        }
        visit::visit_item(self, node);
    }

    fn visit_impl_item(&mut self, node: &'ast ImplItem) {
        if cfg_test_only(impl_item_attrs(node)) {
            return;
        }
        if let ImplItem::Fn(f) = node {
            if !is_test_fn(&f.attrs) {
                self.within(f.sig.ident.to_string(), |scan| {
                    visit::visit_impl_item(scan, node);
                });
            }
            return;
        }
        visit::visit_impl_item(self, node);
    }

    fn visit_trait_item(&mut self, node: &'ast TraitItem) {
        if cfg_test_only(trait_item_attrs(node)) {
            return;
        }
        if let TraitItem::Fn(f) = node {
            self.within(f.sig.ident.to_string(), |scan| {
                visit::visit_trait_item(scan, node);
            });
            return;
        }
        visit::visit_trait_item(self, node);
    }

    fn visit_expr_array(&mut self, node: &'ast ExprArray) {
        self.elements(&node.elems);
        visit::visit_expr_array(self, node);
    }

    fn visit_pat(&mut self, node: &'ast Pat) {
        if let Pat::Lit(ExprLit {
            lit: Lit::Str(lit), ..
        }) = node
        {
            self.probe(&lit.value());
        }
        visit::visit_pat(self, node);
    }

    fn visit_macro(&mut self, node: &'ast Macro) {
        let name = node
            .path
            .segments
            .last()
            .map_or_else(String::new, |seg| seg.ident.to_string());
        match name.as_str() {
            "matches" => self.tokens(node.tokens.clone()),
            "vec" => {
                if let Ok(elems) =
                    Punctuated::<Expr, Token![,]>::parse_terminated.parse2(node.tokens.clone())
                {
                    self.elements(&elems);
                }
            }
            _ => {}
        }
        visit::visit_macro(self, node);
    }
}

/// Every production header-name list site of `src`, read as the file `file`.
#[allow(clippy::expect_used)] // an unparsable source must fail the scan, never be skipped
fn header_list_sites(probes: &[String], file: &str, src: &str) -> Vec<ListSite> {
    let tree = syn::parse_file(src).expect("a runtime source parses");
    let mut scan = HeaderListScan {
        file,
        probes,
        funcs: Vec::new(),
        hits: Vec::new(),
    };
    scan.visit_file(&tree);
    scan.hits
}

/// Whether `site` is a [`HEADER_LISTS`] entry.
fn admitted_header_list(site: &ListSite) -> bool {
    HEADER_LISTS
        .iter()
        .any(|entry| entry.file == site.0 && entry.func == site.1)
}

/// Outside test code, a string literal naming a credential header stands in a
/// list or a pattern only in [`CREDENTIAL_RULE_FILE`], which holds the rule,
/// or at a [`HEADER_LISTS`] entry; and each entry still matches a site.
#[test]
fn the_credential_header_rule_has_one_home() {
    let root = e2e_support::manifest_dir!().join("src");
    let sources = rust_sources(&root);
    let probes = credential_rule_names(CREDENTIAL_RULE_SOURCE);
    let rule = sources
        .iter()
        .find(|(name, _)| name == CREDENTIAL_RULE_FILE)
        .map(|(name, src)| header_list_sites(&probes, name, src));
    assert!(
        rule.is_some_and(|sites| !sites.is_empty()),
        "{CREDENTIAL_RULE_FILE} holds no credential header-name list"
    );
    let elsewhere: Vec<ListSite> = sources
        .iter()
        .filter(|(name, _)| name != CREDENTIAL_RULE_FILE)
        .flat_map(|(name, src)| header_list_sites(&probes, name, src))
        .collect();
    let violations: Vec<&ListSite> = elsewhere
        .iter()
        .filter(|site| !admitted_header_list(site))
        .collect();
    assert_eq!(violations, Vec::<&ListSite>::new());
    for entry in &HEADER_LISTS {
        assert!(
            elsewhere
                .iter()
                .any(|site| site.0 == entry.file && site.1 == entry.func),
            "stale header-list entry {}:{}",
            entry.file,
            entry.func
        );
    }
}

/// The header-list scan sees a list in an array, a `vec!`, a `matches!` and a
/// match arm, in any ASCII case, of any name the rule's list holds, and skips
/// test code, a single-header call argument and a list of pairs.
#[test]
fn a_second_credential_header_list_is_refused() {
    let src = r#"
        fn array() -> bool { ["Authorization", "cookie"].contains(&"x") }
        fn vector() -> Vec<&'static str> { vec!["Set-Cookie"] }
        fn matched(name: &str) -> bool { matches!(name, ("x-api-key" | "accept")) }
        fn armed(name: &str) -> bool { match name { "proxy-authorization" | "te" => true, _ => false } }
        const TOKENS: [&str; 2] = ["X-Auth-Token", "x-csrf-token"];
        fn single(h: &mut Headers) { h.set("authorization", "v"); }
        fn pairs() -> Vec<(&'static str, &'static str)> { vec![("Authorization", "v")] }
        fn plain() -> bool { ["content-type", "accept"].contains(&"x") }
        #[cfg(test)] mod tests { fn probe() -> bool { ["authorization"].is_empty() } }
    "#;
    let site = |func: &str| ("probe.rs".to_owned(), func.to_owned());
    let probes = credential_rule_names(CREDENTIAL_RULE_SOURCE);
    assert_eq!(
        header_list_sites(&probes, "probe.rs", src),
        vec![
            site("array"),
            site("array"),
            site("vector"),
            site("matched"),
            site("armed"),
            site(NO_FUNC),
            site(NO_FUNC),
        ]
    );
}

/// The probed names are read from the rule's own list, so a source without it
/// fails the scan rather than probing nothing.
#[test]
#[should_panic(expected = "holds no `CREDENTIAL_HEADERS` array of names")]
fn a_rule_file_without_its_list_fails_the_scan() {
    credential_rule_names("const OTHER: [&str; 1] = [\"authorization\"];");
}
