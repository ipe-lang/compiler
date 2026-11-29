//! Request-target log scan: no runtime function both reads a request target
//! and writes a log or telemetry sink.
//!
//! A request-scoped record names its route through a `RouteLabel`, never the
//! concrete target the request was asked under. This scan is the second
//! boundary on that rule: over the runtime's production source, a function
//! that calls a sink from the closed list [`SINKS`] (or any
//! `emit_runtime_log_*` variant) and also reads a request target (`.uri()`,
//! `.path_and_query()`, `request_path(..)`, a `.path()`/`.query()` on a URI,
//! or a `.path`/`.query` field of a request binding) is refused, keyed by its
//! file and name, unless [`EXCEPTIONS`] names it with its reason. The scan is
//! function-scoped, so an alias (`let p = uri.path();`) is caught with the
//! read it aliases. Test-only code is not scanned.

use std::collections::{BTreeMap, BTreeSet};

use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{Expr, ImplItem, ImplItemFn, Item, ItemFn, Macro, Member, Token, TraitItem};

use crate::cfg_scan::{cfg_test_only, expr_attrs, impl_item_attrs, item_attrs, trait_item_attrs};
use crate::source_tree::rust_sources;

/// The runtime crate's production source root, relative to this crate's manifest.
const RUNTIME_SRC: &str = "../runtime/rust/src";

/// The closed list of log and telemetry sinks.
const SINKS: &[&str] = &[
    "emit_runtime_log",
    "write_stderr_line",
    "record_span",
    "record_log",
    "log_runtime_failure",
];

/// Every `emit_runtime_log` variant is a sink, listed or not.
const SINK_PREFIX: &str = "emit_runtime_log_";

/// The bindings a `.path` / `.query` field read names a request through.
const REQUEST_BINDINGS: &[&str] = &["req", "request", "r"];

/// The functions that may both read a request target and call a sink, keyed
/// `file::fn`, each with why its sink calls carry no target.
const EXCEPTIONS: &[(&str, &str)] = &[
    (
        "web/observability.rs::track",
        "reads the path only to gate the console surface and skip internal \
         paths; its records name the response's route label",
    ),
    (
        "web/csrf.rs::csrf_middleware",
        "reads the path only to exempt internal endpoints; its records are \
         fixed reason strings",
    ),
    (
        "web/mod.rs::serve_page",
        "reads the URI to answer a canonical redirect and browser-noise \
         paths; its one log line is a driver refusal that names no target",
    ),
];

/// The key a sink call or read outside every fn is counted under.
const OUTSIDE_FN: &str = "<outside every fn>";

/// The sinks and target reads one function holds.
#[derive(Default)]
struct Facts {
    sinks: BTreeSet<String>,
    reads: BTreeSet<&'static str>,
}

/// Whether `name` is a sink.
fn is_sink(name: &str) -> bool {
    SINKS.contains(&name) || name.starts_with(SINK_PREFIX)
}

/// The single identifier `expr` names, under any parentheses or reference.
fn single_ident(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(p) if p.qself.is_none() && p.path.segments.len() == 1 => {
            p.path.segments.first().map(|s| s.ident.to_string())
        }
        Expr::Paren(inner) => single_ident(&inner.expr),
        Expr::Group(inner) => single_ident(&inner.expr),
        Expr::Reference(inner) => single_ident(&inner.expr),
        _ => None,
    }
}

/// Whether `expr` is a request URI: a `uri…` binding, a `.uri` field, or a
/// `.uri()` call.
fn is_uri(expr: &Expr) -> bool {
    match expr {
        Expr::Field(f) => matches!(&f.member, Member::Named(n) if n.to_string().starts_with("uri")),
        Expr::MethodCall(m) => m.method == "uri",
        Expr::Paren(inner) => is_uri(&inner.expr),
        Expr::Reference(inner) => is_uri(&inner.expr),
        _ => single_ident(expr).is_some_and(|n| n.starts_with("uri")),
    }
}

/// The request-target read `expr` itself is, if any.
fn target_read(expr: &Expr) -> Option<&'static str> {
    match expr {
        Expr::MethodCall(m) if m.method == "uri" && m.args.is_empty() => Some("`.uri()`"),
        Expr::MethodCall(m) if m.method == "path_and_query" => Some("`.path_and_query()`"),
        Expr::MethodCall(m) if m.method == "request_path" => Some("`request_path()`"),
        Expr::MethodCall(m)
            if (m.method == "path" || m.method == "query") && is_uri(&m.receiver) =>
        {
            Some("a URI `.path()`/`.query()`")
        }
        Expr::Call(c) => match c.func.as_ref() {
            Expr::Path(p)
                if p.path
                    .segments
                    .last()
                    .is_some_and(|s| s.ident == "request_path") =>
            {
                Some("`request_path()`")
            }
            _ => None,
        },
        Expr::Field(f)
            if matches!(&f.member, Member::Named(n) if n == "path" || n == "query")
                && single_ident(&f.base)
                    .is_some_and(|b| REQUEST_BINDINGS.contains(&b.as_str())) =>
        {
            Some("a request `.path`/`.query` field")
        }
        _ => None,
    }
}

/// The sink `expr` itself calls, if any.
fn sink_call(expr: &Expr) -> Option<String> {
    let name = match expr {
        Expr::Call(c) => match c.func.as_ref() {
            Expr::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
            _ => None,
        },
        Expr::MethodCall(m) => Some(m.method.to_string()),
        _ => None,
    }?;
    is_sink(&name).then_some(name)
}

/// Every function's sinks and target reads in one file's production syntax.
#[derive(Default)]
struct Scan {
    fns: Vec<String>,
    facts: BTreeMap<String, Facts>,
}

impl Scan {
    fn here(&mut self) -> &mut Facts {
        let key = self
            .fns
            .last()
            .map_or(OUTSIDE_FN, String::as_str)
            .to_owned();
        self.facts.entry(key).or_default()
    }

    /// A macro body that does not parse as expressions, read token by token.
    fn scan_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        use proc_macro2::{Delimiter, TokenTree};
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        for pair in trees.windows(2) {
            if let [TokenTree::Ident(name), TokenTree::Group(g)] = pair
                && g.delimiter() == Delimiter::Parenthesis
            {
                let name = name.to_string();
                if is_sink(&name) {
                    self.here().sinks.insert(name);
                } else if name == "uri" || name == "path_and_query" || name == "request_path" {
                    self.here().reads.insert("a target read in a macro body");
                }
            }
        }
        for tree in trees {
            if let TokenTree::Group(group) = tree {
                self.scan_tokens(group.stream());
            }
        }
    }
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_item(&mut self, item: &'ast Item) {
        if !cfg_test_only(item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast ItemFn) {
        self.fns.push(item.sig.ident.to_string());
        visit::visit_item_fn(self, item);
        self.fns.pop();
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if !cfg_test_only(impl_item_attrs(item)) {
            visit::visit_impl_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, item: &'ast ImplItemFn) {
        self.fns.push(item.sig.ident.to_string());
        visit::visit_impl_item_fn(self, item);
        self.fns.pop();
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        if !cfg_test_only(trait_item_attrs(item)) {
            visit::visit_trait_item(self, item);
        }
    }

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        if !cfg_test_only(&arm.attrs) {
            visit::visit_arm(self, arm);
        }
    }

    fn visit_field_value(&mut self, field: &'ast syn::FieldValue) {
        if !cfg_test_only(&field.attrs) {
            visit::visit_field_value(self, field);
        }
    }

    fn visit_stmt(&mut self, stmt: &'ast syn::Stmt) {
        let attrs: &[syn::Attribute] = match stmt {
            syn::Stmt::Local(local) => &local.attrs,
            syn::Stmt::Macro(mac) => &mac.attrs,
            syn::Stmt::Item(_) | syn::Stmt::Expr(..) => &[],
        };
        if !cfg_test_only(attrs) {
            visit::visit_stmt(self, stmt);
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if cfg_test_only(expr_attrs(expr)) {
            return;
        }
        if let Some(sink) = sink_call(expr) {
            self.here().sinks.insert(sink);
        }
        if let Some(read) = target_read(expr) {
            self.here().reads.insert(read);
        }
        visit::visit_expr(self, expr);
    }

    /// A macro body that parses as comma-separated expressions is scanned as
    /// such; any other body is scanned token by token.
    fn visit_macro(&mut self, mac: &'ast Macro) {
        match mac.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) {
            Ok(args) => args.iter().for_each(|arg| self.visit_expr(arg)),
            Err(_) => self.scan_tokens(mac.tokens.clone()),
        }
        visit::visit_macro(self, mac);
    }
}

/// The functions of `src` that both read a request target and call a sink,
/// keyed `name::fn`, with what they read and call.
fn logging_readers(name: &str, src: &str) -> BTreeMap<String, String> {
    let parsed = syn::parse_file(src);
    assert!(
        parsed.is_ok(),
        "{name}: does not parse as Rust, so it cannot be proven to log no request target: {:?}",
        parsed.as_ref().err().map(ToString::to_string)
    );
    let mut scan = Scan::default();
    if let Ok(file) = &parsed {
        scan.visit_file(file);
    }
    scan.facts
        .into_iter()
        .filter(|(_, f)| !f.sinks.is_empty() && !f.reads.is_empty())
        .map(|(fn_name, f)| {
            let sinks: Vec<&str> = f.sinks.iter().map(String::as_str).collect();
            let reads: Vec<&str> = f.reads.iter().copied().collect();
            (
                format!("{name}::{fn_name}"),
                format!("reads {} and calls {}", reads.join(", "), sinks.join(", ")),
            )
        })
        .collect()
}

/// Every way `found` departs from `exceptions`: an unlisted function, or a
/// listed one that no longer both reads and logs.
fn departures(found: &BTreeMap<String, String>, exceptions: &[(&str, &str)]) -> Vec<String> {
    let mut out: Vec<String> = found
        .iter()
        .filter(|(key, _)| !exceptions.iter().any(|(listed, _)| listed == key))
        .map(|(key, what)| format!("`{key}` {what}"))
        .collect();
    for (listed, _) in exceptions {
        if !found.contains_key(*listed) {
            out.push(format!(
                "excepted `{listed}` no longer both reads a request target and calls a sink"
            ));
        }
    }
    out
}

/// The refused functions of a one-file fixture.
fn fixture(src: &str) -> Vec<String> {
    logging_readers("fixture.rs", src).into_keys().collect()
}

#[test]
fn a_request_field_read_beside_a_sink_is_refused() {
    let src = r#"fn handle(req: ServerRequest) { emit_runtime_log("http", &req.path); }"#;
    assert_eq!(fixture(src), ["fixture.rs::handle"]);
}

#[test]
fn an_aliased_uri_read_is_refused() {
    let src = r#"
fn handle(uri: &Uri) {
    let p = uri.path();
    let line = format!("GET {p}");
    crate::system::emit_runtime_log("http", &line);
}
"#;
    assert_eq!(fixture(src), ["fixture.rs::handle"]);
}

#[test]
fn an_unlisted_emit_runtime_log_variant_is_a_sink() {
    let src = r#"fn handle(req: Request) { emit_runtime_log_fresh("http", req.uri().path()); }"#;
    assert_eq!(fixture(src), ["fixture.rs::handle"]);
}

#[test]
fn every_listed_sink_beside_every_read_is_refused() {
    for sink in SINKS {
        for read in [
            "req.uri()",
            "parts.uri.path_and_query()",
            "request_path(&req)",
            "uri.query()",
            "req.query",
        ] {
            let src = format!("fn handle() {{ let t = {read}; telemetry::{sink}(&t); }}");
            assert_eq!(
                fixture(&src),
                ["fixture.rs::handle"],
                "`{read}` beside `{sink}`"
            );
        }
    }
}

#[test]
fn a_sink_inside_an_unparsed_macro_body_is_seen() {
    let src = r#"fn handle(req: Request) { let p = req.uri(); m!(=> emit_runtime_log("x", p)); }"#;
    assert_eq!(fixture(src), ["fixture.rs::handle"]);
}

#[test]
fn a_read_or_a_sink_alone_is_admitted() {
    let src = r#"
fn reads(req: Request) -> bool { req.uri().path() == "/" }
fn logs(route: &RouteLabel) { emit_runtime_log("http", &route.to_string()); }
fn other_paths(cfg: Config) { emit_runtime_log("io", &cfg.path); }
"#;
    assert!(fixture(src).is_empty());
}

#[test]
fn test_only_code_is_not_scanned() {
    let src = r#"
#[cfg(test)]
mod tests {
    fn fixture(req: Request) { record_log("info", req.uri().path()); }
}
"#;
    assert!(fixture(src).is_empty());
}

#[test]
fn a_stale_exception_is_red() {
    let departed = departures(&BTreeMap::new(), EXCEPTIONS);
    assert_eq!(
        departed.len(),
        EXCEPTIONS.len(),
        "an exception that matches nothing is stale: {departed:?}"
    );
}

/// Every listed sink is a function the runtime defines, so a renamed sink
/// cannot slip off the list unnoticed.
#[test]
fn every_listed_sink_is_defined() {
    let root = e2e_support::manifest_dir!().join(RUNTIME_SRC);
    let defined: BTreeSet<String> = rust_sources(&root)
        .iter()
        .filter_map(|(_, src)| syn::parse_file(src).ok())
        .flat_map(|file| {
            let mut names = FnNames::default();
            names.visit_file(&file);
            names.0
        })
        .collect();
    for sink in SINKS {
        assert!(
            defined.contains(*sink),
            "listed sink `{sink}` is defined nowhere in the runtime"
        );
    }
}

/// The names of every function a file defines.
#[derive(Default)]
struct FnNames(BTreeSet<String>);

impl<'ast> Visit<'ast> for FnNames {
    fn visit_item_fn(&mut self, item: &'ast ItemFn) {
        self.0.insert(item.sig.ident.to_string());
        visit::visit_item_fn(self, item);
    }

    fn visit_impl_item_fn(&mut self, item: &'ast ImplItemFn) {
        self.0.insert(item.sig.ident.to_string());
        visit::visit_impl_item_fn(self, item);
    }
}

/// No runtime function both reads a request target and calls a log or
/// telemetry sink, except where [`EXCEPTIONS`] names it.
#[test]
fn runtime_logs_no_request_target() {
    let root = e2e_support::manifest_dir!().join(RUNTIME_SRC);
    let sources = rust_sources(&root);
    assert!(
        sources
            .iter()
            .any(|(name, _)| name == "web/observability.rs"),
        "the source walk did not read web/observability.rs"
    );
    let mut found = BTreeMap::new();
    for (name, src) in &sources {
        found.extend(logging_readers(name, src));
    }
    let departed = departures(&found, EXCEPTIONS);
    assert!(
        departed.is_empty(),
        "a request-scoped record names its route by its `RouteLabel`, never the \
         request target:\n{}",
        departed.join("\n")
    );
}
