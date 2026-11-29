//! Request-target log scan: no runtime function both reads request data and
//! writes a log or telemetry sink, and a route label is built only where a
//! route table registers its routes.
//!
//! A request-scoped record names its route through a `RouteLabel`, never the
//! concrete target the request was asked under, and carries no header value,
//! except the capped, scrubbed refused Host that `inbound_authority` logs.
//! This scan is the second boundary on that rule, over the runtime's
//! production source:
//!
//! - A function that calls a sink and also reads request data is refused,
//!   unless [`EXCEPTIONS`] names it with its sink call count and its reason.
//!   The count is pinned, so an excepted function cannot gain a sink
//!   unreviewed. A sink is a call of [`SINKS`], any `emit_runtime_log_*`
//!   variant, a macro of [`PRINT_MACROS`], a `stderr()`/`stdout()` handle, or
//!   a name a `use … as` binds to one of these. A read is `.uri()` or a `.uri`
//!   field, `.path_and_query()`, `request_path(..)`, `strict_url(..)`,
//!   `.headers()` or a `.headers` field, a `.path()`/`.query()` on a URI or a
//!   parsed strict URL, a client-supplied field of a request binding, or a
//!   binding whose type holds one of [`REQUEST_TYPES`] or an extractor of
//!   [`GENERIC_EXTRACTORS`] anywhere: behind a reference, in a tuple, slice
//!   or array, or as a type argument (`Option<Extension<StrictUrl>>`), or a
//!   `self` or `Self` binding (bare or wrapped) in an impl of a request type.
//!   A type alias or associated type whose target holds a request type is a
//!   request type in every file; an `impl Trait`/`dyn Trait` bound whose type
//!   arguments hold one holds one too. A binding without a type annotation,
//!   in any pattern of a closure, `let`, `if let`, `match` or `for`, is a
//!   read when its name names a request. A whole request held is request
//!   data, so a function that holds one and calls a sink is refused whether
//!   it reads a field or hands the request on unread.
//! - Every runtime struct or enum with a field whose type holds a request
//!   type is itself listed in [`REQUEST_TYPES`], or in
//!   [`NOT_REQUEST_HOLDERS`] with why it holds no request data, so the list
//!   of request types stays closed over the types that wrap them.
//! - `RouteLabel`'s route constructors ([`LABEL_CTORS`]) are called only by
//!   the functions [`LABEL_BUILDERS`] pins, each with its call count; every
//!   constructor is crate-private, and `RouteLabel` gains no constructor and
//!   no conversion unreviewed: it stays a tuple struct of private fields with
//!   only the derives of [`LABEL_DERIVES`] and the attributes of
//!   [`LABEL_ATTRS`], and its tuple constructor is called only inside the
//!   functions of [`LABEL_FNS`].
//!
//! A function is keyed by its file, inline modules, impl and name; a key that
//! repeats in one file (two `cfg` variants of one function) takes an ordinal
//! `#n`, so the facts of two functions never merge. The scan is
//! function-scoped, so an alias (`let p = uri.path();`) is caught with the
//! read it aliases. Test-only code is not scanned.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Delimiter, TokenTree};
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Expr, ImplItem, ImplItemFn, Item, ItemFn, ItemImpl, ItemMod, ItemTrait, Macro, Member, Token,
    TraitItem, TraitItemFn, Type, Visibility,
};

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
    "metric_inc",
    "metric_add_gauge",
    "metric_observe",
    "offer_log",
    "offer_span",
];

/// The print and write macros, each a sink: stdout and stderr reach the
/// operator's log, and a `write!` target may be either.
const PRINT_MACROS: &[&str] = &[
    "eprintln", "eprint", "println", "print", "dbg", "write", "writeln",
];

/// The process's standard streams; a call of either is a sink.
const STD_HANDLES: &[&str] = &["stderr", "stdout"];

/// Every `emit_runtime_log` variant is a sink, listed or not.
const SINK_PREFIX: &str = "emit_runtime_log_";

/// The free functions whose call reads the request target.
const READ_FNS: &[&str] = &["request_path", "strict_url"];

/// The method names whose call, in a macro body read token by token, reads
/// the request target.
const READ_CALLS: &[&str] = &[
    "uri",
    "path_and_query",
    "request_path",
    "strict_url",
    "headers",
];

/// The client-supplied fields of a request binding: every `ServerRequest`
/// field but the method.
const REQUEST_FIELDS: &[&str] = &[
    "path",
    "query",
    "body",
    "headers",
    "params",
    "cookies",
    "remoteAddr",
];

/// The types a binding of which holds request data, whatever its name: the
/// served request whole (`Request`, `ServerRequest`, `Ipe.Web`'s `WebReq`),
/// its head, headers and target, and the request path parsed from it.
const REQUEST_TYPES: &[&str] = &[
    "Request",
    "ServerRequest",
    "WebReq",
    "RequestHeaders",
    "RequestPath",
    "DecodedPath",
    "EnterRequest",
    "SessionEntry",
    "Live",
    "LiveSession",
    "Rejoin",
    "SessionLookup",
    "MemoryStore",
    "FileStore",
    "SqliteStore",
    "PostgresStore",
    "RedisStore",
    "RoutePath",
    "Matched",
    "RouteLookup",
    "CanonicalRedirect",
    "Redirect",
    "HeaderMap",
    "Parts",
    "TypedHeader",
    "OriginalUri",
    "Uri",
    "PathAndQuery",
    "StrictUrl",
    "RawQuery",
    "RawForm",
    "RawPathParams",
    "Multipart",
];

/// A runtime type with a field of a request type that holds no request data.
struct NotRequest {
    /// The type's name.
    name: &'static str,
    /// Why its request-typed field holds no request data.
    reason: &'static str,
}

/// The runtime types whose fields hold a request type but no request data;
/// every other such type is listed in [`REQUEST_TYPES`].
const NOT_REQUEST_HOLDERS: &[NotRequest] = &[
    NotRequest {
        name: "MountBase",
        reason: "the decoded base path a mount is configured under, never a request's",
    },
    NotRequest {
        name: "AdmittedWorkerPaths",
        reason: "the worker route below each configured base, built before serving",
    },
    NotRequest {
        name: "ServerResponseHead",
        reason: "the head of the response a handler answers with, never the request's",
    },
    NotRequest {
        name: "PageTarget",
        reason: "a page link's route, rendered from the model the page shows",
    },
    NotRequest {
        name: "Drain",
        reason: "holds the shutdown's in-flight task count `server/shutdown.rs::Live`, \
         which shares its name with the session store's `Live`",
    },
    NotRequest {
        name: "Shutdown",
        reason: "holds the shutdown's in-flight task count `server/shutdown.rs::Live`, \
         which shares its name with the session store's `Live`",
    },
    NotRequest {
        name: "LiveGuard",
        reason: "holds the shutdown's in-flight task count `server/shutdown.rs::Live`, \
         which shares its name with the session store's `Live`",
    },
    NotRequest {
        name: "OpenerWorker",
        reason: "holds the shutdown's in-flight task count `server/shutdown.rs::Live`, \
         which shares its name with the session store's `Live`",
    },
];

/// The axum extractors that hold request data when they carry a type
/// argument (`Path<T>`, `Query<T>`), named bare or under `axum::extract`; a
/// bare `Path` is `std::path::Path`, and `sqlx::query::Query<…>` is no
/// extractor.
const GENERIC_EXTRACTORS: &[&str] = &["Path", "Query", "Json", "Form", "ConnectInfo"];

/// The leading path segments an extractor of [`GENERIC_EXTRACTORS`] may be
/// named under.
const EXTRACTOR_PREFIX: &[&str] = &["axum", "extract"];

/// The type that names the route of a request-scoped record.
const ROUTE_LABEL: &str = "RouteLabel";

/// `RouteLabel`'s constructors from route-table data; their call sites are
/// pinned by [`LABEL_BUILDERS`].
const LABEL_CTORS: &[&str] = &["of_server", "of_web", "root", "mount"];

/// Every function `RouteLabel` defines: [`LABEL_CTORS`] and the two fixed
/// tokens.
const LABEL_FNS: &[&str] = &[
    "of_server",
    "of_web",
    "root",
    "mount",
    "unrouted",
    "unlabeled",
];

/// The one trait `RouteLabel` implements by hand.
const LABEL_TRAITS: &[&str] = &["Display"];

/// The traits `RouteLabel` derives; none builds a label from outside data.
const LABEL_DERIVES: &[&str] = &["Clone", "Debug", "PartialEq", "Eq"];

/// The attributes `RouteLabel`'s definition may carry: a derive can add a
/// constructor (`Default`, `Deserialize`), and so can any attribute macro.
const LABEL_ATTRS: &[&str] = &["doc", "derive"];

/// Whether a `use … as` alias of `name` is resolved back to it.
fn is_watched(name: &str) -> bool {
    is_sink(name)
        || PRINT_MACROS.contains(&name)
        || STD_HANDLES.contains(&name)
        || READ_FNS.contains(&name)
        || name == ROUTE_LABEL
}

/// Whether an untyped binding named `name` holds a request: any name
/// holding `req` (`req`, `request`, `web_req`).
fn is_request_name(name: &str) -> bool {
    name.contains("req")
}

/// Whether `name` binds a request: `r`, or any name holding `req`
/// (`req`, `request`, `ipe_req`, `web_req`).
fn is_request_binding(name: &str) -> bool {
    name == "r" || is_request_name(name)
}

/// A function that may both read request data and call a sink.
struct Exception {
    /// The function, keyed `file::[mod::][Impl::]fn`.
    key: &'static str,
    /// How many sink calls it holds, pinned.
    calls: usize,
    /// Why its sink calls carry no request data.
    reason: &'static str,
}

/// The functions that may both read request data and call a sink.
const EXCEPTIONS: &[Exception] = &[
    Exception {
        key: "inbound_authority.rs::served::Shared::log_refusal",
        calls: 2,
        reason: "logs the refused Host only capped and scrubbed, once per distinct \
         host up to a bound; past it a count, never a name",
    },
    Exception {
        key: "web/console.rs::token_blocked",
        calls: 1,
        reason: "reads the `Authorization` header only to admit a credential; its \
         one record is a fixed reason string",
    },
    Exception {
        key: "web/console.rs::ingest",
        calls: 1,
        reason: "reads the request head only for the ingest token and same-origin \
         gate; the spans it records are the gated federation payload's span \
         names, scrubbed and capped, never this request's target or headers",
    },
    Exception {
        key: "web/mod.rs::build_web_router",
        calls: 2,
        reason: "its request bindings are the stream route's header map and strict \
         URL, handed unread to `sse_handler`; its two log lines are startup \
         posture lines",
    },
    Exception {
        key: "web/mod.rs::handlers::event_handler",
        calls: 1,
        reason: "reads the headers only for the session cookie; its one log line \
         names a full or closed queue, never the request",
    },
    Exception {
        key: "web/observability.rs::track",
        calls: 4,
        reason: "reads the path only to gate the console surface and skip internal \
         paths; its records name the response's route label and its metrics \
         the method and status",
    },
    Exception {
        key: "web/csrf.rs::csrf_middleware",
        calls: 2,
        reason: "reads the path only to exempt internal endpoints; its records \
         are fixed reason strings",
    },
    Exception {
        key: "web/mod.rs::handlers::serve_page",
        calls: 1,
        reason: "reads the URI to answer a canonical redirect and browser-noise \
         paths; its one log line is a driver refusal that names no target",
    },
    Exception {
        key: "server.rs::middleware_with_logging",
        calls: 1,
        reason: "holds the request only to take its method through `logged_method` \
         and its route label, then hands it on to the wrapped handler; its one \
         line names that method, the label, the status and the elapsed time",
    },
    Exception {
        key: "web/mod.rs::drive_session",
        calls: 3,
        reason: "holds the session's URL-entry queue and hands each entry unread \
         to `commit_entry`; its log line names the error a Cmd ended the session \
         with, and its metrics the Msg variant name and fixed outcomes",
    },
    Exception {
        key: "web/mod.rs::event_refusal_response",
        calls: 2,
        reason: "holds the session entry only to answer with its current render; \
         its two lines name the refused render epoch by a fieldless reason, never \
         the request or the session's entered path",
    },
    Exception {
        key: "web/mod.rs::join_driver",
        calls: 1,
        reason: "holds the session entry weakly only to close it; its one line \
         names the error the session driver ended with",
    },
    Exception {
        key: "web/mod.rs::handlers::sse_handler",
        calls: 3,
        reason: "reads the parsed query only to reconcile the stream's `?path=` \
         route; its metrics carry no labels and its one log line is a driver \
         refusal that names no target",
    },
];

/// A function that may build a `RouteLabel` from route-table data.
struct LabelBuilder {
    /// The function, keyed as an [`Exception`] is.
    key: &'static str,
    /// The constructor it calls.
    ctor: &'static str,
    /// How many times it calls it, pinned.
    calls: usize,
    /// Why its argument is route-table data, never request data.
    reason: &'static str,
}

/// The functions that build a `RouteLabel` from route-table data.
const LABEL_BUILDERS: &[LabelBuilder] = &[
    LabelBuilder {
        key: "server.rs::handler_endpoint",
        ctor: "of_server",
        calls: 1,
        reason: "labels the endpoint by the pattern its route registers",
    },
    LabelBuilder {
        key: "web/route.rs::Route::new",
        ctor: "of_web",
        calls: 1,
        reason: "labels the route by the pattern the author registers",
    },
    LabelBuilder {
        key: "web/mod.rs::RouteLookup::label",
        ctor: "root",
        calls: 1,
        reason: "the fixed `/` of an app with no route table",
    },
    LabelBuilder {
        key: "web/mod.rs::web_static_mount",
        ctor: "mount",
        calls: 1,
        reason: "labels the static mount by its fixed base",
    },
];

/// The key a sink call or read outside every fn is counted under.
const OUTSIDE_FN: &str = "<outside every fn>";

/// The sinks, target reads and label constructions one function holds.
#[derive(Default)]
struct Facts {
    sinks: BTreeSet<String>,
    calls: usize,
    reads: BTreeSet<&'static str>,
    labels: BTreeMap<String, usize>,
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

/// Whether a binding named `name` holds a request URI or a parsed strict URL.
fn is_uri_name(name: &str) -> bool {
    name.starts_with("uri") || name.starts_with("strict")
}

/// Whether `expr` is a request URI: a `uri…` or `strict…` binding, a `.uri`
/// field, or a `.uri()` call.
fn is_uri(expr: &Expr) -> bool {
    match expr {
        Expr::Field(f) => matches!(&f.member, Member::Named(n) if n.to_string().starts_with("uri")),
        Expr::MethodCall(m) => m.method == "uri",
        Expr::Paren(inner) => is_uri(&inner.expr),
        Expr::Reference(inner) => is_uri(&inner.expr),
        _ => single_ident(expr).is_some_and(|n| is_uri_name(&n)),
    }
}

/// The request-target read `expr` itself is, if any; a read function's call
/// is judged with its path ([`Scan::path_use`]).
fn target_read(expr: &Expr) -> Option<&'static str> {
    match expr {
        Expr::MethodCall(m) if m.method == "uri" && m.args.is_empty() => Some("`.uri()`"),
        Expr::MethodCall(m) if m.method == "path_and_query" => Some("`.path_and_query()`"),
        Expr::MethodCall(m) if m.method == "request_path" => Some("`request_path()`"),
        Expr::MethodCall(m) if m.method == "headers" && m.args.is_empty() => Some("`.headers()`"),
        Expr::MethodCall(m)
            if (m.method == "path" || m.method == "query") && is_uri(&m.receiver) =>
        {
            Some("a URI `.path()`/`.query()`")
        }
        Expr::Field(f) if matches!(&f.member, Member::Named(n) if n == "uri") => {
            Some("a `.uri` field")
        }
        Expr::Field(f) if matches!(&f.member, Member::Named(n) if n == "headers") => {
            Some("a `.headers` field")
        }
        Expr::Field(f)
            if matches!(&f.member, Member::Named(n) if REQUEST_FIELDS.iter().any(|x| n == x))
                && single_ident(&f.base).is_some_and(|b| is_request_binding(&b)) =>
        {
            Some("a client-supplied request field")
        }
        _ => None,
    }
}

/// The last identifier of the type `ty` names, under any reference or
/// parentheses.
fn type_head(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()),
        Type::Reference(r) => type_head(&r.elem),
        Type::Paren(p) => type_head(&p.elem),
        Type::Group(g) => type_head(&g.elem),
        _ => None,
    }
}

/// The request types of the files scanned together: [`REQUEST_TYPES`] and
/// every type alias whose type holds one (`type Located = Result<DecodedPath,
/// Miss>`), closed over aliases of aliases.
#[derive(Clone, Default)]
struct RequestTypes {
    aliases: BTreeSet<String>,
}

impl RequestTypes {
    /// The request types of `files`: every production type alias in them
    /// whose type holds a request type, to a fixed point.
    fn of<'f>(files: &[&'f syn::File]) -> Self {
        let mut items = TypeAliases::<'f>::default();
        for file in files {
            items.visit_file(file);
        }
        let mut types = Self::default();
        // Each round adds at least one alias or ends, so it runs at most once
        // per alias.
        loop {
            let found: Vec<String> = items
                .0
                .iter()
                .filter(|(name, ty)| !types.names(name) && types.holds(ty, false))
                .map(|(name, _)| name.clone())
                .collect();
            if found.is_empty() {
                return types;
            }
            types.aliases.extend(found);
        }
    }

    /// These types and those of `other`.
    fn with(&self, other: Self) -> Self {
        let mut aliases = self.aliases.clone();
        aliases.extend(other.aliases);
        Self { aliases }
    }

    /// Whether `name` is a request type, exactly: `RequestId` is not.
    fn names(&self, name: &str) -> bool {
        REQUEST_TYPES.contains(&name) || self.aliases.contains(name)
    }

    /// Whether a binding of type `ty` holds request data: a request type, or
    /// an extractor of [`GENERIC_EXTRACTORS`] with a type argument, anywhere in
    /// `ty` (`Option<Extension<StrictUrl>>`, `(StatusCode, HeaderMap)`,
    /// `&[Uri]`, `impl Borrow<ServerRequest>`); `Self` counts when
    /// `self_held`, inside an impl of a request type.
    fn holds(&self, ty: &Type, self_held: bool) -> bool {
        let holds = |inner: &Type| self.holds(inner, self_held);
        match ty {
            Type::Path(p) => {
                let mut segs = p.path.segments.iter().rev();
                let Some(last) = segs.next() else {
                    return false;
                };
                let name = last.ident.to_string();
                let held = self.names(&name)
                    || (self_held && name == "Self")
                    || (GENERIC_EXTRACTORS.contains(&name.as_str())
                        && matches!(last.arguments, syn::PathArguments::AngleBracketed(_))
                        && segs.all(|s| EXTRACTOR_PREFIX.iter().any(|x| s.ident == x)));
                held || p
                    .path
                    .segments
                    .iter()
                    .any(|s| self.holds_args(&s.arguments, self_held))
            }
            Type::Reference(r) => holds(&r.elem),
            Type::Paren(p) => holds(&p.elem),
            Type::Group(g) => holds(&g.elem),
            Type::Ptr(p) => holds(&p.elem),
            Type::Slice(s) => holds(&s.elem),
            Type::Array(a) => holds(&a.elem),
            Type::Tuple(t) => t.elems.iter().any(holds),
            Type::ImplTrait(t) => self.holds_bounds(&t.bounds, self_held),
            Type::TraitObject(t) => self.holds_bounds(&t.bounds, self_held),
            _ => false,
        }
    }

    /// Whether a path segment's type arguments hold a request type; a
    /// closure signature's `(..)` arguments are a handler's, not data held.
    fn holds_args(&self, args: &syn::PathArguments, self_held: bool) -> bool {
        match args {
            syn::PathArguments::AngleBracketed(args) => args.args.iter().any(|arg| {
                matches!(arg, syn::GenericArgument::Type(inner) if self.holds(inner, self_held))
            }),
            syn::PathArguments::None | syn::PathArguments::Parenthesized(_) => false,
        }
    }

    /// Whether a trait bound's type arguments hold a request type.
    fn holds_bounds(
        &self,
        bounds: &Punctuated<syn::TypeParamBound, Token![+]>,
        self_held: bool,
    ) -> bool {
        bounds.iter().any(|bound| {
            matches!(bound, syn::TypeParamBound::Trait(t)
                if t.path.segments.iter().any(|s| self.holds_args(&s.arguments, self_held)))
        })
    }
}

/// Every production type alias of a file, by name.
#[derive(Default)]
struct TypeAliases<'ast>(Vec<(String, &'ast Type)>);

impl<'ast> Visit<'ast> for TypeAliases<'ast> {
    fn visit_item(&mut self, item: &'ast Item) {
        if !cfg_test_only(item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        self.0.push((item.ident.to_string(), &item.ty));
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if !cfg_test_only(impl_item_attrs(item)) {
            visit::visit_impl_item(self, item);
        }
    }

    fn visit_impl_item_type(&mut self, item: &'ast syn::ImplItemType) {
        self.0.push((item.ident.to_string(), &item.ty));
    }
}

/// The names a file binds under `use … as` to a watched name, and the type
/// aliases of `RouteLabel`, each mapped to the name it stands for.
#[derive(Default)]
struct Aliases(BTreeMap<String, String>);

impl Aliases {
    /// The watched name `name` stands for, or `name` itself.
    fn canon(&self, name: &str) -> String {
        self.0.get(name).cloned().unwrap_or_else(|| name.to_owned())
    }

    /// Every alias `file` declares, anywhere in it.
    fn of(file: &syn::File) -> Self {
        let mut aliases = Self::default();
        aliases.visit_file(file);
        aliases
    }
}

impl<'ast> Visit<'ast> for Aliases {
    fn visit_use_rename(&mut self, rename: &'ast syn::UseRename) {
        let original = rename.ident.to_string();
        if is_watched(&original) {
            self.0.insert(rename.rename.to_string(), original);
        }
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        if type_head(&item.ty).is_some_and(|head| head == ROUTE_LABEL) {
            self.0
                .insert(item.ident.to_string(), ROUTE_LABEL.to_owned());
        }
        visit::visit_item_type(self, item);
    }
}

/// Every function's sinks, target reads and label constructions in one
/// file's production syntax.
#[derive(Default)]
struct Scan {
    aliases: Aliases,
    /// The request types of the files scanned together.
    requests: RequestTypes,
    /// How many typed patterns enclose the pattern visited; a binding under
    /// none has no type to read.
    typed: usize,
    /// The enclosing modules, impls and functions, by name.
    scopes: Vec<String>,
    /// The enclosing impls' self types.
    impls: Vec<String>,
    /// The enclosing functions' unique keys.
    fns: Vec<String>,
    /// How many functions took each scope path so far.
    seen: BTreeMap<String, usize>,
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

    /// One call of the sink `name` in the current function.
    fn sink(&mut self, name: String) {
        let here = self.here();
        here.calls += 1;
        here.sinks.insert(name);
    }

    /// One call of the `RouteLabel` constructor `ctor` in the current function.
    fn label(&mut self, ctor: String) {
        *self.here().labels.entry(ctor).or_default() += 1;
    }

    /// Enter the function `name`: its key is its scope path, with an ordinal
    /// when that path was already taken in this file.
    fn enter_fn(&mut self, name: String) {
        self.scopes.push(name);
        let base = self.scopes.join("::");
        let taken = self.seen.entry(base.clone()).or_default();
        *taken += 1;
        let key = if *taken == 1 {
            base
        } else {
            format!("{base}#{taken}")
        };
        self.fns.push(key);
    }

    fn leave_fn(&mut self) {
        self.fns.pop();
        self.scopes.pop();
    }

    /// Whether the innermost enclosing impl is of a request type, so its
    /// `self` holds request data.
    fn in_request_impl(&self) -> bool {
        self.impls.last().is_some_and(|i| self.requests.names(i))
    }

    /// Whether the qualifier `name` names `RouteLabel`, through an alias or
    /// as `Self` inside `RouteLabel`'s own impl.
    fn names_route_label(&self, name: &str) -> bool {
        self.aliases.canon(name) == ROUTE_LABEL
            || (name == "Self" && self.impls.last().is_some_and(|i| i == ROUTE_LABEL))
    }

    /// A path in expression position: `called` when it is a call's callee.
    fn path_use(&mut self, path: &syn::ExprPath, called: bool) {
        let mut segs = path.path.segments.iter().rev();
        let Some(last) = segs.next() else { return };
        let name = self.aliases.canon(&last.ident.to_string());
        if is_sink(&name) || (called && STD_HANDLES.contains(&name.as_str())) {
            self.sink(name.clone());
        }
        if called && READ_FNS.contains(&name.as_str()) {
            self.here().reads.insert("a request-target read function");
        }
        let qualifier = path
            .qself
            .as_ref()
            .and_then(|q| type_head(&q.ty))
            .or_else(|| segs.next().map(|s| s.ident.to_string()));
        if LABEL_CTORS.contains(&name.as_str())
            && qualifier.is_some_and(|q| self.names_route_label(&q))
        {
            self.label(name);
        }
    }

    /// The sinks a macro body's top-level tokens call: a sink or standard
    /// stream followed by `(`, or a print macro followed by `!`.
    fn token_sinks(&self, trees: &[TokenTree]) -> Vec<String> {
        let mut sinks = Vec::new();
        for pair in trees.windows(2) {
            if let [name, group] = pair
                && let Some(name) = token_ident(&self.aliases, name)
                && is_paren(group)
                && (is_sink(&name) || STD_HANDLES.contains(&name.as_str()))
            {
                sinks.push(name);
            }
        }
        for triple in trees.windows(3) {
            if let [name, bang, TokenTree::Group(_)] = triple
                && let Some(name) = token_ident(&self.aliases, name)
                && PRINT_MACROS.contains(&name.as_str())
                && is_punct(bang, '!')
            {
                sinks.push(format!("{name}!"));
            }
        }
        sinks
    }

    /// Whether a macro body's top-level tokens read request data: a read
    /// call, a `.headers` field, or a `.path()`/`.query()` on a URI binding.
    fn token_reads(&self, trees: &[TokenTree]) -> bool {
        let ident = |tree: &TokenTree| token_ident(&self.aliases, tree);
        let call = trees.windows(2).any(|pair| {
            matches!(pair, [name, group]
                if is_paren(group)
                    && ident(name).is_some_and(|n| READ_CALLS.contains(&n.as_str())))
        });
        let field = trees.windows(2).any(|pair| {
            matches!(pair, [dot, name]
                if is_punct(dot, '.') && ident(name).is_some_and(|n| n == "headers"))
        });
        let uri = trees.windows(4).any(|quad| {
            matches!(quad, [base, dot, method, group]
                if is_punct(dot, '.')
                    && is_paren(group)
                    && ident(base).is_some_and(|b| is_uri_name(&b))
                    && ident(method).is_some_and(|m| m == "path" || m == "query"))
        });
        call || field || uri
    }

    /// The `RouteLabel` constructors a macro body's top-level tokens call.
    fn token_labels(&self, trees: &[TokenTree]) -> Vec<String> {
        let mut labels = Vec::new();
        for five in trees.windows(5) {
            if let [ty, colon, colon2, ctor, group] = five
                && token_ident(&self.aliases, ty).is_some_and(|t| self.names_route_label(&t))
                && is_punct(colon, ':')
                && is_punct(colon2, ':')
                && is_paren(group)
                && let Some(ctor) = token_ident(&self.aliases, ctor)
                && LABEL_CTORS.contains(&ctor.as_str())
            {
                labels.push(ctor);
            }
        }
        labels
    }

    /// A macro body that does not parse as expressions, read token by token.
    fn scan_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        for name in self.token_sinks(&trees) {
            self.sink(name);
        }
        if self.token_reads(&trees) {
            self.here().reads.insert("a target read in a macro body");
        }
        for ctor in self.token_labels(&trees) {
            self.label(ctor);
        }
        for tree in trees {
            if let TokenTree::Group(group) = tree {
                self.scan_tokens(group.stream());
            }
        }
    }
}

/// The identifier `tree` is, resolved through `aliases`.
fn token_ident(aliases: &Aliases, tree: &TokenTree) -> Option<String> {
    match tree {
        TokenTree::Ident(i) => Some(aliases.canon(&i.to_string())),
        _ => None,
    }
}

/// Whether `tree` is the punctuation `c`.
fn is_punct(tree: &TokenTree, c: char) -> bool {
    matches!(tree, TokenTree::Punct(p) if p.as_char() == c)
}

/// Whether `tree` is a parenthesized group.
fn is_paren(tree: &TokenTree) -> bool {
    matches!(tree, TokenTree::Group(g) if g.delimiter() == Delimiter::Parenthesis)
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_item(&mut self, item: &'ast Item) {
        if !cfg_test_only(item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_mod(&mut self, item: &'ast ItemMod) {
        self.scopes.push(item.ident.to_string());
        visit::visit_item_mod(self, item);
        self.scopes.pop();
    }

    fn visit_item_impl(&mut self, item: &'ast ItemImpl) {
        let self_ty = type_head(&item.self_ty).unwrap_or_else(|| "<impl>".to_owned());
        let scope = item
            .trait_
            .as_ref()
            .and_then(|(t, _)| t.segments.last())
            .map_or_else(
                || self_ty.clone(),
                |t| format!("<{self_ty} as {}>", t.ident),
            );
        self.scopes.push(scope);
        self.impls.push(self_ty);
        visit::visit_item_impl(self, item);
        self.impls.pop();
        self.scopes.pop();
    }

    fn visit_item_trait(&mut self, item: &'ast ItemTrait) {
        self.scopes.push(item.ident.to_string());
        visit::visit_item_trait(self, item);
        self.scopes.pop();
    }

    fn visit_item_fn(&mut self, item: &'ast ItemFn) {
        self.enter_fn(item.sig.ident.to_string());
        visit::visit_item_fn(self, item);
        self.leave_fn();
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if !cfg_test_only(impl_item_attrs(item)) {
            visit::visit_impl_item(self, item);
        }
    }

    fn visit_impl_item_fn(&mut self, item: &'ast ImplItemFn) {
        self.enter_fn(item.sig.ident.to_string());
        if item.sig.receiver().is_some() && self.in_request_impl() {
            self.here().reads.insert("a receiver of a request type");
        }
        visit::visit_impl_item_fn(self, item);
        self.leave_fn();
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        if !cfg_test_only(trait_item_attrs(item)) {
            visit::visit_trait_item(self, item);
        }
    }

    fn visit_trait_item_fn(&mut self, item: &'ast TraitItemFn) {
        self.enter_fn(item.sig.ident.to_string());
        visit::visit_trait_item_fn(self, item);
        self.leave_fn();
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

    fn visit_pat_type(&mut self, pat: &'ast syn::PatType) {
        if self.requests.holds(&pat.ty, self.in_request_impl()) {
            self.here().reads.insert("a binding of a request type");
        }
        self.typed += 1;
        visit::visit_pat_type(self, pat);
        self.typed -= 1;
    }

    /// A binding under no typed pattern (a closure parameter, a `let`, a
    /// `match` arm or `if let`, whole or inside a tuple, struct or reference
    /// pattern) has no type to read, so one named as a request (`req`,
    /// `request`, `web_req`) is taken to hold one.
    fn visit_pat_ident(&mut self, pat: &'ast syn::PatIdent) {
        if self.typed == 0 && is_request_name(&pat.ident.to_string()) {
            self.here()
                .reads
                .insert("an untyped binding named as a request");
        }
        visit::visit_pat_ident(self, pat);
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if cfg_test_only(expr_attrs(expr)) {
            return;
        }
        match expr {
            Expr::Call(call) => {
                if let Expr::Path(callee) = call.func.as_ref() {
                    self.path_use(callee, true);
                }
            }
            Expr::Path(path) => self.path_use(path, false),
            Expr::MethodCall(m) if is_sink(&m.method.to_string()) => {
                self.sink(m.method.to_string());
            }
            _ => {}
        }
        if let Some(read) = target_read(expr) {
            self.here().reads.insert(read);
        }
        visit::visit_expr(self, expr);
    }

    /// A call's arguments; a path callee is judged once, as a call, by
    /// [`Scan::visit_expr`].
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if !matches!(call.func.as_ref(), Expr::Path(_)) {
            self.visit_expr(&call.func);
        }
        for arg in &call.args {
            self.visit_expr(arg);
        }
    }

    /// A macro body that parses as comma-separated expressions is scanned as
    /// such; any other body is scanned token by token.
    fn visit_macro(&mut self, mac: &'ast Macro) {
        if let Some(name) = mac
            .path
            .segments
            .last()
            .map(|s| self.aliases.canon(&s.ident.to_string()))
            && PRINT_MACROS.contains(&name.as_str())
        {
            self.sink(format!("{name}!"));
        }
        match mac.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated) {
            Ok(args) => args.iter().for_each(|arg| self.visit_expr(arg)),
            Err(_) => self.scan_tokens(mac.tokens.clone()),
        }
        visit::visit_macro(self, mac);
    }
}

/// The production facts of `src`, keyed by function.
fn scan_file(name: &str, src: &str, requests: &RequestTypes) -> BTreeMap<String, Facts> {
    let parsed = syn::parse_file(src);
    assert!(
        parsed.is_ok(),
        "{name}: does not parse as Rust, so it cannot be proven to log no request target: {:?}",
        parsed.as_ref().err().map(ToString::to_string)
    );
    let mut scan = Scan::default();
    if let Ok(file) = &parsed {
        scan.aliases = Aliases::of(file);
        scan.requests = requests.with(RequestTypes::of(&[file]));
        scan.visit_file(file);
    }
    scan.facts
}

/// What one function that both reads request data and calls a sink holds.
struct Finding {
    /// Its sink calls.
    calls: usize,
    /// What it reads and calls, for the refusal message.
    what: String,
}

/// The functions of `src` that both read request data and call a sink,
/// keyed `name::fn`.
fn logging_readers(name: &str, src: &str, requests: &RequestTypes) -> BTreeMap<String, Finding> {
    scan_file(name, src, requests)
        .into_iter()
        .filter(|(_, f)| !f.sinks.is_empty() && !f.reads.is_empty())
        .map(|(fn_key, f)| {
            let sinks: Vec<&str> = f.sinks.iter().map(String::as_str).collect();
            let reads: Vec<&str> = f.reads.iter().copied().collect();
            (
                format!("{name}::{fn_key}"),
                Finding {
                    calls: f.calls,
                    what: format!(
                        "reads {} and makes {} call(s) of {}",
                        reads.join(", "),
                        f.calls,
                        sinks.join(", ")
                    ),
                },
            )
        })
        .collect()
}

/// Every way `found` departs from `exceptions`: an unlisted function, a
/// listed one whose sink call count moved, or a listed one that no longer
/// both reads and logs.
fn departures(found: &BTreeMap<String, Finding>, exceptions: &[Exception]) -> Vec<String> {
    let mut out: Vec<String> = found
        .iter()
        .filter(|(key, _)| !exceptions.iter().any(|e| e.key == key.as_str()))
        .map(|(key, f)| format!("`{key}` {}", f.what))
        .collect();
    for e in exceptions {
        match found.get(e.key) {
            None => out.push(format!(
                "excepted `{}` no longer both reads request data and calls a sink",
                e.key
            )),
            Some(f) if f.calls != e.calls => out.push(format!(
                "excepted `{}` {}, not the {} its exception pins; review that each \
                 call names no request data, then repin",
                e.key, f.what, e.calls
            )),
            Some(_) => {}
        }
    }
    out
}

/// A `RouteLabel` constructor call site: the function, keyed `name::fn`, and
/// the constructor.
type LabelSite = (String, String);

/// The `RouteLabel` constructor calls of `src`, by call site.
fn label_builds(name: &str, src: &str) -> BTreeMap<LabelSite, usize> {
    scan_file(name, src, &RequestTypes::default())
        .into_iter()
        .flat_map(|(fn_key, f)| {
            let key = format!("{name}::{fn_key}");
            f.labels
                .into_iter()
                .map(move |(ctor, n)| ((key.clone(), ctor), n))
        })
        .collect()
}

/// Every way `found` departs from `builders`: an unlisted constructor call
/// site, a pinned one whose count moved, or a pinned one that is gone.
fn label_departures(found: &BTreeMap<LabelSite, usize>, builders: &[LabelBuilder]) -> Vec<String> {
    let pinned: BTreeMap<LabelSite, usize> = builders
        .iter()
        .map(|b| ((b.key.to_owned(), b.ctor.to_owned()), b.calls))
        .collect();
    let mut out: Vec<String> = found
        .iter()
        .filter(|(site, n)| pinned.get(*site) != Some(*n))
        .map(|((key, ctor), n)| {
            format!(
                "`{key}` calls `RouteLabel::{ctor}` {n} time(s), which no label builder \
                 pins at that count; a route label comes only from a route table"
            )
        })
        .collect();
    for (key, ctor) in pinned.keys().filter(|site| !found.contains_key(*site)) {
        out.push(format!(
            "pinned builder `{key}` no longer calls `RouteLabel::{ctor}`"
        ));
    }
    out
}

/// Every way the production items of `src` widen `RouteLabel`: a visible
/// field, a definition that is not a tuple struct of private fields, an
/// attribute other than [`LABEL_ATTRS`], a derive other than
/// [`LABEL_DERIVES`], a public or unlisted function, a hand-written trait impl
/// other than [`LABEL_TRAITS`], or a use of the tuple constructor outside the
/// functions of [`LABEL_FNS`].
fn label_surface(name: &str, src: &str) -> Vec<String> {
    let parsed = syn::parse_file(src);
    assert!(parsed.is_ok(), "{name}: does not parse as Rust");
    let mut surface = LabelSurface {
        file: name,
        out: Vec::new(),
        aliases: Aliases::default(),
        label_impl: Vec::new(),
        admitted: false,
    };
    if let Ok(file) = &parsed {
        surface.aliases = Aliases::of(file);
        surface.visit_file(file);
    }
    surface.out
}

/// The widenings [`label_surface`] reports.
struct LabelSurface<'n> {
    file: &'n str,
    out: Vec<String>,
    aliases: Aliases,
    /// Whether each enclosing impl is one of `RouteLabel`'s.
    label_impl: Vec<bool>,
    /// Whether the code visited is the body of a function of [`LABEL_FNS`]
    /// in `RouteLabel`'s inherent impl, the one place its tuple constructor
    /// is called.
    admitted: bool,
}

impl LabelSurface<'_> {
    /// Whether `name`, as an expression, is `RouteLabel`'s tuple constructor:
    /// `RouteLabel` under any path or alias, or `Self` in its own impl.
    fn is_tuple_ctor(&self, name: &str) -> bool {
        self.aliases.canon(name) == ROUTE_LABEL
            || (name == "Self" && self.label_impl.last().is_some_and(|l| *l))
    }

    /// One use of the tuple constructor, refused unless admitted.
    fn tuple_ctor(&mut self) {
        if !self.admitted {
            self.out.push(format!(
                "{}: `RouteLabel`'s tuple constructor is used outside its admitted \
                 functions; a route label is built only through them",
                self.file
            ));
        }
    }

    /// The tuple-constructor calls a macro body's tokens hold.
    fn scan_tokens(&mut self, tokens: proc_macro2::TokenStream) {
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        for pair in trees.windows(2) {
            if let [name, group] = pair
                && is_paren(group)
                && let TokenTree::Ident(name) = name
                && self.is_tuple_ctor(&name.to_string())
            {
                self.tuple_ctor();
            }
        }
        for tree in trees {
            if let TokenTree::Group(group) = tree {
                self.scan_tokens(group.stream());
            }
        }
    }

    /// The widenings of `RouteLabel`'s definition `attrs`: an attribute other
    /// than [`LABEL_ATTRS`] or a derive other than [`LABEL_DERIVES`].
    fn definition_attrs(&mut self, attrs: &[syn::Attribute]) {
        for attr in attrs {
            let name = attr
                .path()
                .segments
                .last()
                .map(|s| s.ident.to_string())
                .unwrap_or_default();
            if !LABEL_ATTRS.contains(&name.as_str()) {
                self.out.push(format!(
                    "{}: `#[{name}]` on `RouteLabel` is an attribute no review admitted",
                    self.file
                ));
                continue;
            }
            if name != "derive" {
                continue;
            }
            match attr.parse_args_with(Punctuated::<syn::Path, Token![,]>::parse_terminated) {
                Ok(derived) => {
                    for path in &derived {
                        let trait_name = path
                            .segments
                            .last()
                            .map(|s| s.ident.to_string())
                            .unwrap_or_default();
                        if !LABEL_DERIVES.contains(&trait_name.as_str()) {
                            self.out.push(format!(
                                "{}: `RouteLabel` derives `{trait_name}`, a trait no review \
                                 admitted",
                                self.file
                            ));
                        }
                    }
                }
                Err(_) => self.out.push(format!(
                    "{}: `RouteLabel`'s derive list does not parse",
                    self.file
                )),
            }
        }
    }

    /// The widenings of `RouteLabel`'s inherent impl `item`.
    fn inherent(&mut self, item: &ItemImpl) {
        for member in &item.items {
            let ImplItem::Fn(f) = member else { continue };
            if cfg_test_only(&f.attrs) {
                continue;
            }
            let fn_name = f.sig.ident.to_string();
            if !LABEL_FNS.contains(&fn_name.as_str()) {
                self.out.push(format!(
                    "{}: `RouteLabel::{fn_name}` is a function no review admitted",
                    self.file
                ));
            }
            if matches!(f.vis, Visibility::Public(_)) {
                self.out.push(format!(
                    "{}: `RouteLabel::{fn_name}` is public; a route label is built only \
                     inside the runtime",
                    self.file
                ));
            }
        }
    }
}

impl<'ast> Visit<'ast> for LabelSurface<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if !cfg_test_only(item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if item.ident == ROUTE_LABEL {
            if item
                .fields
                .iter()
                .any(|f| !matches!(f.vis, Visibility::Inherited))
            {
                self.out
                    .push(format!("{}: a `RouteLabel` field is visible", self.file));
            }
            self.definition_attrs(&item.attrs);
        }
        visit::visit_item_struct(self, item);
    }

    /// An enum's variants and a type alias's target are public wherever the
    /// type is, so either shape builds a label outside the runtime.
    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        if item.ident == ROUTE_LABEL {
            self.out.push(format!(
                "{}: `RouteLabel` is an enum, whose variants are public",
                self.file
            ));
        }
        visit::visit_item_enum(self, item);
    }

    fn visit_item_type(&mut self, item: &'ast syn::ItemType) {
        if item.ident == ROUTE_LABEL {
            self.out.push(format!(
                "{}: `RouteLabel` is a type alias, built wherever its target is",
                self.file
            ));
        }
        visit::visit_item_type(self, item);
    }

    fn visit_item_union(&mut self, item: &'ast syn::ItemUnion) {
        if item.ident == ROUTE_LABEL {
            self.out
                .push(format!("{}: `RouteLabel` is a union", self.file));
        }
        visit::visit_item_union(self, item);
    }

    fn visit_item_impl(&mut self, item: &'ast ItemImpl) {
        let is_label =
            type_head(&item.self_ty).is_some_and(|head| self.aliases.canon(&head) == ROUTE_LABEL);
        if !is_label {
            self.label_impl.push(false);
            visit::visit_item_impl(self, item);
            self.label_impl.pop();
            return;
        }
        let inherent = match item.trait_.as_ref().and_then(|(t, _)| t.segments.last()) {
            Some(t) if !LABEL_TRAITS.iter().any(|l| t.ident == l) => {
                self.out.push(format!(
                    "{}: `impl {} for RouteLabel` is a conversion no review admitted",
                    self.file, t.ident
                ));
                false
            }
            Some(_) => false,
            None => {
                self.inherent(item);
                true
            }
        };
        self.label_impl.push(true);
        for member in &item.items {
            if cfg_test_only(impl_item_attrs(member)) {
                continue;
            }
            let admitted = matches!(member, ImplItem::Fn(f)
                if inherent && LABEL_FNS.iter().any(|l| f.sig.ident == l));
            let outer = std::mem::replace(&mut self.admitted, admitted);
            self.visit_impl_item(member);
            self.admitted = outer;
        }
        self.label_impl.pop();
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if !cfg_test_only(impl_item_attrs(item)) {
            visit::visit_impl_item(self, item);
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if cfg_test_only(expr_attrs(expr)) {
            return;
        }
        match expr {
            Expr::Path(p)
                if p.qself.is_none()
                    && p.path
                        .segments
                        .last()
                        .is_some_and(|s| self.is_tuple_ctor(&s.ident.to_string())) =>
            {
                self.tuple_ctor();
            }
            Expr::Struct(s)
                if s.qself.is_none()
                    && s.path
                        .segments
                        .last()
                        .is_some_and(|seg| self.is_tuple_ctor(&seg.ident.to_string())) =>
            {
                self.tuple_ctor();
            }
            _ => {}
        }
        visit::visit_expr(self, expr);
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

    fn visit_macro(&mut self, mac: &'ast Macro) {
        self.scan_tokens(mac.tokens.clone());
        visit::visit_macro(self, mac);
    }
}

/// The refused functions of a one-file fixture.
fn fixture(src: &str) -> Vec<String> {
    logging_readers("fixture.rs", src, &RequestTypes::default())
        .into_keys()
        .collect()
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
            "req.request_path()",
            "uri.query()",
            "req.path",
            "req.query",
            "req.body",
            "req.params",
            "req.remoteAddr",
            "ipe_req.path",
            "web_req.cookies",
            "r.headers",
            "parts.headers",
            "head.headers",
            "parts.uri",
            "strict_url(raw)",
            "strict.path()",
            "strict.query()",
            "req.headers()",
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
fn a_binding_of_a_request_type_beside_a_sink_is_refused() {
    for param in [
        "headers: HeaderMap",
        "h: &http::HeaderMap",
        "parts: &Parts",
        "TypedHeader(host): TypedHeader<Host>",
        "OriginalUri(original): OriginalUri",
        "Path(id): Path<String>",
        "axum::extract::Query(q): axum::extract::Query<Params>",
        "target: &axum::http::Uri",
        "pq: PathAndQuery",
        "url: &StrictUrl",
        "parsed: Option<axum::Extension<crate::server::StrictUrl>>",
        "h: Option<&HeaderMap>",
        "answer: &(StatusCode, HeaderMap)",
        "targets: &[Uri]",
        "Path(id): Option<Path<String>>",
    ] {
        let src = format!("fn handle({param}) {{ record_log(\"info\", \"fixed\"); }}");
        assert_eq!(fixture(&src), ["fixture.rs::handle"], "`{param}`");
    }
}

#[test]
fn a_whole_request_binding_beside_a_sink_is_refused() {
    for param in [
        "req: axum::extract::Request",
        "request: &mut Request<Body>",
        "incoming: http::Request<axum::body::Body>",
        "sr: ServerRequest",
        "held: &crate::server::ServerRequest",
        "w: WebReq",
        "w: &crate::dom::req::WebReq",
        "h: RequestHeaders",
        "p: &RequestPath",
        "p: &route::DecodedPath",
        "entry: EnterRequest",
        "pending: Option<Box<ServerRequest>>",
        "pair: (u64, WebReq)",
    ] {
        let src = format!("fn handle({param}) {{ record_log(\"info\", \"fixed\"); }}");
        assert_eq!(fixture(&src), ["fixture.rs::handle"], "`{param}`");
    }
    let closure = r#"fn serve() { let svc = move |req: Request| { forward(req); emit_runtime_log("http", "fixed"); }; }"#;
    assert_eq!(fixture(closure), ["fixture.rs::serve"]);
    let untyped = r#"fn serve() { let svc = move |req, next| { forward(req, next); emit_runtime_log("http", "fixed"); }; }"#;
    assert_eq!(fixture(untyped), ["fixture.rs::serve"]);
    let other = r#"fn serve() { let svc = move |item, next| { forward(item, next); emit_runtime_log("http", "fixed"); }; }"#;
    assert!(fixture(other).is_empty());
}

#[test]
fn a_method_of_a_request_type_that_calls_a_sink_is_refused() {
    for src in [
        r#"impl ServerRequest { fn note(&self) { record_log("info", "fixed"); } }"#,
        r#"impl WebReq { fn merge(other: &Self) { record_log("info", "fixed"); } }"#,
        r#"impl Request { fn trace(self) { emit_runtime_log("http", "fixed"); } }"#,
    ] {
        assert_eq!(fixture(src).len(), 1, "{src}");
    }
    let own = r#"impl Config { fn note(&self) { record_log("info", "fixed"); } }"#;
    assert!(fixture(own).is_empty());
}

#[test]
fn a_session_route_or_extractor_binding_beside_a_sink_is_refused() {
    for param in [
        "e: &SessionEntry<Model, Msg>",
        "weak: Weak<Mutex<SessionEntry<M, G>>>",
        "live: Live<M, G>",
        "s: LiveSession<M, G>",
        "j: Rejoin<M, G>",
        "l: SessionLookup<M, G>",
        "st: &MemoryStore<M, G>",
        "st: FileStore<M, G>",
        "st: SqliteStore<M, G>",
        "st: PostgresStore<M, G>",
        "st: RedisStore<M, G>",
        "canonical: &RoutePath",
        "m: Matched<Page>",
        "lookup: RouteLookup",
        "to: CanonicalRedirect",
        "r: Redirect",
        "q: RawQuery",
        "f: axum::extract::RawForm",
        "p: RawPathParams",
        "parts: Multipart",
        "axum::Json(body): axum::Json<serde_json::Value>",
        "Form(fields): Form<Fields>",
        "addr: ConnectInfo<SocketAddr>",
        "held: impl Borrow<ServerRequest>",
        "held: Box<dyn AsRef<WebReq>>",
    ] {
        let src = format!("fn handle({param}) {{ record_log(\"info\", \"fixed\"); }}");
        assert_eq!(fixture(&src), ["fixture.rs::handle"], "`{param}`");
    }
}

#[test]
fn an_alias_of_a_request_type_is_a_request_type() {
    let local = r#"
type Held = Option<ServerRequest>;
type Again = Vec<Held>;
fn handle(h: Again) { record_log("info", "fixed"); }
"#;
    assert_eq!(fixture(local), ["fixture.rs::handle"]);
    let defining = syn::parse_file("pub type Located = Result<DecodedPath, Miss>;");
    assert!(defining.is_ok());
    let requests = defining
        .as_ref()
        .map(|file| RequestTypes::of(&[file]))
        .unwrap_or_default();
    let using = r#"fn handle(p: &route::Located) { record_log("info", "fixed"); }"#;
    let found = logging_readers("using.rs", using, &requests);
    assert_eq!(found.keys().collect::<Vec<_>>(), ["using.rs::handle"]);
    assert!(fixture(using).is_empty());
    let unrelated = r#"
type Handler = Arc<dyn Fn(ServerRequest) -> Reply>;
fn handle(h: Handler) { record_log("info", "fixed"); }
"#;
    assert!(fixture(unrelated).is_empty());
}

#[test]
fn a_self_inside_a_wrapper_in_a_request_impl_is_refused() {
    for src in [
        r#"impl WebReq { fn merge(others: Vec<Self>) { record_log("info", "fixed"); } }"#,
        r#"impl ServerRequest { fn pick(held: Option<&Self>) { record_log("info", "fixed"); } }"#,
    ] {
        assert_eq!(fixture(src).len(), 1, "{src}");
    }
    let own = r#"impl Config { fn merge(others: Vec<Self>) { record_log("info", "fixed"); } }"#;
    assert!(fixture(own).is_empty());
}

#[test]
fn an_untyped_binding_named_as_a_request_beside_a_sink_is_refused() {
    for body in [
        "let svc = |(req, n)| forward(req, n);",
        "let svc = |Wrapper(request)| forward(request);",
        "let svc = |&req| forward(req);",
        "let svc = |Held { web_req, .. }| forward(web_req);",
        "let req = take();",
        "let (req, rest) = split();",
        "if let Some(request) = queue.pop() { forward(request); }",
        "match taken { Taken::Input(request, turn) => forward(request, turn), Taken::Closed => {} }",
        "while let Some(req) = rx.recv() { forward(req); }",
        "for req in pending { forward(req); }",
    ] {
        let src = format!("fn serve() {{ {body} emit_runtime_log(\"http\", \"fixed\"); }}");
        assert_eq!(fixture(&src), ["fixture.rs::serve"], "`{body}`");
    }
    for body in [
        "let svc = |req: &str| forward(req);",
        "let (item, rest) = split();",
        "if let Some(entry) = queue.pop() { forward(entry); }",
        "let svc = |Wrapper(inner)| forward(inner);",
    ] {
        let src = format!("fn serve() {{ {body} emit_runtime_log(\"http\", \"fixed\"); }}");
        assert!(fixture(&src).is_empty(), "`{body}`");
    }
}

#[test]
fn a_type_wrapping_a_request_type_must_be_classified() {
    let sources = |src: &str| vec![("fixture.rs".to_owned(), src.to_owned())];
    for src in [
        "struct Wrap { inner: Option<ServerRequest> }",
        "struct Pair(u64, Arc<WebReq>);",
        "enum Turn { Entry(EnterRequest), Idle }",
        "type Held = Box<ServerRequest>; struct Wrap { held: Held }",
    ] {
        let departed = holder_departures(&sources(src), &[]);
        assert_eq!(departed.len(), 1, "{src}: {departed:?}");
    }
    let wrap = "struct Wrap { inner: Option<ServerRequest> }";
    let reviewed = [NotRequest {
        name: "Wrap",
        reason: "fixture",
    }];
    assert!(holder_departures(&sources(wrap), &reviewed).is_empty());
    for src in [
        "struct ServerRequest { path: String }",
        "struct Other { id: RequestId }",
        "#[cfg(test)] struct Wrap { inner: ServerRequest }",
    ] {
        assert!(holder_departures(&sources(src), &[]).is_empty(), "{src}");
    }
    let stale = holder_departures(&sources("struct Other { id: u64 }"), &reviewed);
    assert_eq!(stale.len(), 1, "{stale:?}");
}

#[test]
fn every_not_request_holder_has_a_reason() {
    for n in NOT_REQUEST_HOLDERS {
        assert!(!n.reason.trim().is_empty(), "`{}` has no reason", n.name);
        assert!(
            !REQUEST_TYPES.contains(&n.name),
            "`{}` is listed both as a request type and as holding no request data",
            n.name
        );
    }
}

#[test]
fn a_type_named_like_a_request_type_is_no_request_read() {
    for param in [
        "id: RequestId",
        "out: &HttpRequest",
        "bridged: BridgeRequest",
        "streams: &RequestStreams",
        "auth: RequestAuthority<'_>",
        "cfg: ServerRequestLimits",
        "reqs: WebReqs",
        "builder: RequestBuilder",
        "path: &DecodedPathRefusal",
        "refused: RoutePathRefusal",
        "hops: Redirects",
        "guard: LiveGuard",
        "row: sqlx::types::Json<Row>",
        "h: Arc<dyn Fn(ServerRequest) -> Reply>",
    ] {
        let src = format!("fn handle({param}) {{ record_log(\"io\", \"fixed\"); }}");
        assert!(fixture(&src).is_empty(), "`{param}`");
    }
}

#[test]
fn a_std_path_or_a_query_builder_binding_is_no_request_read() {
    for param in [
        "dir: &Path",
        "dir: &std::path::Path",
        "dir: Cow<'_, Path>",
        "dirs: Vec<PathBuf>",
        "q: sqlx::query::Query<'q, DB, A>",
        "q: Option<sqlx::query::Query<'q, DB, A>>",
    ] {
        let src = format!("fn handle({param}) {{ record_log(\"io\", \"fixed\"); }}");
        assert!(fixture(&src).is_empty(), "`{param}`");
    }
}

#[test]
fn a_print_or_write_macro_beside_a_read_is_refused() {
    for mac in PRINT_MACROS {
        let src = format!("fn handle(req: Request) {{ {mac}!(\"{{}}\", req.uri()); }}");
        assert_eq!(fixture(&src), ["fixture.rs::handle"], "`{mac}!`");
    }
    let src = r#"fn handle(req: Request, out: &mut W) { let _ = writeln!(out, "{}", req.uri()); }"#;
    assert_eq!(fixture(src), ["fixture.rs::handle"]);
}

#[test]
fn a_standard_stream_write_beside_a_read_is_refused() {
    for stream in STD_HANDLES {
        let src = format!(
            "fn handle(req: Request) {{ let _ = std::io::{stream}().write_all(req.uri().path().as_bytes()); }}"
        );
        assert_eq!(fixture(&src), ["fixture.rs::handle"], "`{stream}()`");
    }
}

#[test]
fn a_command_stream_redirect_is_no_sink() {
    let src = r"fn spawn(req: Request) { cmd.stderr(Stdio::piped()); let _ = req.uri(); }";
    assert!(fixture(src).is_empty());
}

#[test]
fn a_sink_imported_under_an_alias_is_a_sink() {
    for (import, call) in [
        (
            "use crate::system::emit_runtime_log as say;",
            "say(\"http\", req.uri().path());",
        ),
        ("use std::eprintln as shout;", "shout!(\"{}\", req.uri());"),
        (
            "use std::io::stderr as err;",
            "let _ = err().write_all(req.uri().path().as_bytes());",
        ),
        (
            "use crate::telemetry::{metric_inc as count};",
            "count(\"hits\", &[(\"p\", req.uri().path())], 1);",
        ),
    ] {
        let src = format!("{import}\nfn handle(req: Request) {{ {call} }}");
        assert_eq!(fixture(&src), ["fixture.rs::handle"], "`{import}`");
    }
}

#[test]
fn a_read_function_imported_under_an_alias_is_a_read() {
    let src = r#"
use crate::encoding::request_path as target;
fn handle(r2: &Q) { let t = target(r2); record_log("info", &t); }
"#;
    assert_eq!(fixture(src), ["fixture.rs::handle"]);
}

#[test]
fn a_uri_read_inside_an_unparsed_macro_body_is_seen() {
    for read in [
        "uri.path()",
        "uri.query()",
        "strict.query()",
        "parts.headers",
    ] {
        let src = format!("fn handle(x: X) {{ m!(=> {read}); record_log(\"info\", \"fixed\"); }}");
        assert_eq!(fixture(&src), ["fixture.rs::handle"], "`{read}`");
    }
}

/// Each read call is seen in a macro body on its own: called free, so no
/// `.headers` field or URI binding stands in for it.
#[test]
fn every_read_call_inside_an_unparsed_macro_body_is_seen() {
    for call in READ_CALLS {
        let src =
            format!("fn handle(x: X) {{ m!(=> {call}(x)); record_log(\"info\", \"fixed\"); }}");
        assert_eq!(fixture(&src), ["fixture.rs::handle"], "`{call}`");
    }
}

#[test]
fn a_sink_called_as_a_method_is_a_sink() {
    for sink in SINKS {
        let src = format!("fn handle(req: Request, t: T) {{ t.{sink}(\"x\", req.uri()); }}");
        assert_eq!(fixture(&src), ["fixture.rs::handle"], "`.{sink}()`");
    }
}

#[test]
fn a_metric_labelled_with_the_path_is_refused() {
    let src = r#"
fn handle(strict: StrictUrl) {
    let p = strict.path().to_owned();
    metric_inc("ipe_hits", &[("path", p)], 1);
}
"#;
    assert_eq!(fixture(src), ["fixture.rs::handle"]);
}

#[test]
fn an_excepted_function_that_gains_a_sink_is_red() {
    let src = r#"
fn track(req: Request) {
    let surface = req.uri().path();
    record_log("info", "fixed");
    record_log("info", surface);
}
"#;
    let found = logging_readers("fixture.rs", src, &RequestTypes::default());
    let pinned = |calls| {
        [Exception {
            key: "fixture.rs::track",
            calls,
            reason: "fixture",
        }]
    };
    assert!(departures(&found, &pinned(2)).is_empty());
    let departed = departures(&found, &pinned(1));
    assert_eq!(departed.len(), 1, "{departed:?}");
}

#[test]
fn two_functions_of_one_name_keep_their_own_facts() {
    let apart = r#"
#[cfg(unix)]
fn handle(req: Request) -> bool { req.uri().path() == "/" }
#[cfg(windows)]
fn handle() { record_log("info", "fixed"); }
impl Reader { fn go(req: Request) -> bool { req.uri().path() == "/" } }
impl Logger { fn go() { record_log("info", "fixed"); } }
mod a { pub fn run(req: Request) -> bool { req.uri().path() == "/" } }
mod b { pub fn run() { record_log("info", "fixed"); } }
"#;
    assert!(fixture(apart).is_empty(), "{:?}", fixture(apart));
    let third = r#"
fn handle(req: Request) -> bool { req.uri().path() == "/" }
fn handle() { record_log("info", "fixed"); }
fn handle(req: Request) { record_log("info", req.uri().path()); }
"#;
    assert_eq!(fixture(third), ["fixture.rs::handle#3"]);
}

#[test]
fn every_exception_has_a_reason() {
    for e in EXCEPTIONS {
        assert!(!e.reason.trim().is_empty(), "`{}` has no reason", e.key);
    }
    for b in LABEL_BUILDERS {
        assert!(!b.reason.trim().is_empty(), "`{}` has no reason", b.key);
    }
}

#[test]
fn a_sink_inside_an_unparsed_macro_body_is_seen() {
    for src in [
        r#"fn handle(req: Request) { let p = req.uri(); m!(=> emit_runtime_log("x", p)); }"#,
        r#"fn handle(req: Request) { let p = req.uri(); m!(=> eprintln!("{}", p)); }"#,
    ] {
        assert_eq!(fixture(src), ["fixture.rs::handle"], "{src}");
    }
}

#[test]
fn a_read_or_a_sink_alone_is_admitted() {
    let src = r#"
fn reads(req: Request) -> bool { req.uri().path() == "/" }
fn logs(route: &RouteLabel) { emit_runtime_log("http", &route.to_string()); }
fn other_paths(cfg: Config) { emit_runtime_log("io", &cfg.path); }
fn method_only(method: &str) { record_log("info", logged_method(method)); }
"#;
    assert!(fixture(src).is_empty());
}

#[test]
fn test_only_code_is_not_scanned() {
    let src = r#"
#[cfg(test)]
mod tests {
    fn fixture(req: Request) { record_log("info", req.uri().path()); }
    fn label(req: Request) -> RouteLabel { RouteLabel::of_web(&parse(req.uri().path())) }
}
"#;
    assert!(fixture(src).is_empty());
    assert!(label_builds("fixture.rs", src).is_empty());
}

#[test]
fn a_stale_exception_is_red() {
    let departed = departures(&BTreeMap::new(), EXCEPTIONS);
    assert_eq!(
        departed.len(),
        EXCEPTIONS.len(),
        "an exception that matches nothing is stale: {departed:?}"
    );
    let departed = label_departures(&BTreeMap::new(), LABEL_BUILDERS);
    assert_eq!(
        departed.len(),
        LABEL_BUILDERS.len(),
        "a label builder that matches nothing is stale: {departed:?}"
    );
}

#[test]
fn a_route_label_built_outside_a_route_table_is_red() {
    for src in [
        "fn stamp(req: Request) -> RouteLabel { RouteLabel::of_web(&RoutePattern::parse(req.uri().path()).ok()?) }",
        "fn stamp(p: &ServerPattern) -> RouteLabel { crate::encoding::RouteLabel::of_server(p) }",
        "use crate::encoding::RouteLabel as Named;\nfn stamp(b: &MountBase) -> Named { Named::mount(b) }",
        "type Named = RouteLabel;\nfn stamp() -> Named { Named::root() }",
        "fn stamp(ps: Vec<RoutePattern>) -> Vec<RouteLabel> { ps.iter().map(RouteLabel::of_web).collect() }",
        "fn stamp(p: &RoutePattern) -> RouteLabel { <RouteLabel>::of_web(p) }",
        "fn stamp(p: &RoutePattern) -> RouteLabel { <RouteLabel as Make>::of_web(p) }",
        "fn stamp(p: &RoutePattern) { m!(=> RouteLabel::of_web(p)); }",
        "impl RouteLabel { fn stamp(p: &RoutePattern) -> Self { Self::of_web(p) } }",
    ] {
        let found = label_builds("fixture.rs", src);
        let sites: Vec<&str> = found
            .keys()
            .map(|(key, _)| key.rsplit("::").next().unwrap_or(key))
            .collect();
        assert_eq!(sites, ["stamp"], "{src}");
        assert_eq!(label_departures(&found, &[]).len(), 1, "{src}");
    }
}

#[test]
fn a_pinned_label_builder_that_gains_a_call_is_red() {
    let src = r"
fn handler_endpoint(p: &ServerPattern, q: &ServerPattern) {
    let a = RouteLabel::of_server(p);
    let b = RouteLabel::of_server(q);
}
";
    let found = label_builds("fixture.rs", src);
    let pinned = |calls| {
        [LabelBuilder {
            key: "fixture.rs::handler_endpoint",
            ctor: "of_server",
            calls,
            reason: "fixture",
        }]
    };
    assert!(label_departures(&found, &pinned(2)).is_empty());
    assert_eq!(label_departures(&found, &pinned(1)).len(), 1);
}

#[test]
fn another_type_constructor_of_a_shared_name_is_no_label_build() {
    let src = r"
fn base() -> MountBase { MountBase::root() }
fn mounted(b: &MountBase) -> Router { Router::mount(b) }
impl Other { fn x() -> Self { Self::root() } }
";
    assert!(label_builds("fixture.rs", src).is_empty());
}

#[test]
fn a_widened_route_label_is_red() {
    for src in [
        "impl RouteLabel { pub fn of_web(p: &RoutePattern) -> Self { make(p) } }",
        "impl RouteLabel { pub(crate) fn of_text(t: &str) -> Self { make(t) } }",
        "impl From<&str> for RouteLabel { fn from(t: &str) -> Self { make(t) } }",
        "impl std::str::FromStr for RouteLabel { }",
        "pub struct RouteLabel(pub Label);",
    ] {
        assert_eq!(label_surface("fixture.rs", src).len(), 1, "{src}");
    }
    let admitted = "pub struct RouteLabel(Label);\n\
        impl RouteLabel { pub(crate) fn of_web(p: &RoutePattern) -> Self { make(p) } }\n\
        impl std::fmt::Display for RouteLabel { }";
    assert!(label_surface("fixture.rs", admitted).is_empty());
}

/// A label built from outside data by a derive, an attribute macro, another
/// type shape, or the tuple constructor outside the admitted functions is a
/// widening as surely as a public function is.
#[test]
fn a_route_label_built_around_its_constructors_is_red() {
    for src in [
        "#[derive(Clone, Default)]\nstruct RouteLabel(Label);",
        "#[derive(serde::Deserialize)]\nstruct RouteLabel(Label);",
        "#[serde_with::serde_as]\nstruct RouteLabel(Label);",
        "#[cfg_attr(feature = \"serde\", derive(serde::Deserialize))]\nstruct RouteLabel(Label);",
        "pub enum RouteLabel { Route(String) }",
        "pub type RouteLabel = String;",
        "fn from_text(t: &str) -> RouteLabel { RouteLabel(Label::Route(t.into())) }",
        "fn from_text(t: Label) -> RouteLabel { crate::encoding::RouteLabel(t) }",
        "use crate::encoding::RouteLabel as Named;\nfn from_text(t: Label) -> Named { Named(t) }",
        "fn all(ls: Vec<Label>) -> Vec<RouteLabel> { ls.into_iter().map(RouteLabel).collect() }",
        "fn from_text(t: Label) -> RouteLabel { RouteLabel { 0: t } }",
        "fn stamp() -> Vec<RouteLabel> { vec![RouteLabel(Label::Unrouted)] }",
        "impl RouteLabel { pub(crate) const ROOT: Self = Self(Label::Unrouted); }",
        "impl std::fmt::Display for RouteLabel { fn fmt(&self, f: &mut F) -> R { let _ = Self(Label::Unrouted); Ok(()) } }",
        "type Named = RouteLabel;\nimpl Named { const ROOT: Self = Self(Label::Unrouted); }",
    ] {
        assert_eq!(label_surface("fixture.rs", src).len(), 1, "{src}");
    }
    let admitted = "/// The route.\n\
        #[derive(Clone, Debug, PartialEq, Eq)]\n\
        pub struct RouteLabel(Label);\n\
        impl RouteLabel {\n\
            pub(crate) fn of_web(p: &RoutePattern) -> Self { Self(Label::Route(make(p))) }\n\
            pub(crate) const fn unrouted() -> Self { Self(Label::Unrouted) }\n\
        }\n\
        impl std::fmt::Display for RouteLabel {\n\
            fn fmt(&self, f: &mut F) -> R { match &self.0 { Label::Unrouted => f.write_str(\"x\"), _ => write!(f, \"{}\", 1) } }\n\
        }\n\
        fn other() -> Wrapper { Wrapper(Label::Unrouted) }\n\
        impl Other { fn new() -> Self { Self(1) } }\n\
        fn read(l: &RouteLabel) -> String { l.to_string() }\n\
        #[cfg(test)]\n\
        fn planted() -> RouteLabel { RouteLabel(Label::Unrouted) }";
    assert!(
        label_surface("fixture.rs", admitted).is_empty(),
        "{:?}",
        label_surface("fixture.rs", admitted)
    );
}

/// Every listed name is a function the runtime defines, so a renamed sink,
/// read function or label constructor cannot slip off its list unnoticed.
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
    for name in SINKS.iter().chain(READ_FNS).chain(LABEL_FNS) {
        assert!(
            defined.contains(*name),
            "listed `{name}` is defined nowhere in the runtime"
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

/// The runtime's production source, checked to hold the files the scan pins.
fn runtime_sources() -> Vec<(String, String)> {
    let root = e2e_support::manifest_dir!().join(RUNTIME_SRC);
    let sources = rust_sources(&root);
    for pinned in ["web/observability.rs", "encoding.rs", "server.rs"] {
        assert!(
            sources.iter().any(|(name, _)| name == pinned),
            "the source walk did not read {pinned}"
        );
    }
    sources
}

/// The production structs and enums of a file with a field whose type holds
/// a request type, by name.
struct Holders<'r> {
    requests: &'r RequestTypes,
    found: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for Holders<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if !cfg_test_only(item_attrs(item)) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_struct(&mut self, item: &'ast syn::ItemStruct) {
        if item
            .fields
            .iter()
            .any(|f| self.requests.holds(&f.ty, false))
        {
            self.found.insert(item.ident.to_string());
        }
        visit::visit_item_struct(self, item);
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        if item
            .variants
            .iter()
            .flat_map(|v| v.fields.iter())
            .any(|f| self.requests.holds(&f.ty, false))
        {
            self.found.insert(item.ident.to_string());
        }
        visit::visit_item_enum(self, item);
    }
}

/// Every way the request-holding types of `sources` depart from
/// [`REQUEST_TYPES`] and `not_request`: a type with a request-typed field
/// that neither lists, or a `not_request` entry that holds none.
fn holder_departures(sources: &[(String, String)], not_request: &[NotRequest]) -> Vec<String> {
    let requests = request_types_of(sources);
    let mut holders = Holders {
        requests: &requests,
        found: BTreeSet::new(),
    };
    for (_, src) in sources {
        if let Ok(file) = syn::parse_file(src) {
            holders.visit_file(&file);
        }
    }
    let mut out: Vec<String> = holders
        .found
        .iter()
        .filter(|name| {
            !REQUEST_TYPES.contains(&name.as_str()) && !not_request.iter().any(|n| n.name == *name)
        })
        .map(|name| {
            format!(
                "`{name}` has a field of a request type; list it in `REQUEST_TYPES`, or in \
                 `NOT_REQUEST_HOLDERS` with why it holds no request data"
            )
        })
        .collect();
    for n in not_request {
        if !holders.found.contains(n.name) {
            out.push(format!(
                "`{}` is listed as holding no request data but has no field of a request type",
                n.name
            ));
        }
    }
    out
}

/// The request types of `sources` scanned together: a type alias in one
/// file is a request type in every other.
fn request_types_of(sources: &[(String, String)]) -> RequestTypes {
    let files: Vec<syn::File> = sources
        .iter()
        .filter_map(|(_, src)| syn::parse_file(src).ok())
        .collect();
    assert_eq!(
        files.len(),
        sources.len(),
        "every runtime source parses, so its type aliases are read"
    );
    RequestTypes::of(&files.iter().collect::<Vec<_>>())
}

/// No runtime function both reads a request target and calls a log or
/// telemetry sink, except where [`EXCEPTIONS`] names it.
#[test]
fn runtime_logs_no_request_target() {
    let sources = runtime_sources();
    let requests = request_types_of(&sources);
    let mut found = BTreeMap::new();
    for (name, src) in &sources {
        found.extend(logging_readers(name, src, &requests));
    }
    let departed = departures(&found, EXCEPTIONS);
    assert!(
        departed.is_empty(),
        "a request-scoped record names its route by its `RouteLabel`, never the \
         request target:\n{}",
        departed.join("\n")
    );
}

/// Every runtime type that wraps a request type is itself a request type,
/// unless [`NOT_REQUEST_HOLDERS`] says why it holds no request data.
#[test]
fn every_request_holder_is_classified() {
    let departed = holder_departures(&runtime_sources(), NOT_REQUEST_HOLDERS);
    assert!(
        departed.is_empty(),
        "a type wrapping a request is request data:\n{}",
        departed.join("\n")
    );
}

/// A `RouteLabel` is built only by the route-table functions
/// [`LABEL_BUILDERS`] pins, through crate-private constructors.
#[test]
fn runtime_builds_route_labels_only_from_route_tables() {
    let mut found = BTreeMap::new();
    let mut departed = Vec::new();
    for (name, src) in &runtime_sources() {
        found.extend(label_builds(name, src));
        departed.extend(label_surface(name, src));
    }
    departed.extend(label_departures(&found, LABEL_BUILDERS));
    assert!(
        departed.is_empty(),
        "a route label comes only from a route table:\n{}",
        departed.join("\n")
    );
}
