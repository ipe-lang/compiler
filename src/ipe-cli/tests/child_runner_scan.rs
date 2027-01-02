#![forbid(unsafe_code)]
//! Proves every child process the `ipe` crate's own source (`src/ipe-cli/src`)
//! starts reaches one bounded runner. A child another workspace crate starts
//! (`ipe_sandbox`, the backends, the runtime) is outside this scan.
//!
//! A child started outside a runner has no output ceiling, no wall and no
//! descriptor floor. The runners are a closed set: `run_local` and
//! `run_local_fed` under a named `LocalCeiling`, the `Git`/`Curl` transfers,
//! the cargo owner, `run_inherited` under a named `InheritedRole`,
//! `exec_naming` and `run_probe`. The browser opener is the runtime's
//! (`ipe_runtime_rust::browser_open`), so this crate starts none itself.
//!
//! The scan walks the crate's module tree from each crate root, parsing every
//! reached file with `syn`. An item, impl item, trait item or `mod` whose `cfg`
//! is `test`, an `all(..)` holding `test`, or an `any(..)` of test-only
//! predicates is test code; every other `cfg` is production, so an unrecognised
//! shape can only turn the scan red. A source file the walk never reaches, a
//! production `#[path]` module and an `include!` are refused, since each would
//! hide source. A test-only `#[path]` module is not followed: it holds no
//! production code, and a file under `src/` only it reaches stays unreached.
//!
//! In production code it collects:
//!
//! - every `Command::new` (a site), keyed by file, enclosing fn and the rendered
//!   program expression, held to [`SITES`]; each row names the runner the site
//!   reaches and is proved from the syntax tree, not trusted;
//! - every direct child start (a call whose path ends in a [`SINK_FNS`] name, or
//!   a [`SINK_METHODS`] name qualified by a [`CHILD_TYPES`] name),
//!   held to [`RUNNER_BODIES`];
//! - every zero-argument call of a [`SINK_METHODS`] name, whatever its
//!   receiver, held to [`METHODS`], so a raw `.output()` is red and a non-child
//!   `.status()` is admitted only by its own row.
//!
//! Names are compared with any `r#` prefix removed, and a qualified path
//! `<T>::f` or `<T as Tr>::f` is read with `T` before `f`; a qualified path
//! whose self type has no name is refused. A `Self` qualifier is read as the
//! enclosing impl's self type, and a generic type parameter qualifier, or a
//! `Self` in a trait or a blanket impl, as a type a child may start through.
//! Macro bodies are parsed as
//! comma-separated expressions, or else matched token by token; there a
//! method name or a child-type path segment a macro metavariable supplies is
//! refused, and every identifier counts as a use and a binding of its name.
//! A renaming `use` of, or to, `Command`, `CommandExt`, `Child`,
//! `LocalCeiling`, `InheritedRole` or a runner fn, a type alias naming
//! `Command`, `CommandExt` or `Child`, a `Command::new` not called in place,
//! an `include` identifier anywhere in production code (so an `include!` by
//! any path, rename or macro argument), and a macro name a macro metavariable
//! supplies are refused.
//!
//! A ceiling is named only by the top-level `LocalCeiling` consts of
//! `remote_ingest.rs`: a `LocalCeiling` const elsewhere, any const, static,
//! binding or renaming `use` sharing a ceiling's name, a fn outside
//! `remote_ingest.rs` named as a runner or a sink fn, and any binding, const,
//! static, struct or variant so named are refused, so a name the proof matches
//! cannot stand for another value. A ceiling parameter or a helper's ceiling
//! parameter must be bound once in its fn and not `mut`, a fn a renaming `use`
//! imports has no provable callers, and a fn key two items share proves
//! nothing. An HTTP body read is held to
//! `remote_ingest::read_capped` by a whitespace-free text match.
//!
//! The HTTP client crate is named only in `src/net.rs`, whose policy every
//! call takes: any other git-tracked file of the workspace outside the PROSE
//! set, of any extension, naming it as a token — a path,
//! an import, a rename, a raw identifier, a comment — is refused, as is an
//! exported `net` item whose surface carries a client type, a `package =`
//! rename of it in `Cargo.toml`, and any other workspace package depending on
//! it in `Cargo.lock`. No workspace package may depend on the workspace proc
//! macro, which could assemble the client path from strings.

#![cfg(not(target_arch = "wasm32"))]

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use e2e_support::prose::ProseSet;
use proc_macro2::{Delimiter, Ident, TokenStream, TokenTree};
use syn::ext::IdentExt as _;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Expr, ExprMethodCall, ExprPath, FnArg, Generics, ImplItem, ImplItemType, Item,
    ItemImpl, ItemMod, ItemStruct, ItemType, Lit, Macro, Member, Meta, Pat, PatIdent, ReturnType,
    Signature, Token, TraitItem, TraitItemType, Type, UseTree, Variant,
};

/// The runner a child site reaches, as its [`SITES`] row names it.
#[derive(Clone, Copy, Debug)]
enum Runner {
    /// `run_local(cmd, CEILING, source)`, with the named `LocalCeiling`.
    Local(&'static str),
    /// `run_local_fed(cmd, stdin, CEILING, source)`, with the named `LocalCeiling`.
    LocalFed(&'static str),
    /// A `Git` or `Curl` constructor in `remote_ingest.rs`.
    Transfer,
    /// The cargo owner, `cargo_step.rs`.
    Cargo,
    /// `run_inherited(cmd, InheritedRole::ROLE, input)`, with the named role.
    Inherited(&'static str),
    /// `exec_naming`, which replaces the process.
    Replace,
    /// `remote_ingest::run_probe`, the attached signal-mask probe.
    Probe,
    /// The named fn, itself a [`RUNNER_BODIES`] row of the same file.
    Body(&'static str),
}

/// One child site row: file relative to `src/`, enclosing fn, rendered program
/// expression, runner, count.
type SiteRow = (&'static str, &'static str, &'static str, Runner, usize);

/// One name row: file relative to `src/`, enclosing fn, called name, count.
type NameRow = (&'static str, &'static str, &'static str, usize);

/// Every production `Command::new`, with the runner it reaches.
///
/// Several rows on one (file, fn, program) key share its count, each proving
/// its own runner in that fn (a `cfg(unix)` and a `cfg(not(unix))` block).
const SITES: &[SiteRow] = &[
    (
        "audit.rs",
        "detect_cargo_deny",
        "cargo_deny",
        Runner::Local("TOOL_QUERY_LIMITS"),
        1,
    ),
    (
        "audit.rs",
        "run_cargo_deny",
        "cargo_deny",
        Runner::Local("SUPPLY_CHAIN_SCAN_LIMITS"),
        1,
    ),
    (
        "build_plan.rs",
        "installed_targets_of",
        "rustup",
        Runner::Local("TOOL_QUERY_LIMITS"),
        1,
    ),
    ("cargo_step.rs", "build_command", "cargo", Runner::Cargo, 1),
    (
        "cargo_step.rs",
        "gate_metadata",
        "cargo",
        Runner::Local("RESOLUTION_LIMITS"),
        1,
    ),
    (
        "cargo_step.rs",
        "fetch_dependencies",
        "build.get_program()",
        Runner::Local("LOCK_FETCH_LIMITS"),
        1,
    ),
    (
        "cargo_step.rs",
        "probe_lock_within",
        "build.get_program()",
        Runner::Local("LOCK_RESOLVE_LIMITS"),
        1,
    ),
    (
        "cargo_step.rs",
        "update_lock_offline_within",
        "env.program()",
        Runner::Local("LOCK_RESOLVE_LIMITS"),
        1,
    ),
    (
        "cargo_step.rs",
        "update_lock_online_within",
        "env.program()",
        Runner::Local("LOCK_FETCH_LIMITS"),
        1,
    ),
    (
        "cargo_step.rs",
        "unpack_locked_sources",
        "cargo",
        Runner::Local("SOURCE_UNPACK_LIMITS"),
        1,
    ),
    (
        "cargo_step.rs",
        "target_directory_within",
        "cargo",
        Runner::Local("METADATA_LIMITS"),
        1,
    ),
    (
        "coverage/probe.rs",
        "dev_run_project",
        "ipe_bin",
        Runner::Local("SELF_RUN_LIMITS"),
        1,
    ),
    (
        "driver/commands.rs",
        "bundle_wasm_pkg_with",
        "tools.bindgen",
        Runner::Local("WASM_TOOL_LIMITS"),
        1,
    ),
    (
        "driver/commands.rs",
        "bundle_wasm_pkg_with",
        "opt_tool",
        Runner::Local("WASM_TOOL_LIMITS"),
        1,
    ),
    (
        "driver/commands.rs",
        "exec_program",
        "program",
        Runner::Replace,
        1,
    ),
    (
        "driver/commands.rs",
        "exec_program",
        "program",
        Runner::Inherited("UserProgram"),
        1,
    ),
    (
        "driver/commands.rs",
        "run_run_with_args",
        "&bin",
        Runner::Replace,
        1,
    ),
    (
        "driver/commands.rs",
        "run_run_with_args",
        "&bin",
        Runner::Inherited("UserProgram"),
        1,
    ),
    (
        "driver/commands_pkg.rs",
        "build_wasm_for_mobile",
        "&exe",
        Runner::Inherited("SelfBuild"),
        1,
    ),
    (
        "driver/commands_pkg.rs",
        "run_installer",
        "\"sh\"",
        Runner::Inherited("InteractiveInstall"),
        1,
    ),
    (
        "driver/commands_pkg.rs",
        "run_test_binary",
        "&bin",
        Runner::Inherited("UserProgram"),
        2,
    ),
    (
        "ffi.rs",
        "inspect_unsandboxed",
        "program",
        Runner::Local("FFI_INSPECT_LIMITS"),
        1,
    ),
    (
        "health.rs",
        "installed_wasm_bindgen_version",
        "bindgen.path()",
        Runner::Local("TOOL_QUERY_LIMITS"),
        1,
    ),
    (
        "health.rs",
        "run_install",
        "program",
        Runner::Inherited("InteractiveInstall"),
        1,
    ),
    (
        "health.rs",
        "run_link_probe",
        "\"rustc\"",
        Runner::LocalFed("LINK_PROBE_LIMITS"),
        1,
    ),
    (
        "host_toolchain.rs",
        "xcode_select_path",
        "xcode_select.as_path()",
        Runner::Local("TOOL_QUERY_LIMITS"),
        1,
    ),
    (
        "remote_ingest.rs",
        "Curl::https",
        "\"curl\"",
        Runner::Transfer,
        1,
    ),
    (
        "remote_ingest.rs",
        "Git::base",
        "\"git\"",
        Runner::Transfer,
        1,
    ),
    ("terminate.rs", "ps_masks", "\"/bin/ps\"", Runner::Probe, 1),
    (
        "toolchain/build_rustc.rs",
        "compiler_command",
        "build.source.program()",
        Runner::Local("RUSTC_QUERY_LIMITS"),
        1,
    ),
    (
        "toolchain.rs",
        "probe_rustc_command",
        "\"rustc\"",
        Runner::Local("RUSTC_QUERY_LIMITS"),
        1,
    ),
    (
        "watch.rs",
        "child_command",
        "exe_path",
        Runner::Body("spawn_command"),
        1,
    ),
];

/// Every runner body: the fns that start a child directly, by the sink they call.
const RUNNER_BODIES: &[NameRow] = &[
    ("cargo_step.rs", "spawn_cargo", "spawn", 1),
    ("driver/commands.rs", "exec_program", "exec_naming", 1),
    ("driver/commands.rs", "run_run_with_args", "exec_naming", 1),
    ("remote_ingest.rs", "Running::spawn", "spawn_attached", 1),
    ("remote_ingest.rs", "Running::spawn", "spawn_detached", 1),
    ("remote_ingest.rs", "Running::spawn", "spawn_hardened", 1),
    (
        "remote_ingest.rs",
        "group::spawn_attached",
        "spawn_hardened",
        3,
    ),
    (
        "remote_ingest.rs",
        "group::spawn_detached",
        "spawn_hardened",
        3,
    ),
    ("remote_ingest.rs", "run_inherited", "spawn_hardened", 1),
    ("watch.rs", "spawn_command", "spawn_hardened", 1),
];

/// Every admitted zero-argument call of a child-start method name, keyed by
/// its rendered receiver and name: a non-child receiver (an HTTP response's
/// `status()`) or a runner's own method.
const METHODS: &[NameRow] = &[
    ("net.rs", "Answer::read", "response.status", 1),
    ("net.rs", "resource_body", "response.status", 1),
    ("net.rs", "success_body", "response.status", 1),
    ("watch.rs", "spawn_cargo_build", "build.spawn", 1),
];

/// The rows a judgement holds the scanned sources to.
struct Inventory<'a> {
    sites: &'a [SiteRow],
    bodies: &'a [NameRow],
    methods: &'a [NameRow],
}

/// The crate's own rows.
const INVENTORY: Inventory<'static> = Inventory {
    sites: SITES,
    bodies: RUNNER_BODIES,
    methods: METHODS,
};

/// Fns that start a child directly: a call of one is a runner-body sink.
const SINK_FNS: &[&str] = &[
    "spawn_hardened",
    "spawn_hardened_naming",
    "spawn_hardened_tokio",
    "spawn_detached",
    "spawn_attached",
    "exec_naming",
];

/// Method names that start a child or wait on one.
const SINK_METHODS: &[&str] = &["spawn", "output", "status", "exec", "wait_with_output"];

/// The types a qualified [`SINK_METHODS`] path call starts a child through.
const CHILD_TYPES: &[&str] = &["Command", "CommandExt", "Child", "GroupedChild"];

/// The runner fns a renaming `use` may not rebind, beside [`CHILD_TYPES`] and [`SINK_FNS`].
const RUNNER_FNS: &[&str] = &["run_local", "run_local_fed", "run_inherited", "run_probe"];

/// The two path segments every child site calls.
const COMMAND_NEW: &[&str] = &["Command", "new"];

/// The file whose `LocalCeiling` consts are the only admitted ceilings.
const CEILING_OWNER: &str = "remote_ingest.rs";

/// The type of a named ceiling.
const CEILING_TYPE: &str = "LocalCeiling";

/// The type whose variants name an inherited run's role.
const ROLE_TYPE: &str = "InheritedRole";

/// The type a builder fn returns.
const COMMAND_TYPE: &str = "Command";

/// The runner fns a site proof looks for, with their ceiling argument position.
const RUN_LOCAL: (&str, usize) = ("run_local", 1);
const RUN_LOCAL_FED: (&str, usize) = ("run_local_fed", 2);
const RUN_INHERITED: &str = "run_inherited";
const RUN_PROBE: &str = "run_probe";
const EXEC_NAMING: &str = "exec_naming";

/// The qualifier a token-matched path takes when its self type has no name.
const UNNAMED_QUALIFIER: &str = "<unnamed>";

/// The qualifier a token-matched path takes when a macro metavariable supplies it.
const METAVAR_QUALIFIER: &str = "<metavariable>";

/// The qualifier a generic type parameter, or a `Self` no concrete impl names, reads as.
const GENERIC_QUALIFIER: &str = "<generic>";

/// The receiver a token-matched method call renders with.
const MACRO_RECEIVER: &str = "<macro>";

/// The binding a glob `use` inside a fn stands for: any name.
const GLOB_BINDING: &str = "*";

/// The macro that splices a file the walk does not reach.
const INCLUDE_MACRO: &str = "include";

/// Module nesting the walk descends before refusing to go deeper.
const MAX_DEPTH: usize = 32;

/// Directory nesting the source-file listing descends before refusing.
const MAX_DIR_DEPTH: usize = 16;

/// One `fn` parameter: its binding name, when a plain identifier, whether it
/// is bound `mut`, and whether its type is a `LocalCeiling`.
struct Param {
    name: Option<String>,
    mutable: bool,
    ceiling: bool,
}

/// What a production fn's signature says.
struct FnSig {
    receiver: bool,
    params: Vec<Param>,
    returns_command: bool,
}

/// One production path call: the enclosing fn, the callee path, and each
/// argument's path segments when the argument is a path.
struct Call {
    within: String,
    callee: Vec<String>,
    args: Vec<Option<Vec<String>>>,
}

/// One (enclosing fn, name) fact.
type Named = (String, String);

/// What one parsed file contributes, production facts only, plus the module
/// files it declares, each with the directory its own children resolve in and
/// whether it is reached as production.
///
/// A fn key two production fns share maps to `None`, so no proof reads either.
#[derive(Default)]
struct FileScan {
    fns: BTreeMap<String, Option<FnSig>>,
    calls: Vec<Call>,
    methods: Vec<Named>,
    values: Vec<String>,
    sites: Vec<Named>,
    path_sinks: Vec<Named>,
    method_sinks: Vec<Named>,
    ceilings: Vec<String>,
    /// Every pattern binding, by enclosing fn.
    bindings: Vec<Named>,
    /// Every name a `use` brings into scope, by enclosing item.
    imports: Vec<Named>,
    /// Every identifier of a token-matched macro body, by enclosing item.
    macro_idents: Vec<Named>,
    /// Every const and static, by enclosing item.
    consts: Vec<Named>,
    /// Every renaming `use`, as (imported name, new name).
    renames: Vec<(String, String)>,
    refusals: Vec<String>,
    children: Vec<(PathBuf, PathBuf, bool)>,
}

/// Every scanned file, keyed relative to `src/`.
type Scans = BTreeMap<String, FileScan>;

/// Whether `name` is one of `names`.
fn listed(names: &[&str], name: &str) -> bool {
    names.contains(&name)
}

/// Whether `path` ends with the segments `tail`.
fn ends_with(path: &[String], tail: &[&str]) -> bool {
    path.len() >= tail.len()
        && path
            .iter()
            .rev()
            .zip(tail.iter().rev())
            .all(|(segment, want)| segment == want)
}

/// The last `::` component of a fn key.
fn last_component(key: &str) -> &str {
    key.rsplit("::").next().unwrap_or(key)
}

/// An identifier's name, any `r#` prefix removed.
fn name_of(ident: &Ident) -> String {
    ident.unraw().to_string()
}

/// Whether `qualifier` may name a type a child starts through: a child type,
/// a generic type parameter, or a qualifier the token matcher cannot name.
fn child_qualifier(qualifier: &str) -> bool {
    listed(CHILD_TYPES, qualifier)
        || qualifier == UNNAMED_QUALIFIER
        || qualifier == METAVAR_QUALIFIER
        || qualifier == GENERIC_QUALIFIER
}

/// Whether the call path `path` starts a child directly.
fn is_path_sink(path: &[String]) -> bool {
    let Some((last, before)) = path.split_last() else {
        return false;
    };
    listed(SINK_FNS, last)
        || (listed(SINK_METHODS, last) && before.iter().any(|q| child_qualifier(q)))
}

/// Whether a fn, binding, const, static, struct or variant named `name` could
/// stand for a runner or a sink fn.
fn impersonates(name: &str) -> bool {
    listed(RUNNER_FNS, name) || listed(SINK_FNS, name)
}

/// Whether a renaming `use` of, or to, `name` is refused.
fn rename_refused(name: &str) -> bool {
    listed(CHILD_TYPES, name)
        || listed(RUNNER_FNS, name)
        || listed(SINK_FNS, name)
        || name == CEILING_TYPE
        || name == ROLE_TYPE
        || name == INCLUDE_MACRO
}

/// Whether the `cfg` predicate `meta` holds only under `cfg(test)`.
fn test_only(meta: &Meta) -> bool {
    match meta {
        Meta::Path(path) => path.is_ident("test"),
        Meta::List(list) => {
            let Ok(nested) = list.parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            else {
                return false;
            };
            if list.path.is_ident("all") {
                nested.iter().any(test_only)
            } else if list.path.is_ident("any") {
                !nested.is_empty() && nested.iter().all(test_only)
            } else {
                false
            }
        }
        Meta::NameValue(_) => false,
    }
}

/// Whether `attrs` hold a `cfg` that compiles the item only under `cfg(test)`.
fn is_test_only(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && attr
                .meta
                .require_list()
                .ok()
                .and_then(|list| syn::parse2::<Meta>(list.tokens.clone()).ok())
                .is_some_and(|meta| test_only(&meta))
    })
}

/// Whether `attr` is a `#[path]`, or a `#[cfg_attr]` that may expand to one.
fn names_a_path(attr: &Attribute) -> bool {
    attr.path().is_ident("path")
        || (attr.path().is_ident("cfg_attr")
            && attr
                .meta
                .require_list()
                .is_ok_and(|list| tokens_name_path(list.tokens.clone())))
}

/// Whether `tokens`, nested groups included, hold a `path` identifier.
fn tokens_name_path(tokens: TokenStream) -> bool {
    tokens.into_iter().any(|tree| match tree {
        TokenTree::Ident(ident) => name_of(&ident) == "path",
        TokenTree::Group(group) => tokens_name_path(group.stream()),
        TokenTree::Punct(_) | TokenTree::Literal(_) => false,
    })
}

/// The last identifier of `ty`'s path, if it is a path type, parentheses and
/// invisible groups looked through.
fn type_last(ty: &Type) -> Option<String> {
    match ty {
        Type::Path(path) => path.path.segments.last().map(|seg| name_of(&seg.ident)),
        Type::Paren(inner) => type_last(&inner.elem),
        Type::Group(inner) => type_last(&inner.elem),
        _ => None,
    }
}

/// The name of a qualified path's self type, references and pointers looked
/// through; `None` when it has no path name (`<[T]>`, `<_>`, `<dyn Tr>`).
fn qself_name(ty: &Type) -> Option<String> {
    match ty {
        Type::Reference(inner) => qself_name(&inner.elem),
        Type::Ptr(inner) => qself_name(&inner.elem),
        Type::Paren(inner) => qself_name(&inner.elem),
        Type::Group(inner) => qself_name(&inner.elem),
        _ => type_last(ty),
    }
}

/// The segments of an expression path, a qualified self type `<T>::f` or
/// `<T as Tr>::f` inserted before the last segment; `None` when the self type
/// has no name.
fn expr_path(path: &ExprPath) -> Option<Vec<String>> {
    let mut found = segments(&path.path);
    if let Some(qself) = &path.qself {
        let at = found.len().saturating_sub(1);
        found.insert(at, qself_name(&qself.ty)?);
    }
    Some(found)
}

/// The impl name an `impl` block's fns are keyed under.
fn impl_name(item: &ItemImpl) -> String {
    let self_name = type_last(&item.self_ty).unwrap_or_else(|| "<type>".to_owned());
    let Some((path, _)) = &item.trait_ else {
        return self_name;
    };
    let trait_name = path
        .segments
        .last()
        .map_or_else(String::new, |seg| name_of(&seg.ident));
    format!("<{self_name} as {trait_name}>")
}

/// The segments of `path`.
fn segments(path: &syn::Path) -> Vec<String> {
    path.segments
        .iter()
        .map(|seg| name_of(&seg.ident))
        .collect()
}

/// The binding name of a plain identifier pattern.
fn pat_ident(pat: &Pat) -> Option<String> {
    match pat {
        Pat::Ident(binding) => Some(name_of(&binding.ident)),
        _ => None,
    }
}

/// What `sig` says about receiver, parameters and return type.
fn fn_sig(sig: &Signature) -> FnSig {
    let mut receiver = false;
    let mut params = Vec::new();
    for input in &sig.inputs {
        match input {
            FnArg::Receiver(_) => receiver = true,
            FnArg::Typed(typed) => params.push(Param {
                name: pat_ident(&typed.pat),
                mutable: matches!(&*typed.pat, Pat::Ident(binding) if binding.mutability.is_some()),
                ceiling: type_last(&typed.ty).is_some_and(|name| name == CEILING_TYPE),
            }),
        }
    }
    let returns_command = match &sig.output {
        ReturnType::Type(_, ty) => type_last(ty).is_some_and(|name| name == COMMAND_TYPE),
        ReturnType::Default => false,
    };
    FnSig {
        receiver,
        params,
        returns_command,
    }
}

/// A struct field name or tuple index.
fn member(member: &Member) -> String {
    match member {
        Member::Named(ident) => name_of(ident),
        Member::Unnamed(index) => index.index.to_string(),
    }
}

/// The marker a call renders with: empty for no argument, `..` for any.
fn arguments_marker(args: &Punctuated<Expr, Token![,]>) -> &'static str {
    if args.is_empty() { "" } else { ".." }
}

/// The program expression of a site, rendered for its [`SITES`] key.
fn render(expr: &Expr) -> String {
    match expr {
        Expr::Lit(syn::ExprLit {
            lit: Lit::Str(text),
            ..
        }) => format!("\"{}\"", text.value()),
        Expr::Path(path) => expr_path(path).map_or_else(|| "<expr>".to_owned(), |p| p.join("::")),
        Expr::Reference(reference) => {
            let mutability = if reference.mutability.is_some() {
                "mut "
            } else {
                ""
            };
            format!("&{mutability}{}", render(&reference.expr))
        }
        Expr::Field(field) => format!("{}.{}", render(&field.base), member(&field.member)),
        Expr::MethodCall(call) => format!(
            "{}.{}({})",
            render(&call.receiver),
            name_of(&call.method),
            arguments_marker(&call.args)
        ),
        Expr::Call(call) => format!("{}({})", render(&call.func), arguments_marker(&call.args)),
        Expr::Paren(paren) => format!("({})", render(&paren.expr)),
        _ => "<expr>".to_owned(),
    }
}

/// The path segments of an argument, when it is a path.
fn arg_path(arg: &Expr) -> Option<Vec<String>> {
    match arg {
        Expr::Path(path) => expr_path(path),
        _ => None,
    }
}

/// The attributes of an item this scan knows the shape of.
fn item_attrs(item: &Item) -> Option<&[Attribute]> {
    let attrs: &[Attribute] = match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => return None,
    };
    Some(attrs)
}

/// Whether `tree` is the punctuation `ch`.
fn is_punct(tree: &TokenTree, ch: char) -> bool {
    matches!(tree, TokenTree::Punct(punct) if punct.as_char() == ch)
}

/// The qualifier before a `::` that ends `before`, if any: the identifier
/// before it, the [`angle_qualifier`] of a `<..>` before it, or
/// [`METAVAR_QUALIFIER`] for a `$name`.
fn qualifier_of(before: &[TokenTree]) -> Option<String> {
    let [rest @ .., first, second] = before else {
        return None;
    };
    if !is_punct(first, ':') || !is_punct(second, ':') {
        return None;
    }
    match rest {
        [.., dollar, TokenTree::Ident(_)] if is_punct(dollar, '$') => {
            Some(METAVAR_QUALIFIER.to_owned())
        }
        [.., TokenTree::Ident(qualifier)] => Some(name_of(qualifier)),
        [.., close] if is_punct(close, '>') => Some(angle_qualifier(rest)),
        _ => None,
    }
}

/// The qualifier the `<..>` ending `rest` names: a [`CHILD_TYPES`] name
/// anywhere inside it, else its first identifier, else [`UNNAMED_QUALIFIER`].
fn angle_qualifier(rest: &[TokenTree]) -> String {
    let mut depth = 0_usize;
    let mut inside = Vec::new();
    for tree in rest.iter().rev() {
        if is_punct(tree, '>') {
            depth = depth.saturating_add(1);
        } else if is_punct(tree, '<') {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                break;
            }
        } else if let TokenTree::Ident(ident) = tree {
            inside.push(name_of(ident));
        }
    }
    inside
        .iter()
        .find(|name| listed(CHILD_TYPES, name.as_str()))
        .or_else(|| inside.last())
        .cloned()
        .unwrap_or_else(|| UNNAMED_QUALIFIER.to_owned())
}

/// Whether `before` ends in a `.`.
fn follows_dot(before: &[TokenTree]) -> bool {
    before.last().is_some_and(|dot| is_punct(dot, '.'))
}

/// Whether `next` opens a turbofish `::<..>`.
fn opens_turbofish(next: Option<&TokenTree>) -> bool {
    next.is_some_and(|colon| is_punct(colon, ':'))
}

/// Whether `next` is an empty `( )` group.
fn empty_parens(next: Option<&TokenTree>) -> bool {
    matches!(next, Some(TokenTree::Group(group))
        if group.delimiter() == Delimiter::Parenthesis && group.stream().is_empty())
}

/// The syntax visitor for one file.
struct Scanner<'a> {
    /// The directory `mod x;` declarations at the current nesting resolve in.
    dir: PathBuf,
    /// The enclosing item path.
    context: Vec<String>,
    /// How many type aliases enclose the current node.
    in_alias: usize,
    /// The generic type parameters in scope.
    generics: Vec<String>,
    /// What `Self` names in each enclosing impl or trait, innermost last.
    self_types: Vec<String>,
    /// Whether the current node is production code.
    production: bool,
    /// The file's display name, for refusals.
    file: &'a str,
    out: FileScan,
}

impl Scanner<'_> {
    fn key(&self) -> String {
        self.context.join("::")
    }

    fn refuse(&mut self, what: &str) {
        let key = self.key();
        self.out
            .refusals
            .push(format!("{}: {what} in `{key}`", self.file));
    }

    fn within(&mut self, name: String, walk: impl FnOnce(&mut Self)) {
        self.context.push(name);
        walk(self);
        self.context.pop();
    }

    fn gated(&mut self, test_code: bool, walk: impl FnOnce(&mut Self)) {
        let outer = self.production;
        self.production = outer && !test_code;
        walk(self);
        self.production = outer;
    }

    /// Walk with the type parameters of `generics` in scope and, when given,
    /// `self_type` as what `Self` names.
    fn generic(
        &mut self,
        generics: &Generics,
        self_type: Option<String>,
        walk: impl FnOnce(&mut Self),
    ) {
        let outer = self.generics.len();
        self.generics
            .extend(generics.type_params().map(|param| name_of(&param.ident)));
        let pushed = self_type.is_some();
        self.self_types.extend(self_type);
        walk(self);
        self.generics.truncate(outer);
        if pushed {
            self.self_types.pop();
        }
    }

    /// The qualifier `segment` reads as: `Self` as the enclosing impl's self
    /// type, a generic type parameter in scope as [`GENERIC_QUALIFIER`].
    fn resolved(&self, segment: &str) -> String {
        if segment == "Self" {
            return self
                .self_types
                .last()
                .cloned()
                .unwrap_or_else(|| GENERIC_QUALIFIER.to_owned());
        }
        if self.generics.iter().any(|name| name == segment) {
            return GENERIC_QUALIFIER.to_owned();
        }
        segment.to_owned()
    }

    /// `path` with each qualifier read as [`Scanner::resolved`] says, its last
    /// segment kept.
    fn sink_view(&self, path: &[String]) -> Vec<String> {
        let Some((last, before)) = path.split_last() else {
            return Vec::new();
        };
        before
            .iter()
            .map(|segment| self.resolved(segment))
            .chain(std::iter::once(last.clone()))
            .collect()
    }

    /// Refuse `ident` in production code when it is named as a runner or a sink fn.
    fn refuse_impersonation(&mut self, ident: &Ident, what: &str) {
        if self.production && impersonates(&name_of(ident)) {
            self.refuse(&format!("{what} named as a runner or sink fn"));
        }
    }

    fn aliasing(&mut self, walk: impl FnOnce(&mut Self)) {
        self.in_alias = self.in_alias.saturating_add(1);
        walk(self);
        self.in_alias = self.in_alias.saturating_sub(1);
    }

    fn function(&mut self, sig: &Signature, walk: impl FnOnce(&mut Self)) {
        let name = name_of(&sig.ident);
        let impersonating = impersonates(&name);
        self.within(name, |s| {
            if s.production {
                if impersonating && s.file != CEILING_OWNER {
                    s.refuse(&format!(
                        "a fn named as a runner or sink fn outside `{CEILING_OWNER}`"
                    ));
                }
                match s.out.fns.entry(s.key()) {
                    Entry::Vacant(slot) => {
                        slot.insert(Some(fn_sig(sig)));
                    }
                    Entry::Occupied(mut slot) => {
                        slot.insert(None);
                    }
                }
            }
            s.generic(&sig.generics, None, walk);
        });
    }

    /// Record one const or static named `ident` of type `ty`.
    fn constant(&mut self, ident: &Ident, ty: &Type) {
        if !self.production {
            return;
        }
        self.refuse_impersonation(ident, "a const or static");
        let name = name_of(ident);
        if type_last(ty).is_some_and(|last| last == CEILING_TYPE) {
            if self.file == CEILING_OWNER && self.context.is_empty() {
                self.out.ceilings.push(name.clone());
            } else {
                self.refuse(&format!(
                    "a `{CEILING_TYPE}` `{name}` outside the top level of `{CEILING_OWNER}`"
                ));
            }
        }
        let key = self.key();
        self.out.consts.push((key, name));
    }

    /// Record one name a `use` brings into scope.
    fn import(&mut self, name: String) {
        if self.production {
            let key = self.key();
            self.out.imports.push((key, name));
        }
    }

    fn path_sink(&mut self, name: String) {
        let key = self.key();
        self.out.path_sinks.push((key, name));
    }

    fn method_sink(&mut self, name: String) {
        let key = self.key();
        self.out.method_sinks.push((key, name));
    }

    fn site(&mut self, program: String) {
        let key = self.key();
        self.out.sites.push((key, program));
    }

    /// The segments of `path`, refusing a qualified path whose self type has no name.
    fn path_of(&mut self, path: &ExprPath) -> Option<Vec<String>> {
        let found = expr_path(path);
        if found.is_none() && self.production {
            self.refuse("a qualified path whose self type this scan cannot name");
        }
        found
    }

    fn path_call(&mut self, callee: Vec<String>, args: &Punctuated<Expr, Token![,]>) {
        if !self.production {
            return;
        }
        let view = self.sink_view(&callee);
        if ends_with(&view, COMMAND_NEW) {
            let program = args.first().map_or_else(|| "<none>".to_owned(), render);
            self.site(program);
        }
        if is_path_sink(&view)
            && let Some(last) = callee.last()
        {
            self.path_sink(last.clone());
        }
        let call = Call {
            within: self.key(),
            callee,
            args: args.iter().map(arg_path).collect(),
        };
        self.out.calls.push(call);
    }

    fn value_path(&mut self, path: &[String]) {
        if !self.production {
            return;
        }
        let view = self.sink_view(path);
        if ends_with(&view, COMMAND_NEW) {
            self.refuse("a `Command::new` not called in place");
        }
        let Some(last) = path.last() else {
            return;
        };
        if is_path_sink(&view) {
            self.path_sink(last.clone());
        }
        self.out.values.push(last.clone());
    }

    fn method_call(&mut self, call: &ExprMethodCall) {
        if !self.production {
            return;
        }
        let name = name_of(&call.method);
        let key = self.key();
        self.out.methods.push((key, name.clone()));
        if call.args.is_empty() && listed(SINK_METHODS, &name) {
            self.method_sink(format!("{}.{name}", render(&call.receiver)));
        }
    }

    /// Match the child-start shapes in a token stream no expression parse reads.
    fn scan_tokens(&mut self, tokens: TokenStream) {
        if !self.production {
            return;
        }
        let trees: Vec<TokenTree> = tokens.into_iter().collect();
        for (at, tree) in trees.iter().enumerate() {
            match tree {
                TokenTree::Group(group) => self.scan_tokens(group.stream()),
                TokenTree::Ident(ident) => {
                    let before = trees.get(..at).unwrap_or_default();
                    let next = trees.get(at.saturating_add(1));
                    self.scan_token(ident, before, next);
                }
                TokenTree::Punct(_) | TokenTree::Literal(_) => {}
            }
        }
    }

    fn scan_token(&mut self, ident: &Ident, before: &[TokenTree], next: Option<&TokenTree>) {
        let name = name_of(ident);
        let key = self.key();
        self.out.macro_idents.push((key, name.clone()));
        self.out.values.push(name.clone());
        if name == INCLUDE_MACRO {
            self.refuse("an `include` identifier");
            return;
        }
        if let [rest @ .., dollar] = before
            && is_punct(dollar, '$')
        {
            if next.is_some_and(|tree| is_punct(tree, '!')) {
                self.refuse("a macro name a macro metavariable supplies");
            }
            let child_path =
                qualifier_of(rest).is_some_and(|q| child_qualifier(&self.resolved(&q)));
            if follows_dot(rest) || child_path {
                self.refuse("a method or child-type path segment a macro metavariable supplies");
            }
            return;
        }
        let qualifier = qualifier_of(before).map(|q| self.resolved(&q));
        let qualified_by_child = qualifier.as_deref().is_some_and(child_qualifier);
        let generic = qualifier.as_deref() == Some(GENERIC_QUALIFIER);
        let called = empty_parens(next) || opens_turbofish(next);
        if listed(SINK_FNS, &name) || (listed(SINK_METHODS, &name) && qualified_by_child) {
            self.path_sink(name);
        } else if listed(SINK_METHODS, &name) && follows_dot(before) && called {
            self.method_sink(format!("{MACRO_RECEIVER}.{name}"));
        } else if name == "new" && qualified_by_child && !generic {
            self.site(MACRO_RECEIVER.to_owned());
        }
    }

    fn mod_file(&mut self, name: &str, child_dir: PathBuf) {
        let flat = self.dir.join(format!("{name}.rs"));
        let nested = child_dir.join("mod.rs");
        let production = self.production;
        match (flat.is_file(), nested.is_file()) {
            (true, false) => self.out.children.push((flat, child_dir, production)),
            (false, true) => self.out.children.push((nested, child_dir, production)),
            (true, true) | (false, false) => {
                self.refuse(&format!("module `{name}` without exactly one file"));
            }
        }
    }
}

impl<'ast> Visit<'ast> for Scanner<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        let Some(attrs) = item_attrs(item) else {
            if let Item::Verbatim(tokens) = item {
                self.scan_tokens(tokens.clone());
            } else {
                self.refuse("an item shape this scan does not know");
            }
            return;
        };
        self.gated(is_test_only(attrs), |s| match item {
            Item::Fn(f) => s.function(&f.sig, |s| visit::visit_item_fn(s, f)),
            Item::Trait(t) => s.within(name_of(&t.ident), |s| {
                s.generic(&t.generics, Some(GENERIC_QUALIFIER.to_owned()), |s| {
                    visit::visit_item_trait(s, t);
                });
            }),
            Item::Const(c) => {
                s.constant(&c.ident, &c.ty);
                visit::visit_item_const(s, c);
            }
            Item::Static(st) => {
                s.constant(&st.ident, &st.ty);
                visit::visit_item_static(s, st);
            }
            _ => visit::visit_item(s, item),
        });
    }

    fn visit_item_impl(&mut self, item: &'ast ItemImpl) {
        let self_type = qself_name(&item.self_ty)
            .filter(|name| {
                !self.generics.contains(name)
                    && !item
                        .generics
                        .type_params()
                        .any(|param| name_of(&param.ident) == *name)
            })
            .unwrap_or_else(|| GENERIC_QUALIFIER.to_owned());
        self.within(impl_name(item), |s| {
            s.generic(&item.generics, Some(self_type), |s| {
                visit::visit_item_impl(s, item);
            });
        });
    }

    fn visit_item_struct(&mut self, item: &'ast ItemStruct) {
        self.refuse_impersonation(&item.ident, "a struct");
        visit::visit_item_struct(self, item);
    }

    fn visit_variant(&mut self, variant: &'ast Variant) {
        self.refuse_impersonation(&variant.ident, "a variant");
        visit::visit_variant(self, variant);
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        match item {
            ImplItem::Fn(f) => self.gated(is_test_only(&f.attrs), |s| {
                s.function(&f.sig, |s| visit::visit_impl_item_fn(s, f));
            }),
            ImplItem::Const(c) => self.gated(is_test_only(&c.attrs), |s| {
                s.constant(&c.ident, &c.ty);
                visit::visit_impl_item_const(s, c);
            }),
            ImplItem::Type(t) => {
                self.gated(is_test_only(&t.attrs), |s| s.visit_impl_item_type(t));
            }
            ImplItem::Macro(m) => self.gated(is_test_only(&m.attrs), |s| {
                visit::visit_impl_item_macro(s, m);
            }),
            ImplItem::Verbatim(tokens) => self.scan_tokens(tokens.clone()),
            _ => self.refuse("an impl item shape this scan does not know"),
        }
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        match item {
            TraitItem::Fn(f) => self.gated(is_test_only(&f.attrs), |s| {
                s.function(&f.sig, |s| visit::visit_trait_item_fn(s, f));
            }),
            TraitItem::Const(c) => self.gated(is_test_only(&c.attrs), |s| {
                s.constant(&c.ident, &c.ty);
                visit::visit_trait_item_const(s, c);
            }),
            TraitItem::Type(t) => {
                self.gated(is_test_only(&t.attrs), |s| s.visit_trait_item_type(t));
            }
            TraitItem::Macro(m) => self.gated(is_test_only(&m.attrs), |s| {
                visit::visit_trait_item_macro(s, m);
            }),
            TraitItem::Verbatim(tokens) => self.scan_tokens(tokens.clone()),
            _ => self.refuse("a trait item shape this scan does not know"),
        }
    }

    fn visit_item_type(&mut self, item: &'ast ItemType) {
        self.aliasing(|s| visit::visit_item_type(s, item));
    }

    fn visit_impl_item_type(&mut self, item: &'ast ImplItemType) {
        self.aliasing(|s| visit::visit_impl_item_type(s, item));
    }

    fn visit_trait_item_type(&mut self, item: &'ast TraitItemType) {
        self.aliasing(|s| visit::visit_trait_item_type(s, item));
    }

    fn visit_ident(&mut self, ident: &'ast Ident) {
        let name = name_of(ident);
        if self.production && self.in_alias > 0 && listed(CHILD_TYPES, &name) {
            self.refuse(&format!("a type alias naming `{name}`"));
        }
        if self.production && name == INCLUDE_MACRO {
            self.refuse("an `include` identifier");
        }
    }

    fn visit_pat_ident(&mut self, pat: &'ast PatIdent) {
        self.refuse_impersonation(&pat.ident, "a binding");
        if self.production {
            let key = self.key();
            self.out.bindings.push((key, name_of(&pat.ident)));
        }
        visit::visit_pat_ident(self, pat);
    }

    fn visit_item_mod(&mut self, item: &'ast ItemMod) {
        if item.attrs.iter().any(names_a_path) {
            if self.production {
                self.refuse("a `#[path]` module");
            }
            return;
        }
        let name = name_of(&item.ident);
        let child_dir = self.dir.join(&name);
        if item.content.is_some() {
            let outer = std::mem::replace(&mut self.dir, child_dir);
            self.within(name, |s| visit::visit_item_mod(s, item));
            self.dir = outer;
        } else {
            self.mod_file(&name, child_dir);
        }
    }

    fn visit_use_tree(&mut self, tree: &'ast UseTree) {
        match tree {
            UseTree::Rename(rename) => {
                let from = name_of(&rename.ident);
                let to = name_of(&rename.rename);
                if self.production && to != "_" {
                    if rename_refused(&from) {
                        self.refuse(&format!("a renaming `use` of `{from}`"));
                    }
                    if rename_refused(&to) {
                        self.refuse(&format!("a renaming `use` to `{to}`"));
                    }
                    self.out.renames.push((from, to.clone()));
                    self.import(to);
                }
            }
            UseTree::Name(used) => {
                let name = name_of(&used.ident);
                if self.production && name == INCLUDE_MACRO {
                    self.refuse("an `include` identifier");
                }
                self.import(name);
            }
            UseTree::Glob(_) => self.import(GLOB_BINDING.to_owned()),
            UseTree::Path(_) | UseTree::Group(_) => visit::visit_use_tree(self, tree),
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if let Expr::Call(call) = expr
            && let Expr::Path(callee) = &*call.func
        {
            if let Some(path) = self.path_of(callee) {
                self.path_call(path, &call.args);
            }
            for arg in &call.args {
                self.visit_expr(arg);
            }
            return;
        }
        match expr {
            Expr::Path(path) => {
                if let Some(path) = self.path_of(path) {
                    self.value_path(&path);
                }
            }
            Expr::MethodCall(call) => self.method_call(call),
            _ => {}
        }
        visit::visit_expr(self, expr);
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        if mac
            .path
            .segments
            .last()
            .is_some_and(|segment| name_of(&segment.ident) == INCLUDE_MACRO)
        {
            self.refuse("an `include!`");
            return;
        }
        let parsed = mac.parse_body_with(Punctuated::<Expr, Token![,]>::parse_terminated);
        let Ok(exprs) = parsed else {
            self.scan_tokens(mac.tokens.clone());
            return;
        };
        for expr in &exprs {
            self.visit_expr(expr);
        }
    }
}

/// Scan one parsed file named `file`, reached as production or not, whose
/// `mod x;` declarations resolve in `dir`.
fn scan_file(file: &str, dir: PathBuf, production: bool, syntax: &syn::File) -> FileScan {
    let mut scanner = Scanner {
        dir,
        context: Vec::new(),
        in_alias: 0,
        generics: Vec::new(),
        self_types: Vec::new(),
        production: production && !is_test_only(&syntax.attrs),
        file,
        out: FileScan::default(),
    };
    scanner.visit_file(syntax);
    scanner.out
}

/// The `ipe` crate's `src/` directory.
fn src_root() -> PathBuf {
    e2e_support::manifest_dir!().join("src")
}

/// `file` relative to `root`, with `/` separators.
fn relative(root: &Path, file: &Path) -> Result<String, std::path::StripPrefixError> {
    Ok(file
        .strip_prefix(root)?
        .to_string_lossy()
        .replace('\\', "/"))
}

/// Every crate root under `root`, each with the directory its modules resolve in.
fn crate_roots(root: &Path) -> std::io::Result<Vec<(PathBuf, PathBuf)>> {
    let mut roots = vec![
        (root.join("lib.rs"), root.to_path_buf()),
        (root.join("main.rs"), root.to_path_buf()),
    ];
    let bin = root.join("bin");
    for entry in std::fs::read_dir(&bin)? {
        let path = entry?.path();
        if path.extension().is_some_and(|ext| ext == "rs") {
            roots.push((path, bin.clone()));
        }
    }
    Ok(roots)
}

/// Every `.rs` file under `dir`, recursively.
fn rust_files(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) -> std::io::Result<()> {
    files_under(
        dir,
        depth,
        &|path| path.extension().is_some_and(|ext| ext == "rs"),
        out,
    )
}

/// Every file under `dir` that `keep` admits, recursively.
fn files_under(
    dir: &Path,
    depth: usize,
    keep: &dyn Fn(&Path) -> bool,
    out: &mut Vec<PathBuf>,
) -> std::io::Result<()> {
    if depth > MAX_DIR_DEPTH {
        return Err(std::io::Error::other(format!(
            "source tree deeper than {MAX_DIR_DEPTH}: {}",
            dir.display()
        )));
    }
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            files_under(&path, depth.saturating_add(1), keep, out)?;
        } else if keep(&path) {
            out.push(path);
        }
    }
    Ok(())
}

/// What the module-tree walk found.
struct Walked {
    /// Every reached file's scan, keyed relative to `src/`.
    scans: Scans,
    /// Every reached file, with whether it was reached as production.
    reached: BTreeMap<String, bool>,
    /// The walk's own refusals.
    refusals: Vec<String>,
}

/// One queued module file: the file, the directory its modules resolve in,
/// its nesting, and whether it is reached as production.
type Queued = (PathBuf, PathBuf, usize, bool);

/// Scan every file reached from `roots`, keyed relative to `root`.
fn walk(root: &Path, roots: Vec<(PathBuf, PathBuf)>) -> Result<Walked, Box<dyn std::error::Error>> {
    let mut scans = Scans::new();
    let mut reached: BTreeMap<String, bool> = BTreeMap::new();
    let mut refusals = Vec::new();
    let mut queue: Vec<Queued> = roots
        .into_iter()
        .map(|(file, dir)| (file, dir, 0, true))
        .collect();
    while let Some((file, dir, depth, production)) = queue.pop() {
        let rel = relative(root, &file)?;
        if reached
            .get(&rel)
            .is_some_and(|seen_as_production| *seen_as_production || !production)
        {
            continue;
        }
        reached.insert(rel.clone(), production);
        if depth > MAX_DEPTH {
            refusals.push(format!("{rel}: module tree deeper than {MAX_DEPTH}"));
            continue;
        }
        let syntax = syn::parse_file(&std::fs::read_to_string(&file)?)?;
        let mut scan = scan_file(&rel, dir, production, &syntax);
        let next = depth.saturating_add(1);
        queue.extend(std::mem::take(&mut scan.children).into_iter().map(
            |(child, child_dir, child_production)| (child, child_dir, next, child_production),
        ));
        scans.insert(rel, scan);
    }
    Ok(Walked {
        scans,
        reached,
        refusals,
    })
}

/// Every file of `files` the walk did not reach, one line each.
fn unreached(reached: &BTreeMap<String, bool>, files: &[String]) -> Vec<String> {
    files
        .iter()
        .filter(|file| !reached.contains_key(*file))
        .map(|file| format!("{file}: a source file no module declaration reaches"))
        .collect()
}

/// One drift key: file, enclosing fn, program or called name.
type Key = (String, String, String);

/// Add one occurrence of `key` to `counts`.
fn bump(counts: &mut BTreeMap<Key, usize>, key: Key, by: usize) {
    let seen = counts.entry(key).or_default();
    *seen = seen.saturating_add(by);
}

/// Every key whose found count differs from its inventory count, one line each.
fn diff(got: &BTreeMap<Key, usize>, want: &BTreeMap<Key, usize>, what: &str) -> Vec<String> {
    let keys: BTreeSet<&Key> = got.keys().chain(want.keys()).collect();
    keys.into_iter()
        .filter_map(|key| {
            let found = got.get(key).copied().unwrap_or(0);
            let listed = want.get(key).copied().unwrap_or(0);
            (found != listed).then(|| {
                format!(
                    "{}: {what} `{}` in `{}` x{found} (inventory: {listed})",
                    key.0, key.2, key.1
                )
            })
        })
        .collect()
}

/// The (file, fn, name) counts of one kind of fact across `scans`.
fn tallied(scans: &Scans, facts: fn(&FileScan) -> &[Named]) -> BTreeMap<Key, usize> {
    let mut counts = BTreeMap::new();
    for (file, scan) in scans {
        for (within, name) in facts(scan) {
            bump(&mut counts, (file.clone(), within.clone(), name.clone()), 1);
        }
    }
    counts
}

/// The (file, fn, name) counts of name rows.
fn listed_names(rows: &[NameRow]) -> BTreeMap<Key, usize> {
    let mut counts = BTreeMap::new();
    for (file, within, name, count) in rows {
        let key = ((*file).to_owned(), (*within).to_owned(), (*name).to_owned());
        bump(&mut counts, key, *count);
    }
    counts
}

/// The names of the ceilings `remote_ingest.rs` declares.
fn ceiling_names(scans: &Scans) -> BTreeSet<&str> {
    scans.get(CEILING_OWNER).map_or_else(BTreeSet::new, |scan| {
        scan.ceilings.iter().map(String::as_str).collect()
    })
}

/// Every name that could stand for another value than the ceiling it spells,
/// one line each: a binding, a const or static other than the ceiling itself,
/// a renaming `use`, or an identifier of a token-matched macro outside
/// `remote_ingest.rs`.
fn shadowed_ceilings(scans: &Scans) -> Vec<String> {
    let ceilings = ceiling_names(scans);
    let is_ceiling = |name: &String| ceilings.contains(name.as_str());
    let mut found = Vec::new();
    for (file, scan) in scans {
        let owner = file == CEILING_OWNER;
        let named = scan
            .bindings
            .iter()
            .filter(|(_, name)| is_ceiling(name))
            .map(|(within, name)| ("a binding", within, name));
        let declared = scan
            .consts
            .iter()
            .filter(|(within, name)| is_ceiling(name) && !(owner && within.is_empty()))
            .map(|(within, name)| ("a const or static", within, name));
        let spliced = scan
            .macro_idents
            .iter()
            .filter(|(_, name)| !owner && is_ceiling(name))
            .map(|(within, name)| ("a token-matched macro identifier", within, name));
        found.extend(
            named
                .chain(declared)
                .chain(spliced)
                .map(|(what, within, name)| {
                    format!("{file}: {what} named as the ceiling `{name}` in `{within}`")
                }),
        );
        found.extend(
            scan.renames
                .iter()
                .filter(|(from, to)| is_ceiling(from) || is_ceiling(to))
                .map(|(from, to)| {
                    format!("{file}: a renaming `use` of `{from}` as `{to}` touches a ceiling")
                }),
        );
    }
    found
}

/// Every refusal and every drift between `scans` and `inventory`, one line each.
fn judge(scans: &Scans, inventory: &Inventory<'_>) -> Vec<String> {
    let mut found: Vec<String> = scans
        .values()
        .flat_map(|scan| scan.refusals.iter().cloned())
        .collect();
    found.extend(shadowed_ceilings(scans));
    let mut sites = BTreeMap::new();
    for (file, within, program, _, count) in inventory.sites {
        let key = (
            (*file).to_owned(),
            (*within).to_owned(),
            (*program).to_owned(),
        );
        bump(&mut sites, key, *count);
    }
    found.extend(diff(
        &tallied(scans, |scan| scan.sites.as_slice()),
        &sites,
        "child site",
    ));
    found.extend(diff(
        &tallied(scans, |scan| scan.path_sinks.as_slice()),
        &listed_names(inventory.bodies),
        "direct child start",
    ));
    found.extend(diff(
        &tallied(scans, |scan| scan.method_sinks.as_slice()),
        &listed_names(inventory.methods),
        "child-start method name",
    ));
    found
}

/// The scanned crate a site proof reads.
struct World<'a> {
    scans: &'a Scans,
    ceilings: BTreeSet<&'a str>,
    bodies: &'a [NameRow],
}

impl<'a> World<'a> {
    fn new(scans: &'a Scans, bodies: &'a [NameRow]) -> Self {
        Self {
            scans,
            ceilings: ceiling_names(scans),
            bodies,
        }
    }

    /// The signature of the one production fn keyed `fun` in `file`.
    fn sig(&self, file: &str, fun: &str) -> Option<&'a FnSig> {
        self.scans.get(file)?.fns.get(fun)?.as_ref()
    }

    /// How many times `fun` of `file` binds `name`: a pattern, a `use`, a
    /// glob `use`, or a token-matched macro identifier.
    fn binds(&self, file: &str, fun: &str, name: &str) -> usize {
        let Some(scan) = self.scans.get(file) else {
            return 0;
        };
        let count = |facts: &[Named]| {
            facts
                .iter()
                .filter(|(within, bound)| within == fun && (bound == name || bound == GLOB_BINDING))
                .count()
        };
        count(scan.bindings.as_slice())
            .saturating_add(count(scan.imports.as_slice()))
            .saturating_add(count(scan.macro_idents.as_slice()))
    }

    /// The production path calls inside `fun` of `file`.
    fn calls_in(&self, file: &str, fun: &str) -> impl Iterator<Item = &'a Call> {
        self.scans
            .get(file)
            .into_iter()
            .flat_map(|scan| scan.calls.iter())
            .filter(move |call| call.within == fun)
    }

    /// Every production call of the fn keyed `fun`, crate-wide, by its last
    /// component; `None` when it has none, is named other than by a call, or a
    /// renaming `use` imports it.
    fn callers_of(&self, fun: &str) -> Option<Vec<(&'a str, &'a Call)>> {
        let name = last_component(fun);
        let mut callers = Vec::new();
        for (file, scan) in self.scans {
            let named_otherwise = scan.values.iter().any(|value| value == name)
                || scan.methods.iter().any(|(_, method)| method == name)
                || scan.renames.iter().any(|(from, _)| from == name);
            if named_otherwise {
                return None;
            }
            callers.extend(
                scan.calls
                    .iter()
                    .filter(|call| call.callee.last().is_some_and(|last| last == name))
                    .map(|call| (file.as_str(), call)),
            );
        }
        (!callers.is_empty()).then_some(callers)
    }

    /// The fn of `file` a call of `callee` inside `fun` reaches: `Self::g` in
    /// the enclosing inherent impl, or, from a top-level fn binding no `g` and
    /// declaring no inner fn `g`, the top-level fn `g`.
    fn resolve(&self, file: &str, fun: &str, callee: &[String]) -> Option<String> {
        match callee {
            [qualifier, name] if qualifier == "Self" => {
                let (prefix, _) = fun.rsplit_once("::")?;
                (!prefix.contains('<')).then(|| format!("{prefix}::{name}"))
            }
            [name] => {
                let fns = &self.scans.get(file)?.fns;
                let top_level = !fun.contains("::")
                    && self.binds(file, fun, name) == 0
                    && !fns.contains_key(&format!("{fun}::{name}"))
                    && fns.contains_key(name);
                top_level.then(|| name.clone())
            }
            _ => None,
        }
    }
}

/// The argument at `at` of `call`, when it is a path.
fn arg_at(call: &Call, at: usize) -> Option<&[String]> {
    call.args.get(at)?.as_deref()
}

/// Whether `call`'s callee path ends in `name`.
fn calls(call: &Call, name: &str) -> bool {
    call.callee.last().is_some_and(|last| last == name)
}

/// Whether `path` is a path whose last segment is `name`.
fn names(path: Option<&[String]>, name: &str) -> bool {
    path.and_then(<[String]>::last)
        .is_some_and(|last| last == name)
}

/// Whether `path` is exactly the one identifier `ident`.
fn is_ident(path: Option<&[String]>, ident: &str) -> bool {
    matches!(path, Some([only]) if only == ident)
}

/// `Ok` when `holds`, else the broken `rule`.
fn rule(holds: bool, rule: &str) -> Result<(), String> {
    if holds { Ok(()) } else { Err(rule.to_owned()) }
}

/// Whether the ceiling parameter `param` of `fun` receives `ceiling` from every
/// production caller, `fun` taking no receiver.
fn every_caller_passes(
    world: &World<'_>,
    file: &str,
    fun: &str,
    param: &str,
    ceiling: &str,
) -> bool {
    let Some(sig) = world.sig(file, fun) else {
        return false;
    };
    let at = sig
        .params
        .iter()
        .position(|p| p.ceiling && !p.mutable && p.name.as_deref() == Some(param));
    let (false, Some(at), 1) = (sig.receiver, at, world.binds(file, fun, param)) else {
        return false;
    };
    world.callers_of(fun).is_some_and(|callers| {
        callers
            .iter()
            .all(|(_, call)| names(arg_at(call, at), ceiling))
    })
}

/// Whether `call` inside `fun` hands `ceiling` to a same-file helper's ceiling
/// parameter that the helper passes straight to `runner`.
fn through_helper(
    world: &World<'_>,
    file: &str,
    fun: &str,
    call: &Call,
    runner: (&str, usize),
    ceiling: &str,
) -> bool {
    let Some(helper) = world.resolve(file, fun, &call.callee) else {
        return false;
    };
    let Some(sig) = world.sig(file, &helper) else {
        return false;
    };
    !sig.receiver
        && sig.params.iter().enumerate().any(|(at, param)| {
            param.ceiling
                && !param.mutable
                && names(arg_at(call, at), ceiling)
                && param.name.as_deref().is_some_and(|name| {
                    world.binds(file, &helper, name) == 1
                        && world.calls_in(file, &helper).any(|inner| {
                            calls(inner, runner.0) && is_ident(arg_at(inner, runner.1), name)
                        })
                })
        })
}

/// Whether `fun` of `file` runs `runner` under the named `ceiling`: passed
/// directly, through a ceiling parameter every caller fills with it, or through
/// one same-file helper.
fn runs_under(
    world: &World<'_>,
    file: &str,
    fun: &str,
    runner: (&str, usize),
    ceiling: &str,
) -> Result<(), String> {
    if !world.ceilings.contains(ceiling) {
        return Err(format!(
            "`{ceiling}` is not a `const` of type `{CEILING_TYPE}` in `{CEILING_OWNER}`"
        ));
    }
    let direct = world
        .calls_in(file, fun)
        .filter(|call| calls(call, runner.0))
        .map(|call| arg_at(call, runner.1))
        .any(|arg| {
            names(arg, ceiling)
                || matches!(arg, Some([param])
                    if every_caller_passes(world, file, fun, param, ceiling))
        });
    let helped = world
        .calls_in(file, fun)
        .any(|call| through_helper(world, file, fun, call, runner, ceiling));
    rule(
        direct || helped,
        &format!(
            "`{fun}` hands `{ceiling}` to `{}` neither directly, nor through a ceiling \
             parameter every caller fills with it, nor through one helper",
            runner.0
        ),
    )
}

/// Whether the evaluated fn `fun` of `file` reaches `runner`.
fn reaches(world: &World<'_>, file: &str, fun: &str, runner: Runner) -> Result<(), String> {
    let any_call = |name: &str| world.calls_in(file, fun).any(|call| calls(call, name));
    match runner {
        Runner::Local(ceiling) => runs_under(world, file, fun, RUN_LOCAL, ceiling),
        Runner::LocalFed(ceiling) => runs_under(world, file, fun, RUN_LOCAL_FED, ceiling),
        Runner::Inherited(role) => rule(
            world.calls_in(file, fun).any(|call| {
                calls(call, RUN_INHERITED)
                    && call
                        .args
                        .iter()
                        .flatten()
                        .any(|arg| ends_with(arg, &[ROLE_TYPE, role]))
            }),
            &format!("`{fun}` calls no `{RUN_INHERITED}` with `{ROLE_TYPE}::{role}`"),
        ),
        Runner::Replace => rule(
            any_call(EXEC_NAMING),
            &format!("`{fun}` calls no `{EXEC_NAMING}`"),
        ),
        Runner::Probe => rule(
            any_call(RUN_PROBE),
            &format!("`{fun}` calls no `{RUN_PROBE}`"),
        ),
        Runner::Body(body) => rule(
            fun == body
                && world
                    .bodies
                    .iter()
                    .any(|(f, within, ..)| *f == file && *within == body),
            &format!("`{fun}` is not the runner body `{body}`"),
        ),
        Runner::Transfer | Runner::Cargo => rule(
            false,
            "a located runner is proved by its site, not by a call",
        ),
    }
}

/// The proof of one [`SITES`] row.
fn proof(world: &World<'_>, row: &SiteRow) -> Result<(), String> {
    let (file, within, _, runner, _) = *row;
    match runner {
        Runner::Cargo => rule(
            file == "cargo_step.rs",
            "a cargo child is built only in `cargo_step.rs`",
        ),
        Runner::Transfer => rule(
            file == CEILING_OWNER && (within.starts_with("Git::") || within.starts_with("Curl::")),
            "a transfer is built only by `Git` or `Curl` in `remote_ingest.rs`",
        ),
        Runner::Local(_)
        | Runner::LocalFed(_)
        | Runner::Inherited(_)
        | Runner::Replace
        | Runner::Probe
        | Runner::Body(_) => {
            let sig = world
                .sig(file, within)
                .ok_or("the site is not inside a production fn")?;
            if !sig.returns_command {
                return reaches(world, file, within, runner);
            }
            let callers = world
                .callers_of(within)
                .ok_or("the builder has no production caller, or is named other than by a call")?;
            callers.iter().try_for_each(|(caller_file, call)| {
                reaches(world, caller_file, &call.within, runner)
            })
        }
    }
}

/// Every row of `inventory` its runner proof does not hold for, one line each.
fn proofs(scans: &Scans, inventory: &Inventory<'_>) -> Vec<String> {
    let world = World::new(scans, inventory.bodies);
    inventory
        .sites
        .iter()
        .filter_map(|row| {
            proof(&world, row).err().map(|why| {
                format!(
                    "{}: `{}` in `{}` as {:?}: {why}",
                    row.0, row.2, row.1, row.3
                )
            })
        })
        .collect()
}

/// Unbounded HTTP client body reads, whitespace removed, refused in every file
/// whether or not it names the client: a body reaches a file through a value,
/// not through an import.
const UNBOUNDED_BODY_READS: &[&str] = &[
    ".read_to_string()",
    ".read_to_vec()",
    ".read_json(",
    ".as_reader()",
    ".with_config()",
    ".into_with_config()",
    "::into_reader",
    "::into_with_config",
    "::as_reader",
    "::read_to_vec",
    "::read_json",
    "Body::with_config",
    "Body::read_to_string",
];

/// The one bounded body read: a response reader handed straight to `read_capped`.
const READER: &str = ".into_reader()";

/// The only call an `into_reader` may appear as the first argument of.
const CAPPED_CALL: &str = "read_capped(";

/// `source` with every whitespace character removed.
fn flatten(source: &str) -> String {
    source.chars().filter(|c| !c.is_whitespace()).collect()
}

/// Whether the `into_reader` ending at `before` is the first argument of `read_capped`.
fn reader_is_capped(before: &str) -> bool {
    let receiver = before.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    receiver.len() < before.len() && receiver.ends_with(CAPPED_CALL)
}

/// Every unbounded HTTP client body read in one flattened source.
fn violations(flat: &str) -> Vec<String> {
    let mut found: Vec<String> = UNBOUNDED_BODY_READS
        .iter()
        .filter(|needle| flat.contains(*needle))
        .map(|needle| (*needle).to_owned())
        .collect();
    found.extend(
        flat.match_indices(READER)
            .filter(|(at, _)| !flat.get(..*at).is_some_and(reader_is_capped))
            .map(|_| READER.to_owned()),
    );
    found
}

/// The HTTP client crate's name, spelled in two pieces so this file never
/// names it: only [`CLIENT_OWNER`] may.
const HTTP_CLIENT: &str = concat!("ur", "eq");

/// The one source, relative to the crate directory, that names [`HTTP_CLIENT`].
const CLIENT_OWNER: &str = "src/net.rs";

/// The one workspace package that depends on [`HTTP_CLIENT`].
const CLIENT_PACKAGE: &str = "ipe";

/// Whether `source` names [`HTTP_CLIENT`] as a whole token, not as a piece of
/// a longer identifier.
fn names_client(source: &str) -> bool {
    let ident_char = |ch: char| ch.is_alphanumeric() || ch == '_';
    source.match_indices(HTTP_CLIENT).any(|(at, _)| {
        let before = source.get(..at).and_then(|head| head.chars().next_back());
        let after = source
            .get(at..)
            .and_then(|tail| tail.strip_prefix(HTTP_CLIENT))
            .and_then(|tail| tail.chars().next());
        !before.is_some_and(ident_char) && !after.is_some_and(ident_char)
    })
}

/// Whether an item with `vis` is visible outside its module.
const fn exported(vis: &syn::Visibility) -> bool {
    !matches!(vis, syn::Visibility::Inherited)
}

/// Whether the identifiers a visit reaches include [`HTTP_CLIENT`].
#[derive(Default)]
struct ClientNamed(bool);

impl<'ast> Visit<'ast> for ClientNamed {
    fn visit_ident(&mut self, ident: &'ast Ident) {
        if name_of(ident) == HTTP_CLIENT {
            self.0 = true;
        }
    }
}

/// Whether `visit` reaches [`HTTP_CLIENT`].
fn reaches_client(visit: impl FnOnce(&mut ClientNamed)) -> bool {
    let mut named = ClientNamed::default();
    visit(&mut named);
    named.0
}

/// Whether `path` is exactly `names`, segment by segment, with no generic
/// arguments, a leading `::` or not.
fn plain_path(path: &syn::Path, names: &[&str]) -> bool {
    path.segments.len() == names.len()
        && path
            .segments
            .iter()
            .zip(names)
            .all(|(segment, name)| segment.arguments.is_none() && name_of(&segment.ident) == *name)
}

/// Whether `ty` is the plain path `names`.
fn is_plain_type(ty: &Type, names: &[&str]) -> bool {
    matches!(ty, Type::Path(p) if p.qself.is_none() && plain_path(&p.path, names))
}

/// Whether `ty` is the client's error type.
fn is_client_error(ty: &Type) -> bool {
    is_plain_type(ty, &[HTTP_CLIENT, "Error"])
}

/// Whether `path` is `From<CLIENT::Error>`.
fn is_from_client_error(path: &syn::Path) -> bool {
    path.segments.len() == 1
        && path.segments.first().is_some_and(|segment| {
            name_of(&segment.ident) == "From" && match &segment.arguments {
                syn::PathArguments::AngleBracketed(args) => args.args.len() == 1
                    && args.args.first().is_some_and(
                        |arg| matches!(arg, syn::GenericArgument::Type(ty) if is_client_error(ty)),
                    ),
                syn::PathArguments::None | syn::PathArguments::Parenthesized(_) => false,
            }
        })
}

/// Whether `sig` is `fn from(_: CLIENT::Error) -> Self`.
fn is_conversion_fn(sig: &Signature) -> bool {
    name_of(&sig.ident) == "from"
        && sig.generics.params.is_empty()
        && sig.generics.where_clause.is_none()
        && sig.variadic.is_none()
        && sig.inputs.len() == 1
        && sig
            .inputs
            .first()
            .is_some_and(|input| matches!(input, FnArg::Typed(arg) if is_client_error(&arg.ty)))
        && matches!(&sig.output, ReturnType::Type(_, ty) if is_plain_type(ty, &["Self"]))
}

/// Whether `i` is `impl From<CLIENT::Error> for Error`, the conversion of a
/// client failure into `net`'s typed error: the one trait impl whose surface
/// may name the client, as it only takes a client value in, by value.
fn is_error_conversion(i: &ItemImpl) -> bool {
    i.trait_
        .as_ref()
        .is_some_and(|(path, _)| is_from_client_error(path))
        && i.unsafety.is_none()
        && i.modifiers.defaultness.is_none()
        && i.modifiers.polarity.is_none()
        && i.generics.params.is_empty()
        && i.generics.where_clause.is_none()
        && is_plain_type(&i.self_ty, &["Error"])
        && i.items.len() == 1
        && i.items
            .first()
            .is_some_and(|item| matches!(item, ImplItem::Fn(f) if is_conversion_fn(&f.sig)))
}

/// Whether an impl block's surface carries a client type: its generics, its
/// self type, its trait path, and each item by [`impl_item_exports_client`].
/// A trait impl is reachable wherever its trait and self type are, so it is
/// read whole, save the one [`is_error_conversion`] shape.
fn impl_exports_client(i: &ItemImpl) -> bool {
    if is_error_conversion(i) {
        return false;
    }
    let trait_impl = i.trait_.is_some();
    reaches_client(|n| {
        n.visit_generics(&i.generics);
        n.visit_type(&i.self_ty);
        if let Some((path, _)) = &i.trait_ {
            n.visit_path(path);
        }
    }) || i
        .items
        .iter()
        .any(|member| impl_item_exports_client(member, trait_impl))
}

/// Whether one item of an impl block carries a client type: the whole
/// signature of every fn of a trait impl — a callback input hands a client
/// value out as surely as a return type does — and of an exported fn of an
/// inherent impl, and any associated type or const.
fn impl_item_exports_client(item: &ImplItem, trait_impl: bool) -> bool {
    match item {
        ImplItem::Fn(f) => {
            (trait_impl || exported(&f.vis)) && reaches_client(|n| n.visit_signature(&f.sig))
        }
        ImplItem::Const(c) => reaches_client(|n| {
            n.visit_generics(&c.generics);
            n.visit_type(&c.ty);
        }),
        ImplItem::Type(t) => reaches_client(|n| {
            n.visit_generics(&t.generics);
            n.visit_type(&t.ty);
        }),
        ImplItem::Macro(m) => names_client(&m.mac.tokens.to_string()),
        ImplItem::Verbatim(tokens) => names_client(&tokens.to_string()),
        // `ImplItem` is non-exhaustive: an item kind this scan cannot read is
        // refused, never admitted unread.
        _ => true,
    }
}

/// Whether `item`'s surface outside its module carries a client type. A
/// module is judged item by item, by [`leaked_client`].
fn exports_client(item: &Item) -> bool {
    match item {
        Item::Const(c) => exported(&c.vis) && reaches_client(|n| n.visit_type(&c.ty)),
        Item::Enum(e) => exported(&e.vis) && reaches_client(|n| n.visit_item_enum(e)),
        Item::ExternCrate(e) => {
            exported(&e.vis) && reaches_client(|n| n.visit_item_extern_crate(e))
        }
        Item::Fn(f) => exported(&f.vis) && reaches_client(|n| n.visit_signature(&f.sig)),
        Item::ForeignMod(f) => reaches_client(|n| n.visit_item_foreign_mod(f)),
        Item::Impl(i) => impl_exports_client(i),
        Item::Macro(m) => names_client(&m.mac.tokens.to_string()),
        Item::Mod(_) => false,
        Item::Static(st) => exported(&st.vis) && reaches_client(|n| n.visit_type(&st.ty)),
        Item::Struct(st) => {
            exported(&st.vis)
                && reaches_client(|n| {
                    n.visit_generics(&st.generics);
                    st.fields
                        .iter()
                        .filter(|field| exported(&field.vis))
                        .for_each(|field| n.visit_type(&field.ty));
                })
        }
        Item::Trait(t) => exported(&t.vis) && reaches_client(|n| n.visit_item_trait(t)),
        Item::TraitAlias(t) => exported(&t.vis) && reaches_client(|n| n.visit_item_trait_alias(t)),
        Item::Type(t) => exported(&t.vis) && reaches_client(|n| n.visit_item_type(t)),
        Item::Union(u) => exported(&u.vis) && reaches_client(|n| n.visit_item_union(u)),
        Item::Use(u) => exported(&u.vis) && reaches_client(|n| n.visit_item_use(u)),
        Item::Verbatim(tokens) => names_client(&tokens.to_string()),
        // `Item` is non-exhaustive: an item kind this scan cannot read is
        // refused, never admitted unread.
        _ => true,
    }
}

/// Every item of `items`, nested modules included, whose surface outside its
/// module carries a client type, by its position in its module.
fn leaked_client(items: &[Item], module: &str, out: &mut Vec<String>) {
    for (at, item) in items.iter().enumerate() {
        if let Item::Mod(inner) = item
            && let Some((_, nested)) = &inner.content
        {
            leaked_client(nested, &format!("{module}::{}", name_of(&inner.ident)), out);
        } else if exports_client(item) {
            out.push(format!("item {at} of `{module}`"));
        }
    }
}

/// Every line of a crate manifest naming [`HTTP_CLIENT`] other than its plain
/// dependency entry: a `package =` key would let another name stand for it.
fn manifest_renames(manifest: &str) -> Vec<String> {
    manifest
        .lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#') && names_client(line))
        .filter(|line| {
            line.contains("package")
                || !line
                    .strip_prefix(HTTP_CLIENT)
                    .is_some_and(|rest| rest.trim_start().starts_with('='))
        })
        .map(str::to_owned)
        .collect()
}

/// Whether one `dependencies` line of a lockfile names the package `name`,
/// with or without a version.
fn lock_dependency_is(line: &str, name: &str) -> bool {
    line.trim()
        .trim_end_matches(',')
        .strip_prefix('"')
        .and_then(|dep| dep.strip_suffix('"'))
        .is_some_and(|dep| dep.split(' ').next() == Some(name))
}

/// The workspace packages of a lockfile — those with no `source` — that
/// depend on the package `name`. The lockfile records the real crate name, so
/// a renaming dependency key cannot hide one.
fn workspace_dependents(lock: &str, name: &str) -> Vec<String> {
    lock.split("[[package]]")
        .filter(|block| !block.lines().any(|line| line.starts_with("source =")))
        .filter(|block| block.lines().any(|line| lock_dependency_is(line, name)))
        .map(|block| {
            block
                .lines()
                .find_map(|line| line.strip_prefix("name = "))
                .map_or_else(
                    || "<unnamed>".to_owned(),
                    |package| package.trim_matches('"').to_owned(),
                )
        })
        .collect()
}

#[test]
fn every_production_child_site_names_its_runner() {
    let root = src_root();
    let roots = crate_roots(&root).expect("crate roots listable");
    let Walked {
        scans,
        reached,
        refusals,
    } = walk(&root, roots).expect("module tree walkable");
    for file in [
        "remote_ingest.rs",
        "cargo_step.rs",
        "browser.rs",
        "watch.rs",
        "driver/commands.rs",
    ] {
        assert!(
            reached.get(file) == Some(&true),
            "the walk must reach src/{file} as production, or it is walking the wrong tree"
        );
    }
    let mut paths = Vec::new();
    rust_files(&root, 0, &mut paths).expect("source tree listable");
    let files: Vec<String> = paths
        .iter()
        .map(|path| relative(&root, path).expect("listed under the root"))
        .collect();
    let mut found = refusals;
    found.extend(unreached(&reached, &files));
    found.extend(judge(&scans, &INVENTORY));
    assert!(
        found.is_empty(),
        "every production child starts inside a runner body, and every `Command::new` \
         names its runner in SITES:\n{}",
        found.join("\n")
    );
}

#[test]
fn each_row_is_proved_by_its_runner_call() {
    let root = src_root();
    let roots = crate_roots(&root).expect("crate roots listable");
    let walked = walk(&root, roots).expect("module tree walkable");
    let failed = proofs(&walked.scans, &INVENTORY);
    assert!(
        failed.is_empty(),
        "each SITES row must be proved by the runner call it names:\n{}",
        failed.join("\n")
    );
}

#[test]
fn no_http_body_read_is_unbounded() {
    let root = src_root();
    let mut paths = Vec::new();
    rust_files(&root, 0, &mut paths).expect("source tree listable");
    let owner = root.join(CEILING_OWNER);
    assert!(
        paths.contains(&owner),
        "the scan must see src/{CEILING_OWNER}, or it is scanning the wrong tree"
    );
    let offenders: Vec<String> = paths
        .iter()
        .filter(|path| **path != owner)
        .flat_map(|path| {
            let source = std::fs::read_to_string(path).expect("source readable");
            violations(&flatten(&source))
                .into_iter()
                .map(move |needle| format!("{}: {needle}", path.display()))
        })
        .collect();
    assert!(
        offenders.is_empty(),
        "an HTTP body is read only through remote_ingest::read_capped:\n{}",
        offenders.join("\n")
    );
}

/// The files, relative to the workspace root, that may name [`HTTP_CLIENT`]:
/// its owner, the manifest that declares it, and the lockfile.
const CLIENT_NAMERS: &[&str] = &[
    "src/ipe-cli/src/net.rs",
    "src/ipe-cli/Cargo.toml",
    "Cargo.lock",
];

/// Generated prose, relative to the workspace root, that may name
/// [`HTTP_CLIENT`] while [`no_rust_opens`] holds of it: release notes are
/// written from commit subjects, and a dependency fix names its crate.
const PROSE_NAMERS: &[&str] = &["CHANGELOG.md"];

/// Whether no Rust item or expression can open `text`: it starts with a `#`
/// followed by a letter, never the `[` or `!` of an attribute, so an
/// `include!` of it cannot compile.
fn no_rust_opens(text: &str) -> bool {
    text.strip_prefix('#')
        .and_then(|rest| rest.trim_start().chars().next())
        .is_some_and(char::is_alphabetic)
}

/// The workspace's proc-macro package: a macro that can assemble
/// [`HTTP_CLIENT`]'s path from strings no token scan reads, so no workspace
/// package may depend on it.
const PROC_MACRO_PACKAGE: &str = "ipe_bindgen";

/// Every file of `files` (relative to `root`), `allowed` aside, that names
/// [`HTTP_CLIENT`]. Every extension counts, since an `include!` or a
/// `#[path]` compiles a file of any name from any directory; a listed file
/// absent from the tree cannot be compiled in, so it is skipped.
fn client_namers(
    root: &Path,
    files: &[String],
    allowed: &[&str],
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut found = Vec::new();
    for rel in files.iter().filter(|rel| !allowed.contains(&rel.as_str())) {
        let bytes = match std::fs::read(root.join(rel)) {
            Ok(bytes) => bytes,
            Err(fault) if fault.kind() == std::io::ErrorKind::NotFound => continue,
            Err(fault) => return Err(fault.into()),
        };
        let text = String::from_utf8_lossy(&bytes);
        let prose = PROSE_NAMERS.contains(&rel.as_str()) && no_rust_opens(&text);
        if names_client(&text) && !prose {
            found.push(format!("{rel}: names the HTTP client"));
        }
    }
    Ok(found)
}

/// The tracked `files` the client scan reads: all but the PROSE set, whose
/// change skips this check and which no build compiles in (the classifier's
/// guard refuses any reader of it).
fn scanned(files: Vec<String>, prose: &ProseSet) -> Vec<String> {
    files.into_iter().filter(|rel| !prose.covers(rel)).collect()
}

/// Every git-tracked file of the checkout at `root`, relative to it.
fn tracked_files(root: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let listed = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["ls-files", "-z"])
        .output()?;
    if !listed.status.success() {
        return Err(format!("git ls-files failed: {}", listed.status).into());
    }
    Ok(String::from_utf8(listed.stdout)?
        .split('\0')
        .filter(|rel| !rel.is_empty())
        .map(str::to_owned)
        .collect())
}

#[test]
fn only_net_names_the_http_client() {
    let crate_dir = e2e_support::manifest_dir!();
    let root = crate_dir
        .ancestors()
        .nth(2)
        .expect("crate sits two levels under the workspace");
    let owner = crate_dir.join(CLIENT_OWNER);
    let prose = ProseSet::read(root).expect("the PROSE inventory parses");
    let files = scanned(
        tracked_files(root).expect("git lists the workspace checkout"),
        &prose,
    );
    for allowed in CLIENT_NAMERS {
        assert!(
            files.iter().any(|rel| rel == allowed),
            "{allowed} must be tracked, or the listing reads the wrong tree"
        );
    }
    let mut found = client_namers(root, &files, CLIENT_NAMERS).expect("tracked files readable");
    let net = std::fs::read_to_string(&owner).expect("net source readable");
    assert!(
        names_client(&net),
        "{CLIENT_OWNER} must name the HTTP client, or the token matcher matches nothing"
    );
    let mut leaked = Vec::new();
    leaked_client(
        &syn::parse_file(&net).expect("net source parses").items,
        "net",
        &mut leaked,
    );
    found.extend(
        leaked
            .into_iter()
            .map(|item| format!("{CLIENT_OWNER}: {item} exports a client type")),
    );
    let manifest =
        std::fs::read_to_string(crate_dir.join("Cargo.toml")).expect("manifest readable");
    assert!(
        names_client(&manifest),
        "Cargo.toml must name the HTTP client, or the rename check matches nothing"
    );
    found.extend(
        manifest_renames(&manifest)
            .into_iter()
            .map(|line| format!("Cargo.toml: `{line}` is not the plain client entry")),
    );
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).expect("lockfile readable");
    let dependents = workspace_dependents(&lock, HTTP_CLIENT);
    assert!(
        dependents.iter().any(|name| name == CLIENT_PACKAGE),
        "Cargo.lock must show `{CLIENT_PACKAGE}` depending on the HTTP client, or the \
         dependents check matches nothing"
    );
    found.extend(
        dependents
            .into_iter()
            .filter(|name| name != CLIENT_PACKAGE)
            .map(|name| format!("Cargo.lock: workspace package `{name}` depends on the client")),
    );
    assert!(
        lock.contains(&format!("name = \"{PROC_MACRO_PACKAGE}\"")),
        "Cargo.lock must hold `{PROC_MACRO_PACKAGE}`, or the proc-macro check matches nothing"
    );
    found.extend(
        workspace_dependents(&lock, PROC_MACRO_PACKAGE)
            .into_iter()
            .map(|name| {
                format!("Cargo.lock: workspace package `{name}` depends on `{PROC_MACRO_PACKAGE}`")
            }),
    );
    assert!(
        found.is_empty(),
        "the HTTP client is named only in {CLIENT_OWNER}, whose policy every call takes:\n{}",
        found.join("\n")
    );
}

/// A fresh tree holding `files` (path relative to the tree, contents).
#[allow(clippy::expect_used)] // a failed scratch-tree setup is the test failure
fn tree(label: &str, files: &[(&str, &str)]) -> PathBuf {
    let root = ipe_test_temp::temp_root().join(format!(
        "ipe_child_runner_scan_{label}_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    for (rel, text) in files {
        let path = root.join(rel);
        let parent = path.parent().expect("a tree file has a parent");
        std::fs::create_dir_all(parent).expect("tree dir is created");
        std::fs::write(&path, text).expect("tree file is written");
    }
    root
}

#[test]
fn a_client_path_in_any_file_a_splice_can_reach_is_refused() {
    let call = format!("macro_rules! f {{ ($u:expr) => {{ ::{HTTP_CLIENT}::get($u).call() }} }}");
    let owner_source = format!("use {HTTP_CLIENT}::Agent;");
    let longer = format!("fn {HTTP_CLIENT}ish() {{}}");
    let changelog = format!("# Changelog\n\n* move to {HTTP_CLIENT} 3\n");
    let root = tree(
        "splices",
        &[
            ("cli/src/net.rs", &owner_source),
            ("cli/src/lib.rs", "mod net;"),
            ("other/src/lib.rs", "include!(\"../payload.txt\");"),
            ("other/payload.txt", &call),
            ("other/src/deep.rs", "#[path = \"../../x/m.rs\"] mod m;"),
            ("x/m.rs", &call),
            ("other/src/longer.rs", &longer),
            ("other/README.md", "no client here"),
            ("CHANGELOG.md", &changelog),
            ("other/CHANGELOG.md", &changelog),
        ],
    );
    let mut paths = Vec::new();
    files_under(&root, 0, &|_| true, &mut paths).expect("tree listable");
    let files: Vec<String> = paths
        .iter()
        .map(|path| relative(&root, path).expect("listed under the root"))
        .collect();
    let mut found = client_namers(&root, &files, &["cli/src/net.rs"]).expect("tree readable");
    found.sort();
    assert_eq!(
        found,
        [
            "other/CHANGELOG.md: names the HTTP client",
            "other/payload.txt: names the HTTP client",
            "x/m.rs: names the HTTP client"
        ],
    );
    let unexempt = client_namers(&root, &files, &[]).expect("tree readable");
    assert!(
        unexempt
            .iter()
            .any(|line| line.starts_with("cli/src/net.rs")),
        "the owner is admitted only by its allowlist row: {unexempt:?}"
    );
    let missing = ["gone.rs".to_owned()];
    assert_eq!(
        client_namers(&root, &missing, &[]).expect("a missing file is skipped"),
        Vec::<String>::new()
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn prose_paths_are_set_aside_from_the_client_scan() {
    let prose = ProseSet::parse("ALL_PROSE = (\"N.md\", \"h/\")\n").expect("fixture parses");
    let files = ["N.md", "h/x.md", "src/a.rs", "hx/y.md", "N.md.rs"].map(str::to_owned);
    assert_eq!(
        scanned(files.to_vec(), &prose),
        ["src/a.rs", "hx/y.md", "N.md.rs"],
        "exactly the PROSE files and trees are set aside"
    );
}

#[test]
fn only_prose_no_rust_can_open_may_name_the_client() {
    for prose in ["# Changelog\n", "#  Release notes", "#\tChangelog"] {
        assert!(no_rust_opens(prose), "{prose:?}");
    }
    for code in [
        "#[path = \"x.rs\"] mod m;",
        "# [allow(dead_code)] fn f() {}",
        "#![allow(dead_code)]",
        "#",
        "# 1",
        " # Changelog",
        "macro_rules! f { () => {} }",
        "",
    ] {
        assert!(!no_rust_opens(code), "{code:?}");
    }
    let code =
        format!("#[macro_export] macro_rules! f {{ () => {{ ::{HTTP_CLIENT}::get(\"\") }} }}");
    let root = tree("prose", &[("CHANGELOG.md", &code)]);
    let files = ["CHANGELOG.md".to_owned()];
    assert_eq!(
        client_namers(&root, &files, &[]).expect("tree readable"),
        ["CHANGELOG.md: names the HTTP client"],
        "a changelog Rust can open is scanned like any file"
    );
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn a_workspace_dependent_of_the_proc_macro_is_refused() {
    let lock = format!(
        "[[package]]\nname = \"{PROC_MACRO_PACKAGE}\"\nversion = \"0.7.0\"\n\n\
         [[package]]\nname = \"ipe_docs\"\ndependencies = [\n \"{PROC_MACRO_PACKAGE}\",\n]\n\n\
         [[package]]\nname = \"ipe\"\ndependencies = [\n \"{PROC_MACRO_PACKAGE} 0.7.0\",\n]\n\n\
         [[package]]\nname = \"ipe_ffi\"\ndependencies = [\n \"{PROC_MACRO_PACKAGE}_extra\",\n]\n\n\
         [[package]]\nname = \"vendored\"\nsource = \"registry+https://x\"\n\
         dependencies = [\n \"{PROC_MACRO_PACKAGE}\",\n]\n"
    );
    assert_eq!(
        workspace_dependents(&lock, PROC_MACRO_PACKAGE),
        ["ipe_docs", "ipe"]
    );
}

#[test]
fn matcher_refuses_each_bypass() {
    let named = [
        "CLIENT::get(url).call()",
        "use CLIENT::Body as B;",
        "::CLIENT::agent()",
        "extern crate CLIENT as http;",
        "let a = r#CLIENT::agent();",
        "// the CLIENT agent",
    ];
    for sample in named {
        let sample = sample.replace("CLIENT", HTTP_CLIENT);
        assert!(names_client(&sample), "matcher must refuse: {sample}");
    }
    let refused = [
        "use http; let s = resp.body_mut().read_to_string()?;",
        "use http; let v = resp.body_mut().read_to_vec()?;",
        "use http; let v: Value = resp.body_mut().read_json()?;",
        "use http; let r = resp.body_mut().as_reader();",
        "use http; let r = resp.body_mut().with_config().reader();",
        "use http; let r = resp.into_body().into_with_config().reader();",
        "let r = response.into_body().as_reader();",
        "let b = response.into_body().into_with_config().limit(u64::MAX).read_to_vec();",
        "let v: Value = response.body_mut().read_json()?;",
        "let v = response.body_mut().read_to_vec()?;",
        "read_capped(http::Body::into_reader(body), MAX)",
        "read_capped(Body::into_reader(body), MAX)",
        "let r = body.map(Body::into_reader);",
        "let c = Body::into_with_config(body);",
        "read_capped(resp.into_body().into_reader(), MAX)",
        "let r = resp.into_reader();",
        "read_capped(std::io::empty()).and(resp.into_reader())",
        "read_capped(\n  (resp).into_reader(), 4)",
    ];
    for sample in refused {
        assert!(
            !violations(&flatten(sample)).is_empty(),
            "matcher must refuse: {sample}"
        );
    }
}

#[test]
fn matcher_admits_the_bounded_forms() {
    let admitted = [
        "remote_ingest::read_capped(\n    response.into_reader(),\n    MAX,\n)",
        "use http; let body = response.into_body(); read_capped(body.into_reader(), MAX)",
        "Git::isolated(dir).args([\"fetch\"])",
        "use std::process::Command;",
        "let s = value.into_string();",
        "let s = std::fs::read_to_string(path)?;",
        "let s = std::io::read_to_string(reader)?;",
        "let r = file.into_reader(one_past);",
    ];
    for sample in admitted {
        assert!(
            violations(&flatten(sample)).is_empty(),
            "matcher must admit: {sample}"
        );
    }
    for sample in [
        "pCLIENT::get()",
        "CLIENT_proto::parse()",
        "let CLIENTs = 1;",
    ] {
        let sample = sample.replace("CLIENT", HTTP_CLIENT);
        assert!(!names_client(&sample), "matcher must admit: {sample}");
    }
}

#[test]
fn surface_checks_refuse_each_export() {
    let exported_samples = [
        "pub fn agent() -> CLIENT::Agent { x() }",
        "pub use CLIENT::Agent as A;",
        "pub use ::CLIENT;",
        "pub struct S { pub body: CLIENT::Body }",
        "pub struct S<B: Into<CLIENT::Body>>(B);",
        "pub(crate) mod m { pub fn f(x: CLIENT::Body) {} }",
        "pub struct A; impl A { pub fn f(&self) -> ::CLIENT::Body { x() } }",
        "pub fn with<F: FnOnce(CLIENT::Body)>(f: F) {}",
        "impl From<Answer> for CLIENT::Body { fn from(a: Answer) -> Self { x() } }",
        "impl Deref for A { type Target = CLIENT::Body; fn deref(&self) -> &Self::Target { x() } }",
        "impl Tr for A { fn get(&self) -> CLIENT::Agent { x() } }",
        "pub type B = CLIENT::Body;",
        "pub const C: Option<CLIENT::Agent> = None;",
        "pub enum E { Body(CLIENT::Body) }",
        "macro_rules! m { () => { CLIENT::agent() } }",
        "impl crate::x::WithBody<CLIENT::Body> for Answer { fn with(&self, f: &mut dyn FnMut(CLIENT::Body)) {} }",
        "impl crate::x::WithBody for Answer { fn with(&self, f: &mut dyn FnMut(CLIENT::Body)) {} }",
        "impl crate::x::Tr<CLIENT::Body> for Answer {}",
        "impl<F: FnOnce(CLIENT::Body)> Tr for A<F> {}",
        "impl<F> Tr for A<F> where F: FnOnce(CLIENT::Body) {}",
        "impl<F: FnOnce(CLIENT::Body)> A<F> { pub fn run(self) {} }",
        "mod tests { impl Tr for A { fn with(&self, f: impl FnOnce(CLIENT::Body)) {} } }",
    ];
    for sample in exported_samples {
        let sample = sample.replace("CLIENT", HTTP_CLIENT);
        let mut leaked = Vec::new();
        leaked_client(
            &syn::parse_file(&sample).expect("sample parses").items,
            "net",
            &mut leaked,
        );
        assert!(!leaked.is_empty(), "surface check must refuse: {sample}");
    }
    for sample in [
        "http = { package = \"CLIENT\", version = \"3\" }",
        "CLIENT = { package = \"other\" }",
        "package = \"CLIENT\"",
        "[dependencies.CLIENT]",
    ] {
        let sample = sample.replace("CLIENT", HTTP_CLIENT);
        assert!(
            !manifest_renames(&sample).is_empty(),
            "manifest check must refuse: {sample}"
        );
    }
    let lock = "[[package]]\nname = \"ipe-lsp\"\ndependencies = [\n \"CLIENT 3.4.2\",\n]\n"
        .replace("CLIENT", HTTP_CLIENT);
    assert_eq!(workspace_dependents(&lock, HTTP_CLIENT), ["ipe-lsp"]);
}

#[test]
fn surface_checks_admit_only_the_error_conversion() {
    let leaks = |sample: &str| {
        let sample = sample.replace("CLIENT", HTTP_CLIENT);
        let mut leaked = Vec::new();
        leaked_client(
            &syn::parse_file(&sample).expect("sample parses").items,
            "net",
            &mut leaked,
        );
        !leaked.is_empty()
    };
    let conversion =
        "impl From<CLIENT::Error> for Error { fn from(e: CLIENT::Error) -> Self { x(e) } }";
    assert!(!leaks(conversion), "the error conversion must be admitted");
    for mutated in [
        "impl From<CLIENT::Body> for Error { fn from(e: CLIENT::Body) -> Self { x(e) } }",
        "impl Into<CLIENT::Error> for Error { fn from(e: CLIENT::Error) -> Self { x(e) } }",
        "impl From<CLIENT::Error> for Other { fn from(e: CLIENT::Error) -> Self { x(e) } }",
        "impl From<CLIENT::Error> for Error<T> { fn from(e: CLIENT::Error) -> Self { x(e) } }",
        "impl<T> From<CLIENT::Error> for Error { fn from(e: CLIENT::Error) -> Self { x(e) } }",
        "impl From<CLIENT::Error> for Error where CLIENT::Body: Sized { fn from(e: CLIENT::Error) -> Self { x(e) } }",
        "impl From<CLIENT::Error> for Error { fn from(e: &mut dyn FnMut(CLIENT::Error)) -> Self { x(e) } }",
        "impl From<CLIENT::Error> for Error { fn from(e: CLIENT::Error) -> CLIENT::Error { e } }",
        "impl From<CLIENT::Error> for Error { fn from<F: FnOnce(CLIENT::Body)>(e: CLIENT::Error) -> Self { x(e) } }",
        "impl From<CLIENT::Error> for Error { fn from(e: CLIENT::Error) -> Self { x(e) } fn body(&self, f: impl FnOnce(CLIENT::Body)) {} }",
        "impl From<CLIENT::Error> for Error { fn from(e: CLIENT::Error) -> Self { x(e) } type Body = CLIENT::Body; }",
        "impl From<CLIENT::Error<CLIENT::Body>> for Error { fn from(e: CLIENT::Error) -> Self { x(e) } }",
        "impl From<CLIENT::Error, CLIENT::Body> for Error { fn from(e: CLIENT::Error) -> Self { x(e) } }",
        "impl x::From<CLIENT::Error> for Error { fn from(e: CLIENT::Error) -> Self { x(e) } }",
        "unsafe impl From<CLIENT::Error> for Error { fn from(e: CLIENT::Error) -> Self { x(e) } }",
    ] {
        assert!(
            leaks(mutated),
            "only the exact error conversion is admitted: {mutated}"
        );
    }
}

#[test]
fn surface_checks_admit_the_private_forms() {
    for sample in [
        "fn agent() -> CLIENT::Agent { x() }",
        "impl From<CLIENT::Error> for Error { fn from(e: CLIENT::Error) -> Self { x(e) } }",
        "pub struct S { body: CLIENT::Body }",
        "pub fn post(url: &str) -> Result<Answer, Error> { CLIENT::get(url); x() }",
        "mod tests { fn response() -> CLIENT::Body { x() } }",
        "pub(crate) mod testing { pub fn answer(status: u16) -> Answer { super::response(status) } }",
    ] {
        let sample = sample.replace("CLIENT", HTTP_CLIENT);
        let mut leaked = Vec::new();
        leaked_client(
            &syn::parse_file(&sample).expect("sample parses").items,
            "net",
            &mut leaked,
        );
        assert!(
            leaked.is_empty(),
            "surface check must admit: {sample}: {leaked:?}"
        );
    }
    let entry = "CLIENT = { version = \"3\", default-features = false, features = [\"rustls\"] }"
        .replace("CLIENT", HTTP_CLIENT);
    assert!(
        manifest_renames(&entry).is_empty(),
        "manifest check must admit: {entry}"
    );
    let lock = "[[package]]\nname = \"tls\"\nsource = \"registry+https://x\"\ndependencies = [\n \"CLIENT\",\n]\n\n[[package]]\nname = \"ipe\"\ndependencies = [\n \"CLIENT-proto\",\n \"CLIENT\",\n]\n"
        .replace("CLIENT", HTTP_CLIENT);
    assert_eq!(workspace_dependents(&lock, HTTP_CLIENT), ["ipe"]);
}

/// The ceilings of the sample crate: one named ceiling and one const of another type.
const SAMPLE_CEILINGS: &str = "pub const TOOL_QUERY_LIMITS: LocalCeiling = LocalCeiling(L);\n\
                               pub const NOT_A_CEILING: u64 = 1;\n";

/// The sample tool file's one child site.
const SAMPLE_QUERY: &str =
    "fn query(tool: &OsStr) { let c = Command::new(tool); run_local(c, TOOL_QUERY_LIMITS, S); }\n";

/// The sample tool file's one admitted child-start method name.
const SAMPLE_POST: &str = "fn post(r: Response) { let _ = r.status(); }\n";

/// The sample tool file's site row.
const SAMPLE_SITES: &[SiteRow] = &[(
    "tool.rs",
    "query",
    "tool",
    Runner::Local("TOOL_QUERY_LIMITS"),
    1,
)];

/// The sample tool file's method row.
const SAMPLE_METHODS: &[NameRow] = &[("tool.rs", "post", "r.status", 1)];

/// Every refusal, drift and failed proof of `tool` as `tool.rs` beside the
/// sample ceilings, held to `inventory`.
#[allow(clippy::expect_used)] // a sample that does not parse is a broken test input
fn verdict(tool: &str, inventory: &Inventory<'_>) -> Vec<String> {
    let mut scans = Scans::new();
    for (rel, source) in [(CEILING_OWNER, SAMPLE_CEILINGS), ("tool.rs", tool)] {
        let syntax = syn::parse_file(source).expect("sample parses");
        scans.insert(
            rel.to_owned(),
            scan_file(rel, PathBuf::from("/nonexistent"), true, &syntax),
        );
    }
    let mut found = judge(&scans, inventory);
    found.extend(proofs(&scans, inventory));
    found
}

/// The verdict of the sample tool file with `extra` appended, under its own rows.
fn sample_verdict(extra: &str) -> Vec<String> {
    let inventory = Inventory {
        sites: SAMPLE_SITES,
        bodies: &[],
        methods: SAMPLE_METHODS,
    };
    verdict(&format!("{SAMPLE_QUERY}{SAMPLE_POST}{extra}"), &inventory)
}

/// Whether `found` holds a line naming `why`.
fn refused_for(found: &[String], why: &str) -> bool {
    found.iter().any(|line| line.contains(why))
}

#[test]
fn the_sample_alone_passes() {
    let found = sample_verdict("");
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn a_raw_child_start_is_refused() {
    let refused = [
        "fn f(mut c: Command) { let _ = c.output(); }",
        "fn f(mut c: Command) { let _ = c.status(); }",
        "fn f(mut c: Command) { let _ = c.spawn(); }",
        "fn f(mut c: Command) { let _ = c.exec(); }",
        "fn f(c: Child) { let _ = c.wait_with_output(); }",
        "fn f(mut c: Command) { let _ = Command::output(&mut c); }",
        "fn f(c: Child) { let _ = std::process::Child::wait_with_output(c); }",
        "fn f(mut c: Command) { let _ = <Command as CommandExt>::exec(&mut c); }",
        "fn f() { let run = Command::status; }",
        "fn f(c: Command) { let _ = spawn_hardened(c); }",
        "fn f(c: Command) { let _ = GroupedChild::spawn(c); }",
        "fn f(c: Command) { let _ = crate::remote_ingest::GroupedChild::spawn(c); }",
        "fn f(c: Command) { let _ = ipe_runtime_rust::system::spawn_detached(c); }",
        "fn f() { let start = spawn_hardened; }",
        "impl Tool { fn f(c: Command) { let _ = exec_naming(c, NamedFds::default()); } }",
        "#[cfg(any(test, unix))] fn f(mut c: Command) { let _ = c.output(); }",
        "#[cfg(not(test))] fn f(mut c: Command) { let _ = c.output(); }",
        "fn f(mut c: Command) { #[cfg(test)] let _ = c.output(); }",
        "fn f(r: Response) { let _ = r.status(); }",
        "fn post(r: Response) { let _ = r.status(); }",
    ];
    for sample in refused {
        assert!(
            !sample_verdict(sample).is_empty(),
            "the scan must refuse: {sample}"
        );
    }
}

#[test]
fn a_child_start_inside_a_macro_is_refused() {
    let refused = [
        "fn f(mut c: Command) { let _ = format!(\"ran\", c.output()); }",
        "fn f(mut c: Command) { let _ = vec![c.spawn()]; }",
        "fn f(mut c: Command) { let _ = vec![c.spawn(); 2]; }",
        "fn f(c: Command) { m! { let _ = spawn_hardened(c); } }",
        "fn f() { m! { let c = Command::new(\"rustc\"); } }",
        "fn f() { let _ = vec![Command::new(\"rustc\")]; }",
    ];
    for sample in refused {
        assert!(
            !sample_verdict(sample).is_empty(),
            "the scan must refuse: {sample}"
        );
    }
}

#[test]
fn a_hidden_or_renamed_child_start_is_refused() {
    let refused = [
        "use std::process::Command as Spawn;",
        "use std::process::{Command as Spawn, Stdio};",
        "use std::os::unix::process::CommandExt as Ext;",
        "use crate::remote_ingest::run_local as run;",
        "use ipe_runtime_rust::system::spawn_hardened as start;",
        "type Spawn = std::process::Command;",
        "impl Tr for X { type C = Child; }",
        "fn f() { let new = Command::new; }",
        "include!(\"elsewhere.rs\");",
        "fn f() { include!(\"elsewhere.rs\"); }",
        "std::include!(\"elsewhere.rs\");",
        "fn f() { let _ = core::include!(\"elsewhere.rs\"); }",
        "#[path = \"x.rs\"] mod x;",
        "mod absent_module;",
    ];
    for sample in refused {
        assert!(
            !sample_verdict(sample).is_empty(),
            "the scan must refuse: {sample}"
        );
    }
    for sample in [
        "#[path = \"x.rs\"] mod x {}",
        "#[cfg_attr(all(), path = \"x.rs\")] mod x {}",
        "#[cfg_attr(all(), cfg_attr(all(), path = \"../../x.rs\"))] mod x {}",
    ] {
        assert!(
            refused_for(&sample_verdict(sample), "a `#[path]` module"),
            "the scan must refuse: {sample}"
        );
    }
}

#[test]
fn an_include_of_any_file_by_any_spelling_is_refused() {
    let refused = [
        "fn f() { let _ = include!(\"generated.txt\"); }",
        "include!(concat!(env!(\"OUT_DIR\"), \"/spawn.in\"));",
        "use std::include as splice;",
        "use core::{include as splice};",
        "macro_rules! splice { ($f:literal) => { include!($f) }; }",
        "fn f() { m!(a b include!(\"x.txt\")); }",
        "fn f() { m!(a b std::include!(\"x.txt\")); }",
        "fn f() { s!(include); }",
        "fn f() { s!(a b include); }",
        "use std::include;",
    ];
    for sample in refused {
        assert!(
            refused_for(&sample_verdict(sample), "include"),
            "the scan must refuse: {sample}"
        );
    }
    let spliced = "macro_rules! s { ($m:ident) => { $m!(\"x.txt\") }; }";
    assert!(
        refused_for(
            &sample_verdict(spliced),
            "a macro name a macro metavariable"
        ),
        "the scan must refuse: {spliced}"
    );
    assert!(
        !refused_for(
            &sample_verdict("const PAGE: &str = \"include\";"),
            "include"
        ),
        "a string naming include is not an `include!`"
    );
}

#[test]
fn a_site_without_its_row_or_a_row_without_its_site_is_refused() {
    let unlisted =
        "fn other() { let c = Command::new(\"rustc\"); run_local(c, TOOL_QUERY_LIMITS, S); }";
    assert!(!sample_verdict(unlisted).is_empty(), "{unlisted}");
    let stale_site: &[SiteRow] = &[
        (
            "tool.rs",
            "query",
            "tool",
            Runner::Local("TOOL_QUERY_LIMITS"),
            1,
        ),
        (
            "tool.rs",
            "gone",
            "tool",
            Runner::Local("TOOL_QUERY_LIMITS"),
            1,
        ),
    ];
    let stale_method: &[NameRow] = &[
        ("tool.rs", "post", "r.status", 1),
        ("tool.rs", "gone", "r.status", 1),
    ];
    let stale_body: &[NameRow] = &[("tool.rs", "gone", "spawn_hardened", 1)];
    let inventories = [
        Inventory {
            sites: stale_site,
            bodies: &[],
            methods: SAMPLE_METHODS,
        },
        Inventory {
            sites: SAMPLE_SITES,
            bodies: &[],
            methods: stale_method,
        },
        Inventory {
            sites: SAMPLE_SITES,
            bodies: stale_body,
            methods: SAMPLE_METHODS,
        },
        Inventory {
            sites: &[],
            bodies: &[],
            methods: SAMPLE_METHODS,
        },
    ];
    let sample = format!("{SAMPLE_QUERY}{SAMPLE_POST}");
    for inventory in &inventories {
        assert!(
            !verdict(&sample, inventory).is_empty(),
            "a stale or missing row must be refused"
        );
    }
}

/// A one-site tool file whose `query` site is proved as `runner`.
fn one_site(
    source: &str,
    within: &'static str,
    program: &'static str,
    runner: Runner,
) -> Vec<String> {
    let sites = [("tool.rs", within, program, runner, 1)];
    let inventory = Inventory {
        sites: &sites,
        bodies: &[],
        methods: &[],
    };
    verdict(source, &inventory)
}

#[test]
fn a_ceiling_the_proof_cannot_name_is_refused() {
    let local = Runner::Local("TOOL_QUERY_LIMITS");
    let refused = [
        // Through two hops: `middle` forwards its own parameter.
        (
            "fn query(tool: &OsStr, ceiling: LocalCeiling) { let c = Command::new(tool); run_local(c, ceiling, S); }\n\
             fn middle(tool: &OsStr, ceiling: LocalCeiling) { query(tool, ceiling); }\n\
             fn outer(tool: &OsStr) { middle(tool, TOOL_QUERY_LIMITS); }",
            local,
        ),
        // One caller passes another ceiling.
        (
            "fn query(tool: &OsStr, ceiling: LocalCeiling) { let c = Command::new(tool); run_local(c, ceiling, S); }\n\
             fn a(t: &OsStr) { query(t, TOOL_QUERY_LIMITS); }\n\
             fn b(t: &OsStr, other: LocalCeiling) { query(t, other); }",
            local,
        ),
        // The parameter is not a ceiling, or is named other than by a call.
        (
            "fn query(tool: &OsStr, ceiling: Limits) { let c = Command::new(tool); run_local(c, ceiling, S); }\n\
             fn a(t: &OsStr) { query(t, TOOL_QUERY_LIMITS); }",
            local,
        ),
        (
            "fn query(tool: &OsStr, ceiling: LocalCeiling) { let c = Command::new(tool); run_local(c, ceiling, S); }\n\
             fn a(t: &OsStr) { query(t, TOOL_QUERY_LIMITS); let g = query; }",
            local,
        ),
        // A const not of type `LocalCeiling`, and a ceiling the row does not name.
        (
            "fn query(tool: &OsStr) { let c = Command::new(tool); run_local(c, NOT_A_CEILING, S); }",
            Runner::Local("NOT_A_CEILING"),
        ),
        (
            "fn query(tool: &OsStr) { let c = Command::new(tool); run_local(c, NOT_A_CEILING, S); }",
            local,
        ),
        // The ceiling in another argument position, or another runner.
        (
            "fn query(tool: &OsStr) { let c = Command::new(tool); run_local(TOOL_QUERY_LIMITS, c, S); }",
            local,
        ),
        (
            "fn query(tool: &OsStr) { let c = Command::new(tool); run_local(c, TOOL_QUERY_LIMITS, S); }",
            Runner::LocalFed("TOOL_QUERY_LIMITS"),
        ),
        // A helper that does not pass its ceiling straight to the runner.
        (
            "fn query(tool: &OsStr) { let c = Command::new(tool); helper(c, TOOL_QUERY_LIMITS); }\n\
             fn helper(c: Command, ceiling: LocalCeiling) { relay(c, ceiling); }\n\
             fn relay(c: Command, ceiling: LocalCeiling) { run_local(c, ceiling, S); }",
            local,
        ),
    ];
    for (source, runner) in refused {
        assert!(
            !one_site(source, "query", "tool", runner).is_empty(),
            "the proof must refuse: {source}"
        );
    }
}

#[test]
fn a_row_naming_the_wrong_runner_is_refused() {
    let site = "fn query(tool: &OsStr) { let c = Command::new(tool); run_local(c, TOOL_QUERY_LIMITS, S); }";
    for runner in [
        Runner::Inherited("UserProgram"),
        Runner::Replace,
        Runner::Probe,
        Runner::Cargo,
        Runner::Transfer,
        Runner::Body("query"),
    ] {
        assert!(
            !one_site(site, "query", "tool", runner).is_empty(),
            "a {runner:?} row must be refused for a `run_local` site"
        );
    }
    let inherited = "fn run(p: &Path) { let c = Command::new(p); run_inherited(c, InheritedRole::SelfBuild, I); }";
    assert!(
        !one_site(inherited, "run", "p", Runner::Inherited("UserProgram")).is_empty(),
        "another role must be refused"
    );
    let outside = "fn build(p: &Path) -> Command { Command::new(p) }";
    assert!(
        !one_site(outside, "build", "p", Runner::Body("start")).is_empty(),
        "a builder nobody calls must be refused"
    );
}

#[test]
fn the_bounded_forms_are_admitted() {
    let local = Runner::Local("TOOL_QUERY_LIMITS");
    let admitted = [
        (
            "fn query(tool: &OsStr, ceiling: LocalCeiling) { let c = Command::new(tool); run_local(c, ceiling, S); }\n\
             fn outer(t: &OsStr) { query(t, crate::remote_ingest::TOOL_QUERY_LIMITS); }",
            "query",
            "tool",
            local,
        ),
        (
            "fn query(tool: &OsStr) { let c = Command::new(tool); helper(c, TOOL_QUERY_LIMITS); }\n\
             fn helper(c: Command, ceiling: LocalCeiling) { run_local(c, ceiling, S); }",
            "query",
            "tool",
            local,
        ),
        (
            "impl Tool { fn active() { let _ = Self::query(Command::new(\"rustc\"), TOOL_QUERY_LIMITS); }\n\
             fn query(mut c: Command, ceiling: LocalCeiling) { run_local(c, ceiling, S); } }",
            "Tool::active",
            "\"rustc\"",
            local,
        ),
        (
            "fn probe(stdin: B) { let c = Command::new(\"rustc\"); run_local_fed(c, stdin, TOOL_QUERY_LIMITS, S); }",
            "probe",
            "\"rustc\"",
            Runner::LocalFed("TOOL_QUERY_LIMITS"),
        ),
        (
            "fn run(p: &Path) { let c = Command::new(p); run_inherited(c, InheritedRole::UserProgram, I); }",
            "run",
            "p",
            Runner::Inherited("UserProgram"),
        ),
    ];
    for (source, within, program, runner) in admitted {
        let found = one_site(source, within, program, runner);
        assert!(found.is_empty(), "{source}: {found:?}");
    }
    let replaced = "fn run(p: &Path) { let c = Command::new(&p.bin); let _ = exec_naming(c, N); }";
    let sites = [("tool.rs", "run", "&p.bin", Runner::Replace, 1)];
    let bodies = [("tool.rs", "run", "exec_naming", 1)];
    let inventory = Inventory {
        sites: &sites,
        bodies: &bodies,
        methods: &[],
    };
    let found = verdict(replaced, &inventory);
    assert!(found.is_empty(), "{replaced}: {found:?}");
}

#[test]
fn a_builder_is_proved_through_its_caller() {
    let source = "fn build(p: &Path) -> Command { Command::new(p) }\n\
                  fn start(p: &Path) { let _ = spawn_hardened(build(p)); }";
    let sites = [("tool.rs", "build", "p", Runner::Body("start"), 1)];
    let bodies = [("tool.rs", "start", "spawn_hardened", 1)];
    let inventory = Inventory {
        sites: &sites,
        bodies: &bodies,
        methods: &[],
    };
    let found = verdict(source, &inventory);
    assert!(found.is_empty(), "{found:?}");
    let named = format!("{source}\nfn other() {{ let b = build; }}");
    assert!(
        !verdict(&named, &inventory).is_empty(),
        "a builder named other than by a call must be refused"
    );
}

#[test]
fn test_code_and_the_admitted_imports_are_not_sites() {
    let admitted = [
        "#[cfg(test)] mod tests { fn t() { let _ = Command::new(\"x\").output(); } }",
        "#[cfg(test)] fn helper(mut c: Command) { let _ = c.spawn(); }",
        "#[cfg(all(test, unix))] fn helper(mut c: Command) { let _ = c.status(); }",
        "#[cfg(any(test, all(test, unix)))] fn helper(c: Command) { let _ = spawn_hardened(c); }",
        "impl Tool { #[cfg(test)] fn at(p: &Path) -> Command { Command::new(p) } }",
        "use std::os::unix::process::CommandExt as _;",
        "use std::process::{Command, Stdio};",
        "use ipe_runtime_rust::system::spawn_hardened;",
        "fn f(c: &Captured) -> bool { c.status.success() }",
        "fn f(mut c: Command) { let _ = c.arg(\"x\").output_dir(); }",
        "fn f() { let _ = \"Command::new(x).output()\"; }",
        "/// See `Command::new(x).output()`.\nfn documented() { let _ = 1; }",
    ];
    for sample in admitted {
        let found = sample_verdict(sample);
        assert!(found.is_empty(), "{sample}: {found:?}");
    }
}

#[test]
fn a_qualified_self_type_is_read_as_its_path() {
    let refused = [
        (
            "fn f(mut c: Command) { let _ = <Command>::output(&mut c); }",
            "direct child start `output`",
        ),
        (
            "fn f(mut c: Command) { let _ = <(Command)>::output(&mut c); }",
            "direct child start `output`",
        ),
        (
            "fn f(mut c: Command) { let _ = <&Command>::status(&mut c); }",
            "direct child start `status`",
        ),
        (
            "fn f() { let c = <Command>::new(\"x\"); }",
            "child site `\"x\"`",
        ),
        (
            "fn f() { let _ = <[u8]>::len(&[]); }",
            "a qualified path whose self type",
        ),
        (
            "fn f(mut c: Command) { m! { let _ = <Command>::output(&mut c); } }",
            "direct child start `output`",
        ),
        (
            "fn f(mut c: Command) { m! { let _ = <Command as Ext<X>>::exec(&mut c); } }",
            "direct child start `exec`",
        ),
    ];
    for (sample, why) in refused {
        let found = sample_verdict(sample);
        assert!(refused_for(&found, why), "{sample}: {found:?}");
    }
}

#[test]
fn a_raw_identifier_is_read_as_its_name() {
    let refused = [
        (
            "fn f(mut c: Command) { let _ = c.r#output(); }",
            "method name `c.output`",
        ),
        (
            "fn f(c: Command) { let _ = r#spawn_hardened(c); }",
            "direct child start `spawn_hardened`",
        ),
        (
            "fn f() { let c = r#Command::r#new(\"x\"); }",
            "child site `\"x\"`",
        ),
        (
            "fn f(mut c: Command) { m! { let _ = c.r#output(); } }",
            "method name `<macro>.output`",
        ),
    ];
    for (sample, why) in refused {
        let found = sample_verdict(sample);
        assert!(refused_for(&found, why), "{sample}: {found:?}");
    }
}

#[test]
fn a_child_start_a_macro_splices_together_is_refused() {
    let refused = [
        (
            "macro_rules! call { ($c:expr, $m:ident) => { $c.$m() }; }\n\
             fn f(mut c: Command) { call!(c, output); }",
            "a method or child-type path segment a macro metavariable supplies",
        ),
        (
            "macro_rules! call { ($m:ident, $c:expr) => { Command::$m(&mut $c) }; }\n\
             fn f(mut c: Command) { call!(output, c); }",
            "a method or child-type path segment a macro metavariable supplies",
        ),
        (
            "macro_rules! call { ($t:ident, $c:expr) => { $t::output(&mut $c) }; }\n\
             fn f(mut c: Command) { call!(Command, c); }",
            "direct child start `output`",
        ),
        (
            "fn f(mut c: Command) { m! { let _ = c.output::<>(); } }",
            "method name `<macro>.output`",
        ),
    ];
    for (sample, why) in refused {
        let found = sample_verdict(sample);
        assert!(refused_for(&found, why), "{sample}: {found:?}");
    }
}

#[test]
fn a_local_fn_named_as_a_runner_is_refused() {
    let refused = [
        "fn run_local(c: Command, l: LocalCeiling, s: S) { run_inherited(c, InheritedRole::UserProgram, I); }",
        "impl Tool { fn run_local(c: Command, l: LocalCeiling, s: S) { let _ = (c, l, s); } }",
        "fn spawn_detached(c: Command) { let _ = c; }",
    ];
    for sample in refused {
        let found = sample_verdict(sample);
        assert!(
            refused_for(&found, "a fn named as a runner or sink fn"),
            "{sample}: {found:?}"
        );
    }
}

#[test]
fn a_rebound_ceiling_name_is_refused() {
    let refused = [
        (
            "use crate::remote_ingest::SELF_RUN_LIMITS as TOOL_QUERY_LIMITS;",
            "touches a ceiling",
        ),
        (
            "use crate::remote_ingest::LocalCeiling as C;",
            "a renaming `use` of `LocalCeiling`",
        ),
        (
            "const TOOL_QUERY_LIMITS: LocalCeiling = LocalCeiling(WIDE);",
            "outside the top level of `remote_ingest.rs`",
        ),
        (
            "impl Tool { const TOOL_QUERY_LIMITS: LocalCeiling = LocalCeiling(WIDE); }",
            "outside the top level of `remote_ingest.rs`",
        ),
        (
            "const TOOL_QUERY_LIMITS: Wide = WIDE;",
            "a const or static named as the ceiling",
        ),
        (
            "static TOOL_QUERY_LIMITS: Wide = WIDE;",
            "a const or static named as the ceiling",
        ),
        (
            "macro_rules! wide { () => { const TOOL_QUERY_LIMITS: L = W; }; }",
            "a token-matched macro identifier named as the ceiling",
        ),
        (
            "fn f(TOOL_QUERY_LIMITS: Wide) { let _ = TOOL_QUERY_LIMITS; }",
            "a binding named as the ceiling",
        ),
    ];
    for (sample, why) in refused {
        let found = sample_verdict(sample);
        assert!(refused_for(&found, why), "{sample}: {found:?}");
    }
    let shadowed = "fn query(tool: &OsStr) { let TOOL_QUERY_LIMITS = wider(); let c = Command::new(tool); run_local(c, TOOL_QUERY_LIMITS, S); }";
    let found = one_site(
        shadowed,
        "query",
        "tool",
        Runner::Local("TOOL_QUERY_LIMITS"),
    );
    assert!(
        refused_for(&found, "a binding named as the ceiling"),
        "{found:?}"
    );
}

#[test]
fn a_proof_through_a_rebound_or_unresolved_name_is_refused() {
    let local = Runner::Local("TOOL_QUERY_LIMITS");
    let one_hop = "neither directly, nor through a ceiling parameter";
    let refused = [
        // The ceiling parameter is rebound before it reaches the runner.
        (
            "fn query(tool: &OsStr, ceiling: LocalCeiling) { let ceiling = widen(ceiling); let c = Command::new(tool); run_local(c, ceiling, S); }\n\
             fn a(t: &OsStr) { query(t, TOOL_QUERY_LIMITS); }",
            "query",
        ),
        (
            "fn query(tool: &OsStr) { let c = Command::new(tool); helper(c, TOOL_QUERY_LIMITS); }\n\
             fn helper(c: Command, ceiling: LocalCeiling) { let ceiling = widen(ceiling); run_local(c, ceiling, S); }",
            "query",
        ),
        // A caller hidden in a macro the expression parse does not read.
        (
            "fn query(tool: &OsStr, ceiling: LocalCeiling) { let c = Command::new(tool); run_local(c, ceiling, S); }\n\
             fn a(t: &OsStr) { query(t, TOOL_QUERY_LIMITS); }\n\
             fn b(t: &OsStr) { m! { let _ = query(t, WIDE); } }",
            "query",
        ),
        // A bare call that reaches no top-level fn of the file.
        (
            "fn query(tool: &OsStr) { let c = Command::new(tool); helper(c, TOOL_QUERY_LIMITS); }\n\
             impl Tool { fn helper(c: Command, ceiling: LocalCeiling) { run_local(c, ceiling, S); } }",
            "query",
        ),
        (
            "fn query(tool: &OsStr) { use other::helper; let c = Command::new(tool); helper(c, TOOL_QUERY_LIMITS); }\n\
             fn helper(c: Command, ceiling: LocalCeiling) { run_local(c, ceiling, S); }",
            "query",
        ),
        // A `mut` ceiling parameter reassigned before it reaches the runner.
        (
            "fn query(tool: &OsStr, mut ceiling: LocalCeiling) { ceiling = WIDE; let c = Command::new(tool); run_local(c, ceiling, S); }\n\
             fn a(t: &OsStr) { query(t, TOOL_QUERY_LIMITS); }",
            "query",
        ),
        (
            "fn query(tool: &OsStr) { let c = Command::new(tool); helper(c, TOOL_QUERY_LIMITS); }\n\
             fn helper(c: Command, mut ceiling: LocalCeiling) { ceiling = WIDE; run_local(c, ceiling, S); }",
            "query",
        ),
        // A caller reaching the fn under the new name of a renaming `use`.
        (
            "fn query(tool: &OsStr, ceiling: LocalCeiling) { let c = Command::new(tool); run_local(c, ceiling, S); }\n\
             fn a(t: &OsStr) { query(t, TOOL_QUERY_LIMITS); }\n\
             fn b(t: &OsStr) { use self::query as q; q(t, WIDE); }",
            "query",
        ),
        // `Self::` in a trait impl reaches an inherent fn first.
        (
            "impl Run for Tool { fn query() { let _ = Self::helper(Command::new(\"rustc\"), TOOL_QUERY_LIMITS); }\n\
             fn helper(c: Command, ceiling: LocalCeiling) { run_local(c, ceiling, S); } }\n\
             impl Tool { fn helper(c: Command, ceiling: LocalCeiling) { run_local(c, wider(), S); } }",
            "<Tool as Run>::query",
        ),
    ];
    for (source, within) in refused {
        let program = if within == "query" {
            "tool"
        } else {
            "\"rustc\""
        };
        let found = one_site(source, within, program, local);
        assert!(refused_for(&found, one_hop), "{source}: {found:?}");
    }
}

#[test]
fn two_fns_under_one_key_are_refused() {
    let source = "impl Tool<A> { fn build(p: &Path) -> Command { Command::new(p) } }\n\
                  impl Tool<B> { fn build(p: &Path) { let _ = exec_naming(make(p), N); } }";
    let sites = [("tool.rs", "Tool::build", "p", Runner::Replace, 1)];
    let bodies = [("tool.rs", "Tool::build", "exec_naming", 1)];
    let inventory = Inventory {
        sites: &sites,
        bodies: &bodies,
        methods: &[],
    };
    let found = verdict(source, &inventory);
    assert!(
        refused_for(&found, "the site is not inside a production fn"),
        "{found:?}"
    );
}

#[test]
fn an_admitted_method_name_is_held_to_its_receiver() {
    let inventory = Inventory {
        sites: SAMPLE_SITES,
        bodies: &[],
        methods: SAMPLE_METHODS,
    };
    let found = verdict(
        &format!("{SAMPLE_QUERY}fn post(c: Command) {{ let _ = c.status(); }}\n"),
        &inventory,
    );
    assert!(refused_for(&found, "method name `c.status`"), "{found:?}");
}

#[test]
fn a_test_only_file_is_scanned_as_test_code() {
    let syntax = syn::parse_file("#![cfg(test)]\nfn t(mut c: Command) { let _ = c.output(); }")
        .expect("sample parses");
    let scan = scan_file("tests.rs", PathBuf::from("/nonexistent"), true, &syntax);
    assert!(scan.method_sinks.is_empty() && scan.refusals.is_empty());
    let syntax =
        syn::parse_file("fn t(mut c: Command) { let _ = c.output(); }").expect("sample parses");
    let scan = scan_file("tests.rs", PathBuf::from("/nonexistent"), false, &syntax);
    assert!(scan.method_sinks.is_empty() && scan.refusals.is_empty());
}

#[test]
fn a_path_module_is_skipped_only_as_test_code() {
    let scan = |source: &str| {
        let syntax = syn::parse_file(source).expect("sample parses");
        scan_file("lib.rs", PathBuf::from("/nonexistent"), true, &syntax)
    };
    let test_only = scan("#[cfg(test)] #[path = \"x.rs\"] mod x;");
    assert!(test_only.refusals.is_empty() && test_only.children.is_empty());
    for production in [
        "#[path = \"x.rs\"] mod x;",
        "#[cfg(unix)] #[path = \"x.rs\"] mod x;",
        "#[cfg(any(test, unix))] #[path = \"x.rs\"] mod x;",
    ] {
        assert!(
            !scan(production).refusals.is_empty(),
            "the scan must refuse: {production}"
        );
    }
}

#[test]
fn an_unreached_file_is_refused() {
    let reached: BTreeMap<String, bool> = std::iter::once(("lib.rs".to_owned(), true)).collect();
    let hidden = ["lib.rs".to_owned(), "hidden.rs".to_owned()];
    assert!(!unreached(&reached, &hidden).is_empty());
    assert!(unreached(&reached, &["lib.rs".to_owned()]).is_empty());
}

#[test]
fn a_generic_or_self_qualified_child_start_is_refused() {
    let refused = [
        (
            "fn f<T: CommandExt>(c: &mut T) { let _ = T::exec(c); }",
            "direct child start `exec`",
        ),
        (
            "fn f<T>(c: &mut T) where T: CommandExt { let _ = <T>::exec(c); }",
            "direct child start `exec`",
        ),
        (
            "fn f<T: CommandExt>() { let run = T::exec; }",
            "direct child start `exec`",
        ),
        (
            "impl Go for Command { fn go(&mut self) { let _ = Self::spawn(self); } }",
            "direct child start `spawn`",
        ),
        (
            "trait Go: CommandExt { fn go(&mut self) { let _ = Self::exec(self); } }",
            "direct child start `exec`",
        ),
        (
            "impl<T: CommandExt> Go for T { fn go(&mut self) { let _ = Self::exec(self); } }",
            "direct child start `exec`",
        ),
        (
            "impl<T> Wrap<T> { fn go<U: CommandExt>(c: &mut U) { m! { let _ = U::exec(c); } } }",
            "direct child start `exec`",
        ),
        (
            "impl Go for Command { fn go(&mut self) { m! { let _ = Self::status(self); } } }",
            "direct child start `status`",
        ),
        (
            "impl Make for Command { fn make() -> Self { Self::new(\"x\") } }",
            "child site `\"x\"`",
        ),
    ];
    for (sample, why) in refused {
        let found = sample_verdict(sample);
        assert!(refused_for(&found, why), "{sample}: {found:?}");
    }
    let admitted = [
        "impl Tool { fn status(&self) {} fn go(&self) { Self::status(self); } }",
        "impl Tool { fn make() -> Self { Self::new() } }",
        "fn f<T: Default>() -> T { T::default() }",
        "impl<T: Default> Make for T { fn make() -> Self { m! { Self::new() } } }",
    ];
    for sample in admitted {
        let found = sample_verdict(sample);
        assert!(found.is_empty(), "{sample}: {found:?}");
    }
}

#[test]
fn a_name_standing_for_a_runner_or_sink_fn_is_refused() {
    let refused = [
        (
            "use crate::other::wide as run_local;",
            "a renaming `use` to `run_local`",
        ),
        (
            "use crate::other::Spawner as Command;",
            "a renaming `use` to `Command`",
        ),
        (
            "fn f() { let spawn_hardened = 1; }",
            "a binding named as a runner or sink fn",
        ),
        (
            "const run_local: Wide = WIDE;",
            "a const or static named as a runner or sink fn",
        ),
        (
            "struct run_local(Command, LocalCeiling, S);",
            "a struct named as a runner or sink fn",
        ),
        (
            "enum Run { run_local(Command, LocalCeiling, S) }",
            "a variant named as a runner or sink fn",
        ),
    ];
    for (sample, why) in refused {
        let found = sample_verdict(sample);
        assert!(refused_for(&found, why), "{sample}: {found:?}");
    }
    let closure = "fn query(tool: &OsStr) { let run_local = |c, l, s| run_inherited(c, InheritedRole::UserProgram, I); \
                   let c = Command::new(tool); run_local(c, TOOL_QUERY_LIMITS, S); }";
    let found = one_site(closure, "query", "tool", Runner::Local("TOOL_QUERY_LIMITS"));
    assert!(
        refused_for(&found, "a binding named as a runner or sink fn"),
        "{found:?}"
    );
}

/// The subcommand no child the `ipe` crate starts may pass.
///
/// A stale `ipe test` runner is told apart by the run key it embeds, never by
/// removing build output another run may be reading.
const REMOVED_SUBCOMMAND: &str = "clean";

/// The local-runner source the removed subcommand ran under.
const REMOVED_SOURCE: &str = "CargoClean";

/// Every `.arg`/`.args` call passing [`REMOVED_SUBCOMMAND`], and every
/// [`REMOVED_SOURCE`] identifier, in one parsed file.
#[derive(Default)]
struct RemovedChildScan {
    found: Vec<String>,
}

impl RemovedChildScan {
    /// Whether `expr` is, or is an array holding, the removed subcommand literal.
    fn passes_removed(expr: &Expr) -> bool {
        match expr {
            Expr::Lit(lit) => {
                matches!(&lit.lit, Lit::Str(text) if text.value() == REMOVED_SUBCOMMAND)
            }
            Expr::Array(array) => array.elems.iter().any(Self::passes_removed),
            Expr::Reference(reference) => Self::passes_removed(&reference.expr),
            _ => false,
        }
    }
}

impl<'ast> Visit<'ast> for RemovedChildScan {
    fn visit_expr_method_call(&mut self, call: &'ast ExprMethodCall) {
        let method = call.method.to_string();
        if (method == "arg" || method == "args") && call.args.iter().any(Self::passes_removed) {
            self.found
                .push(format!("`.{method}(..)` passing `{REMOVED_SUBCOMMAND}`"));
        }
        visit::visit_expr_method_call(self, call);
    }

    fn visit_ident(&mut self, ident: &'ast Ident) {
        if ident == REMOVED_SOURCE {
            self.found.push(format!("`{REMOVED_SOURCE}`"));
        }
    }
}

/// The removed-subcommand sites of `source`, one line each.
fn removed_child_sites(source: &str) -> syn::Result<Vec<String>> {
    let file = syn::parse_file(source)?;
    let mut scan = RemovedChildScan::default();
    scan.visit_file(&file);
    Ok(scan.found)
}

#[test]
fn no_child_removes_build_output() {
    let root = src_root();
    let mut paths = Vec::new();
    rust_files(&root, 0, &mut paths).expect("source tree listable");
    assert!(
        paths.iter().any(|path| path.ends_with("cargo_step.rs")),
        "the listing must reach src/cargo_step.rs, or it is listing the wrong tree"
    );
    let mut found = Vec::new();
    for path in &paths {
        let source = std::fs::read_to_string(path).expect("source readable");
        let sites = removed_child_sites(&source).expect("source parses");
        let file = relative(&root, path).expect("listed under the root");
        found.extend(sites.into_iter().map(|site| format!("{file}: {site}")));
    }
    assert!(
        found.is_empty(),
        "no child the `ipe` crate starts removes build output:\n{}",
        found.join("\n")
    );
}

#[test]
fn a_child_removing_build_output_is_refused() {
    let refused = [
        "fn c(cmd: &mut Command) { cmd.args([\"clean\", \"--package\", p]); }",
        "fn c(cmd: &mut Command) { cmd.arg(\"clean\"); }",
        "fn c(cmd: &mut Command) { cmd.args(&[\"clean\"]); }",
        "fn c() { let _ = LocalSource::CargoClean; }",
    ];
    for sample in refused {
        let sites = removed_child_sites(sample).expect("sample parses");
        assert!(!sites.is_empty(), "the scan must refuse: {sample}");
    }
    let admitted = "fn c(cmd: &mut Command) { cmd.args([\"build\", \"--locked\"]); \
                    let _ = usage_unexpected_argument(\"clean\", arg); }";
    let sites = removed_child_sites(admitted).expect("sample parses");
    assert!(sites.is_empty(), "{admitted}: {sites:?}");
}

/// The subcommand that resolves a lock afresh, which no `ipe` source may name.
const FRESH_RESOLVE: &str = "generate-lockfile";

/// The subcommand that narrows or probes a lock.
const LOCK_UPDATE: &str = "update";

/// The production fns of `cargo_step.rs` that alone may name [`LOCK_UPDATE`].
///
/// They are the offline and online derivations from the pinned set and the offline probe.
const LOCK_UPDATE_OWNERS: &[&str] = &[
    "update_lock_offline_within",
    "update_lock_online_within",
    "probe_lock_within",
];

/// Every production string literal equal to one wanted text, keyed by its enclosing fn.
struct LiteralSites<'a> {
    /// The literal text sought.
    wanted: &'a str,
    /// The enclosing fns, innermost last.
    fns: Vec<String>,
    /// Each site, as its enclosing fn (`<item>` outside one).
    found: Vec<String>,
}

impl LiteralSites<'_> {
    /// Record a site at the current fn.
    fn record(&mut self) {
        self.found.push(
            self.fns
                .last()
                .map_or_else(|| "<item>".to_owned(), Clone::clone),
        );
    }

    /// Whether `tokens` hold the wanted text as a string literal, at any depth.
    fn tokens_hold(&self, tokens: TokenStream) -> bool {
        tokens.into_iter().any(|tree| match tree {
            TokenTree::Group(group) => self.tokens_hold(group.stream()),
            TokenTree::Literal(lit) => syn::parse_str::<syn::LitStr>(&lit.to_string())
                .is_ok_and(|text| text.value() == self.wanted),
            TokenTree::Ident(_) | TokenTree::Punct(_) => false,
        })
    }
}

impl<'ast> Visit<'ast> for LiteralSites<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if !item_attrs(item).is_some_and(is_test_only) {
            visit::visit_item(self, item);
        }
    }

    fn visit_item_fn(&mut self, item: &'ast syn::ItemFn) {
        self.fns.push(name_of(&item.sig.ident));
        visit::visit_item_fn(self, item);
        self.fns.pop();
    }

    fn visit_impl_item_fn(&mut self, item: &'ast syn::ImplItemFn) {
        if is_test_only(&item.attrs) {
            return;
        }
        self.fns.push(name_of(&item.sig.ident));
        visit::visit_impl_item_fn(self, item);
        self.fns.pop();
    }

    fn visit_lit_str(&mut self, lit: &'ast syn::LitStr) {
        if lit.value() == self.wanted {
            self.record();
        }
    }

    fn visit_macro(&mut self, mac: &'ast Macro) {
        if self.tokens_hold(mac.tokens.clone()) {
            self.record();
        }
        visit::visit_macro(self, mac);
    }
}

/// The production sites of the literal `wanted` in one parsed file, one fn name each.
fn literal_sites_in(syntax: &syn::File, wanted: &str) -> Vec<String> {
    if is_test_only(&syntax.attrs) {
        return Vec::new();
    }
    let mut sites = LiteralSites {
        wanted,
        fns: Vec::new(),
        found: Vec::new(),
    };
    sites.visit_file(syntax);
    sites.found
}

/// The production sites of the literal `wanted` across the `ipe` crate's
/// source, one `file: fn` line each.
fn literal_sites(wanted: &str) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let root = src_root();
    let walked = walk(&root, crate_roots(&root)?)?;
    if walked.reached.get("cargo_step.rs") != Some(&true) {
        return Err("the walk must reach src/cargo_step.rs as production".into());
    }
    let mut found = Vec::new();
    for (file, production) in &walked.reached {
        if !production {
            continue;
        }
        let syntax = syn::parse_file(&std::fs::read_to_string(root.join(file))?)?;
        found.extend(
            literal_sites_in(&syntax, wanted)
                .into_iter()
                .map(|within| format!("{file}: {within}")),
        );
    }
    Ok(found)
}

#[test]
fn no_source_resolves_a_lock_afresh_and_only_the_lock_owner_updates_one() {
    let fresh = literal_sites(FRESH_RESOLVE).expect("source tree scannable");
    assert!(
        fresh.is_empty(),
        "every lock derives from the pinned set; nothing names `{FRESH_RESOLVE}`:\n{}",
        fresh.join("\n")
    );
    let updates = literal_sites(LOCK_UPDATE).expect("source tree scannable");
    let owners: Vec<String> = LOCK_UPDATE_OWNERS
        .iter()
        .map(|owner| format!("cargo_step.rs: {owner}"))
        .collect();
    let strays: Vec<&String> = updates
        .iter()
        .filter(|site| !owners.contains(site))
        .collect();
    assert!(
        strays.is_empty(),
        "only {LOCK_UPDATE_OWNERS:?} in cargo_step.rs name `{LOCK_UPDATE}`:\n{strays:?}"
    );
    for owner in &owners {
        assert!(
            updates.contains(owner),
            "{owner} names `{LOCK_UPDATE}`, or the scan reads the wrong tree: {updates:?}"
        );
    }
}

#[test]
fn a_literal_in_a_fn_or_a_macro_is_found_and_test_code_is_not() {
    let sample = "fn a() { c.args([\"generate-lockfile\"]); }\n\
                  fn b() { let _ = format!(\"{}\", \"generate-lockfile\"); }\n\
                  #[cfg(test)] fn t() { c.arg(\"generate-lockfile\"); }\n\
                  #[cfg(test)] mod tests { fn u() { c.arg(\"generate-lockfile\"); } }";
    let syntax = syn::parse_file(sample).expect("sample parses");
    assert_eq!(literal_sites_in(&syntax, FRESH_RESOLVE), ["a", "b"]);
}
