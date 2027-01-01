// The kernel table's agreement with the runtime source.
//
// One checker, included by two builds: `ipe_backend_rust`'s build script, which
// refuses to build on any disagreement, and the `ipe_kernels` `kernel_row` test,
// whose planted-drift cases prove the checks refuse.
//
// A `KernelDef` row is a hand-written copy of a runtime signature. A row that
// drifts lets `ipe` accept a program whose emitted crate then fails
// `cargo build`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ipe_kernels::{ArgOrder, RuntimeBounds, RuntimeModule, StdlibKernel, TyShape, spine_arg};
use syn::{
    FnArg, GenericParam, Item, PathArguments, Type, TypeParamBound, Visibility, WherePredicate,
};

/// Every disagreement between the kernel table and the runtime source under `root`.
///
/// Empty means every kernel call the backend emits matches its runtime function
/// in symbol, parameter count and generic bounds.
///
/// # Errors
///
/// When a runtime source file cannot be read or parsed: nothing is proven then.
pub fn disagreements(root: &Path) -> Result<Vec<String>, String> {
    let scan = runtime_scan(root)?;
    let mut out = undefined_symbols(root);
    out.extend(undeclared_bounds(&scan));
    out.extend(stale_bounds(&scan));
    out.extend(unread_generics(&scan));
    out.extend(arity_disagreements(&scan.signatures, |kernel| {
        usize::from(kernel.def().arity)
    }));
    out.extend(send_disagreements(&scan.signatures));
    Ok(out)
}

/// Every kernel whose `sends_instances` differs from its runtime signatures.
///
/// `sends_instances` is exactly "a wasm-visible runtime signature bounds a value
/// generic `Send`".
pub fn send_disagreements(signatures: &BTreeMap<String, Vec<Signature>>) -> Vec<String> {
    StdlibKernel::ALL
        .iter()
        .filter_map(|&kernel| {
            let sends = signatures
                .get(kernel.def().runtime_fn)
                .is_some_and(|variants| {
                    variants
                        .iter()
                        .filter(|signature| signature.wasm_visible)
                        .flat_map(|signature| signature.generics.values())
                        .any(|generic| generic.send && !generic.closure)
                });
            (sends != kernel.sends_instances()).then(|| {
                format!("{kernel:?}: `sends_instances` is not {sends}, as its runtime signature is")
            })
        })
        .collect()
}

/// The deepest runtime module directory the walk descends into.
const MAX_DEPTH: usize = 8;

/// One type parameter of a runtime function.
#[derive(Default)]
pub struct Generic {
    /// The row bounds it carries.
    pub bounds: RuntimeBounds,
    /// Whether it is also bound `Ord`/`PartialOrd`/`Hash` (a `comparable` variable).
    pub comparable: bool,
    /// Whether it is bound by a closure trait (`Fn`/`FnMut`/`FnOnce`).
    pub closure: bool,
    /// Whether it is bound `Send`.
    pub send: bool,
}

/// The parts of one runtime `pub fn` signature the scan reads.
pub struct Signature {
    /// Every type parameter, by name.
    pub generics: BTreeMap<String, Generic>,
    /// For each parameter, the type parameter it is typed as when bare.
    pub params: Vec<Option<String>>,
    /// Whether no `cfg(not(target_arch = "wasm32"))` removes it from a wasm build.
    pub wasm_visible: bool,
}

/// The runtime source as the scan read it.
#[derive(Default)]
pub struct Scan {
    /// Every bare runtime `pub fn`, by name, with each `cfg` variant's signature.
    pub signatures: BTreeMap<String, Vec<Signature>>,
    /// The text of every runtime source file.
    pub sources: Vec<String>,
}

/// Folds one trait bound named `name` (closure-shaped when `parenthesized`) into `generic`.
fn absorb(generic: &mut Generic, name: &str, parenthesized: bool) {
    match name {
        "Clone" => generic.bounds = generic.bounds.with(RuntimeBounds::CLONE),
        "PartialEq" | "Eq" => generic.bounds = generic.bounds.with(RuntimeBounds::PARTIAL_EQ),
        "Send" => generic.send = true,
        "Sync" => generic.bounds = generic.bounds.with(RuntimeBounds::SYNC),
        "Ord" | "PartialOrd" | "Hash" => generic.comparable = true,
        "Fn" | "FnMut" | "FnOnce" => generic.closure = true,
        _ => {}
    }
    if parenthesized {
        generic.closure = true;
    }
}

/// Folds every trait bound of `bounds` into `generic`.
fn absorb_all<'a>(generic: &mut Generic, bounds: impl IntoIterator<Item = &'a TypeParamBound>) {
    for bound in bounds {
        if let TypeParamBound::Trait(trait_bound) = bound
            && let Some(last) = trait_bound.path.segments.last()
        {
            let parenthesized = matches!(last.arguments, PathArguments::Parenthesized(_));
            absorb(generic, &last.ident.to_string(), parenthesized);
        }
    }
}

/// The single identifier `ty` names when it is a bare path with no arguments.
fn bare_ident(ty: &Type) -> Option<String> {
    let Type::Path(path) = ty else {
        return None;
    };
    if path.qself.is_some() || path.path.segments.len() != 1 {
        return None;
    }
    let segment = path.path.segments.first()?;
    matches!(segment.arguments, PathArguments::None).then(|| segment.ident.to_string())
}

/// Whether `attrs` carry a `cfg` that keeps the item out of every wasm32 build.
fn native_only(attrs: &[syn::Attribute]) -> bool {
    const NOT_WASM: &str = "not(target_arch=\"wasm32\")";
    attrs.iter().filter(|a| a.path().is_ident("cfg")).any(|a| {
        a.meta.require_list().is_ok_and(|list| {
            let cfg: String = list
                .tokens
                .to_string()
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            cfg.starts_with(NOT_WASM) || (cfg.starts_with("all(") && cfg.contains(NOT_WASM))
        })
    })
}

/// Whether `input` is the session codec a debugger build alone declares.
///
/// The emitter appends the codec to the call outside the kernel's own
/// arguments, so no row counts it. Any other conditional parameter is counted,
/// and a row that ignores it fails the comparison.
fn debugger_only(input: &FnArg) -> bool {
    const DEBUGGER: &str = "feature=\"debugger\"";
    let FnArg::Typed(typed) = input else {
        return false;
    };
    typed
        .attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg"))
        .any(|a| {
            a.meta.require_list().is_ok_and(|list| {
                let cfg: String = list
                    .tokens
                    .to_string()
                    .chars()
                    .filter(|c| !c.is_whitespace())
                    .collect();
                cfg == DEBUGGER
            })
        })
}

/// The scan's reading of one function signature.
fn signature(sig: &syn::Signature, wasm_visible: bool) -> Signature {
    let mut generics: BTreeMap<String, Generic> = BTreeMap::new();
    for param in &sig.generics.params {
        if let GenericParam::Type(ty) = param {
            let generic = generics.entry(ty.ident.to_string()).or_default();
            absorb_all(generic, &ty.bounds);
        }
    }
    if let Some(clause) = &sig.generics.where_clause {
        for predicate in &clause.predicates {
            if let WherePredicate::Type(pred) = predicate
                && let Some(name) = bare_ident(&pred.bounded_ty)
                && let Some(generic) = generics.get_mut(&name)
            {
                absorb_all(generic, &pred.bounds);
            }
        }
    }
    let params = sig
        .inputs
        .iter()
        .filter(|input| !debugger_only(input))
        .map(|input| match input {
            FnArg::Typed(typed) => bare_ident(&typed.ty).filter(|n| generics.contains_key(n)),
            FnArg::Receiver(_) => None,
        })
        .collect();
    Signature {
        generics,
        params,
        wasm_visible,
    }
}

/// Records every bare `pub fn` of `items`, inline modules included.
fn collect_items(items: &[Item], wasm: bool, out: &mut BTreeMap<String, Vec<Signature>>) {
    for item in items {
        match item {
            Item::Fn(func) if matches!(func.vis, Visibility::Public(_)) => {
                out.entry(func.sig.ident.to_string())
                    .or_default()
                    .push(signature(&func.sig, wasm && !native_only(&func.attrs)));
            }
            Item::Mod(module) => {
                if let Some((_, inner)) = &module.content {
                    collect_items(inner, wasm && !native_only(&module.attrs), out);
                }
            }
            _ => {}
        }
    }
}

/// Parses every `.rs` file under `dir` into `out`, refusing an unreadable or unparsable file.
fn collect_dir(dir: &Path, depth: usize, out: &mut Scan) -> Result<(), String> {
    if depth > MAX_DEPTH {
        return Err(format!("{}: deeper than {MAX_DEPTH} levels", dir.display()));
    }
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut paths: Vec<PathBuf> = entries
        .map(|entry| entry.map(|e| e.path()))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_dir(&path, depth.saturating_add(1), out)?;
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let source =
                std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
            let file = syn::parse_file(&source).map_err(|e| format!("{}: {e}", path.display()))?;
            collect_items(&file.items, !native_only(&file.attrs), &mut out.signatures);
            out.sources.push(source);
        }
    }
    Ok(())
}

/// Parses the whole runtime source tree.
pub fn runtime_scan(root: &Path) -> Result<Scan, String> {
    let mut out = Scan::default();
    collect_dir(root, 0, &mut out)?;
    Ok(out)
}

/// The set of source files that make up a conditionally-vendored
/// [`RuntimeModule`]. A `runtime_fn` declared to live in that module must be a
/// `pub` symbol defined in one of these files.
///
/// `Web` is the `web` feature-module (`web/*`, including `web::pubsub`).
/// `Server` is the server feature-module set (`server` + `server_stream` +
/// `http_stream`). `Cache` is the `cache` feature-module (`cache.rs`). `Random`
/// is the `random` feature-module (`random.rs`).
fn module_source_files(root: &Path, module: RuntimeModule) -> Vec<PathBuf> {
    let rel: &[&str] = match module {
        RuntimeModule::Web => &["web/pubsub.rs", "web/mod.rs"],
        RuntimeModule::Server => &["server.rs", "server_stream.rs", "http_stream.rs"],
        RuntimeModule::Cache => &["cache.rs"],
        RuntimeModule::Random => &["random.rs"],
    };
    rel.iter().map(|r| root.join(r)).collect()
}

/// Whether `src` defines a bare-`pub` item named `symbol` (fn, struct, enum,
/// const, static, type alias, or trait). A source-symbol scan, not a build.
///
/// Only `pub` without a visibility restriction qualifies — `pub(crate)`,
/// `pub(super)`, and similar restricted forms are rejected so a symbol that is
/// not truly public cannot satisfy a caller that expects a crate-external item.
/// `pub async fn` and `pub unsafe fn` are accepted alongside plain `pub fn`.
fn defines_pub_symbol(src: &str, symbol: &str) -> bool {
    // Item-kind prefixes that may follow `pub` (with an optional `async`/`unsafe`
    // modifier before `fn`).
    const KINDS: &[&str] = &[
        "fn ",
        "async fn ",
        "unsafe fn ",
        "struct ",
        "enum ",
        "const ",
        "static ",
        "type ",
        "trait ",
    ];
    src.lines().any(|line| {
        let trimmed = line.trim_start();
        let Some(after_pub) = trimmed.strip_prefix("pub") else {
            return false;
        };
        // A restricted visibility (`pub(crate)`, `pub(super)`, …) starts with `(`.
        // Reject it: only bare `pub` (followed by whitespace or an item kind) counts.
        if after_pub.starts_with('(') {
            return false;
        }
        let rest = after_pub.trim_start();
        KINDS.iter().any(|kind| {
            rest.strip_prefix(kind).is_some_and(|after| {
                // The item name is the leading identifier; it must be exactly
                // `symbol` (terminated by a non-identifier character).
                after.strip_prefix(symbol).is_some_and(|tail| {
                    tail.chars()
                        .next()
                        .is_none_or(|c| !c.is_alphanumeric() && c != '_')
                })
            })
        })
    })
}

/// Every kernel whose `runtime_fn` no `pub` symbol of its declared module defines.
pub fn undefined_symbols(root: &Path) -> Vec<String> {
    let mut undefined = Vec::new();
    for &k in StdlibKernel::ALL {
        let def = k.def();
        let Some(module) = def.runtime_module else {
            continue;
        };
        let files = module_source_files(root, module);
        let found = files.iter().any(|path| {
            std::fs::read_to_string(path).is_ok_and(|src| defines_pub_symbol(&src, def.runtime_fn))
        });
        if !found {
            undefined.push(format!(
                "{k:?}: runtime_fn `{}` declared in {module:?} but no `pub` symbol defines it",
                def.runtime_fn
            ));
        }
    }
    undefined
}

/// The union of every row of `kernel`'s table.
fn declared_union(kernel: StdlibKernel) -> RuntimeBounds {
    kernel
        .runtime_bounds()
        .iter()
        .fold(RuntimeBounds::NONE, |acc, (_, bounds)| acc.with(*bounds))
}

/// The bounds `kernel` declares on scheme variable `var`.
pub fn declared_on(kernel: StdlibKernel, var: u8) -> RuntimeBounds {
    kernel
        .runtime_bounds()
        .iter()
        .find(|(v, _)| *v == var)
        .map_or(RuntimeBounds::NONE, |(_, bounds)| *bounds)
}

/// The Ipê argument index of runtime parameter `param` of a kernel with `arity` and `order`.
fn ipe_index(order: ArgOrder, arity: usize, param: usize) -> Option<usize> {
    match order {
        ArgOrder::IpeOrder => Some(param),
        ArgOrder::ContainerFirst => arity.checked_sub(1)?.checked_sub(param),
    }
}

/// Every runtime bound a kernel's row fails to declare, at set level and, where the call is
/// positional, on the scheme variable it lands on.
pub fn undeclared_bounds(scan: &Scan) -> Vec<String> {
    let scanned = &scan.signatures;
    let mut failures = Vec::new();
    for &kernel in StdlibKernel::ALL {
        let def = kernel.def();
        let Some(signatures) = scanned.get(def.runtime_fn) else {
            continue;
        };
        let captured = kernel.sync_captured_args();
        let set_level = if captured.is_empty() {
            declared_union(kernel)
        } else {
            declared_union(kernel).with(RuntimeBounds::SYNC)
        };
        let arity = usize::from(def.arity);
        for signature in signatures {
            for (name, generic) in &signature.generics {
                if generic.closure || generic.comparable {
                    continue;
                }
                if !set_level.contains(generic.bounds) {
                    failures.push(format!(
                        "{kernel:?}: `{}` bounds `{name}` {:?}, but the kernel declares only {set_level:?}",
                        def.runtime_fn, generic.bounds
                    ));
                }
            }
            if signature.params.len() != arity {
                // A rewritten call has no positional alignment; any other
                // disagreement is refused by the arity check below.
                if rewritten_count(kernel).is_none() {
                    failures.push(format!(
                        "{kernel:?}: `{}` takes {} parameters for arity {arity}, and its call \
                         is not listed as rewritten",
                        def.runtime_fn,
                        signature.params.len()
                    ));
                }
                continue;
            }
            let Some(shape) = kernel.scheme_shape() else {
                continue;
            };
            for (param, bare) in signature.params.iter().enumerate() {
                let Some(name) = bare else { continue };
                let Some(generic) = signature.generics.get(name) else {
                    continue;
                };
                if generic.closure || generic.comparable {
                    continue;
                }
                let Some(index) = ipe_index(def.arg_order, arity, param) else {
                    continue;
                };
                let Some(TyShape::Var(var)) = spine_arg(shape, index) else {
                    continue;
                };
                let declared = if captured.contains(&index) {
                    declared_on(kernel, *var).with(RuntimeBounds::SYNC)
                } else {
                    declared_on(kernel, *var)
                };
                if !declared.contains(generic.bounds) {
                    failures.push(format!(
                        "{kernel:?}: `{}` parameter {param} is `{name}`, bounded {:?}, at scheme \
                         variable {var}, which declares only {declared:?}",
                        def.runtime_fn, generic.bounds
                    ));
                }
            }
        }
    }
    failures
}

/// Every declared bound no runtime generic carries.
pub fn stale_bounds(scan: &Scan) -> Vec<String> {
    let scanned = &scan.signatures;
    let mut failures = Vec::new();
    for &kernel in StdlibKernel::ALL {
        let declared = declared_union(kernel);
        if declared.is_empty() {
            continue;
        }
        let def = kernel.def();
        let Some(signatures) = scanned.get(def.runtime_fn) else {
            failures.push(format!(
                "{kernel:?}: declares {declared:?}, but `{}` is no runtime `pub fn`",
                def.runtime_fn
            ));
            continue;
        };
        let carried = signatures
            .iter()
            .flat_map(|signature| signature.generics.values())
            .filter(|generic| !generic.closure)
            .fold(RuntimeBounds::NONE, |acc, generic| acc.with(generic.bounds));
        for bound in RuntimeBounds::ALL {
            if declared.contains(bound) && !carried.contains(bound) {
                failures.push(format!(
                    "{kernel:?}: declares {bound:?}, but no generic of `{}` carries it",
                    def.runtime_fn
                ));
            }
        }
    }
    failures
}

/// Every generic runtime function a kernel calls that the bound scan cannot read.
///
/// The forward check passes over a kernel whose `runtime_fn` is no bare
/// `pub fn` (a method, a function a macro body defines). Such a function
/// spelled with type parameters anywhere in the runtime source carries bounds
/// the scan never reads.
pub fn unread_generics(scan: &Scan) -> Vec<String> {
    StdlibKernel::ALL
        .iter()
        .map(|kernel| kernel.def().runtime_fn)
        .filter(|name| !scan.signatures.contains_key(*name))
        .filter(|name| {
            scan.sources
                .iter()
                .any(|source| spells_generic_fn(source, name))
        })
        .map(|name| format!("`{name}`: a generic runtime function the bound scan cannot read"))
        .collect()
}

/// Whether `source` defines `fn name` with a type parameter or an `impl Trait` argument.
///
/// Reads the text from `fn name` to the body's opening brace, so a generic
/// spelled as `fn name<T>` or as `fn name(x: impl Clone)` is found alike.
pub fn spells_generic_fn(source: &str, name: &str) -> bool {
    let needle = format!("fn {name}");
    source.match_indices(&needle).any(|(at, _)| {
        let rest = source.get(at.saturating_add(needle.len())..).unwrap_or("");
        let header = rest.split('{').next().unwrap_or("");
        header.starts_with('<') || (header.starts_with('(') && header.contains("impl "))
    })
}

/// Kernels whose dedicated emitter spells a runtime call taking other than the kernel's arity of arguments.
///
/// Each row is the kernel, the parameter count every `cfg` variant of its
/// runtime function takes, and the rewrite its emitter performs. A row whose
/// count drifts from the runtime, or now equals the kernel's arity, is stale
/// and refused, so the list names exactly the rewritten calls.
pub const REWRITTEN_CALLS: &[(StdlibKernel, usize, &str)] = &[
    (
        StdlibKernel::TaskLoop,
        4,
        "the emitter appends the `Step` classifier closure",
    ),
    (
        StdlibKernel::TaskRetryWith,
        5,
        "the policy record is passed field by field",
    ),
    (
        StdlibKernel::DebugTodo,
        2,
        "lowering prepends the call's source location",
    ),
    (
        StdlibKernel::UiButton,
        3,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::UiLink,
        3,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::UiImage,
        3,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::UiPaddingEach,
        4,
        "the edges record is passed field by field",
    ),
    (
        StdlibKernel::BorderWidthEach,
        4,
        "the edges record is passed field by field",
    ),
    (
        StdlibKernel::BorderShadow,
        5,
        "the shadow record is passed field by field",
    ),
    (
        StdlibKernel::BorderInnerShadow,
        5,
        "the shadow record is passed field by field",
    ),
    (
        StdlibKernel::HtmlVoidNode,
        3,
        "the emitter passes an empty child list",
    ),
    (
        StdlibKernel::WebApp,
        7,
        "the app record is passed field by field with the store and path",
    ),
    (
        StdlibKernel::WebEmbed,
        7,
        "the app record is passed field by field with the store and path",
    ),
    (
        StdlibKernel::WebPageLink,
        4,
        "the route table renders the cfg record's `to` and `current`",
    ),
    (
        StdlibKernel::TerminalAppScreen,
        4,
        "the app record is passed field by field",
    ),
    (
        StdlibKernel::HtmlOnClick,
        2,
        "the emitter prepends the event name",
    ),
    (
        StdlibKernel::HtmlOnFocus,
        2,
        "the emitter prepends the event name",
    ),
    (
        StdlibKernel::HtmlOnBlur,
        2,
        "the emitter prepends the event name",
    ),
    (
        StdlibKernel::HtmlOnMouseOver,
        2,
        "the emitter prepends the event name",
    ),
    (
        StdlibKernel::HtmlOnMouseOut,
        2,
        "the emitter prepends the event name",
    ),
    (
        StdlibKernel::HtmlOnSubmit,
        2,
        "the emitter prepends the event name",
    ),
    (
        StdlibKernel::HtmlOnInput,
        2,
        "the emitter prepends the event name",
    ),
    (
        StdlibKernel::HtmlOnChange,
        2,
        "the emitter prepends the event name",
    ),
    (
        StdlibKernel::HtmlOnKeyDown,
        2,
        "the emitter prepends the event name",
    ),
    (
        StdlibKernel::HtmlOnKeyUp,
        2,
        "the emitter prepends the event name",
    ),
    (
        StdlibKernel::HtmlOnBool,
        2,
        "the emitter prepends the event name",
    ),
    (
        StdlibKernel::SubSubscribeWebSocket,
        2,
        "the literal kind selects one of four functions and is not passed",
    ),
    (
        StdlibKernel::InputText,
        5,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::InputMultiline,
        6,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::InputEmail,
        5,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::InputUsername,
        5,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::InputSearch,
        5,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::InputCurrentPassword,
        5,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::InputNewPassword,
        5,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::InputCheckbox,
        5,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::InputSlider,
        7,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::InputRadio,
        5,
        "the config record is passed field by field",
    ),
    (
        StdlibKernel::InputRadioRow,
        5,
        "the config record is passed field by field",
    ),
];

/// The runtime parameter count `kernel`'s call is rewritten to, when its emitter rewrites it.
fn rewritten_count(kernel: StdlibKernel) -> Option<usize> {
    REWRITTEN_CALLS
        .iter()
        .find(|(k, _, _)| *k == kernel)
        .map(|(_, count, _)| *count)
}

/// Every disagreement between a kernel's arity, as `arity_of` reads it, and its runtime function's parameter count.
///
/// A kernel is held to `arity_of(kernel)` parameters unless its call is
/// rewritten ([`REWRITTEN_CALLS`]), in which case it is held to the rewritten
/// count, and that count must differ from
/// its arity. A rewritten row whose runtime function the scan cannot read is
/// stale as well.
pub fn arity_disagreements(
    scanned: &BTreeMap<String, Vec<Signature>>,
    arity_of: impl Fn(StdlibKernel) -> usize,
) -> Vec<String> {
    let mut failures = Vec::new();
    for &kernel in StdlibKernel::ALL {
        let def = kernel.def();
        let arity = arity_of(kernel);
        let Some(signatures) = scanned.get(def.runtime_fn) else {
            if rewritten_count(kernel).is_some() {
                failures.push(format!(
                    "{kernel:?}: listed as rewritten, but `{}` is no runtime `pub fn`",
                    def.runtime_fn
                ));
            }
            continue;
        };
        let expected = match rewritten_count(kernel) {
            Some(count) if count == arity => {
                failures.push(format!(
                    "{kernel:?}: listed as rewritten to {count} parameters, its arity; drop the row"
                ));
                count
            }
            Some(count) => count,
            None => arity,
        };
        for signature in signatures {
            let taken = signature.params.len();
            if taken != expected {
                failures.push(format!(
                    "{kernel:?}: `{}` takes {taken} parameters, but the kernel's call passes \
                     {expected} (arity {arity})",
                    def.runtime_fn
                ));
            }
        }
    }
    failures
}
