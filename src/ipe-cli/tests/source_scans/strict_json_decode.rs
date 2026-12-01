//! No runtime production source reads JSON (or a JSON-shaped config text)
//! through a decoder that resolves a repeated object key by overwrite.
//!
//! Every runtime decode of JSON text goes through `json_text`, which reads the
//! text into the strict `JsonVal` tree (a key named twice in one object is a
//! typed refusal) before any typed decode. A `serde_json` text decoder, a
//! `serde_saphyr` or `toml` text decoder, axum's `Json` extractor, reqwest's
//! `Response::json`, sqlx's `Json` column type and a `jsonwebtoken` claims
//! decode into anything but `JsonVal` each keep the last of a repeated key
//! when the target is a map, a `serde_json::Value` or a `#[serde(flatten)]`
//! struct, so each is a site here. A site outside [`INVENTORY`] is refused,
//! and an inventoried count that no longer matches is refused too, so the
//! inventory cannot go stale.
//!
//! `str::parse` into a `serde_json` type is `serde_json::from_str`, so a
//! turbofish naming one is a site too; a `.parse()` whose target is only
//! inferred has no syntax to read and is outside this scan.
//!
//! A path counts through a `use` import, an `as` rename, a crate-root `::`
//! path, a glob import of a decoder's module, and a macro's tokens; code under
//! a `#[cfg(test)]` item, statement or expression, and every module file a
//! `#[cfg(test)] mod` declaration names, is not production and is not read.

use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::{Spacing, TokenStream, TokenTree};
use syn::visit::{self, Visit};
use syn::{Expr, ImplItem, Item, TraitItem};

use crate::cfg_scan::{cfg_test_only, expr_attrs, impl_item_attrs, item_attrs, trait_item_attrs};
use crate::source_tree::rust_sources;

/// The runtime crate's production source root, relative to this crate's manifest.
const RUNTIME_SRC: &str = "../runtime/rust/src";

/// The strict JSON text boundary: the one file that hands JSON text to
/// `serde_json` itself, always into the strict tree.
const BOUNDARY: &str = "json_text.rs";

/// The sites allowed outside [`BOUNDARY`], as (runtime-relative file, site
/// spelling, count), each with the proof it cannot resolve a repeated key by
/// overwrite.
const INVENTORY: &[(&str, &str, usize)] = &[
    // TOML text read through the strict tree's seed (`TreeParse`).
    ("config_decode.rs", "toml::Deserializer::new", 1),
    // YAML text read through the strict tree's seed (`TreeParse`).
    (
        "config_decode.rs",
        "serde_saphyr::with_deserializer_from_str_with_options",
        1,
    ),
    // A session-bindings wire read through a seed over `SessionCredential`,
    // a derived `deny_unknown_fields` struct with no map or flatten field:
    // serde's derive refuses a field named twice.
    ("revocation.rs", "serde_json::Deserializer::from_slice", 1),
    // The strict tree itself: the one definition the name `JsonVal` may stand
    // for.
    ("json_val.rs", STRICT_CLAIMS_SHADOW, 1),
];

/// A decoder family: its crate (first path segment) and whether a leaf
/// segment names one of its overwriting decoders.
struct Family {
    krate: &'static str,
    denied: fn(&str) -> bool,
}

/// Every family whose decoders this scan refuses, by crate.
const FAMILIES: &[Family] = &[
    Family {
        krate: "serde_json",
        denied: |leaf| {
            matches!(
                leaf,
                "from_str" | "from_slice" | "from_reader" | "Deserializer" | "StreamDeserializer"
            )
        },
    },
    Family {
        krate: "serde_saphyr",
        denied: |leaf| {
            leaf.starts_with("from_")
                || leaf.starts_with("with_deserializer")
                || leaf.starts_with("read")
                || leaf == "Deserializer"
        },
    },
    Family {
        krate: "toml",
        denied: |leaf| {
            matches!(
                leaf,
                "from_str" | "from_slice" | "Deserializer" | "ValueDeserializer"
            )
        },
    },
    Family {
        krate: "axum",
        denied: |leaf| leaf == "Json",
    },
    Family {
        krate: "sqlx",
        denied: |leaf| matches!(leaf, "Json" | "JsonValue"),
    },
    Family {
        krate: "reqwest",
        denied: |leaf| leaf == "json",
    },
    Family {
        krate: "jsonwebtoken",
        denied: |leaf| matches!(leaf, "decode" | "insecure_decode" | "dangerous"),
    },
];

/// The family of the path `segments`, when a segment names its crate and a
/// later segment names a denied decoder.
///
/// The crate may sit past the head: a module that re-exports a decoder crate
/// (`pub use serde_json;`) hands it on as `crate::m::serde_json::from_str`.
fn denied_family(segments: &[String]) -> Option<&'static Family> {
    segments.iter().enumerate().find_map(|(at, segment)| {
        let family = FAMILIES.iter().find(|f| f.krate == segment)?;
        segments
            .iter()
            .skip(at.saturating_add(1))
            .any(|leaf| (family.denied)(leaf))
            .then_some(family)
    })
}

/// The site spelling of a name that stands for [`STRICT_CLAIMS`]: a type
/// defined under it, or an import of something else renamed to it.
const STRICT_CLAIMS_SHADOW: &str = "<names>::JsonVal";

/// The heads a path to the crate's own strict tree starts with.
const CRATE_LOCAL_HEADS: [&str; 3] = ["crate", "super", "self"];

/// The methods that read text or a column into the type their turbofish names
/// (`str::parse` is `serde_json::from_str`; sqlx's `Row::try_get`/`get` of a
/// `serde_json` type is `serde_json::from_slice`), by the receiver label of
/// their site.
const TYPED_READS: [(&str, &str); 4] = [
    ("parse", "<str>"),
    ("try_get", "<row>"),
    ("get", "<row>"),
    ("try_get_unchecked", "<row>"),
];

/// The claims type a `jsonwebtoken::decode` may name: the strict tree.
const STRICT_CLAIMS: &str = "JsonVal";

/// One file's scan: its `use` names and the sites found.
#[derive(Default)]
struct Scan {
    /// Local name → the path it stands for, from every `use` in the file.
    imports: BTreeMap<String, Vec<String>>,
    /// Every site, by its resolved spelling.
    sites: BTreeMap<String, usize>,
    /// The file names `#[cfg(test)] mod` declarations name.
    test_mods: BTreeSet<String>,
}

impl Scan {
    /// The path `segments` with its first segment resolved through the file's
    /// imports; a leading `::` is dropped first.
    fn resolve(&self, segments: &[String]) -> Vec<String> {
        let trimmed: Vec<String> = segments
            .iter()
            .skip_while(|s| s.is_empty())
            .cloned()
            .collect();
        let Some((head, tail)) = trimmed.split_first() else {
            return trimmed;
        };
        if let Some(full) = self.imports.get(head) {
            return full.iter().chain(tail).cloned().collect();
        }
        trimmed
    }

    fn record(&mut self, resolved: &[String]) {
        *self.sites.entry(resolved.join("::")).or_insert(0) += 1;
    }

    /// Records the path `segments` when it names a denied decoder; a
    /// `jsonwebtoken::decode` whose turbofish names [`STRICT_CLAIMS`] is not a
    /// site.
    fn path(&mut self, segments: &[String], strict_claims: bool) {
        let resolved = self.resolve(segments);
        let Some(family) = denied_family(&resolved) else {
            return;
        };
        let strict_decode = family.krate == "jsonwebtoken"
            && strict_claims
            && resolved.last().is_some_and(|leaf| leaf == "decode");
        if !strict_decode {
            self.record(&resolved);
        }
    }

    /// Learns the names `tree` imports under `prefix`, recording a glob of a
    /// family crate or module and an import of a denied decoder as sites.
    fn use_tree(&mut self, prefix: &mut Vec<String>, tree: &syn::UseTree) {
        match tree {
            syn::UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.use_tree(prefix, &p.tree);
                prefix.pop();
            }
            syn::UseTree::Name(n) => self.import(prefix, &n.ident.to_string(), None),
            syn::UseTree::Rename(r) => {
                self.import(prefix, &r.ident.to_string(), Some(r.rename.to_string()));
            }
            syn::UseTree::Glob(_) => {
                let full = self.resolve(prefix);
                if full
                    .first()
                    .is_some_and(|head| FAMILIES.iter().any(|f| f.krate == head))
                {
                    let mut glob = full;
                    glob.push("*".to_owned());
                    self.record(&glob);
                }
            }
            syn::UseTree::Group(g) => {
                for item in &g.items {
                    self.use_tree(prefix, item);
                }
            }
        }
    }

    fn import(&mut self, prefix: &[String], name: &str, rename: Option<String>) {
        let mut segments = prefix.to_vec();
        if name != "self" {
            segments.push(name.to_owned());
        }
        let full = self.resolve(&segments);
        let local =
            rename.unwrap_or_else(|| segments.last().cloned().unwrap_or_else(|| name.to_owned()));
        let is_jwt_decode = full.first().is_some_and(|h| h == "jsonwebtoken")
            && full.last().is_some_and(|l| l == "decode");
        if denied_family(&full).is_some() && !is_jwt_decode {
            self.record(&full);
        }
        if local == STRICT_CLAIMS && full.last().is_none_or(|l| l != STRICT_CLAIMS) {
            self.record(&[STRICT_CLAIMS_SHADOW.to_owned()]);
        }
        if local != "_" {
            self.imports.insert(local, full);
        }
    }

    /// Every `a::b::c` ident run in `tokens`, recorded as a path.
    fn tokens(&mut self, tokens: TokenStream) {
        let mut run: Vec<String> = Vec::new();
        let mut colons = 0usize;
        let flush = |scan: &mut Self, run: &mut Vec<String>| {
            if !run.is_empty() {
                scan.path(run, false);
            }
            run.clear();
        };
        for tree in tokens {
            match tree {
                TokenTree::Ident(ident) => {
                    if colons != 2 {
                        flush(self, &mut run);
                    }
                    colons = 0;
                    run.push(ident.to_string().trim_start_matches("r#").to_owned());
                }
                TokenTree::Punct(p) if p.as_char() == ':' => {
                    colons = if p.spacing() == Spacing::Joint {
                        1
                    } else {
                        colons + 1
                    };
                }
                TokenTree::Group(g) => {
                    flush(self, &mut run);
                    colons = 0;
                    self.tokens(g.stream());
                }
                TokenTree::Punct(_) | TokenTree::Literal(_) => {
                    flush(self, &mut run);
                    colons = 0;
                }
            }
        }
        flush(self, &mut run);
    }
}

/// The idents of `path`, with an empty first segment for a leading `::`.
fn segments_of(path: &syn::Path) -> Vec<String> {
    let lead = path.leading_colon.as_ref().map(|_| String::new());
    lead.into_iter()
        .chain(path.segments.iter().map(|s| s.ident.to_string()))
        .collect()
}

/// Whether the last segment of `path` carries a turbofish naming
/// [`STRICT_CLAIMS`] as its one type argument, through a crate-local path or
/// an import of one; a bare name nothing imports could be a local alias.
fn names_strict_claims(scan: &Scan, path: &syn::Path) -> bool {
    let Some(last) = path.segments.last() else {
        return false;
    };
    let syn::PathArguments::AngleBracketed(args) = &last.arguments else {
        return false;
    };
    let mut types = args.args.iter();
    let one = types.next();
    let first_is_strict = matches!(one, Some(syn::GenericArgument::Type(syn::Type::Path(t)))
    if t.qself.is_none() && {
        let resolved = scan.resolve(&segments_of(&t.path));
        resolved.len() >= 2
            && resolved.last().is_some_and(|s| s == STRICT_CLAIMS)
            && resolved
                .first()
                .is_some_and(|head| CRATE_LOCAL_HEADS.contains(&head.as_str()))
    });
    first_is_strict && types.next().is_none()
}

impl<'ast> Visit<'ast> for Scan {
    fn visit_item(&mut self, item: &'ast Item) {
        if cfg_test_only(item_attrs(item)) {
            if let Item::Mod(m) = item
                && m.content.is_none()
            {
                self.test_mods.insert(m.ident.to_string());
            }
            return;
        }
        // `syn::Item` is non-exhaustive; a kind that defines no type name
        // cannot shadow the strict tree.
        let defined = match item {
            Item::Type(i) => Some(&i.ident),
            Item::Struct(i) => Some(&i.ident),
            Item::Enum(i) => Some(&i.ident),
            Item::Union(i) => Some(&i.ident),
            Item::Trait(i) => Some(&i.ident),
            Item::TraitAlias(i) => Some(&i.ident),
            _ => None,
        };
        if defined.is_some_and(|ident| ident == STRICT_CLAIMS) {
            self.record(&[STRICT_CLAIMS_SHADOW.to_owned()]);
        }
        visit::visit_item(self, item);
    }

    fn visit_item_extern_crate(&mut self, item: &'ast syn::ItemExternCrate) {
        let rename = item.rename.as_ref().map(|(_, ident)| ident.to_string());
        self.import(&[], &item.ident.to_string(), rename);
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        let mut prefix = Vec::new();
        if item.leading_colon.is_some() {
            prefix.push(String::new());
        }
        self.use_tree(&mut prefix, &item.tree);
    }

    fn visit_impl_item(&mut self, item: &'ast ImplItem) {
        if !cfg_test_only(impl_item_attrs(item)) {
            visit::visit_impl_item(self, item);
        }
    }

    fn visit_trait_item(&mut self, item: &'ast TraitItem) {
        if !cfg_test_only(trait_item_attrs(item)) {
            visit::visit_trait_item(self, item);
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

    fn visit_arm(&mut self, arm: &'ast syn::Arm) {
        if !cfg_test_only(&arm.attrs) {
            visit::visit_arm(self, arm);
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr) {
        if cfg_test_only(expr_attrs(expr)) {
            return;
        }
        if let Expr::MethodCall(call) = expr
            && call.method == "json"
            && call.args.is_empty()
        {
            self.record(&["<response>".to_owned(), "json".to_owned()]);
        }
        if let Expr::MethodCall(call) = expr
            && let Some(receiver) = TYPED_READS
                .iter()
                .find_map(|(method, receiver)| (call.method == method).then_some(*receiver))
            && let Some(turbofish) = &call.turbofish
        {
            for arg in &turbofish.args {
                if let syn::GenericArgument::Type(syn::Type::Path(t)) = arg {
                    let resolved = self.resolve(&segments_of(&t.path));
                    if resolved.first().is_some_and(|head| head == "serde_json") {
                        let mut site = vec![receiver.to_owned(), call.method.to_string()];
                        site.extend(resolved);
                        self.record(&site);
                    }
                }
            }
        }
        // `<serde_json::Value as FromStr>::from_str(s)`: the decoder crate sits
        // in the qualified self type, the call in the trait path.
        if let Expr::Path(p) = expr
            && let Some(qself) = &p.qself
            && let syn::Type::Path(t) = qself.ty.as_ref()
            && p.path
                .segments
                .last()
                .is_some_and(|s| s.ident == "from_str")
        {
            let resolved = self.resolve(&segments_of(&t.path));
            if resolved.first().is_some_and(|head| head == "serde_json") {
                let mut site = resolved;
                site.push("from_str".to_owned());
                self.record(&site);
            }
        }
        visit::visit_expr(self, expr);
    }

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let strict_claims = names_strict_claims(self, path);
        self.path(&segments_of(path), strict_claims);
        visit::visit_path(self, path);
    }

    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        self.tokens(mac.tokens.clone());
        visit::visit_macro(self, mac);
    }
}

/// The sites of `source`, and the module names it declares test-only; an
/// unparsable source fails the scan rather than being skipped.
fn scan_source(name: &str, source: &str) -> (BTreeMap<String, usize>, BTreeSet<String>) {
    let parsed = syn::parse_file(source);
    let failure = parsed.as_ref().err().map(ToString::to_string);
    assert!(failure.is_none(), "{name} does not parse: {failure:?}");
    let Ok(file) = parsed else {
        return (BTreeMap::new(), BTreeSet::new());
    };
    let mut scan = Scan::default();
    if !cfg_test_only(&file.attrs) {
        scan.visit_file(&file);
    }
    (scan.sites, scan.test_mods)
}

/// The module files a parent's `#[cfg(test)] mod name;` declares: `name.rs`
/// beside a `mod.rs`/`lib.rs` parent, else under the parent's own directory.
fn test_module_files(parent: &str, mods: &BTreeSet<String>) -> Vec<String> {
    let (dir, stem) = match parent.rsplit_once('/') {
        Some((dir, file)) => (format!("{dir}/"), file.trim_end_matches(".rs")),
        None => (String::new(), parent.trim_end_matches(".rs")),
    };
    let base = if matches!(stem, "mod" | "lib" | "main") {
        dir
    } else {
        format!("{dir}{stem}/")
    };
    mods.iter()
        .flat_map(|m| [format!("{base}{m}.rs"), format!("{base}{m}/mod.rs")])
        .collect()
}

/// Every production site of `sources`, as (file, spelling) → count, outside
/// [`BOUNDARY`] and every test-only module file.
fn production_sites(sources: &[(String, String)]) -> BTreeMap<(String, String), usize> {
    let scanned: Vec<(String, BTreeMap<String, usize>, BTreeSet<String>)> = sources
        .iter()
        .map(|(name, text)| {
            let (sites, mods) = scan_source(name, text);
            (name.clone(), sites, mods)
        })
        .collect();
    let test_files: BTreeSet<String> = scanned
        .iter()
        .flat_map(|(name, _, mods)| test_module_files(name, mods))
        .collect();
    scanned
        .into_iter()
        .filter(|(name, _, _)| name != BOUNDARY && !test_files.contains(name))
        .flat_map(|(name, sites, _)| {
            sites
                .into_iter()
                .map(move |(spelling, n)| ((name.clone(), spelling), n))
        })
        .collect()
}

/// The runtime's production source, checked to hold the files the scan pins.
fn runtime_sources() -> Vec<(String, String)> {
    let root = e2e_support::manifest_dir!().join(RUNTIME_SRC);
    let sources = rust_sources(&root);
    for pinned in [
        BOUNDARY,
        "config_decode.rs",
        "revocation.rs",
        "jwt.rs",
        "web/mod.rs",
    ] {
        assert!(
            sources.iter().any(|(name, _)| name == pinned),
            "the source walk did not read {pinned}"
        );
    }
    sources
}

/// The production sites of one synthetic file `lib.rs`.
fn sites_of(source: &str) -> BTreeMap<String, usize> {
    production_sites(&[("lib.rs".to_owned(), source.to_owned())])
        .into_iter()
        .map(|((_, spelling), n)| (spelling, n))
        .collect()
}

#[test]
fn every_runtime_json_decode_site_is_strict_or_inventoried() {
    let found = production_sites(&runtime_sources());
    let inventory: BTreeMap<(String, String), usize> = INVENTORY
        .iter()
        .map(|(file, spelling, n)| (((*file).to_owned(), (*spelling).to_owned()), *n))
        .collect();
    let unlisted: Vec<_> = found
        .iter()
        .filter(|(key, n)| inventory.get(*key) != Some(*n))
        .collect();
    assert!(
        unlisted.is_empty(),
        "a runtime JSON decode site that can keep the last of a repeated key; \
         route it through `crate::json_text`: {unlisted:?}"
    );
    let stale: Vec<_> = inventory
        .iter()
        .filter(|(key, n)| found.get(*key) != Some(*n))
        .collect();
    assert!(
        stale.is_empty(),
        "an inventoried site no longer matches: {stale:?}"
    );
}

#[test]
fn each_overwriting_decoder_spelling_is_a_site() {
    for (source, spelling) in [
        (
            "fn f() { let _ = serde_json::from_str::<V>(s); }",
            "serde_json::from_str",
        ),
        (
            "fn f() { let _ = ::serde_json::from_slice::<V>(b); }",
            "serde_json::from_slice",
        ),
        (
            "fn f() { let _ = serde_json::from_reader(r); }",
            "serde_json::from_reader",
        ),
        (
            "fn f() { let _ = serde_json::Deserializer::from_str(s); }",
            "serde_json::Deserializer::from_str",
        ),
        (
            "fn f() { let _ = toml::from_str::<V>(s); }",
            "toml::from_str",
        ),
        (
            "fn f() { let _ = serde_saphyr::from_str_with_options::<V>(s, o); }",
            "serde_saphyr::from_str_with_options",
        ),
        (
            "fn f() { let _ = serde_saphyr::read(r); }",
            "serde_saphyr::read",
        ),
        ("async fn h(axum::Json(b): axum::Json<V>) {}", "axum::Json"),
        (
            "async fn h(b: axum::extract::Json<V>) {}",
            "axum::extract::Json",
        ),
        ("fn f(c: sqlx::types::Json<V>) {}", "sqlx::types::Json"),
        (
            "fn f() { let _ = jsonwebtoken::decode::<V>(t, k, v); }",
            "jsonwebtoken::decode",
        ),
        (
            "fn f() { let _ = jsonwebtoken::decode(t, k, v); }",
            "jsonwebtoken::decode",
        ),
        (
            "fn f() { let _ = jsonwebtoken::dangerous::insecure_decode::<V>(t); }",
            "jsonwebtoken::dangerous::insecure_decode",
        ),
        (
            "async fn f() { let _ = r.json::<V>().await; }",
            "<response>::json",
        ),
        (
            "fn f() { m!(serde_json::from_str(s)); }",
            "serde_json::from_str",
        ),
        (
            "use serde_json::Value; fn f() { let _ = s.parse::<Value>(); }",
            "<str>::parse::serde_json::Value",
        ),
        (
            "fn f() { let _ = <serde_json::Value as FromStr>::from_str(s); }",
            "serde_json::Value::from_str",
        ),
        (
            "fn f() { let _ = row.try_get::<serde_json::Value, _>(0); }",
            "<row>::try_get::serde_json::Value",
        ),
        (
            "fn f() { let _ = row.get::<sqlx::types::JsonValue, _>(0); }",
            "sqlx::types::JsonValue",
        ),
        (
            "fn f() { let _ = reqwest::Response::json::<V>(r); }",
            "reqwest::Response::json",
        ),
        (
            "fn f() { let _ = crate::reexport::serde_json::from_str::<V>(s); }",
            "crate::reexport::serde_json::from_str",
        ),
        (
            "extern crate serde_json as sj; fn f() { let _ = sj::from_str::<V>(s); }",
            "serde_json::from_str",
        ),
        (
            "use serde_json::Value as JsonVal; fn f() { jsonwebtoken::decode::<JsonVal>(t, k, v); }",
            "jsonwebtoken::decode",
        ),
        (
            "type JsonVal = serde_json::Value; fn f() { jsonwebtoken::decode::<JsonVal>(t, k, v); }",
            "jsonwebtoken::decode",
        ),
        ("type JsonVal = serde_json::Value;", STRICT_CLAIMS_SHADOW),
        ("use serde_json::Value as JsonVal;", STRICT_CLAIMS_SHADOW),
    ] {
        assert!(
            sites_of(source).contains_key(spelling),
            "{source} names {spelling}: {:?}",
            sites_of(source)
        );
    }
}

#[test]
fn an_import_rename_or_glob_is_followed() {
    let imported = sites_of("use serde_json::from_str; fn f() { let _ = from_str::<V>(s); }");
    assert_eq!(
        imported.get("serde_json::from_str"),
        Some(&2),
        "{imported:?}"
    );
    let renamed = sites_of("use serde_json as sj; fn f() { let _ = sj::from_slice::<V>(b); }");
    assert!(
        renamed.contains_key("serde_json::from_slice"),
        "{renamed:?}"
    );
    let grouped = sites_of("use serde_json::{Value, from_str as parse}; fn f() { parse(s); }");
    assert_eq!(grouped.get("serde_json::from_str"), Some(&2), "{grouped:?}");
    let glob = sites_of("use serde_json::*; fn f() {}");
    assert!(glob.contains_key("serde_json::*"), "{glob:?}");
    let jwt = sites_of("use jsonwebtoken::decode; fn f() { decode::<Value>(t, k, v); }");
    assert_eq!(jwt.get("jsonwebtoken::decode"), Some(&1), "{jwt:?}");
}

#[test]
fn strict_reads_and_test_code_are_not_sites() {
    for source in [
        "fn f() { let _ = crate::json_text::from_str::<V>(s); }",
        "fn f() { let _ = serde_json::from_value::<V>(v); let _ = serde_json::to_string(&v); }",
        "use crate::json_val::JsonVal; use jsonwebtoken::decode; fn f() { decode::<JsonVal>(t, k, v); }",
        "use super::{JsonMap, JsonVal}; fn f() { jsonwebtoken::decode::<JsonVal>(t, k, v); }",
        "fn f() { jsonwebtoken::decode::<crate::json_val::JsonVal>(t, k, v); }",
        "fn f() { let s = \"serde_json::from_str\"; } // serde_json::from_str",
        "#[cfg(test)] mod tests { fn f() { serde_json::from_str::<V>(s); } }",
        "fn f() { #[cfg(test)] let _ = serde_json::from_str::<V>(s); }",
        "fn f() { let _ = req.json(&body); }",
    ] {
        let sites = sites_of(source);
        assert!(sites.is_empty(), "{source}: {sites:?}");
    }
}

#[test]
fn a_test_only_module_file_is_not_read_and_a_production_one_is() {
    let decode = "fn f() { serde_json::from_str::<V>(s); }";
    let sources = [
        (
            "web/mod.rs".to_owned(),
            "#[cfg(test)] mod t; mod p;".to_owned(),
        ),
        ("web/t.rs".to_owned(), decode.to_owned()),
        ("web/p.rs".to_owned(), decode.to_owned()),
    ];
    let files: BTreeSet<String> = production_sites(&sources)
        .into_keys()
        .map(|(file, _)| file)
        .collect();
    assert_eq!(files, BTreeSet::from(["web/p.rs".to_owned()]));
}
