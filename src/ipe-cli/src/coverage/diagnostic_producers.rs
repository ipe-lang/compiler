//! Which diagnostic codes the shipped compiler can raise.
//!
//! The only table is the one `diagnostic.rs` already holds: its code-map
//! `match` arms, read from the syntax tree, say which variant or
//! `CompilerBug` tag carries which code. A code is produced when some
//! production file under `src/` names that variant or tag outside a pattern,
//! or prints the code as `[IPE-XXXX]` itself (as the message catalog does).
//!
//! A code belongs to one of those two forms. Hand-written text printing a code a
//! variant carries borrows that variant's page for another refusal.
//!
//! An arm, a file, or a tree that cannot be read leaves no code provably
//! produced.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};

use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};

use crate::coverage::diagnostic_surface::is_valid_wire;
use crate::coverage::source_tree::{TreeRefusal, for_each_source};

/// The crate that declares the diagnostic enums, as other crates name it.
const SHARED_CRATE: &str = "ipe_diagnostics";

/// Its directory: it declares the targets and words codes in its own prose.
const SHARED_CRATE_DIR: &str = "compiler/diagnostics";

/// Why production of a code cannot be judged.
#[derive(Debug)]
pub enum ProducerRefusal {
    /// The source tree could not be read whole.
    Tree(TreeRefusal),
    /// One required file could not be read.
    Read {
        file: PathBuf,
        error: std::io::Error,
    },
    /// A file is over a scan ceiling or does not parse.
    Parse {
        file: PathBuf,
        error: panic_scan::ScanError,
    },
    /// A code-map function or arm has a shape this reader does not resolve.
    CodeMap(String),
}

impl fmt::Display for ProducerRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tree(refusal) => write!(f, "{refusal}"),
            Self::Read { file, error } => {
                write!(f, "source {} is unreadable ({error})", file.display())
            }
            Self::Parse { file, error } => {
                write!(f, "source {} does not parse ({error})", file.display())
            }
            Self::CodeMap(why) => write!(f, "the code map cannot be resolved: {why}"),
        }
    }
}

impl std::error::Error for ProducerRefusal {}

/// What the shipped sources say about the codes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Production {
    /// Codes some production file raises.
    pub raised: BTreeSet<String>,
    /// Codes a code map gives a variant and hand-written text also prints.
    pub borrowed: BTreeSet<String>,
}

/// The codes the shipped sources raise, and those hand-written text borrows.
///
/// `src_root` is the tree of shipped sources, `map_file` the file declaring the
/// code maps, and `catalog` the message catalog.
///
/// # Errors
///
/// A [`ProducerRefusal`] when any of them cannot be read whole and resolved.
pub(super) fn produced_codes(
    src_root: &Path,
    map_file: &Path,
    catalog: &Path,
) -> Result<Production, ProducerRefusal> {
    let map = read_code_map(map_file)?;

    let mut files: Vec<(PathBuf, Option<PathBuf>, FileFacts)> = Vec::new();
    let mut refused: Option<ProducerRefusal> = None;
    for_each_source(src_root, panic_scan::Want::RustFiles, |path, src| {
        let rel = path.strip_prefix(src_root).unwrap_or(path);
        if refused.is_some()
            || panic_scan::is_test_path(rel)
            || rel.components().any(|c| c.as_os_str() == "benches")
        {
            return;
        }
        match panic_scan::with_parsed(src, file_facts) {
            Ok(facts) => files.push((path.to_path_buf(), crate_dir(path, src_root), facts)),
            Err(error) => {
                refused = Some(ProducerRefusal::Parse {
                    file: path.to_path_buf(),
                    error,
                });
            }
        }
    })
    .map_err(ProducerRefusal::Tree)?;
    if let Some(refusal) = refused {
        return Err(refusal);
    }

    let test_modules: Vec<PathBuf> = files
        .iter()
        .flat_map(|(path, _, facts)| {
            facts
                .test_mods
                .iter()
                .flat_map(move |(name, at)| module_files(path, name, at.as_deref()))
        })
        .collect();
    let mut declared: BTreeMap<&Path, BTreeSet<&str>> = BTreeMap::new();
    for (_, dir, facts) in &files {
        if let Some(dir) = dir
            && !dir.ends_with(SHARED_CRATE_DIR)
        {
            declared
                .entry(dir.as_path())
                .or_default()
                .extend(facts.enums.iter().map(String::as_str));
        }
    }

    let mut raised = BTreeSet::new();
    let mut printed = BTreeSet::new();
    let none = BTreeSet::new();
    for (path, dir, facts) in &files {
        if test_modules.iter().any(|module| path.starts_with(module)) {
            continue;
        }
        let own = dir
            .as_deref()
            .and_then(|dir| declared.get(dir))
            .unwrap_or(&none);
        facts.raised(&map, own, &mut raised);
        if !dir
            .as_deref()
            .is_some_and(|d| d.ends_with(SHARED_CRATE_DIR))
        {
            for text in &facts.strings {
                bracketed_codes(text, &mut printed);
            }
        }
    }

    let text = std::fs::read_to_string(catalog).map_err(|error| ProducerRefusal::Read {
        file: catalog.to_path_buf(),
        error,
    })?;
    bracketed_codes(&text, &mut printed);
    let borrowed = printed
        .iter()
        .filter(|wire| map.values().any(|mapped| mapped == *wire))
        .cloned()
        .collect();
    raised.append(&mut printed);
    Ok(Production { raised, borrowed })
}

/// Every `[IPE-XXXX]` in `text`.
fn bracketed_codes(text: &str, found: &mut BTreeSet<String>) {
    for part in text.split('[').skip(1) {
        if let Some((wire, _)) = part.split_once(']')
            && is_valid_wire(wire)
        {
            found.insert(wire.to_owned());
        }
    }
}

/// The directory of the crate holding `file`, looking no higher than `root`.
fn crate_dir(file: &Path, root: &Path) -> Option<PathBuf> {
    file.ancestors()
        .skip(1)
        .take_while(|dir| dir.starts_with(root))
        .find(|dir| dir.join("Cargo.toml").is_file())
        .map(Path::to_path_buf)
}

/// The files that make up module `name` declared in `file`.
fn module_files(file: &Path, name: &str, at: Option<&str>) -> Vec<PathBuf> {
    let Some(parent) = file.parent() else {
        return Vec::new();
    };
    if let Some(at) = at {
        return vec![parent.join(at)];
    }
    let is_root = file
        .file_name()
        .is_some_and(|f| f == "lib.rs" || f == "main.rs" || f == "mod.rs");
    let dir = match file.file_stem() {
        Some(stem) if !is_root => parent.join(stem),
        _ => parent.to_path_buf(),
    };
    vec![dir.join(format!("{name}.rs")), dir.join(name)]
}

// ── code map ──────────────────────────────────────────────────────────────────

/// What a code-map arm matches on.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Key {
    /// An enum variant, as `(enum, variant)`.
    Variant(String, String),
    /// A `CompilerBug` `where_` tag.
    Tag(String),
}

/// The one wire code each key carries.
type CodeMap = BTreeMap<Key, String>;

/// The code map declared by `Diagnostic::code` and the functions it delegates to.
fn read_code_map(map_file: &Path) -> Result<CodeMap, ProducerRefusal> {
    let text = std::fs::read_to_string(map_file).map_err(|error| ProducerRefusal::Read {
        file: map_file.to_path_buf(),
        error,
    })?;
    panic_scan::with_parsed(&text, code_map)
        .map_err(|error| ProducerRefusal::Parse {
            file: map_file.to_path_buf(),
            error,
        })?
        .map_err(ProducerRefusal::CodeMap)
}

/// Resolve the code map of a parsed `diagnostic.rs`.
fn code_map(file: &syn::File) -> Result<CodeMap, String> {
    let mut walk = MapWalk {
        fns: BTreeMap::new(),
        open: Vec::new(),
        map: CodeMap::new(),
    };
    let mut entry = None;
    for item in &file.items {
        match item {
            syn::Item::Fn(f) => {
                walk.fns.insert(f.sig.ident.to_string(), f);
            }
            syn::Item::Impl(i) if i.trait_.is_none() && type_name(&i.self_ty) == "Diagnostic" => {
                for member in &i.items {
                    if let syn::ImplItem::Fn(f) = member
                        && f.sig.ident == "code"
                    {
                        entry = Some(&f.block);
                    }
                }
            }
            _ => {}
        }
    }
    let entry = entry.ok_or_else(|| "`Diagnostic::code` is not declared".to_owned())?;
    walk.function(entry)?;
    Ok(walk.map)
}

/// The last path segment of a type, or nothing for a type that is not a path.
fn type_name(ty: &syn::Type) -> String {
    match ty {
        syn::Type::Path(p) => p
            .path
            .segments
            .last()
            .map(|s| s.ident.to_string())
            .unwrap_or_default(),
        _ => String::new(),
    }
}

/// The traversal of the code-map functions.
struct MapWalk<'ast> {
    fns: BTreeMap<String, &'ast syn::ItemFn>,
    open: Vec<String>,
    map: CodeMap,
}

impl MapWalk<'_> {
    /// Resolve the tail expression of a code-map function.
    fn function(&mut self, block: &syn::Block) -> Result<(), String> {
        self.body(tail(block)?, &[])
    }

    /// Resolve an expression that yields the code for `keys`.
    fn body(&mut self, expr: &syn::Expr, keys: &[Key]) -> Result<(), String> {
        match expr {
            syn::Expr::Match(m) => {
                let over_tags = m.arms.iter().any(|arm| is_str_pattern(&arm.pat));
                for arm in &m.arms {
                    let keys = pattern_keys(&arm.pat, over_tags)?;
                    self.body(&arm.body, &keys)?;
                }
                Ok(())
            }
            syn::Expr::Path(p) => {
                let wire = p
                    .path
                    .segments
                    .last()
                    .map(|s| s.ident.to_string())
                    .and_then(|ident| ident.strip_prefix("IPE_").map(|n| format!("IPE-{n}")))
                    .filter(|wire| is_valid_wire(wire))
                    .ok_or_else(|| "an arm names something that is not a code".to_owned())?;
                if keys.is_empty() {
                    return Err(format!("{wire} is returned outside any arm"));
                }
                for key in keys {
                    if let Some(other) = self.map.insert(key.clone(), wire.clone())
                        && other != wire
                    {
                        return Err(format!("one arm key carries both {other} and {wire}"));
                    }
                }
                Ok(())
            }
            syn::Expr::Block(b) => self.body(tail(&b.block)?, keys),
            syn::Expr::Return(r) => {
                let inner = r.expr.as_deref();
                let inner = inner.ok_or_else(|| "a code-map arm returns nothing".to_owned())?;
                self.body(inner, keys)
            }
            syn::Expr::Call(call) => self.call(call, keys),
            _ => Err("a code-map arm has an unrecognised body".to_owned()),
        }
    }

    /// Resolve a family wrapper (`in_*`) or a delegation to another map function.
    fn call(&mut self, call: &syn::ExprCall, keys: &[Key]) -> Result<(), String> {
        let name = match call.func.as_ref() {
            syn::Expr::Path(p) => p.path.get_ident().map(ToString::to_string),
            _ => None,
        }
        .ok_or_else(|| "a code-map arm calls something unnamed".to_owned())?;
        if name.starts_with("in_") {
            return match call.args.first() {
                Some(arg) if call.args.len() == 1 => self.body(arg, keys),
                _ => Err(format!("`{name}` does not wrap one code")),
            };
        }
        if self.open.contains(&name) {
            return Ok(());
        }
        let item = *self
            .fns
            .get(&name)
            .ok_or_else(|| format!("`{name}` is not a function of the map file"))?;
        self.open.push(name);
        let resolved = self.function(&item.block);
        self.open.pop();
        resolved
    }
}

/// The value a block ends with.
fn tail(block: &syn::Block) -> Result<&syn::Expr, String> {
    match block.stmts.last() {
        Some(syn::Stmt::Expr(expr, None)) => Ok(expr),
        _ => Err("a code-map block has no tail expression".to_owned()),
    }
}

/// Whether `pat` matches string literals.
const fn is_str_pattern(pat: &syn::Pat) -> bool {
    matches!(pat, syn::Pat::Lit(l) if matches!(l.lit, syn::Lit::Str(_)))
}

/// The keys an arm pattern matches. A `_` is a key only in the tag map, where it
/// stands for every unrecognised `CompilerBug` tag.
fn pattern_keys(pat: &syn::Pat, over_tags: bool) -> Result<Vec<Key>, String> {
    let unresolved = || "an arm pattern names no variant or tag".to_owned();
    match pat {
        syn::Pat::Or(or) => {
            let mut keys = Vec::new();
            for case in &or.cases {
                keys.extend(pattern_keys(case, over_tags)?);
            }
            Ok(keys)
        }
        syn::Pat::Paren(p) => pattern_keys(&p.pat, over_tags),
        syn::Pat::Path(p) => variant_key(&p.path).ok_or_else(unresolved),
        syn::Pat::Struct(p) => variant_key(&p.path).ok_or_else(unresolved),
        // `Outer(Inner::Narrow)` tells codes apart by the inner variant.
        syn::Pat::TupleStruct(p) => match p.elems.first().map(|only| pattern_keys(only, false)) {
            Some(Ok(inner)) if p.elems.len() == 1 => Ok(inner),
            _ => variant_key(&p.path).ok_or_else(unresolved),
        },
        syn::Pat::Lit(l) => match &l.lit {
            syn::Lit::Str(tag) => Ok(vec![Key::Tag(tag.value())]),
            _ => Err(unresolved()),
        },
        syn::Pat::Wild(_) if over_tags => Ok(vec![Key::Variant(
            "Diagnostic".to_owned(),
            "CompilerBug".to_owned(),
        )]),
        _ => Err(unresolved()),
    }
}

/// The variant a pattern path names; `Self` is `Diagnostic`, the one impl whose
/// code map matches on it.
fn variant_key(path: &syn::Path) -> Option<Vec<Key>> {
    let mut segments = path.segments.iter().rev();
    let variant = segments.next()?.ident.to_string();
    let mut owner = segments.next()?.ident.to_string();
    if owner == "Self" {
        "Diagnostic".clone_into(&mut owner);
    }
    Some(vec![Key::Variant(owner, variant)])
}

// ── producers ─────────────────────────────────────────────────────────────────

/// What one production file names outside test code and patterns.
#[derive(Default)]
struct FileFacts {
    /// `(owner, name, written from the shared crate's root)` of each path.
    paths: Vec<(String, String, bool)>,
    /// Single-segment paths.
    names: BTreeSet<String>,
    /// String literals, attributes excluded.
    strings: Vec<String>,
    /// Enums the file declares.
    enums: BTreeSet<String>,
    /// `use .. as` renames: local name to imported name.
    renames: BTreeMap<String, String>,
    /// Variants imported bare: local name to `(enum, variant)`.
    variants: BTreeMap<String, (String, String)>,
    /// Enums imported with `*`.
    globs: BTreeSet<String>,
    /// Local names imported from the shared crate.
    shared: BTreeSet<String>,
    /// Out-of-line test modules: name and `#[path]`.
    test_mods: Vec<(String, Option<String>)>,
}

impl FileFacts {
    /// Add the code of every mapped variant and tag this file names. `own` holds
    /// the enum names its crate declares, which shadow the shared ones.
    fn raised(&self, map: &CodeMap, own: &BTreeSet<&str>, found: &mut BTreeSet<String>) {
        let mut add = |local: &str, owner: &str, variant: &str, rooted: bool| {
            let shared = rooted || self.shared.contains(local);
            if !shared && own.contains(owner) {
                return;
            }
            if let Some(code) = map.get(&Key::Variant(owner.to_owned(), variant.to_owned())) {
                found.insert(code.clone());
            }
        };
        for (local, variant, rooted) in &self.paths {
            let owner = self.renames.get(local).unwrap_or(local);
            add(local, owner, variant, *rooted);
        }
        for name in &self.names {
            if let Some((owner, variant)) = self.variants.get(name) {
                add(name, owner, variant, false);
            }
            for owner in &self.globs {
                add(owner, owner, name, false);
            }
        }
        for text in &self.strings {
            if let Some(code) = map.get(&Key::Tag(text.clone())) {
                found.insert(code.clone());
            }
        }
    }
}

/// The facts of one parsed file.
fn file_facts(file: &syn::File) -> FileFacts {
    let mut visitor = Producers::default();
    if !panic_scan::attrs_test_only(&file.attrs) {
        visitor.visit_file(file);
    }
    visitor.facts
}

/// The walk over one file's production code.
#[derive(Default)]
struct Producers {
    self_types: Vec<String>,
    facts: FileFacts,
}

impl Producers {
    /// Record one `use` tree reached through `prefix`.
    fn import(&mut self, tree: &syn::UseTree, prefix: &mut Vec<String>) {
        match tree {
            syn::UseTree::Path(p) => {
                prefix.push(p.ident.to_string());
                self.import(&p.tree, prefix);
                prefix.pop();
            }
            syn::UseTree::Name(n) => {
                let name = n.ident.to_string();
                self.leaf(&name, &name, prefix);
            }
            syn::UseTree::Rename(r) => {
                self.leaf(&r.rename.to_string(), &r.ident.to_string(), prefix);
            }
            syn::UseTree::Glob(_) => {
                if let Some(owner) = prefix.last() {
                    self.facts.globs.insert(owner.clone());
                }
            }
            syn::UseTree::Group(g) => {
                for tree in &g.items {
                    self.import(tree, prefix);
                }
            }
        }
    }

    /// Record that `original`, reached through `prefix`, is bound as `local`.
    fn leaf(&mut self, local: &str, original: &str, prefix: &[String]) {
        if prefix.first().is_some_and(|root| root == SHARED_CRATE) {
            self.facts.shared.insert(local.to_owned());
        }
        if local != original {
            self.facts
                .renames
                .insert(local.to_owned(), original.to_owned());
        }
        if let Some(owner) = prefix.last()
            && owner.starts_with(char::is_uppercase)
        {
            self.facts
                .variants
                .insert(local.to_owned(), (owner.clone(), original.to_owned()));
        }
    }
}

impl<'ast> Visit<'ast> for Producers {
    fn visit_item(&mut self, item: &'ast syn::Item) {
        if panic_scan::item_test_only(item) {
            if let syn::Item::Mod(module) = item
                && module.content.is_none()
            {
                self.facts
                    .test_mods
                    .push((module.ident.to_string(), path_attribute(&module.attrs)));
            }
            return;
        }
        visit::visit_item(self, item);
    }

    fn visit_impl_item(&mut self, item: &'ast syn::ImplItem) {
        if !panic_scan::impl_item_test_only(item) {
            visit::visit_impl_item(self, item);
        }
    }

    fn visit_trait_item(&mut self, item: &'ast syn::TraitItem) {
        if !panic_scan::trait_item_test_only(item) {
            visit::visit_trait_item(self, item);
        }
    }

    fn visit_local(&mut self, local: &'ast syn::Local) {
        if !panic_scan::attrs_test_only(&local.attrs) {
            visit::visit_local(self, local);
        }
    }

    fn visit_expr_block(&mut self, block: &'ast syn::ExprBlock) {
        if !panic_scan::attrs_test_only(&block.attrs) {
            visit::visit_expr_block(self, block);
        }
    }

    fn visit_item_const(&mut self, item: &'ast syn::ItemConst) {
        // `const _` is a build-time assertion: it raises nothing.
        if item.ident != "_" {
            visit::visit_item_const(self, item);
        }
    }

    fn visit_item_enum(&mut self, item: &'ast syn::ItemEnum) {
        self.facts.enums.insert(item.ident.to_string());
    }

    fn visit_item_impl(&mut self, item: &'ast syn::ItemImpl) {
        self.self_types.push(type_name(&item.self_ty));
        visit::visit_item_impl(self, item);
        self.self_types.pop();
    }

    fn visit_item_use(&mut self, item: &'ast syn::ItemUse) {
        self.import(&item.tree, &mut Vec::new());
    }

    /// A pattern constructs nothing; only a guard inside one is an expression.
    fn visit_pat(&mut self, pat: &'ast syn::Pat) {
        if let syn::Pat::Guard(guarded) = pat {
            self.visit_expr(&guarded.guard);
        }
    }

    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_path(&mut self, path: &'ast syn::Path) {
        let mut segments = path.segments.iter().rev();
        if let Some(last) = segments.next() {
            let name = last.ident.to_string();
            match segments.next() {
                Some(owner) => {
                    let mut owner = owner.ident.to_string();
                    if owner == "Self"
                        && let Some(self_type) = self.self_types.last()
                    {
                        owner.clone_from(self_type);
                    }
                    let rooted = path
                        .segments
                        .first()
                        .is_some_and(|s| s.ident == SHARED_CRATE);
                    self.facts.paths.push((owner, name, rooted));
                }
                None => {
                    self.facts.names.insert(name);
                }
            }
        }
        visit::visit_path(self, path);
    }

    fn visit_lit_str(&mut self, literal: &'ast syn::LitStr) {
        self.facts.strings.push(literal.value());
    }

    /// A macro's arguments are read as expressions, else as statements; the
    /// pattern-matching macros construct nothing.
    fn visit_macro(&mut self, mac: &'ast syn::Macro) {
        let is_match = mac
            .path
            .segments
            .last()
            .is_some_and(|s| s.ident == "matches" || s.ident == "assert_matches");
        if is_match {
            return;
        }
        if let Ok(args) =
            mac.parse_body_with(Punctuated::<syn::Expr, syn::Token![,]>::parse_terminated)
        {
            for arg in &args {
                Visit::visit_expr(self, arg);
            }
        } else if let Ok(statements) = mac.parse_body_with(syn::Block::parse_within) {
            for statement in &statements {
                Visit::visit_stmt(self, statement);
            }
        }
    }
}

/// The value of a `#[path = "…"]` attribute.
fn path_attribute(attrs: &[syn::Attribute]) -> Option<String> {
    attrs.iter().find_map(|attr| match &attr.meta {
        syn::Meta::NameValue(pair) if pair.path.is_ident("path") => match &pair.value {
            syn::Expr::Lit(syn::ExprLit {
                lit: syn::Lit::Str(value),
                ..
            }) => Some(value.value()),
            _ => None,
        },
        _ => None,
    })
}

// ── unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// A code map with one direct arm per variant and one delegated map.
    const MAP: &str = r#"
        impl Diagnostic {
            pub fn code(&self) -> Code {
                match self {
                    Self::Lower { msg, .. } => lower_code(msg),
                }
            }
        }
        const fn lower_code(msg: &LowerError) -> Code {
            in_lower(match msg {
                LowerError::Gated => IPE_L0001,
                LowerError::InDefinition { refusal } => return lower_code(refusal),
                LowerError::Matched { .. } | LowerError::Renamed(_) => {
                    IPE_L0002
                }
                LowerError::Shaped(Defect::Narrow) => IPE_L0003,
                LowerError::Shaped(_) => IPE_L0004,
            })
        }
    "#;

    /// The codes a fixture tree holding `lib` (and `extra` files) raises.
    fn produced(
        label: &str,
        map: &str,
        lib: &str,
        extra: &[(&str, &str)],
    ) -> Result<Production, ProducerRefusal> {
        let root = ipe_test_temp::temp_root().join(format!(
            "ipe-diagnostic-producers-{label}-{}",
            std::process::id()
        ));
        let src = root.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(root.join("map.rs"), map).unwrap();
        std::fs::write(root.join("messages.md"), "").unwrap();
        std::fs::write(src.join("lib.rs"), lib).unwrap();
        for (name, text) in extra {
            std::fs::write(src.join(name), text).unwrap();
        }
        let outcome = produced_codes(&src, &root.join("map.rs"), &root.join("messages.md"));
        std::fs::remove_dir_all(&root).unwrap();
        outcome
    }

    #[test]
    fn a_variant_built_only_under_cfg_test_is_not_produced() {
        let found = produced(
            "cfg-test",
            MAP,
            "#[cfg(test)]\nmod tests { fn f() -> LowerError { LowerError::Gated } }\n\
             #[cfg(test)]\nmod only_tests;\n",
            &[(
                "only_tests.rs",
                "fn g() -> LowerError { LowerError::Gated }\n",
            )],
        )
        .unwrap();
        assert!(found.raised.is_empty(), "{found:?}");
    }

    #[test]
    fn a_variant_named_only_in_patterns_is_not_produced() {
        let found = produced(
            "pattern",
            MAP,
            "fn f(e: &LowerError) -> bool {\n\
                 let LowerError::Gated = e else { return false };\n\
                 matches!(e, LowerError::Matched { .. }) || match e {\n\
                     LowerError::Matched { .. } => true,\n\
                     _ => false,\n\
                 }\n\
             }\n",
            &[],
        )
        .unwrap();
        assert!(found.raised.is_empty(), "{found:?}");
    }

    #[test]
    fn a_variant_built_through_a_rename_is_produced() {
        let found = produced(
            "rename",
            MAP,
            "use ipe_diagnostics::LowerError as E;\n\
             fn f() -> Vec<E> { vec![E::Renamed(1)] }\n",
            &[],
        )
        .unwrap();
        assert_eq!(found.raised, BTreeSet::from(["IPE-L0002".to_owned()]));
    }

    #[test]
    fn an_arm_told_apart_by_an_inner_variant_needs_that_variant() {
        let found = produced(
            "inner",
            MAP,
            "fn f(d: Defect) -> LowerError { LowerError::Shaped(d) }\n",
            &[],
        )
        .unwrap();
        assert_eq!(found.raised, BTreeSet::from(["IPE-L0004".to_owned()]));
    }

    #[test]
    fn a_hand_printed_code_a_variant_carries_is_borrowed() {
        let found = produced(
            "borrowed",
            MAP,
            "fn f() -> &'static str { \"error[IPE-L0001]: other\" }\n\
             fn g() -> &'static str { \"error[IPE-L0099]: its own\" }\n",
            &[],
        )
        .unwrap();
        assert_eq!(found.borrowed, BTreeSet::from(["IPE-L0001".to_owned()]));
        assert!(found.raised.contains("IPE-L0099"));
    }

    #[test]
    fn an_unresolvable_code_map_arm_refuses_the_scan() {
        let map = "impl Diagnostic { fn code(&self) -> Code { match self {\n\
                       Self::Lower => lookup[0],\n\
                   } } }\n";
        let outcome = produced("unresolved", map, "", &[]);
        assert!(
            matches!(outcome, Err(ProducerRefusal::CodeMap(_))),
            "{outcome:?}"
        );
    }
}
