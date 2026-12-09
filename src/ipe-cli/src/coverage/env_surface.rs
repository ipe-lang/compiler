//! The env-var surface: one reconciled enumeration of every documented `IPE_*`
//! variable, paired with a scan of the source tree for the read sites.
//!
//! The `IPE_*` env vars drift the same way a stdlib symbol does: a variable
//! named in code but declared by neither registry (the runtime's
//! `env_registry`, the toolchain's `ipe_env::registry`) is an orphan read, and
//! a declaration no code reads through its key is a dead entry. This surface
//! fuses the declarations with a one-time source scan so both drifts are named
//! at their coordinate by the coverage columns.
//!
//! An [`EnvItem`] is either a documented [`ipe_docs::env_vars::EnvVar`] row or
//! an orphan read literal found in the source with no declaration (or
//! exclusion) home.
//! The registered column judges orphan reads; the remaining columns apply only to
//! registry entries (an orphan has no registry facets to judge).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ipe_docs::env_vars::{ENV_VARS, EXCLUDED_NAMES, EnvVar, declared_names};

use crate::coverage::contract::Surface;
use crate::coverage::error::CoverageError;
use crate::coverage::source_tree::{TreeRefusal, for_each_source};

/// One item of the env-var surface: a registry entry, or an orphan read.
///
/// The registered column turns an orphan into a hole; the read-in-code,
/// documented, truthy-parse, and prod-safety columns judge a registry entry and
/// treat an orphan as not applicable (it has no registry row to judge).
#[derive(Clone, Debug)]
pub enum EnvItem {
    /// A documented variable, a row of [`ENV_VARS`].
    Registered(&'static EnvVar),
    /// An `IPE_*` literal read in the source with no registry or exclusion home.
    OrphanRead(String),
}

impl EnvItem {
    /// The variable name, for either kind.
    #[must_use]
    pub const fn name(&self) -> &str {
        match self {
            Self::Registered(v) => v.name(),
            Self::OrphanRead(name) => name.as_str(),
        }
    }
}

/// The env-var surface. Zero-sized: it reads the registry and scans the source
/// afresh on each [`Surface::all`], so the enumeration reflects the current tree.
#[derive(Clone, Copy, Debug, Default)]
pub struct EnvVarSurface;

impl Surface for EnvVarSurface {
    type Item = EnvItem;

    fn name(&self) -> &'static str {
        "env-var"
    }

    fn all(&self) -> Result<Vec<EnvItem>, CoverageError> {
        items_from(&SourceReads::scan())
    }

    fn label(item: &EnvItem) -> String {
        item.name().to_owned()
    }
}

/// The env-var surface over one completed source scan.
///
/// # Errors
/// [`CoverageError::EnvScan`] when `scan` could not read the tree whole.
fn items_from(scan: &SourceReads) -> Result<Vec<EnvItem>, CoverageError> {
    let homed: BTreeSet<&'static str> = declared_names()
        .chain(EXCLUDED_NAMES.iter().copied())
        .collect();

    let mut items: Vec<EnvItem> = ENV_VARS.iter().map(EnvItem::Registered).collect();

    // Orphan reads: an `"IPE_…"` production Rust literal that no registry
    // declares and the non-variable list does not home. Scoped to string
    // literals (not every `IPE_*` mention) so a doc comment or a shell
    // script-local is not a false orphan. A tree
    // that cannot be read whole must refuse the whole surface — silently
    // reporting zero orphans here would be a false "no orphan reads" pass
    // over a scan that never actually ran.
    let reads = scan.env_reads().map_err(CoverageError::EnvScan)?;
    for name in reads {
        if !homed.contains(name.as_str()) {
            items.push(EnvItem::OrphanRead(name.clone()));
        }
    }

    // Deterministic order: by name, registry entries before an orphan of the
    // same name (an orphan never shares a registered name by construction).
    items.sort_by(|a, b| {
        a.name()
            .cmp(b.name())
            .then_with(|| kind_rank(a).cmp(&kind_rank(b)))
    });
    Ok(items)
}

/// Sort tie-break: a registry entry sorts before an orphan of the same name.
const fn kind_rank(item: &EnvItem) -> u8 {
    match item {
        EnvItem::Registered(_) => 0,
        EnvItem::OrphanRead(_) => 1,
    }
}

/// The result of scanning the source tree for `IPE_*` variable use.
///
/// Every Rust set is drawn from production code only: a test file, a test
/// module and a test function are the harness, whose probe names are fixtures,
/// never variables the codebase reads (the same scope `env_read_scan` judges).
///
/// Three name sets, because "read" means different things to three checks:
///
/// - `rust_literals` — every `"IPE_…"` string literal in a Rust file that is not a
///   registry-authoring file. Outside a registry a declared variable is spelled
///   by its key, so a literal with no declaration home is a genuine orphan read.
/// - `all_reads` — every declared name whose registry key a Rust file outside
///   the registries names (its item path, or the bare key in a file that
///   imports from a registry) or a registry function's body names, plus
///   `rust_literals` and every shell reference (`$IPE_…`, `${IPE_…}`, or an
///   `IPE_…=` assignment) under the trees or in a workspace-root script to a
///   toolchain (`ipe_env`) entry. A toolchain declaration a build or sweep
///   script consumes is read by the tree even when no Rust reads it; a runtime
///   declaration is read only by the runtime or emitted code, so a script that
///   merely exports it keeps no runtime entry alive. Shell references do NOT
///   widen the orphan scope: a script-local build variable is not an operator
///   env var.
/// - `mentions` — every `IPE_*` token in a Rust file outside the authoring
///   files, in any position, so an exclusion naming an emitted symbol (no
///   literal of its own) is still seen in use.
///
/// Plus whether any Rust file hand-rolls a truthy `matches!` table. Scanned once
/// and cloned into each column so the tree is walked a single time per run. A
/// tree that cannot be read whole answers every question with its refusal.
#[derive(Clone, Debug)]
pub struct SourceReads {
    inner: Result<Arc<SourceReadsInner>, Arc<TreeRefusal>>,
}

#[derive(Debug, Default)]
struct SourceReadsInner {
    rust_literals: BTreeSet<String>,
    all_reads: BTreeSet<String>,
    mentions: BTreeSet<String>,
    hand_rolled_truthy: bool,
}

impl SourceReads {
    /// Scan the `src/` and `tools/` trees, and the scripts at the workspace
    /// root (the installers), for `IPE_*` variable use.
    #[must_use]
    pub fn scan() -> Self {
        Self::scan_in(
            &[workspace_path("src"), workspace_path("tools")],
            &workspace_path(""),
            &toolchain_names(),
        )
    }

    /// Scan every `.rs`, `.sh`, and `.bash` file under `roots`, or refuse the scan.
    #[cfg(test)]
    fn scan_roots(roots: &[PathBuf]) -> Self {
        Self::scan_in(roots, Path::new(""), &toolchain_names())
    }

    /// Scan every `.rs`, `.sh`, and `.bash` file under `roots` and every shell
    /// script directly in `scripts_dir` (none when it is empty), or refuse the
    /// scan. A shell reference reads only a name `toolchain` declares.
    fn scan_in(roots: &[PathBuf], scripts_dir: &Path, toolchain: &BTreeSet<&str>) -> Self {
        let mut acc = ScanAcc::default();
        let scanned = roots
            .iter()
            .try_for_each(|root| scan_tree(root, &mut acc))
            .and_then(|()| scan_top_level_scripts(scripts_dir, &mut acc))
            .map(|()| {
                acc.resolve_registry_aliases();
                acc.all_reads.extend(acc.rust_literals.iter().cloned());
                acc.all_reads.extend(
                    acc.shell_refs
                        .iter()
                        .filter(|name| toolchain.contains(name.as_str()))
                        .cloned(),
                );
                acc.all_reads.extend(
                    acc.key_names
                        .iter()
                        .filter(|(key, _)| acc.key_uses.contains(key))
                        .map(|(_, name)| name.clone()),
                );
                Arc::new(SourceReadsInner {
                    rust_literals: acc.rust_literals,
                    all_reads: acc.all_reads,
                    mentions: acc.mentions,
                    hand_rolled_truthy: acc.hand_rolled_truthy,
                })
            })
            .map_err(Arc::new);
        Self { inner: scanned }
    }

    /// Names read via a Rust `"IPE_…"` literal — the orphan-read scope.
    ///
    /// The error is an owned, cheaply-cloned `Arc` so a caller (such as
    /// [`EnvVarSurface::all`]) can propagate it as a typed [`CoverageError`]
    /// without a second scan.
    ///
    /// # Errors
    ///
    /// The [`TreeRefusal`] that kept the scan from reading every source file.
    pub fn env_reads(&self) -> Result<&BTreeSet<String>, Arc<TreeRefusal>> {
        match &self.inner {
            Ok(inner) => Ok(&inner.rust_literals),
            Err(refusal) => Err(Arc::clone(refusal)),
        }
    }

    /// Names read anywhere in the tree, Rust or shell — the read-in-code scope.
    ///
    /// # Errors
    ///
    /// The [`TreeRefusal`] that kept the scan from reading every source file.
    pub fn all_reads(&self) -> Result<&BTreeSet<String>, Arc<TreeRefusal>> {
        match &self.inner {
            Ok(inner) => Ok(&inner.all_reads),
            Err(refusal) => Err(Arc::clone(refusal)),
        }
    }

    /// Every `IPE_*` token named in a Rust file outside the authoring files.
    ///
    /// # Errors
    ///
    /// The [`TreeRefusal`] that kept the scan from reading every source file.
    pub fn mentions(&self) -> Result<&BTreeSet<String>, Arc<TreeRefusal>> {
        match &self.inner {
            Ok(inner) => Ok(&inner.mentions),
            Err(refusal) => Err(Arc::clone(refusal)),
        }
    }

    /// Whether any read site hand-rolls a `matches!(v, "1" | "true" | …)` truthy
    /// table rather than routing through a single canonical parser.
    ///
    /// # Errors
    ///
    /// The [`TreeRefusal`] that kept the scan from reading every source file.
    pub fn has_hand_rolled_truthy(&self) -> Result<bool, Arc<TreeRefusal>> {
        match &self.inner {
            Ok(inner) => Ok(inner.hand_rolled_truthy),
            Err(refusal) => Err(Arc::clone(refusal)),
        }
    }
}

/// The names the toolchain registry (`ipe_env::registry`) declares: the only
/// entries a shell script can read.
fn toolchain_names() -> BTreeSet<&'static str> {
    ipe_env::registry::ENTRIES
        .iter()
        .map(|key| key.name())
        .collect()
}

/// A mutable accumulator threaded through the tree walk.
#[derive(Default)]
struct ScanAcc {
    rust_literals: BTreeSet<String>,
    all_reads: BTreeSet<String>,
    /// Every `IPE_*` name a shell script references, of either registry.
    shell_refs: BTreeSet<String>,
    mentions: BTreeSet<String>,
    /// Each registry key's item name with the variable it declares.
    key_names: Vec<(String, String)>,
    /// Item names a Rust file uses as a registry key: outside the registries,
    /// or inside a registry's own function body.
    key_uses: BTreeSet<String>,
    /// Each registry `const`/`static` item with the words its initializer
    /// names.
    registry_consts: Vec<(String, BTreeSet<String>)>,
    hand_rolled_truthy: bool,
}

impl ScanAcc {
    /// Pair each registry item that spells no variable but is built from
    /// exactly one key with that key's variable: a key defined through
    /// another (a ceiling built by a registry function) declares the same
    /// variable.
    fn resolve_registry_aliases(&mut self) {
        let aliases: Vec<(String, String)> = self
            .registry_consts
            .iter()
            .filter(|(item, _)| !self.key_names.iter().any(|(key, _)| key == item))
            .filter_map(|(item, words)| {
                let mut named = self.key_names.iter().filter(|(key, _)| words.contains(key));
                match (named.next(), named.next()) {
                    (Some((_, name)), None) => Some((item.clone(), name.clone())),
                    _ => None,
                }
            })
            .collect();
        self.key_names.extend(aliases);
    }
}

/// Fold every `.sh`/`.bash` script directly in `dir` (not below it) into the
/// accumulator; an empty `dir` names no scripts.
///
/// # Errors
///
/// A [`TreeRefusal`] when `dir` cannot be listed or a script cannot be read.
fn scan_top_level_scripts(dir: &Path, acc: &mut ScanAcc) -> Result<(), TreeRefusal> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let refusal = |file: &Path| {
        let file = file.to_path_buf();
        move |error| TreeRefusal::Read { file, error }
    };
    for entry in std::fs::read_dir(dir).map_err(refusal(dir))? {
        let path = entry.map_err(refusal(dir))?.path();
        let is_script = matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("sh" | "bash")
        );
        if is_script && path.is_file() {
            let src = std::fs::read_to_string(&path).map_err(refusal(&path))?;
            acc.shell_refs.extend(extract_ipe_shell_refs(&src));
        }
    }
    Ok(())
}

/// Resolve a workspace-root-relative path from this crate's manifest directory.
fn workspace_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}

/// The registry sources: each declares variables as keys, the one place a
/// variable's name is spelled.
fn is_registry_source(path: &Path) -> bool {
    let s = path.to_string_lossy().replace('\\', "/");
    s.contains("runtime/rust/src/env_registry/")
        || s.contains("runtime/rust/src/env_grammar.rs")
        || s.contains("compiler/env/src/registry.rs")
}

/// Files whose `IPE_*` literals declare or index the registries (or are this
/// surface's own test fixtures), not reads of a variable. Counting a declaration
/// would make every declared name trivially "read", hiding a dead entry;
/// counting a fixture would make a probe name a false orphan.
fn is_registry_authoring_file(path: &Path) -> bool {
    let s = path.to_string_lossy().replace('\\', "/");
    is_registry_source(path)
        || s.contains("ipe-docs/src/env_vars.rs")
        || s.contains("ipe-docs/src/bin/gen_env_docs.rs")
        || s.contains("ipe-docs/src/lib.rs")
        || s.contains("ipe-cli/src/coverage/")
        || s.contains("ipe-cli/tests/env_var_coverage_matrix.rs")
}

/// Walk one tree, folding each file's `IPE_*` use into the accumulator.
///
/// # Errors
///
/// A [`TreeRefusal`] when any file under `root` cannot be listed or read.
fn scan_tree(root: &Path, acc: &mut ScanAcc) -> Result<(), TreeRefusal> {
    let mut unlexed = None;
    for_each_source(root, panic_scan::Want::RustAndShellScripts, |path, src| {
        let ext = path.extension().and_then(|e| e.to_str());
        match ext {
            Some("rs") => {
                if is_registry_source(path) {
                    acc.key_names.extend(registry_key_names(src));
                    let uses = registry_item_uses(src);
                    acc.key_uses.extend(uses.fn_words);
                    acc.registry_consts.extend(uses.const_words);
                }
                let is_test_file = path
                    .strip_prefix(root)
                    .is_ok_and(|rel| panic_scan::is_verified_test_path(root, rel));
                if is_registry_authoring_file(path) || is_test_file {
                    return;
                }
                let code = match production_code(src) {
                    Ok(code) => code,
                    Err(error) => {
                        unlexed.get_or_insert_with(|| TreeRefusal::Lex {
                            file: path.to_path_buf(),
                            error,
                        });
                        return;
                    }
                };
                for token in &code {
                    if let panic_scan::CodeToken::Str { spelled, .. } = token {
                        acc.rust_literals.extend(extract_ipe_literals(spelled));
                    }
                }
                acc.key_uses.extend(registry_key_uses(&code));
                let production = production_text(src);
                let src = production.as_str();
                acc.mentions.extend(
                    identifiers(src)
                        .filter(|word| is_valid_ipe_name(word.text))
                        .map(|word| word.text.to_owned()),
                );
                if src.contains("matches!(v, \"1\" | \"true\"") {
                    acc.hand_rolled_truthy = true;
                }
            }
            Some("sh" | "bash") => {
                acc.shell_refs.extend(extract_ipe_shell_refs(src));
            }
            _ => {}
        }
    })?;
    unlexed.map_or(Ok(()), Err)
}

/// The identifiers and string literals of `src`'s production code: a comment
/// (doc comments included) is never code, and a token on a test-only item's
/// line is dropped. A file whose items do not parse keeps every line, as
/// [`production_text`] does.
///
/// # Errors
///
/// The [`panic_scan::ScanError`] when `src` does not lex.
fn production_code(src: &str) -> Result<Vec<panic_scan::CodeToken>, panic_scan::ScanError> {
    let test_lines = panic_scan::test_only_item_lines(src).unwrap_or_default();
    Ok(panic_scan::code_tokens(src)?
        .into_iter()
        .filter(|token| !test_lines.iter().any(|span| span.contains(&token.line())))
        .collect())
}

/// `src` with every test-only item's lines blanked, so line structure stays.
/// A file that does not parse is kept whole: judged as production, it can only
/// widen what the scan sees, never hide a read.
fn production_text(src: &str) -> String {
    let Ok(test_lines) = panic_scan::test_only_item_lines(src) else {
        return src.to_owned();
    };
    let mut out = String::with_capacity(src.len());
    for (index, line) in src.lines().enumerate() {
        let number = index + 1;
        if !test_lines.iter().any(|span| span.contains(&number)) {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}

/// An identifier-shaped word of a source: `[A-Za-z0-9_]+`, not starting with
/// a digit.
struct Word<'a> {
    /// The byte offset of its first character.
    at: usize,
    text: &'a str,
}

/// Every identifier-shaped word of `src`, in source order.
fn identifiers(src: &str) -> impl Iterator<Item = Word<'_>> {
    let mut start = None;
    let mut words = Vec::new();
    for (at, c) in src.char_indices().chain(std::iter::once((src.len(), ' '))) {
        let is_name = c.is_ascii_alphanumeric() || c == '_';
        match (start, is_name) {
            (None, true) => start = Some(at),
            (Some(from), false) => {
                start = None;
                if let Some(text) = src.get(from..at)
                    && text.chars().next().is_some_and(|c| !c.is_ascii_digit())
                {
                    words.push(Word { at: from, text });
                }
            }
            _ => {}
        }
    }
    words.into_iter()
}

/// The keys a registry source declares: each `const`/`static` item or `fn`
/// name paired with the first `"IPE_…"` literal that follows it before the
/// next such item.
fn registry_key_names(src: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    let mut words = identifiers(src).peekable();
    let mut literals = extract_ipe_literal_spans(src).into_iter().peekable();
    while let Some(word) = words.next() {
        while let Some((_, name)) = literals.next_if(|(quote, _)| *quote < word.at) {
            if let Some(key) = current.take() {
                out.push((key, name));
            }
        }
        if matches!(word.text, "const" | "static" | "fn")
            && let Some(next) = words.peek()
            && next.text != "fn"
        {
            current = Some(next.text.to_owned());
        }
    }
    if let (Some(key), Some((_, name))) = (current, literals.next()) {
        out.push((key, name));
    }
    out
}

/// What a registry source's own items name, comments and entries rows
/// (`KEY.entry()`) aside.
#[derive(Debug, Default)]
struct RegistryItemUses {
    /// Every word a production `fn` body names, its own name aside: a key a
    /// registry function reads (a posture built from its keys).
    fn_words: BTreeSet<String>,
    /// Each `const`/`static` item with every word its initializer names.
    const_words: Vec<(String, BTreeSet<String>)>,
}

/// The words each production item of a registry source names. An item runs
/// from its `const`/`static`/`fn` keyword to the next one.
fn registry_item_uses(src: &str) -> RegistryItemUses {
    let code = without_line_comments(&production_text(src));
    let mut out = RegistryItemUses::default();
    let mut in_fn = false;
    let mut current_const: Option<(String, BTreeSet<String>)> = None;
    let mut words = identifiers(&code).peekable();
    while let Some(word) = words.next() {
        if matches!(word.text, "const" | "static" | "fn")
            && let Some(next) = words.peek()
            && next.text != "fn"
        {
            out.const_words.extend(current_const.take());
            in_fn = word.text == "fn";
            if let Some(name) = words.next()
                && !in_fn
            {
                current_const = Some((name.text.to_owned(), BTreeSet::new()));
            }
            continue;
        }
        let is_entries_row = code
            .get(word.at.saturating_add(word.text.len())..)
            .is_some_and(|rest| rest.starts_with(".entry()"));
        if is_entries_row {
            continue;
        }
        if in_fn {
            out.fn_words.insert(word.text.to_owned());
        } else if let Some((_, named)) = current_const.as_mut() {
            named.insert(word.text.to_owned());
        }
    }
    out.const_words.extend(current_const);
    out
}

/// `src` with every `//` comment cut from its line, so a doc link to a key is
/// no use of it.
fn without_line_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    for line in src.lines() {
        out.push_str(
            line.find("//")
                .and_then(|at| line.get(..at))
                .unwrap_or(line),
        );
        out.push('\n');
    }
    out
}

/// The item names a Rust file outside the registries may use as a registry
/// key: every identifier a `::` path names, and, in a file whose code names a
/// registry module (`env_registry`, or a `registry::` path), every identifier.
/// `code` holds code tokens only, so a comment naming a key is no use of it.
fn registry_key_uses(code: &[panic_scan::CodeToken]) -> BTreeSet<String> {
    let idents = || {
        code.iter().filter_map(|token| match token {
            panic_scan::CodeToken::Ident {
                text,
                qualified,
                continued,
                ..
            } => Some((text.as_str(), *qualified, *continued)),
            panic_scan::CodeToken::Str { .. } => None,
        })
    };
    let names_registry = idents()
        .any(|(text, _, continued)| text == "env_registry" || (text == "registry" && continued));
    idents()
        .filter(|(_, qualified, _)| names_registry || *qualified)
        .map(|(text, ..)| text.to_owned())
        .collect()
}

/// Every `"IPE_[A-Z0-9_]+"` string literal of `src` with the byte offset of
/// its opening quote.
fn extract_ipe_literal_spans(src: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(pos) = src.get(from..).and_then(|rest| rest.find("\"IPE_")) {
        let quote = from + pos;
        let body = quote + 1;
        let end = src
            .get(body..)
            .and_then(|rest| rest.find('"'))
            .map_or(src.len(), |len| body + len);
        if let Some(candidate) = src.get(body..end)
            && is_valid_ipe_name(candidate)
        {
            out.push((quote, candidate.to_owned()));
        }
        from = end.max(body);
    }
    out
}

/// Extract every `"IPE_[A-Z0-9_]+"` string literal from a Rust source string.
///
/// A name read via a `const NAME = "IPE_…"` indirection is caught by its literal
/// declaration, so this is the read's fingerprint whether the call is direct or
/// via a bound constant.
fn extract_ipe_literals(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(pos) = rest.find("\"IPE_") {
        // Step past the opening quote so the closing quote is the next one.
        let Some(after_quote) = rest.get(pos + 1..) else {
            break;
        };
        rest = after_quote;
        let end = rest.find('"').unwrap_or(rest.len());
        let candidate = rest.get(..end).unwrap_or(rest);
        if is_valid_ipe_name(candidate) {
            out.push(candidate.to_owned());
        }
        rest = rest.get(end..).unwrap_or("");
    }
    out
}

/// Extract every `IPE_*` variable a shell script references: `$IPE_…`,
/// `${IPE_…}`, or a bare `IPE_…=` assignment/export.
///
/// A leading name char before `IPE_` (as in the `__IPE_RUNTIME_PATH__` template
/// anchor or an `_IPE_…` script-local) disqualifies the match — only a token that
/// actually begins with `IPE_` is a reference to a registry variable.
fn extract_ipe_shell_refs(src: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    while let Some(pos) = src.get(i..).and_then(|s| s.find("IPE_")) {
        let start = i + pos;
        let preceded_by_name_char = start
            .checked_sub(1)
            .and_then(|p| bytes.get(p))
            .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_');
        let mut end = start;
        while let Some(c) = bytes.get(end) {
            if c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_' {
                end += 1;
            } else {
                break;
            }
        }
        if !preceded_by_name_char
            && let Some(name) = src.get(start..end)
            && is_valid_ipe_name(name)
        {
            out.push(name.to_owned());
        }
        i = end.max(start + 1);
    }
    out
}

/// Whether `s` matches `IPE_[A-Z0-9_]+` with a non-empty suffix.
fn is_valid_ipe_name(s: &str) -> bool {
    let Some(suffix) = s.strip_prefix("IPE_") else {
        return false;
    };
    !suffix.is_empty()
        && suffix
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::coverage::columns_env::{ReadInCodeColumn, TruthyParseColumn};
    use crate::coverage::contract::{AspectCheck, Cell};

    /// A tree the scan cannot read whole refuses the whole surface, never an
    /// enumeration that silently reports zero orphan reads.
    #[test]
    fn an_unreadable_tree_refuses_the_surface_as_env_scan() {
        let missing = ipe_test_temp::temp_root()
            .join(format!("ipe-env-surface-refuse-{}", std::process::id()));
        let result = items_from(&SourceReads::scan_roots(&[missing]));
        assert!(
            matches!(result, Err(CoverageError::EnvScan(_))),
            "{result:?}"
        );
    }

    /// A tree the scan cannot read whole holes every registered variable with the
    /// cause, never "read nowhere" and never a clean truthy check.
    #[test]
    fn an_unlisted_tree_holes_every_registered_variable_with_its_cause() {
        let missing = ipe_test_temp::temp_root()
            .join(format!("ipe-env-surface-missing-{}", std::process::id()));
        let reads = SourceReads::scan_roots(&[missing]);
        assert!(reads.env_reads().is_err());
        assert!(reads.all_reads().is_err());
        assert!(reads.has_hand_rolled_truthy().is_err());
        let refused = |cell: &Cell| {
            matches!(cell, Cell::Hole(msg) if msg.contains("cannot be checked")
                && msg.contains("cannot be listed whole"))
        };
        let read_in_code = ReadInCodeColumn::new(reads.clone());
        let truthy = TruthyParseColumn::new(&reads);
        let mut truthy_holes = 0_usize;
        for var in ENV_VARS.iter() {
            let item = EnvItem::Registered(var);
            let cell = read_in_code.check(&item);
            assert!(refused(&cell), "{cell:?}");
            let cell = truthy.check(&item);
            if refused(&cell) {
                truthy_holes += 1;
            } else {
                assert!(matches!(cell, Cell::NotApplicable { .. }), "{cell:?}");
            }
        }
        assert!(truthy_holes > 0, "no boolean-style variable was judged");
    }

    /// A test module's literals are blanked; the production lines around it
    /// stay, each on its own line.
    #[test]
    fn production_text_blanks_only_test_items() {
        let src = concat!(
            "pub const A: &str = \"IPE",
            "_PROD_PROBE\";\n",
            "#[cfg(test)]\n",
            "mod tests {\n",
            "    const B: &str = \"IPE",
            "_TEST_PROBE\";\n",
            "}\n",
        );
        let kept = production_text(src);
        assert_eq!(
            extract_ipe_literals(&kept),
            [concat!("IPE", "_PROD_PROBE").to_owned()]
        );
        assert_eq!(kept.lines().count(), src.lines().count());
    }

    /// A registry source pairs each key item with the name its declaration
    /// spells; an item declaring no variable pairs with nothing.
    #[test]
    fn a_registry_source_pairs_each_key_with_its_name() {
        let src = concat!(
            "pub const PORT: TextKey = TextKey::new(\"IPE",
            "_PROBE_PORT\", \"8\");\n",
            "const LIMIT: u64 = 4;\n",
            "pub const fn depth(b: Option<u64>) -> EnvCeiling {\n",
            "    EnvCeiling::new(\"IPE",
            "_PROBE_DEPTH\", 9)\n",
            "}\n",
        );
        assert_eq!(
            registry_key_names(src),
            [
                ("PORT".to_owned(), concat!("IPE", "_PROBE_PORT").to_owned()),
                (
                    "depth".to_owned(),
                    concat!("IPE", "_PROBE_DEPTH").to_owned()
                ),
            ]
        );
    }

    /// A key counts as used through its item path, or bare in a file that
    /// names a registry; a bare word elsewhere is no use of a key.
    #[test]
    fn a_key_is_used_through_its_path_or_a_registry_import() {
        let pathed = key_uses_of("let v = listen::PORT.read();");
        assert!(pathed.contains("PORT"));
        let imported = key_uses_of("use ipe_env::registry::{BLESS};\nfn f() { BLESS.var(); }");
        assert!(imported.contains("BLESS"));
        let unrelated = key_uses_of("const PORT: u16 = 8;");
        assert!(!unrelated.contains("PORT"));
    }

    /// The key uses of `src`'s production code; a source that does not lex
    /// has none.
    fn key_uses_of(src: &str) -> BTreeSet<String> {
        production_code(src).map_or_else(|_| BTreeSet::new(), |code| registry_key_uses(&code))
    }

    /// A comment is prose, never code: a key or a registry module named only
    /// in a line, block, or doc comment (or a written `#[doc]`) is no use of
    /// the key, so a dead entry a comment mentions stays dead.
    #[test]
    fn a_comment_naming_a_key_is_no_use_of_it() {
        let src = concat!(
            "//! The secret lives in a vault, never `AUTH_SECRET`.\n",
            "use crate::env_registry::web;\n",
            "/// Not `DOC_ONLY` either.\n",
            "#[doc = \"WRITTEN_DOC\"]\n",
            "fn f() -> u16 {\n",
            "    // LINE_ONLY.read()\n",
            "    /* BLOCK_ONLY::read() */\n",
            "    web::PORT.read()\n",
            "}\n",
        );
        let uses = key_uses_of(src);
        assert!(uses.contains("PORT"), "{uses:?}");
        for prose in [
            "AUTH_SECRET",
            "DOC_ONLY",
            "WRITTEN_DOC",
            "LINE_ONLY",
            "BLOCK_ONLY",
        ] {
            assert!(!uses.contains(prose), "{prose} counted: {uses:?}");
        }
        let unnamed =
            key_uses_of("// use crate::env_registry::web;\nfn f() { AUTH_SECRET.read(); }");
        assert!(!unnamed.contains("AUTH_SECRET"), "{unnamed:?}");
    }

    /// A `"IPE_…"` spelled inside a comment is no literal read.
    #[test]
    fn a_literal_inside_a_comment_is_no_read() {
        let commented = concat!("IPE", "_PROBE_COMMENTED");
        let coded = concat!("IPE", "_PROBE_CODED");
        let src = format!(
            "// let x = \"{commented}\";\n/// `\"{commented}\"`\nfn f() -> &'static str {{ \"{coded}\" }}\n"
        );
        let literals: Vec<String> = production_code(&src)
            .unwrap_or_default()
            .iter()
            .filter_map(|token| match token {
                panic_scan::CodeToken::Str { spelled, .. } => Some(extract_ipe_literals(spelled)),
                panic_scan::CodeToken::Ident { .. } => None,
            })
            .flatten()
            .collect();
        assert_eq!(literals, [coded.to_owned()]);
    }

    /// A Rust file that does not lex refuses the whole scan: its comments
    /// cannot be told from its code, so no read is certified from it.
    #[test]
    fn an_unlexable_source_refuses_the_scan() {
        let dir = ipe_test_temp::temp_root()
            .join(format!("ipe-env-surface-unlexable-{}", std::process::id()));
        assert!(std::fs::create_dir_all(&dir).is_ok());
        assert!(std::fs::write(dir.join("broken.rs"), "fn f() { \"open\n").is_ok());
        let reads =
            SourceReads::scan_in(std::slice::from_ref(&dir), Path::new(""), &BTreeSet::new());
        let _ = std::fs::remove_dir_all(&dir);
        let all = reads.all_reads();
        assert!(
            all.as_ref()
                .is_err_and(|refusal| matches!(**refusal, TreeRefusal::Lex { .. })),
            "{all:?}"
        );
    }

    /// A registry function's body reads the keys it names; a key's own
    /// declaration, its entries row, and a doc link to it read nothing.
    #[test]
    fn a_registry_function_body_reads_its_keys_and_a_declaration_does_not() {
        let src = concat!(
            "/// Built from [`DEAD`].\n",
            "pub const DEAD: FlagKey = FlagKey::new(\"IPE",
            "_PROBE_DEAD\");\n",
            "pub const LIVE: FlagKey = FlagKey::new(\"IPE",
            "_PROBE_LIVE\");\n",
            "pub const ENTRIES: &[EnvEntry] = &[DEAD.entry(), LIVE.entry()];\n",
            "pub fn posture() -> bool { LIVE.parse(lookup(LIVE.name())) }\n",
        );
        let uses = registry_item_uses(src);
        assert!(uses.fn_words.contains("LIVE"));
        assert!(!uses.fn_words.contains("DEAD"));
        assert!(
            uses.const_words
                .iter()
                .all(|(_, words)| !words.contains("DEAD") && !words.contains("LIVE"))
        );
    }

    /// A key built from exactly one other key declares that key's variable;
    /// one built from several, or from none, declares nothing.
    #[test]
    fn a_key_built_from_one_key_declares_its_variable() {
        let mut acc = ScanAcc::default();
        acc.key_names.extend(registry_key_names(concat!(
            "pub const fn depth(b: Option<u64>) -> EnvCeiling {\n",
            "    EnvCeiling::new(\"IPE",
            "_PROBE_DEPTH\", 9)\n",
            "}\n",
            "pub const WIDTH: FlagKey = FlagKey::new(\"IPE",
            "_PROBE_WIDTH\");\n",
        )));
        acc.registry_consts.extend(
            registry_item_uses(concat!(
                "pub const LIMIT: CeilingKey = CeilingKey::new(depth(None), DOC);\n",
                "pub const BOTH: Pair = Pair(depth(None), WIDTH);\n",
                "pub const NONE: u64 = 4;\n",
            ))
            .const_words,
        );
        acc.resolve_registry_aliases();
        let declared = |item: &str| {
            acc.key_names
                .iter()
                .filter(|(key, _)| key == item)
                .map(|(_, name)| name.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(declared("LIMIT"), [concat!("IPE", "_PROBE_DEPTH")]);
        assert!(declared("BOTH").is_empty());
        assert!(declared("NONE").is_empty());
    }

    /// A shell script at the workspace root is read, one below it is the tree
    /// walk's, and a directory that cannot be listed refuses the scan.
    #[test]
    fn a_top_level_script_reference_is_a_read() {
        let dir = ipe_test_temp::temp_root()
            .join(format!("ipe-env-surface-scripts-{}", std::process::id()));
        let name = concat!("IPE", "_PROBE_INSTALL_DIR");
        let nested = concat!("IPE", "_PROBE_NESTED");
        assert!(std::fs::create_dir_all(dir.join("nested")).is_ok());
        assert!(std::fs::write(dir.join("install.sh"), format!("D=${{{name}:-x}}\n")).is_ok());
        assert!(std::fs::write(dir.join("nested/a.sh"), format!("echo ${nested}\n")).is_ok());
        let mut acc = ScanAcc::default();
        let outcome = scan_top_level_scripts(&dir, &mut acc);
        let missing = scan_top_level_scripts(&dir.join("absent"), &mut ScanAcc::default());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(matches!(outcome, Ok(())));
        assert!(acc.shell_refs.contains(name));
        assert!(!acc.shell_refs.contains(nested));
        assert!(matches!(missing, Err(TreeRefusal::Read { .. })));
    }

    /// A shell reference reads a toolchain entry but never a runtime entry: a
    /// script that only exports a runtime variable leaves it dead.
    #[test]
    fn a_shell_reference_reads_only_a_toolchain_entry() {
        let dir = ipe_test_temp::temp_root()
            .join(format!("ipe-env-surface-shell-kind-{}", std::process::id()));
        let tool = concat!("IPE", "_PROBE_TOOLCHAIN");
        let runtime = concat!("IPE", "_PROBE_RUNTIME_SECRET");
        assert!(std::fs::create_dir_all(&dir).is_ok());
        assert!(
            std::fs::write(
                dir.join("checks.sh"),
                format!("export {runtime}=\"${{{runtime}:-x}}\"\necho ${tool}\n"),
            )
            .is_ok()
        );
        let toolchain = BTreeSet::from([tool]);
        let reads = SourceReads::scan_in(std::slice::from_ref(&dir), Path::new(""), &toolchain);
        let _ = std::fs::remove_dir_all(&dir);
        let all = reads.all_reads();
        assert!(all.is_ok(), "{all:?}");
        let Ok(all) = all else { return };
        assert!(all.contains(tool), "{all:?}");
        assert!(!all.contains(runtime), "{all:?}");
    }
}
