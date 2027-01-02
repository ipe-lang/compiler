//! Whole-project diagnostics collection over the `ipe_db` query graph.
//!
//! [`collect`] demands the same memoized queries the batch driver runs —
//! `parse` → `canonicalize` (dep-first) → `typecheck` → `admit_entry`
//! (`lower_program`, then a program root's entry rule) — and returns every resulting compiler [`Diagnostic`] attributed to the
//! module that owns it. The attribution rules mirror the driver's blame
//! logic exactly:
//!
//! - parse/canonicalize diagnostics belong to the module that produced them;
//!   an importer of a red dependency inherits the dep's failure *silently*
//!   (the dep already reported it at its own file);
//! - a `typecheck` error names its owning module by construction
//!   (`ipe_types::InferError`) — an exact lookup, never a guess; a home naming
//!   no project module is refused as a compiler bug on the entry, and a
//!   whole-program error belongs to the entry;
//! - only a link or lowering error with no home falls back to the span
//!   heuristic over the linked program's defs — the same closest-`lo` rule the
//!   CLI driver renders with.
//!
//! Every module in the project appears in the result (with an empty list
//! when clean), so a consumer can clear stale diagnostics for files that
//! healed.

use std::collections::{BTreeMap, BTreeSet};

use ipe_db::{Db as _, ImportResolution, IpeDatabase, SourceRoot};
use ipe_diagnostics::{Diagnostic, NameError, Severity, Span};
use ipe_intern::Symbol;
use lsp_types::{DiagnosticSeverity, NumberOrString};

use crate::offset::{PositionEncoding, span_to_range};

/// Every diagnostic owned by one module, keyed by its module path.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ModuleDiagnostics {
    /// The owning module's path segments (e.g. `["Main"]`).
    pub module: Vec<String>,
    /// The module's diagnostics, in pipeline order. Empty when clean.
    pub diagnostics: Vec<Diagnostic>,
}

/// Collect every current diagnostic for the project rooted at `root` with
/// entry module `entry`, one entry per module (empty when clean).
///
/// `role` is what the entry is to the project's builds: a
/// [`ipe_db::EntryRole::ProgramRoot`] with no `main` carries the `IPE-L0136`
/// `ipe check types` and the build give it.
#[must_use]
pub fn collect(
    db: &IpeDatabase,
    root: SourceRoot,
    entry: ipe_db::SourceFile,
    role: ipe_db::EntryRole,
) -> Vec<ModuleDiagnostics> {
    let files = root.files(db).clone();
    let entry_module: Vec<String> = entry.module_path(db).clone();
    let mut by_module: BTreeMap<Vec<String>, Vec<Diagnostic>> = files
        .keys()
        .map(|path| (path.clone(), Vec::new()))
        .collect();

    // Parse every module; a red parse taints the module for later stages.
    let mut failed: BTreeSet<Vec<String>> = BTreeSet::new();
    for (path, file) in &files {
        if let Err(diag) = ipe_db::parse(db, *file) {
            push(&mut by_module, path, diag.clone());
            failed.insert(path.clone());
        }
    }

    // Dependency-first order; a cycle is one project-level diagnostic.
    let order = match ipe_db::topo_order(db, root, entry) {
        Ok(order) => order,
        Err(diag) => {
            push(&mut by_module, &entry_module, diag.clone());
            return flatten(by_module);
        }
    };

    // Canonicalise dep-first. A module whose (transitive) dep already failed
    // is skipped: its `canonicalize` error would be the dep's own diagnostic
    // replayed, and attributing that to the importer would be a mis-blame. A
    // refused import is the importer's own diagnostic, which `canonicalize`
    // returns, so an unresolvable module is never skipped here.
    for path in order.iter() {
        if failed.contains(path) {
            continue;
        }
        let Some(file) = files.get(path) else {
            continue;
        };
        let dep_tainted =
            ipe_db::resolve_imports(db, root, *file)
                .as_ref()
                .is_ok_and(|resolutions| {
                    resolutions.iter().any(|(dep_path, resolution)| {
                        matches!(resolution, ImportResolution::Resolved(_))
                            && failed.contains(dep_path)
                    })
                });
        if dep_tainted {
            failed.insert(path.clone());
            continue;
        }
        if let Err(diag) = ipe_db::canonicalize(db, root, *file) {
            push(&mut by_module, path, diag.clone());
            failed.insert(path.clone());
        }
    }

    if !failed.is_empty() {
        // The whole-program stages need every module canonicalised; their
        // demand now would only replay a diagnostic already attributed above.
        return flatten(by_module);
    }

    match ipe_db::typecheck(db, root, entry) {
        Err(ipe_db::TypecheckError::Link(diag)) => {
            push(&mut by_module, &entry_module, diag.clone());
        }
        Err(ipe_db::TypecheckError::Infer(err)) => {
            let (owner, diag) = attribute_infer(db, &by_module, err, &entry_module);
            push(&mut by_module, &owner, diag);
        }
        Ok(solved) => {
            for warning in &solved.warnings {
                let diag = warning.diagnostic();
                let owner = attribute(
                    db,
                    root,
                    entry,
                    warning.home(),
                    diag.primary_span(),
                    &entry_module,
                );
                push(&mut by_module, &owner, diag.clone());
            }
            match &ipe_db::admit_entry(db, root, entry, role) {
                Ok(_) => {}
                Err(ipe_db::PipelineError::Infer(err)) => {
                    let (owner, diag) = attribute_infer(db, &by_module, err, &entry_module);
                    push(&mut by_module, &owner, diag);
                }
                Err(ipe_db::PipelineError::Lower(diag, home)) => {
                    let owner =
                        attribute(db, root, entry, home, diag.primary_span(), &entry_module);
                    push(&mut by_module, &owner, diag.clone());
                }
            }
        }
    }

    flatten(by_module)
}

fn push(by_module: &mut BTreeMap<Vec<String>, Vec<Diagnostic>>, path: &[String], diag: Diagnostic) {
    if let Some(list) = by_module.get_mut(path) {
        list.push(diag);
    } else {
        by_module.insert(path.to_vec(), vec![diag]);
    }
}

fn flatten(by_module: BTreeMap<Vec<String>, Vec<Diagnostic>>) -> Vec<ModuleDiagnostics> {
    by_module
        .into_iter()
        .map(|(module, diagnostics)| ModuleDiagnostics {
            module,
            diagnostics,
        })
        .collect()
}

/// Resolve a type-checker error's owning module from its typed home.
///
/// A sited error belongs to the project module its home names. A home naming
/// no project module is refused as [`Diagnostic::CompilerBug`] on the entry,
/// never handed to the span heuristic. A whole-program error belongs to the
/// entry.
fn attribute_infer(
    db: &IpeDatabase,
    by_module: &BTreeMap<Vec<String>, Vec<Diagnostic>>,
    err: &ipe_types::InferError,
    entry_module: &[String],
) -> (Vec<String>, Diagnostic) {
    let Some(home) = err.home() else {
        return (entry_module.to_vec(), err.diagnostic().clone());
    };
    resolve_module_path(db, home.path())
        .filter(|path| by_module.contains_key(path))
        .map_or_else(
            || {
                (
                    entry_module.to_vec(),
                    Diagnostic::CompilerBug {
                        where_: "lsp.attribute_infer",
                        detail: "a type-checker error names a module with no source file"
                            .to_owned(),
                    },
                )
            },
            |path| (path, err.diagnostic().clone()),
        )
}

/// Resolve a link or lowering diagnostic's owning module: an exact `home`
/// lookup when the lowerer attributed one, else the span heuristic over the
/// linked program, else the entry module.
fn attribute(
    db: &IpeDatabase,
    root: SourceRoot,
    entry: ipe_db::SourceFile,
    home: &[Symbol],
    span: Span,
    entry_module: &[String],
) -> Vec<String> {
    let home_syms: Option<Vec<Symbol>> = if home.is_empty() {
        ipe_db::linked_program(db, root, entry)
            .clone()
            .ok()
            .and_then(|linked| home_for_span(&linked.module, span))
    } else {
        Some(home.to_vec())
    };
    home_syms
        .and_then(|syms| resolve_module_path(db, &syms))
        .unwrap_or_else(|| entry_module.to_vec())
}

/// Resolve an interned module path back to its string segments.
fn resolve_module_path(db: &IpeDatabase, home: &[Symbol]) -> Option<Vec<String>> {
    let interner = db.interner().lock();
    home.iter()
        .map(|&sym| interner.resolve(sym).map(str::to_owned))
        .collect()
}

/// The module whose def (or union constructor) most tightly encloses `span`
/// in the linked whole-program module — the driver's closest-`lo` blame rule.
///
/// After link, every def keeps its original `home`, and every span in a
/// def's body is a byte offset into that home module's own source, so the
/// def that *starts nearest* the failing span (narrower body as tiebreaker)
/// names the owning module.
fn home_for_span(linked: &ipe_canon::ast::Module, span: Span) -> Option<Vec<Symbol>> {
    if span == Span::DUMMY {
        return None;
    }
    // (lo_dist, width, home)
    let mut best: Option<(u32, u32, &[Symbol])> = None;
    for def in &linked.defs {
        let body_span = match def {
            ipe_canon::ast::Def::Untyped { body, .. } | ipe_canon::ast::Def::Typed { body, .. } => {
                body.span
            }
        };
        if body_span.lo <= span.lo && span.hi <= body_span.hi {
            let lo_dist = span.lo.saturating_sub(body_span.lo);
            let width = body_span.hi.saturating_sub(body_span.lo);
            if best.is_none_or(|(prev_dist, prev_width, _)| {
                lo_dist < prev_dist || (lo_dist == prev_dist && width < prev_width)
            }) {
                best = Some((lo_dist, width, def.home()));
            }
        }
    }
    for union in &linked.unions {
        for ctor in &union.ctors {
            if ctor.span.lo <= span.lo && span.hi <= ctor.span.hi {
                let lo_dist = span.lo.saturating_sub(ctor.span.lo);
                let width = ctor.span.hi.saturating_sub(ctor.span.lo);
                if best.is_none_or(|(prev_dist, prev_width, _)| {
                    lo_dist < prev_dist || (lo_dist == prev_dist && width < prev_width)
                }) {
                    best = Some((lo_dist, width, union.home.as_slice()));
                }
            }
        }
    }
    best.map(|(_, _, home)| home.to_vec())
}

/// The `data` key carrying an IPE-N0034 diagnostic's importable modules.
const IMPORT_CANDIDATES_KEY: &str = "importCandidates";

/// Map one compiler diagnostic to its LSP form.
///
/// `text` is the owning module's source. The message is the compiler's own
/// snippet-free rendering ([`ipe_diagnostics::plain_message`]) — the wording
/// cannot drift from `ipe dev build`'s. An import-required diagnostic carries its
/// typed candidate modules in `data`, so a quick-fix never parses the prose.
#[must_use]
pub fn to_lsp(diag: &Diagnostic, text: &str, encoding: PositionEncoding) -> lsp_types::Diagnostic {
    let span = diag.primary_span();
    let range = if span == Span::DUMMY {
        lsp_types::Range::default()
    } else {
        span_to_range(text, span, encoding)
    };
    let severity = match diag.severity() {
        Severity::Error | Severity::Bug => DiagnosticSeverity::ERROR,
        Severity::Warning => DiagnosticSeverity::WARNING,
    };
    lsp_types::Diagnostic {
        range,
        severity: Some(severity),
        code: Some(NumberOrString::String(diag.code().as_str().to_owned())),
        code_description: None,
        source: Some("ipe".to_owned()),
        message: ipe_diagnostics::plain_message(diag, text),
        related_information: None,
        tags: None,
        data: import_candidates_data(diag),
    }
}

/// The `data` payload of an import-required diagnostic: its candidate modules.
///
/// A name reached through an unimported qualifier carries its candidates; an
/// operator carries the one module it desugars into. None when a candidate is
/// already imported under an alias: the fix is to write that alias, not to
/// import the module a second time.
fn import_candidates_data(diag: &Diagnostic) -> Option<serde_json::Value> {
    let Diagnostic::Name { msg, .. } = diag else {
        return None;
    };
    let modules: Vec<&str> = match msg {
        NameError::ImportRequired {
            candidates,
            imported_as: None,
            ..
        } => candidates.iter().map(|m| &**m).collect(),
        NameError::OperatorImportRequired { module, .. } => vec![&**module],
        _ => return None,
    };
    Some(serde_json::json!({ IMPORT_CANDIDATES_KEY: modules }))
}

/// The most import actions one diagnostic's `data` can produce.
pub(crate) const MAX_IMPORT_CANDIDATES: usize = 64;

/// The candidate modules an LSP diagnostic's `data` carries, in order; empty
/// when it carries none.
///
/// The client echoes `data` back, so it is untrusted input bound for the
/// document text. The list is taken whole or not at all: it must be at most
/// [`MAX_IMPORT_CANDIDATES`] entries, each a dotted module path (each segment
/// an uppercase-initial identifier), strictly ascending (the producer's sorted,
/// deduplicated order). Any other shape — a newline, a space, a backtick, a
/// control or bidi character, a duplicate, a non-string — yields no
/// candidates, so a partly-dropped list can never shrink an ambiguous
/// qualifier to one "preferred" import.
#[must_use]
pub fn import_candidates(diag: &lsp_types::Diagnostic) -> Vec<String> {
    let Some(entries) = diag
        .data
        .as_ref()
        .and_then(|d| d.get(IMPORT_CANDIDATES_KEY))
        .and_then(serde_json::Value::as_array)
    else {
        return Vec::new();
    };
    if entries.len() > MAX_IMPORT_CANDIDATES {
        return Vec::new();
    }
    let modules: Option<Vec<&str>> = entries
        .iter()
        .map(|m| m.as_str().filter(|m| is_module_path(m)))
        .collect();
    match modules {
        Some(modules) if modules.windows(2).all(|pair| pair.first() < pair.last()) => {
            modules.into_iter().map(str::to_owned).collect()
        }
        Some(_) | None => Vec::new(),
    }
}

/// `true` when `text` is `Seg(.Seg)*`, each segment an ASCII uppercase letter
/// then ASCII letters, digits or `_` (the parser's module-name grammar, so no
/// homoglyph of a real module survives).
fn is_module_path(text: &str) -> bool {
    text.split('.').all(|segment| {
        let mut chars = segment.chars();
        chars.next().is_some_and(|c| c.is_ascii_uppercase())
            && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Lint findings as LSP diagnostics, one entry per owning module.
pub type LintDiagnostics = Vec<(Vec<String>, Vec<lsp_types::Diagnostic>)>;

/// The project resolver's answers for each module of `user_texts`, for the linter.
///
/// The import graph is checked first: on a cycle every module is left out,
/// since the resolver must never be demanded on a cyclic graph. A module the
/// resolver refuses is left out too. Each answer is projected over the text
/// the database holds for that module, the text `user_texts` copied out of it.
#[must_use]
pub fn lint_resolutions(
    db: &IpeDatabase,
    root: SourceRoot,
    entry: ipe_db::SourceFile,
    user_texts: &BTreeMap<Vec<String>, String>,
) -> BTreeMap<Vec<String>, ipe_lint::Resolution> {
    if ipe_db::topo_order(db, root, entry).is_err() {
        return BTreeMap::new();
    }
    let files = root.files(db);
    user_texts
        .iter()
        .filter_map(|(module, text)| {
            let file = files.get(module)?;
            let canonical = ipe_db::canonicalize(db, root, *file).as_ref().ok()?;
            let names =
                ipe_lint::ResolvedNames::project(&canonical.names, &db.interner().lock(), text);
            Some((module.clone(), ipe_lint::Resolution::Resolved(names)))
        })
        .collect()
}

/// Run the linter over the project's user modules and return each finding as an
/// LSP diagnostic, keyed by owning module.
///
/// This is the transport that surfaces lint findings live in the editor
/// alongside the compiler's own diagnostics (the way clippy flows through
/// rust-analyzer).
///
/// `user_texts` is the source of each module the editor owns a file for
/// (injected stdlib is excluded — the linter reasons over the user's code).
/// `resolutions` holds the project resolver's answers for each module it
/// resolved; a module it lacks lints unresolved, and a rule needing resolution
/// stays silent there. `config` is the resolved `lint.ipe` (or defaults). The message reuses the
/// finding's own prose; the help lines are appended so the editor shows the same
/// teaching the CLI does. `probe` is polled through the lint run and before
/// each finding's position conversion, so a superseded worker stops between
/// rules or findings instead of finishing the pass.
///
/// # Errors
///
/// Returns the probe's `Cancelled` value when the run was cut short; a partial
/// finding set is never returned as complete.
pub fn collect_lint<P: ipe_lint::CancelProbe>(
    user_texts: &BTreeMap<Vec<String>, String>,
    resolutions: &BTreeMap<Vec<String>, ipe_lint::Resolution>,
    config: &ipe_lint::LintConfig,
    encoding: PositionEncoding,
    probe: &P,
) -> Result<LintDiagnostics, P::Cancelled> {
    let modules: Vec<ipe_lint::SourceModule> = user_texts
        .iter()
        .map(|(module, source)| ipe_lint::SourceModule {
            module: module.clone(),
            source: source.clone(),
            resolution: resolutions
                .get(module)
                .cloned()
                .unwrap_or(ipe_lint::Resolution::Unresolved),
        })
        .collect();
    let report = ipe_lint::run(&modules, config, probe)?;

    let mut per_module: BTreeMap<Vec<String>, Vec<lsp_types::Diagnostic>> = BTreeMap::new();
    for finding in &report.findings {
        probe.poll()?;
        let Some(text) = user_texts.get(&finding.module) else {
            continue;
        };
        let severity = match config.severity_of(finding.rule) {
            ipe_lint::Severity::Deny => DiagnosticSeverity::ERROR,
            // A warn-level (or allow, though allow never reaches here) lint is a
            // hint in the editor — advisory, never a build blocker.
            ipe_lint::Severity::Warn | ipe_lint::Severity::Allow => DiagnosticSeverity::WARNING,
        };
        let range = span_to_range(text, finding.span, encoding);
        let message = if finding.help.is_empty() {
            finding.message.clone()
        } else {
            format!("{}\n{}", finding.message, finding.help.join("\n"))
        };
        // The fix rides in `data` (raw JSON, `lsp_types::Diagnostic`'s only
        // extension point) so the generic code-action provider can build an
        // edit from any rule's finding without re-running the linter or
        // re-parsing the module. A finding with no `Fix` — every finding of a
        // `NotFixable` rule — carries no `data`.
        let data = finding.fix.as_ref().map(|fix| {
            serde_json::json!({
                "fix": {
                    "describe": fix.describe.clone(),
                    "lo": fix.span.lo,
                    "hi": fix.span.hi,
                    "replacement": fix.replacement.clone(),
                }
            })
        });
        per_module
            .entry(finding.module.clone())
            .or_default()
            .push(lsp_types::Diagnostic {
                range,
                severity: Some(severity),
                code: Some(NumberOrString::String(format!("lint/{}", finding.rule))),
                code_description: None,
                source: Some("ipe-lint".to_owned()),
                message,
                related_information: None,
                tags: None,
                data,
            });
    }
    Ok(per_module.into_iter().collect())
}
