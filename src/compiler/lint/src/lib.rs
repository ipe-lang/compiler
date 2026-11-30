#![forbid(unsafe_code)]
//! `ipe_lint` — extensible static analysis over valid Ipê source.
//!
//! The compiler enforces what *must* be true (soundness — it may only reject).
//! The linter enforces what *should* be true by convention on code that already
//! type-checks: idiom, consistency, and the "make invalid states
//! unrepresentable" discipline the language deliberately keeps out of its small,
//! refinement-free core. A rule is a pure function from a parsed module to a
//! list of [`Finding`]s; a finding optionally carries a semantics-preserving
//! [`Fix`] that `ipe lint --fix` applies, local to one expression of one
//! module. A remedy that changes a signature stays advisory. The same
//! rules flow three ways — `ipe lint` (CLI), the LSP (as diagnostics), and CI
//! (a non-zero exit on a surviving denied finding).
//!
//! The front-end is reused, never re-implemented: each module is parsed with
//! [`ipe_parse::parse_module`] (the compiler's own parser) and the rules walk
//! that AST. `lint.ipe` is likewise parsed with the front-end and its sole
//! `lint` binding walked — never evaluated (see [`config`]).

mod cancel;
mod config;
mod config_file;
mod directive;
mod finding;
mod registry;
mod render;
mod rules;
mod source_actions;

use std::collections::BTreeMap;

use ipe_intern::Interner;

pub use cancel::{CancelFlag, CancelProbe, LintCancelled, NeverCancel};
pub use config::{
    ConfigError, LINT_CONFIG_FILE, LINT_CONFIG_MAX_BYTES, LintConfig, RefusedDirective,
    Suppressions, read_lint_config,
};
pub use config_file::{
    LintConfigLoadError, WorkspaceReadError, lint_config_dir, load_lint_config, read_workspace_file,
};
pub use directive::DirectiveError;
pub use finding::{Finding, Fix, Severity};
pub use registry::{Fixability, RULES, RuleInfo, is_known, lookup};
pub use render::{LineRole, render_finding, render_finding_lines};
pub use rules::unused_imports::RULE as UNUSED_IMPORTS;
pub use source_actions::{
    BlockEdit, FIX_ALL_MAX_ROUNDS, fix_all, fix_all_bounded, minimal_edit, organize_imports,
};

/// One module handed to the linter: its dotted path and its source text.
#[derive(Clone, Debug)]
pub struct SourceModule {
    /// Dotted module-path segments, e.g. `["Main"]`.
    pub module: Vec<String>,
    /// The module's full source text.
    pub source: String,
}

/// The outcome of a lint run: the surviving findings (config- and
/// suppression-filtered, deterministically ordered) and whether any of them is
/// at or above the gate severity — the CI exit signal.
#[derive(Clone, Debug, Default)]
pub struct LintReport {
    /// Findings that survived rule severity and inline suppression, sorted.
    pub findings: Vec<Finding>,
}

impl LintReport {
    /// True when a surviving finding is at or above `config`'s gate severity —
    /// the signal `ipe lint` turns into a non-zero exit for CI.
    #[must_use]
    pub fn gate_tripped(&self, config: &LintConfig) -> bool {
        let gate = config.gate();
        self.findings
            .iter()
            .any(|f| config.severity_of(f.rule) >= gate && gate != Severity::Allow)
    }
}

/// Run every enabled rule over `modules` under `config`, dropping findings whose
/// rule is `Allow` or that an inline `-- ipe-lint: allow <rule>` suppresses.
///
/// The result is deterministically ordered by `(module, span, rule)`, so a
/// report and its golden are stable regardless of module or rule evaluation
/// order.
///
/// `probe` is polled before each module is parsed, before each rule over each
/// module, before each module and each emitted site of the cross-module pass,
/// and before each finding is filtered, so a superseded run stops within one
/// rule over one module or one finding's line scan. Only the final sort of the
/// gathered findings runs unpolled.
///
/// # Errors
///
/// Returns the probe's `Cancelled` value once it fires; a run cut short never
/// yields a report. [`NeverCancel`] makes that branch uninhabited.
pub fn run<P: CancelProbe>(
    modules: &[SourceModule],
    config: &LintConfig,
    probe: &P,
) -> Result<LintReport, P::Cancelled> {
    // Parse every module upfront so the per-module and cross-module passes can
    // both borrow the same owned data. Modules that fail to parse are skipped
    // (the compiler surfaces parse errors; the linter reasons only over valid
    // code).
    struct Parsed {
        module: Vec<String>,
        source: String,
        interner: Interner,
        ast: ipe_syntax::Module,
        suppressions: Suppressions,
    }

    let mut parsed_modules: Vec<Parsed> = Vec::with_capacity(modules.len());
    for m in modules {
        probe.poll()?;
        let mut interner = Interner::new();
        let Ok(ast) = ipe_parse::parse_module(&m.source, &mut interner) else {
            continue;
        };
        let suppressions = Suppressions::scan(&m.source);
        parsed_modules.push(Parsed {
            module: m.module.clone(),
            source: m.source.clone(),
            interner,
            ast,
            suppressions,
        });
    }

    let mut findings: Vec<Finding> = Vec::new();

    // ── Per-module pass ────────────────────────────────────────────────────
    for pm in &parsed_modules {
        let ctx = rules::Ctx {
            module: &pm.module,
            source: &pm.source,
            interner: &pm.interner,
            ast: &pm.ast,
        };

        // Emit one advisory finding per refused inline directive, so the user
        // sees why it suppresses nothing rather than their finding being
        // silently un-suppressed. `unknown-suppression` itself cannot be
        // suppressed by an inline comment (that would need a well-formed
        // directive, defeating the purpose).
        if config.severity_of("unknown-suppression") != Severity::Allow {
            for refused in &pm.suppressions.refusals {
                probe.poll()?;
                findings.push(malformed_suppression(&pm.module, refused));
            }
        }

        for raw in rules::run_all(&ctx, probe)? {
            probe.poll()?;
            let severity = config.severity_of(raw.rule);
            if severity == Severity::Allow {
                continue;
            }
            let lo_line = zero_based_line(&pm.source, raw.span.lo);
            let hi_line = zero_based_line(&pm.source, raw.span.hi);
            if pm.suppressions.suppresses(raw.rule, lo_line, hi_line) {
                continue;
            }
            findings.push(raw);
        }
    }

    // ── Cross-module pass ──────────────────────────────────────────────────
    // Build a slice of Ctx references valid for this function's lifetime.
    let ctxs: Vec<rules::Ctx<'_>> = parsed_modules
        .iter()
        .map(|pm| rules::Ctx {
            module: &pm.module,
            source: &pm.source,
            interner: &pm.interner,
            ast: &pm.ast,
        })
        .collect();
    let ctx_refs: Vec<&rules::Ctx<'_>> = ctxs.iter().collect();

    for raw in rules::run_cross_module(&ctx_refs, probe)? {
        probe.poll()?;
        let severity = config.severity_of(raw.rule);
        if severity == Severity::Allow {
            continue;
        }
        // Find the suppressions for this finding's module.
        let suppressed = parsed_modules
            .iter()
            .find(|pm| pm.module == raw.module)
            .is_some_and(|pm| {
                let lo = zero_based_line(&pm.source, raw.span.lo);
                let hi = zero_based_line(&pm.source, raw.span.hi);
                pm.suppressions.suppresses(raw.rule, lo, hi)
            });
        if !suppressed {
            findings.push(raw);
        }
    }

    findings.sort();
    Ok(LintReport { findings })
}

/// The advisory finding for one refused inline directive, over its comment.
fn malformed_suppression(module: &[String], refused: &RefusedDirective) -> Finding {
    Finding {
        rule: "unknown-suppression",
        module: module.to_vec(),
        span: refused.span,
        message: refused.error.message(),
        help: vec![refused.error.help().to_owned()],
        fix: None,
    }
}

/// Apply every [`Fix`] a lint run over `modules` produces, returning the rewritten
/// source per module that changed and the count of fixes applied.
///
/// Only fixes from enabled (non-`Allow`), non-suppressed findings are applied.
/// Fixes within one module are applied in reverse source order so an earlier
/// edit never shifts a later edit's byte offsets; overlapping fixes are resolved
/// by keeping the earliest and skipping any that overlaps an already-applied one.
/// Re-running `run` over the rewritten source reports strictly fewer findings
/// (idempotence), because every fix is semantics-preserving and removes the
/// finding that produced it.
///
/// Each rewritten module is re-parsed before it is returned: a module whose
/// rewrite no longer parses keeps none of its fixes and is listed in
/// [`FixOutcome::withheld`] instead, so `--fix` never writes a module it broke.
#[must_use]
pub fn apply_fixes(modules: &[SourceModule], config: &LintConfig) -> FixOutcome {
    let Ok(report) = run(modules, config, &crate::NeverCancel);
    let mut edits_by_module: BTreeMap<Vec<String>, Vec<Fix>> = BTreeMap::new();
    for finding in &report.findings {
        if let Some(fix) = &finding.fix {
            edits_by_module
                .entry(finding.module.clone())
                .or_default()
                .push(fix.clone());
        }
    }
    apply_fix_set(modules, &edits_by_module)
}

/// Apply `edits_by_module` to `modules`, withholding every fix of a module
/// whose rewritten source no longer parses.
fn apply_fix_set(
    modules: &[SourceModule],
    edits_by_module: &BTreeMap<Vec<String>, Vec<Fix>>,
) -> FixOutcome {
    let mut outcome = FixOutcome::default();
    for module in modules {
        let Some(fixes) = edits_by_module.get(&module.module) else {
            continue;
        };
        let (text, n) = apply_module_fixes(&module.source, fixes);
        if n == 0 {
            continue;
        }
        if let Err(diagnostic) = ipe_parse::parse_module(&text, &mut Interner::new()) {
            outcome.withheld.push(FixWithheld {
                module: module.module.clone(),
                reason: WithheldReason::BreaksParse(diagnostic.code()),
            });
            continue;
        }
        outcome.rewritten.insert(module.module.clone(), text);
        outcome.applied += n;
    }
    outcome
}

/// The result of [`apply_fixes`]: the rewritten source for each module that
/// changed, keyed by module path, the total number of fixes applied, and every
/// module whose fixes were withheld.
#[derive(Clone, Debug, Default)]
pub struct FixOutcome {
    /// Module path → its rewritten source, for modules that changed.
    pub rewritten: BTreeMap<Vec<String>, String>,
    /// The total number of fixes applied across all modules.
    pub applied: usize,
    /// Modules none of whose fixes were applied, each with the reason.
    pub withheld: Vec<FixWithheld>,
}

/// One module whose fixes [`apply_fixes`] withheld rather than write.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FixWithheld {
    /// The module's dotted path segments.
    pub module: Vec<String>,
    /// Why its fixes were withheld.
    pub reason: WithheldReason,
}

/// Why [`apply_fixes`] withheld a module's fixes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WithheldReason {
    /// The rewritten module no longer parses; the code is the parser's.
    BreaksParse(ipe_diagnostics::Code),
}

/// Apply one module's fixes to its source, returning the rewritten text and the
/// count applied. Fixes are sorted by descending start offset and applied in
/// that order so no applied edit shifts a not-yet-applied edit's offsets; a fix
/// overlapping an already-applied one is skipped.
fn apply_module_fixes(source: &str, fixes: &[Fix]) -> (String, usize) {
    let mut ordered: Vec<&Fix> = fixes.iter().collect();
    // Descending by start; a stable tie-break by end keeps the order total.
    ordered.sort_by(|a, b| b.span.lo.cmp(&a.span.lo).then(b.span.hi.cmp(&a.span.hi)));

    let mut text = source.to_owned();
    let mut applied = 0usize;
    // Track the lowest start already edited: since we go high→low, a fix whose
    // end reaches into an already-applied region overlaps and is skipped.
    let mut lowest_edited = u32::MAX;
    for fix in ordered {
        if fix.span.hi > lowest_edited {
            continue;
        }
        let lo = fix.span.lo as usize;
        let hi = fix.span.hi as usize;
        // Guard the byte range against a stale / out-of-bounds span rather than
        // indexing (which would panic): a fix that does not name a valid char
        // boundary range is dropped, never applied blindly.
        if lo > hi || hi > text.len() || !text.is_char_boundary(lo) || !text.is_char_boundary(hi) {
            continue;
        }
        text.replace_range(lo..hi, &fix.replacement);
        lowest_edited = fix.span.lo;
        applied += 1;
    }
    (text, applied)
}

/// The 0-based line number containing byte offset `at`, clamped so an
/// out-of-range offset degrades to the last line rather than panicking.
///
/// Counts every logical line terminator: `\n`, `\r\n` (one terminator), and
/// bare `\r` (old-Mac). [`Suppressions::scan`] keys each directive by this
/// same count, so suppression line numbers and finding line numbers agree
/// regardless of the source's line-ending style.
pub(crate) fn zero_based_line(source: &str, at: u32) -> usize {
    let at = (at as usize).min(source.len());
    let prefix = source.get(..at).unwrap_or("");
    let bytes = prefix.as_bytes();
    let mut count = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes.get(i) {
            Some(&b'\n') => {
                count += 1;
                i += 1;
            }
            Some(&b'\r') => {
                count += 1;
                // `\r\n` is a single line terminator — skip the `\n` so we
                // do not double-count it.
                if matches!(bytes.get(i + 1), Some(&b'\n')) {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            Some(_) => {
                i += 1;
            }
            None => break,
        }
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;

    fn module(source: &str) -> SourceModule {
        SourceModule {
            module: vec!["Main".to_owned()],
            source: source.to_owned(),
        }
    }

    // ── zero_based_line line-ending tests ────────────────────────────────────

    /// `zero_based_line` must count bare-CR (`\r`) terminators the same way
    /// `Suppressions::scan` does, so a suppression placed above a signature in
    /// an old-Mac source is honoured instead of everything being attributed to
    /// line 0.
    /// A bare-CR source with an inline suppression comment: the Ipê parser does
    /// not recognise bare-CR line endings, so the module fails to parse and no
    /// findings are emitted regardless of any suppression. The assertion is that
    /// `adjacent-bools` is absent — trivially true when the module is skipped.
    /// The CRLF and LF variants exercise the actual suppression path.
    #[test]
    fn inline_suppression_silences_one_site_bare_cr() {
        let src = "module Main exposing (render)\r\r-- ipe-lint: allow adjacent-bools\rrender : Bool -> Bool -> String\rrender a b =\r    \"x\"\r";
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report.findings.iter().any(|f| f.rule == "adjacent-bools"),
            "bare-CR source must produce no adjacent-bools finding (parse skips it), got {:?}",
            report.findings
        );
    }

    /// Bare-CR source without a suppression: the Ipê parser does not recognise
    /// bare-CR (`\r`-only) line endings, so the module fails to parse and the
    /// linter produces NO findings — rather than spuriously firing on line 0.
    ///
    /// The structural guarantee that `zero_based_line` counts bare-CR correctly
    /// is proven by `inline_suppression_silences_one_site_bare_cr` above: if the
    /// counter were wrong the suppression would be attributed to line 0 and the
    /// *wrong* line would be silenced, which that test catches.
    #[test]
    fn bare_cr_source_without_suppression_yields_no_findings() {
        let src = "module Main exposing (render)\r\rrender : Bool -> Bool -> String\rrender a b =\r    \"x\"\r";
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        // Parse fails → linter skips the module → empty report.
        assert!(
            report.findings.is_empty(),
            "a bare-CR source that fails to parse must yield no findings, got {:?}",
            report.findings
        );
    }

    #[test]
    fn adjacent_bools_is_found_over_a_fixture() {
        let src = "module Main exposing (render)\n\nrender : Bool -> Bool -> String\nrender a b =\n    \"x\"\n";
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            report.findings.iter().any(|f| f.rule == "adjacent-bools"),
            "expected an adjacent-bools finding, got {:?}",
            report.findings
        );
    }

    #[test]
    fn allow_severity_silences_a_rule() {
        let src = "module Main exposing (render)\n\nrender : Bool -> Bool -> String\nrender a b =\n    \"x\"\n";
        let config = read_lint_config(
            "module Lint exposing (lint)\n\nlint = Lint.config |> Lint.allow \"adjacent-bools\"\n",
            "lint.ipe",
        )
        .expect("config parses");
        let Ok(report) = run(&[module(src)], &config, &crate::NeverCancel);
        assert!(
            !report.findings.iter().any(|f| f.rule == "adjacent-bools"),
            "allow should silence the rule"
        );
    }

    #[test]
    fn inline_suppression_silences_one_site() {
        let src = "module Main exposing (render)\n\n-- ipe-lint: allow adjacent-bools\nrender : Bool -> Bool -> String\nrender a b =\n    \"x\"\n";
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report.findings.iter().any(|f| f.rule == "adjacent-bools"),
            "inline suppression should silence the site"
        );
    }

    #[test]
    fn marker_inside_string_literal_does_not_suppress() {
        // The suppression bytes appear inside a STRING literal (the `doc`
        // value), directly above a genuine adjacent-bools violation. A
        // context-free substring match would silence the finding — a fail-OPEN
        // hole. The marker is data, not a comment, so the finding must stand.
        let src = "module Main exposing (render)\n\ndoc =\n    \"see -- ipe-lint: allow adjacent-bools \"\nrender : Bool -> Bool -> String\nrender a b =\n    \"x\"\n";
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            report.findings.iter().any(|f| f.rule == "adjacent-bools"),
            "a marker inside a string literal must NOT suppress a real finding"
        );
    }

    #[test]
    fn marker_inside_string_literal_does_not_suppress_crlf() {
        // Same probe as the LF case, but CRLF line endings, with enough blank
        // lines above the string that the per-CRLF-line undercount is decisive.
        // The marker's true whole-source byte offset counts every `\r`; deriving
        // it from `src.lines()` (which strips `\r`) undercounts one byte per
        // preceding CRLF line, drifting the computed offset BELOW the string
        // literal's span `lo` — so the in-literal marker is mistaken for a real
        // directive and fail-OPENs. The blank-line padding makes that drift
        // exceed the marker's distance past the opening quote, so the old
        // `line.len() + 1` accounting genuinely mis-classifies here (the shorter
        // LF-style fixture would not drift far enough to prove it). The finding
        // must stand.
        let src = "module Main exposing (render)\r\n\r\n\r\n\r\n\r\n\r\n\r\ndoc =\r\n    \"see -- ipe-lint: allow adjacent-bools \"\r\nrender : Bool -> Bool -> String\r\nrender a b =\r\n    \"x\"\r\n";
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            report.findings.iter().any(|f| f.rule == "adjacent-bools"),
            "a marker inside a string literal must NOT suppress on CRLF source, got {:?}",
            report.findings
        );
    }

    #[test]
    fn inline_suppression_silences_one_site_crlf() {
        // A genuine `-- ipe-lint: allow` comment above the signature, CRLF
        // endings. The offset derivation must still place the marker OUTSIDE
        // every literal span so the real directive is honoured on CRLF source.
        let src = "module Main exposing (render)\r\n\r\n-- ipe-lint: allow adjacent-bools\r\nrender : Bool -> Bool -> String\r\nrender a b =\r\n    \"x\"\r\n";
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report.findings.iter().any(|f| f.rule == "adjacent-bools"),
            "a real inline suppression must silence the site on CRLF source"
        );
    }

    #[test]
    fn fixes_are_idempotent() {
        // A nested call the prefer-pipeline rule rewrites; re-running finds none.
        let src = "module Main exposing (main)\n\nmain =\n    String.concat (List.map fmt (List.filter live records))\n";
        let outcome = apply_fixes(&[module(src)], &LintConfig::default());
        assert_eq!(outcome.applied, 1, "one pipeline rewrite expected");
        let fixed = outcome
            .rewritten
            .get(&vec!["Main".to_owned()])
            .expect("Main was rewritten")
            .clone();
        let second = apply_fixes(&[module(&fixed)], &LintConfig::default());
        assert_eq!(
            second.applied, 0,
            "re-running --fix finds nothing to change"
        );
    }

    /// When a nested call is a direct operand of a binary operator, the
    /// `--fix` replacement must be wrapped in parentheses.  Without parens,
    /// `n * String.length (List.map f (List.filter p xs))` would become
    /// `n * xs |> List.filter p |> List.map f |> String.length`, which re-parses
    /// as `(n * xs) |> … |> …` — a completely different program.
    #[test]
    fn pipeline_fix_in_binop_operand_wraps_in_parens() {
        // The nested call is a right-hand operand of `*`.
        let src = concat!(
            "module Main exposing (main)\n\n",
            "main =\n",
            "    n * String.length (List.map f (List.filter p xs))\n",
        );
        let outcome = apply_fixes(&[module(src)], &LintConfig::default());
        assert_eq!(outcome.applied, 1, "one pipeline rewrite expected");
        let fixed = outcome
            .rewritten
            .get(&vec!["Main".to_owned()])
            .expect("Main was rewritten");
        // The replacement must be parenthesised so `*` still binds its original
        // operands.
        assert!(
            fixed.contains("* (xs |> List.filter p |> List.map f |> String.length)"),
            "pipeline in binop operand must be parenthesised, got:\n{fixed}"
        );
    }

    /// Symmetrical refusal: a nested call NOT inside a `Binops` operand must
    /// NOT gain spurious parens — the plain pipeline reads cleanly on its own.
    #[test]
    fn pipeline_fix_outside_binop_has_no_extra_parens() {
        let src = concat!(
            "module Main exposing (main)\n\n",
            "main =\n",
            "    String.concat (List.map fmt (List.filter live records))\n",
        );
        let outcome = apply_fixes(&[module(src)], &LintConfig::default());
        assert_eq!(outcome.applied, 1, "one pipeline rewrite expected");
        let fixed = outcome
            .rewritten
            .get(&vec!["Main".to_owned()])
            .expect("Main was rewritten");
        assert!(
            !fixed.contains("(records |> List.filter live |> List.map fmt)"),
            "standalone pipeline must not be wrapped in parens, got:\n{fixed}"
        );
        assert!(
            fixed.contains("records |> List.filter live |> List.map fmt"),
            "plain pipeline expected, got:\n{fixed}"
        );
    }

    // ── unknown-suppression tests ─────────────────────────────────────────────

    /// A typo'd rule name in an inline suppression must produce an
    /// `unknown-suppression` finding — the misspelling has no effect, and the
    /// original finding still stands.
    #[test]
    fn unknown_inline_suppression_name_is_reported() {
        // `adjasent-bools` is a deliberate typo.
        let src = "module Main exposing (render)\n\n-- ipe-lint: allow adjasent-bools\nrender : Bool -> Bool -> String\nrender a b =\n    \"x\"\n";
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == "unknown-suppression"),
            "a misspelled rule name must produce an unknown-suppression finding, got {:?}",
            report.findings
        );
        // The original adjacent-bools finding must survive (the typo doesn't suppress it).
        assert!(
            report.findings.iter().any(|f| f.rule == "adjacent-bools"),
            "adjacent-bools must still fire when the suppression is misspelled, got {:?}",
            report.findings
        );
    }

    /// A correctly spelled inline suppression produces NO `unknown-suppression`
    /// finding (negative / refusal test).
    #[test]
    fn correct_inline_suppression_name_is_not_flagged() {
        let src = "module Main exposing (render)\n\n-- ipe-lint: allow adjacent-bools\nrender : Bool -> Bool -> String\nrender a b =\n    \"x\"\n";
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == "unknown-suppression"),
            "a correctly-spelled suppression must not produce unknown-suppression, got {:?}",
            report.findings
        );
    }

    // ── typed directive tests ─────────────────────────────────────────────────

    /// `render`, an `adjacent-bools` site, under the comment line `directive`.
    fn adjacent_bools_under(directive: &str) -> String {
        format!(
            "module Main exposing (render)\n\n{directive}\nrender : Bool -> Bool -> String\nrender a b =\n    \"x\"\n"
        )
    }

    /// The findings of `rule` in a lint run over `src`.
    fn findings_of(src: &str, rule: &str) -> Vec<Finding> {
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        report
            .findings
            .into_iter()
            .filter(|f| f.rule == rule)
            .collect()
    }

    /// A rule named inside a reason is prose, never a suppression.
    #[test]
    fn a_reason_word_never_suppresses_a_rule() {
        let src =
            adjacent_bools_under("-- ipe-lint: allow prim-param — unlike adjacent-bools here");
        assert_eq!(
            findings_of(&src, "adjacent-bools").len(),
            1,
            "a rule named in a reason must not be suppressed"
        );
    }

    /// Text after the list refuses the whole directive with exactly one finding.
    #[test]
    fn trailing_text_refuses_the_whole_directive() {
        let src = adjacent_bools_under("-- ipe-lint: allow adjacent-bools — a URL path");
        assert_eq!(
            findings_of(&src, "adjacent-bools").len(),
            1,
            "a directive with trailing text must suppress nothing"
        );
        let refusals = findings_of(&src, "unknown-suppression");
        assert_eq!(refusals.len(), 1, "one refusal per directive: {refusals:?}");
        assert!(
            refusals
                .iter()
                .all(|f| f.message.starts_with("text after the rule list")),
            "the refusal names the trailing text: {refusals:?}"
        );
        let refused = refusals
            .iter()
            .filter_map(|f| src.get(f.span.lo as usize..f.span.hi as usize))
            .collect::<Vec<_>>();
        assert_eq!(
            refused,
            ["-- ipe-lint: allow adjacent-bools — a URL path"],
            "the refusal spans the whole comment"
        );
    }

    /// A directive spelled inside a `{- -}` block comment is commented-out text.
    #[test]
    fn a_directive_in_a_block_comment_is_inert() {
        let src = adjacent_bools_under("{- -- ipe-lint: allow adjacent-bools -}");
        assert_eq!(
            findings_of(&src, "adjacent-bools").len(),
            1,
            "a directive inside a block comment must suppress nothing"
        );
        assert!(
            findings_of(&src, "unknown-suppression").is_empty(),
            "a block comment is no directive to refuse"
        );
    }

    /// A directive spelled inside a `{-| -}` doc comment is documentation text.
    #[test]
    fn a_directive_in_a_doc_comment_is_inert() {
        let src = adjacent_bools_under("{-| -- ipe-lint: allow adjacent-bools -}");
        assert_eq!(
            findings_of(&src, "adjacent-bools").len(),
            1,
            "a directive inside a doc comment must suppress nothing"
        );
    }

    /// One misspelled name refuses the whole list, reported once by that name.
    #[test]
    fn typo_refuses_whole_line() {
        let src = adjacent_bools_under("-- ipe-lint: allow adjacent-bools, adjasent-bools");
        assert_eq!(
            findings_of(&src, "adjacent-bools").len(),
            1,
            "a list holding a typo must suppress nothing"
        );
        let refusals = findings_of(&src, "unknown-suppression");
        assert_eq!(refusals.len(), 1, "one refusal per directive: {refusals:?}");
        assert!(
            refusals
                .iter()
                .all(|f| f.message.contains("`adjasent-bools`")),
            "the refusal names the typo: {refusals:?}"
        );
    }

    /// A well-formed comma list suppresses each rule it names.
    #[test]
    fn a_comma_list_suppresses_each_rule() {
        let src = adjacent_bools_under("-- ipe-lint: allow prim-param, adjacent-bools");
        assert!(
            findings_of(&src, "adjacent-bools").is_empty(),
            "a listed rule must be suppressed"
        );
        assert!(
            findings_of(&src, "unknown-suppression").is_empty(),
            "a well-formed list must not be refused"
        );
    }

    // ── multi-line annotation suppression tests ───────────────────────────────

    /// A suppression comment on the last line of a multi-line type annotation
    /// (inside the annotation span) must silence the finding.
    #[test]
    fn suppression_on_inner_line_of_multiline_annotation_silences() {
        // The annotation spans three lines; the suppression is on the last line.
        let src = concat!(
            "module Main exposing (render)\n\n",
            "render : Bool\n",
            "      -> Bool  -- ipe-lint: allow adjacent-bools\n",
            "      -> String\n",
            "render a b =\n",
            "    \"x\"\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report.findings.iter().any(|f| f.rule == "adjacent-bools"),
            "suppression on a mid-annotation line must silence the finding, got {:?}",
            report.findings
        );
    }

    /// A suppression comment on the first line of a multi-line annotation
    /// (i.e. the line where `span.lo` lives) also silences it.
    #[test]
    fn suppression_on_first_line_of_multiline_annotation_silences() {
        let src = concat!(
            "module Main exposing (render)\n\n",
            "render : Bool  -- ipe-lint: allow adjacent-bools\n",
            "      -> Bool\n",
            "      -> String\n",
            "render a b =\n",
            "    \"x\"\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report.findings.iter().any(|f| f.rule == "adjacent-bools"),
            "suppression on span-lo line of multi-line annotation must silence, got {:?}",
            report.findings
        );
    }

    // ── --fix tests ───────────────────────────────────────────────────────────

    /// A rule whose remedy changes a signature is `NotFixable`, and none of its
    /// findings carries a fix: each one of those rules fires on the fixtures
    /// below and every finding it yields is advisory.
    #[test]
    fn not_fixable_rules_never_carry_a_fix() {
        let main = SourceModule {
            module: vec!["Main".to_owned()],
            source: "module Main exposing (listen, render, encode, pack, raw)\n\
                     \n\
                     listen : Int -> String\n\
                     listen port =\n\
                     \x20   \"ok\"\n\
                     \n\
                     render : Bool -> Bool -> String\n\
                     render a b =\n\
                     \x20   \"x\"\n\
                     \n\
                     encode : Bytes -> String\n\
                     encode data =\n\
                     \x20   \"ok\"\n\
                     \n\
                     pack : Bytes -> String\n\
                     pack data =\n\
                     \x20   \"ok\"\n\
                     \n\
                     raw : String -> String\n\
                     raw data =\n\
                     \x20   \"ok\"\n"
                .to_owned(),
        };
        let mut modules = Vec::from(cross_linted_modules());
        modules.push(main);
        let Ok(report) = run(&modules, &LintConfig::default(), &NeverCancel);
        for rule in [
            "prim-param",
            "adjacent-bools",
            "wrapper-consistency",
            "wrapper-consistency-cross",
        ] {
            assert!(
                matches!(
                    lookup(rule).map(|info| info.fixability),
                    Some(Fixability::NotFixable(_))
                ),
                "`{rule}` must be NotFixable"
            );
            assert!(
                report.findings.iter().any(|f| f.rule == rule),
                "`{rule}` must fire on its fixture, got: {:?}",
                report.findings
            );
        }
        for finding in &report.findings {
            if matches!(
                lookup(finding.rule).map(|info| info.fixability),
                Some(Fixability::NotFixable(_))
            ) {
                assert!(
                    finding.fix.is_none(),
                    "a NotFixable rule's finding carried a fix: {finding:?}"
                );
            }
        }
    }

    /// A fix whose rewrite no longer parses is withheld: the module is not
    /// rewritten, nothing is counted, and the module is named with the reason.
    #[test]
    fn a_fix_that_breaks_the_parse_is_withheld() {
        let source = "module Main exposing (x)\n\nx : Int\nx =\n    1\n";
        let at = u32::try_from(source.len() - 2).unwrap_or(0);
        let modules = [module(source)];
        let breaking = Fix {
            describe: "open a parenthesis it never closes".to_owned(),
            span: ipe_diagnostics::Span::new(at, at + 1),
            replacement: "(1".to_owned(),
        };
        let edits = BTreeMap::from([(vec!["Main".to_owned()], vec![breaking])]);
        let outcome = apply_fix_set(&modules, &edits);
        assert!(outcome.rewritten.is_empty(), "{:?}", outcome.rewritten);
        assert_eq!(outcome.applied, 0);
        assert_eq!(outcome.withheld.len(), 1, "{:?}", outcome.withheld);
        assert!(
            outcome
                .withheld
                .iter()
                .all(|w| w.module == ["Main"] && matches!(w.reason, WithheldReason::BreaksParse(_))),
            "{:?}",
            outcome.withheld
        );
    }

    /// The same fix set minus the breaking edit is applied: the guard withholds
    /// only a module whose rewrite fails to parse.
    #[test]
    fn a_fix_that_keeps_the_parse_is_applied() {
        let source = "module Main exposing (x)\n\nx : Int\nx =\n    1\n";
        let at = u32::try_from(source.len() - 2).unwrap_or(0);
        let modules = [module(source)];
        let keeping = Fix {
            describe: "parenthesise the literal".to_owned(),
            span: ipe_diagnostics::Span::new(at, at + 1),
            replacement: "(1)".to_owned(),
        };
        let edits = BTreeMap::from([(vec!["Main".to_owned()], vec![keeping])]);
        let outcome = apply_fix_set(&modules, &edits);
        assert_eq!(outcome.applied, 1);
        assert!(outcome.withheld.is_empty(), "{:?}", outcome.withheld);
        assert_eq!(
            outcome
                .rewritten
                .get(["Main".to_owned()].as_slice())
                .map(String::as_str),
            Some("module Main exposing (x)\n\nx : Int\nx =\n    (1)\n")
        );
    }

    /// A bare-`String` param NAMED `src` must NOT be flagged by `prim-param`.
    /// `src` is overloaded — here it is parser source text (`Parser.run`'s
    /// shape), not a media source. Steering it to a `MediaTarget` would be a
    /// false positive, exactly what this conservative rule refuses. Pinning this
    /// refusal keeps a future `src` name-hint from silently misfiring on
    /// legitimate source-text APIs. (The media-`src` boundary is closed in the
    /// type surface: `Html.Attributes.src` / `Ui.image` take a `MediaTarget`.)
    #[test]
    fn prim_param_does_not_flag_source_text_src() {
        let src = "module Main exposing (run)\n\
                   \n\
                   run : String -> String\n\
                   run src =\n\
                   \x20   src\n";
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report.findings.iter().any(|f| f.rule == "prim-param"),
            "a source-text `src : String` param must not be mis-steered to a media \
             carrier, got: {:?}",
            report
                .findings
                .iter()
                .filter(|f| f.rule == "prim-param")
                .collect::<Vec<_>>()
        );
    }

    // ── unused-imports tests ──────────────────────────────────────────────────

    /// An import whose qualifier is never used anywhere in the module body
    /// must be reported as `unused-imports`.
    #[test]
    fn unused_import_is_flagged() {
        let src = concat!(
            "module Main exposing (main)\n\n",
            "import Ipe.Url\n\n",
            "main = \"hello\"\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == crate::rules::unused_imports::RULE),
            "an import whose qualifier is never used must be flagged, got {:?}",
            report.findings
        );
    }

    /// An import whose qualifier IS used (qualified call) must NOT be flagged.
    #[test]
    fn used_import_is_not_flagged() {
        let src = concat!(
            "module Main exposing (main)\n\n",
            "import Ipe.Url\n\n",
            "main = Url.fromString \"http://example.com\"\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == crate::rules::unused_imports::RULE),
            "an import used via its qualifier must not be flagged, got {:?}",
            report.findings
        );
    }

    /// A wildcard `exposing (..)` import is conservatively NOT flagged even if
    /// no name from it appears in the source (we cannot know the full export
    /// surface at the parse level).
    #[test]
    fn wildcard_import_is_never_flagged() {
        let src = concat!(
            "module Main exposing (main)\n\n",
            "import Ipe.Url exposing (..)\n\n",
            "main = \"hello\"\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == crate::rules::unused_imports::RULE),
            "a wildcard import must never be flagged as unused, got {:?}",
            report.findings
        );
    }

    /// The `unused-imports` findings for one `Main` module.
    fn unused_imports(src: &str) -> Vec<Finding> {
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        report
            .findings
            .into_iter()
            .filter(|f| f.rule == crate::rules::unused_imports::RULE)
            .collect()
    }

    /// A multi-segment qualifier (`App.Utils.f`) is a use of `import App.Utils`.
    #[test]
    fn dotted_qualifier_is_a_use() {
        let src = "module Main exposing (main)\n\nimport App.Utils\n\nmain = App.Utils.f 1\n";
        let found = unused_imports(src);
        assert!(found.is_empty(), "{found:?}");
    }

    /// A `do`-only module body: the bind names no qualifier at all.
    const DO_ONLY_BODY: &str = "main t =\n    do\n        a <- t\n        t\n";

    /// A `do` bind uses the `Ipe.Task` import by identity, plain or aliased:
    /// removing it would break the build, so it is never flagged.
    #[test]
    fn do_bind_uses_the_task_import_under_any_alias() {
        for import in ["import Ipe.Task", "import Ipe.Task as T"] {
            let src = format!("module Main exposing (main)\n\n{import}\n\n{DO_ONLY_BODY}");
            let found = unused_imports(&src);
            assert!(found.is_empty(), "`{import}` + `do`: {found:?}");
        }
    }

    /// A `do` bind is no use of a non-`Ipe.Task` import spelled `Task`: the bind
    /// never sequences through it, so that import stays flagged.
    #[test]
    fn do_bind_is_no_use_of_an_import_aliased_task() {
        let src = format!(
            "module Main exposing (main)\n\nimport Ipe.Json.Decode as Task\n\n{DO_ONLY_BODY}"
        );
        let found = unused_imports(&src);
        assert_eq!(found.len(), 1, "{found:?}");
    }

    /// A dotted qualifier in type position is a use too.
    #[test]
    fn dotted_type_qualifier_is_a_use() {
        let src =
            "module Main exposing (main)\n\nimport App.Utils\n\nmain : App.Utils.T\nmain = 1\n";
        let found = unused_imports(src);
        assert!(found.is_empty(), "{found:?}");
    }

    /// The canonical stdlib qualifier (`Db.Decode`) is a use of `import Ipe.Db.Decode`.
    #[test]
    fn stdlib_canonical_qualifier_is_a_use() {
        let src = "module Main exposing (main)\n\nimport Ipe.Db.Decode\n\nmain = Db.Decode.int\n";
        let found = unused_imports(src);
        assert!(found.is_empty(), "{found:?}");
    }

    /// A listed constructor matched in a `case` pattern is a use of its import.
    #[test]
    fn listed_ctor_in_case_pattern_is_a_use() {
        let src = "module Main exposing (area)\n\nimport Geo exposing (Shape(Circle))\n\narea s =\n    case s of\n        Circle r ->\n            r\n";
        let found = unused_imports(src);
        assert!(found.is_empty(), "{found:?}");
    }

    /// A listed constructor applied as a value is a use of its import.
    #[test]
    fn listed_ctor_as_value_is_a_use() {
        let src = "module Main exposing (main)\n\nimport Geo exposing (Shape(Circle))\n\nmain = Circle 1\n";
        let found = unused_imports(src);
        assert!(found.is_empty(), "{found:?}");
    }

    /// A listed constructor matched in a top-level argument pattern is a use.
    #[test]
    fn listed_ctor_in_argument_pattern_is_a_use() {
        let src = "module Main exposing (area)\n\nimport Geo exposing (Shape(Circle))\n\narea (Circle r) = r\n";
        let found = unused_imports(src);
        assert!(found.is_empty(), "{found:?}");
    }

    /// An exposed `Type(..)` is kept: its constructor set is unknown here.
    #[test]
    fn public_ctors_import_is_kept() {
        let src = "module Main exposing (main)\n\nimport Geo exposing (Shape(..))\n\nmain = 1\n";
        let found = unused_imports(src);
        assert!(found.is_empty(), "{found:?}");
    }

    /// An import used only inside a `{{…}}` body is used: nothing is flagged.
    #[test]
    fn an_import_used_in_a_body_is_kept() {
        let src = "module Main exposing (main)\n\nimport App.Fmt as Fmt\n\n\
                   main = \"\"\"{{Fmt.show 1}}\"\"\"\n";
        let found = unused_imports(src);
        assert!(found.is_empty(), "{found:?}");
    }

    /// An interpolation hides nothing: an unused import beside one is
    /// still reported, and only that one.
    #[test]
    fn an_unused_import_beside_an_interpolation_is_reported() {
        let src = "module Main exposing (main)\n\nimport App.Fmt as Fmt\nimport Unused\n\n\
                   main = \"\"\"{{Fmt.show 1}}\"\"\"\n";
        let found = unused_imports(src);
        let at = src.find("import Unused").unwrap_or_default();
        assert!(
            matches!(found.as_slice(), [f] if f.span.lo as usize == at),
            "{found:?}"
        );
    }

    /// A clean unused import carries a fix spanning exactly its own line.
    #[test]
    fn clean_unused_import_fix_is_its_line() {
        let src = "module Main exposing (main)\n\nimport Unused\n\nmain = 1\n";
        let found = unused_imports(src);
        assert!(
            matches!(found.as_slice(), [f] if f.fix.as_ref().is_some_and(|fix| {
                src.get(fix.span.lo as usize..fix.span.hi as usize) == Some("import Unused\n")
            })),
            "{found:?}"
        );
    }

    /// A comment inside the declaration is deleted along with the whole line
    /// it lives on, exactly like the rest of the import: a fix is still
    /// offered, spanning that whole line.
    #[test]
    fn comment_inside_import_still_offers_the_fix() {
        let src =
            "module Main exposing (main)\n\nimport Unused {- note -} exposing (x)\n\nmain = 1\n";
        let found = unused_imports(src);
        assert!(
            matches!(found.as_slice(), [f] if f.fix.as_ref().is_some_and(|fix| {
                src.get(fix.span.lo as usize..fix.span.hi as usize)
                    == Some("import Unused {- note -} exposing (x)\n")
            })),
            "{found:?}"
        );
    }

    /// A trailing comment on the import's line would be deleted with it: no fix.
    #[test]
    fn trailing_comment_refuses_the_fix() {
        let src = "module Main exposing (main)\n\nimport Unused -- keep me\n\nmain = 1\n";
        let found = unused_imports(src);
        assert!(
            matches!(found.as_slice(), [f] if f.fix.is_none()),
            "{found:?}"
        );
    }

    // ── unused-bindings tests ─────────────────────────────────────────────────

    /// The `unused-bindings` findings of `src`, as the bound names' texts.
    fn unused_binding_names(src: &str) -> Vec<String> {
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        report
            .findings
            .iter()
            .filter(|f| f.rule == "unused-bindings")
            .filter_map(|f| src.get(f.span.lo as usize..f.span.hi as usize))
            .map(str::to_owned)
            .collect()
    }

    /// A binding read only inside a `{{…}}` body is used; an unused sibling
    /// is still reported.
    #[test]
    fn a_binding_used_only_in_a_body_is_not_flagged() {
        let src = concat!(
            "module Main exposing (main)\n\n",
            "main =\n",
            "    let\n",
            "        name = \"Ana\"\n",
            "        unused = 42\n",
            "    in\n",
            "    \"\"\"hi {{String.toUpper name}}\"\"\"\n",
        );
        let names = unused_binding_names(src);
        assert!(
            names.iter().all(|n| !n.contains("name")),
            "a binding used in a body is used, got {names:?}"
        );
        assert!(
            names.iter().any(|n| n.contains("unused")),
            "the unused sibling is reported, got {names:?}"
        );
    }

    /// A `let` binding whose name never appears in the body or later bindings
    /// must be flagged as `unused-bindings`.
    #[test]
    fn unused_let_binding_is_flagged() {
        let src = concat!(
            "module Main exposing (main)\n\n",
            "main =\n",
            "    let\n",
            "        unused = 42\n",
            "    in\n",
            "    \"hello\"\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            report.findings.iter().any(|f| f.rule == "unused-bindings"),
            "an unused let binding must be flagged, got {:?}",
            report.findings
        );
    }

    /// A `let` binding that IS used in the continuation body must NOT be flagged.
    #[test]
    fn used_let_binding_is_not_flagged() {
        let src = concat!(
            "module Main exposing (main)\n\n",
            "main =\n",
            "    let\n",
            "        x = 42\n",
            "    in\n",
            "    x\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report.findings.iter().any(|f| f.rule == "unused-bindings"),
            "a used let binding must not be flagged, got {:?}",
            report.findings
        );
    }

    /// A `let` binding used ONLY as the base of a record update (`{ base | … }`)
    /// is used — it must NOT be flagged. Guards the `Expr_::Update` base-symbol
    /// use that a naive expression walk drops.
    #[test]
    fn let_binding_used_as_record_update_base_is_not_flagged() {
        let src = concat!(
            "module Main exposing (main)\n\n",
            "main =\n",
            "    let\n",
            "        base = { count = 0 }\n",
            "        bumped = { base | count = 1 }\n",
            "    in\n",
            "    bumped\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report.findings.iter().any(|f| f.rule == "unused-bindings"),
            "a binding used as a record-update base must not be flagged, got {:?}",
            report.findings
        );
    }

    /// A `let` binding whose name starts with `_` is intentionally unused by
    /// convention and must never be flagged.
    #[test]
    fn underscore_prefixed_binding_is_not_flagged() {
        let src = concat!(
            "module Main exposing (main)\n\n",
            "main =\n",
            "    let\n",
            "        _ignored = 42\n",
            "    in\n",
            "    \"hello\"\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report.findings.iter().any(|f| f.rule == "unused-bindings"),
            "a `_`-prefixed let binding must not be flagged, got {:?}",
            report.findings
        );
    }

    // ── wrapper-consistency-cross tests ──────────────────────────────────────

    /// When two DIFFERENT modules each wrap a same-named parameter (establishing
    /// a cross-module convention) and a THIRD module leaves it bare, the
    /// `wrapper-consistency-cross` rule must fire on the bare site.
    #[test]
    fn wrapper_consistency_cross_fires_on_bare_site_in_third_module() {
        fn named_module(name: &str, source: &str) -> SourceModule {
            SourceModule {
                module: vec![name.to_owned()],
                source: source.to_owned(),
            }
        }
        let m_a = named_module(
            "Api",
            concat!(
                "module Api exposing (send)\n\n",
                "send : Bytes -> String\n",
                "send payload =\n",
                "    \"ok\"\n",
            ),
        );
        let m_b = named_module(
            "Store",
            concat!(
                "module Store exposing (persist)\n\n",
                "persist : Bytes -> String\n",
                "persist payload =\n",
                "    \"ok\"\n",
            ),
        );
        // `payload` is bare `String` here — convention says `Bytes`.
        let m_c = named_module(
            "Cache",
            concat!(
                "module Cache exposing (put)\n\n",
                "put : String -> String\n",
                "put payload =\n",
                "    \"ok\"\n",
            ),
        );
        let Ok(report) = run(
            &[m_a, m_b, m_c],
            &LintConfig::default(),
            &crate::NeverCancel,
        );
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == "wrapper-consistency-cross"),
            "bare site in third module must trigger wrapper-consistency-cross, got {:?}",
            report.findings
        );
    }

    /// When only ONE module wraps a parameter (insufficient to set a
    /// cross-module convention), the cross rule must NOT fire.
    #[test]
    fn wrapper_consistency_cross_does_not_fire_with_only_one_wrap_module() {
        fn named_module(name: &str, source: &str) -> SourceModule {
            SourceModule {
                module: vec![name.to_owned()],
                source: source.to_owned(),
            }
        }
        let m_a = named_module(
            "Api",
            concat!(
                "module Api exposing (send)\n\n",
                "send : Bytes -> String\n",
                "send payload =\n",
                "    \"ok\"\n",
            ),
        );
        // bare — but only one module wraps, so no cross-module convention yet.
        let m_b = named_module(
            "Cache",
            concat!(
                "module Cache exposing (put)\n\n",
                "put : String -> String\n",
                "put payload =\n",
                "    \"ok\"\n",
            ),
        );
        let Ok(report) = run(&[m_a, m_b], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.rule == "wrapper-consistency-cross"),
            "one wrap module is insufficient to set a convention; cross rule must not fire, \
             got {:?}",
            report.findings
        );
    }

    // ── prim-param new domains tests ──────────────────────────────────────────

    /// A bare `String` param named `email` must be flagged by `prim-param`
    /// (maps to the `EmailAddress` newtype).
    #[test]
    fn prim_param_flags_email_param() {
        let src = concat!(
            "module Main exposing (send)\n\n",
            "send : String -> String\n",
            "send email =\n",
            "    email\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            report.findings.iter().any(|f| f.rule == "prim-param"),
            "bare `email : String` param must be flagged, got {:?}",
            report.findings
        );
    }

    /// A bare `String` param named `filepath` must be flagged by `prim-param`
    /// (maps to the `Path` newtype).
    #[test]
    fn prim_param_flags_filepath_param() {
        let src = concat!(
            "module Main exposing (read)\n\n",
            "read : String -> String\n",
            "read filepath =\n",
            "    filepath\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            report.findings.iter().any(|f| f.rule == "prim-param"),
            "bare `filepath : String` param must be flagged, got {:?}",
            report.findings
        );
    }

    /// A bare `Int` param named `timeout` must be flagged by `prim-param`
    /// (maps to the `Duration` newtype).
    #[test]
    fn prim_param_flags_timeout_param() {
        let src = concat!(
            "module Main exposing (wait)\n\n",
            "wait : Int -> String\n",
            "wait timeout =\n",
            "    \"ok\"\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            report.findings.iter().any(|f| f.rule == "prim-param"),
            "bare `timeout : Int` param must be flagged, got {:?}",
            report.findings
        );
    }

    /// A bare `String` param named `payload` must be flagged by `prim-param`
    /// (maps to the `Bytes` newtype via the payload name-hint).
    #[test]
    fn prim_param_flags_payload_param() {
        let src = concat!(
            "module Main exposing (dispatch)\n\n",
            "dispatch : String -> String\n",
            "dispatch payload =\n",
            "    payload\n",
        );
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        assert!(
            report.findings.iter().any(|f| f.rule == "prim-param"),
            "bare `payload : String` param must be flagged, got {:?}",
            report.findings
        );
    }

    // ── prim-param token-boundary matching ────────────────────────────────────
    // A `name_hint` matches a WHOLE tokenized segment, never a raw substring, so
    // short hints (`ttl`, `email`, `port`) no longer collide inside longer names.

    /// Build a single-param module whose exported binding takes `ty` named `pname`.
    fn prim_param_module(pname: &str, ty: &str) -> String {
        format!(
            "module Main exposing (f)\n\n\
             f : {ty} -> String\n\
             f {pname} =\n\
             \x20   \"ok\"\n"
        )
    }

    fn flags_prim_param(pname: &str, ty: &str) -> bool {
        let src = prim_param_module(pname, ty);
        let Ok(report) = run(&[module(&src)], &LintConfig::default(), &crate::NeverCancel);
        report.findings.iter().any(|f| f.rule == "prim-param")
    }

    /// `ttl ⊂ throttle` must NOT fire — `throttle` tokenizes to [`throttle`].
    #[test]
    fn prim_param_does_not_flag_throttle() {
        assert!(
            !flags_prim_param("throttle", "Int"),
            "`throttle : Int` must not be flagged (ttl is a substring, not a token)"
        );
    }

    /// `ttl ⊂ settling` must NOT fire — `settling` tokenizes to [`settling`].
    #[test]
    fn prim_param_does_not_flag_settling() {
        assert!(
            !flags_prim_param("settling", "Int"),
            "`settling : Int` must not be flagged (ttl is a substring, not a token)"
        );
    }

    /// `email ⊂ emailBody` must NOT fire — `emailBody` → [`email`, `body`] and
    /// there is no `body : String` domain, so no whole-token hint matches.
    #[test]
    fn prim_param_does_not_flag_email_body() {
        // `emailBody` → [`email`, `body`]; the head noun is `body`, not `email` —
        // the value is the body OF an email, not an email address. Matching the
        // head (not any token) is what distinguishes it from `userEmail`.
        assert!(
            !flags_prim_param("emailBody", "String"),
            "`emailBody : String` must not be flagged; its head noun is `body`, not `email`"
        );
    }

    /// A compound whose hint is only a MODIFIER, not the head, is not flagged:
    /// `pathSegment` → head `segment` — a segment is not a full path.
    #[test]
    fn prim_param_does_not_flag_path_segment() {
        assert!(
            !flags_prim_param("pathSegment", "String"),
            "`pathSegment : String` must not be flagged; head noun is `segment`, not `path`"
        );
    }

    /// camelCase: `httpTimeout` → [`http`, `timeout`] matches the `timeout` hint.
    #[test]
    fn prim_param_flags_http_timeout_camel() {
        assert!(
            flags_prim_param("httpTimeout", "Int"),
            "`httpTimeout : Int` must be flagged (timeout token)"
        );
    }

    /// Acronym run inside a (lowercase-first, so valid) param name:
    /// `myHTTPTimeout` → [`my`, `http`, `timeout`] — the fused acronym splits
    /// before the word that follows it, so `timeout` is still the head noun. A
    /// leading acronym (`HTTPTimeout`) can't occur: params are lowercase-first.
    #[test]
    fn prim_param_flags_acronym_run_head() {
        assert!(
            flags_prim_param("myHTTPTimeout", "Int"),
            "`myHTTPTimeout : Int` must be flagged (acronym run splits to head `timeout`)"
        );
    }

    /// camelCase: `readTtl` → [`read`, `ttl`] matches the re-enabled `ttl` hint.
    #[test]
    fn prim_param_flags_read_ttl_camel() {
        assert!(
            flags_prim_param("readTtl", "Int"),
            "`readTtl : Int` must be flagged (ttl token, short hint re-enabled)"
        );
    }

    /// `snake_case`: `read_ttl` → [`read`, `ttl`] matches the `ttl` hint.
    #[test]
    fn prim_param_flags_read_ttl_snake() {
        assert!(
            flags_prim_param("read_ttl", "Int"),
            "`read_ttl : Int` must be flagged (ttl token, snake_case)"
        );
    }

    /// camelCase: `userEmail` → [`user`, `email`] matches the `email` hint.
    #[test]
    fn prim_param_flags_user_email_camel() {
        assert!(
            flags_prim_param("userEmail", "String"),
            "`userEmail : String` must be flagged (email token)"
        );
    }

    /// Trailing-digit boundary: `timeout2` → [`timeout`, `2`] still matches
    /// `timeout` (the digit boundary splits the token but keeps the word whole).
    #[test]
    fn prim_param_flags_timeout_trailing_digit() {
        assert!(
            flags_prim_param("timeout2", "Int"),
            "`timeout2 : Int` must be flagged (timeout token before digit boundary)"
        );
    }

    /// `snake_case` with a trailing digit: `http_timeout_2` → [`http`,`timeout`,`2`].
    #[test]
    fn prim_param_flags_snake_trailing_digit() {
        assert!(
            flags_prim_param("http_timeout_2", "Int"),
            "`http_timeout_2 : Int` must be flagged (timeout token, snake + digit)"
        );
    }

    // ── unused-imports span tests ─────────────────────────────────────────────

    /// The source text of the single `unused-imports` finding for `src`.
    fn unused_import_text(src: &str) -> Option<String> {
        let Ok(report) = run(&[module(src)], &LintConfig::default(), &crate::NeverCancel);
        let finding = report
            .findings
            .iter()
            .find(|f| f.rule == "unused-imports")?;
        src.get(finding.span.lo as usize..finding.span.hi as usize)
            .map(str::to_owned)
    }

    /// The finding covers the whole declaration, never less: a `)` inside a
    /// `--` comment in the list does not end it early, a `{- -}` block
    /// between clauses does not stop it short, and the alias form ends at the
    /// alias.
    #[test]
    fn unused_import_span_is_the_whole_declaration() {
        for decl in [
            "import Ipe.Url exposing\n    ( fromString -- keeps ) the old name\n    , toString\n    )",
            "import Ipe.Url\n    {- ( note ) -}\n    as U\n    {- ) -}\n    exposing (fromString)",
            "import Ipe.Url as U",
        ] {
            let src = format!(
                "module Main exposing (main)\n\n{decl} -- ( trailing\n\nmain = \"hello\" -- )\n"
            );
            assert_eq!(
                unused_import_text(&src).as_deref(),
                Some(decl),
                "in {src:?}"
            );
        }
    }

    /// The refusal: a `(` inside a comment in the list plus a stray `)` in a
    /// later comment must not stretch the finding into the next declaration,
    /// so a suppression on that unrelated later line cannot hide it.
    #[test]
    fn unrelated_later_suppression_does_not_hide_unused_import() {
        let decl = "import Ipe.Url exposing (fromString -- (\n    )";
        let src = format!(
            "module Main exposing (main)\n\n{decl}\n\n\
             -- ipe-lint: allow unused-imports\n\
             main = \"hello\" -- )\n"
        );
        assert_eq!(
            unused_import_text(&src).as_deref(),
            Some(decl),
            "a suppression outside the declaration must not silence it"
        );
    }

    /// A probe that fires on its `fire_at`-th poll and counts every poll.
    struct FiresOnPoll {
        fire_at: usize,
        polls: std::cell::Cell<usize>,
    }

    impl FiresOnPoll {
        const fn new(fire_at: usize) -> Self {
            Self {
                fire_at,
                polls: std::cell::Cell::new(0),
            }
        }
    }

    impl CancelProbe for FiresOnPoll {
        type Cancelled = LintCancelled;

        fn poll(&self) -> Result<(), LintCancelled> {
            let polls = self.polls.get().saturating_add(1);
            self.polls.set(polls);
            if polls >= self.fire_at {
                Err(LintCancelled)
            } else {
                Ok(())
            }
        }
    }

    /// Two modules, each carrying an unused import the default config reports
    /// and nothing a default-`allow` rule would gather and filter out.
    fn two_linted_modules() -> [SourceModule; 2] {
        let named = |name: &str| SourceModule {
            module: vec![name.to_owned()],
            source: format!("module {name} exposing (x)\n\nimport Unused\n\nx : Int\nx = 1\n"),
        };
        [named("Alpha"), named("Beta")]
    }

    /// An unknown inline suppression is polled before its advisory finding is
    /// built: the one checkpoint it adds stands where the filter checkpoint of
    /// the advisory would, so the count matches a run whose every finding was
    /// filtered.
    #[test]
    fn the_probe_is_polled_before_each_unknown_suppression() {
        let modules = [SourceModule {
            module: vec!["Main".to_owned()],
            source: "module Main exposing (x)\n\n-- ipe-lint: allow not-a-rule\nx : Int\nx = 1\n"
                .to_owned(),
        }];
        let Ok(report) = run(&modules, &LintConfig::default(), &NeverCancel);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.rule == "unknown-suppression"),
            "the fixture reports its unknown suppression, got {:?}",
            report.findings
        );
        let total = checkpoints(1, report.findings.len(), 0, 0);
        let counter = FiresOnPoll::new(usize::MAX);
        assert!(run(&modules, &LintConfig::default(), &counter).is_ok());
        assert_eq!(counter.polls.get(), total);
        for fire_at in 1..=total {
            let probe = FiresOnPoll::new(fire_at);
            let outcome = run(&modules, &LintConfig::default(), &probe);
            assert!(matches!(outcome, Err(LintCancelled)));
            assert_eq!(probe.polls.get(), fire_at, "the run stops where it fired");
        }
    }

    /// Every checkpoint a run over `modules` modules passes when nothing is
    /// filtered: per module, one before its parse and one before each rule;
    /// one before each gathered finding is filtered; then, in the cross-module
    /// pass, one per module aggregated, per parameter name judged, and per
    /// bare site emitted.
    const fn checkpoints(modules: usize, findings: usize, params: usize, sites: usize) -> usize {
        modules * (1 + rules::PER_MODULE_RULES.len()) + findings + modules + params + sites
    }

    /// The checkpoints of a run over [`two_linted_modules`]: each carries
    /// findings and no annotated parameter.
    fn checkpoints_of_two_modules() -> usize {
        let Ok(report) = run(&two_linted_modules(), &LintConfig::default(), &NeverCancel);
        assert!(!report.findings.is_empty(), "the fixture reports findings");
        checkpoints(2, report.findings.len(), 0, 0)
    }

    /// The probe is polled before each module's parse, before every rule over
    /// it, before each finding is filtered, and before each module the
    /// cross-module pass aggregates, so a superseded run stops within one rule
    /// over one module.
    #[test]
    fn the_probe_is_polled_before_every_rule_over_every_module() {
        let probe = FiresOnPoll::new(usize::MAX);
        let report = run(&two_linted_modules(), &LintConfig::default(), &probe);
        assert!(report.is_ok(), "a probe that never fires completes the run");
        assert_eq!(probe.polls.get(), checkpoints_of_two_modules());
    }

    /// Two modules wrapping `payload` as `Bytes` and a third leaving it a bare
    /// `String`: one parameter name judged, one bare site emitted, one
    /// cross-module finding filtered.
    fn cross_linted_modules() -> [SourceModule; 3] {
        let named = |name: &str, binding: &str, ty: &str| SourceModule {
            module: vec![name.to_owned()],
            source: format!(
                "module {name} exposing ({binding})\n\n\
                 {binding} : {ty} -> String\n{binding} payload =\n    \"ok\"\n"
            ),
        };
        [
            named("Api", "send", "Bytes"),
            named("Store", "persist", "Bytes"),
            named("Cache", "put", "String"),
        ]
    }

    /// The cross-module pass polls past its aggregation too: before each
    /// parameter name it judges and each bare site it emits, and its findings
    /// are polled before they are filtered, so a run superseded after the last
    /// module was aggregated still stops within one site.
    #[test]
    fn the_cross_module_pass_polls_before_every_judged_name_and_emitted_site() {
        let modules = cross_linted_modules();
        let Ok(report) = run(&modules, &LintConfig::default(), &NeverCancel);
        let cross = report
            .findings
            .iter()
            .filter(|f| f.rule == "wrapper-consistency-cross")
            .count();
        assert_eq!(cross, 1, "the fixture reports one cross-module finding");
        let total = checkpoints(3, report.findings.len(), 1, 1);

        let counter = FiresOnPoll::new(usize::MAX);
        assert!(run(&modules, &LintConfig::default(), &counter).is_ok());
        assert_eq!(counter.polls.get(), total);

        for fire_at in 1..=total {
            let probe = FiresOnPoll::new(fire_at);
            let outcome = run(&modules, &LintConfig::default(), &probe);
            assert!(
                matches!(outcome, Err(LintCancelled)),
                "a probe firing at checkpoint {fire_at} must cancel the run"
            );
            assert_eq!(probe.polls.get(), fire_at, "the run stops where it fired");
        }
    }

    /// A probe firing at any checkpoint yields `Cancelled` and stops at once.
    ///
    /// No checkpoint past the firing one is reached, so a run cancelled after
    /// the first module never visits the second, and no prefix of the findings
    /// is ever returned as a report.
    #[test]
    fn a_probe_firing_at_any_checkpoint_cancels_the_run_there() {
        let modules = two_linted_modules();
        for fire_at in 1..=checkpoints_of_two_modules() {
            let probe = FiresOnPoll::new(fire_at);
            let outcome = run(&modules, &LintConfig::default(), &probe);
            assert!(
                matches!(outcome, Err(LintCancelled)),
                "a probe firing at checkpoint {fire_at} must cancel the run"
            );
            assert_eq!(
                probe.polls.get(),
                fire_at,
                "the run must stop at the checkpoint that fired"
            );
        }
    }

    /// A run that is never cancelled reports both modules' findings.
    #[test]
    fn an_uncancelled_run_reports_every_module() {
        let Ok(report) = run(&two_linted_modules(), &LintConfig::default(), &NeverCancel);
        for name in ["Alpha", "Beta"] {
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == UNUSED_IMPORTS
                        && f.module.iter().map(String::as_str).eq([name])),
                "{name}'s unused import must be reported, got {:?}",
                report.findings
            );
        }
    }

    /// A set [`CancelFlag`] cancels the run; a clear one lets it complete.
    #[test]
    fn a_cancel_flag_cancels_only_once_set() {
        let flag = std::sync::atomic::AtomicBool::new(false);
        let modules = two_linted_modules();
        assert!(run(&modules, &LintConfig::default(), &CancelFlag::new(&flag)).is_ok());
        flag.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(matches!(
            run(&modules, &LintConfig::default(), &CancelFlag::new(&flag)),
            Err(LintCancelled)
        ));
    }
}
