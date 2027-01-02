//! The Ipê-native `lint.ipe` config and inline per-site suppression.
//!
//! `lint.ipe` is written in Ipê, not TOML: a single `lint` value built from a
//! `Lint.config` seed threaded through `Lint.allow` / `Lint.warn` / `Lint.deny`
//! / `Lint.gate` stages, exactly as `package.ipe` threads `Package.*` stages.
//! It is READ, never evaluated — the reader walks the parsed AST of the sole
//! `lint` binding and recognises each blessed `Lint.*` builder by name. An
//! unknown rule name fails closed with a `file:line:col` message.
//!
//! Inline suppression is a source comment `-- ipe-lint: allow <rule>`; a finding
//! whose rule matches a suppression inside its span, or in the leading block of
//! comment lines right above it, is dropped.

use std::collections::BTreeMap;

use ipe_diagnostics::Span;
use ipe_diagnostics::terminal::TerminalSafe;
use ipe_intern::Interner;
use ipe_syntax::{Expr, Expr_, Module};

use crate::directive::{self, DirectiveError, Scope};
use crate::finding::Severity;
use crate::registry;

/// A resolved `lint.ipe`: the per-rule severity overrides and the CI gate level.
///
/// A rule absent from `overrides` reports at its registry default. `gate` is the
/// severity at or above which a surviving finding fails CI (`Deny` by default —
/// only denied findings gate).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct LintConfig {
    /// Rule name → the severity `lint.ipe` set for it (overriding the default).
    overrides: BTreeMap<String, Severity>,
    /// The CI gate level: a surviving finding at or above this severity fails.
    gate: Severity,
}

impl Default for LintConfig {
    fn default() -> Self {
        Self {
            overrides: BTreeMap::new(),
            gate: Severity::Deny,
        }
    }
}

impl LintConfig {
    /// The effective severity for `rule`: its `lint.ipe` override, else its
    /// registry default. An unknown rule (never happens for a shipped rule name)
    /// reports at `Warn`.
    #[must_use]
    pub fn severity_of(&self, rule: &str) -> Severity {
        if let Some(sev) = self.overrides.get(rule) {
            return *sev;
        }
        registry::lookup(rule).map_or(Severity::Warn, |r| r.default_severity)
    }

    /// The CI gate level — a surviving finding at or above this fails the gate.
    #[must_use]
    pub const fn gate(&self) -> Severity {
        self.gate
    }
}

/// The workspace lint-configuration file name.
pub const LINT_CONFIG_FILE: &str = "lint.ipe";

/// The largest `lint.ipe` any reader accepts, in bytes.
pub const LINT_CONFIG_MAX_BYTES: u64 = 512 * 1024;

/// A `lint.ipe` reader failure.
///
/// Mirrors the `package.ipe` reader's fail-closed, position-anchored rejection:
/// a shape/rule error carries a ready-to-print `file:line:col: reason` message,
/// and a raw parse failure carries the compiler [`Diagnostic`] so the caller
/// renders it with the shared renderer.
#[derive(Clone, Debug)]
pub enum ConfigError {
    /// A malformed shape, an unknown rule, or a non-literal stage — anchored to
    /// `path:line:col` and ready to print verbatim.
    Rejected(String),
    /// The `lint.ipe` source did not parse; the caller renders the diagnostic
    /// against `path`/source.
    Parse {
        /// The file whose parse failed (for the rendered location line).
        path: String,
        /// The full source, for the rendered snippet.
        src: String,
        /// The parse diagnostic.
        diag: Box<ipe_diagnostics::Diagnostic>,
    },
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(message) => f.write_str(message),
            Self::Parse { path, src, diag } => {
                f.write_str(&ipe_diagnostics::render(diag, path, src))
            }
        }
    }
}

impl std::error::Error for ConfigError {}

/// Read a `lint.ipe` source into a [`LintConfig`].
///
/// `path` names the file for diagnostics only; it is untrusted, so it is made
/// [`TerminalSafe`] once here, before any rejection interpolates it. The source is parsed with the
/// compiler front-end and its sole `lint` binding walked; no expression is ever
/// evaluated. An unknown rule name, a non-literal argument, or an unexpected
/// declaration is a fail-closed [`ConfigError`].
///
/// # Errors
/// [`ConfigError`] on a parse failure, an unexpected module shape, an unknown
/// rule name, or a non-literal / non-blessed stage.
pub fn read_lint_config(src: &str, path: &str) -> Result<LintConfig, ConfigError> {
    let path = TerminalSafe::sanitize(path);
    let path = path.as_str();
    let mut interner = Interner::new();
    let module =
        ipe_parse::parse_module(src, &mut interner).map_err(|diag| ConfigError::Parse {
            path: path.to_owned(),
            src: src.to_owned(),
            diag: Box::new(diag),
        })?;
    let reader = Reader {
        interner: &interner,
        src,
        path,
    };
    reader.read_module(&module)
}

/// The borrowed context each walk step shares.
struct Reader<'a> {
    interner: &'a Interner,
    src: &'a str,
    path: &'a str,
}

impl Reader<'_> {
    fn text(&self, sym: ipe_intern::Symbol) -> &str {
        self.interner.resolve(sym).unwrap_or("")
    }

    fn reject(&self, span: Span, reason: &str) -> ConfigError {
        let (line, col) = line_col(self.src, span.lo);
        ConfigError::Rejected(format!("{}:{line}:{col}: {reason}", self.path))
    }

    /// Walk the whole module: no imports, no type declarations, exactly one
    /// top-level `lint` value binding taking no parameters.
    fn read_module(&self, module: &Module) -> Result<LintConfig, ConfigError> {
        if let Some(import) = module.imports.first() {
            return Err(self.reject(
                import.name.span,
                "a lint.ipe may not `import` anything — the `Lint.*` vocabulary is recognised by \
                 name, never imported",
            ));
        }
        if let Some(union) = module.unions.first() {
            return Err(self.reject(
                union.value.name.span,
                "a lint.ipe declares only the `lint` value — a `type` declaration is not allowed",
            ));
        }

        let mut lint_value: Option<&ipe_diagnostics::Located<ipe_syntax::Value>> = None;
        for value in &module.values {
            if self.text(value.value.name.value) == "lint" {
                if lint_value.is_some() {
                    return Err(self.reject(
                        value.value.name.span,
                        "a lint.ipe declares the `lint` value exactly once",
                    ));
                }
                lint_value = Some(value);
            } else {
                return Err(self.reject(
                    value.value.name.span,
                    "a lint.ipe declares only the `lint` value — an extra top-level binding is not \
                     allowed",
                ));
            }
        }

        let Some(lint) = lint_value else {
            return Err(ConfigError::Rejected(format!(
                "{}: no top-level `lint = …` binding found",
                self.path
            )));
        };
        if !lint.value.patterns.is_empty() {
            return Err(self.reject(
                lint.value.name.span,
                "`lint` must be a value binding, not a function — it takes no parameters",
            ));
        }

        let mut config = LintConfig::default();
        for stage in self.linearise_pipeline(&lint.value.body)? {
            self.apply_stage(stage, &mut config)?;
        }
        Ok(config)
    }

    /// Linearise the `|>` spine into ordered stages. A bare `Lint.config` head
    /// (no pipeline) is a single-stage list. Only `|>` may thread the pipeline.
    fn linearise_pipeline<'e>(&self, body: &'e Expr) -> Result<Vec<&'e Expr>, ConfigError> {
        match &body.value {
            Expr_::Binops(ops, last) => {
                let mut stages = Vec::with_capacity(ops.len() + 1);
                for (operand, op) in ops {
                    if self.text(op.value) != "|>" {
                        return Err(self
                            .reject(op.span, "the lint pipeline may only be threaded with `|>`"));
                    }
                    stages.push(operand);
                }
                stages.push(last.as_ref());
                Ok(stages)
            }
            _ => Ok(vec![body]),
        }
    }

    /// Apply one `Lint.*` stage to the accumulating config.
    fn apply_stage(&self, stage: &Expr, config: &mut LintConfig) -> Result<(), ConfigError> {
        let (module, name, args) = self.expect_blessed_call(stage)?;
        match (module, name) {
            // The pipeline seed; carries no field.
            ("Lint", "config") => Ok(()),
            ("Lint", "allow") => self.set_severity(stage.span, name, args, Severity::Allow, config),
            ("Lint", "warn") => self.set_severity(stage.span, name, args, Severity::Warn, config),
            ("Lint", "deny") => self.set_severity(stage.span, name, args, Severity::Deny, config),
            ("Lint", "gate") => {
                let word = self.one_string(stage.span, name, args)?;
                config.gate = self.read_gate(&word, stage.span)?;
                Ok(())
            }
            _ => Err(self.reject(
                stage.span,
                &format!(
                    "`{module}.{name}` is not a lint-pipeline stage — expected a `Lint.*` builder"
                ),
            )),
        }
    }

    /// Set one rule's severity, rejecting an unknown rule name fail-closed.
    fn set_severity(
        &self,
        span: Span,
        builder: &str,
        args: &[Expr],
        sev: Severity,
        config: &mut LintConfig,
    ) -> Result<(), ConfigError> {
        let rule = self.one_string(span, builder, args)?;
        if !registry::is_known(&rule) {
            return Err(self.reject(
                span,
                &format!(
                    "`{rule}` is not a known lint rule — see `ipe check lint --help` for the rule set"
                ),
            ));
        }
        config.overrides.insert(rule, sev);
        Ok(())
    }

    /// Read a gate word (`allow` / `warn` / `deny`) into a [`Severity`].
    fn read_gate(&self, word: &str, span: Span) -> Result<Severity, ConfigError> {
        match word {
            "allow" => Ok(Severity::Allow),
            "warn" => Ok(Severity::Warn),
            "deny" => Ok(Severity::Deny),
            other => Err(self.reject(
                span,
                &format!("`Lint.gate {other:?}` — the gate level must be \"allow\", \"warn\", or \"deny\""),
            )),
        }
    }

    /// Require a `Module.name` call, returning `(module, name, args)`. A local
    /// name, lambda, or computed callee is rejected — no user function may appear.
    fn expect_blessed_call<'e>(
        &self,
        expr: &'e Expr,
    ) -> Result<(&str, &str, &'e [Expr]), ConfigError> {
        match &expr.value {
            Expr_::Call(callee, args) => match &callee.value {
                Expr_::VarQual(m, n) => Ok((self.text(*m), self.text(*n), args.as_slice())),
                _ => Err(self.reject(
                    callee.span,
                    "a lint stage's callee must be a blessed `Lint.builder` name",
                )),
            },
            Expr_::VarQual(m, n) => Ok((self.text(*m), self.text(*n), &[])),
            _ => Err(self.reject(
                expr.span,
                "expected a blessed `Lint.*` call in the lint pipeline",
            )),
        }
    }

    /// Require exactly one string-literal argument.
    fn one_string(&self, span: Span, builder: &str, args: &[Expr]) -> Result<String, ConfigError> {
        if args.len() != 1 {
            return Err(self.reject(
                span,
                &format!(
                    "`{builder}` takes exactly one string argument, got {}",
                    args.len()
                ),
            ));
        }
        let arg = args.first().ok_or_else(|| {
            self.reject(span, &format!("`{builder}` is missing its string argument"))
        })?;
        match &arg.value {
            Expr_::Str(s) => Ok(s.clone()),
            _ => Err(self.reject(
                arg.span,
                "expected a string literal — a lint.ipe field may only be written as a literal, \
                 never computed",
            )),
        }
    }
}

/// 1-based line and column for a byte offset, clamped so an out-of-range offset
/// degrades to `1:1` rather than panicking.
fn line_col(src: &str, byte: u32) -> (usize, usize) {
    let byte = (byte as usize).min(src.len());
    let mut clamped = byte;
    while clamped > 0 && !src.is_char_boundary(clamped) {
        clamped -= 1;
    }
    let before = src.get(..clamped).unwrap_or("");
    let line = before.bytes().filter(|&b| b == b'\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let col = src.get(line_start..clamped).unwrap_or("").chars().count() + 1;
    (line, col)
}

/// The inline `-- ipe-lint: allow <rule>` suppressions of one source, by line.
///
/// A suppression silences a finding whose span holds its line, or whose first
/// line it leads: the directive sits in the [`LeadingBlock`] of comment lines
/// right above that line, the same block whose doc comment `ipe doc` attaches
/// there. `all` suppresses every rule.
///
/// [`LeadingBlock`]: ipe_parse::LeadingBlock
#[derive(Clone, Debug, Default)]
pub struct Suppressions {
    /// 0-based line number → the scope of the directive on that line.
    by_line: BTreeMap<usize, Scope>,
    /// The source's leading blocks; `None` when it does not lex.
    blocks: Option<ipe_parse::LeadingBlocks>,
    /// Every `ipe-lint:` comment refused as a directive, in source order.
    ///
    /// A refused directive suppresses nothing (fail-closed); the caller turns
    /// each entry into one `unknown-suppression` finding so the user sees why.
    pub refusals: Vec<RefusedDirective>,
}

/// An `ipe-lint:` comment that is not a well-formed directive.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefusedDirective {
    /// The whole `--` comment, from its dashes to its line break.
    pub span: Span,
    /// Why it was refused.
    pub error: DirectiveError,
}

impl Suppressions {
    /// Read the inline suppressions of `src` from its line comments.
    ///
    /// Only a `--` comment the lexer itself skips as trivia is read, so a
    /// directive spelled in a string's or char's text, a `{- -}` block comment
    /// or a `{-| -}` doc comment is inert; a `--` comment in a `"""` string's
    /// `{{expr}}` body is code's own comment and is read. Each comment body is
    /// parsed once by [`directive::parse`]; a refused body records one
    /// [`RefusedDirective`] and suppresses nothing.
    ///
    /// If the source does not lex, no suppression is recognised: absent proof a
    /// comment is real, the finding stands.
    #[must_use]
    pub fn scan(src: &str) -> Self {
        let Some(blocks) = ipe_parse::try_leading_blocks(src) else {
            return Self::default();
        };
        let mut found = Self::default();
        for &span in blocks.line_comments() {
            let body = src
                .get(span.lo as usize..span.hi as usize)
                .and_then(|comment| comment.strip_prefix("--"))
                .unwrap_or("");
            match directive::parse(body) {
                None => {}
                Some(Ok(parsed)) => {
                    found.by_line.insert(blocks.line_of(span.lo), parsed.scope);
                }
                Some(Err(error)) => found.refusals.push(RefusedDirective { span, error }),
            }
        }
        found.blocks = Some(blocks);
        found
    }

    /// True when a finding for `rule` whose source span covers
    /// `lo_line..=hi_line` (0-based) is suppressed.
    ///
    /// A suppression comment silences a finding when it appears:
    /// - in the leading block of the span's first line: the contiguous comment
    ///   lines right above it, one `{-| -}` doc comment included, up to a blank
    ///   line or code,
    /// - on any line within the span (`lo_line ..= hi_line`), including
    ///   suppression comments embedded inside a multi-line type annotation.
    ///
    /// This covers the common patterns:
    /// ```text
    /// -- ipe-lint: allow prim-param   ← in the leading block
    /// {-| Open a connection. -}
    /// connect : String -> Int -> Task Error Conn
    /// ```
    /// and
    /// ```text
    /// connect : String
    ///        -> Int  -- ipe-lint: allow prim-param   ← inside the annotation
    ///        -> Task Error Conn
    /// ```
    #[must_use]
    pub fn suppresses(&self, rule: &str, lo_line: usize, hi_line: usize) -> bool {
        let leading = self
            .blocks
            .as_ref()
            .map_or(lo_line..lo_line, |blocks| blocks.above(lo_line).lines);
        leading
            .chain(lo_line..=hi_line)
            .any(|l| self.line_suppresses(rule, l))
    }

    fn line_suppresses(&self, rule: &str, line: usize) -> bool {
        self.by_line
            .get(&line)
            .is_some_and(|scope| scope.covers(rule))
    }
}

#[cfg(test)]
mod tests {
    use super::Suppressions;

    /// The 0-based line of the first line of `src` that starts with `head`.
    fn line_of(src: &str, head: &str) -> usize {
        src.lines()
            .position(|l| l.starts_with(head))
            .unwrap_or(usize::MAX)
    }

    /// Whether `rule`, reported on `render`'s signature line, is suppressed.
    fn render_suppressed(src: &str, rule: &str) -> bool {
        let sig = line_of(src, "render :");
        assert_ne!(sig, usize::MAX, "fixture has no `render` signature");
        Suppressions::scan(src).suppresses(rule, sig, sig)
    }

    /// The module source with `block` written right above `render`'s signature.
    fn render_under(block: &str) -> String {
        format!(
            "module Main exposing (render)\n\n{block}\nrender : Bool -> Bool -> String\nrender a b =\n    \"x\"\n"
        )
    }

    /// A directive above the doc comment reaches the declaration the doc leads.
    #[test]
    fn suppression_above_doc_comment_applies() {
        let src = render_under("-- ipe-lint: allow adjacent-bools\n{-| Render two flags. -}");
        assert!(render_suppressed(&src, "adjacent-bools"));
    }

    /// A directive between the doc comment and the signature applies too.
    #[test]
    fn suppression_between_doc_and_signature_applies() {
        let src = render_under("{-| Render\n    two flags.\n-}\n-- ipe-lint: allow adjacent-bools");
        assert!(render_suppressed(&src, "adjacent-bools"));
    }

    /// A directive among prose comment lines and a doc comment applies.
    #[test]
    fn suppression_anywhere_in_the_block_applies() {
        let src = render_under(
            "-- Why: the flags mirror the wire format.\n-- ipe-lint: allow adjacent-bools\n-- more prose\n{-| Render. -}\n-- trailing prose",
        );
        assert!(render_suppressed(&src, "adjacent-bools"));
    }

    /// A blank line ends the block: a directive above it leads nothing.
    #[test]
    fn a_blank_line_ends_the_block() {
        let src = render_under("-- ipe-lint: allow adjacent-bools\n\n{-| Render. -}");
        assert!(!render_suppressed(&src, "adjacent-bools"));
        let bare = render_under("-- ipe-lint: allow adjacent-bools\n");
        assert!(!render_suppressed(&bare, "adjacent-bools"));
    }

    /// A directive leads only the line under its block, never code past it.
    #[test]
    fn a_suppression_above_code_does_not_reach_past_it() {
        let src = render_under("-- ipe-lint: allow adjacent-bools\nlimit = 1");
        assert!(!render_suppressed(&src, "adjacent-bools"));
        let limit = line_of(&src, "limit =");
        assert!(
            Suppressions::scan(&src).suppresses("adjacent-bools", limit, limit),
            "the directive leads the code right under it"
        );
    }

    /// A directive ending a code line leads no line below it.
    #[test]
    fn a_trailing_directive_does_not_lead_the_next_line() {
        let src = render_under("limit = 1 -- ipe-lint: allow adjacent-bools");
        assert!(!render_suppressed(&src, "adjacent-bools"));
        let limit = line_of(&src, "limit =");
        assert!(
            Suppressions::scan(&src).suppresses("adjacent-bools", limit, limit),
            "a directive inside the span still applies"
        );
    }

    /// A second doc comment ends the block before a directive above it.
    #[test]
    fn a_second_doc_comment_ends_the_block() {
        let src = render_under("-- ipe-lint: allow adjacent-bools\n{-| One. -}\n{-| Two. -}");
        assert!(!render_suppressed(&src, "adjacent-bools"));
    }

    /// A block directive suppresses only the rules it names.
    #[test]
    fn a_block_directive_suppresses_only_its_rules() {
        let src = render_under("-- ipe-lint: allow prim-param\n{-| Render. -}");
        assert!(!render_suppressed(&src, "adjacent-bools"));
        assert!(render_suppressed(&src, "prim-param"));
    }

    /// A source that does not lex proves no comment, so nothing is suppressed.
    #[test]
    fn an_unlexable_source_suppresses_nothing() {
        let src =
            render_under("-- ipe-lint: allow adjacent-bools\n{-| Render. -}") + "x = \"open\n";
        assert!(!render_suppressed(&src, "adjacent-bools"));
    }
}
