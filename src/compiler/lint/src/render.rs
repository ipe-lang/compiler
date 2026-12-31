//! Human rendering of lint findings through the compiler's own report frame
//! ([`ipe_diagnostics::Frame`]).
//!
//! A finding renders as the title rule naming the rule and file, its message,
//! the offending source with a caret underline, the teaching help lines, and
//! the `ipe doc` footer keyed by the rule's `lint/<rule>` label, which opens
//! the rule's page. Colour is omitted so output is byte-stable for goldens and
//! CI; each line carries its [`FrameRole`] so a terminal front-end can paint it.

use ipe_diagnostics::{Frame, FrameRole, Span, frame_lines};

use crate::finding::{Finding, Severity};

/// Render one finding against its module's `source`, showing `file` on the title line.
///
/// Deterministic and colour-free: the lines of [`render_finding_lines`], each ended by a newline.
#[must_use]
pub fn render_finding(finding: &Finding, file: &str, source: &str, severity: Severity) -> String {
    let mut out = String::new();
    for (_, line) in render_finding_lines(finding, file, source, severity) {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// Render one finding as role-tagged lines (no trailing newlines).
#[must_use]
pub fn render_finding_lines(
    finding: &Finding,
    file: &str,
    source: &str,
    severity: Severity,
) -> Vec<(FrameRole, String)> {
    let title = format!("lint/{}", finding.rule);
    frame_lines(&Frame {
        title: &title,
        severity: match severity {
            Severity::Deny => ipe_diagnostics::Severity::Error,
            Severity::Allow | Severity::Warn => ipe_diagnostics::Severity::Warning,
        },
        file,
        source,
        prose: &finding.message,
        primary: without_trailing_breaks(source, finding.span),
        primary_label: "",
        secondaries: &[],
        help: &finding.help,
        doc_key: Some(&title),
    })
}

/// `span` without the line breaks it ends on, so the snippet stops at its last
/// line of text.
fn without_trailing_breaks(source: &str, span: Span) -> Span {
    source
        .get(span.lo as usize..span.hi as usize)
        .map_or(span, |covered| {
            let kept = covered.trim_end_matches(['\r', '\n']).len();
            Span::new(
                span.lo,
                span.lo
                    .saturating_add(u32::try_from(kept).unwrap_or(u32::MAX)),
            )
        })
}

#[cfg(test)]
mod tests {
    use ipe_diagnostics::{Diagnostic, FrameRole, Span, TyDoc, TypeError, render};

    use super::{render_finding, render_finding_lines};
    use crate::finding::{Finding, Severity};

    /// A finding for `rule` over `lo..hi`, with one help line.
    fn finding(lo: usize, hi: usize) -> Finding {
        Finding {
            rule: "unused-imports",
            module: vec!["Main".to_owned()],
            span: Span::new(
                u32::try_from(lo).unwrap_or(u32::MAX),
                u32::try_from(hi).unwrap_or(u32::MAX),
            ),
            message: "unused import".to_owned(),
            help: vec!["remove it".to_owned()],
            fix: None,
        }
    }

    /// The snippet rows (location line through the closing bar).
    fn snippet(finding: &Finding, source: &str) -> Vec<String> {
        render_finding_lines(finding, "Main.ipe", source, Severity::Warn)
            .into_iter()
            .filter(|(role, _)| *role == FrameRole::Snippet)
            .map(|(_, line)| line)
            .collect()
    }

    /// A span crossing from line 9 to line 11 aligns every gutter on the
    /// two-digit width and never renders a CRLF's `\r` as part of a line or its
    /// underline.
    #[test]
    fn multi_line_span_aligns_gutter_and_strips_crlf() {
        let decl = "import Foo exposing\r\n\r\n    (bar)";
        let source = format!("{}{decl}\r\nmain = 1\r\n", "a = 1\r\n".repeat(8));
        let lo = source.find("import").unwrap_or(0);
        let rows = snippet(&finding(lo, lo + decl.len() + 2), &source);
        assert_eq!(
            rows,
            [
                "  --> Main.ipe:9:1",
                "   |",
                " 9 | import Foo exposing",
                "   | ^^^^^^^^^^^^^^^^^^^",
                "10 | ",
                "   | ^",
                "11 |     (bar)",
                "   | ^^^^^^^^^",
                "   |",
            ]
        );
    }

    /// A single-line span keeps its single-digit gutter and underlines exactly
    /// its own text, excluding the CRLF terminator.
    #[test]
    fn single_line_span_underlines_only_its_text() {
        let source = "import Foo\r\nmain = 1\r\n";
        let rows = snippet(&finding(0, "import Foo".len()), source);
        assert_eq!(
            rows,
            [
                " --> Main.ipe:1:1",
                "  |",
                "1 | import Foo",
                "  | ^^^^^^^^^^",
                "  |",
            ]
        );
    }

    /// A lint finding and a compiler diagnostic over one span share the title
    /// rule, the location line, the gutter, and the underline.
    #[test]
    fn lint_frame_matches_diagnostic_frame() {
        let source = "a = 1\n\nmain = foo\n";
        let lo = source.find("foo").unwrap_or(0);
        let con = |name: &str| TyDoc::Con {
            module: "".into(),
            name: name.into(),
            args: Box::new([]),
        };
        let diagnostic = Diagnostic::Type {
            span: finding(lo, lo + 3).span,
            msg: TypeError::TypeMismatch {
                expected: Box::new(con("Int")),
                found: Box::new(con("String")),
                definition: None,
                path: Box::new([]),
                unmet_class: None,
            },
        };
        let compiler = render(&diagnostic, "Main.ipe", source);
        let lint = render_finding(&finding(lo, lo + 3), "Main.ipe", source, Severity::Deny);

        for (out, title) in [(&compiler, "TYPE MISMATCH"), (&lint, "lint/unused-imports")] {
            let dashes = "-".repeat(60 - title.len() - 4);
            assert_eq!(
                out.lines().next(),
                Some(format!("-- {title} {dashes} Main.ipe").as_str()),
                "{out}"
            );
        }

        let block = |out: &str| -> Vec<String> {
            out.lines()
                .skip_while(|line| !line.contains("--> "))
                .take(5)
                .map(str::to_owned)
                .collect()
        };
        let (from_compiler, from_lint) = (block(&compiler), block(&lint));
        assert!(
            lint.contains("lint/unused-imports · run `ipe doc lint/unused-imports`"),
            "{lint}"
        );
        assert_eq!(from_lint.len(), 5, "{lint}");
        for (theirs, ours) in from_compiler.iter().zip(&from_lint) {
            // The compiler row may carry a label after its carets.
            assert!(theirs.starts_with(ours.as_str()), "{compiler}\n{lint}");
        }
    }

    /// A source line holding terminal controls or a bidi override renders inert,
    /// with its carets still under the text they mark.
    #[test]
    fn lint_source_line_sanitised() {
        let source = "a = \"\u{1b}[31m\u{202e}\" ++ b\n";
        let lo = source.find('b').unwrap_or(0);
        let out = render_finding(&finding(lo, lo + 1), "Main.ipe", source, Severity::Warn);
        assert!(!out.contains('\u{1b}'), "{out}");
        assert!(!out.contains('\u{202e}'), "{out}");
        assert!(
            out.contains("1 | a = \"\u{FFFD}[31m\u{FFFD}\" ++ b\n"),
            "{out}"
        );
        assert!(out.contains("  |                 ^\n"), "{out}");
    }
}
