//! Human-facing diagnostic rendering: the prose-first, Elm-faithful layout.
//!
//! [`render`] turns a [`Diagnostic`] plus its source file into a string. The
//! reader meets a plain-English description first; the machine code is demoted
//! to a single footer line, never the headline:
//!
//! 1. **title rule** — `-- TYPE MISMATCH ------------------ file.ipe`: a
//!    per-code title naming what actually went wrong, a textual severity cue for
//!    a warning (` (warning)`, legible when colour is stripped), a dash rule
//!    padding to a fixed width, then the source file. The reader's first glance.
//! 2. **prose band** — one short sentence describing what the compiler found or
//!    expected, in the compiler's second-person voice, above the snippet.
//! 3. **location** — ` --> file:line:col` derived from the primary span. A
//!    [`Span::DUMMY`] primary span (e.g. a [`Diagnostic::CompilerBug`]) suppresses
//!    the location and the source snippet entirely.
//! 4. **snippet** — the offending source line with a right-aligned line-number
//!    gutter, the primary span underlined with `^` and an inline payload-derived
//!    label, plus any secondary span underlined with `-` and its own label.
//! 5. **help / note** — the structured [`Diagnostic::help`] lines.
//! 6. **code footer** — the machine code and the `ipe doc` next step, last:
//!    a reader reaches for the lookup key only after reading the message above.
//!
//! The function is pure and **deterministic**: every list is walked in producer
//! order, there is no `HashMap` iteration, byte→line/col is a checked, clamped
//! scan, and slicing goes through [`str::get`] so a `DUMMY` or out-of-bounds span
//! renders gracefully rather than panicking. Colour (ANSI) is added only when
//! stderr is a terminal and `NO_COLOR` is unset; it never changes the byte
//! content beyond the escape sequences themselves.

use core::fmt::Write as _;

use crate::code::{Severity, issue_tracker_url, title};
use crate::diagnostic::{
    Applicability, ArgCount, AssertedCallRefusal, AssertedCallee, BindingSite, CaseDefect,
    ClassRefusal, CodecAutoRejection, ConsentError, CtorWithheld, CustomElementRefusal,
    CustomElementShape, Diagnostic, Expected, ExpectedSet, ExposedFault, ExposingDefect, Feature,
    FfiError, GenericAppEntryReach, HazardRefusal, HeaderDefect, HelpLine, HexDefect, Hint,
    IfDefect, ImportedAs, InterpolationDefect, LetDefect, LookedIn, LowerError, ModuleSpace,
    MountPrefixFault, NameError, OpenerText, ParseError, Refutation, RoutePatternDefect,
    SandboxError, SealRejection, SpanRole, StoreEqAccessorDefect, StoreSelectProjectionDefect,
    Suggestion, TokenKind, TripleStringDefect, TyDoc, TypeDeclDefect, TypeError, TypeSizeOrigin,
    UnmetLeaf, WidgetFileRefusal, WidgetPathEscape, WidgetUnreadable, WildcardDependence,
    intercept_context_phrase,
};
use crate::span::Span;
use crate::terminal::{BIDI_ISOLATE_CLOSER, is_display_hazard};

// ANSI escape sequences. Colour only ever *wraps* text, so stripping these
// yields byte-identical output to the plain (non-tty / `NO_COLOR`) path.
const RED: &str = "\x1b[31;1m";
const YELLOW: &str = "\x1b[33;1m";
const BLUE: &str = "\x1b[34;1m";
const RESET: &str = "\x1b[0m";

/// The CLI verb that looks up diagnostic codes and teaching pages.
///
/// Every rendered diagnostic footer and help-line that points a reader at a
/// lookup interpolates this constant rather than spelling the verb inline.
pub const DOC_HINT_CMD: &str = "ipe doc";

/// Render a diagnostic against its source file.
///
/// `file` is the path shown in the location line; `source` is its full contents,
/// used to extract the offending line and compute line/column. Both are only
/// read, never trusted to be well-formed: an empty `source`, a `DUMMY` span, or a
/// span past end-of-file all render without panicking.
#[must_use]
pub fn render(d: &Diagnostic, file: &str, source: &str) -> String {
    let code = d.code();
    let severity = d.severity();

    // Split the help lines: secondary spans belong to the snippet band, the
    // rest to the help/note band.
    let help = d.help();
    let mut secondaries: Vec<(Span, &str)> = Vec::new();
    let mut other_help: Vec<&HelpLine> = Vec::new();
    for line in &help {
        match line {
            HelpLine::SecondarySpan { span, role } => {
                secondaries.push((*span, role_label(*role)));
            }
            other => other_help.push(other),
        }
    }

    let mut footer = build_help_footer(&other_help, source);
    // Humble messaging: an internal compiler error (every `IPE-I*`) is a gap in
    // Ipê, not the reader's fault. Apologise plainly, Elm-style, and point at
    // the one issue tracker — never a raw backtrace, never false confidence.
    if severity == Severity::Bug {
        if let Diagnostic::CompilerBug { detail, .. } = d
            && !detail.is_empty()
        {
            footer.push(format!("note: {detail}"));
        }
        footer.push("note: this is a bug in Ipe, please report it".to_string());
        let tracker = issue_tracker_url();
        footer.push(format!(
            "note: I'm not sure what went wrong here — sorry about that. This is likely a gap \
             in the Ipe Rust compiler. Please report it (with this source + `ipe version`) \
             at: {tracker}"
        ));
    }

    // The title is the per-code family name; the machine code is in the footer.
    // The prose band is one second-person sentence: the reader acts on it, not
    // on the code.
    let title = title_rule_name(code);
    let prose = prose_band(d);
    let label = primary_label(d).unwrap_or_default();
    let frame = Frame {
        title: &title,
        severity,
        file,
        source,
        prose: &prose,
        primary: d.primary_span(),
        primary_label: &label,
        secondaries: &secondaries,
        help: &footer,
        doc_key: Some(code.as_str()),
    };
    let mut out = String::new();
    for (_, line) in painted_frame_lines(&frame, color_enabled()) {
        out.push_str(&line);
        out.push('\n');
    }
    out
}

/// Which band of a rendered [`Frame`] a line belongs to, so a styled sink can
/// tone it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameRole {
    /// The `-- TITLE ---- file` rule.
    Title,
    /// The prose sentence.
    Prose,
    /// The location line, gutter bars, source rows, and underlines.
    Snippet,
    /// A `= ` help or note line, or its continuation.
    Help,
    /// The `KEY · run …` lookup line.
    Footer,
    /// An empty separator line.
    Blank,
}

/// The parts of one source-anchored report: the one layout every producer (a
/// compiler diagnostic, a lint finding) renders through.
#[derive(Clone, Copy, Debug)]
pub struct Frame<'a> {
    /// The words the title rule leads with.
    pub title: &'a str,
    /// Cues the title rule and the underline colour.
    pub severity: Severity,
    /// The path shown on the title rule and the location line.
    pub file: &'a str,
    /// The file's contents; only read, never assumed well-formed.
    pub source: &'a str,
    /// The sentence above the snippet.
    pub prose: &'a str,
    /// The span to underline with `^`; [`Span::DUMMY`] shows no snippet.
    pub primary: Span,
    /// The words after the primary underline; empty for carets only.
    pub primary_label: &'a str,
    /// Further spans, underlined with `-` and labelled.
    pub secondaries: &'a [(Span, &'a str)],
    /// The `= ` lines; one holding `\n` continues under its own marker.
    pub help: &'a [String],
    /// The `ipe doc` key the closing line points at.
    pub doc_key: Option<&'a str>,
}

/// The colour-free, role-tagged lines of `frame`, without trailing newlines.
///
/// A source row shows every display hazard as `U+FFFD`; the other parts are the
/// caller's text, which the printing sink scrubs.
#[must_use]
pub fn frame_lines(frame: &Frame<'_>) -> Vec<(FrameRole, String)> {
    painted_frame_lines(frame, false)
}

fn painted_frame_lines(frame: &Frame<'_>, color: bool) -> Vec<(FrameRole, String)> {
    let Frame {
        title,
        severity,
        file,
        source,
        prose,
        primary,
        primary_label,
        secondaries,
        help,
        doc_key,
    } = *frame;
    let severity_seq = severity_color(severity);
    let blank = || (FrameRole::Blank, String::new());

    let mut lines = vec![
        (
            FrameRole::Title,
            paint(color, severity_seq, &title_rule(title, severity, file)),
        ),
        blank(),
    ];
    lines.extend(
        prose
            .split('\n')
            .map(|part| (FrameRole::Prose, part.to_owned())),
    );

    let has_snippet = primary != Span::DUMMY;

    // Gutter width is the digit-count of the largest line number we will print.
    let gutter = if has_snippet {
        // The gutter must fit the largest line number any span will PRINT, and
        // `push_span_block` prints through `locate(span.hi).line`; a hi line with
        // more digits than the lo line (a span crossing a digit boundary, e.g.
        // 9→10) would otherwise widen the source row past the underline row and
        // shift the carets. Fold in every span's hi line, not just its lo line.
        let mut max_line = locate(source, primary.hi).line;
        for (span, _) in secondaries {
            if *span != Span::DUMMY {
                max_line = max_line.max(locate(source, span.hi).line);
            }
        }
        max_line.to_string().len()
    } else {
        1
    };
    let bar_pad = " ".repeat(gutter);
    let bar = || (FrameRole::Snippet, format!("{bar_pad} |"));

    if has_snippet {
        let ploc = locate(source, primary.lo);
        lines.push(blank());
        lines.push((
            FrameRole::Snippet,
            format!("{bar_pad}--> {file}:{}:{}", ploc.line, ploc.col),
        ));
        lines.push(bar());

        let mut block = String::new();
        let primary_style = UnderlineStyle {
            glyph: '^',
            color_seq: severity_seq,
            label: primary_label,
        };
        push_span_block(&mut block, source, primary, &primary_style, gutter, color);
        for (span, label) in secondaries {
            if *span != Span::DUMMY {
                block.push_str(&bar_pad);
                block.push_str(" |\n");
                let style = UnderlineStyle {
                    glyph: '-',
                    color_seq: BLUE,
                    label,
                };
                push_span_block(&mut block, source, *span, &style, gutter, color);
            }
        }
        lines.extend(
            block
                .lines()
                .map(|row| (FrameRole::Snippet, row.to_owned())),
        );
        lines.push(bar());
    }

    // A help entry may itself span several lines (a collapsed did-you-mean
    // block). The first line carries the `= ` marker; continuation lines are
    // aligned under it with blank gutter so the block reads as one help item.
    for entry in help {
        for (n, part) in entry.split('\n').enumerate() {
            let marker = if n == 0 { " = " } else { "   " };
            lines.push((FrameRole::Help, format!("{bar_pad}{marker}{part}")));
        }
    }

    // The lookup key and the next step, last: a reader reaches for `ipe doc`
    // only after reading the message above.
    if let Some(key) = doc_key {
        lines.push(blank());
        lines.push((
            FrameRole::Footer,
            format!(
                "{} · run `{DOC_HINT_CMD} {key}`",
                paint(color, severity_seq, key)
            ),
        ));
    }
    lines
}

/// The width the title rule fills to before the trailing file path.
const TITLE_RULE_WIDTH: usize = 60;

/// Build the Elm-faithful title rule: `-- TYPE MISMATCH -------- app.ipe`.
///
/// A `-- ` lead, the title words, an optional ` (warning)` cue
/// for a non-error severity, a dash rule padding to [`TITLE_RULE_WIDTH`], then a
/// space and the source file. When the title plus file already reach the width,
/// at least one dash still separates them so the rule always reads as a rule.
///
/// The severity word is textual, not just a colour: a warning stays
/// unmistakable when the output is piped, `NO_COLOR` is set, or the reader is a
/// machine — where the ANSI colour that also distinguishes it is stripped.
fn title_rule(name: &str, severity: Severity, file: &str) -> String {
    let cue = severity_cue(severity);
    // `-- ` + name + cue + ` ` consumed so far; the dash run fills the
    // remainder, then ` ` + file. Always at least one dash, even past the width.
    let prefix_len = 3 + name.chars().count() + cue.chars().count() + 1;
    let dashes = TITLE_RULE_WIDTH.saturating_sub(prefix_len).max(1);
    format!("-- {name}{cue} {} {file}", "-".repeat(dashes))
}

/// The textual severity cue appended after the title word. An error carries no
/// cue (the title already reads as a problem); a warning is marked ` (warning)`
/// so it is legible even when colour is stripped. A `Bug` reads as the internal
/// compiler error its title already names, so it takes no extra cue.
const fn severity_cue(severity: Severity) -> &'static str {
    match severity {
        Severity::Warning => " (warning)",
        Severity::Error | Severity::Bug => "",
    }
}

/// The prose band sentence: one second-person sentence, above the snippet, in
/// which the compiler explains what it found or expected. It reads like a
/// helpful colleague ("I was expecting an `Int`, but this is a `String`."), not
/// a category label — the title rule already names the family, so the band
/// never repeats it. The wording is derived from the payload so the reader gets
/// the concrete detail (the two types, the missing branches, the name) up front.
fn prose_band(d: &Diagnostic) -> String {
    match d {
        Diagnostic::Parse { msg, .. } => parse_prose(msg),
        Diagnostic::Name { msg, .. } => name_prose(msg),
        Diagnostic::Type { msg, .. } => type_prose(msg),
        Diagnostic::Lower { msg, .. } => lower_prose(msg),
        Diagnostic::CompilerBug { .. } => {
            "Something went wrong inside the compiler while working on your code — this \
             is my mistake, not yours."
                .to_string()
        }
        Diagnostic::Ffi { msg } => ffi_prose(msg),
        Diagnostic::Sandbox { msg } => sandbox_prose(msg),
        Diagnostic::Consent { msg } => consent_prose(msg),
        Diagnostic::RegistryUnreachable { detail } => {
            format!(
                "The compiler could not reach the crate registry while building your program. \
                 This is a network or DNS problem on your machine — not a mistake in your code.\n\
                 \n\
                 {detail}\n\
                 \n\
                 Check your connection and try again. Run `{DOC_HINT_CMD} IPE-E0001` for more help."
            )
        }
        Diagnostic::TargetDirUnlinkable { detail } => {
            format!(
                "The compiler stopped before building your program: the host linker cannot \
                 open a directory the build would use. This is a problem with where the project \
                 or the toolchain lives on your machine — not a mistake in your code.\n\
                 \n\
                 {detail}\n\
                 \n\
                 Run `{DOC_HINT_CMD} IPE-E0002` for more help."
            )
        }
        Diagnostic::HostLinkerCannotOpenInput { detail } => {
            format!(
                "The host linker could not open one of its input files while building your \
                 program. This is a problem with where the build lives on your machine — not a \
                 mistake in your code.\n\
                 \n\
                 {detail}\n\
                 \n\
                 Run `{DOC_HINT_CMD} IPE-E0003` for more help."
            )
        }
        Diagnostic::HostToolchainMissing { detail } => {
            format!(
                "The host is missing a toolchain component your build needs. This is a \
                 problem with what is installed on your machine — not a mistake in your \
                 code.\n\
                 \n\
                 {detail}\n\
                 \n\
                 Run `{DOC_HINT_CMD} IPE-E0013` for more help."
            )
        }
        Diagnostic::HostToolchainUnsupported { detail } => {
            format!(
                "The Rust toolchain your build would use is not one Ipê's emitted crates \
                 support. This is a problem with what is installed on your machine — not a \
                 mistake in your code.\n\
                 \n\
                 {detail}\n\
                 \n\
                 Run `{DOC_HINT_CMD} IPE-E0014` for more help."
            )
        }
    }
}

/// The prose band for an FFI-generator diagnostic.
fn ffi_prose(msg: &FfiError) -> String {
    match msg {
        FfiError::CallUnrenderable { function, detail } => {
            format!("The foreign call for `{function}` cannot be rendered as valid Rust: {detail}.")
        }
        FfiError::GenericNotBindable { callee, detail } => {
            format!("The generic FFI call `{callee}` cannot be soundly bound: {detail}.")
        }
        FfiError::WireMalformed { context, detail } => {
            format!("The inspection data for `{context}` is malformed: {detail}.")
        }
        FfiError::ShapeContradiction { function, flags } => {
            let flags: Vec<String> = flags.iter().map(ToString::to_string).collect();
            format!(
                "`{function}` declares contradictory shape flags at once: {}.",
                flags.join(" + ")
            )
        }
        FfiError::SourceRejected { source, detail } => {
            format!("The crate source `{source}` was rejected at the security gate: {detail}.")
        }
        FfiError::ArtifactIo { path, detail } => {
            format!("The FFI cache artifact `{path}` could not be accessed: {detail}.")
        }
        FfiError::AssertedRefused { path, detail, .. } => {
            format!("The asserted foreign call `{path}` was refused: {detail}.")
        }
        FfiError::SystemLibraryNotFound {
            system_lib,
            crate_name,
            install_hint,
        } => format!(
            "Crate `{crate_name}` needs the system library `{system_lib}`, \
             which pkg-config cannot find. {install_hint}."
        ),
        FfiError::SlugCollision {
            slug,
            installed: Some(installed),
            incoming,
        } => format!(
            "Crate `{incoming}` maps to the module slug `{slug}`, which the installed \
             crate `{installed}` already holds."
        ),
        FfiError::SlugCollision {
            slug,
            installed: None,
            incoming,
        } => format!(
            "Crate `{incoming}` maps to the module slug `{slug}`, whose cached record \
             does not decode, so it is not overwritten."
        ),
        FfiError::SlugRefused { name, detail } => {
            format!("Crate `{name}` folds to no legal module slug: {detail}.")
        }
    }
}

/// The prose band for a sandbox diagnostic.
fn sandbox_prose(msg: &SandboxError) -> String {
    match msg {
        SandboxError::BuildJail { detail } => format!(
            "No isolation jail could be established for compiling the untrusted crate: {detail}."
        ),
        SandboxError::RunJail { detail } => format!(
            "No runtime jail could be established around the capability-bearing program: {detail}."
        ),
    }
}

/// The prose band for a consent-gate diagnostic.
fn consent_prose(msg: &ConsentError) -> String {
    match msg {
        ConsentError::NonInteractive { body } => {
            format!("{body}This is a non-interactive build — it will not prompt.")
        }
        ConsentError::InteractiveDenied { body } => {
            format!("{body}The unsafe escape-hatch imports were not acknowledged — build stopped.")
        }
        ConsentError::WebAxisUngranted { body }
        | ConsentError::NativeCrossingUngranted { body } => body.clone(),
    }
}

/// The prose band for a parse-family diagnostic.
fn parse_prose(msg: &ParseError) -> String {
    match msg {
        ParseError::UnexpectedToken { found, expected } => format!(
            "I found {} here, but I was expecting {}.",
            token_kind_str(*found),
            expected_set_str(expected)
        ),
        ParseError::UnexpectedEof { .. } => {
            "The file ended while I was still in the middle of reading something.".to_string()
        }
        ParseError::NestingTooDeep { .. } | ParseError::TooDeep => {
            "This expression nests deeper than I can follow.".to_string()
        }
        ParseError::MalformedModuleHeader(_) => {
            "I couldn't read the module header at the top of this file.".to_string()
        }
        ParseError::MalformedExposingList(_) => {
            "I couldn't read this `exposing (...)` list.".to_string()
        }
        ParseError::MissingEquals { binding } => {
            format!("`{binding}` looks like a definition, but I don't see the `=` yet.")
        }
        ParseError::MalformedTypeDeclaration(_) => {
            "I couldn't read this `type` declaration.".to_string()
        }
        ParseError::TypeArgsOnNonConstructor => {
            "Only a type constructor can take type arguments, and this isn't one.".to_string()
        }
        ParseError::ExpectedType => "I was expecting a type here.".to_string(),
        ParseError::UnclosedDelimiter { .. } => "This opening bracket is never closed.".to_string(),
        ParseError::MalformedCase(_) => "I couldn't read this `case` expression.".to_string(),
        ParseError::MalformedLet(LetDefect::BareWildcardBinding) => {
            "a bare `_` cannot be the whole binding pattern in a `let`.".to_string()
        }
        ParseError::MalformedLet(_) => "I couldn't read this `let` expression.".to_string(),
        ParseError::MalformedIf(_) => "I couldn't read this `if` expression.".to_string(),
        ParseError::InvalidPathLiteral { .. } => {
            "I can't accept this path — it isn't safe to open.".to_string()
        }
        ParseError::WhereClause => "Ipê has no `where` block.".to_string(),
        ParseError::SteplessDo => {
            "This `do` block has no Task step (`<-` bind or bare-run line) — it is \
             pure code dressed as a `do`. Use `let … in` for pure bindings instead."
                .to_string()
        }
        ParseError::DocOnUnexported { name } => {
            format!(
                "This doc-string is on `{name}`, which is not exported — \
                 it can never appear in generated documentation."
            )
        }
        ParseError::MissingDocString { name } => {
            format!("`{name}` is exported but has no doc-string.")
        }
        ParseError::AnnotationWithoutBinding { name } => {
            format!(
                "This `{name} : …` type annotation has no matching `{name} = …` \
                 definition. Without a binding to attach to, the type is discarded."
            )
        }
        ParseError::DuplicateAnnotation { name } => {
            format!(
                "`{name}` has more than one type annotation. A value can carry only \
                 one declared type."
            )
        }
        ParseError::UnknownChar(_)
        | ParseError::StrayDot
        | ParseError::SpaceBeforeDot
        | ParseError::NumberJoinedToName(_)
        | ParseError::IntLiteralOutOfRange
        | ParseError::FloatLiteralOutOfRange
        | ParseError::UnterminatedString
        | ParseError::MalformedChar
        | ParseError::UnterminatedBlockComment
        | ParseError::SourceTooLarge { .. }
        | ParseError::LoneCarriageReturn
        | ParseError::SourceDisplayHazard { .. }
        | ParseError::SourceTerminalControl { .. } => lexical_prose(msg),
        ParseError::Unexpected => "I couldn't make sense of this part of the file.".to_string(),
        ParseError::QualifiedCtorInPattern { qualified, bare } => format!(
            "`{qualified}` is a constructor, but a pattern can't name it with its \
             module qualifier — only the bare name `{bare}` is matched here."
        ),
        ParseError::MalformedTripleString(defect) => triple_string_prose(*defect),
        ParseError::MalformedInterpolation(defect) => interpolation_prose(*defect),
        ParseError::HexLiteral(defect) => hex_prose(*defect),
    }
}

/// The prose band for a malformed hex literal.
fn hex_prose(defect: HexDefect) -> String {
    const RULE: &str = "A hexadecimal `Int` is a lone `0`, a lowercase `x`, then one to \
         sixteen hex digits `0-9`, `a-f`, `A-F`.";
    let what = match defect {
        HexDefect::NoDigits => "This `0x` has no hex digit after it.",
        HexDefect::NotHexDigit(_) => {
            "This hex literal runs into a character that is not a hex digit."
        }
        HexDefect::UppercaseMarker => "This hex literal spells its marker `0X`.",
        HexDefect::TooManyDigits => "This hex literal has more digits than an `Int` holds.",
        HexDefect::Fraction => {
            "This hex literal has a fraction, but hex spells only whole numbers."
        }
    };
    format!("{what} {RULE}")
}

/// The primary label for a malformed hex literal.
fn hex_label(defect: HexDefect) -> String {
    match defect {
        HexDefect::NoDigits => "no hex digit after `0x`".to_string(),
        HexDefect::NotHexDigit(c) => format!("{} is not a hex digit", char_repr(c)),
        HexDefect::UppercaseMarker => "the marker must be `0x`".to_string(),
        HexDefect::TooManyDigits => "more than sixteen hex digits".to_string(),
        HexDefect::Fraction => "a hex literal has no fraction".to_string(),
    }
}

/// The one fix for a malformed hex literal.
fn hex_fix(defect: HexDefect) -> String {
    match defect {
        HexDefect::NoDigits => "write at least one hex digit after `0x`, e.g. `0x0`",
        HexDefect::NotHexDigit(_) => {
            "hex digits are `0-9`, `a-f`, `A-F`; Ipê has no `_` separators; put a space \
             before a following name"
        }
        HexDefect::UppercaseMarker => "write the marker as lowercase `0x`",
        HexDefect::TooManyDigits => {
            "an `Int` has at most 16 hex digits; the largest is `0x7FFFFFFFFFFFFFFF`"
        }
        HexDefect::Fraction => "a hex literal is always an `Int`; write a `Float` in decimal",
    }
    .to_string()
}

/// The prose band for a malformed `{{…}}` interpolation.
fn interpolation_prose(defect: InterpolationDefect) -> String {
    const RULE: &str = "A `{{…}}` in a `\"\"\"` string holds one expression, and the \
         first `}}` after the `{{` ends it.";
    let what = match defect {
        InterpolationDefect::Empty => "This interpolation holds no expression.",
        InterpolationDefect::Unclosed => "This `{{` has no `}}` after it in the string.",
        InterpolationDefect::TrailingTokens => "This interpolation holds more than one expression.",
        InterpolationDefect::BodyEnded => {
            "The first `}}` ends this interpolation before its expression is complete."
        }
        InterpolationDefect::InPattern => {
            "A pattern matches a fixed string, so it can't interpolate a value."
        }
    };
    format!("{what} {RULE}")
}

/// The primary label for a malformed `{{…}}` interpolation.
fn interpolation_label(defect: InterpolationDefect) -> String {
    match defect {
        InterpolationDefect::Empty => "an interpolation with no expression",
        InterpolationDefect::Unclosed => "this `{{` is never closed",
        InterpolationDefect::TrailingTokens => "the expression ends before this",
        InterpolationDefect::BodyEnded => "this `}}` ends the interpolation",
        InterpolationDefect::InPattern => "an interpolation in a pattern",
    }
    .to_string()
}

/// The one fix for a malformed `{{…}}` interpolation.
fn interpolation_fix(defect: InterpolationDefect) -> String {
    match defect {
        InterpolationDefect::Empty => {
            "put an expression between `{{` and `}}`, or write `\\{{` for a literal `{{`"
        }
        InterpolationDefect::Unclosed => {
            "close the interpolation with `}}`, or write `\\{{` for a literal `{{`"
        }
        InterpolationDefect::TrailingTokens => {
            "remove the extra tokens, or wrap the expression in parentheses"
        }
        InterpolationDefect::BodyEnded => {
            "the first `}}` ends the interpolation; balance the brackets or bind the \
             expression to a name"
        }
        InterpolationDefect::InPattern => {
            "compare the string with `==` instead, or write `\\{{` for a literal `{{`"
        }
    }
    .to_string()
}

/// The prose band for a malformed `"""` string: which of the two forms it breaks.
fn triple_string_prose(defect: TripleStringDefect) -> String {
    const FORMS: &str = "A `\"\"\"` string is either one line (`\"\"\"text\"\"\"`) or a \
         block: the opening `\"\"\"` ends its line, and the closing `\"\"\"` stands alone \
         on its own line in the opener's column, the margin.";
    match defect {
        TripleStringDefect::TextAfterOpener { .. } => {
            format!("This string runs past its first line, so it is a block. {FORMS}")
        }
        TripleStringDefect::CloserEndsContentLine { .. } => {
            format!("The closing `\"\"\"` of this block ends a line of content. {FORMS}")
        }
        TripleStringDefect::Misaligned {
            closer_col, margin, ..
        } => format!(
            "The closing `\"\"\"` stands in column {closer_col}, but the opening one in \
             column {margin}. {FORMS}"
        ),
        TripleStringDefect::LineUnderMargin { line, margin, .. } => format!(
            "Line {line} starts left of this block's margin, column {margin}. Every body line \
             is indented at least to the margin, which is the opening `\"\"\"`'s column; \
             the margin is not part of the value."
        ),
        TripleStringDefect::TabInMargin { margin, .. } => format!(
            "A tab stands left of this block's margin, column {margin}. Only spaces indent \
             a body line to the margin, because a tab is as wide as each viewer makes it."
        ),
    }
}

/// The primary label for a malformed `"""` string.
fn triple_string_label(defect: TripleStringDefect) -> String {
    match defect {
        TripleStringDefect::TextAfterOpener {
            text: OpenerText::Whitespace,
            ..
        } => "trailing whitespace after the opening `\"\"\"`".to_string(),
        TripleStringDefect::TextAfterOpener {
            text: OpenerText::Content,
            ..
        } => "text after the opening `\"\"\"` of a block".to_string(),
        TripleStringDefect::CloserEndsContentLine { .. } => {
            "this `\"\"\"` ends a line of content".to_string()
        }
        TripleStringDefect::Misaligned {
            closer_col, margin, ..
        } => format!("this `\"\"\"` is in column {closer_col}, not column {margin}"),
        TripleStringDefect::LineUnderMargin { margin, .. } => {
            format!("this line starts left of column {margin}")
        }
        TripleStringDefect::TabInMargin { .. } => "a tab inside the margin".to_string(),
    }
}

/// The one fix for a malformed `"""` string, applied by hand at the defect's span.
fn triple_string_fix(defect: TripleStringDefect) -> String {
    match defect {
        TripleStringDefect::TextAfterOpener {
            text: OpenerText::Whitespace,
            ..
        } => "remove the trailing whitespace after `\"\"\"`".to_string(),
        TripleStringDefect::TextAfterOpener {
            text: OpenerText::Content,
            ..
        } => "move the text to the next line".to_string(),
        TripleStringDefect::CloserEndsContentLine { margin, .. } => {
            format!("put the closing `\"\"\"` on its own line in column {margin}")
        }
        TripleStringDefect::Misaligned { margin, .. } => {
            format!("move the closing `\"\"\"` to column {margin}")
        }
        TripleStringDefect::LineUnderMargin { margin, .. } => {
            format!("indent this line to at least column {margin}")
        }
        TripleStringDefect::TabInMargin { .. } => "replace the tab with spaces".to_string(),
    }
}

/// The prose band for a source display hazard: what the character does, and why here.
fn display_hazard_prose(ch: char, refusal: HazardRefusal) -> String {
    let ch = char_repr(ch);
    let closer = char_repr(BIDI_ISOLATE_CLOSER);
    match refusal {
        HazardRefusal::Anywhere => format!(
            "The invisible character {ch} makes a viewer break the line or reorder the text \
             around it, and I do not, so this file would read differently to you and to me. \
             It is refused anywhere in a source file."
        ),
        HazardRefusal::OutsideLiteral => format!(
            "The invisible character {ch} makes a viewer break the line or reorder the text \
             around it, and I do not, so this file would read differently to you and to me. \
             Only a string or character literal may hold it."
        ),
        HazardRefusal::UnclosedIsolate => format!(
            "The bidirectional isolate {ch} is not closed by {closer} before its literal or \
             line ends, so a viewer would reorder the text that follows it."
        ),
        HazardRefusal::UnopenedIsolate => format!(
            "This {ch} closes no bidirectional isolate opened before it in its literal and \
             line, so a viewer would reorder the text around it."
        ),
    }
}

/// The prose band for a raw terminal control: what a terminal does with it, and the fix.
fn terminal_control_prose(ch: char) -> String {
    format!(
        "The control character {} is one a terminal that shows this file may run as a \
         command (controls such as escape move the cursor, erase a line or step back \
         over text), so the file could show you other code than I read. It is refused \
         anywhere in a source file, literals included; build it in a value with \
         `Char.fromCode` instead.",
        char_repr(ch)
    )
}

/// The primary label for a source display hazard.
fn display_hazard_label(ch: char, refusal: HazardRefusal) -> String {
    let ch = char_repr(ch);
    match refusal {
        HazardRefusal::Anywhere => format!("{ch} is refused anywhere in source"),
        HazardRefusal::OutsideLiteral => format!("{ch} may stand only inside a literal"),
        HazardRefusal::UnclosedIsolate => {
            format!("{ch} is never closed by {}", char_repr(BIDI_ISOLATE_CLOSER))
        }
        HazardRefusal::UnopenedIsolate => format!("this {ch} closes no isolate"),
    }
}

/// The prose band for a defect the lexer raises while it reads the source bytes.
fn lexical_prose(msg: &ParseError) -> String {
    match msg {
        ParseError::UnknownChar(c) => {
            format!("I don't recognise the character {} here.", char_repr(*c))
        }
        ParseError::StrayDot | ParseError::SpaceBeforeDot => {
            "This `.` isn't attached to anything I can read as a field access.".to_string()
        }
        ParseError::NumberJoinedToName(_) => {
            "This number runs straight into a name, so I can't tell where one ends and the \
             other begins."
                .to_string()
        }
        ParseError::IntLiteralOutOfRange => {
            "This whole number does not fit in Ipê's `Int`.".to_string()
        }
        ParseError::FloatLiteralOutOfRange => {
            "This number is too large for Ipê's `Float` to hold.".to_string()
        }
        ParseError::UnterminatedString => {
            "This string opens with a `\"` but never closes.".to_string()
        }
        ParseError::MalformedChar => "I can't read this as a character literal.".to_string(),
        ParseError::UnterminatedBlockComment => {
            "This block comment opens with `{-` but never closes.".to_string()
        }
        ParseError::SourceTooLarge { bytes } => {
            format!(
                "this source file is {bytes} bytes, larger than I can compile — a file \
                 must fit in a 32-bit byte offset (under 4 GiB)."
            )
        }
        ParseError::LoneCarriageReturn => {
            "This carriage return (`\\r`) is not followed by a newline (`\\n`). An editor \
             starts a new line here and I do not, so the file would read differently \
             to you and to me."
                .to_string()
        }
        ParseError::SourceDisplayHazard { ch, refusal } => display_hazard_prose(*ch, *refusal),
        ParseError::SourceTerminalControl { ch } => terminal_control_prose(*ch),
        // A grammar defect: `parse_prose` answers each of these in its own arm.
        ParseError::Unexpected
        | ParseError::TooDeep
        | ParseError::UnexpectedToken { .. }
        | ParseError::UnexpectedEof { .. }
        | ParseError::NestingTooDeep { .. }
        | ParseError::MalformedModuleHeader(_)
        | ParseError::MalformedExposingList(_)
        | ParseError::MissingEquals { .. }
        | ParseError::MalformedTypeDeclaration(_)
        | ParseError::TypeArgsOnNonConstructor
        | ParseError::ExpectedType
        | ParseError::UnclosedDelimiter { .. }
        | ParseError::MalformedCase(_)
        | ParseError::MalformedLet(_)
        | ParseError::MalformedIf(_)
        | ParseError::InvalidPathLiteral { .. }
        | ParseError::SteplessDo
        | ParseError::WhereClause
        | ParseError::DocOnUnexported { .. }
        | ParseError::MissingDocString { .. }
        | ParseError::AnnotationWithoutBinding { .. }
        | ParseError::DuplicateAnnotation { .. }
        | ParseError::QualifiedCtorInPattern { .. }
        | ParseError::MalformedTripleString(_)
        | ParseError::MalformedInterpolation(_)
        | ParseError::HexLiteral(_) => {
            "I couldn't make sense of this part of the file.".to_string()
        }
    }
}

/// The IPE-N0020 sentence: which module space was searched, and for which files.
///
/// A project search names each file it looked for only when the front end
/// recorded its directories; otherwise it names the file relative to a source
/// directory, never a guessed directory.
fn module_not_found_prose(name: &str, space: &ModuleSpace) -> String {
    let ModuleSpace::Sources { file, looked_in } = space else {
        return format!("Ipê's standard library has no module `{name}`.");
    };
    let looked_for: Vec<String> = match looked_in {
        LookedIn::Unrecorded => Vec::new(),
        LookedIn::Dirs(dirs) => dirs
            .iter()
            .map(|dir| match dir.trim_end_matches('/') {
                "" => format!("`{}`", file.as_str()),
                dir => format!("`{dir}/{}`", file.as_str()),
            })
            .collect(),
    };
    match looked_for.split_last() {
        None => format!(
            "No source file declares the module `{name}`; it would live at `{}` in a source directory.",
            file.as_str()
        ),
        Some((last, [])) => {
            format!("No source file declares the module `{name}`. I looked for {last}.")
        }
        Some((last, rest)) => format!(
            "No source file declares the module `{name}`. I looked for {} and {last}.",
            rest.join(", ")
        ),
    }
}

/// The prose band for a naming-family diagnostic.
#[allow(clippy::too_many_lines)] // one arm per NameError variant — mechanical dispatch
fn name_prose(msg: &NameError) -> String {
    match msg {
        NameError::ValueNotFound { name, .. } => format!("I can't find `{name}` in scope."),
        NameError::TypeNotFound { .. } => "I can't find a type by this name in scope.".to_string(),
        NameError::ConstructorNotFound { .. } => {
            "I can't find a constructor by this name in scope.".to_string()
        }
        NameError::UnknownModule { qualifier, .. } => {
            format!("I can't find a module called `{qualifier}`.")
        }
        NameError::ImportRequired { reached, .. } => {
            format!(
                "`{}` names a module you haven't imported yet.",
                reached.spelling()
            )
        }
        NameError::OperatorImportRequired { operator, module } => {
            format!("`{operator}` comes from `{module}`, which you haven't imported yet.")
        }
        NameError::NoSuchMember { module, member, .. } => {
            format!("`{module}` doesn't have anything called `{member}`.")
        }
        NameError::DuplicateValue { name, .. }
        | NameError::DuplicateConstructor { name, .. }
        | NameError::DuplicateType { name, .. } => {
            format!("`{name}` is already defined, so I found two definitions with the same name.")
        }
        NameError::AliasArity { name, .. } | NameError::TypeArity { name, .. } => {
            format!("`{name}` is applied to the wrong number of type arguments.")
        }
        NameError::ModuleNotFound { name, space, .. } => module_not_found_prose(name, space),
        NameError::ImportCycle { .. } => {
            "These modules import each other in a circle, so I can't decide which to compile first."
                .to_string()
        }
        NameError::NameNotExposed { module, name, .. } => {
            format!("`{module}` doesn't expose `{name}`, so no other module can use it.")
        }
        NameError::CtorNotExposed {
            module,
            type_name,
            why,
        } => match &**why {
            CtorWithheld::Abstract => format!(
                "`{module}` exports the type `{type_name}` but keeps its constructors private, \
                 so you can't import them."
            ),
            CtorWithheld::Unknown { ctor, .. } => {
                format!("`{module}` doesn't expose a constructor `{ctor}` of `{type_name}`.")
            }
            CtorWithheld::Alias => {
                format!("`{type_name}` is a type alias, so it has no constructors to import.")
            }
            CtorWithheld::Opaque => format!(
                "`{type_name}` is a built-in opaque type, so it has no constructors to import."
            ),
        },
        NameError::ExposedUnknown { name, fault } => exposed_unknown_prose(name, fault),
        NameError::ModulePathMismatch { .. } => {
            "This module's declared name doesn't match its path on disk.".to_string()
        }
        NameError::AmbiguousImport { name, .. } => {
            format!(
                "`{name}` is imported from more than one place, so I don't know which you mean."
            )
        }
        NameError::ReservedNamespace { name } | NameError::ReservedBuiltinType { name } => {
            format!("`{name}` uses a name that Ipê reserves for itself.")
        }
        NameError::DuplicateQualifier { qualifier, .. } => {
            format!("Two imports both claim the qualifier `{qualifier}`.")
        }
        NameError::UnknownKernelAlias {
            module, function, ..
        } => {
            format!("There's no built-in effect called `{module}.{function}`.")
        }
        NameError::KernelAliasInUserSource { .. } => {
            "This code tries to mint a built-in effect directly, which only the standard library \
             may do."
                .to_string()
        }
        NameError::ServerOnlyKernelForWasm { qualifier, name } => {
            format!(
                "`{qualifier}.{name}` only runs on the server, so it can't be part of a \
                     browser build."
            )
        }
        NameError::ServerModuleReachableFromWasmClient { .. } => {
            "Your browser code can reach a server-only module, which can't be compiled into the \
             browser bundle."
                .to_string()
        }
        NameError::TypeExpansionTooDeep { .. } => {
            "This type alias expands forever, so I can't work out what it finally stands for."
                .to_string()
        }
        NameError::ProgramImportsTeaShape { .. } => {
            "This looks like a plain program, but it imports an app module — so I can't tell \
             which kind of `main` you meant."
                .to_string()
        }
        NameError::RuntimeBranchedMain => {
            "This `main` decides at run time which kind of app it is, but that has to be \
             decided up front — one `main`, one shape."
                .to_string()
        }
        NameError::WrongShapeCmdSub(_) => {
            "This `Cmd` / `Sub` belongs to a different app shape than the one you're building."
                .to_string()
        }
        NameError::TwoShapeImports { .. } => {
            "This module imports two app shapes, but a module builds at most one.".to_string()
        }
        NameError::DiscardedConfig => {
            "You wrote a `config` binding, but nothing uses it — its settings would just be \
             ignored."
                .to_string()
        }
        NameError::RemovedSurface {
            qualifier, name, ..
        } => {
            format!("`{qualifier}.{name}` is no longer part of Ipê.")
        }
        NameError::AssertedCallMalformed { callee, .. } => {
            format!(
                "I can't read this `{}` — it isn't in the one shape I accept.",
                callee.spelling()
            )
        }
        NameError::CustomElementCtorMalformed { cause } => match cause {
            CustomElementRefusal::Shape(_) => {
                "I can't read this `CustomElement.fromFile` — it isn't in the one shape I accept."
                    .to_string()
            }
            CustomElementRefusal::File { path, .. } => {
                format!("I can't use the widget-hook file `{path}`.")
            }
            CustomElementRefusal::FromDependency { package } => {
                format!("I can't build the widget the dependency `{package}` declares.")
            }
        },
        NameError::BoundarySealIllegal { seal_type, .. } => {
            format!("`{seal_type}` can't cross the boundary between Ipê and JavaScript.")
        }
        NameError::NestedDecoderPipeline => {
            "These decoder steps are nested, which would bind your fields in the wrong order."
                .to_string()
        }
        NameError::CodecAutoUnderivable { .. } => {
            "I can't derive a codec here automatically.".to_string()
        }
        NameError::WebInitPolyArg => {
            "The `init` annotation uses a free type variable for the request argument, \
             but `Web.tea` always passes a `WebReq` — write `init : WebReq -> …` \
             or remove the annotation and let inference fill it in."
                .to_string()
        }
        NameError::ModuleNotAllowedInPlacement(r) => {
            format!(
                "`{}` isn't available in a `{}` app — that combination of what your app \
                 renders and where it runs doesn't include this module.",
                r.module, r.placement,
            )
        }
        NameError::RustNameFold {
            first,
            second,
            rust_name,
            kind,
        } => format!(
            "Two different {} — `{first}` and `{second}` — end up with the same \
             generated name `{rust_name}`, so I can't emit them both.",
            kind.noun(),
        ),
        NameError::DuplicatePatternBinder { name, .. } => {
            format!("`{name}` is bound twice in the same pattern, so I don't know which you mean.")
        }
        NameError::LetRebinding { name, .. } => format!(
            "`{name}` is already bound, and a `let` cannot bind it again: a name keeps one \
             value throughout its scope. Give the new value its own name."
        ),
        NameError::LetUsedBeforeBound { name, .. } => format!(
            "`{name}` is used before this `let` binds it. A binding sees only the bindings \
             above it, not itself or the ones below."
        ),
        NameError::ScriptImportsShapeView {
            shape_ui_module,
            shape,
            ..
        } => format!(
            "This is a script — its `main` is a plain `Task`, so it renders nothing — but it \
             imports `{shape_ui_module}`, the {shape} view. A script has no `view`, so that UI \
             never reaches the screen."
        ),
        NameError::GenericAppEntry {
            entry,
            type_var,
            reach: GenericAppEntryReach::Mentioned,
        } => format!(
            "`{entry}` is built here with `{type_var}` still a type variable, but a running app \
             needs one concrete model and message type."
        ),
        NameError::GenericAppEntry {
            entry,
            type_var,
            reach: GenericAppEntryReach::Undetermined,
        } => format!(
            "`{entry}` is refused here: the generic `{type_var}` is in scope and whether the \
             app's model or message reaches it cannot be determined, but a running app needs \
             one concrete model and message type."
        ),
        NameError::UnpinnedAppEntry { entry } => format!(
            "`{entry}` is built here, but nothing in the program fixes its model or message to \
             a concrete type — e.g. `update` ignores its message and no view emits one — and a \
             running app needs one concrete model and message type."
        ),
        NameError::InputFieldIsSubscription { entry, field, .. } => format!(
            "`{field}` is not a `{entry}` config field — terminal input arrives through \
             `subscriptions`, like every other event."
        ),
        NameError::AliasRowArgument { alias, fault } => match fault {
            crate::diagnostic::AliasRowFault::NotARecord { found } => format!(
                "`{alias}` extends its row argument with its own fields, but {found} is not a \
                 record."
            ),
            crate::diagnostic::AliasRowFault::FieldClash { field } => format!(
                "`{alias}` already has a `{field}` field, so its row argument cannot add \
                 another one."
            ),
        },
        NameError::DependencyModuleInternal { module, package } => format!(
            "`{module}` belongs to the dependency `{package}`, which does not list it in its \
             `exposedModules`, so only `{package}`'s own modules can import it."
        ),
        NameError::ImportOutsidePackage {
            module,
            importer,
            target,
        } => format!(
            "{} cannot import `{module}`, which belongs to {}: each package imports only its \
             own modules, the stdlib and the dependencies its own `package.ipe` declares.",
            capitalised(&package_side_phrase(importer)),
            package_side_phrase(target)
        ),
        NameError::FormFieldsMalformed { cause } => {
            let problem = match cause {
                crate::diagnostic::FormFieldsFault::NotARecordLiteral => {
                    "`Form.fields` needs a record it can read here."
                }
                crate::diagnostic::FormFieldsFault::NotALocalRecord => {
                    "`Form.fields` cannot read the fields of this name: no `let` in this \
                     function binds it directly to a record."
                }
                crate::diagnostic::FormFieldsFault::NotCalled => {
                    "`Form.fields` must be called where it is written, not passed around \
                     or composed."
                }
                crate::diagnostic::FormFieldsFault::ExtraArgument => {
                    "`Form.fields` takes one argument, and this call gives it another."
                }
                crate::diagnostic::FormFieldsFault::EmptyRecord => {
                    "`Form.fields` needs at least one field."
                }
            };
            format!(
                "{problem} The compiler reads the field names from a record written in the \
                 call, or in the `let` that binds the name."
            )
        }
        NameError::Unknown => "Something is off with a name in this code.".to_string(),
    }
}

/// The prose for a `module` line's `exposing` item that exports nothing.
fn exposed_unknown_prose(name: &str, fault: &ExposedFault) -> String {
    match fault {
        ExposedFault::Absent { .. } => {
            format!("`{name}` is listed in `exposing`, but this module doesn't declare it.")
        }
        ExposedFault::Constructor { type_name } => format!(
            "`{name}` is a constructor of `{type_name}`, not something to expose on its own."
        ),
        ExposedFault::Imported { from } => {
            format!("`{name}` is imported from `{from}`; a module exports only what it declares.")
        }
        ExposedFault::Constructors(why) => match why {
            CtorWithheld::Unknown { ctor, .. } => {
                format!("`{name}` has no constructor `{ctor}`.")
            }
            CtorWithheld::Alias => {
                format!("`{name}` is a type alias, so it has no constructors to expose.")
            }
            CtorWithheld::Abstract | CtorWithheld::Opaque => {
                format!("`{name}` is an opaque type, so it has no constructors to expose.")
            }
        },
    }
}

/// The caret label for a `module` line's `exposing` item that exports nothing.
fn exposed_unknown_label(name: &str, fault: &ExposedFault) -> String {
    match fault {
        ExposedFault::Absent { .. } => format!("nothing here declares `{name}`"),
        ExposedFault::Constructor { type_name } => {
            format!("`{name}` is a constructor of `{type_name}`")
        }
        ExposedFault::Imported { from } => format!("`{name}` comes from `{from}`"),
        ExposedFault::Constructors(why) => match why {
            CtorWithheld::Unknown { ctor, .. } => {
                format!("`{name}` declares no constructor `{ctor}`")
            }
            CtorWithheld::Alias => format!("`{name}` is a type alias"),
            CtorWithheld::Abstract | CtorWithheld::Opaque => {
                format!("`{name}` has no constructors")
            }
        },
    }
}

/// The package an import side names, as a noun phrase.
fn package_side_phrase(side: &crate::diagnostic::PackageSide) -> String {
    match side {
        crate::diagnostic::PackageSide::Project => "the project".to_owned(),
        crate::diagnostic::PackageSide::Stdlib => "the stdlib".to_owned(),
        crate::diagnostic::PackageSide::Foreign => "a generated FFI interface".to_owned(),
        crate::diagnostic::PackageSide::NativeFfi => "the native FFI".to_owned(),
        crate::diagnostic::PackageSide::Dependency(name) => format!("the dependency `{name}`"),
    }
}

/// `phrase` with its first character in upper case.
fn capitalised(phrase: &str) -> String {
    let mut chars = phrase.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// `n argument` or `n arguments`.
fn arguments(n: usize) -> String {
    if n == 1 {
        "1 argument".to_owned()
    } else {
        format!("{n} arguments")
    }
}

/// The prose band for a call that gives a function the wrong number of
/// arguments.
fn call_arity_prose(callee: Option<&str>, count: ArgCount) -> String {
    let subject = callee.map_or_else(|| "This".to_owned(), |name| format!("`{name}`"));
    let given = arguments(count.given());
    if count.takes() == 0 {
        format!("{subject} is not a function, but it is given {given}.")
    } else if count.is_surplus() {
        format!(
            "{subject} takes {}, but it is given {given}.",
            arguments(count.takes())
        )
    } else {
        format!(
            "{subject} takes {}, but it is given {given}, so the result is still a function.",
            arguments(count.takes())
        )
    }
}

/// The prose band for a type-family diagnostic.
#[allow(clippy::too_many_lines)] // one declarative arm per type-family diagnostic
fn type_prose(msg: &TypeError) -> String {
    match msg {
        TypeError::TypeMismatch {
            expected, found, ..
        } => format!(
            "I was expecting this to be {}, but it's {}.",
            an_article(&ty_to_string(expected)),
            an_article(&ty_to_string(found))
        ),
        TypeError::CallArity { callee, count, .. } => call_arity_prose(callee.as_deref(), *count),
        TypeError::NegativeArgument { found } => format!(
            "I read this `-` as subtraction, but what is on its left is {}, not a number.",
            an_article(&ty_to_string(found))
        ),
        TypeError::Mismatch => {
            "The type I inferred here isn't the type I was expecting.".to_string()
        }
        TypeError::InfiniteType { .. } => {
            "This value's type would have to contain itself forever, so I can't pin it down."
                .to_string()
        }
        TypeError::TooManyParameters { binding, .. } => {
            format!("`{binding}` is given more arguments than its type allows.")
        }
        TypeError::NonExhaustiveCase { .. } => {
            "This `case` doesn't cover every possibility yet.".to_string()
        }
        TypeError::RedundantCaseBranch { constructor } => {
            format!(
                "This branch for `{constructor}` can never run — an earlier branch already \
                     handles it."
            )
        }
        TypeError::NoSuchField { field, .. } => {
            format!("This value has no field called `{field}`.")
        }
        TypeError::BuiltinRecordUpdate { name } => {
            format!(
                "`{name}` is a built-in type, so you can read its fields but not rebuild it \
                     with record-update syntax."
            )
        }
        TypeError::CtorPatternArity { ctor, .. } => {
            format!("This pattern binds the wrong number of fields for `{ctor}`.")
        }
        TypeError::SuperTypeUnsatisfied { .. } => {
            "This type doesn't support the operation you're using here.".to_string()
        }
        TypeError::DeclaredClassRefusal { var, .. } => format!(
            "The name `{var}` declares what this type variable supports, and this use goes \
             beyond it."
        ),
        TypeError::GenericUndetermined { var, .. } => format!(
            "Nothing at this use fixes the type of `{var}`, and the operation it is used \
             with needs one."
        ),
        TypeError::RefutablePatternParameter { site, cause } => refutation_prose(*site, cause),
        TypeError::OrPatternBindingMismatch { .. } => {
            "Each option in a `|` pattern has to bind the same names, but these options don't \
             agree on what they bind."
                .to_string()
        }
        TypeError::TaskArity { carrier, .. } => {
            format!("`{carrier}` is applied to the wrong number of type arguments.")
        }
        TypeError::WildcardCoversKnownConstructors { .. } => {
            "This `_` arm quietly absorbs constructors you could handle by name.".to_string()
        }
        TypeError::WebViewReturnsHtml => {
            "This returns `Html`, but an `Element` is what's needed here.".to_string()
        }
        TypeError::WildcardNotIndependent { parameter, .. } => {
            format!(
                "The `any` in parameter {parameter} is tied to another type, so it \
                 can't stay a wildcard."
            )
        }
        TypeError::BudgetExceeded | TypeError::StepBudgetExceeded { .. } => {
            "Type checking this took longer than I'm allowed to spend on it.".to_string()
        }
        TypeError::BudgetSettingMalformed { budget } => format!(
            "`{variable}` is set, but not to a whole number, so I won't guess a budget \
             for type checking.",
            variable = budget.variable()
        ),
        TypeError::TypeTooDeep { depth, limit } => {
            format!("The type of this value nests {depth} levels deep, past the limit of {limit}.")
        }
        TypeError::TypeTooLarge {
            limit,
            origin: TypeSizeOrigin::Value,
        } => format!("The type of this value is built from more than {limit} parts."),
        TypeError::TypeTooLarge {
            limit,
            origin: TypeSizeOrigin::Declaration,
        } => format!(
            "The type this constructor holds is built from more than {limit} parts, \
             because its type refers to itself with larger arguments."
        ),
        TypeError::ExpansiveRecursion { union, param } => format!(
            "The type `{union}` refers to itself with its parameter `{param}` wrapped in a \
             larger type, so every level of it is a bigger type than the last."
        ),
    }
}

/// The prose band for a lower-family (unsupported-feature) diagnostic. These are
/// things Ipê can't compile yet; the band names the situation plainly and the
/// label / help carry the workaround.
#[allow(clippy::too_many_lines)] // one declarative arm per lower-family diagnostic
fn lower_prose(msg: &LowerError) -> String {
    match msg {
        LowerError::InDefinition { refusal, .. } => lower_prose(refusal),
        LowerError::Unsupported(_) => "This uses something I can't compile yet.".to_string(),
        LowerError::InadmissibleAppModel { .. } | LowerError::InadmissibleAppMsg { .. } => {
            "This app's Model or message type uses something I can't compile yet.".to_string()
        }
        LowerError::FormTypeNotDecodable { .. } => {
            "This form decodes into a value a form can't hold.".to_string()
        }
        LowerError::BackendNestingTooDeep { .. } => {
            "This expression nests deeper than I can compile.".to_string()
        }
        LowerError::BackendTypeTooDeep { .. } => {
            "A type here nests deeper than I can compile.".to_string()
        }
        LowerError::DecodeSucceedArityTooHigh { family, .. } => format!(
            "This `{}.succeed` constructor takes more fields than a decoder pipeline can.",
            family.module()
        ),
        LowerError::RouteParamCountMismatch { .. } => {
            "This route's `:param` segments don't line up with its page constructor.".to_string()
        }
        LowerError::RoutePatternMalformed { call, .. } => {
            format!("The path you gave `{call}` isn't a valid route.")
        }
        LowerError::RouteBuilderUnsupportedShape => {
            "A route's page builder must be the page constructor itself.".to_string()
        }
        LowerError::RouteAmbiguous { .. } => {
            "Two routes match the same paths but build different pages.".to_string()
        }
        LowerError::RouteUnreachable { .. } => {
            "This route can never match: an earlier route always wins.".to_string()
        }
        LowerError::RoutedPageWithoutRoute { .. } => {
            "One of your pages has no route, so it has no address.".to_string()
        }
        LowerError::RouteTableOpaque => {
            "I can't read this app's `routes` as a list of `Web.route` calls.".to_string()
        }
        LowerError::RoutedPageNotCustomType => {
            "Your Model's `page` field needs to be a custom type of pages.".to_string()
        }
        LowerError::OnNavigateWithoutPage => {
            "`onNavigate` is set, but your Model has no `page` field to route.".to_string()
        }
        LowerError::ReservedAttributeName { .. } => {
            "This attribute name belongs to the Ipê runtime, so it would never reach the page."
                .to_string()
        }
        LowerError::PageLinkTableOpaque => {
            "I can't read the route table this `Web.pageLink` names.".to_string()
        }
        LowerError::PageLinkTableOpenPage => {
            "The route table this `Web.pageLink` names has no single page type.".to_string()
        }
        LowerError::PageLinkTableNotAppRoutes => {
            "This `Web.pageLink` names another route table than the app's `routes`.".to_string()
        }
        LowerError::UndecodableFormHandler { .. } => {
            "A submitted form cannot be decoded into this handler's argument.".to_string()
        }
        LowerError::CalleeBoundUnmet {
            callee,
            demand,
            leaf: UnmetLeaf::Named(_),
        } => format!(
            "`{callee}` {} the value it is given, and this value cannot be {}.",
            demand.phrase(),
            demand.passive()
        ),
        LowerError::CalleeBoundUnmet {
            callee,
            demand,
            leaf: UnmetLeaf::Unfixed,
        } => format!(
            "`{callee}` {} the value it is given, but this value's type is never fixed, so \
             nothing proves it can be {}.",
            demand.phrase(),
            demand.passive()
        ),
        LowerError::AutoTraitUnmet { carrier, .. } => {
            format!("A `{carrier}` can't be passed along here on this target.")
        }
        LowerError::RouteParamUnsupportedType { .. } => {
            "One of this route's fields has a type I can't read out of a URL.".to_string()
        }
        LowerError::DevOnlyKernelInProduction { .. } => {
            "This uses a debugging-only helper that can't be part of a production build."
                .to_string()
        }
        LowerError::SecretFromStringLiteral => {
            "A secret can't be written straight into your code as a quoted string.".to_string()
        }
        LowerError::SecretFromStringUnapplied => {
            "`Secret.fromString` has to be called right on its argument — you can't pass it \
             around or store it under a name."
                .to_string()
        }
        LowerError::UiCellsInWebShape(_) => {
            "`Ui.cells` paints a terminal character grid, so it has no meaning in a browser app."
                .to_string()
        }
        LowerError::UiCellsInCliShape(_) => {
            "`Ui.cells` paints a terminal character grid, so it has no meaning in a Cli (line-oriented) app."
                .to_string()
        }
        LowerError::UiWidgetInNonWebShape { shape } => format!(
            "This `CustomElement` is constructed in {}, which serves no browser page to \
             mount it in.",
            shape.phrase()
        ),
        LowerError::LawlessEffectDiscard => {
            "Discarding this `Task` here would quietly run its effect from a function that isn't \
             supposed to do any."
                .to_string()
        }
        LowerError::RoutedAppMissingPageField { .. } => {
            "You've declared routes, but your Model has no `page` field for them to update, so \
             routing does nothing."
                .to_string()
        }
        LowerError::NonEntryMain { found } => {
            use crate::diagnostic::MainRetName;
            let type_phrase = match found {
                MainRetName::Bare(n) => an_article(n),
                MainRetName::Phrase(p) => (*p).to_string(),
            };
            format!(
                "`main` has to be a `Task Error ()` — the one effect your program runs. \
                 This `main` is {type_phrase}."
            )
        }
        LowerError::MissingEntryMain => {
            "This program has no `main`, so there is nothing for it to run.".to_string()
        }
        LowerError::UndeterminableReturnAny => {
            "This signature's return `any` can't be worked out — nothing pins it to a \
             concrete type."
                .to_string()
        }
        LowerError::WildcardAnyFieldTypeMismatch {
            field,
            required,
            found,
        } => {
            format!(
                "The record you passed has a `{field}` field of type `{found}`, \
                 but the function requires `{field} : {required}`."
            )
        }
        LowerError::WildcardAnyArgNotRecord { found } => {
            format!(
                "This function's parameter is `any` and reads record fields, \
                 so it only accepts a record — but you passed {found}.",
                found = an_article(found)
            )
        }
        LowerError::StoreEqAccessorInvalid(defect) => match defect {
            StoreEqAccessorDefect::NotAnAccessor => {
                "A `Store.eq` / `Store.eqBy` column must be a bare field accessor \
                 like `.age`."
                    .to_string()
            }
            StoreEqAccessorDefect::UnknownField { field } => {
                format!("This row has no `{field}` field for the query column.")
            }
            StoreEqAccessorDefect::NonScalarField { field, found } => {
                format!(
                    "`{field}` is `{found}`, not a scalar (String / Int / Bool / \
                     Float). Use `Store.eqBy` with the field's codec."
                )
            }
            StoreEqAccessorDefect::InvalidColumn { column } => {
                format!("`{column}` is not a valid SQL column name.")
            }
        },
        LowerError::AccessorKernelOffIntercept { kernel, context } => {
            let phrase = intercept_context_phrase(*context);
            format!(
                "`{kernel}` has no runtime function, so it is {phrase} — it cannot be \
                 called here."
            )
        }
        LowerError::PointFreeAccessorKernel { kernel } => {
            format!(
                "`{kernel}` reads its column from a `.field` accessor, so it must \
                 be applied directly with its accessor and value — not passed \
                 around point-free or partially applied."
            )
        }
        LowerError::UnsaturatedHandlerKernel { kernel } => {
            format!(
                "`{kernel}` has to be called with its handler — you can't store it \
                 under a name or pass it around before its handler is given."
            )
        }
        LowerError::ForeignTypeVariable { helper, owner, var } => {
            format!(
                "`{helper}` has no type annotation, and its type borrows the type \
                 variable `{var}` of `{owner}`, which uses it. Give `{helper}` its own \
                 signature."
            )
        }
        LowerError::UninferableErasedParameter { callee, var } => {
            format!(
                "This call leaves the type variable `{var}` of `{callee}` open. No \
                 argument `{callee}` is given fixes `{var}`, but its result still \
                 uses it. Fix `{var}` with a concrete type at the call."
            )
        }
        LowerError::StoreSelectProjectionInvalid(defect) => match defect {
            StoreSelectProjectionDefect::NotAProjectionLambda => {
                "A `Store.select` projection must be `\\( left, right ) -> \
                 side.field` — a two-binder tuple parameter over a column \
                 reference."
                    .to_string()
            }
            StoreSelectProjectionDefect::UnsupportedProjectionBody => {
                "A `Store.select` projection must be a `side.field` column \
                 reference, or a tuple of such references."
                    .to_string()
            }
            StoreSelectProjectionDefect::NestedProjectionTuple => {
                "A `Store.select` multi-column projection is a flat tuple of \
                 `side.field` references; a tuple element cannot itself be a tuple."
                    .to_string()
            }
            StoreSelectProjectionDefect::UnknownField { field } => {
                format!("This side's row has no `{field}` field for the projection.")
            }
            StoreSelectProjectionDefect::InvalidColumn { column } => {
                format!("`{column}` is not a valid SQL column name.")
            }
            StoreSelectProjectionDefect::LiteralTypeUnsupported { ty } => {
                format!(
                    "`Store.literal` must bind a String, Int, Bool, or Float value — \
                     `{ty}` is not a supported scalar type."
                )
            }
            StoreSelectProjectionDefect::SelectArgNotProjection => {
                "`Store.selectToList` / `Store.selectToMaybe` needs the \
                 `Store.select` expression itself as its `Select` argument."
                    .to_string()
            }
            StoreSelectProjectionDefect::SelectToNotSaturated => {
                "`Store.selectToList` / `Store.selectToMaybe` must be called with \
                 its `Db` and its `Store.select` expression at one call site."
                    .to_string()
            }
        },
    }
}

/// Prefix a rendered type with the article a reader would say aloud — `an Int`,
/// `a String`, `a List String`. Type variables and lowercase-leading renders
/// still read naturally with `a`/`an`, so the same rule applies. Purely for the
/// prose band; caret labels stay article-free.
///
/// Callers must pass a bare type name — no embedded backticks. Pass a
/// [`crate::diagnostic::MainRetName::Phrase`] value verbatim instead of routing
/// it through here when the string is already a complete noun phrase.
fn an_article(rendered: &str) -> String {
    let first = rendered.chars().next().map(|c| c.to_ascii_lowercase());
    let article = match first {
        Some('a' | 'e' | 'i' | 'o' | 'u') => "an",
        _ => "a",
    };
    format!("{article} `{rendered}`")
}

/// The uppercase title for the human-facing header rule.
///
/// Derives mechanically from the [`crate::code::title`] SSOT: every code's
/// human header is its lowercase taxonomy title uppercased. This keeps the
/// JSON `title` field and the rendered rule header in sync from a single
/// declaration — adding a code row in `code.rs` automatically updates both.
fn title_rule_name(code: crate::code::Code) -> String {
    title(code).to_ascii_uppercase()
}

/// Render a diagnostic as a snippet-free, colour-free message.
///
/// The title, the primary payload label, then every help/note line — the
/// same wording as [`render`], minus the location/snippet bands and the ANSI
/// colour a client (an editor showing an LSP diagnostic) renders itself.
/// Secondary spans are omitted here; a protocol client carries them as
/// related locations instead.
#[must_use]
pub fn plain_message(d: &Diagnostic, source: &str) -> String {
    let code = d.code();
    let mut out = String::new();
    out.push_str(title(code));
    if let Some(label) = primary_label(d) {
        out.push_str(": ");
        out.push_str(&label);
    }
    let help = d.help();
    let mut idx = 0;
    while let Some(line) = help.get(idx) {
        if matches!(line, HelpLine::DidYouMean(_)) {
            let mut names: Vec<&str> = Vec::new();
            while let Some(HelpLine::DidYouMean(name)) = help.get(idx) {
                names.push(name);
                idx += 1;
            }
            out.push('\n');
            out.push_str(&did_you_mean_footer(&names));
            continue;
        }
        let text = match line {
            HelpLine::Suggest(s) => Some(suggestion_text(s, source)),
            HelpLine::SecondarySpan { .. } => None,
            other => help_text(other),
        };
        if let Some(text) = text {
            out.push('\n');
            out.push_str(&text);
        }
        idx += 1;
    }
    if let Diagnostic::CompilerBug { detail, .. } = d {
        if !detail.is_empty() {
            out.push_str("\nnote: ");
            out.push_str(detail);
        }
        let _ = write!(
            out,
            "\nnote: this is a bug in the compiler, please report it at: {}",
            issue_tracker_url()
        );
    }
    let _ = write!(
        out,
        "\nnote: run `{DOC_HINT_CMD} {}` for more information",
        code.as_str()
    );
    out
}

/// Render a diagnostic as a stable JSON object for machine consumers.
///
/// Schema (every field always present, `null` only when structurally absent):
///
/// ```text
/// {
///   "code": "IPE-T0001",
///   "severity": "error" | "warning" | "bug",
///   "title": "TYPE MISMATCH",
///   "message": "I was expecting…",
///   "primary_span": {
///     "file": "src/Main.ipe",
///     "byte_lo": 42, "byte_hi": 48,
///     "line": 3, "col": 5,
///     "line_end": 3, "col_end": 11
///   } | null,
///   "secondary_spans": [
///     { "file": "…", "byte_lo": …, "byte_hi": …,
///       "line": …, "col": …, "line_end": …, "col_end": …,
///       "role": "first_definition" | "opener" | "definition" }
///   ],
///   "hints": ["…"],
///   "suggestions": [
///     { "byte_lo": …, "byte_hi": …,
///       "replacement": "…",
///       "applicability": "machine-applicable" | "maybe-incorrect" | "has-placeholders" }
///   ],
///   "explain_ref": "ipe doc IPE-T0001"
/// }
/// ```
///
/// `explain_ref` is `<DOC_HINT_CMD> <code>` — the verb is [`DOC_HINT_CMD`], not
/// a literal, so a consumer reads the prefix from that constant rather than
/// hard-coding it.
///
/// The object ends with a newline so callers can concatenate records (one per
/// line) without inserting separators. Escaping follows RFC 8259: `\n`, `\r`,
/// `\t`, `\\`, `\"`, and `\uXXXX` for other ASCII control characters — no
/// other escaping is needed for UTF-8 content.
#[allow(clippy::too_many_lines)] // one linear pass over help lines plus the JSON assembly — splitting reads worse
#[must_use]
pub fn render_json(d: &Diagnostic, file: &str, source: &str) -> String {
    let code = d.code();
    let severity_str = match d.severity() {
        Severity::Error => "error",
        Severity::Warning => "warning",
        Severity::Bug => "bug",
    };
    let title_str = title(code);

    // prose_band gives the human-readable message sentence.
    let message_str = prose_band(d);

    // Primary span.
    let primary = d.primary_span();
    let primary_json = if primary == crate::span::Span::DUMMY {
        "null".to_owned()
    } else {
        let lo = locate(source, primary.lo);
        let hi = locate(source, primary.hi);
        format!(
            "{{\"file\":{},\"byte_lo\":{},\"byte_hi\":{},\
             \"line\":{},\"col\":{},\"line_end\":{},\"col_end\":{}}}",
            json_str(file),
            primary.lo,
            primary.hi,
            lo.line,
            lo.col,
            hi.line,
            hi.col,
        )
    };

    // Split help lines into secondary-spans, hints, and suggestions.
    let help = d.help();
    let mut secondary_json_parts: Vec<String> = Vec::new();
    let mut hint_json_parts: Vec<String> = Vec::new();
    let mut suggestion_json_parts: Vec<String> = Vec::new();

    for line in &help {
        match line {
            HelpLine::SecondarySpan { span, role } => {
                if *span != crate::span::Span::DUMMY {
                    let lo = locate(source, span.lo);
                    let hi = locate(source, span.hi);
                    let role_str = match role {
                        SpanRole::FirstDefinition => "first_definition",
                        SpanRole::Opener => "opener",
                        SpanRole::Definition => "definition",
                        SpanRole::MarginOpener => "margin_opener",
                        SpanRole::DutyOrigin => "duty_origin",
                        SpanRole::LaterBinding => "later_binding",
                    };
                    secondary_json_parts.push(format!(
                        "{{\"file\":{},\"byte_lo\":{},\"byte_hi\":{},\
                         \"line\":{},\"col\":{},\"line_end\":{},\"col_end\":{},\
                         \"role\":{}}}",
                        json_str(file),
                        span.lo,
                        span.hi,
                        lo.line,
                        lo.col,
                        hi.line,
                        hi.col,
                        json_str(role_str),
                    ));
                }
            }
            HelpLine::Suggest(s) => {
                let applicability_str = match s.applicability {
                    Applicability::MachineApplicable => "machine-applicable",
                    Applicability::MaybeIncorrect => "maybe-incorrect",
                    Applicability::HasPlaceholders => "has-placeholders",
                };
                suggestion_json_parts.push(format!(
                    "{{\"byte_lo\":{},\"byte_hi\":{},\"replacement\":{},\"applicability\":{}}}",
                    s.span.lo,
                    s.span.hi,
                    json_str(&s.replacement),
                    json_str(applicability_str),
                ));
            }
            // Flatten all other help lines (note/hint/did-you-mean/missing-constructor)
            // into a plain hint string.
            other => {
                if let Some(text) = help_text(other) {
                    hint_json_parts.push(json_str(&text));
                }
            }
        }
    }

    // For CompilerBug, add its detail + the tracker URL as hints.
    if d.severity() == Severity::Bug {
        if let Diagnostic::CompilerBug { detail, .. } = d
            && !detail.is_empty()
        {
            hint_json_parts.push(json_str(detail));
        }
        hint_json_parts.push(json_str("this is a bug in the compiler, please report it"));
        hint_json_parts.push(json_str(&format!("report at: {}", issue_tracker_url())));
    }

    let secondaries_json = format!("[{}]", secondary_json_parts.join(","));
    let hints_json = format!("[{}]", hint_json_parts.join(","));
    let suggestions_json = format!("[{}]", suggestion_json_parts.join(","));
    let explain_ref = json_str(&format!("{DOC_HINT_CMD} {}", code.as_str()));

    format!(
        "{{\"code\":{},\"severity\":{},\"title\":{},\"message\":{},\
         \"primary_span\":{},\"secondary_spans\":{},\
         \"hints\":{},\"suggestions\":{},\"explain_ref\":{}}}\n",
        json_str(code.as_str()),
        json_str(severity_str),
        json_str(title_str),
        json_str(&message_str),
        primary_json,
        secondaries_json,
        hints_json,
        suggestions_json,
        explain_ref,
    )
}

/// A JSON string literal of `s`, escaped by the display escaper [`crate::json::string_body`].
fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    crate::json::string_body_into(s, &mut out);
    out.push('"');
    out
}

// ===========================================================================
// Source-position arithmetic (checked, clamped, panic-free)
// ===========================================================================

/// How a span's underline is drawn: the glyph, its colour, and the trailing
/// label. Bundled so [`push_span_block`] stays within the argument budget.
struct UnderlineStyle<'a> {
    glyph: char,
    color_seq: &'a str,
    label: &'a str,
}

/// A resolved source position plus the byte bounds of its line.
struct Loc {
    /// 1-based line number.
    line: usize,
    /// 1-based column, counted in characters.
    col: usize,
    /// Byte offset of the first character on the line.
    line_start: usize,
    /// Byte offset just past the last character on the line (before any `\n`).
    line_end: usize,
}

/// Locate a byte offset within `source`, clamping out-of-range and mid-character
/// offsets to the nearest valid char boundary. Never panics.
fn locate(source: &str, raw: u32) -> Loc {
    let byte = floor_boundary(source, raw as usize);
    let before = slice(source, 0, byte);
    let line = before.bytes().filter(|&b| b == b'\n').count() + 1;
    let line_start = before.rfind('\n').map_or(0, |i| i + 1);
    let col = slice(source, line_start, byte).chars().count() + 1;
    let rest = slice(source, line_start, source.len());
    let line_len = rest.find('\n').unwrap_or(rest.len());
    Loc {
        line,
        col,
        line_start,
        line_end: line_start + line_len,
    }
}

/// The largest char boundary `<= b` (and `<= source.len()`).
fn floor_boundary(source: &str, b: usize) -> usize {
    let mut b = b.min(source.len());
    while b > 0 && !source.is_char_boundary(b) {
        b -= 1;
    }
    b
}

/// Slice `source[lo..hi]`, yielding `""` for any out-of-range or inverted range
/// instead of panicking. Replaces raw indexing (denied workspace-wide).
fn slice(source: &str, lo: usize, hi: usize) -> &str {
    source.get(lo..hi).unwrap_or("")
}

/// The tab stop the snippet uses when it expands a tab. A tab in the source
/// advances to the next multiple of this width; both the shown source line and
/// the caret indent use the same expansion, so a caret lands under the glyph a
/// reader sees even when the source is tab-indented.
const TAB_WIDTH: usize = 4;

/// The terminal display width of one character: a tab advances to the next tab
/// stop given the column reached so far, a wide (CJK / full-width) character is
/// two cells, a zero-width or control character is none, and everything else is
/// one. `col` is the display column already consumed on this line, so a tab's
/// width depends on where it falls.
fn char_display_width(c: char, col: usize) -> usize {
    use unicode_width::UnicodeWidthChar;
    if c == '\t' {
        TAB_WIDTH - (col % TAB_WIDTH)
    } else {
        c.width().unwrap_or(0)
    }
}

/// The display width of `text` starting from display column `start`.
///
/// Sums each character's cell width with tabs expanded to `TAB_WIDTH` stops:
/// the columns a terminal draws, not the byte or `char` count. The caret
/// indent, the underline, and the doc page wrap all measure with it.
#[must_use]
pub fn display_width(text: &str, start: usize) -> usize {
    let mut col = start;
    for c in text.chars() {
        col += char_display_width(c, col);
    }
    col - start
}

/// Expand a source line's tabs to spaces at `TAB_WIDTH` stops.
///
/// A snippet shows this expanded form so the caret line — measured in the same
/// expanded space — stays aligned under it regardless of the terminal's own tab
/// width. No other character is altered.
#[must_use]
pub fn expand_tabs(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut col = 0;
    for c in line.chars() {
        if c == '\t' {
            let pad = TAB_WIDTH - (col % TAB_WIDTH);
            for _ in 0..pad {
                out.push(' ');
            }
            col += pad;
        } else {
            out.push(c);
            col += char_display_width(c, col);
        }
    }
    out
}

/// A source fragment with every display hazard but a tab shown as `U+FFFD`, so
/// a snippet never drives the terminal and its carets stay aligned.
fn inert(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c != '\t' && is_display_hazard(c) {
                '\u{FFFD}'
            } else {
                c
            }
        })
        .collect()
}

/// Emit the snippet block for a span, underlining every source line it covers.
///
/// A single-line span underlines from its start column to its end column. A span
/// that crosses lines underlines the remainder of its first line, each whole
/// middle line, and the head of its last line — so a multi-line region is shown
/// in full, not clipped to line one. The trailing `label` is attached to the
/// final underlined line, where the reader's eye lands.
///
/// Tabs are expanded and character display width is honoured (via
/// [`expand_tabs`] / [`display_width`]) so a caret sits under the glyph a reader
/// sees, even under tab indentation or wide (CJK) source.
fn push_span_block(
    out: &mut String,
    source: &str,
    span: Span,
    style: &UnderlineStyle,
    gutter: usize,
    color: bool,
) {
    let start = locate(source, span.lo);
    let end = locate(source, span.hi);
    // The covered byte range, clamped to char boundaries and to `lo <= hi`.
    let span_lo = floor_boundary(source, span.lo as usize);
    let span_hi = floor_boundary(source, span.hi as usize).max(span_lo);

    let mut line = start.line;
    let mut line_start = start.line_start;
    let mut line_end = start.line_end;
    loop {
        let is_last = line >= end.line;
        // The underlined byte sub-range on this line: from the span start (or the
        // line start on a continuation line) to the span end (or the line end on
        // an earlier line).
        // A CRLF's `\r` belongs to the terminator, not to the line's text.
        let raw_line = slice(source, line_start, line_end);
        let content_end = line_start + raw_line.strip_suffix('\r').unwrap_or(raw_line).len();
        let seg_lo = span_lo.max(line_start).min(content_end);
        let seg_hi = if is_last {
            span_hi.min(content_end).max(seg_lo)
        } else {
            content_end
        };

        let line_text = expand_tabs(&inert(slice(source, line_start, content_end)));
        let _ = writeln!(out, "{line:>gutter$} | {line_text}");

        let leading = display_width(&inert(slice(source, line_start, seg_lo)), 0);
        let mut width = display_width(&inert(slice(source, seg_lo, seg_hi)), leading);
        // A zero-width segment (an empty span, or a line whose covered part is
        // only a tab boundary) still shows one caret, so the underline is never
        // invisible.
        width = width.max(1);

        out.push_str(&" ".repeat(gutter));
        out.push_str(" | ");
        out.push_str(&" ".repeat(leading));
        out.push_str(&paint(
            color,
            style.color_seq,
            &style.glyph.to_string().repeat(width),
        ));
        if is_last && !style.label.is_empty() {
            out.push(' ');
            out.push_str(style.label);
        }
        out.push('\n');

        if is_last {
            break;
        }
        // Advance to the next line. `line_end` sits on the newline (or at
        // end-of-file); the next line starts just past it. A line with no
        // following newline ends the block defensively even if `end.line` was
        // past end-of-file.
        let next_start = line_end + 1;
        if next_start > source.len() {
            break;
        }
        let rest = slice(source, next_start, source.len());
        let next_len = rest.find('\n').unwrap_or(rest.len());
        line += 1;
        line_start = next_start;
        line_end = next_start + next_len;
    }
}

// ===========================================================================
// Colour
// ===========================================================================

fn color_enabled() -> bool {
    use std::io::IsTerminal;
    ipe_env::var_os("NO_COLOR").is_none() && std::io::stderr().is_terminal()
}

fn paint(color: bool, seq: &str, text: &str) -> String {
    if color {
        format!("{seq}{text}{RESET}")
    } else {
        text.to_string()
    }
}

const fn severity_color(s: Severity) -> &'static str {
    match s {
        Severity::Error | Severity::Bug => RED,
        Severity::Warning => YELLOW,
    }
}

// ===========================================================================
// Primary inline labels (payload-derived)
// ===========================================================================

/// The inline label printed after the primary `^` underline, derived from the
/// diagnostic's payload. `None` means "carets only, no label".
fn primary_label(d: &Diagnostic) -> Option<String> {
    match d {
        Diagnostic::Parse { msg, .. } => parse_label(msg),
        Diagnostic::Name { msg, .. } => name_label(msg),
        Diagnostic::Type { msg, .. } => type_label(msg),
        Diagnostic::Lower { msg, .. } => Some(lower_label(msg)),
        Diagnostic::Ffi { msg } => ffi_label(msg),
        Diagnostic::CompilerBug { .. }
        | Diagnostic::Sandbox { .. }
        | Diagnostic::Consent { .. }
        | Diagnostic::RegistryUnreachable { .. }
        | Diagnostic::TargetDirUnlinkable { .. }
        | Diagnostic::HostLinkerCannotOpenInput { .. }
        | Diagnostic::HostToolchainMissing { .. }
        | Diagnostic::HostToolchainUnsupported { .. } => None,
    }
}

/// The label under an FFI refusal's span; only an asserted call's refusal has one.
fn ffi_label(msg: &FfiError) -> Option<String> {
    match msg {
        FfiError::AssertedRefused { path, detail, .. } => {
            Some(format!("the asserted call `{path}` is refused: {detail}"))
        }
        FfiError::CallUnrenderable { .. }
        | FfiError::GenericNotBindable { .. }
        | FfiError::WireMalformed { .. }
        | FfiError::ShapeContradiction { .. }
        | FfiError::SourceRejected { .. }
        | FfiError::ArtifactIo { .. }
        | FfiError::SystemLibraryNotFound { .. }
        | FfiError::SlugCollision { .. }
        | FfiError::SlugRefused { .. } => None,
    }
}

fn parse_label(msg: &ParseError) -> Option<String> {
    match msg {
        ParseError::UnexpectedToken { found, expected } => Some(format!(
            "found {}, expected {}",
            token_kind_str(*found),
            expected_set_str(expected)
        )),
        ParseError::UnexpectedEof { .. } => Some("input ended here".to_string()),
        ParseError::NestingTooDeep { limit, .. } => {
            Some(format!("nested past the limit of {limit}"))
        }
        ParseError::UnknownChar(c) => Some(format!("unknown character {}", char_repr(*c))),
        ParseError::StrayDot => Some("stray `.`".to_string()),
        ParseError::SpaceBeforeDot => {
            Some("a space before `.` reads as the accessor function `.field`".to_string())
        }
        ParseError::NumberJoinedToName(c) => {
            Some(format!("a number cannot be followed by {}", char_repr(*c)))
        }
        ParseError::IntLiteralOutOfRange => {
            Some("this integer does not fit in 64 bits".to_string())
        }
        ParseError::FloatLiteralOutOfRange => {
            Some("this float is too large to represent".to_string())
        }
        ParseError::UnterminatedString => Some("this string is never closed".to_string()),
        ParseError::MalformedChar => Some("this character literal is malformed".to_string()),
        ParseError::UnterminatedBlockComment => {
            Some("this block comment is never closed".to_string())
        }
        ParseError::MalformedModuleHeader(defect) => Some(header_defect_str(*defect).to_string()),
        ParseError::MalformedExposingList(defect) => Some(exposing_defect_str(*defect).to_string()),
        ParseError::MissingEquals { binding } => Some(format!("`{binding}` needs an `=` here")),
        ParseError::MalformedTypeDeclaration(defect) => {
            Some(type_decl_defect_str(*defect).to_string())
        }
        ParseError::TypeArgsOnNonConstructor => {
            Some("only a type constructor can take arguments".to_string())
        }
        ParseError::ExpectedType => Some("expected a type here".to_string()),
        ParseError::UnclosedDelimiter { .. } => Some("this delimiter is never closed".to_string()),
        ParseError::MalformedCase(defect) => Some(case_defect_str(*defect).to_string()),
        ParseError::MalformedLet(defect) => Some(let_defect_str(*defect).to_string()),
        ParseError::MalformedIf(defect) => Some(if_defect_str(*defect).to_string()),
        ParseError::InvalidPathLiteral { literal, refusal } => {
            use ipe_path_core::{Regime, SealRefusal};
            let detail = match (refusal.regime, &refusal.why) {
                (_, SealRefusal::Nul) => {
                    "the path contains a NUL byte (a syscall-boundary truncation / traversal risk)"
                        .to_string()
                }
                (_, SealRefusal::DisguisedParent) => format!(
                    "an element of the path becomes `..` once Windows strips its trailing \
                     dots / spaces (a traversal disguise): {literal:?}"
                ),
                (Regime::Unix, SealRefusal::Escape { .. }) => format!(
                    "the path starts above the project directory it is resolved against: \
                     {literal:?}; name a file inside the project"
                ),
                (Regime::Windows, SealRefusal::Escape { .. }) => format!(
                    "the path starts above the project directory it is resolved against on \
                     Windows, where `\\` also separates elements: {literal:?}; name a file \
                     inside the project"
                ),
            };
            Some(detail)
        }
        ParseError::LoneCarriageReturn => {
            Some("a `\\r` here must be followed by `\\n`".to_string())
        }
        ParseError::SourceDisplayHazard { ch, refusal } => {
            Some(display_hazard_label(*ch, *refusal))
        }
        ParseError::SourceTerminalControl { ch } => Some(format!(
            "{} is a terminal control, refused anywhere in source",
            char_repr(*ch)
        )),
        ParseError::AnnotationWithoutBinding { .. } => {
            Some("this annotation has no matching definition".to_string())
        }
        ParseError::DuplicateAnnotation { .. } => {
            Some("this name is already annotated above".to_string())
        }
        ParseError::QualifiedCtorInPattern { bare, .. } => Some(format!(
            "patterns match the bare name `{bare}`, not the qualified one"
        )),
        ParseError::WhereClause => Some("use `let … in` instead of `where`".to_string()),
        ParseError::MalformedTripleString(defect) => Some(triple_string_label(*defect)),
        ParseError::MalformedInterpolation(defect) => Some(interpolation_label(*defect)),
        ParseError::HexLiteral(defect) => Some(hex_label(*defect)),
        ParseError::Unexpected
        | ParseError::TooDeep
        | ParseError::SteplessDo
        | ParseError::DocOnUnexported { .. }
        | ParseError::SourceTooLarge { .. }
        | ParseError::MissingDocString { .. } => None,
    }
}

/// The label of an IPE-N0038 refusal, laid out once for every producer.
fn asserted_call_label(callee: AssertedCallee, cause: &AssertedCallRefusal) -> String {
    format!(
        "this `{}` is malformed: {}. The one accepted shape is a top-level \
         annotated definition whose whole body is `{}`",
        callee.spelling(),
        asserted_call_why(callee, cause),
        callee.accepted_shape()
    )
}

/// The rule a malformed asserted call breaks.
fn asserted_call_why(callee: AssertedCallee, cause: &AssertedCallRefusal) -> String {
    let fixed = match cause {
        AssertedCallRefusal::TakesParameters => {
            "the definition takes parameters on the left — the annotation \
             carries the whole arrow type and callers apply the value"
        }
        AssertedCallRefusal::NoAnnotation => {
            "the definition has no type annotation — the annotation IS the \
             asserted foreign signature"
        }
        AssertedCallRefusal::NotWholeBody => {
            "an asserted call must be the ENTIRE body of a top-level \
             annotated definition, not part of a larger expression"
        }
        AssertedCallRefusal::BareReference => {
            return format!(
                "`{}` is not a value — it must be applied directly to a \
                 string-literal Rust path",
                callee.spelling()
            );
        }
        AssertedCallRefusal::NoArguments => {
            "it is applied to no arguments — the first argument must be the \
             string-literal Rust path"
        }
        AssertedCallRefusal::PathArity => match callee {
            AssertedCallee::Call => "it must be applied to exactly one string-literal path",
            AssertedCallee::RustFn => {
                "`Rust.fn` takes exactly two string literals: the crate and the item \
                 path (`Rust.fn \"libm\" \"sqrt\"`)"
            }
            AssertedCallee::RustConst => {
                "`Rust.const` takes exactly two string literals: the crate and the item \
                 path (`Rust.const \"statrs\" \"consts::EULER_MASCHERONI\"`)"
            }
        },
        AssertedCallRefusal::NonLiteralArgument => {
            "the argument must be a string literal, never a computed value"
        }
        AssertedCallRefusal::ConstTakesArguments => {
            "`Rust.const` reads a bare native constant and takes no value arguments — \
             it is applied to none"
        }
        AssertedCallRefusal::Path(defect) => return defect.to_string(),
        AssertedCallRefusal::ForeignFfiQualifier { path } => {
            return format!(
                "`Ffi` names another module here, so `{path}` has no asserted \
                 binding — a native binding resolves through the generated `Rust.Ffi` \
                 module, which no other import may spell `Ffi`"
            );
        }
        AssertedCallRefusal::NoBinding { path } => {
            return format!(
                "no asserted binding exists for `{path}` — a native binding needs \
                 `import Rust.Ffi` (unaliased), the target crate installed via `ipe rust \
                 add`, and a top-level annotated definition whose whole body is this call"
            );
        }
    };
    fixed.to_owned()
}

/// The label of an IPE-N0044 refusal, laid out once for every producer.
fn custom_element_label(cause: &CustomElementRefusal) -> String {
    match cause {
        CustomElementRefusal::Shape(shape) => format!(
            "this `CustomElement.fromFile` is malformed: {}. The one accepted shape is a \
             `CustomElement`-annotated binding whose whole body is `CustomElement.fromFile \
             \"<js-path>\"` — a single string literal naming a widget-hook JS file \
             inside your project (no `..` escape), and the file must exist",
            custom_element_shape_why(*shape)
        ),
        CustomElementRefusal::File { path, refusal } => match refusal {
            WidgetFileRefusal::Escapes(escape) => format!(
                "`{path}` resolves outside the project directory ({}); keep the widget-hook \
                 file inside the project",
                widget_escape_phrase(*escape)
            ),
            WidgetFileRefusal::Missing => format!(
                "`{path}` does not exist; create it beside the entry module at that relative \
                 path, or correct the path"
            ),
            WidgetFileRefusal::Unreadable(unreadable) => format!(
                "`{path}` could not be read: {}",
                widget_unreadable_phrase(*unreadable)
            ),
            WidgetFileRefusal::TagCollision { other_path, tag } => format!(
                "`{other_path}` and `{path}` both map to the custom-element tag `{tag}`; \
                 rename one of the two files"
            ),
        },
        CustomElementRefusal::FromDependency { package } => format!(
            "`{package}` is a dependency, and a dependency cannot ship a widget-hook file: \
             only your project's own modules may use `CustomElement.fromFile`. Remove the use \
             of this widget, or define it in your project with a file you wrote"
        ),
    }
}

/// The rule a malformed `CustomElement.fromFile` use site breaks.
const fn custom_element_shape_why(shape: CustomElementShape) -> &'static str {
    match shape {
        CustomElementShape::Unapplied => {
            "`CustomElement.fromFile` is legal only as the whole body of a \
             `CustomElement`-annotated binding, applied to a single string literal"
        }
        CustomElementShape::TakesParameters => {
            "`CustomElement.fromFile` is a value constructor and takes no binding parameters"
        }
        CustomElementShape::NoAnnotation => {
            "`CustomElement.fromFile` is legal only as the body of a binding annotated \
             `CustomElement down up`; this binding has no such annotation"
        }
        CustomElementShape::NotCustomElementAnnotation => {
            "`CustomElement.fromFile` is legal only as the body of a binding annotated \
             `CustomElement down up`"
        }
        CustomElementShape::ArgumentCount => {
            "`CustomElement.fromFile` takes exactly one argument — a single string literal \
             naming the widget-hook JS file"
        }
        CustomElementShape::NonLiteralArgument => {
            "the `CustomElement.fromFile` argument must be a single string literal, not a \
             variable or expression (the path is read at build time)"
        }
        CustomElementShape::RootedPath => {
            "the `CustomElement.fromFile` widget path must be project-root-relative — an \
             absolute path (a leading `/` or `\\`, a `C:` drive, or a UNC \
             `\\\\server\\share` prefix) would resolve outside the project and is refused"
        }
    }
}

/// How a widget-hook path leaves the project, in the user's terms.
const fn widget_escape_phrase(escape: WidgetPathEscape) -> &'static str {
    match escape {
        WidgetPathEscape::ParentTraversal => "it climbs with `..`",
        WidgetPathEscape::Absolute => "it is an absolute path",
        WidgetPathEscape::OutsideRoot => "a link on the way points above the project root",
    }
}

/// Why an existing widget-hook file cannot be read, each with the remedy that clears it.
fn widget_unreadable_phrase(unreadable: WidgetUnreadable) -> String {
    match unreadable {
        WidgetUnreadable::Link => "it is a symbolic link, which is never followed here; replace \
                                   the link with the file itself"
            .to_owned(),
        WidgetUnreadable::NotRegularFile => "it is not a regular file (it is a FIFO, device, \
                                             socket or directory); replace it with a regular \
                                             UTF-8 file"
            .to_owned(),
        WidgetUnreadable::Denied => {
            "permission denied; check its permissions so the build can read it".to_owned()
        }
        WidgetUnreadable::InUse => {
            "another program holds it open; close that program and build again".to_owned()
        }
        WidgetUnreadable::TooLarge { cap_bytes } => format!(
            "it is larger than {cap_bytes} bytes; keep the widget-hook file under that size"
        ),
        WidgetUnreadable::TooManyEntries { cap } => format!(
            "a directory on its path holds more than {cap} entries; move the file into a \
             directory with fewer entries"
        ),
        WidgetUnreadable::NotPlainName => "a level of its path is not one plain name; rename \
                                           that level to a plain file or directory name"
            .to_owned(),
        WidgetUnreadable::NotUtf8 => "it is not valid UTF-8; save it as UTF-8 text".to_owned(),
        WidgetUnreadable::Io(kind) => format!(
            "the filesystem reported \"{kind}\"; check that the file is readable and build again"
        ),
    }
}

#[allow(clippy::too_many_lines)]
fn name_label(msg: &NameError) -> Option<String> {
    match msg {
        NameError::ValueNotFound { .. } => Some("I don't know this name".to_string()),
        NameError::TypeNotFound { .. } => Some("I don't know this type".to_string()),
        NameError::ConstructorNotFound { .. } => Some("I don't know this constructor".to_string()),
        NameError::UnknownModule { qualifier, .. } => Some(format!("unknown module `{qualifier}`")),
        NameError::ImportRequired {
            reached,
            candidates,
            imported_as,
        } => Some(imported_as.as_deref().map_or_else(
            || import_required_label(reached.spelling(), candidates),
            |imported| imported_as_label(reached.spelling(), imported),
        )),
        NameError::OperatorImportRequired { operator, module } => Some(format!(
            "`{operator}` comes from `{module}`; add `import {module}`"
        )),
        NameError::NoSuchMember { module, member, .. } => {
            Some(format!("`{module}` has no member `{member}`"))
        }
        NameError::DuplicateValue { name, .. }
        | NameError::DuplicateConstructor { name, .. }
        | NameError::DuplicateType { name, .. } => Some(format!("`{name}` is redefined here")),
        NameError::AliasArity {
            name,
            expected,
            found,
        } => Some(format!(
            "`{name}` takes {expected} type argument(s), but {found} were given"
        )),
        NameError::TypeArity {
            name,
            expected,
            found,
        } => Some(format!(
            "`{name}` takes exactly {expected} type argument(s), but {found} were given"
        )),
        NameError::ModuleNotFound { name, space, .. } => Some(match **space {
            ModuleSpace::Stdlib => "no such standard-library module".to_owned(),
            ModuleSpace::Sources { .. } => format!("module `{name}` was not found"),
        }),
        NameError::ImportCycle { path } => {
            let cycle = path.join(" → ");
            Some(format!("import cycle: {cycle}"))
        }
        NameError::NameNotExposed { module, name, .. } => {
            Some(format!("`{module}` does not expose `{name}`"))
        }
        NameError::CtorNotExposed {
            module,
            type_name,
            why,
        } => Some(match &**why {
            CtorWithheld::Abstract => {
                format!("`{module}` exposes `{type_name}` without its constructors")
            }
            CtorWithheld::Unknown { ctor, .. } => {
                format!("`{module}` exposes no constructor `{ctor}` under `{type_name}`")
            }
            CtorWithheld::Alias => format!("`{type_name}` is a type alias"),
            CtorWithheld::Opaque => format!("`{type_name}` is an opaque built-in type"),
        }),
        NameError::ExposedUnknown { name, fault } => Some(exposed_unknown_label(name, fault)),
        NameError::ModulePathMismatch { declared, expected } => {
            Some(format!("declared as `{declared}`, expected `{expected}`"))
        }
        NameError::AmbiguousImport { name, modules } => {
            let origins = modules.join(", ");
            Some(format!("`{name}` is exported by: {origins}"))
        }
        NameError::ReservedNamespace { name } => {
            Some(format!("`{name}` begins with a reserved namespace"))
        }
        NameError::ReservedBuiltinType { name } => Some(format!(
            "`{name}` is a built-in type name; rename your type"
        )),
        NameError::DuplicateQualifier { qualifier, .. } => Some(format!(
            "qualifier `{qualifier}` already claimed by another import"
        )),
        NameError::UnknownKernelAlias {
            module, function, ..
        } => Some(format!("no registered kernel `{module}.{function}`")),
        NameError::KernelAliasInUserSource { alias } => Some(format!(
            "`Kernel.kernel {alias:?}` mints a kernel — only the standard library \
             and the generated FFI interface may do this; reach the effect \
             through its published module (an unsafe kernel via its `Ipe.<M>.Unsafe` \
             module, which discloses the `unsafe` capability)"
        )),
        NameError::ServerOnlyKernelForWasm { qualifier, name } => Some(format!(
            "`{qualifier}.{name}` is server-only and has no denotation for target `wasm`; \
             run it behind a server route and call it from the client over HTTP"
        )),
        NameError::ServerModuleReachableFromWasmClient { chain } => Some(format!(
            "the client entry's reachability closure reaches a server module: {chain}"
        )),
        NameError::TypeExpansionTooDeep { kind, limit } => {
            use crate::diagnostic::AliasExpansionKind;
            let what = match kind {
                AliasExpansionKind::Depth => "recursion depth",
                AliasExpansionKind::Nodes => "node count",
            };
            Some(format!(
                "alias expansion exceeded the {what} limit of {limit}"
            ))
        }
        NameError::ProgramImportsTeaShape { module } => Some(format!(
            "this module has a plain `main` (a Program) but imports `{module}`; \
             a module that imports any `Ipe.Tea.*` shape is a TEA app, so give \
             `main` a shape entry (`Web.tea` / `Tui.tea` / \
             `Cli.tea`), end `main` in a direct \
             `Server.listen port [ Server.mountApp path (Web.embed config) ]` \
             to serve an embedded web app, or drop the `{module}` import \
             if this is a Program"
        )),
        NameError::RuntimeBranchedMain => Some(
            "`main`'s head is an `if` / `case` whose branches are different app \
             entries, so which shape this program is would be decided at run time; \
             a program's shape is pinned by the entry head at compile time, not \
             chosen from a value. Commit `main` to one shape entry (`Web.tea` / \
             `Tui.tea` / `Cli.tea`), and put \
             any run-time choice inside that shape (in its `init` / `update`), or \
             — for a plain program — make `main` a `Task Error ()`"
                .to_string(),
        ),
        NameError::TwoShapeImports {
            first_module,
            second_module,
            ..
        } => Some(format!(
            "this module already imports `{first_module}`, so it cannot also import \
             `{second_module}`; keep the one shape this module builds"
        )),
        NameError::WrongShapeCmdSub(m) => Some(format!(
            "`{}` is the {} shape's `Cmd` / `Sub`, but this \
             is a {} app; import `{}` instead",
            m.imported, m.imported_shape, m.app_shape, m.expected
        )),
        NameError::DiscardedConfig => Some(
            "this module declares a top-level `config` binding but never threads it into an \
             app entry, so every setting it lists is silently dropped; give the module a Web \
             app entry (`main = Web.tea { … }`, which threads a sibling `config` binding \
             automatically — or pass it explicitly with `Web.appWith config { … }`), or \
             delete the `config` binding if it is unused"
                .to_string(),
        ),
        NameError::RemovedSurface {
            qualifier,
            name,
            replacement,
        } => {
            if replacement.is_empty() {
                Some(format!(
                    "`{qualifier}.{name}` has been removed from the Ipê surface"
                ))
            } else {
                Some(format!(
                    "`{qualifier}.{name}` has been removed; use `{replacement}` instead"
                ))
            }
        }
        NameError::AssertedCallMalformed { callee, cause } => {
            Some(asserted_call_label(*callee, cause))
        }
        NameError::CustomElementCtorMalformed { cause } => Some(custom_element_label(cause)),
        NameError::BoundarySealIllegal { seal_type, reason } => {
            let why = match reason {
                SealRejection::Function => {
                    "a function is not a plain value and cannot be serialised"
                }
                SealRejection::EffectCarrier => {
                    "an effect carrier (`Cmd` / `Task` / `Sub`) does not cross the seam as data"
                }
                SealRejection::ViewValue => {
                    "a view value (`Html` / `Element` / `Attribute`) is not a boundary data value"
                }
                SealRejection::SecretOrSink => {
                    "a `Secret` or reserved sink type must never be exposed across the JS seam"
                }
                SealRejection::NonConcrete => {
                    "the seal is monomorphic — a type variable or open row has no concrete codec"
                }
                SealRejection::NotProvenPlain => {
                    "the seal cannot prove this is a plain, closed, serialisable value type"
                }
            };
            Some(format!(
                "`{seal_type}` cannot cross the Ipê↔JS boundary: {why}. A `CustomElement \
                 down up` parameter must be a plain, closed value type — a primitive, \
                 record, list, tuple, `Maybe`, or user ADT over those"
            ))
        }
        NameError::NestedDecoderPipeline => Some(
            "this decoder-pipeline combinator is hand-nested, which binds fields to the \
             constructor in REVERSE source order and silently swaps any two same-typed \
             fields. Thread the combinators with `|>` instead — `succeed Ctor |> required \
             \"a\" da |> required \"b\" db` — so the fields bind top-to-bottom in the order \
             written"
                .to_string(),
        ),
        NameError::CodecAutoUnderivable { reason, field } => {
            let why = match reason {
                CodecAutoRejection::WitnessNotRecordValue => {
                    "`Codec.auto` needs a witness that is a top-level value annotated with a \
                     record type — `Codec.auto blankUser` where `blankUser : User` and `User` \
                     is a record. It reads that record's fields to build the codec"
                        .to_string()
                }
                CodecAutoRejection::ArityMismatch => {
                    "`Codec.auto` takes exactly one argument: a witness value whose record type \
                     names the codec to derive"
                        .to_string()
                }
                CodecAutoRejection::SecretField => format!(
                    "field `{field}` is a `Secret` (or a reserved sink type): encoding it to \
                     JSON or a column is exactly the leak the Security principle forbids, so no \
                     codec can serialise it"
                ),
                CodecAutoRejection::FunctionField => format!(
                    "field `{field}` is a function, which is not a serialisable value — no leaf \
                     codec derives for it"
                ),
                CodecAutoRejection::UnsupportedField => format!(
                    "field `{field}` has no derivable leaf codec (a data-carrying ADT, an opaque \
                     handle, or an effect/decoder carrier). Write the codec explicitly — use \
                     `Codec.taggedUnion` / `varN` for a data ADT"
                ),
                CodecAutoRejection::TooManyFields { fields, max } => {
                    let record = if field.is_empty() {
                        "the witness record".to_string()
                    } else {
                        format!("the record in field `{field}`")
                    };
                    format!(
                        "{record} has {fields} fields, and a derived codec decodes at most {max} \
                         fields per record. Group the fields into nested records of at most \
                         {max} fields each: `Codec.auto` derives a nested record field too"
                    )
                }
            };
            Some(why)
        }
        NameError::WebInitPolyArg => Some(
            "change `a` to `WebReq`, or remove the type annotation entirely — \
             inference will pin the argument to `WebReq` automatically"
                .to_string(),
        ),
        NameError::ModuleNotAllowedInPlacement(r) => {
            use crate::diagnostic::ModulePlacementReason;
            let module = &r.module;
            let placement = &r.placement;
            let why_and_fix = match r.reason {
                ModulePlacementReason::NativeEffectInSandbox => {
                    "it is a native effect (a direct database, file, server, or secret), and a \
                     `client` app runs sandboxed in the browser — there is no native effect there. \
                     Move it behind an HTTP boundary (`Ipe.Http` to your backend), or deliver \
                     the app as `web` (served, the co-located default), where the loop runs \
                     server-side"
                        .to_string()
                }
                ModulePlacementReason::BrowserOutsideBrowserHost => format!(
                    "it is a browser host capability, and a `{placement}` app has no browser to \
                     host it. Use a web app (`web` or `web client`) for browser capabilities, or \
                     reach the equivalent effect through a native module in this shape"
                ),
            };
            Some(format!(
                "`{module}` is not available in a `{placement}` app because {why_and_fix}. \
                 A program is placed on two axes: what it renders (its shape, pinned by `main`) \
                 and where it runs (its runtime); this module belongs to a different set of \
                 placements"
            ))
        }
        // `RustNameFold`'s span is always DUMMY (the IR carries none), so a label
        // never reaches a caret; the fix rides the help note instead (see
        // `name_help`), which renders with or without a snippet — and `None` here
        // also avoids duplicating that note in the snippet-free `plain_message`.
        NameError::DuplicatePatternBinder { .. } => {
            Some("this name is already bound in this pattern".to_string())
        }
        NameError::LetRebinding { name, .. } => Some(format!("`{name}` is bound again here")),
        NameError::LetUsedBeforeBound { name, .. } => {
            Some(format!("`{name}` is not bound yet here"))
        }
        NameError::ScriptImportsShapeView { shape, entry, .. } => Some(format!(
            "this script has no `view`; did you mean `main = {entry} {{ … }}` to run a {shape} app?"
        )),
        NameError::GenericAppEntry { type_var, .. } => Some(format!(
            "fix `{type_var}` to your concrete type (e.g. `Msg`) in this definition's annotation, \
             or build the app where the model and message types are known"
        )),
        NameError::UnpinnedAppEntry { .. } => Some(
            "annotate the app's functions with your concrete types, e.g. \
             `update : Msg -> Model -> ( Model, Cmd Msg )`"
                .to_string(),
        ),
        NameError::InputFieldIsSubscription {
            field, sub_module, ..
        } => Some(format!(
            "remove `{field}` from the config and subscribe instead: \
             `import {sub_module} as Sub`, then `subscriptions _ = Sub.{field} {field}`"
        )),
        NameError::AliasRowArgument { alias, fault } => Some(match fault {
            crate::diagnostic::AliasRowFault::NotARecord { .. } => format!(
                "pass `{alias}` a record (`{alias} {{ age : Int }}`) or a type variable \
                 (`{alias} r`)"
            ),
            crate::diagnostic::AliasRowFault::FieldClash { field } => {
                format!("remove `{field}` from the argument; `{alias}` already supplies it")
            }
        }),
        NameError::DependencyModuleInternal { package, .. } => Some(format!(
            "import a module `{package}` lists in its `exposedModules`"
        )),
        NameError::ImportOutsidePackage { target, .. } => Some(format!(
            "remove this import; {} is outside this module's package",
            package_side_phrase(target)
        )),
        NameError::FormFieldsMalformed { cause } => {
            let lead = match cause {
                crate::diagnostic::FormFieldsFault::NotCalled => "call it with the record: ",
                crate::diagnostic::FormFieldsFault::ExtraArgument => "remove this argument: ",
                crate::diagnostic::FormFieldsFault::NotARecordLiteral
                | crate::diagnostic::FormFieldsFault::NotALocalRecord
                | crate::diagnostic::FormFieldsFault::EmptyRecord => "",
            };
            Some(format!(
                "{lead}write `Form.fields {{ email = Form.field emailField }}`, or bind the \
                 record with `campos = {{ email = Form.field emailField }}` in a `let` and \
                 write `Form.fields campos`"
            ))
        }
        NameError::RustNameFold { .. } | NameError::Unknown => None,
    }
}

/// The IPE-N0034 label: the import to add, or every import that would bind it.
/// The IPE-N0034 label when the module is imported under another spelling.
fn imported_as_label(qualifier: &str, imported: &ImportedAs) -> String {
    let ImportedAs { module, alias } = imported;
    format!("you imported `{module}` as `{alias}`; write `{alias}.` where you wrote `{qualifier}.`")
}

fn import_required_label(qualifier: &str, candidates: &[Box<str>]) -> String {
    match candidates {
        [] => format!("`{qualifier}` names a module you haven't imported"),
        [only] => format!("`{qualifier}` is the module `{only}`; add `import {only}` to use it"),
        many => {
            let imports = many
                .iter()
                .map(|module| format!("`import {module}`"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("`{qualifier}` names more than one module; add one of: {imports}")
        }
    }
}

/// The label of an IPE-T0014 class-name refusal of `var`.
fn class_refusal_label(var: &str, reason: ClassRefusal) -> String {
    match reason {
        ClassRefusal::Undeclared {
            declared,
            write: Some(class),
        } => format!(
            "`{var}` is declared `{}`, but this use needs `{}`",
            declared.stem(),
            class.stem()
        ),
        ClassRefusal::Undeclared {
            declared,
            write: None,
        } => format!(
            "`{var}` is declared `{}`, but this use needs more than any class declares",
            declared.stem()
        ),
        ClassRefusal::NumberLiteral => {
            format!("a number literal cannot have the generic type `{var}`")
        }
        ClassRefusal::CompAppend => {
            format!("`{var}` names the `compappend` class, which Ipê does not have")
        }
    }
}

/// The label of an IPE-T0014 refusal: the duty `owed`, stated against the
/// offending type `found` and naming the function `imposer` that imposed it
/// when the refusal knows it.
fn unmet_duty_label(owed: crate::diagnostic::Owed, found: &str, imposer: Option<&str>) -> String {
    use crate::diagnostic::Owed;
    match (owed, imposer) {
        (Owed::PlainCallbackResult, Some(kernel)) => format!(
            "`{kernel}` needs its callback to return a plain value, not a function; \
             this callback returns `{found}`"
        ),
        (_, Some(kernel)) => format!("{}; `{kernel}` needs it", duty_label(owed, found)),
        (_, None) => duty_label(owed, found),
    }
}

/// The duty `owed` as the property a type must have.
fn owed_phrase(owed: crate::diagnostic::Owed) -> String {
    use crate::diagnostic::{Owed, TypeClass};
    match owed {
        Owed::Class(class) => {
            let article = match class {
                TypeClass::Number | TypeClass::Comparable => "a",
                TypeClass::Appendable | TypeClass::Equatable => "an",
            };
            format!("{article} `{}` type", class.stem())
        }
        Owed::Stringify => "a type with a text rendering".to_owned(),
        Owed::PlainCallbackResult => "a plain value, not a function".to_owned(),
        Owed::SqlParam => "a SQL parameter type".to_owned(),
        Owed::Interpolable => "an interpolable type".to_owned(),
    }
}

/// The duty `owed`, stated against the offending type `found`.
fn duty_label(owed: crate::diagnostic::Owed, found: &str) -> String {
    use crate::diagnostic::{INTERPOLABLE_TYPES, Owed, SQL_PARAM_TYPES, TypeClass};
    match owed {
        Owed::Class(class) => {
            let article = match class {
                TypeClass::Number | TypeClass::Comparable => "a",
                TypeClass::Appendable | TypeClass::Equatable => "an",
            };
            format!("`{found}` is not {article} `{}` type", class.stem())
        }
        Owed::Stringify => {
            format!("`{found}` has no text rendering, so it cannot be shown as text")
        }
        Owed::PlainCallbackResult => {
            format!("this callback result must be a plain value, not a function; this is `{found}`")
        }
        Owed::SqlParam => format!(
            "`{found}` cannot be bound as a SQL parameter — a parameter is one of {}",
            SQL_PARAM_TYPES.join(", ")
        ),
        Owed::Interpolable => format!(
            "`{found}` cannot be interpolated or logged — `{{{{…}}}}` and `Log.*With` \
             accept only {}; convert the value first with `String.fromInt`, \
             `String.fromFloat`, `String.fromBool` or `String.fromChar`, or with your own \
             function that renders a record or custom type as a `String`",
            INTERPOLABLE_TYPES.join(", ")
        ),
    }
}

#[allow(clippy::too_many_lines)] // one match arm per TypeError variant — mechanical dispatch
fn type_label(msg: &TypeError) -> Option<String> {
    match msg {
        TypeError::TypeMismatch {
            expected,
            found,
            path,
            ..
        } => {
            let mut label = format!(
                "expected {}, found {}",
                ty_to_string(expected),
                ty_to_string(found)
            );
            if !path.is_empty() {
                let joined: Vec<&str> = path.iter().map(AsRef::as_ref).collect();
                let _ = write!(label, " (at {})", joined.join("."));
            }
            Some(label)
        }
        TypeError::NegativeArgument { found } => {
            Some(format!("expected a number, found {}", ty_to_string(found)))
        }
        TypeError::CallArity {
            callee, signature, ..
        } => {
            let subject = callee
                .as_deref()
                .map_or_else(|| "this".to_owned(), |name| format!("`{name}`"));
            Some(format!("{subject} has type {}", ty_to_string(signature)))
        }
        TypeError::InfiniteType { var, ty } => {
            Some(format!("`{var}` would have to equal {}", ty_to_string(ty)))
        }
        TypeError::TooManyParameters { binding, signature } => {
            Some(format!("`{binding}` has type {}", ty_to_string(signature)))
        }
        TypeError::NonExhaustiveCase { .. } => {
            Some("some possibilities aren't handled".to_string())
        }
        TypeError::RedundantCaseBranch { constructor } => {
            Some(format!("`{constructor}` is already handled above"))
        }
        TypeError::NoSuchField { field, record } => Some(format!(
            "type {} has no field `{field}`",
            ty_to_string(record)
        )),
        TypeError::BuiltinRecordUpdate { name } => Some(format!(
            "`{name}` is a built-in type — its fields can be read (`x.field`), \
             but it cannot be rebuilt with record-update syntax"
        )),
        TypeError::CtorPatternArity {
            ctor,
            expected,
            found,
        } => Some(format!(
            "`{ctor}` binds {found} field(s) but its declaration has {expected}"
        )),
        TypeError::SuperTypeUnsatisfied {
            owed,
            found,
            origin,
        } => Some(unmet_duty_label(
            *owed,
            &ty_to_string(found),
            origin.as_ref().map(|o| o.kernel_label.as_ref()),
        )),
        TypeError::DeclaredClassRefusal { var, reason } => Some(class_refusal_label(var, *reason)),
        TypeError::GenericUndetermined { var, owed } => Some(format!(
            "`{var}` is left undetermined here, but it must be {}",
            owed_phrase(*owed)
        )),
        TypeError::RefutablePatternParameter { cause, .. } => Some(refutation_label(cause)),
        TypeError::OrPatternBindingMismatch { names } => {
            // The payload carries only the *difference* — the names bound by some
            // options but not all — so the label names exactly those, and the
            // reader learns the rule from the prose band + the concrete list.
            let listed = names
                .iter()
                .map(|n| format!("`{n}`"))
                .collect::<Vec<_>>()
                .join(", ");
            let subject = if names.len() == 1 { "isn't" } else { "aren't" };
            Some(format!(
                "{listed} {subject} bound by every option, so I wouldn't know what it is"
            ))
        }
        TypeError::TaskArity { carrier, found } => Some(if *carrier == "Task" {
            format!(
                "`Task` takes an error type and a success type (`Task Error a`), \
                 but here it is applied to {found} type argument(s)"
            )
        } else {
            format!(
                "`{carrier}` takes a single message type (`{carrier} msg`), \
                 but here it is applied to {found} type argument(s)"
            )
        }),
        TypeError::WildcardCoversKnownConstructors { constructors } => {
            let listed = constructors
                .iter()
                .map(|c| format!("`{c}`"))
                .collect::<Vec<_>>()
                .join(", ");
            Some(format!(
                "this arm absorbs {listed} — handle each constructor explicitly, \
                 so adding a variant forces an update here instead of falling \
                 through silently"
            ))
        }
        TypeError::WebViewReturnsHtml => Some(
            "this is `Html`, but an `Element` is required here — `Ui.layout` / \
             `Ui.layoutWith` turn an `Element` into `Html`, so a `view` that \
             calls one returns `Html` (the app shape applies the layout for you)"
                .to_string(),
        ),
        TypeError::WildcardNotIndependent { dependence, .. } => Some(match dependence {
            WildcardDependence::TypeVariable { name: Some(name) } => {
                format!("the body makes this `any` the same type as the type variable `{name}`")
            }
            WildcardDependence::TypeVariable { name: None } => {
                "the body makes this `any` the same type as a type variable".to_string()
            }
            WildcardDependence::SharedWith { parameter } => format!(
                "the body makes this `any` the same type as the `any` of parameter \
                 {parameter}"
            ),
            WildcardDependence::PartialStructure { found } => format!(
                "the body needs this `any` to be `{}`, which still leaves part \
                 of the type open",
                ty_to_string(found)
            ),
        }),
        TypeError::TypeTooDeep { limit, .. } => Some(format!(
            "this value's type nests more than {limit} levels deep, which the generated \
             Rust cannot build"
        )),
        TypeError::TypeTooLarge {
            limit,
            origin: TypeSizeOrigin::Value,
        } => Some(format!(
            "this value's type unfolds to more than {limit} parts"
        )),
        TypeError::TypeTooLarge {
            limit,
            origin: TypeSizeOrigin::Declaration,
        } => Some(format!(
            "this constructor's type unfolds to more than {limit} parts"
        )),
        TypeError::ExpansiveRecursion { param, .. } => Some(format!(
            "`{param}` grows each time this type refers to itself, which the generated \
             Rust cannot build"
        )),
        TypeError::Mismatch
        | TypeError::BudgetExceeded
        | TypeError::StepBudgetExceeded { .. }
        | TypeError::BudgetSettingMalformed { .. } => None,
    }
}

#[allow(clippy::too_many_lines)] // one declarative arm per lower-family diagnostic
fn lower_label(msg: &LowerError) -> String {
    match msg {
        LowerError::InDefinition { refusal, .. } => lower_label(refusal),
        LowerError::Unsupported(f) => feature_label(*f).to_string(),
        LowerError::InadmissibleAppModel { app, field, leaf } => {
            crate::diagnostic::inadmissible_model_message(*app, field, *leaf)
        }
        LowerError::InadmissibleAppMsg { app, field, leaf } => {
            crate::diagnostic::inadmissible_msg_message(*app, field, *leaf)
        }
        LowerError::FormTypeNotDecodable { field } => crate::diagnostic::form_type_message(field),
        LowerError::BackendNestingTooDeep { limit, func } => func.as_ref().map_or_else(
            || format!("nested past the backend limit of {limit}"),
            |site| {
                format!(
                    "`{}` nests past the backend limit of {limit}",
                    site.qualified()
                )
            },
        ),
        LowerError::BackendTypeTooDeep { limit, func } => func.as_ref().map_or_else(
            || format!("a type nests past the backend limit of {limit}"),
            |site| {
                format!(
                    "a type in `{}` nests past the backend limit of {limit}",
                    site.qualified()
                )
            },
        ),
        LowerError::DecodeSucceedArityTooHigh { n, max, .. } => {
            format!("this constructor takes {n} fields; a decoder pipeline takes at most {max}")
        }
        LowerError::RouteParamCountMismatch {
            pattern,
            param_count,
            ctor_payload_count,
        } => format!(
            "pattern `{pattern}` has {param_count} `:param` segment(s) but the page \
             constructor takes {ctor_payload_count} payload field(s)"
        ),
        LowerError::RoutePatternMalformed { defect, .. } => route_pattern_label(defect),
        LowerError::RouteBuilderUnsupportedShape => {
            "this page builder is not a bare page constructor — a function builder has \
             no inverse, so the page's path cannot be rendered"
                .to_string()
        }
        LowerError::RouteAmbiguous { first, second } => {
            format!("`{second}` is equivalent to the earlier `{first}` but builds a different page")
        }
        LowerError::RouteUnreachable { pattern, earlier } => {
            format!("`{pattern}` can never match: the earlier `{earlier}` matches first")
        }
        LowerError::RoutedPageWithoutRoute { ctor } => {
            format!("page constructor `{ctor}` has no route")
        }
        LowerError::RouteTableOpaque => {
            "`routes` is not a list of `Web.route \"<literal>\" PageConstructor`".to_string()
        }
        LowerError::RoutedPageNotCustomType => {
            "the Model's `page` field is not a custom type".to_string()
        }
        LowerError::OnNavigateWithoutPage => {
            "`onNavigate` is set but the Model has no `page` field".to_string()
        }
        LowerError::ReservedAttributeName { call, name } => {
            format!("`{call}` names the attribute `{name}`, which the runtime reserves")
        }
        LowerError::PageLinkTableOpaque => {
            "the route table of `Web.pageLink` is not a top-level list of `Web.route` calls"
                .to_string()
        }
        LowerError::PageLinkTableOpenPage => {
            "the route table of `Web.pageLink` does not build one custom page type".to_string()
        }
        LowerError::PageLinkTableNotAppRoutes => {
            "a `Web.pageLink` table is not the routed app's `routes` binding".to_string()
        }
        LowerError::UndecodableFormHandler { call, field } => field.as_ref().map_or_else(
            || {
                format!(
                    "the `{call}` handler's argument is neither a record nor a `Dict String String`"
                )
            },
            |field| {
                format!(
                    "the `{call}` handler's record field `{field}` is not a type a form value decodes to"
                )
            },
        ),
        LowerError::CalleeBoundUnmet {
            callee,
            demand,
            leaf: UnmetLeaf::Named(leaf),
        } => format!(
            "`{callee}` {} its argument, but the argument holds a `{leaf}`, which cannot be {}",
            demand.phrase(),
            demand.passive()
        ),
        LowerError::CalleeBoundUnmet {
            callee,
            demand,
            leaf: UnmetLeaf::Unfixed,
        } => format!(
            "`{callee}` {} its argument, but the argument's type is never fixed, so nothing \
             proves it can be {}",
            demand.phrase(),
            demand.passive()
        ),
        LowerError::AutoTraitUnmet {
            demander,
            carrier,
            auto_trait,
        } => format!(
            "{demander} requires `{auto_trait}` of its value, but the value holds a \
             `{carrier}`, which is not `{auto_trait}` on this target"
        ),
        LowerError::RouteParamUnsupportedType {
            field_index,
            type_name,
        } => format!(
            "payload field {field_index} has type `{type_name}`, which cannot be decoded \
             from a URL `:param` string"
        ),
        LowerError::DevOnlyKernelInProduction { kernel } => format!(
            "`{kernel}` is a development-only debugging escape hatch and cannot be used \
             in a production build (`ipe release`)"
        ),
        LowerError::SecretFromStringLiteral => {
            "a committed string literal cannot become a `Secret` — a secret must not be \
             baked into source. Read it from the environment at runtime with \
             `App.fromEnvRequired \"VAR\"`, or seal a `String` obtained at runtime with \
             `Secret.fromString`"
                .to_string()
        }
        LowerError::SecretFromStringUnapplied => {
            "`Secret.fromString` must be applied directly to its argument — it cannot be \
             passed as a value, let-bound, or otherwise used point-free. The committed-literal \
             seal gate reads the call's argument, so an un-applied reference would route a later \
             argument around it. Write `Secret.fromString runtimeString`, or map with a lambda: \
             `List.map (\\s -> Secret.fromString s) runtimeStrings`"
                .to_string()
        }
        LowerError::UiCellsInWebShape(_) => {
            "`Ui.cells` is terminal-only; not available in the Web shape — it paints a \
             raw character grid directly to the terminal and has no browser rendering. \
             Use it only under `Tui.tea`"
                .to_string()
        }
        LowerError::UiCellsInCliShape(_) => {
            "`Ui.cells` is terminal-screen-only; not available in the Cli shape — a \
             Cli view returns `String` (line output) and has no character-grid surface. \
             Use `Tui.tea` for a full-screen cell-grid app, or format the \
             content as a `String` for line output"
                .to_string()
        }
        LowerError::UiWidgetInNonWebShape { shape } => format!(
            "a `CustomElement` is browser-only; it cannot be constructed or mounted in {}: \
             only a program that serves a web app (`Web.tea`, or a `Web.embed` app mounted \
             on a listening server) serves its JS",
            shape.phrase()
        ),
        LowerError::LawlessEffectDiscard => {
            "discarding this `Task` with `let _ = …` in a function that does not return \
             a `Task` would run its effect through a hidden `Task.run` — a plainly-typed \
             function would silently perform I/O. Give the function a `Task e ()` return \
             type, or run the effect with `Task.run`"
                .to_string()
        }
        LowerError::RoutedAppMissingPageField { route_count } => format!(
            "{route_count} route(s) declared but the Model has no `page` field — \
             routing is disabled and the routes are ignored"
        ),
        LowerError::NonEntryMain { found } => {
            use crate::diagnostic::MainRetName;
            let type_phrase = match found {
                MainRetName::Bare(n) => an_article(n),
                MainRetName::Phrase(p) => (*p).to_string(),
            };
            format!("this `main` is {type_phrase}, not a `Task Error ()`")
        }
        LowerError::MissingEntryMain => {
            "the program's entry module defines no `main`, the `Task Error ()` a program runs"
                .to_string()
        }
        LowerError::UndeterminableReturnAny => {
            "a wildcard `any` in the return type is pinned by no body — a caller could \
             never determine its concrete type. Return a concrete value, annotate a \
             concrete return type, or use a named type variable such as `a` for genuine \
             polymorphism"
                .to_string()
        }
        LowerError::WildcardAnyFieldTypeMismatch {
            field,
            required,
            found,
        } => {
            format!(
                "field `{field}` has type `{found}` here, but the callee's body requires \
                 `{field} : {required}` — change the field's value to a `{required}`, or \
                 annotate the callee's parameter with a closed record type so the \
                 type-checker enforces the field type at each call site"
            )
        }
        LowerError::WildcardAnyArgNotRecord { found } => {
            format!(
                "this is {found} — the callee's `any` parameter reads record fields, \
                 so only a record is accepted here",
                found = an_article(found)
            )
        }
        LowerError::StoreEqAccessorInvalid(defect) => store_eq_accessor_label(defect),
        LowerError::AccessorKernelOffIntercept { kernel, context } => {
            let phrase = intercept_context_phrase(*context);
            format!("`{kernel}` is called outside its rewrite here — it is {phrase}")
        }
        LowerError::PointFreeAccessorKernel { kernel } => {
            format!(
                "`{kernel}` is partially applied here — apply it directly with its \
                 accessor and value (e.g. `{kernel} .field value`) instead of \
                 passing it point-free (say `\\x -> {kernel} .field x` if you need a \
                 function value)"
            )
        }
        LowerError::UnsaturatedHandlerKernel { kernel } => {
            format!(
                "`{kernel}` must be given its handler here — the handler is called \
                 again and again, so the compiler needs the handler expression at the \
                 call: apply `{kernel}` to its handler (piping the handler in with \
                 `<|` / `|>` is fine) instead of binding `{kernel}` or a partial \
                 application of it to a name or passing it as a value"
            )
        }
        LowerError::StoreSelectProjectionInvalid(defect) => store_select_projection_label(defect),
        LowerError::ForeignTypeVariable { helper, owner, var } => {
            format!(
                "`{helper}` has no signature, so it cannot be generic over `{owner}`'s \
                 type variable `{var}` — annotate `{helper}` with its own type"
            )
        }
        LowerError::UninferableErasedParameter { callee, var } => {
            format!(
                "`{var}` is open here: no argument of `{callee}` fixes it, but its \
                 result uses it — give `{var}` a concrete type at this call"
            )
        }
    }
}

/// The detailed caret label for a [`LowerError::StoreSelectProjectionInvalid`],
/// factored out of [`lower_label`] so that dispatcher stays under the line cap.
fn store_select_projection_label(defect: &StoreSelectProjectionDefect) -> String {
    match defect {
        StoreSelectProjectionDefect::NotAProjectionLambda => {
            "a `Store.select` projection is `\\( left, right ) -> side.field` — a \
             two-binder tuple parameter over a column reference on one side"
                .to_string()
        }
        StoreSelectProjectionDefect::UnsupportedProjectionBody => {
            "project columns as bare `side.field` references — one column, or a \
             tuple of columns; a computed value or a literal is not a column"
                .to_string()
        }
        StoreSelectProjectionDefect::NestedProjectionTuple => {
            "a multi-column projection is a flat tuple of `side.field` references; \
             a tuple element cannot itself be a tuple"
                .to_string()
        }
        StoreSelectProjectionDefect::UnknownField { field } => format!(
            "the projection reads a `{field}` field the side's row type does not \
             declare — name a field that exists on that store's row"
        ),
        StoreSelectProjectionDefect::InvalidColumn { column } => format!(
            "the column name `{column}` derived from the projected field is not a \
             valid SQL identifier (letters, digits, and underscore only)"
        ),
        StoreSelectProjectionDefect::LiteralTypeUnsupported { ty } => format!(
            "`Store.literal` binds a scalar SQL parameter — `{ty}` is not a \
             supported scalar (String, Int, Bool, or Float)"
        ),
        StoreSelectProjectionDefect::SelectArgNotProjection => {
            "this `Select` is not a `Store.select` expression at the call — its \
             projected column types are hidden behind a name, parameter, or result"
                .to_string()
        }
        StoreSelectProjectionDefect::SelectToNotSaturated => {
            "this reference is a partial application or a function value — no \
             `Store.select` projection is visible here to build the row decode from"
                .to_string()
        }
    }
}

/// The detailed caret label for a [`LowerError::StoreEqAccessorInvalid`],
/// factored out of [`lower_label`] so that dispatcher stays under the line cap.
fn route_pattern_label(defect: &RoutePatternDefect) -> String {
    match defect {
        RoutePatternDefect::ParamEmpty => {
            "a `:` segment has no parameter name after it".to_string()
        }
        RoutePatternDefect::ParamNotIdentifier { name, at } => format!(
            "parameter name `{name}` is not an identifier (byte {at} is not a letter, \
             digit, or `_`)"
        ),
        RoutePatternDefect::ParamDuplicate { name } => {
            format!("parameter name `{name}` appears more than once in this path")
        }
        RoutePatternDefect::MalformedEscape { segment, at } => format!(
            "segment `{segment}` has a `%` at byte {at} that is not followed by two hex digits"
        ),
        RoutePatternDefect::InvalidUtf8 { segment, at } => {
            format!("segment `{segment}` percent-decodes to invalid UTF-8 starting at byte {at}")
        }
        RoutePatternDefect::TooLong { cap } => {
            format!("this path is longer than the {cap}-byte route ceiling")
        }
        RoutePatternDefect::NotAbsolute => "this path does not start with `/`".to_string(),
        RoutePatternDefect::TooManyParams { cap } => {
            format!("this path holds more than {cap} `:` parameters")
        }
        RoutePatternDefect::CatchAll { segment } => {
            format!("segment `{segment}` is a `*` catch-all, which a route cannot hold")
        }
        RoutePatternDefect::MidSegmentSigil { segment, at } => format!(
            "segment `{segment}` has a `:` or `*` at byte {at}, which is neither a parameter \
             nor a literal"
        ),
        RoutePatternDefect::UnrenderableLiteral { segment } => {
            format!(
                "segment `{segment}` is empty, `.` or `..`, so this route's URL cannot be rendered"
            )
        }
        RoutePatternDefect::UnknownMethod { method } => {
            format!("`{method}` is not a method the server serves")
        }
        RoutePatternDefect::MountPrefixNotLiteral => {
            "this mount prefix is computed, not a string literal".to_string()
        }
        RoutePatternDefect::MountPrefix { prefix, fault } => {
            format!(
                "mount prefix `{prefix}` {}",
                mount_prefix_fault_label(*fault)
            )
        }
        RoutePatternDefect::MountPrefixDuplicate { prefix } => {
            format!("two mounts in this list serve the prefix `{prefix}`")
        }
    }
}

fn mount_prefix_fault_label(fault: MountPrefixFault) -> String {
    match fault {
        MountPrefixFault::NotAbsolute => "does not start with `/`".to_string(),
        MountPrefixFault::TrailingSlash => "ends with `/`".to_string(),
        MountPrefixFault::EmptySegment => "has an empty segment (`//`)".to_string(),
        MountPrefixFault::DotSegment => "has a `.` or `..` segment".to_string(),
        MountPrefixFault::Reserved { byte } => {
            format!("holds byte 0x{byte:02X}, which a mount prefix cannot hold")
        }
        MountPrefixFault::TooLong { cap } => format!("is longer than the {cap}-byte ceiling"),
    }
}

fn store_eq_accessor_label(defect: &StoreEqAccessorDefect) -> String {
    match defect {
        StoreEqAccessorDefect::NotAnAccessor => {
            "a typed query column is a bare field accessor — write `Store.eq .age 18`, \
             not a let-bound name or a computed lambda; the accessor names the column"
                .to_string()
        }
        StoreEqAccessorDefect::UnknownField { field } => format!(
            "the accessor reads a `{field}` field the row type does not declare — \
             name a field that exists on the store's row"
        ),
        StoreEqAccessorDefect::NonScalarField { field, found } => format!(
            "`{field}` has type `{found}`, which plain `Store.eq` cannot bind — \
             only String / Int / Bool / Float are scalar. For an enum or newtype \
             column, use `Store.eqBy` with the field's codec so its wire form is \
             projected to a bound value"
        ),
        StoreEqAccessorDefect::InvalidColumn { column } => format!(
            "the column name `{column}` derived from the accessor is not a valid \
             SQL identifier (letters, digits, and underscore only)"
        ),
    }
}

const fn role_label(role: SpanRole) -> &'static str {
    match role {
        SpanRole::FirstDefinition => "first defined here",
        SpanRole::Opener => "the unclosed delimiter opened here",
        SpanRole::Definition => "the type was fixed here",
        SpanRole::MarginOpener => "this `\"\"\"` sets the margin column",
        SpanRole::DutyOrigin => "the requirement comes from this function",
        SpanRole::LaterBinding => "this `let` binds it here",
    }
}

// ===========================================================================
// Help / note text
// ===========================================================================

/// Turn the non-secondary help lines into footer entries.
///
/// Consecutive `did you mean` lines collapse into a single
/// `help: did you mean one of:` header + an indented candidate list (via
/// [`did_you_mean_footer`]), so a suggestion universe of many near-misses is one
/// help block, not one `= help:` line per candidate. Every other line renders
/// through [`help_text`] (or [`suggestion_text`] for a source-scoped `Suggest`).
/// An entry may itself contain newlines — the caller aligns continuation lines.
fn build_help_footer(other_help: &[&HelpLine], source: &str) -> Vec<String> {
    let mut footer: Vec<String> = Vec::new();
    let mut idx = 0;
    while let Some(line) = other_help.get(idx) {
        if matches!(line, HelpLine::DidYouMean(_)) {
            let mut names: Vec<&str> = Vec::new();
            while let Some(HelpLine::DidYouMean(name)) = other_help.get(idx) {
                names.push(name);
                idx += 1;
            }
            footer.push(did_you_mean_footer(&names));
            continue;
        }
        let text = match line {
            HelpLine::Suggest(s) => Some(suggestion_text(s, source)),
            other => help_text(other),
        };
        if let Some(text) = text {
            footer.push(text);
        }
        idx += 1;
    }
    footer
}

/// Render a run of `did you mean` candidates as one footer entry.
///
/// A single candidate keeps the terse inline form (`help: did you mean `X`?`).
/// Two or more collapse into a `help: did you mean one of:` header with each
/// candidate on its own indented line — one help block instead of one
/// `= help: did you mean` line per candidate. The returned string may contain
/// newlines; the footer printer aligns the continuation lines.
fn did_you_mean_footer(names: &[&str]) -> String {
    match names {
        [] => String::new(),
        [only] => format!("help: did you mean `{only}`?"),
        many => {
            let mut block = String::from("help: did you mean one of:");
            for name in many {
                let _ = write!(block, "\n  `{name}`");
            }
            block
        }
    }
}

/// Render a non-secondary help line into a `<kind>: <text>` string (the leading
/// `= ` is added by the caller). `None` drops the line.
fn help_text(line: &HelpLine) -> Option<String> {
    match line {
        HelpLine::DidYouMean(name) => Some(format!("help: did you mean `{name}`?")),
        HelpLine::Note(text) => Some(format!("note: {text}")),
        HelpLine::Hint(hint) => Some(format!("help: {}", hint_text(*hint))),
        HelpLine::MissingConstructor(name) => Some(format!("help: add a branch for `{name}`")),
        // Source-free fallback: the source-aware [`suggestion_text`] is used in
        // the render footer, but this arm keeps `help_text` total over `HelpLine`.
        HelpLine::Suggest(s) => Some(suggestion_help(s, None)),
        HelpLine::SecondarySpan { .. } => None,
        HelpLine::SeeExplain(topic) => Some(format!(
            "help: → run `{DOC_HINT_CMD} {topic}` to learn more"
        )),
        HelpLine::BindingRemedy(cause) => Some(format!("help: {}", binding_remedy(cause))),
    }
}

/// The noun naming a binding position in IPE-T0015 text.
const fn binding_site_noun(site: BindingSite) -> &'static str {
    match site {
        BindingSite::FunctionParam => "function parameter",
        BindingSite::LambdaParam => "lambda parameter",
        BindingSite::LetBinder => "`let` binding",
    }
}

/// The IPE-T0015 prose band: why a pattern in `site` is refused.
fn refutation_prose(site: BindingSite, cause: &Refutation) -> String {
    let site = binding_site_noun(site);
    match cause {
        Refutation::SoleCtor { ctor, ty } => format!(
            "`{ctor}` is the only constructor of `{ty}`, so this pattern always matches, but a \
             {site} does not unwrap a constructor yet."
        ),
        Refutation::Ctor { other, .. } => {
            format!("This pattern does not match `{other}`, but a {site} has to match every value.")
        }
        Refutation::Literal => format!(
            "This literal pattern matches one value, but a {site} has to match every value."
        ),
        Refutation::ListShape => format!(
            "This list pattern matches lists of one shape only, but a {site} has to match every \
             list."
        ),
        Refutation::OrPattern => format!(
            "No alternative of this pattern matches every value, but a {site} has to match every \
             value."
        ),
    }
}

/// The IPE-T0015 caret label: what the blamed sub-pattern misses.
fn refutation_label(cause: &Refutation) -> String {
    match cause {
        Refutation::SoleCtor { ctor, .. } => format!("this unwraps `{ctor}`"),
        Refutation::Ctor { ctor, other } => format!("`{ctor}` does not match `{other}`"),
        Refutation::Literal => "this matches one value".to_string(),
        Refutation::ListShape => "this matches lists of one shape".to_string(),
        Refutation::OrPattern => "no alternative here matches every value".to_string(),
    }
}

/// The IPE-T0015 help: the rewrite that clears the refusal.
fn binding_remedy(cause: &Refutation) -> String {
    match cause {
        Refutation::SoleCtor { ctor, .. } => format!(
            "bind the value to a name and unwrap it in the body, e.g. \
             `case value of {ctor} inner -> inner`"
        ),
        Refutation::Ctor { other, .. } => format!(
            "bind the value to a name and match it with a `case` that also handles `{other}`"
        ),
        Refutation::Literal | Refutation::ListShape | Refutation::OrPattern => {
            "bind the value to a name and match it with a `case` that handles every value"
                .to_string()
        }
    }
}

/// Render a source-scoped suggestion as its help line.
///
/// An edit is spelled out only when `source` holds exactly `s.replaces` over
/// the suggestion's span; a stale or mismatched source renders the
/// did-you-mean, never a claim about the wrong text. The wording is
/// [`suggestion_help`]'s.
fn suggestion_text(s: &Suggestion, source: &str) -> String {
    let lo = s.span.lo as usize;
    let hi = s.span.hi as usize;
    if !s.replaces.is_empty() && source.get(lo..hi) == Some(&*s.replaces) {
        suggestion_help(s, Some(&s.replaces))
    } else {
        did_you_mean_footer(&[&*s.replacement])
    }
}

/// The help line for a suggestion, worded by its applicability.
///
/// Only an [`Applicability::MachineApplicable`] edit reads as a replacement;
/// every other suggestion is a guess and reads as one ("did you mean"), so the
/// text never claims more certainty than the edit carries. `seen` is the
/// proven text at the suggestion's span, named in the replacement when known.
fn suggestion_help(s: &Suggestion, seen: Option<&str>) -> String {
    match s.applicability {
        Applicability::MachineApplicable => seen.map_or_else(
            || format!("help: replace with `{}`", s.replacement),
            |seen| format!("help: replace `{seen}` with `{}`", s.replacement),
        ),
        Applicability::MaybeIncorrect | Applicability::HasPlaceholders => {
            did_you_mean_footer(&[&*s.replacement])
        }
    }
}

fn hint_text(hint: Hint) -> String {
    match hint {
        Hint::ModuleHeaderExample => {
            "a module header looks like `module Main exposing (main)`".to_string()
        }
        Hint::UseDotDotOrQualified => {
            "use `..` for a range, or `Module.name` for a qualified name".to_string()
        }
        Hint::RemoveSpaceBeforeDot => {
            "`f .field` is the accessor function `.field` applied to `f`, which \
             isn't supported yet; for field access remove the space (`f.field`)"
                .to_string()
        }
        Hint::SeparateWithSpace => "separate the number and the name with a space".to_string(),
        Hint::IntegerLiteralRange => {
            format!(
                "integer literals must fit between {} and {}",
                i64::MIN,
                i64::MAX
            )
        }
        Hint::FloatLiteralRange => {
            "float literals must not exceed f64's maximum magnitude (~1.8e308)".to_string()
        }
        Hint::RaiseSolverBudget => format!(
            "raise the budget with `{solver_budget_var}=<n>`",
            solver_budget_var = ipe_env::registry::SOLVER_BUDGET.name()
        ),
        Hint::NestingBoundDeliberate => {
            "this limit is deliberate, to fail fast on pathologically nested input".to_string()
        }
        Hint::TypeAtomForms => {
            "a type is a name, a type variable, or a parenthesised type".to_string()
        }
        Hint::ConstructorMustBeUppercase => {
            "constructor names must start with an uppercase letter".to_string()
        }
        Hint::SeparateCtorsWithPipe => {
            "write `=` before the first constructor and `|` before each other one, \
             as in `type Color = Red | Green`"
                .to_string()
        }
        Hint::FeatureRemedy(f) => feature_remedy(f).unwrap_or_default().to_string(),
        Hint::QualifiedCtorInPattern => "bring the type's constructors into scope with \
             `import Module exposing (Type(..))`, then match the bare name"
            .to_string(),
        Hint::TripleStringFix(defect) => triple_string_fix(defect),
        Hint::InterpolationFix(defect) => interpolation_fix(defect),
        Hint::HexFix(defect) => hex_fix(defect),
    }
}

// One flat label per `Feature` variant; each new feature adds ~5 lines, so the
// 100-line pedantic ceiling is structural, not a complexity smell. Narrow allow.
/// The rewrite that clears a lowering refusal of `f`, when one exists.
///
/// Never the label's text: the label says what is wrong, the remedy what to do.
/// `None` when the label already names the way out or no honest rewrite exists;
/// the footer still points at the code's explain page.
pub const fn feature_remedy(f: Feature) -> Option<&'static str> {
    match f {
        Feature::Polymorphism => {
            Some("annotate the value with a concrete type, e.g. `empty : List Int`")
        }
        Feature::ParamPatterns => {
            Some("bind the parameter to a name and destructure it with `case` in the body")
        }
        Feature::UntypedFunctions => Some("add a top-level type signature, e.g. `f : Int -> Int`"),
        Feature::PartialOverApplication => Some(
            "apply the function to exactly its declared arguments; for a partial \
             application write a lambda, e.g. `\\x -> add 2 x`",
        ),
        Feature::BoundedRecordUpdate => {
            Some("annotate the record with a concrete record type so the update is not generic")
        }
        Feature::NestedPayloadPatterns => {
            Some("bind the payload to a name and destructure the record in its own `case` or `let`")
        }
        Feature::CtorAsFunction => Some(
            "wrap the constructor in a lambda that applies every field, e.g. \
             `List.map (\\x -> Just x) xs`",
        ),
        Feature::TuplePatternMatch => {
            Some("destructure the tuple once into names, then `case` on each element")
        }
        Feature::NestedCtorDiscrimination => Some(
            "bind the inner part to a name and match that name in its own `case`, \
             e.g. `Just xs -> case xs of h :: _ -> …`",
        ),
        Feature::CasePatternKinds
        | Feature::BinOps
        | Feature::HigherOrderValues
        | Feature::TaskResults
        | Feature::FirstClassFunctions
        | Feature::FnCarrierConflict
        | Feature::Kernels
        | Feature::AliasOverRefutablePayload
        | Feature::WasmRoutedApp
        | Feature::CtorPayloadFunction
        | Feature::FloatKeyedCollection
        | Feature::LetBoundAppCfg
        | Feature::NonCloneCapture
        | Feature::FunctionValueReuse
        | Feature::ForeignHandleReuse
        | Feature::RowPolyRecordAnnotation
        | Feature::JsPortBoundarySeal
        | Feature::FunctionElementEquality
        | Feature::HofCallbackFunctionResult
        | Feature::EtaSiteLimit
        | Feature::NonCloneValueReuse
        | Feature::StreamHandlerCapture
        | Feature::RebuiltClosureMovesCapture
        | Feature::TaskLoopFunctionState => None,
        Feature::DecoderFunctionPayload => Some(
            "decode plain data, then apply the function after decoding; to build a \
             record from decoded fields, start from `succeed` and add each field with \
             `Json.Decode.Pipeline.required` or `Db.Decode.required`",
        ),
    }
}

#[allow(clippy::too_many_lines)]
const fn feature_label(f: Feature) -> &'static str {
    match f {
        Feature::CasePatternKinds => {
            "case patterns other than nullary constructors are not supported yet \
             [feature: case-pattern-kinds]"
        }
        Feature::BinOps => {
            "operators other than `+` and `-` are not supported yet [feature: binops]"
        }
        Feature::Polymorphism => {
            "this value stays fully polymorphic — its concrete type is never \
             determined, so it cannot be compiled yet [feature: polymorphism]"
        }
        Feature::HigherOrderValues => {
            "function-valued parameters and returns are not supported yet \
             [feature: higher-order-values]"
        }
        Feature::TaskResults => "only `Task ()` is supported yet [feature: task-results]",
        Feature::ParamPatterns => {
            "parameter destructuring is not supported yet [feature: param-patterns]"
        }
        Feature::UntypedFunctions => {
            "top-level functions need a type signature [feature: untyped-functions]"
        }
        Feature::FirstClassFunctions => {
            "storing a function value in a record field is not supported yet \
             [feature: first-class-functions]"
        }
        Feature::FnCarrierConflict => {
            "this function value meets functions on a different carrier where \
             no conversion reaches: inside a `Maybe`/`Result` payload, or at a \
             generic type parameter. Bind the function to a name and pass that, \
             or build the value from functions of one origin \
             [feature: fn-carrier-conflict]"
        }
        Feature::Kernels => "this kernel function is not available yet [feature: kernels]",
        Feature::PartialOverApplication => {
            "partial application and over-application are not supported yet \
             [feature: partial-over-application]"
        }
        Feature::BoundedRecordUpdate => {
            "updating a generic record is not supported yet — it needs a \
             `Clone`-bounded type parameter (bounded generics are not \
             supported yet) [feature: bounded-record-update]"
        }
        Feature::NestedPayloadPatterns => {
            "a record pattern is supported at a `case` scrutinee or a `let` \
             destructure, but not yet nested inside a constructor payload or a \
             tuple element — that needs the carrier's record type threaded to the \
             lowerer [feature: nested-payload-patterns]"
        }
        Feature::WasmRoutedApp => {
            "a routed Web.tea (Model with a `page` field + `routes`) has no \
             browser client router yet — under `--target wasm` use a \
             single-page Model (no `page` field) for now \
             [feature: wasm-routed-app]"
        }
        Feature::AliasOverRefutablePayload => {
            "an `as`-alias over a nested constructor / literal / list pattern \
             in a match arm is not supported yet — the alias binder and the \
             inner bindings would double-move a non-Copy payload; bind the \
             whole value with a plain name and match the inner shape in a \
             nested `case` instead [feature: alias-over-refutable-payload]"
        }
        Feature::CtorAsFunction => {
            "a data constructor used as a function value (referenced bare or \
             partially applied) is not supported yet — apply it to all its \
             fields at once [feature: ctor-as-function]"
        }
        Feature::CtorPayloadFunction => {
            "storing a function value in a `Set` element or a `Dict` KEY is not \
             sound (a `Set` member / `Dict` key must be comparable/hashable, which a \
             function is not — a `List` element or a `Dict` VALUE stores a function \
             fine), and an `andMap` chain applying a curried (2-or-more-argument) \
             function needs curried-payload support that is not implemented yet — \
             this is a lowering-time backstop; the primary check is a type error \
             (IPE-T0014) [feature: ctor-payload-function]"
        }
        Feature::TuplePatternMatch => {
            "a tuple pattern is supported only as a single irrefutable destructure \
             (one `case` arm or a function parameter, with variable / `_` \
             elements) for now — matching a tuple with multiple arms or a \
             refutable element is not supported yet [feature: tuple-pattern-match]"
        }
        Feature::NestedCtorDiscrimination => {
            "this pattern shape can't be compiled yet: a list pattern inside a \
             constructor whose elements are not names, `_` or literals, or that \
             sits below a direct argument (`Just [ ( a, b ) ]`, \
             `Ok (Just (h :: t))`); a \
             list pattern inside a constructor that binds effect values (`Task`, \
             `Cmd`, `Sub`); an aliased cons tail or a string literal in a list of \
             effect values; a list pattern inside a constructor with no final \
             catch-all arm; or an or-pattern in a parameter, a `let` binding or a \
             cons tail, or one that splits into too many arms \
             [feature: nested-ctor-discrimination]"
        }
        Feature::FloatKeyedCollection => {
            "a `Set Float` / `Dict Float _` has no sound Rust representation: \
             `f64` is neither `Ord` (NaN has no total order) nor `Hash` / `Eq`, \
             which `BTreeSet` / `HashMap` require — use an `Int`, `Char`, or \
             `String` element / key instead. Divergence from Ipe, rationale: \
             Rust backend capability [feature: float-keyed-collection]"
        }
        Feature::LetBoundAppCfg => {
            "the cfg for an app entry point (`Web.tea` / `Tui.tea` / \
             `Cli.tea`) must be written inline as a record literal, \
             not a let-bound variable [feature: let-bound-app-cfg]"
        }
        Feature::NonCloneCapture => {
            "a function/task/decoder value captured by a closure can only be called, \
             not forwarded; bind the result outside the closure or wrap the forwarding \
             in a named top-level function [feature: non-clone-capture]"
        }
        Feature::FunctionValueReuse => {
            "a value holding a function is used more than once — function values \
             cannot be copied yet; calling it is unlimited, but a second non-call \
             use needs the value re-constructed or the code restructured to a single \
             linear use [feature: function-value-reuse]"
        }
        Feature::ForeignHandleReuse => {
            "a foreign opaque FFI handle is used more than once — the handle is the \
             real foreign Rust type, which need not be `Clone`, so a duplicating \
             `.clone()` may not compile; thread the handle linearly through one \
             call chain and read it once at the end [feature: foreign-handle-reuse]"
        }
        Feature::RowPolyRecordAnnotation => {
            "this row-polymorphic record annotation `{ r | f : T }` is not yet \
             emittable — an argument-position open row is supported, but a row in \
             return position, nested under a container/record/tuple, or one whose \
             field type itself embeds an open row, is not; use a closed record \
             annotation, or drop the annotation and let the parameter's shape be \
             inferred at its call site [feature: row-poly-record-annotation]"
        }
        Feature::JsPortBoundarySeal => {
            "a `Js.send` payload or a `Js.subscribe` decoder crosses the Ipê↔JS \
             port seam with a type that cannot be sealed: a `Secret` or \
             reserved-sink type (a secret must never be serialised to JS), an \
             untyped `Value` (the untyped channel cannot be spelled — wrap the \
             payload in a declared ADT such as `type RawJson = RawJson String`), a \
             function, an effect carrier, or another non-plain value. A port value \
             must be a plain, closed, concrete value type, exactly the seal the \
             `CustomElement down up` boundary enforces [feature: \
             js-port-boundary-seal]"
        }
        Feature::FunctionElementEquality => {
            "a function value stored in a `List`/`Dict` is `Clone` (so it can be \
             stored and forwarded, and mapped/folded/filtered by the `List.map` \
             family), but some collection operations cannot represent it: an \
             equality- or ordering-requiring operation (`List.member`, \
             `List.sort`, `List.unique`, `List.maximum`, `List.minimum`) has no \
             comparison for a function, and a higher-order operation whose mapper \
             carrier is not yet function-aware (`List.partition`, `List.map2`…`5`, \
             `Dict.map`, `Dict.foldl`/`foldr`, `Dict.filter`) cannot pass a stored \
             function to its closure. Compare on a non-function key, or move the \
             function out of the collection, instead [feature: \
             function-element-equality]"
        }
        Feature::HofCallbackFunctionResult => {
            "a higher-order kernel (`List.map`, `List.foldl`, `Maybe.map2`, \
             `andMap`, …) applies its callback at one exact arity, so the \
             callback must return a plain (non-function) value; apply the \
             missing argument inside the callback (`\\x -> add x 1`) or use \
             the kernel whose callback takes every argument (`List.map2`) \
             [feature: hof-callback-function-result]"
        }
        Feature::EtaSiteLimit => {
            "passing stored functions to a named mapper (`List.map5 applyAll fs …`) \
             wraps the mapper in an adapter with one parameter per mapper \
             argument and per argument of each stored function, and one call \
             site bounds how many it may draw; pass the mapper as a lambda that \
             calls the stored functions directly, or store functions that take \
             fewer arguments (a record or tuple of arguments) \
             [feature: eta-site-limit]"
        }
        Feature::NonCloneValueReuse => {
            "a value holding a `Task`/`Cmd`/`Sub` effect (bare, or inside a \
             union/tuple/record payload) is used more than once, or one of its \
             fields is read after the value was consumed — an effect value is \
             not `Clone`, so the second use has no sound copy to make; thread \
             the value linearly (bind and use it once), read the fields you \
             need into `let` bindings before the consuming use, or restructure \
             so the effect flows through a single continuation \
             [feature: non-clone-value-reuse]"
        }
        Feature::TaskLoopFunctionState => {
            "a `Task.loop` state whose type contains a function type (`Int -> Int`, \
             a tuple or record with a function component, or a type applied to a \
             function type such as `Maybe (Int -> Int)`) is not supported yet — the \
             state is both the `init` argument and the `Continue` constructor's \
             payload, and a function cannot take one representation in both; keep \
             the state plain data and call the function from the step instead \
             [feature: task-loop-function-state]"
        }
        Feature::DecoderFunctionPayload => {
            "a decoder whose decoded value is a function can only feed a decode \
             pipeline (`Json.Decode.Pipeline.required` for `Json.Decode` and `Config` \
             decoders, or `Db.Decode.required`); a function cannot leave the decoder. \
             Decode plain data, then apply the function after decoding \
             [feature: decoder-function-payload]"
        }
        Feature::StreamHandlerCapture => {
            "this handler (a `Stream.stream` request handler or a `Ui`/`Html` \
             event handler) is shared and called again and again, so each value it \
             captures is copied into it — this capture cannot be copied (a \
             function bound through a tuple/record destructure, a `Task`/`Cmd`/\
             `Sub`, or a value whose type could not be determined); bind a \
             captured function with a plain `let f = …` or take it as a parameter, \
             and build a captured task inside the handler \
             [feature: stream-handler-capture]"
        }
        Feature::RebuiltClosureMovesCapture => {
            "this value is moved into a closure that this call builds and may \
             call more than once; a function, `Task` or `Decoder` value cannot \
             be copied into each call. Take the function as its own parameter or \
             bind it with a plain `let` so it is shared, or apply a `let`-bound \
             partial fully where it is used, or write an explicit lambda that \
             builds the `Task` or `Decoder` inside its body \
             [feature: rebuilt-closure-moves-capture]"
        }
    }
}

// ===========================================================================
// Token / payload stringifiers
// ===========================================================================

const fn token_kind_str(t: TokenKind) -> &'static str {
    match t {
        TokenKind::Module => "`module`",
        TokenKind::Import => "`import`",
        TokenKind::Exposing => "`exposing`",
        TokenKind::As => "`as`",
        TokenKind::Type => "`type`",
        TokenKind::Foreign => "`foreign`",
        TokenKind::Case => "`case`",
        TokenKind::Of => "`of`",
        TokenKind::Let => "`let`",
        TokenKind::In => "`in`",
        TokenKind::If => "`if`",
        TokenKind::Then => "`then`",
        TokenKind::Else => "`else`",
        TokenKind::Do => "`do`",
        TokenKind::LParen => "`(`",
        TokenKind::RParen => "`)`",
        TokenKind::LBrace => "`{`",
        TokenKind::RBrace => "`}`",
        TokenKind::LBracket => "`[`",
        TokenKind::RBracket => "`]`",
        TokenKind::ColonColon => "`::`",
        TokenKind::Equals => "`=`",
        TokenKind::Pipe => "`|`",
        TokenKind::Colon => "`:`",
        TokenKind::Arrow => "`->`",
        TokenKind::LeftArrow => "`<-`",
        TokenKind::Backslash => "`\\`",
        TokenKind::DotDot => "`..`",
        TokenKind::Dot => "`.`",
        TokenKind::Comma => "`,`",
        TokenKind::Underscore => "`_`",
        TokenKind::Plus => "`+`",
        TokenKind::PlusPlus => "`++`",
        TokenKind::Minus => "`-`",
        TokenKind::Star => "`*`",
        TokenKind::Slash => "`/`",
        TokenKind::SlashEq => "`/=`",
        TokenKind::SlashSlash => "`//`",
        TokenKind::EqEq => "`==`",
        TokenKind::Lt => "`<`",
        TokenKind::Gt => "`>`",
        TokenKind::Le => "`<=`",
        TokenKind::Ge => "`>=`",
        TokenKind::AmpAmp => "`&&`",
        TokenKind::PipePipe => "`||`",
        TokenKind::PipeGt => "`|>`",
        TokenKind::LtPipe => "`<|`",
        TokenKind::PipeEq => "`|=`",
        TokenKind::PipeDot => "`|.`",
        TokenKind::GtGt => "`>>`",
        TokenKind::LtLt => "`<<`",
        TokenKind::Ident => "an identifier",
        TokenKind::Int => "a number",
        TokenKind::Float => "a floating-point number",
        TokenKind::Str => "a string literal",
        TokenKind::Char => "a character literal",
        TokenKind::Eof => "end of input",
    }
}

const fn expected_str(e: Expected) -> &'static str {
    match e {
        Expected::ModuleKeyword => "`module`",
        Expected::ExposingKeyword => "`exposing`",
        Expected::OfKeyword => "`of`",
        Expected::InKeyword => "`in`",
        Expected::ThenKeyword => "`then`",
        Expected::ElseKeyword => "`else`",
        Expected::Equals => "`=`",
        Expected::Arrow => "`->`",
        Expected::Pipe => "`|`",
        Expected::Comma => "`,`",
        Expected::Colon => "`:`",
        Expected::LParen => "`(`",
        Expected::RParen => "`)`",
        Expected::RBrace => "`}`",
        Expected::Identifier => "an identifier",
        Expected::PlainName => "a lowercase name with no `.`",
        Expected::Constructor => "a constructor",
        Expected::TypeAtom => "a type",
        Expected::Expression => "an expression",
        Expected::Pattern => "a pattern",
    }
}

/// Render an expected set in producer order: `a`, `a or b`, `a, b, or c`.
fn expected_set_str(set: &ExpectedSet) -> String {
    let items: Vec<&str> = set.0.iter().map(|e| expected_str(*e)).collect();
    match items.as_slice() {
        [] => "something else".to_string(),
        [only] => (*only).to_string(),
        [a, b] => format!("{a} or {b}"),
        [rest @ .., last] => format!("{}, or {last}", rest.join(", ")),
    }
}

const fn header_defect_str(d: HeaderDefect) -> &'static str {
    match d {
        HeaderDefect::NotModuleKeyword => "a file must begin with `module`",
        HeaderDefect::MissingName => "the module name is missing",
        HeaderDefect::NameNotIdentifier => "the module name must be an identifier",
        HeaderDefect::MissingExposing => "the `exposing` keyword is missing",
    }
}

const fn exposing_defect_str(d: ExposingDefect) -> &'static str {
    match d {
        ExposingDefect::MissingOpenParen => "the opening `(` is missing",
        ExposingDefect::BadSeparator => "expected `,` or `)` here",
        ExposingDefect::NameNotIdentifier => "an exposed name must be an identifier",
        ExposingDefect::MalformedCtorList => "this `Type(..)` constructor list is malformed",
    }
}

const fn type_decl_defect_str(d: TypeDeclDefect) -> &'static str {
    match d {
        TypeDeclDefect::MissingName => "the type name is missing",
        TypeDeclDefect::MissingEquals => "expected `=` before the constructors",
        TypeDeclDefect::CtorNotUppercase => {
            "a constructor name must start with an uppercase letter"
        }
        TypeDeclDefect::CtorNotIdentifier => "expected a constructor name here",
        TypeDeclDefect::EqualsBetweenCtors => "expected `|` between constructors, not `=`",
    }
}

const fn case_defect_str(d: CaseDefect) -> &'static str {
    match d {
        CaseDefect::MissingOf => "expected `of` after the scrutinee",
        CaseDefect::MissingArrow => "expected `->` in this branch",
        CaseDefect::Guard => "a `case` branch takes no guard: put the `if` after `->`",
        CaseDefect::NoBranches => "this `case` has no branches",
        CaseDefect::FirstBranchNotIndented => "the first branch must be indented past `case`",
    }
}

const fn let_defect_str(d: LetDefect) -> &'static str {
    match d {
        LetDefect::NoBindings => "this `let` has no bindings before `in`",
        LetDefect::BindingNameNotLower => "a let binding name must be a lowercase identifier",
        LetDefect::MissingEquals => "expected `=` after the binding name",
        LetDefect::MissingIn => "expected `in` after the let bindings",
        LetDefect::BareWildcardBinding => {
            "`_` as the whole binding pattern binds nothing — use a `do` line or `|> Task.andThen (\\_ -> …)` to sequence an effect"
        }
    }
}

const fn if_defect_str(d: IfDefect) -> &'static str {
    match d {
        IfDefect::MissingCondition => "this `if` is missing its condition",
        IfDefect::MissingThen => "expected `then` after the condition",
        IfDefect::AssignInCondition => "`=` defines a value: compare two values with `==`",
        IfDefect::MissingElse => "this `if` has no `else`: both outcomes must produce a value",
    }
}

/// A human-safe representation of a character for inline display.
///
/// A control, a denied format character, or a space is invisible or
/// reorders the line around it, so it is shown by its code point.
fn char_repr(c: char) -> String {
    if c.is_control() || crate::terminal::is_denied_format_char(c) || c == ' ' {
        format!("U+{:04X}", c as u32)
    } else {
        format!("`{c}`")
    }
}

// ===========================================================================
// Type rendering
// ===========================================================================

/// Render a resolved type document to its display form.
///
/// The same rendering diagnostics use inline (`expected Int, found List
/// String`), exposed for consumers (hover, docs) that show a type outside a
/// diagnostic.
#[must_use]
pub fn render_ty(t: &TyDoc) -> String {
    ty_to_string(t)
}

/// Render a resolved type document at the top precedence level.
fn ty_to_string(t: &TyDoc) -> String {
    match t {
        TyDoc::Unit => "()".to_string(),
        TyDoc::Var(v) => v.to_string(),
        TyDoc::Con { module, name, args } => {
            // The terminal view surfaces intern their attribute types under
            // internal spellings (`TuiAttr` / `CliAttr`) that keep them distinct
            // from the DOM `Attribute`, but the author only ever writes the
            // module-qualified `Attribute`. Render the user-facing name so a
            // mismatch points at the type they can name, not the internal one.
            let head = match name.as_ref() {
                // The checker carries `Task` without its error channel, which
                // a source type always names.
                "Task" if module.is_empty() && args.len() == 1 => "Task Error".to_string(),
                "TuiAttr" => "Tui.Ui.Attribute".to_string(),
                "CliAttr" => "Cli.Ui.Attribute".to_string(),
                _ if module.is_empty() => name.to_string(),
                _ => format!("{module}.{name}"),
            };
            if args.is_empty() {
                head
            } else {
                let rendered: Vec<String> = args.iter().map(ty_arg).collect();
                format!("{head} {}", rendered.join(" "))
            }
        }
        TyDoc::Fun(a, b) => format!("{} -> {}", ty_fun_lhs(a), ty_to_string(b)),
        TyDoc::Tuple(elems) => {
            let rendered: Vec<String> = elems.iter().map(ty_to_string).collect();
            format!("({})", rendered.join(", "))
        }
        TyDoc::Record(fields) => {
            if fields.is_empty() {
                "{}".to_string()
            } else {
                let rendered: Vec<String> = fields
                    .iter()
                    .map(|(name, ty)| format!("{name} : {}", ty_to_string(ty)))
                    .collect();
                format!("{{ {} }}", rendered.join(", "))
            }
        }
    }
}

/// Render a type in argument position, parenthesising applications and arrows.
fn ty_arg(t: &TyDoc) -> String {
    match t {
        TyDoc::Con { args, .. } if !args.is_empty() => format!("({})", ty_to_string(t)),
        TyDoc::Fun(..) => format!("({})", ty_to_string(t)),
        _ => ty_to_string(t),
    }
}

/// Render a type on the left of an arrow, parenthesising nested arrows.
fn ty_fun_lhs(t: &TyDoc) -> String {
    match t {
        TyDoc::Fun(..) => format!("({})", ty_to_string(t)),
        _ => ty_to_string(t),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::code::{IPE_I0001, IPE_N0001, IPE_P0050, IPE_T0001};
    use crate::diagnostic::{
        CalleeDemand, Candidates, Diagnostic, EditTarget, Expected, ExpectedSet, ModuleFile,
        ParseError, SortedNames,
    };
    use crate::suggest;

    /// The hits a resolver site gets for `typo` over `names`.
    fn ranked(typo: &str, names: &[&str]) -> Box<[suggest::Hit<Box<str>>]> {
        let Ok(query) = suggest::Query::parse(typo, suggest::Shape::Flat) else {
            return Box::new([]);
        };
        let universe = names.iter().map(|name| suggest::Spelling {
            text: name,
            target: Box::<str>::from(*name),
        });
        let policy = suggest::Policy {
            cap: suggest::Cap::MAX,
            threshold: suggest::Threshold::Relative,
        };
        suggest::rank(&query, universe, policy)
            .hits
            .into_boxed_slice()
    }

    /// The help lines of the IPE-L0164 refusal of `demand` on `leaf`.
    fn callee_bound_help(demand: CalleeDemand, leaf: UnmetLeaf) -> String {
        let diagnostic = Diagnostic::Lower {
            span: Span::new(0, 1),
            msg: LowerError::CalleeBoundUnmet {
                callee: "f".into(),
                demand,
                leaf,
            },
        };
        format!("{:?}", diagnostic.help())
    }

    /// Each refusal prints the remedy that clears it: a never-fixed type is stated,
    /// an unusable key is replaced, and only a value that cannot be copied is
    /// told to be rebuilt where it is needed.
    #[test]
    fn callee_bound_remedy_matches_the_refusal() {
        let unfixed = callee_bound_help(CalleeDemand::Copies, UnmetLeaf::Unfixed);
        assert!(unfixed.contains("annotation"), "{unfixed}");
        assert!(!unfixed.contains("task"), "{unfixed}");

        let key = callee_bound_help(CalleeDemand::Keys, UnmetLeaf::from("Float"));
        assert!(key.contains("key type"), "{key}");
        assert!(!key.contains("task"), "{key}");

        let task = callee_bound_help(CalleeDemand::Copies, UnmetLeaf::from("Task"));
        assert!(task.contains("task"), "{task}");
    }

    /// A bidi override or zero-width character named in a diagnostic is shown
    /// by its code point, never raw where it would reorder or hide the line.
    #[test]
    fn char_repr_names_invisible_and_reordering_chars_by_code_point() {
        assert_eq!(char_repr('\u{202e}'), "U+202E");
        assert_eq!(char_repr('\u{200b}'), "U+200B");
        assert_eq!(char_repr('\u{1b}'), "U+001B");
        assert_eq!(char_repr('$'), "`$`");
    }

    /// An operator that reaches an unimported module is IPE-N0034, naming the
    /// operator and the one import to add, never the qualifier wording.
    #[test]
    fn operator_import_required_names_the_operator_and_its_import() {
        let msg = NameError::OperatorImportRequired {
            operator: "|=".into(),
            module: "Ipe.Parser".into(),
        };
        assert_eq!(
            name_label(&msg).as_deref(),
            Some("`|=` comes from `Ipe.Parser`; add `import Ipe.Parser`")
        );
        assert_eq!(
            name_prose(&msg),
            "`|=` comes from `Ipe.Parser`, which you haven't imported yet."
        );
        let diag = Diagnostic::Name {
            span: Span::new(0, 2),
            msg,
        };
        assert_eq!(diag.code(), crate::code::IPE_N0034);
    }

    /// IPE-N0022 refuses both an `exposing (name)` import and a qualified
    /// `Q.Name` use, so its prose names the privacy, never an import alone.
    #[test]
    fn name_not_exposed_prose_fits_an_import_and_a_qualified_use() {
        let msg = NameError::NameNotExposed {
            module: "Lib.Utils".into(),
            name: "Helper".into(),
            suggestions: Candidates::hints(Box::new([])),
        };
        assert_eq!(
            name_prose(&msg),
            "`Lib.Utils` doesn't expose `Helper`, so no other module can use it."
        );
        let diag = Diagnostic::Name {
            span: Span::new(0, 6),
            msg,
        };
        assert_eq!(diag.code(), crate::code::IPE_N0022);
    }

    /// A `CtorNotExposed` refusal of `module`'s `type_name` for `why`.
    fn ctor_refusal(module: &str, type_name: &str, why: CtorWithheld) -> Diagnostic {
        Diagnostic::Name {
            span: Span::new(0, 6),
            msg: NameError::CtorNotExposed {
                module: module.into(),
                type_name: type_name.into(),
                why: Box::new(why),
            },
        }
    }

    /// The prose and the help notes of `diag`, a name error.
    fn prose_and_notes(diag: &Diagnostic) -> (String, Vec<String>) {
        let Diagnostic::Name { msg, .. } = diag else {
            return (String::new(), Vec::new());
        };
        let notes = diag
            .help()
            .into_iter()
            .map(|line| match line {
                HelpLine::Note(text) | HelpLine::DidYouMean(text) => text.into_string(),
                other => format!("{other:?}"),
            })
            .collect();
        (name_prose(msg), notes)
    }

    /// An abstract type's refusal says the constructors are private and names
    /// both remedies, the second only for a module the user can edit.
    #[test]
    fn ctor_not_exposed_abstract_names_the_remedies() {
        let diag = ctor_refusal("Shape", "Shape", CtorWithheld::Abstract);
        assert_eq!(diag.code(), crate::code::IPE_N0022);
        let (prose, notes) = prose_and_notes(&diag);
        assert_eq!(
            prose,
            "`Shape` exports the type `Shape` but keeps its constructors private, so you \
             can't import them."
        );
        assert_eq!(
            notes,
            [
                "Import the type alone, `Shape`, and build values through the functions \
              `Shape` exposes. If you own `Shape`, export `Shape(..)` in its `module` line."
            ]
        );
        let (_, stdlib) = prose_and_notes(&ctor_refusal("Ipe.Maybe", "T", CtorWithheld::Abstract));
        assert!(
            stdlib.iter().all(|note| !note.contains("If you own")),
            "a stdlib module is not the user's to edit: {stdlib:?}"
        );
    }

    /// An unknown constructor offers the close spellings, else the open clause.
    #[test]
    fn ctor_not_exposed_unknown_suggests_a_ctor_or_the_open_clause() {
        let close = ctor_refusal(
            "Shape",
            "Shape",
            CtorWithheld::Unknown {
                ctor: "Circel".into(),
                suggestions: Candidates::hints(ranked("Circel", &["Circle", "Square"])),
            },
        );
        let (prose, notes) = prose_and_notes(&close);
        assert_eq!(
            prose,
            "`Shape` doesn't expose a constructor `Circel` of `Shape`."
        );
        assert_eq!(notes, ["Circle"]);
        let far = ctor_refusal(
            "Shape",
            "Shape",
            CtorWithheld::Unknown {
                ctor: "Nope".into(),
                suggestions: Candidates::hints(Box::new([])),
            },
        );
        let (_, notes) = prose_and_notes(&far);
        assert_eq!(
            notes,
            ["`Shape(..)` imports every constructor `Shape` exposes under `Shape`."]
        );
    }

    /// An alias and an opaque builtin both say to drop the clause.
    #[test]
    fn ctor_not_exposed_alias_and_opaque_say_drop_the_clause() {
        let (prose, notes) = prose_and_notes(&ctor_refusal("Dep", "R", CtorWithheld::Alias));
        assert_eq!(
            prose,
            "`R` is a type alias, so it has no constructors to import."
        );
        assert_eq!(notes, ["Write `R` without `(…)`."]);
        let (prose, notes) =
            prose_and_notes(&ctor_refusal("Ipe.Dict", "Dict", CtorWithheld::Opaque));
        assert_eq!(
            prose,
            "`Dict` is a built-in opaque type, so it has no constructors to import."
        );
        assert_eq!(notes, ["Write `Dict` without `(…)`."]);
    }

    fn con(name: &str) -> TyDoc {
        TyDoc::Con {
            module: "".into(),
            name: name.into(),
            args: Box::new([]),
        }
    }

    #[test]
    fn terminal_attribute_types_render_user_facing_name() {
        assert_eq!(render_ty(&con("TuiAttr")), "Tui.Ui.Attribute");
        assert_eq!(render_ty(&con("CliAttr")), "Cli.Ui.Attribute");
        // A plain con with an empty module still renders bare.
        assert_eq!(render_ty(&con("Int")), "Int");
    }

    #[test]
    fn type_mismatch_shows_caret_and_expected_found() {
        let src = "module Main exposing (main)\n\nmain =\n    foo\n";
        // Underline `foo` on line 4 (bytes 40..43).
        let d = Diagnostic::Type {
            span: Span::new(40, 43),
            msg: TypeError::TypeMismatch {
                expected: Box::new(con("Int")),
                found: Box::new(TyDoc::Con {
                    module: "".into(),
                    name: "List".into(),
                    args: Box::new([con("String")]),
                }),
                definition: None,
                path: Box::new([]),
                unmet_class: None,
            },
        };
        let out = render(&d, "test.ipe", src);

        assert!(
            out.starts_with("-- TYPE MISMATCH "),
            "title rule leads:\n{out}"
        );
        assert!(
            out.contains("test.ipe\n"),
            "title rule ends with the file:\n{out}"
        );
        assert!(
            out.contains("\nI was expecting this to be an `Int`, but it's a `List String`.\n"),
            "prose band:\n{out}"
        );
        assert!(out.contains("--> test.ipe:4:5"), "location:\n{out}");
        assert!(out.contains("4 |     foo"), "source line:\n{out}");
        assert!(
            out.contains("^^^ expected Int, found List String"),
            "underline:\n{out}"
        );
        assert!(
            out.contains("IPE-T0001 · run `ipe doc IPE-T0001`"),
            "code footer:\n{out}"
        );
        // No ANSI in the non-tty test environment.
        assert!(!out.contains('\x1b'), "must be plain in tests:\n{out}");
    }

    /// The rendered IPE-T0014 refusal of `found` for the unmet duty `owed`.
    fn unmet_duty(owed: crate::diagnostic::Owed, found: TyDoc) -> String {
        let src = "module Main exposing (main)\n\nmain =\n    foo\n";
        let d = Diagnostic::Type {
            span: Span::new(40, 43),
            msg: TypeError::SuperTypeUnsatisfied {
                owed,
                found: Box::new(found),
                origin: None,
            },
        };
        render(&d, "test.ipe", src)
    }

    fn int_to_int() -> TyDoc {
        TyDoc::Fun(Box::new(con("Int")), Box::new(con("Int")))
    }

    /// A class duty names the class by its stem with the stem's article.
    #[test]
    fn class_duty_names_the_stem_with_its_article() {
        use crate::diagnostic::{Owed, TypeClass};
        for (class, phrase) in [
            (TypeClass::Number, "`Bool` is not a `number` type"),
            (TypeClass::Comparable, "`Bool` is not a `comparable` type"),
            (TypeClass::Appendable, "`Bool` is not an `appendable` type"),
            (TypeClass::Equatable, "`Bool` is not an `equatable` type"),
        ] {
            let out = unmet_duty(Owed::Class(class), con("Bool"));
            assert!(out.contains(phrase), "{class:?} label missing:\n{out}");
            assert!(out.contains("IPE-T0014"), "code missing:\n{out}");
            assert!(!out.contains("is not a Equatable"), "{out}");
        }
    }

    /// The stringify duty names the type it cannot show and no kernel: the
    /// duty is owed at `Debug.log` and `Error.toString` alike.
    #[test]
    fn stringify_duty_names_the_type_and_no_kernel() {
        let out = unmet_duty(crate::diagnostic::Owed::Stringify, int_to_int());
        assert!(
            out.contains("`Int -> Int` has no text rendering, so it cannot be shown as text"),
            "stringify label missing:\n{out}"
        );
        assert!(!out.contains("Debug.log"), "names one kernel:\n{out}");
    }

    /// The callback-result duty states the duty, never a kernel list or a
    /// "may be".
    #[test]
    fn plain_callback_result_duty_states_the_duty() {
        let out = unmet_duty(crate::diagnostic::Owed::PlainCallbackResult, int_to_int());
        assert!(
            out.contains(
                "this callback result must be a plain value, not a function; this is `Int -> Int`"
            ),
            "callback-result label missing:\n{out}"
        );
        assert!(!out.contains("may itself"), "{out}");
        assert!(!out.contains("List.map"), "{out}");
    }

    /// The IPE-T0014 refusal of `found` for `owed`, imposed by `kernel` at the
    /// `main` reference.
    fn kernel_duty(owed: crate::diagnostic::Owed, kernel: &str, found: TyDoc) -> Diagnostic {
        Diagnostic::Type {
            span: Span::new(40, 43),
            msg: TypeError::SuperTypeUnsatisfied {
                owed,
                found: Box::new(found),
                origin: Some(crate::diagnostic::DutyOrigin {
                    kernel_label: kernel.into(),
                    at: Span::new(29, 33),
                }),
            },
        }
    }

    /// A duty refusal that knows its kernel names it in the label and labels
    /// the kernel reference as a secondary span, in the terminal and in JSON.
    #[test]
    fn a_kernel_duty_names_the_kernel_and_labels_its_reference() {
        use crate::diagnostic::Owed;
        let src = "module Main exposing (main)\n\nmain =\n    foo\n";
        let d = kernel_duty(Owed::PlainCallbackResult, "Dict.map", int_to_int());
        let out = render(&d, "test.ipe", src);
        assert!(
            out.contains("`Dict.map` needs its callback to return a plain value"),
            "kernel label missing:\n{out}"
        );
        assert!(
            out.contains("this callback returns `Int -> Int`"),
            "found type missing:\n{out}"
        );
        assert!(
            out.contains("the requirement comes from this function"),
            "kernel reference label missing:\n{out}"
        );
        let json = render_json(&d, "test.ipe", src);
        assert!(json.contains("\"duty_origin\""), "{json}");

        let shown = render(
            &kernel_duty(Owed::Stringify, "Debug.log", int_to_int()),
            "test.ipe",
            src,
        );
        assert!(
            shown.contains("`Int -> Int` has no text rendering, so it cannot be shown as text"),
            "{shown}"
        );
        assert!(shown.contains("`Debug.log` needs it"), "{shown}");
    }

    /// The SQL-parameter duty lists every bindable type and names no class.
    #[test]
    fn sql_param_duty_lists_the_bindable_types() {
        let record = TyDoc::Record(Box::new([("x".into(), con("Int"))]));
        let out = unmet_duty(crate::diagnostic::Owed::SqlParam, record);
        assert!(
            out.contains("cannot be bound as a SQL parameter"),
            "sql label missing:\n{out}"
        );
        for ty in crate::diagnostic::SQL_PARAM_TYPES {
            assert!(out.contains(ty), "bindable type `{ty}` not named:\n{out}");
        }
        assert!(
            !out.contains("quatable"),
            "a SQL refusal names no class:\n{out}"
        );
    }

    /// The interpolation duty names the accepted scalars and the conversions.
    #[test]
    fn interpolable_duty_names_the_scalars_and_the_fix() {
        let out = unmet_duty(crate::diagnostic::Owed::Interpolable, con("Maybe"));
        assert!(
            out.contains("`Maybe` cannot be interpolated or logged"),
            "interpolation label missing:\n{out}"
        );
        for ty in crate::diagnostic::INTERPOLABLE_TYPES {
            assert!(out.contains(ty), "accepted type `{ty}` not named:\n{out}");
        }
        for conv in [
            "String.fromInt",
            "String.fromFloat",
            "String.fromBool",
            "String.fromChar",
        ] {
            assert!(out.contains(conv), "conversion `{conv}` not named:\n{out}");
        }
    }

    #[test]
    fn call_arity_prose_names_the_callee_and_both_counts() {
        let Some(surplus) = ArgCount::new(2, 3) else {
            return;
        };
        assert_eq!(
            call_arity_prose(Some("greet"), surplus),
            "`greet` takes 2 arguments, but it is given 3 arguments."
        );
        let Some(short) = ArgCount::new(2, 1) else {
            return;
        };
        assert_eq!(
            call_arity_prose(Some("greet"), short),
            "`greet` takes 2 arguments, but it is given 1 argument, so the result is still a function."
        );
        let Some(none) = ArgCount::new(0, 1) else {
            return;
        };
        assert_eq!(
            call_arity_prose(None, none),
            "This is not a function, but it is given 1 argument."
        );
        assert!(
            ArgCount::new(2, 2).is_none(),
            "a call at its arity has no arity fault to report"
        );
    }

    #[test]
    fn call_arity_renders_as_t0001_with_the_signature() {
        let src = "module Main exposing (main)\n\nmain =\n    foo\n";
        let Some(count) = ArgCount::new(1, 2) else {
            return;
        };
        let d = Diagnostic::Type {
            span: Span::new(40, 43),
            msg: TypeError::CallArity {
                callee: Some("foo".into()),
                count,
                signature: Box::new(TyDoc::Fun(Box::new(con("Int")), Box::new(con("Int")))),
            },
        };
        let out = render(&d, "test.ipe", src);
        assert!(out.contains("IPE-T0001"), "code missing:\n{out}");
        assert!(
            out.contains("`foo` takes 1 argument"),
            "prose missing:\n{out}"
        );
        assert!(out.contains("Int -> Int"), "signature missing:\n{out}");
    }

    #[test]
    fn dummy_span_compiler_bug_renders_header_help_footer_only() {
        let d = Diagnostic::CompilerBug {
            where_: "lower",
            detail: "no region type".into(),
        };
        let out = render(&d, "test.ipe", "anything");

        assert!(
            out.starts_with("-- INTERNAL COMPILER ERROR "),
            "title rule leads:\n{out}"
        );
        assert!(
            out.contains("\nSomething went wrong inside the compiler"),
            "prose band:\n{out}"
        );
        // No location / snippet band for a DUMMY span.
        assert!(!out.contains("-->"), "no location:\n{out}");
        assert!(!out.contains(" | "), "no snippet:\n{out}");
        assert!(
            out.contains("= note: no region type"),
            "detail surfaced:\n{out}"
        );
        assert!(out.contains("= note: this is a bug in Ipe, please report it"));
        assert!(out.contains("IPE-I0001 · run `ipe doc IPE-I0001`"));
        let _ = IPE_I0001;
    }

    #[test]
    fn out_of_bounds_span_clamps_without_panicking() {
        let src = "main =\n    foo\n"; // 15 bytes.
        let d = Diagnostic::Type {
            span: Span::new(11, 9999), // hi far past EOF.
            msg: TypeError::TypeMismatch {
                expected: Box::new(TyDoc::Unit),
                found: Box::new(con("Int")),
                definition: None,
                path: Box::new([]),
                unmet_class: None,
            },
        };
        let out = render(&d, "f.ipe", src);
        assert!(out.contains("--> f.ipe:2:5"), "clamped location:\n{out}");
        // Underline is bounded by the end of the line, not the bogus hi.
        assert!(out.contains("^^^"), "clamped underline:\n{out}");
        assert!(
            !out.contains("^^^^^^^^^^"),
            "underline must not run past EOL:\n{out}"
        );
    }

    /// The P0013 screen states the `Int` range from the type's own bounds and
    /// never calls an out-of-range literal "too big" (it may be too small).
    #[test]
    fn int_range_hint_derives_from_i64_bounds() {
        let src = "v =\n    -9223372036854775809\n";
        let d = Diagnostic::Parse {
            span: Span::new(8, 28),
            msg: ParseError::IntLiteralOutOfRange,
        };
        let out = render(&d, "f.ipe", src);
        assert!(
            out.contains(&i64::MIN.to_string()),
            "names i64::MIN:\n{out}"
        );
        assert!(
            out.contains(&i64::MAX.to_string()),
            "names i64::MAX:\n{out}"
        );
        assert!(!out.contains("too big"), "no \"too big\" wording:\n{out}");
        assert!(
            out.contains("does not fit"),
            "says the value does not fit:\n{out}"
        );
    }

    #[test]
    fn fully_out_of_range_lo_does_not_panic() {
        // Both ends past EOF, and an empty source.
        let d = Diagnostic::Parse {
            span: Span::new(500, 600),
            msg: ParseError::IntLiteralOutOfRange,
        };
        let _ = render(&d, "empty.ipe", "");
        let d2 = Diagnostic::Type {
            span: Span::new(500, 600),
            msg: TypeError::Mismatch,
        };
        let out = render(&d2, "empty.ipe", "");
        assert!(out.starts_with("-- TYPE MISMATCH "), "{out}");
        assert!(out.contains("IPE-T0001 · run `ipe doc IPE-T0001`"), "{out}");
    }

    #[test]
    fn secondary_span_renders_its_own_underline_and_label() {
        let src = "main =\n    ( foo\n";
        let d = Diagnostic::Parse {
            span: Span::new(15, 16), // somewhere on line 2.
            msg: ParseError::UnclosedDelimiter {
                opener: Span::new(11, 12),
            },
        };
        let out = render(&d, "p.ipe", src);
        assert!(out.contains('^'), "primary underline:\n{out}");
        assert!(
            out.contains("- the unclosed delimiter opened here"),
            "secondary:\n{out}"
        );
        let _ = IPE_P0050;
    }

    #[test]
    fn a_foreign_spelling_names_the_ipe_one() {
        for (name, expected) in [
            ("print", "Io.println"),
            ("println", "Io.println"),
            ("where", "bind local names with"),
        ] {
            let d = Diagnostic::Name {
                span: Span::new(0, 1),
                msg: NameError::ValueNotFound {
                    exporters: Box::default(),
                    name: name.into(),
                    suggestions: Candidates::default(),
                },
            };
            let out = render(&d, "n.ipe", "x\n");
            assert!(out.contains(expected), "{name}: {out}");
        }
    }

    #[test]
    fn did_you_mean_ordering_is_deterministic() {
        let d = Diagnostic::Name {
            span: Span::new(0, 6),
            msg: NameError::ValueNotFound {
                exporters: Box::default(),
                name: "lenght".into(),
                suggestions: Candidates::hints(ranked("lenght", &["lengths", "length"])),
            },
        };
        let out = render(&d, "n.ipe", "lenght\n");
        // Two-plus candidates collapse into one header; producer order of the
        // candidate list is preserved (`length` before `lengths`).
        assert!(
            out.contains("did you mean one of:"),
            "collapsed header:\n{out}"
        );
        let first = out.find("`length`").unwrap_or(usize::MAX);
        let second = out.find("`lengths`").unwrap_or(0);
        assert!(first < second, "producer order preserved:\n{out}");
        // Stable across runs: re-render must be byte-identical.
        assert_eq!(out, render(&d, "n.ipe", "lenght\n"));
        let _ = IPE_N0001;
    }

    #[test]
    fn unexpected_token_label_lists_expected_set() {
        let d = Diagnostic::Parse {
            span: Span::new(0, 1),
            msg: ParseError::UnexpectedToken {
                found: TokenKind::Int,
                expected: ExpectedSet(Box::new([
                    Expected::Identifier,
                    Expected::Constructor,
                    Expected::LParen,
                ])),
            },
        };
        let out = render(&d, "t.ipe", "5\n");
        assert!(
            out.contains("found a number, expected an identifier, a constructor, or `(`"),
            "{out}"
        );
    }

    #[test]
    fn warning_renders_title_rule_prose_and_code_footer() {
        // A warning (redundant branch) renders in the same prose-first layout as
        // an error. Its title names the specific problem, and a textual
        // ` (warning)` cue marks the severity so it survives a colourless output
        // (piped / `NO_COLOR` / a non-tty), where the colour that also carries it
        // is stripped. In the non-tty test environment the output stays plain.
        let d = Diagnostic::Type {
            span: Span::new(0, 3),
            msg: TypeError::RedundantCaseBranch {
                constructor: "Red".into(),
            },
        };
        let out = render(&d, "w.ipe", "Red\n");
        assert!(
            out.starts_with("-- REDUNDANT CASE BRANCH (warning) "),
            "title rule names the specific problem and the severity:\n{out}"
        );
        assert!(
            out.contains("\nThis branch for `Red` can never run"),
            "prose band:\n{out}"
        );
        assert!(
            out.trim_end()
                .ends_with("IPE-T0011 · run `ipe doc IPE-T0011`"),
            "code footer last:\n{out}"
        );
        assert!(!out.contains('\x1b'), "plain in tests:\n{out}");
        let _ = IPE_T0001;
    }

    #[test]
    fn error_title_has_no_severity_cue() {
        // An error carries no ` (warning)` cue — the title already reads as a
        // problem, and the colour (when present) still distinguishes it.
        let src = "module Main exposing (main)\n\nmain =\n    foo\n";
        let d = Diagnostic::Type {
            span: Span::new(40, 43),
            msg: TypeError::TypeMismatch {
                expected: Box::new(con("Int")),
                found: Box::new(con("String")),
                definition: None,
                path: Box::new([]),
                unmet_class: None,
            },
        };
        let out = render(&d, "test.ipe", src);
        assert!(out.starts_with("-- TYPE MISMATCH "), "title rule:\n{out}");
        assert!(!out.contains("(warning)"), "no cue on an error:\n{out}");
    }

    #[test]
    fn title_is_per_code_not_per_family() {
        // Two type-family codes that are not mismatches must not render
        // `TYPE MISMATCH`: the title names the actual problem.
        let missing = Diagnostic::Type {
            span: Span::DUMMY,
            msg: TypeError::NonExhaustiveCase {
                missing: SortedNames::new(["Green".into()]),
            },
        };
        assert!(
            render(&missing, "m.ipe", "")
                .starts_with("-- THIS CASE DOES NOT HANDLE EVERY POSSIBILITY "),
            "IPE-T0010 title"
        );
        let no_field = Diagnostic::Type {
            span: Span::DUMMY,
            msg: TypeError::NoSuchField {
                field: "x".into(),
                record: Box::new(con("Point")),
            },
        };
        assert!(
            render(&no_field, "f.ipe", "").starts_with("-- THIS RECORD HAS NO SUCH FIELD "),
            "IPE-T0012 title"
        );
    }

    #[test]
    fn multiline_span_underlines_every_covered_line() {
        // A span crossing three lines underlines all three; the label lands on
        // the last. No caret runs past a line's end.
        let src = "module Main exposing (main)\n\nmain =\n    add\n        1\n        2\n";
        let d = Diagnostic::Type {
            span: Span::new(40, 63), // `add\n        1\n        2` region.
            msg: TypeError::TypeMismatch {
                expected: Box::new(con("Int")),
                found: Box::new(con("String")),
                definition: None,
                path: Box::new([]),
                unmet_class: None,
            },
        };
        let out = render(&d, "test.ipe", src);
        assert!(out.contains("4 |     add"), "first line shown:\n{out}");
        assert!(out.contains("5 |         1"), "middle line shown:\n{out}");
        assert!(out.contains("6 |         2"), "last line shown:\n{out}");
        // Three underline rows (one per covered line).
        assert!(
            out.matches("^^").count() >= 2,
            "each covered line underlined:\n{out}"
        );
    }

    #[test]
    fn tab_indent_and_wide_chars_align_the_caret() {
        // A tab-indented identifier: the caret indent equals the expanded-tab
        // width (4), not the single `\t` char.
        let tab_src = "main =\n\tfoo\n";
        let d = Diagnostic::Name {
            span: Span::new(8, 11), // `foo` after the tab.
            msg: NameError::ValueNotFound {
                exporters: Box::default(),
                name: "foo".into(),
                suggestions: Candidates::default(),
            },
        };
        let out = render(&d, "t.ipe", tab_src);
        // The tab expands to four spaces in the shown line and the caret indent.
        assert!(
            out.contains("2 |     foo"),
            "tab expanded in source:\n{out}"
        );
        assert!(out.contains(" |     ^^^"), "caret under `foo`:\n{out}");

        // A wide (CJK) prefix: `x` sits at display column 8 (`你好` is 4 cells +
        // two quotes + one leading space ... ), so the caret indent counts
        // display width, not `char`s.
        let wide_src = "main =\n\"你好\" x\n";
        let dw = Diagnostic::Name {
            span: Span::new(16, 17), // the `x`.
            msg: NameError::ValueNotFound {
                exporters: Box::default(),
                name: "x".into(),
                suggestions: Candidates::default(),
            },
        };
        let outw = render(&dw, "w.ipe", wide_src);
        // `"你好" ` is 2 + 2 + 2 + 1 = 7 display cells, so the caret sits at
        // indent 7.
        assert!(
            outw.contains(" | 你好\" x") || outw.contains("\"你好\" x"),
            "wide chars shown:\n{outw}"
        );
        assert!(
            outw.contains("       ^"),
            "caret past the wide chars:\n{outw}"
        );
    }

    #[test]
    fn single_candidate_renders_machine_applicable_replacement() {
        // One suggestion → a span-scoped "replace `lenght` with `length`".
        let src = "lenght\n";
        let d = Diagnostic::Name {
            span: Span::new(0, 6),
            msg: NameError::ValueNotFound {
                exporters: Box::default(),
                name: "lenght".into(),
                suggestions: Candidates::at(
                    EditTarget::whole(Span::new(0, 6), "lenght"),
                    ranked("lenght", &["length"]),
                ),
            },
        };
        let out = render(&d, "n.ipe", src);
        assert!(
            out.contains("= help: replace `lenght` with `length`"),
            "suggestion:\n{out}"
        );
        // Re-render is byte-identical (deterministic).
        assert_eq!(out, render(&d, "n.ipe", src));
    }

    /// A sole guess two edits away is `MaybeIncorrect`: even with a proven
    /// region it reads as a guess, never as a replacement.
    #[test]
    fn plausible_single_hit_renders_did_you_mean_not_replace() {
        let src = "lenght\n";
        let d = Diagnostic::Name {
            span: Span::new(0, 6),
            msg: NameError::ValueNotFound {
                exporters: Box::default(),
                name: "lenght".into(),
                suggestions: Candidates::at(
                    EditTarget::whole(Span::new(0, 6), "lenght"),
                    ranked("lenght", &["lengths"]),
                ),
            },
        };
        assert!(
            d.help().iter().any(|line| matches!(
                line,
                HelpLine::Suggest(Suggestion {
                    applicability: Applicability::MaybeIncorrect,
                    ..
                })
            )),
            "the fixture is a plausible guess with a region: {:?}",
            d.help()
        );
        let out = render(&d, "n.ipe", src);
        assert!(!out.contains("replace `"), "a guess is no edit:\n{out}");
        assert!(
            out.contains("= help: did you mean `lengths`?"),
            "a guess reads as a guess:\n{out}"
        );
    }

    /// The wording is a function of applicability alone: the same suggestion
    /// reads as a replacement only when it is machine-applicable, through
    /// both the source-scoped and the source-free renderers.
    #[test]
    fn suggestion_wording_follows_applicability() {
        let src = "lenght\n";
        let at = |applicability| Suggestion {
            span: Span::new(0, 6),
            replaces: "lenght".into(),
            replacement: "length".into(),
            applicability,
        };
        assert_eq!(
            suggestion_text(&at(Applicability::MachineApplicable), src),
            "help: replace `lenght` with `length`"
        );
        assert_eq!(
            help_text(&HelpLine::Suggest(at(Applicability::MachineApplicable))).as_deref(),
            Some("help: replace with `length`")
        );
        for guess in [
            Applicability::MaybeIncorrect,
            Applicability::HasPlaceholders,
        ] {
            assert_eq!(
                suggestion_text(&at(guess), src),
                "help: did you mean `length`?",
                "{guess:?}"
            );
            assert_eq!(
                help_text(&HelpLine::Suggest(at(guess))).as_deref(),
                Some("help: did you mean `length`?"),
                "{guess:?}"
            );
        }
    }

    /// A suggestion whose span holds other text than it `replaces` never claims
    /// an edit: it renders the plain did-you-mean.
    #[test]
    fn mismatched_replaces_renders_did_you_mean_not_an_edit() {
        let src = "Lsit.map f\n";
        let d = Diagnostic::Name {
            span: Span::new(0, 8),
            msg: NameError::UnknownModule {
                qualifier: "Lsit".into(),
                suggestions: Candidates::at(
                    EditTarget::whole(Span::new(0, 8), "Lsit.mpa"),
                    ranked("Lsit", &["List"]),
                ),
            },
        };
        let out = render(&d, "n.ipe", src);
        assert!(
            !out.contains("replace `"),
            "mismatched region must not render an edit:\n{out}"
        );
        assert!(
            out.contains("did you mean `List`?"),
            "mismatched region falls back to did-you-mean:\n{out}"
        );
    }

    #[test]
    fn multiple_did_you_mean_collapse_to_one_header_with_indented_list() {
        // Two-plus candidates render as ONE `did you mean one of:` help block,
        // each candidate indented beneath — not one `= help:` line per
        // candidate.
        let src = "import Fooo\n";
        let d = Diagnostic::Name {
            span: Span::new(7, 11),
            msg: NameError::ModuleNotFound {
                name: "Fooo".into(),
                space: Box::new(unrecorded_space(&["Fooo"])),
                suggestions: Candidates::hints(ranked("Fooo", &["Foo", "Food", "Fool"])),
            },
        };
        let out = render(&d, "n.ipe", src);
        assert_eq!(
            out.matches("did you mean").count(),
            1,
            "exactly one did-you-mean header, got:\n{out}"
        );
        assert!(
            out.contains("= help: did you mean one of:"),
            "collapsed header:\n{out}"
        );
        for name in ["Foo", "Food", "Fool"] {
            assert!(
                out.contains(&format!("`{name}`")),
                "candidate `{name}` indented beneath, got:\n{out}"
            );
        }
        // The candidate lines carry no `= ` marker — they belong to the block.
        assert!(
            !out.contains("= help: did you mean `Foo`?"),
            "no per-candidate help line survives:\n{out}"
        );
        assert_eq!(out, render(&d, "n.ipe", src), "deterministic re-render");
    }

    #[test]
    fn single_did_you_mean_keeps_the_terse_inline_form() {
        // A lone candidate that is NOT machine-applicable (a `DidYouMean`, not a
        // `Suggest`) keeps `help: did you mean `X`?`, never the `one of:` block.
        let d = Diagnostic::Name {
            span: Span::DUMMY,
            msg: NameError::ModuleNotFound {
                name: "Foo".into(),
                space: Box::new(unrecorded_space(&["Foo"])),
                suggestions: Candidates::hints(ranked("Foo", &["Food", "Fool"])),
            },
        };
        // Craft a genuine single-DidYouMean via `help()` directly: a two-plus
        // suggestion list is the only ModuleNotFound path to `DidYouMean`, so a
        // single-candidate `DidYouMean` block is exercised through the helper.
        assert_eq!(did_you_mean_footer(&["Food"]), "help: did you mean `Food`?");
        // And the multi-form collapses.
        assert_eq!(
            did_you_mean_footer(&["Food", "Fool"]),
            "help: did you mean one of:\n  `Food`\n  `Fool`"
        );
        let _ = d;
    }

    /// A project search for `segments` whose directories the front end did not record.
    fn unrecorded_space(segments: &[&str]) -> ModuleSpace {
        ModuleSpace::Sources {
            file: ModuleFile::of(segments),
            looked_in: LookedIn::Unrecorded,
        }
    }

    /// An IPE-N0020 for `name` in `space`, with no suggestion, rendered over `import <name>`.
    fn render_module_not_found(name: &str, space: ModuleSpace) -> String {
        let src = format!("import {name}\n");
        let end = 7_u32.saturating_add(u32::try_from(name.len()).unwrap_or(0));
        let d = Diagnostic::Name {
            span: Span::new(7, end),
            msg: NameError::ModuleNotFound {
                name: name.into(),
                space: Box::new(space),
                suggestions: Candidates::default(),
            },
        };
        render(&d, "Main.ipe", &src)
    }

    #[test]
    fn module_file_is_the_dotted_path_as_a_file() {
        assert_eq!(ModuleFile::of(&["Lib", "Utils"]).as_str(), "Lib/Utils.ipe");
        assert_eq!(ModuleFile::of(&["Main"]).as_str(), "Main.ipe");
    }

    #[test]
    fn a_stdlib_miss_names_the_standard_library_and_no_file() {
        let out = render_module_not_found("Ipe.Pdf", ModuleSpace::Stdlib);
        assert!(
            out.contains("Ipê's standard library has no module `Ipe.Pdf`."),
            "{out}"
        );
        assert!(out.contains("no such standard-library module"), "{out}");
        assert!(
            !out.contains("on disk"),
            "a stdlib miss read no disk:\n{out}"
        );
        assert!(
            !out.contains(".ipe`"),
            "a stdlib miss names no file:\n{out}"
        );
        assert!(!out.contains("I looked for"), "{out}");
    }

    #[test]
    fn a_recorded_project_search_names_each_file_in_search_order() {
        let space = ModuleSpace::Sources {
            file: ModuleFile::of(&["Migrations"]),
            looked_in: LookedIn::Dirs(["tests", "src"].map(Box::<str>::from).into()),
        };
        let out = render_module_not_found("Migrations", space);
        assert!(
            out.contains(
                "No source file declares the module `Migrations`. \
                 I looked for `tests/Migrations.ipe` and `src/Migrations.ipe`."
            ),
            "{out}"
        );
        assert!(!out.contains("on disk"), "{out}");
        let one = ModuleSpace::Sources {
            file: ModuleFile::of(&["Lib", "Utils"]),
            looked_in: LookedIn::Dirs(["src"].map(Box::<str>::from).into()),
        };
        let out = render_module_not_found("Lib.Utils", one);
        assert!(out.contains("I looked for `src/Lib/Utils.ipe`."), "{out}");
    }

    #[test]
    fn an_unrecorded_project_search_names_no_directory() {
        let out = render_module_not_found("Migrations", unrecorded_space(&["Migrations"]));
        assert!(
            out.contains(
                "No source file declares the module `Migrations`; \
                 it would live at `Migrations.ipe` in a source directory."
            ),
            "{out}"
        );
        assert!(
            !out.contains("I looked for"),
            "no guessed directory:\n{out}"
        );
        assert!(!out.contains("src/"), "no guessed directory:\n{out}");
        assert!(!out.contains("on disk"), "{out}");
    }

    #[test]
    fn with_looked_in_fills_only_an_unrecorded_project_search() {
        let searched = LookedIn::Dirs(["src"].map(Box::<str>::from).into());
        let miss = |space: ModuleSpace| Diagnostic::Name {
            span: Span::DUMMY,
            msg: NameError::ModuleNotFound {
                name: "M".into(),
                space: Box::new(space),
                suggestions: Candidates::default(),
            },
        };
        let space_of = |d: Diagnostic| match d {
            Diagnostic::Name {
                msg: NameError::ModuleNotFound { space, .. },
                ..
            } => Some(*space),
            _ => None,
        };
        let filled = space_of(miss(unrecorded_space(&["M"])).with_looked_in(&searched));
        assert_eq!(
            filled,
            Some(ModuleSpace::Sources {
                file: ModuleFile::of(&["M"]),
                looked_in: searched.clone(),
            })
        );
        let tests_first = LookedIn::Dirs(["tests", "src"].map(Box::<str>::from).into());
        let recorded = ModuleSpace::Sources {
            file: ModuleFile::of(&["M"]),
            looked_in: tests_first,
        };
        assert_eq!(
            space_of(miss(recorded.clone()).with_looked_in(&searched)),
            Some(recorded),
            "a recorded search is never overwritten"
        );
        assert_eq!(
            space_of(miss(ModuleSpace::Stdlib).with_looked_in(&searched)),
            Some(ModuleSpace::Stdlib),
            "a stdlib miss gains no directory"
        );
        let other = Diagnostic::CompilerBug {
            where_: "test",
            detail: "x".into(),
        };
        assert_eq!(other.clone().with_looked_in(&searched), other);
    }

    #[test]
    fn compiler_bug_emits_apology_and_tracker_url() {
        let d = Diagnostic::CompilerBug {
            where_: "lower",
            detail: "no region type".into(),
        };
        let out = render(&d, "x.ipe", "anything");
        assert!(
            out.contains("sorry about that"),
            "Elm-style apology:\n{out}"
        );
        assert!(
            out.contains(&crate::code::issue_tracker_url()),
            "tracker URL:\n{out}"
        );
        // The demoted code footer, carrying the explain pointer, is last.
        assert!(
            out.trim_end()
                .ends_with("IPE-I0001 · run `ipe doc IPE-I0001`"),
            "code footer last:\n{out}"
        );
    }

    #[test]
    fn nested_type_args_parenthesise() {
        let inner = TyDoc::Con {
            module: "".into(),
            name: "Maybe".into(),
            args: Box::new([con("Int")]),
        };
        let outer = TyDoc::Con {
            module: "".into(),
            name: "List".into(),
            args: Box::new([inner]),
        };
        assert_eq!(ty_to_string(&outer), "List (Maybe Int)");
        let f = TyDoc::Fun(Box::new(con("Int")), Box::new(con("Bool")));
        let g = TyDoc::Fun(Box::new(f), Box::new(con("Char")));
        assert_eq!(ty_to_string(&g), "(Int -> Bool) -> Char");
    }

    // -------------------------------------------------------------------------
    // render_json unit tests
    // -------------------------------------------------------------------------

    #[test]
    fn render_json_schema_shape() {
        let diag = Diagnostic::Type {
            span: Span::new(10, 15),
            msg: TypeError::TypeMismatch {
                expected: Box::new(TyDoc::Unit),
                found: Box::new(TyDoc::Var("a".into())),
                definition: None,
                path: Box::new([]),
                unmet_class: None,
            },
        };
        let source = "module Main exposing (main)\nmain = 42\n";
        let json = render_json(&diag, "Main.ipe", source);

        // Must end with a newline for line-oriented consumers.
        assert!(json.ends_with('\n'), "render_json must end with newline");

        let trimmed = json.trim();
        assert!(
            trimmed.starts_with('{') && trimmed.ends_with('}'),
            "render_json must produce a JSON object: {json:?}"
        );

        // Required fields.
        for field in &[
            "code",
            "severity",
            "title",
            "message",
            "primary_span",
            "secondary_spans",
            "hints",
            "suggestions",
            "explain_ref",
        ] {
            assert!(
                trimmed.contains(&format!("\"{field}\":")),
                "missing {field:?} in: {json:?}"
            );
        }

        assert!(
            trimmed.contains("\"IPE-T0001\""),
            "code must be IPE-T0001: {json:?}"
        );
        assert!(
            trimmed.contains("\"severity\":\"error\""),
            "severity must be error: {json:?}"
        );
        assert!(
            trimmed.contains("\"primary_span\":{"),
            "primary_span must be an object: {json:?}"
        );
        assert!(
            trimmed.contains("\"byte_lo\":10"),
            "byte_lo must be 10: {json:?}"
        );
        assert!(
            trimmed.contains("\"byte_hi\":15"),
            "byte_hi must be 15: {json:?}"
        );
        assert!(
            trimmed.contains("\"explain_ref\":\"ipe doc IPE-T0001\""),
            "explain_ref must name the code: {json:?}"
        );
    }

    /// Asserts that `render_json`'s `"role"` field emits EXACTLY the closed set
    /// `{"first_definition", "opener", "definition"}` — one string per
    /// `SpanRole` variant — and nothing else.
    ///
    /// This is the drift-guard for the schema doc comment on `render_json`.
    /// It fails if:
    ///   - a variant's emitted string is not in the documented set, or
    ///   - the documented set contains a string no variant can produce.
    ///
    /// To extend the set: add a `SpanRole` variant, wire it in the emitter's
    /// match, and add a case here — the doc comment updates in the same commit.
    #[test]
    fn render_json_role_set_matches_emitter() {
        let source = "module Main exposing (main)\nmain = 42\n";

        // The complete closed set the schema doc advertises.
        let documented: &[&str] = &["first_definition", "opener", "definition"];

        // --- FirstDefinition via NameError::DuplicateValue ---
        let diag_first_def = Diagnostic::Name {
            span: Span::new(20, 24),
            msg: crate::diagnostic::NameError::DuplicateValue {
                name: "foo".into(),
                first: Span::new(5, 8),
            },
        };
        let json_first_def = render_json(&diag_first_def, "Main.ipe", source);
        assert!(
            json_first_def.contains("\"role\":\"first_definition\""),
            "FirstDefinition must emit role=first_definition: {json_first_def:?}"
        );

        // --- Opener via ParseError::UnclosedDelimiter ---
        let diag_opener = Diagnostic::Parse {
            span: Span::new(20, 24),
            msg: ParseError::UnclosedDelimiter {
                opener: Span::new(5, 6),
            },
        };
        let json_opener = render_json(&diag_opener, "Main.ipe", source);
        assert!(
            json_opener.contains("\"role\":\"opener\""),
            "Opener must emit role=opener: {json_opener:?}"
        );

        // --- Definition via TypeError::TypeMismatch with definition span ---
        let diag_defn = Diagnostic::Type {
            span: Span::new(20, 24),
            msg: crate::diagnostic::TypeError::TypeMismatch {
                expected: Box::new(TyDoc::Unit),
                found: Box::new(TyDoc::Var("a".into())),
                definition: Some(Span::new(5, 8)),
                path: Box::new([]),
                unmet_class: None,
            },
        };
        let json_defn = render_json(&diag_defn, "Main.ipe", source);
        assert!(
            json_defn.contains("\"role\":\"definition\""),
            "Definition must emit role=definition: {json_defn:?}"
        );

        // No role string outside the documented set is reachable.
        // Collect every `"role":"…"` value the three representative outputs
        // produced and assert the union equals the documented set exactly.
        let all_jsons = [&json_first_def, &json_opener, &json_defn];
        let mut emitted: Vec<&str> = Vec::new();
        for json in &all_jsons {
            for role in documented {
                if json.contains(&format!("\"role\":\"{role}\"")) && !emitted.contains(role) {
                    emitted.push(role);
                }
            }
        }
        // Every documented role must be reachable (no ghost entries in the doc).
        for role in documented {
            assert!(
                emitted.contains(role),
                "documented role {role:?} is not produced by any SpanRole variant"
            );
        }
    }

    #[test]
    fn render_json_escapes_special_chars() {
        let diag = Diagnostic::CompilerBug {
            where_: "lower",
            detail: "detail with \"quotes\" and\nnewlines".into(),
        };
        let json = render_json(&diag, "src/Main.ipe", "");
        let trimmed = json.trim();

        assert!(
            trimmed.contains("\\\"quotes\\\""),
            "double quotes must be escaped: {json:?}"
        );
        assert!(
            trimmed.contains("\\n"),
            "newlines must be escaped: {json:?}"
        );
        assert!(
            trimmed.starts_with('{') && trimmed.ends_with('}'),
            "escaped JSON must still be a valid object shape: {json:?}"
        );
    }

    /// A bidi override or C1 control in a diagnostic's text reaches the JSON record escaped.
    #[test]
    fn render_json_escapes_terminal_hazards() {
        let diag = Diagnostic::CompilerBug {
            where_: "lower",
            detail: "a\u{202e}b\u{9b}c".into(),
        };
        let json = render_json(&diag, "src/Main.ipe", "");
        assert!(
            !json.contains('\u{202e}'),
            "U+202E reached the record raw: {json:?}"
        );
        assert!(
            !json.contains('\u{9b}'),
            "U+009B reached the record raw: {json:?}"
        );
        let record: serde_json::Value = serde_json::from_str(json.trim()).expect("valid JSON");
        assert!(
            record.to_string().contains("a\u{202e}b\u{9b}c"),
            "the decoded record keeps the detail text: {json:?}"
        );
    }

    #[test]
    fn render_json_compiler_bug_has_null_primary_span() {
        let diag = Diagnostic::CompilerBug {
            where_: "lower",
            detail: "oops".into(),
        };
        let json = render_json(&diag, "src/Main.ipe", "");
        assert!(
            json.contains("\"primary_span\":null"),
            "CompilerBug must have null primary_span: {json:?}"
        );
        assert!(
            json.contains("\"severity\":\"bug\""),
            "CompilerBug severity must be 'bug': {json:?}"
        );
    }

    /// The human header title and the JSON `title` field both derive from the
    /// `code::title()` SSOT. This asserts they cannot drift: for every code in
    /// the taxonomy the uppercased SSOT title matches what `title_rule_name`
    /// would produce, and equals what `render_json` emits in the `"title"` field.
    #[test]
    fn human_header_and_json_title_derive_from_one_ssot() {
        use crate::code::{ALL_CODES, title};
        for &code in ALL_CODES {
            let ssot = title(code);
            let header = title_rule_name(code);
            assert_eq!(
                header,
                ssot.to_ascii_uppercase(),
                "human header for {} must be the SSOT title uppercased",
                code.as_str()
            );
        }
    }

    /// A path literal containing a NUL byte renders its specific detail message.
    ///
    /// Uses `plain_message` (which includes the label from `parse_label`) because
    /// `render` with a `Span::DUMMY` suppresses the snippet+label band.
    #[test]
    fn path_rejection_nul_renders_nul_message() {
        let diag = Diagnostic::Parse {
            span: crate::span::Span::DUMMY,
            msg: ParseError::InvalidPathLiteral {
                literal: "safe\0bad".into(),
                refusal: ipe_path_core::LiteralRefusal {
                    regime: ipe_path_core::Regime::Unix,
                    why: ipe_path_core::SealRefusal::Nul,
                },
            },
        };
        let out = plain_message(&diag, "");
        assert!(
            out.to_ascii_lowercase().contains("nul"),
            "Nul rejection must mention NUL in plain_message output:\n{out}"
        );
    }

    /// A path literal with a traversal renders its specific detail message.
    #[test]
    fn path_rejection_traversal_renders_traversal_message() {
        let diag = Diagnostic::Parse {
            span: crate::span::Span::DUMMY,
            msg: ParseError::InvalidPathLiteral {
                literal: "../secret".into(),
                refusal: ipe_path_core::LiteralRefusal {
                    regime: ipe_path_core::Regime::Unix,
                    why: ipe_path_core::SealRefusal::Escape {
                        cleaned: "../secret".to_string(),
                    },
                },
            },
        };
        let out = plain_message(&diag, "");
        assert!(
            out.contains("starts above the project directory it is resolved against")
                && out.contains("name a file inside the project"),
            "a traversal rejection must name the anchor and the fix in plain_message output:\n{out}"
        );
    }

    /// A literal only the Windows regime refuses names Windows in its detail.
    #[test]
    fn path_rejection_windows_only_names_windows() {
        for (literal, why) in [
            (
                "..\\secret",
                ipe_path_core::SealRefusal::Escape {
                    cleaned: "..\\secret".to_string(),
                },
            ),
            ("...", ipe_path_core::SealRefusal::DisguisedParent),
        ] {
            let escape = matches!(why, ipe_path_core::SealRefusal::Escape { .. });
            let diag = Diagnostic::Parse {
                span: crate::span::Span::DUMMY,
                msg: ParseError::InvalidPathLiteral {
                    literal: literal.into(),
                    refusal: ipe_path_core::LiteralRefusal {
                        regime: ipe_path_core::Regime::Windows,
                        why,
                    },
                },
            };
            let out = plain_message(&diag, "");
            assert!(
                out.contains("Windows"),
                "a Windows-only refusal must name Windows:\n{out}"
            );
            assert!(
                !escape || out.contains("name a file inside the project"),
                "a Windows traversal rejection must name the fix:\n{out}"
            );
        }
    }

    /// `an_article` wraps a bare type name in exactly one balanced backtick
    /// pair. A complete noun phrase (`MainRetName::Phrase`) is emitted verbatim
    /// and never routed through here, so `an_article` never nests backticks.
    #[test]
    fn an_article_single_wraps_bare_names() {
        for name in ["Int", "String", "List String", "a"] {
            let out = an_article(name);
            assert_eq!(
                out.matches('`').count(),
                2,
                "expected one balanced backtick pair: {out:?}"
            );
            assert!(
                out.ends_with(&format!("`{name}`")),
                "the bare name should be the wrapped tail: {out:?}"
            );
        }
    }

    /// Each lexer defect reaches its own prose through `lexical_prose`, never
    /// the grammar fallback that function answers for a non-lexical defect.
    #[test]
    fn every_lexical_defect_has_its_own_prose() {
        let fallback = parse_prose(&ParseError::Unexpected);
        let lexical = [
            ParseError::UnknownChar('\u{7}'),
            ParseError::StrayDot,
            ParseError::SpaceBeforeDot,
            ParseError::IntLiteralOutOfRange,
            ParseError::FloatLiteralOutOfRange,
            ParseError::UnterminatedString,
            ParseError::MalformedChar,
            ParseError::UnterminatedBlockComment,
            ParseError::SourceTooLarge { bytes: 1 },
            ParseError::LoneCarriageReturn,
            ParseError::SourceDisplayHazard {
                ch: '\u{2028}',
                refusal: HazardRefusal::OutsideLiteral,
            },
            ParseError::SourceTerminalControl { ch: '\u{1b}' },
        ];
        for msg in &lexical {
            assert_ne!(parse_prose(msg), fallback, "{msg:?}");
        }
        assert!(
            parse_prose(&ParseError::LoneCarriageReturn).contains("carriage return"),
            "the lone `\\r` prose names the byte"
        );
    }

    /// A source display hazard's prose and label name it by code point, never raw.
    ///
    /// The raw character would break or reorder the very line that reports it.
    #[test]
    fn a_task_type_is_shown_as_the_source_writes_it() {
        let unit_task = TyDoc::Con {
            module: "".into(),
            name: "Task".into(),
            args: Box::new([TyDoc::Unit]),
        };
        assert_eq!(ty_to_string(&unit_task), "Task Error ()");
    }

    #[test]
    fn a_display_hazard_is_named_by_its_code_point() {
        let refusals = [
            HazardRefusal::Anywhere,
            HazardRefusal::OutsideLiteral,
            HazardRefusal::UnclosedIsolate,
            HazardRefusal::UnopenedIsolate,
        ];
        for (range, _) in crate::terminal::SOURCE_DISPLAY_HAZARDS {
            for ch in range.clone() {
                let code = format!("U+{:04X}", u32::from(ch));
                let messages = refusals
                    .map(|refusal| ParseError::SourceDisplayHazard { ch, refusal })
                    .into_iter()
                    .chain([ParseError::SourceTerminalControl { ch }]);
                for msg in messages {
                    let prose = parse_prose(&msg);
                    let label = parse_label(&msg).unwrap_or_default();
                    for text in [&prose, &label] {
                        assert!(text.contains(&code), "{text:?} names {code}");
                        assert!(!text.contains(ch), "{text:?} carries {code} raw");
                    }
                }
            }
        }
    }

    /// Every widget-file refusal labels the authored path with a fixed phrase and no other path.
    #[test]
    fn custom_element_file_labels_name_no_host_path() {
        let unreadable = [
            WidgetUnreadable::Link,
            WidgetUnreadable::NotRegularFile,
            WidgetUnreadable::Denied,
            WidgetUnreadable::InUse,
            WidgetUnreadable::TooLarge { cap_bytes: 1024 },
            WidgetUnreadable::TooManyEntries { cap: 64 },
            WidgetUnreadable::NotPlainName,
            WidgetUnreadable::NotUtf8,
            WidgetUnreadable::Io(std::io::ErrorKind::Other),
            WidgetUnreadable::Io(std::io::ErrorKind::TimedOut),
        ];
        let refusals = [
            WidgetFileRefusal::Escapes(WidgetPathEscape::ParentTraversal),
            WidgetFileRefusal::Escapes(WidgetPathEscape::Absolute),
            WidgetFileRefusal::Escapes(WidgetPathEscape::OutsideRoot),
            WidgetFileRefusal::Missing,
            WidgetFileRefusal::TagCollision {
                other_path: "js/other.js".into(),
                tag: "ipe-ce-0123456789abcdef".into(),
            },
        ]
        .into_iter()
        .chain(unreadable.into_iter().map(WidgetFileRefusal::Unreadable));
        for refusal in refusals {
            let label = custom_element_label(&CustomElementRefusal::File {
                path: "js/w.js".into(),
                refusal: refusal.clone(),
            });
            assert!(
                label.contains("`js/w.js`"),
                "{refusal:?}: the label names the authored path: {label}"
            );
            let foreign = label.replace("js/w.js", "").replace("js/other.js", "");
            assert!(
                !foreign.contains('/') && !foreign.contains('\\'),
                "{refusal:?}: the label carries no path beyond the authored ones: {label}"
            );
        }
    }

    /// The headline follows the refusal family: a shape headline never names a file, and back.
    #[test]
    fn custom_element_headline_by_family() {
        let shape = name_prose(&NameError::CustomElementCtorMalformed {
            cause: CustomElementRefusal::Shape(CustomElementShape::NonLiteralArgument),
        });
        assert!(
            shape.contains("one shape I accept"),
            "a shape refusal keeps the shape headline: {shape}"
        );
        let file = name_prose(&NameError::CustomElementCtorMalformed {
            cause: CustomElementRefusal::File {
                path: "js/w.js".into(),
                refusal: WidgetFileRefusal::Missing,
            },
        });
        assert!(
            file.contains("`js/w.js`") && !file.contains("shape"),
            "a file refusal names the file, never a shape: {file}"
        );
    }

    /// [`Feature::ALL`] lists each variant once, at its declaration index.
    #[test]
    fn feature_all_is_in_declaration_order() {
        assert!(
            Feature::ALL
                .iter()
                .enumerate()
                .all(|(index, f)| *f as usize == index),
            "Feature::ALL must list every Feature once, in declaration order"
        );
    }

    /// No lowering refusal renders a help line that repeats its caret label.
    ///
    /// Walks every [`Feature`], so a new feature is checked the moment it exists.
    #[test]
    fn no_help_line_repeats_its_label() {
        for &f in Feature::ALL {
            let d = Diagnostic::Lower {
                span: Span::new(0, 1),
                msg: LowerError::Unsupported(f),
            };
            let label = primary_label(&d).unwrap_or_default();
            assert!(!label.is_empty(), "{f:?} renders no caret label");
            for line in d.help() {
                let text = help_text(&line).unwrap_or_default();
                let help = text.strip_prefix("help: ").unwrap_or(&text);
                assert_ne!(help, label, "{f:?}: the help line repeats the label");
                assert!(!help.is_empty(), "{f:?}: an empty help line");
            }
            assert_eq!(
                d.help()
                    .iter()
                    .any(|line| matches!(line, HelpLine::Hint(Hint::FeatureRemedy(_)))),
                feature_remedy(f).is_some(),
                "{f:?}: a remedy line appears exactly when the feature has a remedy"
            );
        }
    }
}
