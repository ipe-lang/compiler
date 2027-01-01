//! File-based render-golden harness.
//!
//! Each test case renders a [`Diagnostic`] against a small source snippet and
//! compares the output byte-for-byte to a checked-in `.txt` file under
//! `tests/render_goldens/`. The golden files lock the CURRENT output layout so
//! that a later tone/layout pass produces a reviewable diff rather than a
//! silent regression.
//!
//! **Updating goldens:** set `UPDATE_GOLDENS=1` in the environment before
//! running the suite. Every failing assertion will overwrite its golden file
//! with the actual output instead of failing.
//!
//! **Adding a case:** append an entry at the bottom following the existing
//! pattern (name, source, diagnostic), run with `UPDATE_GOLDENS=1` once to
//! capture the current output, commit the new `.txt`.

use std::num::NonZeroU32;
use std::path::PathBuf;

use ipe_diagnostics::{
    AliasExpansionKind, AssertedCallRefusal, AssertedCallee, BindingSite, Candidates, Construct,
    CustomElementRefusal, CustomElementShape, Diagnostic, EditTarget, Expected, ExpectedSet,
    Feature, InterpolationDefect, LookedIn, LowerError, ModuleFile, ModuleSpace, NameError,
    OpenerText, ParseError, Refutation, SortedNames, Span, TokenKind, TripleStringDefect, TyDoc,
    TypeError, WidgetFileRefusal, suggest,
};

// ---------------------------------------------------------------------------
// Golden-check infrastructure
// ---------------------------------------------------------------------------

fn goldens_dir() -> PathBuf {
    // CARGO_MANIFEST_DIR points at the crate root during tests.
    let manifest = ipe_env::var("CARGO_MANIFEST_DIR").unwrap_or_else(|_| String::from("."));
    PathBuf::from(manifest).join("tests").join("render_goldens")
}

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

fn update_mode() -> bool {
    ipe_env::var("UPDATE_GOLDENS").is_ok()
}

/// Render `d` against `source`, then compare to the golden file `name.txt`.
///
/// In update mode (`UPDATE_GOLDENS=1`) the file is written instead of checked.
/// Returns `Err` on an I/O failure so the test framework reports the cause
/// rather than a panic — the production no-panic rule applies here too.
fn check_golden(
    name: &str,
    d: &Diagnostic,
    file: &str,
    source: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Colour is off: nextest runs without a tty, so `color_enabled()` returns
    // false. This is structural, not a workaround.
    let actual = ipe_diagnostics::render(d, file, source);

    let path = goldens_dir().join(format!("{name}.txt"));

    if update_mode() {
        std::fs::write(&path, &actual)?;
        return Ok(());
    }

    let expected = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "golden {name}.txt missing or unreadable: {e}\n\
             Run with UPDATE_GOLDENS=1 to create it."
        )
    })?;

    assert!(
        actual == expected,
        "render golden mismatch for {name}.\n\
         --- expected ---\n{expected}\
         --- actual ---\n{actual}\
         ----------------\n\
         Re-run with UPDATE_GOLDENS=1 to accept the new output."
    );
    Ok(())
}

/// The caret label of one rendered snippet line: the text after the `^` run.
fn caret_label(line: &str) -> Option<&str> {
    let (_, after_bar) = line.split_once('|')?;
    let carets = after_bar.trim_start();
    let label = carets.trim_start_matches('^');
    if label.len() == carets.len() {
        return None;
    }
    label.strip_prefix(' ')
}

/// The span of the first occurrence of `needle` in `source`.
///
/// A golden's span is read off its source, never counted by hand.
fn span_of(source: &str, needle: &str) -> Result<Span, Box<dyn std::error::Error>> {
    let lo = source
        .find(needle)
        .ok_or_else(|| format!("`{needle}` is not in the golden's source"))?;
    let hi = lo
        .checked_add(needle.len())
        .ok_or("a golden span overflows")?;
    Ok(Span::new(u32::try_from(lo)?, u32::try_from(hi)?))
}

/// The text of one rendered `= help:` footer line.
fn help_text(line: &str) -> Option<&str> {
    line.trim_start().strip_prefix("= help: ")
}

/// No render golden carries a help line that repeats its caret label.
///
/// The label says what is wrong and the help what to do; a help equal to the
/// label tells the reader nothing new. Every golden of every family is scanned.
#[test]
fn no_render_golden_repeats_its_label() -> Result<(), Box<dyn std::error::Error>> {
    let mut scanned = 0usize;
    let mut repeats = Vec::new();
    for entry in std::fs::read_dir(goldens_dir())? {
        let path = entry?.path();
        if path.extension().is_none_or(|ext| ext != "txt") {
            continue;
        }
        scanned += 1;
        let text = std::fs::read_to_string(&path)?;
        let labels: Vec<&str> = text.lines().filter_map(caret_label).collect();
        repeats.extend(
            text.lines()
                .filter_map(help_text)
                .filter(|help| labels.contains(help))
                .map(|help| format!("{}: {help}", path.display())),
        );
    }
    assert!(
        scanned > 0,
        "no render golden found under {}",
        goldens_dir().display()
    );
    assert!(
        repeats.is_empty(),
        "help lines that repeat their caret label:\n{}",
        repeats.join("\n")
    );
    Ok(())
}

/// The golden scan reads the caret label and the help text of rendered lines.
#[test]
fn caret_label_and_help_text_read_the_rendered_lines() {
    assert_eq!(caret_label("4 |     3 * 4"), None);
    assert_eq!(
        caret_label("  |   ^^^^^ operators are not supported"),
        Some("operators are not supported")
    );
    assert_eq!(
        help_text("  = help: operators are not supported"),
        Some("operators are not supported")
    );
}

// ---------------------------------------------------------------------------
// Helpers for constructing TyDoc values without boilerplate
// ---------------------------------------------------------------------------

fn ty_con(name: &str) -> TyDoc {
    TyDoc::Con {
        module: "".into(),
        name: name.into(),
        args: Box::new([]),
    }
}

fn ty_con1(name: &str, arg: TyDoc) -> TyDoc {
    TyDoc::Con {
        module: "".into(),
        name: name.into(),
        args: Box::new([arg]),
    }
}

// ---------------------------------------------------------------------------
// Parse family (IPE-P*)
// ---------------------------------------------------------------------------

#[test]
fn golden_parse_bare_wildcard_let_binding() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0064: `_` as the entire let binding pattern — binds nothing.
    let source = "module Main exposing (main)\n\nmain =\n    let _ = Io.println \"a\" in\n    Io.println \"b\"\n";
    let d = Diagnostic::Parse {
        span: Span::new(44, 45), // the bare `_` token.
        msg: ParseError::MalformedLet(ipe_diagnostics::LetDefect::BareWildcardBinding),
    };
    check_golden("parse_bare_wildcard_let_binding", &d, "test.ipe", source)
}

#[test]
fn golden_parse_unexpected_token() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0001: unexpected token — the parser found a number where an
    // identifier was expected.
    let source = "module Main exposing (main)\n\nmain =\n    42 True\n";
    let d = Diagnostic::Parse {
        span: Span::new(40, 42), // the `42` literal.
        msg: ParseError::UnexpectedToken {
            found: TokenKind::Int,
            expected: ExpectedSet(Box::new([Expected::Identifier])),
        },
    };
    check_golden("parse_unexpected_token", &d, "test.ipe", source)
}

#[test]
fn golden_parse_unterminated_string() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0014: string literal opened but never closed.
    let source = "module Main exposing (main)\n\nmain =\n    \"hello\n";
    let d = Diagnostic::Parse {
        span: Span::new(40, 46), // the unterminated `"hello` run.
        msg: ParseError::UnterminatedString,
    };
    check_golden("parse_unterminated_string", &d, "test.ipe", source)
}

#[test]
fn golden_parse_triple_text_after_opener() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0075: text follows the opener of a string that runs past its line.
    let source = "module Main exposing (main)\n\nmain =\n    \"\"\"line one\n    line two\"\"\"\n";
    let d = Diagnostic::Parse {
        span: Span::new(43, 51),
        msg: ParseError::MalformedTripleString(TripleStringDefect::TextAfterOpener {
            span: Span::new(43, 51),
            text: OpenerText::Content,
        }),
    };
    check_golden("parse_triple_text_after_opener", &d, "test.ipe", source)
}

#[test]
fn golden_parse_triple_closer_ends_content_line() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0075: a block's closer ends a line that holds content.
    let source = "module Main exposing (main)\n\nmain =\n    \"\"\"\n    hello\n    world\"\"\"\n";
    let d = Diagnostic::Parse {
        span: Span::new(63, 66),
        msg: ParseError::MalformedTripleString(TripleStringDefect::CloserEndsContentLine {
            span: Span::new(63, 66),
            margin: NonZeroU32::MIN.saturating_add(4),
        }),
    };
    check_golden(
        "parse_triple_closer_ends_content_line",
        &d,
        "test.ipe",
        source,
    )
}

#[test]
fn golden_parse_triple_misaligned_closer() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0075: the closer stands alone, right of the opener's column; the
    // opener is the secondary span that sets the margin.
    let source = "module Main exposing (main)\n\nmain =\n    \"\"\"\n    hello\n      \"\"\"\n";
    let d = Diagnostic::Parse {
        span: Span::new(60, 63),
        msg: ParseError::MalformedTripleString(TripleStringDefect::Misaligned {
            span: Span::new(60, 63),
            opener: Span::new(40, 43),
            closer_col: NonZeroU32::MIN.saturating_add(6),
            margin: NonZeroU32::MIN.saturating_add(4),
        }),
    };
    check_golden("parse_triple_misaligned_closer", &d, "test.ipe", source)
}

#[test]
fn golden_parse_triple_line_under_margin() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0076: a body line starts left of the block's margin.
    let source = "module Main exposing (main)\n\nmain =\n    \"\"\"\n    a\n  b\n    \"\"\"\n";
    let d = Diagnostic::Parse {
        span: Span::new(50, 53),
        msg: ParseError::MalformedTripleString(TripleStringDefect::LineUnderMargin {
            span: Span::new(50, 53),
            line: NonZeroU32::MIN.saturating_add(5),
            margin: NonZeroU32::MIN.saturating_add(4),
        }),
    };
    check_golden("parse_triple_line_under_margin", &d, "test.ipe", source)
}

#[test]
fn golden_parse_unexpected_eof() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0002: input ended while still inside a construct.
    let source = "module Main exposing (main)\n\nmain =\n    let x =\n";
    let d = Diagnostic::Parse {
        span: Span::new(46, 46),
        msg: ParseError::UnexpectedEof {
            construct: Construct::Let,
        },
    };
    check_golden("parse_unexpected_eof", &d, "test.ipe", source)
}

/// Render IPE-P0077 `defect` at the first `needle` of the `main` value
/// `body`, against the golden `name.txt`.
fn check_interpolation_golden(
    name: &str,
    body: &str,
    needle: &str,
    defect: InterpolationDefect,
) -> Result<(), Box<dyn std::error::Error>> {
    let source = format!("module Main exposing (main)\n\nmain =\n    {body}\n");
    let lo = source
        .find(needle)
        .ok_or_else(|| format!("{needle:?} not in {source:?}"))?;
    let span = Span::new(u32::try_from(lo)?, u32::try_from(lo + needle.len())?);
    let d = Diagnostic::Parse {
        span,
        msg: ParseError::MalformedInterpolation(defect),
    };
    check_golden(name, &d, "test.ipe", &source)
}

#[test]
fn golden_parse_interpolation_empty() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0077: a `{{}}` body holds no expression.
    check_interpolation_golden(
        "parse_interpolation_empty",
        "\"\"\"a {{}} b\"\"\"",
        "{{}}",
        InterpolationDefect::Empty,
    )
}

#[test]
fn golden_parse_interpolation_unclosed() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0077: a `{{` with no `}}` after it.
    check_interpolation_golden(
        "parse_interpolation_unclosed",
        "\"\"\"a {{b\"\"\"",
        "{{",
        InterpolationDefect::Unclosed,
    )
}

#[test]
fn golden_parse_interpolation_trailing_tokens() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0077: a token follows the body's whole expression.
    check_interpolation_golden(
        "parse_interpolation_trailing_tokens",
        "\"\"\"{{a )}}\"\"\"",
        ")",
        InterpolationDefect::TrailingTokens,
    )
}

#[test]
fn golden_parse_interpolation_body_ended() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0077: the first `}}` ends a body whose expression is still open.
    check_interpolation_golden(
        "parse_interpolation_body_ended",
        "\"\"\"a {{f (x}} b\"\"\"",
        "}}",
        InterpolationDefect::BodyEnded,
    )
}

#[test]
fn golden_parse_interpolation_in_pattern() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-P0077: a pattern string holds an interpolation.
    check_interpolation_golden(
        "parse_interpolation_in_pattern",
        "case s of\n        \"\"\"x{{y}}\"\"\" ->\n            1\n\n        _ ->\n            0",
        "{{y}}",
        InterpolationDefect::InPattern,
    )
}

// ---------------------------------------------------------------------------
// Name family (IPE-N*)
// ---------------------------------------------------------------------------

#[test]
fn golden_name_value_not_found_single_suggestion() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-N0001: unknown value name with one close match — rendered as a
    // machine-applicable replacement suggestion.
    let source = "module Main exposing (main)\n\nmain =\n    lenght\n";
    // The primary span must cover the identifier `lenght` (bytes 40..46), not the
    // newline + indent before it — the single-suggestion `Suggest` reuses this
    // span to read the replaced text, so a slack span made it read `replace `\n
    //     l``. The resolver hands the identifier's own span here.
    let d = Diagnostic::Name {
        span: Span::new(40, 46),
        msg: NameError::ValueNotFound {
            exporters: Box::default(),
            name: "lenght".into(),
            suggestions: Candidates::at(
                EditTarget::whole(Span::new(40, 46), "lenght"),
                ranked("lenght", &["length"]),
            ),
        },
    };
    check_golden(
        "name_value_not_found_single_suggestion",
        &d,
        "test.ipe",
        source,
    )
}

#[test]
fn golden_name_module_not_found_multi_suggestion() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-N0020: module not found with several near-misses — collapsed into one
    // "did you mean one of:" block.
    let source = "module Main exposing (main)\nimport Httpp\n\nmain =\n    42\n";
    let d = Diagnostic::Name {
        span: Span::new(34, 39),
        msg: NameError::ModuleNotFound {
            name: "Httpp".into(),
            space: Box::new(ModuleSpace::Sources {
                file: ModuleFile::of(&["Httpp"]),
                looked_in: LookedIn::Dirs(["src"].map(Box::<str>::from).into()),
            }),
            suggestions: Candidates::hints(ranked("Httpp", &["Https", "Http"])),
        },
    };
    check_golden(
        "name_module_not_found_multi_suggestion",
        &d,
        "test.ipe",
        source,
    )
}

#[test]
fn golden_name_duplicate_value() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-N0010: two top-level values share a name; the earlier span becomes a
    // secondary underline with the "first defined here" role.
    let source = "module Main exposing (x)\n\nx = 1\n\nx = 2\n";
    let d = Diagnostic::Name {
        span: Span::new(33, 34), // the second `x`.
        msg: NameError::DuplicateValue {
            name: "x".into(),
            first: Span::new(26, 27), // the first `x`.
        },
    };
    check_golden("name_duplicate_value", &d, "test.ipe", source)
}

#[test]
fn golden_name_rust_name_fold() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-N0048: two distinct Ipê definitions mangle to one generated Rust name.
    // The IR carries no source spans, so the message names BOTH Ipê definitions
    // and the shared Rust name and asks for a rename (DUMMY span → no snippet).
    let source = "";
    let d = Diagnostic::Name {
        span: Span::DUMMY,
        msg: NameError::RustNameFold {
            first: "firstName".into(),
            second: "first_name".into(),
            rust_name: "IpeHasFirstName".into(),
            kind: ipe_diagnostics::RustNameFoldKind::Value,
        },
    };
    check_golden("name_rust_name_fold", &d, "test.ipe", source)
}

#[test]
fn golden_name_import_cycle() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-N0021: circular import — no snippet (DUMMY span), just the cycle in
    // the label.
    let source = "";
    let d = Diagnostic::Name {
        span: Span::DUMMY,
        msg: NameError::ImportCycle {
            path: Box::new(["Main".into(), "Utils".into(), "Main".into()]),
        },
    };
    check_golden("name_import_cycle", &d, "<no file>", source)
}

#[test]
fn golden_name_kernel_alias_in_user_source() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-N0042: a user module tries to mint a kernel alias — FFI-adjacent name
    // diagnostic.
    let source = "module Main exposing (main)\n\nmain =\n    Kernel.kernel \"Http_get\"\n";
    let d = Diagnostic::Name {
        span: Span::new(40, 64), // the `Kernel.kernel "Http_get"` call.
        msg: NameError::KernelAliasInUserSource {
            alias: "Http_get".into(),
        },
    };
    check_golden("name_kernel_alias_in_user_source", &d, "test.ipe", source)
}

// ---------------------------------------------------------------------------
// Type family (IPE-T*)
// ---------------------------------------------------------------------------

#[test]
fn golden_type_mismatch() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-T0001: the inferred type does not match the expected type.
    let source = "module Main exposing (main)\n\nmain : Int\nmain =\n    \"hello\"\n";
    let d = Diagnostic::Type {
        span: Span::new(51, 58), // the `"hello"` literal.
        msg: TypeError::TypeMismatch {
            expected: Box::new(ty_con("Int")),
            found: Box::new(ty_con("String")),
            definition: Some(Span::new(36, 39)), // the `Int` annotation.
            path: Box::new([]),
            unmet_class: None,
        },
    };
    check_golden("type_mismatch", &d, "test.ipe", source)
}

#[test]
fn golden_type_non_exhaustive_case() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-T0010: a case expression does not cover all constructors.
    let source = "module Main exposing (main)\n\ntype Color = Red | Green | Blue\n\nmain =\n    case Red of\n        Red -> 1\n";
    let d = Diagnostic::Type {
        span: Span::new(70, 78),
        msg: TypeError::NonExhaustiveCase {
            missing: SortedNames::new(["Green".into(), "Blue".into()]),
        },
    };
    check_golden("type_non_exhaustive_case", &d, "test.ipe", source)
}

#[test]
fn golden_type_infinite_type() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-T0002: occurs check failure — a type variable would have to equal a
    // type that contains itself.
    let source = "module Main exposing (main)\n\nmain =\n    let f x = f\n    in f\n";
    let d = Diagnostic::Type {
        span: Span::new(43, 44),
        msg: TypeError::InfiniteType {
            var: "a".into(),
            ty: Box::new(ty_con1("List", TyDoc::Var("a".into()))),
        },
    };
    check_golden("type_infinite_type", &d, "test.ipe", source)
}

#[test]
fn golden_type_redundant_branch_warning() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-T0011: a case branch is redundant — severity is Warning, not Error.
    let source = "module Main exposing (main)\n\ntype Color = Red | Green\n\nmain =\n    case Red of\n        Red -> 1\n        Red -> 2\n";
    // Underline the redundant second `Red` pattern (bytes 103..106), not the
    // tail of the first branch — the span names the branch that can never run.
    let d = Diagnostic::Type {
        span: Span::new(103, 106),
        msg: TypeError::RedundantCaseBranch {
            constructor: "Red".into(),
        },
    };
    check_golden("type_redundant_branch_warning", &d, "test.ipe", source)
}

#[test]
fn golden_type_refutable_param_sole_ctor() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-T0015: a function parameter unwraps the type's only constructor.
    let source = "module Main exposing (main)\n\ntype Meters\n    = Meters Int\n\n\
                  toInt : Meters -> Int\ntoInt (Meters n) =\n    n\n";
    let d = Diagnostic::Type {
        span: span_of(source, "(Meters n)")?,
        msg: TypeError::RefutablePatternParameter {
            site: BindingSite::FunctionParam,
            cause: Refutation::SoleCtor {
                ctor: "Meters".into(),
                ty: "Meters".into(),
            },
        },
    };
    check_golden("type_refutable_param_sole_ctor", &d, "test.ipe", source)
}

#[test]
fn golden_type_refutable_let_ctor() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-T0015: a `let` binder names one of several constructors.
    let source = "module Main exposing (main)\n\nmain =\n    let (Just x) = Just 1 in x\n";
    let d = Diagnostic::Type {
        span: span_of(source, "(Just x)")?,
        msg: TypeError::RefutablePatternParameter {
            site: BindingSite::LetBinder,
            cause: Refutation::Ctor {
                ctor: "Just".into(),
                other: "Nothing".into(),
            },
        },
    };
    check_golden("type_refutable_let_ctor", &d, "test.ipe", source)
}

#[test]
fn golden_type_mismatch_multiline_span() -> Result<(), Box<dyn std::error::Error>> {
    // A primary span that crosses lines: the offending expression spans an
    // application written over three lines. Every covered line is underlined,
    // and the label attaches to the last one.
    let source =
        "module Main exposing (main)\n\nmain : Int\nmain =\n    add\n        1\n        2\n";
    let d = Diagnostic::Type {
        span: Span::new(51, 74),
        msg: TypeError::TypeMismatch {
            expected: Box::new(ty_con("Int")),
            found: Box::new(ty_con("String")),
            definition: None,
            path: Box::new([]),
            unmet_class: None,
        },
    };
    check_golden("type_mismatch_multiline_span", &d, "test.ipe", source)
}

#[test]
fn golden_name_value_not_found_tab_indented() -> Result<(), Box<dyn std::error::Error>> {
    // The offending line is indented with a tab, not spaces. The caret must land
    // under the identifier once the tab is expanded to a fixed stop, so the
    // shown source line and the caret line agree on where the name begins.
    let source = "module Main exposing (main)\n\nmain =\n\tlenght\n";
    let d = Diagnostic::Name {
        span: Span::new(37, 43),
        msg: NameError::ValueNotFound {
            exporters: Box::default(),
            name: "lenght".into(),
            suggestions: Candidates::at(
                EditTarget::whole(Span::new(37, 43), "lenght"),
                ranked("lenght", &["length"]),
            ),
        },
    };
    check_golden("name_value_not_found_tab_indented", &d, "test.ipe", source)
}

#[test]
fn golden_name_value_not_found_wide_chars() -> Result<(), Box<dyn std::error::Error>> {
    // The line holds full-width (CJK) characters before the underlined name.
    // Each is two display cells, so the caret indent must count display width,
    // not `char`s, or it would under-shoot the identifier.
    let source = "module Main exposing (main)\n\nmain =\n    \"你好\" ++ x\n";
    let d = Diagnostic::Name {
        span: Span::new(48, 49),
        msg: NameError::ValueNotFound {
            exporters: Box::default(),
            name: "x".into(),
            suggestions: Candidates::default(),
        },
    };
    check_golden("name_value_not_found_wide_chars", &d, "test.ipe", source)
}

// ---------------------------------------------------------------------------
// Lower family (IPE-L*)
// ---------------------------------------------------------------------------

#[test]
fn golden_lower_unsupported_feature() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-L0101: an operator that the backend does not yet emit.
    let source = "module Main exposing (main)\n\nmain =\n    3 * 4\n";
    let d = Diagnostic::Lower {
        span: Span::new(38, 43),
        msg: LowerError::Unsupported(Feature::BinOps),
    };
    check_golden("lower_unsupported_feature", &d, "test.ipe", source)
}

#[test]
fn golden_lower_lawless_effect_discard() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-L0141: a Task value discarded with `let _ = …` in a non-Task context.
    let source = "module Main exposing (main)\n\nmain : Int\nmain =\n    let _ = Http.get \"https://example.com\"\n    in 42\n";
    let d = Diagnostic::Lower {
        span: Span::new(51, 89), // the `let _ = Http.get "…"` discard.
        msg: LowerError::LawlessEffectDiscard,
    };
    check_golden("lower_lawless_effect_discard", &d, "test.ipe", source)
}

#[test]
fn golden_lower_non_entry_main() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-L0136: `main` is a value, not the `Task Error ()` a runnable program
    // entry must be. The caret points at the `main` def name.
    let source = "module Main exposing (main)\n\nmain : Int\nmain = 42\n";
    let d = Diagnostic::Lower {
        span: Span::new(40, 44),
        msg: LowerError::NonEntryMain {
            found: ipe_diagnostics::MainRetName::Bare("Int"),
        },
    };
    check_golden("lower_non_entry_main", &d, "test.ipe", source)
}

#[test]
fn golden_lower_non_entry_main_non_task() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-L0136: `main` returns a type not in the bare-name list (catch-all
    // Phrase path). The rendered prose must not article-wrap the phrase and
    // must not produce nested or unbalanced backticks.
    let source = "module Main exposing (main)\n\nmain : Result String Int\nmain = Ok 1\n";
    let d = Diagnostic::Lower {
        span: Span::new(54, 58),
        msg: LowerError::NonEntryMain {
            found: ipe_diagnostics::MainRetName::Phrase("value that is not a `Task`"),
        },
    };
    check_golden("lower_non_entry_main_non_task", &d, "test.ipe", source)
}

#[test]
fn golden_lower_undeterminable_return_any() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-L0142: a wildcard `any` in return position that no parameter carries
    // and no body pins. The caret points at the signature.
    let source = "module Main exposing (main)\n\nfoo : Int -> List any\nfoo _ = []\n";
    let d = Diagnostic::Lower {
        span: Span::new(29, 50), // the `foo : Int -> List any` signature.
        msg: LowerError::UndeterminableReturnAny,
    };
    check_golden("lower_undeterminable_return_any", &d, "test.ipe", source)
}

// ---------------------------------------------------------------------------
// FFI family (IPE-F* / FFI-adjacent name diagnostics)
// ---------------------------------------------------------------------------

#[test]
fn golden_ffi_asserted_call_malformed() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-N0038: a `Rust.Ffi.call` binding is structurally malformed.
    // This is the FFI-adjacent name diagnostic reachable from user code.
    let source = "module Main exposing (main)\n\nmain = Rust.Ffi.call \"bad::shape\" 42\n";
    let d = Diagnostic::Name {
        span: Span::new(29, 65), // the whole `main = Rust.Ffi.call …` definition.
        msg: NameError::AssertedCallMalformed {
            callee: AssertedCallee::Call,
            cause: AssertedCallRefusal::PathArity,
        },
    };
    check_golden("ffi_asserted_call_malformed", &d, "test.ipe", source)
}

/// IPE-N0038 names the spelling the user wrote, never another one.
#[test]
fn an_asserted_call_refusal_names_the_written_spelling() {
    for (callee, written, shape) in [
        (
            AssertedCallee::RustFn,
            "`Rust.fn`",
            "`Rust.fn \"<crate>\" \"<function>\"`",
        ),
        (
            AssertedCallee::RustConst,
            "`Rust.const`",
            "`Rust.const \"<crate>\" \"<constant>\"`",
        ),
    ] {
        let d = Diagnostic::Name {
            span: Span::new(0, 4),
            msg: NameError::AssertedCallMalformed {
                callee,
                cause: AssertedCallRefusal::NoAnnotation,
            },
        };
        let out = ipe_diagnostics::render(&d, "test.ipe", "main = 1\n");
        assert!(out.contains(written) && out.contains(shape), "{out}");
        assert!(!out.contains("Rust.Ffi.call"), "{out}");
    }
}

// ---------------------------------------------------------------------------
// Internal / ICE family (IPE-I*)
// ---------------------------------------------------------------------------

#[test]
fn golden_internal_compiler_error_generic() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-I0001: a generic internal compiler error (DUMMY span, no snippet).
    let d = Diagnostic::CompilerBug {
        where_: "lower",
        detail: "no lowering for this IR node".into(),
    };
    check_golden("internal_compiler_error_generic", &d, "test.ipe", "")
}

#[test]
fn golden_internal_compiler_error_specific() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-I0010: a specific internal error with a recognised `where_` tag.
    let d = Diagnostic::CompilerBug {
        where_: "intern.resolve",
        detail: "symbol 42 has no entry".into(),
    };
    check_golden("internal_compiler_error_specific", &d, "test.ipe", "")
}

// ---------------------------------------------------------------------------
// Environment (IPE-E*)
// ---------------------------------------------------------------------------

#[test]
fn golden_registry_unreachable() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-E0001: crate registry unreachable — network/DNS failure at cargo fetch.
    let d = Diagnostic::RegistryUnreachable {
        detail: "cargo exited 101 while fetching crates for out/my-app:\nCould not resolve host: index.crates.io\nfailed to load source for dependency dlmalloc".into(),
    };
    check_golden("registry_unreachable", &d, "", "")
}

// ---------------------------------------------------------------------------
// Security-adjacent (IPE-N0032 alias expansion guard)
// ---------------------------------------------------------------------------

#[test]
fn golden_security_alias_expansion_too_deep() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-N0032: alias expansion depth exceeded — a correctness guard on
    // pathological type alias chains (IPE-S0001 is produced outside this crate
    // by the consent layer; this covers the name-resolution guard that bounds
    // expansion depth as the security-adjacent representative).
    let source =
        "module Main exposing (main)\n\ntype alias A = B\ntype alias B = A\n\nmain : A\nmain = 0\n";
    let d = Diagnostic::Name {
        span: Span::new(29, 45), // the `type alias A = B` declaration.
        msg: NameError::TypeExpansionTooDeep {
            kind: AliasExpansionKind::Depth,
            limit: 256,
        },
    };
    check_golden("name_alias_expansion_too_deep", &d, "test.ipe", source)
}

#[test]
fn golden_custom_element_shape_non_literal() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-N0044 shape family: the widget path is a variable, not a literal.
    let source = "module Main exposing (main)\n\nimport Ipe.Ffi.Js.CustomElement as CustomElement\n\ncodeEditor : CustomElement Int String\ncodeEditor =\n    CustomElement.fromFile whichFile\n";
    let d = Diagnostic::Name {
        span: Span::new(157, 166), // the `whichFile` argument.
        msg: NameError::CustomElementCtorMalformed {
            cause: CustomElementRefusal::Shape(CustomElementShape::NonLiteralArgument),
        },
    };
    check_golden("custom_element_shape_non_literal", &d, "test.ipe", source)
}

#[test]
fn golden_custom_element_file_missing() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-N0044 file family: the named widget-hook file does not exist.
    let source = "module Main exposing (main)\n\nimport Ipe.Ffi.Js.CustomElement as CustomElement\n\ncodeEditor : CustomElement Int String\ncodeEditor =\n    CustomElement.fromFile \"js/editor.js\"\n";
    let d = Diagnostic::Name {
        span: Span::new(157, 171), // the `"js/editor.js"` literal.
        msg: NameError::CustomElementCtorMalformed {
            cause: CustomElementRefusal::File {
                path: "js/editor.js".into(),
                refusal: WidgetFileRefusal::Missing,
            },
        },
    };
    check_golden("custom_element_file_missing", &d, "test.ipe", source)
}

#[test]
fn golden_custom_element_file_tag_collision() -> Result<(), Box<dyn std::error::Error>> {
    // IPE-N0044 file family: two distinct widget-hook files map to one tag.
    let source = "module Main exposing (main)\n\nimport Ipe.Ffi.Js.CustomElement as CustomElement\n\ncodeEditor : CustomElement Int String\ncodeEditor =\n    CustomElement.fromFile \"js/b.js\"\n";
    let d = Diagnostic::Name {
        span: Span::new(157, 166), // the `"js/b.js"` literal.
        msg: NameError::CustomElementCtorMalformed {
            cause: CustomElementRefusal::File {
                path: "js/b.js".into(),
                refusal: WidgetFileRefusal::TagCollision {
                    other_path: "js/a.js".into(),
                    tag: "ipe-ce-0123456789abcdef".into(),
                },
            },
        },
    };
    check_golden("custom_element_file_tag_collision", &d, "test.ipe", source)
}
