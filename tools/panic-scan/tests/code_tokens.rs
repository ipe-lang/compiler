//! [`code_tokens`] yields a source's code identifiers and string literals and
//! never a comment's words, under the same ceilings every scan obeys.

use panic_scan::{CodeToken, ScanError, TokenCeiling, code_tokens};

/// The identifiers of `src`'s code, each with whether `::` precedes it and
/// whether `::` follows it.
fn idents(src: &str) -> Vec<(String, bool, bool)> {
    code_tokens(src)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|token| match token {
            CodeToken::Ident {
                text,
                qualified,
                continued,
                ..
            } => Some((text, qualified, continued)),
            CodeToken::Str { .. } => None,
        })
        .collect()
}

/// Line, block, and doc comments (outer, inner, written `#[doc]`) yield no
/// token; the code around them does.
#[test]
fn a_comment_yields_no_token() {
    let src = concat!(
        "//! inner_doc\n",
        "/// outer_doc\n",
        "#[doc = \"written_doc\"]\n",
        "/** block_doc */\n",
        "fn code() {\n",
        "    // line_comment\n",
        "    /* block_comment */\n",
        "}\n",
    );
    let names: Vec<String> = idents(src).into_iter().map(|(text, ..)| text).collect();
    assert_eq!(names, ["fn", "code"]);
}

/// A non-doc attribute is code: its words are tokens.
#[test]
fn a_non_doc_attribute_is_code() {
    let names: Vec<String> = idents("#[cfg(feature = \"x\")]\nfn f() {}\n")
        .into_iter()
        .map(|(text, ..)| text)
        .collect();
    assert_eq!(names, ["cfg", "feature", "fn", "f"]);
}

/// `qualified` marks exactly a segment a `::` precedes and `continued` one a
/// `::` follows, a `use` group included; a type ascription's single `:` is
/// neither.
#[test]
fn qualified_and_continued_mark_path_segments() {
    assert_eq!(
        idents("let a: B = c::D;"),
        [
            ("let".to_owned(), false, false),
            ("a".to_owned(), false, false),
            ("B".to_owned(), false, false),
            ("c".to_owned(), false, true),
            ("D".to_owned(), true, false),
        ]
    );
    assert_eq!(idents("::x"), [("x".to_owned(), true, false)]);
    assert_eq!(
        idents("use r::{K};"),
        [
            ("use".to_owned(), false, false),
            ("r".to_owned(), false, true),
            ("K".to_owned(), false, false),
        ]
    );
}

/// Every string literal form is kept as spelled with its line; a non-string
/// literal is not.
#[test]
fn string_literals_are_kept_as_spelled() {
    let src = "fn f() {\n    (\"a\", r#\"b\"#, b\"c\", br\"d\", c\"e\", 1, 'x');\n}\n";
    let strings: Vec<(usize, String)> = code_tokens(src)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|token| match token {
            CodeToken::Str { line, spelled } => Some((line, spelled)),
            CodeToken::Ident { .. } => None,
        })
        .collect();
    let spelled: Vec<&str> = strings.iter().map(|(_, s)| s.as_str()).collect();
    assert_eq!(
        spelled,
        ["\"a\"", "r#\"b\"#", "b\"c\"", "br\"d\"", "c\"e\""]
    );
    assert!(strings.iter().all(|(line, _)| *line == 2), "{strings:?}");
}

/// A source that does not lex is refused, never read as empty.
#[test]
fn an_unlexable_source_is_refused() {
    assert!(matches!(
        code_tokens("fn f() { \"open\n"),
        Err(ScanError::Parse { .. })
    ));
}

/// Nesting far past any recursive walk's stack is walked, and a source with
/// more tokens than [`TokenCeiling::CEILING`] is refused.
#[test]
fn depth_is_safe_and_width_is_bounded() {
    let deep = format!("{}{}", "(".repeat(50_000), ")".repeat(50_000));
    assert!(code_tokens(&deep).is_ok_and(|tokens| tokens.is_empty()));
    let wide = "a ".repeat(TokenCeiling::CEILING.get().saturating_add(1));
    assert!(matches!(
        code_tokens(&wide),
        Err(ScanError::TooManyTokens { .. } | ScanError::TooLarge { .. })
    ));
}
