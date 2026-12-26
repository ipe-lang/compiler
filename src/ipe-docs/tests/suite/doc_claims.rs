//! Stdlib doc examples are valid Ipê: a negative literal passed as an argument
//! is parenthesised, since `f -1` parses as `f - 1`.

use ipe_docs::stdlib_docs::served_doc_texts;
use ipe_stdlib::{COMPILED_STD_MODULES, DOC_ONLY_MODULES, KERNEL_DOC_SOURCES, MODULES};

/// Words after which a `-1` opens an expression.
const OPENING_WORDS: &[&str] = &["then", "else", "of", "in", "if", "case"];

/// `line` with the contents of its string literals removed.
fn without_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut inside = false;
    let mut escaped = false;
    for c in line.chars() {
        if inside {
            if escaped {
                escaped = false;
            } else if c == '\\' {
                escaped = true;
            } else if c == '"' {
                inside = false;
                out.push(c);
            }
        } else {
            inside = c == '"';
            out.push(c);
        }
    }
    out
}

/// Whether `line` holds an unparenthesised negative literal in argument
/// position, as in `Just -7`.
fn glued_negative_argument(line: &str) -> bool {
    let code = without_strings(line);
    code.match_indices(" -").any(|(at, sign)| {
        let digit_follows = code
            .get(at + sign.len()..)
            .and_then(|rest| rest.chars().next())
            .is_some_and(|c| c.is_ascii_digit());
        let head = code.get(..at).unwrap_or("").trim_end();
        let after_atom = head
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || "_'\")]}".contains(c));
        let after_opening_word = head
            .rsplit(|c: char| !c.is_alphanumeric())
            .next()
            .is_some_and(|word| OPENING_WORDS.contains(&word));
        digit_follows && after_atom && !after_opening_word
    })
}

#[test]
fn glued_negative_arguments_are_recognised() {
    for bad in [
        r#"toInt "-7" --> Just -7"#,
        "modBy 3 -1",
        r#"String.slice 0 -1 "abc""#,
    ] {
        assert!(glued_negative_argument(bad), "{bad}");
    }
    for good in [
        r#"toInt "-7" --> Just (-7)"#,
        "negate 5 --> -5",
        "x - 3",
        "[ -1, 1 ]",
        "if x then -1 else 1",
        r#"fromInt (-7) --> "-7""#,
    ] {
        assert!(!glued_negative_argument(good), "{good}");
    }
}

#[test]
fn no_stdlib_example_passes_a_bare_negative_literal() {
    let sources = MODULES
        .iter()
        .map(|m| (m.name, m.source))
        .chain(COMPILED_STD_MODULES.iter().map(|m| (m.dotted, m.source)))
        .chain(DOC_ONLY_MODULES.iter().map(|m| (m.dotted, m.source)))
        .chain(KERNEL_DOC_SOURCES.iter().map(|k| (k.qualifier, k.source)));
    let mut claims = 0usize;
    let mut failures = Vec::new();
    for (name, source) in sources {
        for (_, doc) in served_doc_texts(source) {
            let mut fenced = false;
            for (at, line) in doc.body.lines().enumerate() {
                let trimmed = line.trim_start();
                if trimmed.starts_with("```") {
                    fenced = !fenced;
                    continue;
                }
                let claim = line.contains("-->");
                claims += usize::from(claim);
                let comment = trimmed.starts_with("-- ");
                if (claim || (fenced && !comment)) && glued_negative_argument(line) {
                    failures.push(format!("{name}:{}: {trimmed}", doc.line + at));
                }
            }
        }
    }
    assert!(claims >= 300, "only {claims} result claims were checked");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
