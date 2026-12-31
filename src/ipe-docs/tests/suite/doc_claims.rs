//! Stdlib doc examples are valid Ipê: a negative literal passed as an argument
//! is parenthesised, since `f -1` parses as `f - 1`, and a `-->` result claim
//! states a value, never a type.

use std::collections::BTreeSet;

use ipe_docs::stdlib_docs::served_doc_texts;
use ipe_kernels::BUILTIN_TYPES;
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

/// Every stdlib source that serves a doc page, by name.
fn stdlib_sources() -> impl Iterator<Item = (&'static str, &'static str)> {
    MODULES
        .iter()
        .map(|m| (m.name, m.source))
        .chain(COMPILED_STD_MODULES.iter().map(|m| (m.dotted, m.source)))
        .chain(DOC_ONLY_MODULES.iter().map(|m| (m.dotted, m.source)))
        .chain(KERNEL_DOC_SOURCES.iter().map(|k| (k.qualifier, k.source)))
}

/// The type names a claim is judged against.
struct TypeNames {
    /// Heads that take arguments, so no value is spelled with them.
    applied: BTreeSet<&'static str>,
    /// Heads that stand alone.
    nullary: BTreeSet<&'static str>,
}

impl TypeNames {
    /// The builtin heads and the parameterised stdlib type aliases.
    fn of_stdlib() -> Self {
        let mut names = Self {
            applied: BTreeSet::new(),
            nullary: BTreeSet::new(),
        };
        for row in BUILTIN_TYPES {
            if row.fixed_arity() == Some(0) {
                names.nullary.insert(row.name());
            } else {
                names.applied.insert(row.name());
            }
        }
        for (_, source) in stdlib_sources() {
            for line in source.lines() {
                let mut words = line.split_whitespace();
                if words.next() == Some("type")
                    && words.next() == Some("alias")
                    && let Some(name) = words.next()
                    && words.next().is_some_and(|word| word != "=")
                {
                    names.applied.insert(name);
                }
            }
        }
        names
    }

    /// Whether the text after a `-->` on `line` is a type: a function arrow
    /// outside a lambda, an applied type head, or a bare type name.
    fn claims_a_type(&self, line: &str) -> bool {
        let code = without_strings(line);
        let Some((_, result)) = code.split_once("-->") else {
            return false;
        };
        let result = result.trim();
        let head: String = result
            .trim_start_matches(['(', ' '])
            .chars()
            .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == '.')
            .collect();
        (result.contains(" -> ") && !result.contains('\\'))
            || self.applied.contains(head.as_str())
            || self.nullary.contains(result)
    }
}

#[test]
fn type_claims_are_recognised() {
    let types = TypeNames::of_stdlib();
    for bad in [
        "succeed 1 --> Task Error Int",
        "attempt f t --> Cmd (Result Error Int)",
        r"(\e -> fail e) --> Error -> Task Error a",
        "linearBackoff 3 d --> RetryPolicy Error",
        "length [] --> Int",
    ] {
        assert!(types.claims_a_type(bad), "{bad}");
    }
    for good in [
        "succeed 1 --> Ok 1",
        "batch [] --> Cmd.none",
        r"f --> \a -> a",
        r#"show g --> "Int -> Int""#,
        "head [] --> Nothing",
    ] {
        assert!(!types.claims_a_type(good), "{good}");
    }
}

#[test]
fn no_stdlib_example_claims_a_type() {
    let types = TypeNames::of_stdlib();
    let mut failures = Vec::new();
    for (name, source) in stdlib_sources() {
        for (_, doc) in served_doc_texts(source) {
            for (at, line) in doc.body.lines().enumerate() {
                if types.claims_a_type(line) {
                    failures.push(format!("{name}:{}: {}", doc.line + at, line.trim()));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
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
    let mut claims = 0usize;
    let mut failures = Vec::new();
    for (name, source) in stdlib_sources() {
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
