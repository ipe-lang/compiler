//! Every asserted-call snippet a message or page spells is a form the compiler
//! accepts.
//!
//! A diagnostic that says "write `Rust.const \"std\" ..`" sends the reader to a
//! crate no project can add. Each `Rust.fn`, `Rust.const` and `Rust.Ffi.call`
//! spelled in compiler source or user-facing text therefore names an addable
//! crate and a path that parses; a page that shows a whole definition also puts
//! it under an annotation of the accepted shape.

use ipe_canon::asserted::AssertedPath;

use crate::module_names::{repo_root, user_facing_text};
use crate::source_tree::rust_sources;

/// Crates of the Rust sysroot: no `ipe rust add` links them.
const SYSROOT_CRATES: &[&str] = &["alloc", "core", "proc_macro", "std", "test"];

/// The one spelling a page shows as refused.
const SHOWN_AS_REFUSED: (&str, &str) = ("a::b", "c");

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Callee {
    Fn,
    Const,
    Call,
}

const CALLEES: &[(&str, Callee)] = &[
    ("Rust.fn \"", Callee::Fn),
    ("Rust.const \"", Callee::Const),
    ("Rust.Ffi.call \"", Callee::Call),
];

/// One spelled asserted call: its callee and string literals.
struct Snippet {
    callee: Callee,
    first: String,
    second: Option<String>,
}

/// The snippets of one line, escaped quotes read as quotes.
fn snippets(line: &str) -> Vec<Snippet> {
    let line = line.replace("\\\"", "\"");
    let mut found = Vec::new();
    for (marker, callee) in CALLEES {
        for (at, _) in line.match_indices(marker) {
            let Some((first, rest)) = line
                .get(at.saturating_add(marker.len())..)
                .and_then(|tail| tail.split_once('"'))
            else {
                continue;
            };
            let second = rest
                .strip_prefix(" \"")
                .and_then(|tail| tail.split_once('"'))
                .map(|(item, _)| item.to_owned());
            found.push(Snippet {
                callee: *callee,
                first: first.to_owned(),
                second,
            });
        }
    }
    found
}

/// Whether a literal is a slot for the reader to fill, not a name.
fn is_placeholder(literal: &str) -> bool {
    literal.contains(['<', '{'])
}

/// Why the compiler would refuse `snippet`, if it would.
fn refusal(snippet: &Snippet) -> Option<String> {
    if is_placeholder(&snippet.first) || snippet.second.as_deref().is_some_and(is_placeholder) {
        return None;
    }
    let path = match (snippet.callee, snippet.second.as_deref()) {
        (Callee::Call, _) => AssertedPath::parse(&snippet.first),
        (Callee::Fn | Callee::Const, Some(item)) => {
            if (snippet.first.as_str(), item) == SHOWN_AS_REFUSED {
                return None;
            }
            AssertedPath::from_crate_and_path(&snippet.first, item)
        }
        (Callee::Fn | Callee::Const, None) => {
            return Some(format!("`{}` names no item", snippet.first));
        }
    };
    match path {
        Err(defect) => Some(defect.to_string()),
        Ok(path) if SYSROOT_CRATES.contains(&path.crate_ident()) => Some(format!(
            "`{}` is not a crate a project can add",
            path.crate_ident()
        )),
        Ok(_) => None,
    }
}

/// The callee of a line that is a definition body opening with an asserted call.
fn body_callee(line: &str) -> Option<Callee> {
    let body = line.trim_start().trim_start_matches('-').trim_start();
    CALLEES
        .iter()
        .find(|(marker, _)| body.starts_with(marker))
        .map(|(_, callee)| *callee)
}

/// Why the annotation over the definition body at `lines[at]` is refused, if it
/// is: a call returns `Result Error T`, a constant a bare value.
fn annotation_refusal(lines: &[&str], at: usize, callee: Callee) -> Option<String> {
    let above = lines.get(at.saturating_sub(3)..at)?;
    let Some((_, ty)) = above.iter().rev().find_map(|line| line.split_once(" : ")) else {
        return Some("has no annotation above it".to_owned());
    };
    let result = ty.rsplit("->").next().unwrap_or(ty).trim();
    let accepted = match callee {
        Callee::Fn | Callee::Call => result.starts_with("Result Error "),
        Callee::Const => !ty.contains("->") && !result.starts_with("Result "),
    };
    (!accepted).then(|| format!("is refused under the annotation `{}`", ty.trim()))
}

/// `text` up to its first inline `#[cfg(test)]` module: a test feeds the
/// compiler refused forms on purpose, and no message is spelled there.
fn production_lines(text: &str) -> impl Iterator<Item = &str> {
    let lines: Vec<&str> = text.lines().collect();
    let end = lines
        .windows(2)
        .position(|pair| {
            matches!(pair, [gate, item]
                if gate.trim() == "#[cfg(test)]"
                    && item.starts_with("mod ")
                    && item.ends_with('{'))
        })
        .unwrap_or(lines.len());
    lines.into_iter().take(end)
}

#[test]
fn compiler_messages_spell_accepted_snippets() {
    let sources = rust_sources(&repo_root().join("src/compiler"));
    let mut offences = Vec::new();
    let mut seen = Vec::new();
    for (name, text) in sources {
        for (index, line) in production_lines(&text).enumerate() {
            if line.trim_start().starts_with("//") {
                continue;
            }
            for snippet in snippets(line) {
                seen.push(snippet.callee);
                if let Some(why) = refusal(&snippet) {
                    offences.push(format!("{name}:{}: {why}", index.saturating_add(1)));
                }
            }
        }
    }
    assert!(
        seen.contains(&Callee::Fn) && seen.contains(&Callee::Const),
        "the scan found no `Rust.fn` or `Rust.const` suggestion to check"
    );
    assert!(
        offences.is_empty(),
        "a compiler message suggests a form the compiler refuses:\n{}",
        offences.join("\n")
    );
}

#[test]
fn pages_spell_accepted_snippets() {
    let mut offences = Vec::new();
    let mut seen = Vec::new();
    for (path, text) in user_facing_text() {
        let lines: Vec<&str> = text.lines().collect();
        for (index, line) in lines.iter().enumerate() {
            let shape =
                body_callee(line).and_then(|callee| annotation_refusal(&lines, index, callee));
            let paths = snippets(line).into_iter().filter_map(|snippet| {
                seen.push(snippet.callee);
                refusal(&snippet)
            });
            for why in paths.chain(shape) {
                offences.push(format!(
                    "{}:{}: {why}",
                    path.display(),
                    index.saturating_add(1)
                ));
            }
        }
    }
    assert!(
        seen.contains(&Callee::Fn) && seen.contains(&Callee::Const),
        "the scan found no `Rust.fn` or `Rust.const` example to check"
    );
    assert!(
        offences.is_empty(),
        "a page shows a form the compiler refuses:\n{}",
        offences.join("\n")
    );
}

#[test]
fn the_snippet_scan_bites() {
    for line in [
        r#"path (`Rust.const \"std\" \"f64::consts::PI\"`)"#,
        r#"Rust.fn "core" "mem::size_of""#,
        r#"Rust.fn "a::b" "d""#,
        r#"Rust.fn "libm""#,
        r#"Rust.Ffi.call "frobnicate""#,
    ] {
        assert!(
            snippets(line).iter().any(|s| refusal(s).is_some()),
            "missed: {line}"
        );
    }
    for line in [
        r#"Rust.const "statrs" "consts::EULER_MASCHERONI""#,
        r#"Rust.fn "<crate>" "<path>""#,
        r#"Rust.Ffi.call "some_crate::frobnicate""#,
    ] {
        assert!(
            snippets(line).iter().all(|s| refusal(s).is_none()),
            "false hit: {line}"
        );
    }
    for (annotation, callee, accepted) in [
        ("f : Bytes -> Bytes", Callee::Fn, false),
        ("f : Int -> Result Error Int", Callee::Fn, true),
        ("f : Float", Callee::Const, true),
        ("f : Result Error Float", Callee::Const, false),
    ] {
        let lines = [annotation, "f =", "    body"];
        assert_eq!(
            annotation_refusal(&lines, 2, callee).is_none(),
            accepted,
            "{annotation}"
        );
    }
}
