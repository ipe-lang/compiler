//! The shared reading of a crate-local `clippy.toml` and its ban-proof module.
//!
//! A crate `clippy.toml` replaces the root file, so each crate that has one
//! holds it to the root's policy and names every path it adds in a proof
//! module. Included by `#[path]` in that crate's config test.

/// The marker of a ban entry line in either config.
pub const ENTRY_PREFIX: &str = "{ path = \"";

/// The array key of the method bans.
pub const METHODS_KEY: &str = "disallowed-methods";

/// The array key of the type bans.
pub const TYPES_KEY: &str = "disallowed-types";

/// The expectation each proof line carries, by the lint its entry configures.
pub const EXPECT_METHOD: &str = "#[expect(clippy::disallowed_methods)]";
pub const EXPECT_TYPE: &str = "#[expect(clippy::disallowed_types)]";

/// The declaration that compiles the proof module into the crate.
pub const PROOF_MODULE_DECL: &str = "mod clippy_paths_resolve;";

/// One `clippy.toml` line, by the closed set of shapes the configs use.
#[derive(Debug, PartialEq, Eq)]
pub enum ConfigLine<'a> {
    /// An empty or whitespace-only line.
    Blank,
    /// A `#` comment.
    Comment,
    /// A top-level `key = value` line; `value` is `[` when it opens an array.
    Key { key: &'a str, value: &'a str },
    /// A one-line `{ path = "..", .. },` ban entry.
    Entry(&'a str),
    /// The `]` that closes an array.
    Close,
}

/// Why a `clippy.toml` refuses to parse into policy items.
#[derive(Debug, PartialEq, Eq)]
pub enum ConfigRefusal<'a> {
    /// A line of no known shape (a `[table]`, a spaceless `key=value`, ..).
    Unclassified { line: usize, text: &'a str },
    /// A ban entry outside any array.
    EntryOutsideArray { line: usize, text: &'a str },
    /// A key line inside an open array.
    KeyInsideArray { line: usize, text: &'a str },
    /// A `]` with no open array.
    CloseOutsideArray { line: usize },
    /// An array still open at the end of the file.
    UnclosedArray { key: &'a str },
}

impl ConfigRefusal<'_> {
    /// The refusal as a sentence naming its line.
    pub fn describe(&self) -> String {
        match self {
            Self::Unclassified { line, text } => format!("line {line} has no known shape: {text}"),
            Self::EntryOutsideArray { line, text } => {
                format!("line {line} is a ban entry outside any array: {text}")
            }
            Self::KeyInsideArray { line, text } => {
                format!("line {line} is a key inside an open array: {text}")
            }
            Self::CloseOutsideArray { line } => format!("line {line} closes no open array"),
            Self::UnclosedArray { key } => format!("the `{key}` array is never closed"),
        }
    }
}

/// One policy item: a ban entry under the key of its enclosing array, or a
/// top-level key line (`array` is `None`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy<'a> {
    pub array: Option<&'a str>,
    pub line: &'a str,
}

/// Whether `c` can appear in a TOML bare key.
pub const fn is_key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '-'
}

/// The shape of one config line, or `None` when it has no known shape.
pub fn classify(text: &str) -> Option<ConfigLine<'_>> {
    let text = text.trim();
    if text.is_empty() {
        return Some(ConfigLine::Blank);
    }
    if text.starts_with('#') {
        return Some(ConfigLine::Comment);
    }
    if text == "]" {
        return Some(ConfigLine::Close);
    }
    if text.starts_with(ENTRY_PREFIX) && text.ends_with("},") {
        return Some(ConfigLine::Entry(text));
    }
    text.split_once(" = ")
        .filter(|(key, _)| !key.is_empty() && key.chars().all(is_key_char))
        .map(|(key, value)| ConfigLine::Key { key, value })
}

/// The policy items of a config, each entry paired with its array's key, or
/// the first line that does not fit the closed shape set.
pub fn policy(config: &str) -> Result<Vec<Policy<'_>>, ConfigRefusal<'_>> {
    let mut open: Option<&str> = None;
    let mut items = Vec::new();
    for (line, raw) in (1usize..).zip(config.lines()) {
        let text = raw.trim();
        let Some(shape) = classify(raw) else {
            return Err(ConfigRefusal::Unclassified { line, text });
        };
        match (shape, open) {
            (ConfigLine::Blank | ConfigLine::Comment, _) => {}
            (ConfigLine::Key { key, value }, None) => {
                items.push(Policy {
                    array: None,
                    line: text,
                });
                if value == "[" {
                    open = Some(key);
                }
            }
            (ConfigLine::Key { .. }, Some(_)) => {
                return Err(ConfigRefusal::KeyInsideArray { line, text });
            }
            (ConfigLine::Entry(entry), Some(array)) => items.push(Policy {
                array: Some(array),
                line: entry,
            }),
            (ConfigLine::Entry(_), None) => {
                return Err(ConfigRefusal::EntryOutsideArray { line, text });
            }
            (ConfigLine::Close, Some(_)) => open = None,
            (ConfigLine::Close, None) => return Err(ConfigRefusal::CloseOutsideArray { line }),
        }
    }
    open.map_or(Ok(items), |key| Err(ConfigRefusal::UnclosedArray { key }))
}

/// The policy items of the config `name`, asserting it parses.
pub fn parsed<'a>(name: &str, config: &'a str) -> Vec<Policy<'a>> {
    let items = policy(config);
    assert!(
        items.is_ok(),
        "{name} refused: {}",
        items
            .as_ref()
            .err()
            .map(ConfigRefusal::describe)
            .unwrap_or_default()
    );
    items.unwrap_or_default()
}

/// The items of `root` that `own` does not repeat in the same array.
pub fn missing_from<'a>(root: &[Policy<'a>], own: &[Policy<'a>]) -> Vec<Policy<'a>> {
    root.iter()
        .filter(|item| !own.contains(item))
        .copied()
        .collect()
}

/// Whether a banned path is a type: its last segment is capitalised.
pub fn is_type_path(path: &str) -> bool {
    path.rsplit("::")
        .next()
        .is_some_and(|leaf| leaf.starts_with(|c: char| c.is_ascii_uppercase()))
}

/// Whether the proof line `line` names `path` as the whole path of a
/// `let _ = ::path;` value, or of a trait method on a named receiver,
/// `let _ = <Receiver as ::Trait>::method;`, each with an optional turbofish.
pub fn names_method(line: &str, path: &str) -> bool {
    let ends = |rest: &str| rest == ";" || rest.starts_with("::<");
    if line
        .strip_prefix(&format!("let _ = ::{path}"))
        .is_some_and(ends)
    {
        return true;
    }
    path.rsplit_once("::").is_some_and(|(owner, method)| {
        line.strip_prefix("let _ = <")
            .and_then(|rest| rest.split_once(&format!(" as ::{owner}>::{method}")))
            .is_some_and(|(_, tail)| ends(tail))
    })
}

/// Whether the proof line `line` names the type `path` in a typed `let`.
pub fn names_type(line: &str, path: &str) -> bool {
    line == format!("let _: Option<::{path}> = None;")
}

/// Whether `lib` compiles the proof module unconditionally.
///
/// Exactly one unindented line is the declaration; the code before it (each
/// line cut at its first `//`) closes every brace it opens, so no enclosing
/// item can be configured away; and the nearest non-empty code line above it
/// ends an item (`;` or `}`) or is one lone inner attribute, so no outer
/// attribute (a `#[cfg(..)]` above, one spread over several lines, or one
/// sharing a line with an inner attribute) applies to it.
pub fn declares_proof_module(lib: &str) -> bool {
    let lines: Vec<&str> = lib.lines().collect();
    let mut decls = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| **line == PROOF_MODULE_DECL);
    let (Some((at, _)), None) = (decls.next(), decls.next()) else {
        return false;
    };
    let code_above: Vec<&str> = lines
        .iter()
        .take(at)
        .copied()
        .map(|line| line.split_once("//").map_or(line, |(code, _)| code).trim())
        .filter(|line| !line.is_empty())
        .collect();
    let opened: usize = code_above
        .iter()
        .map(|line| line.matches('{').count())
        .sum();
    let closed: usize = code_above
        .iter()
        .map(|line| line.matches('}').count())
        .sum();
    opened == closed
        && code_above.last().is_none_or(|above| {
            above.ends_with(';')
                || above.ends_with('}')
                || (above.starts_with("#![")
                    && above.ends_with(']')
                    && above.matches('#').count() == 1)
        })
}

/// The `clippy.toml` array and the proof expectation of a banned path's kind.
pub fn kind_of(path: &str) -> (&'static str, &'static str) {
    if is_type_path(path) {
        (TYPES_KEY, EXPECT_TYPE)
    } else {
        (METHODS_KEY, EXPECT_METHOD)
    }
}

/// The trimmed proof line directly above the one naming `path`, if the proof
/// names it at all.
pub fn proof_line_above(proof_lines: &[&str], path: &str) -> Option<String> {
    let at = proof_lines.iter().position(|line| {
        if is_type_path(path) {
            names_type(line, path)
        } else {
            names_method(line, path)
        }
    })?;
    let before = at.checked_sub(1)?;
    proof_lines.get(before).map(|line| (*line).to_owned())
}
