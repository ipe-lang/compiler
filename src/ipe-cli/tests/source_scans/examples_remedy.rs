//! No shipped text names the nonexistent `ipe install` verb.
//!
//! The Rust-FFI install command is `ipe rust install`; a bare `ipe install`
//! never dispatches (only `ipe rust <add|remove|install>` does). A README, an
//! explain page, or the message catalog that still spells the remedy as
//! `ipe install` teaches a command that fails the moment a user types it —
//! principle 5 (a diagnostic's fix must actually clear it).
//!
//! The scan is a literal, case-sensitive word-pair match: `ipe` and `install`
//! adjacent and separated by exactly one space, bounded by non-word
//! characters on both ends. `install` directly followed by `.` (a filename
//! like `install.sh`) is not a hit — that is a script name, not the verb.

use std::path::{Path, PathBuf};

/// Whether `c` continues a word: the match must be bounded by non-word
/// characters on both sides, so `ipe-install` or `multipe install` never hit.
const fn is_word_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
}

/// Every `(line number, column)` the banned word pair `ipe install` occurs at
/// in `source`, skipping a hit immediately followed by `.` (an `install.sh`
/// filename, not the verb).
fn hits(source: &str) -> Vec<(usize, usize)> {
    const NEEDLE: &str = "ipe install";
    let mut found = Vec::new();
    for (line_no, line) in source.lines().enumerate() {
        for (at, _) in line.match_indices(NEEDLE) {
            let before = line.get(..at).and_then(|head| head.chars().next_back());
            let after_idx = at.saturating_add(NEEDLE.len());
            let after = line.get(after_idx..).and_then(|tail| tail.chars().next());
            if before.is_some_and(is_word_char) {
                continue;
            }
            if after.is_some_and(|c| c == '.' || is_word_char(c)) {
                continue;
            }
            found.push((line_no.saturating_add(1), at.saturating_add(1)));
        }
    }
    found
}

/// The `README.md` directly under each child of `dir` (one level deep).
fn readmes_under(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .map(|dir| dir.join("README.md"))
        .filter(|readme| readme.is_file())
        .collect();
    paths.sort();
    paths
}

/// The markdown files directly under `dir`.
fn markdown_in(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_file() && path.extension().is_some_and(|ext| ext == "md"))
        .collect();
    files.sort();
    files
}

/// Every file this scan reads: READMEs the FFI examples ship, the explain
/// pages, and the message catalog.
fn scanned_files() -> Vec<PathBuf> {
    let joined = e2e_support::manifest_dir!().join("..").join("..");
    let root = std::fs::canonicalize(&joined).unwrap_or(joined);
    let mut files = vec![
        root.join("src")
            .join("ipe-cli")
            .join("text")
            .join("messages.md"),
    ];
    files.extend(readmes_under(&root.join("examples").join("ffi")));
    files.extend(markdown_in(
        &root
            .join("src")
            .join("compiler")
            .join("diagnostics")
            .join("explain"),
    ));
    assert!(
        files.len() > 2,
        "the FFI example/explain walk found suspiciously few files: {files:?}"
    );
    files
}

/// No README, explain page, or message the CLI ships spells the nonexistent
/// `ipe install` verb.
#[test]
fn no_shipped_text_names_ipe_install_verb() {
    let mut found = Vec::new();
    for path in scanned_files() {
        let source = std::fs::read_to_string(&path);
        assert!(source.is_ok(), "read {}: {source:?}", path.display());
        let Ok(source) = source else {
            continue;
        };
        for (line, col) in hits(&source) {
            found.push(format!("{}:{line}:{col}", path.display()));
        }
    }
    assert!(
        found.is_empty(),
        "`ipe install` does not exist — only `ipe rust install` does; reword each \
         remedy to `ipe rust install`:\n{}",
        found.join("\n")
    );
}

/// The matcher bites the banned phrase and leaves the real verb and the
/// installer script name alone.
#[test]
fn no_shipped_text_names_ipe_install_verb_bites() {
    assert_eq!(hits("run `ipe install --yes` first"), vec![(1, 6)]);
    assert_eq!(hits("ipe install"), vec![(1, 1)]);
    assert!(hits("run `ipe rust install --yes` first").is_empty());
    assert!(hits("the ipe install.sh script").is_empty());
    assert!(hits("sh ipe-install.sh").is_empty());
    assert!(hits("curl -o ipe-install.sh ... && sh ipe-install.sh").is_empty());
    assert!(hits("see install.sh for the installer").is_empty());
}
