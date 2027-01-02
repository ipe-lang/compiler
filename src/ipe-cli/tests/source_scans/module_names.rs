//! No shipped text names a standard-library module that does not exist.
//!
//! A desktop app is a `Web.tea` app packaged with `ipe release build web
//! desktop`: there is no `WebView` module. A name in a message, explain page,
//! help page, template, guide or stdlib doc comment that no module answers to
//! sends the reader to an `import` the compiler refuses.
//!
//! Two tiers:
//! * user-facing text: every `Ipe.X` name is a module, a namespace of one, or a
//!   member of one;
//! * compiler and runtime source: no `WebView` module or `WebView.` member,
//!   the spelling that reaches diagnostics and runtime errors.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use crate::source_tree::rust_sources;

/// Directories whose every file is text a user reads.
const TEXT_DIRS: &[&str] = &[
    "src/compiler/diagnostics/explain",
    "src/ipe-cli/text",
    "src/ipe-cli/help",
    "src/ipe-cli/templates",
    "docs/guide",
    "docs/topics",
    "docs/idioms",
    "src/stdlib/Ipe",
    "src/stdlib/kernel-docs",
];

/// Single files a user reads.
const TEXT_FILES: &[&str] = &["README.md"];

/// Source roots whose strings reach a user as diagnostics or runtime errors.
const SOURCE_ROOTS: &[&str] = &[
    "src/compiler",
    "src/ipe-cli/src",
    "src/runtime/rust/src",
    "src/lsp",
];

/// Names a page spells only to say, or to show, that no such module is there.
const SPELLED_AS_ABSENT: &[&str] = &[
    // IPE-N0035: `Cmd` and `Sub` are only reached through a shape.
    "Ipe.Cmd",
    "Ipe.Sub",
    // IPE-N0025: a user module squatting on the reserved namespace.
    "Ipe.Extra",
    // The agent guide: there is no prelude module to import.
    "Ipe.Prelude",
];

const MAX_TEXT_ENTRIES: usize = 4096;

pub fn repo_root() -> PathBuf {
    let joined = e2e_support::manifest_dir!().join("..").join("..");
    std::fs::canonicalize(&joined).unwrap_or(joined)
}

/// Every module name the toolchain answers to.
fn known_modules() -> BTreeSet<String> {
    ipe_stdlib::STDLIB
        .iter()
        .map(|row| row.dotted.to_owned())
        .chain(
            ipe_canon::STDLIB_MODULE_QUALIFIERS
                .iter()
                .map(|(path, _)| path.join(".")),
        )
        .collect()
}

const fn is_ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Every `Ipe.Capitalised[.Capitalised]*` name in `line`.
fn ipe_names(line: &str) -> Vec<&str> {
    let mut names = Vec::new();
    for (at, root) in line.match_indices("Ipe") {
        let before = line.get(..at).and_then(|head| head.chars().next_back());
        if before.is_some_and(|c| is_ident_char(c) || c == '.') {
            continue;
        }
        let bare = at.saturating_add(root.len());
        let mut end = bare;
        while let Some(tail) = line.get(end..).and_then(|rest| rest.strip_prefix('.')) {
            if !tail.starts_with(|c: char| c.is_ascii_uppercase()) {
                break;
            }
            let len = tail.find(|c| !is_ident_char(c)).unwrap_or(tail.len());
            end = end.saturating_add(1).saturating_add(len);
        }
        if end > bare
            && let Some(name) = line.get(at..end)
        {
            names.push(name);
        }
    }
    names
}

/// Whether `name` is a module, a namespace of one, or a member of one.
fn resolves(name: &str, modules: &BTreeSet<String>) -> bool {
    let namespace = format!("{name}.");
    if modules.contains(name) || modules.iter().any(|m| m.starts_with(&namespace)) {
        return true;
    }
    let mut head = name;
    while let Some((prefix, _)) = head.rsplit_once('.') {
        if modules.contains(prefix) {
            return true;
        }
        head = prefix;
    }
    false
}

/// Whether a segment of `name` is the `WebView` module that does not exist.
fn names_webview(name: &str) -> bool {
    name.split('.')
        .any(|segment| segment.eq_ignore_ascii_case("WebView"))
}

/// Whether `line` reaches a member through a bare `WebView.` qualifier.
fn webview_member(line: &str) -> bool {
    ["WebView.", "Webview."].iter().any(|needle| {
        line.match_indices(needle).any(|(at, found)| {
            let before = line.get(..at).and_then(|head| head.chars().next_back());
            let after = line
                .get(at.saturating_add(found.len())..)
                .and_then(|tail| tail.chars().next());
            !before.is_some_and(|c| is_ident_char(c) || c == '.')
                && after.is_some_and(|c| c.is_ascii_lowercase())
        })
    })
}

/// The offences of one line of user-facing text.
fn text_offences<'a>(line: &'a str, modules: &BTreeSet<String>) -> Vec<&'a str> {
    let mut offences: Vec<&str> = ipe_names(line)
        .into_iter()
        .filter(|name| !SPELLED_AS_ABSENT.contains(name))
        .filter(|name| names_webview(name) || !resolves(name, modules))
        .collect();
    if webview_member(line) || line.contains("Web/WebView") {
        offences.push(line.trim());
    }
    offences
}

/// The offences of one line of compiler or runtime source.
fn source_offences(line: &str) -> Vec<&str> {
    let mut offences: Vec<&str> = ipe_names(line)
        .into_iter()
        .filter(|name| names_webview(name))
        .collect();
    if webview_member(line) {
        offences.push(line.trim());
    }
    offences
}

/// Every file under `dir` with its contents.
#[allow(clippy::expect_used)] // an unreadable page must fail the scan, never be skipped
pub fn text_files(dir: &Path) -> Vec<(PathBuf, String)> {
    let mut dirs = vec![dir.to_path_buf()];
    let mut files = Vec::new();
    let mut entries = 0usize;
    while let Some(next) = dirs.pop() {
        for entry in std::fs::read_dir(&next).expect("read a text directory") {
            let entry = entry.expect("read a text directory entry");
            entries = entries.saturating_add(1);
            assert!(
                entries <= MAX_TEXT_ENTRIES,
                "more than {MAX_TEXT_ENTRIES} entries under {}",
                dir.display()
            );
            let path = entry.path();
            if entry
                .file_type()
                .expect("read a text entry's type")
                .is_dir()
            {
                dirs.push(path);
            } else {
                let text = std::fs::read_to_string(&path).expect("read a text file");
                files.push((path, text));
            }
        }
    }
    files.sort();
    files
}

/// Every user-facing text file, each listed root checked to hold one.
#[allow(clippy::expect_used)] // an unreadable page must fail the scan, never be skipped
pub fn user_facing_text() -> Vec<(PathBuf, String)> {
    let root = repo_root();
    let mut all = Vec::new();
    for dir in TEXT_DIRS {
        let files = text_files(&root.join(dir));
        assert!(!files.is_empty(), "the scan read no file under {dir}");
        all.extend(files);
    }
    for file in TEXT_FILES {
        let path = root.join(file);
        let text = std::fs::read_to_string(&path).expect("read a text file");
        all.push((path, text));
    }
    all
}

#[test]
fn user_facing_text_names_only_real_modules() {
    let modules = known_modules();
    let mut offences = Vec::new();
    for (path, text) in user_facing_text() {
        for (index, line) in text.lines().enumerate() {
            for offence in text_offences(line, &modules) {
                offences.push(format!(
                    "{}:{}: {offence}",
                    path.display(),
                    index.saturating_add(1)
                ));
            }
        }
    }
    assert!(
        offences.is_empty(),
        "text names a module the standard library does not have:\n{}",
        offences.join("\n")
    );
}

#[test]
fn compiler_and_runtime_source_names_no_webview_module() {
    let root = repo_root();
    let mut offences = Vec::new();
    for tree in SOURCE_ROOTS {
        let sources = rust_sources(&root.join(tree));
        assert!(!sources.is_empty(), "the scan read no source under {tree}");
        for (name, text) in sources {
            for (index, line) in text.lines().enumerate() {
                for offence in source_offences(line) {
                    offences.push(format!(
                        "{tree}/{name}:{}: {offence}",
                        index.saturating_add(1)
                    ));
                }
            }
        }
    }
    assert!(
        offences.is_empty(),
        "there is no `WebView` module; a desktop app is a `Web.tea` app built with \
         `web desktop`:\n{}",
        offences.join("\n")
    );
}

#[test]
fn every_absent_name_is_still_spelled_and_still_absent() {
    let modules = known_modules();
    let text = user_facing_text();
    for absent in SPELLED_AS_ABSENT {
        assert!(
            !resolves(absent, &modules),
            "{absent} is a module now; drop it from the list"
        );
        assert!(
            text.iter()
                .any(|(_, page)| page.lines().any(|line| ipe_names(line).contains(absent))),
            "no page spells {absent}; drop it from the list"
        );
    }
}

#[test]
fn the_module_name_scan_bites() {
    let modules = known_modules();
    for line in [
        "an `Ipe.WebView` app",
        "`Ipe.Webview` keeps the Model",
        "import Ipe.Tea.WebView.Cmd",
        "Ipe.Ui.WebView",
        "`Ipe.Js` is the transport",
        "import Ipe.Core.Http as Http",
        "call `WebView.app`",
        "the Web/WebView shape",
    ] {
        assert!(!text_offences(line, &modules).is_empty(), "missed: {line}");
    }
    for line in [
        "import Ipe.Tea.Web",
        "the `Ipe.Tea.*` namespace",
        "`Ipe.Maybe.Maybe` and `Ipe.String.join`",
        "an Android `WebView`",
        "android.webkit.WebView.enable()",
        "a WKWebView.load",
    ] {
        assert!(
            text_offences(line, &modules).is_empty(),
            "false hit: {line}"
        );
    }
    assert!(!source_offences("\"Webview.app: no backend\"").is_empty());
    assert!(!source_offences("//! an `Ipe.WebView` app").is_empty());
    assert!(source_offences("enum AppShape { WebView }").is_empty());
}
