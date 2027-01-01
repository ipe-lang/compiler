//! The Rust version floor has one source: the toolchain `rust-toolchain.toml`
//! pins. Both installers, the README and every served docs page that names a
//! Rust version name that one.

use std::path::{Path, PathBuf};

use ipe::doc_bundle::SERVED_PAGE_DIRS;

fn repo_root() -> PathBuf {
    e2e_support::manifest_dir!().join("../..")
}

fn read(path: &Path) -> String {
    let read = std::fs::read_to_string(path);
    assert!(read.is_ok(), "could not read {}: {read:?}", path.display());
    read.unwrap_or_default()
}

/// The channel `rust-toolchain.toml` pins.
fn pinned_channel() -> String {
    let channel = read(&repo_root().join("rust-toolchain.toml"))
        .parse::<toml::Table>()
        .ok()
        .and_then(|table| {
            table
                .get("toolchain")
                .and_then(|toolchain| toolchain.get("channel"))
                .and_then(toml::Value::as_str)
                .map(str::to_owned)
        });
    assert!(channel.is_some(), "rust-toolchain.toml pins a channel");
    channel.unwrap_or_default()
}

/// Every value `script` assigns on a line that opens with `assignment` and
/// closes the value with `quote`.
fn assigned<'s>(script: &'s str, assignment: &str, quote: char) -> Vec<&'s str> {
    script
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix(assignment))
        .filter_map(|rest| rest.split_once(quote).map(|(value, _)| value))
        .collect()
}

/// The dotted version `word` opens with.
fn dotted_version(word: &str) -> Option<&str> {
    let start = word.trim_start_matches(['(', '*', '`', '>', '=', '≥']);
    let end = start
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(start.len());
    let version = start.get(..end)?.trim_end_matches('.');
    version.contains('.').then_some(version)
}

/// Every dotted version `text` names right after the word "Rust", however its
/// lines wrap.
fn named_rust_versions(text: &str) -> Vec<&str> {
    let mut words = text.split_whitespace().peekable();
    let mut versions = Vec::new();
    while let Some(word) = words.next() {
        if word.trim_matches(|c: char| !c.is_ascii_alphanumeric()) != "Rust" {
            continue;
        }
        let _qualifier = words.next_if(|w| matches!(*w, ">=" | "≥" | "version" | "toolchain"));
        if let Some(version) = words.peek().copied().and_then(dotted_version) {
            versions.push(version);
        }
    }
    versions
}

/// The README and every Markdown file of the served docs directories.
fn pages() -> Vec<PathBuf> {
    let mut pages = vec![repo_root().join("README.md")];
    for dir in SERVED_PAGE_DIRS {
        let path = repo_root().join("docs").join(dir);
        let listed = std::fs::read_dir(&path).and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()
        });
        assert!(
            listed.is_ok(),
            "could not list {}: {listed:?}",
            path.display()
        );
        pages.extend(
            listed
                .unwrap_or_default()
                .into_iter()
                .filter(|page| page.extension().is_some_and(|ext| ext == "md")),
        );
    }
    pages
}

#[test]
fn both_installers_require_the_pinned_toolchain() {
    let pin = pinned_channel();
    for (installer, assignment, quote) in [
        ("install.sh", "MIN_CARGO_VERSION=\"", '"'),
        ("install.bat", "$MinCargo = [version]'", '\''),
    ] {
        let script = read(&repo_root().join(installer));
        assert_eq!(
            assigned(&script, assignment, quote),
            [pin.as_str()],
            "{installer} must assign the floor once, as rust-toolchain.toml pins it"
        );
    }
}

#[test]
fn every_page_names_the_pinned_toolchain() {
    let pin = pinned_channel();
    let mut naming = Vec::new();
    for page in pages() {
        let text = read(&page);
        for version in named_rust_versions(&text) {
            assert_eq!(
                version,
                pin,
                "{} names a Rust version other than the pinned toolchain",
                page.display()
            );
            naming.push(page.clone());
        }
    }
    for page in ["README.md", "docs/guide/install.md"] {
        assert!(
            naming.contains(&repo_root().join(page)),
            "{page} must name the Rust version it requires"
        );
    }
}

#[test]
fn a_floor_is_found_however_it_is_written() {
    for text in [
        "Rust 1.85 or later",
        "Install Rust\n1.85, then",
        "**Rust** >= 1.85.",
        "(Rust version 1.85)",
        "Rust toolchain `1.85`",
        "Rust ≥1.85",
    ] {
        assert_eq!(named_rust_versions(text), ["1.85"], "{text:?}");
    }
    for text in ["the Rust 2024 edition", "Rust and C", "in Rust. 3 steps"] {
        assert!(named_rust_versions(text).is_empty(), "{text:?}");
    }
    assert_eq!(
        assigned(
            "$MinCargo = [version]'1.85.0'\n",
            "$MinCargo = [version]'",
            '\''
        ),
        ["1.85.0"]
    );
}
