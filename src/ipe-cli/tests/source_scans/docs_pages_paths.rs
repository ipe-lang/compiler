//! The docs site redeploys when a page the binary embeds changes: the push
//! filter of `docs-pages.yml` lists every `include_dir!` directory of the doc
//! bundle.

use std::path::Path;

use ipe::doc_bundle::SERVED_PAGE_DIRS;

const BUNDLE: &str = include_str!("../../src/doc_bundle.rs");
const WORKFLOW: &str = include_str!("../../../../.github/workflows/docs-pages.yml");

/// The repository directories `source` embeds with `include_dir!`, or the text
/// of an invocation this cannot read.
fn embedded_dirs(source: &str) -> Result<Vec<&str>, &str> {
    source
        .split("include_dir!(")
        .skip(1)
        .map(|rest| {
            rest.trim_start()
                .strip_prefix("\"$CARGO_MANIFEST_DIR/../../")
                .and_then(|literal| literal.split_once('"'))
                .map(|(dir, _)| dir)
                .ok_or(rest)
        })
        .collect()
}

/// The entries of the `paths:` filter in `workflow`.
fn push_paths(workflow: &str) -> Vec<&str> {
    workflow
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != "paths:")
        .skip(1)
        .take_while(|line| line.starts_with("- ") || line.starts_with('#'))
        .filter_map(|line| line.strip_prefix("- "))
        .map(|entry| entry.trim_matches('"'))
        .collect()
}

/// Whether a change under `dir` matches one of `paths`.
fn redeploys(paths: &[&str], dir: &str) -> bool {
    paths
        .iter()
        .filter_map(|path| path.strip_suffix("/**"))
        .any(|root| Path::new(dir).starts_with(root))
}

#[test]
fn every_embedded_docs_dir_redeploys_the_site() {
    let dirs = embedded_dirs(BUNDLE);
    assert!(dirs.is_ok(), "unreadable include_dir!: {dirs:?}");
    let dirs = dirs.unwrap_or_default();
    assert_eq!(
        dirs.len(),
        SERVED_PAGE_DIRS.len(),
        "one embedded directory per served docs directory: {dirs:?}"
    );
    let paths = push_paths(WORKFLOW);
    assert!(
        !paths.iter().any(|path| path.starts_with('!')),
        "an exclusion could drop an embedded directory: {paths:?}"
    );
    for dir in dirs {
        assert!(
            redeploys(&paths, dir),
            "docs-pages.yml must list `{dir}/**`: {paths:?}"
        );
    }
}

#[test]
fn a_filter_that_misses_an_embedded_dir_is_refused() {
    let workflow = "on:\n  push:\n    paths:\n      - \"src/**\"\n      # pages\n      \
                    - \"docs/guide/**\"\n  workflow_dispatch:\n";
    let paths = push_paths(workflow);
    assert_eq!(paths, ["src/**", "docs/guide/**"]);
    assert!(redeploys(&paths, "docs/guide"));
    assert!(!redeploys(&paths, "docs/topics"));
    assert!(!redeploys(&paths, "docs/guides"));
    assert!(embedded_dirs("include_dir!(concat!(dir));").is_err());
}
