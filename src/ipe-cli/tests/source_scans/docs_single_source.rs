//! A fact a page repeats equals the one home that authors it, and the guide
//! index and `README.md` link only what exists.
//!
//! `README.md`'s mirrored blocks are `ipe_docs`'s `readme_mirror` test, its
//! shape table `shapes_doc_table_matches_init_shape_all`, and the commands the
//! scaffolded agents guide runs `every_guide_claim_resolves`.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

const README: &str = include_str!("../../../../README.md");
const GUIDE_INDEX: &str = include_str!("../../../../docs/guide/README.md");
const GETTING_STARTED: &str = include_str!("../../../../docs/guide/getting-started.md");
const PACKAGE_PAGE: &str = include_str!("../../../../docs/guide/package.md");
const PACKAGE_SCHEMA: &str = include_str!("../../../stdlib/Ipe/Package.ipe");
const INIT_HELP: &str = include_str!("../../help/init.md");
const CAPABILITIES_HELP: &str = include_str!("../../help/check-capabilities.md");
const CAPABILITIES_RENDERER: &str = include_str!("../../src/driver/commands_pkg.rs");

/// One place a page lists the shapes `ipe init` takes: the list sits between
/// `open` and `close`, its names separated by `separator`.
struct ShapeList {
    page: &'static str,
    text: &'static str,
    open: &'static str,
    close: &'static str,
    separator: char,
}

const SHAPE_LISTS: [ShapeList; 4] = [
    ShapeList {
        page: "help/init.md arguments",
        text: INIT_HELP,
        open: "- `[<shape>]` — ",
        close: " (default",
        separator: '|',
    },
    ShapeList {
        page: "help/init.md options",
        text: INIT_HELP,
        open: "select the shape without a positional (",
        close: ")",
        separator: '|',
    },
    ShapeList {
        page: "templates/AGENTS.md.in",
        text: ipe::agents_guide::ASSET,
        open: "Shapes: `",
        close: "`",
        separator: '|',
    },
    ShapeList {
        page: "docs/guide/getting-started.md",
        text: GETTING_STARTED,
        open: "asks the shape (",
        close: ")",
        separator: '/',
    },
];

/// The text between the first `open` and the next `close` after it.
fn between<'a>(text: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let (_, after) = text.split_once(open)?;
    after.split_once(close).map(|(inside, _)| inside)
}

/// The first word of every backticked span of `text`.
fn code_words(text: &str) -> Vec<&str> {
    text.split('`')
        .skip(1)
        .step_by(2)
        .filter_map(|span| span.split_whitespace().next())
        .collect()
}

/// The field names of the schema's `Package` record.
fn schema_fields(schema: &str) -> Vec<&str> {
    between(schema, "type alias Package =", "}")
        .unwrap_or_default()
        .split(['{', ','])
        .filter_map(|field| field.split_once(':'))
        .map(|(name, _)| name.trim())
        .collect()
}

/// The first column of the manifest page's `## Fields` table.
fn documented_fields(page: &str) -> Vec<&str> {
    page.split_once("\n## Fields\n")
        .map_or("", |(_, after)| after)
        .lines()
        .take_while(|line| !line.starts_with("## "))
        .filter_map(|line| line.strip_prefix("| `"))
        .filter_map(|row| row.split_once('`'))
        .map(|(name, _)| name)
        .collect()
}

/// The constructors of the schema's `Capability` type.
fn schema_capabilities(schema: &str) -> Vec<&str> {
    between(schema, "type Capability\n", "\n\n")
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.trim().strip_prefix(['=', '|']))
        .filter_map(|ctor| ctor.split_whitespace().next())
        .collect()
}

/// The capability names the manifest page's vocabulary sentence lists.
fn documented_capabilities(page: &str) -> Vec<&str> {
    code_words(between(page, "The vocabulary:", "for a browser port").unwrap_or_default())
}

/// The shapes `ipe init` takes, sorted.
fn init_shapes() -> Vec<String> {
    let mut shapes: Vec<String> = ipe::init::InitShape::ALL
        .iter()
        .map(|shape| format!("{shape:?}").to_lowercase())
        .collect();
    shapes.sort_unstable();
    shapes
}

/// The names `list` finds in `text`, sorted.
fn listed_shapes(list: &ShapeList, text: &str) -> Vec<String> {
    let mut names: Vec<String> = between(text, list.open, list.close)
        .map(|inside| {
            inside
                .split(list.separator)
                .map(|name| {
                    name.trim_matches(|c: char| c == '`' || c.is_whitespace())
                        .to_owned()
                })
                .collect()
        })
        .unwrap_or_default();
    names.sort_unstable();
    names
}

/// The relative paths `page` links, anchors dropped.
fn local_links(page: &str) -> BTreeSet<&str> {
    page.split("](")
        .skip(1)
        .filter_map(|rest| rest.split_once(')'))
        .map(|(target, _)| target.split_once('#').map_or(target, |(path, _)| path))
        .filter(|path| !path.is_empty() && !path.contains("://") && !path.starts_with("mailto:"))
        .collect()
}

/// The links of `page` that name nothing under `dir`.
fn dangling<'a>(page: &'a str, dir: &Path) -> Vec<&'a str> {
    local_links(page)
        .into_iter()
        .filter(|link| !dir.join(link).exists())
        .collect()
}

fn repo_root() -> PathBuf {
    e2e_support::manifest_dir!().join("../..")
}

/// The pages under `docs/guide`, the index itself aside.
fn guide_pages() -> io::Result<BTreeSet<String>> {
    let mut pages = BTreeSet::new();
    for entry in std::fs::read_dir(repo_root().join("docs/guide"))? {
        let name = entry?.file_name();
        if let Some(name) = name.to_str()
            && name != "README.md"
            && Path::new(name).extension().is_some_and(|ext| ext == "md")
        {
            pages.insert(name.to_owned());
        }
    }
    Ok(pages)
}

/// The pages of `pages` that `index` does not link.
fn unlinked<'a>(pages: &'a BTreeSet<String>, index: &str) -> Vec<&'a str> {
    let linked = local_links(index);
    pages
        .iter()
        .map(String::as_str)
        .filter(|page| !linked.contains(page))
        .collect()
}

#[test]
fn the_manifest_field_table_lists_the_package_record() {
    let fields = schema_fields(PACKAGE_SCHEMA);
    assert!(fields.contains(&"name"), "{fields:?}");
    assert_eq!(documented_fields(PACKAGE_PAGE), fields);
}

#[test]
fn a_field_missing_from_the_table_is_seen() {
    let page = PACKAGE_PAGE.replacen("| `icon` |", "| icon |", 1);
    assert_ne!(documented_fields(&page), schema_fields(PACKAGE_SCHEMA));
}

#[test]
fn the_manifest_vocabulary_lists_every_capability() {
    let capabilities = schema_capabilities(PACKAGE_SCHEMA);
    assert!(capabilities.contains(&"Network"), "{capabilities:?}");
    assert_eq!(documented_capabilities(PACKAGE_PAGE), capabilities);
}

#[test]
fn a_capability_missing_from_the_vocabulary_is_seen() {
    let page = PACKAGE_PAGE.replacen("`Clock`, `Random`", "`Random`", 1);
    assert_ne!(
        documented_capabilities(&page),
        schema_capabilities(PACKAGE_SCHEMA)
    );
}

#[test]
fn every_browser_port_axis_the_manifest_page_names_exists() {
    let axes = code_words(between(PACKAGE_PAGE, "for a browser port (", ")").unwrap_or_default());
    assert!(!axes.is_empty());
    for axis in axes {
        assert!(
            ipe_kernels::WebCapability::from_ctor(axis).is_some(),
            "docs/guide/package.md names no browser port `{axis}`"
        );
    }
}

/// The `<tag>:` prefix of every tagged line `check capabilities --plain` writes.
fn plain_line_prefixes(renderer: &str) -> Vec<&str> {
    between(renderer, "fn render_capabilities_plain(", "\n}")
        .unwrap_or_default()
        .split("writeln!(out, \"")
        .skip(1)
        .filter_map(|line| line.split_once(":{").map(|(tag, _)| tag))
        .collect()
}

#[test]
fn the_capabilities_help_names_every_tagged_plain_line() {
    let prefixes = plain_line_prefixes(CAPABILITIES_RENDERER);
    assert_eq!(
        prefixes,
        ["frame", "frame-program", "frame-not-applicable", "serves"]
    );
    let unnamed: Vec<&str> = prefixes
        .into_iter()
        .filter(|tag| !CAPABILITIES_HELP.contains(&format!("`{tag}:")))
        .collect();
    assert!(
        unnamed.is_empty(),
        "help/check-capabilities.md misses {unnamed:?}"
    );
}

/// Words naming the compiler's own guarantees and test layout, which a user page
/// never needs.
const COMPILER_PROCESS_WORDS: [&str; 3] = ["SEAL", e2e_support::bin::E2E_VAR, "tests/golden"];

/// The pages a user reads, as directories under the repository root.
const USER_DOC_DIRS: [&str; 6] = [
    "docs/guide",
    "docs/topics",
    "docs/idioms",
    "docs/constructs",
    "src/compiler/diagnostics/explain",
    "src/ipe-cli/help",
];

/// The compiler-process words `text` uses.
fn process_words(text: &str) -> Vec<&'static str> {
    COMPILER_PROCESS_WORDS
        .into_iter()
        .filter(|word| text.contains(word))
        .collect()
}

#[test]
fn user_docs_name_no_compiler_process_words() -> io::Result<()> {
    let root = repo_root();
    let mut offenders = Vec::new();
    for dir in USER_DOC_DIRS {
        let mut pages = 0_usize;
        for entry in std::fs::read_dir(root.join(dir))? {
            let path = entry?.path();
            if path.extension().is_none_or(|ext| ext != "md") {
                continue;
            }
            pages += 1;
            for word in process_words(&std::fs::read_to_string(&path)?) {
                offenders.push(format!("{}: {word}", path.display()));
            }
        }
        assert!(pages > 0, "{dir} holds no page");
    }
    assert!(offenders.is_empty(), "{offenders:#?}");
    Ok(())
}

#[test]
fn a_compiler_process_word_is_seen() {
    assert_eq!(
        process_words("see `tests/golden/x`, the SEAL"),
        ["SEAL", "tests/golden"]
    );
}

#[test]
fn every_shape_list_is_the_one_ipe_init_takes() {
    for list in &SHAPE_LISTS {
        assert_eq!(
            listed_shapes(list, list.text),
            init_shapes(),
            "{}",
            list.page
        );
    }
}

#[test]
fn a_shape_missing_from_a_list_is_seen() {
    for list in &SHAPE_LISTS {
        let inside = between(list.text, list.open, list.close).unwrap_or_default();
        let shorter = list
            .text
            .replacen(inside, &inside.replacen("tui", "", 1), 1);
        assert_ne!(
            listed_shapes(list, &shorter),
            init_shapes(),
            "{}",
            list.page
        );
    }
}

#[test]
fn the_guide_index_links_every_guide_page() -> io::Result<()> {
    let pages = guide_pages()?;
    assert!(pages.contains("getting-started.md"), "{pages:?}");
    assert_eq!(unlinked(&pages, GUIDE_INDEX), Vec::<&str>::new());
    assert_eq!(
        dangling(GUIDE_INDEX, &repo_root().join("docs/guide")),
        Vec::<&str>::new()
    );
    Ok(())
}

#[test]
fn a_page_the_index_drops_is_seen() -> io::Result<()> {
    let pages = guide_pages()?;
    let index = GUIDE_INDEX.replace("](getting-started.md)", "]()");
    assert!(unlinked(&pages, &index).contains(&"getting-started.md"));
    Ok(())
}

#[test]
fn every_relative_readme_link_resolves() {
    assert_eq!(dangling(README, &repo_root()), Vec::<&str>::new());
}

#[test]
fn a_dangling_link_is_seen() {
    assert_eq!(
        dangling("[a](no-such-page.md#part) [b](#here)", &repo_root()),
        vec!["no-such-page.md"]
    );
}
