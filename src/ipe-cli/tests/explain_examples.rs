#![forbid(unsafe_code)]
//! Every fenced or indented block on every page `ipe doc` serves meets its verdict.
//!
//! The explain pages are the registry's own: every code in `ALL_CODES` whose
//! `explain_page` exists is scanned, so a new code's page is checked the
//! moment it exists. The doc pages are every page under each directory in
//! [`ipe::doc_bundle::SERVED_PAGE_DIRS`] — the exact table that drives what
//! `ipe doc` serves, so a kind added to the bundle is scanned here the moment
//! it is served ([`every_served_kind_is_scanned`] proves the two sets stay
//! equal), plus every page [`ipe::doc_bundle::EMBEDDED_ASSETS`] serves from a
//! body another command also writes. Each block is judged through
//! [`ipe::doc_fence::scan`]:
//!
//! - a check block (` ```ipe `) must be accepted;
//! - an error block must be refused with its expected code: the page's own
//!   code on an explain page, the code its info string names on a doc page;
//!   refused with any other code, or accepted, is a mismatch;
//! - a skip block (` ```ipe ipe:skip <reason> `) is not compiled;
//! - an excerpt block (` ```ipe ipe:excerpt <examples/…path> `) is not
//!   compiled — its body must occur verbatim in the named example file;
//! - a bare fence with no info string, or a four-space indented block outside
//!   a list/table/blockquote, is always a mismatch: a served page cannot hide
//!   uncompiled Ipê in either shape.
//!
//! A check or error block is the one module of a scratch project, judged
//! in-process through the build front end (`ipe::front_check`: type-check,
//! decoder gate, lowering, emit; no cargo). No import is ever injected; a
//! block with no module header is wrapped in `module Main exposing (..)`,
//! and given a `main` when it defines none, since a program root must name
//! its entry. A block with a header is judged as written, at the file its
//! header names: `Main` is the project's entry, any other module a library's
//! one exposed module (judged short of emit, as no build emits a library
//! module). Every mismatch is reported at once.
//!
//! `explain_examples/known_rot.txt` lists the `page:line` blocks still
//! failing: a listed block must still mismatch, so the ledger can only shrink.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use ipe::contained_path::ContainedRelPath;
use ipe::doc_fence::{self, Block, ExampleRel, ExcerptMiss, Kind, Page};
use ipe::project_root::SourceTree;
use ipe_diagnostics::{ALL_CODES, Code, explain_page};

/// The blocks known to fail, one `page:line` per line.
const KNOWN_ROT: &str = include_str!("explain_examples/known_rot.txt");

/// What the front end made of one block.
#[derive(Debug)]
enum Outcome {
    /// The program was accepted.
    Accepted,
    /// The program was refused with this diagnostic code.
    Refused(Code),
    /// The check could not run (I/O, usage); the text says why.
    Failed(String),
}

/// One block whose outcome is not the one its fence asks for.
#[derive(Debug)]
struct Mismatch {
    /// `<page>:<line>`, the ledger key.
    key: String,
    /// Expected against actual.
    detail: String,
}

/// The `main` a fragment writing none is judged with: the program root a
/// fragment is wrapped into must name its entry (`IPE-L0136`). A unit `main`
/// names no module, so the fragment's own imports stay its whole inventory.
const FRAGMENT_MAIN: &str = "\nmain : ()\nmain =\n    ()\n";

/// The full program for a block body: as-is with a module header, else
/// wrapped, with [`FRAGMENT_MAIN`] placed after its imports when the
/// fragment defines no top-level `main`.
fn program_source(body: &str) -> String {
    let has_header = body
        .lines()
        .find(|l| !l.trim().is_empty())
        .is_some_and(|l| l.trim_start().starts_with("module "));
    let writes_main = body.lines().any(|l| {
        l.strip_prefix("main")
            .is_some_and(|rest| rest.trim_start().starts_with([':', '=']))
    });
    match (has_header, writes_main) {
        (true, _) => format!("{body}\n"),
        (false, true) => format!("module Main exposing (..)\n\n{body}\n"),
        (false, false) => {
            let (imports, rest) = split_imports(body);
            format!("module Main exposing (..)\n\n{imports}{FRAGMENT_MAIN}\n{rest}\n")
        }
    }
}

/// `body` split after its leading import section (imports, their indented
/// continuation lines, blank lines and comments), so a declaration placed
/// between the halves keeps the fragment's own end of file: a fragment that
/// ends mid-definition still ends there.
fn split_imports(body: &str) -> (&str, &str) {
    let mut cut = 0;
    let mut in_import = false;
    for line in body.split_inclusive('\n') {
        let starts_import = line.starts_with("import ");
        let continues = in_import && line.starts_with([' ', '\t']);
        let filler = line.trim().is_empty() || line.trim_start().starts_with("--");
        if !(starts_import || continues || filler) {
            break;
        }
        in_import = starts_import || continues || (in_import && filler);
        cut += line.len();
    }
    body.split_at(cut)
}

/// The module a program's header names, when its first line is a header
/// naming a dotted module path.
fn header_module(source: &str) -> Option<&str> {
    let header = source.lines().find(|l| !l.trim().is_empty())?;
    let name = header
        .trim_start()
        .strip_prefix("module ")?
        .split_whitespace()
        .next()?;
    name.split('.')
        .all(|segment| {
            segment
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_uppercase())
                && segment
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_')
        })
        .then_some(name)
}

/// The one-module project holding `source`, at the file its header names.
fn snippet_tree(source: &str) -> SourceTree {
    match header_module(source) {
        Some(module) if module != "Main" => SourceTree::new()
            .module(module, source)
            .field(&format!("exposedModules = [ \"{module}\" ]")),
        _ => SourceTree::main(source),
    }
}

/// Judge one program source as a scratch project under `dir`.
fn front_check(dir: &Path, source: &str) -> Outcome {
    let scratch = match snippet_tree(source).resolve_under(dir) {
        Ok(scratch) => scratch,
        Err(e) => return Outcome::Failed(format!("scratch project under {}: {e}", dir.display())),
    };
    match ipe::front_check(scratch.root()) {
        Ok(()) => Outcome::Accepted,
        Err(ipe::CliError::Pipeline { diag, .. }) => Outcome::Refused(diag.code()),
        Err(other) => Outcome::Failed(other.to_string()),
    }
}

/// What a compiled block asks of the front end.
#[derive(Clone, Copy, Debug)]
enum Expect {
    /// The program must be accepted.
    Accepted,
    /// The program must be refused with this code.
    Refused(Code),
}

/// The mismatch text for `outcome` against `expect`, or `None` when it meets it.
fn verdict(expect: Expect, outcome: &Outcome) -> Option<String> {
    match (expect, outcome) {
        (Expect::Accepted, Outcome::Accepted) => None,
        (Expect::Refused(want), Outcome::Refused(got)) if want == *got => None,
        (Expect::Accepted, Outcome::Refused(got)) => Some(format!(
            "expected the program to be accepted; refused with {}",
            got.as_str()
        )),
        (Expect::Refused(want), Outcome::Refused(got)) => Some(format!(
            "expected a refusal with {}; refused with {}",
            want.as_str(),
            got.as_str()
        )),
        (Expect::Refused(want), Outcome::Accepted) => Some(format!(
            "expected a refusal with {}; the program was accepted",
            want.as_str()
        )),
        (Expect::Accepted | Expect::Refused(_), Outcome::Failed(why)) => {
            Some(format!("the check could not run: {why}"))
        }
    }
}

/// The repository's `examples/` directory, the one root an excerpt may quote.
fn examples_root() -> PathBuf {
    let joined = e2e_support::manifest_dir!().join("../../examples");
    std::fs::canonicalize(&joined).unwrap_or(joined)
}

/// Judge an excerpt block: its declared path must resolve to a file inside
/// `examples` (a symlink out of it refused) and its body must occur there as
/// a run of whole lines.
fn judge_excerpt(examples: &Path, rel: &ExampleRel, body: &str) -> Option<String> {
    let shown = rel.as_path().display();
    let contained = match ContainedRelPath::parse(examples, rel.within_examples()) {
        Ok(contained) => contained,
        Err(e) => return Some(format!("excerpt path {shown} escapes examples/: {e}")),
    };
    let path = contained.resolved();
    if !path.is_file() {
        return Some(format!("excerpt names a file that does not exist: {shown}"));
    }
    match std::fs::read_to_string(path) {
        Ok(contents) => match doc_fence::excerpt_occurs(body, &contents) {
            Ok(()) => None,
            Err(ExcerptMiss::Empty) => Some(format!(
                "excerpt of {shown} has an empty body, which any file would hold"
            )),
            Err(ExcerptMiss::Absent) => Some(format!(
                "excerpt body is not a run of whole lines of {shown}"
            )),
        },
        Err(e) => Some(format!("could not read excerpt file {shown}: {e}")),
    }
}

/// Judge one compiled block body as a scratch project under `dir`.
fn judge_compiled(dir: &Path, expect: Expect, body: &str) -> Option<String> {
    verdict(expect, &front_check(dir, &program_source(body)))
}

/// Every mismatch on one page: refused fences and blocks missing their verdict.
fn judge_page(name: &str, text: &str, page: Page, scratch: &Path) -> Vec<Mismatch> {
    let dir_stem: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect();
    doc_fence::scan(text, page)
        .into_iter()
        .filter_map(|item| match item {
            Err(refusal) => Some(Mismatch {
                key: format!("{name}:{}", refusal.line),
                detail: format!("fence refused: {:?}", refusal.error),
            }),
            Ok(Block {
                kind: Kind::Skip(_),
                ..
            }) => None,
            Ok(Block {
                line,
                kind: Kind::Unlabelled,
                ..
            }) => Some(Mismatch {
                key: format!("{name}:{line}"),
                detail: "a bare fence with no info string is never checked; tag it `ipe`, \
                    `ipe ipe:skip <reason>`, or `ipe ipe:excerpt <path>`"
                    .to_owned(),
            }),
            Ok(Block {
                line,
                kind: Kind::Indented,
                ..
            }) => Some(Mismatch {
                key: format!("{name}:{line}"),
                detail: "a four-space indented block outside a list, table, or blockquote \
                    reads as code but is never checked; fence it instead"
                    .to_owned(),
            }),
            Ok(Block {
                line,
                kind: Kind::Excerpt(rel),
                body,
            }) => judge_excerpt(&examples_root(), &rel, &body).map(|detail| Mismatch {
                key: format!("{name}:{line}"),
                detail,
            }),
            Ok(Block {
                line,
                kind: Kind::Check,
                body,
            }) => judge_compiled(
                &scratch.join(format!("{dir_stem}_{line}")),
                Expect::Accepted,
                &body,
            )
            .map(|detail| Mismatch {
                key: format!("{name}:{line}"),
                detail,
            }),
            Ok(Block {
                line,
                kind: Kind::Error(code),
                body,
            }) => judge_compiled(
                &scratch.join(format!("{dir_stem}_{line}")),
                Expect::Refused(code),
                &body,
            )
            .map(|detail| Mismatch {
                key: format!("{name}:{line}"),
                detail,
            }),
        })
        .collect()
}

/// The ledger's `page:line` entries, comments and blank lines dropped.
fn ledger(text: &str) -> BTreeSet<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// Every reason the corpus under `prefix` is red against the ledger.
///
/// A mismatch the ledger does not list is red, and so is a ledger entry under
/// `prefix` that no longer mismatches.
fn reconcile(prefix: &str, mismatches: &[Mismatch], ledger: &BTreeSet<&str>) -> Vec<String> {
    let failing: BTreeSet<&str> = mismatches.iter().map(|m| m.key.as_str()).collect();
    let unlisted = mismatches
        .iter()
        .filter(|m| !ledger.contains(m.key.as_str()))
        .map(|m| format!("{}: {}", m.key, m.detail));
    let healed = ledger
        .iter()
        .filter(|k| k.starts_with(prefix) && !failing.contains(*k))
        .map(|k| format!("{k}: no longer fails; remove it from known_rot.txt"));
    unlisted.chain(healed).collect()
}

/// A fresh scratch directory for one corpus, outside every checkout so no
/// enclosing manifest roots a block's imports.
fn scratch(corpus: &str) -> PathBuf {
    let dir = ipe_test_temp::temp_root().join(format!(
        "ipe_explain_examples_{corpus}_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Fail once, listing every problem.
fn assert_clean(corpus: &str, problems: &[String]) {
    assert!(
        problems.is_empty(),
        "{} {corpus} block(s) do not meet their verdict:\n{}",
        problems.len(),
        problems.join("\n")
    );
}

/// The codes with an explain page, the universe the explain corpus covers.
fn codes_with_pages() -> BTreeSet<&'static str> {
    ALL_CODES
        .iter()
        .filter(|c| explain_page(**c).is_some())
        .map(|c| c.as_str())
        .collect()
}

/// Every explain page the registry holds, with its code.
fn explain_corpus() -> Vec<(Code, &'static str)> {
    ALL_CODES
        .iter()
        .filter_map(|code| explain_page(*code).map(|text| (*code, text)))
        .collect()
}

/// Judge every `.md` page under `docs/<dir>` but its `README.md`.
#[allow(clippy::expect_used)] // an unreadable docs tree IS the failure
fn judge_doc_dir(dir: &str, scratch: &Path) -> Vec<Mismatch> {
    let root = e2e_support::manifest_dir!().join("../../docs").join(dir);
    let mut pages: Vec<PathBuf> = std::fs::read_dir(&root)
        .expect("read the docs directory")
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "md"))
        .filter(|p| p.file_name().is_some_and(|n| n != "README.md"))
        .collect();
    pages.sort();
    assert!(!pages.is_empty(), "no pages under {}", root.display());
    let mut mismatches = Vec::new();
    for path in pages {
        let text = std::fs::read_to_string(&path).expect("read a docs page");
        let file = path
            .file_name()
            .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
        let name = format!("docs/{dir}/{file}");
        mismatches.extend(judge_page(&name, &text, Page::Doc, scratch));
    }
    mismatches
}

#[test]
fn explain_pages() {
    let scratch = scratch("explain");
    let mismatches: Vec<Mismatch> = explain_corpus()
        .into_iter()
        .flat_map(|(code, text)| {
            let name = format!("explain/{}.md", code.as_str());
            judge_page(&name, text, Page::Explain(code), &scratch)
        })
        .collect();
    assert_clean(
        "explain-page",
        &reconcile("explain/", &mismatches, &ledger(KNOWN_ROT)),
    );
}

/// One `#[test]` per `docs/<dir>` corpus, and [`SCANNED_DOC_DIRS`] built from
/// the same rows, so the set [`every_served_kind_is_scanned`] compares is
/// exactly the set of corpora a test runs.
macro_rules! doc_corpora {
    ($($test:ident => $dir:literal),+ $(,)?) => {
        /// The `docs/<dir>` corpora a `#[test]` here scans, one per row of
        /// [`doc_corpora`].
        const SCANNED_DOC_DIRS: &[&str] = &[$($dir),+];
        $(
            #[test]
            fn $test() {
                let mismatches = judge_doc_dir($dir, &scratch($dir));
                assert_clean(
                    concat!("docs/", $dir),
                    &reconcile(concat!("docs/", $dir, "/"), &mismatches, &ledger(KNOWN_ROT)),
                );
            }
        )+
    };
}

doc_corpora! {
    construct_pages => "constructs",
    idiom_pages => "idioms",
    topic_pages => "topics",
    guide_pages => "guide",
}

/// The ledger and report name of an embedded asset page: `asset/<kind>:<key>`.
fn asset_page_name(kind: ipe::doc_bundle::DocKind, key: &str) -> String {
    format!("asset/{}:{key}", kind.prefix())
}

/// Every page [`ipe::doc_bundle::EMBEDDED_ASSETS`] serves, named and with its body.
fn asset_corpus() -> Vec<(String, &'static str)> {
    ipe::doc_bundle::EMBEDDED_ASSETS
        .iter()
        .map(|&(kind, key, _, body)| (asset_page_name(kind, key), body))
        .collect()
}

#[test]
fn asset_pages() {
    let scratch = scratch("asset");
    let mismatches: Vec<Mismatch> = asset_corpus()
        .into_iter()
        .flat_map(|(name, body)| judge_page(&name, body, Page::Doc, &scratch))
        .collect();
    assert_clean(
        "asset-page",
        &reconcile("asset/", &mismatches, &ledger(KNOWN_ROT)),
    );
}

#[test]
#[allow(clippy::expect_used)] // an unreadable explain directory IS the failure
fn every_registered_code_page_was_visited() {
    let visited: BTreeSet<&str> = explain_corpus()
        .into_iter()
        .map(|(code, _)| code.as_str())
        .collect();
    assert_eq!(visited, codes_with_pages());
    let dir = e2e_support::manifest_dir!().join("../compiler/diagnostics/explain");
    let on_disk: BTreeSet<String> = std::fs::read_dir(&dir)
        .expect("read the explain directory")
        .filter_map(Result::ok)
        .filter_map(|e| {
            e.file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(".md"))
                .map(str::to_owned)
        })
        .collect();
    let visited_owned: BTreeSet<String> = visited.iter().map(|c| (*c).to_owned()).collect();
    assert_eq!(
        visited_owned, on_disk,
        "every explain page on disk is a visited registry page"
    );
}

/// This file's corpora must match exactly what `ipe doc` serves — the checker
/// SSOT: a kind [`ipe::doc_bundle::OVERLAY_KINDS`] gains, or a row
/// [`ipe::doc_bundle::EMBEDDED_ASSETS`] gains, is scanned here the moment it is
/// served, never discovered later as a silent gap.
#[test]
fn every_served_kind_is_scanned() {
    let served: BTreeSet<&str> = ipe::doc_bundle::SERVED_PAGE_DIRS.iter().copied().collect();
    let scanned: BTreeSet<&str> = SCANNED_DOC_DIRS.iter().copied().collect();
    assert_eq!(
        scanned, served,
        "this file's docs/<dir> corpora must match every directory ipe doc serves"
    );
    let served_assets: BTreeSet<String> = ipe::doc_bundle::EMBEDDED_ASSETS
        .iter()
        .map(|&(kind, key, _, _)| asset_page_name(kind, key))
        .collect();
    let scanned_assets: Vec<String> = asset_corpus().into_iter().map(|(name, _)| name).collect();
    assert_eq!(
        scanned_assets.len(),
        served_assets.len(),
        "every embedded asset page has its own name"
    );
    assert_eq!(
        scanned_assets.into_iter().collect::<BTreeSet<_>>(),
        served_assets,
        "this file's asset corpus must match every embedded asset ipe doc serves"
    );
}

#[test]
fn every_ledger_entry_names_a_scanned_corpus() {
    let mut prefixes = vec!["explain/".to_owned(), "asset/".to_owned()];
    prefixes.extend(SCANNED_DOC_DIRS.iter().map(|d| format!("docs/{d}/")));
    let stray: Vec<&str> = ledger(KNOWN_ROT)
        .into_iter()
        .filter(|k| !prefixes.iter().any(|p| k.starts_with(p.as_str())))
        .collect();
    assert!(
        stray.is_empty(),
        "ledger entries outside every corpus: {stray:?}"
    );
}

/// Judge a synthetic page through the same path the corpora take.
fn judge_synthetic(test_name: &str, text: &str, page: Page) -> Vec<Mismatch> {
    judge_page("synthetic.md", text, page, &scratch(test_name))
}

#[test]
fn error_block_failing_with_other_code_is_a_mismatch() {
    // A parse error on a page for a name-resolution code: the vacuous pass.
    let text = "```ipe ipe:error\nx = = 1\n```\n";
    let found = judge_synthetic(
        "error_block_failing_with_other_code_is_a_mismatch",
        text,
        Page::Explain(ipe_diagnostics::IPE_N0004),
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found
            .iter()
            .all(|m| m.detail.contains("refused with IPE-P")),
        "{found:?}"
    );
}

#[test]
fn error_block_refused_with_its_own_code_meets_its_verdict() {
    let text = "```ipe ipe:error\nmain : Task ()\nmain =\n    Iox.println \"hi\"\n```\n";
    let found = judge_synthetic(
        "error_block_refused_with_its_own_code_meets_its_verdict",
        text,
        Page::Explain(ipe_diagnostics::IPE_N0004),
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn error_block_that_compiles_is_a_mismatch() {
    let text = "```ipe ipe:error\nx : Int\nx = 1\n```\n";
    let found = judge_synthetic(
        "error_block_that_compiles_is_a_mismatch",
        text,
        Page::Explain(ipe_diagnostics::IPE_N0004),
    );
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found.iter().all(|m| m.detail.contains("was accepted")),
        "{found:?}"
    );
}

#[test]
fn check_block_needing_an_import_is_a_mismatch() {
    let text = "```ipe\nmain : Task ()\nmain =\n    Io.println \"hi\"\n```\n";
    let found = judge_synthetic(
        "check_block_needing_an_import_is_a_mismatch",
        text,
        Page::Doc,
    );
    assert_eq!(found.len(), 1, "{found:?}");
    let imported =
        "```ipe\nimport Ipe.Io as Io\n\nmain : Task ()\nmain =\n    Io.println \"hi\"\n```\n";
    let found = judge_synthetic(
        "check_block_needing_an_import_is_a_mismatch_imported",
        imported,
        Page::Doc,
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn lowering_code_error_block_is_judged_past_typecheck() {
    // Type-checks, then lowering refuses a `Float` `Set` element.
    let text = "```ipe ipe:error\nimport Ipe.Set as Set\n\ns : Set.Set Float\ns =\n    Set.fromList [ 1.5 ]\n```\n";
    let found = judge_synthetic(
        "lowering_code_error_block_is_judged_past_typecheck",
        text,
        Page::Explain(ipe_diagnostics::IPE_L0117),
    );
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn skip_block_is_not_compiled() {
    let text = "```ipe ipe:skip needs a second module\nx = = 1\n```\n";
    assert!(judge_synthetic("skip_block_is_not_compiled", text, Page::Doc).is_empty());
}

#[test]
fn an_untagged_fence_in_a_served_page_is_a_mismatch() {
    let text = "```\nx = 1\n```\n";
    let found = judge_synthetic(
        "an_untagged_fence_in_a_served_page_is_a_mismatch",
        text,
        Page::Doc,
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn an_indented_code_block_outside_a_container_is_a_mismatch() {
    let text = "Prose.\n\n    x = 1\n\nMore prose.\n";
    let found = judge_synthetic(
        "an_indented_code_block_outside_a_container_is_a_mismatch",
        text,
        Page::Doc,
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn an_excerpt_absent_from_its_example_is_a_mismatch() {
    let text = "```ipe ipe:excerpt examples/wasm/counter/src/Main.ipe\nZZZ_NOT_IN_FILE_ZZZ\n```\n";
    let found = judge_synthetic(
        "an_excerpt_absent_from_its_example_is_a_mismatch",
        text,
        Page::Doc,
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn an_empty_excerpt_is_a_mismatch() {
    let text = "```ipe ipe:excerpt examples/wasm/counter/src/Main.ipe\n\n```\n";
    let found = judge_synthetic("an_empty_excerpt_is_a_mismatch", text, Page::Doc);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(
        found.iter().all(|m| m.detail.contains("empty body")),
        "{found:?}"
    );
}

#[test]
fn an_excerpt_of_a_line_fragment_is_a_mismatch() {
    let text = "```ipe ipe:excerpt examples/wasm/counter/src/Main.ipe\nmodule Ma\n```\n";
    let found = judge_synthetic(
        "an_excerpt_of_a_line_fragment_is_a_mismatch",
        text,
        Page::Doc,
    );
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn an_excerpt_naming_a_path_outside_examples_is_refused() {
    for raw in [
        "examples/../src/ipe-cli/src/lib.rs",
        "src/ipe-cli/src/lib.rs",
        "/etc/passwd",
        "examples\\..\\Cargo.toml",
        "examplesX/x.ipe",
    ] {
        let text = format!("```ipe ipe:excerpt {raw}\nmodule Main exposing (main)\n```\n");
        let found = judge_synthetic(
            "an_excerpt_naming_a_path_outside_examples_is_refused",
            &text,
            Page::Doc,
        );
        assert_eq!(found.len(), 1, "{raw}: {found:?}");
        assert!(
            found
                .iter()
                .all(|m| m.detail.starts_with("fence refused: ExcerptPath(")),
            "{raw}: {found:?}"
        );
    }
}

/// The containment proof runs against `examples/` itself, so a file the
/// repository root contains but `examples/` does not is refused even when a
/// symlink inside `examples/` names it.
#[test]
#[cfg(unix)]
fn an_excerpt_through_a_symlink_out_of_examples_is_refused() {
    let base = scratch("an_excerpt_through_a_symlink_out_of_examples_is_refused");
    let examples = base.join("examples");
    std::fs::create_dir_all(&examples).expect("make examples");
    std::fs::write(base.join("secret.ipe"), "module Main exposing (main)\n").expect("write");
    std::os::unix::fs::symlink(base.join("secret.ipe"), examples.join("leak.ipe"))
        .expect("symlink");
    let rel = ExampleRel::parse("examples/leak.ipe").expect("a well-formed path");
    let detail = judge_excerpt(&examples, &rel, "module Main exposing (main)");
    assert!(
        detail
            .as_deref()
            .is_some_and(|d| d.contains("escapes examples/")),
        "{detail:?}"
    );
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn an_excerpt_matching_its_example_meets_its_verdict() {
    let text =
        "```ipe ipe:excerpt examples/wasm/counter/src/Main.ipe\nmodule Main exposing (main)\n```\n";
    let found = judge_synthetic(
        "an_excerpt_matching_its_example_meets_its_verdict",
        text,
        Page::Doc,
    );
    assert!(found.is_empty(), "{found:?}");
}

fn mismatch(key: &str) -> Mismatch {
    Mismatch {
        key: key.to_owned(),
        detail: "expected the program to be accepted; refused with IPE-N0004".to_owned(),
    }
}

#[test]
fn ledgered_block_that_passes_is_red() {
    let ledgered = ledger("# known\nexplain/IPE-N0004.md:12\n");
    let red = reconcile("explain/", &[], &ledgered);
    assert_eq!(
        red,
        vec!["explain/IPE-N0004.md:12: no longer fails; remove it from known_rot.txt".to_owned()]
    );
    // An entry of another corpus is that corpus's to reconcile.
    assert!(reconcile("docs/topics/", &[], &ledgered).is_empty());
    assert!(
        reconcile(
            "explain/",
            &[mismatch("explain/IPE-N0004.md:12")],
            &ledgered
        )
        .is_empty()
    );
}

#[test]
fn unledgered_mismatch_is_red() {
    let red = reconcile(
        "explain/",
        &[mismatch("explain/IPE-N0004.md:40")],
        &ledger("explain/IPE-N0004.md:12\n"),
    );
    assert_eq!(red.len(), 2, "{red:?}");
    assert!(
        red.iter()
            .any(|r| r.starts_with("explain/IPE-N0004.md:40: expected"))
    );
}
