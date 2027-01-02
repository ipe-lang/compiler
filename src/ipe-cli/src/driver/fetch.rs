//! The fetching commands' one door to the package cache.
//!
//! A [`FetchPermit`] is minted only in this file, by the doors
//! [`fetch_locked`] and [`fetch_locked_at`], each taking one of the seven
//! [`FetchingCommand`]s. [`crate::materialize::materialize_locked`] is
//! reachable through them alone, and a source scan keeps the editor and the
//! snapshot reader from naming any item that reaches a door: they read the
//! cache as it is and refuse a missing tree.

use std::path::Path;

use super::analysis_root;
use crate::CliError;
use crate::project_root::ProjectRoot;
use crate::screen;
use crate::text;

/// The commands that fetch locked, missing index dependency trees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchingCommand {
    /// `ipe dev build`.
    DevBuild,
    /// `ipe dev run`.
    DevRun,
    /// `ipe dev watch`, at start and on each cycle.
    DevWatch,
    /// `ipe release build`.
    ReleaseBuild,
    /// `ipe release run`.
    ReleaseRun,
    /// `ipe test`.
    Test,
    /// `ipe check types`.
    CheckTypes,
}

/// Proof that the caller is one of the [`FetchingCommand`]s.
///
/// The field and the only constructor are private to this file, so no other
/// module can make a value.
#[derive(Debug)]
pub struct FetchPermit {
    _command: FetchingCommand,
}

impl FetchPermit {
    /// The permit of `command`.
    const fn new(command: FetchingCommand) -> Self {
        Self { _command: command }
    }
}

/// Fetch the locked index trees `root` lacks, as `command`.
///
/// One line on stderr names how many trees were fetched, when any was.
///
/// # Errors
/// Every refusal of [`crate::materialize::materialize_locked`].
pub fn fetch_locked(root: &ProjectRoot, command: FetchingCommand) -> Result<(), CliError> {
    let done = crate::materialize::materialize_locked(root, FetchPermit::new(command))?;
    if done.fetched > 0 {
        screen::chatter(
            screen::Stream::Stderr,
            screen::Tone::Aux,
            &text::msg::packages_fetched(&done.fetched),
        );
    }
    Ok(())
}

/// [`fetch_locked`] over the project an analysis command names from `cwd`.
///
/// # Errors
/// Every refusal of [`analysis_root`] and [`fetch_locked`].
pub fn fetch_locked_at(
    cwd: &Path,
    arg: Option<&str>,
    command: FetchingCommand,
) -> Result<(), CliError> {
    let (root, _) = analysis_root(cwd, arg.map(Path::new))?;
    fetch_locked(&root, command)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use proc_macro2::{Delimiter, Group, TokenStream, TokenTree};

    use super::FetchingCommand;

    /// How `command` is typed, and the command after it in declaration order.
    const fn spelled(command: FetchingCommand) -> (&'static str, Option<FetchingCommand>) {
        use FetchingCommand as C;
        match command {
            C::DevBuild => ("ipe dev build", Some(C::DevRun)),
            C::DevRun => ("ipe dev run", Some(C::DevWatch)),
            C::DevWatch => ("ipe dev watch", Some(C::ReleaseBuild)),
            C::ReleaseBuild => ("ipe release build", Some(C::ReleaseRun)),
            C::ReleaseRun => ("ipe release run", Some(C::Test)),
            C::Test => ("ipe test", Some(C::CheckTypes)),
            C::CheckTypes => ("ipe check types", None),
        }
    }

    /// Every page that lists the commands fetching a missing package names
    /// each of them.
    #[test]
    fn the_fetch_lists_name_every_fetching_command() {
        let pages = [
            ("help/doc.md", include_str!("../../help/doc.md")),
            (
                "docs/guide/publishing.md",
                include_str!("../../../../docs/guide/publishing.md"),
            ),
        ];
        for (page, text) in pages {
            let mut next = Some(FetchingCommand::DevBuild);
            while let Some(command) = next {
                let (spelling, after) = spelled(command);
                assert!(
                    text.contains(&format!("`{spelling}`")),
                    "{page} does not name `{spelling}`"
                );
                next = after;
            }
        }
    }

    /// The only files that may call the materialiser.
    const MATERIALIZER_CALLERS: [&str; 2] = ["materialize.rs", "driver/fetch.rs"];

    /// The only files that may call the fetch door: the command entry points
    /// and the watch's cycle.
    const DOOR_CALLERS: [&str; 4] = [
        "driver/fetch.rs",
        "driver/commands.rs",
        "driver/commands_pkg.rs",
        "watch.rs",
    ];

    /// The only files that may name the permit.
    const PERMIT_NAMERS: [&str; 3] = ["driver/fetch.rs", "driver/mod.rs", "materialize.rs"];

    /// Readers that must never fetch, whatever the allow-lists above say. Each
    /// covers its submodules.
    const NEVER_FETCH: [&str; 2] = ["source_snapshot.rs", "lsp.rs"];

    /// The fetch door itself and the materialiser behind it.
    const DOORS: [&str; 3] = ["materialize_locked", "fetch_locked", "fetch_locked_at"];

    /// Names that reach a fetch without being a driver item: the permit, and
    /// the help table's accessor, which hands out every command handler.
    const INDIRECT_NAMES: [&str; 2] = ["FetchPermit", "handler"];

    /// Files outside the driver that may name a fetching item: the re-export,
    /// the command table and the binary.
    const ENTRY_NAMERS: [&str; 3] = ["lib.rs", "help.rs", "main.rs"];

    /// The command entry points that call a door, which the derived set must hold.
    const ENTRIES: [&str; 7] = [
        "run_watch",
        "run_build_body",
        "run_release_body",
        "release_pipeline",
        "run_run_with_args",
        "run_check_types_in",
        "run_test",
    ];

    /// The watch's functions that fetch, which the derived set must hold. A
    /// reader takes the watch's resolution from that module, never one of these.
    const WATCH_DOORS: [&str; 2] = ["run", "spawn"];

    /// Every fetching command variant, each of which a command entry point must name.
    const VARIANTS: [&str; 7] = [
        "FetchingCommand::DevBuild",
        "FetchingCommand::DevRun",
        "FetchingCommand::DevWatch",
        "FetchingCommand::ReleaseBuild",
        "FetchingCommand::ReleaseRun",
        "FetchingCommand::Test",
        "FetchingCommand::CheckTypes",
    ];

    /// A `fn`, `const` or `static` item of the driver or the watch.
    struct Item {
        name: String,
        public: bool,
        refs: BTreeSet<String>,
        watch: BTreeSet<String>,
    }

    /// `text` with every line comment removed, so a doc link is not a call.
    fn code(text: &str) -> String {
        text.lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Whether `path` is a reader that must never fetch, or a submodule of one.
    fn never_fetches(path: &str) -> bool {
        NEVER_FETCH.iter().any(|reader| {
            path == *reader
                || reader
                    .strip_suffix(".rs")
                    .and_then(|module| path.strip_prefix(module))
                    .is_some_and(|rest| rest.starts_with('/'))
        })
    }

    /// Whether `path` is the watch or one of its submodules.
    fn is_watch(path: &str) -> bool {
        path == "watch.rs" || path.starts_with("watch/")
    }

    /// Whether `path` is a file holding only tests.
    fn is_test_file(path: &str) -> bool {
        path.ends_with("/tests.rs") || path.contains("/tests/")
    }

    fn is_punct(tree: &TokenTree, c: char) -> bool {
        matches!(tree, TokenTree::Punct(punct) if punct.as_char() == c)
    }

    fn is_brace(tree: &TokenTree) -> bool {
        matches!(tree, TokenTree::Group(group) if group.delimiter() == Delimiter::Brace)
    }

    /// Whether `tree` is the bracket of a `cfg` attribute that holds under `test` only.
    fn is_test_cfg(tree: &TokenTree) -> bool {
        let TokenTree::Group(attribute) = tree else {
            return false;
        };
        let trees: Vec<TokenTree> = attribute.stream().into_iter().collect();
        let [TokenTree::Ident(cfg), TokenTree::Group(predicate)] = trees.as_slice() else {
            return false;
        };
        let words = idents(&predicate.stream().into_iter().collect::<Vec<_>>());
        attribute.delimiter() == Delimiter::Bracket
            && *cfg == "cfg"
            && words.contains("test")
            && !words.contains("not")
    }

    /// Whether `tree` is the attribute body `[cfg(test)]`, with no other
    /// predicate beside `test`.
    fn is_exactly_cfg_test(tree: &TokenTree) -> bool {
        let TokenTree::Group(attribute) = tree else {
            return false;
        };
        attribute.delimiter() == Delimiter::Bracket
            && attribute.stream().to_string().replace(' ', "") == "cfg(test)"
    }

    /// `stream` without the items a test-only `cfg` gates. An inner
    /// `#![cfg(test)]` gates the whole scope it opens.
    fn production(stream: TokenStream) -> Vec<TokenTree> {
        let mut kept = Vec::new();
        let mut gated = false;
        let mut trees = stream.into_iter().peekable();
        while let Some(tree) = trees.next() {
            if is_punct(&tree, '#') && trees.peek().is_some_and(is_test_cfg) {
                let _ = trees.next();
                gated = true;
            } else if is_punct(&tree, '#') && trees.peek().is_some_and(|t| is_punct(t, '!')) {
                kept.push(tree);
                kept.extend(trees.next());
                if trees.peek().is_some_and(is_exactly_cfg_test) {
                    return Vec::new();
                }
            } else if gated {
                gated = !(is_punct(&tree, ';') || is_brace(&tree));
            } else if let TokenTree::Group(group) = tree {
                let inner = production(group.stream()).into_iter().collect();
                kept.push(TokenTree::Group(Group::new(group.delimiter(), inner)));
            } else {
                kept.push(tree);
            }
        }
        kept
    }

    /// Every identifier in `trees`, at any depth. Literals and comments hold none.
    fn idents(trees: &[TokenTree]) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for tree in trees {
            match tree {
                TokenTree::Ident(ident) => {
                    found.insert(ident.to_string());
                }
                TokenTree::Group(group) => {
                    let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                    found.extend(idents(&inner));
                }
                TokenTree::Punct(_) | TokenTree::Literal(_) => {}
            }
        }
        found
    }

    /// The names `trees` take from the `watch` module, at any depth: the
    /// segment after `watch::`, every name of a `watch::{..}` group, `*`, and
    /// `as` when the module is renamed.
    fn watch_names(trees: &[TokenTree]) -> BTreeSet<String> {
        let mut found = BTreeSet::new();
        for (at, tree) in trees.iter().enumerate() {
            if let TokenTree::Group(group) = tree {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                found.extend(watch_names(&inner));
                continue;
            }
            let TokenTree::Ident(module) = tree else {
                continue;
            };
            if *module != "watch" {
                continue;
            }
            let mut rest = trees.iter().skip(at + 1);
            match (rest.next(), rest.next(), rest.next()) {
                (Some(TokenTree::Ident(word)), _, _) if *word == "as" => {
                    found.insert("as".to_owned());
                }
                (Some(first), Some(second), Some(taken))
                    if is_punct(first, ':') && is_punct(second, ':') =>
                {
                    match taken {
                        TokenTree::Ident(name) => {
                            found.insert(name.to_string());
                        }
                        TokenTree::Group(group) => {
                            let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                            found.extend(idents(&inner));
                            if inner.iter().any(|tree| is_punct(tree, '*')) {
                                found.insert("*".to_owned());
                            }
                        }
                        TokenTree::Punct(star) if star.as_char() == '*' => {
                            found.insert("*".to_owned());
                        }
                        TokenTree::Punct(_) | TokenTree::Literal(_) => {}
                    }
                }
                _ => {}
            }
        }
        found
    }

    /// Whether the item keyword at `at` follows a `pub`.
    fn is_public(trees: &[TokenTree], at: usize) -> bool {
        trees
            .iter()
            .take(at)
            .rev()
            .find(|tree| match tree {
                TokenTree::Group(group) => group.delimiter() != Delimiter::Parenthesis,
                TokenTree::Ident(word) => *word != "const" && *word != "async",
                TokenTree::Punct(_) | TokenTree::Literal(_) => true,
            })
            .is_some_and(|tree| matches!(tree, TokenTree::Ident(word) if *word == "pub"))
    }

    /// Append every `fn`, `const` and `static` in `trees`, at any depth, to `out`.
    fn items(trees: &[TokenTree], out: &mut Vec<Item>) {
        for (at, tree) in trees.iter().enumerate() {
            if let TokenTree::Group(group) = tree {
                let inner: Vec<TokenTree> = group.stream().into_iter().collect();
                items(&inner, out);
                continue;
            }
            let TokenTree::Ident(keyword) = tree else {
                continue;
            };
            let function = *keyword == "fn";
            if !function && *keyword != "const" && *keyword != "static" {
                continue;
            }
            // `'static` and `*const T` are types, not items.
            if at
                .checked_sub(1)
                .and_then(|before| trees.get(before))
                .is_some_and(|before| is_punct(before, '\'') || is_punct(before, '*'))
            {
                continue;
            }
            let Some(TokenTree::Ident(name)) = trees.get(at + 1) else {
                continue;
            };
            if *name == "fn" {
                continue;
            }
            let rest = trees
                .iter()
                .skip(at + 2)
                .take_while(|tree| !is_punct(tree, ';'));
            let body: Vec<TokenTree> = if function {
                rest.filter(|tree| is_brace(tree))
                    .take(1)
                    .cloned()
                    .collect()
            } else {
                rest.cloned().collect()
            };
            out.push(Item {
                name: name.to_string(),
                public: is_public(trees, at),
                refs: idents(&body),
                watch: watch_names(&body),
            });
        }
    }

    /// The names of the `items` visible outside their module that reach one of
    /// `seeds`, or take one of `watch_doors` from the watch, directly or
    /// through other items.
    fn fetching_entries(
        items: &[Item],
        seeds: &BTreeSet<String>,
        watch_doors: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut reaching: BTreeSet<&str> = seeds.iter().map(String::as_str).collect();
        loop {
            let before = reaching.len();
            for item in items {
                let named = item
                    .refs
                    .iter()
                    .any(|name| reaching.contains(name.as_str()));
                if named || !item.watch.is_disjoint(watch_doors) {
                    reaching.insert(item.name.as_str());
                }
            }
            if reaching.len() == before {
                break;
            }
        }
        items
            .iter()
            .filter(|item| item.public && reaching.contains(item.name.as_str()))
            .map(|item| item.name.clone())
            .collect()
    }

    /// Every breach of the by-name half of the boundary: a never-fetch reader
    /// naming anything that reaches a fetch, or a file outside the driver and
    /// the watch wrapping a fetching item that a reader could then call.
    fn name_breaches(files: &[(String, String)]) -> Vec<String> {
        let mut found = Vec::new();
        let mut parsed = Vec::new();
        for (path, text) in files {
            if is_test_file(path) {
                continue;
            }
            match text.parse::<TokenStream>() {
                Ok(stream) => parsed.push((path.as_str(), stream)),
                Err(_) => found.push(format!("{path} does not lex, so the scan cannot read it")),
            }
        }
        let mut driver = Vec::new();
        let mut watch = Vec::new();
        for (path, stream) in &parsed {
            if path.starts_with("driver/") {
                items(&production(stream.clone()), &mut driver);
            } else if is_watch(path) {
                items(&production(stream.clone()), &mut watch);
            }
        }
        let doors: BTreeSet<String> = DOORS.iter().map(|door| (*door).to_owned()).collect();
        let direct = fetching_entries(&driver, &doors, &BTreeSet::new());
        let watch_seeds: BTreeSet<String> = doors.union(&direct).cloned().collect();
        let watch_doors = fetching_entries(&watch, &watch_seeds, &BTreeSet::new());
        let entries = fetching_entries(&driver, &doors, &watch_doors);
        for entry in ENTRIES {
            if !entries.contains(entry) {
                found.push(format!("{entry} is not derived as a fetching entry"));
            }
        }
        for door in WATCH_DOORS {
            if !watch_doors.contains(door) {
                found.push(format!("watch::{door} is not derived as fetching"));
            }
        }
        let mut barred_from_watch = watch_doors;
        barred_from_watch.extend(["*", "self", "as"].map(str::to_owned));
        for (path, stream) in parsed {
            let reader = never_fetches(path);
            let trees: Vec<TokenTree> = if reader {
                // Test code of a reader is held to the same rule.
                stream.into_iter().collect()
            } else if path.starts_with("driver/") || is_watch(path) || ENTRY_NAMERS.contains(&path)
            {
                continue;
            } else {
                production(stream)
            };
            let mut barred: Vec<&str> = entries.iter().map(String::as_str).collect();
            let what = if reader {
                barred.extend(DOORS);
                barred.extend(INDIRECT_NAMES);
                "is a non-fetching reader that names"
            } else {
                "names the fetching entry"
            };
            let named = idents(&trees);
            for name in barred.iter().filter(|name| named.contains(**name)) {
                found.push(format!("{path} {what} {name}"));
            }
            for name in watch_names(&trees).intersection(&barred_from_watch) {
                found.push(format!("{path} takes {name} from the watch, which fetches"));
            }
        }
        found
    }

    /// Every breach of the fetch boundary in `files`, as `(path, text)` pairs
    /// with paths relative to `src/`.
    fn breaches(files: &[(String, String)]) -> Vec<String> {
        let mut found = name_breaches(files);
        let mut entry_points = String::new();
        for (path, text) in files {
            let path = path.as_str();
            let text = code(text);
            let calls_materializer = text.contains("materialize_locked(");
            let calls_door = text.contains("fetch_locked(") || text.contains("fetch_locked_at(");
            let names_permit = text.contains("FetchPermit");
            if calls_materializer && !MATERIALIZER_CALLERS.contains(&path) {
                found.push(format!("{path} calls materialize_locked"));
            }
            if calls_door && !DOOR_CALLERS.contains(&path) {
                found.push(format!("{path} calls the fetch door"));
            }
            if names_permit && !PERMIT_NAMERS.contains(&path) {
                found.push(format!("{path} names FetchPermit"));
            }
            if path == "driver/commands.rs" || path == "driver/commands_pkg.rs" {
                entry_points.push_str(&text);
            }
        }
        for variant in VARIANTS {
            if !entry_points.contains(variant) {
                found.push(format!("no command entry point fetches as {variant}"));
            }
        }
        found
    }

    /// Every `.rs` file under `dir`, as `(path relative to root, text)`.
    #[allow(clippy::expect_used)] // an unreadable source tree is the test failure
    fn collect(root: &Path, dir: &Path, out: &mut Vec<(String, String)>) {
        for entry in std::fs::read_dir(dir).expect("list the source tree") {
            let path = entry.expect("read a source entry").path();
            if path.is_dir() {
                collect(root, &path, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let text = std::fs::read_to_string(path.as_path()).expect("read a source file");
                let rel = path
                    .strip_prefix(root)
                    .expect("a path under src/")
                    .to_string_lossy()
                    .replace('\\', "/");
                out.push((rel, text));
            }
        }
    }

    /// The crate's own sources.
    fn sources() -> Vec<(String, String)> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        collect(root.as_path(), root.as_path(), &mut files);
        files
    }

    /// `files` with `planted` appended to the file at `path`, added when absent.
    fn planted(files: &[(String, String)], path: &str, planted: &str) -> Vec<(String, String)> {
        let mut scratch = files.to_vec();
        match scratch.iter_mut().find(|(name, _)| name == path) {
            Some((_, text)) => {
                text.push('\n');
                text.push_str(planted);
            }
            None => scratch.push((path.to_owned(), planted.to_owned())),
        }
        scratch
    }

    /// The materialiser is reached only through the fetch door, the door only
    /// from the command entry points, and every fetching command uses it.
    #[test]
    fn only_the_fetching_commands_reach_the_materialiser() {
        let files = sources();
        let seen: BTreeSet<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
        for path in MATERIALIZER_CALLERS
            .iter()
            .chain(DOOR_CALLERS.iter())
            .chain(NEVER_FETCH.iter())
            .chain(ENTRY_NAMERS.iter())
        {
            assert!(seen.contains(path), "{path} is not in the source tree");
        }
        let found = breaches(files.as_slice());
        assert!(found.is_empty(), "{found:#?}");
    }

    /// A fetch added to the editor or the snapshot reader is a breach, and so
    /// is a fetching command that stops fetching.
    #[test]
    fn a_fetch_from_a_non_fetching_reader_is_a_breach() {
        let mut files = sources();
        for reader in NEVER_FETCH {
            for call in [
                "fn planted() { crate::materialize::materialize_locked(root, permit); }",
                "fn planted() { crate::driver::fetch_locked(root, command); }",
            ] {
                let scratch = planted(&files, reader, call);
                assert!(
                    breaches(scratch.as_slice())
                        .iter()
                        .any(|breach| breach.starts_with(reader)),
                    "{reader}: {call}"
                );
            }
        }
        files.retain(|(path, _)| path != "driver/commands_pkg.rs");
        assert!(
            !breaches(files.as_slice()).is_empty(),
            "dropping the `check types` and test entry points must be a breach"
        );
    }

    /// A call, an alias or a function value naming a fetching entry, planted
    /// in a never-fetch file or a submodule of one, is caught.
    #[test]
    fn a_never_fetch_file_naming_a_fetching_entry_is_a_breach() {
        let files = sources();
        let plants = [
            "fn planted() { let _ = crate::run_test(&[]); }",
            "fn planted() { let _ = crate::driver::run_build_body(&[]); }",
            "fn planted() { let _ = crate::driver::run_release_body(&[]); }",
            "fn planted() { let _ = crate::driver::release_pipeline(args, purpose); }",
            "fn planted() { let _ = crate::driver::run_run_with_args(args); }",
            "fn planted() { let _ = crate::driver::run_check_types_in(cwd, &[]); }",
            "fn planted() { let _ = crate::run_cli(&[]); }",
            "fn planted() { let _ = crate::run_check_all(&[]); }",
            "use crate::run_check_types as check;",
            "fn planted() { let _ = crate::driver::CHECK_STAGES; }",
            "fn planted() { let _ = crate::help::handler(name); }",
            "fn planted() { let _ = crate::run_watch(&[]); }",
            "fn planted() { let _ = crate::watch::run(&opts); }",
            "use crate::watch::{self, spawn};",
            "use crate::{watch as looped};",
            "use crate::watch::*;",
        ];
        for path in ["source_snapshot.rs", "lsp.rs", "lsp/surface.rs"] {
            for plant in plants {
                let scratch = planted(&files, path, plant);
                assert!(
                    name_breaches(&scratch)
                        .iter()
                        .any(|breach| breach.starts_with(path)),
                    "{path}: {plant}"
                );
            }
        }
    }

    /// A wrapper cannot launder a fetch: a new driver item calling an entry is
    /// itself an entry, and no file outside the driver may wrap one.
    #[test]
    fn a_wrapper_around_a_fetching_entry_is_a_breach() {
        let files = sources();
        let wrapped = planted(
            &planted(
                &files,
                "driver/commands_pkg.rs",
                "pub fn warm_cache() { let _ = run_check_all(&[]); }",
            ),
            "lsp.rs",
            "fn planted() { crate::driver::warm_cache(); }",
        );
        assert!(
            name_breaches(&wrapped)
                .iter()
                .any(|breach| breach.starts_with("lsp.rs")),
            "a driver wrapper"
        );
        let served = planted(
            &planted(
                &files,
                "driver/commands_pkg.rs",
                "pub fn serve_again() { let _ = watch::run(&opts); }",
            ),
            "lsp.rs",
            "fn planted() { crate::driver::serve_again(); }",
        );
        assert!(
            name_breaches(&served)
                .iter()
                .any(|breach| breach.starts_with("lsp.rs")),
            "a driver wrapper around the watch"
        );
        let watched = planted(
            &planted(
                &files,
                "watch.rs",
                "pub(crate) fn warm_watch() { let _ = watch_fetch(&root); }",
            ),
            "lsp.rs",
            "fn planted() { watch::warm_watch(); }",
        );
        assert!(
            name_breaches(&watched)
                .iter()
                .any(|breach| breach.starts_with("lsp.rs")),
            "a watch wrapper"
        );
        let outside = planted(
            &files,
            "dep_library.rs",
            "fn warm_cache() { let _ = crate::run_test(&[]); }",
        );
        assert!(
            name_breaches(&outside)
                .iter()
                .any(|breach| breach.starts_with("dep_library.rs")),
            "a wrapper outside the driver"
        );
    }

    /// A comment, a literal or a driver item that fetches nothing is no breach.
    #[test]
    fn a_mention_of_a_fetching_entry_is_not_a_breach() {
        let scratch = planted(
            &sources(),
            "lsp.rs",
            "// run_test\n/* watch::run */\nconst NOTE: &str = \"crate::run_cli\";",
        );
        let found = name_breaches(&scratch);
        assert!(found.is_empty(), "{found:#?}");
    }

    #[test]
    fn only_a_test_only_inner_cfg_exempts_its_scope() {
        let call = "fn f() { let _ = crate::run_cli(); }";
        for (attribute, exempt) in [
            ("#![cfg(test)]", true),
            ("#![cfg(not(test))]", false),
            ("#![cfg(any(test, unix))]", false),
        ] {
            let source = format!("{attribute}\n{call}");
            let found = name_breaches(&planted(&sources(), "planted_scope.rs", &source));
            assert_eq!(found.is_empty(), exempt, "{attribute}: {found:#?}");
            // A non-fetching reader is held to the rule whatever gates it.
            let read = name_breaches(&planted(&sources(), "lsp/planted_scope.rs", &source));
            assert!(
                read.iter()
                    .any(|breach| breach.starts_with("lsp/planted_scope.rs")),
                "{attribute}: {read:#?}"
            );
        }
    }
}
