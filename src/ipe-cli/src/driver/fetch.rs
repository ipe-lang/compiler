//! The fetching commands' one door to the package cache.
//!
//! A [`FetchPermit`] is minted only here, for one of the six
//! [`FetchingCommand`]s, so [`crate::materialize::materialize_locked`] is
//! reachable from those commands alone: every other command, the watch and
//! the editor read the cache as it is and refuse a missing tree.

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
    /// `ipe release build`.
    ReleaseBuild,
    /// `ipe release run`.
    ReleaseRun,
    /// `ipe test`.
    Test,
    /// `ipe type-check`.
    TypeCheck,
}

/// Proof that the caller is one of the [`FetchingCommand`]s.
///
/// The field is private and the only constructor is visible to the driver
/// alone, so no module outside it can name a value.
#[derive(Debug)]
pub struct FetchPermit {
    _command: FetchingCommand,
}

impl FetchPermit {
    /// The permit of `command`.
    pub(in crate::driver) const fn new(command: FetchingCommand) -> Self {
        Self { _command: command }
    }
}

/// Fetch the locked index trees `root` lacks, as `command`.
///
/// One line on stderr names how many trees were fetched, when any was.
///
/// # Errors
/// Every refusal of [`crate::materialize::materialize_locked`].
pub(crate) fn fetch_locked(root: &ProjectRoot, command: FetchingCommand) -> Result<(), CliError> {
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
pub(crate) fn fetch_locked_at(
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

    /// The only files that may call the materialiser.
    const MATERIALIZER_CALLERS: [&str; 2] = ["materialize.rs", "driver/fetch.rs"];

    /// The only files that may call the fetch door: the command entry points.
    const DOOR_CALLERS: [&str; 3] = [
        "driver/fetch.rs",
        "driver/commands.rs",
        "driver/commands_pkg.rs",
    ];

    /// The only files that may name the permit.
    const PERMIT_NAMERS: [&str; 3] = ["driver/fetch.rs", "driver/mod.rs", "materialize.rs"];

    /// Readers that must never fetch, whatever the allow-lists above say.
    const NEVER_FETCH: [&str; 3] = ["source_snapshot.rs", "lsp.rs", "watch.rs"];

    /// Every fetching command variant, each of which a command entry point must name.
    const VARIANTS: [&str; 6] = [
        "FetchingCommand::DevBuild",
        "FetchingCommand::DevRun",
        "FetchingCommand::ReleaseBuild",
        "FetchingCommand::ReleaseRun",
        "FetchingCommand::Test",
        "FetchingCommand::TypeCheck",
    ];

    /// `text` with every line comment removed, so a doc link is not a call.
    fn code(text: &str) -> String {
        text.lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Every breach of the fetch boundary in `files`, as `(path, code)` pairs
    /// with paths relative to `src/`.
    fn breaches(files: &[(String, String)]) -> Vec<String> {
        let mut found = Vec::new();
        let mut entry_points = String::new();
        for (path, text) in files {
            let path = path.as_str();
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
            if NEVER_FETCH.contains(&path) && (calls_materializer || calls_door || names_permit) {
                found.push(format!(
                    "{path} is a non-fetching reader that reaches a fetch"
                ));
            }
            if path == "driver/commands.rs" || path == "driver/commands_pkg.rs" {
                entry_points.push_str(text);
            }
        }
        for variant in VARIANTS {
            if !entry_points.contains(variant) {
                found.push(format!("no command entry point fetches as {variant}"));
            }
        }
        found
    }

    /// Every `.rs` file under `dir`, as `(path relative to root, code)`.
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
                out.push((rel, code(text.as_str())));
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
        {
            assert!(seen.contains(path), "{path} is not in the source tree");
        }
        let found = breaches(files.as_slice());
        assert!(found.is_empty(), "{found:#?}");
    }

    /// A fetch added to the watch, the editor or the snapshot reader is a
    /// breach, and so is a fetching command that stops fetching.
    #[test]
    fn a_fetch_from_a_non_fetching_reader_is_a_breach() {
        let mut files = sources();
        for reader in NEVER_FETCH {
            for call in [
                "crate::materialize::materialize_locked(root, permit)",
                "crate::driver::fetch_locked(root, command)",
            ] {
                let mut scratch = files.clone();
                scratch.push((reader.to_owned(), call.to_owned()));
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
            "dropping the type-check and test entry points must be a breach"
        );
    }
}
