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
