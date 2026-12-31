//! A pinned commit of an author's repository, checked out apart from their
//! working tree.

use std::ffi::OsStr;
use std::io::Write as _;
use std::path::Path;

use crate::CliError;
use crate::index::PinnedRev;
use crate::output_dir::held::HeldDir;
use crate::remote_ingest::{Git, PACKAGE_SOURCE, RunError, Transfer};
use crate::scratch::ScratchDir;

/// Check commit `rev`, read from the object store `objects`, out into a fresh
/// gate scratch.
///
/// The checkout is the one a consumer of the published entry gets: an isolated
/// git writes it, so no setting, hook or filter of the author's changes a byte,
/// and only the author's committed objects are read, never their working tree,
/// index or ignored files. It is held to a package fetch's ceilings.
///
/// # Errors
/// What [`crate::scratch::gate_scratch`] refuses; [`CliError::Resolve`] when git
/// cannot check the commit out; [`CliError::RemoteIngestExceeded`] when the
/// checkout crosses a ceiling; [`CliError::Io`] when `objects` cannot be read.
pub fn export_commit(objects: &Path, rev: &PinnedRev) -> Result<ScratchDir, CliError> {
    let objects = std::fs::canonicalize(objects)
        .map_err(|e| CliError::io(crate::PathRole::Project, objects, e))?;
    let export = crate::scratch::gate_scratch("ipe-publish-export")?;
    let transfer = Transfer::begin(*PACKAGE_SOURCE.transfer());
    git(export.path(), &["init", "--quiet"], &transfer)?;
    borrow_objects(export.path(), &objects)?;
    git(
        export.path(),
        &["checkout", "--quiet", "--detach", rev.as_str()],
        &transfer,
    )?;
    Ok(export)
}

/// Let the repository at `checkout` read commits and files from `objects`.
fn borrow_objects(checkout: &Path, objects: &Path) -> Result<(), CliError> {
    let line = objects.as_os_str().as_encoded_bytes();
    // The alternates file holds one path per line.
    if line.contains(&b'\n') {
        return Err(export_failed(&objects.display()));
    }
    let missing = || export_failed(&checkout.display());
    let mut info =
        HeldDir::open_following(checkout, crate::PathRole::Cache)?.ok_or_else(missing)?;
    for component in [".git", "objects", "info"] {
        info = info.child(OsStr::new(component))?.ok_or_else(missing)?;
    }
    info.write_file(OsStr::new("alternates"), None, |file| {
        file.write_all(line)?;
        file.write_all(b"\n")
    })
}

/// The commit cannot be checked out, for the reason `detail` names.
fn export_failed(detail: &dyn std::fmt::Display) -> CliError {
    CliError::Resolve(crate::text::msg::publish_export_failed(detail))
}

/// Run one isolated `git` step of the export in `dir`, under `transfer`.
fn git(dir: &Path, args: &[&str], transfer: &Transfer) -> Result<(), CliError> {
    let output = Git::isolated(dir)
        .args(args)
        .run_detached(Some(dir), transfer)
        .map_err(|e| match e {
            RunError::Spawn(e) | RunError::Wait(e) => {
                CliError::Resolve(crate::text::msg::publish_git_unavailable(&e))
            }
            RunError::Measure(path, source) => CliError::Io {
                role: crate::PathRole::Cache,
                path,
                source,
            },
            RunError::Exceeded(refusal) => CliError::RemoteIngestExceeded(refusal),
            RunError::PipeDrainTimeout(stream) => CliError::ChildPipeHeld(stream),
            RunError::PipeRead(stream, kind) => CliError::ChildPipeUnread(stream, kind),
        })?;
    if output.status.success() {
        Ok(())
    } else {
        Err(export_failed(&output.stderr.to_terminal()))
    }
}
