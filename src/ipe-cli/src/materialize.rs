//! Fetch the locked index dependency trees a build needs into `.ipe/packages`.
//!
//! [`materialize_locked`] is the only writer of the package cache on a build,
//! and only a fetching command can call it: it takes a
//! [`crate::driver::FetchPermit`], which no other module can mint. Each
//! candidate is an index entry of `ipe.lock` when the project declares an
//! index dependency ([`crate::dep_library::locked_closure`]: the direct
//! dependencies and every package `ipe add` locked for them) whose final cache
//! entry is absent.
//!
//! Before any network access to a candidate's source, its registry entry is
//! read and must publish the locked version at exactly the locked `source`,
//! `rev` and `sha256`, so a lock never makes a build contact a host the
//! registry did not approve. The tree is then fetched into a `.staging-` entry,
//! verified against the lock by [`crate::resolve::fetch_verified`], and moved
//! under its final name only where no entry has that name. The whole run holds
//! the exclusive lock `.ipe/packages/.fetch.lock`, waits for it at most one
//! [`PACKAGE_SOURCE`] wall ceiling, and sweeps any `.staging-` entry a killed
//! run left before fetching.
//!
//! A cached tree is never trusted here: the snapshot re-hashes every entry it
//! reads against the lock, whoever wrote it.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::CliError;
use crate::dep_library::{LockedIndex, lock_entries, locked_closure};
use crate::file_lock::{LockOpen, lock_until, open_lock_file};
use crate::index::{EntryVersion, IndexEntry};
use crate::lockfile::Lockfile;
use crate::output_dir::OutputRefusal;
use crate::output_dir::held::{EntryKind, HeldDir};
use crate::package_name::PackageName;
use crate::project_root::ProjectRoot;
use crate::published_version::PublishedVersion;
use crate::remote_ingest::PACKAGE_SOURCE;
use crate::resolve::{
    CacheSlot, FetchCause, FetchRefused, STAGING_PREFIX, VerifiedPackage, cache_entry_name,
    fetch_verified,
};
use crate::text;

/// The directory under the project root that holds ipe's caches.
const CACHE_DIR: &str = crate::output_dir::CACHE_NAMESPACE_DIR;
/// The directory under [`CACHE_DIR`] that holds fetched package trees.
const PACKAGES_DIR: &str = crate::output_dir::PACKAGES_SUBDIR;
/// The lock a materialiser holds over the package cache for its whole run.
pub(crate) const FETCH_LOCK: &str = ".fetch.lock";

/// What one materialiser run fetched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Materialized {
    /// How many trees were fetched and moved into the cache.
    pub fetched: usize,
}

/// Which locked field the registry entry disagrees with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockField {
    /// The source repository.
    Source,
    /// The pinned commit.
    Rev,
    /// The tree hash.
    Sha256,
}

impl LockField {
    /// The field as `ipe.lock` spells it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Rev => "rev",
            Self::Sha256 => "sha256",
        }
    }
}

/// Why a fetching command did not fetch a locked tree.
#[derive(Debug)]
pub enum FetchRefusal {
    /// The registry entry does not publish the locked version.
    LockedVersionNotPublished {
        /// The package.
        name: PackageName,
        /// The locked version.
        version: PublishedVersion,
    },
    /// The registry publishes the locked version with another `field`.
    LockDisagreesWithRegistry {
        /// The package.
        name: PackageName,
        /// The locked version.
        version: PublishedVersion,
        /// The first field that differs.
        field: LockField,
    },
    /// The registry, the source or the verification refused the fetch.
    DependencyFetchFailed {
        /// The package.
        name: PackageName,
        /// The locked version.
        version: PublishedVersion,
        /// The step that refused.
        cause: FetchCause,
        /// The error that step raised.
        error: CliError,
    },
    /// Another build held the package cache lock past the wait.
    PackageCacheBusy {
        /// The lock file.
        lock: PathBuf,
    },
    /// An entry appeared under the final name while the lock was held.
    PackageCacheRaced {
        /// The package.
        name: PackageName,
        /// The final cache entry.
        dir: PathBuf,
    },
    /// `.ipe` or `.ipe/packages` is a link or not a directory.
    PackageCacheNotADirectory {
        /// The path refused.
        path: PathBuf,
    },
}

impl FetchRefusal {
    /// The machine slug of this refusal.
    #[must_use]
    pub const fn slug(&self) -> &'static str {
        match self {
            Self::LockedVersionNotPublished { .. } => "locked-version-not-published",
            Self::LockDisagreesWithRegistry { .. } => "lock-disagrees-with-registry",
            Self::DependencyFetchFailed { .. } => "dependency-fetch-failed",
            Self::PackageCacheBusy { .. } => "package-cache-busy",
            Self::PackageCacheRaced { .. } => "package-cache-raced",
            Self::PackageCacheNotADirectory { .. } => "package-cache-not-a-directory",
        }
    }

    /// The refusal text.
    #[must_use]
    pub fn message(&self) -> text::Message {
        match self {
            Self::LockedVersionNotPublished { name, version } => {
                text::msg::locked_version_not_published(&name.as_str(), version)
            }
            Self::LockDisagreesWithRegistry {
                name,
                version,
                field,
            } => text::msg::lock_disagrees_with_registry(&name.as_str(), version, &field.as_str()),
            Self::DependencyFetchFailed {
                name,
                version,
                cause,
                error,
            } => text::msg::dependency_fetch_failed(
                &name.as_str(),
                version,
                &cause_phrase(*cause),
                error,
            ),
            Self::PackageCacheBusy { lock } => text::msg::package_cache_busy(&lock.display()),
            Self::PackageCacheRaced { name, dir } => {
                text::msg::package_cache_raced(&name.as_str(), &dir.display())
            }
            Self::PackageCacheNotADirectory { path } => {
                text::msg::package_cache_not_a_directory(&path.display())
            }
        }
    }
}

/// The cause of a failed fetch, as its refusal names it.
const fn cause_phrase(cause: FetchCause) -> &'static str {
    match cause {
        FetchCause::RegistryUnavailable => "the registry could not be read",
        FetchCause::Unreachable => "its source could not be reached",
        FetchCause::IngestExceeded => "the fetch crossed a size ceiling",
        FetchCause::CommitMismatch => "the source served another commit",
        FetchCause::HashMismatch => "the fetched tree does not match the locked sha256",
        FetchCause::SignaturePolicy => "the trust policy refused its signature",
    }
}

/// `refusal` as the error a command reports.
fn refused(refusal: FetchRefusal) -> CliError {
    CliError::DependencyFetchRefused(Box::new(refusal))
}

/// Read the registry entry of one package.
type EntryReader<'a> = &'a dyn Fn(&PackageName) -> Result<Option<IndexEntry>, CliError>;
/// Fetch and verify one registry-approved version into a staging entry of the held cache.
type Fetcher<'a> = &'a dyn Fn(
    &PackageName,
    &EntryVersion,
    &HeldDir,
    &str,
) -> Result<VerifiedPackage, FetchRefused>;

/// What a materialiser run reads the world through.
struct Seams<'a> {
    /// The registry entry reader.
    entry: EntryReader<'a>,
    /// The fetch-and-verify step.
    fetch: Fetcher<'a>,
    /// How long the cache lock is waited for.
    wait: Duration,
    /// Called between the absence check and the move, for a test to race the move.
    before_move: &'a dyn Fn(&HeldDir, &OsStr),
}

/// Fetch every locked index tree `root` needs that the cache lacks.
///
/// Nothing is opened, locked or fetched when no index dependency is declared
/// or every locked entry is already cached. Candidates are fetched one at a
/// time in name order, at most [`crate::solve::MAX_DEPENDENCIES`].
///
/// # Errors
/// Every refusal of [`locked_closure`]; [`CliError::DependencyFetchRefused`]
/// for the first candidate the registry does not approve, whose fetch or
/// verification fails, or whose cache entry is raced, and for a busy or
/// redirected package cache; [`CliError::Io`] on a filesystem failure.
pub fn materialize_locked(
    root: &ProjectRoot,
    _permit: crate::driver::FetchPermit,
) -> Result<Materialized, CliError> {
    let entry = |name: &PackageName| -> Result<Option<IndexEntry>, CliError> {
        let source = crate::registry::registry_source()?;
        crate::registry::published_entry_from(name, &source, &crate::registry::net_fetch)
    };
    let fetch = |name: &PackageName,
                 version: &EntryVersion,
                 packages: &HeldDir,
                 staging: &str|
     -> Result<VerifiedPackage, FetchRefused> {
        fetch_verified(
            root.path(),
            name,
            version,
            packages,
            staging,
            &PACKAGE_SOURCE,
        )
    };
    materialize_with(
        root,
        &Seams {
            entry: &entry,
            fetch: &fetch,
            wait: PACKAGE_SOURCE.transfer().wall().get(),
            before_move: &|_, _| {},
        },
    )
}

/// [`materialize_locked`] through `seams`.
fn materialize_with(root: &ProjectRoot, seams: &Seams<'_>) -> Result<Materialized, CliError> {
    let locked = locked_closure(root)?;
    if locked.is_empty() {
        return Ok(Materialized { fetched: 0 });
    }
    let packages = open_packages(root.held_dir())?;
    if missing(&packages, &locked)?.is_empty() {
        return Ok(Materialized { fetched: 0 });
    }
    let lock_path = packages.path().join(FETCH_LOCK);
    let lock_file = open_lock_file(&lock_path, LockOpen::OpenOrCreate)
        .map_err(|e| crate::CliError::io(crate::PathRole::Cache, &lock_path, e))?;
    let busy = || {
        refused(FetchRefusal::PackageCacheBusy {
            lock: lock_path.clone(),
        })
    };
    let deadline = Instant::now().checked_add(seams.wait).ok_or_else(busy)?;
    lock_until(&lock_file, &lock_path, crate::PathRole::Cache, deadline)
        .map_err(|e| e.unwrap_or_else(busy))?;
    packages.remove_matching(|name| name.starts_with(STAGING_PREFIX))?;
    let mut fetched: usize = 0;
    for dep in missing(&packages, &locked)? {
        fetch_one(&packages, dep, seams)?;
        fetched = fetched.saturating_add(1);
    }
    drop(lock_file);
    Ok(Materialized { fetched })
}

/// Open or create `.ipe/packages` beneath the held project root, no link followed.
pub(crate) fn open_packages(project: &HeldDir) -> Result<HeldDir, CliError> {
    let (cache, _) = create_dir(project, CACHE_DIR)?;
    let (packages, _) = create_dir(&cache, PACKAGES_DIR)?;
    Ok(packages)
}

/// Open or create the directory `name` under `parent`, refusing a link or another kind.
fn create_dir(parent: &HeldDir, name: &str) -> Result<(HeldDir, bool), CliError> {
    match parent.create_child(OsStr::new(name)) {
        Err(CliError::OutputRefused(
            OutputRefusal::Symlink(path) | OutputRefusal::NotADirectory(path),
        )) => Err(refused(FetchRefusal::PackageCacheNotADirectory { path })),
        other => other,
    }
}

/// The candidates whose final cache entry is absent, in name order.
fn missing<'a>(
    packages: &HeldDir,
    locked: &'a [LockedIndex],
) -> Result<Vec<&'a LockedIndex>, CliError> {
    let mut absent = Vec::new();
    for dep in locked {
        let key = cache_entry_name(&dep.name, CacheSlot::Index(&dep.version));
        if packages.kind_of(&packages.entry(OsStr::new(&key))?)? == EntryKind::Absent {
            absent.push(dep);
        }
    }
    Ok(absent)
}

/// Check `dep` against the registry, then fetch, verify and move it into the cache.
fn fetch_one(packages: &HeldDir, dep: &LockedIndex, seams: &Seams<'_>) -> Result<(), CliError> {
    let approved = approved_version(dep, seams.entry)?;
    let key = cache_entry_name(&dep.name, CacheSlot::Index(&dep.version));
    let staging = format!("{STAGING_PREFIX}{key}");
    let staged =
        (seams.fetch)(&dep.name, &approved, packages, &staging).map_err(
            |refusal| match refusal {
                FetchRefused::Failed(cause, error) => {
                    refused(FetchRefusal::DependencyFetchFailed {
                        name: dep.name.clone(),
                        version: dep.version.clone(),
                        cause,
                        error,
                    })
                }
                FetchRefused::Local(error) => error,
            },
        )?;
    (seams.before_move)(packages, OsStr::new(&key));
    if packages.move_new(OsStr::new(&staging), OsStr::new(&key))? {
        let _ = staged.keep();
        Ok(())
    } else {
        // `staged` drops here and removes the staging directory.
        Err(refused(FetchRefusal::PackageCacheRaced {
            name: dep.name.clone(),
            dir: packages.path().join(&key),
        }))
    }
}

/// Fetch every index pin of `lock` into `.ipe/packages` under `holder`, each
/// first proven equal to the index record in `index_root`, so no pin is fetched
/// on the lock's word.
///
/// # Errors
/// Every refusal of [`lock_entries`] and [`approved_version`], and of
/// [`crate::resolve::fetch_and_verify_index_version_within`].
pub(crate) fn fetch_approved_lock(
    holder: &Path,
    lock: &Lockfile,
    index_root: &Path,
) -> Result<(), CliError> {
    let entry = |name: &PackageName| crate::registry::published_entry(name, index_root);
    for dep in lock_entries(lock)? {
        let version = approved_version(&dep, &entry)?;
        crate::resolve::fetch_and_verify_index_version_within(
            holder,
            &dep.name,
            &version,
            &PACKAGE_SOURCE,
        )?;
    }
    Ok(())
}

/// The registry's record of `dep`'s locked version, proven equal to the lock.
fn approved_version(dep: &LockedIndex, entry: EntryReader<'_>) -> Result<EntryVersion, CliError> {
    let unavailable = |error| {
        refused(FetchRefusal::DependencyFetchFailed {
            name: dep.name.clone(),
            version: dep.version.clone(),
            cause: FetchCause::RegistryUnavailable,
            error,
        })
    };
    let not_published = || {
        refused(FetchRefusal::LockedVersionNotPublished {
            name: dep.name.clone(),
            version: dep.version.clone(),
        })
    };
    let published = entry(&dep.name)
        .map_err(unavailable)?
        .ok_or_else(not_published)?;
    let version = published
        .versions
        .into_iter()
        .find(|v| v.version == dep.version)
        .ok_or_else(not_published)?;
    let field = if version.source != dep.source {
        Some(LockField::Source)
    } else if version.rev != dep.rev {
        Some(LockField::Rev)
    } else if version.sha256 != dep.sha256 {
        Some(LockField::Sha256)
    } else {
        None
    };
    field.map_or_else(
        || Ok(version),
        |field| {
            Err(refused(FetchRefusal::LockDisagreesWithRegistry {
                name: dep.name.clone(),
                version: dep.version.clone(),
                field,
            }))
        },
    )
}

/// A materialiser run through a test's registry reader and fetch step.
#[cfg(test)]
pub(crate) fn materialize_through(
    root: &ProjectRoot,
    entry: EntryReader<'_>,
    fetch: Fetcher<'_>,
) -> Result<Materialized, CliError> {
    materialize_with(
        root,
        &Seams {
            entry,
            fetch,
            wait: Duration::from_secs(5),
            before_move: &|_, _| {},
        },
    )
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;
    use crate::project_root::{ScratchRoot, SourceTree};

    const MAIN: &str = "module Main exposing (main)\n\nmain =\n    1\n";
    const SOURCE: &str = "https://example.com/t-lib.git";
    const REV: &str = "0123456789abcdef0123456789abcdef01234567";
    const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const OTHER_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const OTHER_REV: &str = "89abcdef0123456789abcdef0123456789abcdef";

    /// An error a refusing seam raises.
    fn seam_error() -> CliError {
        crate::CliError::io(
            crate::PathRole::Cache,
            Path::new("seam"),
            std::io::Error::other("refused"),
        )
    }

    /// A registry reader serving `t-lib` 1.0.0 at `source`, `rev`, `sha`.
    fn publishing(
        source: &'static str,
        rev: &'static str,
        sha: &'static str,
    ) -> impl Fn(&PackageName) -> Result<Option<IndexEntry>, CliError> {
        move |_: &PackageName| Ok(Some(entry(source, rev, sha)))
    }

    /// The `ipe.lock` text pinning `t-lib` 1.0.0 to `source`, `rev` and `sha`.
    fn lock_text(source: &str, rev: &str, sha: &str) -> String {
        format!(
            "# ipe.lock\n\n[[package]]\nname = \"t-lib\"\nversion = \"1.0.0\"\nsource = \"{source}\"\n\
             rev = \"{rev}\"\nsha256 = \"{sha}\"\nkind = \"index\"\n"
        )
    }

    /// A consumer declaring `t-lib ^1.0`, locked to `lock`.
    fn consumer(lock: &str) -> ScratchRoot {
        SourceTree::main(MAIN)
            .field("dependencies = [ dep \"t-lib\" \"^1.0\" ]")
            .file("ipe.lock", lock.as_bytes())
            .resolve()
            .expect("resolve the consumer")
    }

    /// A registry entry publishing `t-lib` 1.0.0 at `source`, `rev`, `sha`.
    fn entry(source: &str, rev: &str, sha: &str) -> IndexEntry {
        let index_root = crate::scratch::ScratchDir::new("materialize-index").expect("scratch");
        let packages = index_root.path().join("packages");
        std::fs::create_dir_all(&packages).expect("packages dir");
        let text = format!(
            "name = \"t-lib\"\npublisher = \"tester\"\n\n[[version]]\nversion = \"1.0.0\"\n\
             source = \"{source}\"\nrev = \"{rev}\"\nsha256 = \"{sha}\"\ncapabilities = []\ndeps = []\n"
        );
        std::fs::write(packages.join("t-lib.toml"), text).expect("write entry");
        crate::index::read_entry(index_root.path(), "t-lib").expect("entry parses")
    }

    /// A fetch that stages one module and counts its calls.
    fn staging_fetch(
        calls: &Cell<usize>,
    ) -> impl Fn(&PackageName, &EntryVersion, &HeldDir, &str) -> Result<VerifiedPackage, FetchRefused> + '_
    {
        move |_: &PackageName, _: &EntryVersion, packages: &HeldDir, staging: &str| {
            calls.set(calls.get() + 1);
            let dest = &packages.path().join(staging);
            std::fs::create_dir_all(dest.join("src")).map_err(|e| {
                FetchRefused::Local(crate::CliError::io(crate::PathRole::Cache, dest, e))
            })?;
            std::fs::write(dest.join("src").join("Lib.ipe"), "module Lib\n").map_err(|e| {
                FetchRefused::Local(crate::CliError::io(crate::PathRole::Cache, dest, e))
            })?;
            Ok(VerifiedPackage::staged_for_test(packages, staging))
        }
    }

    fn packages_of(scratch: &ScratchRoot) -> PathBuf {
        scratch.root().path().join(CACHE_DIR).join(PACKAGES_DIR)
    }

    fn run(
        scratch: &ScratchRoot,
        entry: EntryReader<'_>,
        fetch: Fetcher<'_>,
    ) -> Result<Materialized, CliError> {
        materialize_with(
            scratch.root(),
            &Seams {
                entry,
                fetch,
                wait: Duration::from_millis(200),
                before_move: &|_, _| {},
            },
        )
    }

    fn no_staging_left(scratch: &ScratchRoot) -> bool {
        std::fs::read_dir(packages_of(scratch)).map_or(true, |entries| {
            entries
                .filter_map(Result::ok)
                .all(|e| !e.file_name().to_string_lossy().starts_with(STAGING_PREFIX))
        })
    }

    fn fetch_refusal(result: &Result<Materialized, CliError>) -> Option<&FetchRefusal> {
        match result {
            Err(CliError::DependencyFetchRefused(refusal)) => Some(refusal),
            _ => None,
        }
    }

    /// Test 18: an absent locked entry is fetched, verified and moved under its
    /// final key; the next run fetches nothing.
    #[test]
    fn an_absent_locked_entry_is_fetched_once() {
        let scratch = consumer(&lock_text(SOURCE, REV, SHA));
        let calls = Cell::new(0);
        let fetch = staging_fetch(&calls);
        let reader = publishing(SOURCE, REV, SHA);
        let first = run(&scratch, &reader, &fetch);
        assert!(
            matches!(first, Ok(Materialized { fetched: 1 })),
            "{first:?}"
        );
        assert!(
            packages_of(&scratch)
                .join("t-lib-1.0.0/src/Lib.ipe")
                .is_file()
        );
        assert!(no_staging_left(&scratch));
        let second = run(&scratch, &reader, &fetch);
        assert!(
            matches!(second, Ok(Materialized { fetched: 0 })),
            "{second:?}"
        );
        assert_eq!(calls.get(), 1, "a cached entry is never fetched again");
    }

    /// A project with no index dependency opens, locks and fetches nothing.
    #[test]
    fn no_index_dependency_touches_nothing() {
        let scratch = SourceTree::main(MAIN).resolve().expect("resolve");
        let calls = Cell::new(0);
        let fetch = staging_fetch(&calls);
        let reader =
            |_: &PackageName| -> Result<Option<IndexEntry>, CliError> { Err(seam_error()) };
        let result = run(&scratch, &reader, &fetch);
        assert!(
            matches!(result, Ok(Materialized { fetched: 0 })),
            "{result:?}"
        );
        assert!(!scratch.root().path().join(CACHE_DIR).exists());
    }

    /// Test 19: the registry entry lacks the locked version, and the source is never contacted.
    #[test]
    fn a_version_the_registry_does_not_publish_is_never_fetched() {
        let scratch = consumer(&lock_text(SOURCE, REV, SHA));
        let calls = Cell::new(0);
        let fetch = staging_fetch(&calls);
        for reader in [
            &(|_: &PackageName| -> Result<Option<IndexEntry>, CliError> { Ok(None) })
                as EntryReader<'_>,
            &|_: &PackageName| -> Result<Option<IndexEntry>, CliError> {
                let mut published = entry(SOURCE, REV, SHA);
                published.versions.clear();
                Ok(Some(published))
            },
        ] {
            let result = run(&scratch, reader, &fetch);
            assert!(
                matches!(
                    fetch_refusal(&result),
                    Some(FetchRefusal::LockedVersionNotPublished { name, .. }) if name.as_str() == "t-lib"
                ),
                "{result:?}"
            );
        }
        assert_eq!(calls.get(), 0, "no source is contacted");
    }

    /// Test 20: a registry `source`, `rev` or `sha256` that differs from the
    /// lock refuses, naming the field, before the source is contacted.
    #[test]
    fn a_registry_disagreeing_with_the_lock_is_never_fetched() {
        let scratch = consumer(&lock_text(SOURCE, REV, SHA));
        let calls = Cell::new(0);
        let fetch = staging_fetch(&calls);
        for (published, want) in [
            (
                entry("https://attacker.example/t-lib.git", REV, SHA),
                LockField::Source,
            ),
            (entry(SOURCE, OTHER_REV, SHA), LockField::Rev),
            (entry(SOURCE, REV, OTHER_SHA), LockField::Sha256),
        ] {
            let held = RefCell::new(Some(published));
            let reader = |_: &PackageName| -> Result<Option<IndexEntry>, CliError> {
                Ok(held.borrow_mut().take())
            };
            let result = run(&scratch, &reader, &fetch);
            assert!(
                matches!(
                    fetch_refusal(&result),
                    Some(FetchRefusal::LockDisagreesWithRegistry { field, .. }) if *field == want
                ),
                "{want:?}: {result:?}"
            );
        }
        assert_eq!(calls.get(), 0, "no source is contacted");
    }

    /// Test 20, host case: a lock naming a host the registry does not is refused on `source`.
    #[test]
    fn a_lock_naming_another_host_is_refused_on_source() {
        let scratch = consumer(&lock_text("https://attacker.example/t-lib.git", REV, SHA));
        let calls = Cell::new(0);
        let fetch = staging_fetch(&calls);
        let reader = publishing(SOURCE, REV, SHA);
        let result = run(&scratch, &reader, &fetch);
        assert!(
            matches!(
                fetch_refusal(&result),
                Some(FetchRefusal::LockDisagreesWithRegistry {
                    field: LockField::Source,
                    ..
                })
            ),
            "{result:?}"
        );
        assert_eq!(calls.get(), 0);
    }

    /// Test 21: a disabled or unreachable registry refuses with `RegistryUnavailable`.
    #[test]
    fn an_unreadable_registry_refuses_before_any_fetch() {
        let scratch = consumer(&lock_text(SOURCE, REV, SHA));
        let calls = Cell::new(0);
        let fetch = staging_fetch(&calls);
        let reader =
            |_: &PackageName| -> Result<Option<IndexEntry>, CliError> { Err(seam_error()) };
        let result = run(&scratch, &reader, &fetch);
        assert!(
            matches!(
                fetch_refusal(&result),
                Some(FetchRefusal::DependencyFetchFailed {
                    cause: FetchCause::RegistryUnavailable,
                    ..
                })
            ),
            "{result:?}"
        );
        assert_eq!(calls.get(), 0);
    }

    /// Tests 22–25 and 30 (the cause classes): a classified fetch failure is
    /// reported under its cause, leaving no final key and no staging directory.
    #[test]
    fn a_failed_fetch_names_its_cause_and_leaves_nothing() {
        for cause in [
            FetchCause::Unreachable,
            FetchCause::HashMismatch,
            FetchCause::CommitMismatch,
            FetchCause::IngestExceeded,
            FetchCause::SignaturePolicy,
        ] {
            let scratch = consumer(&lock_text(SOURCE, REV, SHA));
            let reader = publishing(SOURCE, REV, SHA);
            let fetch = |_: &PackageName,
                         _: &EntryVersion,
                         packages: &HeldDir,
                         staging: &str|
             -> Result<VerifiedPackage, FetchRefused> {
                std::fs::create_dir_all(packages.path().join(staging)).expect("stage");
                let _staged = VerifiedPackage::staged_for_test(packages, staging);
                Err(FetchRefused::Failed(cause, seam_error()))
            };
            let result = run(&scratch, &reader, &fetch);
            assert!(
                matches!(
                    fetch_refusal(&result),
                    Some(FetchRefusal::DependencyFetchFailed { cause: got, name, .. })
                        if *got == cause && name.as_str() == "t-lib"
                ),
                "{cause:?}: {result:?}"
            );
            assert!(!packages_of(&scratch).join("t-lib-1.0.0").exists());
            assert!(no_staging_left(&scratch), "{cause:?}");
        }
    }

    /// Test 26: a staging entry a killed run left is swept, and the fetch succeeds.
    #[test]
    fn a_stale_staging_entry_is_swept() {
        let scratch = consumer(&lock_text(SOURCE, REV, SHA));
        let stale = packages_of(&scratch).join(".staging-x-1.0.0");
        std::fs::create_dir_all(stale.join("src")).expect("stale staging");
        let calls = Cell::new(0);
        let fetch = staging_fetch(&calls);
        let reader = publishing(SOURCE, REV, SHA);
        let result = run(&scratch, &reader, &fetch);
        assert!(
            matches!(result, Ok(Materialized { fetched: 1 })),
            "{result:?}"
        );
        assert!(!stale.exists(), "the stale staging entry is swept");
    }

    /// Test 27: a lock another handle holds refuses with `PackageCacheBusy` after the wait.
    #[test]
    fn a_held_cache_lock_refuses_after_the_wait() {
        let scratch = consumer(&lock_text(SOURCE, REV, SHA));
        let packages = packages_of(&scratch);
        std::fs::create_dir_all(&packages).expect("packages dir");
        let lock_path = packages.join(FETCH_LOCK);
        let holder = open_lock_file(&lock_path, LockOpen::OpenOrCreate).expect("lock file");
        holder.try_lock().expect("hold the lock");
        let calls = Cell::new(0);
        let fetch = staging_fetch(&calls);
        let reader = publishing(SOURCE, REV, SHA);
        let result = run(&scratch, &reader, &fetch);
        assert!(
            matches!(fetch_refusal(&result), Some(FetchRefusal::PackageCacheBusy { lock }) if *lock == lock_path),
            "{result:?}"
        );
        assert_eq!(calls.get(), 0);
        drop(holder);
        let result = run(&scratch, &reader, &fetch);
        assert!(
            matches!(result, Ok(Materialized { fetched: 1 })),
            "{result:?}"
        );
    }

    /// Test 28: an entry appearing under the final key before the move refuses
    /// with `PackageCacheRaced`, the racing entry kept and the staging removed.
    #[test]
    fn a_raced_final_key_is_never_replaced() {
        let scratch = consumer(&lock_text(SOURCE, REV, SHA));
        let calls = Cell::new(0);
        let fetch = staging_fetch(&calls);
        let reader = publishing(SOURCE, REV, SHA);
        let race = |packages: &HeldDir, key: &OsStr| {
            std::fs::create_dir_all(packages.path().join(key).join("racer")).expect("race");
        };
        let result = materialize_with(
            scratch.root(),
            &Seams {
                entry: &reader,
                fetch: &fetch,
                wait: Duration::from_millis(200),
                before_move: &race,
            },
        );
        assert!(
            matches!(fetch_refusal(&result), Some(FetchRefusal::PackageCacheRaced { name, .. }) if name.as_str() == "t-lib"),
            "{result:?}"
        );
        assert!(packages_of(&scratch).join("t-lib-1.0.0/racer").is_dir());
        assert!(no_staging_left(&scratch));
    }

    /// Test 6 (second half): `.ipe` as a link is refused before anything is written through it.
    #[cfg(unix)]
    #[test]
    fn a_linked_cache_directory_is_refused() {
        let scratch = consumer(&lock_text(SOURCE, REV, SHA));
        let elsewhere = crate::scratch::ScratchDir::new("materialize-elsewhere").expect("scratch");
        std::os::unix::fs::symlink(elsewhere.path(), scratch.root().path().join(CACHE_DIR))
            .expect("link .ipe");
        let calls = Cell::new(0);
        let fetch = staging_fetch(&calls);
        let reader = publishing(SOURCE, REV, SHA);
        let result = run(&scratch, &reader, &fetch);
        assert!(
            matches!(
                fetch_refusal(&result),
                Some(FetchRefusal::PackageCacheNotADirectory { .. })
            ),
            "{result:?}"
        );
        assert_eq!(calls.get(), 0);
        assert!(
            std::fs::read_dir(elsewhere.path())
                .expect("list")
                .next()
                .is_none()
        );
    }
}
