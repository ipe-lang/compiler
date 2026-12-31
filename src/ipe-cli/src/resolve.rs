//! Package resolution: turn `ipe add <name>` into a fetched, hash-verified,
//! locked dependency.
//!
//! The flow for an index dependency ([`resolve_and_add`]): solve the planned
//! manifest's index requirements over the registry entries (each entry's
//! `deps` are the edges), preferring the versions `ipe.lock` already pins;
//! `git`-fetch every chosen version's source at its pinned revision into the
//! package cache and **verify each tree's hash equals the one the index pinned**;
//! then admit the whole closure as a build reads it, each member's manifest
//! declaring exactly the `deps` its entry records. Only then is the resolution
//! recorded — in `ipe.lock` (exactly the closure's pins) and in `package.ipe`'s
//! `dependencies` block (the requirement) — and every newly locked version and
//! its capability set printed for consent.
//!
//! Every cache write goes through a held handle of the cache directory, reached
//! without following a link, so a fetch never writes outside it whatever the
//! project tree holds.
//!
//! A locked `git` origin is cached under its pinned commit and held to its
//! locked hash like an index pin ([`verify_locked_hashes`]).
//!
//! Verify-before-trust is the security boundary: a content-hash mismatch is a
//! hard [`CliError::HashMismatch`], never a warning — the fetched bytes are not
//! the source the publisher registered, so nothing derived from them is trusted.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};

use ipe_ir::Capability;

use crate::CliError;
use crate::index::{self, EntryVersion, PinnedRev, Sha256Hex, SourceUrl};
use crate::lockfile::{JudgedLock, LockedDep, LockedOrigin, Lockfile};
use crate::output_dir::held::HeldDir;
use crate::package_name::PackageName;
use crate::published_version::PublishedVersion;
use crate::remote_ingest::{
    self, Captured, ChildStderr, FetchBudget, Git, IngestLimit, RefsCeiling, RunError, Transfer,
    TreeCeiling,
};

/// The environment variable overriding the index checkout root; tests point it
/// at a fixture index. Absent, the standard location ([`default_index_root`]) is
/// used.
const INDEX_DIR_ENV: &str = ipe_env::registry::INDEX_DIR.name();

/// Resolve an index dependency and record it with its whole closure.
///
/// Solve, fetch every chosen version at its pinned revision, verify each content
/// hash, admit the closure, then write the lockfile and manifest.
///
/// `index_root` is the index checkout to read from (a fixture in tests, the
/// standard location otherwise). Nothing is written until every member of the
/// closure is fetched, hash-verified and admitted.
///
/// # Errors
/// [`CliError::Resolve`] if a package is not found, no choice of versions
/// satisfies every requirement (the conflict's derivation and the
/// requirements to relax), or a `git` fetch fails;
/// [`CliError::RemoteIngestExceeded`] when a fetch crosses its transfer
/// ceiling; [`CliError::LocalLimitExceeded`] when a fetched tree crosses its
/// tree ceiling or holds a refused entry; [`CliError::HashMismatch`] if a
/// fetched source's hash does not equal its pinned hash;
/// [`CliError::DependencyRefused`] when a member is refused as a build would
/// refuse it, or declares other index dependencies than its entry records;
/// [`CliError::Io`] on a filesystem failure.
pub fn resolve_and_add(
    project_root: &Path,
    name: &str,
    req: &semver::VersionReq,
    index_root: &Path,
) -> Result<(), CliError> {
    // Prefer the registry Pages fast-path (an HTTP read of the per-package JSON
    // mirror), falling back to the git checkout on any network failure, air-gap,
    // or malformed response. The entry only decides WHICH version to fetch; the
    // resolved version's pinned `rev` + `sha256` stay the trust root, still
    // git-fetched and hash-verified below (verify-before-trust).
    // Parse-don't-validate: gate the name into a safe path component here, at the
    // boundary, before it reaches the cache-directory join in `fetch_source` or
    // the per-package URL/entry lookup.
    let package_name = PackageName::parse(name)?;
    let mut catalog = RegistryCatalog::new(|package: &PackageName| {
        crate::registry::read_entry_via_pages(package.as_str(), index_root)
    });
    resolve_and_add_within(
        project_root,
        &package_name,
        req,
        &mut catalog,
        &remote_ingest::PACKAGE_SOURCE,
    )
}

/// [`resolve_and_add`] over `catalog`, every fetch and tree hash held to `budget`.
fn resolve_and_add_within<F>(
    project_root: &Path,
    package_name: &PackageName,
    req: &semver::VersionReq,
    catalog: &mut RegistryCatalog<F>,
    budget: &FetchBudget,
) -> Result<(), CliError>
where
    F: FnMut(&PackageName) -> Result<index::IndexEntry, CliError>,
{
    // Plan the manifest edit and read the lockfile BEFORE fetching or writing
    // anything: the manifest edit fails closed (an index add that collides
    // with an author-written escape is refused) and the lockfile read refuses
    // a link or a malformed file. Only an INDEX requirement is written into
    // the manifest: a `depGit` or `depPath` entry is author-written.
    let project = held_project(project_root)?;
    let manifest =
        crate::package_manifest::upsert_index_dependency(&project, package_name.as_str(), req)?;
    let planned = manifest.planned(&project_root.join(crate::package_manifest::PACKAGE_IPE))?;
    let (lock, judged_lock) = Lockfile::read_judged(&project)?;
    // Trust-verification ordering INVARIANT: nothing is recorded until every
    // member's publisher signature (if any) and pinned content hash were
    // checked against its FETCHED tree and the closure was admitted.
    let closure = lock_closure(
        project_root,
        &project,
        planned.declared(),
        &lock,
        catalog,
        budget,
    )?;
    let next = relocked(&lock, &closure);
    write_both(&project, manifest, &next, judged_lock)?;
    let (asked, others): (Vec<&Member>, Vec<&Member>) = closure
        .iter()
        .filter(|member| {
            member.locked.name == *package_name
                || lock.get(member.locked.name.as_str()) != Some(&member.locked)
        })
        .partition(|member| member.locked.name == *package_name);
    for member in asked.into_iter().chain(others) {
        report_added(
            member.locked.name.as_str(),
            &member.locked.version.to_string(),
            &member.capabilities,
        );
    }
    Ok(())
}

/// Remove a dependency from `package.ipe` and prune `ipe.lock`.
///
/// The `dependencies` block drops it, and `ipe.lock` is pruned to the closure the
/// remaining index requirements solve to, preferring the versions it already
/// pins. A clean add→remove cycle leaves both files as they began.
///
/// # Errors
/// [`CliError::Io`] if the manifest or lockfile cannot be read or written;
/// [`CliError::SourceRefused`] for a link at either; a refusal when either
/// changed since it was read, as [`write_both`] reports it; every refusal of
/// the solve, fetch and admission [`resolve_and_add`] runs over the remaining
/// requirements.
pub fn resolve_and_remove(
    project_root: &Path,
    name: &str,
    index_root: &Path,
) -> Result<(), CliError> {
    let mut catalog = RegistryCatalog::new(|package: &PackageName| {
        crate::registry::read_entry_via_pages(package.as_str(), index_root)
    });
    resolve_and_remove_within(
        project_root,
        name,
        &mut catalog,
        &remote_ingest::PACKAGE_SOURCE,
    )
}

/// [`resolve_and_remove`] over `catalog`, every fetch and tree hash held to `budget`.
fn resolve_and_remove_within<F>(
    project_root: &Path,
    name: &str,
    catalog: &mut RegistryCatalog<F>,
    budget: &FetchBudget,
) -> Result<(), CliError>
where
    F: FnMut(&PackageName) -> Result<index::IndexEntry, CliError>,
{
    let project = held_project(project_root)?;
    let manifest = crate::package_manifest::remove_manifest_dependency(&project, name)?;
    let planned = manifest.planned(&project_root.join(crate::package_manifest::PACKAGE_IPE))?;
    let (lock, judged_lock) = Lockfile::read_judged(&project)?;
    let closure = lock_closure(
        project_root,
        &project,
        planned.declared(),
        &lock,
        catalog,
        budget,
    )?;
    let mut next = relocked(&lock, &closure);
    // A git or path entry of the removed name goes too; an index package
    // another member still requires stays.
    if !closure
        .iter()
        .any(|member| member.locked.name.as_str() == name)
    {
        next.remove(name);
    }
    let was_locked = lock.get(name).is_some();
    write_both(&project, manifest, &next, judged_lock)?;
    if was_locked {
        crate::screen::Screen::new(crate::screen::Stream::Stdout)
            .line(crate::screen::Tone::Text, &format!("Removed `{name}`."))
            .emit();
    } else {
        crate::screen::Screen::new(crate::screen::Stream::Stdout)
            .line(
                crate::screen::Tone::Text,
                &format!("`{name}` was not a dependency; nothing to remove."),
            )
            .emit();
    }
    Ok(())
}

/// The per-user cache base: `XDG_CACHE_HOME`, else `<home>/.cache`.
///
/// The home is the platform home variable (`HOME`, or `USERPROFILE` on
/// Windows). Only an absolute path is accepted (a relative `XDG_CACHE_HOME` is
/// ignored, as the XDG spec requires), so nothing is ever written relative to
/// the current working directory.
///
/// # Errors
/// [`CliError::CacheHomeUnknown`] when neither names an absolute path.
pub fn default_cache_base() -> Result<PathBuf, CliError> {
    cache_base_from(
        ipe_env::var_os("XDG_CACHE_HOME"),
        crate::env_dir::home().ok().as_ref(),
    )
}

/// Resolve the cache base from the raw `XDG_CACHE_HOME` value and the home.
fn cache_base_from(
    xdg_cache_home: Option<std::ffi::OsString>,
    home: Option<&crate::env_dir::HomeDir>,
) -> Result<PathBuf, CliError> {
    crate::env_dir::ambient_home_from(xdg_cache_home, home, ".cache")
        .ok_or(CliError::CacheHomeUnknown)
}

/// The default index checkout root when `IPE_INDEX_DIR` is unset.
///
/// The standard per-user location under [`default_cache_base`]. Provisioning and
/// populating this checkout is a separate, deliberate outward-facing step; the
/// resolver only reads it.
///
/// # Errors
/// [`CliError::CacheHomeUnknown`] when no per-user cache base can be resolved.
pub fn default_index_root() -> Result<PathBuf, CliError> {
    Ok(default_cache_base()?.join("ipe").join("index"))
}

/// The index checkout root: `IPE_INDEX_DIR` when set, else [`default_index_root`].
///
/// # Errors
/// - [`CliError::EnvDirNotAbsolute`] when `IPE_INDEX_DIR` is set but not absolute.
/// - [`CliError::CacheHomeUnknown`] when `IPE_INDEX_DIR` is unset and no per-user
///   cache base can be resolved.
pub fn index_root() -> Result<PathBuf, CliError> {
    index_root_from(ipe_env::registry::INDEX_DIR.var_os())
}

/// Resolve the index root from the raw `IPE_INDEX_DIR` value.
fn index_root_from(index_dir: Option<std::ffi::OsString>) -> Result<PathBuf, CliError> {
    crate::env_dir::explicit_override(INDEX_DIR_ENV, index_dir)?.map_or_else(default_index_root, Ok)
}

/// The content hash of a source tree.
///
/// The same hash the index pins and the resolver verifies against. Exposed so a
/// caller (e.g. `ipe package publish`, or a test building a fixture index)
/// computes the exact hash the resolver expects, rather than reimplementing the
/// tree walk. The walk is held to the tree ceiling of
/// [`remote_ingest::PACKAGE_SOURCE`], the one a fetch of the published tree is
/// verified under. It reads an author's tree
/// ([`crate::cache::HiddenPolicy::Snapshot`]); a fetch additionally refuses a
/// committed tool-configuration directory.
///
/// # Errors
/// [`CliError::LocalLimitExceeded`] when the tree crosses its tree ceiling or
/// holds a refused entry; [`CliError::Io`] if the tree cannot be walked or a
/// file cannot be read.
pub fn hash_source_tree(root: &Path) -> Result<Sha256Hex, CliError> {
    Sha256Hex::of_tree_within(root, remote_ingest::PACKAGE_SOURCE.tree()).map_err(CliError::from)
}

/// Fetch a published index version's source and verify it against its pin.
///
/// The source at the pinned revision is materialised into `project_root`'s
/// package cache (`.ipe/packages`, reached without following a link), its content
/// hash is checked against the index pin, and the verified checkout directory is
/// returned.
///
/// The SP4 package gate's enforced-semver check calls this to materialise the
/// previous published version's source as the semver baseline — the exact bytes
/// the index registered, since nothing derived from an unverified fetch is
/// returned (verify-before-trust, the same boundary [`resolve_and_add`] applies
/// at install).
///
/// # Errors
/// [`CliError::Resolve`] on a `git` fetch failure;
/// [`CliError::RemoteIngestExceeded`] when the fetch crosses its transfer
/// ceiling; [`CliError::LocalLimitExceeded`] when the fetched tree crosses its
/// tree ceiling or holds a refused entry; [`CliError::HashMismatch`] when the
/// fetched tree's hash does not equal the pinned hash;
/// [`CliError::DependencyFetchRefused`] when `.ipe` or `.ipe/packages` is a
/// link or another kind, or the entry is raced; [`CliError::Io`] on a
/// filesystem failure.
pub fn fetch_and_verify_index_version(
    project_root: &Path,
    name: &str,
    version: &EntryVersion,
) -> Result<PathBuf, CliError> {
    let cache = crate::materialize::open_packages(&held_project(project_root)?)?;
    fetch_and_verify_index_version_into(&cache, name, version)
}

/// [`fetch_and_verify_index_version`] with the fetch and tree hash held to `budget`.
///
/// The package cache is `project_root`'s `.ipe/packages`, reached without
/// following a link.
///
/// # Errors
/// As [`fetch_and_verify_index_version`], plus
/// [`CliError::DependencyFetchRefused`] when `.ipe` or `.ipe/packages` is a
/// link or another kind.
pub(crate) fn fetch_and_verify_index_version_within(
    project_root: &Path,
    name: &PackageName,
    version: &EntryVersion,
    budget: &FetchBudget,
) -> Result<PathBuf, CliError> {
    let cache = crate::materialize::open_packages(&held_project(project_root)?)?;
    fetch_and_verify_into_within(&cache, name, version, budget)
}

/// [`fetch_and_verify_index_version`] into the held cache directory `cache`:
/// the checkout is its entry `<name>-<version>`, and nothing outside `cache`
/// is written.
///
/// A gate that must not write into the tree it judges passes a directory of
/// its own here.
///
/// # Errors
/// As [`fetch_and_verify_index_version`], plus
/// [`CliError::DependencyFetchRefused`] when the entry is raced.
pub(crate) fn fetch_and_verify_index_version_into(
    cache: &HeldDir,
    name: &str,
    version: &EntryVersion,
) -> Result<PathBuf, CliError> {
    let name = PackageName::parse(name)?;
    fetch_and_verify_into_within(cache, &name, version, &remote_ingest::PACKAGE_SOURCE)
}

/// [`fetch_and_verify_index_version_into`] held to `budget`.
fn fetch_and_verify_into_within(
    cache: &HeldDir,
    name: &PackageName,
    version: &EntryVersion,
    budget: &FetchBudget,
) -> Result<PathBuf, CliError> {
    let (checkout, dir) = fetch_source(cache, name, version, budget)?;
    verify_held(name, &dir, &version.sha256, budget.tree())?;
    drop(dir);
    Ok(checkout.keep())
}

/// Re-verify that every locked Ipê dependency's cached source still hashes to the
/// pin recorded in `ipe.lock`.
///
/// The resolver verifies a fetched tree's hash at install ([`resolve_and_add`]);
/// this re-asserts the same integrity over the ALREADY-cached trees at publish
/// (the SP4 supply-chain check). A dependency whose cached bytes drifted from the
/// locked hash is a hard [`CliError::HashMismatch`] — the same verify-before-trust
/// boundary, never a warning. A dependency whose cache directory is absent is not
/// a mismatch (nothing was tampered; a build re-fetches it), so it is skipped,
/// as is a path escape, which is never cached.
///
/// # Errors
/// [`CliError::HashMismatch`] when a cached tree no longer matches its locked
/// hash; [`CliError::LocalLimitExceeded`] when a cached tree crosses its tree
/// ceiling or holds a refused entry; [`CliError::Io`] on a read failure;
/// [`CliError::Resolve`] on a malformed lockfile.
pub fn verify_lockfile_hashes(project_root: &Path) -> Result<(), CliError> {
    verify_locked_hashes(project_root, &Lockfile::read(project_root)?)
}

/// [`verify_lockfile_hashes`] over an already-read `lockfile`.
///
/// The pins are those of a captured package snapshot, so the check judges the
/// same `ipe.lock` bytes as every other audit check rather than a second read
/// of the working tree.
///
/// # Errors
/// As [`verify_lockfile_hashes`], minus the lockfile read.
pub fn verify_locked_hashes(project_root: &Path, lockfile: &Lockfile) -> Result<(), CliError> {
    for dep in lockfile.packages() {
        let Some(cached) = dep_cache_dir(project_root, dep).filter(|dir| dir.is_dir()) else {
            // Not cached locally — nothing to re-verify here; a build re-fetches
            // and re-verifies against this same pin.
            continue;
        };
        verify_hash(
            &dep.name,
            &cached,
            &dep.sha256,
            remote_ingest::PACKAGE_SOURCE.tree(),
        )?;
    }
    Ok(())
}

/// The signature verifier for the current build.
///
/// Without the `signing` feature, this is the fail-closed
/// [`crate::signing::UnavailableVerifier`]: an unsigned version still resolves,
/// but any PRESENT signature is refused (an unverifiable signature is worse than
/// none). With the feature on, the Sigstore-backed offline verifier is used when
/// the vendored public-good trust-root material is available; if it cannot be
/// built, the fail-closed verifier is used so a present signature is still
/// refused rather than silently trusted.
fn signature_verifier() -> Box<dyn crate::signing::SignatureVerifier> {
    #[cfg(feature = "signing")]
    {
        if let Some(v) = crate::signing::vendored_sigstore_verifier() {
            return Box::new(v);
        }
    }
    Box::new(crate::signing::UnavailableVerifier)
}

/// Hold the project root `ipe add` and `ipe remove` rewrite `package.ipe` and `ipe.lock` in.
///
/// Both files are read and written through this one held directory, so a
/// swapped path between the read and the write reaches neither.
///
/// # Errors
/// [`CliError::Io`] when the project root is absent or cannot be opened;
/// [`CliError::OutputRefused`] when it is not a directory.
fn held_project(project_root: &Path) -> Result<HeldDir, CliError> {
    HeldDir::open_following(project_root, crate::PathRole::Project)?.ok_or_else(|| CliError::Io {
        role: crate::PathRole::Project,
        path: project_root.to_path_buf(),
        source: std::io::ErrorKind::NotFound.into(),
    })
}

/// Write the planned `manifest` edit, then `lock` over what `judged_lock` says `ipe.lock` held.
///
/// Both files were read before either is written, so a refused read (a link,
/// a malformed lockfile) leaves both untouched. A lockfile write that fails
/// after the manifest was written says so before its own error, never a silent
/// half state: running the command again brings `ipe.lock` in line, since
/// both edits are idempotent.
///
/// # Errors
/// As [`crate::package_manifest::ManifestEdit::apply`] and
/// [`Lockfile::write_over`].
fn write_both(
    project: &HeldDir,
    manifest: crate::package_manifest::ManifestEdit,
    lock: &Lockfile,
    judged_lock: JudgedLock,
) -> Result<(), CliError> {
    manifest.apply(project)?;
    lock.write_over(project, judged_lock).inspect_err(|_| {
        crate::screen::chatter(
            crate::screen::Stream::Stderr,
            crate::screen::Tone::UserError,
            crate::text::lock_behind_manifest(),
        );
    })
}

/// Which fetched source a package cache directory holds.
#[derive(Debug, Clone, Copy)]
pub(crate) enum CacheSlot<'a> {
    /// An index version, keyed by its published version.
    Index(&'a PublishedVersion),
    /// A locked git origin, keyed by its pinned commit.
    Escape(&'a PinnedRev),
}

/// The package cache directory of `slot` for `name` under the project's
/// `.ipe/packages/` tree.
///
/// The single SSOT for the cache key — the fetch path and the verify path both
/// call this, so they can never key by different values. The two slot shapes
/// never overlap: an index slot is `{name}-{version}`, and a package name never
/// starts with `.`, while an escape slot is `.git-{name}-{sha}` (a fixed-length
/// hex commit), so a git origin cannot land in (or remove) an index slot.
///
/// Takes a validated [`PackageName`] so the name is a single, non-traversing
/// path component by construction — an unvalidated string cannot reach this
/// join and reroot the cache directory outside the project.
fn cache_dir(project_root: &Path, name: &PackageName, slot: CacheSlot<'_>) -> PathBuf {
    project_root
        .join(crate::output_dir::CACHE_NAMESPACE_DIR)
        .join(crate::output_dir::PACKAGES_SUBDIR)
        .join(cache_entry_name(name, slot))
}

/// The entry name of `slot` for `name` inside `.ipe/packages/`: the one cache key.
///
/// A single path component by construction (a [`PackageName`] is one
/// non-traversing segment, a version or a commit holds no separator), and never
/// spelled with [`STAGING_PREFIX`]: a package name never starts with `.`, and
/// the escape slot starts with `.git-`.
pub(crate) fn cache_entry_name(name: &PackageName, slot: CacheSlot<'_>) -> String {
    match slot {
        CacheSlot::Index(version) => format!("{}-{version}", name.as_str()),
        CacheSlot::Escape(pinned) => format!(".git-{}-{}", name.as_str(), pinned.as_str()),
    }
}

/// The prefix of a cache entry a fetch stages into before it is verified.
///
/// No [`cache_entry_name`] starts with it, so a staged tree is never read as a
/// cached package, and a stale one is always recognisable as debris to sweep.
pub(crate) const STAGING_PREFIX: &str = ".staging-";

/// The cache directory for a locked dep, or `None` for a path escape, which is
/// read in place and never cached.
///
/// The [`LockedOrigin`] is the sole authority — field shapes are never
/// re-derived — and the name is a [`PackageName`] parsed at [`Lockfile::read`],
/// so a traversing name never reaches the join.
fn dep_cache_dir(project_root: &Path, dep: &LockedDep) -> Option<PathBuf> {
    match &dep.origin {
        LockedOrigin::Git { rev, .. } => {
            Some(cache_dir(project_root, &dep.name, CacheSlot::Escape(rev)))
        }
        LockedOrigin::Index { .. } => Some(cache_dir(
            project_root,
            &dep.name,
            CacheSlot::Index(&dep.version),
        )),
        LockedOrigin::Path { .. } => None,
    }
}

/// A fetched package checkout not yet verified, removed on drop unless kept.
///
/// Every fetch hands its checkout back in this form, so a fetch or a
/// verification that fails leaves nothing in the package cache. The removal
/// goes through the held cache directory the checkout was created in, so it
/// follows no link.
#[derive(Debug)]
struct UnverifiedCheckout {
    /// A handle of its own on the cache directory holding the checkout.
    cache: HeldDir,
    /// The checkout's entry name in `cache`.
    entry: String,
    /// Whether the checkout was kept.
    kept: bool,
}

impl UnverifiedCheckout {
    /// The checkout directory.
    fn path(&self) -> PathBuf {
        self.cache.path().join(&self.entry)
    }

    /// Keep the checkout in the cache, returning its directory.
    fn keep(mut self) -> PathBuf {
        self.kept = true;
        self.path()
    }
}

impl Drop for UnverifiedCheckout {
    fn drop(&mut self) {
        if !self.kept {
            // Best effort: the refusal already carries the real error.
            let _ = self
                .cache
                .entry(OsStr::new(&self.entry))
                .and_then(|name| self.cache.remove_leftover(&name));
        }
    }
}

/// The refusal of a cache directory swapped or refilled while a fetch wrote it.
fn cache_raced(name: &PackageName, dir: &Path) -> CliError {
    CliError::DependencyFetchRefused(Box::new(
        crate::materialize::FetchRefusal::PackageCacheRaced {
            name: name.clone(),
            dir: dir.to_path_buf(),
        },
    ))
}

/// A second handle on `dir`, opened by its path and proven to name the same
/// directory: the proof a step that reaches `dir` by path (git) rests on.
fn reheld(name: &PackageName, dir: &HeldDir) -> Result<HeldDir, CliError> {
    let held = dir.id()?;
    match HeldDir::open(dir.path(), crate::PathRole::Cache)? {
        Some(again) if again.id()? == held => Ok(again),
        _ => Err(cache_raced(name, dir.path())),
    }
}

/// Which step of a locked fetch refused it, reported as the closed cause of a
/// failed fetch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FetchCause {
    /// The registry is disabled or its entry could not be read.
    RegistryUnavailable,
    /// The source could not be reached or git failed.
    Unreachable,
    /// The transfer or the fetched tree crossed a ceiling; the error names it.
    IngestExceeded,
    /// The server checked out a commit other than the pinned one.
    CommitMismatch,
    /// The fetched tree does not hash to the pinned `sha256`.
    HashMismatch,
    /// The trust policy refused the version's signature, or its absence.
    SignaturePolicy,
}

/// Why [`fetch_verified`] refused: a fetch or verification step, under its
/// cause, or a local failure (a filesystem error, an interrupt, an unreadable
/// trust policy) passed through unclassified.
#[derive(Debug)]
pub(crate) enum FetchRefused {
    /// A fetch or verification step refused, with the error it raised.
    Failed(FetchCause, CliError),
    /// A failure that is not the fetch's.
    Local(CliError),
}

impl FetchRefused {
    /// The error the refusing step raised, whatever its cause.
    pub(crate) fn into_error(self) -> CliError {
        match self {
            Self::Failed(_, error) | Self::Local(error) => error,
        }
    }

    /// Classify an error the fetch's git steps raised.
    const fn of_fetch(error: CliError) -> Self {
        match error {
            CliError::Resolve(_) | CliError::ChildPipeHeld(_) | CliError::ChildPipeUnread(..) => {
                Self::Failed(FetchCause::Unreachable, error)
            }
            CliError::RemoteIngestExceeded(_) | CliError::LocalLimitExceeded(_) => {
                Self::Failed(FetchCause::IngestExceeded, error)
            }
            other => Self::Local(other),
        }
    }
}

/// A fetched tree that verified, staged where [`fetch_verified`] put it.
///
/// Removed on drop unless kept, so a caller that cannot move it into place
/// leaves nothing behind.
#[derive(Debug)]
pub(crate) struct VerifiedPackage(UnverifiedCheckout);

impl VerifiedPackage {
    /// Keep the verified tree where it was staged.
    pub(crate) fn keep(self) -> PathBuf {
        self.0.keep()
    }

    /// The tree a test staged as `entry` of `cache`, treated as verified;
    /// removed on drop unless kept.
    #[cfg(test)]
    #[allow(clippy::expect_used)] // a test's own cache directory reopens
    pub(crate) fn staged_for_test(cache: &HeldDir, entry: &str) -> Self {
        let cache = HeldDir::open(cache.path(), crate::PathRole::Cache)
            .expect("reopen the cache")
            .expect("the cache exists");
        Self(UnverifiedCheckout {
            cache,
            entry: entry.to_owned(),
            kept: false,
        })
    }
}

/// Fetch `version` of `name` into the entry `entry` of the held `cache` and
/// verify it: the one fetch-and-verify function `ipe add` and a build's
/// materialiser share.
///
/// The fetch checks out exactly the pinned commit under `budget` (a served
/// commit that is not it is [`FetchCause::CommitMismatch`]), walks the
/// checkout once through its held handle, runs the trust policy in force over
/// the version's signature and holds the walked digest to the pinned
/// `sha256`. Every failure removes the entry. The trust policy is read before
/// any network access.
///
/// There is no owner-trust check on the package cache: integrity rests on the
/// content pin, so a cache another user can write yields at worst a refusal,
/// never foreign bytes compiled.
pub(crate) fn fetch_verified(
    project_root: &Path,
    name: &PackageName,
    version: &EntryVersion,
    cache: &HeldDir,
    entry: &str,
    budget: &FetchBudget,
) -> Result<VerifiedPackage, FetchRefused> {
    let policy = crate::signing::load_trust_policy(project_root).map_err(FetchRefused::Local)?;
    let verifier = signature_verifier();
    let wanted = Wanted::of_commit(&version.rev);
    let (checkout, dir, served) =
        fetch_git_served(name, &version.source, &wanted, cache, entry, budget)
            .map_err(naming(name))
            .map_err(FetchRefused::of_fetch)?;
    wanted
        .check(name, &served)
        .map_err(|e| FetchRefused::Failed(FetchCause::CommitMismatch, e))?;
    let tree = held_digest(&dir, budget.tree())
        .map_err(naming(name))
        .map_err(FetchRefused::of_fetch)?;
    drop(dir);

    // Publisher-identity provenance over the pinned `sha256`, at the same
    // verify-before-trust seam. Deny-by-default and fail-closed: a present
    // signature MUST verify against a configured trusted identity (its signed
    // subject digest equal to the fetched tree's hash) or the version is
    // rejected; an unsigned version resolves (with a warning) unless the trust
    // policy requires a signature.
    let outcome = crate::signing::evaluate_signature(
        name.as_str(),
        &policy,
        version.signature.as_ref(),
        version.sha256.as_str(),
        &tree,
        verifier.as_ref(),
    )
    .map_err(|e| FetchRefused::Failed(FetchCause::SignaturePolicy, e))?;
    if matches!(outcome, crate::signing::SignatureOutcome::UnsignedAllowed)
        && !policy.trusted_identities().is_empty()
    {
        crate::screen::chatter(
            crate::screen::Stream::Stderr,
            crate::screen::Tone::UserError,
            &format!(
                "warning: `{}` {} is unsigned — no publisher signature to verify \
                 against the configured registry trust policy.",
                name.as_str(),
                version.version
            ),
        );
    }

    check_pin(name.as_str(), &Sha256Hex::of_digest(&tree), &version.sha256)
        .map_err(|e| FetchRefused::Failed(FetchCause::HashMismatch, e))?;
    Ok(VerifiedPackage(checkout))
}

/// Fetch an index version's source at its pinned revision into its entry of
/// the held `cache` under `budget`: the unverified checkout and its handle.
fn fetch_source(
    cache: &HeldDir,
    name: &PackageName,
    version: &EntryVersion,
    budget: &FetchBudget,
) -> Result<(UnverifiedCheckout, HeldDir), CliError> {
    fetch_git_into(
        name,
        &version.source,
        &Wanted::of_commit(&version.rev),
        cache,
        &cache_entry_name(name, CacheSlot::Index(&version.version)),
        budget,
    )
    .map_err(naming(name))
}

/// What a fetch asks the server for: one full commit SHA.
///
/// A full commit SHA names exactly one commit, and only that commit satisfies
/// the fetch: no advertised ref, whatever its name, stands in for it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Wanted(PinnedRev);

impl Wanted {
    /// A fetch of the pinned commit `rev`.
    fn of_commit(rev: &PinnedRev) -> Self {
        Self(rev.clone())
    }

    /// The spelling passed to git, also what is checked out once fetched:
    /// safe in argv, since a [`PinnedRev`] never begins with `-`, and a
    /// fetched tip that is not this commit fails closed at checkout.
    fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The commit checked out in `dest`, read as a step of `transfer`, for
    /// [`check`](Self::check).
    ///
    /// What is judged is the tree on disk, never what the server's
    /// advertisement said it would be.
    fn checked_out(
        name: &PackageName,
        dest: &Path,
        transfer: &Transfer,
    ) -> Result<PinnedRev, CliError> {
        let args = ["rev-parse", "--verify", "--quiet", "HEAD^{commit}"];
        let head =
            git_step(&args, dest, transfer).map_err(|failed| failed.into_cli(name, &args))?;
        PinnedRev::from_full_sha(
            name,
            String::from_utf8_lossy(&head.stdout).trim(),
            crate::index::RevSite::GitHead,
        )
    }

    /// Accept `served` as the fetch of this commit only when it is exactly it.
    fn check(&self, name: &PackageName, served: &PinnedRev) -> Result<(), CliError> {
        if self.0 == *served {
            Ok(())
        } else {
            Err(CliError::Resolve(
                crate::text::msg::resolve_fetched_commit_mismatch(name, &self.0, served),
            ))
        }
    }
}

/// Clone `url` into the entry `entry` of the held `cache` and check out exactly
/// `wanted`, returning the checkout and its handle. A pre-existing entry is
/// removed first so a re-add always fetches fresh.
///
/// `url` is a [`SourceUrl`] newtype — an `https://` or `ssh://` URL; a raw
/// unvalidated string or a local repository cannot reach this function — and `wanted` is built only from a [`PinnedRev`], which
/// never begins with `-`, so its spelling is safe to pass to `git checkout`
/// without `--`.
///
/// Defense-in-depth: [`Git::isolated`] restricts transports to the
/// [`Transport`](crate::index::Transport) set even if a value somehow bypassed
/// the parse boundary, and reads no user or system configuration.
///
/// The whole fetch is one [`Transfer`] under `budget`'s transfer ceilings: every step shares its
/// deadline, the checkout (object store and working tree) is measured against
/// its disk ceilings while git runs, and a crossing kills git with every
/// process it started and refuses the fetch. On any failure — a served commit
/// that is not the requested one included — the entry is removed, so nothing
/// partial stays in the cache.
fn fetch_git_into(
    name: &PackageName,
    url: &SourceUrl,
    wanted: &Wanted,
    cache: &HeldDir,
    entry: &str,
    budget: &FetchBudget,
) -> Result<(UnverifiedCheckout, HeldDir), CliError> {
    let (checkout, dir, served) = fetch_git_served(name, url, wanted, cache, entry, budget)?;
    wanted.check(name, &served)?;
    Ok((checkout, dir))
}

/// [`fetch_git_into`] up to, and not including, the check of the served
/// commit: the checkout and the commit read back from its `HEAD`.
///
/// The caller judges the served commit against what it wanted, so a server
/// that served another commit is told apart from one that could not be reached.
fn fetch_git_served(
    name: &PackageName,
    url: &SourceUrl,
    wanted: &Wanted,
    cache: &HeldDir,
    entry: &str,
    budget: &FetchBudget,
) -> Result<(UnverifiedCheckout, HeldDir, PinnedRev), CliError> {
    let transfer = Transfer::begin(*budget.transfer());
    let (checkout, dir) = stage_origin(name, url, cache, entry, &transfer)?;
    let dest = dir.path().to_path_buf();
    let dest = dest.as_path();
    // Fetch the EXACT pinned object rather than cloning a branch and hoping it
    // contains the rev. `git init` + `fetch <sha>` pulls precisely the pinned
    // commit and its tree — a shallow, single-object fetch independent of which
    // branch (if any) currently points at it. A server that refuses the
    // request is asked through its ref advertisement instead; any other failure
    // ends the fetch.
    //
    // `--end-of-options` ends git's option list before the remote-supplied or
    // requested positionals; `checkout <rev>` takes no terminator, since `--`
    // there means "path, not ref" — the spelling never begins with `-`.
    let exact = [
        "fetch",
        "--quiet",
        "--depth",
        "1",
        "--end-of-options",
        "origin",
        wanted.as_str(),
    ];
    match git_step(&exact, dest, &transfer) {
        Ok(_) => {
            run_git(
                name,
                &["checkout", "--quiet", wanted.as_str()],
                dest,
                &transfer,
            )?;
        }
        Err(failed) if failed.widens() => {
            fetch_advertised(name, wanted, dest, &transfer, budget.refs())?;
        }
        Err(failed) => return Err(failed.into_cli(name, &exact)),
    }
    let served = Wanted::checked_out(name, dest, &transfer)?;
    Ok((checkout, dir, served))
}

/// Make the entry `entry` of the held `cache` an empty repository whose
/// `origin` is `url`, as the first steps of `transfer`: the checkout and its
/// held handle.
///
/// An entry already there is removed through `cache` without following a link,
/// and the directory is created through `cache`, so nothing outside `cache` is
/// written. git reaches the directory by path, so the path is first proven to
/// name it.
fn stage_origin(
    name: &PackageName,
    url: &SourceUrl,
    cache: &HeldDir,
    entry: &str,
    transfer: &Transfer,
) -> Result<(UnverifiedCheckout, HeldDir), CliError> {
    let cache = reheld(name, cache)?;
    let stale = cache.entry(OsStr::new(entry))?;
    cache.remove_leftover(&stale)?;
    let (dir, created) = cache.create_child(OsStr::new(entry))?;
    if !created {
        return Err(cache_raced(name, dir.path()));
    }
    let checkout = UnverifiedCheckout {
        cache,
        entry: entry.to_owned(),
        kept: false,
    };
    // `git remote add` has no option terminator; the argument is the typed
    // location's git spelling, re-judged at this sink (no leading `-`, no
    // network share or device), so it is a safe trailing arg.
    let remote = url
        .git_remote()
        .map_err(|refusal| refusal.into_cli(name, url.as_str()))?;
    reheld(name, &dir)?;
    run_git(name, &["init", "--quiet"], dir.path(), transfer)?;
    run_git(
        name,
        &["remote", "add", "origin", remote],
        dir.path(),
        transfer,
    )?;
    Ok((checkout, dir))
}

/// Fetch `wanted` from a server that refused it as a raw want.
///
/// The server's tag and branch advertisement is read first under `refs`, as a
/// step of `transfer` whose output is capped at `refs.bytes()`; a longer or
/// malformed advertisement refuses the fetch before any object arrives. When
/// an advertised ref's tip (the peeled commit of an annotated tag) is
/// `wanted`, never when only its name is, that ref alone is fetched at depth
/// one. Only a `wanted` reachable solely through history fetches every tag
/// and branch, still under `transfer`'s disk, entry and wall ceilings.
fn fetch_advertised(
    name: &PackageName,
    wanted: &Wanted,
    dest: &Path,
    transfer: &Transfer,
    refs: &RefsCeiling,
) -> Result<(), CliError> {
    let list = ["ls-remote", "origin", "refs/tags/*", "refs/heads/*"];
    let listed = git_step(&list, dest, &transfer.with_stdout_ceiling(refs.bytes()))
        .map_err(|failed| failed.into_cli(name, &list))?;
    let advertised = parse_advertisement(&listed.stdout, refs)
        .map_err(|limit| CliError::RemoteIngestExceeded(transfer.refusal(limit)))?;
    let tip = advertised
        .iter()
        .find(|advert| advert.sha == wanted.0)
        .map(|advert| advert.name.as_str());
    if let Some(tip) = tip {
        let fetch = [
            "fetch",
            "--quiet",
            "--depth",
            "1",
            "--no-tags",
            "--end-of-options",
            "origin",
            tip,
        ];
        run_git(name, &fetch, dest, transfer)?;
        return run_git(
            name,
            &["checkout", "--quiet", wanted.as_str()],
            dest,
            transfer,
        );
    }
    run_git(
        name,
        &[
            "fetch",
            "--quiet",
            "--no-tags",
            "--end-of-options",
            "origin",
            "refs/tags/*:refs/tags/*",
            "refs/heads/*:refs/remotes/origin/*",
        ],
        dest,
        transfer,
    )?;
    // A 40-hex argument is always an object name to `git checkout`, never a
    // ref spelled like one, so a requested commit checks out only itself.
    run_git(
        name,
        &["checkout", "--quiet", wanted.as_str()],
        dest,
        transfer,
    )
}

/// Parse `ls-remote` output into at most `refs.count()` advertised refs.
///
/// More lines is [`IngestLimit::Entries`]; a line that is not a SHA, a tab and
/// a safe tag or branch name is [`IngestLimit::MalformedRef`] — the whole
/// advertisement is refused. The one line skipped rather than refused is a
/// valid SHA beside a ref name that is not UTF-8: git allows such a name, no
/// requested name can equal it, and it never reaches argv, so dropping it only
/// sends a commit at its tip through the full fetch.
fn parse_advertisement(
    stdout: &[u8],
    refs: &RefsCeiling,
) -> Result<Vec<AdvertisedRef>, IngestLimit> {
    let body = stdout.strip_suffix(b"\n").unwrap_or(stdout);
    if body.is_empty() {
        return Ok(Vec::new());
    }
    let mut parsed = Vec::new();
    for (count, line) in (1_u64..).zip(body.split(|byte| *byte == b'\n')) {
        if count > refs.count() {
            return Err(IngestLimit::Entries(refs.count()));
        }
        match AdvertisedRef::parse(line).ok_or(IngestLimit::MalformedRef)? {
            Advertised::Ref(advert) => parsed.push(advert),
            Advertised::Unmatchable => {}
        }
    }
    Ok(parsed)
}

/// One line of a server's ref advertisement.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AdvertisedRef {
    /// The commit the line names; for a peeled line, the tag's commit.
    sha: PinnedRev,
    /// The ref, without any peeled suffix.
    name: RefName,
}

/// A well-formed advertisement line.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Advertised {
    /// A safe tag or branch ref.
    Ref(AdvertisedRef),
    /// A ref whose name is not UTF-8, which no request can match.
    Unmatchable,
}

impl AdvertisedRef {
    /// Parse `<sha>\t<ref>`, where a peeled `<ref>^{}` is accepted on a tag
    /// only; `None` when the line is malformed.
    fn parse(line: &[u8]) -> Option<Advertised> {
        let mut fields = line.splitn(2, |byte| *byte == b'\t');
        let sha = std::str::from_utf8(fields.next()?).ok()?;
        let sha = PinnedRev::parse_sha(sha)?;
        let Ok(name) = std::str::from_utf8(fields.next()?) else {
            return Some(Advertised::Unmatchable);
        };
        let name = match name.strip_suffix("^{}") {
            Some(base) if base.starts_with(RefName::TAGS) => base,
            Some(_) => return None,
            None => name,
        };
        Some(Advertised::Ref(Self {
            sha,
            name: RefName::parse(name)?,
        }))
    }
}

/// A remote-supplied tag or branch name, safe as a fetch refspec in argv.
///
/// It lies under `refs/tags/` or `refs/heads/` and obeys exactly the
/// `git check-ref-format` rules: none of `: * ^ ~ ? [ \`, a space or a control
/// byte, no `..`, `@{`, `//`, trailing `/` or `.`, and no component that
/// starts with `.` or ends with `.lock` in any case. Its `refs/` prefix keeps it from ever
/// being an option or a forced update, and the absent `:` keeps it from naming
/// a destination.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RefName(String);

impl RefName {
    const TAGS: &'static str = "refs/tags/";
    const HEADS: &'static str = "refs/heads/";

    /// Parse `raw`, or `None` when it is not a safe tag or branch name.
    fn parse(raw: &str) -> Option<Self> {
        let rest = raw
            .strip_prefix(Self::TAGS)
            .or_else(|| raw.strip_prefix(Self::HEADS))?;
        let unsafe_char = |c: char| {
            c.is_ascii_control() || matches!(c, ' ' | ':' | '*' | '^' | '~' | '?' | '[' | '\\')
        };
        let safe = !rest.is_empty()
            && !raw.chars().any(unsafe_char)
            && !raw.contains("..")
            && !raw.contains("@{")
            && !raw.contains("//")
            && !raw.ends_with('/')
            && !raw.ends_with('.')
            && rest
                .split('/')
                .all(|component| !component.starts_with('.') && !has_lock_suffix(component));
        safe.then(|| Self(raw.to_owned()))
    }

    const fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Why one `git` step of a package fetch failed.
///
/// Only [`GitStepError::Exited`] — git ran and the server refused the request
/// — may widen the fetch; every other failure ends it.
#[derive(Debug)]
enum GitStepError {
    /// Git ran and exited non-zero, with this stderr, its cut marked.
    Exited { stderr: ChildStderr },
    /// The step crossed its budget.
    Refused(remote_ingest::IngestRefusal),
    /// A process git started held an output pipe past the grace.
    PipeHeld(remote_ingest::Stream),
    /// Reading one of git's output pipes failed, so its output was not used.
    PipeUnread(remote_ingest::Stream, std::io::ErrorKind),
    /// Git could not be started or waited on.
    Unavailable(std::io::Error),
    /// The staged path could not be measured.
    Measure(PathBuf, std::io::Error),
    /// A signal ended the step.
    Interrupted,
}

impl GitStepError {
    /// The step failure a run error is.
    fn from_run(error: RunError) -> Self {
        match error {
            RunError::Spawn(e) | RunError::Wait(e)
                if e.kind() == std::io::ErrorKind::Interrupted =>
            {
                Self::Interrupted
            }
            RunError::Spawn(e) | RunError::Wait(e) => Self::Unavailable(e),
            RunError::Measure(path, e) => Self::Measure(path, e),
            RunError::Exceeded(refusal) => Self::Refused(refusal),
            RunError::PipeDrainTimeout(stream) => Self::PipeHeld(stream),
            RunError::PipeRead(stream, kind) => Self::PipeUnread(stream, kind),
        }
    }

    /// Whether the fetch may ask the server again, more widely, after this failure.
    const fn widens(&self) -> bool {
        match self {
            Self::Exited { .. } => true,
            Self::Refused(_)
            | Self::PipeHeld(_)
            | Self::PipeUnread(..)
            | Self::Unavailable(_)
            | Self::Measure(..)
            | Self::Interrupted => false,
        }
    }

    /// The CLI error for this failure of `git <args>` fetching `name`.
    fn into_cli(self, name: &PackageName, args: &[&str]) -> CliError {
        match self {
            Self::Exited { stderr } => CliError::Resolve(crate::text::msg::resolve_git_failed(
                name,
                &crate::style::TerminalSafe::sanitize(&args.join(" ")),
                &stderr.to_terminal(),
            )),
            Self::Refused(refusal) => CliError::RemoteIngestExceeded(refusal),
            Self::PipeHeld(stream) => CliError::ChildPipeHeld(stream),
            Self::PipeUnread(stream, kind) => CliError::ChildPipeUnread(stream, kind),
            Self::Unavailable(e) => {
                CliError::Resolve(crate::text::msg::resolve_git_unavailable(name, &e))
            }
            Self::Measure(path, source) => CliError::Io {
                role: crate::PathRole::BuildOutput,
                path,
                source,
            },
            Self::Interrupted => CliError::Interrupted,
        }
    }
}

/// Run `git <args>` in `dest` as one step of `transfer`, with `dest` watched.
fn git_step(args: &[&str], dest: &Path, transfer: &Transfer) -> Result<Captured, GitStepError> {
    let output = Git::isolated(dest)
        .args(args)
        .run_detached(Some(dest), transfer)
        .map_err(GitStepError::from_run)?;
    if output.status.success() {
        Ok(output)
    } else {
        Err(GitStepError::Exited {
            stderr: output.stderr,
        })
    }
}

/// Run `git <args>` in `dest` as one step of `transfer` fetching `name`.
///
/// A spawn failure or a non-zero exit is a [`CliError::Resolve`] naming the
/// package; a crossed budget is [`CliError::RemoteIngestExceeded`].
fn run_git(
    name: &PackageName,
    args: &[&str],
    dest: &Path,
    transfer: &Transfer,
) -> Result<(), CliError> {
    git_step(args, dest, transfer)
        .map(drop)
        .map_err(|failed| failed.into_cli(name, args))
}

/// Hash the fetched source tree under `ceiling`; a crossed ceiling or refused
/// entry is a [`CliError::LocalLimitExceeded`], a walk/read failure an IO error.
fn hash_checkout(checkout: &Path, ceiling: &TreeCeiling) -> Result<Sha256Hex, CliError> {
    crate::cache::TreeDigest::of_fetched_within(checkout, ceiling)
        .map(|tree| Sha256Hex::of_digest(&tree))
        .map_err(CliError::from)
}

/// The content digest of the held checkout `dir` under `ceiling`, read through
/// its handle.
fn held_digest(dir: &HeldDir, ceiling: &TreeCeiling) -> Result<crate::cache::TreeDigest, CliError> {
    crate::cache::TreeDigest::of_fetched_held(dir.handle(), dir.path(), ceiling)
        .map_err(CliError::from)
}

/// [`verify_hash`] over the held checkout `dir`.
fn verify_held(
    name: &PackageName,
    dir: &HeldDir,
    expected: &Sha256Hex,
    ceiling: &TreeCeiling,
) -> Result<(), CliError> {
    let tree = held_digest(dir, ceiling).map_err(naming(name))?;
    check_pin(name.as_str(), &Sha256Hex::of_digest(&tree), expected)
}

/// Verify the fetched tree's content hash equals the index-pinned hash. This is
/// the verify-before-trust boundary: a mismatch is a hard error, so nothing
/// derived from an unverified fetch is ever written.
fn verify_hash(
    name: &PackageName,
    checkout: &Path,
    expected: &Sha256Hex,
    ceiling: &TreeCeiling,
) -> Result<(), CliError> {
    let actual = hash_checkout(checkout, ceiling).map_err(naming(name))?;
    check_pin(name.as_str(), &actual, expected)
}

/// Name the package `name` in a fetch or tree refusal an error carries; every
/// other error passes through unchanged.
fn naming(name: &PackageName) -> impl Fn(CliError) -> CliError + '_ {
    move |err| match err {
        CliError::RemoteIngestExceeded(refusal) => {
            CliError::RemoteIngestExceeded(refusal.with_name(name))
        }
        CliError::LocalLimitExceeded(refusal) => {
            CliError::LocalLimitExceeded(refusal.with_name(name))
        }
        other => other,
    }
}

/// Compare a fetched tree's `actual` hash with the index-pinned `expected`.
fn check_pin(name: &str, actual: &Sha256Hex, expected: &Sha256Hex) -> Result<(), CliError> {
    if actual == expected {
        Ok(())
    } else {
        Err(CliError::HashMismatch {
            package: name.to_owned(),
            expected: expected.to_string(),
            actual: actual.to_string(),
        })
    }
}

/// The registry entries a solve reads, each read once.
struct RegistryCatalog<F> {
    /// Reads one package's entry.
    read: F,
    /// The entries read so far.
    entries: BTreeMap<PackageName, index::IndexEntry>,
}

impl<F> RegistryCatalog<F>
where
    F: FnMut(&PackageName) -> Result<index::IndexEntry, CliError>,
{
    /// A catalog that reads each entry through `read`.
    const fn new(read: F) -> Self {
        Self {
            read,
            entries: BTreeMap::new(),
        }
    }

    /// The entry of `name`, read on first use.
    fn entry(&mut self, name: &PackageName) -> Result<&index::IndexEntry, CliError> {
        match self.entries.entry(name.clone()) {
            std::collections::btree_map::Entry::Occupied(held) => Ok(held.into_mut()),
            std::collections::btree_map::Entry::Vacant(slot) => {
                let entry = (self.read)(name)?;
                Ok(slot.insert(entry))
            }
        }
    }

    /// The listed `version` of an entry already read.
    fn version(&self, name: &PackageName, version: &PublishedVersion) -> Option<&EntryVersion> {
        self.entries
            .get(name)?
            .versions
            .iter()
            .find(|listed| listed.version == *version)
    }
}

impl<F> crate::solve::Catalog for RegistryCatalog<F>
where
    F: FnMut(&PackageName) -> Result<index::IndexEntry, CliError>,
{
    type Error = CliError;

    fn candidates(&mut self, package: &PackageName) -> Result<crate::solve::Candidates, CliError> {
        let versions = self
            .entry(package)?
            .versions
            .iter()
            .map(|listed| listed.version.clone())
            .collect();
        crate::solve::Candidates::new(versions)
            .map_err(|refusal| crate::solve::render::candidates_refusal(package, &refusal))
    }

    fn deps(
        &mut self,
        package: &PackageName,
        version: &PublishedVersion,
    ) -> Result<Vec<crate::solve::Dependency>, CliError> {
        self.entry(package)?;
        let listed = self
            .version(package, version)
            .ok_or_else(|| unlisted(package, version))?;
        Ok(listed
            .deps
            .iter()
            .map(|(name, req)| crate::solve::Dependency {
                name: name.clone(),
                req: req.clone(),
            })
            .collect())
    }
}

/// The refusal of a chosen `version` its entry does not list.
fn unlisted(name: &PackageName, version: &PublishedVersion) -> CliError {
    CliError::Resolve(crate::text::msg::solve_unlisted_version(name, version))
}

/// One member of a solved closure: its pin and its registry capability set.
#[derive(Debug)]
struct Member {
    /// The pin `ipe.lock` records.
    locked: LockedDep,
    /// The capabilities its registry entry records.
    capabilities: BTreeSet<Capability>,
}

/// Solve the index dependencies of `declared` (the planned manifest's) over
/// `catalog`, preferring the versions `lock` pins; fetch and hash-verify every
/// chosen version into the package cache; and admit the closure as a build
/// reads it. Writes nothing but package-cache entries.
///
/// A member `lock` already pins identically, whose cached tree still hashes
/// to the pin, is not fetched again.
///
/// # Errors
/// The solve's refusals ([`crate::solve::render::refusal`]), every fetch
/// refusal, and every refusal of [`crate::dep_library::admit_planned`].
fn lock_closure<F>(
    project_root: &Path,
    project: &HeldDir,
    declared: &crate::project::DeclaredDeps,
    lock: &Lockfile,
    catalog: &mut RegistryCatalog<F>,
    budget: &FetchBudget,
) -> Result<Vec<Member>, CliError>
where
    F: FnMut(&PackageName) -> Result<index::IndexEntry, CliError>,
{
    let requirements: Vec<crate::solve::Dependency> = crate::dep_library::index_edges(declared)
        .into_iter()
        .map(|(name, req)| crate::solve::Dependency {
            name: name.clone(),
            req: req.clone(),
        })
        .collect();
    if requirements.is_empty() {
        return Ok(Vec::new());
    }
    let preferred = lock
        .packages()
        .iter()
        .filter(|dep| matches!(dep.origin, LockedOrigin::Index { .. }))
        .map(|dep| (dep.name.clone(), dep.version.clone()))
        .collect();
    let solved = crate::solve::solve(
        catalog,
        &crate::solve::Root {
            requirements,
            locked: preferred,
        },
        crate::solve::PACKAGE_SOLVE,
    )
    .map_err(crate::solve::render::refusal)?;
    let cache = crate::materialize::open_packages(project)?;
    let mut members = Vec::with_capacity(solved.solution.chosen.len());
    let mut planned = BTreeMap::new();
    for (name, version) in solved.solution.chosen {
        let listed = catalog
            .version(&name, &version)
            .ok_or_else(|| unlisted(&name, &version))?
            .clone();
        let locked = LockedDep {
            name: name.clone(),
            version: listed.version.clone(),
            origin: LockedOrigin::Index {
                source: listed.source.clone(),
                rev: listed.rev.clone(),
            },
            sha256: listed.sha256.clone(),
        };
        let entry = cache_entry_name(&name, CacheSlot::Index(&listed.version));
        // A link or another kind at the entry is no cached tree: the fetch
        // removes it and stages a fresh one.
        let cached = lock.get(name.as_str()) == Some(&locked)
            && matches!(
                cache.child(OsStr::new(&entry)),
                Ok(Some(dir)) if verify_held(&name, &dir, &listed.sha256, budget.tree()).is_ok()
            );
        if !cached {
            fetch_verified(project_root, &name, &listed, &cache, &entry, budget)
                .map_err(FetchRefused::into_error)?
                .keep();
        }
        planned.insert(
            name.clone(),
            crate::dep_library::PlannedMember {
                locked: crate::dep_library::LockedIndex {
                    name: name.clone(),
                    version: listed.version.clone(),
                    source: listed.source.clone(),
                    rev: listed.rev.clone(),
                    sha256: listed.sha256.clone(),
                },
                deps: listed.deps.clone(),
            },
        );
        members.push(Member {
            locked,
            capabilities: listed.capabilities.clone(),
        });
    }
    crate::dep_library::admit_planned(project, declared, &planned)?;
    Ok(members)
}

/// `lock` with its index pins replaced by exactly the `closure`'s; git and
/// path pins are kept.
fn relocked(lock: &Lockfile, closure: &[Member]) -> Lockfile {
    let mut next = lock.clone();
    for dep in lock.packages() {
        if matches!(dep.origin, LockedOrigin::Index { .. }) {
            next.remove(dep.name.as_str());
        }
    }
    for member in closure {
        next.upsert(member.locked.clone());
    }
    next
}

/// Print the resolved version and its capability set for consent.
fn report_added(name: &str, version: &str, capabilities: &std::collections::BTreeSet<Capability>) {
    crate::screen::Screen::new(crate::screen::Stream::Stdout)
        .line(
            crate::screen::Tone::Text,
            &added_report(name, version, capabilities),
        )
        .emit();
}

/// The `ipe add` consent report: the resolved version, the capability set, and —
/// loud — a warning when the package uses `native-ffi` (it crosses into opaque
/// native code, the one capability inference cannot see past). A pure function of
/// its inputs so the exact wording is testable.
///
/// Returns unindented body text; the caller applies the 2-space gutter.
fn added_report(
    name: &str,
    version: &str,
    capabilities: &std::collections::BTreeSet<Capability>,
) -> String {
    use std::fmt::Write as _;
    let mut out = format!("Added `{name}` {version}.\n");
    if capabilities.is_empty() {
        out.push_str("capabilities: none\n");
    } else {
        let names: Vec<&str> = capabilities.iter().map(|c| c.as_str()).collect();
        let _ = writeln!(out, "capabilities: {}", names.join(", "));
    }
    if capabilities.contains(&Capability::NativeFfi) {
        let _ = writeln!(
            out,
            "WARNING: `{name}` uses native FFI (`native-ffi`) — it runs native code whose \
             true capabilities cannot be inferred from Ipê. Review its source before trusting it."
        );
    }
    out
}

/// Whether a ref-name component ends in `.lock`, in any case: git reserves it
/// for its lock files, and a case-folding filesystem makes `.LOCK` the same file.
fn has_lock_suffix(component: &str) -> bool {
    component
        .get(component.len().saturating_sub(".lock".len())..)
        .is_some_and(|tail| tail.eq_ignore_ascii_case(".lock"))
}

#[cfg(test)]
mod tests {
    use super::{
        CacheSlot, GitStepError, INDEX_DIR_ENV, RegistryCatalog, Wanted, added_report,
        cache_base_from, cache_dir, dep_cache_dir, fetch_advertised,
        fetch_and_verify_index_version_within, fetch_git_into, hash_checkout, hash_source_tree,
        held_project, index_root_from, parse_advertisement, resolve_and_add_within,
        resolve_and_remove, resolve_and_remove_within, stage_origin, verify_hash,
        verify_locked_hashes, verify_lockfile_hashes,
    };
    use crate::CliError;
    use crate::dep_library::DepRefusalKind;
    use crate::index::{
        self, CommitId, EntryVersion, EscapeSource, PinnedRev, Sha256Hex, SourceUrl,
    };
    use crate::lockfile::{LockedDep, LockedOrigin, Lockfile};
    use crate::materialize::FetchRefusal;
    use crate::output_dir::held::HeldDir;
    use crate::package_name::PackageName;
    use crate::published_version::PublishedVersion;
    use crate::remote_ingest::{
        self, ByteBudget, ChildStderr, FetchBudget, FixtureTrust, IngestLimit, IngestRefusal,
        IngestSource, LocalRefusal, LocalSource, PACKAGE_FILE_MAX_BYTES, PACKAGE_SOURCE,
        PACKAGE_TREE_MAX_BYTES, PACKAGE_TREE_MAX_DEPTH, PACKAGE_TREE_MAX_ENTRIES, REFS_MAX_BYTES,
        REFS_MAX_COUNT, RefsCeiling, RunError, Stream, ToolConfigDir, Transfer, TreeCeiling,
    };
    use crate::solve::Catalog as _;
    use git_https_fixture::GitHttpsFixture;
    use ipe_ir::Capability;
    use std::collections::{BTreeMap, BTreeSet};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    /// A fixture package name.
    #[allow(clippy::expect_used)] // fixture names are literal registry names
    fn pn(raw: &str) -> PackageName {
        PackageName::parse(raw).expect("fixture package name parses")
    }

    /// A package's cache directory sits in the project's `.ipe/packages`, spelled once here.
    #[test]
    fn package_cache_dir_under_namespace() {
        let root = Path::new("root");
        let version = PublishedVersion::new(1, 2, 0);
        assert_eq!(
            cache_dir(root, &pn("lib"), CacheSlot::Index(&version)),
            root.join(".ipe").join("packages").join("lib-1.2.0")
        );
    }

    fn temp_dir(_tag: &str) -> PathBuf {
        let sd = crate::scratch::ScratchDir::new("ipe-resolve-test").expect("scratch dir");
        sd.into_path() // caller's explicit remove_dir_all handles cleanup
    }

    fn scaffold_project(root: &Path) {
        std::fs::create_dir_all(root.join("src")).expect("src dir");
        std::fs::write(root.join("src").join("Main.ipe"), "module Main\n").expect("main");
        std::fs::write(
            root.join("package.ipe"),
            "module Package exposing (package)\n\nimport Ipe.Package exposing (..)\n\n\n\
             package : Package\npackage =\n    { name = \"app\" }\n",
        )
        .expect("manifest");
    }

    /// Create a git repo with one file at HEAD, returning its path.
    fn git_source(tag: &str, content: &str) -> PathBuf {
        let repo = temp_dir(&format!("src-{tag}"));
        let git = |args: &[&str]| {
            let ok = remote_ingest::fixture_git(&repo)
                .args(args)
                .output()
                .expect("git runs")
                .status
                .success();
            assert!(ok, "git {args:?} must succeed");
        };
        git(&["init", "--quiet"]);
        std::fs::write(repo.join("lib.ipe"), content).expect("write file");
        git(&["add", "."]);
        git(&["commit", "--quiet", "-m", "seed"]);
        repo
    }

    /// `repo` served over a loopback HTTPS fixture this process's isolated git
    /// trusts, with its source URL; the server lives as long as the fixture.
    fn served(repo: &Path) -> (GitHttpsFixture, SourceUrl) {
        let (fixture, mut sources) = served_many(&[repo]);
        let source = sources.pop().expect("one served repository");
        (fixture, source)
    }

    /// Every one of `repos` served over one loopback HTTPS fixture, with their
    /// source URLs in order.
    fn served_many(repos: &[&Path]) -> (GitHttpsFixture, Vec<SourceUrl>) {
        let (fixture, urls) = GitHttpsFixture::start(repos).expect("fixture server starts");
        remote_ingest::trust_fixture(FixtureTrust::new(fixture.client_env()))
            .expect("one trust per process");
        let sources = urls
            .iter()
            .map(|url| SourceUrl::parse(&pn("p"), url.as_str()).expect("fixture URL is a source"))
            .collect();
        (fixture, sources)
    }

    /// The HEAD commit of the fixture repo `repo`.
    fn head_rev(repo: &Path) -> String {
        let out = remote_ingest::fixture_git(repo)
            .args(["rev-parse", "HEAD"])
            .output()
            .expect("git rev-parse HEAD");
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// Version `1.0.0` of `name`, published from `source` at its HEAD and
    /// pinned to `sha256`, read back through the index parser, with the
    /// server its source URL names.
    fn index_version(name: &str, source: &Path, sha256: &str) -> (EntryVersion, GitHttpsFixture) {
        let (fixture, url) = served(source);
        let version = entry_version(name, url.as_str(), &head_rev(source), sha256, "[]");
        (version, fixture)
    }

    /// Version `1.0.0` of `name` at `source` and `rev`, pinned to `sha256` and
    /// recording the `deps` array `deps`, read back through the index parser.
    fn entry_version(
        name: &str,
        source: &str,
        rev: &str,
        sha256: &str,
        deps: &str,
    ) -> EntryVersion {
        let index_root = temp_dir("index");
        let packages = index_root.join("packages");
        std::fs::create_dir_all(&packages).expect("packages dir");
        let entry = format!(
            "name = \"{name}\"\npublisher = \"tester\"\n\n[[version]]\nversion = \"1.0.0\"\n\
             source = \"{source}\"\nrev = \"{rev}\"\nsha256 = \"{sha256}\"\ncapabilities = []\n\
             deps = {deps}\n",
        );
        std::fs::write(packages.join(format!("{name}.toml")), entry).expect("write entry");
        let entry = index::read_entry(&index_root, name).expect("fixture entry parses");
        let req = "^1".parse().expect("valid req");
        let version = index::resolve_version(&entry, &req)
            .expect("fixture version resolves")
            .clone();
        let _ = std::fs::remove_dir_all(&index_root);
        version
    }

    /// A registry catalog over `entries`, each a package and its listed versions.
    fn catalog_of(
        entries: Vec<(&str, Vec<EntryVersion>)>,
    ) -> RegistryCatalog<impl FnMut(&PackageName) -> Result<index::IndexEntry, CliError>> {
        let entries: BTreeMap<PackageName, index::IndexEntry> = entries
            .into_iter()
            .map(|(name, versions)| {
                let entry = index::IndexEntry {
                    name: pn(name),
                    publisher: crate::publisher::SelfDeclaredPublisher::parse("tester")
                        .expect("fixture publisher"),
                    versions,
                };
                (pn(name), entry)
            })
            .collect();
        RegistryCatalog::new(move |name: &PackageName| {
            entries
                .get(name)
                .cloned()
                .ok_or_else(|| CliError::Resolve(crate::text::msg::solve_internal()))
        })
    }

    /// A fixture git repo holding the library `name` at version `1.0.0`: a
    /// `package.ipe` exposing `module` (with `extra` record fields appended)
    /// and `src/{module}.ipe`.
    fn library_source(tag: &str, name: &str, module: &str, extra: &str) -> PathBuf {
        let repo = temp_dir(&format!("lib-{tag}"));
        let git = |args: &[&str]| {
            let ok = remote_ingest::fixture_git(&repo)
                .args(args)
                .output()
                .expect("git runs")
                .status
                .success();
            assert!(ok, "git {args:?} must succeed");
        };
        git(&["init", "--quiet"]);
        std::fs::write(
            repo.join("package.ipe"),
            format!(
                "module Package exposing (package)\n\npackage =\n    {{ name = \"{name}\", \
                 version = \"1.0.0\", exposedModules = [ \"{module}\" ]{extra} }}\n"
            ),
        )
        .expect("write manifest");
        std::fs::create_dir_all(repo.join("src")).expect("src dir");
        std::fs::write(
            repo.join("src").join(format!("{module}.ipe")),
            format!("module {module}\n"),
        )
        .expect("write module");
        git(&["add", "."]);
        git(&["commit", "--quiet", "-m", "seed"]);
        repo
    }

    /// Version `1.0.0` of the library at `repo`, served at `url`, pinned to its
    /// HEAD tree and recording `deps`.
    fn library_version(name: &str, repo: &Path, url: &SourceUrl, deps: &str) -> EntryVersion {
        let sha = hash_source_tree(repo).expect("hash library");
        entry_version(name, url.as_str(), &head_rev(repo), sha.as_str(), deps)
    }

    /// The lock and the manifest are exactly as they were before a refusal.
    fn assert_records_untouched(proj: &Path, manifest_before: &[u8]) {
        assert!(!proj.join("ipe.lock").exists(), "a refusal writes no lock");
        assert_eq!(
            std::fs::read(proj.join("package.ipe")).expect("manifest"),
            manifest_before,
            "a refusal leaves the manifest untouched"
        );
    }

    /// A fixture git repo with `count` small files at HEAD.
    fn git_source_of(tag: &str, count: usize) -> PathBuf {
        let repo = git_source(tag, "module Lib\n");
        for index in 1..count {
            std::fs::write(repo.join(format!("f{index}.ipe")), "x").expect("write file");
        }
        let git = |args: &[&str]| {
            remote_ingest::fixture_git(&repo)
                .args(args)
                .output()
                .expect("git runs")
                .status
                .success()
        };
        assert!(git(&["add", "."]));
        assert!(git(&["commit", "--quiet", "-m", "more"]));
        repo
    }

    /// A budget whose transfer and ref ceilings are production and whose tree
    /// ceiling is `tree`.
    fn with_tree(tree: TreeCeiling) -> FetchBudget {
        FetchBudget::for_test(*PACKAGE_SOURCE.transfer(), *PACKAGE_SOURCE.refs(), tree)
            .expect("paired budget")
    }

    /// Nothing is recorded or cached in `proj`: no lock, the manifest as it
    /// was, and an empty package cache.
    fn assert_nothing_recorded(proj: &Path, manifest_before: &[u8]) {
        assert!(
            !proj.join("ipe.lock").exists(),
            "a refused fetch writes no lock"
        );
        assert_eq!(
            std::fs::read(proj.join("package.ipe")).expect("manifest"),
            manifest_before,
            "a refused fetch leaves the manifest untouched"
        );
        let packages = proj.join(".ipe").join("packages");
        let leftover = std::fs::read_dir(&packages).map_or(0, Iterator::count);
        assert_eq!(leftover, 0, "a refused fetch leaves nothing in the cache");
    }

    #[test]
    fn verify_hash_rejects_a_mismatch() {
        // The verify-before-trust boundary: a wrong expected hash is a hard
        // HashMismatch, never accepted.
        let dir = temp_dir("verify");
        std::fs::write(dir.join("a.txt"), "hello").expect("write");
        let real = Sha256Hex::of_tree(&dir).expect("hash");
        verify_hash(&pn("p"), &dir, &real, PACKAGE_SOURCE.tree()).expect("matching hash passes");
        let wrong = Sha256Hex::parse(&pn("p"), &"0".repeat(64)).expect("valid digest");
        let err = verify_hash(&pn("p"), &dir, &wrong, PACKAGE_SOURCE.tree()).unwrap_err();
        assert!(matches!(err, crate::CliError::HashMismatch { .. }));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A locked git origin whose cached tree was hashed into the lock, the
    /// lock written; returns the lock.
    fn lock_git_origin(proj: &Path, name: &PackageName) -> Lockfile {
        let rev = PinnedRev::parse_sha(SHA).expect("fixture SHA parses");
        let cache = cache_dir(proj, name, CacheSlot::Escape(&rev));
        std::fs::create_dir_all(&cache).expect("cache dir");
        std::fs::write(cache.join("lib.ipe"), "module Lib\n").expect("cached source");
        let mut lock = Lockfile::read(proj).expect("an absent lock reads empty");
        lock.upsert(LockedDep {
            name: name.clone(),
            version: PublishedVersion::new(0, 0, 0),
            origin: LockedOrigin::Git {
                source: EscapeSource::Network(
                    SourceUrl::parse(name, "https://example.invalid/lib").expect("valid url"),
                ),
                rev,
            },
            sha256: Sha256Hex::of_tree(&cache).expect("hash"),
        });
        let project = held_project(proj).expect("hold the project");
        let (_, judged) = Lockfile::read_judged(&project).expect("read the lock judged");
        lock.write_over(&project, judged).expect("lock written");
        lock
    }

    /// A tampered cached tree of a locked git origin is a hard `HashMismatch`.
    #[test]
    fn verify_lockfile_hashes_covers_git_origins() {
        let proj = temp_dir("verify-git-origin");
        scaffold_project(&proj);
        let name = pn("escapedep");
        lock_git_origin(&proj, &name);
        verify_lockfile_hashes(&proj).expect("an untouched cache verifies");
        let rev = PinnedRev::parse_sha(SHA).expect("fixture SHA parses");
        let cache = cache_dir(&proj, &name, CacheSlot::Escape(&rev));
        std::fs::write(cache.join("TAMPERED"), "evil").expect("tamper");
        let result = verify_lockfile_hashes(&proj);
        let _ = std::fs::remove_dir_all(&proj);
        assert!(
            matches!(result, Err(crate::CliError::HashMismatch { .. })),
            "a tampered git origin must be refused: {result:?}"
        );
    }

    /// The pins handed in are the ones judged: a tampered cache is refused
    /// even after the working tree's `ipe.lock` is emptied.
    #[test]
    fn verify_locked_hashes_judges_the_given_pins_not_the_live_lockfile() {
        let proj = temp_dir("verify-given-pins");
        scaffold_project(&proj);
        let name = pn("pinneddep");
        let lock = lock_git_origin(&proj, &name);
        let rev = PinnedRev::parse_sha(SHA).expect("fixture SHA parses");
        let cache = cache_dir(&proj, &name, CacheSlot::Escape(&rev));
        std::fs::write(cache.join("TAMPERED"), "evil").expect("tamper");
        std::fs::write(proj.join("ipe.lock"), "").expect("empty the live lockfile");
        let result = verify_locked_hashes(&proj, &lock);
        let _ = std::fs::remove_dir_all(&proj);
        assert!(
            matches!(result, Err(crate::CliError::HashMismatch { .. })),
            "the given pins must be judged, not the live lockfile: {result:?}"
        );
    }

    #[test]
    fn cache_key_is_shared_between_fetch_and_verify() {
        // The SSOT accessor: dep_cache_dir returns the same path for an escape
        // dep regardless of whether called from the fetch path or verify path.
        let proj = temp_dir("cache-key-ssot");

        // An escape dep: version 0.0.0 + 40-hex rev.
        let sha = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
        let pinned_sha =
            PinnedRev::from_full_sha(&pn("myescape"), sha, crate::index::RevSite::IndexEntry)
                .expect("valid sha");
        let digest = Sha256Hex::parse(&pn("p"), &"0".repeat(64)).expect("valid digest");
        let escape_dep = LockedDep {
            name: PackageName::parse("myescape").expect("valid name"),
            version: PublishedVersion::new(0, 0, 0),
            origin: LockedOrigin::Git {
                source: EscapeSource::Network(
                    SourceUrl::parse(&pn("myescape"), "https://example.invalid/myescape")
                        .expect("valid url"),
                ),
                rev: pinned_sha.clone(),
            },
            sha256: digest.clone(),
        };

        // An index dep: real version + any rev.
        let index_dep = LockedDep {
            name: PackageName::parse("mypkg").expect("valid name"),
            version: PublishedVersion::parse("1.2.0").expect("valid"),
            origin: LockedOrigin::Index {
                source: SourceUrl::parse(&pn("mypkg"), "https://example.invalid/mypkg")
                    .expect("valid url"),
                rev: PinnedRev::from_full_sha(&pn("mypkg"), sha, crate::index::RevSite::IndexEntry)
                    .expect("valid sha"),
            },
            sha256: digest,
        };

        // Escape: dep_cache_dir must equal the escape slot (keyed by SHA).
        let myescape = PackageName::parse("myescape").expect("valid name");
        let via_escape = cache_dir(&proj, &myescape, CacheSlot::Escape(&pinned_sha));
        let via_dep = dep_cache_dir(&proj, &escape_dep);
        assert_eq!(
            Some(via_escape.clone()),
            via_dep,
            "fetch and verify must key escape by the same path"
        );

        // Index dep: dep_cache_dir must key by version, not rev.
        let mypkg = PackageName::parse("mypkg").expect("valid name");
        let version = PublishedVersion::parse("1.2.0").expect("valid");
        let via_version = cache_dir(&proj, &mypkg, CacheSlot::Index(&version));
        let via_index = dep_cache_dir(&proj, &index_dep);
        assert_eq!(
            Some(via_version.clone()),
            via_index,
            "index dep must be keyed by version"
        );
        assert_ne!(
            via_escape, via_version,
            "escape and index deps must not share a cache dir"
        );

        let _ = std::fs::remove_dir_all(&proj);
    }

    #[test]
    fn the_add_report_shows_the_capability_set() {
        let caps: BTreeSet<Capability> = [Capability::Network, Capability::Clock]
            .into_iter()
            .collect();
        let report = added_report("http-extras", "1.2.0", &caps);
        assert!(report.contains("Added `http-extras` 1.2.0."));
        assert!(report.contains("capabilities: network, clock"));
        assert!(
            !report.contains("WARNING"),
            "no native-ffi means no warning"
        );
    }

    #[test]
    fn the_add_report_is_loud_on_native_ffi() {
        let caps: BTreeSet<Capability> = std::iter::once(Capability::NativeFfi).collect();
        let report = added_report("risky", "0.1.0", &caps);
        assert!(report.contains("native-ffi"));
        assert!(
            report.contains("WARNING"),
            "native-ffi must be surfaced loudly"
        );
    }

    #[test]
    fn the_add_report_names_no_capabilities() {
        let report = added_report("pure", "1.0.0", &BTreeSet::new());
        assert!(report.contains("capabilities: none"));
    }

    #[test]
    fn remove_of_an_absent_dep_is_clean() {
        let proj = temp_dir("remove-absent");
        scaffold_project(&proj);
        resolve_and_remove(&proj, "nope", &proj.join("no-index"))
            .expect("removing an absent dep is not an error");
        let manifest = std::fs::read_to_string(proj.join("package.ipe")).expect("manifest");
        assert!(!manifest.contains("nope"));
        let _ = std::fs::remove_dir_all(&proj);
    }

    // --- git hardening: env vars and `--` option terminator ---

    #[test]
    fn git_clone_uses_double_dash_before_url() {
        // Exercises the `git clone -- <url> <dest>` path: `--` terminates git's
        // option list so the URL is always a positional. The checkout uses the
        // validated rev without `--` (checkout's `--` means "path, not ref").
        // Both url and rev must be typed newtypes — raw strings cannot reach
        // `fetch_git_into` directly, enforcing parse-don't-validate at the sink.
        let src = git_source("dash-url-clone", "module Lib\n");
        let dest = temp_dir("dash-url-dest");
        let (_server, url) = served(&src);
        let (cache, entry) = slot(&dest);
        let (checkout, _dir) = fetch_git_into(
            &pn("p"),
            &url,
            &commit(&head_rev(&src)),
            &cache,
            &entry,
            &PACKAGE_SOURCE,
        )
        .expect("clone succeeds for a served repo");
        assert_eq!(head_rev(&dest), head_rev(&src));
        assert!(checkout.keep().is_dir(), "destination was populated");
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&dest);
    }

    // --- the want-by-SHA fallback: the ref advertisement ---

    /// Run `git <args>` in the fixture repo `repo` with `stdin`, asserting it
    /// succeeds; returns its stdout.
    fn run_fixture(repo: &Path, args: &[&str], stdin: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut child = remote_ingest::fixture_git(repo)
            .args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("git spawns");
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(stdin)
            .expect("feed git stdin");
        let out = child.wait_with_output().expect("git runs");
        assert!(out.status.success(), "git {args:?} must succeed");
        out.stdout
    }

    /// Commit `file` to the fixture repo `repo`, returning the new HEAD.
    fn commit_file(repo: &Path, file: &str) -> String {
        std::fs::write(repo.join(file), "x").expect("write file");
        run_fixture(repo, &["add", "."], b"");
        run_fixture(repo, &["commit", "--quiet", "-m", file], b"");
        head_rev(repo)
    }

    /// A fixture repo with `tags` packed lightweight tags at HEAD beside its
    /// one branch, so it advertises `tags + 1` refs; returns it and HEAD.
    fn tagged_source(tag: &str, tags: u64) -> (PathBuf, String) {
        use std::fmt::Write as _;
        let repo = git_source(tag, "module Lib\n");
        let head = head_rev(&repo);
        let script = (0..tags).fold(String::new(), |mut script, n| {
            let _ = writeln!(script, "create refs/tags/t{n:05} {head}");
            script
        });
        run_fixture(&repo, &["update-ref", "--stdin"], script.as_bytes());
        run_fixture(&repo, &["pack-refs", "--all"], b"");
        (repo, head)
    }

    /// The byte length of `repo`'s tag and branch advertisement.
    fn advertisement_len(repo: &Path) -> u64 {
        let out = run_fixture(
            repo,
            &["ls-remote", ".", "refs/tags/*", "refs/heads/*"],
            b"",
        );
        u64::try_from(out.len()).expect("advertisement length fits u64")
    }

    /// `dest` staged with served `src` as its origin, the fresh transfer it is
    /// under, and the server, which must outlive the fetch.
    fn staged(src: &Path, dest: &Path) -> (Transfer, GitHttpsFixture) {
        let (fixture, url) = served(src);
        let transfer = Transfer::begin(*PACKAGE_SOURCE.transfer());
        let (cache, entry) = slot(dest);
        let (checkout, _dir) =
            stage_origin(&pn("p"), &url, &cache, &entry, &transfer).expect("origin stages");
        let _ = checkout.keep();
        (transfer, fixture)
    }

    /// The held parent of `dest` and `dest`'s entry name, as a fetch takes them.
    #[allow(clippy::expect_used)] // a fixture destination is a named UTF-8 entry
    fn slot(dest: &Path) -> (HeldDir, String) {
        let parent = dest.parent().expect("a destination has a parent");
        let entry = dest
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .expect("a utf-8 entry name")
            .to_owned();
        let parent = HeldDir::open_following(parent, crate::PathRole::Cache)
            .expect("open the parent")
            .expect("the parent exists");
        (parent, entry)
    }

    /// A directory holding one file, which a fetch must leave untouched.
    #[cfg(unix)]
    fn victim() -> PathBuf {
        let victim = temp_dir("victim");
        std::fs::write(victim.join("sentinel"), "keep").expect("sentinel");
        victim
    }

    /// `victim` still holds its one file, unchanged.
    #[cfg(unix)]
    fn assert_untouched(victim: &Path) {
        let names: Vec<OsString> = std::fs::read_dir(victim)
            .expect("read the victim")
            .map(|entry| entry.expect("entry").file_name())
            .collect();
        assert_eq!(names, [OsString::from("sentinel")]);
        assert_eq!(
            std::fs::read_to_string(victim.join("sentinel")).expect("sentinel"),
            "keep"
        );
    }

    /// A published tree committing a tool-configuration directory is refused at
    /// fetch, even when its pin matches the bytes it publishes.
    #[test]
    fn a_fetch_of_a_tree_committing_a_tool_config_dir_is_refused() {
        let src = git_source("tool-dir", "module Lib\n");
        std::fs::create_dir(src.join(".cargo")).expect("tool dir");
        std::fs::write(src.join(".cargo").join("config.toml"), "[build]\n").expect("config");
        for args in [&["add", "."][..], &["commit", "--quiet", "-m", "tool"][..]] {
            let ok = remote_ingest::fixture_git(&src)
                .args(args)
                .output()
                .expect("git runs")
                .status
                .success();
            assert!(ok, "git {args:?} must succeed");
        }
        let sha = hash_source_tree(&src).expect("hash source");
        let (version, _server) = index_version("tooled", &src, sha.as_str());
        let proj = temp_dir("tool-dir");
        scaffold_project(&proj);

        let result =
            fetch_and_verify_index_version_within(&proj, &pn("tooled"), &version, &PACKAGE_SOURCE);
        assert!(
            matches!(&result, Err(CliError::LocalLimitExceeded(refusal))
                if refusal.limit == IngestLimit::ToolConfigDir(ToolConfigDir::Cargo)),
            "{result:?}"
        );
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&src);
    }

    /// A project whose `.ipe/packages` is a link is refused before anything is
    /// fetched, and nothing under the link's target is written or removed.
    #[cfg(unix)]
    #[test]
    fn a_linked_packages_dir_under_the_project_is_refused_unwritten() {
        let src = git_source("linked-cache", "module Lib\n");
        let sha = hash_source_tree(&src).expect("hash source");
        let (version, _server) = index_version("linked", &src, sha.as_str());
        let proj = temp_dir("linked-cache");
        scaffold_project(&proj);
        let victim = victim();
        std::fs::create_dir(proj.join(".ipe")).expect("cache namespace");
        std::os::unix::fs::symlink(&victim, proj.join(".ipe").join("packages")).expect("link");

        let result =
            fetch_and_verify_index_version_within(&proj, &pn("linked"), &version, &PACKAGE_SOURCE);
        assert!(
            matches!(&result, Err(CliError::DependencyFetchRefused(refusal))
                if matches!(**refusal, FetchRefusal::PackageCacheNotADirectory { .. })),
            "{result:?}"
        );
        assert_untouched(&victim);
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&victim);
    }

    /// A stale cache entry that is a link is removed as itself and replaced by
    /// a fresh checkout: nothing under its target is written or removed.
    #[cfg(unix)]
    #[test]
    fn a_stale_cache_entry_that_is_a_link_is_removed_not_followed() {
        let src = git_source("linked-entry", "module Lib\n");
        let sha = hash_source_tree(&src).expect("hash source");
        let (version, _server) = index_version("linked", &src, sha.as_str());
        let proj = temp_dir("linked-entry");
        scaffold_project(&proj);
        let victim = victim();
        let entry = cache_dir(&proj, &pn("linked"), CacheSlot::Index(&version.version));
        std::fs::create_dir_all(entry.parent().expect("packages")).expect("packages");
        std::os::unix::fs::symlink(&victim, &entry).expect("link");

        let fetched =
            fetch_and_verify_index_version_within(&proj, &pn("linked"), &version, &PACKAGE_SOURCE)
                .expect("the fetch replaces the link");
        assert_eq!(fetched, entry);
        assert!(
            std::fs::symlink_metadata(&entry)
                .expect("entry")
                .file_type()
                .is_dir(),
            "the entry is a real directory"
        );
        assert_untouched(&victim);
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&src);
        let _ = std::fs::remove_dir_all(&victim);
    }

    /// No object pack reached `dest`.
    fn assert_no_pack(dest: &Path) {
        let packs = std::fs::read_dir(dest.join(".git").join("objects").join("pack"))
            .map_or(0, Iterator::count);
        assert_eq!(packs, 0, "no object may be fetched before the refusal");
    }

    /// Whether `dest` holds a shallow (depth-limited) history.
    fn is_shallow(dest: &Path) -> bool {
        dest.join(".git").join("shallow").is_file()
    }

    /// The refusal a package fetch reports for `limit`.
    const fn fetch_refused(limit: IngestLimit) -> IngestRefusal {
        IngestRefusal {
            source: IngestSource::PackageFetch,
            limit,
            name: None,
        }
    }

    /// The byte ceiling `bytes`, which a fixture keeps inside the remote range.
    #[allow(clippy::expect_used)] // fixture ceilings are measured in-range sizes
    fn byte_budget(bytes: u64) -> ByteBudget {
        ByteBudget::for_test(bytes).expect("in-range byte budget")
    }

    /// A fetch of the fixture commit `sha`.
    #[allow(clippy::expect_used)] // fixture SHAs come from `git rev-parse`
    fn commit(sha: &str) -> Wanted {
        Wanted::of_commit(&PinnedRev::parse_sha(sha).expect("fixture SHA parses"))
    }

    /// An advertisement of exactly `REFS_MAX_COUNT` lines is read, and the rev
    /// at a tip is fetched from it.
    #[test]
    fn an_advertisement_at_the_ref_count_ceiling_fetches_the_tip() {
        let (src, head) = tagged_source("refs-at", REFS_MAX_COUNT - 1);
        let dest = temp_dir("refs-at-dest");
        let (transfer, _server) = staged(&src, &dest);
        fetch_advertised(
            &pn("p"),
            &commit(&head),
            &dest,
            &transfer,
            PACKAGE_SOURCE.refs(),
        )
        .expect("a tip within the ref ceilings fetches");
        assert_eq!(head_rev(&dest), head);
        assert!(
            dest.join("lib.ipe").is_file(),
            "the tip's tree is checked out"
        );
        let _ = std::fs::remove_dir_all(&dest);
        let _ = std::fs::remove_dir_all(&src);
    }

    /// One advertised line past `REFS_MAX_COUNT` refuses the fetch before any
    /// object is fetched.
    #[test]
    fn an_advertisement_past_the_ref_count_ceiling_is_refused_before_any_fetch() {
        let (src, head) = tagged_source("refs-past", REFS_MAX_COUNT);
        let dest = temp_dir("refs-past-dest");
        let (transfer, _server) = staged(&src, &dest);
        let result = fetch_advertised(
            &pn("p"),
            &commit(&head),
            &dest,
            &transfer,
            PACKAGE_SOURCE.refs(),
        );
        assert!(
            matches!(
                result,
                Err(CliError::RemoteIngestExceeded(ref refusal))
                    if *refusal == fetch_refused(IngestLimit::Entries(REFS_MAX_COUNT))
            ),
            "got {result:?}"
        );
        assert_no_pack(&dest);
        let _ = std::fs::remove_dir_all(&dest);
        let _ = std::fs::remove_dir_all(&src);
    }

    /// An advertisement exactly at its byte ceiling is read; one byte past it
    /// is refused as a byte overrun before any object is fetched.
    #[test]
    fn an_advertisement_at_the_ref_byte_ceiling_is_read_and_one_byte_past_is_refused() {
        let (src, head) = tagged_source("refs-bytes", 8);
        let len = advertisement_len(&src);

        let past_dest = temp_dir("refs-bytes-past");
        let (transfer, _server) = staged(&src, &past_dest);
        let past = RefsCeiling::for_test(byte_budget(len - 1), REFS_MAX_COUNT);
        let result = fetch_advertised(&pn("p"), &commit(&head), &past_dest, &transfer, &past);
        assert!(
            matches!(
                result,
                Err(CliError::RemoteIngestExceeded(ref refusal))
                    if *refusal == fetch_refused(IngestLimit::Bytes(len - 1))
            ),
            "got {result:?}"
        );
        assert_no_pack(&past_dest);

        let at_dest = temp_dir("refs-bytes-at");
        let (transfer, _server) = staged(&src, &at_dest);
        let at = RefsCeiling::for_test(byte_budget(len), REFS_MAX_COUNT);
        fetch_advertised(&pn("p"), &commit(&head), &at_dest, &transfer, &at)
            .expect("an advertisement at its byte ceiling is read");
        assert_eq!(head_rev(&at_dest), head);
        for dir in [past_dest, at_dest, src] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A tag whose name starts with `-` is a legal ref; its `refs/` prefix keeps
    /// it a positional, so the commit at its tip is fetched through it alone.
    #[test]
    fn a_dash_leading_tag_name_is_fetched_as_a_positional() {
        let src = git_source("refs-dash", "module Lib\n");
        let base = head_rev(&src);
        let tip = commit_file(&src, "tip.ipe");
        run_fixture(
            &src,
            &["update-ref", "--stdin"],
            format!("create refs/tags/-x {tip}\n").as_bytes(),
        );
        run_fixture(&src, &["reset", "--hard", "--quiet", &base], b"");
        let dest = temp_dir("refs-dash-dest");
        let (transfer, _server) = staged(&src, &dest);
        fetch_advertised(
            &pn("p"),
            &commit(&tip),
            &dest,
            &transfer,
            PACKAGE_SOURCE.refs(),
        )
        .expect("the tip of a dash-leading tag fetches");
        assert_eq!(head_rev(&dest), tip);
        assert!(is_shallow(&dest), "the tag's tip is fetched at depth 1");
        let _ = std::fs::remove_dir_all(&dest);
        let _ = std::fs::remove_dir_all(&src);
    }

    /// A tag named like the requested commit's SHA but pointing elsewhere never
    /// stands in for that commit: the commit itself is checked out, and it is
    /// the pin read back.
    #[test]
    fn a_tag_named_like_the_requested_sha_is_never_fetched_in_its_place() {
        let src = git_source("refs-sha-named", "module Lib\n");
        let wanted_sha = commit_file(&src, "wanted.ipe");
        commit_file(&src, "hostile.ipe");
        run_fixture(&src, &["tag", &wanted_sha], b"");
        let dest = temp_dir("refs-sha-named-dest");
        let (transfer, _server) = staged(&src, &dest);
        let wanted = commit(&wanted_sha);
        fetch_advertised(&pn("p"), &wanted, &dest, &transfer, PACKAGE_SOURCE.refs())
            .expect("the requested commit fetches");
        assert_eq!(head_rev(&dest), wanted_sha);
        assert!(
            !dest.join("hostile.ipe").exists(),
            "the SHA-named tag's tree must not be checked out"
        );
        let served = Wanted::checked_out(&pn("p"), &dest, &transfer).expect("read HEAD");
        wanted
            .check(&pn("p"), &served)
            .expect("the checked-out commit is the requested one");
        let _ = std::fs::remove_dir_all(&dest);
        let _ = std::fs::remove_dir_all(&src);
    }

    /// A requested commit accepts only itself as the checked-out commit.
    #[test]
    fn a_served_commit_other_than_the_requested_one_is_refused() {
        let other = "fedcba9876543210fedcba9876543210fedcba98";
        let served = PinnedRev::parse_sha(other).expect("fixture SHA parses");
        let refused = commit(SHA).check(&pn("p"), &served);
        assert!(
            matches!(&refused, Err(CliError::Resolve(msg)) if msg.to_string().contains(other)),
            "got {refused:?}"
        );
        assert!(
            commit(other).check(&pn("p"), &served).is_ok(),
            "the requested commit is accepted"
        );
    }

    /// A full-SHA fetch from a server that can serve only other commits — its
    /// every tag, one spelled like the requested SHA included, tips elsewhere —
    /// is refused end to end, and the partial checkout is removed.
    #[test]
    fn a_commit_the_server_cannot_serve_is_refused_and_leaves_no_checkout() {
        let absent = "fedcba9876543210fedcba9876543210fedcba98";
        let src = git_source("commit-absent", "module Lib\n");
        commit_file(&src, "served.ipe");
        run_fixture(&src, &["tag", "v1.0.0"], b"");
        run_fixture(&src, &["tag", absent], b"");
        let (_server, url) = served(&src);
        let dest = temp_dir("commit-absent-dest");
        let (cache, entry) = slot(&dest);
        let result = fetch_git_into(
            &pn("p"),
            &url,
            &commit(absent),
            &cache,
            &entry,
            &PACKAGE_SOURCE,
        );
        assert!(
            matches!(&result, Err(CliError::Resolve(msg)) if msg.to_string().contains(absent)),
            "{result:?}"
        );
        assert!(!dest.exists(), "a refused fetch leaves no checkout behind");
        let _ = std::fs::remove_dir_all(&src);
    }

    /// An annotated tag whose commit is the rev is fetched alone at depth 1,
    /// matched by its peeled line.
    #[test]
    fn an_annotated_tag_whose_commit_is_the_rev_fetches_that_tag() {
        let src = git_source("refs-peeled", "module Lib\n");
        let tagged = commit_file(&src, "tagged.ipe");
        run_fixture(&src, &["tag", "-a", "v1", "-m", "v1"], b"");
        commit_file(&src, "later.ipe");

        let by_sha = temp_dir("refs-peeled-sha");
        let (transfer, _server) = staged(&src, &by_sha);
        fetch_advertised(
            &pn("p"),
            &commit(&tagged),
            &by_sha,
            &transfer,
            PACKAGE_SOURCE.refs(),
        )
        .expect("a peeled tip fetches");
        assert_eq!(head_rev(&by_sha), tagged);
        assert!(is_shallow(&by_sha), "a tip is fetched at depth 1");
        assert!(!by_sha.join("later.ipe").exists());
        for dir in [by_sha, src] {
            let _ = std::fs::remove_dir_all(dir);
        }
    }

    /// A rev behind every tip is reached only through history: the full fetch
    /// runs and checks it out.
    #[test]
    fn a_rev_behind_every_tip_takes_the_full_fetch() {
        let src = git_source("refs-history", "module Lib\n");
        let old = commit_file(&src, "old.ipe");
        commit_file(&src, "new.ipe");
        let dest = temp_dir("refs-history-dest");
        let (transfer, _server) = staged(&src, &dest);
        fetch_advertised(
            &pn("p"),
            &commit(&old),
            &dest,
            &transfer,
            PACKAGE_SOURCE.refs(),
        )
        .expect("a rev in history fetches");
        assert_eq!(head_rev(&dest), old);
        assert!(
            !is_shallow(&dest),
            "a rev behind the tips needs the full history"
        );
        let _ = std::fs::remove_dir_all(&dest);
        let _ = std::fs::remove_dir_all(&src);
    }

    const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

    /// An advertisement line for `name` at the fixture SHA.
    fn line(name: &str) -> String {
        format!("{SHA}\t{name}\n")
    }

    /// The parser accepts exactly its line ceiling, with or without a final
    /// newline, and a peeled tag line; one line more is an entry overrun.
    #[test]
    fn the_advertisement_parser_holds_its_line_ceiling() {
        let two = RefsCeiling::for_test(REFS_MAX_BYTES, 2);
        let at = format!("{}{}", line("refs/tags/v1"), line("refs/tags/v1^{}"));
        let parsed =
            parse_advertisement(at.as_bytes(), &two).expect("two lines at a ceiling of two");
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parse_advertisement(at.trim_end().as_bytes(), &two).map(|refs| refs.len()),
            Ok(2)
        );
        assert_eq!(parse_advertisement(b"", &two).map(|refs| refs.len()), Ok(0));
        let past = format!("{at}{}", line("refs/heads/main"));
        assert_eq!(
            parse_advertisement(past.as_bytes(), &two).map(|refs| refs.len()),
            Err(IngestLimit::Entries(2))
        );
    }

    /// A line that is not a SHA, a tab and a ref is refused, never skipped.
    #[test]
    fn a_malformed_advertisement_line_is_refused() {
        let refs = *PACKAGE_SOURCE.refs();
        let upper = SHA.to_uppercase();
        let short = SHA.trim_end_matches('7');
        let cases: [Vec<u8>; 7] = [
            format!("{short}\trefs/tags/v1\n").into_bytes(),
            format!("{upper}\trefs/tags/v1\n").into_bytes(),
            format!("{SHA} refs/tags/v1\n").into_bytes(),
            format!("{SHA}\trefs/tags/v\0\n").into_bytes(),
            format!("{SHA}\trefs/heads/main^{{}}\n").into_bytes(),
            format!("{SHA}\trefs/tags/v1\n\n").into_bytes(),
            b"\n\n".to_vec(),
        ];
        for case in cases {
            assert_eq!(
                parse_advertisement(&case, &refs).map(|parsed| parsed.len()),
                Err(IngestLimit::MalformedRef),
                "{:?}",
                String::from_utf8_lossy(&case)
            );
        }
    }

    /// A valid SHA beside a ref name that is not UTF-8 is skipped rather than
    /// refused, still counted against the line ceiling; a SHA that is not
    /// UTF-8 is refused.
    #[test]
    fn a_non_utf8_ref_name_is_skipped_but_counted() {
        let refs = *PACKAGE_SOURCE.refs();
        let skipped = [SHA.as_bytes(), b"\trefs/tags/\xff\n"].concat();
        assert_eq!(
            parse_advertisement(&skipped, &refs).map(|parsed| parsed.len()),
            Ok(0)
        );
        let beside = [line("refs/tags/v1").as_bytes(), skipped.as_slice()].concat();
        assert_eq!(
            parse_advertisement(&beside, &refs).map(|parsed| parsed.len()),
            Ok(1)
        );
        let one = RefsCeiling::for_test(REFS_MAX_BYTES, 1);
        assert_eq!(
            parse_advertisement(&beside, &one).map(|parsed| parsed.len()),
            Err(IngestLimit::Entries(1))
        );
        let bad_sha = b"\xff\trefs/tags/v1\n".to_vec();
        assert_eq!(
            parse_advertisement(&bad_sha, &refs).map(|parsed| parsed.len()),
            Err(IngestLimit::MalformedRef)
        );
    }

    /// A hostile or unsafe ref name refuses the advertisement; a safe one parses.
    #[test]
    fn only_a_safe_tag_or_branch_name_parses() {
        let refs = *PACKAGE_SOURCE.refs();
        let hostile = [
            "refs/tags/*",
            "refs/tags/a:b",
            "refs/tags/a..b",
            "refs/tags/a@{b",
            "refs/tags/a~1",
            "refs/tags/a^b",
            "refs/tags/a?",
            "refs/tags/a[b",
            "refs/tags/a\\b",
            "refs/heads/a b",
            "refs/tags/a\x7f",
            "refs/tags/x.lock",
            "refs/tags/x.LOCK",
            "refs/tags/a/b.Lock",
            "refs/tags/.x",
            "refs/tags/a/.b",
            "refs/tags/a//b",
            "refs/tags/a/",
            "refs/tags/a.",
            "refs/tags/",
            "refs/remotes/origin/main",
            "HEAD",
            "-x",
        ];
        for name in hostile {
            assert_eq!(
                parse_advertisement(line(name).as_bytes(), &refs).map(|parsed| parsed.len()),
                Err(IngestLimit::MalformedRef),
                "{name:?} must be refused"
            );
        }
        for name in [
            "refs/tags/v1.0.0",
            "refs/tags/v1.0.0+build.1",
            "refs/tags/+a",
            "refs/tags/-x",
            "refs/heads/-x",
            "refs/heads/feature/x-y",
            "refs/tags/a-b_c",
        ] {
            assert_eq!(
                parse_advertisement(line(name).as_bytes(), &refs).map(|parsed| parsed.len()),
                Ok(1),
                "{name:?} must parse"
            );
        }
    }

    /// Only a git exit widens the fetch: a crossed budget, a held pipe, an
    /// unavailable git, a failed measure and a signal all end it, typed.
    #[test]
    fn only_an_exit_widens_a_fetch() {
        use std::io::{Error, ErrorKind};

        assert!(
            GitStepError::Exited {
                stderr: ChildStderr::Whole(Vec::new())
            }
            .widens()
        );
        let ending = [
            GitStepError::Refused(fetch_refused(IngestLimit::Bytes(1))),
            GitStepError::PipeHeld(Stream::Stdout),
            GitStepError::PipeUnread(Stream::Stdout, ErrorKind::Other),
            GitStepError::Unavailable(Error::from(ErrorKind::NotFound)),
            GitStepError::Measure(PathBuf::from("stage"), Error::from(ErrorKind::NotFound)),
            GitStepError::Interrupted,
        ];
        for failed in ending {
            assert!(!failed.widens(), "{failed:?} must not widen the fetch");
        }

        let run = |error: RunError| GitStepError::from_run(error).into_cli(&pn("p"), &["fetch"]);
        assert!(matches!(
            run(RunError::Wait(Error::from(ErrorKind::Interrupted))),
            CliError::Interrupted
        ));
        assert!(matches!(
            run(RunError::Spawn(Error::from(ErrorKind::Interrupted))),
            CliError::Interrupted
        ));
        assert!(matches!(
            run(RunError::Spawn(Error::from(ErrorKind::NotFound))),
            CliError::Resolve(_)
        ));
        assert!(matches!(
            run(RunError::Measure(
                PathBuf::from("stage"),
                Error::from(ErrorKind::NotFound)
            )),
            CliError::Io { .. }
        ));
        assert!(matches!(
            run(RunError::Exceeded(fetch_refused(IngestLimit::Bytes(1)))),
            CliError::RemoteIngestExceeded(_)
        ));
        assert!(matches!(
            run(RunError::PipeDrainTimeout(Stream::Stderr)),
            CliError::ChildPipeHeld(Stream::Stderr)
        ));
        assert!(matches!(
            run(RunError::PipeRead(Stream::Stdout, ErrorKind::Other)),
            CliError::ChildPipeUnread(Stream::Stdout, ErrorKind::Other)
        ));
    }

    /// A budget one byte short of staging `bytes`, its tree ceiling halved to
    /// stay paired.
    fn under_transfer(bytes: u64) -> FetchBudget {
        let disk_bytes = bytes.saturating_sub(1);
        let tree = disk_bytes / 2;
        FetchBudget::for_test(
            PACKAGE_SOURCE
                .transfer()
                .with_staged_bytes(byte_budget(disk_bytes))
                .expect("a package fetch stages on disk"),
            *PACKAGE_SOURCE.refs(),
            TreeCeiling::for_test(tree, PACKAGE_TREE_MAX_ENTRIES, tree, PACKAGE_TREE_MAX_DEPTH)
                .expect("paired tree ceiling"),
        )
        .expect("paired budget")
    }

    /// An index add whose fetched tree is past its entry ceiling is refused as
    /// a local limit, and records and caches nothing.
    #[test]
    fn an_index_add_past_its_tree_entry_ceiling_records_nothing() {
        let src = git_source_of("tree-entries", 5);
        let sha = hash_source_tree(&src).expect("hash source");
        let (version, _server) = index_version("wide", &src, sha.as_str());
        let proj = temp_dir("tree-entries");
        scaffold_project(&proj);
        let manifest_before = std::fs::read(proj.join("package.ipe")).expect("manifest");
        let budget = with_tree(
            TreeCeiling::for_test(
                PACKAGE_TREE_MAX_BYTES,
                4,
                PACKAGE_FILE_MAX_BYTES,
                PACKAGE_TREE_MAX_DEPTH,
            )
            .expect("paired tree ceiling"),
        );
        let req = "^1".parse().expect("valid req");
        let mut catalog = catalog_of(vec![("wide", vec![version])]);
        let result = resolve_and_add_within(&proj, &pn("wide"), &req, &mut catalog, &budget);
        assert!(
            matches!(
                result,
                Err(CliError::LocalLimitExceeded(LocalRefusal {
                    source: LocalSource::PackageTree,
                    limit: IngestLimit::Entries(4),
                    name: Some(ref named),
                })) if named.as_str() == "wide"
            ),
            "{result:?}"
        );
        assert_nothing_recorded(&proj, &manifest_before);
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&src);
    }

    /// An index add whose fetched tree is exactly at its entry ceiling — the
    /// library's `package.ipe`, `src` and `src/Snug.ipe` beside the `.git`
    /// directory the walk counts — is locked.
    #[test]
    fn an_index_add_at_its_tree_entry_ceiling_is_locked() {
        let src = library_source("tree-entries-at", "snug", "Snug", "");
        let sha = hash_source_tree(&src).expect("hash source");
        let (version, _server) = index_version("snug", &src, sha.as_str());
        let proj = temp_dir("tree-entries-at");
        scaffold_project(&proj);
        let budget = with_tree(
            TreeCeiling::for_test(
                PACKAGE_TREE_MAX_BYTES,
                4,
                PACKAGE_FILE_MAX_BYTES,
                PACKAGE_TREE_MAX_DEPTH,
            )
            .expect("paired tree ceiling"),
        );
        let req = "^1".parse().expect("valid req");
        let mut catalog = catalog_of(vec![("snug", vec![version])]);
        resolve_and_add_within(&proj, &pn("snug"), &req, &mut catalog, &budget)
            .expect("an index add at its tree entry ceiling is accepted");
        let lock = Lockfile::read(&proj).expect("lock");
        assert!(
            lock.packages().iter().any(|p| p.name.as_str() == "snug"),
            "the add at its ceiling is locked"
        );
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&src);
    }

    /// A signed index add whose fetched tree is past its entry ceiling, under a
    /// policy trusting two identities, is refused once as a local limit by the
    /// one budgeted walk every identity shares — the verifier is handed that
    /// walk's digest, never a path it could walk again — and records nothing.
    #[test]
    fn a_signed_add_past_its_tree_ceiling_is_refused_once_before_any_signature_check() {
        let src = git_source_of("signed-tree", 5);
        let sha = hash_source_tree(&src).expect("hash source");
        let (mut version, _server) = index_version("signed", &src, sha.as_str());
        version.signature = Some(
            crate::signing::SignatureBundle::parse("signed", r#"{ "dsseEnvelope": {} }"#)
                .expect("bundle parses"),
        );
        let proj = temp_dir("signed-tree");
        scaffold_project(&proj);
        let identity = |repo: &str| {
            format!(
                "  {{ issuer = \"{}\", identity = \"https://github.com/o/{repo}/.github/workflows/publish.yml@refs/heads/main\" }},\n",
                crate::signing::GITHUB_ACTIONS_ISSUER
            )
        };
        std::fs::write(
            proj.join("ipe.toml"),
            format!(
                "[registry.trust]\ntrusted_identities = [\n{}{}]\n",
                identity("a"),
                identity("b")
            ),
        )
        .expect("trust config");
        let policy = crate::signing::load_trust_policy(&proj).expect("trust policy loads");
        assert!(
            policy.trusted_identities().len() >= 2,
            "two identities trusted"
        );
        let manifest_before = std::fs::read(proj.join("package.ipe")).expect("manifest");
        let budget = with_tree(
            TreeCeiling::for_test(
                PACKAGE_TREE_MAX_BYTES,
                4,
                PACKAGE_FILE_MAX_BYTES,
                PACKAGE_TREE_MAX_DEPTH,
            )
            .expect("paired tree ceiling"),
        );
        let req = "^1".parse().expect("valid req");
        let mut catalog = catalog_of(vec![("signed", vec![version])]);
        let result = resolve_and_add_within(&proj, &pn("signed"), &req, &mut catalog, &budget);
        assert!(
            matches!(
                result,
                Err(CliError::LocalLimitExceeded(LocalRefusal {
                    source: LocalSource::PackageTree,
                    limit: IngestLimit::Entries(4),
                    name: Some(ref named),
                })) if named.as_str() == "signed"
            ),
            "{result:?}"
        );
        assert_nothing_recorded(&proj, &manifest_before);
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&src);
    }

    /// An index add whose fetched tree does not hash to its pin is a hash
    /// mismatch, and records and caches nothing.
    #[test]
    fn an_index_add_with_a_wrong_pin_records_nothing() {
        let src = git_source("wrong-pin", "module Lib\n");
        let (version, _server) = index_version("pinned", &src, &"0".repeat(64));
        let proj = temp_dir("wrong-pin");
        scaffold_project(&proj);
        let manifest_before = std::fs::read(proj.join("package.ipe")).expect("manifest");
        let req = "^1".parse().expect("valid req");
        let mut catalog = catalog_of(vec![("pinned", vec![version])]);
        let result =
            resolve_and_add_within(&proj, &pn("pinned"), &req, &mut catalog, &PACKAGE_SOURCE);
        assert!(
            matches!(result, Err(CliError::HashMismatch { .. })),
            "{result:?}"
        );
        assert_nothing_recorded(&proj, &manifest_before);
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&src);
    }

    /// An index add locks the whole closure the solver chooses — the requested
    /// package and the package it requires — while the manifest gains only the
    /// requested requirement; removing it prunes the lock to nothing.
    #[test]
    fn a_transitive_index_closure_is_locked_and_a_remove_prunes_it() {
        let leaf = library_source("closure-leaf", "leaf", "Leaf", "");
        let top = library_source(
            "closure-top",
            "top",
            "Top",
            ", dependencies = [ dep \"leaf\" \"^1\" ]",
        );
        let (_server, urls) = served_many(&[&leaf, &top]);
        let leaf_url = urls.first().expect("leaf served");
        let top_url = urls.get(1).expect("top served");
        let mut catalog = catalog_of(vec![
            ("leaf", vec![library_version("leaf", &leaf, leaf_url, "[]")]),
            (
                "top",
                vec![library_version("top", &top, top_url, "[\"leaf ^1\"]")],
            ),
        ]);
        let proj = temp_dir("closure");
        scaffold_project(&proj);
        let req = "^1".parse().expect("valid req");
        resolve_and_add_within(&proj, &pn("top"), &req, &mut catalog, &PACKAGE_SOURCE)
            .expect("the closure resolves, fetches, verifies and is admitted");
        let lock = Lockfile::read(&proj).expect("lock");
        let locked: Vec<&str> = lock.packages().iter().map(|p| p.name.as_str()).collect();
        assert_eq!(locked, ["leaf", "top"], "the whole closure is locked");
        let manifest = std::fs::read_to_string(proj.join("package.ipe")).expect("manifest");
        assert!(manifest.contains("\"top\""), "{manifest}");
        assert!(
            !manifest.contains("\"leaf\""),
            "a transitive member is locked, never declared: {manifest}"
        );

        resolve_and_remove_within(&proj, "top", &mut catalog, &PACKAGE_SOURCE)
            .expect("remove re-solves the remaining requirements");
        let lock = Lockfile::read(&proj).expect("lock");
        assert!(
            lock.packages().is_empty(),
            "remove prunes the lock to the remaining closure: {:?}",
            lock.packages()
        );
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&leaf);
        let _ = std::fs::remove_dir_all(&top);
    }

    /// A fetched tree whose manifest declares an index dependency its registry
    /// entry does not record is refused as an index-deps mismatch, and the
    /// lock and manifest stay as they were.
    #[test]
    fn an_entry_whose_deps_differ_from_the_fetched_manifest_records_nothing() {
        let top = library_source(
            "deps-mismatch",
            "top",
            "Top",
            ", dependencies = [ dep \"leaf\" \"^1\" ]",
        );
        let (_server, url) = served(&top);
        let mut catalog = catalog_of(vec![(
            "top",
            vec![library_version("top", &top, &url, "[]")],
        )]);
        let proj = temp_dir("deps-mismatch");
        scaffold_project(&proj);
        let manifest_before = std::fs::read(proj.join("package.ipe")).expect("manifest");
        let req = "^1".parse().expect("valid req");
        let result = resolve_and_add_within(&proj, &pn("top"), &req, &mut catalog, &PACKAGE_SOURCE);
        assert!(
            matches!(
                &result,
                Err(CliError::DependencyRefused(refused))
                    if matches!(refused.kind(), DepRefusalKind::IndexDepsMismatch { .. })
            ),
            "{result:?}"
        );
        assert_records_untouched(&proj, &manifest_before);
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&top);
    }

    /// A member module on the path of a `src/` or `tests/` module refuses the
    /// add before the manifest or the lock is written.
    #[test]
    fn add_refuses_a_member_module_the_project_holds_and_writes_nothing() {
        for dir in ["src", "tests"] {
            let top = library_source(&format!("owned-{dir}"), "top", "Lib", "");
            let (_server, url) = served(&top);
            let mut catalog = catalog_of(vec![(
                "top",
                vec![library_version("top", &top, &url, "[]")],
            )]);
            let proj = temp_dir(&format!("owned-{dir}"));
            scaffold_project(&proj);
            std::fs::create_dir_all(proj.join(dir)).expect("module dir");
            std::fs::write(proj.join(dir).join("Lib.ipe"), "module Lib\n").expect("own module");
            let manifest_before = std::fs::read(proj.join("package.ipe")).expect("manifest");
            let req = "^1".parse().expect("valid req");
            let result =
                resolve_and_add_within(&proj, &pn("top"), &req, &mut catalog, &PACKAGE_SOURCE);
            assert!(
                matches!(
                    &result,
                    Err(CliError::DependencyRefused(refused))
                        if matches!(
                            refused.kind(),
                            DepRefusalKind::OwnModule { module, own, .. }
                                if module.join(".") == "Lib" && own.starts_with(proj.join(dir))
                        )
                ),
                "{dir}: {result:?}"
            );
            assert_records_untouched(&proj, &manifest_before);
            let _ = std::fs::remove_dir_all(&proj);
            let _ = std::fs::remove_dir_all(&top);
        }
    }

    /// A member module on the path of a `depPath` library's module refuses the
    /// add before the manifest or the lock is written; the same add beside a
    /// library holding another module is recorded.
    #[cfg(unix)]
    #[test]
    fn add_refuses_a_member_module_a_path_library_holds_and_writes_nothing() {
        let top = library_source("path-collision", "top", "Lib", "");
        let (_server, url) = served(&top);
        let mut catalog = catalog_of(vec![(
            "top",
            vec![library_version("top", &top, &url, "[]")],
        )]);
        for (module, collides) in [("Lib", true), ("Other", false)] {
            let base = temp_dir(&format!("path-collision-{module}"));
            let helper = base.join("helper");
            std::fs::create_dir_all(helper.join("src")).expect("library src");
            std::fs::write(
                helper.join("package.ipe"),
                format!(
                    "module Package exposing (package)\n\npackage =\n    \
                     {{ name = \"helper\", exposedModules = [ \"{module}\" ] }}\n"
                ),
            )
            .expect("library manifest");
            std::fs::write(
                helper.join("src").join(format!("{module}.ipe")),
                format!("module {module} exposing (x)\n\nx =\n    1\n"),
            )
            .expect("library module");
            let proj = base.join("app");
            std::fs::create_dir_all(&proj).expect("project dir");
            scaffold_project(&proj);
            std::fs::write(
                proj.join("package.ipe"),
                "module Package exposing (package)\n\nimport Ipe.Package exposing (..)\n\n\n\
                 package : Package\npackage =\n    { name = \"app\"\n\
                 \x20   , dependencies = [ depPath \"helper\" \"../helper\" ]\n    }\n",
            )
            .expect("manifest");
            let manifest_before = std::fs::read(proj.join("package.ipe")).expect("manifest");
            let req = "^1".parse().expect("valid req");
            let result =
                resolve_and_add_within(&proj, &pn("top"), &req, &mut catalog, &PACKAGE_SOURCE);
            if collides {
                assert!(
                    matches!(
                        &result,
                        Err(CliError::DependencyRefused(refused))
                            if matches!(
                                refused.kind(),
                                DepRefusalKind::Collision { module, first, .. }
                                    if module.join(".") == "Lib" && first.starts_with(&helper)
                            )
                    ),
                    "{result:?}"
                );
                assert_records_untouched(&proj, &manifest_before);
            } else {
                result.expect("distinct modules add");
                let lock = Lockfile::read(&proj).expect("lock");
                assert!(lock.get("top").is_some(), "the member is pinned");
            }
            let _ = std::fs::remove_dir_all(&base);
        }
        let _ = std::fs::remove_dir_all(&top);
    }

    /// Two members of one closure exposing the same module path refuse the add
    /// before the manifest or the lock is written.
    #[test]
    fn add_refuses_two_members_holding_one_module_and_writes_nothing() {
        let leaf = library_source("twice-leaf", "leaf", "Shared", "");
        let top = library_source(
            "twice-top",
            "top",
            "Shared",
            ", dependencies = [ dep \"leaf\" \"^1\" ]",
        );
        let (_server, urls) = served_many(&[&leaf, &top]);
        let leaf_url = urls.first().expect("leaf served");
        let top_url = urls.get(1).expect("top served");
        let mut catalog = catalog_of(vec![
            ("leaf", vec![library_version("leaf", &leaf, leaf_url, "[]")]),
            (
                "top",
                vec![library_version("top", &top, top_url, "[\"leaf ^1\"]")],
            ),
        ]);
        let proj = temp_dir("twice");
        scaffold_project(&proj);
        let manifest_before = std::fs::read(proj.join("package.ipe")).expect("manifest");
        let req = "^1".parse().expect("valid req");
        let result = resolve_and_add_within(&proj, &pn("top"), &req, &mut catalog, &PACKAGE_SOURCE);
        assert!(
            matches!(
                &result,
                Err(CliError::DependencyRefused(refused))
                    if matches!(
                        refused.kind(),
                        DepRefusalKind::Collision { module, .. }
                            if module.join(".") == "Shared"
                    )
            ),
            "{result:?}"
        );
        assert_records_untouched(&proj, &manifest_before);
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&leaf);
        let _ = std::fs::remove_dir_all(&top);
    }

    /// A member holding a module in a reserved namespace, exposed or not,
    /// refuses the add before the manifest or the lock is written.
    #[test]
    fn add_refuses_a_member_on_a_reserved_namespace() {
        let top = library_source("reserved", "top", "Lib", "");
        std::fs::create_dir_all(top.join("src").join("Ipe")).expect("module dir");
        std::fs::write(
            top.join("src").join("Ipe").join("Palette.ipe"),
            "module Ipe.Palette\n",
        )
        .expect("reserved module");
        for args in [
            &["add", "."][..],
            &["commit", "--quiet", "-m", "reserved"][..],
        ] {
            let ok = remote_ingest::fixture_git(&top)
                .args(args)
                .output()
                .expect("git runs")
                .status
                .success();
            assert!(ok, "git {args:?} must succeed");
        }
        let (_server, url) = served(&top);
        let mut catalog = catalog_of(vec![(
            "top",
            vec![library_version("top", &top, &url, "[]")],
        )]);
        let proj = temp_dir("reserved");
        scaffold_project(&proj);
        let manifest_before = std::fs::read(proj.join("package.ipe")).expect("manifest");
        let req = "^1".parse().expect("valid req");
        let result = resolve_and_add_within(&proj, &pn("top"), &req, &mut catalog, &PACKAGE_SOURCE);
        assert!(
            matches!(
                &result,
                Err(CliError::DependencyRefused(refused))
                    if matches!(
                        refused.kind(),
                        DepRefusalKind::ReservedModule { module, prefix: "Ipe" }
                            if module.join(".") == "Ipe.Palette"
                    )
            ),
            "{result:?}"
        );
        assert_records_untouched(&proj, &manifest_before);
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&top);
    }

    /// A fetched tree declaring a git dependency is refused as transitively
    /// unpublishable, and the lock and manifest stay as they were.
    #[test]
    fn a_member_declaring_a_git_dependency_records_nothing() {
        let top = library_source(
            "transitive-git",
            "top",
            "Top",
            ", dependencies = [ depGit \"other\" \"https://example.com/other.git\" ]",
        );
        let (_server, url) = served(&top);
        let mut catalog = catalog_of(vec![(
            "top",
            vec![library_version("top", &top, &url, "[]")],
        )]);
        let proj = temp_dir("transitive-git");
        scaffold_project(&proj);
        let manifest_before = std::fs::read(proj.join("package.ipe")).expect("manifest");
        let req = "^1".parse().expect("valid req");
        let result = resolve_and_add_within(&proj, &pn("top"), &req, &mut catalog, &PACKAGE_SOURCE);
        assert!(
            matches!(
                &result,
                Err(CliError::DependencyRefused(refused))
                    if matches!(refused.kind(), DepRefusalKind::TransitiveUnpublishable { .. })
            ),
            "{result:?}"
        );
        assert_records_untouched(&proj, &manifest_before);
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&top);
    }

    /// Requirements no choice of versions satisfies are refused with the
    /// derivation and the requirement to relax, before anything is fetched
    /// or written.
    #[test]
    fn an_unsatisfiable_closure_names_the_requirement_to_relax_and_records_nothing() {
        let source = "https://example.invalid/pkg";
        let rev = "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2";
        let sha = "0".repeat(64);
        let mut catalog = catalog_of(vec![
            (
                "top",
                vec![entry_version("top", source, rev, &sha, "[\"leaf ^2\"]")],
            ),
            ("leaf", vec![entry_version("leaf", source, rev, &sha, "[]")]),
        ]);
        let proj = temp_dir("conflict");
        scaffold_project(&proj);
        let manifest_before = std::fs::read(proj.join("package.ipe")).expect("manifest");
        let req = "^1".parse().expect("valid req");
        let result = resolve_and_add_within(&proj, &pn("top"), &req, &mut catalog, &PACKAGE_SOURCE);
        let text = match &result {
            Err(CliError::Resolve(message)) => message.as_str().to_owned(),
            other => format!("{other:?}"),
        };
        assert!(matches!(result, Err(CliError::Resolve(_))), "{text}");
        assert!(text.starts_with(crate::text::solve_conflict()), "{text}");
        assert!(text.contains("`leaf` ^2"), "{text}");
        assert!(
            text.contains("`top ^1`"),
            "the remedy names the requirement: {text}"
        );
        assert_nothing_recorded(&proj, &manifest_before);
        let _ = std::fs::remove_dir_all(&proj);
    }

    /// The catalog reads each entry once however often the solver asks, and
    /// refuses a version its entry does not list.
    #[test]
    fn the_registry_catalog_reads_each_entry_once() {
        let reads = std::rc::Rc::new(std::cell::Cell::new(0_u32));
        let counted = std::rc::Rc::clone(&reads);
        let version = entry_version(
            "leaf",
            "https://example.invalid/pkg",
            "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
            &"0".repeat(64),
            "[\"core ^1\"]",
        );
        let entry = index::IndexEntry {
            name: pn("leaf"),
            publisher: crate::publisher::SelfDeclaredPublisher::parse("tester")
                .expect("fixture publisher"),
            versions: vec![version],
        };
        let mut catalog = RegistryCatalog::new(move |_: &PackageName| {
            counted.set(counted.get().saturating_add(1));
            Ok(entry.clone())
        });
        catalog.candidates(&pn("leaf")).expect("candidates");
        catalog.candidates(&pn("leaf")).expect("candidates again");
        let deps = catalog
            .deps(&pn("leaf"), &PublishedVersion::new(1, 0, 0))
            .expect("deps");
        assert_eq!(reads.get(), 1, "one read per entry");
        assert_eq!(
            deps.iter().map(|dep| dep.name.as_str()).collect::<Vec<_>>(),
            ["core"]
        );
        let unlisted = catalog.deps(&pn("leaf"), &PublishedVersion::new(2, 0, 0));
        assert!(
            matches!(unlisted, Err(CliError::Resolve(_))),
            "{unlisted:?}"
        );
    }

    /// The baseline fetch of a published version one byte past its transfer
    /// ceiling is refused, and leaves nothing in the cache.
    #[test]
    fn a_baseline_fetch_past_its_transfer_ceiling_leaves_nothing() {
        let src = git_source("baseline", "module Lib\n");
        let sha = hash_source_tree(&src).expect("hash source");
        let (version, _server) = index_version("baseline", &src, sha.as_str());
        let proj = temp_dir("baseline");
        scaffold_project(&proj);
        let name = pn("baseline");
        let fetched =
            fetch_and_verify_index_version_within(&proj, &name, &version, &PACKAGE_SOURCE)
                .expect("an in-budget baseline fetch verifies");
        let usage = remote_ingest::measure(&fetched, PACKAGE_SOURCE.transfer()).expect("measure");
        std::fs::remove_dir_all(&fetched).expect("clear the baseline");

        let result = fetch_and_verify_index_version_within(
            &proj,
            &name,
            &version,
            &under_transfer(usage.bytes),
        );
        assert!(
            matches!(
                result,
                Err(CliError::RemoteIngestExceeded(IngestRefusal {
                    source: IngestSource::PackageFetch,
                    limit: IngestLimit::Bytes(_),
                    name: Some(ref named),
                })) if named.as_str() == "baseline"
            ),
            "{result:?}"
        );
        assert!(
            !cache_dir(&proj, &name, CacheSlot::Index(&version.version)).exists(),
            "a refused baseline fetch leaves no checkout"
        );
        let _ = std::fs::remove_dir_all(&proj);
        let _ = std::fs::remove_dir_all(&src);
    }

    /// A tree exactly at the production entry ceiling hashes alike for the
    /// publisher and the consumer; one entry more is refused by both.
    #[test]
    fn publisher_and_consumer_share_the_tree_entry_ceiling() {
        let root = temp_dir("entry-ceiling");
        for index in 0..PACKAGE_TREE_MAX_ENTRIES {
            std::fs::write(root.join(format!("f{index}")), "").expect("write file");
        }
        let published = hash_source_tree(&root).expect("a tree at the ceiling publishes");
        let fetched =
            hash_checkout(&root, PACKAGE_SOURCE.tree()).expect("a tree at the ceiling verifies");
        assert_eq!(published, fetched);

        std::fs::write(root.join("one-more"), "").expect("write file");
        let refused = LocalRefusal {
            source: LocalSource::PackageTree,
            limit: IngestLimit::Entries(PACKAGE_TREE_MAX_ENTRIES),
            name: None,
        };
        assert!(matches!(
            hash_source_tree(&root),
            Err(CliError::LocalLimitExceeded(refusal)) if refusal == refused
        ));
        assert!(matches!(
            hash_checkout(&root, PACKAGE_SOURCE.tree()),
            Err(CliError::LocalLimitExceeded(refusal)) if refusal == refused
        ));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn source_url_newtype_rejects_ext_transport_before_fetch() {
        // A `source` field containing `ext::` must be rejected by `SourceUrl::parse`
        // at the index-parse boundary; `fetch_git_into` is never called.
        let err = SourceUrl::parse(&pn("evil"), "ext::sh -c 'id'").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("source"), "{msg}");
    }

    #[test]
    fn source_url_newtype_rejects_dash_leading_before_fetch() {
        let err = SourceUrl::parse(&pn("evil"), "--upload-pack=malicious").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("source"), "{msg}");
    }

    #[test]
    fn commit_id_newtype_rejects_injection_shaped_rev_before_checkout() {
        // An injection-shaped `rev` (leading `-`) is rejected at parse time
        // so it never reaches `git checkout`. Ordinary ref names are accepted.
        assert!(
            CommitId::parse(&pn("ok"), "main").is_ok(),
            "branch names are valid refs"
        );
        assert!(
            CommitId::parse(&pn("ok"), "abc").is_ok(),
            "short hashes are valid refs"
        );
        let err = CommitId::parse(&pn("evil"), "-S injected").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("rev"), "{msg}");
    }

    #[test]
    fn commit_id_newtype_rejects_dash_rev_before_checkout() {
        let err = CommitId::parse(&pn("evil"), "-S injected").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("rev"), "{msg}");
    }

    /// The home the parser makes of the raw value `raw`, when it accepts one.
    fn parsed_home(raw: Option<&str>) -> Option<crate::env_dir::HomeDir> {
        crate::env_dir::HomeDir::try_parse(raw.map(OsString::from)).ok()
    }

    #[test]
    #[cfg(not(windows))]
    fn cache_base_prefers_an_absolute_xdg_cache_home() {
        let base = cache_base_from(
            Some(OsString::from("/xdg/cache")),
            parsed_home(Some("/home/u")).as_ref(),
        )
        .expect("absolute XDG_CACHE_HOME");
        assert_eq!(base, PathBuf::from("/xdg/cache"));
    }

    #[test]
    #[cfg(not(windows))]
    fn cache_base_falls_back_to_home_dot_cache() {
        let home = parsed_home(Some("/home/u"));
        let base = cache_base_from(None, home.as_ref()).expect("absolute home");
        assert_eq!(base, PathBuf::from("/home/u/.cache"));
        let base = cache_base_from(Some(OsString::from("rel")), home.as_ref())
            .expect("relative XDG_CACHE_HOME is ignored");
        assert_eq!(base, PathBuf::from("/home/u/.cache"));
    }

    #[test]
    fn cache_base_refuses_without_an_absolute_home() {
        for (xdg, home) in [
            (None, None),
            (None, Some("")),
            (None, Some("relative/home")),
            (Some(""), None),
            (Some("relative/xdg"), Some("")),
        ] {
            let err = cache_base_from(xdg.map(OsString::from), parsed_home(home).as_ref())
                .expect_err("no absolute cache base must be refused");
            assert!(
                matches!(err, CliError::CacheHomeUnknown),
                "xdg={xdg:?} home={home:?}: {err:?}"
            );
        }
    }

    #[test]
    fn index_root_uses_an_absolute_override() {
        let root = index_root_from(Some(OsString::from("/srv/ipe-index")));
        assert!(matches!(root, Ok(p) if p == std::path::Path::new("/srv/ipe-index")));
    }

    #[test]
    fn index_root_refuses_a_relative_or_empty_override() {
        for raw in ["", "index", "./index", "../elsewhere"] {
            let root = index_root_from(Some(OsString::from(raw)));
            assert!(
                matches!(
                    root,
                    Err(CliError::EnvDirNotAbsolute { var: INDEX_DIR_ENV })
                ),
                "IPE_INDEX_DIR={raw:?} must be refused: {root:?}"
            );
        }
    }
}
