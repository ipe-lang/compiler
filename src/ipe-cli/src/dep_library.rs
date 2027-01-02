//! The `depPath` libraries a project compiles against, resolved once through held directory handles.
//!
//! [`resolve`] is the only reader of `depPath` libraries. A git dependency is
//! refused by name before any directory is opened: it is not compiled yet.
//! An index dependency is pinned by [`locked_index`] and read from the
//! package cache by [`open_index`], never by spelling a path; [`index_closure`]
//! follows each one's own index dependencies through `ipe.lock`, never through
//! the registry, so a build never solves or fetches. Each
//! `depPath` is walked one component at a time from the project's own held
//! directory: a `..` opens the parent through the handle, a name opens the
//! child without following a link, so a link anywhere on the way refuses the
//! dependency and the path is never resolved again by spelling. The
//! library's `package.ipe` and `src/` are opened through the library
//! directory reached, and every directory and module file read under it must
//! be owned by the invoking user and writable by no other user, judged on
//! the very handle read. A host with no owner check refuses every `depPath`.
//!
//! A library is admitted only when it is a library: its manifest names the
//! declared package, it builds its exposed modules (no program), and it
//! declares no Rust crate. A `depPath` library declares no dependency of its
//! own; an index library declares only index dependencies, each locked. The
//! library directory must be
//! neither the project's own, nor inside the project's `src/` or `tests/`,
//! nor hold the project inside its `src/`, nor be named by two declarations,
//! so no file is read as two modules.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsStr;
use std::fs::Metadata;
use std::path::{Path, PathBuf};

use crate::CliError;
use crate::api_surface::ModulePath;
use crate::dep_path::DepPath;
use crate::index::{PinnedRev, Sha256Hex, SourceUrl};
use crate::io_bounded::MANIFEST_CAP;
use crate::lockfile::{LockedOrigin, Lockfile};
use crate::output_dir::OutputRefusal;
use crate::output_dir::held::{DirId, EntryKind, HeldDir};
use crate::owner_trust::Breach;
use crate::package_manifest::{PACKAGE_IPE, parse_package_manifest_source};
use crate::package_name::PackageName;
use crate::project::IpeDep;
use crate::project_root::{EntrySet, Located, ProjectRoot, SRC_DIR, entry_set, locate};
use crate::published_version::PublishedVersion;
use crate::text;

/// The most directories walked up from one directory to prove where it lies.
///
/// A path holds at most a few thousand components on every supported host, so
/// a chain longer than this is refused rather than walked without end.
pub const MAX_ANCESTRY: usize = 4096;

/// The most dependencies one `package.ipe` may declare, and the most packages
/// one dependency closure may hold: [`crate::solve::MAX_DEPENDENCIES`].
///
/// Every dependency may cost a fetch and a captured tree, so the count is
/// bounded before any lock read, capture or fetch.
#[must_use]
pub fn max_dependencies() -> usize {
    usize::from(crate::solve::MAX_DEPENDENCIES.get())
}

/// Why a declared `depPath` library is not compiled.
#[derive(Debug)]
pub struct DepRefusal {
    name: PackageName,
    kind: DepRefusalKind,
}

/// Which rule a `depPath` library breaks.
#[derive(Debug)]
pub enum DepRefusalKind {
    /// Nothing is at the path.
    Missing(PathBuf),
    /// A component of the path is not a directory.
    NotADirectory(PathBuf),
    /// A component of the path, the library's `package.ipe` or its `src/` is a link.
    Link(PathBuf),
    /// The path climbs above the filesystem root.
    AboveRoot(PathBuf),
    /// Another user can write or replace a directory or file the library is read through.
    Untrusted {
        /// The refused directory or file.
        path: PathBuf,
        /// Who else can write it.
        breach: Breach,
    },
    /// This host has no owner check, so no library directory can be trusted.
    Unverifiable,
    /// The path names the project's own directory.
    SelfDependency,
    /// The library lies inside the project's `src/` or `tests/`, the project
    /// inside the library's `src/`, or the library inside another's `src/`.
    Overlaps(PathBuf),
    /// Another declaration names the same library directory.
    SameRoot {
        /// The other declaration.
        other: PackageName,
    },
    /// The library directory holds no `package.ipe`.
    NoManifest(PathBuf),
    /// The library's manifest names another package.
    NameMismatch {
        /// The name the library's manifest declares.
        found: PackageName,
    },
    /// The library builds a program, not exposed modules.
    NotALibrary,
    /// A `depPath` library declares dependencies of its own.
    HasDependencies,
    /// The library declares Rust crates or a wrapper.
    Native,
    /// The library's manifest names a `sourceRoot`.
    SourceRoot,
    /// The library directory holds no `src/` directory.
    NoSrc(PathBuf),
    /// A dependency module's first segment is a reserved namespace.
    ReservedModule {
        /// The module path the dependency holds.
        module: ModulePath,
        /// The reserved first segment it starts with.
        prefix: &'static str,
    },
    /// A dependency module is the module path of a project file.
    OwnModule {
        /// The module path both files are.
        module: ModulePath,
        /// The project's file.
        own: PathBuf,
        /// The dependency's file.
        theirs: PathBuf,
    },
    /// Two dependency files are the same module path.
    Collision {
        /// The module path both files are.
        module: ModulePath,
        /// The file read first.
        first: PathBuf,
        /// The library file that collides with it.
        second: PathBuf,
    },
    /// A directory lies more than [`MAX_ANCESTRY`] levels below the filesystem root.
    AncestryTooDeep(PathBuf),
    /// An index dependency has no entry in `ipe.lock`.
    NotLocked,
    /// The `ipe.lock` entry of an index dependency records a git or path origin.
    LockKindMismatch,
    /// The locked version does not satisfy the manifest's requirement.
    LockStale {
        /// The requirement `package.ipe` declares.
        req: semver::VersionReq,
        /// The version `ipe.lock` pins.
        locked: PublishedVersion,
    },
    /// The locked tree is not in `.ipe/packages`, and this command does not fetch.
    NotFetched {
        /// The locked version.
        version: PublishedVersion,
    },
    /// The cached tree no longer hashes to the locked `sha256`.
    Tampered {
        /// The locked version.
        version: PublishedVersion,
        /// The cache directory to remove.
        dir: PathBuf,
    },
    /// The cached manifest names another package or another version than the lock.
    IdentityMismatch {
        /// The locked version.
        version: PublishedVersion,
    },
    /// The manifest declares more than [`max_dependencies`] dependencies; the
    /// refusal names the first one past the ceiling.
    TooManyDependencies {
        /// The ceiling.
        max: usize,
    },
    /// The dependency closure holds more than [`max_dependencies`] packages;
    /// the refusal names the first one past the ceiling.
    ClosureTooLarge {
        /// The ceiling.
        max: usize,
    },
    /// The index dependency `by` declares this one, and `ipe.lock` does not pin it as declared.
    Edge {
        /// The package whose manifest declares the dependency.
        by: PackageName,
        /// The project's own dependency `by` is reached through, whose
        /// `ipe add` locks the whole closure again.
        via: PackageName,
        /// How the lock fails the declaration.
        fault: EdgeFault,
    },
    /// The index dependency `by` declares this one as a git or path
    /// dependency, which no published package may carry.
    TransitiveUnpublishable {
        /// The package whose manifest declares it.
        by: PackageName,
    },
    /// The dependencies form a cycle: `path` starts and ends at the same package.
    DependencyCycle {
        /// The cycle, its first package repeated last.
        path: Vec<PackageName>,
    },
    /// The fetched tree of `version` declares other index dependencies than
    /// the registry entry records.
    IndexDepsMismatch {
        /// The fetched version.
        version: PublishedVersion,
    },
}

/// How `ipe.lock` fails a dependency another index dependency declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EdgeFault {
    /// No entry pins it.
    NotLocked,
    /// The entry records a git or path origin.
    LockKindMismatch,
    /// The locked version does not satisfy the declared requirement.
    LockStale {
        /// The requirement the declaring manifest names.
        req: semver::VersionReq,
        /// The version `ipe.lock` pins.
        locked: PublishedVersion,
    },
}

/// The fetching command a [`DepRefusalKind::NotFetched`] refusal names.
const FETCH_REMEDY: &str = "ipe check types";

impl DepRefusal {
    /// The refusal of dependency `name` for `kind`.
    #[must_use]
    pub fn new(name: &PackageName, kind: DepRefusalKind) -> Self {
        Self {
            name: name.clone(),
            kind,
        }
    }

    /// The refused dependency.
    #[must_use]
    pub const fn name(&self) -> &PackageName {
        &self.name
    }

    /// The rule it breaks.
    #[must_use]
    pub const fn kind(&self) -> &DepRefusalKind {
        &self.kind
    }

    /// The refusal text.
    #[must_use]
    #[allow(clippy::too_many_lines)] // one declarative arm per refusal kind
    pub fn message(&self) -> text::Message {
        let name = self.name.as_str();
        match &self.kind {
            DepRefusalKind::Missing(path) => text::msg::dependency_missing(&name, &path.display()),
            DepRefusalKind::NotADirectory(path) => {
                text::msg::dependency_not_a_directory(&name, &path.display())
            }
            DepRefusalKind::Link(path) => text::msg::dependency_link(&name, &path.display()),
            DepRefusalKind::AboveRoot(path) => {
                text::msg::dependency_above_root(&name, &path.display())
            }
            DepRefusalKind::Untrusted { path, breach } => {
                let who = match breach {
                    Breach::ForeignOwner => "another user owns it",
                    Breach::WorldWritable => "every user can write it",
                    Breach::ForeignGroupWritable => "a group other than yours can write it",
                };
                text::msg::dependency_untrusted(&name, &path.display(), &who)
            }
            DepRefusalKind::Unverifiable => text::msg::dependency_unverifiable(&name),
            DepRefusalKind::SelfDependency => text::msg::dependency_self(&name),
            DepRefusalKind::Overlaps(path) => {
                text::msg::dependency_overlaps(&name, &path.display())
            }
            DepRefusalKind::SameRoot { other } => {
                text::msg::dependency_same_root(&name, &other.as_str())
            }
            DepRefusalKind::NoManifest(path) => {
                text::msg::dependency_no_manifest(&name, &path.display())
            }
            DepRefusalKind::NameMismatch { found } => {
                text::msg::dependency_name_mismatch(&name, &found.as_str())
            }
            DepRefusalKind::NotALibrary => text::msg::dependency_not_a_library(&name),
            DepRefusalKind::HasDependencies => text::msg::dependency_has_dependencies(&name),
            DepRefusalKind::Native => text::msg::dependency_native(&name),
            DepRefusalKind::SourceRoot => text::msg::dependency_source_root(&name),
            DepRefusalKind::NoSrc(path) => text::msg::dependency_no_src(&name, &path.display()),
            DepRefusalKind::ReservedModule { module, prefix } => {
                text::msg::dependency_module_reserved(&name, &module.join("."), prefix)
            }
            DepRefusalKind::OwnModule {
                module,
                own,
                theirs,
            } => text::msg::dependency_module_owned(
                &name,
                &module.join("."),
                &theirs.display(),
                &own.display(),
            ),
            DepRefusalKind::Collision {
                module,
                first,
                second,
            } => text::msg::dependency_module_collision(
                &name,
                &module.join("."),
                &first.display(),
                &second.display(),
            ),
            DepRefusalKind::AncestryTooDeep(path) => {
                text::msg::dependency_ancestry_too_deep(&name, &path.display(), &MAX_ANCESTRY)
            }
            DepRefusalKind::NotLocked => text::msg::dependency_not_locked(&name),
            DepRefusalKind::LockKindMismatch => text::msg::dependency_lock_kind_mismatch(&name),
            DepRefusalKind::LockStale { req, locked } => {
                text::msg::dependency_lock_stale(&name, &req, &locked)
            }
            DepRefusalKind::NotFetched { version } => {
                text::msg::dependency_not_fetched(&name, &version, &FETCH_REMEDY)
            }
            DepRefusalKind::Tampered { version, dir } => {
                text::msg::dependency_tampered(&name, &version, &dir.display())
            }
            DepRefusalKind::IdentityMismatch { version } => {
                text::msg::dependency_identity_mismatch(&name, &version)
            }
            DepRefusalKind::TooManyDependencies { max } => {
                text::msg::dependency_too_many(&name, max)
            }
            DepRefusalKind::ClosureTooLarge { max } => {
                text::msg::dependency_closure_too_large(&name, max)
            }
            DepRefusalKind::Edge { by, via, fault } => {
                let (by, via) = (by.as_str(), via.as_str());
                match fault {
                    EdgeFault::NotLocked => text::msg::dependency_edge_not_locked(&name, &by, &via),
                    EdgeFault::LockKindMismatch => {
                        text::msg::dependency_edge_lock_kind_mismatch(&name, &by, &via)
                    }
                    EdgeFault::LockStale { req, locked } => {
                        text::msg::dependency_edge_lock_stale(&name, &by, &req, &locked, &via)
                    }
                }
            }
            DepRefusalKind::TransitiveUnpublishable { by } => {
                text::msg::dependency_transitive_unpublishable(&name, &by.as_str())
            }
            DepRefusalKind::DependencyCycle { path } => {
                let path: Vec<&str> = path.iter().map(PackageName::as_str).collect();
                text::msg::dependency_cycle(&name, &path.join(" -> "))
            }
            DepRefusalKind::IndexDepsMismatch { version } => {
                text::msg::dependency_index_deps_mismatch(&name, &version)
            }
        }
    }
}

/// One index dependency as `ipe.lock` pins it, its origin proven an index one.
///
/// [`locked_index`] is the only mint, so a value names a declared `dep` whose
/// lock entry exists, is an index origin and satisfies the requirement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockedIndex {
    /// The package name, as declared and as locked.
    pub name: PackageName,
    /// The locked version.
    pub version: PublishedVersion,
    /// The source repository the lock records.
    pub source: SourceUrl,
    /// The commit the lock pins.
    pub rev: PinnedRev,
    /// The locked tree hash.
    pub sha256: Sha256Hex,
}

/// The index dependencies `root` declares, each pinned by its `ipe.lock` entry.
///
/// `ipe.lock` is read through the held root, once, and only when an index
/// dependency is declared. Nothing is captured or fetched here: every refusal
/// below is decided from the manifest and the lock alone. The result is sorted
/// by name, the order a fetch and a snapshot read go in.
///
/// # Errors
/// [`DepRefusalKind::TooManyDependencies`] past [`max_dependencies`]
/// declarations, before the lock is read; [`DepRefusalKind::NotLocked`],
/// [`DepRefusalKind::LockKindMismatch`] and [`DepRefusalKind::LockStale`] for
/// the first index dependency the lock does not pin as declared; every refusal
/// of [`Lockfile::read_held`].
pub fn locked_index(root: &ProjectRoot) -> Result<Vec<LockedIndex>, CliError> {
    Ok(locked_direct(root)?.map_or_else(Vec::new, |(_, locked)| locked))
}

/// [`locked_index`] with the lock it read; `None` when no index dependency is declared.
fn locked_direct(root: &ProjectRoot) -> Result<Option<(Lockfile, Vec<LockedIndex>)>, CliError> {
    let declared = root.manifest().declared();
    let wanted = bounded_index_edges(declared)?;
    if wanted.is_empty() {
        return Ok(None);
    }
    let lock = Lockfile::read_held(root.held_dir())?;
    let locked = direct_pins(&lock, wanted)?;
    Ok(Some((lock, locked)))
}

/// The index dependencies of `declared`, refused past [`max_dependencies`] declarations.
fn bounded_index_edges(
    declared: &crate::project::DeclaredDeps,
) -> Result<Vec<(&PackageName, &semver::VersionReq)>, CliError> {
    if let Some((name, _)) = declared.iter().nth(max_dependencies()) {
        return Err(refused(
            name,
            DepRefusalKind::TooManyDependencies {
                max: max_dependencies(),
            },
        ));
    }
    Ok(index_edges(declared))
}

/// Each of `wanted` as `lock` pins it.
fn direct_pins(
    lock: &Lockfile,
    wanted: Vec<(&PackageName, &semver::VersionReq)>,
) -> Result<Vec<LockedIndex>, CliError> {
    wanted
        .into_iter()
        .map(|(name, req)| {
            pinned(lock, name, req).map_err(|fault| refused(name, direct_fault(fault)))
        })
        .collect()
}

/// [`index_closure`] of a captured package: `declared` and `lock` are its
/// captured manifest and `ipe.lock`, and each tree is read from
/// `.ipe/packages` under the directory `holder`. Nothing is fetched.
///
/// # Errors
/// Every refusal of [`index_closure`]; [`CliError::Io`] when `holder` is not a
/// directory.
pub fn captured_closure(
    holder: &Path,
    declared: &crate::project::DeclaredDeps,
    lock: &Lockfile,
) -> Result<Vec<IndexLibrary>, CliError> {
    let wanted = bounded_index_edges(declared)?;
    if wanted.is_empty() {
        return Ok(Vec::new());
    }
    let direct = direct_pins(lock, wanted)?;
    let held =
        HeldDir::open_following(holder, crate::PathRole::Project)?.ok_or_else(|| CliError::Io {
            role: crate::PathRole::Project,
            path: holder.to_path_buf(),
            source: std::io::ErrorKind::NotFound.into(),
        })?;
    walk_closure(
        &held,
        declared,
        direct,
        |name, req| pinned(lock, name, req),
        |_| Ok(()),
    )
}

/// The refusal of a direct index dependency not pinned as declared.
fn direct_fault(fault: EdgeFault) -> DepRefusalKind {
    match fault {
        EdgeFault::NotLocked => DepRefusalKind::NotLocked,
        EdgeFault::LockKindMismatch => DepRefusalKind::LockKindMismatch,
        EdgeFault::LockStale { req, locked } => DepRefusalKind::LockStale { req, locked },
    }
}

/// The index dependencies of `declared`, by name.
pub(crate) fn index_edges(
    declared: &crate::project::DeclaredDeps,
) -> Vec<(&PackageName, &semver::VersionReq)> {
    declared
        .iter()
        .filter_map(|(name, dep)| match dep {
            IpeDep::Index(req) => Some((name, req)),
            IpeDep::Git { .. } | IpeDep::Path(_) => None,
        })
        .collect()
}

/// The `lock` entry of `name`, proven an index origin whose version satisfies `req`.
fn pinned(
    lock: &Lockfile,
    name: &PackageName,
    req: &semver::VersionReq,
) -> Result<LockedIndex, EdgeFault> {
    let dep = lock.get(name.as_str()).ok_or(EdgeFault::NotLocked)?;
    let LockedOrigin::Index { source, rev } = &dep.origin else {
        return Err(EdgeFault::LockKindMismatch);
    };
    if !req.matches(dep.version.as_semver()) {
        return Err(EdgeFault::LockStale {
            req: req.clone(),
            locked: dep.version.clone(),
        });
    }
    Ok(LockedIndex {
        name: name.clone(),
        version: dep.version.clone(),
        source: source.clone(),
        rev: rev.clone(),
        sha256: dep.sha256.clone(),
    })
}

/// Every index entry of `ipe.lock` a build may need, when `root` declares an index dependency.
///
/// The direct dependencies are checked as [`locked_index`] checks them; then
/// every index-origin entry of the lock is returned, sorted by name: `ipe add`
/// and `ipe remove` write exactly the solved closure, so these are the trees
/// a build of the closure reads. Empty when no index dependency is declared.
///
/// # Errors
/// Every refusal of [`locked_index`]; [`DepRefusalKind::ClosureTooLarge`]
/// naming the first index entry past [`max_dependencies`].
pub fn locked_closure(root: &ProjectRoot) -> Result<Vec<LockedIndex>, CliError> {
    let Some((lock, _)) = locked_direct(root)? else {
        return Ok(Vec::new());
    };
    lock_entries(&lock)
}

/// Every index-origin entry of `lock`, sorted by name.
///
/// # Errors
/// [`DepRefusalKind::ClosureTooLarge`] naming the first index entry past
/// [`max_dependencies`].
pub(crate) fn lock_entries(lock: &Lockfile) -> Result<Vec<LockedIndex>, CliError> {
    let mut locked = Vec::new();
    for dep in lock.packages() {
        let LockedOrigin::Index { source, rev } = &dep.origin else {
            continue;
        };
        if locked.len() >= max_dependencies() {
            return Err(refused(
                &dep.name,
                DepRefusalKind::ClosureTooLarge {
                    max: max_dependencies(),
                },
            ));
        }
        locked.push(LockedIndex {
            name: dep.name.clone(),
            version: dep.version.clone(),
            source: source.clone(),
            rev: rev.clone(),
            sha256: dep.sha256.clone(),
        });
    }
    Ok(locked)
}

/// Every index package the build of `root` compiles: its index dependencies
/// and, through `ipe.lock`, every index dependency theirs declare, each read
/// from the package cache and admitted once.
///
/// An iterative worklist from the direct dependencies, breadth first in name
/// order: each member is opened ([`open_index`]), and each index dependency
/// its manifest declares must be pinned by `ipe.lock` at a version the
/// declaration accepts. Nothing is solved or fetched: a closure `ipe add`
/// did not lock is refused. The result is sorted by name.
///
/// # Errors
/// Every refusal of [`locked_index`] and [`open_index`];
/// [`DepRefusalKind::Edge`] for a declared dependency the lock does not pin as
/// declared; [`DepRefusalKind::ClosureTooLarge`] past [`max_dependencies`]
/// members; [`DepRefusalKind::DependencyCycle`] when the members' declared
/// dependencies form a cycle.
pub fn index_closure(root: &ProjectRoot) -> Result<Vec<IndexLibrary>, CliError> {
    let Some((lock, direct)) = locked_direct(root)? else {
        return Ok(Vec::new());
    };
    walk_closure(
        root.held_dir(),
        root.manifest().declared(),
        direct,
        |name, req| pinned(&lock, name, req),
        |_| Ok(()),
    )
}

/// One member of the closure `ipe add` or `ipe remove` is about to lock: its
/// pin and the index dependencies its registry entry records.
#[derive(Debug, Clone)]
pub struct PlannedMember {
    /// The pin the lock will record.
    pub locked: LockedIndex,
    /// The `deps` the registry entry records for the version.
    pub deps: crate::index::IndexDeps,
}

/// Admit the closure `ipe add` or `ipe remove` is about to lock, before
/// anything is written.
///
/// The walk is [`index_closure`]'s, over `planned` instead of `ipe.lock`, from
/// the index dependencies of the planned manifest's `declared`.
///
/// Each member's tree must already be in the package cache under `held`.
/// Every member is opened as a build opens it ([`open_index`]: hash,
/// identity, unpublishable edges, native code, library shape); its pinned
/// manifest's index dependencies must be exactly the `deps` its registry
/// entry records (the consumer's boundary over admission's); and every module
/// of a member and of a `depPath` library `declared` names passes
/// [`judge_claims`] against the project's own modules, as a build judges them.
///
/// # Errors
/// Every refusal of [`index_closure`], `planned` standing for the lock;
/// [`DepRefusalKind::IndexDepsMismatch`] for a member whose manifest declares
/// other index dependencies than its entry records; every refusal [`resolve`]
/// makes of a `depPath` library; every refusal of
/// [`crate::source_snapshot::disk_modules`] and of [`judge_claims`].
pub fn admit_planned(
    held: &HeldDir,
    declared: &crate::project::DeclaredDeps,
    planned: &BTreeMap<PackageName, PlannedMember>,
) -> Result<Vec<IndexLibrary>, CliError> {
    if let Some((name, _)) = declared.iter().nth(max_dependencies()) {
        return Err(refused(
            name,
            DepRefusalKind::TooManyDependencies {
                max: max_dependencies(),
            },
        ));
    }
    let pin = |name: &PackageName, req: &semver::VersionReq| -> Result<LockedIndex, EdgeFault> {
        let member = planned.get(name).ok_or(EdgeFault::NotLocked)?;
        if !req.matches(member.locked.version.as_semver()) {
            return Err(EdgeFault::LockStale {
                req: req.clone(),
                locked: member.locked.version.clone(),
            });
        }
        Ok(member.locked.clone())
    };
    let mut direct = Vec::new();
    for (name, req) in index_edges(declared) {
        direct.push(pin(name, req).map_err(|fault| refused(name, direct_fault(fault)))?);
    }
    let members = walk_closure(held, declared, direct, pin, |library| {
        let Some(member) = planned.get(&library.name) else {
            return Err(refused(&library.name, DepRefusalKind::NotLocked));
        };
        if member.deps.matches_edges(&library.edges) {
            Ok(())
        } else {
            Err(refused(
                &library.name,
                DepRefusalKind::IndexDepsMismatch {
                    version: member.locked.version.clone(),
                },
            ))
        }
    })?;
    let dirs = crate::source_snapshot::SourceDirs::open(held)?;
    let libraries = path_libraries(held, dirs.src.as_ref(), dirs.tests.as_ref(), declared)?;
    let disk = crate::source_snapshot::disk_modules(&dirs, &libraries)?;
    let path_claims = disk
        .libraries
        .iter()
        .map(|(package, module, path)| ModuleClaim {
            package,
            module,
            path,
        });
    let member_claims = members.iter().flat_map(|library| {
        library
            .sources
            .iter()
            .map(move |(module, (path, _))| ModuleClaim {
                package: &library.name,
                module,
                path,
            })
    });
    judge_claims(&disk.own, path_claims.chain(member_claims))?;
    Ok(members)
}

/// One module a dependency would bring into the build.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ModuleClaim<'a> {
    /// The dependency holding it.
    pub(crate) package: &'a PackageName,
    /// Its module path.
    pub(crate) module: &'a ModulePath,
    /// The file it is.
    pub(crate) path: &'a Path,
}

/// Judge every module the dependencies bring into a project holding `own`.
///
/// The one rule `ipe add`, `ipe remove` and the build read share: no
/// dependency module sits in a reserved namespace, on a project module's path,
/// or on another dependency module's path.
///
/// # Errors
/// [`DepRefusalKind::ReservedModule`], [`DepRefusalKind::OwnModule`] or
/// [`DepRefusalKind::Collision`], for the first claim that breaks a rule.
pub(crate) fn judge_claims<'a>(
    own: &BTreeMap<ModulePath, PathBuf>,
    claims: impl IntoIterator<Item = ModuleClaim<'a>>,
) -> Result<(), CliError> {
    let mut held: BTreeMap<&ModulePath, &Path> = BTreeMap::new();
    for ModuleClaim {
        package,
        module,
        path,
    } in claims
    {
        judge_namespace(package, module)?;
        if let Some(own) = own.get(module) {
            return Err(refused(
                package,
                DepRefusalKind::OwnModule {
                    module: module.clone(),
                    own: own.clone(),
                    theirs: path.to_path_buf(),
                },
            ));
        }
        if let Some(first) = held.insert(module, path) {
            return Err(refused(
                package,
                DepRefusalKind::Collision {
                    module: module.clone(),
                    first: first.to_path_buf(),
                    second: path.to_path_buf(),
                },
            ));
        }
    }
    Ok(())
}

/// Refuse a dependency module in a reserved namespace.
fn judge_namespace(package: &PackageName, module: &ModulePath) -> Result<(), CliError> {
    ipe_kernels::reserved_prefix_of(module).map_or(Ok(()), |prefix| {
        Err(refused(
            package,
            DepRefusalKind::ReservedModule {
                module: module.clone(),
                prefix,
            },
        ))
    })
}

/// The closure walk [`index_closure`] and [`admit_planned`] share, from the
/// pinned `direct` dependencies of a project declaring `declared`.
///
/// `pin` answers how a member's declared edge is pinned; `admit` judges each
/// opened member before its edges are followed.
fn walk_closure(
    held: &HeldDir,
    declared: &crate::project::DeclaredDeps,
    direct: Vec<LockedIndex>,
    pin: impl Fn(&PackageName, &semver::VersionReq) -> Result<LockedIndex, EdgeFault>,
    admit: impl Fn(&IndexLibrary) -> Result<(), CliError>,
) -> Result<Vec<IndexLibrary>, CliError> {
    let mut queue: VecDeque<(LockedIndex, ipe_db::Reach, PackageName)> = direct
        .into_iter()
        .map(|locked| {
            let via = locked.name.clone();
            (locked, ipe_db::Reach::Direct, via)
        })
        .collect();
    let mut members: BTreeMap<PackageName, IndexLibrary> = BTreeMap::new();
    while let Some((locked, reach, via)) = queue.pop_front() {
        if members.contains_key(&locked.name) {
            continue;
        }
        if members.len() >= max_dependencies() {
            return Err(refused(
                &locked.name,
                DepRefusalKind::ClosureTooLarge {
                    max: max_dependencies(),
                },
            ));
        }
        let library = open_index(held, &locked, reach)?;
        admit(&library)?;
        for (name, req) in &library.edges {
            // One name is one package: an index edge to a name the project
            // declares as a git or path dependency would read two trees as one.
            let declared_otherwise = matches!(
                declared.get(name.as_str()),
                Some(IpeDep::Git { .. } | IpeDep::Path(_))
            );
            let edge = if declared_otherwise {
                Err(EdgeFault::LockKindMismatch)
            } else {
                pin(name, req)
            };
            let edge = edge.map_err(|fault| {
                refused(
                    name,
                    DepRefusalKind::Edge {
                        by: locked.name.clone(),
                        via: via.clone(),
                        fault,
                    },
                )
            })?;
            queue.push_back((edge, ipe_db::Reach::Transitive, via.clone()));
        }
        members.insert(locked.name.clone(), library);
    }
    let graph: BTreeMap<PackageName, Vec<PackageName>> = members
        .iter()
        .map(|(name, library)| {
            let targets = library.edges.iter().map(|(to, _)| to.clone()).collect();
            (name.clone(), targets)
        })
        .collect();
    if let Some(path) = crate::solve::find_cycle(&graph)
        && let Some(first) = path.first().cloned()
    {
        return Err(refused(&first, DepRefusalKind::DependencyCycle { path }));
    }
    Ok(members.into_values().collect())
}

/// One index dependency read from the package cache and admitted as a library.
///
/// Fields are private: [`open_index`] is the only mint, so a value holds the
/// module text of a tree whose hash is the locked one.
#[derive(Debug)]
pub struct IndexLibrary {
    name: PackageName,
    reach: ipe_db::Reach,
    edges: Vec<(PackageName, semver::VersionReq)>,
    exposed: BTreeSet<ModulePath>,
    sources: crate::project::ModuleSources,
}

impl IndexLibrary {
    /// The declared name, which the cached manifest also names.
    #[must_use]
    pub const fn name(&self) -> &PackageName {
        &self.name
    }

    /// Whether the project itself declares the library.
    #[must_use]
    pub const fn reach(&self) -> ipe_db::Reach {
        self.reach
    }

    /// The index dependencies the library's own manifest declares, by name.
    #[must_use]
    pub fn declared(&self) -> BTreeSet<PackageName> {
        self.edges.iter().map(|(name, _)| name.clone()).collect()
    }

    /// Every captured module, with its exposure and its text shown beneath the cache entry.
    #[must_use]
    pub fn into_modules(self) -> (PackageName, Vec<IndexModule>) {
        let Self {
            name,
            exposed,
            sources,
            ..
        } = self;
        let modules = sources
            .into_iter()
            .map(|(module, (path, text))| {
                let exposure = if exposed.contains(&module) {
                    ipe_db::Exposure::Exposed
                } else {
                    ipe_db::Exposure::Internal
                };
                (module, exposure, path, text)
            })
            .collect();
        (name, modules)
    }
}

/// One module of an index dependency: its path, exposure, shown file and text.
pub type IndexModule = (ModulePath, ipe_db::Exposure, PathBuf, String);

/// Read the cached tree of `locked` beneath the held project directory `held`, once, and admit it.
///
/// The cache entry `.ipe/packages/{name}-{version}` is opened component by
/// component from the project's held handle without following a link, and
/// captured in one walk under the package-source ceilings. Nothing here
/// fetches: an absent tree is refused, and the refusal names a fetching command.
/// There is no owner check on the cache: integrity rests on the locked hash,
/// so a cache another user can write yields at worst a refusal, never foreign
/// bytes compiled.
///
/// # Errors
/// [`DepRefusalKind::NotFetched`] when the entry is absent;
/// [`DepRefusalKind::Tampered`] when the captured tree does not hash to the
/// lock; [`DepRefusalKind::IdentityMismatch`] when the cached manifest names
/// another package or version (the manifest parser refuses any source root
/// but `src`); [`DepRefusalKind::TransitiveUnpublishable`] naming the first
/// git or path dependency the cached manifest declares;
/// [`DepRefusalKind::ClosureTooLarge`] when it declares more than
/// [`max_dependencies`]; [`DepRefusalKind::Native`] and
/// [`DepRefusalKind::NotALibrary`] as for a `depPath` library;
/// [`DepRefusalKind::ReservedModule`] for a module in a reserved namespace;
/// [`CliError::OutputRefused`] for a link or a non-directory on the way;
/// every refusal of [`crate::project::PackageSnapshot::capture_from`].
pub fn open_index(
    held: &HeldDir,
    locked: &LockedIndex,
    reach: ipe_db::Reach,
) -> Result<IndexLibrary, CliError> {
    let name = &locked.name;
    let key =
        crate::resolve::cache_entry_name(name, crate::resolve::CacheSlot::Index(&locked.version));
    let not_fetched = || {
        refused(
            name,
            DepRefusalKind::NotFetched {
                version: locked.version.clone(),
            },
        )
    };
    let Some(cache) = held.child(OsStr::new(crate::output_dir::CACHE_NAMESPACE_DIR))? else {
        return Err(not_fetched());
    };
    let Some(packages) = cache.child(OsStr::new(crate::output_dir::PACKAGES_SUBDIR))? else {
        return Err(not_fetched());
    };
    let Some(entry) = packages.child(OsStr::new(&key))? else {
        return Err(not_fetched());
    };
    let snapshot = crate::project::PackageSnapshot::capture_from(
        entry.handle(),
        entry.path(),
        crate::remote_ingest::PACKAGE_SOURCE.tree(),
        crate::cache::HiddenPolicy::Fetched,
    )?;
    if Sha256Hex::of_digest(snapshot.tree()) != locked.sha256 {
        return Err(refused(
            name,
            DepRefusalKind::Tampered {
                version: locked.version.clone(),
                dir: entry.path().to_path_buf(),
            },
        ));
    }
    let manifest = snapshot.manifest();
    if manifest.name != *name || manifest.version.as_ref() != Some(locked.version.as_semver()) {
        return Err(refused(
            name,
            DepRefusalKind::IdentityMismatch {
                version: locked.version.clone(),
            },
        ));
    }
    let declared = manifest.declared();
    if let Some((past, _)) = declared.iter().nth(max_dependencies()) {
        return Err(refused(
            past,
            DepRefusalKind::ClosureTooLarge {
                max: max_dependencies(),
            },
        ));
    }
    if let Some((unpublishable, _)) = declared
        .iter()
        .find(|(_, dep)| matches!(dep, IpeDep::Git { .. } | IpeDep::Path(_)))
    {
        return Err(refused(
            unpublishable,
            DepRefusalKind::TransitiveUnpublishable { by: name.clone() },
        ));
    }
    let edges = index_edges(declared)
        .into_iter()
        .map(|(dep, req)| (dep.clone(), req.clone()))
        .collect();
    if !manifest.rust_ffi.is_empty() {
        return Err(refused(name, DepRefusalKind::Native));
    }
    let sources = snapshot.sources();
    for module in sources.keys() {
        judge_namespace(name, module)?;
    }
    let exposed = match entry_set(manifest, entry.path(), |module| {
        Ok(if sources.contains_key(module.as_slice()) {
            Located::Found
        } else {
            Located::Missing
        })
    })? {
        EntrySet::Library(exposed) => exposed.iter().cloned().collect(),
        EntrySet::Programs(_) => return Err(refused(name, DepRefusalKind::NotALibrary)),
    };
    Ok(IndexLibrary {
        name: name.clone(),
        reach,
        edges,
        exposed,
        sources: sources.clone(),
    })
}

/// The refusal of dependency `name` for `kind`, as the error every command reports.
#[must_use]
pub fn refused(name: &PackageName, kind: DepRefusalKind) -> CliError {
    CliError::DependencyRefused(Box::new(DepRefusal::new(name, kind)))
}

/// Which owner rule a held directory or file is judged by.
#[derive(Clone, Copy, Debug)]
enum Held {
    /// Read by the build: only the invoking user may write it.
    Entry,
    /// Walked through on the way: root may own it, and a sticky directory may be shared.
    Container,
}

/// The invoking user every library file is judged against.
#[cfg(unix)]
#[derive(Clone, Copy, Debug)]
pub struct DepTrust(crate::owner_trust::Invoker);

/// No owner check on this host: no value exists, so no library is ever read.
#[cfg(not(unix))]
#[derive(Clone, Copy, Debug)]
pub enum DepTrust {}

impl DepTrust {
    /// The invoking user, or the refusal of `name` on a host with no owner check.
    #[cfg(unix)]
    #[allow(clippy::unnecessary_wraps)] // the non-unix twin refuses: one signature on every host
    fn current(_name: &PackageName) -> Result<Self, CliError> {
        Ok(Self(crate::owner_trust::Invoker::current()))
    }

    /// The invoking user, or the refusal of `name` on a host with no owner check.
    #[cfg(not(unix))]
    fn current(name: &PackageName) -> Result<Self, CliError> {
        Err(refused(name, DepRefusalKind::Unverifiable))
    }

    /// Who other than the invoker can write the entry `meta` describes, by the `held` rule.
    #[cfg(unix)]
    fn verdict(self, meta: &Metadata, held: Held) -> Option<Breach> {
        let stamp = crate::owner_trust::Stamp::of(meta);
        match held {
            Held::Entry => crate::owner_trust::breach(stamp, self.0),
            Held::Container => crate::owner_trust::container_breach(stamp, self.0),
        }
    }

    /// Unreachable: no value exists on a host with no owner check.
    #[cfg(not(unix))]
    fn verdict(self, _meta: &Metadata, _held: Held) -> Option<Breach> {
        match self {}
    }

    /// Refuse dependency `name` when another user can write the entry at `path` that `meta` describes.
    fn judge(
        self,
        name: &PackageName,
        meta: &Metadata,
        path: &Path,
        held: Held,
    ) -> Result<(), CliError> {
        self.verdict(meta, held).map_or(Ok(()), |breach| {
            Err(refused(
                name,
                DepRefusalKind::Untrusted {
                    path: path.to_path_buf(),
                    breach,
                },
            ))
        })
    }
}

/// One admitted `depPath` library: its held `src/`, its exposed modules and the owner check its reads pass.
///
/// Fields are private: [`resolve`] is the only mint.
#[derive(Debug)]
pub struct DepLibrary {
    name: PackageName,
    src: HeldDir,
    exposed: BTreeSet<ModulePath>,
    trust: DepTrust,
}

impl DepLibrary {
    /// The declared name, which the library's manifest also names.
    #[must_use]
    pub const fn name(&self) -> &PackageName {
        &self.name
    }

    /// The library's held `src/` directory, owner-checked.
    #[must_use]
    pub const fn src(&self) -> &HeldDir {
        &self.src
    }

    /// Whether the library lists `module` in its `exposedModules`.
    #[must_use]
    pub fn exposure(&self, module: &[String]) -> ipe_db::Exposure {
        if self.exposed.contains(module) {
            ipe_db::Exposure::Exposed
        } else {
            ipe_db::Exposure::Internal
        }
    }

    /// Refuse the held directory `dir` under the library's `src/` when another user can write it.
    ///
    /// # Errors
    /// [`DepRefusalKind::Untrusted`]; [`CliError::Io`] when the handle cannot be stat'd.
    pub fn judge_dir(&self, dir: &HeldDir) -> Result<(), CliError> {
        let meta = dir.metadata()?;
        self.trust.judge(&self.name, &meta, dir.path(), Held::Entry)
    }

    /// Refuse the module file at `path`, whose opened handle `meta` describes, when another user can write it.
    ///
    /// # Errors
    /// [`DepRefusalKind::Untrusted`].
    pub fn judge_file(&self, meta: &Metadata, path: &Path) -> Result<(), CliError> {
        self.trust.judge(&self.name, meta, path, Held::Entry)
    }
}

/// The directory identities of the project the overlap rules compare against.
struct OwnIds {
    root: DirId,
    src: Option<DirId>,
    tests: Option<DirId>,
    /// The project directory and every directory above it.
    ancestry: Vec<DirId>,
}

/// One opened library and the identities the overlap rules compare.
struct Opened {
    library: DepLibrary,
    root: DirId,
    src: DirId,
    /// The library directory and every directory above it.
    ancestry: Vec<DirId>,
    shown: PathBuf,
}

/// Resolve every dependency `root`'s manifest declares into the libraries a build reads.
///
/// Empty when none is declared; then nothing is opened and no owner check runs.
///
/// # Errors
/// [`CliError::DependencyNotCompiled`] for the first git dependency, before
/// any directory is opened; [`CliError::DependencyRefused`] for the
/// first `depPath` library that breaks a rule of this module; every refusal of
/// the library manifest's parse and of [`entry_set`] over the library's
/// `src/`; [`CliError::Io`] on another failure.
pub fn resolve(root: &ProjectRoot) -> Result<Vec<DepLibrary>, CliError> {
    let declared = root.manifest().declared();
    if let Some((name, dep)) = declared
        .iter()
        .find(|(_, dep)| matches!(dep, IpeDep::Git { .. }))
    {
        return Err(CliError::DependencyNotCompiled {
            name: name.clone(),
            kind: dep.kind(),
        });
    }
    path_libraries(root.held_dir(), Some(root.src()), root.tests(), declared)
}

/// Open and admit every `depPath` library `declared` names, from the project held at `project`.
///
/// `src` and `tests` are the project's held source directories, which no
/// library may overlap. Index dependencies are read from the package cache,
/// and a git dependency brings no module.
///
/// # Errors
/// As [`resolve`], the git refusal aside.
fn path_libraries(
    project: &HeldDir,
    src: Option<&HeldDir>,
    tests: Option<&HeldDir>,
    declared: &crate::project::DeclaredDeps,
) -> Result<Vec<DepLibrary>, CliError> {
    let paths: Vec<(&PackageName, &DepPath)> = declared
        .iter()
        .filter_map(|(name, dep)| match dep {
            IpeDep::Path(path) => Some((name, path)),
            IpeDep::Index(_) | IpeDep::Git { .. } => None,
        })
        .collect();
    let Some(&(first, _)) = paths.first() else {
        return Ok(Vec::new());
    };
    let trust = DepTrust::current(first)?;
    let own = OwnIds {
        root: project.id()?,
        src: src.map(HeldDir::id).transpose()?,
        tests: tests.map(HeldDir::id).transpose()?,
        ancestry: ancestry(project, first)?,
    };
    let mut opened = Vec::with_capacity(paths.len());
    for (name, path) in paths {
        opened.push(open(project, &own, name, path, trust)?);
    }
    refuse_overlaps(&own, &opened)?;
    Ok(opened.into_iter().map(|opened| opened.library).collect())
}

/// Open and admit the library dependency `name` declares at `path`.
fn open(
    project: &HeldDir,
    own: &OwnIds,
    name: &PackageName,
    path: &DepPath,
    trust: DepTrust,
) -> Result<Opened, CliError> {
    let shown = project.path().join(path.as_str());
    let mut walked: Option<HeldDir> = None;
    let mut components = path.as_str().split('/').peekable();
    while let Some(component) = components.next() {
        let from = walked.as_ref().unwrap_or(project);
        let next = if component == ".." {
            from.parent()?
                .ok_or_else(|| refused(name, DepRefusalKind::AboveRoot(shown.clone())))?
        } else {
            match from.child(OsStr::new(component)) {
                Ok(Some(next)) => next,
                Ok(None) => return Err(refused(name, DepRefusalKind::Missing(shown))),
                Err(CliError::OutputRefused(OutputRefusal::Symlink(link))) => {
                    return Err(refused(name, DepRefusalKind::Link(link)));
                }
                Err(CliError::OutputRefused(OutputRefusal::NotADirectory(at))) => {
                    return Err(refused(name, DepRefusalKind::NotADirectory(at)));
                }
                Err(other) => return Err(other),
            }
        };
        let held = if components.peek().is_some() {
            Held::Container
        } else {
            Held::Entry
        };
        trust.judge(name, &next.metadata()?, next.path(), held)?;
        walked = Some(next);
    }
    // The grammar ends every `depPath` in a name, so a directory was opened.
    let library = walked.ok_or_else(|| refused(name, DepRefusalKind::Missing(shown.clone())))?;
    let library_id = library.id()?;
    if library_id == own.root {
        return Err(refused(name, DepRefusalKind::SelfDependency));
    }
    let manifest_entry = library.entry(OsStr::new(PACKAGE_IPE))?;
    let manifest_path = library.path().join(PACKAGE_IPE);
    match library.kind_of(&manifest_entry)? {
        EntryKind::Other => {}
        EntryKind::Absent | EntryKind::Directory => {
            return Err(refused(
                name,
                DepRefusalKind::NoManifest(library.path().to_path_buf()),
            ));
        }
        EntryKind::Symlink => return Err(refused(name, DepRefusalKind::Link(manifest_path))),
    }
    // Before the manifest is parsed: the parse refuses a missing source root
    // without naming the dependency.
    let src = match library.child(OsStr::new(SRC_DIR)) {
        Ok(Some(src)) => src,
        Ok(None) | Err(CliError::OutputRefused(OutputRefusal::NotADirectory(_))) => {
            return Err(refused(
                name,
                DepRefusalKind::NoSrc(library.path().join(SRC_DIR)),
            ));
        }
        Err(CliError::OutputRefused(OutputRefusal::Symlink(link))) => {
            return Err(refused(name, DepRefusalKind::Link(link)));
        }
        Err(other) => return Err(other),
    };
    trust.judge(name, &src.metadata()?, src.path(), Held::Entry)?;
    let source = library.read_file_capped_judged(&manifest_entry, MANIFEST_CAP, |meta, at| {
        trust.judge(name, meta, at, Held::Entry)
    })?;
    let (manifest, spelled) = parse_package_manifest_source(&source, &manifest_path)?;
    if spelled != SRC_DIR {
        return Err(refused(name, DepRefusalKind::SourceRoot));
    }
    if manifest.name != *name {
        return Err(refused(
            name,
            DepRefusalKind::NameMismatch {
                found: manifest.name,
            },
        ));
    }
    if !manifest.declared().is_empty() {
        return Err(refused(name, DepRefusalKind::HasDependencies));
    }
    if !manifest.rust_ffi.is_empty() {
        return Err(refused(name, DepRefusalKind::Native));
    }
    let exposed = match entry_set(&manifest, library.path(), |module| locate(&src, module))? {
        EntrySet::Library(exposed) => exposed.iter().cloned().collect(),
        EntrySet::Programs(_) => return Err(refused(name, DepRefusalKind::NotALibrary)),
    };
    let src_id = src.id()?;
    let ancestry = ancestry(&library, name)?;
    Ok(Opened {
        library: DepLibrary {
            name: name.clone(),
            src,
            exposed,
            trust,
        },
        root: library_id,
        src: src_id,
        ancestry,
        shown,
    })
}

/// The identity of `dir` and of every directory above it, walked through held parent handles.
fn ancestry(dir: &HeldDir, name: &PackageName) -> Result<Vec<DirId>, CliError> {
    let mut ids = vec![dir.id()?];
    let mut here = dir.parent()?;
    while let Some(up) = here {
        if ids.len() >= MAX_ANCESTRY {
            return Err(refused(
                name,
                DepRefusalKind::AncestryTooDeep(dir.path().to_path_buf()),
            ));
        }
        let id = up.id()?;
        if ids.last() == Some(&id) {
            break;
        }
        ids.push(id);
        here = up.parent()?;
    }
    Ok(ids)
}

/// Refuse the first library whose directory overlaps the project's sources, another library's, or another declaration's.
fn refuse_overlaps(own: &OwnIds, opened: &[Opened]) -> Result<(), CliError> {
    for (index, dep) in opened.iter().enumerate() {
        let name = dep.library.name();
        let overlaps = || refused(name, DepRefusalKind::Overlaps(dep.shown.clone()));
        if own.ancestry.contains(&dep.src) {
            return Err(overlaps());
        }
        if dep
            .ancestry
            .iter()
            .any(|id| Some(*id) == own.src || Some(*id) == own.tests)
        {
            return Err(overlaps());
        }
        for (other_index, other) in opened.iter().enumerate() {
            if other_index == index {
                continue;
            }
            if other_index < index && other.root == dep.root {
                return Err(refused(
                    name,
                    DepRefusalKind::SameRoot {
                        other: other.library.name().clone(),
                    },
                ));
            }
            if dep.ancestry.contains(&other.src) {
                return Err(overlaps());
            }
        }
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;
    use crate::project_root::{RootArg, ScratchRoot, SourceTree};

    const MAIN: &str = "module Main exposing (main)\n\nmain =\n    1\n";
    const LIB: &str = "module Lib exposing (x)\n\nx =\n    1\n";

    /// A library manifest named `name` exposing `Lib`, its record ending in `extra`.
    fn manifest(name: &str, extra: &str) -> String {
        format!(
            "module Package exposing (package)\n\npackage =\n    {{ name = \"{name}\", exposedModules = [ \"Lib\" ]{extra} }}\n"
        )
    }

    /// The `dependencies` field declaring `dep` at `path`.
    fn declares(dep: &str, path: &str) -> String {
        format!("dependencies = [ depPath \"{dep}\" \"{path}\" ]")
    }

    /// A project declaring `dep` at `path`, beside the library directory `lib/` whose manifest is `manifest`.
    fn project(dep: &str, path: &str, manifest: &str) -> SourceTree {
        SourceTree::main(MAIN)
            .file("lib/package.ipe", manifest.as_bytes())
            .file("lib/src/Lib.ipe", LIB.as_bytes())
            .field(&declares(dep, path))
    }

    /// The written `tree` and the libraries its manifest resolves to.
    #[allow(clippy::expect_used)] // a failed fixture tree is the test failure
    fn resolved(tree: &SourceTree) -> (ScratchRoot, Result<Vec<DepLibrary>, CliError>) {
        let scratch = tree.resolve().expect("resolve the tree");
        let libraries = resolve(scratch.root());
        (scratch, libraries)
    }

    /// The dependency refusal kind of `result`, if it is one.
    fn kind_of(result: &Result<Vec<DepLibrary>, CliError>) -> Option<&DepRefusalKind> {
        match result {
            Err(CliError::DependencyRefused(refusal)) => Some(refusal.kind()),
            _ => None,
        }
    }

    /// The control: a library beside the project is admitted with its exposure.
    #[test]
    fn a_library_beside_the_project_is_admitted() {
        let (_scratch, libraries) = resolved(&project("s-lib", "lib", &manifest("s-lib", "")));
        let libraries = libraries.expect("the library is admitted");
        assert_eq!(libraries.len(), 1, "{libraries:?}");
        let library = libraries.first().expect("one library");
        assert_eq!(library.name().as_str(), "s-lib");
        assert_eq!(
            library.exposure(&["Lib".to_owned()]),
            ipe_db::Exposure::Exposed
        );
        assert_eq!(
            library.exposure(&["Lib".to_owned(), "Inner".to_owned()]),
            ipe_db::Exposure::Internal
        );
    }

    /// No dependency resolves to no library.
    #[test]
    fn a_project_without_dependencies_resolves_to_no_library() {
        let scratch = SourceTree::main(MAIN).resolve().expect("resolve the tree");
        assert!(matches!(resolve(scratch.root()), Ok(libraries) if libraries.is_empty()));
    }

    /// A git dependency beside a usable `depPath` is refused by name, before any directory is opened.
    #[test]
    fn a_git_dependency_is_refused_before_the_path_is_walked() {
        let tree = SourceTree::main(MAIN).field(
            "dependencies = [ depPath \"s-lib\" \"absent\", depGit \"t-lib\" \"https://example.com/t.git\" ]",
        );
        let (_scratch, libraries) = resolved(&tree);
        assert!(
            matches!(&libraries, Err(CliError::DependencyNotCompiled { name, .. }) if name.as_str() == "t-lib"),
            "{libraries:?}"
        );
    }

    /// An index dependency is left to the lock: the path walk does not refuse it.
    #[test]
    fn an_index_dependency_is_not_a_path_library() {
        let tree = SourceTree::main(MAIN).field("dependencies = [ dep \"t-lib\" \"^1.0\" ]");
        let (_scratch, libraries) = resolved(&tree);
        assert!(
            matches!(&libraries, Ok(found) if found.is_empty()),
            "{libraries:?}"
        );
    }

    #[test]
    fn a_missing_library_is_refused() {
        let (_scratch, libraries) = resolved(&project("s-lib", "absent", &manifest("s-lib", "")));
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::Missing(_))),
            "{libraries:?}"
        );
    }

    #[test]
    fn a_file_on_the_path_is_refused() {
        let tree = project("s-lib", "plain", &manifest("s-lib", "")).file("plain", b"x");
        let (_scratch, libraries) = resolved(&tree);
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::NotADirectory(_))),
            "{libraries:?}"
        );
    }

    /// A link on the way to the library refuses it, though the link names a usable library.
    #[test]
    fn a_link_on_the_path_is_refused() {
        let scratch = project("s-lib", "alias", &manifest("s-lib", ""))
            .resolve()
            .expect("resolve the tree");
        let root = scratch.root().path();
        std::os::unix::fs::symlink(root.join("lib"), root.join("alias")).expect("link the library");
        let libraries = resolve(scratch.root());
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::Link(_))),
            "{libraries:?}"
        );
    }

    /// A link standing for the library's `package.ipe` refuses the library.
    #[test]
    fn a_linked_library_manifest_is_refused() {
        let scratch = SourceTree::main(MAIN)
            .file("lib/src/Lib.ipe", LIB.as_bytes())
            .file("real.ipe", manifest("s-lib", "").as_bytes())
            .field(&declares("s-lib", "lib"))
            .resolve()
            .expect("resolve the tree");
        let root = scratch.root().path();
        std::os::unix::fs::symlink(root.join("real.ipe"), root.join("lib").join("package.ipe"))
            .expect("link the manifest");
        let libraries = resolve(scratch.root());
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::Link(_))),
            "{libraries:?}"
        );
    }

    /// A `depPath` reaching the project's own directory is refused.
    #[test]
    fn a_dependency_on_the_project_itself_is_refused() {
        let scratch = SourceTree::main(MAIN)
            .field(&declares("selfie", "../PLACEHOLDER"))
            .resolve()
            .expect("resolve the tree");
        let root = scratch.root().path().to_path_buf();
        let dir_name = root
            .file_name()
            .and_then(OsStr::to_str)
            .expect("a named scratch directory")
            .to_owned();
        let manifest_path = root.join(PACKAGE_IPE);
        let text = std::fs::read_to_string(&manifest_path).expect("read package.ipe");
        std::fs::write(&manifest_path, text.replace("PLACEHOLDER", &dir_name))
            .expect("rewrite package.ipe");
        let reread = ProjectRoot::resolve(RootArg::at(&root)).expect("re-resolve the project");
        let libraries = resolve(&reread);
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::SelfDependency)),
            "{libraries:?}"
        );
    }

    /// A library inside the project's `src/` would read its files as two modules.
    #[test]
    fn a_library_inside_the_project_src_is_refused() {
        let tree = SourceTree::main(MAIN)
            .file("src/inner/package.ipe", manifest("s-lib", "").as_bytes())
            .file("src/inner/src/Lib.ipe", LIB.as_bytes())
            .field(&declares("s-lib", "src/inner"));
        let (_scratch, libraries) = resolved(&tree);
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::Overlaps(_))),
            "{libraries:?}"
        );
    }

    #[test]
    fn a_library_named_otherwise_is_refused() {
        let (_scratch, libraries) = resolved(&project("t-lib", "lib", &manifest("s-lib", "")));
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::NameMismatch { found }) if found.as_str() == "s-lib"),
            "{libraries:?}"
        );
    }

    #[test]
    fn a_program_package_is_refused() {
        let tree = SourceTree::main(MAIN)
            .file(
                "lib/package.ipe",
                b"module Package exposing (package)\n\npackage =\n    { name = \"s-lib\" }\n",
            )
            .file("lib/src/Main.ipe", MAIN.as_bytes())
            .field(&declares("s-lib", "lib"));
        let (_scratch, libraries) = resolved(&tree);
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::NotALibrary)),
            "{libraries:?}"
        );
    }

    #[test]
    fn a_library_with_dependencies_is_refused() {
        let extra = ", dependencies = [ dep \"other\" \"^1.0\" ]";
        let (_scratch, libraries) = resolved(&project("s-lib", "lib", &manifest("s-lib", extra)));
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::HasDependencies)),
            "{libraries:?}"
        );
    }

    #[test]
    fn a_library_with_rust_crates_is_refused() {
        let extra = ", rustDependencies = [ rustDep \"tm\" \"*\" ]";
        let (_scratch, libraries) = resolved(&project("s-lib", "lib", &manifest("s-lib", extra)));
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::Native)),
            "{libraries:?}"
        );
    }

    #[test]
    fn a_directory_without_a_manifest_is_refused() {
        let tree = SourceTree::main(MAIN)
            .file("lib/src/Lib.ipe", LIB.as_bytes())
            .field(&declares("s-lib", "lib"));
        let (_scratch, libraries) = resolved(&tree);
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::NoManifest(_))),
            "{libraries:?}"
        );
    }

    #[test]
    fn a_library_without_src_is_refused() {
        let tree = SourceTree::main(MAIN)
            .file("lib/package.ipe", manifest("s-lib", "").as_bytes())
            .field(&declares("s-lib", "lib"));
        let (_scratch, libraries) = resolved(&tree);
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::NoSrc(_))),
            "{libraries:?}"
        );
    }

    /// A library directory another user may write is refused, though its files are private.
    #[test]
    fn a_world_writable_library_directory_is_refused() {
        let scratch = project("s-lib", "lib", &manifest("s-lib", ""))
            .resolve()
            .expect("resolve the tree");
        let lib = scratch.root().path().join("lib");
        std::fs::set_permissions(&lib, std::fs::Permissions::from_mode(0o777))
            .expect("open the library to everyone");
        let libraries = resolve(scratch.root());
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::Untrusted { .. })),
            "{libraries:?}"
        );
    }

    /// A library manifest another user may write is refused.
    #[test]
    fn a_world_writable_library_manifest_is_refused() {
        let scratch = project("s-lib", "lib", &manifest("s-lib", ""))
            .resolve()
            .expect("resolve the tree");
        let manifest_path = scratch.root().path().join("lib").join(PACKAGE_IPE);
        std::fs::set_permissions(&manifest_path, std::fs::Permissions::from_mode(0o666))
            .expect("open the manifest to everyone");
        let libraries = resolve(scratch.root());
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::Untrusted { .. })),
            "{libraries:?}"
        );
    }

    /// A library `src/` another user may write is refused.
    #[test]
    fn a_world_writable_library_src_is_refused() {
        let scratch = project("s-lib", "lib", &manifest("s-lib", ""))
            .resolve()
            .expect("resolve the tree");
        let src = scratch.root().path().join("lib").join(SRC_DIR);
        std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o777))
            .expect("open the library src to everyone");
        let libraries = resolve(scratch.root());
        assert!(
            matches!(kind_of(&libraries), Some(DepRefusalKind::Untrusted { .. })),
            "{libraries:?}"
        );
    }

    /// A shared directory on the way is admitted only when sticky.
    #[test]
    fn a_shared_container_on_the_path_is_refused_unless_sticky() {
        let tree = SourceTree::main(MAIN)
            .file("vendor/lib/package.ipe", manifest("s-lib", "").as_bytes())
            .file("vendor/lib/src/Lib.ipe", LIB.as_bytes())
            .field(&declares("s-lib", "vendor/lib"));
        let scratch = tree.resolve().expect("resolve the tree");
        let vendor = scratch.root().path().join("vendor");
        std::fs::set_permissions(&vendor, std::fs::Permissions::from_mode(0o777))
            .expect("share the vendor directory");
        let shared = resolve(scratch.root());
        assert!(
            matches!(kind_of(&shared), Some(DepRefusalKind::Untrusted { .. })),
            "{shared:?}"
        );
        std::fs::set_permissions(&vendor, std::fs::Permissions::from_mode(0o1777))
            .expect("make the vendor directory sticky");
        let sticky = resolve(scratch.root());
        assert!(sticky.is_ok(), "{sticky:?}");
    }
}
