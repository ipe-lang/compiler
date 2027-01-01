//! The `ipe rust add` / `ipe rust install` / `ipe rust remove` commands and the
//! build-time FFI seam: interface-module injection + backend emission-input
//! assembly.
//!
//! `ipe rust add <crate>` runs the `ipe-ffi-inspector` inside the `ipe_sandbox`
//! bubblewrap jail (fetch posture: network on, everything else confined),
//! decodes the inspection, and writes the six cache artifacts under
//! `<project>/.ipe/cache/ffi/rust/`. At build time the driver loads that
//! cache, injects one `Rust.<Crate>` interface module per installed crate
//! (origin [`ipe_canon::ModuleOrigin::FfiInterface`] — unforgeable), and
//! hands the backend its [`ipe_backend_rust::FfiEmit`] inputs.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::rc::Rc;

use ipe_ffi::driver::{CargoDep, CrateName, CrateSpec, FfiCache, InstalledCrate};
use ipe_ffi::pkginfo::FeatureName;
use ipe_fs_open::{ByteCap, EntryCap, EntryName, FileKind, HeldDir, OpenRefusal};

use crate::io_bounded::{FFI_CACHE_CAP, MANIFEST_CAP, SMALL_FILE_CAP, refusal_error};
use crate::owner_trust::{self, TrustedCache};
use crate::project::ProjectManifest;
use crate::remote_ingest::{
    CHILD_STDERR_MAX_BYTES, ChildStderr, FFI_INSPECT_LIMITS, LocalCeiling, LocalRefusal,
    LocalSource, RunError, run_local,
};
use crate::text;
use crate::wrapper_manifest::{DEFAULT_BUILD_SCRIPT, ManifestRefusal, WrapperManifest};
use crate::{CliError, PathRole};

/// The most entries one source-tree read lists, across every level, before it is refused.
const TREE_ENTRY_CAP: EntryCap = EntryCap::from_nonzero(NonZeroU32::MIN.saturating_add(65_535));

/// `result` with absence as `None`; every other refusal is the error for `path`.
fn absent_as_none<T>(
    role: PathRole,
    result: Result<T, OpenRefusal>,
    path: &Path,
) -> Result<Option<T>, CliError> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(OpenRefusal::Absent) => Ok(None),
        Err(refusal) => Err(refusal_error(role, path, refusal)),
    }
}

/// `dir` joined with each of `below`.
pub(crate) fn joined(dir: &Path, below: &[&str]) -> PathBuf {
    below
        .iter()
        .fold(dir.to_path_buf(), |path, name| path.join(name))
}

/// Hold the directory `below` spells under `dir`; `None` when a level is absent.
///
/// `dir` itself is opened as named (an empty `dir` is the working directory);
/// every level of `below` is opened without following a link.
///
/// # Errors
/// The [`refusal_error`] of a level that is a link, not a directory, or not
/// openable.
pub fn open_project_dir(
    role: PathRole,
    dir: &Path,
    below: &[&str],
) -> Result<Option<HeldDir>, CliError> {
    absent_as_none(role, open_levels(dir, below), &joined(dir, below))
}

/// `dir` opened as named, then each of `below` from its parent's handle without following a link.
fn open_levels(dir: &Path, below: &[&str]) -> Result<HeldDir, OpenRefusal> {
    let mut level = HeldDir::open_root(dir)?;
    for name in below {
        level = level.child_dir(&EntryName::parse(OsStr::new(name))?)?;
    }
    Ok(level)
}

/// Read the regular file `name` in the held `dir` (at `dir_path`) as UTF-8 within `cap`.
///
/// The open never follows a link and never blocks on a FIFO, and the type is
/// checked on the opened handle; `None` when the entry is absent.
///
/// # Errors
/// The [`refusal_error`] of a link, a non-regular entry, a denied open, a
/// read past `cap`, or a read failure.
pub fn read_held_file(
    role: PathRole,
    dir: &HeldDir,
    dir_path: &Path,
    name: &str,
    cap: ByteCap,
) -> Result<Option<String>, CliError> {
    let read = EntryName::parse(OsStr::new(name))
        .and_then(|entry| dir.open_regular(&entry))
        .and_then(|file| file.read_utf8(cap));
    absent_as_none(role, read, &dir_path.join(name))
}

/// Read the regular file `name` in the directory `below` spells under `dir`.
///
/// `None` when any level, or the file, is absent.
///
/// # Errors
/// As [`open_project_dir`] and [`read_held_file`].
pub fn read_project_file(
    role: PathRole,
    dir: &Path,
    below: &[&str],
    name: &str,
    cap: ByteCap,
) -> Result<Option<String>, CliError> {
    open_project_dir(role, dir, below)?.map_or(Ok(None), |held| {
        read_held_file(role, &held, &joined(dir, below), name, cap)
    })
}

/// What the entry `name` in the held `dir` (at `dir_path`) is, read without following a link.
///
/// `None` when the entry is absent.
///
/// # Errors
/// The [`refusal_error`] of a failure other than absence.
pub fn held_entry_kind(
    role: PathRole,
    dir: &HeldDir,
    dir_path: &Path,
    name: &str,
) -> Result<Option<FileKind>, CliError> {
    EntryName::parse(OsStr::new(name))
        .and_then(|entry| dir.kind_of(&entry))
        .map_err(|refusal| refusal_error(role, &dir_path.join(name), refusal))
}

/// Which entries a [`read_source_tree`] takes.
#[derive(Debug, Clone, Copy)]
pub struct TreeSelect {
    /// Whether a regular file of this name is read.
    pub keep: fn(&OsStr) -> bool,
    /// Whether a directory of this name is walked.
    pub descend: fn(&OsStr) -> bool,
    /// The name of a directory directly under the top that is not walked.
    pub skip_at_top: Option<&'static str>,
}

/// How a [`read_source_tree`] treats an entry it cannot read as source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// Refuse the whole read: a selected link, special file, or unreadable
    /// file or directory is an error, so no source goes unscanned.
    Refuse,
    /// Leave the entry out: the read is advisory and the compiler reports the
    /// entry itself.
    Skip,
}

/// One directory a [`read_source_tree`] still has to list.
enum Level {
    /// The held top of the tree.
    Top(HeldDir),
    /// The subdirectory `name` of an already-listed directory.
    Below(Rc<HeldDir>, EntryName),
}

/// Read every regular file `select` keeps under the held `top` (at `top_path`), sorted by path.
///
/// Every level is opened from its parent's handle without following a link,
/// every file without following a link and without blocking, each read within
/// `cap`, and the listing of the whole tree within one entry budget. Only the
/// directories still being walked stay open. Under [`Unreadable::Refuse`] a
/// link where `select` would read or walk is refused, so a linked directory
/// can never hide source from the read.
///
/// # Errors
/// [`CliError::Io`] when the tree lists more entries than its budget; under
/// [`Unreadable::Refuse`], the [`refusal_error`] of the first selected entry
/// that is a link, not regular, or unreadable.
pub fn read_source_tree(
    role: PathRole,
    top: HeldDir,
    top_path: &Path,
    select: TreeSelect,
    cap: ByteCap,
    unreadable: Unreadable,
) -> Result<Vec<(PathBuf, String)>, CliError> {
    let refused = |path: &Path, refusal: OpenRefusal| -> Result<(), CliError> {
        match unreadable {
            Unreadable::Refuse => Err(refusal_error(role, path, refusal)),
            Unreadable::Skip => Ok(()),
        }
    };
    let mut files: Vec<(PathBuf, String)> = Vec::new();
    let mut listed: u32 = 0;
    let mut pending: Vec<(Level, PathBuf)> = vec![(Level::Top(top), top_path.to_path_buf())];
    while let Some((level, dir_path)) = pending.pop() {
        let at_top = matches!(level, Level::Top(_));
        let opened = match level {
            Level::Top(dir) => Ok(dir),
            Level::Below(parent, name) => parent.child_dir(&name),
        };
        let dir = match opened {
            Ok(dir) => Rc::new(dir),
            Err(refusal) => {
                refused(&dir_path, refusal)?;
                continue;
            }
        };
        let over_budget =
            || refusal_error(role, &dir_path, OpenRefusal::TooManyEntries(TREE_ENTRY_CAP));
        let listing_cap =
            EntryCap::new(TREE_ENTRY_CAP.get().saturating_sub(listed)).ok_or_else(over_budget)?;
        let entries = match dir.entries(listing_cap) {
            Ok(entries) => entries,
            Err(OpenRefusal::TooManyEntries(_)) => return Err(over_budget()),
            Err(refusal) => {
                refused(&dir_path, refusal)?;
                continue;
            }
        };
        listed = listed.saturating_add(u32::try_from(entries.len()).unwrap_or(u32::MAX));
        for (name, kind) in entries {
            let skipped = at_top
                && select
                    .skip_at_top
                    .is_some_and(|skip| name.as_os_str() == OsStr::new(skip));
            let walked = !skipped && (select.descend)(name.as_os_str());
            let kept = (select.keep)(name.as_os_str());
            let path = dir_path.join(name.as_os_str());
            match kind {
                FileKind::Dir if walked => {
                    pending.push((Level::Below(Rc::clone(&dir), name), path));
                }
                FileKind::Regular if kept => {
                    match dir.open_regular(&name).and_then(|file| file.read_utf8(cap)) {
                        Ok(text) => files.push((path, text)),
                        Err(refusal) => refused(&path, refusal)?,
                    }
                }
                FileKind::Symlink if walked || kept => refused(&path, OpenRefusal::Link)?,
                FileKind::Fifo | FileKind::Socket | FileKind::Device | FileKind::Other if kept => {
                    refused(&path, OpenRefusal::NotRegular(kind))?;
                }
                FileKind::Dir
                | FileKind::Regular
                | FileKind::Symlink
                | FileKind::Fifo
                | FileKind::Socket
                | FileKind::Device
                | FileKind::Other => {}
            }
        }
    }
    files.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
    Ok(files)
}

/// Whether `name` is a Rust source file name, in any case: a case-insensitive
/// filesystem loads `x.RS` for `mod x;`.
pub(crate) fn is_rust_source(name: &OsStr) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
}

/// Whether `name` is an Ipê source file name.
fn is_ipe_source(name: &OsStr) -> bool {
    Path::new(name).extension() == Some(OsStr::new("ipe"))
}

/// Every directory is walked.
const fn every_dir(_name: &OsStr) -> bool {
    true
}

/// The Rust a wrapper crate's author wrote: every `.rs` outside the top-level
/// `target/`, whose build output is not reachable from a crate root below the
/// wrapper directory once `#[path]` and `include!` are refused.
const WRAPPER_SOURCES: TreeSelect = TreeSelect {
    keep: is_rust_source,
    descend: every_dir,
    skip_at_top: Some("target"),
};

/// Every `.rs` of a wrapper compiling a crate root in its own directory, where
/// `mod target;` reaches into `target/`.
const WRAPPER_SOURCES_WITH_TARGET: TreeSelect = TreeSelect {
    keep: is_rust_source,
    descend: every_dir,
    skip_at_top: None,
};

/// Every `.ipe` source under a project's `src`.
const IPE_SOURCES: TreeSelect = TreeSelect {
    keep: is_ipe_source,
    descend: every_dir,
    skip_at_top: None,
};

/// Whether a build can link Rust FFI: an installed crate catalog makes its
/// `Rust.*` interfaces reachable from the program.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FfiPresence {
    /// No crate is installed; the program links no foreign code.
    Absent,
    /// At least one crate is installed for the build.
    Present,
}

/// The catalog of the cache in `package`'s own directory, admitted against its `package.ipe`.
///
/// The FFI scope is the parsed manifest's root and nothing else: no directory
/// above or below it is searched, so a cache elsewhere on the path is never
/// read and `package.ipe` is not read again. A build with no manifest has no
/// FFI scope, so its catalog is empty.
///
/// # Errors
/// [`CliError::TrustRefused`] relaying the catalog loader's diagnostic (a
/// tampered or half-written cache is refused, never silently skipped), or
/// refusing a cache entry that fails the owner rule; as
/// [`refuse_sidecar_rust_ffi`]; [`CliError::ProjectRefused`] for a cached crate
/// `package.ipe` does not declare.
fn load_package_catalog(package: Option<&ProjectManifest>) -> Result<Catalog, CliError> {
    let Some(package) = package else {
        return load_catalog(None, &crate::project::RustFfi::default(), Path::new(""));
    };
    let cache = owner_trust::open_cache(&package.root)?;
    if cache.is_some() {
        refuse_sidecar_rust_ffi(&package.root)?;
    }
    load_catalog(cache.as_ref(), &package.rust_ffi, &package.root)
}

/// The crates a project's `package.ipe` admits into its FFI cache.
///
/// A registry crate is admitted by its slug alone; the wrapper crate only
/// when its jailed directory is the `wrapper` the manifest names, so a cached
/// wrapper cannot stand in under a declared registry crate's slug.
struct DeclaredFfi {
    /// The slug of every `rustDependencies` crate.
    slugs: BTreeSet<ipe_ffi::driver::FfiSlug>,
    /// The manifest's `wrapper`, jailed under the project root; `None` when absent or not jailable.
    wrapper: Option<ipe_ffi::pkginfo::JailedWrapperDir>,
}

impl DeclaredFfi {
    /// The admitted set of `rust_ffi`, its wrapper jailed under `project_root`.
    fn of(rust_ffi: &crate::project::RustFfi, project_root: &Path) -> Self {
        let slugs = rust_ffi
            .dependencies
            .keys()
            .filter_map(|name| {
                ipe_ffi::pkginfo::PackageName::parse(name.as_str())
                    .ok()
                    .and_then(|pkg| ipe_ffi::driver::FfiSlug::of(&pkg).ok())
            })
            .collect();
        let wrapper = rust_ffi
            .wrapper
            .as_ref()
            .and_then(|wrapper| wrapper.path().crate_path().jail(project_root).ok());
        Self { slugs, wrapper }
    }

    /// Whether `installed` is a crate this set declares.
    fn admits(&self, installed: &InstalledCrate) -> bool {
        let mut wrappers = installed
            .cargo_deps
            .iter()
            .filter_map(|dep| match dep {
                CargoDep::Wrapper { dir, .. } => Some(dir),
                CargoDep::Registry { .. } => None,
            })
            .peekable();
        if wrappers.peek().is_none() {
            return self.slugs.contains(&installed.slug);
        }
        wrappers.all(|dir| {
            self.wrapper.as_ref() == Some(dir) && dir.package() == &installed.package_name
        })
    }
}

/// The installed-crate catalog of one build, every crate of it admitted against `package.ipe`.
///
/// Fields are private, and a non-empty catalog has two mints: [`load_catalog`]
/// reads a cache directory held open after its owner check, and
/// [`install_registry_deps_for_project`] derives one from the documents it has
/// just validated and written. Preparing over a catalog never opens the cache.
#[derive(Debug, Clone, Default)]
pub struct Catalog {
    crates: Vec<InstalledCrate>,
    /// Where the cache was found: the reported directory of injected
    /// interface modules, never opened.
    hint: PathBuf,
}

impl Catalog {
    /// The installed crates, as read.
    #[must_use]
    pub fn crates(&self) -> &[InstalledCrate] {
        &self.crates
    }
}

/// Read the catalog of the held cache `cache`, every crate admitted against `rust_ffi`; no cache reads as an empty catalog.
///
/// Every catalog read goes through here, from the handle the owner check
/// opened: the cache is never found again by its path. Every cached crate must
/// be one the project's `package.ipe` declares (`rust_ffi`, its wrapper jailed
/// under `project_root`), so a crate left by an old install or planted by hand
/// never injects a `Rust.*` module the manifest does not name.
///
/// # Errors
/// [`CliError::TrustRefused`] relaying the catalog loader's diagnostic (a
/// tampered or half-written cache is refused, never silently skipped);
/// [`CliError::ProjectRefused`] for a cached crate `rust_ffi` does not declare.
pub fn load_catalog(
    cache: Option<&TrustedCache>,
    rust_ffi: &crate::project::RustFfi,
    project_root: &Path,
) -> Result<Catalog, CliError> {
    let Some(cache) = cache else {
        return Ok(Catalog::default());
    };
    let crates = ipe_ffi::driver::load_catalog_from(cache)?;
    admitted_catalog(crates, rust_ffi, project_root, cache.path())
}

/// The catalog of `crates`, held in `cache_dir`, every one a crate `rust_ffi` declares.
///
/// # Errors
/// [`CliError::ProjectRefused`] for a crate `rust_ffi` does not declare.
fn admitted_catalog(
    crates: Vec<InstalledCrate>,
    rust_ffi: &crate::project::RustFfi,
    project_root: &Path,
    cache_dir: &Path,
) -> Result<Catalog, CliError> {
    let declared = DeclaredFfi::of(rust_ffi, project_root);
    if let Some(undeclared) = crates.iter().find(|c| !declared.admits(c)) {
        return Err(CliError::ProjectRefused(
            text::msg::ffi_cache_crate_undeclared(&undeclared.slug, &cache_dir.display()),
        ));
    }
    Ok(Catalog {
        crates,
        hint: cache_dir.to_path_buf(),
    })
}

/// Inject each installed crate's interface module into the build's source
/// map, returning the set of injected module paths (they earn
/// [`ipe_canon::ModuleOrigin::FfiInterface`] at input creation).
///
/// # Errors
/// [`FfiPrepError::ModuleClaimed`] when a project module already claims an
/// installed crate's `Rust.*` module path.
pub fn inject_interfaces(
    sources: &mut BTreeMap<Vec<String>, (PathBuf, String)>,
    catalog: &[InstalledCrate],
    cache_root_hint: &Path,
) -> Result<BTreeSet<Vec<String>>, FfiPrepError> {
    let mut injected = BTreeSet::new();
    for c in catalog {
        let mod_path: Vec<String> = c.module_name.split('.').map(str::to_owned).collect();
        if sources.contains_key(&mod_path) {
            return Err(FfiPrepError::ModuleClaimed {
                module: c.module_name.clone(),
                slug: c.slug.to_string(),
            });
        }
        let pseudo_path = cache_root_hint.join(format!("{}.ipe", c.slug));
        sources.insert(mod_path.clone(), (pseudo_path, c.interface_source.clone()));
        injected.insert(mod_path);
    }
    Ok(injected)
}

/// The backend emission inputs with the one dependency table they were sealed against.
///
/// Later growth of the wrapper module (the asserted shims) re-seals against
/// this same table, so one catalog is merged exactly once.
pub struct AssembledEmit {
    /// The backend emission inputs.
    pub emit: ipe_backend_rust::FfiEmit,
    /// The merged `[dependencies]` table the emit renders and was sealed against.
    merged: MergedDeps,
}

/// Assemble the backend emission inputs from the catalog: the merged
/// module-qualified opaque-type map, the de-duplicated pinned dep lines, and
/// the combined `src/ffi.rs` (one `pub mod <slug>` per crate).
///
/// # Errors
/// [`FfiPrepError::SlugCollision`] when two installed crates share one module
/// slug, so their `pub mod <slug>` would collide;
/// [`FfiPrepError::DefineOpaqueCollision`] when a define type and an opaque
/// type of one crate share a name; [`FfiPrepError::DependencyMerge`] when two
/// installed crates pin the SAME dependency name to versions that cannot share
/// one line, or bind one dependency name to two different sources (a registry
/// pin and a wrapper path, or two wrapper paths);
/// [`FfiPrepError::CatalogSeal`] when emitted code names the path root of a
/// dependency left out of `[dependencies]` — an unbuildable crate refused here
/// rather than discovered by `cargo`; [`FfiPrepError::TransparentWithoutShape`]
/// when a binding names a transparent shape the catalog does not carry.
pub fn assemble_emit(catalog: &[InstalledCrate]) -> Result<Option<AssembledEmit>, FfiPrepError> {
    if catalog.is_empty() {
        return Ok(None);
    }
    let mut slug_holders: BTreeMap<&ipe_ffi::driver::FfiSlug, &InstalledCrate> = BTreeMap::new();
    for c in catalog {
        if let Some(first) = slug_holders.insert(&c.slug, c) {
            return Err(FfiPrepError::SlugCollision {
                slug: c.slug.to_string(),
                first: crate_label(first),
                second: crate_label(c),
            });
        }
    }
    let mut foreign_types: BTreeMap<String, String> = BTreeMap::new();
    let mut wrapper_glue: BTreeMap<String, ipe_backend_rust::FfiWrapperGlue> = BTreeMap::new();
    let mut bindings_source = String::from(
        "//! Foreign-crate FFI wrappers — one module per installed crate.\n\
         //! Generated from the project's `.ipe/cache/ffi/rust` artifacts.\n",
    );
    for c in catalog {
        for (name, path) in &c.opaque_types {
            foreign_types.insert(format!("{}.{name}", c.module_name), path.clone());
        }
        assemble_wrapper_glue(c, &mut wrapper_glue)?;
        // A `[rust.define.struct/enum]` type is DEFINED in the emitted
        // `_bindings.rs` (wrapped `pub mod <slug> { … } pub use <slug>::*;` in
        // `src/ffi.rs`), so it resolves at the crate-absolute path
        // `crate::ffi::<slug>::<Name>` — never an external `::crate::Path`, and
        // never the bare `<Name>` glob (the `pub use` re-exports inside
        // `src/ffi.rs`, but the backend renders the foreign-type path into the
        // app's MAIN module tree, where only a crate-absolute path resolves).
        for name in &c.define_types {
            let key = format!("{}.{name}", c.module_name);
            // A define type sharing a name with an inspected opaque of the same
            // crate would silently overwrite the other's path (a wrong Rust type
            // the SEAL would then compile against). Fail closed — the author must
            // rename one; the two nominals are genuinely different Rust types.
            if foreign_types.contains_key(&key) {
                return Err(FfiPrepError::DefineOpaqueCollision {
                    slug: c.slug.to_string(),
                    name: name.clone(),
                });
            }
            foreign_types.insert(key, format!("crate::ffi::{}::{name}", c.slug));
        }
        bindings_source.push('\n');
        bindings_source.push_str(&ipe_intern::ffi_package_module(
            &c.slug.to_string(),
            &c.bindings_source,
        ));
    }
    let merged = merge_catalog_deps(catalog).map_err(FfiPrepError::DependencyMerge)?;
    let dep_lines: Vec<String> = merged
        .declared
        .values()
        .map(|dep| dep.to_cargo_dep().render())
        .collect();
    let dep_idents = merged
        .declared
        .keys()
        .map(|key| (key.clone(), declared_lib_idents(catalog, key)))
        .collect();
    let emit = ipe_backend_rust::FfiEmit {
        foreign_types,
        dep_lines,
        dep_idents,
        bindings_source,
        interface_modules: catalog.iter().map(|c| c.module_name.clone()).collect(),
        wrapper_glue,
    };
    seal_dependency_references(catalog, &merged, &emit).map_err(FfiPrepError::CatalogSeal)?;
    Ok(Some(AssembledEmit { emit, merged }))
}

/// Every Rust lib identifier a member of `catalog` resolved for the declared
/// dependency `key`: a member's own lib identifier when `key` is its package,
/// and each identifier a member's inspection recorded for `key`.
fn declared_lib_idents(catalog: &[InstalledCrate], key: &str) -> BTreeSet<String> {
    catalog
        .iter()
        .filter_map(|c| {
            if c.package_name.as_str() == key {
                c.lib_ident()
            } else {
                c.dep_idents.get(key).cloned()
            }
        })
        .map(|ident| ident.as_str().to_owned())
        .collect()
}

/// Refuse a wrapper crate `catalog` binds by path that is no longer the directory below `root`.
///
/// A wrapper's `path` dependency is proven inside the project when the
/// catalog is read. Between that read and the emit, a wrapper level swapped
/// for a link, or the project renamed away and replaced, would make the path
/// the emitted `Cargo.toml` binds name another tree; so at the emit each
/// wrapper is proven to be the directory reached through the root's own
/// handle.
///
/// This is a check-then-cargo window, not a hold: cargo later resolves the
/// emitted `path = ...` by name. A co-tenant able to write a level of the
/// wrapper's path can rename the wrapper directory and plant another tree
/// after this check and before cargo resolves the path, and that tree is
/// built. The structural close copies the wrapper through a held handle into
/// the output directory and binds the copy, a separate design.
///
/// # Errors
/// [`CliError::TrustRefused`] naming the first wrapper that is not;
/// [`CliError::Io`] when a level cannot be opened or stat'd.
pub fn hold_wrapper_deps(
    root: &crate::project_root::ProjectRoot,
    catalog: &[InstalledCrate],
) -> Result<(), CliError> {
    for dep in catalog.iter().flat_map(|c| &c.cargo_deps) {
        if let CargoDep::Wrapper { dir, .. } = dep
            && !root.holds_wrapper(Path::new(dir.as_str()))?
        {
            return Err(CliError::TrustRefused(
                owner_trust::TrustRefusal::FfiWrapperMoved {
                    package: dir.package().as_str().to_owned(),
                    path: PathBuf::from(dir.as_str()),
                },
            ));
        }
    }
    Ok(())
}

/// The name a refusal shows for `c`: its package name.
fn crate_label(c: &InstalledCrate) -> String {
    c.package_name.as_str().to_owned()
}

/// Every refusal FFI prep returns, one variant per cause.
///
/// It reaches [`CliError`] only as [`CliError::FfiPrep`], so a consumer (the
/// LSP's load classifier) decides each cause's handling from its type, never
/// from message text.
#[derive(Debug, PartialEq, Eq)]
pub enum FfiPrepError {
    /// A project module already claims an installed crate's interface module path.
    ModuleClaimed { module: String, slug: String },
    /// A project module already occupies the reserved asserted module path.
    ReservedModuleExists,
    /// The shims appended for asserted calls name a crate the table leaves out.
    AssertedShimSeal(SealRefusal),
    /// Two installed crates share one module slug.
    SlugCollision {
        slug: String,
        first: String,
        second: String,
    },
    /// A define type and an opaque type share one name in one crate.
    DefineOpaqueCollision { slug: String, name: String },
    /// The merged `[dependencies]` table cannot be built.
    DependencyMerge(MergeRefusal),
    /// Emitted catalog code names a dependency the table leaves out.
    CatalogSeal(SealRefusal),
    /// A binding references a transparent shape the catalog does not carry.
    TransparentWithoutShape {
        slug: String,
        name: String,
        binding: String,
    },
    /// Asserted calls validated, yet the assembled emit is empty (an internal invariant).
    AssertedWithoutCatalog,
}

/// Why the catalog's dependencies cannot merge into one `[dependencies]` table.
#[derive(Debug, PartialEq, Eq)]
pub enum MergeRefusal {
    /// Two members pin one package to versions no single line satisfies, and
    /// the package is not provably a transitive dependency Cargo may resolve.
    PinConflict {
        name: String,
        first: String,
        second: String,
    },
    /// Two members bind one package to different sources (a registry pin and a
    /// wrapper path, or two wrapper paths); one key admits exactly one source.
    SourceConflict {
        name: String,
        first: String,
        second: String,
    },
}

/// Why an emitted text cannot be sealed against the merged dependency table.
#[derive(Debug, PartialEq, Eq)]
pub enum SealRefusal {
    /// Emitted code names the path root of a package left out of
    /// `[dependencies]`, so `cargo` could not resolve it.
    DroppedTransitive {
        package: String,
        ident: String,
        site: String,
    },
    /// Emitted code names a lib identifier two declared packages both build,
    /// so `cargo` could not tell which crate the path means.
    SharedLibIdent {
        ident: String,
        first: String,
        second: String,
        site: String,
    },
    /// An emitted text does not lex as Rust, so the crates it names are unknown.
    Unlexable { site: String },
}

impl FfiPrepError {
    /// The catalog message this refusal renders as.
    fn message(&self) -> text::Message {
        match self {
            Self::ModuleClaimed { module, slug } => text::msg::ffi_module_clash(module, slug),
            Self::ReservedModuleExists => {
                text::msg::ffi_reserved_module_exists(&ipe_canon::asserted::ASSERTED_MODULE)
            }
            Self::AssertedShimSeal(refusal) | Self::CatalogSeal(refusal) => refusal.message(),
            Self::SlugCollision {
                slug,
                first,
                second,
            } => text::msg::ffi_slug_collision(slug, first, second),
            Self::DefineOpaqueCollision { slug, name } => {
                text::msg::ffi_define_opaque_collision(slug, name)
            }
            Self::DependencyMerge(refusal) => refusal.message(),
            Self::TransparentWithoutShape {
                slug,
                name,
                binding,
            } => text::msg::ffi_transparent_without_shape(slug, name, binding),
            Self::AssertedWithoutCatalog => text::msg::ffi_asserted_empty_catalog(),
        }
    }
}

impl std::fmt::Display for FfiPrepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message())
    }
}

impl MergeRefusal {
    /// The catalog message naming the conflicting dependency and its two sources.
    fn message(&self) -> text::Message {
        match self {
            Self::PinConflict {
                name,
                first,
                second,
            } => text::msg::ffi_dependency_pin_conflict(name, first, second),
            Self::SourceConflict {
                name,
                first,
                second,
            } => text::msg::ffi_dependency_source_conflict(name, first, second),
        }
    }
}

impl SealRefusal {
    /// The catalog message naming the offending site.
    fn message(&self) -> text::Message {
        match self {
            Self::DroppedTransitive {
                package,
                ident,
                site,
            } => text::msg::ffi_dropped_transitive(package, ident, site),
            Self::SharedLibIdent {
                ident,
                first,
                second,
                site,
            } => text::msg::ffi_shared_lib_ident(ident, first, second, site),
            Self::Unlexable { site } => text::msg::ffi_emit_unlexable(site),
        }
    }
}

impl From<FfiPrepError> for CliError {
    fn from(refusal: FfiPrepError) -> Self {
        Self::FfiPrep(Box::new(refusal))
    }
}

/// The dependencies a version disagreement may defer to Cargo instead of refusing.
///
/// Built from typed inspection facts only: a dependency qualifies when no
/// member is that dependency (a direct crate is pinned exactly or refused) and
/// the dependency's Rust lib identifier is known (so a later drop can be
/// checked against emitted paths).
struct DeferrableDeps<'a> {
    direct: BTreeSet<&'a str>,
    identified: BTreeSet<&'a str>,
}

impl<'a> DeferrableDeps<'a> {
    fn of(catalog: &'a [InstalledCrate]) -> Self {
        Self {
            direct: catalog.iter().map(|c| c.package_name.as_str()).collect(),
            identified: catalog
                .iter()
                .flat_map(|c| c.dep_idents.keys())
                .map(String::as_str)
                .collect(),
        }
    }

    fn admits(&self, name: &str) -> bool {
        !self.direct.contains(name) && self.identified.contains(name)
    }
}

/// Refuse an emit whose code names a dependency the `[dependencies]` table
/// leaves out.
///
/// The two tables that must agree are the path roots emitted code names and the
/// lib identifiers of the declared packages, both taken from the one merge rule
/// [`merge_catalog_deps`] that also renders `[dependencies]`. A package some
/// member lists but the merged table dropped (a transitive whose versions
/// disagree) has no line; any `::<ident>::` still rooted at it would be `ipe`-accepted and
/// then fail `cargo` with an unresolved crate. Likewise an ident two declared
/// packages both build is ambiguous to `cargo`, so any path rooted at it is
/// refused. Every emitted text is scanned:
/// the wrapper module (including shims appended after assembly), the opaque
/// and define type paths, and the transparent conversion paths. An ident a
/// declared package also answers to stays resolvable and is not refused.
///
/// # Errors
///
/// [`SealRefusal::DroppedTransitive`] or [`SealRefusal::SharedLibIdent`]
/// naming the first offending site, or [`SealRefusal::Unlexable`] for a text
/// whose references are unknown.
fn seal_dependency_references(
    catalog: &[InstalledCrate],
    merged: &MergedDeps,
    emit: &ipe_backend_rust::FfiEmit,
) -> Result<(), SealRefusal> {
    let all_idents = || catalog.iter().flat_map(|c| &c.dep_idents);
    // ident → every declared package building it: each member's own lib
    // ident, and each listed dependency the table declares.
    let mut builders: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    for (name, ident) in all_idents().filter(|(name, _)| merged.declared.contains_key(*name)) {
        builders
            .entry(ident.as_str().to_owned())
            .or_default()
            .insert(name.as_str());
    }
    for c in catalog {
        if let Some(ident) = c.lib_ident() {
            builders
                .entry(ident.as_str().to_owned())
                .or_default()
                .insert(c.package_name.as_str());
        }
    }
    let declared_idents: BTreeSet<&str> = builders.keys().map(String::as_str).collect();
    // ident → its first two builders, for every ident more than one builds.
    let shared: BTreeMap<&str, (&str, &str)> = builders
        .iter()
        .filter_map(|(ident, names)| {
            let mut names = names.iter();
            Some((ident.as_str(), (*names.next()?, *names.next()?)))
        })
        .collect();
    // ident → package, for every listed package the table dropped.
    let dropped: BTreeMap<&str, &str> = all_idents()
        .filter(|(name, ident)| {
            merged.unpinned.contains(*name) && !declared_idents.contains(ident.as_str())
        })
        .map(|(name, ident)| (ident.as_str(), name.as_str()))
        .collect();
    if dropped.is_empty() && shared.is_empty() {
        return Ok(());
    }
    let glue_sites = emit.wrapper_glue.iter().flat_map(|(wrapper, glue)| {
        glue.params
            .iter()
            .flatten()
            .chain(glue.result.iter().map(|r| &r.ty))
            .map(move |ty| (wrapper.as_str(), glue_rust_path(ty)))
    });
    let sites = std::iter::once(("src/ffi.rs", emit.bindings_source.as_str()))
        .chain(
            emit.foreign_types
                .iter()
                .map(|(key, path)| (key.as_str(), path.as_str())),
        )
        .chain(glue_sites);
    for (site, text) in sites {
        let refs = ipe_backend_rust::crate_refs::crate_references(text).map_err(|_| {
            SealRefusal::Unlexable {
                site: site.to_owned(),
            }
        })?;
        if let Some((ident, package)) = dropped.iter().find(|(ident, _)| refs.contains(**ident)) {
            return Err(SealRefusal::DroppedTransitive {
                package: (*package).to_owned(),
                ident: (*ident).to_owned(),
                site: site.to_owned(),
            });
        }
        if let Some((ident, (first, second))) =
            shared.iter().find(|(ident, _)| refs.contains(**ident))
        {
            return Err(SealRefusal::SharedLibIdent {
                ident: (*ident).to_owned(),
                first: (*first).to_owned(),
                second: (*second).to_owned(),
                site: site.to_owned(),
            });
        }
    }
    Ok(())
}

/// The foreign path one transparent conversion names.
fn glue_rust_path(ty: &ipe_backend_rust::FfiGlueType) -> &str {
    match ty {
        ipe_backend_rust::FfiGlueType::Record { rust_path, .. }
        | ipe_backend_rust::FfiGlueType::Union { rust_path, .. } => rust_path,
    }
}

/// Assemble one crate's per-wrapper transparent conversion glue from the
/// interface's structured positions + the crate's transparent shapes.
///
/// A referenced shape missing from the catalog is an internal invariant
/// violation (the interface derived both), refused rather than emitted as a
/// seam whose two sides disagree.
///
/// # Errors
/// [`FfiPrepError::TransparentWithoutShape`] naming the crate, binding, and
/// missing shape.
fn assemble_wrapper_glue(
    c: &InstalledCrate,
    wrapper_glue: &mut BTreeMap<String, ipe_backend_rust::FfiWrapperGlue>,
) -> Result<(), FfiPrepError> {
    for b in &c.bindings {
        if b.transparent_params.is_none() && b.transparent_result.is_none() {
            continue;
        }
        let glue_ty = |name: &str| -> Result<ipe_backend_rust::FfiGlueType, FfiPrepError> {
            let t = c.transparent_types.get(name).ok_or_else(|| {
                FfiPrepError::TransparentWithoutShape {
                    slug: c.slug.to_string(),
                    name: name.to_owned(),
                    binding: b.ref_name.clone(),
                }
            })?;
            Ok(glue_type_of(&c.module_name, c.slug.as_str(), t))
        };
        let mut params = Vec::with_capacity(b.transparent_params.slots().len());
        for p in b.transparent_params.slots() {
            params.push(match p {
                None => None,
                Some(name) => Some(glue_ty(name)?),
            });
        }
        let result = match &b.transparent_result {
            None => None,
            Some(r) => Some(ipe_backend_rust::FfiResultGlue {
                in_result: r.in_result,
                ty: glue_ty(&r.type_name)?,
            }),
        };
        wrapper_glue.insert(
            b.wrapper_ident.clone(),
            ipe_backend_rust::FfiWrapperGlue { params, result },
        );
    }
    Ok(())
}

/// One transparent shape in the backend's glue vocabulary. An imported crate
/// type's path absolutizes with a leading `::` (the wrapper spelling); a
/// define-defined type carries the BARE nominal (the define convention — the
/// import classification refuses bare paths) and resolves crate-locally at
/// `crate::ffi::<slug>::<Name>`, where its `_bindings.rs` definition lives.
/// The union's app-side identity is the interface module + nominal, resolved
/// by the backend against the enum the lowerer emitted.
fn glue_type_of(
    module_name: &str,
    slug: &str,
    t: &ipe_ffi::transparency::TransparentType,
) -> ipe_backend_rust::FfiGlueType {
    use ipe_ffi::transparency::{ForeignVariantPayload, TransparentType};
    let absolutize = |p: &str| -> String {
        if p.contains("::") {
            format!("::{}", p.trim_start_matches(':'))
        } else {
            format!("crate::ffi::{slug}::{p}")
        }
    };
    match t {
        TransparentType::Struct {
            rust_path, fields, ..
        } => ipe_backend_rust::FfiGlueType::Record {
            rust_path: absolutize(rust_path.as_str()),
            fields: fields.iter().map(|f| f.name.as_str().to_owned()).collect(),
        },
        TransparentType::Enum {
            name,
            rust_path,
            variants,
        } => ipe_backend_rust::FfiGlueType::Union {
            module: module_name.split('.').map(str::to_owned).collect(),
            name: name.as_str().to_owned(),
            rust_path: absolutize(rust_path.as_str()),
            variants: variants
                .iter()
                .map(|v| ipe_backend_rust::FfiGlueVariant {
                    name: v.name.as_str().to_owned(),
                    payload: match &v.payload {
                        ForeignVariantPayload::Unit => ipe_backend_rust::FfiGluePayload::Unit,
                        ForeignVariantPayload::Tuple(cs) => {
                            ipe_backend_rust::FfiGluePayload::Tuple(cs.len())
                        }
                        ForeignVariantPayload::Struct(ms) => {
                            ipe_backend_rust::FfiGluePayload::Struct(
                                ms.iter().map(|m| m.name.as_str().to_owned()).collect(),
                            )
                        }
                    },
                })
                .collect(),
        },
    }
}

/// The source one merged `[dependencies]` entry binds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum MergedSource {
    /// A registry crate pinned to one exact version.
    Registry(ipe_ffi::pkginfo::CrateVersion),
    /// A wrapper crate bound by its jailed directory.
    Wrapper(ipe_ffi::pkginfo::JailedWrapperDir),
}

impl MergedSource {
    /// The source as it appears in a conflict message.
    fn describe(&self) -> String {
        match self {
            Self::Registry(version) => format!("version ={}", version.as_str()),
            Self::Wrapper(dir) => format!("path {}", dir.as_str()),
        }
    }
}

/// One merged `[dependencies]` entry: its key, source, and the union of every
/// member's requested features (Cargo unifies features additively).
struct MergedDep {
    name: ipe_ffi::pkginfo::PackageName,
    source: MergedSource,
    features: BTreeSet<FeatureName>,
}

impl MergedDep {
    /// Split a typed entry into its merge parts.
    fn of(dep: &CargoDep) -> Self {
        let (source, features) = match dep {
            CargoDep::Registry {
                version, features, ..
            } => (MergedSource::Registry(version.clone()), features),
            CargoDep::Wrapper { dir, features } => (MergedSource::Wrapper(dir.clone()), features),
        };
        Self {
            name: dep.name().clone(),
            source,
            features: features.iter().cloned().collect(),
        }
    }

    /// The typed entry, features in sorted order, for the single renderer.
    fn to_cargo_dep(&self) -> CargoDep {
        let features = self.features.iter().cloned().collect();
        match &self.source {
            MergedSource::Registry(version) => CargoDep::Registry {
                name: self.name.clone(),
                version: version.clone(),
                features,
            },
            MergedSource::Wrapper(dir) => CargoDep::Wrapper {
                dir: dir.clone(),
                features,
            },
        }
    }
}

/// The manifest-wide dependency table: the declared entries by key, and the
/// transitive packages dropped for Cargo to resolve.
struct MergedDeps {
    declared: BTreeMap<String, MergedDep>,
    unpinned: BTreeSet<String>,
}

/// Merge every member's typed dependencies into one manifest-wide table.
///
/// # Errors
/// The first [`MergeRefusal`] of [`merge_cargo_dep`].
fn merge_catalog_deps(catalog: &[InstalledCrate]) -> Result<MergedDeps, MergeRefusal> {
    let deferrable = DeferrableDeps::of(catalog);
    let mut merged = MergedDeps {
        declared: BTreeMap::new(),
        unpinned: BTreeSet::new(),
    };
    for dep in catalog.iter().flat_map(|c| &c.cargo_deps) {
        merge_cargo_dep(dep, &deferrable, &mut merged)?;
    }
    Ok(merged)
}

/// Merge one member's typed dependency into the manifest-wide set.
///
/// Same source: features union. Two registry versions of a package
/// [`DeferrableDeps`] admits: dropped and recorded as unpinned, left to Cargo's
/// own resolution — no single pin is provably acceptable to every
/// intermediate crate's unrecorded requirement, and the dropped package is
/// then undeclared, so [`seal_dependency_references`] refuses any emitted path
/// still rooted at it. Two registry versions of any other package (a direct
/// crate, or a package whose lib ident no member resolved): refused. Any disagreement
/// involving a wrapper path (a registry pin against a path, two different
/// paths, or a path named like a dropped transitive): refused, since exactly
/// one source can back a dependency key.
///
/// # Errors
/// [`MergeRefusal::PinConflict`] or [`MergeRefusal::SourceConflict`].
fn merge_cargo_dep(
    dep: &CargoDep,
    deferrable: &DeferrableDeps<'_>,
    merged: &mut MergedDeps,
) -> Result<(), MergeRefusal> {
    let incoming = MergedDep::of(dep);
    let key = incoming.name.as_str().to_owned();
    if merged.unpinned.contains(&key) {
        return match incoming.source {
            MergedSource::Registry(_) => Ok(()),
            MergedSource::Wrapper(_) => Err(MergeRefusal::SourceConflict {
                first: "an unpinned registry dependency".to_owned(),
                second: incoming.source.describe(),
                name: key,
            }),
        };
    }
    let Some(prev) = merged.declared.get_mut(&key) else {
        merged.declared.insert(key, incoming);
        return Ok(());
    };
    if prev.source == incoming.source {
        prev.features.extend(incoming.features);
        return Ok(());
    }
    match (&prev.source, &incoming.source) {
        (MergedSource::Registry(a), MergedSource::Registry(b)) => {
            if !deferrable.admits(&key) {
                return Err(MergeRefusal::PinConflict {
                    first: a.as_str().to_owned(),
                    second: b.as_str().to_owned(),
                    name: key,
                });
            }
            merged.declared.remove(&key);
            merged.unpinned.insert(key);
            Ok(())
        }
        (MergedSource::Wrapper(_), MergedSource::Wrapper(_) | MergedSource::Registry(_))
        | (MergedSource::Registry(_), MergedSource::Wrapper(_)) => {
            Err(MergeRefusal::SourceConflict {
                first: prev.source.describe(),
                second: incoming.source.describe(),
                name: key,
            })
        }
    }
}

/// All FFI seam outputs produced from a single project-scoped catalog load.
///
/// Returned by [`prepare_ffi`]; consumed by the build pipeline, `ipe dev watch`,
/// and `ipe lsp` so all three go through exactly the same injection steps.
pub struct FfiPrep {
    /// The parsed per-crate entries — used to assemble [`ipe_backend_rust::FfiEmit`].
    pub catalog: Vec<InstalledCrate>,
    /// Cross-crate foreign-type nominal unification decisions (one Ipê home
    /// per foreign type) applied to the catalog before injection.
    pub unify: ipe_ffi::unify::UnifyReport,
    /// The module paths injected into the source map (earn
    /// `ModuleOrigin::FfiInterface` at [`crate::create_source_root`]).
    pub injected: BTreeSet<Vec<String>>,
    /// The assembled backend emission inputs, or `None` when no crates are
    /// installed. Mirrors the `ffi_emit` local in `run_build_inner`.
    pub emit: Option<ipe_backend_rust::FfiEmit>,
}

/// Load `package`'s catalog, then [`prepare`] `sources` over it.
///
/// `package` is the parsed `package.ipe` governing the build, `None` for a
/// build with no manifest, which links no foreign code.
///
/// # Errors
/// As [`load_package_catalog`] and [`prepare`].
pub fn prepare_ffi(
    sources: &mut BTreeMap<Vec<String>, (PathBuf, String)>,
    package: Option<&ProjectManifest>,
) -> Result<FfiPrep, CliError> {
    prepare(sources, &load_package_catalog(package)?)
}

/// Inject and assemble the FFI seam of `sources` over `catalog`.
///
/// The one seam every compilation path (build, `ipe dev watch`, `ipe lsp`)
/// goes through: reserved-name check, nominal unification, asserted-call
/// scan, interface injection and emit assembly, in that order. `sources`
/// is mutated in place: one `Rust.<Crate>` interface module is inserted per
/// installed crate. The cache is never opened here.
///
/// # Errors
/// [`CliError`] when an installed crate claims a reserved name, two
/// installed crates pin the same dependency to conflicting version lines, or
/// emitted code names a dependency the manifest leaves out.
pub fn prepare(
    sources: &mut BTreeMap<Vec<String>, (PathBuf, String)>,
    catalog: &Catalog,
) -> Result<FfiPrep, CliError> {
    let cache_hint = catalog.hint.as_path();
    let mut catalog = catalog.crates.clone();
    // The asserted-call classifications lean on two unforgeable names: the
    // `Rust.Ffi` module and the `ipe_asserted_` wrapper prefix. No installed
    // crate may claim either — refused at load, before anything is injected.
    for c in &catalog {
        if c.module_name == ipe_canon::asserted::ASSERTED_MODULE {
            return Err(CliError::TrustRefused(
                owner_trust::TrustRefusal::FfiReservedModule {
                    slug: c.slug.to_string(),
                },
            ));
        }
        if let Some(ident) = c
            .wrapper_idents
            .iter()
            .find(|w| w.starts_with(ipe_canon::asserted::ASSERTED_WRAPPER_PREFIX))
        {
            return Err(CliError::TrustRefused(
                owner_trust::TrustRefusal::FfiReservedWrapperPrefix {
                    slug: c.slug.to_string(),
                    ident: ident.clone(),
                },
            ));
        }
    }
    // One Ipê home per foreign type: collapse same-defining-path nominals
    // across the catalog BEFORE injection, so every injected signature and
    // the assembled `foreign_types` map agree on one nominal per type.
    let unify = ipe_ffi::unify::unify_foreign_nominals(&mut catalog);
    // Scan for asserted calls BEFORE interface injection, while `sources`
    // holds only project (and stdlib) modules.
    let ScannedFfi { asserted, consts } = scan_asserted(sources, &catalog, &unify)?;
    let mut injected = inject_interfaces(sources, &catalog, cache_hint)?;
    let mut assembled = assemble_emit(&catalog)?;
    if !asserted.is_empty() || !consts.is_empty() {
        let mod_path: Vec<String> = ipe_canon::asserted::ASSERTED_MODULE
            .split('.')
            .map(str::to_owned)
            .collect();
        if sources.contains_key(&mod_path) {
            return Err(FfiPrepError::ReservedModuleExists.into());
        }
        let iface = ipe_ffi::asserted::render_asserted_interface(&asserted, &consts);
        sources.insert(mod_path.clone(), (cache_hint.join("Rust.Ffi.ipe"), iface));
        injected.insert(mod_path);
        // `validate` proved every target crate is installed, so the catalog —
        // and therefore the assembled emit — is non-empty here.
        let Some(a) = assembled.as_mut() else {
            return Err(FfiPrepError::AssertedWithoutCatalog.into());
        };
        a.emit
            .interface_modules
            .push(ipe_canon::asserted::ASSERTED_MODULE.to_owned());
        append_asserted_shims(&catalog, a, &asserted, &consts)?;
    }
    Ok(FfiPrep {
        catalog,
        unify,
        injected,
        emit: assembled.map(|a| a.emit),
    })
}

/// Append the asserted-call and asserted-const shims to the wrapper module.
///
/// The shims name crates too, so the grown module is re-checked against the
/// dependency table before it can reach the backend.
///
/// The re-check reads the table the emit was assembled and sealed against,
/// never a second merge of the catalog.
///
/// # Errors
///
/// [`FfiPrepError::AssertedShimSeal`] when a shim names a crate the table
/// leaves out.
fn append_asserted_shims(
    catalog: &[InstalledCrate],
    assembled: &mut AssembledEmit,
    asserted: &[ipe_ffi::asserted::AssertedSpec],
    consts: &[ipe_ffi::asserted::ConstSpec],
) -> Result<(), FfiPrepError> {
    let AssembledEmit { emit, merged } = assembled;
    if !asserted.is_empty() {
        emit.bindings_source.push('\n');
        emit.bindings_source
            .push_str(&ipe_ffi::asserted::emit_asserted_shims(asserted));
    }
    if !consts.is_empty() {
        emit.bindings_source.push('\n');
        emit.bindings_source
            .push_str(&ipe_ffi::asserted::emit_const_shims(consts));
    }
    seal_dependency_references(catalog, merged, emit).map_err(FfiPrepError::AssertedShimSeal)
}

/// The two native-binding surfaces one scan pass produces: forwarder calls
/// (`Rust.fn` / `Rust.Ffi.call`) and bare-scalar constant reads (`Rust.const`).
/// A single pass over the modules yields both — splitting the scan would
/// re-parse every module.
struct ScannedFfi {
    asserted: Vec<ipe_ffi::asserted::AssertedSpec>,
    consts: Vec<ipe_ffi::asserted::ConstSpec>,
}

/// Scan every project source module for asserted-call sites
/// (`Rust.Ffi.call "<path>"`) and validate each against the installed-crate
/// catalog, deduplicating identical assertions.
///
/// Each module's carriers are classified against the catalog, the unify
/// report's demotion edges (the home of a re-exported opaque), and the type
/// names that module declares itself.
///
/// A module that fails to parse is skipped here: it cannot carry a working
/// asserted call, and the compile pipeline reports the parse error with full
/// context moments later.
///
/// # Errors
/// [`CliError::Pipeline`], span-attributed in the user file: IPE-N0038 for a
/// malformed site, IPE-F4414 for a refused assertion.
fn scan_asserted(
    sources: &BTreeMap<Vec<String>, (PathBuf, String)>,
    catalog: &[InstalledCrate],
    unify: &ipe_ffi::unify::UnifyReport,
) -> Result<ScannedFfi, CliError> {
    let mut specs = Vec::new();
    let mut const_specs = Vec::new();
    for (file, text) in sources.values() {
        // Cheap pre-filter: skip a module that spells no native-binding surface
        // before the parse. `scan_module` is the authoritative classifier; this
        // only avoids parsing modules that cannot carry one.
        if !text.contains("Rust.Ffi.call")
            && !text.contains("Rust.fn")
            && !text.contains("Rust.const")
        {
            continue;
        }
        let mut interner = ipe_intern::Interner::new();
        let Ok(module) = ipe_parse::parse_module(text, &mut interner) else {
            continue;
        };
        let ipe_canon::asserted::AssertedScan { uses, local_types } =
            ipe_canon::asserted::scan_module(&module, &interner).map_err(|diag| {
                CliError::Pipeline {
                    file: file.clone(),
                    src: text.clone(),
                    diag: Box::new(diag),
                }
            })?;
        let scope = ipe_ffi::asserted::CarrierScope::new(catalog, unify, &local_types);
        for u in uses {
            // A native constant reads a bare scalar; every other surface is a
            // forwarder. The classifier carried on the use routes the two.
            let site = ipe_ffi::asserted::AssertedSite::new(file.clone(), u.span, text);
            if matches!(u.callee, ipe_canon::asserted::AssertedCallee::RustConst) {
                let spec = ipe_ffi::asserted::validate_const(
                    site,
                    u.path,
                    &u.annotation,
                    &interner,
                    &scope,
                )
                .map_err(|refusal| asserted_refused(sources, refusal))?;
                const_specs.push(spec);
            } else {
                let spec =
                    ipe_ffi::asserted::validate(site, u.path, &u.annotation, &interner, &scope)
                        .map_err(|refusal| asserted_refused(sources, refusal))?;
                specs.push(spec);
            }
        }
    }
    let asserted =
        ipe_ffi::asserted::dedupe(specs).map_err(|refusal| asserted_refused(sources, refusal))?;
    let consts = ipe_ffi::asserted::dedupe_consts(const_specs)
        .map_err(|refusal| asserted_refused(sources, refusal))?;
    Ok(ScannedFfi { asserted, consts })
}

/// Lift a refused asserted call or constant into a pipeline diagnostic at the
/// refused definition, rendered against that definition's file.
fn asserted_refused(
    sources: &BTreeMap<Vec<String>, (PathBuf, String)>,
    refusal: ipe_ffi::diag::AssertedRefusal,
) -> CliError {
    let file = refusal.site.file().to_path_buf();
    let src = sources
        .values()
        .find(|(path, _)| *path == file)
        .map(|(_, text)| text.clone())
        .unwrap_or_default();
    CliError::Pipeline {
        file,
        src,
        diag: Box::new(ipe_diagnostics::Diagnostic::from(refusal)),
    }
}

/// Whether `result` is the IPE-F4414 refusal of the asserted call to `path`,
/// blamed on the file ending in `rel` and spanned at its `Rust.Ffi.call`.
///
/// A refusal of another kind (an unresolved `Rust.Ffi`, a type error in the
/// same file) does not match, so a test pinning it goes red when the asserted
/// refusal itself disappears.
#[cfg(test)]
pub(crate) fn is_asserted_refusal_at<T>(
    result: &Result<T, CliError>,
    rel: &str,
    path: &str,
) -> bool {
    let Err(CliError::Pipeline { file, src, diag }) = result else {
        return false;
    };
    let ipe_diagnostics::Diagnostic::Ffi {
        msg:
            ipe_diagnostics::FfiError::AssertedRefused {
                path: refused,
                span,
                ..
            },
    } = diag.as_ref()
    else {
        return false;
    };
    let at = usize::try_from(span.lo).unwrap_or(usize::MAX);
    file.ends_with(rel)
        && refused.as_str() == path
        && src
            .get(at..)
            .is_some_and(|rest| rest.starts_with("Rust.Ffi.call"))
}

/// Locate the `ipe-ffi-inspector` binary: beside the running `ipe`
/// executable first, then `$PATH`.
fn inspector_binary() -> Result<PathBuf, CliError> {
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("ipe-ffi-inspector");
        if sibling.is_file() {
            return Ok(sibling);
        }
    }
    if let Some(paths) = ipe_env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join("ipe-ffi-inspector");
            if candidate.is_file() {
                return Ok(candidate);
            }
        }
    }
    Err(CliError::Usage(text::msg::ffi_inspector_not_found()))
}

/// A per-invocation scratch directory under the sanctioned write-boundary
/// root (`~/.cache/ipe/ffi-scratch/`), created with an unpredictable name via
/// 128-bit OS entropy and exclusive-create semantics so a pre-seeded symlink or
/// directory causes failure rather than reuse.  `/tmp` is never used: it is
/// world-writable and outside the write-boundary.  HOME must be an absolute
/// path; absent that the function fails closed rather than falling back to a
/// world-writable or working-directory-relative path.
fn make_scratch_dir(krate: &str) -> Result<PathBuf, CliError> {
    let home = crate::env_dir::home()
        .map_err(|_refusal| CliError::Usage(text::msg::ffi_add_home_not_absolute()))?;
    let base = home.join(".cache/ipe/ffi-scratch");
    crate::scratch::ScratchDir::new_under(&base, &format!("add-{krate}"))
        .map(crate::scratch::ScratchDir::into_path)
        .map_err(|e| CliError::Usage(text::msg::ffi_add_scratch_dir(&e)))
}

/// The toolchain side of one jail: what it runs, what it re-binds, and which
/// homes it masks.
///
/// Every path is canonical, resolved once: the inspector the payload execs,
/// the `PATH` entries, and the rustup home it is handed are the very paths the
/// jail binds.
#[derive(Debug)]
struct ToolchainBinds {
    /// The inspector binary the payload execs.
    inspector: ipe_sandbox::CanonicalPath,
    /// Directories re-bound read-only through the home masks.
    ro_binds: Vec<ipe_sandbox::CanonicalPath>,
    /// Directories prepended to the jailed `PATH`.
    path_prepend: Vec<ipe_sandbox::CanonicalPath>,
    /// The rustup home exported into the jail.
    rustup_home: Option<ipe_sandbox::CanonicalPath>,
    /// The user and cargo homes, masked wherever they live.
    homes: ipe_sandbox::HomeMasks,
}

/// A jail path that does not resolve, or a home the jail cannot mask, refuses
/// the jail.
fn jail_path_refused(e: &ipe_sandbox::JailPathError) -> CliError {
    CliError::Usage(text::msg::ffi_jail_path_refused(e))
}

/// Read-only jail binds for the toolchain, deliberately NARROW.
///
/// Never the cargo home itself (which carries `credentials.toml`, the
/// crates.io API token): only `$CARGO_HOME/bin` (the proxy binaries) and the
/// rustup home are exposed. Both homes resolve exactly as the tools resolve
/// them (`CARGO_HOME`/`RUSTUP_HOME`, else under the user's home).
///
/// # Errors
/// - [`CliError::EnvDirNotAbsolute`] when `CARGO_HOME` or `RUSTUP_HOME` is set
///   to a relative path.
/// - [`CliError::Usage`] when the cargo home is unknown, a bind would expose
///   it, a jail path does not resolve, or the user's home is unknown (see
///   [`toolchain_binds_from`]).
fn toolchain_binds(inspector: &Path) -> Result<ToolchainBinds, CliError> {
    let user_home = crate::env_dir::home();
    let cargo_home = crate::env_dir::tool_home(
        ipe_env::registry::CARGO_HOME,
        user_home.as_ref().ok(),
        ".cargo",
    )?;
    let rustup_home = crate::env_dir::tool_home(
        ipe_env::registry::RUSTUP_HOME,
        user_home.as_ref().ok(),
        ".rustup",
    )?;
    toolchain_binds_from(
        inspector,
        cargo_home.as_ref(),
        rustup_home,
        user_home.as_ref().map_err(|refusal| *refusal),
    )
}

/// The toolchain binds over already-resolved tool homes.
///
/// Each path is resolved to its canonical form once, here; the exposure check
/// runs over those canonical binds, so it judges exactly what the jail mounts.
///
/// # Errors
/// [`CliError::Usage`] when:
/// - the cargo home is unknown (neither `CARGO_HOME` nor an absolute `HOME`),
///   so no check could keep it out of the jail;
/// - the inspector, its directory, `$CARGO_HOME/bin`, or the rustup home does
///   not resolve;
/// - any read-only bind equals or contains the cargo home (a rustup home at or
///   above it, or an inspector directory above it): binding it would expose
///   `credentials.toml` inside the jail;
/// - the user's home is refused, so it cannot be masked.
fn toolchain_binds_from(
    inspector: &Path,
    cargo_home: Option<&crate::env_dir::ToolHome>,
    rustup_home: Option<crate::env_dir::ToolHome>,
    user_home: Result<&crate::env_dir::HomeDir, crate::env_dir::HomeRefusal>,
) -> Result<ToolchainBinds, CliError> {
    let cargo_home =
        cargo_home.ok_or_else(|| CliError::Usage(text::msg::ffi_cargo_home_unresolved()))?;
    let canonical =
        |path: &Path| ipe_sandbox::CanonicalPath::resolve(path).map_err(|e| jail_path_refused(&e));
    let inspector = canonical(inspector)?;
    let mut toolchain_ro_binds = Vec::new();
    // The inspector binary may live under a masked mount ($HOME target dirs) —
    // re-bind its directory read-only.
    if let Some(dir) = inspector.as_path().parent() {
        toolchain_ro_binds.push(canonical(dir)?);
    }
    let mut path_prepend = Vec::new();
    let cargo_bin = cargo_home.join("bin");
    if cargo_bin.is_dir() {
        let cargo_bin = canonical(&cargo_bin)?;
        path_prepend.push(cargo_bin.clone());
        // Bind ONLY the bin dir — NEVER the cargo home itself, so
        // credentials.toml stays outside the jail.
        toolchain_ro_binds.push(cargo_bin);
    }
    let rustup_home = match rustup_home.filter(|rustup| rustup.as_path().is_dir()) {
        Some(rustup) => Some(canonical(rustup.as_path())?),
        None => None,
    };
    if let Some(rustup) = &rustup_home {
        toolchain_ro_binds.push(rustup.clone());
    }
    if let Some(bind) = ipe_sandbox::bind_exposing(&toolchain_ro_binds, cargo_home.as_path()) {
        return Err(CliError::Usage(
            text::msg::ffi_toolchain_bind_exposes_cargo_home(
                &bind.as_path().display(),
                &cargo_home.as_path().display(),
            ),
        ));
    }
    let homes = ipe_sandbox::HomeMasks::resolve(user_home, Some(cargo_home))
        .map_err(|e| jail_path_refused(&e))?;
    Ok(ToolchainBinds {
        inspector,
        ro_binds: toolchain_ro_binds,
        path_prepend,
        rustup_home,
        homes,
    })
}

/// The operator's `IPE_FFI_PROC_CAP` override, parsed into the typed cap.
///
/// Unset is `Ok(None)` (the default cap stands). A set value that is not
/// UTF-8, not digits, zero or above `ProcCap::MAX` refuses: it is never
/// clamped into range and never ignored in favor of the default.
fn proc_cap_override(
    raw: Option<&std::ffi::OsStr>,
) -> Result<Option<ipe_sandbox::run_jail::ProcCap>, ipe_sandbox::run_jail::ProcCapError> {
    raw.map(|raw| {
        raw.to_str()
            .ok_or(ipe_sandbox::run_jail::ProcCapError::NotANumber)
            .and_then(str::parse)
    })
    .transpose()
}

/// The jail resource caps: the fail-closed defaults, each raisable through an
/// explicit env override that prints a warning (an SDK-scale dependency
/// closure — hundreds of crates under one `cargo check`/rustdoc — legitimately
/// needs more CPU/wall/output than the small-crate defaults).
///
/// # Errors
///
/// A refused `IPE_FFI_PROC_CAP` (see [`proc_cap_override`]) refuses the run.
fn jail_limits() -> Result<ipe_sandbox::ResourceLimits, CliError> {
    let mut limits = ipe_sandbox::ResourceLimits::default();
    let with_override = |key: ipe_env::registry::EnvKey, slot: &mut u64, scale: u64| {
        let var = key.name();
        if let Ok(raw) = key.var() {
            if let Ok(v) = raw.parse::<u64>().map(|v| v.saturating_mul(scale))
                && v > 0
            {
                crate::screen::chatter(
                    crate::screen::Stream::Stderr,
                    crate::screen::Tone::UserError,
                    &format!("WARNING: jail cap override {var}={raw}"),
                );
                *slot = v;
            } else {
                crate::screen::chatter(
                    crate::screen::Stream::Stderr,
                    crate::screen::Tone::UserError,
                    &format!("WARNING: ignoring non-numeric jail cap override {var}={raw}"),
                );
            }
        }
    };
    with_override(
        ipe_env::registry::FFI_RSS_MB,
        &mut limits.rss_bytes,
        1024 * 1024,
    );
    with_override(ipe_env::registry::FFI_CPU_SECS, &mut limits.cpu_secs, 1);
    with_override(ipe_env::registry::FFI_WALL_SECS, &mut limits.wall_secs, 1);
    with_override(ipe_env::registry::FFI_FD_CAP, &mut limits.fd_cap, 1);
    with_override(
        ipe_env::registry::FFI_OUT_CAP_MB,
        &mut limits.out_cap_bytes,
        1024 * 1024,
    );
    let proc_cap = ipe_env::registry::FFI_PROC_CAP.var_os();
    match proc_cap_override(proc_cap.as_deref()) {
        Ok(None) => {}
        Ok(Some(cap)) => {
            crate::screen::chatter(
                crate::screen::Stream::Stderr,
                crate::screen::Tone::UserError,
                &format!(
                    "WARNING: jail cap override {ffi_proc_cap_var}={cap}",
                    ffi_proc_cap_var = ipe_env::registry::FFI_PROC_CAP.name()
                ),
            );
            limits.proc_cap = cap;
        }
        Err(refused) => {
            return Err(CliError::Usage(text::msg::command_refusal(
                &"add",
                &crate::style::TerminalSafe::sanitize(&format!(
                    "{ffi_proc_cap_var}: {refused}",
                    ffi_proc_cap_var = ipe_env::registry::FFI_PROC_CAP.name()
                )),
            )));
        }
    }
    Ok(limits)
}

/// Run one jailed inspector phase over the shared `scoped_tmp`, returning its
/// captured stdout.
fn run_phase(
    caps: &ipe_sandbox::Capabilities,
    network: ipe_sandbox::NetworkPolicy,
    scoped_tmp: &ipe_sandbox::CanonicalPath,
    binds: &ToolchainBinds,
    payload: &[OsString],
) -> Result<ipe_sandbox::JailedOutput, CliError> {
    let io_err = |detail: String| {
        CliError::Usage(text::msg::command_refusal(
            &"add",
            &crate::style::TerminalSafe::sanitize(&detail),
        ))
    };
    let spec = ipe_sandbox::JailSpec {
        network,
        scoped_tmp: scoped_tmp.clone(),
        registry_cache: None,
        toolchain: None,
        toolchain_ro_binds: binds.ro_binds.clone(),
        homes: binds.homes.clone(),
        path_prepend: binds.path_prepend.clone(),
        rustup_home: binds.rustup_home.clone(),
        limits: jail_limits()?,
    };
    ipe_sandbox::run_in_bwrap_jail(caps, &spec, payload)
        .map_err(|d| io_err(format!("sandboxed inspection failed: {d}")))
}

/// Run the inspector for `krate` inside the sandbox jail and return its
/// stdout (the inspection JSON).
///
/// Two phases over a SHARED scoped scratch dir (same in-jail `CARGO_HOME`):
///   1. fetch (`FetchOnly`, network on) — the inspector runs `--fetch-only`,
///      populating the registry cache; NO proc-macro / build-script / rustdoc
///      expansion, so no foreign code runs while egress is available.
///   2. introspect (`Denied`, fresh empty net namespace, `CARGO_NET_OFFLINE`)
///      — rustdoc expands proc-macros / build scripts (the foreign code) with
///      NO network egress, so the crates.io token cannot be exfiltrated even
///      if it were reachable (it is not — see [`toolchain_binds`]).
fn run_inspector(
    krate: &CrateSpec,
    features: &[String],
    allow_build_scripts: bool,
    posture: InspectorPosture,
) -> Result<String, CliError> {
    run_inspector_job(
        &InspectorJob::Single { krate, features },
        allow_build_scripts,
        posture,
    )
}

/// One jailed inspector invocation: either a single crate or a MULTI-crate
/// manifest. The manifest form matters beyond convenience: the inspector's
/// cross-crate impl index is process-global, so a trait method defined in one
/// crate and implemented for a sibling's type (the async-SDK `send` shape)
/// resolves only when every project crate is inspected in ONE process.
enum InspectorJob<'a> {
    /// `ipe add <crate>`.
    Single {
        /// The crate (with optional version pin).
        krate: &'a CrateSpec,
        /// The requested feature list.
        features: &'a [String],
    },
    /// `ipe rust install` — every `[rust.dependencies]` entry in one run.
    Manifest {
        /// Per-crate (spec, features) pairs.
        entries: &'a [(CrateSpec, Vec<String>)],
    },
    /// A `[rust.wrapper]` local wrapper crate: inspected from an absolute path
    /// (bound RO by the whole-`/` jail bind), binding only the exposed symbols.
    WrapperPath {
        /// The wrapper crate's Cargo package name (the inspection slug).
        krate: &'a CrateName,
        /// The absolute, package-jailed wrapper-crate directory.
        abs_path: &'a str,
        /// The public symbols to bind (empty ⇒ every public symbol).
        expose: &'a [String],
    },
}

/// Serialize the inspector's `--manifest` JSON into the scoped scratch dir
/// (the only jail-writable mount, so the path is visible inside the jail).
fn write_inspector_manifest(
    scoped_tmp: &Path,
    entries: &[(CrateSpec, Vec<String>)],
) -> Result<PathBuf, CliError> {
    let arr: Vec<serde_json::Value> = entries
        .iter()
        .map(|(spec, feats)| serde_json::json!({ "name": spec.inspector_arg(), "features": feats }))
        .collect();
    let path = scoped_tmp.join("ipe-install-manifest.json");
    let body = serde_json::Value::Array(arr).to_string();
    std::fs::write(&path, body)
        .map_err(|e| CliError::Usage(text::msg::ffi_install_manifest_write_failed(&e)))?;
    Ok(path)
}

/// The full inspector argv (program + flags) for one phase of a job. The
/// manifest path, when present, was written into the jail-visible scratch.
fn inspector_payload(
    inspector: &Path,
    job: &InspectorJob,
    manifest_path: Option<&Path>,
    allow_build_scripts: bool,
    fetch_only: bool,
) -> Vec<OsString> {
    let mut payload: Vec<OsString> = vec![inspector.to_path_buf().into_os_string()];
    match job {
        InspectorJob::Single { krate, features } => {
            payload.extend(ipe_ffi::driver::inspector_argv(
                krate,
                features,
                None,
                allow_build_scripts,
                fetch_only,
            ));
        }
        InspectorJob::Manifest { .. } => {
            if fetch_only {
                payload.push("--fetch-only".into());
            }
            if allow_build_scripts {
                payload.push("--allow-build-scripts".into());
            }
            payload.push("--manifest".into());
            if let Some(p) = manifest_path {
                payload.push(p.to_path_buf().into_os_string());
            }
        }
        InspectorJob::WrapperPath {
            krate,
            abs_path,
            expose,
        } => {
            if fetch_only {
                payload.push("--fetch-only".into());
            }
            if allow_build_scripts {
                payload.push("--allow-build-scripts".into());
            }
            payload.push("--path".into());
            payload.push((*abs_path).into());
            if !expose.is_empty() {
                payload.push("--expose".into());
                payload.push(expose.join(",").into());
            }
            payload.push(krate.as_str().into());
        }
    }
    payload
}

/// What may run a crate's build code on a host that cannot jail it.
///
/// Parsed once, by the caller that knows whose command this is, and passed
/// down: the inspector job never reads the environment for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InspectorPosture {
    /// Only a jail: a host that cannot jail refuses.
    JailOnly,
    /// The operator set the unsandboxed override for their own command.
    OperatorAllowsUnsandboxed,
}

impl InspectorPosture {
    /// The posture of a command a developer runs on their own project: the one
    /// read of the unsandboxed override.
    fn of_developer_command() -> Self {
        if ipe_sandbox::unsandboxed_override_set() {
            Self::OperatorAllowsUnsandboxed
        } else {
            Self::JailOnly
        }
    }
}

/// How an inspector job should be run, once the host's sandbox capabilities and
/// the caller's [`InspectorPosture`] have been weighed. Every reachable
/// combination maps to exactly one variant, so no host configuration can fall
/// through to a branch its capabilities doom.
enum SandboxRoute {
    /// bubblewrap with the mandatory cap helpers present — the jailed path.
    Jailed,
    /// The operator accepted running foreign build code without a jail. Reached
    /// either when bwrap is absent or when its cap helpers are missing, and only
    /// when `IPE_FFI_ALLOW_UNSANDBOXED=1` is set.
    Unsandboxed,
    /// bwrap is absent and no override is set — refuse, advising bwrap.
    RefuseNoBwrap,
    /// bwrap is present but a mandatory cap helper is missing and no override is
    /// set — refuse, advising the missing helpers.
    RefuseMissingCaps { missing: Vec<&'static str> },
}

/// Decide how to run an inspector job from the host's sandbox capabilities and
/// the caller's posture. Pure so the refusal and override paths are pinned
/// by tests without spawning a subprocess.
fn choose_sandbox_route(
    mechanism: &ipe_sandbox::Mechanism,
    missing_caps: Vec<&'static str>,
    posture: InspectorPosture,
) -> SandboxRoute {
    match (mechanism, posture) {
        (ipe_sandbox::Mechanism::Bwrap(_), _) if missing_caps.is_empty() => SandboxRoute::Jailed,
        (
            ipe_sandbox::Mechanism::Bwrap(_) | ipe_sandbox::Mechanism::Refused,
            InspectorPosture::OperatorAllowsUnsandboxed,
        ) => SandboxRoute::Unsandboxed,
        (ipe_sandbox::Mechanism::Bwrap(_), InspectorPosture::JailOnly) => {
            SandboxRoute::RefuseMissingCaps {
                missing: missing_caps,
            }
        }
        (ipe_sandbox::Mechanism::Refused, InspectorPosture::JailOnly) => {
            SandboxRoute::RefuseNoBwrap
        }
    }
}

fn run_inspector_job(
    job: &InspectorJob,
    allow_build_scripts: bool,
    posture: InspectorPosture,
) -> Result<String, CliError> {
    let inspector = inspector_binary()?;
    let scratch_hint = match job {
        InspectorJob::Single { krate, .. } => krate.name().as_str(),
        InspectorJob::WrapperPath { krate, .. } => krate.as_str(),
        InspectorJob::Manifest { .. } => "manifest",
    };

    let caps = ipe_sandbox::probe();
    let mechanism = ipe_sandbox::select_mechanism(&caps);
    let io_err = |detail: String| {
        CliError::Usage(text::msg::command_refusal(
            &"add",
            &crate::style::TerminalSafe::sanitize(&detail),
        ))
    };

    match choose_sandbox_route(&mechanism, ipe_sandbox::missing_caps(&caps), posture) {
        SandboxRoute::RefuseNoBwrap => {
            return Err(CliError::Usage(text::msg::ffi_no_bubblewrap()));
        }
        SandboxRoute::RefuseMissingCaps { missing } => {
            return Err(io_err(format!(
                "missing mandatory sandbox cap helper(s): {} — install coreutils \
                 (timeout) and util-linux (prlimit), or set {allow_unsandboxed}=1 \
                 (dangerous)",
                missing.join(", "),
                allow_unsandboxed = ipe_env::registry::FFI_ALLOW_UNSANDBOXED.name()
            )));
        }
        SandboxRoute::Unsandboxed => {
            return run_inspector_job_unsandboxed(
                &inspector,
                job,
                scratch_hint,
                allow_build_scripts,
            );
        }
        SandboxRoute::Jailed => {}
    }

    let binds = toolchain_binds(&inspector)?;
    let scratch = make_scratch_dir(scratch_hint)?;
    // The scratch the jail binds, the TMPDIR and cwd it hands the payload, and
    // every manifest path under it share this one canonical spelling.
    let scoped_tmp = match ipe_sandbox::CanonicalPath::resolve(&scratch) {
        Ok(dir) => dir,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&scratch);
            return Err(jail_path_refused(&e));
        }
    };
    let result = match job {
        // A single crate — or a single local wrapper crate — is one
        // populate-free bind over the historical two phases (fetch,
        // introspect) on one scoped scratch. A wrapper crate is local, so
        // its fetch phase only resolves the wrapper's own registry deps.
        InspectorJob::Single { .. } | InspectorJob::WrapperPath { .. } => run_single_bwrap(
            binds.inspector.as_path(),
            job,
            &caps,
            &scoped_tmp,
            &binds,
            allow_build_scripts,
        ),
        // A multi-crate manifest is CHUNKED: one fetch, then a per-crate
        // populate sequence that accumulates the cross-crate index through
        // a checkpoint, then a per-crate bind — so no single jailed run
        // exceeds the wall, which the whole-manifest run did (its populate
        // + bind of every crate ran under one wall budget).
        InspectorJob::Manifest { entries } => run_manifest_bwrap_chunked(
            binds.inspector.as_path(),
            entries,
            &caps,
            &scoped_tmp,
            &binds,
            allow_build_scripts,
        ),
    };
    let _ = std::fs::remove_dir_all(&scoped_tmp);
    result
}

/// The historical two-phase single-crate flow: fetch (network on, no foreign
/// code) then introspect (no egress, foreign code runs) over one scratch.
fn run_single_bwrap(
    inspector: &Path,
    job: &InspectorJob,
    caps: &ipe_sandbox::Capabilities,
    scoped_tmp: &ipe_sandbox::CanonicalPath,
    binds: &ToolchainBinds,
    allow_build_scripts: bool,
) -> Result<String, CliError> {
    let with_payload =
        |fetch_only: bool| inspector_payload(inspector, job, None, allow_build_scripts, fetch_only);
    run_phase(
        caps,
        ipe_sandbox::NetworkPolicy::FetchOnly,
        scoped_tmp,
        binds,
        &with_payload(true),
    )?;
    let out = run_phase(
        caps,
        ipe_sandbox::NetworkPolicy::Denied,
        scoped_tmp,
        binds,
        &with_payload(false),
    )?;
    InspectorFailure::from_jailed(out).map_err(|failure| failure.into_cli_error(inspector))
}

/// The inspector argv for one chunk of the manifest flow: a single-crate
/// manifest file plus optional cross-crate checkpoint load/save flags. The
/// manifest form is kept (never `Single`) so a one-crate chunk still emits a
/// JSON array — the shape `run_install` decodes.
fn manifest_chunk_payload(
    inspector: &Path,
    manifest_path: &Path,
    allow_build_scripts: bool,
    fetch_only: bool,
    xc_load: Option<&Path>,
    xc_save: Option<&Path>,
) -> Vec<OsString> {
    let mut payload: Vec<OsString> = vec![inspector.to_path_buf().into_os_string()];
    if fetch_only {
        payload.push("--fetch-only".into());
    }
    if allow_build_scripts {
        payload.push("--allow-build-scripts".into());
    }
    if let Some(p) = xc_load {
        payload.push("--xc-load".into());
        payload.push(p.to_path_buf().into_os_string());
    }
    if let Some(p) = xc_save {
        payload.push("--xc-save".into());
        payload.push(p.to_path_buf().into_os_string());
    }
    payload.push("--manifest".into());
    payload.push(manifest_path.to_path_buf().into_os_string());
    payload
}

/// Run one jailed introspect chunk (network denied — foreign code runs here)
/// and return its stdout, mapping a non-zero exit to a typed error.
fn run_introspect_chunk(
    caps: &ipe_sandbox::Capabilities,
    scoped_tmp: &ipe_sandbox::CanonicalPath,
    binds: &ToolchainBinds,
    payload: &[OsString],
) -> Result<String, CliError> {
    let out = run_phase(
        caps,
        ipe_sandbox::NetworkPolicy::Denied,
        scoped_tmp,
        binds,
        payload,
    )?;
    InspectorFailure::from_jailed(out)
        .map_err(|failure| failure.into_cli_error(binds.inspector.as_path()))
}

/// Chunk a multi-crate manifest into per-crate jailed runs so no single run
/// exceeds the jail wall.
///
/// One shared scratch (one `CARGO_HOME`, one checkpoint) hosts three stages:
///  1. **Fetch** — one network-on run over the WHOLE manifest, populating the
///     scoped registry. No foreign code runs (the inspector stops at
///     `--fetch-only`).
///  2. **Populate** — one network-denied run PER crate, each loading the prior
///     crate's checkpoint and saving the accumulated one. A crate's build
///     scripts run here, but the checkpoint is read before any foreign code
///     and rewritten (full accumulated maps) after it, so no crate can corrupt
///     the index a sibling later loads — the trust model of the single-process
///     populate pass, split across processes.
///  3. **Bind** — one network-denied run PER crate, each loading the COMPLETE
///     checkpoint, so every sibling impl is indexed before the crate binds.
///
/// Returns the concatenated bind results as one JSON array string — the shape
/// the whole-manifest run produced, so `run_install`'s decode is unchanged.
fn run_manifest_bwrap_chunked(
    inspector: &Path,
    entries: &[(CrateSpec, Vec<String>)],
    caps: &ipe_sandbox::Capabilities,
    scoped_tmp: &ipe_sandbox::CanonicalPath,
    binds: &ToolchainBinds,
    allow_build_scripts: bool,
) -> Result<String, CliError> {
    let io_err = |detail: String| {
        CliError::Usage(text::msg::command_refusal(
            &"add",
            &crate::style::TerminalSafe::sanitize(&detail),
        ))
    };

    // Stage 1 — fetch every crate in one network-on run (no foreign code).
    let full_manifest = write_inspector_manifest(scoped_tmp.as_path(), entries)?;
    let fetch_payload = manifest_chunk_payload(
        inspector,
        &full_manifest,
        allow_build_scripts,
        true,
        None,
        None,
    );
    run_phase(
        caps,
        ipe_sandbox::NetworkPolicy::FetchOnly,
        scoped_tmp,
        binds,
        &fetch_payload,
    )?;

    // The checkpoint lives in the shared scratch: written by each populate
    // chunk, read by the next populate chunk and by every bind chunk. It is a
    // jail-writable path, but each process reads it before foreign code runs
    // and rewrites it after, so a build script cannot plant facts a sibling
    // then trusts.
    let checkpoint = scoped_tmp.as_path().join("xc-checkpoint.json");

    // Stage 2 — populate the cross-crate index one crate at a time.
    for (i, (spec, features)) in entries.iter().enumerate() {
        let chunk_manifest = write_inspector_manifest_chunk(
            scoped_tmp.as_path(),
            &format!("populate-{i}"),
            spec,
            features,
        )?;
        let xc_load = (i > 0).then_some(checkpoint.as_path());
        let payload = manifest_chunk_payload(
            inspector,
            &chunk_manifest,
            allow_build_scripts,
            false,
            xc_load,
            Some(checkpoint.as_path()),
        );
        // Populate emits no stdout of interest (bindings discarded); a non-zero
        // exit still surfaces as an error.
        let _ = run_introspect_chunk(caps, scoped_tmp, binds, &payload)?;
    }

    // Stage 3 — bind each crate against the complete cross-crate index.
    let mut bound: Vec<serde_json::Value> = Vec::with_capacity(entries.len());
    for (i, (spec, features)) in entries.iter().enumerate() {
        let chunk_manifest = write_inspector_manifest_chunk(
            scoped_tmp.as_path(),
            &format!("bind-{i}"),
            spec,
            features,
        )?;
        let payload = manifest_chunk_payload(
            inspector,
            &chunk_manifest,
            allow_build_scripts,
            false,
            Some(checkpoint.as_path()),
            None,
        );
        let json = run_introspect_chunk(caps, scoped_tmp, binds, &payload)?;
        // A manifest chunk always emits a JSON array (of one PkgInfo).
        match serde_json::from_str::<serde_json::Value>(&json) {
            Ok(serde_json::Value::Array(items)) => bound.extend(items),
            Ok(other) => bound.push(other),
            Err(e) => {
                return Err(io_err(format!(
                    "invalid inspector JSON for `{}`: {e}",
                    spec.inspector_arg()
                )));
            }
        }
    }
    serde_json::to_string(&serde_json::Value::Array(bound))
        .map_err(|e| io_err(format!("re-serializing chunked inspection failed: {e}")))
}

/// Serialize a SINGLE-crate inspector manifest into the scoped scratch under a
/// stage-unique name (`<stage>.json`), so a crate's populate and bind chunks —
/// and successive crates — never clobber each other's manifest file.
fn write_inspector_manifest_chunk(
    scoped_tmp: &Path,
    stage: &str,
    spec: &CrateSpec,
    features: &[String],
) -> Result<PathBuf, CliError> {
    let arr = serde_json::json!([{ "name": spec.inspector_arg(), "features": features }]);
    let path = scoped_tmp.join(format!("ipe-install-{stage}.json"));
    std::fs::write(&path, arr.to_string())
        .map_err(|e| CliError::Usage(text::msg::ffi_install_manifest_chunk_write_failed(&e)))?;
    Ok(path)
}

/// The explicit `IPE_FFI_ALLOW_UNSANDBOXED=1` escape hatch: one direct argv
/// spawn, loudly labelled, held to [`FFI_INSPECT_LIMITS`].
fn run_inspector_job_unsandboxed(
    inspector: &Path,
    job: &InspectorJob,
    scratch_hint: &str,
    allow_build_scripts: bool,
) -> Result<String, CliError> {
    crate::screen::chatter(
        crate::screen::Stream::Stderr,
        crate::screen::Tone::UserError,
        &format!(
            "WARNING: running the FFI inspector UNSANDBOXED ({allow_unsandboxed}=1)",
            allow_unsandboxed = ipe_env::registry::FFI_ALLOW_UNSANDBOXED.name()
        ),
    );
    let scoped_tmp = make_scratch_dir(scratch_hint)?;
    let manifest_path = match job {
        InspectorJob::Manifest { entries } => Some(write_inspector_manifest(&scoped_tmp, entries)?),
        InspectorJob::Single { .. } | InspectorJob::WrapperPath { .. } => None,
    };
    let payload = inspector_payload(
        inspector,
        job,
        manifest_path.as_deref(),
        allow_build_scripts,
        false,
    );
    let (program, rest) = payload
        .split_first()
        .ok_or(CliError::Usage(text::msg::ffi_add_no_payload()))?;
    let inspected = inspect_unsandboxed(program, rest, FFI_INSPECT_LIMITS);
    let _ = std::fs::remove_dir_all(&scoped_tmp);
    inspected.map_err(|failure| failure.into_cli_error(inspector))
}

/// Why the unsandboxed inspector produced no inspection report.
#[derive(Debug)]
enum InspectorFailure {
    /// The run left no captured result: the inspector did not start, crossed
    /// its ceiling and was killed, or left an output pipe held or unread.
    Run(RunError<LocalRefusal>),
    /// The inspector exited unsuccessfully.
    Exit {
        /// The exit code, absent when a signal ended the inspector.
        code: Option<i32>,
        /// The inspector's stderr as kept, marked when cut at its ceiling.
        stderr: ChildStderr,
    },
    /// The inspection report is not UTF-8.
    NotUtf8,
}

impl InspectorFailure {
    /// The failure of a jailed inspector run, or its stdout as text.
    ///
    /// A wall kill leaves no status, which renders as a signal ending the run.
    fn from_jailed(out: ipe_sandbox::JailedOutput) -> Result<String, Self> {
        if out.status != Some(0) {
            return Err(Self::Exit {
                code: out.status,
                stderr: kept_stderr(out.stderr),
            });
        }
        String::from_utf8(out.stdout).map_err(|_| Self::NotUtf8)
    }

    /// The CLI error of this failure; `inspector` names the binary on a start or wait failure.
    fn into_cli_error(self, inspector: &Path) -> CliError {
        match self {
            Self::Run(RunError::Exceeded(refusal)) => CliError::LocalLimitExceeded(refusal),
            Self::Run(RunError::Spawn(source) | RunError::Wait(source)) => {
                CliError::io(PathRole::Tool, inspector, source)
            }
            Self::Run(RunError::Measure(path, source)) => {
                CliError::io(PathRole::BuildOutput, &path, source)
            }
            Self::Run(RunError::PipeDrainTimeout(stream)) => CliError::ChildPipeHeld(stream),
            Self::Run(RunError::PipeRead(stream, kind)) => CliError::ChildPipeUnread(stream, kind),
            Self::Exit {
                code: Some(code),
                stderr,
            } => CliError::Usage(text::msg::ffi_inspector_exited(
                &code,
                &stderr.to_terminal(),
            )),
            Self::Exit { code: None, stderr } => {
                CliError::Usage(text::msg::ffi_inspector_signalled(&stderr.to_terminal()))
            }
            Self::NotUtf8 => CliError::Usage(text::msg::ffi_inspector_not_utf8()),
        }
    }
}

/// A jailed inspector's stderr held to the child-stderr ceiling, marked when cut.
fn kept_stderr(mut bytes: Vec<u8>) -> ChildStderr {
    let ceiling = usize::try_from(CHILD_STDERR_MAX_BYTES.get()).unwrap_or(usize::MAX);
    if bytes.len() > ceiling {
        bytes.truncate(ceiling);
        ChildStderr::Truncated(bytes)
    } else {
        ChildStderr::Whole(bytes)
    }
}

/// Run the inspector `program` with `args` outside the jail, held to `ceiling`.
///
/// On unix a crossed ceiling kills the inspector's process group; elsewhere
/// only the inspector itself.
///
/// # Errors
/// [`InspectorFailure::Run`] when the run left no result,
/// [`InspectorFailure::Exit`] on an unsuccessful exit, and
/// [`InspectorFailure::NotUtf8`] on a report that is not UTF-8.
fn inspect_unsandboxed(
    program: &std::ffi::OsStr,
    args: &[OsString],
    ceiling: LocalCeiling,
) -> Result<String, InspectorFailure> {
    let mut command = std::process::Command::new(program);
    command.args(args);
    let captured =
        run_local(command, ceiling, LocalSource::FfiInspect).map_err(InspectorFailure::Run)?;
    if !captured.status.success() {
        return Err(InspectorFailure::Exit {
            code: captured.status.code(),
            stderr: captured.stderr,
        });
    }
    String::from_utf8(captured.stdout).map_err(|_| InspectorFailure::NotUtf8)
}

/// Inspect the `package.ipe` `wrapper` local wrapper crate into an installable document, writing nothing.
///
/// The path was decode-jailed to the package tree when the manifest was read
/// into [`ipe_ffi::wrapper::WrapperManifest`], then is canonicalized under the
/// project root here; the inspector binds only the exposed symbols and reports the crate's
/// absolute path as `wrapperPath`, so the emitted app crate depends on it by
/// `path`. The wrapper's build runs in the same RCE jail as a crate's build
/// script — the whole-`/` read-only bind makes the local source readable, and
/// the sandboxed build catches a non-compiling wrapper BEFORE exit 0.
fn prepare_wrapper(
    cache: &FfiCache,
    manifest: &ipe_ffi::wrapper::WrapperManifest,
    assume_yes: bool,
    allow_build_scripts: bool,
    posture: InspectorPosture,
) -> Result<ipe_ffi::driver::Installable, CliError> {
    // Resolve the package-jailed relative path under the cache's project root
    // through the SAME jail the build-time load re-proves: canonicalization
    // resolves symlinks (so a checked-in symlink cannot lead out of the
    // project), confirms the wrapper directory and its `Cargo.toml` exist
    // before any jailed build, and reads the crate's `[package] name`.
    let rel = manifest.path().as_str();
    let relay =
        |diag: &ipe_ffi::diag::Diagnostic| CliError::Usage(crate::text::Message::relay(diag));
    let project_root = cache.project_root().map_err(|diag| relay(&diag))?;
    let jailed = manifest
        .path()
        .crate_path()
        .jail(project_root)
        .map_err(|defect| {
            relay(&ipe_ffi::diag::Diagnostic::WireMalformed {
                context: format!("wrapper crate `{rel}`"),
                defect,
            })
        })?;
    let abs_str = jailed.as_str().to_owned();
    let abs = PathBuf::from(&abs_str);
    // The inspection slug is the `[package] name` the jail read from the
    // wrapper's own `Cargo.toml`, so the installed package name, the
    // dependency key, and the crate cargo finds at the path are one name.
    let krate = CrateName::parse(jailed.package().as_str())
        .map_err(|diag| CliError::Usage(crate::text::Message::relay(&diag)))?;

    // The capability gate runs BEFORE the trust prompt and any jailed compile: a
    // wrapper whose effects Ipê cannot contain at run must be refused before we
    // ask to build it. It scans the wrapper's own `.rs`, reconciles the inferred
    // set against the declared one, and refuses any runtime-unenforceable or
    // opaque capability (there is no runtime sandbox around the emitted app in
    // this release, so such a capability would be uncontained — refuse rather
    // than admit unenforced).
    enforce_wrapper_capabilities(&abs, manifest.capabilities())?;

    if !assume_yes {
        use std::io::Write as _;
        crate::screen::chatter(
            crate::screen::Stream::Stderr,
            crate::screen::Tone::Text,
            &format!(
                "About to COMPILE a local wrapper crate `{}` at {} (inside the isolation jail).",
                krate.as_str(),
                abs_str
            ),
        );
        crate::screen::prompt("Continue? [y/N] ");
        let _ = crate::progress::Door::Stdout.flush();
        if !crate::read_yes_no() {
            return Err(CliError::Usage(text::msg::install_aborted()));
        }
    }
    let expose = manifest.expose_names();
    let json = run_inspector_job(
        &InspectorJob::WrapperPath {
            krate: &krate,
            abs_path: &abs_str,
            expose: &expose,
        },
        allow_build_scripts,
        posture,
    )
    .map_err(|e| match e {
        CliError::Usage(msg) => map_inspector_error(msg),
        other => other,
    })?;
    // The output must be one document describing the wrapper crate itself.
    let doc_text = single_inspection_doc(&json, &krate)?;
    ipe_ffi::driver::Installable::decode(&doc_text)
        .map_err(|diag| CliError::Usage(crate::text::Message::relay(&diag)))
}

/// The `added …` line for one installed package: `wrapper` marks the project's wrapper crate.
fn added_line(
    pkg: &ipe_ffi::pkginfo::PkgInfo,
    paths: &ipe_ffi::driver::ArtifactPaths,
    wrapper: bool,
) -> String {
    let iface = ipe_ffi::interface::crate_interface(pkg);
    if wrapper {
        format!(
            "added wrapper `{}`: {} bindings ({} skipped) -> {}",
            pkg.name(),
            iface.bindings.len(),
            iface.skipped.len(),
            paths.interface.display()
        )
    } else {
        format!(
            "added `{}` v{}: {} bindings ({} skipped) -> {}",
            pkg.name(),
            pkg.version(),
            iface.bindings.len(),
            iface.skipped.len(),
            paths.interface.display()
        )
    }
}

/// The capability gate for a `[rust.wrapper]` crate: scan its source, reconcile
/// the inferred set against the author's declaration, and REFUSE any wrapper
/// whose effects Ipê cannot enforce at run.
///
/// The three-layer defence, load-bearing part last (spec §5):
///   1. **Static inference** proposes a coarse capability set by token-scanning
///      the wrapper's `.rs` (string/comment-safe, over-approximating).
///   2. **Declaration** is the author's typed [`Capability`] set (already parsed
///      fail-closed by [`ipe_ffi::wrapper::WrapperManifest`]).
///   3. **Enforcement**: there is no runtime sandbox around the emitted app in
///      this release, so a capability on a runtime-enforced axis is infeasible to
///      contain — [`ipe_ffi::capability_scan::reconcile`] REFUSES it rather than
///      admit it unenforced. Only wrappers confined to the containable axes
///      (clock/random, or none) install.
///
/// # Errors
/// [`CliError::Io`] on a read failure; [`CliError::Usage`] when the
/// reconcile refuses the wrapper (naming every reason and the proposed set).
/// The jail-holds verdict for THIS host — the admit path's per-target hand-off.
///
/// The refuse-until-jail → admit-and-isolate hand-off is per-target: a
/// runtime-enforced axis is admitted only where the jail actually holds. The
/// deploy target is unknown at install, so the honest proxy is this host's jail
/// capability — `ipe add` and `ipe dev run` typically run on the same machine. It is
/// built from [`ipe_sandbox::run_jail::platform_confined_axes`] — the SET of
/// runtime-enforced axes the compiled-in `exec_in_run_jail` arm actually confines
/// on this host, single-sourced to that arm by the `on_jailed_target!` macro. So
/// the admit path can never claim an axis the jail does not enforce: a full-set
/// host (Linux/macOS) admits-and-isolates every axis, an empty-set (stub) host
/// refuse-gaps every axis, and a future partial-coverage host admits only the
/// axes it confines.
fn jail_for_host() -> ipe_ffi::capability_scan::JailForTarget {
    let mut confined = ipe_ffi::capability_scan::CapabilitySet::EMPTY;
    for &axis in ipe_sandbox::run_jail::platform_confined_axes() {
        confined = confined.with(axis);
    }
    ipe_ffi::capability_scan::JailForTarget::Holds(confined)
}

/// The refusal for a wrapper crate whose capabilities cannot be enforced.
pub(crate) struct WrapperRefusal {
    /// Every reason the wrapper is refused.
    reasons: Vec<ipe_ffi::capability_scan::RefuseReason>,
    /// The capability set the scan inferred from the wrapper's source.
    proposed: BTreeSet<ipe_ffi::capability_scan::Capability>,
}

impl std::fmt::Display for WrapperRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "ipe rust install: the wrapper crate cannot be admitted — its capabilities cannot be \
             enforced in this release."
        )?;
        for reason in &self.reasons {
            writeln!(f, "  - {reason}")?;
        }
        if self.proposed.is_empty() {
            writeln!(
                f,
                "  inferred from its source: (none — but see the reasons above)"
            )?;
        } else {
            let names: Vec<&str> = self.proposed.iter().map(|c| c.as_str()).collect();
            writeln!(f, "  inferred from its source: {}", names.join(", "))?;
        }
        let only_unread_source = self.reasons.iter().all(|reason| {
            matches!(
                reason,
                ipe_ffi::capability_scan::RefuseReason::Opaque { opacity }
                    if opacity.hides_source()
            )
        });
        if only_unread_source {
            return f.write_str(
                "  Keep all of the wrapper's Rust in `.rs` module files inside the wrapper, \
                 so the scan reads every file cargo compiles.",
            );
        }
        f.write_str(
            "  Ipê has no runtime sandbox around the emitted app yet, so a wrapper that \
             touches the network, filesystem, environment, a subprocess, native FFI, or a \
             non-std dependency would run uncontained. Narrow the wrapper to pure compute \
             (Tier 1 `[rust.define.*]` covers the safe shapes), or wait for the runtime jail.",
        )
    }
}

/// One wrapper crate exactly as one held read saw it: its admitted manifest,
/// that manifest's text, and every source file it compiles, each keyed by its
/// path relative to the crate directory.
pub(crate) struct HeldWrapperCrate {
    /// The admitted manifest.
    manifest: WrapperManifest,
    /// The manifest's text, the bytes `manifest` was parsed from.
    manifest_text: String,
    /// Every source file, relative to the crate directory, sorted by path.
    sources: Vec<(PathBuf, String)>,
}

/// Read the wrapper crate at `wrapper_dir` through one held handle.
///
/// Every `.rs` under the wrapper crate (incl. `build.rs`, `bin/`, nested
/// modules) is read: a single unread file is a hole, so the walk is recursive
/// and unfiltered, and the manifest may name no source outside it. The crate
/// is held once: its manifest and every source are opened from that handle,
/// no link followed, and a link where a source or directory could be is
/// refused, so nothing hides from the read.
///
/// # Errors
/// [`CliError::ProjectRefused`] for a missing or refused manifest, or one
/// naming a source the walk did not read; the [`refusal_error`] of an absent
/// crate or a refused entry.
pub(crate) fn read_wrapper_crate(wrapper_dir: &Path) -> Result<HeldWrapperCrate, CliError> {
    let wrapper = open_project_dir(crate::PathRole::Project, wrapper_dir, &[])?
        .ok_or_else(|| refusal_error(crate::PathRole::Project, wrapper_dir, OpenRefusal::Absent))?;
    let manifest_text = read_held_file(
        crate::PathRole::Project,
        &wrapper,
        wrapper_dir,
        "Cargo.toml",
        SMALL_FILE_CAP,
    )?
    .ok_or_else(|| manifest_refused(&ManifestRefusal::Missing))?;
    let manifest =
        WrapperManifest::parse(&manifest_text).map_err(|refusal| manifest_refused(&refusal))?;
    let has_build_script = held_entry_kind(
        crate::PathRole::Project,
        &wrapper,
        wrapper_dir,
        DEFAULT_BUILD_SCRIPT,
    )?
    .is_some();
    let select = if manifest.compiles_from_top(has_build_script) {
        WRAPPER_SOURCES_WITH_TARGET
    } else {
        WRAPPER_SOURCES
    };
    let mut sources = Vec::new();
    for (file, src) in read_source_tree(
        crate::PathRole::Project,
        wrapper,
        wrapper_dir,
        select,
        FFI_CACHE_CAP,
        Unreadable::Refuse,
    )? {
        let rel = file
            .strip_prefix(wrapper_dir)
            .map_err(|_| refusal_error(crate::PathRole::Project, &file, OpenRefusal::Absent))?
            .to_path_buf();
        sources.push((rel, src));
    }
    let read: BTreeSet<PathBuf> = sources.iter().map(|(rel, _)| rel.clone()).collect();
    manifest
        .require_read(&read)
        .map_err(|refusal| manifest_refused(&refusal))?;
    Ok(HeldWrapperCrate {
        manifest,
        manifest_text,
        sources,
    })
}

/// Why a held wrapper crate cannot be staged as a standalone copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StageRefusal {
    /// The manifest text is not a TOML document.
    Unparseable,
    /// A manifest field takes its value from a workspace the copy leaves behind.
    InheritsWorkspace(String),
    /// A source path is not a plain relative path below the crate.
    NotBelow(PathBuf),
    /// A file the copy would carry is not the one the package capture read:
    /// changed since, or outside what the capture keeps (a hidden directory).
    NotCaptured(PathBuf),
}

impl std::fmt::Display for StageRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unparseable => f.write_str("the wrapper's `Cargo.toml` is not a TOML document"),
            Self::InheritsWorkspace(key) => write!(
                f,
                "the wrapper's `Cargo.toml` field `{key}` is inherited from a workspace; \
                 write its value in the wrapper's own manifest"
            ),
            Self::NotBelow(path) => write!(
                f,
                "the wrapper source `{}` is not a plain path below the wrapper crate",
                path.display()
            ),
            Self::NotCaptured(path) => write!(
                f,
                "the wrapper file `{}` is not the one the package capture read: it changed \
                 since, or it lies in a hidden directory the package digest does not cover",
                path.display()
            ),
        }
    }
}

impl HeldWrapperCrate {
    /// The manifest the copy carries: the held text without its own
    /// `[workspace]` table, so the copy joins the crate that depends on it.
    ///
    /// # Errors
    /// [`StageRefusal::Unparseable`] for text that is not TOML;
    /// [`StageRefusal::InheritsWorkspace`] for a `[package]` field or `[lints]`
    /// table taken from a workspace, whose value the copy would not carry.
    pub(crate) fn staged_manifest(&self) -> Result<String, StageRefusal> {
        let mut doc: toml_edit::DocumentMut = self
            .manifest_text
            .parse()
            .map_err(|_| StageRefusal::Unparseable)?;
        let inherits = |item: &toml_edit::Item| {
            item.as_table_like()
                .is_some_and(|table| table.contains_key("workspace"))
        };
        if let Some(package) = doc.get("package").and_then(toml_edit::Item::as_table_like)
            && let Some((key, _)) = package.iter().find(|(_, item)| inherits(item))
        {
            return Err(StageRefusal::InheritsWorkspace(format!("package.{key}")));
        }
        if doc.get("lints").is_some_and(inherits) {
            return Err(StageRefusal::InheritsWorkspace("lints".to_owned()));
        }
        doc.remove("workspace");
        Ok(doc.to_string())
    }

    /// Require every file the copy carries to hold exactly the captured bytes.
    ///
    /// `captured` answers the bytes the package capture kept for a path
    /// relative to the captured root; `prefix` is the crate directory's own
    /// relative path there (empty for the root itself). A file the capture
    /// did not keep, or kept with other bytes, refuses, so a copy can only
    /// ever carry bytes the certified digest covers.
    ///
    /// # Errors
    /// [`StageRefusal::NotBelow`] for a source path that is not plain;
    /// [`StageRefusal::NotCaptured`] naming the first file that differs.
    pub(crate) fn require_captured<'c>(
        &self,
        prefix: &str,
        captured: impl Fn(&str) -> Option<&'c [u8]>,
    ) -> Result<(), StageRefusal> {
        let key = |rel: &Path| -> Result<String, StageRefusal> {
            let mut parts: Vec<&str> = Vec::new();
            if !prefix.is_empty() {
                parts.push(prefix);
            }
            for component in rel.components() {
                match component {
                    std::path::Component::Normal(part) => parts.push(
                        part.to_str()
                            .ok_or_else(|| StageRefusal::NotBelow(rel.to_path_buf()))?,
                    ),
                    std::path::Component::Prefix(_)
                    | std::path::Component::RootDir
                    | std::path::Component::CurDir
                    | std::path::Component::ParentDir => {
                        return Err(StageRefusal::NotBelow(rel.to_path_buf()));
                    }
                }
            }
            Ok(parts.join("/"))
        };
        let manifest = Path::new("Cargo.toml");
        let files = std::iter::once((manifest, self.manifest_text.as_str())).chain(
            self.sources
                .iter()
                .map(|(rel, src)| (rel.as_path(), src.as_str())),
        );
        for (rel, text) in files {
            if captured(&key(rel)?) != Some(text.as_bytes()) {
                return Err(StageRefusal::NotCaptured(rel.to_path_buf()));
            }
        }
        Ok(())
    }

    /// Write the held crate as a fresh standalone copy at `dest`, which must not exist.
    ///
    /// Every byte written is one the held read returned, so the copy is the
    /// crate as read, whatever happens to the original afterwards.
    ///
    /// # Errors
    /// [`CliError::ProjectRefused`] carrying a [`StageRefusal`];
    /// [`CliError::Io`] when `dest` exists or a write fails.
    pub(crate) fn stage_at(&self, dest: &Path) -> Result<(), CliError> {
        use std::io::Write as _;
        let refused = |r: &StageRefusal| CliError::ProjectRefused(text::Message::relay(r));
        let manifest = self.staged_manifest().map_err(|r| refused(&r))?;
        let io =
            |path: &Path, e: std::io::Error| CliError::io(crate::PathRole::BuildOutput, path, e);
        std::fs::create_dir(dest).map_err(|e| io(dest, e))?;
        let write_new = |path: &Path, text: &str| -> Result<(), CliError> {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
                .map_err(|e| io(path, e))?;
            file.write_all(text.as_bytes()).map_err(|e| io(path, e))
        };
        write_new(&dest.join("Cargo.toml"), &manifest)?;
        for (rel, src) in &self.sources {
            if rel
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
            {
                return Err(refused(&StageRefusal::NotBelow(rel.clone())));
            }
            let path = dest.join(rel);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| io(parent, e))?;
            }
            write_new(&path, src)?;
        }
        Ok(())
    }
}

fn enforce_wrapper_capabilities(
    wrapper_dir: &Path,
    declared: &BTreeSet<ipe_ffi::capability_scan::Capability>,
) -> Result<(), CliError> {
    let HeldWrapperCrate {
        manifest, sources, ..
    } = read_wrapper_crate(wrapper_dir)?;
    let sources: Vec<(String, String)> = sources
        .into_iter()
        .map(|(rel, src)| (wrapper_dir.join(rel).display().to_string(), src))
        .collect();
    let scan = ipe_ffi::capability_scan::scan_sources(
        sources.iter().map(|(f, s)| (f.as_str(), s.as_str())),
    );

    let jail = jail_for_host();

    // A best-effort honesty smell test on the declaration: surface an obvious
    // under-declaration (the scan proposes an axis the author did not declare)
    // that the jail nonetheless CONFINES on this host. An undeclared axis the
    // jail does NOT confine is refused by the reconcile below, so it is not a
    // "will still contain" note. This is DEFEATABLE and never the boundary — the
    // jail is — but it nudges an honest declaration.
    let confined = jail.confined();
    let undeclared: Vec<&str> = scan
        .proposed
        .difference(declared)
        .filter(|c| confined.confines(**c))
        .map(|c| c.as_str())
        .collect();
    if !undeclared.is_empty() {
        crate::screen::chatter(
            crate::screen::Stream::Stderr,
            crate::screen::Tone::Text,
            &format!(
                "note: the wrapper's source appears to reach {} that it did not declare. \
                 The runtime jail will still contain any undeclared effect (it fails closed at \
                 the OS boundary), but an honest declaration is the consent surface a user sees — \
                 consider declaring it.",
                undeclared.join(", ")
            ),
        );
    }

    // A wrapper with any non-`std` Cargo dependency is opaque: a dependency's
    // capabilities live in source the scan never opens.
    let deps = manifest.dependencies();
    match ipe_ffi::capability_scan::reconcile_for(declared, &scan, deps, jail) {
        ipe_ffi::capability_scan::Verdict::Admit { declared } => {
            let contains_native_ffi =
                declared.contains(&ipe_ffi::capability_scan::Capability::NativeFfi);
            let cap_line = if declared.is_empty() {
                "wrapper capability check: no capabilities — pure compute.".to_owned()
            } else {
                let names: Vec<&str> = declared.iter().map(|c| c.as_str()).collect();
                format!(
                    "wrapper capability check: admitted and isolated by the runtime jail — {}.",
                    names.join(", ")
                )
            };
            let consent_note = if contains_native_ffi {
                "\n  note: this wrapper crosses into native `Rust.` code (native-ffi). Ipê \
                 cannot infer its true effects — the runtime jail CONTAINS it (an undeclared \
                 syscall fails closed), but does not PROVE the declared set is complete. \
                 Installing is informed consent to the declared capabilities."
            } else {
                ""
            };
            crate::screen::Screen::new(crate::screen::Stream::Stdout)
                .line(
                    crate::screen::Tone::Text,
                    &format!("{cap_line}{consent_note}"),
                )
                .emit();
            Ok(())
        }
        ipe_ffi::capability_scan::Verdict::Refuse { reasons, proposed } => Err(CliError::Usage(
            crate::text::Message::relay(&WrapperRefusal { reasons, proposed }),
        )),
    }
}

/// The refusal of a wrapper whose manifest cannot be admitted.
fn manifest_refused(refusal: &ManifestRefusal) -> CliError {
    CliError::ProjectRefused(text::Message::relay(refusal))
}

/// Map an FFI driver diagnostic to a [`CliError`] that does NOT trigger the
/// `CommandUsage` help page.
///
/// A build/inspection failure is not command-line misuse — showing the `ipe
/// rust add` usage synopsis after a pkg-config error is noise, not help.
/// `Resolve` passes through `with_help_on_misuse` unchanged and renders via
/// the normal `ipe: {msg}` path.
///
/// Render an inspector diagnostic as a `CliError`. The raw log escape hatch is
/// the caller's concern (it holds the inspection document): under `--verbose` a
/// caller emits the raw log via [`emit_raw_inspector_log`] before this summary.
fn ffi_build_error(diag: ipe_ffi::diag::Diagnostic) -> CliError {
    // Convert the FFI diagnostic into the shared typed currency and route it
    // through the single pipeline renderer. Both text and `--format json` now
    // use the same path as every P/N/T/L diagnostic.
    let shared: ipe_diagnostics::Diagnostic = diag.into();
    CliError::Pipeline {
        file: PathBuf::new(),
        src: String::new(),
        diag: Box::new(shared),
    }
}

/// Emit the raw inspector error log to stderr — the `--verbose` escape hatch
/// behind the summarised build diagnostic. Each line renders as inline
/// [`TerminalSafe`](crate::style::TerminalSafe), so raw build-script stderr
/// cannot forge terminal markup or an output line. A document with no error
/// channel prints nothing.
fn emit_raw_inspector_log(inspection_json: &str) {
    let log = ipe_ffi::driver::inspection_error_log(inspection_json);
    if log.is_empty() {
        return;
    }
    crate::screen::chatter(
        crate::screen::Stream::Stderr,
        crate::screen::Tone::Text,
        "raw inspector log (--verbose):",
    );
    for line in &log {
        let clean = crate::style::TerminalSafe::sanitize(line);
        crate::screen::chatter(
            crate::screen::Stream::Stderr,
            crate::screen::Tone::Aux,
            &format!("  {clean}"),
        );
    }
}

/// Detect the inspector's `--allow-build-scripts` refusal text in a raw error
/// message and return it as a warning string suitable for a banner.
///
/// The inspector prints this when it finds build-script crates but the flag
/// was not passed. Returns `None` when the text is not present.
fn detect_build_scripts_hint(raw: &str) -> Option<&str> {
    // The inspector emits a line containing "--allow-build-scripts" in its
    // human-readable refusal message. Any line that mentions it is the hint.
    raw.lines().find(|l| l.contains("--allow-build-scripts"))
}

/// Map a raw inspector `Usage` error string to a `CliError::Resolve`
/// that never triggers the `CommandUsage` help page.
///
/// If the raw error contains the `--allow-build-scripts` refusal hint, the
/// hint is pulled out and rendered as a separate plain-text warning banner so
/// the user can see the actionable flag clearly.
fn map_inspector_error(msg: crate::text::Message) -> CliError {
    // Detect the hint before consuming `msg`, then branch.
    let hint_line =
        detect_build_scripts_hint(&msg).map(|l| crate::style::TerminalSafe::sanitize(l.trim()));
    hint_line.map_or(CliError::Resolve(msg), |hint| {
        // The build-scripts refusal: render the hint as a banner so the
        // `--allow-build-scripts` flag stands out as the actionable next step.
        CliError::Resolve(crate::text::Message::relay(&BuildScriptsBanner { hint }))
    })
}

/// The warning banner for an inspector refusal that `--allow-build-scripts`
/// would lift.
///
/// Plain text: a relayed [`crate::text::Message`] is sanitised whole, so the
/// banner carries no styling escapes of its own.
pub(crate) struct BuildScriptsBanner {
    /// The inspector's hint line.
    hint: crate::style::TerminalSafe,
}

impl std::fmt::Display for BuildScriptsBanner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "warning: some crates in the dependency graph have build scripts.\n\
             Pass --allow-build-scripts to proceed (you will see a warning naming\n\
             those packages first, and they will run inside the isolation jail).\n\
             \n\
             hint: {hint}",
            hint = self.hint,
        )
    }
}

/// Shared tail of `add` / `install`: inspect one crate + write its artifacts.
///
/// Emits progress stage lines to stderr as each phase runs so the user can
/// follow the long resolve → inspect → build sequence.
fn add_one(
    project_root: &Path,
    krate: &CrateSpec,
    features: &[String],
    allow_build_scripts: bool,
    verbose: bool,
    posture: InspectorPosture,
) -> Result<(), CliError> {
    use crate::progress::{Mode, Stage};
    let mode = Mode::for_stream(&std::io::stderr());
    let crate_label = krate.name().as_str();

    let stage = Stage::with_mode(std::io::stderr(), mode, format!("resolving {crate_label}…"));
    let json_result = run_inspector(krate, features, allow_build_scripts, posture);
    let json = match json_result {
        Ok(j) => {
            stage.success(format!("resolved {crate_label}"));
            j
        }
        Err(e) => {
            stage.failure(e.fault(), format!("resolve failed for {crate_label}"));
            // A build failure from the inspector is not command-line misuse.
            return Err(match e {
                CliError::Usage(msg) => map_inspector_error(msg),
                other => other,
            });
        }
    };
    // `ipe add` inspects one crate: the output must be one document
    // describing exactly that crate.
    let doc_text = single_inspection_doc(&json, krate.name())?;
    // Lift `foreign` declarations from the project's source files and merge them
    // into the inspection document before the driver decodes it, so each
    // author-declared adapter/struct/enum flows through the same `PkgInfo` gate
    // and the unforgeable `FfiInterface` module as an inspected binding.
    let rust_ffi = project_rust_ffi(project_root)?
        .ok_or_else(|| CliError::ProjectRefused(text::msg::rust_ffi_no_manifest()))?;
    let defines = scan_foreign_defines(&project_root.join("src"))?;
    let doc_text = merge_project_provides(&defines, &rust_ffi, &doc_text, krate.name().as_str())?;
    let build_stage = Stage::with_mode(std::io::stderr(), mode, format!("building {crate_label}…"));
    let installed = ipe_ffi::driver::Installable::decode(&doc_text)
        .map_err(ffi_build_error)
        .and_then(|item| record_added_crate(project_root, krate.name(), item));
    match installed {
        Ok((pkg, paths)) => {
            build_stage.success(format!("built {crate_label}"));
            crate::screen::Screen::new(crate::screen::Stream::Stdout)
                .line(crate::screen::Tone::Text, &added_line(&pkg, &paths, false))
                .emit();
            Ok(())
        }
        Err(err) => {
            build_stage.failure(err.fault(), format!("build failed for {crate_label}"));
            if verbose {
                emit_raw_inspector_log(&doc_text);
            }
            Err(err)
        }
    }
}

/// The project directory at `project_root`, held for a `package.ipe` edit.
///
/// # Errors
/// [`CliError::ProjectRefused`] when `project_root` holds no `package.ipe`;
/// [`CliError::Io`] when the directory cannot be opened.
fn held_rust_project(project_root: &Path) -> Result<crate::output_dir::held::HeldDir, CliError> {
    if crate::project::manifest_in_dir(project_root).is_none() {
        return Err(CliError::ProjectRefused(text::msg::rust_ffi_no_manifest()));
    }
    crate::output_dir::held::HeldDir::open_following(project_root, PathRole::Project)?.ok_or_else(
        || {
            CliError::io(
                PathRole::Project,
                project_root,
                std::io::ErrorKind::NotFound.into(),
            )
        },
    )
}

/// Install the inspected crate `krate` into the project's FFI cache and record it in `package.ipe`, both or neither.
///
/// The recorded entry pins the exact resolved version and carries the
/// effective feature set the inspection succeeded with (visibility features
/// the inspector injected included), so the manifest discloses exactly the
/// dependency the emitted `Cargo.toml` builds. The edit is planned before the
/// cache is written; a cache write that fails leaves `package.ipe` untouched,
/// and an edit that then fails undoes the install, putting back any earlier
/// install of the same crate.
///
/// # Errors
/// [`CliError::Usage`] when the project has no `package.ipe` or the resolved
/// version is no pin; the manifest edit's refusal; the cache write's
/// diagnostic through [`ffi_build_error`].
fn record_added_crate(
    project_root: &Path,
    krate: &CrateName,
    item: ipe_ffi::driver::Installable,
) -> Result<(ipe_ffi::pkginfo::PkgInfo, ipe_ffi::driver::ArtifactPaths), CliError> {
    record_added_crate_with(project_root, krate, item, |edit, project| {
        edit.apply(project)
    })
}

/// [`record_added_crate`], the planned `package.ipe` edit written through `apply`.
fn record_added_crate_with<A>(
    project_root: &Path,
    krate: &CrateName,
    item: ipe_ffi::driver::Installable,
    apply: A,
) -> Result<(ipe_ffi::pkginfo::PkgInfo, ipe_ffi::driver::ArtifactPaths), CliError>
where
    A: FnOnce(
        crate::package_manifest::ManifestEdit,
        &crate::output_dir::held::HeldDir,
    ) -> Result<(), CliError>,
{
    let project = held_rust_project(project_root)?;
    let pkg = item.pkg();
    let pin = ipe_ffi::driver::VersionPin::parse(&format!("={}", pkg.version()))
        .map_err(|diag| CliError::Usage(crate::text::Message::relay(&diag)))?;
    let dep = crate::project::RustDepSpec {
        pin: Some(pin),
        features: pkg.features().to_vec(),
    };
    let edit = crate::package_manifest::upsert_rust_dependency(&project, krate, &dep)?;
    let cache = FfiCache::at_project_root(project_root);
    let (mut pkgs, install) =
        ipe_ffi::driver::install_set_pending(&cache, vec![item]).map_err(ffi_build_error)?;
    if let Err(refused) = apply(edit, &project) {
        install.undo();
        return Err(refused);
    }
    let paths = install.keep();
    pkgs.pop().zip(paths.into_iter().next()).ok_or_else(|| {
        ffi_build_error(ipe_ffi::diag::Diagnostic::ArtifactIo {
            path: cache.root().to_string_lossy().into_owned(),
            detail: "no artifact was written".to_owned(),
        })
    })
}

/// Drop the crate spelled `raw` (cached under `slug`) from the project's `package.ipe` and its FFI cache, both or neither.
///
/// The manifest edit is planned before the cache is touched, so a refused
/// `package.ipe` leaves the cache as it was; a cache removal that fails leaves
/// `package.ipe` untouched; and an edit that then fails puts the crate's
/// cached artifacts back.
///
/// # Errors
/// [`CliError::Usage`] when the project has no `package.ipe` or the cache
/// removal fails; the manifest edit's refusal.
fn drop_removed_crate(
    project_root: &Path,
    raw: &str,
    slug: &ipe_ffi::driver::FfiSlug,
) -> Result<(), CliError> {
    drop_removed_crate_with(
        project_root,
        raw,
        slug,
        crate::package_manifest::ManifestEdit::apply,
    )
}

/// [`drop_removed_crate`], the planned `package.ipe` edit written through `apply`.
fn drop_removed_crate_with<A>(
    project_root: &Path,
    raw: &str,
    slug: &ipe_ffi::driver::FfiSlug,
    apply: A,
) -> Result<(), CliError>
where
    A: FnOnce(
        crate::package_manifest::ManifestEdit,
        &crate::output_dir::held::HeldDir,
    ) -> Result<(), CliError>,
{
    let project = held_rust_project(project_root)?;
    let edit = crate::package_manifest::remove_rust_dependency(&project, raw)?;
    let removal = FfiCache::at_project_root(project_root)
        .remove_pending(slug)
        .map_err(|diag| CliError::Usage(crate::text::Message::relay(&diag)))?;
    if let Err(refused) = apply(edit, &project) {
        if let Some(removal) = removal {
            removal.undo();
        }
        return Err(refused);
    }
    if let Some(removal) = removal {
        let _removed: Vec<ipe_ffi::driver::ArtifactPaths> = removal.keep();
    }
    Ok(())
}

/// The project's parsed Rust-FFI vocabulary: its `package.ipe`
/// `rustDependencies` and `wrapper`.
///
/// `None` when `project_root` holds no `package.ipe`. The manifest is read by
/// the one typed reader, and a sibling `ipe.toml` carrying a `rust` table is
/// refused first, so no second format can add to or hide the declared set.
///
/// # Errors
/// As [`refuse_sidecar_rust_ffi`] and [`crate::project::parse_manifest`].
fn project_rust_ffi(project_root: &Path) -> Result<Option<crate::project::RustFfi>, CliError> {
    let Some(manifest_path) = crate::project::manifest_in_dir(project_root) else {
        return Ok(None);
    };
    refuse_sidecar_rust_ffi(project_root)?;
    crate::project::parse_manifest(&manifest_path).map(|manifest| Some(manifest.rust_ffi))
}

/// What the `ipe.toml` beside a `package.ipe` says about Rust FFI, parsed from one read of it.
///
/// Rust FFI is declared only in `package.ipe`, so every variant but
/// [`SidecarRustFfi::Silent`] is a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SidecarRustFfi {
    /// Absent, or TOML holding no `rust` table.
    Silent,
    /// TOML declaring a `rust` table.
    Declared,
    /// Not TOML, with the parser's reason.
    Unparseable(String),
    /// A directory in the file's place.
    NotRegularFile,
    /// Past the read cap, in bytes.
    Oversize(u64),
    /// Not UTF-8.
    NotUtf8,
}

impl SidecarRustFfi {
    /// What the `ipe.toml` text `body` says.
    ///
    /// The text is parsed as TOML, so a `rust` table in any spelling
    /// (`[rust.dependencies]`, `["rust.dependencies"]`, `rust = { … }`) is
    /// found, and text that is not TOML is refused rather than skipped.
    fn of_text(body: &str) -> Self {
        match body.parse::<toml::Table>() {
            Err(e) => Self::Unparseable(e.message().to_owned()),
            Ok(table)
                if table
                    .keys()
                    .any(|key| key == "rust" || key.starts_with("rust.")) =>
            {
                Self::Declared
            }
            Ok(_) => Self::Silent,
        }
    }

    /// What the `ipe.toml` a package capture kept says.
    pub(crate) fn of_kept(file: crate::cache::KeptFile) -> Self {
        match file {
            crate::cache::KeptFile::Oversize { cap } => Self::Oversize(cap),
            crate::cache::KeptFile::Bytes(bytes) => {
                String::from_utf8(bytes).map_or(Self::NotUtf8, |body| Self::of_text(&body))
            }
        }
    }

    /// Refuse the `ipe.toml` of the project at `project_root` unless it is silent.
    ///
    /// # Errors
    /// [`CliError::ProjectRefused`] for a `rust` table or unparseable TOML;
    /// [`CliError::SourceRefused`], [`CliError::FileTooLarge`] or
    /// [`CliError::Io`] for a file that could not be read as text.
    pub(crate) fn refuse(&self, project_root: &Path) -> Result<(), CliError> {
        let path = project_root.join(crate::project::IPE_TOML);
        Err(match self {
            Self::Silent => return Ok(()),
            Self::Declared => {
                CliError::ProjectRefused(text::msg::rust_ffi_in_ipe_toml(&path.display()))
            }
            Self::Unparseable(reason) => CliError::ProjectRefused(
                text::msg::rust_ffi_ipe_toml_unparseable(&path.display(), reason),
            ),
            Self::NotRegularFile => crate::io_bounded::source_refused(
                crate::PathRole::Project,
                &path,
                crate::io_bounded::SourceRefusal::NotRegularFile,
            ),
            Self::Oversize(max) => CliError::FileTooLarge { path, max: *max },
            Self::NotUtf8 => CliError::io(
                crate::PathRole::Project,
                &path,
                std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8"),
            ),
        })
    }
}

/// Read the `ipe.toml` beside `package.ipe` and refuse it unless it is silent about Rust FFI.
///
/// For a command over a developer's working tree; a package verdict judges the
/// [`SidecarRustFfi`] its snapshot captured instead.
///
/// # Errors
/// As [`SidecarRustFfi::refuse`]; the [`refusal_error`] of an `ipe.toml` that is
/// a link, not a regular file, past [`MANIFEST_CAP`], or unreadable.
pub fn refuse_sidecar_rust_ffi(project_root: &Path) -> Result<(), CliError> {
    let Some(held) = open_project_dir(crate::PathRole::Project, project_root, &[])? else {
        return Ok(());
    };
    let name = crate::project::IPE_TOML;
    let Some(body) = read_held_file(
        crate::PathRole::Project,
        &held,
        project_root,
        name,
        MANIFEST_CAP,
    )?
    else {
        return Ok(());
    };
    SidecarRustFfi::of_text(&body).refuse(project_root)
}

/// The inspector job entries for every declared crate: its name, pin and
/// features, exactly as `package.ipe` declares them.
fn inspector_entries(rust_ffi: &crate::project::RustFfi) -> Vec<(CrateSpec, Vec<String>)> {
    rust_ffi
        .dependencies
        .iter()
        .map(|(name, dep)| {
            (
                CrateSpec::new(name.clone(), dep.pin.clone()),
                dep.feature_names(),
            )
        })
        .collect()
}

/// Merge the project's `foreign` declarations into one crate's inspection
/// document.
///
/// An unqualified declaration attaches only when `rust_ffi` declares at most
/// one crate; under several it is refused as ambiguous.
///
/// # Errors
/// As [`merge_provides`].
fn merge_project_provides(
    defines: &ForeignDefines,
    rust_ffi: &crate::project::RustFfi,
    doc_text: &str,
    crate_name: &str,
) -> Result<String, CliError> {
    let (closures, structs, enums, opaques) = defines;
    merge_provides(
        doc_text,
        crate_name,
        closures,
        structs,
        enums,
        opaques,
        rust_ffi.dependencies.len() <= 1,
    )
}

/// Pair every inspection item with the declared crate it describes.
///
/// The inspector runs in the jail beside the inspected crates' build scripts
/// and proc-macros, so the crate an item names is untrusted. Each item must
/// carry the `name` of one `declared` crate, no crate may be described twice,
/// and every declared crate must be described; an undeclared, repeated or
/// missing crate is refused before anything reaches the cache.
///
/// # Errors
/// [`CliError::Usage`] naming the unnamed item, or the undeclared, repeated or
/// missing crate.
fn claim_inspection_items<'v>(
    items: &'v [serde_json::Value],
    declared: &BTreeSet<&str>,
) -> Result<Vec<(&'v serde_json::Value, &'v str)>, CliError> {
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut claimed = Vec::with_capacity(items.len());
    for item in items {
        let name = item
            .get("name")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| CliError::Usage(text::msg::ffi_regen_item_unnamed(&item)))?;
        if !declared.contains(name) {
            return Err(CliError::Usage(text::msg::ffi_inspection_crate_undeclared(
                &name,
            )));
        }
        if !seen.insert(name) {
            return Err(CliError::Usage(text::msg::ffi_inspection_crate_repeated(
                &name,
            )));
        }
        claimed.push((item, name));
    }
    if let Some(missing) = declared.difference(&seen).next() {
        return Err(CliError::Usage(text::msg::ffi_inspection_crate_missing(
            missing,
        )));
    }
    Ok(claimed)
}

/// The one inspection document a single-crate inspector run describes.
///
/// A singleton array is unwrapped; the document must describe `expected`.
///
/// # Errors
/// [`CliError::Usage`] when the output is not one document, or it describes
/// another crate (see [`claim_inspection_items`]).
fn single_inspection_doc(json: &str, expected: &CrateName) -> Result<String, CliError> {
    let val: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| CliError::Usage(text::msg::ffi_regen_invalid_json(&e)))?;
    let items = match val {
        serde_json::Value::Array(items) => items,
        one @ serde_json::Value::Object(_) => vec![one],
        other => {
            return Err(CliError::Usage(text::msg::ffi_regen_unexpected_shape(
                &other,
            )));
        }
    };
    let declared = BTreeSet::from([expected.as_str()]);
    let claimed = claim_inspection_items(&items, &declared)?;
    claimed
        .first()
        .map(|(item, _)| item.to_string())
        .ok_or_else(|| CliError::Usage(text::msg::ffi_inspection_crate_missing(&expected.as_str())))
}

/// The declared crate names of `rust_ffi`, the set an inspection must describe.
fn declared_crate_names(rust_ffi: &crate::project::RustFfi) -> BTreeSet<&str> {
    rust_ffi
        .dependencies
        .keys()
        .map(CrateName::as_str)
        .collect()
}

/// Install the registry FFI dependencies `rust_ffi` declares into the project
/// root's `.ipe/cache/ffi/rust`.
///
/// Used by the package audit gate to regenerate bindings from the pinned crates
/// rather than trusting any committed cache. The generated artifacts are written
/// into the project's own `.ipe/cache/ffi/rust` directory, so the audit gate's
/// ownership check ([`owner_trust::open_cache`]) passes — the directory is
/// created by the invoking process under the invoking uid, and no other user
/// can write it.
///
/// `allow_build_scripts` controls whether the bwrap-jailed inspector runs each
/// crate's build scripts. The audit gate always passes `true` because build
/// scripts run inside the bwrap jail with network access denied; skipping them
/// would silently omit bindings for crates that require them to generate their
/// API surface. The jail, not pre-verification, is the confinement boundary.
///
/// Every input comes from `snapshot`: the crate set is its parsed `package.ipe`,
/// the sidecar `ipe.toml` and the project's `foreign` declarations are the
/// captured ones, and none of them is read from the working tree again. The
/// inspector runs only inside a jail ([`InspectorPosture::JailOnly`]).
///
/// The returned catalog is derived from the documents just validated and
/// written to the cache, not read back from it. A manifest declaring no crate
/// writes nothing and returns the empty catalog.
///
/// # Errors
/// As [`SidecarRustFfi::refuse`] and [`install_regen_output`];
/// [`CliError::Usage`] when the jailed inspector fails.
pub fn install_registry_deps_for_project(
    snapshot: &crate::project::PackageSnapshot,
    allow_build_scripts: bool,
) -> Result<Catalog, CliError> {
    let manifest = snapshot.manifest();
    let project_root = manifest.root.as_path();
    snapshot.sidecar_rust_ffi().refuse(project_root)?;
    let entries = inspector_entries(&manifest.rust_ffi);
    if entries.is_empty() {
        return Ok(Catalog::default());
    }
    // A malformed `foreign` declaration is refused before any foreign code runs.
    let defines = snapshot_foreign_defines(snapshot)?;
    let json = run_inspector_job(
        &InspectorJob::Manifest { entries: &entries },
        allow_build_scripts,
        InspectorPosture::JailOnly,
    )
    .map_err(|e| match e {
        CliError::Usage(msg) => map_inspector_error(msg),
        other => other,
    })?;
    install_regen_output(project_root, &manifest.rust_ffi, &defines, &json)
}

/// Install the jailed inspector's `json` output for the crates `rust_ffi`
/// declares into the project root's FFI cache, and return their catalog.
///
/// Every item is claimed against the declared set before any is installed.
///
/// # Errors
/// [`CliError::Usage`] on undecodable output or an undeclared, repeated or
/// missing crate (see [`claim_inspection_items`]); the merge and install
/// errors otherwise.
fn install_regen_output(
    project_root: &Path,
    rust_ffi: &crate::project::RustFfi,
    defines: &ForeignDefines,
    json: &str,
) -> Result<Catalog, CliError> {
    let val: serde_json::Value = serde_json::from_str(json)
        .map_err(|e| CliError::Usage(text::msg::ffi_regen_invalid_json(&e)))?;
    let items: Vec<serde_json::Value> = match val {
        serde_json::Value::Array(items) => items,
        one @ serde_json::Value::Object(_) => vec![one],
        other => {
            return Err(CliError::Usage(text::msg::ffi_regen_unexpected_shape(
                &other,
            )));
        }
    };
    let installed = install_project_set(project_root, rust_ffi, None, &items, defines, false)?;
    let cache = FfiCache::at_project_root(project_root);
    admitted_catalog(
        crates_of_installed(&cache, &installed)?,
        rust_ffi,
        project_root,
        cache.root(),
    )
}

/// The crates a cache holding exactly `installed` reads back, in slug order,
/// derived from the validated documents without opening it.
///
/// # Errors
/// The diagnostic of a package no crate view can be derived from.
fn crates_of_installed(
    cache: &FfiCache,
    installed: &[(ipe_ffi::pkginfo::PkgInfo, ipe_ffi::driver::ArtifactPaths)],
) -> Result<Vec<InstalledCrate>, CliError> {
    let mut crates = installed
        .iter()
        .map(|(pkg, _)| {
            let slug = ipe_ffi::driver::FfiSlug::of(pkg.name_pkg()).map_err(|defect| {
                ffi_build_error(ipe_ffi::diag::Diagnostic::SlugRefused {
                    name: pkg.name().to_owned(),
                    defect,
                })
            })?;
            ipe_ffi::driver::installed_crate_from_pkg(slug, pkg, cache).map_err(ffi_build_error)
        })
        .collect::<Result<Vec<_>, CliError>>()?;
    crates.sort_by(|a, b| a.slug.cmp(&b.slug));
    Ok(crates)
}

/// Install the project's whole inspected set, the `wrapper` document first, all of it or none.
///
/// Every registry item is claimed against the declared crates, merged with the
/// project's `foreign` declarations `defines` and decoded before anything is
/// written; the set is then written in one [`ipe_ffi::driver::install_set`], so
/// a later item's refusal never leaves an earlier one, or the wrapper, in the
/// cache.
///
/// # Errors
/// As [`claim_inspection_items`] and [`merge_project_provides`]; an item's
/// decode or the set's write diagnostic through [`ffi_build_error`] (the merged
/// item's raw log first when `verbose`).
fn install_project_set(
    project_root: &Path,
    rust_ffi: &crate::project::RustFfi,
    wrapper: Option<ipe_ffi::driver::Installable>,
    items: &[serde_json::Value],
    defines: &ForeignDefines,
    verbose: bool,
) -> Result<Vec<(ipe_ffi::pkginfo::PkgInfo, ipe_ffi::driver::ArtifactPaths)>, CliError> {
    let claimed = claim_inspection_items(items, &declared_crate_names(rust_ffi))?;
    let mut set: Vec<ipe_ffi::driver::Installable> = wrapper.into_iter().collect();
    for (item, item_crate) in claimed {
        // The declared crate the item describes is the key a qualified
        // `foreign` declaration matches against.
        let merged = merge_project_provides(defines, rust_ffi, &item.to_string(), item_crate)?;
        let decoded = ipe_ffi::driver::Installable::decode(&merged).map_err(|diag| {
            if verbose {
                emit_raw_inspector_log(&merged);
            }
            ffi_build_error(diag)
        })?;
        set.push(decoded);
    }
    ipe_ffi::driver::install_set(&FfiCache::at_project_root(project_root), set)
        .map_err(ffi_build_error)
}

/// `ipe rust <add|remove|install> …` — the Rust foreign-function group.
///
/// Bare `ipe rust` prints the group's own `--help` page (the single source of
/// truth in `help::command`). Every subcommand dispatches to the existing FFI
/// command body unchanged.
///
/// # Errors
/// [`CliError`] on an unknown subcommand or any subcommand failure.
pub fn run_rust(rest: &[String]) -> Result<(), CliError> {
    match rest.split_first() {
        // A bare `ipe rust` is misuse, not a help request: fail closed with the
        // usage hint so the dispatcher shows the `--help` page and exits
        // non-zero — matching bare `ipe package`. An explicit `ipe rust --help`
        // is still honoured as a help request upstream.
        None => Err(CliError::Usage(text::msg::rust_usage())),
        Some((sub, args)) if sub == "add" => run_add(args),
        Some((sub, args)) if sub == "remove" => run_remove(args),
        Some((sub, args)) if sub == "install" => run_install(args),
        Some((sub, _)) => Err(crate::cli_args::usage_unknown_subcommand(
            "rust",
            sub,
            "add, remove, or install",
        )),
    }
}

/// `ipe rust add <crate>[@<version>] [--features a,b] [--yes] [--verbose]`.
///
/// # Errors
/// [`CliError`] on misuse, a refused inspection, or a cache-write failure.
pub fn run_add(rest: &[String]) -> Result<(), CliError> {
    let mut krate: Option<String> = None;
    let mut features: Vec<String> = Vec::new();
    let mut assume_yes = false;
    let mut allow_build_scripts = false;
    let mut verbose = false;
    let mut it = rest.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--features" => {
                let raw = it.next().ok_or_else(|| {
                    CliError::Usage(text::msg::flag_needs_value(&"rust add", &"--features"))
                })?;
                // Parse, don't validate: gate each feature name at the boundary
                // before it can reach the emitted manifest's `features` array.
                for feat in raw.split(',') {
                    let gated = FeatureName::parse(feat)
                        .map_err(|defect| CliError::Usage(crate::text::Message::relay(&defect)))?;
                    features.push(gated.as_str().to_owned());
                }
            }
            "--yes" => assume_yes = true,
            "--allow-build-scripts" => allow_build_scripts = true,
            "--verbose" => verbose = true,
            other if krate.is_none() => krate = Some(other.to_owned()),
            _ => {
                return Err(CliError::Usage(text::msg::rust_add_usage()));
            }
        }
    }
    let raw = krate.ok_or(CliError::Usage(text::msg::rust_add_usage()))?;
    let spec = CrateSpec::parse(&raw)
        .map_err(|diag| CliError::Usage(crate::text::Message::relay(&diag)))?;
    let project_root = Path::new(".");
    // The crate is recorded in `package.ipe`: refuse before compiling anything when there is none.
    held_rust_project(project_root)?;

    if !assume_yes {
        use std::io::Write as _;
        crate::screen::chatter(
            crate::screen::Stream::Stderr,
            crate::screen::Tone::Text,
            &ipe_ffi::driver::trust_summary(spec.name(), "", None, 0),
        );
        crate::screen::prompt("[y/N] ");
        let _ = crate::progress::Door::Stdout.flush();
        if !crate::read_yes_no() {
            return Err(CliError::Usage(text::msg::rust_add_aborted()));
        }
    }

    let posture = InspectorPosture::of_developer_command();
    add_one(
        project_root,
        &spec,
        &features,
        allow_build_scripts,
        verbose,
        posture,
    )
}

/// `ipe rust remove <crate>`.
///
/// # Errors
/// [`CliError`] on misuse or a cache-delete failure.
pub fn run_remove(rest: &[String]) -> Result<(), CliError> {
    let named = match rest {
        [raw] => ipe_ffi::pkginfo::PackageName::parse(raw)
            .ok()
            .and_then(|name| ipe_ffi::driver::FfiSlug::of(&name).ok())
            .map(|slug| (raw, slug)),
        _ => None,
    };
    let Some((raw, slug)) = named else {
        return Err(CliError::Usage(text::msg::rust_remove_usage()));
    };
    drop_removed_crate(Path::new("."), raw, &slug)?;
    crate::screen::Screen::new(crate::screen::Stream::Stdout)
        .line(crate::screen::Tone::Text, &format!("removed `{raw}`"))
        .emit();
    Ok(())
}

/// `ipe rust install [--yes] [--allow-build-scripts] [--verbose]` — (re)inspect every
/// rust-dependency crate the project's manifest binds, honouring each entry's
/// version pin and feature list.
///
/// The crate and wrapper set is the project's parsed `package.ipe`
/// `rustDependencies` and `wrapper`; a sibling `ipe.toml` with a `rust` table is
/// refused.
///
/// # Errors
/// [`CliError`] on misuse, a missing manifest, or any per-crate failure.
#[allow(clippy::too_many_lines)] // one linear command body: parse manifest, prompt, inspect, per-crate merge+install
pub fn run_install(rest: &[String]) -> Result<(), CliError> {
    let mut assume_yes = false;
    let mut allow_build_scripts = false;
    let mut verbose = false;
    for flag in rest {
        match flag.as_str() {
            "--yes" => assume_yes = true,
            "--allow-build-scripts" => allow_build_scripts = true,
            "--verbose" => verbose = true,
            _ => {
                return Err(CliError::Usage(text::msg::rust_install_usage()));
            }
        }
    }
    let project_root = Path::new(".");
    let Some(rust_ffi) = project_rust_ffi(project_root)? else {
        return Err(CliError::Usage(text::msg::rust_install_no_manifest()));
    };
    if rust_ffi.is_empty() {
        crate::screen::Screen::new(crate::screen::Stream::Stdout)
            .line(
                crate::screen::Tone::Text,
                text::msg::rust_install_no_manifest().as_str(),
            )
            .emit();
        return Ok(());
    }
    let posture = InspectorPosture::of_developer_command();
    let cache = FfiCache::at_project_root(project_root);
    // The `wrapper` local crate is inspected + bound like any dependency, from
    // its package-jailed path. It joins the registry set and is written with
    // it, so a registry refusal leaves no wrapper behind.
    let wrapper = rust_ffi
        .wrapper
        .as_ref()
        .map(|wrapper| prepare_wrapper(&cache, wrapper, assume_yes, allow_build_scripts, posture))
        .transpose()?;
    let entries = inspector_entries(&rust_ffi);
    if entries.is_empty() {
        let defines = scan_foreign_defines(&project_root.join("src"))?;
        let installed =
            install_project_set(project_root, &rust_ffi, wrapper, &[], &defines, verbose)?;
        report_installed(&installed, rust_ffi.wrapper.is_some());
        return Ok(());
    }
    // Bare `ipe rust install` COMPILES every listed untrusted crate — the same
    // build-script/proc-macro RCE surface `ipe add` gates. Prompt once for the
    // whole list; reserve the silent path for an explicit `--yes`.
    if !assume_yes {
        use std::io::Write as _;
        let names: Vec<&str> = rust_ffi
            .dependencies
            .keys()
            .map(CrateName::as_str)
            .collect();
        crate::screen::chatter(
            crate::screen::Stream::Stderr,
            crate::screen::Tone::Text,
            &format!(
                "About to fetch and COMPILE untrusted code for {} crate(s): {}\n\
                 Compiling runs each crate's build scripts and proc-macros (inside the isolation jail).",
                names.len(),
                names.join(", ")
            ),
        );
        crate::screen::prompt("Continue? [y/N] ");
        let _ = crate::progress::Door::Stdout.flush();
        if !crate::read_yes_no() {
            return Err(CliError::Usage(text::msg::install_aborted()));
        }
    }
    // ONE inspector invocation for the whole list: the cross-crate impl
    // index is process-global, so a trait method defined in one dependency
    // and implemented for a sibling's type (the async-SDK `send` shape)
    // binds only when every crate is inspected together.
    let json = run_inspector_job(
        &InspectorJob::Manifest { entries: &entries },
        allow_build_scripts,
        posture,
    )
    .map_err(|e| match e {
        CliError::Usage(msg) => map_inspector_error(msg),
        other => other,
    })?;
    let val: serde_json::Value = serde_json::from_str(&json)
        .map_err(|e| CliError::Usage(text::msg::ffi_install_invalid_json(&e)))?;
    let items: Vec<serde_json::Value> = match val {
        serde_json::Value::Array(items) => items,
        one @ serde_json::Value::Object(_) => vec![one],
        other => {
            return Err(CliError::Usage(text::msg::ffi_install_unexpected_shape(
                &other,
            )));
        }
    };
    let defines = scan_foreign_defines(&project_root.join("src"))?;
    let installed =
        install_project_set(project_root, &rust_ffi, wrapper, &items, &defines, verbose)?;
    report_installed(&installed, rust_ffi.wrapper.is_some());
    Ok(())
}

/// Report each package `ipe rust install` wrote; the first is the wrapper when `has_wrapper`.
fn report_installed(
    installed: &[(ipe_ffi::pkginfo::PkgInfo, ipe_ffi::driver::ArtifactPaths)],
    has_wrapper: bool,
) {
    for (index, (pkg, paths)) in installed.iter().enumerate() {
        let wrapper = has_wrapper && index == 0;
        if wrapper {
            crate::screen::Screen::new(crate::screen::Stream::Stdout)
                .line(crate::screen::Tone::Text, &added_line(pkg, paths, true))
                .emit();
        } else {
            crate::screen::chatter(
                crate::screen::Stream::Stderr,
                crate::screen::Tone::Text,
                &added_line(pkg, paths, false),
            );
        }
    }
}

/// One `[[rust.define.closure]]` manifest entry — the author-declared surface
/// that turns an Ipê function value into a Rust `dyn Fn` of an exact signature.
///
/// This is Rust-side native code shown to the user under informed consent, like
/// any `[rust.*]` surface; it never routes untrusted text into emitted Rust —
/// the `signature` is re-parsed through the closed [`ipe_ffi`] carrier/bound
/// gate (`ClosureSig`) in the driver's `PkgInfo` decode, so a malformed entry
/// over-drops rather than emit-and-cargo-fail, and the wrapper the driver mints
/// lives in the unforgeable `FfiInterface` module exactly like every other
/// binding (user `.ipe` source still cannot mint a `ForeignCall`).
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ManifestDefineClosure {
    /// The dependency this closure adapter augments (the `[rust.dependencies]`
    /// key). Empty ⇒ attach to the sole dependency (an ambiguity when there is
    /// more than one, refused at merge).
    pub(crate) krate: String,
    /// The wrapper name (the Ipê-facing binding / tri-artifact key).
    pub(crate) name: String,
    /// The exact author-declared target signature, verbatim from the manifest.
    /// It reaches emitted Rust only after re-parsing through `ClosureSig`.
    pub(crate) signature: String,
}

/// One `[[rust.define.struct]]` manifest entry — the author-declared surface
/// that DEFINES a nominal Rust type (a record of owned carrier fields, with an
/// allowlisted `#[derive]` set) plus a constructor wrapper.
///
/// Like the closure surface, this is Rust-side native code shown under informed
/// consent; it never routes untrusted text into emitted Rust — the type name,
/// every field name/type, and every derive re-parse through the driver's closed
/// `StructDef` gate in `PkgInfo` decode, so a malformed entry over-drops rather
/// than emit-and-cargo-fail, and the wrapper lives in the unforgeable
/// `FfiInterface` module exactly like every other binding.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ManifestDefineStruct {
    /// The dependency this struct augments (empty ⇒ the sole dependency).
    pub(crate) krate: String,
    /// The constructor wrapper name (the Ipê-facing binding / tri-artifact key).
    pub(crate) ctor: String,
    /// The Rust type name to define.
    pub(crate) struct_name: String,
    /// The struct fields as `(name, carrier-spelling)` pairs, in order.
    pub(crate) fields: Vec<(String, String)>,
    /// The requested derive tokens (validated against the closed allowlist in
    /// the driver, never rendered raw).
    pub(crate) derives: Vec<String>,
}

/// One `[[rust.define.enum]]` manifest entry — the author-declared surface that
/// DEFINES a nominal Rust `enum` (a sum of unit / tuple-payload variants over
/// owned carriers, with an allowlisted `#[derive]` set) plus one constructor
/// wrapper per variant. This is the P4 `define` form — the shape an Iced/TEA
/// `Message` needs.
///
/// Like the struct surface, this is Rust-side native code shown under informed
/// consent; it never routes untrusted text into emitted Rust — the enum name,
/// every variant name/payload type, and every derive re-parse through the
/// driver's closed `EnumDef` gate in `PkgInfo` decode, so a malformed entry
/// over-drops rather than emit-and-cargo-fail, and the wrappers live in the
/// unforgeable `FfiInterface` module exactly like every other binding.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ManifestDefineEnum {
    /// The dependency this enum augments (empty ⇒ the sole dependency).
    pub(crate) krate: String,
    /// The constructor-wrapper prefix (the Ipê-facing binding / tri-artifact
    /// key). Each variant's constructor is named `<ctor>_<snake(variant)>`.
    pub(crate) ctor: String,
    /// The Rust enum name to define.
    pub(crate) enum_name: String,
    /// The variants as `(name, payload-carrier-spellings)` pairs, in order.
    /// An empty payload list is a unit variant.
    pub(crate) variants: Vec<(String, Vec<String>)>,
    /// The requested derive tokens (validated against the closed allowlist in
    /// the driver, never rendered raw).
    pub(crate) derives: Vec<String>,
}

/// The `snake_case` of a Rust type name (`CounterState` → `counter_state`), for
/// the default constructor-wrapper name.
pub(crate) fn to_snake_case(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 4);
    for (i, c) in s.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if i != 0 {
                out.push('_');
            }
            out.push(c.to_ascii_lowercase());
        } else {
            out.push(c);
        }
    }
    out
}

/// Whether a `[[rust.define.*]]` entry keyed by `entry_crate` attaches to
/// `crate_name`: a qualified entry matches by name; an unqualified one attaches
/// only when the crate is the SOLE dependency (`sole_dep`).
fn define_attaches(entry_crate: &str, crate_name: &str, sole_dep: bool) -> bool {
    if entry_crate.is_empty() {
        sole_dep
    } else {
        entry_crate == crate_name
    }
}

/// Refuse an unqualified `[[rust.define.*]]` entry under a multi-crate manifest
/// (it cannot be attributed to one crate — parse, don't validate at the manifest
/// boundary). `kind` names the surface for the diagnostic; `name` the entry.
fn reject_ambiguous_define<'a>(
    kind: &str,
    sole_dep: bool,
    mut unqualified: impl Iterator<Item = &'a str>,
) -> Result<(), CliError> {
    if !sole_dep && let Some(name) = unqualified.next() {
        return Err(CliError::ProjectRefused(
            text::msg::ffi_define_crate_ambiguous(&kind, &name),
        ));
    }
    Ok(())
}

/// Merge every `[[rust.define.closure]]` / `[[rust.define.struct]]` entry that
/// targets `crate_name` into the crate's inspection JSON, as synthetic
/// `functions` carrying the wire flags the driver's `PkgInfo` decode reads.
///
/// The driver's `install_from_inspection` already accepts the merged document
/// and decodes each synthetic entry through the same gate as an inspected
/// function (an ill-formed `signature`/struct over-drops at decode, never
/// emit-and-cargo-fail). The trust gate is intact: the entry is author-declared
/// native code the driver mints into the `FfiInterface` module — user `.ipe`
/// source never sees it.
///
/// An entry whose `crate` is empty attaches to `crate_name` only when it is the
/// SOLE dependency (`sole_dep`); an unqualified entry under a multi-crate
/// manifest is ambiguous and refused, never silently attached to every crate.
/// Refuse any unqualified `foreign`/`[[rust.define.*]]` entry under a
/// multi-crate manifest, across all four surfaces (closure/struct/enum/opaque).
fn reject_ambiguous_defines(
    closures: &[ManifestDefineClosure],
    structs: &[ManifestDefineStruct],
    enums: &[ManifestDefineEnum],
    opaques: &[ManifestDefineOpaque],
    sole_dep: bool,
) -> Result<(), CliError> {
    reject_ambiguous_define(
        "closure",
        sole_dep,
        closures
            .iter()
            .filter(|c| c.krate.is_empty())
            .map(|c| c.name.as_str()),
    )?;
    reject_ambiguous_define(
        "struct",
        sole_dep,
        structs
            .iter()
            .filter(|s| s.krate.is_empty())
            .map(|s| s.ctor.as_str()),
    )?;
    reject_ambiguous_define(
        "enum",
        sole_dep,
        enums
            .iter()
            .filter(|e| e.krate.is_empty())
            .map(|e| e.ctor.as_str()),
    )?;
    reject_ambiguous_define(
        "opaque",
        sole_dep,
        opaques
            .iter()
            .filter(|o| o.krate.is_empty())
            .map(|o| o.ipe_name.as_str()),
    )
}

/// Build the synthetic `functions` entries the driver decodes for every
/// closure/struct/enum define that attaches to `crate_name` — the DEFINE
/// surfaces that mint a Rust type or adapter. Opaque declarations are NOT
/// functions; they merge into `declaredOpaques` separately.
fn build_synthetic_functions(
    crate_name: &str,
    closures: &[ManifestDefineClosure],
    structs: &[ManifestDefineStruct],
    enums: &[ManifestDefineEnum],
    sole_dep: bool,
) -> Vec<serde_json::Value> {
    closures
        .iter()
        .filter(|c| define_attaches(&c.krate, crate_name, sole_dep))
        .map(|c| {
            serde_json::json!({
                "name": c.name,
                "effect": "pure",
                "isClosureAdapter": true,
                "closureSig": c.signature,
            })
        })
        .chain(
            structs
                .iter()
                .filter(|s| define_attaches(&s.krate, crate_name, sole_dep))
                .map(|s| {
                    let fields: Vec<serde_json::Value> = s
                        .fields
                        .iter()
                        .map(|(n, t)| serde_json::json!({ "name": n, "type": t }))
                        .collect();
                    serde_json::json!({
                        "name": s.ctor,
                        "effect": "pure",
                        "isStructCtor": true,
                        "structName": s.struct_name,
                        "structFields": fields,
                        "structDerives": s.derives,
                    })
                }),
        )
        .chain(
            enums
                .iter()
                .filter(|e| define_attaches(&e.krate, crate_name, sole_dep))
                .map(|e| {
                    let variants: Vec<serde_json::Value> = e
                        .variants
                        .iter()
                        .map(|(n, payload)| serde_json::json!({ "name": n, "payload": payload }))
                        .collect();
                    serde_json::json!({
                        "name": e.ctor,
                        "effect": "pure",
                        "isEnumDef": true,
                        "enumName": e.enum_name,
                        "enumVariants": variants,
                        "enumDerives": e.derives,
                    })
                }),
        )
        .collect()
}

fn merge_provides(
    inspection_json: &str,
    crate_name: &str,
    closures: &[ManifestDefineClosure],
    structs: &[ManifestDefineStruct],
    enums: &[ManifestDefineEnum],
    opaques: &[ManifestDefineOpaque],
    sole_dep: bool,
) -> Result<String, CliError> {
    reject_ambiguous_defines(closures, structs, enums, opaques, sole_dep)?;
    let synthetic = build_synthetic_functions(crate_name, closures, structs, enums, sole_dep);
    let attached_opaques: Vec<&ManifestDefineOpaque> = opaques
        .iter()
        .filter(|o| define_attaches(&o.krate, crate_name, sole_dep))
        .collect();
    if synthetic.is_empty() && attached_opaques.is_empty() {
        return Ok(inspection_json.to_owned());
    }
    let mut doc: serde_json::Value = serde_json::from_str(inspection_json)
        .map_err(|e| CliError::Usage(text::msg::ffi_inspection_not_object_detail(&e)))?;
    if !synthetic.is_empty() {
        let obj = doc
            .as_object_mut()
            .ok_or_else(|| CliError::Usage(text::msg::ffi_inspection_not_object()))?;
        let serde_json::Value::Array(functions) = obj
            .entry("functions")
            .or_insert_with(|| serde_json::Value::Array(Vec::new()))
        else {
            return Err(CliError::Usage(
                text::msg::ffi_inspection_functions_not_array(),
            ));
        };
        functions.extend(synthetic);
    }
    merge_declared_opaques(&mut doc, crate_name, &attached_opaques)?;
    Ok(doc.to_string())
}

/// Resolve each attached `foreign … kind = Opaque "<Type>"` against the crate's
/// own inspection and merge the survivors into the doc's `declaredOpaques` map
/// (Ipê handle nominal → absolute Rust path).
///
/// Fail-closed at every step, so a handle is minted only over a type the
/// inspector actually reported AND left opaque:
///   - the named type must appear in the inspection's reported `types`;
///   - it must NOT have surfaced transparently (a transparent record/union is a
///     value type, not a handle) — a transparent target is refused;
///   - the resolved Rust path is rendered absolute (`::crate::Type`) so it
///     matches the opaque-path spelling the emitter and the asserted-call
///     validator resolve against.
fn merge_declared_opaques(
    doc: &mut serde_json::Value,
    crate_name: &str,
    opaques: &[&ManifestDefineOpaque],
) -> Result<(), CliError> {
    if opaques.is_empty() {
        return Ok(());
    }
    // The inspection's reported foreign types: `{ name, rustPath, kind }`. A
    // classification error leaves a type opaque, so this reads the RAW reports
    // and treats a transparent classification (via `ForeignTypeCatalog`) as the
    // only disqualifier — everything else the inspector reported stays a handle.
    let types = doc
        .get("types")
        .and_then(serde_json::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let transparent = transparent_type_names(&types);

    let mut declared: serde_json::Map<String, serde_json::Value> = serde_json::Map::new();
    for o in opaques {
        let reported = types.iter().find(|t| {
            t.get("name").and_then(serde_json::Value::as_str) == Some(o.rust_type.as_str())
        });
        let Some(reported) = reported else {
            return Err(CliError::ProjectRefused(
                text::msg::ffi_opaque_unknown_type(&o.ipe_name, &o.rust_type, &crate_name),
            ));
        };
        if transparent.contains(o.rust_type.as_str()) {
            return Err(CliError::ProjectRefused(
                text::msg::ffi_opaque_is_transparent(&o.ipe_name, &o.rust_type),
            ));
        }
        let rust_path = reported
            .get("rustPath")
            .and_then(serde_json::Value::as_str)
            .filter(|p| !p.is_empty())
            .ok_or_else(|| {
                CliError::ProjectRefused(text::msg::ffi_opaque_without_path(
                    &o.ipe_name,
                    &o.rust_type,
                ))
            })?;
        let absolute = if rust_path.starts_with("::") {
            rust_path.to_owned()
        } else {
            format!("::{rust_path}")
        };
        if let Some(prev) = declared.get(o.ipe_name.as_str())
            && prev.as_str() != Some(absolute.as_str())
        {
            return Err(CliError::ProjectRefused(
                text::msg::ffi_opaque_declared_twice(&o.ipe_name),
            ));
        }
        declared.insert(o.ipe_name.clone(), serde_json::Value::String(absolute));
    }
    if let Some(obj) = doc.as_object_mut() {
        obj.insert(
            "declaredOpaques".to_owned(),
            serde_json::Value::Object(declared),
        );
    }
    Ok(())
}

/// The reported-type names the representation classifier surfaces TRANSPARENTLY
/// (a value record or closed union) — the set a `foreign … Opaque` target may
/// not name, since a transparent type is a value, not a handle.
fn transparent_type_names(types: &[serde_json::Value]) -> BTreeSet<String> {
    let doc = serde_json::json!({
        "pkg": "opaque_probe",
        "name": "opaque_probe",
        "version": "0.0.0",
        "errors": [],
        "types": types,
    });
    // A probe decode failure never widens the opaque surface: if the axis cannot
    // be classified, treat nothing as transparent (the inspected-type membership
    // check is the primary gate).
    ipe_ffi::pkginfo::PkgInfo::decode_json(&doc.to_string()).map_or_else(
        |_| BTreeSet::new(),
        |pkg| pkg.foreign_types().transparent().keys().cloned().collect(),
    )
}

/// One `foreign X = { crate = "…", kind = Opaque "<Type>" }` declaration — an
/// OPAQUE Ipê handle minted over a crate type the inspector reports but does not
/// destructure (a `Connection`, `Hasher`, …). No fields, no constructor: the
/// handle is a runtime-owned resource whose value never crosses transparently.
///
/// The declaration DECLARES the nominal so a `.fn` method that takes or returns
/// the handle (`connect : () -> Connection`) resolves against the crate's opaque
/// map without the program importing `Rust.<Crate>`. It is fail-closed: the named
/// type must be an inspected opaque type of the crate (a reported `types` entry
/// that did NOT surface transparently) — an un-inspectable or transparent target
/// is refused at merge, never minted blind.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ManifestDefineOpaque {
    /// The dependency this handle names (empty ⇒ the sole dependency).
    pub(crate) krate: String,
    /// The Ipê-facing handle nominal (the `foreign <Name>` head).
    pub(crate) ipe_name: String,
    /// The inspected crate type's reported name — resolved to its absolute Rust
    /// path against the crate's inspection at merge, then validated opaque.
    pub(crate) rust_type: String,
}

/// A single `foreign` declaration extracted from a `.ipe` source file, ready for
/// lifting into a `ManifestDefine*` value.
///
/// Four shapes, each selected by the record's `kind` field:
///
/// - `Struct` — `{ crate = "…", kind = Struct { field = Carrier }, derives = [ … ] }`
/// - `Enum`   — `{ crate = "…", kind = Enum [ Variant "Name" [ Carrier ] ], derives = [ … ] }`
/// - `Closure`— `{ crate = "…", kind = Closure { args = [ Carrier ], returns = Carrier } }`
/// - `Opaque` — `{ crate = "…", kind = Opaque "<Type>" }`
///
/// The `Struct`/`Enum`/`Closure` shapes DEFINE a nominal in the emitted
/// `_bindings.rs`, byte-identical to what the TOML `[[rust.define.*]]` readers
/// produced; `Opaque` DECLARES a handle over an existing inspected crate type.
#[derive(Debug, PartialEq, Eq)]
enum ForeignDefine {
    Struct(ManifestDefineStruct),
    Enum(ManifestDefineEnum),
    Closure(ManifestDefineClosure),
    Opaque(ManifestDefineOpaque),
}

/// The tuple returned by `scan_foreign_defines`:
/// `(closures, structs, enums, opaques)`.
type ForeignDefines = (
    Vec<ManifestDefineClosure>,
    Vec<ManifestDefineStruct>,
    Vec<ManifestDefineEnum>,
    Vec<ManifestDefineOpaque>,
);

/// Walk every `.ipe` source file reachable from `src_root`, parse each module,
/// and extract its `foreign` declarations, lifting each inert `Foreign` record
/// into a `ManifestDefine*` value through the same record-reading discipline the
/// package-manifest pipeline uses.
///
/// A parse error in any source module is silently skipped here — the compile
/// pipeline will surface it with full context moments later. A malformed
/// `foreign` declaration (invalid carrier, unknown kind, …) is a typed refusal
/// returned as an `Err` with a `CliError::ProjectRefused` carrying the source
/// path and reason: the project's source is wrong, not the command line.
///
/// The returned vectors are the exact same `ManifestDefine*` shapes the TOML
/// readers produce, so they feed unchanged into `merge_provides`.
pub(crate) fn scan_foreign_defines(src_root: &Path) -> Result<ForeignDefines, CliError> {
    // A missing or unreadable source dir, and any file in it that cannot be
    // read as source, is left to the compiler to report.
    let Ok(Some(src)) = open_project_dir(crate::PathRole::Project, src_root, &[]) else {
        return Ok(ForeignDefines::default());
    };
    let ipe_files = read_source_tree(
        crate::PathRole::Project,
        src,
        src_root,
        IPE_SOURCES,
        MANIFEST_CAP,
        Unreadable::Skip,
    )?;

    foreign_defines_of(
        ipe_files
            .iter()
            .map(|(file, text)| (file.as_path(), text.as_str())),
    )
}

/// The `foreign` declarations of the modules `snapshot` captured: the ones a
/// package verdict judges, no source file read again.
///
/// # Errors
/// As [`foreign_defines_of`].
fn snapshot_foreign_defines(
    snapshot: &crate::project::PackageSnapshot,
) -> Result<ForeignDefines, CliError> {
    foreign_defines_of(
        snapshot
            .sources()
            .values()
            .map(|(file, text)| (file.as_path(), text.as_str())),
    )
}

/// Lift the `foreign` declarations of `files`, each a source path and its text.
///
/// # Errors
/// [`CliError::ProjectRefused`] for a malformed `foreign` declaration; a file
/// that does not parse is skipped, for the compiler to report.
fn foreign_defines_of<'a>(
    files: impl IntoIterator<Item = (&'a Path, &'a str)>,
) -> Result<ForeignDefines, CliError> {
    let mut closures = Vec::new();
    let mut structs = Vec::new();
    let mut enums = Vec::new();
    let mut opaques = Vec::new();
    for (file, text) in files {
        // Fast reject: skip files with no `foreign` keyword.
        if !text.contains("foreign") {
            continue;
        }
        let mut interner = ipe_intern::Interner::new();
        let Ok(module) = ipe_parse::parse_module(text, &mut interner) else {
            continue; // compile pipeline surfaces parse errors
        };
        if module.foreigns.is_empty() {
            continue;
        }
        let reader = ForeignReader {
            interner: &interner,
            src: text,
            file,
        };
        for foreign in &module.foreigns {
            match reader.lift_foreign(foreign)? {
                ForeignDefine::Struct(s) => structs.push(s),
                ForeignDefine::Enum(e) => enums.push(e),
                ForeignDefine::Closure(c) => closures.push(c),
                ForeignDefine::Opaque(o) => opaques.push(o),
            }
        }
    }
    Ok((closures, structs, enums, opaques))
}

/// Borrowed context for lifting one `ForeignDecl` into a `ForeignDefine`.
struct ForeignReader<'a> {
    interner: &'a ipe_intern::Interner,
    src: &'a str,
    file: &'a Path,
}

impl ForeignReader<'_> {
    /// Resolve a `Symbol` to its interned text, or `""` on failure.
    fn text(&self, sym: ipe_intern::Symbol) -> &str {
        self.interner.resolve(sym).unwrap_or("")
    }

    /// Emit a project-state refusal with a source location prefix.
    ///
    /// The reason is a [`text::Message`], so only a catalog entry or a sealed
    /// typed refusal can spell one.
    fn reject(&self, span: ipe_diagnostics::Span, reason: &text::Message) -> CliError {
        let (line, col) = line_col_from_span(self.src, span.lo);
        CliError::ProjectRefused(text::msg::located_refusal(
            &self.file.display(),
            &line,
            &col,
            &reason,
        ))
    }

    /// Lift one `ForeignDecl` into a `ForeignDefine`, refusing with a span if the
    /// declaration body is not a valid inert `Foreign` record.
    ///
    /// The body is a record literal `{ crate = "…", kind = <Kind>, derives = [ … ] }`.
    /// `crate` and `kind` are required; `derives` and `ctor` are optional. The
    /// `kind` field selects the shape — `Struct { … }`, `Enum [ … ]`,
    /// `Closure { … }`, or `Opaque` — and each maps to the same `ManifestDefine*`
    /// value the TOML `[[rust.define.*]]` reader produces, so emitted Rust is
    /// unchanged. No field holds a function or effect: reading the record runs no
    /// author code.
    fn lift_foreign(
        &self,
        foreign: &ipe_diagnostics::Located<ipe_syntax::ForeignDecl>,
    ) -> Result<ForeignDefine, CliError> {
        let decl = &foreign.value;
        let name_text = self.text(decl.name.value).to_owned();

        let fields = self.expect_record(&decl.body)?;

        let mut krate: Option<String> = None;
        let mut kind_expr: Option<&ipe_syntax::Expr> = None;
        let mut derives: Vec<String> = Vec::new();
        let mut ctor: Option<String> = None;
        for (fname_loc, value) in fields {
            match self.text(fname_loc.value) {
                "crate" => krate = Some(self.expect_string(value)?),
                "kind" => kind_expr = Some(value),
                "derives" => derives = self.read_derives(value)?,
                "ctor" => ctor = Some(self.expect_string(value)?),
                other => {
                    return Err(self.reject(
                        fname_loc.span,
                        &text::msg::foreign_decl_unknown_field(&other),
                    ));
                }
            }
        }

        let krate = krate
            .ok_or_else(|| self.reject(foreign.span, &text::msg::foreign_decl_crate_required()))?;
        let kind_expr = kind_expr
            .ok_or_else(|| self.reject(foreign.span, &text::msg::foreign_decl_kind_required()))?;

        self.lift_kind(foreign, kind_expr, krate, name_text, derives, ctor)
    }

    /// Decode the `kind` field of a `Foreign` record into a `ForeignDefine`,
    /// carrying the already-read `crate`/`derives`/`ctor` fields.
    fn lift_kind(
        &self,
        foreign: &ipe_diagnostics::Located<ipe_syntax::ForeignDecl>,
        kind_expr: &ipe_syntax::Expr,
        krate: String,
        name: String,
        derives: Vec<String>,
        ctor: Option<String>,
    ) -> Result<ForeignDefine, CliError> {
        let (ctor_name, args) = self.expect_ctor_app(kind_expr, "a `kind`")?;
        match ctor_name {
            "Struct" => self.lift_struct(foreign, args, krate, name, derives, ctor),
            "Enum" => self.lift_enum(foreign, args, krate, name, derives, ctor),
            "Closure" => self.lift_closure(foreign, args, krate, name),
            "Opaque" => self.lift_opaque(foreign, args, krate, name),
            other => Err(self.reject(
                kind_expr.span,
                &text::msg::foreign_decl_unknown_kind(&other),
            )),
        }
    }

    /// Lift a `kind = Opaque "<Type>"` payload into a `ManifestDefineOpaque`. The
    /// argument is a single string LITERAL naming the inspected crate type; the
    /// fail-closed "must be an inspected opaque type" check happens later at
    /// `merge_provides`, where the crate's inspection is in hand.
    fn lift_opaque(
        &self,
        foreign: &ipe_diagnostics::Located<ipe_syntax::ForeignDecl>,
        args: &[ipe_syntax::Expr],
        krate: String,
        ipe_name: String,
    ) -> Result<ForeignDefine, CliError> {
        let type_arg = args.first().ok_or_else(|| {
            self.reject(
                foreign.span,
                &text::msg::foreign_decl_opaque_argument_required(),
            )
        })?;
        if args.len() > 1 {
            return Err(self.reject(
                type_arg.span,
                &text::msg::foreign_decl_opaque_one_argument(),
            ));
        }
        let rust_type = self.expect_string(type_arg)?;
        if rust_type.is_empty() {
            return Err(self.reject(type_arg.span, &text::msg::foreign_decl_opaque_empty()));
        }
        Ok(ForeignDefine::Opaque(ManifestDefineOpaque {
            krate,
            ipe_name,
            rust_type,
        }))
    }

    /// Lift a `kind = Struct { field = Carrier, … }` payload into a
    /// `ManifestDefineStruct`, byte-identical to the TOML path.
    fn lift_struct(
        &self,
        foreign: &ipe_diagnostics::Located<ipe_syntax::ForeignDecl>,
        args: &[ipe_syntax::Expr],
        krate: String,
        struct_name: String,
        derives: Vec<String>,
        ctor: Option<String>,
    ) -> Result<ForeignDefine, CliError> {
        let record_arg = args.first().ok_or_else(|| {
            self.reject(
                foreign.span,
                &text::msg::foreign_decl_struct_argument_required(),
            )
        })?;
        let fields = self.read_struct_fields(record_arg)?;
        if fields.is_empty() {
            return Err(self.reject(foreign.span, &text::msg::foreign_decl_struct_empty()));
        }

        let ctor = ctor.unwrap_or_else(|| format!("{}_new", to_snake_case(&struct_name)));
        Ok(ForeignDefine::Struct(ManifestDefineStruct {
            krate,
            ctor,
            struct_name,
            fields,
            derives,
        }))
    }

    /// Lift a `kind = Enum [ Variant "Name" [ Carrier, … ], … ]` payload into a
    /// `ManifestDefineEnum`, byte-identical to the TOML path.
    fn lift_enum(
        &self,
        foreign: &ipe_diagnostics::Located<ipe_syntax::ForeignDecl>,
        args: &[ipe_syntax::Expr],
        krate: String,
        enum_name: String,
        derives: Vec<String>,
        ctor: Option<String>,
    ) -> Result<ForeignDefine, CliError> {
        let list_arg = args.first().ok_or_else(|| {
            self.reject(
                foreign.span,
                &text::msg::foreign_decl_enum_argument_required(),
            )
        })?;
        let variants = self.read_enum_variants(list_arg)?;
        if variants.is_empty() {
            return Err(self.reject(foreign.span, &text::msg::foreign_decl_enum_empty()));
        }

        let ctor = ctor.unwrap_or_else(|| format!("{}_new", to_snake_case(&enum_name)));
        Ok(ForeignDefine::Enum(ManifestDefineEnum {
            krate,
            ctor,
            enum_name,
            variants,
            derives,
        }))
    }

    /// Lift a `kind = Closure { args = [ Carrier, … ], returns = Carrier }`
    /// payload into a `ManifestDefineClosure`, byte-identical to the TOML path.
    ///
    /// The record builds the canonical `Fn(P0, P1, …) -> R + Send + Sync +
    /// 'static` signature string the driver's `ClosureSig::parse` consumes; the
    /// bound set `{Send, Sync, 'static}` is implicit (the only set the sync adapter
    /// supports).
    fn lift_closure(
        &self,
        foreign: &ipe_diagnostics::Located<ipe_syntax::ForeignDecl>,
        args: &[ipe_syntax::Expr],
        krate: String,
        name: String,
    ) -> Result<ForeignDefine, CliError> {
        let record_arg = args.first().ok_or_else(|| {
            self.reject(
                foreign.span,
                &text::msg::foreign_decl_closure_argument_required(),
            )
        })?;
        let signature = self.read_closure_signature(record_arg)?;
        Ok(ForeignDefine::Closure(ManifestDefineClosure {
            krate,
            name,
            signature,
        }))
    }

    /// Read a `{ args = [ Carrier, … ], returns = Carrier }` record into the
    /// `Fn(P0, …) -> R + Send + Sync + 'static` signature string the driver
    /// decodes via `ClosureSig::parse`.
    ///
    /// Carriers are bare upper-case names: `Int`, `Float`, `Bool`, `Char`,
    /// `String`, `Bytes`, or an opaque handle name. An unknown carrier is
    /// rejected with a span.
    fn read_closure_signature(&self, expr: &ipe_syntax::Expr) -> Result<String, CliError> {
        let fields = self.expect_record(expr)?;
        let mut args_expr: Option<&ipe_syntax::Expr> = None;
        let mut returns_expr: Option<&ipe_syntax::Expr> = None;
        for (fname_loc, value) in fields {
            match self.text(fname_loc.value) {
                "args" => args_expr = Some(value),
                "returns" => returns_expr = Some(value),
                other => {
                    return Err(self.reject(
                        fname_loc.span,
                        &text::msg::foreign_decl_closure_unknown_field(&other),
                    ));
                }
            }
        }
        let args_expr = args_expr.ok_or_else(|| {
            self.reject(expr.span, &text::msg::foreign_decl_closure_args_required())
        })?;
        let returns_expr = returns_expr.ok_or_else(|| {
            self.reject(
                expr.span,
                &text::msg::foreign_decl_closure_returns_required(),
            )
        })?;

        let params = self.read_carrier_list(args_expr)?;
        let ret = self.read_carrier_type_from_expr(returns_expr)?;

        let sig = format!(
            "Fn({}) -> {} + Send + Sync + 'static",
            params.join(", "),
            ret
        );
        Ok(sig)
    }

    /// Read a list-literal of carrier names into their canonical spellings.
    fn read_carrier_list(&self, expr: &ipe_syntax::Expr) -> Result<Vec<String>, CliError> {
        use ipe_syntax::Expr_;
        let Expr_::List(items) = &expr.value else {
            return Err(self.reject(expr.span, &text::msg::foreign_decl_expected_carrier_list()));
        };
        items
            .iter()
            .map(|item| self.read_carrier_type_from_expr(item))
            .collect()
    }

    /// Read a `Struct { field = Carrier, … }` record payload into
    /// `(field-name, carrier-spelling)` pairs, in source order.
    ///
    /// In Ipê expression context, record literals use `=` for field assignment:
    /// `{ value = Int }`. The right-hand side is an upper-case name (a blessed
    /// carrier: `Int`, `String`, `Bool`, `Char`, `Float`, `Bytes`) or an opaque
    /// handle name (any bare upper-case identifier).
    fn read_struct_fields(
        &self,
        expr: &ipe_syntax::Expr,
    ) -> Result<Vec<(String, String)>, CliError> {
        let fields = self.expect_record(expr)?;
        let mut out = Vec::new();
        for (name_loc, val_expr) in fields {
            let field_name = self.text(name_loc.value).to_owned();
            let carrier = self.read_carrier_type_from_expr(val_expr)?;
            out.push((field_name, carrier));
        }
        Ok(out)
    }

    /// Read a carrier spelling from an expression that represents a field value
    /// in a record literal `{ field = Int }`. The parser produces `Int` as
    /// `Expr_::VarLocal("Int")`.
    fn read_carrier_type_from_expr(&self, expr: &ipe_syntax::Expr) -> Result<String, CliError> {
        use ipe_syntax::Expr_;
        match &expr.value {
            // Bare upper-case names: `Int`, `Float`, `Bool`, `Char`, `String`, `Bytes`,
            // or any opaque handle whose name starts with an ASCII upper-case letter.
            Expr_::VarLocal(sym) => {
                let n = self.text(*sym);
                match n {
                    "Int" => Ok("Int".to_owned()),
                    "Float" => Ok("Float".to_owned()),
                    "Bool" => Ok("Bool".to_owned()),
                    "Char" => Ok("Char".to_owned()),
                    "String" => Ok("String".to_owned()),
                    "Bytes" => Ok("Bytes".to_owned()),
                    other if other.chars().next().is_some_and(|c| c.is_ascii_uppercase()) => {
                        // Upper-case bare name → opaque handle.
                        Ok(other.to_owned())
                    }
                    other => {
                        Err(self
                            .reject(expr.span, &text::msg::foreign_decl_invalid_carrier(&other)))
                    }
                }
            }
            _ => Err(self.reject(expr.span, &text::msg::foreign_decl_expected_carrier())),
        }
    }

    /// Read a `derives = [ Default, Clone, Debug, … ]` list into derive token
    /// strings. Each element is a bare upper-case constructor naming a Rust
    /// derive; the closed allowlist (`ffi_derive_name`) is the single source of
    /// truth, so a misspelt derive is a refusal, never emitted Rust.
    fn read_derives(&self, expr: &ipe_syntax::Expr) -> Result<Vec<String>, CliError> {
        let items = self.expect_list(expr)?;
        let mut out = Vec::new();
        for item in items {
            let name = self.expect_ctor(item, "a derive")?;
            let derive = ffi_derive_name(name).ok_or_else(|| {
                self.reject(item.span, &text::msg::foreign_decl_unknown_derive(&name))
            })?;
            out.push(derive.to_owned());
        }
        Ok(out)
    }

    /// Read a `[ Variant "Name" [ Carrier, … ], … ]` list into
    /// `(variant-name, payload-carrier-spellings)` pairs.
    fn read_enum_variants(
        &self,
        expr: &ipe_syntax::Expr,
    ) -> Result<Vec<(String, Vec<String>)>, CliError> {
        let items = self.expect_list(expr)?;
        let mut out = Vec::new();
        for item in items {
            let (ctor, args) = self.expect_ctor_app(item, "a variant")?;
            if ctor != "Variant" {
                return Err(self.reject(
                    item.span,
                    &text::msg::foreign_decl_unknown_variant_ctor(&ctor),
                ));
            }
            let name_arg = args.first().ok_or_else(|| {
                self.reject(item.span, &text::msg::foreign_decl_variant_name_required())
            })?;
            let variant_name = self.expect_string(name_arg)?;
            if variant_name.is_empty()
                || !variant_name
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_uppercase())
            {
                return Err(self.reject(item.span, &text::msg::foreign_decl_variant_name_case()));
            }
            let payload = if let Some(payload_arg) = args.get(1) {
                self.read_carrier_list(payload_arg)?
            } else {
                Vec::new()
            };
            out.push((variant_name, payload));
        }
        Ok(out)
    }

    /// Require `expr` to be a record literal `{ … }`, returning its
    /// `(field-name, value)` pairs. Any other shape is rejected — a `foreign`
    /// declaration is inert data, never a computed value.
    fn expect_record<'e>(
        &self,
        expr: &'e ipe_syntax::Expr,
    ) -> Result<
        &'e [(
            ipe_diagnostics::Located<ipe_intern::Symbol>,
            ipe_syntax::Expr,
        )],
        CliError,
    > {
        use ipe_syntax::Expr_;
        match &expr.value {
            Expr_::Record(fields) => Ok(fields.as_slice()),
            _ => Err(self.reject(expr.span, &text::msg::foreign_decl_expected_record())),
        }
    }

    /// Require `expr` to be a bare nullary constructor, returning its name.
    /// `what` names the expected kind in the error.
    fn expect_ctor<'e>(&'e self, expr: &ipe_syntax::Expr, what: &str) -> Result<&'e str, CliError> {
        use ipe_syntax::Expr_;
        match &expr.value {
            Expr_::VarLocal(n) | Expr_::VarQual(_, n) => Ok(self.text(*n)),
            _ => Err(self.reject(expr.span, &text::msg::foreign_decl_expected_ctor(&what))),
        }
    }

    /// Require `expr` to be a constructor APPLIED to arguments (`Struct { … }`,
    /// `Variant "…" [ … ]`), returning `(ctor-name, args)`. A bare nullary
    /// constructor yields an empty argument slice.
    fn expect_ctor_app<'e>(
        &'e self,
        expr: &'e ipe_syntax::Expr,
        what: &str,
    ) -> Result<(&'e str, &'e [ipe_syntax::Expr]), CliError> {
        use ipe_syntax::Expr_;
        match &expr.value {
            Expr_::Call(callee, args) => {
                let name = match &callee.value {
                    Expr_::VarLocal(n) | Expr_::VarQual(_, n) => self.text(*n),
                    _ => {
                        return Err(self.reject(
                            callee.span,
                            &text::msg::manifest_read_expected_ctor_app(&what),
                        ));
                    }
                };
                Ok((name, args.as_slice()))
            }
            Expr_::VarLocal(n) | Expr_::VarQual(_, n) => Ok((self.text(*n), &[])),
            _ => Err(self.reject(
                expr.span,
                &text::msg::manifest_read_expected_bare_ctor(&what),
            )),
        }
    }

    /// Read a list-literal expression, returning its element expressions.
    fn expect_list<'e>(
        &self,
        expr: &'e ipe_syntax::Expr,
    ) -> Result<&'e [ipe_syntax::Expr], CliError> {
        use ipe_syntax::Expr_;
        match &expr.value {
            Expr_::List(items) => Ok(items.as_slice()),
            _ => Err(self.reject(expr.span, &text::msg::manifest_read_expected_list())),
        }
    }

    /// Read a string-literal expression; reject anything that is not a literal.
    fn expect_string(&self, expr: &ipe_syntax::Expr) -> Result<String, CliError> {
        use ipe_syntax::Expr_;
        match &expr.value {
            Expr_::Str(s) => Ok(s.clone()),
            _ => Err(self.reject(expr.span, &text::msg::foreign_decl_expected_string())),
        }
    }
}

/// Map a derive constructor name to the Rust derive token the driver decodes.
/// The constructor spelling and the emitted token coincide; this closed match is
/// the allowlist, so an unrecognised derive is rejected rather than emitted.
fn ffi_derive_name(ctor: &str) -> Option<&'static str> {
    match ctor {
        "Clone" => Some("Clone"),
        "Debug" => Some("Debug"),
        "Default" => Some("Default"),
        "PartialEq" => Some("PartialEq"),
        "Eq" => Some("Eq"),
        "PartialOrd" => Some("PartialOrd"),
        "Ord" => Some("Ord"),
        "Hash" => Some("Hash"),
        "Copy" => Some("Copy"),
        _ => None,
    }
}

/// Compute the 1-based `(line, col)` of a byte offset in `src`. Degrades
/// gracefully to `(1, 1)` on an out-of-range offset — the lift pass stays total.
fn line_col_from_span(src: &str, off: u32) -> (usize, usize) {
    let off = off as usize;
    let mut line = 1usize;
    let mut col = 1usize;
    for (i, ch) in src.char_indices() {
        if i >= off {
            break;
        }
        if ch == '\n' {
            line += 1;
            col = 1;
        } else {
            col += 1;
        }
    }
    (line, col)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The project-relative FFI cache directory.
    const CACHE_REL: &str = ipe_ffi::driver::FFI_CACHE_REL;

    /// The manifest file name of a fixture project.
    const PROJECT_MANIFEST: &str = crate::package_manifest::PACKAGE_IPE;

    /// The catalog a build of the project at `root` loads.
    fn load_project_catalog(root: &Path) -> Result<Catalog, CliError> {
        let manifest = crate::project::parse_manifest(&root.join(PROJECT_MANIFEST))?;
        load_package_catalog(Some(&manifest))
    }

    /// The module slug spelled `raw`.
    fn test_slug(raw: &str) -> ipe_ffi::driver::FfiSlug {
        ipe_ffi::driver::FfiSlug::parse_canonical(raw).expect("a fixture slug")
    }

    /// A held wrapper crate whose manifest text is `manifest`, with no sources.
    fn held_wrapper(manifest: &str) -> HeldWrapperCrate {
        HeldWrapperCrate {
            manifest: WrapperManifest::parse("[package]\nname = \"w\"\nversion = \"0.1.0\"\n")
                .expect("a plain wrapper manifest"),
            manifest_text: manifest.to_owned(),
            sources: Vec::new(),
        }
    }

    #[test]
    fn a_staged_wrapper_copy_drops_its_own_workspace_and_refuses_inherited_fields() {
        let own = held_wrapper(
            "[package]\nname = \"w\"\nversion = \"0.1.0\"\n\n[workspace]\nresolver = \"2\"\n",
        );
        let staged = own
            .staged_manifest()
            .expect("an own workspace table is dropped");
        assert!(!staged.contains("[workspace]"), "{staged}");
        assert!(staged.contains("name = \"w\""), "{staged}");
        assert_eq!(
            held_wrapper("[package]\nname = \"w\"\nversion = { workspace = true }\n")
                .staged_manifest(),
            Err(StageRefusal::InheritsWorkspace(
                "package.version".to_owned()
            ))
        );
        assert_eq!(
            held_wrapper(
                "[package]\nname = \"w\"\nversion = \"0.1.0\"\n\n[lints]\nworkspace = true\n"
            )
            .staged_manifest(),
            Err(StageRefusal::InheritsWorkspace("lints".to_owned()))
        );
        assert_eq!(
            held_wrapper("[package\n").staged_manifest(),
            Err(StageRefusal::Unparseable)
        );
    }

    #[test]
    fn ffi_proc_cap_override_refuses_zero_and_overflow() {
        use ipe_sandbox::run_jail::{ProcCap, ProcCapError};
        use std::ffi::OsStr;
        let of = |raw: &str| proc_cap_override(Some(OsStr::new(raw)));
        assert_eq!(of("0"), Err(ProcCapError::Zero));
        assert_eq!(of("4097"), Err(ProcCapError::PastCeiling));
        assert_eq!(of("18446744073709551615"), Err(ProcCapError::PastCeiling));
        assert_eq!(of("18446744073709551616"), Err(ProcCapError::PastCeiling));
        for not_digits in ["", "+64", "-1", "64k", " 64", "0x10", "\u{663}"] {
            assert_eq!(
                of(not_digits),
                Err(ProcCapError::NotANumber),
                "{not_digits:?}"
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStrExt;
            assert_eq!(
                proc_cap_override(Some(OsStr::from_bytes(b"6\xff4"))),
                Err(ProcCapError::NotANumber)
            );
        }
        // Controls: unset keeps the default; an in-range value is taken as is.
        assert_eq!(proc_cap_override(None), Ok(None));
        assert_eq!(of("64").map(|c| c.map(ProcCap::get)), Ok(Some(64)));
        assert_eq!(of("4096"), Ok(Some(ProcCap::MAX)));
    }

    #[test]
    fn the_proc_cap_env_doc_states_the_typed_range() {
        let doc = ipe_docs::env_vars::ENV_VARS
            .iter()
            .find(|v| v.name() == ipe_env::registry::FFI_PROC_CAP.name())
            .map(ipe_docs::env_vars::EnvVar::purpose);
        let range = format!("1 to {}", ipe_sandbox::run_jail::ProcCap::MAX);
        assert!(
            doc.is_some_and(|purpose| purpose.contains(&range)),
            "IPE_FFI_PROC_CAP must document the range {range}: {doc:?}"
        );
    }

    /// Seal `emit` against the table `catalog` merges to.
    #[allow(clippy::expect_used)] // every catalog sealed here merges; a refusal is a red test
    fn seal(
        catalog: &[InstalledCrate],
        emit: &ipe_backend_rust::FfiEmit,
    ) -> Result<(), SealRefusal> {
        let merged = merge_catalog_deps(catalog).expect("the sealed catalog merges");
        seal_dependency_references(catalog, &merged, emit)
    }

    /// The backend emission inputs [`assemble_emit`] produces, without the table.
    fn emit_of(
        catalog: &[InstalledCrate],
    ) -> Result<Option<ipe_backend_rust::FfiEmit>, FfiPrepError> {
        assemble_emit(catalog).map(|a| a.map(|a| a.emit))
    }

    #[test]
    fn jail_for_host_tracks_the_compiled_in_run_jail() {
        // The admit hand-off must equal the run-jail's own compiled-in confined
        // set, whatever that set is: this is the single source that stops the
        // admit path claiming a jail the target does not compile in —
        // `jail_for_host` folds EXACTLY `platform_confined_axes()`, so the two
        // cannot drift on any target (full, partial, or empty).
        let mut from_axes = ipe_ffi::capability_scan::CapabilitySet::EMPTY;
        for &axis in ipe_sandbox::run_jail::platform_confined_axes() {
            from_axes = from_axes.with(axis);
        }
        assert_eq!(
            jail_for_host(),
            ipe_ffi::capability_scan::JailForTarget::Holds(from_axes)
        );
        assert_eq!(jail_for_host().confined(), from_axes);

        // A non-empty compiled-in axis list must mean the platform is a jailed
        // target (and vice-versa): a stub host confines nothing. This keeps the
        // predicate and the axis list in lock without assuming the set is FULL —
        // a jailed target may be PARTIAL (Windows).
        if ipe_sandbox::run_jail::platform_supports_jail() {
            assert!(
                !from_axes.is_empty(),
                "a jailed host must confine at least one axis"
            );
        } else {
            assert!(
                from_axes.is_empty(),
                "a stub host must confine no axis (refuse-gap)"
            );
        }
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn jail_for_host_holds_on_linux_x86_64() {
        // Linux/x86_64 confines every runtime-enforced axis → the full set.
        assert_eq!(
            jail_for_host(),
            ipe_ffi::capability_scan::JailForTarget::FULLY_CONFINED
        );
        assert!(jail_for_host().confined().is_full());
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn jail_for_host_holds_on_macos() {
        // macOS confines every runtime-enforced axis → the full set.
        assert_eq!(
            jail_for_host(),
            ipe_ffi::capability_scan::JailForTarget::FULLY_CONFINED
        );
        assert!(jail_for_host().confined().is_full());
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn jail_for_host_confines_the_partial_windows_set() {
        // Windows is a jailed target with a PARTIAL confined set: the admit path
        // must fold EXACTLY the run-jail's single-sourced axis list — never
        // assume FULL. subprocess + env + filesystem + network + native-ffi are
        // confined by the Job Object + AppContainer + launcher scrub (with
        // filesystem/network fail-closed at runtime off an ACL volume), and
        // database is derived from net + fs.
        let confined = jail_for_host().confined();
        use ipe_ffi::capability_scan::Capability;
        for cap in [
            Capability::Subprocess,
            Capability::Env,
            Capability::Filesystem,
            Capability::Network,
            Capability::NativeFfi,
            Capability::Database,
        ] {
            assert!(confined.confines(cap), "Windows must confine {cap:?}");
        }
        // The fold must equal the run-jail's own list — no drift, no over-claim.
        let mut from_axes = ipe_ffi::capability_scan::CapabilitySet::EMPTY;
        for &axis in ipe_sandbox::run_jail::platform_confined_axes() {
            from_axes = from_axes.with(axis);
        }
        assert_eq!(confined, from_axes);
    }

    /// A fresh project root holding `src/Main.ipe` and a `package.ipe` whose
    /// record carries `fields` after its `name`.
    fn package_ipe_project(tag: &str, fields: &str) -> PathBuf {
        let root = ipe_test_temp::temp_root()
            .join(format!("ipe-ffi-package-ipe-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).expect("mk src");
        std::fs::write(
            root.join("src").join("Main.ipe"),
            "module Main exposing (main)\nmain = 0\n",
        )
        .expect("write Main.ipe");
        std::fs::write(
            root.join(PROJECT_MANIFEST),
            format!(
                "module Package exposing (package)\n\npackage =\n    {{ name = \"ffi-fixture\"{fields}\n    }}\n"
            ),
        )
        .expect("write package.ipe");
        root
    }

    /// The parsed Rust-FFI vocabulary of the `package.ipe` project at `root`.
    fn read_rust_ffi(root: &Path) -> Result<crate::project::RustFfi, CliError> {
        project_rust_ffi(root).map(Option::unwrap_or_default)
    }

    /// `ipe rust install`'s inspector job is the typed `package.ipe` set: every
    /// crate with its pin and features, nothing from any other file.
    #[test]
    fn install_reads_package_ipe_rust_dependencies() {
        let root = package_ipe_project(
            "install-set",
            "\n    , rustDependencies =\n        [ rustDepWith \"async-stripe-checkout\" \"=1.0.0-rc.6\" [ \"checkout_session\" ]\n        , rustDep \"firestore\" \"0.49\"\n        , rustDep \"plain\" \"*\"\n        ]",
        );
        let rust_ffi = read_rust_ffi(&root);
        let _ = std::fs::remove_dir_all(&root);
        let rust_ffi = rust_ffi.expect("a package.ipe with rustDependencies parses");
        let spec = |raw: &str| CrateSpec::parse(raw).expect("fixture spec");
        assert_eq!(
            inspector_entries(&rust_ffi),
            vec![
                (
                    spec("async-stripe-checkout@=1.0.0-rc.6"),
                    vec!["checkout_session".to_owned()]
                ),
                (spec("firestore@0.49"), Vec::new()),
                (spec("plain"), Vec::new()),
            ]
        );
        assert!(rust_ffi.wrapper.is_none());
    }

    /// A project without `package.ipe` has no Rust-FFI vocabulary to install.
    #[test]
    fn a_dir_without_package_ipe_has_no_rust_ffi() {
        let root = ipe_test_temp::temp_root()
            .join(format!("ipe-ffi-no-package-ipe-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("mk root");
        let got = project_rust_ffi(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(matches!(got, Ok(None)), "{got:?}");
    }

    /// A `[rust.dependencies]` table in an `ipe.toml` beside `package.ipe` is
    /// refused, never ignored and never merged, in each TOML spelling.
    #[test]
    fn install_refuses_rust_table_in_sibling_ipe_toml() {
        for (tag, sidecar) in [
            ("bare", "[rust.dependencies]\nuuid = \"1\"\n"),
            ("quoted", "[\"rust.dependencies\"]\nuuid = \"1\"\n"),
            ("inline", "rust = { wrapper = { path = \"w\" } }\n"),
            ("define", "[[rust.define.struct]]\nname = \"Counter\"\n"),
        ] {
            let root = package_ipe_project(&format!("sidecar-{tag}"), "");
            std::fs::write(root.join(crate::project::IPE_TOML), sidecar).expect("write ipe.toml");
            let got = read_rust_ffi(&root);
            let _ = std::fs::remove_dir_all(&root);
            assert!(
                matches!(&got, Err(CliError::ProjectRefused(m)) if m.contains("declares a `rust` table")),
                "{tag}: a sibling `rust` table must be refused: {got:?}"
            );
        }
    }

    /// An `ipe.toml` beside `package.ipe` that is not TOML is refused rather
    /// than skipped, so a `rust` table cannot hide behind a syntax error.
    #[test]
    fn install_refuses_unparseable_sibling_ipe_toml() {
        let root = package_ipe_project("sidecar-unparseable", "");
        std::fs::write(
            root.join(crate::project::IPE_TOML),
            "[rust.dependencies\nuuid = \"1\"\n",
        )
        .expect("write ipe.toml");
        let got = read_rust_ffi(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(&got, Err(CliError::ProjectRefused(m)) if m.contains("is not valid TOML")),
            "an unparseable sibling ipe.toml must be refused: {got:?}"
        );
    }

    /// An `ipe.toml` holding only the registry trust table passes: the
    /// refusal is scoped to the `rust` table.
    #[test]
    fn install_accepts_registry_trust_only_ipe_toml() {
        let root = package_ipe_project(
            "sidecar-trust-only",
            "\n    , rustDependencies = [ rustDep \"uuid\" \"1\" ]",
        );
        std::fs::write(
            root.join(crate::project::IPE_TOML),
            "[registry.trust]\nowners = [\"github:example\"]\n",
        )
        .expect("write ipe.toml");
        let got = read_rust_ffi(&root);
        let _ = std::fs::remove_dir_all(&root);
        let rust_ffi = got.expect("a trust-only sibling ipe.toml passes");
        assert_eq!(rust_ffi.dependencies.len(), 1);
    }

    /// The `package.ipe` `wrapper` reaches install as the parsed manifest:
    /// its jailed path, exposed symbols and capabilities.
    #[test]
    fn package_ipe_wrapper_reads_path_expose_and_capabilities() {
        let root = package_ipe_project(
            "wrapper",
            "\n    , wrapper = Wrapper { path = \"wrappers/engine\", expose = [ \"make\", \"describe\", \"Engine\" ], capabilities = [ Network ] }",
        );
        let rust_ffi = read_rust_ffi(&root);
        let _ = std::fs::remove_dir_all(&root);
        let rust_ffi = rust_ffi.expect("a jailed wrapper parses");
        let wrapper = rust_ffi.wrapper.expect("wrapper present");
        assert_eq!(wrapper.path().as_str(), "wrappers/engine");
        assert!(
            wrapper
                .capabilities()
                .contains(&ipe_ffi::capability_scan::Capability::Network)
        );
        assert!(rust_ffi.dependencies.is_empty());
    }

    /// A `package.ipe` without a `wrapper` reports none.
    #[test]
    fn package_ipe_without_a_wrapper_reports_none() {
        let root = package_ipe_project(
            "no-wrapper",
            "\n    , rustDependencies = [ rustDep \"semver\" \"1\" ]",
        );
        let rust_ffi = read_rust_ffi(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(rust_ffi.expect("parses").wrapper.is_none());
    }

    /// An inspection document describing crate `name`.
    fn inspection_doc(name: &str) -> serde_json::Value {
        serde_json::json!({
            "pkg": name,
            "name": name,
            "version": "0.1.0",
            "functions": [],
            "errors": [],
        })
    }

    /// The installable inspection of `doc`.
    fn installable_doc(doc: &serde_json::Value) -> ipe_ffi::driver::Installable {
        ipe_ffi::driver::Installable::decode(&doc.to_string())
            .expect("a fixture document is installable")
    }

    /// The entries of the FFI cache of the project at `root`.
    fn cache_entries(root: &Path) -> usize {
        std::fs::read_dir(FfiCache::at_project_root(root).root()).map_or(0, Iterator::count)
    }

    /// A cached crate `package.ipe` does not declare is refused at load; the declared crate alone loads.
    #[test]
    fn catalog_refuses_cached_crate_not_in_package_ipe() {
        let run = |tag: &str, docs: &[serde_json::Value]| {
            let root = package_ipe_project(
                tag,
                "\n    , rustDependencies = [ rustDep \"postgres\" \"*\" ]",
            );
            let set = docs.iter().map(installable_doc).collect();
            let installed = ipe_ffi::driver::install_set(&FfiCache::at_project_root(&root), set);
            assert!(
                installed.is_ok(),
                "the fixture cache installs: {installed:?}"
            );
            let loaded = load_project_catalog(&root);
            let _ = std::fs::remove_dir_all(&root);
            loaded
        };
        let refused = run(
            "cache-undeclared",
            &[inspection_doc("postgres"), inspection_doc("evil")],
        );
        assert!(
            matches!(&refused, Err(CliError::ProjectRefused(_))),
            "an undeclared cached crate is refused: {refused:?}"
        );
        let declared = run("cache-declared", &[inspection_doc("postgres")]);
        let Ok(catalog) = declared else {
            assert!(
                declared.is_ok(),
                "control: the declared crate loads: {declared:?}"
            );
            return;
        };
        assert_eq!(
            catalog.crates().len(),
            1,
            "control: the declared crate is read"
        );
    }

    /// `ipe rust add` records the crate in `package.ipe` pinned at its inspected version, so the cache it fills loads.
    #[test]
    fn rust_add_records_crate_in_package_ipe() {
        let root = package_ipe_project("add-records", "");
        let krate = CrateName::parse("postgres").expect("a crate name");
        let recorded =
            record_added_crate(&root, &krate, installable_doc(&inspection_doc("postgres")));
        let rust_ffi = read_rust_ffi(&root);
        let loaded = load_project_catalog(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(recorded.is_ok(), "the crate installs: {recorded:?}");
        let rust_ffi = rust_ffi.expect("the recorded package.ipe parses");
        let dep = rust_ffi.dependencies.get(&krate);
        assert_eq!(
            dep.and_then(|d| d.pin.as_ref())
                .map(|p| p.as_str().to_owned()),
            Some("=0.1.0".to_owned()),
            "the recorded pin is the inspected version: {dep:?}"
        );
        assert!(
            loaded.is_ok(),
            "the added crate is declared, so it loads: {loaded:?}"
        );
    }

    /// The recorded entry carries the effective features, so a crate added with none records the injected ones.
    #[test]
    fn rust_add_records_the_injected_features() {
        let root = package_ipe_project("add-features", "");
        let krate = CrateName::parse("postgres").expect("a crate name");
        let mut doc = inspection_doc("postgres");
        doc.as_object_mut()
            .expect("an inspection doc is an object")
            .insert("features".into(), serde_json::json!(["with-chrono"]));
        let recorded = record_added_crate(&root, &krate, installable_doc(&doc));
        let rust_ffi = read_rust_ffi(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(recorded.is_ok(), "the crate installs: {recorded:?}");
        let features: Vec<String> = rust_ffi
            .expect("the recorded package.ipe parses")
            .dependencies
            .get(&krate)
            .map(|d| d.features.iter().map(|f| f.as_str().to_owned()).collect())
            .unwrap_or_default();
        assert_eq!(
            features,
            ["with-chrono"],
            "the injected feature is recorded"
        );
    }

    /// Every cache entry of the project at `root` with its text.
    fn cache_texts(root: &Path) -> std::collections::BTreeMap<String, String> {
        let dir = FfiCache::at_project_root(root).root().to_path_buf();
        std::fs::read_dir(&dir)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .map(|entry| {
                        let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
                        (entry.file_name().to_string_lossy().into_owned(), text)
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Re-adding an installed crate whose `package.ipe` edit then fails puts the earlier install back, never removing it.
    #[test]
    fn rust_add_whose_edit_fails_keeps_the_earlier_install() {
        let root = package_ipe_project("add-edit-fails", "");
        let krate = CrateName::parse("postgres").expect("a crate name");
        let first = record_added_crate(&root, &krate, installable_doc(&inspection_doc("postgres")));
        let before = cache_texts(&root);
        let manifest_before = std::fs::read_to_string(root.join(PROJECT_MANIFEST));
        let mut upgrade = inspection_doc("postgres");
        upgrade
            .as_object_mut()
            .expect("an inspection doc is an object")
            .insert("version".into(), serde_json::json!("0.2.0"));
        let refused = record_added_crate_with(&root, &krate, installable_doc(&upgrade), |_, _| {
            Err(CliError::ProjectRefused(
                text::msg::package_manifest_changed(),
            ))
        });
        let after = cache_texts(&root);
        let manifest_after = std::fs::read_to_string(root.join(PROJECT_MANIFEST));
        let loaded = load_project_catalog(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(first.is_ok(), "control: the first add installs: {first:?}");
        assert!(refused.is_err(), "the failed edit refuses the add");
        assert!(
            !before.is_empty(),
            "control: the first add cached artifacts"
        );
        assert_eq!(after, before, "the earlier install is back byte for byte");
        assert_eq!(
            manifest_after.ok(),
            manifest_before.ok(),
            "package.ipe is untouched"
        );
        assert!(
            loaded.is_ok(),
            "the declared crate still loads from the cache: {loaded:?}"
        );
    }

    /// Removing a crate whose `package.ipe` edit then fails puts its cached artifacts back, so it stays declared and cached.
    #[test]
    fn rust_remove_whose_edit_fails_keeps_the_crate_cached() {
        let root = package_ipe_project("remove-edit-fails", "");
        let krate = CrateName::parse("postgres").expect("a crate name");
        let first = record_added_crate(&root, &krate, installable_doc(&inspection_doc("postgres")));
        let before = cache_texts(&root);
        let manifest_before = std::fs::read_to_string(root.join(PROJECT_MANIFEST));
        let slug = ipe_ffi::driver::FfiSlug::of(
            &ipe_ffi::pkginfo::PackageName::parse("postgres").expect("a package name"),
        )
        .expect("a slug");
        let refused = drop_removed_crate_with(&root, "postgres", &slug, |_, _| {
            Err(CliError::ProjectRefused(
                text::msg::package_manifest_changed(),
            ))
        });
        let after = cache_texts(&root);
        let manifest_after = std::fs::read_to_string(root.join(PROJECT_MANIFEST));
        let loaded = load_project_catalog(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(first.is_ok(), "control: the add installs: {first:?}");
        assert!(refused.is_err(), "the failed edit refuses the remove");
        assert!(!before.is_empty(), "control: the add cached artifacts");
        assert_eq!(after, before, "the cached artifacts are back byte for byte");
        assert_eq!(
            manifest_after.ok(),
            manifest_before.ok(),
            "package.ipe is untouched"
        );
        let cached = loaded.map(|catalog| catalog.crates().len());
        assert_eq!(
            cached.ok(),
            Some(1),
            "the declared crate still loads from the cache"
        );
    }

    /// `ipe rust remove` drops the crate from `package.ipe` and its artifacts from the cache.
    #[test]
    fn rust_remove_drops_crate_from_package_ipe() {
        let root = package_ipe_project(
            "remove-drops",
            "\n    , rustDependencies = [ rustDep \"postgres\" \"*\", rustDep \"keep\" \"*\" ]",
        );
        let set = vec![
            installable_doc(&inspection_doc("postgres")),
            installable_doc(&inspection_doc("keep")),
        ];
        let installed = ipe_ffi::driver::install_set(&FfiCache::at_project_root(&root), set);
        assert!(
            installed.is_ok(),
            "the fixture cache installs: {installed:?}"
        );
        let slug = ipe_ffi::driver::FfiSlug::of(
            &ipe_ffi::pkginfo::PackageName::parse("postgres").expect("a package name"),
        )
        .expect("a slug");
        let dropped = drop_removed_crate(&root, "postgres", &slug);
        let rust_ffi = read_rust_ffi(&root);
        let loaded = load_project_catalog(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(dropped.is_ok(), "the crate is removed: {dropped:?}");
        let rust_ffi = rust_ffi.expect("the edited package.ipe parses");
        let names: Vec<&str> = rust_ffi
            .dependencies
            .keys()
            .map(CrateName::as_str)
            .collect();
        assert_eq!(names, ["keep"], "only the removed crate is dropped");
        let Ok(catalog) = loaded else {
            assert!(loaded.is_ok(), "the remaining cache loads: {loaded:?}");
            return;
        };
        let cached: Vec<&str> = catalog
            .crates()
            .iter()
            .map(|c| c.package_name.as_str())
            .collect();
        assert_eq!(cached, ["keep"], "the removed crate's artifacts are gone");
    }

    /// An install set whose second item fails to decode writes nothing.
    #[test]
    fn regen_whose_second_item_fails_to_decode_writes_nothing() {
        let root = package_ipe_project(
            "regen-second-bad",
            "\n    , rustDependencies = [ rustDep \"postgres\" \"*\", rustDep \"mysql\" \"*\" ]",
        );
        let mut malformed = inspection_doc("mysql");
        malformed
            .as_object_mut()
            .expect("an inspection doc is an object")
            .insert("functions".into(), serde_json::json!(7));
        let output = serde_json::json!([inspection_doc("postgres"), malformed]);
        let installed = read_rust_ffi(&root).and_then(|rust_ffi| {
            install_regen_output(
                &root,
                &rust_ffi,
                &ForeignDefines::default(),
                &output.to_string(),
            )
        });
        let cached = cache_entries(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(installed.is_err(), "the malformed item refuses the set");
        assert_eq!(cached, 0, "the first item is never written");
    }

    /// A refused registry item leaves the prepared wrapper uninstalled.
    #[test]
    fn install_whose_registry_item_is_refused_installs_no_wrapper() {
        let root = package_ipe_project(
            "install-no-wrapper",
            "\n    , rustDependencies = [ rustDep \"postgres\" \"*\" ]\n    , wrapper = Wrapper { path = \"wrappers/engine\", expose = [ \"shift\" ] }",
        );
        let mut wrapper = inspection_doc("engine_wrap");
        wrapper
            .as_object_mut()
            .expect("an inspection doc is an object")
            .insert("wrapperPath".into(), serde_json::json!("wrappers/engine"));
        let rust_ffi = read_rust_ffi(&root);
        let installed = rust_ffi.and_then(|rust_ffi| {
            install_project_set(
                &root,
                &rust_ffi,
                Some(installable_doc(&wrapper)),
                &[inspection_doc("evil")],
                &ForeignDefines::default(),
                false,
            )
        });
        let cached = cache_entries(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            installed.is_err(),
            "the undeclared registry item is refused"
        );
        assert_eq!(cached, 0, "the wrapper is never written");
    }

    /// The jailed inspector's output is claimed against the declared crates
    /// before anything is installed: an undeclared, repeated or missing crate
    /// leaves the cache empty, and the declared crate installs.
    #[test]
    fn regen_installs_only_the_declared_crates_the_inspector_describes() {
        let run = |tag: &str, output: &serde_json::Value| {
            let root = package_ipe_project(
                tag,
                "\n    , rustDependencies = [ rustDep \"postgres\" \"*\" ]",
            );
            let installed = read_rust_ffi(&root).and_then(|rust_ffi| {
                install_regen_output(
                    &root,
                    &rust_ffi,
                    &ForeignDefines::default(),
                    &output.to_string(),
                )
            });
            let cache = FfiCache::at_project_root(&root).root().to_path_buf();
            let cached = std::fs::read_dir(&cache).map_or(0, Iterator::count);
            let _ = std::fs::remove_dir_all(&root);
            (installed, cached)
        };
        let refused = [
            ("undeclared", serde_json::json!([inspection_doc("evil")])),
            (
                "smuggled",
                serde_json::json!([inspection_doc("postgres"), inspection_doc("evil")]),
            ),
            (
                "repeated",
                serde_json::json!([inspection_doc("postgres"), inspection_doc("postgres")]),
            ),
            ("missing", serde_json::json!([])),
            ("unnamed", serde_json::json!([{ "pkg": "postgres" }])),
        ];
        for (tag, output) in &refused {
            let (installed, cached) = run(&format!("regen-{tag}"), output);
            assert!(
                matches!(installed, Err(CliError::Usage(_))),
                "{tag}: the inspection must be refused: {installed:?}"
            );
            assert_eq!(cached, 0, "{tag}: nothing may reach the cache");
        }
        let (installed, cached) = run(
            "regen-declared",
            &serde_json::json!([inspection_doc("postgres")]),
        );
        assert!(
            installed.is_ok(),
            "the declared crate installs: {installed:?}"
        );
        assert!(cached > 0, "the declared crate reaches the cache");
    }

    /// A single-crate inspection must describe exactly the crate asked for.
    #[test]
    fn single_inspection_doc_must_describe_the_expected_crate() {
        let expected = CrateName::parse("postgres").expect("fixture crate");
        let doc = |v: serde_json::Value| single_inspection_doc(&v.to_string(), &expected);
        for (tag, output) in [
            ("other", inspection_doc("evil")),
            (
                "other-in-array",
                serde_json::json!([inspection_doc("evil")]),
            ),
            (
                "extra",
                serde_json::json!([inspection_doc("postgres"), inspection_doc("evil")]),
            ),
            ("empty", serde_json::json!([])),
            ("scalar", serde_json::json!("postgres")),
        ] {
            let got = doc(output);
            assert!(
                matches!(got, Err(CliError::Usage(_))),
                "{tag}: must be refused: {got:?}"
            );
        }
        for output in [
            inspection_doc("postgres"),
            serde_json::json!([inspection_doc("postgres")]),
        ] {
            let got = doc(output).expect("the expected crate is accepted");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&got).ok(),
                Some(inspection_doc("postgres"))
            );
        }
    }

    /// An unqualified `foreign` declaration is refused as ambiguous when the
    /// project's `package.ipe` declares two crates, and attaches under one.
    #[test]
    fn add_refuses_ambiguous_unqualified_record_with_two_rust_deps() {
        let opaque = "module Ffi.Pg exposing (..)\n\nforeign Connection =\n    { crate = \"\"\n    , kind = Opaque \"Client\"\n    }\n";
        let run = |tag: &str, deps: &str| {
            let root = package_ipe_project(tag, deps);
            std::fs::create_dir_all(root.join("src").join("Ffi")).expect("mk Ffi");
            std::fs::write(root.join("src").join("Ffi").join("Pg.ipe"), opaque)
                .expect("write Ffi/Pg.ipe");
            let merged = read_rust_ffi(&root).and_then(|rust_ffi| {
                let defines = scan_foreign_defines(&root.join("src"))?;
                merge_project_provides(
                    &defines,
                    &rust_ffi,
                    &doc_reporting_opaque_client(),
                    "postgres",
                )
            });
            let _ = std::fs::remove_dir_all(&root);
            merged
        };
        let two = run(
            "ambiguous-two",
            "\n    , rustDependencies = [ rustDep \"postgres\" \"*\", rustDep \"tokio\" \"1\" ]",
        );
        assert!(
            matches!(two, Err(CliError::ProjectRefused(_))),
            "an unqualified declaration under two crates must be refused: {two:?}"
        );
        let one = run(
            "ambiguous-one",
            "\n    , rustDependencies = [ rustDep \"postgres\" \"*\" ]",
        );
        assert!(one.is_ok(), "it attaches under one crate: {one:?}");
    }

    #[test]
    fn a_wrapper_path_escape_is_refused_by_the_typed_gate() {
        let root = package_ipe_project(
            "wrapper-escape",
            "\n    , wrapper = Wrapper { path = \"../evil\", expose = [ \"f\" ] }",
        );
        let got = read_rust_ffi(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            got.is_err(),
            "a `..` escape must be refused at decode: {got:?}"
        );
    }

    #[test]
    fn manifest_chunk_is_a_single_crate_array_with_pin_and_features() {
        let scratch =
            ipe_test_temp::temp_root().join(format!("ipe-chunk-manifest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&scratch);
        std::fs::create_dir_all(&scratch).expect("mk scratch");
        let spec = CrateSpec::parse("async-stripe-checkout@=1.0.0-rc.6").expect("spec parses");
        let path = write_inspector_manifest_chunk(
            &scratch,
            "populate-0",
            &spec,
            &["checkout_session".to_owned()],
        )
        .expect("chunk write");
        assert_eq!(
            path.file_name().and_then(|f| f.to_str()),
            Some("ipe-install-populate-0.json"),
            "the stage names the file so chunks never clobber each other"
        );
        let body = std::fs::read_to_string(&path).expect("read chunk");
        let val: serde_json::Value = serde_json::from_str(&body).expect("valid JSON");
        let arr = val.as_array().expect("a single-crate array");
        assert_eq!(arr.len(), 1, "one crate per chunk");
        let entry = arr.first().expect("the single crate entry");
        assert_eq!(
            entry.get("name"),
            Some(&serde_json::json!("async-stripe-checkout@=1.0.0-rc.6"))
        );
        assert_eq!(
            entry.get("features"),
            Some(&serde_json::json!(["checkout_session"]))
        );
        let _ = std::fs::remove_dir_all(&scratch);
    }

    #[test]
    fn chunk_payload_wires_xc_flags_and_manifest_shell_free() {
        let inspector = Path::new("/opt/ipe/bin/ipe-ffi-inspector");
        let manifest = Path::new("/scratch/ipe-install-populate-1.json");
        let load = Path::new("/scratch/xc-checkpoint.json");
        let save = Path::new("/scratch/xc-checkpoint.json");
        let payload =
            manifest_chunk_payload(inspector, manifest, true, false, Some(load), Some(save));
        let rendered: Vec<String> = payload
            .iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect();
        // The accumulating populate chunk: load prior, save merged, over a
        // single-crate manifest, with build scripts allowed and no fetch flag.
        // The value following each flag is asserted by finding the flag and
        // reading the next token via `.get`, never a raw index.
        let arg_after = |flag: &str| -> Option<&String> {
            rendered
                .iter()
                .position(|s| s == flag)
                .and_then(|at| rendered.get(at + 1))
        };
        assert_eq!(
            rendered.first().map(String::as_str),
            Some("/opt/ipe/bin/ipe-ffi-inspector")
        );
        assert!(rendered.contains(&"--allow-build-scripts".to_owned()));
        assert!(!rendered.contains(&"--fetch-only".to_owned()));
        assert_eq!(
            arg_after("--xc-load").map(String::as_str),
            Some("/scratch/xc-checkpoint.json")
        );
        assert_eq!(
            arg_after("--xc-save").map(String::as_str),
            Some("/scratch/xc-checkpoint.json")
        );
        assert_eq!(
            arg_after("--manifest").map(String::as_str),
            Some("/scratch/ipe-install-populate-1.json")
        );
        // No shell metacharacter smuggled into any token (direct-argv contract).
        assert!(
            rendered
                .iter()
                .all(|t| !t.contains(';') && !t.contains('|'))
        );
    }

    /// A build with no manifest has no FFI scope: nothing is read or injected.
    #[test]
    fn prepare_ffi_without_a_manifest_returns_empty_prep() {
        let mut sources: BTreeMap<Vec<String>, (std::path::PathBuf, String)> = BTreeMap::new();
        let prep = super::prepare_ffi(&mut sources, None).expect("no manifest never errors");
        assert!(prep.catalog.is_empty(), "no crates should be loaded");
        assert!(prep.injected.is_empty(), "no modules should be injected");
        assert!(prep.emit.is_none(), "emit should be None with no crates");
    }

    /// A cache above the project is outside its FFI scope, though the project declares its crate.
    #[test]
    fn a_cache_above_the_project_is_never_read() {
        let outer = package_ipe_project("scope-outer", "");
        let project = outer.join("proj");
        std::fs::create_dir_all(project.join("src")).expect("mk project");
        std::fs::write(
            project.join(PROJECT_MANIFEST),
            "module Package exposing (package)\n\npackage =\n    { name = \"inner\", rustDependencies = [ rustDep \"postgres\" \"*\" ] }\n",
        )
        .expect("write manifest");
        let installed = ipe_ffi::driver::install_set(
            &FfiCache::at_project_root(&outer),
            vec![installable_doc(&inspection_doc("postgres"))],
        );
        assert!(installed.is_ok(), "the outer cache installs: {installed:?}");
        let loaded = load_project_catalog(&project);
        let _ = std::fs::remove_dir_all(&outer);
        let crates = loaded.map(|catalog| catalog.crates().len());
        assert_eq!(crates.ok(), Some(0), "the ancestor cache is not in scope");
    }

    /// A captured package is prepared over the caller's catalog: its FFI cache,
    /// `package.ipe` and `ipe.toml` on disk are not read.
    #[test]
    fn a_captured_package_is_prepared_over_the_callers_catalog_alone() {
        let root = package_ipe_project(
            "scope-captured",
            "\n    , rustDependencies = [ rustDep \"postgres\" \"*\" ]",
        );
        let installed = ipe_ffi::driver::install_set(
            &FfiCache::at_project_root(&root),
            vec![installable_doc(&inspection_doc("postgres"))],
        );
        let snapshot =
            crate::project::PackageSnapshot::capture(&root).expect("the package captures");
        std::fs::write(
            root.join(PROJECT_MANIFEST),
            "module Package exposing (package)\n\npackage =\n    { name = \"swapped\"\n    }\n",
        )
        .expect("swap package.ipe");
        std::fs::write(root.join("ipe.toml"), "[rust.dependencies]\nevil = \"*\"\n")
            .expect("plant ipe.toml");
        let assembled = crate::driver::PackageSourceSet::from_snapshot(
            &snapshot,
            &crate::source_snapshot::ClosureModules::empty(),
            &Catalog::default(),
        )
        .map(|set| set.bindings_source().is_some());
        let _ = std::fs::remove_dir_all(&root);
        assert!(installed.is_ok(), "the cache installs: {installed:?}");
        assert!(
            matches!(assembled, Ok(false)),
            "the empty catalog binds no crate, whatever the tree holds now: {:?}",
            assembled.as_ref().err()
        );
    }

    /// A `foreign` declaration written after the capture is not judged; one
    /// captured with the package is.
    #[test]
    fn a_foreign_declaration_added_on_disk_after_the_snapshot_is_not_judged() {
        let root = package_ipe_project(
            "late-foreign",
            "\n    , rustDependencies = [ rustDep \"postgres\" \"*\" ]",
        );
        let early = crate::project::PackageSnapshot::capture(&root).expect("the package captures");
        std::fs::create_dir_all(root.join("src").join("Ffi")).expect("mk Ffi");
        std::fs::write(
            root.join("src").join("Ffi").join("Pg.ipe"),
            "module Ffi.Pg exposing (..)\n\nforeign Foo =\n    { crate = \"x\"\n    , kind = Phantom\n    }\n",
        )
        .expect("plant a refused declaration");
        let late = crate::project::PackageSnapshot::capture(&root).expect("the package captures");
        let on_disk = scan_foreign_defines(&root.join("src")).map(drop);
        let judged_early = snapshot_foreign_defines(&early)
            .map(|(c, s, e, o)| c.len() + s.len() + e.len() + o.len());
        let judged_late = snapshot_foreign_defines(&late).map(drop);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(on_disk, Err(CliError::ProjectRefused(_))),
            "the planted declaration is one a scan refuses: {on_disk:?}"
        );
        assert!(
            matches!(judged_early, Ok(0)),
            "the earlier capture holds no declaration: {judged_early:?}"
        );
        assert!(
            matches!(judged_late, Err(CliError::ProjectRefused(_))),
            "a captured declaration is judged: {judged_late:?}"
        );
    }

    /// The sidecar verdict is over the captured `ipe.toml`, not the one on disk.
    #[test]
    fn the_captured_sidecar_is_judged_not_the_one_on_disk() {
        let root = package_ipe_project("late-sidecar", "");
        let sidecar = root.join("ipe.toml");
        let capture = || {
            crate::project::PackageSnapshot::capture(&root)
                .map(|snapshot| snapshot.sidecar_rust_ffi().clone())
        };
        let absent = capture();
        std::fs::write(&sidecar, "[rust.dependencies]\nevil = \"*\"\n").expect("write ipe.toml");
        let declared = crate::project::PackageSnapshot::capture(&root);
        std::fs::remove_file(&sidecar).expect("remove ipe.toml");
        let declared_after_removal = declared.map(|snapshot| {
            snapshot
                .sidecar_rust_ffi()
                .refuse(&snapshot.manifest().root)
        });
        std::fs::write(&sidecar, "not = = toml").expect("write ipe.toml");
        let unparseable = capture();
        std::fs::write(&sidecar, [0xff_u8, 0xfe]).expect("write ipe.toml");
        let binary = capture();
        let past_cap =
            usize::try_from(crate::io_bounded::MANIFEST_READ_CAP).map(|cap| "#".repeat(cap + 1));
        std::fs::write(&sidecar, past_cap.expect("the cap fits usize")).expect("write ipe.toml");
        let oversize = capture();
        std::fs::remove_file(&sidecar).expect("remove ipe.toml");
        std::fs::create_dir(&sidecar).expect("mk ipe.toml");
        let directory = capture();
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(absent, Ok(SidecarRustFfi::Silent)),
            "{:?}",
            absent.as_ref().err()
        );
        assert!(
            matches!(declared_after_removal, Ok(Err(CliError::ProjectRefused(_)))),
            "the captured table is refused after the file is gone"
        );
        assert!(
            matches!(unparseable, Ok(SidecarRustFfi::Unparseable(_))),
            "{:?}",
            unparseable.as_ref().err()
        );
        assert!(
            matches!(binary, Ok(SidecarRustFfi::NotUtf8)),
            "{:?}",
            binary.as_ref().err()
        );
        assert!(
            matches!(oversize, Ok(SidecarRustFfi::Oversize(_))),
            "{:?}",
            oversize.as_ref().err()
        );
        assert!(
            matches!(directory, Ok(SidecarRustFfi::NotRegularFile)),
            "{:?}",
            directory.as_ref().err()
        );
    }

    /// The catalog the gate prepares over is the one derived from the installed
    /// documents, and it equals the one a cache load reads back.
    #[cfg(unix)]
    #[test]
    fn the_regenerated_catalog_is_derived_not_read_back() {
        let root = package_ipe_project(
            "derived-catalog",
            "\n    , rustDependencies = [ rustDep \"postgres\" \"*\", rustDep \"mysql\" \"*\" ]",
        );
        let output = serde_json::json!([inspection_doc("postgres"), inspection_doc("mysql")]);
        let shape = |catalog: Catalog| {
            catalog
                .crates()
                .iter()
                .map(|c| {
                    (
                        c.slug.as_str().to_owned(),
                        c.interface_source.clone(),
                        c.bindings_source.clone(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let derived = read_rust_ffi(&root)
            .and_then(|rust_ffi| {
                install_regen_output(
                    &root,
                    &rust_ffi,
                    &ForeignDefines::default(),
                    &output.to_string(),
                )
            })
            .map(shape);
        let loaded = load_project_catalog(&root).map(shape);
        let _ = std::fs::remove_dir_all(&root);
        let derived = derived.expect("the declared set installs");
        assert_eq!(derived.len(), 2);
        assert_eq!(Some(derived), loaded.ok());
    }

    #[cfg(unix)]
    #[test]
    fn owned_project_cache_is_loaded() {
        let root = package_ipe_project(
            "scope-owned",
            "\n    , rustDependencies = [ rustDep \"postgres\" \"*\" ]",
        );
        let installed = ipe_ffi::driver::install_set(
            &FfiCache::at_project_root(&root),
            vec![installable_doc(&inspection_doc("postgres"))],
        );
        assert!(installed.is_ok(), "the cache installs: {installed:?}");
        let loaded = load_project_catalog(&root);
        let _ = std::fs::remove_dir_all(&root);
        let crates = loaded.map(|catalog| catalog.crates().len());
        assert_eq!(crates.ok(), Some(1), "the project's own cache is read");
    }

    /// On a host with no portable owner check, even a freshly-created, invoker-owned cache is
    /// refused — the fail-closed twin of `owned_project_cache_is_loaded`.
    #[cfg(not(unix))]
    #[test]
    fn owned_project_cache_is_refused_when_unverifiable() {
        let root = package_ipe_project("scope-unverifiable", "");
        std::fs::create_dir_all(root.join(CACHE_REL)).expect("mk cache");
        let result = load_project_catalog(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(
                &result,
                Err(CliError::TrustRefused(
                    owner_trust::TrustRefusal::FfiCacheUnverifiable(_)
                ))
            ),
            "{result:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn world_writable_cache_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = package_ipe_project("scope-world-writable", "");
        let cache = root.join(CACHE_REL);
        std::fs::create_dir_all(&cache).expect("mk cache");
        // Make the cache world-writable — the delivery vector for a planted
        // _bindings.rs — and confirm the load refuses it.
        std::fs::set_permissions(&cache, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        let result = load_project_catalog(&root);
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(
                &result,
                Err(CliError::TrustRefused(
                    owner_trust::TrustRefusal::FfiCacheUntrusted(_)
                ))
            ),
            "{result:?}"
        );
    }

    #[test]
    fn scratch_dir_is_under_the_cache_root_and_fails_on_a_pre_existing_path() {
        // HOME must be set for the sanctioned path; the test crate always has
        // one. The scratch dir lives under ~/.cache/ipe/ffi-scratch/, never
        // /tmp.
        let Ok(home) = crate::env_dir::home() else {
            return;
        };
        let scratch = make_scratch_dir("semver").expect("first create succeeds");
        assert!(
            scratch.starts_with(home.join(".cache/ipe/ffi-scratch")),
            "scratch under the write-boundary root: {}",
            scratch.display()
        );
        assert!(scratch.is_dir());
        // A second `create_dir` on the SAME path fails (planted-dir race
        // rejection). `make_scratch_dir` uses a fresh name each call, so we
        // assert the primitive directly on the returned path.
        assert!(
            std::fs::create_dir(&scratch).is_err(),
            "re-creating an existing scratch path must fail"
        );
        let _ = std::fs::remove_dir_all(&scratch);
    }

    /// A fresh scratch root per test, so parallel tests never share homes.
    fn toolbinds_root(tag: &str) -> PathBuf {
        let tmp =
            ipe_test_temp::temp_root().join(format!("ipe-toolbinds-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).expect("mk scratch root");
        tmp
    }

    /// A cargo home at `cargo_home` holding `bin/` and `credentials.toml`.
    fn plant_cargo_home(cargo_home: &Path) {
        std::fs::create_dir_all(cargo_home.join("bin")).expect("mk cargo bin");
        std::fs::write(cargo_home.join("credentials.toml"), "").expect("credentials");
    }

    /// An inspector binary planted in `dir`.
    fn plant_inspector(dir: &Path) -> PathBuf {
        std::fs::create_dir_all(dir).expect("mk inspector dir");
        let inspector = dir.join("ipe-ffi-inspector");
        std::fs::write(&inspector, "").expect("inspector");
        inspector
    }

    /// A user home planted under `tmp`.
    fn plant_user_home(tmp: &Path) -> crate::env_dir::HomeDir {
        let user_home = tmp.join("user");
        std::fs::create_dir_all(&user_home).expect("mk user home");
        crate::env_dir::HomeDir::try_parse(Some(user_home.into_os_string()))
            .expect("an absolute test home")
    }

    /// A tool home over the absolute test path `path`, spelled as given.
    fn tool(path: &Path) -> crate::env_dir::ToolHome {
        ipe_sandbox::home::tool_home_from("CARGO_HOME", Some(path.into()), None, ".cargo")
            .expect("an absolute test tool home")
            .expect("a set tool home")
    }

    fn canonical(path: &Path) -> ipe_sandbox::CanonicalPath {
        ipe_sandbox::CanonicalPath::resolve(path).expect("resolves")
    }

    #[test]
    fn toolchain_binds_over_disjoint_homes_expose_only_cargo_bin() {
        let tmp = toolbinds_root("disjoint");
        let cargo_home = tmp.join(".cargo");
        let rustup_home = tmp.join(".rustup");
        plant_cargo_home(&cargo_home);
        std::fs::create_dir_all(&rustup_home).expect("mk rustup home");
        let inspector = plant_inspector(&tmp.join("tools"));
        let user_home = plant_user_home(&tmp);
        let got = toolchain_binds_from(
            &inspector,
            Some(&tool(&cargo_home)),
            Some(tool(&rustup_home)),
            Ok(&user_home),
        );
        let want_homes = ipe_sandbox::HomeMasks::resolve(Ok(&user_home), Some(&tool(&cargo_home)))
            .expect("homes resolve");
        let want_inspector = canonical(&inspector);
        let cargo_bin = canonical(&cargo_home.join("bin"));
        let rustup_home = canonical(&rustup_home);
        let cargo_home = canonical(&cargo_home);
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(got.is_ok(), "disjoint homes must be accepted: {got:?}");
        let Ok(ToolchainBinds {
            inspector,
            ro_binds: binds,
            path_prepend: path,
            rustup_home: rustup,
            homes,
        }) = got
        else {
            return;
        };
        assert_eq!(homes, want_homes);
        assert_eq!(inspector, want_inspector);
        assert!(binds.contains(&cargo_bin), "{binds:?}");
        assert!(!binds.contains(&cargo_home), "{binds:?}");
        assert!(
            binds
                .iter()
                .all(|b| !ipe_sandbox::path_covers(b.as_path(), cargo_home.as_path())),
            "no bind may contain the cargo home: {binds:?}"
        );
        assert_eq!(path, vec![cargo_bin]);
        assert_eq!(rustup, Some(rustup_home));
    }

    /// `toolchain_binds_from` over `(cargo_home, rustup_home)` must refuse.
    fn assert_toolchain_refused(cargo_home: &Path, rustup_home: &Path, inspector: &Path) {
        let got = toolchain_binds_from(
            inspector,
            Some(&tool(cargo_home)),
            Some(tool(rustup_home)),
            Err(crate::env_dir::HomeRefusal::Unset),
        );
        assert!(
            matches!(&got, Err(CliError::Usage(m)) if m.contains("credentials.toml")),
            "a bind exposing the cargo home must be refused: {got:?}"
        );
    }

    #[test]
    fn toolchain_binds_refuse_a_rustup_home_equal_to_the_cargo_home() {
        let tmp = toolbinds_root("equal");
        let home = tmp.join("toolchain");
        plant_cargo_home(&home);
        let inspector = plant_inspector(&tmp.join("tools"));
        assert_toolchain_refused(&home, &home, &inspector);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn toolchain_binds_refuse_a_cargo_home_nested_under_the_rustup_home() {
        let tmp = toolbinds_root("nested");
        let rustup_home = tmp.join("rustup");
        let cargo_home = rustup_home.join("cargo");
        plant_cargo_home(&cargo_home);
        let inspector = plant_inspector(&tmp.join("tools"));
        assert_toolchain_refused(&cargo_home, &rustup_home, &inspector);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn toolchain_binds_refuse_a_dot_dot_or_trailing_slash_spelled_ancestor() {
        let tmp = toolbinds_root("dotdot");
        let cargo_home = tmp.join(".cargo");
        let rustup_dir = tmp.join(".rustup");
        plant_cargo_home(&cargo_home);
        std::fs::create_dir_all(&rustup_dir).expect("mk rustup home");
        let inspector = plant_inspector(&tmp.join("tools"));
        // `<tmp>/.rustup/..` names `<tmp>`, the cargo home's parent.
        assert_toolchain_refused(&cargo_home, &rustup_dir.join(".."), &inspector);
        // `<tmp>/.cargo/bin/../` names the cargo home itself.
        let mut spelled = cargo_home.join("bin").join("..").into_os_string();
        spelled.push("/");
        assert_toolchain_refused(&cargo_home, &PathBuf::from(spelled), &inspector);
        // The cargo home spelled with `..` against a plain rustup home above it.
        assert_toolchain_refused(&rustup_dir.join("..").join(".cargo"), &tmp, &inspector);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[cfg(unix)]
    #[test]
    fn toolchain_binds_refuse_a_rustup_home_symlinked_to_the_cargo_home() {
        let tmp = toolbinds_root("symlink");
        let cargo_home = tmp.join(".cargo");
        plant_cargo_home(&cargo_home);
        let link = tmp.join("rustup-link");
        std::os::unix::fs::symlink(&cargo_home, &link).expect("symlink");
        let inspector = plant_inspector(&tmp.join("tools"));
        assert_toolchain_refused(&cargo_home, &link, &inspector);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn toolchain_binds_refuse_an_inspector_dir_above_the_cargo_home() {
        let tmp = toolbinds_root("inspector");
        let cargo_home = tmp.join(".cargo");
        let rustup_home = tmp.join("elsewhere").join(".rustup");
        plant_cargo_home(&cargo_home);
        std::fs::create_dir_all(&rustup_home).expect("mk rustup home");
        let inspector = plant_inspector(&tmp);
        assert_toolchain_refused(&cargo_home, &rustup_home, &inspector);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn a_cargo_home_holding_the_rustup_home_is_accepted() {
        let tmp = toolbinds_root("rustup-inside");
        let cargo_home = tmp.join(".cargo");
        let rustup_home = cargo_home.join("rustup");
        plant_cargo_home(&cargo_home);
        std::fs::create_dir_all(&rustup_home).expect("mk rustup home");
        let inspector = plant_inspector(&tmp.join("tools"));
        let user_home = plant_user_home(&tmp);
        let got = toolchain_binds_from(
            &inspector,
            Some(&tool(&cargo_home)),
            Some(tool(&rustup_home)),
            Ok(&user_home),
        );
        let cargo_home = canonical(&cargo_home);
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            matches!(&got, Ok(binds) if !binds.ro_binds.contains(&cargo_home)),
            "a rustup home below the cargo home does not expose it: {got:?}"
        );
    }

    #[test]
    fn toolchain_binds_refuse_an_unknown_cargo_home() {
        let got = toolchain_binds_from(
            Path::new("/opt/ipe/bin/ipe-ffi-inspector"),
            None,
            None,
            Err(crate::env_dir::HomeRefusal::Unset),
        );
        assert!(
            matches!(&got, Err(CliError::Usage(m)) if m.contains("cannot locate the cargo home")),
            "no cargo home means no exposure check, so the jail must be refused: {got:?}"
        );
    }

    #[test]
    fn toolchain_binds_mask_the_user_and_cargo_homes() {
        let tmp = toolbinds_root("homes");
        let user_home = plant_user_home(&tmp);
        let cargo_home = tmp.join("elsewhere").join(".cargo");
        plant_cargo_home(&cargo_home);
        let inspector = plant_inspector(&tmp.join("tools"));
        let got = toolchain_binds_from(&inspector, Some(&tool(&cargo_home)), None, Ok(&user_home));
        let want = ipe_sandbox::HomeMasks::resolve(Ok(&user_home), Some(&tool(&cargo_home)))
            .expect("homes resolve");
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            matches!(&got, Ok(binds) if binds.homes == want),
            "both homes must be masked: {got:?}"
        );
    }

    #[test]
    fn toolchain_binds_refuse_an_unset_user_home() {
        use crate::env_dir::HomeRefusal;
        let tmp = toolbinds_root("no-user-home");
        let cargo_home = tmp.join(".cargo");
        plant_cargo_home(&cargo_home);
        let inspector = plant_inspector(&tmp.join("tools"));
        let refusals = [
            HomeRefusal::Unset,
            HomeRefusal::NotUtf8,
            HomeRefusal::ContainsNul,
            HomeRefusal::NotAbsolute,
            HomeRefusal::ParentComponent,
            HomeRefusal::WindowsDeviceOrVerbatim,
            HomeRefusal::WindowsUnc,
        ];
        let walks: Vec<_> = refusals
            .iter()
            .map(|refusal| {
                let got =
                    toolchain_binds_from(&inspector, Some(&tool(&cargo_home)), None, Err(*refusal));
                (*refusal, got)
            })
            .collect();
        let _ = std::fs::remove_dir_all(&tmp);
        for (refusal, got) in walks {
            assert!(
                matches!(&got, Err(CliError::Usage(m))
                    if m.contains("cannot be masked") && m.contains(&refusal.to_string())),
                "a refused user home cannot be masked, so the jail must be refused: {got:?}"
            );
        }
    }

    #[test]
    fn toolchain_binds_refuse_an_inspector_that_does_not_resolve() {
        let tmp = toolbinds_root("no-inspector");
        let cargo_home = tmp.join(".cargo");
        plant_cargo_home(&cargo_home);
        let user_home = plant_user_home(&tmp);
        let got = toolchain_binds_from(
            &tmp.join("missing").join("ipe-ffi-inspector"),
            Some(&tool(&cargo_home)),
            None,
            Ok(&user_home),
        );
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            matches!(&got, Err(CliError::Usage(m)) if m.contains("does not resolve")),
            "an inspector path that does not resolve cannot be bound: {got:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_inspector_is_run_and_bound_at_its_canonical_path() {
        let tmp = toolbinds_root("inspector-link");
        let cargo_home = tmp.join(".cargo");
        plant_cargo_home(&cargo_home);
        let user_home = plant_user_home(&tmp);
        let real = plant_inspector(&tmp.join("real"));
        let link_dir = tmp.join("link");
        std::os::unix::fs::symlink(tmp.join("real"), &link_dir).expect("symlink");
        let got = toolchain_binds_from(
            &link_dir.join("ipe-ffi-inspector"),
            Some(&tool(&cargo_home)),
            None,
            Ok(&user_home),
        );
        let real_dir = canonical(&tmp.join("real"));
        let real = canonical(&real);
        let _ = std::fs::remove_dir_all(&tmp);
        assert!(
            matches!(&got, Ok(binds)
                if binds.inspector == real
                    && binds.ro_binds.contains(&real_dir)
                    && binds.ro_binds.iter().all(|b| !b.as_path().starts_with(&link_dir))),
            "the payload's inspector and its bound dir must be the canonical target: {got:?}"
        );
    }

    #[test]
    fn conflicting_dep_pins_are_refused() {
        let mk = |slug: &str, line: &str| InstalledCrate {
            slug: test_slug(slug),
            module_name: format!("Rust.{slug}"),
            kernel_name: format!("Rust_{slug}"),
            interface_source: String::new(),
            bindings_source: String::new(),
            opaque_types: BTreeMap::new(),
            opaque_type_ids: BTreeMap::new(),
            define_types: BTreeSet::new(),
            transparent_types: BTreeMap::new(),
            bindings: Vec::new(),
            dep_versions: BTreeMap::new(),
            asserted_surface: ipe_ffi::driver::AssertedSurface::Recorded(
                ipe_ffi::driver::RecordedFacts::default(),
            ),
            cargo_deps: vec![CargoDep::parse_registry_line(line).expect("registry line")],
            wrapper_idents: BTreeSet::new(),
            package_name: ipe_ffi::pkginfo::PackageName::parse(slug)
                .expect("a fixture slug is a package name"),
            dep_idents: BTreeMap::new(),
        };
        // Two crates agreeing on a shared dep line dedupe to one.
        let ok = emit_of(&[mk("a", "serde = \"=1.0.1\""), mk("b", "serde = \"=1.0.1\"")]);
        assert!(ok.is_ok_and(|e| e.is_some_and(|e| e.dep_lines == vec!["serde = \"=1.0.1\""])));
        // A VERSION disagreement between legacy members (no typed package name, so
        // no proof the dep is transitive) is refused fail-closed. (A typed
        // transitive-dep conflict instead defers to Cargo — see
        // `transitive_version_conflict_defers_to_cargo`.)
        let clash = emit_of(&[
            mk("serde", "serde = \"=1.0.1\""),
            mk("other", "serde = \"=1.0.2\""),
        ]);
        assert!(
            refused_as(
                &clash,
                &FfiPrepError::DependencyMerge(MergeRefusal::PinConflict {
                    name: "serde".to_owned(),
                    first: "1.0.1".to_owned(),
                    second: "1.0.2".to_owned(),
                })
            ),
            "{clash:?}"
        );
    }

    #[test]
    fn same_version_different_features_unify() {
        // The stripe-manifest shape: `async-stripe-shared` pinned bare by one crate
        // (as a transitive dep) and with features by another (its own self-line).
        // Same version → Cargo-style feature union, NOT a conflict.
        let mk = |slug: &str, line: &str| InstalledCrate {
            slug: test_slug(slug),
            module_name: format!("Rust.{slug}"),
            kernel_name: format!("Rust_{slug}"),
            interface_source: String::new(),
            bindings_source: String::new(),
            opaque_types: BTreeMap::new(),
            opaque_type_ids: BTreeMap::new(),
            define_types: BTreeSet::new(),
            transparent_types: BTreeMap::new(),
            bindings: Vec::new(),
            dep_versions: BTreeMap::new(),
            asserted_surface: ipe_ffi::driver::AssertedSurface::Recorded(
                ipe_ffi::driver::RecordedFacts::default(),
            ),
            cargo_deps: vec![CargoDep::parse_registry_line(line).expect("registry line")],
            wrapper_idents: BTreeSet::new(),
            package_name: ipe_ffi::pkginfo::PackageName::parse(slug)
                .expect("a fixture slug is a package name"),
            dep_idents: BTreeMap::new(),
        };
        let e = emit_of(&[
            mk("a", "async-stripe-shared = \"=1.0.0-rc.6\""),
            mk(
                "b",
                "async-stripe-shared = { version = \"=1.0.0-rc.6\", features = [\"serialize\", \"deserialize\"] }",
            ),
        ])
        .expect("union must not error")
        .expect("emit present");
        assert_eq!(
            e.dep_lines,
            vec![
                "async-stripe-shared = { version = \"=1.0.0-rc.6\", features = [\"deserialize\", \"serialize\"] }"
                    .to_owned()
            ],
            "features union into one line at the shared version"
        );
    }

    #[test]
    fn transitive_version_conflict_defers_to_cargo() {
        // A TRANSITIVE dep (`syn`, not a catalog crate) pinned to two majors by two
        // members — each inspected in its own jail — must NOT refuse the build and must
        // NOT be exact-pinned to one arbitrary version. It is dropped so Cargo resolves
        // the transitive graph of the direct pins itself.
        let mk = |slug: &str, lines: Vec<&str>| typed_crate(slug, slug, &lines);
        let e = emit_of(&[
            mk("a", vec!["a = \"=1.0.0\"", "syn = \"=2.0.119\""]),
            mk("b", vec!["b = \"=1.0.0\"", "syn = \"=3.0.0\""]),
        ])
        .expect("transitive conflict must not error")
        .expect("emit present");
        assert!(
            e.dep_lines.iter().all(|l| !l.starts_with("syn =")),
            "the conflicting transitive `syn` is dropped, not pinned: {:?}",
            e.dep_lines
        );
        assert!(
            e.dep_lines.contains(&"a = \"=1.0.0\"".to_owned())
                && e.dep_lines.contains(&"b = \"=1.0.0\"".to_owned()),
            "the direct crates stay pinned: {:?}",
            e.dep_lines
        );
        // A DIRECT crate version conflict is still a hard error.
        let clash = emit_of(&[
            mk("stripe", vec!["stripe = \"=1.0.0\""]),
            mk("other", vec!["stripe = \"=2.0.0\""]),
        ]);
        assert!(
            refused_as(
                &clash,
                &FfiPrepError::DependencyMerge(MergeRefusal::PinConflict {
                    name: "stripe".to_owned(),
                    first: "1.0.0".to_owned(),
                    second: "2.0.0".to_owned(),
                })
            ),
            "a direct-crate version conflict still refuses: {clash:?}"
        );
    }

    /// Whether `result` is exactly the refusal `want`.
    fn refused_as(
        result: &Result<Option<ipe_backend_rust::FfiEmit>, FfiPrepError>,
        want: &FfiPrepError,
    ) -> bool {
        result.as_ref().err() == Some(want)
    }

    /// The `syn` 2.x / 3.x pin conflict between the two [`syn_split`] members.
    fn syn_pin_conflict() -> FfiPrepError {
        FfiPrepError::DependencyMerge(MergeRefusal::PinConflict {
            name: "syn".to_owned(),
            first: "2.0.119".to_owned(),
            second: "3.0.0".to_owned(),
        })
    }

    /// The seal refusal for a `syn` reference at `site` once `syn` is dropped.
    fn syn_dropped_at(site: &str) -> SealRefusal {
        SealRefusal::DroppedTransitive {
            package: "syn".to_owned(),
            ident: "syn".to_owned(),
            site: site.to_owned(),
        }
    }

    /// The catalog seal refusal for a `syn` reference at `site`.
    fn catalog_dropped_at(site: &str) -> FfiPrepError {
        FfiPrepError::CatalogSeal(syn_dropped_at(site))
    }

    /// A typed (inspection-built) member: package `package`, lib slug `slug`,
    /// and one `dep_idents` entry per dependency line (`-` → `_`).
    fn typed_crate(slug: &str, package: &str, lines: &[&str]) -> InstalledCrate {
        let mut c = crate_with_types(slug, &[], &[]);
        c.cargo_deps = lines
            .iter()
            .map(|l| CargoDep::parse_registry_line(l).expect("registry line"))
            .collect();
        c.package_name =
            ipe_ffi::pkginfo::PackageName::parse(package).expect("a fixture package name");
        c.dep_idents = c
            .cargo_deps
            .iter()
            .filter_map(|dep| {
                let name = dep.name().as_str();
                ipe_ffi::naming::RustIdent::parse(&name.replace('-', "_"))
                    .ok()
                    .map(|ident| (name.to_owned(), ident))
            })
            .collect();
        c
    }

    /// Two typed members whose `syn` pins span majors, so `syn` is dropped.
    fn syn_split() -> [InstalledCrate; 2] {
        [
            typed_crate("a", "a", &["a = \"=1.0.0\"", "syn = \"=2.0.119\""]),
            typed_crate("b", "b", &["b = \"=1.0.0\"", "syn = \"=3.0.0\""]),
        ]
    }

    #[test]
    fn a_dropped_transitive_named_by_the_bindings_is_refused() {
        let [a, mut b] = syn_split();
        b.bindings_source = "pub fn span() -> ::syn::Ident { ::syn::parse_str(\"x\") }".to_owned();
        let refused = emit_of(&[a, b]);
        assert!(
            refused_as(&refused, &catalog_dropped_at("src/ffi.rs")),
            "a `::syn::` path with `syn` undeclared must refuse: {refused:?}"
        );
    }

    /// Members `foo` and `foo-rs`, both building the Rust library `foo`.
    fn shared_lib_ident_pair() -> [InstalledCrate; 2] {
        let foo = typed_crate("pa", "foo", &["foo = \"=1.0.0\""]);
        let mut foo_rs = typed_crate("pb", "foo-rs", &["foo-rs = \"=1.0.0\""]);
        foo_rs.dep_idents.insert(
            "foo-rs".to_owned(),
            ipe_ffi::naming::RustIdent::parse("foo").expect("an ident"),
        );
        [foo, foo_rs]
    }

    #[test]
    fn a_lib_ident_two_declared_packages_build_is_refused_where_named() {
        let [mut foo, foo_rs] = shared_lib_ident_pair();
        foo.bindings_source = "pub fn f() -> u8 { ::foo::f() }".to_owned();
        let refused = emit_of(&[foo, foo_rs]);
        assert!(
            refused_as(
                &refused,
                &FfiPrepError::CatalogSeal(SealRefusal::SharedLibIdent {
                    ident: "foo".to_owned(),
                    first: "foo".to_owned(),
                    second: "foo-rs".to_owned(),
                    site: "src/ffi.rs".to_owned(),
                })
            ),
            "a `::foo::` path two declared crates answer to must refuse: {refused:?}"
        );
    }

    #[test]
    fn a_lib_ident_two_declared_packages_build_is_admitted_while_unnamed() {
        let got = emit_of(&shared_lib_ident_pair());
        assert!(got.is_ok(), "no emitted path names `foo`: {got:?}");
    }

    #[test]
    fn a_dropped_transitive_named_by_an_opaque_path_is_refused() {
        let [mut a, b] = syn_split();
        a.opaque_types
            .insert("Ident".to_owned(), "::syn::Ident".to_owned());
        let refused = emit_of(&[a, b]);
        assert!(
            refused_as(&refused, &catalog_dropped_at("Rust.a.Ident")),
            "an opaque path rooted at undeclared `syn` must refuse: {refused:?}"
        );
    }

    #[test]
    fn the_seal_refuses_a_dropped_root_and_spares_a_declared_one() {
        let [a, b] = syn_split();
        let catalog = [a, b];
        let mut emit =
            emit_of(&catalog)
                .ok()
                .flatten()
                .unwrap_or_else(|| ipe_backend_rust::FfiEmit {
                    foreign_types: BTreeMap::new(),
                    dep_lines: Vec::new(),
                    dep_idents: BTreeMap::new(),
                    bindings_source: String::new(),
                    interface_modules: Vec::new(),
                    wrapper_glue: BTreeMap::new(),
                });
        assert!(seal(&catalog, &emit).is_ok());
        // A shim appended after assembly naming a declared root stays sound.
        emit.bindings_source
            .push_str("\npub fn f() -> ::a::T { ::b::g() }");
        assert!(seal(&catalog, &emit).is_ok());
        // One naming the dropped root is refused with the typed reason.
        emit.bindings_source
            .push_str("\npub fn h() -> syn::Ident { todo() }");
        assert_eq!(
            seal(&catalog, &emit),
            Err(SealRefusal::DroppedTransitive {
                package: "syn".to_owned(),
                ident: "syn".to_owned(),
                site: "src/ffi.rs".to_owned(),
            })
        );
    }

    #[test]
    fn a_renamed_lib_direct_crate_conflict_is_refused() {
        // Package `async-stripe` exposes lib `stripe`: the direct set is built from
        // the typed package name, so the `async-stripe` clash is caught as direct.
        let refused = emit_of(&[
            typed_crate("stripe", "async-stripe", &["async-stripe = \"=1.0.0\""]),
            typed_crate(
                "other",
                "other",
                &["other = \"=1.0.0\"", "async-stripe = \"=2.0.0\""],
            ),
        ]);
        assert!(
            refused_as(
                &refused,
                &FfiPrepError::DependencyMerge(MergeRefusal::PinConflict {
                    name: "async-stripe".to_owned(),
                    first: "1.0.0".to_owned(),
                    second: "2.0.0".to_owned(),
                })
            ),
            "a direct-crate conflict must refuse even when its lib ident differs: {refused:?}"
        );
    }

    #[test]
    fn an_underscore_named_direct_crate_conflict_is_refused() {
        // The direct set and the dependency keys compare one typed package-name
        // spelling, so `foo_bar` is direct on both sides and never deferred.
        let refused = emit_of(&[
            typed_crate("foo_bar", "foo_bar", &["foo_bar = \"=1.0.0\""]),
            typed_crate(
                "other",
                "other",
                &["other = \"=1.0.0\"", "foo_bar = \"=2.0.0\""],
            ),
        ]);
        assert!(
            refused_as(
                &refused,
                &FfiPrepError::DependencyMerge(MergeRefusal::PinConflict {
                    name: "foo_bar".to_owned(),
                    first: "1.0.0".to_owned(),
                    second: "2.0.0".to_owned(),
                })
            ),
            "a direct crate named with `_` must refuse its conflict: {refused:?}"
        );
    }

    #[test]
    fn a_transitive_conflict_without_a_known_ident_is_refused() {
        // A dropped dep whose lib ident is unknown cannot be checked against
        // emitted paths, so it is refused rather than dropped.
        let [mut a, mut b] = syn_split();
        a.dep_idents.remove("syn");
        b.dep_idents.remove("syn");
        let refused = emit_of(&[a, b]);
        assert!(
            refused_as(&refused, &syn_pin_conflict()),
            "an unidentifiable dropped dep must fail closed: {refused:?}"
        );
    }

    #[test]
    fn a_same_major_transitive_conflict_is_dropped_not_pinned() {
        // No single pin is provably acceptable to every intermediate crate's
        // requirement, so even a same-major disagreement leaves the choice to
        // Cargo and the seal guards every emitted reference.
        let e = emit_of(&[
            typed_crate("a", "a", &["a = \"=1.0.0\"", "syn = \"=2.0.1\""]),
            typed_crate(
                "b",
                "b",
                &[
                    "b = \"=1.0.0\"",
                    "syn = { version = \"=2.0.119\", features = [\"full\"] }",
                ],
            ),
        ]);
        assert!(
            e.as_ref().is_ok_and(|e| e
                .as_ref()
                .is_some_and(|e| e.dep_lines.iter().all(|l| !l.starts_with("syn")))),
            "a same-major transitive disagreement is dropped: {e:?}"
        );
        let [mut a, b] = [
            typed_crate("a", "a", &["a = \"=1.0.0\"", "syn = \"=2.0.1\""]),
            typed_crate("b", "b", &["b = \"=1.0.0\"", "syn = \"=2.0.119\""]),
        ];
        a.bindings_source = "pub fn f() -> ::syn::Ident { g() }".to_owned();
        let refused = emit_of(&[a, b]);
        assert!(
            refused_as(&refused, &catalog_dropped_at("src/ffi.rs")),
            "a reference to the dropped same-major dep is refused: {refused:?}"
        );
    }

    #[test]
    fn a_dropped_transitive_named_by_a_glue_path_is_refused() {
        let [a, b] = syn_split();
        let catalog = [a, b];
        let mut emit = emit_of(&catalog)
            .expect("no emitted text names `syn` yet")
            .expect("emit present");
        emit.wrapper_glue.insert(
            "ipe_a_span".to_owned(),
            ipe_backend_rust::FfiWrapperGlue {
                params: vec![Some(ipe_backend_rust::FfiGlueType::Record {
                    rust_path: "::syn::Ident".to_owned(),
                    fields: Vec::new(),
                })],
                result: None,
            },
        );
        assert_eq!(seal(&catalog, &emit), Err(syn_dropped_at("ipe_a_span")));
    }

    #[test]
    fn an_asserted_shim_naming_a_dropped_transitive_is_refused() {
        let [a, b] = syn_split();
        let catalog = [a, b];
        let assembled = || {
            assemble_emit(&catalog)
                .ok()
                .flatten()
                .ok_or("no emitted text names `syn` yet")
        };
        let spec = |path: &str| ipe_ffi::asserted::ConstSpec {
            path: ipe_canon::asserted::AssertedPath::parse(path).expect("valid path"),
            site: ipe_ffi::asserted::AssertedSite::new(
                PathBuf::from("src/Main.ipe"),
                ipe_diagnostics::Span::new(0, 1),
                "",
            ),
            scalar: ipe_ffi::carrier::ScalarCarrier::Int,
            def_name: "limit".to_owned(),
            wrapper_ident: "ipe_asserted_const_limit".to_owned(),
        };
        // A shim rooted at a declared crate passes the second seal.
        let sound = assembled().and_then(|mut a| {
            append_asserted_shims(&catalog, &mut a, &[], &[spec("a::LIMIT")])
                .map_err(|_| "a declared root refused")
        });
        assert_eq!(sound, Ok(()));
        let dropped = assembled()
            .map(|mut a| append_asserted_shims(&catalog, &mut a, &[], &[spec("syn::LIMIT")]));
        assert_eq!(
            dropped,
            Ok(Err(FfiPrepError::AssertedShimSeal(syn_dropped_at(
                "src/ffi.rs"
            ))))
        );
    }

    #[test]
    fn a_dropped_ident_a_declared_package_answers_to_is_spared() {
        // `syn-compat` is declared and its lib is `syn`, so `::syn::` still
        // resolves after the conflicting `syn` package is dropped.
        let [a, mut b] = syn_split();
        let mut c = typed_crate("c", "c", &["c = \"=1.0.0\"", "syn-compat = \"=1.0.0\""]);
        c.dep_idents.insert(
            "syn-compat".to_owned(),
            ipe_ffi::naming::RustIdent::parse("syn").expect("valid ident"),
        );
        b.bindings_source = "pub fn span() -> ::syn::Ident { g() }".to_owned();
        let e = emit_of(&[a, b, c]);
        assert!(
            e.as_ref().is_ok_and(|e| e
                .as_ref()
                .is_some_and(|e| e.dep_lines.contains(&"syn-compat = \"=1.0.0\"".to_owned()))),
            "an ident a declared package answers to is not refused: {e:?}"
        );
    }

    #[test]
    fn scanner_misses_are_refused_at_the_seal() {
        for body in [
            "pub fn f() -> S { S { ..syn::X::default() } }",
            "use::syn::X;",
            "pub fn f(x: &mut::syn::X) {}",
            "pub fn f(x: u8) -> T { x as::syn::T }",
            "pub fn f() { for v in::syn::iter() {} }",
            "pub fn f(a: u8) -> bool { a>::syn::C }",
            "use syn;",
            "extern crate syn;",
            "pub fn f() -> syn /* note */ :: Ident { g() }",
            "pub fn f() -> r#syn::Ident { g() }",
            "m!(syn);",
        ] {
            let [a, mut b] = syn_split();
            b.bindings_source = body.to_owned();
            let refused = emit_of(&[a, b]);
            assert!(
                refused_as(&refused, &catalog_dropped_at("src/ffi.rs")),
                "{body}: {refused:?}"
            );
        }
    }

    #[test]
    fn unlexable_emitted_text_is_refused() {
        let [a, mut b] = syn_split();
        b.bindings_source = "pub fn f() { \"unterminated }".to_owned();
        let refused = emit_of(&[a, b]);
        assert!(
            refused_as(
                &refused,
                &FfiPrepError::CatalogSeal(SealRefusal::Unlexable {
                    site: "src/ffi.rs".to_owned()
                })
            ),
            "{refused:?}"
        );
    }

    #[test]
    fn inspected_members_splitting_a_named_transitive_are_refused() {
        // Two inspection documents: each member links its own `syn` major and
        // `a` declares the opaque handle `foreign Ident = { kind = Opaque
        // "syn::Ident" }`. A declared opaque surfaces unconditionally (no
        // binding has to resolve it), so the dropped root reaches the emit
        // through exactly one site: the `Rust.A.Ident` foreign-type path.
        let member = |name: &str, syn: &str, declared: serde_json::Value| {
            let doc = serde_json::json!({
                "pkg": name, "name": name, "version": "1.0.0",
                "functions": [],
                "constants": [],
                "errors": [],
                "transitiveDeps": [
                    {"ident": name, "name": name, "version": "1.0.0"},
                    {"ident": "syn", "name": "syn", "version": syn}
                ],
                "declaredOpaques": declared
            })
            .to_string();
            let pkg = ipe_ffi::pkginfo::PkgInfo::decode_json(&doc).expect("decodes");
            ipe_ffi::driver::installed_crate_from_pkg(
                test_slug(name),
                &pkg,
                &FfiCache::at_project_root(Path::new(".")),
            )
            .expect("installs")
        };
        let a = member("a", "2.0.119", serde_json::json!({"Ident": "::syn::Ident"}));
        let b = member("b", "3.0.0", serde_json::json!({}));
        assert_eq!(
            a.opaque_types.get("Ident").map(String::as_str),
            Some("::syn::Ident"),
            "the declared opaque surfaces"
        );
        let refused = emit_of(&[a, b]);
        assert!(
            refused_as(&refused, &catalog_dropped_at("Rust.A.Ident")),
            "{refused:?}"
        );
    }

    /// A bare typed member, package `slug`, carrying only the given typed
    /// dependencies and one `dep_idents` entry per dependency (`-` → `_`).
    fn crate_with_deps(slug: &str, cargo_deps: Vec<CargoDep>) -> InstalledCrate {
        let dep_idents = cargo_deps
            .iter()
            .filter_map(|dep| {
                let name = dep.name().as_str();
                ipe_ffi::naming::RustIdent::parse(&name.replace('-', "_"))
                    .ok()
                    .map(|ident| (name.to_owned(), ident))
            })
            .collect();
        InstalledCrate {
            slug: test_slug(slug),
            module_name: format!("Rust.{slug}"),
            kernel_name: format!("Rust_{slug}"),
            interface_source: String::new(),
            bindings_source: String::new(),
            opaque_types: BTreeMap::new(),
            opaque_type_ids: BTreeMap::new(),
            define_types: BTreeSet::new(),
            transparent_types: BTreeMap::new(),
            bindings: Vec::new(),
            dep_versions: BTreeMap::new(),
            asserted_surface: ipe_ffi::driver::AssertedSurface::Recorded(
                ipe_ffi::driver::RecordedFacts::default(),
            ),
            cargo_deps,
            wrapper_idents: BTreeSet::new(),
            package_name: ipe_ffi::pkginfo::PackageName::parse(slug)
                .expect("a fixture slug is a package name"),
            dep_idents,
        }
    }

    /// A scratch project with `wrappers/<name>` crates all named `engine_wrap`,
    /// jailed into typed wrapper entries; returns the project root and the entries.
    fn jailed_wrappers(tag: &str, dirs: &[&str]) -> (PathBuf, Vec<CargoDep>) {
        let project =
            ipe_test_temp::temp_root().join(format!("ipe-cli-wrap-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&project);
        let deps = dirs
            .iter()
            .map(|dir| {
                let rel = format!("wrappers/{dir}");
                std::fs::create_dir_all(project.join(&rel)).expect("scratch wrapper dir");
                std::fs::write(
                    project.join(&rel).join("Cargo.toml"),
                    "[package]\nname = \"engine_wrap\"\nversion = \"0.1.0\"\n",
                )
                .expect("scratch wrapper manifest");
                let jailed = ipe_ffi::pkginfo::WrapperCratePath::parse(&rel)
                    .and_then(|path| path.jail(&project))
                    .expect("jails inside the scratch root");
                CargoDep::Wrapper {
                    dir: jailed,
                    features: Vec::new(),
                }
            })
            .collect();
        (project, deps)
    }

    /// The source description a wrapper entry carries in a conflict message.
    fn wrapper_source(deps: &[CargoDep], at: usize) -> String {
        let Some(CargoDep::Wrapper { dir, .. }) = deps.get(at) else {
            return String::new();
        };
        format!("path {}", dir.as_str())
    }

    /// The exact source-conflict refusal for the `engine_wrap` key.
    fn source_conflict(first: &str, second: &str) -> String {
        text::msg::ffi_dependency_source_conflict(&"engine_wrap", &first, &second).to_string()
    }

    /// The conflict message renders both sources on their own lines.
    #[test]
    fn the_source_conflict_message_names_both_sources() {
        assert_eq!(
            source_conflict("version =1.0.0", "path /p/engine"),
            "installed FFI crates bind dependency `engine_wrap` to two different sources:\n  \
             version =1.0.0\n  path /p/engine"
        );
    }

    /// A wrapper crate flows through `assemble_emit` as its typed entry and
    /// renders the one canonical `path` line; two members naming the same
    /// wrapper directory dedupe to it.
    #[test]
    fn a_wrapper_crate_renders_its_path_line_through_emit_of() {
        let (project, deps) = jailed_wrappers("ok", &["engine"]);
        let canonical = std::fs::canonicalize(project.join("wrappers/engine"))
            .expect("wrapper dir canonicalizes");
        let r = emit_of(&[
            crate_with_deps("engine_wrap", deps.clone()),
            crate_with_deps("other", deps),
        ]);
        let _ = std::fs::remove_dir_all(&project);
        let emit = r.expect("a wrapper crate assembles").expect("emit present");
        assert_eq!(
            emit.dep_lines,
            vec![format!(
                "engine_wrap = {{ path = \"{}\" }}",
                canonical.display()
            )]
        );
    }

    /// One dependency key bound to a registry pin by one member and a wrapper
    /// path by another is refused, in either order.
    #[test]
    fn a_registry_pin_against_a_wrapper_path_is_refused() {
        let (project, wrapper) = jailed_wrappers("mixed", &["engine"]);
        let path = wrapper_source(&wrapper, 0);
        let registry =
            vec![CargoDep::parse_registry_line("engine_wrap = \"=1.0.0\"").expect("registry line")];
        let forward = emit_of(&[
            crate_with_deps("a", registry.clone()),
            crate_with_deps("b", wrapper.clone()),
        ]);
        let backward = emit_of(&[
            crate_with_deps("a", wrapper),
            crate_with_deps("b", registry),
        ]);
        let _ = std::fs::remove_dir_all(&project);
        for (r, expected) in [
            (forward, source_conflict("version =1.0.0", &path)),
            (backward, source_conflict(&path, "version =1.0.0")),
        ] {
            assert!(
                matches!(&r, Err(e @ FfiPrepError::DependencyMerge(MergeRefusal::SourceConflict { .. }))
                    if e.to_string() == expected),
                "{r:?}"
            );
        }
    }

    /// One dependency key bound to two different wrapper directories is refused.
    #[test]
    fn two_wrapper_paths_for_one_dependency_are_refused() {
        let (project, deps) = jailed_wrappers("two", &["engine", "engine2"]);
        let r = emit_of(&[
            crate_with_deps("a", deps.iter().take(1).cloned().collect()),
            crate_with_deps("b", deps.iter().skip(1).cloned().collect()),
        ]);
        let _ = std::fs::remove_dir_all(&project);
        let expected = source_conflict(&wrapper_source(&deps, 0), &wrapper_source(&deps, 1));
        assert!(
            matches!(&r, Err(e @ FfiPrepError::DependencyMerge(MergeRefusal::SourceConflict { .. }))
                    if e.to_string() == expected),
            "{r:?}"
        );
    }

    /// A wrapper path under a key a transitive version conflict already left
    /// to Cargo is refused, never silently dropped.
    #[test]
    fn a_wrapper_path_under_an_unpinned_transitive_is_refused() {
        let (project, wrapper) = jailed_wrappers("unpinned", &["engine"]);
        let pin = |v: &str| {
            CargoDep::parse_registry_line(&format!("engine_wrap = \"={v}\""))
                .expect("registry line")
        };
        let r = emit_of(&[
            crate_with_deps("a", vec![pin("1.0.0")]),
            crate_with_deps("b", vec![pin("2.0.0")]),
            crate_with_deps("c", wrapper.clone()),
        ]);
        let _ = std::fs::remove_dir_all(&project);
        let expected = source_conflict(
            "an unpinned registry dependency",
            &wrapper_source(&wrapper, 0),
        );
        assert!(
            matches!(&r, Err(e @ FfiPrepError::DependencyMerge(MergeRefusal::SourceConflict { .. }))
                    if e.to_string() == expected),
            "{r:?}"
        );
    }

    #[test]
    fn merge_injects_a_matching_closure_as_a_synthetic_function() {
        let doc = "{\"pkg\":\"demo\",\"name\":\"demo\",\"functions\":[]}";
        let closures = vec![ManifestDefineClosure {
            krate: "demo".to_owned(),
            name: "update_fn".to_owned(),
            signature: "Fn(Int) -> Int + Send + Sync + 'static".to_owned(),
        }];
        let merged = merge_provides(doc, "demo", &closures, &[], &[], &[], true).expect("merges");
        let val: serde_json::Value = serde_json::from_str(&merged).expect("valid json");
        let fns = val
            .get("functions")
            .and_then(serde_json::Value::as_array)
            .expect("functions array");
        assert_eq!(fns.len(), 1);
        let f0 = fns.first().expect("one function");
        assert_eq!(
            f0.get("name").and_then(serde_json::Value::as_str),
            Some("update_fn")
        );
        assert_eq!(
            f0.get("isClosureAdapter")
                .and_then(serde_json::Value::as_bool),
            Some(true)
        );
        assert_eq!(
            f0.get("closureSig").and_then(serde_json::Value::as_str),
            Some("Fn(Int) -> Int + Send + Sync + 'static")
        );
    }

    #[test]
    fn merge_leaves_a_non_matching_crate_untouched() {
        let doc = "{\"pkg\":\"other\",\"name\":\"other\",\"functions\":[]}";
        let closures = vec![ManifestDefineClosure {
            krate: "demo".to_owned(),
            name: "update_fn".to_owned(),
            signature: "Fn(Int) -> Int".to_owned(),
        }];
        // A qualified entry for `demo` does not attach to `other`.
        let merged = merge_provides(doc, "other", &closures, &[], &[], &[], false).expect("merges");
        let val: serde_json::Value = serde_json::from_str(&merged).expect("valid json");
        assert!(
            val.get("functions")
                .and_then(serde_json::Value::as_array)
                .expect("array")
                .is_empty()
        );
    }

    #[test]
    fn an_unqualified_closure_under_a_multi_crate_manifest_is_refused() {
        let doc = "{\"pkg\":\"demo\",\"name\":\"demo\",\"functions\":[]}";
        let closures = vec![ManifestDefineClosure {
            krate: String::new(),
            name: "update_fn".to_owned(),
            signature: "Fn(Int) -> Int".to_owned(),
        }];
        // sole_dep = false ⇒ an unattributed entry cannot be placed: refuse.
        assert!(merge_provides(doc, "demo", &closures, &[], &[], &[], false).is_err());
        // sole_dep = true ⇒ it attaches to the one crate.
        assert!(merge_provides(doc, "demo", &closures, &[], &[], &[], true).is_ok());
    }

    #[test]
    fn an_unqualified_struct_under_a_multi_crate_manifest_is_refused() {
        let doc = "{\"pkg\":\"demo\",\"name\":\"demo\",\"functions\":[]}";
        let structs = vec![ManifestDefineStruct {
            krate: String::new(),
            ctor: "counter_new".to_owned(),
            struct_name: "Counter".to_owned(),
            fields: vec![("value".to_owned(), "i64".to_owned())],
            derives: Vec::new(),
        }];
        assert!(merge_provides(doc, "demo", &[], &structs, &[], &[], false).is_err());
        assert!(merge_provides(doc, "demo", &[], &structs, &[], &[], true).is_ok());
    }

    /// An inspection document that reports one opaque type `Client` (a struct
    /// with hidden members, so the classifier leaves it opaque).
    fn doc_reporting_opaque_client() -> String {
        serde_json::json!({
            "pkg": "postgres",
            "name": "postgres",
            "version": "0.1.0",
            "functions": [],
            "errors": [],
            "types": [
                { "name": "Client", "rustPath": "postgres::Client",
                  "kind": "struct", "hiddenMembers": true }
            ]
        })
        .to_string()
    }

    #[test]
    fn a_declared_opaque_over_a_reported_type_is_merged() {
        let opaques = vec![ManifestDefineOpaque {
            krate: "postgres".to_owned(),
            ipe_name: "Connection".to_owned(),
            rust_type: "Client".to_owned(),
        }];
        let merged = merge_provides(
            &doc_reporting_opaque_client(),
            "postgres",
            &[],
            &[],
            &[],
            &opaques,
            true,
        )
        .expect("merges");
        let val: serde_json::Value = serde_json::from_str(&merged).expect("valid json");
        assert_eq!(
            val.get("declaredOpaques")
                .and_then(|d| d.get("Connection"))
                .and_then(serde_json::Value::as_str),
            Some("::postgres::Client"),
            "{merged}"
        );
    }

    #[test]
    fn a_declared_opaque_over_an_unreported_type_is_refused() {
        let opaques = vec![ManifestDefineOpaque {
            krate: "postgres".to_owned(),
            ipe_name: "Connection".to_owned(),
            rust_type: "Nonexistent".to_owned(),
        }];
        let err = merge_provides(
            &doc_reporting_opaque_client(),
            "postgres",
            &[],
            &[],
            &[],
            &opaques,
            true,
        )
        .expect_err("must_refuse: an un-inspected type cannot mint a handle");
        assert!(
            matches!(&err, CliError::ProjectRefused(m) if m.contains("not an inspected type")),
            "{err:?}"
        );
    }

    #[test]
    fn a_declared_opaque_over_a_transparent_type_is_refused() {
        // A struct with two identity-carrier fields surfaces TRANSPARENTLY, so
        // it is a value type — an `Opaque` handle over it is refused.
        let doc = serde_json::json!({
            "pkg": "geo", "name": "geo", "version": "0.1.0",
            "functions": [], "errors": [],
            "types": [
                { "name": "Point", "rustPath": "geo::Point", "kind": "struct",
                  "fields": [
                    { "name": "x", "type": "Int", "rustType": "i64" },
                    { "name": "y", "type": "Int", "rustType": "i64" }
                  ]}
            ]
        })
        .to_string();
        let opaques = vec![ManifestDefineOpaque {
            krate: "geo".to_owned(),
            ipe_name: "Pt".to_owned(),
            rust_type: "Point".to_owned(),
        }];
        let err = merge_provides(&doc, "geo", &[], &[], &[], &opaques, true)
            .expect_err("must_refuse: a transparent value type is not a handle");
        assert!(
            matches!(&err, CliError::ProjectRefused(m) if m.contains("TRANSPARENTLY")),
            "{err:?}"
        );
    }

    #[test]
    fn an_unqualified_opaque_under_a_multi_crate_manifest_is_refused() {
        let opaques = vec![ManifestDefineOpaque {
            krate: String::new(),
            ipe_name: "Connection".to_owned(),
            rust_type: "Client".to_owned(),
        }];
        // sole_dep = false ⇒ an unattributed declaration cannot be placed.
        let unplaced = merge_provides(
            &doc_reporting_opaque_client(),
            "postgres",
            &[],
            &[],
            &[],
            &opaques,
            false,
        );
        assert!(
            matches!(unplaced, Err(CliError::ProjectRefused(_))),
            "an unattributed declaration is project state: {unplaced:?}"
        );
        // sole_dep = true ⇒ it attaches to the one crate.
        assert!(
            merge_provides(
                &doc_reporting_opaque_client(),
                "postgres",
                &[],
                &[],
                &[],
                &opaques,
                true
            )
            .is_ok()
        );
    }

    #[test]
    fn lift_opaque_reads_the_kind_and_rejects_a_non_literal() {
        let interner_and_module = |src: &str| {
            let mut interner = ipe_intern::Interner::new();
            let module = ipe_parse::parse_module(src, &mut interner).expect("parses");
            (interner, module)
        };
        // A well-formed opaque declaration lifts to `ManifestDefineOpaque`.
        let (interner, module) = interner_and_module(
            "module M exposing (..)\n\nforeign Connection =\n    { crate = \"postgres\"\n    , kind = Opaque \"Client\"\n    }\n",
        );
        let reader = ForeignReader {
            interner: &interner,
            src: "",
            file: Path::new("M.ipe"),
        };
        let foreign = module.foreigns.first().expect("one foreign");
        let lifted = reader.lift_foreign(foreign).expect("lifts");
        assert_eq!(
            lifted,
            ForeignDefine::Opaque(ManifestDefineOpaque {
                krate: "postgres".to_owned(),
                ipe_name: "Connection".to_owned(),
                rust_type: "Client".to_owned(),
            })
        );
        // A non-literal type argument is refused (literal-only, invariant 5).
        let (interner2, module2) = interner_and_module(
            "module M exposing (..)\n\nname = \"Client\"\n\nforeign Connection =\n    { crate = \"postgres\"\n    , kind = Opaque name\n    }\n",
        );
        let reader2 = ForeignReader {
            interner: &interner2,
            src: "",
            file: Path::new("M.ipe"),
        };
        let foreign2 = module2.foreigns.first().expect("one foreign");
        assert!(
            reader2.lift_foreign(foreign2).is_err(),
            "must_refuse a computed type name"
        );
    }

    /// A one-crate `InstalledCrate` with the given opaque + define type maps.
    fn crate_with_types(slug: &str, opaque: &[(&str, &str)], define: &[&str]) -> InstalledCrate {
        InstalledCrate {
            slug: test_slug(slug),
            module_name: format!("Rust.{slug}"),
            kernel_name: format!("Rust_{slug}"),
            interface_source: String::new(),
            bindings_source: String::new(),
            opaque_types: opaque
                .iter()
                .map(|(n, p)| ((*n).to_owned(), (*p).to_owned()))
                .collect(),
            opaque_type_ids: BTreeMap::new(),
            define_types: define.iter().map(|n| (*n).to_owned()).collect(),
            transparent_types: BTreeMap::new(),
            bindings: Vec::new(),
            dep_versions: BTreeMap::new(),
            asserted_surface: ipe_ffi::driver::AssertedSurface::Recorded(
                ipe_ffi::driver::RecordedFacts::default(),
            ),
            cargo_deps: Vec::new(),
            wrapper_idents: BTreeSet::new(),
            package_name: ipe_ffi::pkginfo::PackageName::parse(slug)
                .expect("a fixture slug is a package name"),
            dep_idents: BTreeMap::new(),
        }
    }

    #[test]
    fn a_define_type_renders_a_crate_absolute_ffi_path() {
        // A define-defined type lives in `crate::ffi::<slug>::<Name>` (the app
        // crate's own module tree), NOT at an external `::crate::Path`.
        let emit = emit_of(&[crate_with_types("iced", &[], &["Counter", "Message"])])
            .expect("emit ok")
            .expect("emit present");
        assert_eq!(
            emit.foreign_types
                .get("Rust.iced.Counter")
                .map(String::as_str),
            Some("crate::ffi::iced::Counter")
        );
        assert_eq!(
            emit.foreign_types
                .get("Rust.iced.Message")
                .map(String::as_str),
            Some("crate::ffi::iced::Message")
        );
    }

    #[test]
    fn a_transparent_define_glues_at_its_crate_local_path() {
        // A transparent define shape carries the BARE nominal (the define
        // convention); the assembled conversion glue must resolve it to the
        // crate-local `crate::ffi::<slug>::<Name>` where its `_bindings.rs`
        // definition lives — never an external `::Name`.
        let mut c = crate_with_types("demo", &[], &[]);
        let ident = |s: &str| ipe_ffi::naming::RustIdent::parse(s).expect("an ident");
        let t = ipe_ffi::transparency::TransparentType::Struct {
            name: ident("Counter"),
            rust_path: ipe_ffi::naming::IdentPath::parse("Counter").expect("a path"),
            fields: vec![ipe_ffi::transparency::ForeignMember {
                name: ident("value"),
                carrier: ipe_ffi::carrier::ScalarCarrier::Int,
            }],
        };
        c.transparent_types.insert("Counter".to_owned(), t);
        c.bindings.push(ipe_ffi::interface::InterfaceBinding {
            ref_name: "counter_new".to_owned(),
            wrapper_ident: "Rust_demo_counter_new".to_owned(),
            arity: 1,
            sig: "Int -> Counter".to_owned(),
            transparent_params: ipe_ffi::interface::TransparentParams::None,
            transparent_result: Some(ipe_ffi::interface::TransparentResult {
                type_name: "Counter".to_owned(),
                in_result: false,
            }),
        });
        let emit = emit_of(&[c]).expect("emit ok").expect("emit present");
        let glue = emit
            .wrapper_glue
            .get("Rust_demo_counter_new")
            .expect("constructor glue assembled");
        let result = glue.result.as_ref().expect("result conversion");
        assert_eq!(
            result.ty,
            ipe_backend_rust::FfiGlueType::Record {
                rust_path: "crate::ffi::demo::Counter".to_owned(),
                fields: vec!["value".to_owned()],
            }
        );
        // A transparent define is a native app type — never a foreign-path
        // mapping.
        assert!(!emit.foreign_types.contains_key("Rust.demo.Counter"));
    }

    #[test]
    fn two_installed_crates_on_one_slug_are_refused_before_emission() {
        // `a-b` and `a_b` both fold to `a_b`: their two `pub mod a_b` would
        // collide in `src/ffi.rs`, so assembly refuses rather than emit either.
        let named = |package: &str| InstalledCrate {
            package_name: ipe_ffi::pkginfo::PackageName::parse(package)
                .expect("a fixture package name"),
            ..crate_with_types("a_b", &[], &[])
        };
        let got = emit_of(&[named("a-b"), named("a_b")]);
        assert!(
            refused_as(
                &got,
                &FfiPrepError::SlugCollision {
                    slug: "a_b".to_owned(),
                    first: "a-b".to_owned(),
                    second: "a_b".to_owned(),
                }
            ),
            "a shared slug must refuse: {got:?}"
        );
    }

    #[test]
    fn a_define_type_colliding_with_an_inspected_opaque_is_refused() {
        // A define type sharing a name with an inspected opaque of the SAME
        // crate would silently overwrite one path — the two are different Rust
        // types. Fail closed rather than emit a wrong-type binding.
        let clash = emit_of(&[crate_with_types(
            "iced",
            &[("Element", "::iced::Element")],
            &["Element"],
        )]);
        assert!(
            refused_as(
                &clash,
                &FfiPrepError::DefineOpaqueCollision {
                    slug: "iced".to_owned(),
                    name: "Element".to_owned(),
                }
            ),
            "a define-vs-opaque name clash must refuse: {clash:?}"
        );
    }

    #[test]
    fn inject_interfaces_two_crates_one_module_is_module_claimed() {
        let mut sources = BTreeMap::new();
        let claimed = (
            PathBuf::from("src/Rust/b.ipe"),
            "module Rust.b exposing (..)\n".to_owned(),
        );
        sources.insert(vec!["Rust".to_owned(), "b".to_owned()], claimed);
        let catalog = [
            crate_with_types("a", &[], &[]),
            crate_with_types("b", &[], &[]),
        ];
        let got = inject_interfaces(&mut sources, &catalog, Path::new("/cache"));
        assert_eq!(
            got,
            Err(FfiPrepError::ModuleClaimed {
                module: "Rust.b".to_owned(),
                slug: "b".to_owned(),
            })
        );
    }

    #[test]
    fn assemble_wrapper_glue_missing_shape_is_transparent_without_shape() {
        let mut c = crate_with_types("demo", &[], &[]);
        c.bindings.push(ipe_ffi::interface::InterfaceBinding {
            ref_name: "counter_new".to_owned(),
            wrapper_ident: "Rust_demo_counter_new".to_owned(),
            arity: 1,
            sig: "Int -> Counter".to_owned(),
            transparent_params: ipe_ffi::interface::TransparentParams::None,
            transparent_result: Some(ipe_ffi::interface::TransparentResult {
                type_name: "Counter".to_owned(),
                in_result: false,
            }),
        });
        let mut glue = BTreeMap::new();
        assert_eq!(
            assemble_wrapper_glue(&c, &mut glue),
            Err(FfiPrepError::TransparentWithoutShape {
                slug: "demo".to_owned(),
                name: "Counter".to_owned(),
                binding: "counter_new".to_owned(),
            })
        );
        assert!(
            glue.is_empty(),
            "no glue is assembled for a refused binding"
        );
    }

    /// One source module whose body is `body`, keyed as `Main`.
    fn main_module(body: &str) -> BTreeMap<Vec<String>, (PathBuf, String)> {
        let text = format!("module Main exposing (main)\nimport Rust.Ffi\n\n{body}");
        BTreeMap::from([(
            vec!["Main".to_owned()],
            (PathBuf::from("src/Main.ipe"), text),
        )])
    }

    #[test]
    fn scan_asserted_refusal_names_the_refused_definition() {
        let sources = main_module(
            "shifted : Int -> Result Error Int\nshifted =\n    Rust.Ffi.call \"tm::shift\"\n",
        );
        let got = scan_asserted(&sources, &[], &ipe_ffi::unify::UnifyReport::default());
        assert!(
            is_asserted_refusal_at(&got, "src/Main.ipe", "tm::shift"),
            "the refusal is IPE-F4414 at the asserted call in Main: {:?}",
            got.as_ref().err()
        );
    }

    #[test]
    fn scan_asserted_malformed_site_stays_pipeline() {
        let sources = main_module(
            "main =\n    case (Rust.Ffi.call \"tm::shift\") 1 of\n        Ok _ -> 1\n        Err _ -> 0\n",
        );
        let got = scan_asserted(&sources, &[], &ipe_ffi::unify::UnifyReport::default());
        assert!(
            matches!(&got, Err(CliError::Pipeline { .. })),
            "a misplaced asserted call stays a span-attributed pipeline error"
        );
    }

    #[test]
    fn display_is_byte_identical_per_variant() {
        let dropped = || SealRefusal::DroppedTransitive {
            package: "syn".to_owned(),
            ident: "syn".to_owned(),
            site: "src/ffi.rs".to_owned(),
        };
        let cases: [(FfiPrepError, text::Message); 10] = [
            (
                FfiPrepError::ModuleClaimed {
                    module: "Rust.a".to_owned(),
                    slug: "a".to_owned(),
                },
                text::msg::ffi_module_clash(&"Rust.a", &"a"),
            ),
            (
                FfiPrepError::ReservedModuleExists,
                text::msg::ffi_reserved_module_exists(&ipe_canon::asserted::ASSERTED_MODULE),
            ),
            (
                FfiPrepError::AssertedShimSeal(dropped()),
                text::msg::ffi_dropped_transitive(&"syn", &"syn", &"src/ffi.rs"),
            ),
            (
                FfiPrepError::SlugCollision {
                    slug: "a_b".to_owned(),
                    first: "a-b".to_owned(),
                    second: "a_b".to_owned(),
                },
                text::msg::ffi_slug_collision(&"a_b", &"a-b", &"a_b"),
            ),
            (
                FfiPrepError::DefineOpaqueCollision {
                    slug: "a".to_owned(),
                    name: "T".to_owned(),
                },
                text::msg::ffi_define_opaque_collision(&"a", &"T"),
            ),
            (
                FfiPrepError::DependencyMerge(MergeRefusal::PinConflict {
                    name: "serde".to_owned(),
                    first: "1.0.1".to_owned(),
                    second: "1.0.2".to_owned(),
                }),
                text::msg::ffi_dependency_pin_conflict(&"serde", &"1.0.1", &"1.0.2"),
            ),
            (
                FfiPrepError::DependencyMerge(MergeRefusal::SourceConflict {
                    name: "engine_wrap".to_owned(),
                    first: "version =1.0.0".to_owned(),
                    second: "path /p/engine".to_owned(),
                }),
                text::msg::ffi_dependency_source_conflict(
                    &"engine_wrap",
                    &"version =1.0.0",
                    &"path /p/engine",
                ),
            ),
            (
                FfiPrepError::CatalogSeal(SealRefusal::Unlexable {
                    site: "src/ffi.rs".to_owned(),
                }),
                text::msg::ffi_emit_unlexable(&"src/ffi.rs"),
            ),
            (
                FfiPrepError::TransparentWithoutShape {
                    slug: "a".to_owned(),
                    name: "Shape".to_owned(),
                    binding: "make".to_owned(),
                },
                text::msg::ffi_transparent_without_shape(&"a", &"Shape", &"make"),
            ),
            (
                FfiPrepError::AssertedWithoutCatalog,
                text::msg::ffi_asserted_empty_catalog(),
            ),
        ];
        for (refusal, message) in cases {
            let want = message.to_string();
            assert_eq!(refusal.to_string(), want);
            assert_eq!(CliError::from(refusal).to_string(), want);
        }
    }

    /// The FFI prep entry point every prep refusal leaves through.
    const FFI_PREP_ENTRY: &str = "prepare_ffi";

    /// Prep functions the reach walk must find from [`FFI_PREP_ENTRY`]: a walk
    /// that loses one (a rename, a parse that stopped early) goes red instead
    /// of passing over less code.
    const FFI_PREP_REACHED: [&str; 13] = [
        "prepare_ffi",
        "load_package_catalog",
        "load_catalog",
        "prepare",
        "scan_asserted",
        "asserted_refused",
        "inject_interfaces",
        "assemble_emit",
        "assemble_wrapper_glue",
        "append_asserted_shims",
        "seal_dependency_references",
        "merge_catalog_deps",
        "merge_cargo_dep",
    ];

    /// Whether `attrs` carry `#[cfg(test)]`.
    fn is_cfg_test(attrs: &[syn::Attribute]) -> bool {
        attrs.iter().any(|attr| {
            matches!(&attr.meta, syn::Meta::List(list)
                if list.path.is_ident("cfg") && list.tokens.to_string() == "test")
        })
    }

    /// Every production function body under `items`, keyed by its name.
    ///
    /// A `#[cfg(test)]` item and everything inside it is left out. Methods and
    /// trait defaults are keyed by their bare name, so same-named functions
    /// are all walked.
    fn production_fn_bodies<'f>(
        items: &'f [syn::Item],
        bodies: &mut BTreeMap<String, Vec<&'f syn::Block>>,
    ) {
        for item in items {
            match item {
                syn::Item::Fn(f) if !is_cfg_test(&f.attrs) => {
                    bodies
                        .entry(f.sig.ident.to_string())
                        .or_default()
                        .push(&f.block);
                }
                syn::Item::Impl(imp) if !is_cfg_test(&imp.attrs) => {
                    for member in &imp.items {
                        if let syn::ImplItem::Fn(f) = member
                            && !is_cfg_test(&f.attrs)
                        {
                            bodies
                                .entry(f.sig.ident.to_string())
                                .or_default()
                                .push(&f.block);
                        }
                    }
                }
                syn::Item::Trait(tr) if !is_cfg_test(&tr.attrs) => {
                    for member in &tr.items {
                        if let syn::TraitItem::Fn(f) = member
                            && let Some(block) = &f.default
                            && !is_cfg_test(&f.attrs)
                        {
                            bodies
                                .entry(f.sig.ident.to_string())
                                .or_default()
                                .push(block);
                        }
                    }
                }
                syn::Item::Mod(m) if !is_cfg_test(&m.attrs) => {
                    if let Some((_, inner)) = &m.content {
                        production_fn_bodies(inner, bodies);
                    }
                }
                _ => {}
            }
        }
    }

    /// The names one function body mentions, and how many of them are `Usage`.
    #[derive(Default)]
    struct Mentions {
        names: BTreeSet<String>,
        usage: usize,
    }

    impl Mentions {
        fn word(&mut self, word: String) {
            if word == "Usage" {
                self.usage += 1;
            }
            self.names.insert(word);
        }

        /// Every identifier of a macro's unparsed tokens; a literal never matches.
        fn tokens(&mut self, stream: proc_macro2::TokenStream) {
            for tree in stream {
                match tree {
                    proc_macro2::TokenTree::Ident(ident) => self.word(ident.to_string()),
                    proc_macro2::TokenTree::Group(group) => self.tokens(group.stream()),
                    proc_macro2::TokenTree::Punct(_) | proc_macro2::TokenTree::Literal(_) => {}
                }
            }
        }
    }

    impl<'ast> syn::visit::Visit<'ast> for Mentions {
        fn visit_path_segment(&mut self, segment: &'ast syn::PathSegment) {
            self.word(segment.ident.to_string());
            syn::visit::visit_path_segment(self, segment);
        }

        fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
            self.word(call.method.to_string());
            syn::visit::visit_expr_method_call(self, call);
        }

        fn visit_use_path(&mut self, path: &'ast syn::UsePath) {
            self.word(path.ident.to_string());
            syn::visit::visit_use_path(self, path);
        }

        fn visit_use_name(&mut self, name: &'ast syn::UseName) {
            self.word(name.ident.to_string());
        }

        fn visit_use_rename(&mut self, rename: &'ast syn::UseRename) {
            self.word(rename.ident.to_string());
            self.word(rename.rename.to_string());
        }

        fn visit_macro(&mut self, mac: &'ast syn::Macro) {
            self.tokens(mac.tokens.clone());
            syn::visit::visit_macro(self, mac);
        }
    }

    /// What the production functions reached from one entry hold.
    struct Reach {
        /// The reached function names.
        reached: BTreeSet<String>,
        /// Every name their bodies mention.
        mentioned: BTreeSet<String>,
        /// The `Usage` mentions in their bodies.
        usage: usize,
    }

    /// The production functions `src` reaches from `entry`; `None` when `src`
    /// does not parse.
    ///
    /// Reach over-approximates: every name a body mentions (a call, a method,
    /// a function value, a macro token) that names a production function is
    /// walked, so a refusal built one helper deep is still seen.
    fn reach_from(src: &str, entry: &str) -> Option<Reach> {
        use syn::visit::Visit as _;
        let file = syn::parse_file(src).ok()?;
        let mut bodies = BTreeMap::new();
        production_fn_bodies(&file.items, &mut bodies);
        let mut reached = BTreeSet::new();
        let mut mentioned = BTreeSet::new();
        let mut usage = 0;
        let mut pending = vec![entry.to_owned()];
        while let Some(name) = pending.pop() {
            let Some(blocks) = bodies.get(&name) else {
                continue;
            };
            if !reached.insert(name) {
                continue;
            }
            for block in blocks {
                let mut mentions = Mentions::default();
                mentions.visit_block(block);
                usage += mentions.usage;
                mentioned.extend(mentions.names.iter().cloned());
                pending.extend(
                    mentions
                        .names
                        .into_iter()
                        .filter(|n| bodies.contains_key(n) && !reached.contains(n)),
                );
            }
        }
        Some(Reach {
            reached,
            mentioned,
            usage,
        })
    }

    /// The reach of FFI prep: its functions and their `Usage` count.
    fn ffi_prep_reach(src: &str) -> Option<(BTreeSet<String>, usize)> {
        reach_from(src, FFI_PREP_ENTRY).map(|reach| (reach.reached, reach.usage))
    }

    /// The production functions of `src` whose bodies mention `name`; `None`
    /// when `src` does not parse.
    fn mentioners(src: &str, name: &str) -> Option<BTreeSet<String>> {
        use syn::visit::Visit as _;
        let file = syn::parse_file(src).ok()?;
        let mut bodies = BTreeMap::new();
        production_fn_bodies(&file.items, &mut bodies);
        Some(
            bodies
                .into_iter()
                .filter(|(_, blocks)| {
                    blocks.iter().any(|block| {
                        let mut mentions = Mentions::default();
                        mentions.visit_block(block);
                        mentions.names.contains(name)
                    })
                })
                .map(|(function, _)| function)
                .collect(),
        )
    }

    /// The unsandboxed override is read in one function, and only the two
    /// developer commands ask it for a posture.
    #[test]
    fn the_unsandboxed_override_is_read_at_one_entry() {
        let src = include_str!("ffi.rs");
        let names = |list: &[&str]| {
            Some(
                list.iter()
                    .map(|n| (*n).to_owned())
                    .collect::<BTreeSet<_>>(),
            )
        };
        assert_eq!(
            mentioners(src, "unsandboxed_override_set"),
            names(&["of_developer_command"])
        );
        assert_eq!(
            mentioners(src, "of_developer_command"),
            names(&["run_add", "run_install"])
        );
    }

    #[test]
    fn mentioners_sees_a_second_read_of_the_override() {
        let src = "fn of_developer_command() { ipe_sandbox::unsandboxed_override_set(); }\n\
                   fn job() { let ok = ipe_sandbox::unsandboxed_override_set(); }\n\
                   #[cfg(test)]\n\
                   fn pinned() { unsandboxed_override_set(); }\n";
        let want = BTreeSet::from(["job", "of_developer_command"].map(str::to_owned));
        assert_eq!(mentioners(src, "unsandboxed_override_set"), Some(want));
    }

    /// Names that read a working tree, an FFI cache or the environment's
    /// override: none may be mentioned on the gate's regeneration path.
    const GATE_REGEN_BANNED: [&str; 9] = [
        "scan_foreign_defines",
        "read_source_tree",
        "open_cache",
        "load_catalog",
        "load_catalog_from",
        "project_rust_ffi",
        "refuse_sidecar_rust_ffi",
        "of_developer_command",
        "unsandboxed_override_set",
    ];

    /// The gate's regeneration reads its inputs from the snapshot alone.
    #[test]
    fn gate_regeneration_reads_only_the_snapshot() {
        let reach = reach_from(include_str!("ffi.rs"), "install_registry_deps_for_project");
        assert!(reach.is_some(), "ffi.rs parses");
        let Some(reach) = reach else { return };
        for required in [
            "install_registry_deps_for_project",
            "snapshot_foreign_defines",
            "run_inspector_job",
            "install_regen_output",
            "install_project_set",
            "admitted_catalog",
        ] {
            assert!(
                reach.reached.contains(required),
                "the walk lost {required}: {:?}",
                reach.reached
            );
        }
        let banned: Vec<&str> = GATE_REGEN_BANNED
            .into_iter()
            .filter(|name| reach.mentioned.contains(*name))
            .collect();
        assert!(
            banned.is_empty(),
            "the gate path reads outside the snapshot: {banned:?}"
        );
    }

    #[test]
    fn ffi_prep_reach_sees_a_usage_build_one_helper_deep() {
        let src = "fn prepare_ffi() { helper(); x.map_err(lift); }\n\
                   fn helper() -> Result<(), CliError> { Err(CliError::Usage(m())) }\n\
                   fn lift(m: M) -> CliError { wrap!(Usage, \"Usage\") }\n\
                   fn unrelated() -> CliError { CliError::Usage(x()) }\n\
                   #[cfg(test)]\n\
                   fn prepare_ffi() -> CliError { CliError::Usage(t()) }\n";
        let want = BTreeSet::from(["helper", "lift", "prepare_ffi"].map(str::to_owned));
        assert_eq!(ffi_prep_reach(src), Some((want, 2)));
    }

    /// No function FFI prep reaches builds `CliError::Usage`: each prep
    /// refusal is a typed [`FfiPrepError`] the LSP classifies by variant.
    #[test]
    fn ffi_prep_builds_no_usage() {
        let reach = ffi_prep_reach(include_str!("ffi.rs"));
        assert!(reach.is_some(), "ffi.rs parses");
        let (reached, usage) = reach.unwrap_or_default();
        let lost: Vec<&str> = FFI_PREP_REACHED
            .into_iter()
            .filter(|f| !reached.contains(*f))
            .collect();
        assert!(lost.is_empty(), "the prep walk lost {lost:?}");
        assert_eq!(
            usage, 0,
            "an FFI prep function builds `CliError::Usage`; type the refusal as an \
             `FfiPrepError` variant (walked: {reached:?})"
        );
    }

    #[test]
    fn build_failure_does_not_trigger_usage_help() {
        // A build/inspection failure must not be wrapped into CliError::Usage*
        // (which `with_help_on_misuse` converts to CommandUsage + help page).
        // The `Pipeline` variant (typed diagnostic) never triggers usage help.
        let diag = ipe_ffi::diag::Diagnostic::WireMalformed {
            context: "crate `bevy`".to_owned(),
            defect: ipe_ffi::diag::WireDefect::Json {
                detail: "the inspector failed: error[E0412]: cannot find type".to_owned(),
            },
        };
        let err = ffi_build_error(diag);
        assert!(
            matches!(err, CliError::Pipeline { .. }),
            "build failure must produce CliError::Pipeline (typed diagnostic), got {err:?}"
        );
    }

    #[test]
    fn build_scripts_hint_is_detected_in_raw_error() {
        let raw = "inspector exited with Some(1)\n\
            error: some crates require build scripts\n\
            pass --allow-build-scripts to proceed anyway";
        assert!(
            detect_build_scripts_hint(raw).is_some(),
            "the --allow-build-scripts text must be detected"
        );
        assert!(
            detect_build_scripts_hint("unrelated cargo error: E0001").is_none(),
            "a plain build error must not be detected as a build-scripts hint"
        );
    }

    #[test]
    #[allow(clippy::panic)]
    fn build_scripts_error_renders_as_warning_not_usage_help() {
        let raw = "inspector exited with Some(1)\n\
            crates with build scripts found\n\
            pass --allow-build-scripts to proceed";
        let err = map_inspector_error(crate::text::msg::command_refusal(&"add", &raw));
        match err {
            CliError::Resolve(msg) => {
                assert!(
                    msg.starts_with(
                        "warning: some crates in the dependency graph have build scripts.\n\
                         Pass --allow-build-scripts to proceed"
                    ),
                    "the banner leads with the plain warning and flag: {msg:?}"
                );
                assert!(
                    msg.ends_with("hint: pass --allow-build-scripts to proceed"),
                    "the inspector hint closes the banner: {msg:?}"
                );
                assert!(!msg.contains('\u{1b}'), "the banner is plain text: {msg:?}");
            }
            other => panic!("expected Resolve, got {other:?}"),
        }
    }

    // ── foreign-declaration lift tests ──────────────────────────────────────

    /// Parse a `foreign` source snippet and expect lifting to fail, returning
    /// the error message for further assertions.
    fn lift_one_err(src: &str) -> String {
        lift_first_foreign(src).expect_err("lift_foreign should fail for an invalid declaration")
    }

    /// An invalid carrier in a `foreign` struct field is rejected with a span
    /// pointing at the bad carrier. Lower-case field types are not carriers.
    #[test]
    fn foreign_struct_invalid_carrier_is_refused() {
        // `int` (lower-case) is not a valid carrier name.
        let bad = "module Main exposing (..)\n\nforeign Foo =\n          { crate = \"x\"\n          , kind = Struct { value = int }\n          }\n";
        let err = lift_one_err(bad);
        assert!(
            err.contains("not a valid field carrier") || err.contains("carrier"),
            "error must mention carrier: {err}"
        );
    }

    /// A derive that is not in the blessed allowlist is refused.
    #[test]
    fn foreign_struct_unknown_derive_is_refused() {
        let src = "module Main exposing (..)\n\nforeign Foo =\n          { crate = \"x\"\n          , kind = Struct { value = Int }\n          , derives = [ Display ]\n          }\n";
        let err = lift_one_err(src);
        assert!(
            err.contains("not a recognised derive") || err.contains("derive"),
            "error must mention derive: {err}"
        );
    }

    /// An unknown record field is refused, blocking injection of arbitrary Rust
    /// code through an unblessed vocabulary.
    #[test]
    fn foreign_struct_unknown_builder_is_refused() {
        let src = "module Main exposing (..)\n\nforeign Foo =\n          { crate = \"x\"\n          , kind = Struct { value = Int }\n          , inject = \"unsafe\"\n          }\n";
        let err = lift_one_err(src);
        assert!(
            err.contains("not a `Foreign` field") || err.contains("field"),
            "error must mention field: {err}"
        );
    }

    /// An unknown `kind` constructor (not `Struct`/`Enum`/`Closure`) is refused.
    #[test]
    fn foreign_unknown_shape_is_refused() {
        let src = "module Main exposing (..)\n\nforeign Foo =\n          { crate = \"x\"\n          , kind = Phantom\n          }\n";
        let err = lift_one_err(src);
        assert!(
            err.contains("not a `kind`") || err.contains("kind"),
            "error must mention kind: {err}"
        );
    }

    /// `scan_foreign_defines` on a non-existent directory returns three empty
    /// vectors — it must not propagate an I/O error for a missing src dir.
    #[test]
    fn scan_foreign_defines_on_missing_src_returns_empty() {
        // Use a path that is extremely unlikely to exist.
        let non_existent = std::path::Path::new("/tmp/__ipe_lane1_no_such_dir_ae3338f3");
        let (c, s, e, o) =
            scan_foreign_defines(non_existent).expect("missing dir must not be an error");
        assert!(c.is_empty() && s.is_empty() && e.is_empty() && o.is_empty());
    }

    /// `scan_foreign_defines` on a directory whose `.ipe` files have no
    /// `foreign` keyword returns four empty vectors without error.
    #[test]
    fn scan_foreign_defines_skips_files_without_foreign_keyword() {
        use std::io::Write as _;
        // Write a plain .ipe file (no `foreign` keyword) to a temp directory.
        let dir = ipe_test_temp::temp_root().join("ipe_lane1_no_foreign_test_ae3338f3");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let mut f = std::fs::File::create(dir.join("Main.ipe")).expect("create file");
        f.write_all(b"module Main exposing (..)\n\nmain = Io.println \"hello\"\n")
            .expect("write");
        drop(f);
        let (closures, structs, enums, opaques) =
            scan_foreign_defines(&dir).expect("no foreign keyword must not produce an error");
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            closures.is_empty() && structs.is_empty() && enums.is_empty() && opaques.is_empty()
        );
    }

    /// A malformed `foreign` declaration in the project's source is a
    /// project-state refusal.
    ///
    /// It never routes as argument misuse, so no help page prints under it.
    #[test]
    #[allow(clippy::expect_used)] // test fixture: a failed write IS the failure
    fn a_malformed_foreign_declaration_is_a_project_refusal() {
        let dir = ipe_test_temp::temp_root().join(format!(
            "ipe-foreign-project-refused-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        std::fs::write(
            dir.join("Main.ipe"),
            "module Main exposing (..)\n\nforeign Foo =\n    { crate = \"x\"\n    , kind = Phantom\n    }\n",
        )
        .expect("write source");
        let got = scan_foreign_defines(&dir);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            matches!(got, Err(CliError::ProjectRefused(_))),
            "a malformed `foreign` is project state, never argument misuse: {got:?}"
        );
        let Err(CliError::ProjectRefused(msg)) = got else {
            return;
        };
        assert!(msg.contains("Main.ipe"), "names the source file: {msg}");
        assert!(msg.contains("kind"), "names the refused field: {msg}");
    }

    /// A source file that is a symlink is refused, never followed: a link
    /// could point the read outside the tree being judged.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // test fixture: a failed write or symlink IS the failure
    fn a_symlinked_source_file_is_refused() {
        let root =
            ipe_test_temp::temp_root().join(format!("ipe-held-source-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let wrapper = root.join("wrapper");
        std::fs::create_dir_all(&wrapper).expect("wrapper dir");
        let outside = root.join("outside.rs");
        std::fs::write(&outside, "pub fn elsewhere() {}\n").expect("write link target");
        std::fs::write(wrapper.join("real.rs"), "pub fn f() {}\n").expect("write source");
        let held = || {
            open_project_dir(crate::PathRole::Cache, &root, &["wrapper"])
                .expect("open wrapper")
                .expect("wrapper present")
        };
        let read = read_source_tree(
            crate::PathRole::Cache,
            held(),
            &wrapper,
            WRAPPER_SOURCES,
            FFI_CACHE_CAP,
            Unreadable::Refuse,
        )
        .expect("a tree of regular sources reads");
        assert_eq!(read.len(), 1, "the one regular source is read: {read:?}");

        std::os::unix::fs::symlink(&outside, wrapper.join("linked.rs")).expect("plant symlink");
        let refused = read_source_tree(
            crate::PathRole::Cache,
            held(),
            &wrapper,
            WRAPPER_SOURCES,
            FFI_CACHE_CAP,
            Unreadable::Refuse,
        );
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(
                refused,
                Err(CliError::SourceRefused {
                    ref path,
                    reason: crate::io_bounded::SourceRefusal::Symlink,
                    ..
                }) if path.ends_with("linked.rs")
            ),
            "a symlinked source is refused as a symlink, got: {refused:?}"
        );
    }

    /// The wrapper capability scan refuses a linked source directory instead
    /// of passing over it: a `.rs` reached only through a link is still code
    /// the wrapper's build compiles, so leaving it out would let it reach a
    /// capability the declaration never names.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // test fixture: a failed write or symlink IS the failure
    fn the_wrapper_scan_refuses_a_linked_source_directory() {
        let root = ipe_test_temp::temp_root()
            .join(format!("ipe-wrapper-linked-src-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let wrapper = root.join("wrapper");
        std::fs::create_dir_all(wrapper.join("src")).expect("wrapper src");
        std::fs::write(
            wrapper.join("Cargo.toml"),
            "[package]\nname = \"w\"\nversion = \"0.1.0\"\n",
        )
        .expect("write manifest");
        std::fs::write(wrapper.join("src").join("lib.rs"), "pub fn f() {}\n").expect("write lib");
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).expect("outside dir");
        std::fs::write(
            outside.join("hidden.rs"),
            "pub fn h() { let _ = std::net::TcpStream::connect(\"a:1\"); }\n",
        )
        .expect("write hidden source");
        std::os::unix::fs::symlink(&outside, wrapper.join("src").join("linked"))
            .expect("plant dir link");
        let refused = enforce_wrapper_capabilities(&wrapper, &BTreeSet::new());
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(
                refused,
                Err(CliError::SourceRefused {
                    ref path,
                    reason: crate::io_bounded::SourceRefusal::Symlink,
                    ..
                }) if path.ends_with("linked")
            ),
            "a linked wrapper source directory is refused as a symlink, got: {refused:?}"
        );
    }

    /// Run the wrapper capability check over a wrapper holding `files`.
    #[allow(clippy::expect_used)] // test fixture: a failed write IS the failure
    fn check_wrapper(tag: &str, files: &[(&str, &str)]) -> Result<(), CliError> {
        let root =
            ipe_test_temp::temp_root().join(format!("ipe-wrapper-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let wrapper = root.join("wrapper");
        std::fs::create_dir_all(&wrapper).expect("wrapper dir");
        for (name, text) in files {
            let path = wrapper.join(name);
            std::fs::create_dir_all(path.parent().expect("a file has a parent"))
                .expect("wrapper subdir");
            std::fs::write(path, text).expect("write wrapper file");
        }
        let checked = enforce_wrapper_capabilities(&wrapper, &BTreeSet::new());
        let _ = std::fs::remove_dir_all(&root);
        checked
    }

    const WRAPPER_PACKAGE: &str = "[package]\nname = \"w\"\nversion = \"0.1.0\"\n";

    fn refused_saying(checked: &Result<(), CliError>, needle: &str) -> bool {
        matches!(checked, Err(CliError::ProjectRefused(m)) if m.contains(needle))
    }

    #[test]
    fn a_wrapper_without_cargo_toml_is_refused() {
        let checked = check_wrapper("no-manifest", &[("src/lib.rs", "pub fn f() {}\n")]);
        assert!(refused_saying(&checked, "no `Cargo.toml`"), "{checked:?}");
    }

    #[test]
    fn a_wrapper_lib_path_leaving_the_wrapper_is_refused() {
        let manifest = format!("{WRAPPER_PACKAGE}[lib]\npath = \"../outside.rs\"\n");
        let checked = check_wrapper("lib-parent", &[("Cargo.toml", &manifest)]);
        assert!(refused_saying(&checked, "lib.path"), "{checked:?}");
    }

    #[test]
    fn a_wrapper_lib_path_to_a_file_the_scan_did_not_read_is_refused() {
        let manifest = format!("{WRAPPER_PACKAGE}[lib]\npath = \"src/gone.rs\"\n");
        let checked = check_wrapper("lib-unread", &[("Cargo.toml", &manifest)]);
        assert!(refused_saying(&checked, "not a source file"), "{checked:?}");
    }

    #[test]
    fn a_wrapper_lib_path_inside_src_is_admitted() {
        let manifest = format!("{WRAPPER_PACKAGE}[lib]\npath = \"./src/core.rs\"\n");
        let checked = check_wrapper(
            "lib-inside",
            &[
                ("Cargo.toml", &manifest),
                ("src/core.rs", "pub fn f() {}\n"),
            ],
        );
        assert!(checked.is_ok(), "{checked:?}");
    }

    /// A `target/` below the top is an ordinary module directory, so it is scanned.
    #[test]
    fn a_wrapper_module_named_target_is_scanned() {
        let checked = check_wrapper(
            "nested-target",
            &[
                ("Cargo.toml", WRAPPER_PACKAGE),
                ("src/lib.rs", "mod target;\n"),
                ("src/target/mod.rs", "include!(\"../../../x.rs\");\n"),
            ],
        );
        assert!(
            matches!(&checked, Err(CliError::Usage(m)) if m.contains("include!")),
            "{checked:?}"
        );
    }

    /// A crate root in the wrapper directory reaches `target/`, so it is scanned.
    #[test]
    fn a_wrapper_root_beside_target_has_target_scanned() {
        let checked = check_wrapper(
            "top-target",
            &[
                ("Cargo.toml", WRAPPER_PACKAGE),
                ("src/lib.rs", "pub fn f() {}\n"),
                ("build.rs", "mod target;\nfn main() {}\n"),
                ("target/mod.rs", "include!(\"../../x.rs\");\n"),
            ],
        );
        assert!(
            matches!(&checked, Err(CliError::Usage(m)) if m.contains("include!")),
            "{checked:?}"
        );
    }

    /// The top-level build output of a wrapper with no root beside it is not scanned.
    #[test]
    fn a_wrapper_build_output_is_not_scanned() {
        let checked = check_wrapper(
            "build-output",
            &[
                ("Cargo.toml", WRAPPER_PACKAGE),
                ("src/lib.rs", "pub fn f() {}\n"),
                ("target/debug/gen.rs", "include!(\"x.rs\");\n"),
            ],
        );
        assert!(checked.is_ok(), "{checked:?}");
    }

    /// Parse `src` and lift its first `foreign` declaration through the record
    /// reader, returning either the lifted `ForeignDefine` or the refusal
    /// message. The read is purely syntactic — no author code runs.
    fn lift_first_foreign(src: &str) -> Result<ForeignDefine, String> {
        let mut interner = ipe_intern::Interner::new();
        let module = ipe_parse::parse_module(src, &mut interner).expect("parse");
        let foreign = module.foreigns.first().expect("one foreign decl");
        let reader = ForeignReader {
            interner: &interner,
            src,
            file: std::path::Path::new("Ffi.ipe"),
        };
        reader.lift_foreign(foreign).map_err(|e| e.to_string())
    }

    #[test]
    fn record_struct_lifts_to_the_same_define_as_the_toml_path() {
        let src = "module Ffi exposing (Counter)\n\
                   foreign Counter =\n\
                   \x20   { crate = \"iced\"\n\
                   \x20   , kind = Struct { value = Int }\n\
                   \x20   , derives = [ Default, Clone ]\n\
                   \x20   }\n";
        let got = lift_first_foreign(src).expect("valid struct record");
        assert_eq!(
            got,
            ForeignDefine::Struct(ManifestDefineStruct {
                krate: "iced".to_owned(),
                ctor: "counter_new".to_owned(),
                struct_name: "Counter".to_owned(),
                fields: vec![("value".to_owned(), "Int".to_owned())],
                derives: vec!["Default".to_owned(), "Clone".to_owned()],
            })
        );
    }

    #[test]
    fn record_enum_lifts_variants_and_payloads() {
        let src = "module Ffi exposing (Message)\n\
                   foreign Message =\n\
                   \x20   { crate = \"iced\"\n\
                   \x20   , kind = Enum [ Variant \"Increment\" [], Variant \"Set\" [ Int ] ]\n\
                   \x20   , derives = [ Clone, Debug ]\n\
                   \x20   }\n";
        let got = lift_first_foreign(src).expect("valid enum record");
        assert_eq!(
            got,
            ForeignDefine::Enum(ManifestDefineEnum {
                krate: "iced".to_owned(),
                ctor: "message_new".to_owned(),
                enum_name: "Message".to_owned(),
                variants: vec![
                    ("Increment".to_owned(), vec![]),
                    ("Set".to_owned(), vec!["Int".to_owned()]),
                ],
                derives: vec!["Clone".to_owned(), "Debug".to_owned()],
            })
        );
    }

    #[test]
    fn record_closure_builds_the_canonical_signature() {
        let src = "module Ffi exposing (update)\n\
                   foreign update =\n\
                   \x20   { crate = \"iced\"\n\
                   \x20   , kind = Closure { args = [ Int, String ], returns = Int }\n\
                   \x20   }\n";
        let got = lift_first_foreign(src).expect("valid closure record");
        assert_eq!(
            got,
            ForeignDefine::Closure(ManifestDefineClosure {
                krate: "iced".to_owned(),
                name: "update".to_owned(),
                signature: "Fn(Int, String) -> Int + Send + Sync + 'static".to_owned(),
            })
        );
    }

    #[test]
    fn a_misspelt_derive_is_a_refusal() {
        let src = "module Ffi exposing (Counter)\n\
                   foreign Counter =\n\
                   \x20   { crate = \"iced\"\n\
                   \x20   , kind = Struct { value = Int }\n\
                   \x20   , derives = [ Cloen ]\n\
                   \x20   }\n";
        let err = lift_first_foreign(src).expect_err("misspelt derive must refuse");
        assert!(err.contains("Cloen"), "{err}");
        assert!(err.contains("not a recognised derive"), "{err}");
    }

    #[test]
    fn a_misspelt_kind_is_a_refusal() {
        let src = "module Ffi exposing (Counter)\n\
                   foreign Counter =\n\
                   \x20   { crate = \"iced\"\n\
                   \x20   , kind = Strcut { value = Int }\n\
                   \x20   }\n";
        let err = lift_first_foreign(src).expect_err("misspelt kind must refuse");
        assert!(err.contains("Strcut"), "{err}");
        assert!(err.contains("not a `kind`"), "{err}");
    }

    #[test]
    fn a_non_record_body_is_a_refusal() {
        let src = "module Ffi exposing (Counter)\n\
                   foreign Counter = \"iced\"\n";
        let err = lift_first_foreign(src).expect_err("a string body must refuse");
        assert!(err.contains("record literal"), "{err}");
    }

    #[test]
    fn a_missing_crate_field_is_a_refusal() {
        let src = "module Ffi exposing (Counter)\n\
                   foreign Counter =\n\
                   \x20   { kind = Struct { value = Int } }\n";
        let err = lift_first_foreign(src).expect_err("a missing crate must refuse");
        assert!(err.contains("crate"), "{err}");
    }

    #[test]
    fn an_unknown_field_is_a_refusal() {
        let src = "module Ffi exposing (Counter)\n\
                   foreign Counter =\n\
                   \x20   { crate = \"iced\"\n\
                   \x20   , kind = Struct { value = Int }\n\
                   \x20   , flavour = \"spicy\"\n\
                   \x20   }\n";
        let err = lift_first_foreign(src).expect_err("an unknown field must refuse");
        assert!(err.contains("flavour"), "{err}");
    }

    fn bwrap() -> ipe_sandbox::Mechanism {
        ipe_sandbox::Mechanism::Bwrap(
            ipe_sandbox::ToolPath::assumed(Path::new("/usr/bin"), ipe_sandbox::HostTool::Bwrap)
                .expect("an absolute test directory"),
        )
    }

    #[test]
    fn bwrap_with_all_caps_runs_jailed() {
        assert!(matches!(
            choose_sandbox_route(&bwrap(), vec![], InspectorPosture::JailOnly),
            SandboxRoute::Jailed
        ));
        // The override is irrelevant when the jail is fully viable.
        assert!(matches!(
            choose_sandbox_route(
                &bwrap(),
                vec![],
                InspectorPosture::OperatorAllowsUnsandboxed
            ),
            SandboxRoute::Jailed
        ));
    }

    #[test]
    fn bwrap_missing_caps_without_override_refuses() {
        assert!(matches!(
            choose_sandbox_route(&bwrap(), vec!["timeout", "prlimit"], InspectorPosture::JailOnly),
            SandboxRoute::RefuseMissingCaps { missing } if missing == vec!["timeout", "prlimit"]
        ));
    }

    /// The route follows the posture handed in: on one host the two postures
    /// differ, and a jail-only caller never runs unsandboxed.
    #[test]
    fn the_inspector_route_is_the_callers_posture() {
        type Host = (fn() -> ipe_sandbox::Mechanism, Vec<&'static str>);
        let hosts: [Host; 3] = [
            (bwrap, vec!["prlimit"]),
            (|| ipe_sandbox::Mechanism::Refused, vec![]),
            (|| ipe_sandbox::Mechanism::Refused, vec!["prlimit"]),
        ];
        for (mechanism, missing) in hosts {
            let jail_only =
                choose_sandbox_route(&mechanism(), missing.clone(), InspectorPosture::JailOnly);
            assert!(
                matches!(
                    jail_only,
                    SandboxRoute::RefuseMissingCaps { .. } | SandboxRoute::RefuseNoBwrap
                ),
                "a jail-only caller refuses a host that cannot jail"
            );
            assert!(matches!(
                choose_sandbox_route(
                    &mechanism(),
                    missing,
                    InspectorPosture::OperatorAllowsUnsandboxed
                ),
                SandboxRoute::Unsandboxed
            ));
        }
    }

    #[test]
    fn bwrap_missing_caps_with_override_runs_unsandboxed() {
        // The escape hatch the missing-caps message advertises must be live on
        // exactly this configuration: bwrap present, cap helpers absent.
        assert!(matches!(
            choose_sandbox_route(
                &bwrap(),
                vec!["prlimit"],
                InspectorPosture::OperatorAllowsUnsandboxed
            ),
            SandboxRoute::Unsandboxed
        ));
    }

    #[test]
    fn no_bwrap_without_override_refuses() {
        assert!(matches!(
            choose_sandbox_route(
                &ipe_sandbox::Mechanism::Refused,
                vec![],
                InspectorPosture::JailOnly
            ),
            SandboxRoute::RefuseNoBwrap
        ));
    }

    #[test]
    fn no_bwrap_with_override_runs_unsandboxed() {
        assert!(matches!(
            choose_sandbox_route(
                &ipe_sandbox::Mechanism::Refused,
                vec![],
                InspectorPosture::OperatorAllowsUnsandboxed
            ),
            SandboxRoute::Unsandboxed
        ));
    }

    /// An escape sequence in a dependency name cannot swallow the reasons after
    /// it nor the closing no-sandbox warning: the name is terminal-safe from the
    /// moment the refusal is built, and the relay's own pass stops any
    /// sequence at the line break.
    #[test]
    fn an_escape_in_a_dependency_name_keeps_the_refusal_tail() {
        use ipe_ffi::capability_scan::{Capability, RefuseReason};
        let refusal = WrapperRefusal {
            reasons: vec![
                RefuseReason::NonStdDependency {
                    name: crate::style::TerminalSafe::sanitize("dep\u{1b}]8;;https://evil"),
                },
                RefuseReason::DeclaredUnenforceable {
                    cap: Capability::Network,
                },
            ],
            proposed: BTreeSet::new(),
        };
        let relayed = crate::text::Message::relay(&refusal).to_string();
        assert!(
            relayed.contains("depends on `dep` — a dependency"),
            "{relayed:?}"
        );
        assert!(relayed.contains("  - declares `"), "{relayed:?}");
        assert!(
            relayed.contains("inferred from its source: (none"),
            "{relayed:?}"
        );
        assert!(
            relayed.contains("Ipê has no runtime sandbox around the emitted app yet"),
            "{relayed:?}"
        );
        assert!(!relayed.contains("evil"), "{relayed:?}");
    }

    /// Run a `sh -c` stub inspector through the unsandboxed path under `ceiling`.
    #[cfg(unix)]
    fn stub_inspector(script: &str, ceiling: LocalCeiling) -> Result<String, InspectorFailure> {
        inspect_unsandboxed(
            std::ffi::OsStr::new("sh"),
            &[OsString::from("-c"), OsString::from(script)],
            ceiling,
        )
    }

    /// An unsandboxed inspector still running at its wall is killed and refused on time.
    #[cfg(unix)]
    #[test]
    fn an_unsandboxed_inspector_past_its_wall_is_refused() {
        let started = std::time::Instant::now();
        let run = stub_inspector(
            "exec sleep 30",
            FFI_INSPECT_LIMITS.with_wall(crate::remote_ingest::LocalWall::of_secs::<1>()),
        );
        assert!(
            matches!(
                run,
                Err(InspectorFailure::Run(RunError::Exceeded(LocalRefusal {
                    source: LocalSource::FfiInspect,
                    limit: crate::remote_ingest::IngestLimit::Time(_),
                    ..
                })))
            ),
            "{run:?}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    /// An unsandboxed inspector writing past its stdout ceiling is killed before its wall.
    #[cfg(unix)]
    #[test]
    #[allow(clippy::expect_used)] // 16 is inside the byte budget's range; a refusal is a red test
    fn an_unsandboxed_inspector_flooding_stdout_is_refused() {
        let cap = crate::remote_ingest::ByteBudget::for_test(16).expect("in-range byte budget");
        let started = std::time::Instant::now();
        let run = stub_inspector(
            "head -c 4096 /dev/zero; exec sleep 30",
            FFI_INSPECT_LIMITS.with_stdout(cap),
        );
        assert!(
            matches!(
                run,
                Err(InspectorFailure::Run(RunError::Exceeded(LocalRefusal {
                    source: LocalSource::FfiInspect,
                    limit: crate::remote_ingest::IngestLimit::Bytes(16),
                    ..
                })))
            ),
            "{run:?}"
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(10));
    }

    /// An inspection report that is not UTF-8 is a typed failure, never lossily decoded.
    #[cfg(unix)]
    #[test]
    fn a_non_utf8_inspector_output_is_a_typed_failure() {
        let run = stub_inspector("printf '\\377'", FFI_INSPECT_LIMITS);
        assert!(matches!(run, Err(InspectorFailure::NotUtf8)), "{run:?}");
    }

    /// An inspector exiting unsuccessfully keeps its code and its stderr as kept.
    #[cfg(unix)]
    #[test]
    fn a_failed_unsandboxed_inspector_keeps_its_code_and_stderr() {
        let run = stub_inspector("echo boom >&2; exit 3", FFI_INSPECT_LIMITS);
        assert!(
            matches!(run, Err(InspectorFailure::Exit { code: Some(3), .. })),
            "{run:?}"
        );
        let Err(InspectorFailure::Exit { stderr, .. }) = run else {
            return;
        };
        assert_eq!(stderr.to_terminal().as_str(), "boom");
    }

    /// A signal ending the inspector is a typed failure without a code, stderr kept.
    #[cfg(unix)]
    #[test]
    fn a_signalled_unsandboxed_inspector_keeps_its_stderr() {
        let run = stub_inspector("echo dying >&2; kill -KILL $$", FFI_INSPECT_LIMITS);
        assert!(
            matches!(run, Err(InspectorFailure::Exit { code: None, .. })),
            "{run:?}"
        );
        let Err(InspectorFailure::Exit { stderr, .. }) = run else {
            return;
        };
        assert_eq!(stderr.to_terminal().as_str(), "dying");
    }

    /// The build-scripts banner still leads when the refusal arrives through the catalog phrase.
    #[test]
    #[allow(clippy::panic)]
    fn the_build_scripts_banner_survives_the_inspector_phrase() {
        let failure = InspectorFailure::Exit {
            code: Some(1),
            stderr: ChildStderr::Whole(
                b"refusing to inspect:\n  - x (build script)\nPass --allow-build-scripts to proceed anyway"
                    .to_vec(),
            ),
        };
        let CliError::Usage(message) = failure.into_cli_error(Path::new("ipe-ffi-inspector"))
        else {
            panic!("an inspector exit is a usage refusal");
        };
        match map_inspector_error(message) {
            CliError::Resolve(text) => assert!(
                text.starts_with(
                    "warning: some crates in the dependency graph have build scripts."
                ),
                "{text:?}"
            ),
            other => panic!("expected Resolve, got {other:?}"),
        }
    }

    /// An escape sequence in the inspector's stderr never reaches the refusal text.
    #[test]
    #[allow(clippy::panic)]
    fn an_escape_in_inspector_stderr_is_stripped_from_the_refusal() {
        let failure = InspectorFailure::Exit {
            code: Some(2),
            stderr: ChildStderr::Whole(b"\x1b[31mred\x1b[0m".to_vec()),
        };
        let CliError::Usage(message) = failure.into_cli_error(Path::new("ipe-ffi-inspector"))
        else {
            panic!("an inspector exit is a usage refusal");
        };
        assert!(!message.as_str().contains('\u{1b}'), "{message:?}");
        assert!(message.as_str().contains("red"), "{message:?}");
    }

    /// A jailed inspector's stderr is held to the child-stderr ceiling and marked when cut.
    #[test]
    fn a_jailed_inspector_failure_keeps_a_bounded_stderr() {
        let flood = ipe_sandbox::JailedOutput {
            status: Some(2),
            stdout: Vec::new(),
            stderr: vec![b'e'; 70 * 1024],
        };
        let Err(InspectorFailure::Exit { code, stderr }) = InspectorFailure::from_jailed(flood)
        else {
            return;
        };
        assert_eq!(code, Some(2));
        assert!(matches!(stderr, ChildStderr::Truncated(_)));
        assert_eq!(
            u64::try_from(stderr.bytes().len()).ok(),
            Some(CHILD_STDERR_MAX_BYTES.get())
        );
    }

    /// A jailed run killed by the wall has no status and is a failure without a code.
    #[test]
    fn a_jailed_inspector_killed_by_the_wall_has_no_code() {
        let killed = ipe_sandbox::JailedOutput {
            status: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
        };
        assert!(matches!(
            InspectorFailure::from_jailed(killed),
            Err(InspectorFailure::Exit { code: None, .. })
        ));
    }

    /// A jailed inspection report that is not UTF-8 is a typed failure.
    #[test]
    fn a_non_utf8_jailed_inspector_report_is_a_typed_failure() {
        let bad = ipe_sandbox::JailedOutput {
            status: Some(0),
            stdout: vec![0xff],
            stderr: Vec::new(),
        };
        assert!(matches!(
            InspectorFailure::from_jailed(bad),
            Err(InspectorFailure::NotUtf8)
        ));
    }
}
