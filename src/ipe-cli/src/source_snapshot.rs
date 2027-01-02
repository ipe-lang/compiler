//! One held read of a project's source tree: the only reader of program text.
//!
//! [`SourceSnapshot::read`] walks the held `src/` (and `tests/`) of a
//! [`ProjectRoot`] through directory handles, never through a path: names are
//! listed through the held handle, each subdirectory is opened without
//! following a link beneath its parent, and each module file is opened
//! without following a link and read under a byte cap. A link anywhere in the
//! tree (on Windows, any reparse point) refuses the whole read, so no link has
//! a representation in the snapshot. A module path is the exact listed
//! spelling of its file, so a name that differs from an import only in case
//! never satisfies it. The FFI catalog is read once, its artifacts through
//! the cache directory the root holds open, never by a path; every consumer
//! then sees these bytes and that catalog and no others. A wrapper crate's
//! directory is the exception: it is jailed and bound by path, as `cargo`
//! later builds it.
//!
//! The build sees `src/` and what it injects, never `tests/`: the stdlib
//! closure and the FFI preparation run over `src/` alone, so no byte under
//! `tests/` can add, mask or refuse a module of the build. Every `tests/`
//! module is read, bounded and link-checked with the rest, and held apart.
//! A test program compiles in its own universe ([`SourceSnapshot::test_view`]):
//! a separate value built from the same text and the same catalog, never
//! merged into the build's modules.
//!
//! A declared `depPath` library is resolved through held handles
//! ([`dep_library::resolve`]) and its `src/` walked the same way, under the
//! same ceilings as the project's own tree, each directory and module file
//! owner-checked on the very handle read. Its modules join the build and
//! every test universe as dependency modules, each carrying its package and
//! whether that package exposes it, so the compiler judges every import
//! across a package boundary. A dependency module whose module path another
//! file of the build or of `tests/` already is refuses the read: no module
//! of one package masks another's.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::OsStr;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use ipe_diagnostics::{MODULE_EXT, ModuleFile};
use ipe_fs_open::{ByteCap, EntryCap, EntryName, FileKind};

use crate::CliError;
use crate::api_surface::ModulePath;
use crate::dep_library::{self, DepLibrary, DepRefusalKind, ModuleClaim};
use crate::ffi::{Catalog, FfiPrep, load_catalog, prepare};
use crate::io_bounded::{self, SourceRefusal};
use crate::output_dir::OutputRefusal;
use crate::output_dir::held::HeldDir;
use crate::package_name::PackageName;
use crate::project::{
    CompiledDeps, DiscoveredModule, MAX_DISCOVERED_MODULES, MAX_DISCOVERY_DEPTH,
    MAX_DISCOVERY_ENTRIES, ModulePathShape, ModuleSources, PackageSnapshot,
    extract_imports_from_source, inject_compiled_std_closure, module_path_shape,
};
use crate::project_root::{EntrySet, ProjectRoot, SourceDir};

/// The module every project's test program is entered at: `tests/Main.ipe`.
const TEST_ENTRY_MODULE: &str = "Main";

/// Where a snapshot module's text came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceOrigin {
    /// A file of the project, under this directory.
    Own(SourceDir),
    /// Compiled-source stdlib text injected for an import.
    Stdlib,
    /// An installed crate's FFI interface module.
    FfiInterface,
    /// A module of a declared `depPath` library, read under its `src/`.
    Dependency,
}

/// The part a snapshot module plays in the project build.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildRole {
    /// A `src/` module: an inference entry of the build.
    Entry,
    /// Injected stdlib text the build compiles alongside the entries.
    Stdlib,
    /// Read for the snapshot but never compiled by the build.
    Unbuilt,
    /// A dependency module the build compiles alongside the entries, never an entry.
    Dependency,
}

impl SourceOrigin {
    /// The part a module from this origin plays in the project build.
    #[must_use]
    pub const fn build_role(self) -> BuildRole {
        match self {
            Self::Own(SourceDir::Src) => BuildRole::Entry,
            Self::Stdlib => BuildRole::Stdlib,
            Self::Dependency => BuildRole::Dependency,
            Self::Own(SourceDir::Tests) | Self::FfiInterface => BuildRole::Unbuilt,
        }
    }
}

/// Where a snapshot module's text came from, with the package a dependency module belongs to.
///
/// A dependency module always carries its package and exposure: there is no
/// dependency origin without a scope.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Placed {
    /// A file of the project, under this directory.
    Own(SourceDir),
    /// Compiled-source stdlib text injected for an import.
    Stdlib,
    /// An installed crate's FFI interface module.
    FfiInterface,
    /// A module of the library `package`.
    Dependency {
        /// The name of the library.
        package: PackageName,
        /// Whether the library lists the module in its `exposedModules`.
        exposure: ipe_db::Exposure,
        /// Whether the project itself declares the library.
        reach: ipe_db::Reach,
        /// The dependencies the library's own manifest declares.
        imports: ipe_db::DepImports,
    },
}

/// One module's text and where it came from.
#[derive(Debug, Clone)]
pub struct SnapshotModule {
    placed: Placed,
    path: PathBuf,
    text: Arc<str>,
}

impl SnapshotModule {
    fn new(placed: Placed, path: PathBuf, text: String) -> Self {
        Self {
            placed,
            path,
            text: Arc::from(text),
        }
    }

    /// Where the text came from.
    #[must_use]
    pub const fn origin(&self) -> SourceOrigin {
        match &self.placed {
            Placed::Own(dir) => SourceOrigin::Own(*dir),
            Placed::Stdlib => SourceOrigin::Stdlib,
            Placed::FfiInterface => SourceOrigin::FfiInterface,
            Placed::Dependency { .. } => SourceOrigin::Dependency,
        }
    }

    /// The package, exposure, reach and declared edges of a dependency module;
    /// `None` for every other module.
    #[must_use]
    pub fn dep_scope(&self) -> Option<ipe_db::DepScope> {
        match &self.placed {
            Placed::Dependency {
                package,
                exposure,
                reach,
                imports,
            } => Some(ipe_db::DepScope {
                package: ipe_db::DepPackage::new(package.as_str()),
                exposure: *exposure,
                reach: *reach,
                imports: imports.clone(),
            }),
            Placed::Own(_) | Placed::Stdlib | Placed::FfiInterface => None,
        }
    }

    /// The declared library a dependency module belongs to; `None` for every other module.
    const fn dep_package(&self) -> Option<&PackageName> {
        match &self.placed {
            Placed::Dependency { package, .. } => Some(package),
            Placed::Own(_) | Placed::Stdlib | Placed::FfiInterface => None,
        }
    }

    /// The path the text is reported under; it is never read again.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The module's text, as read.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }
}

/// The scope of every dependency module of `modules`: the one derivation a database's package scopes come from.
#[must_use]
pub fn package_scopes(modules: &BTreeMap<ModulePath, SnapshotModule>) -> ipe_db::PackageScopes {
    ipe_db::PackageScopes::new(
        modules
            .iter()
            .filter_map(|(module, held)| held.dep_scope().map(|scope| (module.clone(), scope)))
            .collect(),
    )
}

/// Ceiling on the bytes summed over every module file one snapshot reads.
///
/// 256 MiB is far above any real project while refusing a tree of many
/// cap-sized files that would otherwise be held in memory at once.
pub const SOURCE_TREE_READ_CAP: u64 = 256 * 1024 * 1024;

/// The ceilings one snapshot read is held to.
///
/// A directory is at depth 0 when it is `src/`, `tests/` or a library's
/// `src/`; a directory past `depth`, a module past `modules`, a listed entry
/// past `entries`, a file past `file_cap` bytes or module text past
/// `total_bytes` refuses the read. The counts and the bytes are summed over
/// every tree one snapshot walks, the libraries' included.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    depth: usize,
    modules: usize,
    entries: usize,
    file_cap: ByteCap,
    total_bytes: u64,
}

impl Limits {
    /// The discovery ceilings and the source read cap every build is held to.
    pub const DEFAULT: Self = Self {
        depth: MAX_DISCOVERY_DEPTH,
        modules: MAX_DISCOVERED_MODULES,
        entries: MAX_DISCOVERY_ENTRIES,
        file_cap: io_bounded::SOURCE_CAP,
        total_bytes: SOURCE_TREE_READ_CAP,
    };

    /// These limits with the directory depth ceiling `depth`.
    #[cfg(test)]
    #[must_use]
    pub const fn depth(self, depth: usize) -> Self {
        Self { depth, ..self }
    }

    /// These limits with the module count ceiling `modules`.
    #[cfg(test)]
    #[must_use]
    pub const fn modules(self, modules: usize) -> Self {
        Self { modules, ..self }
    }

    /// These limits with the listed-entry ceiling `entries`.
    #[cfg(test)]
    #[must_use]
    pub const fn entries(self, entries: usize) -> Self {
        Self { entries, ..self }
    }

    /// These limits with the per-file byte cap `file_cap`.
    #[cfg(test)]
    #[must_use]
    pub const fn file_cap(self, file_cap: ByteCap) -> Self {
        Self { file_cap, ..self }
    }

    /// These limits with the summed module byte ceiling `total_bytes`.
    #[cfg(test)]
    #[must_use]
    pub const fn total_bytes(self, total_bytes: u64) -> Self {
        Self {
            total_bytes,
            ..self
        }
    }
}

/// Every module text of one build, read once from held handles.
///
/// Fields are private: [`SourceSnapshot::read`] is the only mint.
pub struct SourceSnapshot {
    modules: BTreeMap<ModulePath, SnapshotModule>,
    tests: BTreeMap<ModulePath, SnapshotModule>,
    ffi: FfiPrep,
    catalog: Catalog,
    deps: CompiledDeps,
    library_dirs: Vec<PathBuf>,
}

impl SourceSnapshot {
    /// Read every module of `root` under `limits`, inject the stdlib closure and prepare FFI once.
    ///
    /// `src/` is walked first, then `tests/` when present, then the `src/`
    /// of each declared `depPath` library. The build's modules are those of
    /// `src/` and of the libraries with the stdlib closure and the FFI
    /// interfaces they reach; `tests/` modules are held apart
    /// ([`SourceSnapshot::tests`]), so a `tests/` module never masks, adds
    /// or refuses one of the build. The FFI catalog is read once through
    /// the root's held cache directory ([`ProjectRoot::cache_dir`]) and
    /// kept, so a test view prepares over the same catalog.
    ///
    /// # Errors
    /// [`CliError::SymlinkInSource`] for a link (on Windows, any reparse
    /// point) anywhere in the tree, including one swapped in between the
    /// listing and the read; [`CliError::DiscoveryLimitReached`] past the
    /// depth, module, entry or summed byte ceiling; [`CliError::FileTooLarge`]
    /// past the file cap; [`CliError::DeviceNamedModule`] for a module path
    /// naming a Windows device; [`CliError::SourceRefused`] for a module file
    /// that is not a regular file or may not be read; [`CliError::Io`] for
    /// text that is not UTF-8 or another failure; every refusal of
    /// [`ProjectRoot::cache_dir`], [`load_catalog`] and [`prepare`]; every
    /// refusal of [`dep_library::resolve`], before any walk, among them
    /// [`CliError::DependencyNotCompiled`] for a git dependency; every refusal
    /// of [`dep_library::index_closure`] for an index dependency and every
    /// index dependency it reaches through `ipe.lock`, each tree read from the
    /// package cache once and never fetched here;
    /// [`CliError::DependencyRefused`] for a library directory or module file
    /// another user can write, and for every module
    /// [`dep_library::judge_claims`] refuses.
    pub fn read(root: &ProjectRoot, limits: Limits) -> Result<Self, CliError> {
        let libraries = dep_library::resolve(root)?;
        let index = dep_library::index_closure(root)?;
        let mut walk = Walk::new(limits);
        walk.tree(root.src(), Tree::Own(SourceDir::Src))?;
        if let Some(tests) = root.tests() {
            walk.tree(tests, Tree::Own(SourceDir::Tests))?;
        }
        for library in &libraries {
            walk.tree(library.src(), Tree::Dep(library))?;
        }
        for library in index {
            walk.index(library)?;
        }
        let Walk {
            src: sources,
            tests,
            deps: read_deps,
            scopes,
            ..
        } = walk;
        dep_library::judge_claims(
            &held_paths(&sources, &tests),
            read_deps.iter().map(|(module, read)| ModuleClaim {
                package: &read.package,
                module,
                path: &read.path,
            }),
        )?;
        let dep_modules = place_dependencies(read_deps, &scopes);
        let own = sources
            .keys()
            .map(|module| (module.clone(), SourceDir::Src))
            .collect();
        let catalog = load_catalog(
            root.cache_dir()?.as_ref(),
            &root.manifest().rust_ffi,
            root.path(),
        )?;
        let (modules, ffi) = universe(sources, &own, &dep_modules, &catalog)?;
        let tests = tests
            .into_iter()
            .map(|(module, (path, text))| {
                let held = SnapshotModule::new(Placed::Own(SourceDir::Tests), path, text);
                (module, held)
            })
            .collect();
        let deps = CompiledDeps::of(package_scopes(&modules));
        let library_dirs = libraries
            .iter()
            .filter_map(|library| library.src().path().parent().map(Path::to_path_buf))
            .collect();
        Ok(Self {
            modules,
            tests,
            ffi,
            catalog,
            deps,
            library_dirs,
        })
    }

    /// The directory of each `depPath` library the snapshot read, in manifest order.
    #[must_use]
    pub fn library_dirs(&self) -> &[PathBuf] {
        &self.library_dirs
    }

    /// The `tests/` module `module` as the entry of a test program, when the snapshot holds it.
    #[must_use]
    pub fn test_entry(&self, module: &[String]) -> Option<TestEntry<'_>> {
        self.tests
            .get_key_value(module)
            .map(|(module, held)| TestEntry {
                snapshot: self,
                module,
                held,
            })
    }

    /// The project's test program entry, `tests/Main.ipe`, when the snapshot holds it.
    ///
    /// The one place the test entry is named: `ipe test` builds this entry and
    /// a whole-project analysis checks it.
    #[must_use]
    pub fn project_test_entry(&self) -> Option<TestEntry<'_>> {
        self.test_entry(&[TEST_ENTRY_MODULE.to_owned()])
    }

    /// The universe the test program `entry` compiles in, separate from the build's modules.
    ///
    /// Its project modules are the entry, every `src/` module, and every
    /// other `tests/` module; every dependency module of the snapshot joins
    /// them with the scope it was read with. A `tests/` module whose module path a `src/`
    /// module holds is refused before any is admitted, so no file of one
    /// directory is silently masked by the other. The one pair kept is the
    /// project's test entry `tests/Main.ipe` beside `src/Main.ipe`: the
    /// universe whose entry it is holds `tests/Main.ipe`, every other
    /// universe `src/Main.ipe`. The stdlib closure and the FFI preparation
    /// run again over that universe, with the catalog this snapshot read:
    /// nothing is read from disk.
    ///
    /// # Errors
    /// [`CliError::TestsModuleShadowed`] for the first `tests/` module, in
    /// module-path order, whose path a `src/` module holds; every refusal of
    /// [`prepare`] over the test universe, such as an asserted call into a
    /// crate the catalog does not install.
    pub fn test_view(entry: TestEntry<'_>) -> Result<TestView, CliError> {
        let TestEntry {
            snapshot,
            module: entry,
            held: entry_held,
        } = entry;
        snapshot.refuse_shadowed_tests()?;
        let mut own = BTreeMap::new();
        let mut sources = ModuleSources::new();
        let mut dep_modules = BTreeMap::new();
        admit(&mut own, &mut sources, entry, entry_held, SourceDir::Tests);
        for (module, held) in &snapshot.modules {
            match held.origin() {
                SourceOrigin::Own(SourceDir::Src) => {
                    admit(&mut own, &mut sources, module, held, SourceDir::Src);
                }
                SourceOrigin::Dependency => {
                    dep_modules.insert(module.clone(), held.clone());
                }
                SourceOrigin::Own(SourceDir::Tests)
                | SourceOrigin::Stdlib
                | SourceOrigin::FfiInterface => {}
            }
        }
        for (module, held) in &snapshot.tests {
            admit(&mut own, &mut sources, module, held, SourceDir::Tests);
        }
        let (modules, ffi) = universe(sources, &own, &dep_modules, &snapshot.catalog)?;
        let deps = CompiledDeps::of(package_scopes(&modules));
        Ok(TestView {
            entry: entry.clone(),
            modules,
            ffi,
            deps,
        })
    }

    /// Refuse the first `tests/` module, in module-path order, whose module path a `src/` module holds.
    ///
    /// The project's test entry `tests/Main.ipe` beside `src/Main.ipe` is not
    /// refused: the test entry is the test program, never a helper module.
    fn refuse_shadowed_tests(&self) -> Result<(), CliError> {
        self.tests
            .iter()
            .filter(|(module, _)| !is_test_entry_module(module))
            .find_map(|(module, test_file)| {
                self.modules
                    .get(module)
                    .filter(|src| src.origin() == SourceOrigin::Own(SourceDir::Src))
                    .map(|src| CliError::TestsModuleShadowed {
                        test_file: test_file.path().to_path_buf(),
                        src_file: src.path().to_path_buf(),
                    })
            })
            .map_or(Ok(()), Err)
    }

    /// The modules the `dir` module `module` is analysed over, when the snapshot holds a `tests/` one.
    ///
    /// A `src/` module is analysed over the build's modules
    /// ([`SourceSnapshot::modules`]); a `tests/` module over its own
    /// [`SourceSnapshot::test_view`], never merged into the build's. `None`
    /// when `dir` is `tests/` and the snapshot holds no `tests/` module
    /// `module`; whether a `src/` module is held is the caller's to check
    /// against each module's [`SourceOrigin`].
    ///
    /// # Errors
    /// Every refusal of [`SourceSnapshot::test_view`].
    pub fn view<'s>(
        &'s self,
        dir: SourceDir,
        module: &'s [String],
    ) -> Result<Option<ModuleView<'s>>, CliError> {
        match dir {
            SourceDir::Src => Ok(Some(ModuleView::Build {
                modules: &self.modules,
                entry: module,
            })),
            SourceDir::Tests => self
                .test_entry(module)
                .map(Self::test_view)
                .transpose()
                .map(|view| view.map(|view| ModuleView::Test(Box::new(view)))),
        }
    }

    /// Every module the build sees, keyed by module path.
    #[must_use]
    pub const fn modules(&self) -> &BTreeMap<ModulePath, SnapshotModule> {
        &self.modules
    }

    /// Every `tests/` module, keyed by module path, including one whose path a `src/` module has.
    #[must_use]
    pub const fn tests(&self) -> &BTreeMap<ModulePath, SnapshotModule> {
        &self.tests
    }

    /// The module `module`, when the snapshot holds it.
    #[must_use]
    pub fn module(&self, module: &[String]) -> Option<&SnapshotModule> {
        self.modules.get(module)
    }

    /// The FFI preparation made over this snapshot's text.
    #[must_use]
    pub const fn ffi(&self) -> &FfiPrep {
        &self.ffi
    }

    /// The FFI catalog read once through the root's held cache directory.
    #[must_use]
    pub const fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    /// The proof the snapshot's manifest dependencies were honored or refused.
    pub const fn compiled_deps(&self) -> &CompiledDeps {
        &self.deps
    }
}

/// A `tests/` module of one snapshot, named as a test program's entry.
///
/// Fields are private: [`SourceSnapshot::test_entry`] is the only mint, so
/// an entry is always a `tests/` module of the snapshot it is viewed in.
#[derive(Debug, Clone, Copy)]
pub struct TestEntry<'s> {
    snapshot: &'s SourceSnapshot,
    module: &'s ModulePath,
    held: &'s SnapshotModule,
}

impl TestEntry<'_> {
    /// The entry's module path.
    #[must_use]
    pub const fn module(&self) -> &ModulePath {
        self.module
    }
}

/// Every module one test program sees: its own universe, never the build's.
///
/// Fields are private: [`SourceSnapshot::test_view`] is the only mint.
pub struct TestView {
    entry: ModulePath,
    modules: BTreeMap<ModulePath, SnapshotModule>,
    ffi: FfiPrep,
    deps: CompiledDeps,
}

impl TestView {
    /// The source directory every test program's entry lives in.
    pub const DIR: SourceDir = SourceDir::Tests;

    /// The test program's entry module.
    #[must_use]
    pub const fn entry(&self) -> &ModulePath {
        &self.entry
    }

    /// Every module the test program sees, keyed by module path.
    #[must_use]
    pub const fn modules(&self) -> &BTreeMap<ModulePath, SnapshotModule> {
        &self.modules
    }

    /// The module `module`, when the test universe holds it.
    #[must_use]
    pub fn module(&self, module: &[String]) -> Option<&SnapshotModule> {
        self.modules.get(module)
    }

    /// The FFI preparation made over the test universe.
    #[must_use]
    pub const fn ffi(&self) -> &FfiPrep {
        &self.ffi
    }

    /// The proof the snapshot this view was minted from carries.
    pub const fn compiled_deps(&self) -> &CompiledDeps {
        &self.deps
    }
}

/// The modules one project module is analysed over, and the entry it names in them.
///
/// Minted by [`SourceSnapshot::view`].
pub enum ModuleView<'s> {
    /// A `src/` module over the build's modules.
    Build {
        /// Every module the build sees.
        modules: &'s BTreeMap<ModulePath, SnapshotModule>,
        /// The module analysed.
        entry: &'s [String],
    },
    /// A `tests/` module over its own test universe.
    Test(Box<TestView>),
}

impl ModuleView<'_> {
    /// Every module the analysed module sees, keyed by module path.
    #[must_use]
    pub fn modules(&self) -> &BTreeMap<ModulePath, SnapshotModule> {
        match self {
            Self::Build { modules, .. } => modules,
            Self::Test(view) => view.modules(),
        }
    }

    /// The analysed module.
    #[must_use]
    pub fn entry(&self) -> &[String] {
        match self {
            Self::Build { entry, .. } => entry,
            Self::Test(view) => view.entry(),
        }
    }
}

impl std::fmt::Debug for TestView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestView")
            .field("entry", &self.entry)
            .field("modules", &self.modules)
            .field("ffi_injected", &self.ffi.injected)
            .finish_non_exhaustive()
    }
}

/// Whether `module` is the path of the project's test entry, `tests/Main.ipe`.
pub fn is_test_entry_module(module: &[String]) -> bool {
    matches!(module, [only] if only == TEST_ENTRY_MODULE)
}

/// Add `held` to a universe's project modules under `dir`, unless a module of its path is already in.
fn admit(
    own: &mut BTreeMap<ModulePath, SourceDir>,
    sources: &mut ModuleSources,
    module: &ModulePath,
    held: &SnapshotModule,
    dir: SourceDir,
) {
    if let std::collections::btree_map::Entry::Vacant(slot) = own.entry(module.clone()) {
        slot.insert(dir);
        sources.insert(
            module.clone(),
            (held.path().to_path_buf(), held.text().to_owned()),
        );
    }
}

/// The held `src/` and `tests/` of a project; `None` for an absent or non-directory one.
pub struct SourceDirs {
    pub(crate) src: Option<HeldDir>,
    pub(crate) tests: Option<HeldDir>,
}

impl SourceDirs {
    /// Open the source directories of the project held at `project`.
    ///
    /// # Errors
    /// [`CliError::SymlinkInSource`] for a link at either; [`CliError::Io`] on
    /// another failure.
    pub(crate) fn open(project: &HeldDir) -> Result<Self, CliError> {
        let open = |dir: SourceDir| {
            let name = OsStr::new(dir.name());
            match project.child(name) {
                Ok(top) => Ok(top),
                Err(CliError::OutputRefused(OutputRefusal::NotADirectory(_))) => Ok(None),
                Err(error) => Err(link_refusal(error, &project.path().join(name))),
            }
        };
        Ok(Self {
            src: open(SourceDir::Src)?,
            tests: open(SourceDir::Tests)?,
        })
    }
}

/// The modules a build reads from disk beside its index dependencies.
pub struct DiskModules {
    /// The file of each module of `src/` and `tests/`.
    pub(crate) own: BTreeMap<ModulePath, PathBuf>,
    /// The package, module and file of each `depPath` library module, in walk order.
    pub(crate) libraries: Vec<(PackageName, ModulePath, PathBuf)>,
}

/// Every module of `dirs` and of the `src/` of each of `libraries`, with its file.
///
/// The walk a build reads them with, under the same ceilings, link refusals
/// and library owner checks.
///
/// # Errors
/// [`CliError::SymlinkInSource`] for a link; every other refusal of the walk.
pub fn disk_modules(dirs: &SourceDirs, libraries: &[DepLibrary]) -> Result<DiskModules, CliError> {
    let mut walk = Walk::new(Limits::DEFAULT);
    if let Some(src) = &dirs.src {
        walk.tree(src, Tree::Own(SourceDir::Src))?;
    }
    if let Some(tests) = &dirs.tests {
        walk.tree(tests, Tree::Own(SourceDir::Tests))?;
    }
    for library in libraries {
        walk.tree(library.src(), Tree::Dep(library))?;
    }
    Ok(DiskModules {
        own: held_paths(&walk.src, &walk.tests),
        libraries: walk
            .deps
            .into_iter()
            .map(|(module, read)| (read.package, module, read.path))
            .collect(),
    })
}

/// The file of each module of `sources` and `tests`; `sources` wins a shared path.
fn held_paths(sources: &ModuleSources, tests: &ModuleSources) -> BTreeMap<ModulePath, PathBuf> {
    tests
        .iter()
        .chain(sources)
        .map(|(module, (path, _))| (module.clone(), path.clone()))
        .collect()
}

/// Give each read dependency module its scope. A module of a package absent
/// from `scopes` is a `depPath` library's: declared by the project, declaring nothing.
fn place_dependencies(
    read_deps: Vec<(ModulePath, DepRead)>,
    scopes: &BTreeMap<PackageName, (ipe_db::Reach, ipe_db::DepImports)>,
) -> BTreeMap<ModulePath, SnapshotModule> {
    let mut dep_modules = BTreeMap::new();
    for (module, read) in read_deps {
        let (reach, imports) = scopes
            .get(&read.package)
            .cloned()
            .unwrap_or_else(|| (ipe_db::Reach::Direct, ipe_db::DepImports::none()));
        let placed = Placed::Dependency {
            package: read.package,
            exposure: read.exposure,
            reach,
            imports,
        };
        dep_modules.insert(module, SnapshotModule::new(placed, read.path, read.text));
    }
    dep_modules
}

/// The admitted index closure a captured package is compiled against.
///
/// [`ClosureModules::read`] is the only mint, so a captured package is never
/// compiled as if a dependency it declares were absent.
#[derive(Debug)]
pub struct ClosureModules(BTreeMap<ModulePath, SnapshotModule>);

impl ClosureModules {
    /// The closure of a package declaring no dependency.
    #[cfg(test)]
    pub(crate) const fn empty() -> Self {
        Self(BTreeMap::new())
    }

    /// The index closure of `package`, pinned by its captured `ipe.lock`, each
    /// tree read once from `.ipe/packages` under `holder`. Nothing is fetched.
    ///
    /// # Errors
    /// [`CliError::DependencyNotCompiled`] naming the first `depPath` or
    /// `depGit` dependency; every refusal of
    /// [`dep_library::captured_closure`], an absent cached tree among them;
    /// every module [`dep_library::judge_claims`] refuses;
    /// [`CliError::DiscoveryLimitReached`] past the module or byte ceiling.
    pub fn read(package: &PackageSnapshot, holder: &Path) -> Result<Self, CliError> {
        let manifest = package.manifest();
        manifest.refuse_unpublishable_dependencies()?;
        let declared = manifest.declared();
        if dep_library::index_edges(declared).is_empty() {
            return Ok(Self(BTreeMap::new()));
        }
        let index = dep_library::captured_closure(holder, declared, package.lock())?;
        let mut walk = Walk::new(Limits::DEFAULT);
        for library in index {
            walk.index(library)?;
        }
        let (_, tests) = package.test_modules()?;
        let Walk {
            deps: read_deps,
            scopes,
            ..
        } = walk;
        dep_library::judge_claims(
            &held_paths(package.sources(), &tests),
            read_deps.iter().map(|(module, read)| ModuleClaim {
                package: &read.package,
                module,
                path: &read.path,
            }),
        )?;
        Ok(Self(place_dependencies(read_deps, &scopes)))
    }

    /// Add every dependency module to `sources` and to the inference `entries`,
    /// returning the proof that carries their scopes.
    pub(crate) fn join(
        &self,
        sources: &mut ModuleSources,
        entries: &mut Vec<DiscoveredModule>,
    ) -> CompiledDeps {
        for (module, held) in &self.0 {
            entries.push(DiscoveredModule::dependency(
                held.path().to_path_buf(),
                module.clone(),
            ));
            sources.insert(
                module.clone(),
                (held.path().to_path_buf(), held.text().to_owned()),
            );
        }
        CompiledDeps::of(package_scopes(&self.0))
    }
}

/// Add the dependency modules `deps` to `sources`, inject the stdlib closure and prepare FFI over `catalog`, giving each module its origin.
///
/// `own` names the directory of every project module of `sources`. Each
/// dependency module is added before injection, so the stdlib closure and
/// the FFI preparation see its imports and never insert text at its path.
/// Injection and preparation each insert only keys absent from `sources`
/// and record what they inserted; a module's origin is the record that
/// holds it, the project's first, then the libraries'.
///
/// # Errors
/// [`DepRefusalKind::Collision`] when a dependency module's path is
/// already a module of `sources`; every refusal of [`prepare`].
fn universe(
    mut sources: ModuleSources,
    own: &BTreeMap<ModulePath, SourceDir>,
    deps: &BTreeMap<ModulePath, SnapshotModule>,
    catalog: &Catalog,
) -> Result<(BTreeMap<ModulePath, SnapshotModule>, FfiPrep), CliError> {
    for (module, held) in deps {
        let Some(package) = held.dep_package() else {
            continue;
        };
        match sources.entry(module.clone()) {
            Entry::Vacant(slot) => {
                slot.insert((held.path().to_path_buf(), held.text().to_owned()));
            }
            Entry::Occupied(slot) => {
                return Err(dep_library::refused(
                    package,
                    DepRefusalKind::Collision {
                        module: module.clone(),
                        first: slot.get().0.clone(),
                        second: held.path().to_path_buf(),
                    },
                ));
            }
        }
    }
    let stdlib = inject_compiled_std_closure(&mut sources, &mut Vec::new());
    let ffi = prepare(&mut sources, catalog)?;
    let modules = sources
        .into_iter()
        .filter_map(|(module, (path, text))| {
            let origin = if let Some(dir) = own.get(&module) {
                Placed::Own(*dir)
            } else if let Some(held) = deps.get(&module) {
                held.placed.clone()
            } else if stdlib.contains(&module) {
                Placed::Stdlib
            } else if ffi.injected.contains(&module) {
                Placed::FfiInterface
            } else {
                // Text no step recorded inserting earns no origin and is
                // never compiled: an import of it resolves to nothing.
                return None;
            };
            Some((module, SnapshotModule::new(origin, path, text)))
        })
        .collect();
    Ok((modules, ffi))
}

/// A hook run between listing a module file and reading it, so a test can swap the entry.
#[cfg(test)]
type BeforeRead = Box<dyn FnMut(&Path)>;

#[cfg(test)]
thread_local! {
    static BEFORE_READ: std::cell::RefCell<Option<BeforeRead>> = std::cell::RefCell::new(None);
}

/// Run the test hook, if one is set, on `path` before it is read.
#[cfg(test)]
fn before_read(path: &Path) {
    BEFORE_READ.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook(path);
        }
    });
}

/// The tree one walk step is under: a directory of the project, or a library's `src/`.
#[derive(Clone, Copy)]
enum Tree<'l> {
    /// A directory of the project.
    Own(SourceDir),
    /// The `src/` of a declared `depPath` library, every handle judged by it.
    Dep(&'l DepLibrary),
}

/// One module file read under a library's `src/`.
struct DepRead {
    /// The declared name of the library.
    package: PackageName,
    /// Whether the library lists the module in its `exposedModules`.
    exposure: ipe_db::Exposure,
    path: PathBuf,
    text: String,
}

/// The state of one held walk.
struct Walk {
    limits: Limits,
    examined: usize,
    read: usize,
    bytes: u64,
    src: ModuleSources,
    tests: ModuleSources,
    /// Every dependency module read, in walk order, judged once by
    /// [`dep_library::judge_claims`] after the walk.
    deps: Vec<(ModulePath, DepRead)>,
    /// The reach and declared edges of each index library admitted.
    scopes: BTreeMap<PackageName, (ipe_db::Reach, ipe_db::DepImports)>,
}

impl Walk {
    const fn new(limits: Limits) -> Self {
        Self {
            limits,
            examined: 0,
            read: 0,
            bytes: 0,
            src: ModuleSources::new(),
            tests: ModuleSources::new(),
            deps: Vec::new(),
            scopes: BTreeMap::new(),
        }
    }

    /// Walk the held tree `top`, reading each module file under it.
    ///
    /// A library's `src/` is judged before it is listed.
    fn tree(&mut self, top: &HeldDir, tree: Tree<'_>) -> Result<(), CliError> {
        if let Tree::Dep(library) = tree {
            library.judge_dir(top)?;
        }
        self.directory(top, 0, Some(&[]), tree)
    }

    /// List `held`, walk each subdirectory and read each module file.
    ///
    /// Depth first, so the handles held open at once are one per level, at
    /// most the depth ceiling plus one; the recursion is bounded by the same
    /// ceiling. `segments` name `held` as a module path prefix, `None` when
    /// some name on the way is not UTF-8: nothing below it is a module.
    fn directory(
        &mut self,
        held: &HeldDir,
        depth: usize,
        segments: Option<&[String]>,
        tree: Tree<'_>,
    ) -> Result<(), CliError> {
        if depth > self.limits.depth {
            return Err(CliError::DiscoveryLimitReached {
                detail: format!(
                    "directory tree exceeded the {}-level depth ceiling at `{}`",
                    self.limits.depth,
                    held.path().display()
                ),
            });
        }
        let names = held.list_names(self.listing_cap())?;
        self.examined = self.examined.saturating_add(names.len());
        if self.examined > self.limits.entries {
            return Err(CliError::DiscoveryLimitReached {
                detail: format!(
                    "source tree holds more than {} entries at `{}`",
                    self.limits.entries,
                    held.path().display()
                ),
            });
        }
        for (name, kind) in names {
            let path = held.path().join(name.as_os_str());
            match kind {
                FileKind::Symlink => return Err(CliError::SymlinkInSource { path }),
                FileKind::Dir => {
                    let child = held
                        .child(name.as_os_str())
                        .map_err(|error| link_refusal(error, &path))?;
                    if let Some(child) = child {
                        if let Tree::Dep(library) = tree {
                            library.judge_dir(&child)?;
                        }
                        let below = segments.and_then(|segments| {
                            name.as_os_str().to_str().map(|segment| {
                                let mut below = segments.to_vec();
                                below.push(segment.to_owned());
                                below
                            })
                        });
                        self.directory(&child, depth.saturating_add(1), below.as_deref(), tree)?;
                    }
                }
                FileKind::Regular
                | FileKind::Fifo
                | FileKind::Socket
                | FileKind::Device
                | FileKind::Other => {
                    let Some(module) = module_of(segments, &name, &path)? else {
                        continue;
                    };
                    if kind != FileKind::Regular {
                        return Err(io_bounded::source_refused(
                            crate::PathRole::Module,
                            &path,
                            SourceRefusal::NotRegularFile,
                        ));
                    }
                    self.module(held, &name, path, module, tree)?;
                }
            }
        }
        Ok(())
    }

    /// The cap one listing is held to: the entries the walk may still examine.
    ///
    /// Never zero, so an empty directory lists at an exhausted budget; a
    /// listing past what remains is refused after it returns.
    fn listing_cap(&self) -> EntryCap {
        let remaining = self.limits.entries.saturating_sub(self.examined);
        let remaining = NonZeroU32::new(u32::try_from(remaining).unwrap_or(u32::MAX));
        EntryCap::from_nonzero(remaining.unwrap_or(NonZeroU32::MIN))
    }

    /// Read the module file `name` of `held` as `module`.
    ///
    /// A library's module file is judged on the handle it is read through.
    fn module(
        &mut self,
        held: &HeldDir,
        name: &EntryName,
        path: PathBuf,
        module: ModulePath,
        tree: Tree<'_>,
    ) -> Result<(), CliError> {
        if self.read >= self.limits.modules {
            return Err(CliError::DiscoveryLimitReached {
                detail: format!(
                    "source tree holds more than {} modules at `{}`",
                    self.limits.modules,
                    held.path().display()
                ),
            });
        }
        #[cfg(test)]
        before_read(&path);
        // A read never buffers past what the summed ceiling leaves; a file
        // the remainder cannot hold is the summed refusal, not the file cap's.
        let remaining = self.limits.total_bytes.saturating_sub(self.bytes);
        let left = ByteCap::from_nonzero(NonZeroU64::new(remaining).unwrap_or(NonZeroU64::MIN));
        let cap = self.limits.file_cap.min(left);
        let read = match tree {
            Tree::Own(_) => held.read_file_capped(name, cap),
            Tree::Dep(library) => {
                held.read_file_capped_judged(name, cap, |meta, at| library.judge_file(meta, at))
            }
        };
        let text = read.map_err(|error| match error {
            CliError::FileTooLarge { .. } if cap < self.limits.file_cap => {
                self.total_refusal(&path)
            }
            other => link_refusal(other, &path),
        })?;
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(text.len()).unwrap_or(u64::MAX));
        if self.bytes > self.limits.total_bytes {
            return Err(self.total_refusal(&path));
        }
        self.read = self.read.saturating_add(1);
        match tree {
            Tree::Own(SourceDir::Src) => {
                self.src.insert(module, (path, text));
            }
            Tree::Own(SourceDir::Tests) => {
                self.tests.insert(module, (path, text));
            }
            Tree::Dep(library) => {
                let exposure = library.exposure(&module);
                self.dependency(library.name(), exposure, module, path, text);
            }
        }
        Ok(())
    }

    /// Admit the module text an index dependency's cached tree was captured with.
    ///
    /// Charged against the same module and byte ceilings as a walked module,
    /// and recorded through [`Walk::dependency`], so an index module and a
    /// `depPath` module are judged, scoped and counted alike.
    ///
    /// # Errors
    /// [`CliError::DiscoveryLimitReached`] past the module or summed byte
    /// ceiling.
    fn index(&mut self, library: dep_library::IndexLibrary) -> Result<(), CliError> {
        let imports = ipe_db::DepImports::new(
            library
                .declared()
                .iter()
                .map(|name| ipe_db::DepPackage::new(name.as_str()))
                .collect(),
        );
        let reach = library.reach();
        let (package, modules) = library.into_modules();
        self.scopes.insert(package.clone(), (reach, imports));
        for (module, exposure, path, text) in modules {
            if self.read >= self.limits.modules {
                return Err(CliError::DiscoveryLimitReached {
                    detail: format!(
                        "source tree holds more than {} modules at `{}`",
                        self.limits.modules,
                        path.display()
                    ),
                });
            }
            self.bytes = self
                .bytes
                .saturating_add(u64::try_from(text.len()).unwrap_or(u64::MAX));
            if self.bytes > self.limits.total_bytes {
                return Err(self.total_refusal(&path));
            }
            self.read = self.read.saturating_add(1);
            self.dependency(&package, exposure, module, path, text);
        }
        Ok(())
    }

    /// Record one dependency module.
    fn dependency(
        &mut self,
        package: &PackageName,
        exposure: ipe_db::Exposure,
        module: ModulePath,
        path: PathBuf,
        text: String,
    ) {
        self.deps.push((
            module,
            DepRead {
                package: package.clone(),
                exposure,
                path,
                text,
            },
        ));
    }

    /// The refusal of a read that would sum module text past the byte ceiling.
    fn total_refusal(&self, path: &Path) -> CliError {
        CliError::DiscoveryLimitReached {
            detail: format!(
                "source tree holds more than {} bytes of module text at `{}`",
                self.limits.total_bytes,
                path.display()
            ),
        }
    }
}

/// The module path of the file `name` in a directory named by `segments`.
///
/// `Ok(None)` when it is no module: not exactly `.ipe`-suffixed, not UTF-8,
/// or not a module path ([`module_path_shape`]).
///
/// # Errors
/// [`CliError::DeviceNamedModule`] when a segment is a Windows device name.
fn module_of(
    segments: Option<&[String]>,
    name: &EntryName,
    path: &Path,
) -> Result<Option<ModulePath>, CliError> {
    let Some(stem) = name
        .as_os_str()
        .to_str()
        .and_then(|name| name.strip_suffix(MODULE_EXT))
    else {
        return Ok(None);
    };
    let Some(segments) = segments else {
        return Ok(None);
    };
    let mut module = segments.to_vec();
    module.push(stem.to_owned());
    let device = match module_path_shape(&module) {
        ModulePathShape::NotModule => return Ok(None),
        ModulePathShape::DeviceNamed(segment) => Some(segment.to_owned()),
        ModulePathShape::Module => None,
    };
    device.map_or(Ok(Some(module)), |segment| {
        Err(CliError::DeviceNamedModule {
            path: path.to_path_buf(),
            segment,
        })
    })
}

/// `error` with every link refusal on `path` reported as [`CliError::SymlinkInSource`].
fn link_refusal(error: CliError, path: &Path) -> CliError {
    match error {
        CliError::OutputRefused(OutputRefusal::Symlink(_))
        | CliError::SourceRefused {
            reason: SourceRefusal::Symlink,
            ..
        } => CliError::SymlinkInSource {
            path: path.to_path_buf(),
        },
        other => other,
    }
}

impl std::fmt::Debug for SourceSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SourceSnapshot")
            .field("modules", &self.modules)
            .field("ffi_injected", &self.ffi.injected)
            .finish_non_exhaustive()
    }
}

/// The modules one build compiles: a closed set over a snapshot.
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the build reads its module set through this snapshot once it is wired in"
    )
)]
#[derive(Debug, Clone)]
pub struct ModuleSet<'s> {
    snapshot: &'s SourceSnapshot,
    members: BTreeSet<&'s ModulePath>,
}

#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the build reads its module set through this snapshot once it is wired in"
    )
)]
impl<'s> ModuleSet<'s> {
    /// The modules `entries` builds from `snapshot`, closed under import.
    ///
    /// Programs build every module under `src/`; a library builds the reach
    /// of its exposed modules. A `tests/` module is never a member: the
    /// snapshot holds `tests/` apart from the build's modules.
    ///
    /// # Errors
    /// [`CliError::EntryMissing`] or [`CliError::ExposedModuleMissing`] when an
    /// entry is not a `src/` module of the snapshot.
    pub fn of(entries: &EntrySet, snapshot: &'s SourceSnapshot) -> Result<Self, CliError> {
        let is_src = |module: &[String]| {
            snapshot
                .module(module)
                .is_some_and(|m| m.origin() == SourceOrigin::Own(SourceDir::Src))
        };
        let roots: Vec<&'s ModulePath> = match entries {
            EntrySet::Programs(programs) => {
                if let Some(missing) = programs.iter().find(|entry| !is_src(entry.module())) {
                    return Err(CliError::EntryMissing {
                        entry: ModuleFile::of(missing.module()).as_str().to_owned(),
                    });
                }
                snapshot
                    .modules
                    .iter()
                    .filter(|(_, m)| m.origin() == SourceOrigin::Own(SourceDir::Src))
                    .map(|(module, _)| module)
                    .collect()
            }
            EntrySet::Library(exposed) => {
                let mut roots = Vec::new();
                for module in exposed.iter() {
                    let Some((key, _)) = snapshot
                        .modules
                        .get_key_value(module)
                        .filter(|_| is_src(module))
                    else {
                        return Err(CliError::ExposedModuleMissing {
                            module: module.join("."),
                        });
                    };
                    roots.push(key);
                }
                roots
            }
        };
        let mut set = Self {
            snapshot,
            members: BTreeSet::new(),
        };
        set.close(roots);
        Ok(set)
    }

    /// Add `roots` and every snapshot module they import, transitively.
    fn close(&mut self, roots: Vec<&'s ModulePath>) {
        let mut queue: VecDeque<&'s ModulePath> = roots.into();
        while let Some(module) = queue.pop_front() {
            if !self.members.insert(module) {
                continue;
            }
            let Some(entry) = self.snapshot.modules.get(module) else {
                continue;
            };
            for import in extract_imports_from_source(entry.text()) {
                if let Some((key, _)) = self.snapshot.modules.get_key_value(&import)
                    && !self.members.contains(key)
                {
                    queue.push_back(key);
                }
            }
        }
    }

    /// Whether `module` is a member.
    #[must_use]
    pub fn contains(&self, module: &[String]) -> bool {
        self.members.contains(&module.to_vec())
    }

    /// Every member and its snapshot module, in module-path order.
    pub fn members(&self) -> impl Iterator<Item = (&'s ModulePath, &'s SnapshotModule)> + '_ {
        self.members
            .iter()
            .filter_map(|module| self.snapshot.modules.get_key_value(*module))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::project_root::{ScratchRoot, SourceTree};

    const MAIN: &str = "module Main exposing (main)\n\nmain =\n    1\n";

    const PALETTE_MAIN: &str =
        "module Main exposing (main)\n\nimport Ipe.Palette\n\nmain =\n    1\n";

    fn module_source(name: &str, imports: &[&str]) -> String {
        let imports: String = imports
            .iter()
            .map(|import| ["import ", import, "\n"].concat())
            .collect();
        format!("module {name} exposing (x)\n\n{imports}\nx =\n    1\n")
    }

    fn path(module: &str) -> ModulePath {
        module.split('.').map(str::to_owned).collect()
    }

    fn resolve(tree: &SourceTree) -> ScratchRoot {
        tree.resolve().expect("resolve the tree")
    }

    fn read(scratch: &ScratchRoot, limits: Limits) -> Result<SourceSnapshot, CliError> {
        SourceSnapshot::read(scratch.root(), limits)
    }

    fn src(scratch: &ScratchRoot) -> PathBuf {
        scratch.root().path().join("src")
    }

    fn is_symlink_refusal(result: &Result<SourceSnapshot, CliError>) -> bool {
        matches!(result, Err(CliError::SymlinkInSource { .. }))
    }

    fn is_limit_refusal(result: &Result<SourceSnapshot, CliError>) -> bool {
        matches!(result, Err(CliError::DiscoveryLimitReached { .. }))
    }

    /// A module `name` whose one definition is an asserted call into the crate `tm`.
    fn asserted_module(name: &str) -> String {
        format!(
            "module {name} exposing (shifted)\nimport Rust.Ffi\n\n\
             shifted : Int -> Result Error Int\nshifted =\n    Rust.Ffi.call \"tm::shift\"\n"
        )
    }

    /// The test view of the `tests/` module `entry`.
    fn test_view(snapshot: &SourceSnapshot, entry: &str) -> Result<TestView, CliError> {
        let entry = snapshot.test_entry(&path(entry)).expect("a tests/ module");
        SourceSnapshot::test_view(entry)
    }

    /// The text and origin of `module` in `view`.
    fn seen<'v>(view: &'v TestView, module: &str) -> Option<(&'v str, SourceOrigin)> {
        view.module(&path(module))
            .map(|held| (held.text(), held.origin()))
    }

    /// The `package.ipe` field declaring the crate `tm`, which a cached `tm` must be.
    #[cfg(unix)]
    const TM_DEP: &str = "rustDependencies = [ rustDep \"tm\" \"*\" ]";

    /// Install the crate `slug` in the FFI cache of the project at `project`.
    #[cfg(unix)]
    fn install_crate(project: &Path, slug: &str) {
        let cache = ipe_ffi::driver::FfiCache::at_project_root(project);
        let inspection = format!(
            r#"{{"pkg":"{slug}","name":"{slug}","version":"0.1.0","functions":[{{"name":"shift","params":[{{"name":"n","type":"i64"}}],"results":[{{"name":"","type":"i64"}}],"effect":"pure"}}],"constants":[],"errors":[],"transitiveDeps":[{{"ident":"{slug}","name":"{slug}","version":"0.1.0"}}]}}"#
        );
        let installed = ipe_ffi::driver::install_from_inspection(&cache, &inspection);
        assert!(installed.is_ok(), "install {slug}: {installed:?}");
    }

    /// The slugs of the crates `prep` was prepared over.
    #[cfg(unix)]
    fn slugs(prep: &FfiPrep) -> Vec<&str> {
        prep.catalog.iter().map(|c| c.slug.as_str()).collect()
    }

    /// Every own module is read once, with its exact text and directory.
    #[test]
    fn reads_every_own_module_with_its_origin() {
        let util = module_source("Util", &[]);
        let spec = module_source("UtilSpec", &["Util"]);
        let scratch = resolve(
            &SourceTree::main(MAIN)
                .module("Util", &util)
                .test_module("UtilSpec", &spec),
        );
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let main = snapshot.module(&path("Main")).expect("Main read");
        assert_eq!(main.text(), MAIN);
        assert_eq!(main.origin(), SourceOrigin::Own(SourceDir::Src));
        assert_eq!(main.path(), src(&scratch).join("Main.ipe"));
        let util_module = snapshot.module(&path("Util")).expect("Util read");
        assert_eq!(util_module.text(), util);
        assert!(snapshot.module(&path("UtilSpec")).is_none());
        let spec_module = snapshot
            .tests()
            .get(&path("UtilSpec"))
            .expect("UtilSpec read");
        assert_eq!(spec_module.origin(), SourceOrigin::Own(SourceDir::Tests));
        assert_eq!(spec_module.text(), spec);
        assert!(snapshot.ffi().injected.is_empty());
        assert!(snapshot.ffi().emit.is_none());
        assert!(format!("{snapshot:?}").contains("Main"));
    }

    /// A stdlib import is injected and marked as stdlib, never as the project's.
    #[test]
    fn injected_stdlib_modules_are_marked_stdlib() {
        let scratch = resolve(&SourceTree::main(PALETTE_MAIN));
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let palette = snapshot
            .module(&path("Ipe.Palette"))
            .expect("the imported stdlib module is injected");
        assert_eq!(palette.origin(), SourceOrigin::Stdlib);
        let set = ModuleSet::of(scratch.root().entries(), &snapshot).expect("module set");
        assert!(set.contains(&path("Ipe.Palette")));
    }

    /// A project file on a stdlib module path stays the project's, never stdlib.
    #[test]
    fn project_file_on_a_stdlib_path_stays_own() {
        let squat = module_source("Ipe.Palette", &[]);
        let scratch = resolve(&SourceTree::main(PALETTE_MAIN).module("Ipe.Palette", &squat));
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let palette = snapshot.module(&path("Ipe.Palette")).expect("read");
        assert_eq!(palette.origin(), SourceOrigin::Own(SourceDir::Src));
        assert_eq!(palette.text(), squat);
    }

    /// A symbolic link to a file under `src/` refuses the read; a plain file in its place reads.
    #[cfg(unix)]
    #[test]
    fn symlinked_file_under_src_is_refused() {
        use crate::output_dir::test_links::plant_link;
        let scratch = resolve(&SourceTree::main(MAIN));
        assert!(read(&scratch, Limits::DEFAULT).is_ok());
        let outside = scratch.root().path().join("Outside.ipe");
        std::fs::write(&outside, module_source("Linked", &[])).expect("write target");
        plant_link(&outside, &src(&scratch).join("Linked.ipe"));
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            matches!(&result, Err(CliError::SymlinkInSource { path }) if path.ends_with("Linked.ipe"))
        );
    }

    /// The git dependency no command compiles yet, spelled as a `package.ipe` field.
    const GIT_DEP: &str = "dependencies = [ depGit \"s-lib\" \"https://example.invalid/s-lib\" ]";

    /// A manifest that declares a git dependency refuses the read, naming the dependency and its kind.
    #[test]
    fn a_git_dependency_refuses_the_read() {
        let scratch = resolve(&SourceTree::main(MAIN).field(GIT_DEP));
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            matches!(
                &result,
                Err(CliError::DependencyNotCompiled { name, kind: crate::project::DepKind::Git })
                    if name.as_str() == "s-lib"
            ),
            "{result:?}"
        );
    }

    /// An index dependency `ipe.lock` does not pin, beside a sound `depPath` library, refuses the read by name.
    #[test]
    fn an_unlocked_index_dependency_beside_a_path_library_refuses_the_read() {
        let scratch = resolve(
            &library_tree(
                SourceTree::main(MAIN),
                "s-lib",
                &[("Lib", &module_source("Lib", &[]))],
            )
            .field("dependencies = [ depPath \"s-lib\" \"s-lib\", dep \"t-lib\" \"^1.0\" ]"),
        );
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            matches!(
                &result,
                Err(CliError::DependencyRefused(refusal))
                    if refusal.name().as_str() == "t-lib"
                        && matches!(refusal.kind(), DepRefusalKind::NotLocked)
            ),
            "{result:?}"
        );
    }

    /// The field declaring the index dependency `t-lib ^1.0`.
    const INDEX_DEP: &str = "dependencies = [ dep \"t-lib\" \"^1.0\" ]";

    /// Where the locked tree of `t-lib` 1.0.0 lives beneath the project.
    const CACHE_ENTRY: &str = ".ipe/packages/t-lib-1.0.0";

    /// The `package.ipe` text of the published library `name` at `version`, exposing `Lib`.
    fn index_manifest(name: &str, version: &str) -> String {
        format!(
            "module Package exposing (package)\n\npackage =\n    {{ name = \"{name}\", version = \"{version}\", exposedModules = [ \"Lib\" ] }}\n"
        )
    }

    /// A project importing `Lib` of `t-lib`, whose cached tree holds `manifest` and `Lib`, `Lib.Inner`.
    fn cached_consumer(manifest: &str) -> SourceTree {
        cached_tree(
            SourceTree::main(&module_source("Main", &["Lib"])).field(INDEX_DEP),
            manifest,
        )
    }

    /// `tree` with the cached tree of `t-lib` 1.0.0 holding `manifest` and `Lib`, `Lib.Inner`.
    fn cached_tree(tree: SourceTree, manifest: &str) -> SourceTree {
        tree.file(&format!("{CACHE_ENTRY}/package.ipe"), manifest.as_bytes())
            .file(
                &format!("{CACHE_ENTRY}/src/Lib.ipe"),
                module_source("Lib", &["Lib.Inner"]).as_bytes(),
            )
            .file(
                &format!("{CACHE_ENTRY}/src/Lib/Inner.ipe"),
                module_source("Lib.Inner", &[]).as_bytes(),
            )
    }

    /// Lock `t-lib` 1.0.0 in `scratch` to the hash of its cached tree as it is now.
    fn lock_cached(scratch: &ScratchRoot) {
        write_lock(scratch, &[index_lock_entry(scratch, "t-lib", "1.0.0")]);
    }

    /// The `ipe.lock` entry pinning `name` at `version` from the index to the
    /// hash of its cached tree in `scratch` as it is now.
    fn index_lock_entry(scratch: &ScratchRoot, name: &str, version: &str) -> String {
        let entry = scratch
            .root()
            .path()
            .join(format!(".ipe/packages/{name}-{version}"));
        let captured = crate::project::PackageSnapshot::capture(&entry).expect("capture the cache");
        let sha = crate::index::Sha256Hex::of_digest(captured.tree());
        format!(
            "[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n\
             source = \"https://example.com/{name}.git\"\n\
             rev = \"0123456789abcdef0123456789abcdef01234567\"\nsha256 = \"{}\"\nkind = \"index\"\n",
            sha.as_str()
        )
    }

    /// Write `entries` as the `ipe.lock` of `scratch`.
    fn write_lock(scratch: &ScratchRoot, entries: &[String]) {
        let lock = format!("# ipe.lock\n\n{}", entries.join("\n"));
        std::fs::write(scratch.root().path().join("ipe.lock"), lock).expect("write ipe.lock");
    }

    /// The `package.ipe` text of the published library `name` at `version`,
    /// exposing `exposed` and declaring the dependencies field `dependencies`.
    fn index_manifest_with(name: &str, version: &str, exposed: &str, dependencies: &str) -> String {
        format!(
            "module Package exposing (package)\n\npackage =\n    {{ name = \"{name}\", version = \"{version}\", exposedModules = [ \"{exposed}\" ], {dependencies} }}\n"
        )
    }

    /// `tree` with the cached tree of `v-lib` at `version`, exposing `Vlib`
    /// and declaring `dependencies`.
    fn cached_v_lib(tree: SourceTree, version: &str, dependencies: &str) -> SourceTree {
        let entry = format!(".ipe/packages/v-lib-{version}");
        tree.file(
            &format!("{entry}/package.ipe"),
            index_manifest_with("v-lib", version, "Vlib", dependencies).as_bytes(),
        )
        .file(
            &format!("{entry}/src/Vlib.ipe"),
            module_source("Vlib", &[]).as_bytes(),
        )
    }

    /// The manifest of `t-lib` 1.0.0 declaring the index dependency `v-lib` at `req`.
    fn t_lib_requiring_v_lib(req: &str) -> String {
        index_manifest_with(
            "t-lib",
            "1.0.0",
            "Lib",
            &format!("dependencies = [ dep \"v-lib\" \"{req}\" ]"),
        )
    }

    /// `t-lib` and `v-lib` 1.0.0 locked in `scratch` to their cached trees.
    fn lock_both(scratch: &ScratchRoot) {
        write_lock(
            scratch,
            &[
                index_lock_entry(scratch, "t-lib", "1.0.0"),
                index_lock_entry(scratch, "v-lib", "1.0.0"),
            ],
        );
    }

    /// An index dependency's own index dependency, locked, joins the build as
    /// a transitive package that the declaring package may import.
    #[test]
    fn an_index_dependencys_own_dependency_joins_the_build_transitively() {
        let tree = cached_v_lib(
            cached_consumer(&t_lib_requiring_v_lib("^1.0")),
            "1.0.0",
            "dependencies = []",
        );
        let scratch = resolve(&tree);
        lock_both(&scratch);
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let lib = snapshot
            .module(&path("Lib"))
            .and_then(super::SnapshotModule::dep_scope)
            .expect("Lib is a dependency module");
        assert_eq!(lib.reach, ipe_db::Reach::Direct);
        assert!(lib.imports.contains(&ipe_db::DepPackage::new("v-lib")));
        let vlib = snapshot
            .module(&path("Vlib"))
            .and_then(super::SnapshotModule::dep_scope)
            .expect("Vlib is a dependency module");
        assert_eq!(vlib.package.name(), "v-lib");
        assert_eq!(vlib.reach, ipe_db::Reach::Transitive);
        assert_eq!(vlib.exposure, ipe_db::Exposure::Exposed);
        assert!(!vlib.imports.contains(&ipe_db::DepPackage::new("t-lib")));
    }

    /// An index dependency's own dependency locked at a version its
    /// requirement refuses is refused, naming the declaring package.
    #[test]
    fn an_index_dependencys_own_dependency_locked_stale_is_refused() {
        let tree = cached_v_lib(
            cached_consumer(&t_lib_requiring_v_lib("^2.0")),
            "1.0.0",
            "dependencies = []",
        );
        let scratch = resolve(&tree);
        lock_both(&scratch);
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            is_dep_refusal(&result, |kind| matches!(
                kind,
                DepRefusalKind::Edge {
                    by,
                    via,
                    fault: dep_library::EdgeFault::LockStale { .. },
                } if by.as_str() == "t-lib" && via.as_str() == "t-lib"
            )),
            "{result:?}"
        );
    }

    /// An index dependency's own dependency on a name the project declares
    /// as a path dependency is refused: one name names one package.
    #[cfg(unix)]
    #[test]
    fn an_index_edge_to_a_name_declared_as_a_path_dependency_is_refused() {
        let consumer = SourceTree::main(&module_source("Main", &["Lib"]))
            .field("dependencies = [ depPath \"v-lib\" \"v-lib\", dep \"t-lib\" \"^1.0\" ]");
        // `v-lib` exposes a module it holds and `t-lib` does not, so the edge is
        // the only fault in the build.
        let tree = cached_tree(consumer, &t_lib_requiring_v_lib("^1.0"))
            .file(
                "v-lib/package.ipe",
                library_manifest("v-lib")
                    .replace("\"Lib\"", "\"Vlib\"")
                    .as_bytes(),
            )
            .file("v-lib/src/Vlib.ipe", module_source("Vlib", &[]).as_bytes());
        let scratch = resolve(&tree);
        lock_cached(&scratch);
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            matches!(
                &result,
                Err(CliError::DependencyRefused(refusal))
                    if refusal.name().as_str() == "v-lib"
                        && matches!(
                            refusal.kind(),
                            DepRefusalKind::Edge {
                                fault: dep_library::EdgeFault::LockKindMismatch,
                                ..
                            }
                        )
            ),
            "{result:?}"
        );
    }

    /// A cached index package declaring a path dependency is refused, naming
    /// that dependency and the package declaring it.
    #[test]
    fn a_cached_tree_declaring_a_path_dependency_is_refused() {
        let manifest = index_manifest_with(
            "t-lib",
            "1.0.0",
            "Lib",
            "dependencies = [ depPath \"w-lib\" \"w-lib\" ]",
        );
        let scratch = resolve(&cached_consumer(&manifest));
        lock_cached(&scratch);
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            matches!(
                &result,
                Err(CliError::DependencyRefused(refusal))
                    if refusal.name().as_str() == "w-lib"
                        && matches!(
                            refusal.kind(),
                            DepRefusalKind::TransitiveUnpublishable { by } if by.as_str() == "t-lib"
                        )
            ),
            "{result:?}"
        );
    }

    /// Index packages that depend on each other in a cycle are refused with the cycle.
    #[test]
    fn index_dependencies_in_a_cycle_are_refused() {
        let tree = cached_v_lib(
            cached_consumer(&t_lib_requiring_v_lib("^1.0")),
            "1.0.0",
            "dependencies = [ dep \"t-lib\" \"^1.0\" ]",
        );
        let scratch = resolve(&tree);
        lock_both(&scratch);
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            is_dep_refusal(&result, |kind| matches!(
                kind,
                DepRefusalKind::DependencyCycle { path }
                    if path.iter().map(PackageName::as_str).collect::<Vec<_>>()
                        == ["t-lib", "v-lib", "t-lib"]
            )),
            "{result:?}"
        );
    }

    /// A consumer of the chain `c00 -> c01 -> ...` of `count` index packages,
    /// every tree cached and locked.
    fn resolved_chain(count: usize) -> ScratchRoot {
        let mut tree = SourceTree::main(&module_source("Main", &[]))
            .field("dependencies = [ dep \"c00\" \"^1.0\" ]");
        for index in 0..count {
            let edges = if index + 1 < count {
                format!("dependencies = [ dep \"c{:02}\" \"^1.0\" ]", index + 1)
            } else {
                "dependencies = []".to_owned()
            };
            let name = format!("c{index:02}");
            let module = format!("C{index:02}");
            let entry = format!(".ipe/packages/{name}-1.0.0");
            tree = tree
                .file(
                    &format!("{entry}/package.ipe"),
                    index_manifest_with(&name, "1.0.0", &module, &edges).as_bytes(),
                )
                .file(
                    &format!("{entry}/src/{module}.ipe"),
                    module_source(&module, &[]).as_bytes(),
                );
        }
        let scratch = resolve(&tree);
        let entries: Vec<String> = (0..count)
            .map(|index| index_lock_entry(&scratch, &format!("c{index:02}"), "1.0.0"))
            .collect();
        write_lock(&scratch, &entries);
        scratch
    }

    /// A transitive closure of exactly the dependency ceiling is read; one
    /// package more is refused.
    #[test]
    fn the_closure_ceiling_admits_the_last_legal_count_and_refuses_one_more() {
        let max = dep_library::max_dependencies();
        let snapshot = read(&resolved_chain(max), Limits::DEFAULT);
        assert!(snapshot.is_ok(), "{snapshot:?}");
        let result = read(&resolved_chain(max + 1), Limits::DEFAULT);
        assert!(
            is_dep_refusal(&result, |kind| matches!(
                kind,
                DepRefusalKind::ClosureTooLarge { .. }
            )),
            "{result:?}"
        );
    }

    /// A cached tree that hashes to the lock joins the build as dependency modules with their scope.
    #[test]
    fn a_cached_index_tree_joins_the_build_with_its_scope() {
        let scratch = resolve(&cached_consumer(&index_manifest("t-lib", "1.0.0")));
        lock_cached(&scratch);
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let lib = snapshot.module(&path("Lib")).expect("Lib read");
        assert_eq!(lib.origin(), SourceOrigin::Dependency);
        let scope = lib.dep_scope().expect("a dependency scope");
        assert_eq!(scope.package.name(), "t-lib");
        assert_eq!(scope.exposure, ipe_db::Exposure::Exposed);
        let inner = snapshot.module(&path("Lib.Inner")).expect("Lib.Inner read");
        let inner_scope = inner.dep_scope().expect("a dependency scope");
        assert_eq!(inner_scope.exposure, ipe_db::Exposure::Internal);
    }

    /// A locked tree absent from the cache refuses the read and never fetches it.
    #[test]
    fn an_absent_cached_tree_is_not_fetched() {
        let scratch = resolve(&cached_consumer(&index_manifest("t-lib", "1.0.0")));
        lock_cached(&scratch);
        std::fs::remove_dir_all(scratch.root().path().join(CACHE_ENTRY)).expect("remove");
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            is_dep_refusal(&result, |kind| matches!(
                kind,
                DepRefusalKind::NotFetched { .. }
            )),
            "{result:?}"
        );
        assert!(!scratch.root().path().join(CACHE_ENTRY).exists());
    }

    /// A cached tree edited after it was locked refuses the read, naming its directory.
    #[test]
    fn a_tampered_cached_tree_is_refused() {
        let scratch = resolve(&cached_consumer(&index_manifest("t-lib", "1.0.0")));
        lock_cached(&scratch);
        std::fs::write(
            scratch
                .root()
                .path()
                .join(CACHE_ENTRY)
                .join("src/Lib/Inner.ipe"),
            module_source("Lib.Inner", &["Lib"]),
        )
        .expect("edit the cache");
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            is_dep_refusal(&result, |kind| matches!(
                kind,
                DepRefusalKind::Tampered { dir, .. } if dir.ends_with(CACHE_ENTRY)
            )),
            "{result:?}"
        );
    }

    /// A cached tree whose manifest names another package or version refuses the read, even when locked to its hash.
    #[test]
    fn a_cached_tree_claiming_another_identity_is_refused() {
        for manifest in [
            index_manifest("u-lib", "1.0.0"),
            index_manifest("t-lib", "1.0.1"),
        ] {
            let scratch = resolve(&cached_consumer(&manifest));
            lock_cached(&scratch);
            let result = read(&scratch, Limits::DEFAULT);
            assert!(
                is_dep_refusal(&result, |kind| matches!(
                    kind,
                    DepRefusalKind::IdentityMismatch { .. }
                )),
                "{manifest}: {result:?}"
            );
        }
    }

    /// A cached library declaring an index dependency `ipe.lock` does not pin
    /// refuses the read, naming that dependency and the package declaring it.
    #[test]
    fn a_cached_tree_with_an_unlocked_dependency_is_refused() {
        let scratch = resolve(&cached_consumer(&t_lib_requiring_v_lib("^1.0")));
        lock_cached(&scratch);
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            matches!(
                &result,
                Err(CliError::DependencyRefused(refusal))
                    if refusal.name().as_str() == "v-lib"
                        && matches!(
                            refusal.kind(),
                            DepRefusalKind::Edge {
                                by,
                                fault: dep_library::EdgeFault::NotLocked,
                                ..
                            } if by.as_str() == "t-lib"
                        )
            ),
            "{result:?}"
        );
    }

    /// An index module whose path a `depPath` library module already holds is refused naming both files.
    #[cfg(unix)]
    #[test]
    fn an_index_module_colliding_with_a_path_library_module_is_refused() {
        let consumer = SourceTree::main(&module_source("Main", &["Lib"]))
            .field("dependencies = [ depPath \"s-lib\" \"s-lib\", dep \"t-lib\" \"^1.0\" ]");
        let tree = library_tree(
            cached_tree(consumer, &index_manifest("t-lib", "1.0.0")),
            "s-lib",
            &[("Lib", &module_source("Lib", &[]))],
        );
        let scratch = resolve(&tree);
        lock_cached(&scratch);
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            is_dep_refusal(&result, |kind| matches!(
                kind,
                DepRefusalKind::Collision { first, second, .. }
                    if first.ends_with("s-lib/src/Lib.ipe") && second.ends_with("src/Lib.ipe")
            )),
            "{result:?}"
        );
    }

    /// An index dependency's modules count against the module ceiling the walk charges.
    #[test]
    fn an_index_tree_is_charged_against_the_module_ceiling() {
        let scratch = resolve(&cached_consumer(&index_manifest("t-lib", "1.0.0")));
        lock_cached(&scratch);
        let result = read(&scratch, Limits::DEFAULT.modules(2));
        assert!(
            matches!(&result, Err(CliError::DiscoveryLimitReached { .. })),
            "{result:?}"
        );
    }

    /// The `package.ipe` text of the library `name` exposing `Lib`.
    fn library_manifest(name: &str) -> String {
        format!(
            "module Package exposing (package)\n\npackage =\n    {{ name = \"{name}\", exposedModules = [ \"Lib\" ] }}\n"
        )
    }

    /// `tree` with the library `name` written in its directory `name/`, holding `modules` under `src/`.
    fn library_tree(tree: SourceTree, name: &str, modules: &[(&str, &str)]) -> SourceTree {
        let mut tree = tree.file(
            &format!("{name}/package.ipe"),
            library_manifest(name).as_bytes(),
        );
        for (module, text) in modules {
            let file = format!("{name}/src/{}.ipe", module.replace('.', "/"));
            tree = tree.file(&file, text.as_bytes());
        }
        tree
    }

    /// The field declaring the library `name` at its directory `name/`.
    fn path_dep(name: &str) -> String {
        format!("dependencies = [ depPath \"{name}\" \"{name}\" ]")
    }

    /// A project whose `Main` imports `Lib` of the library `s-lib`, which imports its unlisted `Lib.Inner`.
    fn consumer() -> SourceTree {
        let main = module_source("Main", &["Lib"]);
        library_tree(
            SourceTree::main(&main),
            "s-lib",
            &[
                ("Lib", &module_source("Lib", &["Lib.Inner"])),
                ("Lib.Inner", &module_source("Lib.Inner", &[])),
            ],
        )
        .field(&path_dep("s-lib"))
    }

    /// Whether `result` is the dependency refusal `matches` accepts.
    fn is_dep_refusal(
        result: &Result<SourceSnapshot, CliError>,
        matches: impl Fn(&DepRefusalKind) -> bool,
    ) -> bool {
        matches!(result, Err(CliError::DependencyRefused(refusal)) if matches(refusal.kind()))
    }

    /// A `depPath` library's modules join the build as dependency modules, each with its package and exposure.
    #[cfg(unix)]
    #[test]
    fn a_path_library_joins_the_build_with_its_scope() {
        let scratch = resolve(&consumer());
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let lib = snapshot.module(&path("Lib")).expect("Lib read");
        assert_eq!(lib.origin(), SourceOrigin::Dependency);
        assert_eq!(lib.origin().build_role(), BuildRole::Dependency);
        let scope = lib.dep_scope().expect("a dependency scope");
        assert_eq!(scope.package.name(), "s-lib");
        assert_eq!(scope.exposure, ipe_db::Exposure::Exposed);
        let inner = snapshot.module(&path("Lib.Inner")).expect("Lib.Inner read");
        let inner_scope = inner.dep_scope().expect("a dependency scope");
        assert_eq!(inner_scope.exposure, ipe_db::Exposure::Internal);
        let main = snapshot.module(&path("Main")).expect("Main read");
        assert!(main.dep_scope().is_none());
        let scopes = snapshot.compiled_deps().scopes();
        assert_eq!(*scopes, package_scopes(snapshot.modules()));
        assert!(scopes.get(&path("Lib")).is_some());
        assert!(scopes.get(&path("Main")).is_none());
    }

    /// Every test universe holds the snapshot's dependency modules with their scopes.
    #[cfg(unix)]
    #[test]
    fn a_test_view_holds_the_dependency_modules() {
        let spec = module_source("LibSpec", &["Lib"]);
        let scratch = resolve(&consumer().test_module("LibSpec", &spec));
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let view = test_view(&snapshot, "LibSpec").expect("view");
        assert_eq!(
            seen(&view, "Lib.Inner").map(|(_, origin)| origin),
            Some(SourceOrigin::Dependency)
        );
        assert!(view.compiled_deps().scopes().get(&path("Lib")).is_some());
    }

    /// A library module on the path of a `src/` module refuses the read; renamed, it reads.
    #[cfg(unix)]
    #[test]
    fn a_library_module_on_an_own_module_path_is_refused() {
        let scratch = resolve(&consumer().module("Lib.Inner", &module_source("Lib.Inner", &[])));
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            is_dep_refusal(&result, |kind| matches!(
                kind,
                DepRefusalKind::OwnModule { module, .. } if *module == path("Lib.Inner")
            )),
            "{result:?}"
        );
        let renamed = resolve(&consumer().module("Own", &module_source("Own", &[])));
        assert!(read(&renamed, Limits::DEFAULT).is_ok());
    }

    /// A library module on the path of a `tests/` module refuses the read.
    #[cfg(unix)]
    #[test]
    fn a_library_module_on_a_test_module_path_is_refused() {
        let scratch =
            resolve(&consumer().test_module("Lib.Inner", &module_source("Lib.Inner", &[])));
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            is_dep_refusal(&result, |kind| matches!(
                kind,
                DepRefusalKind::OwnModule { .. }
            )),
            "{result:?}"
        );
    }

    /// A dependency module in a reserved namespace refuses the read, from the
    /// package cache and from a `depPath` library alike.
    #[cfg(unix)]
    #[test]
    fn a_dependency_module_on_a_stdlib_path_refuses_the_build() {
        let squat = module_source("Ipe.Palette", &[]);
        let cached = resolve(&cached_consumer(&index_manifest("t-lib", "1.0.0")).file(
            &format!("{CACHE_ENTRY}/src/Ipe/Palette.ipe"),
            squat.as_bytes(),
        ));
        lock_cached(&cached);
        let path_lib = resolve(
            &library_tree(
                SourceTree::main(PALETTE_MAIN),
                "s-lib",
                &[("Lib", &module_source("Lib", &[])), ("Ipe.Palette", &squat)],
            )
            .field(&path_dep("s-lib")),
        );
        for scratch in [cached, path_lib] {
            let result = read(&scratch, Limits::DEFAULT);
            assert!(
                is_dep_refusal(&result, |kind| matches!(
                    kind,
                    DepRefusalKind::ReservedModule { module, prefix: "Ipe" }
                        if *module == path("Ipe.Palette")
                )),
                "{result:?}"
            );
        }
    }

    /// A dependency module on an installed crate's interface path refuses the
    /// read; the same project without it reads.
    #[cfg(unix)]
    #[test]
    fn a_dependency_module_on_an_ffi_interface_path_refuses_the_build() {
        let lib = module_source("Lib", &[]);
        let squat = module_source("Rust.Tm", &[]);
        let claimed = resolve(
            &library_tree(
                SourceTree::main(MAIN).field(TM_DEP),
                "s-lib",
                &[("Lib", &lib), ("Rust.Tm", &squat)],
            )
            .field(&path_dep("s-lib")),
        );
        install_crate(claimed.root().path(), "tm");
        let result = read(&claimed, Limits::DEFAULT);
        assert!(
            is_dep_refusal(&result, |kind| matches!(
                kind,
                DepRefusalKind::ReservedModule { module, prefix: "Rust" }
                    if *module == path("Rust.Tm")
            )),
            "{result:?}"
        );
        let clean = resolve(
            &library_tree(
                SourceTree::main(MAIN).field(TM_DEP),
                "s-lib",
                &[("Lib", &lib)],
            )
            .field(&path_dep("s-lib")),
        );
        install_crate(clean.root().path(), "tm");
        assert!(read(&clean, Limits::DEFAULT).is_ok());
    }

    /// Two libraries holding one module path refuse the read.
    #[cfg(unix)]
    #[test]
    fn two_libraries_with_one_module_path_are_refused() {
        let tree = library_tree(
            library_tree(
                SourceTree::main(MAIN),
                "s-lib",
                &[("Lib", &module_source("Lib", &[]))],
            ),
            "t-lib",
            &[("Lib", &module_source("Lib", &[]))],
        )
        .field("dependencies = [ depPath \"s-lib\" \"s-lib\", depPath \"t-lib\" \"t-lib\" ]");
        let result = read(&resolve(&tree), Limits::DEFAULT);
        assert!(
            is_dep_refusal(&result, |kind| matches!(
                kind,
                DepRefusalKind::Collision { .. }
            )),
            "{result:?}"
        );
    }

    /// The module ceiling sums own and library modules: three fit three, not two.
    #[cfg(unix)]
    #[test]
    fn the_module_ceiling_spans_own_and_library_trees() {
        let scratch = resolve(&consumer());
        assert!(read(&scratch, Limits::DEFAULT.modules(3)).is_ok());
        let result = read(&scratch, Limits::DEFAULT.modules(2));
        assert!(is_limit_refusal(&result), "{result:?}");
    }

    /// The byte ceiling sums own and library text: refused one byte short of their sum.
    #[cfg(unix)]
    #[test]
    fn the_byte_ceiling_spans_own_and_library_trees() {
        let scratch = resolve(&consumer());
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let total: u64 = [path("Main"), path("Lib"), path("Lib.Inner")]
            .iter()
            .filter_map(|module| snapshot.module(module))
            .map(|held| u64::try_from(held.text().len()).unwrap_or(u64::MAX))
            .sum();
        assert!(read(&scratch, Limits::DEFAULT.total_bytes(total)).is_ok());
        let result = read(
            &scratch,
            Limits::DEFAULT.total_bytes(total.saturating_sub(1)),
        );
        assert!(is_limit_refusal(&result), "{result:?}");
    }

    /// A library module file every user can write refuses the read.
    #[cfg(unix)]
    #[test]
    fn a_world_writable_library_module_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let scratch = resolve(&consumer());
        let file = scratch.root().path().join("s-lib/src/Lib/Inner.ipe");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            is_dep_refusal(&result, |kind| matches!(
                kind,
                DepRefusalKind::Untrusted { path, breach: crate::owner_trust::Breach::WorldWritable }
                    if path.ends_with("Inner.ipe")
            )),
            "{result:?}"
        );
    }

    /// A directory under a library's `src/` every user can write refuses the read.
    #[cfg(unix)]
    #[test]
    fn a_world_writable_library_directory_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let scratch = resolve(&consumer());
        let dir = scratch.root().path().join("s-lib/src/Lib");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            is_dep_refusal(&result, |kind| matches!(
                kind,
                DepRefusalKind::Untrusted {
                    breach: crate::owner_trust::Breach::WorldWritable,
                    ..
                }
            )),
            "{result:?}"
        );
    }

    /// A module file under a library's `src/` that is not a regular file refuses the read.
    #[cfg(unix)]
    #[test]
    fn a_non_regular_library_module_is_refused() {
        let scratch = resolve(&consumer());
        let fifo = scratch.root().path().join("s-lib/src/Pipe.ipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(made.success());
        let result = read(&scratch, Limits::DEFAULT);
        assert!(matches!(
            &result,
            Err(CliError::SourceRefused {
                reason: SourceRefusal::NotRegularFile,
                ..
            })
        ));
    }

    /// A link under a library's `src/` refuses the read.
    #[cfg(unix)]
    #[test]
    fn a_link_under_a_library_src_is_refused() {
        use crate::output_dir::test_links::plant_link;
        let scratch = resolve(&consumer());
        let outside = scratch.root().path().join("Outside.ipe");
        std::fs::write(&outside, module_source("Linked", &[])).expect("write target");
        plant_link(
            &outside,
            &scratch.root().path().join("s-lib/src/Linked.ipe"),
        );
        assert!(is_symlink_refusal(&read(&scratch, Limits::DEFAULT)));
    }

    /// The dependency refusal comes before the walk: a symbolic link the walk
    /// would refuse is never reached.
    #[cfg(unix)]
    #[test]
    fn a_declared_dependency_is_refused_before_the_walk() {
        use crate::output_dir::test_links::plant_link;
        let scratch = resolve(&SourceTree::main(MAIN).field(GIT_DEP));
        let outside = scratch.root().path().join("Outside.ipe");
        std::fs::write(&outside, module_source("Linked", &[])).expect("write target");
        plant_link(&outside, &src(&scratch).join("Linked.ipe"));
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            matches!(&result, Err(CliError::DependencyNotCompiled { .. })),
            "{result:?}"
        );
    }

    /// A link that is no module file at all still refuses the read.
    #[cfg(unix)]
    #[test]
    fn symlink_that_names_no_module_is_refused() {
        use crate::output_dir::test_links::plant_link;
        let scratch = resolve(&SourceTree::main(MAIN));
        plant_link(
            &scratch.root().path().join("package.ipe"),
            &src(&scratch).join("notes.txt"),
        );
        assert!(is_symlink_refusal(&read(&scratch, Limits::DEFAULT)));
    }

    /// A symbolic link to a directory under `src/` refuses the read, its contents unread.
    #[cfg(unix)]
    #[test]
    fn symlinked_dir_under_src_is_refused() {
        use crate::output_dir::test_links::plant_link;
        let scratch = resolve(&SourceTree::main(MAIN));
        let outside = scratch.root().path().join("elsewhere");
        std::fs::create_dir(&outside).expect("create target dir");
        std::fs::write(outside.join("B.ipe"), module_source("A.B", &[])).expect("write");
        plant_link(&outside, &src(&scratch).join("A"));
        let result = read(&scratch, Limits::DEFAULT);
        assert!(matches!(&result, Err(CliError::SymlinkInSource { path }) if path.ends_with("A")));
    }

    /// A link inside a hidden directory under `src/` refuses the read: the walk
    /// judges every level.
    #[cfg(unix)]
    #[test]
    fn a_link_inside_a_hidden_dir_refuses_the_snapshot() {
        use crate::output_dir::test_links::plant_link;
        let scratch = resolve(&SourceTree::main(MAIN));
        let outside = scratch.root().path().join("Outside.ipe");
        std::fs::write(&outside, module_source("Linked", &[])).expect("write target");
        let hidden = src(&scratch).join(".hidden");
        std::fs::create_dir(&hidden).expect("create hidden dir");
        plant_link(&outside, &hidden.join("Linked.ipe"));
        assert!(is_symlink_refusal(&read(&scratch, Limits::DEFAULT)));
    }

    /// A symbolic link under `tests/` refuses the read as one under `src/` does.
    #[cfg(unix)]
    #[test]
    fn symlinked_file_under_tests_is_refused() {
        use crate::output_dir::test_links::plant_link;
        let scratch = resolve(
            &SourceTree::main(MAIN).test_module("MainSpec", &module_source("MainSpec", &[])),
        );
        assert!(read(&scratch, Limits::DEFAULT).is_ok());
        plant_link(
            &src(&scratch).join("Main.ipe"),
            &scratch.root().path().join("tests").join("Other.ipe"),
        );
        assert!(is_symlink_refusal(&read(&scratch, Limits::DEFAULT)));
    }

    /// A junction under `src/` refuses the read.
    #[cfg(windows)]
    #[test]
    fn junction_under_src_is_refused() {
        use crate::output_dir::test_links::junction_in_place;
        let scratch = resolve(&SourceTree::main(MAIN));
        let outside = scratch.root().path().join("elsewhere");
        std::fs::create_dir(&outside).expect("create target dir");
        std::fs::write(outside.join("B.ipe"), module_source("A.B", &[])).expect("write");
        let at = src(&scratch).join("A");
        std::fs::create_dir(&at).expect("create junction dir");
        assert!(read(&scratch, Limits::DEFAULT).is_ok());
        junction_in_place(&at, &outside);
        assert!(is_symlink_refusal(&read(&scratch, Limits::DEFAULT)));
    }

    /// A file swapped for a link between listing and reading is refused, the link not followed.
    #[cfg(unix)]
    #[test]
    fn file_swapped_for_symlink_after_listing_is_refused() {
        use crate::output_dir::test_links::plant_link;
        const SECRET: &str = "module Util exposing (x)\n\nx =\n    \"secret\"\n";
        let scratch = resolve(&SourceTree::main(MAIN).module("Util", &module_source("Util", &[])));
        let target = scratch.root().path().join("secret.ipe");
        std::fs::write(&target, SECRET).expect("write target");
        let control = read(&scratch, Limits::DEFAULT).expect("read before the swap");
        assert!(control.module(&path("Util")).is_some());
        let swapped = std::rc::Rc::new(std::cell::Cell::new(false));
        let seen = std::rc::Rc::clone(&swapped);
        let link_target = target.clone();
        BEFORE_READ.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move |at: &Path| {
                if at.ends_with("Util.ipe") {
                    std::fs::remove_file(at).expect("remove listed file");
                    plant_link(&link_target, at);
                    seen.set(true);
                }
            }));
        });
        let result = read(&scratch, Limits::DEFAULT);
        BEFORE_READ.with(|hook| *hook.borrow_mut() = None);
        assert!(swapped.get(), "the hook ran between listing and reading");
        assert!(
            matches!(&result, Err(CliError::SymlinkInSource { path }) if path.ends_with("Util.ipe"))
        );
        assert_eq!(
            std::fs::read_to_string(&target).expect("target intact"),
            SECRET
        );
    }

    /// A module file whose name differs from an import only in case is not that module.
    #[test]
    fn case_mismatched_names_are_not_the_imported_module() {
        let scratch = resolve(&SourceTree::main(
            "module Main exposing (main)\n\nimport Util\n\nmain =\n    1\n",
        ));
        std::fs::write(src(&scratch).join("util.ipe"), module_source("Util", &[])).expect("write");
        std::fs::write(src(&scratch).join("Shout.IPE"), module_source("Shout", &[]))
            .expect("write");
        std::fs::create_dir(src(&scratch).join("geo")).expect("mkdir");
        std::fs::write(
            src(&scratch).join("geo").join("Point.ipe"),
            module_source("Geo.Point", &[]),
        )
        .expect("write");
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        assert!(snapshot.module(&path("Util")).is_none());
        assert!(snapshot.module(&path("util")).is_none());
        assert!(snapshot.module(&path("Shout")).is_none());
        assert!(snapshot.module(&path("Geo.Point")).is_none());
        assert!(snapshot.module(&path("Main")).is_some());
        let set = ModuleSet::of(scratch.root().entries(), &snapshot).expect("module set");
        assert!(!set.contains(&path("Util")));
    }

    /// The control: the exactly spelled file is the imported module.
    #[test]
    fn exactly_spelled_names_are_the_imported_module() {
        let scratch = resolve(
            &SourceTree::main("module Main exposing (main)\n\nimport Util\n\nmain =\n    1\n")
                .module("Geo.Point", &module_source("Geo.Point", &[])),
        );
        std::fs::write(src(&scratch).join("Util.ipe"), module_source("Util", &[])).expect("write");
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        assert!(snapshot.module(&path("Util")).is_some());
        assert!(snapshot.module(&path("Geo.Point")).is_some());
    }

    /// A module file that is not a regular file is refused.
    #[cfg(unix)]
    #[test]
    fn non_regular_module_file_is_refused() {
        let scratch = resolve(&SourceTree::main(MAIN));
        let fifo = src(&scratch).join("Pipe.ipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(made.success());
        let result = read(&scratch, Limits::DEFAULT);
        assert!(matches!(
            &result,
            Err(CliError::SourceRefused {
                reason: SourceRefusal::NotRegularFile,
                ..
            })
        ));
    }

    /// A module path naming a Windows device is refused on every platform.
    #[test]
    fn device_named_module_is_refused() {
        let scratch = resolve(&SourceTree::main(MAIN));
        std::fs::write(src(&scratch).join("Aux.ipe"), module_source("Aux", &[])).expect("write");
        let result = read(&scratch, Limits::DEFAULT);
        assert!(
            matches!(&result, Err(CliError::DeviceNamedModule { segment, .. }) if segment == "Aux")
        );
    }

    /// The depth ceiling: a directory at the ceiling is walked, one deeper is refused.
    #[test]
    fn depth_limit_accepts_the_limit_and_refuses_one_past() {
        let at = resolve(&SourceTree::main(MAIN).module("A.B", &module_source("A.B", &[])));
        let snapshot = read(&at, Limits::DEFAULT.depth(1)).expect("depth 1 is accepted");
        assert!(snapshot.module(&path("A.B")).is_some());
        let past = resolve(&SourceTree::main(MAIN).module("A.B.C", &module_source("A.B.C", &[])));
        assert!(read(&past, Limits::DEFAULT.depth(2)).is_ok());
        assert!(is_limit_refusal(&read(&past, Limits::DEFAULT.depth(1))));
    }

    /// The module ceiling: as many modules as the ceiling are read, one more is refused.
    #[test]
    fn module_limit_accepts_the_limit_and_refuses_one_past() {
        let scratch = resolve(
            &SourceTree::main(MAIN)
                .module("A", &module_source("A", &[]))
                .module("B", &module_source("B", &[])),
        );
        let snapshot = read(&scratch, Limits::DEFAULT.modules(3)).expect("3 modules accepted");
        assert_eq!(
            snapshot
                .modules()
                .values()
                .filter(|m| matches!(m.origin(), SourceOrigin::Own(_)))
                .count(),
            3
        );
        assert!(is_limit_refusal(&read(
            &scratch,
            Limits::DEFAULT.modules(2)
        )));
    }

    /// The module ceiling counts `tests/` modules with `src/` ones.
    #[test]
    fn module_limit_spans_src_and_tests() {
        let scratch = resolve(
            &SourceTree::main(MAIN).test_module("MainSpec", &module_source("MainSpec", &[])),
        );
        assert!(read(&scratch, Limits::DEFAULT.modules(2)).is_ok());
        assert!(is_limit_refusal(&read(
            &scratch,
            Limits::DEFAULT.modules(1)
        )));
    }

    /// The entry ceiling: as many listed entries as the ceiling are examined, one more is refused.
    #[test]
    fn entry_limit_accepts_the_limit_and_refuses_one_past() {
        let scratch = resolve(&SourceTree::main(MAIN).module("A.B", &module_source("A.B", &[])));
        // `src/` lists `Main.ipe` and `A`; `src/A` lists `B.ipe`.
        assert!(read(&scratch, Limits::DEFAULT.entries(3)).is_ok());
        assert!(is_limit_refusal(&read(
            &scratch,
            Limits::DEFAULT.entries(2)
        )));
        assert!(is_limit_refusal(&read(
            &scratch,
            Limits::DEFAULT.entries(1)
        )));
    }

    /// The file cap: a file of exactly the cap is read, one byte over is refused.
    #[test]
    fn file_cap_accepts_the_limit_and_refuses_one_past() {
        let scratch = resolve(&SourceTree::main(MAIN));
        let size = u64::try_from(MAIN.len()).expect("small");
        let at = ByteCap::new(size).expect("non-zero");
        let snapshot = read(&scratch, Limits::DEFAULT.file_cap(at)).expect("cap-sized file read");
        assert_eq!(
            snapshot.module(&path("Main")).map(SnapshotModule::text),
            Some(MAIN)
        );
        let under = ByteCap::new(size - 1).expect("non-zero");
        let result = read(&scratch, Limits::DEFAULT.file_cap(under));
        assert!(matches!(&result, Err(CliError::FileTooLarge { max, .. }) if *max == size - 1));
    }

    /// The default limits are the discovery ceilings and the source read cap.
    #[test]
    fn default_limits_are_the_discovery_ceilings() {
        assert_eq!(
            Limits::DEFAULT,
            Limits::DEFAULT
                .depth(MAX_DISCOVERY_DEPTH)
                .modules(MAX_DISCOVERED_MODULES)
                .entries(MAX_DISCOVERY_ENTRIES)
                .file_cap(io_bounded::SOURCE_CAP)
                .total_bytes(SOURCE_TREE_READ_CAP)
        );
        assert_eq!(Limits::DEFAULT.file_cap.get(), io_bounded::SOURCE_READ_CAP);
    }

    /// A `tests/` module with a `src/` module's path is read and held apart; the build sees `src/`'s.
    #[test]
    fn tests_module_of_a_src_path_is_held_apart() {
        let scratch = resolve(
            &SourceTree::main(MAIN)
                .module("Util", &module_source("Util", &[]))
                .test_module("Util", "not ipe at all"),
        );
        let snapshot = read(&scratch, Limits::DEFAULT.modules(3)).expect("read");
        let util = snapshot.module(&path("Util")).expect("Util");
        assert_eq!(util.origin(), SourceOrigin::Own(SourceDir::Src));
        assert_eq!(util.text(), module_source("Util", &[]));
        let held = snapshot.tests().get(&path("Util")).expect("tests Util");
        assert_eq!(held.origin(), SourceOrigin::Own(SourceDir::Tests));
        assert_eq!(held.text(), "not ipe at all");
        assert!(is_limit_refusal(&read(
            &scratch,
            Limits::DEFAULT.modules(2)
        )));
    }

    /// `tests/Main.ipe` is read beside `src/Main.ipe`, never masked by it.
    #[test]
    fn tests_main_is_read_beside_src_main() {
        let spec = "module Main exposing (main)\n\nmain =\n    2\n";
        let scratch = resolve(&SourceTree::main(MAIN).test_module("Main", spec));
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        assert_eq!(
            snapshot.module(&path("Main")).map(SnapshotModule::text),
            Some(MAIN)
        );
        assert_eq!(
            snapshot
                .tests()
                .get(&path("Main"))
                .map(SnapshotModule::text),
            Some(spec)
        );
    }

    /// A `tests/` module on a stdlib path never masks the stdlib module the build imports.
    #[test]
    fn tests_module_never_masks_a_stdlib_module_of_the_build() {
        let scratch = resolve(
            &SourceTree::main(PALETTE_MAIN)
                .test_module("Ipe.Palette", &module_source("Ipe.Palette", &[])),
        );
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let palette = snapshot.module(&path("Ipe.Palette")).expect("injected");
        assert_eq!(palette.origin(), SourceOrigin::Stdlib);
        let set = ModuleSet::of(scratch.root().entries(), &snapshot).expect("module set");
        assert!(set.contains(&path("Ipe.Palette")));
    }

    /// A stdlib import only `tests/` spells injects nothing into the build.
    #[test]
    fn tests_import_injects_no_stdlib_module_into_the_build() {
        let spec = module_source("MainSpec", &["Ipe.Palette"]);
        let scratch = resolve(&SourceTree::main(MAIN).test_module("MainSpec", &spec));
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        assert!(snapshot.module(&path("Ipe.Palette")).is_none());
        let control = resolve(&SourceTree::main(PALETTE_MAIN));
        let snapshot = read(&control, Limits::DEFAULT).expect("read");
        assert!(snapshot.module(&path("Ipe.Palette")).is_some());
    }

    /// An asserted native call under `tests/` never reaches the build's FFI preparation.
    #[test]
    fn tests_asserted_call_never_reaches_the_build_ffi() {
        let in_tests =
            resolve(&SourceTree::main(MAIN).test_module("Shift", &asserted_module("Shift")));
        let snapshot = read(&in_tests, Limits::DEFAULT).expect("tests/ never reaches FFI");
        assert!(snapshot.ffi().injected.is_empty());
        assert!(snapshot.ffi().emit.is_none());
        assert!(snapshot.tests().contains_key(&path("Shift")));
        // The control: the same module under `src/` is scanned, and its call
        // into a crate no catalog installs is refused.
        let in_src = resolve(&SourceTree::main(MAIN).module("Shift", &asserted_module("Shift")));
        let refused = read(&in_src, Limits::DEFAULT);
        assert!(
            crate::ffi::is_asserted_refusal_at(&refused, "src/Shift.ipe", "tm::shift"),
            "{:?}",
            refused.err()
        );
    }

    /// The summed byte ceiling: module text summing to it is read, one byte less refuses.
    #[test]
    fn total_bytes_accepts_the_limit_and_refuses_one_past() {
        let spec = module_source("MainSpec", &[]);
        let scratch = resolve(&SourceTree::main(MAIN).test_module("MainSpec", &spec));
        let total = u64::try_from(MAIN.len() + spec.len()).expect("small");
        assert!(read(&scratch, Limits::DEFAULT.total_bytes(total)).is_ok());
        assert!(is_limit_refusal(&read(
            &scratch,
            Limits::DEFAULT.total_bytes(total - 1)
        )));
        // A ceiling the first file alone passes is the summed refusal, never the file cap's.
        let main = u64::try_from(MAIN.len()).expect("small");
        assert!(is_limit_refusal(&read(
            &scratch,
            Limits::DEFAULT.total_bytes(main - 1)
        )));
        assert!(is_limit_refusal(&read(
            &scratch,
            Limits::DEFAULT.total_bytes(0)
        )));
    }

    /// Programs build every `src/` module and its reach; no `tests/` module is a member.
    #[test]
    fn programs_build_every_src_module() {
        let scratch = resolve(
            &SourceTree::main(MAIN)
                .module("Orphan", &module_source("Orphan", &[]))
                .test_module("Helper", &module_source("Helper", &[]))
                .test_module(
                    "MainSpec",
                    &module_source("MainSpec", &["Helper", "Orphan"]),
                ),
        );
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let set = ModuleSet::of(scratch.root().entries(), &snapshot).expect("module set");
        assert!(set.contains(&path("Main")));
        assert!(set.contains(&path("Orphan")));
        assert!(!set.contains(&path("MainSpec")));
        assert!(!set.contains(&path("Helper")));
        assert_eq!(set.members().count(), 2);
    }

    /// A library builds the reach of its exposed modules, nothing else.
    #[test]
    fn library_builds_the_reach_of_its_exposed_modules() {
        let scratch = resolve(
            &SourceTree::new()
                .module("Geo", &module_source("Geo", &["Geo.Point"]))
                .module("Geo.Point", &module_source("Geo.Point", &[]))
                .module("Unused", &module_source("Unused", &[]))
                .field("exposedModules = [ \"Geo\" ]"),
        );
        assert!(matches!(scratch.root().entries(), EntrySet::Library(_)));
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let set = ModuleSet::of(scratch.root().entries(), &snapshot).expect("module set");
        assert!(set.contains(&path("Geo")));
        assert!(set.contains(&path("Geo.Point")));
        assert!(!set.contains(&path("Unused")));
    }

    /// A library whose exposed module left `src/` after resolution is refused.
    #[test]
    fn library_with_an_exposed_module_gone_is_refused() {
        let scratch = resolve(
            &SourceTree::new()
                .module("Geo", &module_source("Geo", &[]))
                .field("exposedModules = [ \"Geo\" ]"),
        );
        assert!(read(&scratch, Limits::DEFAULT).is_ok());
        std::fs::remove_file(src(&scratch).join("Geo.ipe")).expect("remove");
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let result = ModuleSet::of(scratch.root().entries(), &snapshot);
        assert!(
            matches!(&result, Err(CliError::ExposedModuleMissing { module }) if module == "Geo")
        );
    }

    /// A program whose entry left `src/` after resolution is refused.
    #[test]
    fn program_with_its_entry_gone_is_refused() {
        let scratch = resolve(&SourceTree::main(MAIN).module("A", &module_source("A", &[])));
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        assert!(ModuleSet::of(scratch.root().entries(), &snapshot).is_ok());
        std::fs::remove_file(src(&scratch).join("Main.ipe")).expect("remove");
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let result = ModuleSet::of(scratch.root().entries(), &snapshot);
        assert!(matches!(&result, Err(CliError::EntryMissing { entry }) if entry == "Main.ipe"));
    }

    /// A `tests/Main.ipe` with a planted error is the test entry, never the `src/Main.ipe` of its path.
    #[test]
    fn test_view_entry_is_the_tests_module_with_its_planted_error() {
        let planted = "module Main exposing (main)\n\nmain =\n    notDefinedAnywhere\n";
        let scratch = resolve(&SourceTree::main(MAIN).test_module("Main", planted));
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let view = test_view(&snapshot, "Main").expect("the test view");
        assert_eq!(view.entry(), &path("Main"));
        let entry = view.module(&path("Main")).expect("the entry");
        assert_eq!(entry.text(), planted);
        assert_eq!(entry.origin(), SourceOrigin::Own(SourceDir::Tests));
        assert_eq!(
            entry.path(),
            scratch.root().path().join("tests").join("Main.ipe")
        );
        // The build view is a separate value: its `Main` stays the `src/` text.
        assert_eq!(
            snapshot.module(&path("Main")).map(SnapshotModule::text),
            Some(MAIN)
        );
        assert!(format!("{view:?}").contains("Main"));
    }

    /// Only a `tests/` module names a test entry.
    #[test]
    fn test_entry_is_only_a_tests_module() {
        let util = module_source("Util", &[]);
        let scratch = resolve(
            &SourceTree::main(MAIN)
                .module("Util", &util)
                .test_module("UtilSpec", &module_source("UtilSpec", &["Util"])),
        );
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        assert!(snapshot.test_entry(&path("Util")).is_none());
        assert!(snapshot.test_entry(&path("Main")).is_none());
        let entry = snapshot
            .test_entry(&path("UtilSpec"))
            .expect("a tests/ module");
        assert_eq!(entry.module(), &path("UtilSpec"));
    }

    /// The project test entry is `tests/Main.ipe` alone: no other `tests/` module and no `src/Main`.
    #[test]
    fn the_project_test_entry_is_tests_main_alone() {
        let helper = module_source("Helper", &[]);
        let only_helper = resolve(&SourceTree::main(MAIN).test_module("Helper", &helper));
        let snapshot = read(&only_helper, Limits::DEFAULT).expect("read");
        assert!(snapshot.project_test_entry().is_none());

        let with_main = resolve(
            &SourceTree::main(MAIN)
                .test_module("Helper", &helper)
                .test_module("Main", &module_source("Main", &["Helper"])),
        );
        let snapshot = read(&with_main, Limits::DEFAULT).expect("read");
        let entry = snapshot.project_test_entry().expect("tests/Main.ipe");
        assert_eq!(entry.module(), &path("Main"));
        let view = SourceSnapshot::test_view(entry).expect("test view");
        assert_eq!(
            view.module(&path("Main")).map(SnapshotModule::origin),
            Some(SourceOrigin::Own(SourceDir::Tests))
        );
    }

    /// An asserted call into an uninstalled crate under `tests/` refuses its test view, never the build.
    #[test]
    fn tests_asserted_call_refuses_the_test_view_not_the_build() {
        let scratch =
            resolve(&SourceTree::main(MAIN).test_module("Shift", &asserted_module("Shift")));
        let snapshot = read(&scratch, Limits::DEFAULT).expect("the build reads");
        assert!(snapshot.modules().contains_key(&path("Main")));
        assert!(snapshot.ffi().injected.is_empty());
        let refused = test_view(&snapshot, "Shift");
        assert!(
            crate::ffi::is_asserted_refusal_at(&refused, "tests/Shift.ipe", "tm::shift"),
            "{:?}",
            refused.err()
        );
        // The control: a test entry with no asserted call prepares cleanly.
        let clean =
            resolve(&SourceTree::main(MAIN).test_module("Plain", &module_source("Plain", &[])));
        let snapshot = read(&clean, Limits::DEFAULT).expect("read");
        assert!(test_view(&snapshot, "Plain").is_ok());
    }

    /// The `TestsModuleShadowed` refusal naming `tests/<tests>.ipe` and `src/<src>.ipe` of `scratch`.
    fn shadowed(scratch: &ScratchRoot, module: &str) -> (PathBuf, PathBuf) {
        let rel = format!("{}.ipe", module.replace('.', "/"));
        (
            scratch.root().path().join("tests").join(&rel),
            src(scratch).join(&rel),
        )
    }

    /// Whether `result` is the shadowed-module refusal of exactly the `tests` and `src` files.
    fn is_shadowed_refusal<T>(result: &Result<T, CliError>, files: &(PathBuf, PathBuf)) -> bool {
        matches!(
            result,
            Err(CliError::TestsModuleShadowed { test_file, src_file })
                if *test_file == files.0 && *src_file == files.1
        )
    }

    /// A `tests/` module at a `src/` module's path refuses the test view of every entry, never masked.
    #[test]
    fn test_view_refuses_a_src_module_over_a_tests_module() {
        let spec = "module Main exposing (main)\n\nimport Util\nimport Helper\n\nmain =\n    2\n";
        let helper = module_source("Helper", &[]);
        let scratch = resolve(
            &SourceTree::main(MAIN)
                .module("Util", &module_source("Util", &[]))
                .test_module("Main", spec)
                .test_module("Util", "not ipe at all")
                .test_module("Helper", &helper),
        );
        let snapshot = read(&scratch, Limits::DEFAULT).expect("the build reads");
        let files = shadowed(&scratch, "Util");
        for entry in ["Main", "Helper", "Util"] {
            let refused = test_view(&snapshot, entry);
            assert!(
                is_shadowed_refusal(&refused, &files),
                "{entry}: {refused:?}"
            );
        }
        // The build view is unchanged: it never holds a `tests/` module.
        assert_eq!(
            snapshot.module(&path("Main")).map(SnapshotModule::text),
            Some(MAIN)
        );
        assert!(snapshot.module(&path("Helper")).is_none());
    }

    /// A `tests/` module at a `src/` module's path is refused, naming both files.
    #[test]
    fn a_tests_module_at_a_src_path_is_refused() {
        let scratch = resolve(
            &SourceTree::main(MAIN)
                .module("Geo.Point", &module_source("Geo.Point", &[]))
                .test_module("Spec", &module_source("Spec", &["Geo.Point"]))
                .test_module("Geo.Point", &module_source("Geo.Point", &[])),
        );
        let snapshot = read(&scratch, Limits::DEFAULT).expect("the build reads");
        let refused = test_view(&snapshot, "Spec");
        assert!(
            is_shadowed_refusal(&refused, &shadowed(&scratch, "Geo.Point")),
            "{refused:?}"
        );
    }

    /// Of several collisions, the first in module-path order is the one reported.
    #[test]
    fn the_first_shadowed_module_in_path_order_is_reported() {
        let scratch = resolve(
            &SourceTree::main(MAIN)
                .module("Beta", &module_source("Beta", &[]))
                .module("Alpha", &module_source("Alpha", &[]))
                .test_module("Spec", &module_source("Spec", &[]))
                .test_module("Beta", &module_source("Beta", &[]))
                .test_module("Alpha", &module_source("Alpha", &[])),
        );
        let snapshot = read(&scratch, Limits::DEFAULT).expect("the build reads");
        let refused = test_view(&snapshot, "Spec");
        assert!(
            is_shadowed_refusal(&refused, &shadowed(&scratch, "Alpha")),
            "{refused:?}"
        );
    }

    /// The test entry `tests/Main.ipe` beside `src/Main.ipe` is admitted: it is the test program.
    #[test]
    fn the_test_entry_over_src_main_is_admitted() {
        let spec = "module Main exposing (main)\n\nimport Helper\n\nmain =\n    2\n";
        let helper = module_source("Helper", &[]);
        let scratch = resolve(
            &SourceTree::main(MAIN)
                .test_module("Main", spec)
                .test_module("Helper", &helper),
        );
        let snapshot = read(&scratch, Limits::DEFAULT).expect("the build reads");
        let view = test_view(&snapshot, "Main").expect("the test view");
        assert_eq!(
            seen(&view, "Main"),
            Some((spec, SourceOrigin::Own(SourceDir::Tests)))
        );
        assert_eq!(
            seen(&view, "Helper"),
            Some((helper.as_str(), SourceOrigin::Own(SourceDir::Tests)))
        );
        // Any other test entry's universe holds `src/Main.ipe`.
        let other = test_view(&snapshot, "Helper").expect("the helper's view");
        assert_eq!(
            seen(&other, "Main"),
            Some((MAIN, SourceOrigin::Own(SourceDir::Src)))
        );
    }

    /// The stdlib closure is injected again over the test universe, never into the build.
    #[test]
    fn test_view_injects_the_stdlib_its_modules_import() {
        let spec = module_source("MainSpec", &["Ipe.Palette"]);
        let scratch = resolve(&SourceTree::main(MAIN).test_module("MainSpec", &spec));
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let view = test_view(&snapshot, "MainSpec").expect("the test view");
        assert_eq!(
            view.module(&path("Ipe.Palette"))
                .map(SnapshotModule::origin),
            Some(SourceOrigin::Stdlib)
        );
        assert!(snapshot.module(&path("Ipe.Palette")).is_none());
    }

    /// A `tests/` module on a stdlib path stays the project's in the test view, never stdlib.
    ///
    /// The stdlib closure never replaces a project module, so the squat keeps
    /// its own origin and the canonicaliser refuses its reserved namespace.
    #[test]
    fn a_tests_module_on_a_stdlib_path_stays_own_in_the_test_view() {
        let spec = module_source("MainSpec", &["Ipe.Palette"]);
        let squat = module_source("Ipe.Palette", &[]);
        let scratch = resolve(
            &SourceTree::main(MAIN)
                .test_module("MainSpec", &spec)
                .test_module("Ipe.Palette", &squat),
        );
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read");
        let view = test_view(&snapshot, "MainSpec").expect("the test view");
        assert_eq!(
            seen(&view, "Ipe.Palette"),
            Some((squat.as_str(), SourceOrigin::Own(SourceDir::Tests)))
        );
    }

    /// A `tests/` module on an installed crate's interface path refuses the test view.
    ///
    /// FFI preparation runs again over the test universe, where the
    /// `tests/` module already holds the path, so the crate's interface is
    /// refused rather than masked. The control: the same project without
    /// that `tests/` module prepares the interface.
    #[cfg(unix)]
    #[test]
    fn a_tests_module_on_an_ffi_interface_path_refuses_the_test_view() {
        let spec = module_source("Spec", &[]);
        let claimed = resolve(
            &SourceTree::main(MAIN)
                .field(TM_DEP)
                .test_module("Spec", &spec)
                .test_module("Rust.Tm", &module_source("Rust.Tm", &[])),
        );
        install_crate(claimed.root().path(), "tm");
        let snapshot = read(&claimed, Limits::DEFAULT).expect("the build reads");
        let refused = test_view(&snapshot, "Spec");
        assert!(
            matches!(
                &refused,
                Err(CliError::FfiPrep(prep)) if matches!(
                    prep.as_ref(),
                    crate::ffi::FfiPrepError::ModuleClaimed { module, slug }
                        if module == "Rust.Tm" && slug == "tm"
                )
            ),
            "{refused:?}"
        );
        let clean = resolve(
            &SourceTree::main(MAIN)
                .field(TM_DEP)
                .test_module("Spec", &spec),
        );
        install_crate(clean.root().path(), "tm");
        let snapshot = read(&clean, Limits::DEFAULT).expect("the build reads");
        let view = test_view(&snapshot, "Spec").expect("the test view prepares");
        assert_eq!(
            view.module(&path("Rust.Tm")).map(SnapshotModule::origin),
            Some(SourceOrigin::FfiInterface)
        );
    }

    /// A cache planted at the project's old path after resolution is never the snapshot's catalog.
    ///
    /// The project directory is renamed away after resolution and a
    /// project with a foreign crate installed takes its path. The snapshot
    /// and its test view read the crate of the cache the root holds; the
    /// control reads the planted crate by path, so the swap is live.
    #[cfg(unix)]
    #[test]
    fn cache_planted_at_the_old_path_is_never_read() {
        let base = crate::scratch::ScratchDir::new("ipe-snapshot-cache").expect("scratch base");
        let scratch = SourceTree::main(MAIN)
            .field(TM_DEP)
            .test_module("Spec", &module_source("Spec", &[]))
            .resolve_under(base.path())
            .expect("resolve the tree");
        let project = scratch.root().path().to_path_buf();
        install_crate(&project, "tm");
        let moved = base.path().join("moved");
        std::fs::rename(&project, &moved).expect("rename the project away");
        std::fs::create_dir(&project).expect("plant a project at the old path");
        std::fs::create_dir(project.join("src")).expect("the planted project has a source root");
        std::fs::write(
            project.join(crate::package_manifest::PACKAGE_IPE),
            "module Package exposing (package)\n\npackage =\n    { name = \"planted\", rustDependencies = [ rustDep \"planted\" \"*\" ] }\n",
        )
        .expect("the planted project declares its crate");
        install_crate(&project, "planted");
        let snapshot = read(&scratch, Limits::DEFAULT).expect("read through the held root");
        assert_eq!(slugs(snapshot.ffi()), ["tm"]);
        assert_eq!(
            snapshot
                .catalog
                .crates()
                .iter()
                .map(|c| c.slug.as_str())
                .collect::<Vec<_>>(),
            ["tm"]
        );
        let view = test_view(&snapshot, "Spec").expect("the test view");
        assert_eq!(slugs(view.ffi()), ["tm"]);
        // The control: a manifest read at the old path now scopes the planted crate.
        let planted =
            crate::project::parse_manifest(&project.join(crate::package_manifest::PACKAGE_IPE))
                .expect("the planted manifest parses");
        let reread = crate::ffi::prepare_ffi(&mut ModuleSources::new(), Some(&planted))
            .expect("the planted cache loads");
        assert_eq!(slugs(&reread), ["planted"]);
    }

    /// A refused cache refuses the snapshot: a linked cache directory, and a tampered artifact.
    #[cfg(unix)]
    #[test]
    fn refused_cache_refuses_the_snapshot() {
        let linked = resolve(&SourceTree::main(MAIN));
        let ffi = linked.root().path().join(".ipe").join("cache").join("ffi");
        std::fs::create_dir_all(&ffi).expect("cache parent");
        let elsewhere = linked.root().path().join("elsewhere");
        std::fs::create_dir(&elsewhere).expect("link target");
        std::os::unix::fs::symlink(elsewhere, ffi.join("rust")).expect("link the cache");
        let refused = read(&linked, Limits::DEFAULT);
        assert!(
            matches!(
                refused,
                Err(CliError::TrustRefused(
                    crate::owner_trust::TrustRefusal::FfiCacheEscapes(_)
                ))
            ),
            "{refused:?}"
        );
        let tampered = resolve(&SourceTree::main(MAIN));
        install_crate(tampered.root().path(), "tm");
        let cache = ipe_ffi::driver::FfiCache::at_project_root(tampered.root().path());
        for artifact in std::fs::read_dir(cache.root()).expect("list the cache") {
            let artifact = artifact.expect("a cache entry").path();
            std::fs::write(artifact, "{").expect("tamper with the artifact");
        }
        let refused = read(&tampered, Limits::DEFAULT);
        assert!(
            matches!(refused, Err(CliError::TrustRefused(_))),
            "{refused:?}"
        );
    }
}
