//! The project root: one parsed, held, typed value resolved once at the boundary.
//!
//! A project is the directory ipe is pointed at, never one found by searching
//! upward. [`ProjectRoot::resolve`] is the only constructor: it reads that
//! directory's `package.ipe` through a held handle that refuses a link, holds
//! `src/` (and `tests/` when present) without following a link, and resolves
//! every program entry or exposed module to a file under `src/`. Each module
//! file is derived from its module path and reached component by component
//! through the held `src/` handle, so a file and its module cannot disagree and
//! no lexical path can step outside the project.

use std::ffi::OsStr;
use std::path::{Component, Path, PathBuf};

use ipe_diagnostics::MODULE_EXT;
use ipe_fs_open::{EntryName, FileKind, OpenRefusal};

use crate::CliError;
use crate::api_surface::ModulePath;
use crate::contained_path::ResolvedPath;
use crate::io_bounded::{self, MANIFEST_CAP};
use crate::output_dir::OutputRefusal;
use crate::output_dir::held::{EntryKind, HeldDir};
use crate::owner_trust::{self, TrustedCache};
use crate::package_manifest::{PACKAGE_IPE, parse_package_manifest_source};
use crate::program_name::ProgramName;
use crate::project::{IPE_TOML, ProjectManifest, parse_entry};
use crate::text;
use crate::verb::Verb;

#[cfg(any(test, feature = "test-fixtures"))]
pub mod fixture;
#[cfg(any(test, feature = "test-fixtures"))]
pub mod golden;
mod tree;

pub use tree::{DEFAULT_NAME, ScratchRoot, SourceTree, TreeRefusal};

/// The directory holding a project's modules.
pub(crate) const SRC_DIR: &str = "src";
/// The directory holding a project's test modules.
pub(crate) const TESTS_DIR: &str = "tests";
/// The module a project with no declared program builds.
const DEFAULT_ENTRY: &str = "Main";

/// A vector with at least one element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonEmpty<T> {
    first: T,
    rest: Vec<T>,
}

impl<T> NonEmpty<T> {
    /// The elements of `items`, or `None` when it is empty.
    #[must_use]
    pub fn from_vec(items: Vec<T>) -> Option<Self> {
        let mut items = items.into_iter();
        let first = items.next()?;
        Some(Self {
            first,
            rest: items.collect(),
        })
    }

    /// The first element.
    #[must_use]
    pub const fn first(&self) -> &T {
        &self.first
    }

    /// Every element, first to last.
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        std::iter::once(&self.first).chain(self.rest.iter())
    }
}

/// One program of a project: its name and the entry module it starts from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedEntry {
    name: ProgramName,
    module: ModulePath,
}

impl ResolvedEntry {
    /// The program's name.
    #[must_use]
    pub const fn name(&self) -> &ProgramName {
        &self.name
    }

    /// The entry module, whose file lies under `src/`.
    #[must_use]
    pub const fn module(&self) -> &[String] {
        self.module.as_slice()
    }
}

/// What a project builds, each member present under `src/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntrySet {
    /// Programs: `src/Main.ipe`, or each declared `programs` entry.
    Programs(NonEmpty<ResolvedEntry>),
    /// A library: each `exposedModules` name.
    Library(NonEmpty<ModulePath>),
}

/// The directory a module argument lies in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceDir {
    /// `src/`.
    Src,
    /// `tests/`, analysed over `tests/` and `src/`.
    Tests,
}

impl SourceDir {
    /// Every source directory a project holds.
    const ALL: [Self; 2] = [Self::Src, Self::Tests];

    /// The source directory `dir` is spelled as, read from its last component alone.
    ///
    /// Nothing is opened: a path ending in `src` or `tests` names one by
    /// spelling, whether or not a project holds it.
    #[must_use]
    pub fn spelled_by(dir: &Path) -> Option<Self> {
        let Some(Component::Normal(leaf)) = dir.components().next_back() else {
            return None;
        };
        Self::ALL
            .into_iter()
            .find(|source| leaf == OsStr::new(source.name()))
    }

    /// The directory's name below the project root.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Src => SRC_DIR,
            Self::Tests => TESTS_DIR,
        }
    }

    /// The directories a module import is searched in, in search order.
    ///
    /// `tests/` is analysed over `tests/` and `src/`, so a test program's
    /// import is looked for in both, `tests/` first.
    #[must_use]
    pub fn looked_in(self) -> ipe_diagnostics::LookedIn {
        let dirs: &[Self] = match self {
            Self::Src => &[Self::Src],
            Self::Tests => &[Self::Tests, Self::Src],
        };
        ipe_diagnostics::LookedIn::Dirs(
            dirs.iter()
                .map(|dir| Box::<str>::from(dir.name()))
                .collect(),
        )
    }
}

/// What "the whole project" means to the command asking.
///
/// No default exists: every command that analyses a whole project spells the
/// set it judges, so a command answering "does my project compile?" cannot
/// silently get the narrower set a shipped program's facts are read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WholeProject {
    /// The programs `package.ipe` builds ([`EntrySet`]): a shipped program's facts.
    Programs,
    /// Those programs, then the test program at `tests/Main.ipe` when present.
    ProgramsAndTests,
}

/// What one analysis command looks at.
#[derive(Debug)]
pub enum AnalysisTarget<'r> {
    /// The whole project, as the set `whole` names.
    Project {
        /// The project analysed.
        root: &'r ProjectRoot,
        /// Which of the project's programs the analysis judges.
        whole: WholeProject,
    },
    /// One module of the project.
    Module {
        /// The project the module belongs to.
        root: &'r ProjectRoot,
        /// The directory its file lies in.
        dir: SourceDir,
        /// The module, its file derived from this path under `dir`.
        module: ModulePath,
    },
}

impl<'r> AnalysisTarget<'r> {
    /// The project the target belongs to.
    #[must_use]
    pub const fn root(&self) -> &'r ProjectRoot {
        match self {
            Self::Project { root, .. } | Self::Module { root, .. } => root,
        }
    }
}

/// The directory a command was pointed at: the project root to resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootArg {
    dir: PathBuf,
}

/// A file argument, to be judged against a resolved [`ProjectRoot`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileArg {
    path: PathBuf,
}

impl FileArg {
    /// The argument, joined onto the current directory when relative.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl RootArg {
    /// The root a build command was pointed at: a project directory, or `cwd` when none is named.
    ///
    /// The only constructor the build commands call, so none of them can hold
    /// a file argument. A directory is the root; a path that does not exist is
    /// the root too, for [`ProjectRoot::resolve`] to refuse as
    /// [`CliError::NoManifest`]. Anything else (a regular file, `package.ipe`
    /// included, a FIFO, a device) is refused on its kind alone, never opened.
    /// The hint is computed from the argument's spelling: no directory above it
    /// is consulted.
    ///
    /// # Errors
    /// [`CliError::DirectoryExpected`] when `arg` names something other than a
    /// directory; [`CliError::Io`] when its kind cannot be read.
    pub fn dir_only(cwd: &Path, arg: Option<&Path>, verb: Verb) -> Result<Self, CliError> {
        let Some(arg) = arg else {
            return Ok(Self::at(cwd));
        };
        let joined = cwd.join(arg);
        match std::fs::metadata(&joined) {
            Ok(kind) if kind.is_dir() => Ok(Self::at(&joined)),
            Ok(_) => Err(CliError::DirectoryExpected {
                verb,
                arg: arg.to_path_buf(),
                parent: suggested_dir(arg),
            }),
            Err(absent)
                if matches!(
                    absent.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(Self::at(&joined))
            }
            Err(source) => Err(CliError::Io {
                role: crate::PathRole::Entry,
                path: joined,
                source,
            }),
        }
    }

    /// Split a command's optional path argument into the root and a file argument.
    ///
    /// No argument makes `cwd` the root; a directory is the root itself; any
    /// other path is a file argument over the root `cwd`, judged by
    /// [`ProjectRoot::target`]. No directory above is ever consulted.
    #[must_use]
    pub fn of(cwd: &Path, arg: Option<&Path>) -> (Self, Option<FileArg>) {
        let Some(arg) = arg else {
            return (Self::at(cwd), None);
        };
        let joined = cwd.join(arg);
        if joined.is_dir() {
            (Self::at(&joined), None)
        } else {
            (Self::at(cwd), Some(FileArg { path: joined }))
        }
    }

    /// The directory `dir` as the root, its `.` components dropped so every
    /// way of spelling one directory yields one root path.
    #[must_use]
    pub fn at(dir: &Path) -> Self {
        Self {
            dir: dir.components().collect(),
        }
    }

    /// The directory to resolve.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// Where a module path leads under a project's source directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Located {
    /// A file that is neither a directory nor a link.
    Found,
    /// No such file.
    Missing,
    /// A link on the way, or the file itself a link.
    Link(PathBuf),
}

/// A project directory, its manifest, and its held source directories.
#[derive(Debug)]
pub struct ProjectRoot {
    dir: HeldDir,
    /// The handle the manifest was read through, proven to hold the same directory as `dir`.
    fs_root: ipe_fs_open::HeldDir,
    manifest: ProjectManifest,
    src: HeldDir,
    tests: Option<HeldDir>,
    entries: EntrySet,
}

impl ProjectRoot {
    /// Resolve the project at `arg`: the only way to build a [`ProjectRoot`].
    ///
    /// # Errors
    /// [`CliError::NoManifest`] (or the legacy `ipe.toml` hint) when the
    /// directory holds no `package.ipe`; [`CliError::SymlinkInSource`] when
    /// `package.ipe`, `tests` or a module file is a link;
    /// [`CliError::NoSrcDir`] when `src` is absent or a link;
    /// [`CliError::EntryMissing`], [`CliError::EntryEscapes`],
    /// [`CliError::ExposedModuleMissing`] or [`CliError::NoDefaultEntry`] when
    /// what the project builds is not all present under `src/`;
    /// [`CliError::ProjectRefused`] when `package.ipe` names a `sourceRoot` other than
    /// `src`, or for the manifest's own refusals; [`CliError::Io`] on another
    /// failure.
    pub fn resolve(arg: RootArg) -> Result<Self, CliError> {
        let RootArg { dir: path } = arg;
        let fs_root = ipe_fs_open::HeldDir::open_root(&path)
            .map_err(|r| io_bounded::refusal_error(crate::PathRole::Project, &path, r))?;
        let source = read_manifest(&fs_root, &path)?;
        let dir = HeldDir::open_following(&path, crate::PathRole::Project)?
            .ok_or_else(|| CliError::no_manifest(path.clone()))?;
        let fs_id = fs_root
            .id()
            .map_err(|r| io_bounded::refusal_error(crate::PathRole::Project, &path, r))?;
        if dir.id()? != fs_id {
            return Err(OutputRefusal::Replaced(path).into());
        }
        let src = match dir.child(OsStr::new(SRC_DIR)) {
            Ok(Some(src)) => src,
            Ok(None)
            | Err(CliError::OutputRefused(
                OutputRefusal::Symlink(_) | OutputRefusal::NotADirectory(_),
            )) => return Err(CliError::NoSrcDir { root: path }),
            Err(other) => return Err(other),
        };
        let tests = match dir.child(OsStr::new(TESTS_DIR)) {
            Ok(tests) => tests,
            Err(CliError::OutputRefused(OutputRefusal::Symlink(link))) => {
                return Err(CliError::SymlinkInSource { path: link });
            }
            Err(CliError::OutputRefused(OutputRefusal::NotADirectory(_))) => None,
            Err(other) => return Err(other),
        };
        let (manifest, spelled) = parse_package_manifest_source(&source, &path.join(PACKAGE_IPE))?;
        if spelled != SRC_DIR {
            return Err(CliError::ProjectRefused(
                text::msg::package_manifest_source_root_removed(),
            ));
        }
        let entries = entry_set(&manifest, &path, |module| locate(&src, module))?;
        Ok(Self {
            dir,
            fs_root,
            manifest,
            src,
            tests,
            entries,
        })
    }

    /// The project directory, as it was reached.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// The project's FFI cache, held open beneath the root's own handle.
    ///
    /// Each component of the cache path is opened through the handle on the
    /// level above it, starting at the handle [`ProjectRoot::resolve`] proved
    /// is the root, never following a link, and owner-checked on the opened
    /// handle: the cache returned is the directory checked, never a path
    /// resolved again. `Ok(None)` when a component is absent.
    ///
    /// # Errors
    /// As [`owner_trust::open_cache_beneath`]: [`CliError::TrustRefused`] for a
    /// component that is a link or not a directory, or that another user can
    /// write (on a host with no owner check, for any cache that exists).
    pub fn cache_dir(&self) -> Result<Option<TrustedCache>, CliError> {
        owner_trust::open_cache_beneath(self.fs_root.handle(), self.path())
    }

    /// Whether the directory `wrapper` opens now is the one below this root's handle.
    ///
    /// `wrapper` is the path a wrapper crate's `path` dependency binds. Its
    /// spelling below the root's canonical path is walked from the handle
    /// [`ProjectRoot::resolve`] proved is the root, never following a link,
    /// and the directory reached must be the one `wrapper` opens. A root
    /// renamed away and replaced, a wrapper level swapped for a link, and a
    /// wrapper outside the root are not this root's wrapper.
    ///
    /// # Errors
    /// [`CliError::Io`] when a level cannot be opened or stat'd.
    pub(crate) fn holds_wrapper(&self, wrapper: &Path) -> Result<bool, CliError> {
        let (Ok(root), Ok(canonical)) = (
            std::fs::canonicalize(self.path()),
            std::fs::canonicalize(wrapper),
        ) else {
            return Ok(false);
        };
        let Ok(below) = canonical.strip_prefix(&root) else {
            return Ok(false);
        };
        let mut level: Option<HeldDir> = None;
        for component in below.components() {
            let Component::Normal(name) = component else {
                return Ok(false);
            };
            level = match level.as_ref().unwrap_or(&self.dir).child(name) {
                Ok(Some(child)) => Some(child),
                Ok(None)
                | Err(CliError::OutputRefused(
                    OutputRefusal::Symlink(_) | OutputRefusal::NotADirectory(_),
                )) => return Ok(false),
                Err(other) => return Err(other),
            };
        }
        level.as_ref().unwrap_or(&self.dir).is_at(wrapper)
    }

    /// The parsed `package.ipe`.
    #[must_use]
    pub const fn manifest(&self) -> &ProjectManifest {
        &self.manifest
    }

    /// What the project builds.
    #[must_use]
    pub const fn entries(&self) -> &EntrySet {
        &self.entries
    }

    /// What the `dir` module `module` is to this project's builds.
    ///
    /// A program root is a module a build emits a `fn main` for: a `src/`
    /// program [`EntrySet::Programs`] names, which `ipe dev build` and
    /// `ipe release build` build, or the test program `tests/Main.ipe`, which
    /// `ipe test` builds. Every other module, a library's exposed modules
    /// included, is judged on its own.
    #[must_use]
    pub fn entry_role(&self, dir: SourceDir, module: &[String]) -> ipe_db::EntryRole {
        let is_root = match dir {
            SourceDir::Src => match &self.entries {
                EntrySet::Programs(programs) => {
                    programs.iter().any(|program| program.module() == module)
                }
                EntrySet::Library(_) => false,
            },
            SourceDir::Tests => crate::source_snapshot::is_test_entry_module(module),
        };
        if is_root {
            ipe_db::EntryRole::ProgramRoot
        } else {
            ipe_db::EntryRole::Module
        }
    }

    /// The held project directory, proven to be the one the manifest was read through.
    #[must_use]
    pub(crate) const fn held_dir(&self) -> &HeldDir {
        &self.dir
    }

    /// The held `src/` directory.
    #[must_use]
    pub(crate) const fn src(&self) -> &HeldDir {
        &self.src
    }

    /// The held `tests/` directory, when the project has one.
    #[must_use]
    pub(crate) const fn tests(&self) -> Option<&HeldDir> {
        self.tests.as_ref()
    }

    /// The path of the project's test source directory, whether or not it exists.
    #[must_use]
    pub fn test_sources_path(&self) -> PathBuf {
        self.path().join(TESTS_DIR)
    }

    /// Judge a file argument against this project.
    ///
    /// The project's `package.ipe` names the whole project, as the set
    /// `whole` names; a module file
    /// under `tests/` or `src/` names that module, `tests/` checked first.
    /// The argument is compared on its path below the root as spelled, and
    /// failing that on its canonical path; the module is then reached through
    /// the held directory without following a link.
    ///
    /// # Errors
    /// [`CliError::FileOutsideRoot`] for a file outside `src/` and `tests/`
    /// or one naming no module; [`CliError::SymlinkInSource`] for a link on
    /// the way to it; [`CliError::Io`] when it is absent or unreadable.
    pub fn target(
        &self,
        arg: &FileArg,
        whole: WholeProject,
    ) -> Result<AnalysisTarget<'_>, CliError> {
        let outside = || CliError::FileOutsideRoot {
            arg: arg.path.clone(),
            root: self.other_root(&arg.path),
        };
        let Some(rel) = self.below_root(&arg.path)? else {
            return Err(outside());
        };
        let mut parts = rel.components();
        let Some(Component::Normal(first)) = parts.next() else {
            return Err(outside());
        };
        let rest = parts.as_path();
        if first == OsStr::new(PACKAGE_IPE) && rest.as_os_str().is_empty() {
            return Ok(AnalysisTarget::Project { root: self, whole });
        }
        let (dir, held) = if first == OsStr::new(TESTS_DIR) {
            match self.tests.as_ref() {
                Some(tests) => (SourceDir::Tests, tests),
                None => return Err(outside()),
            }
        } else if first == OsStr::new(SRC_DIR) {
            (SourceDir::Src, &self.src)
        } else {
            return Err(outside());
        };
        let Some(module) = module_of(rest) else {
            return Err(outside());
        };
        match locate(held, &module)? {
            Located::Found => Ok(AnalysisTarget::Module {
                root: self,
                dir,
                module,
            }),
            Located::Link(path) => Err(CliError::SymlinkInSource { path }),
            Located::Missing => Err(CliError::Io {
                role: crate::PathRole::Entry,
                path: arg.path.clone(),
                source: std::io::ErrorKind::NotFound.into(),
            }),
        }
    }

    /// The project directory the spelling of `arg` shows, when it is not this one.
    fn other_root(&self, arg: &Path) -> Option<PathBuf> {
        let shown = suggested_root(arg)?;
        let this = self.dir.path();
        let same = shown == this
            || matches!(
                (ResolvedPath::of(&shown), ResolvedPath::of(this)),
                (Ok(a), Ok(b)) if a.as_path() == b.as_path()
            );
        (!same).then_some(shown)
    }

    /// The path of `arg` below the project directory, or `None` when it lies outside.
    fn below_root(&self, arg: &Path) -> Result<Option<PathBuf>, CliError> {
        let root = self.dir.path();
        let spelled = !arg.components().any(|c| c == Component::ParentDir);
        if spelled && let Ok(rel) = arg.strip_prefix(root) {
            return Ok(Some(rel.to_path_buf()));
        }
        let canonical_root = ResolvedPath::of(root).map_err(|source| CliError::Io {
            role: crate::PathRole::Project,
            path: root.to_path_buf(),
            source,
        })?;
        if spelled && let Ok(rel) = arg.strip_prefix(canonical_root.as_path()) {
            return Ok(Some(rel.to_path_buf()));
        }
        let (Some(parent), Some(name)) = (arg.parent(), arg.file_name()) else {
            return Ok(None);
        };
        let canonical_parent = ResolvedPath::of(parent).map_err(|source| CliError::Io {
            role: crate::PathRole::Entry,
            path: arg.to_path_buf(),
            source,
        })?;
        let canonical = canonical_parent.as_path().join(name);
        Ok(canonical
            .strip_prefix(canonical_root.as_path())
            .ok()
            .map(Path::to_path_buf))
    }
}

/// Read `package.ipe` through `root`, refusing a link and capping its size.
fn read_manifest(root: &ipe_fs_open::HeldDir, dir: &Path) -> Result<String, CliError> {
    let manifest_path = dir.join(PACKAGE_IPE);
    let no_manifest = || CliError::no_manifest(dir.to_path_buf());
    let name = EntryName::new(OsStr::new(PACKAGE_IPE)).ok_or_else(no_manifest)?;
    match root.open_regular(&name) {
        Ok(file) => file
            .read_utf8(MANIFEST_CAP)
            .map_err(|r| io_bounded::refusal_error(crate::PathRole::Project, &manifest_path, r)),
        Err(OpenRefusal::Absent) => {
            let legacy = EntryName::new(OsStr::new(IPE_TOML))
                .map(|toml| root.kind_of(&toml))
                .transpose()
                .map_err(|r| {
                    io_bounded::refusal_error(crate::PathRole::Project, &dir.join(IPE_TOML), r)
                })?
                .flatten();
            match legacy {
                Some(FileKind::Regular | FileKind::Symlink) => {
                    Err(CliError::ProjectRefused(text::msg::legacy_toml_hint()))
                }
                Some(
                    FileKind::Dir
                    | FileKind::Fifo
                    | FileKind::Socket
                    | FileKind::Device
                    | FileKind::Other,
                )
                | None => Err(no_manifest()),
            }
        }
        Err(OpenRefusal::Link) => Err(CliError::SymlinkInSource {
            path: manifest_path,
        }),
        Err(refusal) => Err(io_bounded::refusal_error(
            crate::PathRole::Project,
            &manifest_path,
            refusal,
        )),
    }
}

/// What a project builds: its declared programs, else `src/Main.ipe`, else its exposed modules.
///
/// Pure over `manifest` and `locate`, which says where a module path leads
/// under the project's `src/`: the one derivation [`ProjectRoot::resolve`]
/// reads over its held `src/` and the audit reads over a captured package, so
/// the two can never resolve one manifest to different programs. Every
/// exposed module must be present first; then the declared programs in
/// manifest order, else `src/Main.ipe` under the package's name, else the
/// exposed modules; `root` names the project in the refusal of one that
/// builds nothing.
///
/// # Errors
/// [`CliError::ExposedModuleMissing`], the manifest-entry refusal of a
/// declared entry naming no module, [`CliError::EntryMissing`],
/// [`CliError::EntryEscapes`], [`CliError::SymlinkInSource`] and
/// [`CliError::NoDefaultEntry`], in that order; every refusal of `locate`.
pub fn entry_set(
    manifest: &ProjectManifest,
    root: &Path,
    locate: impl Fn(&ModulePath) -> Result<Located, CliError>,
) -> Result<EntrySet, CliError> {
    let mut library = Vec::with_capacity(manifest.exposed_modules.len());
    for name in &manifest.exposed_modules {
        library.push(exposed_module(&locate, name)?);
    }
    let mut programs = Vec::with_capacity(manifest.programs.len());
    for program in &manifest.programs {
        let module = parse_entry(&program.entry)
            .map_err(|refusal| CliError::manifest_entry_refused(&program.entry, &refusal))?;
        match locate(&module)? {
            Located::Found => programs.push(ResolvedEntry {
                name: program.name.clone(),
                module,
            }),
            Located::Missing => {
                return Err(CliError::EntryMissing {
                    entry: program.entry.clone(),
                });
            }
            Located::Link(path) => {
                return Err(CliError::EntryEscapes {
                    entry: program.entry.clone(),
                    path,
                });
            }
        }
    }
    if let Some(programs) = NonEmpty::from_vec(programs) {
        return Ok(EntrySet::Programs(programs));
    }
    let main = vec![DEFAULT_ENTRY.to_owned()];
    match locate(&main)? {
        Located::Found => {
            return Ok(EntrySet::Programs(NonEmpty {
                first: ResolvedEntry {
                    name: ProgramName::from(&manifest.name),
                    module: main,
                },
                rest: Vec::new(),
            }));
        }
        Located::Link(path) => return Err(CliError::SymlinkInSource { path }),
        Located::Missing => {}
    }
    NonEmpty::from_vec(library)
        .map(EntrySet::Library)
        .ok_or_else(|| CliError::NoDefaultEntry {
            root: root.to_path_buf(),
        })
}

/// The module path of the exposed module `name`, its file present where `locate` looks.
fn exposed_module(
    locate: &impl Fn(&ModulePath) -> Result<Located, CliError>,
    name: &str,
) -> Result<ModulePath, CliError> {
    let missing = || CliError::ExposedModuleMissing {
        module: name.to_owned(),
    };
    let file = ipe_diagnostics::ModuleFile::of(&name.split('.').collect::<Vec<_>>());
    let module = parse_entry(file.as_str()).map_err(|_| missing())?;
    match locate(&module)? {
        Located::Found => Ok(module),
        Located::Missing => Err(missing()),
        Located::Link(path) => Err(CliError::SymlinkInSource { path }),
    }
}

/// The module a file path below `src/` or `tests/` names, or `None` when it names none.
fn module_of(rel: &Path) -> Option<ModulePath> {
    let mut segments = Vec::new();
    for component in rel.components() {
        let Component::Normal(segment) = component else {
            return None;
        };
        segments.push(segment.to_str()?);
    }
    parse_entry(&segments.join("/")).ok()
}

/// Walk `module`'s file under `dir`, never following a link.
pub(crate) fn locate(dir: &HeldDir, module: &[String]) -> Result<Located, CliError> {
    let Some((leaf, parents)) = module.split_last() else {
        return Ok(Located::Missing);
    };
    let mut walked: Option<HeldDir> = None;
    for segment in parents {
        let here = walked.as_ref().unwrap_or(dir);
        let next = match here.child(OsStr::new(segment)) {
            Ok(Some(next)) => next,
            Ok(None) | Err(CliError::OutputRefused(OutputRefusal::NotADirectory(_))) => {
                return Ok(Located::Missing);
            }
            Err(CliError::OutputRefused(OutputRefusal::Symlink(link))) => {
                return Ok(Located::Link(link));
            }
            Err(other) => return Err(other),
        };
        walked = Some(next);
    }
    let here = walked.as_ref().unwrap_or(dir);
    let file = format!("{leaf}{MODULE_EXT}");
    let name = here.entry(OsStr::new(&file))?;
    Ok(match here.kind_of(&name)? {
        EntryKind::Other => Located::Found,
        EntryKind::Absent | EntryKind::Directory => Located::Missing,
        EntryKind::Symlink => Located::Link(here.path().join(file)),
    })
}

/// The project directory `arg` is spelled under: the parent of its last `src` or `tests`
/// component, or `None` when it has neither.
///
/// Lexical only.
fn suggested_root(arg: &Path) -> Option<PathBuf> {
    let mut root = None;
    let mut prefix = PathBuf::new();
    for component in arg.components() {
        if let Component::Normal(name) = component
            && (name == OsStr::new(SRC_DIR) || name == OsStr::new(TESTS_DIR))
        {
            root = Some(prefix.clone());
        }
        prefix.push(component);
    }
    root
}

/// The directory a build command should be pointed at instead of the file `arg`.
///
/// The lexical parent of a `package.ipe` argument, else the current
/// directory spelled `.`; computed from the spelling alone, never by opening
/// a directory above `arg`.
fn suggested_dir(arg: &Path) -> PathBuf {
    let parent = arg
        .file_name()
        .filter(|name| *name == OsStr::new(PACKAGE_IPE))
        .and_then(|_| arg.parent())
        .filter(|parent| !parent.as_os_str().is_empty());
    parent.map_or_else(|| PathBuf::from("."), Path::to_path_buf)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::ManifestHint;

    const MANIFEST: &str = "module Package exposing (package)\n\npackage =\n    { name = \"x\" }\n";
    const MODULE: &str = "module Main exposing (main)\n\nmain =\n    1\n";

    /// A scratch project directory, removed when dropped.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Self {
            let base = ipe_test_temp::temp_root()
                .canonicalize()
                .expect("canonical temp root");
            let dir = base.join(format!("ipe-project-root-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create scratch dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }

        fn write(&self, rel: &str, text: &str) {
            let path = self.0.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent dir");
            }
            fs::write(path, text).expect("write fixture file");
        }

        fn mkdir(&self, rel: &str) {
            fs::create_dir_all(self.0.join(rel)).expect("create fixture dir");
        }

        #[cfg(unix)]
        fn link(&self, target: &str, rel: &str) {
            let path = self.0.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("create parent dir");
            }
            std::os::unix::fs::symlink(self.0.join(target), path).expect("create symlink");
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn manifest_with(fields: &str) -> String {
        format!("module Package exposing (package)\n\npackage =\n    {{ name = \"x\"{fields} }}\n")
    }

    fn resolve(dir: &Path) -> Result<ProjectRoot, CliError> {
        ProjectRoot::resolve(RootArg::at(dir))
    }

    fn resolve_err(dir: &Path) -> CliError {
        resolve(dir).expect_err("the project must be refused")
    }

    /// A project with `package.ipe` and `src/Main.ipe`.
    fn app(tag: &str) -> Scratch {
        let s = Scratch::new(tag);
        s.write(PACKAGE_IPE, MANIFEST);
        s.write("src/Main.ipe", MODULE);
        s
    }

    fn file_arg(path: PathBuf) -> FileArg {
        FileArg { path }
    }

    // ── Refusals ──────────────────────────────────────────────────────────────

    #[test]
    fn a_directory_without_package_ipe_is_no_manifest_with_the_exact_text() {
        let s = Scratch::new("no-manifest");
        s.write("src/Main.ipe", MODULE);
        let err = resolve_err(s.path());
        assert!(
            matches!(&err, CliError::NoManifest { dir, hint: ManifestHint::Init } if dir == s.path())
        );
        assert_eq!(
            err.to_string(),
            format!(
                "error[IPE-E0004]: no package.ipe at {}; run `ipe init` there",
                s.path().display()
            )
        );
    }

    #[test]
    fn a_package_ipe_only_in_a_parent_directory_is_never_used() {
        let s = app("parent-manifest");
        s.write("inner/src/Main.ipe", MODULE);
        let inner = s.path().join("inner");
        let err = resolve_err(&inner);
        assert!(matches!(&err, CliError::NoManifest { dir, .. } if *dir == inner));
        assert!(err.to_string().contains("IPE-E0004"));
    }

    /// The refusal `ipe <verb> <arg>` from `cwd` resolves to.
    fn refusal_of(cwd: &Path, arg: &str) -> CliError {
        let (root, file) = RootArg::of(cwd, Some(Path::new(arg)));
        assert!(file.is_none(), "{arg} must be read as a directory argument");
        resolve_err(root.dir())
    }

    /// A project's `tests/` or `src/` named as the directory argument is still
    /// refused (it holds no manifest), but the remedy names the project to run
    /// ipe from, never `ipe init`, which would nest a second project inside it.
    #[test]
    fn a_tests_dir_argument_is_refused_with_the_project_remedy() {
        let s = app("source-dir-arg");
        s.write("tests/Main.ipe", MODULE);
        for (arg, source) in [("tests", "tests"), ("src", "src"), ("./tests/", "tests")] {
            let err = refusal_of(s.path(), arg);
            let project = s.path().to_path_buf();
            assert!(
                matches!(
                    &err,
                    CliError::NoManifest { dir, hint: ManifestHint::SourceDirOf { project: p } }
                        if *dir == s.path().join(source) && *p == project
                ),
                "{arg}: {err:?}"
            );
            let dir = s.path().join(source);
            assert_eq!(
                err.to_string(),
                format!(
                    "error[IPE-E0004]: {} is a project's source directory, not a project; run ipe from {}, or name a module file such as {}/Main.ipe",
                    dir.display(),
                    project.display(),
                    dir.display()
                ),
                "{arg}"
            );
            assert!(!err.to_string().contains("ipe init"), "{arg}: {err}");
        }
    }

    /// A manifest-less directory spelled as nothing a project holds keeps the
    /// `ipe init` remedy.
    #[test]
    fn an_unrelated_empty_dir_keeps_the_init_remedy() {
        let s = app("unrelated-dir-arg");
        s.mkdir("app");
        let err = refusal_of(s.path(), "app");
        assert!(
            matches!(
                &err,
                CliError::NoManifest {
                    hint: ManifestHint::Init,
                    ..
                }
            ),
            "{err:?}"
        );
        assert!(err.to_string().ends_with("run `ipe init` there"), "{err}");
        for spelled in ["x/tests/..", "x/tests.d", "x/Tests/Main", "x/src/Main.ipe"] {
            assert_eq!(
                ManifestHint::of(Path::new(spelled)),
                ManifestHint::Init,
                "{spelled}"
            );
        }
    }

    /// The hint reads the spelling alone: a `tests` directory whose parent holds
    /// no `package.ipe` still gets the source-directory remedy, and is still
    /// refused. No directory above the argument is opened or loaded.
    #[test]
    fn the_hint_never_reads_above() {
        let s = Scratch::new("hint-spelling-only");
        s.write("tests/Main.ipe", MODULE);
        let err = refusal_of(s.path(), "tests");
        assert!(
            matches!(
                &err,
                CliError::NoManifest { hint: ManifestHint::SourceDirOf { project }, .. }
                    if project == s.path()
            ),
            "{err:?}"
        );
        assert_eq!(
            ManifestHint::of(Path::new("tests")),
            ManifestHint::SourceDirOf {
                project: PathBuf::from(".")
            }
        );
    }

    #[test]
    fn a_legacy_ipe_toml_keeps_its_hint_and_is_still_refused() {
        let s = Scratch::new("legacy-toml");
        s.write(IPE_TOML, "[package]\nname = \"x\"\n");
        s.write("src/Main.ipe", MODULE);
        let err = resolve_err(s.path());
        assert_eq!(
            err.to_string(),
            CliError::ProjectRefused(text::msg::legacy_toml_hint()).to_string()
        );
    }

    #[test]
    fn a_project_without_src_is_no_src_dir() {
        let s = Scratch::new("no-src");
        s.write(PACKAGE_IPE, MANIFEST);
        let err = resolve_err(s.path());
        assert!(matches!(&err, CliError::NoSrcDir { root } if root == s.path()));
        assert!(err.to_string().contains("IPE-E0005"));
    }

    #[test]
    fn a_src_that_is_a_file_is_no_src_dir() {
        let s = Scratch::new("src-file");
        s.write(PACKAGE_IPE, MANIFEST);
        s.write(SRC_DIR, "not a directory");
        assert!(matches!(resolve_err(s.path()), CliError::NoSrcDir { .. }));
    }

    #[cfg(unix)]
    #[test]
    fn a_src_that_is_a_symlink_is_no_src_dir() {
        let s = Scratch::new("src-link");
        s.write(PACKAGE_IPE, MANIFEST);
        s.write("real/Main.ipe", MODULE);
        s.link("real", SRC_DIR);
        let err = resolve_err(s.path());
        assert!(matches!(&err, CliError::NoSrcDir { .. }));
        assert!(err.to_string().contains("IPE-E0005"));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_package_ipe_is_refused() {
        let s = Scratch::new("manifest-link");
        s.write("elsewhere/package.ipe", MANIFEST);
        s.write("src/Main.ipe", MODULE);
        s.link("elsewhere/package.ipe", PACKAGE_IPE);
        let err = resolve_err(s.path());
        assert!(
            matches!(&err, CliError::SymlinkInSource { path } if *path == s.path().join(PACKAGE_IPE))
        );
        assert!(err.to_string().contains("IPE-E0010"));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_tests_directory_is_refused() {
        let s = app("tests-link");
        s.mkdir("elsewhere");
        s.link("elsewhere", TESTS_DIR);
        assert!(matches!(
            resolve_err(s.path()),
            CliError::SymlinkInSource { path } if path == s.path().join(TESTS_DIR)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_default_main_is_refused() {
        let s = Scratch::new("main-link");
        s.write(PACKAGE_IPE, MANIFEST);
        s.write("elsewhere/Main.ipe", MODULE);
        s.link("elsewhere/Main.ipe", "src/Main.ipe");
        assert!(matches!(
            resolve_err(s.path()),
            CliError::SymlinkInSource { path } if path == s.path().join("src/Main.ipe")
        ));
    }

    #[test]
    fn a_declared_entry_that_is_missing_is_named() {
        let s = Scratch::new("entry-missing");
        s.write(
            PACKAGE_IPE,
            &manifest_with(", programs = [ { name = \"cli\", entry = \"Cli/Main.ipe\" } ]"),
        );
        s.write("src/Main.ipe", MODULE);
        let err = resolve_err(s.path());
        assert!(matches!(&err, CliError::EntryMissing { entry } if entry == "Cli/Main.ipe"));
        let shown = err.to_string();
        assert!(shown.contains("IPE-E0006"));
        assert!(shown.contains("\"Cli/Main.ipe\""));
    }

    #[cfg(unix)]
    #[test]
    fn a_declared_entry_through_a_symlink_escapes() {
        let s = Scratch::new("entry-link");
        s.write(
            PACKAGE_IPE,
            &manifest_with(", programs = [ { name = \"cli\", entry = \"Cli/Main.ipe\" } ]"),
        );
        s.mkdir(SRC_DIR);
        s.write("outside/Main.ipe", MODULE);
        s.link("outside", "src/Cli");
        let err = resolve_err(s.path());
        assert!(matches!(
            &err,
            CliError::EntryEscapes { entry, path }
                if entry == "Cli/Main.ipe" && *path == s.path().join("src/Cli")
        ));
        assert!(err.to_string().contains("IPE-E0008"));
    }

    #[test]
    fn a_project_naming_no_entry_names_both_fixes() {
        let s = Scratch::new("no-default-entry");
        s.write(PACKAGE_IPE, MANIFEST);
        s.mkdir(TESTS_DIR);
        s.write("src/Other.ipe", MODULE);
        let err = resolve_err(s.path());
        assert!(matches!(&err, CliError::NoDefaultEntry { root } if root == s.path()));
        let shown = err.to_string();
        assert!(shown.contains("IPE-E0007"));
        assert!(shown.contains("src/Main.ipe"));
        assert!(shown.contains("programs = ["));
    }

    #[test]
    fn an_exposed_module_that_is_missing_is_named() {
        let s = Scratch::new("exposed-missing");
        s.write(
            PACKAGE_IPE,
            &manifest_with(", exposedModules = [ \"Shapes\", \"Geo.Point\" ]"),
        );
        s.write("src/Shapes.ipe", MODULE);
        let err = resolve_err(s.path());
        assert!(matches!(&err, CliError::ExposedModuleMissing { module } if module == "Geo.Point"));
        assert!(err.to_string().contains("IPE-E0009"));
    }

    #[test]
    fn a_source_root_other_than_src_is_refused_with_the_teaching_hint() {
        let s = app("source-root");
        s.write(PACKAGE_IPE, &manifest_with(", sourceRoot = \"app\""));
        s.write("app/Main.ipe", MODULE);
        let err = resolve_err(s.path());
        assert_eq!(
            err.to_string(),
            CliError::ProjectRefused(text::msg::package_manifest_source_root_removed()).to_string()
        );
        assert!(matches!(err, CliError::ProjectRefused(_)), "{err:?}");
        assert!(err.to_string().contains("must live in `src/`"));
    }

    #[test]
    fn each_project_refusal_renders_the_code_the_diagnostics_table_defines() {
        let p = PathBuf::from("/p");
        let cases = [
            (CliError::no_manifest(p.clone()), ipe_diagnostics::IPE_E0004),
            (
                CliError::NoSrcDir { root: p.clone() },
                ipe_diagnostics::IPE_E0005,
            ),
            (
                CliError::EntryMissing {
                    entry: "Cli/Main.ipe".to_owned(),
                },
                ipe_diagnostics::IPE_E0006,
            ),
            (
                CliError::NoDefaultEntry { root: p.clone() },
                ipe_diagnostics::IPE_E0007,
            ),
            (
                CliError::EntryEscapes {
                    entry: "Cli/Main.ipe".to_owned(),
                    path: p.join("src/Cli"),
                },
                ipe_diagnostics::IPE_E0008,
            ),
            (
                CliError::ExposedModuleMissing {
                    module: "Shapes".to_owned(),
                },
                ipe_diagnostics::IPE_E0009,
            ),
            (
                CliError::SymlinkInSource {
                    path: p.join("src/Main.ipe"),
                },
                ipe_diagnostics::IPE_E0010,
            ),
            (
                CliError::FileOutsideRoot {
                    arg: p.join("other/Main.ipe"),
                    root: Some(p.clone()),
                },
                ipe_diagnostics::IPE_E0011,
            ),
            (
                CliError::DirectoryExpected {
                    verb: Verb::DEV_BUILD,
                    arg: p.join("src/Main.ipe"),
                    parent: PathBuf::from("."),
                },
                ipe_diagnostics::IPE_E0012,
            ),
            (
                CliError::TestsModuleShadowed {
                    test_file: p.join("tests/Util.ipe"),
                    src_file: p.join("src/Util.ipe"),
                },
                ipe_diagnostics::IPE_E0015,
            ),
        ];
        for (err, code) in cases {
            let shown = err.to_string();
            assert!(
                shown.starts_with(&format!("error[{}]: ", code.as_str())),
                "{shown}"
            );
        }
    }

    // ── A directory argument ──────────────────────────────────────────────────

    fn dir_only(cwd: &Path, arg: &str) -> Result<RootArg, CliError> {
        RootArg::dir_only(cwd, Some(Path::new(arg)), Verb::DEV_BUILD)
    }

    #[test]
    fn no_argument_is_the_current_directory() {
        let s = app("dir-only-none");
        let arg = RootArg::dir_only(s.path(), None, Verb::RELEASE_BUILD).expect("cwd");
        assert_eq!(arg.dir, s.path());
    }

    #[test]
    fn a_directory_argument_is_that_directory() {
        let s = app("dir-only-dir");
        s.mkdir("inner");
        assert_eq!(
            dir_only(s.path(), ".").expect("dot").dir,
            s.path().join(".")
        );
        assert_eq!(
            dir_only(s.path(), "inner").expect("inner").dir,
            s.path().join("inner")
        );
    }

    #[test]
    fn an_absent_argument_is_left_for_the_resolve_to_refuse() {
        let s = Scratch::new("dir-only-absent");
        let arg = dir_only(s.path(), "nowhere").expect("an absent path is a directory to resolve");
        assert_eq!(arg.dir, s.path().join("nowhere"));
        assert!(matches!(
            ProjectRoot::resolve(arg),
            Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn a_module_file_is_refused_with_the_exact_text() {
        let s = app("dir-only-file");
        for verb in Verb::ALL {
            let err = RootArg::dir_only(s.path(), Some(Path::new("src/Main.ipe")), verb)
                .expect_err("a file is refused");
            assert!(
                matches!(&err, CliError::DirectoryExpected { parent, .. } if parent == Path::new("."))
            );
            assert_eq!(
                err.to_string(),
                format!(
                    "error[IPE-E0012]: `src/Main.ipe` is a file; `ipe {0}` takes a project \
                     directory. Pass the directory instead: `ipe {0} .`",
                    verb.name()
                )
            );
        }
    }

    #[test]
    fn a_package_ipe_argument_suggests_its_directory() {
        let s = Scratch::new("dir-only-manifest");
        s.write("app/package.ipe", MANIFEST);
        s.write("app/src/Main.ipe", MODULE);
        s.write(PACKAGE_IPE, MANIFEST);
        let nested = dir_only(s.path(), "app/package.ipe").expect_err("refused");
        assert_eq!(
            nested.to_string(),
            "error[IPE-E0012]: `app/package.ipe` is a file; `ipe dev build` takes a project \
             directory. Pass the directory instead: `ipe dev build app`"
        );
        let here = dir_only(s.path(), "package.ipe").expect_err("refused");
        assert!(
            matches!(&here, CliError::DirectoryExpected { parent, .. } if parent == Path::new("."))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_argument_is_refused_without_being_opened() {
        let s = Scratch::new("dir-only-fifo");
        let fifo = s.path().join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo failed");
        let cwd = s.path().to_path_buf();
        let (send, recv) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .spawn(move || {
                let _ = send.send(dir_only(&cwd, "pipe").map(|_| ()));
            })
            .expect("spawn the judging thread");
        let judged = recv
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the argument is judged without opening the FIFO");
        assert!(matches!(judged, Err(CliError::DirectoryExpected { .. })));
    }

    #[test]
    fn a_file_outside_src_and_tests_is_refused_with_no_directory_to_change_into() {
        let s = app("outside-root");
        s.write("other/Thing.ipe", MODULE);
        let root = resolve(s.path()).expect("project resolves");
        let arg = s.path().join("other/Thing.ipe");
        let err = root
            .target(&file_arg(arg.clone()), WholeProject::ProgramsAndTests)
            .expect_err("refused");
        assert!(matches!(
            &err,
            CliError::FileOutsideRoot { arg: a, root: None } if *a == arg
        ));
        assert!(err.to_string().contains("IPE-E0011"));
        assert!(!err.to_string().contains("cd into"), "{err}");
    }

    #[test]
    fn a_refused_file_of_this_project_never_says_to_cd_into_it() {
        let s = app("same-root");
        s.write("src/notes.txt", "notes");
        let root = resolve(s.path()).expect("project resolves");
        for arg in ["nope.ipe", "src/notes.txt"] {
            let err = root
                .target(
                    &file_arg(s.path().join(arg)),
                    WholeProject::ProgramsAndTests,
                )
                .expect_err("refused");
            assert!(
                matches!(&err, CliError::FileOutsideRoot { root: None, .. }),
                "{arg}: {err:?}"
            );
        }
    }

    #[test]
    fn a_file_under_src_naming_no_module_is_refused() {
        let s = app("no-module");
        s.write("src/notes.txt", "notes");
        let root = resolve(s.path()).expect("project resolves");
        let err = root
            .target(
                &file_arg(s.path().join("src/notes.txt")),
                WholeProject::ProgramsAndTests,
            )
            .expect_err("refused");
        assert!(matches!(err, CliError::FileOutsideRoot { .. }));
    }

    #[test]
    fn a_file_of_a_nested_project_suggests_that_project() {
        let s = app("nested");
        s.write("vendor/pkg/package.ipe", MANIFEST);
        s.write("vendor/pkg/src/Lib.ipe", MODULE);
        let root = resolve(s.path()).expect("project resolves");
        let err = root
            .target(
                &file_arg(s.path().join("vendor/pkg/src/Lib.ipe")),
                WholeProject::ProgramsAndTests,
            )
            .expect_err("refused");
        assert!(matches!(
            &err,
            CliError::FileOutsideRoot { root: Some(root), .. }
                if *root == s.path().join("vendor/pkg")
        ));
        assert!(
            err.to_string()
                .contains(&s.path().join("vendor/pkg").display().to_string())
        );
    }

    #[test]
    fn a_file_in_another_directory_is_refused() {
        let s = app("elsewhere-root");
        let other = Scratch::new("elsewhere-other");
        other.write("src/Main.ipe", MODULE);
        let root = resolve(s.path()).expect("project resolves");
        let err = root
            .target(
                &file_arg(other.path().join("src/Main.ipe")),
                WholeProject::ProgramsAndTests,
            )
            .expect_err("refused");
        assert!(matches!(
            err,
            CliError::FileOutsideRoot { root: Some(root), .. } if root == other.path()
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_argument_through_a_symlinked_directory_is_refused() {
        let s = app("arg-link");
        s.write("real/Util.ipe", MODULE);
        s.link("real", "src/Lib");
        let root = resolve(s.path()).expect("project resolves");
        let err = root
            .target(
                &file_arg(s.path().join("src/Lib/Util.ipe")),
                WholeProject::ProgramsAndTests,
            )
            .expect_err("refused");
        assert!(matches!(
            err,
            CliError::SymlinkInSource { path } if path == s.path().join("src/Lib")
        ));
    }

    #[test]
    fn a_missing_file_under_src_is_not_found() {
        let s = app("arg-missing");
        let root = resolve(s.path()).expect("project resolves");
        let err = root
            .target(
                &file_arg(s.path().join("src/Gone.ipe")),
                WholeProject::ProgramsAndTests,
            )
            .expect_err("refused");
        assert!(
            matches!(err, CliError::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
        );
    }

    // ── Accepted neighbours ───────────────────────────────────────────────────

    #[test]
    fn a_project_with_src_main_builds_main_under_its_name() {
        let s = app("default-main");
        let root = resolve(s.path()).expect("project resolves");
        let programs = programs_of(&root);
        let main = programs.first();
        assert_eq!(main.name().as_str(), "x");
        assert_eq!(main.module(), ["Main".to_owned()]);
        assert_eq!(programs.iter().count(), 1);
        assert_eq!(root.path(), s.path());
        assert_eq!(root.manifest().name, "x");
    }

    #[test]
    fn declared_programs_resolve_in_order() {
        let s = Scratch::new("programs");
        s.write(
            PACKAGE_IPE,
            &manifest_with(
                ", programs = [ { name = \"web\", entry = \"Main.ipe\" }, { name = \"cli\", entry = \"Cli/Main.ipe\" } ]",
            ),
        );
        s.write("src/Main.ipe", MODULE);
        s.write("src/Cli/Main.ipe", MODULE);
        let root = resolve(s.path()).expect("project resolves");
        let programs = programs_of(&root);
        let seen: Vec<(&str, &[String])> = programs
            .iter()
            .map(|p| (p.name().as_str(), p.module()))
            .collect();
        assert_eq!(
            seen,
            [
                ("web", &["Main".to_owned()][..]),
                ("cli", &["Cli".to_owned(), "Main".to_owned()][..]),
            ]
        );
    }

    #[test]
    fn a_library_resolves_its_exposed_modules() {
        let s = Scratch::new("library");
        s.write(
            PACKAGE_IPE,
            &manifest_with(", exposedModules = [ \"Shapes\", \"Geo.Point\" ]"),
        );
        s.write("src/Shapes.ipe", MODULE);
        s.write("src/Geo/Point.ipe", MODULE);
        let root = resolve(s.path()).expect("project resolves");
        let modules = library_of(&root);
        let seen: Vec<&ModulePath> = modules.iter().collect();
        assert_eq!(
            seen,
            [
                &vec!["Shapes".to_owned()],
                &vec!["Geo".to_owned(), "Point".to_owned()]
            ]
        );
    }

    #[test]
    fn a_src_file_argument_names_its_own_module() {
        let s = app("src-arg");
        s.write("src/Other.ipe", MODULE);
        let root = resolve(s.path()).expect("project resolves");
        let target = root
            .target(
                &file_arg(s.path().join("src/Other.ipe")),
                WholeProject::ProgramsAndTests,
            )
            .expect("accepted");
        assert!(matches!(
            target,
            AnalysisTarget::Module { dir: SourceDir::Src, module, .. } if module == ["Other"]
        ));
    }

    #[test]
    fn a_tests_file_argument_is_analysed_from_tests() {
        let s = app("tests-arg");
        s.write("tests/Suite/MainTest.ipe", MODULE);
        let root = resolve(s.path()).expect("project resolves");
        let target = root
            .target(
                &file_arg(s.path().join("tests/Suite/MainTest.ipe")),
                WholeProject::ProgramsAndTests,
            )
            .expect("accepted");
        assert!(matches!(
            target,
            AnalysisTarget::Module { dir: SourceDir::Tests, module, .. }
                if module == ["Suite", "MainTest"]
        ));
    }

    #[test]
    fn the_package_ipe_argument_names_the_whole_project() {
        let s = app("manifest-arg");
        let root = resolve(s.path()).expect("project resolves");
        let target = root
            .target(
                &file_arg(s.path().join(PACKAGE_IPE)),
                WholeProject::ProgramsAndTests,
            )
            .expect("accepted");
        assert!(matches!(
            target,
            AnalysisTarget::Project {
                whole: WholeProject::ProgramsAndTests,
                ..
            }
        ));
    }

    #[test]
    fn a_relative_file_argument_is_judged_against_the_current_directory() {
        let s = app("relative-arg");
        s.write("src/Other.ipe", MODULE);
        let (root_arg, file) = RootArg::of(s.path(), Some(Path::new("src/Other.ipe")));
        assert_eq!(root_arg.dir(), s.path());
        let file = file.expect("a file argument");
        assert_eq!(file.path(), s.path().join("src/Other.ipe"));
        let root = ProjectRoot::resolve(root_arg).expect("project resolves");
        assert!(matches!(
            root.target(&file, WholeProject::ProgramsAndTests)
                .expect("accepted"),
            AnalysisTarget::Module {
                dir: SourceDir::Src,
                ..
            }
        ));
    }

    #[test]
    fn a_directory_argument_is_the_root_itself() {
        let s = Scratch::new("dir-arg");
        s.write("app/package.ipe", MANIFEST);
        s.write("app/src/Main.ipe", MODULE);
        let (root_arg, file) = RootArg::of(s.path(), Some(Path::new("app")));
        assert!(file.is_none());
        assert_eq!(root_arg.dir(), s.path().join("app"));
        assert!(ProjectRoot::resolve(root_arg).is_ok());
        let (cwd_arg, none) = RootArg::of(s.path(), None);
        assert!(none.is_none());
        assert_eq!(cwd_arg.dir(), s.path());
    }

    #[test]
    fn non_empty_refuses_an_empty_vector() {
        assert!(NonEmpty::<u8>::from_vec(Vec::new()).is_none());
        let one = NonEmpty::from_vec(vec![1_u8, 2]).expect("non-empty");
        assert_eq!(one.iter().copied().collect::<Vec<_>>(), [1, 2]);
    }

    fn programs_of(root: &ProjectRoot) -> &NonEmpty<ResolvedEntry> {
        match root.entries() {
            EntrySet::Programs(programs) => Some(programs),
            EntrySet::Library(_) => None,
        }
        .expect("the project builds programs")
    }

    fn library_of(root: &ProjectRoot) -> &NonEmpty<ModulePath> {
        match root.entries() {
            EntrySet::Library(modules) => Some(modules),
            EntrySet::Programs(_) => None,
        }
        .expect("the project is a library")
    }

    // ── FFI cache ─────────────────────────────────────────────────────────────

    /// The FFI cache path below `root`, one component at a time, as the loader opens it.
    fn cache_below(root: &Path) -> PathBuf {
        let mut cache = root.to_path_buf();
        cache.extend(ipe_ffi::driver::FFI_CACHE_COMPONENTS);
        cache
    }

    /// The text of the trust refusal `result` carries, if any.
    fn trust_message(result: Result<Option<TrustedCache>, CliError>) -> Option<text::Message> {
        match result {
            Err(CliError::TrustRefused(refusal)) => Some(refusal.message()),
            _ => None,
        }
    }

    #[test]
    fn an_absent_cache_dir_is_no_cache() {
        let s = app("cache-absent");
        let root = resolve(s.path()).expect("resolves");
        let cache = root.cache_dir().expect("an absent cache is not an error");
        assert!(cache.is_none());
    }

    /// A project whose FFI cache levels are each created with `mode`; returns the cache path.
    #[cfg(unix)]
    fn app_with_cache(tag: &str, mode: u32) -> (Scratch, PathBuf) {
        use std::os::unix::fs::PermissionsExt as _;
        let s = app(tag);
        let mut level = s.path().to_path_buf();
        for component in ipe_ffi::driver::FFI_CACHE_COMPONENTS {
            level.push(component);
            fs::create_dir_all(&level).expect("create cache level");
            fs::set_permissions(&level, fs::Permissions::from_mode(mode)).expect("chmod");
        }
        (s, level)
    }

    #[cfg(unix)]
    #[test]
    fn a_private_cache_dir_is_held() {
        let (s, cache) = app_with_cache("cache-private", 0o700);
        assert_eq!(cache, cache_below(s.path()));
        let root = resolve(s.path()).expect("resolves");
        let held = root
            .cache_dir()
            .expect("a 0700 invoker-owned cache is trusted");
        assert_eq!(held.as_ref().map(TrustedCache::path), Some(cache.as_path()));
    }

    #[cfg(unix)]
    #[test]
    fn a_cache_dir_another_user_can_write_is_untrusted() {
        use std::os::unix::fs::PermissionsExt as _;
        let (s, _) = app_with_cache("cache-world", 0o700);
        let shared = s.path().join(".ipe/cache");
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o702)).expect("chmod");
        let root = resolve(s.path()).expect("resolves");
        assert_eq!(
            trust_message(root.cache_dir()),
            Some(text::msg::ffi_cache_untrusted(&shared.display()))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_linked_cache_component_escapes() {
        let (s, _) = app_with_cache("cache-link", 0o700);
        fs::rename(s.path().join(".ipe/cache"), s.path().join("elsewhere")).expect("move level");
        s.link("elsewhere", ".ipe/cache");
        let root = resolve(s.path()).expect("resolves");
        assert_eq!(
            trust_message(root.cache_dir()),
            Some(text::msg::ffi_cache_escapes(
                &s.path().join(".ipe/cache").display()
            ))
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_cache_component_that_is_a_file_escapes() {
        let s = app("cache-file");
        s.mkdir(".ipe");
        s.write(".ipe/cache", "");
        let root = resolve(s.path()).expect("resolves");
        assert_eq!(
            trust_message(root.cache_dir()),
            Some(text::msg::ffi_cache_escapes(
                &s.path().join(".ipe/cache").display()
            ))
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_cache_dir_is_the_resolved_roots_not_the_paths() {
        let (s, cache) = app_with_cache("cache-moved", 0o700);
        let root = resolve(s.path()).expect("resolves");
        let moved = s.path().with_extension("moved");
        let _ = fs::remove_dir_all(&moved);
        fs::rename(s.path(), &moved).expect("move the root away");
        fs::create_dir_all(s.path()).expect("recreate the root path");
        std::os::unix::fs::symlink(moved.join(".ipe"), s.path().join(".ipe"))
            .expect("plant a link at the old path");
        let held = root.cache_dir().expect("the held root is unchanged");
        let _ = fs::remove_dir_all(&moved);
        assert_eq!(held.as_ref().map(TrustedCache::path), Some(cache.as_path()));
    }

    /// Off Unix the witness has no constructor: an existing cache is refused, never held.
    #[cfg(all(not(unix), not(target_arch = "wasm32")))]
    #[test]
    fn an_existing_cache_dir_is_unverifiable() {
        let s = app("cache-unverifiable");
        let cache = cache_below(s.path());
        fs::create_dir_all(&cache).expect("create cache");
        let root = resolve(s.path()).expect("resolves");
        assert_eq!(
            trust_message(root.cache_dir()),
            Some(text::msg::ffi_cache_unverifiable(&cache.display()))
        );
    }
}
