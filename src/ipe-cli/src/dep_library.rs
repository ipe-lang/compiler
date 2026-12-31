//! The `depPath` libraries a project compiles against, resolved once through held directory handles.
//!
//! [`resolve`] is the only reader. An index or git dependency is refused by
//! name before any directory is opened: neither is compiled yet. Each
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
//! declared package, it builds its exposed modules (no program), it declares
//! no dependency of its own and no Rust crate. The library directory must be
//! neither the project's own, nor inside the project's `src/` or `tests/`,
//! nor hold the project inside its `src/`, nor be named by two declarations,
//! so no file is read as two modules.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::Metadata;
use std::path::{Path, PathBuf};

use crate::CliError;
use crate::api_surface::ModulePath;
use crate::dep_path::DepPath;
use crate::io_bounded::MANIFEST_CAP;
use crate::output_dir::OutputRefusal;
use crate::output_dir::held::{DirId, EntryKind, HeldDir};
use crate::owner_trust::Breach;
use crate::package_manifest::{PACKAGE_IPE, parse_package_manifest_source};
use crate::package_name::PackageName;
use crate::project::IpeDep;
use crate::project_root::{EntrySet, ProjectRoot, SRC_DIR, entry_set, locate};
use crate::text;

/// The most directories walked up from one directory to prove where it lies.
///
/// A path holds at most a few thousand components on every supported host, so
/// a chain longer than this is refused rather than walked without end.
pub const MAX_ANCESTRY: usize = 4096;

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
    /// The library declares dependencies of its own.
    HasDependencies,
    /// The library declares Rust crates or a wrapper.
    Native,
    /// The library's manifest names a `sourceRoot`.
    SourceRoot,
    /// The library directory holds no `src/` directory.
    NoSrc(PathBuf),
    /// Two files are the same module path.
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
}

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
        }
    }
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
    src: DirId,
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
/// [`CliError::DependencyNotCompiled`] for the first index or git dependency,
/// before any directory is opened; [`CliError::DependencyRefused`] for the
/// first `depPath` library that breaks a rule of this module; every refusal of
/// the library manifest's parse and of [`entry_set`] over the library's
/// `src/`; [`CliError::Io`] on another failure.
pub fn resolve(root: &ProjectRoot) -> Result<Vec<DepLibrary>, CliError> {
    let declared = root.manifest().declared();
    let mut paths: Vec<(&PackageName, &DepPath)> = Vec::with_capacity(declared.len());
    for (name, dep) in declared.iter() {
        match dep {
            IpeDep::Path(path) => paths.push((name, path)),
            IpeDep::Index(_) | IpeDep::Git { .. } => {
                return Err(CliError::DependencyNotCompiled {
                    name: name.clone(),
                    kind: dep.kind(),
                });
            }
        }
    }
    let Some(&(first, _)) = paths.first() else {
        return Ok(Vec::new());
    };
    let trust = DepTrust::current(first)?;
    let own = OwnIds {
        root: root.held_dir().id()?,
        src: root.src().id()?,
        tests: root.tests().map(HeldDir::id).transpose()?,
        ancestry: ancestry(root.held_dir(), first)?,
    };
    let mut opened = Vec::with_capacity(paths.len());
    for (name, path) in paths {
        opened.push(open(root, &own, name, path, trust)?);
    }
    refuse_overlaps(&own, &opened)?;
    Ok(opened.into_iter().map(|opened| opened.library).collect())
}

/// Open and admit the library dependency `name` declares at `path`.
fn open(
    root: &ProjectRoot,
    own: &OwnIds,
    name: &PackageName,
    path: &DepPath,
    trust: DepTrust,
) -> Result<Opened, CliError> {
    let shown = root.path().join(path.as_str());
    let mut walked: Option<HeldDir> = None;
    let mut components = path.as_str().split('/').peekable();
    while let Some(component) = components.next() {
        let from = walked.as_ref().unwrap_or_else(|| root.held_dir());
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
                found: manifest.name.clone(),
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
            .any(|id| *id == own.src || Some(*id) == own.tests)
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

    /// An index dependency beside a usable `depPath` is refused by name, before any directory is opened.
    #[test]
    fn an_index_dependency_is_refused_before_the_path_is_walked() {
        let tree = SourceTree::main(MAIN)
            .field("dependencies = [ depPath \"s-lib\" \"absent\", dep \"t-lib\" \"^1.0\" ]");
        let (_scratch, libraries) = resolved(&tree);
        assert!(
            matches!(&libraries, Err(CliError::DependencyNotCompiled { name, .. }) if name.as_str() == "t-lib"),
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
