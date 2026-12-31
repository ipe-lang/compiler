//! The confined watcher's typed scope (INV-4, H18).
//!
//! `ipe dev watch` must observe only a strict, typed allowlist. For a package:
//! `package.ipe`, the entry point's directory (watched recursively), and
//! `tests/` if present — never `target/`, `.git/`, `node_modules/`, or any
//! generated output directory, whose churn would self-trigger a rebuild loop.
//! A package also watches each dependency library it compiles: the library's
//! `package.ipe` and the sources under its `src/`, each event confined to that
//! library's own directory.
//! For a loose file: the entry's import closure only — its directory and the
//! closure's module directories, each watched non-recursively. No directory
//! is walked here: the source files a scope counts are the ones the caller's
//! own bounded module discovery found.
//!
//! The two hazards this module forecloses (design doc H18):
//! - a symlink resolving OUTSIDE the project root must never be watched
//!   (path-traversal foreclosure);
//! - the watched-path count must be bounded (a `DoS` guard against a
//!   pathological tree).
//!
//! Both are enforced by construction: [`WatchedPath`] has exactly one
//! constructor ([`WatchedPath::confine`]), and it is the ONLY way to obtain a
//! value of the type — a path that fails canonicalisation or resolves
//! outside the root is simply not representable as a `WatchedPath` (parse,
//! don't validate).

use std::collections::BTreeSet;
use std::path::{Component, Path, PathBuf};

/// The source-extension this project's `.ipe` modules use. Kept as a single
/// named constant so a future rename only touches one place.
pub const SOURCE_EXTENSION: &str = "ipe";

/// The generated / vendor directories a confined watch must never observe —
/// watching them would self-trigger a rebuild loop (the watcher's own output
/// changing the input it watches).
///
/// The `ipe` CLI owns the project layout; its build fails unless this list
/// holds the cache namespace, the build cache and the default output directory.
pub const EXCLUDED_DIR_NAMES: &[&str] = &[
    "target",
    ".git",
    "node_modules",
    "dist",
    // The project-local incremental state directory the design doc reserves
    // (`.ipe/lowered/`, `.ipe/source.hash`) and its build-cache sibling.
    ".ipe",
    ".ipe-cache",
    // Generated build output directories a `ipe dev build`/`ipe dev watch` produces.
    "out",
];

/// A filesystem path proven, by construction, to be canonical and
/// project-root-confined.
///
/// There is no way to construct a value of this type that escapes the root
/// — `confine` is the only constructor, and it rejects (rather than
/// silently clamping) anything that doesn't resolve inside the root,
/// including a symlink that points outside it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WatchedPath {
    /// The canonical path itself.
    path: PathBuf,
    /// The canonical project root `path` is confined to — kept so exclusion
    /// is judged only on the components BELOW it.
    root: PathBuf,
}

impl WatchedPath {
    /// Canonicalise `candidate` (resolving symlinks) and confine it to
    /// `root` (itself canonicalised first). Returns `None` — never a
    /// panic, never a clamped/truncated path — when:
    /// - `candidate` (or `root`) cannot be canonicalised (e.g. it doesn't
    ///   exist, a broken symlink, a permission error), or
    /// - the canonicalised path does not lie inside the canonicalised root
    ///   (the symlink-escape case H18 names explicitly).
    #[must_use]
    pub fn confine(root: &Path, candidate: &Path) -> Option<Self> {
        let canon_root = std::fs::canonicalize(root).ok()?;
        let canon_candidate = std::fs::canonicalize(candidate).ok()?;
        if canon_candidate.starts_with(&canon_root) {
            Some(Self {
                path: canon_candidate,
                root: canon_root,
            })
        } else {
            None
        }
    }

    /// Confine a path that no longer exists on disk (a delete event).
    ///
    /// When a file is deleted, `confine` cannot canonicalise it (the path is
    /// gone). This constructor canonicalises the PARENT (which typically still
    /// exists), re-joins the raw `file_name`, and applies the FULL
    /// `starts_with(canon_root)` confinement gate to the REJOINED path — not
    /// just to the parent. A file whose parent canonicalises outside the root,
    /// or whose `file_name` is missing, yields `None`.
    ///
    /// The `file_name` component is taken from `candidate` as-is. It must not
    /// contain path separators (which `file_name()` already prevents — it
    /// returns the last component only), so the rejoined path has exactly the
    /// depth of the canonicalised parent plus one leaf, with no escape vector.
    #[must_use]
    pub fn confine_deleted(root: &Path, candidate: &Path) -> Option<Self> {
        let canon_root = std::fs::canonicalize(root).ok()?;
        let parent = candidate.parent()?;
        let parent_canon = std::fs::canonicalize(parent).ok()?;
        let file_name = candidate.file_name()?;
        let rejoined = parent_canon.join(file_name);
        if rejoined.starts_with(&canon_root) {
            Some(Self {
                path: rejoined,
                root: canon_root,
            })
        } else {
            None
        }
    }

    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn into_path_buf(self) -> PathBuf {
        self.path
    }

    /// Whether this path lies under a generated/vendor directory BELOW its
    /// project root. The root's own ancestors never count: a project living at
    /// `~/work/out/app` or `…/target/tmp/app` is watched like any other, while
    /// `<root>/target/…` and `<root>/out/…` stay excluded.
    #[must_use]
    pub fn under_excluded_dir(&self) -> bool {
        self.path
            .strip_prefix(&self.root)
            .map_or(true, rel_under_excluded_dir)
    }
}

/// Whether a directory name names one of the generated/vendor directories a
/// confined watch excludes.
fn is_excluded_dir_name(name: &str) -> bool {
    EXCLUDED_DIR_NAMES.contains(&name)
}

/// Whether any component of a ROOT-RELATIVE path names an excluded directory
/// — a path nested arbitrarily deep under `target/` or `.git/` is excluded
/// regardless of its own leaf name.
fn rel_under_excluded_dir(rel: &Path) -> bool {
    rel.components()
        .any(|c| c.as_os_str().to_str().is_some_and(is_excluded_dir_name))
}

/// Whether `path` lies under an excluded directory below `root`. A path not
/// under `root` is not judged here — confinement rejects it.
fn under_excluded_dir_below(root: &Path, path: &Path) -> bool {
    path.strip_prefix(root).is_ok_and(rel_under_excluded_dir)
}

/// The strict allowlist a confined watch observes, resolved once at watch
/// startup against a canonical project root.
///
/// Construction can only ever produce a scope whose every member path is a
/// [`WatchedPath`] — already confined, already excluded-dir-free. There is
/// no field or method that hands back an unconfined `PathBuf`.
#[derive(Debug, Clone)]
pub struct WatchScope {
    /// The canonical project root every watched path is confined to.
    root: PathBuf,
    /// Top-level directories/files handed to the OS-level watcher. Watching
    /// directories (not individual files) is deliberate — editors save via
    /// tmp-write + rename, so a new file under a watched DIRECTORY is
    /// observed even though its own inode never existed before the rename.
    roots_to_watch: Vec<WatchedPath>,
    /// Which files under the watched roots are relevant.
    mode: ScopeMode,
    /// Total distinct `.ipe` source files discovered at scope-build time —
    /// the `DoS`-guard count (H18: "bound watched-file count").
    file_count: usize,
}

/// How a [`WatchScope`] watches its roots and judges an event path.
#[derive(Debug, Clone)]
enum ScopeMode {
    /// A package: every root is watched recursively, and any source file under it is relevant.
    ///
    /// Under a library directory only that library's `package.ipe` and the
    /// sources under its `src/` are relevant.
    Package {
        /// The dependency libraries the package compiles.
        libraries: Vec<LibraryScope>,
        /// The canonical root-level `tests/` directory, when one exists.
        ///
        /// Scoped so the "any extension is relevant under `tests/`" rule
        /// only ever matches THIS directory, never an unrelated `tests`
        /// component nested elsewhere in the tree (e.g. a supervised app's
        /// own `examples/foo/tests/`).
        tests_root: Option<PathBuf>,
    },
    /// A loose file: every root is watched non-recursively, and only the closure's paths are relevant.
    LooseFile {
        /// The entry, every probed module file, and every directory leading to one, under the root.
        relevant: BTreeSet<PathBuf>,
    },
}

/// A dependency library a package scope watches, confined to its own directory.
///
/// Only its `package.ipe` and its `src/` are handed to the OS watcher, never
/// the library directory itself: a library may be an ancestor of the package,
/// and a recursive watch over it would cover the whole tree.
#[derive(Debug, Clone)]
struct LibraryScope {
    /// The canonical library directory every event is confined to.
    root: PathBuf,
    /// The canonical library `src/`, the only directory whose sources are relevant.
    src: PathBuf,
}

impl LibraryScope {
    /// Confine the library at `dir`: it must canonicalise, and its `src/` and
    /// `package.ipe` must be a real directory and a regular file inside it,
    /// never a link.
    fn confine(dir: &Path) -> Result<Self, ScopeError> {
        let root = std::fs::canonicalize(dir)
            .map_err(|_| ScopeError::LibraryNotFound(dir.to_path_buf()))?;
        let src = root.join(LIBRARY_SOURCE_DIR);
        if !is_real_dir(&src) {
            return Err(ScopeError::LibraryEntryRefused(src));
        }
        let manifest = root.join(MANIFEST_FILE);
        if !std::fs::symlink_metadata(&manifest).is_ok_and(|meta| meta.file_type().is_file()) {
            return Err(ScopeError::LibraryEntryRefused(manifest));
        }
        Ok(Self { root, src })
    }

    /// Whether an event path under this library is its `package.ipe` or a source under its `src/`.
    ///
    /// A library's modules are read without following links, so a link is
    /// never relevant; any other path is confined to the library directory,
    /// so a linked directory resolving outside it is never relevant either.
    fn is_relevant(&self, path: &Path) -> bool {
        if under_excluded_dir_below(&self.root, path) {
            return false;
        }
        let confined = match std::fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => return false,
            Ok(_) => WatchedPath::confine(&self.root, path),
            Err(_) => WatchedPath::confine_deleted(&self.root, path),
        };
        let Some(confined) = confined else {
            return false;
        };
        if confined.under_excluded_dir() {
            return false;
        }
        let leaf = confined.as_path();
        if is_temp_sibling(leaf) {
            return false;
        }
        *leaf == self.root.join(MANIFEST_FILE)
            || (leaf.starts_with(&self.src) && is_source_file(leaf))
    }
}

/// The directory under a library holding its modules.
const LIBRARY_SOURCE_DIR: &str = "src";

/// The library whose directory holds `path`, when it is nested deeper than the package `root`.
///
/// A path under both the package root and a library is judged by whichever
/// directory is the innermost, so a library nested in the package, or a
/// package nested in a library, each keeps its own rule.
fn owning_library<'l>(
    libraries: &'l [LibraryScope],
    root: &Path,
    path: &Path,
) -> Option<&'l LibraryScope> {
    libraries
        .iter()
        .filter(|library| path.starts_with(&library.root))
        .max_by_key(|library| library.root.components().count())
        .filter(|library| !path.starts_with(root) || library.root.starts_with(root))
}

/// Bound on the number of `.ipe` files a single watch session will track.
///
/// A defence against a pathological tree (accidentally pointing `ipe dev watch`
/// at a directory with millions of files, e.g. a vendored `node_modules`
/// that slipped past the exclusion list, or a symlink loop that inflates the
/// walk). Exceeding it is a hard, loud refusal, never a silent truncation.
pub const MAX_WATCHED_FILES: usize = 200_000;

/// Why a [`WatchScope`] could not be built. Every variant carries enough
/// context to render an actionable CLI diagnostic without the caller
/// re-deriving it.
#[derive(Debug)]
pub enum ScopeError {
    /// The project root itself does not canonicalise (missing, broken
    /// symlink, permission error).
    RootNotFound(PathBuf),
    /// The entry file's parent directory does not canonicalise, or resolves
    /// outside the project root (symlink escape).
    EntryDirEscapesRoot(PathBuf),
    /// The discovered `.ipe` file count exceeds [`MAX_WATCHED_FILES`].
    TooManyFiles { found: usize, max: usize },
    /// A dependency library directory does not canonicalise.
    LibraryNotFound(PathBuf),
    /// A dependency library's `src/` is not a real directory, or its
    /// `package.ipe` not a regular file (a link to either is refused).
    LibraryEntryRefused(PathBuf),
}

/// Paths render quoted and escaped: a directory name is attacker-chosen when a
/// checkout is, and a newline or escape in it must not open a forged output line.
impl std::fmt::Display for ScopeError {
    #[allow(clippy::unnecessary_debug_formatting)] // `Debug` escapes attacker-chosen path bytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RootNotFound(p) => write!(f, "watch: project root not found: {p:?}"),
            Self::EntryDirEscapesRoot(p) => write!(
                f,
                "watch: entry directory escapes the project root (symlink?): {p:?}"
            ),
            Self::LibraryNotFound(p) => write!(f, "watch: dependency library not found: {p:?}"),
            Self::LibraryEntryRefused(p) => write!(
                f,
                "watch: dependency library entry is a link or of the wrong kind: {p:?}"
            ),
            Self::TooManyFiles { found, max } => write!(
                f,
                "watch: {found} source files exceed the watch bound of {max}; refusing to watch \
                 (this is usually a mis-pointed project root, not a real project)"
            ),
        }
    }
}

impl std::error::Error for ScopeError {}

impl WatchScope {
    /// Build the confined scope for a package rooted at `root`, whose entry module lives under `entry_dir`.
    ///
    /// `entry_dir` is `root` or a descendant of it (the caller's own entry
    /// resolution has already located the file). `source_files` are the
    /// package's module files as the caller's bounded module discovery found
    /// them; no directory is walked here. Only distinct `.ipe` sources count
    /// toward [`MAX_WATCHED_FILES`] — `package.ipe` and any path under an
    /// excluded directory below the root never do.
    ///
    /// # Errors
    /// [`ScopeError::RootNotFound`] when `root` does not canonicalise;
    /// [`ScopeError::EntryDirEscapesRoot`] when `entry_dir` is not confined
    /// to it; [`ScopeError::TooManyFiles`] when the counted sources exceed
    /// [`MAX_WATCHED_FILES`].
    pub fn build(
        root: &Path,
        entry_dir: &Path,
        source_files: &[PathBuf],
    ) -> Result<Self, ScopeError> {
        Self::package(root, entry_dir, source_files, &[])
    }

    /// Build the confined scope for a package as [`Self::build`] does, also watching each dependency library in `libraries`.
    ///
    /// Each library's `package.ipe` and its `src/` (recursively) are watched,
    /// and only that manifest and the sources under `src/` are relevant, each
    /// event confined to that library's directory. `source_files` holds the
    /// library module files too, so they count toward [`MAX_WATCHED_FILES`].
    ///
    /// # Errors
    /// Every error of [`Self::build`]; [`ScopeError::LibraryNotFound`] when a
    /// library directory does not canonicalise;
    /// [`ScopeError::LibraryEntryRefused`] when its `src/` is not a real
    /// directory or its `package.ipe` not a regular file.
    pub fn package(
        root: &Path,
        entry_dir: &Path,
        source_files: &[PathBuf],
        libraries: &[PathBuf],
    ) -> Result<Self, ScopeError> {
        let canon_root = std::fs::canonicalize(root)
            .map_err(|_| ScopeError::RootNotFound(root.to_path_buf()))?;

        let mut roots_to_watch = Vec::new();

        // package.ipe, if present, is a FILE watch target (its own directory is
        // the project root, already covered by entry_dir/tests below in the
        // common case, but package.ipe may live in an ancestor of a nested
        // entry — watch it explicitly regardless).
        let manifest = canon_root.join("package.ipe");
        if manifest.is_file()
            && let Some(w) = WatchedPath::confine(&canon_root, &manifest)
        {
            roots_to_watch.push(w);
        }

        // The entry module's directory, recursively.
        let entry_scope = WatchedPath::confine(&canon_root, entry_dir)
            .ok_or_else(|| ScopeError::EntryDirEscapesRoot(entry_dir.to_path_buf()))?;
        roots_to_watch.push(entry_scope);

        // tests/, if present, directly under the project root.
        let tests_dir = canon_root.join("tests");
        let mut tests_root = None;
        if tests_dir.is_dir()
            && let Some(w) = WatchedPath::confine(&canon_root, &tests_dir)
        {
            tests_root = Some(w.as_path().to_path_buf());
            roots_to_watch.push(w);
        }

        // Refused at startup, so a pathological tree never degrades the
        // watcher into an unbounded event source later.
        let file_count = source_files
            .iter()
            .filter(|path| {
                is_source_file(path)
                    && !is_manifest_file(path)
                    && !under_excluded_dir_below(&canon_root, path)
            })
            .collect::<BTreeSet<_>>()
            .len();
        if file_count > MAX_WATCHED_FILES {
            return Err(ScopeError::TooManyFiles {
                found: file_count,
                max: MAX_WATCHED_FILES,
            });
        }

        let mut library_scopes = Vec::with_capacity(libraries.len());
        for dir in libraries {
            let library = LibraryScope::confine(dir)?;
            for target in [library.root.join(MANIFEST_FILE), library.src.clone()] {
                let watch = WatchedPath::confine(&library.root, &target)
                    .ok_or(ScopeError::LibraryEntryRefused(target))?;
                roots_to_watch.push(watch);
            }
            library_scopes.push(library);
        }

        Ok(Self {
            root: canon_root,
            roots_to_watch,
            mode: ScopeMode::Package {
                tests_root,
                libraries: library_scopes,
            },
            file_count,
        })
    }

    /// Build the scope for a loose file: its directory and the directories its closure's modules live in.
    ///
    /// `module_files` are the sibling paths the entry's import closure
    /// probes, relative to the entry's directory (`A/B.ipe` for module
    /// `A.B`), whether or not they exist yet. `loaded_files` are the ones
    /// the build loaded: with the entry they are [`Self::file_count`], so the
    /// count is the build's read set, never a separate look at the disk. No directory is walked or
    /// listed: the entry's directory and each real (non-symlink) directory
    /// leading to a module file are watched non-recursively, and only the
    /// entry, the module files, those directories and a `package.ipe` or
    /// `ipe.lock` beside the entry are relevant. A path in `module_files` or `loaded_files`
    /// that is absolute or holds a `..` or root component is ignored.
    ///
    /// # Errors
    /// [`ScopeError::RootNotFound`] when the entry's directory does not
    /// canonicalise or the entry has no file name;
    /// [`ScopeError::TooManyFiles`] when the relevant paths or the loaded
    /// files exceed [`MAX_WATCHED_FILES`].
    pub fn loose_file(
        entry: &Path,
        module_files: &[PathBuf],
        loaded_files: &[PathBuf],
    ) -> Result<Self, ScopeError> {
        let entry_dir = entry
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let canon_root = std::fs::canonicalize(entry_dir)
            .map_err(|_| ScopeError::RootNotFound(entry_dir.to_path_buf()))?;
        let entry_name = entry
            .file_name()
            .ok_or_else(|| ScopeError::RootNotFound(entry.to_path_buf()))?;
        let root_watch = WatchedPath::confine(&canon_root, &canon_root)
            .ok_or_else(|| ScopeError::RootNotFound(entry_dir.to_path_buf()))?;

        let mut relevant = BTreeSet::from([
            canon_root.join(entry_name),
            canon_root.join(MANIFEST_FILE),
            canon_root.join(LOCK_FILE),
        ]);
        let mut roots_to_watch = vec![root_watch];
        let mut watched_dirs = BTreeSet::from([canon_root.clone()]);
        for module_file in module_files {
            let Some(components) = normal_components(module_file) else {
                continue;
            };
            let mut path = canon_root.clone();
            let mut parent_watched = true;
            for component in components {
                parent_watched = parent_watched && watched_dirs.contains(&path);
                path.push(component);
                relevant.insert(path.clone());
                if relevant.len() > MAX_WATCHED_FILES {
                    return Err(ScopeError::TooManyFiles {
                        found: relevant.len(),
                        max: MAX_WATCHED_FILES,
                    });
                }
                if !parent_watched || watched_dirs.contains(&path) || !is_real_dir(&path) {
                    continue;
                }
                if let Some(watch) = WatchedPath::confine(&canon_root, &path) {
                    watched_dirs.insert(path.clone());
                    roots_to_watch.push(watch);
                }
            }
        }

        let read_set: BTreeSet<PathBuf> = std::iter::once(canon_root.join(entry_name))
            .chain(loaded_files.iter().filter_map(|loaded| {
                normal_components(loaded).map(|components| {
                    components
                        .iter()
                        .fold(canon_root.clone(), |path, component| path.join(component))
                })
            }))
            .collect();
        let file_count = read_set.len();
        if file_count > MAX_WATCHED_FILES {
            return Err(ScopeError::TooManyFiles {
                found: file_count,
                max: MAX_WATCHED_FILES,
            });
        }
        Ok(Self {
            root: canon_root,
            roots_to_watch,
            mode: ScopeMode::LooseFile { relevant },
            file_count,
        })
    }

    /// How deep the OS-level watcher observes each of [`Self::roots_to_watch`].
    #[must_use]
    pub const fn recursive_mode(&self) -> notify::RecursiveMode {
        match self.mode {
            ScopeMode::Package { .. } => notify::RecursiveMode::Recursive,
            ScopeMode::LooseFile { .. } => notify::RecursiveMode::NonRecursive,
        }
    }

    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    #[must_use]
    pub fn roots_to_watch(&self) -> &[WatchedPath] {
        &self.roots_to_watch
    }

    #[must_use]
    pub const fn file_count(&self) -> usize {
        self.file_count
    }

    /// Whether a raw filesystem-event path is IN scope: confinable to the
    /// root, not under an excluded directory, and (for files) either a
    /// `.ipe` source, `package.ipe`, the project root's `ipe.lock` (the
    /// cross-terminal `ipe add` observation seam), or a file under `tests/`.
    ///
    /// This is the drop-at-the-source filter (design doc: "drop excluded-dir
    /// events at the source") — called on every raw event BEFORE it reaches
    /// the debounce/coalesce stage, so an excluded-dir storm never even
    /// enters the bounded intake queue.
    ///
    /// Both live and delete-event paths are routed through the same typed
    /// constructors ([`WatchedPath::confine`] and
    /// [`WatchedPath::confine_deleted`]), so there is exactly one confinement
    /// gate — no ad-hoc `canonicalize`/`starts_with` duplication that could drift.
    ///
    /// A loose-file scope accepts only the exact paths it was built from,
    /// matched as the event spells them or as they canonicalise.
    #[must_use]
    pub fn is_relevant(&self, path: &Path) -> bool {
        let tests_root = match &self.mode {
            ScopeMode::Package {
                tests_root,
                libraries,
            } => {
                if let Some(library) = owning_library(libraries, &self.root, path) {
                    return library.is_relevant(path);
                }
                tests_root.as_deref()
            }
            ScopeMode::LooseFile { relevant } => {
                return relevant.contains(path)
                    || WatchedPath::confine(&self.root, path)
                        .or_else(|| WatchedPath::confine_deleted(&self.root, path))
                        .is_some_and(|confined| relevant.contains(confined.as_path()));
            }
        };
        // Cheap pre-filter on the raw event path (no syscall), so an
        // excluded-dir storm is dropped before canonicalisation.
        if under_excluded_dir_below(&self.root, path) {
            return false;
        }
        let Some(confined) = WatchedPath::confine(&self.root, path)
            .or_else(|| WatchedPath::confine_deleted(&self.root, path))
        else {
            return false;
        };
        // Re-judged on the canonical path: an in-root symlink resolving into
        // `<root>/target/` must not slip past the raw-path pre-filter.
        if confined.under_excluded_dir() {
            return false;
        }
        is_watchable_leaf(&self.root, tests_root, confined.as_path())
    }
}

/// The components of a relative path, when every one is a plain name (no root, prefix, `.` or `..`).
fn normal_components(path: &Path) -> Option<Vec<&std::ffi::OsStr>> {
    let components: Option<Vec<_>> = path
        .components()
        .map(|component| match component {
            Component::Normal(name) => Some(name),
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => None,
        })
        .collect();
    components.filter(|components| !components.is_empty())
}

/// Whether `path` is a directory itself, not a symlink to one.
fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_dir())
}

/// Whether a (canonicalised, in-root, non-excluded) leaf path is one of the
/// file kinds a confined watch actually reacts to: `.ipe` sources,
/// `package.ipe`, `<root>/ipe.lock`, or a file under the root-level `tests/` watch root (any
/// extension — a fixture asset under `tests/` still belongs to the
/// allowlist even without a `.ipe` extension, mirroring the reference
/// project's "tests/ if present" scope).
///
/// `tests_root`, when present, is the ROOT-LEVEL `tests/` directory only
/// (`WatchScope::build`'s own confinement of `<root>/tests`) — never any
/// other path component spelled `tests`. A supervised app writing golden
/// outputs or logs under its OWN nested `tests/` dir (e.g.
/// `examples/foo/tests/output.log`) must not self-trigger the watch loop by
/// virtue of a path SEGMENT matching that word.
fn is_watchable_leaf(root: &Path, tests_root: Option<&Path>, path: &Path) -> bool {
    if is_temp_sibling(path) {
        return false;
    }
    if is_manifest_file(path) || path == root.join(LOCK_FILE) {
        return true;
    }
    if is_source_file(path) {
        return true;
    }
    tests_root.is_some_and(|root| path.starts_with(root))
}

/// Suffix of the hidden sibling an atomic replace writes before its rename.
///
/// Shape: `.<target>-<pid>-<entropy>.ipe-tmp`. Mirrors
/// `ipe_sandbox::scratch::TEMP_SIBLING_SUFFIX`; `ipe-cli` asserts the two are
/// equal at build time.
pub const TEMP_SIBLING_SUFFIX: &str = ".ipe-tmp";

/// Whether `path` names an atomic-replace temp sibling: never a watch trigger,
/// so a supervised app persisting under `tests/` cannot restart itself.
fn is_temp_sibling(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with('.') && n.ends_with(TEMP_SIBLING_SUFFIX))
}

/// The project manifest filename. It shares the `.ipe` extension but is a
/// config file, not a source module, so it is watched yet excluded from the
/// source-module count that bounds the `DoS` guard.
pub const MANIFEST_FILE: &str = "package.ipe";

/// The lockfile filename at a project root. It pins the dependency closure a
/// build compiles, so a change to it starts a watch cycle.
pub const LOCK_FILE: &str = "ipe.lock";

/// Whether `path`'s extension is the `.ipe` source extension.
fn is_source_file(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()) == Some(SOURCE_EXTENSION)
}

/// Whether `path` is the project manifest (`package.ipe`) — a `.ipe`-extension
/// config file that is watched but is not a source module.
fn is_manifest_file(path: &Path) -> bool {
    path.file_name().and_then(|n| n.to_str()) == Some(MANIFEST_FILE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// A newline or escape in a watched path renders escaped, never as a fresh output line.
    #[test]
    fn a_scope_error_path_cannot_forge_an_output_line() {
        let forged = PathBuf::from("x\nerror: forged\u{1b}[2K");
        let errors = [
            ScopeError::RootNotFound(forged.clone()),
            ScopeError::EntryDirEscapesRoot(forged.clone()),
            ScopeError::LibraryNotFound(forged.clone()),
            ScopeError::LibraryEntryRefused(forged),
        ];
        for error in errors {
            let text = error.to_string();
            assert_eq!(text.lines().count(), 1, "{text}");
            assert!(!text.contains('\u{1b}'), "{text}");
        }
    }

    fn tmp_dir(tag: &str) -> PathBuf {
        let dir = ipe_test_temp::temp_root().join(format!(
            "ipe_watch_scope_{}_{tag}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn confine_accepts_a_descendant_path() {
        let root = tmp_dir("confine_ok");
        let child = root.join("src");
        fs::create_dir_all(&child).unwrap();
        let w = WatchedPath::confine(&root, &child);
        assert!(w.is_some());
        assert!(w.expect("value must be Some").as_path().starts_with(&root));
    }

    #[test]
    fn confine_rejects_a_path_outside_root() {
        let root = tmp_dir("confine_root_a");
        let outside = tmp_dir("confine_root_b");
        assert!(WatchedPath::confine(&root, &outside).is_none());
    }

    #[test]
    fn confine_rejects_a_symlink_escaping_root() {
        let root = tmp_dir("confine_symlink_root");
        let outside = tmp_dir("confine_symlink_target");
        fs::write(
            outside.join("secret.ipe"),
            "module Secret exposing (x)\nx = 1\n",
        )
        .unwrap();
        let link = root.join("escape");
        #[cfg(unix)]
        {
            if std::os::unix::fs::symlink(&outside, &link).is_ok() {
                // The symlink resolves OUTSIDE root — must be refused.
                assert!(WatchedPath::confine(&root, &link).is_none());
            }
        }
    }

    #[test]
    fn scope_build_excludes_target_and_git() {
        let root = tmp_dir("scope_excl");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("Main.ipe"),
            "module Main exposing (main)\nmain = 1\n",
        )
        .unwrap();
        let target = root.join("target").join("debug");
        fs::create_dir_all(&target).unwrap();
        fs::write(target.join("build.rs"), "junk").unwrap();

        let scope = WatchScope::build(&root, &src, &[src.join("Main.ipe")]).unwrap();
        // Only Main.ipe counted — target/debug/build.rs must be excluded.
        assert_eq!(scope.file_count(), 1);
        assert!(!scope.is_relevant(&target.join("build.rs")));
        assert!(scope.is_relevant(&src.join("Main.ipe")));
    }

    /// A project at `<base>/<ancestor…>/app` with `src/Main.ipe`, plus decoy
    /// sources under the project's OWN `target/` and `out/`.
    fn project_under(tag: &str, ancestors: &[&str]) -> (PathBuf, PathBuf) {
        let mut root = tmp_dir(tag);
        for a in ancestors {
            root = root.join(a);
        }
        let root = root.join("app");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("Main.ipe"),
            "module Main exposing (main)\nmain = 1\n",
        )
        .unwrap();
        for excluded in ["target", "out"] {
            let dir = root.join(excluded);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("x.ipe"), "module X exposing (x)\nx = 1\n").unwrap();
        }
        (root, src)
    }

    /// The project's `src/Main.ipe` and its excluded-directory decoys.
    fn with_decoys(root: &Path, src: &Path) -> Vec<PathBuf> {
        vec![
            src.join("Main.ipe"),
            root.join("target").join("x.ipe"),
            root.join("out").join("x.ipe"),
        ]
    }

    fn assert_watched_despite_ancestors(tag: &str, ancestors: &[&str]) {
        let (root, src) = project_under(tag, ancestors);
        let sources = with_decoys(&root, &src);
        let scope = WatchScope::build(&root, &root, &sources).unwrap();
        // Only src/Main.ipe: the root's own `target/`/`out/` stay excluded.
        assert_eq!(scope.file_count(), 1, "ancestors {ancestors:?}");
        assert!(scope.is_relevant(&src.join("Main.ipe")));
        assert!(!scope.is_relevant(&root.join("target").join("x.ipe")));
        assert!(!scope.is_relevant(&root.join("out").join("x.ipe")));

        let nested = WatchScope::build(&root, &src, &sources).unwrap();
        assert_eq!(nested.file_count(), 1, "ancestors {ancestors:?}");
        assert!(nested.is_relevant(&src.join("Main.ipe")));
    }

    #[test]
    fn project_under_an_ancestor_named_target_is_watched() {
        assert_watched_despite_ancestors("anc_target", &["target", "tmp"]);
    }

    #[test]
    fn project_under_an_ancestor_named_out_is_watched() {
        assert_watched_despite_ancestors("anc_out", &["out"]);
    }

    #[test]
    fn project_under_every_excluded_ancestor_name_is_watched() {
        assert_watched_despite_ancestors("anc_all", EXCLUDED_DIR_NAMES);
    }

    #[test]
    fn root_level_excluded_dirs_are_never_counted_or_relevant() {
        let (root, src) = project_under("root_excl", &[]);
        let scope = WatchScope::build(&root, &root, &with_decoys(&root, &src)).unwrap();
        assert_eq!(scope.file_count(), 1);
        for excluded in ["target", "out"] {
            let deep = root.join(excluded).join("nested");
            fs::create_dir_all(&deep).unwrap();
            fs::write(deep.join("y.ipe"), "module Y exposing (y)\ny = 1\n").unwrap();
            assert!(!scope.is_relevant(&deep.join("y.ipe")), "{excluded}");
        }
    }

    #[test]
    fn in_root_symlink_into_target_is_not_relevant() {
        let (root, src) = project_under("symlink_target", &[]);
        let link = src.join("Linked.ipe");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(root.join("target").join("x.ipe"), &link).unwrap();
            let scope = WatchScope::build(&root, &root, &[]).unwrap();
            // Raw path is `src/Linked.ipe`; canonical is `target/x.ipe`.
            assert!(!scope.is_relevant(&link));
        }
    }

    #[test]
    fn watched_path_exclusion_ignores_root_ancestors() {
        let (root, src) = project_under("wp_excl", &["out", "target"]);
        let main = WatchedPath::confine(&root, &src.join("Main.ipe")).unwrap();
        assert!(!main.under_excluded_dir());
        let decoy = WatchedPath::confine(&root, &root.join("out").join("x.ipe")).unwrap();
        assert!(decoy.under_excluded_dir());
    }

    #[test]
    fn scope_build_refuses_entry_dir_outside_root() {
        let root = tmp_dir("scope_escape_root");
        let outside = tmp_dir("scope_escape_outside");
        let err = WatchScope::build(&root, &outside, &[]);
        assert!(matches!(err, Err(ScopeError::EntryDirEscapesRoot(_))));
    }

    #[test]
    fn is_relevant_accepts_ipe_toml_and_rejects_unrelated_extension() {
        let root = tmp_dir("scope_relevant");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("Main.ipe"),
            "module Main exposing (main)\nmain = 1\n",
        )
        .unwrap();
        fs::write(
            root.join("package.ipe"),
            "module Package exposing (package)\n",
        )
        .unwrap();
        fs::write(src.join("notes.txt"), "hi").unwrap();

        let scope = WatchScope::build(&root, &src, &[]).unwrap();
        assert!(scope.is_relevant(&root.join("package.ipe")));
        assert!(!scope.is_relevant(&src.join("notes.txt")));
    }

    /// The lockfile pins the closure a cycle compiles, so writing or removing
    /// it starts a cycle; only the project root's own lockfile does.
    #[test]
    fn a_lock_change_is_relevant() {
        let root = tmp_dir("scope_lock");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let scope = WatchScope::build(&root, &root, &[]).unwrap();
        let lock = root.join("ipe.lock");
        fs::write(&lock, "").unwrap();
        assert!(scope.is_relevant(&lock), "a written lockfile");
        fs::remove_file(&lock).unwrap();
        assert!(scope.is_relevant(&lock), "a removed lockfile");
        let nested = src.join("ipe.lock");
        fs::write(&nested, "").unwrap();
        assert!(
            !scope.is_relevant(&nested),
            "not the project root's lockfile"
        );
    }

    #[test]
    fn a_file_under_dot_ipe_is_not_relevant() {
        let root = tmp_dir("scope_dot_ipe");
        let cache = root.join(".ipe");
        fs::create_dir_all(&cache).unwrap();
        let scope = WatchScope::build(&root, &root, &[]).unwrap();
        for name in ["ipe.lock", "Dep.ipe", "package.ipe"] {
            let path = cache.join(name);
            fs::write(&path, "").unwrap();
            assert!(!scope.is_relevant(&path), "{name} under .ipe");
        }
    }

    #[test]
    fn is_relevant_survives_a_delete_event_path() {
        let root = tmp_dir("scope_delete");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let f = src.join("Gone.ipe");
        fs::write(&f, "module Gone exposing (x)\nx = 1\n").unwrap();
        let scope = WatchScope::build(&root, &src, &[]).unwrap();
        fs::remove_file(&f).unwrap();
        // The path no longer exists on disk, yet it's still recognisably a
        // `.ipe` file under the (still-existing) src/ directory — must
        // still be judged relevant so a delete triggers a rebuild.
        assert!(scope.is_relevant(&f));
    }

    /// CO-INCR-009: a nested `tests` directory OUTSIDE the root-level
    /// `tests/` watch root (e.g. a supervised app's own
    /// `examples/foo/tests/`) must not self-trigger the watch loop for its
    /// non-`.ipe` artifacts — only the extension/`package.ipe` rules, and the
    /// ACTUAL root-level `tests/`, are watchable.
    #[test]
    fn is_relevant_ignores_a_non_root_tests_directory() {
        let root = tmp_dir("scope_nested_tests");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("Main.ipe"),
            "module Main exposing (main)\nmain = 1\n",
        )
        .unwrap();
        // A nested `tests` dir under the WATCHED entry directory, not at
        // the project root — an app-written golden output/log here must
        // not be watch-relevant.
        let nested_tests = src.join("examples").join("foo").join("tests");
        fs::create_dir_all(&nested_tests).unwrap();
        let artifact = nested_tests.join("output.log");
        fs::write(&artifact, "run 1\n").unwrap();

        let scope = WatchScope::build(&root, &src, &[]).unwrap();
        assert!(
            !scope.is_relevant(&artifact),
            "a nested `tests` path component must not make a non-.ipe file watch-relevant"
        );
    }

    /// The root-level `tests/` directory keeps its documented "any
    /// extension" allowance — the fix above must not remove real coverage,
    /// only scope it to the correct directory.
    #[test]
    fn is_relevant_still_accepts_any_extension_under_root_level_tests() {
        let root = tmp_dir("scope_root_tests");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("Main.ipe"),
            "module Main exposing (main)\nmain = 1\n",
        )
        .unwrap();
        let tests_dir = root.join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        let fixture = tests_dir.join("golden.txt");
        fs::write(&fixture, "expected\n").unwrap();

        let scope = WatchScope::build(&root, &src, &[]).unwrap();
        assert!(
            scope.is_relevant(&fixture),
            "a non-.ipe file directly under the root-level tests/ must stay relevant"
        );
    }

    /// An atomic-replace temp sibling under `tests/` (a supervised app
    /// persisting its session store) is not a change the watch reacts to; the
    /// file it commits to still is.
    #[test]
    fn is_relevant_ignores_temp_siblings_under_root_level_tests() {
        let root = tmp_dir("scope_root_temp_sibling");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("Main.ipe"),
            "module Main exposing (main)\nmain = 1\n",
        )
        .unwrap();
        let tests_dir = root.join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        let sibling = tests_dir.join(format!(".store.json-42-00ff{TEMP_SIBLING_SUFFIX}"));
        fs::write(&sibling, "{}").unwrap();
        let committed = tests_dir.join("store.json");
        fs::write(&committed, "{}").unwrap();
        let visible = tests_dir.join(format!("store{TEMP_SIBLING_SUFFIX}"));
        fs::write(&visible, "{}").unwrap();

        let scope = WatchScope::build(&root, &src, &[]).unwrap();
        assert!(
            !scope.is_relevant(&sibling),
            "a hidden temp sibling is ignored"
        );
        assert!(
            scope.is_relevant(&committed),
            "the committed target stays relevant"
        );
        assert!(
            scope.is_relevant(&visible),
            "only the hidden sibling shape is ignored"
        );
    }

    /// CO-INCR-009: `file_count`/`MAX_WATCHED_FILES` count only `.ipe`
    /// files — a `tests/` directory full of non-source artifacts (golden
    /// outputs, logs a supervised app writes) must not count against the
    /// `DoS` guard.
    #[test]
    fn file_count_ignores_non_ipe_files_under_tests() {
        let root = tmp_dir("scope_count_tests");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("Main.ipe"),
            "module Main exposing (main)\nmain = 1\n",
        )
        .unwrap();
        fs::write(
            root.join("package.ipe"),
            "module Package exposing (package)\n",
        )
        .unwrap();
        let tests_dir = root.join("tests");
        fs::create_dir_all(&tests_dir).unwrap();
        for i in 0..10 {
            fs::write(tests_dir.join(format!("artifact_{i}.log")), "x").unwrap();
        }

        let sources = [src.join("Main.ipe"), root.join("package.ipe")];
        let scope = WatchScope::build(&root, &src, &sources).unwrap();
        assert_eq!(
            scope.file_count(),
            1,
            "only Main.ipe counts — package.ipe and the 10 tests/ artifacts must not"
        );
    }

    #[test]
    fn confine_deleted_rejects_outside_root() {
        // A deleted file whose PARENT canonicalises OUTSIDE the watch root must
        // return None — the full starts_with gate is applied to the rejoined
        // path, not just to the parent.
        let root = tmp_dir("confine_del_outside_root");
        let other_root = tmp_dir("confine_del_outside_other");
        // The parent exists but is outside root.
        let deleted_path = other_root.join("gone.ipe");
        assert!(
            WatchedPath::confine_deleted(&root, &deleted_path).is_none(),
            "confine_deleted must return None when the parent is outside the root"
        );
    }

    #[test]
    fn is_relevant_delete_event_outside_root_is_false() {
        // A delete event for a file whose parent is outside self.root must not
        // be relevant — the fallback confine_deleted applies the full root gate.
        let root = tmp_dir("is_rel_del_outside_root");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("Main.ipe"),
            "module Main exposing (main)\nmain = 1\n",
        )
        .unwrap();

        let other_root = tmp_dir("is_rel_del_outside_other");
        let scope = WatchScope::build(&root, &src, &[]).unwrap();
        // Path under other_root — parent canonicalises outside scope.root.
        let outside_path = other_root.join("Secret.ipe");
        assert!(
            !scope.is_relevant(&outside_path),
            "a delete event outside the watch root must not be relevant"
        );
    }

    #[test]
    fn is_relevant_and_confine_agree_for_live_ipe_file() {
        // For a live in-root .ipe file, is_relevant must agree with
        // WatchedPath::confine — there is exactly one confinement constructor,
        // so the two cannot drift.
        let root = tmp_dir("is_rel_confine_agree");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let file = src.join("Main.ipe");
        fs::write(&file, "module Main exposing (main)\nmain = 1\n").unwrap();

        let scope = WatchScope::build(&root, &src, &[]).unwrap();
        assert!(
            scope.is_relevant(&file),
            "in-root .ipe file must be relevant"
        );
        let confined = WatchedPath::confine(scope.root(), &file)
            .expect("confine must succeed for a live in-root file");
        // is_relevant routes through the same confine constructor, so the
        // canonical path it uses equals confined.as_path().
        assert!(
            confined.as_path().starts_with(scope.root()),
            "confined path must be inside the root: {:?}",
            confined.as_path()
        );
    }

    #[test]
    #[cfg(unix)]
    fn loose_file_scope_never_descends_into_unrelated_directories() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tmp_dir("loose_no_descend");
        let entry = dir.join("Main.ipe");
        fs::write(&entry, "module Main exposing (main)\nmain = 1\n").unwrap();
        let lib = dir.join("Lib");
        fs::create_dir_all(&lib).unwrap();
        fs::write(
            lib.join("Util.ipe"),
            "module Lib.Util exposing (x)\nx = 1\n",
        )
        .unwrap();
        let mut deep = dir.join("deep");
        for level in 0..64 {
            deep.push(format!("d{level}"));
        }
        fs::create_dir_all(&deep).unwrap();
        fs::write(deep.join("notes.txt"), "not a source").unwrap();
        fs::write(
            deep.join("Hidden.ipe"),
            "module Hidden exposing (x)\nx = 1\n",
        )
        .unwrap();
        let locked = dir.join("locked");
        fs::create_dir_all(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        let module_files = [PathBuf::from("Lib/Util.ipe"), PathBuf::from("Ipe/Io.ipe")];
        let scope = WatchScope::loose_file(&entry, &module_files, &[PathBuf::from("Lib/Util.ipe")]);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();

        assert!(
            scope.is_ok(),
            "a loose-file scope must build beside an unreadable directory: {scope:?}"
        );
        let Ok(scope) = scope else { return };
        let canon_dir = fs::canonicalize(&dir).unwrap();
        let canon_lib = canon_dir.join("Lib");
        let watched: Vec<&Path> = scope
            .roots_to_watch()
            .iter()
            .map(WatchedPath::as_path)
            .collect();
        assert_eq!(watched, vec![canon_dir.as_path(), canon_lib.as_path()]);
        assert!(matches!(
            scope.recursive_mode(),
            notify::RecursiveMode::NonRecursive
        ));
        assert_eq!(scope.file_count(), 2, "the entry and Lib/Util.ipe only");
        assert!(scope.is_relevant(&entry));
        assert!(scope.is_relevant(&lib.join("Util.ipe")));
        assert!(
            scope.is_relevant(&canon_dir.join("Ipe")),
            "a missing module dir is followed once created"
        );
        assert!(scope.is_relevant(&canon_dir.join("Ipe").join("Io.ipe")));
        assert!(scope.is_relevant(&canon_dir.join("package.ipe")));
        assert!(scope.is_relevant(&canon_dir.join("ipe.lock")));
        assert!(!scope.is_relevant(&deep.join("Hidden.ipe")));
        assert!(!scope.is_relevant(&dir.join("Other.ipe")));
        assert!(!scope.is_relevant(&locked));
    }

    #[test]
    #[cfg(unix)]
    fn loose_file_scope_never_watches_a_symlinked_module_dir() {
        let dir = tmp_dir("loose_symlink_dir");
        let outside = tmp_dir("loose_symlink_outside");
        fs::write(
            outside.join("Util.ipe"),
            "module Lib.Util exposing (x)\nx = 1\n",
        )
        .unwrap();
        let entry = dir.join("Main.ipe");
        fs::write(&entry, "module Main exposing (main)\nmain = 1\n").unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("Lib")).unwrap();

        let scope = WatchScope::loose_file(&entry, &[PathBuf::from("Lib/Util.ipe")], &[]).unwrap();
        let canon_dir = fs::canonicalize(&dir).unwrap();
        let watched: Vec<&Path> = scope
            .roots_to_watch()
            .iter()
            .map(WatchedPath::as_path)
            .collect();
        assert_eq!(watched, vec![canon_dir.as_path()]);
        assert_eq!(scope.file_count(), 1, "the symlinked module is not counted");
        assert!(!scope.is_relevant(&outside.join("Util.ipe")));
    }

    #[test]
    fn loose_file_scope_ignores_escaping_module_paths() {
        let dir = tmp_dir("loose_escape");
        let entry = dir.join("Main.ipe");
        fs::write(&entry, "module Main exposing (main)\nmain = 1\n").unwrap();
        let module_files = [PathBuf::from("../Escape.ipe"), PathBuf::from("/etc/passwd")];
        let scope = WatchScope::loose_file(&entry, &module_files, &module_files).unwrap();
        assert_eq!(scope.roots_to_watch().len(), 1);
        assert_eq!(
            scope.file_count(),
            1,
            "an escaping loaded path is not counted"
        );
        assert!(!scope.is_relevant(Path::new("/etc/passwd")));
        assert!(!scope.is_relevant(&dir.join("..").join("Escape.ipe")));
    }

    /// A probed module on disk that the build did not load is not counted.
    #[test]
    fn loose_file_count_is_the_loaded_set_not_the_disk() {
        let dir = tmp_dir("loose_count");
        let entry = dir.join("Main.ipe");
        fs::write(&entry, "module Main exposing (main)\nmain = 1\n").unwrap();
        fs::write(dir.join("Seen.ipe"), "module Seen exposing (x)\nx = 1\n").unwrap();
        fs::write(
            dir.join("Unread.ipe"),
            "module Unread exposing (x)\nx = 1\n",
        )
        .unwrap();
        let probed = [PathBuf::from("Seen.ipe"), PathBuf::from("Unread.ipe")];
        let scope = WatchScope::loose_file(&entry, &probed, &[PathBuf::from("Seen.ipe")]).unwrap();
        assert_eq!(scope.file_count(), 2, "the entry and Seen.ipe only");
        assert!(scope.is_relevant(&dir.join("Unread.ipe")), "still watched");
    }

    /// More loaded files than [`MAX_WATCHED_FILES`] refuse the loose-file scope.
    #[test]
    fn loose_file_refuses_too_many_loaded_files() {
        let dir = tmp_dir("loose_too_many");
        let entry = dir.join("Main.ipe");
        let loaded: Vec<PathBuf> = (0..MAX_WATCHED_FILES)
            .map(|i| PathBuf::from(format!("M{i}.ipe")))
            .collect();
        let refused = WatchScope::loose_file(&entry, &[], &loaded);
        assert!(matches!(
            refused,
            Err(ScopeError::TooManyFiles { found, max: MAX_WATCHED_FILES })
                if found == MAX_WATCHED_FILES + 1
        ));
        let (_, at_bound) = loaded.split_first().unwrap();
        let at_bound = WatchScope::loose_file(&entry, &[], at_bound);
        assert!(at_bound.is_ok_and(|scope| scope.file_count() == MAX_WATCHED_FILES));
    }

    #[test]
    fn package_scope_watches_recursively() {
        let root = tmp_dir("package_recursive");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let scope = WatchScope::build(&root, &src, &[]).unwrap();
        assert!(matches!(
            scope.recursive_mode(),
            notify::RecursiveMode::Recursive
        ));
    }

    /// More distinct sources than [`MAX_WATCHED_FILES`] refuse the scope.
    #[test]
    fn scope_build_refuses_too_many_sources() {
        let root = tmp_dir("too_many");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let sources: Vec<PathBuf> = (0..=MAX_WATCHED_FILES)
            .map(|i| src.join(format!("M{i}.ipe")))
            .collect();
        let refused = WatchScope::build(&root, &src, &sources);
        assert!(matches!(
            refused,
            Err(ScopeError::TooManyFiles { found, max: MAX_WATCHED_FILES })
                if found == MAX_WATCHED_FILES + 1
        ));
        let (_, at_bound_sources) = sources.split_first().unwrap();
        let at_bound = WatchScope::build(&root, &src, at_bound_sources);
        assert!(at_bound.is_ok_and(|scope| scope.file_count() == MAX_WATCHED_FILES));
    }

    /// A source listed twice counts once.
    #[test]
    fn scope_build_counts_distinct_sources() {
        let root = tmp_dir("distinct");
        let src = root.join("src");
        fs::create_dir_all(&src).unwrap();
        let main = src.join("Main.ipe");
        let scope = WatchScope::build(&root, &src, &[main.clone(), main]).unwrap();
        assert_eq!(scope.file_count(), 1);
    }

    /// A consumer package at `<base>/app` and a library at `<base>/lib`, both canonical.
    ///
    /// The library holds `package.ipe`, `src/Lib.ipe`, `src/Lib/Inner.ipe`,
    /// and decoys outside `src/`: `README.md`, `bin/Tool.ipe`, `target/x.ipe`.
    fn consumer_and_library(tag: &str) -> (PathBuf, PathBuf) {
        let base = fs::canonicalize(tmp_dir(tag)).unwrap();
        let app = base.join("app");
        fs::create_dir_all(app.join("src")).unwrap();
        fs::write(app.join("package.ipe"), "name = \"app\"\n").unwrap();
        fs::write(
            app.join("src").join("Main.ipe"),
            "module Main exposing (main)\n",
        )
        .unwrap();
        let lib = base.join("lib");
        fs::create_dir_all(lib.join("src").join("Lib")).unwrap();
        fs::write(lib.join("package.ipe"), "name = \"lib\"\n").unwrap();
        fs::write(lib.join("src").join("Lib.ipe"), "module Lib exposing (x)\n").unwrap();
        fs::write(
            lib.join("src").join("Lib").join("Inner.ipe"),
            "module Lib.Inner exposing (y)\n",
        )
        .unwrap();
        fs::write(lib.join("README.md"), "lib").unwrap();
        fs::create_dir_all(lib.join("bin")).unwrap();
        fs::write(
            lib.join("bin").join("Tool.ipe"),
            "module Tool exposing (t)\n",
        )
        .unwrap();
        fs::create_dir_all(lib.join("src").join("target")).unwrap();
        fs::write(
            lib.join("src").join("target").join("x.ipe"),
            "module X exposing (x)\n",
        )
        .unwrap();
        (app, lib)
    }

    /// An edit to a library's sources or manifest is relevant, and nothing else under the library is.
    #[test]
    fn a_library_source_edit_is_relevant() {
        let (app, lib) = consumer_and_library("lib_edit");
        let sources = [
            app.join("src").join("Main.ipe"),
            lib.join("src").join("Lib.ipe"),
            lib.join("src").join("Lib").join("Inner.ipe"),
        ];
        let scope = WatchScope::package(&app, &app, &sources, std::slice::from_ref(&lib)).unwrap();
        assert!(scope.is_relevant(&lib.join("src").join("Lib.ipe")));
        assert!(scope.is_relevant(&lib.join("src").join("Lib").join("Inner.ipe")));
        assert!(scope.is_relevant(&lib.join("package.ipe")));
        assert!(scope.is_relevant(&lib.join("src").join("Gone.ipe")));
        assert!(scope.is_relevant(&app.join("src").join("Main.ipe")));
        assert!(!scope.is_relevant(&lib.join("README.md")));
        assert!(!scope.is_relevant(&lib.join("bin").join("Tool.ipe")));
        assert!(!scope.is_relevant(&lib.join("src").join("notes.txt")));
        assert!(!scope.is_relevant(&lib.join("src").join("target").join("x.ipe")));
        assert!(!scope.is_relevant(&lib.join("src").join(".Lib.ipe-1-2.ipe-tmp")));
        let watched = watched_set(&scope);
        assert!(watched.contains(&lib.join("src")));
        assert!(watched.contains(&lib.join("package.ipe")));
        assert!(
            !watched.contains(&lib),
            "the library directory itself is never watched"
        );
    }

    /// Without the library, the same edit is not relevant: a library edit must not go unseen only by accident.
    #[test]
    fn a_library_edit_is_not_relevant_to_a_scope_without_it() {
        let (app, lib) = consumer_and_library("lib_absent");
        let scope = WatchScope::build(&app, &app, &[app.join("src").join("Main.ipe")]).unwrap();
        assert!(!scope.is_relevant(&lib.join("src").join("Lib.ipe")));
    }

    fn watched_set(scope: &WatchScope) -> BTreeSet<PathBuf> {
        scope
            .roots_to_watch()
            .iter()
            .map(|watched| watched.as_path().to_path_buf())
            .collect()
    }

    /// A link inside a library's `src/` is never relevant, whether it names a file or a directory outside the library.
    #[cfg(unix)]
    #[test]
    fn a_link_inside_a_library_is_never_relevant() {
        let (app, lib) = consumer_and_library("lib_link");
        let outside = fs::canonicalize(tmp_dir("lib_link_outside")).unwrap();
        fs::write(outside.join("Secret.ipe"), "module Secret exposing (s)\n").unwrap();
        let scope = WatchScope::package(&app, &app, &[], std::slice::from_ref(&lib)).unwrap();
        let file_link = lib.join("src").join("Leak.ipe");
        std::os::unix::fs::symlink(outside.join("Secret.ipe"), &file_link).unwrap();
        let in_lib_link = lib.join("src").join("Alias.ipe");
        std::os::unix::fs::symlink(lib.join("src").join("Lib.ipe"), &in_lib_link).unwrap();
        let dir_link = lib.join("src").join("Out");
        std::os::unix::fs::symlink(&outside, &dir_link).unwrap();
        assert!(!scope.is_relevant(&file_link));
        assert!(!scope.is_relevant(&in_lib_link));
        assert!(!scope.is_relevant(&dir_link.join("Secret.ipe")));
        assert!(!scope.is_relevant(&dir_link.join("Gone.ipe")));
    }

    /// A library whose `src/` or `package.ipe` is a link is refused, and so is a library that does not exist.
    #[cfg(unix)]
    #[test]
    fn a_library_with_a_linked_entry_is_refused() {
        let (app, lib) = consumer_and_library("lib_linked_src");
        let outside = fs::canonicalize(tmp_dir("lib_linked_src_outside")).unwrap();
        fs::remove_dir_all(lib.join("src")).unwrap();
        std::os::unix::fs::symlink(&outside, lib.join("src")).unwrap();
        let refused = WatchScope::package(&app, &app, &[], std::slice::from_ref(&lib));
        assert!(matches!(refused, Err(ScopeError::LibraryEntryRefused(p)) if p == lib.join("src")));

        let (app, lib) = consumer_and_library("lib_linked_manifest");
        fs::remove_file(lib.join("package.ipe")).unwrap();
        std::os::unix::fs::symlink(outside.join("package.ipe"), lib.join("package.ipe")).unwrap();
        let refused = WatchScope::package(&app, &app, &[], std::slice::from_ref(&lib));
        assert!(
            matches!(refused, Err(ScopeError::LibraryEntryRefused(p)) if p == lib.join("package.ipe"))
        );

        let missing = lib.with_file_name("missing");
        let refused = WatchScope::package(&app, &app, &[], std::slice::from_ref(&missing));
        assert!(matches!(refused, Err(ScopeError::LibraryNotFound(p)) if p == missing));
    }

    /// Library sources count toward the watch bound with the package's own.
    #[test]
    fn library_sources_count_toward_the_watch_bound() {
        let (app, lib) = consumer_and_library("lib_bound");
        let mut sources: Vec<PathBuf> = (0..MAX_WATCHED_FILES)
            .map(|i| lib.join("src").join(format!("M{i}.ipe")))
            .collect();
        let at_bound = WatchScope::package(&app, &app, &sources, std::slice::from_ref(&lib));
        assert!(at_bound.is_ok_and(|scope| scope.file_count() == MAX_WATCHED_FILES));
        sources.push(app.join("src").join("Main.ipe"));
        let refused = WatchScope::package(&app, &app, &sources, std::slice::from_ref(&lib));
        assert!(matches!(
            refused,
            Err(ScopeError::TooManyFiles { found, max: MAX_WATCHED_FILES })
                if found == MAX_WATCHED_FILES + 1
        ));
    }

    /// A package nested inside its own library keeps the package's rule for its files, and the library's for the rest.
    #[test]
    fn a_package_nested_in_its_library_keeps_its_own_rule() {
        let (_, lib) = consumer_and_library("lib_ancestor");
        let app = lib.join("examples").join("demo");
        fs::create_dir_all(app.join("src")).unwrap();
        fs::create_dir_all(app.join("tests")).unwrap();
        let scope = WatchScope::package(&app, &app, &[], std::slice::from_ref(&lib)).unwrap();
        assert!(scope.is_relevant(&app.join("src").join("Main.ipe")));
        assert!(scope.is_relevant(&app.join("tests").join("fixture.json")));
        assert!(scope.is_relevant(&lib.join("src").join("Lib.ipe")));
        assert!(!scope.is_relevant(&lib.join("examples").join("Other.ipe")));
    }
}
