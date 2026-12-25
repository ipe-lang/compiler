//! Contained-relative-path newtype: a path proven to resolve strictly inside a
//! given project root.
//!
//! The single constructor [`ContainedRelPath::parse`] rejects any `..`
//! component, any absolute prefix, and any path that canonicalises to a
//! location outside the project root. A value of this type carries the proof
//! that the path it wraps does not escape the project directory, so downstream
//! traversal never re-encounters an unvalidated path.
//!
//! This type closes the `sourceRoot`-escape defect class: a manifest
//! `sourceRoot` that resolves outside the project directory is unrepresentable
//! past the manifest boundary — the escape is a typed [`PathEscape`] error,
//! never a silent traversal.

use std::path::{Component, Path, PathBuf};

/// Why a candidate path was rejected by [`ContainedRelPath::parse`].
#[derive(Debug, PartialEq, Eq)]
pub enum PathEscape {
    /// The path contains a `..` component. Even a benign-looking
    /// `src/../../src` is rejected at the component level before touching
    /// the filesystem.
    ParentTraversal,
    /// The path has an absolute prefix (starts with `/`, a drive letter, or a
    /// UNC root). An absolute prefix reroots the join entirely outside the
    /// base, discarding the project root silently.
    Absolute,
    /// The path passes the component check but, after canonicalisation against
    /// `root`, its resolved form is not a descendant of the canonicalised root.
    /// Covers exotic escapes via symlinks pointing outside the project tree.
    NotUnderRoot,
    /// The project root itself does not resolve, so nothing can be proven
    /// to lie inside it.
    RootUnresolvable(std::io::ErrorKind),
    /// An entry on the path is there but does not resolve (the lookup is
    /// denied, a link loop, a file used as a directory), so containment cannot
    /// be proven.
    Unresolvable(std::io::ErrorKind),
    /// A link on the path points at nothing, so where it leads cannot be
    /// checked.
    DanglingLink,
}

impl std::fmt::Display for PathEscape {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ParentTraversal => f.write_str(
                "the path contains a `..` component and would escape the project directory",
            ),
            Self::Absolute => {
                f.write_str("the path is absolute and would reroot outside the project directory")
            }
            Self::NotUnderRoot => f.write_str(
                "the path resolves outside the project directory \
                 (possibly via a symlink that points above the project root)",
            ),
            Self::RootUnresolvable(kind) => {
                write!(f, "the project directory could not be resolved: {kind}")
            }
            Self::Unresolvable(kind) => write!(
                f,
                "the path could not be resolved, so it cannot be proven to lie inside \
                 the project directory: {kind}"
            ),
            Self::DanglingLink => f.write_str(
                "a symlink on the path points at nothing, so it cannot be proven to lie \
                 inside the project directory",
            ),
        }
    }
}

/// Whether the walk may step past `level`, whose resolution failed with `failed`.
///
/// Only a level where nothing exists is stepped past: its name is then appended
/// to a resolved ancestor. A present entry that does not resolve is refused
/// with its own cause, so it is never taken for a path still to be created.
fn require_absent(level: &Path, failed: &std::io::Error) -> Result<(), PathEscape> {
    use std::io::ErrorKind::NotFound;
    if failed.kind() != NotFound {
        return Err(PathEscape::Unresolvable(failed.kind()));
    }
    match std::fs::symlink_metadata(level) {
        Err(error) if error.kind() == NotFound => Ok(()),
        Err(error) => Err(PathEscape::Unresolvable(error.kind())),
        Ok(meta) if meta.file_type().is_symlink() => Err(PathEscape::DanglingLink),
        // It appeared between the two lookups, so the first failure stands.
        Ok(_) => Err(PathEscape::Unresolvable(failed.kind())),
    }
}

/// A path proven to resolve strictly inside a given project root.
///
/// The only constructor is [`ContainedRelPath::parse`]; every value has already
/// been checked against its root. Use [`ContainedRelPath::resolved`] to obtain
/// the contained absolute path for filesystem operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContainedRelPath(PathBuf);

impl ContainedRelPath {
    /// Parse a manifest-supplied relative path against `root`.
    ///
    /// Rejects any `..` or absolute component before touching the filesystem,
    /// then canonicalises the joined path and asserts the result is a
    /// descendant of the canonicalised `root`. Returns [`PathEscape`] on any
    /// violation — never a silent traversal outside the project.
    ///
    /// # Errors
    ///
    /// - [`PathEscape::Absolute`] if `raw` has an absolute prefix.
    /// - [`PathEscape::ParentTraversal`] if `raw` contains a `..` component.
    /// - [`PathEscape::NotUnderRoot`] if the canonicalised result is not under
    ///   the canonicalised root (symlink escape, exotic OS path, etc.). When the
    ///   full join does not exist yet, its deepest *existing* ancestor is
    ///   canonicalised and containment-checked, then the still-nonexistent tail
    ///   is appended lexically — so a symlink ancestor cannot smuggle the tail
    ///   out of the root.
    /// - [`PathEscape::RootUnresolvable`] if `root` does not canonicalise.
    /// - [`PathEscape::Unresolvable`] if an entry on the path exists but does
    ///   not resolve.
    /// - [`PathEscape::DanglingLink`] if a link on the path points at nothing.
    pub fn parse(root: &Path, raw: &str) -> Result<Self, PathEscape> {
        let candidate = Path::new(raw);

        // Component-level pre-check: reject before any filesystem call.
        for component in candidate.components() {
            match component {
                Component::RootDir | Component::Prefix(_) => {
                    return Err(PathEscape::Absolute);
                }
                Component::ParentDir => {
                    return Err(PathEscape::ParentTraversal);
                }
                Component::CurDir | Component::Normal(_) => {}
            }
        }

        let joined = root.join(candidate);

        // The root must itself canonicalise; an unresolved root cannot contain
        // anything, so refuse rather than compare against an unresolved base.
        let canon_root = std::fs::canonicalize(root)
            .map_err(|error| PathEscape::RootUnresolvable(error.kind()))?;

        // Canonicalise the whole join, or else the deepest ancestor that exists:
        // this resolves every symlink there is, so one pointing outside the root
        // is caught here rather than followed. The names walked past hold no
        // `..` or absolute prefix (the component scan rejected those) and name
        // nothing yet, so appending them stays inside the resolved ancestor.
        let mut ancestor = joined.as_path();
        let mut absent = Vec::new();
        let mut resolved = loop {
            match std::fs::canonicalize(ancestor) {
                Ok(canon) => break canon,
                Err(failed) => require_absent(ancestor, &failed)?,
            }
            match (ancestor.file_name(), ancestor.parent()) {
                (Some(name), Some(parent)) => {
                    absent.push(name);
                    ancestor = parent;
                }
                // Walked past every ancestor without one resolving: there is no
                // base to contain the path. Fail closed.
                _ => return Err(PathEscape::Unresolvable(std::io::ErrorKind::NotFound)),
            }
        };

        if !resolved.starts_with(&canon_root) {
            return Err(PathEscape::NotUnderRoot);
        }

        resolved.extend(absent.iter().rev());
        Ok(Self(resolved))
    }

    /// The resolved absolute path, guaranteed to lie under the root it was
    /// parsed with.
    #[must_use]
    pub fn resolved(&self) -> &Path {
        &self.0
    }
}

/// A path resolved by [`std::fs::canonicalize`].
///
/// The value is absolute, every symlink on it followed, with no `.` or `..`
/// component. Containment is decided only between two values of this type, so
/// a relative, `..`-bearing, or symlinked spelling is never compared against a
/// resolved root. Its role is source-analysis containment; a jail bind uses
/// `ipe_sandbox::CanonicalPath`, whose refusals name the jail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedPath(PathBuf);

impl ResolvedPath {
    /// Canonicalise `path`, which must exist.
    ///
    /// # Errors
    ///
    /// The [`std::io::Error`] [`std::fs::canonicalize`] returns: `NotFound`
    /// for a path that does not exist.
    pub fn of(path: &Path) -> std::io::Result<Self> {
        std::fs::canonicalize(path).map(Self)
    }

    /// Whether `self` lies strictly beneath `root`, never `root` itself.
    #[must_use]
    pub fn is_strictly_under(&self, root: &Self) -> bool {
        self.0 != root.0 && self.0.starts_with(&root.0)
    }

    /// The resolved path.
    #[must_use]
    pub fn as_path(&self) -> &Path {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a fresh temp dir with an `src/` subdirectory and return the root.
    fn fresh_root(name: &str) -> PathBuf {
        let root =
            ipe_test_temp::temp_root().join(format!("ipe_crp_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("src")).expect("create src/");
        root
    }

    // ── Happy-path ────────────────────────────────────────────────────────────

    #[test]
    fn accepts_in_tree_relative_path() {
        let root = fresh_root("accept");
        let result = ContainedRelPath::parse(&root, "src");
        let _ = std::fs::remove_dir_all(&root);
        let crp = result.expect("'src' is in-tree and must be accepted");
        assert!(crp.resolved().starts_with(&root));
    }

    #[test]
    fn accepts_nested_in_tree_path() {
        let root = fresh_root("nested");
        std::fs::create_dir_all(root.join("src/Lib")).expect("create Lib/");
        let result = ContainedRelPath::parse(&root, "src/Lib");
        let _ = std::fs::remove_dir_all(&root);
        result.expect("nested in-tree path must be accepted");
    }

    #[test]
    fn accepts_dot_as_root_itself() {
        let root = fresh_root("dot");
        let result = ContainedRelPath::parse(&root, ".");
        let _ = std::fs::remove_dir_all(&root);
        result.expect("'.' resolves to the root and must be accepted");
    }

    // ── Refusals ──────────────────────────────────────────────────────────────

    /// A manifest `sourceRoot = "../.."` must be a typed refusal, never a
    /// traversal outside the project directory. This proves the primary escape
    /// vector is unrepresentable past the manifest boundary.
    #[test]
    fn rejects_parent_traversal_dotdot() {
        let root = fresh_root("dotdot");
        let result = ContainedRelPath::parse(&root, "../..");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            result.expect_err("'../..' must be rejected"),
            PathEscape::ParentTraversal,
            "a `..` component must yield ParentTraversal"
        );
    }

    #[test]
    fn rejects_single_dotdot() {
        let root = fresh_root("single_dotdot");
        let result = ContainedRelPath::parse(&root, "..");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            result.expect_err("'..' must be rejected"),
            PathEscape::ParentTraversal
        );
    }

    #[test]
    fn rejects_absolute_path_unix() {
        let root = fresh_root("abs");
        let result = ContainedRelPath::parse(&root, "/etc/passwd");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            result.expect_err("absolute path must be rejected"),
            PathEscape::Absolute,
            "an absolute path must yield Absolute"
        );
    }

    #[test]
    fn rejects_embedded_dotdot() {
        // `src/../../secret` embeds a `..` that escapes through the root.
        let root = fresh_root("embedded_dotdot");
        let result = ContainedRelPath::parse(&root, "src/../../secret");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            result.expect_err("embedded '../../' must be rejected"),
            PathEscape::ParentTraversal
        );
    }

    /// A symlink in the project tree that points outside the project root must
    /// be caught by the canonicalisation step and yield `NotUnderRoot`.
    #[cfg(unix)]
    #[test]
    fn rejects_symlink_escape_via_not_under_root() {
        let root = fresh_root("symlink_escape");
        // Create a symlink inside the project pointing to a location outside it.
        let link = root.join("escape");
        std::os::unix::fs::symlink("/tmp", &link).expect("create symlink");
        let result = ContainedRelPath::parse(&root, "escape");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            result.expect_err("symlink pointing outside root must be rejected"),
            PathEscape::NotUnderRoot,
            "a symlink escaping the project root must yield NotUnderRoot"
        );
    }

    /// A symlink ancestor pointing outside the root must not smuggle a
    /// *nonexistent* tail out of the project. `root/link/new` where
    /// `link -> /tmp` must be refused, not accepted via a lexical fallback.
    #[cfg(unix)]
    #[test]
    fn rejects_symlink_ancestor_escape_for_nonexistent_tail() {
        let root = fresh_root("symlink_ancestor");
        let link = root.join("link");
        std::os::unix::fs::symlink("/tmp", &link).expect("create symlink");
        // `new` does not exist under the symlink target.
        let result = ContainedRelPath::parse(&root, "link/new");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            result.expect_err("a symlink-ancestor escape must be rejected"),
            PathEscape::NotUnderRoot,
            "a nonexistent tail under an escaping symlink ancestor must yield NotUnderRoot"
        );
    }

    /// A legitimate not-yet-created path under a project root that is itself
    /// reached through a symlink must be accepted — the canonicalised existing
    /// ancestor lies under the canonicalised root.
    #[cfg(unix)]
    #[test]
    fn accepts_new_path_under_symlinked_root() {
        let real = fresh_root("symlinked_root_real");
        let link = ipe_test_temp::temp_root().join(format!(
            "ipe_crp_symlinked_root_link_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&real, &link).expect("create root symlink");
        // `src/New` does not exist; `src` does. The root is behind `link`.
        let result = ContainedRelPath::parse(&link, "src/New");
        let _ = std::fs::remove_file(&link);
        let _ = std::fs::remove_dir_all(&real);
        let crp = result.expect("a new path under a symlinked root must be accepted");
        assert!(
            crp.resolved().ends_with("src/New"),
            "the resolved path must carry the nonexistent tail"
        );
    }

    /// A not-yet-created path with an entirely in-tree existing ancestor is
    /// accepted, and the resolved value carries the nonexistent tail.
    #[test]
    fn accepts_nonexistent_tail_under_in_tree_ancestor() {
        let root = fresh_root("nonexistent_tail");
        let canon_src = std::fs::canonicalize(root.join("src")).expect("canonicalise src/");
        let result = ContainedRelPath::parse(&root, "src/Generated");
        let _ = std::fs::remove_dir_all(&root);
        let crp = result.expect("a nonexistent tail under an in-tree ancestor must be accepted");
        assert_eq!(
            crp.resolved(),
            canon_src.join("Generated"),
            "the resolved path is the canonical existing ancestor plus the new tail"
        );
    }

    /// A root that does not resolve is named as such, never as an escape.
    #[test]
    fn an_unresolvable_root_is_not_reported_as_an_escape() {
        let root = fresh_root("root_gone");
        let result = ContainedRelPath::parse(&root.join("gone"), "src");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            result,
            Err(PathEscape::RootUnresolvable(std::io::ErrorKind::NotFound))
        );
    }

    /// A dangling link is not a path still to be created: where it leads cannot
    /// be checked, so it is refused.
    #[cfg(unix)]
    #[test]
    fn rejects_a_dangling_link_as_a_path_to_create() {
        let root = fresh_root("dangling");
        std::os::unix::fs::symlink("../ipe_crp_nowhere", root.join("late"))
            .expect("create dangling link");
        let leaf = ContainedRelPath::parse(&root, "late");
        let below = ContainedRelPath::parse(&root, "late/new");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(leaf, Err(PathEscape::DanglingLink));
        assert_eq!(below, Err(PathEscape::DanglingLink));
    }

    /// A link loop is refused with its own cause.
    #[cfg(unix)]
    #[test]
    fn rejects_a_link_loop_as_unresolvable() {
        let root = fresh_root("link_loop");
        std::os::unix::fs::symlink("loop", root.join("loop")).expect("create link loop");
        let result = ContainedRelPath::parse(&root, "loop/x");
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(result, Err(PathEscape::Unresolvable(_))),
            "got {result:?}"
        );
    }

    /// A file used as a directory is refused with its own cause.
    #[cfg(unix)]
    #[test]
    fn rejects_a_path_through_a_file_as_unresolvable() {
        let root = fresh_root("through_file");
        std::fs::write(root.join("src/X.ipe"), "").expect("write X.ipe");
        let result = ContainedRelPath::parse(&root, "src/X.ipe/y");
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            result,
            Err(PathEscape::Unresolvable(std::io::ErrorKind::NotADirectory))
        );
    }

    // ── ResolvedPath ──────────────────────────────────────────────────────────

    #[test]
    fn resolved_path_is_strictly_under_its_parent_only() {
        let root = fresh_root("resolved_under");
        std::fs::write(root.join("src/X.ipe"), "").expect("write X.ipe");
        let src = ResolvedPath::of(&root.join("src"));
        let file = ResolvedPath::of(&root.join("src/../src/X.ipe"));
        let top = ResolvedPath::of(&root);
        let _ = std::fs::remove_dir_all(&root);
        let (src, file, top) = (
            src.expect("src/ resolves"),
            file.expect("a `..`-bearing spelling of X.ipe resolves"),
            top.expect("root resolves"),
        );
        assert!(file.is_strictly_under(&src));
        assert!(file.is_strictly_under(&top));
        assert!(
            !src.is_strictly_under(&src),
            "a root is not strictly under itself"
        );
        assert!(
            !top.is_strictly_under(&src),
            "a parent is not under its child"
        );
    }

    #[test]
    fn resolved_path_refuses_a_missing_path_as_not_found() {
        let root = fresh_root("resolved_missing");
        let result = ResolvedPath::of(&root.join("src/Missing.ipe"));
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(&result, Err(e) if e.kind() == std::io::ErrorKind::NotFound),
            "a missing path must be a NotFound refusal, got {result:?}"
        );
    }

    #[test]
    fn resolved_path_prefix_is_component_wise() {
        let root = fresh_root("resolved_prefix");
        std::fs::create_dir_all(root.join("srcx")).expect("create srcx/");
        let src = ResolvedPath::of(&root.join("src"));
        let sibling = ResolvedPath::of(&root.join("srcx"));
        let _ = std::fs::remove_dir_all(&root);
        let (src, sibling) = (
            src.expect("src/ resolves"),
            sibling.expect("srcx/ resolves"),
        );
        assert!(
            !sibling.is_strictly_under(&src),
            "`srcx` shares a string prefix with `src` but is not under it"
        );
    }

    // ── PathEscape Display ────────────────────────────────────────────────────

    #[test]
    fn path_escape_display_is_human_readable() {
        let msgs = [
            PathEscape::ParentTraversal.to_string(),
            PathEscape::Absolute.to_string(),
            PathEscape::NotUnderRoot.to_string(),
        ];
        for m in &msgs {
            assert!(!m.is_empty(), "PathEscape display must not be empty");
        }
    }
}
