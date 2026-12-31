//! Ipê-owned output directories, the only places the CLI may clean or overwrite.
//!
//! Every build product (`build`, `run`, `watch`, `release`, the `doc` site, the
//! bundle packager, a recorded session) lands inside a directory this module has
//! proven ipe owns. Ownership is explicit on disk: an [`OWNERSHIP_MARKER`] file
//! ipe writes when it claims an output root or a product area of one, created
//! or found empty. A directory that
//! already holds anything but carries no marker is user territory and is
//! refused — ipe never cleans, prunes, or overwrites inside it.
//!
//! Three types carry the proof:
//!
//! - [`OwnedDir`] — a marked directory that is not a symlink. The emit pipeline
//!   claims one for every crate it writes, so even a library caller cannot prune
//!   a user tree.
//! - [`OwnedPath`] — a path under an [`OwnedDir`] made of plain components with
//!   no symlink at any level. A marked directory can still arrive with planted
//!   symlinks (a cloned repository may force-add `out/`), so every product write,
//!   copy, prune and removal takes an [`OwnedPath`] and re-checks each level as it
//!   creates it; the final file is always replaced by a rename, never written
//!   through. Each level is held open and the next opened through it without
//!   following a link, so a level swapped for a link between the check and the
//!   act cannot redirect it.
//! - [`OutputRoot`] — the CLI's output root (`<project>/out`, or `--out <dir>`),
//!   additionally proven disjoint from the project's sources and from every
//!   [`ReservedName`] directory (version-control metadata, any ipe cache
//!   namespace). Products go in fixed subdirectories ([`OutputArea`]) of it, so no
//!   product name can clash with a user file. A claim holds the deepest existing
//!   level of the root's path (the anchor) and never follows a link from it
//!   down; the levels above the anchor are not ipe's and are opened following
//!   links, so disjointness is proven again on the anchor's canonical path. The
//!   root itself and the leaf area are always claimed (created and marked, or
//!   adopted). The anchor below the root and the levels above the root are
//!   never the output: each is held as found or created as a plain directory,
//!   and is never marked, so a marker always means "an output root or an area
//!   of one", never "a directory ipe passed through". The areas between root
//!   and leaf lie inside the claimed root: each passes the one claim decision
//!   before anything is created inside it, unless it already holds user
//!   entries, in which case it is passed through unmarked.
//!
//! A tree ipe hands over to the user (`ipe release eject`) goes through [`HandoverRoot`]
//! and [`HandoverDir`] instead: it must lie outside every tree ipe owns or may
//! delete, and claiming it marks no ancestor, so once its own marker is dropped
//! nothing ipe later cleans can contain it.

use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use ipe_canon::const_str_eq;
use ipe_fs_open::{ByteCap, OpenRefusal, RegularFile};
use ipe_sandbox::VcsKind;

use crate::io_bounded::{self, FinalLink};
use crate::{CliError, text};

pub(crate) mod held;
mod proven;

use proven::{ProvenOutPath, prove_parent_steps};

/// The file whose presence marks a directory as ipe-owned.
pub const OWNERSHIP_MARKER: &str = ".ipe-output";

/// The file a claim creates and locks while it turns a directory into ipe output.
///
/// Its no-replace create linearizes claimants and its exclusive lock
/// serializes them; it is unlinked when the claim commits.
pub const CLAIM_FILE: &str = ".ipe-output.claim";

/// How long a claim waits before it tries a held claim file again.
const CLAIM_POLL: std::time::Duration = std::time::Duration::from_millis(50);

/// How many times a claim tries before refusing the directory as busy.
const MAX_CLAIM_POLLS: u32 = 200;
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the claim wait bound drops to no try at all [ledger #boundary]
const _: () = assert!(MAX_CLAIM_POLLS > 0);

/// The per-project namespace directory ipe keeps its caches in.
pub const CACHE_NAMESPACE_DIR: &str = ipe_ffi::driver::CACHE_NAMESPACE_DIR;

/// The package cache entry inside [`CACHE_NAMESPACE_DIR`].
pub const PACKAGES_SUBDIR: &str = "packages";

/// A directory name no output may sit under, whichever project it belongs to.
///
/// Matched per path component as a case-folding volume may open it
/// ([`ipe_fs_open::may_open_as`]), fail closed on a case-sensitive one.
/// The set is closed: every variant has a directory name and a version-control
/// kind through an exhaustive `match`, and a build-time check ties
/// [`ReservedName::ALL`] to the declaration order, so none lacks a slot.
/// `CacheNamespace` stays the last variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservedName {
    /// Git metadata (`.git`).
    Git,
    /// Mercurial metadata (`.hg`).
    Mercurial,
    /// Jujutsu metadata (`.jj`).
    Jujutsu,
    /// Darcs metadata (`_darcs`).
    Darcs,
    /// An ipe cache namespace ([`CACHE_NAMESPACE_DIR`]).
    ///
    /// `ipe clean` and the FFI binding regeneration delete its contents by name
    /// alone, in whichever project holds it, so nothing ipe writes elsewhere may
    /// live there.
    CacheNamespace,
}

impl ReservedName {
    /// Every reserved name, once each, in declaration order.
    const ALL: [Self; Self::CacheNamespace as usize + 1] = [
        Self::Git,
        Self::Mercurial,
        Self::Jujutsu,
        Self::Darcs,
        Self::CacheNamespace,
    ];

    /// The reserved directory name.
    #[must_use]
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::Git => VcsKind::Git.entry_name(),
            Self::Mercurial => VcsKind::Mercurial.entry_name(),
            Self::Jujutsu => VcsKind::Jujutsu.entry_name(),
            Self::Darcs => VcsKind::Darcs.entry_name(),
            Self::CacheNamespace => CACHE_NAMESPACE_DIR,
        }
    }

    /// The version-control system whose metadata the name holds, if any.
    const fn vcs(self) -> Option<VcsKind> {
        match self {
            Self::Git => Some(VcsKind::Git),
            Self::Mercurial => Some(VcsKind::Mercurial),
            Self::Jujutsu => Some(VcsKind::Jujutsu),
            Self::Darcs => Some(VcsKind::Darcs),
            Self::CacheNamespace => None,
        }
    }
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if `ALL` drifts from the variant order [ledger #boundary]
const _: () = assert!({
    let mut rest = ReservedName::ALL.as_slice();
    let mut slot = 0;
    let mut in_order = true;
    while let [head, tail @ ..] = rest {
        in_order = in_order && *head as usize == slot;
        slot += 1;
        rest = tail;
    }
    in_order
});

impl ReservedName {
    /// The reserved name a case-folding volume may open `component` as
    /// ([`ipe_fs_open::may_open_as`]).
    fn of(component: &std::ffi::OsStr) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|reserved| ipe_fs_open::may_open_as(component, reserved.dir_name()))
    }
}

/// Whether no two reserved names are equal in any ASCII case.
const fn reserved_names_distinct() -> bool {
    let mut rows: &[ReservedName] = &ReservedName::ALL;
    while let [row, rest @ ..] = rows {
        let mut others = rest;
        while let [other, tail @ ..] = others {
            if row
                .dir_name()
                .as_bytes()
                .eq_ignore_ascii_case(other.dir_name().as_bytes())
            {
                return false;
            }
            others = tail;
        }
        rows = rest;
    }
    true
}

/// Whether every reserved name is one plain path component on every platform.
///
/// Non-empty, neither `.` nor `..`, ASCII, and free of `/`, `\`, `:` and NUL.
const fn reserved_names_plain() -> bool {
    let mut rows: &[ReservedName] = &ReservedName::ALL;
    while let [row, rest @ ..] = rows {
        let name = row.dir_name().as_bytes();
        if matches!(name, [] | [b'.'] | [b'.', b'.']) {
            return false;
        }
        let mut bytes = name;
        while let [byte, tail @ ..] = bytes {
            if !byte.is_ascii() || matches!(*byte, b'/' | b'\\' | b':' | 0) {
                return false;
            }
            bytes = tail;
        }
        rows = rest;
    }
    true
}

/// Whether every version-control kind has a reserved row named as the kind names its metadata.
///
/// A row that claims a kind under any other name fails too.
const fn every_vcs_kind_reserved() -> bool {
    let mut rows: &[ReservedName] = &ReservedName::ALL;
    while let [row, rest @ ..] = rows {
        if let Some(kind) = row.vcs()
            && !const_str_eq(row.dir_name(), kind.entry_name())
        {
            return false;
        }
        rows = rest;
    }
    let mut kinds: &[VcsKind] = &VcsKind::ALL;
    while let [kind, rest @ ..] = kinds {
        if !reserves_vcs_kind(*kind) {
            return false;
        }
        kinds = rest;
    }
    true
}

/// Whether some reserved row names `kind` and its metadata entry.
const fn reserves_vcs_kind(kind: VcsKind) -> bool {
    let mut rows: &[ReservedName] = &ReservedName::ALL;
    while let [row, rest @ ..] = rows {
        if let Some(named) = row.vcs()
            && const_str_eq(named.entry_name(), kind.entry_name())
            && const_str_eq(row.dir_name(), kind.entry_name())
        {
            return true;
        }
        rows = rest;
    }
    false
}

/// Whether `names` holds `name`, byte for byte.
const fn lists_name(names: &[&str], name: &str) -> bool {
    let mut rest = names;
    while let [listed, tail @ ..] = rest {
        if const_str_eq(listed, name) {
            return true;
        }
        rest = tail;
    }
    false
}

// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if two reserved names collide in any ASCII case [ledger #boundary]
const _: () = assert!(reserved_names_distinct());
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a reserved name is not one plain path component [ledger #boundary]
const _: () = assert!(reserved_names_plain());
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if a version-control kind has no reserved row [ledger #boundary]
const _: () = assert!(every_vcs_kind_reserved());
// The watcher cannot import this crate, so its copies of the layout names are asserted equal here.
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the BUILD if the watcher's excluded directories or manifest name drift from the project layout [ledger #boundary]
const _: () = assert!(
    lists_name(ipe_watch::scope::EXCLUDED_DIR_NAMES, CACHE_NAMESPACE_DIR)
        && lists_name(
            ipe_watch::scope::EXCLUDED_DIR_NAMES,
            crate::cache::CACHE_DIR_NAME
        )
        && lists_name(ipe_watch::scope::EXCLUDED_DIR_NAMES, DEFAULT_OUTPUT_DIR)
        && const_str_eq(
            ipe_watch::scope::MANIFEST_FILE,
            crate::package_manifest::PACKAGE_IPE
        )
);

/// Whether `a` and `b` hold the same names in the same order, byte for byte.
#[cfg(test)]
const fn same_names(a: &[&str], b: &[&str]) -> bool {
    let (mut a, mut b) = (a, b);
    loop {
        match (a, b) {
            ([], []) => return true,
            ([x, a_tail @ ..], [y, b_tail @ ..]) if const_str_eq(x, y) => {
                a = a_tail;
                b = b_tail;
            }
            _ => return false,
        }
    }
}

/// Whether `a` and `b` hold the same component paths in the same order, component by component.
#[cfg(test)]
const fn same_markers(a: &[&[&str]], b: &[&[&str]]) -> bool {
    let (mut a, mut b) = (a, b);
    loop {
        match (a, b) {
            ([], []) => return true,
            ([x, a_tail @ ..], [y, b_tail @ ..]) if same_names(x, y) => {
                a = a_tail;
                b = b_tail;
            }
            _ => return false,
        }
    }
}

/// Whether `names` are the [`ReservedName::ALL`] directory names, in order.
#[cfg(test)]
const fn reserved_names_are(names: &[&str]) -> bool {
    let (mut rows, mut names): (&[ReservedName], &[&str]) = (&ReservedName::ALL, names);
    loop {
        match (rows, names) {
            ([], []) => return true,
            ([row, rows_tail @ ..], [name, names_tail @ ..])
                if const_str_eq(row.dir_name(), name) =>
            {
                rows = rows_tail;
                names = names_tail;
            }
            _ => return false,
        }
    }
}

// The test temp root cannot import this crate, so its copies of the project markers and reserved names are asserted equal here.
#[cfg(test)]
// IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — compile-time `const` assertion (not a runtime panic); fails the test BUILD if the temp-root proof's markers or reserved names drift from the project layout [ledger #boundary]
const _: () = assert!(
    same_markers(
        &ipe_test_temp::PROJECT_MARKERS,
        &[
            &[crate::package_manifest::PACKAGE_IPE],
            &[crate::project::IPE_TOML],
            &ipe_ffi::driver::FFI_CACHE_COMPONENTS,
        ]
    ) && reserved_names_are(&ipe_test_temp::RESERVED_COMPONENTS)
);

/// The first line of every [`OWNERSHIP_MARKER`].
///
/// A same-named file without it is not proof of ownership.
const MARKER_HEADER: &str = "ipe-output v1";

/// The full marker text written on claim.
const MARKER_TEXT: &str = "ipe-output v1\n\
# This directory is generated by ipe. ipe may overwrite or delete anything in it.\n\
# Keep no hand-written files here; `ipe clean` removes it.\n";

/// Bytes read from a marker to check its header.
///
/// The marker is tiny, so the read is bounded regardless of what sits there.
const MARKER_READ_CAP: ipe_fs_open::ByteCap =
    ipe_fs_open::ByteCap::from_nonzero(match std::num::NonZeroU64::new(64) {
        Some(cap) => cap,
        None => std::num::NonZeroU64::MIN,
    });

/// Why a location was refused as ipe output.
#[derive(Debug)]
pub enum OutputRefusal {
    /// The path, or a directory on the way to it, is a symbolic link.
    Symlink(PathBuf),
    /// The path exists but is not a directory.
    NotADirectory(PathBuf),
    /// The directory holds files but no ownership marker: it is user-owned.
    NotIpeOwned(PathBuf),
    /// The output would be the project root itself.
    ProjectRoot(PathBuf),
    /// The output is an ancestor of the project (it would contain the sources).
    ContainsProject {
        /// The refused output path.
        out: PathBuf,
        /// The project root it contains.
        project: PathBuf,
    },
    /// The output lies inside the project's source root.
    InsideSources {
        /// The refused output path.
        out: PathBuf,
        /// The source root it would sit in.
        sources: PathBuf,
    },
    /// The project's source root cannot be resolved.
    ///
    /// Without it, the output cannot be proven to stay out of the sources.
    UnresolvedSources(PathBuf),
    /// The output lies inside a directory with a [`ReservedName`].
    InsideReservedDir {
        /// The refused output path.
        out: PathBuf,
        /// The reserved name on its resolved path.
        reserved: ReservedName,
    },
    /// A directory handed over to the user would sit inside a tree ipe owns.
    ///
    /// ipe may delete that tree (`ipe clean`), taking the user's files with it.
    InsideIpeOwned {
        /// The refused output path.
        out: PathBuf,
        /// The ipe-owned tree that contains it.
        owner: PathBuf,
    },
    /// A directory handed over to the user would sit inside a directory an ipe claim is turning into ipe's.
    ///
    /// Only a claim file is there, no marker yet: the claim may still publish
    /// one, making the tree ipe's.
    InsideClaim {
        /// The refused output path.
        out: PathBuf,
        /// The directory holding the claim file.
        owner: PathBuf,
    },
    /// A `..` of the path does not climb out of an existing directory that is not a link.
    ///
    /// Only out of such a directory do the lexical and the real parent agree on
    /// every platform; a `..` over a missing level, a file, a link, or the root
    /// has no landing point that can be proven.
    ParentTraversal(PathBuf),
    /// The path names no single absolute place on every platform.
    ///
    /// A Windows drive-relative path (`C:x`) depends on a per-drive working
    /// directory, and a `/` inside a verbatim (`\\?\`) component is a separator
    /// on some platforms and part of a name on others. A `.` or `..` inside a
    /// verbatim path is a literal name there, not a step. The prefix must be
    /// an `ipe_fs_open::PlaceablePrefix`: a drive, or a `\\server\share` whose
    /// server and share Windows each opens as spelled (a host, computer,
    /// `wsl$` or web-folder server name); a device namespace (`\\.\pipe`) or
    /// another verbatim root (`\\?\GLOBALROOT`, `\\?\Volume{..}`) names no
    /// directory tree. And Windows opens a name with a trailing `.` or space, a
    /// `:`, or a device stem (`NUL`, `COM1`) as some other entry than the one
    /// spelled.
    Unplaceable(PathBuf),
    /// The working directory a relative request is walked on from names no single absolute place.
    ///
    /// The same rules as [`OutputRefusal::Unplaceable`] hold for the part of
    /// the walk the working directory supplies; the cause is the working
    /// directory (a `\\?\Volume{..}` path, a device namespace, a rooted `\x`
    /// with no drive to stand on), so it is named, not the request.
    UnplaceableCwd {
        /// The working directory.
        cwd: PathBuf,
        /// The request walked on from it.
        request: PathBuf,
    },
    /// A listed entry has a name no held handle can open, so ipe cannot inspect or remove it.
    ///
    /// On Windows a name that is not valid Unicode, or one Win32 reserves,
    /// cannot be opened handle-relative; the directory is left untouched.
    UnnameableEntry(PathBuf),
    /// An ejected project must go to a fresh (absent or empty) directory.
    ///
    /// The result is handed to the user, so nothing already there may be replaced.
    NotFresh(PathBuf),
    /// A tree about to be handed over holds no regular `Cargo.lock`.
    ///
    /// Without it, its first build resolves a dependency set ipe never tested.
    HandoverUnlocked(PathBuf),
    /// A tree about to be handed over holds ipe's build cache, named by a per-user secret.
    HandoverCarriesCache(PathBuf),
    /// A product path held a component other than a plain name.
    UnsafeComponent(PathBuf),
    /// A file reached by a directory walk resolves outside the project.
    OutsideProject {
        /// The file the walk reached.
        path: PathBuf,
        /// The project root it escapes.
        root: PathBuf,
    },
    /// An owned directory's path now names a different directory than the one claimed.
    Replaced(PathBuf),
    /// A directory tree nests deeper than a walk over it is allowed to descend.
    TooDeep {
        /// The level at which the walk stopped.
        path: PathBuf,
        /// The deepest nesting the walk descends.
        limit: usize,
    },
    /// A directory on the path is a Windows reparse point ipe cannot see through.
    ///
    /// A cloud-sync folder, a mount point, or a deduplicated directory may
    /// lead anywhere, so ipe refuses to act inside one.
    ReparsePoint(PathBuf),
    /// An entry another program holds open, so ipe cannot remove or replace it.
    ///
    /// On Windows an editor, a file indexer, or antivirus holding a file or
    /// directory without delete sharing blocks its removal until released.
    InUse(PathBuf),
    /// A file the system refuses to let ipe replace.
    ///
    /// On Windows a read-only file, or one whose access list refuses this
    /// user, cannot be renamed over; it is left as it was.
    ReplaceDenied(PathBuf),
    /// Another ipe process still holds the directory's claim after the wait bound.
    ClaimBusy {
        /// The directory being claimed.
        dir: PathBuf,
        /// How long this claim waited.
        waited: std::time::Duration,
    },
    /// The filesystem refused the claim's advisory lock, so no claim can be serialized.
    ClaimLockUnavailable {
        /// The directory being claimed.
        dir: PathBuf,
        /// What the lock attempt answered.
        kind: std::io::ErrorKind,
    },
    /// A claim that crashed after publishing its marker left foreign entries beside it.
    ///
    /// Both the marker and the claim file are kept for the user to inspect.
    ClaimInterrupted(PathBuf),
    /// A claim that crashed while publishing its marker left one ipe cannot read as genuine.
    ///
    /// Its claim file is gone; only the marker name is left for the user to inspect.
    ClaimMarkerUnfinished(PathBuf),
    /// A claim is running on the directory, or a crashed one awaits takeover.
    ClaimInFlight(PathBuf),
}

impl std::fmt::Display for OutputRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let message = match self {
            Self::Symlink(p) => text::output_symlink(&p.display()),
            Self::NotADirectory(p) => text::output_not_a_directory(&p.display()),
            Self::NotIpeOwned(p) => text::output_not_ipe_owned(&p.display(), &OWNERSHIP_MARKER),
            Self::ProjectRoot(p) => text::output_project_root(&p.display()),
            Self::ContainsProject { out, project } => {
                text::output_contains_project(&out.display(), &project.display())
            }
            Self::InsideSources { out, sources } => {
                text::output_inside_sources(&out.display(), &sources.display())
            }
            Self::UnresolvedSources(p) => text::output_unresolved_sources(&p.display()),
            Self::InsideIpeOwned { out, owner } => {
                text::output_inside_ipe_owned(&out.display(), &owner.display())
            }
            Self::InsideClaim { out, owner } => {
                text::output_inside_claim(&out.display(), &owner.display(), &CLAIM_FILE)
            }
            Self::InsideReservedDir {
                out,
                reserved:
                    reserved @ (ReservedName::Git
                    | ReservedName::Mercurial
                    | ReservedName::Jujutsu
                    | ReservedName::Darcs),
            } => text::output_inside_vcs(&out.display(), &reserved.dir_name()),
            Self::InsideReservedDir {
                out,
                reserved: ReservedName::CacheNamespace,
            } => text::output_inside_cache_namespace(&out.display(), &CACHE_NAMESPACE_DIR),
            Self::ParentTraversal(p) => text::output_parent_traversal(&p.display()),
            Self::Unplaceable(p) => text::output_unplaceable(&p.display()),
            Self::UnplaceableCwd { cwd, request } => {
                text::output_unplaceable_cwd(&cwd.display(), &request.display())
            }
            Self::UnnameableEntry(p) => text::output_unnameable_entry(&p.display()),
            Self::NotFresh(p) => text::output_not_fresh(&p.display()),
            Self::HandoverUnlocked(p) => text::output_handover_unlocked(&p.display()),
            Self::HandoverCarriesCache(p) => {
                text::output_handover_cache(&p.display(), &crate::cache::CACHE_DIR_NAME)
            }
            Self::UnsafeComponent(p) => text::output_unsafe_component(&p.display()),
            Self::OutsideProject { path, root } => {
                text::output_outside_project(&path.display(), &root.display())
            }
            Self::Replaced(p) => text::output_replaced(&p.display()),
            Self::TooDeep { path, limit } => text::output_too_deep(&path.display(), limit),
            Self::ReparsePoint(p) => text::output_reparse_point(&p.display()),
            Self::InUse(p) => text::output_in_use(&p.display()),
            Self::ReplaceDenied(p) => text::output_replace_denied(&p.display()),
            Self::ClaimBusy { dir, waited } => {
                text::output_claim_busy(&dir.display(), &waited.as_secs(), &CLAIM_FILE)
            }
            Self::ClaimLockUnavailable { dir, kind } => {
                text::output_claim_lock_unavailable(&dir.display(), kind)
            }
            Self::ClaimInterrupted(p) => {
                text::output_claim_interrupted(&p.display(), &OWNERSHIP_MARKER, &CLAIM_FILE)
            }
            Self::ClaimMarkerUnfinished(p) => {
                text::output_claim_marker_unfinished(&p.display(), &OWNERSHIP_MARKER)
            }
            Self::ClaimInFlight(p) => text::output_claim_in_flight(&p.display()),
        };
        f.write_str(&message)
    }
}

impl From<OutputRefusal> for CliError {
    fn from(refusal: OutputRefusal) -> Self {
        Self::OutputRefused(refusal)
    }
}

/// A directory proven ipe-owned: not a symlink, and carrying the marker.
///
/// Built only by a disjointness-proving claim ([`OutputRoot::claim`],
/// [`AreaClaim::claim`], [`HandoverRoot::claim`]) or below one
/// ([`OwnedDir::child`]). It also records the directory's identity (device and
/// inode, or volume and file index): every [`OwnedPath`] operation refuses to
/// act once the path names a different directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedDir {
    path: PathBuf,
    id: held::DirId,
}

impl OwnedDir {
    /// Claim `path` for ipe output.
    ///
    /// - Absent: created — with every missing ancestor, each a plain unmarked
    ///   directory — and marked.
    /// - Present, empty: claimed, and the marker written.
    /// - Present with the marker: already ipe's.
    /// - Anything else — a symlink, a file, a non-empty unmarked directory — is
    ///   refused and left untouched.
    ///
    /// `path` is made absolute first, every `..` resolved only out of a proven
    /// plain directory, so no platform ever reads a `..` its own way during the
    /// claim.
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] on a refusal, an unproven `..`
    /// ([`OutputRefusal::ParentTraversal`]) included; [`CliError::Io`] on a
    /// filesystem failure.
    #[cfg(test)]
    pub fn claim(path: &Path) -> Result<Self, CliError> {
        claim_owned(prove_parent_steps(path)?)
    }

    /// Prove the path still names the directory that was claimed.
    ///
    /// A process that wrote into the directory by path (cargo, wasm-bindgen)
    /// is checked with this once it exits: a directory swapped while it ran
    /// fails the build rather than being trusted.
    ///
    /// # Errors
    /// [`OutputRefusal::Replaced`] when the path is absent or another
    /// directory; [`OutputRefusal::Symlink`] or [`OutputRefusal::NotADirectory`]
    /// when it is a link or not a directory; [`CliError::Io`] on a filesystem
    /// failure.
    pub fn verify(&self) -> Result<(), CliError> {
        match held::HeldDir::open(&self.path, crate::PathRole::BuildOutput)? {
            Some(dir) if dir.id()? == self.id => Ok(()),
            Some(_) | None => Err(OutputRefusal::Replaced(self.path.clone()).into()),
        }
    }

    /// The owned directory's path.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The identity of the directory that was claimed.
    ///
    /// A reader that opens the owned tree through its own handle compares the
    /// directory it opened against this before reading below it.
    #[must_use]
    pub const fn id(&self) -> held::DirId {
        self.id
    }

    /// Claim the owned subdirectory `name`, a single plain path component.
    ///
    /// # Errors
    /// [`OutputRefusal::UnsafeComponent`] unless `name` is one name that reads
    /// back as itself (`ipe_fs_open::is_one_spelled_name`); as
    /// [`OutputRoot::claim`] otherwise.
    pub fn child(&self, name: &str) -> Result<Self, CliError> {
        if ipe_fs_open::is_one_spelled_name(std::ffi::OsStr::new(name)) {
            self.claim_child(name)
        } else {
            Err(OutputRefusal::UnsafeComponent(PathBuf::from(name)).into())
        }
    }

    /// A product path `rel` below this directory, checked level by level.
    ///
    /// `rel` must be plain names only. Every level that already exists is
    /// checked without following a link: a symlink anywhere — an intermediate
    /// directory or the final entry — is refused, as is a non-directory where a
    /// directory is needed.
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] on a refusal; [`CliError::Io`] on a
    /// filesystem failure.
    pub fn path_to(&self, rel: impl AsRef<Path>) -> Result<OwnedPath, CliError> {
        let owned = self.owned_path(rel.as_ref())?;
        owned.check()?;
        Ok(owned)
    }

    /// Unlink the non-directory entry `rel` below this directory.
    ///
    /// `rel` must be plain names only, and every directory above the entry is
    /// checked as [`OwnedDir::path_to`] checks it. A symlink at `rel` itself is
    /// removed as the link it is, never followed. An absent entry is already
    /// removed.
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] on a refusal; [`CliError::Io`] on a
    /// filesystem failure, a directory at `rel` included.
    pub fn unlink(&self, rel: impl AsRef<Path>) -> Result<(), CliError> {
        self.owned_path(rel.as_ref())?.unlink()
    }

    /// Hold this directory, proven to be the one that was claimed.
    ///
    /// # Errors
    /// [`OutputRefusal::Replaced`] when the path names another directory;
    /// [`CliError::Io`] when it is absent or on a filesystem failure.
    fn held(&self) -> Result<held::HeldDir, CliError> {
        let dir =
            held::HeldDir::open(&self.path, crate::PathRole::BuildOutput)?.ok_or_else(|| {
                CliError::io(
                    crate::PathRole::BuildOutput,
                    &self.path,
                    std::io::Error::from(std::io::ErrorKind::NotFound),
                )
            })?;
        if dir.id()? != self.id {
            return Err(OutputRefusal::Replaced(self.path.clone()).into());
        }
        Ok(dir)
    }

    /// Start the product directory `name`, built in a sibling staging directory until promoted.
    ///
    /// The staging directory, `.<name>.ipe-stage.<pid>.<n>`, is created
    /// exclusively beside `name`; every write goes there through
    /// [`StagedDir::path_to`], and [`StagedDir::promote`] puts the finished
    /// tree at `name` in one rename. Until then `name` keeps whatever it held,
    /// and a staged tree never promoted is removed when the [`StagedDir`] is
    /// dropped. Staging directories a killed run left for `name` are removed
    /// first, each one this run cannot remove skipped. A set-aside previous
    /// tree (`.<name>.ipe-old.<pid>.<n>`) is never removed: only a promotion
    /// that did not finish leaves one, and it may then hold the only copy of
    /// the previous product, so staging is refused until the user moves it.
    /// A leftover is recognised by its whole spelling, so another product's
    /// entries are never taken for this one's.
    ///
    /// # Errors
    /// [`OutputRefusal::UnsafeComponent`] unless `name` is one name that reads
    /// back as itself, not the marker or claim name, and free of the staging
    /// and set-aside infixes; [`OutputRefusal::Replaced`] when this directory
    /// was swapped; [`CliError::Io`] naming `name` when its staging name could
    /// pass the 255-byte entry-name ceiling, naming a set-aside previous tree of
    /// `name` (`AlreadyExists`), when the staging directory already exists,
    /// or on a filesystem failure.
    pub fn stage_dir(&self, name: &str) -> Result<StagedDir, CliError> {
        let raw = std::ffi::OsStr::new(name);
        if !ipe_fs_open::is_one_spelled_name(raw)
            || held::HeldDir::is_reserved(raw)
            || name.contains(STAGE_INFIX)
            || name.contains(ASIDE_INFIX)
        {
            return Err(OutputRefusal::UnsafeComponent(PathBuf::from(name)).into());
        }
        if stage_prefix(name)
            .len()
            .saturating_add(TEMP_SUFFIX_MAX_BYTES)
            > ENTRY_NAME_MAX_BYTES
        {
            return Err(CliError::io(
                crate::PathRole::BuildOutput,
                &self.path.join(name),
                std::io::Error::from(std::io::ErrorKind::InvalidFilename),
            ));
        }
        let parent = self.held()?;
        if let Some(aside) =
            parent.find_matching(|entry| leftover_of(name, entry) == Some(Leftover::Aside))?
        {
            return Err(CliError::io(
                crate::PathRole::BuildOutput,
                &self.path.join(aside.as_os_str()),
                std::io::Error::from(std::io::ErrorKind::AlreadyExists),
            ));
        }
        parent.remove_matching(|entry| leftover_of(name, entry) == Some(Leftover::Staging))?;
        let staging = std::ffi::OsString::from(format!("{}{}", stage_prefix(name), temp_suffix()));
        let staging_path = self.path.join(&staging);
        let (child, created) = parent.create_child(&staging)?;
        if !created {
            return Err(CliError::io(
                crate::PathRole::BuildOutput,
                &staging_path,
                std::io::Error::from(std::io::ErrorKind::AlreadyExists),
            ));
        }
        let dir = Self {
            path: staging_path,
            id: child.id()?,
        };
        Ok(StagedDir {
            parent: self.clone(),
            target: raw.to_os_string(),
            staging,
            dir,
            pending: true,
        })
    }

    /// Claim the plain-named subdirectory `name` through this directory's held handle.
    fn claim_child(&self, name: &str) -> Result<Self, CliError> {
        let parent = self.held()?;
        let dir = claim_in(&parent, std::ffi::OsStr::new(name))?;
        Ok(Self {
            path: self.path.join(name),
            id: dir.id()?,
        })
    }

    /// The [`OwnedPath`] for `rel`, refused unless every part is a name that reads back as itself.
    fn owned_path(&self, rel: &Path) -> Result<OwnedPath, CliError> {
        let mut parts: Vec<std::ffi::OsString> = Vec::new();
        for component in rel.components() {
            match component {
                Component::Normal(name) if ipe_fs_open::is_one_spelled_name(name) => {
                    parts.push(name.to_os_string());
                }
                Component::Normal(_)
                | Component::CurDir
                | Component::ParentDir
                | Component::RootDir
                | Component::Prefix(_) => {
                    return Err(OutputRefusal::UnsafeComponent(rel.to_path_buf()).into());
                }
            }
        }
        if parts.is_empty() {
            return Err(OutputRefusal::UnsafeComponent(rel.to_path_buf()).into());
        }
        Ok(OwnedPath {
            root: self.path.clone(),
            root_id: self.id,
            parts,
        })
    }
}

/// The infix naming a staging directory: `.<name>.ipe-stage.<pid>.<n>`.
const STAGE_INFIX: &str = ".ipe-stage.";

/// The infix naming a set-aside previous tree: `.<name>.ipe-old.<pid>.<n>`.
const ASIDE_INFIX: &str = ".ipe-old.";

/// The longest suffix [`temp_suffix`] writes: a `u32` pid, a dot, and a `u64` count, in decimal.
const TEMP_SUFFIX_MAX_BYTES: usize = 10 + 1 + 20;

/// The longest entry name every supported filesystem stores, in bytes.
///
/// Unix filesystems cap a name at 255 bytes (`NAME_MAX`); Windows caps it at
/// 255 UTF-16 units, never fewer than its UTF-8 bytes.
const ENTRY_NAME_MAX_BYTES: usize = 255;

/// The name prefix of every staging directory for the product `name`.
fn stage_prefix(name: &str) -> String {
    format!(".{name}{STAGE_INFIX}")
}

/// The name prefix of every set-aside previous tree of the product `name`.
fn aside_prefix(name: &str) -> String {
    format!(".{name}{ASIDE_INFIX}")
}

/// What a staged product `name` leaves behind under one entry name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Leftover {
    /// A staging directory (`.<name>.ipe-stage.<pid>.<n>`).
    Staging,
    /// A set-aside previous tree (`.<name>.ipe-old.<pid>.<n>`).
    Aside,
}

/// The leftover of the product `name` that `entry` spells exactly, if any.
///
/// The whole spelling is parsed, suffix included, so an entry of another
/// product whose name starts with `name` is never one of `name`'s.
fn leftover_of(name: &str, entry: &str) -> Option<Leftover> {
    let rest = entry.strip_prefix('.')?.strip_prefix(name)?;
    let (kind, suffix) = match (
        rest.strip_prefix(STAGE_INFIX),
        rest.strip_prefix(ASIDE_INFIX),
    ) {
        (Some(suffix), _) => (Leftover::Staging, suffix),
        (None, Some(suffix)) => (Leftover::Aside, suffix),
        (None, None) => return None,
    };
    let (pid, n) = suffix.split_once('.')?;
    (is_decimal(pid) && is_decimal(n)).then_some(kind)
}

/// Whether `text` is one or more ASCII digits.
fn is_decimal(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// A product directory being built beside its final name, put there whole by [`StagedDir::promote`].
///
/// Built only by [`OwnedDir::stage_dir`]. The staging directory is recorded
/// by identity; promotion and the drop-time discard each re-prove it before
/// acting, so a directory swapped in at the staging name is neither promoted
/// nor removed.
#[must_use]
#[derive(Debug)]
pub struct StagedDir {
    /// The owned directory holding the product.
    parent: OwnedDir,
    /// The product's final name in `parent`.
    target: std::ffi::OsString,
    /// The staging directory's name in `parent`.
    staging: std::ffi::OsString,
    /// The staging directory itself.
    dir: OwnedDir,
    /// Whether the staged tree still awaits promotion, so a drop discards it.
    pending: bool,
}

impl StagedDir {
    /// A path `rel` inside the staged tree, checked as [`OwnedDir::path_to`] checks it.
    ///
    /// # Errors
    /// As [`OwnedDir::path_to`].
    pub fn path_to(&self, rel: impl AsRef<Path>) -> Result<OwnedPath, CliError> {
        self.dir.path_to(rel)
    }

    /// Put the staged tree at the product's name in one rename, returning the product's path.
    ///
    /// An absent product name is taken without replacing anything planted
    /// there in between; an existing product directory is swapped out whole
    /// and then removed. A link or a non-directory at the product name is
    /// refused and left as it is, and the staged tree is discarded.
    ///
    /// # Errors
    /// [`OutputRefusal::Replaced`] when the owned directory or the staging
    /// directory was swapped; [`OutputRefusal::Symlink`] or
    /// [`OutputRefusal::NotADirectory`] for the product name; [`CliError::Io`]
    /// on a failed rename, or when the displaced previous tree cannot be
    /// removed (the new tree is in place by then).
    pub fn promote(mut self) -> Result<PathBuf, CliError> {
        let parent = self.parent.held()?;
        let staged = parent
            .child(&self.staging)?
            .ok_or_else(|| OutputRefusal::Replaced(self.dir.path.clone()))?;
        if staged.id()? != self.dir.id {
            return Err(OutputRefusal::Replaced(self.dir.path.clone()).into());
        }
        let target = self.target.to_string_lossy().into_owned();
        let aside = std::ffi::OsString::from(format!("{}{}", aside_prefix(&target), temp_suffix()));
        let displaced = parent.promote_dir(&self.staging, staged, &self.target, &aside)?;
        self.pending = false;
        if let Some(previous) = displaced {
            parent.remove_leftover(&previous)?;
        }
        Ok(self.parent.path.join(&self.target))
    }

    /// Remove the staged tree, once proven still the directory this staging created.
    fn discard(&self) -> Result<(), CliError> {
        let parent = self.parent.held()?;
        match parent.child(&self.staging)? {
            Some(staged) if staged.id()? == self.dir.id => {
                parent.remove_proven(&self.staging, staged)
            }
            Some(_) | None => Ok(()),
        }
    }
}

impl Drop for StagedDir {
    fn drop(&mut self) {
        if self.pending {
            let _best_effort = self.discard();
        }
    }
}

/// Claim `path` through held directory handles.
#[cfg(test)]
fn claim_owned(path: ProvenOutPath) -> Result<OwnedDir, CliError> {
    let dir = claim_held(&path)?;
    Ok(OwnedDir {
        path: path.into_path_buf(),
        id: dir.id()?,
    })
}

/// Claim `path` without a disjointness proof, returning the claimed directory's handle.
///
/// Only `path` itself is claimed; each missing ancestor is created as
/// [`pass_in`] creates it. Each level is opened relative to its held parent
/// without following a link. The path carries no `..` or `.`, so each parent
/// opened is the lexical one on every platform.
#[cfg(test)]
fn claim_held(path: &ProvenOutPath) -> Result<held::HeldDir, CliError> {
    if let Some(dir) = held::HeldDir::open(path.as_path(), crate::PathRole::BuildOutput)? {
        let _: held::Claimed = dir.claim()?;
        return Ok(dir);
    }
    let (Some(name), Some(parent_path)) = (path.as_path().file_name(), path.parent()) else {
        return Err(OutputRefusal::ParentTraversal(path.as_path().to_path_buf()).into());
    };
    claim_in(&hold_level(&parent_path)?, name)
}

/// Hold the ancestor `path` of a claim, creating each missing level unmarked.
///
/// An existing level is held as it is, never inspected for ownership. The
/// recursion is bounded by the path's component count.
#[cfg(test)]
fn hold_level(path: &ProvenOutPath) -> Result<held::HeldDir, CliError> {
    if let Some(dir) = held::HeldDir::open_following(path.as_path(), crate::PathRole::BuildOutput)?
    {
        return Ok(dir);
    }
    let (Some(name), Some(parent_path)) = (path.as_path().file_name(), path.parent()) else {
        return Err(OutputRefusal::ParentTraversal(path.as_path().to_path_buf()).into());
    };
    pass_in(&hold_level(&parent_path)?, name)
}

/// Where the output root sits relative to the held anchor of a claim.
#[derive(Debug, Clone, Copy)]
enum RootStep<'a> {
    /// The root exists and is the anchor itself.
    Anchor,
    /// The root is the entry of this name below the levels above it.
    Named(&'a std::ffi::OsStr),
}

/// The levels of an area claim below its held anchor, each with its ownership step.
///
/// The anchor and the levels above the root are held unmarked (they are never
/// the output), the root is always claimed, the areas above the leaf are
/// entered, and the leaf area is claimed. With no areas
/// the root is the leaf. The root's step is a field of its own, so no claim
/// can reach an area without claiming the root.
#[derive(Debug)]
struct ClaimPlan<'a> {
    /// The missing levels between the anchor and the root, outermost first.
    above_root: &'a [std::ffi::OsString],
    /// The root itself.
    root: RootStep<'a>,
    /// The product areas below the root, outermost first; the last is the leaf.
    areas: &'a [OutputArea],
}

impl<'a> ClaimPlan<'a> {
    /// The plan for claiming `areas` of the root whose missing levels are `tail`.
    fn new(tail: &'a [std::ffi::OsString], areas: &'a [OutputArea]) -> Self {
        let (above_root, root) = match tail.split_last() {
            None => (tail, RootStep::Anchor),
            Some((root, above)) => (above, RootStep::Named(root.as_os_str())),
        };
        Self {
            above_root,
            root,
            areas,
        }
    }

    /// Run the plan from the held `anchor`, returning the claimed leaf's handle.
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] for a link, a non-directory, or user
    /// territory at a claimed level; [`CliError::Io`] on a filesystem failure.
    fn run(&self, anchor: held::HeldDir) -> Result<held::HeldDir, CliError> {
        held::level_held(anchor.path());
        let mut dir = match self.root {
            RootStep::Anchor => {
                let _: held::Claimed = anchor.claim()?;
                anchor
            }
            RootStep::Named(name) => {
                let mut dir = anchor;
                for level in self.above_root {
                    dir = pass_in(&dir, level)?;
                    held::level_held(dir.path());
                }
                let root = claim_in(&dir, name)?;
                held::level_held(root.path());
                root
            }
        };
        let Some((leaf, above)) = self.areas.split_last() else {
            return Ok(dir);
        };
        for area in above {
            dir = enter_in(&dir, std::ffi::OsStr::new(area.dir_name()))?;
            held::level_held(dir.path());
        }
        let dir = claim_in(&dir, std::ffi::OsStr::new(leaf.dir_name()))?;
        held::level_held(dir.path());
        Ok(dir)
    }
}

/// Hold the level `name` above an output root, created as a plain directory when absent.
///
/// Such a level is never the output, so it is never claimed or marked,
/// whether this claim created it or found it (empty or not): ownership is
/// the role a claim gives a directory, never the fact that ipe made it. A
/// level ipe created and a level the user made therefore stay alike, and a
/// later claim naming either as its root decides it from its entries alone.
/// A link or a non-directory is refused.
fn pass_in(parent: &held::HeldDir, name: &std::ffi::OsStr) -> Result<held::HeldDir, CliError> {
    let (dir, _created) = parent.create_child(name)?;
    Ok(dir)
}

/// Enter the area `name` above the leaf, inside the claimed root, created when absent, as [`enter_held`] enters it.
///
/// A link or a non-directory is refused.
fn enter_in(parent: &held::HeldDir, name: &std::ffi::OsStr) -> Result<held::HeldDir, CliError> {
    let (dir, _created) = parent.create_child(name)?;
    enter_held(dir)
}

/// Pass the held area `dir` of a claimed root through its one claim decision before anything is created inside it.
///
/// An area holding user entries is traversed unmarked, never adopted. Every
/// other area (empty, being claimed, or marked; created by this claim, by a
/// concurrent one, or found so) goes through [`held::HeldDir::claim`] first:
/// one claim's area above its leaf can be another claim's leaf, and no
/// claimant fills an area whose claim is still checking it empty, so sibling
/// claims under one root never refuse or unmark each other. An empty area is
/// marked: it lies inside a root that is already ipe's. An area the claim
/// finds filled by another program is traversed unmarked.
fn enter_held(dir: held::HeldDir) -> Result<held::HeldDir, CliError> {
    if dir.ownership()? == held::Ownership::User {
        return Ok(dir);
    }
    match dir.claim() {
        Ok(_) | Err(CliError::OutputRefused(OutputRefusal::NotIpeOwned(_))) => Ok(dir),
        Err(e) => Err(e),
    }
}

/// Claim the entry `name` of the held `parent`, creating it when absent.
///
/// A created and an existing directory go through the one [`held::HeldDir::claim`].
fn claim_in(parent: &held::HeldDir, name: &std::ffi::OsStr) -> Result<held::HeldDir, CliError> {
    let (dir, _created) = parent.create_child(name)?;
    let _: held::Claimed = dir.claim()?;
    Ok(dir)
}

/// The one mtime every scratch runtime bundle file carries.
///
/// Its freshness is then its content alone: cargo's mtime check never sees a
/// newer file, and the bundle's content digest, stamped into its version, is
/// the unit's identity. Non-zero, since zero is a sentinel to some tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BundleMtime(std::time::Duration);

/// The pinned mtime of a scratch runtime bundle file: one billion seconds after the epoch.
pub const BUNDLE_MTIME: BundleMtime = BundleMtime(std::time::Duration::from_secs(1_000_000_000));

impl BundleMtime {
    /// The instant.
    ///
    /// # Errors
    /// An I/O error when the host clock cannot represent it.
    pub fn at(self) -> std::io::Result<std::time::SystemTime> {
        std::time::UNIX_EPOCH
            .checked_add(self.0)
            .ok_or_else(|| std::io::Error::other("the pinned bundle mtime is not representable"))
    }
}

/// A path under an [`OwnedDir`] with no symlink at any level.
///
/// Built only by [`OwnedDir::path_to`]. Every operation re-walks the levels
/// before it touches the filesystem, never following a link. The walk
/// holds each level open and opens the next through it, the root is proven
/// to be the directory that was claimed, and every create, rename, and unlink
/// names one entry of a held directory — a level swapped for a link after the
/// check cannot redirect the act. A final file is always replaced through an
/// exclusively created temp file and a rename, so it is never written through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedPath {
    root: PathBuf,
    root_id: held::DirId,
    parts: Vec<std::ffi::OsString>,
}

impl OwnedPath {
    /// The full path.
    #[must_use]
    pub fn path(&self) -> PathBuf {
        let mut full = self.root.clone();
        full.extend(&self.parts);
        full
    }

    /// Replace the file with `contents`, atomically.
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] for a symlink on the way; [`CliError::Io`] on a
    /// filesystem failure.
    pub fn write(&self, contents: &[u8]) -> Result<(), CliError> {
        self.replace_with(None, |file| file.write_all(contents))
    }

    /// Replace the file with `contents`, atomically, its mtime set to `mtime`.
    ///
    /// The mtime is set on the exclusive temp file before the rename, so the
    /// entry never shows the contents under another mtime.
    ///
    /// # Errors
    /// As [`OwnedPath::write`].
    pub fn write_pinned(&self, contents: &[u8], mtime: BundleMtime) -> Result<(), CliError> {
        self.replace_with(None, |file| {
            file.write_all(contents)?;
            file.set_modified(mtime.at()?)
        })
    }

    /// Replace the file with a copy of `source`, carrying its permission bits.
    ///
    /// At most `cap` bytes are copied; a source past it is refused and the
    /// target left as it was.
    ///
    /// # Errors
    /// [`CliError::FileTooLarge`] past `cap`; [`CliError::OutputRefused`] for a
    /// symlink on the way; [`CliError::Io`] on a filesystem failure.
    pub fn write_from(&self, source: CopySource, cap: ByteCap) -> Result<(), CliError> {
        self.write_source(source, cap, |permissions| permissions)
    }

    /// Replace the file with a copy of `source`, its permission bits made executable.
    ///
    /// On Unix read and execute are added for everyone (`0o755`) and the
    /// set-user-ID, set-group-ID and sticky bits are cleared, so a copy never
    /// runs with its owner's rights; elsewhere the bits are `source`'s. The
    /// bits are set on the exclusive temp file before the rename, so the entry
    /// is never reached by path afterwards.
    ///
    /// # Errors
    /// As [`OwnedPath::write_from`].
    pub fn write_executable_from(&self, source: CopySource, cap: ByteCap) -> Result<(), CliError> {
        self.write_source(source, cap, executable)
    }

    /// Replace the file with a copy of `source`, carrying its permission bits as `adjust` maps them.
    ///
    /// The permission bits and the content both come from the one held handle.
    fn write_source(
        &self,
        source: CopySource,
        cap: ByteCap,
        adjust: impl FnOnce(std::fs::Permissions) -> std::fs::Permissions,
    ) -> Result<(), CliError> {
        let CopySource { file, path } = source;
        let too_large = || CliError::FileTooLarge {
            path: path.clone(),
            max: cap.get(),
        };
        if file.len() > cap.get() {
            return Err(too_large());
        }
        let permissions = file
            .metadata()
            .map_err(|refusal| {
                io_bounded::refusal_error(crate::PathRole::BuildOutput, &path, refusal)
            })?
            .permissions();
        let mut reader = file.into_reader(cap);
        let mut grew = false;
        let copied = self.replace_with(Some(adjust(permissions)), |out| {
            std::io::copy(&mut reader, out)
                .map(drop)
                .inspect_err(|e| grew = over_cap(e))
        });
        if grew { Err(too_large()) } else { copied }
    }

    /// The entry as a [`CopySource`], opened through the held level above it.
    ///
    /// `Ok(None)` when absent.
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] for a symlink on the way, the entry itself
    /// included; [`CliError::Io`] for a non-regular entry or a filesystem failure.
    pub fn open_source(&self) -> Result<Option<CopySource>, CliError> {
        let Some((dir, name)) = self.held_parent(false)? else {
            return Ok(None);
        };
        Ok(dir.open_regular_entry(name)?.map(|file| CopySource {
            file,
            path: self.path(),
        }))
    }
}

/// A regular file held open, to be copied into an [`OwnedPath`] under a byte cap.
///
/// Built only by a no-follow, non-blocking open proven regular on its own
/// handle ([`CopySource::open`], [`OwnedPath::open_source`]), so a copy never
/// follows a link and never blocks on a FIFO.
#[derive(Debug)]
pub struct CopySource {
    file: RegularFile,
    path: PathBuf,
}

impl CopySource {
    /// Open the file at `path`, refusing a final link or a non-regular file.
    ///
    /// `Ok(None)` when absent.
    ///
    /// # Errors
    /// [`CliError::SourceRefused`] for a link, a non-regular file or a denied
    /// open; [`CliError::Io`] on another failure.
    pub fn open(path: &Path) -> Result<Option<Self>, CliError> {
        let role = crate::PathRole::BuildOutput;
        match io_bounded::open_regular(role, path, FinalLink::Refuse) {
            Ok(file) => io_bounded::prove_regular(role, file, path).map(|file| {
                Some(Self {
                    file,
                    path: path.to_path_buf(),
                })
            }),
            Err(CliError::Io { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
                Ok(None)
            }
            Err(other) => Err(other),
        }
    }
}

/// Whether `error` is a capped read passing its cap.
fn over_cap(error: &std::io::Error) -> bool {
    matches!(
        error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<OpenRefusal>()),
        Some(OpenRefusal::TooLarge(_))
    )
}

/// `permissions` made readable and executable by everyone, with no set-ID or sticky bit.
#[cfg(unix)]
fn executable(mut permissions: std::fs::Permissions) -> std::fs::Permissions {
    use std::os::unix::fs::PermissionsExt as _;
    permissions.set_mode((permissions.mode() & 0o777) | 0o755);
    permissions
}

/// `permissions` as they are: this platform has no execute bit.
#[cfg(not(unix))]
const fn executable(permissions: std::fs::Permissions) -> std::fs::Permissions {
    permissions
}

/// The directory holding an [`OwnedPath`]'s final entry, with that entry's name.
type HeldParent<'a> = (held::HeldDir, &'a std::ffi::OsStr);

impl OwnedPath {
    /// Hold the root, proven to be the directory that was claimed.
    ///
    /// `Ok(None)` when absent.
    fn held_root(&self) -> Result<Option<held::HeldDir>, CliError> {
        let Some(root) = held::HeldDir::open(&self.root, crate::PathRole::BuildOutput)? else {
            return Ok(None);
        };
        if root.id()? != self.root_id {
            return Err(OutputRefusal::Replaced(self.root.clone()).into());
        }
        held::level_held(&self.root);
        Ok(Some(root))
    }

    /// Hold the directory above the final entry, creating missing levels when `create`.
    ///
    /// `Ok(None)` when the root, or (without `create`) a level, is absent.
    fn held_parent(&self, create: bool) -> Result<Option<HeldParent<'_>>, CliError> {
        let Some((last, above)) = self.parts.split_last() else {
            return Err(OutputRefusal::UnsafeComponent(self.path()).into());
        };
        let Some(mut dir) = self.held_root()? else {
            return Ok(None);
        };
        for part in above {
            let next = if create {
                Some(dir.create_child(part)?.0)
            } else {
                dir.child(part)?
            };
            let Some(next) = next else {
                return Ok(None);
            };
            held::level_held(next.path());
            dir = next;
        }
        Ok(Some((dir, last.as_os_str())))
    }

    /// Hold the directory above the final entry, creating every missing level.
    fn created_parent(&self) -> Result<HeldParent<'_>, CliError> {
        self.held_parent(true)?.ok_or_else(|| {
            CliError::io(
                crate::PathRole::BuildOutput,
                &self.root,
                std::io::Error::from(std::io::ErrorKind::NotFound),
            )
        })
    }

    /// Check every existing level, final entry included; create nothing.
    fn check(&self) -> Result<(), CliError> {
        match self.held_parent(false)? {
            Some((dir, name)) if dir.kind_of(&dir.entry(name)?)? == held::EntryKind::Symlink => {
                Err(OutputRefusal::Symlink(self.path()).into())
            }
            Some(_) | None => Ok(()),
        }
    }

    /// The final entry's kind, read through the held level above it without following a link.
    ///
    /// A missing level above the entry reads as [`held::EntryKind::Absent`].
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] for a symlink above the entry or a replaced
    /// root; [`CliError::Io`] on a filesystem failure.
    pub(crate) fn entry_kind(&self) -> Result<held::EntryKind, CliError> {
        self.held_parent(false)?
            .map_or(Ok(held::EntryKind::Absent), |(dir, name)| {
                dir.kind_of(&dir.entry(name)?)
            })
    }

    /// Create the directory itself (and every missing level above it).
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] for a symlink or file on the way;
    /// [`CliError::Io`] on a filesystem failure.
    pub fn ensure_dir(&self) -> Result<(), CliError> {
        let (dir, name) = self.created_parent()?;
        dir.create_child(name).map(|_| ())
    }

    /// Remove the entry — a whole directory tree or a single file.
    ///
    /// An absent entry is already removed. A symlink is refused, never followed.
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] for a symlink on the way; [`CliError::Io`] on a
    /// filesystem failure.
    pub fn remove(&self) -> Result<(), CliError> {
        self.held_parent(false)?
            .map_or(Ok(()), |(dir, name)| dir.remove_entry(name))
    }

    /// Unlink the non-directory final entry; a symlink is removed, never followed.
    fn unlink(&self) -> Result<(), CliError> {
        self.held_parent(false)?
            .map_or(Ok(()), |(dir, name)| dir.unlink(name))
    }

    /// Fill an exclusively created sibling temp file, then rename it over the target.
    fn replace_with(
        &self,
        permissions: Option<std::fs::Permissions>,
        fill: impl FnOnce(&mut std::fs::File) -> std::io::Result<()>,
    ) -> Result<(), CliError> {
        let (dir, name) = self.created_parent()?;
        dir.write_file(name, permissions, fill)
    }

    /// Whether the entry is a regular file holding exactly `contents`.
    ///
    /// The file is read through the held directory above it, never through a
    /// link; an absent entry does not hold them.
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] for a symlink on the way, the entry itself
    /// included; [`CliError::Io`] on a filesystem failure.
    pub fn holds(&self, contents: &[u8]) -> Result<bool, CliError> {
        let Some((dir, name)) = self.held_parent(false)? else {
            return Ok(false);
        };
        if dir.kind_of(&dir.entry(name)?)? == held::EntryKind::Symlink {
            return Err(OutputRefusal::Symlink(self.path()).into());
        }
        Ok(dir.holds_contents(name, contents))
    }

    /// Unlink every file under this directory whose path relative to the owned root `keep` rejects.
    ///
    /// The walk holds each level open and descends relative to it, so a level
    /// swapped for a link mid-walk is refused, never followed; a link inside the
    /// tree is judged and removed as the link it is. Directories are kept. An
    /// absent directory has nothing to prune.
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] for a symlink on the way, or with
    /// [`OutputRefusal::TooDeep`] past `max_depth`; [`CliError::Io`] on a
    /// filesystem failure.
    pub fn prune_files(
        &self,
        keep: impl Fn(&Path) -> bool,
        max_depth: usize,
    ) -> Result<(), CliError> {
        let Some((parent, name)) = self.held_parent(false)? else {
            return Ok(());
        };
        let Some(dir) = parent.child(name)? else {
            return Ok(());
        };
        held::level_held(dir.path());
        let mut rel: PathBuf = self.parts.iter().collect();
        dir.prune(&mut rel, &keep, 0, max_depth)
    }
}

/// A process-unique suffix (`<pid>.<n>`) for a temp file name.
fn temp_suffix() -> String {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    format!(
        "{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

/// Decide, without writing, whether the held level at `path` may become ipe output.
///
/// Absent (`None`) or a directory that is marked, being claimed, or empty
/// passes; a claim in flight is decided by the claim itself.
///
/// # Errors
/// [`OutputRefusal::NotIpeOwned`] for a non-empty unmarked directory;
/// [`CliError::Io`] on a filesystem failure.
fn check_claimable(dir: Option<&held::HeldDir>, path: &Path) -> Result<(), CliError> {
    match dir.map(held::HeldDir::ownership).transpose()? {
        None
        | Some(held::Ownership::Marked | held::Ownership::Claiming | held::Ownership::Empty) => {
            Ok(())
        }
        Some(held::Ownership::User) => Err(OutputRefusal::NotIpeOwned(path.to_path_buf()).into()),
    }
}

/// Hold the existing entry `name` of the held level `dir`, as a claim would enter it.
///
/// `Ok(None)` when `dir` or the entry is absent. The entry is classified by
/// [`held::HeldDir::child`], the primitive a claim enters every level
/// through, so this check and the claim cannot disagree on what is a link or
/// a directory.
///
/// # Errors
/// [`OutputRefusal::Symlink`] or [`OutputRefusal::NotADirectory`];
/// [`CliError::Io`] on another failure.
fn hold_existing(
    dir: Option<&held::HeldDir>,
    name: &str,
) -> Result<Option<held::HeldDir>, CliError> {
    dir.map_or(Ok(None), |dir| dir.child(std::ffi::OsStr::new(name)))
}

/// How a directory listing classifies one entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tolerated {
    /// A regular file at the marker name; its genuineness is read separately.
    Marker,
    /// A regular file at the claim name.
    ClaimFile,
    /// Anything else: an entry that makes the directory not empty.
    Foreign,
}

/// Classify the entry `name` of the kind `kind`, read without following a link.
///
/// Only a regular file at [`OWNERSHIP_MARKER`] or at [`CLAIM_FILE`] is
/// tolerated; any other kind at those names, and every other name, is foreign.
fn tolerated_entry(name: &std::ffi::OsStr, kind: ipe_fs_open::FileKind) -> Tolerated {
    let regular = kind == ipe_fs_open::FileKind::Regular;
    if regular && name == OWNERSHIP_MARKER {
        Tolerated::Marker
    } else if regular && name == CLAIM_FILE {
        Tolerated::ClaimFile
    } else {
        Tolerated::Foreign
    }
}

/// Whether the directory at `path`, its final component never followed, is ipe's now.
///
/// # Errors
/// As [`held::HeldDir::open`] and [`held::HeldDir::owned_now`].
pub fn owned_at(path: &Path) -> Result<bool, CliError> {
    held::HeldDir::open(path, crate::PathRole::BuildOutput)?.map_or(Ok(false), |dir| {
        dir.owned_now().map(|owned| owned == held::OwnedNow::Owned)
    })
}

/// A fixed product area inside an [`OutputRoot`].
///
/// Closed, so every product lands in a name ipe chose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputArea {
    /// The emitted Rust crate (`rust/`).
    Rust,
    /// The runnable development binary (`bin/`).
    Bin,
    /// Production artifacts (`release/`).
    Release,
    /// Packaged desktop / mobile bundles (`dist/`).
    Dist,
    /// The jailed release's app crate (`app/`).
    App,
    /// The jailed release's launcher bundle (`bundle/`).
    Bundle,
    /// The published `web client` bundle (`www/`).
    Www,
    /// The `web client desktop` shell crate (`client-shell/`).
    ClientShell,
}

impl OutputArea {
    /// The area's directory name.
    #[must_use]
    pub const fn dir_name(self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Bin => "bin",
            Self::Release => "release",
            Self::Dist => "dist",
            Self::App => "app",
            Self::Bundle => "bundle",
            Self::Www => "www",
            Self::ClientShell => "client-shell",
        }
    }
}

/// The name of the default output root under a project.
pub const DEFAULT_OUTPUT_DIR: &str = "out";

/// The source locations an output root must stay clear of.
#[derive(Debug, Clone)]
pub struct ProjectPaths {
    /// The project root.
    ///
    /// The `package.ipe` directory, or a single-file entry's directory.
    root: PathBuf,
    /// The recursive source trees the output must stay clear of.
    ///
    /// A manifest project's source root, plus any further tree a command reads
    /// ([`Self::with_sources`]). A single-file build reads only its own
    /// directory's files, so it starts with none.
    sources: Vec<PathBuf>,
    /// Where the default `out/` goes.
    ///
    /// The project root of a manifest project, the working directory for a
    /// single-file build.
    default_base: PathBuf,
}

impl ProjectPaths {
    /// The paths of a manifest project.
    #[must_use]
    pub fn from_manifest(manifest: &crate::project::ProjectManifest) -> Self {
        Self {
            root: manifest.root.clone(),
            sources: vec![manifest.src_root.clone()],
            default_base: manifest.root.clone(),
        }
    }

    /// Derive the project paths for `entry`, a `.ipe` file or a project directory.
    ///
    /// The entry's `package.ipe` is read when one is found.
    ///
    /// # Errors
    /// Manifest discovery / parse errors.
    pub fn discover(entry: &Path) -> Result<Self, CliError> {
        if let Some(manifest) = crate::driver::discover_manifest(entry)? {
            let parsed = crate::project::parse_manifest(&manifest)?;
            return Ok(Self::from_manifest(&parsed));
        }
        Ok(Self::of_file(entry))
    }

    /// The paths of a build without a manifest: `entry`'s own directory.
    ///
    /// `entry` is a `.ipe` file or the directory holding it.
    #[must_use]
    pub fn of_file(entry: &Path) -> Self {
        let root = if entry.is_dir() {
            entry.to_path_buf()
        } else {
            match entry.parent() {
                Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
                _ => PathBuf::from("."),
            }
        };
        Self {
            root,
            sources: Vec::new(),
            default_base: PathBuf::from("."),
        }
    }

    /// The same paths, with `sources` as one more recursive source tree to stay clear of.
    #[must_use]
    pub fn with_sources(mut self, sources: &Path) -> Self {
        self.sources.push(sources.to_path_buf());
        self
    }

    /// The directory the default output root goes in, and so the directory
    /// whose Rust toolchain an in-tree build resolves.
    #[must_use]
    pub fn toolchain_anchor(&self) -> &Path {
        &self.default_base
    }
}

/// The CLI's output root, proven disjoint from the project and claimable by ipe.
///
/// Products go in its [`OutputArea`]s. Resolving writes nothing unless the root
/// already exists empty (it is then marked, so the areas created later sit under
/// an owned root). The areas themselves are created — and marked — only when a
/// product is written, so a refused or failed build leaves no directory behind.
#[derive(Debug, Clone)]
pub struct OutputRoot {
    /// The absolute root path.
    path: ProvenOutPath,
    /// The project the root was proven disjoint from, proven again at claim time.
    project: ProjectPaths,
}

impl OutputRoot {
    /// Resolve the output root from `--out <dir>` or the default `out/`.
    ///
    /// `requested` is relative to the working directory; the default sits under
    /// the project root (the working directory for a single-file build).
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] when the path is a symlink, overlaps the
    /// project (its root, an ancestor of it, or inside its source root), lies
    /// under a [`ReservedName`] (`.git`, any project's [`CACHE_NAMESPACE_DIR`]),
    /// or is a non-empty directory ipe does not own; [`CliError::Io`] on a
    /// filesystem failure.
    pub fn resolve(requested: Option<&str>, project: &ProjectPaths) -> Result<Self, CliError> {
        let raw = requested.map_or_else(
            || project.default_base.join(DEFAULT_OUTPUT_DIR),
            PathBuf::from,
        );
        Self::at(&raw, project)
    }

    /// Resolve the output root at `raw`, relative to the working directory.
    ///
    /// # Errors
    /// As [`OutputRoot::resolve`].
    pub fn at(raw: &Path, project: &ProjectPaths) -> Result<Self, CliError> {
        let checked = check_disjoint(raw, project)?;
        claim_checked(&checked)?;
        Ok(Self {
            path: checked.absolute,
            project: project.clone(),
        })
    }

    /// Resolve a fresh directory for a project handed to the user (`ipe release eject`).
    ///
    /// The overlap checks are those of [`OutputRoot::resolve`], which already
    /// refuse every [`ReservedName`] — any project's [`CACHE_NAMESPACE_DIR`]
    /// included. The directory must be absent or empty — even an ipe-owned
    /// populated one is not reused — and must lie outside every other tree ipe
    /// owns or may delete: the project's default output root and any directory
    /// carrying the ownership marker.
    ///
    /// # Errors
    /// As [`OutputRoot::resolve`], plus [`OutputRefusal::InsideIpeOwned`] and
    /// [`OutputRefusal::NotFresh`].
    pub fn fresh(requested: &str, project: &ProjectPaths) -> Result<HandoverRoot, CliError> {
        let raw = PathBuf::from(requested);
        let checked = check_disjoint(&raw, project)?;
        check_outside_default_output(&raw, &checked, project)?;
        check_no_marked_ancestor_held(&raw, &checked.anchor)?;
        check_fresh(&raw, checked.absolute.as_path())?;
        Ok(HandoverRoot {
            raw,
            path: checked.absolute,
            project: project.clone(),
        })
    }

    /// The root directory itself.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.path.as_path()
    }

    /// The path of a (possibly nested) product area, e.g. `release/rust`.
    ///
    /// Every level that already exists is checked — a symlink or non-directory
    /// planted at any level is refused, and so is a user directory at the root
    /// or at the area itself — but nothing is created: the writer claims the
    /// area when it writes. An area above the leaf area is only passed
    /// through, never checked for ownership.
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] for an unclaimable existing level.
    pub fn area_path(&self, areas: &[OutputArea]) -> Result<PathBuf, CliError> {
        let mut path = self.path.as_path().to_path_buf();
        let mut level = held::HeldDir::open(&path, crate::PathRole::BuildOutput)?;
        check_claimable(level.as_ref(), &path)?;
        if let Some((leaf, above)) = areas.split_last() {
            for area in above {
                path.push(area.dir_name());
                level = hold_existing(level.as_ref(), area.dir_name())?;
            }
            path.push(leaf.dir_name());
            level = hold_existing(level.as_ref(), leaf.dir_name())?;
            check_claimable(level.as_ref(), &path)?;
        }
        Ok(path)
    }

    /// Claim a (possibly nested) product area for writing now.
    ///
    /// The disjointness proof is taken again on the held handle of the
    /// deepest existing level, and every missing level is created through the
    /// handle above it — a level swapped after the proof cannot redirect the
    /// claim into the project. The root and the leaf area are claimed —
    /// created or existing, and marked — through a `ClaimPlan`; the anchor
    /// below the root and the levels above the root are held unmarked as
    /// `pass_in` holds them, and the areas between root and leaf are entered
    /// as `enter_held` enters them.
    ///
    /// # Errors
    /// As [`OutputRoot::area_path`] and [`OutputRoot::resolve`];
    /// [`CliError::Io`] on a filesystem failure.
    pub fn claim_area(&self, areas: &[OutputArea]) -> Result<OwnedDir, CliError> {
        self.area_path(areas)?;
        let checked = check_disjoint(self.path.as_path(), &self.project)?;
        let dir = ClaimPlan::new(&checked.anchor.tail, areas).run(checked.anchor.dir)?;
        let mut path = checked.absolute.into_path_buf();
        path.extend(areas.iter().map(|area| area.dir_name()));
        Ok(OwnedDir {
            path,
            id: dir.id()?,
        })
    }

    /// The release member root `release/<slug>/`, claimed only when a product is written.
    ///
    /// Every place a release member writes lies below this root, so two members
    /// with distinct slugs never share a place. Nothing is created here: a
    /// release refused at emit leaves no member directory behind.
    #[must_use]
    pub fn release_member(&self, slug: &crate::delivery_set::ReleaseSlug) -> ReleaseMember {
        ReleaseMember {
            root: self.clone(),
            slug: slug.clone(),
        }
    }

    /// Claim the root itself for writing now.
    ///
    /// # Errors
    /// As [`OutputRoot::claim_area`].
    pub fn claim(&self) -> Result<OwnedDir, CliError> {
        self.claim_area(&[])
    }

    /// A product area to claim later, when its product is written.
    #[must_use]
    pub fn area(&self, areas: &'static [OutputArea]) -> AreaClaim {
        AreaClaim {
            root: self.clone(),
            areas,
        }
    }
}

/// A product area of an [`OutputRoot`], claimed only when its product is written.
///
/// It carries the root's disjointness proof to the writer, so the claim proves
/// it again on a held handle rather than trusting a path computed earlier: a
/// level swapped in between cannot redirect the write.
#[derive(Debug, Clone)]
pub struct AreaClaim {
    /// The proven root the area sits under.
    root: OutputRoot,
    /// The (possibly nested) area below the root.
    areas: &'static [OutputArea],
}

impl AreaClaim {
    /// The area's path, checked as [`OutputRoot::area_path`] does.
    ///
    /// # Errors
    /// As [`OutputRoot::area_path`].
    pub fn path(&self) -> Result<PathBuf, CliError> {
        self.root.area_path(self.areas)
    }

    /// Claim the area for writing now.
    ///
    /// # Errors
    /// As [`OutputRoot::claim_area`].
    pub fn claim(&self) -> Result<OwnedDir, CliError> {
        self.root.claim_area(self.areas)
    }
}

/// A release member root `release/<slug>/` of an [`OutputRoot`], claimed only
/// when its first product is written.
#[derive(Debug, Clone)]
pub struct ReleaseMember {
    /// The proven root the member sits under.
    root: OutputRoot,
    /// The member's place below `release/`.
    slug: crate::delivery_set::ReleaseSlug,
}

impl ReleaseMember {
    /// The member root's path, the `release/` level checked as
    /// [`OutputRoot::area_path`] checks it; nothing is created.
    ///
    /// # Errors
    /// As [`OutputRoot::area_path`].
    pub fn path(&self) -> Result<PathBuf, CliError> {
        Ok(self
            .root
            .area_path(&[OutputArea::Release])?
            .join(self.slug.as_str()))
    }

    /// Claim the `release/` area alone, so a process handed the member's path
    /// as its own output root finds every level above it already owned.
    ///
    /// # Errors
    /// As [`OutputRoot::claim_area`].
    pub fn claim_parent(&self) -> Result<OwnedDir, CliError> {
        self.root.claim_area(&[OutputArea::Release])
    }

    /// Claim the member root for writing now.
    ///
    /// # Errors
    /// As [`OutputRoot::claim_area`] and [`OwnedDir::child`].
    pub fn claim(&self) -> Result<OwnedDir, CliError> {
        self.claim_parent()?.child(self.slug.as_str())
    }

    /// The product area `area` below the member, claimed when its product is written.
    #[must_use]
    pub fn area(&self, area: OutputArea) -> MemberArea {
        MemberArea {
            member: self.clone(),
            area,
        }
    }
}

/// A product area below a [`ReleaseMember`], claimed only when its product is written.
#[derive(Debug, Clone)]
pub struct MemberArea {
    /// The member the area sits under.
    member: ReleaseMember,
    /// The area below the member root.
    area: OutputArea,
}

impl MemberArea {
    /// The area's path; nothing is created.
    ///
    /// # Errors
    /// As [`ReleaseMember::path`].
    pub fn path(&self) -> Result<PathBuf, CliError> {
        Ok(self.member.path()?.join(self.area.dir_name()))
    }

    /// Claim the member and the area for writing now.
    ///
    /// # Errors
    /// As [`ReleaseMember::claim`] and [`OwnedDir::child`].
    pub fn claim(&self) -> Result<OwnedDir, CliError> {
        self.member.claim()?.child(self.area.dir_name())
    }
}

/// The root of a private scratch directory, as an [`EmitTarget`].
///
/// Built only by [`EmitTarget::in_scratch`] from a borrowed
/// [`crate::scratch::ScratchDir`], the proof the directory was created
/// exclusively, unpredictably named, owner-only, and fresh.
#[derive(Debug, Clone)]
pub struct ScratchArea(AreaClaim);

/// Where an emitted project is written: an area still to claim, or a directory already claimed.
///
/// Every variant carries a disjointness proof; a bare path cannot name a
/// target, so no writer can re-claim a directory without one.
#[derive(Debug, Clone)]
pub enum EmitTarget {
    /// A product area, claimed (and proven again) when the project is written.
    Area(AreaClaim),
    /// A directory claimed earlier, proven still the same when written.
    Claimed {
        /// The claimed directory.
        dir: OwnedDir,
        /// The project whose toolchain the crate written there must build
        /// with; `None` for a tree ipe hands over without building.
        project: Option<ProjectPaths>,
    },
    /// A product area below a release member, claimed with its member when written.
    Member(MemberArea),
    /// The root of a private scratch directory.
    Scratch(ScratchArea),
    /// The output root of an admission gate's build of a package.
    ///
    /// Written like [`Self::Area`], except the crate never carries the
    /// package's toolchain file and is refused under any other: the gate
    /// builds with the operator's compiler, never one the package under
    /// review names ([`ToolchainOwner::Operator`]).
    Gate(AreaClaim),
}

impl EmitTarget {
    /// The output root at `out_dir` as a target, proven disjoint from `project`.
    ///
    /// An existing empty directory at `out_dir` is claimed (marked) now, as
    /// [`OutputRoot::resolve`] does; nothing else is created until the project
    /// is written.
    ///
    /// # Errors
    /// As [`OutputRoot::resolve`].
    pub fn at(out_dir: &Path, project: &ProjectPaths) -> Result<Self, CliError> {
        Ok(Self::Area(OutputRoot::at(out_dir, project)?.area(&[])))
    }

    /// The output root at `out_dir` for an admission gate's build of the
    /// package `project`, proven disjoint from it.
    ///
    /// # Errors
    /// As [`OutputRoot::resolve`].
    pub fn for_gate(out_dir: &Path, project: &ProjectPaths) -> Result<Self, CliError> {
        Ok(Self::Gate(OutputRoot::at(out_dir, project)?.area(&[])))
    }

    /// The root of `scratch` as a target, proven disjoint from `project`.
    ///
    /// # Errors
    /// As [`OutputRoot::resolve`].
    pub fn in_scratch(
        scratch: &crate::scratch::ScratchDir,
        project: &ProjectPaths,
    ) -> Result<Self, CliError> {
        Ok(Self::Scratch(ScratchArea(
            OutputRoot::at(scratch.path(), project)?.area(&[]),
        )))
    }

    /// The role of the runtime bundle written under this target.
    ///
    /// Only a scratch target bundles the scratch role, so no other emission
    /// can stamp, or pin the mtimes of, a scratch bundle.
    #[must_use]
    pub const fn bundle_role(&self) -> crate::runtime_embed::BundleRole {
        match self {
            Self::Area(_) | Self::Claimed { .. } | Self::Member(_) | Self::Gate(_) => {
                crate::runtime_embed::BundleRole::Out
            }
            Self::Scratch(_) => crate::runtime_embed::BundleRole::Scratch,
        }
    }

    /// The target directory's absolute path.
    ///
    /// # Errors
    /// As [`OutputRoot::area_path`].
    pub fn path(&self) -> Result<PathBuf, CliError> {
        match self {
            Self::Area(area) | Self::Scratch(ScratchArea(area)) | Self::Gate(area) => area.path(),
            Self::Claimed { dir, .. } => Ok(dir.path().to_path_buf()),
            Self::Member(area) => area.path(),
        }
    }

    /// Whose Rust toolchain the crate written here builds with.
    #[must_use]
    pub const fn toolchain_owner(&self) -> ToolchainOwner<'_> {
        match self {
            Self::Area(area) | Self::Scratch(ScratchArea(area)) => {
                ToolchainOwner::Project(&area.root.project)
            }
            Self::Member(area) => ToolchainOwner::Project(&area.member.root.project),
            Self::Claimed {
                project: Some(project),
                ..
            } => ToolchainOwner::Project(project),
            Self::Claimed { project: None, .. } => ToolchainOwner::Unbuilt,
            Self::Gate(_) => ToolchainOwner::Operator,
        }
    }

    /// Claim the target for writing now.
    ///
    /// # Errors
    /// As [`AreaClaim::claim`] and [`OwnedDir::verify`].
    pub fn claim(&self) -> Result<OwnedDir, CliError> {
        match self {
            Self::Area(area) | Self::Scratch(ScratchArea(area)) | Self::Gate(area) => area.claim(),
            Self::Claimed { dir, .. } => {
                dir.verify()?;
                Ok(dir.clone())
            }
            Self::Member(area) => area.claim(),
        }
    }

    /// The target for `out_dir`: `given` when it names that directory, else the root there.
    ///
    /// # Errors
    /// [`OutputRefusal::Replaced`] when `given` names another directory; as
    /// [`EmitTarget::at`] without one.
    pub fn for_path(
        out_dir: &Path,
        given: Option<Self>,
        project: &ProjectPaths,
    ) -> Result<Self, CliError> {
        let Some(target) = given else {
            return Self::at(out_dir, project);
        };
        if target.path()? == prove_parent_steps(out_dir)?.as_path() {
            Ok(target)
        } else {
            Err(OutputRefusal::Replaced(out_dir.to_path_buf()).into())
        }
    }
}

/// Whose Rust toolchain an [`EmitTarget`]'s crate builds with.
#[derive(Debug, Clone, Copy)]
pub enum ToolchainOwner<'a> {
    /// The project's: the toolchain an in-project build of it resolves.
    Project(&'a ProjectPaths),
    /// The operator's own (a gate's build): never one the judged package names.
    Operator,
    /// None: ipe hands the tree over without building it.
    Unbuilt,
}

/// Claim the proven output when it already exists, refusing a link or user territory.
///
/// Absent is left absent.
fn claim_checked(checked: &Disjoint) -> Result<(), CliError> {
    if checked.anchor.tail.is_empty() {
        let _: held::Claimed = checked.anchor.dir.claim()?;
    }
    Ok(())
}

/// A fresh destination for a tree handed over to the user, proven outside ipe's trees.
///
/// Built only by [`OutputRoot::fresh`].
#[derive(Debug, Clone)]
pub struct HandoverRoot {
    /// The path as the user named it, for refusals.
    raw: PathBuf,
    /// The absolute path to claim.
    path: ProvenOutPath,
    /// The project the destination was proven disjoint from.
    project: ProjectPaths,
}

impl HandoverRoot {
    /// The destination directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.path.as_path()
    }

    /// Claim the destination for writing, marking it and no ancestor.
    ///
    /// Missing ancestors are created as plain user directories, so releasing the
    /// destination later leaves no ipe marker above it. The on-disk conditions
    /// [`OutputRoot::fresh`] proved — no reserved name on the resolved path, no
    /// marked ancestor, an absent or empty destination — are proven again here,
    /// at the moment of creation.
    ///
    /// Every proof is taken on held handles: the disjointness proof on
    /// the deepest existing level, the marker search on the directories above it
    /// reached through `..` of that handle, and each missing level is created
    /// through the handle above it — a level swapped mid-walk cannot redirect
    /// the claim.
    ///
    /// # Errors
    /// [`CliError::OutputRefused`] on a refusal; [`CliError::Io`] on a
    /// filesystem failure.
    pub fn claim(&self) -> Result<HandoverDir, CliError> {
        let checked = check_disjoint(self.path.as_path(), &self.project)?;
        check_outside_default_output(&self.raw, &checked, &self.project)?;
        let anchor = &checked.anchor;
        check_no_marked_ancestor_held(&self.raw, anchor)?;
        held::level_held(anchor.dir.path());
        let mut between: Vec<held::HeldDir> = Vec::new();
        let leaf = match anchor.tail.split_last() {
            None => None,
            Some((last, above)) => {
                for name in above {
                    let next = between.last().unwrap_or(&anchor.dir).create_child(name)?.0;
                    held::level_held(next.path());
                    if let Some(territory) = ipe_territory(&next)? {
                        return Err(territory_refusal(&self.raw, next.path(), territory));
                    }
                    between.push(next);
                }
                let (leaf, _) = between.last().unwrap_or(&anchor.dir).create_child(last)?;
                held::level_held(leaf.path());
                Some(leaf)
            }
        };
        let dir = leaf.as_ref().unwrap_or(&anchor.dir);
        if !dir.is_empty()? {
            return Err(OutputRefusal::NotFresh(self.raw.clone()).into());
        }
        let claimed = dir.claim()?;
        if let Err(refusal) = self.check_still_outside(anchor, &between) {
            dir.unclaim(claimed)?;
            return Err(refusal);
        }
        let id = dir.id()?;
        Ok(HandoverDir(OwnedDir {
            path: checked.absolute.into_path_buf(),
            id,
        }))
    }

    /// Prove again, after the destination's claim committed, that no level above it became ipe's.
    ///
    /// A claim on an ancestor that ran between the first proof and this claim
    /// would leave the handed-over directory inside an ipe-owned tree; the
    /// held anchor, its ancestors, and every level `between` it and the
    /// destination are read again through their handles.
    ///
    /// # Errors
    /// As [`check_no_marked_ancestor_held`], and
    /// [`OutputRefusal::InsideIpeOwned`] or [`OutputRefusal::InsideClaim`]
    /// for a created level that became ipe territory.
    fn check_still_outside(
        &self,
        anchor: &Anchor,
        between: &[held::HeldDir],
    ) -> Result<(), CliError> {
        check_no_marked_ancestor_held(&self.raw, anchor)?;
        for level in between {
            if let Some(territory) = ipe_territory(level)? {
                return Err(territory_refusal(&self.raw, level.path(), territory));
            }
        }
        Ok(())
    }
}

/// A claimed handover destination whose ancestors carry no marker ipe wrote.
///
/// The only way to give a directory back to the user: an ordinary [`OwnedDir`]
/// may be an area of a marked output root, and releasing it would leave the
/// released tree inside an ipe-owned one.
#[derive(Debug)]
pub struct HandoverDir(OwnedDir);

impl HandoverDir {
    /// The claimed directory.
    #[must_use]
    pub fn path(&self) -> &Path {
        self.0.path()
    }

    /// The claimed directory's handle, for writing into it before release.
    #[must_use]
    pub const fn owned(&self) -> &OwnedDir {
        &self.0
    }

    /// Hand the directory over to the user by removing its ownership marker.
    ///
    /// ipe never treats it as its own again (an ejected project becomes user code).
    /// A refused directory keeps its marker, so it never looks delivered.
    ///
    /// # Errors
    /// [`OutputRefusal::HandoverUnlocked`] without a regular `Cargo.lock`;
    /// [`OutputRefusal::HandoverCarriesCache`] while it holds ipe's build
    /// cache; [`CliError::OutputRefused`] for a link on the way; [`CliError::Io`]
    /// when an entry cannot be read or the marker cannot be removed.
    pub fn release_to_user(self) -> Result<PathBuf, CliError> {
        if self.0.path_to("Cargo.lock")?.entry_kind()? != held::EntryKind::Other {
            return Err(OutputRefusal::HandoverUnlocked(self.0.path).into());
        }
        let cache = self.0.owned_path(Path::new(crate::cache::CACHE_DIR_NAME))?;
        if cache.entry_kind()? != held::EntryKind::Absent {
            return Err(OutputRefusal::HandoverCarriesCache(self.0.path).into());
        }
        self.0.unlink(OWNERSHIP_MARKER)?;
        Ok(self.0.path)
    }
}

/// Refuse a handover destination that exists and holds anything but a marker or a claim file.
///
/// The destination is opened once, its final component never followed, and
/// listed through that handle.
///
/// # Errors
/// [`OutputRefusal::Symlink`] for a link; [`OutputRefusal::NotFresh`] for a
/// non-directory or a directory holding a foreign entry; [`CliError::Io`] on
/// a filesystem failure.
fn check_fresh(raw: &Path, path: &Path) -> Result<(), CliError> {
    let dir = match held::HeldDir::open(path, crate::PathRole::BuildOutput) {
        Ok(dir) => dir,
        Err(CliError::OutputRefused(OutputRefusal::NotADirectory(_))) => {
            return Err(OutputRefusal::NotFresh(raw.to_path_buf()).into());
        }
        Err(other) => return Err(other),
    };
    match dir {
        Some(dir) if !dir.is_empty()? => Err(OutputRefusal::NotFresh(raw.to_path_buf()).into()),
        Some(_) | None => Ok(()),
    }
}

/// Why nothing handed to the user may sit in a held directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Territory {
    /// It carries a genuine marker: it is ipe's, or a claim on it decides.
    Owned,
    /// Only a claim file is there: a claim may still publish a marker.
    Claim,
}

/// Whether the held `dir` is ipe's or being claimed, so nothing handed to the user may sit in it.
///
/// A claim file alone counts: the claim holding it may publish its marker
/// at any moment, and a crashed one is finished by the next claim.
fn ipe_territory(dir: &held::HeldDir) -> Result<Option<Territory>, CliError> {
    match dir.owned_now()? {
        held::OwnedNow::Owned | held::OwnedNow::Claiming => Ok(Some(Territory::Owned)),
        held::OwnedNow::Unowned => Ok(dir.claim_present()?.then_some(Territory::Claim)),
    }
}

/// The refusal of the handover destination `out` sitting in the held `owner`, which is ipe `territory`.
fn territory_refusal(out: &Path, owner: &Path, territory: Territory) -> CliError {
    let (out, owner) = (out.to_path_buf(), owner.to_path_buf());
    match territory {
        Territory::Owned => OutputRefusal::InsideIpeOwned { out, owner },
        Territory::Claim => OutputRefusal::InsideClaim { out, owner },
    }
    .into()
}

/// Refuse a handover destination inside the project's default output root.
///
/// The root is ipe's whether or not it exists yet: `ipe clean` removes it, and a
/// later build claims it. Every cache namespace is already refused by name
/// ([`check_no_reserved_component`]).
fn check_outside_default_output(
    raw: &Path,
    checked: &Disjoint,
    project: &ProjectPaths,
) -> Result<(), CliError> {
    let default_raw = project.default_base.join(DEFAULT_OUTPUT_DIR);
    let default_out = prove_parent_steps(&default_raw)?;
    let owner = resolve_through_existing(default_out.as_path())
        .ok_or_else(|| OutputRefusal::ParentTraversal(default_raw.clone()))?;
    if starts_with(&checked.resolved, &owner) {
        return Err(OutputRefusal::InsideIpeOwned {
            out: raw.to_path_buf(),
            owner,
        }
        .into());
    }
    Ok(())
}

/// Refuse an output whose resolved path passes through a [`ReservedName`].
///
/// `resolved` is the path with its existing part canonicalised, so a symlink
/// into a reserved directory is caught too.
fn check_no_reserved_component(raw: &Path, resolved: &Path) -> Result<(), CliError> {
    let reserved = resolved.components().find_map(|c| match c {
        Component::Normal(name) => ReservedName::of(name),
        Component::Prefix(_) | Component::RootDir | Component::CurDir | Component::ParentDir => {
            None
        }
    });
    if let Some(reserved) = reserved {
        return Err(OutputRefusal::InsideReservedDir {
            out: raw.to_path_buf(),
            reserved,
        }
        .into());
    }
    Ok(())
}

/// Refuse a handover destination with an ipe-marked or claiming directory above its held anchor.
///
/// The directories above are reached through `..` of the held handles, and each
/// must still be the one its canonical path names — a level swapped mid-walk is
/// refused with [`OutputRefusal::Replaced`]. Bounded by the anchor's component
/// count.
fn check_no_marked_ancestor_held(raw: &Path, anchor: &Anchor) -> Result<(), CliError> {
    if !anchor.tail.is_empty()
        && let Some(territory) = ipe_territory(&anchor.dir)?
    {
        return Err(territory_refusal(raw, &anchor.real, territory));
    }
    let mut level = anchor.dir.parent()?;
    for owner in anchor.real.ancestors().skip(1) {
        let Some(dir) = level else {
            return Err(OutputRefusal::Replaced(raw.to_path_buf()).into());
        };
        if let Some(territory) = ipe_territory(&dir)? {
            return Err(territory_refusal(raw, owner, territory));
        }
        level = dir.parent()?;
    }
    if level.is_some() {
        return Err(OutputRefusal::Replaced(raw.to_path_buf()).into());
    }
    Ok(())
}

/// An output path proven disjoint from a project.
#[derive(Debug)]
struct Disjoint {
    /// The absolute path to claim.
    absolute: ProvenOutPath,
    /// The path with its existing part canonicalised.
    resolved: PathBuf,
    /// The held deepest existing level the proof was taken on.
    anchor: Anchor,
}

/// The deepest existing level of an output path, held open.
#[derive(Debug)]
struct Anchor {
    /// The held level.
    dir: held::HeldDir,
    /// Its canonical path, proven to name `dir` when the proof was taken.
    real: PathBuf,
    /// The missing levels below it, outermost first.
    tail: Vec<std::ffi::OsString>,
}

/// Hold the deepest existing level of `proven`, whose final component is never a link.
///
/// The missing tail holds plain names only (a [`ProvenOutPath`] has no `..`).
/// The canonical path of the held level is proven to name that very directory,
/// so a swap between the lookup and the hold is refused.
fn hold_deepest_existing(raw: &Path, proven: &ProvenOutPath) -> Result<Anchor, CliError> {
    let traversal = || OutputRefusal::ParentTraversal(raw.to_path_buf());
    let mut tail = Vec::new();
    let mut current = proven.as_path();
    let mut found = held::HeldDir::open(current, crate::PathRole::BuildOutput)?;
    let dir = loop {
        if let Some(dir) = found {
            break dir;
        }
        match current.components().next_back() {
            Some(Component::Normal(name)) => tail.push(name.to_os_string()),
            Some(
                Component::CurDir
                | Component::ParentDir
                | Component::RootDir
                | Component::Prefix(_),
            )
            | None => {
                return Err(traversal().into());
            }
        }
        current = current.parent().ok_or_else(traversal)?;
        found = held::HeldDir::open_following(current, crate::PathRole::BuildOutput)?;
    };
    tail.reverse();
    let real = canonical_of_held(raw, &dir)?;
    Ok(Anchor { dir, real, tail })
}

/// The canonical path of the held `dir`, proven to name that very directory.
///
/// # Errors
/// [`OutputRefusal::Replaced`] when the path now names another directory;
/// [`CliError::Io`] when it cannot be resolved.
fn canonical_of_held(raw: &Path, dir: &held::HeldDir) -> Result<PathBuf, CliError> {
    let real = std::fs::canonicalize(dir.path())
        .map_err(|e| CliError::io(crate::PathRole::BuildOutput, dir.path(), e))?;
    if dir.is_at(&real)? {
        Ok(real)
    } else {
        Err(OutputRefusal::Replaced(raw.to_path_buf()).into())
    }
}

/// The resolved form of `proven`: its deepest existing level canonicalised, the rest appended.
fn resolve_anchored(raw: &Path, proven: &ProvenOutPath) -> Result<(PathBuf, Anchor), CliError> {
    let anchor = hold_deepest_existing(raw, proven)?;
    let mut resolved = anchor.real.clone();
    resolved.extend(&anchor.tail);
    Ok((resolved, anchor))
}

/// Prove `raw` does not overlap `project`, returning the absolute path to claim.
///
/// Every `..` is first resolved out of a proven plain directory
/// ([`prove_parent_steps`]). The final component must not be a symlink, and no
/// component of the resolved path may be a [`ReservedName`]. Overlap is decided
/// on resolved paths: the deepest existing ancestor is canonicalised and the
/// not-yet-existing tail appended. Comparisons are made both exactly and
/// case-folded, so a case-insensitive filesystem cannot slip a differently
/// cased spelling of the project past them (fail closed).
fn check_disjoint(raw: &Path, project: &ProjectPaths) -> Result<Disjoint, CliError> {
    let absolute = prove_parent_steps(raw)?;
    if std::fs::symlink_metadata(absolute.as_path()).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(OutputRefusal::Symlink(raw.to_path_buf()).into());
    }
    let (resolved, anchor) = resolve_anchored(raw, &absolute)?;
    check_no_reserved_component(raw, &resolved)?;
    let project_root = std::fs::canonicalize(&project.root)
        .map_err(|e| CliError::io(crate::PathRole::Project, &project.root, e))?;
    if same_path(&resolved, &project_root) {
        return Err(OutputRefusal::ProjectRoot(raw.to_path_buf()).into());
    }
    if starts_with(&project_root, &resolved) {
        return Err(OutputRefusal::ContainsProject {
            out: raw.to_path_buf(),
            project: project_root,
        }
        .into());
    }
    for sources in &project.sources {
        let sources = std::fs::canonicalize(sources)
            .map_err(|_| OutputRefusal::UnresolvedSources(sources.clone()))?;
        if starts_with(&resolved, &sources) || starts_with(&sources, &resolved) {
            return Err(OutputRefusal::InsideSources {
                out: raw.to_path_buf(),
                sources,
            }
            .into());
        }
    }
    Ok(Disjoint {
        absolute,
        resolved,
        anchor,
    })
}

/// Case-fold a path for the case-insensitive half of an overlap comparison.
fn folded(path: &Path) -> PathBuf {
    PathBuf::from(path.to_string_lossy().to_lowercase())
}

/// Whether `a` and `b` name the same path, exactly or case-folded.
fn same_path(a: &Path, b: &Path) -> bool {
    a == b || folded(a) == folded(b)
}

/// Whether `path` lies under `base`, exactly or case-folded.
fn starts_with(path: &Path, base: &Path) -> bool {
    path.starts_with(base) || folded(path).starts_with(folded(base))
}

/// Canonicalise the deepest existing ancestor of `path` and append the rest.
///
/// `None` when that rest contains `..` (its landing point cannot be proven
/// before it exists).
fn resolve_through_existing(path: &Path) -> Option<PathBuf> {
    let mut existing = path;
    let mut tail: Vec<&std::ffi::OsStr> = Vec::new();
    loop {
        if let Ok(real) = std::fs::canonicalize(existing) {
            let mut resolved = real;
            for part in tail.iter().rev() {
                resolved.push(part);
            }
            return Some(resolved);
        }
        let name = match existing.components().next_back()? {
            Component::Normal(name) => name,
            Component::CurDir => std::ffi::OsStr::new(""),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        };
        if !name.is_empty() {
            tail.push(name);
        }
        existing = existing.parent()?;
    }
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::proven::drive_of;
    use super::proven::{Cwd, prove_parent_steps_from};
    #[cfg(windows)]
    use super::test_links::junction_in_place;
    use super::test_links::{plant_link, staging_leftovers};
    use super::*;
    use crate::io_bounded::RELEASE_APP_CAP;

    /// The file at `path`, opened as a copy source.
    fn source_of(path: &Path) -> CopySource {
        CopySource::open(path)
            .expect("open source")
            .expect("source exists")
    }

    /// A cap of `bytes`.
    fn cap_of(bytes: u64) -> ByteCap {
        ByteCap::new(bytes).expect("a non-zero cap")
    }

    /// A linked source is refused at its open, by path and through a held level.
    #[cfg(unix)]
    #[test]
    fn write_from_refuses_a_linked_source() {
        let base = scratch("source_link");
        let victim = base.join("victim");
        std::fs::write(&victim, "keep").expect("victim file");
        let link = base.join("app");
        plant_link(&victim, &link);
        let opened = CopySource::open(&link);
        assert!(
            matches!(opened, Err(CliError::SourceRefused { .. })),
            "{opened:?}"
        );
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        plant_link(&victim, &out.path().join("staged"));
        let staged = out.path_to("staged");
        assert!(
            matches!(
                staged,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "control: a linked entry is refused at validation, {staged:?}"
        );
        let late = out.path_to("late").expect("late path");
        plant_link(&victim, &out.path().join("late"));
        let opened = late.open_source();
        assert!(
            matches!(
                opened,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "{opened:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A FIFO source is refused without waiting for a writer.
    #[cfg(unix)]
    #[test]
    fn write_from_refuses_a_fifo_unread() {
        let base = scratch("source_fifo");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        let fifo = out.path().join("app");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(made.success(), "mkfifo creates the fixture");
        let opened = CopySource::open(&fifo);
        assert!(
            matches!(opened, Err(CliError::SourceRefused { .. })),
            "{opened:?}"
        );
        let held = out.path_to("app").expect("path").open_source();
        assert!(matches!(held, Err(CliError::Io { .. })), "{held:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A source past the cap, at open or grown after it, leaves the target as it was.
    #[test]
    fn write_from_refuses_past_its_cap() {
        let base = scratch("source_cap");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        let target = out.path_to("app").expect("path");
        target.write(b"old").expect("first write");
        let source = base.join("source");

        std::fs::write(&source, b"123456789").expect("source past the cap");
        let past = target.write_from(source_of(&source), cap_of(8));
        assert!(
            matches!(past, Err(CliError::FileTooLarge { max: 8, .. })),
            "{past:?}"
        );

        std::fs::write(&source, b"123").expect("source under the cap");
        let opened = source_of(&source);
        std::fs::write(&source, b"123456789").expect("the source grows");
        let grown = target.write_from(opened, cap_of(8));
        assert!(
            matches!(grown, Err(CliError::FileTooLarge { max: 8, .. })),
            "{grown:?}"
        );

        assert!(matches!(target.holds(b"old"), Ok(true)), "target unchanged");
        assert!(staging_leftovers(out.path()).is_empty());

        std::fs::write(&source, b"12345678").expect("source at the cap");
        target
            .write_from(source_of(&source), cap_of(8))
            .expect("a source at the cap is copied");
        assert!(matches!(target.holds(b"12345678"), Ok(true)));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// No [`OwnedPath`] method takes a path to read from: a copy source is an opened file.
    #[test]
    fn no_owned_path_method_takes_a_source_path() {
        let mut inside = false;
        let mut signature: Option<String> = None;
        let mut seen = 0_usize;
        for line in include_str!("output_dir.rs").lines() {
            if line == "impl OwnedPath {" {
                inside = true;
                continue;
            }
            if line == "}" {
                inside = false;
            }
            if !inside {
                continue;
            }
            let trimmed = line.trim_start();
            if signature.is_none()
                && ["pub fn ", "pub(crate) fn ", "pub const fn "]
                    .iter()
                    .any(|head| trimmed.starts_with(head))
            {
                signature = Some(String::new());
            }
            let Some(mut declared) = signature.take() else {
                continue;
            };
            declared.push_str(trimmed);
            if !trimmed.ends_with('{') {
                signature = Some(declared);
                continue;
            }
            seen += 1;
            let declared = declared.replace("impl Fn(&Path) -> bool", "");
            let params = declared.split(" -> ").next().unwrap_or_default();
            for source in ["&Path", "PathBuf", "path::Path", "<Path>"] {
                assert!(!params.contains(source), "a path source in `{declared}`");
            }
        }
        assert!(seen >= 9, "control: the scan reads the methods, saw {seen}");
    }

    /// A hostile path in any refusal cannot carry an escape sequence or open a line.
    #[test]
    fn a_hostile_path_in_a_refusal_renders_inert() {
        let hostile = PathBuf::from("out\u{1b}]0;title\u{7}\n\u{1b}[2Kerror: forged");
        let refusals = [
            OutputRefusal::Symlink(hostile.clone()),
            OutputRefusal::NotIpeOwned(hostile.clone()),
            OutputRefusal::ContainsProject {
                out: hostile.clone(),
                project: hostile.clone(),
            },
            OutputRefusal::OutsideProject {
                path: hostile.clone(),
                root: hostile.clone(),
            },
            OutputRefusal::ParentTraversal(hostile),
        ];
        for refusal in refusals {
            let shown = refusal.to_string();
            assert!(!shown.contains('\u{1b}'), "{shown:?}");
            assert!(!shown.contains('\u{7}'), "{shown:?}");
            assert!(!shown.lines().any(|l| l.starts_with("error:")), "{shown:?}");
        }
    }

    fn scratch(tag: &str) -> PathBuf {
        let dir =
            ipe_test_temp::temp_root().join(format!("ipe_output_dir_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("make scratch");
        std::fs::canonicalize(&dir).expect("canonicalize scratch")
    }

    /// `base` followed by `segments` as the user spells them (a relative
    /// request for an empty `base`): each segment is appended as text after
    /// [`std::path::MAIN_SEPARATOR`], never through
    /// `Path::join`, which on Windows collapses a `..` or `.` joined onto a
    /// verbatim `\\?\` base before the proof under test ever sees it.
    fn spelled(base: &Path, segments: &[&str]) -> PathBuf {
        let mut raw = base.as_os_str().to_os_string();
        for segment in segments {
            let ends_in_separator = raw
                .as_encoded_bytes()
                .last()
                .is_some_and(|byte| std::path::is_separator(char::from(*byte)));
            if !raw.is_empty() && !ends_in_separator {
                raw.push(std::path::MAIN_SEPARATOR_STR);
            }
            raw.push(segment);
        }
        PathBuf::from(raw)
    }

    /// `path` spelled without a verbatim `\\?\X:` prefix, where `.` and `..` are steps.
    ///
    /// Under a verbatim prefix a `.` or `..` is a literal name, so a test that
    /// spells one as a step spells it onto the plain form of its base.
    fn unverbatim(path: &Path) -> PathBuf {
        let text = path.to_string_lossy();
        text.strip_prefix(r"\\?\")
            .filter(|rest| rest.as_bytes().get(1) == Some(&b':'))
            .map_or_else(|| path.to_path_buf(), PathBuf::from)
    }

    /// A manifest-shaped project: `<base>/proj/{package.ipe,src/Main.ipe}`.
    fn project(base: &Path) -> ProjectPaths {
        let root = base.join("proj");
        std::fs::create_dir_all(root.join("src")).expect("make src");
        std::fs::write(root.join("package.ipe"), "package proj\n").expect("write manifest");
        std::fs::write(root.join("src").join("Main.ipe"), "module Main\n").expect("write main");
        ProjectPaths {
            root: root.clone(),
            sources: vec![root.join("src")],
            default_base: root.clone(),
        }
    }

    fn user_files_survive(root: &Path) -> bool {
        std::fs::read_to_string(root.join("src").join("Main.ipe"))
            .is_ok_and(|s| s == "module Main\n")
            && root.join("package.ipe").is_file()
    }

    fn refused<T>(result: &Result<T, CliError>) -> Option<&OutputRefusal> {
        match result {
            Err(CliError::OutputRefused(refusal)) => Some(refusal),
            _ => None,
        }
    }

    /// The release member roots one project's `release build` claims for `ships`.
    fn release_members(
        proj: &ProjectPaths,
        ships: &[crate::delivery_set::ShipEntry],
    ) -> Vec<PathBuf> {
        let set = crate::delivery_set::DeliverySet::resolve(crate::delivery::Shape::Web, ships)
            .expect("web set resolves");
        let out = OutputRoot::resolve(None, proj).expect("default out must resolve");
        set.planned()
            .map(|plan| {
                let slug = plan.slug().expect("every release has a slug");
                out.release_member(&slug)
                    .claim()
                    .expect("member claimed")
                    .path()
                    .to_path_buf()
            })
            .collect()
    }

    /// Each declared delivery writes its own member root `out/release/<slug>/`,
    /// owned and distinct from every other member's.
    #[test]
    fn release_build_writes_each_declared_delivery_under_its_own_slug() {
        use crate::delivery_set::{BinaryTarget, ShipEntry};
        let base = scratch("release_members");
        let proj = project(&base);
        let members = release_members(
            &proj,
            &[
                ShipEntry::Binary(BinaryTarget::Host),
                ShipEntry::Client,
                ShipEntry::Desktop,
                ShipEntry::ClientIos,
            ],
        );
        let release = proj.root.join("out").join("release");
        let expected: Vec<PathBuf> = ["web", "web-client", "web-desktop", "web-client-ios"]
            .iter()
            .map(|slug| release.join(slug))
            .collect();
        assert_eq!(members, expected);
        for member in &members {
            assert!(
                owned_at(member).expect("member marker"),
                "{}",
                member.display()
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A one-delivery release still writes under its slug, never into the
    /// shared `out/release/` itself.
    #[test]
    fn release_build_of_one_delivery_writes_under_its_slug() {
        use crate::delivery_set::{BinaryTarget, ShipEntry};
        let base = scratch("release_one_member");
        let proj = project(&base);
        let members = release_members(&proj, &[ShipEntry::Binary(BinaryTarget::Host)]);
        assert_eq!(members, [proj.root.join("out").join("release").join("web")]);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The one planned delivery `entry` declares, as its release slug.
    fn sole_slug(entry: crate::delivery_set::ShipEntry) -> crate::delivery_set::ReleaseSlug {
        crate::delivery_set::DeliverySet::resolve(crate::delivery::Shape::Web, &[entry])
            .expect("web set resolves")
            .planned()
            .next()
            .expect("one planned delivery")
            .slug()
            .expect("a slug")
    }

    /// A release member and its areas are created only when a product is
    /// claimed, so a release refused before its first write leaves nothing;
    /// the claim then marks every level from the root down.
    #[test]
    fn release_member_writes_nothing_until_a_product_is_claimed() {
        let base = scratch("release_member_lazy");
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out must resolve");
        let member = out.release_member(&sole_slug(crate::delivery_set::ShipEntry::Client));
        let rust = EmitTarget::Member(member.area(OutputArea::Rust));
        let member_path = out.path().join("release").join("web-client");
        assert_eq!(member.path().expect("member path"), member_path);
        assert_eq!(rust.path().expect("area path"), member_path.join("rust"));
        assert!(!out.path().exists(), "naming a member creates nothing");

        let claimed = rust.claim().expect("the area claims");
        assert_eq!(claimed.path(), member_path.join("rust"));
        for level in [
            out.path().to_path_buf(),
            out.path().join("release"),
            member_path.clone(),
            member_path.join("rust"),
        ] {
            assert!(
                owned_at(&level).expect("level marker"),
                "{}",
                level.display()
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Claiming a member's parent owns every level above the member root, so
    /// a build handed the member root as its own output root, which claims
    /// that root only when it writes, leaves no unowned level above it.
    #[test]
    fn a_member_root_handed_on_sits_under_owned_levels() {
        let base = scratch("release_member_handed");
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out must resolve");
        let member = out.release_member(&sole_slug(crate::delivery_set::ShipEntry::ClientIos));
        member.claim_parent().expect("the release area claims");
        let handed = OutputRoot::at(&member.path().expect("member path"), &proj)
            .expect("the member root resolves");
        handed
            .claim_area(&[OutputArea::Rust])
            .expect("the handed root claims");
        for level in [out.path().to_path_buf(), out.path().join("release")] {
            assert!(
                owned_at(&level).expect("level marker"),
                "{}",
                level.display()
            );
        }
        let again = member.claim();
        assert!(
            again.is_ok(),
            "the handed-on member is still ours: {again:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn default_root_writes_nothing_until_an_area_is_claimed() {
        let base = scratch("default");
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out must resolve");
        assert_eq!(out.path(), proj.root.join("out"));
        assert!(!out.path().exists(), "resolving alone creates nothing");

        let rust = out.claim_area(&[OutputArea::Rust]).expect("rust area");
        assert!(
            owned_at(out.path()).expect("root marker"),
            "created root is marked"
        );
        assert!(
            owned_at(rust.path()).expect("area marker"),
            "created area is marked"
        );

        let again = OutputRoot::resolve(None, &proj);
        assert!(again.is_ok(), "an owned root is reusable: {again:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn project_root_is_refused() {
        let base = scratch("root");
        let proj = project(&base);
        for raw in [proj.root.clone(), spelled(&unverbatim(&proj.root), &["."])] {
            let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
            assert!(
                matches!(refused(&result), Some(OutputRefusal::ProjectRoot(_))),
                "--out {} must be refused, got {result:?}",
                raw.display()
            );
        }
        assert!(user_files_survive(&proj.root));
        assert!(
            !proj.root.join(OWNERSHIP_MARKER).exists(),
            "no marker written"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn source_root_and_inside_it_are_refused() {
        let base = scratch("src");
        let proj = project(&base);
        for raw in [proj.root.join("src"), proj.root.join("src").join("gen")] {
            let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
            assert!(
                matches!(refused(&result), Some(OutputRefusal::InsideSources { .. })),
                "--out {} must be refused, got {result:?}",
                raw.display()
            );
        }
        assert!(user_files_survive(&proj.root));
        assert!(
            !proj.root.join("src").join("gen").exists(),
            "nothing created in src"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ancestor_of_the_project_is_refused() {
        let base = scratch("ancestor");
        let proj = project(&base);
        for raw in [
            base.clone(),
            spelled(&unverbatim(&proj.root), &["src", "..", ".."]),
        ] {
            let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
            assert!(
                matches!(
                    refused(&result),
                    Some(OutputRefusal::ContainsProject { .. })
                ),
                "--out {} must be refused, got {result:?}",
                raw.display()
            );
        }
        assert!(user_files_survive(&proj.root));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dot_dot_through_a_missing_tail_is_refused() {
        let base = scratch("dotdot");
        let proj = project(&base);
        let raw = spelled(&unverbatim(&base), &["missing", "..", "elsewhere"]);
        let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::ParentTraversal(_))),
            "an unprovable `..` must be refused, got {result:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dot_dot_over_a_missing_level_is_refused_at_any_depth() {
        let base = scratch("dotdot-deep");
        let proj = project(&base);
        let existing = unverbatim(&base).join("existing");
        std::fs::create_dir_all(&existing).expect("make existing");
        for raw in [
            spelled(&existing, &["missing", "..", "elsewhere"]),
            spelled(&existing, &["missing", "..", "..", "x"]),
            spelled(&existing, &["missing", ".."]),
            spelled(&existing, &["..", "missing", "..", "x"]),
        ] {
            let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
            assert!(
                matches!(refused(&result), Some(OutputRefusal::ParentTraversal(_))),
                "--out {} must be refused, got {result:?}",
                raw.display()
            );
        }
        assert!(!existing.join("elsewhere").exists(), "nothing created");
        assert!(!base.join("x").exists(), "nothing created");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dot_dot_out_of_a_file_is_refused() {
        let base = scratch("dotdot-file");
        let proj = project(&base);
        std::fs::write(base.join("file"), "keep").expect("write file");
        let raw = spelled(&unverbatim(&base), &["file", "..", "elsewhere"]);
        let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::ParentTraversal(_))),
            "a `..` out of a file must be refused, got {result:?}"
        );
        assert!(!base.join("elsewhere").exists(), "nothing created");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dot_dot_out_of_a_link_is_refused() {
        let base = scratch("dotdot-link");
        let proj = project(&base);
        let victim = base.join("victim").join("inner");
        std::fs::create_dir_all(&victim).expect("make victim");
        let link = base.join("link");
        plant_link(&victim, &link);
        let raw = spelled(&unverbatim(&link), &["..", "elsewhere"]);
        let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::ParentTraversal(_))),
            "a `..` out of a link must be refused, got {result:?}"
        );
        assert!(
            !base.join("elsewhere").exists(),
            "nothing created beside the link"
        );
        assert!(
            !base.join("victim").join("elsewhere").exists(),
            "nothing created beside the link target"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dot_dot_out_of_a_plain_existing_level_is_honoured() {
        let base = scratch("dotdot-plain");
        let proj = project(&base);
        std::fs::create_dir_all(base.join("existing")).expect("make existing");
        let plain = unverbatim(&base);
        let raw = spelled(&plain, &["existing", "..", "elsewhere"]);
        let out = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj)
            .expect("a `..` out of a plain directory is honoured");
        assert_eq!(out.path(), plain.join("elsewhere"), "the `..` is resolved");
        out.claim().expect("claim root");
        assert!(
            base.join("elsewhere").is_dir(),
            "claimed at the real parent"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A `..` out of a link is refused even when a `..` out of a plain level
    /// below the link was proven first.
    #[test]
    fn dot_dot_out_of_a_link_past_a_proven_level_is_refused() {
        let base = scratch("dotdot-link-deep");
        let proj = project(&base);
        let victim = base.join("victim").join("inner");
        std::fs::create_dir_all(victim.join("x")).expect("make victim");
        let link = base.join("link");
        plant_link(&victim, &link);
        let raw = spelled(&unverbatim(&link), &["x", "..", "..", "elsewhere"]);
        let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::ParentTraversal(_))),
            "--out {} must be refused, got {result:?}",
            raw.display()
        );
        assert!(
            !base.join("elsewhere").exists(),
            "nothing at the lexical parent"
        );
        assert!(
            !base.join("victim").join("elsewhere").exists(),
            "nothing at the real parent"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_trailing_dot_dot_resolves_only_out_of_a_plain_level() {
        let base = scratch("dotdot-trailing");
        let proj = project(&base);
        let existing = unverbatim(&base).join("existing");
        OutputRoot::resolve(Some(&existing.to_string_lossy()), &proj)
            .and_then(|root| root.claim())
            .expect("claim the output root");
        std::fs::create_dir_all(existing.join("sub")).expect("make sub");
        let raw = spelled(&existing, &["sub", ".."]);
        let out = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj)
            .expect("a trailing `..` out of a plain directory is honoured");
        assert_eq!(out.path(), existing, "the trailing `..` is resolved");

        let victim = base.join("victim").join("inner");
        std::fs::create_dir_all(&victim).expect("make victim");
        let link = base.join("link");
        plant_link(&victim, &link);
        for raw in [
            spelled(&unverbatim(&link), &[".."]),
            spelled(&existing, &["missing", ".."]),
        ] {
            let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
            assert!(
                matches!(refused(&result), Some(OutputRefusal::ParentTraversal(_))),
                "--out {} must be refused, got {result:?}",
                raw.display()
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cur_dir_beside_dot_dot_changes_nothing() {
        let base = scratch("dotdot-curdir");
        let proj = project(&base);
        let existing = unverbatim(&base).join("existing");
        std::fs::create_dir_all(existing.join("sub")).expect("make sub");
        let raw = spelled(&existing, &[".", "sub", ".", "..", ".", "elsewhere"]);
        let out = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj)
            .expect("`.` beside a proven `..` is honoured");
        assert_eq!(out.path(), existing.join("elsewhere"));

        let raw = spelled(&existing, &[".", "missing", ".", "..", "x"]);
        let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::ParentTraversal(_))),
            "--out {} must be refused, got {result:?}",
            raw.display()
        );
        assert!(!existing.join("x").exists(), "nothing created");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn dot_dot_at_the_root_is_refused() {
        let base = scratch("dotdot-root");
        let proj = project(&base);
        let plain = unverbatim(&base);
        let root = plain.ancestors().last().expect("a root").to_path_buf();
        for raw in [spelled(&root, &[".."]), spelled(&root, &["..", "x"])] {
            let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
            assert!(
                matches!(refused(&result), Some(OutputRefusal::ParentTraversal(_))),
                "--out {} must be refused, got {result:?}",
                raw.display()
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A relative request is walked on from the working directory component
    /// by component: its `..` reaches the proof whatever form the working
    /// directory takes, never collapsed by a join first.
    #[test]
    fn a_relative_dot_dot_is_proven_against_the_working_directory() {
        let base = scratch("dotdot-relative");
        let victim = base.join("victim").join("inner");
        std::fs::create_dir_all(&victim).expect("make victim");
        plant_link(&victim, &base.join("link"));
        std::fs::create_dir_all(base.join("existing")).expect("make existing");
        for segments in [
            &["link", "..", "x"][..],
            &["link", ".."][..],
            &["missing", "..", "x"][..],
            &[".", "link", ".", "..", "x"][..],
        ] {
            let raw = spelled(Path::new(""), segments);
            let result = prove_parent_steps_from(&raw, &Cwd::assumed(base.clone()));
            assert!(
                matches!(refused(&result), Some(OutputRefusal::ParentTraversal(_))),
                "--out {} against {} must be refused, got {result:?}",
                raw.display(),
                base.display()
            );
        }
        let raw = spelled(Path::new(""), &["existing", "..", "x"]);
        let proven = prove_parent_steps_from(&raw, &Cwd::assumed(base.clone()))
            .expect("a plain `..` is honoured");
        assert_eq!(proven.as_path(), base.join("x"), "the `..` is resolved");
        assert!(!base.join("x").exists(), "the proof creates nothing");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A relative request against a verbatim `\\?\` working directory has
    /// its `..` proven by the walk, never collapsed by a join onto that base.
    #[cfg(windows)]
    #[test]
    fn a_relative_dot_dot_against_a_verbatim_working_directory_is_proven() {
        let base = scratch("dotdot-verbatim-cwd");
        let verbatim = verbatim_of(&base);
        let verbatim_cwd = Cwd::assumed(verbatim.clone());
        let victim = base.join("victim").join("inner");
        std::fs::create_dir_all(&victim).expect("make victim");
        plant_link(&victim, &base.join("link"));
        std::fs::create_dir_all(base.join("existing")).expect("make existing");
        for raw in [PathBuf::from(r"link\..\x"), PathBuf::from(r"missing\..\x")] {
            let result = prove_parent_steps_from(&raw, &verbatim_cwd);
            assert!(
                matches!(refused(&result), Some(OutputRefusal::ParentTraversal(_))),
                "--out {} against {} must be refused, got {result:?}",
                raw.display(),
                verbatim.display()
            );
        }
        let raw = PathBuf::from(r"existing\..\x");
        let proven =
            prove_parent_steps_from(&raw, &verbatim_cwd).expect("a plain `..` is honoured");
        assert_eq!(proven.as_path(), verbatim.join("x"), "the `..` is resolved");
        for raw in [PathBuf::from(r"existing\a:b"), PathBuf::from(r"C:x")] {
            let result = prove_parent_steps_from(&raw, &verbatim_cwd);
            assert!(
                matches!(refused(&result), Some(OutputRefusal::Unplaceable(_))),
                "--out {} against {} must be refused, got {result:?}",
                raw.display(),
                verbatim.display()
            );
        }
        let drive = drive_of(&verbatim).expect("the working directory has a drive");
        let rooted = prove_parent_steps_from(Path::new(r"\x"), &verbatim_cwd)
            .expect("a rooted request lands on the working directory's drive");
        assert_eq!(
            rooted.as_path(),
            PathBuf::from(format!(r"{}\x", drive.display())),
            "a rooted request keeps only the working directory's drive"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `base` under a verbatim `\\?\` prefix.
    #[cfg(windows)]
    fn verbatim_of(base: &Path) -> PathBuf {
        if base.to_string_lossy().starts_with(r"\\?\") {
            base.to_path_buf()
        } else {
            PathBuf::from(format!(r"\\?\{}", base.display()))
        }
    }

    /// A name Win32 rewrites on open (a trailing `.` or space, a `:` stream
    /// alias, a DOS device stem) names another entry, so it is refused
    /// against a plain and a verbatim working directory alike, and as the
    /// last name of an absolute request.
    #[cfg(windows)]
    #[test]
    fn a_name_win32_rewrites_is_unplaceable() {
        let base = scratch("win32-names");
        let proj = project(&base);
        std::fs::create_dir_all(base.join("existing")).expect("make existing");
        let names = [
            "out.",
            "out ",
            "a:b",
            "out::$INDEX_ALLOCATION",
            "nul",
            "con.txt",
            "COM1",
            "lpt9.log",
        ];
        for cwd in [unverbatim(&base), verbatim_of(&base)] {
            for name in names {
                let raw = spelled(Path::new(""), &["existing", name]);
                let result = prove_parent_steps_from(&raw, &Cwd::assumed(cwd.clone()));
                assert!(
                    matches!(refused(&result), Some(OutputRefusal::Unplaceable(_))),
                    "--out {} against {} must be refused, got {result:?}",
                    raw.display(),
                    cwd.display()
                );
                let absolute = spelled(&cwd, &["existing", name]);
                let result = OutputRoot::resolve(Some(&absolute.to_string_lossy()), &proj);
                assert!(
                    matches!(refused(&result), Some(OutputRefusal::Unplaceable(_))),
                    "--out {} must be refused, got {result:?}",
                    absolute.display()
                );
            }
        }
        assert!(
            std::fs::read_dir(base.join("existing"))
                .expect("read existing")
                .next()
                .is_none(),
            "nothing created"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A `.` or `..` inside a verbatim `\\?\` path is a literal name to the
    /// OS, not a step, so it is refused rather than dropped or popped.
    #[cfg(windows)]
    #[test]
    fn a_dot_inside_a_verbatim_path_is_unplaceable() {
        let base = scratch("verbatim-dot");
        let proj = project(&base);
        std::fs::create_dir_all(base.join("existing")).expect("make existing");
        let verbatim = verbatim_of(&base);
        for raw in [
            PathBuf::from(r"\\?\C:\a\.\b"),
            PathBuf::from(format!(r"{}\existing\.\x", verbatim.display())),
            PathBuf::from(format!(r"{}\.", verbatim.display())),
            PathBuf::from(r"\\?\C:\a\..\b"),
            PathBuf::from(format!(r"{}\existing\..\x", verbatim.display())),
            PathBuf::from(format!(r"{}\existing\..", verbatim.display())),
        ] {
            let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
            assert!(
                matches!(refused(&result), Some(OutputRefusal::Unplaceable(_))),
                "--out {} must be refused, got {result:?}",
                raw.display()
            );
        }
        let plain = spelled(&unverbatim(&base), &["existing", ".", "x"]);
        let out = OutputRoot::resolve(Some(&plain.to_string_lossy()), &proj)
            .expect("a `.` outside a verbatim path is a step");
        assert_eq!(
            out.path(),
            unverbatim(&base).join("existing").join("x"),
            "the `.` is dropped as a step"
        );
        assert!(!base.join("x").exists(), "nothing created");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A device namespace or a non-disk verbatim root names no directory
    /// tree, so it is refused whether absolute or as the working directory.
    #[cfg(windows)]
    #[test]
    fn a_device_or_object_manager_prefix_is_unplaceable() {
        let base = scratch("device-prefix");
        let proj = project(&base);
        for raw in [
            PathBuf::from(r"\\.\pipe\x"),
            PathBuf::from(r"\\.\NUL"),
            PathBuf::from(r"\\.\C:\x"),
            PathBuf::from(r"\\?\GLOBALROOT\Device\HarddiskVolume1\x"),
            PathBuf::from(r"\\?\pipe\x"),
        ] {
            let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
            assert!(
                matches!(refused(&result), Some(OutputRefusal::Unplaceable(_))),
                "--out {} must be refused, got {result:?}",
                raw.display()
            );
            let result = prove_parent_steps_from(Path::new("x"), &Cwd::assumed(raw.clone()));
            assert!(
                matches!(
                    refused(&result),
                    Some(OutputRefusal::UnplaceableCwd { cwd, request })
                        if cwd == &raw && request == Path::new("x")
                ),
                "x against {} must be refused naming the working directory, got {result:?}",
                raw.display()
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A volume-GUID working directory has no placeable prefix, so a relative request is refused naming it.
    #[cfg(windows)]
    #[test]
    fn a_volume_guid_cwd_is_named_as_the_cwd() {
        let cwd = PathBuf::from(r"\\?\Volume{00000000-0000-0000-0000-000000000000}\x");
        let result = prove_parent_steps_from(Path::new("out"), &Cwd::assumed(cwd.clone()));
        assert!(
            matches!(
                refused(&result),
                Some(OutputRefusal::UnplaceableCwd { cwd: named, request })
                    if named == &cwd && request == Path::new("out")
            ),
            "out against {} must be refused naming the working directory, got {result:?}",
            cwd.display()
        );
    }

    /// An output under the local admin share `\\localhost\C$` is a share path like any other, so it is placed.
    #[cfg(windows)]
    #[test]
    fn an_unc_out_under_localhost_admin_share_is_placed() {
        use std::path::Prefix;
        let base = scratch("localhost-share");
        let proj = project(&base);
        let plain = unverbatim(&base);
        let letter = plain
            .components()
            .next()
            .and_then(|first| match first {
                Component::Prefix(prefix) => match prefix.kind() {
                    Prefix::Disk(letter) => Some(char::from(letter)),
                    Prefix::VerbatimDisk(_)
                    | Prefix::Verbatim(_)
                    | Prefix::VerbatimUNC(..)
                    | Prefix::DeviceNS(_)
                    | Prefix::UNC(..) => None,
                },
                Component::RootDir
                | Component::CurDir
                | Component::ParentDir
                | Component::Normal(_) => None,
            })
            .expect("scratch sits on a drive");
        let rest = plain
            .strip_prefix(format!(r"{letter}:\"))
            .expect("scratch sits under its drive root");
        let share = PathBuf::from(format!(r"\\localhost\{letter}$"))
            .join(rest)
            .join("out");
        let result = OutputRoot::resolve(Some(&share.to_string_lossy()), &proj);
        assert!(
            result.is_ok(),
            "--out {} must be placed, got {result:?}",
            share.display()
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A name that is not valid Unicode cannot be checked against the Win32
    /// rules, so it is refused.
    #[cfg(windows)]
    #[test]
    fn a_non_unicode_name_is_unplaceable() {
        use std::os::windows::ffi::OsStringExt as _;
        let base = scratch("non-unicode");
        std::fs::create_dir_all(base.join("existing")).expect("make existing");
        let mut raw = std::ffi::OsString::from(r"existing\");
        raw.push(std::ffi::OsString::from_wide(&[0xD800, 0x61]));
        let raw = PathBuf::from(raw);
        for cwd in [unverbatim(&base), base.clone()] {
            let result = prove_parent_steps_from(&raw, &Cwd::assumed(cwd.clone()));
            assert!(
                matches!(refused(&result), Some(OutputRefusal::Unplaceable(_))),
                "--out {} against {} must be refused, got {result:?}",
                raw.display(),
                cwd.display()
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A drive-relative path and a `/` inside a verbatim component name no
    /// single place on disk.
    #[cfg(windows)]
    #[test]
    fn a_drive_relative_or_verbatim_slash_out_is_unplaceable() {
        use std::path::Prefix;
        let base = scratch("unplaceable");
        let proj = project(&base);
        std::fs::create_dir_all(base.join("existing")).expect("make existing");
        let drive = base
            .components()
            .next()
            .and_then(|first| match first {
                Component::Prefix(prefix) => match prefix.kind() {
                    Prefix::Disk(letter) | Prefix::VerbatimDisk(letter) => Some(char::from(letter)),
                    Prefix::Verbatim(_)
                    | Prefix::VerbatimUNC(..)
                    | Prefix::DeviceNS(_)
                    | Prefix::UNC(..) => None,
                },
                Component::RootDir
                | Component::CurDir
                | Component::ParentDir
                | Component::Normal(_) => None,
            })
            .expect("scratch sits on a drive");
        let verbatim = verbatim_of(&base);
        for raw in [
            PathBuf::from(format!(r"{drive}:..\x")),
            PathBuf::from(format!(r"{drive}:x")),
            PathBuf::from(format!(r"{}\existing/..\x", verbatim.display())),
        ] {
            let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
            assert!(
                matches!(refused(&result), Some(OutputRefusal::Unplaceable(_))),
                "--out {} must be refused, got {result:?}",
                raw.display()
            );
        }
        assert!(!base.join("x").exists(), "nothing created");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn symlinked_out_dir_is_refused_and_its_target_untouched() {
        let base = scratch("symlink");
        let proj = project(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        std::fs::write(victim.join("keep.txt"), "keep").expect("write victim file");
        let link = base.join("link");
        plant_link(&victim, &link);

        let result = OutputRoot::resolve(Some(&link.to_string_lossy()), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::Symlink(_))),
            "a symlinked --out must be refused, got {result:?}"
        );
        assert!(victim.join("keep.txt").is_file());
        assert!(
            !victim.join(OWNERSHIP_MARKER).exists(),
            "no marker written through the link"
        );

        // A symlink planted at a product area inside an owned root is refused too,
        // both by the CLI area check and by the emit-level claim.
        let out = OutputRoot::resolve(None, &proj).expect("default out");
        out.claim().expect("claim root");
        plant_link(&victim, &out.path().join("rust"));
        let area = out.area_path(&[OutputArea::Rust]);
        assert!(
            matches!(
                area,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "a symlinked area must be refused, got {area:?}"
        );
        let claim = OwnedDir::claim(&out.path().join("rust"));
        assert!(
            matches!(
                claim,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "the emit-level claim refuses the link too, got {claim:?}"
        );
        assert!(!victim.join(OWNERSHIP_MARKER).exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn unowned_non_empty_dir_is_never_claimed() {
        let base = scratch("unowned");
        let proj = project(&base);
        let theirs = base.join("theirs");
        std::fs::create_dir_all(&theirs).expect("make dir");
        std::fs::write(theirs.join("notes.txt"), "mine").expect("write user file");

        let result = OutputRoot::resolve(Some(&theirs.to_string_lossy()), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::NotIpeOwned(_))),
            "a non-empty unmarked dir must be refused, got {result:?}"
        );
        assert!(!theirs.join(OWNERSHIP_MARKER).exists());

        // The emit-level claim refuses it too, and a forged marker is no proof.
        let claim = OwnedDir::claim(&theirs);
        assert!(
            matches!(
                claim,
                Err(CliError::OutputRefused(OutputRefusal::NotIpeOwned(_)))
            ),
            "an unmarked user dir must be refused, got {claim:?}"
        );
        std::fs::write(theirs.join(OWNERSHIP_MARKER), "not a real marker").expect("forge");
        let forged = OwnedDir::claim(&theirs);
        assert!(
            matches!(
                forged,
                Err(CliError::OutputRefused(OutputRefusal::NotIpeOwned(_)))
            ),
            "a forged marker is not ownership, got {forged:?}"
        );
        assert_eq!(
            std::fs::read_to_string(theirs.join("notes.txt"))
                .ok()
                .as_deref(),
            Some("mine")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn empty_dir_is_adopted_and_eject_needs_a_fresh_dir() {
        let base = scratch("fresh");
        let proj = project(&base);
        let empty = base.join("empty");
        std::fs::create_dir_all(&empty).expect("make empty");
        let owned = OutputRoot::resolve(Some(&empty.to_string_lossy()), &proj);
        assert!(owned.is_ok(), "an empty dir is adoptable: {owned:?}");
        assert!(owned_at(&empty).expect("marker"), "adoption marks it");

        // Owned but populated — eject still refuses to reuse it.
        std::fs::write(empty.join("main.rs"), "fn main() {}").expect("populate");
        let again = OutputRoot::fresh(&empty.to_string_lossy(), &proj);
        assert!(
            matches!(refused(&again), Some(OutputRefusal::NotFresh(_))),
            "eject must not reuse a populated dir, got {again:?}"
        );

        let new = base.join("ejected");
        let fresh = OutputRoot::fresh(&new.to_string_lossy(), &proj).expect("fresh dir");
        let claimed = fresh.claim().expect("claim");
        std::fs::write(claimed.path().join("Cargo.lock"), "version = 4\n").expect("lock");
        let handed = claimed.release_to_user().expect("release");
        assert!(
            !handed.join(OWNERSHIP_MARKER).exists(),
            "handed-over dir is user-owned"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A claimed handover destination inside a fresh scratch project.
    #[allow(clippy::expect_used)] // a failed fixture setup is the test failure
    fn claimed_handover(label: &str) -> (PathBuf, HandoverDir) {
        let base = scratch(label);
        let proj = project(&base);
        let claimed = OutputRoot::fresh(&base.join("ejected").to_string_lossy(), &proj)
            .expect("fresh dir")
            .claim()
            .expect("claim");
        (base, claimed)
    }

    #[test]
    #[allow(clippy::expect_used)] // a failed fixture setup is the test failure
    fn release_refuses_an_unlocked_tree() {
        for plant_dir in [false, true] {
            let (base, claimed) = claimed_handover("unlocked");
            let dir = claimed.path().to_path_buf();
            if plant_dir {
                std::fs::create_dir(dir.join("Cargo.lock")).expect("plant a directory");
            }
            let released = claimed.release_to_user();
            assert!(
                matches!(refused(&released), Some(OutputRefusal::HandoverUnlocked(_))),
                "no lock file, no handover: {released:?}"
            );
            assert!(
                owned_at(&dir).expect("read marker"),
                "a refused tree stays ipe's"
            );
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    #[test]
    #[allow(clippy::expect_used)] // a failed fixture setup is the test failure
    fn release_refuses_a_tree_holding_the_build_cache() {
        let (base, claimed) = claimed_handover("cached");
        let dir = claimed.path().to_path_buf();
        std::fs::write(dir.join("Cargo.lock"), "version = 4\n").expect("lock");
        std::fs::create_dir(dir.join(crate::cache::CACHE_DIR_NAME)).expect("plant cache");
        let released = claimed.release_to_user();
        assert!(
            matches!(
                refused(&released),
                Some(OutputRefusal::HandoverCarriesCache(_))
            ),
            "the build cache never leaves: {released:?}"
        );
        assert!(
            owned_at(&dir).expect("read marker"),
            "a refused tree stays ipe's"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn file_at_out_path_is_refused() {
        let base = scratch("file");
        let proj = project(&base);
        let file = base.join("a-file");
        std::fs::write(&file, "data").expect("write file");
        let result = OutputRoot::resolve(Some(&file.to_string_lossy()), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::NotADirectory(_))),
            "a file at --out must be refused, got {result:?}"
        );
        assert_eq!(std::fs::read_to_string(&file).ok().as_deref(), Some("data"));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Planted symlinks in an owned `out/` are never followed.
    ///
    /// A cloned repository can plant a directory symlink and a file symlink;
    /// no product write, copy or removal follows them.
    #[test]
    fn owned_paths_never_follow_planted_symlinks() {
        let base = scratch("planted");
        let victim_dir = base.join("victim");
        std::fs::create_dir_all(&victim_dir).expect("make victim dir");
        std::fs::write(victim_dir.join("keep.txt"), "keep").expect("victim file");
        let victim_file = base.join("victim.txt");
        std::fs::write(&victim_file, "keep").expect("victim file");

        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        plant_link(&victim_dir, &out.path().join("src"));
        plant_link(&victim_file, &out.path().join("app"));

        let refused = |r: Result<OwnedPath, CliError>| {
            matches!(r, Err(CliError::OutputRefused(OutputRefusal::Symlink(_))))
        };
        assert!(
            refused(out.path_to("src/main.rs")),
            "a symlinked directory is refused"
        );
        assert!(
            refused(out.path_to("src")),
            "a symlinked final entry is refused"
        );
        assert!(
            refused(out.path_to("app")),
            "a symlinked final file is refused"
        );

        // A symlink planted after validation is replaced by the rename, not followed.
        let late = out.path_to("late.bin").expect("late path");
        plant_link(&victim_file, &out.path().join("late.bin"));
        let wrote = late.write(b"payload");
        assert!(
            matches!(
                wrote,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "a write re-walks and refuses the planted link, got {wrote:?}"
        );
        let copied = late.write_from(source_of(&victim_file), RELEASE_APP_CAP);
        assert!(
            matches!(
                copied,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "a copy (bin / release artifact) refuses the planted link, got {copied:?}"
        );
        let removed = late.remove();
        assert!(
            matches!(
                removed,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "a removal refuses the planted link, got {removed:?}"
        );

        assert_eq!(
            std::fs::read_to_string(&victim_file).ok().as_deref(),
            Some("keep")
        );
        assert_eq!(
            std::fs::read_to_string(victim_dir.join("keep.txt"))
                .ok()
                .as_deref(),
            Some("keep")
        );
        assert!(
            !victim_dir.join("main.rs").exists(),
            "nothing written through the link"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn owned_paths_refuse_non_plain_components() {
        let base = scratch("components");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        for rel in ["../escape", "/abs", "a/../b", ".", ""] {
            let result = out.path_to(rel);
            assert!(
                matches!(
                    result,
                    Err(CliError::OutputRefused(OutputRefusal::UnsafeComponent(_)))
                ),
                "{rel:?} must be refused, got {result:?}"
            );
        }
        for name in ["../x", "a\0b"] {
            let child = out.child(name);
            assert!(
                matches!(
                    child,
                    Err(CliError::OutputRefused(OutputRefusal::UnsafeComponent(_)))
                ),
                "child name {name:?} must be refused, got {child:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn owned_paths_refuse_names_that_do_not_read_back_as_themselves() {
        let base = scratch("spelled");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        let mut refused = vec!["a\0b", "dir/a\0b"];
        if cfg!(windows) {
            refused.extend(["e1.", "dir/e1.", "e1 ", "a:stream", "NUL"]);
        }
        for rel in refused {
            let result = out.path_to(rel);
            assert!(
                matches!(
                    result,
                    Err(CliError::OutputRefused(OutputRefusal::UnsafeComponent(_)))
                ),
                "{rel:?} must be refused, got {result:?}"
            );
            let unlinked = out.unlink(rel);
            assert!(
                matches!(
                    unlinked,
                    Err(CliError::OutputRefused(OutputRefusal::UnsafeComponent(_)))
                ),
                "unlink {rel:?} must be refused, got {unlinked:?}"
            );
        }
        if cfg!(windows) {
            let child = out.child("e1.");
            assert!(
                matches!(
                    child,
                    Err(CliError::OutputRefused(OutputRefusal::UnsafeComponent(_)))
                ),
                "a child name Win32 rewrites must be refused, got {child:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn owned_path_write_copy_and_remove_stay_inside() {
        let base = scratch("write");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        let file = out.path_to("a/b/c.txt").expect("path");
        file.write(b"one").expect("write");
        file.write(b"two").expect("overwrite");
        assert_eq!(
            std::fs::read_to_string(out.path().join("a/b/c.txt"))
                .ok()
                .as_deref(),
            Some("two")
        );
        let copy = out.path_to("copy.txt").expect("copy path");
        copy.write_from(source_of(&out.path().join("a/b/c.txt")), RELEASE_APP_CAP)
            .expect("copy");
        assert_eq!(
            std::fs::read_to_string(out.path().join("copy.txt"))
                .ok()
                .as_deref(),
            Some("two")
        );
        out.path_to("a")
            .expect("tree")
            .remove()
            .expect("remove tree");
        assert!(!out.path().join("a").exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A pinned write leaves the pinned mtime, and still refuses a planted link.
    #[test]
    fn write_pinned_sets_the_bundle_mtime_and_refuses_a_link() {
        let base = scratch("pinned");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        let file = out.path_to("dep/src/lib.rs").expect("path");
        file.write_pinned(b"pub fn a() {}", BUNDLE_MTIME)
            .expect("pinned write");
        let modified = std::fs::metadata(out.path().join("dep/src/lib.rs"))
            .and_then(|meta| meta.modified())
            .expect("mtime");
        assert_eq!(modified, BUNDLE_MTIME.at().expect("representable"));
        assert_ne!(modified, std::time::UNIX_EPOCH);

        let victim = base.join("victim.txt");
        std::fs::write(&victim, "keep").expect("victim file");
        let late = out.path_to("late.rs").expect("late path");
        plant_link(&victim, &out.path().join("late.rs"));
        let wrote = late.write_pinned(b"payload", BUNDLE_MTIME);
        assert!(
            matches!(
                wrote,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "a pinned write refuses the planted link, got {wrote:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&victim).ok().as_deref(),
            Some("keep")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A level `claim_in` creates is claimed under the claim lock, so a second claimant never unmarks it.
    ///
    /// The first claimant holds its lock until the second has met it busy,
    /// so the second always contends with the claim in progress.
    #[test]
    fn a_created_level_is_claimed_under_the_lock() {
        let base = scratch("created_level_lock");
        let level = base.join("level");
        let parent = held::HeldDir::open(&base, crate::PathRole::BuildOutput)
            .expect("open base")
            .expect("base exists");
        let second = std::rc::Rc::new(std::cell::RefCell::new(None));
        let spawned = std::rc::Rc::clone(&second);
        let other = level.clone();
        let mut fired = false;
        held::set_claim_hook(Some(Box::new(move |point, _path: &Path| {
            if point == held::ClaimPoint::AfterLock && !fired {
                fired = true;
                let other = other.clone();
                let (busy, met_busy) = std::sync::mpsc::channel::<()>();
                let thread = std::thread::Builder::new()
                    .spawn(move || {
                        held::set_claim_hook(Some(Box::new(move |point, _path: &Path| {
                            if point == held::ClaimPoint::Busy {
                                let _ = busy.send(());
                            }
                        })));
                        held::HeldDir::open(&other, crate::PathRole::BuildOutput)
                            .map_err(|e| format!("{e:?}"))
                            .and_then(|dir| dir.ok_or_else(|| "level vanished".to_owned()))
                            .and_then(|dir| dir.claim().map(|_| ()).map_err(|e| format!("{e:?}")))
                    })
                    .expect("spawn test thread");
                met_busy
                    .recv_timeout(std::time::Duration::from_secs(60))
                    .expect("the second claimant meets the held lock");
                *spawned.borrow_mut() = Some(thread);
            }
        })));
        let claimed = claim_in(&parent, std::ffi::OsStr::new("level"));
        held::set_claim_hook(None);
        assert!(
            claimed.is_ok(),
            "the creating claim succeeds, got {claimed:?}"
        );
        std::fs::write(level.join("built.txt"), "built").expect("fill the level");
        let other = second.borrow_mut().take().expect("second claimant spawned");
        let other = other.join().expect("second claimant thread");
        assert!(other.is_ok(), "the second claim succeeds, got {other:?}");
        assert!(
            owned_at(&level).expect("read ownership"),
            "the level stays ipe's"
        );
        assert_eq!(
            std::fs::read_to_string(level.join("built.txt"))
                .ok()
                .as_deref(),
            Some("built")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// What a sibling claim thread reports first.
    #[derive(Debug, PartialEq, Eq)]
    enum SiblingSeen {
        /// It met a claim lock held elsewhere.
        Busy,
        /// It finished its work.
        Done,
    }

    /// Run `creator` here and, at its first held claim lock, start `sibling` on a thread.
    ///
    /// The creator stays at that lock until the sibling's first report
    /// arrives. Returns the creator's result, that first report, and the
    /// sibling's result.
    fn race_at_first_lock<T>(
        creator: impl FnOnce() -> T,
        sibling: impl FnOnce() -> Result<(), String> + Send + 'static,
    ) -> (T, Option<SiblingSeen>, Result<(), String>) {
        let started = std::rc::Rc::new(std::cell::RefCell::new(None));
        let recorded = std::rc::Rc::clone(&started);
        let mut sibling = Some(sibling);
        held::set_claim_hook(Some(Box::new(move |point, _path: &Path| {
            if point == held::ClaimPoint::AfterLock
                && let Some(sibling) = sibling.take()
            {
                let (seen, met) = std::sync::mpsc::channel::<SiblingSeen>();
                let thread = std::thread::Builder::new()
                    .spawn(move || {
                        let busy = seen.clone();
                        held::set_claim_hook(Some(Box::new(move |point, _path: &Path| {
                            if point == held::ClaimPoint::Busy {
                                let _ = busy.send(SiblingSeen::Busy);
                            }
                        })));
                        let result = sibling();
                        let _ = seen.send(SiblingSeen::Done);
                        result
                    })
                    .expect("spawn test thread");
                let first = met.recv_timeout(std::time::Duration::from_secs(60)).ok();
                *recorded.borrow_mut() = Some((first, thread));
            }
        })));
        let created = creator();
        held::set_claim_hook(None);
        let (first, thread) = started
            .borrow_mut()
            .take()
            .expect("the creator reached a claim lock");
        let other = thread.join().expect("sibling thread");
        (created, first, other)
    }

    /// A sibling entering an area another claim created waits for that claim before filling the area.
    ///
    /// The creator holds the area's claim lock while the sibling enters the
    /// same area and creates a child in it; the sibling must meet the held
    /// lock first, so the creator's emptiness check never sees the child.
    #[test]
    fn a_sibling_entering_a_created_level_waits_for_its_claim() {
        let base = scratch("sibling_enter_wait");
        let level = base.join("level");
        let parent = held::HeldDir::open(&base, crate::PathRole::BuildOutput)
            .expect("open base")
            .expect("base exists");
        let other_base = base.clone();
        let (entered, first, other) = race_at_first_lock(
            || enter_in(&parent, std::ffi::OsStr::new("level")),
            move || {
                held::HeldDir::open(&other_base, crate::PathRole::BuildOutput)
                    .map_err(|e| format!("{e:?}"))
                    .and_then(|dir| dir.ok_or_else(|| "base vanished".to_owned()))
                    .and_then(|dir| {
                        enter_in(&dir, std::ffi::OsStr::new("level")).map_err(|e| format!("{e:?}"))
                    })
                    .and_then(|dir| {
                        dir.create_child(std::ffi::OsStr::new("child"))
                            .map(|_| ())
                            .map_err(|e| format!("{e:?}"))
                    })
            },
        );
        assert_eq!(
            first,
            Some(SiblingSeen::Busy),
            "the sibling meets the held claim lock before it fills the level"
        );
        assert!(entered.is_ok(), "the creator enters, got {entered:?}");
        assert!(other.is_ok(), "the sibling enters, got {other:?}");
        assert!(
            owned_at(&level).expect("read ownership"),
            "the created area is ipe's"
        );
        assert!(level.join("child").is_dir(), "the sibling's child is kept");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An area one claim enters above its leaf, while another claims it as its leaf, waits for that claim.
    ///
    /// `release/` is the leaf of one claim and the area above the leaf of
    /// another. The sibling starts while the creator holds the claim lock of
    /// `release/`, and must meet that lock before it creates its own leaf
    /// inside, so the creator's emptiness check never sees that leaf.
    #[test]
    fn an_area_another_claim_takes_as_its_leaf_waits_for_that_claim() {
        let base = scratch("area_leaf_wait");
        let proj = project(&base);
        let out = OutputRoot::resolve(Some(&base.join("out").to_string_lossy()), &proj)
            .expect("resolve the root");
        out.claim().expect("claim the root");
        let sibling = out.clone();
        let (claimed, first, other) = race_at_first_lock(
            || out.claim_area(&[OutputArea::Release]),
            move || {
                sibling
                    .claim_area(&[OutputArea::Release, OutputArea::Bundle])
                    .map(|_| ())
                    .map_err(|e| format!("{e:?}"))
            },
        );
        assert_eq!(
            first,
            Some(SiblingSeen::Busy),
            "the sibling meets the held claim lock before it fills the area"
        );
        assert!(claimed.is_ok(), "the leaf claim succeeds, got {claimed:?}");
        assert!(other.is_ok(), "the nested claim succeeds, got {other:?}");
        let release = base.join("out").join(OutputArea::Release.dir_name());
        for owned in [&release, &release.join(OutputArea::Bundle.dir_name())] {
            assert!(
                owned_at(owned).expect("read ownership"),
                "{} is ipe's",
                owned.display()
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Sibling claims sharing a level above their roots never claim that level, so neither waits on the other there.
    ///
    /// The sibling starts while the creator holds the claim lock of its
    /// root. The shared level above both roots is never the output, so the
    /// sibling holds it unmarked and its first claim lock is its own root's,
    /// never one the creator holds; the shared level ends unmarked.
    #[test]
    fn sibling_claims_sharing_a_level_above_their_roots_never_claim_it() {
        let base = scratch("sibling_shared_level");
        let proj = project(&base);
        let level = base.join("level");
        let creator = OutputRoot::resolve(Some(&level.join("a").to_string_lossy()), &proj)
            .expect("resolve the creator");
        let (leaf, other_proj) = (level.join("b"), proj);
        let (claimed, first, other) = race_at_first_lock(
            || creator.claim(),
            move || {
                OutputRoot::resolve(Some(&leaf.to_string_lossy()), &other_proj)
                    .and_then(|root| root.claim())
                    .map(|_| ())
                    .map_err(|e| format!("{e:?}"))
            },
        );
        assert_eq!(
            first,
            Some(SiblingSeen::Done),
            "the sibling never meets the creator's claim lock"
        );
        assert!(claimed.is_ok(), "the creator claims, got {claimed:?}");
        assert!(other.is_ok(), "the sibling claims, got {other:?}");
        for root in [&level.join("a"), &level.join("b")] {
            assert!(
                owned_at(root).expect("read ownership"),
                "{} is ipe's",
                root.display()
            );
        }
        assert!(
            !level.join(OWNERSHIP_MARKER).exists(),
            "the shared level is not marked"
        );
        assert!(
            !level.join(CLAIM_FILE).exists(),
            "no claim file is left on the shared level"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A level above a root, created by the claim or found empty, is never marked, so naming it later as a root decides it from its entries.
    ///
    /// The user fills the level after the claim and names it as the output
    /// root: it holds user files and no marker, so it is refused, and the
    /// user's files are untouched.
    #[test]
    fn a_level_above_a_root_is_never_marked_nor_adopted_later() {
        let base = scratch("level_above_root");
        let proj = project(&base);
        for (tag, found) in [("created", false), ("found-empty", true)] {
            let level = base.join(tag);
            if found {
                std::fs::create_dir(&level).expect("the user's empty level");
            }
            OutputRoot::resolve(Some(&level.join("a").to_string_lossy()), &proj)
                .and_then(|root| root.claim())
                .expect("claim the root below the level");
            assert!(
                !level.join(OWNERSHIP_MARKER).exists(),
                "{tag}: the level is not marked"
            );
            assert!(
                !level.join(CLAIM_FILE).exists(),
                "{tag}: no claim file is left on the level"
            );
            let notes = level.join("src").join("notes.txt");
            std::fs::create_dir(level.join("src")).expect("the user fills the level");
            std::fs::write(&notes, "mine").expect("user file");
            let named = OutputRoot::resolve(Some(&level.to_string_lossy()), &proj)
                .and_then(|root| root.claim());
            assert!(
                matches!(refused(&named), Some(OutputRefusal::NotIpeOwned(_))),
                "{tag}: the filled level named as the root is refused, got {named:?}"
            );
            assert_eq!(
                std::fs::read_to_string(notes).ok().as_deref(),
                Some("mine"),
                "{tag}: the user's file is kept"
            );
            assert!(
                !level.join(OWNERSHIP_MARKER).exists(),
                "{tag}: the refused level stays unmarked"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An existing level holding user entries is entered unmarked, and nothing is written into it.
    #[test]
    fn an_existing_user_level_is_entered_unmarked() {
        let base = scratch("user_level_enter");
        let level = base.join("level");
        std::fs::create_dir_all(&level).expect("make level");
        std::fs::write(level.join("notes.txt"), "mine").expect("user file");
        let parent = held::HeldDir::open(&base, crate::PathRole::BuildOutput)
            .expect("open base")
            .expect("base exists");
        let entered = enter_in(&parent, std::ffi::OsStr::new("level"));
        assert!(
            entered.is_ok(),
            "a user level is traversed, got {entered:?}"
        );
        assert!(!level.join(OWNERSHIP_MARKER).exists(), "it is not marked");
        assert!(!level.join(CLAIM_FILE).exists(), "no claim file is left");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A handover under a directory whose claim is still in flight is refused.
    #[test]
    fn a_claiming_ancestor_refuses_a_handover() {
        let base = scratch("claiming_ancestor");
        let proj = project(&base);
        let ancestor = base.join("claiming");
        OwnedDir::claim(&ancestor).expect("claim the ancestor");
        std::fs::write(ancestor.join(CLAIM_FILE), b"").expect("claim in flight");
        let inside = ancestor.join("app");
        let result = OutputRoot::fresh(&inside.to_string_lossy(), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::InsideIpeOwned { .. })),
            "a handover under a claiming directory must be refused, got {result:?}"
        );
        assert!(!inside.exists(), "a refused handover writes nothing");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The fresh check holds the destination: a link is refused, and only reserved regular files are tolerated.
    #[test]
    fn check_fresh_refuses_a_link_to_an_empty_dir() {
        let base = scratch("check_fresh_held");
        let empty = base.join("empty");
        std::fs::create_dir(&empty).expect("make empty dir");
        let link = base.join("link");
        plant_link(&empty, &link);
        let linked = check_fresh(&link, &link);
        assert!(
            matches!(
                linked,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "a link to an empty dir is refused, got {linked:?}"
        );
        assert!(check_fresh(&empty, &empty).is_ok(), "an empty dir is fresh");
        assert!(
            check_fresh(&base.join("absent"), &base.join("absent")).is_ok(),
            "an absent destination is fresh"
        );

        let temp_named = base.join("temp_named");
        std::fs::create_dir_all(temp_named.join(".ipe-output.1.2.tmp")).expect("temp-named dir");
        let result = check_fresh(&temp_named, &temp_named);
        assert!(
            matches!(
                result,
                Err(CliError::OutputRefused(OutputRefusal::NotFresh(_)))
            ),
            "a temp-named subdirectory is user data, got {result:?}"
        );

        let file = base.join("file");
        std::fs::write(&file, "mine").expect("user file");
        let result = check_fresh(&file, &file);
        assert!(
            matches!(
                result,
                Err(CliError::OutputRefused(OutputRefusal::NotFresh(_)))
            ),
            "a file is not fresh, got {result:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A marked directory reached through a link above the destination refuses the handover.
    #[test]
    fn fresh_refuses_a_marked_ancestor_reached_by_link() {
        let base = scratch("marked_ancestor_link");
        let proj = project(&base);
        let marked = base.join("marked");
        OwnedDir::claim(&marked).expect("claim the marked dir");
        let via = base.join("via");
        plant_link(&marked, &via);
        let inside = via.join("app");
        let result = OutputRoot::fresh(&inside.to_string_lossy(), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::InsideIpeOwned { .. })),
            "a marked ancestor behind a link must refuse, got {result:?}"
        );
        assert!(
            !marked.join("app").exists(),
            "a refused handover writes nothing"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Only a regular file at the marker or claim name is tolerated; every other entry is foreign.
    #[test]
    fn only_a_regular_file_at_a_reserved_name_is_tolerated() {
        use ipe_fs_open::FileKind;
        let marker = std::ffi::OsStr::new(OWNERSHIP_MARKER);
        let claim = std::ffi::OsStr::new(CLAIM_FILE);
        assert_eq!(
            tolerated_entry(marker, FileKind::Regular),
            Tolerated::Marker
        );
        assert_eq!(
            tolerated_entry(claim, FileKind::Regular),
            Tolerated::ClaimFile
        );
        for kind in [
            FileKind::Dir,
            FileKind::Symlink,
            FileKind::Fifo,
            FileKind::Socket,
            FileKind::Device,
            FileKind::Other,
        ] {
            for name in [marker, claim] {
                assert_eq!(
                    tolerated_entry(name, kind),
                    Tolerated::Foreign,
                    "{name:?} as {kind:?} is foreign"
                );
            }
        }
        for name in [
            ".ipe-output.123.4.tmp",
            ".ipe-output-evil",
            ".ipe-output.tmp",
            ".ipe-output.claim.tmp",
            ".ipe-outputs",
        ] {
            assert_eq!(
                tolerated_entry(std::ffi::OsStr::new(name), FileKind::Regular),
                Tolerated::Foreign,
                "{name:?} must not count as a reserved name"
            );
        }
        let base = scratch("marker_names");
        let dir = base.join("d");
        std::fs::create_dir_all(&dir).expect("make dir");
        std::fs::write(dir.join(".ipe-output-notes"), "mine").expect("user file");
        let held = held::HeldDir::open(&dir, crate::PathRole::BuildOutput)
            .expect("open dir")
            .expect("dir exists");
        assert!(
            !held.is_empty().expect("read dir"),
            "a look-alike name is user data"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn out_inside_git_metadata_is_refused() {
        let base = scratch("git");
        let proj = project(&base);
        std::fs::create_dir_all(proj.root.join(".git")).expect("make .git");
        let raw = proj.root.join(".git").join("out");
        let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
        assert!(
            matches!(
                refused(&result),
                Some(OutputRefusal::InsideReservedDir {
                    reserved: ReservedName::Git,
                    ..
                })
            ),
            "--out under .git must be refused, got {result:?}"
        );
        assert!(!raw.exists());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The reserved set, spelled out once, so a row dropped from the list is seen.
    #[test]
    fn reserved_names_pin() {
        let names: std::collections::BTreeSet<&str> = ReservedName::ALL
            .into_iter()
            .map(ReservedName::dir_name)
            .collect();
        let pinned = std::collections::BTreeSet::from([".git", ".hg", ".jj", "_darcs", ".ipe"]);
        assert_eq!(names, pinned);
        assert_eq!(
            ReservedName::ALL.len(),
            pinned.len(),
            "no name is listed twice"
        );
    }

    /// `name` with its letters alternately upper- and lower-cased, starting upper.
    fn mixed_case(name: &str) -> String {
        name.chars()
            .enumerate()
            .map(|(i, c)| {
                if i.is_multiple_of(2) {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            })
            .collect()
    }

    /// `name` as a Unicode-folding volume still opens it: led by a byte-order
    /// mark HFS+ ignores, with `s`, `i` and `k` swapped for the long s, the
    /// dotless i and the Kelvin sign.
    fn unicode_folded(name: &str) -> String {
        std::iter::once('\u{FEFF}')
            .chain(name.chars().map(|c| match c {
                's' => '\u{17F}',
                'i' => '\u{131}',
                'k' => '\u{212A}',
                other => other,
            }))
            .collect()
    }

    /// Every reserved name refuses an output, in any case or Unicode fold, as
    /// the last or an inner component.
    #[test]
    fn every_reserved_name_refuses_output() {
        let base = scratch("every_reserved");
        let proj = project(&base);
        let elsewhere = base.join("elsewhere");
        for reserved in ReservedName::ALL {
            let name = reserved.dir_name();
            for spelled in [
                name.to_owned(),
                name.to_ascii_uppercase(),
                mixed_case(name),
                unicode_folded(name),
                unicode_folded(&name.to_ascii_uppercase()),
            ] {
                for target in [
                    elsewhere.join(spelled.as_str()),
                    elsewhere.join(spelled.as_str()).join("out"),
                ] {
                    let result = check_disjoint(&target, &proj).map(|_| ());
                    assert!(
                        matches!(
                            refused(&result),
                            Some(OutputRefusal::InsideReservedDir { reserved: got, .. })
                                if *got == reserved
                        ),
                        "output at {} must be refused as {reserved:?}, got {result:?}",
                        target.display()
                    );
                }
            }
        }
        assert!(
            check_disjoint(&elsewhere.join("out"), &proj).is_ok(),
            "the same base with no reserved component is admitted"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Each version-control refusal names its own directory, not another system's.
    #[test]
    fn reserved_dir_refusal_names_the_dir() {
        for reserved in ReservedName::ALL {
            let shown = OutputRefusal::InsideReservedDir {
                out: PathBuf::from("o"),
                reserved,
            }
            .to_string();
            let name = format!("`{}`", reserved.dir_name());
            assert!(
                shown.contains(&name),
                "{reserved:?} refusal must name {name}, got {shown:?}"
            );
            for other in ReservedName::ALL.into_iter().filter(|o| *o != reserved) {
                let other = format!("`{}`", other.dir_name());
                assert!(
                    !shown.contains(&other),
                    "{reserved:?} refusal must not name {other}, got {shown:?}"
                );
            }
        }
    }

    /// A name that only resembles a reserved one is admitted: the match is per whole component.
    #[test]
    fn near_reserved_names_admit() {
        let base = scratch("near_reserved");
        let proj = project(&base);
        for name in [".gitx", ".ipe-cache", "ipe", ".i pe", "git", "_darcsx"] {
            assert_eq!(
                ReservedName::of(std::ffi::OsStr::new(name)),
                None,
                "{name:?} is not reserved"
            );
            let target = base.join("elsewhere").join(name).join("out");
            let result = check_disjoint(&target, &proj).map(|_| ());
            assert!(
                result.is_ok(),
                "output under {name:?} is admitted, got {result:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A differently cased spelling of the project is refused.
    ///
    /// This fails closed on a case-insensitive filesystem, where it names the
    /// same directory.
    #[test]
    fn differently_cased_project_root_is_refused() {
        let base = scratch("case");
        let proj = project(&base);
        let raw = base.join("PROJ");
        let result = OutputRoot::resolve(Some(&raw.to_string_lossy()), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::ProjectRoot(_))),
            "a case variant of the project root must be refused, got {result:?}"
        );
        let inside = base.join("proj").join("SRC").join("gen");
        let result = OutputRoot::resolve(Some(&inside.to_string_lossy()), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::InsideSources { .. })),
            "a case variant of the source root must be refused, got {result:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Eject into a tree a build marked is refused, and a later clean loses nothing.
    #[test]
    fn eject_inside_marked_output_is_refused() {
        let base = scratch("eject_in_out");
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out");
        out.claim_area(&[OutputArea::Rust])
            .expect("a build marks out/");

        let nested = proj.root.join("out").join("standalone");
        let result = OutputRoot::fresh(&nested.to_string_lossy(), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::InsideIpeOwned { .. })),
            "an eject inside a marked out/ must be refused, got {result:?}"
        );
        assert!(!nested.exists(), "a refused eject writes nothing");

        // Any marked directory counts, not just the default output root.
        let custom = base.join("custom-out");
        OwnedDir::claim(&custom).expect("claim a custom output root");
        let inside = custom.join("app");
        let result = OutputRoot::fresh(&inside.to_string_lossy(), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::InsideIpeOwned { .. })),
            "an eject inside any marked tree must be refused, got {result:?}"
        );

        crate::clean::clean_root(&proj.root).expect("clean");
        assert!(user_files_survive(&proj.root), "clean keeps the sources");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Eject into the reserved output root or cache namespace is refused.
    ///
    /// Both are ipe's even before they exist.
    #[test]
    fn eject_into_reserved_trees_is_refused() {
        let base = scratch("eject_reserved");
        let proj = project(&base);
        for rel in ["out", "out/standalone"] {
            let target = proj.root.join(rel);
            let result = OutputRoot::fresh(&target.to_string_lossy(), &proj);
            assert!(
                matches!(refused(&result), Some(OutputRefusal::InsideIpeOwned { .. })),
                "an eject into {rel} must be refused, got {result:?}"
            );
            assert!(!target.exists(), "a refused eject writes nothing");
        }
        for rel in [".ipe", ".ipe/x", ".IPE/x"] {
            let target = proj.root.join(rel);
            let result = OutputRoot::fresh(&target.to_string_lossy(), &proj);
            assert!(
                matches!(
                    refused(&result),
                    Some(OutputRefusal::InsideReservedDir {
                        reserved: ReservedName::CacheNamespace,
                        ..
                    })
                ),
                "an eject into {rel} must be refused, got {result:?}"
            );
            assert!(!target.exists(), "a refused eject writes nothing");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Any project's cache namespace is refused by name, not only this project's.
    ///
    /// `ipe clean` in the project holding it deletes its contents by name, so an
    /// eject or build output there would be lost.
    #[test]
    fn output_in_any_cache_namespace_is_refused() {
        let base = scratch("foreign_cache");
        let proj = project(&base);
        let sibling_cache = base.join("sibling").join(".ipe").join("cache");
        std::fs::create_dir_all(&sibling_cache).expect("make sibling cache");
        let targets = [
            sibling_cache.join("app"),
            base.join("sibling").join(".IPE").join("cache").join("app"),
            proj.root
                .join("sub")
                .join(".ipe")
                .join("packages")
                .join("x"),
            base.join("other").join(".Ipe").join("packages").join("x"),
        ];
        for target in targets {
            let raw = target.to_string_lossy();
            for result in [
                OutputRoot::fresh(&raw, &proj).map(|_| ()),
                OutputRoot::resolve(Some(&raw), &proj).map(|_| ()),
            ] {
                assert!(
                    matches!(
                        refused(&result),
                        Some(OutputRefusal::InsideReservedDir {
                            reserved: ReservedName::CacheNamespace,
                            ..
                        })
                    ),
                    "output into {raw} must be refused, got {result:?}"
                );
            }
            assert!(!target.exists(), "a refused output writes nothing");
        }
        assert!(
            holds_nothing(&sibling_cache),
            "the sibling's cache is untouched"
        );
        assert!(
            !proj.root.join("sub").exists(),
            "no nested directory is created"
        );
        assert!(!base.join("other").exists(), "no ancestor is created");
        assert!(user_files_survive(&proj.root), "the sources are untouched");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A handover claim re-checks reserved names through a symlink planted after `fresh`.
    #[test]
    fn handover_claim_rechecks_a_reserved_name_planted_after_fresh() {
        let base = scratch("handover_reserved_race");
        let proj = project(&base);
        let sibling_cache = base.join("sibling").join(".ipe").join("cache");
        std::fs::create_dir_all(&sibling_cache).expect("make sibling cache");
        let link = base.join("later");
        let fresh =
            OutputRoot::fresh(&link.join("app").to_string_lossy(), &proj).expect("fresh target");
        plant_link(&sibling_cache, &link);
        let result = fresh.claim();
        assert!(
            matches!(
                refused(&result),
                Some(OutputRefusal::InsideReservedDir {
                    reserved: ReservedName::CacheNamespace,
                    ..
                })
            ),
            "a reserved name reached through a later symlink must refuse, got {result:?}"
        );
        assert!(
            holds_nothing(&sibling_cache),
            "a refused claim writes nothing"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A handover claim marks no ancestor, and its release leaves no marker behind.
    ///
    /// So a later `ipe clean` never reaches the ejected project.
    #[test]
    fn handover_marks_no_ancestor_and_survives_clean() {
        let base = scratch("handover");
        let proj = project(&base);
        OutputRoot::resolve(None, &proj)
            .expect("default out")
            .claim_area(&[OutputArea::Rust])
            .expect("a build marks out/");

        let target = proj.root.join("ejected").join("nested").join("app");
        let claimed = OutputRoot::fresh(&target.to_string_lossy(), &proj)
            .expect("fresh target")
            .claim()
            .expect("claim target");
        for ancestor in [proj.root.join("ejected"), proj.root.join("ejected/nested")] {
            assert!(
                !owned_at(&ancestor).expect("read marker"),
                "{} must not be marked",
                ancestor.display()
            );
        }
        assert!(
            owned_at(claimed.path()).expect("read marker"),
            "the target is ipe's until release"
        );
        std::fs::write(claimed.path().join("main.rs"), "fn main() {}").expect("write product");
        std::fs::write(claimed.path().join("Cargo.lock"), "version = 4\n").expect("lock");
        let handed = claimed.release_to_user().expect("release");
        assert!(
            !handed.join(OWNERSHIP_MARKER).exists(),
            "handed-over dir is user-owned"
        );

        let removed = crate::clean::clean_root(&proj.root).expect("clean");
        assert_eq!(removed, ["out/"]);
        assert_eq!(
            std::fs::read_to_string(handed.join("main.rs"))
                .ok()
                .as_deref(),
            Some("fn main() {}"),
            "the ejected project survives clean"
        );
        assert!(user_files_survive(&proj.root), "clean keeps the sources");

        // Nothing ipe owns contains the released tree, so a second eject beside it
        // is still accepted.
        let sibling = proj.root.join("ejected").join("other");
        assert!(OutputRoot::fresh(&sibling.to_string_lossy(), &proj).is_ok());
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An ancestor holding only a claim file is ipe territory: a handover under it is refused.
    #[test]
    fn a_claim_file_alone_on_an_ancestor_refuses_a_handover() {
        let base = scratch("claim_only_ancestor");
        let proj = project(&base);
        let ancestor = base.join("claiming");
        std::fs::create_dir(&ancestor).expect("make ancestor");
        std::fs::write(ancestor.join(CLAIM_FILE), b"").expect("claim file alone");
        let inside = ancestor.join("app");
        let result = OutputRoot::fresh(&inside.to_string_lossy(), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::InsideClaim { .. })),
            "fresh refuses under a claim file, got {result:?}"
        );
        let shown = refused(&result)
            .map(ToString::to_string)
            .unwrap_or_default();
        assert!(
            shown.contains(CLAIM_FILE),
            "the refusal names the claim file: {shown}"
        );
        std::fs::remove_file(ancestor.join(CLAIM_FILE)).expect("clear claim file");

        let fresh = OutputRoot::fresh(&inside.to_string_lossy(), &proj).expect("fresh target");
        std::fs::write(ancestor.join(CLAIM_FILE), b"").expect("claim file after fresh");
        let result = fresh.claim();
        assert!(
            matches!(refused(&result), Some(OutputRefusal::InsideClaim { .. })),
            "the claim refuses under a claim file, got {result:?}"
        );
        assert!(!inside.exists(), "a refused handover writes nothing");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An ancestor becoming ipe's while the destination is being claimed refuses the handover and gives the destination back.
    #[test]
    fn an_ancestor_claimed_during_the_handover_claim_unwinds_it() {
        let base = scratch("ancestor_during_claim");
        let proj = project(&base);
        for (tag, reserved, bytes) in [
            ("marked", OWNERSHIP_MARKER, MARKER_TEXT.as_bytes()),
            ("claiming", CLAIM_FILE, b"".as_slice()),
        ] {
            let ancestor = base.join(tag);
            std::fs::create_dir(&ancestor).expect("make ancestor");
            let inside = ancestor.join("app");
            let fresh = OutputRoot::fresh(&inside.to_string_lossy(), &proj).expect("fresh target");
            let mut plant_once = Some(ancestor.join(reserved));
            super::held::set_level_hook(Some(Box::new(move |held: &Path| {
                if held.file_name() == Some(std::ffi::OsStr::new("app"))
                    && let Some(planted) = plant_once.take()
                {
                    std::fs::write(planted, bytes).expect("plant reserved file");
                }
            })));
            let result = fresh.claim();
            super::held::set_level_hook(None);
            let expected = match refused(&result) {
                Some(OutputRefusal::InsideIpeOwned { .. }) => tag == "marked",
                Some(OutputRefusal::InsideClaim { .. }) => tag == "claiming",
                _ => false,
            };
            assert!(expected, "{tag}: refused, got {result:?}");
            assert!(
                !inside.join(OWNERSHIP_MARKER).exists(),
                "{tag}: the destination is given back unmarked"
            );
            assert!(
                !inside.join(CLAIM_FILE).exists(),
                "{tag}: no claim file is left on the destination"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A handover claim re-checks for a marked ancestor at the moment it creates.
    #[test]
    fn handover_claim_rechecks_a_marker_planted_after_fresh() {
        let base = scratch("handover_race");
        let proj = project(&base);
        let parent = base.join("later-owned");
        let fresh =
            OutputRoot::fresh(&parent.join("app").to_string_lossy(), &proj).expect("fresh target");
        OwnedDir::claim(&parent).expect("another command claims the parent");
        let result = fresh.claim();
        assert!(
            matches!(refused(&result), Some(OutputRefusal::InsideIpeOwned { .. })),
            "a marker planted after resolve must still refuse, got {result:?}"
        );
        assert!(
            !parent.join("app").exists(),
            "a refused claim writes nothing"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A missing source root fails closed rather than skipping the overlap check.
    #[test]
    fn missing_source_root_is_refused() {
        let base = scratch("no_src");
        let proj = project(&base);
        std::fs::remove_dir_all(proj.root.join("src")).expect("drop src");
        let elsewhere = base.join("elsewhere");
        let result = OutputRoot::resolve(Some(&elsewhere.to_string_lossy()), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::UnresolvedSources(_))),
            "an unresolvable source root must be refused, got {result:?}"
        );
        let result = OutputRoot::fresh(&elsewhere.to_string_lossy(), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::UnresolvedSources(_))),
            "eject must refuse too, got {result:?}"
        );
        assert!(!elsewhere.exists(), "a refusal writes nothing");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Arm the level hook to run `swap` once, when the walk holds `at`.
    fn swap_when_held(at: PathBuf, swap: impl FnOnce() + 'static) {
        let mut swap = Some(swap);
        super::held::set_level_hook(Some(Box::new(move |held: &Path| {
            if held == at
                && let Some(swap) = swap.take()
            {
                swap();
            }
        })));
    }

    /// Move the entry `level` aside and plant a link to `target` in its place.
    fn swap_for_link(level: &Path, target: &Path) {
        std::fs::rename(level, level.with_extension("aside")).expect("move level aside");
        plant_link(target, level);
    }

    /// A level swapped for a link after the walk held its parent is refused.
    ///
    /// Every level below the owned root is swapped in turn — each intermediate
    /// directory and the final file — for writes, copies and removals alike, and
    /// the link's target is never touched.
    #[test]
    fn a_level_swapped_for_a_link_mid_walk_is_refused() {
        let base = scratch("swap_ahead");
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        let victim_file = victim.join("f.txt");
        std::fs::write(&victim_file, "keep").expect("victim file");
        let levels: [&[&str]; 3] = [&["a"], &["a", "b"], &["a", "b", "f.txt"]];
        for (index, level) in levels.iter().enumerate() {
            for op in ["write", "copy", "remove"] {
                let out = OwnedDir::claim(&base.join(format!("out_{index}_{op}"))).expect("claim");
                let target = out.path_to("a/b/f.txt").expect("target path");
                target.write(b"old").expect("first write");
                let swapped = level
                    .iter()
                    .fold(out.path().to_path_buf(), |p, n| p.join(n));
                let held_parent = swapped.parent().expect("parent").to_path_buf();
                let link_target = if level.len() == 3 {
                    victim_file.clone()
                } else {
                    victim.clone()
                };
                swap_when_held(held_parent, move || swap_for_link(&swapped, &link_target));
                let result = match op {
                    "write" => target.write(b"payload"),
                    "copy" => target.write_from(source_of(&victim_file), RELEASE_APP_CAP),
                    _ => target.remove(),
                };
                super::held::set_level_hook(None);
                assert!(
                    matches!(
                        result,
                        Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
                    ),
                    "{op} at level {level:?} refuses the swapped-in link, got {result:?}"
                );
                assert_eq!(
                    std::fs::read_to_string(&victim_file).ok().as_deref(),
                    Some("keep"),
                    "{op} at level {level:?} leaves the link target untouched"
                );
                assert_eq!(
                    std::fs::read_dir(&victim).expect("read victim").count(),
                    1,
                    "{op} at level {level:?} creates nothing in the link target"
                );
            }
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn entry_kind_reports_absent_file_dir_and_refuses_no_link() {
        let base = scratch("entry_kind");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        let kind = |rel: &str| out.path_to(rel).expect("path").entry_kind();
        assert!(matches!(kind("lock"), Ok(held::EntryKind::Absent)));
        assert!(matches!(kind("missing/lock"), Ok(held::EntryKind::Absent)));
        std::fs::write(out.path().join("lock"), b"x").expect("write file");
        assert!(matches!(kind("lock"), Ok(held::EntryKind::Other)));
        std::fs::create_dir(out.path().join("sub")).expect("make dir");
        assert!(matches!(kind("sub"), Ok(held::EntryKind::Directory)));
        #[cfg(unix)]
        {
            let elsewhere = base.join("elsewhere");
            std::fs::create_dir(&elsewhere).expect("make link target");
            let linked = out.path_to("linked").expect("path before the link");
            plant_link(&elsewhere, &out.path().join("linked"));
            assert!(
                matches!(linked.entry_kind(), Ok(held::EntryKind::Symlink)),
                "a link to a directory is reported as the link, never followed"
            );
            plant_link(&elsewhere, &out.path().join("hop"));
            let below = OwnedPath {
                parts: vec!["hop".into(), "lock".into()],
                ..linked
            };
            assert!(
                matches!(
                    below.entry_kind(),
                    Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
                ),
                "a link above the entry is refused, never walked through"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A held level renamed away and replaced by a link keeps the act in the held directory.
    #[cfg(unix)]
    #[test]
    fn a_held_level_swapped_behind_the_walk_is_never_followed() {
        let base = scratch("swap_behind");
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        let target = out.path_to("a/b/f.txt").expect("target path");
        target.write(b"old").expect("first write");
        let level = out.path().join("a");
        let (from, to) = (level.clone(), victim.clone());
        swap_when_held(level.clone(), move || swap_for_link(&from, &to));
        let wrote = target.write(b"new");
        super::held::set_level_hook(None);
        assert!(
            wrote.is_ok(),
            "the write lands in the held directory, got {wrote:?}"
        );
        assert_eq!(
            std::fs::read_to_string(level.with_extension("aside").join("b").join("f.txt"))
                .ok()
                .as_deref(),
            Some("new"),
            "the write went through the held handle"
        );
        assert_eq!(
            std::fs::read_dir(&victim).expect("read victim").count(),
            0,
            "nothing reaches the link target"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A held level cannot be renamed away while the walk holds it, so the act stays in it.
    #[cfg(windows)]
    #[test]
    fn a_held_level_cannot_be_swapped_behind_the_walk() {
        let base = scratch("swap_behind_held");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        let target = out.path_to("a/b/f.txt").expect("target path");
        target.write(b"old").expect("first write");
        let level = out.path().join("a");
        let renamed = std::rc::Rc::new(std::cell::Cell::new(None));
        let seen = std::rc::Rc::clone(&renamed);
        let from = level.clone();
        swap_when_held(level.clone(), move || {
            seen.set(Some(
                std::fs::rename(&from, from.with_extension("aside")).is_ok(),
            ));
        });
        let wrote = target.write(b"new");
        super::held::set_level_hook(None);
        assert_eq!(
            renamed.get(),
            Some(false),
            "a held level refuses the rename"
        );
        assert!(
            wrote.is_ok(),
            "the write lands in the held directory, got {wrote:?}"
        );
        assert_eq!(
            std::fs::read_to_string(level.join("b").join("f.txt"))
                .ok()
                .as_deref(),
            Some("new"),
            "the write went through the held level"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An owned root replaced after the claim is refused, even when re-marked.
    #[test]
    fn a_replaced_owned_root_is_refused() {
        let base = scratch("root_replaced");
        let out_path = base.join("out");
        let out = OwnedDir::claim(&out_path).expect("claim out");
        let target = out.path_to("f.txt").expect("target path");
        // Kept alive so the replacement cannot reuse the claimed inode.
        std::fs::rename(&out_path, base.join("out.old")).expect("move root aside");
        let impostor = OwnedDir::claim(&out_path).expect("re-claim a new root");
        std::fs::write(impostor.path().join("keep.txt"), "keep").expect("impostor file");

        let wrote = target.write(b"payload");
        assert!(
            matches!(
                wrote,
                Err(CliError::OutputRefused(OutputRefusal::Replaced(_)))
            ),
            "a write refuses the replaced root, got {wrote:?}"
        );
        let checked = out.path_to("keep.txt");
        assert!(
            matches!(
                checked,
                Err(CliError::OutputRefused(OutputRefusal::Replaced(_)))
            ),
            "a removal's path refuses the replaced root, got {checked:?}"
        );
        let child = out.child("rust");
        assert!(
            matches!(
                child,
                Err(CliError::OutputRefused(OutputRefusal::Replaced(_)))
            ),
            "a child claim refuses the replaced root, got {child:?}"
        );
        assert!(
            impostor.path().join("keep.txt").is_file(),
            "the impostor's contents survive"
        );

        std::fs::remove_dir_all(&out_path).expect("remove impostor");
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        plant_link(&victim, &out_path);
        let wrote = target.write(b"payload");
        assert!(
            matches!(
                wrote,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "a root swapped for a link is refused, got {wrote:?}"
        );
        assert_eq!(
            std::fs::read_dir(&victim).expect("read victim").count(),
            0,
            "nothing reaches the link target"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A proven removal whose entry now names another directory is refused, the impostor untouched.
    #[cfg(unix)]
    #[test]
    fn remove_proven_refuses_an_entry_replaced_after_it_was_held() {
        let base = scratch("remove_proven_swap");
        let name = std::ffi::OsStr::new("doomed");
        let doomed = base.join(name);
        std::fs::create_dir_all(doomed.join("inner")).expect("make doomed");
        let parent = super::held::HeldDir::open(&base, crate::PathRole::BuildOutput)
            .expect("open base")
            .expect("base exists");
        let child = parent
            .child(name)
            .expect("open doomed")
            .expect("doomed exists");
        // Kept alive so the impostor cannot reuse the held inode.
        let aside = base.join("doomed.aside");
        std::fs::rename(&doomed, &aside).expect("move doomed aside");
        std::fs::create_dir(&doomed).expect("plant impostor");
        std::fs::write(doomed.join("keep.txt"), "keep").expect("impostor file");

        let removed = parent.remove_proven(name, child);
        assert!(
            matches!(
                removed,
                Err(CliError::OutputRefused(OutputRefusal::Replaced(_)))
            ),
            "the replaced entry is refused, got {removed:?}"
        );
        assert_eq!(
            std::fs::read_to_string(doomed.join("keep.txt"))
                .ok()
                .as_deref(),
            Some("keep"),
            "the impostor's contents survive"
        );
        assert_eq!(
            std::fs::read_dir(&doomed).expect("read impostor").count(),
            1,
            "the impostor gains and loses nothing"
        );
        assert_eq!(
            std::fs::read_dir(&aside).expect("read held").count(),
            0,
            "the clear went through the held handle"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A held directory is removed only when empty; a non-empty one is kept, untouched, without error.
    #[test]
    fn remove_empty_dir_keeps_a_non_empty_held_entry_and_removes_an_empty_one() {
        let base = scratch("remove_empty_held");
        let full = std::ffi::OsStr::new("full");
        let empty = std::ffi::OsStr::new("empty");
        std::fs::create_dir(base.join(full)).expect("make full");
        std::fs::write(base.join(full).join("keep.txt"), "keep").expect("user file");
        std::fs::create_dir(base.join(empty)).expect("make empty");
        let parent = super::held::HeldDir::open(&base, crate::PathRole::BuildOutput)
            .expect("open base")
            .expect("base exists");

        let held_full = parent.child(full).expect("open full").expect("full exists");
        let kept = parent.remove_empty_dir(full, held_full);
        assert!(
            matches!(kept, Ok(false)),
            "a non-empty directory is kept, got {kept:?}"
        );
        assert_eq!(
            std::fs::read_to_string(base.join(full).join("keep.txt"))
                .ok()
                .as_deref(),
            Some("keep"),
            "its contents survive"
        );

        let held_empty = parent
            .child(empty)
            .expect("open empty")
            .expect("empty exists");
        let removed = parent.remove_empty_dir(empty, held_empty);
        assert!(
            matches!(removed, Ok(true)),
            "an empty directory is removed, got {removed:?}"
        );
        assert!(!base.join(empty).exists(), "the empty directory is gone");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An empty-directory removal whose entry now names another directory is refused, the impostor untouched.
    #[cfg(unix)]
    #[test]
    fn remove_empty_dir_refuses_an_entry_replaced_after_it_was_held() {
        let base = scratch("remove_empty_swap");
        let name = std::ffi::OsStr::new("doomed");
        let doomed = base.join(name);
        std::fs::create_dir(&doomed).expect("make doomed");
        let parent = super::held::HeldDir::open(&base, crate::PathRole::BuildOutput)
            .expect("open base")
            .expect("base exists");
        let child = parent
            .child(name)
            .expect("open doomed")
            .expect("doomed exists");
        // Kept alive so the impostor cannot reuse the held inode.
        let aside = base.join("doomed.aside");
        std::fs::rename(&doomed, &aside).expect("move doomed aside");
        std::fs::create_dir(&doomed).expect("plant empty impostor");

        let removed = parent.remove_empty_dir(name, child);
        assert!(
            matches!(
                removed,
                Err(CliError::OutputRefused(OutputRefusal::Replaced(_)))
            ),
            "the replaced entry is refused, got {removed:?}"
        );
        assert!(doomed.is_dir(), "the impostor survives");
        assert!(aside.is_dir(), "the held directory is not removed by name");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A held level whose path now names another directory is refused, the impostor untouched.
    #[cfg(unix)]
    #[test]
    fn an_anchor_replaced_after_it_was_held_is_refused() {
        let base = scratch("anchor_replaced");
        let level = base.join("level");
        std::fs::create_dir(&level).expect("make level");
        let dir = super::held::HeldDir::open(&level, crate::PathRole::BuildOutput)
            .expect("open level")
            .expect("level exists");
        // Kept alive so the impostor cannot reuse the held inode.
        std::fs::rename(&level, base.join("level.aside")).expect("move level aside");
        std::fs::create_dir(&level).expect("plant impostor");
        std::fs::write(level.join("keep.txt"), "keep").expect("impostor file");

        let proven = canonical_of_held(&level, &dir);
        assert!(
            matches!(
                proven,
                Err(CliError::OutputRefused(OutputRefusal::Replaced(_)))
            ),
            "the replaced anchor is refused, got {proven:?}"
        );
        assert_eq!(
            std::fs::read_to_string(level.join("keep.txt"))
                .ok()
                .as_deref(),
            Some("keep"),
            "the impostor's contents survive"
        );
        assert_eq!(
            std::fs::read_dir(&level).expect("read impostor").count(),
            1,
            "the impostor gains nothing"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A held entry cannot be renamed away, so a proven removal clears exactly it.
    #[cfg(windows)]
    #[test]
    fn remove_proven_clears_a_held_entry_that_cannot_be_replaced() {
        let base = scratch("remove_proven_held");
        let name = std::ffi::OsStr::new("doomed");
        let doomed = base.join(name);
        std::fs::create_dir_all(doomed.join("inner")).expect("make doomed");
        let parent = super::held::HeldDir::open(&base, crate::PathRole::BuildOutput)
            .expect("open base")
            .expect("base exists");
        let child = parent
            .child(name)
            .expect("open doomed")
            .expect("doomed exists");
        assert!(
            std::fs::rename(&doomed, base.join("doomed.aside")).is_err(),
            "a held entry refuses the rename"
        );
        let removed = parent.remove_proven(name, child);
        assert!(
            removed.is_ok(),
            "the held entry is removed, got {removed:?}"
        );
        assert!(!doomed.exists(), "the held entry is gone");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A held anchor cannot be renamed away, so its canonical path stays proven.
    #[cfg(windows)]
    #[test]
    fn a_held_anchor_cannot_be_replaced() {
        let base = scratch("anchor_held");
        let level = base.join("level");
        std::fs::create_dir(&level).expect("make level");
        let dir = super::held::HeldDir::open(&level, crate::PathRole::BuildOutput)
            .expect("open level")
            .expect("level exists");
        assert!(
            std::fs::rename(&level, base.join("level.aside")).is_err(),
            "a held anchor refuses the rename"
        );
        let proven = canonical_of_held(&level, &dir);
        assert!(proven.is_ok(), "the held anchor is proven, got {proven:?}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A junction planted at `--out` is refused and its target untouched.
    #[cfg(windows)]
    #[test]
    fn a_junctioned_out_dir_is_refused_and_its_target_untouched() {
        let base = scratch("junction_out");
        let proj = project(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        std::fs::write(victim.join("keep.txt"), "keep").expect("write victim file");
        let link = base.join("link");
        std::fs::create_dir(&link).expect("make link dir");
        junction_in_place(&link, &victim);

        let result = OutputRoot::resolve(Some(&link.to_string_lossy()), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::Symlink(_))),
            "a junctioned --out must be refused, got {result:?}"
        );
        let claim = OwnedDir::claim(&link);
        assert!(
            matches!(
                claim,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "the emit-level claim refuses the junction too, got {claim:?}"
        );
        assert_eq!(
            std::fs::read_dir(&victim).expect("read victim").count(),
            1,
            "nothing is written through the junction"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A held level emptied and junctioned in place mid-walk never leads an act out.
    ///
    /// Sharing modes stop a held level being renamed, not being turned into a
    /// junction once empty; writes, copies and removals alike stay out of the
    /// junction's target, which holds a file of the very name being acted on.
    #[cfg(windows)]
    #[test]
    fn a_held_level_junctioned_in_place_mid_walk_never_leads_out() {
        let base = scratch("junction_held");
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        let victim_file = victim.join("f.txt");
        std::fs::write(&victim_file, "keep").expect("victim file");
        let source = base.join("source.txt");
        std::fs::write(&source, "payload").expect("copy source");
        for op in ["write", "copy", "remove"] {
            let out = OwnedDir::claim(&base.join(format!("out_{op}"))).expect("claim");
            let target = out.path_to("a/f.txt").expect("target path");
            target.write(b"old").expect("first write");
            let level = out.path().join("a");
            let (at, to) = (level.clone(), victim.clone());
            swap_when_held(level, move || {
                std::fs::remove_file(at.join("f.txt")).expect("empty the level");
                junction_in_place(&at, &to);
            });
            let result = match op {
                "write" => target.write(b"payload"),
                "copy" => target.write_from(source_of(&source), RELEASE_APP_CAP),
                _ => target.remove(),
            };
            super::held::set_level_hook(None);
            if op != "remove" {
                assert!(
                    result.is_err(),
                    "{op} into a junctioned level is refused, got {result:?}"
                );
            }
            assert_eq!(
                std::fs::read_to_string(&victim_file).ok().as_deref(),
                Some("keep"),
                "{op} leaves the junction target's file untouched"
            );
            assert_eq!(
                std::fs::read_dir(&victim).expect("read victim").count(),
                1,
                "{op} creates nothing in the junction target"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The `..` walk above a held anchor disagreeing with its canonical ancestors is refused.
    ///
    /// The anchor's parent is moved deeper (the walk outlasts the ancestors)
    /// and shallower (the walk runs out first); neither move is written to.
    #[cfg(unix)]
    #[test]
    fn a_marked_ancestor_walk_over_a_moved_anchor_is_refused() {
        let base = scratch("ancestor_moved");
        let moves: [(&str, &[&str]); 2] = [("deeper", &["x", "y", "b"]), ("shallower", &["b"])];
        for (label, to) in moves {
            let root = base.join(label);
            let anchor_path = root.join("a").join("b").join("c");
            std::fs::create_dir_all(&anchor_path).expect("make anchor");
            let proven = prove_parent_steps(&anchor_path).expect("prove anchor");
            let anchor = hold_deepest_existing(&anchor_path, &proven).expect("hold anchor");
            let relocated = to.iter().fold(root.clone(), |p, n| p.join(n));
            std::fs::create_dir_all(relocated.parent().expect("moved parent")).expect("make above");
            std::fs::rename(root.join("a").join("b"), &relocated).expect("move anchor parent");

            let checked = check_no_marked_ancestor_held(&anchor_path, &anchor);
            assert!(
                matches!(
                    checked,
                    Err(CliError::OutputRefused(OutputRefusal::Replaced(_)))
                ),
                "an anchor moved {label} is refused, got {checked:?}"
            );
            assert_eq!(
                std::fs::read_dir(relocated.join("c"))
                    .expect("read anchor")
                    .count(),
                0,
                "the anchor moved {label} gains nothing"
            );
            assert!(
                !relocated.join(OWNERSHIP_MARKER).exists(),
                "the parent moved {label} is never marked"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Whether `dir` holds no entry at all.
    fn holds_nothing(dir: &Path) -> bool {
        std::fs::read_dir(dir).expect("read dir").next().is_none()
    }

    /// Whether `dir` holds an entry whose name starts with `prefix` and contains `infix`.
    #[cfg(unix)]
    fn holds_temp(dir: &Path, prefix: &str, infix: &str) -> bool {
        std::fs::read_dir(dir).expect("read dir").any(|entry| {
            let name = entry.expect("dir entry").file_name();
            let name = name.to_string_lossy();
            name.starts_with(prefix) && name.contains(infix)
        })
    }

    /// A removal descends at most `MAX_REMOVE_DEPTH` levels; a deeper tree is refused, typed.
    #[cfg(unix)]
    #[test]
    fn remove_refuses_a_tree_deeper_than_the_ceiling() {
        let base = scratch("remove_depth");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        let limit = super::held::MAX_REMOVE_DEPTH;

        let mut deepest_allowed = out.path().join("ok");
        for _ in 1..limit {
            deepest_allowed.push("d");
        }
        std::fs::create_dir_all(&deepest_allowed).expect("make tree at the ceiling");
        std::fs::write(deepest_allowed.join("f.txt"), "x").expect("leaf file");
        let removed = out.path_to("ok").expect("path").remove();
        assert!(
            removed.is_ok(),
            "a tree at the ceiling is removed, got {removed:?}"
        );
        assert!(
            std::fs::symlink_metadata(out.path().join("ok")).is_err(),
            "the tree at the ceiling is gone"
        );

        let mut too_deep = out.path().join("deep");
        for _ in 0..limit {
            too_deep.push("d");
        }
        std::fs::create_dir_all(&too_deep).expect("make tree past the ceiling");
        std::fs::write(too_deep.join("f.txt"), "x").expect("leaf file");
        let refused = out.path_to("deep").expect("path").remove();
        assert!(
            matches!(
                refused,
                Err(CliError::OutputRefused(OutputRefusal::TooDeep { limit: l, .. })) if l == limit
            ),
            "a tree past the ceiling is refused, got {refused:?}"
        );
        assert!(
            too_deep.join("f.txt").is_file(),
            "nothing past the ceiling is removed"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A directory at the marker name refuses the claim and leaves no claim file behind.
    #[test]
    fn a_directory_at_the_marker_name_leaves_no_claim_file() {
        let base = scratch("marker_dir_claim");
        let dir = base.join("out");
        std::fs::create_dir_all(dir.join(OWNERSHIP_MARKER)).expect("directory at the marker name");
        let claimed = OwnedDir::claim(&dir);
        assert!(
            matches!(
                claimed,
                Err(CliError::OutputRefused(OutputRefusal::NotIpeOwned(_)))
            ),
            "a directory at the marker name is user territory, got {claimed:?}"
        );
        assert!(dir.join(OWNERSHIP_MARKER).is_dir(), "the directory is kept");
        assert!(!dir.join(CLAIM_FILE).exists(), "no claim file survives");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A file write whose rename fails (a directory holds its name) leaves no temp file behind.
    #[cfg(unix)]
    #[test]
    fn a_failed_file_rename_removes_its_temp_file() {
        let base = scratch("write_tmp");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        std::fs::create_dir_all(out.path().join("f.txt")).expect("directory at the file name");
        let wrote = out.path_to("f.txt").expect("path").write(b"payload");
        assert!(
            matches!(wrote, Err(CliError::Io { .. })),
            "the rename over a directory fails, got {wrote:?}"
        );
        assert!(
            !holds_temp(out.path(), ".f.txt.", ".ipe-tmp."),
            "no `.f.txt.ipe-tmp.*` survives the failed rename"
        );
        assert!(
            out.path().join("f.txt").is_dir(),
            "the directory at the name is untouched"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `OwnedDir::unlink` removes a planted link as a link and refuses a linked level above it.
    #[test]
    fn unlink_removes_links_never_their_targets() {
        let base = scratch("unlink");
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        let victim_file = victim.join("f.txt");
        std::fs::write(&victim_file, "keep").expect("victim file");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        plant_link(&victim_file, &out.path().join("f.txt"));
        plant_link(&victim, &out.path().join("d"));

        out.unlink("f.txt").expect("unlink the link");
        assert!(
            std::fs::symlink_metadata(out.path().join("f.txt")).is_err(),
            "the link is gone"
        );
        out.unlink("absent.txt")
            .expect("an absent entry is already removed");
        let through = out.unlink("d/f.txt");
        assert!(
            matches!(
                through,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "an unlink below a linked level is refused, got {through:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&victim_file).ok().as_deref(),
            Some("keep"),
            "the link target survives"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An existing ancestor swapped for a link after the claim held it keeps the claim in the held directory.
    #[cfg(unix)]
    #[test]
    fn output_claim_through_an_ancestor_swapped_mid_walk_never_follows_it() {
        let base = scratch("claim_swap");
        let proj = project(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        let anchor = base.join("root");
        std::fs::create_dir_all(&anchor).expect("make anchor");
        let out_path = anchor.join("mid").join("out");
        let out = OutputRoot::resolve(Some(&out_path.to_string_lossy()), &proj).expect("resolve");
        let (from, to) = (anchor.clone(), victim.clone());
        swap_when_held(anchor.clone(), move || swap_for_link(&from, &to));
        let claimed = out.claim();
        super::held::set_level_hook(None);
        assert!(
            claimed.is_ok(),
            "the claim lands in the held anchor, got {claimed:?}"
        );
        assert_eq!(
            std::fs::read_dir(&victim).expect("read victim").count(),
            0,
            "nothing reaches the link target"
        );
        assert!(
            anchor
                .with_extension("aside")
                .join("mid")
                .join("out")
                .is_dir(),
            "the claim went through the held handle"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A handover whose anchor is swapped for a link mid-claim never creates through the link.
    #[cfg(unix)]
    #[test]
    fn handover_claim_through_an_ancestor_swapped_mid_walk_never_follows_it() {
        let base = scratch("handover_swap");
        let proj = project(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        let anchor = base.join("root");
        std::fs::create_dir_all(&anchor).expect("make anchor");
        let target = anchor.join("mid").join("app");
        let fresh = OutputRoot::fresh(&target.to_string_lossy(), &proj).expect("fresh target");
        let (from, to) = (anchor.clone(), victim.clone());
        swap_when_held(anchor.clone(), move || swap_for_link(&from, &to));
        let claimed = fresh.claim();
        super::held::set_level_hook(None);
        assert!(
            claimed.is_ok(),
            "the claim lands in the held anchor, got {claimed:?}"
        );
        assert_eq!(
            std::fs::read_dir(&victim).expect("read victim").count(),
            0,
            "nothing reaches the link target"
        );
        assert!(
            anchor
                .with_extension("aside")
                .join("mid")
                .join("app")
                .is_dir(),
            "the claim went through the held handle"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A claim whose held anchor is emptied and junctioned in place never creates through it.
    ///
    /// Both an output claim and a handover claim are driven; the held anchor
    /// cannot be renamed, only turned into a junction while still empty.
    #[cfg(windows)]
    #[test]
    fn a_claim_through_an_anchor_junctioned_mid_walk_never_follows_it() {
        let base = scratch("claim_junction");
        let proj = project(&base);
        for kind in ["output", "handover"] {
            let victim = base.join(format!("victim_{kind}"));
            std::fs::create_dir_all(&victim).expect("make victim");
            let anchor = base.join(format!("root_{kind}"));
            std::fs::create_dir_all(&anchor).expect("make anchor");
            let target = anchor.join("mid").join("out");
            let raw = target.to_string_lossy();
            let (at, to) = (anchor.clone(), victim.clone());
            let claimed = if kind == "output" {
                let out = OutputRoot::resolve(Some(&raw), &proj).expect("resolve");
                swap_when_held(anchor, move || junction_in_place(&at, &to));
                out.claim().map(|_| ())
            } else {
                let fresh = OutputRoot::fresh(&raw, &proj).expect("fresh target");
                swap_when_held(anchor, move || junction_in_place(&at, &to));
                fresh.claim().map(|_| ())
            };
            super::held::set_level_hook(None);
            assert!(
                claimed.is_err(),
                "a {kind} claim into a junctioned anchor is refused, got {claimed:?}"
            );
            assert_eq!(
                std::fs::read_dir(&victim).expect("read victim").count(),
                0,
                "a {kind} claim creates nothing in the junction target"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A level swapped for a link before the content comparison reads is refused.
    #[test]
    fn holds_refuses_a_level_swapped_for_a_link_mid_walk() {
        let base = scratch("holds_swap");
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        std::fs::write(victim.join("f.txt"), "same").expect("victim file");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        let target = out.path_to("a/f.txt").expect("target path");
        target.write(b"same").expect("first write");
        assert!(
            target.holds(b"same").expect("holds"),
            "unswapped content matches"
        );
        let level = out.path().join("a");
        swap_when_held(out.path().to_path_buf(), move || {
            swap_for_link(&level, &victim);
        });
        let result = target.holds(b"same");
        super::held::set_level_hook(None);
        assert!(
            matches!(
                result,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "a swapped-in link is refused, not read through, got {result:?}"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A pruned level swapped for a link mid-walk is removed as a link, its target untouched.
    #[test]
    fn prune_never_follows_a_level_swapped_for_a_link_mid_walk() {
        let base = scratch("prune_swap");
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        std::fs::write(victim.join("orphan.rs"), "keep").expect("victim file");
        let out = OwnedDir::claim(&base.join("out")).expect("claim out");
        out.path_to("src/a/orphan.rs")
            .expect("orphan path")
            .write(b"stale")
            .expect("write orphan");
        let src = out.path_to("src").expect("src path");
        let level = out.path().join("src").join("a");
        let (from, to) = (level.clone(), victim.clone());
        swap_when_held(out.path().join("src"), move || swap_for_link(&from, &to));
        let pruned = src.prune_files(|_| false, 8);
        super::held::set_level_hook(None);
        assert!(
            pruned.is_ok(),
            "the link is pruned as a link, got {pruned:?}"
        );
        assert_eq!(
            std::fs::read_to_string(victim.join("orphan.rs"))
                .ok()
                .as_deref(),
            Some("keep"),
            "the link target is untouched"
        );
        assert!(
            std::fs::symlink_metadata(&level).is_err(),
            "the swapped-in link itself is pruned"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A direct claim proves its `..` steps too: a `..` out of a link or a
    /// missing level is refused before anything is created.
    #[test]
    fn a_direct_claim_refuses_an_unproven_dot_dot() {
        let base = scratch("claim-dotdot");
        let victim = base.join("victim").join("inner");
        std::fs::create_dir_all(&victim).expect("make victim");
        plant_link(&victim, &base.join("link"));
        for segments in [&["link", "..", "x"][..], &["missing", "..", "x"][..]] {
            let raw = spelled(&unverbatim(&base), segments);
            let result = OwnedDir::claim(&raw);
            assert!(
                matches!(refused(&result), Some(OutputRefusal::ParentTraversal(_))),
                "claim of {} must be refused, got {result:?}",
                raw.display()
            );
        }
        assert!(
            !base.join("x").exists(),
            "nothing created at the lexical target"
        );
        assert!(
            !base.join("victim").join("x").exists(),
            "nothing created at the real target"
        );
        assert!(!base.join("missing").exists(), "no missing level created");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A target given for the path it names is kept, and claiming it marks the area.
    #[test]
    fn a_target_for_its_own_path_is_claimed() {
        let base = scratch("target-own-path");
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out");
        let area = out.area(&[OutputArea::Rust]);
        let path = area.path().expect("area path");
        assert!(!path.exists(), "naming the area creates nothing");
        let target = EmitTarget::for_path(&path, Some(EmitTarget::Area(area)), &proj)
            .expect("target for its own path");
        let claimed = target.claim().expect("claim the target");
        assert_eq!(claimed.path(), path);
        assert!(owned_at(&path).expect("area marker"), "the area is marked");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A target given for a path other than the one it names is refused
    /// before anything is created.
    #[test]
    fn a_target_for_another_path_is_refused() {
        let base = scratch("target-mismatch");
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out");
        let area = out.area(&[OutputArea::Rust]);
        let elsewhere = base.join("elsewhere");
        let result = EmitTarget::for_path(&elsewhere, Some(EmitTarget::Area(area)), &proj);
        assert!(
            matches!(refused(&result), Some(OutputRefusal::Replaced(_))),
            "a mismatched target must be refused, got {result:?}"
        );
        assert!(!elsewhere.exists(), "the mismatched path is not created");
        assert!(!out.path().exists(), "the root is not created");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A target built from a bare path overlapping the project is refused
    /// before anything is created: no bare path reaches a claim unproven.
    #[test]
    fn a_target_at_the_project_is_refused() {
        let base = scratch("target-at-project");
        let proj = project(&base);
        for raw in [
            proj.root.clone(),
            base.clone(),
            proj.root.join("src").join("gen"),
        ] {
            let result = EmitTarget::at(&raw, &proj);
            assert!(
                refused(&result).is_some(),
                "a target at {} must be refused, got {result:?}",
                raw.display()
            );
            let for_path = EmitTarget::for_path(&raw, None, &proj);
            assert!(
                refused(&for_path).is_some(),
                "a target for {} must be refused, got {for_path:?}",
                raw.display()
            );
        }
        assert!(user_files_survive(&proj.root));
        assert!(
            !proj.root.join(OWNERSHIP_MARKER).exists(),
            "the project is not marked"
        );
        assert!(
            !proj.root.join("src").join("gen").exists(),
            "nothing created in sources"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An area named before one of its levels is swapped for a link into the
    /// project is refused when claimed; the project files survive.
    #[test]
    fn an_area_swapped_after_naming_is_refused_at_claim() {
        let base = scratch("area-swapped");
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out");
        let area = out.area(&[OutputArea::Rust]);
        let path = area.path().expect("area path");
        out.claim().expect("claim root");
        let sources = proj.root.join("src");
        plant_link(&sources, &path);
        let result = EmitTarget::Area(area).claim();
        assert!(
            refused(&result).is_some(),
            "a swapped area must be refused, got {result:?}"
        );
        assert!(user_files_survive(&proj.root));
        assert!(
            !sources.join(OWNERSHIP_MARKER).exists(),
            "no marker written through the link"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A claimed directory swapped for another directory, or for a link into
    /// the project, fails verification, and a target holding it refuses the claim.
    #[test]
    fn a_claimed_dir_swapped_after_the_claim_is_refused() {
        let base = scratch("claimed-swapped");
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out");
        let claimed = out.claim().expect("claim root");
        assert!(claimed.verify().is_ok(), "the untouched claim verifies");
        let target = EmitTarget::Claimed {
            dir: claimed.clone(),
            project: None,
        };
        std::fs::rename(out.path(), base.join("aside")).expect("move the claim aside");
        std::fs::create_dir(out.path()).expect("recreate the path");
        let verified = claimed.verify();
        assert!(
            matches!(refused(&verified), Some(OutputRefusal::Replaced(_))),
            "a replaced directory must fail verification, got {verified:?}"
        );
        let result = target.claim();
        assert!(
            matches!(refused(&result), Some(OutputRefusal::Replaced(_))),
            "a replaced claimed target must be refused, got {result:?}"
        );
        std::fs::remove_dir(out.path()).expect("remove the stand-in");
        plant_link(&proj.root.join("src"), out.path());
        let linked = claimed.verify();
        assert!(
            refused(&linked).is_some(),
            "a link in place of the claim must fail verification, got {linked:?}"
        );
        let _ = std::fs::remove_file(out.path());
        let _ = std::fs::remove_dir(out.path());
        let missing = claimed.verify();
        assert!(
            matches!(refused(&missing), Some(OutputRefusal::Replaced(_))),
            "a vanished claim must fail verification, got {missing:?}"
        );
        assert!(user_files_survive(&proj.root));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Sibling claims racing to create one missing shared parent all succeed, round after round.
    #[test]
    fn concurrent_sibling_claims_under_a_missing_shared_parent_all_succeed() {
        const SIBLINGS: usize = 4;
        let base = scratch("siblings");
        let proj = project(&base);
        for round in 0..200 {
            let shared = base.join(format!("r{round}")).join("p");
            let barrier = std::sync::Arc::new(std::sync::Barrier::new(SIBLINGS));
            let claims: Vec<_> = (0..SIBLINGS)
                .map(|n| {
                    let leaf = shared.join(format!("s{n}"));
                    let (proj, barrier) = (proj.clone(), std::sync::Arc::clone(&barrier));
                    std::thread::Builder::new()
                        .spawn(move || {
                            barrier.wait();
                            OutputRoot::resolve(Some(&leaf.to_string_lossy()), &proj)
                                .and_then(|root| root.claim())
                                .map(|_| ())
                                .map_err(|e| format!("{e:?}"))
                        })
                        .expect("spawn test thread")
                })
                .collect();
            for (n, claim) in claims.into_iter().enumerate() {
                let result = claim.join().expect("claim thread");
                assert!(
                    result.is_ok(),
                    "round {round}: sibling {n} was refused: {result:?}"
                );
                assert!(
                    owned_at(&shared.join(format!("s{n}"))).expect("leaf marker"),
                    "round {round}: sibling {n}'s leaf is marked"
                );
            }
            assert!(
                !shared.join(OWNERSHIP_MARKER).exists() && !shared.join(CLAIM_FILE).exists(),
                "round {round}: the shared parent above the roots is left unmarked"
            );
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A shared parent a sibling claim fills mid-claim is passed through, never adopted.
    #[test]
    fn a_shared_parent_filled_mid_claim_is_passed_through() {
        let base = scratch("shared_mid");
        let proj = project(&base);
        let shared = base.join("shared");
        let out =
            OutputRoot::resolve(Some(&shared.join("a").to_string_lossy()), &proj).expect("resolve");
        let sibling = shared.join("b");
        let planted = sibling.clone();
        swap_when_held(base.clone(), move || {
            std::fs::create_dir_all(&planted).expect("sibling level");
            std::fs::write(planted.join("f.txt"), "theirs").expect("sibling file");
        });
        let claimed = out.claim();
        super::held::set_level_hook(None);
        assert!(claimed.is_ok(), "the leaf is claimable, got {claimed:?}");
        assert!(owned_at(&shared.join("a")).expect("leaf marker"));
        assert!(
            !shared.join(OWNERSHIP_MARKER).exists(),
            "a level above the root is left unmarked"
        );
        assert_eq!(
            std::fs::read_to_string(sibling.join("f.txt"))
                .ok()
                .as_deref(),
            Some("theirs")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A non-empty unmarked leaf is refused even when it appears mid-claim below a created level.
    #[test]
    fn a_user_leaf_planted_mid_claim_is_refused() {
        let base = scratch("leaf_mid");
        let proj = project(&base);
        let leaf = base.join("shared").join("a");
        let out = OutputRoot::resolve(Some(&leaf.to_string_lossy()), &proj).expect("resolve");
        let planted = leaf.clone();
        swap_when_held(base.clone(), move || {
            std::fs::create_dir_all(&planted).expect("user leaf");
            std::fs::write(planted.join("notes.txt"), "mine").expect("user file");
        });
        let claimed = out.claim();
        super::held::set_level_hook(None);
        assert!(
            matches!(
                claimed,
                Err(CliError::OutputRefused(OutputRefusal::NotIpeOwned(_)))
            ),
            "a user leaf must be refused, got {claimed:?}"
        );
        assert!(
            !leaf.join(OWNERSHIP_MARKER).exists(),
            "the user leaf is not marked"
        );
        assert_eq!(
            std::fs::read_to_string(leaf.join("notes.txt"))
                .ok()
                .as_deref(),
            Some("mine")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A link planted at an intermediate level mid-claim is refused and never followed.
    #[test]
    fn a_link_planted_at_an_intermediate_level_mid_claim_is_refused() {
        let base = scratch("link_mid");
        let proj = project(&base);
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        let shared = base.join("shared");
        let out =
            OutputRoot::resolve(Some(&shared.join("a").to_string_lossy()), &proj).expect("resolve");
        let target = victim.clone();
        swap_when_held(base.clone(), move || plant_link(&target, &shared));
        let claimed = out.claim();
        super::held::set_level_hook(None);
        assert!(
            matches!(
                claimed,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "a linked intermediate level must be refused, got {claimed:?}"
        );
        assert_eq!(
            std::fs::read_dir(&victim).expect("read victim").count(),
            0,
            "nothing reaches the link target"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Only the nested area itself is checked for ownership; the area above it is passed through.
    #[test]
    fn a_nested_area_adopts_only_its_leaf() {
        let base = scratch("nested_area");
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out");
        out.claim().expect("claim root");
        let release = out.path().join(OutputArea::Release.dir_name());
        std::fs::create_dir_all(release.join("other")).expect("sibling area");
        let bundle = out.claim_area(&[OutputArea::Release, OutputArea::Bundle]);
        assert!(
            bundle.is_ok(),
            "the nested area is claimable, got {bundle:?}"
        );
        assert!(owned_at(&release.join(OutputArea::Bundle.dir_name())).expect("leaf marker"));
        assert!(
            !release.join(OWNERSHIP_MARKER).exists(),
            "the level above is not adopted"
        );

        let rust = out.path().join(OutputArea::Rust.dir_name());
        std::fs::create_dir_all(&rust).expect("user area");
        std::fs::write(rust.join("notes.txt"), "mine").expect("user file");
        let checked = out.area_path(&[OutputArea::Rust]);
        assert!(
            matches!(refused(&checked), Some(OutputRefusal::NotIpeOwned(_))),
            "a user area must be refused by the area check, got {checked:?}"
        );
        let claimed = out.claim_area(&[OutputArea::Rust]);
        assert!(
            matches!(refused(&claimed), Some(OutputRefusal::NotIpeOwned(_))),
            "a user area must be refused by the claim, got {claimed:?}"
        );
        assert!(
            !rust.join(OWNERSHIP_MARKER).exists(),
            "the user area is not marked"
        );

        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        std::fs::remove_dir_all(&release).expect("clear release");
        plant_link(&victim, &release);
        let nested = [OutputArea::Release, OutputArea::Bundle];
        let checked = out.area_path(&nested);
        assert!(
            matches!(refused(&checked), Some(OutputRefusal::Symlink(_))),
            "a linked area above the leaf must be refused by the area check, got {checked:?}"
        );
        let claimed = out.claim_area(&nested);
        assert!(
            matches!(refused(&claimed), Some(OutputRefusal::Symlink(_))),
            "a linked area above the leaf must be refused by the claim, got {claimed:?}"
        );
        assert_eq!(
            std::fs::read_dir(&victim).expect("read victim").count(),
            0,
            "nothing reaches the link target"
        );

        std::fs::remove_file(&release)
            .or_else(|_| std::fs::remove_dir(&release))
            .expect("remove link");
        std::fs::write(&release, "not a directory").expect("plant file");
        let checked = out.area_path(&nested);
        assert!(
            matches!(refused(&checked), Some(OutputRefusal::NotADirectory(_))),
            "a file at an area above the leaf must be refused by the area check, got {checked:?}"
        );
        let claimed = out.claim_area(&nested);
        assert!(
            matches!(refused(&claimed), Some(OutputRefusal::NotADirectory(_))),
            "a file at an area above the leaf must be refused by the claim, got {claimed:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&release).ok().as_deref(),
            Some("not a directory")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A non-directory planted at an intermediate level mid-claim is refused.
    #[test]
    fn a_file_planted_at_an_intermediate_level_mid_claim_is_refused() {
        let base = scratch("file_mid");
        let proj = project(&base);
        let shared = base.join("shared");
        let out =
            OutputRoot::resolve(Some(&shared.join("a").to_string_lossy()), &proj).expect("resolve");
        let planted = shared.clone();
        swap_when_held(base.clone(), move || {
            std::fs::write(&planted, "theirs").expect("plant file");
        });
        let claimed = out.claim();
        super::held::set_level_hook(None);
        assert!(
            matches!(
                claimed,
                Err(CliError::OutputRefused(OutputRefusal::NotADirectory(_)))
            ),
            "a file at an intermediate level must be refused, got {claimed:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&shared).ok().as_deref(),
            Some("theirs")
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A marked root whose nested area claim passes the area check with `release` absent.
    ///
    /// Returns the scratch base, the output root, and the `release` path the
    /// claim will enter between the root and the leaf.
    fn nested_claim_setup(tag: &str) -> (PathBuf, OutputRoot, PathBuf) {
        let base = scratch(tag);
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out");
        out.claim().expect("claim root");
        let release = out.path().join(OutputArea::Release.dir_name());
        assert!(
            out.area_path(&[OutputArea::Release, OutputArea::Bundle])
                .is_ok(),
            "the area check passes before the plant"
        );
        (base, out, release)
    }

    /// A link planted mid-claim at an area between the root and the leaf is refused, never followed.
    #[test]
    fn a_link_planted_at_an_area_above_the_leaf_mid_claim_is_refused() {
        let (base, out, release) = nested_claim_setup("area_link_mid");
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("make victim");
        let target = victim.clone();
        swap_when_held(out.path().to_path_buf(), move || {
            plant_link(&target, &release);
        });
        let claimed = out.claim_area(&[OutputArea::Release, OutputArea::Bundle]);
        super::held::set_level_hook(None);
        assert!(
            matches!(refused(&claimed), Some(OutputRefusal::Symlink(_))),
            "a link at an area above the leaf must be refused mid-claim, got {claimed:?}"
        );
        assert_eq!(
            std::fs::read_dir(&victim).expect("read victim").count(),
            0,
            "nothing reaches the link target"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A file planted mid-claim at an area between the root and the leaf is refused, left intact.
    #[test]
    fn a_file_planted_at_an_area_above_the_leaf_mid_claim_is_refused() {
        let (base, out, release) = nested_claim_setup("area_file_mid");
        let planted = release.clone();
        swap_when_held(out.path().to_path_buf(), move || {
            std::fs::write(&planted, "theirs").expect("plant file");
        });
        let claimed = out.claim_area(&[OutputArea::Release, OutputArea::Bundle]);
        super::held::set_level_hook(None);
        assert!(
            matches!(refused(&claimed), Some(OutputRefusal::NotADirectory(_))),
            "a file at an area above the leaf must be refused mid-claim, got {claimed:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&release).ok().as_deref(),
            Some("theirs"),
            "the planted file is left intact"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    /// Assert an area claim was refused as user territory at the root, which is left untouched.
    fn assert_user_root_refused(root: &Path, claimed: &Result<OwnedDir, CliError>) {
        assert!(
            matches!(refused(claimed), Some(OutputRefusal::NotIpeOwned(_))),
            "a user root must be refused by the area claim, got {claimed:?}"
        );
        assert!(
            !root.join(OutputArea::Rust.dir_name()).exists(),
            "no area is created inside a user root"
        );
        assert!(
            !root.join(OWNERSHIP_MARKER).exists(),
            "the user root is not marked"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("notes.txt"))
                .ok()
                .as_deref(),
            Some("mine")
        );
    }

    /// A user directory appearing at the root after it was resolved is refused by an area claim.
    #[test]
    fn a_user_root_created_after_resolve_is_refused_by_an_area_claim() {
        let base = scratch("user_root_late");
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out");
        assert!(!out.path().exists(), "the root starts absent");
        std::fs::create_dir_all(out.path()).expect("user root");
        std::fs::write(out.path().join("notes.txt"), "mine").expect("user file");
        let claimed = out.claim_area(&[OutputArea::Rust]);
        assert_user_root_refused(out.path(), &claimed);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An existing empty root filled by the user mid-claim is refused when the claim takes it.
    #[test]
    fn an_anchor_root_filled_mid_claim_is_refused() {
        let base = scratch("user_root_anchor");
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out");
        std::fs::create_dir_all(out.path()).expect("empty root");
        let root = out.path().to_path_buf();
        let planted = root.clone();
        swap_when_held(root.clone(), move || {
            std::fs::write(planted.join("notes.txt"), "mine").expect("user file");
        });
        let claimed = out.claim_area(&[OutputArea::Rust]);
        super::held::set_level_hook(None);
        assert_user_root_refused(&root, &claimed);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A user root planted below the anchor mid-claim is refused when the claim reaches it.
    #[test]
    fn a_named_root_planted_mid_claim_is_refused() {
        let base = scratch("user_root_named");
        let proj = project(&base);
        let out = OutputRoot::resolve(None, &proj).expect("default out");
        let root = out.path().to_path_buf();
        let planted = root.clone();
        swap_when_held(proj.root, move || {
            std::fs::create_dir_all(&planted).expect("user root");
            std::fs::write(planted.join("notes.txt"), "mine").expect("user file");
        });
        let claimed = out.claim_area(&[OutputArea::Rust]);
        super::held::set_level_hook(None);
        assert_user_root_refused(&root, &claimed);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// An owned `dist` under a fresh scratch directory.
    fn staged_dist(tag: &str) -> (PathBuf, OwnedDir) {
        let base = scratch(tag);
        let dist = OwnedDir::claim(&base.join("dist")).expect("claim dist");
        (base, dist)
    }

    /// Stage the product `shell` in `dist` holding `file` with `contents`.
    fn staged_with(dist: &OwnedDir, file: &str, contents: &[u8]) -> StagedDir {
        let staged = dist.stage_dir("shell").expect("stage");
        staged
            .path_to(Path::new("sub").join(file))
            .expect("staged path")
            .write(contents)
            .expect("staged write");
        staged
    }

    #[test]
    fn a_staged_product_is_promoted_into_an_absent_name() {
        let (base, dist) = staged_dist("stage-absent");
        let staged = staged_with(&dist, "a.txt", b"new");
        let promoted = staged.promote().expect("promote");
        assert_eq!(promoted, dist.path().join("shell"));
        assert_eq!(
            std::fs::read(promoted.join("sub").join("a.txt")).expect("read"),
            b"new"
        );
        assert!(staging_leftovers(dist.path()).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_staged_product_replaces_the_previous_tree_whole() {
        let (base, dist) = staged_dist("stage-over");
        let old = dist.path().join("shell");
        std::fs::create_dir_all(old.join("deep")).expect("old tree");
        std::fs::write(old.join("deep").join("old.txt"), "old").expect("old file");
        let promoted = staged_with(&dist, "a.txt", b"new")
            .promote()
            .expect("promote");
        assert!(!promoted.join("deep").exists(), "the previous tree is gone");
        assert_eq!(
            std::fs::read(promoted.join("sub").join("a.txt")).expect("read"),
            b"new"
        );
        assert!(staging_leftovers(dist.path()).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_link_at_the_product_name_is_refused_and_left_untouched() {
        let (base, dist) = staged_dist("stage-link");
        let victim = base.join("victim");
        std::fs::create_dir_all(&victim).expect("victim");
        std::fs::write(victim.join("keep.txt"), "keep").expect("victim file");
        plant_link(&victim, &dist.path().join("shell"));
        let promoted = staged_with(&dist, "a.txt", b"new").promote();
        assert!(
            matches!(
                promoted,
                Err(CliError::OutputRefused(OutputRefusal::Symlink(_)))
            ),
            "{promoted:?}"
        );
        let link = std::fs::symlink_metadata(dist.path().join("shell")).expect("link stays");
        assert!(link.file_type().is_symlink());
        assert_eq!(
            std::fs::read(victim.join("keep.txt")).expect("victim"),
            b"keep"
        );
        assert!(!victim.join("sub").exists(), "nothing written through");
        assert!(staging_leftovers(dist.path()).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_file_at_the_product_name_is_refused_and_left_untouched() {
        let (base, dist) = staged_dist("stage-file");
        std::fs::write(dist.path().join("shell"), "mine").expect("file");
        let promoted = staged_with(&dist, "a.txt", b"new").promote();
        assert!(
            matches!(
                promoted,
                Err(CliError::OutputRefused(OutputRefusal::NotADirectory(_)))
            ),
            "{promoted:?}"
        );
        assert_eq!(
            std::fs::read(dist.path().join("shell")).expect("file stays"),
            b"mine"
        );
        assert!(staging_leftovers(dist.path()).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_swapped_staging_directory_is_neither_promoted_nor_removed() {
        let (base, dist) = staged_dist("stage-swap");
        let staged = staged_with(&dist, "a.txt", b"new");
        let staging = staged.dir.path().to_path_buf();
        std::fs::rename(&staging, base.join("moved")).expect("move staging away");
        std::fs::create_dir(&staging).expect("impostor");
        std::fs::write(staging.join("theirs.txt"), "theirs").expect("impostor file");
        let promoted = staged.promote();
        assert!(
            matches!(
                promoted,
                Err(CliError::OutputRefused(OutputRefusal::Replaced(_)))
            ),
            "{promoted:?}"
        );
        assert!(!dist.path().join("shell").exists(), "nothing promoted");
        assert_eq!(
            std::fs::read(staging.join("theirs.txt")).expect("impostor kept"),
            b"theirs"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_staged_product_dropped_unpromoted_leaves_nothing() {
        let (base, dist) = staged_dist("stage-drop");
        let staged = staged_with(&dist, "a.txt", b"new");
        let staging = staged.dir.path().to_path_buf();
        assert!(
            staging.join("sub").join("a.txt").exists(),
            "control: staged"
        );
        drop(staged);
        assert!(!staging.exists());
        assert!(!dist.path().join("shell").exists());
        assert!(staging_leftovers(dist.path()).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn leftovers_of_a_killed_staging_are_removed_at_the_next_stage() {
        let (base, dist) = staged_dist("stage-stale");
        let stale = dist.path().join(".shell.ipe-stage.1.0");
        std::fs::create_dir_all(stale.join("deep")).expect("stale stage");
        std::fs::write(stale.join("deep").join("x"), "x").expect("stale file");
        let other = dist.path().join(".other.ipe-stage.1.2");
        std::fs::create_dir(&other).expect("another product's stage");
        let staged = dist.stage_dir("shell").expect("stage");
        let live = staged
            .dir
            .path()
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        let mut left = staging_leftovers(dist.path());
        left.sort();
        assert_eq!(left, vec![".other.ipe-stage.1.2".to_owned(), live]);
        drop(staged);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_set_aside_previous_tree_is_refused_and_kept() {
        let (base, dist) = staged_dist("stage-aside");
        let aside = dist.path().join(".shell.ipe-old.1.1");
        std::fs::create_dir_all(aside.join("deep")).expect("aside tree");
        std::fs::write(aside.join("deep").join("only.txt"), "only").expect("aside file");
        let refused = dist.stage_dir("shell");
        assert!(
            matches!(
                &refused,
                Err(CliError::Io { path, source, .. })
                    if *path == aside && source.kind() == std::io::ErrorKind::AlreadyExists
            ),
            "{refused:?}"
        );
        assert_eq!(
            std::fs::read(aside.join("deep").join("only.txt")).expect("aside kept"),
            b"only"
        );
        assert_eq!(
            staging_leftovers(dist.path()),
            vec![".shell.ipe-old.1.1".to_owned()],
            "no staging made beside it"
        );
        std::fs::remove_dir_all(&aside).expect("the user moves it");
        let staged = dist
            .stage_dir("shell")
            .expect("control: stages once it is gone");
        drop(staged);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn another_products_entries_sharing_the_prefix_are_kept() {
        let (base, dist) = staged_dist("stage-prefix");
        let kept = [
            ".shell.ipe-stage.x.ipe-stage.1.2",
            ".shell.ipe-stage.1.2.extra",
            ".shell.ipe-stage.1",
            ".shell.ipe-stage..2",
            ".shell.ipe-old.x.ipe-old.1.2",
        ];
        for name in kept {
            std::fs::create_dir(dist.path().join(name)).expect("foreign entry");
        }
        let stale = ".shell.ipe-stage.7.8";
        std::fs::create_dir(dist.path().join(stale)).expect("control: a stale stage");
        let staged = dist.stage_dir("shell").expect("stage");
        let live = staged
            .dir
            .path()
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        let mut left = staging_leftovers(dist.path());
        left.sort();
        let mut want: Vec<String> = kept.iter().map(|name| (*name).to_owned()).collect();
        want.push(live);
        want.sort();
        assert_eq!(left, want, "only the stale stage is removed");
        drop(staged);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_product_name_spelled_like_a_leftover_is_refused() {
        let (base, dist) = staged_dist("stage-infix");
        for name in [".a.ipe-stage.1.2", "a.ipe-old.b", "x.ipe-stage.y"] {
            let refused = dist.stage_dir(name);
            assert!(
                matches!(
                    refused,
                    Err(CliError::OutputRefused(OutputRefusal::UnsafeComponent(_)))
                ),
                "{name}: {refused:?}"
            );
        }
        assert!(
            staging_leftovers(dist.path()).is_empty(),
            "nothing staged for a refused name"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_product_name_too_long_to_stage_is_refused_before_anything_is_made() {
        let (base, dist) = staged_dist("stage-long");
        let longest =
            "a".repeat(ENTRY_NAME_MAX_BYTES - 1 - STAGE_INFIX.len() - TEMP_SUFFIX_MAX_BYTES);
        let promoted = dist
            .stage_dir(&longest)
            .expect("control: the longest name stages")
            .promote()
            .expect("control: and is promoted");
        assert_eq!(promoted, dist.path().join(&longest));
        let past = format!("{longest}a");
        let refused = dist.stage_dir(&past);
        assert!(
            matches!(
                &refused,
                Err(CliError::Io { path, source, .. })
                    if *path == dist.path().join(&past)
                        && source.kind() == std::io::ErrorKind::InvalidFilename
            ),
            "{refused:?}"
        );
        assert!(staging_leftovers(dist.path()).is_empty());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[cfg(unix)]
    #[test]
    fn an_executable_copy_drops_the_set_user_id_bit() {
        use std::os::unix::fs::PermissionsExt as _;
        let (base, dist) = staged_dist("exec-bits");
        let source = base.join("app");
        std::fs::write(&source, b"binary").expect("source");
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o4644))
            .expect("set-user-ID source");
        assert_eq!(
            std::fs::metadata(&source)
                .expect("source")
                .permissions()
                .mode()
                & 0o7000,
            0o4000,
            "control: the source is set-user-ID"
        );
        let out = dist.path_to("app").expect("path");
        out.write_executable_from(source_of(&source), RELEASE_APP_CAP)
            .expect("copy");
        let mode = std::fs::metadata(out.path())
            .expect("copy")
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777, 0o755, "{mode:o}");
        let _ = std::fs::remove_dir_all(&base);
    }
}

/// Link-planting helpers shared by the tests of every module that walks owned trees.
#[cfg(test)]
pub mod test_links {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    /// The entries of `dir` a staged product leaves behind: staging or set-aside directories.
    ///
    /// # Panics
    ///
    /// Panics if `dir` cannot be listed (a test-setup failure).
    #[must_use]
    pub fn staging_leftovers(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .expect("list dist")
            .map(|entry| {
                entry
                    .expect("dist entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .filter(|name| name.contains(".ipe-stage.") || name.contains(".ipe-old."))
            .collect()
    }

    /// Every path under `root`, relative to it, with a file's bytes (`None` for a directory).
    ///
    /// # Panics
    ///
    /// Panics if the tree cannot be read (a test-setup failure).
    #[must_use]
    pub fn tree_snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
        let mut tree = BTreeMap::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).expect("list tree") {
                let path = entry.expect("tree entry").path();
                let rel = path.strip_prefix(root).expect("under root").to_path_buf();
                if std::fs::symlink_metadata(&path).expect("stat").is_dir() {
                    pending.push(path);
                    tree.insert(rel, None);
                } else {
                    tree.insert(rel, Some(std::fs::read(&path).expect("read tree file")));
                }
            }
        }
        tree
    }

    /// Plant a symbolic link at `link` pointing to `target`.
    ///
    /// # Panics
    ///
    /// Panics if the link cannot be created (a test-setup failure).
    #[cfg(unix)]
    pub fn plant_link(target: &Path, link: &Path) {
        std::os::unix::fs::symlink(target, link).expect("plant link");
    }

    /// Plant a symbolic link at `link` pointing to `target`, a directory or file link to match it.
    ///
    /// # Panics
    ///
    /// Panics if the link cannot be created (a test-setup failure).
    #[cfg(windows)]
    pub fn plant_link(target: &Path, link: &Path) {
        if target.is_dir() {
            std::os::windows::fs::symlink_dir(target, link).expect("plant dir link");
        } else {
            std::os::windows::fs::symlink_file(target, link).expect("plant file link");
        }
    }

    /// C# console helper that sets a mount-point reparse point on an existing empty directory.
    ///
    /// It needs only write-attributes access, which a sharing-denied rename or
    /// delete does not block: exactly what an attacker can do to a held level.
    #[cfg(windows)]
    const JUNCTION_SOURCE: &str = r#"using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class IpeJunction {
[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
[DllImport("kernel32.dll", SetLastError = true)]
static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] input, int inputSize, IntPtr output, int outputSize, out int returned, IntPtr overlapped);
static void Set(string at, string to) {
    byte[] sub = Encoding.Unicode.GetBytes("\\??\\" + to);
    byte[] print = Encoding.Unicode.GetBytes(to);
    int paths = sub.Length + 2 + print.Length + 2;
    byte[] buf = new byte[16 + paths];
    BitConverter.GetBytes(0xA0000003u).CopyTo(buf, 0);
    BitConverter.GetBytes((ushort)(8 + paths)).CopyTo(buf, 4);
    BitConverter.GetBytes((ushort)sub.Length).CopyTo(buf, 10);
    BitConverter.GetBytes((ushort)(sub.Length + 2)).CopyTo(buf, 12);
    BitConverter.GetBytes((ushort)print.Length).CopyTo(buf, 14);
    sub.CopyTo(buf, 16);
    print.CopyTo(buf, 16 + sub.Length + 2);
    using (SafeFileHandle h = CreateFileW(at, 0x100, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
        if (h.IsInvalid) { throw new Win32Exception(); }
        int returned;
        if (!DeviceIoControl(h, 0x000900A4, buf, buf.Length, IntPtr.Zero, 0, out returned, IntPtr.Zero)) {
            throw new Win32Exception();
        }
    }
}
public static int Main(string[] args) {
    if (args.Length != 2) { Console.Error.WriteLine("usage: <at> <to>"); return 2; }
    try { Set(args[0], args[1]); return 0; }
    catch (Exception e) { Console.Error.WriteLine(e.Message); return 1; }
}
}
"#;

    /// Win32 `ERROR_SHARING_VIOLATION`: another process holds the build lock.
    #[cfg(windows)]
    const SHARING_VIOLATION: i32 = 32;

    /// Ceiling on waiting for another test process to finish building the helper.
    ///
    /// It stays under the `ci` nextest profile's per-test cap, so a starved
    /// wait fails with its own reason instead of a terminate; the pin is
    /// `build_lock_wait_stays_under_the_ci_test_cap`.
    const BUILD_LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(240);

    /// The workspace nextest configuration this module's waits are held under.
    const NEXTEST_CONFIG: &str = include_str!("../../../.config/nextest.toml");

    /// Seconds in a nextest duration of the form `<n>s`.
    fn nextest_seconds(value: &toml::Value) -> Option<u64> {
        value.as_str()?.strip_suffix('s')?.parse().ok()
    }

    /// The `ci` profile's per-test cap stays above [`BUILD_LOCK_WAIT`], and the junction group exists.
    ///
    /// Every test that calls `junction_in_place` names `junction`, so the
    /// `windows-junction` group's `test(/junction/)` filter serializes them.
    #[test]
    fn build_lock_wait_stays_under_the_ci_test_cap() {
        let config: toml::Table = NEXTEST_CONFIG.parse().expect("parse nextest config");
        let ci = config
            .get("profile")
            .and_then(|p| p.get("ci"))
            .expect("ci profile");
        let slow = ci.get("slow-timeout").expect("ci slow-timeout");
        let period = slow
            .get("period")
            .and_then(nextest_seconds)
            .expect("ci slow-timeout period");
        let periods = slow
            .get("terminate-after")
            .and_then(toml::Value::as_integer)
            .and_then(|n| u64::try_from(n).ok())
            .expect("ci slow-timeout terminate-after");
        let cap = period.checked_mul(periods).expect("ci test cap fits u64");
        assert!(
            BUILD_LOCK_WAIT.as_secs() < cap,
            "BUILD_LOCK_WAIT {}s must stay under the ci per-test cap {cap}s",
            BUILD_LOCK_WAIT.as_secs()
        );
        assert_eq!(
            config
                .get("test-groups")
                .and_then(|g| g.get("windows-junction"))
                .and_then(|g| g.get("max-threads"))
                .and_then(toml::Value::as_integer),
            Some(2)
        );
        let grouped = ci
            .get("overrides")
            .and_then(toml::Value::as_array)
            .expect("ci overrides")
            .iter()
            .any(|o| o.get("test-group").and_then(toml::Value::as_str) == Some("windows-junction"));
        assert!(
            grouped,
            "the ci profile routes the junction tests into windows-junction"
        );
    }

    /// The compiled junction helper, built at most once per test build directory.
    ///
    /// The executable is keyed by a digest of its build script and lives beside
    /// the test binary. An exclusive-share lock file serialises the one build
    /// across concurrent test processes and the OS releases it if its holder
    /// dies; the build writes a private name renamed into place, so no process
    /// ever runs a partial executable.
    #[cfg(windows)]
    fn junction_helper() -> &'static Path {
        use sha2::Digest as _;
        use std::os::windows::fs::OpenOptionsExt as _;

        static HELPER: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        HELPER.get_or_init(|| {
            let script = format!(
                "$ErrorActionPreference = 'Stop'\nAdd-Type -TypeDefinition @'\n{JUNCTION_SOURCE}'@ -OutputAssembly $env:IPE_JUNCTION_OUT -OutputType ConsoleApplication\n"
            );
            let digest = hex::encode(sha2::Sha256::digest(script.as_bytes()));
            let exe = std::env::current_exe().expect("test binary path");
            let dir = exe.parent().expect("test binary directory");
            let helper = dir.join(format!("ipe-junction-{digest}.exe"));
            let lock_path = dir.join(format!("ipe-junction-{digest}.lock"));
            let deadline = std::time::Instant::now() + BUILD_LOCK_WAIT;
            let lock = loop {
                let opened = std::fs::OpenOptions::new()
                    .create(true)
                    .truncate(false)
                    .write(true)
                    .share_mode(0)
                    .open(&lock_path);
                match opened {
                    Err(e)
                        if e.raw_os_error() == Some(SHARING_VIOLATION)
                            && std::time::Instant::now() < deadline =>
                    {
                        std::thread::sleep(std::time::Duration::from_millis(50));
                    }
                    other => break other,
                }
            };
            let _held = lock.expect("lock junction helper build");
            if !helper.is_file() {
                let staging = dir.join(format!(
                    "ipe-junction-{digest}-{}.exe",
                    std::process::id()
                ));
                let encoded = base64::Engine::encode(
                    &base64::engine::general_purpose::STANDARD,
                    script
                        .encode_utf16()
                        .flat_map(u16::to_le_bytes)
                        .collect::<Vec<u8>>(),
                );
                let status = std::process::Command::new("powershell")
                    .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &encoded])
                    .env("IPE_JUNCTION_OUT", plain(&staging))
                    .status()
                    .expect("run powershell");
                assert!(
                    status.success(),
                    "build junction helper {}",
                    staging.display()
                );
                std::fs::rename(&staging, &helper).expect("install junction helper");
            }
            helper
        })
    }

    /// The path without its verbatim prefix, as the helper and its build expect.
    #[cfg(windows)]
    fn plain(path: &Path) -> String {
        path.to_string_lossy()
            .trim_start_matches(r"\\?\")
            .to_owned()
    }

    /// Turn the empty directory `at` into a junction to `target`, in place.
    ///
    /// # Panics
    ///
    /// Panics if the helper cannot be built or run, or refuses (a test-setup failure).
    #[cfg(windows)]
    pub fn junction_in_place(at: &Path, target: &Path) {
        let status = std::process::Command::new(junction_helper())
            .args([plain(at), plain(target)])
            .status()
            .expect("run junction helper");
        assert!(
            status.success(),
            "junction {} -> {}",
            at.display(),
            target.display()
        );
    }
}
