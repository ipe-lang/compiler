//! The shared runtime directory: one content-addressed copy of the bundled
//! runtime that every development build of the user links, so cargo compiles
//! the runtime once per runtime content rather than once per project.
//!
//! The directory is `<IPE_HOME>/runtime/shared-<k>`, where `k` keys every byte
//! of the stamped bundle. Its name is never trusted on its own: every build
//! reads the whole tree back and compares it byte for byte with the bundle it
//! is about to link, and replaces a directory that differs. Every directory
//! from the filesystem root down to the shared root is proven unwritable by
//! other users ([`ProvenDir`]), and the keyed directory is private. A directory
//! that cannot be proven private and exact is never linked; the caller then
//! bundles the runtime beside the crate instead. A host without file ownership
//! (Windows) cannot prove one, so every build there bundles.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use ipe_backend_rust::{BuildIntent, TomlPath};
use ipe_fs_open::{EntryCap, EntryName, FileKind, HeldDir};

use super::{
    BundleRole, BundledRuntime, RuntimeEmit, RuntimeOrigin, SKIPPED_ROOT_DIRS, capture_tree,
    digest_path,
};
use crate::proven_dir::{ProvenDir, ProvenDirError};
use crate::target_dir::{Access, SHARED_RETENTION, is_private_dir, is_private_root, is_prunable};

/// The directory under `IPE_HOME` holding every shared runtime directory.
const SHARED_ROOT: &str = "runtime";

/// The prefix of a shared runtime directory's name.
const SHARED_PREFIX: &str = "shared-";

/// The prefix of a directory a build is filling before it is renamed into place.
const STAGE_PREFIX: &str = ".stage-";

/// The prefix of a directory renamed aside to be removed.
const STALE_PREFIX: &str = ".stale-";

/// How old a stage or a set-aside directory must be before a prune removes it.
///
/// No build fills a stage for this long, so an older one is a crashed build's.
const LEFTOVER_AGE: std::time::Duration = std::time::Duration::from_hours(24);

/// The most entries a prune lists under the shared root.
const PRUNE_CAP: u32 = 4096;

/// The domain tag opening a shared directory's key input.
const SHARED_KEY_TAG: &[u8] = b"ipe-shared-runtime\0";

/// Hex digits of a shared directory's key.
const SHARED_KEY_HEX: usize = 32;

/// Whether an emit links the shared runtime directory rather than a bundle
/// beside its crate.
///
/// Only a linked development build of the developer's own output directory
/// does: a release or gate build ships or judges a self-contained crate, a
/// scratch build (`ipe test`) is private to one run, a vendored emit carries
/// the runtime in its own tree, and a build that states no intent is a
/// release build.
#[must_use]
pub const fn admits(
    origin: RuntimeOrigin,
    intent: BuildIntent,
    role: BundleRole,
    emit: RuntimeEmit,
) -> bool {
    let developer = match origin {
        RuntimeOrigin::Developer => true,
        RuntimeOrigin::Gate | RuntimeOrigin::Release => false,
    };
    let development = match intent {
        BuildIntent::Development => true,
        BuildIntent::Release => false,
    };
    let own_output = match role {
        BundleRole::Out => true,
        BundleRole::Scratch => false,
    };
    let linked = match emit {
        RuntimeEmit::Linked => true,
        RuntimeEmit::Vendored => false,
    };
    developer && development && own_output && linked
}

/// A shared runtime directory proven private and holding exactly one bundle.
///
/// The only constructor is [`SharedRuntimeDir::prove_or_build`].
#[derive(Debug)]
pub struct SharedRuntimeDir {
    /// The directory, as the emitted manifest names it.
    path: TomlPath,
}

/// Why no shared runtime directory could be proven; the build then bundles
/// the runtime beside its crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SharedRefusal {
    /// `IPE_HOME` is not absolute UTF-8, so no manifest can name it exactly.
    UnnamablePath,
    /// A directory on the way to the shared root, the root, or a directory
    /// under it could be written or replaced by another user.
    NotPrivate,
    /// A bundle path is not a plain relative path.
    BundlePath,
    /// The directory the race winner left differs from the bundle.
    Mismatch,
    /// A filesystem step failed with this kind.
    Io(std::io::ErrorKind),
}

impl From<std::io::Error> for SharedRefusal {
    fn from(error: std::io::Error) -> Self {
        Self::Io(error.kind())
    }
}

impl SharedRuntimeDir {
    /// The directory, as the emitted manifest names it.
    #[must_use]
    pub const fn path(&self) -> &TomlPath {
        &self.path
    }

    /// Prove the shared directory of `bundle` under `ipe_home`, building it
    /// first when it is absent or differs from `bundle`.
    ///
    /// The caller has already refused a bundle whose Rust text does not lex;
    /// nothing is written before this call.
    ///
    /// # Errors
    /// A [`SharedRefusal`] when the directory cannot be proven private and
    /// exact; nothing under `ipe_home` is then linked.
    pub fn prove_or_build(bundle: &BundledRuntime, ipe_home: &Path) -> Result<Self, SharedRefusal> {
        Self::prove_or_build_with(bundle, ipe_home, || {})
    }

    /// [`Self::prove_or_build`], calling `before_rename` once a stage is
    /// filled and before it is renamed into place.
    fn prove_or_build_with(
        bundle: &BundledRuntime,
        ipe_home: &Path,
        before_rename: impl FnOnce(),
    ) -> Result<Self, SharedRefusal> {
        let files = bundle.files();
        let root_path = ipe_home.join(SHARED_ROOT);
        let name = shared_name(files);
        let final_path = root_path.join(&name);
        let path = TomlPath::absolute(&final_path).ok_or(SharedRefusal::UnnamablePath)?;
        let root = private_root(&root_path)?;
        let entry = EntryName::new(std::ffi::OsStr::new(&name)).ok_or(SharedRefusal::BundlePath)?;
        let proven = match verify(&root, &entry, files)? {
            Verdict::Exact => Self { path },
            Verdict::Absent => build(&root, &root_path, &entry, files, path, before_rename)?,
            Verdict::Differs => {
                set_aside(&root_path, &final_path)?;
                build(&root, &root_path, &entry, files, path, before_rename)?
            }
        };
        mark_used(&root, &entry);
        prune(&root_path, &name, std::time::SystemTime::now());
        Ok(proven)
    }
}

/// What a read of the shared directory found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// No entry of that name.
    Absent,
    /// A private directory holding exactly the bundle.
    Exact,
    /// An entry that is not a private directory holding exactly the bundle.
    Differs,
}

/// The name of the shared directory of `files`: `shared-<k>`.
///
/// `k` is the first 32 hex digits of a length-framed SHA-256 over every
/// stamped file, so two bundles that differ in any byte, the stamped manifest
/// included, never share a name.
fn shared_name(files: &BTreeMap<PathBuf, String>) -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha256::new();
    hasher.update(SHARED_KEY_TAG);
    for (rel, text) in files {
        let spelled = digest_path(rel);
        for part in [spelled.as_bytes(), text.as_bytes()] {
            hasher.update(u64::try_from(part.len()).unwrap_or(u64::MAX).to_le_bytes());
            hasher.update(part);
        }
    }
    let digest = hex::encode(hasher.finalize());
    let key = digest.get(..SHARED_KEY_HEX).unwrap_or(digest.as_str());
    format!("{SHARED_PREFIX}{key}")
}

/// The shared root `path`, proven at every level and created owner-only where
/// absent, then opened and proven an [`is_private_root`].
///
/// [`ProvenDir::create`] walks from the filesystem root, so no other user can
/// write or replace any directory on the way: cargo, which later reads the
/// shared source by path, reaches the bytes this process proved. A host without
/// file ownership refuses the walk before creating anything.
///
/// # Errors
/// [`SharedRefusal::NotPrivate`] when another user could write or replace a
/// level; [`SharedRefusal::Io`] when the root cannot be proven, created or
/// opened.
fn private_root(path: &Path) -> Result<HeldDir, SharedRefusal> {
    ProvenDir::create(path).map_err(unproven)?;
    let root = HeldDir::open_root(path).map_err(|refusal| SharedRefusal::Io(refusal.kind()))?;
    let kind = ipe_fs_open::kind_of_file(root.handle())
        .map_err(|refusal| SharedRefusal::Io(refusal.kind()))?;
    if is_private_root(kind, Access::of(&root.handle().metadata()?)) {
        Ok(root)
    } else {
        Err(SharedRefusal::NotPrivate)
    }
}

/// The refusal a failed walk to the shared root stands for.
fn unproven(refusal: ProvenDirError) -> SharedRefusal {
    match refusal {
        ProvenDirError::Untrusted { .. }
        | ProvenDirError::UntrustedLink(_)
        | ProvenDirError::SymlinkLeaf(_) => SharedRefusal::NotPrivate,
        other @ (ProvenDirError::Unsupported
        | ProvenDirError::NotAbsolute(_)
        | ProvenDirError::Absent(_)
        | ProvenDirError::NotADirectory(_)
        | ProvenDirError::TooManyLinks(_)
        | ProvenDirError::TooDeep(_)
        | ProvenDirError::NotRegularFile(_)
        | ProvenDirError::Io { .. }) => SharedRefusal::Io(other.into_io().kind()),
    }
}

/// Read the entry `name` of `root` back against `files`, never following a link.
///
/// # Errors
/// [`SharedRefusal::Io`] when the entry's kind cannot be read.
fn verify(
    root: &HeldDir,
    name: &EntryName,
    files: &BTreeMap<PathBuf, String>,
) -> Result<Verdict, SharedRefusal> {
    match root
        .kind_of(name)
        .map_err(|refusal| SharedRefusal::Io(refusal.kind()))?
    {
        None => Ok(Verdict::Absent),
        Some(FileKind::Dir) => Ok(verify_dir(root, name, files)),
        Some(
            FileKind::Regular
            | FileKind::Symlink
            | FileKind::Fifo
            | FileKind::Socket
            | FileKind::Device
            | FileKind::Other,
        ) => Ok(Verdict::Differs),
    }
}

/// Whether the directory `name` of `root` is the user's private directory
/// holding exactly `files`.
///
/// A capture skips the [`SKIPPED_ROOT_DIRS`], which no bundle holds, so any
/// entry of those names is a difference too. Any failure to open, stat or
/// capture it is a difference: the directory is replaced, never linked.
fn verify_dir(root: &HeldDir, name: &EntryName, files: &BTreeMap<PathBuf, String>) -> Verdict {
    let Ok(held) = root.child_dir(name) else {
        return Verdict::Differs;
    };
    let private = held
        .handle()
        .metadata()
        .is_ok_and(|meta| is_private_dir(FileKind::Dir, Access::of(&meta)));
    let uncaptured = SKIPPED_ROOT_DIRS.iter().any(|skipped| {
        EntryName::new(std::ffi::OsStr::new(skipped))
            .is_none_or(|entry| !matches!(held.kind_of(&entry), Ok(None)))
    });
    if private && !uncaptured && capture_tree(&held).is_ok_and(|captured| captured == *files) {
        Verdict::Exact
    } else {
        Verdict::Differs
    }
}

/// Fill a fresh stage under `root_path` with `files`, then rename it onto the
/// absent entry `name`.
///
/// A rename that loses a race to another build leaves the winner's directory
/// in place, which is read back and accepted only when exact.
///
/// # Errors
/// [`SharedRefusal::BundlePath`] for a bundle path that is not plain and
/// relative; [`SharedRefusal::Mismatch`] when the race winner's directory
/// differs; [`SharedRefusal::Io`] on a filesystem failure. The stage is
/// removed on every error.
fn build(
    root: &HeldDir,
    root_path: &Path,
    name: &EntryName,
    files: &BTreeMap<PathBuf, String>,
    path: TomlPath,
    before_rename: impl FnOnce(),
) -> Result<SharedRuntimeDir, SharedRefusal> {
    let stage = root_path.join(nonce_name(STAGE_PREFIX));
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    builder.create(&stage)?;
    let outcome = fill(&stage, files).and_then(|()| {
        before_rename();
        match std::fs::rename(&stage, root_path.join(name.as_os_str())) {
            Ok(()) => Ok(true),
            Err(e) if lost_race(&e) => Ok(false),
            Err(e) => Err(SharedRefusal::from(e)),
        }
    });
    let renamed = match outcome {
        Ok(renamed) => renamed,
        Err(refusal) => {
            discard(&stage);
            return Err(refusal);
        }
    };
    if !renamed {
        discard(&stage);
    }
    match verify(root, name, files)? {
        Verdict::Exact => Ok(SharedRuntimeDir { path }),
        Verdict::Absent | Verdict::Differs => Err(SharedRefusal::Mismatch),
    }
}

/// Whether a rename failed because another build already put the entry in place.
fn lost_race(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::AlreadyExists
            | std::io::ErrorKind::DirectoryNotEmpty
            | std::io::ErrorKind::PermissionDenied
    )
}

/// Write every file of `files` under the empty directory `stage`, each created new.
///
/// # Errors
/// [`SharedRefusal::BundlePath`] for a path with any component other than a
/// plain name; [`SharedRefusal::Io`] on a filesystem failure.
fn fill(stage: &Path, files: &BTreeMap<PathBuf, String>) -> Result<(), SharedRefusal> {
    use std::io::Write as _;
    for (rel, text) in files {
        let plain = rel.components().next().is_some()
            && rel
                .components()
                .all(|part| matches!(part, Component::Normal(_)));
        if !plain {
            return Err(SharedRefusal::BundlePath);
        }
        let target = stage.join(rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(&target)?;
        file.write_all(text.as_bytes())?;
    }
    Ok(())
}

/// Rename the entry `path` aside under `root_path` and remove it.
///
/// A removal that fails leaves the set-aside entry for a later prune; the
/// name is free either way.
///
/// # Errors
/// [`SharedRefusal::Io`] when the rename fails for another reason than the
/// entry having vanished.
fn set_aside(root_path: &Path, path: &Path) -> Result<(), SharedRefusal> {
    let aside = root_path.join(nonce_name(STALE_PREFIX));
    match std::fs::rename(path, &aside) {
        Ok(()) => {
            discard(&aside);
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SharedRefusal::from(e)),
    }
}

/// Remove the stage or set-aside entry `path`, which no build links.
///
/// Best effort: a removal that fails leaves the entry under its stage or stale
/// name, which a later [`prune`] removes once it is [`LEFTOVER_AGE`] old.
fn discard(path: &Path) {
    let removed = match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => std::fs::remove_dir_all(path),
        Ok(_) => std::fs::remove_file(path),
        Err(e) => Err(e),
    };
    drop(removed);
}

/// A name under the shared root no other live build picks: `prefix`, the
/// process id, a per-process counter and the current time.
///
/// Every use creates or renames onto it exclusively, so a clash is a refusal,
/// never a shared entry.
fn nonce_name(prefix: &str) -> String {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let count = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    format!("{prefix}{}-{count}-{nanos}", std::process::id())
}

/// Record a use of the directory `name` of `root` as its modification time,
/// the last use [`prune`] judges.
///
/// Best effort: a time that cannot be set only lets the directory age
/// sooner, and a pruned directory is rebuilt by the next build that needs it.
fn mark_used(root: &HeldDir, name: &EntryName) {
    if let Ok(held) = root.child_dir(name) {
        drop(held.handle().set_modified(std::time::SystemTime::now()));
    }
}

/// Remove, under the shared root `root_path`, every shared directory but
/// `keep` unused for [`SHARED_RETENTION`] and every stage or set-aside entry
/// older than [`LEFTOVER_AGE`], judged at `now`.
///
/// Only entries carrying one of this module's prefixes, of kind directory,
/// that the effective user owns are judged; another user's entry, another
/// name and a link are never touched. A root holding more than [`PRUNE_CAP`]
/// entries is not walked. Best effort: an entry that cannot be read or removed
/// is left for a later prune and never stops the build.
fn prune(root_path: &Path, keep: &str, now: std::time::SystemTime) {
    let Some(cap) = EntryCap::new(PRUNE_CAP) else {
        return;
    };
    let Ok(entries) = HeldDir::open_root(root_path).and_then(|root| root.entries(cap)) else {
        return;
    };
    for (name, kind) in entries {
        let Some(spelled) = name.as_os_str().to_str() else {
            continue;
        };
        let age = if spelled.starts_with(SHARED_PREFIX) {
            SHARED_RETENTION
        } else if spelled.starts_with(STAGE_PREFIX) || spelled.starts_with(STALE_PREFIX) {
            LEFTOVER_AGE
        } else {
            continue;
        };
        if spelled == keep || kind != FileKind::Dir {
            continue;
        }
        let path = root_path.join(spelled);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        let stale = meta
            .modified()
            .ok()
            .and_then(|at| now.duration_since(at).ok())
            .is_some_and(|elapsed| elapsed > age);
        if stale && is_prunable(kind, Access::of(&meta)) {
            discard(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exactly one combination of origin, intent, role and emit links the
    /// shared directory; every other one bundles.
    #[test]
    fn only_a_linked_development_build_of_its_own_output_shares() {
        let origins = [
            RuntimeOrigin::Developer,
            RuntimeOrigin::Gate,
            RuntimeOrigin::Release,
        ];
        let intents = [BuildIntent::Development, BuildIntent::Release];
        let roles = [BundleRole::Out, BundleRole::Scratch];
        let emits = [RuntimeEmit::Linked, RuntimeEmit::Vendored];
        let mut shared = Vec::new();
        for origin in origins {
            for intent in intents {
                for role in roles {
                    for emit in emits {
                        if admits(origin, intent, role, emit) {
                            shared.push((origin, intent, role, emit));
                        }
                    }
                }
            }
        }
        assert_eq!(
            shared,
            [(
                RuntimeOrigin::Developer,
                BuildIntent::Development,
                BundleRole::Out,
                RuntimeEmit::Linked,
            )]
        );
        assert!(
            !admits(
                RuntimeOrigin::default(),
                BuildIntent::default(),
                BundleRole::Out,
                RuntimeEmit::Linked,
            ),
            "a build that states no intent bundles"
        );
    }

    /// A fresh `IPE_HOME` under the test temp root, named by `name`.
    fn fresh_home(name: &str) -> PathBuf {
        let home = ipe_test_temp::temp_root()
            .join(format!("ipe_shared_runtime_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(&home).expect("create home");
        home
    }

    /// A small bundle of two files, its manifest text `manifest`.
    fn bundle(manifest: &str) -> BundledRuntime {
        let mut files = BTreeMap::new();
        files.insert(PathBuf::from("Cargo.toml"), manifest.to_owned());
        files.insert(PathBuf::from("src/mod.rs"), "pub fn f() {}\n".to_owned());
        BundledRuntime {
            files,
            digest: super::super::RuntimeDigest([0; 16]),
        }
    }

    /// The directory a proven `dir` names.
    #[cfg(unix)]
    fn on_disk(dir: &SharedRuntimeDir) -> PathBuf {
        PathBuf::from(dir.path().as_str())
    }

    #[cfg(unix)]
    #[test]
    fn an_absent_directory_is_built_and_then_proven_in_place() {
        let home = fresh_home("absent");
        let bundle = bundle("[package]\nname = \"a\"\n");
        let first = SharedRuntimeDir::prove_or_build(&bundle, &home).expect("built");
        let dir = on_disk(&first);
        assert!(dir.starts_with(home.join(SHARED_ROOT)), "{}", dir.display());
        assert_eq!(
            std::fs::read_to_string(dir.join("src/mod.rs")).expect("read"),
            "pub fn f() {}\n"
        );
        let second = SharedRuntimeDir::prove_or_build(&bundle, &home).expect("proven");
        assert_eq!(first.path(), second.path());
        let _ = std::fs::remove_dir_all(&home);
    }

    #[cfg(unix)]
    #[test]
    fn two_bundles_differing_in_one_byte_never_share_a_directory() {
        let home = fresh_home("distinct");
        let one = SharedRuntimeDir::prove_or_build(&bundle("a"), &home).expect("one");
        let two = SharedRuntimeDir::prove_or_build(&bundle("b"), &home).expect("two");
        assert_ne!(one.path(), two.path());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A shared file whose bytes changed, its mtime kept, is caught by the
    /// byte comparison and the directory is rebuilt from the bundle.
    #[cfg(unix)]
    #[test]
    fn a_flipped_byte_with_its_mtime_kept_is_replaced() {
        let home = fresh_home("flip");
        let bundle = bundle("[package]\n");
        let dir = on_disk(&SharedRuntimeDir::prove_or_build(&bundle, &home).expect("built"));
        let file = dir.join("src/mod.rs");
        let kept = std::fs::metadata(&file)
            .and_then(|meta| meta.modified())
            .expect("mtime");
        std::fs::write(&file, "pub fn g() {}\n").expect("flip");
        std::fs::File::options()
            .write(true)
            .open(&file)
            .and_then(|handle| handle.set_modified(kept))
            .expect("keep mtime");
        SharedRuntimeDir::prove_or_build(&bundle, &home).expect("rebuilt");
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "pub fn f() {}\n",
            "the flipped file is replaced by the bundle's bytes"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A file planted in the shared directory is a difference: the directory
    /// is rebuilt without it.
    #[cfg(unix)]
    #[test]
    fn a_planted_file_is_a_difference() {
        let home = fresh_home("planted");
        let bundle = bundle("[package]\n");
        let dir = on_disk(&SharedRuntimeDir::prove_or_build(&bundle, &home).expect("built"));
        std::fs::write(dir.join("build.rs"), "fn main() {}\n").expect("plant");
        SharedRuntimeDir::prove_or_build(&bundle, &home).expect("rebuilt");
        assert!(
            !dir.join("build.rs").exists(),
            "the planted build script is gone"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    /// An entry under a name the capture skips (`tests/`, `target/`) is a
    /// difference, never a directory proven exact around it.
    #[cfg(unix)]
    #[test]
    fn an_entry_the_capture_skips_is_a_difference() {
        for skipped in SKIPPED_ROOT_DIRS {
            let home = fresh_home(&format!("skipped_{skipped}"));
            let bundle = bundle("[package]\n");
            let dir = on_disk(&SharedRuntimeDir::prove_or_build(&bundle, &home).expect("built"));
            std::fs::create_dir_all(dir.join(skipped)).expect("plant the directory");
            std::fs::write(dir.join(skipped).join("planted.rs"), "fn f() {}\n").expect("plant");
            SharedRuntimeDir::prove_or_build(&bundle, &home).expect("rebuilt");
            assert!(
                !dir.join(skipped).exists(),
                "the planted {skipped}/ survives a proof"
            );
            let _ = std::fs::remove_dir_all(&home);
        }
    }

    /// A shared root another user could write is refused, never built in.
    #[cfg(unix)]
    #[test]
    fn a_group_writable_root_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let home = fresh_home("root_mode");
        let root = home.join(SHARED_ROOT);
        std::fs::create_dir_all(&root).expect("root");
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        let refused = SharedRuntimeDir::prove_or_build(&bundle("x"), &home);
        assert_eq!(refused.map(|dir| dir.path), Err(SharedRefusal::NotPrivate));
        let entries = std::fs::read_dir(&root).expect("list").count();
        assert_eq!(entries, 0, "nothing is written under a refused root");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// An `IPE_HOME` under a directory every user may write is refused at that
    /// ancestor, before anything is created under it; with the sticky bit,
    /// which bars others from replacing an entry, the same path is accepted.
    #[cfg(unix)]
    #[test]
    fn a_home_under_a_world_writable_ancestor_is_refused() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = fresh_home("hostile_ancestor");
        let open = base.join("open");
        std::fs::create_dir_all(&open).expect("ancestor");
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        let home = open.join("ipe-home");
        let refused = SharedRuntimeDir::prove_or_build(&bundle("x"), &home);
        assert_eq!(refused.map(|dir| dir.path), Err(SharedRefusal::NotPrivate));
        assert!(
            !home.exists(),
            "nothing is created under a refused ancestor"
        );
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o1777)).expect("chmod");
        let dir = SharedRuntimeDir::prove_or_build(&bundle("x"), &home)
            .expect("a sticky ancestor is accepted");
        assert!(on_disk(&dir).starts_with(&home));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A host without file ownership cannot prove a directory: nothing is
    /// created under `IPE_HOME`, and the caller bundles the runtime.
    #[cfg(not(unix))]
    #[test]
    fn a_host_without_ownership_never_shares_the_runtime() {
        let home = fresh_home("unprovable");
        let refused = SharedRuntimeDir::prove_or_build(&bundle("x"), &home);
        assert_eq!(
            refused.map(|dir| dir.path),
            Err(SharedRefusal::Io(std::io::ErrorKind::Unsupported))
        );
        assert!(
            !home.join(SHARED_ROOT).exists(),
            "nothing is created on refusal"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A key entry that is a link is replaced by a built directory, never
    /// followed: the link is removed and its target left as it is.
    #[cfg(unix)]
    #[test]
    fn a_link_at_the_key_is_replaced_never_followed() {
        let home = fresh_home("key_link");
        let bundle = bundle("[package]\n");
        let dir = on_disk(&SharedRuntimeDir::prove_or_build(&bundle, &home).expect("built"));
        let elsewhere = home.join("elsewhere");
        std::fs::rename(&dir, &elsewhere).expect("move away");
        std::os::unix::fs::symlink(&elsewhere, &dir).expect("link");
        SharedRuntimeDir::prove_or_build(&bundle, &home).expect("rebuilt");
        let meta = std::fs::symlink_metadata(&dir).expect("stat");
        assert!(meta.is_dir(), "the link is replaced by a real directory");
        assert!(
            elsewhere.join("src/mod.rs").is_file(),
            "the target is untouched"
        );
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A key directory others may enter is replaced by a private one.
    #[cfg(unix)]
    #[test]
    fn an_open_key_directory_is_replaced() {
        use std::os::unix::fs::PermissionsExt as _;
        let home = fresh_home("key_mode");
        let bundle = bundle("[package]\n");
        let dir = on_disk(&SharedRuntimeDir::prove_or_build(&bundle, &home).expect("built"));
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        SharedRuntimeDir::prove_or_build(&bundle, &home).expect("rebuilt");
        let mode = std::fs::metadata(&dir).expect("stat").permissions().mode();
        assert_eq!(mode & 0o077, 0, "the replacement is owner-only: {mode:o}");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// An `IPE_HOME` holding a quote and a backslash names its directory
    /// exactly; the manifest escapes it.
    #[cfg(unix)]
    #[test]
    fn a_home_with_toml_metacharacters_names_the_right_directory() {
        let home = fresh_home("meta").join("q\"uo\\te");
        std::fs::create_dir_all(&home).expect("home");
        let dir = SharedRuntimeDir::prove_or_build(&bundle("m"), &home).expect("built");
        assert!(on_disk(&dir).starts_with(&home));
        assert!(on_disk(&dir).join("Cargo.toml").is_file());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A non-UTF-8 `IPE_HOME` has no exact manifest spelling: refused before
    /// anything is written.
    #[cfg(unix)]
    #[test]
    fn a_non_utf8_home_is_refused_before_any_write() {
        use std::os::unix::ffi::OsStrExt as _;
        let base = fresh_home("non_utf8");
        let home = base.join(std::ffi::OsStr::from_bytes(b"h\xff"));
        let refused = SharedRuntimeDir::prove_or_build(&bundle("n"), &home);
        assert_eq!(
            refused.map(|dir| dir.path),
            Err(SharedRefusal::UnnamablePath)
        );
        assert!(!home.exists(), "nothing is created for an unnamable home");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// A bundle path that climbs out of the stage is refused and the stage removed.
    #[cfg(unix)]
    #[test]
    fn a_climbing_bundle_path_is_refused() {
        let home = fresh_home("climb");
        let mut files = BTreeMap::new();
        files.insert(PathBuf::from("../escape.rs"), String::new());
        let bundle = BundledRuntime {
            files,
            digest: super::super::RuntimeDigest([0; 16]),
        };
        let refused = SharedRuntimeDir::prove_or_build(&bundle, &home);
        assert_eq!(refused.map(|dir| dir.path), Err(SharedRefusal::BundlePath));
        assert!(!home.join("escape.rs").exists());
        let left = std::fs::read_dir(home.join(SHARED_ROOT))
            .expect("list")
            .count();
        assert_eq!(left, 0, "the stage is removed");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// Two builds racing on one key both end with the same verified directory:
    /// the loser's rename fails onto the winner's, which it reads back.
    #[cfg(unix)]
    #[test]
    fn two_racing_builds_both_end_verified() {
        let home = fresh_home("race");
        let bundle = bundle("[package]\nname = \"race\"\n");
        let loser = SharedRuntimeDir::prove_or_build_with(&bundle, &home, || {
            SharedRuntimeDir::prove_or_build(&bundle, &home).expect("the winner builds");
        })
        .expect("the loser accepts the winner's directory");
        let again = SharedRuntimeDir::prove_or_build(&bundle, &home).expect("proven");
        assert_eq!(loser.path(), again.path());
        let left: Vec<_> = std::fs::read_dir(home.join(SHARED_ROOT))
            .expect("list")
            .filter_map(Result::ok)
            .map(|entry| entry.file_name())
            .collect();
        assert_eq!(left.len(), 1, "the loser's stage is removed: {left:?}");
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A race whose winner left different bytes is refused, never linked.
    #[cfg(unix)]
    #[test]
    fn a_race_winner_with_other_bytes_is_refused() {
        let home = fresh_home("race_other");
        let bundle = bundle("[package]\n");
        let root = home.join(SHARED_ROOT);
        let refused = SharedRuntimeDir::prove_or_build_with(&bundle, &home, || {
            let name = shared_name(bundle.files());
            let planted = root.join(name).join("src");
            std::fs::create_dir_all(&planted).expect("plant");
            std::fs::write(planted.join("mod.rs"), "planted").expect("plant file");
        });
        assert_eq!(refused.map(|dir| dir.path), Err(SharedRefusal::Mismatch));
        let _ = std::fs::remove_dir_all(&home);
    }

    /// The prune removes only this user's old entries carrying its own
    /// prefixes: a young sibling, another prefix and the kept key stay.
    #[cfg(unix)]
    #[test]
    fn the_prune_judges_only_its_own_old_entries() {
        let home = fresh_home("prune");
        let root = home.join(SHARED_ROOT);
        for name in [
            "shared-old",
            "shared-young",
            "shared-keep",
            ".stage-old",
            "other-old",
        ] {
            std::fs::create_dir_all(root.join(name)).expect("entry");
        }
        let old = std::time::SystemTime::now() - SHARED_RETENTION - LEFTOVER_AGE;
        for name in ["shared-old", "shared-keep", ".stage-old", "other-old"] {
            std::fs::File::open(root.join(name))
                .and_then(|dir| dir.set_modified(old))
                .expect("age");
        }
        prune(&root, "shared-keep", std::time::SystemTime::now());
        assert!(!root.join("shared-old").exists());
        assert!(!root.join(".stage-old").exists());
        assert!(root.join("shared-young").exists());
        assert!(root.join("shared-keep").exists());
        assert!(root.join("other-old").exists());
        let _ = std::fs::remove_dir_all(&home);
    }

    /// A link carrying the shared prefix is never followed by the prune.
    #[cfg(unix)]
    #[test]
    fn the_prune_never_follows_a_link() {
        let home = fresh_home("prune_link");
        let root = home.join(SHARED_ROOT);
        let victim = home.join("victim");
        std::fs::create_dir_all(&root).expect("root");
        std::fs::create_dir_all(&victim).expect("victim");
        std::fs::write(victim.join("keep"), "x").expect("file");
        std::os::unix::fs::symlink(&victim, root.join("shared-link")).expect("link");
        prune(
            &root,
            "none",
            std::time::SystemTime::now() + SHARED_RETENTION * 2,
        );
        assert!(
            victim.join("keep").exists(),
            "the link's target is untouched"
        );
        let _ = std::fs::remove_dir_all(&home);
    }
}
