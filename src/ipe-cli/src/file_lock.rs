//! Exclusive lock files: one implementation for every directory a command
//! must hold alone (the test target, the package cache).
//!
//! A lock file is opened without following a final link, created owner-only,
//! and proven on the opened handle to be a regular file of the effective user
//! that no other entry names, so a planted link or another user's file can
//! never be locked, stamped or truncated in its place.

use std::path::Path;

use crate::{CliError, PathRole};
use crate::target_dir::Access;

/// Poll `file`'s exclusive lock until it is held or `deadline` passes.
///
/// `Err(None)` is the deadline passing; `Err(Some(_))` a lock failure reported
/// against `role`, what the locked path is to the caller.
pub(crate) fn lock_until(
    file: &std::fs::File,
    path: &Path,
    role: PathRole,
    deadline: std::time::Instant,
) -> Result<(), Option<CliError>> {
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(()),
            Err(std::fs::TryLockError::WouldBlock) => {
                if std::time::Instant::now() >= deadline {
                    return Err(None);
                }
                std::thread::sleep(crate::cargo_step::BUILD_POLL);
            }
            Err(std::fs::TryLockError::Error(e)) => {
                return Err(Some(CliError::io(role, path, e)));
            }
        }
    }
}

/// Whether an open of a lock file may create it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockOpen {
    /// Open the file, creating it owner-only when absent.
    OpenOrCreate,
    /// Open the file only when it exists.
    Existing,
    /// Create the file owner-only, refusing one that exists.
    CreateNew,
}

/// Open the lock file at `path` as `how` says, never through a link, and prove
/// on the opened handle that it is a regular file of the effective user that
/// no other entry names.
///
/// # Errors
/// The open's I/O error (`NotFound` when `path`'s directory or, for
/// [`LockOpen::Existing`], the file is absent); `InvalidInput` for a
/// non-regular or hard-linked file; `PermissionDenied` for another user's.
pub(crate) fn open_lock_file(path: &Path, how: LockOpen) -> std::io::Result<std::fs::File> {
    let file = open_no_follow(path, how)?;
    let kind = ipe_fs_open::kind_of_file(&file).map_err(ipe_fs_open::OpenRefusal::into_io)?;
    let links = ipe_fs_open::link_count(&file).map_err(ipe_fs_open::OpenRefusal::into_io)?;
    judge_lock_file(kind, links, Access::of(&file.metadata()?))?;
    Ok(file)
}

/// Admit an opened lock file only when it is a regular file of the effective
/// user that no other entry names.
///
/// # Errors
/// `InvalidInput` for a non-regular or hard-linked file; `PermissionDenied`
/// for another user's.
fn judge_lock_file(kind: ipe_fs_open::FileKind, links: u64, access: Access) -> std::io::Result<()> {
    if kind != ipe_fs_open::FileKind::Regular || links != 1 {
        return Err(std::io::ErrorKind::InvalidInput.into());
    }
    if !access.owned() {
        return Err(std::io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

/// Open `path` to read and write as `how` says, creating owner-only, never
/// following a final link.
#[cfg(unix)]
fn open_no_follow(path: &Path, how: LockOpen) -> std::io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags};
    let create = match how {
        LockOpen::OpenOrCreate => OFlags::CREATE,
        LockOpen::Existing => OFlags::empty(),
        LockOpen::CreateNew => OFlags::CREATE | OFlags::EXCL,
    };
    let flags = OFlags::RDWR | OFlags::NOFOLLOW | OFlags::CLOEXEC | create;
    let fd = rustix::fs::open(path, flags, Mode::RUSR | Mode::WUSR)?;
    Ok(std::fs::File::from(fd))
}

/// `FILE_FLAG_OPEN_REPARSE_POINT`: open a reparse point as itself, never its target.
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Open `path` to read and write as `how` says, never following a final reparse point.
#[cfg(windows)]
fn open_no_follow(path: &Path, how: LockOpen) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt as _;
    let mut options = std::fs::OpenOptions::new();
    options
        .read(true)
        .write(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    match how {
        LockOpen::OpenOrCreate => {
            options.create(true).truncate(false);
        }
        LockOpen::Existing => {}
        LockOpen::CreateNew => {
            options.create_new(true);
        }
    }
    options.open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(tag: &str) -> std::path::PathBuf {
        let base = ipe_test_temp::temp_root().join(format!(
            "ipe-file-lock-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("create the lock dir");
        base
    }

    /// A fresh lock file is created owner-only and is admitted: the positive control.
    #[cfg(unix)]
    #[test]
    fn a_fresh_lock_file_is_created_owner_only_and_admitted() {
        use std::os::unix::fs::PermissionsExt as _;
        let base = temp("fresh");
        let path = base.join(".fetch.lock");
        let file = open_lock_file(&path, LockOpen::OpenOrCreate);
        let mode = std::fs::symlink_metadata(&path).map(|meta| meta.permissions().mode());
        let _ = std::fs::remove_dir_all(&base);
        assert!(file.is_ok(), "a fresh lock file is admitted: {file:?}");
        assert_eq!(mode.expect("lock file") & 0o077, 0);
    }

    /// A lock file another entry names is refused before any lock is taken.
    #[cfg(unix)]
    #[test]
    fn a_hard_linked_lock_file_is_refused() {
        let base = temp("hard");
        let victim = base.join("victim");
        std::fs::write(&victim, "kept").expect("victim");
        let path = base.join(".fetch.lock");
        std::fs::hard_link(&victim, &path).expect("planted link");
        let file = open_lock_file(&path, LockOpen::OpenOrCreate);
        let kept = std::fs::read_to_string(&victim);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(
            file.map(|_| ()).map_err(|e| e.kind()),
            Err(std::io::ErrorKind::InvalidInput)
        );
        assert_eq!(kept.expect("victim"), "kept");
    }

    /// A lock path that is a symlink is never followed.
    #[cfg(unix)]
    #[test]
    fn a_symlinked_lock_file_is_refused() {
        let base = temp("sym");
        let victim = base.join("victim");
        std::fs::write(&victim, "kept").expect("victim");
        let path = base.join(".fetch.lock");
        std::os::unix::fs::symlink(&victim, &path).expect("planted link");
        let file = open_lock_file(&path, LockOpen::OpenOrCreate);
        let _ = std::fs::remove_dir_all(&base);
        assert!(file.is_err(), "a symlinked lock file is refused: {file:?}");
    }

    /// Another user's lock file is refused; the effective user's is admitted.
    #[test]
    fn another_users_lock_file_is_refused() {
        let theirs = Access {
            owner: Some(1001),
            mode: Some(0o600),
            euid: Some(1000),
        };
        let ours = Access {
            owner: Some(1000),
            ..theirs
        };
        assert_eq!(
            judge_lock_file(ipe_fs_open::FileKind::Regular, 1, theirs).map_err(|e| e.kind()),
            Err(std::io::ErrorKind::PermissionDenied)
        );
        assert!(judge_lock_file(ipe_fs_open::FileKind::Regular, 1, ours).is_ok());
        assert_eq!(
            judge_lock_file(ipe_fs_open::FileKind::Regular, 2, ours).map_err(|e| e.kind()),
            Err(std::io::ErrorKind::InvalidInput)
        );
        assert_eq!(
            judge_lock_file(ipe_fs_open::FileKind::Dir, 1, ours).map_err(|e| e.kind()),
            Err(std::io::ErrorKind::InvalidInput)
        );
    }

    /// A lock held by another handle is refused once the deadline passes, and taken once freed.
    #[test]
    fn a_held_lock_times_out_and_a_freed_one_is_taken() {
        let base = temp("held");
        let path = base.join(".fetch.lock");
        let first = open_lock_file(&path, LockOpen::OpenOrCreate).expect("first open");
        first.try_lock().expect("first lock");
        let second = open_lock_file(&path, LockOpen::Existing).expect("second open");
        let busy = lock_until(&second, &path, PathRole::Cache, std::time::Instant::now());
        drop(first);
        let freed = lock_until(
            &second,
            &path,
            PathRole::Cache,
            std::time::Instant::now()
                .checked_add(std::time::Duration::from_secs(5))
                .expect("deadline"),
        );
        drop(second);
        let _ = std::fs::remove_dir_all(&base);
        assert!(matches!(busy, Err(None)), "a held lock times out: {busy:?}");
        assert!(freed.is_ok(), "a freed lock is taken: {freed:?}");
    }
}
