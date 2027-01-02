#!/usr/bin/env python3
"""Bound the e2e shard's disk: a floor before the shard and a census after it.

`--disk-floor` exits non-zero unless the workspace and temp mounts each hold
`DISK_FLOOR_BYTES`, the sum of the named terms below, so a runner that cannot
hold the shard is a named refusal before any test runs.

`--floor-gib <job>` prints, in whole GiB rounded UP, the `FLOOR_TABLE` row for
`job` — the value `ci.yml` passes as `./.github/actions/free-disk-space`'s
`floor-gib` input before that job's own disk-hungry steps. The e2e row is the
post-unpack `DISK_FLOOR_BYTES` plus every measured byte the job writes between
the two checks (BUG-CLASS 8cc: the relation between the two ceilings is
stated and linted). A job with no measured peak has no row and frees
unconditionally. An unknown job name refuses (fail closed on absent, BUG-CLASS
3) instead of silently printing a default.

`--census <root>...` lists every cargo target directory (cargo writes
`CACHEDIR.TAG` at each target root) left under the roots, apart from the
declared shared target and the unpacked archive, prints the largest, and exits
non-zero on any leftover or on any part of a root it could not read. It reads
names only and never deletes.

`.github/ci/e2e_shard.py --lint` pins where the `e2e` job runs this and that
`TEST_THREADS` and `EXTRACT_DIR` here equal the shard's own.
"""

from __future__ import annotations

import contextlib
import os
import sys

# Equal to `.github/ci/e2e_shard.py` `TEST_THREADS` and `EXTRACT_DIR` (its
# `--lint` refuses a drift).
TEST_THREADS = 2
EXTRACT_DIR = "$RUNNER_TEMP/nextest-x"
# A shard's disk peak is bounded by terms that do not grow with its test count:
# the unpacked archive (already on disk when the floor is checked), the shared
# dependency tree (fixed by the emitted runtime's Cargo.lock), one app crate per
# test thread in the shared target, and one isolated cold tree at a time (the
# `e2e_support::target` lock). The floor is the sum of the terms still to be
# written when the shard starts, so a runner that cannot hold the shard is a
# named refusal before any test runs, not a runner death in the middle.
GIB = 1024**3
MIB = 1024**2
SHARED_DEP_TREE_BYTES = 6 * GIB  # a cold shared target: the runtime's full dependency tree
APP_CRATE_BYTES = 768 * MIB  # one emitted app crate's leaf artifacts in the shared target
ISOLATED_TREE_BYTES = 6 * GIB  # one isolated cold tree, at most one per runner
RESULTS_SLACK_BYTES = 1 * GIB  # JUnit, logs, scratch emitted sources
DISK_FLOOR_TERMS = (
    ("shared dependency tree", SHARED_DEP_TREE_BYTES),
    (f"{TEST_THREADS} test threads x one app crate", TEST_THREADS * APP_CRATE_BYTES),
    ("one isolated cold tree", ISOLATED_TREE_BYTES),
    ("results slack", RESULTS_SLACK_BYTES),
)
DISK_FLOOR_BYTES = sum(b for _, b in DISK_FLOOR_TERMS)
# The e2e job checks `./.github/actions/free-disk-space`'s floor BEFORE it
# downloads and unpacks the archive and restores its cache; `--disk-floor`
# checks DISK_FLOOR_BYTES only AFTER those writes. So the pre-download floor is
# the post-unpack floor plus every byte written between the two checks (8cc:
# the relation is "pre >= post + the writes between them", never "pre >=
# post"). Each term is a measured CI value plus 25% slack, rounded up, read
# from the merge-group run 46727111524 (e2e shards 3, 11 and 14): the unpacked
# archive is 9.6G in every shard (`du -sh "$RUNNER_TEMP/nextest-x"`, the
# shard's own disk report); the rust-cache restore (197 MB, then still
# carrying the oracle target), the apt cache restore (61 MB) and the webview
# and musl apt installs (261 MB + 4 MB) total under 1 GiB. The compressed
# archive (2,472,219,173 bytes, the download step's reported size) is deleted
# before `--disk-floor`, and while it coexists with the unpacked tree the
# DISK_FLOOR_BYTES headroom still holds it, so it adds no term.
UNPACKED_ARCHIVE_BYTES = 12 * GIB  # 9.6G measured + 25%
RESTORE_AND_APT_BYTES = 1 * GIB  # rust-cache restore + webview/musl apt
E2E_PRE_FLOOR_TERMS = (
    ("unpacked test archive", UNPACKED_ARCHIVE_BYTES),
    ("cache restore and apt installs", RESTORE_AND_APT_BYTES),
)
# One row per job that passes `--floor-gib <job>` to the free-disk action,
# and ONLY jobs whose peak is measured. A job with no measured peak has no row:
# it passes `floor-gib: unmeasured` and the action frees unconditionally (fail
# closed: no proof the runner holds the job means take the branch that frees).
FLOOR_TABLE = {
    "e2e": DISK_FLOOR_BYTES + sum(b for _, b in E2E_PRE_FLOOR_TERMS),
}
SHARED_TARGET_VAR = "IPE_ORACLE_SHARED_TARGET"
CENSUS_MAX_DEPTH = 16
CENSUS_MAX_ENTRIES = 2_000_000
CENSUS_TOP = 10
CACHEDIR_TAG = "CACHEDIR.TAG"


def free_bytes(path: str) -> int:
    """Return the bytes an unprivileged process may still write on `path`'s mount."""
    st = os.statvfs(path)
    return st.f_bavail * st.f_frsize


def disk_floor(paths: list[str], reader=free_bytes) -> int:
    """Exit 1 unless every path's mount has `DISK_FLOOR_BYTES` free."""
    terms = ", ".join(f"{name} {b}" for name, b in DISK_FLOOR_TERMS)
    failed = False
    for path in paths:
        try:
            free = reader(path)
        except OSError as exc:
            print(f"e2e disk floor: cannot read free space on {path}: {exc}", file=sys.stderr)
            failed = True
            continue
        if free < DISK_FLOOR_BYTES:
            print(
                f"e2e disk floor: {path} has {free} bytes free, below DISK_FLOOR_BYTES={DISK_FLOOR_BYTES} ({terms})",
                file=sys.stderr,
            )
            failed = True
        else:
            print(f"e2e disk floor: {path} has {free} bytes free (floor {DISK_FLOOR_BYTES}).")
    return 1 if failed else 0


def floor_gib(job: str, table: dict[str, int] | None = None) -> int:
    """Return `table`'s (default `FLOOR_TABLE`) row for `job`, in whole GiB
    rounded up. Raise `KeyError` for a job the table does not name — the
    caller refuses rather than guessing a default (fail closed on absent)."""
    table = FLOOR_TABLE if table is None else table
    floor_bytes = table[job]
    return -(-floor_bytes // GIB)  # ceil division: never round a floor down


def _excluded(path: str, excluded: set[str]) -> bool:
    real = os.path.realpath(path)
    return any(real == ex or real.startswith(ex + os.sep) for ex in excluded)


def foreign_sealed(path: str) -> bool:
    """Return whether nothing this user ran can have written under `path`: it is
    owned by another user (so this user cannot change its mode) and this user
    may not search it, so no entry below it is reachable by this user at all.

    Lacking write permission alone is not enough: a directory this user may
    search still reaches every child it already holds by name, and such a
    child may be writable. A system directory in a shared temp root
    (`systemd-private-*`, apt's `partial`) is one; a directory this user owns
    is never one, whatever its mode, since its owner could have written in it
    and then locked it.
    """
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if st.st_uid == os.geteuid():
        return False
    return not os.access(path, os.X_OK, follow_symlinks=False)


def census_walk(
    roots: list[str], excluded: list[str], sealed=foreign_sealed
) -> tuple[list[str], list[str]]:
    """Return every cargo target root (a directory holding `CACHEDIR.TAG`) under
    `roots` outside `excluded`, and every reason the walk is unproven.

    The walk never follows a symlink, reads names only, stops at
    `CENSUS_MAX_DEPTH` and `CENSUS_MAX_ENTRIES`, and reports a directory it
    cannot read or descend as unproven, never as clean, unless `sealed`
    (default `foreign_sealed`) proves nothing this user ran can be under it.
    """
    ex = {os.path.realpath(e) for e in excluded if e}
    found: list[str] = []
    unproven: list[str] = []
    seen = 0
    stack = [(r, 0) for r in roots if os.path.isdir(r) and not os.path.islink(r)]
    while stack:
        path, depth = stack.pop()
        if _excluded(path, ex):
            continue
        try:
            entries = list(os.scandir(path))
        except OSError as exc:
            if sealed(path):
                print(f"e2e census: {path}: another user's directory this user cannot search, skipped")
            else:
                unproven.append(f"{path}: unreadable ({exc.strerror})")
            continue
        seen += len(entries)
        if seen > CENSUS_MAX_ENTRIES:
            unproven.append(f"the walk passed {CENSUS_MAX_ENTRIES} entries")
            break
        if any(e.name == CACHEDIR_TAG for e in entries):
            found.append(path)
            continue
        for e in entries:
            if e.is_dir(follow_symlinks=False):
                if depth + 1 > CENSUS_MAX_DEPTH:
                    unproven.append(f"{e.path}: deeper than {CENSUS_MAX_DEPTH}")
                else:
                    stack.append((e.path, depth + 1))
    return sorted(found), unproven


def _tree_bytes(path: str) -> int:
    total = 0
    for dirpath, _, files in os.walk(path, followlinks=False):
        for name in files:
            with contextlib.suppress(OSError):
                total += os.lstat(os.path.join(dirpath, name)).st_size
    return total


def census(roots: list[str], env: dict[str, str]) -> int:
    """Exit 1 when a cargo target directory other than the shared target and the
    unpacked archive survives the shard, or the walk cannot prove there is none."""
    excluded = [env.get(SHARED_TARGET_VAR, "")]
    runner_temp = env.get("RUNNER_TEMP", "")
    if runner_temp:
        excluded.append(EXTRACT_DIR.replace("$RUNNER_TEMP", runner_temp))
    for root in roots:
        with contextlib.suppress(OSError):
            usage = os.statvfs(root)
            print(f"e2e census: {root}: {usage.f_bavail * usage.f_frsize} bytes free")
    found, unproven = census_walk(roots, excluded)
    sized = sorted(((_tree_bytes(p), p) for p in found), reverse=True)
    for size, path in sized[:CENSUS_TOP]:
        print(f"e2e census: leftover target {path} ({size} bytes)", file=sys.stderr)
    for why in unproven:
        print(f"e2e census: unproven: {why}", file=sys.stderr)
    if found or unproven:
        print(
            f"e2e census: {len(found)} cargo target(s) outlived their test; every test-spawned build "
            "takes its target from `e2e_support::target`, which removes it on drop",
            file=sys.stderr,
        )
        return 1
    print("e2e census: no test-spawned cargo target outlived its test.")
    return 0


def main(argv: list[str]) -> int:
    if argv == ["--disk-floor"]:
        return disk_floor([os.environ.get("GITHUB_WORKSPACE") or os.getcwd(), os.environ.get("TMPDIR") or "/tmp"])
    if len(argv) == 2 and argv[0] == "--floor-gib":
        try:
            print(floor_gib(argv[1]))
        except KeyError:
            print(f"e2e disk floor: no FLOOR_TABLE row for job {argv[1]!r} (have {sorted(FLOOR_TABLE)})", file=sys.stderr)
            return 1
        return 0
    if len(argv) >= 2 and argv[0] == "--census":
        return census(argv[1:], dict(os.environ))
    print("usage: e2e-disk.py --disk-floor | --floor-gib <job> | --census <root>...", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
