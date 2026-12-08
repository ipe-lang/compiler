#!/usr/bin/env python3
"""Refuses every tracked file that still spells the repository's retired slug.

The repository lives at `ipe-lang/compiler`. Every in-binary URL derives from
the Rust SSOT (`ipe_diagnostics::REPO_URL`), but a shell script, an editor
manifest, a doc or an example cannot import it and spells the URL by hand.
This scan reads the bytes of every tracked file (`git ls-files -z`), so a
non-UTF-8 file is scanned rather than skipped, and fails on each line that
carries the retired, redirect-only slug.

Only the root `CHANGELOG.md` is exempt: it is release history and keeps the
slug each past release was cut under. Goldens are not exempt; they regenerate
from the SSOT.

Exit 0 = clean, 1 = a file carries the slug, 2 = the tracked set could not be
listed (git failed, or listed nothing) or a tracked file could not be read.
"""

from __future__ import annotations

import os
import subprocess
import sys
from collections.abc import Sequence

# Spelled in two halves so this file never carries the slug whole.
OLD_SLUG = b"arthurmaciel" + b"/ipe-lang"
EXEMPT = frozenset({"CHANGELOG.md"})


class ListingError(Exception):
    """The tracked set could not be listed or read; nothing is proven."""


def tracked_files(root: str) -> list[str]:
    """Every tracked path under `root`; a git failure or an empty listing is refused."""
    try:
        done = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=False)
    except OSError as err:
        raise ListingError(f"cannot run git: {err.strerror}") from None
    if done.returncode != 0:
        raise ListingError(f"git ls-files failed ({done.returncode}): {done.stderr.decode(errors='replace').strip()}")
    files = [p.decode("utf-8", errors="surrogateescape") for p in done.stdout.split(b"\0") if p]
    if not files:
        raise ListingError("git ls-files listed no tracked file; refusing to pass over an empty set")
    return files


def _content(root: str, rel: str) -> bytes:
    """The bytes git tracks for `rel`: a symlink's target text, else the file's bytes."""
    path = os.path.join(root, *rel.split("/"))
    try:
        if os.path.islink(path):
            return os.fsencode(os.readlink(path))
        with open(path, "rb") as fh:
            return fh.read()
    except OSError as err:
        raise ListingError(f"{rel}: unreadable ({err.strerror})") from None


def offenders(root: str, files: Sequence[str]) -> list[str]:
    """`path:line` for every line of a non-exempt tracked file carrying the slug."""
    found: list[str] = []
    for rel in files:
        if rel in EXEMPT:
            continue
        data = _content(root, rel)
        if OLD_SLUG not in data:
            continue
        for lineno, line in enumerate(data.split(b"\n"), 1):
            if OLD_SLUG in line:
                found.append(f"{rel}:{lineno}: {line.strip().decode('utf-8', errors='replace')}")
    return found


def toplevel(cwd: str) -> str:
    """The work tree's root, so the listing covers the whole tracked set from any directory."""
    try:
        done = subprocess.run(["git", "-C", cwd, "rev-parse", "--show-toplevel"], capture_output=True, check=False)
    except OSError as err:
        raise ListingError(f"cannot run git: {err.strerror}") from None
    root = done.stdout.decode("utf-8", errors="surrogateescape").strip()
    if done.returncode != 0 or not root:
        raise ListingError(f"not inside a git work tree ({done.returncode})")
    return root


def main(argv: Sequence[str], cwd: str = ".") -> int:
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        root = toplevel(cwd)
        found = offenders(root, tracked_files(root))
    except ListingError as err:
        print(f"repo slug drift: {err}", file=sys.stderr)
        return 2
    for line in found:
        print(f"repo slug drift: {line}", file=sys.stderr)
    if found:
        print(
            "These tracked files still carry the retired slug; point them at ipe-lang/compiler "
            "(regenerate goldens from the SSOT, never by hand).",
            file=sys.stderr,
        )
        return 1
    print("repo slug drift: no tracked file carries the retired slug")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
