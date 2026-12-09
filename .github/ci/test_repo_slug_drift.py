#!/usr/bin/env python3
"""Pins the refusals of `repo_slug_drift.py`: the slug in any tracked file, PROSE included, fails; only
the root changelog is exempt; a non-UTF-8 file is still scanned; an empty or failed listing proves nothing."""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import change_class  # noqa: E402
import repo_slug_drift as rsd  # noqa: E402

SLUG = rsd.OLD_SLUG
CLEAN = b"https://github.com/ipe-lang/compiler\n"


class Repo:
    """A scratch git repository holding `files`, all tracked."""

    def __init__(self, files: dict[str, bytes]) -> None:
        self._dir = tempfile.TemporaryDirectory(prefix="repo-slug-drift-")
        self.root = self._dir.name
        subprocess.run(["git", "init", "-q", self.root], check=True)
        for rel, data in files.items():
            path = os.path.join(self.root, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(data)
        if files:
            subprocess.run(["git", "-C", self.root, "add", "-f", "--", *files], check=True)

    def close(self) -> None:
        self._dir.cleanup()

    def run(self) -> int:
        with mock.patch("sys.stdout"), mock.patch("sys.stderr"):
            return rsd.main([], cwd=self.root)


def _prose_paths() -> list[str]:
    """One tracked-file shape per PROSE entry: a file entry as-is, a directory entry plus a page."""
    return [e + "x.md" if e.endswith("/") else e for e in change_class.prose_entries()]


class SlugDrift(unittest.TestCase):
    def _repo(self, files: dict[str, bytes]) -> Repo:
        repo = Repo(files)
        self.addCleanup(repo.close)
        return repo

    def test_clean_tree_passes(self) -> None:
        self.assertEqual(self._repo({"README.md": CLEAN}).run(), 0)

    def test_old_slug_in_prose_file_refused(self) -> None:
        paths = _prose_paths()
        self.assertTrue(paths)
        for rel in paths:
            repo = self._repo({"a.md": CLEAN, rel: b"see " + SLUG + b"\n"})
            self.assertEqual(repo.run(), 1, rel)
            self.assertEqual(rsd.offenders(repo.root, [rel]), [f"{rel}:1: see {SLUG.decode()}"], rel)

    def test_changelog_exempt_only(self) -> None:
        repo = self._repo({"CHANGELOG.md": SLUG + b"\n", "a.md": CLEAN})
        self.assertEqual(repo.run(), 0)
        for rel in ("docs/CHANGELOG.md", "CHANGELOG.md.bak", "changelog.md"):
            repo = self._repo({"CHANGELOG.md": SLUG + b"\n", rel: SLUG + b"\n"})
            self.assertEqual(repo.run(), 1, rel)

    def test_non_utf8_file_still_scanned(self) -> None:
        repo = self._repo({"blob.bin": b"\xff\xfe\x00" + SLUG + b"\xff\n"})
        self.assertEqual(repo.run(), 1)

    def test_slug_in_a_symlink_target_refused(self) -> None:
        repo = self._repo({"a.md": CLEAN})
        os.symlink(SLUG.decode(), os.path.join(repo.root, "link"))
        subprocess.run(["git", "-C", repo.root, "add", "link"], check=True)
        self.assertEqual(repo.run(), 1)

    def test_empty_listing_refused(self) -> None:
        self.assertEqual(self._repo({}).run(), 2)

    def test_git_failure_refused(self) -> None:
        with tempfile.TemporaryDirectory(prefix="not-a-repo-") as bare:
            with mock.patch("sys.stdout"), mock.patch("sys.stderr"):
                self.assertEqual(rsd.main([], cwd=bare), 2)
        failed = subprocess.CompletedProcess(args=[], returncode=128, stdout=b"", stderr=b"fatal")
        with mock.patch.object(rsd.subprocess, "run", return_value=failed):
            with self.assertRaises(rsd.ListingError):
                rsd.tracked_files(".")

    def test_an_unreadable_tracked_file_refused(self) -> None:
        repo = self._repo({"a.md": CLEAN})
        os.remove(os.path.join(repo.root, "a.md"))
        self.assertEqual(repo.run(), 2)

    def test_this_suite_and_the_scan_never_carry_the_slug_whole(self) -> None:
        here = os.path.dirname(os.path.abspath(__file__))
        for name in ("repo_slug_drift.py", "test_repo_slug_drift.py"):
            with open(os.path.join(here, name), "rb") as fh:
                self.assertNotIn(SLUG, fh.read(), name)


if __name__ == "__main__":
    unittest.main()
