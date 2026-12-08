"""Refusal proofs for `manifest_checks.one_lock`."""

from __future__ import annotations

import os
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks.testkit import (
    _DEPENDABOT,
    _REG,
    _ROOT_LOCK,
    _lock,
    _write,
    check_one_lock_per_graph,
)


class TestOneLockPerGraph(unittest.TestCase):
    """Check 14: each dependency graph has one lock, and Dependabot updates it."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.repo = self._tmpdir.name
        self.root = os.path.join(self.repo, ".github")
        self.files: dict[str, str] = {"Cargo.lock": _ROOT_LOCK}
        self.dependabot = _DEPENDABOT % "directory: /"

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def run_check(self) -> list[str]:
        for rel, text in self.files.items():
            _write(os.path.join(self.repo, rel), text)
        if self.dependabot is not None:
            _write(os.path.join(self.root, "dependabot.yml"), self.dependabot)
        errors: list[str] = []
        check_one_lock_per_graph(errors, root=self.root, tracked=sorted(self.files))
        return errors

    def assertRefused(self, needle: str) -> None:
        errors = self.run_check()
        self.assertTrue(any(needle in e for e in errors), errors)

    def test_single_root_lock_passes(self) -> None:
        self.assertEqual(self.run_check(), [])

    def test_disjoint_nested_lock_passes(self) -> None:
        self.files["editors/ext/Cargo.lock"] = _lock(("ext", None), ("syn", _REG))
        self.dependabot = _DEPENDABOT % "directories: [/, /editors/ext]"
        self.assertEqual(self.run_check(), [])

    def test_nested_lock_sharing_a_path_package_is_refused(self) -> None:
        self.files["tools/panic-scan/Cargo.lock"] = _lock(("panic-scan", None), ("syn", _REG))
        self.assertRefused("tools/panic-scan/Cargo.lock resolves panic-scan")

    def test_dependabot_on_a_shared_lock_is_refused(self) -> None:
        self.files["tools/panic-scan/Cargo.lock"] = _lock(("panic-scan", None), ("syn", _REG))
        self.dependabot = _DEPENDABOT % "directories: [/, /tools/panic-scan]"
        self.assertRefused("a second lock over the root workspace graph")

    def test_dependabot_directory_without_a_lock_is_refused(self) -> None:
        self.dependabot = _DEPENDABOT % "directories: [/, /tools/panic-scan]"
        self.assertRefused("'/tools/panic-scan' holds no tracked Cargo.lock")

    def test_dependabot_glob_directory_is_refused(self) -> None:
        self.dependabot = _DEPENDABOT % "directories: [/, /tools/*]"
        self.assertRefused("is not a literal absolute path")

    def test_dependabot_relative_directory_is_refused(self) -> None:
        self.dependabot = _DEPENDABOT % "directories: [/, tools/x]"
        self.assertRefused("is not a literal absolute path")

    def test_dependabot_without_the_root_is_refused(self) -> None:
        self.files["editors/ext/Cargo.lock"] = _lock(("ext", None))
        self.dependabot = _DEPENDABOT % "directory: /editors/ext"
        self.assertRefused("proposes no cargo update for the root Cargo.lock")

    def test_dependabot_without_cargo_is_refused(self) -> None:
        self.dependabot = "version: 2\nupdates:\n  - package-ecosystem: github-actions\n    directory: /\n"
        self.assertRefused("proposes no cargo update for the root Cargo.lock")

    def test_dependabot_both_directory_forms_is_refused(self) -> None:
        self.dependabot = _DEPENDABOT % "directory: /\n    directories: [/]"
        self.assertRefused("needs exactly one of")

    def test_missing_dependabot_is_refused(self) -> None:
        self.dependabot = None
        self.assertRefused("dependabot.yml is missing")

    def test_untracked_root_lock_is_refused(self) -> None:
        del self.files["Cargo.lock"]
        self.assertRefused("the root Cargo.lock is not tracked")

    def test_unparseable_lock_is_refused(self) -> None:
        self.files["tools/x/Cargo.lock"] = "not a lock\n"
        self.assertRefused("tools/x/Cargo.lock: declares no [[package]]; refused")

    def test_package_without_a_name_is_refused(self) -> None:
        self.files["tools/x/Cargo.lock"] = "[[package]]\nversion = \"1\"\n"
        self.assertRefused("has no single name/source")

    def test_the_pre_fix_panic_scan_layout_is_refused(self) -> None:
        # The layout that let a tool-lock-only update drift the root lock.
        self.files["tools/panic-scan/Cargo.lock"] = _lock(
            ("panic-scan", None), ("proc-macro2", _REG), ("syn", _REG)
        )
        self.dependabot = _DEPENDABOT % "directories:\n      - /\n      - /tools/panic-scan"
        errors = self.run_check()
        self.assertTrue(any("resolves panic-scan" in e for e in errors), errors)
        self.assertTrue(any("second lock over the root workspace graph" in e for e in errors), errors)

    def test_live_repository_is_clean(self) -> None:
        errors: list[str] = []
        check_one_lock_per_graph(errors)
        self.assertEqual(errors, [])
