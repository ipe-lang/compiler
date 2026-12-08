"""Refusal proofs for `manifest_checks.release_feature`."""

from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
import release_build
from manifest_checks import release_feature
from manifest_checks.testkit import _RF_CLI, _RF_INSPECTOR, _RF_WS, _write


class TestReleaseFeatureLive(unittest.TestCase):
    """Check 30: each release feature is a bare name exactly one release
    package declares (cargo binds `ipe/<f>` to the dev edge keyed `ipe`)."""

    def errors(
        self, cli: str = _RF_CLI, ws: str = _RF_WS, feature: str | None = None, inspector: str = _RF_INSPECTOR
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as repo:
            _write(os.path.join(repo, "Cargo.toml"), ws)
            _write(os.path.join(repo, "cli", "Cargo.toml"), cli)
            _write(os.path.join(repo, "inspector", "Cargo.toml"), inspector)
            errors: list[str] = []
            with mock.patch.object(
                release_build,
                "RELEASE_FEATURE",
                release_build.RELEASE_FEATURE if feature is None else feature,
            ):
                release_feature.check_release_feature_live(errors, root=os.path.join(repo, ".github"))
            return errors

    def assertRefused(self, needle: str, **kw: str) -> None:
        errors = self.errors(**kw)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_passes(self) -> None:
        self.assertEqual(self.errors(), [])
        self.assertEqual(self.errors(feature="wasi_run,test-fixtures"), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        release_feature.check_release_feature_live(errors)
        self.assertEqual(errors, [])

    def test_package_qualified_spelling_is_refused(self) -> None:
        for feature in ("ipe/wasi_run", "ipe-ffi-inspector/wasi_run", "dep:wasmtime", "wasmtime?/std", "wasi_run,ipe/x"):
            with self.subTest(feature=feature):
                self.assertRefused("is not a bare feature name", feature=feature)

    def test_undeclared_feature_is_refused(self) -> None:
        self.assertRefused("declared by no release package", cli=_RF_CLI.replace("wasi_run = []\n", ""))

    def test_feature_two_release_packages_declare_is_refused(self) -> None:
        inspector = _RF_INSPECTOR + "[features]\nwasi_run = []\n"
        self.assertRefused("declared by ['ipe', 'ipe-ffi-inspector']", inspector=inspector)

    def test_empty_feature_set_is_refused(self) -> None:
        self.assertRefused("names no feature", feature="")

    def test_unreadable_or_glob_workspace_is_refused(self) -> None:
        self.assertRefused("is unreadable", ws="[workspace\n")
        self.assertRefused("is a glob", ws='[workspace]\nmembers = ["cli/*"]\n')
        self.assertRefused("no list of", ws="[workspace]\n")
        self.assertRefused("is no workspace member", ws='[workspace]\nmembers = ["inspector"]\n')
