"""Refusal proofs for `manifest_checks.scoped_coverage`."""

from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
import change_class
from manifest_checks import model
from manifest_checks.testkit import (
    _SC_FILES,
    _SC_SCOPE,
    _SC_WF,
    _load,
    _write,
    check_scoped_package_coverage,
)


class TestScopedPackageCoverage(unittest.TestCase):
    """Check 16: a path-scoped job's scope covers its packages' closure."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.files = dict(_SC_FILES)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, wf: str = _SC_WF, scope: tuple[str, ...] = _SC_SCOPE) -> list[str]:
        for rel, text in self.files.items():
            _write(os.path.join(self.repo, rel), text)
        _write(os.path.join(self.repo, ".github", "workflows", "ci.yml"), wf)
        errors: list[str] = []
        with mock.patch.dict(change_class.SCOPES, {"emit": scope}):
            check_scoped_package_coverage(_load(os.path.join(self.repo, ".github"), errors), errors, tracked=sorted(self.files))
        return errors

    def assertRefused(self, needle: str, **kw: object) -> None:
        errors = self.errors(**kw)  # type: ignore[arg-type]
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_covering_scope_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_repo_workflows_pass(self) -> None:
        errors: list[str] = []
        check_scoped_package_coverage(_load(model.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_uncovered_path_dependency_refused(self) -> None:
        self.assertRefused("src/dx/src/lib.rs", scope=("src/rt/**", "src/shared/**"))

    def test_uncovered_dev_dependency_refused(self) -> None:
        # Cargo.lock lists dev-dependencies too; a test build compiles them.
        self.assertRefused("src/dx/Cargo.toml", scope=("src/rt/**", "src/shared/**"))

    def test_uncovered_parent_literal_read_refused(self) -> None:
        self.assertRefused("src/shared/f.txt", scope=("src/rt/**", "src/dx/**"))

    def test_bare_ancestor_literal_is_not_a_read(self) -> None:
        # `"../.."` names no file; `src/other` stays out of the closure.
        self.assertEqual(self.errors(), [])

    def test_whole_workspace_selection_refused(self) -> None:
        self.assertRefused("selects the whole workspace", wf=_SC_WF.replace("-p rt", "--workspace"))

    def test_package_pattern_refused(self) -> None:
        self.assertRefused("cannot resolve", wf=_SC_WF.replace("-p rt", "-p 'r*'"))

    def test_every_package_spelling_is_read(self) -> None:
        for spec in ("--package rt", "--package=rt", "-prt", "-p=rt", "-p rt@0.1.0"):
            with self.subTest(spec=spec):
                self.assertRefused("src/dx/src/lib.rs", wf=_SC_WF.replace("-p rt", spec), scope=("src/rt/**", "src/shared/**"))

    def test_valued_global_flag_is_skipped(self) -> None:
        wf = _SC_WF.replace("cargo +nightly --locked test", "cargo --frozen --config k=v -Z x -q test")
        self.assertRefused("src/dx/src/lib.rs", wf=wf, scope=("src/rt/**", "src/shared/**"))

    def test_unknown_package_refused(self) -> None:
        self.assertRefused("not a path package", wf=_SC_WF.replace("-p rt", "-p nope"))

    def test_directory_selection_is_read(self) -> None:
        narrow = ("src/rt/**", "src/shared/**")
        for run in (
            "cargo -C src/rt test",
            "cargo test --manifest-path src/rt/Cargo.toml",
            "cd src/rt && cargo +nightly test",
            "cd src && cargo test --manifest-path rt/Cargo.toml",
        ):
            with self.subTest(run=run):
                self.assertRefused("src/dx/src/lib.rs", wf=_SC_WF.replace("cargo +nightly --locked test -p rt", run), scope=narrow)
        wd = _SC_WF.replace("      - run: cargo +nightly --locked test -p rt\n", "      - working-directory: src/rt\n        run: cargo test\n")
        self.assertRefused("src/dx/src/lib.rs", wf=wd, scope=narrow)

    def test_bare_root_or_bin_selection_refused(self) -> None:
        self.assertRefused("selects the whole workspace", wf=_SC_WF.replace(" -p rt", ""))
        self.assertRefused("by `--bin` alone", wf=_SC_WF.replace("-p rt", "--bin rt"))

    def test_unreadable_cargo_command_refused(self) -> None:
        self.assertRefused("is not one this check reads", wf=_SC_WF.replace("-p rt", "-p rt --frobnicate"))
        self.assertRefused("a cargo alias", wf=_SC_WF.replace("test -p rt", "tst -p rt"))

    def test_yaml_workflow_is_read(self) -> None:
        for rel, text in self.files.items():
            _write(os.path.join(self.repo, rel), text)
        _write(os.path.join(self.repo, ".github", "workflows", "extra.yaml"), _SC_WF.replace("-p rt", "--workspace"))
        errors = self.errors()
        self.assertTrue(any("extra.yaml" in e and "selects the whole workspace" in e for e in errors), errors)

    def test_registry_package_refused(self) -> None:
        self.assertRefused("not a path package", wf=_SC_WF.replace("-p rt", "-p serde"))

    def test_duplicate_manifest_name_refused(self) -> None:
        self.files["src/copy/Cargo.toml"] = '[package]\nname = "rt"\n'
        self.assertRefused("declared by two manifests")

    def test_missing_lock_refused(self) -> None:
        del self.files["Cargo.lock"]
        self.assertRefused("root Cargo.lock")

    def test_code_scoped_job_is_not_narrow(self) -> None:
        wf = _SC_WF.replace("outputs.emit", "outputs.code")
        self.assertEqual(self.errors(wf=wf, scope=()), [])

    def test_prose_under_a_crate_never_counts(self) -> None:
        # The fixture's walker inventory is empty: a real walker gating `src/` reads would make the file non-PROSE.
        with mock.patch.object(change_class, "PROSE_FILES", frozenset({"src/dx/NOTES.md"})), mock.patch.dict(
            change_class.tree_walkers.WALKERS, {}, clear=True
        ):
            self.files["src/dx/NOTES.md"] = "x\n"
            self.assertEqual(self.errors(scope=("src/rt/**", "src/shared/**", "src/dx/src/**", "src/dx/Cargo.toml")), [])
