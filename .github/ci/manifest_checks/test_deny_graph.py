"""Refusal proofs for `manifest_checks.deny_graph`."""

from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
import release_build
from manifest_checks import deny_graph
from manifest_checks.testkit import _DG_GRAPH, _write


class TestDenyGraphCoversRelease(unittest.TestCase):
    """Check 28: `deny.toml [graph]` names `full` and every release feature,
    explicitly, all-target and unpruned."""

    def errors(self, deny: str | None) -> list[str]:
        with tempfile.TemporaryDirectory() as repo:
            if deny is not None:
                _write(os.path.join(repo, "deny.toml"), deny)
            errors: list[str] = []
            deny_graph.check_deny_graph_covers_release(errors, root=os.path.join(repo, ".github"))
            return errors

    def assertRefused(self, deny: str | None, needle: str) -> None:
        errors = self.errors(deny)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_passes(self) -> None:
        self.assertEqual(self.errors(_DG_GRAPH), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        deny_graph.check_deny_graph_covers_release(errors)
        self.assertEqual(errors, [])

    def test_missing_release_feature_refused(self) -> None:
        self.assertRefused(_DG_GRAPH.replace(', "wasi_run"', ""), "lacks 'wasi_run'")

    def test_missing_full_refused(self) -> None:
        self.assertRefused(_DG_GRAPH.replace('"full", ', ""), "lacks 'full'")

    def test_every_release_feature_is_required(self) -> None:
        with mock.patch.object(release_build, "RELEASE_FEATURE", "wasi_run,extra"):
            self.assertRefused(_DG_GRAPH, "lacks 'extra'")

    def test_all_features_true_refused(self) -> None:
        self.assertRefused(_DG_GRAPH.replace("all-features = false", "all-features = true"), "`[graph].all-features`")

    def test_all_features_absent_refused(self) -> None:
        self.assertRefused(_DG_GRAPH.replace("all-features = false\n", ""), "`[graph].all-features`")

    def test_no_default_features_true_refused(self) -> None:
        self.assertRefused(
            _DG_GRAPH.replace("no-default-features = false", "no-default-features = true"),
            "`[graph].no-default-features`",
        )

    def test_targets_refused(self) -> None:
        self.assertRefused(_DG_GRAPH + 'targets = ["x86_64-unknown-linux-gnu"]\n', "`[graph].targets` narrows")

    def test_exclude_refused(self) -> None:
        self.assertRefused(_DG_GRAPH + 'exclude = ["wasmtime"]\n', "`[graph].exclude` narrows")

    def test_no_graph_refused(self) -> None:
        self.assertRefused("[advisories]\nignore = []\n", "no `[graph]` table")

    def test_top_level_graph_scope_refused(self) -> None:
        for key in ('exclude = ["wasmtime"]', 'targets = ["x86_64-unknown-linux-gnu"]', 'features = ["full"]'):
            with self.subTest(key=key):
                self.assertRefused(key + "\n" + _DG_GRAPH, f"top-level `{key.split()[0]}` is outside")

    def test_graph_key_outside_the_closed_set_refused(self) -> None:
        self.assertRefused(_DG_GRAPH + "exclude-unpublished = true\n", "`[graph].exclude-unpublished` is outside")

    def test_policy_tables_and_exclude_dev_pass(self) -> None:
        text = _DG_GRAPH + "exclude-dev = true\n[advisories]\n[licenses]\n[bans]\n[sources]\n[output]\n"
        self.assertEqual(self.errors(text), [])

    def test_non_list_features_refused(self) -> None:
        self.assertRefused(_DG_GRAPH.replace('["full", "wasi_run"]', '"full"'), "must be a list of strings")

    def test_missing_or_unreadable_deny_toml_refused(self) -> None:
        self.assertRefused(None, "deny.toml is missing")
        self.assertRefused("[graph\n", "deny.toml is unreadable")
