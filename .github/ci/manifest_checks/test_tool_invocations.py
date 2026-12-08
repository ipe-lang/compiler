"""Refusal proofs for `manifest_checks.tool_invocations`."""

from __future__ import annotations

import os
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks import shared as shared_mod
from manifest_checks import tool_invocations
from manifest_checks.testkit import _load, _rg_job, _rg_wf, _write


class TestToolInvocationsClosed(unittest.TestCase):
    """T4: every `.github/ci` tool a workflow runs is a listed (tool, argv)
    pair; a maintainer-only invocation never runs in CI; a row no step runs
    is stale."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name

    def errors(self, run: str, table: dict | None = None, stale: bool = False) -> list[str]:
        _write(os.path.join(self.root, "workflows", "g.yml"), _rg_wf(_rg_job("g", f"- run: {run}\n", None, None), False))
        errors: list[str] = []
        tool_invocations.check_tool_invocations(_load(self.root, errors), errors, table, stale)
        return errors

    def assertKind(self, kind: str, run: str, **kw: object) -> None:
        errors = self.errors(run, **kw)  # type: ignore[arg-type]
        self.assertTrue(any(e.endswith(f"[{kind}]") for e in errors), (kind, errors))

    def test_refusals(self) -> None:
        for run, kind in (
            ("python3 .github/ci/verify-manifest.py --help", "TOOL_ARGV_UNLISTED"),
            ("python3 .github/ci/generate_wiring.py --write", "MAINTAINER_TOOL_IN_WORKFLOW"),
            ("python3 .github/ci/check_required_set.py --write", "TOOL_ARGV_UNLISTED"),
            ("python3 .github/ci/check_required_set.py --render-put rs.json", "MAINTAINER_TOOL_IN_WORKFLOW"),
            ("python3 .github/ci/action_metadata.py --write", "MAINTAINER_TOOL_IN_WORKFLOW"),
            ("python3 .github/ci/strict_yaml.py", "TOOL_UNLISTED"),
            ("python3 .github/ci/new.py", "TOOL_UNLISTED"),
            ("python3 .github/ci/e2e_shard.py --plan --extra", "TOOL_ARGV_UNLISTED"),
        ):
            with self.subTest(run=run):
                self.assertKind(kind, run)

    def test_listed_invocation_passes_and_stale_row_refused(self) -> None:
        self.assertEqual(self.errors("python3 .github/ci/e2e_shard.py --plan"), [])
        V = shared_mod.ToolRole.VERDICT
        table = {"e2e_shard.py": {("--plan",): V, ("--lint",): V}}
        self.assertKind("TOOL_ROW_STALE", "python3 .github/ci/e2e_shard.py --plan", table=table, stale=True)
        self.assertEqual(self.errors("python3 .github/ci/e2e_shard.py --plan",
                                     table={"e2e_shard.py": {("--plan",): V}}, stale=True), [])

    def test_live_tool_invocations_listed_and_no_row_stale(self) -> None:
        errors: list[str] = []
        tool_invocations.check_tool_invocations(_load(model.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])
