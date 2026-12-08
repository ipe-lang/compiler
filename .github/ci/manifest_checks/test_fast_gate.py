"""Refusal proofs for `manifest_checks.fast_gate`."""

from __future__ import annotations

import os
import tempfile
import textwrap
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks.testkit import _FG_GATES, _FG_OK, _load, _write, check_fast_gate_first


class TestFastGateFirst(unittest.TestCase):
    """Check 10: no heavy test shard starts behind a red fast deterministic gate."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str, *, gates: set[str] = _FG_GATES) -> list[str]:
        _write(os.path.join(self.root, "workflows", "ci.yml"), content)
        errors: list[str] = []
        check_fast_gate_first(_load(self.root, errors), gates, errors)
        return errors

    def assertRefused(self, content: str, needle: str, **kw: object) -> None:
        errors = self.errors(content, **kw)  # type: ignore[arg-type]
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_workflow_passes(self) -> None:
        self.assertEqual(self.errors(_FG_OK), [])

    def test_repo_ci_yml_passes(self) -> None:
        errors: list[str] = []
        check_fast_gate_first(_load(model.REPO_ROOT, errors), _FG_GATES, errors)
        self.assertEqual(errors, [])

    def test_heavy_shard_missing_a_fast_gate_refused(self) -> None:
        for gate in sorted(_FG_GATES):
            bad = _FG_OK.replace(
                "needs: [test-prep, fmt, clippy, manifest-lock-consistency, panic-scan]",
                "needs: [test-prep, " + ", ".join(g for g in ("fmt", "clippy", "manifest-lock-consistency", "panic-scan") if g != gate) + "]",
            )
            self.assertRefused(bad, f"'test-run' does not `needs:` fast gate(s) ['{gate}']")

    def test_new_heavy_shard_without_fast_gates_refused(self) -> None:
        bad = _FG_OK + textwrap.indent(
            textwrap.dedent(
                """\
                seal-extra:
                  needs: test-prep
                  runs-on: ubuntu-latest
                  strategy: {matrix: {shard: [1]}}
                  steps:
                    - uses: actions/download-artifact@v7
                      with: {name: nextest-archive}
                """
            ),
            "  ",
        )
        self.assertRefused(bad, "'seal-extra' does not `needs:`")

    def test_bare_string_needs_refused(self) -> None:
        bad = _FG_OK.replace(
            "needs: [test-prep, fmt, clippy, manifest-lock-consistency, panic-scan]", "needs: test-prep"
        )
        self.assertRefused(bad, "'test-run' does not `needs:`")

    def test_status_function_if_refused(self) -> None:
        for fn in ("always()", "failure()", "'!cancelled()'", "ALWAYS ()", "${{ always() }}"):
            bad = _FG_OK.replace("if: needs.changes.outputs.code == 'true'", f"if: {fn}")
            self.assertRefused(bad, "calls a status function")

    def test_non_string_if_refused(self) -> None:
        bad = _FG_OK.replace("if: needs.changes.outputs.code == 'true'", "if: true")
        self.assertRefused(bad, "calls a status function")

    def test_anchor_lost_to_derivation_refused(self) -> None:
        bad = _FG_OK.replace("with: {name: nextest-archive}", "with: {name: other}", 1)
        self.assertRefused(bad, "'test-run' is not a matrix job")

    def test_missing_fast_gate_job_refused(self) -> None:
        bad = _FG_OK.replace("  panic-scan:\n    runs-on: ubuntu-latest\n    steps: [{run: \"true\"}]\n", "")
        self.assertNotEqual(bad, _FG_OK)
        self.assertRefused(bad, "fast gate 'panic-scan' is not a job")

    def test_fast_gate_not_a_manifest_gate_refused(self) -> None:
        self.assertRefused(_FG_OK, "is not a manifest `gate`", gates=_FG_GATES - {"clippy"})

    def test_fast_gate_with_heavy_need_refused(self) -> None:
        bad = _FG_OK.replace("  clippy:\n    needs: changes\n", "  clippy:\n    needs: [changes, test-prep]\n")
        self.assertNotEqual(bad, _FG_OK)
        self.assertRefused(bad, "fast gate 'clippy' needs ['test-prep']")

    def test_matrix_fast_gate_refused(self) -> None:
        bad = _FG_OK.replace("  fmt:\n    runs-on: ubuntu-latest\n", "  fmt:\n    runs-on: ubuntu-latest\n    strategy: {matrix: {x: [1]}}\n")
        self.assertNotEqual(bad, _FG_OK)
        self.assertRefused(bad, "fast gate 'fmt' has a `strategy:`")

    def test_malformed_needs_refused(self) -> None:
        bad = _FG_OK.replace(
            "needs: [test-prep, fmt, clippy, manifest-lock-consistency, panic-scan]", "needs: {a: b}"
        )
        self.assertRefused(bad, "job 'test-run' needs:")
        self.assertRefused(bad, "[NEEDS_NOT_LIST]")

    def test_unreadable_workflow_refused(self) -> None:
        self.assertRefused("jobs: [", "[YAML_INVALID]")
        self.assertRefused("jobs: [", "check 10: ci.yml is not a loaded workflow")

    def test_missing_workflow_refused(self) -> None:
        errors: list[str] = []
        check_fast_gate_first(_load(self.root, errors), _FG_GATES, errors)
        self.assertTrue(any("check 10: ci.yml is not a loaded workflow" in e for e in errors), errors)
