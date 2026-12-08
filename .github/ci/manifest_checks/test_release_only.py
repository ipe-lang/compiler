"""Refusal proofs for `manifest_checks.release_only`."""

from __future__ import annotations

import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks.testkit import (
    WorkflowFixture,
    _RO_OK,
    _RO_SKIP_IF,
    _load,
    check_release_only_skips,
)


class TestReleaseOnlySkipAsPass(unittest.TestCase):
    """Check 9: a gate producer never skips on `release_only`; it runs and
    reports the release-only pass through an executed step."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.fx = WorkflowFixture(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str, *, gates: set[str] | None = None) -> list[str]:
        self.fx.workflow("gate.yml", content)
        errors: list[str] = []
        check_release_only_skips(_load(self.fx.root, errors), {"heavy (linux)"} if gates is None else gates, errors)
        return errors

    def assertRefused(self, content: str, needle: str) -> None:
        errors = self.errors(content)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def with_if(self, cond: str) -> str:
        assert _RO_SKIP_IF in _RO_OK
        return _RO_OK.replace(_RO_SKIP_IF, f"    if: {cond}\n")

    def test_genuine_trivial_pass_passes(self) -> None:
        self.assertEqual(self.errors(_RO_OK), [])

    def test_no_release_only_mention_with_unconditional_step_passes(self) -> None:
        ok = self.with_if("needs.changes.outputs.code == 'true'").replace(
            "      - if: needs.changes.outputs.release_only != 'true'\n        run: cargo build\n",
            "      - run: cargo build\n",
        )
        self.assertEqual(self.errors(ok), [])

    def test_all_steps_conditional_without_release_only_disjunct_refused(self) -> None:
        bad = self.with_if("needs.changes.outputs.code == 'true'").replace(
            "needs.changes.outputs.release_only", "matrix.os"
        )
        self.assertNotIn("release_only", bad.split("jobs:")[1].split("heavy:")[1])
        self.assertRefused(bad, "every step carries an `if:`")

    def test_step_level_only_release_only_skip_refused(self) -> None:
        bad = self.with_if("needs.changes.outputs.code == 'true'").replace(
            "      - name: Release-only diff - trivial pass\n"
            "        if: needs.changes.outputs.release_only == 'true'\n"
            "        run: echo \"release-only diff; trivial pass, not a skip.\"\n",
            "",
        )
        self.assertRefused(bad, "every step carries an `if:`")

    def test_release_only_case_variant_refused(self) -> None:
        bad = self.with_if(
            "(needs.changes.outputs.code == 'true') && needs.Changes.outputs.RELEASE_ONLY != 'true'"
        )
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_bracket_release_only_refused(self) -> None:
        bad = self.with_if(
            "(needs.changes.outputs.code == 'true') && needs.changes.outputs['release_only'] != 'true'"
        )
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_reexported_release_only_output_refused(self) -> None:
        aliased = _RO_OK.replace(
            "  changes:\n    runs-on: ubuntu-latest\n",
            "  changes:\n    runs-on: ubuntu-latest\n"
            "    outputs:\n      skip_heavy: ${{ steps.release.outputs.release_only }}\n",
        ).replace(
            "  heavy:\n",
            "  relay:\n    runs-on: ubuntu-latest\n    needs: [changes]\n"
            "    outputs:\n      quiet: ${{ needs.changes.outputs.Skip_Heavy }}\n"
            "    steps:\n      - run: echo relay\n"
            "  heavy:\n",
        )
        self.assertNotEqual(aliased, _RO_OK)
        for skip in ("needs.changes.outputs.skip_heavy", "needs.relay.outputs.quiet"):
            bad = aliased.replace(_RO_SKIP_IF, f"    if: (needs.changes.outputs.code == 'true') && {skip} != 'true'\n")
            self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_non_gate_job_may_skip(self) -> None:
        bad = self.with_if("needs.changes.outputs.release_only != 'true'")
        self.assertEqual(self.errors(bad, gates={"other"}), [])

    def test_release_only_skip_conjunct_refused(self) -> None:
        bad = self.with_if(
            "(needs.changes.outputs.code == 'true') && needs.changes.outputs.release_only != 'true'"
        )
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_release_only_skip_on_matrix_leg_refused(self) -> None:
        bad = self.with_if("needs.changes.outputs.release_only != 'true'")
        self.assertRefused(bad, "gate producer job 'heavy'")

    def test_negated_release_only_refused(self) -> None:
        bad = self.with_if("${{ !(needs.changes.outputs.release_only == 'true') }}")
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_release_only_disjunct_nested_under_conjunct_refused(self) -> None:
        bad = self.with_if(
            "(needs.changes.outputs.code == 'true' || needs.changes.outputs.release_only == 'true') && always()"
        )
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_second_release_only_mention_refused(self) -> None:
        bad = self.with_if(
            "needs.changes.outputs.release_only == 'true' || "
            "(needs.changes.outputs.code == 'true' && needs.changes.outputs.release_only != 'true')"
        )
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_unbalanced_if_refused(self) -> None:
        bad = self.with_if("(needs.changes.outputs.code == 'true' || needs.changes.outputs.release_only == 'true'")
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_partial_expression_wrapper_refused(self) -> None:
        bad = self.with_if(
            "x ${{ needs.changes.outputs.code == 'true' }} || needs.changes.outputs.release_only == 'true'"
        )
        self.assertRefused(bad, "may name `release_only` only as one top-level")

    def test_missing_trivial_pass_step_refused(self) -> None:
        bad = _RO_OK.replace(
            "      - name: Release-only diff - trivial pass\n"
            "        if: needs.changes.outputs.release_only == 'true'\n"
            "        run: echo \"release-only diff; trivial pass, not a skip.\"\n",
            "",
        )
        self.assertRefused(bad, "first step is not the trivial-pass")

    def test_trivial_pass_step_not_first_refused(self) -> None:
        bad = _RO_OK.replace(
            "    steps:\n", "    steps:\n      - if: needs.changes.outputs.release_only != 'true'\n        run: make\n"
        )
        self.assertRefused(bad, "first step is not the trivial-pass")

    def test_trivial_pass_step_without_run_refused(self) -> None:
        bad = _RO_OK.replace(
            "        run: echo \"release-only diff; trivial pass, not a skip.\"\n",
            "        uses: actions/checkout@v7\n",
        )
        self.assertRefused(bad, "first step is not the trivial-pass")

    def test_trivial_pass_step_on_wrong_condition_refused(self) -> None:
        bad = _RO_OK.replace(
            "      - name: Release-only diff - trivial pass\n        if: needs.changes.outputs.release_only == 'true'\n",
            "      - name: Release-only diff - trivial pass\n        if: needs.changes.outputs.code == 'true'\n",
        )
        self.assertRefused(bad, "first step is not the trivial-pass")
