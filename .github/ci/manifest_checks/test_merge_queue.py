"""Refusal proofs for `manifest_checks.merge_queue`."""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks import shared as shared_mod
from manifest_checks.testkit import (
    WorkflowFixture,
    _ADMIN_FILE,
    _MQ_OK,
    _PH_GATES,
    _PH_OK,
    _PRT_OK,
    _admin_read,
    _load,
    _write,
    check_merge_queue,
    check_phase_routing,
)


class TestMergeQueueSafety(unittest.TestCase):
    """Check 8: gate producers run under the merge queue, and every
    merge_group workflow stays secret-free, read-only, and on the PR tier."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.fx = WorkflowFixture(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str, *, gates: set[str] | None = None) -> list[str]:
        self.fx.workflow("gate.yml", content)
        errors: list[str] = []
        check_merge_queue(_load(self.fx.root, errors), {"gate.yml"} if gates is None else gates, errors)
        return errors

    def assertRefused(self, content: str, needle: str, **kw: object) -> None:
        errors = self.errors(content, **kw)  # type: ignore[arg-type]
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_workflow_passes(self) -> None:
        self.assertEqual(self.errors(_MQ_OK), [])

    def test_gate_producer_without_merge_group_refused(self) -> None:
        self.assertRefused(_MQ_OK.replace("  merge_group:\n", ""), "does not trigger on `merge_group`")

    def test_gate_producer_without_pull_request_refused(self) -> None:
        self.assertRefused(_MQ_OK.replace("  pull_request:\n", ""), "does not trigger on `pull_request`")

    def test_missing_gate_producer_file_refused(self) -> None:
        self.assertRefused(_MQ_OK, "has no workflow file", gates={"gate.yml", "gone.yml"})

    def test_secret_reference_refused(self) -> None:
        bad = _MQ_OK.replace("run: echo full", "run: echo ${{ SECRETS.TOKEN }}")
        self.assertRefused(bad, "must be secret-free")

    def test_secrets_inherit_refused(self) -> None:
        bad = _MQ_OK + "  reuse:\n    uses: ./.github/workflows/x.yml\n    secrets: inherit\n"
        self.assertRefused(bad, "must be secret-free")

    def test_pull_request_target_touching_head_refused(self) -> None:
        bad = _MQ_OK.replace("  merge_group:\n", "  merge_group:\n  pull_request_target:\n")
        self.assertRefused(bad, "only when it runs no head code")

    def test_head_free_pull_request_target_admitted(self) -> None:
        self.assertEqual(self.errors(_PRT_OK), [])

    def test_missing_top_level_permissions_refused(self) -> None:
        bad = _MQ_OK.replace("permissions:\n  contents: read\n", "")
        self.assertRefused(bad, "must declare top-level `permissions:`")

    def test_top_level_write_scope_refused(self) -> None:
        bad = _MQ_OK.replace("  contents: read\n", "  contents: write\n", 1)
        self.assertRefused(bad, "must be read-only")

    def test_top_level_write_all_refused(self) -> None:
        bad = _MQ_OK.replace("permissions:\n  contents: read\n", "permissions: write-all\n")
        self.assertRefused(bad, "must be read-only")

    def test_job_write_scope_without_pr_only_if_refused(self) -> None:
        bad = _MQ_OK.replace("      github.event_name == 'pull_request' &&\n", "")
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_scope_behind_a_disjunction_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      github.event_name == 'pull_request' &&\n",
            "      github.event_name == 'pull_request' || github.event_name == 'merge_group' &&\n",
        )
        self.assertRefused(bad, "holds a write scope")

    def test_bare_pr_tier_test_refused(self) -> None:
        bad = _MQ_OK.replace(
            "(github.event_name != 'pull_request' && github.event_name != 'merge_group')",
            "github.event_name != 'pull_request'",
        )
        self.assertRefused(bad, "a merge-group run would take the full tier")

    def admin_errors(self, fname: str, content: str) -> list[str]:
        self.fx.workflow(fname, content)
        errors: list[str] = []
        check_merge_queue(_load(self.fx.root, errors), set(), errors)
        return errors

    def assertAdminRefused(self, fname: str, content: str, needle: str) -> None:
        errors = self.admin_errors(fname, content)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_schedule_only_secret_admitted_on_a_schedule_only_workflow(self) -> None:
        self.assertEqual(self.admin_errors(_ADMIN_FILE, _admin_read()), [])

    def test_schedule_only_secret_refused_beside_any_other_trigger(self) -> None:
        refs = (
            "${{ secrets.RULESET_READ_TOKEN }}",
            "${{ secrets.ruleset_read_token }}",
            # An escape only the parser decodes still names the secret.
            '"${{ secrets.\\x52ULESET_READ_TOKEN }}"',
        )
        for extra in ("  workflow_dispatch: {}\n", "  push:\n", "  pull_request:\n", "  workflow_run:\n    workflows: [x]\n"):
            for ref in refs:
                with self.subTest(extra=extra, ref=ref):
                    self.assertAdminRefused(
                        _ADMIN_FILE, _admin_read(extra=extra, ref=ref), "only a `schedule`-only workflow may carry it"
                    )

    def test_schedule_only_secret_refused_outside_its_keyed_job(self) -> None:
        cases = (
            # The keyed file, another job.
            (_ADMIN_FILE, _admin_read(job="other")),
            # Another file, the keyed job's name.
            ("other.yml", _admin_read()),
        )
        for fname, content in cases:
            with self.subTest(fname=fname):
                self.assertAdminRefused(fname, content, "is not its keyed job")
        top = _admin_read().replace("jobs:\n", "env:\n  T: ${{ secrets.RULESET_READ_TOKEN }}\njobs:\n")
        self.assertAdminRefused(_ADMIN_FILE, top, "outside a job")

    def test_keyed_job_without_its_literal_environment_refused(self) -> None:
        for env in ("", "    environment: prod\n", "    environment:\n      name: ruleset-admin-read\n",
                    "    environment: ${{ 'ruleset-admin-read' }}\n"):
            with self.subTest(env=env):
                self.assertAdminRefused(_ADMIN_FILE, _admin_read(env=env), "must declare `environment: ruleset-admin-read`")

    def test_admin_environment_refused_in_any_other_job(self) -> None:
        free = (
            "on:\n  push:\npermissions:\n  contents: read\n"
            "jobs:\n  j:\n    runs-on: ubuntu-latest\n{env}    steps:\n      - run: echo x\n"
        )
        for env in ("    environment: ruleset-admin-read\n", "    environment: RULESET-Admin-Read\n",
                    "    environment:\n      name: ruleset-admin-read\n"):
            with self.subTest(env=env):
                self.assertAdminRefused("other.yml", free.format(env=env), "declares the admin environment")
        # The keyed job's own file, another job.
        other = _admin_read() + "  other:\n    runs-on: ubuntu-latest\n    environment: ruleset-admin-read\n    steps:\n      - run: echo x\n"
        self.assertAdminRefused(_ADMIN_FILE, other, "declares the admin environment")
        os.remove(os.path.join(self.fx.root, "workflows", _ADMIN_FILE))
        for env in ("    environment: ${{ inputs.env }}\n", "    environment:\n      name: ${{ github.head_ref }}\n",
                    "    environment: [a]\n", "    environment: {}\n"):
            with self.subTest(env=env):
                self.assertAdminRefused("other.yml", free.format(env=env), "whose name is not a literal string")
        for env in ("    environment: prod\n", "    environment:\n      name: github-pages\n      url: ${{ steps.d.outputs.u }}\n"):
            with self.subTest(env=env):
                self.assertEqual(self.admin_errors("other.yml", free.format(env=env)), [])

    def test_secret_access_admits_only_one_literal_name(self) -> None:
        wf = (
            "on:\n  push:\npermissions:\n  contents: read\n"
            "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: echo x\n        if: {cond}\n        env:\n          T: {ref}\n"
        )
        for ref in ("${{ secrets.X }}", "${{ secrets['X'] }}", "${{ SECRETS.x_1 }}", "${{ (secrets).X }}",
                    "${{ format('{0}', secrets.X) }}", "\"${{ secrets['X'] }}\""):
            with self.subTest(ref=ref):
                self.assertEqual(self.admin_errors("other.yml", wf.format(cond="success()", ref=ref)), [])
        refused = (
            # A name computed at run time: the probe that reaches any secret.
            ("${{ secrets[github.event.workflow_run.head_branch] }}", "not one literal"),
            ("${{ secrets[format('RULESET_{0}', 'READ_TOKEN')] }}", "not one literal"),
            ("${{ secrets[inputs.name] }}", "not one literal"),
            ("${{ secrets['RULESET' || 'X'] }}", "not one literal"),
            ("${{ secrets[1] }}", "not one literal"),
            ("${{ secrets['not a name'] }}", "not one literal"),
            ("${{ secrets.X-Y }}", "not one literal"),
            ("${{ secrets.* }}", "not one literal"),
            ("${{ secrets[*] }}", "not one literal"),
            # The whole context.
            ("${{ toJSON(secrets) }}", "the whole `secrets` context"),
            ("${{ (secrets) }}", "the whole `secrets` context"),
            ("${{ fromJSON(toJSON(Secrets)).X }}", "the whole `secrets` context"),
            ("${{ secrets.X.Y }}", "a path deeper than one secret name"),
            # Outside the grammar (GitHub strings are single-quoted).
            ('\'${{ secrets["X"] }}\'', "outside the expression grammar"),
            ("${{ secrets.X", "outside the expression grammar"),
            # An escape only the parser decodes.
            ('"${{ \\x73ecrets[github.head_ref] }}"', "not one literal"),
        )
        for ref, needle in refused:
            with self.subTest(ref=ref):
                self.assertAdminRefused("other.yml", wf.format(cond="success()", ref=ref), needle)
        # A bare `if:` is an expression without `${{ }}`.
        for cond, needle in (("secrets[github.head_ref] != ''", "not one literal"),
                             ("toJSON(secrets) != ''", "the whole `secrets` context"),
                             ('secrets["X"]', "outside the expression grammar")):
            with self.subTest(cond=cond):
                self.assertAdminRefused("other.yml", wf.format(cond=json.dumps(cond), ref="x"), needle)
        # A key is scanned too.
        keyed = wf.format(cond="success()", ref="x").replace("          T: x\n", "          ${{ toJSON(secrets) }}: x\n")
        self.assertAdminRefused("other.yml", keyed, "the whole `secrets` context")

    def test_secrets_block_must_name_each_secret(self) -> None:
        call = (
            "on:\n  push:\npermissions:\n  contents: read\n"
            "jobs:\n  reuse:\n    uses: ./.github/workflows/x.yml\n    secrets: {v}\n"
        )
        for v in ("inherit", "INHERIT", "''", "null", "[a]", "${{ secrets }}"):
            with self.subTest(v=v):
                self.assertAdminRefused("other.yml", call.format(v=v), "forwards secrets no name scan sees")
        self.assertEqual(self.admin_errors("other.yml", call.format(v="{T: '${{ secrets.X }}'}")), [])

    def test_non_gate_workflow_without_merge_group_is_not_checked(self) -> None:
        bad = _MQ_OK.replace("  merge_group:\n", "").replace("run: echo full", "run: echo ${{ secrets.X }}")
        self.assertEqual(self.errors(bad, gates=set()), [])

    def test_hex_escaped_secrets_refused(self) -> None:
        bad = _MQ_OK.replace("run: echo full", 'run: "echo ${{ \\x73ecrets.TOKEN }}"')
        self.assertRefused(bad, "must be secret-free")

    def test_unicode_escaped_secrets_refused(self) -> None:
        bad = _MQ_OK.replace("run: echo full", 'run: "echo ${{ \\u0073ecrets.TOKEN }}"')
        self.assertRefused(bad, "must be secret-free")

    def test_escaped_secrets_key_refused(self) -> None:
        bad = _MQ_OK + '  reuse:\n    uses: ./.github/workflows/x.yml\n    "\\x73ecrets": inherit\n'
        self.assertRefused(bad, "must be secret-free")

    def test_job_write_scope_under_negation_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      github.event_name == 'pull_request' &&\n",
            "      !(always() && github.event_name == 'pull_request' && always()) &&\n",
        )
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_scope_inside_nested_group_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      github.event_name == 'pull_request' &&\n",
            "      (github.event_name == 'pull_request' && always()) == false &&\n",
        )
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_scope_with_pr_test_in_string_literal_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      github.event_name == 'pull_request' &&\n",
            "      contains('x && github.event_name == ''pull_request'' && y', 'x') &&\n",
        )
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_scope_with_unbalanced_parens_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      github.event_name == 'pull_request' &&\n",
            "      github.event_name == 'pull_request' && ( &&\n",
        )
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_scope_in_expression_wrapper_passes(self) -> None:
        ok = _MQ_OK.replace(
            "    if: >-\n      failure() &&\n      github.event_name == 'pull_request' &&\n",
            "    if: ${{ failure() && github.event_name == 'pull_request' &&\n",
        ).replace(
            "      github.event.pull_request.head.repo.full_name == github.repository\n",
            "      github.event.pull_request.head.repo.full_name == github.repository }}\n",
        )
        self.assertNotEqual(ok, _MQ_OK)
        self.assertEqual(self.errors(ok), [])

    def test_job_write_scope_with_trailing_partial_expression_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      github.event.pull_request.head.repo.full_name == github.repository\n",
            "      ${{ true }}\n",
        )
        self.assertNotEqual(bad, _MQ_OK)
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_scope_with_split_partial_expressions_refused(self) -> None:
        bad = _MQ_OK.replace(
            "      failure() &&\n",
            "      ${{ always() }} &&\n",
        ).replace(
            "      github.event.pull_request.head.repo.full_name == github.repository\n",
            "      ${{ true }}\n",
        )
        self.assertNotEqual(bad, _MQ_OK)
        self.assertRefused(bad, "holds a write scope")

    def test_job_write_all_refused(self) -> None:
        bad = _MQ_OK.replace("    permissions:\n      actions: write\n", "    permissions: write-all\n").replace(
            "      github.event_name == 'pull_request' &&\n", ""
        )
        self.assertRefused(bad, "holds a write scope")

    def test_list_form_on_without_merge_group_refused(self) -> None:
        bad = _MQ_OK.replace(
            "on:\n  push:\n    branches: [main]\n  pull_request:\n  merge_group:\n", "on: [push, pull_request]\n"
        )
        self.assertRefused(bad, "does not trigger on `merge_group`")

    def test_reversed_bare_pr_tier_test_refused(self) -> None:
        bad = _MQ_OK.replace(
            "(github.event_name != 'pull_request' && github.event_name != 'merge_group')",
            "'pull_request' != github.event_name",
        )
        self.assertRefused(bad, "a merge-group run would take the full tier")

    def test_unrecognised_on_shape_refused(self) -> None:
        bad = _MQ_OK.replace("on:\n  push:\n    branches: [main]\n  pull_request:\n  merge_group:\n", "on: 3\n")
        self.assertRefused(bad, "`on:` is not")


class TestPhaseRouting(unittest.TestCase):
    """Check 11: each routed job runs in exactly one phase, and a required
    context over a merge-queue or post-merge job is a fail-closed verdict."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str, *, gates: frozenset[str] = _PH_GATES) -> list[str]:
        _write(os.path.join(self.root, "workflows", "ci.yml"), content)
        errors: list[str] = []
        check_phase_routing(_load(self.root, errors), set(gates), errors)
        return errors

    def assertRefused(self, old: str, new: str, needle: str, **kw: object) -> None:
        self.assertIn(old, _PH_OK, "the edit must apply to the valid fixture")
        errors = self.errors(_PH_OK.replace(old, new, 1), **kw)  # type: ignore[arg-type]
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_workflow_passes(self) -> None:
        self.assertEqual(self.errors(_PH_OK), [])

    def test_repo_workflows_pass(self) -> None:
        gates = {
            str(e["context"]) for e in model.load_manifest()["checks"] if e.get("disposition") == "gate"
        }
        errors: list[str] = []
        check_phase_routing(_load(model.REPO_ROOT, errors), gates, errors)
        self.assertEqual(errors, [])

    def test_workflow_outside_the_merge_queue_is_not_routed(self) -> None:
        bad = _PH_OK.replace("  merge_group:\n", "", 1).replace("if: always()", "if: success()")
        self.assertEqual(self.errors(bad), [])

    # (a) the `changes` phase outputs are the SSOT spelling.
    def test_phase_outputs_follow_the_ssot(self) -> None:
        for phase, excluded in shared_mod.PHASE_EXCLUDES.items():
            value = shared_mod.PHASE_OUTPUTS[phase]
            for event in excluded:
                self.assertIn(f"github.event_name != '{event}'", value)
            self.assertEqual(value.count("!="), len(excluded))

    def test_tests_output_admitting_the_pull_request_refused(self) -> None:
        self.assertRefused(
            "tests: ${{ github.event_name != 'pull_request' && github.event_name != 'push' }}",
            "tests: ${{ github.event_name != 'push' }}",
            "`changes` output 'tests' must be exactly",
        )

    def test_missing_phase_output_refused(self) -> None:
        self.assertRefused(
            "      post_merge: ${{ github.event_name != 'pull_request' && github.event_name != 'merge_group' }}\n",
            "",
            "`changes` output 'post_merge' must be exactly",
        )

    def test_conditional_changes_refused(self) -> None:
        self.assertRefused(
            "  changes:\n    runs-on: ubuntu-latest\n",
            "  changes:\n    runs-on: ubuntu-latest\n    if: github.event_name != 'push'\n",
            "`changes` must run on every event",
        )

    # (b)/(c) one phase marker, no raw event routing.
    def test_job_routing_on_the_event_refused(self) -> None:
        self.assertRefused(
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n",
            "if: needs.changes.outputs.tests == 'true' && github.event_name != 'merge_group'\n",
            "routes by event outside the phase markers",
        )

    def test_job_with_two_phase_markers_refused(self) -> None:
        self.assertRefused(
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n",
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.cheap == 'true'\n",
            "carries 2 phase markers",
        )

    def test_job_in_two_phases_by_disjunction_refused(self) -> None:
        self.assertRefused(
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n",
            "if: needs.changes.outputs.tests == 'true' || needs.changes.outputs.cheap == 'true'\n",
            "second disjunct must be exactly",
        )

    def test_job_without_a_phase_marker_refused(self) -> None:
        self.assertRefused(
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n",
            "if: needs.changes.outputs.code == 'true'\n",
            "carries 0 phase markers",
        )

    def test_job_with_needs_but_no_if_refused(self) -> None:
        self.assertRefused(
            "    needs: changes\n    if: needs.changes.outputs.cheap == 'true'\n",
            "    needs: changes\n",
            "has `needs:` but no phase `if:`",
        )

    def test_release_only_disjunct_on_a_tests_job_refused(self) -> None:
        self.assertRefused(
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n",
            "if: (needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true') "
            "|| needs.changes.outputs.release_only == 'true'\n",
            "on a cheap job",
        )

    def test_phase_marker_without_needing_changes_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, fmt, guard]\n",
            "    needs: [fmt, guard]\n",
            "does not need `changes`",
        )

    # (d) a later-phase work job never reports a required context itself.
    def test_required_context_from_a_tests_job_refused(self) -> None:
        errors = self.errors(_PH_OK, gates=_PH_GATES | {"test-run"})
        self.assertTrue(any("reports required context 'test-run' from the tests phase" in e for e in errors), errors)

    def test_required_context_from_a_post_merge_job_refused(self) -> None:
        errors = self.errors(_PH_OK, gates=_PH_GATES | {"asan"})
        self.assertTrue(any("reports required context 'asan' from the post_merge phase" in e for e in errors), errors)

    def test_tests_phase_job_no_required_verdict_aggregates_refused(self) -> None:
        self.assertRefused(
            "  test:\n",
            "  seal:\n"
            "    runs-on: ubuntu-latest\n"
            "    needs: changes\n"
            "    if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n"
            "    steps:\n      - run: echo seal\n"
            "  test:\n",
            "tests-phase job 'seal' is aggregated by no required phase verdict",
        )

    def test_tests_phase_job_behind_a_non_required_verdict_refused(self) -> None:
        errors = self.errors(_PH_OK, gates=_PH_GATES - {"test"})
        needle = "tests-phase job 'test-run' is aggregated by no required phase verdict"
        self.assertTrue(any(needle in e for e in errors), errors)

    # (e) the verdict's exact shape.
    def test_verdict_not_always_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, test-run]\n    if: always()\n",
            "    needs: [changes, test-run]\n    if: success()\n",
            "`if:` must be exactly `always()`",
        )

    def test_verdict_continue_on_error_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, test-run]\n    if: always()\n",
            "    needs: [changes, test-run]\n    if: always()\n    continue-on-error: true\n",
            "carries ['continue-on-error']",
        )

    def test_verdict_step_masked_refused(self) -> None:
        self.assertRefused(
            "      - name: Judge the aggregated jobs\n        uses: ./.github/actions/phase-verdict\n",
            "      - name: Judge the aggregated jobs\n        continue-on-error: true\n"
            "        uses: ./.github/actions/phase-verdict\n",
            "step 2 must be `uses: ./.github/actions/phase-verdict`",
        )

    def test_verdict_after_another_step_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, test-run]\n    if: always()\n    steps:\n",
            "    needs: [changes, test-run]\n    if: always()\n    steps:\n      - run: exit 0\n",
            "step 1 must be the pinned sparse checkout",
        )

    def test_later_step_masked_refused(self) -> None:
        self.assertRefused(
            "        if: needs.asan.result == 'success'\n",
            "        if: needs.asan.result == 'success'\n        continue-on-error: true\n",
            "step 3 carries `continue-on-error:`",
        )

    def test_verdict_over_changes_alone_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, asan]\n",
            "    needs: [changes]\n",
            "must list `changes` first",
        )

    def test_verdict_with_changes_not_first_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, test-run]\n",
            "    needs: [test-run, changes]\n",
            "must list `changes` first",
        )

    def test_results_missing_a_need_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, test-run]\n",
            "    needs: [changes, test-run, fmt]\n",
            "`results` must be",
        )

    def test_results_out_of_order_refused(self) -> None:
        self.assertRefused(
            "            changes=${{ needs.changes.result }}\n            test-run=${{ needs.test-run.result }}\n",
            "            test-run=${{ needs.test-run.result }}\n            changes=${{ needs.changes.result }}\n",
            "`results` must be",
        )

    def test_tier_from_another_phase_refused(self) -> None:
        self.assertRefused(
            "          tier: ${{ needs.changes.outputs.tests }}\n",
            "          tier: ${{ needs.changes.outputs.cheap }}\n",
            "`tier` must be the `changes` output for 'tests'",
        )

    def test_cheap_verdict_phase_refused(self) -> None:
        self.assertRefused(
            "          phase: tests\n          tier: ${{ needs.changes.outputs.tests }}\n",
            "          phase: cheap\n          tier: ${{ needs.changes.outputs.cheap }}\n",
            "`phase` must be one of",
        )

    def test_scope_naming_a_phase_refused(self) -> None:
        self.assertRefused(
            "          tier: ${{ needs.changes.outputs.tests }}\n          scope: ${{ needs.changes.outputs.code }}\n",
            "          tier: ${{ needs.changes.outputs.tests }}\n          scope: ${{ needs.changes.outputs.tests }}\n",
            "`scope` must be one `changes` scope output",
        )

    def test_aggregated_job_on_another_scope_refused(self) -> None:
        self.assertRefused(
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n",
            "if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.release_only == 'true'\n",
            "aggregates 'test-run', whose `if:` must be exactly",
        )

    def test_aggregated_cheap_job_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, test-run]\n",
            "    needs: [changes, fmt]\n",
            "aggregates 'fmt', whose `if:` must be exactly",
        )

    # (e2) an aggregated job keyed on another declared scope is named in `scopes`.
    _NARROW_OLD = (
        "      code: ${{ steps.classify.outputs.code != 'false' }}\n",
        "  test:\n    runs-on: ubuntu-latest\n    needs: [changes, test-run]\n",
        "            test-run=${{ needs.test-run.result }}\n",
        "          scope: ${{ needs.changes.outputs.code }}\n  asan:\n",
    )

    def narrowed(self, scopes: str | None, *, job_scope: str = "mobile", declare: bool = True) -> str:
        """`_PH_OK` with a `mob-run` job keyed on `job_scope` under the `test` verdict."""
        content = _PH_OK
        for old in self._NARROW_OLD:
            self.assertEqual(content.count(old), 1, old)
        if declare:
            content = content.replace(
                self._NARROW_OLD[0],
                self._NARROW_OLD[0] + "      mobile: ${{ steps.classify.outputs.mobile != 'false' }}\n",
            )
        content = content.replace(
            self._NARROW_OLD[1],
            "  mob-run:\n    runs-on: ubuntu-latest\n    needs: [changes, fmt, guard]\n"
            f"    if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.{job_scope} == 'true'\n"
            "    steps:\n      - run: echo mob\n"
            "  test:\n    runs-on: ubuntu-latest\n    needs: [changes, test-run, mob-run]\n",
        )
        content = content.replace(
            self._NARROW_OLD[2],
            self._NARROW_OLD[2] + "            mob-run=${{ needs.mob-run.result }}\n",
        )
        if scopes is not None:
            content = content.replace(
                self._NARROW_OLD[3],
                f"          scope: ${{{{ needs.changes.outputs.code }}}}\n          scopes: {scopes}\n  asan:\n",
            )
        return content

    def test_narrowed_job_named_in_scopes_passes(self) -> None:
        self.assertEqual(self.errors(self.narrowed("mob-run=${{ needs.changes.outputs.mobile }}")), [])

    def test_narrowed_job_missing_from_scopes_refused(self) -> None:
        errors = self.errors(self.narrowed(None))
        self.assertTrue(any("`scopes` must be" in e for e in errors), errors)

    def test_scopes_pair_reading_another_output_refused(self) -> None:
        errors = self.errors(self.narrowed("mob-run=${{ needs.changes.outputs.code }}"))
        self.assertTrue(any("`scopes` must be" in e for e in errors), errors)

    def test_narrowed_job_on_an_undeclared_output_refused(self) -> None:
        errors = self.errors(self.narrowed("mob-run=${{ needs.changes.outputs.mobile }}", declare=False))
        self.assertTrue(any("aggregates 'mob-run', whose `if:` must be exactly" in e for e in errors), errors)

    def test_narrowed_job_on_release_only_refused(self) -> None:
        errors = self.errors(self.narrowed("mob-run=${{ needs.changes.outputs.release_only }}", job_scope="release_only"))
        self.assertTrue(any("aggregates 'mob-run', whose `if:` must be exactly" in e for e in errors), errors)

    def test_scopes_without_a_narrowed_job_refused(self) -> None:
        self.assertRefused(
            "          scope: ${{ needs.changes.outputs.code }}\n  asan:\n",
            "          scope: ${{ needs.changes.outputs.code }}\n"
            "          scopes: test-run=${{ needs.changes.outputs.code }}\n  asan:\n",
            "sets `scopes` but every aggregated job keys on `scope`",
        )

    # (f) a job needs only jobs that run on every event it runs on.
    def test_cheap_job_needing_a_tests_job_refused(self) -> None:
        self.assertRefused(
            "    needs: [changes, fmt]\n",
            "    needs: [changes, fmt, test-run]\n",
            "job 'floor' (cheap) needs 'test-run' (tests)",
        )

    def test_post_merge_job_needing_a_tests_job_refused(self) -> None:
        self.assertRefused(
            "    needs: changes\n    if: needs.changes.outputs.post_merge == 'true'",
            "    needs: [changes, test-run]\n    if: needs.changes.outputs.post_merge == 'true'",
            "job 'asan' (post_merge) needs 'test-run' (tests)",
        )

    def test_job_needing_a_verdict_refused(self) -> None:
        self.assertRefused(
            "    needs: changes\n    if: needs.changes.outputs.post_merge == 'true'",
            "    needs: [changes, test]\n    if: needs.changes.outputs.post_merge == 'true'",
            "needs phase verdict 'test'",
        )

    # The macOS proofs: post-merge `nightly-gate` jobs, never a required
    # context themselves, never needing a cheap-phase job.
    _MAC_SEATBELT = "macos-arm64 (sandbox-exec / Seatbelt)"

    def _with_macos(self, job: str) -> str:
        self.assertIn("  cancel:\n", _PH_OK)
        quick = (
            "  quick-check:\n"
            "    runs-on: ubuntu-latest\n"
            "    needs: changes\n"
            "    if: needs.changes.outputs.cheap == 'true'\n"
            "    steps:\n      - run: echo check\n"
        )
        return _PH_OK.replace("  cancel:\n", quick + job + "  cancel:\n", 1)

    def _macos_job(self, jid: str, *, phase: str, needs: str = "changes", name: str | None = None) -> str:
        return (
            f"  {jid}:\n"
            + (f"    name: {name}\n" if name else "")
            + "    runs-on: macos-latest\n"
            f"    needs: {needs}\n"
            f"    if: needs.changes.outputs.{phase} == 'true' && needs.changes.outputs.code == 'true'\n"
            "    steps:\n      - run: echo proof\n"
        )

    def test_post_merge_macos_proofs_pass(self) -> None:
        content = self._with_macos(
            self._macos_job("macos-arm64-jail", phase="post_merge", name=self._MAC_SEATBELT)
            + self._macos_job("wasi-confinement-macos", phase="post_merge")
        )
        self.assertEqual(self.errors(content), [])

    def test_post_merge_macos_proof_reporting_a_gate_refused(self) -> None:
        content = self._with_macos(self._macos_job("macos-arm64-jail", phase="post_merge", name=self._MAC_SEATBELT))
        errors = self.errors(content, gates=_PH_GATES | {self._MAC_SEATBELT})
        needle = f"reports required context {self._MAC_SEATBELT!r} from the post_merge phase"
        self.assertTrue(any(needle in e for e in errors), errors)

    def test_tests_phase_macos_proof_without_a_verdict_refused(self) -> None:
        content = self._with_macos(self._macos_job("wasi-confinement-macos", phase="tests"))
        errors = self.errors(content)
        needle = "tests-phase job 'wasi-confinement-macos' is aggregated by no required phase verdict"
        self.assertTrue(any(needle in e for e in errors), errors)

    def test_post_merge_macos_proof_needing_quick_check_refused(self) -> None:
        content = self._with_macos(
            self._macos_job("wasi-confinement-macos", phase="post_merge", needs="[changes, quick-check]")
        )
        errors = self.errors(content)
        needle = "job 'wasi-confinement-macos' (post_merge) needs 'quick-check' (cheap)"
        self.assertTrue(any(needle in e for e in errors), errors)

    def test_check_8_still_refuses_a_bare_pr_tier(self) -> None:
        """The canonical phase outputs are exempt from check 8's bare-PR lint;
        any other spelling still trips it."""
        _write(os.path.join(self.root, "workflows", "ci.yml"), _PH_OK)
        errors: list[str] = []
        check_merge_queue(_load(self.root, errors), set(), errors)
        self.assertEqual(errors, [])
        bad = _PH_OK.replace(
            "needs.changes.outputs.cheap == 'true'\n    steps:\n      - run: echo fmt",
            "github.event_name != 'pull_request'\n    steps:\n      - run: echo fmt",
            1,
        )
        self.assertNotEqual(bad, _PH_OK)
        _write(os.path.join(self.root, "workflows", "ci.yml"), bad)
        errors = []
        check_merge_queue(_load(self.root, errors), set(), errors)
        self.assertTrue(any("without `&& github.event_name != 'merge_group'`" in e for e in errors), errors)
