"""Refusal proofs for `manifest_checks.deterministic`."""

from __future__ import annotations

import json
import os
import tempfile
import textwrap
import unittest
from unittest import mock

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import deterministic
from manifest_checks import merge_queue
from manifest_checks import model
from manifest_checks import permissions
from manifest_checks import phase_routing
from manifest_checks import shared as shared_mod
from manifest_checks.testkit import _load, _write


class TestDeterministicSetMasking(unittest.TestCase):
    """A deterministic check step runs unmasked, and its job's failure is
    never ignored (a job-level `if:` only skips, which never fires the
    cancel)."""

    def errors_for(self, job_extra: str, step_extra: str = "") -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            _write(
                os.path.join(tmp, "workflows", "ci.yml"),
                "name: ci\non: push\njobs:\n"
                "  clippy:\n    runs-on: ubuntu-latest\n" + textwrap.indent(job_extra, "    ")
                + "    steps:\n      - name: Run clippy\n        run: cargo clippy\n"
                + textwrap.indent(step_extra, "        ")
                + f"  {deterministic.CANCEL_WATCHER_JOB_ID}:\n    name: cancel\n    needs: [clippy]\n"
                "    runs-on: ubuntu-latest\n    steps:\n      - run: echo cancel\n",
            )
            errors: list[str] = []
            with mock.patch.object(
                deterministic, "load_deterministic_checks", lambda errs, root: [("clippy", "Run clippy")]
            ):
                deterministic.check_deterministic_set(_load(tmp, errors), errors)
            return errors

    def test_unmasked_check_and_a_path_filter_if_pass(self) -> None:
        self.assertEqual(self.errors_for(""), [])
        self.assertEqual(self.errors_for("if: needs.changes.outputs.code == 'true'\n"), [])

    def test_job_level_continue_on_error_is_refused(self) -> None:
        for value in ("true", "${{ true }}", "false"):
            with self.subTest(value=value):
                errors = self.errors_for(f"continue-on-error: {value}\n")
                self.assertTrue(any("job-level `continue-on-error:`" in e for e in errors), errors)

    def test_masked_check_step_is_refused(self) -> None:
        for extra in ("if: always()\n", "continue-on-error: true\n"):
            with self.subTest(extra=extra):
                errors = self.errors_for("", extra)
                self.assertTrue(any("must run unconditionally" in e for e in errors), errors)

    RELEASE_JOB_IF = "if: (needs.changes.outputs.code == 'true') || needs.changes.outputs.release_only == 'true'\n"

    def test_release_only_skip_in_a_trivial_pass_job_passes(self) -> None:
        self.assertEqual(self.errors_for(self.RELEASE_JOB_IF, f"if: {deterministic.RELEASE_ONLY_SKIP}\n"), [])

    def test_release_only_skip_without_the_job_disjunct_refused(self) -> None:
        for job_extra in ("", "if: needs.changes.outputs.code == 'true'\n",
                          "if: needs.changes.outputs.code == 'true' && needs.changes.outputs.release_only == 'true'\n"):
            with self.subTest(job_extra=job_extra):
                errors = self.errors_for(job_extra, f"if: {deterministic.RELEASE_ONLY_SKIP}\n")
                self.assertTrue(any("must run unconditionally" in e for e in errors), errors)

    def test_other_step_guard_in_a_trivial_pass_job_refused(self) -> None:
        for extra in (
            "if: needs.changes.outputs.release_only == 'true'\n",
            "if: always()\n",
            "if: needs.changes.outputs.release_only != 'true' || always()\n",
            f"if: {deterministic.RELEASE_ONLY_SKIP}\ncontinue-on-error: true\n",
            "continue-on-error: true\n",
        ):
            with self.subTest(extra=extra):
                errors = self.errors_for(self.RELEASE_JOB_IF, extra)
                self.assertTrue(any("must run unconditionally" in e for e in errors), errors)


class TestMergeGroupTestWatchers(unittest.TestCase):
    """The merge-group fail-fast watchers are exactly the jobs generated from
    `deterministic-checks.json`'s `test_watchers`, each equal to
    `generate_wiring.watcher_job` as loaded;
    every reshaping that could cancel a run on anything but a proven test red
    of its own producer, or outside the merge queue, is refused."""

    CI = os.path.join(model.REPO_ROOT, "workflows", "ci.yml")
    SSOT = os.path.join(model.REPO_ROOT, "ci", "deterministic-checks.json")
    WATCHER = shared_mod.TEST_WATCHER_PREFIX + "e2e"

    def setUp(self) -> None:
        with open(self.CI) as f:
            self.ci = f.read()
        with open(self.SSOT) as f:
            self.ssot = json.load(f)

    # A scratch tree holds ci.yml alone, so check 0 finds the other workflows'
    # grant rows stale and check 11 (handed no gate contexts) finds no tests
    # job aggregated by a required verdict: the unmutated copy's only errors,
    # dropped from every mutant's.
    NOISE = ("[WRITE_GRANT_ROW_STALE]", "is aggregated by no required phase verdict")

    def run_checks(self, ci: str, ssot: object, *, also: bool = False) -> list[str]:
        """`check_test_watchers` over a scratch tree holding `ci` and `ssot`;
        with `also`, checks 0 (permissions), 8 and 11 too, less `NOISE` that
        names no ci.yml grant."""
        return [
            e for e in self._run(ci, ssot, also)
            if not any(n in e for n in self.NOISE) or e.startswith("ci.yml: job")
        ]

    def _run(self, ci: str, ssot: object, also: bool) -> list[str]:
        with tempfile.TemporaryDirectory() as tmp:
            _write(os.path.join(tmp, "workflows", "ci.yml"), ci)
            _write(
                os.path.join(tmp, "ci", "deterministic-checks.json"),
                ssot if isinstance(ssot, str) else json.dumps(ssot),
            )
            errors: list[str] = []
            wfs = _load(tmp, errors)
            self.assertEqual(errors, [], "the scratch ci.yml must load clean")
            deterministic.check_test_watchers(wfs, errors)
            if also:
                permissions.check_permissions(wfs, errors)
                merge_queue.check_merge_queue(wfs, set(), errors)
                phase_routing.check_phase_routing(wfs, set(), errors)
            return errors

    def block(self, watcher: str | None = None) -> str:
        """One watcher job's text, up to the blank line that ends it."""
        head = f"\n  {watcher or self.WATCHER}:\n"
        start = self.ci.index(head) + 1
        return self.ci[start : self.ci.index("\n\n", start) + 1]

    def mutate(self, old: str, new: str) -> str:
        block = self.block()
        self.assertEqual(block.count(old), 1, old)
        return self.ci.replace(block, block.replace(old, new))

    def assertRefused(self, errors: list[str], *needles: str) -> None:
        for needle in needles:
            self.assertTrue(any(needle in e for e in errors), f"{needle!r} not in {errors}")

    def test_live_tree_is_clean(self) -> None:
        errors: list[str] = []
        deterministic.check_test_watchers(_load(model.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_live_watcher_set_is_the_ssot(self) -> None:
        wfs = model.WorkflowSet.load(model.REPO_ROOT)
        ids = {j.job_id for j in wfs.get("ci.yml").jobs if j.job_id.startswith(shared_mod.TEST_WATCHER_PREFIX)}
        self.assertEqual(ids, {shared_mod.TEST_WATCHER_PREFIX + p for p in self.ssot["test_watchers"]})

    def test_scratch_copy_is_clean(self) -> None:
        raw = self._run(self.ci, self.ssot, True)
        self.assertTrue(raw, "the scratch tree's known noise is present")
        self.assertEqual(self.run_checks(self.ci, self.ssot, also=True), [])

    def test_missing_watcher_refused(self) -> None:
        errors = self.run_checks(self.ci.replace(self.block(), ""), self.ssot)
        self.assertRefused(errors, f"test watcher {self.WATCHER!r} is missing")

    def test_watcher_not_in_generated_set_refused(self) -> None:
        ssot = dict(self.ssot, test_watchers=[p for p in self.ssot["test_watchers"] if p != "e2e"])
        errors = self.run_checks(self.ci, ssot, also=True)
        self.assertRefused(errors, f"job {self.WATCHER!r} is not a generated test watcher", "[WRITE_GRANT_UNLISTED]")

    def test_watcher_outside_ci_yml_refused(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            _write(os.path.join(tmp, "workflows", "ci.yml"), self.ci)
            _write(
                os.path.join(tmp, "workflows", "other.yml"),
                "name: o\non: push\npermissions: {}\njobs:\n"
                f"  {self.WATCHER}:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n",
            )
            _write(os.path.join(tmp, "ci", "deterministic-checks.json"), json.dumps(self.ssot))
            errors: list[str] = []
            deterministic.check_test_watchers(_load(tmp, errors), errors)
        self.assertRefused(errors, "test watchers live only in ci.yml")

    def test_extra_permission_refused(self) -> None:
        ci = self.mutate("      contents: read\n", "      contents: read\n      pull-requests: write\n")
        errors = self.run_checks(ci, self.ssot, also=True)
        self.assertRefused(errors, "is not its generated job (it differs at `permissions:`", "[WRITE_GRANT_UNLISTED]")

    def test_extra_job_key_refused(self) -> None:
        ci = self.mutate("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    continue-on-error: true\n")
        self.assertRefused(self.run_checks(ci, self.ssot), "is not its generated job (it differs at extra `continue-on-error:`")

    def test_not_merge_group_only_refused(self) -> None:
        for cond in ("failure()", "failure() && needs.changes.outputs.tests == 'true'", "always() && needs.changes.outputs.merge_group == 'true'"):
            with self.subTest(cond=cond):
                ci = self.mutate(f"    if: {shared_mod.TEST_WATCHER_IF}\n", f"    if: {cond}\n")
                errors = self.run_checks(ci, self.ssot, also=True)
                self.assertRefused(
                    errors, "is not its generated job (it differs at `if:`",
                    f"job {self.WATCHER!r} holds a write scope in a merge_group workflow",
                )

    def test_if_without_failure_refused(self) -> None:
        ci = self.mutate(f"    if: {shared_mod.TEST_WATCHER_IF}\n", "    if: needs.changes.outputs.merge_group == 'true'\n")
        errors = self.run_checks(ci, self.ssot, also=True)
        self.assertRefused(errors, "is not its generated job (it differs at `if:`", "routes by event outside the phase markers")

    def test_merge_group_marker_read_outside_a_watcher_refused(self) -> None:
        ci = self.ci.replace(f"\n  {self.WATCHER}:\n", "\n  watch-e2e:\n", 1)
        errors = self.run_checks(ci, self.ssot, also=True)
        self.assertRefused(errors, "routes by event outside the phase markers", "holds a write scope in a merge_group workflow")

    def test_marker_output_drift_refused(self) -> None:
        old = "      merge_group: ${{ github.event_name == 'merge_group' }}\n"
        self.assertEqual(self.ci.count(old), 1)
        for value in ("${{ true }}", "${{ github.event_name != 'pull_request' }}"):
            with self.subTest(value=value):
                errors = self.run_checks(self.ci.replace(old, f"      merge_group: {value}\n"), self.ssot)
                self.assertRefused(errors, "`changes` output 'merge_group' must be exactly")

    def test_needs_drift_refused(self) -> None:
        ci = self.mutate("    needs: [changes, e2e]\n", "    needs: [changes, e2e, test-run]\n")
        self.assertRefused(self.run_checks(ci, self.ssot), "is not its generated job (it differs at `needs:`")

    def test_cancel_on_an_unproven_red_refused(self) -> None:
        gate = "        if: steps.proof.outputs.cancel == 'true'\n"
        for old, new, step in (
            (gate, "", 3),
            (gate, "        if: steps.proof.outputs.cancel != 'false'\n", 3),
            (gate, "        if: always()\n", 3),
            ("--proven-test-red\n", "--decide\n", 2),
            ("        id: proof\n", "        id: proof\n        continue-on-error: true\n", 2),
            ("          PRODUCER: 'e2e'\n", "          PRODUCER: 'test-run'\n", 2),
        ):
            with self.subTest(old=old, new=new):
                self.assertRefused(self.run_checks(self.mutate(old, new), self.ssot), f"is not its generated job (it differs at step {step})")

    def test_extra_step_refused(self) -> None:
        ci = self.mutate("    steps:\n", "    steps:\n      - run: gh run cancel \"$GITHUB_RUN_ID\"\n")
        self.assertRefused(self.run_checks(ci, self.ssot), "is not its generated job (it differs at `steps:`")

    def test_unpinned_checkout_refused(self) -> None:
        for old, new in (
            ("            .github/ci/rerun_policy.py\n", "            .github/ci/\n"),
            ("persist-credentials: false", "persist-credentials: true"),
            ("actions/checkout@", "actions/checkout@v4 # "),
        ):
            with self.subTest(new=new):
                self.assertRefused(self.run_checks(self.mutate(old, new), self.ssot), "is not its generated job (it differs at step 1)")

    def test_leg_rule_must_pick_only_the_producer(self) -> None:
        ci = self.ci + "  impostor:\n    name: e2e (impostor)\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"
        self.assertRefused(self.run_checks(ci, self.ssot), "the leg rule over 'e2e' picks")

    def test_producer_must_be_a_tests_phase_job(self) -> None:
        ssot = dict(self.ssot, test_watchers=[*self.ssot["test_watchers"], "fmt"])
        self.assertRefused(self.run_checks(self.ci, ssot), "'fmt' is not a tests-phase job", "'cancel-on-test-red-fmt' is missing")
        ssot = dict(self.ssot, test_watchers=[*self.ssot["test_watchers"], "no-such-job"])
        self.assertRefused(self.run_checks(self.ci, ssot), "'no-such-job' is not a ci.yml producer job")

    def test_malformed_ssot_refused(self) -> None:
        for bad, needle in (
            ([], "must be a non-empty list"),
            ("e2e", "must be a non-empty list"),
            (["e2e", "e2e"], "more than once"),
            (["e2e", 3], "is not a job id"),
            (["e2e "], "is not a job id"),
            (["${{ x }}"], "is not a job id"),
        ):
            with self.subTest(bad=bad):
                self.assertRefused(self.run_checks(self.ci, dict(self.ssot, test_watchers=bad)), needle)
        self.assertRefused(self.run_checks(self.ci, dict(self.ssot, extra=[])), "top level must be an object")

    def test_absent_list_admits_no_watcher(self) -> None:
        ssot = {k: v for k, v in self.ssot.items() if k != "test_watchers"}
        self.assertRefused(self.run_checks(self.ci, ssot), f"job {self.WATCHER!r} is not a generated test watcher")

    def test_grants_derive_from_the_ssot(self) -> None:
        self.assertEqual(
            set(permissions.test_watcher_grants(self.ssot["test_watchers"])),
            {("ci.yml", shared_mod.TEST_WATCHER_PREFIX + p, "actions") for p in self.ssot["test_watchers"]},
        )
        self.assertFalse(any(jid and jid.startswith(shared_mod.TEST_WATCHER_PREFIX) for _, jid, _ in permissions.WRITE_GRANTS))

    def test_proof_reads_the_producer_context(self) -> None:
        """A named producer's watcher passes its context name, the name the
        job listing reports, never the job id."""
        self.assertIn(
            "PRODUCER: 'seal-modset (vendored emit model)'",
            self.block(shared_mod.TEST_WATCHER_PREFIX + "seal-modset-vendored"),
        )
