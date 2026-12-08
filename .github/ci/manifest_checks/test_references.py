"""Refusal proofs for `manifest_checks.references`."""

from __future__ import annotations

import json
import os
import tempfile
import textwrap
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks import references
from manifest_checks.testkit import (
    _CS_MATRIX,
    _MR_CI,
    _MR_OTHER,
    _ManifestFixture,
    _load,
    _mr_entries,
    _write,
)


class TestManifestReferencesExist(_ManifestFixture):
    """A manifest entry names the workflow that really produces its context,
    a context that exists (or, for `delete`, one that no longer does), and
    job ids of its producer in `aggregates:`."""

    def test_consistent_manifest_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_producer_naming_another_existing_workflow_refused(self) -> None:
        self.assertKind("PRODUCER_MISMATCH", entries=self.with_entry("verdict", producer="other.yml"))

    def test_producer_naming_no_workflow_refused(self) -> None:
        self.assertKind("PRODUCER_UNKNOWN", entries=self.with_entry("changes", producer="nope.yml"))

    def test_informational_context_nothing_produces_refused(self) -> None:
        entries = [*_mr_entries(), {"context": "ghost", "disposition": "informational", "producer": "other.yml", "owner": "x"}]
        self.assertKind("CONTEXT_NOT_PRODUCED", entries=entries)

    def test_internal_entry_is_exempt_from_existence(self) -> None:
        entries = [*_mr_entries(), {"context": "ghost", "disposition": "informational", "producer": "other.yml",
                                    "owner": "x", "internal": True}]
        self.assertEqual(self.errors(entries=entries), [])

    def test_delete_entry_still_produced_refused(self) -> None:
        self.assertKind("DELETE_STILL_PRODUCED", entries=self.with_entry("o", disposition="delete", producer=None))

    def test_delete_entry_no_longer_produced_passes(self) -> None:
        entries = [*_mr_entries(), {"context": "gone", "disposition": "delete"}]
        self.assertEqual(self.errors(entries=entries), [])

    def test_unknown_job_in_aggregates_refused(self) -> None:
        errors = self.assertKind("AGGREGATE_UNKNOWN_JOB", entries=self.with_entry("verdict", aggregates=["a", "b", "nope"]))
        self.assertTrue(any("'nope'" in e for e in errors), errors)

    def test_context_name_in_aggregates_refused(self) -> None:
        self.assertKind("AGGREGATE_IS_CONTEXT", entries=self.with_entry("verdict", aggregates=["alpha", "b"]))

    def test_malformed_aggregates_refused(self) -> None:
        for bad in ("a", [], ["a", "a"], [1]):
            with self.subTest(aggregates=bad):
                self.assertKind("ENTRY_MALFORMED", entries=self.with_entry("verdict", aggregates=bad))

    def test_live_manifest_references_hold(self) -> None:
        errors: list[str] = []
        wfs = _load(model.REPO_ROOT, errors)
        references.check_manifest_references(wfs, model.load_manifest()["checks"], errors)
        self.assertEqual(errors, [])


class TestAggregatesBound(_ManifestFixture):
    """`aggregates:` is exactly the aggregator's `needs:` minus `changes`, in
    both directions, and the aggregator runs under `if: always()`."""

    def test_aggregator_needs_one_extra_job_refused(self) -> None:
        ci = _MR_CI.replace("needs: [changes, a, b]", "needs: [changes, a, b, c]") + (
            "  c:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo c\n"
        )
        entries = [*_mr_entries(), {"context": "c", "disposition": "gate", "producer": "ci.yml"}]
        errors = self.assertKind("AGGREGATES_NEEDS_MISMATCH", ci=ci, entries=entries)
        self.assertTrue(any("only in needs: ['c']" in e for e in errors), errors)

    def test_aggregates_naming_a_job_the_aggregator_does_not_need_refused(self) -> None:
        ci = _MR_CI.replace("needs: [changes, a, b]", "needs: [changes, a]")
        errors = self.assertKind("AGGREGATES_NEEDS_MISMATCH", ci=ci)
        self.assertTrue(any("only in aggregates: ['b']" in e for e in errors), errors)

    def test_aggregates_missing_a_needed_job_refused(self) -> None:
        errors = self.assertKind("AGGREGATES_NEEDS_MISMATCH", entries=self.with_entry("verdict", aggregates=["a"]))
        self.assertTrue(any("only in needs: ['b']" in e for e in errors), errors)

    def test_live_seal_slice_without_its_cover_aggregate_refused(self) -> None:
        # `seal-slice` needs the cover proof job; a manifest that drops it from
        # `aggregates:` no longer states the same fact as the workflow.
        wfs = _load(model.REPO_ROOT, [])
        entries = json.loads(json.dumps(model.load_manifest()["checks"]))
        (seal,) = [e for e in entries if e.get("context") == "seal-slice"]
        self.assertIn("seal-slice-cover", seal["aggregates"])
        seal["aggregates"] = [a for a in seal["aggregates"] if a != "seal-slice-cover"]
        errors: list[str] = []
        references.check_manifest_references(wfs, entries, errors)
        self.assertTrue(any("only in needs: ['seal-slice-cover']" in e for e in errors), errors)

    def test_aggregator_not_always_refused(self) -> None:
        for guard in ("if: success()\n    ", "if: \"!cancelled()\"\n    ", ""):
            with self.subTest(guard=guard):
                ci = _MR_CI.replace("if: always()\n    ", guard)
                self.assertKind("AGGREGATOR_NOT_ALWAYS", ci=ci)

    def test_aggregator_job_is_the_entry_job_else_the_context(self) -> None:
        ci = _MR_CI.replace("  verdict:\n", "  verdict-job:\n    name: verdict\n")
        errors = self.assertKind("AGGREGATOR_JOB_MISMATCH", ci=ci)
        self.assertTrue(any("is aggregated by job 'verdict-job'" in e for e in errors), errors)
        self.assertEqual(self.errors(ci=ci, entries=self.with_entry("verdict", job="verdict-job")), [])
        self.assertKind("AGGREGATOR_JOB_MISMATCH", entries=self.with_entry("verdict", job="other-job"))

    def test_malformed_entry_job_refused(self) -> None:
        for bad in ("", 3, "verdict", ["verdict-job"]):
            with self.subTest(job=bad):
                self.assertKind("ENTRY_MALFORMED", entries=self.with_entry("verdict", job=bad))
        entries = [*_mr_entries(), {"context": "x", "disposition": "gate", "producer": "ci.yml", "job": "a"}]
        self.assertKind("ENTRY_MALFORMED", entries=entries)


class TestContextUniqueAllWorkflows(_ManifestFixture):
    """A context stem (the name without its ` (…)` matrix suffix) names one
    job across every workflow, plumbing included."""

    def test_plumbing_job_named_like_a_gate_refused(self) -> None:
        self.assertTrue(model.Workflow("release.yml", {}, "", [], model.Workspace.NONE, None).is_plumbing)
        plumbing = _MR_OTHER.replace("  o:\n", "  shadow:\n    name: verdict\n")
        errors = self.assertKind("CONTEXT_STEM_SHARED", extra={"release.yml": plumbing})
        self.assertTrue(any(e.endswith("[CONTEXT_DUPLICATE]") for e in errors), errors)

    def test_matrix_build_beside_a_plain_build_refused(self) -> None:
        other = _MR_OTHER.replace("  o:\n", "  build:\n") + _CS_MATRIX
        entries = self.with_entry("o", context="build")
        self.assertKind("CONTEXT_STEM_SHARED", other=other, entries=entries)

    def test_one_stem_in_two_workflows_refused(self) -> None:
        other = _MR_OTHER + _CS_MATRIX
        ci = _MR_CI + _CS_MATRIX.replace("build-m", "build-n").replace("os: [x]", "os: [y]")
        self.assertKind("CONTEXT_STEM_SHARED", other=other, ci=ci)

    def test_suffixed_legs_of_one_workflow_admitted(self) -> None:
        # The install-smoke shape: two jobs, every context suffixed.
        other = _MR_OTHER + _CS_MATRIX + _CS_MATRIX.replace("build-m", "build-n").replace("os: [x]", "os: [y]")
        errors = self.errors(other=other)
        self.assertFalse([e for e in errors if "CONTEXT_" in e], errors)

    def test_live_context_stems_unique(self) -> None:
        errors: list[str] = []
        references.check_context_stems(_load(model.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])


class TestEnvContexts(unittest.TestCase):
    """A workflow- or job-level `env:` reads only the contexts GitHub
    evaluates there; any other context makes the file invalid and no job starts."""

    def errors(self, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as root:
            _write(os.path.join(root, "workflows", "ci.yml"), textwrap.dedent(text))
            errors: list[str] = []
            references.check_env_contexts(_load(root, errors), errors)
            return [e for e in errors if "[ENV_CONTEXT_UNAVAILABLE]" in e]

    def test_job_env_runner_context_refused(self) -> None:
        errors = self.errors("""\
            on: push
            jobs:
              a:
                runs-on: ubuntu-latest
                env:
                  LEDGER: ${{ runner.temp }}/built.txt
                steps:
                  - run: "true"
            """)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("`runner`", errors[0])

    def test_workflow_env_matrix_context_refused(self) -> None:
        errors = self.errors("""\
            on: push
            env:
              X: ${{ matrix.shard }}
            jobs:
              a:
                runs-on: ubuntu-latest
                steps:
                  - run: "true"
            """)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("`matrix`", errors[0])

    def test_allowed_contexts_and_step_env_pass(self) -> None:
        self.assertEqual(self.errors("""\
            on: push
            env:
              W: ${{ github.workspace }}/x
            jobs:
              a:
                runs-on: ubuntu-latest
                strategy:
                  matrix:
                    shard: [1]
                env:
                  L: ${{ github.workspace }}/.cache/built.txt
                  S: ${{ matrix.shard }}
                  N: ${{ needs.b.outputs.x || 'none' }}
                steps:
                  - run: "true"
                    env:
                      T: ${{ runner.temp }}
            """), [])

    def test_repo_workflows_pass(self) -> None:
        errors: list[str] = []
        references.check_env_contexts(_load(model.REPO_ROOT, errors), errors)
        self.assertEqual([e for e in errors if "[ENV_CONTEXT_UNAVAILABLE]" in e], [])
