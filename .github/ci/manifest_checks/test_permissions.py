"""Refusal proofs for `manifest_checks.permissions`."""

from __future__ import annotations

import os
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import ci_suites
from manifest_checks import deterministic
from manifest_checks import fast_gate
from manifest_checks import merge_queue
from manifest_checks import model
from manifest_checks import one_ipe_build
from manifest_checks import permissions
from manifest_checks import phase_routing
from manifest_checks import pull_request_target
from manifest_checks import push_concurrency
from manifest_checks import release_only
from manifest_checks import release_parity
from manifest_checks import workflow_steps
from manifest_checks.testkit import verifier_sources, _TL_OK, _load, _write


class TestTypedWorkflowLoad(unittest.TestCase):
    """The one workflow load (`WorkflowSet.load`) parses each workflow into
    typed jobs and typed `needs:` once, refusing every other shape with its
    own `ErrorKind`; no check downstream of it raises on any shape."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name

    def load(self, text: str) -> model.WorkflowSet:
        _write(os.path.join(self.root, "workflows", "w.yml"), text)
        return model.WorkflowSet.load(self.root)

    def every_check(self, wfs: model.WorkflowSet) -> list[str]:
        """Every check that consumes the load, as `main` runs it: an
        exception from any of them fails the test (a crash is no verdict)."""
        errors = list(wfs.rendered())
        permissions.check_permissions(wfs, errors, {})
        deterministic.check_deterministic_set(wfs, errors)
        workflow_steps.check_workflow_steps(wfs, errors)
        merge_queue.check_merge_queue(wfs, {"w.yml"}, errors)
        release_only.check_release_only_skips(wfs, {"a"}, errors)
        fast_gate.check_fast_gate_first(wfs, {"a"}, errors)
        phase_routing.check_phase_routing(wfs, {"a"}, errors)
        pull_request_target.check_pull_request_target(wfs, errors)
        push_concurrency.check_push_concurrency(wfs, errors)
        one_ipe_build.check_one_ipe_build(wfs, errors, tracked=[])
        ci_suites.check_ci_suites_required(wfs, [], errors)
        release_parity.check_release_target_parity(wfs, errors)
        model.produced_contexts(wfs.jobs())
        return errors

    def assertRefusedWith(self, text: str, kind: str) -> None:
        wfs = self.load(text)
        rendered = wfs.rendered()
        self.assertTrue(any(f"[{kind}]" in e for e in rendered), (kind, rendered))
        self.assertTrue(any(f"[{kind}]" in e for e in self.every_check(wfs)), kind)

    def test_well_formed_workflow_loads_typed(self) -> None:
        wfs = self.load(_TL_OK)
        self.assertEqual(wfs.rendered(), [])
        wf = wfs.get("w.yml")
        assert wf is not None
        self.assertEqual({j.job_id: j.needs for j in wf.jobs}, {"a": (), "b": ("a",), "c": ("a", "b")})
        self.assertEqual([e for e in self.every_check(wfs) if "[" in e and e.endswith("]")], [])

    def test_document_not_a_mapping_refused(self) -> None:
        for text in ("- a\n- b\n", "just a scalar\n", ""):
            with self.subTest(text=text):
                self.assertRefusedWith(text, "DOCUMENT_NOT_MAPPING")
                self.assertIsNone(self.load(text).get("w.yml"))

    def test_invalid_yaml_refused(self) -> None:
        self.assertRefusedWith("jobs: [\n", "YAML_INVALID")

    def test_jobs_as_a_list_refused(self) -> None:
        self.assertRefusedWith(_TL_OK.split("jobs:")[0] + "jobs:\n  - a\n", "JOBS_NOT_MAPPING")

    def test_job_not_a_mapping_refused(self) -> None:
        self.assertRefusedWith(_TL_OK + "  d: 1\n", "JOB_NOT_MAPPING")

    def test_each_malformed_needs_has_its_own_kind(self) -> None:
        for value, kind in (
            ("''", "NEEDS_EMPTY_STRING"),
            ("false", "NEEDS_BOOL"),
            ("0", "NEEDS_NUMBER"),
            ("[]", "NEEDS_EMPTY_LIST"),
            ("null", "NEEDS_NULL"),
            ("{a: b}", "NEEDS_NOT_LIST"),
            ("[1]", "NEEDS_MEMBER_NOT_STRING"),
            ("['']", "NEEDS_MEMBER_EMPTY"),
            ("[a, a]", "NEEDS_DUPLICATE"),
            ("[a, nope]", "NEEDS_UNKNOWN"),
            ("nope", "NEEDS_UNKNOWN"),
        ):
            with self.subTest(needs=value):
                bad = _TL_OK.replace("needs: [a, b]", f"needs: {value}")
                self.assertNotEqual(bad, _TL_OK)
                self.assertRefusedWith(bad, kind)

    def test_malformed_needs_is_never_read_as_no_needs(self) -> None:
        # The refused job keeps no needs a downstream check could trust, and
        # the refusal stays on record for `main`.
        wfs = self.load(_TL_OK.replace("needs: [a, b]", "needs: false"))
        self.assertEqual(len(wfs.refusals), 1)
        self.assertIs(wfs.refusals[0].kind, model.ErrorKind.NEEDS_BOOL)

    def test_malformed_permissions_refused(self) -> None:
        self.assertRefusedWith(_TL_OK.replace("contents: read", "contents: bogus"), "PERMISSIONS_MALFORMED")
        self.assertRefusedWith(_TL_OK.replace("  contents: read\n", "  - read\n"), "PERMISSIONS_MALFORMED")

    def test_missing_workflow_permissions_refused(self) -> None:
        wfs = self.load(_TL_OK.replace("permissions:\n  contents: read\n", ""))
        self.assertEqual(wfs.rendered(), [])
        self.assertTrue(any("[PERMISSIONS_MISSING]" in e for e in self.every_check(wfs)))

    def test_live_tree_loads_clean(self) -> None:
        wfs = model.WorkflowSet.load(model.REPO_ROOT)
        self.assertEqual(wfs.rendered(), [])
        errors: list[str] = []
        permissions.check_permissions(wfs, errors)
        self.assertEqual(errors, [])

    def test_yaml_is_loaded_only_at_admitted_sites(self) -> None:
        """A second load of a workflow file is a second parser that can
        disagree with the first; each YAML load lives at one admitted site."""
        import ast  # noqa: PLC0415

        admitted = {
            ("manifest_checks/model.py", "WorkflowSet.load"): 1,
            ("manifest_checks/model.py", "read_manifest"): 1,
            ("manifest_checks/shared.py", "_read_action"): 1,
            ("manifest_checks/shared.py", "_dependabot_doc"): 1,
        }
        found: dict[tuple[str, str], int] = {}

        def visit(node: ast.AST, scope: str) -> None:
            for child in ast.iter_child_nodes(node):
                inner = scope
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    inner = f"{scope}.{child.name}" if scope else child.name
                if isinstance(child, ast.Call):
                    fn = child.func
                    name = fn.attr if isinstance(fn, ast.Attribute) else fn.id if isinstance(fn, ast.Name) else ""
                    if name in ("safe_load", "load", "full_load", "unsafe_load", "load_all", "safe_load_all") and (
                        not isinstance(fn, ast.Attribute)
                        or (isinstance(fn.value, ast.Name) and fn.value.id in ("yaml", "strict_yaml"))
                    ):
                        key = (source, scope)
                        found[key] = found.get(key, 0) + 1
                visit(child, inner)

        for source, path in verifier_sources():
            with open(path, encoding="utf-8") as f:
                visit(ast.parse(f.read()), "")
        self.assertEqual(found, admitted)


class TestNoForgingToken(unittest.TestCase):
    """T8: no token can write a commit status or a check run (a forged
    required context); every other write grant is a reviewed row."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name

    def errors(self, text: str, fname: str = "w.yml", grants: dict | None = None) -> list[str]:
        _write(os.path.join(self.root, "workflows", fname), text)
        errors: list[str] = []
        permissions.check_permissions(_load(self.root, errors), errors, {} if grants is None else grants)
        return errors

    def assertKind(self, kind: str, text: str, **kw: object) -> None:
        errors = self.errors(text, **kw)  # type: ignore[arg-type]
        self.assertTrue(any(e.endswith(f"[{kind}]") for e in errors), (kind, errors))

    def test_forging_grants_refused_at_every_level(self) -> None:
        for scope in ("statuses", "checks"):
            top = _TL_OK.replace("  contents: read\n", f"  contents: read\n  {scope}: write\n")
            job = _TL_OK.replace("  a:\n", f"  a:\n    permissions:\n      {scope}: write\n")
            for text, fname in ((top, "w.yml"), (job, "w.yml"), (top, "release.yml")):
                with self.subTest(scope=scope, fname=fname, text=text):
                    grants = {(fname, None, scope): "x", (fname, "a", scope): "x"}
                    self.assertKind("PERMISSIONS_FORGING", text, fname=fname, grants=grants)
        for text in (
            _TL_OK.replace("permissions:\n  contents: read\n", "permissions: write-all\n"),
            _TL_OK.replace("  a:\n", "  a:\n    permissions: write-all\n"),
        ):
            with self.subTest(text=text):
                errors = self.errors(text)
                self.assertTrue(any("is `write-all`" in e and e.endswith("[PERMISSIONS_FORGING]") for e in errors), errors)

    def test_unlisted_write_grant_refused_and_listed_admitted(self) -> None:
        text = _TL_OK.replace("  contents: read\n", "  contents: write\n")
        self.assertKind("WRITE_GRANT_UNLISTED", text)
        self.assertEqual(self.errors(text, grants={("w.yml", None, "contents"): "why"}), [])
        # A row binds its level: a workflow-level row does not admit a job grant.
        job = _TL_OK.replace("  a:\n", "  a:\n    permissions:\n      contents: write\n")
        self.assertKind("WRITE_GRANT_UNLISTED", job, grants={("w.yml", None, "contents"): "why"})

    def test_stale_write_grant_row_refused(self) -> None:
        for row in (("w.yml", None, "contents"), ("w.yml", "a", "actions"), ("gone.yml", None, "pages")):
            with self.subTest(row=row):
                self.assertKind("WRITE_GRANT_ROW_STALE", _TL_OK, grants={row: "why"})

    def test_live_grants_are_the_table(self) -> None:
        errors: list[str] = []
        permissions.check_permissions(_load(model.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])


class TestJobOutputs(unittest.TestCase):
    """A job output carries only step and needed-job outputs (and the event
    name): no token or secret reaches another job through it."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name

    def errors(self, outputs: str) -> list[str]:
        text = _TL_OK.replace("  a:\n", f"  a:\n    outputs:{outputs}\n")
        _write(os.path.join(self.root, "workflows", "w.yml"), text)
        errors: list[str] = []
        permissions.check_job_outputs(_load(self.root, errors), errors)
        return errors

    def test_admitted_reads(self) -> None:
        for value in (
            "${{ steps.s.outputs.tag }}",
            "${{ needs.j.outputs.plan }}",
            "${{ steps.s.outputs.code != 'false' }}",
            "${{ github.event_name != 'push' }}",
            "constant",
        ):
            with self.subTest(value=value):
                self.assertEqual(self.errors(f'\n      o: "{value}"'), [])

    def test_token_secret_and_other_reads_refused(self) -> None:
        for value in (
            "${{ github.token }}",
            "${{ GitHub.Token }}",
            "${{ secrets.GITHUB_TOKEN }}",
            "x-${{ github.token }}",
            "${{ toJSON(github) }}",
            "${{ github['token'] }}",
            "${{ github }}",
            "${{ env.TOKEN }}",
            "${{ steps.s.outputs.x || github.token }}",
            "${{ format('{0}', secrets.X) }}",
        ):
            with self.subTest(value=value):
                errors = self.errors(f'\n      o: "{value}"')
                self.assertTrue(any(e.endswith("[JOB_OUTPUT_UNREAD]") for e in errors), errors)

    def test_non_mapping_outputs_refused(self) -> None:
        errors = self.errors(" x")
        self.assertTrue(any(e.endswith("[JOB_OUTPUT_UNREAD]") for e in errors), errors)

    def test_live_outputs_pass(self) -> None:
        errors: list[str] = []
        permissions.check_job_outputs(_load(model.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])
