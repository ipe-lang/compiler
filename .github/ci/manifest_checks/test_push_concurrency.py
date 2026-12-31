"""Refusal proofs for `manifest_checks.push_concurrency`."""

from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks import push_concurrency
from manifest_checks.testkit import (
    _MERGE_GROUP_WF,
    _PUSH_WF,
    _load,
    _write,
    check_concurrency_sites,
    check_push_concurrency,
)


class TestPushConcurrency(unittest.TestCase):
    """Check 13: two pushes to one branch never share a concurrency group."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str, name: str = "w.yml", extra: dict[str, str] | None = None) -> list[str]:
        _write(os.path.join(self.root, "workflows", name), content)
        for n, c in (extra or {}).items():
            _write(os.path.join(self.root, "workflows", n), c)
        errors: list[str] = []
        with mock.patch.dict(push_concurrency.LATEST_WINS_PUSH_GROUPS, {}, clear=True):
            check_push_concurrency(_load(self.root, errors), errors)
        return errors

    def group(self, group: str) -> list[str]:
        return self.errors(_PUSH_WF.replace("GROUP", group))

    def assertRefused(self, group: str, needle: str) -> None:
        errors = self.group(group)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_per_sha_push_group_passes(self) -> None:
        self.assertEqual(self.group("${{ github.workflow }}-${{ github.event_name == 'push' && github.sha || github.ref }}"), [])

    def test_plain_sha_and_run_id_groups_pass(self) -> None:
        self.assertEqual(self.group("w-${{ github.sha }}"), [])
        self.assertEqual(self.group("w-${{ github.run_id }}"), [])

    def test_event_name_compared_without_case(self) -> None:
        self.assertEqual(self.group("w-${{ github.event_name == 'PUSH' && github.sha || github.ref }}"), [])

    def test_no_concurrency_passes(self) -> None:
        self.assertEqual(self.errors(_PUSH_WF.replace("concurrency:\n  group: GROUP\n  cancel-in-progress: true\n", "")), [])

    def test_non_push_workflow_ignored(self) -> None:
        self.assertEqual(self.errors(_PUSH_WF.replace("  push:\n    branches: [main]\n", "").replace("GROUP", "fixed")), [])

    def test_per_ref_group_refused(self) -> None:
        self.assertRefused("${{ github.workflow }}-${{ github.ref }}", "same for two pushes")

    def test_constant_group_refused(self) -> None:
        self.assertRefused("pages", "same for two pushes")

    def test_sha_only_off_push_refused(self) -> None:
        self.assertRefused("w-${{ github.event_name == 'pull_request' && github.sha || github.ref }}", "same for two pushes")

    def test_negated_event_test_refused(self) -> None:
        self.assertRefused("w-${{ !(github.event_name == 'push') && github.sha || github.ref }}", "same for two pushes")

    def test_string_shorthand_concurrency_refused(self) -> None:
        errors = self.errors(_PUSH_WF.replace("concurrency:\n  group: GROUP\n  cancel-in-progress: true\n", "concurrency: w-${{ github.ref }}\n"))
        self.assertTrue(any("same for two pushes" in e for e in errors), errors)

    def test_job_level_group_refused(self) -> None:
        wf = _PUSH_WF.replace("GROUP", "w-${{ github.sha }}").replace(
            "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    concurrency:\n      group: j-${{ github.ref }}\n"
        )
        errors = self.errors(wf)
        self.assertTrue(any("job 'j'" in e and "same for two pushes" in e for e in errors), errors)

    def test_unknown_context_refused(self) -> None:
        self.assertRefused("w-${{ github.event.head_commit.id }}", "cannot resolve")
        self.assertRefused("w-${{ env.X }}", "cannot resolve")
        self.assertRefused("w-${{ github.actor }}", "cannot resolve")

    def test_function_refused(self) -> None:
        self.assertRefused("${{ format('w-{0}', github.sha) }}", "does not evaluate")

    def test_mixed_type_comparison_refused(self) -> None:
        self.assertRefused("w-${{ github.sha == true && github.sha || github.ref }}", "different types")

    def test_number_literal_refused(self) -> None:
        self.assertRefused("w-${{ github.sha == 1 && github.sha || github.ref }}", "number literal")

    def test_unparseable_group_refused(self) -> None:
        self.assertRefused("w-${{ github.sha", "cannot prove")

    def test_non_string_group_refused(self) -> None:
        errors = self.errors(_PUSH_WF.replace("group: GROUP", "group: [a]"))
        self.assertTrue(any("no string `group`" in e for e in errors), errors)

    def test_unreadable_triggers_refused(self) -> None:
        errors = self.errors(_PUSH_WF.replace("on:\n  push:\n    branches: [main]\n  pull_request:\n", "on: 3\n"))
        self.assertTrue(any("cannot tell whether it runs on push" in e for e in errors), errors)

    def test_latest_wins_entry_exempts_and_must_exist(self) -> None:
        _write(os.path.join(self.root, "workflows", "w.yml"), _PUSH_WF.replace("GROUP", "pages"))
        errors: list[str] = []
        with mock.patch.dict(push_concurrency.LATEST_WINS_PUSH_GROUPS, {"w.yml": "r", "gone.yml": "r"}, clear=True):
            check_push_concurrency(_load(self.root, errors), errors)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("gone.yml", errors[0])

    def test_live_workflows_pass(self) -> None:
        errors: list[str] = []
        check_push_concurrency(_load(model.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_every_live_exemption_carries_a_reason(self) -> None:
        for name, why in push_concurrency.LATEST_WINS_PUSH_GROUPS.items():
            self.assertTrue(why.strip(), name)


class TestMergeGroupConcurrency(unittest.TestCase):
    """Check 13: merge-group runs never serialize the queue nor stall behind a stale run."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, content: str) -> list[str]:
        _write(os.path.join(self.root, "workflows", "w.yml"), content)
        errors: list[str] = []
        with mock.patch.dict(push_concurrency.LATEST_WINS_PUSH_GROUPS, {}, clear=True):
            check_push_concurrency(_load(self.root, errors), errors)
        return errors

    def site(self, group: str, cancel: str) -> list[str]:
        return self.errors(_MERGE_GROUP_WF.replace("GROUP", group).replace("CANCEL", cancel))

    def assertRefused(self, errors: list[str], needle: str) -> None:
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_ref_keyed_group_without_merge_group_cancel_refused(self) -> None:
        errors = self.site(
            "${{ github.workflow }}-${{ github.event_name == 'push' && github.sha || github.ref }}",
            "${{ github.event_name == 'pull_request' }}",
        )
        self.assertRefused(errors, "waits behind the stale one")

    def test_constant_group_refused(self) -> None:
        self.assertRefused(self.site("queue", "true"), "runs one entry at a time")

    def test_head_ref_group_refused(self) -> None:
        self.assertRefused(self.site("w-${{ github.head_ref }}", "true"), "cannot resolve for a merge_group run")
        self.assertRefused(self.site("w-${{ github.base_ref }}", "true"), "cannot resolve for a merge_group run")

    def test_job_level_site_without_cancel_refused(self) -> None:
        wf = (
            _MERGE_GROUP_WF.replace("GROUP", "w-${{ github.ref }}")
            .replace("CANCEL", "true")
            .replace("    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    concurrency:\n      group: j-${{ github.ref }}\n")
        )
        errors = self.errors(wf)
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("job 'j'", errors[0])
        self.assertIn("waits behind the stale one", errors[0])

    def test_absent_cancel_counts_as_false(self) -> None:
        wf = _MERGE_GROUP_WF.replace("  cancel-in-progress: CANCEL\n", "").replace("GROUP", "w-${{ github.ref }}")
        self.assertRefused(self.errors(wf), "waits behind the stale one")

    def test_cancel_not_one_expression_refused(self) -> None:
        self.assertRefused(self.site("w-${{ github.ref }}", "'true'"), "is not exactly one")
        self.assertRefused(self.site("w-${{ github.ref }}", "x-${{ true }}"), "is not exactly one")
        self.assertRefused(self.site("w-${{ github.ref }}", "[a]"), "neither a boolean nor an expression")
        self.assertRefused(self.site("w-${{ github.ref }}", "${{ github.actor == 'x' }}"), "cannot resolve")

    def test_sha_keyed_group_without_cancel_passes(self) -> None:
        self.assertEqual(self.site("w-${{ github.sha }}", "false"), [])

    def test_ref_keyed_group_with_merge_group_cancel_passes(self) -> None:
        cancel = "${{ github.event_name == 'pull_request' || github.event_name == 'merge_group' }}"
        self.assertEqual(self.site("${{ github.workflow }}-${{ github.ref }}", cancel), [])
        self.assertEqual(self.site("w-${{ github.ref }}", "true"), [])

    def test_workflow_without_merge_group_ignored(self) -> None:
        wf = _MERGE_GROUP_WF.replace("  merge_group:\n", "").replace("GROUP", "queue").replace("CANCEL", "false")
        self.assertEqual(self.errors(wf), [])


class TestConcurrencySites(unittest.TestCase):
    """Every `concurrency:` site is a reviewed row."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name

    def errors(self, text: str, table: dict) -> list[str]:
        _write(os.path.join(self.root, "workflows", "w.yml"), text)
        errors: list[str] = []
        check_concurrency_sites(_load(self.root, errors), errors, table)
        return errors

    def assertKind(self, kind: str, text: str, table: dict) -> None:
        errors = self.errors(text, table)
        self.assertTrue(any(e.endswith(f"[{kind}]") for e in errors), (kind, errors))

    def test_listed_site_admitted_and_any_drift_refused(self) -> None:
        text = _PUSH_WF.replace("GROUP", "g")
        self.assertEqual(self.errors(text, {("w.yml", None): ("g", True)}), [])
        self.assertKind("CONCURRENCY_SITE_UNLISTED", text, {})
        for row in (("other", True), ("g", False), ("g", None), ("g", 1)):
            with self.subTest(row=row):
                self.assertKind("CONCURRENCY_SITE_CHANGED", text, {("w.yml", None): row})
        job = text.replace("jobs:\n  j:\n", "jobs:\n  j:\n    concurrency: h\n")
        self.assertKind("CONCURRENCY_SITE_UNLISTED", job, {("w.yml", None): ("g", True)})

    def test_stale_row_refused(self) -> None:
        self.assertKind("CONCURRENCY_ROW_STALE", _PUSH_WF.replace("GROUP", "g"), {("gone.yml", None): ("g", None)})

    def test_live_sites_are_the_table(self) -> None:
        errors: list[str] = []
        check_concurrency_sites(_load(model.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])
