"""Refusal proofs for `manifest_checks.generated_wiring`."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import generated_wiring
from manifest_checks import model
from manifest_checks.testkit import _load


class TestGeneratedWiring(unittest.TestCase):
    """Check 34: the generated CI wiring equals its generated text, and each
    generated job loads as exactly its generated mapping, so a key written
    below an end marker (which YAML joins to the job above it) is refused."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = tmp.name
        shutil.copytree(os.path.join(model.REPO_ROOT, "workflows"), os.path.join(self.root, "workflows"))
        os.makedirs(os.path.join(self.root, "ci"))
        for name in ("check-manifest.yml", "deterministic-checks.json", "test-claims.yml", "required-set.json"):
            shutil.copyfile(os.path.join(model.REPO_ROOT, "ci", name), os.path.join(self.root, "ci", name))

    def errors(self) -> list[str]:
        errors: list[str] = []
        generated_wiring.check_generated_wiring(_load(self.root, []), errors)
        return errors

    def edit(self, old: str, new: str) -> None:
        path = os.path.join(self.root, "workflows", "ci.yml")
        with open(path, encoding="utf-8") as f:
            text = f.read()
        self.assertEqual(text.count(old), 1, old)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text.replace(old, new))

    def test_live_tree_is_clean(self) -> None:
        errors: list[str] = []
        generated_wiring.check_generated_wiring(_load(model.REPO_ROOT, []), errors)
        self.assertEqual(errors, [])

    def test_scratch_copy_is_clean(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_region_drift_refused(self) -> None:
        self.edit("    needs: [changes, test-prep, e2e, seal-slice-cover]\n", "    needs: [changes, test-prep, e2e]\n")
        self.assertEqual(self.errors(), [
            "check 34: .github/workflows/ci.yml: region 'verdict seal-slice' differs from its generated text; "
            "regenerate it: python3 .github/ci/generate_wiring.py --write",
        ])

    def test_key_below_an_end_marker_refused(self) -> None:
        for end, job in (("  # <<< generated: verdict seal-slice\n", "seal-slice"),
                         ("  # <<< generated: test-watchers\n", None)):
            with self.subTest(end=end):
                self.setUp()
                self.edit(end, end + "    continue-on-error: true\n")
                errors = self.errors()
                self.assertEqual(len(errors), 1, errors)
                self.assertIn("does not load as its generated text (a key outside the markers joins it)", errors[0])
                if job is not None:
                    self.assertIn(f"job {job!r}", errors[0])

    def test_generator_refusal_is_reported(self) -> None:
        self.edit("  # <<< generated: test-watchers\n", "")
        errors = self.errors()
        self.assertEqual(len(errors), 1, errors)
        self.assertTrue(errors[0].startswith("check 34: generate_wiring: ") and errors[0].endswith("; refused"), errors)
