"""Refusal proofs for `manifest_checks.drift_untracked`."""

from __future__ import annotations

import os
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
import drift_assertion
from manifest_checks import model
from manifest_checks.testkit import _DU_MANIFEST, _DU_WF, _load, _write, check_drift_sees_untracked


class TestDriftSeesUntracked(unittest.TestCase):
    """Check 17: drift assertions never rest on `git diff --exit-code`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, wf: str = _DU_WF, manifest: str = _DU_MANIFEST) -> list[str]:
        _write(os.path.join(self.root, "workflows", "ci.yml"), wf)
        _write(os.path.join(self.root, "ci", "check-manifest.yml"), manifest)
        errors: list[str] = []
        check_drift_sees_untracked(_load(self.root, errors), errors)
        return errors

    def test_valid_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        check_drift_sees_untracked(_load(model.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_workflow_git_diff_exit_code_refused_in_every_spelling(self) -> None:
        for line in (
            "git diff --exit-code docs/reference/x.md",
            "git -C . diff --stat --exit-code docs/",
            "/usr/bin/git --no-pager diff --exit-code -- docs/",
            'g""it diff "--exit-code" docs/',
            "true && git diff --exit-code docs/",
            "bash <<'EOF'\n          git diff --exit-code docs/\n          EOF",
            "git diff --quiet docs/reference/x.md",
            "if git diff --quiet Cargo.lock; then echo same; fi",
            "git diff-index --quiet HEAD -- docs/",
            "git diff-files --exit-code",
            "sh -c 'git diff --quiet docs/'",
        ):
            with self.subTest(line=line):
                wf = _DU_WF.replace("tools/scripts/generated-unchanged.sh docs/reference/x.md docs/reference/x/", line)
                errors = self.errors(wf=wf)
                self.assertTrue(any("check 17: workflows/ci.yml job 'drift'" in e for e in errors), errors)

    def test_manifest_local_git_diff_exit_code_refused(self) -> None:
        for item in (
            "        - git diff --exit-code docs/reference/x.md\n",
            "        - cmd: git diff --exit-code docs/reference/x.md\n          differs: x\n",
        ):
            with self.subTest(item=item):
                bad = _DU_MANIFEST.replace("        - tools/scripts/generated-unchanged.sh docs/reference/x.md\n", item)
                errors = self.errors(manifest=bad)
                self.assertTrue(any("manifest context 'drift'" in e for e in errors), errors)

    def test_other_git_diffs_pass(self) -> None:
        for line in ("git diff --stat", "git diff --name-only origin/main", "git log --exit-code"):
            with self.subTest(line=line):
                self.assertEqual(self.errors(wf=_DU_WF.replace("./gen --repo-root .", line)), [])

    def test_parser_reads_both_spellings(self) -> None:
        parse = drift_assertion.parse
        self.assertEqual(
            [(a.paths, a.sees_untracked) for a in parse("./tools/scripts/generated-unchanged.sh a b/".split())],
            [(("a", "b/"), True)],
        )
        self.assertEqual(
            [(a.paths, a.sees_untracked) for a in parse("git -C . --no-pager diff --stat --exit-code HEAD -- a".split())],
            [(("a",), False)],
        )
        self.assertEqual(parse("git -C diff status --quiet".split()), [])
        self.assertEqual(parse("git log --exit-code a".split()), [])

    def test_yaml_workflow_and_local_action_are_read(self) -> None:
        _write(os.path.join(self.root, "workflows", "other.yaml"), _DU_WF.replace(
            "tools/scripts/generated-unchanged.sh docs/reference/x.md docs/reference/x/", "git diff --exit-code gen/"))
        for name in ("action.yml", "action.yaml"):
            _write(os.path.join(self.root, "actions", name.replace(".", "-"), name),
                   "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: git diff --quiet gen/\n")
        errors = self.errors()
        self.assertTrue(any("workflows/other.yaml job 'drift'" in e for e in errors), errors)
        for name in ("action.yml", "action.yaml"):
            path = f"actions/{name.replace('.', '-')}/{name} composite steps"
            self.assertTrue(any(path in e for e in errors), (path, errors))

    def test_unreadable_inputs_refused(self) -> None:
        self.assertTrue(any("[YAML_INVALID]" in e for e in self.errors(wf="jobs: [\n")))
        self.assertTrue(any("no `checks:` list" in e for e in self.errors(manifest="checks: 1\n")))
