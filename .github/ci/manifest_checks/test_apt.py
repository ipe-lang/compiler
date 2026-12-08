"""Refusal proofs for `manifest_checks.apt`."""

from __future__ import annotations

import os
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks.testkit import _APT_ACTION, _APT_WF, _load, _write, check_apt_one_path


class TestAptOnePath(unittest.TestCase):
    """Check 27: every apt package install runs the one apt action."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, wf_run: str = "bwrap --version", action_run: str = "true", apt_run: str = "sudo apt-get install -y x") -> list[str]:
        _write(os.path.join(self.root, "workflows", "ci.yml"), _APT_WF.format(run=wf_run))
        _write(os.path.join(self.root, "actions", "other", "action.yml"), _APT_ACTION.format(run=action_run))
        _write(os.path.join(self.root, "actions", "apt-install", "action.yml"), _APT_ACTION.format(run=apt_run))
        errors: list[str] = []
        check_apt_one_path(_load(self.root, errors), errors)
        return errors

    def test_control_passes(self) -> None:
        # The apt action itself runs apt; other runs naming apt paths and
        # sibling tools pass.
        self.assertEqual(self.errors(), [])
        for run in ("apt-cache policy bubblewrap", "cat /etc/apt/apt-mirrors.txt", "echo adapt-get aptly"):
            with self.subTest(run=run):
                self.assertEqual(self.errors(wf_run=run, action_run=run), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        check_apt_one_path(_load(model.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_bare_install_refused(self) -> None:
        errors = self.errors(wf_run="sudo apt-get update && sudo apt-get install -y ripgrep")
        self.assertTrue(any("check 27: workflows/ci.yml job 'jail' step 2 runs apt" in e for e in errors), errors)

    def test_every_spelling_refused(self) -> None:
        for run in (
            "sudo apt-get -y install bubblewrap",
            "sudo apt install -y bubblewrap",
            "/usr/bin/apt-get install -y x",
            "sudo timeout 60 aptitude install -y x",
            'sudo ap""t-get install -y x',
            "sudo 'apt-get' install -y x",
            "apt-get update",
        ):
            with self.subTest(run=run):
                errors = self.errors(wf_run=repr(run))
                self.assertTrue(any("check 27: workflows/ci.yml" in e for e in errors), errors)
                errors = self.errors(action_run=repr(run))
                self.assertTrue(any("check 27: actions/other/action.yml composite steps step 1 runs apt" in e for e in errors), errors)

    def test_unreadable_action_refused(self) -> None:
        _write(os.path.join(self.root, "actions", "broken", "action.yml"), "runs: [\n")
        errors = self.errors()
        self.assertTrue(any("check 27: cannot read" in e for e in errors), errors)
