"""Refusal proofs for `manifest_checks.deny_stale`."""

from __future__ import annotations

import os
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import deny_stale
from manifest_checks import model
from manifest_checks.testkit import _DENY_LINE, _load, _write


class TestDenyRefusesStaleExemptions(unittest.TestCase):
    """Check 31: every `cargo deny check` denies each stale-exemption code."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, run: str, local: list[object]) -> list[str]:
        step = "\n".join(f"          {line}" for line in run.split("\n"))
        _write(
            os.path.join(self.root, "workflows", "security.yml"),
            "on: push\njobs:\n  cargo-deny:\n    runs-on: ubuntu-latest\n    steps:\n"
            f"      - run: |\n{step}\n",
        )
        errors: list[str] = []
        wfs = _load(self.root, errors)
        found: list[str] = []
        deny_stale.check_deny_refuses_stale_exemptions(wfs, [{"context": "cargo-deny", "local": {"run": local}}], found)
        return found

    def test_every_code_denied_passes(self) -> None:
        self.assertEqual(self.errors(_DENY_LINE, [_DENY_LINE]), [])

    def test_glued_and_long_spellings_pass(self) -> None:
        codes = deny_stale.DENY_STALE_EXEMPTION_CODES
        spelled = " ".join(
            (f"-D{c}", f"--deny {c}", f"--deny={c}")[i % 3] for i, c in enumerate(codes)
        )
        line = f"cargo-deny check {spelled} advisories"
        self.assertEqual(self.errors(line, [{"cmd": line, "differs": "x"}]), [])

    def test_bare_check_refused_in_workflow_and_manifest(self) -> None:
        bare = "cargo deny check advisories bans licenses sources"
        for run, local, where in ((bare, [], "security.yml job `cargo-deny`"), (_DENY_LINE, [bare], "manifest `cargo-deny`")):
            with self.subTest(where=where):
                errors = self.errors(run, local)
                self.assertEqual(len(errors), 1, errors)
                self.assertTrue(errors[0].startswith(f"check 31: {where}"), errors)
                self.assertIn("advisory-not-detected", errors[0])

    def test_each_code_dropped_alone_refused(self) -> None:
        for code in deny_stale.DENY_STALE_EXEMPTION_CODES:
            with self.subTest(code=code):
                line = _DENY_LINE.replace(f"-D {code} ", "")
                self.assertNotEqual(line, _DENY_LINE)
                errors = self.errors(line, [])
                self.assertEqual(len(errors), 1, errors)
                self.assertIn(f"['{code}']", errors[0])

    def test_relevel_refused(self) -> None:
        for extra in ("-A advisory-not-detected", "-Wunused-wrapper", "--allow=denied", "--warn warnings"):
            with self.subTest(extra=extra):
                errors = self.errors(f"{_DENY_LINE} {extra}", [])
                self.assertEqual(len(errors), 1, errors)
                self.assertIn("re-levels", errors[0])

    def test_chained_and_path_spellings_refused(self) -> None:
        for run in (
            "true && cargo deny check advisories",
            "/usr/local/bin/cargo-deny check bans",
            "cargo deny --log-level warn check sources",
            "cargo +1.95 deny check advisories",
            "cargo --locked deny check bans",
            "RUST_LOG=warn cargo deny check licenses",
            "env FOO=1 cargo-deny check sources",
            "timeout 600 ~/.cargo/bin/cargo deny check advisories",
        ):
            with self.subTest(run=run):
                self.assertEqual(len(self.errors(f"{_DENY_LINE}\n{run}", [])), 1)

    def test_non_check_deny_lines_pass(self) -> None:
        for run in ("cargo deny fetch", "cargo install --locked cargo-deny", "cargo deny list"):
            with self.subTest(run=run):
                self.assertEqual(self.errors(f"{_DENY_LINE}\n{run}", []), [])

    def test_unsplittable_deny_line_refused(self) -> None:
        errors = self.errors(_DENY_LINE, ["cargo deny check 'advisories"])
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("cannot be split", errors[0])

    def test_no_workflow_deny_check_refused(self) -> None:
        errors = self.errors("cargo deny fetch", [_DENY_LINE])
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("no workflow runs `cargo deny check`", errors[0])

    def test_current_tree_passes(self) -> None:
        errors: list[str] = []
        wfs = _load(model.REPO_ROOT, errors)
        manifest = model.read_manifest(model.MANIFEST)
        entries = manifest.get("checks") if isinstance(manifest, dict) else None
        deny_stale.check_deny_refuses_stale_exemptions(wfs, entries, errors)
        self.assertEqual(errors, [])
