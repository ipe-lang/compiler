"""Refusal proofs for `manifest_checks.runtime_clippy`."""

from __future__ import annotations

import os
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks.testkit import _RCA_PG, _load, _write, check_runtime_clippy_all_targets


class TestRuntimeClippyAllTargets(unittest.TestCase):
    """Check 26: every host `cargo clippy` of the runtime lints every target."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, run: str, local: list[str]) -> list[str]:
        step = "\n".join(f"          {line}" for line in run.split("\n"))
        _write(
            os.path.join(self.root, "workflows", "ci.yml"),
            "on: push\njobs:\n  lint:\n    runs-on: ubuntu-latest\n    steps:\n"
            f"      - run: |\n{step}\n",
        )
        errors: list[str] = []
        wfs = _load(self.root, errors)
        found: list[str] = []
        check_runtime_clippy_all_targets(wfs, [{"context": "rt", "local": {"run": local}}], found)
        return found

    def test_all_targets_rows_admitted(self) -> None:
        self.assertEqual(self.errors(_RCA_PG, [_RCA_PG]), [])
        joined = "cargo clippy -p ipe-runtime-rust \\\n  --features db-postgres --all-targets -- -D warnings"
        self.assertEqual(self.errors(joined, []), [])

    def test_library_only_row_refused_in_every_package_spelling(self) -> None:
        for selector in ("-p ipe-runtime-rust", "-pipe-runtime-rust", "--package ipe-runtime-rust", "--package=ipe-runtime-rust"):
            row = f"cargo clippy {selector} --features full,db-postgres -- -D warnings"
            for run, local, where in ((row, [], "ci.yml job `lint`"), (_RCA_PG, [row], "manifest `rt` local.run")):
                errors = self.errors(run, local)
                self.assertEqual(len(errors), 1, (selector, errors))
                self.assertTrue(errors[0].startswith(f"check 26: {where}"), errors)

    def test_all_targets_after_the_separator_refused(self) -> None:
        row = "cargo clippy -p ipe-runtime-rust -- --all-targets -D warnings"
        self.assertEqual(len(self.errors(row, [])), 1)

    def test_continued_line_and_toolchain_refused(self) -> None:
        joined = "cargo +1.98.1 clippy \\\n  -p ipe-runtime-rust --features db-postgres -- -D warnings"
        self.assertEqual(len(self.errors(joined, [])), 1)

    def test_other_package_and_cross_target_rows_not_held(self) -> None:
        rows = [
            "cargo clippy -p ipe --features full -- -D warnings",
            "cargo clippy -p ipe-runtime-rust --target wasm32-unknown-unknown --lib -- -D warnings",
            "cargo build -p ipe-runtime-rust --lib",
            "cargo clippy --workspace --exclude ipe-runtime-rust -- -D warnings",
            "cargo clippy -p ipe-runtime-rust --target=wasm32-wasip1 --lib -- -D warnings",
        ]
        self.assertEqual(self.errors("\n".join(rows), rows), [])

    def test_a_host_target_row_is_held(self) -> None:
        for target in ("--target x86_64-unknown-linux-gnu", "--target=aarch64-apple-darwin",
                       "--target wasm32-unknown-unknown --target x86_64-unknown-linux-gnu"):
            row = f"cargo clippy -p ipe-runtime-rust {target} --lib -- -D warnings"
            self.assertEqual(len(self.errors(row, [])), 1, row)

    def test_a_row_naming_no_package_reaches_the_runtime(self) -> None:
        for row in ("cargo clippy --workspace -- -D warnings", "cargo clippy -- -D warnings",
                    "cargo clippy --workspace --exclude ipe -- -D warnings"):
            self.assertEqual(len(self.errors(row, [])), 1, row)

    def test_a_clippy_after_another_command_is_read(self) -> None:
        for row in ("cargo build -p ipe && cargo clippy -p ipe-runtime-rust -- -D warnings",
                    "true;cargo clippy -p ipe-runtime-rust -- -D warnings",
                    "(cargo clippy -p ipe-runtime-rust -- -D warnings)"):
            self.assertEqual(len(self.errors(row, [])), 1, row)

    def test_an_unsplittable_clippy_line_is_refused(self) -> None:
        row = "cargo clippy -p ipe-runtime-rust --features 'db -- -D warnings"
        errors = self.errors(_RCA_PG, [row])
        self.assertEqual(len(errors), 1, errors)
        self.assertIn("cannot be split", errors[0])

    def test_runtime_clippy_rows_accept_current_tree(self) -> None:
        errors: list[str] = []
        wfs = _load(model.REPO_ROOT, errors)
        manifest = model.read_manifest(model.MANIFEST)
        entries = manifest.get("checks") if isinstance(manifest, dict) else None
        check_runtime_clippy_all_targets(wfs, entries, errors)
        self.assertEqual(errors, [])
