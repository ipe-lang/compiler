"""Refusal proofs for `manifest_checks.feature_coverage`."""

from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import feature_coverage
from manifest_checks import model
from manifest_checks.testkit import (
    _FC_CI,
    _FC_ENTRIES,
    _FC_FILES,
    _load,
    _write,
    check_feature_coverage,
)


class TestFeatureCoverage(unittest.TestCase):
    """Check 22: every cargo feature is compiled by a required ci.yml job."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.root = os.path.join(self.repo, ".github")
        self.files = dict(_FC_FILES)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, ci: str = _FC_CI, entries: list[dict] | None = None) -> list[str]:
        for rel, text in self.files.items():
            _write(os.path.join(self.repo, rel), text)
        _write(os.path.join(self.root, "workflows", "ci.yml"), ci)
        errors: list[str] = []
        check_feature_coverage(_load(self.root, errors), _FC_ENTRIES if entries is None else entries, errors, tracked=sorted(self.files))
        return errors

    def assertRefused(self, ci: str, needle: str) -> None:
        errors = self.errors(ci)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def with_wasi_run(self, run: str) -> str:
        return _FC_CI.replace("cargo clippy -p ipe --features wasi_run,signing --all-targets", run)

    def test_valid_workspace_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_repo_passes(self) -> None:
        errors: list[str] = []
        check_feature_coverage(_load(model.REPO_ROOT, errors), model.load_manifest()["checks"], errors)
        self.assertEqual(errors, [])

    def test_uncovered_feature_refused(self) -> None:
        self.assertRefused(self.with_wasi_run("cargo clippy -p ipe --features wasi_run --all-targets"), "'signing'")

    def test_misspelled_feature_value_refused(self) -> None:
        self.assertRefused(
            self.with_wasi_run("cargo clippy -p ipe --features wasi_run,sign1ng --all-targets"), "'signing'"
        )

    def test_every_feature_flag_spelling_covers(self) -> None:
        for run in (
            "cargo clippy -p ipe -F wasi_run,signing --all-targets",
            "cargo clippy -p ipe --features=wasi_run --features signing --all-targets",
            "cargo clippy -p ipe --features ipe/wasi_run,ipe/signing --all-targets",
            "cargo clippy -p ipe --all-features --all-targets",
        ):
            with self.subTest(run=run):
                self.assertEqual(self.errors(self.with_wasi_run(run)), [])

    def test_a_feature_another_feature_lists_is_covered_through_it(self) -> None:
        self.files["src/ipe-cli/Cargo.toml"] = self.files["src/ipe-cli/Cargo.toml"].replace(
            "wasi_run = []\n", 'wasi_run = []\nfull = ["signing", "wasi_run"]\n'
        )
        self.assertRefused(_FC_CI, "'full'")
        self.assertEqual(self.errors(self.with_wasi_run("cargo clippy -p ipe --features full --all-targets")), [])

    def test_all_features_covers_only_the_selected_members(self) -> None:
        self.assertRefused(self.with_wasi_run("cargo clippy -p ipe_ffi --all-features"), "'signing'")

    def test_dev_dependency_edge_covers_when_tests_compile(self) -> None:
        self.assertEqual(self.errors(), [])
        errors = self.errors(
            self.with_wasi_run("cargo clippy -p ipe --features wasi_run,signing").replace(
                "cargo nextest run -p ipe", "cargo check -p ipe"
            )
        )
        self.assertTrue(any("'testing'" in e for e in errors), errors)

    def test_normal_dependency_edge_covers(self) -> None:
        self.files["src/ipe-cli/Cargo.toml"] = self.files["src/ipe-cli/Cargo.toml"].replace(
            "[dev-dependencies]", "[dependencies]"
        )
        ci = self.with_wasi_run("cargo check -p ipe --features wasi_run,signing").replace(
            "cargo nextest run -p ipe", "cargo check -p ipe"
        )
        self.assertEqual(self.errors(ci), [])

    def test_optional_dependency_edge_covers_nothing(self) -> None:
        self.files["src/ipe-cli/Cargo.toml"] = self.files["src/ipe-cli/Cargo.toml"].replace(
            "[dev-dependencies]\nipe_ffi = {", "[dependencies]\nipe_ffi = { optional = true,"
        )
        ci = self.with_wasi_run("cargo check -p ipe --features wasi_run,signing").replace(
            "cargo nextest run -p ipe", "cargo check -p ipe"
        )
        self.assertRefused(ci, "'testing'")

    def test_feature_in_a_non_required_job_refused(self) -> None:
        ci = self.with_wasi_run("cargo clippy -p ipe --all-targets")
        self.assertRefused(ci, "'wasi_run'")
        self.assertRefused(ci, "'signing'")

    def test_masked_job_or_step_covers_nothing(self) -> None:
        masked_job = _FC_CI.replace("  wasi-run:\n", "  wasi-run:\n    continue-on-error: true\n")
        self.assertRefused(masked_job, "'signing'")
        masked_step = _FC_CI.replace(
            "      - run: cargo clippy -p ipe --features", "      - if: false\n        run: cargo clippy -p ipe --features"
        )
        self.assertRefused(masked_step, "'signing'")
        dead_job = _FC_CI.replace("  wasi-run:\n", "  wasi-run:\n    if: false\n")
        self.assertRefused(dead_job, "'signing'")

    def test_conditional_step_covers_nothing(self) -> None:
        conditional = _FC_CI.replace(
            "      - run: cargo clippy -p ipe --features",
            "      - if: github.event_name == 'workflow_dispatch'\n        run: cargo clippy -p ipe --features",
        )
        errors = self.errors(conditional)
        self.assertTrue(
            any("feature 'signing'" in e and "enabled by no command" in e for e in errors), errors
        )

    RELEASE_JOB = "  wasi-run:\n    if: (needs.changes.outputs.code == 'true') || needs.changes.outputs.release_only == 'true'\n"

    def release_skip(self, step_if: str, job: str | None = None) -> str:
        ci = _FC_CI.replace(
            "      - run: cargo clippy -p ipe --features",
            f"      - if: {step_if}\n        run: cargo clippy -p ipe --features",
        )
        return ci.replace("  wasi-run:\n", self.RELEASE_JOB if job is None else job)

    def test_release_only_skip_in_a_trivial_pass_job_covers(self) -> None:
        self.assertEqual(self.errors(self.release_skip("needs.changes.outputs.release_only != 'true'")), [])

    def test_release_only_skip_without_the_job_disjunct_covers_nothing(self) -> None:
        for job in ("  wasi-run:\n",
                    "  wasi-run:\n    if: needs.changes.outputs.code == 'true'\n",
                    "  wasi-run:\n    if: needs.changes.outputs.code == 'true' && needs.changes.outputs.release_only == 'true'\n"):
            with self.subTest(job=job):
                self.assertRefused(self.release_skip("needs.changes.outputs.release_only != 'true'", job), "'signing'")

    def test_other_step_guard_in_a_trivial_pass_job_covers_nothing(self) -> None:
        for step_if in ("needs.changes.outputs.release_only == 'true'",
                        "needs.changes.outputs.release_only != 'false'",
                        "needs.changes.outputs.release_only != 'true' || always()",
                        "needs.changes.outputs.release_only != 'true'\n        continue-on-error: true"):
            with self.subTest(step_if=step_if):
                self.assertRefused(self.release_skip(step_if), "'signing'")

    def test_release_only_skip_inside_a_local_action_covers_nothing(self) -> None:
        action = (
            "runs:\n  using: composite\n  steps:\n"
            "    - if: needs.changes.outputs.release_only != 'true'\n"
            "      shell: bash\n      run: cargo clippy -p ipe --features wasi_run,signing\n"
        )
        self.files[".github/actions/feat/action.yml"] = action
        ci = _FC_CI.replace(
            "      - run: cargo clippy -p ipe --features wasi_run,signing --all-targets",
            "      - uses: ./.github/actions/feat",
        ).replace("  wasi-run:\n", self.RELEASE_JOB)
        self.assertRefused(ci, "'signing'")

    def test_conditional_step_inside_a_local_action_covers_nothing(self) -> None:
        action = (
            "runs:\n  using: composite\n  steps:\n"
            "    - IF\n      shell: bash\n      run: cargo clippy -p ipe --features wasi_run,signing\n"
        )
        ci = _FC_CI.replace(
            "      - run: cargo clippy -p ipe --features wasi_run,signing --all-targets",
            "      - uses: ./.github/actions/feat",
        )
        self.files[".github/actions/feat/action.yml"] = action.replace("IF\n      ", "")
        self.assertEqual(self.errors(ci), [])
        self.files[".github/actions/feat/action.yml"] = action.replace("IF", "if: inputs.full == 'true'")
        self.assertRefused(ci, "'signing'")

    def test_weak_dependency_feature_covers_nothing(self) -> None:
        self.files["src/ipe-cli/Cargo.toml"] = self.files["src/ipe-cli/Cargo.toml"].replace(
            "signing = []\n", 'signing = ["ipe_ffi?/extra"]\n'
        )
        self.files["src/compiler/ffi/Cargo.toml"] += "extra = []\n"
        self.assertRefused(_FC_CI, "'extra'")
        self.files["src/ipe-cli/Cargo.toml"] = self.files["src/ipe-cli/Cargo.toml"].replace(
            "ipe_ffi?/extra", "ipe_ffi/extra"
        )
        self.assertEqual(self.errors(), [])

    def test_workspace_exclude_is_not_counted(self) -> None:
        self.assertRefused(
            self.with_wasi_run("cargo clippy --workspace --exclude ipe-runtime-rust --all-features"), "'signing'"
        )

    def test_unreadable_feature_command_refused(self) -> None:
        self.assertRefused(
            self.with_wasi_run("cargo xtask-alias -p ipe --features wasi_run,signing"), "cannot be read"
        )

    def test_unreadable_command_without_features_is_not_a_feature_claim(self) -> None:
        ci = _FC_CI.replace("      - run: cargo nextest run -p ipe\n", "      - run: cargo xtask-alias\n      - run: cargo nextest run -p ipe\n")
        self.assertEqual(self.errors(ci), [])

    def test_exemption_is_exactly_the_runtime_crate(self) -> None:
        self.assertEqual(sorted(feature_coverage.FEATURE_COVERAGE_EXEMPT), ["src/runtime/rust"])
        with mock.patch.object(feature_coverage, "FEATURE_COVERAGE_EXEMPT", {}):
            self.assertRefused(_FC_CI, "'async'")

    def test_stale_exemption_refused(self) -> None:
        with mock.patch.object(
            feature_coverage, "FEATURE_COVERAGE_EXEMPT", {"src/runtime/rust": "x", "src/nowhere": "x"}
        ):
            self.assertRefused(_FC_CI, "names 'src/nowhere'")
        self.files["src/runtime/rust/Cargo.toml"] = '[package]\nname = "ipe-runtime-rust"\n'
        self.assertRefused(_FC_CI, "names 'src/runtime/rust'")
