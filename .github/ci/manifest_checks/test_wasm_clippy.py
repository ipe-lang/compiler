"""Refusal proofs for `manifest_checks.wasm_clippy`."""

from __future__ import annotations

import os
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks.testkit import (
    _WC_BUILD_B,
    _WC_BUILD_D,
    _WC_CLAIMS,
    _WC_LEG_A,
    _WC_LEG_B,
    _WC_LEG_D,
    _WC_OK,
    _WC_ROOT,
    _WC_RT,
    _load,
    _wc_ci,
    _wc_step,
    _write,
    check_wasm_clippy_legs,
)


class TestWasmClippyLegs(unittest.TestCase):
    """Check 25: every wasm32 build and test feature set has a `-D warnings` lint leg."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.root = os.path.join(self.repo, ".github")
        for rel, text in (
            ("Cargo.toml", _WC_ROOT),
            ("rt/Cargo.toml", _WC_RT),
            (".github/ci/test-claims.yml", _WC_CLAIMS),
        ):
            _write(os.path.join(self.repo, rel), text)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(self, *steps: str) -> list[str]:
        _write(os.path.join(self.root, "workflows", "ci.yml"), _wc_ci(*steps))
        errors: list[str] = []
        check_wasm_clippy_legs(_load(self.root, errors), errors)
        return errors

    def assertRefused(self, steps: tuple[str, ...], needle: str) -> None:
        errors = self.errors(*steps)
        self.assertTrue(any(needle in e and e.startswith("check 25:") for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_legs_pass(self) -> None:
        self.assertEqual(self.errors(*_WC_OK), [])

    def test_wasm_clippy_legs_accept_current_tree(self) -> None:
        errors: list[str] = []
        check_wasm_clippy_legs(_load(model.REPO_ROOT, errors), errors)
        self.assertEqual(errors, [])

    def test_wasm_claim_cell_without_clippy_leg_refused(self) -> None:
        steps = tuple(s for s in _WC_OK if _WC_LEG_B not in s)
        self.assertRefused(steps, "test cell ipe-runtime-rust lib wasm32-unknown-unknown ['debugger', 'wasm-client'] has no")

    def test_wasm_build_leg_without_clippy_refused(self) -> None:
        steps = tuple(s for s in _WC_OK if _WC_LEG_D not in s)
        self.assertRefused(steps, f"`{_WC_BUILD_D}` has no `cargo clippy` leg")

    def test_wasm_clippy_leg_without_deny_refused(self) -> None:
        for tail in (" -- -W warnings", "", " -- -D warnings -A clippy::all"):
            with self.subTest(tail=tail):
                leg = _WC_LEG_A.replace(" -- -D warnings", tail)
                steps = tuple(_wc_step(leg) if _WC_LEG_A in s else s for s in _WC_OK)
                self.assertRefused(steps, "a lint leg passes exactly `-- -D warnings`")
                self.assertRefused(steps, "test cell ipe-runtime-rust test:wasm_dom_paint")

    def test_wasm_clippy_leg_continue_on_error_refused(self) -> None:
        steps = tuple(_wc_step(_WC_LEG_A, "        continue-on-error: true\n") if _WC_LEG_A in s else s for s in _WC_OK)
        self.assertRefused(steps, "carries `continue-on-error`")
        self.assertRefused(steps, "test cell ipe-runtime-rust test:wasm_dom_paint")

    def test_wasm_job_continue_on_error_refused(self) -> None:
        _write(os.path.join(self.root, "workflows", "ci.yml"), _wc_ci(*_WC_OK).replace(
            "    runs-on: ubuntu-latest\n", "    runs-on: ubuntu-latest\n    continue-on-error: true\n"))
        errors: list[str] = []
        check_wasm_clippy_legs(_load(self.root, errors), errors)
        self.assertTrue(any("job 'wasm-floor' carries `continue-on-error`" in e for e in errors), errors)

    def test_wasm_clippy_leg_masked_or_guarded_refused(self) -> None:
        for step, needle in (
            (_wc_step(_WC_LEG_A + " || true"), "is not the step's whole `run:`"),
            (f"      - if: always()\n        run: {_WC_LEG_A}\n", "only the release-only guard"),
            (_wc_step(_WC_LEG_A, "        env:\n          RUSTFLAGS: --cap-lints=allow\n"), "carries `env:`"),
        ):
            with self.subTest(needle=needle):
                steps = tuple(step if _WC_LEG_A in s else s for s in _WC_OK)
                self.assertRefused(steps, needle)

    def test_wasm_clippy_leg_feature_mismatch_refused(self) -> None:
        leg = _WC_LEG_B.replace("wasm-client,debugger", "wasm-client")
        steps = tuple(_wc_step(leg) if _WC_LEG_B in s else s for s in _WC_OK)
        self.assertRefused(steps, "test cell ipe-runtime-rust lib wasm32-unknown-unknown")
        self.assertRefused(steps, f"`{_WC_BUILD_B}` has no `cargo clippy` leg")

    def test_wasm_clippy_leg_without_all_targets_refused(self) -> None:
        leg = _WC_LEG_A.replace("--all-targets", "--lib")
        steps = tuple(_wc_step(leg) if _WC_LEG_A in s else s for s in _WC_OK)
        self.assertRefused(steps, "test cell ipe-runtime-rust test:wasm_dom_paint")

    def test_wasm_default_features_join_the_effective_set(self) -> None:
        # A cell compiles with its package's defaults on; a `--no-default-features`
        # leg drops them, so once `default` gains a feature that leg no longer
        # lints the cell's cfg set, while a default-on leg still does.
        _write(os.path.join(self.repo, "rt/Cargo.toml"), _WC_RT.replace("default = []", 'default = ["json"]'))
        errors = self.errors(*_WC_OK)
        self.assertTrue(
            any(e.startswith("check 25: test cell ipe-runtime-rust lib wasm32-unknown-unknown") for e in errors),
            errors,
        )
        self.assertFalse(any("test:wasm_dom_paint" in e for e in errors), errors)

    def test_missing_lint_job_refused(self) -> None:
        _write(os.path.join(self.root, "workflows", "ci.yml"), _wc_ci(*_WC_OK).replace("wasm-floor:", "other:"))
        errors: list[str] = []
        check_wasm_clippy_legs(_load(self.root, errors), errors)
        self.assertTrue(any("has no `wasm-floor` job" in e for e in errors), errors)
