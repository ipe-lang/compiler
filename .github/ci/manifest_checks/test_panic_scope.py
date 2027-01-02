"""Refusal proofs for `manifest_checks.panic_scope`."""

from __future__ import annotations

import os
import tempfile
import unittest
from collections.abc import Callable

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import model
from manifest_checks.panic_scope import check_panic_scope
from manifest_checks.testkit import _load, _write

_WORKSPACE = '[workspace]\nmembers = ["src/cli", "tools/scan"]\n'
_CLI = '[package]\nname = "ipe"\n'
_SCAN = '[package]\nname = "scan"\n[lib]\npath = "src/lib.rs"\n'
_GUARD = "steps.classify.outputs.panic_scan != 'false'"
_WALK = "target/release/panic-scan --walk src tools/scan/src"


def _ci(run: str, extra: str = "") -> str:
    return (
        "name: ci\non: [push]\njobs:\n  panic-scan:\n    runs-on: ubuntu-latest\n    steps:\n"
        f"      - if: {_GUARD}\n{extra}        run: {run}\n"
    )


def _entries(walk: str) -> list[dict]:
    cmd = f"cargo run --release --manifest-path tools/scan/Cargo.toml -- --walk {walk}"
    return [{"context": "panic-scan", "local": {"run": [{"cmd": cmd, "differs": "local target dir"}]}}]


class TestPanicScope(unittest.TestCase):
    """Check 35: every workspace member's sources are a walk argument."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.repo = self._tmp.name
        self.root = os.path.join(self.repo, ".github")
        for rel, text in (
            ("Cargo.toml", _WORKSPACE),
            ("src/cli/Cargo.toml", _CLI),
            ("tools/scan/Cargo.toml", _SCAN),
        ):
            _write(os.path.join(self.repo, rel), text)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def errors(
        self,
        ci: str = _ci(_WALK),
        walk: str = "src tools/scan/src",
        runs: Callable[[str], bool] = lambda _path: True,
    ) -> list[str]:
        _write(os.path.join(self.root, "workflows", "ci.yml"), ci)
        errors: list[str] = []
        check_panic_scope(_load(self.root, errors), _entries(walk), errors, runs)
        return errors

    def assertRefused(self, errors: list[str], needle: str) -> None:
        self.assertTrue(
            any(needle in e and e.startswith("check 35:") for e in errors), f"expected {needle!r} in {errors}"
        )

    def test_a_complete_walk_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_a_walk_of_src_alone_is_refused(self) -> None:
        self.assertRefused(self.errors(ci=_ci("target/release/panic-scan --walk src")), "does not walk")

    def test_a_local_mirror_walking_less_is_refused(self) -> None:
        self.assertRefused(self.errors(walk="src"), "local.run walks less")

    def test_a_scope_missing_a_member_is_refused(self) -> None:
        self.assertRefused(self.errors(runs=lambda p: p.startswith("src/")), "skips the scan")

    def test_a_masked_scan_step_is_refused(self) -> None:
        self.assertRefused(self.errors(ci=_ci(f"{_WALK} --help")), "not one")
        self.assertRefused(
            self.errors(ci=_ci(_WALK, "        continue-on-error: true\n")), "red ignored"
        )

    def test_a_build_script_outside_src_is_refused(self) -> None:
        _write(os.path.join(self.repo, "tools/scan/build.rs"), "fn main() {}\n")
        self.assertRefused(self.errors(), "build script")

    def test_a_target_outside_the_walked_src_is_refused(self) -> None:
        _write(os.path.join(self.repo, "tools/scan/Cargo.toml"), _SCAN + '[[bin]]\nname = "x"\npath = "x.rs"\n')
        self.assertRefused(self.errors(), "outside the walked")

    def test_an_unlisted_path_dependency_outside_src_is_refused(self) -> None:
        _write(
            os.path.join(self.repo, "src/cli/Cargo.toml"),
            _CLI + '[target."cfg(unix)".dependencies]\nx = { path = "../../extra/x" }\n',
        )
        self.assertRefused(self.errors(), "not a listed workspace member")

    def test_the_current_tree_passes(self) -> None:
        errors: list[str] = []
        wfs = _load(model.REPO_ROOT, errors)
        manifest = model.read_manifest(model.MANIFEST)
        entries = manifest.get("checks") if isinstance(manifest, dict) else None
        check_panic_scope(wfs, entries, errors)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
