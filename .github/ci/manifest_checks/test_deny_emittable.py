"""Refusal proofs for `manifest_checks.deny_emittable`."""

from __future__ import annotations

import os
import re
import tempfile
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import deny_emittable
from manifest_checks import model
from manifest_checks.testkit import _DJ_DENY, _DJ_RUNTIME, _write


_WORKSPACE = '[workspace]\nmembers = ["src/runtime/rust", "src/cli"]\n'
_CLI = '[package]\nname = "cli"\n'
_SIGNING = (
    '[dependencies]\nsigstore = { version = "0.14", optional = true }\n\n'
    '[features]\nsigning = ["dep:sigstore"]\n'
)


class TestDenyJudgesEmittable(unittest.TestCase):
    """Check 33: deny.toml's graph reaches every dependency edge a workspace
    member's feature turns on; advisory scopes are whole-graph; license
    allowances are exactly the consented ones."""

    def errors(
        self,
        deny: str = _DJ_DENY,
        runtime: str = _DJ_RUNTIME,
        cli: str = _CLI,
        workspace: str = _WORKSPACE,
    ) -> list[str]:
        with tempfile.TemporaryDirectory() as repo:
            _write(os.path.join(repo, "deny.toml"), deny)
            _write(os.path.join(repo, "Cargo.toml"), workspace)
            _write(os.path.join(repo, "src/cli/Cargo.toml"), cli)
            _write(os.path.join(repo, deny_emittable.RUNTIME_MANIFEST), runtime)
            found: list[str] = []
            deny_emittable.check_deny_judges_emittable(found, root=os.path.join(repo, ".github"))
            return found

    def assert_refused(self, errors: list[str], needle: str) -> None:
        self.assertTrue(errors, errors)
        self.assertTrue(all(e.startswith("check 33: ") for e in errors), errors)
        self.assertTrue(any(needle in e for e in errors), f"expected {needle!r} in {errors}")

    def test_valid_passes(self) -> None:
        self.assertEqual(self.errors(), [])

    def test_repo_passes(self) -> None:
        found: list[str] = []
        deny_emittable.check_deny_judges_emittable(found)
        self.assertEqual(found, [])

    def test_feature_outside_the_graph_refused(self) -> None:
        """Each edge form: `dep:x`, a bare optional dependency, `x?/f`."""
        for feature, edge in (("webview", "'wry'"), ("locale", "'icu_casemap'"), ("wasm-client", "'web-sys/Window'")):
            with self.subTest(feature=feature):
                deny = _DJ_DENY.replace(f', "{feature}"', "")
                self.assert_refused(self.errors(deny), f"src/runtime/rust feature {feature!r} turns on [")
                self.assert_refused(self.errors(deny), edge)

    def test_new_feature_needs_the_graph(self) -> None:
        runtime = _DJ_RUNTIME.replace('default = []', 'default = []\nmail = ["dep:lettre"]').replace(
            "[features]", 'lettre = { version = "0.11", optional = true }\n\n[features]'
        )
        self.assert_refused(self.errors(runtime=runtime), "src/runtime/rust feature 'mail' turns on ['lettre']")

    def test_feature_reached_through_another_passes(self) -> None:
        """`db` is covered through `full`, so naming it is not required."""
        self.assertFalse(any("'db'" in e for e in self.errors()))

    def test_member_feature_outside_the_graph_refused(self) -> None:
        self.assert_refused(self.errors(cli=_CLI + _SIGNING), "src/cli feature 'signing' turns on ['sigstore']")
        judged = _DJ_DENY.replace('features = ["full"', 'features = ["signing", "full"')
        self.assertEqual(self.errors(judged, cli=_CLI + _SIGNING), [])

    def test_implicit_member_feature_refused(self) -> None:
        cli = _CLI + '[dependencies]\nsigstore = { version = "0.14", optional = true }\n'
        self.assert_refused(self.errors(cli=cli), "src/cli feature 'sigstore' turns on ['sigstore']")

    def test_weak_edge_is_not_coverage(self) -> None:
        runtime = _DJ_RUNTIME.replace('"web-sys", "web-sys?/Window"', '"web-sys?/Window"')
        self.assert_refused(self.errors(runtime=runtime), "feature 'web-sys' turns on ['web-sys']")

    def test_unreadable_workspace_refused(self) -> None:
        for workspace, needle in (
            ('[workspace]\nmembers = []\n', "literal, non-empty"),
            ('[workspace]\nmembers = ["src/*"]\n', "literal, non-empty"),
            ('[workspace]\nmembers = ["src/runtime/rust", "src/gone"]\n', "src/gone/Cargo.toml is missing"),
            ('[workspace]\nmembers = ["src/cli"]\n', "is no workspace member"),
        ):
            with self.subTest(workspace=workspace):
                self.assert_refused(self.errors(workspace=workspace), needle)

    def test_narrow_advisory_scope_refused(self) -> None:
        for key, value in (("unsound", "workspace"), ("unmaintained", "transitive"), ("unsound", None)):
            with self.subTest(key=key, value=value):
                line = f'{key} = "all"\n'
                deny = _DJ_DENY.replace(line, "" if value is None else f'{key} = "{value}"\n')
                self.assert_refused(self.errors(deny), f"`[advisories].{key}` is")

    def test_advisory_relevel_key_refused(self) -> None:
        deny = _DJ_DENY.replace("ignore = []", 'ignore = []\nyanked = "allow"')
        self.assert_refused(self.errors(deny), "`[advisories].yanked` is outside")

    def test_global_mpl_refused(self) -> None:
        deny = _DJ_DENY.replace('allow = ["0BSD"', 'allow = ["MPL-2.0", "0BSD"')
        self.assert_refused(self.errors(deny), "extra ['MPL-2.0']")

    def test_dropped_allowed_license_refused(self) -> None:
        deny = _DJ_DENY.replace('"Zlib", ', "").replace(', "Zlib"', "")
        self.assert_refused(self.errors(deny), "missing ['Zlib']")

    def test_new_mpl_exception_crate_refused(self) -> None:
        deny = _DJ_DENY + '[[licenses.exceptions]]\ncrate = "webpki-roots"\nallow = ["MPL-2.0"]\n'
        self.assert_refused(self.errors(deny), "'webpki-roots'")

    def test_widened_exception_refused(self) -> None:
        deny = _DJ_DENY.replace(
            'crate = "selectors"\nallow = ["MPL-2.0"]', 'crate = "selectors"\nallow = ["MPL-2.0", "GPL-3.0"]'
        )
        self.assert_refused(self.errors(deny), "differ from `DENY_LICENSE_EXCEPTIONS`")

    def test_malformed_exception_refused(self) -> None:
        for extra in (
            '[[licenses.exceptions]]\nallow = ["MPL-2.0"]\n',
            '[[licenses.exceptions]]\nname = "selectors"\nallow = ["MPL-2.0"]\n',
            '[[licenses.exceptions]]\ncrate = "selectors"\nallow = ["MPL-2.0"]\n',
            '[[licenses.exceptions]]\ncrate = "x"\nallow = ["MPL-2.0"]\nversion = "*"\n',
        ):
            with self.subTest(extra=extra):
                self.assert_refused(self.errors(_DJ_DENY + extra), "is not one `{ crate, allow }` entry per crate")

    def test_missing_exception_refused(self) -> None:
        deny = _DJ_DENY.replace('[[licenses.exceptions]]\ncrate = "option-ext"\nallow = ["MPL-2.0"]\n\n', "")
        self.assert_refused(self.errors(deny), "'option-ext'")

    def test_license_relevel_key_refused(self) -> None:
        deny = _DJ_DENY.replace("confidence-threshold = 0.8", "confidence-threshold = 0.8\nunused-allowed-license = \"allow\"")
        self.assert_refused(self.errors(deny), "`[licenses].unused-allowed-license` is outside")

    def test_unreadable_refused(self) -> None:
        self.assert_refused(self.errors("[graph\n"), "deny.toml is unreadable")
        self.assert_refused(self.errors(runtime="[features]\nx = 1\n"), "not a list of names")

    def test_cited_paths_exist(self) -> None:
        """Every repository path deny.toml and .cargo/audit.toml cite exists."""
        for name in ("deny.toml", ".cargo/audit.toml"):
            with open(os.path.join(os.path.dirname(model.REPO_ROOT), name), encoding="utf-8") as f:
                text = f.read()
            for cited in sorted(set(re.findall(r"(?<![\w/.-])((?:\.github|docs|src|tools)/[\w./-]+\w)", text))):
                with self.subTest(name=name, cited=cited):
                    self.assertTrue(
                        os.path.exists(os.path.join(os.path.dirname(model.REPO_ROOT), cited)), cited
                    )
