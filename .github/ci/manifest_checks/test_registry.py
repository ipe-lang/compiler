"""Refusal proofs for `manifest_checks.registry` and the package's one-module-
per-check shape: every check module declares its rows, every row sits in
`ORDER` exactly once, no check module imports another check module, and no
CI-tooling module shadows one of its own definitions."""

from __future__ import annotations

import ast
import os
import types
import unittest

from manifest_checks import testkit  # noqa: F401  # sys.path: the sibling CI tools
from manifest_checks import registry
from manifest_checks.model import Check, Model

PKG = os.path.dirname(os.path.abspath(__file__))


def _row(number: str) -> Check:
    def run(model: Model) -> list[str]:
        return []

    return Check(number, f"row {number}", run)


def _module(*rows: Check) -> types.ModuleType:
    mod = types.ModuleType("fixture")
    mod.CHECKS = rows  # type: ignore[attr-defined]
    return mod


class TestRegistryRows(unittest.TestCase):
    def test_live_rows_follow_order(self) -> None:
        self.assertEqual([r.number for r in registry.rows()], list(registry.ORDER))

    def test_every_check_module_declares_rows(self) -> None:
        names = registry.check_module_names()
        self.assertIn("deterministic", names)
        for support in registry.SUPPORT:
            self.assertNotIn(support, names)
        self.assertFalse([n for n in names if n.startswith(registry.SUITE_PREFIX)])

    def test_module_without_checks_refused(self) -> None:
        with self.assertRaisesRegex(registry.RegistryError, "'bare' declares no `CHECKS`"):
            registry.rows([("bare", types.ModuleType("bare"))], order=())

    def test_empty_or_untyped_checks_refused(self) -> None:
        for bad in ((), [_row("1")], ("1",)):
            mod = types.ModuleType("m")
            mod.CHECKS = bad  # type: ignore[attr-defined]
            with self.subTest(bad=bad), self.assertRaisesRegex(registry.RegistryError, "declares no `CHECKS`"):
                registry.rows([("m", mod)], order=("1",))

    def test_row_declared_twice_refused(self) -> None:
        with self.assertRaisesRegex(registry.RegistryError, "check '7' is declared twice"):
            registry.rows([("a", _module(_row("7"))), ("b", _module(_row("7")))], order=("7",))

    def test_row_order_does_not_place_refused(self) -> None:
        with self.assertRaisesRegex(registry.RegistryError, r"\['8'\] are declared but `ORDER` does not place"):
            registry.rows([("a", _module(_row("7"), _row("8")))], order=("7",))

    def test_order_naming_an_undeclared_row_refused(self) -> None:
        with self.assertRaisesRegex(registry.RegistryError, r"names check\(s\) \['9'\] that no check module"):
            registry.rows([("a", _module(_row("7")))], order=("7", "9"))

    def test_order_listing_a_row_twice_refused(self) -> None:
        with self.assertRaisesRegex(registry.RegistryError, "`ORDER` lists a check twice"):
            registry.rows([("a", _module(_row("7")))], order=("7", "7"))

    def test_rows_run_in_order_not_module_order(self) -> None:
        got = registry.rows([("a", _module(_row("2"))), ("b", _module(_row("1")))], order=("1", "2"))
        self.assertEqual([r.number for r in got], ["1", "2"])


def _package_imports(path: str) -> list[str]:
    """Every module of this package that the module at `path` imports."""
    with open(path, encoding="utf-8") as f:
        tree = ast.parse(f.read())
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.level == 1:
                out.extend([node.module] if node.module else [a.name for a in node.names])
            elif node.level == 0 and node.module and node.module.split(".")[0] == "manifest_checks":
                rest = node.module.split(".")[1:]
                out.extend(rest[:1] if rest else [a.name for a in node.names])
        elif isinstance(node, ast.Import):
            for a in node.names:
                parts = a.name.split(".")
                if parts[0] == "manifest_checks" and len(parts) > 1:
                    out.append(parts[1])
    return out


class TestCheckModulesAreIsolated(unittest.TestCase):
    """A check module reads only the shared load (`model`) and the shared
    helpers (`shared`): it can reach no other check's private helpers."""

    def test_check_modules_import_only_model_and_shared(self) -> None:
        bad: list[str] = []
        for name in registry.check_module_names():
            for dep in _package_imports(os.path.join(PKG, f"{name}.py")):
                if dep not in ("model", "shared"):
                    bad.append(f"{name} imports {dep}")
        self.assertEqual(bad, [])

    def test_shared_and_model_import_no_check_module(self) -> None:
        allowed = {"shared": {"model"}, "model": set()}
        bad: list[str] = []
        for name, ok in allowed.items():
            for dep in _package_imports(os.path.join(PKG, f"{name}.py")):
                if dep not in ok:
                    bad.append(f"{name} imports {dep}")
        self.assertEqual(bad, [])

    def test_scan_sees_a_cross_check_import(self) -> None:
        """The scan itself refuses each spelling of a cross-check import."""
        import tempfile

        for line in ("from .deterministic import X\n", "from . import deterministic\n",
                     "from manifest_checks.deterministic import X\n", "import manifest_checks.deterministic\n",
                     "def f():\n    from .deterministic import X\n"):
            with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as f:
                f.write(line)
            self.addCleanup(os.unlink, f.name)
            with self.subTest(line=line):
                self.assertEqual(_package_imports(f.name), ["deterministic"])



def _rebound_names(source: str) -> list[str]:
    """Each `def`/`class` that rebinds a name an earlier `def`/`class` of the
    same body already bound: the earlier one is unreachable (a test class so
    shadowed is never collected). A `@x.setter`-style or `@overload` def is a
    deliberate rebinding, not one."""
    out: list[str] = []

    def deliberate(node: ast.AST) -> bool:
        return any(
            isinstance(d, ast.Attribute) or (isinstance(d, ast.Name) and d.id == "overload")
            for d in getattr(node, "decorator_list", [])
        )

    def scan(body: list[ast.stmt], where: str) -> None:
        seen: dict[str, int] = {}
        for st in body:
            if not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if st.name in seen and not deliberate(st):
                out.append(f"{where}{st.name} (line {seen[st.name]} rebound at line {st.lineno})")
            seen[st.name] = st.lineno
            if isinstance(st, ast.ClassDef):
                scan(st.body, f"{where}{st.name}.")

    scan(ast.parse(source).body, "")
    return out


class TestNoDefinitionShadowed(unittest.TestCase):
    """No CI-tooling module binds one `def`/`class` name twice in one body,
    so no refusal case is silently dropped by a later namesake."""

    def test_no_ci_module_rebinds_a_definition(self) -> None:
        ci = os.path.dirname(PKG)
        bad: list[str] = []
        for base, dirs, files in os.walk(ci):
            dirs[:] = sorted(d for d in dirs if d != "__pycache__")
            for name in sorted(files):
                if name.endswith(".py"):
                    path = os.path.join(base, name)
                    with open(path, encoding="utf-8") as f:
                        bad.extend(f"{os.path.relpath(path, ci)}: {r}" for r in _rebound_names(f.read()))
        self.assertEqual(bad, [])

    def test_scan_sees_a_shadowed_definition(self) -> None:
        """The scan itself refuses a shadowed test class and a shadowed
        method, and admits a property setter."""
        self.assertEqual(
            _rebound_names("class T:\n    def a(self): pass\n\nclass T:\n    pass\n"),
            ["T (line 1 rebound at line 4)"],
        )
        self.assertEqual(
            _rebound_names("class T:\n    def a(self): pass\n    def a(self): pass\n"),
            ["T.a (line 2 rebound at line 3)"],
        )
        self.assertEqual(
            _rebound_names("class T:\n    @property\n    def a(self): pass\n    @a.setter\n    def a(self, v): pass\n"),
            [],
        )

if __name__ == "__main__":
    unittest.main()
