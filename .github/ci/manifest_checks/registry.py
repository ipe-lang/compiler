"""The run order of every check row, and the proof that it is complete.

`ORDER` lists each row's number once, in the order `verify-manifest.py`
reports them. `rows` imports every module of the package (bar the support
modules and the suites), reads its `CHECKS`, and refuses a check module with
no `CHECKS`, a row number listed twice, a row `ORDER` does not place, and an
`ORDER` number no module declares: a check cannot be dropped or added
without the registry saying so.
"""

from __future__ import annotations

import importlib
import os
import pkgutil
from collections.abc import Iterable
from types import ModuleType

from .model import Check

PACKAGE = __name__.rpartition(".")[0]
# Modules of the package that hold no check: the typed load, the shared
# helpers, this registry and the suites' fixtures.
SUPPORT = frozenset({"model", "shared", "registry", "testkit"})
SUITE_PREFIX = "test_"

ORDER: tuple[str, ...] = (
    "2",
    "0",
    "1b",
    "1c",
    "1d",
    "1",
    "5",
    "6+7",
    "8",
    "9",
    "10",
    "11",
    "12",
    "12 (trust roots)",
    "13",
    "14",
    "15",
    "16",
    "17",
    "18",
    "19",
    "20",
    "21",
    "22",
    "23",
    "24",
    "25",
    "26",
    "27",
    "28",
    "29",
    "30",
    "31",
    "32",
    "33",
    "34",
    "35",
    "3",
    "1 (orphans)",
    "11 (local)",
    "4",
)


class RegistryError(Exception):
    """A check module or row the registry cannot place exactly once."""


def check_module_names() -> list[str]:
    """Every module of the package that holds checks, sorted."""
    here = os.path.dirname(os.path.abspath(__file__))
    return sorted(
        m.name
        for m in pkgutil.iter_modules([here])
        if m.name not in SUPPORT and not m.name.startswith(SUITE_PREFIX)
    )


def check_modules() -> list[tuple[str, ModuleType]]:
    """Every check module of the package, imported."""
    return [(name, importlib.import_module(f"{PACKAGE}.{name}")) for name in check_module_names()]


def rows(modules: Iterable[tuple[str, ModuleType]] | None = None, order: tuple[str, ...] = ORDER) -> list[Check]:
    """Every row of `modules` (default: every check module), in `order`."""
    found: dict[str, Check] = {}
    for name, mod in check_modules() if modules is None else modules:
        declared = getattr(mod, "CHECKS", None)
        if not isinstance(declared, tuple) or not declared or not all(isinstance(r, Check) for r in declared):
            raise RegistryError(f"check module {name!r} declares no `CHECKS` tuple of `Check` rows")
        for row in declared:
            if row.number in found:
                raise RegistryError(f"check {row.number!r} is declared twice (again by {name!r})")
            found[row.number] = row
    if len(set(order)) != len(order):
        raise RegistryError(f"`ORDER` lists a check twice: {sorted(n for n in order if order.count(n) > 1)}")
    unplaced = sorted(set(found) - set(order))
    if unplaced:
        raise RegistryError(f"check(s) {unplaced} are declared but `ORDER` does not place them")
    missing = sorted(set(order) - set(found))
    if missing:
        raise RegistryError(f"`ORDER` names check(s) {missing} that no check module declares")
    return [found[n] for n in order]
