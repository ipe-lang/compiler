#!/usr/bin/env python3
"""Runs every refusal suite of `verify-manifest.py`: the
`manifest_checks/test_<module>.py` suite of each check module (and of the
shared load, helpers and registry), discovered so a suite added beside its
module runs with no edit here.

CI runs this file (check 21 holds a required job to it); the suites hold the
cases, and `unittest discover` from `.github/ci` reaches them through the
package as well, each once. Exits nonzero when any case fails or errors, or
when discovery finds no case at all.
"""

from __future__ import annotations

import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))


def suite() -> unittest.TestSuite:
    """Every case of every `manifest_checks/test_*.py`."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    return unittest.defaultTestLoader.discover(
        os.path.join(HERE, "manifest_checks"), pattern="test_*.py", top_level_dir=HERE
    )


def main(argv: list[str]) -> int:
    verbosity = 2 if "-v" in argv[1:] else 1
    tests = suite()
    if tests.countTestCases() == 0:
        print("test_verify_manifest: discovered no case under manifest_checks/", file=sys.stderr)
        return 1
    result = unittest.TextTestRunner(verbosity=verbosity).run(tests)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
