"""The checks `verify-manifest.py` runs over `ci/check-manifest.yml` and the
workflows, one module per check (or per family of checks that share a
traversal).

Layout:
  model      the one typed load every check reads (`Model`) and the registry
             row type (`Check`);
  shared     helpers more than one check reads;
  <check>    one check (or one family), exposing `CHECKS`: its registry rows,
             each `Check(number, title, run)` with `run(model) -> findings`;
  registry   the run order of every row, and the proof that every check
             module's rows are in it exactly once.

A check module imports only `model` and `shared`, never another check
module, so no check reaches another check's private helpers
(`test_registry` proves it over every module). Adding a check is a new
module plus its number in `registry.ORDER`.
"""

from __future__ import annotations

import os
import sys

try:
    import yaml  # noqa: F401  # every check module reads PyYAML; fail once, here
except ImportError:  # pragma: no cover - CI always has PyYAML
    print("verify-manifest: PyYAML is required (pip install pyyaml)", file=sys.stderr)
    sys.exit(2)

# The sibling CI tools (`strict_yaml`, `gha_expr`, ...) are top-level modules
# of `.github/ci`.
_CI_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _CI_DIR not in sys.path:
    sys.path.insert(0, _CI_DIR)
