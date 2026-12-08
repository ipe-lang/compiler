"""Check 12: every trust-root rule is live."""

from __future__ import annotations

import glob
import os
import re

import trust_roots  # the CODEOWNERS trust-root parser, shared with trust-root-diff.yml

from .model import Check, Model, REPO_ROOT
from .shared import _tracked_paths


# Paths the trust-root machinery itself lives at: each must be a trust root,
# or an outside PR could rewrite the check that guards the others.
TRUST_ROOT_MACHINERY = (
    ".github/CODEOWNERS",
    ".github/ci/trust_roots.py",
    ".github/ci/verify-manifest.py",
    ".github/workflows/trust-root-diff.yml",
)
# GitHub reads the first CODEOWNERS of `.github/`, the root, `docs/`; only the
# first location is the SSOT, so a file at the others is refused as a
# misleading second list.
_STRAY_CODEOWNERS = ("CODEOWNERS", "docs/CODEOWNERS")
# A tracked file with one of these suffixes that a workflow or local action
# names is a script CI executes: editing it changes what a gate proves, so it
# must be a trust root wherever it lives.
_SCRIPT_SUFFIXES = (".sh", ".bash", ".py", ".js", ".mjs", ".cjs", ".ps1", ".pl", ".rb")


def check_trust_roots(errors: list[str], root: str = REPO_ROOT, tracked: list[str] | None = None) -> None:
    """Check 12b (see the module docstring). `tracked` defaults to the
    repository's `git ls-files`."""
    path = os.path.join(root, "CODEOWNERS")
    try:
        roots = trust_roots.load_codeowners(path)
    except FileNotFoundError:
        errors.append(".github/CODEOWNERS is missing — it is the trust-root SSOT")
        return
    except (OSError, trust_roots.CodeownersError) as e:
        errors.append(f".github/CODEOWNERS refused: {e}")
        return
    if tracked is None:
        tracked = _tracked_paths(os.path.dirname(root))
        if tracked is None:
            errors.append("check 12: `git ls-files` failed; cannot prove every CODEOWNERS rule is live")
            return
    for rule in roots.rules:
        if not any(rule.matches(p) for p in tracked):
            errors.append(
                f".github/CODEOWNERS line {rule.line}: {rule.pattern!r} matches no tracked file "
                "(a typo'd rule protects nothing)"
            )
    for p in TRUST_ROOT_MACHINERY:
        if not roots.is_trust_root(p):
            errors.append(f"{p} is not a trust root in .github/CODEOWNERS — the guard would not guard itself")
    for p in tracked:
        if p.startswith(".github/") and p not in TRUST_ROOT_MACHINERY and not roots.is_trust_root(p):
            errors.append(
                f"{p} is under .github/ but is not a trust root in .github/CODEOWNERS — "
                "GitHub reads workflows and actions from there, and the verifiers import "
                "their helpers from there"
            )
    for p in _STRAY_CODEOWNERS:
        if p in tracked:
            errors.append(f"{p}: a second CODEOWNERS file; .github/CODEOWNERS is the only trust-root list")
    for p in _ci_run_scripts(root, tracked):
        if not roots.is_trust_root(p):
            errors.append(
                f"{p} is run by CI but is not a trust root in .github/CODEOWNERS — "
                "an outside PR could rewrite what that gate proves"
            )


def _ci_run_scripts(root: str, tracked: list[str]) -> list[str]:
    """Tracked scripts (by `_SCRIPT_SUFFIXES`) that a workflow or local action
    names by their repository path, bare or `./`-prefixed. A script reached
    only through `working-directory:` plus a relative name is not seen."""
    scripts = [p for p in tracked if p.endswith(_SCRIPT_SUFFIXES)]
    if not scripts:
        return []
    texts: list[str] = []
    for pattern in ("workflows/*.yml", "workflows/*.yaml", "actions/**/*.yml", "actions/**/*.yaml"):
        for path in sorted(glob.glob(os.path.join(root, pattern), recursive=True)):
            with open(path, encoding="utf-8", errors="surrogateescape") as f:
                texts.append(f.read())
    found: set[str] = set()
    for p in scripts:
        pat = re.compile(r"(?:(?<=\./)|(?<![A-Za-z0-9_./-]))" + re.escape(p) + r"(?![A-Za-z0-9_./-])")
        if any(pat.search(t) for t in texts):
            found.add(p)
    return sorted(found)


def _run(model: Model) -> list[str]:
    """Check 12 (trust roots): gate integrity: trust roots live."""
    errors: list[str] = []
    check_trust_roots(errors)
    return errors


CHECKS = (
    Check('12 (trust roots)', 'gate integrity: trust roots live', _run),
)
