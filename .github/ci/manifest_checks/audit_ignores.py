"""Check 29: audit.toml ignores deny.toml's ids plus the lockfile-only ones."""

from __future__ import annotations

import os
import re

from .model import Check, Model, REPO_ROOT
from .shared import _load_toml


# Check 29: the one advisory id grammar both ignore lists hold.
_RUSTSEC_ID_RE = re.compile(r"RUSTSEC-[0-9]{4}-[0-9]{4}")


def _advisory_ignores(doc: dict[str, object], name: str, errors: list[str]) -> set[str] | None:
    """The `RUSTSEC-` ids of `doc`'s `[advisories].ignore`, or None (with each
    refusal appended) when an entry is not one."""
    adv = doc.get("advisories")
    ignore = adv.get("ignore", []) if isinstance(adv, dict) else None
    if not isinstance(ignore, list):
        errors.append(f"check 29: {name} `[advisories].ignore` must be a list, not {ignore!r}; refused")
        return None
    ids: set[str] = set()
    ok = True
    for entry in ignore:
        rid = entry.get("id") if isinstance(entry, dict) else entry
        if not isinstance(rid, str) or not _RUSTSEC_ID_RE.fullmatch(rid):
            errors.append(f"check 29: {name} `[advisories].ignore` entry {entry!r} is not a RUSTSEC id; refused")
            ok = False
            continue
        ids.add(rid)
    return ids if ok else None


# Check 29: the advisory ids cargo-audit alone ignores, each with the package
# it names. cargo-audit reads every package the lockfile records; cargo-deny
# reads the activated graph, so an advisory against an optional dependency no
# crate activates is met by the first and never by the second.
AUDIT_LOCKFILE_ONLY_IGNORES: dict[str, str] = {
    # rkyv: rust_decimal's optional archive backend, recorded in every lockfile
    # that holds rust_decimal and activated by none.
    "RUSTSEC-2026-0235": "rkyv",
}


def _lockfile_packages(repo: str, errors: list[str]) -> set[str] | None:
    """The package names of `repo`'s root `Cargo.lock`, or None (refused)."""
    doc = _load_toml(os.path.join(repo, "Cargo.lock"))
    if isinstance(doc, str):
        errors.append(f"check 29: Cargo.lock {doc}; refused")
        return None
    packages = doc.get("package")
    if not isinstance(packages, list):
        errors.append("check 29: Cargo.lock has no `[[package]]` list; refused")
        return None
    return {p["name"] for p in packages if isinstance(p, dict) and isinstance(p.get("name"), str)}


def check_audit_ignores_equal(
    errors: list[str],
    root: str = REPO_ROOT,
    lockfile_only: dict[str, str] | None = None,
) -> None:
    """Check 29 (see the module docstring)."""
    only = AUDIT_LOCKFILE_ONLY_IGNORES if lockfile_only is None else lockfile_only
    repo = os.path.dirname(root)
    sides: list[set[str]] = []
    for name in ("deny.toml", ".cargo/audit.toml"):
        doc = _load_toml(os.path.join(repo, name))
        if isinstance(doc, str):
            errors.append(f"check 29: {name} {doc}; refused")
            return
        ids = _advisory_ignores(doc, name, errors)
        if ids is None:
            return
        sides.append(ids)
    deny, audit = sides
    for rid in sorted(only):
        if not _RUSTSEC_ID_RE.fullmatch(rid):
            errors.append(f"check 29: lockfile-only id {rid!r} is not a RUSTSEC id; refused")
    both = deny.intersection(only)
    if both:
        errors.append(
            f"check 29: deny.toml ignores {sorted(both)}, which AUDIT_LOCKFILE_ONLY_IGNORES names as "
            "met only in the lockfile; an id is cargo-deny's or lockfile-only, never both; refused"
        )
    want = deny.union(only)
    if want - audit:
        errors.append(
            f"check 29: .cargo/audit.toml does not ignore {sorted(want - audit)}, which deny.toml or "
            "AUDIT_LOCKFILE_ONLY_IGNORES accepts; the ignore lists must be one set; refused"
        )
    if audit - want:
        errors.append(
            f"check 29: .cargo/audit.toml ignores {sorted(audit - want)} that neither deny.toml nor "
            "AUDIT_LOCKFILE_ONLY_IGNORES accepts; the ignore lists must be one set; refused"
        )
    if not only:
        return
    packages = _lockfile_packages(repo, errors)
    if packages is None:
        return
    for rid, package in sorted(only.items()):
        if package not in packages:
            errors.append(
                f"check 29: lockfile-only {rid} names `{package}`, which Cargo.lock no longer "
                "records; the exemption is stale, so drop it from .cargo/audit.toml and "
                "AUDIT_LOCKFILE_ONLY_IGNORES; refused"
            )


def _run(model: Model) -> list[str]:
    """Check 29: audit.toml ignores deny.toml's ids plus the lockfile-only ones."""
    errors: list[str] = []
    check_audit_ignores_equal(errors)
    return errors


CHECKS = (
    Check('29', "audit.toml ignores deny.toml's ids plus the lockfile-only ones", _run),
)
