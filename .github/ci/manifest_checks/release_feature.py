"""Check 30: the release feature spelling reaches the release graph."""

from __future__ import annotations

import os
import re

import release_build  # the release feature set and packages, checks 23 and 28

from .model import Check, Model, REPO_ROOT
from .shared import _load_toml


# Check 30: cargo's feature-name grammar, a bare name with no dependency part.
_BARE_FEATURE_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_+.-]*")


def _member_manifests(repo: str, errors: list[str]) -> dict[str, dict] | None:
    """Each workspace member's parsed manifest by package name, or None (refused)."""
    ws = _load_toml(os.path.join(repo, "Cargo.toml"))
    if isinstance(ws, str):
        errors.append(f"check 30: the workspace Cargo.toml {ws}; refused")
        return None
    workspace = ws.get("workspace")
    members = workspace.get("members") if isinstance(workspace, dict) else None
    if not isinstance(members, list) or not all(isinstance(m, str) for m in members):
        errors.append("check 30: the workspace Cargo.toml has no list of `[workspace].members`; refused")
        return None
    out: dict[str, dict] = {}
    for member in members:
        if any(c in member for c in "*?["):
            errors.append(f"check 30: workspace member {member!r} is a glob, which this check does not expand; refused")
            return None
        doc = _load_toml(os.path.join(repo, member, "Cargo.toml"))
        if isinstance(doc, str):
            errors.append(f"check 30: {member}/Cargo.toml {doc}; refused")
            return None
        package = doc.get("package")
        name = package.get("name") if isinstance(package, dict) else None
        if isinstance(name, str):
            out[name] = doc
    return out


def check_release_feature_live(errors: list[str], root: str = REPO_ROOT) -> None:
    """Check 30 (see the module docstring)."""
    manifests = _member_manifests(os.path.dirname(root), errors)
    if manifests is None:
        return
    declared: dict[str, set[str]] = {}
    for pkg in release_build.RELEASE_PACKAGES:
        doc = manifests.get(pkg)
        if doc is None:
            errors.append(f"check 30: release package {pkg!r} is no workspace member; refused")
            return
        features = doc.get("features")
        declared[pkg] = set(features) if isinstance(features, dict) else set()
    features = release_build.release_features()
    if not features:
        errors.append("check 30: `release_build.RELEASE_FEATURE` names no feature; refused")
    for feature in features:
        if not _BARE_FEATURE_RE.fullmatch(feature):
            errors.append(
                f"check 30: release feature {feature!r} is not a bare feature name; cargo binds "
                f"`<pkg>/<feature>` to a dependency keyed `<pkg>` (a dev edge the release graph "
                f"lacks) when there is one, so spell it bare; refused"
            )
            continue
        owners = [pkg for pkg in release_build.RELEASE_PACKAGES if feature in declared[pkg]]
        if len(owners) != 1:
            errors.append(
                f"check 30: release feature {feature!r} is declared by {owners or 'no release package'}, "
                f"not exactly one of {list(release_build.RELEASE_PACKAGES)}; refused"
            )


def _run(model: Model) -> list[str]:
    """Check 30: the release feature spelling reaches the release graph."""
    errors: list[str] = []
    check_release_feature_live(errors)
    return errors


CHECKS = (
    Check('30', 'the release feature spelling reaches the release graph', _run),
)
