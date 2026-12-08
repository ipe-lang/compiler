"""Check 28: the dependency scan's graph covers the release feature set."""

from __future__ import annotations

import os

import release_build  # the release feature set and packages, checks 23 and 28

from .model import Check, Model, REPO_ROOT
from .shared import _load_toml


# Check 28: the `deny.toml [graph]` feature every graph must carry besides the
# release features (the runtime's shipped surface), and the `[graph]` keys
# that would narrow the judged graph.
DENY_GRAPH_BASE_FEATURE = "full"
_DENY_GRAPH_NARROWING_KEYS = ("targets", "exclude")
# The keys deny.toml may hold. cargo-deny still reads a top-level `targets`,
# `exclude` or `features` as graph scope, and `[graph].exclude-unpublished`
# drops roots, so every key outside these sets is refused, never read past.
_DENY_TOP_LEVEL_KEYS = frozenset({"graph", "advisories", "licenses", "bans", "sources", "output"})
_DENY_GRAPH_KEYS = frozenset({"all-features", "no-default-features", "features", "exclude-dev"})


def check_deny_graph_covers_release(errors: list[str], root: str = REPO_ROOT) -> None:
    """Check 28 (see the module docstring)."""
    doc = _load_toml(os.path.join(os.path.dirname(root), "deny.toml"))
    if isinstance(doc, str):
        errors.append(f"check 28: deny.toml {doc}; refused")
        return
    for key in sorted(set(doc) - _DENY_TOP_LEVEL_KEYS):
        errors.append(
            f"check 28: deny.toml top-level `{key}` is outside {sorted(_DENY_TOP_LEVEL_KEYS)}; cargo-deny "
            "reads a top-level `targets`, `exclude` or `features` as the judged graph's scope; refused"
        )
    graph = doc.get("graph")
    if not isinstance(graph, dict):
        errors.append("check 28: deny.toml has no `[graph]` table, so the scan judges the default features only; refused")
        return
    for key in sorted(set(graph) - _DENY_GRAPH_KEYS - set(_DENY_GRAPH_NARROWING_KEYS)):
        errors.append(f"check 28: deny.toml `[graph].{key}` is outside {sorted(_DENY_GRAPH_KEYS)}; refused")
    features = graph.get("features")
    if not isinstance(features, list) or not all(isinstance(f, str) for f in features):
        errors.append(f"check 28: deny.toml `[graph].features` must be a list of strings, not {features!r}; refused")
        return
    for want in (DENY_GRAPH_BASE_FEATURE, *release_build.release_features()):
        if want not in features:
            errors.append(
                f"check 28: deny.toml `[graph].features` lacks {want!r}, so crates the release build links "
                f"(`--features {release_build.RELEASE_FEATURE}`) are never judged; refused"
            )
    for key in ("all-features", "no-default-features"):
        if graph.get(key) is not False:
            errors.append(
                f"check 28: deny.toml `[graph].{key}` must be `false`, not {graph.get(key)!r} — the feature "
                "list is the scanned set, stated explicitly; refused"
            )
    for key in _DENY_GRAPH_NARROWING_KEYS:
        if key in graph:
            errors.append(f"check 28: deny.toml `[graph].{key}` narrows the judged graph; refused")


def _run(model: Model) -> list[str]:
    """Check 28: the dependency scan's graph covers the release feature set."""
    errors: list[str] = []
    check_deny_graph_covers_release(errors)
    return errors


CHECKS = (
    Check('28', "the dependency scan's graph covers the release feature set", _run),
)
