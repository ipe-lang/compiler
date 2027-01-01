"""Check 33: deny.toml judges every dependency a workspace feature adds, under the consented licenses and whole-graph advisory scopes."""

from __future__ import annotations

import os

from .model import Check, Model, REPO_ROOT
from .shared import _load_toml


# Check 33: the runtime manifest whose features name every dependency an
# emitted program can link (a workspace member the graph must cover), the
# license set deny.toml may allow outright, and
# the per-crate exceptions it may grant (crate -> licenses), each a maintainer
# decision. A new allowance edits deny.toml and this table together.
RUNTIME_MANIFEST = "src/runtime/rust/Cargo.toml"
DENY_LICENSE_ALLOW = frozenset({
    "0BSD",
    "Apache-2.0",
    "Apache-2.0 WITH LLVM-exception",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "CC0-1.0",
    "CDLA-Permissive-2.0",
    "ISC",
    "MIT",
    "Unicode-3.0",
    "Unlicense",
    "Zlib",
})
DENY_LICENSE_EXCEPTIONS: dict[str, frozenset[str]] = {
    "cssparser": frozenset({"MPL-2.0"}),
    "cssparser-macros": frozenset({"MPL-2.0"}),
    "dtoa-short": frozenset({"MPL-2.0"}),
    "option-ext": frozenset({"MPL-2.0"}),
    "selectors": frozenset({"MPL-2.0"}),
}
# The `[advisories]` scopes deny.toml must widen to the whole graph (the
# default reports only workspace members' direct dependencies), and the
# `[advisories]` / `[licenses]` keys it may hold at all.
DENY_ADVISORY_SCOPES = {"unsound": "all", "unmaintained": "all"}
_DENY_ADVISORY_KEYS = frozenset({"ignore", *DENY_ADVISORY_SCOPES})
_DENY_LICENSE_KEYS = frozenset({"allow", "exceptions", "confidence-threshold", "private"})
_DENY_EXCEPTION_KEYS = frozenset({"crate", "allow"})


def _feature_edges(features: dict[str, object], implicit: set[str], roots: list[str]) -> set[str] | None:
    """The dependency edges `roots` turn on through `features`: each `dep:x`
    or implicit-feature dependency as `x`, each `x/f` as `x` and `x/f`, and
    each `x?/f` as `x/f` alone (it never turns `x` on). None when a feature
    value is not a list of strings."""
    seen: set[str] = set()
    edges: set[str] = set()
    stack = list(roots)
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        if name not in features:
            if name in implicit:
                edges.add(name)
            continue
        value = features[name]
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            return None
        for item in value:
            if item.startswith("dep:"):
                edges.add(item[4:])
            elif "/" in item:
                dep, sub = item.split("/", 1)
                if not dep.endswith("?"):
                    edges.add(dep)
                    stack.extend([dep] if dep in implicit else [])
                edges.add(f"{dep.removesuffix('?')}/{sub}")
            else:
                stack.append(item)
    return edges


def _implicit_features(doc: dict[str, object], features: dict[str, object]) -> set[str]:
    """The optional dependencies of `doc`, target tables included, that cargo
    exposes as a feature of their own name: those no value spells `dep:x`."""
    tables = [doc.get("dependencies"), doc.get("build-dependencies")]
    targets = doc.get("target")
    if isinstance(targets, dict):
        for target in targets.values():
            if isinstance(target, dict):
                tables += [target.get("dependencies"), target.get("build-dependencies")]
    optional = {
        name
        for table in tables
        if isinstance(table, dict)
        for name, spec in table.items()
        if isinstance(spec, dict) and spec.get("optional") is True
    }
    explicit = {
        item[4:]
        for value in features.values()
        if isinstance(value, list)
        for item in value
        if isinstance(item, str) and item.startswith("dep:")
    }
    return optional - explicit - set(features)


def _workspace_manifests(repo: str, errors: list[str]) -> dict[str, dict[str, object]] | None:
    """Each workspace member's parsed manifest by directory, or None (refused)."""
    top = _load_toml(os.path.join(repo, "Cargo.toml"))
    if isinstance(top, str):
        errors.append(f"check 33: the root Cargo.toml {top}; refused")
        return None
    workspace = top.get("workspace")
    members = workspace.get("members") if isinstance(workspace, dict) else None
    if (
        not isinstance(members, list)
        or not members
        or not all(isinstance(m, str) and not any(c in m for c in "*?[") for m in members)
    ):
        errors.append(
            "check 33: the root Cargo.toml needs a literal, non-empty `[workspace].members` list; refused"
        )
        return None
    out: dict[str, dict[str, object]] = {}
    for member in members:
        doc = _load_toml(os.path.join(repo, member, "Cargo.toml"))
        if isinstance(doc, str):
            errors.append(f"check 33: {member}/Cargo.toml {doc}; refused")
            return None
        out[member] = doc
    return out


def _unjudged_features(member: str, doc: dict[str, object], judged: list[str], errors: list[str]) -> None:
    """Refuse each feature of `member` turning on an edge `judged` never reaches."""
    features = doc.get("features", {})
    if not isinstance(features, dict):
        errors.append(f"check 33: {member}/Cargo.toml `[features]` is not a table; refused")
        return
    implicit = _implicit_features(doc, features)
    covered = _feature_edges(features, implicit, judged)
    reach = {feature: _feature_edges(features, implicit, [feature]) for feature in {*features, *implicit}}
    if covered is None or any(edges is None for edges in reach.values()):
        errors.append(f"check 33: {member}/Cargo.toml `[features]` holds a value that is not a list of names; refused")
        return
    for feature, edges in sorted(reach.items()):
        missing = sorted((edges or set()) - covered)
        if missing:
            errors.append(
                f"check 33: {member} feature {feature!r} turns on {missing}, which the deny.toml graph "
                f"({judged}) never reaches, so a build that selects it links crates whose "
                f"advisories, licenses, bans and sources no gate judges; add {feature!r} to "
                "`[graph].features`; refused"
            )


def check_deny_judges_emittable(errors: list[str], root: str = REPO_ROOT) -> None:
    """Check 33 (see the module docstring)."""
    repo = os.path.dirname(root)
    deny = _load_toml(os.path.join(repo, "deny.toml"))
    if isinstance(deny, str):
        errors.append(f"check 33: deny.toml {deny}; refused")
        return
    members = _workspace_manifests(repo, errors)
    if members is None:
        return
    if RUNTIME_MANIFEST.removesuffix("/Cargo.toml") not in members:
        errors.append(f"check 33: {RUNTIME_MANIFEST} is no workspace member; refused")
        return
    graph = deny.get("graph")
    judged = graph.get("features") if isinstance(graph, dict) else None
    if not isinstance(judged, list) or not all(isinstance(f, str) for f in judged):
        errors.append("check 33: deny.toml `[graph].features` is unreadable; refused")
        return
    for member, doc in members.items():
        _unjudged_features(member, doc, list(judged), errors)
    advisories = deny.get("advisories")
    advisories = advisories if isinstance(advisories, dict) else {}
    for key in sorted(set(advisories) - _DENY_ADVISORY_KEYS):
        errors.append(f"check 33: deny.toml `[advisories].{key}` is outside {sorted(_DENY_ADVISORY_KEYS)}; refused")
    for key, want in DENY_ADVISORY_SCOPES.items():
        if advisories.get(key) != want:
            errors.append(
                f"check 33: deny.toml `[advisories].{key}` is {advisories.get(key)!r}, not {want!r}, so a "
                f"dependency's {key} advisory goes unreported; refused"
            )
    licenses = deny.get("licenses")
    licenses = licenses if isinstance(licenses, dict) else {}
    for key in sorted(set(licenses) - _DENY_LICENSE_KEYS):
        errors.append(f"check 33: deny.toml `[licenses].{key}` is outside {sorted(_DENY_LICENSE_KEYS)}; refused")
    allow = licenses.get("allow")
    allowed = set(allow) if isinstance(allow, list) and all(isinstance(a, str) for a in allow) else None
    if allowed != DENY_LICENSE_ALLOW:
        extra = sorted(allowed - DENY_LICENSE_ALLOW) if allowed is not None else allow
        errors.append(
            f"check 33: deny.toml `[licenses].allow` is not `DENY_LICENSE_ALLOW` (extra {extra}, missing "
            f"{sorted(DENY_LICENSE_ALLOW - (allowed or set()))}); a license allowed outright covers every "
            "crate, so it is a maintainer decision recorded in both places; refused"
        )
    exceptions = licenses.get("exceptions", [])
    granted: dict[str, frozenset[str]] = {}
    for entry in exceptions if isinstance(exceptions, list) else [exceptions]:
        crate = entry.get("crate") if isinstance(entry, dict) else None
        licenses_ = entry.get("allow") if isinstance(entry, dict) else None
        if (
            not isinstance(entry, dict)
            or set(entry) != _DENY_EXCEPTION_KEYS
            or not isinstance(crate, str)
            or not isinstance(licenses_, list)
            or not all(isinstance(x, str) for x in licenses_)
            or crate in granted
        ):
            errors.append(
                f"check 33: deny.toml license exception {entry!r} is not one `{{ crate, allow }}` entry "
                "per crate; refused"
            )
            continue
        granted[crate] = frozenset(licenses_)
    if granted != DENY_LICENSE_EXCEPTIONS:
        diff = sorted(set(granted.items()) ^ set(DENY_LICENSE_EXCEPTIONS.items()))
        errors.append(
            f"check 33: deny.toml `[[licenses.exceptions]]` differ from `DENY_LICENSE_EXCEPTIONS` at "
            f"{[(c, sorted(l)) for c, l in diff]}; a per-crate license allowance is a maintainer decision "
            "recorded in both places; refused"
        )


def _run(model: Model) -> list[str]:
    """Check 33: deny.toml judges every dependency a workspace feature adds."""
    errors: list[str] = []
    check_deny_judges_emittable(errors)
    return errors


CHECKS = (
    Check('33', 'deny.toml judges every dependency a workspace feature adds', _run),
)
