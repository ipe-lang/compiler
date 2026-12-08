"""Check 33: deny.toml judges every emittable dependency, under the consented licenses and whole-graph advisory scopes."""

from __future__ import annotations

import os

from .model import Check, Model, REPO_ROOT
from .shared import _load_toml


# Check 33: the runtime manifest whose features name every dependency an
# emitted program can link, the license set deny.toml may allow outright, and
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


def _feature_edges(features: dict[str, object], optional: set[str], roots: list[str]) -> set[str] | None:
    """The dependency edges `roots` turn on through `features`: each `dep:x`
    or optional dependency as `x`, each `x/f` or `x?/f` as `x` and `x/f`.
    None when a feature value is not a list of strings."""
    seen: set[str] = set()
    edges: set[str] = set()
    stack = list(roots)
    while stack:
        name = stack.pop()
        if name in seen:
            continue
        seen.add(name)
        if name not in features:
            if name in optional:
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
                dep = dep.removesuffix("?")
                edges.update((dep, f"{dep}/{sub}"))
            else:
                stack.append(item)
    return edges


def _optional_deps(doc: dict[str, object]) -> set[str]:
    """The names of `doc`'s optional dependencies, target tables included."""
    tables = [doc.get("dependencies")]
    targets = doc.get("target")
    if isinstance(targets, dict):
        tables += [t.get("dependencies") for t in targets.values() if isinstance(t, dict)]
    return {
        name
        for table in tables
        if isinstance(table, dict)
        for name, spec in table.items()
        if isinstance(spec, dict) and spec.get("optional") is True
    }


def check_deny_judges_emittable(errors: list[str], root: str = REPO_ROOT) -> None:
    """Check 33 (see the module docstring)."""
    repo = os.path.dirname(root)
    deny = _load_toml(os.path.join(repo, "deny.toml"))
    runtime = _load_toml(os.path.join(repo, RUNTIME_MANIFEST))
    for name, doc in (("deny.toml", deny), (RUNTIME_MANIFEST, runtime)):
        if isinstance(doc, str):
            errors.append(f"check 33: {name} {doc}; refused")
    if isinstance(deny, str) or isinstance(runtime, str):
        return
    graph = deny.get("graph")
    judged = graph.get("features") if isinstance(graph, dict) else None
    features = runtime.get("features")
    if not isinstance(judged, list) or not all(isinstance(f, str) for f in judged) or not isinstance(features, dict):
        errors.append(f"check 33: deny.toml `[graph].features` or {RUNTIME_MANIFEST} `[features]` is unreadable; refused")
        return
    optional = _optional_deps(runtime)
    covered = _feature_edges(features, optional, list(judged))
    reach = {feature: _feature_edges(features, optional, [feature]) for feature in features}
    if covered is None or any(edges is None for edges in reach.values()):
        errors.append(f"check 33: {RUNTIME_MANIFEST} `[features]` holds a value that is not a list of names; refused")
        return
    for feature, edges in sorted(reach.items()):
        missing = sorted((edges or set()) - covered)
        if missing:
            errors.append(
                f"check 33: runtime feature {feature!r} turns on {missing}, which the deny.toml graph "
                f"({judged}) never reaches, so an emitted program that selects it links crates whose "
                f"licenses, bans and sources no gate judges; add {feature!r} to `[graph].features`; refused"
            )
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
    """Check 33: deny.toml judges every emittable dependency."""
    errors: list[str] = []
    check_deny_judges_emittable(errors)
    return errors


CHECKS = (
    Check('33', 'deny.toml judges every emittable dependency', _run),
)
