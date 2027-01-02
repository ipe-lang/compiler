"""Check 35: the panic scan walks every workspace member's sources."""

from __future__ import annotations

import os
import posixpath
from collections.abc import Callable

import change_class  # the one reader of the job's path scope

from .model import Check, Model, WorkflowSet
from .shared import _load_toml


# Check 35: a member outside `src/` is scanned only when the walk names it, so
# the walk, its local mirror and the job's path scope are derived from the root
# `Cargo.toml` `[workspace] members`.
PANIC_JOB = "panic-scan"
PANIC_SCOPE = "panic_scan"
PANIC_BINARY = "target/release/panic-scan"
_CLASSIFY_GUARD = "steps.classify.outputs.panic_scan != 'false'"
_DEP_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def _under_src(path: str) -> bool:
    return path == "src" or path.startswith("src/")


def _path_deps(doc: dict) -> list[str]:
    """Every `path` a manifest's dependency tables name."""
    targets = doc.get("target")
    scopes = [doc, *(targets.values() if isinstance(targets, dict) else [])]
    out = []
    for scope in scopes:
        for name in _DEP_TABLES:
            table = scope.get(name) if isinstance(scope, dict) else None
            for spec in table.values() if isinstance(table, dict) else []:
                if isinstance(spec, dict) and isinstance(spec.get("path"), str):
                    out.append(spec["path"])
    return out


def _outside_members(repo: str, errors: list[str]) -> list[str] | None:
    """The member directories outside `src/`, each proven to keep every
    production target under its own `src/`; None when they cannot be read."""
    top = _load_toml(os.path.join(repo, "Cargo.toml"))
    ws = top.get("workspace") if isinstance(top, dict) else None
    members = ws.get("members") if isinstance(ws, dict) else None
    if not isinstance(members, list) or not all(
        isinstance(m, str) and not set("*?[") & set(m) for m in members
    ):
        errors.append("check 35: the root Cargo.toml needs a literal `[workspace] members` list; refused")
        return None
    listed = {posixpath.normpath(m) for m in members}
    shared_deps = ws.get("dependencies")
    workspace_paths = [
        ("", spec["path"])
        for spec in (shared_deps.values() if isinstance(shared_deps, dict) else [])
        if isinstance(spec, dict) and isinstance(spec.get("path"), str)
    ]
    outside: list[str] = []
    dep_paths = list(workspace_paths)
    for m in sorted(listed):
        doc = _load_toml(os.path.join(repo, m, "Cargo.toml"))
        if isinstance(doc, str):
            errors.append(f"check 35: {m}/Cargo.toml {doc}; refused")
            return None
        dep_paths.extend((m, p) for p in _path_deps(doc))
        if _under_src(m):
            continue
        outside.append(m)
        pkg = doc.get("package")
        build = pkg.get("build") if isinstance(pkg, dict) else None
        if build not in (None, False) or os.path.exists(os.path.join(repo, m, "build.rs")):
            errors.append(f"check 35: member {m} has a build script, which the walk of `{m}/src` misses; refused")
        lib = doc.get("lib")
        bins = doc.get("bin")
        for target in [lib, *(bins if isinstance(bins, list) else [])]:
            path = target.get("path") if isinstance(target, dict) else None
            if isinstance(path, str) and not posixpath.normpath(path).startswith("src/"):
                errors.append(
                    f"check 35: member {m} builds `{path}`, outside the walked `{m}/src`; refused"
                )
    # Cargo makes a path dependency a member without listing it.
    for base, path in dep_paths:
        dep = posixpath.normpath(posixpath.join(base, path))
        if not _under_src(dep) and dep not in listed:
            errors.append(
                f"check 35: path dependency `{dep}` is outside src/ and not a listed workspace member, "
                "so no walk names it; refused"
            )
    return outside


def _missing_roots(words: list[str], head: list[str], roots: list[str]) -> list[str] | None:
    """The required roots `words` does not walk; None when `words` is not
    `head` followed by walk directories."""
    if words[: len(head)] != head:
        return None
    dirs = words[len(head) :]
    if not dirs or any(d.startswith("-") for d in dirs):
        return None
    return [r for r in roots if r not in dirs]


def _check_ci_walk(wfs: WorkflowSet, roots: list[str], errors: list[str]) -> None:
    job: dict | None = None
    for wf in wfs.workflows:
        if wf.fname != "ci.yml":
            continue
        for wj in wf.jobs:
            if wj.job_id == PANIC_JOB:
                job = wj.raw
    if job is None:
        errors.append(f"check 35: ci.yml has no `{PANIC_JOB}` job; refused")
        return
    if job.get("continue-on-error", False) is not False:
        errors.append(f"check 35: ci.yml job {PANIC_JOB!r} carries `continue-on-error`; refused")
    steps = job.get("steps")
    scans = [
        st
        for st in (steps if isinstance(steps, list) else [])
        if isinstance(st, dict) and isinstance(st.get("run"), str) and st["run"].split()[:1] == [PANIC_BINARY]
    ]
    if len(scans) != 1:
        errors.append(f"check 35: ci.yml job {PANIC_JOB!r} needs exactly one step running {PANIC_BINARY}; refused")
        return
    step = scans[0]
    run = step["run"].strip()
    missing = _missing_roots(run.split(), [PANIC_BINARY, "--walk"], roots)
    if missing is None or "\n" in run:
        errors.append(f"check 35: the scan step runs `{run}`, not one `{PANIC_BINARY} --walk <dirs>`; refused")
    elif missing:
        errors.append(f"check 35: the scan step does not walk {missing}; refused")
    if step.get("if", _CLASSIFY_GUARD) != _CLASSIFY_GUARD or step.get("continue-on-error", False) is not False:
        errors.append("check 35: the scan step may be skipped or its red ignored; refused")


def _check_local_walk(entries: object, roots: list[str], errors: list[str]) -> None:
    for entry in entries if isinstance(entries, list) else []:
        if not isinstance(entry, dict) or entry.get("context") != PANIC_JOB:
            continue
        local = entry.get("local")
        runs = local.get("run") if isinstance(local, dict) else None
        for line in runs if isinstance(runs, list) else []:
            cmd = line.get("cmd") if isinstance(line, dict) else line
            words = cmd.split() if isinstance(cmd, str) else []
            if "--walk" not in words:
                continue
            head = words[: words.index("--walk") + 1]
            if _missing_roots(words, head, roots) == []:
                return
    errors.append(f"check 35: manifest `{PANIC_JOB}` local.run walks less than {roots}; refused")


def _check_scope(members: list[str], runs: Callable[[str], bool], errors: list[str]) -> None:
    for m in members:
        for path in (f"{m}/src/lib.rs", f"{m}/Cargo.toml"):
            if not runs(path):
                errors.append(
                    f"check 35: change_class scope {PANIC_SCOPE!r} does not force `{path}`, "
                    "so a change there skips the scan; refused"
                )


def _scope_runs(path: str) -> bool:
    return change_class.forces(PANIC_SCOPE, path)


def check_panic_scope(
    wfs: WorkflowSet, entries: object, errors: list[str], runs: Callable[[str], bool] = _scope_runs
) -> None:
    """Check 35 (see the module docstring)."""
    outside = _outside_members(os.path.dirname(wfs.root), errors)
    if outside is None:
        return
    roots = ["src", *(f"{m}/src" for m in outside)]
    _check_ci_walk(wfs, roots, errors)
    _check_local_walk(entries, roots, errors)
    _check_scope(outside, runs, errors)


def _run(model: Model) -> list[str]:
    """Check 35: the panic scan walks every workspace member's sources."""
    errors: list[str] = []
    check_panic_scope(model.workflows, model.entries, errors)
    return errors


CHECKS = (
    Check('35', "the panic scan walks every workspace member's sources", _run),
)
