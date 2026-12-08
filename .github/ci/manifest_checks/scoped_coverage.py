"""Check 16: a path-scoped job's scope covers every file it compiles."""

from __future__ import annotations

import os
import posixpath
import re

import cargo_invocation  # the one cargo-invocation reader, checks 15 and 16
import change_class  # the path-scope classifier, SSOT for every scope's patterns

from .model import Check, Model, WorkflowSet
from .shared import _LOCK_PACKAGE, _job_cargo, _tracked_paths, _workspace_layout


_SCOPE_REF = re.compile(r"needs\.changes\.outputs\.([A-Za-z_][A-Za-z0-9_-]*)")
_LOCK_DEPS = re.compile(r"^dependencies = \[(.*?)^\]", re.M | re.S)
_MANIFEST_PACKAGE_NAME = re.compile(r'^\[package\][^\[]*?^name\s*=\s*"([^"]+)"', re.M | re.S)
# A `../` literal that names something past its parents (`"../x"`, not `"../.."`).
_PARENT_LITERAL = re.compile(r'"(/?(?:\.\./)+[^"\\/.][^"\\]*)"')
# Cargo subcommands whose selection names packages to compile and run.
_CARGO_SELECTING = cargo_invocation.COMPILING - {"install", "package", "publish"}


def _lock_graph(text: str) -> dict[str, set[str]] | str:
    """Each path package of a `Cargo.lock` mapped to the path packages it
    depends on, or why the text is refused."""
    blocks = _LOCK_PACKAGE.split(text)
    if len(blocks) < 2:
        return "declares no [[package]]"
    deps: dict[str, list[str]] = {}
    for i, block in enumerate(blocks[1:], 1):
        name = re.search(r'^name = "([^"]+)"\s*$', block, re.M)
        if name is None:
            return f"[[package]] #{i} has no name"
        if re.search(r"^source = ", block, re.M):
            continue
        m = _LOCK_DEPS.search(block)
        listed = re.findall(r'"([^"]+)"', m.group(1)) if m else []
        deps.setdefault(name.group(1), []).extend(d.split(" ", 1)[0] for d in listed)
    return {n: {d for d in ds if d in deps} for n, ds in deps.items()}


def _selected_packages(
    job: dict, repo: str, layout: cargo_invocation.Layout, doc: object = None
) -> tuple[list[str], list[str]] | str:
    """The package names and member directories `job`'s cargo commands
    select, or why that selection cannot be read."""
    names: list[str] = []
    dirs: list[str] = []
    for found in _job_cargo(job, repo, doc):
        inv = found.invocation
        if isinstance(inv, str):
            return f"`{found.line}` is unreadable: {inv}"
        if inv.subcommand not in _CARGO_SELECTING:
            continue
        sel = cargo_invocation.select(inv, found.cwd, layout)
        if isinstance(sel, str):
            return sel
        if sel.whole_workspace:
            return f"`{found.line}` selects the whole workspace"
        if sel.bins and not sel.packages and not sel.dirs:
            return f"`{found.line}` selects by `--bin` alone; name its package with `-p`"
        for val in sel.packages:
            if not val or any(c in val for c in "*?[#") or "://" in val:
                return f"`{found.line}` has a package spec this check cannot resolve"
            names.append(val.split("@", 1)[0])
        dirs.extend(sel.dirs)
    return names, dirs


def check_scoped_package_coverage(wfs: WorkflowSet, errors: list[str], tracked: list[str] | None = None) -> None:
    """Check 16 (see the module docstring). Refuses, never skips, a shape it
    cannot read; a workflow the load refused is absent from `wfs`, its
    refusal on record."""
    repo = os.path.dirname(wfs.root)
    if tracked is None:
        tracked = _tracked_paths(repo)
        if tracked is None:
            errors.append("check 16: `git ls-files` failed; cannot prove scoped jobs cover their packages")
            return
    layout = _workspace_layout(repo, tracked)
    if isinstance(layout, str):
        errors.append(f"check 16: {layout}; cannot tell what a cargo command compiles")
        return
    narrow = set(change_class.SCOPES) - {"code"}
    scoped: list[tuple[str, str, list[str], list[str], list[str]]] = []
    for wf in wfs.workflows:
        name, doc = wf.fname, wf.doc
        for wj in wf.jobs:
            jid, job = wj.job_id, wj.raw
            if not isinstance(job.get("if"), str):
                continue
            scopes = sorted(set(_SCOPE_REF.findall(job["if"])).intersection(narrow))
            if not scopes:
                continue
            got = _selected_packages(job, repo, layout, doc)
            if isinstance(got, str):
                errors.append(f"check 16: {name} job {jid!r} is scoped on {scopes} but {got}; refused")
                continue
            pkgs, pkg_dirs = got
            if pkgs or pkg_dirs:
                scoped.append((name, str(jid), scopes, pkgs, pkg_dirs))
    if not scoped:
        return

    try:
        with open(os.path.join(repo, "Cargo.lock"), encoding="utf-8") as f:
            graph = _lock_graph(f.read())
    except (OSError, UnicodeDecodeError) as e:
        graph = f"unreadable ({e})"
    if isinstance(graph, str):
        errors.append(f"check 16: root Cargo.lock: {graph}; refused")
        return
    dirs: dict[str, str] = {}
    for m in sorted(p for p in tracked if posixpath.basename(p) == "Cargo.toml"):
        try:
            with open(os.path.join(repo, m), encoding="utf-8") as f:
                found = _MANIFEST_PACKAGE_NAME.search(f.read())
        except (OSError, UnicodeDecodeError):
            found = None
        if found is None or found.group(1) not in graph:
            continue
        if found.group(1) in dirs:
            errors.append(f"check 16: package {found.group(1)!r} is declared by two manifests; refused")
            continue
        dirs[found.group(1)] = posixpath.dirname(m)

    by_dir = {d: n for n, d in dirs.items()}
    for wf, jid, scopes, pkgs, pkg_dirs in scoped:
        closure: set[str] = set()
        stack = list(pkgs)
        for d in pkg_dirs:
            if d not in by_dir:
                errors.append(f"check 16: {wf} job {jid!r} compiles {d!r}, not a path package of the root workspace")
                continue
            stack.append(by_dir[d])
        while stack:
            n = stack.pop()
            if n in closure:
                continue
            if n not in graph or n not in dirs:
                errors.append(f"check 16: {wf} job {jid!r} selects {n!r}, not a path package of the root workspace")
                closure.add(n)
                continue
            closure.add(n)
            stack.extend(graph[n])
        crate_dirs = sorted({dirs[n] for n in closure if n in dirs})
        reached: set[str] = set()
        for d in crate_dirs:
            prefix = d + "/" if d else ""
            for f in tracked:
                if not f.startswith(prefix):
                    continue
                reached.add(f)
                if not f.endswith(change_class.CODE_SUFFIXES):
                    continue
                try:
                    with open(os.path.join(repo, f), encoding="utf-8") as fh:
                        text = fh.read()
                except (OSError, UnicodeDecodeError):
                    continue
                for lit in _PARENT_LITERAL.findall(text):
                    for base in (d, posixpath.dirname(f)):
                        target = change_class._norm(posixpath.join(base, lit.lstrip("/")))
                        if target is None:
                            continue
                        under = target + "/" if target else ""
                        reached.update(t for t in tracked if t == target or t.startswith(under))
        # PROSE is proven unreachable by `change_class.guard()`, so it never counts.
        missed = sorted(
            f for f in reached if not change_class.is_prose(f) and not any(change_class.forces(sc, f) for sc in scopes)
        )
        if missed:
            shown = ", ".join(missed[:5]) + (f" (+{len(missed) - 5} more)" if len(missed) > 5 else "")
            errors.append(
                f"check 16: {wf} job {jid!r} skips unless {scopes} runs, yet it compiles or reads "
                f"{len(missed)} file(s) no such scope forces: {shown} — extend the scope in "
                ".github/ci/change_class.py"
            )


def _run(model: Model) -> list[str]:
    """Check 16: a path-scoped job's scope covers every file it compiles."""
    errors: list[str] = []
    check_scoped_package_coverage(model.workflows, errors)
    return errors


CHECKS = (
    Check('16', "a path-scoped job's scope covers every file it compiles", _run),
)
