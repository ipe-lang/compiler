"""Check 15: one `ipe` build in ci.yml; its consumers need the producer."""

from __future__ import annotations

import os
import posixpath

import cargo_invocation  # the one cargo-invocation reader, checks 15 and 16

from .model import Check, Model, WorkflowSet
from .shared import FAST_GATE_WORKFLOW, _job_cargo, _workspace_layout, uses_action


IPE_BUILD_PRODUCER = "build-tools"
IPE_BUILD_ARTIFACTS = frozenset({"ci-ipe-release", "ci-build-tools"})
IPE_RELEASE_ARTIFACT = "ci-ipe-release"
IPE_PACKAGE = "ipe"
IPE_PACKAGE_DIR = "src/ipe-cli"
# Cargo subcommands that compile the selected package's binary.
_CARGO_COMPILES = frozenset({"build", "run", "rustc", "install"})


def _names_ipe_dir(path: str) -> bool:
    """`path` (a manifest or a crate directory) is the `ipe` package's."""
    p = posixpath.normpath(path.removesuffix("/Cargo.toml") if path.endswith("/Cargo.toml") else path)
    return p == IPE_PACKAGE_DIR or p.endswith("/" + IPE_PACKAGE_DIR)


def _ipe_build(found: cargo_invocation.Found, layout: cargo_invocation.Layout) -> bool | str:
    """Whether one invocation compiles the `ipe` package, or why that cannot
    be read."""
    inv = found.invocation
    if isinstance(inv, str):
        return inv
    if inv.subcommand not in _CARGO_COMPILES:
        return False
    if inv.subcommand == "install":
        if any(c.split("@", 1)[0] == IPE_PACKAGE for c in inv.install_crates):
            return True
        if inv.install_path is None:
            return False
        path = cargo_invocation.resolve(found.cwd, inv.install_path)
        return path == IPE_PACKAGE_DIR or _names_ipe_dir(inv.install_path)
    for spec in inv.packages:
        if any(c in spec for c in "*?["):
            return f"package spec {spec!r} is a pattern this check cannot resolve"
        name = spec.rsplit("#", 1)[-1].split("@", 1)[0]
        if name == IPE_PACKAGE or ("#" in spec and _names_ipe_dir(spec.split("#", 1)[0].split("://", 1)[-1])):
            return True
    if IPE_PACKAGE in inv.bins:
        return True
    if inv.manifest_path is not None and _names_ipe_dir(inv.manifest_path):
        return True
    sel = cargo_invocation.select(inv, found.cwd, layout)
    if isinstance(sel, str):
        return sel
    # `--workspace` where the manifest is unknown may be the root's: fail closed.
    return sel.whole_workspace or IPE_PACKAGE_DIR in sel.dirs or (inv.workspace and not sel.known)


def _builds_ipe(job: dict, repo: str, layout: cargo_invocation.Layout, doc: object = None) -> list[str]:
    """Each cargo command of `job` that compiles `ipe`, or a refusal for one
    this check cannot read."""
    hits: list[str] = []
    for found in _job_cargo(job, repo, doc):
        got = _ipe_build(found, layout)
        if got is True:
            hits.append(found.line)
        elif isinstance(got, str):
            hits.append(f"{found.line} (unreadable: {got})")
    return hits


def _artifact_steps(job: dict, action: str) -> set[str]:
    out: set[str] = set()
    for st in job.get("steps") or []:
        if not isinstance(st, dict):
            continue
        uses, with_ = st.get("uses"), st.get("with")
        if uses_action(uses, f"actions/{action}-artifact"):
            name = with_.get("name") if isinstance(with_, dict) else None
            out.add(name if isinstance(name, str) else "")
    return out


def check_one_ipe_build(wfs: WorkflowSet, errors: list[str], tracked: list[str] | None = None) -> None:
    """Check 15 (see the module docstring). Refuses, never skips, a shape it
    cannot read."""
    repo = os.path.dirname(wfs.root)
    layout = _workspace_layout(repo, tracked)
    if isinstance(layout, str):
        errors.append(f"check 15: {layout}; cannot tell what a cargo command builds")
        return
    wf = wfs.get(FAST_GATE_WORKFLOW)
    if wf is None or not wf.jobs:
        errors.append(f"check 15: {FAST_GATE_WORKFLOW} is not a loaded workflow with a `jobs:` mapping")
        return
    doc = wf.doc
    producer = wf.job(IPE_BUILD_PRODUCER)
    producer = producer.raw if producer is not None else None
    if producer is None:
        errors.append(f"check 15: producer {IPE_BUILD_PRODUCER!r} is not a job of {FAST_GATE_WORKFLOW}")
    else:
        if not any("unreadable" not in h for h in _builds_ipe(producer, repo, layout, doc)):
            errors.append(f"check 15: producer {IPE_BUILD_PRODUCER!r} does not build the `ipe` package")
        if IPE_RELEASE_ARTIFACT not in _artifact_steps(producer, "upload"):
            errors.append(f"check 15: producer {IPE_BUILD_PRODUCER!r} does not upload {IPE_RELEASE_ARTIFACT!r}")
    for wj in wf.jobs:
        jid, job = wj.job_id, wj.raw
        if jid != IPE_BUILD_PRODUCER:
            for hit in _builds_ipe(job, repo, layout, doc):
                errors.append(
                    f"check 15: job {jid!r} compiles `ipe` ({hit!r}); only {IPE_BUILD_PRODUCER!r} "
                    f"builds it — download {IPE_RELEASE_ARTIFACT!r} instead"
                )
        downloads = _artifact_steps(job, "download")
        # A download with no literal `name` (all artifacts, or a `pattern`)
        # may fetch the producer's, so it needs the producer too.
        wanted = sorted(downloads.intersection(IPE_BUILD_ARTIFACTS) | ({"<unnamed>"} if "" in downloads else set()))
        if wanted:
            if IPE_BUILD_PRODUCER not in wj.needs:
                errors.append(
                    f"check 15: job {jid!r} downloads {wanted} without `needs: {IPE_BUILD_PRODUCER}`; "
                    "it could start before the artifact exists"
                )


def _run(model: Model) -> list[str]:
    """Check 15: one `ipe` build in ci.yml; its consumers need the producer."""
    errors: list[str] = []
    check_one_ipe_build(model.workflows, errors)
    return errors


CHECKS = (
    Check('15', 'one `ipe` build in ci.yml; its consumers need the producer', _run),
)
