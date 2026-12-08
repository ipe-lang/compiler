"""Check 17: a drift check also sees untracked generated files."""

from __future__ import annotations

import os
import yaml

import drift_assertion  # the one drift-assertion parser, shared with change_class

from .model import Check, Model, WorkflowSet, _quote_removed, read_manifest
from .shared import _local_action_files, _read_action


DRIFT_ASSERTION = drift_assertion.SCRIPT


def _untracked_blind_diffs(lines: list[str]) -> list[str]:
    """The drift assertions among the quote-removed commands in `lines` that
    are blind to a file git does not track yet (`drift_assertion.parse`)."""
    return [a.command for line in lines for a in drift_assertion.parse(line.split()) if not a.sees_untracked]


def check_drift_sees_untracked(wfs: WorkflowSet, errors: list[str], manifest: str | None = None) -> None:
    """Check 17 (see the module docstring). Refuses, never skips, a file it
    cannot read; a workflow the load refused is absent from `wfs`, its
    refusal on record."""
    root = wfs.root
    fix = f"assert with {DRIFT_ASSERTION}, which also fails on untracked output"
    sources: list[tuple[str, list[tuple[str, object]]]] = [
        (os.path.join("workflows", wf.fname), [(f"job {wj.job_id!r}", wj.raw.get("steps")) for wj in wf.jobs])
        for wf in wfs.workflows
    ]
    for path in _local_action_files(root):
        name = os.path.relpath(path, root)
        try:
            doc = _read_action(path)
        except (OSError, yaml.YAMLError) as e:
            errors.append(f"check 17: cannot read {path}: {e}")
            continue
        if not isinstance(doc, dict):
            errors.append(f"check 17: {name} is not a mapping; refused")
            continue
        runs_ = doc.get("runs")
        sources.append((name, [("composite steps", runs_.get("steps"))] if isinstance(runs_, dict) else []))
    for name, groups in sources:
        for what, steps in groups:
            runs = [
                st["run"]
                for st in (steps if isinstance(steps, list) else [])
                if isinstance(st, dict) and isinstance(st.get("run"), str)
            ]
            for line in _untracked_blind_diffs(_quote_removed(runs)):
                errors.append(f"check 17: {name} {what} runs `{line}`, blind to new generated files; {fix}")
    where = manifest or os.path.join(root, "ci", "check-manifest.yml")
    try:
        mdoc = read_manifest(where)
    except (OSError, yaml.YAMLError) as e:
        errors.append(f"check 17: cannot read {where}: {e}")
        return
    checks = mdoc.get("checks") if isinstance(mdoc, dict) else None
    if not isinstance(checks, list):
        errors.append(f"check 17: {where} has no `checks:` list")
        return
    for entry in checks:
        local = entry.get("local") if isinstance(entry, dict) else None
        run = local.get("run") if isinstance(local, dict) else None
        cmds = [c.get("cmd") if isinstance(c, dict) else c for c in run or []]
        texts = [c for c in cmds if isinstance(c, str)]
        for line in _untracked_blind_diffs(_quote_removed(texts)):
            errors.append(f"check 17: manifest context {entry.get('context')!r} runs `{line}` locally, blind to new generated files; {fix}")


def _run(model: Model) -> list[str]:
    """Check 17: a drift check also sees untracked generated files."""
    errors: list[str] = []
    check_drift_sees_untracked(model.workflows, errors)
    return errors


CHECKS = (
    Check('17', 'a drift check also sees untracked generated files', _run),
)
