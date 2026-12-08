"""Check 27: every apt package install runs the one apt action."""

from __future__ import annotations

import os
import re
import yaml

from .model import Check, Model, WorkflowSet, _quote_removed
from .shared import APT_INSTALL_ACTION, _local_action_files, _read_action


# Check 27: the one local action that runs apt, and the front-end words no
# other `run:` may name (a path prefix allowed, `apt-cache`, `/etc/apt/` and
# `apt-mirrors.txt` not words of it).
APT_INSTALL_ACTION_FILE = "actions/apt-install/action.yml"
_APT_FRONTEND_RE = re.compile(r"(?<![\w.-])(?:apt-get|aptitude|apt)(?![\w./-])")


def _names_apt(text: str) -> bool:
    """`text` names an apt front end as a word, as written or quote-removed."""
    return any(_APT_FRONTEND_RE.search(t) for t in [text, *_quote_removed([text])])


def check_apt_one_path(wfs: WorkflowSet, errors: list[str]) -> None:
    """Check 27 (see the module docstring). Refuses, never skips, an action
    file it cannot read; a workflow the load refused is absent from `wfs`,
    its refusal on record."""
    root = wfs.root
    fix = f"install apt packages with `uses: {APT_INSTALL_ACTION}`"
    sources: list[tuple[str, list[tuple[str, object]]]] = [
        (os.path.join("workflows", wf.fname), [(f"job {wj.job_id!r}", wj.raw.get("steps")) for wj in wf.jobs])
        for wf in wfs.workflows
    ]
    for path in _local_action_files(root):
        name = os.path.relpath(path, root)
        if name == APT_INSTALL_ACTION_FILE:
            continue
        try:
            doc = _read_action(path)
        except (OSError, yaml.YAMLError) as e:
            errors.append(f"check 27: cannot read {path}: {e}")
            continue
        if not isinstance(doc, dict):
            errors.append(f"check 27: {name} is not a mapping; refused")
            continue
        runs_ = doc.get("runs")
        sources.append((name, [("composite steps", runs_.get("steps"))] if isinstance(runs_, dict) else []))
    for name, groups in sources:
        for what, steps in groups:
            for n, st in enumerate(steps if isinstance(steps, list) else [], start=1):
                run = st.get("run") if isinstance(st, dict) else None
                if isinstance(run, str) and _names_apt(run):
                    errors.append(f"check 27: {name} {what} step {n} runs apt outside the one apt action; {fix}")


def _run(model: Model) -> list[str]:
    """Check 27: every apt package install runs the one apt action."""
    errors: list[str] = []
    check_apt_one_path(model.workflows, errors)
    return errors


CHECKS = (
    Check('27', 'every apt package install runs the one apt action', _run),
)
