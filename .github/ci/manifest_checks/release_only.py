"""Check 9: no release-only skip-as-pass on a gate producer."""

from __future__ import annotations

import re

from .model import Check, Model, WorkflowSet
from .shared import _RELEASE_ONLY_OUTPUT, _top_level_disjuncts


_RELEASE_ONLY_RUN = re.compile(r"needs\.[A-Za-z0-9_-]+\.outputs\.release_only == 'true'")


def _release_only_mention(doc: dict) -> re.Pattern[str]:
    """Case-insensitive whole-word match of `release_only` and of every job
    output that re-exports it, directly or through another such output."""
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    names = {_RELEASE_ONLY_OUTPUT}
    while True:
        pattern = re.compile(
            r"\b(?:" + "|".join(re.escape(n) for n in sorted(names)) + r")\b", re.IGNORECASE
        )
        found = {
            str(key).lower()
            for job in jobs.values()
            if isinstance(job, dict) and isinstance(job.get("outputs"), dict)
            for key, value in job["outputs"].items()
            if pattern.search(str(value))
        }
        if found <= names:
            return pattern
        names |= found


def check_release_only_skips(wfs: WorkflowSet, gate_contexts: set[str], errors: list[str]) -> None:
    """Check 9 (see the module docstring). A workflow the load refused is
    absent from `wfs`; its refusal is on record."""
    for wf in wfs.workflows:
        fname = wf.fname
        mention = _release_only_mention(wf.doc)
        for wj in wf.jobs:
            jid, job = wj.job_id, wj.raw
            if not gate_contexts.intersection(wj.contexts):
                continue
            cond = str(job.get("if", ""))
            steps = job.get("steps")
            all_conditional = (
                isinstance(steps, list)
                and bool(steps)
                and all(isinstance(st, dict) and "if" in st for st in steps)
            )
            if not mention.search(cond) and not all_conditional:
                continue
            loc = f"{fname}: gate producer job {str(jid)!r}"
            disjuncts = _top_level_disjuncts(cond)
            runs = [d for d in disjuncts or () if _RELEASE_ONLY_RUN.fullmatch(d)]
            others = [d for d in disjuncts or () if mention.search(d) and d not in runs]
            if not mention.search(cond):
                errors.append(
                    f"{loc}: every step carries an `if:`, so all of them can skip and the "
                    "job reports a pass without executing anything; give it an "
                    "unconditional step or the release-only trivial-pass shape (check 9)"
                )
                continue
            if disjuncts is None or len(runs) != 1 or others:
                errors.append(
                    f"{loc}: job-level `if:` may name `release_only` only as one top-level "
                    "`|| needs.<job>.outputs.release_only == 'true'` disjunct — a skipped "
                    "required job reports a pass without executing anything (check 9)"
                )
                continue
            first = steps[0] if isinstance(steps, list) and steps else None
            if not (
                isinstance(first, dict)
                and " ".join(str(first.get("if", "")).split()) == runs[0]
                and isinstance(first.get("run"), str)
                and first["run"].strip()
            ):
                errors.append(
                    f"{loc}: runs on a release-only diff but its first step is not the "
                    f"trivial-pass `run:` step gated `if: {runs[0]}` — a job whose steps "
                    "all skip reports a pass without executing anything (check 9)"
                )


def _run(model: Model) -> list[str]:
    """Check 9: no release-only skip-as-pass on a gate producer."""
    errors: list[str] = []
    check_release_only_skips(model.workflows, model.gate_contexts(), errors)
    return errors


CHECKS = (
    Check('9', 'no release-only skip-as-pass on a gate producer', _run),
)
