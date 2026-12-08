"""Check 21: every CI-tooling refusal suite runs in a required job."""

from __future__ import annotations

import glob
import os

import shell_lex  # the one quote-removing shell lexer

from .model import Check, Model, WorkflowSet


def check_ci_suites_required(wfs: WorkflowSet, entries: list[dict], errors: list[str]) -> None:
    """Check 21 (see the module docstring)."""
    root = wfs.root
    gate_producer = {
        str(e["context"]): str(e["producer"])
        for e in entries
        if isinstance(e, dict) and e.get("disposition") == "gate" and e.get("context") and e.get("producer")
    }
    suites = sorted(os.path.basename(p) for p in glob.glob(os.path.join(root, "ci", "test_*.py")))
    run_by: dict[str, list[str]] = {s: [] for s in suites}
    for wf in wfs.workflows:
        for wj in wf.jobs:
            job = wj.raw
            context = str(job.get("name", wj.job_id))
            if gate_producer.get(context) != wf.fname:
                continue
            if "if" in job or "continue-on-error" in job:
                continue
            for step in job.get("steps") if isinstance(job.get("steps"), list) else []:
                if not isinstance(step, dict) or not isinstance(step.get("run"), str):
                    continue
                if any(k in step for k in ("if", "continue-on-error", "working-directory")):
                    continue
                run = shell_lex.trim(step["run"])
                for suite, sites in run_by.items():
                    if run in (f"python3 .github/ci/{suite}", f"python3 .github/ci/{suite} -v"):
                        sites.append(f"{wf.fname}: job {wj.job_id!r}")
    for suite, sites in run_by.items():
        if not sites:
            errors.append(
                f"check 21: .github/ci/{suite} is run by no required job — add a step whose whole `run:` is "
                f"`python3 .github/ci/{suite} -v` to an unconditional `gate` job (ci.yml `artifact-guard`)"
            )


def _run(model: Model) -> list[str]:
    """Check 21: every CI-tooling refusal suite runs in a required job."""
    errors: list[str] = []
    check_ci_suites_required(model.workflows, model.entries, errors)
    return errors


CHECKS = (
    Check('21', 'every CI-tooling refusal suite runs in a required job', _run),
)
