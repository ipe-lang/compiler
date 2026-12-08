"""Check 10: heavy test shards need every fast gate."""

from __future__ import annotations

import re

from .model import Check, Model, WorkflowSet
from .shared import FAST_GATE_WORKFLOW, uses_action


FAST_GATES = ("fmt", "clippy", "manifest-lock-consistency", "panic-scan")
FAST_GATE_NEEDS_ALLOWED = frozenset({"changes"})
HEAVY_SHARD_ANCHORS = ("test-run", "e2e")
HEAVY_SHARD_ARTIFACT = "nextest-archive"
_STATUS_FN = re.compile(r"\b(always|failure|cancelled)\s*\(", re.IGNORECASE)


def _downloads_archive(job: dict) -> bool:
    for st in job.get("steps") or []:
        if not isinstance(st, dict):
            continue
        uses = st.get("uses")
        with_ = st.get("with")
        if (
            uses_action(uses, "actions/download-artifact")
            and isinstance(with_, dict)
            and with_.get("name") == HEAVY_SHARD_ARTIFACT
        ):
            return True
    return False


def check_fast_gate_first(wfs: WorkflowSet, gate_contexts: set[str], errors: list[str]) -> None:
    """Check 10 (see the module docstring). Refuses, never skips, a shape it
    cannot read."""
    wf = wfs.get(FAST_GATE_WORKFLOW)
    if wf is None or not wf.jobs:
        errors.append(f"check 10: {FAST_GATE_WORKFLOW} is not a loaded workflow with a `jobs:` mapping")
        return
    typed = {j.job_id: j for j in wf.jobs}
    jobs = {jid: j.raw for jid, j in typed.items()}

    for gate in FAST_GATES:
        job = jobs.get(gate)
        if job is None:
            errors.append(f"check 10: fast gate {gate!r} is not a job of {FAST_GATE_WORKFLOW}")
            continue
        if "strategy" in job:
            errors.append(f"check 10: fast gate {gate!r} has a `strategy:`; it must be one unexpanded job")
        ctx = job.get("name", gate)
        if ctx not in gate_contexts:
            errors.append(f"check 10: fast gate {gate!r} (context {ctx!r}) is not a manifest `gate`")
        needs = typed[gate].needs
        if not set(needs) <= FAST_GATE_NEEDS_ALLOWED:
            errors.append(
                f"check 10: fast gate {gate!r} needs {sorted(set(needs) - FAST_GATE_NEEDS_ALLOWED)}; "
                f"a fast gate may need only {sorted(FAST_GATE_NEEDS_ALLOWED)}"
            )

    heavy = sorted(
        str(jid)
        for jid, job in jobs.items()
        if isinstance(job.get("strategy"), dict)
        and "matrix" in job["strategy"]
        and _downloads_archive(job)
    )
    for anchor in HEAVY_SHARD_ANCHORS:
        if anchor not in heavy:
            errors.append(
                f"check 10: {anchor!r} is not a matrix job of {FAST_GATE_WORKFLOW} that downloads "
                f"{HEAVY_SHARD_ARTIFACT!r}; the heavy-shard derivation no longer finds it"
            )
    for jid in heavy:
        job = jobs[jid]
        missing = [g for g in FAST_GATES if g not in typed[jid].needs]
        if missing:
            errors.append(
                f"check 10: heavy shard job {jid!r} does not `needs:` fast gate(s) {missing}; "
                "a fast red would still launch it"
            )
        cond = job.get("if")
        if cond is not None and (not isinstance(cond, str) or _STATUS_FN.search(cond)):
            errors.append(
                f"check 10: heavy shard job {jid!r} `if:` calls a status function "
                "(always/failure/cancelled) or is not a string; it would start behind a red need"
            )


def _run(model: Model) -> list[str]:
    """Check 10: fast gate first: heavy test shards need every fast gate."""
    errors: list[str] = []
    check_fast_gate_first(model.workflows, model.gate_contexts(), errors)
    return errors


CHECKS = (
    Check('10', 'fast gate first: heavy test shards need every fast gate', _run),
)
