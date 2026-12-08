"""Check 1b: manifest references name real workflows, contexts and jobs; context names are unique."""

from __future__ import annotations

import re

from .model import Check, ErrorKind, MANIFEST_NAME, ManifestEntry, ManifestError, Model, WorkflowSet
from .shared import CLASSIFIER_JOB, JobGuard, JobGuardKind, _producing_jobs


def check_manifest_references(wfs: WorkflowSet, entries: list, errors: list[str]) -> list[ManifestEntry]:
    """Every manifest reference names what the workflows really hold: the
    producer is the workflow that produces the context; a classified context
    is produced (unless `internal`), a `delete` one is not; `aggregates:`
    names job ids of the producer, exactly the aggregator's `needs:` minus
    the classifier, under an `if: always()` aggregator. Returns the typed
    entries."""
    producing = _producing_jobs(wfs)
    typed: list[ManifestEntry] = []

    def refuse(kind: ErrorKind, ctx: str, detail: str) -> None:
        errors.append(ManifestError(kind, MANIFEST_NAME, f"context {ctx!r}", detail).render())

    for raw in entries:
        entry = ManifestEntry.parse(raw)
        if isinstance(entry, ManifestError):
            errors.append(entry.render())
            continue
        typed.append(entry)
        ctx = entry.context
        hits = producing.get(ctx, [])
        if entry.disposition == "delete":
            if hits:
                refuse(
                    ErrorKind.DELETE_STILL_PRODUCED, ctx,
                    f"is `delete` but {', '.join(sorted({wf.fname for wf, _ in hits}))} still produces it; refused",
                )
            continue
        if entry.disposition == "gate-external" or entry.producer is None:
            continue
        wf = wfs.get(entry.producer)
        if wf is None:
            refuse(ErrorKind.PRODUCER_UNKNOWN, ctx, f"names producer {entry.producer!r}, which is not a loaded workflow; refused")
            continue
        others = sorted({w.fname for w, _ in hits} - {wf.fname})
        if others:
            refuse(
                ErrorKind.PRODUCER_MISMATCH, ctx,
                f"names producer {wf.fname!r} but {', '.join(others)} produces it; refused",
            )
            continue
        own = [wj for w, wj in hits if w is wf]
        if not own and not entry.internal:
            refuse(ErrorKind.CONTEXT_NOT_PRODUCED, ctx, f"is produced by no job of its producer {wf.fname!r}; refused")
            continue
        if not entry.aggregates:
            continue
        ids = {wj.job_id for wj in wf.jobs}
        names = {c for wj in wf.jobs for c in wj.contexts}
        for a in entry.aggregates:
            if a in ids:
                continue
            if a in names or any(c.startswith(f"{a} (") for c in names):
                refuse(ErrorKind.AGGREGATE_IS_CONTEXT, ctx, f"aggregates {a!r}, a context name; name the job id; refused")
            else:
                refuse(ErrorKind.AGGREGATE_UNKNOWN_JOB, ctx, f"aggregates {a!r}, which is not a job of {wf.fname}; refused")
        if len(own) != 1:
            refuse(
                ErrorKind.AGGREGATOR_NOT_ONE_JOB, ctx,
                f"aggregates jobs but is produced by {len(own)} jobs of {wf.fname}, not one aggregator; refused",
            )
            continue
        agg_job = own[0]
        if agg_job.job_id != entry.job:
            refuse(
                ErrorKind.AGGREGATOR_JOB_MISMATCH, ctx,
                f"is aggregated by job {agg_job.job_id!r}, but its entry names "
                f"{entry.job!r} (`job:`, else the context); refused",
            )
        needed = set(agg_job.needs) - {CLASSIFIER_JOB}
        listed = set(entry.aggregates)
        if listed != needed:
            refuse(
                ErrorKind.AGGREGATES_NEEDS_MISMATCH, ctx,
                f"`aggregates:` {sorted(listed)} must equal job {agg_job.job_id!r}'s `needs:` minus "
                f"{CLASSIFIER_JOB!r} {sorted(needed)} (only in aggregates: {sorted(listed - needed)}; "
                f"only in needs: {sorted(needed - listed)}); refused",
            )
        guard = JobGuard.parse(agg_job.raw.get("if"), frozenset())
        if isinstance(guard, str) or guard.kind is not JobGuardKind.ALWAYS:
            refuse(
                ErrorKind.AGGREGATOR_NOT_ALWAYS, ctx,
                f"aggregator job {agg_job.job_id!r} has `if:` {agg_job.raw.get('if')!r}, not `always()` — a "
                "skipped aggregator reports as passing; refused",
            )
    return typed


_MATRIX_SUFFIX = re.compile(r" \(.*\)$", re.DOTALL)


def check_context_stems(wfs: WorkflowSet, errors: list[str]) -> None:
    """Every produced context names one job, over every workflow, plumbing
    included. A context's stem is its name with the ` (…)` matrix suffix
    removed; two workflows never share a stem, and within one workflow a
    stem shared by several jobs is admitted only when every context of it
    carries a suffix (never a bare `x` beside an `x (…)`)."""
    by_ctx: dict[str, list[tuple[str, str]]] = {}
    by_stem: dict[str, list[tuple[str, str, bool]]] = {}
    for wf in wfs.workflows:
        for wj in wf.jobs:
            where = f"{wf.fname} job {wj.job_id!r}"
            for ctx in wj.contexts:
                by_ctx.setdefault(ctx, []).append((wf.fname, where))
                stem = _MATRIX_SUFFIX.sub("", ctx)
                by_stem.setdefault(stem, []).append((wf.fname, where, stem == ctx))
    for ctx, wheres in sorted(by_ctx.items()):
        if len(wheres) > 1:
            errors.append(ManifestError(
                ErrorKind.CONTEXT_DUPLICATE, wheres[0][0], f"context {ctx!r}",
                f"is produced by {len(wheres)} jobs ({', '.join(w for _, w in wheres)}); a required context must resolve "
                "to exactly one producer — give each job a unique `name:`",
            ).render())
    for stem, uses in sorted(by_stem.items()):
        files = sorted({f for f, _, _ in uses})
        jobs = sorted({w for _, w, _ in uses})
        if len(files) > 1 or (len(jobs) > 1 and any(bare for _, _, bare in uses)):
            errors.append(ManifestError(
                ErrorKind.CONTEXT_STEM_SHARED, files[0], f"context stem {stem!r}",
                f"is the name of {len(jobs)} jobs ({', '.join(jobs)}); a context stem names one job "
                "across every workflow — give each job a unique `name:`",
            ).render())


# The contexts GitHub evaluates in a workflow-level `env:` and in a job-level
# `env:`. Any other context there (`runner`, `steps`, `env`, `job`) makes the
# workflow file invalid: GitHub refuses to start it, so no job runs and no
# required context is ever produced.
_WORKFLOW_ENV_CONTEXTS = frozenset({"github", "secrets", "inputs", "vars"})
_JOB_ENV_CONTEXTS = _WORKFLOW_ENV_CONTEXTS | {"needs", "strategy", "matrix"}
_EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
_CONTEXT_REF = re.compile(r"(?<![\w.'\"])([A-Za-z_][\w-]*)\s*[.\[]")


def _env_context_refusals(fname: str, where: str, env: object, allowed: frozenset[str], errors: list[str]) -> None:
    if not isinstance(env, dict):
        return
    for key, value in env.items():
        for expr in _EXPRESSION.findall(value if isinstance(value, str) else ""):
            for ctx in sorted({m.group(1) for m in _CONTEXT_REF.finditer(expr)} - allowed):
                errors.append(ManifestError(
                    ErrorKind.ENV_CONTEXT_UNAVAILABLE, fname, f"{where} env {key!r}",
                    f"reads the `{ctx}` context, which GitHub does not evaluate there (only "
                    f"{', '.join(sorted(allowed))}); the workflow file is invalid and no job starts — "
                    "move the value to a step-level `env:` or derive it inside the step",
                ).render())


def check_env_contexts(wfs: WorkflowSet, errors: list[str]) -> None:
    """Every workflow-level and job-level `env:` value reads only the contexts
    GitHub evaluates at that level."""
    for wf in wfs.workflows:
        _env_context_refusals(wf.fname, "workflow", wf.doc.get("env"), _WORKFLOW_ENV_CONTEXTS, errors)
        for wj in wf.jobs:
            _env_context_refusals(wf.fname, f"job {wj.job_id!r}", wj.raw.get("env"), _JOB_ENV_CONTEXTS, errors)


def _run(model: Model) -> list[str]:
    """Check 1b: manifest references name real workflows, contexts and jobs; context names are unique over every workflow."""
    errors: list[str] = []
    check_manifest_references(model.workflows, model.entries, errors)
    check_context_stems(model.workflows, errors)
    check_env_contexts(model.workflows, errors)
    return errors


CHECKS = (
    Check('1b', 'manifest references name real workflows, contexts and jobs; context names are unique over every workflow', _run),
)
