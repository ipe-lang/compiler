"""Check 1: every produced context is classified, and every classified gate is produced."""

from __future__ import annotations


from .model import Check, Model


def _run_0(model: Model) -> list[str]:
    """Check 1: every produced context is classified."""
    errors: list[str] = []
    # A job some entry's `aggregates:` names (by job id, in that entry's
    # producer) is a matrix leg / prep job whose result rolls up into that
    # single promotable context; its contexts inherit the aggregator's
    # disposition and are classified.
    aggregated: set[tuple[str, str]] = {
        (e.producer, a) for e in model.typed_entries if e.producer is not None for a in e.aggregates
    }
    aggregated_ctxs = {
        ctx for job in model.jobs if (job.workflow, job.job_id) in aggregated for ctx in job.contexts
    }
    for ctx, producers in sorted(model.produced.items()):
        if ctx in model.by_context or ctx in aggregated_ctxs:
            continue
        errors.append(
            f"produced context {ctx!r} (from {producers[0]}) has NO disposition in "
            "ci/check-manifest.yml — every check must be classified"
        )
    return errors


def _run_1(model: Model) -> list[str]:
    """Check 1 (orphans): a gate/nightly-gate that claims a live producer is produced."""
    errors: list[str] = []
    # A manifest gate/nightly-gate that claims a live producer but is not
    # actually produced (an orphan the other way).  gate-external is excluded:
    # its whole purpose is to be required without a CI producer.
    for ctx, e in model.by_context.items():
        if e.get("internal"):
            continue
        if e["disposition"] in ("gate", "nightly-gate") and ctx not in model.produced:
            errors.append(
                f"{ctx!r}: disposition={e['disposition']} with producer "
                f"{e.get('producer')!r} but NO workflow produces this context "
                "(orphaned required context — wire it or set disposition:delete)"
            )
    return errors


CHECKS = (
    Check('1', 'every produced context is classified', _run_0),
    Check('1 (orphans)', 'a gate/nightly-gate that claims a live producer is produced', _run_1),
)
