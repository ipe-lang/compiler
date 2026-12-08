"""Check 11: each job in one CI phase; later-phase contexts report a fail-closed verdict."""

from __future__ import annotations

import re

import generate_wiring  # the generated CI wiring: test watchers, verdicts, counts (checks 5, 11, 34)

from .model import Check, Model, Workflow, WorkflowJob, WorkflowSet, _triggers
from .shared import (
    CLASSIFIER_JOB,
    PHASE_EXCLUDES,
    PHASE_OUTPUTS,
    PHASE_VERDICT_ACTION,
    _CHECKOUT_PIN,
    _PR_ONLY,
    _RELEASE_ONLY_OUTPUT,
    _top_level_conjuncts,
    _top_level_disjuncts,
    is_test_watcher,
)


# Phases whose required contexts go green only through a phase verdict.
VERDICT_PHASES = generate_wiring.VERDICT_PHASES
PHASE_VERDICT_CHECKOUT_WITH = {"persist-credentials": False, "sparse-checkout": ".github/actions/phase-verdict"}
_PHASE_MARKER = re.compile(r"needs\.changes\.outputs\.(cheap|tests|post_merge) == 'true'")
_RELEASE_ONLY_DISJUNCT = "needs.changes.outputs.release_only == 'true'"
_EVENT_NAME = re.compile(r"event_name", re.IGNORECASE)
_AGGREGATOR_KEYS = frozenset({"name", "runs-on", "needs", "if", "steps", "timeout-minutes"})
_EVENTS = frozenset({"pull_request", "merge_group", "push", "schedule", "workflow_dispatch"})
# A PR-only job (`_PR_ONLY` conjunct): the cheap phase's narrowest member.
_PR_PHASE = "pull_request_only"
# A generated test watcher (`is_test_watcher`): runs on merge-group runs only.
_MERGE_GROUP_PHASE = "merge_group_only"


def _phase_events(phase: str | None) -> frozenset[str]:
    """The events a job of `phase` may run on; None is unconditional."""
    if phase is None:
        return _EVENTS
    if phase == _PR_PHASE:
        return frozenset({"pull_request"})
    if phase == _MERGE_GROUP_PHASE:
        return frozenset({"merge_group"})
    return _EVENTS - frozenset(PHASE_EXCLUDES[phase])


def _strip_outer_parens(expr: str) -> str:
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")"):
        inner = expr[1:-1]
        if _top_level_conjuncts(inner) is None and _top_level_disjuncts(inner) is None:
            break
        depth = 0
        balanced = True
        for c in inner:
            depth += c == "("
            depth -= c == ")"
            if depth < 0:
                balanced = False
                break
        if not balanced or depth != 0:
            break
        expr = inner.strip()
    return expr


def _job_phase(where: str, wj: WorkflowJob, errors: list[str]) -> tuple[bool, str | None]:
    """(ok, phase) of a routed work job: phase None means unconditional.
    Refuses an `if:` naming the event or carrying no single phase marker."""
    needs = wj.needs
    cond = wj.raw.get("if")
    if cond is None:
        if needs:
            errors.append(f"check 11: {where} has `needs:` but no phase `if:`; a job runs in exactly one phase")
            return False, None
        return True, None
    if not isinstance(cond, str):
        errors.append(f"check 11: {where} `if:` is not a string")
        return False, None
    disjuncts = _top_level_disjuncts(cond)
    if disjuncts is None or not 1 <= len(disjuncts) <= 2:
        errors.append(f"check 11: {where} `if:` is not one phase conjunction (plus at most the release-only disjunct)")
        return False, None
    main = _top_level_conjuncts(_strip_outer_parens(disjuncts[0]))
    if main is None:
        errors.append(f"check 11: {where} `if:` main disjunct is not a plain conjunction")
        return False, None
    phases: list[str] = []
    for c in main:
        m = _PHASE_MARKER.fullmatch(c)
        if m:
            phases.append(m.group(1))
        elif c == _PR_ONLY:
            phases.append(_PR_PHASE)
        elif _EVENT_NAME.search(c) or re.search(r"outputs\.(cheap|tests|post_merge|merge_group)\b", c):
            errors.append(f"check 11: {where} `if:` conjunct {c!r} routes by event outside the phase markers")
            return False, None
    if len(phases) != 1:
        errors.append(f"check 11: {where} `if:` carries {len(phases)} phase markers; exactly one is required")
        return False, None
    phase = phases[0]
    if len(disjuncts) == 2:
        if _strip_outer_parens(disjuncts[1]) != _RELEASE_ONLY_DISJUNCT or phase != "cheap":
            errors.append(
                f"check 11: {where} `if:` second disjunct must be exactly {_RELEASE_ONLY_DISJUNCT!r} "
                "on a cheap job"
            )
            return False, None
    if phase != _PR_PHASE and "changes" not in needs:
        errors.append(f"check 11: {where} reads a `changes` phase output but does not need `changes`")
        return False, None
    if _EVENT_NAME.search(cond) and phase != _PR_PHASE:
        errors.append(f"check 11: {where} `if:` names the event; route through the `changes` phase outputs")
        return False, None
    return True, phase


def _check_aggregator(where: str, wf: Workflow, wj: WorkflowJob, errors: list[str]) -> None:
    job = wj.raw
    extra = set(job) - _AGGREGATOR_KEYS
    if extra:
        errors.append(f"check 11: {where} (phase verdict) carries {sorted(extra)}; only {sorted(_AGGREGATOR_KEYS)} are admitted")
    if job.get("if") != "always()":
        errors.append(f"check 11: {where} (phase verdict) `if:` must be exactly `always()`, so no need's state skips it")
    needs = wj.needs
    if len(needs) < 2 or needs[0] != "changes":
        errors.append(f"check 11: {where} (phase verdict) `needs:` must list `changes` first, then each aggregated job once")
        return
    steps = job.get("steps")
    if not isinstance(steps, list) or len(steps) < 2 or not all(isinstance(s, dict) for s in steps):
        errors.append(f"check 11: {where} (phase verdict) must open with the checkout and verdict steps")
        return
    checkout, verdict = steps[0], steps[1]
    for i, st in enumerate(steps[2:], start=3):
        if "continue-on-error" in st:
            errors.append(f"check 11: {where} (phase verdict) step {i} carries `continue-on-error:`; a later step may only add a refusal")
    if (
        set(checkout) != {"uses", "with"}
        or not isinstance(checkout.get("uses"), str)
        or not _CHECKOUT_PIN.fullmatch(checkout["uses"])
        or checkout.get("with") != PHASE_VERDICT_CHECKOUT_WITH
    ):
        errors.append(f"check 11: {where} (phase verdict) step 1 must be the pinned sparse checkout of the verdict action")
    if set(verdict) - {"name"} != {"uses", "with"} or verdict.get("uses") != PHASE_VERDICT_ACTION:
        errors.append(f"check 11: {where} (phase verdict) step 2 must be `uses: {PHASE_VERDICT_ACTION}` with no `if:`/`continue-on-error:`/`env:`")
        return
    w = verdict.get("with")
    if not isinstance(w, dict) or set(w) - {"scopes"} != {"results", "phase", "tier", "scope"}:
        errors.append(f"check 11: {where} (phase verdict) `with:` must set exactly results, phase, tier, scope (and scopes)")
        return
    want = " ".join(f"{n}=${{{{ needs.{n}.result }}}}" for n in needs)
    if w["results"] != want:
        errors.append(f"check 11: {where} (phase verdict) `results` must be {want!r}, one pair per need in order")
    phase = w["phase"]
    if phase not in VERDICT_PHASES:
        errors.append(f"check 11: {where} (phase verdict) `phase` must be one of {list(VERDICT_PHASES)}")
        return
    if w["tier"] != f"${{{{ needs.changes.outputs.{phase} }}}}":
        errors.append(f"check 11: {where} (phase verdict) `tier` must be the `changes` output for {phase!r}")
    m = re.fullmatch(r"\$\{\{ needs\.changes\.outputs\.([a-z_]+) \}\}", str(w["scope"]))
    if not m or m.group(1) in PHASE_EXCLUDES or m.group(1) == "release_only":
        errors.append(f"check 11: {where} (phase verdict) `scope` must be one `changes` scope output")
        return
    scope = m.group(1)
    run_if = f"needs.changes.outputs.{phase} == 'true' && needs.changes.outputs.{scope} == 'true'"
    changes = wf.job(CLASSIFIER_JOB)
    outputs = changes.raw.get("outputs") if changes is not None else None
    declared = frozenset(str(k) for k in outputs) if isinstance(outputs, dict) else frozenset()
    narrowed: list[tuple[str, str]] = []
    for n in needs[1:]:
        dep = wf.job(n)
        if dep is None:
            continue
        own = generate_wiring.aggregated_scope(dep.raw.get("if"), phase)
        if own is None or own in PHASE_EXCLUDES or own == _RELEASE_ONLY_OUTPUT or own not in declared:
            errors.append(
                f"check 11: {where} (phase verdict) aggregates {n!r}, whose `if:` must be exactly "
                f"{run_if!r} (or name another declared `changes` scope output in `scopes`) so the "
                "verdict's tier and scope are the job's own"
            )
        elif own != scope:
            narrowed.append((n, own))
    want_scopes = " ".join(f"{n}=${{{{ needs.changes.outputs.{s} }}}}" for n, s in narrowed)
    if narrowed and w.get("scopes") != want_scopes:
        errors.append(
            f"check 11: {where} (phase verdict) `scopes` must be {want_scopes!r}: one pair per aggregated "
            "job keyed on another scope than `scope`, in `needs:` order, so the verdict reads each job's own scope"
        )
    elif not narrowed and "scopes" in w:
        errors.append(f"check 11: {where} (phase verdict) sets `scopes` but every aggregated job keys on `scope`; drop it")


def check_phase_routing(wfs: WorkflowSet, gate_contexts: set[str], errors: list[str]) -> None:
    """Check 11 (see the module docstring). A workflow the load refused is
    absent from `wfs`; its refusal is on record."""
    for wf in wfs.workflows:
        fname = wf.fname
        triggers = _triggers(wf.doc)
        if triggers is None or "merge_group" not in triggers or not wf.jobs:
            continue
        changes_job = wf.job("changes")
        if changes_job is None:
            continue
        changes = changes_job.raw
        if "if" in changes or "needs" in changes:
            errors.append(f"check 11: {fname}: `changes` must run on every event (no `if:`/`needs:`)")
        outputs = changes.get("outputs")
        for phase, value in PHASE_OUTPUTS.items():
            got = outputs.get(phase) if isinstance(outputs, dict) else None
            if got != value:
                errors.append(f"check 11: {fname}: `changes` output {phase!r} must be exactly {value!r}, got {got!r}")
        phases: dict[str, str | None] = {"changes": None}
        aggregators: list[str] = []
        for wj in wf.jobs:
            jid, job = wj.job_id, wj.raw
            if jid == "changes":
                continue
            where = f"{fname}: job {jid!r}"
            if any(isinstance(s, dict) and s.get("uses") == PHASE_VERDICT_ACTION for s in job.get("steps") or []):
                aggregators.append(jid)
                _check_aggregator(where, wf, wj, errors)
                continue
            if is_test_watcher(fname, wj):
                phases[jid] = _MERGE_GROUP_PHASE
                continue
            ok, phase = _job_phase(where, wj, errors)
            if not ok:
                continue
            phases[jid] = phase
            ctx = job.get("name", jid)
            if phase in VERDICT_PHASES and ctx in gate_contexts:
                errors.append(
                    f"check 11: {where} reports required context {ctx!r} from the {phase} phase; a skipped "
                    "check reads as passing, so it must report through a phase verdict"
                )
        # Direct aggregation only: a work job's `if:` may admit `always()`, so a
        # job reached through another work job's `needs` is not proven to gate.
        required = {
            n
            for a in aggregators
            if str(wf.job(a).raw.get("name", a)) in gate_contexts
            for n in wf.job(a).needs
            if n != "changes"
        }
        for jid, phase in phases.items():
            if phase == "tests" and jid not in required:
                errors.append(
                    f"check 11: {fname}: tests-phase job {jid!r} is aggregated by no required phase verdict; "
                    "its red never reaches the merge decision"
                )
        for jid, phase in phases.items():
            needs = wf.job(jid).needs
            own = _phase_events(phase)
            for n in needs:
                if n in aggregators:
                    errors.append(f"check 11: {fname}: job {jid!r} needs phase verdict {n!r}; need its work jobs")
                    continue
                if n not in phases:
                    continue
                if not own <= _phase_events(phases[n]):
                    errors.append(
                        f"check 11: {fname}: job {jid!r} ({phase or 'unconditional'}) needs {n!r} "
                        f"({phases[n] or 'unconditional'}), which does not run on every event it does"
                    )


def _run(model: Model) -> list[str]:
    """Check 11: CI phases: each job in one phase; later-phase contexts report a fail-closed verdict."""
    errors: list[str] = []
    check_phase_routing(model.workflows, model.gate_contexts(), errors)
    return errors


CHECKS = (
    Check('11', 'CI phases: each job in one phase; later-phase contexts report a fail-closed verdict', _run),
)
