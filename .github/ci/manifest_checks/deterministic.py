"""Check 5: `ci/deterministic-checks.json` against the cheap-red watcher, the test watchers and ci.yml's steps."""

from __future__ import annotations

import os

import generate_wiring  # the generated CI wiring: test watchers, verdicts, counts (checks 5, 11, 34)
import rerun_policy  # the job-name leg rule the merge-group test watchers apply

from .model import Check, Model, REPO_ROOT, WorkflowSet
from .shared import (
    MASKING_KEYS,
    MERGE_GROUP_OUTPUT,
    TEST_WATCHERS_KEY,
    TEST_WATCHER_PREFIX,
    TEST_WATCHER_WORKFLOW,
    _CHECKOUT_PIN,
    RELEASE_ONLY_SKIP,
    _top_level_conjuncts,
    release_only_skipped,
    load_deterministic_checks,
    load_test_watchers,
)


DETERMINISTIC_CHECKS_FILE = os.path.join(REPO_ROOT, "ci", "deterministic-checks.json")
CANCEL_WATCHER_WORKFLOW = "ci.yml"
CANCEL_WATCHER_JOB_ID = "cancel-on-cheap-red"
MERGE_GROUP_OUTPUT_VALUE = "${{ github.event_name == 'merge_group' }}"
TEST_WATCHER_PRODUCER_MARKER = "needs.changes.outputs.tests == 'true'"
# The one step guard a deterministic check step may carry is the release-only
# skip of a job in check 9's trivial-pass shape (`release_only_skipped`): on a
# release-only run the step is skipped, so it never fails and never fires the
# cancel (the conservative outcome); on every other run it is unconditional.


def check_deterministic_set(wfs: WorkflowSet, errors: list[str]) -> None:
    """`ci/deterministic-checks.json` is the one SSOT behind ci.yml's
    `cancel-on-cheap-red` watcher. Its job set must equal the watcher's `needs:`, and each pair's step must
    be a literal `name:` of that job's steps — a renamed or unnamed check step
    would otherwise never match and silently disable the watcher.

    It reads the watcher workflow's typed jobs (`WorkflowSet`) for the
    watcher's `needs:`, contexts, steps and masking keys — not the
    `ToolJob`/`ClosedStep` structures `check_workflow_steps` parses for
    checks 6-7, since a deterministic check is not itself required to be a
    tool job.
    """
    pairs = load_deterministic_checks(errors, wfs.root)
    if pairs is None:
        return

    wf = wfs.get(CANCEL_WATCHER_WORKFLOW)
    by_job_id = {j.job_id: j for j in wf.jobs} if wf is not None else {}
    watcher = by_job_id.get(CANCEL_WATCHER_JOB_ID)
    if watcher is None:
        errors.append(
            f"{CANCEL_WATCHER_WORKFLOW} has no {CANCEL_WATCHER_JOB_ID!r} job — "
            f"{DETERMINISTIC_CHECKS_FILE} has no watcher to check against"
        )
        return

    # context -> job id, over single-context (non-matrix) jobs of ci.yml only:
    # a matrix leg's context cannot be tied to one check step unambiguously.
    ctx_to_job: dict[str, str] = {}
    for j in by_job_id.values():
        if len(j.contexts) == 1:
            ctx_to_job[j.contexts[0]] = j.job_id

    listed_ids: set[str] = set()
    for ctx, step in pairs:
        job_id = ctx_to_job.get(ctx)
        if job_id is None:
            errors.append(
                f"{DETERMINISTIC_CHECKS_FILE}: context {ctx!r} is not the "
                f"context of a single-context job in {CANCEL_WATCHER_WORKFLOW}"
            )
            continue
        listed_ids.add(job_id)
        raw_job = by_job_id[job_id].raw
        if "strategy" in raw_job:
            errors.append(
                f"{DETERMINISTIC_CHECKS_FILE}: job {job_id!r} has a `strategy:`; "
                "a deterministic check must be a single unexpanded job"
            )
        if "${{" in ctx or "${{" in step:
            errors.append(
                f"{DETERMINISTIC_CHECKS_FILE}: {ctx!r}/{step!r} contains an "
                "expression; consumers match literal names only"
            )
        steps = raw_job.get("steps") or []
        named = [st for st in steps if isinstance(st, dict) and st.get("name") == step]
        if len(named) != 1:
            errors.append(
                f"{DETERMINISTIC_CHECKS_FILE}: job {job_id!r} must have exactly "
                f"one step named {step!r} (found {len(named)})"
            )
            continue
        if MASKING_KEYS.intersection(named[0]) and not release_only_skipped(raw_job, named[0]):
            errors.append(
                f"{DETERMINISTIC_CHECKS_FILE}: step {step!r} of job {job_id!r} "
                "must run unconditionally: no `if:` and no `continue-on-error:` "
                f"(save `if: {RELEASE_ONLY_SKIP}` in a release-only trivial-pass job)"
            )
        # A job-level `if:` is admitted: a path-filtered skip never fires the
        # cancel, the conservative outcome for the watcher. A failure-ignored
        # job would hand the watcher a red step under a green job.
        if "continue-on-error" in raw_job:
            errors.append(
                f"{DETERMINISTIC_CHECKS_FILE}: job {job_id!r} has a job-level "
                "`continue-on-error:`; a deterministic check's failure must fail its job"
            )

    needed = set(watcher.needs)
    unknown = needed - set(by_job_id)
    if unknown:
        errors.append(
            f"{CANCEL_WATCHER_WORKFLOW}: {CANCEL_WATCHER_JOB_ID!r} needs "
            f"unknown job(s) {sorted(unknown)}"
        )
    missing = listed_ids - needed
    extra = needed - listed_ids - unknown
    if missing:
        errors.append(
            f"{DETERMINISTIC_CHECKS_FILE} lists job(s) {sorted(missing)} but "
            f"{CANCEL_WATCHER_JOB_ID!r} does not `needs:` them"
        )
    if extra:
        errors.append(
            f"{CANCEL_WATCHER_JOB_ID!r} needs {sorted(extra)} but they are "
            f"missing from {DETERMINISTIC_CHECKS_FILE}"
        )


def generated_job_diff(got: dict, want: dict) -> list[str]:
    """Where a committed job differs from its generated form: each key one
    side lacks or sets otherwise, and each differing step by its number."""
    out: list[str] = []
    for key in sorted(set(got) | set(want), key=str):
        if key not in want:
            out.append(f"extra `{key}:`")
        elif key not in got:
            out.append(f"missing `{key}:`")
        elif got[key] != want[key]:
            g, w = got[key], want[key]
            if key == "steps" and isinstance(g, list) and isinstance(w, list) and len(g) == len(w):
                out.extend(f"step {i}" for i, (a, b) in enumerate(zip(g, w), start=1) if a != b)
            else:
                out.append(f"`{key}:`")
    return out


def check_test_watchers(wfs: WorkflowSet, errors: list[str]) -> None:
    """The merge-group test watchers are exactly the jobs generated from
    `test_watchers`: one per listed producer, none other, each equal, as
    loaded, to `generate_wiring.watcher_job` under its own pinned checkout.
    Each producer is a tests-phase ci.yml job whose failed legs the
    classifier's leg rule picks out exactly, and `changes` publishes the
    merge-group marker the watchers read."""
    where = f"{DETERMINISTIC_CHECKS_FILE} {TEST_WATCHERS_KEY}"
    producers = load_test_watchers(errors, wfs.root)
    if producers is None:
        return
    wf = wfs.get(TEST_WATCHER_WORKFLOW)
    for other in wfs.workflows:
        if other.fname == TEST_WATCHER_WORKFLOW:
            continue
        for wj in other.jobs:
            if wj.job_id.startswith(TEST_WATCHER_PREFIX):
                errors.append(
                    f"{other.fname}: job {wj.job_id!r} is named as a test watcher; "
                    f"test watchers live only in {TEST_WATCHER_WORKFLOW}"
                )
    if wf is None:
        if producers:
            errors.append(f"{where}: {TEST_WATCHER_WORKFLOW} is absent")
        return
    by_id = {j.job_id: j for j in wf.jobs}
    expected = {TEST_WATCHER_PREFIX + p: p for p in producers}
    for jid in sorted(set(by_id) - set(expected)):
        if jid.startswith(TEST_WATCHER_PREFIX):
            errors.append(
                f"{TEST_WATCHER_WORKFLOW}: job {jid!r} is not a generated test watcher — "
                f"its producer is not listed in {where}; refused"
            )
    if producers:
        changes = by_id.get("changes")
        outputs = changes.raw.get("outputs") if changes is not None else None
        got = outputs.get(MERGE_GROUP_OUTPUT) if isinstance(outputs, dict) else None
        if got != MERGE_GROUP_OUTPUT_VALUE:
            errors.append(
                f"{TEST_WATCHER_WORKFLOW}: `changes` output {MERGE_GROUP_OUTPUT!r} must be exactly "
                f"{MERGE_GROUP_OUTPUT_VALUE!r} (the test watchers' marker), got {got!r}"
            )
    contexts = [c for j in wf.jobs for c in j.contexts]
    for watcher_id, producer_id in expected.items():
        loc = f"{TEST_WATCHER_WORKFLOW}: test watcher {watcher_id!r}"
        producer = by_id.get(producer_id)
        if producer is None or producer_id.startswith(TEST_WATCHER_PREFIX):
            errors.append(f"{where}: {producer_id!r} is not a ci.yml producer job")
            continue
        conjuncts = _top_level_conjuncts(str(producer.raw.get("if", "")))
        if conjuncts is None or TEST_WATCHER_PRODUCER_MARKER not in conjuncts:
            errors.append(
                f"{where}: {producer_id!r} is not a tests-phase job (its `if:` lacks "
                f"{TEST_WATCHER_PRODUCER_MARKER!r} at the top level)"
            )
        base = str(producer.raw.get("name", producer_id))
        if "${{" in base or base != base.strip() or not base.isprintable():
            errors.append(f"{where}: {producer_id!r} has a templated or unprintable context base {base!r}")
            continue
        legs = {c for c in contexts if rerun_policy.is_leg_of(c, base)}
        if legs != set(producer.contexts):
            errors.append(
                f"{where}: the leg rule over {base!r} picks {sorted(legs)}, not exactly "
                f"{producer_id!r}'s own contexts {sorted(producer.contexts)} — another job's red "
                "could cancel the run"
            )
        wj = by_id.get(watcher_id)
        if wj is None:
            errors.append(f"{loc} is missing; {where} lists {producer_id!r}")
            continue
        job = wj.raw
        steps = job.get("steps")
        first = steps[0] if isinstance(steps, list) and steps and isinstance(steps[0], dict) else {}
        uses = first.get("uses")
        pin = uses if isinstance(uses, str) and _CHECKOUT_PIN.fullmatch(uses) else "actions/checkout@<unpinned>"
        want = generate_wiring.generated_jobs(generate_wiring.watcher_job(producer_id, base, pin))[watcher_id]
        diff = generated_job_diff(job, want)
        if diff:
            errors.append(
                f"{loc} is not its generated job (it differs at {', '.join(diff)}); "
                f"{generate_wiring.FIX}"
            )


def _run(model: Model) -> list[str]:
    """Check 5: ci/deterministic-checks.json vs the watchers + ci.yml steps."""
    errors: list[str] = []
    check_deterministic_set(model.workflows, errors)
    check_test_watchers(model.workflows, errors)
    return errors


CHECKS = (
    Check('5', 'ci/deterministic-checks.json vs the watchers + ci.yml steps', _run),
)
