#!/usr/bin/env python3
"""Which required CI checks a set of changed paths forces before merge.

One table decides it: `change_class.py`'s path-to-scope table (PROSE,
SCOPED_ROOTS, SCOPES), read through the workflows' own job conditions. For
each `gate` context of `check-manifest.yml` this module evaluates, for every
pre-merge event its producer workflow triggers on, the job-level `if:` of each
job producing the context (the jobs it `aggregates`, else the job it names).
The `changes` job outputs those conditions read are evaluated from the same
templates CI evaluates; a `change_class.py` step's outputs come from
`change_class.scope_runs` over the changed paths, exactly the verdict that
step writes in CI. CI's skip decision and the local gate's selection are
therefore one computation over one table.

Fail closed throughout. An expression outside the modelled subset, a step this
module cannot model, a condition that does not parse, a missing job or output,
or an unloadable workflow is UNKNOWN, and an UNKNOWN condition runs the job.
An empty diff runs every scope (`change_class.scope_runs`). So a context is
reported as skipped only on proof that CI skips it too; the converse error
(a context reported as forced that CI then skips) costs a local run, never a
missed check.

`unreproduced` names every forced context the local gate does not reproduce
at a tier: a `ci-only` gate (with its reason), a gate whose `local:` commands
sit at a higher tier, a `covered-by` gate whose target is either, and any
forced job no local command reproduces at all (another runner OS or
architecture, or no `local:` command mirroring it). With each job it names the
command that reproduces it: the manifest's `local:` twin of its CI line, or,
with none, the job's own self-contained `cargo` line as CI runs it — never a
hand-copied command.

LIMIT: a job is modelled at job level. A job that always starts and skips its
work step by step is reported as forced; a dependent job skipped because a
needed job was skipped is reported as forced. Both err toward running.
"""

from __future__ import annotations

import os
import shlex
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import change_class  # noqa: E402  # the path-to-scope table
import gha_expr  # noqa: E402  # the typed Actions expression parser
import local_gate  # noqa: E402  # the manifest's typed `local:` layer
import release_only  # noqa: E402  # the release-only qualification

# The events a required check runs on before a change merges.
PRE_MERGE_EVENTS = ("pull_request", "pull_request_target", "merge_group")

CHANGE_CLASS_TOOL = ".github/ci/change_class.py"
RELEASE_ONLY_TOOL = ".github/ci/release_only.py"


class _Unknown:
    """A value this module cannot prove; a condition reading it runs the job."""

    def __repr__(self) -> str:
        return "UNKNOWN"


UNKNOWN = _Unknown()
Value = object  # str | bool | float | None | UNKNOWN


@dataclass(frozen=True)
class Verdict:
    """Whether CI may run a gate context before merge, and why.

    `runs` names each producing job CI may run and the event it may run on;
    `unresolved` is set when the context's jobs could not be read at all
    (then it is forced whole).
    """

    context: str
    producer: str
    runs: tuple[tuple[str, str], ...]
    unresolved: str | None = None

    @property
    def forced(self) -> bool:
        return bool(self.runs) or self.unresolved is not None

    @property
    def job_ids(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(job for job, _ in self.runs))


@dataclass(frozen=True)
class Relevance:
    """The verdict for every `gate` context of the manifest."""

    verdicts: tuple[Verdict, ...]

    def forced(self) -> frozenset[str]:
        return frozenset(v.context for v in self.verdicts if v.forced)

    def skipped(self) -> frozenset[str]:
        """The `gate` contexts the change provably does not run in CI."""
        return frozenset(v.context for v in self.verdicts if not v.forced)

    def verdict(self, context: str) -> Verdict | None:
        return next((v for v in self.verdicts if v.context == context), None)


# ---- the evaluator -------------------------------------------------------


def truthy(v: Value) -> bool | _Unknown:
    if v is UNKNOWN:
        return UNKNOWN
    if v is None or v is False:
        return False
    if isinstance(v, str):
        return v != ""
    if isinstance(v, float):
        return v != 0
    return bool(v)


def _equal(a: Value, b: Value) -> bool | _Unknown:
    if a is UNKNOWN or b is UNKNOWN:
        return UNKNOWN
    if isinstance(a, str) and isinstance(b, str):
        return a.casefold() == b.casefold()
    if type(a) is type(b):
        return a == b
    return UNKNOWN


def _as_output(v: Value) -> Value:
    """An expression's value as the string a job output holds."""
    if v is UNKNOWN:
        return UNKNOWN
    if isinstance(v, bool):
        return "true" if v else "false"
    if v is None:
        return ""
    return v if isinstance(v, str) else UNKNOWN


@dataclass(frozen=True)
class _Scope:
    """What an expression may read: the event, the workflow, the diff."""

    doc: dict
    event: str
    paths: tuple[str, ...]
    scope_verdicts: Mapping[str, bool] | None
    job: dict | None = None
    depth: int = 0


def _prop_names(path: tuple) -> list[str] | None:
    names = []
    for seg in path:
        if not isinstance(seg, gha_expr.Prop):
            return None
        names.append(seg.name)
    return names


def evaluate(e: gha_expr.Expr, sc: _Scope) -> Value:
    if isinstance(e, gha_expr.Literal):
        v = e.value
        return float(v) if isinstance(v, int) and not isinstance(v, bool) else v
    if isinstance(e, gha_expr.Unary):
        t = truthy(evaluate(e.operand, sc))
        return UNKNOWN if t is UNKNOWN else not t
    if isinstance(e, gha_expr.Binary):
        if e.op in ("&&", "||"):
            left = evaluate(e.left, sc)
            t = truthy(left)
            if t is UNKNOWN:
                return UNKNOWN
            if (e.op == "&&") == t:
                return evaluate(e.right, sc)
            return left
        if e.op in ("==", "!="):
            eq = _equal(evaluate(e.left, sc), evaluate(e.right, sc))
            return UNKNOWN if eq is UNKNOWN else (eq if e.op == "==" else not eq)
        return UNKNOWN
    if isinstance(e, gha_expr.Call):
        # Whether the job may run, not whether it succeeds: a status check
        # that admits success admits the run.
        return True if e.name.casefold() in ("always", "success") and not e.args else UNKNOWN
    if isinstance(e, gha_expr.ContextRef):
        return _context_ref(e, sc)
    return UNKNOWN


def _context_ref(e: gha_expr.ContextRef, sc: _Scope) -> Value:
    names = _prop_names(e.path)
    if names is None:
        return UNKNOWN
    ctx = e.ctx.casefold()
    if ctx == "github" and [n.casefold() for n in names] == ["event_name"]:
        return sc.event
    if ctx == "needs" and len(names) == 3 and names[1].casefold() == "outputs":
        return _job_output(names[0], names[2], sc)
    if ctx == "steps" and len(names) == 3 and names[1].casefold() == "outputs" and sc.job is not None:
        return _step_output(names[0], names[2], sc)
    return UNKNOWN


# A `needs` chain deeper than this is a workflow this module does not model.
_NEEDS_DEPTH_LIMIT = 8


def _template_value(text: object, sc: _Scope) -> Value:
    """A job output's value: plain text, or one whole `${{ }}` expression."""
    if not isinstance(text, str):
        return UNKNOWN
    if "${{" not in text:
        return text
    t = gha_expr.parse_template(text)
    if isinstance(t, gha_expr.Refusal) or len(t.exprs) != 1:
        return UNKNOWN
    start, end = t.spans[0]
    if text[:start].strip() or text[end:].strip():
        return UNKNOWN
    return _as_output(evaluate(t.exprs[0], sc))


def _job_output(job_id: str, output: str, sc: _Scope) -> Value:
    jobs = sc.doc.get("jobs")
    job = jobs.get(job_id) if isinstance(jobs, dict) else None
    outputs = job.get("outputs") if isinstance(job, dict) else None
    if not isinstance(outputs, dict) or output not in outputs or sc.depth >= _NEEDS_DEPTH_LIMIT:
        return UNKNOWN
    inner = _Scope(sc.doc, sc.event, sc.paths, sc.scope_verdicts, job, sc.depth + 1)
    return _template_value(outputs[output], inner)


def _step_output(step_id: str, output: str, sc: _Scope) -> Value:
    steps = sc.job.get("steps") if isinstance(sc.job, dict) else None
    step = next(
        (s for s in steps or [] if isinstance(s, dict) and s.get("id") == step_id),
        None,
    )
    if step is None or "if" in step or not isinstance(step.get("run"), str):
        return UNKNOWN
    try:
        argv = shlex.split(step["run"].strip())
    except ValueError:
        return UNKNOWN
    if argv[:2] == ["python3", CHANGE_CLASS_TOOL]:
        scopes = change_class.scope_flags(argv[2:])
        if scopes is None:
            return UNKNOWN
        if output not in scopes:
            return ""  # the tool writes only its flagged scopes
        if sc.scope_verdicts is not None:
            runs = sc.scope_verdicts.get(output)
            if runs is None:
                return UNKNOWN
        else:
            runs = change_class.scope_runs(output, change_class.Changed(sc.paths))
        return "true" if runs else "false"
    if argv == ["python3", RELEASE_ONLY_TOOL] and output == "release_only":
        return UNKNOWN if release_only.may_qualify(sc.event, sc.paths) else "false"
    return UNKNOWN


def job_may_run(doc: dict, job: dict, event: str, paths: tuple[str, ...], scope_verdicts=None) -> bool:
    """False only on proof that `job` skips under `event` for `paths`."""
    cond = job.get("if")
    if cond is None:
        return True
    if isinstance(cond, bool):
        return cond
    if not isinstance(cond, str):
        return True
    t = gha_expr.parse_condition(cond)
    if isinstance(t, gha_expr.Refusal) or len(t.exprs) != 1:
        return True
    start, end = t.spans[0]
    if cond[:start].strip() or cond[end:].strip():
        return True  # text around the expression makes a non-empty string
    v = truthy(evaluate(t.exprs[0], _Scope(doc, event, paths, scope_verdicts)))
    return v is not False


def workflow_events(doc: dict) -> tuple[str, ...]:
    """The pre-merge events `doc` triggers on; every one when `on` is unreadable.

    A trigger filter (`paths`, `branches`, `types`) only narrows when the
    workflow runs, so a listed event counts as one it may run on.
    """
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        listed = {on}
    elif isinstance(on, list) and all(isinstance(x, str) for x in on):
        listed = set(on)
    elif isinstance(on, dict):
        listed = {str(k) for k in on}
    else:
        return PRE_MERGE_EVENTS
    return tuple(ev for ev in PRE_MERGE_EVENTS if ev in listed)


# ---- the manifest's gate contexts ----------------------------------------


@dataclass(frozen=True)
class Gate:
    """One `gate` context and the jobs that produce it."""

    context: str
    producer: str
    names: frozenset[str]


def gates(entries: Sequence[object]) -> tuple[Gate, ...]:
    out: list[Gate] = []
    for e in entries:
        if not isinstance(e, dict) or e.get("disposition") != "gate":
            continue
        ctx, producer = e.get("context"), e.get("producer")
        aggregates = e.get("aggregates") or []
        if not isinstance(ctx, str):
            continue
        names = frozenset(str(a) for a in aggregates) if isinstance(aggregates, list) and aggregates else frozenset({ctx})
        out.append(Gate(ctx, str(producer) if producer is not None else "", names))
    return tuple(out)


def producing_jobs(doc: dict, gate: Gate) -> list[tuple[str, dict]]:
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return []
    return [
        (str(jid), job)
        for jid, job in jobs.items()
        if isinstance(job, dict) and local_gate._job_matches(str(jid), job, set(gate.names))
    ]


def decide(
    paths: Sequence[str],
    entries: Sequence[object],
    github_dir: str = local_gate.GITHUB_DIR,
    scope_verdicts: Mapping[str, bool] | None = None,
) -> Relevance:
    """The pre-merge verdict of every `gate` context for `paths`.

    `scope_verdicts`, when given, stands in for `change_class.scope_runs`
    (a classifier output already computed, e.g. by `change_class.classify`).
    """
    diff = tuple(paths)
    docs: dict[str, dict | None] = {}
    verdicts: list[Verdict] = []
    for g in gates(entries):
        if g.producer not in docs:
            docs[g.producer] = local_gate.load_workflow(g.producer, github_dir) if g.producer else None
        doc = docs[g.producer]
        if doc is None:
            verdicts.append(Verdict(g.context, g.producer, (), f"producer {g.producer!r} not loadable"))
            continue
        jobs = producing_jobs(doc, g)
        if not jobs:
            verdicts.append(Verdict(g.context, g.producer, (), "no producing job found"))
            continue
        ran = tuple(
            (jid, ev)
            for jid, job in jobs
            for ev in workflow_events(doc)
            if job_may_run(doc, job, ev, diff, scope_verdicts)
        )
        verdicts.append(Verdict(g.context, g.producer, ran))
    return Relevance(tuple(verdicts))



# ---- what the local gate cannot reproduce --------------------------------


@dataclass(frozen=True)
class JobNote:
    """One forced job the local gate does not reproduce at a tier.

    Each entry of `commands` is a runnable command for it with its source:
    a manifest twin ("gate <tier>") or, with none, CI's own self-contained
    `cargo` line ("CI").
    """

    job: str
    why: str
    commands: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class Unreproduced:
    """A forced context the local gate does not fully reproduce at a tier.

    `reason` is None when the context's local commands do run at the tier
    and only some of its jobs (`jobs`) have no local counterpart.
    """

    context: str
    reason: str | None
    jobs: tuple[JobNote, ...]


def _tier_name(t: local_gate.Tier) -> str:
    return next(n for n, v in local_gate.TIER_NAMES.items() if v is t)


def _reason(
    ctx: str, tier: local_gate.Tier, parsed: Mapping[str, object], seen: frozenset[str] = frozenset()
) -> str | None:
    """Why `tier` does not run `ctx`'s local commands; None when it does."""
    disp = parsed.get(ctx)
    if isinstance(disp, local_gate.RunLocal):
        above = [c.tier for c in disp.commands if c.tier > tier]
        return f"`gate {_tier_name(max(above))}` runs it" if above else None
    if isinstance(disp, local_gate.CiOnly):
        return f"ci-only, {local_gate.CI_ONLY_REASONS.get(disp.reason, disp.reason)}"
    if isinstance(disp, local_gate.CoveredBy):
        if disp.context in seen:
            return f"covered by {disp.context}, a cycle"
        inner = _reason(disp.context, tier, parsed, seen | {ctx})
        return None if inner is None else f"covered by {disp.context}, and {inner}"
    return "no local disposition"


def _command_text(cmd: local_gate.Command, ws: local_gate.Workspace | None) -> str:
    if ws is not None:
        step = local_gate.expand(cmd, "", local_gate.Selection(None), ws)
        if step is not None:
            return shlex.join([f"{k}={v}" for k, v in step.env] + list(step.argv))
    return shlex.join([f"{k}={v}" for k, v in cmd.env] + list(cmd.argv))


def _shell_free(argv: Sequence[str]) -> bool:
    return not any("$" in w or not local_gate.SHELL_OPERATORS.isdisjoint(w) for w in argv)


def _single_line_cargo(job: dict) -> list[tuple[str, ...]]:
    """Each step of `job` whose whole `run:` is one self-contained `cargo` line."""
    out: list[tuple[str, ...]] = []
    for step in job.get("steps") or []:
        run = step.get("run") if isinstance(step, dict) else None
        if not isinstance(run, str):
            continue
        lines = [ln for ln in local_gate._logical_lines(run) if ln.strip() and not ln.strip().startswith("#")]
        if len(lines) != 1:
            continue
        try:
            argv = tuple(shlex.split(lines[0]))
        except ValueError:
            continue
        if argv and argv[0] == "cargo" and _shell_free(argv):
            out.append(argv)
    return out


def _program(argv: Sequence[str]) -> tuple[str, ...]:
    """A command's program words: those before its first option, at most three."""
    words: list[str] = []
    for w in argv[:3]:
        if w.startswith("-"):
            break
        words.append(w)
    return tuple(words)


def _local_host_runner(job: dict) -> bool:
    """True when `job` runs on a Linux x64 runner, the local gate's host."""
    runs_on = job.get("runs-on")
    return isinstance(runs_on, str) and runs_on.startswith("ubuntu-") and not runs_on.endswith("-arm")


def _job_note(
    job_id: str,
    job: dict,
    doc: dict,
    ctx: str,
    tier: local_gate.Tier,
    parsed: Mapping[str, object],
    ws: local_gate.Workspace | None,
    reason: str | None,
) -> JobNote | None:
    """What the local gate at `tier` lacks for one forced job, if anything."""
    if not _local_host_runner(job):
        return JobNote(job_id, f"runs on {job.get('runs-on')!r}, not on this host")
    own = parsed.get(ctx)
    if not isinstance(own, local_gate.RunLocal):
        return None  # a `covered-by` context's coverage is the manifest's own claim
    lines = {
        tuple(t for t in ln.argv if t not in local_gate.CI_ONLY_FLAGS)
        for ln in local_gate.ci_lines({**doc, "jobs": {job_id: job}}, job_id, [])
    }
    twins = [
        c
        for d in parsed.values()
        if isinstance(d, local_gate.RunLocal)
        for c in d.commands
        if c.differs is None and local_gate.ci_argv(c) in lines
    ]
    differs = [c for c in own.commands if c.differs is not None]
    programs = {_program(ln) for ln in lines}
    mirrored = bool(twins) or any(_program(local_gate.ci_argv(c)) in programs for c in differs)
    ci = tuple((shlex.join(argv), "CI") for argv in _single_line_cargo(job))
    if not mirrored:
        return JobNote(job_id, "no local command mirrors it", ci)
    if reason is None:
        return None
    pending = [c for c in twins if c.tier > tier]
    if pending:
        cmds = tuple(dict.fromkeys((_command_text(c, ws), f"gate {_tier_name(c.tier)}") for c in pending))
        return JobNote(job_id, "its local command runs at a higher tier", cmds)
    if twins or not ci:
        return None
    return JobNote(job_id, "mirrored only by a wider local command", ci)


def unreproduced(
    tier: local_gate.Tier,
    rel: Relevance,
    parsed: Mapping[str, object],
    github_dir: str = local_gate.GITHUB_DIR,
    ws: local_gate.Workspace | None = None,
) -> list[Unreproduced]:
    """Every forced context `tier` does not fully reproduce, in manifest order.

    A context is listed when its local commands do not run at `tier`, or when
    one of its forced jobs has no local counterpart at all: a job on another
    runner OS or architecture, or one no local command mirrors (no
    token-equal twin, and no `differs` command of the context running the
    same program).
    """
    docs: dict[str, dict | None] = {}
    out: list[Unreproduced] = []
    for v in rel.verdicts:
        if not v.forced:
            continue
        reason = _reason(v.context, tier, parsed)
        if v.unresolved is not None:
            reason = f"{reason or 'reproduced'}; its CI jobs are unresolved ({v.unresolved})"
        if v.producer not in docs:
            docs[v.producer] = local_gate.load_workflow(v.producer, github_dir) if v.producer else None
        doc = docs[v.producer]
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        notes: list[JobNote] = []
        if isinstance(jobs, dict) and not isinstance(parsed.get(v.context), local_gate.CiOnly):
            for jid in v.job_ids:
                job = jobs.get(jid)
                if isinstance(job, dict):
                    note = _job_note(jid, job, doc, v.context, tier, parsed, ws, reason)
                    if note is not None:
                        notes.append(note)
        if reason is not None or notes:
            out.append(Unreproduced(v.context, reason, tuple(notes)))
    return out
