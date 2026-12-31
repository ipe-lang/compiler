"""Check 13: every push commit gets its own concurrency group, and every
`concurrency:` site is a reviewed row."""

from __future__ import annotations


import gha_expr  # the one GitHub Actions expression parser

from .model import Check, ErrorKind, ManifestError, Model, WorkflowSet, _triggers
from .shared import _Unevaluable


# Push workflows whose group is deliberately one per workflow: each run acts
# on the branch head it reads at run time, so a newer push's run supersedes an
# older queued one without losing any commit's outcome.
LATEST_WINS_PUSH_GROUPS = {
    "release-please.yml": "recomputes the release PR from the head of main",
    "docs-pages.yml": "deploys the head of main to Pages",
}

# The `github` properties a concurrency key may read, as two distinct pushes
# to the same branch see them; any other context or property is refused.
_PUSH_CONTEXTS = tuple(
    {
        "event_name": "push",
        "ref": "refs/heads/main",
        "ref_name": "main",
        "head_ref": "",
        "base_ref": "",
        "repository": "o/r",
        "workflow": "w",
        "sha": sha,
        "run_id": run_id,
    }
    for sha, run_id in (("a" * 40, "1"), ("b" * 40, "2"))
)

# The `github` properties a concurrency key may read, as three merge-group
# runs see them: M1 and M1' share a queue ref (a re-entered PR's stale run and
# its replacement), M2 is another PR's entry. `head_ref` and `base_ref` are
# absent, so a key reading them is refused.
_MERGE_GROUP_QUEUE_REFS = tuple(f"refs/heads/gh-readonly-queue/main/pr-{n}-{c * 40}" for n, c in ((1, "a"), (2, "c")))
_MERGE_GROUP_CONTEXTS = tuple(
    {
        "event_name": "merge_group",
        "ref": ref,
        "ref_name": ref.removeprefix("refs/heads/"),
        "repository": "o/r",
        "workflow": "w",
        "sha": sha,
        "run_id": run_id,
    }
    for ref, sha, run_id in (
        (_MERGE_GROUP_QUEUE_REFS[0], "a" * 40, "1"),
        (_MERGE_GROUP_QUEUE_REFS[0], "b" * 40, "2"),
        (_MERGE_GROUP_QUEUE_REFS[1], "c" * 40, "3"),
    )
)


_PR_OR_QUEUE = "${{ github.event_name == 'pull_request' || github.event_name == 'merge_group' }}"
# Every `concurrency:` site: (workflow, job id or None for the workflow level)
# -> (group, cancel-in-progress). A site not listed or differing from its row,
# and a row no workflow declares, is refused: a new or edited group can cancel
# or hold back another run.
CONCURRENCY_SITES: dict[tuple[str, str | None], tuple[str, object]] = {
    ("admission-sandbox.yml", None): ("admission-sandbox-${{ github.event_name }}-${{ github.ref }}", _PR_OR_QUEUE),
    ("ci-health.yml", None): ("ci-health-${{ github.event.workflow_run.head_sha || github.sha }}", False),
    ("ci.yml", None): (
        "${{ github.workflow }}-${{ github.event_name == 'push' && github.sha || github.ref }}",
        _PR_OR_QUEUE,
    ),
    ("docs-pages.yml", None): ("pages", False),
    ("install-smoke.yml", None): ("install-smoke-${{ github.event_name == 'push' && github.sha || github.ref }}", True),
    ("nightly-full-gate.yml", None): ("nightly-full-gate", False),
    ("nightly-green.yml", None): ("nightly-green-${{ github.ref }}", True),
    ("playground.yml", None): ("playground-${{ github.ref }}", _PR_OR_QUEUE),
    ("registry-publish-smoke.yml", None): ("registry-publish-smoke", False),
    ("release-please.yml", None): ("release-please", False),
    ("release-targets.yml", None): ("release-targets-${{ github.ref }}", True),
    ("release.yml", None): ("release", False),
    ("rerun-failed-once.yml", None): ("rerun-failed-once-${{ github.event.workflow_run.id }}", False),
    ("security.yml", None): ("security-${{ github.event_name == 'push' && github.sha || github.ref }}", True),
    ("static.yml", None): ("static-${{ github.event_name == 'push' && github.sha || github.ref }}", True),
    ("toolchain-emit.yml", None): ("toolchain-emit-${{ github.ref }}", True),
}


def _concurrency_row(conc: object) -> tuple[str, object] | None:
    """A `concurrency:` value as its table row, or None for any other shape."""
    if isinstance(conc, str):
        return conc, None
    if not isinstance(conc, dict) or not set(conc) <= {"group", "cancel-in-progress"}:
        return None
    group = conc.get("group")
    return (group, conc.get("cancel-in-progress")) if isinstance(group, str) else None


def check_concurrency_sites(
    wfs: WorkflowSet, errors: list[str], table: dict[tuple[str, str | None], tuple[str, object]] | None = None
) -> None:
    """Every workflow- and job-level `concurrency:` equals its
    `CONCURRENCY_SITES` row, and every row is declared."""
    table = CONCURRENCY_SITES if table is None else table
    seen: set[tuple[str, str | None]] = set()

    def refuse(kind: ErrorKind, fname: str, jid: str | None, detail: str) -> None:
        where = "concurrency:" if jid is None else f"job {jid!r} concurrency:"
        errors.append(ManifestError(kind, fname, where, detail).render())

    for wf in wfs.workflows:
        sites = [(None, wf.doc)] + [(wj.job_id, wj.raw) for wj in wf.jobs]
        for jid, holder in sites:
            if "concurrency" not in holder:
                continue
            key = (wf.fname, jid)
            seen.add(key)
            row = _concurrency_row(holder["concurrency"])
            if key not in table:
                refuse(ErrorKind.CONCURRENCY_SITE_UNLISTED, wf.fname, jid,
                       "is not a `CONCURRENCY_SITES` row; refused")
            elif row is None or row != table[key] or type(row[1]) is not type(table[key][1]):
                refuse(ErrorKind.CONCURRENCY_SITE_CHANGED, wf.fname, jid,
                       "differs from its `CONCURRENCY_SITES` row; refused")
    for fname, jid in sorted(set(table) - seen, key=str):
        refuse(ErrorKind.CONCURRENCY_ROW_STALE, fname, jid,
               "has a `CONCURRENCY_SITES` row but declares none; remove the row")


def _truthy(v: object) -> bool:
    return v not in (False, None, "")


def _as_text(v: object) -> str:
    if v is None:
        return ""
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _eval_event(e: gha_expr.Expr, ctx: dict[str, str]) -> object:
    """Evaluate `e` under one event context: literals, the `github` properties
    of `ctx`, `==`/`!=` on same-typed operands (strings compared
    without case), `&&`/`||` with the Actions value semantics, and `!`.
    Anything else raises `_Unevaluable`."""
    if isinstance(e, gha_expr.Literal):
        if not e.is_string and isinstance(e.value, str):
            raise _Unevaluable("uses a number literal, whose coercion this check does not evaluate")
        return e.value
    if isinstance(e, gha_expr.ContextRef):
        if (
            e.ctx.casefold() != "github"
            or len(e.path) != 1
            or not isinstance(e.path[0], gha_expr.Prop)
            or e.path[0].name.casefold() not in ctx
        ):
            raise _Unevaluable(f"reads a context this check cannot resolve for a {ctx['event_name']} run")
        return ctx[e.path[0].name.casefold()]
    if isinstance(e, gha_expr.Unary) and e.op == "!":
        return not _truthy(_eval_event(e.operand, ctx))
    if isinstance(e, gha_expr.Binary) and e.op in ("&&", "||"):
        left = _eval_event(e.left, ctx)
        if _truthy(left) == (e.op == "||"):
            return left
        return _eval_event(e.right, ctx)
    if isinstance(e, gha_expr.Binary) and e.op in ("==", "!="):
        left, right = _eval_event(e.left, ctx), _eval_event(e.right, ctx)
        if type(left) is not type(right):
            raise _Unevaluable("compares operands of different types")
        if isinstance(left, str) and isinstance(right, str):
            same = left.casefold() == right.casefold()
        else:
            same = left == right
        return same == (e.op == "==")
    raise _Unevaluable("uses an operator or function this check does not evaluate")


def _event_group(text: str, ctx: dict[str, str]) -> str:
    parsed = gha_expr.parse_template(text)
    if isinstance(parsed, gha_expr.Refusal):
        raise _Unevaluable(parsed.why)
    out: list[str] = []
    at = 0
    for e, (start, end) in zip(parsed.exprs, parsed.spans):
        out.append(text[at:start])
        out.append(_as_text(_eval_event(e, ctx)))
        at = end
    out.append(text[at:])
    return "".join(out)


def _event_cancels(value: object, ctx: dict[str, str]) -> bool:
    """Whether a `cancel-in-progress` value is truthy under `ctx`: absent is
    false, a YAML boolean is itself, a string must be exactly one `${{ }}`
    expression; any other shape raises `_Unevaluable`."""
    if value is None or isinstance(value, bool):
        return value is True
    if not isinstance(value, str):
        raise _Unevaluable("is neither a boolean nor an expression")
    parsed = gha_expr.parse_template(value)
    if isinstance(parsed, gha_expr.Refusal):
        raise _Unevaluable(parsed.why)
    if len(parsed.exprs) != 1 or parsed.spans[0] != (0, len(value)):
        raise _Unevaluable("is not exactly one `${{ }}` expression")
    return _truthy(_eval_event(parsed.exprs[0], ctx))


def _check_merge_group_site(fname: str, where: str, group: str, cancel: object, errors: list[str]) -> None:
    """Check 13 for one concurrency site of a merge_group-triggered workflow."""
    try:
        m1, m1_again, m2 = (_event_group(group, ctx) for ctx in _MERGE_GROUP_CONTEXTS)
    except _Unevaluable as why:
        errors.append(f"{fname}: {where} concurrency group {group!r} {why}; check 13 cannot prove merge-group runs never stall")
        return
    if m1 == m2:
        errors.append(
            f"{fname}: {where} concurrency group {group!r} is the same for merge-group runs of two queue refs — "
            "the whole merge queue runs one entry at a time; key merge-group groups by `github.ref` or `github.sha`"
        )
    if m1 != m1_again:
        return
    try:
        cancels = all(_event_cancels(cancel, ctx) for ctx in _MERGE_GROUP_CONTEXTS[:2])
    except _Unevaluable as why:
        errors.append(f"{fname}: {where} `cancel-in-progress` {cancel!r} {why}; check 13 cannot prove merge-group runs never stall")
        return
    if not cancels:
        errors.append(
            f"{fname}: {where} concurrency group {group!r} is the same for a re-queued merge-group run and its stale run "
            "and does not cancel in progress on merge_group — the new run waits behind the stale one; "
            "set `cancel-in-progress` true on merge_group or key the group by `github.sha`"
        )


def check_push_concurrency(wfs: WorkflowSet, errors: list[str]) -> None:
    """Check 13 (see the module docstring). A workflow the load refused is
    absent from `wfs`; its refusal is on record."""
    seen: set[str] = set()
    for wf in wfs.workflows:
        fname, doc = wf.fname, wf.doc
        triggers = _triggers(doc)
        if triggers is None:
            errors.append(f"{fname}: `on:` has no recognised shape; check 13 cannot tell whether it runs on push or merge_group")
            continue
        on_push = "push" in triggers
        on_merge_group = "merge_group" in triggers
        if on_push:
            seen.add(fname)
        if not on_merge_group and (not on_push or fname in LATEST_WINS_PUSH_GROUPS):
            continue
        sites = [("workflow", doc.get("concurrency"))] + [
            (f"job {wj.job_id!r}", wj.raw.get("concurrency")) for wj in wf.jobs
        ]
        for where, conc in sites:
            if conc is None:
                continue
            group = conc.get("group") if isinstance(conc, dict) else conc
            if not isinstance(group, str):
                errors.append(f"{fname}: {where} `concurrency:` has no string `group`")
                continue
            if on_merge_group:
                cancel = conc.get("cancel-in-progress") if isinstance(conc, dict) else None
                _check_merge_group_site(fname, where, group, cancel, errors)
            if not on_push or fname in LATEST_WINS_PUSH_GROUPS:
                continue
            try:
                a, b = (_event_group(group, ctx) for ctx in _PUSH_CONTEXTS)
            except _Unevaluable as why:
                errors.append(f"{fname}: {where} concurrency group {group!r} {why}; check 13 cannot prove each push commit gets its own group")
                continue
            if a == b:
                errors.append(
                    f"{fname}: {where} concurrency group {group!r} is the same for two pushes to one branch — "
                    "a newer push replaces the older commit's queued run, so that commit never reports; "
                    "key push groups by `github.sha`"
                )
    for fname in sorted(set(LATEST_WINS_PUSH_GROUPS) - seen):
        errors.append(f"check 13: LATEST_WINS_PUSH_GROUPS names {fname}, which is not a push-triggered workflow")


def _run(model: Model) -> list[str]:
    """Check 13: push runs: every push commit gets its own concurrency group,
    and every concurrency site is a reviewed row."""
    errors: list[str] = []
    check_push_concurrency(model.workflows, errors)
    check_concurrency_sites(model.workflows, errors)
    return errors


CHECKS = (
    Check('13', 'push runs: every push commit gets its own concurrency group; every concurrency site is listed', _run),
)
