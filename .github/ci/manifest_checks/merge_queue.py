"""Check 8: gate producers trigger on the merge queue; its runs stay secret-free."""

from __future__ import annotations

import os
import re

import gha_expr  # the one GitHub Actions expression parser

from .model import (
    Check,
    Model,
    WorkflowSet,
    _SECRETS_WORD,
    _grants_write,
    _triggers,
    _workflow_files,
    head_free,
)
from .shared import (
    ADMIN_ENVIRONMENT_JOBS,
    PHASE_OUTPUTS,
    TEST_WATCHER_IF,
    _PR_ONLY,
    _parsed_expressions,
    _producing_jobs,
    _top_level_conjuncts,
    is_test_watcher,
)


# A full-tier test that forgot the merge queue: `!= 'pull_request'` (either
# operand order) not followed by the matching `merge_group` exclusion. A
# spelling-bound lint: another spelling of the same test only costs the queue
# the full tier, since the secret-free and read-only checks stand apart.
_BARE_PR_TIER = re.compile(
    r"(?:event_name\s*!=\s*['\"]pull_request['\"]|['\"]pull_request['\"]\s*!=\s*github\.event_name)"
    r"(?!\s*&&\s*github\.event_name\s*!=\s*['\"]merge_group['\"])"
)
# Secrets carrying repository-admin read scope: only a `schedule`-triggered
# workflow, which runs the default branch's tree, may name one.
SCHEDULE_ONLY_SECRETS = ("RULESET_READ_TOKEN",)
_SCHEDULE_ONLY_SECRET = re.compile(r"\b(?:" + "|".join(SCHEDULE_ONLY_SECRETS) + r")\b", re.IGNORECASE)
_ADMIN_ENVIRONMENTS = frozenset(e.casefold() for e in ADMIN_ENVIRONMENT_JOBS.values())


def _mentions(node: object, pattern: re.Pattern[str]) -> bool:
    """True when any key or string scalar of the parsed document matches
    `pattern`. Complements a raw-text scan: a double-quoted scalar can spell a
    word through `\\x`/`\\u` escapes that only the parser decodes."""
    if isinstance(node, dict):
        return any(_mentions(k, pattern) or _mentions(v, pattern) for k, v in node.items())
    if isinstance(node, list):
        return any(_mentions(e, pattern) for e in node)
    return isinstance(node, str) and pattern.search(node) is not None


def _mentions_secrets(node: object) -> bool:
    return _mentions(node, _SECRETS_WORD)


# A secret name GitHub admits: the one shape a `secrets` access may name.
_SECRET_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _secret_access_refusal(e: gha_expr.Expr) -> str | None:
    """Why an expression reads `secrets` other than by one literal name, or
    None. Admitted: `secrets.NAME` and `secrets['NAME']`. A bare `secrets`
    (`toJSON(secrets)`), `secrets.*`, a computed index, and a deeper path
    each could reach a secret no name scan sees."""
    for node in gha_expr.walk(e):
        if not isinstance(node, gha_expr.ContextRef) or node.ctx.casefold() != "secrets":
            continue
        if len(node.path) != 1:
            return "the whole `secrets` context" if not node.path else "a path deeper than one secret name"
        (seg,) = node.path
        if isinstance(seg, gha_expr.Prop) and _SECRET_NAME.fullmatch(seg.name):
            continue
        if (
            isinstance(seg, gha_expr.Index)
            and isinstance(seg.expr, gha_expr.Literal)
            and seg.expr.is_string
            and isinstance(seg.expr.value, str)
            and _SECRET_NAME.fullmatch(seg.expr.value)
        ):
            continue
        return "a secret whose name is not one literal"
    return None


def _check_secret_access(fname: str, node: object, errors: list[str], *, key: object = None) -> None:
    """Check 8's shape allowlist: every `secrets` access in any key or string
    scalar of a workflow names one literal secret, a `secrets:` block is a
    mapping (never `inherit`, which forwards every secret), and text outside
    the expression grammar never mentions `secrets`."""
    if isinstance(node, dict):
        for k, v in node.items():
            _check_secret_access(fname, k, errors)
            if str(k) == "secrets" and not isinstance(v, dict):
                errors.append(
                    f"{fname}: `secrets: {v!r}` forwards secrets no name scan sees — pass each one "
                    "by name in a mapping; refused"
                )
            _check_secret_access(fname, v, errors, key=k)
        return
    if isinstance(node, list):
        for item in node:
            _check_secret_access(fname, item, errors)
        return
    if not isinstance(node, str):
        return
    parsed = _parsed_expressions(node, bare_expression=key == "if")
    if isinstance(parsed, gha_expr.Refusal):
        if _SECRETS_WORD.search(node):
            errors.append(
                f"{fname}: {node!r} names `secrets` in text outside the expression grammar "
                f"({parsed.why}); refused"
            )
        return
    for e, (lo, hi) in zip(parsed.exprs, parsed.spans):
        why = _secret_access_refusal(e)
        if why is not None:
            errors.append(
                f"{fname}: {node[lo:hi]!r} reads {why}; only `secrets.NAME` or "
                "`secrets['NAME']` is admitted; refused"
            )


def _check_admin_environments(fname: str, doc: dict, errors: list[str]) -> None:
    """Check 8's environment half: a schedule-only secret is named only inside
    an `ADMIN_ENVIRONMENT_JOBS` job, which declares exactly its literal
    environment; no other job declares an admin environment, nor an
    environment whose name is computed at run time."""
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    outside = {k: v for k, v in doc.items() if k != "jobs"}
    if _mentions(outside, _SCHEDULE_ONLY_SECRET):
        errors.append(f"{fname}: names a schedule-only secret outside a job; only its keyed job may")
    for jid, job in jobs.items():
        if not isinstance(job, dict):
            continue
        keyed = ADMIN_ENVIRONMENT_JOBS.get((fname, str(jid)))
        where = f"{fname}: job {str(jid)!r}"
        if keyed is not None:
            if job.get("environment") != keyed:
                errors.append(f"{where} must declare `environment: {keyed}`, a literal name")
            continue
        if _mentions(job, _SCHEDULE_ONLY_SECRET):
            errors.append(
                f"{where} names a schedule-only secret but is not its keyed job "
                f"(ADMIN_ENVIRONMENT_JOBS); refused"
            )
        if "environment" not in job:
            continue
        env = job["environment"]
        name = env.get("name") if isinstance(env, dict) else env
        if not isinstance(name, str) or "${{" in name:
            errors.append(
                f"{where} declares environment {env!r}, whose name is not a literal string — "
                "it could name an admin environment at run time; refused"
            )
        elif name.strip().casefold() in _ADMIN_ENVIRONMENTS:
            errors.append(
                f"{where} declares the admin environment {name!r}; only its keyed job "
                "(ADMIN_ENVIRONMENT_JOBS) may; refused"
            )


def check_merge_queue(wfs: WorkflowSet, gate_producers: set[str], errors: list[str]) -> None:
    """Check 8 (see the module docstring). A workflow the load refused is
    absent from `wfs`; its refusal is on record."""
    seen = {os.path.basename(p) for p in _workflow_files(wfs.root)}
    for wf in wfs.workflows:
        fname, doc, text = wf.fname, wf.doc, wf.text
        triggers = _triggers(doc)
        if triggers is None:
            errors.append(f"{fname}: `on:` is not a string, list of strings, or mapping")
            continue
        if (_SCHEDULE_ONLY_SECRET.search(text) or _mentions(doc, _SCHEDULE_ONLY_SECRET)) and triggers != {"schedule"}:
            errors.append(
                f"{fname}: names a schedule-only secret ({', '.join(SCHEDULE_ONLY_SECRETS)}) but "
                f"triggers on {sorted(triggers)} — only a `schedule`-only workflow may carry it"
            )
        _check_admin_environments(fname, doc, errors)
        _check_secret_access(fname, doc, errors)
        if fname in gate_producers:
            # A `pull_request_target` producer reports the PR-side context from
            # the base workflow; check 12 holds it to running no head code.
            if not triggers & {"pull_request", "pull_request_target"}:
                errors.append(
                    f"{fname} produces a required `gate` context but does not trigger "
                    "on `pull_request` (or `pull_request_target`) — no PR would report it"
                )
            if "merge_group" not in triggers:
                errors.append(
                    f"{fname} produces a required `gate` context but does not trigger "
                    "on `merge_group` — the merge queue would wait forever on it"
                )
        if "merge_group" not in triggers:
            continue
        if "pull_request_target" in triggers and not head_free(doc, text):
            errors.append(
                f"{fname}: a merge_group workflow may also trigger on "
                "`pull_request_target` only when it runs no head code (check 12)"
            )
        if _SECRETS_WORD.search(text) or _mentions_secrets(doc):
            errors.append(
                f"{fname}: a merge_group workflow must be secret-free — a merge-group "
                "run carries the base repository's secrets"
            )
        if "permissions" not in doc:
            errors.append(f"{fname}: a merge_group workflow must declare top-level `permissions:`")
        elif _grants_write(doc["permissions"]):
            errors.append(
                f"{fname}: a merge_group workflow's top-level `permissions:` must be "
                f"read-only, got {doc['permissions']!r}"
            )
        for wj in wf.jobs:
            jid, job = wj.job_id, wj.raw
            if "permissions" not in job or not _grants_write(job["permissions"]):
                continue
            if is_test_watcher(fname, wj):
                continue
            conjuncts = _top_level_conjuncts(str(job.get("if", "")))
            if conjuncts is None or _PR_ONLY not in conjuncts:
                errors.append(
                    f"{fname}: job {str(jid)!r} holds a write scope in a merge_group "
                    "workflow; its `if:` must be a conjunction requiring "
                    "`github.event_name == 'pull_request'` at the top level (or be a "
                    f"generated test watcher whose `if:` is exactly {TEST_WATCHER_IF!r})"
                )
        # The canonical phase outputs are pinned by check 11; they exclude the
        # merge queue from no phase by accident.
        scan = text
        for value in PHASE_OUTPUTS.values():
            scan = scan.replace(value, "")
        for m in _BARE_PR_TIER.finditer(scan):
            line = scan.count("\n", 0, m.start()) + 1
            errors.append(
                f"{fname}:{line}: `github.event_name != 'pull_request'` without "
                "`&& github.event_name != 'merge_group'` — a merge-group run would "
                "take the full tier"
            )
    for fname in sorted(gate_producers - seen):
        errors.append(f"gate producer {fname!r} has no workflow file (check 8)")


def _run(model: Model) -> list[str]:
    """Check 8: merge queue: gate producers trigger on it; its runs stay secret-free."""
    errors: list[str] = []
    check_merge_queue(
        model.workflows,
        {
            wf.fname
            for ctx, e in model.by_context.items()
            if e.get("disposition") == "gate"
            for wf, _ in _producing_jobs(model.workflows).get(ctx, [])
        },
        errors,
    )
    return errors


CHECKS = (
    Check('8', 'merge queue: gate producers trigger on it; its runs stay secret-free', _run),
)
