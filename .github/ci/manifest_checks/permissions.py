"""Check 0: the one typed workflow load's refusals, every workflow's `permissions:`
and every job's `outputs:`."""

from __future__ import annotations


import gha_expr  # the one GitHub Actions expression parser

from .model import Access, Check, ErrorKind, ManifestError, Model, WorkflowSet
from .shared import TEST_WATCHER_PREFIX, TEST_WATCHER_WORKFLOW, load_test_watchers


def test_watcher_grants(producers: list[str]) -> dict[tuple[str, str | None, str], str]:
    """The `WRITE_GRANTS` rows the generated test watchers hold."""
    return {
        (TEST_WATCHER_WORKFLOW, TEST_WATCHER_PREFIX + p, "actions"): (
            f"cancels a merge-group run once a {p!r} test red is proven"
        )
        for p in producers
    }


# Scopes whose write grant lets a workflow token forge a status context or a
# check run (a required context then reads green with nothing run).
FORGING_SCOPES = frozenset({"statuses", "checks"})
# Every write grant a workflow token holds: (workflow, job id or None for the
# workflow level, scope) -> why it needs it. A grant not listed, or a row no
# workflow grants, is refused.
WRITE_GRANTS: dict[tuple[str, str | None, str], str] = {
    ("release-please.yml", None, "contents"): "release-please pushes the release branch and tag",
    ("release-please.yml", None, "pull-requests"): "release-please opens and updates the release PR",
    ("release.yml", None, "contents"): "uploads the release assets",
    ("docs-pages.yml", None, "pages"): "deploys the docs site",
    ("docs-pages.yml", None, "id-token"): "the Pages deployment authenticates by OIDC",
    ("nightly-full-gate.yml", None, "actions"): "dispatches ci.yml",
    ("rerun-failed-once.yml", None, "actions"): "reads job logs and reruns failed jobs",
    ("ci.yml", "cancel-on-cheap-red", "actions"): "cancels the run once a cheap check is red",
    ("static.yml", "cache-prune", "actions"): "deletes the cache entries no step of the tree can restore",
    ("ci-health.yml", None, "issues"): "opens and updates the CI health issue",
}


def check_permissions(
    wfs: WorkflowSet, errors: list[str], grants: dict[tuple[str, str | None, str], str] | None = None
) -> None:
    """Every workflow declares a top-level `permissions:` (the default token
    may write); no `permissions:` value, workflow or job level, is
    `write-all` or grants a `FORGING_SCOPES` write; and every other write
    grant is a `WRITE_GRANTS` row, every row one some workflow grants."""
    if grants is None:
        # The watcher rows derive from the SSOT; a malformed one yields none,
        # and `check_test_watchers` records why.
        grants = {**WRITE_GRANTS, **test_watcher_grants(load_test_watchers([], wfs.root) or [])}
    seen: set[tuple[str, str | None, str]] = set()
    for wf in wfs.workflows:
        if "permissions" not in wf.doc:
            errors.append(ManifestError(
                ErrorKind.PERMISSIONS_MISSING, wf.fname, "",
                "declares no top-level `permissions:` — the default token may write; refused",
            ).render())
        levels = [(None, wf.permissions, "permissions:")]
        levels += [(wj.job_id, wj.permissions, f"job {wj.job_id!r} permissions:") for wj in wf.jobs]
        for jid, perms, path in levels:
            if perms is None:
                continue
            if perms.every is Access.WRITE:
                errors.append(ManifestError(
                    ErrorKind.PERMISSIONS_FORGING, wf.fname, path,
                    "is `write-all`, which lets the token write commit statuses and check runs; refused",
                ).render())
                continue
            for scope in sorted(perms.write_scopes()):
                if scope in FORGING_SCOPES:
                    errors.append(ManifestError(
                        ErrorKind.PERMISSIONS_FORGING, wf.fname, path,
                        f"grants `{scope}: write`, which lets the token forge a required context; refused",
                    ).render())
                elif (wf.fname, jid, scope) not in grants:
                    errors.append(ManifestError(
                        ErrorKind.WRITE_GRANT_UNLISTED, wf.fname, path,
                        f"grants `{scope}: write`, which `WRITE_GRANTS` does not list; refused",
                    ).render())
                else:
                    seen.add((wf.fname, jid, scope))
    for row in sorted(set(grants) - seen, key=str):
        fname, jid, scope = row
        where = f"job {jid!r} permissions:" if jid is not None else "permissions:"
        errors.append(ManifestError(
            ErrorKind.WRITE_GRANT_ROW_STALE, fname, where,
            f"has a `WRITE_GRANTS` row for `{scope}: write` but grants no such write; remove the row",
        ).render())


# The only `github` property a job output may read: it names no credential.
_OUTPUT_GITHUB_PROPS = frozenset({"event_name"})


def _output_read_refusal(value: str) -> str | None:
    """Why the job output `value` is refused, or None. An output may read only
    `steps.<id>.outputs.<name>`, `needs.<job>.outputs.<name>` and
    `_OUTPUT_GITHUB_PROPS`, joined by literals and operators: a function call,
    an index and every other context are refused."""
    parsed = gha_expr.parse_template(value)
    if isinstance(parsed, gha_expr.Refusal):
        return f"does not parse ({parsed.why})"
    for expr in parsed.exprs:
        for node in gha_expr.walk(expr):
            if isinstance(node, (gha_expr.Literal, gha_expr.Unary, gha_expr.Binary)):
                continue
            if not isinstance(node, gha_expr.ContextRef):
                return "calls a function or reads a member of a computed value"
            if not all(isinstance(s, gha_expr.Prop) for s in node.path):
                return f"reads `{node.ctx}` by index or filter"
            ctx = node.ctx.casefold()
            names = [s.name.casefold() for s in node.path]
            if ctx in ("steps", "needs") and len(names) == 3 and names[1] == "outputs":
                continue
            if ctx == "github" and len(names) == 1 and names[0] in _OUTPUT_GITHUB_PROPS:
                continue
            return f"reads `{'.'.join([node.ctx, *(s.name for s in node.path)])}`"
    return None


def check_job_outputs(wfs: WorkflowSet, errors: list[str]) -> None:
    """No job `outputs:` value carries a token, secret or other context to
    the jobs that need it: see `_output_read_refusal`."""
    for wf in wfs.workflows:
        for wj in wf.jobs:
            if "outputs" not in wj.raw:
                continue
            path = f"job {wj.job_id!r} outputs:"
            outputs = wj.raw["outputs"]
            if not isinstance(outputs, dict):
                errors.append(ManifestError(
                    ErrorKind.JOB_OUTPUT_UNREAD, wf.fname, path, "is not a mapping; refused",
                ).render())
                continue
            for name, value in outputs.items():
                why = _output_read_refusal(value) if isinstance(value, str) else "is not a string"
                if why is not None:
                    errors.append(ManifestError(
                        ErrorKind.JOB_OUTPUT_UNREAD, wf.fname, f"{path} {name!r}",
                        f"{why}; an output may read only step outputs, needed jobs' outputs "
                        "and `github.event_name`; refused",
                    ).render())


def _run(model: Model) -> list[str]:
    """Check 0: one typed load of every workflow; its refusals are errors; permissions; job outputs."""
    errors: list[str] = []
    errors.extend(model.workflows.rendered())
    check_permissions(model.workflows, errors)
    check_job_outputs(model.workflows, errors)
    return errors


CHECKS = (
    Check('0', 'one typed load of every workflow; its refusals are errors; permissions; job outputs', _run),
)
