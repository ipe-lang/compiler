"""The one typed load every check reads: the manifest, the workflows and the context index."""

from __future__ import annotations

import enum
import glob
import os
import re
import sys
import yaml
from dataclasses import dataclass
from dataclasses import field
from typing import Callable
from typing import NewType

import generate_wiring  # the generated CI wiring: test watchers, verdicts, counts (checks 5, 11, 34)
import gha_expr  # the one GitHub Actions expression parser
import shell_lex  # the one quote-removing shell lexer
import strict_yaml  # the shared strict loader, SSOT for every YAML load below


# `.github`: this file sits in `.github/ci/manifest_checks`.
REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MANIFEST = os.path.join(REPO_ROOT, "ci", "check-manifest.yml")
# Bound on YAML nesting walked for string scalars; deeper is refused.
STRING_SCALAR_DEPTH_LIMIT = 64
# Workflows whose jobs are release/automation plumbing, never PR/promotion
# status gates — excluded from the "produced context" set so the drift gate does
# not demand a disposition for a release upload job.
PLUMBING_WORKFLOWS = {
    "release.yml",
    "release-please.yml",
    "rerun-failed-once.yml",
    "nightly-full-gate.yml",
    "ci-health.yml",
}


def expand_matrix_names(name: str, strategy: dict) -> list[str]:
    """Expand a job `name:` containing ${{ matrix.KEY }} over its matrix values.

    Only the simple `matrix: {KEY: [a, b, ...]}` form is expanded (that covers
    every matrix in this repo).  A name with no matrix ref returns [name]; an
    unexpandable ref falls back to a regex-friendly wildcard match later.
    """
    refs = re.findall(r"\$\{\{\s*matrix\.([a-zA-Z0-9_]+)\s*\}\}", name)
    if not refs:
        return [name]
    matrix = (strategy or {}).get("matrix") or {}
    result = [name]
    for key in refs:
        values = matrix.get(key)
        if not isinstance(values, list):
            return [name]  # cannot expand; keep the templated form
        expanded = []
        for base in result:
            for v in values:
                expanded.append(base.replace("${{ matrix.%s }}" % key, str(v)))
                expanded.append(
                    base.replace("${{ matrix.%s }}" % key.strip(), str(v))
                )
        # de-dup while preserving order
        seen = set()
        result = [x for x in expanded if not (x in seen or seen.add(x))]
    return result


class Job:
    """One workflow job: its status contexts and direct `needs`."""

    def __init__(self, workflow: str, job_id: str, contexts: list[str], needs: list[str]):
        self.workflow = workflow
        self.job_id = job_id
        self.contexts = contexts
        self.needs = needs


def produced_contexts(jobs: list[Job]) -> dict[str, list[str]]:
    """Map produced status-context string -> producing workflow filenames."""
    contexts: dict[str, list[str]] = {}
    for job in jobs:
        for ctx in job.contexts:
            contexts.setdefault(ctx, []).append(job.workflow)
    return contexts


JobId = NewType("JobId", str)
ContextName = NewType("ContextName", str)
JobNeeds = tuple[JobId, ...]


class ErrorKind(enum.Enum):
    """Every typed refusal: the shapes the one workflow load
    (`WorkflowSet.load`) refuses, and the manifest-reference and
    context-name rules checked against that load."""

    UNREADABLE = "unreadable"
    YAML_INVALID = "yaml-invalid"
    DOCUMENT_NOT_MAPPING = "document-not-mapping"
    JOBS_NOT_MAPPING = "jobs-not-mapping"
    JOB_NOT_MAPPING = "job-not-mapping"
    NEEDS_EMPTY_STRING = "needs-empty-string"
    NEEDS_EMPTY_LIST = "needs-empty-list"
    NEEDS_NULL = "needs-null"
    NEEDS_BOOL = "needs-bool"
    NEEDS_NUMBER = "needs-number"
    NEEDS_NOT_LIST = "needs-not-list"
    NEEDS_MEMBER_NOT_STRING = "needs-member-not-string"
    NEEDS_MEMBER_EMPTY = "needs-member-empty"
    NEEDS_DUPLICATE = "needs-duplicate"
    NEEDS_UNKNOWN = "needs-unknown"
    PERMISSIONS_MALFORMED = "permissions-malformed"
    PERMISSIONS_MISSING = "permissions-missing"
    ENTRY_MALFORMED = "entry-malformed"
    PRODUCER_UNKNOWN = "producer-unknown"
    PRODUCER_MISMATCH = "producer-mismatch"
    CONTEXT_NOT_PRODUCED = "context-not-produced"
    DELETE_STILL_PRODUCED = "delete-still-produced"
    AGGREGATE_IS_CONTEXT = "aggregate-is-context"
    AGGREGATE_UNKNOWN_JOB = "aggregate-unknown-job"
    AGGREGATOR_NOT_ONE_JOB = "aggregator-not-one-job"
    AGGREGATOR_JOB_MISMATCH = "aggregator-job-mismatch"
    AGGREGATES_NEEDS_MISMATCH = "aggregates-needs-mismatch"
    AGGREGATOR_NOT_ALWAYS = "aggregator-not-always"
    CONTEXT_DUPLICATE = "context-duplicate"
    CONTEXT_STEM_SHARED = "context-stem-shared"
    ENV_CONTEXT_UNAVAILABLE = "env-context-unavailable"
    JOB_GUARD_UNADMITTED = "job-guard-unadmitted"
    STEP_GUARD_UNADMITTED = "step-guard-unadmitted"
    CLASSIFIER_UNPAIRED = "classifier-unpaired"
    NO_DECIDER = "no-decider"
    DECIDER_ROW_STALE = "decider-row-stale"
    KNOWN_SKIP_ROW_STALE = "known-skip-row-stale"
    JOB_MASKED = "job-masked"
    DECIDER_ROW_AMBIGUOUS = "decider-row-ambiguous"
    INLINE_DECIDER_UNADMITTED = "inline-decider-unadmitted"
    SCRIPT_ACTION_ROW_INVALID = "script-action-row-invalid"
    MIRRORED_STEP_UNADMITTED = "mirrored-step-unadmitted"
    MIRRORED_ENV_ROW_STALE = "mirrored-env-row-stale"
    TOOL_UNLISTED = "tool-unlisted"
    TOOL_ARGV_UNLISTED = "tool-argv-unlisted"
    MAINTAINER_TOOL_IN_WORKFLOW = "maintainer-tool-in-workflow"
    TOOL_ROW_STALE = "tool-row-stale"
    PERMISSIONS_FORGING = "permissions-forging"
    WRITE_GRANT_UNLISTED = "write-grant-unlisted"
    WRITE_GRANT_ROW_STALE = "write-grant-row-stale"
    JOB_OUTPUT_UNREAD = "job-output-unread"
    CONCURRENCY_SITE_UNLISTED = "concurrency-site-unlisted"
    CONCURRENCY_SITE_CHANGED = "concurrency-site-changed"
    CONCURRENCY_ROW_STALE = "concurrency-row-stale"
    ACTION_METADATA_MISSING = "action-metadata-missing"
    ACTION_METADATA_UNPROVEN = "action-metadata-unproven"
    ACTION_METADATA_STALE = "action-metadata-stale"
    ACTION_METADATA_MALFORMED = "action-metadata-malformed"
    ACTION_INPUT_UNDECLARED = "action-input-undeclared"
    ACTION_INPUT_CASE_VARIANT = "action-input-case-variant"
    ACTION_INPUT_REQUIRED_MISSING = "action-input-required-missing"
    ACTION_INPUT_DEPRECATED = "action-input-deprecated"
    CACHE_WRITER_UNMODELLED = "cache-writer-unmodelled"
    CACHE_WRITER_ROW_INVALID = "cache-writer-row-invalid"


@dataclass(frozen=True)
class ManifestError:
    """A typed refusal: what (`kind`), where (`file`, `path` inside it), why."""

    kind: ErrorKind
    file: str
    path: str
    detail: str

    def render(self) -> str:
        loc = f"{self.file}: {self.path}" if self.path else self.file
        return f"{loc}: {self.detail} [{self.kind.name}]"


def _parse_needs(raw: object, jid: str, ids: frozenset[str], fname: str) -> JobNeeds | ManifestError:
    """A job's `needs:` value (present key) as `JobNeeds`: a non-empty string,
    or a non-empty list of non-empty, unique strings, each a job of the same
    workflow. Every other shape is its own refusal — none means "no needs"."""
    path = f"job {jid!r} needs:"

    def refuse(kind: ErrorKind, detail: str) -> ManifestError:
        return ManifestError(kind, fname, path, f"{detail} (got {raw!r}); refused")

    if isinstance(raw, bool):
        return refuse(ErrorKind.NEEDS_BOOL, "is a boolean, not a job id or list of job ids")
    if raw is None:
        return refuse(ErrorKind.NEEDS_NULL, "is null; omit the key for a job with no needs")
    if isinstance(raw, (int, float)):
        return refuse(ErrorKind.NEEDS_NUMBER, "is a number, not a job id or list of job ids")
    if isinstance(raw, str):
        members: list[object] = [raw]
        if not raw:
            return refuse(ErrorKind.NEEDS_EMPTY_STRING, "is the empty string")
    elif isinstance(raw, list):
        if not raw:
            return refuse(ErrorKind.NEEDS_EMPTY_LIST, "is the empty list; omit the key for a job with no needs")
        members = list(raw)
    else:
        return refuse(ErrorKind.NEEDS_NOT_LIST, "is not a job id or list of job ids")
    out: list[JobId] = []
    for m in members:
        if not isinstance(m, str):
            return refuse(ErrorKind.NEEDS_MEMBER_NOT_STRING, f"member {m!r} is not a string")
        if not m:
            return refuse(ErrorKind.NEEDS_MEMBER_EMPTY, "holds the empty string")
        if m in out:
            return refuse(ErrorKind.NEEDS_DUPLICATE, f"names {m!r} twice")
        if m not in ids:
            return refuse(ErrorKind.NEEDS_UNKNOWN, f"names {m!r}, which is not a job of {fname}")
        out.append(JobId(m))
    return tuple(out)


class Access(enum.Enum):
    READ = "read"
    WRITE = "write"
    NONE = "none"


# Every `permissions:` scope GitHub defines for a `GITHUB_TOKEN`.
PERMISSION_SCOPES = frozenset({
    "actions", "attestations", "checks", "contents", "deployments", "discussions", "id-token",
    "issues", "models", "packages", "pages", "pull-requests", "repository-projects",
    "security-events", "statuses",
})


@dataclass(frozen=True)
class Permissions:
    """A `permissions:` value: `read-all`/`write-all` (`every` set), or a
    mapping from a scope of `PERMISSION_SCOPES` to an `Access` (`{}` is the
    empty mapping: no scope at all)."""

    every: Access | None
    scopes: tuple[tuple[str, Access], ...]

    @staticmethod
    def parse(raw: object) -> Permissions | str:
        """The typed value, or why `raw` is no `permissions:` value."""
        if isinstance(raw, str):
            word = {"read-all": Access.READ, "write-all": Access.WRITE}.get(raw)
            return Permissions(word, ()) if word else f"{raw!r} is neither read-all nor write-all"
        if not isinstance(raw, dict):
            return f"{raw!r} is not read-all, write-all, or a scope mapping"
        scopes: list[tuple[str, Access]] = []
        for k, v in raw.items():
            if not isinstance(k, str) or k not in PERMISSION_SCOPES:
                return f"scope {k!r} is not one of {sorted(PERMISSION_SCOPES)}"
            access = next((a for a in Access if a.value == v), None) if isinstance(v, str) else None
            if access is None:
                return f"scope {k!r} has access {v!r}, not read, write, or none"
            scopes.append((k, access))
        return Permissions(None, tuple(scopes))

    def write_scopes(self) -> frozenset[str]:
        """Every scope this value grants `write` (all of them for `write-all`)."""
        if self.every is Access.WRITE:
            return PERMISSION_SCOPES
        return frozenset(k for k, a in self.scopes if a is Access.WRITE)


def _grants_write(raw: object) -> bool:
    """True when a raw `permissions:` value grants a write scope, or is no
    `permissions:` value at all (fail closed)."""
    perms = Permissions.parse(raw)
    return isinstance(perms, str) or bool(perms.write_scopes())


@dataclass(frozen=True)
class WorkflowJob:
    """One job, typed: its id, raw mapping, `needs:` (parsed by
    `_parse_needs`; a refused value reads as no needs, its refusal on record),
    and its own `permissions:` (None when absent or refused)."""

    job_id: JobId
    raw: dict
    needs: JobNeeds
    permissions: Permissions | None

    @property
    def contexts(self) -> list[str]:
        """The status contexts this job reports, matrix legs expanded."""
        strategy = self.raw.get("strategy")
        return expand_matrix_names(str(self.raw.get("name", self.job_id)), strategy if isinstance(strategy, dict) else {})


class Workspace(enum.Enum):
    """What a workflow's jobs may find in their workspace.

    `CHECKOUT` — a step may check out the repository, so `.github/ci/**` may
    sit in the workspace for an earlier step to rewrite; check 7's ordering
    rule and write scan guard it. `NONE` — the workflow is head-free
    (`head_free`): no step or job `uses:` anything and nothing runs `git`, so
    no checkout ever populates the workspace and every command is the
    workflow's own `run:` text.
    """

    CHECKOUT = "checkout"
    NONE = "none"


@dataclass(frozen=True)
class Workflow:
    """One workflow file, typed. `text` is its source (several checks scan
    the raw text as defence in depth); `permissions` its top-level value
    (None when absent or refused)."""

    fname: str
    doc: dict
    text: str
    jobs: list[WorkflowJob]
    workspace: Workspace
    permissions: Permissions | None

    @property
    def is_plumbing(self) -> bool:
        """Release/automation plumbing: never a PR or promotion status gate."""
        return self.fname in PLUMBING_WORKFLOWS

    def job(self, job_id: str) -> WorkflowJob | None:
        return next((j for j in self.jobs if j.job_id == job_id), None)


@dataclass(frozen=True)
class WorkflowSet:
    """Every workflow under `root/workflows` (`*.yml` and `*.yaml`), parsed
    once. A file refused whole (invalid YAML, not a mapping) is absent from
    `workflows`; every refusal is in `refusals`, rendered once by `main`."""

    root: str
    workflows: tuple[Workflow, ...]
    refusals: tuple[ManifestError, ...]

    @staticmethod
    def load(root: str) -> WorkflowSet:
        """The one YAML load of a workflow file in this module."""
        out: list[Workflow] = []
        refusals: list[ManifestError] = []
        for path in _workflow_files(root):
            fname = os.path.basename(path)
            try:
                with open(path, encoding="utf-8") as f:
                    text = f.read()
            except (OSError, UnicodeDecodeError) as e:
                refusals.append(ManifestError(ErrorKind.UNREADABLE, fname, "", f"cannot read: {e}"))
                continue
            try:
                doc = strict_yaml.safe_load(text)
            except yaml.YAMLError as e:
                refusals.append(ManifestError(ErrorKind.YAML_INVALID, fname, "", f"is not valid YAML: {e}"))
                continue
            if not isinstance(doc, dict):
                refusals.append(ManifestError(
                    ErrorKind.DOCUMENT_NOT_MAPPING, fname, "",
                    f"the workflow document is not a mapping (got {type(doc).__name__}: {doc!r}); refused",
                ))
                continue
            raw_jobs = doc.get("jobs")
            if not isinstance(raw_jobs, dict) or not raw_jobs:
                refusals.append(ManifestError(
                    ErrorKind.JOBS_NOT_MAPPING, fname, "",
                    f"jobs: is not a non-empty mapping (got {type(raw_jobs).__name__}: {raw_jobs!r}); refused",
                ))
                raw_jobs = {}
            ids = frozenset(str(j) for j in raw_jobs)
            jobs: list[WorkflowJob] = []
            for jid, j in raw_jobs.items():
                jid = str(jid)
                if not isinstance(j, dict):
                    refusals.append(ManifestError(
                        ErrorKind.JOB_NOT_MAPPING, fname, f"job {jid!r}",
                        f"the job is not a mapping (got {type(j).__name__}: {j!r}); refused",
                    ))
                    continue
                needs: JobNeeds = ()
                if "needs" in j:
                    parsed = _parse_needs(j["needs"], jid, ids, fname)
                    if isinstance(parsed, ManifestError):
                        refusals.append(parsed)
                    else:
                        needs = parsed
                jobs.append(WorkflowJob(JobId(jid), j, needs, _load_permissions(j, fname, f"job {jid!r}", refusals)))
            workspace = Workspace.NONE if head_free(doc, text) else Workspace.CHECKOUT
            out.append(Workflow(fname, doc, text, jobs, workspace, _load_permissions(doc, fname, "", refusals)))
        return WorkflowSet(root, tuple(out), tuple(refusals))

    def get(self, fname: str) -> Workflow | None:
        return next((w for w in self.workflows if w.fname == fname), None)

    def rendered(self) -> list[str]:
        return [r.render() for r in self.refusals]

    def jobs(self) -> list[Job]:
        """Every job of every non-plumbing workflow, as the plain `Job` view
        checks 1, 3 and 5 share."""
        return [
            Job(wf.fname, j.job_id, j.contexts, list(j.needs))
            for wf in self.workflows
            if not wf.is_plumbing
            for j in wf.jobs
        ]


def _load_permissions(container: dict, fname: str, where: str, refusals: list[ManifestError]) -> Permissions | None:
    if "permissions" not in container:
        return None
    perms = Permissions.parse(container["permissions"])
    if isinstance(perms, str):
        path = f"{where} permissions:" if where else "permissions:"
        refusals.append(ManifestError(ErrorKind.PERMISSIONS_MALFORMED, fname, path, f"{perms}; refused"))
        return None
    return perms


@dataclass(frozen=True)
class ManifestEntry:
    """A `ci/check-manifest.yml` entry's references, typed: the context it
    classifies, the workflow it says produces it, the job ids (never
    context names) whose outcome its verdict reports, and the id of the
    verdict job itself when it is not the context."""

    context: ContextName
    disposition: str
    producer: str | None
    aggregates: tuple[JobId, ...]
    internal: bool
    job: JobId | None = None

    @staticmethod
    def parse(raw: object) -> ManifestEntry | ManifestError:
        def refuse(detail: str) -> ManifestError:
            return ManifestError(ErrorKind.ENTRY_MALFORMED, MANIFEST_NAME, f"entry {raw!r}", f"{detail}; refused")

        if not isinstance(raw, dict):
            return refuse("is not a mapping")
        ctx, disp, producer = raw.get("context"), raw.get("disposition"), raw.get("producer")
        if not isinstance(ctx, str) or not ctx:
            return refuse("`context:` is not a non-empty string")
        if not isinstance(disp, str):
            return refuse("`disposition:` is not a string")
        if producer is not None and (not isinstance(producer, str) or not producer):
            return refuse("`producer:` is not a non-empty string")
        aggs = raw.get("aggregates", [])
        if not isinstance(aggs, list) or ("aggregates" in raw and not aggs):
            return refuse("`aggregates:` is not a non-empty list")
        if not all(isinstance(a, str) and a for a in aggs) or len(set(aggs)) != len(aggs):
            return refuse("`aggregates:` holds a non-string, empty or duplicate member")
        internal = raw.get("internal", False)
        if not isinstance(internal, bool):
            return refuse("`internal:` is not a boolean")
        job: str | None = None
        if aggs:
            try:
                job = generate_wiring.aggregator_job(raw, "entry")
            except generate_wiring.Refused as e:
                return refuse(str(e))
        elif "job" in raw:
            return refuse("`job:` is set on an entry that aggregates nothing")
        return ManifestEntry(
            ContextName(ctx), disp, producer, tuple(JobId(a) for a in aggs), internal,
            JobId(job) if job is not None else None,
        )


MANIFEST_NAME = "ci/check-manifest.yml"
_SECRETS_WORD = re.compile(r"\bsecrets\b", re.IGNORECASE)


def _triggers(doc: dict) -> set[str] | None:
    """The workflow's event names, or None when `on:` has no recognised shape.
    PyYAML 1.1 reads the bare key `on` as boolean True."""
    on = doc.get(True, doc.get("on"))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list) and all(isinstance(e, str) for e in on):
        return set(on)
    if isinstance(on, dict):
        return {str(k) for k in on}
    return None


# The ONLY expression a `pull_request_target` workflow may interpolate: the
# job's own read-only token. Every other `${{ }}` is refused, so no
# PR-controlled value (title, branch name, head commit) is spliced anywhere.
_PRT_ALLOWED_EXPRESSIONS = frozenset({"github.token"})


def _prt_disallowed_expressions(text: str) -> list[str]:
    """The `${{ }}` bodies in `text` that are not an admitted context
    reference, whitespace-normalised. Bodies are parsed by `gha_expr` and
    compared as context paths without case, as the Actions evaluator resolves
    them; a text whose expressions fall outside the grammar is refused whole."""
    parsed = gha_expr.parse_template(text)
    if isinstance(parsed, gha_expr.Refusal):
        return [f"an expression outside the grammar ({parsed.why})"]
    bad = []
    for e, (start, end) in zip(parsed.exprs, parsed.spans):
        if not (
            isinstance(e, gha_expr.ContextRef)
            and all(isinstance(seg, gha_expr.Prop) for seg in e.path)
            and ".".join([e.ctx, *(seg.name for seg in e.path)]).casefold() in _PRT_ALLOWED_EXPRESSIONS
        ):
            bad.append(" ".join(text[start + 3 : end - 2].split()))
    return bad
# Every spelling of the PR head a workflow could name: `head` covers
# `github.head_ref`, `$GITHUB_HEAD_REF`, the event's `pull_request.head.*`, and
# a `jq` path into it; the test-merge commit and `refs/pull/` refs carry head
# code too. A pull_request_target workflow has no reason to name any of them.
_PRT_HEAD_WORD = re.compile(r"head|merge_commit_sha|refs/pull/", re.IGNORECASE)
# A pull_request_target workflow has no working tree and needs no `git`; its
# only `gh` use is the REST API.
_PRT_GIT_WORD = re.compile(r"\bgit\b", re.IGNORECASE)
_PRT_GH_NON_API = re.compile(r"\bgh\s+(?!api\b)\S", re.IGNORECASE)


def _scalars(node: object):
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _scalars(k)
            yield from _scalars(v)
    elif isinstance(node, list):
        for e in node:
            yield from _scalars(e)
    elif isinstance(node, str):
        yield node


def pull_request_target_violations(doc: dict, text: str) -> list[str]:
    """Check 12a's refusals for one `pull_request_target` workflow (see the
    module docstring); empty when it provably runs no head code."""
    out: list[str] = []
    scalars = list(_scalars(doc))
    texts = [text, *scalars, *_quote_removed(scalars)]
    if any(_SECRETS_WORD.search(t) for t in texts):
        out.append("names `secrets` — the base repository's secrets would sit next to untrusted input")
    if any(_PRT_HEAD_WORD.search(t) for t in texts):
        out.append("names the PR head (`head`, `merge_commit_sha`, or `refs/pull/`)")
    if any(_PRT_GIT_WORD.search(t) for t in texts):
        out.append("runs `git` — there is no working tree to need it, only head code to fetch")
    if any(_PRT_GH_NON_API.search(t) for t in texts):
        out.append("runs a `gh` subcommand other than `gh api`")
    bad_expr = sorted({b for t in texts for b in _prt_disallowed_expressions(t)})
    if bad_expr:
        out.append(
            f"interpolates {', '.join(repr(b) for b in bad_expr)} — only "
            f"{', '.join(sorted(_PRT_ALLOWED_EXPRESSIONS))} is admitted"
        )
    if "permissions" not in doc:
        out.append("declares no top-level `permissions:` (the default token may write)")
    elif _grants_write(doc["permissions"]):
        out.append(f"top-level `permissions:` must be read-only, got {doc['permissions']!r}")
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        out.append("`jobs:` is not a non-empty mapping")
        return out
    for jid, job in jobs.items():
        loc = f"job {str(jid)!r}"
        if not isinstance(job, dict):
            out.append(f"{loc} is not a mapping")
            continue
        if "uses" in job:
            out.append(f"{loc} calls a reusable workflow — its steps are not auditable here")
        if "permissions" in job and _grants_write(job["permissions"]):
            out.append(f"{loc} `permissions:` must be read-only, got {job['permissions']!r}")
        steps = job.get("steps", [])
        if not isinstance(steps, list):
            out.append(f"{loc} `steps:` is not a list")
            continue
        for i, st in enumerate(steps):
            if not isinstance(st, dict):
                out.append(f"{loc} step {i} is not a mapping")
            elif "uses" in st:
                out.append(
                    f"{loc} step {i} `uses: {st['uses']}` — no action runs under "
                    "pull_request_target (a checkout, local, or third-party action "
                    "can fetch and run head code)"
                )
    return out


def _quote_removed(scalars: list[str]) -> list[str]:
    """Each scalar's shell commands (here-document bodies included) as their
    quote-removed words joined by one space, so `g""it` reads `git` and
    `"gh" pr` reads `gh pr` to the word rules of check 12a."""
    return [
        " ".join(cmd.words)
        for t in scalars
        for part in _shell_texts(t)
        for cmd in shell_lex.split_commands(part)
    ]


def head_free(doc: dict, text: str) -> bool:
    """Whether the workflow is one check 12a admits: it triggers on
    `pull_request_target` and `pull_request_target_violations` finds nothing.
    Such a workflow has no `uses:` at step or job level and runs no `git`, so
    its workspace never holds a checkout (`Workspace.NONE`). The one predicate
    check 7 (which then exempts its jobs from the ordering rule's step half
    and the write scan) and check 8 read."""
    triggers = _triggers(doc)
    return (
        triggers is not None
        and "pull_request_target" in triggers
        and not pull_request_target_violations(doc, text)
    )
WORKFLOW_PATTERNS = ("*.yml", "*.yaml")


def _workflow_files(root: str) -> list[str]:
    """Every workflow file under `root`, both extensions."""
    return sorted(f for pat in WORKFLOW_PATTERNS for f in glob.glob(os.path.join(root, "workflows", pat)))


def _shell_texts(text: str) -> list[str]:
    """`text` and every here-document body in it, nested bodies included
    (to `STRING_SCALAR_DEPTH_LIMIT` levels; each is strictly shorter)."""
    out, level = [text], [text]
    for _ in range(STRING_SCALAR_DEPTH_LIMIT):
        level = [body for t in level for body in shell_lex.heredoc_bodies(t)]
        if not level:
            break
        out.extend(level)
    return out


def read_manifest(path: str) -> object:
    """`check-manifest.yml` at `path`, parsed: the one manifest load. Raises
    `OSError`/`yaml.YAMLError` for the caller to refuse."""
    with open(path, encoding="utf-8") as f:
        return strict_yaml.safe_load(f)


def load_manifest() -> dict:
    doc = read_manifest(MANIFEST)
    if not isinstance(doc, dict) or "checks" not in doc:
        print("verify-manifest: manifest missing top-level `checks:`", file=sys.stderr)
        sys.exit(2)
    return doc


@dataclass(frozen=True)
class Check:
    """One registry row: check `number`'s findings over the one `Model`."""

    number: str
    title: str
    run: Callable[[Model], list[str]]


@dataclass
class Model:
    """The one typed load every check reads: the parsed manifest, its
    entries (raw and typed), the context index, the typed workflows, their
    jobs and the contexts they produce.

    `products` holds what a check family carries from one of its rows to a
    later one, keyed by that family's module name; no other module reads it.
    """

    manifest: dict
    entries: list
    by_context: dict[str, dict]
    workflows: WorkflowSet
    jobs: list[Job]
    produced: dict[str, list[str]]
    typed_entries: list[ManifestEntry]
    products: dict[str, object] = field(default_factory=dict)

    @staticmethod
    def load(root: str = REPO_ROOT) -> Model:
        """The manifest (exit 2 when it has no `checks:`) and every workflow
        under `root`, loaded once."""
        manifest = load_manifest()
        entries = manifest["checks"]
        by_context: dict[str, dict] = {}
        for e in entries:
            ctx = e.get("context")
            if ctx:
                by_context[ctx] = e
        workflows = WorkflowSet.load(root)
        jobs = workflows.jobs()
        typed = [t for t in (ManifestEntry.parse(raw) for raw in entries) if not isinstance(t, ManifestError)]
        return Model(manifest, entries, by_context, workflows, jobs, produced_contexts(jobs), typed)

    def gate_contexts(self) -> set[str]:
        """Every context the manifest classifies `gate`."""
        return {ctx for ctx, e in self.by_context.items() if e.get("disposition") == "gate"}
