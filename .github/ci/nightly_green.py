#!/usr/bin/env python3
"""SSOT for the `nightly-green` gate: a red nightly blocks the next merge.

The nightly is every run of a workflow that produces a `nightly-gate` context
in `check-manifest.yml` — its *producers*, `PRODUCERS` below: "Build & test"
(ci.yml) dispatched on main by nightly-full-gate.yml, and the scheduled runs of
the others. `nightly-green` is a required context that passes only when EVERY
producer is proven green, each in one of two ways:

  1. the change's own commit passed a dispatched run of that producer (the
     recovery path: a PR that fixes a red nightly dispatches the producer on
     its branch, proves itself, and can merge), or
  2. the producer's latest concluded nightly run on main (a re-run in flight
     counts, its verdict not yet known) is at most MAX_AGE_H hours old (a
     stopped nightly is not a green one), ran on a commit of main's own history
     in this repository (a tag or branch merely named `main` proves nothing),
     and its jobs are green.

A run's jobs are read from the listing of the very attempt its own document
names (`attempts/<n>/jobs`, immutable once that attempt concluded), and every
job must belong to that attempt. They are green when every `nightly-gate`
context of the producer is a job that concluded `success`, and every other job
concluded `success` or `skipped` — except a job whose context the manifest
declares report-only. `DISPOSITION_ROLES` is the one table of which
dispositions block and which only report (a cost or ruleset-drift report is
`informational`: its red reaches the ci-health surface and holds no merge). A
job the manifest does not name blocks: an unknown, new or renamed job is never
assumed harmless.

A run no runner ever picked up proves nothing either way: it is passed over,
never counted green, and only on positive proof (`Acquisition`). Every job the
rules above refuse — in the attempt a re-run in flight replaces, for such a
run — must be `NotAcquired`: concluded `cancelled` with no steps, no runner id
and no runner name, its check run carrying the failure annotation
`NOT_ACQUIRED_MESSAGE` and no other failure annotation. Every earlier attempt
of the run must refuse nothing but `NotAcquired` jobs too: a real red in an
earlier attempt is evidence a later unacquired re-run does not erase, and a
run with more than `MAX_PROBED_ATTEMPTS` attempts to read is never passed
over. A missing, unreadable,
truncated or malformed piece leaves the job acquired, and the run is judged as
it stands (red). A passed-over run hands the verdict to the next older run of
the same filter, judged by every rule here, `MAX_AGE_H` included; more than
`MAX_EVIDENCE_FREE_SKIPS` passed-over runs in a row are a red.

Absence is not a pass: no run, a missing gate job, an unreadable listing, an
unexpected shape, a cancelled or stale nightly — each is a red. A gate job is
missing when main's table and the table at the run's own commit both declare
it (`job_errors`): a gate main gained after its newest nightly never existed at
that run's commit, so its absence there is no red; the next nightly, within
MAX_AGE_H, runs it. An unreadable table at the run's commit is a red.

The producers judged are those main already has, read from main's own copy of
this file at main's resolved commit (`main_producers`). Main's nightly ran
main's workflows, so path 2 judges it by main's definition; the change's
definition judges only path 1, a run on the change's own commit, and only for
a producer main and the change both list and both let recover. A producer the
change drops (a rename or a retirement) is judged on main's nightly alone. A
producer only the change lists is not
yet judged: it has never run as a nightly on main, so no red of it can exist
there, and the first nightly after it lands is its proof. "Main lists it not"
is proven from main's table, never inferred from a failed read: an unreadable
or unparsable table is a red.

A PROSE-only change is never held by a red nightly: no nightly can be red
because of it, and holding it would hold the docs fix that explains the red.
A `pull_request` or `merge_group` change passes when its file list is
positively PROSE-only under `change_class.is_prose` (the one classifier the
CI path scoping uses, imported, never restated). The list is the PR's
`pulls/<n>/files` (bound to the PR's head commit and changed-file count), or a
merge group's `compare/<main>...<group head>`, which holds every entry queued
ahead of it, so a code entry ahead makes the list non-PROSE. A list that is
empty, at or over `MAX_CHANGE_FILES` (possibly truncated), unreadable or
malformed proves nothing, and the change is judged by the rules above. Every
other event is judged by them alone.

Modes:
  --verdict  exit 0 iff the proof above holds for $EVENT_NAME / $HEAD_SHA in
             $REPO (a merge-group change is read from the runner's own
             $GITHUB_REF, the queue ref); exit 1 otherwise, naming why.
  --lint     fail unless nightly-green.yml runs `--verdict` unconditionally
             from a sparse checkout of exactly `SPARSE_CHECKOUT` (this module's
             local import closure), the manifest declares `nightly-green` a
             gate, and `PRODUCERS` equals what the manifest and each
             producer's triggers derive.
             artifact-guard runs it.
"""

from __future__ import annotations

import ast
import base64
import binascii
import json
import os
import posixpath
import re
import subprocess
import sys
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from enum import Enum

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
import change_class  # noqa: E402  # the PROSE classifier SSOT; SPARSE_CHECKOUT materialises it
CONTEXT = "nightly-green"
WORKFLOW_FILE = "nightly-green.yml"
WORKFLOWS_DIR = ".github/workflows"
SELF_PATH = ".github/ci/nightly_green.py"
CI_DIR = ".github/ci"
# Every file the verdict's sparse checkout materialises: this module and the
# `.github/ci` modules it imports at module level, transitively. `--lint`
# asserts it equal to that import closure and to the workflow's list.
SPARSE_CHECKOUT: tuple[str, ...] = (
    SELF_PATH,
    f"{CI_DIR}/change_class.py",
    f"{CI_DIR}/drift_assertion.py",
    f"{CI_DIR}/shell_lex.py",
    f"{CI_DIR}/tree_walkers.py",
)
# Largest copy of this file read back from main; the contents API inlines at most 1 MiB.
MAX_SOURCE_BYTES = 1 << 20
MAIN = "main"
MAX_AGE_H = 48
# Runs fetched per listing; the newest matching run across all listings is judged.
LISTING_PAGE = 20
# Page sizes of an attempt's job listing, largest first, and the most jobs read;
# a run with more jobs than the bound is refused, never judged on a prefix. A
# rerun attempt's listing is rendered with its carried-forward jobs, and the
# gateway can fail every try at one page size while serving a smaller one, so a
# read that fails transiently restarts whole at the next size (pages of two
# sizes never mix). The first size is GitHub's default.
JOBS_PAGES: tuple[int, ...] = (30, 10)
MAX_JOBS = 1020
if (
    not JOBS_PAGES
    or not 0 < JOBS_PAGES[-1] <= JOBS_PAGES[0] <= 100
    or list(JOBS_PAGES) != sorted(set(JOBS_PAGES), reverse=True)
    or any(MAX_JOBS % size for size in JOBS_PAGES)
):
    raise SystemExit("nightly_green.py: JOBS_PAGES must be non-empty, strictly descend within 1..100, and each size must divide MAX_JOBS")
# Fields a run is judged on; two equally fresh copies of one run must agree on them.
_JUDGED_FIELDS = ("event", "path", "status", "conclusion", "head_branch", "head_sha", "created_at")
GH_TIMEOUT_S = 60
# Tries per `gh api` read, and the pause before each retry; only a transient
# failure (`GhFailure.TRANSIENT`) is retried, and the last one stays a refusal.
GH_TRIES = 3
GH_BACKOFF_S: tuple[int, ...] = (2, 5)
if len(GH_BACKOFF_S) != GH_TRIES - 1:
    raise SystemExit("nightly_green.py: GH_BACKOFF_S must hold one pause per retry (GH_TRIES - 1)")
# The failure annotation GitHub puts on a job no hosted runner ever picked up.
NOT_ACQUIRED_MESSAGE = "The job was not acquired by Runner of type hosted even after multiple attempts"
# Annotations read per check run; a listing this long may be truncated, so it proves nothing.
ANNOTATIONS_PAGE = 100
# Runs in a row one producer's verdict may pass over as never acquired.
MAX_EVIDENCE_FREE_SKIPS = 3
# Attempts of one run read to prove it never acquired; a run re-run more often is judged as it stands.
MAX_PROBED_ATTEMPTS = 4
# The check-run annotation levels GitHub serves; any other level is an unknown shape, never a proof.
ANNOTATION_LEVELS = frozenset({"notice", "warning", "failure"})
# The most entries a change's file listing may hold and still prove the change
# PROSE-only: the compare API lists at most this many files, so a listing this
# long may be truncated. A PR's listing is read in pages of `CHANGE_FILES_PAGE`.
MAX_CHANGE_FILES = 300
CHANGE_FILES_PAGE = 100
if MAX_CHANGE_FILES % CHANGE_FILES_PAGE or not 0 < CHANGE_FILES_PAGE <= 100:
    raise SystemExit("nightly_green.py: CHANGE_FILES_PAGE must lie within 1..100 and divide MAX_CHANGE_FILES")
VERDICT_INVOCATION = "python3 .github/ci/nightly_green.py --verdict"
EXPECTED_ENV = {
    "EVENT_NAME": "${{ github.event_name }}",
    "HEAD_SHA": "${{ github.event.pull_request.head.sha }}",
    "REPO": "${{ github.repository }}",
    "GH_TOKEN": "${{ github.token }}",
}


class NightlyRole(Enum):
    """What one producer job's result does to the nightly verdict."""

    # Must run and conclude `success`; a red, a skip or an absence holds every merge.
    GATE = "gate"
    # Judged when it ran: `success` or `skipped`, any other result holds every merge.
    BLOCKS = "blocks"
    # Never judged: its red is reported (the ci-health surface), and no merge waits on it.
    REPORTS = "reports"


# The one table of which jobs block a merge and which only report: every
# manifest disposition's role. Only a Security / Soundness / SEAL /
# Correctness proof is a `nightly-gate` (verify-manifest check 2); a cost or
# drift report is `informational`. A disposition absent here is refused by the
# derivation, and a job no manifest entry names is `BLOCKS` (`job_role`), so
# an unknown, new or renamed job is never assumed harmless.
DISPOSITION_ROLES: dict[str, NightlyRole] = {
    "nightly-gate": NightlyRole.GATE,
    "gate": NightlyRole.BLOCKS,
    "gate-external": NightlyRole.BLOCKS,
    "informational": NightlyRole.REPORTS,
    "delete": NightlyRole.REPORTS,
    # Surfaced with a promotion criterion instead, never judged here.
    "candidate": NightlyRole.REPORTS,
}
# Triggers whose runs on main are a producer's nightly; only a dispatch can
# target a branch, so it alone is the change-commit recovery event.
NIGHTLY_TRIGGERS = ("schedule", "workflow_dispatch")
RECOVERY_TRIGGER = "workflow_dispatch"

_SHA = re.compile(r"[0-9a-f]{40}")
_WORKFLOW_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*\.ya?ml")
_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*")
_QUEUE_REF = re.compile(r"refs/heads/gh-readonly-queue/main/pr-([1-9][0-9]{0,9})-[0-9a-f]{40}")
_PR_REF = re.compile(r"refs/pull/([1-9][0-9]{0,9})/merge")


class NightlyError(Exception):
    """A listing, run, or event shape that proves nothing."""


class GhTransient(NightlyError):
    """A `gh api` read that failed transiently on every try."""


class GhFailure(Enum):
    """How a failed `gh api` read failed: worth a bounded retry, or final."""

    TRANSIENT = "transient"  # gateway 5xx, HTTP/2 stream reset, timeout
    REFUSED = "refused"  # everything else (4xx, auth, bad path)


# gh's stderr for a 5xx (`gh: Server Error (HTTP 502)`) or an HTTP/2 stream reset.
_TRANSIENT = re.compile(r"\(HTTP 5\d\d\)|^stream error: ", re.M)


@dataclass(frozen=True)
class Producer:
    """One workflow producing `nightly-gate` contexts, as the manifest and its triggers derive it."""

    workflow: str
    events: tuple[str, ...]
    recovery: str | None
    gates: frozenset[str]
    non_blocking: frozenset[str]

    @property
    def path(self) -> str:
        return f"{WORKFLOWS_DIR}/{self.workflow}"


# Asserted equal to the manifest + trigger derivation by `--lint` (artifact-guard);
# held here because the verdict runs from a sparse checkout that holds no manifest.
PRODUCERS: tuple[Producer, ...] = (
    Producer(
        workflow="admission-sandbox.yml",
        events=("schedule", "workflow_dispatch"),
        recovery="workflow_dispatch",
        gates=frozenset(
            {
                "macos-arm64 (sandbox-exec / Seatbelt)",
                "windows-x64 (Docker Windows container, process isolation)",
                "freebsd-x64 (jail(8) inside vmactions VM)",
            }
        ),
        non_blocking=frozenset(),
    ),
    Producer(
        workflow="ci.yml",
        events=("workflow_dispatch",),
        recovery="workflow_dispatch",
        gates=frozenset(
            {
                "asan-all",
                "tsan",
                "linux-arm64-tier2 (fifth platform — fail-closed refuse-to-certify proof)",
                "wasi-confinement-macos",
            }
        ),
        non_blocking=frozenset(
            {
                "cache-budget",
                "cancel-on-cheap-red",
                "cancel-on-test-red-windows-test",
                "cancel-on-test-red-wasi-run",
                "cancel-on-test-red-test-run",
                "cancel-on-test-red-e2e",
                "cancel-on-test-red-runtime-full-features-run",
                "cancel-on-test-red-runtime-feature-combos-run",
                "cancel-on-test-red-seal-modset-vendored",
                "cancel-on-test-red-linux-x64-tier2",
                "cancel-on-test-red-release-targets-run",
                "ruleset-drift",
            }
        ),
    ),
    Producer(
        workflow="ruleset-admin-read.yml",
        events=("schedule",),
        recovery=None,
        gates=frozenset({"ruleset-admin-read"}),
        non_blocking=frozenset(),
    ),
    Producer(
        workflow="static.yml",
        events=("schedule", "workflow_dispatch"),
        recovery="workflow_dispatch",
        gates=frozenset(
            {
                "linux-cfree-gate (refusal is fail-closed)",
                "linux-static-x64 (dlmalloc)",
                "linux-static-x64 (mimalloc)",
            }
        ),
        non_blocking=frozenset(
            {
                "linux-static-arm64 (dlmalloc)",
                "linux-static-arm64 (mimalloc)",
                "windows-static (dlmalloc, MSVC +crt-static)",
                "freebsd-cross (x86_64-unknown-freebsd, build-only)",
                "static cache prune (unreachable entries)",
            }
        ),
    ),
    Producer(
        workflow="toolchain-emit.yml",
        events=("schedule", "workflow_dispatch"),
        recovery="workflow_dispatch",
        gates=frozenset({"stable-toolchain-emit"}),
        non_blocking=frozenset({"beta-toolchain-emit"}),
    ),
)


@dataclass(frozen=True)
class Acquired:
    """A job a runner picked up, or one without proof that none did: the job rules judge it."""


@dataclass(frozen=True)
class NotAcquired:
    """A job proven never picked up by a runner: it is evidence neither way."""

    job_id: int


Acquisition = Acquired | NotAcquired


def _parse_time(text: object) -> datetime:
    if not isinstance(text, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", text):
        raise NightlyError(f"run timestamp {text!r} is not an ISO-8601 UTC instant")
    return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def _positive_int(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value > 0:
        return value
    return None


def _run_id(run: dict) -> int:
    rid = _positive_int(run.get("id"))
    if rid is None:
        raise NightlyError(f"run listing entry id {run.get('id')!r} is not a positive integer")
    return rid


def _attempt(run: dict) -> int:
    """Return the attempt `run` names; it selects the job listing judged, so an absent one is never guessed."""
    attempt = _positive_int(run.get("run_attempt"))
    if attempt is None:
        raise NightlyError(f"run {run.get('id')} attempt {run.get('run_attempt')!r} is not a positive integer")
    return attempt


def _judged(run: dict) -> tuple[object, ...]:
    head_repo = run.get("head_repository")
    return (
        *(run.get(key) for key in _JUDGED_FIELDS),
        head_repo.get("full_name") if isinstance(head_repo, dict) else head_repo,
    )


def _fresher(a: dict, b: dict) -> dict:
    """Return the copy of one run that reflects its later state; copies equally fresh must agree."""
    rank_a = (_attempt(a), _parse_time(a.get("updated_at", a.get("created_at"))))
    rank_b = (_attempt(b), _parse_time(b.get("updated_at", b.get("created_at"))))
    if rank_a != rank_b:
        return a if rank_a > rank_b else b
    if _judged(a) != _judged(b):
        raise NightlyError(f"run listings disagree on run {a.get('id')} at the same attempt and update time")
    return a


def newest_run(
    listings: list[object],
    producer: Producer,
    events: tuple[str, ...],
    *,
    branch: str | None,
    sha: str | None,
    passed: frozenset[int] = frozenset(),
) -> dict | None:
    """Return the newest completed `producer` run of `events` on `branch` / at `sha` across `listings`, or None.

    A run in `passed` (proven never acquired) is no candidate.

    No single listing is trusted to be complete, ordered, or filtered as asked:
    a server-side filter can serve a stale index or drop recent runs. Every
    listing is read, runs are unioned by id (the freshest copy of each wins),
    and selection happens here: event, workflow path, branch or commit, and
    completion are matched client-side, and the newest by `created_at` is
    chosen. A run re-running (attempt above 1, not completed) already
    concluded once, so it is a candidate: it shadows every older run and is
    judged unfinished, skipped for an older run only when the attempts it
    replaces are proven never acquired (`attempts_evidence_free`). A listing only ever
    omits runs, so the union is at least as fresh as any one listing. Any
    malformed listing or entry refuses.
    """
    union: dict[int, dict] = {}
    for listing in listings:
        runs = listing.get("workflow_runs") if isinstance(listing, dict) else None
        if not isinstance(runs, list):
            raise NightlyError("run listing has no `workflow_runs` list")
        for run in runs:
            if not isinstance(run, dict):
                raise NightlyError("run listing entry is not an object")
            rid = _run_id(run)
            _attempt(run)
            _parse_time(run.get("created_at"))
            seen = union.get(rid)
            union[rid] = run if seen is None else _fresher(seen, run)
    newest: tuple[datetime, dict] | None = None
    for run in union.values():
        if (
            (run.get("status") != "completed" and _attempt(run) == 1)
            or _run_id(run) in passed
            or run.get("event") not in events
            or run.get("path") != producer.path
            or (branch is not None and run.get("head_branch") != branch)
            or (sha is not None and run.get("head_sha") != sha)
        ):
            continue
        created = _parse_time(run.get("created_at"))
        if newest is None or created > newest[0]:
            newest = (created, run)
    return None if newest is None else newest[1]


def run_errors(
    run: dict | None,
    producer: Producer,
    events: tuple[str, ...],
    *,
    branch: str | None,
    sha: str | None,
    now: datetime | None,
    outcome: bool = True,
) -> list[str]:
    """Return why `run` is not a concluded `producer` run fit to be judged by its jobs, or [] when it is.

    `branch`/`sha` pin where it must have run; `now` (when given) bounds its
    age. A run may conclude `failure` only when the producer has a
    non-blocking job that could have failed it; its jobs then decide.
    `outcome=False` leaves its status and conclusion unjudged.
    """
    if run is None:
        return [f"no completed {'/'.join(events)} run of {producer.workflow} exists"]
    errors: list[str] = []
    if run.get("event") not in events:
        errors.append(f"run event is {run.get('event')!r}, not one of {list(events)}")
    if run.get("path") != producer.path:
        errors.append(f"run workflow is {run.get('path')!r}, not {producer.path!r}")
    if outcome and run.get("status") != "completed":
        errors.append(f"run status is {run.get('status')!r}, not 'completed'")
    concluded = ("success", "failure") if producer.non_blocking else ("success",)
    if outcome and run.get("conclusion") not in concluded:
        errors.append(f"run {run.get('html_url', run.get('id'))} concluded {run.get('conclusion')!r}")
    if branch is not None and run.get("head_branch") != branch:
        errors.append(f"run branch is {run.get('head_branch')!r}, not {branch!r}")
    if sha is not None and run.get("head_sha") != sha:
        errors.append(f"run commit is {run.get('head_sha')!r}, not {sha!r}")
    if now is not None:
        try:
            created = _parse_time(run.get("created_at"))
        except NightlyError as exc:
            errors.append(str(exc))
        else:
            if created > now + timedelta(minutes=5):
                errors.append(f"run was created in the future ({created.isoformat()})")
            elif now - created > timedelta(hours=MAX_AGE_H):
                errors.append(
                    f"latest nightly is older than {MAX_AGE_H}h (run {run.get('id')}, created {created.isoformat()})"
                )
    return errors


def jobs_of(pages: list[object], rid: int, attempt: int) -> list[dict]:
    """Return the jobs `pages` (attempt `attempt` of run `rid`'s job listing, page by page) hold.

    The pages must cover the listing's `total_count` exactly with distinct
    jobs (a page that shifts under the read repeats one job in place of
    another), and every job must name `rid` and `attempt` and carry a positive
    id and a string name; anything else refuses.
    """
    jobs: list[dict] = []
    ids: set[int] = set()
    total: int | None = None
    for page in pages:
        if not isinstance(page, dict) or not isinstance(page.get("jobs"), list):
            raise NightlyError(f"run {rid} job listing page has no `jobs` list")
        count = page.get("total_count")
        if not isinstance(count, int) or isinstance(count, bool) or count < 0:
            raise NightlyError(f"run {rid} job listing total_count {count!r} is not a count")
        if total is not None and count != total:
            raise NightlyError(f"run {rid} job listing pages disagree on total_count")
        total = count
        for job in page["jobs"]:
            if not isinstance(job, dict) or not isinstance(job.get("name"), str):
                raise NightlyError(f"run {rid} job listing entry is not a named job")
            if job.get("run_id") != rid:
                raise NightlyError(f"run {rid} job listing holds a job of run {job.get('run_id')!r}")
            if _positive_int(job.get("run_attempt")) != attempt:
                raise NightlyError(f"run {rid} job {job['name']!r} is of attempt {job.get('run_attempt')!r}, not {attempt}")
            jid = _positive_int(job.get("id"))
            if jid is None:
                raise NightlyError(f"run {rid} job {job['name']!r} id {job.get('id')!r} is not a positive integer")
            if jid in ids:
                raise NightlyError(f"run {rid} job listing holds job {jid} twice")
            ids.add(jid)
            jobs.append(job)
    if total is None or len(jobs) != total:
        raise NightlyError(f"run {rid} job listing holds {len(jobs)} jobs, not its total_count {total!r}")
    return jobs


def job_errors(jobs: list[dict], producer: Producer, ran: frozenset[str] | None = None) -> list[str]:
    """Return why `jobs` (one run's latest job results) do not prove `producer` green, or [].

    `ran` is the gate set the run's own commit declares (None: the run's
    commit is the commit `producer` was read from). A gate job present is
    always judged; a gate job absent is refused when that commit declared it
    too. A gate the run's commit did not declare yet cannot have run there, so
    its absence is the run predating the gate, not the gate failing; the next
    nightly, at most `MAX_AGE_H` hours later, runs and judges it.
    """
    errors = [reason for job in jobs if (reason := job_refusal(job, producer)) is not None]
    errors += [f"nightly-gate job {name!r} did not run" for name in missing_gates(jobs, producer, ran)]
    return errors


def job_role(producer: Producer, name: str) -> NightlyRole:
    """The role of `producer`'s job `name`: a gate stays a gate even when also
    listed as report-only (the lint refuses that overlap), and a job neither
    set names (unknown, new or renamed) blocks."""
    if name in producer.gates:
        return NightlyRole.GATE
    if name in producer.non_blocking:
        return NightlyRole.REPORTS
    return NightlyRole.BLOCKS


def job_refusal(job: dict, producer: Producer) -> str | None:
    """Return why the job rules refuse `job` (a `jobs_of` entry) for `producer`, or None."""
    name = job["name"]
    role = job_role(producer, name)
    if role is NightlyRole.REPORTS:
        return None
    status, conclusion = job.get("status"), job.get("conclusion")
    allowed = ("success",) if role is NightlyRole.GATE else ("success", "skipped")
    if status != "completed" or conclusion not in allowed:
        return f"job {name!r} is {status!r}/{conclusion!r}, not {'/'.join(allowed)}"
    return None


def missing_gates(jobs: list[dict], producer: Producer, ran: frozenset[str] | None) -> list[str]:
    """Return the gate jobs `jobs` lack that the run's commit declared (`ran`; None: `producer`'s own)."""
    required = producer.gates if ran is None else producer.gates.intersection(ran)
    return sorted(required - {job["name"] for job in jobs})


def _unacquired_shape(job: object) -> bool:
    """Whether `job` has every job-document mark of a job no runner picked up."""
    if not isinstance(job, dict):
        return False
    runner_id, runner_name = job.get("runner_id"), job.get("runner_name")
    return (
        _positive_int(job.get("id")) is not None
        and job.get("status") == "completed"
        and job.get("conclusion") == "cancelled"
        and isinstance(job.get("steps"), list)
        and job["steps"] == []
        and (runner_id is None or (type(runner_id) is int and runner_id == 0))
        and runner_name in (None, "")
    )


def acquisition(job: object, annotations: object) -> Acquisition:
    """Parse one job document and its check run's annotation listing into an `Acquisition`.

    `NotAcquired` needs every mark at once: the job shape `_unacquired_shape`
    names, and a complete annotation listing holding a failure annotation whose
    message is exactly `NOT_ACQUIRED_MESSAGE` and no other failure annotation.
    Anything else — an unread, malformed or possibly truncated listing
    included — is `Acquired`.
    """
    if (
        not isinstance(job, dict)
        or not _unacquired_shape(job)
        or not isinstance(annotations, list)
        or len(annotations) >= ANNOTATIONS_PAGE
    ):
        return Acquired()
    if not all(isinstance(a, dict) and a.get("annotation_level") in ANNOTATION_LEVELS for a in annotations):
        return Acquired()
    failures = [a for a in annotations if a.get("annotation_level") == "failure"]
    if not failures or any(a.get("message") != NOT_ACQUIRED_MESSAGE for a in failures):
        return Acquired()
    return NotAcquired(job["id"])


def evidence_free(
    jobs: list[dict], producer: Producer, ran: frozenset[str] | None, classify: Callable[[dict], Acquisition]
) -> bool:
    """Whether `jobs` (one attempt) are refused only for never having been picked up by a runner.

    True only when some job is refused, no declared gate job is missing, and
    `classify` proves every refused job `NotAcquired`.
    """
    refused = [job for job in jobs if job_refusal(job, producer) is not None]
    return bool(refused) and not missing_gates(jobs, producer, ran) and only_unacquired(refused, classify)


def only_unacquired(refused: list[dict], classify: Callable[[dict], Acquisition]) -> bool:
    """Whether every job in `refused` is proven `NotAcquired` (vacuously true for none)."""
    if not all(_unacquired_shape(job) for job in refused):
        return False
    return all(isinstance(classify(job), NotAcquired) for job in refused)


def attempts_evidence_free(
    attempts: list[list[dict]], producer: Producer, ran: frozenset[str] | None, classify: Callable[[dict], Acquisition]
) -> bool:
    """Whether a run whose attempts 1..n are `attempts` (oldest first) is proven never acquired.

    The last attempt must be `evidence_free`; every earlier one may refuse
    only `NotAcquired` jobs, since a real red there is evidence about the
    run's commit that an unacquired re-run leaves standing.
    """
    if not attempts or len(attempts) > MAX_PROBED_ATTEMPTS:
        return False
    *earlier, last = attempts
    if not evidence_free(last, producer, ran, classify):
        return False
    return all(
        only_unacquired([job for job in jobs if job_refusal(job, producer) is not None], classify) for jobs in earlier
    )


def ancestry_errors(sha: object, compare: object, repo: str, run_repo: object) -> list[str]:
    """Return why a `compare/<sha>...main` result does not put `sha` on main, or []."""
    errors: list[str] = []
    if run_repo != repo:
        errors.append(f"run head repository is {run_repo!r}, not {repo!r}")
    status = compare.get("status") if isinstance(compare, dict) else None
    if status not in ("identical", "ahead"):
        errors.append(f"run commit {str(sha)[:12]} is not on {MAIN} (compare status {status!r})")
    return errors


def on_main_errors(repo: str, run: dict) -> list[str]:
    sha = run.get("head_sha")
    if not isinstance(sha, str) or not _SHA.fullmatch(sha):
        return [f"run commit {sha!r} is not a 40-hex commit"]
    head_repo = run.get("head_repository")
    run_repo = head_repo.get("full_name") if isinstance(head_repo, dict) else None
    return ancestry_errors(sha, _gh_json(f"repos/{repo}/compare/{sha}...{MAIN}"), repo, run_repo)


def change_sha_source(event: str, head_sha: str, head_ref: str) -> tuple[str, str] | None:
    """Return how to find the change's own commit: ("sha", s) or ("pr", n).

    None means the event carries no change commit (a push or a dispatch on
    main), so only the main nightly can prove it. An event this gate does not
    know, or a malformed payload value, is refused.
    """
    if event == "pull_request":
        if not _SHA.fullmatch(head_sha):
            raise NightlyError(f"pull_request head sha {head_sha!r} is not a 40-hex commit")
        return ("sha", head_sha)
    if event == "merge_group":
        m = _QUEUE_REF.fullmatch(head_ref)
        if not m:
            raise NightlyError(f"merge_group head ref {head_ref!r} is not a main queue ref")
        return ("pr", m.group(1))
    if event in ("push", "workflow_dispatch"):
        return None
    raise NightlyError(f"event {event!r} is not one nightly-green judges")


def change_paths(entries: object) -> tuple[str, ...] | None:
    """Return every path a change's file entries name (a rename's old path too), or None when they prove nothing.

    None for anything but a non-empty list below `MAX_CHANGE_FILES` entries
    (a listing that long may be truncated) whose every entry is an object with
    a normalised relative `filename` and, when present, `previous_filename`,
    no `filename` listed twice (a page that shifted under a paged read repeats
    one entry where another stood).
    """
    if not isinstance(entries, list) or not entries or len(entries) >= MAX_CHANGE_FILES:
        return None
    paths: list[str] = []
    listed: set[str] = set()
    for entry in entries:
        filename = entry.get("filename") if isinstance(entry, dict) else None
        if not isinstance(entry, dict) or not isinstance(filename, str) or filename in listed:
            return None
        listed.add(filename)
        names: list[object] = [filename]
        if "previous_filename" in entry:
            names.append(entry.get("previous_filename"))
        for name in names:
            if not isinstance(name, str) or not name or name.startswith("/") or posixpath.normpath(name) != name:
                return None
            paths.append(name)
    return tuple(paths)


def prose_only(paths: tuple[str, ...] | None) -> bool:
    """Whether `paths` is a non-empty list every member of which `change_class.is_prose` classifies PROSE."""
    return bool(paths) and all(change_class.is_prose(path) for path in paths or ())


def _pr_files(repo: str, number: str, head_sha: str) -> tuple[str, ...] | None:
    """Return the paths PR `number` changes, read while its head is `head_sha`, or None.

    The listing is read in pages up to `MAX_CHANGE_FILES`; the PR document read
    after it must still name `head_sha` and count exactly the files listed.
    """
    entries: list[object] = []
    for page in range(1, MAX_CHANGE_FILES // CHANGE_FILES_PAGE + 1):
        listing = _gh_json(f"repos/{repo}/pulls/{number}/files?per_page={CHANGE_FILES_PAGE}&page={page}")
        if not isinstance(listing, list):
            return None
        entries += listing
        if len(listing) < CHANGE_FILES_PAGE:
            break
    pr = _gh_json(f"repos/{repo}/pulls/{number}")
    head = pr.get("head") if isinstance(pr, dict) else None
    count = pr.get("changed_files") if isinstance(pr, dict) else None
    if not isinstance(head, dict) or head.get("sha") != head_sha or type(count) is not int or count != len(entries):
        return None
    return change_paths(entries)


def _group_files(repo: str, head_sha: str) -> tuple[str, ...] | None:
    """Return the paths merge-group commit `head_sha` changes against main, every entry queued ahead included, or None."""
    compare = _gh_json(f"repos/{repo}/compare/{main_commit(repo)}...{head_sha}")
    return change_paths(compare.get("files") if isinstance(compare, dict) else None)


def prose_change(env: dict[str, str], repo: str) -> tuple[str, ...] | None:
    """Return the change's paths when they are positively PROSE-only, else None (the nightly rules judge it).

    Only a `pull_request` (its `refs/pull/<n>/merge` ref and head sha) or a
    `merge_group` (its queue ref and group head `GITHUB_SHA`) has a change
    file list; a malformed value, or a read that fails in any way, is None.
    """
    event, ref = env.get("EVENT_NAME", ""), env.get("GITHUB_REF", "")
    try:
        if event == "pull_request":
            pr_ref, head = _PR_REF.fullmatch(ref), env.get("HEAD_SHA", "")
            if pr_ref is None or not _SHA.fullmatch(head):
                return None
            paths = _pr_files(repo, pr_ref.group(1), head)
        elif event == "merge_group":
            head = env.get("GITHUB_SHA", "")
            if not _QUEUE_REF.fullmatch(ref) or not _SHA.fullmatch(head):
                return None
            paths = _group_files(repo, head)
        else:
            return None
    except (NightlyError, OSError, subprocess.SubprocessError):
        return None
    return paths if prose_only(paths) else None


def classify(returncode: int, stderr: str) -> GhFailure:
    """Return whether a `gh api` exit is a transient gateway failure; anything unrecognised is final."""
    if returncode != 0 and _TRANSIENT.search(stderr):
        return GhFailure.TRANSIENT
    return GhFailure.REFUSED


def _gh_run(path: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["gh", "api", path], check=False, capture_output=True, text=True, timeout=GH_TIMEOUT_S)


_pause = time.sleep
_notice = print


def _gh_json(path: str) -> object:
    """Return the JSON `gh api path` answers, retrying a transient failure at most `GH_TRIES` times in all.

    A refused read, a non-JSON body, or a transient failure on the last try
    raises: a read that never succeeds stays a refusal.
    """
    last = ""
    for tried in range(GH_TRIES):
        try:
            proc = _gh_run(path)
        except subprocess.TimeoutExpired:
            failure, last = GhFailure.TRANSIENT, f"timed out after {GH_TIMEOUT_S}s"
        else:
            if proc.returncode == 0:
                try:
                    return json.loads(proc.stdout)
                except json.JSONDecodeError as exc:
                    raise NightlyError(f"`gh api {path}` returned non-JSON: {exc}") from exc
            failure = classify(proc.returncode, proc.stderr)
            last = f"exited {proc.returncode}: {proc.stderr.strip()}"
        if failure is GhFailure.REFUSED:
            raise NightlyError(f"`gh api {path}` {last}")
        if tried < len(GH_BACKOFF_S):
            _pause(GH_BACKOFF_S[tried])
    raise GhTransient(f"`gh api {path}` failed transiently {GH_TRIES} times; last {last}")


def _listing_paths(repo: str, producer: Producer, event: str, scope: str) -> tuple[str, ...]:
    """Independent `.../runs` listings that each may hold `producer`'s `event` runs in `scope`.

    The workflow listing filtered by event and scope, the workflow listing
    filtered by event only, and the repository listing filtered by event and
    scope are separate server-side indexes; none is trusted alone.
    """
    page = f"event={event}&per_page={LISTING_PAGE}"
    return (
        f"repos/{repo}/actions/workflows/{producer.workflow}/runs?{page}&{scope}",
        f"repos/{repo}/actions/workflows/{producer.workflow}/runs?{page}",
        f"repos/{repo}/actions/runs?{page}&{scope}",
    )


def _jobs_path(repo: str, rid: int, attempt: int, size: int, page: int) -> str:
    return f"repos/{repo}/actions/runs/{rid}/attempts/{attempt}/jobs?per_page={size}&page={page}"


def _reread(repo: str, run: dict) -> dict:
    """Return the freshest of `run`'s listed copy and its own `actions/runs/<id>` document.

    Every listing can carry a stale copy of the chosen run (an earlier attempt's
    verdict); the run's own document is read and the later state judged.
    """
    rid = _run_id(run)
    fresh = _gh_json(f"repos/{repo}/actions/runs/{rid}")
    if not isinstance(fresh, dict) or _run_id(fresh) != rid:
        raise NightlyError(f"run {rid} document is not that run")
    _parse_time(fresh.get("created_at"))
    return _fresher(run, fresh)


def _jobs(repo: str, run: dict, attempt: int | None = None) -> list[dict]:
    """Read the jobs of the judged copy `run`'s own attempt (or `attempt`) at the first page size the gateway serves.

    The attempt is the one the judged run document names, never "the latest at
    read time": a rerun started mid-read cannot substitute its jobs. Only a
    transient failure moves to the next size; a refusal, or a transient failure
    at the last size, stays red.
    """
    rid, attempt = _run_id(run), _attempt(run) if attempt is None else attempt
    for size in JOBS_PAGES[:-1]:
        try:
            return _jobs_sized(repo, rid, attempt, size)
        except GhTransient:
            continue
    return _jobs_sized(repo, rid, attempt, JOBS_PAGES[-1])


def _jobs_sized(repo: str, rid: int, attempt: int, size: int) -> list[dict]:
    """Read attempt `attempt` of run `rid`'s job listing in pages of `size`, at most `MAX_JOBS` jobs."""
    pages: list[object] = []
    collected = 0
    for number in range(1, MAX_JOBS // size + 1):
        page = _gh_json(_jobs_path(repo, rid, attempt, size, number))
        pages.append(page)
        jobs = page.get("jobs") if isinstance(page, dict) else None
        count = page.get("total_count") if isinstance(page, dict) else None
        if not isinstance(jobs, list) or not jobs or not isinstance(count, int):
            break
        collected += len(jobs)
        if collected >= count:
            break
    return jobs_of(pages, rid, attempt)


def annotations_path(repo: str, job_id: int) -> str:
    """The one annotation read of a check run; `rerun_policy.py` reads through it too."""
    return f"repos/{repo}/check-runs/{job_id}/annotations?per_page={ANNOTATIONS_PAGE}"


def _acquisition(repo: str, job: dict) -> Acquisition:
    """Classify `job`, reading its check run's annotations only when the job document already looks unacquired.

    An annotation read that fails, transiently or not, leaves the job `Acquired`.
    """
    if not _unacquired_shape(job):
        return Acquired()
    try:
        annotations = _gh_json(annotations_path(repo, job["id"]))
    except NightlyError:
        return Acquired()
    return acquisition(job, annotations)


def _probe_attempt(run: dict) -> int | None:
    """Return the attempt of `run` whose jobs may prove it never acquired, or None.

    A concluded `failure`/`cancelled` run is probed at its own attempt; a re-run
    in flight at the attempt it replaces. Any other run has no such attempt.
    """
    attempt = _attempt(run)
    if run.get("status") == "completed":
        return attempt if run.get("conclusion") in ("failure", "cancelled") else None
    return attempt - 1 if attempt > 1 else None


def _judge(
    repo: str,
    run: dict | None,
    producer: Producer,
    events: tuple[str, ...],
    *,
    branch: str | None,
    sha: str | None,
    now: datetime | None,
) -> tuple[list[str], bool]:
    """Return why `run` does not prove `producer` green ([] when it does), and whether it is proven never acquired."""
    errors = run_errors(run, producer, events, branch=branch, sha=sha, now=now)
    if run is None:
        return errors, False
    probe = _probe_attempt(run) if errors else _attempt(run)
    if probe is None or run_errors(run, producer, events, branch=branch, sha=sha, now=now, outcome=False):
        return errors, False
    try:
        ran: frozenset[str] | None = None
        if branch == MAIN:
            # `head_branch` is only a name: a tag or a fork branch called `main`
            # carries it too. The run proves main only if its commit is on main.
            on_main = on_main_errors(repo, run)
            if on_main:
                return errors or on_main, False
            # Main's table can be newer than the run's commit: a gate added since
            # never ran there. The run's own table says which gates it ran; a
            # table with no entry for this workflow declares none, so main's
            # full gate set judges the run (None), never an empty one.
            at_run = producers_at(repo, run["head_sha"], "the run commit")
            ran = next((p.gates for p in at_run if p.workflow == producer.workflow), None)
        jobs = _jobs(repo, run, probe)
    except NightlyError:
        if errors:
            return errors, False  # the run is red as it stands; unread evidence never passes it over
        raise
    errors = errors or job_errors(jobs, producer, ran)

    def classify(job: dict) -> Acquisition:
        return _acquisition(repo, job)

    if not errors or probe > MAX_PROBED_ATTEMPTS or not evidence_free(jobs, producer, ran, classify):
        return errors, False
    try:
        earlier = [_jobs(repo, run, attempt) for attempt in range(1, probe)]
    except NightlyError:
        return errors, False  # an earlier attempt unread may hold a real red: the run stands
    return errors, attempts_evidence_free([*earlier, jobs], producer, ran, classify)


def _proof_errors(
    repo: str,
    producer: Producer,
    events: tuple[str, ...],
    scope: str,
    *,
    branch: str | None,
    sha: str | None,
    now: datetime | None,
) -> list[str]:
    """Judge the newest run, passing over at most `MAX_EVIDENCE_FREE_SKIPS` runs proven never acquired."""
    listings = [_gh_json(path) for event in events for path in _listing_paths(repo, producer, event, scope)]
    passed: list[int] = []
    while True:
        chosen = newest_run(listings, producer, events, branch=branch, sha=sha, passed=frozenset(passed))
        run = None if chosen is None else _reread(repo, chosen)
        errors, unacquired = _judge(repo, run, producer, events, branch=branch, sha=sha, now=now)
        if not unacquired or run is None:
            break
        passed.append(_run_id(run))
        if len(passed) > MAX_EVIDENCE_FREE_SKIPS:
            return [
                f"runs {', '.join(map(str, passed))} in a row were never acquired by a runner, "
                f"more than the {MAX_EVIDENCE_FREE_SKIPS} passed over at most"
            ]
    if not passed:
        return errors
    skipped = f"passed over run(s) {', '.join(map(str, passed))}, never acquired by a runner"
    if errors:
        return [f"{e} ({skipped})" for e in errors]
    _notice(f"nightly-green: {producer.workflow}: {skipped}; an older run proves it.")
    return []


def producer_errors(
    repo: str, on_main: Producer, change_sha: str | None, now: datetime, *, change: Producer | None = None
) -> list[str]:
    """Return why `on_main` is not proven green for a change at `change_sha` (None: main only), or [].

    Main's nightly ran main's workflow, so it is judged by main's definition
    `on_main` alone; the change's definition `change` (None: the change drops
    the producer) judges only a run dispatched on the change's own commit, and
    only when both main and the change admit that recovery.
    """
    reasons: list[str] = []
    if change_sha is not None and change is not None and on_main.recovery is not None and change.recovery is not None:
        own = _proof_errors(
            repo, change, (change.recovery,), f"head_sha={change_sha}", branch=None, sha=change_sha, now=None
        )
        if not own:
            return []
        reasons += [f"{change.workflow} at change commit {change_sha[:12]}: {e}" for e in own]
    main = _proof_errors(repo, on_main, on_main.events, f"branch={MAIN}", branch=MAIN, sha=None, now=now)
    if not main:
        return []
    if change is None:
        hint = (
            " (this change drops it, so only its main nightly proves it: make that green, "
            "or follow the break-glass in .github/ci/RECONCILIATION.md)"
        )
    elif on_main.recovery is not None and change.recovery is not None:
        hint = f" (prove a fix with `gh workflow run {on_main.workflow} --ref <branch>`)"
    else:
        hint = " (it runs on main only: `gh run rerun` its run, or follow the break-glass in .github/ci/RECONCILIATION.md)"
    return reasons + [f"{on_main.workflow} main nightly: {e}{hint}" for e in main]


def verdict(env: dict[str, str], now: datetime) -> list[str]:
    """Return [] when the gate passes, else every reason it does not."""
    repo = env.get("REPO", "")
    if not _REPO.fullmatch(repo):
        raise NightlyError(f"REPO {repo!r} is not owner/name")
    source = change_sha_source(env.get("EVENT_NAME", ""), env.get("HEAD_SHA", ""), env.get("GITHUB_REF", ""))
    prose = prose_change(env, repo)
    if prose is not None:
        _notice(
            f"nightly-green: all {len(prose)} path(s) this change touches are PROSE (`change_class.is_prose`), "
            "which no build, test or nightly reads; a red nightly does not hold a PROSE-only change."
        )
        return []
    sha: str | None = None
    if source is not None:
        kind, sha = source
        if kind == "pr":
            pr = _gh_json(f"repos/{repo}/pulls/{sha}")
            head = pr.get("head") if isinstance(pr, dict) else None
            head_sha = head.get("sha") if isinstance(head, dict) else None
            if not isinstance(head_sha, str) or not _SHA.fullmatch(head_sha):
                raise NightlyError(f"PR #{sha} has no 40-hex head sha")
            sha = head_sha
    judged, introduced = judged_producers(PRODUCERS, main_producers(repo))
    for workflow in introduced:
        _notice(
            f"nightly-green: {workflow} is not a producer on {MAIN} yet; this change introduces it, "
            f"and its first nightly on {MAIN} is its proof."
        )
    reasons: list[str] = []
    for on_main, change in judged:
        reasons += producer_errors(repo, on_main, sha, now, change=change)
    return reasons


def judged_producers(
    change: tuple[Producer, ...], on_main: tuple[Producer, ...]
) -> tuple[list[tuple[Producer, Producer | None]], list[str]]:
    """Pair every producer `on_main` lists with the change's definition of it, and name those only the change lists.

    Judged: each of main's producers, as `(main's definition, the change's or
    None when the change drops it)`. Introduced: every producer only the change
    lists; returned by name, never judged.
    """
    kept = {p.workflow: p for p in change}
    main_names = {p.workflow for p in on_main}
    return [(p, kept.get(p.workflow)) for p in on_main], [p.workflow for p in change if p.workflow not in main_names]


def main_commit(repo: str) -> str:
    """Return the commit `refs/heads/main` names, read from the exact-ref endpoint (a tag named `main` never answers)."""
    ref = _gh_json(f"repos/{repo}/git/ref/heads/{MAIN}")
    target = ref.get("object") if isinstance(ref, dict) else None
    sha = target.get("sha") if isinstance(target, dict) else None
    if (
        not isinstance(ref, dict)
        or ref.get("ref") != f"refs/heads/{MAIN}"
        or not isinstance(target, dict)
        or target.get("type") != "commit"
        or not isinstance(sha, str)
        or not _SHA.fullmatch(sha)
    ):
        raise NightlyError(f"refs/heads/{MAIN} does not name a 40-hex commit")
    return sha


def main_producers(repo: str) -> tuple[Producer, ...]:
    """Return the `PRODUCERS` table of this file as main's resolved commit holds it."""
    return producers_at(repo, main_commit(repo), MAIN)


def producers_at(repo: str, sha: str, where: str) -> tuple[Producer, ...]:
    """Return the `PRODUCERS` table of this file as commit `sha` (described as `where`) holds it."""
    if not _SHA.fullmatch(sha):
        raise NightlyError(f"{where} {sha!r} is not a 40-hex commit")
    doc = _gh_json(f"repos/{repo}/contents/{SELF_PATH}?ref={sha}")
    content = doc.get("content") if isinstance(doc, dict) else None
    if (
        not isinstance(doc, dict)
        or doc.get("type") != "file"
        or doc.get("path") != SELF_PATH
        or doc.get("encoding") != "base64"
        or not isinstance(content, str)
    ):
        raise NightlyError(f"{SELF_PATH} at {where} ({sha[:12]}) is not an inlined base64 file")
    packed = "".join(content.split())
    if len(packed) > (MAX_SOURCE_BYTES + 2) // 3 * 4:
        raise NightlyError(f"{SELF_PATH} at {where} exceeds {MAX_SOURCE_BYTES} bytes")
    try:
        source = base64.b64decode(packed, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError) as exc:
        raise NightlyError(f"{SELF_PATH} at {where} ({sha[:12]}) is not base64 UTF-8: {exc}") from exc
    return parse_producers(source, where)


_PRODUCER_FIELDS = ("workflow", "events", "recovery", "gates", "non_blocking")


def _literal_str(node: ast.expr, what: str) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    raise NightlyError(f"PRODUCERS {what} is not a string literal")


def _literal_names(node: ast.expr, what: str) -> frozenset[str]:
    """Read `frozenset()` or `frozenset({"a", ...})` of string literals."""
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "frozenset"
        and not node.keywords
    ):
        if not node.args:
            return frozenset()
        if len(node.args) == 1 and isinstance(node.args[0], ast.Set):
            names = [_literal_str(e, what) for e in node.args[0].elts]
            if len(set(names)) == len(names):
                return frozenset(names)
    raise NightlyError(f"PRODUCERS {what} is not a frozenset of distinct string literals")


def _literal_producer(node: ast.expr) -> Producer:
    if not (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "Producer"
        and not node.args
        and sorted(k.arg or "" for k in node.keywords) == sorted(_PRODUCER_FIELDS)
    ):
        raise NightlyError(f"PRODUCERS entry is not `Producer({', '.join(f + '=' for f in _PRODUCER_FIELDS)})`")
    fields = {k.arg: k.value for k in node.keywords}
    workflow = _literal_str(fields["workflow"], "workflow")
    if not _WORKFLOW_NAME.fullmatch(workflow):
        raise NightlyError(f"PRODUCERS workflow {workflow!r} is not a workflow file name")
    events_node = fields["events"]
    if not isinstance(events_node, ast.Tuple) or not events_node.elts:
        raise NightlyError(f"PRODUCERS {workflow} events is not a non-empty tuple")
    recovery_node = fields["recovery"]
    recovery = (
        None
        if isinstance(recovery_node, ast.Constant) and recovery_node.value is None
        else _literal_str(recovery_node, f"{workflow} recovery")
    )
    events = tuple(_literal_str(e, f"{workflow} event") for e in events_node.elts)
    if len(set(events)) != len(events) or not set(events) <= set(NIGHTLY_TRIGGERS):
        raise NightlyError(f"PRODUCERS {workflow} events {events!r} are not distinct nightly triggers {NIGHTLY_TRIGGERS}")
    if recovery not in (None, RECOVERY_TRIGGER):
        raise NightlyError(f"PRODUCERS {workflow} recovery {recovery!r} is not None or {RECOVERY_TRIGGER!r}")
    return Producer(
        workflow=workflow,
        events=events,
        recovery=recovery,
        gates=_literal_names(fields["gates"], f"{workflow} gates"),
        non_blocking=_literal_names(fields["non_blocking"], f"{workflow} non_blocking"),
    )


_NAMED_BINDERS = (
    ast.FunctionDef,
    ast.AsyncFunctionDef,
    ast.ClassDef,
    ast.ExceptHandler,
    ast.MatchAs,
    ast.MatchStar,
)


def _binding_sites(module: ast.Module) -> int:
    """Count every statement of `module` that binds the name `PRODUCERS`, nested or not.

    A rebinding the literal read skips (in a block, a function's `global`, an
    import, a `def`, an `except ... as`) would make the executed table diverge from the read one; the
    reflective spellings (`globals()[...]`) are left to `table_errors`.
    """
    sites = 0
    for node in ast.walk(module):
        if isinstance(node, ast.Name) and node.id == "PRODUCERS" and not isinstance(node.ctx, ast.Load):
            sites += 1
        elif isinstance(node, (ast.Global, ast.Nonlocal)) and "PRODUCERS" in node.names:
            sites += 1
        elif isinstance(node, ast.alias) and (node.asname or node.name) in ("PRODUCERS", "*"):
            sites += 1
        elif isinstance(node, _NAMED_BINDERS) and getattr(node, "name", None) == "PRODUCERS":
            sites += 1  # `def`/`class`, `except ... as`, `case ... as`
        elif isinstance(node, ast.MatchMapping) and node.rest == "PRODUCERS":
            sites += 1
    return sites


def parse_producers(source: str, where: str = MAIN) -> tuple[Producer, ...]:
    """Read the one module-level `PRODUCERS` assignment of `source` as literals, never executing it.

    Any other shape (no table, two tables, a computed entry, a repeated
    workflow) refuses: a table that cannot be read proves nothing.
    """
    try:
        module = ast.parse(source)
    except (SyntaxError, ValueError) as exc:
        raise NightlyError(f"{SELF_PATH} at {where} does not parse: {exc}") from exc
    def binds(target: ast.expr) -> bool:
        return isinstance(target, ast.Name) and target.id == "PRODUCERS"

    values = [
        stmt.value
        for stmt in module.body
        if (isinstance(stmt, (ast.AnnAssign, ast.AugAssign)) and binds(stmt.target))
        or (isinstance(stmt, ast.Assign) and any(binds(t) for t in stmt.targets))
    ]
    if len(values) != 1 or not isinstance(values[0], ast.Tuple) or _binding_sites(module) != 1:
        raise NightlyError(f"{SELF_PATH} at {where} does not assign PRODUCERS one tuple literal")
    producers = tuple(_literal_producer(e) for e in values[0].elts)
    names = [p.workflow for p in producers]
    if len(set(names)) != len(names):
        raise NightlyError(f"{SELF_PATH} at {where} lists a producer twice")
    return producers


def _strip_expr(text: str) -> str:
    return " ".join(text.split())


def triggers_of(workflow: object) -> set[str] | None:
    """Return the workflow's event names, or None when `on:` has no recognised shape.

    PyYAML 1.1 reads the bare key `on` as boolean True.
    """
    if not isinstance(workflow, dict):
        return None
    on = workflow.get(True, workflow.get("on"))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list) and all(isinstance(e, str) for e in on):
        return set(on)
    if isinstance(on, dict):
        return {str(k) for k in on}
    return None


def nightly_workflows(manifest: object) -> list[str]:
    """Return every workflow a `GATE`-role (`nightly-gate`) entry of `manifest` names as its producer."""
    entries = manifest.get("checks") if isinstance(manifest, dict) else None
    listed = entries if isinstance(entries, list) else []
    return sorted(
        {
            str(e.get("producer"))
            for e in listed
            if isinstance(e, dict) and DISPOSITION_ROLES.get(str(e.get("disposition"))) is NightlyRole.GATE
        }
    )


def derive_producers(manifest: object, triggers: dict[str, set[str] | None]) -> tuple[list[Producer], list[str]]:
    """Derive every producer from `manifest` and each producer workflow's `triggers`; return them and any refusal.

    A producer is every workflow a `nightly-gate` entry names. Its nightly
    events are its triggers among `NIGHTLY_TRIGGERS`, and its recovery event is
    `RECOVERY_TRIGGER` when it has that trigger. A producer without a nightly
    trigger, or whose triggers are unreadable, is refused: nothing would ever
    prove it.
    """
    entries = manifest.get("checks") if isinstance(manifest, dict) else None
    if not isinstance(entries, list):
        return [], ["check-manifest.yml has no `checks` list"]
    checks = [e for e in entries if isinstance(e, dict)]
    producers: list[Producer] = []
    errors: list[str] = []
    for workflow in nightly_workflows(manifest):
        on = triggers.get(workflow)
        if on is None:
            errors.append(f"nightly-gate producer {workflow} has no readable `on:` triggers")
            continue
        events = tuple(t for t in NIGHTLY_TRIGGERS if t in on)
        if not events:
            errors.append(f"nightly-gate producer {workflow} has no {'/'.join(NIGHTLY_TRIGGERS)} trigger")
            continue
        mine = [e for e in checks if e.get("producer") == workflow]
        contexts = [str(e.get("context")) for e in mine]
        errors += [
            f"nightly-gate producer {workflow} declares context {c!r} more than once"
            for c in sorted({c for c in contexts if contexts.count(c) > 1})
        ]
        roles: dict[str, NightlyRole] = {}
        for e in mine:
            context, disposition = str(e.get("context")), str(e.get("disposition"))
            role = DISPOSITION_ROLES.get(disposition)
            if role is None:
                errors.append(
                    f"nightly-gate producer {workflow} context {context!r} has disposition {disposition!r}, "
                    "which DISPOSITION_ROLES classifies neither as blocking nor as report-only"
                )
                continue
            roles[context] = role
        producers.append(
            Producer(
                workflow=workflow,
                events=events,
                recovery=RECOVERY_TRIGGER if RECOVERY_TRIGGER in on else None,
                gates=frozenset(c for c, r in roles.items() if r is NightlyRole.GATE),
                non_blocking=frozenset(c for c, r in roles.items() if r is NightlyRole.REPORTS),
            )
        )
    return producers, errors


def producers_errors(
    manifest: object, triggers: dict[str, set[str] | None], declared: tuple[Producer, ...] = PRODUCERS
) -> list[str]:
    """Return why `declared` (the verdict's `PRODUCERS`) differs from the manifest + trigger derivation, or []."""
    derived, errors = derive_producers(manifest, triggers)
    want = {p.workflow: p for p in derived}
    have: dict[str, Producer] = {}
    for producer in declared:
        if producer.workflow in have:
            errors.append(f"PRODUCERS lists {producer.workflow} twice")
        have[producer.workflow] = producer
        errors += [
            f"PRODUCERS entry for {producer.workflow} lists {name!r} both as a gate and as report-only"
            for name in sorted(producer.gates.intersection(producer.non_blocking))
        ]
    named = set(nightly_workflows(manifest))
    errors += [
        f"PRODUCERS lists {workflow}, which produces no nightly-gate context in check-manifest.yml"
        for workflow in sorted(set(have) - named)
    ]
    errors += [
        f"check-manifest.yml has nightly-gate contexts produced by {workflow}, absent from PRODUCERS"
        for workflow in sorted(named - set(have))
    ]
    errors += [
        f"PRODUCERS entry for {workflow} is {have[workflow]}, but the manifest derives {want[workflow]}"
        for workflow in sorted(set(want) & set(have))
        if have[workflow] != want[workflow]
    ]
    return errors


def wiring_errors(
    workflow: object,
    manifest: object,
    triggers: dict[str, set[str] | None],
    declared: tuple[Producer, ...] = PRODUCERS,
) -> list[str]:
    """Return why nightly-green could pass without `--verdict` passing or judge other producers than the manifest's, or []."""
    errors: list[str] = []
    jobs = workflow.get("jobs") if isinstance(workflow, dict) else None
    if not isinstance(jobs, dict) or len(jobs) != 1:
        return [f"{WORKFLOW_FILE} must define exactly one job"]
    (job_id, job), = jobs.items()
    if not isinstance(job, dict):
        return [f"{WORKFLOW_FILE} job {job_id!r} is not a mapping"]
    if job.get("name", job_id) != CONTEXT:
        errors.append(f"the job must report context {CONTEXT!r}")
    for key in ("if", "continue-on-error", "needs", "strategy"):
        if key in job:
            errors.append(f"the job must not set `{key}` (the gate runs unconditionally, once)")
    # The verdict reads the runner's own `GITHUB_REF` and `GITHUB_SHA` beside
    # `EXPECTED_ENV`; a workflow- or job-level `env:` is the one declarative
    # place that could shadow them, so neither may exist.
    for where, holder in (("workflow", workflow), ("job", job)):
        if isinstance(holder, dict) and "env" in holder:
            errors.append(f"the {where} must not set `env` (it could shadow the runner's GITHUB_REF / GITHUB_SHA)")
    steps = job.get("steps")
    if not isinstance(steps, list):
        return errors + ["the job has no steps list"]
    verdict_steps = [s for s in steps if isinstance(s, dict) and VERDICT_INVOCATION in str(s.get("run", ""))]
    if len(verdict_steps) != 1:
        errors.append(f"exactly one step must run `{VERDICT_INVOCATION}`")
    for step in steps:
        if isinstance(step, dict) and ("continue-on-error" in step or "if" in step):
            errors.append(f"step {step.get('name', step.get('uses'))!r} must not set `if` or `continue-on-error`")
    errors += checkout_errors(steps)
    if len(verdict_steps) == 1:
        env = verdict_steps[0].get("env")
        if not isinstance(env, dict) or {k: _strip_expr(str(v)) for k, v in env.items()} != EXPECTED_ENV:
            errors.append(f"the verdict step's env must be exactly {EXPECTED_ENV}")
        run = str(verdict_steps[0].get("run", "")).strip()
        if run != VERDICT_INVOCATION:
            errors.append(f"the verdict step must run only `{VERDICT_INVOCATION}`, got {run!r}")
    entries = manifest.get("checks") if isinstance(manifest, dict) else None
    mine = [e for e in entries or [] if isinstance(e, dict) and e.get("context") == CONTEXT]
    if len(mine) != 1 or mine[0].get("disposition") != "gate" or mine[0].get("producer") != WORKFLOW_FILE:
        errors.append(f"check-manifest.yml must declare {CONTEXT!r} once as a `gate` produced by {WORKFLOW_FILE}")
    return errors + producers_errors(manifest, triggers, declared)


def checkout_errors(steps: list[object]) -> list[str]:
    """Return why the job's one checkout does not materialise exactly `SPARSE_CHECKOUT` without credentials, or []."""
    checkouts = [s for s in steps if isinstance(s, dict) and str(s.get("uses", "")).startswith("actions/checkout@")]
    if len(checkouts) != 1:
        return ["exactly one step must be the `actions/checkout` sparse checkout"]
    with_ = checkouts[0].get("with")
    if not isinstance(with_, dict):
        return [f"the checkout must set `with:` sparse-checkout {list(SPARSE_CHECKOUT)}"]
    errors: list[str] = []
    listed = with_.get("sparse-checkout")
    if not isinstance(listed, str) or tuple(listed.split()) != SPARSE_CHECKOUT:
        errors.append(f"the checkout's sparse-checkout must list exactly {list(SPARSE_CHECKOUT)}, got {listed!r}")
    if with_.get("sparse-checkout-cone-mode") is not False:
        errors.append("the checkout must set `sparse-checkout-cone-mode: false` (cone mode widens the list to directories)")
    if with_.get("persist-credentials") is not False:
        errors.append("the checkout must set `persist-credentials: false`")
    return errors


def import_closure(root: str, path: str = SELF_PATH) -> tuple[set[str], list[str]]:
    """Return the `CI_DIR` modules `path` imports at module level, transitively (itself included), and any refusal.

    A module-level import of a name with a file in `CI_DIR` is local; every
    other name (the standard library) is not followed.
    """
    seen: set[str] = set()
    errors: list[str] = []
    pending = [path]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        try:
            with open(os.path.join(root, current), encoding="utf-8") as fh:
                module = ast.parse(fh.read())
        except (OSError, SyntaxError, ValueError) as exc:
            errors.append(f"{current} is unreadable: {exc}")
            continue
        for stmt in module.body:
            if isinstance(stmt, ast.Import):
                names = [alias.name for alias in stmt.names]
            elif isinstance(stmt, ast.ImportFrom) and stmt.level == 0 and stmt.module is not None:
                names = [stmt.module]
            else:
                continue
            for name in names:
                local = f"{CI_DIR}/{name.split('.', 1)[0]}.py"
                if os.path.isfile(os.path.join(root, local)):
                    pending.append(local)
    return seen, errors


def table_errors(source: str, declared: tuple[Producer, ...] = PRODUCERS) -> list[str]:
    """Return why `parse_producers` (how the next change reads this file from main) does not read `declared`, or []."""
    try:
        parsed = parse_producers(source)
    except NightlyError as exc:
        return [f"PRODUCERS is not literal-readable, so the change after this one cannot read main's table: {exc}"]
    if parsed != declared:
        return ["PRODUCERS as read back literally differs from PRODUCERS as executed"]
    return []


def lint(root: str = REPO_ROOT) -> int:
    sys.path.insert(0, HERE)
    import strict_yaml  # noqa: PLC0415  # PyYAML-backed; only `lint` needs it

    def load(*parts: str) -> object:
        with open(os.path.join(root, *parts), encoding="utf-8") as fh:
            return strict_yaml.safe_load(fh)

    workflows = WORKFLOWS_DIR.split("/")
    try:
        workflow = load(*workflows, WORKFLOW_FILE)
        manifest = load(".github", "ci", "check-manifest.yml")
        triggers = {name: triggers_of(load(*workflows, name)) for name in nightly_workflows(manifest)}
        with open(os.path.join(root, SELF_PATH), encoding="utf-8") as fh:
            own = fh.read()
    except Exception as exc:  # noqa: BLE001  # any read or parse failure is a refusal
        print(f"nightly-green lint: unreadable input: {exc}", file=sys.stderr)
        return 1
    closure, errors = import_closure(root)
    if closure != set(SPARSE_CHECKOUT):
        errors.append(
            f"SPARSE_CHECKOUT {sorted(SPARSE_CHECKOUT)} is not the verdict's local import closure {sorted(closure)}"
        )
    errors += wiring_errors(workflow, manifest, triggers) + table_errors(own)
    for err in errors:
        print(f"nightly-green lint: {err}", file=sys.stderr)
    if errors:
        return 1
    print(
        f"nightly-green lint: {WORKFLOW_FILE} runs the verdict unconditionally; the manifest gates it; "
        f"it judges every nightly-gate producer ({', '.join(p.workflow for p in PRODUCERS)})."
    )
    return 0


def main(argv: list[str]) -> int:
    if argv == ["--verdict"]:
        try:
            reasons = verdict(dict(os.environ), datetime.now(timezone.utc))
        except (NightlyError, OSError, subprocess.SubprocessError) as exc:
            reasons = [str(exc)]
        for reason in reasons:
            print(f"nightly-green: {reason}", file=sys.stderr)
        if reasons:
            print(
                "nightly-green: RED — fix the red nightly on main, or prove this commit by dispatching "
                "each red producer on its branch (`gh workflow run <workflow> --ref <branch>`) and re-run this check.",
                file=sys.stderr,
            )
            return 1
        print("nightly-green: passed.")
        return 0
    if argv == ["--lint"]:
        return lint()
    print("usage: nightly_green.py --verdict | --lint", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
