#!/usr/bin/env python3
"""SSOT for the automatic-recovery policy: a failed run recovers only on infra.

`rerun-failed-once.yml` watches the workflows `WATCHED` lists. A failed run of
one recovers once, by the action its row names, and only when this module
proves the failure came from infrastructure: the run is a first attempt of an
eligible event and the row's proof holds. A `LogProof` row needs each failed
job's log or annotations to match one of its signatures, none of its vetoes
to appear, and the failure to have the shape it requires. An
`UnacquiredProof` row needs every failed job to be one no hosted runner ever
picked up, proven by `nightly_green`'s own acquisition parse. Anything else —
a test failure, a lint, an unknown red, an unreadable log, a listing error,
an unknown workflow or event — is `none`. A retry that turns a flaky test
green would hide nondeterminism the language forbids (PRINCIPLES.md principle
2), so the default is the red, never the retry.

`ci.yml` and the scheduled Sandbox run recover by `gh run rerun --failed`. The
Pages deploy recovers by dispatching its workflow on the default branch: a
rerun would re-upload the `github-pages` artifact into the same run (refused
as a duplicate) and could deploy an older commit over a newer one, while a
dispatch builds the current default branch and is itself no eligible event,
so it never recovers again.

The same rule holds inside a run: no nextest profile, workflow, or composite
action may set a test retry, so a flaky test fails its shard instead of
reporting FLAKY and passing. `--lint` proves both halves (the tables' shape and
the absence of any retry setting) and the workflow's wiring.

Modes:
  --decide  write `action=rerun-failed|dispatch|none` to $GITHUB_OUTPUT for
            run $RUN_ID in $REPO (with `workflow=` and `default_branch=` for
            a dispatch), and exit 0; each acting step fires only on its exact
            word. An unwritable $GITHUB_OUTPUT exits 1 with no output set.
  --proven-test-red
            write `cancel=true` to $GITHUB_OUTPUT iff some failed leg of the
            job $PRODUCER names, in attempt $RUN_ATTEMPT of run $RUN_ID, is a
            proven test red (`proven_test_red`), `cancel=false` otherwise,
            and exit 0. ci.yml's merge-group fail-fast watchers cancel the
            run only on the exact word `true`, so an unknown, infra-only, or
            unreadable red never cancels. An unwritable $GITHUB_OUTPUT exits
            1 with no output set.
  --lint    fail unless the tables, the retry ban, and rerun-failed-once.yml's
            wiring all hold. artifact-guard runs it.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import Enum
from types import ModuleType
from typing import IO

HERE = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(HERE))
RERUN_WORKFLOW = os.path.join(REPO_ROOT, ".github", "workflows", "rerun-failed-once.yml")
NEXTEST_CONFIG = os.path.join(REPO_ROOT, ".config", "nextest.toml")
RETRY_SCAN_DIRS = (os.path.join(".github", "workflows"), os.path.join(".github", "actions"))

# (id, pattern). Each pattern names one infrastructure failure by its literal
# text; each carries a literal prefix and at most one wildcard, so a search over
# a capped line stays linear on attacker-controlled log text.
SIGNATURES: tuple[tuple[str, str], ...] = (
    ("lost-runner", r"The runner has received a shutdown signal"),
    ("lost-runner", r"lost communication with the server"),
    ("enospc", r"No space left on device"),
    ("enospc", r"\bENOSPC\b"),
    ("cache-5xx", r"Cache service responded with 5\d\d\b"),
    ("download-5xx", r"Unexpected HTTP response: 5\d\d\b"),
    ("download-5xx", r"The requested URL returned error: 5\d\d\b"),
    ("download-5xx", r"failed to get successful HTTP response from .*, got 5\d\d\b"),
    ("download-network", r"curl: \((?:6|7|28|35|52|56)\)"),
    ("download-network", r"Could not resolve host"),
    ("download-network", r"could not download file from '"),
)

# A test that failed, timed out, or crashed. Its presence vetoes the rerun even
# when an infra signature also matched: a test failure is never retried.
TEST_FAILURE_MARKERS: tuple[str, ...] = (
    r"\b(?:FAIL|TIMEOUT|SIGSEGV|SIGABRT|SIGKILL|ABORT|LEAK-FAIL) \[ *\d+(?:\.\d+)?s\]",
    r"error: test run failed",
    r"test result: FAILED",
    r"\bFLAKY \d+/\d+ \[",
)

# A test that ran and failed: nextest's `FAIL` status line or libtest's
# summary, each with a sample line it must match. The merge-group fail-fast
# watchers cancel a run only on one of these. A timeout, a signal, or a leak
# is a crash: it vetoes a rerun (TEST_FAILURE_MARKERS) but proves no test
# red, since a starved or killed runner produces it too. Every sample also
# matches a veto marker, so a red the watcher cancels on is one the rerun
# policy would never retry.
PROVEN_TEST_RED_MARKERS: tuple[tuple[str, str], ...] = (
    (r"(?<![\w-])FAIL \[ *\d+(?:\.\d+)?s\]", "        FAIL [  12.881s] ipe::emit broken_case"),
    (r"test result: FAILED\.", "test result: FAILED. 3 passed; 1 failed; 0 ignored"),
)

MAX_LINE_CHARS = 4096
MAX_LOG_LINES = 2_000_000
MAX_LOG_CHARS = 256 * 1024 * 1024
MAX_FAILED_JOBS = 256
GH_TIMEOUT_S = 180

# The Pages deploy's outcome lines (deploy-pages annotations). The generic
# "Fetching artifact metadata failed" advice that accompanies them is no
# outcome and proves nothing alone.
PAGES_SIGNATURES: tuple[tuple[str, str], ...] = (
    ("pages-no-artifact", r'No artifacts named "github-pages" were found for this workflow run'),
    ("pages-try-again", r"Deployment failed, try again later\."),
)

# A duplicate artifact (a replayed upload) or a refused deployment is never
# infrastructure: either vetoes the recovery even beside a signature.
PAGES_VETOES: tuple[str, ...] = (
    r"Multiple artifacts named",
    r"could not be deployed",
)

_PROVEN_RES = tuple(re.compile(p) for p, _ in PROVEN_TEST_RED_MARKERS)


class Event(Enum):
    """A run's triggering event, as the runs API names it. Any other name is
    no `Event`, so the run proves nothing."""

    PUSH = "push"
    PULL_REQUEST = "pull_request"
    PULL_REQUEST_TARGET = "pull_request_target"
    MERGE_GROUP = "merge_group"
    WORKFLOW_DISPATCH = "workflow_dispatch"
    WORKFLOW_RUN = "workflow_run"
    SCHEDULE = "schedule"


class Action(Enum):
    """How a watched workflow recovers; its value is the step-output word."""

    RERUN_FAILED = "rerun-failed"
    DISPATCH = "dispatch"


@dataclass(frozen=True)
class SoleFailure:
    """The one failed job and, in it, the one failed step a recovery needs."""

    job: str
    step: str


@dataclass(frozen=True)
class LogProof:
    """Infra proven from each failed job's log and annotations by a signature, with no veto.

    `sole_failure`, when set, also requires the run to have failed in exactly
    that one job and step.
    """

    signatures: tuple[tuple[str, str], ...]
    vetoes: tuple[str, ...]
    sole_failure: SoleFailure | None


@dataclass(frozen=True)
class UnacquiredProof:
    """Infra proven by every failed job being one no hosted runner ever picked up.

    The proof is `nightly_green`'s acquisition parse, never a second copy: each
    failed job has the unacquired job-document shape and its check run carries
    the failure annotation `nightly_green.NOT_ACQUIRED_MESSAGE` and no other
    failure annotation (`unacquired_only`).
    """


Proof = LogProof | UnacquiredProof


@dataclass(frozen=True)
class Watched:
    """One watched workflow, identified by its path, never its display name."""

    path: str
    events: frozenset[Event]
    action: Action
    proof: Proof

    @property
    def file(self) -> str:
        return os.path.basename(self.path)


# The one table: which workflow recovers, on which events, by which action,
# on which proof. A `DISPATCH` row's events never include `workflow_dispatch`,
# so the run a recovery dispatches is never itself recovered.
WATCHED: tuple[Watched, ...] = (
    Watched(
        ".github/workflows/ci.yml",
        frozenset({Event.PULL_REQUEST, Event.PUSH, Event.WORKFLOW_DISPATCH}),
        Action.RERUN_FAILED,
        LogProof(SIGNATURES, TEST_FAILURE_MARKERS, None),
    ),
    Watched(
        ".github/workflows/docs-pages.yml",
        frozenset({Event.PUSH}),
        Action.DISPATCH,
        LogProof(PAGES_SIGNATURES, PAGES_VETOES, SoleFailure("deploy", "Deploy to GitHub Pages")),
    ),
    # The nightly macOS containment proof runs only here; a scheduled run no
    # hosted runner picked up is retried the same morning, so `nightly-green`
    # judges fresh evidence instead of passing over to the previous day's run.
    Watched(
        ".github/workflows/admission-sandbox.yml",
        frozenset({Event.SCHEDULE}),
        Action.RERUN_FAILED,
        UnacquiredProof(),
    ),
)


@dataclass(frozen=True)
class Classifier:
    """A row's signatures and vetoes, compiled once."""

    signatures: tuple[tuple[str, re.Pattern[str]], ...]
    vetoes: tuple[re.Pattern[str], ...]

    @staticmethod
    def of(signatures: tuple[tuple[str, str], ...], vetoes: tuple[str, ...]) -> Classifier:
        return Classifier(
            tuple((sid, re.compile(p)) for sid, p in signatures), tuple(re.compile(v) for v in vetoes)
        )


CI_CLASSIFIER = Classifier.of(SIGNATURES, TEST_FAILURE_MARKERS)

# Terminal control sequences (ci.yml sets `CARGO_TERM_COLOR: always`, so nextest
# and cargo wrap `FAIL` / `error` in SGR codes). They are removed before any
# match, so a coloured test failure still vetoes. Every alternative is
# anchored on ESC or C1 and consumes a bounded class, so the scan stays linear.
_CONTROL_SEQ = re.compile(r"(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]|(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)|\x1b[ -/]*[0-~]?")

# A line reporting a retried operation (cargo's "spurious network error (2
# tries remaining)", a download "Retrying ...") shows an infra hiccup the job
# recovered from, not the cause of its failure. It is never infra evidence; the
# final unrecovered error line, which carries no retry wording, still is.
_RECOVERED_RETRY = re.compile(r"(?i)\bspurious\b|\bretry(?:ing)?\b|\btries remaining\b|\bretries remaining\b")


class PolicyError(Exception):
    """A listing, log, or workflow shape that proves nothing."""


@dataclass(frozen=True)
class Evidence:
    """What one failed job's log and annotations prove about its failure."""

    infra: frozenset[str]
    test_failure: bool
    # A `PROVEN_TEST_RED_MARKERS` line was seen (implies `test_failure`).
    test_red: bool = False

    @property
    def infra_only(self) -> bool:
        return bool(self.infra) and not self.test_failure


def scan(lines: Iterable[str], classifier: Classifier = CI_CLASSIFIER) -> Evidence:
    """Classify a job's log/annotation lines against a row's signatures and
    vetoes (by default ci.yml's). Too many lines is a refusal."""
    infra: set[str] = set()
    test_failure = False
    test_red = False
    for count, raw in enumerate(lines, start=1):
        if count > MAX_LOG_LINES:
            raise PolicyError(f"log exceeds {MAX_LOG_LINES} lines")
        line = _CONTROL_SEQ.sub("", raw[:MAX_LINE_CHARS])
        if not _RECOVERED_RETRY.search(line):
            for sid, rx in classifier.signatures:
                if sid not in infra and rx.search(line):
                    infra.add(sid)
        if not test_failure and any(rx.search(line) for rx in classifier.vetoes):
            test_failure = True
        if not test_red and any(rx.search(line) for rx in _PROVEN_RES):
            test_red = True
    return Evidence(frozenset(infra), test_failure or test_red, test_red)


def decide(evidence: list[Evidence | None]) -> bool:
    """Rerun iff at least one job failed and every failed job is infra-only.

    `None` is a job whose evidence could not be read: it proves nothing, so it
    blocks the rerun.
    """
    if not evidence or len(evidence) > MAX_FAILED_JOBS:
        return False
    return all(e is not None and e.infra_only for e in evidence)


def proven_test_red(log: Evidence | None, notes: Evidence | None) -> bool:
    """A failed job is a proven test red iff its log AND its annotations were
    read, its log shows a test that ran and failed (`test_red`), and neither
    source carries an infrastructure signature.

    `None` is a source that could not be read: it proves nothing, so the
    answer is no. A crash, an empty or garbled log, or a test failure beside
    an infra signature is no proof either.
    """
    if log is None or notes is None:
        return False
    return log.test_red and not log.infra and not notes.infra


# A job concluding one of these needs no proof; EVERY other conclusion — a
# failure, a timeout, a cancellation, one GitHub adds later — must be proven
# infra-only, since `gh run rerun --failed` re-runs it too and a timed-out job
# is a hang, never a retry candidate.
PASSED_CONCLUSIONS = frozenset({"success", "skipped", "neutral"})
JOBS_JQ = '.jobs[] | "\\(.id)\\t\\(.conclusion)"'


def failed_job_ids(text: str) -> list[int]:
    """Parse one `<id> TAB <conclusion>` line per job; return the ids that did not pass."""
    ids: list[str] = []
    failed: set[str] = set()
    for line in text.splitlines():
        job_id, sep, conclusion = line.partition("\t")
        if not sep or not re.fullmatch(r"[a-z_]+", conclusion):
            raise PolicyError(f"job listing has a malformed line {line!r}")
        ids.append(job_id)
        if conclusion not in PASSED_CONCLUSIONS:
            failed.add(job_id)
    parsed = parse_job_ids("\n".join(ids))
    if len(parsed) != len(ids):
        raise PolicyError("job listing has an empty job id")
    return [i for i, raw in zip(parsed, ids) if raw in failed]


JOB_ROWS_JQ = '.jobs[] | "\\(.id)\\t\\(.conclusion)\\t\\(.name)"'


def failed_jobs_named(text: str) -> list[tuple[int, str]]:
    """Parse one `<id> TAB <conclusion> TAB <name>` line per job; return
    (id, name) of every job that did not pass. Same refusals as
    `failed_job_ids`, plus an empty name."""
    rows: list[tuple[str, str]] = []
    failed: set[str] = set()
    for line in text.splitlines():
        parts = line.split("\t", 2)
        if len(parts) != 3 or not re.fullmatch(r"[a-z_]+", parts[1]) or not parts[2]:
            raise PolicyError(f"job listing has a malformed line {line!r}")
        job_id, conclusion, name = parts
        rows.append((job_id, name))
        if conclusion not in PASSED_CONCLUSIONS:
            failed.add(job_id)
    parsed = parse_job_ids("\n".join(i for i, _ in rows))
    if len(parsed) != len(rows):
        raise PolicyError("job listing has an empty job id")
    return [(i, name) for i, (raw, name) in zip(parsed, rows) if raw in failed]


def is_leg_of(name: str, producer: str) -> bool:
    """Whether the job named `name` in a run listing is `producer` or one of
    its matrix legs (`producer (<values>)`). ci/verify-manifest.py proves
    this rule picks exactly a watched producer's contexts out of ci.yml."""
    return name == producer or (name.startswith(producer + " (") and name.endswith(")"))


def parse_job_ids(text: str) -> list[int]:
    """Parse one canonical decimal job id per line; anything else is refused."""
    ids: list[int] = []
    for line in text.splitlines():
        if not line.isascii() or not line.isdigit() or line != str(int(line)) or int(line) == 0:
            raise PolicyError(f"job id listing has a non-id line {line!r}")
        ids.append(int(line))
    if len(ids) != len(set(ids)):
        raise PolicyError("job id listing repeats an id")
    return ids


def bounded_lines(stream: IO[str]) -> Iterable[str]:
    """Yield `stream` as lines of at most MAX_LINE_CHARS characters.

    A longer line is yielded in MAX_LINE_CHARS pieces (every piece is scanned,
    none is dropped), so no single read grows past the cap; more than
    MAX_LOG_CHARS characters in all is a refusal.
    """
    total = 0
    while True:
        piece = stream.readline(MAX_LINE_CHARS)
        if not piece:
            return
        total += len(piece)
        if total > MAX_LOG_CHARS:
            raise PolicyError(f"log exceeds {MAX_LOG_CHARS} characters")
        yield piece


def _gh_lines(args: list[str]) -> Iterable[str]:
    """Stream `gh api` stdout in bounded lines; a non-zero exit is a refusal."""
    with subprocess.Popen(
        ["gh", "api", *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        errors="replace",
    ) as proc:
        if proc.stdout is None:
            raise PolicyError(f"`gh api {args[0]}` has no stdout pipe")
        yield from bounded_lines(proc.stdout)
        try:
            code = proc.wait(timeout=GH_TIMEOUT_S)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            raise PolicyError(f"`gh api {args[0]}` timed out") from exc
    if code != 0:
        raise PolicyError(f"`gh api {args[0]}` exited {code}")


def _gh_text(args: list[str]) -> str:
    proc = subprocess.run(
        ["gh", "api", *args], check=False, capture_output=True, text=True, timeout=GH_TIMEOUT_S
    )
    if proc.returncode != 0:
        raise PolicyError(f"`gh api {args[0]}` exited {proc.returncode}")
    return proc.stdout


def _job_evidence(repo: str, job_id: int, classifier: Classifier = CI_CLASSIFIER) -> Evidence | None:
    log, notes = _job_sources(repo, job_id, classifier)
    if log is None and notes is None:
        return None
    parts = [e for e in (log, notes) if e is not None]
    # A lost runner often leaves no readable log; its annotation alone is the
    # evidence. A veto in either source still vetoes.
    return Evidence(
        frozenset().union(*(e.infra for e in parts)),
        any(e.test_failure for e in parts),
    )


_REPO_RE = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
# A branch name safe to write as a step output and pass as one argv word.
_BRANCH_RE = re.compile(r"[A-Za-z0-9._/][A-Za-z0-9._/-]{0,254}")


@dataclass(frozen=True)
class RunFacts:
    """A run, read once from `GET /repos/{repo}/actions/runs/{id}`."""

    path: str
    event: Event
    run_attempt: int
    head_branch: str
    head_repository_id: int
    repository_id: int


def _get(obj: object, *keys: str) -> object:
    cur = obj
    for k in keys:
        if not isinstance(cur, dict) or k not in cur:
            raise PolicyError(f"run lacks `{'.'.join(keys)}`")
        cur = cur[k]
    return cur


def _pos_int(obj: object, *keys: str) -> int:
    v = _get(obj, *keys)
    if not isinstance(v, int) or isinstance(v, bool) or v < 1:
        raise PolicyError(f"run `{'.'.join(keys)}` is not a positive integer")
    return v


def _text(obj: object, *keys: str) -> str:
    v = _get(obj, *keys)
    if not isinstance(v, str) or not v:
        raise PolicyError(f"run `{'.'.join(keys)}` is not a non-empty string")
    return v


def parse_run(obj: object) -> RunFacts:
    """The run's facts; an absent or malformed field, or an event no `Event`
    names, is a refusal."""
    name = _text(obj, "event")
    try:
        event = Event(name)
    except ValueError as exc:
        raise PolicyError(f"run event {name!r} is not a known event") from exc
    return RunFacts(
        _text(obj, "path"),
        event,
        _pos_int(obj, "run_attempt"),
        _text(obj, "head_branch"),
        _pos_int(obj, "head_repository", "id"),
        _pos_int(obj, "repository", "id"),
    )


def watched_for(path: str) -> Watched | None:
    """The table row whose path is exactly `path`."""
    rows = [w for w in WATCHED if w.path == path]
    return rows[0] if len(rows) == 1 else None


def needs_default_branch(row: Watched) -> bool:
    """Whether `row` recovers only a run of this repository's default branch:
    a dispatch, which builds that branch, and a never-acquired run, whose
    retry exists to give `nightly-green` fresh evidence about it."""
    return row.action is Action.DISPATCH or isinstance(row.proof, UnacquiredProof)


def eligible(facts: RunFacts, row: Watched, default_branch: str | None) -> bool:
    """A first attempt of one of the row's events, never a merge-group run;
    a row that `needs_default_branch` also needs the default branch of this
    repository."""
    if facts.run_attempt != 1 or facts.event is Event.MERGE_GROUP or facts.event not in row.events:
        return False
    if not needs_default_branch(row):
        return True
    return (
        default_branch is not None
        and facts.head_branch == default_branch
        and facts.head_repository_id == facts.repository_id
    )


@dataclass(frozen=True)
class JobRow:
    """One job of an attempt's listing, with each step's (name, conclusion)."""

    id: int
    name: str
    conclusion: str | None
    steps: tuple[tuple[str, str | None], ...]


JOB_STEPS_JQ = ".jobs[] | {id, name, conclusion, steps: [(.steps // [])[] | {name, conclusion}]}"


def parse_job_rows(text: str) -> list[JobRow]:
    """Parse one JSON object per line (`JOB_STEPS_JQ`); anything else is refused."""
    rows: list[JobRow] = []
    for line in text.splitlines():
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError) as exc:
            raise PolicyError(f"job listing has a non-JSON line {line[:200]!r}") from exc
        job_id, name, conclusion, steps = (
            obj.get(k) if isinstance(obj, dict) else None for k in ("id", "name", "conclusion", "steps")
        )
        if not isinstance(job_id, int) or isinstance(job_id, bool) or job_id < 1:
            raise PolicyError("job listing has a malformed job id")
        if not isinstance(name, str) or not name or not (conclusion is None or isinstance(conclusion, str)):
            raise PolicyError(f"job {job_id} has a malformed name or conclusion")
        if not isinstance(steps, list):
            raise PolicyError(f"job {job_id} has no steps list")
        parsed: list[tuple[str, str | None]] = []
        for st in steps:
            sname = st.get("name") if isinstance(st, dict) else None
            sconc = st.get("conclusion") if isinstance(st, dict) else None
            if not isinstance(sname, str) or not (sconc is None or isinstance(sconc, str)):
                raise PolicyError(f"job {job_id} has a malformed step")
            parsed.append((sname, sconc))
        rows.append(JobRow(job_id, name, conclusion, tuple(parsed)))
    if len(rows) != len({r.id for r in rows}):
        raise PolicyError("job listing repeats an id")
    return rows


def sole_failed_job(rows: list[JobRow], sole: SoleFailure) -> int | None:
    """The id of the one failed job, when exactly one job failed, it is
    `sole.job`, and its one unpassed step is `sole.step` concluding `failure`
    (every other step passed). Any other shape proves nothing."""
    failed = [r for r in rows if r.conclusion not in PASSED_CONCLUSIONS]
    if len(failed) != 1 or failed[0].name != sole.job:
        return None
    unpassed = [st for st in failed[0].steps if st[1] not in PASSED_CONCLUSIONS]
    if unpassed != [(sole.step, "failure")]:
        return None
    return failed[0].id


@dataclass(frozen=True)
class Decision:
    """The verdict: an action and, for a dispatch, what to dispatch where.
    `action is None` is no recovery."""

    action: Action | None
    workflow: str = ""
    default_branch: str = ""


NO_ACTION = Decision(None)


def render(decision: Decision) -> str:
    """The step-output lines for a decision; the one place a verdict becomes text."""
    match decision.action:
        case None:
            return "action=none"
        case Action.RERUN_FAILED:
            return f"action={Action.RERUN_FAILED.value}"
        case Action.DISPATCH:
            return (
                f"action={Action.DISPATCH.value}\n"
                f"workflow={decision.workflow}\n"
                f"default_branch={decision.default_branch}"
            )


def decide_run(
    facts: RunFacts,
    default_branch: str | None,
    failed_ids: Callable[[], list[int]],
    job_rows: Callable[[], list[JobRow]],
    evidence: Callable[[int, Classifier], Evidence | None],
    unacquired: Callable[[], bool],
) -> Decision:
    """The decision for one run: its row by path, its eligibility, then the
    row's proof (the failure's shape and the evidence of every failed job, or
    `unacquired`'s proof that no failed job was ever picked up)."""
    row = watched_for(facts.path)
    if row is None or not eligible(facts, row, default_branch):
        return NO_ACTION
    match row.proof:
        case LogProof():
            if not log_proven(row.proof, failed_ids, job_rows, evidence):
                return NO_ACTION
        case UnacquiredProof():
            if not unacquired():
                return NO_ACTION
    match row.action:
        case Action.RERUN_FAILED:
            return Decision(Action.RERUN_FAILED)
        case Action.DISPATCH:
            if default_branch is None:
                return NO_ACTION
            return Decision(Action.DISPATCH, row.file, default_branch)


def log_proven(
    proof: LogProof,
    failed_ids: Callable[[], list[int]],
    job_rows: Callable[[], list[JobRow]],
    evidence: Callable[[int, Classifier], Evidence | None],
) -> bool:
    """Whether the failure has `proof`'s shape and every failed job's evidence is infra-only."""
    classifier = Classifier.of(proof.signatures, proof.vetoes)
    if proof.sole_failure is None:
        ids = failed_ids()
    else:
        sole = sole_failed_job(job_rows(), proof.sole_failure)
        ids = [] if sole is None else [sole]
    return bool(ids) and len(ids) <= MAX_FAILED_JOBS and decide([evidence(j, classifier) for j in ids])


def _nightly_green() -> ModuleType:
    """`nightly_green`, imported on first use: only an `UnacquiredProof` row needs it,
    and the merge-group watchers' checkout carries this module alone."""
    if HERE not in sys.path:
        sys.path.insert(0, HERE)
    import nightly_green  # noqa: PLC0415

    return nightly_green


def unacquired_only(jobs: list[dict], annotations: Callable[[int], object]) -> bool:
    """Whether some job of `jobs` failed and every failed one is proven never acquired.

    A job concluding a `PASSED_CONCLUSIONS` value needs no proof; every other
    one must be `nightly_green.NotAcquired` under `nightly_green.acquisition`,
    whose annotation listing `annotations(job_id)` reads (`None` when
    unreadable, which proves nothing). One failed job without that proof — a
    real red, another failure annotation, a mixed set — is no recovery.
    """
    ng = _nightly_green()
    failed = [job for job in jobs if not isinstance(job, dict) or job.get("conclusion") not in PASSED_CONCLUSIONS]
    if not failed or len(failed) > MAX_FAILED_JOBS:
        return False
    return ng.only_unacquired(failed, lambda job: ng.acquisition(job, annotations(job["id"])))


JOB_DOCS_JQ = ".jobs[] | {id, status, conclusion, runner_id, runner_name, steps}"


def parse_job_docs(text: str) -> list[dict]:
    """Parse one JSON job document per line (`JOB_DOCS_JQ`); anything else is refused."""
    docs: list[dict] = []
    for line in text.splitlines():
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError) as exc:
            raise PolicyError(f"job listing has a non-JSON line {line[:200]!r}") from exc
        job_id = obj.get("id") if isinstance(obj, dict) else None
        if not isinstance(obj, dict) or not isinstance(job_id, int) or isinstance(job_id, bool) or job_id < 1:
            raise PolicyError("job listing has a malformed job document")
        docs.append(obj)
    if len(docs) != len({d["id"] for d in docs}):
        raise PolicyError("job listing repeats an id")
    return docs


def _annotations(repo: str, job_id: int) -> object:
    """One check run's annotation listing, or None when unreadable."""
    try:
        return _gh_json([_nightly_green().annotations_path(repo, job_id)])
    except (PolicyError, OSError, subprocess.SubprocessError):
        return None


def _gh_json(args: list[str]) -> object:
    try:
        return json.loads(_gh_text(args))
    except (ValueError, RecursionError) as exc:
        raise PolicyError(f"`gh api {args[0]}` did not answer JSON") from exc


def _default_branch(repo: str) -> str:
    branch = _get(_gh_json([f"repos/{repo}"]), "default_branch")
    if not isinstance(branch, str) or not _BRANCH_RE.fullmatch(branch):
        raise PolicyError("repository default_branch is not a plain branch name")
    return branch


def run_decide(repo: str, run_id: str) -> Decision:
    if not _REPO_RE.fullmatch(repo):
        raise PolicyError(f"REPO {repo!r} is not owner/name")
    if not run_id.isascii() or not run_id.isdigit():
        raise PolicyError(f"RUN_ID {run_id!r} is not a decimal id")
    facts = parse_run(_gh_json([f"repos/{repo}/actions/runs/{run_id}"]))
    row = watched_for(facts.path)
    if row is None:
        return NO_ACTION
    default_branch = _default_branch(repo) if needs_default_branch(row) else None
    jobs = f"repos/{repo}/actions/runs/{run_id}/attempts/1/jobs"
    return decide_run(
        facts,
        default_branch,
        lambda: failed_job_ids(_gh_text([jobs, "--paginate", "--jq", JOBS_JQ])),
        lambda: parse_job_rows(_gh_text([jobs, "--paginate", "--jq", JOB_STEPS_JQ])),
        lambda j, c: _job_evidence(repo, j, c),
        lambda: unacquired_only(
            parse_job_docs(_gh_text([jobs, "--paginate", "--jq", JOB_DOCS_JQ])), lambda j: _annotations(repo, j)
        ),
    )


def _job_sources(
    repo: str, job_id: int, classifier: Classifier = CI_CLASSIFIER
) -> tuple[Evidence | None, Evidence | None]:
    """The scanned log and annotations of one job, each None when unreadable."""
    try:
        log = scan(_gh_lines([f"repos/{repo}/actions/jobs/{job_id}/logs"]), classifier)
    except (PolicyError, OSError, subprocess.SubprocessError):
        log = None
    try:
        notes = scan(
            _gh_lines([f"repos/{repo}/check-runs/{job_id}/annotations", "--paginate", "--jq", ".[].message"]),
            classifier,
        )
    except (PolicyError, OSError, subprocess.SubprocessError):
        notes = None
    return log, notes


def decide_cancel(
    failed: list[tuple[int, str]],
    producer: str,
    sources: Callable[[int], tuple[Evidence | None, Evidence | None]],
) -> bool:
    """Cancel iff some failed leg of `producer` is a proven test red.

    `failed` is (id, name) of every failed job in the run; `sources(id)`
    returns that job's (log, annotations) evidence. More failed legs than
    MAX_FAILED_JOBS proves nothing.
    """
    legs = [j for j, name in failed if is_leg_of(name, producer)]
    if not legs or len(legs) > MAX_FAILED_JOBS:
        return False
    return any(proven_test_red(*sources(j)) for j in legs)


def run_cancel_decision(repo: str, run_id: str, attempt: str, producer: str) -> bool:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
        raise PolicyError(f"REPO {repo!r} is not owner/name")
    for what, value in (("RUN_ID", run_id), ("RUN_ATTEMPT", attempt)):
        if not value.isascii() or not value.isdigit():
            raise PolicyError(f"{what} {value!r} is not a decimal id")
    if not producer or producer != producer.strip() or "${{" in producer or not producer.isprintable():
        raise PolicyError(f"PRODUCER {producer!r} is not a job name")
    # Every page of the attempt's listing, unfiltered: a job a server-side
    # filter dropped could never be proven, so nothing is filtered there.
    listing = _gh_text(
        [f"repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs", "--paginate", "--jq", JOB_ROWS_JQ]
    )
    return decide_cancel(failed_jobs_named(listing), producer, lambda j: _job_sources(repo, j))


def signature_errors(signatures: tuple[tuple[str, str], ...], markers: tuple[str, ...]) -> list[str]:
    """Return why the signature/marker tables could fail open, or []."""
    errors: list[str] = []
    probes = (
        "",
        " ",
        "error",
        "FAIL",
        "test failed",
        "error: could not compile `ipe`",
        "Fetching artifact metadata failed. Is githubstatus.com reporting issues",
    )
    for where, table in (("signature", [p for _, p in signatures]), ("marker", list(markers))):
        if not table:
            errors.append(f"the {where} table is empty")
        if len(table) != len(set(table)):
            errors.append(f"the {where} table repeats a pattern")
        for pat in table:
            if not isinstance(pat, str) or not pat or pat != pat.strip():
                errors.append(f"{where} pattern {pat!r} is empty or padded")
                continue
            try:
                rx = re.compile(pat)
            except re.error as exc:
                errors.append(f"{where} pattern {pat!r} does not compile: {exc}")
                continue
            if pat.count(".*") > 1:
                errors.append(f"{where} pattern {pat!r} has more than one wildcard")
            if where == "signature" and any(rx.search(p) for p in probes):
                errors.append(f"signature {pat!r} matches generic failure text")
    for sid, _ in signatures:
        if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", sid or ""):
            errors.append(f"signature id {sid!r} is not kebab-case")
    for _, pat in signatures:
        for veto in markers:
            if isinstance(pat, str) and isinstance(veto, str) and pat and veto and (pat in veto or veto in pat):
                errors.append(f"signature {pat!r} and veto {veto!r} overlap; a veto must stay distinguishable")
    return errors


def table_errors(table: tuple[Watched, ...] = WATCHED) -> list[str]:
    """Return why the watched table could recover a run it must not, or []."""
    errors: list[str] = []
    paths = [w.path for w in table]
    if not table:
        errors.append("the watched table is empty")
    if len(paths) != len(set(paths)):
        errors.append("the watched table repeats a path")
    for w in table:
        if not re.fullmatch(r"\.github/workflows/[a-z0-9][a-z0-9-]*\.yml", w.path):
            errors.append(f"watched path {w.path!r} is not a .github/workflows/*.yml file")
        if not w.events:
            errors.append(f"{w.path}: no eligible event")
        if Event.MERGE_GROUP in w.events:
            errors.append(f"{w.path}: a merge-group run is never recovered")
        match w.proof:
            case LogProof():
                errors += [f"{w.path}: {e}" for e in signature_errors(w.proof.signatures, w.proof.vetoes)]
            case UnacquiredProof():
                if w.action is not Action.RERUN_FAILED:
                    errors.append(f"{w.path}: a never-acquired run recovers only by re-running its own failed jobs")
        match w.action:
            case Action.RERUN_FAILED:
                pass
            case Action.DISPATCH:
                if Event.WORKFLOW_DISPATCH in w.events:
                    errors.append(f"{w.path}: a dispatch row admitting `workflow_dispatch` would recover its own recovery")
                if not isinstance(w.proof, LogProof) or w.proof.sole_failure is None:
                    errors.append(f"{w.path}: a dispatch row names no sole failed step")
    return errors


def proven_marker_errors(
    proven: tuple[tuple[str, str], ...], markers: tuple[str, ...]
) -> list[str]:
    """Return why the proven-test-red table could cancel on a red the rerun
    policy would retry, or on generic failure text, or []."""
    errors: list[str] = []
    if not proven:
        errors.append("the proven-test-red table is empty")
    patterns = [p for p, _ in proven]
    if len(patterns) != len(set(patterns)):
        errors.append("the proven-test-red table repeats a pattern")
    probes = ("", " ", "error", "FAIL", "test failed", "error: test run failed",
              "     TIMEOUT [ 900.001s] x", "     SIGSEGV [   0.4s] x", "  LEAK-FAIL [   1.0s] x")
    vetoes = [re.compile(m) for m in markers]
    for pat, sample in proven:
        try:
            rx = re.compile(pat)
        except re.error as exc:
            errors.append(f"proven-test-red pattern {pat!r} does not compile: {exc}")
            continue
        if ".*" in pat:
            errors.append(f"proven-test-red pattern {pat!r} has a wildcard")
        if not rx.search(sample):
            errors.append(f"proven-test-red pattern {pat!r} does not match its sample {sample!r}")
        if not any(v.search(sample) for v in vetoes):
            errors.append(f"proven-test-red sample {sample!r} matches no veto marker; the rerun policy would retry it")
        for probe in probes:
            if rx.search(probe):
                errors.append(f"proven-test-red pattern {pat!r} matches crash or generic text {probe!r}")
    return errors


# A bare, quoted, dotted, or inline-table `retries` key. Only a whole-line
# comment is skipped: a `#` inside a string must not hide a key after it.
_RETRY_TOML = re.compile(r"""(?:^|[\s{,.])["']?retries["']?\s*=""")
_RETRY_WORKFLOW = re.compile(r"--retries\b|NEXTEST_RETRIES|--flaky-result\b|NEXTEST_FLAKY_RESULT")


def retry_errors(root: str = REPO_ROOT) -> list[str]:
    """Return every place a test retry is configured, or []."""
    errors: list[str] = []
    try:
        with open(os.path.join(root, ".config", "nextest.toml"), encoding="utf-8") as fh:
            for n, line in enumerate(fh, start=1):
                if not line.lstrip().startswith("#") and _RETRY_TOML.search(line):
                    errors.append(f".config/nextest.toml:{n}: sets `retries`; a flaky test must fail, not retry")
    except OSError as exc:
        errors.append(f".config/nextest.toml is unreadable: {exc}")
    for rel in RETRY_SCAN_DIRS:
        base = os.path.join(root, rel)
        if not os.path.isdir(base):
            errors.append(f"{rel} is missing")
            continue
        for dirpath, _, files in os.walk(base):
            for name in sorted(files):
                if not name.endswith((".yml", ".yaml")):
                    continue
                path = os.path.join(dirpath, name)
                with open(path, encoding="utf-8") as fh:
                    for n, line in enumerate(fh, start=1):
                        if _RETRY_WORKFLOW.search(line):
                            errors.append(f"{os.path.relpath(path, root)}:{n}: sets a nextest retry")
    return errors


DECIDE_INVOCATION = "python3 .github/ci/rerun_policy.py --decide"
DECIDE_ENV = {
    "GH_TOKEN": "${{ secrets.PROMOTE_TOKEN || secrets.GITHUB_TOKEN }}",
    "REPO": "${{ github.repository }}",
    "RUN_ID": "${{ github.event.workflow_run.id }}",
}


@dataclass(frozen=True)
class ActingStep:
    """The one step that carries out an action: its gate, its command, and
    the exact env it reads. Every value comes from the decide step's outputs
    or the repository, never from the triggering event's display fields."""

    verb: str
    command: str
    env: dict[str, str]

    def gate(self, action: Action) -> str:
        return f"steps.gate.outputs.action == '{action.value}'"


def acting_step(action: Action) -> ActingStep:
    match action:
        case Action.RERUN_FAILED:
            return ActingStep("gh run rerun", 'gh run rerun --failed "$RUN_ID" --repo "$REPO"', DECIDE_ENV)
        case Action.DISPATCH:
            return ActingStep(
                "gh workflow run",
                'gh workflow run "$WORKFLOW_FILE" --ref "$DEFAULT_BRANCH" --repo "$REPO"',
                {
                    "GH_TOKEN": DECIDE_ENV["GH_TOKEN"],
                    "REPO": DECIDE_ENV["REPO"],
                    "WORKFLOW_FILE": "${{ steps.gate.outputs.workflow }}",
                    "DEFAULT_BRANCH": "${{ steps.gate.outputs.default_branch }}",
                },
            )


CHECKOUT_ACTION = "actions/checkout@"
# The checkout is pinned to a commit and materialises only the policy module
# from the default branch: a `ref:`/`repository:` override would run a fork's
# policy with the write token.
_CHECKOUT_USES_RE = re.compile(r"actions/checkout@[0-9a-f]{40}")
# The policy module and the module whose acquisition parse an `UnacquiredProof` row shares.
CHECKOUT_FILES = (".github/ci/rerun_policy.py", ".github/ci/nightly_green.py")
CHECKOUT_WITH = {
    "persist-credentials": False,
    "sparse-checkout": "".join(f + "\n" for f in CHECKOUT_FILES),
    "sparse-checkout-cone-mode": False,
}
# The job's whole shape is closed: no workflow/job `env:` (`BASH_ENV` runs a
# file before every shell), no `defaults:`/`shell:` (a custom shell is an
# arbitrary command), no `container:`/`services:`, no widened token, no
# self-hosted runner, no second job.
WORKFLOW_KEYS = frozenset({"name", "on", True, "permissions", "concurrency", "jobs"})
WORKFLOW_PERMISSIONS = {"actions": "write", "checks": "read", "contents": "read"}
JOB_KEYS = frozenset({"runs-on", "timeout-minutes", "if", "steps"})
JOB_RUNNER = "ubuntu-latest"
# The job's own eligibility gate, a second boundary in front of the decide
# step's run-level refusals.
JOB_IF = (
    "github.event.workflow_run.conclusion == 'failure' && "
    "github.event.workflow_run.run_attempt == 1 && "
    "github.event.workflow_run.event != 'merge_group'"
)
CHECKOUT_KEYS = frozenset({"uses", "with"})
DECIDE_KEYS = frozenset({"name", "id", "env", "run"})
ACTING_KEYS = frozenset({"name", "if", "env", "run"})
# Besides its one command, an acting step may only set strict mode or print a
# line: an `echo` of a double-quoted string expanding only plain `$NAME`
# variables, with no command substitution, redirection, or second command.
_ACTING_LINE_RE = re.compile(r'set -euo pipefail|echo "[^"`$\\;|&<>]*(?:\$[A-Z_]+[^"`$\\;|&<>]*)*"')
_ECHO_VAR_RE = re.compile(r"\$([A-Z_]+)")


def _shell_lines(run: str) -> list[str] | None:
    """The non-blank lines bash reads from `run`, or None when `run` holds a
    character that splits or trims a line for Python but not for bash (a
    control, a Unicode line or space separator, a tab)."""
    if not all(c == "\n" or c.isprintable() for c in run):
        return None
    return [ln.strip(" ") for ln in run.split("\n") if ln.strip(" ")]


def _exact(got: object, want: object) -> bool:
    """`got == want` with every type equal too: Python's `0 == False` and
    `1 == True` would admit a YAML spelling GitHub reads as other text."""
    if type(got) is not type(want):
        return False
    if isinstance(want, dict):
        return {(type(k), k) for k in got} == {(type(k), k) for k in want} and all(
            _exact(got[k], want[k]) for k in want
        )
    if isinstance(want, list):
        return len(got) == len(want) and all(_exact(g, w) for g, w in zip(got, want, strict=True))
    return got == want


def _keys_errors(where: str, node: dict, allowed: frozenset) -> list[str]:
    # A key is text, or the boolean PyYAML reads the bare `on` as; an
    # integer `1:` hashes and compares equal to `True` but is not `on`.
    extra = sorted(repr(k) for k in node if type(k) not in (str, bool) or k not in allowed)
    return [f"{where} sets {', '.join(extra)}; only {sorted(map(str, allowed))} are allowed"] if extra else []


def structure_errors(workflow: dict) -> list[str]:
    """The write-token workflow's closed shape: one GitHub-hosted job of
    checkout, decide, then one acting step per action, each with only its
    own keys."""
    errors = _keys_errors("rerun-failed-once.yml", workflow, WORKFLOW_KEYS)
    if not _exact(workflow.get("permissions"), WORKFLOW_PERMISSIONS):
        errors.append(f"rerun-failed-once.yml `permissions:` must be exactly {WORKFLOW_PERMISSIONS}")
    on = _triggers(workflow)
    wr = on.get("workflow_run") if isinstance(on, dict) else None
    if not isinstance(on, dict) or set(on) != {"workflow_run"} or not isinstance(wr, dict):
        errors.append("rerun-failed-once.yml must trigger on `workflow_run` alone")
    elif set(wr) - {"workflows", "types"} or not _exact(wr.get("types"), ["completed"]):
        errors.append("rerun-failed-once.yml `on.workflow_run` must be exactly `workflows` and `types: [completed]`")
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict) or len(jobs) != 1:
        return errors + ["rerun-failed-once.yml must hold exactly one job"]
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            return errors + [f"job {job_id!r} is not a mapping"]
        errors += _keys_errors(f"job {job_id!r}", job, JOB_KEYS)
        if not _exact(job.get("runs-on"), JOB_RUNNER):
            errors.append(f"job {job_id!r} must run on `{JOB_RUNNER}`")
        if not isinstance(job.get("if"), str) or _strip_expr(job["if"]) != JOB_IF:
            errors.append(f"job {job_id!r} `if:` must be exactly `{JOB_IF}`")
        steps = job.get("steps")
        if not isinstance(steps, list) or len(steps) != 2 + len(Action):
            errors.append(f"job {job_id!r} must hold exactly the checkout, the decide step, and one step per action")
            continue
        if not all(isinstance(st, dict) for st in steps):
            continue
        checkout, decide, *acts = steps
        errors += _keys_errors(f"job {job_id!r} checkout step", checkout, CHECKOUT_KEYS)
        if not isinstance(checkout.get("uses"), str) or not _CHECKOUT_USES_RE.fullmatch(checkout["uses"]):
            errors.append(f"job {job_id!r} step 1 must be `actions/checkout` pinned to a commit")
        if not _exact(checkout.get("with"), CHECKOUT_WITH):
            errors.append(f"job {job_id!r} checkout `with:` must be exactly {CHECKOUT_WITH}")
        errors += _keys_errors(f"job {job_id!r} decide step", decide, DECIDE_KEYS)
        decide_run = decide.get("run")
        if not isinstance(decide_run, str) or decide_run.strip() != DECIDE_INVOCATION:
            errors.append(f"job {job_id!r} step 2 must be the decide step")
        for action, step in zip(Action, acts, strict=True):
            want = acting_step(action)
            errors += _keys_errors(f"the `{want.verb}` step", step, ACTING_KEYS)
            if not isinstance(step.get("run"), str) or want.command not in step["run"]:
                errors.append(f"job {job_id!r} must run `{want.verb}` in its acting step for {action.value!r}, in table order")
        for st in (decide, *acts):
            if "name" in st and not isinstance(st["name"], str):
                errors.append(f"job {job_id!r} has a step whose `name:` is not text")
    return errors


def _strip_expr(text: str) -> str:
    text = text.strip()
    if text.startswith("${{") and text.endswith("}}"):
        return text[3:-2].strip()
    return text


def wiring_errors(workflow: dict) -> list[str]:
    """Return why rerun-failed-once.yml could act without its exact verdict, or []."""
    jobs = workflow.get("jobs") if isinstance(workflow, dict) else None
    if not isinstance(jobs, dict) or not jobs:
        return ["rerun-failed-once.yml has no jobs"]
    errors: list[str] = structure_errors(workflow)
    decide_steps: list[dict] = []
    acting: dict[Action, list[dict]] = {a: [] for a in Action}
    for job_id, job in jobs.items():
        steps = job.get("steps") if isinstance(job, dict) else None
        if not isinstance(steps, list):
            errors.append(f"job {job_id!r} has no steps list")
            continue
        for n, step in enumerate(steps, start=1):
            if not isinstance(step, dict):
                errors.append(f"job {job_id!r} step {n} is not a mapping")
                continue
            run = step.get("run")
            uses = step.get("uses")
            # The job holds a write token: its steps are a closed set (the
            # checkout, the decide step, one step per action), so no other
            # step reaches the write API by a spelling the verbs miss.
            if not isinstance(run, str):
                if run is not None or not isinstance(uses, str) or not uses.startswith(CHECKOUT_ACTION):
                    errors.append(f"job {job_id!r} step {n} is neither a run step nor the `actions/checkout` step")
                continue
            if uses is not None:
                errors.append(f"job {job_id!r} step {n} sets both `run` and `uses`")
            if "${{" in run:
                errors.append(f"job {job_id!r} step {n} interpolates an expression into its shell; pass it through `env:`")
            if _shell_lines(run) is None:
                errors.append(f"job {job_id!r} step {n} holds a control, tab, or Unicode separator in its shell")
            hits = [a for a in Action if acting_step(a).verb in run]
            if DECIDE_INVOCATION in run:
                decide_steps.append(step)
                if hits:
                    errors.append(f"job {job_id!r} step {n} both decides and acts")
            elif not hits:
                errors.append(f"job {job_id!r} step {n} is neither the decide step nor an acting step")
            for action in hits:
                acting[action].append(step)
    if len(decide_steps) != 1:
        errors.append(f"exactly one step must run `{DECIDE_INVOCATION}`, found {len(decide_steps)}")
    elif decide_steps[0].get("id") != "gate":
        errors.append("the decide step must have `id: gate`")
    else:
        gate = decide_steps[0]
        if gate.get("run", "").strip() != DECIDE_INVOCATION:
            errors.append(f"the decide step must run only `{DECIDE_INVOCATION}`, got {gate.get('run')!r}")
        if gate.get("env") != DECIDE_ENV:
            errors.append(f"the decide step's env must be exactly {DECIDE_ENV}")
        for key in ("if", "continue-on-error"):
            if key in gate:
                errors.append(f"the decide step must not set `{key}`")
    for action, steps in acting.items():
        want = acting_step(action)
        if len(steps) != 1:
            errors.append(f"exactly one step may run `{want.verb}`, found {len(steps)}")
            continue
        step = steps[0]
        cond = step.get("if")
        if not isinstance(cond, str) or _strip_expr(cond) != want.gate(action):
            errors.append(f"the `{want.verb}` step's `if:` must be exactly `{want.gate(action)}`, got {cond!r}")
        if "continue-on-error" in step:
            errors.append(f"the `{want.verb}` step must not set `continue-on-error`")
        if step.get("env") != want.env:
            errors.append(f"the `{want.verb}` step's env must be exactly {want.env}")
        body = _shell_lines(step.get("run", "")) or []
        lines = [ln for ln in body if want.verb in ln]
        if lines != [want.command]:
            errors.append(f"the `{want.verb}` step must run exactly `{want.command}`, got {lines!r}")
        # An echo names only the step's non-secret env and never opens a
        # workflow command on stdout (`::cmd::` or the runner's legacy
        # `##[cmd]` form).
        printable = set(want.env) - {"GH_TOKEN"}
        for ln in body:
            if ln == want.command:
                continue
            if not _ACTING_LINE_RE.fullmatch(ln) or "::" in ln or "##[" in ln or not set(_ECHO_VAR_RE.findall(ln)) <= printable:
                errors.append(
                    f"the `{want.verb}` step may add only `set -euo pipefail` or a plain `echo` of its non-secret env, got {ln!r}"
                )
    return errors


def _triggers(doc: object) -> object:
    """A workflow's `on:` mapping (PyYAML reads the bare key `on` as `True`)."""
    if not isinstance(doc, dict):
        return None
    return doc.get(True, doc.get("on"))


def trigger_errors(rerun_workflow: dict, watched_docs: dict[str, object]) -> list[str]:
    """The trigger's `workflow_run.workflows` must name exactly the watched
    workflows, each by the `name:` of the file at its table path."""
    on = _triggers(rerun_workflow)
    wr = on.get("workflow_run") if isinstance(on, dict) else None
    listed = wr.get("workflows") if isinstance(wr, dict) else None
    if not isinstance(listed, list) or not all(isinstance(n, str) for n in listed):
        return ["rerun-failed-once.yml's `on.workflow_run.workflows` is not a list of names"]
    errors: list[str] = []
    names: list[str] = []
    for w in WATCHED:
        doc = watched_docs.get(w.path)
        name = doc.get("name") if isinstance(doc, dict) else None
        if not isinstance(name, str) or not name:
            errors.append(f"{w.path} has no `name:`; the trigger cannot key on it")
            continue
        names.append(name)
    if len(listed) != len(set(listed)) or set(listed) != set(names):
        errors.append(f"`on.workflow_run.workflows` must equal the watched names {sorted(names)}, got {listed!r}")
    return errors


PAGES_ACTIONS = ("actions/upload-pages-artifact@", "actions/deploy-pages@")


def dispatch_target_errors(row: Watched, doc: object) -> list[str]:
    """A dispatch target is latest-wins and its failure shape means what it says."""
    where = row.path
    errors: list[str] = []
    if not isinstance(doc, dict):
        return [f"{where} is not a workflow mapping"]
    on = _triggers(doc)
    if not isinstance(on, dict) or "workflow_dispatch" not in on:
        errors.append(f"{where} does not declare `workflow_dispatch`; a recovery cannot dispatch it")
    conc = doc.get("concurrency")
    group = conc.get("group") if isinstance(conc, dict) else None
    if not isinstance(group, str) or not group or "${{" in group:
        errors.append(f"{where}: `concurrency.group` must be one literal, so the newest run wins")
    if not isinstance(conc, dict) or conc.get("cancel-in-progress") is not False:
        errors.append(f"{where}: `concurrency.cancel-in-progress` must be literal false")
    sole = row.proof.sole_failure if isinstance(row.proof, LogProof) else None
    if sole is None:
        return errors + [f"{where}: a dispatch row names no sole failed step"]
    jobs = doc.get("jobs")
    job = jobs.get(sole.job) if isinstance(jobs, dict) else None
    steps = job.get("steps") if isinstance(job, dict) else None
    if not isinstance(steps, list):
        return errors + [f"{where}: job {sole.job!r} has no steps list"]
    for key in ("if", "continue-on-error"):
        if key in job:
            errors.append(f"{where}: job {sole.job!r} must not set `{key}`")
    named = [st for st in steps if isinstance(st, dict) and st.get("name") == sole.step]
    if len(named) != 1:
        errors.append(f"{where}: job {sole.job!r} must hold exactly one step named {sole.step!r}")
    for prefix in PAGES_ACTIONS:
        users = [st for st in steps if isinstance(st, dict) and str(st.get("uses", "")).startswith(prefix)]
        if len(users) != 1:
            errors.append(f"{where}: job {sole.job!r} must use {prefix.rstrip('@')} exactly once")
        for st in users:
            with_ = st.get("with")
            for key in ("name", "artifact_name"):
                if isinstance(with_, dict) and key in with_:
                    errors.append(f"{where}: {prefix.rstrip('@')} must not override `{key}`")
            for key in ("if", "continue-on-error"):
                if key in st:
                    errors.append(f"{where}: {prefix.rstrip('@')} must not set `{key}`")
    if len(named) == 1 and not str(named[0].get("uses", "")).startswith(PAGES_ACTIONS[1]):
        errors.append(f"{where}: step {sole.step!r} must be the deploy-pages step")
    return errors


def lint(root: str = REPO_ROOT) -> int:
    sys.path.insert(0, HERE)
    import strict_yaml  # noqa: PLC0415  # PyYAML-backed; only `lint` needs it

    errors = (
        table_errors()
        + proven_marker_errors(PROVEN_TEST_RED_MARKERS, TEST_FAILURE_MARKERS)
        + retry_errors(root)
    )
    if any(isinstance(w.proof, UnacquiredProof) for w in WATCHED):
        try:
            _nightly_green()
        except Exception as exc:  # noqa: BLE001  # any import failure is a refusal
            errors.append(f"nightly_green.py, which an unacquired-run proof shares, does not import: {exc}")
    docs: dict[str, object] = {}
    for w in WATCHED:
        try:
            with open(os.path.join(root, w.path), encoding="utf-8") as fh:
                docs[w.path] = strict_yaml.safe_load(fh)
        except Exception as exc:  # noqa: BLE001  # any read or parse failure is a refusal
            errors.append(f"{w.path} is unreadable: {exc}")
    for w in WATCHED:
        match w.action:
            case Action.RERUN_FAILED:
                pass
            case Action.DISPATCH:
                if w.path in docs:
                    errors += dispatch_target_errors(w, docs[w.path])
    path = os.path.join(root, ".github", "workflows", "rerun-failed-once.yml")
    try:
        with open(path, encoding="utf-8") as fh:
            rerun_doc = strict_yaml.safe_load(fh)
        errors += wiring_errors(rerun_doc) + trigger_errors(rerun_doc, docs)
    except Exception as exc:  # noqa: BLE001  # any read or parse failure is a refusal
        errors.append(f"rerun-failed-once.yml is unreadable: {exc}")
    for err in errors:
        print(f"rerun policy: {err}", file=sys.stderr)
    if errors:
        return 1
    print(
        f"rerun policy: {len(WATCHED)} watched workflows, no test retries, "
        "each recovery gated on its exact action word."
    )
    return 0


def write_output(path: str, line: str) -> int:
    """Append `line` to the step-output file; no file or a failed write is exit 1."""
    if not path:
        print("rerun policy: GITHUB_OUTPUT is unset — no verdict, so no action", file=sys.stderr)
        return 1
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError as exc:
        print(f"rerun policy: GITHUB_OUTPUT is unwritable: {exc} — no verdict, so no action", file=sys.stderr)
        return 1
    return 0


def main(argv: list[str]) -> int:
    if argv == ["--decide"]:
        run_id = os.environ.get("RUN_ID", "")
        try:
            decision = run_decide(os.environ.get("REPO", ""), run_id)
        except (PolicyError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            print(f"rerun policy: {exc} — no recovery", file=sys.stderr)
            decision = NO_ACTION
        out = render(decision)
        print(f"rerun policy: run {run_id!r} verdict: {out.splitlines()[0]}")
        return write_output(os.environ.get("GITHUB_OUTPUT", ""), out)
    if argv == ["--proven-test-red"]:
        run_id = os.environ.get("RUN_ID", "")
        producer = os.environ.get("PRODUCER", "")
        try:
            verdict = run_cancel_decision(
                os.environ.get("REPO", ""), run_id, os.environ.get("RUN_ATTEMPT", ""), producer
            )
        except (PolicyError, OSError, subprocess.SubprocessError, json.JSONDecodeError) as exc:
            print(f"rerun policy: {exc} — no cancel", file=sys.stderr)
            verdict = False
        word = "true" if verdict else "false"
        print(f"rerun policy: run {run_id!r} job {producer!r} proven test red: {word}")
        return write_output(os.environ.get("GITHUB_OUTPUT", ""), f"cancel={word}")
    if argv == ["--lint"]:
        return lint()
    print("usage: rerun_policy.py --decide | --proven-test-red | --lint", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
