#!/usr/bin/env python3
"""Refusal proofs for `nightly_green.py`, the nightly-green gate SSOT.

Every way the gate must stay red (a red, cancelled, running, stale, future,
missing, or mis-scoped nightly; a malformed listing, event, or queue ref; an
unreadable API) and every way its wiring could be weakened into a pass gets its
own test, per PRINCIPLES.md "Prove the refusals". Pure stdlib `unittest`.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import dataclasses
import importlib.util
import io
import itertools
import os
import subprocess
import sys
import tempfile
import unittest
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))

_spec = importlib.util.spec_from_file_location("nightly_green", os.path.join(HERE, "nightly_green.py"))
assert _spec is not None and _spec.loader is not None
ng = importlib.util.module_from_spec(_spec)
sys.modules["nightly_green"] = ng
_spec.loader.exec_module(ng)

NOW = datetime(2026, 9, 29, 12, 0, 0, tzinfo=timezone.utc)
SHA = "a" * 40
OTHER = "b" * 40
REPO = "ipe-lang/compiler"
MAIN_TIP = "c" * 40
GROUP_HEAD = "d" * 40


def _table_source(producers: tuple[ng.Producer, ...]) -> str:
    """Render `producers` as main's copy of `nightly_green.py` spells its table."""

    def names(values: frozenset[str]) -> str:
        return f"frozenset({{{', '.join(repr(v) for v in sorted(values))}}})" if values else "frozenset()"

    entries = "".join(
        f"    Producer(workflow={p.workflow!r}, events={p.events!r}, recovery={p.recovery!r}, "
        f"gates={names(p.gates)}, non_blocking={names(p.non_blocking)}),\n"
        for p in producers
    )
    return f"PRODUCERS: tuple[Producer, ...] = (\n{entries})\n"


def _contents(source: str) -> dict:
    """The contents API document of `nightly_green.py` holding `source`, base64 wrapped at 60 columns as GitHub does."""
    packed = base64.b64encode(source.encode()).decode()
    wrapped = "\n".join(packed[i : i + 60] for i in range(0, len(packed), 60))
    return {"type": "file", "path": ng.SELF_PATH, "encoding": "base64", "content": wrapped}


def _stamp(delta: timedelta) -> str:
    return (NOW - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def _run(**over: object) -> dict:
    run = {
        "id": 1,
        "event": "workflow_dispatch",
        "path": ".github/workflows/ci.yml",
        "status": "completed",
        "conclusion": "success",
        "run_attempt": 1,
        "head_branch": "main",
        "head_sha": OTHER,
        "created_at": _stamp(timedelta(hours=8)),
        "head_repository": {"full_name": REPO},
    }
    run.update(over)
    return run


def _unattempted(**over: object) -> dict:
    """A run copy that names no attempt at all."""
    run = _run(**over)
    del run["run_attempt"]
    return run


def _listing(*runs: dict) -> dict:
    return {"total_count": len(runs), "workflow_runs": list(runs)}


def _producer(workflow: str) -> ng.Producer:
    (found,) = [p for p in ng.PRODUCERS if p.workflow == workflow]
    return found


CI = _producer("ci.yml")
SANDBOX = _producer("admission-sandbox.yml")
STATIC = _producer("static.yml")
RULESET = _producer("ruleset-admin-read.yml")


def _prun(producer: ng.Producer, **over: object) -> dict:
    """A green main nightly of `producer`, id 900 + its position in `PRODUCERS`."""
    run = _run(
        id=over["id"] if "id" in over else 900 + ng.PRODUCERS.index(producer),
        event=producer.events[0],
        path=producer.path,
    )
    run.update(over)
    return run


_JOB_IDS = itertools.count(1)


def _jobs_page(rid: int, *jobs: tuple[str, str], total: int | None = None, attempt: int = 1) -> dict:
    listed = [
        {"id": next(_JOB_IDS), "name": n, "status": "completed", "conclusion": c, "run_id": rid, "run_attempt": attempt}
        for n, c in jobs
    ]
    return {"total_count": len(listed) if total is None else total, "jobs": listed}


def _scope(path: str) -> str | None:
    """The commit or branch filter of a run listing path, or None for an event-only listing."""
    query = path.split("?", 1)[-1].split("&")
    scoped = [q for q in query if q.startswith(("head_sha=", "branch="))]
    return scoped[0] if scoped else None


class FakeApi:
    """Route `gh api` paths: the run listings per producer, event, and scope, a run, its jobs, a PR, a compare.

    For the producer under test (`workflow`, ci.yml by default):
    `main`/`own` answer the workflow listing filtered by event and branch/commit;
    `event_only` answers the workflow listing filtered by event alone;
    `repo_main`/`repo_own` answer the repository listing filtered by event and branch/commit.
    Every other producer's main listing is `others[workflow]`, by default one green run;
    `others_own[workflow]` is its commit listing, empty by default.
    `by_id` answers a run's own document, by default its most recently served listed copy.
    `jobs[(rid, attempt)]`, else `jobs[rid]`, answers run rid's job listing pages; by default one page holding every
    nightly-gate job of its producer, concluded as the run's freshest copy concluded,
    stamped with that copy's attempt. `job_attempts` records the attempt every jobs read names.
    `annotations[job_id]` answers that job's check-run annotation listing (an exception is
    raised); a job it lacks answers 404.
    """

    def __init__(
        self,
        main: object,
        own: object = None,
        pr: object = None,
        compare: object = None,
        event_only: object = None,
        repo_main: object = None,
        repo_own: object = None,
        by_id: dict | None = None,
        *,
        workflow: str = "ci.yml",
        others: dict | None = None,
        others_own: dict | None = None,
        jobs: dict | None = None,
        on_main: tuple[ng.Producer, ...] | None = None,
        main_ref: object = None,
        main_table: object = None,
        run_tables: dict | None = None,
        annotations: dict | None = None,
        files: object = None,
        group_compare: object = None,
    ) -> None:
        self.workflow = workflow
        on_main = ng.PRODUCERS if on_main is None else on_main
        self.known = {p.workflow: p for p in (*on_main, *ng.PRODUCERS)}
        self.main_ref = (
            {"ref": "refs/heads/main", "object": {"type": "commit", "sha": MAIN_TIP}} if main_ref is None else main_ref
        )
        self.main_table = _contents(_table_source(on_main)) if main_table is None else main_table
        self.run_tables = run_tables or {}
        self.table_refs: list[str] = []
        self.by_id = by_id or {}
        self.jobs = jobs or {}
        self.annotations = annotations or {}
        self.served: list[object] = []
        self.batch: list[object] = []
        self.scope: tuple[str, str] | None = None
        self.judged: dict[int, dict] = {}
        self.main, self.own, self.pr = main, own if own is not None else _listing(), pr
        self.event_only = event_only if event_only is not None else _listing()
        self.repo_main = repo_main if repo_main is not None else _listing()
        self.repo_own = repo_own if repo_own is not None else _listing()
        self.compare = compare if compare is not None else {"status": "ahead"}
        self.files = files
        self.group_compare = group_compare
        self.others = {
            w: _listing(_prun(p, id=800 + i) if p not in ng.PRODUCERS else _prun(p))
            for i, (w, p) in enumerate(self.known.items())
            if w != workflow
        }
        self.others.update(others or {})
        self.others_own = others_own or {}
        self.calls: list[str] = []
        self.notices: list[str] = []
        self.job_attempts: list[int] = []

    def __call__(self, path: str) -> object:
        self.calls.append(path)
        served = self._route(path)
        if "/runs?" in path:
            self.served.append(served)
            scope = _scope(path)
            if "/workflows/" in path and scope is not None:
                key = (path.split("/workflows/", 1)[1].split("/", 1)[0], scope)
                if key != self.scope:
                    self.scope, self.batch = key, []
            self.batch.append(served)
        return served

    def _copies(self, rid: int) -> list[dict]:
        """Copies of run `rid` in the listings served for the current producer and scope."""
        return [
            run
            for listing in self.batch
            for run in (listing.get("workflow_runs", []) if isinstance(listing, dict) else [])
            if isinstance(run, dict) and run.get("id") == rid
        ]

    def _reread(self, rid: int) -> object:
        copies = self._copies(rid)
        if rid in self.by_id:
            doc = self.by_id[rid]
        elif copies:
            doc = copies[-1]
        else:
            raise AssertionError(f"run {rid} was never listed")
        if isinstance(doc, dict) and copies:
            judged = copies[0]
            for copy_ in [*copies[1:], doc]:
                judged = ng._fresher(judged, copy_)
            self.judged[rid] = judged
        return doc

    def _job_pages(self, rid: int, page: int, attempt: int) -> object:
        if (rid, attempt) in self.jobs or rid in self.jobs:
            pages = self.jobs[(rid, attempt)] if (rid, attempt) in self.jobs else self.jobs[rid]
            return pages[page - 1] if page <= len(pages) else {"total_count": pages[0].get("total_count"), "jobs": []}
        run = self.judged[rid]
        (producer,) = [p for p in self.known.values() if p.path == run.get("path")]
        gates = ((g, str(run.get("conclusion"))) for g in sorted(producer.gates))
        return _jobs_page(rid, *gates, attempt=ng._attempt(run))

    def _route(self, path: str) -> object:
        if path == f"repos/{REPO}/git/ref/heads/main":
            if isinstance(self.main_ref, Exception):
                raise self.main_ref
            return self.main_ref
        if path.startswith(f"repos/{REPO}/contents/"):
            prefix = f"repos/{REPO}/contents/{ng.SELF_PATH}?ref="
            ref = path.removeprefix(prefix)
            if not path.startswith(prefix) or not ng._SHA.fullmatch(ref):
                raise AssertionError(f"table read not pinned to a commit: {path}")
            self.table_refs.append(ref)
            # A run commit's table defaults to main's: a run on main's own tip.
            table = self.run_tables.get(ref, self.main_table) if ref != MAIN_TIP else self.main_table
            if isinstance(table, Exception):
                raise table
            return table
        if "/pulls/" in path and "/files?" in path:
            if isinstance(self.files, Exception):
                raise self.files
            if self.files is None:
                raise ng.NightlyError("no such PR file listing")
            page = int(path.rsplit("page=", 1)[-1])
            return self.files[page - 1] if page <= len(self.files) else []
        if "/compare/" in path and path.endswith(f"...{GROUP_HEAD}"):
            if not path.endswith(f"/compare/{MAIN_TIP}...{GROUP_HEAD}"):
                raise AssertionError(f"group compare not based on main's tip: {path}")
            if isinstance(self.group_compare, Exception):
                raise self.group_compare
            return self.group_compare
        if "/pulls/" in path:
            if self.pr is None:
                raise ng.NightlyError("no such PR")
            return self.pr
        if "/compare/" in path:
            return self.compare
        if path.startswith(f"repos/{REPO}/check-runs/"):
            job_id, rest = path.removeprefix(f"repos/{REPO}/check-runs/").split("/", 1)
            if rest != f"annotations?per_page={ng.ANNOTATIONS_PAGE}":
                raise AssertionError(f"unexpected check-run read {path}")
            answer = self.annotations.get(int(job_id))
            if answer is None:
                raise ng.NightlyError(f"`gh api {path}` exited 1: gh: Not Found (HTTP 404)")
            if isinstance(answer, Exception):
                raise answer
            return answer
        if path.startswith(f"repos/{REPO}/actions/runs/") and "/jobs?" in path:
            rid, rest = path.split("/actions/runs/", 1)[1].split("/", 1)
            if not rest.startswith("attempts/"):
                raise AssertionError(f"jobs read not bound to an attempt: {path}")
            attempt = int(rest.split("/", 2)[1])
            self.job_attempts.append(attempt)
            return self._job_pages(int(rid), int(path.rsplit("page=", 1)[-1]), attempt)
        if path.startswith(f"repos/{REPO}/actions/runs/"):
            return self._reread(int(path.rsplit("/", 1)[-1]))
        if f"repos/{REPO}/actions/runs?" in path:
            if "head_sha=" in path:
                return self.repo_own
            if "branch=main" in path:
                return self.repo_main
        for producer in self.known.values():
            if f"repos/{REPO}/actions/workflows/{producer.workflow}/runs?" not in path:
                continue
            if producer.workflow != self.workflow:
                if "head_sha=" in path:
                    return self.others_own.get(producer.workflow, _listing())
                return self.others[producer.workflow] if "branch=main" in path else _listing()
            if "head_sha=" in path:
                return self.own
            if "branch=main" in path:
                if isinstance(self.main, Exception):
                    raise self.main
                return self.main
            return self.event_only
        raise AssertionError(f"unexpected path {path}")


def _pick(*listings: object, branch: str | None = "main", sha: str | None = None) -> dict | None:
    return ng.newest_run(list(listings), CI, CI.events, branch=branch, sha=sha)


@contextlib.contextmanager
def _patched(**seams: object) -> Iterator[None]:
    """Replace module attributes of `nightly_green` for the block, restoring them after."""
    saved = {name: getattr(ng, name) for name in seams}
    for name, value in seams.items():
        setattr(ng, name, value)
    try:
        yield
    finally:
        for name, value in saved.items():
            setattr(ng, name, value)


def _verdict(api: FakeApi, **env: str) -> list[str]:
    base = {"EVENT_NAME": "pull_request", "HEAD_SHA": SHA, "GITHUB_REF": "", "REPO": REPO}
    base.update(env)
    with _patched(_gh_json=api, _notice=api.notices.append):
        return ng.verdict(base, NOW)


class RunErrorsTest(unittest.TestCase):
    def check(self, run: dict | None, producer: ng.Producer = CI) -> list[str]:
        return ng.run_errors(run, producer, producer.events, branch="main", sha=None, now=NOW)

    def test_green_fresh_nightly_passes(self) -> None:
        self.assertEqual(self.check(_run()), [])

    def test_missing_nightly_refused(self) -> None:
        self.assertTrue(self.check(None))

    def test_red_nightly_refused(self) -> None:
        for bad in ("cancelled", "timed_out", "skipped", "neutral", "action_required", "startup_failure", None):
            self.assertTrue(self.check(_run(conclusion=bad)), bad)
            self.assertTrue(self.check(_prun(SANDBOX, conclusion=bad), SANDBOX), bad)

    def test_failed_run_left_to_its_jobs_only_with_a_non_blocking_job(self) -> None:
        # A failed run is judged by its jobs only when a non-blocking job could
        # have failed it; a producer with none is red on the run alone.
        self.assertEqual(self.check(_run(conclusion="failure")), [])
        self.assertTrue(self.check(_prun(SANDBOX, conclusion="failure"), SANDBOX))
        self.assertTrue(self.check(_prun(RULESET, conclusion="failure"), RULESET))

    def test_running_nightly_refused(self) -> None:
        self.assertTrue(self.check(_run(status="in_progress", conclusion=None)))

    def test_stale_nightly_refused(self) -> None:
        self.assertTrue(any("older than" in e for e in self.check(_run(created_at=_stamp(timedelta(hours=ng.MAX_AGE_H, seconds=1))))))
        self.assertEqual(self.check(_run(created_at=_stamp(timedelta(hours=ng.MAX_AGE_H)))), [])

    def test_future_nightly_refused(self) -> None:
        self.assertTrue(any("future" in e for e in self.check(_run(created_at=_stamp(-timedelta(hours=1))))))

    def test_malformed_timestamp_refused(self) -> None:
        for bad in (None, "", "2026-09-29", "2026-09-29T12:00:00+00:00", 1759140000):
            self.assertTrue(self.check(_run(created_at=bad)), bad)

    def test_wrong_event_refused(self) -> None:
        for bad in ("push", "pull_request", "schedule", None):
            self.assertTrue(self.check(_run(event=bad)), bad)

    def test_wrong_workflow_refused(self) -> None:
        self.assertTrue(self.check(_run(path=".github/workflows/other.yml")))

    def test_wrong_branch_refused(self) -> None:
        self.assertTrue(self.check(_run(head_branch="feature")))

    def test_wrong_commit_refused(self) -> None:
        self.assertTrue(ng.run_errors(_run(head_sha=OTHER), CI, CI.events, branch=None, sha=SHA, now=None))


class ListingTest(unittest.TestCase):
    def test_empty_listing_is_no_run(self) -> None:
        self.assertIsNone(_pick(_listing()))
        self.assertIsNone(_pick())

    def test_malformed_listing_refused(self) -> None:
        for bad in ({}, [], None, {"workflow_runs": {}}, {"workflow_runs": ["x"]}, _listing(_run(id="1")), _listing(_run(id=True)), _listing(_run(id=0))):
            with self.assertRaises(ng.NightlyError):
                _pick(bad)
            with self.assertRaises(ng.NightlyError):
                _pick(_listing(_run()), bad)

    def test_newest_run_chosen_whatever_the_order(self) -> None:
        old = _run(id=1, created_at="2026-09-22T09:13:24Z")
        new = _run(id=2, created_at="2026-09-29T10:34:21Z")
        for listing in (_listing(old, new), _listing(new, old)):
            chosen = _pick(listing)
            self.assertIsNotNone(chosen)
            self.assertEqual(chosen and chosen["id"], 2)

    def test_unfinished_run_skipped_for_the_newest_completed(self) -> None:
        done = _run(id=1, created_at="2026-09-28T10:50:15Z")
        for status in ("in_progress", "queued", "waiting", None):
            with self.subTest(status):
                running = _run(id=2, status=status, conclusion=None, created_at="2026-09-29T10:34:21Z")
                chosen = _pick(_listing(running, done))
                self.assertEqual(chosen and chosen["id"], 1)
        self.assertIsNone(_pick(_listing(_run(status="in_progress", conclusion=None))))

    def test_listing_is_not_status_filtered(self) -> None:
        api = FakeApi(_listing(_run()))
        _verdict(api)
        self.assertTrue(api.calls)
        for path in api.calls:
            self.assertNotIn("status=", path)

    def test_untimed_entry_refused(self) -> None:
        for created in (None, "yesterday", 5):
            with self.assertRaises(ng.NightlyError):
                _pick(_listing(_run(id=1), _run(id=2, created_at=created)))


class UnionTest(unittest.TestCase):
    """A stale or partial server-side listing can neither hide a fresh nightly nor pass a mis-scoped run."""

    def test_stale_branch_listing_loses_to_fresh_event_listing(self) -> None:
        stale = _listing(_run(id=1, head_sha=SHA, created_at=_stamp(timedelta(days=7))))
        fresh = _run(id=2, created_at=_stamp(timedelta(hours=2)))
        for where in ("event_only", "repo_main"):
            with self.subTest(where):
                api = FakeApi(stale, **{where: _listing(fresh)})
                self.assertEqual(_verdict(api), [])
                self.assertTrue(any(f"/compare/{OTHER}...main" in c for c in api.calls))
        self.assertTrue(any("older than" in r for r in _verdict(FakeApi(stale))))

    def test_mis_scoped_run_never_selected(self) -> None:
        main_green = _run(id=1, created_at=_stamp(timedelta(hours=9)))
        newer = _stamp(timedelta(hours=1))
        for bad in (
            _run(id=2, head_branch="feature", conclusion="failure", created_at=newer),
            _run(id=2, event="push", conclusion="failure", created_at=newer),
            _run(id=2, path=".github/workflows/other.yml", conclusion="failure", created_at=newer),
        ):
            with self.subTest(bad):
                chosen = _pick(_listing(main_green), _listing(bad), _listing(bad))
                self.assertEqual(chosen and chosen["id"], 1)
                api = FakeApi(_listing(main_green), event_only=_listing(bad), repo_main=_listing(bad))
                self.assertEqual(_verdict(api), [])
        for bad in (
            _run(id=2, head_branch="feature", created_at=newer),
            _run(id=2, event="push", created_at=newer),
            _run(id=2, path=".github/workflows/other.yml", created_at=newer),
        ):
            with self.subTest(bad):
                red = _listing(_run(id=1, conclusion="failure"))
                self.assertTrue(_verdict(FakeApi(red, event_only=_listing(bad), repo_main=_listing(bad))))
                self.assertIsNone(_pick(_listing(bad), _listing(bad)))

    def test_commit_scope_never_selects_other_commit(self) -> None:
        other = _run(id=2, head_branch="fix", head_sha=OTHER)
        self.assertIsNone(_pick(_listing(other), branch=None, sha=SHA))
        own = _run(id=3, head_branch="fix", head_sha=SHA, created_at=_stamp(timedelta(days=9)))
        chosen = _pick(_listing(other), _listing(own), branch=None, sha=SHA)
        self.assertEqual(chosen and chosen["id"], 3)

    def test_all_listings_empty_is_red(self) -> None:
        reasons = _verdict(FakeApi(_listing()))
        self.assertTrue(any("no completed workflow_dispatch run of ci.yml exists" in r for r in reasons), reasons)

    def test_every_listing_is_read(self) -> None:
        api = FakeApi(_listing(_run(conclusion="failure")))
        _verdict(api)
        for scope in (f"head_sha={SHA}", "branch=main"):
            for path in ng._listing_paths(REPO, CI, "workflow_dispatch", scope):
                self.assertIn(path, api.calls)

    def test_stale_own_listing_loses_to_repo_listing(self) -> None:
        own = _listing(_run(head_branch="fix-nightly", head_sha=SHA))
        api = FakeApi(_listing(_run(conclusion="failure")), repo_own=own)
        self.assertEqual(_verdict(api), [])

    def test_unreadable_listing_is_red(self) -> None:
        for where in ("event_only", "repo_main"):
            with self.subTest(where):
                with self.assertRaises(ng.NightlyError):
                    _verdict(FakeApi(_listing(_run()), **{where: {"total_count": 0}}))

    def test_fresher_copy_of_a_run_wins(self) -> None:
        stale_green = _run(id=5, run_attempt=1, updated_at=_stamp(timedelta(hours=7)))
        fresh_red = _run(id=5, run_attempt=2, conclusion="failure", updated_at=_stamp(timedelta(hours=1)))
        later_red = _run(id=5, run_attempt=1, conclusion="failure", updated_at=_stamp(timedelta(hours=1)))
        rerunning = _run(id=5, run_attempt=2, status="in_progress", conclusion=None, updated_at=_stamp(timedelta(hours=1)))
        for fresh in (fresh_red, later_red):
            for order in ((stale_green, fresh), (fresh, stale_green)):
                with self.subTest(fresh=fresh, order=order):
                    chosen = _pick(_listing(order[0]), _listing(order[1]))
                    self.assertEqual(chosen and chosen["conclusion"], "failure")
                    self.assertTrue(_verdict(FakeApi(_listing(order[0]), event_only=_listing(order[1]))))
        chosen = _pick(_listing(stale_green), _listing(rerunning))
        self.assertEqual(chosen and chosen["status"], "in_progress")

    def test_rerun_in_flight_shadows_an_older_green(self) -> None:
        # A nightly that concluded red and is being re-run has a verdict not yet
        # known; an older green nightly must not stand in for it.
        older_green = _run(id=4, created_at=_stamp(timedelta(hours=30)))
        rerunning = _run(id=5, run_attempt=2, status="in_progress", conclusion=None)
        chosen = _pick(_listing(older_green, rerunning))
        self.assertEqual(chosen and chosen["id"], 5)
        reasons = _verdict(FakeApi(_listing(older_green, rerunning)))
        self.assertTrue(any("status is 'in_progress'" in r for r in reasons), reasons)
        first_run = _run(id=5, status="in_progress", conclusion=None)
        self.assertEqual(_verdict(FakeApi(_listing(older_green, first_run))), [])

    def test_chosen_run_reread_beats_stale_listed_copy(self) -> None:
        stale_green = _run(id=5, run_attempt=1, updated_at=_stamp(timedelta(hours=7)))
        for fresh in (
            _run(id=5, run_attempt=2, conclusion="failure", updated_at=_stamp(timedelta(hours=1))),
            _run(id=5, run_attempt=2, status="in_progress", conclusion=None, updated_at=_stamp(timedelta(hours=1))),
            _run(id=5, run_attempt=1, conclusion="failure", updated_at=_stamp(timedelta(hours=1))),
        ):
            with self.subTest(fresh):
                api = FakeApi(_listing(stale_green), by_id={5: fresh})
                self.assertTrue(_verdict(api))
                self.assertIn(f"repos/{REPO}/actions/runs/5", api.calls)
        self.assertEqual(_verdict(FakeApi(_listing(stale_green), by_id={5: dict(stale_green)})), [])

    def test_chosen_run_reread_malformed_refused(self) -> None:
        listed = _run(id=5)
        for bad in ([], None, _run(id=6), _run(id="5"), _run(id=5, created_at=None), _run(id=5, conclusion="failure")):
            with self.subTest(bad), self.assertRaises(ng.NightlyError):
                _verdict(FakeApi(_listing(listed), by_id={5: bad}))

    def test_equally_fresh_copies_that_disagree_refused(self) -> None:
        a = _run(id=5, updated_at=_stamp(timedelta(hours=1)))
        b = _run(id=5, conclusion="failure", updated_at=_stamp(timedelta(hours=1)))
        with self.assertRaises(ng.NightlyError):
            _pick(_listing(a), _listing(b))
        self.assertEqual(_pick(_listing(a), _listing(dict(a))), a)

    def test_malformed_copy_rank_refused(self) -> None:
        a = _run(id=5)
        for bad in (_run(id=5, run_attempt=0), _run(id=5, run_attempt="2"), _unattempted(id=5), _run(id=5, updated_at="soon")):
            with self.subTest(bad), self.assertRaises(ng.NightlyError):
                _pick(_listing(a), _listing(bad))

    def test_run_naming_no_attempt_refused(self) -> None:
        # The attempt a run names selects the job listing judged; a copy that
        # names none is never read as attempt 1.
        with self.assertRaises(ng.NightlyError):
            _pick(_listing(_unattempted()))
        fresher = _unattempted(id=5, updated_at=_stamp(timedelta(hours=1)))
        with self.assertRaises(ng.NightlyError):
            _pick(_listing(_run(id=5)), _listing(fresher))
        reads: list[str] = []

        def answer(path: str) -> object:
            reads.append(path)
            return fresher if path.endswith("/runs/5") else _jobs_page(5, ("a", "success"))

        with _patched(_gh_json=answer):
            with self.assertRaises(ng.NightlyError):
                ng._reread(REPO, _run(id=5))
            with self.assertRaises(ng.NightlyError):
                ng._jobs(REPO, _unattempted(id=5))
        self.assertEqual(reads, [f"repos/{REPO}/actions/runs/5"])


class EventTest(unittest.TestCase):
    def test_pull_request_uses_head_sha(self) -> None:
        self.assertEqual(ng.change_sha_source("pull_request", SHA, ""), ("sha", SHA))

    def test_bad_head_sha_refused(self) -> None:
        for bad in ("", "a" * 39, "A" * 40, SHA + "\n", "a" * 41):
            with self.assertRaises(ng.NightlyError):
                ng.change_sha_source("pull_request", bad, "")

    def test_merge_group_parses_queue_ref(self) -> None:
        ref = f"refs/heads/gh-readonly-queue/main/pr-42-{SHA}"
        self.assertEqual(ng.change_sha_source("merge_group", "", ref), ("pr", "42"))

    def test_bad_queue_ref_refused(self) -> None:
        for bad in (
            "",
            f"refs/heads/gh-readonly-queue/dev/pr-42-{SHA}",
            f"refs/heads/gh-readonly-queue/main/pr-0-{SHA}",
            f"refs/heads/gh-readonly-queue/main/pr-x-{SHA}",
            "refs/heads/gh-readonly-queue/main/pr-42-abc",
            f"refs/heads/gh-readonly-queue/main/pr-42-{SHA}/../x",
        ):
            with self.assertRaises(ng.NightlyError):
                ng.change_sha_source("merge_group", "", bad)

    def test_unknown_event_refused(self) -> None:
        for bad in ("", "pull_request_target", "schedule", "workflow_run"):
            with self.assertRaises(ng.NightlyError):
                ng.change_sha_source(bad, SHA, "")


class VerdictTest(unittest.TestCase):
    def test_green_main_nightly_passes(self) -> None:
        self.assertEqual(_verdict(FakeApi(_listing(_run()))), [])

    def test_main_nightly_off_main_refused(self) -> None:
        # A tag or fork branch named `main` reports head_branch "main"; only a
        # commit on main's history proves main.
        for compare in ({"status": "diverged"}, {"status": "behind"}, {}, [], {"status": None}):
            with self.subTest(compare):
                api = FakeApi(_listing(_run()), compare=compare)
                self.assertTrue(any("is not on main" in r for r in _verdict(api)))
                self.assertTrue(any(f"/compare/{OTHER}...main" in c for c in api.calls))

    def test_main_nightly_at_or_behind_main_tip_passes(self) -> None:
        for status in ("identical", "ahead"):
            with self.subTest(status):
                self.assertEqual(_verdict(FakeApi(_listing(_run()), compare={"status": status})), [])

    def test_main_nightly_from_other_repo_refused(self) -> None:
        for head in ({"full_name": "fork/compiler"}, {}, None, "ipe-lang/compiler"):
            with self.subTest(head):
                run = _run(head_repository=head)
                self.assertTrue(any("head repository" in r for r in _verdict(FakeApi(_listing(run)))))

    def test_main_nightly_bad_sha_refused(self) -> None:
        for sha in ("", "zz", None, "A" * 40):
            with self.subTest(sha):
                self.assertTrue(_verdict(FakeApi(_listing(_run(head_sha=sha)))))

    def test_red_main_nightly_blocks(self) -> None:
        self.assertTrue(_verdict(FakeApi(_listing(_run(conclusion="failure")))))

    def test_no_main_nightly_blocks(self) -> None:
        self.assertTrue(_verdict(FakeApi(_listing())))

    def test_own_green_dispatch_recovers_red_nightly(self) -> None:
        own = _listing(_run(head_branch="fix-nightly", head_sha=SHA, created_at=_stamp(timedelta(days=9))))
        self.assertEqual(_verdict(FakeApi(_listing(_run(conclusion="failure")), own=own)), [])

    def test_own_red_dispatch_does_not_recover(self) -> None:
        own = _listing(_run(head_branch="fix-nightly", head_sha=SHA, conclusion="failure"))
        self.assertTrue(_verdict(FakeApi(_listing(_run(conclusion="failure")), own=own)))

    def test_own_dispatch_on_other_commit_does_not_recover(self) -> None:
        own = _listing(_run(head_branch="fix-nightly", head_sha=OTHER))
        self.assertTrue(_verdict(FakeApi(_listing(_run(conclusion="failure")), own=own)))

    def test_merge_group_resolves_pr_head(self) -> None:
        ref = f"refs/heads/gh-readonly-queue/main/pr-7-{OTHER}"
        own = _listing(_run(head_branch="fix", head_sha=SHA))
        api = FakeApi(_listing(_run(conclusion="failure")), own=own, pr={"head": {"sha": SHA}})
        self.assertEqual(_verdict(api, EVENT_NAME="merge_group", HEAD_SHA="", GITHUB_REF=ref), [])
        self.assertTrue(any("/pulls/7" in c for c in api.calls))

    def test_merge_group_bad_pr_head_refused(self) -> None:
        ref = f"refs/heads/gh-readonly-queue/main/pr-7-{OTHER}"
        for pr in ({}, {"head": {}}, {"head": {"sha": "zz"}}, []):
            with self.assertRaises(ng.NightlyError):
                _verdict(FakeApi(_listing(_run()), pr=pr), EVENT_NAME="merge_group", HEAD_SHA="", GITHUB_REF=ref)

    def test_bad_repo_refused(self) -> None:
        for bad in ("", "owner", "a/b/c", "a/b?x=1", "../..", "a/.."):
            with self.assertRaises(ng.NightlyError):
                _verdict(FakeApi(_listing(_run())), REPO=bad)

    def test_unreadable_api_is_red_via_main(self) -> None:
        saved = ng._gh_json

        def boom(path: str) -> object:
            raise ng.NightlyError("gh api down")

        ng._gh_json = boom
        env = {"EVENT_NAME": "pull_request", "HEAD_SHA": SHA, "GITHUB_REF": "", "REPO": REPO}
        saved_env = dict(os.environ)
        try:
            os.environ.update(env)
            self.assertEqual(ng.main(["--verdict"]), 1)
        finally:
            ng._gh_json = saved
            os.environ.clear()
            os.environ.update(saved_env)

    def test_usage_refused(self) -> None:
        self.assertEqual(ng.main([]), 2)
        for argv in (["verdict"], ["lint"], ["--verdict", "x"], ["-verdict"], ["--verdict", "--lint"]):
            self.assertEqual(ng.main(argv), 2, argv)


PR_REF = "refs/pull/7/merge"
QUEUE_REF = f"refs/heads/gh-readonly-queue/main/pr-7-{OTHER}"
CC = ng.change_class


def _prose(name: str) -> str:
    """A path under the first PROSE directory (derived, so no PROSE entry is named here)."""
    return f"{CC.PROSE_DIRS[0]}{name}"


# Every PROSE file, plus one file of a prose type under each PROSE directory.
PROSE = (*sorted(CC.PROSE_FILES), *(f"{d}x{CC.PROSE_SUFFIXES[0]}" for d in CC.PROSE_DIRS))


def _entries(*paths: str) -> list[dict]:
    return [{"filename": p, "status": "modified"} for p in paths]


def _pr_api(*paths: str, entries: list[dict] | None = None, **over: object) -> FakeApi:
    """A red ci.yml main nightly, and PR 7 at `SHA` changing `paths` (or `entries`), one page per 100 entries."""
    listed = _entries(*paths) if entries is None else entries
    pages = [listed[i : i + ng.CHANGE_FILES_PAGE] for i in range(0, len(listed), ng.CHANGE_FILES_PAGE)] or [[]]
    kw: dict = {"files": pages, "pr": {"head": {"sha": SHA}, "changed_files": len(listed)}}
    kw.update(over)
    return FakeApi(_listing(_run(conclusion="failure")), **kw)


def _group_api(*paths: str, **over: object) -> FakeApi:
    """A red ci.yml main nightly, and a merge group whose compare against main's tip changes `paths`."""
    kw: dict = {"group_compare": {"status": "ahead", "files": _entries(*paths)}, "pr": {"head": {"sha": SHA}}}
    kw.update(over)
    return FakeApi(_listing(_run(conclusion="failure")), **kw)


def _pr_verdict(api: FakeApi) -> list[str]:
    return _verdict(api, GITHUB_REF=PR_REF)


def _group_verdict(api: FakeApi, head: str = GROUP_HEAD) -> list[str]:
    return _verdict(api, EVENT_NAME="merge_group", HEAD_SHA="", GITHUB_REF=QUEUE_REF, GITHUB_SHA=head)


class ProseChangeTest(unittest.TestCase):
    """A positively PROSE-only change passes past a red nightly; anything short of that proof is judged normally."""

    def _judged_normally(self, reasons: list[str]) -> None:
        self.assertTrue(any("ci.yml main nightly" in r for r in reasons), reasons)

    def test_prose_only_pr_passes_red_nightly(self) -> None:
        api = _pr_api(*PROSE)
        self.assertEqual(_pr_verdict(api), [])
        self.assertTrue(any("PROSE" in n and "change_class.is_prose" in n for n in api.notices), api.notices)
        self.assertTrue(any(f"/pulls/7/files?per_page={ng.CHANGE_FILES_PAGE}&page=1" in c for c in api.calls))

    def test_bundled_docs_file_judged_normally(self) -> None:
        for path in ("docs/guide/intro.md", "docs/topics/x.md", "docs/constructs/y.md", "docs/divergences-from-elm.md"):
            with self.subTest(path):
                self._judged_normally(_pr_verdict(_pr_api(*PROSE, path)))

    def test_code_file_judged_normally(self) -> None:
        for path in ("src/compiler/parse/src/lib.rs", _prose("../src/x.rs"), "/" + _prose("a.md"), "README.md"):
            with self.subTest(path):
                self._judged_normally(_pr_verdict(_pr_api(_prose("a.md"), path)))

    def test_rename_out_of_code_judged_normally(self) -> None:
        moved = [{"filename": _prose("old.rs"), "previous_filename": "src/runtime/rust/src/old.rs", "status": "renamed"}]
        self._judged_normally(_pr_verdict(_pr_api(entries=_entries(_prose("a.md")) + moved)))
        for bad in (None, "", 7):
            with self.subTest(bad):
                odd = [{"filename": _prose("b.md"), "previous_filename": bad, "status": "renamed"}]
                self._judged_normally(_pr_verdict(_pr_api(entries=odd)))

    def test_pr_list_at_cap_judged_normally(self) -> None:
        at_cap = [_prose(f"n{i}.md") for i in range(ng.MAX_CHANGE_FILES)]
        self._judged_normally(_pr_verdict(_pr_api(*at_cap)))
        self.assertEqual(_pr_verdict(_pr_api(*at_cap[:-1])), [])

    def test_unreadable_pr_list_judged_normally(self) -> None:
        cases: dict[str, FakeApi] = {
            "listing 404": _pr_api(*PROSE, files=ng.NightlyError("gh: Not Found (HTTP 404)")),
            "listing transient": _pr_api(*PROSE, files=ng.GhTransient("502")),
            "listing not a list": _pr_api(*PROSE, files=[{"files": []}]),
            "entry not an object": _pr_api(entries=[_prose("a.md")]),
            "entry without filename": _pr_api(entries=[{"status": "added"}]),
            "entry filename not a string": _pr_api(entries=[{"filename": [_prose("a.md")], "status": "added"}]),
            "entry filename a mapping": _pr_api(entries=[{"filename": {"p": _prose("a.md")}, "status": "added"}]),
            "entry listed twice": _pr_api(entries=_entries(_prose("a.md"), _prose("a.md"))),
            "empty": _pr_api(),
            "PR unreadable": _pr_api(*PROSE, pr=None),
            "PR head moved": _pr_api(*PROSE, pr={"head": {"sha": OTHER}, "changed_files": len(PROSE)}),
            "PR counts more files": _pr_api(*PROSE, pr={"head": {"sha": SHA}, "changed_files": len(PROSE) + 1}),
            "PR count missing": _pr_api(*PROSE, pr={"head": {"sha": SHA}}),
        }
        for name, api in cases.items():
            with self.subTest(name):
                self._judged_normally(_pr_verdict(api))

    def test_pr_without_pr_ref_judged_normally(self) -> None:
        for ref in ("", "refs/pull/7/head", "refs/pull/0/merge", "refs/heads/main"):
            with self.subTest(ref):
                self._judged_normally(_verdict(_pr_api(*PROSE), GITHUB_REF=ref))

    def test_prose_only_merge_group_passes(self) -> None:
        self.assertEqual(_group_verdict(_group_api(*PROSE)), [])

    def test_merge_group_with_code_entry_ahead_judged_normally(self) -> None:
        # The compare against main holds every entry queued ahead; one code entry makes it non-PROSE.
        self._judged_normally(_group_verdict(_group_api(*PROSE, "src/compiler/types/src/constrain.rs")))

    def test_merge_group_at_cap_judged_normally(self) -> None:
        at_cap = [_prose(f"n{i}.md") for i in range(ng.MAX_CHANGE_FILES)]
        self._judged_normally(_group_verdict(_group_api(*at_cap)))
        self.assertEqual(_group_verdict(_group_api(*at_cap[:-1])), [])

    def test_unreadable_merge_group_judged_normally(self) -> None:
        cases: dict[str, FakeApi] = {
            "compare refused": _group_api(group_compare=ng.NightlyError("gh: Not Found (HTTP 404)")),
            "compare not an object": _group_api(group_compare=[]),
            "compare without files": _group_api(group_compare={"status": "ahead"}),
            "empty files": _group_api(),
            "filename not a string": _group_api(group_compare={"status": "ahead", "files": [{"filename": [_prose("a.md")]}]}),
        }
        for name, api in cases.items():
            with self.subTest(name):
                self._judged_normally(_group_verdict(api))
        for head in ("", "zz", "A" * 40):
            with self.subTest(head=head):
                self._judged_normally(_group_verdict(_group_api(*PROSE), head=head))

    def test_other_events_never_read_a_file_list(self) -> None:
        for event in ("push", "workflow_dispatch", "schedule"):
            with self.subTest(event):
                env = {"EVENT_NAME": event, "GITHUB_REF": PR_REF, "HEAD_SHA": SHA, "GITHUB_SHA": GROUP_HEAD}
                self.assertIsNone(ng.prose_change(env, REPO))


STEP = {
    "name": "verdict",
    "env": dict(ng.EXPECTED_ENV),
    "run": ng.VERDICT_INVOCATION,
}
WORKFLOW = {
    "jobs": {
        "nightly-green": {
            "name": "nightly-green",
            "runs-on": "ubuntu-latest",
            "steps": [
                {
                    "uses": "actions/checkout@v7",
                    "with": {
                        "persist-credentials": False,
                        "sparse-checkout": "\n".join(ng.SPARSE_CHECKOUT) + "\n",
                        "sparse-checkout-cone-mode": False,
                    },
                },
                STEP,
            ],
        }
    }
}
MANIFEST = {"checks": [{"context": "nightly-green", "disposition": "gate", "producer": "nightly-green.yml"}]}


def _wiring(workflow: object, manifest: object) -> list[str]:
    """The wiring verdict over a manifest that names no nightly-gate producer."""
    return ng.wiring_errors(workflow, manifest, {}, ())


def _job(wf: dict) -> dict:
    return wf["jobs"]["nightly-green"]


class WiringTest(unittest.TestCase):
    def test_ssot_wiring_passes(self) -> None:
        self.assertEqual(_wiring(WORKFLOW, MANIFEST), [])

    def test_repo_wiring_passes(self) -> None:
        self.assertEqual(ng.lint(), 0)

    def test_job_level_escape_refused(self) -> None:
        for key, val in (("if", "false"), ("continue-on-error", True), ("needs", ["x"]), ("strategy", {})):
            wf = copy.deepcopy(WORKFLOW)
            _job(wf)[key] = val
            self.assertTrue(_wiring(wf, MANIFEST), key)

    def test_step_escape_refused(self) -> None:
        for key, val in (("if", "false"), ("continue-on-error", True)):
            wf = copy.deepcopy(WORKFLOW)
            _job(wf)["steps"][1][key] = val
            self.assertTrue(_wiring(wf, MANIFEST), key)

    def test_masked_invocation_refused(self) -> None:
        for run in (f"{ng.VERDICT_INVOCATION} || true", f"{ng.VERDICT_INVOCATION}; exit 0", "true"):
            wf = copy.deepcopy(WORKFLOW)
            _job(wf)["steps"][1]["run"] = run
            self.assertTrue(_wiring(wf, MANIFEST), run)

    def test_duplicate_invocation_refused(self) -> None:
        wf = copy.deepcopy(WORKFLOW)
        _job(wf)["steps"].append(dict(STEP))
        self.assertTrue(_wiring(wf, MANIFEST))

    def test_env_tampering_refused(self) -> None:
        for key, val in (("EVENT_NAME", "pull_request"), ("HEAD_REF", "${{ github.event.merge_group.head_ref }}"), ("GITHUB_REF", "refs/heads/main"), ("HEAD_SHA", "${{ github.sha }}"), ("GH_TOKEN", "${{ secrets.X }}")):
            wf = copy.deepcopy(WORKFLOW)
            _job(wf)["steps"][1]["env"][key] = val
            self.assertTrue(_wiring(wf, MANIFEST), key)
        wf = copy.deepcopy(WORKFLOW)
        del _job(wf)["steps"][1]["env"]["REPO"]
        self.assertTrue(_wiring(wf, MANIFEST))

    def test_level_env_refused(self) -> None:
        # A workflow- or job-level `env:` could shadow the runner's GITHUB_REF / GITHUB_SHA the verdict reads.
        for var in ("GITHUB_REF", "GITHUB_SHA"):
            for at in ("workflow", "job"):
                with self.subTest(var=var, at=at):
                    wf = copy.deepcopy(WORKFLOW)
                    (wf if at == "workflow" else _job(wf))["env"] = {var: "x"}
                    self.assertTrue(any("shadow" in e for e in _wiring(wf, MANIFEST)))

    def test_sparse_checkout_drift_refused(self) -> None:
        listed = list(ng.SPARSE_CHECKOUT)
        for sparse in (
            ng.SELF_PATH,
            "\n".join(listed[:-1]),
            "\n".join([*listed, ".github/ci/strict_yaml.py"]),
            "\n".join(reversed(listed)),
            ".github/ci",
            None,
        ):
            with self.subTest(sparse):
                wf = copy.deepcopy(WORKFLOW)
                _job(wf)["steps"][0]["with"]["sparse-checkout"] = sparse
                self.assertTrue(_wiring(wf, MANIFEST))
        for key, val in (("sparse-checkout-cone-mode", True), ("persist-credentials", True)):
            with self.subTest(key):
                wf = copy.deepcopy(WORKFLOW)
                _job(wf)["steps"][0]["with"][key] = val
                self.assertTrue(_wiring(wf, MANIFEST))
        wf = copy.deepcopy(WORKFLOW)
        _job(wf)["steps"].insert(0, copy.deepcopy(_job(wf)["steps"][0]))
        self.assertTrue(_wiring(wf, MANIFEST))

    def test_sparse_checkout_is_the_import_closure(self) -> None:
        closure, errors = ng.import_closure(ng.REPO_ROOT)
        self.assertEqual(errors, [])
        self.assertEqual(closure, set(ng.SPARSE_CHECKOUT))
        self.assertIn(f"{ng.CI_DIR}/shell_lex.py", closure)

    def test_lint_refuses_a_pin_off_the_import_closure(self) -> None:
        # The workflow check is neutralised so only the closure comparison can refuse.
        shorter = ng.SPARSE_CHECKOUT[:-1]
        err = io.StringIO()
        with _patched(SPARSE_CHECKOUT=shorter, checkout_errors=lambda steps: []), contextlib.redirect_stderr(err):
            self.assertEqual(ng.lint(), 1)
        self.assertIn("import closure", err.getvalue())

    def test_import_closure_follows_a_new_local_import(self) -> None:
        with tempfile.TemporaryDirectory() as root:
            ci = os.path.join(root, *ng.CI_DIR.split("/"))
            os.makedirs(ci)
            files = {"nightly_green.py": "import os\nimport a\n", "a.py": "from b import x\n", "b.py": "def f():\n    import c\n", "c.py": ""}
            for name, text in files.items():
                with open(os.path.join(ci, name), "w", encoding="utf-8") as fh:
                    fh.write(text)
            closure, errors = ng.import_closure(root)
        self.assertEqual(errors, [])
        self.assertEqual(closure, {f"{ng.CI_DIR}/{n}" for n in ("nightly_green.py", "a.py", "b.py")})

    def test_renamed_context_refused(self) -> None:
        wf = copy.deepcopy(WORKFLOW)
        _job(wf)["name"] = "nightly"
        self.assertTrue(_wiring(wf, MANIFEST))

    def test_extra_job_refused(self) -> None:
        wf = copy.deepcopy(WORKFLOW)
        wf["jobs"]["other"] = {"steps": []}
        self.assertTrue(_wiring(wf, MANIFEST))

    def test_manifest_downgrade_refused(self) -> None:
        for manifest in (
            {"checks": []},
            {"checks": [{"context": "nightly-green", "disposition": "informational", "producer": "nightly-green.yml"}]},
            {"checks": [{"context": "nightly-green", "disposition": "gate", "producer": "ci.yml"}]},
            {"checks": MANIFEST["checks"] * 2},
            None,
        ):
            self.assertTrue(_wiring(WORKFLOW, manifest), manifest)


def _gates_page(rid: int, producer: ng.Producer, *extra: tuple[str, str], **over: str) -> list[dict]:
    """One job page: every nightly-gate job of `producer` green unless `over` names it, plus `extra` jobs."""
    jobs = [(g, over.get(g, "success")) for g in sorted(producer.gates)]
    return [_jobs_page(rid, *jobs, *extra)]


SANDBOX_ID = 900 + ng.PRODUCERS.index(SANDBOX)
STATIC_ID = 900 + ng.PRODUCERS.index(STATIC)
RULESET_ID = 900 + ng.PRODUCERS.index(RULESET)
WINDOWS = "windows-x64 (Docker Windows container, process isolation)"
SEATBELT = "macos-arm64 (sandbox-exec / Seatbelt)"
WASI_MACOS = "wasi-confinement-macos"


class ProducerVerdictTest(unittest.TestCase):
    """Every nightly-gate producer is judged; a red or stale one blocks even when ci.yml is green."""

    def test_every_producer_green_passes(self) -> None:
        api = FakeApi(_listing(_run()))
        self.assertEqual(_verdict(api), [])
        for producer in ng.PRODUCERS:
            for event in producer.events:
                for path in ng._listing_paths(REPO, producer, event, "branch=main"):
                    self.assertIn(path, api.calls)

    def test_red_admission_sandbox_nightly_context_fails(self) -> None:
        red_run = _listing(_prun(SANDBOX, conclusion="failure"))
        reasons = _verdict(FakeApi(_listing(_run()), others={SANDBOX.workflow: red_run}))
        self.assertTrue(any(r.startswith("admission-sandbox.yml main nightly:") for r in reasons), reasons)
        # A run reported green whose nightly-gate job is red is still red.
        for conclusion in ("failure", "cancelled", "skipped", "timed_out"):
            with self.subTest(conclusion):
                jobs = {SANDBOX_ID: _gates_page(SANDBOX_ID, SANDBOX, **{WINDOWS: conclusion})}
                reasons = _verdict(FakeApi(_listing(_run()), jobs=jobs))
                self.assertTrue(any(WINDOWS in r and "admission-sandbox.yml" in r for r in reasons), reasons)

    def test_macos_proofs_are_nightly_gates(self) -> None:
        # The macOS proofs run after the merge, so `nightly-green` is the only
        # place they block: each must be a gate of its producer.
        self.assertIn(SEATBELT, SANDBOX.gates)
        self.assertIn(WASI_MACOS, CI.gates)
        self.assertNotIn(SEATBELT, SANDBOX.non_blocking)
        self.assertNotIn(WASI_MACOS, CI.non_blocking)

    def test_a_macos_proof_not_green_on_the_nightly_fails(self) -> None:
        # A skipped, cancelled or red macOS proof is no proof: absent positive
        # evidence of non-acquisition, the nightly is red.
        for producer, rid, gate in ((SANDBOX, SANDBOX_ID, SEATBELT), (CI, 1, WASI_MACOS)):
            for conclusion in ("skipped", "cancelled", "failure", "timed_out"):
                with self.subTest(gate=gate, conclusion=conclusion):
                    jobs = {rid: _gates_page(rid, producer, **{gate: conclusion})}
                    reasons = _verdict(FakeApi(_listing(_run()), jobs=jobs))
                    self.assertTrue(any(gate in r and producer.workflow in r for r in reasons), reasons)
            with self.subTest(gate=gate, conclusion="absent"):
                page = [_jobs_page(rid, *((g, "success") for g in sorted(producer.gates - {gate})))]
                reasons = _verdict(FakeApi(_listing(_run()), jobs={rid: page}))
                self.assertTrue(any(f"nightly-gate job {gate!r} did not run" in r for r in reasons), reasons)
        # Control: the same pages with every gate green pass.
        green = {SANDBOX_ID: _gates_page(SANDBOX_ID, SANDBOX), 1: _gates_page(1, CI)}
        self.assertEqual(_verdict(FakeApi(_listing(_run()), jobs=green)), [])

    def test_stale_producer_fails(self) -> None:
        for producer in (SANDBOX, STATIC, RULESET):
            with self.subTest(producer.workflow):
                stale = _listing(_prun(producer, created_at=_stamp(timedelta(hours=ng.MAX_AGE_H, seconds=1))))
                reasons = _verdict(FakeApi(_listing(_run()), others={producer.workflow: stale}))
                self.assertTrue(any(producer.workflow in r and "older than" in r for r in reasons), reasons)

    def test_absent_producer_run_fails(self) -> None:
        for producer in (SANDBOX, STATIC, RULESET):
            with self.subTest(producer.workflow):
                reasons = _verdict(FakeApi(_listing(_run()), others={producer.workflow: _listing()}))
                self.assertTrue(any(f"run of {producer.workflow} exists" in r for r in reasons), reasons)

    def test_producer_run_of_a_non_nightly_event_never_selected(self) -> None:
        # static.yml also runs on push; only its scheduled/dispatched runs are its nightly.
        push = _listing(_prun(STATIC, event="push", created_at=_stamp(timedelta(hours=1))))
        reasons = _verdict(FakeApi(_listing(_run()), others={STATIC.workflow: push}))
        self.assertTrue(any("run of static.yml exists" in r for r in reasons), reasons)

    def test_missing_gate_job_fails(self) -> None:
        jobs = {SANDBOX_ID: [_jobs_page(SANDBOX_ID, ("freebsd-x64 (jail(8) inside vmactions VM)", "success"))]}
        reasons = _verdict(FakeApi(_listing(_run()), jobs=jobs))
        self.assertTrue(any(f"nightly-gate job {WINDOWS!r} did not run" in r for r in reasons), reasons)

    def test_unknown_job_blocks_unless_green_or_skipped(self) -> None:
        for conclusion, red in (("failure", True), ("cancelled", True), ("skipped", False), ("success", False)):
            with self.subTest(conclusion):
                jobs = {SANDBOX_ID: _gates_page(SANDBOX_ID, SANDBOX, ("admission-changes", conclusion))}
                self.assertEqual(bool(_verdict(FakeApi(_listing(_run()), jobs=jobs))), red)

    def test_non_blocking_job_never_decides(self) -> None:
        # A red informational job fails static.yml's run but not the nightly.
        failed = _listing(_prun(STATIC, conclusion="failure"))
        jobs = {STATIC_ID: _gates_page(STATIC_ID, STATIC, ("windows-static (dlmalloc, MSVC +crt-static)", "failure"))}
        self.assertEqual(_verdict(FakeApi(_listing(_run()), others={STATIC.workflow: failed}, jobs=jobs)), [])

    def test_gate_also_listed_non_blocking_is_still_judged(self) -> None:
        both = ng.Producer("x.yml", ("schedule",), None, frozenset({"heavy"}), frozenset({"heavy"}))
        jobs = [{"id": 1, "name": "heavy", "status": "completed", "conclusion": "failure", "run_id": 1}]
        self.assertTrue(ng.job_errors(jobs, both))

    def test_unfinished_job_fails(self) -> None:
        jobs = {STATIC_ID: [{"total_count": 1, "jobs": [{"id": 1, "name": "linux-cfree-gate (refusal is fail-closed)", "status": "in_progress", "conclusion": None, "run_id": STATIC_ID, "run_attempt": 1}]}]}
        self.assertTrue(_verdict(FakeApi(_listing(_run()), jobs=jobs)))

    def test_own_dispatch_recovers_only_its_producer(self) -> None:
        red = {SANDBOX.workflow: _listing(_prun(SANDBOX, conclusion="failure"))}
        own = {SANDBOX.workflow: _listing(_prun(SANDBOX, id=77, event="workflow_dispatch", head_branch="fix", head_sha=SHA))}
        self.assertEqual(_verdict(FakeApi(_listing(_run()), others=red, others_own=own)), [])
        # A green ci.yml dispatch of the change does not stand in for a red admission-sandbox.yml.
        ci_own = _listing(_run(id=78, head_branch="fix", head_sha=SHA))
        reasons = _verdict(FakeApi(_listing(_run()), own=ci_own, others=red))
        self.assertTrue(any(r.startswith("admission-sandbox.yml") for r in reasons), reasons)
        # A scheduled run never proves a change commit, even at its sha.
        scheduled = {SANDBOX.workflow: _listing(_prun(SANDBOX, id=79, head_branch="fix", head_sha=SHA))}
        self.assertTrue(_verdict(FakeApi(_listing(_run()), others=red, others_own=scheduled)))

    def test_producer_without_dispatch_has_no_branch_recovery(self) -> None:
        red = {RULESET.workflow: _listing(_prun(RULESET, conclusion="failure"))}
        own = {RULESET.workflow: _listing(_prun(RULESET, id=80, event="workflow_dispatch", head_branch="fix", head_sha=SHA))}
        api = FakeApi(_listing(_run()), others=red, others_own=own)
        reasons = _verdict(api)
        self.assertTrue(any(r.startswith("ruleset-admin-read.yml main nightly:") for r in reasons), reasons)
        self.assertTrue(all("RECONCILIATION.md" in r for r in reasons if r.startswith("ruleset-admin-read.yml")), reasons)
        self.assertFalse(any("ruleset-admin-read.yml/runs?" in c and "head_sha=" in c for c in api.calls))

    def test_producer_hint_names_the_recovery(self) -> None:
        red = {STATIC.workflow: _listing(_prun(STATIC, conclusion="failure"))}
        reasons = _verdict(FakeApi(_listing(_run()), others=red))
        self.assertTrue(any("gh workflow run static.yml --ref <branch>" in r for r in reasons), reasons)


REPORT_ONLY = ("cache-budget", "ruleset-drift")
CORRECTNESS_GATES = (
    "asan-all",
    "tsan",
    "linux-arm64-tier2 (fifth platform — fail-closed refuse-to-certify proof)",
    WASI_MACOS,
)


class ReportOnlyTest(unittest.TestCase):
    """A red nightly holds merges only through a correctness/SEAL/security job:
    the cache-budget and ruleset-drift reports never decide, every sanitizer and
    platform gate still does, and a job no table names blocks."""

    def ci_red(self, *jobs: tuple[str, str]) -> list[str]:
        """The verdict over a ci.yml nightly that concluded `failure` with every gate green plus `jobs`."""
        failed = _listing(_run(conclusion="failure"))
        return _verdict(FakeApi(failed, jobs={CI_ID: _gates_page(CI_ID, CI, *jobs)}))

    def test_cost_and_drift_reports_are_report_only(self) -> None:
        for name in REPORT_ONLY:
            with self.subTest(name):
                self.assertIn(name, CI.non_blocking)
                self.assertNotIn(name, CI.gates)
                self.assertIs(ng.job_role(CI, name), ng.NightlyRole.REPORTS)

    def test_red_report_does_not_hold(self) -> None:
        for conclusion in ("failure", "cancelled", "timed_out", "skipped"):
            with self.subTest(conclusion):
                self.assertEqual(self.ci_red(*((n, conclusion) for n in REPORT_ONLY)), [])

    def test_absent_report_does_not_hold(self) -> None:
        # A report-only job is never a gate, so its absence is no red either.
        self.assertEqual(self.ci_red(), [])

    def test_sanitizer_and_platform_gates_still_hold(self) -> None:
        for gate in CORRECTNESS_GATES:
            self.assertIs(ng.job_role(CI, gate), ng.NightlyRole.GATE)
            for conclusion in ("failure", "cancelled", "skipped", "timed_out"):
                with self.subTest(gate=gate, conclusion=conclusion):
                    jobs = {CI_ID: _gates_page(CI_ID, CI, *((n, "failure") for n in REPORT_ONLY), **{gate: conclusion})}
                    reasons = _verdict(FakeApi(_listing(_run(conclusion="failure")), jobs=jobs))
                    self.assertTrue(any(gate in r and "ci.yml" in r for r in reasons), reasons)

    def test_unknown_or_new_job_red_holds(self) -> None:
        self.assertIs(ng.job_role(CI, "brand-new-proof"), ng.NightlyRole.BLOCKS)
        for conclusion in ("failure", "cancelled", "timed_out"):
            with self.subTest(conclusion):
                reasons = self.ci_red(("brand-new-proof", conclusion))
                self.assertTrue(any("brand-new-proof" in r for r in reasons), reasons)

    def test_renamed_gate_holds(self) -> None:
        # A gate renamed in the workflow but not in the table: the old name did
        # not run, and the new name is an unknown job that blocks when red.
        renamed = "tsan (renamed)"
        page = [_jobs_page(CI_ID, *((g, "success") for g in sorted(CI.gates - {"tsan"})), (renamed, "failure"))]
        reasons = _verdict(FakeApi(_listing(_run(conclusion="failure")), jobs={CI_ID: page}))
        self.assertTrue(any("nightly-gate job 'tsan' did not run" in r for r in reasons), reasons)
        self.assertTrue(any(renamed in r for r in reasons), reasons)

    def test_renamed_report_holds(self) -> None:
        # A report-only job renamed without its table row is unknown, so it blocks.
        reasons = self.ci_red(("cache-budget-v2", "failure"))
        self.assertTrue(any("cache-budget-v2" in r for r in reasons), reasons)

    def test_every_manifest_disposition_has_a_role(self) -> None:
        from manifest_checks import self_consistency  # noqa: PLC0415  # PyYAML-backed, test-only

        self.assertLessEqual(set(self_consistency.VALID_DISPOSITIONS), set(ng.DISPOSITION_ROLES))
        self.assertIs(ng.DISPOSITION_ROLES["nightly-gate"], ng.NightlyRole.GATE)
        for blocking in ("gate", "gate-external"):
            self.assertIs(ng.DISPOSITION_ROLES[blocking], ng.NightlyRole.BLOCKS)

    def test_unknown_disposition_refused(self) -> None:
        manifest = _manifest(
            ("heavy", "nightly-gate", "nightly-a.yml"), ("note", "informational", "nightly-a.yml"),
            ("odd", "advisory", "nightly-a.yml"),
        )
        errors = ng.producers_errors(manifest, SYNTH_TRIGGERS, (SYNTH,))
        self.assertTrue(any("'odd'" in e and "DISPOSITION_ROLES" in e for e in errors), errors)

    def test_gate_also_report_only_refused_by_lint(self) -> None:
        both = dataclasses.replace(SYNTH, non_blocking=SYNTH.non_blocking | SYNTH.gates)
        errors = ng.producers_errors(SYNTH_MANIFEST, SYNTH_TRIGGERS, (both,))
        self.assertTrue(any("'heavy' both as a gate and as report-only" in e for e in errors), errors)


class JobListingTest(unittest.TestCase):
    def test_pages_cover_the_total(self) -> None:
        jobs = [_jobs_page(5, ("a", "success"), total=2), _jobs_page(5, ("b", "success"), total=2)]
        self.assertEqual([j["name"] for j in ng.jobs_of(jobs, 5, 1)], ["a", "b"])

    def test_short_or_malformed_listing_refused(self) -> None:
        for pages in (
            [],
            [_jobs_page(5, ("a", "success"), total=2)],
            [_jobs_page(5, ("a", "success"), total=1), _jobs_page(5, ("b", "success"), total=2)],
            [{"total_count": 1}],
            [{"total_count": True, "jobs": []}],
            [{"total_count": -1, "jobs": []}],
            [None],
            [{"total_count": 1, "jobs": [{"name": 3, "run_id": 5}]}],
            [{"total_count": 1, "jobs": ["a"]}],
            [_jobs_page(6, ("a", "success"))],
        ):
            with self.subTest(pages), self.assertRaises(ng.NightlyError):
                ng.jobs_of(pages, 5, 1)

    def test_repeated_job_refused(self) -> None:
        # A page that shifted under the read repeats one job where another stood:
        # the count matches, the missing job would go unjudged.
        first = _jobs_page(5, ("a", "success"), total=2)
        again = {"total_count": 2, "jobs": [dict(first["jobs"][0])]}
        with self.assertRaises(ng.NightlyError):
            ng.jobs_of([first, again], 5, 1)

    def test_job_without_an_id_refused(self) -> None:
        for jid in (None, 0, -1, True, "7"):
            with self.subTest(jid):
                page = _jobs_page(5, ("a", "success"))
                page["jobs"][0]["id"] = jid
                with self.assertRaises(ng.NightlyError):
                    ng.jobs_of([page], 5, 1)

    def test_listing_past_the_page_bound_refused(self) -> None:
        size = ng.JOBS_PAGES[0]
        bound = ng.MAX_JOBS // size
        pages = [
            _jobs_page(SANDBOX_ID, *((f"j{p}-{i}", "success") for i in range(size)), total=ng.MAX_JOBS + 1)
            for p in range(bound + 1)
        ]
        api = FakeApi(_listing(_run()), jobs={SANDBOX_ID: pages})
        with self.assertRaises(ng.NightlyError):
            _verdict(api)
        self.assertEqual(sum(f"actions/runs/{SANDBOX_ID}/attempts/1/jobs?" in c for c in api.calls), bound)

    def _gateway_failing(self, api: FakeApi, sizes: tuple[int, ...]) -> object:
        def gateway(path: str) -> object:
            if "/jobs?" in path and any(f"per_page={size}&" in path for size in sizes):
                api.calls.append(path)
                raise ng.GhTransient(f"`gh api {path}` failed transiently {ng.GH_TRIES} times")
            return api(path)

        return gateway

    def test_job_listing_falls_back_to_a_smaller_page(self) -> None:
        api = FakeApi(_listing(_run()))
        with _patched(_gh_json=self._gateway_failing(api, ng.JOBS_PAGES[:1])):
            self.assertEqual(ng.verdict({"EVENT_NAME": "pull_request", "HEAD_SHA": SHA, "GITHUB_REF": "", "REPO": REPO}, NOW), [])
        smaller = [c for c in api.calls if f"/attempts/1/jobs?per_page={ng.JOBS_PAGES[1]}&" in c]
        self.assertTrue(smaller, api.calls)

    def test_job_listing_transient_at_every_size_stays_red(self) -> None:
        api = FakeApi(_listing(_run()))
        with _patched(_gh_json=self._gateway_failing(api, ng.JOBS_PAGES)):
            with self.assertRaises(ng.GhTransient):
                ng.verdict({"EVENT_NAME": "pull_request", "HEAD_SHA": SHA, "GITHUB_REF": "", "REPO": REPO}, NOW)
        for size in ng.JOBS_PAGES:
            self.assertTrue(any(f"per_page={size}&" in c for c in api.calls), size)

    def test_job_listing_refusal_never_falls_back(self) -> None:
        api = FakeApi(_listing(_run()))

        def refusing(path: str) -> object:
            if "/jobs?" in path:
                api.calls.append(path)
                raise ng.NightlyError(f"`gh api {path}` exited 1: gh: Not Found (HTTP 404)")
            return api(path)

        with _patched(_gh_json=refusing):
            with self.assertRaises(ng.NightlyError):
                ng.verdict({"EVENT_NAME": "pull_request", "HEAD_SHA": SHA, "GITHUB_REF": "", "REPO": REPO}, NOW)
        self.assertFalse(any(f"per_page={ng.JOBS_PAGES[1]}&" in c for c in api.calls), api.calls)

    def test_page_sizes_descend_and_divide_the_bound(self) -> None:
        self.assertEqual(list(ng.JOBS_PAGES), sorted(set(ng.JOBS_PAGES), reverse=True))
        self.assertGreater(len(ng.JOBS_PAGES), 1)
        self.assertTrue(all(ng.MAX_JOBS % size == 0 for size in ng.JOBS_PAGES))
        self.assertTrue(0 < ng.JOBS_PAGES[-1] and ng.JOBS_PAGES[0] <= 100)

    def test_job_listing_restarts_whole_after_a_midread_transient(self) -> None:
        # Page 1 at the first size is served, page 2 fails transiently: the next
        # size starts again at page 1 and judges only its own pages.
        api = FakeApi(_listing(_run()))
        names = sorted(SANDBOX.gates)
        first, second = ng.JOBS_PAGES[0], ng.JOBS_PAGES[1]
        partial = _jobs_page(SANDBOX_ID, (names[0], "success"), total=len(names))
        whole = _jobs_page(SANDBOX_ID, *((n, "success") for n in names))

        def gateway(path: str) -> object:
            if f"/runs/{SANDBOX_ID}/attempts/1/jobs?per_page={first}&" in path:
                api.calls.append(path)
                if path.endswith("&page=1"):
                    return partial
                raise ng.GhTransient(path)
            if f"/runs/{SANDBOX_ID}/attempts/1/jobs?per_page={second}&" in path:
                api.calls.append(path)
                return whole if path.endswith("&page=1") else {"total_count": len(names), "jobs": []}
            return api(path)

        with _patched(_gh_json=gateway):
            self.assertEqual(ng.verdict({"EVENT_NAME": "pull_request", "HEAD_SHA": SHA, "GITHUB_REF": "", "REPO": REPO}, NOW), [])
        self.assertIn(ng._jobs_path(REPO, SANDBOX_ID, 1, first, 2), api.calls)
        self.assertIn(ng._jobs_path(REPO, SANDBOX_ID, 1, second, 1), api.calls)

    def test_run_over_job_bound_refused_at_every_size(self) -> None:
        for i, size in enumerate(ng.JOBS_PAGES):
            with self.subTest(size=size):
                pages = [
                    _jobs_page(SANDBOX_ID, *((f"j{p}-{k}", "success") for k in range(size)), total=ng.MAX_JOBS + 1)
                    for p in range(ng.MAX_JOBS // size + 1)
                ]
                api = FakeApi(_listing(_run()), jobs={SANDBOX_ID: pages})
                with _patched(_gh_json=self._gateway_failing(api, ng.JOBS_PAGES[:i])):
                    with self.assertRaises(ng.NightlyError):
                        ng.verdict({"EVENT_NAME": "pull_request", "HEAD_SHA": SHA, "GITHUB_REF": "", "REPO": REPO}, NOW)
                self.assertEqual(sum(f"per_page={size}&" in c for c in api.calls), ng.MAX_JOBS // size)

    def test_every_page_read(self) -> None:
        names = sorted(SANDBOX.gates)
        self.assertGreater(len(names), 1)
        pages = [_jobs_page(SANDBOX_ID, (n, "success"), total=len(names)) for n in names]
        api = FakeApi(_listing(_run()), jobs={SANDBOX_ID: pages})
        self.assertEqual(_verdict(api), [])
        self.assertIn(ng._jobs_path(REPO, SANDBOX_ID, 1, ng.JOBS_PAGES[0], len(names)), api.calls)

    def test_jobs_read_the_judged_attempt_listing(self) -> None:
        path = ng._jobs_path(REPO, 5, 2, 30, 1)
        self.assertIn(f"repos/{REPO}/actions/runs/5/attempts/2/jobs?", path)
        self.assertIn("per_page=30&page=1", path)
        self.assertEqual(ng.JOBS_PAGES[0], 30)
        self.assertNotIn("filter=", path)
        self.assertNotIn("status=", path)

    def test_rerun_attempt_is_the_one_read(self) -> None:
        listed = _run(id=5, run_attempt=1, conclusion="failure", updated_at=_stamp(timedelta(hours=7)))
        document = _run(id=5, run_attempt=2, updated_at=_stamp(timedelta(hours=1)))
        api = FakeApi(_listing(listed), by_id={5: document})
        self.assertEqual(_verdict(api), [])
        ci_reads = [c for c in api.calls if "/actions/runs/5/" in c and "/jobs?" in c]
        self.assertTrue(ci_reads)
        self.assertTrue(all("/actions/runs/5/attempts/2/jobs?" in c for c in ci_reads), ci_reads)

    def test_job_of_another_attempt_refused(self) -> None:
        for bad in (1, None, "2", True, 0, 3):
            with self.subTest(bad):
                page = _jobs_page(5, ("a", "success"), ("b", "success"), attempt=2)
                if bad is None:
                    del page["jobs"][1]["run_attempt"]
                else:
                    page["jobs"][1]["run_attempt"] = bad
                with self.assertRaises(ng.NightlyError) as caught:
                    ng.jobs_of([page], 5, 2)
                self.assertIn("is of attempt", str(caught.exception))
        self.assertEqual(len(ng.jobs_of([_jobs_page(5, ("a", "success"), attempt=2)], 5, 2)), 1)

    def test_failing_judged_attempt_listing_stays_red(self) -> None:
        api = FakeApi(_listing(_run()))

        def gateway(path: str) -> object:
            if "/attempts/" in path and "/jobs?" in path:
                raise ng.NightlyError(f"`gh api {path}` exited 1: gh: Server Error (HTTP 502)")
            return api(path)

        class Frozen(datetime):
            @classmethod
            def now(cls, tz: object = None) -> datetime:
                return NOW

        env = {"EVENT_NAME": "pull_request", "HEAD_SHA": SHA, "GITHUB_REF": "", "REPO": REPO}
        saved_env = dict(os.environ)
        err = io.StringIO()
        try:
            os.environ.update(env)
            with _patched(_gh_json=gateway, datetime=Frozen), contextlib.redirect_stderr(err):
                self.assertEqual(ng.main(["--verdict"]), 1)
        finally:
            os.environ.clear()
            os.environ.update(saved_env)
        self.assertIn("/actions/runs/", err.getvalue())
        self.assertIn("/attempts/1/jobs?", err.getvalue())
        self.assertIn("RED", err.getvalue())


def _done(returncode: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["gh", "api"], returncode, stdout, stderr)


GATEWAY = "gh: Server Error (HTTP 502)\n"


class GhReadTest(unittest.TestCase):
    """A transient `gh api` failure is retried a bounded number of times; anything else refuses at once."""

    def read(self, answers: list[Callable[[], subprocess.CompletedProcess[str]]]) -> tuple[object, int, list[int]]:
        """Run `_gh_json` over scripted `gh` answers; return its result, the `gh` runs made, and the pauses."""
        runs: list[str] = []
        pauses: list[int] = []

        def gh(path: str) -> subprocess.CompletedProcess[str]:
            runs.append(path)
            return answers[min(len(runs), len(answers)) - 1]()

        with _patched(_gh_run=gh, _pause=pauses.append):
            try:
                result: object = ng._gh_json("repos/x/y")
            except ng.NightlyError as exc:
                result = exc
        return result, len(runs), pauses

    def test_transient_gh_failure_is_retried_then_green(self) -> None:
        result, runs, pauses = self.read([lambda: _done(1, stderr=GATEWAY), lambda: _done(0, stdout='{"ok": 1}')])
        self.assertEqual(result, {"ok": 1})
        self.assertEqual(runs, 2)
        self.assertEqual(pauses, [2])

    def test_persistent_transient_failure_stays_red(self) -> None:
        result, runs, pauses = self.read([lambda: _done(1, stderr=GATEWAY)])
        self.assertIsInstance(result, ng.NightlyError)
        self.assertIn("HTTP 502", str(result))
        self.assertEqual(runs, ng.GH_TRIES)
        self.assertEqual(pauses, list(ng.GH_BACKOFF_S))

    def test_refused_gh_failure_not_retried(self) -> None:
        for answer in (lambda: _done(1, stderr="gh: Not Found (HTTP 404)\n"), lambda: _done(0, stdout="<html>")):
            result, runs, pauses = self.read([answer, lambda: _done(0, stdout="{}")])
            self.assertIsInstance(result, ng.NightlyError)
            self.assertEqual(runs, 1)
            self.assertEqual(pauses, [])

    def test_stream_reset_and_timeout_are_transient(self) -> None:
        for stderr, want in (
            ("stream error: stream ID 1; CANCEL; received from peer", ng.GhFailure.TRANSIENT),
            ("gh: Service Unavailable (HTTP 503)", ng.GhFailure.TRANSIENT),
            ("gh: Bad Gateway (HTTP 502) after 30s", ng.GhFailure.TRANSIENT),
            ("gh: Not Found (HTTP 404)", ng.GhFailure.REFUSED),
            ("gh: Forbidden (HTTP 403)", ng.GhFailure.REFUSED),
            ("HTTP 502", ng.GhFailure.REFUSED),
            ("", ng.GhFailure.REFUSED),
        ):
            with self.subTest(stderr):
                self.assertEqual(ng.classify(1, stderr), want)
        self.assertEqual(ng.classify(0, GATEWAY), ng.GhFailure.REFUSED)

        def timeout() -> subprocess.CompletedProcess[str]:
            raise subprocess.TimeoutExpired(["gh", "api"], ng.GH_TIMEOUT_S)

        result, runs, pauses = self.read([timeout, lambda: _done(0, stdout="[]")])
        self.assertEqual(result, [])
        self.assertEqual((runs, pauses), (2, [2]))
        result, runs, _ = self.read([timeout])
        self.assertIsInstance(result, ng.NightlyError)
        self.assertEqual(runs, ng.GH_TRIES)


def _manifest(*entries: tuple[str, str, str]) -> dict:
    return {"checks": [{"context": c, "disposition": d, "producer": p} for c, d, p in entries]}


def _triggers(**on: tuple[str, ...]) -> dict:
    return {f"{name.replace('_', '-')}.yml": set(events) for name, events in on.items()}


SYNTH = ng.Producer(
    workflow="nightly-a.yml",
    events=("schedule", "workflow_dispatch"),
    recovery="workflow_dispatch",
    gates=frozenset({"heavy"}),
    non_blocking=frozenset({"note"}),
)
SYNTH_MANIFEST = _manifest(("heavy", "nightly-gate", "nightly-a.yml"), ("note", "informational", "nightly-a.yml"), ("fast", "gate", "nightly-a.yml"))
SYNTH_TRIGGERS = _triggers(nightly_a=("push", "schedule", "workflow_dispatch"))


class ProducersTest(unittest.TestCase):
    """`PRODUCERS` must equal what the manifest and each producer's triggers derive."""

    def check(self, manifest: object = SYNTH_MANIFEST, triggers: dict | None = None, declared: tuple = (SYNTH,)) -> list[str]:
        return ng.producers_errors(manifest, SYNTH_TRIGGERS if triggers is None else triggers, declared)

    def test_derived_producers_pass(self) -> None:
        self.assertEqual(self.check(), [])

    def test_repo_producers_match_the_manifest(self) -> None:
        self.assertEqual(ng.lint(), 0)

    def test_producer_absent_from_manifest_is_refused(self) -> None:
        extra = ng.Producer("gone.yml", ("schedule",), None, frozenset({"x"}), frozenset())
        errors = self.check(declared=(SYNTH, extra))
        self.assertTrue(any("gone.yml" in e and "produces no nightly-gate context" in e for e in errors), errors)

    def test_manifest_producer_absent_from_producers_is_refused(self) -> None:
        errors = self.check(declared=())
        self.assertTrue(any("nightly-a.yml" in e and "absent from PRODUCERS" in e for e in errors), errors)

    def test_duplicate_producer_refused(self) -> None:
        self.assertTrue(self.check(declared=(SYNTH, SYNTH)))

    def test_drifted_entry_refused(self) -> None:
        for drift in (
            {"gates": frozenset()},
            {"gates": frozenset({"heavy", "fast"})},
            {"non_blocking": frozenset()},
            {"events": ("workflow_dispatch",)},
            {"events": ("workflow_dispatch", "schedule")},
            {"recovery": None},
        ):
            with self.subTest(drift):
                declared = (ng.Producer(**{**SYNTH.__dict__, **drift}),)
                self.assertTrue(self.check(declared=declared))

    def test_trigger_drift_refused(self) -> None:
        for on in (("schedule",), ("push", "workflow_dispatch")):
            with self.subTest(on):
                self.assertTrue(self.check(triggers=_triggers(nightly_a=on)))

    def test_producer_without_nightly_trigger_refused(self) -> None:
        for triggers in (_triggers(nightly_a=("push", "pull_request")), {"nightly-a.yml": None}, {}):
            with self.subTest(triggers):
                errors = self.check(triggers=triggers)
                self.assertTrue(any("nightly-a.yml" in e for e in errors), errors)

    def test_context_declared_twice_refused(self) -> None:
        manifest = _manifest(("heavy", "nightly-gate", "nightly-a.yml"), ("heavy", "informational", "nightly-a.yml"), ("note", "informational", "nightly-a.yml"))
        errors = self.check(manifest=manifest)
        self.assertTrue(any("'heavy' more than once" in e for e in errors), errors)

    def test_unreadable_manifest_refused(self) -> None:
        for manifest in (None, {}, {"checks": {}}):
            with self.subTest(manifest):
                self.assertTrue(self.check(manifest=manifest))

    def test_non_blocking_dispositions_derived(self) -> None:
        manifest = _manifest(("heavy", "nightly-gate", "nightly-a.yml"), ("note", "candidate", "nightly-a.yml"), ("old", "delete", "nightly-a.yml"))
        declared = (ng.Producer(**{**SYNTH.__dict__, "non_blocking": frozenset({"note", "old"})}),)
        self.assertEqual(self.check(manifest=manifest, declared=declared), [])

    def test_triggers_of_reads_every_on_shape(self) -> None:
        self.assertEqual(ng.triggers_of({True: {"schedule": None}}), {"schedule"})
        self.assertEqual(ng.triggers_of({"on": ["push", "schedule"]}), {"push", "schedule"})
        self.assertEqual(ng.triggers_of({"on": "schedule"}), {"schedule"})
        for bad in (None, {}, {"on": 3}, {"on": [1]}, []):
            self.assertIsNone(ng.triggers_of(bad), bad)

    def test_wiring_includes_producer_check(self) -> None:
        manifest = {"checks": [*MANIFEST["checks"], *SYNTH_MANIFEST["checks"]]}
        self.assertEqual(ng.wiring_errors(WORKFLOW, manifest, SYNTH_TRIGGERS, (SYNTH,)), [])
        self.assertTrue(ng.wiring_errors(WORKFLOW, manifest, SYNTH_TRIGGERS, ()))


EMIT = _producer("toolchain-emit.yml")
WITHOUT_EMIT = tuple(p for p in ng.PRODUCERS if p is not EMIT)
RETIRED = ng.Producer(
    workflow="old-emit.yml",
    events=("schedule", "workflow_dispatch"),
    recovery="workflow_dispatch",
    gates=frozenset({"old-emit"}),
    non_blocking=frozenset(),
)


def _red(producer: ng.Producer, rid: int) -> dict:
    return _listing(_prun(producer, id=rid, conclusion="failure"))


NEW_GATE = "wasi-confinement-macos"
CI_ID = 1


def _without_gate(producers: tuple[ng.Producer, ...], workflow: str, gate: str) -> tuple[ng.Producer, ...]:
    """`producers` as a commit before `gate` joined `workflow`'s nightly-gate set held them."""
    return tuple(
        dataclasses.replace(p, gates=p.gates - {gate}) if p.workflow == workflow else p for p in producers
    )


class RunCommitGatesTest(unittest.TestCase):
    """A gate main added after its newest nightly is not refused as "did not run": that run's own
    commit never declared it. A gate the run's commit declared and the run lacks stays red."""

    BEFORE = _without_gate(ng.PRODUCERS, CI.workflow, NEW_GATE)

    @staticmethod
    def ci_jobs(*gates: str, **over: str) -> dict:
        return {CI_ID: [_jobs_page(CI_ID, *((g, over.get(g, "success")) for g in sorted(gates)))]}

    def test_gate_added_after_the_nightly_is_not_required_of_it(self) -> None:
        # Main gained a gate after its newest ci.yml nightly ran, so that run
        # has no such job.
        api = FakeApi(
            _listing(_run()),
            jobs=self.ci_jobs(*(CI.gates - {NEW_GATE})),
            run_tables={OTHER: _contents(_table_source(self.BEFORE))},
        )
        self.assertIn(NEW_GATE, CI.gates)
        self.assertEqual(_verdict(api), [])
        self.assertIn(OTHER, api.table_refs)

    def test_gate_the_run_commit_declared_and_the_run_lacks_is_refused(self) -> None:
        api = FakeApi(_listing(_run()), jobs=self.ci_jobs(*(CI.gates - {NEW_GATE})))
        reasons = _verdict(api)
        self.assertTrue(any(f"nightly-gate job {NEW_GATE!r} did not run" in r for r in reasons), reasons)

    def test_new_gate_that_ran_is_judged(self) -> None:
        api = FakeApi(
            _listing(_run()),
            jobs=self.ci_jobs(*CI.gates, **{NEW_GATE: "failure"}),
            run_tables={OTHER: _contents(_table_source(self.BEFORE))},
        )
        reasons = _verdict(api)
        self.assertTrue(any(NEW_GATE in r and "failure" in r for r in reasons), reasons)

    def test_older_gates_still_required(self) -> None:
        older = sorted(CI.gates - {NEW_GATE})[0]
        api = FakeApi(
            _listing(_run()),
            jobs=self.ci_jobs(*(CI.gates - {NEW_GATE, older})),
            run_tables={OTHER: _contents(_table_source(self.BEFORE))},
        )
        reasons = _verdict(api)
        self.assertTrue(any(f"nightly-gate job {older!r} did not run" in r for r in reasons), reasons)

    def test_gate_main_dropped_is_not_required(self) -> None:
        # A gate the run's commit declared but main has since dropped is main's
        # call: main's table is what the change must keep green.
        on_main = self.BEFORE
        api = FakeApi(
            _listing(_run()),
            on_main=on_main,
            jobs=self.ci_jobs(*(CI.gates - {NEW_GATE})),
            run_tables={OTHER: _contents(_table_source(ng.PRODUCERS))},
        )
        with _patched(PRODUCERS=on_main):
            self.assertEqual(_verdict(api), [])

    def test_producer_the_run_commit_lacks_is_judged_by_main_gates(self) -> None:
        # A run commit whose table has no entry for the workflow declares no
        # gate set; its absence is no proof a gate could not have run, so
        # main's full gate set judges the run (fail closed).
        missing = sorted(CI.gates)[0]
        without = tuple(p for p in ng.PRODUCERS if p.workflow != CI.workflow)
        api = FakeApi(
            _listing(_run()),
            jobs=self.ci_jobs(*(CI.gates - {missing})),
            run_tables={OTHER: _contents(_table_source(without))},
        )
        reasons = _verdict(api)
        self.assertTrue(any(f"nightly-gate job {missing!r} did not run" in r for r in reasons), reasons)

    def test_unreadable_run_commit_table_stays_red(self) -> None:
        for failure in (
            ng.NightlyError("`gh api ...` exited 1: gh: Not Found (HTTP 404)"),
            ng.GhTransient("`gh api ...` failed transiently 3 times"),
            {"type": "dir", "path": ng.SELF_PATH},
            _contents("PRODUCERS = ()\nPRODUCERS = ()\n"),
            _contents("PRODUCERS = (\n"),
        ):
            with self.subTest(failure=str(failure)[:60]), self.assertRaises(ng.NightlyError):
                _verdict(FakeApi(_listing(_run()), run_tables={OTHER: failure}))

    def test_run_commit_that_is_not_a_commit_is_refused(self) -> None:
        with self.assertRaises(ng.NightlyError):
            ng.producers_at(REPO, "b" * 39, "the run commit")


class MainTableTest(unittest.TestCase):
    """The producers judged are main's: a producer only the change lists waits for its first nightly on main."""

    def test_producer_the_change_introduces_is_not_judged(self) -> None:
        api = FakeApi(_listing(_run()), on_main=WITHOUT_EMIT, others={EMIT.workflow: _listing()})
        self.assertEqual(_verdict(api), [])
        self.assertTrue(any(EMIT.workflow in n for n in api.notices))
        self.assertFalse(any(f"/workflows/{EMIT.workflow}/" in c for c in api.calls))

    def test_introduced_producer_skipped_in_the_merge_queue_too(self) -> None:
        api = FakeApi(_listing(_run()), pr={"head": {"sha": SHA}}, on_main=WITHOUT_EMIT, others={EMIT.workflow: _listing()})
        ref = f"refs/heads/gh-readonly-queue/main/pr-7-{OTHER}"
        self.assertEqual(_verdict(api, EVENT_NAME="merge_group", HEAD_SHA="", GITHUB_REF=ref), [])

    def test_producer_on_main_without_a_run_stays_red(self) -> None:
        api = FakeApi(_listing(_run()), others={EMIT.workflow: _listing()})
        reasons = _verdict(api)
        self.assertTrue(any(EMIT.workflow in r and "no completed" in r for r in reasons), reasons)
        self.assertEqual(api.notices, [])

    def test_producer_on_main_with_a_red_nightly_stays_red(self) -> None:
        self.assertTrue(_verdict(FakeApi(_listing(_run()), others={EMIT.workflow: _red(EMIT, 950)})))

    def test_renamed_producer_judged_by_mains_definition(self) -> None:
        on_main = (*WITHOUT_EMIT, RETIRED)
        red = FakeApi(_listing(_run()), on_main=on_main, others={RETIRED.workflow: _red(RETIRED, 951), EMIT.workflow: _listing()})
        reasons = _verdict(red)
        self.assertTrue(any(RETIRED.workflow in r and "drops it" in r for r in reasons), reasons)
        self.assertFalse(any(f"/workflows/{RETIRED.workflow}/" in c and "head_sha=" in c for c in red.calls))
        green = FakeApi(_listing(_run()), on_main=on_main, others={EMIT.workflow: _listing()})
        self.assertEqual(_verdict(green), [])

    def test_retired_producer_not_recovered_by_a_dispatch_on_the_change(self) -> None:
        own = {RETIRED.workflow: _listing(_prun(RETIRED, id=952, head_sha=SHA, head_branch="fix"))}
        api = FakeApi(
            _listing(_run()),
            on_main=(*ng.PRODUCERS, RETIRED),
            others={RETIRED.workflow: _red(RETIRED, 953)},
            others_own=own,
        )
        self.assertTrue(_verdict(api))

    def test_deleted_producer_judged_by_mains_definition(self) -> None:
        api = FakeApi(_listing(_run()), others={STATIC.workflow: _red(STATIC, 954)})
        with _patched(PRODUCERS=tuple(p for p in ng.PRODUCERS if p is not STATIC)):
            reasons = _verdict(api)
        self.assertTrue(any(STATIC.workflow in r and "drops it" in r for r in reasons), reasons)

    def test_unreadable_main_table_stays_red(self) -> None:
        for failure in (
            ng.NightlyError("`gh api ...` exited 1: gh: Not Found (HTTP 404)"),
            ng.NightlyError("`gh api ...` exited 1: gh: Bad credentials (HTTP 401)"),
            ng.GhTransient("`gh api ...` failed transiently 3 times"),
        ):
            for where in ("main_ref", "main_table"):
                with self.subTest(where=where, failure=str(failure)), self.assertRaises(ng.NightlyError):
                    _verdict(FakeApi(_listing(_run()), on_main=WITHOUT_EMIT, **{where: failure}))

    def test_malformed_main_ref_refused(self) -> None:
        good = {"ref": "refs/heads/main", "object": {"type": "commit", "sha": MAIN_TIP}}
        bad = [
            [],
            {**good, "ref": "refs/tags/main"},
            {**good, "object": {"type": "tag", "sha": MAIN_TIP}},
            {**good, "object": {"type": "commit", "sha": "c" * 39}},
            {**good, "object": None},
            [good],
        ]
        for ref in bad:
            with self.subTest(ref=ref), self.assertRaises(ng.NightlyError):
                _verdict(FakeApi(_listing(_run()), main_ref=ref))

    def test_malformed_main_table_document_refused(self) -> None:
        good = _contents(_table_source(ng.PRODUCERS))
        bad = [
            "not a document",
            {**good, "type": "dir"},
            {**good, "type": "symlink"},
            {**good, "path": "x/nightly_green.py"},
            {**good, "encoding": "none", "content": ""},
            {**good, "content": None},
            {**good, "content": "@@not base64@@"},
            {**good, "content": base64.b64encode(b"\xff\xfe").decode()},
            {**good, "content": "A" * ((ng.MAX_SOURCE_BYTES + 2) // 3 * 4 + 4)},
        ]
        for doc in bad:
            with self.subTest(doc=str(doc)[:60]), self.assertRaises(ng.NightlyError):
                _verdict(FakeApi(_listing(_run()), main_table=doc))

    def test_unreadable_main_table_source_refused(self) -> None:
        entry = "Producer(workflow='a.yml', events=('schedule',), recovery=None, gates=frozenset({'a'}), non_blocking=frozenset())"
        bad = [
            "PRODUCERS = (",
            "X = ()",
            f"PRODUCERS = ({entry},)\nPRODUCERS = ({entry},)",
            f"PRODUCERS = ({entry},)\nPRODUCERS += ({entry},)",
            f"PRODUCERS = [{entry}]",
            f"PRODUCERS = ({entry}, {entry})",
            "PRODUCERS = (make(),)",
            "PRODUCERS = (Producer('a.yml', ('schedule',), None, frozenset(), frozenset()),)",
            "PRODUCERS = (Producer(workflow='a.yml', events=('schedule',), recovery=None, gates=frozenset()),)",
            f"PRODUCERS = ({entry[:-1]}, extra=1),)",
            "PRODUCERS = (Producer(workflow=NAME, events=('schedule',), recovery=None, gates=frozenset(), non_blocking=frozenset()),)",
            "PRODUCERS = (Producer(workflow='a.yml', events=(), recovery=None, gates=frozenset(), non_blocking=frozenset()),)",
            "PRODUCERS = (Producer(workflow='a.yml', events=('schedule',), recovery=None, gates={'a'}, non_blocking=frozenset()),)",
            "PRODUCERS = (Producer(workflow='a.yml', events=('schedule',), recovery=None, gates=frozenset({g for g in G}), non_blocking=frozenset()),)",
            "PRODUCERS = (Producer(workflow='a.yml', events=('schedule',), recovery=None, gates=frozenset({'a', 'a'}), non_blocking=frozenset()),)",
            "PRODUCERS = (Producer(workflow='a.yml', events=('schedule',), recovery=1, gates=frozenset(), non_blocking=frozenset()),)",
            "PRODUCERS: tuple",
            "PRODUCERS = (Producer(workflow='../a.yml', events=('schedule',), recovery=None, gates=frozenset(), non_blocking=frozenset()),)",
            "PRODUCERS = (Producer(workflow='a.yml/runs?branch=x', events=('schedule',), recovery=None, gates=frozenset(), non_blocking=frozenset()),)",
            "PRODUCERS = (Producer(workflow='a.txt', events=('schedule',), recovery=None, gates=frozenset(), non_blocking=frozenset()),)",
            "PRODUCERS = (Producer(workflow='a.yml', events=('push',), recovery=None, gates=frozenset(), non_blocking=frozenset()),)",
            "PRODUCERS = (Producer(workflow='a.yml', events=('schedule', 'schedule'), recovery=None, gates=frozenset(), non_blocking=frozenset()),)",
            "PRODUCERS = (Producer(workflow='a.yml', events=('schedule',), recovery='push', gates=frozenset(), non_blocking=frozenset()),)",
            f"PRODUCERS = ({entry},)\nif True:\n    PRODUCERS = ()",
            f"PRODUCERS = ({entry},)\ndef f():\n    global PRODUCERS\n    PRODUCERS = ()",
            f"PRODUCERS = ({entry},)\nfrom m import PRODUCERS",
            f"PRODUCERS = ({entry},)\nfrom m import x as PRODUCERS",
            f"PRODUCERS = ({entry},)\nfrom m import *",
            f"PRODUCERS = ({entry},)\n(PRODUCERS := ())",
            f"PRODUCERS = ({entry},)\nPRODUCERS, X = ((), 1)",
            f"PRODUCERS = ({entry},)\nfor PRODUCERS in ():\n    pass",
            f"PRODUCERS = ({entry},)\ndel PRODUCERS",
            f"PRODUCERS = ({entry},)\ndef PRODUCERS():\n    pass",
            f"PRODUCERS = ({entry},)\nclass PRODUCERS:\n    pass",
            f"PRODUCERS = ({entry},)\ntry:\n    pass\nexcept Exception as PRODUCERS:\n    pass",
            f"PRODUCERS = ({entry},)\nmatch 0:\n    case _ as PRODUCERS:\n        pass",
            f"PRODUCERS = ({entry},)\nwith open('x') as PRODUCERS:\n    pass",
        ]
        for source in bad:
            with self.subTest(source=source[:70]), self.assertRaises(ng.NightlyError):
                ng.parse_producers(source)
            with self.subTest(verdict=source[:70]), self.assertRaises(ng.NightlyError):
                _verdict(FakeApi(_listing(_run()), main_table=_contents(source)))

    def test_rendered_table_reads_back(self) -> None:
        self.assertEqual(ng.parse_producers(_table_source((*ng.PRODUCERS, RETIRED))), (*ng.PRODUCERS, RETIRED))

    def test_own_table_is_literal_readable(self) -> None:
        with open(os.path.join(HERE, "nightly_green.py"), encoding="utf-8") as fh:
            source = fh.read()
        self.assertEqual(ng.table_errors(source), [])
        self.assertTrue(ng.table_errors(source, WITHOUT_EMIT))
        self.assertTrue(ng.table_errors(source.replace('workflow="ci.yml"', 'workflow=CI_YML')))

    def test_judged_split(self) -> None:
        renamed_ci = dataclasses.replace(CI, gates=frozenset({"asan-all-v2"}))
        judged, introduced = ng.judged_producers((renamed_ci, EMIT), (CI, RETIRED))
        self.assertEqual(judged, [(CI, renamed_ci), (RETIRED, None)])
        self.assertEqual(introduced, [EMIT.workflow])

    def test_kept_producer_cannot_narrow_away_a_red_main_nightly(self) -> None:
        gate = "linux-cfree-gate (refusal is fail-closed)"
        narrowed = dataclasses.replace(STATIC, gates=frozenset(), non_blocking=STATIC.non_blocking | {gate})
        run = _prun(STATIC, conclusion="failure")
        api = FakeApi(
            _listing(_run()),
            others={STATIC.workflow: _listing(run)},
            jobs={STATIC_ID: [_jobs_page(STATIC_ID, (gate, "failure"))]},
        )
        with _patched(PRODUCERS=tuple(narrowed if p is STATIC else p for p in ng.PRODUCERS)):
            reasons = _verdict(api)
        self.assertTrue(any(gate in r and "main nightly" in r for r in reasons), reasons)

    def test_kept_producer_renaming_a_gate_job_is_judged_on_mains_nightly_by_mains_jobs(self) -> None:
        renamed = dataclasses.replace(STATIC, gates=frozenset({"linux-cfree-gate v2"}))
        api = FakeApi(_listing(_run()))
        with _patched(PRODUCERS=tuple(renamed if p is STATIC else p for p in ng.PRODUCERS)):
            self.assertEqual(_verdict(api), [])

    def test_change_cannot_grant_itself_a_recovery_main_refuses(self) -> None:
        granted = dataclasses.replace(RULESET, events=("schedule", "workflow_dispatch"), recovery="workflow_dispatch")
        own = _prun(RULESET, id=960, event="workflow_dispatch", head_sha=SHA, head_branch="fix")
        api = FakeApi(
            _listing(_run()),
            others={RULESET.workflow: _red(RULESET, 961)},
            others_own={RULESET.workflow: _listing(own)},
        )
        with _patched(PRODUCERS=tuple(granted if p is RULESET else p for p in ng.PRODUCERS)):
            reasons = _verdict(api)
        self.assertTrue(any(RULESET.workflow in r and "main only" in r for r in reasons), reasons)
        self.assertFalse(any(f"/workflows/{RULESET.workflow}/" in c and "head_sha=" in c for c in api.calls))


ASAN = "asan-all"
NOT_ACQUIRED_ANNOTATIONS = [
    {
        "path": ".github",
        "start_line": 1,
        "end_line": 1,
        "annotation_level": "notice",
        "title": "",
        "message": "Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.",
        "raw_details": "",
    },
    {
        "path": ".github",
        "start_line": 1,
        "end_line": 1,
        "annotation_level": "failure",
        "title": "",
        "message": ng.NOT_ACQUIRED_MESSAGE,
        "raw_details": "",
    },
]


def _unacquired_job(rid: int, name: str, attempt: int = 1, **over: object) -> dict:
    """A job document as GitHub serves one no hosted runner picked up: cancelled, no steps, no runner."""
    job = {
        "id": next(_JOB_IDS),
        "run_id": rid,
        "run_attempt": attempt,
        "name": name,
        "status": "completed",
        "conclusion": "cancelled",
        "steps": [],
        "runner_id": 0,
        "runner_name": "",
        "runner_group_id": 0,
        "runner_group_name": "",
    }
    job.update(over)
    return job


def _ci_page(rid: int, *odd: dict, attempt: int = 1) -> list[dict]:
    """One job page of a ci.yml run: `odd` jobs, and every other ci.yml gate green."""
    named = {job["name"] for job in odd}
    green = _jobs_page(rid, *((g, "success") for g in sorted(CI.gates - named)), attempt=attempt)["jobs"]
    jobs = [*green, *odd]
    return [{"total_count": len(jobs), "jobs": jobs}]


def _unacquired_api(*runs: dict, odd: dict[int, tuple[dict, ...]], notes: dict | None = None, **kw: object) -> FakeApi:
    """A ci.yml main listing of `runs`; each `odd[rid]` job set replaces those gates in that run's listing.

    Every job in `odd` with id in `notes` answers that annotation listing; by
    default every unacquired-shaped job answers the observed not-acquired listing.
    """
    jobs = {rid: _ci_page(rid, *extra, attempt=extra[0]["run_attempt"] if extra else 1) for rid, extra in odd.items()}
    annotations = {job["id"]: copy.deepcopy(NOT_ACQUIRED_ANNOTATIONS) for extra in odd.values() for job in extra}
    annotations.update(notes or {})
    return FakeApi(_listing(*runs), jobs=jobs, annotations=annotations, **kw)


def _failed(rid: int, hours: float, **over: object) -> dict:
    run = _run(id=rid, conclusion="failure", created_at=_stamp(timedelta(hours=hours)))
    run.update(over)
    return run


def _green(rid: int, hours: float) -> dict:
    return _run(id=rid, created_at=_stamp(timedelta(hours=hours)))


class AcquisitionTest(unittest.TestCase):
    """`acquisition` proves a job never acquired only with every mark at once."""

    def test_observed_shape_is_not_acquired(self) -> None:
        job = _unacquired_job(5, ASAN)
        self.assertEqual(ng.acquisition(job, copy.deepcopy(NOT_ACQUIRED_ANNOTATIONS)), ng.NotAcquired(job["id"]))
        nulls = _unacquired_job(5, ASAN, runner_id=None, runner_name=None)
        self.assertIsInstance(ng.acquisition(nulls, NOT_ACQUIRED_ANNOTATIONS[1:]), ng.NotAcquired)

    def test_each_missing_mark_is_acquired(self) -> None:
        good = NOT_ACQUIRED_ANNOTATIONS
        off_by_one = ng.NOT_ACQUIRED_MESSAGE[:-1] + "S"
        jobs = {
            "conclusion failure": _unacquired_job(5, ASAN, conclusion="failure"),
            "conclusion timed_out": _unacquired_job(5, ASAN, conclusion="timed_out"),
            "conclusion absent": {k: v for k, v in _unacquired_job(5, ASAN).items() if k != "conclusion"},
            "status in_progress": _unacquired_job(5, ASAN, status="in_progress"),
            "steps ran": _unacquired_job(5, ASAN, steps=[{"name": "Set up job", "status": "completed"}]),
            "steps absent": {k: v for k, v in _unacquired_job(5, ASAN).items() if k != "steps"},
            "steps not a list": _unacquired_job(5, ASAN, steps=None),
            "runner id": _unacquired_job(5, ASAN, runner_id=17),
            "runner id bool": _unacquired_job(5, ASAN, runner_id=False),
            "runner id text": _unacquired_job(5, ASAN, runner_id="0"),
            "runner name": _unacquired_job(5, ASAN, runner_name="GitHub Actions 17"),
            "no job id": _unacquired_job(5, ASAN, id=0),
        }
        for what, job in jobs.items():
            with self.subTest(what):
                self.assertEqual(ng.acquisition(job, copy.deepcopy(good)), ng.Acquired())
        failure = dict(good[1])
        listings = {
            "unread": None,
            "not a list": {"annotations": good},
            "empty": [],
            "notice only": good[:1],
            "level notice": [{**failure, "annotation_level": "notice"}],
            "level warning": [{**failure, "annotation_level": "warning"}],
            "message one byte off": [{**failure, "message": off_by_one}],
            "message with a trailing newline": [{**failure, "message": ng.NOT_ACQUIRED_MESSAGE + "\n"}],
            "message absent": [{k: v for k, v in failure.items() if k != "message"}],
            "another failure beside it": [failure, {**failure, "message": "Process completed with exit code 1."}],
            "a malformed entry": [failure, "x"],
            "possibly truncated": [failure] + [dict(good[0]) for _ in range(ng.ANNOTATIONS_PAGE - 1)],
        }
        for what, listing in listings.items():
            with self.subTest(what):
                self.assertEqual(ng.acquisition(_unacquired_job(5, ASAN), listing), ng.Acquired())
        # Control: one entry below the truncation bound still proves it.
        under = [failure] + [dict(good[0]) for _ in range(ng.ANNOTATIONS_PAGE - 2)]
        self.assertIsInstance(ng.acquisition(_unacquired_job(5, ASAN), under), ng.NotAcquired)

    def test_annotations_read_only_for_an_unacquired_shape(self) -> None:
        reads: list[str] = []

        def answer(path: str) -> object:
            reads.append(path)
            return copy.deepcopy(NOT_ACQUIRED_ANNOTATIONS)

        with _patched(_gh_json=answer):
            self.assertEqual(ng._acquisition(REPO, _unacquired_job(5, ASAN, steps=[{}])), ng.Acquired())
            self.assertEqual(reads, [])
            job = _unacquired_job(5, ASAN)
            self.assertEqual(ng._acquisition(REPO, job), ng.NotAcquired(job["id"]))
        self.assertEqual(reads, [ng.annotations_path(REPO, job["id"])])

    def test_unreadable_annotations_are_acquired(self) -> None:
        for failure in (
            ng.NightlyError("`gh api ...` exited 1: gh: Resource not accessible by integration (HTTP 403)"),
            ng.NightlyError("`gh api ...` exited 1: gh: Not Found (HTTP 404)"),
            ng.GhTransient("`gh api ...` failed transiently 3 times"),
        ):

            def refuse(path: str, failure: Exception = failure) -> object:
                raise failure

            with self.subTest(str(failure)), _patched(_gh_json=refuse):
                self.assertEqual(ng._acquisition(REPO, _unacquired_job(5, ASAN)), ng.Acquired())


class NotAcquiredRunTest(unittest.TestCase):
    """A run no runner picked up is passed over only on proof, and only to a run inside `MAX_AGE_H`."""

    def test_never_acquired_run_passed_over_to_older_green(self) -> None:
        api = _unacquired_api(_failed(10, 2), _green(9, 20), odd={10: (_unacquired_job(10, ASAN),)})
        self.assertEqual(_verdict(api), [])
        self.assertTrue(any("check-runs/" in c for c in api.calls), api.calls)
        self.assertTrue(any("passed over run(s) 10" in n for n in api.notices), api.notices)
        # Control: the very same run with no older run is red, so the green above is the older run's.
        self.assertTrue(_verdict(_unacquired_api(_failed(10, 2), odd={10: (_unacquired_job(10, ASAN),)})))

    def test_cancelled_run_conclusion_passed_over_too(self) -> None:
        cancelled = _failed(10, 2, conclusion="cancelled")
        api = _unacquired_api(cancelled, _green(9, 20), odd={10: (_unacquired_job(10, ASAN),)})
        self.assertEqual(_verdict(api), [])

    def test_older_run_is_judged_by_every_rule(self) -> None:
        odd = {10: (_unacquired_job(10, ASAN),), 9: (_jobs_page(9, (ASAN, "failure"))["jobs"][0],)}
        reasons = _verdict(_unacquired_api(_failed(10, 2), _failed(9, 20), odd=odd))
        self.assertTrue(any("'asan-all'" in r and "passed over run(s) 10" in r for r in reasons), reasons)

    def test_without_the_annotation_proof_red(self) -> None:
        off = [{**NOT_ACQUIRED_ANNOTATIONS[1], "message": ng.NOT_ACQUIRED_MESSAGE[:-1] + "S"}]
        notice = [{**NOT_ACQUIRED_ANNOTATIONS[1], "annotation_level": "notice"}]
        forbidden = ng.NightlyError("`gh api ...` exited 1: gh: Resource not accessible by integration (HTTP 403)")
        for what, note in (("missing", []), ("403", forbidden), ("one byte off", off), ("level notice", notice)):
            with self.subTest(what):
                job = _unacquired_job(10, ASAN)
                api = _unacquired_api(_failed(10, 2), _green(9, 20), odd={10: (job,)}, notes={job["id"]: note})
                reasons = _verdict(api)
                self.assertTrue(reasons)
                self.assertFalse(any("passed over" in r for r in reasons), reasons)
        # The default fixture with the annotation absent from the route (404) is red too.
        job = _unacquired_job(10, ASAN)
        api = _unacquired_api(_failed(10, 2), _green(9, 20), odd={10: (job,)})
        del api.annotations[job["id"]]
        self.assertTrue(_verdict(api))

    def test_without_the_job_shape_proof_red(self) -> None:
        for what, over in (
            ("steps", {"steps": [{"name": "Set up job", "status": "completed", "conclusion": "success"}]}),
            ("runner_id", {"runner_id": 17}),
            ("runner_name", {"runner_name": "GitHub Actions 17"}),
            ("failure", {"conclusion": "failure"}),
            ("timed_out", {"conclusion": "timed_out"}),
        ):
            with self.subTest(what):
                api = _unacquired_api(_failed(10, 2), _green(9, 20), odd={10: (_unacquired_job(10, ASAN, **over),)})
                reasons = _verdict(api)
                self.assertTrue(any("'asan-all'" in r for r in reasons), reasons)
                self.assertFalse(any("check-runs/" in c for c in api.calls), api.calls)

    def test_not_acquired_beside_a_real_red_is_red(self) -> None:
        real = _jobs_page(10, ("tsan", "failure"))["jobs"][0]
        api = _unacquired_api(_failed(10, 2), _green(9, 20), odd={10: (_unacquired_job(10, ASAN), real)})
        reasons = _verdict(api)
        self.assertTrue(any("'tsan'" in r for r in reasons), reasons)

    def test_not_acquired_with_a_missing_gate_is_red(self) -> None:
        page = _ci_page(10, _unacquired_job(10, ASAN))
        page[0]["jobs"] = [j for j in page[0]["jobs"] if j["name"] != "tsan"]
        page[0]["total_count"] = len(page[0]["jobs"])
        api = _unacquired_api(_failed(10, 2), _green(9, 20), odd={10: (_unacquired_job(10, ASAN),)})
        api.jobs[10] = page
        for job in page[0]["jobs"]:
            api.annotations.setdefault(job["id"], copy.deepcopy(NOT_ACQUIRED_ANNOTATIONS))
        reasons = _verdict(api)
        self.assertTrue(any("'tsan' did not run" in r for r in reasons), reasons)

    def test_fallback_older_than_the_age_bound_red(self) -> None:
        stale = _green(9, ng.MAX_AGE_H + 1)
        reasons = _verdict(_unacquired_api(_failed(10, 2), stale, odd={10: (_unacquired_job(10, ASAN),)}))
        self.assertTrue(any("older than" in r and "passed over run(s) 10" in r for r in reasons), reasons)
        # Control: the same fallback inside the bound is green.
        inside = _green(9, ng.MAX_AGE_H - 1)
        self.assertEqual(_verdict(_unacquired_api(_failed(10, 2), inside, odd={10: (_unacquired_job(10, ASAN),)})), [])

    def test_no_fallback_red(self) -> None:
        reasons = _verdict(_unacquired_api(_failed(10, 2), odd={10: (_unacquired_job(10, ASAN),)}))
        self.assertTrue(any("no completed" in r and "passed over run(s) 10" in r for r in reasons), reasons)

    def test_skip_cap(self) -> None:
        cap = ng.MAX_EVIDENCE_FREE_SKIPS
        within = [_failed(20 + i, 1 + i) for i in range(cap)]
        odd = {run["id"]: (_unacquired_job(run["id"], ASAN),) for run in within}
        self.assertEqual(_verdict(_unacquired_api(*within, _green(9, 30), odd=odd)), [])
        beyond = [_failed(20 + i, 1 + i) for i in range(cap + 1)]
        odd = {run["id"]: (_unacquired_job(run["id"], ASAN),) for run in beyond}
        reasons = _verdict(_unacquired_api(*beyond, _green(9, 30), odd=odd))
        names = ", ".join(str(run["id"]) for run in beyond)
        self.assertTrue(any(f"runs {names} in a row were never acquired" in r for r in reasons), reasons)

    def test_rerun_in_flight_of_a_never_acquired_attempt_passed_over(self) -> None:
        rerun = _run(id=10, run_attempt=2, status="in_progress", conclusion=None, created_at=_stamp(timedelta(hours=2)))
        api = _unacquired_api(rerun, _green(9, 20), odd={10: (_unacquired_job(10, ASAN, attempt=1),)})
        self.assertEqual(_verdict(api), [])
        self.assertIn(1, api.job_attempts)
        # A rerun in flight of a real red stays unfinished.
        real = _jobs_page(10, (ASAN, "failure"))["jobs"][0]
        reasons = _verdict(_unacquired_api(rerun, _green(9, 20), odd={10: (real,)}))
        self.assertTrue(any("status is 'in_progress'" in r for r in reasons), reasons)

    def test_unacquired_rerun_never_erases_an_earlier_real_red(self) -> None:
        # Attempt 1 failed for real; its re-run was never acquired. The red at this commit stands.
        real = _jobs_page(10, (ASAN, "failure"))["jobs"][0]
        again = _unacquired_job(10, ASAN, attempt=2)
        completed = _failed(10, 2, run_attempt=2)
        in_flight = _run(id=10, run_attempt=3, status="in_progress", conclusion=None, created_at=_stamp(timedelta(hours=2)))
        for what, run in (("completed", completed), ("re-run in flight", in_flight)):
            with self.subTest(what):
                api = _unacquired_api(run, _green(9, 20), odd={10: (again,)})
                api.jobs[(10, 1)] = _ci_page(10, real)
                reasons = _verdict(api)
                self.assertTrue(reasons)
                self.assertFalse(any("passed over" in r for r in reasons), reasons)
                self.assertTrue(any("/runs/10/attempts/1/" in c for c in api.calls), api.calls)
                # Control: an earlier attempt also never acquired is passed over.
                api = _unacquired_api(run, _green(9, 20), odd={10: (again,)})
                first = _unacquired_job(10, ASAN, attempt=1)
                api.jobs[(10, 1)] = _ci_page(10, first)
                api.annotations[first["id"]] = copy.deepcopy(NOT_ACQUIRED_ANNOTATIONS)
                self.assertEqual(_verdict(api), [])

    def test_earlier_attempt_unreadable_or_too_many_stands(self) -> None:
        again = _unacquired_job(10, ASAN, attempt=2)
        api = _unacquired_api(_failed(10, 2, run_attempt=2), _green(9, 20), odd={10: (again,)})
        api.jobs[(10, 1)] = [{"total_count": 1, "jobs": []}]
        reasons = _verdict(api)
        self.assertTrue(reasons)
        self.assertFalse(any("passed over" in r for r in reasons), reasons)
        many = ng.MAX_PROBED_ATTEMPTS + 1
        last = _unacquired_job(10, ASAN, attempt=many)
        api = _unacquired_api(_failed(10, 2, run_attempt=many), _green(9, 20), odd={10: (last,)})
        for attempt in range(1, many):
            job = _unacquired_job(10, ASAN, attempt=attempt)
            api.jobs[(10, attempt)] = _ci_page(10, job, attempt=attempt)
            api.annotations[job["id"]] = copy.deepcopy(NOT_ACQUIRED_ANNOTATIONS)
        reasons = _verdict(api)
        self.assertTrue(reasons)
        self.assertFalse(any("passed over" in r for r in reasons), reasons)
        self.assertFalse(any("/runs/10/attempts/1/" in c for c in api.calls), api.calls)

    def test_unknown_annotation_level_is_acquired(self) -> None:
        odd = [*copy.deepcopy(NOT_ACQUIRED_ANNOTATIONS), {**NOT_ACQUIRED_ANNOTATIONS[0], "annotation_level": "error"}]
        self.assertEqual(ng.acquisition(_unacquired_job(5, ASAN), odd), ng.Acquired())
        absent = [*copy.deepcopy(NOT_ACQUIRED_ANNOTATIONS), {"message": "x"}]
        self.assertEqual(ng.acquisition(_unacquired_job(5, ASAN), absent), ng.Acquired())

    def test_first_attempt_in_flight_never_selected(self) -> None:
        # An attempt-1 run in flight has no earlier attempt to probe; it is not a candidate at all (unchanged).
        running = _run(id=10, status="in_progress", conclusion=None, created_at=_stamp(timedelta(hours=2)))
        self.assertIsNone(ng._probe_attempt(running))
        self.assertIsNone(ng._probe_attempt(_run(id=10)))
        self.assertIsNone(ng._probe_attempt(_run(id=10, conclusion="timed_out")))

    def test_sandbox_producer_gate_not_acquired_passed_over(self) -> None:
        # The rule is generic: a scheduled admission-sandbox.yml run whose gate job was never acquired.
        newest = _prun(SANDBOX, id=70, conclusion="failure", created_at=_stamp(timedelta(hours=2)))
        older = _prun(SANDBOX, id=69, created_at=_stamp(timedelta(hours=26)))
        job = _unacquired_job(70, WINDOWS)
        others = [(g, "success") for g in sorted(SANDBOX.gates - {WINDOWS})]
        page = _jobs_page(70, *others)
        page["jobs"].append(job)
        page["total_count"] = len(page["jobs"])
        api = FakeApi(
            _listing(_run()),
            others={SANDBOX.workflow: _listing(newest, older)},
            jobs={70: [page]},
            annotations={job["id"]: copy.deepcopy(NOT_ACQUIRED_ANNOTATIONS)},
        )
        self.assertEqual(_verdict(api), [])
        api.annotations[job["id"]] = []
        reasons = _verdict(api)
        head = "admission-sandbox.yml main nightly:"
        self.assertTrue(any(r.startswith(head) and "70" in r for r in reasons), reasons)
        self.assertFalse(any("passed over" in r for r in reasons), reasons)


if __name__ == "__main__":
    unittest.main()
