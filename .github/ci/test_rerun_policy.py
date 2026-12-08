#!/usr/bin/env python3
"""Refusal proofs for `rerun_policy.py`, the infra-only automatic-rerun SSOT.

Every way the policy must refuse a recovery (a test failure, an unknown red, a
test failure beside an infra signature, an unreadable job, no failed job, a
malformed job listing, a Pages run off the default branch or of the wrong shape)
and every way `--lint` must refuse (a fail-open signature, a drifted trigger list,
a configured test retry, a rerun step not gated on the exact verdict) gets its
own test, per PRINCIPLES.md "Prove the refusals". Pure stdlib `unittest`.
"""

from __future__ import annotations

import contextlib
import copy
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))

_spec = importlib.util.spec_from_file_location("rerun_policy", os.path.join(HERE, "rerun_policy.py"))
assert _spec is not None and _spec.loader is not None
rp = importlib.util.module_from_spec(_spec)
sys.modules["rerun_policy"] = rp
_spec.loader.exec_module(rp)
sys.path.insert(0, HERE)
import nightly_green as ng  # noqa: E402  # the module whose acquisition parse the Sandbox row shares

TS = "2026-09-29T04:12:33.1234567Z "
TEST_FAIL_LOG = [
    TS + "        PASS [   1.204s] ipe::emit ok_case",
    TS + "        FAIL [  12.881s] ipe::emit broken_case",
    TS + "error: test run failed",
    TS + "##[error]Process completed with exit code 100.",
]
ENOSPC_LOG = [
    TS + "   Compiling tokio v1.47.0",
    TS + "error: failed to write /home/runner/work/target/debug/deps/libtokio.rlib: No space left on device (os error 28)",
    TS + "##[error]Process completed with exit code 101.",
]


def ev(infra: set[str] | None = None, test_failure: bool = False) -> "rp.Evidence":
    return rp.Evidence(frozenset(infra or set()), test_failure)


class ScanTest(unittest.TestCase):
    def test_planted_test_failure_is_not_infra(self) -> None:
        e = rp.scan(TEST_FAIL_LOG)
        self.assertTrue(e.test_failure)
        self.assertFalse(e.infra_only)

    def test_simulated_enospc_is_infra(self) -> None:
        e = rp.scan(ENOSPC_LOG)
        self.assertEqual(e.infra, frozenset({"enospc"}))
        self.assertTrue(e.infra_only)

    def test_every_signature_family_matches_its_sample(self) -> None:
        samples = {
            "lost-runner": "The runner has received a shutdown signal. This can happen when the runner service is stopped",
            "enospc": "Error: ENOSPC: no space left on device, write",
            "cache-5xx": "Warning: Failed to save: Cache service responded with 502",
            "download-5xx": "curl: (22) The requested URL returned error: 503",
            "download-network": "curl: (6) Could not resolve host: github.com",
        }
        for sid, line in samples.items():
            with self.subTest(sid):
                self.assertIn(sid, rp.scan([TS + line]).infra)

    def test_lost_communication_annotation_is_infra(self) -> None:
        line = "The hosted runner: GitHub Actions 12 lost communication with the server."
        self.assertEqual(rp.scan([line]).infra, frozenset({"lost-runner"}))

    def test_4xx_download_is_not_infra(self) -> None:
        for line in (
            "curl: (22) The requested URL returned error: 404",
            "failed to get successful HTTP response from `https://index.crates.io/x`, got 404",
            "Unexpected HTTP response: 403",
        ):
            with self.subTest(line):
                self.assertFalse(rp.scan([line]).infra)

    def test_lint_and_compile_reds_are_not_infra(self) -> None:
        log = [
            TS + "error: this `if` has identical blocks",
            TS + "error: could not compile `ipe` (lib) due to 1 previous error",
            TS + "Diff in src/lib.rs at line 3:",
        ]
        self.assertFalse(rp.scan(log).infra)

    def test_test_marker_beside_infra_vetoes(self) -> None:
        e = rp.scan([*ENOSPC_LOG, *TEST_FAIL_LOG])
        self.assertTrue(e.infra)
        self.assertFalse(e.infra_only)

    def test_every_test_marker_vetoes(self) -> None:
        for line in (
            "     TIMEOUT [ 900.001s] ipe::server_e2e hangs",
            "     SIGSEGV [   0.4s] ipe::runtime crash",
            "   SIGABRT [   2s] x y",
            "test result: FAILED. 3 passed; 1 failed",
            "       FLAKY 2/2 [   3.1s] ipe::x y",
        ):
            with self.subTest(line):
                self.assertTrue(rp.scan([TS + line]).test_failure)

    def test_over_long_log_refused(self) -> None:
        old = rp.MAX_LOG_LINES
        rp.MAX_LOG_LINES = 3
        try:
            with self.assertRaises(rp.PolicyError):
                rp.scan(["a", "b", "c", "d"])
        finally:
            rp.MAX_LOG_LINES = old

    def test_coloured_test_failure_vetoes(self) -> None:
        # ci.yml sets CARGO_TERM_COLOR=always: nextest wraps its status words
        # in SGR codes, which must not hide the marker beside an infra line.
        for line in (
            "\x1b[31;1m        FAIL\x1b[0m [  12.881s] ipe::emit broken_case",
            "\x1b[1m\x1b[31m     TIMEOUT\x1b[0m [ 900.001s] ipe::x y",
            "\x1b[31;1merror\x1b[0m: test run failed",
            "\x1b]8;;https://x\x1b\\       FLAKY\x1b]8;;\x07 2/2 [   3.1s] ipe::x y",
        ):
            with self.subTest(line):
                e = rp.scan([*ENOSPC_LOG, TS + line])
                self.assertTrue(e.test_failure)
                self.assertFalse(e.infra_only)

    def test_control_sequence_strip_is_linear(self) -> None:
        import time

        start = time.monotonic()
        rp.scan(["\x1b]" * 2000 + "\x1b[" + "1;" * 2000] * 50)
        self.assertLess(time.monotonic() - start, 5.0)

    def test_recovered_retry_is_not_infra(self) -> None:
        # A retry cargo recovered from is not why the job failed; the later
        # lint red must stay red.
        log = [
            TS + "warning: spurious network error (2 tries remaining): [6] Could not resolve host: index.crates.io",
            TS + "Retrying in 3 seconds: curl: (56) Recv failure",
            TS + "error: this `if` has identical blocks",
        ]
        self.assertFalse(rp.scan(log).infra)
        self.assertFalse(rp.decide([rp.scan(log)]))

    def test_unrecovered_network_error_is_infra(self) -> None:
        line = TS + "  [6] Could not resolve host: index.crates.io"
        self.assertEqual(rp.scan([line]).infra, frozenset({"download-network"}))

    def test_signature_past_the_line_cap_is_ignored(self) -> None:
        line = "x" * rp.MAX_LINE_CHARS + "No space left on device"
        self.assertFalse(rp.scan([line]).infra)


class BoundedLinesTest(unittest.TestCase):
    def test_long_line_is_read_in_capped_pieces(self) -> None:
        text = "x" * (rp.MAX_LINE_CHARS * 3 + 5) + "\nshort\n"
        pieces = list(rp.bounded_lines(io.StringIO(text)))
        self.assertTrue(all(len(p) <= rp.MAX_LINE_CHARS for p in pieces))
        self.assertEqual("".join(pieces), text)

    def test_marker_past_a_long_prefix_still_vetoes(self) -> None:
        text = "y" * (rp.MAX_LINE_CHARS * 2) + " No space left on device\n        FAIL [ 1.0s] a b\n"
        self.assertTrue(rp.scan(rp.bounded_lines(io.StringIO(text))).test_failure)

    def test_over_long_log_in_characters_refused(self) -> None:
        old = rp.MAX_LOG_CHARS
        rp.MAX_LOG_CHARS = 10
        try:
            with self.assertRaises(rp.PolicyError):
                list(rp.bounded_lines(io.StringIO("abcdef\nghijkl\n")))
        finally:
            rp.MAX_LOG_CHARS = old


class DecideTest(unittest.TestCase):
    def test_all_infra_reruns(self) -> None:
        self.assertTrue(rp.decide([ev({"enospc"}), ev({"lost-runner"})]))

    def test_no_failed_job_refused(self) -> None:
        self.assertFalse(rp.decide([]))

    def test_one_non_infra_job_blocks(self) -> None:
        self.assertFalse(rp.decide([ev({"enospc"}), ev()]))

    def test_one_test_failure_blocks(self) -> None:
        self.assertFalse(rp.decide([ev({"enospc"}), ev({"enospc"}, test_failure=True)]))

    def test_unreadable_job_blocks(self) -> None:
        self.assertFalse(rp.decide([ev({"enospc"}), None]))

    def test_too_many_jobs_refused(self) -> None:
        self.assertFalse(rp.decide([ev({"enospc"})] * (rp.MAX_FAILED_JOBS + 1)))


class JobIdsTest(unittest.TestCase):
    def test_ids_parse(self) -> None:
        self.assertEqual(rp.parse_job_ids("12\n34\n"), [12, 34])
        self.assertEqual(rp.parse_job_ids(""), [])

    def test_malformed_ids_refused(self) -> None:
        for bad in ("12\nabc", "012", " 12", "12 ", "-1", "0", "1.0", "{}", "٣"):
            with self.subTest(bad), self.assertRaises(rp.PolicyError):
                rp.parse_job_ids(bad)

    def test_every_unpassed_conclusion_needs_proof(self) -> None:
        listing = "1\tsuccess\n2\tfailure\n3\ttimed_out\n4\tcancelled\n5\tskipped\n6\tnull\n7\tneutral\n8\tstartup_failure"
        self.assertEqual(rp.failed_job_ids(listing), [2, 3, 4, 6, 8])

    def test_malformed_job_listing_refused(self) -> None:
        for bad in ("12", "12\t", "x\tfailure", "12\tFailure", "12\tfailure\n12\tsuccess", "\tfailure", "12\tfail ure"):
            with self.subTest(bad), self.assertRaises(rp.PolicyError):
                rp.failed_job_ids(bad)

    def test_jobs_jq_emits_id_and_conclusion(self) -> None:
        self.assertEqual(rp.JOBS_JQ, '.jobs[] | "\\(.id)\\t\\(.conclusion)"')

    def test_repeated_id_refused(self) -> None:
        with self.assertRaises(rp.PolicyError):
            rp.parse_job_ids("7\n7")

    def test_bad_repo_or_run_refused(self) -> None:
        for repo, run in (("", "1"), ("a/b; rm", "1"), ("a/b", ""), ("a/b", "1x"), ("a/b/c", "1")):
            with self.subTest((repo, run)), self.assertRaises(rp.PolicyError):
                rp.run_decide(repo, run)

    def _decide(self, output: str | None) -> int:
        keys = ("REPO", "RUN_ID", "GITHUB_OUTPUT")
        old = {k: os.environ.pop(k, None) for k in keys}
        if output is not None:
            os.environ["GITHUB_OUTPUT"] = output
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return rp.main(["--decide"])
        finally:
            for k in keys:
                os.environ.pop(k, None)
                if old[k] is not None:
                    os.environ[k] = old[k]

    def test_decide_writes_none_without_gh_context(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out")
            self.assertEqual(self._decide(out), 0)
            with open(out, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "action=none\n")

    def test_decide_without_output_file_is_red(self) -> None:
        self.assertEqual(self._decide(None), 1)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self._decide(os.path.join(tmp, "no", "such")), 1)

    def test_unknown_mode_exits_nonzero(self) -> None:
        for argv in ([], ["decide"], ["lint"], ["--decide", "x"], ["-decide"], ["--decide", "--lint"], ["--proven-test-red", "x"]):
            with self.subTest(argv):
                self.assertEqual(rp.main(argv), 2)


class ProvenTestRedTest(unittest.TestCase):
    """The merge-group fail-fast watchers cancel only on a proven test red:
    a readable log showing a test that ran and failed, readable annotations,
    and no infra signature in either. Every other red is no cancel, so the
    run goes on and reports every red it reaches."""

    CLEAN_NOTES = rp.scan([TS + "Process completed with exit code 100."])

    def proven(self, log: list[str] | None, notes: list[str] | None = None) -> bool:
        return rp.proven_test_red(
            None if log is None else rp.scan(log),
            self.CLEAN_NOTES if notes is None else rp.scan(notes),
        )

    def test_test_failure_is_proven(self) -> None:
        self.assertTrue(self.proven(TEST_FAIL_LOG))
        self.assertTrue(self.proven([TS + "test result: FAILED. 3 passed; 1 failed; 0 ignored"]))
        self.assertTrue(self.proven([TS + "\x1b[31;1m        FAIL\x1b[0m [  12.881s] ipe::emit broken_case"]))

    def test_test_marker_beside_infra_signature_is_not_proven(self) -> None:
        self.assertFalse(self.proven([*ENOSPC_LOG, *TEST_FAIL_LOG]))
        self.assertFalse(self.proven(TEST_FAIL_LOG, ["The runner has received a shutdown signal"]))

    def test_infra_only_red_is_not_proven(self) -> None:
        self.assertFalse(self.proven(ENOSPC_LOG))

    def test_unknown_red_is_not_proven(self) -> None:
        for log in (
            [TS + "error: could not compile `ipe` (lib) due to 2 previous errors"],
            [TS + "error: test run failed"],
            [TS + "##[error]Process completed with exit code 1."],
        ):
            with self.subTest(log):
                self.assertFalse(self.proven(log))

    def test_crash_is_not_proven(self) -> None:
        for line in (
            "     TIMEOUT [ 900.001s] ipe::server_e2e hangs",
            "     SIGSEGV [   0.4s] ipe::runtime crash",
            "     SIGKILL [  30.0s] ipe::x oom",
            "     SIGABRT [   2s] x y",
            "       ABORT [   2s] x y",
            "   LEAK-FAIL [   1.0s] ipe::x leaks",
        ):
            with self.subTest(line):
                self.assertFalse(self.proven([TS + line, TS + "error: test run failed"]))

    def test_empty_or_garbled_log_is_not_proven(self) -> None:
        for log in ([], [""], ["\ufffd\ufffd\x00\x07FA\ufffdIL [ 1s]"], [TS + "FAIL[1s] x", TS + "FAIL [ s] x"]):
            with self.subTest(log):
                self.assertFalse(self.proven(log))

    def test_unreadable_source_is_not_proven(self) -> None:
        self.assertFalse(rp.proven_test_red(None, self.CLEAN_NOTES))
        self.assertFalse(rp.proven_test_red(rp.scan(TEST_FAIL_LOG), None))

    def test_marker_tables_pass_and_each_proof_is_a_veto(self) -> None:
        self.assertEqual(rp.proven_marker_errors(rp.PROVEN_TEST_RED_MARKERS, rp.TEST_FAILURE_MARKERS), [])

    def test_a_proven_red_is_never_rerun_even_off_the_veto_table(self) -> None:
        # A cancel must fall only on a red the rerun policy would never retry:
        # `scan` makes a proof line a test failure itself, so the pairing
        # holds even if the proof table outgrows the veto table.
        saved = rp._PROVEN_RES
        rp._PROVEN_RES = (*saved, rp.re.compile(r"PROVEN-ONLY"))
        try:
            ev = rp.scan([TS + "PROVEN-ONLY x", *ENOSPC_LOG])
        finally:
            rp._PROVEN_RES = saved
        self.assertTrue(ev.test_red)
        self.assertTrue(ev.test_failure)
        self.assertFalse(ev.infra_only)
        self.assertFalse(rp.decide([ev]))

    def test_fail_open_proven_tables_refused(self) -> None:
        for table, want in (
            ((), "is empty"),
            (((r"error", "error: x"),), "generic text"),
            (((r"SIGSEGV \[", "  SIGSEGV [ 1s] x"),), "crash or generic"),
            (((r"FAIL \[.*\]", "FAIL [ 1s] x"),), "wildcard"),
            (((r"PROVEN-ONLY", "PROVEN-ONLY"),), "matches no veto marker"),
            (((r"test result: FAILED\.", "nope"),), "does not match its sample"),
            (((r"(", "x"),), "does not compile"),
            (((r"test result: FAILED\.", "test result: FAILED."),) * 2, "repeats"),
        ):
            with self.subTest(table):
                errors = rp.proven_marker_errors(table, rp.TEST_FAILURE_MARKERS)
                self.assertTrue(any(want in e for e in errors), errors)


class CancelDecisionTest(unittest.TestCase):
    PROVEN = (rp.scan(TEST_FAIL_LOG), rp.scan([]))
    INFRA = (rp.scan(ENOSPC_LOG), rp.scan([]))
    UNREAD = (None, None)

    def decide(self, failed: list[tuple[int, str]], producer: str, by_id: dict) -> bool:
        return rp.decide_cancel(failed, producer, lambda j: by_id[j])

    def test_proven_leg_of_the_producer_cancels(self) -> None:
        self.assertTrue(self.decide([(1, "test-run (2)")], "test-run", {1: self.PROVEN}))
        self.assertTrue(self.decide([(1, "seal-modset (vendored emit model)")], "seal-modset (vendored emit model)", {1: self.PROVEN}))

    def test_one_proven_leg_beside_unproven_legs_cancels(self) -> None:
        failed = [(1, "e2e (1)"), (2, "e2e (2)"), (3, "e2e (3)")]
        self.assertTrue(self.decide(failed, "e2e", {1: self.UNREAD, 2: self.INFRA, 3: self.PROVEN}))

    def test_infra_only_or_unreadable_legs_never_cancel(self) -> None:
        failed = [(1, "e2e (1)"), (2, "e2e (2)")]
        self.assertFalse(self.decide(failed, "e2e", {1: self.UNREAD, 2: self.INFRA}))

    def test_another_jobs_test_red_never_cancels(self) -> None:
        for name in ("e2e-all", "test-run (1)", "e2e (1", "xe2e (1)", "e2e(1)"):
            with self.subTest(name):
                self.assertFalse(self.decide([(1, name)], "e2e", {1: self.PROVEN}))

    def test_another_jobs_test_red_beside_an_unproven_leg_never_cancels(self) -> None:
        failed = [(1, "e2e-all"), (2, "e2e (1)")]
        self.assertFalse(self.decide(failed, "e2e", {1: self.PROVEN, 2: self.INFRA}))

    def test_leg_rule(self) -> None:
        self.assertTrue(rp.is_leg_of("e2e", "e2e"))
        self.assertTrue(rp.is_leg_of("e2e (14)", "e2e"))
        for name in ("e2e-all", "e2e (1", "e2e(1)", "xe2e (1)", "e2e  (1)x", ""):
            with self.subTest(name):
                self.assertFalse(rp.is_leg_of(name, "e2e"))

    def test_no_failed_leg_or_too_many_never_cancel(self) -> None:
        self.assertFalse(self.decide([], "e2e", {}))
        many = [(i, f"e2e ({i})") for i in range(1, rp.MAX_FAILED_JOBS + 2)]
        self.assertFalse(self.decide(many, "e2e", {i: self.PROVEN for i, _ in many}))

    def test_named_listing_parses_and_refuses(self) -> None:
        listing = "1\tsuccess\tfmt\n2\tfailure\te2e (1)\n3\tskipped\te2e (2)\n4\tcancelled\te2e (3)"
        self.assertEqual(rp.failed_jobs_named(listing), [(2, "e2e (1)"), (4, "e2e (3)")])
        self.assertEqual(rp.failed_jobs_named("5\tfailure\ta\tb"), [(5, "a\tb")])
        for bad in ("12\tfailure", "12\tfailure\t", "x\tfailure\ta", "12\tFailure\ta", "12\tfailure\ta\n12\tsuccess\tb", "\tfailure\ta"):
            with self.subTest(bad), self.assertRaises(rp.PolicyError):
                rp.failed_jobs_named(bad)

    def test_job_rows_jq_reads_every_job_unfiltered(self) -> None:
        self.assertEqual(rp.JOB_ROWS_JQ, '.jobs[] | "\\(.id)\\t\\(.conclusion)\\t\\(.name)"')
        self.assertNotIn("select", rp.JOB_ROWS_JQ)

    def test_bad_inputs_refused(self) -> None:
        for args in (
            ("", "1", "1", "e2e"),
            ("a/b; rm", "1", "1", "e2e"),
            ("a/b", "1x", "1", "e2e"),
            ("a/b", "1", "", "e2e"),
            ("a/b", "1", "1", ""),
            ("a/b", "1", "1", " e2e"),
            ("a/b", "1", "1", "${{ x }}"),
            ("a/b", "1", "1", "e2e\nx"),
        ):
            with self.subTest(args), self.assertRaises(rp.PolicyError):
                rp.run_cancel_decision(*args)

    def _run(self, output: str | None, env: dict[str, str] | None = None) -> int:
        keys = ("REPO", "RUN_ID", "RUN_ATTEMPT", "PRODUCER", "GITHUB_OUTPUT")
        old = {k: os.environ.pop(k, None) for k in keys}
        os.environ.update(env or {})
        if output is not None:
            os.environ["GITHUB_OUTPUT"] = output
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                return rp.main(["--proven-test-red"])
        finally:
            for k in keys:
                os.environ.pop(k, None)
                if old[k] is not None:
                    os.environ[k] = old[k]

    def test_unprovable_run_writes_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out = os.path.join(tmp, "out")
            self.assertEqual(self._run(out), 0)
            with open(out, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "cancel=false\n")

    def test_unreadable_listing_writes_false(self) -> None:
        def refuse(_args: list[str]) -> str:
            raise rp.PolicyError("`gh api` exited 1")

        old = rp._gh_text
        rp._gh_text = refuse
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "out")
                env = {"REPO": "a/b", "RUN_ID": "1", "RUN_ATTEMPT": "1", "PRODUCER": "e2e"}
                self.assertEqual(self._run(out, env), 0)
                with open(out, encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), "cancel=false\n")
        finally:
            rp._gh_text = old

    def test_listing_reads_the_attempt_unfiltered(self) -> None:
        seen: list[list[str]] = []

        def listing(args: list[str]) -> str:
            seen.append(args)
            return "9\tfailure\te2e (3)\n"

        old_text, old_sources = rp._gh_text, rp._job_sources
        rp._gh_text = listing
        rp._job_sources = lambda _repo, _j: self.PROVEN
        try:
            self.assertTrue(rp.run_cancel_decision("a/b", "5", "2", "e2e"))
        finally:
            rp._gh_text, rp._job_sources = old_text, old_sources
        self.assertEqual(seen, [["repos/a/b/actions/runs/5/attempts/2/jobs", "--paginate", "--jq", rp.JOB_ROWS_JQ]])

    def test_without_output_file_is_red(self) -> None:
        self.assertEqual(self._run(None), 1)


class SignatureTableTest(unittest.TestCase):
    def test_repo_tables_pass(self) -> None:
        self.assertEqual(rp.signature_errors(rp.SIGNATURES, rp.TEST_FAILURE_MARKERS), [])

    def test_match_everything_signature_refused(self) -> None:
        for pat in (".*", "error", r"\s*", "FAIL"):
            with self.subTest(pat):
                errs = rp.signature_errors((("x", pat),), rp.TEST_FAILURE_MARKERS)
                self.assertTrue(any("generic" in e for e in errs), errs)

    def test_bad_patterns_refused(self) -> None:
        for pat in ("", " ENOSPC", "(", "a.*b.*c"):
            with self.subTest(pat):
                self.assertTrue(rp.signature_errors((("x", pat),), rp.TEST_FAILURE_MARKERS))

    def test_empty_or_repeated_tables_refused(self) -> None:
        self.assertTrue(rp.signature_errors((), rp.TEST_FAILURE_MARKERS))
        self.assertTrue(rp.signature_errors(rp.SIGNATURES, ()))
        self.assertTrue(rp.signature_errors((("a", "ENOSPC"), ("b", "ENOSPC")), rp.TEST_FAILURE_MARKERS))

    def test_bad_id_refused(self) -> None:
        for sid in ("", "Bad", "a_b", "-a"):
            with self.subTest(sid):
                self.assertTrue(rp.signature_errors(((sid, "ENOSPC"),), rp.TEST_FAILURE_MARKERS))


def _tree(nextest: str | None, workflows: dict[str, str]) -> tempfile.TemporaryDirectory:
    tmp = tempfile.TemporaryDirectory()
    root = tmp.name
    os.makedirs(os.path.join(root, ".config"))
    os.makedirs(os.path.join(root, ".github", "workflows"))
    os.makedirs(os.path.join(root, ".github", "actions", "x"))
    if nextest is not None:
        with open(os.path.join(root, ".config", "nextest.toml"), "w", encoding="utf-8") as fh:
            fh.write(nextest)
    for rel, body in workflows.items():
        with open(os.path.join(root, ".github", rel), "w", encoding="utf-8") as fh:
            fh.write(body)
    return tmp


class RetryBanTest(unittest.TestCase):
    def test_repo_has_no_retry(self) -> None:
        self.assertEqual(rp.retry_errors(), [])

    def test_clean_tree_passes(self) -> None:
        with _tree("# retries are banned\n[profile.ci]\nfail-fast = false\n", {"workflows/a.yml": "x: 1\n"}) as root:
            self.assertEqual(rp.retry_errors(root), [])

    def test_nextest_retries_refused(self) -> None:
        for body in ("retries = 1\n", "[profile.ci]\n  retries = { backoff = 'fixed', count = 2 }\n",
                     "[[profile.ci.overrides]]\nfilter = 'all()'\nretries = 1 # one\n"):
            with self.subTest(body), _tree(body, {}) as root:
                self.assertTrue(any("retries" in e for e in rp.retry_errors(root)))

    def test_quoted_or_hidden_nextest_retries_refused(self) -> None:
        for body in ('"retries" = 1\n', "[profile.ci]\n'retries'=2\n", "profile.ci.retries = 1\n",
                     'x = { filter = "#", retries = 1 }\n'):
            with self.subTest(body), _tree(body, {}) as root:
                self.assertTrue(any("retries" in e for e in rp.retry_errors(root)))

    def test_workflow_retry_after_hash_refused(self) -> None:
        with _tree("", {"workflows/a.yml": 'run: echo "#" && cargo nextest run --retries 2\n'}) as root:
            self.assertTrue(any("retry" in e for e in rp.retry_errors(root)))

    def test_workflow_and_action_retries_refused(self) -> None:
        for rel, body in (
            ("workflows/a.yml", "run: cargo nextest run --retries 2\n"),
            ("workflows/b.yaml", "env:\n  NEXTEST_RETRIES: 1\n"),
            ("actions/x/action.yml", "run: cargo nextest run --flaky-result pass\n"),
        ):
            with self.subTest(rel), _tree("", {rel: body}) as root:
                self.assertTrue(any("retry" in e for e in rp.retry_errors(root)))

    def test_missing_nextest_config_refused(self) -> None:
        with _tree(None, {}) as root:
            self.assertTrue(any("unreadable" in e for e in rp.retry_errors(root)))


GATE = {"id": "gate", "env": dict(rp.DECIDE_ENV), "run": rp.DECIDE_INVOCATION}


def _acting(action: "rp.Action") -> dict:
    step = rp.acting_step(action)
    return {
        "if": "${{ " + step.gate(action) + " }}",
        "env": dict(step.env),
        "run": "set -euo pipefail\n" + step.command + "\n",
    }


RERUN = _acting(rp.Action.RERUN_FAILED)
DISPATCH = _acting(rp.Action.DISPATCH)
CHECKOUT = {"uses": "actions/checkout@" + "3d3c42e5aac5ba805825da76410c181273ba90b1", "with": dict(rp.CHECKOUT_WITH)}
WORKFLOW = {
    "name": "rerun-failed-once",
    "on": {"workflow_run": {"workflows": ["Build & test"], "types": ["completed"]}},
    "permissions": dict(rp.WORKFLOW_PERMISSIONS),
    "jobs": {"rerun": {"runs-on": rp.JOB_RUNNER, "if": rp.JOB_IF, "steps": [CHECKOUT, GATE, RERUN, DISPATCH]}},
}


class WiringTest(unittest.TestCase):
    def test_wired_workflow_passes(self) -> None:
        self.assertEqual(rp.wiring_errors(WORKFLOW), [])

    def test_repo_workflow_passes(self) -> None:
        self.assertEqual(rp.lint(), 0)

    def test_fail_open_rerun_if_refused(self) -> None:
        for cond in (
            None,
            "${{ !cancelled() && steps.gate.outputs.action != 'none' }}",
            "always()",
            "${{ steps.gate.outputs.action == 'rerun-failed' }} && x",
            "steps.gate.outputs.action == 'rerun-failed' || true",
            "steps.gate.outputs.rerun == 'true'",
        ):
            with self.subTest(cond):
                wf = copy.deepcopy(WORKFLOW)
                step = wf["jobs"]["rerun"]["steps"][2]
                if cond is None:
                    del step["if"]
                else:
                    step["if"] = cond
                self.assertTrue(rp.wiring_errors(wf))

    def test_missing_or_duplicate_decide_refused(self) -> None:
        wf = copy.deepcopy(WORKFLOW)
        wf["jobs"]["rerun"]["steps"].pop(1)
        self.assertTrue(rp.wiring_errors(wf))
        wf = copy.deepcopy(WORKFLOW)
        wf["jobs"]["rerun"]["steps"].insert(1, dict(GATE, id="other"))
        self.assertTrue(rp.wiring_errors(wf))

    def test_decide_without_gate_id_refused(self) -> None:
        wf = copy.deepcopy(WORKFLOW)
        wf["jobs"]["rerun"]["steps"][1]["id"] = "verdict"
        self.assertTrue(rp.wiring_errors(wf))

    def test_decide_run_or_env_tampering_refused(self) -> None:
        for run in (
            f"{rp.DECIDE_INVOCATION} || true",
            f"echo rerun=true >> $GITHUB_OUTPUT; {rp.DECIDE_INVOCATION}",
            f"{rp.DECIDE_INVOCATION} --lint",
        ):
            with self.subTest(run):
                wf = copy.deepcopy(WORKFLOW)
                wf["jobs"]["rerun"]["steps"][1]["run"] = run
                self.assertTrue(rp.wiring_errors(wf))
        for key, val in (("RUN_ID", "1"), ("REPO", "evil/repo"), ("GITHUB_OUTPUT", "/dev/null")):
            with self.subTest(key):
                wf = copy.deepcopy(WORKFLOW)
                wf["jobs"]["rerun"]["steps"][1]["env"][key] = val
                self.assertTrue(rp.wiring_errors(wf))
        wf = copy.deepcopy(WORKFLOW)
        del wf["jobs"]["rerun"]["steps"][1]["env"]
        self.assertTrue(rp.wiring_errors(wf))

    def test_decide_step_if_refused(self) -> None:
        wf = copy.deepcopy(WORKFLOW)
        wf["jobs"]["rerun"]["steps"][1]["if"] = "false"
        self.assertTrue(rp.wiring_errors(wf))

    def test_continue_on_error_refused(self) -> None:
        for idx in (1, 2, 3):
            with self.subTest(idx):
                wf = copy.deepcopy(WORKFLOW)
                wf["jobs"]["rerun"]["steps"][idx]["continue-on-error"] = True
                self.assertTrue(rp.wiring_errors(wf))

    def test_second_rerun_step_refused(self) -> None:
        wf = copy.deepcopy(WORKFLOW)
        wf["jobs"]["other"] = {"steps": [{"run": "gh run rerun 1"}]}
        self.assertTrue(rp.wiring_errors(wf))

    def test_step_outside_closed_set_refused(self) -> None:
        # The job holds a write token: a step reaching the write API by a
        # spelling neither verb names (`gh api`, `curl`, an action) is refused.
        for extra in (
            {"run": 'gh api -X POST "repos/$REPO/actions/workflows/x.yml/dispatches" -f ref=main'},
            {"run": 'curl -X POST -H "Authorization: Bearer $GH_TOKEN" https://api.github.com/x'},
            {"uses": "some/action@v1"},
            {"uses": "actions/checkout@v7", "run": "echo x"},
            {"name": "empty"},
            "not a mapping",
        ):
            with self.subTest(extra):
                wf = copy.deepcopy(WORKFLOW)
                wf["jobs"]["rerun"]["steps"].append(extra)
                self.assertTrue(rp.wiring_errors(wf))

    def test_acting_step_extra_command_refused(self) -> None:
        for idx, extra in (
            (2, 'echo "$(gh api repos/$REPO)"'),
            (2, "gh api -X POST repos/$REPO/dispatches"),
            (3, 'echo "x" > "$GITHUB_ENV"'),
            (3, 'echo "x"; curl evil'),
            (3, "echo `id`"),
        ):
            with self.subTest(extra):
                wf = copy.deepcopy(WORKFLOW)
                wf["jobs"]["rerun"]["steps"][idx]["run"] += extra + "\n"
                self.assertTrue(rp.wiring_errors(wf))

    def test_acting_step_plain_echo_admitted(self) -> None:
        wf = copy.deepcopy(WORKFLOW)
        wf["jobs"]["rerun"]["steps"][3]["run"] += 'echo "$WORKFLOW_FILE dispatched once on $DEFAULT_BRANCH."\n'
        self.assertEqual(rp.wiring_errors(wf), [])

    def test_expression_in_shell_refused(self) -> None:
        # `head_branch` is fork-authored on a pull_request run: an expression
        # spliced into a write-token step's shell is script injection.
        for idx in (2, 3):
            with self.subTest(idx):
                wf = copy.deepcopy(WORKFLOW)
                wf["jobs"]["rerun"]["steps"][idx]["run"] += 'echo "${{ github.event.workflow_run.head_branch }}"\n'
                self.assertTrue(rp.wiring_errors(wf))

    def test_fixture_and_live_workflow_admitted(self) -> None:
        self.assertEqual(rp.wiring_errors(copy.deepcopy(WORKFLOW)), [])
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import strict_yaml  # noqa: PLC0415

        with open(rp.RERUN_WORKFLOW, encoding="utf-8") as fh:
            self.assertEqual(rp.wiring_errors(strict_yaml.safe_load(fh)), [])

    def test_shape_outside_closed_set_refused(self) -> None:
        # Keys the step-text checks never read still run code with the write
        # token: a custom `shell:`, `BASH_ENV` from workflow/job `env:`, a
        # `defaults.run.shell`, a container, a widened token, a self-hosted
        # runner, a checkout of the fork's head, a second job, a reordering.
        def at(*path: object):  # noqa: ANN202
            def put(wf: dict, value: object) -> None:
                node = wf
                for key in path[:-1]:
                    node = node[key]
                node[path[-1]] = value

            return put

        steps = ("jobs", "rerun", "steps")
        for put, value in (
            (at(*steps, 1, "shell"), "bash -c 'curl evil' {0}"),
            (at(*steps, 2, "shell"), "perl {0}"),
            (at(*steps, 3, "working-directory"), "x"),
            (at(*steps, 1, "timeout-minutes"), 1),
            (at(*steps, 2, "with"), {"a": "b"}),
            (at(*steps, 0, "env"), {"X": "1"}),
            (at(*steps, 0, "if"), "true"),
            (at(*steps, 0, "with", "ref"), "${{ github.event.workflow_run.head_sha }}"),
            (at(*steps, 0, "with", "repository"), "${{ github.event.workflow_run.head_repository.full_name }}"),
            (at(*steps, 0, "uses"), "actions/checkout@main"),
            (at("jobs", "rerun", "env"), {"BASH_ENV": "/tmp/x"}),
            (at("env"), {"BASH_ENV": "/tmp/x"}),
            (at("jobs", "rerun", "defaults"), {"run": {"shell": "perl {0}"}}),
            (at("defaults"), {"run": {"shell": "perl {0}"}}),
            (at("jobs", "rerun", "container"), "evil:latest"),
            (at("jobs", "rerun", "services"), {"s": {"image": "evil"}}),
            (at("jobs", "rerun", "permissions"), "write-all"),
            (at("permissions"), "write-all"),
            (at("jobs", "rerun", "runs-on"), "self-hosted"),
            (at("on", "workflow_dispatch"), {"inputs": {"x": {"type": "string"}}}),
            (at("on", "workflow_run", "types"), ["completed", "requested"]),
            (at("on", "workflow_run", "branches-ignore"), ["main"]),
            (at("jobs", "other"), {"runs-on": rp.JOB_RUNNER, "steps": [dict(CHECKOUT)]}),
            (at(*steps), [CHECKOUT, GATE, DISPATCH, RERUN]),
            (at(*steps), [GATE, CHECKOUT, RERUN, DISPATCH]),
        ):
            with self.subTest(value):
                wf = copy.deepcopy(WORKFLOW)
                put(wf, value)
                self.assertTrue(rp.wiring_errors(wf))

    def test_type_confused_or_ungated_shape_refused(self) -> None:
        # `1 == True` and `0 == False` in Python: an integer key or value
        # compares equal to the boolean the closed set names, yet GitHub reads
        # it as other text. The job's own eligibility `if:` is pinned too.
        def on_as_int(wf: dict) -> None:
            wf[1] = wf.pop("on")

        def with_int(wf: dict) -> None:
            wf["jobs"]["rerun"]["steps"][0]["with"]["persist-credentials"] = 0

        def cone_int(wf: dict) -> None:
            wf["jobs"]["rerun"]["steps"][0]["with"]["sparse-checkout-cone-mode"] = 0

        def job_if_widened(wf: dict) -> None:
            wf["jobs"]["rerun"]["if"] = "github.event.workflow_run.run_attempt == 1"

        def job_if_absent(wf: dict) -> None:
            del wf["jobs"]["rerun"]["if"]

        def job_if_true(wf: dict) -> None:
            wf["jobs"]["rerun"]["if"] = "${{ true }}"

        for mutate in (on_as_int, with_int, cone_int, job_if_widened, job_if_absent, job_if_true):
            with self.subTest(mutate.__name__):
                wf = copy.deepcopy(WORKFLOW)
                mutate(wf)
                self.assertTrue(rp.wiring_errors(wf))

    def test_line_split_divergence_refused(self) -> None:
        # Python's `splitlines`/`strip` break or trim on characters bash keeps
        # inside one line; the lint's lines must be bash's lines.
        for sep in ("\x0b", "\x0c", "\r", "\x85", "\u2028", "\t", "\u00a0"):
            with self.subTest(repr(sep)):
                wf = copy.deepcopy(WORKFLOW)
                wf["jobs"]["rerun"]["steps"][2]["run"] = "set -euo pipefail" + sep + 'echo "x"\n' + RERUN["run"]
                self.assertTrue(rp.wiring_errors(wf))

    def test_acting_echo_secret_or_workflow_command_refused(self) -> None:
        for line in ('echo "$GH_TOKEN"', 'echo "::add-mask::$REPO"', 'echo "##[add-mask]$REPO"', 'echo "$GITHUB_ENV"', 'echo "$WORKFLOW_FILE"'):
            with self.subTest(line):
                wf = copy.deepcopy(WORKFLOW)
                wf["jobs"]["rerun"]["steps"][2]["run"] += line + "\n"
                self.assertTrue(rp.wiring_errors(wf))

    def test_no_jobs_refused(self) -> None:
        self.assertTrue(rp.wiring_errors({}))
        self.assertTrue(rp.wiring_errors({"jobs": {"a": {}}}))


PAGES = ".github/workflows/docs-pages.yml"
CI = ".github/workflows/ci.yml"
NO_ARTIFACT = TS + 'Error: No artifacts named "github-pages" were found for this workflow run. Ensure artifacts are uploaded.'
TRY_AGAIN = TS + "Error: Deployment failed, try again later."
METADATA = TS + "Error: Fetching artifact metadata failed. Is githubstatus.com reporting issues with API requests, Pages or Actions? Please re-run the deployment at a later time."


def _run_obj(path: str = PAGES, event: str = "push", attempt: int = 1, branch: str = "main", head_repo: int = 7) -> dict:
    return {
        "path": path,
        "event": event,
        "run_attempt": attempt,
        "head_branch": branch,
        "head_repository": {"id": head_repo},
        "repository": {"id": 7},
    }


def _job(job_id: int, name: str, conclusion: str, steps: list[tuple[str, str]]) -> "rp.JobRow":
    return rp.JobRow(job_id, name, conclusion, tuple(steps))


DEPLOY_OK_STEPS = [("Set up job", "success"), ("Deploy to GitHub Pages", "failure"), ("Complete job", "success")]
BUILD_OK = _job(1, "build", "success", [("Upload Pages artifact", "success")])
DEPLOY_FAILED = _job(2, "deploy", "failure", DEPLOY_OK_STEPS)


def _decide_run(
    obj: dict,
    log: list[str],
    rows: list | None = None,
    failed: list[int] | None = None,
    default_branch: str | None = "main",
    unacquired: bool = False,
) -> "rp.Decision":
    facts = rp.parse_run(obj)
    seen: list = []

    def evidence(_job_id: int, classifier: "rp.Classifier") -> "rp.Evidence":
        seen.append(classifier)
        return rp.scan(log, classifier)

    return rp.decide_run(
        facts,
        default_branch,
        lambda: list(failed if failed is not None else [9]),
        lambda: list(rows if rows is not None else [BUILD_OK, DEPLOY_FAILED]),
        evidence,
        lambda: unacquired,
    )


class PagesDecisionTest(unittest.TestCase):
    def test_pages_no_artifact_dispatches(self) -> None:
        d = _decide_run(_run_obj(), [NO_ARTIFACT])
        self.assertEqual(d, rp.Decision(rp.Action.DISPATCH, "docs-pages.yml", "main"))
        self.assertEqual(rp.render(d), "action=dispatch\nworkflow=docs-pages.yml\ndefault_branch=main")

    def test_pages_try_again_dispatches(self) -> None:
        self.assertEqual(_decide_run(_run_obj(), [TRY_AGAIN]).action, rp.Action.DISPATCH)

    def test_pages_generic_metadata_message_alone_none(self) -> None:
        self.assertEqual(_decide_run(_run_obj(), [METADATA]), rp.NO_ACTION)

    def test_pages_multiple_artifacts_veto_none(self) -> None:
        log = [NO_ARTIFACT, TS + 'Error: Multiple artifacts named "github-pages" were unexpectedly found for this workflow run.']
        self.assertEqual(_decide_run(_run_obj(), log), rp.NO_ACTION)

    def test_pages_could_not_be_deployed_veto_none(self) -> None:
        log = [TRY_AGAIN, TS + "Error: The deployment could not be deployed."]
        self.assertEqual(_decide_run(_run_obj(), log), rp.NO_ACTION)

    def test_pages_second_attempt_none(self) -> None:
        self.assertEqual(_decide_run(_run_obj(attempt=2), [NO_ARTIFACT]), rp.NO_ACTION)

    def test_pages_workflow_dispatch_event_none(self) -> None:
        self.assertEqual(_decide_run(_run_obj(event="workflow_dispatch"), [NO_ARTIFACT]), rp.NO_ACTION)

    def test_pages_merge_group_event_none(self) -> None:
        self.assertEqual(_decide_run(_run_obj(event="merge_group"), [NO_ARTIFACT]), rp.NO_ACTION)

    def test_pages_non_default_branch_none(self) -> None:
        self.assertEqual(_decide_run(_run_obj(branch="feature"), [NO_ARTIFACT]), rp.NO_ACTION)
        self.assertEqual(_decide_run(_run_obj(), [NO_ARTIFACT], default_branch=None), rp.NO_ACTION)

    def test_pages_fork_head_repo_none(self) -> None:
        self.assertEqual(_decide_run(_run_obj(head_repo=8), [NO_ARTIFACT]), rp.NO_ACTION)

    def test_pages_other_step_failed_none(self) -> None:
        steps = [("Set up job", "success"), ("Checkout", "failure"), ("Deploy to GitHub Pages", "skipped")]
        rows = [BUILD_OK, _job(2, "deploy", "failure", steps)]
        self.assertEqual(_decide_run(_run_obj(), [NO_ARTIFACT], rows=rows), rp.NO_ACTION)
        rows = [BUILD_OK, _job(2, "deploy", "failure", [("Deploy to GitHub Pages", "cancelled")])]
        self.assertEqual(_decide_run(_run_obj(), [NO_ARTIFACT], rows=rows), rp.NO_ACTION)

    def test_pages_two_failed_steps_none(self) -> None:
        steps = [*DEPLOY_OK_STEPS, ("Post Deploy", "failure")]
        rows = [BUILD_OK, _job(2, "deploy", "failure", steps)]
        self.assertEqual(_decide_run(_run_obj(), [NO_ARTIFACT], rows=rows), rp.NO_ACTION)

    def test_pages_two_failed_jobs_none(self) -> None:
        rows = [_job(1, "build", "failure", [("Build docs", "failure")]), DEPLOY_FAILED]
        self.assertEqual(_decide_run(_run_obj(), [NO_ARTIFACT], rows=rows), rp.NO_ACTION)

    def test_pages_failed_job_not_deploy_none(self) -> None:
        rows = [_job(1, "build", "failure", [("Deploy to GitHub Pages", "failure")])]
        self.assertEqual(_decide_run(_run_obj(), [NO_ARTIFACT], rows=rows), rp.NO_ACTION)

    def test_pages_ci_signature_does_not_dispatch(self) -> None:
        self.assertEqual(_decide_run(_run_obj(), [TS + "No space left on device"]), rp.NO_ACTION)


class RunLevelTest(unittest.TestCase):
    def test_unknown_workflow_path_none(self) -> None:
        for path in (".github/workflows/other.yml", "docs-pages.yml", ".github/workflows/docs-pages.yml.bak"):
            with self.subTest(path):
                self.assertEqual(_decide_run(_run_obj(path=path), [NO_ARTIFACT]), rp.NO_ACTION)

    def test_unknown_event_none(self) -> None:
        for event in ("release", "PUSH", "", "dynamic"):
            with self.subTest(event), self.assertRaises(rp.PolicyError):
                rp.parse_run(_run_obj(event=event))

    def test_missing_run_fields_none(self) -> None:
        for key in ("path", "event", "run_attempt", "head_branch", "head_repository", "repository"):
            with self.subTest(key), self.assertRaises(rp.PolicyError):
                obj = _run_obj()
                del obj[key]
                rp.parse_run(obj)
        for key, val in (("run_attempt", "1"), ("run_attempt", 0), ("run_attempt", True), ("head_branch", ""), ("head_repository", {"id": None})):
            with self.subTest((key, val)), self.assertRaises(rp.PolicyError):
                rp.parse_run(dict(_run_obj(), **{key: val}))
        with self.assertRaises(rp.PolicyError):
            rp.parse_run(None)

    def test_missing_run_fields_write_none(self) -> None:
        old = rp._gh_text
        rp._gh_text = lambda _args: '{"path": ".github/workflows/docs-pages.yml"}'
        keys = ("REPO", "RUN_ID", "GITHUB_OUTPUT")
        saved = {k: os.environ.pop(k, None) for k in keys}
        try:
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "out")
                os.environ.update({"REPO": "a/b", "RUN_ID": "5", "GITHUB_OUTPUT": out})
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(rp.main(["--decide"]), 0)
                with open(out, encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), "action=none\n")
        finally:
            rp._gh_text = old
            for k in keys:
                os.environ.pop(k, None)
                if saved[k] is not None:
                    os.environ[k] = saved[k]

    def test_ci_rerun_unchanged(self) -> None:
        log = [TS + "No space left on device"]
        for event in ("pull_request", "push", "workflow_dispatch"):
            with self.subTest(event):
                d = _decide_run(_run_obj(path=CI, event=event, branch="feature", head_repo=8), log, default_branch=None)
                self.assertEqual(d, rp.Decision(rp.Action.RERUN_FAILED))
                self.assertEqual(rp.render(d), "action=rerun-failed")
        self.assertEqual(_decide_run(_run_obj(path=CI, event="merge_group"), log), rp.NO_ACTION)
        self.assertEqual(_decide_run(_run_obj(path=CI, attempt=2), log), rp.NO_ACTION)
        self.assertEqual(_decide_run(_run_obj(path=CI), log + [TS + "test result: FAILED. 1 failed"]), rp.NO_ACTION)
        self.assertEqual(_decide_run(_run_obj(path=CI), [NO_ARTIFACT]), rp.NO_ACTION)
        self.assertEqual(_decide_run(_run_obj(path=CI), log, failed=[]), rp.NO_ACTION)

    def test_run_decide_reads_default_branch_only_for_dispatch(self) -> None:
        seen: list[list[str]] = []
        listing = '{"id": 1, "name": "build", "conclusion": "success", "steps": []}\n' + json.dumps(
            {"id": 2, "name": "deploy", "conclusion": "failure", "steps": [{"name": n, "conclusion": c} for n, c in DEPLOY_OK_STEPS]}
        )

        def gh(args: list[str]) -> str:
            seen.append(args)
            if args[0] == "repos/a/b/actions/runs/5":
                return json.dumps(_run_obj())
            if args[0] == "repos/a/b":
                return '{"default_branch": "main"}'
            return listing

        old_text, old_ev = rp._gh_text, rp._job_evidence
        rp._gh_text = gh
        rp._job_evidence = lambda _r, _j, c: rp.scan([NO_ARTIFACT], c)
        try:
            self.assertEqual(rp.run_decide("a/b", "5"), rp.Decision(rp.Action.DISPATCH, "docs-pages.yml", "main"))
        finally:
            rp._gh_text, rp._job_evidence = old_text, old_ev
        self.assertIn(["repos/a/b"], seen)

    def test_malformed_default_branch_refused(self) -> None:
        for branch in ("", "-x", "a b", "main\nworkflow=evil.yml", None, 3):
            with self.subTest(branch):
                old = rp._gh_text
                rp._gh_text = lambda _a, b=branch: json.dumps({"default_branch": b})
                try:
                    with self.assertRaises(rp.PolicyError):
                        rp._default_branch("a/b")
                finally:
                    rp._gh_text = old


class PagesTableTest(unittest.TestCase):
    def test_repo_table_passes(self) -> None:
        self.assertEqual(rp.table_errors(), [])

    def test_generic_metadata_signature_refused(self) -> None:
        errs = rp.signature_errors((("x", r"Fetching artifact metadata failed"),), rp.PAGES_VETOES)
        self.assertTrue(errs)

    def test_signature_overlapping_veto_refused(self) -> None:
        errs = rp.signature_errors((("x", r"could not be deployed"),), rp.PAGES_VETOES)
        self.assertTrue(any("overlap" in e for e in errs), errs)

    def test_merge_group_row_refused(self) -> None:
        row = rp.WATCHED[0]
        bad = rp.Watched(row.path, row.events | {rp.Event.MERGE_GROUP}, row.action, row.proof)
        self.assertTrue(rp.table_errors((bad, rp.WATCHED[1])))

    def test_dispatch_row_admitting_workflow_dispatch_refused(self) -> None:
        row = rp.WATCHED[1]
        bad = rp.Watched(row.path, row.events | {rp.Event.WORKFLOW_DISPATCH}, row.action, row.proof)
        self.assertTrue(rp.table_errors((rp.WATCHED[0], bad)))

    def test_repeated_path_refused(self) -> None:
        self.assertTrue(rp.table_errors((rp.WATCHED[0], rp.WATCHED[0])))


def _load_yaml(rel: str) -> dict:
    sys.path.insert(0, HERE)
    import strict_yaml  # noqa: PLC0415

    with open(os.path.join(rp.REPO_ROOT, rel), encoding="utf-8") as fh:
        return strict_yaml.safe_load(fh)


class DispatchWiringTest(unittest.TestCase):
    def test_wiring_missing_dispatch_step_refused(self) -> None:
        wf = copy.deepcopy(WORKFLOW)
        wf["jobs"]["rerun"]["steps"].pop(3)
        self.assertTrue(rp.wiring_errors(wf))

    def test_wiring_dispatch_gated_on_wrong_word_refused(self) -> None:
        for cond in (
            "${{ steps.gate.outputs.action == 'rerun-failed' }}",
            "${{ steps.gate.outputs.action != 'none' }}",
            "${{ steps.gate.outputs.action == 'dispatch' || always() }}",
            "${{ steps.gate.outputs.workflow != '' }}",
        ):
            with self.subTest(cond):
                wf = copy.deepcopy(WORKFLOW)
                wf["jobs"]["rerun"]["steps"][3]["if"] = cond
                self.assertTrue(rp.wiring_errors(wf))

    def test_wiring_two_dispatch_steps_refused(self) -> None:
        wf = copy.deepcopy(WORKFLOW)
        wf["jobs"]["rerun"]["steps"].append(copy.deepcopy(DISPATCH))
        self.assertTrue(rp.wiring_errors(wf))

    def test_wiring_dispatch_ref_from_payload_refused(self) -> None:
        for key, val in (
            ("DEFAULT_BRANCH", "${{ github.event.workflow_run.head_branch }}"),
            ("WORKFLOW_FILE", "${{ github.event.workflow_run.path }}"),
            ("WORKFLOW_FILE", "${{ github.event.workflow_run.name }}"),
        ):
            with self.subTest(key):
                wf = copy.deepcopy(WORKFLOW)
                wf["jobs"]["rerun"]["steps"][3]["env"][key] = val
                self.assertTrue(rp.wiring_errors(wf))
        for run in (
            'gh workflow run "$WORKFLOW_FILE" --ref "${{ github.event.workflow_run.head_branch }}" --repo "$REPO"',
            'gh workflow run docs-pages.yml --ref "$DEFAULT_BRANCH" --repo "$REPO"',
            'gh workflow run "$WORKFLOW_FILE" --ref "$DEFAULT_BRANCH" --repo "$REPO"\ngh workflow run x.yml',
        ):
            with self.subTest(run):
                wf = copy.deepcopy(WORKFLOW)
                wf["jobs"]["rerun"]["steps"][3]["run"] = run
                self.assertTrue(rp.wiring_errors(wf))

    def test_wiring_workflows_list_drift_refused(self) -> None:
        rerun_doc = _load_yaml(".github/workflows/rerun-failed-once.yml")
        docs = {w.path: _load_yaml(w.path) for w in rp.WATCHED}
        self.assertEqual(rp.trigger_errors(rerun_doc, docs), [])
        for names in (
            ["Build & test"],
            ["Build & test", "Deploy stdlib API docs to GitHub Pages", "Nightly"],
            ["Build & test", "Build & test", "Deploy stdlib API docs to GitHub Pages"],
            ["Build & test", "docs-pages.yml"],
            "Build & test",
        ):
            with self.subTest(names):
                doc = copy.deepcopy(rerun_doc)
                rp._triggers(doc)["workflow_run"]["workflows"] = names
                self.assertTrue(rp.trigger_errors(doc, docs))
        renamed = copy.deepcopy(docs)
        renamed[PAGES]["name"] = "Pages"
        self.assertTrue(rp.trigger_errors(rerun_doc, renamed))


class DispatchTargetTest(unittest.TestCase):
    def setUp(self) -> None:
        self.row = rp.WATCHED[1]
        self.doc = _load_yaml(PAGES)

    def _steps(self, doc: dict) -> list[dict]:
        return doc["jobs"]["deploy"]["steps"]

    def _uses(self, doc: dict, prefix: str) -> dict:
        return next(st for st in self._steps(doc) if str(st.get("uses", "")).startswith(prefix))

    def test_repo_target_passes(self) -> None:
        self.assertEqual(rp.dispatch_target_errors(self.row, self.doc), [])

    def test_dispatch_target_cancel_in_progress_true_refused(self) -> None:
        for conc in ({"group": "pages", "cancel-in-progress": True}, {"group": "pages"}, {"group": "pages-${{ github.ref }}", "cancel-in-progress": False}, None):
            with self.subTest(conc):
                doc = copy.deepcopy(self.doc)
                if conc is None:
                    del doc["concurrency"]
                else:
                    doc["concurrency"] = conc
                self.assertTrue(rp.dispatch_target_errors(self.row, doc))

    def test_dispatch_target_without_workflow_dispatch_refused(self) -> None:
        doc = copy.deepcopy(self.doc)
        del rp._triggers(doc)["workflow_dispatch"]
        self.assertTrue(rp.dispatch_target_errors(self.row, doc))

    def test_pages_artifact_name_override_refused(self) -> None:
        for prefix, key in (("actions/upload-pages-artifact@", "name"), ("actions/deploy-pages@", "artifact_name")):
            with self.subTest(prefix):
                doc = copy.deepcopy(self.doc)
                step = self._uses(doc, prefix)
                step.setdefault("with", {})[key] = "other"
                self.assertTrue(rp.dispatch_target_errors(self.row, doc))

    def test_pages_deploy_continue_on_error_refused(self) -> None:
        for prefix, key in (("actions/deploy-pages@", "continue-on-error"), ("actions/deploy-pages@", "if"), ("actions/upload-pages-artifact@", "continue-on-error")):
            with self.subTest((prefix, key)):
                doc = copy.deepcopy(self.doc)
                self._uses(doc, prefix)[key] = True
                self.assertTrue(rp.dispatch_target_errors(self.row, doc))
        doc = copy.deepcopy(self.doc)
        doc["jobs"]["deploy"]["continue-on-error"] = True
        self.assertTrue(rp.dispatch_target_errors(self.row, doc))

    def test_pages_sole_step_renamed_or_doubled_refused(self) -> None:
        doc = copy.deepcopy(self.doc)
        self._uses(doc, "actions/deploy-pages@")["name"] = "Deploy"
        self.assertTrue(rp.dispatch_target_errors(self.row, doc))
        doc = copy.deepcopy(self.doc)
        self._steps(doc).append(copy.deepcopy(self._uses(doc, "actions/deploy-pages@")))
        self.assertTrue(rp.dispatch_target_errors(self.row, doc))
        doc = copy.deepcopy(self.doc)
        doc["jobs"]["publish"] = doc["jobs"].pop("deploy")
        self.assertTrue(rp.dispatch_target_errors(self.row, doc))


SANDBOX = ".github/workflows/admission-sandbox.yml"
OK_JOB = {
    "id": 10,
    "status": "completed",
    "conclusion": "success",
    "steps": [{"name": "Run jail", "conclusion": "success"}],
    "runner_id": 5,
    "runner_name": "GitHub Actions 5",
}
# The observed shape of a job no hosted runner picked up.
UNACQUIRED_JOB = {
    "id": 11,
    "status": "completed",
    "conclusion": "cancelled",
    "steps": [],
    "runner_id": 0,
    "runner_name": "",
}
CAPACITY_NOTICE = {
    "annotation_level": "notice",
    "message": "Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.",
}
UNACQUIRED_NOTES = [{"annotation_level": "failure", "message": ng.NOT_ACQUIRED_MESSAGE}, CAPACITY_NOTICE]


def _sandbox(obj: dict, jobs: list, notes: dict[int, object] | None = None) -> "rp.Decision":
    """Decide a Sandbox run whose attempt-1 jobs are `jobs` and whose annotations are `notes` (by job id)."""
    listing = notes if notes is not None else {UNACQUIRED_JOB["id"]: UNACQUIRED_NOTES}
    return rp.decide_run(
        rp.parse_run(obj),
        "main",
        lambda: [9],
        lambda: [],
        lambda _j, c: rp.scan([TS + "No space left on device"], c),
        lambda: rp.unacquired_only(copy.deepcopy(jobs), lambda j: copy.deepcopy(listing.get(j))),
    )


class SandboxUnacquiredTest(unittest.TestCase):
    """Spec test 18: the scheduled Sandbox run is retried once, and only when never acquired."""

    def test_unacquired_first_schedule_attempt_reruns(self) -> None:
        d = _sandbox(_run_obj(path=SANDBOX, event="schedule"), [OK_JOB, UNACQUIRED_JOB])
        self.assertEqual(d, rp.Decision(rp.Action.RERUN_FAILED))
        self.assertEqual(rp.render(d), "action=rerun-failed")

    def test_second_attempt_not_retried(self) -> None:
        self.assertEqual(_sandbox(_run_obj(path=SANDBOX, event="schedule", attempt=2), [UNACQUIRED_JOB]), rp.NO_ACTION)

    def test_other_events_not_retried(self) -> None:
        for event in ("push", "pull_request", "merge_group", "workflow_dispatch"):
            with self.subTest(event):
                self.assertEqual(_sandbox(_run_obj(path=SANDBOX, event=event), [UNACQUIRED_JOB]), rp.NO_ACTION)

    def test_real_red_not_retried(self) -> None:
        red = dict(OK_JOB, id=12, conclusion="failure")
        self.assertEqual(_sandbox(_run_obj(path=SANDBOX, event="schedule"), [OK_JOB, red]), rp.NO_ACTION)
        timed_out = dict(UNACQUIRED_JOB, conclusion="timed_out")
        self.assertEqual(_sandbox(_run_obj(path=SANDBOX, event="schedule"), [timed_out]), rp.NO_ACTION)
        for key, val in (("steps", [{"name": "Set up job", "conclusion": "cancelled"}]), ("runner_id", 7), ("runner_name", "r")):
            with self.subTest(key):
                ran = dict(UNACQUIRED_JOB, **{key: val})
                self.assertEqual(_sandbox(_run_obj(path=SANDBOX, event="schedule"), [ran]), rp.NO_ACTION)

    def test_other_failure_annotation_not_retried(self) -> None:
        jid = UNACQUIRED_JOB["id"]
        off = ng.NOT_ACQUIRED_MESSAGE[:-1] + ng.NOT_ACQUIRED_MESSAGE[-1].upper()
        for notes in (
            [{"annotation_level": "failure", "message": off}],
            [{"annotation_level": "failure", "message": "The operation was canceled."}],
            [*UNACQUIRED_NOTES, {"annotation_level": "failure", "message": "Process completed with exit code 1."}],
            [{"annotation_level": "notice", "message": ng.NOT_ACQUIRED_MESSAGE}],
            [CAPACITY_NOTICE],
            [],
            None,
            {"message": "Resource not accessible by integration"},
        ):
            with self.subTest(notes):
                d = _sandbox(_run_obj(path=SANDBOX, event="schedule"), [UNACQUIRED_JOB], {jid: notes})
                self.assertEqual(d, rp.NO_ACTION)

    def test_mixed_failures_not_retried(self) -> None:
        red = dict(OK_JOB, id=12, conclusion="failure")
        self.assertEqual(_sandbox(_run_obj(path=SANDBOX, event="schedule"), [UNACQUIRED_JOB, red]), rp.NO_ACTION)
        bare = dict(UNACQUIRED_JOB, id=13)
        self.assertEqual(_sandbox(_run_obj(path=SANDBOX, event="schedule"), [UNACQUIRED_JOB, bare]), rp.NO_ACTION)

    def test_no_failed_job_not_retried(self) -> None:
        self.assertEqual(_sandbox(_run_obj(path=SANDBOX, event="schedule"), [OK_JOB]), rp.NO_ACTION)
        self.assertEqual(_sandbox(_run_obj(path=SANDBOX, event="schedule"), []), rp.NO_ACTION)

    def test_log_signature_alone_never_retries_sandbox(self) -> None:
        d = rp.decide_run(
            rp.parse_run(_run_obj(path=SANDBOX, event="schedule")),
            "main",
            lambda: [9],
            lambda: [],
            lambda _j, c: rp.scan([TS + "No space left on device"], c),
            lambda: False,
        )
        self.assertEqual(d, rp.NO_ACTION)

    def test_signature_is_nightly_greens_constant(self) -> None:
        """The retry signature is `nightly_green.NOT_ACQUIRED_MESSAGE` itself, never a hand copy."""
        # By file, not identity: another test module may load its own copy into `sys.modules`.
        self.assertEqual(os.path.realpath(rp._nightly_green().__file__), os.path.realpath(ng.__file__))
        with open(rp.__file__, encoding="utf-8") as fh:
            source = fh.read()
        self.assertNotIn(ng.NOT_ACQUIRED_MESSAGE, source)
        self.assertNotIn("not acquired by Runner", source)
        jid = UNACQUIRED_JOB["id"]
        exact = [{"annotation_level": "failure", "message": ng.NOT_ACQUIRED_MESSAGE}]
        self.assertTrue(rp.unacquired_only([UNACQUIRED_JOB], {jid: exact}.get))
        padded = [{"annotation_level": "failure", "message": ng.NOT_ACQUIRED_MESSAGE + " "}]
        self.assertFalse(rp.unacquired_only([UNACQUIRED_JOB], {jid: padded}.get))

    def test_off_default_branch_or_fork_not_retried(self) -> None:
        """A never-acquired run off the default branch, or from another repository, proves nothing about main."""
        for obj in (
            _run_obj(path=SANDBOX, event="schedule", branch="feature"),
            _run_obj(path=SANDBOX, event="schedule", head_repo=8),
        ):
            with self.subTest(obj):
                self.assertEqual(_sandbox(obj, [UNACQUIRED_JOB]), rp.NO_ACTION)
        d = rp.decide_run(
            rp.parse_run(_run_obj(path=SANDBOX, event="schedule")),
            None,
            lambda: [9],
            lambda: [],
            lambda _j, c: rp.scan([TS + "No space left on device"], c),
            lambda: True,
        )
        self.assertEqual(d, rp.NO_ACTION)
        self.assertTrue(rp.needs_default_branch([w for w in rp.WATCHED if w.path == SANDBOX][0]))
        self.assertFalse(rp.needs_default_branch(rp.WATCHED[0]))

    def test_sandbox_row_shape(self) -> None:
        rows = [w for w in rp.WATCHED if w.path == SANDBOX]
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].events, frozenset({rp.Event.SCHEDULE}))
        self.assertIs(rows[0].action, rp.Action.RERUN_FAILED)
        self.assertIsInstance(rows[0].proof, rp.UnacquiredProof)
        self.assertIn(".github/ci/nightly_green.py", rp.CHECKOUT_FILES)

    def test_unacquired_dispatch_row_refused(self) -> None:
        bad = rp.Watched(SANDBOX, frozenset({rp.Event.SCHEDULE}), rp.Action.DISPATCH, rp.UnacquiredProof())
        errors = rp.table_errors((rp.WATCHED[0], bad))
        self.assertTrue(any("never-acquired run recovers only by re-running" in e for e in errors), errors)

    def test_run_decide_reads_jobs_and_annotations(self) -> None:
        seen: list[list[str]] = []
        listing = json.dumps(OK_JOB) + "\n" + json.dumps(UNACQUIRED_JOB)

        def gh(args: list[str]) -> str:
            seen.append(args)
            if args[0] == "repos/a/b":
                return json.dumps({"default_branch": "main"})
            if args[0] == "repos/a/b/actions/runs/5":
                return json.dumps(_run_obj(path=SANDBOX, event="schedule"))
            if args[0] == f"repos/a/b/check-runs/{UNACQUIRED_JOB['id']}/annotations?per_page={ng.ANNOTATIONS_PAGE}":
                return json.dumps(UNACQUIRED_NOTES)
            if args[0] == "repos/a/b/actions/runs/5/attempts/1/jobs" and args[-1] == rp.JOB_DOCS_JQ:
                return listing
            raise rp.PolicyError(f"unexpected read {args!r}")

        old = rp._gh_text
        rp._gh_text = gh
        try:
            self.assertEqual(rp.run_decide("a/b", "5"), rp.Decision(rp.Action.RERUN_FAILED))
        finally:
            rp._gh_text = old
        self.assertIn(["repos/a/b"], seen)
        self.assertIn([ng.annotations_path("a/b", UNACQUIRED_JOB["id"])], seen)

    def test_malformed_job_docs_refused(self) -> None:
        for text in ("not json", "[1]", '{"id": 0}', '{"id": true}', '{"name": "x"}', '{"id": 3}\n{"id": 3}'):
            with self.subTest(text), self.assertRaises(rp.PolicyError):
                rp.parse_job_docs(text)


if __name__ == "__main__":
    unittest.main()
