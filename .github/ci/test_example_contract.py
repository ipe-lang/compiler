#!/usr/bin/env python3
"""Tests for `tools/scripts/example-contract.py`: every malformed, misnamed, unbuilt or failing run contract is refused."""

from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import signal
import sys
import tempfile
import threading
import time
import unittest
from collections.abc import Mapping, Sequence

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import strict_yaml  # noqa: E402

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
_SPEC = importlib.util.spec_from_file_location("example_contract", os.path.join(_REPO, "tools", "scripts", "example-contract.py"))
assert _SPEC is not None and _SPEC.loader is not None
ec = importlib.util.module_from_spec(_SPEC)
# Registered before execution so the module's dataclasses resolve their own module.
sys.modules[_SPEC.name] = ec
_SPEC.loader.exec_module(ec)

E = ec.ContractErrorKind
R = ec.RunFailureKind
EX = "examples/shapes/script/demo"
CONTRACT = f"{EX}/e2e.json"
# A step timeout short enough that a hung fake child fails the test quickly.
SHORT_TIMEOUT = 2.0


def _step(**overrides: object) -> dict[str, object]:
    step: dict[str, object] = {"args": [], "expectExit": 0, "expectStdout": "ok\n"}
    step.update(overrides)
    return step


def _doc(**overrides: object) -> dict[str, object]:
    doc: dict[str, object] = {"kind": "cli", "steps": [_step()]}
    doc.update(overrides)
    return doc


def _bytes(doc: object) -> bytes:
    return json.dumps(doc).encode("utf-8")


def _git(root: str, *args: str) -> None:
    subprocess.run(["git", "-C", root, *args], check=True, capture_output=True)


def _fake_ipe(directory: str, body: str) -> str:
    """An executable stand-in for `ipe` whose behaviour is the Python `body`."""
    path = os.path.join(directory, "ipe")
    with open(path, "w") as f:
        f.write("#!" + sys.executable + "\nimport os, sys, time, signal, subprocess\n" + body + "\n")
    os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
    return path


def _print_body(text: str, code: int = 0) -> str:
    return f"sys.stdout.write({text!r}); sys.stdout.flush(); sys.exit({code})"


class Repo:
    """A throwaway git repo holding tracked files, a fake `ipe` and a build ledger."""

    def __init__(self, files: Mapping[str, bytes], body: str = _print_body("ok\n")) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self._tmp.name, "repo")
        os.makedirs(self.root)
        _git(self.root, "init", "-q")
        for rel, data in files.items():
            path = os.path.join(self.root, *rel.split("/"))
            os.makedirs(os.path.dirname(path), exist_ok=True)
            with open(path, "wb") as f:
                f.write(data)
        if files:
            _git(self.root, "add", "--", *files)
        self.ipe = _fake_ipe(self._tmp.name, body)
        self.ledger = os.path.join(self._tmp.name, "built.txt")
        dirs = sorted({os.path.dirname(rel) for rel in files})
        self.write_ledger(dirs)

    def write_ledger(self, dirs: Sequence[str]) -> None:
        with open(self.ledger, "w") as f:
            f.write("".join(d + "\n" for d in dirs))

    def main(self, mode: str, env: Mapping[str, str] | None = None) -> int:
        base = {"IPE_BIN": self.ipe, "SHAPES_BUILT_LEDGER": self.ledger}
        return ec.main([mode], base if env is None else env, root=self.root, timeout=SHORT_TIMEOUT)

    def close(self) -> None:
        self._tmp.cleanup()


class DecodeRefusals(unittest.TestCase):
    def refused(self, data: bytes, kind: ec.ContractErrorKind) -> None:
        with self.assertRaises(ec.ContractError) as cm:
            ec.decode(data, CONTRACT)
        self.assertIs(cm.exception.kind, kind)
        self.assertEqual(cm.exception.path, CONTRACT)

    def test_well_formed_contract_decodes(self) -> None:
        c = ec.decode(_bytes(_doc(steps=[_step(args=["a", "b"], expectExit=3)])), CONTRACT)
        self.assertEqual(c, ec.Contract(CONTRACT, ec.Kind.CLI, (ec.Step(("a", "b"), ec.ExitCode(3), "ok\n"),)))
        self.assertEqual(c.example_dir, EX)

    def test_unknown_root_key_is_refused(self) -> None:
        self.refused(_bytes(_doc(live=True)), E.UNKNOWN_KEY)

    def test_old_contains_key_is_refused(self) -> None:
        self.refused(_bytes(_doc(steps=[{"args": [], "expectExit": 0, "expectStdoutContains": ["ok"]}])), E.UNKNOWN_KEY)

    def test_unknown_step_key_is_refused(self) -> None:
        self.refused(_bytes(_doc(steps=[_step(expectStatus=0)])), E.UNKNOWN_KEY)

    def test_missing_keys_are_refused(self) -> None:
        self.refused(_bytes({"kind": "cli"}), E.MISSING_KEY)
        self.refused(_bytes(_doc(steps=[{"args": [], "expectExit": 0}])), E.MISSING_KEY)

    def test_duplicate_key_is_refused(self) -> None:
        self.refused(b'{"kind": "cli", "kind": "cli", "steps": []}', E.DUPLICATE_KEY)
        self.refused(b'{"kind": "cli", "steps": [{"args": [], "expectExit": 0, "expectExit": 1, "expectStdout": ""}]}', E.DUPLICATE_KEY)

    def test_non_finite_number_is_refused(self) -> None:
        for spelling in (b"NaN", b"Infinity", b"-Infinity"):
            self.refused(b'{"kind": "cli", "steps": [{"args": [], "expectExit": ' + spelling + b', "expectStdout": ""}]}', E.NON_FINITE)

    def test_float_exit_is_refused(self) -> None:
        self.refused(b'{"kind": "cli", "steps": [{"args": [], "expectExit": 0.0, "expectStdout": ""}]}', E.FLOAT)

    def test_bool_and_out_of_range_exit_are_refused(self) -> None:
        for bad in (True, False, -1, 256, "0", None):
            self.refused(_bytes(_doc(steps=[_step(expectExit=bad)])), E.BAD_EXIT)

    def test_boundary_exits_decode(self) -> None:
        for good in (0, 255):
            c = ec.decode(_bytes(_doc(steps=[_step(expectExit=good)])), CONTRACT)
            self.assertEqual(c.steps[0].expect_exit.value, good)

    def test_other_kind_is_refused(self) -> None:
        self.refused(_bytes(_doc(kind="live")), E.BAD_KIND)

    def test_step_count_is_bounded(self) -> None:
        self.refused(_bytes(_doc(steps=[])), E.BAD_STEPS)
        self.refused(_bytes(_doc(steps=[_step()] * (ec.MAX_STEPS + 1))), E.BAD_STEPS)
        self.refused(_bytes(_doc(steps={})), E.BAD_STEPS)
        ec.decode(_bytes(_doc(steps=[_step()] * ec.MAX_STEPS)), CONTRACT)

    def test_bad_args_are_refused(self) -> None:
        for bad in ([1], "a", ["a\0b"], ["x"] * (ec.MAX_ARGS + 1), None):
            self.refused(_bytes(_doc(steps=[_step(args=bad)])), E.BAD_ARGS)

    def test_bad_stdout_is_refused(self) -> None:
        self.refused(_bytes(_doc(steps=[_step(expectStdout=["ok"])])), E.BAD_STDOUT)
        self.refused(_bytes(_doc(steps=[_step(expectStdout="x" * (ec.MAX_EXPECTED_STDOUT_BYTES + 1))])), E.BAD_STDOUT)
        self.refused(b'{"kind": "cli", "steps": [{"args": [], "expectExit": 0, "expectStdout": "\\ud800"}]}', E.BAD_STDOUT)

    def test_byte_level_refusals(self) -> None:
        self.refused(ec.UTF8_BOM + _bytes(_doc()), E.BOM)
        self.refused(b'{"kind": "cli\xff", "steps": []}', E.NOT_UTF8)
        self.refused(b"{" + b" " * ec.MAX_CONTRACT_BYTES + b"}", E.TOO_LARGE)
        self.refused(b"{", E.INVALID_JSON)

    def test_unreadable_json_shapes_are_typed_refusals(self) -> None:
        self.refused(b"[" * 20_000, E.INVALID_JSON)
        self.refused(b'{"kind": "cli", "steps": [{"args": [], "expectExit": ' + b"9" * 10_000 + b', "expectStdout": ""}]}', E.INVALID_JSON)

    def test_non_object_root_and_step_are_refused(self) -> None:
        self.refused(_bytes([_doc()]), E.NOT_OBJECT)
        self.refused(_bytes(_doc(steps=["step"])), E.NOT_OBJECT)

    def test_limit_file_size_is_admitted(self) -> None:
        body = _bytes(_doc())
        padded = body[:-1] + b" " * (ec.MAX_CONTRACT_BYTES - len(body)) + b"}"
        self.assertEqual(len(padded), ec.MAX_CONTRACT_BYTES)
        ec.decode(padded, CONTRACT)


class Discovery(unittest.TestCase):
    def test_misnamed_contracts_are_refused(self) -> None:
        for name in ("E2E.json", "e2e.jsonc", "e2e-smoke.json", "E2e.JSON"):
            found, errors = ec.discover([f"{EX}/e2e.json", f"{EX}/{name}"])
            self.assertEqual(found, [f"{EX}/e2e.json"])
            self.assertEqual([(e.kind, e.path) for e in errors], [(E.MISNAMED, f"{EX}/{name}")], name)

    def test_unrelated_json_is_not_a_contract(self) -> None:
        found, errors = ec.discover([f"{EX}/e2e.json", f"{EX}/package.json", "notes/be2e.json"])
        self.assertEqual((found, errors), ([f"{EX}/e2e.json"], []))

    def test_prose_paths_are_set_aside(self) -> None:
        prose = [f"{e}e2e.json.png" for e in ec.change_class.prose_entries() if e.endswith("/")]
        self.assertTrue(prose)
        found, errors = ec.discover([CONTRACT, *prose, f"{EX}/e2e.json.png"])
        self.assertEqual(found, [CONTRACT])
        self.assertEqual([(e.kind, e.path) for e in errors], [(E.MISNAMED, f"{EX}/e2e.json.png")])

    def test_empty_discovery_is_refused(self) -> None:
        found, errors = ec.discover(["README.md"])
        self.assertEqual(found, [])
        self.assertEqual([e.kind for e in errors], [E.NONE_DISCOVERED])

    def test_untracked_contract_is_not_discovered_and_lint_refuses_empty_set(self) -> None:
        repo = Repo({"README.md": b"x\n"})
        try:
            path = os.path.join(repo.root, *CONTRACT.split("/"))
            os.makedirs(os.path.dirname(path))
            with open(path, "wb") as f:
                f.write(_bytes(_doc()))
            self.assertEqual(repo.main("--lint"), 1)
        finally:
            repo.close()

    def test_lint_refuses_a_tracked_misnamed_contract(self) -> None:
        repo = Repo({CONTRACT: _bytes(_doc()), f"{EX}/e2e-smoke.json": _bytes(_doc())})
        try:
            self.assertEqual(repo.main("--lint"), 1)
        finally:
            repo.close()

    def test_lint_refuses_a_malformed_tracked_contract(self) -> None:
        repo = Repo({CONTRACT: _bytes(_doc(live=True))})
        try:
            self.assertEqual(repo.main("--lint"), 1)
        finally:
            repo.close()

    def test_lint_accepts_well_formed_contracts(self) -> None:
        repo = Repo({CONTRACT: _bytes(_doc())})
        try:
            self.assertEqual(repo.main("--lint"), 0)
        finally:
            repo.close()

    def test_bad_argv_is_a_setup_error(self) -> None:
        repo = Repo({CONTRACT: _bytes(_doc())})
        try:
            self.assertEqual(ec.main([], {}, root=repo.root), 2)
            self.assertEqual(ec.main(["--run", "--lint"], {}, root=repo.root), 2)
        finally:
            repo.close()


class Coverage(unittest.TestCase):
    def test_contract_outside_the_ledger_is_refused(self) -> None:
        repo = Repo({CONTRACT: _bytes(_doc())})
        try:
            repo.write_ledger(["examples/shapes/script/other"])
            self.assertEqual(repo.main("--run"), 1)
        finally:
            repo.close()

    def test_uncovered_names_the_contract(self) -> None:
        c = ec.decode(_bytes(_doc()), CONTRACT)
        self.assertEqual([(e.kind, e.path) for e in ec.uncovered([c], frozenset())], [(E.NOT_BUILT, CONTRACT)])
        self.assertEqual(ec.uncovered([c], frozenset({EX})), [])

    def test_ledger_lines_are_normalised(self) -> None:
        repo = Repo({CONTRACT: _bytes(_doc())})
        try:
            repo.write_ledger([f"./{EX}/"])
            self.assertEqual(ec.read_ledger(repo.ledger), frozenset({EX}))
        finally:
            repo.close()

    def test_absent_unset_or_unreadable_ledger_is_refused(self) -> None:
        repo = Repo({CONTRACT: _bytes(_doc())})
        try:
            missing = os.path.join(repo.root, "absent.txt")
            self.assertEqual(repo.main("--run", {"IPE_BIN": repo.ipe, "SHAPES_BUILT_LEDGER": missing}), 1)
            self.assertEqual(repo.main("--run", {"IPE_BIN": repo.ipe}), 1)
            with open(repo.ledger, "wb") as f:
                f.write(b"\xff\n")
            self.assertEqual(repo.main("--run"), 1)
            for bad in (None, "", missing):
                with self.assertRaises(ec.ContractError) as cm:
                    ec.read_ledger(bad)
                self.assertIs(cm.exception.kind, E.LEDGER_UNREADABLE)
        finally:
            repo.close()

    def test_missing_ipe_binary_is_a_setup_error(self) -> None:
        repo = Repo({CONTRACT: _bytes(_doc())})
        try:
            self.assertEqual(repo.main("--run", {"SHAPES_BUILT_LEDGER": repo.ledger}), 2)
            self.assertEqual(repo.main("--run", {"IPE_BIN": os.path.join(repo.root, "nope"), "SHAPES_BUILT_LEDGER": repo.ledger}), 2)
        finally:
            repo.close()


class RunJudgement(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        os.makedirs(os.path.join(self.root, *EX.split("/")))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def judge(self, body: str, expect: str = "ok\n", code: int = 0, cap: int = ec.OUTPUT_CAP_BYTES) -> ec.RunFailure | None:
        ipe = _fake_ipe(self.root, body)
        contract = ec.Contract(CONTRACT, ec.Kind.CLI, (ec.Step((), ec.ExitCode(code), expect),))
        return ec.run_step(ipe, self.root, contract, 0, contract.steps[0], timeout=SHORT_TIMEOUT, cap=cap)

    def assertFails(self, failure: ec.RunFailure | None, kind: ec.RunFailureKind) -> ec.RunFailure:
        self.assertIsNotNone(failure)
        assert failure is not None
        self.assertIs(failure.kind, kind)
        self.assertEqual(failure.path, CONTRACT)
        return failure

    def test_matching_step_is_green(self) -> None:
        self.assertIsNone(self.judge(_print_body("ok\n")))

    def test_child_sees_the_contract_invocation(self) -> None:
        body = (
            "import json\n"
            "ok = sys.argv[1:3] == ['dev', 'run'] and sys.argv[4] == '--out' and sys.argv[6:] == ['--quiet', '--', 'a']\n"
            "ok = ok and os.environ.get('TZ') == 'UTC' and os.environ.get('LC_ALL') == 'C.UTF-8'\n"
            "ok = ok and sys.stdin.read() == '' and not os.listdir(os.getcwd())\n"
            "sys.stdout.write('ok\\n' if ok else json.dumps(sys.argv) + '\\n')"
        )
        ipe = _fake_ipe(self.root, body)
        contract = ec.Contract(CONTRACT, ec.Kind.CLI, (ec.Step(("a",), ec.ExitCode(0), "ok\n"),))
        self.assertIsNone(ec.run_step(ipe, self.root, contract, 0, contract.steps[0], timeout=SHORT_TIMEOUT))

    def test_one_byte_stdout_difference_is_red(self) -> None:
        self.assertFails(self.judge(_print_body("ok")), R.STDOUT_MISMATCH)
        self.assertFails(self.judge(_print_body("ok\n\n")), R.STDOUT_MISMATCH)
        self.assertFails(self.judge(_print_body("oK\n")), R.STDOUT_MISMATCH)
        self.assertFails(self.judge(_print_body("prefix\nok\n")), R.STDOUT_MISMATCH)

    def test_exit_mismatch_is_red(self) -> None:
        self.assertFails(self.judge(_print_body("ok\n", 1)), R.EXIT_MISMATCH)
        self.assertFails(self.judge(_print_body("ok\n", 0), code=3), R.EXIT_MISMATCH)

    def test_death_by_signal_is_red(self) -> None:
        f = self.assertFails(self.judge("sys.stdout.write('ok\\n'); sys.stdout.flush(); os.kill(os.getpid(), signal.SIGTERM)"), R.EXIT_MISMATCH)
        self.assertTrue(any("SIGTERM" in line for line in f.report))

    def test_timeout_is_red_and_leaves_no_survivor(self) -> None:
        pidfile = os.path.join(self.root, "grandchild.pid")
        body = (
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(600)'])\n"
            f"open({pidfile!r}, 'w').write(str(child.pid))\n"
            "time.sleep(600)"
        )
        started = time.monotonic()
        self.assertFails(self.judge(body), R.TIMEOUT)
        self.assertLess(time.monotonic() - started, SHORT_TIMEOUT + ec.DRAIN_GRACE_SECS + 5)
        with open(pidfile) as f:
            pid = int(f.read())
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            try:
                os.kill(pid, 0)
            except ProcessLookupError:
                return
            with open(f"/proc/{pid}/stat") as s:
                if s.read().rsplit(")", 1)[1].split()[0] == "Z":
                    return
            time.sleep(0.05)
        self.fail(f"grandchild {pid} survived the step timeout")

    def test_escaped_writer_holding_the_pipe_is_red_and_bounded(self) -> None:
        pidfile = os.path.join(self.root, "escaped.pid")
        body = (
            "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(600)'], start_new_session=True)\n"
            f"open({pidfile!r}, 'w').write(str(child.pid))\n"
            "sys.stdout.write('ok\\n'); sys.stdout.flush()"
        )
        result: list[ec.RunFailure | None] = []
        judge = threading.Thread(target=lambda: result.append(self.judge(body)), daemon=True)
        try:
            judge.start()
            judge.join(SHORT_TIMEOUT + 2 * ec.DRAIN_GRACE_SECS + 10)
            self.assertFalse(judge.is_alive(), "the judge waited on a pipe a process outside the step's group holds")
            self.assertFails(result[0], R.PIPE_HELD)
        finally:
            if os.path.exists(pidfile):
                with open(pidfile) as f:
                    try:
                        os.kill(int(f.read()), signal.SIGKILL)
                    except ProcessLookupError:
                        pass
            judge.join(5)

    def test_stdout_over_cap_is_red(self) -> None:
        body = "sys.stdout.write('x' * 5000); sys.stdout.flush(); time.sleep(600)"
        self.assertFails(self.judge(body, cap=1024), R.OUTPUT_CAP)

    def test_stderr_over_cap_is_red(self) -> None:
        body = "sys.stderr.write('x' * 5000); sys.stderr.flush(); time.sleep(600)"
        self.assertFails(self.judge(body, cap=1024), R.OUTPUT_CAP)

    def test_default_cap_is_one_mebibyte(self) -> None:
        self.assertEqual(ec.OUTPUT_CAP_BYTES, 1024 * 1024)
        body = f"sys.stdout.write('x' * {ec.OUTPUT_CAP_BYTES + 1}); sys.stdout.flush()"
        self.assertFails(self.judge(body), R.OUTPUT_CAP)

    def test_non_utf8_stdout_is_red(self) -> None:
        body = "sys.stdout.buffer.write(b'ok\\xff\\n'); sys.stdout.flush()"
        self.assertFails(self.judge(body), R.STDOUT_NOT_UTF8)

    def test_spawn_failure_is_red(self) -> None:
        contract = ec.Contract(CONTRACT, ec.Kind.CLI, (ec.Step((), ec.ExitCode(0), "ok\n"),))
        f = ec.run_step(os.path.join(self.root, "absent-ipe"), self.root, contract, 0, contract.steps[0], timeout=SHORT_TIMEOUT)
        self.assertFails(f, R.SPAWN_FAILED)

    def test_log_injection_is_neutralised(self) -> None:
        body = (
            "sys.stdout.write('::error::x\\n::add-mask::y\\r::warning::z\\x1b[31m\\u2028::notice::w\\n')\n"
            "sys.stderr.write('::error::from stderr\\n')"
        )
        f = self.assertFails(self.judge(body), R.STDOUT_MISMATCH)
        self.assertTrue(f.report)
        for line in f.report:
            self.assertTrue(line.startswith(ec.REPORT_PREFIX), line)
            self.assertFalse(line.startswith("::"), line)
            self.assertNotIn("\r", line)
            self.assertNotIn("\x1b", line)
            self.assertNotIn(" ", line)
        self.assertTrue(any("::error::x" in line for line in f.report))
        self.assertTrue(any("from stderr" in line for line in f.report))


class EndToEnd(unittest.TestCase):
    def test_matching_contract_is_green(self) -> None:
        repo = Repo({CONTRACT: _bytes(_doc())})
        try:
            self.assertEqual(repo.main("--run"), 0)
        finally:
            repo.close()

    def test_two_contracts_one_failing_names_the_failing_path(self) -> None:
        good = "examples/shapes/script/good/e2e.json"
        bad = "examples/shapes/script/bad/e2e.json"
        body = "sys.stdout.write('ok\\n' if sys.argv[3].endswith('good') else 'no\\n')"
        repo = Repo({good: _bytes(_doc()), bad: _bytes(_doc())}, body)
        try:
            with tempfile.TemporaryFile(mode="w+") as err:
                saved = sys.stderr
                sys.stderr = err
                try:
                    code = repo.main("--run")
                finally:
                    sys.stderr = saved
                err.seek(0)
                text = err.read()
            self.assertEqual(code, 1)
            summary = [line for line in text.splitlines() if "contract(s) failed" in line]
            self.assertEqual(len(summary), 1)
            self.assertIn(bad, summary[0])
            self.assertNotIn(good, summary[0])
        finally:
            repo.close()

    def test_every_contract_is_judged_after_a_failure(self) -> None:
        first = "examples/shapes/script/a/e2e.json"
        second = "examples/shapes/script/b/e2e.json"
        calls = tempfile.NamedTemporaryFile(delete=False)
        calls.close()
        body = f"open({calls.name!r}, 'a').write(sys.argv[3] + '\\n'); sys.stdout.write('no\\n')"
        repo = Repo({first: _bytes(_doc()), second: _bytes(_doc())}, body)
        try:
            self.assertEqual(repo.main("--run"), 1)
            with open(calls.name) as f:
                self.assertEqual(len(f.read().splitlines()), 2)
        finally:
            repo.close()
            os.unlink(calls.name)


class CiWiring(unittest.TestCase):
    """The judge runs unmasked in the required shapes job, after the loop that writes its ledger."""

    JOB = "shapes-examples"
    CONTEXT = "first-party shapes (build gate)"
    STEP_RUN = "python3 tools/scripts/example-contract.py --run"
    # The one condition the step may carry: the release-only skip of a trivial-pass job.
    RELEASE_SKIP = "needs.changes.outputs.release_only != 'true'"
    LEDGER_APPEND = 'echo "$dir" >> "$SHAPES_BUILT_LEDGER"'

    def test_judge_step_is_exact_and_unmasked_after_the_ledger_writer(self) -> None:
        with open(os.path.join(ec.ROOT, ".github", "workflows", "ci.yml")) as f:
            ci = strict_yaml.safe_load(f)
        job = ci["jobs"][self.JOB]
        self.assertEqual(job.get("name"), self.CONTEXT)
        self.assertNotIn("continue-on-error", job)
        self.assertIn("SHAPES_BUILT_LEDGER", job.get("env", {}))
        steps = [s for s in job["steps"] if isinstance(s, dict)]
        named = [i for i, s in enumerate(steps) if "example-contract.py" in str(s.get("run", ""))]
        self.assertEqual(len(named), 1, "exactly one step runs the judge")
        judge = steps[named[0]]
        self.assertEqual(judge.get("run", "").strip(), self.STEP_RUN)
        for key in ("continue-on-error", "working-directory", "shell"):
            self.assertNotIn(key, judge)
        self.assertEqual(judge.get("if"), self.RELEASE_SKIP)
        self.assertEqual(judge.get("env", {}).get("IPE_BIN"), "${{ runner.temp }}/ipe-release/ipe")
        writers = [i for i, s in enumerate(steps) if self.LEDGER_APPEND in str(s.get("run", ""))]
        self.assertEqual(len(writers), 1, "exactly one step writes the build ledger")
        self.assertLess(writers[0], named[0])
        others = [j for j_id, j in ci["jobs"].items() if j_id != self.JOB and "example-contract.py" in str(j)]
        self.assertEqual(others, [])


class TrackedContracts(unittest.TestCase):
    """The repository's own contracts decode, so a malformed one is red before the build gate."""

    def test_repository_contracts_decode(self) -> None:
        contracts, errors = ec.load_contracts(ec.ROOT, ec.tracked_files(ec.ROOT))
        self.assertEqual(errors, [])
        self.assertTrue(contracts)


if __name__ == "__main__":
    unittest.main()
