#!/usr/bin/env python3
"""Verdict: every example run contract (`e2e.json`) holds when its example runs.

A contract is a tracked file named exactly `e2e.json`; its directory is the
example it judges. The set is discovered from `git ls-files`, never from a
glob, and a tracked file whose basename reads like a contract (`E2E.json`,
`e2e.jsonc`, `e2e-smoke.json`) is refused, since it would never run. An empty
discovery is refused: zero contracts means discovery broke.

Each contract is decoded once into frozen dataclasses (`Contract`, `Step`,
`ExitCode`); every malformed shape is a typed `ContractError`, never a skip.

`--lint`  discover and decode every contract.
`--run`   also require each contract's directory in the shapes build ledger
          (`$SHAPES_BUILT_LEDGER`, one built directory per line), then run
          every step as `$IPE_BIN dev run <dir> --out <dir>/out --quiet --
          <args>` in a fresh working directory, and require the exit code and
          the WHOLE stdout to equal the contract.

Every contract is judged even after one fails. Every line echoed from a child
or a path is prefixed and control-escaped, so no reported line can act as a
workflow command.

Exit: 0 = every contract holds · 1 = one or more failed ·
      2 = setup (bad argv, no `ipe` binary, git failed).
"""

from __future__ import annotations

import difflib
import enum
import json
import os
import posixpath
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unicodedata
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

CONTRACT_NAME = "e2e.json"
# A basename that reads like a contract: `e2e` first, `.json` somewhere after.
CONTRACT_LIKE = re.compile(r"(?i)\Ae2e[^/]*\.json[^/]*\Z")
MAX_CONTRACT_BYTES = 64 * 1024
MAX_STEPS = 8
MAX_ARGS = 64
MAX_EXPECTED_STDOUT_BYTES = 32 * 1024
OUTPUT_CAP_BYTES = 1024 * 1024
STEP_TIMEOUT_SECS = 180.0
# How long a reader may still drain after its process group is killed.
DRAIN_GRACE_SECS = 5.0
STDERR_TAIL_LINES = 40
ROOT_KEYS = frozenset({"kind", "steps"})
STEP_KEYS = frozenset({"args", "expectExit", "expectStdout"})
REPORT_PREFIX = "  | "
UTF8_BOM = b"\xef\xbb\xbf"

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

sys.path.insert(0, os.path.join(ROOT, ".github", "ci"))
import change_class  # noqa: E402  # SSOT for the PROSE set, which a PROSE-only change skips this check on


class Kind(enum.Enum):
    """What a contract runs; `CLI` is a program that terminates on its own."""

    CLI = "cli"


class ContractErrorKind(enum.Enum):
    """Why a contract was refused before or instead of running."""

    MISNAMED = "misnamed"
    NONE_DISCOVERED = "none-discovered"
    NOT_REGULAR_FILE = "not-regular-file"
    ESCAPES_ROOT = "escapes-root"
    UNREADABLE = "unreadable"
    TOO_LARGE = "too-large"
    BOM = "bom"
    NOT_UTF8 = "not-utf8"
    INVALID_JSON = "invalid-json"
    DUPLICATE_KEY = "duplicate-key"
    NON_FINITE = "non-finite"
    FLOAT = "float"
    NOT_OBJECT = "not-object"
    UNKNOWN_KEY = "unknown-key"
    MISSING_KEY = "missing-key"
    BAD_KIND = "bad-kind"
    BAD_STEPS = "bad-steps"
    BAD_ARGS = "bad-args"
    BAD_EXIT = "bad-exit"
    BAD_STDOUT = "bad-stdout"
    LEDGER_UNREADABLE = "ledger-unreadable"
    NOT_BUILT = "not-built"


class RunFailureKind(enum.Enum):
    """Why a step that ran did not meet its contract."""

    SPAWN_FAILED = "spawn-failed"
    TIMEOUT = "timeout"
    OUTPUT_CAP = "output-cap"
    PIPE_HELD = "pipe-held"
    STDOUT_NOT_UTF8 = "stdout-not-utf8"
    EXIT_MISMATCH = "exit-mismatch"
    STDOUT_MISMATCH = "stdout-mismatch"


@dataclass(frozen=True)
class ContractError(Exception):
    """A contract refused for `kind`, at repo-relative `path`."""

    kind: ContractErrorKind
    path: str
    detail: str


@dataclass(frozen=True)
class ExitCode:
    """A process exit status a contract may expect: an `int` in 0..255."""

    value: int

    @staticmethod
    def parse(raw: object, path: str) -> ExitCode:
        """The `ExitCode` for `raw`; a `bool`, a float or an out-of-range int is refused."""
        if type(raw) is not int:
            raise ContractError(ContractErrorKind.BAD_EXIT, path, f"expectExit {raw!r} is not an integer")
        if not 0 <= raw <= 255:
            raise ContractError(ContractErrorKind.BAD_EXIT, path, f"expectExit {raw} is outside 0..255")
        return ExitCode(raw)


@dataclass(frozen=True)
class Step:
    """One run of the example: its argv tail, expected exit and whole stdout."""

    args: tuple[str, ...]
    expect_exit: ExitCode
    expect_stdout: str


@dataclass(frozen=True)
class Contract:
    """A decoded `e2e.json` at repo-relative `path`."""

    path: str
    kind: Kind
    steps: tuple[Step, ...]

    @property
    def example_dir(self) -> str:
        """The repo-relative example directory the contract judges."""
        return os.path.dirname(self.path)


@dataclass(frozen=True)
class RunFailure:
    """A step of contract `path` that ran and failed for `kind`; `report` is already escaped."""

    kind: RunFailureKind
    path: str
    step: int
    report: tuple[str, ...]


class _Refused(Exception):
    """A decode hook's refusal, re-raised as a `ContractError` with the contract's path."""

    def __init__(self, kind: ContractErrorKind, detail: str) -> None:
        super().__init__(detail)
        self.kind = kind
        self.detail = detail


def escape(text: str) -> str:
    """`text` with every control, format or unpaired-surrogate character spelled as an escape."""
    out = []
    for ch in text:
        if ch == "\\":
            out.append("\\\\")
        elif unicodedata.category(ch) in {"Cc", "Cf", "Cs", "Zl", "Zp"}:
            code = ord(ch)
            out.append(f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
        else:
            out.append(ch)
    return "".join(out)


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    obj: dict[str, object] = {}
    for key, value in pairs:
        if key in obj:
            raise _Refused(ContractErrorKind.DUPLICATE_KEY, f"duplicate key {key!r}")
        obj[key] = value
    return obj


def _no_constant(name: str) -> object:
    raise _Refused(ContractErrorKind.NON_FINITE, f"non-finite number {name}")


def _no_float(text: str) -> object:
    raise _Refused(ContractErrorKind.FLOAT, f"float {text} (only integers are admitted)")


def _exact_keys(obj: Mapping[str, object], keys: frozenset[str], path: str, where: str) -> None:
    unknown = sorted(set(obj) - keys)
    if unknown:
        raise ContractError(ContractErrorKind.UNKNOWN_KEY, path, f"{where}: unknown key(s) {unknown}")
    missing = sorted(keys - set(obj))
    if missing:
        raise ContractError(ContractErrorKind.MISSING_KEY, path, f"{where}: missing key(s) {missing}")


def _encodable(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _args(raw: object, path: str, where: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not all(isinstance(a, str) for a in raw):
        raise ContractError(ContractErrorKind.BAD_ARGS, path, f"{where}: args is not a list of strings")
    if len(raw) > MAX_ARGS:
        raise ContractError(ContractErrorKind.BAD_ARGS, path, f"{where}: {len(raw)} args exceed {MAX_ARGS}")
    for arg in raw:
        if "\0" in arg or not _encodable(arg):
            raise ContractError(ContractErrorKind.BAD_ARGS, path, f"{where}: an arg holds a NUL or an unpaired surrogate")
    return tuple(raw)


def _stdout(raw: object, path: str, where: str) -> str:
    if not isinstance(raw, str) or not _encodable(raw):
        raise ContractError(ContractErrorKind.BAD_STDOUT, path, f"{where}: expectStdout is not a UTF-8 string")
    if len(raw.encode("utf-8")) > MAX_EXPECTED_STDOUT_BYTES:
        raise ContractError(ContractErrorKind.BAD_STDOUT, path, f"{where}: expectStdout exceeds {MAX_EXPECTED_STDOUT_BYTES} bytes")
    return raw


def _step(raw: object, path: str, index: int) -> Step:
    where = f"steps[{index}]"
    if not isinstance(raw, dict):
        raise ContractError(ContractErrorKind.NOT_OBJECT, path, f"{where} is not an object")
    _exact_keys(raw, STEP_KEYS, path, where)
    return Step(
        args=_args(raw["args"], path, where),
        expect_exit=ExitCode.parse(raw["expectExit"], path),
        expect_stdout=_stdout(raw["expectStdout"], path, where),
    )


def decode(data: bytes, path: str) -> Contract:
    """The `Contract` the bytes of `path` declare; every malformed shape raises `ContractError`."""
    if len(data) > MAX_CONTRACT_BYTES:
        raise ContractError(ContractErrorKind.TOO_LARGE, path, f"file exceeds {MAX_CONTRACT_BYTES} bytes")
    if data.startswith(UTF8_BOM):
        raise ContractError(ContractErrorKind.BOM, path, "file starts with a byte-order mark")
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError as e:
        raise ContractError(ContractErrorKind.NOT_UTF8, path, f"not UTF-8: {e.reason} at byte {e.start}") from None
    try:
        raw = json.loads(text, object_pairs_hook=_pairs, parse_constant=_no_constant, parse_float=_no_float)
    except _Refused as e:
        raise ContractError(e.kind, path, e.detail) from None
    except json.JSONDecodeError as e:
        raise ContractError(ContractErrorKind.INVALID_JSON, path, f"{e.msg} at line {e.lineno} column {e.colno}") from None
    except RecursionError:
        raise ContractError(ContractErrorKind.INVALID_JSON, path, "nesting exceeds the decoder's depth limit") from None
    except ValueError as e:
        # An integer literal past the interpreter's digit limit.
        raise ContractError(ContractErrorKind.INVALID_JSON, path, f"unreadable number: {e}") from None
    if not isinstance(raw, dict):
        raise ContractError(ContractErrorKind.NOT_OBJECT, path, "the root is not an object")
    _exact_keys(raw, ROOT_KEYS, path, "root")
    if raw["kind"] != Kind.CLI.value:
        raise ContractError(ContractErrorKind.BAD_KIND, path, f"kind {raw['kind']!r} is not {Kind.CLI.value!r}")
    steps = raw["steps"]
    if not isinstance(steps, list) or not 1 <= len(steps) <= MAX_STEPS:
        raise ContractError(ContractErrorKind.BAD_STEPS, path, f"steps is not a list of 1..{MAX_STEPS} steps")
    return Contract(path=path, kind=Kind.CLI, steps=tuple(_step(s, path, i) for i, s in enumerate(steps)))


def tracked_files(root: str) -> list[str]:
    """Every path `git ls-files` lists under `root`, repo-relative and `/`-separated."""
    raw = subprocess.run(
        ["git", "-C", root, "ls-files", "-z"], check=True, capture_output=True, cwd=root
    ).stdout
    return [p.decode("utf-8") for p in raw.split(b"\0") if p]


def discover(tracked: Iterable[str]) -> tuple[list[str], list[ContractError]]:
    """The contract paths among `tracked`, sorted, and a refusal per misnamed look-alike or an empty set.

    The PROSE set is set aside: a PROSE-only change skips this check, so a path in it must not turn it red.
    """
    found: list[str] = []
    errors: list[ContractError] = []
    for path in sorted(set(tracked)):
        if change_class.in_prose_set(path):
            continue
        base = path.rsplit("/", 1)[-1]
        if base == CONTRACT_NAME:
            found.append(path)
        elif CONTRACT_LIKE.match(base):
            errors.append(
                ContractError(ContractErrorKind.MISNAMED, path, f"reads like a run contract but is not named {CONTRACT_NAME}, so no runner would judge it")
            )
    if not found:
        errors.append(ContractError(ContractErrorKind.NONE_DISCOVERED, ".", f"no tracked {CONTRACT_NAME} discovered; refusing to pass an empty set"))
    return found, errors


def read_contract(root: str, path: str) -> Contract:
    """Read and decode the contract at repo-relative `path`; a symlink or a path resolving outside its spelling is refused."""
    full = os.path.join(root, *path.split("/"))
    real_root = os.path.realpath(root)
    if os.path.realpath(full) != os.path.join(real_root, *path.split("/")):
        raise ContractError(ContractErrorKind.ESCAPES_ROOT, path, "the path resolves outside its own spelling under the repository root")
    try:
        st = os.lstat(full)
    except OSError as e:
        raise ContractError(ContractErrorKind.UNREADABLE, path, f"cannot stat: {e.strerror}") from None
    if not (st.st_mode & 0o170000) == 0o100000:
        raise ContractError(ContractErrorKind.NOT_REGULAR_FILE, path, "not a regular file")
    try:
        with open(full, "rb") as f:
            data = f.read(MAX_CONTRACT_BYTES + 1)
    except OSError as e:
        raise ContractError(ContractErrorKind.UNREADABLE, path, f"cannot read: {e.strerror}") from None
    return decode(data, path)


def load_contracts(root: str, tracked: Iterable[str]) -> tuple[list[Contract], list[ContractError]]:
    """Discover and decode every contract; each refusal is collected, none stops the rest."""
    paths, errors = discover(tracked)
    contracts: list[Contract] = []
    for path in paths:
        try:
            contracts.append(read_contract(root, path))
        except ContractError as e:
            errors.append(e)
    return contracts, errors


def read_ledger(ledger: str | None) -> frozenset[str]:
    """The built example directories the shapes job recorded; an unset, absent or unreadable ledger is refused."""
    if not ledger:
        raise ContractError(ContractErrorKind.LEDGER_UNREADABLE, "SHAPES_BUILT_LEDGER", "the build ledger is not named")
    try:
        with open(ledger, "rb") as f:
            data = f.read()
        text = data.decode("utf-8", errors="strict")
    except (OSError, UnicodeDecodeError) as e:
        raise ContractError(ContractErrorKind.LEDGER_UNREADABLE, ledger, f"cannot read the build ledger: {e}") from None
    return frozenset(posixpath.normpath(line.strip()) for line in text.split("\n") if line.strip())


def uncovered(contracts: Sequence[Contract], built: frozenset[str]) -> list[ContractError]:
    """A refusal per contract whose example directory the shapes job did not build natively."""
    return [
        ContractError(ContractErrorKind.NOT_BUILT, c.path, f"{c.example_dir} is not in the native build ledger, so its contract cannot run")
        for c in contracts
        if c.example_dir not in built
    ]


class _Capped:
    """An unbuffered pipe drained to at most `cap` bytes; going over kills the process group.

    The pipe is a raw `FileIO`: a buffered reader's `close` waits on the lock a
    blocked `read` holds, so a writer that outlives the step would hang it.
    """

    def __init__(self, stream: object, cap: int, kill: object) -> None:
        self.data = bytearray()
        self.over = False
        self._stream = stream
        self._cap = cap
        self._kill = kill
        self._thread = threading.Thread(target=self._drain, daemon=True)
        self._thread.start()

    def _drain(self) -> None:
        read = self._stream.read  # type: ignore[attr-defined]
        while True:
            try:
                chunk = read(65536)
            except (OSError, ValueError):
                return
            if not chunk:
                return
            room = self._cap - len(self.data)
            if len(chunk) > room:
                self.data += chunk[:room]
                self.over = True
                self._kill()  # type: ignore[operator]
                return
            self.data += chunk

    def join(self, timeout: float) -> None:
        self._thread.join(timeout)

    @property
    def held(self) -> bool:
        """Whether a writer still holds the pipe open after the drain grace."""
        return self._thread.is_alive()


def _kill_group(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def _tail(data: bytes) -> list[str]:
    lines = data.decode("utf-8", errors="replace").splitlines()
    return lines[-STDERR_TAIL_LINES:]


def _diff(expected: str, actual: str) -> list[str]:
    return list(
        difflib.unified_diff(
            expected.splitlines(keepends=True), actual.splitlines(keepends=True), "expected stdout", "actual stdout", lineterm=""
        )
    )


def _report(headline: str, lines: Iterable[str], stderr: bytes) -> tuple[str, ...]:
    out = [REPORT_PREFIX + escape(headline)]
    out += [REPORT_PREFIX + escape(line) for line in lines]
    tail = _tail(stderr)
    if tail:
        out.append(REPORT_PREFIX + f"stderr (last {len(tail)} lines):")
        out += [REPORT_PREFIX + "  " + escape(line) for line in tail]
    return tuple(out)


def _describe_status(code: int) -> str:
    if code < 0:
        try:
            name = signal.Signals(-code).name
        except ValueError:
            name = str(-code)
        return f"killed by signal {name}"
    return f"exit {code}"


def run_step(
    ipe_bin: str,
    root: str,
    contract: Contract,
    index: int,
    step: Step,
    timeout: float = STEP_TIMEOUT_SECS,
    cap: int = OUTPUT_CAP_BYTES,
) -> RunFailure | None:
    """Run one step in a fresh working directory; None when its exit and whole stdout match."""
    example = os.path.join(os.path.realpath(root), *contract.example_dir.split("/"))
    argv = [ipe_bin, "dev", "run", example, "--out", os.path.join(example, "out"), "--quiet", "--", *step.args]
    env = dict(os.environ)
    env.update({"TZ": "UTC", "LC_ALL": "C.UTF-8"})

    def fail(kind: RunFailureKind, headline: str, lines: Iterable[str] = (), stderr: bytes = b"") -> RunFailure:
        return RunFailure(kind, contract.path, index, _report(headline, lines, stderr))

    with tempfile.TemporaryDirectory(prefix="example-contract-") as cwd:
        try:
            proc = subprocess.Popen(
                argv,
                cwd=cwd,
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                bufsize=0,
                start_new_session=True,
            )
        except OSError as e:
            return fail(RunFailureKind.SPAWN_FAILED, f"could not run {ipe_bin}: {e.strerror}")
        pgid = proc.pid
        out = _Capped(proc.stdout, cap, lambda: _kill_group(pgid))
        err = _Capped(proc.stderr, cap, lambda: _kill_group(pgid))
        timed_out = False
        started = time.monotonic()
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
        # Reap every straggler of the group, whether the step ended or not.
        _kill_group(pgid)
        proc.wait()
        out.join(DRAIN_GRACE_SECS)
        err.join(DRAIN_GRACE_SECS)
        stdout, stderr = bytes(out.data), bytes(err.data)
        # A pipe still held belongs to a process that left the step's group; its
        # stream stays open (closing it under a blocked read could hand the
        # reader a reused descriptor) and its drain thread ends with that writer.
        for drained, stream in ((out, proc.stdout), (err, proc.stderr)):
            if stream is not None and not drained.held:
                stream.close()
        if out.held or err.held:
            return fail(
                RunFailureKind.PIPE_HELD,
                f"a process outside the step's group still holds its output open {DRAIN_GRACE_SECS:g}s after the step ended",
                stderr=stderr,
            )
        if timed_out:
            return fail(RunFailureKind.TIMEOUT, f"timed out after {time.monotonic() - started:.0f}s (limit {timeout:g}s)", stderr=stderr)
        if out.over or err.over:
            which = "stdout" if out.over else "stderr"
            return fail(RunFailureKind.OUTPUT_CAP, f"{which} exceeded the {cap}-byte cap", stderr=stderr)
        try:
            actual = stdout.decode("utf-8", errors="strict")
        except UnicodeDecodeError as e:
            return fail(RunFailureKind.STDOUT_NOT_UTF8, f"stdout is not UTF-8: {e.reason} at byte {e.start}", stderr=stderr)
        code = proc.returncode
        if code != step.expect_exit.value:
            return fail(
                RunFailureKind.EXIT_MISMATCH,
                f"expected exit {step.expect_exit.value}, got {_describe_status(code)}",
                _diff(step.expect_stdout, actual),
                stderr,
            )
        if actual != step.expect_stdout:
            return fail(RunFailureKind.STDOUT_MISMATCH, "stdout differs from the contract", _diff(step.expect_stdout, actual), stderr)
    return None


def run_contracts(
    ipe_bin: str,
    root: str,
    contracts: Sequence[Contract],
    timeout: float = STEP_TIMEOUT_SECS,
    cap: int = OUTPUT_CAP_BYTES,
) -> list[RunFailure]:
    """Run every step of every contract; a failure never stops the rest."""
    failures = []
    for contract in contracts:
        for index, step in enumerate(contract.steps):
            failure = run_step(ipe_bin, root, contract, index, step, timeout, cap)
            if failure is not None:
                failures.append(failure)
    return failures


def _print_error(e: ContractError) -> None:
    print(f"example contract: {escape(e.path)}: [{e.kind.value}] {escape(e.detail)}", file=sys.stderr)


def main(
    argv: Sequence[str],
    env: Mapping[str, str],
    root: str = ROOT,
    timeout: float = STEP_TIMEOUT_SECS,
    cap: int = OUTPUT_CAP_BYTES,
) -> int:
    """Run `--lint` or `--run` over the contracts tracked under `root`."""
    if list(argv) not in (["--lint"], ["--run"]):
        print(__doc__, file=sys.stderr)
        return 2
    running = argv[0] == "--run"
    ipe_bin = env.get("IPE_BIN", "")
    if running and (not ipe_bin or not os.path.isfile(ipe_bin) or not os.access(ipe_bin, os.X_OK)):
        print(f"example contract: IPE_BIN {escape(ipe_bin)!r} is not an executable file", file=sys.stderr)
        return 2
    try:
        tracked = tracked_files(root)
    except (OSError, subprocess.CalledProcessError, UnicodeDecodeError) as e:
        print(f"example contract: could not list the tracked files: {escape(str(e))}", file=sys.stderr)
        return 2
    contracts, errors = load_contracts(root, tracked)
    if running:
        try:
            built = read_ledger(env.get("SHAPES_BUILT_LEDGER"))
        except ContractError as e:
            errors.append(e)
            contracts = []
        else:
            refused = uncovered(contracts, built)
            errors += refused
            refused_paths = {e.path for e in refused}
            contracts = [c for c in contracts if c.path not in refused_paths]
    for e in errors:
        _print_error(e)
    failures = run_contracts(ipe_bin, root, contracts, timeout, cap) if running else []
    for f in failures:
        print(f"example contract: {escape(f.path)} step {f.step}: [{f.kind.value}]", file=sys.stderr)
        for line in f.report:
            print(line, file=sys.stderr)
    if errors or failures:
        names = sorted({e.path for e in errors} | {f.path for f in failures})
        print(f"example contract: {len(names)} contract(s) failed: {', '.join(escape(n) for n in names)}", file=sys.stderr)
        return 1
    verb = "hold" if running else "decode"
    print(f"example contract: all {len(contracts)} contract(s) {verb}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], dict(os.environ)))
