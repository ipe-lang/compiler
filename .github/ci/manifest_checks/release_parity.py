"""Check 23: ci.yml checks exactly the targets release.yml builds."""

from __future__ import annotations

import enum
import os
import posixpath
import re
from dataclasses import dataclass

import cache_keys  # the cache-writer table and key grammar, checks 6 and 24, shared with cache_budget
import cargo_invocation  # the one cargo-invocation reader, checks 15 and 16
import release_build  # the release feature set and packages, checks 23 and 28
import shell_lex  # the one quote-removing shell lexer

from .model import Check, Model, WorkflowSet
from .shared import (
    RELEASE_TARGET_ACTION,
    _CHECKOUT_PIN,
    _LOCAL_ACTION_PINS,
    _Lines,
    _Pin,
    _RELEASE_TARGET_SHELL,
    _check_local_action_pin,
    _local_composite,
    _pin_refusal,
    _pinned_step,
    _run_lines,
    _same_value,
    _string_scalars,
    uses_action,
)


# Check 23: the release workflow's jobs and the ci.yml jobs that check them.
RELEASE_WORKFLOW = "release.yml"
RELEASE_NATIVE_JOB = "build"
RELEASE_FREEBSD_JOB = "build-freebsd"
RELEASE_PUBLISH_JOB = "release"
CI_RELEASE_NATIVE_JOB = "release-targets-run"
# The workflow that checks, nightly and on dispatch, the release targets the
# merge queue does not, and its two jobs.
MANUAL_RELEASE_WORKFLOW = "release-targets.yml"
MANUAL_RELEASE_NATIVE_JOB = "release-targets-native"
MANUAL_RELEASE_FREEBSD_JOB = "release-targets-freebsd"
# The runner-label prefix of a Linux release leg: every one stays in ci.yml's
# merge-queue job, never in `MANUAL_RELEASE_WORKFLOW`.
_LINUX_RUNNER_PREFIX = "ubuntu-"
_RELEASE_EXPECTED = re.compile(r'expected="([^"]*)"')
# The release feature and packages live in `release_build` (check 28 and
# `supply_chain_scope.py` read the same names). The cargo command's argv is
# the one copy every pinned cargo line is built from; only the verb (`check`
# in ci.yml, `build` in release.yml) and the native jobs' `--target` differ.
RELEASE_FEATURE = release_build.RELEASE_FEATURE
_RELEASE_CARGO_FLAGS = f"--release --locked --features {RELEASE_FEATURE}"
_RELEASE_PACKAGES = release_build.package_args()
# The job that parses the release tag, and the one `ref` a release build
# checks out: the tag it parsed. ci.yml checks the tree under test instead.
RELEASE_TAG_JOB = "resolve-tag"
RELEASE_CHECKOUT_REF = "${{ needs.resolve-tag.outputs.tag }}"
_CHECKOUT_ACTION = "actions/checkout"
_MATRIX_TARGET = "${{ matrix.target }}"
# Remote actions the pinned steps run, matched exactly (owner, repo and the
# 40-hex commit, case included): a case variant is another spelling no pin
# names, so it is refused rather than read.
_VM_ACTION_RE = re.compile(r"vmactions/freebsd-vm@[0-9a-f]{40}")
# The FreeBSD VM step's inputs but `run`.
_VM_PRELUDE = {"disable-cache": cache_keys.VM_CACHE_OFF, "prepare": "pkg install -y rust"}
# A matrix `os` or `target`: a runner label or a target triple, nothing a
# shell or an expression can read as syntax.
_MATRIX_WORD_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
_MATRIX_EXT_RE = re.compile(r"(?:\.exe)?")
# The keys each side's matrix legs carry: release.yml's `artifact` and `ext`
# are read only by its packaging steps, after the cargo command.
_CI_LEG_KEYS = frozenset({"os", "target"})
_RELEASE_LEG_KEYS = frozenset({"os", "target", "artifact", "ext"})
# The job keys a release-target job may hold; every other key (`env`,
# `defaults`, `container`, `services`, `permissions`, `continue-on-error`,
# ..) is refused, since each changes what the cargo command runs or lets the
# job succeed without it. `needs` and `if` place the job (check 11 governs
# ci.yml's); `runs-on` is pinned below.
_NATIVE_JOB_KEYS = frozenset({"name", "needs", "if", "timeout-minutes", "strategy", "runs-on", "steps"})
_FREEBSD_JOB_KEYS = _NATIVE_JOB_KEYS - {"strategy"}
_NATIVE_RUNS_ON = "${{ matrix.os }}"
_FREEBSD_RUNS_ON = "ubuntu-latest"
# The workflow keys that cannot reach a job's cargo command: the trigger,
# the token scope and run grouping, the display names, and the jobs checked
# one by one. `env` is held to `ALLOWED_ENV_DIFFERENCES`; any other key
# (`defaults`, ..) is refused.
_RELEASE_TARGET_WORKFLOW_KEYS = frozenset({"name", "run-name", "on", True, "permissions", "concurrency", "jobs", "env"})


def _release_cargo_line(verb: str, native: bool) -> str:
    """The one cargo line a release-target job runs, quotes as written: bash
    splits and globs `$TARGET`, never `"$TARGET"`."""
    target = ' --target "$TARGET"' if native else ""
    return f"cargo {verb} {_RELEASE_CARGO_FLAGS}{target} {_RELEASE_PACKAGES}"


def _steps_of(job: dict) -> list[dict]:
    steps = job.get("steps")
    return [s for s in steps if isinstance(s, dict)] if isinstance(steps, list) else []


def _only(items: list, where: str, what: str, errors: list[str]) -> object | None:
    """The one of `items`, else a refusal naming `what`."""
    if len(items) != 1:
        errors.append(f"check 23: {where} must have exactly one {what}, has {len(items)}")
        return None
    return items[0]


def _compare(what: str, ci_value: object, release_value: object, errors: list[str], checker: str = "ci.yml") -> None:
    if not _same_value(ci_value, release_value):
        errors.append(
            f"check 23: {checker}'s {what} is {ci_value!r} but release.yml's is {release_value!r}; "
            "they must be equal"
        )


def _is_checkout(step: dict) -> bool:
    return uses_action(step.get("uses"), _CHECKOUT_ACTION)


class _Side(enum.Enum):
    """The workflow a value of a release-target pair comes from."""

    CI = "ci.yml"
    MANUAL = MANUAL_RELEASE_WORKFLOW
    RELEASE = RELEASE_WORKFLOW


@dataclass(frozen=True)
class AllowedEnvDifference:
    """A workflow-level variable only one side sets, with one value, and why
    it cannot change what compiles."""

    side: _Side
    key: str
    value: str
    why: str


# The closed list of workflow `env` entries a release-target workflow sets:
# each side's workflow `env` is exactly its entries here, so a new variable
# must be named with its why, and an entry no longer set is refused.
ALLOWED_ENV_DIFFERENCES: tuple[AllowedEnvDifference, ...] = (
    AllowedEnvDifference(
        _Side.CI, "CARGO_TERM_COLOR", "always",
        "colours cargo's terminal output; it selects no code and no profile",
    ),
    AllowedEnvDifference(
        _Side.CI, "CARGO_INCREMENTAL", "0",
        "turns off the incremental cache, which `--release` already leaves off; it changes the build "
        "cache, never which code compiles or whether it does",
    ),
)


def _check_workflow_scope(side: _Side, doc: dict, errors: list[str]) -> None:
    """The workflow holds only the keys that cannot reach a job's cargo
    command, and its `env` is exactly its `ALLOWED_ENV_DIFFERENCES` entries."""
    for key in sorted(set(doc) - _RELEASE_TARGET_WORKFLOW_KEYS, key=str):
        errors.append(
            f"check 23: {side.value} has a workflow `{key}`, which reaches every release-target step; refused"
        )
    want = {a.key: a.value for a in ALLOWED_ENV_DIFFERENCES if a.side is side}
    env = doc.get("env", {})
    why = _pin_refusal(env, want, f"{side.value} workflow env")
    if why is not None:
        errors.append(
            f"check 23: {why}: a release-target workflow's `env` is exactly its ALLOWED_ENV_DIFFERENCES "
            "entries, each named with why it cannot change what compiles; refused"
        )


def _check_job_scope(job: dict, where: str, keys: frozenset[str], runs_on: str, errors: list[str]) -> None:
    for key in sorted(set(job) - keys, key=str):
        errors.append(
            f"check 23: {where} has a job `{key}`, which changes what its cargo command runs or lets the job "
            "succeed without it; refused"
        )
    if not _same_value(job.get("runs-on"), runs_on):
        errors.append(f"check 23: {where} runs on {job.get('runs-on')!r}; it must be exactly {runs_on!r}")
    steps = job.get("steps")
    if not isinstance(steps, list) or not all(isinstance(s, dict) for s in steps):
        errors.append(f"check 23: {where}'s `steps` must be a list of step mappings; refused")


def _matrix_legs(job: dict, where: str, keys: frozenset[str], errors: list[str]) -> dict[str, dict] | None:
    """`job`'s `strategy.matrix.include` legs keyed by target: each leg holds
    exactly `keys`, every value a string of its grammar."""
    strategy = job.get("strategy")
    matrix = strategy.get("matrix") if isinstance(strategy, dict) else None
    include = matrix.get("include") if isinstance(matrix, dict) else None
    if (
        not isinstance(strategy, dict)
        or not set(strategy) <= {"fail-fast", "matrix"}
        or not isinstance(strategy.get("fail-fast", False), bool)
        or not isinstance(matrix, dict)
        or set(matrix) != {"include"}
        or not isinstance(include, list)
        or not all(isinstance(leg, dict) for leg in include)
    ):
        errors.append(
            f"check 23: {where} must have a `strategy` of a boolean `fail-fast` and a matrix of only an "
            "`include` list of mappings; refused"
        )
        return None
    legs: dict[str, dict] = {}
    for leg in include:
        if set(leg) != keys or not all(isinstance(v, str) for v in leg.values()):
            errors.append(
                f"check 23: {where}: a matrix leg must hold exactly {sorted(keys)!r}, each a literal string, "
                f"and is {leg!r}; refused"
            )
            return None
        bad = sorted(
            k for k, v in leg.items() if not (_MATRIX_EXT_RE if k == "ext" else _MATRIX_WORD_RE).fullmatch(v)
        )
        if bad:
            errors.append(
                f"check 23: {where}: matrix leg {leg!r} has {bad!r} outside the runner-label and target-triple "
                "grammar, which a step could read as shell or expression syntax; refused"
            )
            return None
        target = leg["target"]
        if target in legs:
            errors.append(f"check 23: {where}: target {target!r} appears in more than one leg")
            return None
        legs[target] = leg
    return legs


def _checkout_pin(side: _Side) -> dict:
    """The first step of every release-target job: a commit-pinned checkout,
    of exactly the parsed tag on release.yml's side and of the tree under test
    on ci.yml's."""
    pin: dict = {"uses": _Pin(_CHECKOUT_PIN)}
    if side is _Side.RELEASE:
        pin["with"] = {"ref": RELEASE_CHECKOUT_REF}
    return pin


def _check_tag_need(job: dict, where: str, errors: list[str]) -> None:
    """release.yml's checkout reads the tag `RELEASE_TAG_JOB` parsed; without
    the `needs` the expression reads empty and the checkout falls back to the
    event's ref, a branch on a dispatch."""
    needs = job.get("needs")
    if not (needs == RELEASE_TAG_JOB or (isinstance(needs, list) and RELEASE_TAG_JOB in needs)):
        errors.append(f"check 23: {where} must need `{RELEASE_TAG_JOB}`, whose tag its checkout builds; refused")


def _native_pins(side: _Side) -> tuple[dict, dict, dict]:
    verb = "build" if side is _Side.RELEASE else "check"
    return (
        _checkout_pin(side),
        {"uses": RELEASE_TARGET_ACTION, "with": {"target": _MATRIX_TARGET}},
        {
            "shell": _RELEASE_TARGET_SHELL,
            "env": {"TARGET": _MATRIX_TARGET},
            "run": _Lines((_release_cargo_line(verb, native=True),)),
        },
    )


def _check_native_job(side: _Side, job: dict, where: str, errors: list[str]) -> None:
    """The job's first three steps are exactly its checkout, the shared
    `RELEASE_TARGET_ACTION` and its one cargo line; ci.yml's job runs nothing
    else."""
    steps = job.get("steps") if isinstance(job.get("steps"), list) else []
    pins = _native_pins(side)
    whys = (
        "a release-target job's first step is its one checkout, of the tag on release.yml's side",
        f"the second step is exactly `uses: {RELEASE_TARGET_ACTION}` with `target: {_MATRIX_TARGET}`, "
        "so nothing runs between the checkout and the shared step",
        "the third step runs exactly the job's one cargo line under bash, so nothing runs between the shared "
        "step and the cargo command",
    )
    for n, (pin, why) in enumerate(zip(pins, whys), start=1):
        step = steps[n - 1] if len(steps) >= n else None
        _pinned_step(step, pin, f"{where} step {n}", why, errors)
    if side is not _Side.RELEASE and len(steps) != len(pins):
        errors.append(
            f"check 23: {where} has {len(steps)} steps; it runs exactly the checkout, the shared step and the "
            "cargo line, and nothing after them; refused"
        )


def _vm_pin(side: _Side, run: object) -> dict:
    return {"uses": _Pin(_VM_ACTION_RE), "with": {**_VM_PRELUDE, "run": run}}


def _check_freebsd_job(side: _Side, job: dict, where: str, errors: list[str]) -> str | None:
    """The job's first two steps are exactly its checkout and the FreeBSD VM
    step, whose `run` is exactly the cargo line on ci.yml's side and opens
    with it on release.yml's; ci.yml's job runs nothing else. The VM step's
    `uses`, or None."""
    steps = job.get("steps") if isinstance(job.get("steps"), list) else []
    first = steps[0] if steps else None
    _pinned_step(first, _checkout_pin(side), f"{where} step 1", "a release-target job's first step is its one checkout, of the tag on release.yml's side", errors)
    vm = steps[1] if len(steps) >= 2 else None
    line = _release_cargo_line("build" if side is _Side.RELEASE else "check", native=False)
    run: object = _Lines((line,))
    if side is _Side.RELEASE and isinstance(vm, dict) and isinstance(vm.get("with"), dict):
        text = vm["with"].get("run")
        if isinstance(text, str) and _run_lines(text)[:1] == [line]:
            run = text
    ok = _pinned_step(
        vm,
        _vm_pin(side, run),
        f"{where} step 2",
        f"the second step is exactly the FreeBSD VM step with {_VM_PRELUDE!r}, its `run` opening with "
        f"`{line}` (and only that on ci.yml's side)",
        errors,
    )
    if side is not _Side.RELEASE and len(steps) != 2:
        errors.append(
            f"check 23: {where} has {len(steps)} steps; it runs exactly the checkout and the VM step, and "
            "nothing after them; refused"
        )
    return vm.get("uses") if ok and isinstance(vm, dict) else None


def _check_local_action_pins(repo: str, errors: list[str]) -> None:
    """Every local action a pinned step runs is exactly its
    `_LOCAL_ACTION_PINS` body: the toolchain, cache and musl steps, and
    nothing else, before any release-target cargo command."""
    for uses in _LOCAL_ACTION_PINS:
        _check_local_action_pin(uses, repo, errors)


@dataclass(frozen=True)
class _JobStep:
    """A step a job runs: one of its own (`top` is its 1-based number) or one
    of a local composite action that step uses, at any depth (`top` is the
    number of the job step that uses it)."""

    top: int
    where: str
    step: dict
    in_action: bool


def _job_steps(job: dict, where: str, repo: str, errors: list[str]) -> list[_JobStep]:
    """Every step `job` runs, its local actions' steps included."""
    out: list[_JobStep] = []

    def walk(uses: object, top: int, swhere: str, depth: int) -> None:
        if not (isinstance(uses, str) and uses.startswith("./")):
            return
        got = _local_composite(uses, repo, swhere, depth, errors)
        for n, st in enumerate(got[1] if got else [], start=1):
            inner = f"{swhere} -> {uses} step {n}"
            out.append(_JobStep(top, inner, st, True))
            walk(st.get("uses"), top, inner, depth + 1)

    for n, st in enumerate(_steps_of(job), start=1):
        swhere = f"{where} step {n}"
        out.append(_JobStep(n, swhere, st, False))
        walk(st.get("uses"), n, swhere, 0)
    return out


def _check_checkouts(job: dict, where: str, repo: str, errors: list[str]) -> None:
    """The first step is the job's only checkout: a second one, anywhere in
    the job or in a local action it uses (`uses:` read with owner and repo
    case-folded, as GitHub reads them), replaces the tree the job built or
    ships."""
    for js in _job_steps(job, where, repo, errors):
        if (js.top != 1 or js.in_action) and _is_checkout(js.step):
            errors.append(
                f"check 23: {js.where} runs `{js.step.get('uses')}`, a second checkout: it can replace the tree "
                "the job builds, and the first step is the job's only checkout; refused"
            )


def _check_shells(job: dict, where: str, repo: str, errors: list[str]) -> None:
    """Every `run` step of `job`, its local actions' included, names `shell:
    bash`, the shell the run-text scans read."""
    for js in _job_steps(job, where, repo, errors):
        if "run" in js.step and js.step.get("shell") != _RELEASE_TARGET_SHELL:
            errors.append(
                f"check 23: {js.where} runs under `shell: {js.step.get('shell')!r}`, which the run-text scans "
                f"do not read as written; it must name `shell: {_RELEASE_TARGET_SHELL}`; refused"
            )


# A line continuation the shell removes before it reads a name: bash's
# backslash-newline, pwsh's backtick-newline, either with a CR before the
# newline. `car\` + newline + `go` is `cargo` to bash.
_LINE_CONTINUATION_RE = re.compile(r"[\\`]\r?\n")
_SHELL_WORD_TEXT_RE = re.compile(r"[ \t;&|()\n`]")
_EXPRESSION_RE = re.compile(r"\$\{\{.*?\}\}", re.S)
# A build run outside the one pinned cargo line: after it, either can
# rebuild the artifact the job ships.
_REBUILDERS = frozenset({"cargo", "rustc"})


def _scanned_texts(text: str) -> tuple[str, ...]:
    """`text` as the name scans read it: as written and, when it differs,
    with every line continuation removed. Removing one where the shell would
    not (inside single quotes) only adds a text to scan, never drops one."""
    joined = _LINE_CONTINUATION_RE.sub("", text)
    return (text,) if joined == text else (text, joined)


def _word_re(names: frozenset[str]) -> re.Pattern[str]:
    """`names` as words of a text (`.exe` allowed after one), never part of
    a path component, a hyphenated or an underscored name: `~/.cargo/bin`
    and `CARGO_HOME` name no `cargo`; `cargo-zigbuild` does."""
    alt = "|".join(re.escape(n) for n in sorted(names))
    return re.compile(rf"(?<![A-Za-z0-9_.-])(?:{alt})(?:\.exe)?(?![A-Za-z0-9_])", re.IGNORECASE)


def _named_commands(text: str, names: frozenset[str], depth: int = 0) -> set[str]:
    """Which of `names` `text` can run, read two ways: as words of the text
    (as written and continuations joined) and as the shell reads it (quotes
    removed, so `c""argo` is `cargo`), every word of every command, the text
    of a quoted word that holds shell syntax (an `sh -c` body, an `echo .. |
    sh` feed) and of a here-document read again as shell, to
    `cargo_invocation.NESTING_LIMIT` levels. Past that limit every name is
    reported, so the caller refuses."""
    if depth > cargo_invocation.NESTING_LIMIT:
        return set(names)
    found = {m.group(0).casefold().removesuffix(".exe") for t in _scanned_texts(text) for m in _word_re(names).finditer(t)}
    joined = _EXPRESSION_RE.sub("$GITHUB_EXPRESSION", _scanned_texts(text)[-1])
    for body in (joined, *shell_lex.heredoc_bodies(joined)):
        for cmd in shell_lex.split_commands(body):
            for word in cmd.words:
                base = posixpath.basename(word).casefold().removesuffix(".exe")
                if base in names:
                    found.add(base)
                if _SHELL_WORD_TEXT_RE.search(word) and word != body:
                    found |= _named_commands(word, names, depth + 1)
    return {n for n in names if n.casefold() in found}


def _check_tail(job: dict, where: str, first_tail: int, vm_tail: str | None, repo: str, errors: list[str]) -> None:
    """Defence in depth over release.yml's steps after its cargo command
    (from step `first_tail`, and `vm_tail`, the VM `run` lines after the
    cargo line), which no pin holds: a `cargo` or `rustc` word, as written,
    continuations joined or as the shell reads it, is refused there."""
    texts: list[tuple[str, str]] = []
    if vm_tail is not None:
        texts.append((f"{where} step 2 with.run (after the cargo line)", vm_tail))
    for js in _job_steps(job, where, repo, errors):
        if js.top >= first_tail:
            body = {k: v for k, v in js.step.items() if k != "name"}
            texts.extend((f"{js.where} {label}", text) for label, text, _if in _string_scalars(body, js.where, errors))
    for at, text in texts:
        for name in sorted(_named_commands(text, _REBUILDERS)):
            errors.append(
                f"check 23: {at} runs `{name}` after the cargo command: a second build can rebuild what the job "
                "ships; refused"
            )


def check_release_target_parity(wfs: WorkflowSet, errors: list[str]) -> None:
    """Check 23 (see the module docstring)."""
    root = wfs.root
    repo = os.path.dirname(root)
    by_file = {wf.fname: wf for wf in wfs.workflows}
    jobs: dict[str, dict[str, dict]] = {}
    for fname, wanted in (
        ("ci.yml", (CI_RELEASE_NATIVE_JOB,)),
        (MANUAL_RELEASE_WORKFLOW, (MANUAL_RELEASE_NATIVE_JOB, MANUAL_RELEASE_FREEBSD_JOB)),
        (RELEASE_WORKFLOW, (RELEASE_NATIVE_JOB, RELEASE_FREEBSD_JOB, RELEASE_PUBLISH_JOB)),
    ):
        wf = by_file.get(fname)
        if wf is None:
            errors.append(f"check 23: .github/workflows/{fname} is missing; refused")
            return
        have = {wj.job_id: wj.raw for wj in wf.jobs}
        for job_id in wanted:
            if job_id not in have:
                errors.append(f"check 23: {fname} has no job {job_id!r}, which the release-target parity needs")
                return
        jobs[fname] = {job_id: have[job_id] for job_id in wanted}
    ci, manual, rel = jobs["ci.yml"], jobs[MANUAL_RELEASE_WORKFLOW], jobs[RELEASE_WORKFLOW]
    for side in _Side:
        _check_workflow_scope(side, by_file[side.value].doc, errors)
    _check_local_action_pins(repo, errors)

    ci_native, rel_native = ci[CI_RELEASE_NATIVE_JOB], rel[RELEASE_NATIVE_JOB]
    manual_native = manual[MANUAL_RELEASE_NATIVE_JOB]
    manual_bsd, rel_bsd = manual[MANUAL_RELEASE_FREEBSD_JOB], rel[RELEASE_FREEBSD_JOB]
    natives = (
        (_Side.CI, ci_native, CI_RELEASE_NATIVE_JOB),
        (_Side.MANUAL, manual_native, MANUAL_RELEASE_NATIVE_JOB),
        (_Side.RELEASE, rel_native, RELEASE_NATIVE_JOB),
    )
    for side, job, name, native in (
        *((side, job, name, True) for side, job, name in natives),
        (_Side.MANUAL, manual_bsd, MANUAL_RELEASE_FREEBSD_JOB, False),
        (_Side.RELEASE, rel_bsd, RELEASE_FREEBSD_JOB, False),
    ):
        where = f"{side.value} job {name!r}"
        _check_job_scope(
            job,
            where,
            _NATIVE_JOB_KEYS if native else _FREEBSD_JOB_KEYS,
            _NATIVE_RUNS_ON if native else _FREEBSD_RUNS_ON,
            errors,
        )
        if side is _Side.RELEASE:
            _check_tag_need(job, where, errors)
        _check_checkouts(job, where, repo, errors)
        _check_shells(job, where, repo, errors)
    for side, job, name in natives:
        _check_native_job(side, job, f"{side.value} job {name!r}", errors)
    _check_tail(rel_native, f"{RELEASE_WORKFLOW} job {RELEASE_NATIVE_JOB!r}", 4, None, repo, errors)
    rel_checkout = (_steps_of(rel_native) or [{}])[0].get("uses")
    for side, job, _name in natives[:2]:
        _compare("checkout action", (_steps_of(job) or [{}])[0].get("uses"), rel_checkout, errors, side.value)

    vm_uses = {}
    for side, job, name in ((_Side.MANUAL, manual_bsd, MANUAL_RELEASE_FREEBSD_JOB), (_Side.RELEASE, rel_bsd, RELEASE_FREEBSD_JOB)):
        vm_uses[side] = _check_freebsd_job(side, job, f"{side.value} job {name!r}", errors)
    if vm_uses[_Side.MANUAL] is not None and vm_uses[_Side.RELEASE] is not None:
        _compare("FreeBSD VM action", vm_uses[_Side.MANUAL], vm_uses[_Side.RELEASE], errors, MANUAL_RELEASE_WORKFLOW)
    rel_vm_run = next(iter(s.get("with", {}).get("run") for s in _steps_of(rel_bsd)[1:2] if isinstance(s.get("with"), dict)), None)
    vm_tail = "\n".join(_run_lines(rel_vm_run)[1:]) if isinstance(rel_vm_run, str) else None
    _check_tail(rel_bsd, f"{RELEASE_WORKFLOW} job {RELEASE_FREEBSD_JOB!r}", 3, vm_tail, repo, errors)
    _compare(
        "checkout action (FreeBSD)",
        (_steps_of(manual_bsd) or [{}])[0].get("uses"),
        (_steps_of(rel_bsd) or [{}])[0].get("uses"),
        errors,
        MANUAL_RELEASE_WORKFLOW,
    )

    ci_legs = _matrix_legs(ci_native, f"ci.yml job {CI_RELEASE_NATIVE_JOB!r}", _CI_LEG_KEYS, errors)
    manual_legs = _matrix_legs(
        manual_native, f"{MANUAL_RELEASE_WORKFLOW} job {MANUAL_RELEASE_NATIVE_JOB!r}", _CI_LEG_KEYS, errors
    )
    rel_legs = _matrix_legs(rel_native, f"{RELEASE_WORKFLOW} job {RELEASE_NATIVE_JOB!r}", _RELEASE_LEG_KEYS, errors)
    if ci_legs is None or manual_legs is None or rel_legs is None:
        return
    for target, leg in sorted(manual_legs.items()):
        if leg["os"].startswith(_LINUX_RUNNER_PREFIX):
            errors.append(
                f"check 23: {MANUAL_RELEASE_WORKFLOW} checks {target!r} on {leg['os']!r}, a Linux runner; every "
                f"Linux release target is checked in the merge queue by ci.yml's {CI_RELEASE_NATIVE_JOB}; refused"
            )
    for target in sorted(set(ci_legs).intersection(manual_legs)):
        errors.append(
            f"check 23: {target!r} is checked by both ci.yml's {CI_RELEASE_NATIVE_JOB} and "
            f"{MANUAL_RELEASE_WORKFLOW}'s {MANUAL_RELEASE_NATIVE_JOB}; each target has exactly one check; refused"
        )
    checked = {**manual_legs, **ci_legs}
    for target, leg in sorted(rel_legs.items()):
        if target not in checked:
            errors.append(
                f"check 23: {RELEASE_WORKFLOW} builds {target!r} but neither ci.yml's {CI_RELEASE_NATIVE_JOB} nor "
                f"{MANUAL_RELEASE_WORKFLOW}'s {MANUAL_RELEASE_NATIVE_JOB} checks it"
            )
        elif checked[target]["os"] != leg["os"]:
            checker = "ci.yml" if target in ci_legs else MANUAL_RELEASE_WORKFLOW
            errors.append(
                f"check 23: target {target!r} runs on {checked[target]['os']!r} in {checker} but "
                f"{leg['os']!r} in {RELEASE_WORKFLOW}; they must be equal"
            )
    for fname, legs in (("ci.yml", ci_legs), (MANUAL_RELEASE_WORKFLOW, manual_legs)):
        for target in sorted(set(legs) - set(rel_legs)):
            errors.append(f"check 23: {fname} checks {target!r}, which {RELEASE_WORKFLOW} does not build")

    published = {leg.get("artifact") for leg in rel_legs.values()}
    for step in _steps_of(rel_bsd):
        with_ = step.get("with")
        if uses_action(step.get("uses"), "actions/upload-artifact") and isinstance(with_, dict):
            published.add(with_.get("name"))
    expected_sets = [
        set(m.group(1).split())
        for step in _steps_of(rel[RELEASE_PUBLISH_JOB])
        for m in _RELEASE_EXPECTED.finditer(str(step.get("run", "")))
    ]
    expected = _only(expected_sets, f"{RELEASE_WORKFLOW} job {RELEASE_PUBLISH_JOB!r}", "`expected=\"..\"` list", errors)
    if isinstance(expected, set):
        for name in sorted(str(n) for n in published - expected):
            errors.append(f"check 23: {RELEASE_WORKFLOW} publishes {name!r} but its completeness gate does not expect it")
        for name in sorted(expected - published):
            errors.append(f"check 23: {RELEASE_WORKFLOW}'s completeness gate expects {name!r}, which no job publishes")


def _run(model: Model) -> list[str]:
    """Check 23: ci.yml checks exactly the targets release.yml builds."""
    errors: list[str] = []
    check_release_target_parity(model.workflows, errors)
    return errors


CHECKS = (
    Check('23', 'ci.yml checks exactly the targets release.yml builds', _run),
)
