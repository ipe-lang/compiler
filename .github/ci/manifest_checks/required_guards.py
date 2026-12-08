"""Check 1c: every required job's guards are closed and it holds a decider."""

from __future__ import annotations

import enum
import os
import shlex
from dataclasses import dataclass

import cache_keys  # the cache-writer table and key grammar, checks 6 and 24, shared with cache_budget
import gha_expr  # the one GitHub Actions expression parser
import shell_lex  # the one quote-removing shell lexer

from .model import (
    Check,
    ErrorKind,
    ManifestEntry,
    ManifestError,
    Model,
    Workflow,
    WorkflowJob,
    WorkflowSet,
)
from .shared import (
    Argv,
    CLASSIFIER_JOB,
    DEFAULT_BRANCH_REF,
    JobGuard,
    JobGuardKind,
    PHASE_VERDICT_ACTION,
    PINNED_REMOTE_USES_RE,
    SCRIPT_ACTIONS,
    ScriptAction,
    Step,
    TREE_FILE_RE,
    ToolRole,
    _RELEASE_ONLY_OUTPUT,
    _flatten,
    _one_condition,
    _producing_jobs,
    _ref_compare,
    _typed_steps,
    tool_call,
    tool_role,
    uses_action,
)


# ---- Check 1c: a required context reads green only if its decider ran ----
#
# GitHub reports a skipped job, and a skipped step, as passing. The jobs held
# here (`required_jobs`) are every job producing a `gate`, `gate-external` or
# `nightly-gate` context, every job such a context `aggregates`, and the
# transitive `needs` closure of both, in every workflow. Each one's `if:` is a
# closed `JobGuard`; each of its steps' `if:` a closed `StepGuard`; and each
# job reporting a required context (directly or as an aggregated job) holds a
# decider step under a guard whose absent input means "run".

REQUIRED_DISPOSITIONS = frozenset({"gate", "gate-external", "nightly-gate"})


class StepGuardKind(enum.Enum):
    UNCONDITIONAL = "unconditional"
    ALWAYS = "always"
    RELEASE_ONLY_RUN = "release-only-run"
    RELEASE_ONLY_NOOP = "release-only-noop"
    CLASSIFIER_RUN = "classifier-run"
    CLASSIFIER_NOOP = "classifier-noop"
    PREP_SUCCEEDED = "prep-succeeded"
    MAIN_SAVE = "main-save"


# The guards a decider step may run under: each runs the step whenever its
# input is absent or empty.
DECIDER_GUARDS = frozenset({StepGuardKind.UNCONDITIONAL, StepGuardKind.RELEASE_ONLY_RUN, StepGuardKind.CLASSIFIER_RUN})


@dataclass(frozen=True)
class StepGuard:
    """A step `if:` inside a required job, one of a closed set.

    `UNCONDITIONAL`: no `if:`. `ALWAYS`: exactly `always()` — it never skips
    the step, so it is admitted on a cleanup or upload step, never on the
    decider. `RELEASE_ONLY_RUN`/`RELEASE_ONLY_NOOP`:
    `needs.changes.outputs.release_only != 'true'` / `== 'true'`.
    `CLASSIFIER_RUN`/`CLASSIFIER_NOOP`: `steps.<ref>.outputs.<scope> !=
    'false'` / `== 'false'`, so an absent classifier output means run.
    `PREP_SUCCEEDED`: `needs.<ref>.result == 'success'`. `MAIN_SAVE`:
    `github.ref == 'refs/heads/main'` conjoined with at most one
    `CLASSIFIER_RUN` term (`ref`, `scope`) and at most one
    `steps.<hit>.outputs.cache-hit != 'true'`, admitted only on a step that
    saves a cache (a `CACHE_WRITERS` row with `main_if`), which decides
    nothing. Where `ref` and `hit` must point, and the pairing rules, are
    checked by `check_required_guards`.
    """

    kind: StepGuardKind
    ref: str | None = None
    scope: str | None = None
    hit: str | None = None

    @staticmethod
    def parse(raw: object) -> StepGuard | str:
        if raw is None:
            return StepGuard(StepGuardKind.UNCONDITIONAL)
        e = _one_condition(raw)
        if isinstance(e, str):
            return f"`if:` {raw!r} {e}"
        if isinstance(e, gha_expr.Call) and e.name == "always" and not e.args:
            return StepGuard(StepGuardKind.ALWAYS)
        release = ("needs", CLASSIFIER_JOB, "outputs", _RELEASE_ONLY_OUTPUT)
        if _ref_compare(e, "!=", "true") == release:
            return StepGuard(StepGuardKind.RELEASE_ONLY_RUN, CLASSIFIER_JOB)
        if _ref_compare(e, "==", "true") == release:
            return StepGuard(StepGuardKind.RELEASE_ONLY_NOOP, CLASSIFIER_JOB)
        for op, kind in (("!=", StepGuardKind.CLASSIFIER_RUN), ("==", StepGuardKind.CLASSIFIER_NOOP)):
            path = _ref_compare(e, op, "false")
            if path is not None and len(path) == 4 and path[0] == "steps" and path[2] == "outputs":
                return StepGuard(kind, path[1], path[3])
        path = _ref_compare(e, "==", "success")
        if path is not None and len(path) == 3 and path[0] == "needs" and path[2] == "result":
            return StepGuard(StepGuardKind.PREP_SUCCEEDED, path[1])
        terms = _flatten(e, "&&")
        main = [t for t in terms if _ref_compare(t, "==", DEFAULT_BRANCH_REF) == ("github", "ref")]
        if len(main) == 1:
            run: tuple[str, ...] | None = None
            hit: tuple[str, ...] | None = None
            for t in terms:
                if t is main[0]:
                    continue
                p = _ref_compare(t, "!=", "false")
                if run is None and p is not None and len(p) == 4 and p[0] == "steps" and p[2] == "outputs":
                    run = p
                    continue
                p = _ref_compare(t, "!=", "true")
                if hit is None and p is not None and len(p) == 4 and p[0] == "steps" and p[2:] == ("outputs", "cache-hit"):
                    hit = p
                    continue
                return f"`if:` {raw!r} is not an admitted step guard"
            return StepGuard(
                StepGuardKind.MAIN_SAVE, None if run is None else run[1], None if run is None else run[3],
                None if hit is None else hit[1],
            )
        return f"`if:` {raw!r} is not an admitted step guard"


# Required jobs whose decider is an inline `run:` script (or a
# `SCRIPT_ACTIONS` action's `with.run` script) rather than a listed tool,
# the phase verdict, or a command a manifest `local:` block mirrors:
# (workflow, job) -> the decider step's `name:` (its whole trimmed `run:`
# text when it has no name), which exactly one step of the job carries. A
# row whose job is not required, whose step is missing, or whose job already
# holds one of those deciders is refused as stale.
INLINE_DECIDERS: dict[tuple[str, str], str] = {
    ("admission-sandbox.yml", "freebsd-x64"): "Run admission jail inside FreeBSD VM",
    ("admission-sandbox.yml", "linux-arm64-jail"): "Run admission jail",
    ("admission-sandbox.yml", "linux-x64-jail"): "Run admission jail",
    ("admission-sandbox.yml", "macos-arm64-jail"): "Run admission jail",
    ("ci.yml", "android-shell-build"): "Assemble the generated Android shells",
    ("ci.yml", "asan"): "ASAN shard ${{ matrix.shard }}/6 (build-std, instrumented std)",
    ("ci.yml", "browser-e2e"): "Run Playwright specs (geo + clipboard, layout fill, focus across patch, csp styles, install offer)",
    ("ci.yml", "build-tools"): "Build ipe and the doc/golden regenerator binaries",
    ("ci.yml", "doc-examples-run"): "Build and run every annotated doc-string example",
    ("ci.yml", "e2e"): "E2E shard ${{ matrix.shard }} (THE SEAL — build+run emitted Rust)",
    ("ci.yml", "linux-arm64-tier2"): "audit_native fail-closed refuse-to-certify on aarch64",
    ("ci.yml", "linux-x64-tier2"): "audit_native E2E through the real Linux jail",
    ("ci.yml", "release-targets-run"): "Check ipe + ipe-ffi-inspector",
    ("ci.yml", "seal-modset-vendored"): "Run seal_modset under the vendored emit model",
    ("ci.yml", "seal-slice-cover"): "Prove the e2e shards partition the archived test set",
    ("ci.yml", "seal-smoke-run"): "Emit + build + run (examples/shapes/non-tea/hello-world)",
    ("ci.yml", "shapes-examples"): "Check + emit + build every first-party shape",
    ("ci.yml", "test-run"): (
        'cargo nextest run --archive-file nextest.tar.zst --workspace-remap . --partition "count:$SHARD/4" --profile ci'
    ),
    ("ci.yml", "tsan"): "TSAN (build-std, concurrency-bearing crates)",
    ("ci.yml", "wasi-confinement-macos"): "Run the WASI preopen confinement tests on macOS",
    ("ci.yml", "windows-check"): "cargo check --locked -p ipe -p ipe_fs_open -p ipe_sandbox --all-targets",
    ("ci.yml", "windows-test"): "Test the transfer containment and linkable build directory on Windows",
    ("playground.yml", "build"): "Build ipe-wasm (wasm32-unknown-unknown)",
    ("playground.yml", "playground-jail-run"): "Run jail-runner tests (unit + sandbox security proofs)",
    ("static.yml", "linux-cfree-gate"): "C-free refusal gates",
    ("static.yml", "linux-static-x64"): "cargo audit (emitted lockfile)",
    ("toolchain-emit.yml", "toolchain-emit"): "Emit and build the default app on ${{ matrix.channel }}, warnings denied",
    ("trust-root-diff.yml", "trust-root-diff"): "Judge the PR against the trusted CODEOWNERS",
}


# Required jobs that report green without running their decider, each with
# the reason; exempt from the step-guard and decider rules (never from the
# job-guard rule). A row whose job is not required, or that would pass
# without the exemption, is refused as stale.
KNOWN_SKIP_AS_PASS: dict[tuple[str, str], str] = {
    ("admission-sandbox.yml", "windows-x64"): (
        "GitHub-hosted windows-2022 runners provide no Windows-container Docker daemon, so the jail steps "
        "run only under `steps.winctr.outputs.available == 'true'` (issue #186)"
    ),
}


# The env a step running a mirrored command reads, merged over workflow, job
# and step `env:`: key -> the exact values admitted. Any other key (a
# `CARGO_ALIAS_CLIPPY: check` turns `cargo clippy` into `cargo check`), or
# another value (`RUSTFLAGS: --cap-lints=allow`), runs a command its `local:`
# twin does not; a row no such step reads is refused as stale.
MIRRORED_STEP_ENV: dict[str, frozenset[str]] = {
    "CARGO_INCREMENTAL": frozenset({"0"}),
    "CARGO_TERM_COLOR": frozenset({"always"}),
    "IPE_BIN": frozenset({"${{ runner.temp }}/ipe-release/ipe"}),
    "IPE_E2E": frozenset({"1"}),
    "IPE_ORACLE_SHARED_TARGET": frozenset({"${{ github.workspace }}/.cache/oracle-shared-target"}),
    "IPE_RUNTIME_DIR": frozenset({"${{ github.workspace }}/src/runtime/rust/src"}),
    "RUSTFLAGS": frozenset({"-C link-arg=-fuse-ld=mold"}),
}
# Runner labels whose default shell (no `shell:` anywhere) is `bash -e`, which
# stops a script at its first failed command; pwsh reports only the last one.
BASH_DEFAULT_RUNNER_PREFIXES = ("ubuntu-", "macos-")


def _step_key(st: Step) -> str:
    """How `INLINE_DECIDERS` names a step: its `name:`, else its whole
    trimmed `run:` text."""
    return st.name if st.name is not None else shell_lex.trim(st.run or "")


def required_jobs(wfs: WorkflowSet, entries: list[ManifestEntry]) -> tuple[set[tuple[str, str]], set[tuple[str, str]]]:
    """(`reporting`, `held`): the (workflow, job) pairs that report a
    required context — its producers, and the jobs its entry aggregates —
    and those plus their transitive `needs` closure."""
    producing = _producing_jobs(wfs)
    reporting: set[tuple[str, str]] = set()
    for e in entries:
        if e.disposition not in REQUIRED_DISPOSITIONS:
            continue
        for wf, wj in producing.get(e.context, []):
            reporting.add((wf.fname, wj.job_id))
        if e.producer is not None and wfs.get(e.producer) is not None:
            reporting.update((e.producer, a) for a in e.aggregates if wfs.get(e.producer).job(a) is not None)
    held = set(reporting)
    pending = list(reporting)
    while pending:
        fname, jid = pending.pop()
        wj = wfs.get(fname).job(jid)
        for n in wj.needs if wj is not None else ():
            if (fname, n) not in held:
                held.add((fname, n))
                pending.append((fname, n))
    return reporting, held


def _changes_outputs(wf: Workflow) -> frozenset[str]:
    changes = wf.job(CLASSIFIER_JOB)
    outputs = changes.raw.get("outputs") if changes is not None else None
    return frozenset(str(k) for k in outputs) if isinstance(outputs, dict) else frozenset()


def _mirrored_commands(wf: Workflow, wj: WorkflowJob, entries: list[ManifestEntry], locals_: dict) -> set[tuple[Argv, str]]:
    """The (argv, cwd) pairs a manifest `local:` block mirrors exactly (no
    `differs:`) for an entry this job reports."""
    import local_gate  # noqa: PLC0415  # sibling module; sys.path holds this dir

    out: set[tuple[Argv, str]] = set()
    for e in entries:
        if e.producer != wf.fname or not (e.context in wj.contexts or wj.job_id in e.aggregates):
            continue
        disp = locals_.get(e.context)
        if isinstance(disp, local_gate.RunLocal):
            out.update((local_gate.ci_argv(c), c.cwd) for c in disp.commands if c.differs is None)
    return out


def _step_ci_lines(wf: Workflow, wj: WorkflowJob, st: Step) -> list:
    """The command lines of `st` as `local_gate.ci_lines` reads them (no
    second mirror grammar), with the job's and workflow's env and defaults."""
    import local_gate  # noqa: PLC0415

    job = {k: v for k, v in wj.raw.items() if k != "steps"}
    doc = {k: wf.doc[k] for k in ("env", "defaults") if k in wf.doc}
    doc["jobs"] = {wj.job_id: {**job, "steps": [st.raw]}}
    return local_gate.ci_lines(doc, wj.job_id, [])


def _mirror_argv(argv: tuple[str, ...]) -> tuple[str, ...]:
    """`argv` without the flags CI adds for its runner (`CI_ONLY_FLAGS`)."""
    import local_gate  # noqa: PLC0415

    return tuple(t for t in argv if t not in local_gate.CI_ONLY_FLAGS)


def _step_cwd(wf: Workflow, wj: WorkflowJob, st: Step) -> str:
    """The working directory `local_gate.ci_lines` gives `st`'s lines."""
    import local_gate  # noqa: PLC0415

    default = local_gate._default_working_directory(wj.raw) or local_gate._default_working_directory(wf.doc) or "."
    return os.path.normpath(str(st.raw.get("working-directory", default)))


def _is_mirrored(wf: Workflow, wj: WorkflowJob, st: Step, mirrored: set[tuple[Argv, str]]) -> bool:
    """Whether `st` runs a command a `local:` block mirrors, as the mirror
    reads its lines or as bash reads its commands (`cmd || true` is one
    line to the mirror, and holds the mirrored command to bash)."""
    import local_gate  # noqa: PLC0415

    if not mirrored or st.run is None or st.uses is not None:
        return False
    if any((_mirror_argv(ln.argv), ln.cwd) in mirrored for ln in _step_ci_lines(wf, wj, st)):
        return True
    cwd = _step_cwd(wf, wj, st)
    cmds = shell_lex.split_commands(local_gate.canon_expr(st.run))
    return any((_mirror_argv(tuple(c.words)), cwd) in mirrored for c in cmds)


def _run_shell(wf: Workflow, wj: WorkflowJob, st: Step) -> str | None:
    """The `shell:` a `run:` step runs under: its own, else the job's, else
    the workflow's `defaults.run.shell` (check 7 admits only bare names)."""
    if "shell" in st.raw:
        return str(st.raw["shell"])
    for doc in (wj.raw, wf.doc):
        defaults = doc.get("defaults")
        run = defaults.get("run") if isinstance(defaults, dict) else None
        if isinstance(run, dict) and "shell" in run:
            return str(run["shell"])
    return None


def _mirrored_step_flaw(
    wf: Workflow, wj: WorkflowJob, st: Step, mirrored: set[tuple[Argv, str]],
    env_rows: dict[str, frozenset[str]], used_env: set[tuple[str, str]],
) -> str | None:
    """Why `st`, a step running a mirrored command, could exit 0 after that
    command failed, or run it other than its `local:` twin does; None when
    sound. Sound means: no `continue-on-error:`; the commands bash reads in
    the script are the lines the mirror reads, word for word and in order (a
    comment ending in a backslash, a quote across lines, `||`, `;`, `&`, a
    pipe, a redirection or a subshell each split the two readings apart),
    and each is mirrored, so no `set +e`, `trap` or `exit` line runs; a
    script of several commands runs under a shell that stops at the first
    failure; and every env key it reads holds a `MIRRORED_STEP_ENV` value."""
    import local_gate  # noqa: PLC0415

    if "continue-on-error" in st.raw:
        return "carries `continue-on-error:`, so a failed mirrored command reports as passing"
    text = local_gate.canon_expr(st.run or "")
    for line in local_gate._logical_lines(text):
        try:
            shlex.split(line, comments=True)
        except ValueError:
            return f"has the line {line.strip()!r}, which the mirror cannot split into words"
    lines = _step_ci_lines(wf, wj, st)
    cmds = shell_lex.split_commands(text)
    if any(c.writes or c.heredoc or c.herestring or c.pipe_source is not None or c.subshell for c in cmds):
        return "redirects, pipes or nests a command, so the step's exit status need not be the mirrored command's"
    if [tuple(c.words) for c in cmds] != [ln.argv for ln in lines]:
        return (
            "is read by bash as other commands than the mirror reads (a separator, a comment continuation "
            "or a quote across lines)"
        )
    for ln in lines:
        if (_mirror_argv(ln.argv), ln.cwd) not in mirrored:
            return f"runs {shlex.join(ln.argv)!r} (cwd {ln.cwd!r}), which no `local:` block mirrors"
    if len(lines) > 1:
        shell = _run_shell(wf, wj, st)
        runs_on = wj.raw.get("runs-on")
        bash_default = shell is None and isinstance(runs_on, str) and runs_on.startswith(BASH_DEFAULT_RUNNER_PREFIXES)
        if shell != "bash" and not bash_default:
            return (
                f"runs {len(lines)} commands under shell {shell!r} on {runs_on!r}, which need not stop at the "
                "first failed one (only `bash`, or no `shell:` on an Ubuntu or macOS runner, does)"
            )
    env = {
        **local_gate._mapping(wf.doc.get("env")),
        **local_gate._mapping(wj.raw.get("env")),
        **local_gate._mapping(st.raw.get("env")),
    }
    for key, value in sorted(env.items()):
        admitted = {local_gate.canon_expr(v) for v in env_rows.get(key, frozenset())}
        if value not in admitted:
            return f"reads env {key}={value!r}, which no `MIRRORED_STEP_ENV` row admits"
        used_env.add((key, value))
    return None


class DeciderKind(enum.Enum):
    TOOL = "listed verdict tool"
    PHASE_VERDICT = "phase verdict"
    LOCAL_MIRRORED = "local-mirrored command"
    CLASSIFIER = "classifier of the `changes` job"


def _decider_kind(
    wf: Workflow, wj: WorkflowJob, st: Step, mirrored: set[tuple[Argv, str]],
    env_rows: dict[str, frozenset[str]] | None = None,
) -> DeciderKind | None:
    """What makes `st` a decider of its job, if anything. A step carrying
    `continue-on-error:` decides nothing, save the `changes` job's advisory
    classifier, whose crash leaves its outputs unset (every consumer then
    runs everything); a mirrored step decides only when `_mirrored_step_flaw`
    finds none."""
    if st.uses == PHASE_VERDICT_ACTION:
        return DeciderKind.PHASE_VERDICT if "continue-on-error" not in st.raw else None
    call = tool_call(st.run) if st.run is not None and st.uses is None else None
    if call is not None:
        name = TREE_FILE_RE.fullmatch(call[1]).group(1)  # type: ignore[union-attr]
        role = tool_role(name, call[2])
        if role is ToolRole.VERDICT and "continue-on-error" not in st.raw:
            return DeciderKind.TOOL
        if role is ToolRole.ADVISORY and wj.job_id == CLASSIFIER_JOB and st.raw.get("continue-on-error", True) is True:
            return DeciderKind.CLASSIFIER
        return None
    rows = MIRRORED_STEP_ENV if env_rows is None else env_rows
    if _is_mirrored(wf, wj, st, mirrored) and _mirrored_step_flaw(wf, wj, st, mirrored, rows, set()) is None:
        return DeciderKind.LOCAL_MIRRORED
    return None


def _inline_decider(st: Step, actions: dict[str, "ScriptAction"]) -> str | None:
    """Why `st` lacks an inline-script decider's shape, or None: a `run:`
    script, or a `SCRIPT_ACTIONS` action (exact pinned `uses:`) whose
    `with:` keys its row admits and whose `with.run` is a script; never
    with `continue-on-error:`."""
    if "continue-on-error" in st.raw:
        return "carries `continue-on-error:`"
    if st.uses is None:
        if st.run is None:
            return "runs no script"
        return None if shell_lex.split_commands(st.run) else "runs an empty script"
    row = actions.get(st.uses)
    if row is None:
        return f"runs the action {st.uses!r}, which no `SCRIPT_ACTIONS` row admits as a script runner"
    with_ = st.raw.get("with")
    if not isinstance(with_, dict) or not isinstance(with_.get("run"), str):
        return f"runs {st.uses!r} without a `with.run` script"
    extra = sorted(str(k) for k in with_ if k not in row.inputs)
    if extra:
        return f"passes {st.uses!r} the inputs {extra}, which its `SCRIPT_ACTIONS` row does not admit"
    if not shell_lex.split_commands(with_["run"]):
        return f"runs {st.uses!r} with an empty `with.run` script"
    return None


def check_required_guards(
    wfs: WorkflowSet,
    entries: list[ManifestEntry],
    raw_entries: list,
    errors: list[str],
    inline: dict[tuple[str, str], str] | None = None,
    known_skips: dict[tuple[str, str], str] | None = None,
    actions: dict[str, ScriptAction] | None = None,
    stale: bool = True,
    env_rows: dict[str, frozenset[str]] | None = None,
) -> None:
    """Check 1c (see the module docstring). `stale` off skips the unused
    `SCRIPT_ACTIONS` and `MIRRORED_STEP_ENV` row rules (a probe over one
    workflow)."""
    import local_gate  # noqa: PLC0415

    inline = INLINE_DECIDERS if inline is None else inline
    known_skips = KNOWN_SKIP_AS_PASS if known_skips is None else known_skips
    actions = SCRIPT_ACTIONS if actions is None else actions
    env_rows = MIRRORED_STEP_ENV if env_rows is None else env_rows
    used_env: set[tuple[str, str]] = set()
    locals_ = local_gate.parse_manifest_locals([e for e in raw_entries if isinstance(e, dict)], [])
    reporting, held = required_jobs(wfs, entries)

    def refuse(kind: ErrorKind, fname: str, path: str, detail: str) -> None:
        errors.append(ManifestError(kind, fname, path, detail).render())

    spec_decided: set[tuple[str, str]] = set()
    used_actions: set[str] = set()
    for fname, jid in sorted(held):
        wf = wfs.get(fname)
        wj = wf.job(jid) if wf is not None else None
        if wf is None or wj is None:
            continue
        jpath = f"job {jid!r}"
        guard = JobGuard.parse(wj.raw.get("if"), _changes_outputs(wf))
        if isinstance(guard, str):
            refuse(ErrorKind.JOB_GUARD_UNADMITTED, fname, jpath, f"{guard} — a skipped job reports as passing; refused")
        elif guard.kind is JobGuardKind.PHASE and CLASSIFIER_JOB not in wj.needs:
            refuse(ErrorKind.JOB_GUARD_UNADMITTED, fname, jpath, f"reads `{CLASSIFIER_JOB}` outputs but does not need it; refused")
        elif guard.kind is JobGuardKind.ALWAYS and not _is_phase_verdict(wj):
            refuse(
                ErrorKind.JOB_GUARD_UNADMITTED, fname, jpath,
                "runs under `always()` but is no phase verdict (a `uses: "
                f"{PHASE_VERDICT_ACTION}` step whose `results` names every need in order); refused",
            )
        if "continue-on-error" in wj.raw:
            refuse(
                ErrorKind.JOB_MASKED, fname, jpath,
                f"carries a job-level `continue-on-error: {wj.raw['continue-on-error']!r}` — a failed run of a "
                "required job (or of a job one transitively needs) then reports as passing; refused",
            )
        if (fname, jid) in known_skips:
            continue
        steps = _typed_steps(wj.raw, f"{fname}: {jpath}", [])
        guards: list[StepGuard | None] = []
        for i, st in enumerate(steps):
            spath = f"{jpath} step {i + 1} ({st.label!r})"
            g = StepGuard.parse(st.raw.get("if"))
            if isinstance(g, str):
                refuse(ErrorKind.STEP_GUARD_UNADMITTED, fname, spath, f"{g} — a skipped step reports as passing; refused")
                guards.append(None)
                continue
            why = _step_guard_context(g, wj, st, steps[:i])
            if why is not None:
                refuse(ErrorKind.STEP_GUARD_UNADMITTED, fname, spath, f"{why}; refused")
                guards.append(None)
                continue
            guards.append(g)
        run_scopes = {
            (g.ref, g.scope) for g in guards
            if g is not None and (g.kind is StepGuardKind.CLASSIFIER_RUN or (g.kind is StepGuardKind.MAIN_SAVE and g.scope))
        }
        noop_scopes = {(g.ref, g.scope) for g in guards if g is not None and g.kind is StepGuardKind.CLASSIFIER_NOOP}
        for ref, scope in sorted(run_scopes ^ noop_scopes):
            refuse(
                ErrorKind.CLASSIFIER_UNPAIRED, fname, jpath,
                f"guards steps on `steps.{ref}.outputs.{scope}` without both the `!= 'false'` run form and the "
                "`== 'false'` no-op form; refused",
            )
        if (fname, jid) not in reporting:
            continue
        mirrored = _mirrored_commands(wf, wj, entries, locals_)
        for i, st in enumerate(steps):
            if not _is_mirrored(wf, wj, st, mirrored):
                continue
            flaw = _mirrored_step_flaw(wf, wj, st, mirrored, env_rows, used_env)
            if flaw is not None:
                refuse(
                    ErrorKind.MIRRORED_STEP_UNADMITTED, fname, f"{jpath} step {i + 1} ({st.label!r})",
                    f"runs a command a `local:` block mirrors but {flaw}; refused",
                )
        decided = False
        for st, g in zip(steps, guards):
            if g is None or g.kind not in DECIDER_GUARDS:
                continue
            if _decider_kind(wf, wj, st, mirrored, env_rows) is not None:
                decided = True
                spec_decided.add((fname, jid))
                break
        key = inline.get((fname, jid))
        if not decided and key is not None:
            hits = [(st, g) for st, g in zip(steps, guards) if _step_key(st) == key]
            if len(hits) > 1:
                refuse(
                    ErrorKind.DECIDER_ROW_AMBIGUOUS, fname, jpath,
                    f"has {len(hits)} steps named {key!r}, the step its `INLINE_DECIDERS` row names; a row binds "
                    "exactly one step, refused",
                )
            elif hits:
                st, g = hits[0]
                bad = _inline_decider(st, actions)
                if bad is not None:
                    refuse(
                        ErrorKind.INLINE_DECIDER_UNADMITTED, fname, jpath,
                        f"its `INLINE_DECIDERS` step {key!r} {bad}; refused",
                    )
                elif g is not None and g.kind in DECIDER_GUARDS:
                    decided = True
                    used_actions.add(st.uses or "")
        if not decided:
            refuse(
                ErrorKind.NO_DECIDER, fname, jpath,
                "reports a required context but holds no decider (a listed verdict tool, the phase verdict, a "
                "command a `local:` block mirrors, or its `INLINE_DECIDERS` script step) under an unconditional, "
                "release-only-run or classifier-run guard — its context could read green with nothing run; refused",
            )
    for (fname, jid), key in sorted(inline.items()):
        if (fname, jid) not in reporting:
            refuse(ErrorKind.DECIDER_ROW_STALE, fname, f"job {jid!r}", "has an `INLINE_DECIDERS` row but reports no required context; remove the row")
        elif (fname, jid) in spec_decided:
            refuse(ErrorKind.DECIDER_ROW_STALE, fname, f"job {jid!r}", "has an `INLINE_DECIDERS` row but already holds a tool, phase-verdict or local-mirrored decider; remove the row")
        else:
            wj = wfs.get(fname).job(jid)
            if wj is not None and not any(_step_key(st) == key for st in _typed_steps(wj.raw, "", [])):
                refuse(ErrorKind.DECIDER_ROW_STALE, fname, f"job {jid!r}", f"has no step {key!r}, the step its `INLINE_DECIDERS` row names; refused")
    for uses, row in sorted(actions.items()):
        if not PINNED_REMOTE_USES_RE.match(uses):
            refuse(ErrorKind.SCRIPT_ACTION_ROW_INVALID, "verify-manifest.py", "SCRIPT_ACTIONS", f"{uses!r} is not pinned to a commit; refused")
        elif not row.why.strip():
            refuse(ErrorKind.SCRIPT_ACTION_ROW_INVALID, "verify-manifest.py", "SCRIPT_ACTIONS", f"{uses!r} names no reason its source fails on a failed script; refused")
        elif stale and uses not in used_actions:
            refuse(ErrorKind.SCRIPT_ACTION_ROW_INVALID, "verify-manifest.py", "SCRIPT_ACTIONS", f"{uses!r} is run by no inline decider; remove the row")
    for key, values in sorted(env_rows.items()):
        for value in sorted(values):
            if stale and (key, local_gate.canon_expr(value)) not in used_env:
                refuse(
                    ErrorKind.MIRRORED_ENV_ROW_STALE, "verify-manifest.py", "MIRRORED_STEP_ENV",
                    f"{key}={value!r} is read by no mirrored step; remove the value",
                )
    for (fname, jid) in sorted(known_skips):
        if (fname, jid) not in held:
            refuse(ErrorKind.KNOWN_SKIP_ROW_STALE, fname, f"job {jid!r}", "has a `KNOWN_SKIP_AS_PASS` row but is no required job; remove the row")
            continue
        probe: list[str] = []
        rest = {k: v for k, v in known_skips.items() if k != (fname, jid)}
        own = {k: v for k, v in inline.items() if k[0] == fname}
        check_required_guards(
            _only_workflow(wfs, fname), entries, raw_entries, probe, own, rest, actions, stale=False, env_rows=env_rows
        )
        if not any(f"[{ErrorKind.STEP_GUARD_UNADMITTED.name}]" in p or f"[{ErrorKind.NO_DECIDER.name}]" in p for p in probe):
            refuse(ErrorKind.KNOWN_SKIP_ROW_STALE, fname, f"job {jid!r}", "has a `KNOWN_SKIP_AS_PASS` row but passes without it; remove the row")


def _only_workflow(wfs: WorkflowSet, fname: str) -> WorkflowSet:
    """`wfs` with the workflow `fname` alone (the stale-row probe of
    `KNOWN_SKIP_AS_PASS` asks only about the jobs of the row's workflow)."""
    return WorkflowSet(wfs.root, tuple(w for w in wfs.workflows if w.fname == fname), ())


def _is_phase_verdict(wj: WorkflowJob) -> bool:
    """Whether `wj` runs the phase-verdict action over exactly its needs, in
    order (check 11 pins the rest of its shape)."""
    want = " ".join(f"{n}=${{{{ needs.{n}.result }}}}" for n in wj.needs)
    for st in _typed_steps(wj.raw, "", []):
        with_ = st.raw.get("with")
        if st.uses == PHASE_VERDICT_ACTION and isinstance(with_, dict) and with_.get("results") == want:
            return True
    return False


def _step_guard_context(g: StepGuard, wj: WorkflowJob, st: Step, earlier: list[Step]) -> str | None:
    """Why a parsed step guard does not fit where it stands, or None."""
    if g.kind is StepGuardKind.MAIN_SAVE:
        row = cache_keys.cache_writer(st.uses)
        if not isinstance(row, cache_keys.CacheWriter) or not row.main_if:
            return "skips the step off `main`, which is admitted only on a step that saves a cache"
        if g.hit is not None and not any(
            e.raw.get("id") == g.hit and uses_action(e.uses, "actions/cache") for e in earlier
        ):
            return f"reads `steps.{g.hit}.outputs.cache-hit`, but no earlier step {g.hit!r} runs `actions/cache`"
        if g.ref is None:
            return None
    if g.kind in (StepGuardKind.RELEASE_ONLY_RUN, StepGuardKind.RELEASE_ONLY_NOOP) and CLASSIFIER_JOB not in wj.needs:
        return f"reads `{CLASSIFIER_JOB}` outputs but the job does not need it"
    if g.kind is StepGuardKind.PREP_SUCCEEDED and g.ref not in wj.needs:
        return f"reads `needs.{g.ref}.result` but the job does not need {g.ref!r}"
    if g.kind in (StepGuardKind.CLASSIFIER_RUN, StepGuardKind.CLASSIFIER_NOOP, StepGuardKind.MAIN_SAVE):
        flag = "--" + str(g.scope).replace("_", "-")
        for st in earlier:
            if st.raw.get("id") != g.ref:
                continue
            call = tool_call(st.run) if st.run is not None and st.uses is None else None
            if call is not None and call[1].endswith("/change_class.py") and flag in call[2]:
                return None
            break
        return f"reads `steps.{g.ref}.outputs.{g.scope}`, but no earlier step {g.ref!r} runs `change_class.py {flag}`"
    return None


def _run(model: Model) -> list[str]:
    """Check 1c: every required job's guards are closed and it holds a decider."""
    errors: list[str] = []
    check_required_guards(model.workflows, model.typed_entries, model.entries, errors)
    return errors


CHECKS = (
    Check('1c', "every required job's guards are closed and it holds a decider", _run),
)
