"""Helpers more than one check reads. Each lives here, never in a check module, so no check reaches another check's private helpers."""

from __future__ import annotations

import dataclasses
import enum
import glob
import json
import os
import posixpath
import re
import shlex
import subprocess
import yaml
from dataclasses import dataclass
try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11; CI runs 3.11+
    import tomli as tomllib  # type: ignore[no-redef]

import action_metadata  # proven declared inputs of every pinned action, check 24
import cache_keys  # the cache-writer table and key grammar, checks 6 and 24, shared with cache_budget
import cargo_invocation  # the one cargo-invocation reader, checks 15 and 16
import check_required_set  # owns the admin-read environment's name
import generate_wiring  # the generated CI wiring: test watchers, verdicts, counts (checks 5, 11, 34)
import gha_expr  # the one GitHub Actions expression parser
import shell_lex  # the one quote-removing shell lexer
import strict_yaml  # the shared strict loader, SSOT for every YAML load below

from .model import (
    REPO_ROOT,
    STRING_SCALAR_DEPTH_LIMIT,
    Workflow,
    WorkflowJob,
    WorkflowSet,
    _shell_texts,
)


# Both extensions: a workflow (or, for check 6, a local composite action) is a
# workflow whichever suffix its YAML uses — a `*.yml`-only glob silently drops
# a `*.yaml` file from every check below it feeds.
WORKFLOW_GLOBS = (
    os.path.join(REPO_ROOT, "workflows", "*.yml"),
    os.path.join(REPO_ROOT, "workflows", "*.yaml"),
)
# Check 10: the fast deterministic gates every heavy test shard waits on, and
# the shard jobs the heavy-shard derivation must find.
FAST_GATE_WORKFLOW = "ci.yml"
# Merge-group fail-fast: `deterministic-checks.json`'s `test_watchers` lists
# the heavy tests-phase producers (ci.yml job ids). Each gets exactly one
# watcher job, `TEST_WATCHER_PREFIX + <id>`, whose whole shape
# `generate_wiring.watcher_job` writes: it starts only on a red need of a
# merge-group run and cancels only when `rerun_policy.py --proven-test-red`
# proves a failed leg of its producer is a test red.
TEST_WATCHERS_KEY = "test_watchers"
TEST_WATCHER_WORKFLOW = generate_wiring.WATCHER_WORKFLOW
TEST_WATCHER_PREFIX = generate_wiring.WATCHER_PREFIX
MERGE_GROUP_OUTPUT = "merge_group"
TEST_WATCHER_IF = f"failure() && needs.changes.outputs.{MERGE_GROUP_OUTPUT} == 'true'"

# The ref every cache-writing step saves from (SSOT: `cache_keys`).
DEFAULT_BRANCH_REF = cache_keys.DEFAULT_BRANCH_REF
# `owner/repo` of a remote `uses:` — the repo segment ends at `@` (a ref) or
# `/` (a subpath), so `owner/repo/sub@ref` names the same action as
# `owner/repo@ref`.
USES_REPO_RE = re.compile(r"([^/@]+/[^/@]+)(?=[/@])")


def uses_action(uses: object, owner_repo: str) -> bool:
    """Whether a `uses:` value runs the remote action `owner_repo`, at any ref
    or subpath. GitHub reads owner and repo case-insensitively, so
    `Actions/Checkout@v4` is `actions/checkout`: every recogniser of a remote
    action goes through this one comparison."""
    if not isinstance(uses, str):
        return False
    m = USES_REPO_RE.match(uses.casefold())
    return m is not None and m[1] == owner_repo.casefold()
# Check 7 — a third-party input is identified by content, never by a movable
# name: an action by its full commit SHA (a tag or branch can be re-pointed
# upstream), a docker image by its sha256 digest.
PINNED_REMOTE_USES_RE = action_metadata.PINNED_REMOTE_USES_RE

# Bound on local-action nesting (a composite whose steps use another local
# action); a chain deeper than this is refused, never assumed closed.
LOCAL_ACTION_DEPTH_LIMIT = 4


def load_deterministic_checks(
    errors: list[str], root: str = REPO_ROOT
) -> list[tuple[str, str]] | None:
    """Parse `ci/deterministic-checks.json` into (context, step) pairs, or
    record why it is malformed.  Strict: the shell consumers match these
    strings byte-exactly, so anything a consumer could misread is rejected.
    """
    where = os.path.join(root, "ci", "deterministic-checks.json")
    try:
        with open(where) as f:
            doc = json.load(f)
    except (OSError, ValueError) as e:
        errors.append(f"cannot read {where}: {e}")
        return None
    if not isinstance(doc, dict) or not {"about", "checks"} <= set(doc) <= {"about", "checks", TEST_WATCHERS_KEY}:
        errors.append(
            f"{where}: top level must be an object with the keys 'about' and 'checks' "
            f"and at most {TEST_WATCHERS_KEY!r}"
        )
        return None
    checks = doc["checks"]
    if not isinstance(checks, list) or not checks:
        errors.append(f"{where}: 'checks' must be a non-empty list")
        return None
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for i, entry in enumerate(checks):
        if not isinstance(entry, dict) or set(entry) != {"context", "step"}:
            errors.append(f"{where}: checks[{i}] must be an object with exactly the keys 'context' and 'step'")
            continue
        ctx, step = entry["context"], entry["step"]
        bad = False
        for key, val in (("context", ctx), ("step", step)):
            if not isinstance(val, str) or not val or val != val.strip() or "\n" in val:
                errors.append(
                    f"{where}: checks[{i}].{key} = {val!r} must be a non-empty "
                    "single-line string with no leading/trailing whitespace"
                )
                bad = True
        if bad:
            continue
        if ctx in seen:
            errors.append(f"{where}: context {ctx!r} is listed more than once")
            continue
        seen.add(ctx)
        pairs.append((ctx, step))
    return pairs


def load_test_watchers(errors: list[str], root: str = REPO_ROOT) -> list[str] | None:
    """`deterministic-checks.json`'s `test_watchers`: the ci.yml job ids each
    owning one merge-group test watcher, or None (with the reason recorded)
    when the file or the list is malformed. An absent key is no watchers: no
    run is ever cancelled, the conservative outcome."""
    if load_deterministic_checks(errors, root) is None:
        return None
    where = os.path.join(root, "ci", "deterministic-checks.json")
    with open(where) as f:
        doc = json.load(f)
    if TEST_WATCHERS_KEY not in doc:
        return []
    ids = doc[TEST_WATCHERS_KEY]
    if not isinstance(ids, list) or not ids:
        errors.append(f"{where}: {TEST_WATCHERS_KEY!r} must be a non-empty list of ci.yml job ids")
        return None
    out: list[str] = []
    for i, jid in enumerate(ids):
        if not isinstance(jid, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]*", jid):
            errors.append(f"{where}: {TEST_WATCHERS_KEY}[{i}] = {jid!r} is not a job id")
            return None
        if jid in out:
            errors.append(f"{where}: {TEST_WATCHERS_KEY} lists {jid!r} more than once")
            return None
        out.append(jid)
    return out


def is_test_watcher(fname: str, wj: WorkflowJob) -> bool:
    """Whether a job carries the test-watcher id and the exact merge-group-only
    `if:`. Checks 8 and 11 admit exactly this shape; `check_test_watchers`
    holds every such job to the generated set and its whole pinned shape."""
    return (
        fname == TEST_WATCHER_WORKFLOW
        and wj.job_id.startswith(TEST_WATCHER_PREFIX)
        and wj.raw.get("if") == TEST_WATCHER_IF
    )


def _refuse_shape(loc: str, what: str, expected: str, got: object, errors: list[str]) -> None:
    errors.append(
        f"{loc}: {what} is not {expected} (got {type(got).__name__}: {got!r}) — "
        "cannot be audited; refused fail-closed"
    )


@dataclass(frozen=True)
class Step:
    """One workflow (or composite action) step, typed just enough for the
    step checks: `uses:`/`name:`/`run:`/`shell:` are read nowhere
    else in this module via raw `.get()`.
    """

    raw: dict

    def _str(self, key: str) -> str | None:
        v = self.raw.get(key)
        return v if isinstance(v, str) else None

    @property
    def name(self) -> str | None:
        return self._str("name")

    @property
    def uses(self) -> str | None:
        return self._str("uses")

    @property
    def run(self) -> str | None:
        return self._str("run")

    @property
    def shell(self) -> str | None:
        return self._str("shell")

    @property
    def label(self) -> str:
        return self.name or self.uses or "<unnamed>"


def _typed_steps(container: dict, loc: str, errors: list[str]) -> list[Step]:
    """`steps:` of a job or composite `runs:` as typed steps. Absent is empty;
    present but not a list, or an entry that is not a mapping, is refused —
    an unreadable step cannot be audited."""
    if "steps" not in container:
        return []
    raw = container["steps"]
    if not isinstance(raw, list):
        _refuse_shape(loc, "steps:", "a list", raw, errors)
        return []
    out: list[Step] = []
    for i, st in enumerate(raw):
        if isinstance(st, dict):
            out.append(Step(st))
        else:
            _refuse_shape(loc, f"steps[{i}]", "a mapping", st, errors)
    return out
# The phase classifier job a verdict needs without reporting it.
CLASSIFIER_JOB = "changes"


def _producing_jobs(wfs: WorkflowSet) -> dict[str, list[tuple[Workflow, WorkflowJob]]]:
    """Every produced context -> its producing (workflow, job) pairs, over
    every workflow, plumbing included."""
    out: dict[str, list[tuple[Workflow, WorkflowJob]]] = {}
    for wf in wfs.workflows:
        for wj in wf.jobs:
            for ctx in wj.contexts:
                out.setdefault(ctx, []).append((wf, wj))
    return out


def _one_condition(raw: object) -> gha_expr.Expr | str:
    """An `if:` value as exactly one expression covering the whole text,
    whitespace included, or why it is not one (any text beside a `${{ }}`,
    a blank too, makes a format string, which is always truthy)."""
    if not isinstance(raw, str):
        return f"is not a string ({type(raw).__name__}: {raw!r})"
    text = raw
    parsed = gha_expr.parse_condition(text)
    if isinstance(parsed, gha_expr.Refusal):
        return f"is outside the expression grammar ({parsed.why})"
    if len(parsed.exprs) != 1 or parsed.spans[0] != (0, len(text)):
        return "is not one expression covering the whole value"
    return parsed.exprs[0]


def _render(e: gha_expr.Expr) -> str:
    """`e` written back as an expression (for refusal text only)."""
    if isinstance(e, gha_expr.Literal):
        return repr(e.value) if e.is_string else str(e.value).lower()
    if isinstance(e, gha_expr.ContextRef):
        return ".".join([e.ctx, *(s.name if isinstance(s, gha_expr.Prop) else "[…]" for s in e.path)])
    if isinstance(e, gha_expr.Call):
        return f"{e.name}({', '.join(_render(a) for a in e.args)})"
    if isinstance(e, gha_expr.Unary):
        return f"{e.op}{_render(e.operand)}"
    if isinstance(e, gha_expr.Binary):
        return f"({_render(e.left)} {e.op} {_render(e.right)})"
    return "<expression>"


def _flatten(e: gha_expr.Expr, op: str) -> list[gha_expr.Expr]:
    """The operands of a chain of `op` (`a op b op c`, any grouping)."""
    if isinstance(e, gha_expr.Binary) and e.op == op:
        return [*_flatten(e.left, op), *_flatten(e.right, op)]
    return [e]


def _ref_compare(e: gha_expr.Expr, op: str, literal: str) -> tuple[str, ...] | None:
    """The dotted path of `<context>.<prop>... <op> '<literal>'` — a plain
    context reference on the left, the string literal on the right — or
    None for any other shape."""
    if not (
        isinstance(e, gha_expr.Binary)
        and e.op == op
        and isinstance(e.left, gha_expr.ContextRef)
        and isinstance(e.right, gha_expr.Literal)
        and e.right.is_string
        and e.right.value == literal
        and all(isinstance(s, gha_expr.Prop) for s in e.left.path)
    ):
        return None
    return (e.left.ctx, *(s.name for s in e.left.path))  # type: ignore[union-attr]


def _changes_output_is_true(e: gha_expr.Expr) -> str | None:
    """`<out>` of `needs.changes.outputs.<out> == 'true'`, else None."""
    path = _ref_compare(e, "==", "true")
    if path is None or len(path) != 4 or path[:3] != ("needs", CLASSIFIER_JOB, "outputs"):
        return None
    return path[3]


class JobGuardKind(enum.Enum):
    UNCONDITIONAL = "unconditional"
    ALWAYS = "always"
    PHASE = "phase"
    PR_ONLY = "pr-only"


@dataclass(frozen=True)
class JobGuard:
    """A required job's `if:`, one of a closed set.

    `UNCONDITIONAL`: no `if:`. `ALWAYS`: exactly `always()`, only on a phase
    verdict (checked by `check_required_guards`). `PHASE`: exactly
    `needs.changes.outputs.<phase> == 'true'` conjoined with zero or more
    `needs.changes.outputs.<scope> == 'true'`, optionally disjoined as a
    whole with `needs.changes.outputs.release_only == 'true'`, every output
    one the workflow's `changes` job declares. `PR_ONLY`: exactly
    `github.event_name == 'pull_request'`. Anything else is refused.
    """

    kind: JobGuardKind
    phase: str | None = None
    scopes: tuple[str, ...] = ()
    release_only: bool = False

    @staticmethod
    def parse(raw: object, changes_outputs: frozenset[str]) -> JobGuard | str:
        """The guard of a job whose `if:` is `raw` (None when absent), or why
        it is none. `changes_outputs` are the declared outputs of the
        workflow's `changes` job (empty when it has none)."""
        if raw is None:
            return JobGuard(JobGuardKind.UNCONDITIONAL)
        e = _one_condition(raw)
        if isinstance(e, str):
            return f"`if:` {raw!r} {e}"
        if isinstance(e, gha_expr.Call) and e.name == "always" and not e.args:
            return JobGuard(JobGuardKind.ALWAYS)
        if _ref_compare(e, "==", "pull_request") == ("github", "event_name"):
            return JobGuard(JobGuardKind.PR_ONLY)
        disjuncts = _flatten(e, "||")
        release_only = False
        if len(disjuncts) == 2 and _changes_output_is_true(disjuncts[1]) == _RELEASE_ONLY_OUTPUT:
            release_only = True
        elif len(disjuncts) != 1:
            return f"`if:` {raw!r} is not one phase conjunction (plus at most the release-only disjunct)"
        names: list[str] = []
        for c in _flatten(disjuncts[0], "&&"):
            out = _changes_output_is_true(c)
            if out is None:
                return f"`if:` {raw!r} has the unadmitted conjunct `{_render(c)}`"
            names.append(out)
        missing = sorted({*names, *([_RELEASE_ONLY_OUTPUT] if release_only else [])} - changes_outputs)
        if missing:
            return f"`if:` {raw!r} reads `changes` output(s) {missing}, which no `changes` job of the workflow declares"
        phase, scopes = names[0], tuple(names[1:])
        if phase not in PHASE_EXCLUDES:
            return f"`if:` {raw!r} opens with `{phase}`, not a phase output {sorted(PHASE_EXCLUDES)}"
        bad = [s for s in scopes if s in PHASE_EXCLUDES or s == _RELEASE_ONLY_OUTPUT]
        if bad:
            return f"`if:` {raw!r} conjoins {bad} as scopes; a scope is a `changes` output that is neither a phase nor release_only"
        return JobGuard(JobGuardKind.PHASE, phase, scopes, release_only)
@dataclasses.dataclass(frozen=True)
class ScriptAction:
    """A third-party action an `INLINE_DECIDERS` step may run its script
    through: the exact `with:` inputs admitted (an input that can turn a
    failed script green, such as `debug-on-error`, is never one) and why the
    pinned source fails the step when the script exits non-zero."""

    inputs: frozenset[str]
    why: str


# The actions an inline decider may be (exact `uses:`, pinned to a commit).
# A row whose `uses:` is not pinned, whose `why` is empty, or that no
# inline decider runs is refused.
SCRIPT_ACTIONS: dict[str, ScriptAction] = {
    "vmactions/freebsd-vm@811efaaac0668df8bfb8308c3ec997b5ab50037b": ScriptAction(
        inputs=frozenset({"sync-time", "disable-cache", "prepare", "run"}),
        why=(
            "the pinned `index.js` runs `with.run` through `execSSH(runCmd, sshConfig)` with `ignoreReturn` "
            "false: a non-zero ssh exit throws, and `main` ends in `core.setFailed` plus `process.exit(1)`; "
            "only `debug-on-error: true` catches the throw, and that input is not admitted"
        ),
    ),
}
# The one `(workflow file, job id)` that may declare a job `environment:`
# holding a schedule-only secret, and the literal environment it declares.
# GitHub hands that environment's secrets only to runs of the refs its
# deployment-branch policy admits (`main`); this pairing is defence in depth.
ADMIN_ENVIRONMENT_JOBS: dict[tuple[str, str], str] = {
    ("ruleset-admin-read.yml", "ruleset-admin-read"): check_required_set.ADMIN_READ_ENVIRONMENT,
}
_PR_ONLY = "github.event_name == 'pull_request'"


def _top_level_conjuncts(cond: str) -> list[str] | None:
    """Split an `if:` expression on `&&` at parenthesis depth 0, outside string
    literals; whitespace-normalised conjuncts. None when the expression has a
    `||` anywhere, unbalanced parentheses, an unterminated string, or a
    `${{ }}` that does not wrap the whole condition (GitHub then evaluates the
    mix as a `format()` string, which is always truthy), since none of those
    can be proven to require its conjuncts."""
    expr = cond.strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2]
    if "${{" in expr or "}}" in expr:
        return None
    parts: list[str] = []
    depth = 0
    quote = False
    start = 0
    i = 0
    while i < len(expr):
        c = expr[i]
        if quote:
            if c == "'":
                if expr[i + 1 : i + 2] == "'":
                    i += 1
                else:
                    quote = False
        elif c == "'":
            quote = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return None
        elif expr.startswith("||", i):
            return None
        elif expr.startswith("&&", i) and depth == 0:
            parts.append(expr[start:i])
            start = i + 2
            i += 1
        i += 1
    if quote or depth != 0:
        return None
    parts.append(expr[start:])
    return [" ".join(p.split()) for p in parts]


_RELEASE_ONLY_OUTPUT = "release_only"


def _top_level_disjuncts(cond: str) -> list[str] | None:
    """Split an `if:` expression on `||` at parenthesis depth 0, outside string
    literals; whitespace-normalised disjuncts. None on unbalanced parentheses,
    an unterminated string, or a `${{ }}` that does not wrap the whole
    condition (see `_top_level_conjuncts`)."""
    expr = cond.strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2]
    if "${{" in expr or "}}" in expr:
        return None
    parts: list[str] = []
    depth = 0
    quote = False
    start = 0
    i = 0
    while i < len(expr):
        c = expr[i]
        if quote:
            if c == "'":
                if expr[i + 1 : i + 2] == "'":
                    i += 1
                else:
                    quote = False
        elif c == "'":
            quote = True
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return None
        elif expr.startswith("||", i) and depth == 0:
            parts.append(expr[start:i])
            start = i + 2
            i += 1
        i += 1
    if quote or depth != 0:
        return None
    parts.append(expr[start:])
    return [" ".join(p.split()) for p in parts]


# CI phases (CONTRIBUTING.md "CI phases"): the events each phase
# EXCLUDES. Every other trigger (including `workflow_dispatch` and `schedule`)
# runs every phase. The SSOT for the `changes` phase outputs and for the
# composite verdict's own event membership (pinned in tests).
PHASE_EXCLUDES: dict[str, tuple[str, ...]] = {
    "cheap": ("push",),
    "tests": ("pull_request", "push"),
    "post_merge": ("pull_request", "merge_group"),
}


def _phase_output(phase: str) -> str:
    excluded = " && ".join(f"github.event_name != '{e}'" for e in PHASE_EXCLUDES[phase])
    return "${{ " + excluded + " }}"


PHASE_OUTPUTS: dict[str, str] = {p: _phase_output(p) for p in PHASE_EXCLUDES}
PHASE_VERDICT_ACTION = "./.github/actions/phase-verdict"
_CHECKOUT_PIN = re.compile(r"actions/checkout@[0-9a-f]{40}")
_SCOPE_MARKER = re.compile(r"needs\.changes\.outputs\.([a-z_]+) == 'true'")


class _Unevaluable(Exception):
    pass


_LOCK_PACKAGE = re.compile(r"^\[\[package\]\]\s*$", re.M)


def _dependabot_doc(root: str) -> object:
    """`.github/dependabot.yml`, parsed: the one load checks 14 and 18 read.
    Raises `OSError`/`yaml.YAMLError` for the caller to refuse."""
    with open(os.path.join(root, "dependabot.yml"), encoding="utf-8") as f:
        return strict_yaml.safe_load(f)


def _load_toml(path: str) -> dict[str, object] | str:
    """`path` parsed as TOML, or the reason it cannot be."""
    try:
        with open(path, "rb") as f:
            return tomllib.load(f)
    except FileNotFoundError:
        return "is missing"
    except (OSError, tomllib.TOMLDecodeError) as e:
        return f"is unreadable ({e})"


TEST_CLAIMS = ("ci", "test-claims.yml")
# Check 9's release-only trivial-pass job: its `if:` carries the
# `RELEASE_ONLY_RUN` disjunct, its first step echoes the pass, and every other
# step carries exactly `RELEASE_ONLY_SKIP`. `release_only` is computed only on
# a pull request, so off one (the merge queue included) such a step runs.
RELEASE_ONLY_RUN = "needs.changes.outputs.release_only == 'true'"
RELEASE_ONLY_SKIP = "needs.changes.outputs.release_only != 'true'"
# The one step `if:` a claim step may carry: the release-only trivial pass.
_CLAIM_STEP_GUARDS = frozenset({RELEASE_ONLY_SKIP})


def release_only_skipped(job: object, step: object) -> bool:
    """Whether `step` is skipped only on a release-only PR run: its one
    masking key is `if:`, exactly `RELEASE_ONLY_SKIP`, and `job`'s `if:`
    carries `RELEASE_ONLY_RUN` as a top-level `||` disjunct."""
    if not isinstance(job, dict) or not isinstance(step, dict):
        return False
    if "continue-on-error" in step or step.get("if") != RELEASE_ONLY_SKIP:
        return False
    cond = job.get("if")
    disjuncts = _top_level_disjuncts(cond) if isinstance(cond, str) else None
    return disjuncts is not None and RELEASE_ONLY_RUN in disjuncts


def _read_action(path: str) -> object:
    """A local action's `action.yml`/`action.yaml`, parsed: the one load of an
    action file. Raises `OSError`/`yaml.YAMLError` for the caller to refuse."""
    with open(path, encoding="utf-8") as f:
        return strict_yaml.safe_load(f)


def _local_action_files(root: str) -> list[str]:
    """Every local composite action definition under `root`, both extensions."""
    return sorted(
        f for name in ("action.yml", "action.yaml") for f in glob.glob(os.path.join(root, "actions", "*", name))
    )


def _default_wd(container: dict) -> str | None:
    defaults = container.get("defaults")
    run = defaults.get("run") if isinstance(defaults, dict) else None
    wd = run.get("working-directory") if isinstance(run, dict) else None
    return wd if isinstance(wd, str) else None


def _steps_cargo(
    steps: object, repo: str, wd: str | None, depth: int = 0, unconditional: bool = False, job: object = None
) -> list[cargo_invocation.Found]:
    """Every cargo invocation `steps` run, each with its directory: every
    `run:` (here-document bodies included) from its `working-directory` (else
    `wd`), and the steps of each local composite action a step `uses`. With
    `unconditional`, a step (at any action depth) that has an `if:` or a
    masking `continue-on-error` is left out: it can be skipped or fail while
    its job succeeds. A step of `job` itself (not of an action) skipped only
    on a release-only PR run (`release_only_skipped`) stays in: off such a run
    it runs whenever the job does."""
    out: list[cargo_invocation.Found] = []
    for st in steps if isinstance(steps, list) else []:
        if not isinstance(st, dict):
            continue
        if unconditional and not (_unconditional_step(st) or (depth == 0 and release_only_skipped(job, st))):
            continue
        uses = st.get("uses")
        if isinstance(uses, str) and uses.startswith("./"):
            target = posixpath.normpath(uses.split("@", 1)[0])
            found = [os.path.join(repo, target, n) for n in ("action.yml", "action.yaml")]
            found = [f for f in found if os.path.isfile(f)]
            if depth >= LOCAL_ACTION_DEPTH_LIMIT or len(found) != 1:
                why = "nests local actions too deep" if found else "has no single action.yml/action.yaml"
                out.append(cargo_invocation.Found(uses, f"local action {uses!r} {why}", None))
                continue
            try:
                action = _read_action(found[0])
            except (OSError, yaml.YAMLError) as e:
                out.append(cargo_invocation.Found(uses, f"local action {uses!r} is unreadable: {e}", None))
                continue
            runs = action.get("runs") if isinstance(action, dict) else None
            if isinstance(runs, dict) and runs.get("using") == "composite":
                out.extend(_steps_cargo(runs.get("steps"), repo, None, depth + 1, unconditional))
            continue
        run = st.get("run")
        if not isinstance(run, str):
            continue
        step_wd = st.get("working-directory")
        where = step_wd if isinstance(step_wd, str) else wd
        cwd = "" if where is None else cargo_invocation.resolve("", where)
        for text in _shell_texts(run):
            out.extend(cargo_invocation.in_shell(text, cwd))
    return out


def _job_cargo(job: dict, repo: str, doc: object, unconditional: bool = False) -> list[cargo_invocation.Found]:
    """Every cargo invocation of `job` (see `_steps_cargo`); its default
    directory is the job's `defaults.run.working-directory`, else the
    workflow's."""
    wd = _default_wd(job)
    if wd is None and isinstance(doc, dict):
        wd = _default_wd(doc)
    return _steps_cargo(job.get("steps"), repo, wd, unconditional=unconditional, job=job)


def _workspace_layout(repo: str, tracked: list[str] | None) -> cargo_invocation.Layout | str:
    """The root workspace `Layout`, or why it cannot be read."""
    if tracked is None:
        tracked = _tracked_paths(repo)
        if tracked is None:
            return "`git ls-files` failed"
    top = _load_toml(os.path.join(repo, "Cargo.toml"))
    if isinstance(top, str):
        return f"root Cargo.toml {top}"
    return cargo_invocation.layout(top, tracked, lambda d: _ignored(repo, posixpath.join(d, "Cargo.toml")))


def _ignored(repo: str, path: str) -> bool:
    """`path` matches the checkout's ignore rules; False when git cannot say
    (so a directory is never taken for build output without proof)."""
    try:
        done = subprocess.run(
            ["git", "-C", repo, "check-ignore", "-q", "--no-index", "--", path], capture_output=True, timeout=60
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def _tracked_paths(repo: str) -> list[str] | None:
    try:
        out = subprocess.run(
            ["git", "-C", repo, "ls-files", "-z"], capture_output=True, check=True, timeout=60
        ).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def _parsed_expressions(text: str, bare_expression: bool) -> gha_expr.Template | gha_expr.Refusal:
    """Every expression in `text`; `bare_expression` marks an `if:` value."""
    return gha_expr.parse_condition(text) if bare_expression else gha_expr.parse_template(text)


def _string_scalars(node: object, loc: str, errors: list[str]) -> list[tuple[str, str, bool]]:
    """Every string key and value under `node`, as (label, text, is_if) triples.

    A key is scanned as written, `key:`, so a rule over `name:` sees it. The
    label names the path (`run:` for a top-level key, else `with.x`,
    `env.X`, `strategy.matrix.os[0]`); `is_if` marks an `if:` value, a bare
    expression. Nesting past `STRING_SCALAR_DEPTH_LIMIT` is refused.
    """
    out: list[tuple[str, str, bool]] = []
    stack: list[tuple[str, object, int, bool]] = [("", node, 0, False)]
    while stack:
        path, value, depth, is_if = stack.pop()
        if isinstance(value, str):
            out.append((path if "." in path or "[" in path else f"{path}:", value, is_if))
        elif isinstance(value, (dict, list)):
            if depth >= STRING_SCALAR_DEPTH_LIMIT:
                errors.append(
                    f"{loc} {path or 'document'} nests deeper than {STRING_SCALAR_DEPTH_LIMIT} — "
                    "its strings cannot all be scanned; refused"
                )
                continue
            items = (
                [(f"{path}.{k}" if path else str(k), k, v) for k, v in value.items()]
                if isinstance(value, dict)
                else [(f"{path}[{n}]", None, v) for n, v in enumerate(value)]
            )
            for child, key, v in reversed(items):
                if isinstance(key, str):
                    stack.append((child, f"{key}:", depth + 1, False))
                stack.append((child, v, depth + 1, key == "if"))
    return out
# The keys that can turn a red step or job green: a skipped step or job, and a
# failure-ignored one, both report success (GitHub counts a skipped required
# check as passing). On a setup step a skip or an ignored failure leaves the
# tool under the runner's own interpreter and packages, or over a partial
# checkout, a state the tool is not proven to fail red on. Every site that
# vouches for a verdict reads masking through this one set.
MASKING_KEYS = frozenset({"if", "continue-on-error"})


class ToolRole(enum.Enum):
    """What a tool's run means to the checks that read its job.

    VERDICT: its exit status is a check verdict. ADVISORY: its only effect is
    a step output that a crash leaves unset, read by every consumer as the
    conservative default (`release_only` unset runs every tier). OUTPUT: it
    publishes an SSOT to later steps of its own job, a terminal job no other
    job needs, so skipping the job only withholds an action (a cancel, a
    rerun) and never a verdict.
    """

    VERDICT = "verdict"
    ADVISORY = "advisory"
    OUTPUT = "output"


Argv = tuple[str, ...]
_V, _A, _O = ToolRole.VERDICT, ToolRole.ADVISORY, ToolRole.OUTPUT
_SELF_TEST = {("-v",): _V}
# Every `.github/ci` tool a workflow step invokes: its exact argv tuples, each
# with the role that invocation carries. A tool or argv outside this table is
# refused, never defaulted; a row no workflow step invokes is refused as stale.
# Library modules (imported, never run) are absent, so invoking one is refused.
TOOL_INVOCATIONS: dict[str, dict[Argv, ToolRole]] = {
    "prose_guard.py": {(): _V},
    "e2e_shard.py": {("--plan",): _V, ("--lint",): _V},
    "release_only.py": {(): _A},
    "change_class.py": {
        ("--code", "--emit", "--sanitize", "--wasm", "--editors", "--mobile"): _A,
        ("--code",): _A,
        ("--panic-scan",): _A,
        ("--playground",): _A,
        ("--grammar",): _A,
    },
    "artifact-guard.sh": {(): _V},
    "verify-manifest.py": {(): _V},
    "test_verify_manifest.py": _SELF_TEST,
    "test_strict_yaml.py": _SELF_TEST,
    "test_change_class.py": _SELF_TEST,
    "test_release_only.py": _SELF_TEST,
    "repo_slug_drift.py": {(): _V},
    "test_repo_slug_drift.py": _SELF_TEST,
    "test_android_resolution.py": _SELF_TEST,
    "test_e2e_shard.py": _SELF_TEST,
    "test_e2e_shard_cover.py": _SELF_TEST,
    "test_test_id_map.py": _SELF_TEST,
    "test_rerun_policy.py": _SELF_TEST,
    "test_nightly_green.py": _SELF_TEST,
    "test_trust_roots.py": _SELF_TEST,
    "test_local_gate.py": _SELF_TEST,
    "test_cargo_invocation.py": _SELF_TEST,
    "test_claims_table.py": _SELF_TEST,
    "test_check_required_set.py": _SELF_TEST,
    "test_generate_wiring.py": _SELF_TEST,
    "test_ipe_fmt_check.py": _SELF_TEST,
    "test_cache_budget.py": _SELF_TEST,
    "test_supply_chain_scope.py": _SELF_TEST,
    "test_example_contract.py": _SELF_TEST,
    "supply_chain_scope.py": {(): _V},
    "rerun_policy.py": {("--lint",): _V, ("--decide",): _O, ("--proven-test-red",): _O},
    "nightly_green.py": {("--lint",): _V, ("--verdict",): _V},
    "check_required_set.py": {(): _V, ("--fetch",): _V, ("--fetch-admin",): _V},
    "generate_wiring.py": {("--check",): _V},
    "manifest-lock-consistency.sh": {(): _V},
    "ci_health_surface.py": {(): _V},
    "deterministic_checks_output.py": {(): _O},
    "cache_budget.py": {(): _V, ("--prune",): _O},
}


def tool_role(name: str, argv: Argv, table: dict[str, dict[Argv, ToolRole]] = TOOL_INVOCATIONS) -> ToolRole | None:
    """The role of running `.github/ci/<name>` with exactly `argv`, or None
    when the table lists no such invocation."""
    return table.get(name, {}).get(argv)


class Interp(enum.Enum):
    """How a `ToolRun` starts its tool: `python3 <tool>.py`, `bash <tool>.sh`,
    or `<tool>.sh` executed directly (its shebang)."""

    PYTHON3 = "python3"
    BASH = "bash"
    DIRECT = ""
TREE_FILE_RE = re.compile(r"\.github/ci/([A-Za-z0-9_-]+\.(?:py|sh))")
# The whole-text grammar of a tool run: plain words separated by bash's blanks
# (`shell_lex.BLANKS`), nothing else. Built from the one blank set, so the
# words this grammar sees are the words bash runs.
_TOOL_RUN_WORD = r"[A-Za-z0-9_./-]+"
_SHELL_BLANK = "[" + "".join(re.escape(c) for c in sorted(shell_lex.BLANKS)) + "]"
TOOL_RUN_TEXT_RE = re.compile(rf"{_TOOL_RUN_WORD}(?:{_SHELL_BLANK}+{_TOOL_RUN_WORD})*")
SHELL_BLANKS_RE = re.compile(rf"{_SHELL_BLANK}+")


@dataclass(frozen=True)
class ToolRunText:
    """A `run:` text that is one line of plain words (`TOOL_RUN_TEXT_RE`).

    Parsed once, fullmatched after `shell_lex.trim`: no quote, expansion,
    `${{ }}`, redirection, separator, here-document, or character outside
    the word set, and words split only on `shell_lex.BLANKS`, so `words`
    are exactly the words bash runs.
    """

    words: tuple[str, ...]

    @staticmethod
    def parse(run: str) -> ToolRunText | None:
        text = shell_lex.trim(run)
        if TOOL_RUN_TEXT_RE.fullmatch(text) is None:
            return None
        words = tuple(SHELL_BLANKS_RE.split(text))
        # Defence in depth: the shell lexer reads the same one command.
        cmds = shell_lex.split_commands(text)
        if len(cmds) != 1:
            return None
        cmd = cmds[0]
        if cmd.writes or cmd.heredoc or cmd.herestring or cmd.pipe_source is not None:
            return None
        if tuple(cmd.words) != words:
            return None
        return ToolRunText(words)


def tool_call(run: str) -> tuple[Interp, str, Argv] | None:
    """`run` read as one call of a `.github/ci` tool path, whether or not the
    file exists: its interpreter, the tool word, and the words after it; None
    when the text is not one `ToolRunText` naming such a path."""
    text = ToolRunText.parse(run)
    if text is None:
        return None
    words = text.words
    interp = {"python3": Interp.PYTHON3, "bash": Interp.BASH}.get(words[0], Interp.DIRECT)
    rest = words if interp is Interp.DIRECT else words[1:]
    if not rest or TREE_FILE_RE.fullmatch(rest[0]) is None:
        return None
    return interp, rest[0], tuple(rest[1:])


def _str_list(value: object) -> list[str]:
    return [v for v in value if isinstance(v, str)] if isinstance(value, list) else []


def _always_runs(node: object) -> bool:
    """Whether a job or step is neither dead nor masked: no literal-false
    `if:` and no `continue-on-error` that could mask it."""
    if not isinstance(node, dict):
        return False
    if "continue-on-error" in node and node["continue-on-error"] is not False:
        return False
    return str(node.get("if", "true")).strip().lower() not in ("false", "${{ false }}")


def _unconditional_step(step: object) -> bool:
    """Whether a step runs whenever its job does: no `if:` at all and no
    masking `continue-on-error`. Check 11 governs job conditions only; a step
    `if:` can skip the step while the job, and the phase verdict reading it,
    succeeds — so a step with any `if:` proves nothing ran."""
    return _always_runs(step) and isinstance(step, dict) and "if" not in step
_TOOLCHAIN_ACTION = "./.github/actions/rust-toolchain-pinned"
# The one step both native jobs run between their checkout and their cargo
# command: the toolchain and the musl tools.
RELEASE_TARGET_ACTION = "./.github/actions/release-target-toolchain"
# The one action every CI apt package install runs (check 27).
APT_INSTALL_ACTION = "./.github/actions/apt-install"
# The one shell a release-target job's `run` steps name: a step left to the
# runner's default runs PowerShell on Windows, and `cmd` continues a line
# with `^`, which no scan below joins.
_RELEASE_TARGET_SHELL = "bash"
_DTOLNAY_PIN_RE = re.compile(r"dtolnay/rust-toolchain@[0-9a-f]{40}")


# The body of `_TOOLCHAIN_ACTION`, which `RELEASE_TARGET_ACTION` runs first:
# its `run` texts line for line, its remote action and its inputs.
_TOOLCHAIN_CHANNEL_RUN = (
    "set -euo pipefail",
    'file="rust-toolchain.toml"',
    'if [[ ! -f "$file" ]]; then',
    '  echo "::error::${file} not found; cannot determine the pinned toolchain." >&2',
    "  exit 1",
    "fi",
    "channel=\"$(sed -nE 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*\"([^\"]+)\".*/\\1/p' \"$file\" | head -n1)\"",
    'if [[ -z "$channel" ]]; then',
    "  echo \"::error::No 'channel = \\\"...\\\"' line in ${file}; cannot determine the pinned toolchain.\" >&2",
    "  exit 1",
    "fi",
    'echo "Pinned toolchain channel: ${channel}"',
    'echo "channel=${channel}" >> "$GITHUB_OUTPUT"',
)
# `rust-toolchain-pinned`'s last step: every rustup-installed toolchain but
# the one just pinned, so `Swatinem/rust-cache` hashes exactly one `rustc -vV`.
_REMOVE_STRAY_TOOLCHAINS_RUN = (
    "set -euo pipefail",
    'pinned="$PINNED_CHANNEL"',
    "while IFS= read -r installed; do",
    '  [[ -z "$installed" ]] && continue',
    '  case "$installed" in',
    '    "$pinned"|"${pinned}-"*) continue ;;',
    "  esac",
    '  echo "Removing stray pre-installed toolchain: ${installed}"',
    '  rustup toolchain uninstall "$installed"',
    "done < <(rustup toolchain list | awk '{print $1}')",
)
# The body of `APT_INSTALL_ACTION`, which `RELEASE_TARGET_ACTION` runs on a
# musl target: its `run` text line for line.
_APT_INSTALL_RUN = (
    'set -euo pipefail',
    'export LC_ALL=C',
    'if [[ "$APT_PACKAGES" == *$\'\\n\'* ]]; then',
    '  echo "::error::apt-install: packages must be one line" >&2',
    '  exit 1',
    'fi',
    'read -r -a packages <<< "$APT_PACKAGES"',
    'if [[ ${#packages[@]} -eq 0 ]]; then',
    '  echo "::error::apt-install: no package named" >&2',
    '  exit 1',
    'fi',
    'for package in "${packages[@]}"; do',
    '  if [[ ! "$package" =~ ^[a-z0-9][a-z0-9.+:-]*$ ]]; then',
    '    echo "::error::apt-install: \'${package}\' is not a Debian package name" >&2',
    '    exit 1',
    '  fi',
    'done',
    'install_flags=(-y)',
    'archive_flags=()',
    'declare -A listed=()',
    'uri_line="^\'[^\']+\' ([A-Za-z0-9][A-Za-z0-9.+~%_-]*[.]deb) ([0-9]+) ([A-Za-z0-9-]+):([0-9a-f]+)$"',
    'case "$APT_NO_RECOMMENDS" in',
    '  true) install_flags+=(--no-install-recommends) ;;',
    '  false) ;;',
    '  *)',
    '    echo "::error::apt-install: no-install-recommends must be true or false" >&2',
    '    exit 1',
    '    ;;',
    'esac',
    'if [[ ! "${RUNNER_TEMP:-}" =~ ^(/[A-Za-z0-9._-]+)+$ || ! -d "$RUNNER_TEMP" ]]; then',
    '  echo "::error::apt-install: RUNNER_TEMP must be an existing absolute directory to hold the Ubuntu source list and the signed archive listing" >&2',
    '  exit 1',
    'fi',
    'main_list=/etc/apt/sources.list',
    'part_list=/etc/apt/sources.list.d/ubuntu.sources',
    'if [[ ! -f "$main_list" && ! -f "$part_list" ]]; then',
    '  echo "::error::apt-install: neither ${main_list} nor ${part_list} exists, so there is no Ubuntu source to install from" >&2',
    '  exit 1',
    'fi',
    'if [[ -n "$APT_ARCHIVES" ]]; then',
    '  if [[ ! "$APT_ARCHIVES" =~ ^(/[A-Za-z0-9._-]+)+$ || "$APT_ARCHIVES/" == */../* || "$APT_ARCHIVES/" == */./* ]]; then',
    '    echo "::error::apt-install: archives must be an absolute directory with no . or .. segment" >&2',
    '    exit 1',
    '  fi',
    '  mkdir -p "$APT_ARCHIVES"',
    '  archive_flags=(-o "Dir::Cache::archives=$APT_ARCHIVES")',
    '  listing_dir="$(mktemp -d -p "$RUNNER_TEMP" apt-listing.XXXXXX)"',
    '  mkdir "$listing_dir/partial"',
    '  listing="$listing_dir/uris"',
    'fi',
    'sources_dir="$(mktemp -d -p "$RUNNER_TEMP" apt-sources.XXXXXX)"',
    'mkdir "$sources_dir/parts"',
    'if [[ -f "$main_list" ]]; then',
    '  ln -s -- "$main_list" "$sources_dir/sources.list"',
    'fi',
    'if [[ -f "$part_list" ]]; then',
    '  ln -s -- "$part_list" "$sources_dir/parts/ubuntu.sources"',
    'fi',
    'apt_opts=(-o Acquire::Retries=3 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30 -o "Dir::Etc::sourcelist=$sources_dir/sources.list" -o "Dir::Etc::sourceparts=$sources_dir/parts" -o APT::Get::List-Cleanup=false)',
    'mirrors=("" archive.ubuntu.com mirrors.edge.kernel.org)',
    "source_host='://([A-Za-z0-9.-]*\\.)?(archive|security)\\.ubuntu\\.com/'",
    'deadline=$((SECONDS + 900))',
    'for attempt in 1 2 3; do',
    '  mirror="${mirrors[attempt - 1]}"',
    '  if [[ -n "$mirror" ]]; then',
    '    repointed=0',
    '    for list in /etc/apt/apt-mirrors.txt "$main_list" "$part_list"; do',
    '      if [[ -f "$list" ]] && grep -qE "$source_host" "$list"; then',
    '        sudo sed -i -E "s#${source_host}#://${mirror}/#g" "$list"',
    '        echo "apt attempt $attempt repoints $list to $mirror"',
    '        repointed=$((repointed + 1))',
    '      fi',
    '    done',
    '    if ((repointed == 0)); then',
    '      found=()',
    '      for list in /etc/apt/apt-mirrors.txt "$main_list" "$part_list"; do',
    '        if [[ -f "$list" ]]; then',
    '          found+=("$list")',
    '        fi',
    '      done',
    '      hosts=""',
    '      if ((${#found[@]} > 0)); then',
    '        hosts="$(grep -ohE \'://[A-Za-z0-9.-]+\' -- "${found[@]}" | cut -c4- | sort -u | sed -n \'1,8p\' | paste -sd \' \' -)" || hosts=""',
    '      fi',
    '      echo "::warning::apt-install: attempt $attempt found no Ubuntu archive or security source to repoint (source hosts: ${hosts:-none}), so it retries the same mirrors"',
    '    fi',
    '  fi',
    '  failed=""',
    '  for stage in configure update verify install; do',
    '    left=$((deadline - SECONDS))',
    '    if ((left <= 0)); then',
    '      echo "::error::apt-install: the 15 minute install budget is spent" >&2',
    '      exit 1',
    '    fi',
    '    if ((left > 360)); then',
    '      left=360',
    '    fi',
    '    case "$stage" in',
    '      configure) sudo timeout -k 30 "$left" dpkg --configure -a || failed="$stage" ;;',
    '      update) sudo timeout -k 30 "$left" apt-get "${apt_opts[@]}" update || failed="$stage" ;;',
    '      verify)',
    '        if [[ -n "$APT_ARCHIVES" ]]; then',
    '          sudo timeout -k 30 "$left" apt-get "${apt_opts[@]}" "${install_flags[@]}" -o Acquire::ForceHash=SHA256 -o "Dir::Cache::archives=$listing_dir" --print-uris install "${packages[@]}" > "$listing" || failed="$stage"',
    '        fi',
    '        ;;',
    '      install) sudo timeout -k 30 "$left" apt-get "${apt_opts[@]}" "${install_flags[@]}" "${archive_flags[@]}" install "${packages[@]}" || failed="$stage" ;;',
    '    esac',
    '    if [[ -n "$failed" ]]; then',
    '      break',
    '    fi',
    '    if [[ "$stage" == verify && -n "$APT_ARCHIVES" ]]; then',
    '      listed=()',
    '      unparsed=0',
    '      while IFS= read -r line; do',
    '        if [[ "$line" != "\'"* ]]; then',
    '          continue',
    '        fi',
    '        if [[ ! "$line" =~ $uri_line ]]; then',
    '          unparsed=$((unparsed + 1))',
    '          continue',
    '        fi',
    '        name="${BASH_REMATCH[1]}"',
    '        entry="${BASH_REMATCH[2]} ${BASH_REMATCH[3]} ${BASH_REMATCH[4]}"',
    '        if [[ -n "${listed[$name]+set}" && "${listed[$name]}" != "$entry" ]]; then',
    '          entry="conflict"',
    '        fi',
    '        listed["$name"]="$entry"',
    '      done < "$listing"',
    '      if ((unparsed > 0)); then',
    '        echo "::warning::apt-install: ${unparsed} archive lines of the signed listing did not parse, so no cached copy of them is kept"',
    '      fi',
    '      kept=0',
    '      removed=0',
    '      shopt -s nullglob dotglob',
    '      cached=("$APT_ARCHIVES"/*)',
    '      shopt -u nullglob dotglob',
    '      for deb in "${cached[@]}"; do',
    '        name="${deb##*/}"',
    '        if [[ ! -L "$deb" ]] && { [[ "$name" == partial && -d "$deb" ]] || [[ "$name" == lock && -f "$deb" ]]; }; then',
    '          continue',
    '        fi',
    '        entry="${listed[$name]-}"',
    '        size=""',
    '        hash_type=""',
    '        digest=""',
    '        read -r size hash_type digest <<< "$entry" || true',
    '        sum=""',
    '        if [[ "$hash_type" == SHA256 && ${#digest} -eq 64 ]]; then',
    '          sum=sha256sum',
    '        elif [[ "$hash_type" == SHA512 && ${#digest} -eq 128 ]]; then',
    '          sum=sha512sum',
    '        fi',
    '        actual=""',
    '        if [[ -n "$sum" && -f "$deb" && ! -L "$deb" ]] && [[ "$(stat -c %s -- "$deb")" == "$size" ]]; then',
    '          actual="$("$sum" -- "$deb")" || actual=""',
    '        fi',
    '        if [[ -n "$actual" && "${actual%% *}" == "$digest" ]]; then',
    '          kept=$((kept + 1))',
    '          continue',
    '        fi',
    '        if [[ -d "$deb" && ! -L "$deb" ]]; then',
    '          echo "::error::apt-install: a cached archive is a directory, so it cannot be removed" >&2',
    '          exit 1',
    '        fi',
    '        rm -f -- "$deb"',
    '        removed=$((removed + 1))',
    '        if [[ -n "$entry" ]]; then',
    '          echo "::warning::apt-install: cached ${name} does not match the signed index, so it is removed and fetched again"',
    '        fi',
    '      done',
    '      mkdir -p -- "$APT_ARCHIVES/partial"',
    '      echo "apt attempt $attempt keeps ${kept} cached archives the signed index lists and removes ${removed}"',
    '    fi',
    '  done',
    '  if [[ -z "$failed" ]]; then',
    '    exit 0',
    '  fi',
    '  echo "apt attempt $attempt failed at $failed or did not finish within its cap"',
    'done',
    'echo "::error::apt-install: every mirror failed within the install budget" >&2',
    'exit 1',
)


class _Pin:
    """A `uses:` or `with:` value matched by an exact pattern, not by equality."""

    def __init__(self, pattern: re.Pattern[str]) -> None:
        self.pattern = pattern


class _Lines:
    """A `run:` text pinned line for line: exactly these lines, one trailing
    newline aside, no line added, dropped or changed (a CR is a change)."""

    def __init__(self, lines: tuple[str, ...]) -> None:
        self.lines = lines


def _run_lines(text: str) -> list[str]:
    return text.removesuffix("\n").split("\n")


def _pin_refusal(value: object, pin: object, at: str) -> str | None:
    """Why `value` is not `pin` (a literal compared typed, a `_Pin`, a
    `_Lines`, or a mapping of these, key for key both ways), or None."""
    if isinstance(pin, _Pin):
        if isinstance(value, str) and pin.pattern.fullmatch(value):
            return None
        return f"{at} is {value!r}, which is not `{pin.pattern.pattern}`"
    if isinstance(pin, _Lines):
        if isinstance(value, str) and tuple(_run_lines(value)) == pin.lines:
            return None
        return f"{at} is {value!r}, which is not exactly {list(pin.lines)!r}"
    if isinstance(pin, dict):
        if not isinstance(value, dict):
            return f"{at} is {value!r}, which is not a mapping"
        keys = {(type(k), k) for k in value}
        want = {(type(k), k) for k in pin}
        if keys != want:
            extra = sorted(str(k) for _t, k in keys - want)
            missing = sorted(str(k) for _t, k in want - keys)
            return f"{at} has keys {sorted(map(str, value))!r} (extra {extra!r}, missing {missing!r})"
        for k, sub in pin.items():
            why = _pin_refusal(value[k], sub, f"{at}.{k}")
            if why is not None:
                return why
        return None
    if _same_value(value, pin):
        return None
    return f"{at} is {value!r}, which must be exactly {pin!r}"


def _step_pin_refusal(step: object, pin: dict, at: str) -> str | None:
    """`step` is `pin` but for a literal `name` holding no expression."""
    if not isinstance(step, dict):
        return f"{at} is {step!r}, which is not a step mapping"
    name = step.get("name")
    if "name" in step and not (isinstance(name, str) and "${{" not in name):
        return f"{at}.name is {name!r}, which must be a literal string"
    return _pin_refusal({k: v for k, v in step.items() if k != "name"}, pin, at)


def _pinned_step(step: object, pin: dict, at: str, why: str, errors: list[str]) -> bool:
    refusal = _step_pin_refusal(step, pin, at)
    if refusal is not None:
        errors.append(f"check 23: {refusal}: {why}; refused")
    return refusal is None


def _same_value(a: object, b: object) -> bool:
    """`a` and `b` are one value as GitHub reads it: the same type at every
    level, then equal. Python's `==` holds `1 == True` and `1 == 1.0`, which
    GitHub stringifies apart (`1`, `true`, `1.0`)."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict) and isinstance(b, dict):
        b_keys = {(type(k), k): v for k, v in b.items()}
        return len(a) == len(b) and all(
            (type(k), k) in b_keys and _same_value(v, b_keys[(type(k), k)]) for k, v in a.items()
        )
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_same_value(x, y) for x, y in zip(a, b))
    return a == b


def _local_composite(uses: str, repo: str, where: str, depth: int, errors: list[str]) -> tuple[dict, list[dict]] | None:
    """The document and step mappings of the local composite action `uses`
    names, or None (refused) when it nests past `LOCAL_ACTION_DEPTH_LIMIT`
    levels or cannot be read as a composite of step mappings."""
    rel = posixpath.normpath(uses.split("@", 1)[0][2:])
    found = [os.path.join(repo, rel, n) for n in ("action.yml", "action.yaml") if os.path.isfile(os.path.join(repo, rel, n))]
    if depth >= LOCAL_ACTION_DEPTH_LIMIT or len(found) != 1:
        why = "nests local actions too deep" if found else "has no single action.yml/action.yaml"
        _refuse_once(errors, f"check 23: {where}: local action {uses!r} {why}, so what it runs cannot be read; refused")
        return None
    try:
        doc = _read_action(found[0])
    except (OSError, yaml.YAMLError) as e:
        _refuse_once(errors, f"check 23: {where}: local action {uses!r} is unreadable ({e}); refused")
        return None
    runs = doc.get("runs") if isinstance(doc, dict) else None
    steps = runs.get("steps") if isinstance(runs, dict) and runs.get("using") == "composite" else None
    if not isinstance(steps, list) or not all(isinstance(st, dict) for st in steps):
        _refuse_once(errors, f"check 23: {where}: local action {uses!r} is not a composite of step mappings; refused")
        return None
    return doc, steps


def _refuse_once(errors: list[str], message: str) -> None:
    """Several scans read the same local action; its refusal is listed once."""
    if message not in errors:
        errors.append(message)


# The pinned body of each local action the pinned steps run: its inputs
# (descriptions aside) and its steps (names aside). An action outside this
# table is never reached before a cargo command.
_LOCAL_ACTION_PINS: dict[str, tuple[dict, list[dict]]] = {
    RELEASE_TARGET_ACTION: (
        {"target": {"required": True}},
        [
            {"uses": _TOOLCHAIN_ACTION, "with": {"targets": "${{ inputs.target }}"}},
            {"if": "contains(inputs.target, 'musl')", "uses": APT_INSTALL_ACTION, "with": {"packages": "musl-tools"}},
        ],
    ),
    APT_INSTALL_ACTION: (
        {
            "packages": {"required": True},
            "archives": {"required": False, "default": ""},
            "no-install-recommends": {"required": False, "default": "false"},
        },
        [
            {
                "shell": _RELEASE_TARGET_SHELL,
                "env": {
                    "APT_PACKAGES": "${{ inputs.packages }}",
                    "APT_ARCHIVES": "${{ inputs.archives }}",
                    "APT_NO_RECOMMENDS": "${{ inputs.no-install-recommends }}",
                },
                "run": _Lines(_APT_INSTALL_RUN),
            },
        ],
    ),
    _TOOLCHAIN_ACTION: (
        {"components": {"required": False, "default": ""}, "targets": {"required": False, "default": ""}},
        [
            {"id": "channel", "shell": _RELEASE_TARGET_SHELL, "run": _Lines(_TOOLCHAIN_CHANNEL_RUN)},
            {
                "uses": _Pin(_DTOLNAY_PIN_RE),
                "with": {
                    "toolchain": "${{ steps.channel.outputs.channel }}",
                    "components": "${{ inputs.components }}",
                    "targets": "${{ inputs.targets }}",
                },
            },
            {"shell": _RELEASE_TARGET_SHELL, "run": _Lines(("rustc --version",))},
            {
                "shell": _RELEASE_TARGET_SHELL,
                "env": {"PINNED_CHANNEL": "${{ steps.channel.outputs.channel }}"},
                "run": _Lines(_REMOVE_STRAY_TOOLCHAINS_RUN),
            },
        ],
    ),
}
_ACTION_TOP_KEYS = frozenset({"name", "description", "inputs", "runs"})


def _check_local_action_pin(uses: str, repo: str, errors: list[str]) -> None:
    """The local action `uses` is exactly its `_LOCAL_ACTION_PINS` body."""
    inputs_pin, steps_pin = _LOCAL_ACTION_PINS[uses]
    where = f"local action {uses!r}"
    got = _local_composite(uses, repo, where, 0, errors)
    if got is not None:
        doc, steps = got
        for key in sorted(set(doc) - _ACTION_TOP_KEYS, key=str):
            errors.append(f"check 23: {where} has a top-level `{key}`, which no pin names; refused")
        if not _same_value(doc.get("runs"), {"using": "composite", "steps": steps}):
            errors.append(f"check 23: {where}'s `runs` must hold only `using: composite` and `steps`; refused")
        inputs = doc.get("inputs")
        bare = (
            {k: {f: v for f, v in spec.items() if f != "description"} if isinstance(spec, dict) else spec for k, spec in inputs.items()}
            if isinstance(inputs, dict)
            else inputs
        )
        why = _pin_refusal(bare, inputs_pin, f"{where} inputs (descriptions aside)")
        if why is not None:
            errors.append(f"check 23: {why}; refused")
        if len(steps) != len(steps_pin):
            errors.append(
                f"check 23: {where} has {len(steps)} steps where its pin has {len(steps_pin)}: a step no pin "
                "names runs before the cargo command; refused"
            )
        for n, (step, pin) in enumerate(zip(steps, steps_pin), start=1):
            _pinned_step(step, pin, f"{where} step {n}", "a pinned local action runs exactly its pinned steps", errors)


def _joined_lines(text: str) -> list[str]:
    """The shell lines of a `run:` text, a trailing-backslash line joined
    to the next."""
    out: list[str] = []
    pending = ""
    for line in _run_lines(text):
        if line.rstrip().endswith("\\"):
            pending += line.rstrip()[:-1] + " "
            continue
        out.append(pending + line)
        pending = ""
    if pending:
        out.append(pending)
    return out


_SHELL_PUNCTUATION = frozenset(";&|()")


def _shell_commands(line: str) -> list[list[str]] | None:
    """The word lists of the commands one shell line runs, split at `;`,
    `&&`, `||`, `|`, `&` and parentheses, or None when `shlex` cannot split it."""
    lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    try:
        words = list(lexer)
    except ValueError:
        return None
    commands: list[list[str]] = [[]]
    for word in words:
        if word and set(word) <= _SHELL_PUNCTUATION:
            commands.append([])
        else:
            commands[-1].append(word)
    return [command for command in commands if command]
