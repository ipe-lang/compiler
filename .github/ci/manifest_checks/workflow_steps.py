"""Checks 6, 7 and 24: rustc wiring and cache saves; pinned CI inputs and env-file writes; every `with:` key an input its pinned action declares. One family: check 24 reads the local-action traversal checks 6-7 resolve."""

from __future__ import annotations

import enum
import fnmatch
import glob
import os
import posixpath
import re
import yaml
from dataclasses import dataclass
from dataclasses import replace
try:
    import tomllib
except ImportError:  # pragma: no cover - Python < 3.11; CI runs 3.11+
    import tomli as tomllib  # type: ignore[no-redef]

import action_metadata  # proven declared inputs of every pinned action, check 24
import cache_keys  # the cache-writer table and key grammar, checks 6 and 24, shared with cache_budget
import gha_expr  # the one GitHub Actions expression parser
import shell_lex  # the one quote-removing shell lexer
import strict_yaml  # the shared strict loader, SSOT for every YAML load below

from .model import (
    Check,
    ErrorKind,
    ManifestError,
    Model,
    REPO_ROOT,
    STRING_SCALAR_DEPTH_LIMIT,
    Workflow,
    WorkflowJob,
    WorkflowSet,
    Workspace,
    _shell_texts,
    _triggers,
)
from .shared import (
    ADMIN_ENVIRONMENT_JOBS,
    CLASSIFIER_JOB,
    DEFAULT_BRANCH_REF,
    Interp,
    LOCAL_ACTION_DEPTH_LIMIT,
    MASKING_KEYS,
    PHASE_EXCLUDES,
    PHASE_OUTPUTS,
    PINNED_REMOTE_USES_RE,
    SCRIPT_ACTIONS,
    ScriptAction,
    Step,
    TREE_FILE_RE,
    ToolRole,
    _TOOLCHAIN_ACTION,
    _Unevaluable,
    _check_local_action_pin,
    _flatten,
    _one_condition,
    _parsed_expressions,
    _read_action,
    _ref_compare,
    _refuse_shape,
    _render,
    _string_scalars,
    _typed_steps,
    tool_call,
    tool_role,
    uses_action,
)


# mold is installed only by the local composite, which pins the release digest.
RAW_MOLD_ACTION_REPO = "rui314/setup-mold"
MOLD_COMPOSITE_USES = "./.github/actions/mold"
# The mold composite's one `run:` must verify the digest before it installs:
# every `case` arm pins a 64-hex digest (or refuses the arch), and the
# `sha256sum --check --strict` line precedes every `tar`/`ln` line.
MOLD_DIGEST_ARM_RE = re.compile(r"[a-z0-9_]+\)\s*digest=[0-9a-f]{64}\s*;;")
MOLD_VERIFY_LINE = "sha256sum --check --strict"
# `tar`/`ln` in command position: line start, after `sudo`, or after `|;&(`.
MOLD_INSTALL_WORD_RE = re.compile(r"(?:^|[|;&(]\s*|(?<![A-Za-z0-9_-])sudo\s+)(?:tar|ln)(?=\s)")
# No job wraps or replaces rustc. SSOT: every env-var name that hands rustc a
# wrapper.
RUSTC_WRAPPER_VAR = "RUSTC_WRAPPER"
RUSTC_WRAPPER_KEY_NAMES = (
    RUSTC_WRAPPER_VAR,
    "CARGO_BUILD_RUSTC_WRAPPER",
    "RUSTC_WORKSPACE_WRAPPER",
    "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
)
# SSOT: every env-var name that replaces rustc itself.
RUSTC_REPLACING_KEY_NAMES = ("RUSTC", "CARGO_BUILD_RUSTC")
RUSTC_WIRING_ENV_KEYS = frozenset(k.casefold() for k in RUSTC_WRAPPER_KEY_NAMES + RUSTC_REPLACING_KEY_NAMES)
# Loose refusal predicate over free text (`run:`, `shell:`, `defaults.run.
# shell`, `with:` and `env:` values): any wrapper key above; cargo's own
# `rustc-wrapper`/`rustc-workspace-wrapper` config spelling (`cargo --config
# build.rustc-wrapper=...`, a written `.cargo/config.toml`); a rustc-replacing
# key (`CARGO_BUILD_RUSTC` in any case, `RUSTC` as an upper-case word, `rustc`
# in any case and after any character — a printf `\n` escape included —
# directly followed by `=` or `:`). No `$GITHUB_ENV` is required — an inline
# `KEY=v cmd`, an `export`, a `shell: env KEY=v bash {0}`, or an `env:` value a
# `run:` later expands into a write wires rustc just as well. Over-strict by
# design: a refused false positive is cheap, a missed wiring is not.
RUSTC_WIRING_TEXT_RE = re.compile(
    "(?:" + "|".join(re.escape(k) for k in RUSTC_WRAPPER_KEY_NAMES) + ")"
    + r"|rustc[-_](?:workspace[-_])?wrapper"
    + r"|CARGO_BUILD_RUSTC"
    + r"|(?-i:(?<![A-Za-z0-9_])RUSTC(?![A-Za-z0-9_]))"
    + r"|rustc\s*[=:]",
    re.IGNORECASE,
)
PINNED_DOCKER_USES_RE = re.compile(r"docker://[^\s@]+@sha256:[0-9a-f]{64}\Z")
PINNED_IMAGE_RE = re.compile(r"[^\s@]+@sha256:[0-9a-f]{64}\Z")
# Every spelling of a runner file-command target: the variables naming the
# env/path/state/output/summary files (`$VAR`, `${VAR}`, `env.VAR`,
# `$env:VAR`, a bare key — any substring, so a suffix never hides one), the
# runner's on-disk command files they point at, and the legacy stdout workflow
# commands (plus the switch that re-enables them). Any letter case: Windows env
# names fold. The `github` context spellings are matched separately, inside
# expressions only (`GITHUB_NAMED_CONTEXTS`).
RUNNER_FILE_TEXT_RE = re.compile(
    r"GITHUB_(?:ENV|PATH|STATE|OUTPUT|STEP_SUMMARY)"
    r"|_runner_file|set_env_|add_path_|save_state_|set_output_|step_summary_"
    r"|ACTIONS_ALLOW_UNSECURE_COMMANDS|::\s*(?:set-env|add-path|save-state|set-output)",
    re.IGNORECASE,
)
# The one sanctioned use of an output/summary file: appending to it by its exact
# upper-case name (bash `>> "$VAR"`/`>> "${VAR}"`/`>> $VAR`, pwsh `Out-File
# -FilePath $env:VAR`). Anything else naming it — an assignment, a parameter
# expansion that rewrites it (`${GITHUB_OUTPUT/output/env}`), an env key — is
# refused like the env/path files, so no alias can repoint it at them.
RUNNER_APPEND_ONLY_TARGET_RE = re.compile(
    r'>>\s*"\$(?P<q>GITHUB_(?:OUTPUT|STEP_SUMMARY))"'
    r'|>>\s*"\$\{(?P<b>GITHUB_(?:OUTPUT|STEP_SUMMARY))\}"'
    r"|>>\s*\$(?P<u>GITHUB_(?:OUTPUT|STEP_SUMMARY))(?=[\s;&|)]|\Z)"
    r"|-FilePath\s+\$env:(?P<p>GITHUB_(?:OUTPUT|STEP_SUMMARY))(?=[\s;|)]|\Z)"
)
# Inside a GitHub Actions expression (parsed by `gha_expr`, never scanned as
# text) the `github` and `env` contexts may only be read through a literal
# `.name`; the `github` properties naming runner command files are refused. A
# bracket index (`github['env']`), a `.*` filter, or the whole context
# (`toJSON(github)`) could reach those files under an assembled name, so each
# is refused too.
GITHUB_NAMED_CONTEXTS = frozenset({"github", "env"})
GITHUB_RUNNER_FILE_PROPS = frozenset({"env", "path", "state", "output", "step_summary"})
# The action whose `with.script` is JavaScript source the runner assembles
# from `${{ }}` expansion before it runs, a shell-text position like `run:`.
GITHUB_SCRIPT_REPO = "actions/github-script"
# Action inputs, by case-folded name and for every action, that hold a script
# the action hands to an interpreter (`vmactions/*-vm`'s `run`/`prepare` run
# under `sh` in the guest; `script`, `command`, `entrypoint`, `args` are the
# names other actions give the same role). A `${{ }}` in one is a shell-text
# splice, as in a `run:`.
ACTION_SHELL_INPUTS = frozenset(
    {"run", "prepare", "script", "command", "commands", "cmd", "shell", "entrypoint", "args"}
)
# The words that re-parse their arguments as shell syntax: bash `eval`, pwsh
# `Invoke-Expression` and its alias `iex` (case-folded).
EVAL_WORDS = frozenset({"eval", "invoke-expression", "iex"})
# `GITHUB_WORKSPACE` roots the helper and requirements paths, so it may only be
# read (`$GITHUB_WORKSPACE`, `${GITHUB_WORKSPACE}`, exact case), never assigned,
# defaulted (`${GITHUB_WORKSPACE:=x}`), exported, or set as an env key.
GITHUB_WORKSPACE_MENTION_RE = re.compile(r"GITHUB_WORKSPACE", re.IGNORECASE)
GITHUB_WORKSPACE_READ_RE = re.compile(
    r"\$(?:GITHUB_WORKSPACE(?![A-Za-z0-9_])|\{GITHUB_WORKSPACE\})(?!\s*=)"
)
GITHUB_ENV_HELPER = "ci/github-env.sh"
# Positive shape of a key the helper may write: a job-local name that cannot
# collide with any runner, toolchain, loader, or interpreter variable.
GITHUB_ENV_KEY_RE = re.compile(r"CI_JOB_[A-Z0-9_]+\Z")
GITHUB_ENV_HELPER_MENTION_RE = re.compile(r"github[-_]env", re.IGNORECASE)
# The one canonical call: absolute helper path (a step may have `cd`'d), then a
# bare literal key — never a variable, a quoted or concatenated word.
GITHUB_ENV_HELPER_CALL_RE = re.compile(
    r'(?<![^\s;&|(])bash "\$GITHUB_WORKSPACE/\.github/ci/github-env\.sh" '
    r"(?P<key>[A-Z][A-Z0-9_]*) (?=\S)"
)
GITHUB_ENV_KEY_EXACT_REFUSED = frozenset(
    {"PATH", "ENV", "BASH_ENV", "SHELLOPTS", "BASHOPTS", "IFS", "HOME", "TMPDIR", "PS4"}
)
# Prefixes whose variables steer the runner, a toolchain, a loader, or an
# interpreter of every later step; none is ever a job-local value.
GITHUB_ENV_KEY_REFUSED_PREFIXES = (
    "GITHUB_", "RUNNER_", "ACTIONS_", "INPUT_", "STATE_", "CARGO", "RUST", "LD_",
    "DYLD_", "NODE_", "NPM_", "PYTHON", "PIP_", "PERL", "RUBY", "JAVA_", "GIT_",
    "BASH_", "SSL_", "CURL_", "HTTP", "HTTPS_", "NO_PROXY", "ALL_PROXY",
)
# `pip` runs only as the one canonical hash-checked install (or a read-only
# query). `PIP_CONFIG_FILE=/dev/null` stops pip reading any config file and
# `--isolated` stops it reading `PIP_*` environment variables, so no earlier
# step, `env:` key, or config write can add an index, a requirement, or a
# `no-binary` to it.
PIP_REQUIREMENTS_ARG = "$GITHUB_WORKSPACE/.github/ci/requirements.txt"
CANONICAL_PIP_INSTALL = (
    "PIP_CONFIG_FILE=/dev/null python3 -m pip install --isolated --require-hashes "
    f'--only-binary :all: -r "{PIP_REQUIREMENTS_ARG}"'
)
CANONICAL_PIP_INSTALL_RE = re.compile(
    r"(?<![^\s;&|(])" + re.escape(CANONICAL_PIP_INSTALL) + r"(?![^\s;&|)])"
)
PIP_MENTION_RE = re.compile(r"(?:(?<![A-Za-z0-9_])|(?<=-m))pip[0-9.]*(?![A-Za-z0-9_-])", re.IGNORECASE)
PIP_TOKEN_RE = re.compile(r"(?:.*[/\\])?(?:-m)?pip[0-9.]*(?:\.exe)?", re.IGNORECASE)
PIP_READ_ONLY_COMMANDS = frozenset({"--version", "-V", "list", "show", "freeze", "check", "help", "--help", "-h"})
# pip's environment and config-file inputs: any `PIP_*` name (text or key) and
# any pip config file are refused outside the canonical install's own prefix.
PIP_ENV_NAME_RE = re.compile(r"(?<![A-Za-z0-9_])PIP_[A-Za-z0-9_]*", re.IGNORECASE)
PIP_CONFIG_FILE_RE = re.compile(r"pip\.(?:conf|ini)", re.IGNORECASE)
# Installers outside pip's hash checking.
UNHASHED_INSTALLER_RE = re.compile(
    r"(?<![A-Za-z0-9_-])(?:pipx|easy_install|uvx)(?![A-Za-z0-9_-])"
    r"|(?<![A-Za-z0-9_-])uv\s+(?:pip|tool)(?![A-Za-z0-9_-])"
    r"|setup\.py\s+(?:install|develop)(?![A-Za-z0-9_-])",
    re.IGNORECASE,
)
# `.github/ci/**` holds the verifier, its helper, and the hashed requirements:
# a `run:` may execute or read it, never write it. A word naming it is
# accepted only as the command itself or as an argument to a read/execute
# command; a redirect into it, or any other command naming it, is refused.
PROTECTED_TREE = ".github/ci"
PROTECTED_TREE_READERS = frozenset({
    "python3", "python", "bash", "sh", "cat", "ls", "test", "[", "[[", "diff", "cmp",
    "sha256sum", "sha512sum", "head", "tail", "rg", "grep", "jq", "source", ".",
    "wc", "stat", "echo", "printf", "shellcheck", "file",
})
SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh"})
# A shell's own argv, as a closed set: single-letter options (`-euxvc`,
# clustered; each `o` takes a named option), and the startup-file opt-outs.
# Anything else (`-s`, `-i`, `-l`, `--rcfile`, ...) changes where its
# commands come from and is refused.
SHELL_LETTER_FLAG_RE = re.compile(r"[-+][euxvco]+")
SHELL_O_OPTIONS = frozenset({"pipefail", "errexit", "nounset", "xtrace"})
SHELL_LONG_FLAGS = frozenset({"--noprofile", "--norc"})
# The one sanctioned pipe into a shell: `cat <file> | sh`, a literal file
# outside the protected tree (the documented `curl ... | sh` delivery).
PIPE_TO_SHELL_SOURCE = "cat"
SHELL_ASSIGNMENT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
# The step `shell:` (and `defaults.run.shell`) a check can read, as a closed
# set of names: a template (`bash -c '...{0}'`), another interpreter
# (`python {0}`), or `sh` is refused, since the text a step's `run:` becomes
# is then no longer the text these checks lex.
STEP_SHELLS = frozenset({"bash", "pwsh", "powershell"})


@dataclass(frozen=True)
class WrapperSpec:
    """How a command wrapper's argv reaches the command it runs: flags taking
    no argument, flags taking the next word (or `--flag=value`), a count of
    leading operands (`timeout`'s DURATION), whether `NAME=value` words are
    assignments, and whether `-<digits>` is a flag. A flag outside these is
    refused — the wrapped command cannot then be established."""

    bare: frozenset[str] = frozenset()
    valued: frozenset[str] = frozenset()
    operands: int = 0
    assignments: bool = False
    numeric_flag: bool = False


COMMAND_WRAPPERS: dict[str, WrapperSpec] = {
    "env": WrapperSpec(
        bare=frozenset({"-i", "-0", "--ignore-environment", "--null", "-"}),
        valued=frozenset({"-u", "--unset", "-C", "--chdir"}),
        assignments=True,
    ),
    "exec": WrapperSpec(bare=frozenset({"-c", "-l"}), valued=frozenset({"-a"})),
    "sudo": WrapperSpec(
        bare=frozenset({"-E", "-n", "-H", "--preserve-env", "--non-interactive"}),
        valued=frozenset({"-u", "-g", "--user", "--group"}),
    ),
    "nice": WrapperSpec(valued=frozenset({"-n", "--adjustment"}), numeric_flag=True),
    "timeout": WrapperSpec(
        bare=frozenset({"--preserve-status", "--foreground", "-v", "--verbose"}),
        valued=frozenset({"-s", "--signal", "-k", "--kill-after"}),
        operands=1,
    ),
    "command": WrapperSpec(bare=frozenset({"-p", "-v", "-V"})),
    "builtin": WrapperSpec(),
    "nohup": WrapperSpec(),
    "time": WrapperSpec(bare=frozenset({"-p"})),
    "xargs": WrapperSpec(
        bare=frozenset({"-0", "-r", "-t", "-x", "--null", "--no-run-if-empty", "--verbose"}),
        valued=frozenset({
            "-n", "-I", "-P", "-d", "-L", "-s", "-E", "-a", "--max-args", "--max-procs",
            "--delimiter", "--arg-file",
        }),
    ),
}
# `xargs` hands its command arguments no check ever sees, so it may run only
# a command that cannot write whatever those arguments name.
XARGS_READERS = frozenset({
    "cat", "ls", "test", "diff", "cmp", "sha256sum", "sha512sum", "head", "tail",
    "wc", "stat", "echo", "printf", "file",
})
# Brace expansion is expanded before a word is judged; a word expanding to
# more alternatives than this is taken to name the protected tree.
BRACE_ALTERNATIVES_LIMIT = 256
# A shell function or alias can shadow any command a check matched by name
# (`bash() { ...; }` before the helper call), so neither is written in a `run:`.
SHELL_SHADOWING_RE = re.compile(
    r"(?<![\w$.:-])[A-Za-z_][\w.:-]*[ \t]*\([ \t]*\)[ \t]*(?:[{(]|\n|\Z)"
    r"|(?<![\w-])function[ \t]+[A-Za-z_]"
    r"|(?<![\w-])(?:alias|unalias)(?![\w-])"
    r"|expand_aliases",
)
# Legacy workflow commands the runner reads from the output the shell prints,
# so matched after quote removal too (`::set-""env`).
LEGACY_COMMAND_RE = re.compile(r"::\s*(?:set-env|add-path|save-state|set-output)", re.IGNORECASE)


def _env_keys_folded(env: dict) -> set[str]:
    return {str(k).casefold() for k in env}


def _scoped_env(container: dict, loc: str, errors: list[str]) -> dict:
    """Extract an `env:` mapping at one scope (workflow/job/step/container/
    service), failing CLOSED when `env:` is present but not a plain mapping
    (e.g. `env: ${{ fromJSON(vars.E) }}`) — such a value's keys cannot be
    determined statically, so "it does not set a rustc-wiring key" cannot
    be proven and must never be assumed (PRINCIPLES §1: fail closed absent
    proof of safety). A missing `env:` is simply empty, not an error.
    """
    if not isinstance(container, dict) or "env" not in container:
        return {}
    e = container["env"]
    if isinstance(e, dict):
        return e
    errors.append(
        f"{loc}: env: is not a plain mapping (got {type(e).__name__}: {e!r}) — "
        "cannot verify it does not set a rustc-wiring key; refused fail-closed"
    )
    return {}


@dataclass(frozen=True)
class StepPolicy:
    """Repo facts the per-step audits check against.

    `env_allowlist` holds the keys `ci/github-env.sh` may write; it is empty
    when the allowlist cannot be established, so every helper call is refused.
    `repo_top` is the checkout root a `working-directory:` resolves from.
    `workspace` is what the audited text's job may find in its workspace: the
    protected-tree write scan runs only where a checkout can exist.
    """

    env_allowlist: frozenset[str]
    repo_top: str
    workspace: Workspace


def _github_env_key_refusal(key: str) -> str | None:
    """Why `key` may never be an allowlisted env-file key, or None."""
    if not GITHUB_ENV_KEY_RE.match(key):
        return "is not a CI_JOB_-prefixed upper-case identifier"
    if RUSTC_WIRING_TEXT_RE.search(key):
        return "wraps or replaces rustc"
    if key in GITHUB_ENV_KEY_EXACT_REFUSED or key.startswith(GITHUB_ENV_KEY_REFUSED_PREFIXES):
        return "steers the runner, a toolchain, a loader, or an interpreter"
    return None


def load_github_env_allowlist(errors: list[str], root: str = REPO_ROOT) -> frozenset[str]:
    """The keys `ci/github-env.sh` may write, one per line.

    `#` comments and blank lines are skipped. A malformed, duplicate, or
    refused key is an error; an unreadable file is an error and yields the
    empty set (fail closed).
    """
    path = os.path.join(root, "ci", "github-env-allowlist.txt")
    where = os.path.relpath(path, os.path.dirname(root))
    try:
        with open(path) as f:
            lines = f.read().split("\n")
    except OSError as e:
        errors.append(f"{where}: cannot be read ({e}) — no env-file key can be allowed; refused")
        return frozenset()
    keys: set[str] = set()
    for n, line in enumerate(lines, 1):
        if line == "" or line.startswith("#"):
            continue
        why = _github_env_key_refusal(line)
        if why is not None:
            errors.append(f"{where}:{n}: key {line!r} {why}; refused")
        elif line in keys:
            errors.append(f"{where}:{n}: key {line!r} is listed twice; refused")
        else:
            keys.add(line)
    return frozenset(keys)


def _context_refusal(e: gha_expr.Expr) -> gha_expr.ContextRef | None:
    """The first `github`/`env` access in `e` that could reach a runner
    command file, or None: anything but a literal `.name`, and
    `github.<command-file property>`."""
    for node in gha_expr.walk(e):
        if not isinstance(node, gha_expr.ContextRef) or node.ctx.casefold() not in GITHUB_NAMED_CONTEXTS:
            continue
        first = node.path[0] if node.path else None
        if not isinstance(first, gha_expr.Prop):
            return node
        if node.ctx.casefold() == "github" and first.name.casefold() in GITHUB_RUNNER_FILE_PROPS:
            return node
    return None


def _runner_file_refusal(text: str, parsed: gha_expr.Template | gha_expr.Refusal) -> str | None:
    """The first spelling in `text` that reaches a runner command file, or None.

    Every match of `RUNNER_FILE_TEXT_RE` counts except an output/summary name
    inside its append-only shape; so does a legacy workflow command after
    quote removal, and every `github`/`env` access in a parsed expression
    other than a literal `.name` (and `github.<command-file property>`).
    """
    appends = [m.span() for m in RUNNER_APPEND_ONLY_TARGET_RE.finditer(text)]
    for m in RUNNER_FILE_TEXT_RE.finditer(text):
        if not any(lo <= m.start() and m.end() <= hi for lo, hi in appends):
            return m.group(0)
    for cmd in shell_lex.split_commands(text):
        m = LEGACY_COMMAND_RE.search(" ".join(cmd.words))
        if m is not None:
            return m.group(0)
    if isinstance(parsed, gha_expr.Template):
        for e, (lo, hi) in zip(parsed.exprs, parsed.spans):
            if _context_refusal(e) is not None:
                return text[lo:hi]
    return None


class ShellTextPosition(enum.Enum):
    """A step position whose text the runner expands `${{ }}` into before an
    interpreter parses it: a `run:` (shell), the `with.script` of
    `actions/github-script` (JavaScript), or an action input named in
    `ACTION_SHELL_INPUTS` (a script the action hands to a shell, e.g. the
    `with.run`/`with.prepare` a VM action runs inside the guest)."""

    RUN = "run"
    GITHUB_SCRIPT = "github-script"
    ACTION_INPUT = "action-input"


def _refuse_shell_expression(
    text: str, parsed: gha_expr.Template, position: ShellTextPosition, loc: str, what: str,
    errors: list[str],
) -> None:
    """Rule (j): no `${{ }}` in a shell-text position (`position`), whatever
    context it reads. The value enters as an `env:` entry the script reads by
    name, so no value, whoever controls it, becomes syntax."""
    match position:
        case ShellTextPosition.RUN:
            read = 'and read it as "$NAME" (bash) or $env:NAME (pwsh)'
        case ShellTextPosition.GITHUB_SCRIPT:
            read = "and read it as process.env.NAME"
        case ShellTextPosition.ACTION_INPUT:
            read = (
                "forward it with the action's own env input (e.g. `with.envs`), and read it "
                'as "$NAME"'
            )
    for lo, hi in parsed.spans:
        errors.append(
            f"{loc} {what} splices {text[lo:hi]!r} into shell text — the runner expands "
            f"`${{{{ }}}}` before the interpreter parses it; pass the value through the step's "
            f"`env:` {read}; refused"
        )


def _refuse_eval(text: str, loc: str, what: str, errors: list[str]) -> None:
    """Rule (j): no quote-removed word of `text` (here-document bodies
    included) is in `EVAL_WORDS` (case-folded): each re-parses an `env:`
    value as shell syntax."""
    for part in _shell_texts(text):
        for cmd in shell_lex.split_commands(part):
            if any(w.casefold() in EVAL_WORDS for w in cmd.words):
                errors.append(
                    f"{loc} {what} runs {' '.join(cmd.words)!r}, which names the `eval` builtin "
                    "(or pwsh `Invoke-Expression`) — it re-parses a value as shell syntax; refused"
                )


def _refuse_runner_file_text(
    text: str, parsed: gha_expr.Template | gha_expr.Refusal, loc: str, what: str,
    policy: StepPolicy, helper_ok: bool, errors: list[str],
) -> None:
    """Rule (f): the runner env file is written only by the canonical helper call.

    The call is honoured only in a step's `run:` (`helper_ok`) and must carry a
    bare allowlisted key; any other spelling of a runner command file, the
    legacy workflow commands, the helper itself, or a `GITHUB_WORKSPACE` write
    is refused.
    """
    if isinstance(parsed, gha_expr.Refusal):
        errors.append(
            f"{loc} {what} holds a `${{{{ }}}}` expression outside the expression grammar "
            f"({parsed.why}) — what it reads cannot be established; refused"
        )
    hit = _runner_file_refusal(text, parsed)
    if hit is not None:
        errors.append(
            f"{loc} {what} names {hit!r} — the runner env file is written only "
            f'through `bash "$GITHUB_WORKSPACE/.github/{GITHUB_ENV_HELPER}" KEY VALUE`, '
            "outputs/summaries only by appending to their exact variable; refused"
        )
    reads = [m.span() for m in GITHUB_WORKSPACE_READ_RE.finditer(text)]
    for m in GITHUB_WORKSPACE_MENTION_RE.finditer(text):
        if not any(lo <= m.start() and m.end() <= hi for lo, hi in reads):
            errors.append(
                f"{loc} {what} names {m.group(0)!r} other than as a plain read "
                "`$GITHUB_WORKSPACE` — it roots the env helper and requirements paths, "
                "so it is never assigned or overridden; refused"
            )
            break
    calls = list(GITHUB_ENV_HELPER_CALL_RE.finditer(text)) if helper_ok else []
    for mention in GITHUB_ENV_HELPER_MENTION_RE.finditer(text):
        if not any(c.start() <= mention.start() < c.end() for c in calls):
            errors.append(
                f"{loc} {what} references {GITHUB_ENV_HELPER} outside its one canonical call "
                f'`bash "$GITHUB_WORKSPACE/.github/{GITHUB_ENV_HELPER}" KEY VALUE` with a bare '
                "literal KEY in a step's run:; refused"
            )
            break
    for c in calls:
        key = c.group("key")
        if key not in policy.env_allowlist:
            errors.append(
                f"{loc} {what} writes env key {key!r}, which is not in "
                "ci/github-env-allowlist.txt; refused"
            )


def _pip_install_refusal(args: list[str]) -> str | None:
    """Why the `pip install` arguments `args` miss the hash-checked shape, or
    None when every argument is one the canonical install carries."""
    require_hashes = only_binary_all = False
    requirement_files = 0
    i = 0
    while i < len(args):
        a = args[i]
        nxt = args[i + 1] if i + 1 < len(args) else None
        if a == "--require-hashes":
            require_hashes = True
        elif a == "--only-binary=:all:":
            only_binary_all = True
        elif a == "--only-binary" and nxt == ":all:":
            only_binary_all = True
            i += 1
        elif a in ("-r", "--requirement") and nxt is not None:
            if nxt != PIP_REQUIREMENTS_ARG:
                return f"requirements file {nxt!r} is not {PIP_REQUIREMENTS_ARG!r}"
            requirement_files += 1
            i += 1
        elif a != "--isolated":
            return f"argument {a!r} is outside the hash-checked shape"
        i += 1
    if requirement_files > 1:
        return f"it names -r/--requirement {requirement_files} times, not exactly once"
    if not (require_hashes and only_binary_all and requirement_files):
        return f"it lacks --require-hashes, --only-binary :all:, or -r {PIP_REQUIREMENTS_ARG}"
    return None


@dataclass(frozen=True)
class PipInvocation:
    """One shell command that runs pip, split at the pip token: the leading
    `NAME=value` assignments, the words up to and including pip (the
    interpreter and its flags), and pip's own arguments."""

    env_prefix: tuple[str, ...]
    interpreter: tuple[str, ...]
    args: tuple[str, ...]


def _parse_pip_invocation(tokens: list[str]) -> PipInvocation | None:
    """`tokens` as a pip invocation, or None when no word is pip."""
    at = next((i for i, t in enumerate(tokens) if PIP_TOKEN_RE.fullmatch(t)), None)
    if at is None:
        return None
    lead = 0
    while lead < at and SHELL_ASSIGNMENT_RE.match(tokens[lead]):
        lead += 1
    return PipInvocation(tuple(tokens[:lead]), tuple(tokens[lead : at + 1]), tuple(tokens[at + 1 :]))


def _canonical_pip() -> PipInvocation:
    """`CANONICAL_PIP_INSTALL` as a `PipInvocation`, lexed as the shell does."""
    cmds = shell_lex.split_commands(CANONICAL_PIP_INSTALL)
    inv = _parse_pip_invocation(cmds[0].words) if len(cmds) == 1 else None
    if inv is None:
        raise RuntimeError("CANONICAL_PIP_INSTALL is not one command naming pip")
    return inv


def _pip_invocation_refusal(inv: PipInvocation) -> str | None:
    """Why `inv` is not the canonical install nor a read-only query, or None."""
    canon = _canonical_pip()
    if not inv.args or inv.args[0].casefold() != "install":
        if len(inv.args) <= 1 and (not inv.args or inv.args[0] in PIP_READ_ONLY_COMMANDS):
            return None
        return f"pip subcommand {' '.join(inv.args)!r} is neither install nor a read-only query"
    why = _pip_install_refusal(list(inv.args[1:]))
    if why is not None:
        return why
    if inv.interpreter != canon.interpreter:
        return f"pip runs as {' '.join(inv.interpreter)!r}, not {' '.join(canon.interpreter)!r}"
    if inv.env_prefix != canon.env_prefix:
        return (
            f"its environment prefix {' '.join(inv.env_prefix)!r} is not "
            f"{' '.join(canon.env_prefix)!r} — config files and PIP_* would steer the install"
        )
    if inv.args != canon.args:
        return f"its arguments are not exactly {' '.join(canon.args)!r}"
    return None


def _refuse_unhashed_pip(text: str, loc: str, what: str, errors: list[str]) -> None:
    """Rule (g): pip installs only as the one canonical, env-isolated command.

    `CANONICAL_PIP_INSTALL` is the only install: `PIP_CONFIG_FILE=/dev/null`
    and `--isolated` cut off every config file and `PIP_*` variable, and
    `--require-hashes --only-binary :all: -r <requirements>` hash-checks
    every byte with no build backend. Outside that exact text, a `PIP_*`
    name, a pip config file, or an installer outside pip's hash checking is
    refused. Every command of the text, and of each here-document body
    (lexed as shell too, since a body may be fed to one), is judged on its
    quote-removed words (`shell_lex`), so `p""ip` is `pip`: a command with
    a word naming pip is parsed as a `PipInvocation` and compared with the
    canonical one.
    """
    rest = CANONICAL_PIP_INSTALL_RE.sub(" ", text)
    for rx, why in (
        (PIP_ENV_NAME_RE, "sets or names a pip environment variable, which steers what pip installs"),
        (PIP_CONFIG_FILE_RE, "names a pip config file, which steers what pip installs"),
        (UNHASHED_INSTALLER_RE, "runs an installer outside pip's hash checking"),
    ):
        m = rx.search(rest)
        if m is not None:
            errors.append(
                f"{loc} {what} {why} ({m.group(0)!r}) — pip installs only as "
                f"`{CANONICAL_PIP_INSTALL}`; refused"
            )
    for part in _shell_texts(text):
        for cmd in shell_lex.split_commands(part):
            tokens = cmd.words
            if not any(PIP_MENTION_RE.search(t) for t in tokens):
                continue
            shown = " ".join(tokens)
            inv = _parse_pip_invocation(tokens)
            if inv is None:
                if any("install" in t.casefold() for t in tokens):
                    errors.append(
                        f"{loc} {what} mentions pip and install in {shown!r} outside the "
                        "hash-checked shape; refused"
                    )
                continue
            why = _pip_invocation_refusal(inv)
            if why is not None:
                errors.append(
                    f"{loc} {what} runs {shown!r}: {why} — pip installs only as "
                    f"`{CANONICAL_PIP_INSTALL}`; refused"
                )


def _brace_alternatives(word: str) -> list[str] | None:
    """`word` after bash brace expansion: every `{a,b}` expanded, nested
    ones included, and every `{x..y}` sequence (digits or letters, never `.`
    or `/`) taken as the glob `*`. None past `BRACE_ALTERNATIVES_LIMIT`."""
    todo, done = [word], []
    while todo:
        w = todo.pop()
        found = None
        start = w.find("{")
        while start >= 0 and found is None:
            depth, parts, at = 0, [], start + 1
            for j in range(start + 1, len(w)):
                c = w[j]
                if c == "{":
                    depth += 1
                elif c == "}" and depth:
                    depth -= 1
                elif c == "," and not depth:
                    parts.append(w[at:j])
                    at = j + 1
                elif c == "}":
                    parts.append(w[at:j])
                    if len(parts) > 1:
                        found = (start, j + 1, parts)
                    elif ".." in parts[0]:
                        found = (start, j + 1, ["*"])
                    break
            if found is None:
                start = w.find("{", start + 1)
        if found is None:
            done.append(w)
        else:
            lo, hi, alts = found
            todo.extend(w[:lo] + a + w[hi:] for a in alts)
        if len(done) + len(todo) > BRACE_ALTERNATIVES_LIMIT:
            return None
    return done


def _protected_word(word: str) -> bool:
    """Whether `word` (quote-removed) could name `.github/ci/**` or the
    `.github` directory holding it: after brace expansion, some path
    component matches `.github` (as a glob, when it is one — a shell glob
    reaches a dot name only from a literal leading `.`) and is last or
    followed by one matching `ci`. Any root is ignored — a variable or
    spliced expression before it could be the workspace. A word whose brace
    expansion is too large to enumerate is taken to name it."""
    for w in {word, word.rsplit("=", 1)[-1]}:
        alternatives = _brace_alternatives(w)
        if alternatives is None:
            return True
        for alt in alternatives:
            parts = posixpath.normpath(alt.casefold()).split("/")
            for i, part in enumerate(parts):
                if part.startswith(".") and fnmatch.fnmatchcase(".github", part) and (
                    i + 1 == len(parts) or fnmatch.fnmatchcase("ci", parts[i + 1])
                ):
                    return True
    return False


@dataclass(frozen=True)
class CommandVerb:
    """A simple command resolved past its assignments and wrappers: the
    command word (None for none), its arguments, and whether an `xargs`
    in front hands it further arguments no check sees."""

    verb: str | None
    args: list[str]
    via_xargs: bool


def _command_verb(words: list[str]) -> CommandVerb | str:
    """`words` resolved to the command they run, or why that cannot be
    established: every wrapper's flags are consumed by its `WrapperSpec`,
    and a flag outside it is refused (`env -S` splits a string into a
    command no check sees; `env -u python3 cp` is `cp`, not `python3`)."""
    i, n, via_xargs = 0, len(words), False
    while i < n:
        w = words[i]
        if SHELL_ASSIGNMENT_RE.match(w):
            i += 1
            continue
        base = posixpath.basename(w)
        spec = COMMAND_WRAPPERS.get(base)
        if spec is None:
            break
        via_xargs = via_xargs or base == "xargs"
        i += 1
        while i < n:
            a = words[i]
            if a == "--":
                i += 1
                break
            if spec.assignments and SHELL_ASSIGNMENT_RE.match(a):
                i += 1
                continue
            if not a.startswith("-") or (a == "-" and a not in spec.bare):
                break
            flag = a.split("=", 1)[0] if a.startswith("--") else a
            if a in spec.bare or (a.startswith("--") and "=" in a and flag in spec.bare | spec.valued):
                i += 1
            elif a in spec.valued:
                if i + 1 >= n:
                    return f"`{base} {a}` lacks its argument"
                i += 2
            elif spec.numeric_flag and a[1:].isdigit():
                i += 1
            else:
                return f"`{base}` flag {a!r} is outside the flags this check reads"
        if spec.operands:
            if i + spec.operands > n:
                return f"`{base}` lacks its operand"
            i += spec.operands
    if i >= n:
        return CommandVerb(None, [], via_xargs)
    return CommandVerb(words[i], words[i + 1 :], via_xargs)


def _shell_program(args: list[str]) -> tuple[str, str] | str | None:
    """Where a shell whose argv is `args` reads its commands: `("c", text)`
    for `-c text`, `("script", path)` for a script operand, None for
    standard input, or why its argv is outside the closed set."""
    i, c = 0, False
    while i < len(args):
        a = args[i]
        if a == "--":
            i += 1
            break
        if a in SHELL_LONG_FLAGS:
            i += 1
            continue
        if SHELL_LETTER_FLAG_RE.fullmatch(a):
            if "c" in a:
                if a.startswith("+"):
                    return f"shell flag {a!r}"
                c = True
            i += 1
            for _ in range(a.count("o")):
                if i >= len(args) or args[i] not in SHELL_O_OPTIONS:
                    return f"shell `-o` without a named option in {sorted(SHELL_O_OPTIONS)}"
                i += 1
            continue
        if a.startswith(("-", "+")):
            return f"shell flag {a!r} is outside {{-e -u -x -v -c -o <opt> --noprofile --norc}}"
        break
    if i >= len(args):
        return "shell `-c` without its command text" if c else None
    return ("c" if c else "script", args[i])


def _protected_tree_refusal(text: str, depth: int = 0) -> str | None:
    """The first write into `.github/ci/**` in shell `text`, or None.

    The tree may be executed (`.github/ci/x.sh`, `source`), or read by a
    `PROTECTED_TREE_READERS` command; a redirect into it and any other
    command naming it are refused. A command whose wrapped verb cannot be
    established is refused, as is `xargs` running anything but a reader. A
    shell must read its commands from `-c <text>` (scanned in turn) or a
    script operand: a shell fed a here-document, a here-string, or standard
    input — save `cat <file> | sh` over a literal file outside the tree — is
    refused, since its commands are unseen."""
    if depth > STRING_SCALAR_DEPTH_LIMIT:
        return "shell -c nesting too deep"
    for cmd in shell_lex.split_commands(text):
        for target in cmd.writes:
            if _protected_word(target):
                return f"redirect into {target!r}"
        resolved = _command_verb(cmd.words)
        if isinstance(resolved, str):
            return f"{resolved} — the command it runs cannot be established"
        verb, args = resolved.verb, resolved.args
        if verb is None:
            continue
        base = posixpath.basename(verb)
        if resolved.via_xargs and base not in XARGS_READERS:
            return f"xargs runs {base!r} with arguments read from standard input (unseen)"
        if _protected_word(verb):
            continue
        if base in SHELLS:
            if cmd.heredoc:
                return f"{base} fed a here-document (its commands are unseen)"
            if cmd.herestring:
                return f"{base} fed a here-string (its commands are unseen)"
            program = _shell_program(args)
            if isinstance(program, str):
                return program
            if program is None:
                src = cmd.pipe_source
                if not (
                    src is not None and len(src) == 2 and src[0] == PIPE_TO_SHELL_SOURCE
                    and not src[1].startswith("-") and not _protected_word(src[1])
                ):
                    return f"{base} reads its commands from standard input (unseen)"
            elif program[0] == "c":
                inner = _protected_tree_refusal(program[1], depth + 1)
                if inner is not None:
                    return inner
        if base in PROTECTED_TREE_READERS:
            continue
        hit = next((a for a in args if _protected_word(a)), None)
        if hit is not None:
            return f"{base} {hit!r}"
    return None


def _audit_text(
    text: str, loc: str, what: str, policy: StepPolicy, errors: list[str],
    helper_ok: bool = False, bare_expression: bool = False, is_run: bool = False,
) -> None:
    """Rules (c), (f), (g) over one string scalar outside the composite; a
    step's `run:` (`is_run`) is also shell text for rule (j) and the
    shadowing and protected-tree rules."""
    parsed = _parsed_expressions(text, bare_expression)
    _refuse_wiring_text(text, loc, what, errors)
    _refuse_runner_file_text(text, parsed, loc, what, policy, helper_ok, errors)
    _refuse_unhashed_pip(text, loc, what, errors)
    if not is_run:
        return
    _refuse_eval(text, loc, what, errors)
    if isinstance(parsed, gha_expr.Refusal):
        return
    _refuse_shell_expression(text, parsed, ShellTextPosition.RUN, loc, what, errors)
    shell = text
    for lo, hi in reversed(parsed.spans):
        shell = shell[:lo] + "__GHA_EXPR__" + shell[hi:]
    m = SHELL_SHADOWING_RE.search(shell_lex.without_heredoc_bodies(shell))
    if m is not None:
        errors.append(
            f"{loc} {what} defines a shell function or alias ({m.group(0).strip()!r}) — it "
            "could shadow a command every check matches by name; refused"
        )
    hit = _protected_tree_refusal(shell) if policy.workspace is Workspace.CHECKOUT else None
    if hit is not None:
        errors.append(
            f"{loc} {what} writes into {PROTECTED_TREE}/ ({hit}) — the verifier, its "
            "helper, and the hashed requirements are only executed or read; refused"
        )


def _audit_scalars(node: object, loc: str, policy: StepPolicy, errors: list[str], step: bool) -> None:
    """The text rules over every string scalar of `node`.

    The helper call and the shell-text rules apply to a step's own `run:`
    (`step`).
    """
    for label, text, is_if in _string_scalars(node, loc, errors):
        is_run = step and label == "run:"
        _audit_text(text, loc, label, policy, errors, is_run, is_if, is_run)


def _refuse_unpinned_uses(st: Step, loc: str, errors: list[str]) -> None:
    """Rule (e): a third-party `uses:` names its content, never a movable ref."""
    if "uses" not in st.raw:
        return
    uses = st.uses
    if uses is None:
        _refuse_shape(loc, "uses:", "a string", st.raw["uses"], errors)
        return
    if uses.startswith("./") or PINNED_REMOTE_USES_RE.match(uses) or PINNED_DOCKER_USES_RE.match(uses):
        return
    errors.append(
        f"{loc} uses {uses!r}, which is not pinned by content — a third-party action "
        "is `owner/repo[/path]@<40-hex commit sha>` (tag in a trailing comment), a "
        "docker image `docker://image@sha256:<digest>`; refused"
    )


def _refuse_unpinned_image(image: object, loc: str, errors: list[str]) -> None:
    """Rule (e) for a job `container:`/`services:` image."""
    if not isinstance(image, str):
        _refuse_shape(loc, "image", "a string", image, errors)
    elif not PINNED_IMAGE_RE.match(image):
        errors.append(
            f"{loc} image {image!r} is not pinned by sha256 digest (`image@sha256:<digest>`); refused"
        )


def _refuse_env_keys(env: dict, loc: str, errors: list[str]) -> None:
    """Rule (b) over the keys; their text is scanned with every other scalar."""
    for key in sorted(_env_keys_folded(env) & RUSTC_WIRING_ENV_KEYS):
        errors.append(f"{loc} env sets {key!r} — no job wraps or replaces rustc; refused")


def _refuse_wiring_text(text: str, loc: str, what: str, errors: list[str]) -> None:
    """Rule (c): free text that names any rustc wrapper or replacement key or
    cargo's `rustc-wrapper` spelling — or that
    assembles its target from a GitHub Actions expression function instead of
    naming it literally, which would otherwise dodge the scan above."""
    m = RUSTC_WIRING_TEXT_RE.search(text)
    if m:
        errors.append(
            f"{loc} {what} writes {RUSTC_WRAPPER_VAR}/rustc-wrapper-shaped wiring "
            f"({m.group(0)!r}: inline env, export, $GITHUB_ENV, `cargo --config`, or a "
            "cargo config file) — no job wraps or replaces rustc; refused"
        )
    expr_error = strict_yaml.refuse_expression_assembly(text, f"{loc} {what}")
    if expr_error:
        errors.append(expr_error)


def _audit_defaults(container: dict, loc: str, repo_top: str, errors: list[str]) -> None:
    """Shape of `defaults.run.shell` and `defaults.run.working-directory` at
    workflow or job scope.

    The shell wraps every `run:` step, so its text is scanned with the scope's
    other scalars; a working directory is refused as a step's is
    (`_refuse_working_directory`); a shape this check cannot read is refused.
    """
    if "defaults" not in container:
        return
    d = container["defaults"]
    if not isinstance(d, dict):
        _refuse_shape(loc, "defaults:", "a mapping", d, errors)
        return
    if "run" not in d:
        return
    r = d["run"]
    if not isinstance(r, dict):
        _refuse_shape(loc, "defaults.run:", "a mapping", r, errors)
        return
    if "shell" in r:
        _refuse_step_shell(r["shell"], loc, "defaults.run.shell", errors)
    _refuse_working_directory(r, loc, "defaults.run.working-directory", repo_top, errors)


def _refuse_step_shell(shell: object, loc: str, what: str, errors: list[str]) -> None:
    """A `shell:` names one of `STEP_SHELLS`, bare: GitHub then runs the
    step's script file with that interpreter's fixed argv. Any other value
    is a command template (`bash -c '<cmd>; bash {0}'`, `python {0}`, `sh`)
    whose program this check cannot read as the step's `run:`."""
    if not isinstance(shell, str):
        _refuse_shape(loc, what, "a string", shell, errors)
    elif shell not in STEP_SHELLS:
        errors.append(
            f"{loc} {what} is {shell!r} — a shell: is one of {sorted(STEP_SHELLS)}, bare; a "
            "command template runs a program the run: checks never see; refused"
        )


def _uses_repo(st: Step, owner_repo: str) -> bool:
    """Whether `st` runs the remote action `owner_repo` (case-folded), at any
    ref or subpath. A name ban is hygiene, not a trust boundary: a fork under
    another owner passes it, and check 7's SHA pin is what bounds that."""
    return uses_action(st.uses, owner_repo)


# Under these triggers `github.ref == DEFAULT_BRANCH_REF` holds only for a run
# of the default branch's own code (a push to it, the schedule, a dispatch by a
# writer); a pull request, merge group, or release run carries its own ref and
# so skips a main-only save. Under any other trigger (`pull_request_target`,
# `workflow_run`, `issue_comment`, ...) `github.ref` is the default branch while
# the run handles content no push to it made: a main-only save there writes the
# cache scope every `main` and release run restores from. Check 6 refuses it.
CACHE_SAVE_TRIGGERS: frozenset[str] = frozenset(
    {"push", "pull_request", "merge_group", "schedule", "workflow_dispatch", "release"}
)
# The events whose runs a cache exists to speed up. The store is one LRU under
# the 10 GB cap, so a save from a job that never runs on one of these (a
# push-only or post-merge job, a scheduled or manual one) evicts entries the
# pull-request and merge-queue runs read on every run. Check 6 refuses a cache
# save in a job it cannot prove runs on one of them.
CACHE_SERVED_EVENTS: frozenset[str] = frozenset({"pull_request", "merge_group"})
# Job-level status functions that start a job whatever its needs concluded;
# `success()` is the implicit default and keeps the needs in force.
_NEEDS_BYPASS_CALLS: frozenset[str] = frozenset({"always", "failure", "cancelled"})
_STATUS_CALLS: frozenset[str] = _NEEDS_BYPASS_CALLS | {"success"}
# A local composite step skipped unless the caller passes `"true"`: the one
# `if:` shape `_reaches_cache_save` evaluates against the calling step's `with:`.
_INPUT_TRUE_IF_RE = re.compile(r"inputs\.(?P<input>[A-Za-z0-9_-]+) == 'true'\Z")
def _main_conjunct(raw: object) -> str | None:
    """Why the `if:` `raw` does not skip its step off `main` — it must
    conjoin `github.ref == DEFAULT_BRANCH_REF` at its top level — or None."""
    if raw is None:
        return "has no `if:`"
    e = _one_condition(raw)
    if isinstance(e, str):
        return f"`if:` {e}"
    if any(_ref_compare(c, "==", DEFAULT_BRANCH_REF) == ("github", "ref") for c in _flatten(e, "&&")):
        return None
    return f"`if:` {raw!r} does not conjoin `github.ref == '{DEFAULT_BRANCH_REF}'` at its top level"


def _refuse_cache_save(st: Step, loc: str, errors: list[str]) -> None:
    """Rule (a): a step running a `CACHE_WRITERS` action saves only on
    `main`. Left to its defaults, such an action saves from every ref, and a
    cache saved off `main` no later run reads while it evicts `main`'s."""
    row = cache_keys.cache_writer(st.uses)
    if row is None:
        return
    if isinstance(row, str):
        errors.append(f"{loc} {row}; refused")
        return
    w = st.raw.get("with")
    for key, want in row.inputs:
        got = w.get(key) if isinstance(w, dict) else None
        if got != want:
            must = "absent" if want is None else f"exactly {want!r}"
            goal = "no ref writes the cache" if want == cache_keys.VM_CACHE_OFF else "only main writes the cache"
            errors.append(f"{loc} uses {row.name} with {key} {got!r} — it must be {must}, so {goal}; refused")
    why = _main_conjunct(st.raw.get("if")) if row.main_if else None
    if why is not None:
        errors.append(f"{loc} uses {row.name}, which saves a cache, but its {why}, so only main writes the cache; refused")


def _reaches_cache_save(st: Step, actions: LocalActions, depth: int = 0) -> bool:
    """`st` runs a `CACHE_WRITERS` action that saves on `main`, itself or
    through the local composites it reaches (a chain past
    `LOCAL_ACTION_DEPTH_LIMIT` is refused on its own). A composite step whose
    `if:` is exactly `inputs.<name> == 'true'` is skipped only when `st`
    passes `<name>` as a string other than `"true"`; any other `if:` is
    assumed to run."""
    row = cache_keys.cache_writer(st.uses)
    if isinstance(row, cache_keys.CacheWriter) and row.saves:
        return True
    local = actions.lookup(st.uses)
    if local is None or depth >= LOCAL_ACTION_DEPTH_LIMIT:
        return False
    with_ = st.raw.get("with")
    return any(
        _reaches_cache_save(s, actions, depth + 1) for s in local.steps if not _skipped_by_caller(s, with_)
    )


def _skipped_by_caller(inner: Step, with_: object) -> bool:
    """The composite step `inner` never runs under the caller's `with_`."""
    cond = inner.raw.get("if")
    m = _INPUT_TRUE_IF_RE.match(cond) if isinstance(cond, str) else None
    if m is None or not isinstance(with_, dict):
        return False
    passed = with_.get(m["input"])
    return isinstance(passed, str) and passed != "true"


def _kleene_not(v: bool | None) -> bool | None:
    return None if v is None else not v


def _kleene(op: str, left: bool | None, right: bool | None) -> bool | None:
    """`&&` / `||` over true, false and unknown (None)."""
    absorbing = op == "||"
    if left is absorbing or right is absorbing:
        return absorbing
    if left is None or right is None:
        return None
    return not absorbing


def _calls(e: gha_expr.Expr) -> set[str]:
    """The case-folded names of every function `e` calls, at any depth."""
    if isinstance(e, gha_expr.Call):
        return {e.name.casefold()}.union(*(_calls(a) for a in e.args))
    if isinstance(e, gha_expr.Unary):
        return _calls(e.operand)
    if isinstance(e, gha_expr.Binary):
        return _calls(e.left) | _calls(e.right)
    return set()


def _job_if_holds(e: gha_expr.Expr, event: str, wf: Workflow) -> bool | None:
    """Whether the job `if:` expression `e` holds on an `event` run: True,
    False, or None when it depends on what the run's changes are. Resolved:
    `github.event_name`, a phase output of the `changes` job (only while that
    output is exactly its `PHASE_OUTPUTS` text), boolean literals, `!`, `&&`,
    `||` and the status functions (`always()` holds; the others are unknown).
    Unknown: a declared non-phase `changes` output compared to a string.
    Anything else raises `_Unevaluable`, so the save is refused."""
    if isinstance(e, gha_expr.Literal) and isinstance(e.value, bool):
        return e.value
    if isinstance(e, gha_expr.Call) and not e.args and e.name.casefold() in _STATUS_CALLS:
        return True if e.name.casefold() == "always" else None
    if isinstance(e, gha_expr.Unary) and e.op == "!":
        return _kleene_not(_job_if_holds(e.operand, event, wf))
    if isinstance(e, gha_expr.Binary) and e.op in ("&&", "||"):
        return _kleene(e.op, _job_if_holds(e.left, event, wf), _job_if_holds(e.right, event, wf))
    if (
        isinstance(e, gha_expr.Binary)
        and e.op in ("==", "!=")
        and isinstance(e.left, gha_expr.ContextRef)
        and isinstance(e.right, gha_expr.Literal)
        and e.right.is_string
        and all(isinstance(s, gha_expr.Prop) for s in e.left.path)
    ):
        path = (e.left.ctx.casefold(), *(s.name.casefold() for s in e.left.path))  # type: ignore[union-attr]
        value = _job_context_value(path, event, wf)
        if value is None:
            return None
        return (value.casefold() == str(e.right.value).casefold()) == (e.op == "==")
    raise _Unevaluable(f"`{_render(e)}` is outside what this check evaluates")


def _job_context_value(path: tuple[str, ...], event: str, wf: Workflow) -> str | None:
    """The value a job `if:` reads at `path` on an `event` run, or None when
    it depends on the run's changes; raises `_Unevaluable` otherwise."""
    if path == ("github", "event_name"):
        return event
    if len(path) == 4 and path[:3] == ("needs", CLASSIFIER_JOB, "outputs"):
        changes = wf.job(CLASSIFIER_JOB)
        outputs = changes.raw.get("outputs") if changes is not None else None
        declared = outputs.get(path[3]) if isinstance(outputs, dict) else None
        if declared is None:
            raise _Unevaluable(f"reads `changes` output {path[3]!r}, which the workflow's `changes` job does not declare")
        if path[3] not in PHASE_EXCLUDES:
            return None
        if declared != PHASE_OUTPUTS[path[3]]:
            raise _Unevaluable(f"reads phase output {path[3]!r}, whose `changes` text is not {PHASE_OUTPUTS[path[3]]!r}")
        return "false" if event in PHASE_EXCLUDES[path[3]] else "true"
    raise _Unevaluable(f"reads `{'.'.join(path)}`, which this check does not resolve")


def _job_may_run(wf: Workflow, job: WorkflowJob, event: str, seen: tuple[str, ...] = ()) -> bool:
    """Whether `job` can start on an `event` run of `wf`: its `if:` may hold
    and, unless that `if:` calls a status function that ignores the needs,
    every job it needs may run too (a skipped need skips it). Raises
    `_Unevaluable` when that cannot be decided."""
    if job.job_id in seen:
        raise _Unevaluable(f"`needs:` cycles through {job.job_id!r}")
    raw = job.raw.get("if")
    bypass = False
    if isinstance(raw, bool):
        if not raw:
            return False
    elif raw is not None:
        e = _one_condition(raw)
        if isinstance(e, str):
            raise _Unevaluable(f"job {job.job_id!r} `if:` {e}")
        try:
            holds = _job_if_holds(e, event, wf)
        except _Unevaluable as exc:
            raise _Unevaluable(f"job {job.job_id!r} `if:` {raw!r}: {exc}") from None
        if holds is False:
            return False
        bypass = bool(_calls(e) & _NEEDS_BYPASS_CALLS)
    if bypass:
        return True
    for need in job.needs:
        dep = wf.job(need)
        if dep is None:
            raise _Unevaluable(f"job {job.job_id!r} needs {need!r}, which the workflow does not define")
        if not _job_may_run(wf, dep, event, (*seen, job.job_id)):
            return False
    return True


def _off_cache_path(wf: Workflow, job: WorkflowJob, triggers: set[str] | None) -> str | None:
    """Why a cache save in `job` would not serve a `CACHE_SERVED_EVENTS` run,
    or None when the job provably may run on one. Fails closed: an
    unrecognised `on:` or a job condition this check cannot evaluate is a
    reason."""
    if triggers is None:
        return "the workflow's `on:` is unrecognised"
    served = sorted(triggers & CACHE_SERVED_EVENTS)
    if not served:
        return f"the workflow runs only on {', '.join(sorted(triggers))}"
    try:
        if any(_job_may_run(wf, job, event) for event in served):
            return None
    except _Unevaluable as exc:
        return f"whether the job runs on {' or '.join(served)} cannot be decided ({exc})"
    return f"the job runs on neither {' nor '.join(served)} (its `if:` or a job it needs excludes them)"


def _audit_step(st: Step, loc: str, policy: StepPolicy, errors: list[str]) -> None:
    """Rules (a)/(b)/(c)/(e)/(f)/(g)/(j) for one step."""
    _refuse_unpinned_uses(st, loc, errors)
    _refuse_cache_save(st, loc, errors)
    if _uses_repo(st, RAW_MOLD_ACTION_REPO):
        errors.append(
            f"{loc} runs the raw {RAW_MOLD_ACTION_REPO} action directly — use "
            f"{MOLD_COMPOSITE_USES} instead, which verifies the release digest"
        )
    _refuse_env_keys(_scoped_env(st.raw, f"{loc} env", errors), loc, errors)
    if "run" in st.raw and not isinstance(st.raw["run"], str):
        _refuse_shape(loc, "run:", "a string", st.raw["run"], errors)
    if "shell" in st.raw:
        _refuse_step_shell(st.raw["shell"], loc, "shell:", errors)
    _refuse_working_directory(st.raw, loc, "working-directory:", policy.repo_top, errors)
    if "with" in st.raw and not isinstance(st.raw["with"], dict):
        _refuse_shape(loc, "with:", "a mapping", st.raw["with"], errors)
    _audit_scalars(st.raw, loc, policy, errors, step=True)
    with_ = st.raw.get("with")
    if st.uses is None or not isinstance(with_, dict):
        return
    for key, value in with_.items():
        position = _action_input_position(st, key)
        if position is None:
            continue
        what = f"with.{key}"
        if not isinstance(value, str):
            _refuse_shape(loc, f"{what}:", "a string", value, errors)
            continue
        if position is ShellTextPosition.ACTION_INPUT:
            _refuse_eval(value, loc, what, errors)
        parsed = _parsed_expressions(value, bare_expression=False)
        if isinstance(parsed, gha_expr.Template):
            _refuse_shell_expression(value, parsed, position, loc, what, errors)


def _action_input_position(st: Step, key: object) -> ShellTextPosition | None:
    """The shell-text position `with.<key>` of `st` is, or None: the
    `script` of `actions/github-script`, or any input whose case-folded name
    is in `ACTION_SHELL_INPUTS`, for every action (remote or local). The name
    set is judged without the action's identity, so a new action whose
    script input carries one of these names is covered before anyone reads
    its `action.yml`."""
    if not isinstance(key, str):
        return None
    if key.casefold() == "script" and _uses_repo(st, GITHUB_SCRIPT_REPO):
        return ShellTextPosition.GITHUB_SCRIPT
    if key.casefold() in ACTION_SHELL_INPUTS:
        return ShellTextPosition.ACTION_INPUT
    return None


# The steps a job may run up to and including its last step naming
# `.github/ci/**` (the ordering rule of check 7): each is a closed shape whose
# effect on the runner is fixed — a checkout or interpreter setup by
# content-pinned action with a closed literal `with:` and no `env:`, the canonical
# hash-checked pip install with no `env:`, or a pure run of one tool file under
# `.github/ci` (`ToolRun`) with allowlisted `env:` (`ToolEnvKey`). Any other
# step is arbitrary code (a free-form `run:`, an action, a build script) that
# may rewrite the tree or the job's environment, so it may neither name the
# tree nor precede a step that does.
PINNED_CHECKOUT_USES = frozenset({
    "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
})
CHECKOUT_WITH_KEYS = frozenset({"fetch-depth", "persist-credentials", "sparse-checkout", "sparse-checkout-cone-mode"})
PINNED_SETUP_PYTHON_USES = frozenset({"actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"})
SETUP_PYTHON_WITH_KEYS = frozenset({"python-version"})
# The pinned Rust toolchain action with no `with:`: its body is the
# `_LOCAL_ACTION_PINS` entry (re-read at each use, not only by check 23), and
# `rust-toolchain.toml` is a `ToolchainFile`, so the step installs one rustup
# release toolchain and runs nothing the tree supplies.
# The pinned tool installer with a closed literal `with:` — an exact
# `name@X.Y.Z` and `fallback: none` — fetches the checksum-verified prebuilt
# binary its manifest lists and never compiles a crate (a build script is
# arbitrary code that could rewrite the tree).
# The tools it may install are named: a tool's binaries land on `PATH` ahead of
# the runner's, so an unnamed tool could shadow an interpreter or a command a
# later step runs.
PINNED_INSTALL_ACTION_USES = frozenset({"taiki-e/install-action@4cef1412cce204788f482e778a0b9187f9626a29"})
INSTALL_TOOL_RE = re.compile(r"(?P<name>[a-z0-9][a-z0-9-]*)@[0-9]+\.[0-9]+\.[0-9]+")
PRE_TOOL_INSTALL_NAMES = frozenset({"cargo-deny"})
INSTALL_FALLBACK_NONE = "none"
# A `rust-toolchain.toml` the toolchain shape trusts: one `[toolchain]` table
# naming an exact release channel and plain component/target names. `path`
# (a toolchain binary from the tree) and every other key are outside it, as is
# a legacy `rust-toolchain` file rustup would read instead.
TOOLCHAIN_FILE = "rust-toolchain.toml"
LEGACY_TOOLCHAIN_FILE = "rust-toolchain"
TOOLCHAIN_FILE_KEYS = frozenset({"channel", "components", "targets"})
RELEASE_CHANNEL_RE = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
TOOLCHAIN_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
# The keys a closed shape may carry, masking keys excepted: those are admitted
# only per `ToolRole` (`ROLE_MASKING`).
PRE_TOOL_STEP_KEYS = frozenset({"name", "id", "env", "run", "uses", "with", "timeout-minutes", "shell"})
# The job keys a tool job may carry, masking keys excepted (admitted per
# `ToolRole`). Closed: `container:`/`services:` outlive the job's steps;
# `strategy:` expands legs (and a per-leg `continue-on-error`) from a matrix
# that may be chosen at run time and renames the job's status contexts;
# `concurrency:` lets another run cancel the job; `environment:` injects
# variables and secrets the tool env allowlist never sees (admitted only as
# the literal `ADMIN_ENVIRONMENT_JOBS` entry of its own keyed job); `uses:`
# runs a reusable workflow outside this check. None is needed by a tool job.
TOOL_JOB_KEYS = frozenset({"name", "runs-on", "steps", "needs", "permissions", "outputs", "env", "defaults", "timeout-minutes"})
# A tool job runs on a GitHub-hosted Ubuntu label: a fresh virtual machine per
# job (no earlier job's writes survive into it) whose default shell is bash, the
# only shell a `ToolRun` is read as. A self-hosted runner keeps its disk across
# jobs; an expression label is chosen at run time; a Windows or macOS label
# changes the shell and path rules the tool words are read under. Digits are
# ASCII only (`\d` would admit any Unicode decimal digit).
UBUNTU_HOSTED_RUNNER_RE = re.compile(r"ubuntu-(?:latest|[0-9]+(?:\.[0-9]+)?)(?:-arm|-arm64)?")


@dataclass(frozen=True)
class RoleMasking:
    """The masking keys a role admits on its tool step and on its job."""

    step: frozenset[str]
    job: frozenset[str]


# Exhaustive over `ToolRole` (asserted by the test suite). A VERDICT admits no
# masking key anywhere. An ADVISORY step admits `continue-on-error: true`
# (its crash leaves the output unset) but its job admits none: the job's
# outputs steer other jobs' `if:`, so skipping or failure-ignoring the job
# would skip a verdict job downstream. An OUTPUT job admits `if:` (it is
# terminal: see `ToolJob`).
ROLE_MASKING: dict[ToolRole, RoleMasking] = {
    ToolRole.VERDICT: RoleMasking(frozenset(), frozenset()),
    ToolRole.ADVISORY: RoleMasking(frozenset({"continue-on-error"}), frozenset()),
    ToolRole.OUTPUT: RoleMasking(frozenset(), frozenset({"if"})),
}


def _masking_value_admitted(key: str, value: object) -> bool:
    """Whether an admitted masking key carries an admitted value: a
    `continue-on-error` only as the literal `true` (an expression is chosen at
    run time); an `if:` as any string (GitHub reads it as an expression)."""
    if key == "continue-on-error":
        return value is True
    return key == "if" and isinstance(value, str)


@dataclass(frozen=True)
class Timeout:
    """A `timeout-minutes:` value: a positive integer literal.

    Zero, a bool, a float, a string, and a `${{ }}` expression are refused:
    each is either chosen at run time or not a budget the job can meet.
    """

    minutes: int

    @staticmethod
    def parse(value: object) -> Timeout | None:
        if type(value) is int and value > 0:
            return Timeout(value)
        return None


def _optional_timeout(raw: dict) -> Timeout | None | str:
    """The `timeout-minutes:` of `raw`: absent is None, a `Timeout`, or the
    refusal text for a present value that is not one."""
    if "timeout-minutes" not in raw:
        return None
    t = Timeout.parse(raw["timeout-minutes"])
    return t if t is not None else f"timeout-minutes: {raw['timeout-minutes']!r} is not a positive integer literal"


@dataclass(frozen=True)
class RunnerLabel:
    """A `runs-on:` that is one literal GitHub-hosted Ubuntu label
    (`UBUNTU_HOSTED_RUNNER_RE`)."""

    label: str

    @staticmethod
    def parse(value: object) -> RunnerLabel | None:
        if isinstance(value, str) and UBUNTU_HOSTED_RUNNER_RE.fullmatch(value):
            return RunnerLabel(value)
        return None
# Raw-text words: split at quotes and shell metacharacters after every `\` is
# read as `/`, so a Windows-separated path is seen as the path it names. This
# detection scan splits on every whitespace character, a superset of
# `shell_lex.BLANKS`: seeing more candidate words only ever finds more tree
# references (it fails closed); the words a tool run is read as come from
# `ToolRunText` alone.
TREE_TOKEN_SPLIT_RE = re.compile(r"[\s'\"`;&|()<>=$]+")


TOOL_SUFFIX = {Interp.PYTHON3: ".py", Interp.BASH: ".sh", Interp.DIRECT: ".sh"}


@dataclass(frozen=True)
class TreeFile:
    """A regular file directly under `.github/ci`, present on disk (not a
    symlink); `name` is its file name."""

    name: str

    @staticmethod
    def parse(word: str, root: str) -> TreeFile | None:
        m = TREE_FILE_RE.fullmatch(word)
        if m is None:
            return None
        path = os.path.join(root, "ci", m.group(1))
        if os.path.islink(path) or not os.path.isfile(path):
            return None
        return TreeFile(m.group(1))


@dataclass(frozen=True)
class ToolRun:
    """A `run:` that is exactly one tool invocation.

    An interpreter, one `TreeFile` whose suffix fits it, and bare literal
    flags, read from a `ToolRunText`, so the shell runs exactly those words.
    """

    interp: Interp
    tool: TreeFile
    flags: tuple[str, ...]

    @staticmethod
    def parse(run: str, root: str) -> ToolRun | None:
        call = tool_call(run)
        if call is None:
            return None
        interp, word, flags = call
        tool = TreeFile.parse(word, root)
        if tool is None or not tool.name.endswith(TOOL_SUFFIX[interp]):
            return None
        return ToolRun(interp, tool, flags)


class EnvScope(enum.Enum):
    WORKFLOW = "workflow"
    JOB = "job"
    STEP = "step"


_EVERY_SCOPE = frozenset(EnvScope)
# The one allowlist of `env:` keys a tool job may carry, with the scopes each
# is admitted at: data a tool reads, never a key that steers the runner, a
# loader, or an interpreter. `CARGO_*` is workflow-wide build output styling
# for the workflow's cargo jobs; no tool runs cargo.
TOOL_ENV_ALLOWLIST: dict[str, frozenset[EnvScope]] = {
    "EVENT_NAME": _EVERY_SCOPE,
    "HEAD_REPO": _EVERY_SCOPE,
    "PR_HEAD_SHA": _EVERY_SCOPE,
    "REPO": _EVERY_SCOPE,
    "GH_TOKEN": _EVERY_SCOPE,
    "HEAD_SHA": _EVERY_SCOPE,
    # Event data one tool step reads: the merge-group queue base commit and
    # the id of the run a `workflow_run` event names.
    "MERGE_GROUP_BASE_SHA": frozenset({EnvScope.STEP}),
    "RUN_ID": frozenset({EnvScope.STEP}),
    # The run attempt whose job listing a merge-group test watcher reads, and
    # the producer context whose failed legs it classifies.
    "RUN_ATTEMPT": frozenset({EnvScope.STEP}),
    "PRODUCER": frozenset({EnvScope.STEP}),
    "CARGO_TERM_COLOR": frozenset({EnvScope.WORKFLOW}),
    "CARGO_INCREMENTAL": frozenset({EnvScope.WORKFLOW}),
}


@dataclass(frozen=True)
class ToolEnvKey:
    """An `env:` key admitted in a tool job at `scope` (`TOOL_ENV_ALLOWLIST`),
    byte-exact."""

    key: str
    scope: EnvScope

    @staticmethod
    def parse(key: object, scope: EnvScope) -> ToolEnvKey | None:
        if isinstance(key, str) and scope in TOOL_ENV_ALLOWLIST.get(key, frozenset()):
            return ToolEnvKey(key, scope)
        return None


def _unadmitted_env_keys(container: dict, scope: EnvScope) -> list[str]:
    """The `env:` keys of `container` that are not `ToolEnvKey`s at `scope`
    (an `env:` that is not a mapping is reported whole)."""
    env = container.get("env", {})
    if not isinstance(env, dict):
        return [f"<env: {type(env).__name__}>"]
    return sorted(str(k) for k in env if ToolEnvKey.parse(k, scope) is None)


def _github_component(part: str) -> bool:
    """Whether one path component could name `.github`: a glob with at least
    one literal character past its leading dot (`.*` alone is any dot name,
    most often a regular expression), case-folded, with the trailing dots and
    spaces Windows drops set aside; a `~` (a Windows short name) counts."""
    part = part.casefold().rstrip(". ") or part
    literal = re.sub(r"\[[^]]*]|[*?]", "", part)
    return "~" in part or (part.startswith(".") and len(literal) > 1 and fnmatch.fnmatchcase(".github", part))


def _names_tree(word: str) -> bool:
    """Whether `word` names a path under `.github/ci`: after brace expansion
    and with every `\\` read as `/`, a component that could name `.github`
    (`_github_component`) followed by one matching `ci`. A word whose brace
    expansion is too large to enumerate is taken to name it."""
    alternatives = _brace_alternatives(word)
    if alternatives is None:
        return True
    for alt in alternatives:
        parts = posixpath.normpath(alt.replace("\\", "/").casefold()).split("/")
        for part, nxt in zip(parts, parts[1:]):
            if _github_component(part) and fnmatch.fnmatchcase("ci", nxt):
                return True
    return False


@dataclass(frozen=True)
class WorkingDir:
    """A `working-directory:` value admitted anywhere.

    A plain path: a string of printable characters, assembled at no run
    time, with no `~` component, and no component (as written, or as
    resolved on disk through symlinks) that could name `.github`. `parse`
    returns the refusal reason instead of a `WorkingDir`; every text check
    runs before the path touches the filesystem.
    """

    path: str

    @staticmethod
    def parse(value: object, repo_top: str) -> WorkingDir | str:
        if not isinstance(value, str):
            return f"is not a string ({type(value).__name__})"
        if any(not c.isprintable() for c in value):
            return "holds a control or non-printing character"
        if "$" in value or "`" in value:
            return "is assembled at run time"
        path = value.replace("\\", "/")
        parts = posixpath.normpath(path).split("/")
        if any("~" in p for p in parts):
            return "has a `~` component (a home directory or a Windows short name)"
        if any(_github_component(p) for p in parts):
            return "has a .github component"
        top = os.path.realpath(repo_top)
        real = os.path.relpath(os.path.realpath(os.path.join(top, path)), top)
        if any(_github_component(p) for p in real.replace(os.sep, "/").split("/")):
            return "resolves on disk to a .github component"
        return WorkingDir(path)


def _refuse_working_directory(container: dict, loc: str, what: str, repo_top: str, errors: list[str]) -> None:
    """A `working-directory` naming `.github` makes a relative `ci/...` path a
    tree reference no word spells; refused at every scope, in every job."""
    if "working-directory" not in container:
        return
    why = WorkingDir.parse(container["working-directory"], repo_top)
    if isinstance(why, str):
        errors.append(
            f"{loc} {what} {container['working-directory']!r} {why} — a relative path "
            f"under it could reach {PROTECTED_TREE}/ unnamed; refused"
        )


class PreToolKind(enum.Enum):
    """Which closed setup shape a `PreToolStep` is."""

    CHECKOUT = "pinned checkout"
    SETUP_PYTHON = "pinned setup-python"
    PIP_INSTALL = "canonical pip install"
    RUST_TOOLCHAIN = "pinned Rust toolchain"
    TOOL_INSTALL = "pinned prebuilt tool install"


@dataclass(frozen=True)
class PreToolStep:
    """A closed setup step: a pinned checkout or setup-python with a literal
    `with:` and no `env:`, or the canonical pip install with no `env:`; no
    masking key, and a `Timeout` if any."""

    kind: PreToolKind
    timeout: Timeout | None


@dataclass(frozen=True)
class ToolStep:
    """A pure run of one `.github/ci` tool (`ToolRun`) with allowlisted
    `env:`, its `ToolRole`, a `Timeout` if any, and only the masking keys its
    role admits on a step (`ROLE_MASKING`), each with an admitted value."""

    run: ToolRun
    role: ToolRole
    timeout: Timeout | None
    masking: frozenset[str]


ClosedStep = PreToolStep | ToolStep


def parse_closed_step(st: Step, root: str) -> ClosedStep | None:
    """`st` as a closed shape, or None: a step whose effect on the runner is
    fixed and cannot rewrite `.github/ci/**` or steer the interpreters the
    tools run under, and whose failure cannot be masked unless its role says
    the failure carries no verdict."""
    raw = st.raw
    masking = frozenset(raw) & MASKING_KEYS
    if not set(raw) - masking <= PRE_TOOL_STEP_KEYS or raw.get("shell", "bash") != "bash":
        return None
    timeout = _optional_timeout(raw)
    if isinstance(timeout, str):
        return None
    uses, run, with_ = raw.get("uses"), raw.get("run"), raw.get("with", {})
    if not isinstance(with_, dict):
        return None
    if isinstance(uses, str) and run is None:
        if masking or "env" in raw or not _literal_with(with_):
            return None
        if uses in PINNED_CHECKOUT_USES and set(with_) <= CHECKOUT_WITH_KEYS:
            return PreToolStep(PreToolKind.CHECKOUT, timeout)
        if uses in PINNED_SETUP_PYTHON_USES and set(with_) <= SETUP_PYTHON_WITH_KEYS:
            return PreToolStep(PreToolKind.SETUP_PYTHON, timeout)
        if uses == _TOOLCHAIN_ACTION and "with" not in raw and _toolchain_closed(os.path.dirname(root)):
            return PreToolStep(PreToolKind.RUST_TOOLCHAIN, timeout)
        if uses in PINNED_INSTALL_ACTION_USES and _install_with_closed(with_):
            return PreToolStep(PreToolKind.TOOL_INSTALL, timeout)
        return None
    if isinstance(run, str) and uses is None and "with" not in raw:
        if shell_lex.trim(run) == CANONICAL_PIP_INSTALL:
            return None if masking or "env" in raw else PreToolStep(PreToolKind.PIP_INSTALL, timeout)
        tool = ToolRun.parse(run, root)
        if tool is None or _unadmitted_env_keys(raw, EnvScope.STEP):
            return None
        role = tool_role(tool.tool.name, tool.flags)
        if role is None:
            return None
        admitted = ROLE_MASKING[role].step
        if not all(k in admitted and _masking_value_admitted(k, raw[k]) for k in masking):
            return None
        return ToolStep(tool, role, timeout, masking)
    return None


def _install_with_closed(with_: dict) -> bool:
    """Whether a tool installer's `with:` is exactly one `name@X.Y.Z` of a
    `PRE_TOOL_INSTALL_NAMES` tool and `fallback: none`
    (`PINNED_INSTALL_ACTION_USES`)."""
    tool = with_.get("tool")
    m = INSTALL_TOOL_RE.fullmatch(tool) if isinstance(tool, str) else None
    return (
        set(with_) == {"tool", "fallback"}
        and with_.get("fallback") == INSTALL_FALLBACK_NONE
        and m is not None
        and m.group("name") in PRE_TOOL_INSTALL_NAMES
    )


def toolchain_file_refusal(repo: str) -> str | None:
    """Why `repo`'s toolchain files are outside the closed toolchain shape, or None."""
    if os.path.lexists(os.path.join(repo, LEGACY_TOOLCHAIN_FILE)):
        return f"a legacy `{LEGACY_TOOLCHAIN_FILE}` file exists"
    path = os.path.join(repo, TOOLCHAIN_FILE)
    if os.path.islink(path) or not os.path.isfile(path):
        return f"`{TOOLCHAIN_FILE}` is not a regular file"
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        return f"`{TOOLCHAIN_FILE}` does not parse ({e})"
    table = doc.get("toolchain")
    if set(doc) != {"toolchain"} or not isinstance(table, dict):
        return f"`{TOOLCHAIN_FILE}` holds more than one `[toolchain]` table"
    extra = sorted(set(table) - TOOLCHAIN_FILE_KEYS)
    if extra:
        return f"`{TOOLCHAIN_FILE}` [toolchain] has {extra}, outside {sorted(TOOLCHAIN_FILE_KEYS)}"
    channel = table.get("channel")
    if not isinstance(channel, str) or RELEASE_CHANNEL_RE.fullmatch(channel) is None:
        return f"`{TOOLCHAIN_FILE}` channel {channel!r} is not an exact release version"
    for key in ("components", "targets"):
        names = table.get(key, [])
        if not isinstance(names, list) or not all(isinstance(n, str) and TOOLCHAIN_NAME_RE.fullmatch(n) for n in names):
            return f"`{TOOLCHAIN_FILE}` {key} is not a list of plain names"
    return None


def _toolchain_closed(repo: str) -> bool:
    """Whether the pinned toolchain action is its pinned body and `repo`'s
    toolchain file is closed (`toolchain_file_refusal`)."""
    scratch: list[str] = []
    _check_local_action_pin(_TOOLCHAIN_ACTION, repo, scratch)
    return not scratch and toolchain_file_refusal(repo) is None


# The one expression a closed `with:` admits: a checkout `fetch-depth` chosen
# between two digit literals by the event name alone. Every value it can take
# is a literal depth, so the input stays fixed per event.
EVENT_KEYED_DEPTH_RE = re.compile(
    r"\$\{\{ github\.event_name == '[a-z_]+' && '[0-9]+' \|\| '[0-9]+' \}\}"
)


def _literal_with(with_: dict) -> bool:
    """Whether every `with:` entry of a closed shape is a string key with a
    literal scalar value: a bool, a number, or a string holding no `${{`
    (an expression would choose the input at run time) — save a
    `fetch-depth` of exactly `EVENT_KEYED_DEPTH_RE`'s shape."""
    for key, value in with_.items():
        if not isinstance(key, str):
            return False
        if isinstance(value, str):
            if "${{" in value and not (key == "fetch-depth" and EVENT_KEYED_DEPTH_RE.fullmatch(value)):
                return False
        elif not isinstance(value, (bool, int, float)):
            return False
    return True


def _tree_reference(node: object, run: str | None, loc: str) -> str | None:
    """The first word in any string of `node` (keys included) that could
    name `.github/ci/**`, or None. In the step's own `run:` the canonical
    helper call is set aside (see `check_workflow_steps`). Words are taken
    both quote-removed (`shell_lex`) and as raw text with every `\\` read as
    `/`, split at quotes and shell metacharacters, so neither spelling hides
    a reference. Shape errors are reported by the step audits, not here."""
    for label, text, _ in _string_scalars(node, loc, []):
        if label == "run:" and text is run:
            text = GITHUB_ENV_HELPER_CALL_RE.sub(" ", text)
        words = TREE_TOKEN_SPLIT_RE.split(text.replace("\\", "/"))
        for part in _shell_texts(text):
            for cmd in shell_lex.split_commands(part):
                words.extend(cmd.words)
                words.extend(cmd.writes)
        hit = next((w for w in words if w and _names_tree(w)), None)
        if hit is not None:
            return hit
    return None


CLOSED_SHAPES_NOTE = (
    "the closed pre-tool shapes (pinned checkout or setup-python with a literal with: and "
    "no env, the pinned Rust toolchain action with no with: over a closed rust-toolchain.toml, "
    "the pinned tool installer with an exact name@X.Y.Z and fallback: none, "
    "the canonical pip install with no env, a pure .github/ci tool run with "
    "allowlisted env; any timeout-minutes: a positive integer literal; no if:, and "
    "continue-on-error: true only on an advisory tool)"
)


def _step_refusal_detail(st: Step) -> list[str]:
    """Why a tree-naming step is not a `ClosedStep`, as far as a single key
    says (the shape itself is named by `CLOSED_SHAPES_NOTE`)."""
    detail = []
    if "working-directory" in st.raw:
        detail.append("under a working-directory:")
    for key in sorted(MASKING_KEYS & set(st.raw)):
        detail.append(f"with {key}: (its verdict could be masked)")
    timeout = _optional_timeout(st.raw)
    if isinstance(timeout, str):
        detail.append(f"with {timeout}")
    bad = _unadmitted_env_keys(st.raw, EnvScope.STEP)
    if bad:
        detail.append(f"with env {bad}")
    return detail


@dataclass(frozen=True)
class ToolJob:
    """A job that names `.github/ci/**`, parsed once.

    `steps` are the job's steps up to and including its last one naming the
    tree, every one a `ClosedStep`; `runner` a `RunnerLabel`; `timeout` a
    `Timeout` if any; every job key in `TOOL_JOB_KEYS` save `masking`, the
    job-level masking keys, which every `ToolStep`'s role must admit on a job
    (`ROLE_MASKING`; a job with no `ToolStep` admits none). A job carrying
    one is terminal: no job needs it, since a skipped job skips its
    dependents and each of them then reports success. A job with a VERDICT
    step carries no `needs:` at all — the same skip-then-report-success hole
    reopens transitively through any ancestor's `if:`, not only through this
    job's own masking, so a verdict job depends on nothing.
    """

    runner: RunnerLabel
    timeout: Timeout | None
    steps: tuple[ClosedStep, ...]
    masking: frozenset[str]

    @staticmethod
    def parse(
        wf: Workflow, job: WorkflowJob, steps: list[Step], jloc: str, root: str
    ) -> ToolJob | list[str] | None:
        """The job as a `ToolJob`, its refusals, or None when no step names
        the tree (the job is then not a tool job).

        In a head-free workflow (`Workspace.NONE`) no checkout exists for a
        step to rewrite, so the step half — each tree-naming step closed and
        after closed steps only — is not asked; the job half still is, with
        the job read as a verdict job (no masking key, no `needs:`), since
        nothing in it runs a `ToolStep` whose role could admit either."""
        head_free_job = wf.workspace is Workspace.NONE
        refusals: list[str] = []
        closed: list[ClosedStep] = []
        prefix: list[ClosedStep] = []
        tainted: Step | None = None
        referenced = False
        for st in steps:
            shape = parse_closed_step(st, root)
            if shape is not None and tainted is None:
                closed.append(shape)
            hit = _tree_reference(st.raw, st.run, jloc)
            if hit is not None:
                referenced = True
                if head_free_job:
                    continue
                prefix = list(closed)
                stloc = f"{jloc} step {st.label!r}"
                if tainted is not None:
                    refusals.append(
                        f"{stloc} names {hit!r} after step {tainted.label!r}, which is outside "
                        f"{CLOSED_SHAPES_NOTE} — an earlier step could have rewritten "
                        f"{PROTECTED_TREE}/ or the job's environment; refused"
                    )
                if shape is None:
                    detail = _step_refusal_detail(st)
                    note = f" ({', '.join(detail)})" if detail else ""
                    refusals.append(
                        f"{stloc} names {hit!r} but is not itself one of {CLOSED_SHAPES_NOTE}{note} "
                        f"— only those may name {PROTECTED_TREE}/; refused"
                    )
            if tainted is None and shape is None:
                tainted = st
        if not referenced:
            return None
        raw = job.raw
        runs_on = raw.get("runs-on")
        runner = RunnerLabel.parse(runs_on)
        if runner is None:
            refusals.append(
                f"{jloc} runs {PROTECTED_TREE}/ on runs-on {runs_on!r}, not one literal "
                "GitHub-hosted Ubuntu label (a fresh virtual machine per job, bash by default); refused"
            )
        for key in sorted(str(k) for k in raw):
            if key in TOOL_JOB_KEYS or key in MASKING_KEYS:
                continue
            keyed_env = ADMIN_ENVIRONMENT_JOBS.get((wf.fname, job.job_id))
            if key == "environment" and keyed_env is not None and raw[key] == keyed_env:
                # The one keyed exception: the environment's secret is the
                # tool's own token, and check 8 holds its name to this job.
                continue
            if key in ("container", "services"):
                refusals.append(
                    f"{jloc} runs {PROTECTED_TREE}/ with a job {key}: — its filesystem and "
                    "processes outlive this job's steps; refused"
                )
            else:
                refusals.append(
                    f"{jloc} runs {PROTECTED_TREE}/ with a job {key}:, outside the tool job keys "
                    "(TOOL_JOB_KEYS) — it could expand, cancel, re-scope, or re-home the job "
                    "outside this check; refused"
                )
        timeout = _optional_timeout(raw)
        if isinstance(timeout, str):
            refusals.append(f"{jloc} runs {PROTECTED_TREE}/ with a job {timeout}; refused")
            timeout = None
        masking = frozenset(raw) & MASKING_KEYS
        tools = [s for s in prefix if isinstance(s, ToolStep)]
        admitted = frozenset(MASKING_KEYS)
        for t in tools:
            admitted &= ROLE_MASKING[t.role].job
        if not tools:
            admitted = frozenset()
        for key in sorted(masking):
            if key in admitted and _masking_value_admitted(key, raw[key]):
                continue
            verdicts = sorted({t.run.tool.name for t in tools if not ROLE_MASKING[t.role].job >= {key}})
            refusals.append(
                f"{jloc} runs {PROTECTED_TREE}/ with a job {key}: {raw[key]!r} — a skipped or "
                "failure-ignored job reports success to required checks (and skips the jobs "
                f"that need it), so it may mask the verdict of {verdicts or 'its steps'}; "
                "only an output tool's terminal job admits a job if:; refused"
            )
        if masking:
            dependents = sorted(j.job_id for j in wf.jobs if job.job_id in j.needs)
            if dependents:
                refusals.append(
                    f"{jloc} runs {PROTECTED_TREE}/ with a job {'/'.join(sorted(masking))}: but "
                    f"job(s) {dependents} need it — a skipped job skips its dependents, which "
                    "then report success; refused"
                )
        job_needs = list(job.needs)
        if job_needs and (head_free_job or any(not ROLE_MASKING[t.role].job for t in tools)):
            refusals.append(
                f"{jloc} runs {PROTECTED_TREE}/ with needs: {job_needs!r} — a job whose tool "
                "admits no job masking (a verdict, or an advisory that steers other jobs) "
                "may depend on nothing: GitHub skips a job whose need is itself skipped, "
                "directly or through that need's own needs, the instant ANY job in the chain "
                "carries an if: (of any value), and a skipped required check reports success; "
                "refused"
            )
        for scope, container in ((EnvScope.WORKFLOW, wf.doc), (EnvScope.JOB, raw)):
            d = container.get("defaults")
            r = d.get("run") if isinstance(d, dict) else None
            if isinstance(r, dict) and "working-directory" in r:
                refusals.append(
                    f"{jloc} runs {PROTECTED_TREE}/ under a {scope.value} defaults.run.working-directory "
                    "— its relative paths would resolve outside the workspace; refused"
                )
            if isinstance(r, dict) and r.get("shell", "bash") != "bash":
                refusals.append(
                    f"{jloc} runs {PROTECTED_TREE}/ under a {scope.value} defaults.run.shell "
                    f"{r.get('shell')!r} — a tool run is read as bash; refused"
                )
            bad = _unadmitted_env_keys(container, scope)
            if bad:
                refusals.append(
                    f"{jloc} runs {PROTECTED_TREE}/ with {scope.value} env {bad}, outside the "
                    "tool env allowlist (TOOL_ENV_ALLOWLIST); refused"
                )
        if refusals or runner is None:
            return refusals
        return ToolJob(runner, timeout, tuple(prefix), masking)


def _check_tool_job(
    wf: Workflow, job: WorkflowJob, steps: list[Step], jloc: str, root: str, errors: list[str]
) -> None:
    """The ordering rule of check 7 for one job: a job naming `.github/ci/**`
    must parse as a `ToolJob` (closed steps up to its last tree reference, a
    fresh hosted Ubuntu runner, workspace-root paths, allowlisted env and job
    keys, and masking only where every tool's role admits it)."""
    parsed = ToolJob.parse(wf, job, steps, jloc, root)
    if isinstance(parsed, list):
        errors.extend(parsed)


@dataclass(frozen=True)
class LocalAction:
    """A resolved local composite action. `id` is its identity: the
    repo-root-relative path, normalized (`./x/`, `./x`, `./a/../x` are one
    path) and byte-exact — two paths case-fold-equal but not byte-equal are
    refused outright (macOS and Windows runners resolve them to one
    directory), so identity never needs folding. `display` is the path as
    written for messages, `doc` the parsed action document."""

    id: str
    display: str
    steps: list[Step]
    doc: dict


def _local_action_path(uses: str | None) -> str | None:
    """The normalized repo-root-relative path of a local `uses: ./...`
    reference, or None when `uses` is not local (a pinned third-party
    action, `docker://...`). GitHub resolves a local `uses:` against the
    repository root regardless of which file contains it."""
    if uses is None or not uses.startswith("./"):
        return None
    return posixpath.normpath(uses[2:])


class LocalActions:
    """Every local action reachable from a `uses: ./...`, resolved on disk
    the way GitHub does (repo root, then `action.yml`, then `action.yaml`).
    Resolution is the graph: nothing is discovered by glob, so no reference
    can point at an action this pass never read. Anything it cannot read as
    a composite is refused, never taken to be clean."""

    def __init__(self, root: str, policy: StepPolicy, errors: list[str]):
        self.root = root
        self.policy = policy
        self.errors = errors
        self._by_id: dict[str, LocalAction | None] = {}
        self._folded: dict[str, str] = {}
        self._closed: set[str] = set()

    def resolved(self) -> list[LocalAction]:
        """Every local action this pass resolved and loaded, by id."""
        return [a for _, a in sorted(self._by_id.items()) if a is not None]

    def lookup(self, uses: str | None) -> LocalAction | None:
        """The already-resolved action behind a local `uses:`, or None."""
        rel = _local_action_path(uses)
        return None if rel is None else self._by_id.get(rel)

    def disk_dir(self, rel: str) -> str:
        # `root` is the `.github` directory; the repository root is its parent.
        return os.path.join(os.path.dirname(self.root), rel)

    def _exact_on_disk(self, rel: str, shown: str, loc: str) -> bool:
        """Every component of `rel` present on disk is present byte-exactly,
        with no case-fold-equal sibling. A missing tail is left to `_load`."""
        parent = os.path.dirname(self.root)
        for part in rel.split("/"):
            try:
                entries = os.listdir(parent)
            except OSError:
                return True
            twins = sorted(e for e in entries if e.casefold() == part.casefold())
            if len(twins) > 1:
                self.errors.append(
                    f"{loc}: local action {shown!r} passes through {parent!r}, which holds "
                    f"case-fold-equal entries {twins} — ambiguous on a case-insensitive "
                    "runner; refused"
                )
                return False
            if twins and twins[0] != part:
                self.errors.append(
                    f"{loc}: local action {shown!r} names {part!r} but the directory holds "
                    f"{twins[0]!r} — identity is byte-exact; refused"
                )
                return False
            parent = os.path.join(parent, part)
        return True

    def audit_case_collisions(self, top: str, loc: str) -> None:
        """Refuse any directory under `top` holding two case-fold-equal
        entries, referenced or not: a case-insensitive checkout merges them."""
        for d, dirs, files in os.walk(top):
            dirs.sort()
            seen: dict[str, str] = {}
            for e in sorted(dirs + files):
                first = seen.setdefault(e.casefold(), e)
                if first != e:
                    self.errors.append(
                        f"{loc}: {d!r} holds case-fold-equal entries {first!r} and {e!r} — "
                        "a case-insensitive runner resolves both to one path; refused"
                    )

    def resolve(self, uses: str | None, loc: str) -> LocalAction | None:
        """The composite behind a local `uses:`, or None (not local, or
        refused — the refusal is recorded)."""
        rel = _local_action_path(uses)
        if rel is None:
            return None
        if rel in self._by_id:
            return self._by_id[rel]
        self._by_id[rel] = None
        other = self._folded.setdefault(rel.casefold(), rel)
        if other != rel:
            self.errors.append(
                f"{loc}: local action {uses!r} is case-fold-equal to {other!r} but not "
                "byte-equal — a case-insensitive runner resolves both to one directory; refused"
            )
            return None
        if rel in (".", "..") or rel.startswith("../") or os.path.isabs(rel):
            self.errors.append(f"{loc}: local action {uses!r} escapes the repository root; refused")
            return None
        if not self._exact_on_disk(rel, uses or rel, loc):
            return None
        action = self._load(rel, uses or rel, loc)
        self._by_id[rel] = action
        if action is not None:
            outside_steps = {k: v for k, v in action.doc.items() if k != "runs"}
            outside_steps["runs"] = {k: v for k, v in action.doc["runs"].items() if k != "steps"}
            _audit_scalars(outside_steps, f"{action.display}/action.yml:", self.policy, self.errors, step=False)
            for st in action.steps:
                sloc = f"{action.display}/action.yml: step {st.label!r}"
                _audit_step(st, sloc, self.policy, self.errors)
                hit = _tree_reference(st.raw, st.run, sloc)
                if hit is not None:
                    self.errors.append(
                        f"{sloc} names {hit!r} — a composite step runs wherever the action "
                        f"is used, outside the ordering rule for {PROTECTED_TREE}/; refused"
                    )
        return action

    def _load(self, rel: str, shown: str, loc: str) -> LocalAction | None:
        d = self.disk_dir(rel)
        found = [
            os.path.join(d, n) for n in ("action.yml", "action.yaml") if os.path.isfile(os.path.join(d, n))
        ]
        if not found:
            self.errors.append(
                f"{loc}: local action {shown!r} does not exist (no action.yml/action.yaml "
                f"at {d}) — an unresolved action cannot be audited; refused"
            )
            return None
        if len(found) > 1:
            self.errors.append(
                f"{loc}: local action {shown!r} has both action.yml and action.yaml — "
                "ambiguous; refused"
            )
            return None
        path = found[0]
        try:
            doc = _read_action(path)
        except yaml.YAMLError as e:
            self.errors.append(f"{path} is not valid YAML: {e}")
            return None
        if not isinstance(doc, dict):
            _refuse_shape(path, "the action document", "a mapping", doc, self.errors)
            return None
        runs = doc.get("runs")
        if not isinstance(runs, dict):
            _refuse_shape(path, "runs:", "a mapping", runs, self.errors)
            return None
        if runs.get("using") != "composite":
            self.errors.append(
                f"{path}: `runs.using` must be 'composite' (got {runs.get('using')!r}) — a "
                "node/docker local action is opaque to this check; refused"
            )
            return None
        display = "./" + rel
        return LocalAction(rel, display, _typed_steps(runs, path, self.errors), doc)

    def close(self, action: LocalAction, loc: str) -> None:
        """Resolve, and so audit, every local action `action` transitively
        `uses:`. A cycle or a chain past `LOCAL_ACTION_DEPTH_LIMIT` is refused."""
        self._walk(action, loc, 0, frozenset())

    def _walk(self, action: LocalAction, loc: str, depth: int, stack: frozenset[str]) -> None:
        if action.id in self._closed:
            return
        if action.id in stack:
            self.errors.append(f"{loc}: local action cycle through {action.display}; refused")
            return
        if depth >= LOCAL_ACTION_DEPTH_LIMIT:
            self.errors.append(
                f"{loc}: local action nesting exceeds {LOCAL_ACTION_DEPTH_LIMIT} levels at "
                f"{action.display} — the chain cannot be audited; refused"
            )
            return
        for st in action.steps:
            child = self.resolve(st.uses, f"{action.display}/action.yml: step {st.label!r}")
            if child is not None:
                self._walk(child, loc, depth + 1, stack | {action.id})
        self._closed.add(action.id)


def _check_mold_composite(actions: LocalActions, repo: str, errors: list[str]) -> None:
    """The mold composite installs a linker every build job trusts, so its
    shape is pinned: one `bash` step whose `run:` opens with `set -euo
    pipefail`, pins a 64-hex digest in every `digest=` arm, and runs the one
    `sha256sum --check --strict` line before any `tar`/`ln` line. A reordered
    or dropped verification is refused. Skipped when the composite is absent
    (every `uses:` of it then fails to resolve on its own)."""
    if not os.path.isfile(os.path.join(repo, MOLD_COMPOSITE_USES[2:], "action.yml")):
        return
    action = actions.resolve(MOLD_COMPOSITE_USES, "mold composite self-check")
    if action is None:
        return
    where = f"{action.display}/action.yml"
    steps = action.doc["runs"].get("steps")
    if not isinstance(steps, list) or len(steps) != 1:
        errors.append(f"{where}: the mold composite has exactly one step, got {steps!r}; refused")
        return
    (step,) = steps
    run = step.get("run") if isinstance(step, dict) else None
    if not (isinstance(step, dict) and set(step) <= {"name", "shell", "run"} and step.get("shell") == "bash"):
        errors.append(f"{where}: the mold step must be {{name?, shell: bash, run}} (got {step!r}); refused")
        return
    if not isinstance(run, str):
        errors.append(f"{where}: the mold step's run: must be a string; refused")
        return
    lines = [ln.strip() for ln in run.splitlines()]
    if not lines or lines[0] != "set -euo pipefail":
        errors.append(f"{where}: the mold run: must open with `set -euo pipefail`; refused")
    arms = [ln for ln in lines if "digest=" in ln]
    if not arms or any(not MOLD_DIGEST_ARM_RE.fullmatch(ln) for ln in arms):
        errors.append(f"{where}: every mold `digest=` line must be `<arch>) digest=<64-hex> ;;` (got {arms!r}); refused")
    verify = [i for i, ln in enumerate(lines) if MOLD_VERIFY_LINE in ln]
    install = [i for i, ln in enumerate(lines) if MOLD_INSTALL_WORD_RE.search(ln)]
    if len(verify) != 1 or not install or min(install) < verify[0]:
        errors.append(
            f"{where}: the mold run: must hold one `{MOLD_VERIFY_LINE}` line before every "
            "`tar`/`ln` line — an unverified tarball would install; refused"
        )


def _job_sub_env_scopes(job_raw: dict, loc: str, errors: list[str]) -> list[tuple[str, dict]]:
    """(scope-name, raw-container) pairs for a job's `container:` and each
    `services.<id>:` sub-scope — each may carry its own `env:` a
    rustc-wiring key could hide in, same as the job's own `env:`. A
    string `container:` (image only) has no env; any other non-mapping
    shape is refused."""
    scopes: list[tuple[str, dict]] = []
    if "container" in job_raw:
        container = job_raw["container"]
        if isinstance(container, dict):
            scopes.append(("container", container))
            _refuse_unpinned_image(container.get("image"), f"{loc} container", errors)
        elif isinstance(container, str):
            _refuse_unpinned_image(container, f"{loc} container", errors)
        else:
            _refuse_shape(loc, "container:", "a mapping or image string", container, errors)
    if "services" in job_raw:
        services = job_raw["services"]
        if not isinstance(services, dict):
            _refuse_shape(loc, "services:", "a mapping", services, errors)
        else:
            for sid, svc in services.items():
                if isinstance(svc, dict):
                    scopes.append((f"service {sid!r}", svc))
                    _refuse_unpinned_image(svc.get("image"), f"{loc} service {sid!r}", errors)
                else:
                    _refuse_shape(loc, f"service {sid!r}", "a mapping", svc, errors)
    return scopes


def check_workflow_steps(wfs: WorkflowSet, errors: list[str]) -> LocalActions:
    """Checks 6 and 7 over every step of every workflow and reachable local action.
    Returns the resolved local actions, the traversal check 24 reads.

    No job wraps or replaces rustc, and only `main` saves a
    cache. Refused:
      (a) a step (in a workflow or reachable local action) running a
          `CACHE_WRITERS` action (case-folded, any ref) that its row does not
          hold to saving only on `main`, or a subpath of a listed repo that
          no row models;
      (b) an `env:` key naming a wrapper var or a rustc-replacing var
          (`RUSTC`, `CARGO_BUILD_RUSTC`) (case-folded) at workflow, job,
          container, service, or step scope, in a workflow or any reachable
          local action; an `env:` that is present but not a plain mapping is
          refused outright;
      (c) free text naming a wrapper var, a rustc-replacing var, or cargo's
          `rustc-wrapper` spelling in any string key or value of a workflow,
          job, step, or local action's metadata (`run:`, `shell:`, `env:`,
          `with:`, `name:`, `if:`, `strategy.matrix`, `on.*.inputs`,
          `defaults.run.shell`, any nesting up to STRING_SCALAR_DEPTH_LIMIT)
          — any syntax, `$GITHUB_ENV` or not (YAML comments are not values
          and are never read);
      (e) a third-party `uses:` not pinned to a 40-hex commit SHA, a
          `docker://` `uses:` or a job `container:`/`services:` image not
          pinned to a sha256 digest;
      (f) any text (every place (c) reads) naming, in any case or syntax,
          GITHUB_ENV/PATH/STATE/OUTPUT/STEP_SUMMARY (an append to
          GITHUB_OUTPUT/GITHUB_STEP_SUMMARY by exact name excepted), the
          runner's command files, `ACTIONS_ALLOW_UNSECURE_COMMANDS`, or a
          legacy `::` command; a `github`/`env` expression access other
          than a literal `.name`, or `github.<command-file property>`; a
          `GITHUB_WORKSPACE` other than a plain read; and any reference to
          `ci/github-env.sh` other than its canonical call in a step's
          `run:` with a bare key listed in `ci/github-env-allowlist.txt`
          (itself validated: `CI_JOB_[A-Z0-9_]+`, and no wiring, runner,
          toolchain, loader, or interpreter key);
      (g) a `pip install` other than `--require-hashes --only-binary :all:
          -r $GITHUB_WORKSPACE/.github/ci/requirements.txt` with that one
          file exactly once, and any `pipx`/`easy_install`, judged on
          quote-removed words (`p""ip` is `pip`);
      (h) a `shell:` or `defaults.run.shell` other than bash, pwsh, or
          powershell, bare (any other value is a command template);
      (i) the ordering rule (`_check_tool_job`): a step naming
          `.github/ci/**` that is not itself a `ClosedStep`
          (`parse_closed_step`), or that runs after any step outside them —
          any other step may rewrite the tree or the job's environment
          first, so the tools' trust is monotone taint, not a list of write
          spellings. Every shape is an allowlist: a tool step is one
          `ToolRun` (`python3`/`bash`/direct, one `TreeFile` present on
          disk, bare flags; no `${{ }}`, operator, redirection, or second
          line); an action or pip step carries no `env:`; every workflow,
          job, and tool-step `env:` key is a `ToolEnvKey` of
          `TOOL_ENV_ALLOWLIST` for its scope. A job that runs the tree must
          parse as a `ToolJob`: a runs-on other than one literal
          GitHub-hosted Ubuntu label (`RunnerLabel`), a job key outside
          `TOOL_JOB_KEYS`, a `timeout-minutes` that is not a positive integer
          literal (`Timeout`), a masking key its tools' roles do not admit,
          a job `if:` on a job another job needs, a `needs:` on a job with a
          VERDICT or ADVISORY step (a skipped ancestor, anywhere up the `needs:` chain,
          skips it too, and a skipped required check reports success), a
          `working-directory` at step or defaults scope, or a
          `defaults.run.shell` other than bash is refused. In every job, a
          `working-directory` (step, composite
          step, or defaults) assembled at run time or with a `.github`
          component, as written (`\\` read as `/`) or resolved on disk, is
          refused: a relative `ci/...` under it names the tree unspelled.
          The raw-text scan reads `\\` as `/`. The canonical
          `ci/github-env.sh` call is not a reference: a step after a
          non-closed step already runs arbitrary code with the env file
          open, so the helper grants it nothing, and the helper is not a
          verdict. A composite step naming the tree is refused (it runs
          wherever the action is used). Beneath (i), a quote-removed scan
          (brace expansion, wrapper flags, `xargs`, `sh -c` text, and a
          shell fed unseen standard input all resolved) refuses a write into
          the tree as defence in depth. Both guard a checked-out tree: in a
          head-free workflow (`Workspace.NONE`, from `head_free`) no step
          or job `uses:` anything and nothing runs `git`, so no checkout
          exists; there only the job half of (i) is asked, the job read as
          a verdict job (`ToolJob.parse`), and the write scan is not run;
      (j) any `${{ }}` in a shell-text position (`ShellTextPosition`): a
          step's `run:` (workflow or local composite), the `with.script`
          of an `actions/github-script` step (case-folded, any ref), and
          every action input named in `ACTION_SHELL_INPUTS` (a VM action's
          `with.run`/`with.prepare`, any action's `with.command`). The
          runner expands an expression before the interpreter parses the
          text, so its value, whatever context it reads, would become
          syntax; every value enters through `env:` and is read as
          `"$NAME"` (bash), `$env:NAME` (pwsh), or `process.env.NAME`.
          A quote-removed word in `EVAL_WORDS` (`eval`, pwsh
          `Invoke-Expression`/`iex`) in a `run:` or an action shell input
          (here-document bodies included) is refused too: it re-parses an
          `env:` value as shell.
    Every local `uses: ./...` is resolved on disk from the repo root
    (`action.yml`, then `action.yaml`); an unresolvable, ambiguous, non-
    composite (node/docker), cyclic, or over-deep (> LOCAL_ACTION_DEPTH_LIMIT)
    reference is refused. Identity is the normalized, byte-exact path: a
    reference, or any entry under `.github/actions/` referenced or not, that
    is case-fold-equal to another path but not byte-equal is refused. A
    job-level `uses:` (reusable workflow, local or remote) is refused. A
    malformed shape (`jobs:`, `steps:`, a job, a step, `env:`, `defaults:`,
    `container:`, `services:`) is refused, never skipped.

    LIMIT — static YAML cannot see, and this check does NOT prove absent:
      - a third-party action that itself exports a wrapper into the job, or
        one that `CACHE_FREE` classifies as saving no cache yet saves one;
      - a repo script or interpreter snippet invoked from `run:` (`run:
        tools/ci/wire.sh`, `python -c ...`) that writes a wrapper or the env
        file under a name it assembles at run time, or a package manager
        (npm, cargo, apt, docker) fetching by a movable name;
      - an `env:`/`with:` value whose key name arrives only through `${{ }}`
        (`vars`, `secrets`, outputs);
      - a rustc replacement outside the named keys (a `PATH` entry shadowing
        `rustc`, a `rustup` toolchain override, a linker/runner setting);
      - run-time string assembly inside `run:` that builds a command-file
        name or a command the text scan never sees whole: a
        variable name concatenated from parts, `${!x}` indirection, a glob
        over the runner temp directory, a decoded payload piped to a shell;
      - what a step writes into GITHUB_OUTPUT (content, a multiline
        delimiter) and how a later `${{ steps.*.outputs.* }}` in a
        non-shell position (`with:`, `if:`) uses it;
      - under (j), an `env:` value a script hands to a program that parses
        its argument as code (`bash -c "$X"`, `sh -c`, `python -c`, a
        template engine): legitimate tools take author-written `-c` text,
        so the verifier cannot tell the two apart; and interpreter
        variables (`PYTHON*`) that steer the canonical pip install;
      - a `run:` that reads a runner variable (`$GITHUB_EVENT_NAME`,
        `$GITHUB_REF`, ..) in the shell rather than through `${{ }}`: the
        text scan here does not model it (check 23 refuses the literal names
        in its region only);
      - shadowing a checked command by means other than a shell function or
        alias written in the same `run:` (a `PATH` entry, `BASH_ENV`, a
        sourced file);
      - under (i), a runner that carries a GitHub-hosted label but is not
        one: the label test assumes the repository registers no self-hosted
        runner (it registers none; one labelled `ubuntu-latest` would keep
        its disk across jobs); a step that runs the tree spelled so no word
        names it (`${d}hub/ci`, a relative path after `cd .github`, a
        pure-wildcard `.*/ci`) is not seen as a tool step, so its verdict is
        not one this rule vouches for; and, for the same reason, a symlink
        to the tree created at run time by an unrecognised step earlier in
        the same job (a hosted runner is a fresh machine per job, so no
        other job's link survives into it) and then run through a path no
        word spells as the tree;
      - in the defence-in-depth write scan beneath (i) (these are closed
        only because (i) refuses the tool after any such step): a path the
        words do not spell (`d=.git; ${d}hub/ci`, a relative path after
        `cd`), an interpreter snippet, an archive extractor, `find -exec`,
        a whole-tree `git checkout`/`git reset`, an action's `with:`, and
        pwsh text (lexed as POSIX);
      - an attacker-controlled `${{ github.event.* }}` value interpolated
        straight into `run:` text (passing it through `env:` is the safe form);
      - a legacy `::set-env` command assembled by the shell at run time (the
        quote-concatenated `::set-""env` spelling is refused);
      - installers that fetch without pip's hash checking beyond the refused
        `setup.py install`, `uv pip`, `uv tool`, `uvx`, `pipx`, and
        `easy_install`;
      - `run: true` (or any non-`run:` step form) is not a `ToolRun` and so
        is not a tool step at all — it neither names the tree nor is
        refused for failing to (a required job is held to a decider by
        check 1c, not here);
      - which tool a required context is meant to report is trusted: check
        1c proves that some admitted decider ran, not that it is the right
        one.
    Those are review-gated, not machine-gated.
    """
    root = wfs.root
    start = len(errors)
    policy = StepPolicy(
        load_github_env_allowlist(errors, root), os.path.dirname(os.path.abspath(root)), Workspace.CHECKOUT
    )
    actions = LocalActions(root, policy, errors)
    _check_mold_composite(actions, os.path.dirname(os.path.abspath(root)), errors)

    # Defence in depth: every action on disk under `.github/actions/` is
    # audited even when nothing references it yet. Reachability never relies
    # on this list — it comes from resolving each `uses:`.
    actions.audit_case_collisions(os.path.join(root, "actions"), "local action audit")
    for pattern in ("action.yml", "action.yaml"):
        for path in sorted(glob.glob(os.path.join(root, "actions", "**", pattern), recursive=True)):
            rel = os.path.relpath(os.path.dirname(path), root).replace(os.sep, "/")
            actions.resolve(f"./.github/{rel}", "local action audit")

    base_policy = policy
    for wf in wfs.workflows:
        policy = replace(base_policy, workspace=wf.workspace)
        triggers = _triggers(wf.doc)
        foreign = "an unrecognised `on:`" if triggers is None else ", ".join(sorted(triggers - CACHE_SAVE_TRIGGERS))
        wloc = f"{wf.fname}: workflow-level"
        _refuse_env_keys(_scoped_env(wf.doc, f"{wloc} env", errors), wloc, errors)
        _audit_defaults(wf.doc, wf.fname, policy.repo_top, errors)
        _audit_scalars({k: v for k, v in wf.doc.items() if k != "jobs"}, wloc, policy, errors, step=False)
        for job in wf.jobs:
            jloc = f"{wf.fname}: job {job.job_id!r}"
            _refuse_env_keys(_scoped_env(job.raw, f"{jloc} env", errors), jloc, errors)
            _audit_defaults(job.raw, jloc, policy.repo_top, errors)
            _audit_scalars({k: v for k, v in job.raw.items() if k != "steps"}, jloc, policy, errors, step=False)
            for scope_name, scope_raw in _job_sub_env_scopes(job.raw, jloc, errors):
                sloc = f"{jloc} {scope_name}"
                _refuse_env_keys(_scoped_env(scope_raw, f"{sloc} env", errors), sloc, errors)
            if "uses" in job.raw:
                errors.append(
                    f"{jloc}: calls a reusable workflow ({job.raw['uses']!r}) — its jobs "
                    "are outside this check; refused"
                )
            steps = _typed_steps(job.raw, jloc, errors)
            for st in steps:
                stloc = f"{jloc} step {st.label!r}"
                _audit_step(st, stloc, policy, errors)
                action = actions.resolve(st.uses, stloc)
                if action is not None:
                    actions.close(action, stloc)
                if not _reaches_cache_save(st, actions):
                    continue
                if foreign:
                    errors.append(
                        f"{stloc} saves a cache on `main`, but the workflow also runs on {foreign}, where "
                        "`github.ref` is the default branch while the run handles content no push to it made, "
                        "so the save writes the cache `main` and release runs restore; refused"
                    )
                off_path = _off_cache_path(wf, job, triggers)
                if off_path is not None:
                    errors.append(
                        f"{stloc} saves a cache off the pull-request and merge-queue path: {off_path}; "
                        "its entry evicts the caches those runs read on every run (one LRU store under "
                        "the 10 GB cap); refused"
                    )
            _check_tool_job(wf, job, steps, jloc, root, errors)

    # One defect reached from several sites is reported once.
    own = list(dict.fromkeys(errors[start:]))
    del errors[start:]
    errors.extend(own)
    return actions


# Check 24: what each `action_metadata` refusal kind is as a typed refusal.
_METADATA_REFUSAL_KIND: dict[action_metadata.RefusalKind, ErrorKind] = {
    action_metadata.RefusalKind.MALFORMED: ErrorKind.ACTION_METADATA_MALFORMED,
    action_metadata.RefusalKind.UNPROVEN: ErrorKind.ACTION_METADATA_UNPROVEN,
}
ACTION_METADATA_DIR = action_metadata.RECORDS_DIR
# A `docker://` step runs an image, not an action: no metadata declares an
# input, and the runner reads only `args` and `entrypoint`.
_DOCKER_STEP_INPUTS = action_metadata.ActionInputs(frozenset(), frozenset(), frozenset(), docker=True)


def _action_steps(wfs: WorkflowSet, actions: LocalActions) -> list[tuple[str, str, Step]]:
    """(file, location, step) for every workflow step and every step of a
    local action check 6 resolved: the one traversal checks 6 and 24 share.
    Shape refusals are check 6's and are not repeated here."""
    out: list[tuple[str, str, Step]] = []
    for wf in wfs.workflows:
        for job in wf.jobs:
            for st in _typed_steps(job.raw, "", []):
                out.append((wf.fname, f"job {job.job_id!r} step {st.label!r}", st))
    for action in actions.resolved():
        for st in action.steps:
            out.append((f"{action.display}/action.yml", f"step {st.label!r}", st))
    return out


def remote_pins(root: str = REPO_ROOT) -> set[action_metadata.RemotePin]:
    """Every pinned remote action a workflow or reachable local action
    `uses:`, read through check 6's traversal (`action_metadata.py --write`
    enumerates the records to fetch from it)."""
    scratch: list[str] = []
    wfs = WorkflowSet.load(root)
    actions = check_workflow_steps(wfs, scratch)
    pins: set[action_metadata.RemotePin] = set()
    for _, _, st in _action_steps(wfs, actions):
        if st.uses is not None and PINNED_REMOTE_USES_RE.match(st.uses):
            pin = action_metadata.RemotePin.parse(st.uses)
            if isinstance(pin, action_metadata.RemotePin):
                pins.add(pin)
    return pins


def _check_with_keys(
    fname: str, loc: str, uses: str, with_: dict, inputs: action_metadata.ActionInputs, refuse
) -> None:
    """One step's `with:` against its action's proven inputs: every key a
    string spelled byte-exactly as a declared input (or `args`/`entrypoint`
    on a docker action), no two keys folding equal, every required input
    with no default present, and no deprecated input passed."""
    admitted = inputs.declared | (action_metadata.DOCKER_IMPLICIT_INPUTS if inputs.docker else frozenset())
    by_fold: dict[str, str] = {}
    keys: set[str] = set()
    for k in with_:
        if not isinstance(k, str):
            refuse(ErrorKind.ACTION_INPUT_UNDECLARED, fname, f"{loc} with:", f"key {k!r} is not a string and names no input; refused")
            continue
        keys.add(k)
        twin = by_fold.setdefault(action_metadata.fold_input_name(k), k)
        if twin != k:
            refuse(
                ErrorKind.ACTION_INPUT_CASE_VARIANT, fname, f"{loc} with:",
                f"keys {twin!r} and {k!r} fold equal; GitHub reads them as one input; refused",
            )
        if k in admitted:
            continue
        spelled = sorted(d for d in admitted if action_metadata.fold_input_name(d) == action_metadata.fold_input_name(k))
        if spelled:
            refuse(
                ErrorKind.ACTION_INPUT_CASE_VARIANT, fname, f"{loc} with.{k}",
                f"is a case variant of the declared input {spelled[0]!r}; spell it byte-exactly; refused",
            )
        else:
            refuse(
                ErrorKind.ACTION_INPUT_UNDECLARED, fname, f"{loc} with.{k}",
                f"is not an input {uses!r} declares (declared: {sorted(admitted)}); GitHub only warns and the "
                "setting does nothing; refused",
            )
    for name in sorted(inputs.required_no_default - keys):
        refuse(
            ErrorKind.ACTION_INPUT_REQUIRED_MISSING, fname, f"{loc} with:",
            f"omits {name!r}, an input {uses!r} requires with no default (GitHub does not enforce it); refused",
        )
    for name in sorted(inputs.deprecated.intersection(keys)):
        refuse(
            ErrorKind.ACTION_INPUT_DEPRECATED, fname, f"{loc} with.{name}",
            f"is deprecated by {uses!r} (its metadata carries a `deprecationMessage`); refused",
        )


def check_action_inputs(
    wfs: WorkflowSet,
    actions: LocalActions,
    errors: list[str],
    records_dir: str = ACTION_METADATA_DIR,
    script_actions: dict[str, ScriptAction] | None = None,
) -> None:
    """Check 24 (see the module docstring)."""
    rows = SCRIPT_ACTIONS if script_actions is None else script_actions
    shown_dir = os.path.relpath(records_dir, os.path.dirname(os.path.dirname(os.path.dirname(records_dir))))

    def refuse(kind: ErrorKind, fname: str, path: str, detail: str) -> None:
        errors.append(ManifestError(kind, fname, path, detail).render())

    steps = _action_steps(wfs, actions)
    step_uses = {st.uses for _, _, st in steps if st.uses}
    pins: dict[str, action_metadata.RemotePin] = {}
    paths_by_key: dict[action_metadata.RecordKey, set[tuple[str, ...]]] = {}
    for uses in sorted(step_uses | set(rows)):
        if not PINNED_REMOTE_USES_RE.match(uses):
            continue  # not content-pinned: refused by check 7 (a row, by check 1c)
        pin = action_metadata.RemotePin.parse(uses)
        if isinstance(pin, action_metadata.Refusal):
            refuse(ErrorKind.ACTION_METADATA_MALFORMED, "workflows", f"uses: {uses}", f"{pin.detail}; refused")
            continue
        pins[uses] = pin
        if uses in step_uses:
            paths_by_key.setdefault(pin.key, set()).add(pin.path)

    on_disk, misnamed = action_metadata.scan_records(records_dir)
    for r in misnamed:
        refuse(ErrorKind.ACTION_METADATA_MALFORMED, shown_dir, "", f"{r.detail}; refused")
    proven: dict[action_metadata.RecordKey, dict[tuple[str, ...], action_metadata.ActionInputs]] = {}
    for key, paths in sorted(paths_by_key.items()):
        where = "/".join(key)
        path = on_disk.get(key)
        if path is None:
            refuse(
                ErrorKind.ACTION_METADATA_MISSING, shown_dir, where,
                f"no record proves the inputs of this pin; run `{action_metadata.WRITE_COMMAND}` and commit the "
                "record; refused",
            )
            continue
        record = action_metadata.ActionRecord.load(path)
        got = record if isinstance(record, action_metadata.Refusal) else action_metadata.prove(key[2], paths, record)
        if isinstance(got, action_metadata.Refusal):
            refuse(
                _METADATA_REFUSAL_KIND[got.kind], shown_dir, where,
                f"{got.detail}; regenerate with `{action_metadata.WRITE_COMMAND}`, never by hand; refused",
            )
            continue
        proven[key] = got
    for key in sorted(set(on_disk) - set(paths_by_key)):
        refuse(
            ErrorKind.ACTION_METADATA_STALE, shown_dir, "/".join(key),
            f"no step uses this pin; remove the record (`{action_metadata.WRITE_COMMAND}` deletes it)",
        )

    for uses, row in sorted(rows.items()):
        pin = pins.get(uses)
        declared = None if pin is None else proven.get(pin.key, {}).get(pin.path)
        if declared is None:
            refuse(
                ErrorKind.SCRIPT_ACTION_ROW_INVALID, "verify-manifest.py", "SCRIPT_ACTIONS",
                f"{uses!r} has no proven input set to admit inputs from; refused",
            )
        elif not row.inputs <= declared.declared:
            refuse(
                ErrorKind.SCRIPT_ACTION_ROW_INVALID, "verify-manifest.py", "SCRIPT_ACTIONS",
                f"{uses!r} admits {sorted(row.inputs - declared.declared)}, which the pinned action does not "
                f"declare (it declares {sorted(declared.declared)}); refused",
            )

    for fname, loc, st in steps:
        with_ = st.raw.get("with", {})
        if not isinstance(with_, dict):
            continue  # refused by check 6
        uses = st.uses
        if uses is None:
            if "with" in st.raw:
                refuse(ErrorKind.ACTION_INPUT_UNDECLARED, fname, loc, "passes `with:` but runs no action; refused")
            continue
        inputs: action_metadata.ActionInputs | None
        if uses.startswith("docker://"):
            inputs = _DOCKER_STEP_INPUTS
        elif uses.startswith("./"):
            local = actions.lookup(uses)
            if local is None:
                continue  # unresolved: refused by check 6
            parsed = action_metadata.ActionInputs.from_doc(local.doc)
            if isinstance(parsed, action_metadata.Refusal):
                refuse(ErrorKind.ACTION_METADATA_MALFORMED, f"{local.display}/action.yml", "inputs:", f"{parsed.detail}; refused")
                continue
            inputs = parsed
        else:
            pin = pins.get(uses)
            inputs = None if pin is None else proven.get(pin.key, {}).get(pin.path)
            if inputs is None:
                continue  # unpinned (check 7) or its record refused above
            _check_cache_writer(fname, loc, uses, inputs, refuse)
        _check_with_keys(fname, loc, uses, with_, inputs, refuse)


def _check_cache_writer(fname: str, loc: str, uses: str, inputs: action_metadata.ActionInputs, refuse) -> None:
    """A pinned remote action against `CACHE_WRITERS`: one declaring an
    input whose folded name contains `cache` must have a row (check 6 holds
    the step to it), any other one a `CACHE_FREE` row, and a row must name
    only inputs the action declares, or the rule it states pins nothing."""
    row = cache_keys.cache_writer(uses)
    if isinstance(row, str):
        return  # refused by check 6
    if row is None:
        cachey = sorted(d for d in inputs.declared if "cache" in action_metadata.fold_input_name(d))
        if cachey:
            refuse(
                ErrorKind.CACHE_WRITER_UNMODELLED, fname, loc,
                f"runs {uses!r}, which declares the cache inputs {cachey} but has no `CACHE_WRITERS` row holding "
                "it to saving only on main; refused",
            )
        elif cache_keys.remote_key(uses) not in cache_keys.CACHE_FREE:
            refuse(
                ErrorKind.CACHE_WRITER_UNMODELLED, fname, loc,
                f"runs {uses!r}, which neither a `CACHE_WRITERS` row holds to saving only on main nor "
                "`CACHE_FREE` classifies as saving no cache; refused",
            )
        return
    missing = sorted(k for k, _ in row.inputs if k not in inputs.declared)
    if missing:
        refuse(
            ErrorKind.CACHE_WRITER_ROW_INVALID, "cache_keys.py", "CACHE_WRITERS",
            f"the {row.name!r} row pins {missing}, which {uses!r} does not declare (it declares "
            f"{sorted(inputs.declared)}); refused",
        )


def _run_0(model: Model) -> list[str]:
    """Check 6+7: rustc wiring + cache saves; pinned CI inputs + env-file writes."""
    errors: list[str] = []
    model.products[__name__] = check_workflow_steps(model.workflows, errors)
    return errors


def _run_1(model: Model) -> list[str]:
    """Check 24: every `with:` key is an input its pinned action declares."""
    errors: list[str] = []
    actions = model.products.get(__name__)
    if not isinstance(actions, LocalActions):
        raise RuntimeError("check 24 runs only after checks 6+7 resolved the local actions")
    check_action_inputs(model.workflows, actions, errors)
    return errors


CHECKS = (
    Check('6+7', 'rustc wiring + cache saves; pinned CI inputs + env-file writes', _run_0),
    Check('24', 'every `with:` key is an input its pinned action declares', _run_1),
)
