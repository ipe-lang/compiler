"""Check 32: a gate audits the pinned set lockfile-wide; no internal entry is left without an aggregator."""

from __future__ import annotations

import os
import posixpath

from .model import Check, ManifestEntry, Model, REPO_ROOT, Workflow, WorkflowJob, WorkflowSet
from .shared import _always_runs, _joined_lines, _load_toml, _shell_commands


# Check 32: the one lockfile the pinned dependency set lives in, and the
# `cargo audit` options a gating audit step may carry: a `--file` naming it
# (optional, the default) and the `--deny warnings` it must carry, so an
# unsound, unmaintained or yanked package fails the gate like a vulnerability.
PINNED_SET_LOCK = "Cargo.lock"
AUDIT_DENY_LEVEL = "warnings"
_AUDIT_OPTIONS = {"--file": "file", "-f": "file", "--deny": "deny", "-D": "deny"}
# The only `.cargo/audit.toml` content: `[advisories].ignore`. Every other
# key (`severity_threshold`, `informational_warnings`, `[database]`,
# `[output]`, `[yanked]`, ...) re-levels or narrows what the gating audit
# reports.
_AUDIT_CONFIG_KEYS = {"advisories": frozenset({"ignore"})}
# Third-party actions that judge supply chain without a `run:` line.
_SUPPLY_CHAIN_JUDGE_ACTIONS = frozenset({
    "rustsec/audit-check",
    "actions-rs/audit-check",
    "embarkstudios/cargo-deny-action",
})


def _gating_audit_options(args: list[str]) -> dict[str, str] | None:
    """`args` (the words after `cargo audit`) read as options, or None when a
    word is no `_AUDIT_OPTIONS` option, lacks its value, or repeats one."""
    seen: dict[str, str] = {}
    at = 0
    while at < len(args):
        word = args[at]
        name, eq, value = word.partition("=")
        if not eq:
            name = word
            if at + 1 >= len(args):
                return None
            value = args[at + 1]
            at += 1
        at += 1
        key = _AUDIT_OPTIONS.get(name)
        if key is None or key in seen or (eq and name.startswith("-") and not name.startswith("--")):
            return None
        seen[key] = value
    return seen


# The keys a gating audit step may carry: no `if:`, `continue-on-error:`,
# `env:`, `shell:` or `working-directory:`, so it runs whenever its job does,
# at the repository root, as the one command its `run:` names.
_AUDIT_STEP_KEYS = frozenset({"name", "id", "run", "timeout-minutes"})


def _audit_args(words: list[str]) -> list[str] | None:
    """The words after `audit` when `words` runs cargo-audit, else None.

    Read wherever the command sits in `words`: any `audit` word after a
    `cargo` word, or any `cargo-audit` word (its own `audit` word skipped)."""
    for at, word in enumerate(words):
        base = posixpath.basename(word)
        if base == "cargo-audit":
            rest = words[at + 1 :]
            return rest[1:] if rest[:1] == ["audit"] else rest
        if base == "cargo" and "audit" in words[at + 1 :]:
            after = words[at + 1 :]
            return after[after.index("audit") + 1 :]
    return None


def _is_audit_ignore(word: str) -> bool:
    """`word` passes cargo-audit an advisory to ignore on the command line."""
    return word == "--ignore" or word.startswith("--ignore=")


def _working_directory(node: object) -> object:
    """A job's or workflow's `defaults.run.working-directory`, or None."""
    defaults = node.get("defaults") if isinstance(node, dict) else None
    run = defaults.get("run") if isinstance(defaults, dict) else None
    return run.get("working-directory") if isinstance(run, dict) else None


def _judges_supply_chain(words: list[str]) -> bool:
    """`words` runs `cargo audit` or `cargo deny ... check`."""
    if _audit_args(words) is not None:
        return True
    for at, word in enumerate(words):
        base = posixpath.basename(word)
        rest = words[at + 1 :]
        if base == "cargo-deny" or (base == "cargo" and "deny" in rest):
            return "check" in rest
    return False


def _gating_audit_refusal(wf: Workflow, job: WorkflowJob, step: dict) -> str | None:
    """Why `step` (a step of a `gate` producer job that runs cargo-audit) does
    not judge the whole pinned set on every run, or None when it does."""
    extra = sorted(set(step) - _AUDIT_STEP_KEYS)
    if extra:
        return f"the step carries {extra}, which may skip it, mask its failure or move it off the root"
    if not _always_runs(job.raw):
        return "the job carries `continue-on-error:` or a literal-false `if:`, which reports a failure as passing"
    if "if" in job.raw:
        return "the job carries an `if:`, so it can be skipped, and a skipped required check reads as passing"
    for scope, node in (("job", job.raw), ("workflow", wf.doc)):
        if _working_directory(node) is not None:
            return f"the {scope} sets `defaults.run.working-directory`, so the audit does not run at the root"
    run = step.get("run")
    lines = _joined_lines(run) if isinstance(run, str) else []
    if len(lines) != 1:
        return "the `run:` holds more than one shell line, so the audit's exit status may not be the step's"
    commands = _shell_commands(lines[0])
    if commands is None or len(commands) != 1:
        return f"`{lines[0].strip()}` is not one command, so the audit's exit status may not be the step's"
    words = commands[0]
    options = _gating_audit_options(words[2:]) if words[:2] == ["cargo", "audit"] else None
    if (
        options is None
        or options.get("deny") != AUDIT_DENY_LEVEL
        or options.get("file", PINNED_SET_LOCK) != PINNED_SET_LOCK
    ):
        return (
            f"`{lines[0].strip()}` is not `cargo audit --deny {AUDIT_DENY_LEVEL}` with at most "
            f"`--file {PINNED_SET_LOCK}`, so it may judge another lockfile, pass an unsound, "
            "unmaintained or yanked package, ignore an advisory outside `.cargo/audit.toml`, or skip "
            "the advisory fetch"
        )
    return None


def _step_scripts(step: object) -> list[str]:
    """The shell texts `step` runs: its `run:`, and the `with.run` script an
    action such as a VM runner executes."""
    if not isinstance(step, dict):
        return []
    with_ = step.get("with")
    texts = [step.get("run"), with_.get("run") if isinstance(with_, dict) else None]
    return [t for t in texts if isinstance(t, str)]


def _line_commands(line: str) -> list[list[str]]:
    """The commands of one shell line; a line `shlex` cannot split is read
    as one whitespace-split command, so a judge on it is still seen."""
    commands = _shell_commands(line)
    return [line.split()] if commands is None else commands


def _uses_judge_action(step: object) -> bool:
    """`step` runs a third-party supply-chain judge action."""
    uses = step.get("uses") if isinstance(step, dict) else None
    return isinstance(uses, str) and uses.split("@", 1)[0].lower() in _SUPPLY_CHAIN_JUDGE_ACTIONS


def _audit_config_refusals(repo: str) -> list[str]:
    """Why `.cargo/audit.toml` re-levels the audit (each key outside
    `[advisories].ignore`), empty when it only ignores."""
    doc = _load_toml(os.path.join(repo, ".cargo", "audit.toml"))
    if isinstance(doc, str):
        return [f".cargo/audit.toml {doc}"]
    out: list[str] = []
    for key, value in sorted(doc.items()):
        allowed = _AUDIT_CONFIG_KEYS.get(key)
        if allowed is None or not isinstance(value, dict):
            out.append(f".cargo/audit.toml holds `{key}`")
            continue
        out.extend(f".cargo/audit.toml holds `{key}.{sub}`" for sub in sorted(set(value) - allowed))
    return out


def check_pinned_set_audited(
    wfs: WorkflowSet, typed_entries: list[ManifestEntry], errors: list[str], root: str = REPO_ROOT
) -> None:
    """Check 32 (see the module docstring)."""
    for why in _audit_config_refusals(os.path.dirname(root)):
        errors.append(
            f"check 32: {why}; only `[advisories].ignore` may live there, since any other key "
            "re-levels, narrows or un-fetches what the gating audit reports; refused"
        )
    gates = {e.context for e in typed_entries if e.disposition == "gate"}
    gating = 0
    refusals: list[str] = []
    for wf in wfs.workflows:
        for job in wf.jobs:
            is_gate = any(ctx in gates for ctx in job.contexts)
            steps = job.raw.get("steps")
            for n, step in enumerate(steps if isinstance(steps, list) else []):
                where = f"{wf.fname} job `{job.job_id}` step {n}"
                audits = False
                for line in (ln for text in _step_scripts(step) for ln in _joined_lines(text)):
                    for words in _line_commands(line):
                        args = _audit_args(words)
                        if args is None:
                            continue
                        audits = True
                        if any(_is_audit_ignore(w) for w in args):
                            errors.append(
                                f"check 32: {where}: `{line.strip()}` ignores an advisory on the command "
                                "line; an advisory is ignored only through `.cargo/audit.toml` (check 29); "
                                "refused"
                            )
                if not (audits and is_gate):
                    continue
                why = _gating_audit_refusal(wf, job, step)
                if why is None:
                    gating += 1
                else:
                    refusals.append(f"{where}: {why}")
    if gating == 0:
        detail = "; ".join(refusals) if refusals else "no `gate` producer job runs `cargo audit`"
        errors.append(
            f"check 32: no `gate` context's producer job audits the pinned set `{PINNED_SET_LOCK}` "
            f"lockfile-wide as an unconditional root step ({detail}); every emitted lock is seeded "
            "from it, so its advisories would ship unjudged; refused"
        )
    by_context = {e.context: e for e in typed_entries}
    for wf in wfs.workflows:
        for job in wf.jobs:
            steps = job.raw.get("steps")
            judges = any(
                _uses_judge_action(step)
                or any(
                    _judges_supply_chain(words)
                    for text in _step_scripts(step)
                    for line in _joined_lines(text)
                    for words in _line_commands(line)
                )
                for step in (steps if isinstance(steps, list) else [])
            )
            if not judges:
                continue
            for ctx in job.contexts:
                entry = by_context.get(ctx)
                if entry is not None and entry.disposition == "informational":
                    errors.append(
                        f"check 32: {ctx!r} ({wf.fname} job `{job.job_id}`) runs a supply-chain judge "
                        "(`cargo audit` / `cargo deny check`) but is `informational`, so its red reaches "
                        "no merge decision and no nightly verdict; classify it `gate` or `nightly-gate` "
                        "with `guards: Security`; refused"
                    )
    for entry in typed_entries:
        if not entry.internal:
            continue
        wf = next((w for w in wfs.workflows if w.fname == entry.producer), None)
        job_ids = {j.job_id for j in wf.jobs if entry.context in j.contexts} if wf is not None else set()
        covered = any(
            other is not entry
            and not other.internal
            and other.producer == entry.producer
            and job_ids.intersection(other.aggregates)
            for other in typed_entries
        )
        if not covered:
            errors.append(
                f"check 32: {entry.context!r} is `internal: true` but no aggregator of "
                f"{entry.producer!r} names its job in `aggregates:`, so its result reaches no "
                "surface at all; refused"
            )


def _run(model: Model) -> list[str]:
    """Check 32: a gate audits the pinned set lockfile-wide; no internal entry is left without an aggregator."""
    errors: list[str] = []
    check_pinned_set_audited(model.workflows, model.typed_entries, errors)
    return errors


CHECKS = (
    Check('32', 'a gate audits the pinned set lockfile-wide; no internal entry is left without an aggregator', _run),
)
