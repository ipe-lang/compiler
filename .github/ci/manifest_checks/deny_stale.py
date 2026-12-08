"""Check 31: every `cargo deny check` fails on a stale exemption."""

from __future__ import annotations

import posixpath

from .model import Check, Model, WorkflowSet
from .shared import _joined_lines, _shell_commands


# Check 31: the cargo-deny diagnostic codes a stale exemption raises — an
# advisory or yanked ignore, a bans skip, skip-tree, wrapper, bypass, glob or
# replacement ignore, a license allowance or exception, a source or org
# allowance the judged graph never meets. cargo-deny warns on each by default.
DENY_STALE_EXEMPTION_CODES = (
    "advisory-not-detected",
    "yanked-not-detected",
    "unknown-advisory",
    "unmatched-skip",
    "unnecessary-skip",
    "unused-wrapper",
    "unmatched-wrapper",
    "unmatched-skip-root",
    "unmatched-bypass",
    "unmatched-path-bypass",
    "unmatched-glob",
    "unmatched-replacement-ignore",
    "license-not-encountered",
    "license-exception-not-encountered",
    "unmatched-source",
    "unmatched-organization",
)
# The lint re-levelling options; a short one also takes its value glued on.
_DENY_RELEVEL_LONG = ("--allow", "--warn")
_DENY_RELEVEL_SHORT = ("-A", "-W")


def _deny_check_args(words: list[str]) -> list[str] | None:
    """The words after `check` when `words` runs `cargo deny check`, else None.

    Read wherever the command sits in `words` — behind an env assignment,
    `env`, `timeout` or another wrapper — and through a `+toolchain` or cargo
    global options before `deny`: any `deny` word after a `cargo` word, or any
    `cargo-deny` word, followed by `check`. A non-deny line that matches is
    refused, never a deny line that slips past."""
    for at, word in enumerate(words):
        rest: list[str] | None = None
        if posixpath.basename(word) == "cargo-deny":
            rest = words[at + 1 :]
        elif posixpath.basename(word) == "cargo" and "deny" in words[at + 1 :]:
            after = words[at + 1 :]
            rest = after[after.index("deny") + 1 :]
        if rest is not None and "check" in rest:
            return rest[rest.index("check") + 1 :]
    return None


def _is_relevel(word: str) -> bool:
    """`word` re-levels a cargo-deny lint (`-A`/`-W`, `--allow`/`--warn`)."""
    return any(word == f or word.startswith(f + "=") for f in _DENY_RELEVEL_LONG) or any(
        word.startswith(f) for f in _DENY_RELEVEL_SHORT
    )


def _denied_codes(args: list[str]) -> tuple[set[str], list[str]]:
    """The codes `args` denies, and the re-levelling words it holds."""
    denied: set[str] = set()
    relevel: list[str] = []
    it = iter(args)
    for word in it:
        if word in ("-D", "--deny"):
            denied.add(next(it, ""))
        elif word.startswith("--deny="):
            denied.add(word[len("--deny=") :])
        elif word.startswith("-D"):
            denied.add(word[2:])
        elif _is_relevel(word):
            relevel.append(word)
    return denied, relevel


def _deny_stale_refusal(line: str, where: str) -> str | None:
    """Check 31's refusal of one shell line, or None."""
    commands = _shell_commands(line)
    if commands is None:
        if "cargo deny" not in line and "cargo-deny" not in line:
            return None
        return (
            f"check 31: {where}: `{line.strip()}` names cargo-deny but cannot be split, "
            "so its lint levels are unread; refused"
        )
    for words in commands:
        args = _deny_check_args(words)
        if args is None:
            continue
        denied, relevel = _denied_codes(args)
        if relevel:
            return (
                f"check 31: {where}: `{line.strip()}` re-levels cargo-deny lints with {relevel}, "
                "so a stale exemption may pass; refused"
            )
        missing = [c for c in DENY_STALE_EXEMPTION_CODES if c not in denied]
        if missing:
            return (
                f"check 31: {where}: `{line.strip()}` does not deny {missing}, so an exemption the "
                "judged graph never meets passes as a warning; refused"
            )
    return None


def _runs_deny_check(line: str) -> bool:
    """`line` runs `cargo deny check` (an unsplittable line never counts)."""
    commands = _shell_commands(line)
    return commands is not None and any(_deny_check_args(w) is not None for w in commands)


def check_deny_refuses_stale_exemptions(wfs: WorkflowSet, entries: object, errors: list[str]) -> None:
    """Check 31 (see the module docstring)."""
    runs = 0
    for wf in wfs.workflows:
        for job in wf.jobs:
            steps = job.raw.get("steps")
            for n, step in enumerate(steps if isinstance(steps, list) else []):
                run = step.get("run") if isinstance(step, dict) else None
                if not isinstance(run, str):
                    continue
                for line in _joined_lines(run):
                    runs += _runs_deny_check(line)
                    why = _deny_stale_refusal(line, f"{wf.fname} job `{job.job_id}` step {n}")
                    if why is not None:
                        errors.append(why)
    if runs == 0:
        errors.append("check 31: no workflow runs `cargo deny check`, so no stale exemption is ever refused; refused")
    for entry in entries if isinstance(entries, list) else []:
        local = entry.get("local") if isinstance(entry, dict) else None
        lines = local.get("run") if isinstance(local, dict) else None
        for line in lines if isinstance(lines, list) else []:
            text = line.get("cmd") if isinstance(line, dict) else line
            if not isinstance(text, str):
                continue
            for joined in _joined_lines(text):
                why = _deny_stale_refusal(joined, f"manifest `{entry.get('context')}` local.run")
                if why is not None:
                    errors.append(why)


def _run(model: Model) -> list[str]:
    """Check 31: every `cargo deny check` fails on a stale exemption."""
    errors: list[str] = []
    check_deny_refuses_stale_exemptions(model.workflows, model.entries, errors)
    return errors


CHECKS = (
    Check('31', 'every `cargo deny check` fails on a stale exemption', _run),
)
