"""Check 26: every runtime clippy row lints every target."""

from __future__ import annotations


from .model import Check, Model, WorkflowSet
from .shared import _joined_lines, _shell_commands


RUNTIME_PACKAGE = "ipe-runtime-rust"


def _clippy_flags(words: list[str]) -> list[str] | None:
    """The words a `cargo clippy` command passes cargo (those before `--`),
    or None when the command is not a `cargo clippy`."""
    for at, word in enumerate(words):
        if word != "cargo" and not word.endswith("/cargo"):
            continue
        rest = words[at + 1:]
        if rest and rest[0].startswith("+"):
            rest = rest[1:]
        if rest and rest[0] == "clippy":
            args = rest[1:]
            return args[: args.index("--")] if "--" in args else args
    return None


def _flag_values(flags: list[str], long: str, short: str | None) -> list[str]:
    """Every value `flags` gives `long` (`--x V`, `--x=V`) or `short` (`-s V`, `-sV`)."""
    values: list[str] = []
    i = 0
    while i < len(flags):
        word = flags[i]
        if word == long or word == short:
            if i + 1 < len(flags):
                values.append(flags[i + 1])
            i += 2
            continue
        if word.startswith(long + "="):
            values.append(word.removeprefix(long + "="))
        elif short is not None and word.startswith(short) and not word.startswith("--"):
            values.append(word.removeprefix(short))
        i += 1
    return values


def _clippy_reaches_runtime(flags: list[str]) -> bool:
    """Whether a `cargo clippy` with these cargo flags can lint the runtime:
    it names it, or names no package and does not exclude it."""
    packages = _flag_values(flags, "--package", "-p")
    if packages:
        return RUNTIME_PACKAGE in packages
    return RUNTIME_PACKAGE not in _flag_values(flags, "--exclude", None)


def _runtime_clippy_refusal(line: str, where: str) -> str | None:
    """Check 26's refusal of one shell line, or None."""
    commands = _shell_commands(line)
    if commands is None:
        if "clippy" not in line:
            return None
        return (
            f"check 26: {where}: `{line.strip()}` names `clippy` but cannot be "
            "split, so the targets it lints are unread"
        )
    for words in commands:
        flags = _clippy_flags(words)
        if flags is None or not _clippy_reaches_runtime(flags) or "--all-targets" in flags:
            continue
        targets = _flag_values(flags, "--target", None)
        if targets and all(target.startswith("wasm32-") for target in targets):
            continue
        return (
            f"check 26: {where}: `{line.strip()}` lints `{RUNTIME_PACKAGE}` without "
            "`--all-targets`, so its test code goes unlinted under that cfg set"
        )
    return None


def check_runtime_clippy_all_targets(wfs: WorkflowSet, entries: object, errors: list[str]) -> None:
    """Check 26: every host `cargo clippy` of the runtime lints every target."""
    for wf in wfs.workflows:
        for job in wf.jobs:
            steps = job.raw.get("steps")
            for n, step in enumerate(steps if isinstance(steps, list) else []):
                run = step.get("run") if isinstance(step, dict) else None
                if not isinstance(run, str):
                    continue
                for line in _joined_lines(run):
                    why = _runtime_clippy_refusal(line, f"{wf.fname} job `{job.job_id}` step {n}")
                    if why is not None:
                        errors.append(why)
    for entry in entries if isinstance(entries, list) else []:
        local = entry.get("local") if isinstance(entry, dict) else None
        runs = local.get("run") if isinstance(local, dict) else None
        for line in runs if isinstance(runs, list) else []:
            if not isinstance(line, str):
                continue
            for joined in _joined_lines(line):
                why = _runtime_clippy_refusal(joined, f"manifest `{entry.get('context')}` local.run")
                if why is not None:
                    errors.append(why)


def _run(model: Model) -> list[str]:
    """Check 26: every runtime clippy row lints every target."""
    errors: list[str] = []
    check_runtime_clippy_all_targets(model.workflows, model.entries, errors)
    return errors


CHECKS = (
    Check('26', 'every runtime clippy row lints every target', _run),
)
