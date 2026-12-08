"""Check 1d: every tool a step runs is a listed invocation."""

from __future__ import annotations


from .model import Check, ErrorKind, MANIFEST_NAME, ManifestError, Model, WorkflowSet
from .shared import Argv, TOOL_INVOCATIONS, TREE_FILE_RE, ToolRole, _typed_steps, tool_call


def check_tool_invocations(
    wfs: WorkflowSet, errors: list[str], table: dict[str, dict[Argv, ToolRole]] | None = None, stale: bool = True
) -> None:
    """Check 1d (see the module docstring)."""
    table = TOOL_INVOCATIONS if table is None else table
    seen: set[tuple[str, Argv]] = set()
    for wf in wfs.workflows:
        for wj in wf.jobs:
            for i, st in enumerate(_typed_steps(wj.raw, "", [])):
                call = tool_call(st.run) if st.run is not None else None
                if call is None:
                    continue
                name = TREE_FILE_RE.fullmatch(call[1]).group(1)  # type: ignore[union-attr]
                argv = call[2]
                path = f"job {wj.job_id!r} step {i + 1} ({st.label!r})"
                shown = " ".join([f".github/ci/{name}", *argv])
                if maintainer_tool(name, argv):
                    errors.append(ManifestError(
                        ErrorKind.MAINTAINER_TOOL_IN_WORKFLOW, wf.fname, path,
                        f"runs `{shown}`, a maintainer-only invocation; refused",
                    ).render())
                elif name not in table:
                    errors.append(ManifestError(
                        ErrorKind.TOOL_UNLISTED, wf.fname, path,
                        f"runs `{shown}`, a tool `TOOL_INVOCATIONS` does not list; refused",
                    ).render())
                elif argv not in table[name]:
                    errors.append(ManifestError(
                        ErrorKind.TOOL_ARGV_UNLISTED, wf.fname, path,
                        f"runs `{shown}`, an argv `TOOL_INVOCATIONS` does not list for {name} "
                        f"({sorted(' '.join(a) or '<none>' for a in table[name])}); refused",
                    ).render())
                else:
                    seen.add((name, argv))
    if not stale:
        return
    for name, argvs in sorted(table.items()):
        for argv in sorted(argvs):
            if (name, argv) not in seen:
                errors.append(ManifestError(
                    ErrorKind.TOOL_ROW_STALE, MANIFEST_NAME.replace("check-manifest.yml", "verify-manifest.py"),
                    f"TOOL_INVOCATIONS[{name!r}]",
                    f"lists `{' '.join(argv) or '<no argv>'}`, which no workflow step runs; remove the row",
                ).render())
# Maintainer-only invocations, each a tool and its leading flag (the words
# after it are the maintainer's operands): each rewrites a committed file or
# renders a body for an admin call, so no workflow step may run one.
MAINTAINER_TOOLS: frozenset[tuple[str, Argv]] = frozenset({
    ("generate_wiring.py", ("--write",)),
    ("check_required_set.py", ("--render-put",)),
    ("action_metadata.py", ("--write",)),
})


def maintainer_tool(name: str, argv: Argv) -> bool:
    """Whether `name argv` is a `MAINTAINER_TOOLS` invocation."""
    return any(name == tool and argv[: len(lead)] == lead for tool, lead in MAINTAINER_TOOLS)


def _run(model: Model) -> list[str]:
    """Check 1d: every tool a step runs is a listed invocation."""
    errors: list[str] = []
    check_tool_invocations(model.workflows, errors)
    return errors


CHECKS = (
    Check('1d', 'every tool a step runs is a listed invocation', _run),
)
