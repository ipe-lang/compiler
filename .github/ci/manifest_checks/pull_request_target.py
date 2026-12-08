"""Check 12: `pull_request_target` runs no head code."""

from __future__ import annotations


from .model import Check, Model, WorkflowSet, _scalars, _triggers, pull_request_target_violations


def check_pull_request_target(wfs: WorkflowSet, errors: list[str]) -> None:
    """Check 12a (see the module docstring). A workflow the load refused is
    absent from `wfs`; its refusal is on record."""
    for wf in wfs.workflows:
        fname, doc, text = wf.fname, wf.doc, wf.text
        triggers = _triggers(doc)
        if triggers is None:
            # Fail closed: an `on:` this reader cannot enumerate may still
            # hold `pull_request_target`.
            if "pull_request_target" in text or any("pull_request_target" in t for t in _scalars(doc)):
                errors.append(
                    f"{fname}: `on:` has no recognised shape but names `pull_request_target`; "
                    "check 12 cannot prove it runs no head code"
                )
            continue
        if "pull_request_target" not in triggers:
            continue
        for v in pull_request_target_violations(doc, text):
            errors.append(f"{fname}: a pull_request_target workflow {v}")


def _run(model: Model) -> list[str]:
    """Check 12: gate integrity: pull_request_target runs no head code."""
    errors: list[str] = []
    check_pull_request_target(model.workflows, errors)
    return errors


CHECKS = (
    Check('12', 'gate integrity: pull_request_target runs no head code', _run),
)
