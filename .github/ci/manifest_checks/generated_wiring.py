"""Check 34: the generated CI wiring equals its committed text, and each generated job loads exactly as generated."""

from __future__ import annotations


import generate_wiring  # the generated CI wiring: test watchers, verdicts, counts (checks 5, 11, 34)

from .model import Check, Model, WorkflowSet


def check_generated_wiring(wfs: WorkflowSet, errors: list[str]) -> None:
    """Check 34 (see the module docstring): `generate_wiring --check`'s
    verdict, text and loaded form alike."""
    try:
        plan = generate_wiring.plan(wfs.root)
    except generate_wiring.Refused as e:
        errors.append(f"check 34: generate_wiring: {e}; refused")
        return
    errors.extend(f"check 34: {u.message()}" for u in plan.drift())


def _run(model: Model) -> list[str]:
    """Check 34: the generated CI wiring equals its committed text, and each generated job loads as generated."""
    errors: list[str] = []
    check_generated_wiring(model.workflows, errors)
    return errors


CHECKS = (
    Check('34', 'the generated CI wiring equals its committed text, and each generated job loads as generated', _run),
)
