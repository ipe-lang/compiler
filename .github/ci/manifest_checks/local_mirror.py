"""Check 11 (local): every `gate` declares one typed `local:` disposition, and each local command mirrors its producer job's CI step."""

from __future__ import annotations


import local_gate

from .model import Check, Model


def _run(model: Model) -> list[str]:
    """Check 11 (local): local gate: every `gate` declares one typed `local:` disposition mirroring its CI step."""
    errors: list[str] = []
    local_gate.check_local_dispositions(model.entries, errors)
    return errors


CHECKS = (
    Check('11 (local)', 'local gate: every `gate` declares one typed `local:` disposition mirroring its CI step', _run),
)
