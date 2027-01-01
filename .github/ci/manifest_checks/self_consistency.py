"""Check 2: manifest self-consistency."""

from __future__ import annotations

import re

from .model import Check, Model


VALID_DISPOSITIONS = {"gate", "gate-external", "nightly-gate", "informational", "delete"}
# The guarantee classes a red nightly may hold every merge for: a
# `nightly-gate` entry's `guards` opens with one of them. A cost or drift
# report (Efficiency, the live ruleset's shape) is `informational`.
BLOCKING_GUARD_CLASSES = ("Security", "Soundness", "SEAL", "Correctness")
_BLOCKING_GUARD_RE = re.compile(rf"(?:{'|'.join(BLOCKING_GUARD_CLASSES)})(?![A-Za-z0-9_])")


def _run(model: Model) -> list[str]:
    """Check 2: manifest self-consistency."""
    errors: list[str] = []
    by_context: dict[str, dict] = {}
    for e in model.entries:
        ctx = e.get("context")
        disp = e.get("disposition")
        if not ctx:
            errors.append(f"manifest entry without a context: {e!r}")
            continue
        if ctx in by_context:
            errors.append(f"duplicate manifest context: {ctx!r}")
        by_context[ctx] = e
        if disp not in VALID_DISPOSITIONS:
            errors.append(f"{ctx!r}: invalid disposition {disp!r} (want one of {sorted(VALID_DISPOSITIONS)})")
            continue
        if disp == "informational" and not e.get("owner"):
            errors.append(f"{ctx!r}: informational check must name an `owner`")
        if disp == "informational" and e.get("guards"):
            errors.append(
                f"{ctx!r}: guards {e['guards']!r} but is informational — a "
                "Security/Soundness/SEAL guarantee may not be un-gated"
            )
        guards = e.get("guards")
        if disp == "nightly-gate" and not (isinstance(guards, str) and _BLOCKING_GUARD_RE.match(guards)):
            errors.append(
                f"{ctx!r}: nightly-gate holds every merge while red, so its `guards` must open with one of "
                f"{', '.join(BLOCKING_GUARD_CLASSES)} (got {guards!r}); a cost or drift report is informational"
            )
        if disp in ("gate", "nightly-gate") and not e.get("producer"):
            errors.append(f"{ctx!r}: {disp} entry has no producer workflow")
        if disp == "gate-external" and e.get("producer"):
            errors.append(
                f"{ctx!r}: disposition=gate-external must have no producer — the "
                "status is posted out-of-band, not by a CI workflow"
            )
        if disp == "delete" and e.get("producer"):
            errors.append(
                f"{ctx!r}: disposition=delete but a producer is set — a live "
                "check may not be marked delete"
            )
    return errors


CHECKS = (
    Check('2', 'manifest self-consistency', _run),
)
