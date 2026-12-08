"""Check 4: the committed required set is the manifest's derived set."""

from __future__ import annotations

import json

import check_required_set  # owns the admin-read environment's name

from .model import Check, Model


def _run(model: Model) -> list[str]:
    """Check 4: the committed required set is the manifest's derived set."""
    errors: list[str] = []
    try:
        derived = check_required_set.derive(model.manifest)
        with open(check_required_set.REQUIRED_SET, encoding="utf-8") as f:
            on_disk = check_required_set.parse_pairs(json.load(f), "ci/required-set.json")
    except (check_required_set.Refused, OSError, UnicodeDecodeError, ValueError) as e:
        errors.append(f"check 4: {e}")
    else:
        errors.extend(
            f"check 4: {line}"
            for line in check_required_set.diff(
                derived, on_disk, "ci/required-set.json",
                "regenerate it: python3 .github/ci/generate_wiring.py --write",
            )
        )
    return errors


CHECKS = (
    Check('4', "the committed required set is the manifest's derived set", _run),
)
