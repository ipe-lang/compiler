"""Check 18: Dependabot's open update PRs fit the open-PR budget."""

from __future__ import annotations

import yaml

from .model import Check, Model, REPO_ROOT
from .shared import _dependabot_doc


# The most Dependabot version-update PRs open at once, over every ecosystem:
# the repository keeps at most three PRs open, so update PRs may hold all of
# that budget only when nothing else is in flight.
DEPENDABOT_OPEN_PR_BUDGET = 3


def check_dependabot_pr_budget(errors: list[str], root: str = REPO_ROOT) -> None:
    """Check 18 (see the module docstring)."""
    try:
        doc = _dependabot_doc(root)
    except (OSError, yaml.YAMLError) as e:
        errors.append(f"check 18: .github/dependabot.yml refused: {e}")
        return
    updates = doc.get("updates") if isinstance(doc, dict) else None
    if not isinstance(updates, list):
        errors.append("check 18: .github/dependabot.yml has no `updates` list; refused")
        return
    total = 0
    for i, u in enumerate(updates):
        eco = u.get("package-ecosystem") if isinstance(u, dict) else None
        limit = u.get("open-pull-requests-limit") if isinstance(u, dict) else None
        if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
            errors.append(
                f"check 18: .github/dependabot.yml updates[{i}] ({eco}) needs an integer "
                f"`open-pull-requests-limit` of at least 1, not {limit!r} — an absent limit "
                "means 5 and 0 disables its updates; refused"
            )
            continue
        many = u.get("directories")
        total += limit * (len(many) if isinstance(many, list) and many else 1)
    if total > DEPENDABOT_OPEN_PR_BUDGET:
        errors.append(
            f"check 18: .github/dependabot.yml allows {total} open update PRs over its "
            f"directories, more than DEPENDABOT_OPEN_PR_BUDGET ({DEPENDABOT_OPEN_PR_BUDGET}); "
            "lower an `open-pull-requests-limit`"
        )


def _run(model: Model) -> list[str]:
    """Check 18: Dependabot's open update PRs fit the open-PR budget."""
    errors: list[str] = []
    check_dependabot_pr_budget(errors)
    return errors


CHECKS = (
    Check('18', "Dependabot's open update PRs fit the open-PR budget", _run),
)
