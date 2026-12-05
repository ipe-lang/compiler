#!/usr/bin/env python3
"""Fail the nightly when the repository's Actions cache store is over budget,
or when one `Swatinem/rust-cache` job holds more than one live key family.

A `v0-rust-<job>-<os>-<arch>-<env_hash>-<lock_hash>` key's `env_hash` folds
the env (`CARGO_*`, `RUST*`, `CC`/`CFLAGS`) and `rustc -vV` of every
rustup-installed toolchain; its `lock_hash` folds the committed files
(`rust-toolchain.toml`, `.cargo/config.toml`, every `Cargo.toml`,
`Cargo.lock`). A key family is one job prefix plus one `lock_hash`: two live
entries of one family with different `env_hash` values prove the key changed
while every committed input held still — the defect
`.github/actions/rust-toolchain-pinned` closes by removing every toolchain
but the one it pins, so `Swatinem/rust-cache` never hashes an undeclared
`rustc -vV`. A pin bump changes `rust-toolchain.toml`, so its old and new
entries sit in two families and are not a drift. This check is the standing
proof that the fix holds (6o-analog). A workflow `env:` edit is the one
declared change the `lock_hash` cannot see; its remedy is deleting the
superseded entry (`gh cache delete <key>`).

The 10 GB repository cap evicts by LRU irrespective of whether the evicted
entry would otherwise still be reachable, so our own growth can silently
re-cost a key that would have hit; `BUDGET_BYTES` leaves 1 GB of headroom for
one key rotation (8cg: the budget is the SUM ceiling, not a per-entry cap).

    cache_budget.py

Reads `$REPO`, fetches the full, repository-wide cache listing (every ref —
the 10 GB cap is repository-wide, not keyed per branch):
`gh api --paginate repos/$REPO/actions/caches?per_page=100`, and refuses
(exit 1) when:
  - the listing cannot be read in full (3, 3a, 3b): a `gh api` failure or
    timeout, a page over its size ceiling, a page not the documented shape, a
    duplicate id, or pages whose entry count or `total_count` disagree;
  - the sum of every entry's `size_in_bytes` exceeds `BUDGET_BYTES`;
  - one key family's live entries (a `v0-rust-...` job prefix and one
    `lock_hash`) carry more than one distinct `env_hash`.

Exit 0 only when the listing is read in full, is under budget, and every
rust-cache key family holds exactly one `env_hash`. A refused listing is
never treated as "under budget" — this is a gate, so an unreadable input
fails closed, the opposite of `cache_prune.py`'s fail-open-to-"delete
nothing" (a destructive picker keeps the safe default; this certifier keeps
the safe default by refusing to certify).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass

_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_RUST_CACHE_KEY = re.compile(r"(?P<job_prefix>v0-rust-[A-Za-z0-9_.-]+)-(?P<env_hash>[0-9a-f]{8})-(?P<lock_hash>[0-9a-f]{8})\Z")
# The repository holds at most 10 GB of caches; no listing of it comes near
# these, so reaching one means the input is not that listing.
MAX_LISTING_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 20_000
GH_TIMEOUT_S = 120
# 9 GiB: 1 GiB of headroom under GitHub's ~10 GiB repository cache cap, so one
# key rotation (an old and a new generation briefly coexisting) never trips
# LRU eviction of an entry that would otherwise still be hit.
BUDGET_BYTES = 9 * 1024**3
# One line per listing page: its `total_count` and its entries, each carrying
# the size a budget must sum.
PAGE_JQ = "{total_count, actions_caches: [.actions_caches[] | {id, key, ref, size_in_bytes}]} | @json"


class Refused(Exception):
    """The input is not a well-formed, complete listing; the budget is not proven."""


@dataclass(frozen=True)
class Entry:
    """One cache entry of the listing."""

    id: int
    key: str
    ref: str
    size_in_bytes: int


def _parse_entry(raw: object, where: str) -> Entry:
    if not isinstance(raw, dict) or set(raw) != {"id", "key", "ref", "size_in_bytes"}:
        raise Refused(f"{where} is not an object of exactly id, key, ref, size_in_bytes")
    eid, key, ref, size = raw["id"], raw["key"], raw["ref"], raw["size_in_bytes"]
    if not isinstance(eid, int) or isinstance(eid, bool) or eid <= 0:
        raise Refused(f"{where}: id {eid!r} is not a positive integer")
    if not isinstance(key, str) or not key or not isinstance(ref, str):
        raise Refused(f"{where}: key or ref is not a string")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise Refused(f"{where}: size_in_bytes {size!r} is not a non-negative integer")
    return Entry(eid, key, ref, size)


def parse_listing(text: str) -> list[Entry]:
    """Every entry of a paged listing (one `PAGE_JQ` line per page), refused
    unless every page agrees on one `total_count` and the pages hold exactly
    that many distinct entries."""
    if len(text.encode()) > MAX_LISTING_BYTES:
        raise Refused(f"listing is over {MAX_LISTING_BYTES} bytes")
    entries: list[Entry] = []
    seen: set[int] = set()
    totals: set[int] = set()
    for n, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            continue
        try:
            page = json.loads(line)
        except json.JSONDecodeError as e:
            raise Refused(f"page {n} is not JSON: {e}") from None
        if not isinstance(page, dict) or set(page) != {"total_count", "actions_caches"}:
            raise Refused(f"page {n} is not an object of exactly total_count, actions_caches")
        total, caches = page["total_count"], page["actions_caches"]
        if not isinstance(total, int) or isinstance(total, bool) or total < 0:
            raise Refused(f"page {n}: total_count {total!r} is not a count")
        if not isinstance(caches, list):
            raise Refused(f"page {n}: actions_caches is not a list")
        totals.add(total)
        for raw in caches:
            entry = _parse_entry(raw, f"page {n}")
            if entry.id in seen:
                raise Refused(f"page {n}: id {entry.id} is listed twice")
            seen.add(entry.id)
            entries.append(entry)
            if len(entries) > MAX_ENTRIES:
                raise Refused(f"listing has over {MAX_ENTRIES} entries")
    if len(totals) > 1:
        raise Refused(f"pages disagree on total_count {sorted(totals)}: the listing changed mid-read")
    expected = totals.pop() if totals else 0
    if len(entries) != expected:
        raise Refused(f"listing holds {len(entries)} entries, not the {expected} total_count reports")
    return entries


def key_families(entries: list[Entry]) -> dict[tuple[str, str], set[str]]:
    """Map each key family — a `v0-rust-...` job prefix and one `lock_hash` —
    to the set of `env_hash` values its listed entries carry; entries outside
    that naming scheme are not a rust-cache job and carry no family here."""
    families: dict[tuple[str, str], set[str]] = {}
    for e in entries:
        m = _RUST_CACHE_KEY.match(e.key)
        if not m:
            continue
        families.setdefault((m["job_prefix"], m["lock_hash"]), set()).add(m["env_hash"])
    return families


def unstable_families(entries: list[Entry]) -> dict[tuple[str, str], set[str]]:
    """Key families whose entries disagree on `env_hash` while every committed
    input (`lock_hash`) is the same — a key that is not a function of declared
    inputs alone."""
    return {family: hashes for family, hashes in key_families(entries).items() if len(hashes) > 1}


def total_bytes(entries: list[Entry]) -> int:
    return sum(e.size_in_bytes for e in entries)


def check(entries: list[Entry]) -> str:
    """A one-line summary when the listing is under budget with one key
    family per job prefix; raises `Refused` naming the measured violation
    otherwise."""
    total = total_bytes(entries)
    if total > BUDGET_BYTES:
        raise Refused(f"cache store is {total} bytes, over the {BUDGET_BYTES} byte budget")
    unstable = unstable_families(entries)
    if unstable:
        detail = "; ".join(f"{prefix} lock {lock}: {sorted(hashes)}" for (prefix, lock), hashes in sorted(unstable.items()))
        raise Refused(f"unstable cache key(s) (more than one env_hash for one job prefix and lock_hash): {detail}")
    return f"cache store is {total} of {BUDGET_BYTES} budget bytes across {len(entries)} entries, one env_hash per rust-cache key family"


# The one way a job may put a toolchain on the runner before a
# `Swatinem/rust-cache` step: the pinned action, whose last step removes every
# other rustup toolchain (or the release composite that runs it, then the
# cache, in that order). Any other installer leaves a second `rustc -vV` the
# cache key hashes — a floating `nightly`, or the runner image's own stable —
# so the key drifts with no committed change (the drift `check` reports live,
# this refuses before it ships).
PINNED_TOOLCHAIN_ACTIONS = (
    "./.github/actions/rust-toolchain-pinned",
    "./.github/actions/release-target-toolchain",
)
RUST_CACHE_ACTION = "swatinem/rust-cache@"
_STRAY_TOOLCHAIN_INSTALLERS = ("dtolnay/rust-toolchain@", "actions-rs/toolchain@", "actions-rust-lang/setup-rust-toolchain@")
_STRAY_TOOLCHAIN_RUN = re.compile(r"\brustup\s+(?:toolchain\s+install|install|default|update)\b")


def toolchain_wiring_errors(workflows: dict[str, object]) -> list[str]:
    """Return why a job's `Swatinem/rust-cache` key could hash a toolchain the
    job did not pin: every rust-cache step must follow a
    `PINNED_TOOLCHAIN_ACTIONS` step, with no other toolchain installer
    (an installer action or a `rustup install`/`default`/`update` run) before
    it in the same job. An unparseable job or step is a refusal."""
    errors: list[str] = []
    for name, wf in sorted(workflows.items()):
        jobs = wf.get("jobs") if isinstance(wf, dict) else None
        if not isinstance(jobs, dict):
            errors.append(f"{name}: no `jobs` mapping")
            continue
        for job_id, job in jobs.items():
            steps = job.get("steps", []) if isinstance(job, dict) else None
            if not isinstance(steps, list):
                errors.append(f"{name} job {job_id!r}: `steps` is not a list")
                continue
            pinned = False
            stray: str | None = None
            for i, step in enumerate(steps):
                if not isinstance(step, dict):
                    errors.append(f"{name} job {job_id!r} step {i}: not a mapping")
                    continue
                uses = str(step.get("uses", ""))
                run = str(step.get("run", ""))
                if uses in PINNED_TOOLCHAIN_ACTIONS:
                    pinned = True
                elif uses.lower().startswith(_STRAY_TOOLCHAIN_INSTALLERS) or _STRAY_TOOLCHAIN_RUN.search(run):
                    stray = stray or f"step {i} ({uses or 'run'})"
                elif uses.lower().startswith(RUST_CACHE_ACTION):
                    where = f"{name} job {job_id!r} step {i}"
                    if stray is not None:
                        errors.append(f"{where}: Swatinem/rust-cache follows a toolchain installed outside {PINNED_TOOLCHAIN_ACTIONS[0]} ({stray}); its key hashes that toolchain's `rustc -vV`")
                    elif not pinned:
                        errors.append(f"{where}: Swatinem/rust-cache runs before any {PINNED_TOOLCHAIN_ACTIONS[0]} step; its key hashes whatever toolchain the runner image ships")
    return errors


def _gh(args: list[str]) -> str:
    """`gh api` stdout, read up to `MAX_LISTING_BYTES`; a non-zero exit, a
    timeout, or an oversized reply is a refusal."""
    try:
        proc = subprocess.run(
            ["gh", "api", *args],
            check=False,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=GH_TIMEOUT_S,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Refused(f"`gh api {args[0]}` did not complete: {e}") from None
    if proc.returncode != 0:
        raise Refused(f"`gh api {args[0]}` exited {proc.returncode}")
    if len(proc.stdout.encode()) > MAX_LISTING_BYTES:
        raise Refused(f"`gh api {args[0]}` replied over {MAX_LISTING_BYTES} bytes")
    return proc.stdout


def fetch_listing(repo: str) -> list[Entry]:
    """The full repository-wide cache listing, every ref, read in full."""
    if not _REPO.match(repo):
        raise Refused(f"REPO {repo!r} is not owner/name")
    text = _gh(["--paginate", f"repos/{repo}/actions/caches?per_page=100", "--jq", PAGE_JQ])
    return parse_listing(text)


def main(argv: list[str], env: dict[str, str]) -> int:
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        entries = fetch_listing(env.get("REPO", ""))
        summary = check(entries)
    except Refused as e:
        print(f"cache budget: refused: {e}", file=sys.stderr)
        return 1
    print(f"cache budget: {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], dict(os.environ)))
