#!/usr/bin/env python3
"""Fail the nightly when the repository's Actions cache store is over budget,
or when one `Swatinem/rust-cache` key family holds more than one `env_hash`;
pick the rust-cache entries no current step can restore.

A rust-cache key is `<prefix-key>-<job>-<os>-<arch>-<env_hash>-<lock_hash>`.
Its `lock_hash` folds the committed lock inputs (`rust-toolchain.toml`,
`.cargo/config.toml`, every `Cargo.toml`, `Cargo.lock`); its `env_hash` folds
`rustc -vV` of every rustup-installed toolchain and every `CARGO*`/`CC*`/
`CFLAGS*`/`CXX*`/`CMAKE*`/`RUST*` variable of the step's environment. Part of
what moves `env_hash` is committed too, yet invisible to `lock_hash`: the
workflow `env:` the step sees, its job's runner and matrix, the toolchain
action that decides which toolchains are installed, and the rust-cache pin and
inputs. So every rust-cache step passes `prefix-key: v1-rust-<composition>`,
where `<composition>` is `composition_digest` of exactly those committed
inputs (`prefix_key_errors` refuses a step whose literal disagrees). A key
family — the full prefix up to `env_hash`, and one `lock_hash` — therefore
names every committed input of its `env_hash`: a deliberate change to any of
them is a new prefix, a new family, and never a drift; two live `env_hash`
values in ONE family prove the key moved while every committed input held
still (an undeclared runner-image input, a second toolchain, an alternation).
That is the defect `.github/actions/rust-toolchain-pinned` closes by
removing every toolchain but the one it pins; this check is the standing
proof the fix holds (6o-analog). A `v0-rust-...` key predates the composition
segment; it is judged by the same rule.

The 10 GB repository cap evicts by LRU irrespective of whether the evicted
entry would otherwise still be reachable, so our own growth can silently
re-cost a key that would have hit; `BUDGET_BYTES` is that cap, the SUM
ceiling and not a per-entry cap (8cg). Only a job that runs on a pull
request or in the merge queue saves a cache (verify-manifest check 6), so
what counts toward the cap is what those runs read. The demand judged is the
live store plus `ORACLE_RESERVED_BYTES` while no cache step of the tree saves
`ORACLE_TARGET_DIR`: the emitted-crate target the e2e shards build cold is
the next entry that path takes, so the budget keeps its room rather than
letting today's entries grow into it.

Only `main` saves a rust-cache entry, so the store is evidence of what `main`
saved, never of what a pull request changed. A `pull_request` or
`merge_group` run therefore judges the committed half alone; every other run
judges the live store.

A legitimate transition on `main` — a new composition digest, a new
`Cargo.lock` — leaves the previous generation behind until GitHub's LRU
reaches it; counting it would fail the gate on its own transition. An entry
no step of the checked-out tree can restore is therefore not footprint
(`superseded`):
  - an entry whose `prefix-key` no rust-cache step of the tree declares (a
    `v0` key once every step is `v1`, a superseded composition): every
    restore key a step tries opens with its own `prefix-key`;
  - in a family (one `prefix-key`, job, OS and arch) holding more than one
    `lock_hash`, every entry whose `lock_hash` is not that of the family's
    newest entry (by `created_at`): the older lock generation.
An entry of the newest lock generation is never superseded, so two
`env_hash` values in one family stay live and are still refused.

    cache_budget.py

Reads the workflows and local actions under `.github/` and
`$GITHUB_EVENT_NAME`. On `pull_request` and `merge_group` it refuses (exit
1) when a rust-cache step's `prefix-key` is not its composition
(`prefix_key_errors`) or follows no pinned toolchain
(`toolchain_wiring_errors`). On any other event, an unset one included, it
reads `$REPO`, fetches the full, repository-wide cache listing (every ref —
the 10 GB cap is repository-wide, not keyed per branch):
`gh api --paginate repos/$REPO/actions/caches?per_page=100`, and refuses
(exit 1) when:
  - the tree cannot be read, or a step's `prefix-key` is not a string;
  - the listing cannot be read in full (3, 3a, 3b): a `gh api` failure or
    timeout, a page over its size ceiling, a page not the documented shape
    (a `created_at` that is not a UTC calendar instant included), a
    duplicate id, or pages whose entry count or `total_count` disagree;
  - the sum of the `size_in_bytes` of every entry not superseded, plus the
    oracle reservation while it applies, exceeds `BUDGET_BYTES`;
  - a key opens with this scheme's `v<n>-rust-` yet is not a `v0` or `v1`
    key of the documented shape;
  - one live key family's entries carry more than one distinct `env_hash`.

Exit 0 only when the listing is read in full, is under budget, and every
rust-cache key family holds exactly one `env_hash`. A refused listing is
never treated as "under budget" — this is a gate, so an unreadable input
fails closed, the opposite of `--prune`'s fail-open-to-"delete nothing" (a
destructive picker keeps the safe default; this certifier keeps the safe
default by refusing to certify).

    cache_budget.py --prune

Run by static.yml's `cache-prune` on `main`. Reads `$REPO`, `$GITHUB_SHA` and
the tree, and writes `ids=<id> <id> ...` to `$GITHUB_OUTPUT`: the `main`
entries `superseded` names. It writes `ids=` (nothing to delete) when
`main`'s head is not `$GITHUB_SHA` before and after the listing is read
(an older tree would delete a newer tree's entries) and on any refusal; an
unset or unwritable `$GITHUB_OUTPUT` exits 1 with no output set.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone

_REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
# The key scheme every rust-cache step's `prefix-key` opens with; the eight
# hex digits after it are `composition_digest` of the step's committed
# `env_hash` inputs.
KEY_SCHEME = "v1-rust"
_RUST_CACHE_KEY = re.compile(
    r"(?P<job_prefix>(?P<prefix>v1-rust-[0-9a-f]{8})-[A-Za-z0-9_.-]+)-(?P<env_hash>[0-9a-f]{8})-(?P<lock_hash>[0-9a-f]{8})\Z"
)
# The action's default `prefix-key`, before the composition segment existed.
LEGACY_PREFIX_KEY = "v0-rust"
_LEGACY_RUST_CACHE_KEY = re.compile(
    r"(?P<job_prefix>(?P<prefix>v0-rust)-[A-Za-z0-9_.-]+)-(?P<env_hash>[0-9a-f]{8})-(?P<lock_hash>[0-9a-f]{8})\Z"
)
MAIN_REF = "refs/heads/main"
_SHA = re.compile(r"[0-9a-f]{40}\Z")
# `created_at` as the cache API writes it: UTC, `Z`, optional fraction.
_TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z\Z")
# Any key of this scheme family; one matching neither shape above is refused,
# never left out of the judgement.
_RUST_CACHE_SCHEME = re.compile(r"v[0-9]+-rust-")
# The repository holds at most 10 GB of caches; no listing of it comes near
# these, so reaching one means the input is not that listing.
MAX_LISTING_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 20_000
GH_TIMEOUT_S = 120
# GitHub's default repository cache limit, in decimal bytes: "By default, the
# limit is 10 GB per repository" (docs.github.com/en/actions/reference/
# workflows-and-actions/dependency-caching, "Usage limits and eviction
# policy"; the page writes GB, never GiB).
BUDGET_BYTES = 10_000_000_000
# The emitted-crate oracle target the e2e shards share
# (`IPE_ORACLE_SHARED_TARGET`), and the bytes a cache of it is measured to
# hold. Reserved in the demand until a cache step saves that directory; from
# then on its entry is in the listing and counted there instead, never twice.
ORACLE_TARGET_DIR = ".cache/oracle-shared-target"
ORACLE_RESERVED_BYTES = 1_260_000_000
# One line per listing page: its `total_count` and its entries, each carrying
# the size a budget must sum.
PAGE_JQ = "{total_count, actions_caches: [.actions_caches[] | {id, key, ref, size_in_bytes, created_at}]} | @json"


class Refused(Exception):
    """The input is not a well-formed, complete listing; the budget is not proven."""


@dataclass(frozen=True, order=True)
class Created:
    """A `created_at` instant: whole UTC seconds and the nanoseconds past them,
    so instants order exactly whatever fraction width the API wrote."""

    seconds: datetime
    nanos: int


def parse_created(raw: object, where: str) -> Created:
    """`raw` as a `Created`, refused unless it is a UTC `Z` timestamp of a real
    calendar instant."""
    if not isinstance(raw, str) or not _TIMESTAMP.match(raw):
        raise Refused(f"{where}: created_at {raw!r} is not a UTC timestamp")
    whole, _, frac = raw[:-1].partition(".")
    try:
        seconds = datetime.strptime(whole, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
    except ValueError:
        raise Refused(f"{where}: created_at {raw!r} is not a calendar instant") from None
    return Created(seconds, int(frac.ljust(9, "0")) if frac else 0)


@dataclass(frozen=True)
class Entry:
    """One cache entry of the listing."""

    id: int
    key: str
    ref: str
    size_in_bytes: int
    created_at: Created


_ENTRY_FIELDS = {"id", "key", "ref", "size_in_bytes", "created_at"}


def _parse_entry(raw: object, where: str) -> Entry:
    if not isinstance(raw, dict) or set(raw) != _ENTRY_FIELDS:
        raise Refused(f"{where} is not an object of exactly {', '.join(sorted(_ENTRY_FIELDS))}")
    eid, key, ref, size = raw["id"], raw["key"], raw["ref"], raw["size_in_bytes"]
    if not isinstance(eid, int) or isinstance(eid, bool) or eid <= 0:
        raise Refused(f"{where}: id {eid!r} is not a positive integer")
    if not isinstance(key, str) or not key or not isinstance(ref, str):
        raise Refused(f"{where}: key or ref is not a string")
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise Refused(f"{where}: size_in_bytes {size!r} is not a non-negative integer")
    return Entry(eid, key, ref, size, parse_created(raw["created_at"], where))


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


@dataclass(frozen=True)
class RustCacheKey:
    """A rust-cache key split at its documented segments."""

    prefix_key: str
    job_prefix: str
    env_hash: str
    lock_hash: str


def parse_rust_cache_key(entry: Entry) -> RustCacheKey | None:
    """`entry`'s key as a `RustCacheKey`; None outside the `v<n>-rust-`
    scheme (not a rust-cache job); refused inside it unless it is a `v0` or
    `v1` key of the documented shape."""
    m = _RUST_CACHE_KEY.match(entry.key) or _LEGACY_RUST_CACHE_KEY.match(entry.key)
    if m:
        return RustCacheKey(m["prefix"], m["job_prefix"], m["env_hash"], m["lock_hash"])
    if _RUST_CACHE_SCHEME.match(entry.key):
        raise Refused(f"cache entry {entry.id} key {entry.key!r} opens the rust-cache scheme but is not a v0 or v1 key of its shape")
    return None


def key_families(entries: list[Entry]) -> dict[tuple[str, str], set[str]]:
    """Map each key family — everything before `env_hash` (scheme, composition
    digest, job, OS, arch) and one `lock_hash` — to the set of `env_hash`
    values its listed entries carry. A key outside the `v<n>-rust-` scheme is
    not a rust-cache job and carries no family; one inside it that is not a
    `v0` or `v1` key of the documented shape is refused."""
    families: dict[tuple[str, str], set[str]] = {}
    for e in entries:
        k = parse_rust_cache_key(e)
        if k is not None:
            families.setdefault((k.job_prefix, k.lock_hash), set()).add(k.env_hash)
    return families


def unstable_families(entries: list[Entry]) -> dict[tuple[str, str], set[str]]:
    """Key families whose entries disagree on `env_hash` while every committed
    input (the composition digest and `lock_hash`) is the same — a key that is
    not a function of declared inputs alone."""
    return {family: hashes for family, hashes in key_families(entries).items() if len(hashes) > 1}


def total_bytes(entries: list[Entry]) -> int:
    return sum(e.size_in_bytes for e in entries)


def check(entries: list[Entry], declared: frozenset[str], *, reserved: int) -> str:
    """A one-line summary when the entries a step of the tree declaring
    `declared` can still restore, plus the `reserved` bytes of a planned
    cache, are under budget with one key family per job prefix; raises
    `Refused` naming the measured violation otherwise. An entry `superseded`
    names is not live footprint: no current step restores it, so LRU eviction
    of it costs no hit, and `--prune` deletes it."""
    if reserved < 0:
        raise Refused(f"reservation {reserved} is negative")
    gone = {e.id for e in superseded(entries, declared)}
    live = [e for e in entries if e.id not in gone]
    total = total_bytes(live)
    if total + reserved > BUDGET_BYTES:
        raise Refused(
            f"cache demand is {total} live bytes plus {reserved} reserved, over the {BUDGET_BYTES} byte budget "
            f"({len(gone)} unreachable rust-cache entries, {total_bytes(entries) - total} bytes, not counted)"
        )
    unstable = unstable_families(live)
    if unstable:
        detail = "; ".join(f"{prefix} lock {lock}: {sorted(hashes)}" for (prefix, lock), hashes in sorted(unstable.items()))
        raise Refused(
            f"unstable cache key(s) (more than one env_hash for one key prefix and lock_hash): {detail}; "
            "every committed input of env_hash is in the prefix, so an undeclared input moved it "
            "(a runner-image variable, a second toolchain) or a step's prefix-key is not its composition"
        )
    return (
        f"cache demand is {total} live plus {reserved} reserved of {BUDGET_BYTES} budget bytes across {len(live)} live entries "
        f"({len(gone)} unreachable not counted), one env_hash per rust-cache key family"
    )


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


# The environment-variable prefixes `Swatinem/rust-cache` folds into
# `env_hash` (its `config.ts` `envPrefixes`); a step's `env-vars` input adds
# more, and is itself part of the composition.
RUST_CACHE_ENV_PREFIXES = ("CARGO", "CC", "CFLAGS", "CXX", "CMAKE", "RUST")
PREFIX_KEY_INPUT = "prefix-key"
LOCAL_ACTION_PREFIX = "./.github/actions/"
_COMPOSITION_DIGEST_HEX = 8


def _canonical(value: object, where: str) -> str:
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except (TypeError, ValueError) as e:
        raise Refused(f"{where} is not a plain YAML document: {e}") from None


def _hashed_env(env: object, where: str) -> dict[str, str]:
    """The entries of one `env:` mapping that rust-cache folds into `env_hash`."""
    if env is None:
        return {}
    if not isinstance(env, dict):
        raise Refused(f"{where}: `env` is not a mapping")
    out: dict[str, str] = {}
    for k, v in env.items():
        if not isinstance(k, str):
            raise Refused(f"{where}: env key {k!r} is not a string")
        if k.startswith(RUST_CACHE_ENV_PREFIXES):
            out[k] = _canonical(v, f"{where} env {k}")
    return out


def _toolchain_body(actions: dict[str, object]) -> object:
    """`rust-toolchain-pinned`'s `runs`, step names aside: what decides which
    toolchains are installed when rust-cache hashes `rustc -vV`."""
    name = PINNED_TOOLCHAIN_ACTIONS[0].removeprefix(LOCAL_ACTION_PREFIX)
    doc = actions.get(name)
    runs = doc.get("runs") if isinstance(doc, dict) else None
    steps = runs.get("steps") if isinstance(runs, dict) else None
    if not isinstance(steps, list) or not all(isinstance(st, dict) for st in steps):
        raise Refused(f"action {name!r} has no `runs.steps` list of mappings")
    return {**runs, "steps": [{k: v for k, v in st.items() if k != "name"} for st in steps]}


def _is_rust_cache(step: dict) -> bool:
    return str(step.get("uses", "")).lower().startswith(RUST_CACHE_ACTION)


def _cache_input(step: dict, where: str) -> dict[str, object]:
    """A rust-cache step's `with:` but its `prefix-key` (the digest's own output)."""
    with_ = step.get("with", {})
    if not isinstance(with_, dict):
        raise Refused(f"{where}: `with` is not a mapping")
    return {"uses": step.get("uses"), "with": {k: v for k, v in with_.items() if k != PREFIX_KEY_INPUT}}


def _prefix_key(step: dict) -> object:
    with_ = step.get("with")
    return with_.get(PREFIX_KEY_INPUT) if isinstance(with_, dict) else None


ENV_FILE = "GITHUB_ENV"


def _writes_env_file(step: dict, actions: dict[str, object]) -> bool:
    """Whether `step` (or the local composite it uses) can export a variable to
    later steps: such a variable reaches `env_hash` without being in any `env:`."""
    texts = [step]
    uses = str(step.get("uses", ""))
    if uses.startswith(LOCAL_ACTION_PREFIX):
        texts.append(actions.get(uses.removeprefix(LOCAL_ACTION_PREFIX)))
    return any(ENV_FILE in _canonical(t, "a step") for t in texts)


def _steps(doc: object, where: str) -> list[dict]:
    steps = doc if isinstance(doc, list) else None
    if steps is None or not all(isinstance(st, dict) for st in steps):
        raise Refused(f"{where}: `steps` is not a list of mappings")
    return steps


@dataclass(frozen=True)
class CacheSite:
    """One rust-cache step and the `prefix-key` its composition demands."""

    where: str
    prefix_key: object
    composition: str


def cache_sites(workflows: dict[str, object], actions: dict[str, object]) -> list[CacheSite]:
    """Every rust-cache step of `workflows` and of the local composite
    `actions` (keyed by directory name), each with its canonical composition:
    the toolchain action body, the step's pin and inputs, and — per job that
    reaches it — the runner (`runs-on`, `container`, `strategy.matrix`) and
    the hashed variables of every `env:` in scope. A composite's step is
    reached through every workflow step that uses the composite; a composite
    holding a rust-cache step reached from another composite is refused
    (unmodelled)."""
    toolchain = _toolchain_body(actions)
    contexts: dict[str, list[object]] = {}
    sites: list[tuple[str, object, dict, dict[str, object] | None]] = []
    for name, wf in sorted(workflows.items()):
        jobs = wf.get("jobs") if isinstance(wf, dict) else None
        if not isinstance(jobs, dict):
            raise Refused(f"{name}: no `jobs` mapping")
        wf_env = _hashed_env(wf.get("env"), name)
        for job_id, job in jobs.items():
            where = f"{name} job {job_id!r}"
            if not isinstance(job, dict):
                raise Refused(f"{where}: not a mapping")
            if "uses" in job:
                continue  # a reusable-workflow call runs no step here
            strategy = job.get("strategy", {})
            if not isinstance(strategy, dict):
                raise Refused(f"{where}: `strategy` is not a mapping")
            runner = {"runs-on": job.get("runs-on"), "container": job.get("container"), "matrix": strategy.get("matrix")}
            job_env = {**wf_env, **_hashed_env(job.get("env"), where)}
            exports: str | None = None
            for i, step in enumerate(_steps(job.get("steps", []), where)):
                at = f"{where} step {i}"
                env = {**job_env, **_hashed_env(step.get("env"), at)}
                uses = str(step.get("uses", ""))
                if _is_rust_cache(step) and exports is not None:
                    raise Refused(f"{at}: {exports} writes `{ENV_FILE}` before rust-cache hashes the env; that input is unmodelled")
                if exports is None and _writes_env_file(step, actions):
                    exports = f"step {i}"
                if _is_rust_cache(step):
                    sites.append((at, _prefix_key(step), _cache_input(step, at), {"runner": runner, "env": env}))
                elif uses.startswith(LOCAL_ACTION_PREFIX):
                    contexts.setdefault(uses.removeprefix(LOCAL_ACTION_PREFIX), []).append({"runner": runner, "env": env})
    for action_name, doc in sorted(actions.items()):
        runs = doc.get("runs") if isinstance(doc, dict) else None
        if not isinstance(runs, dict) or runs.get("using") != "composite":
            continue
        steps = _steps(runs.get("steps"), f"action {action_name!r}")
        for i, step in enumerate(steps):
            if not _is_rust_cache(step):
                continue
            at = f"action {action_name!r} step {i}"
            if any(_writes_env_file(st, actions) for st in steps[:i]):
                raise Refused(f"{at}: a prior step writes `{ENV_FILE}` before rust-cache hashes the env; that input is unmodelled")
            for other, other_doc in actions.items():
                other_runs = other_doc.get("runs") if isinstance(other_doc, dict) else None
                other_steps = other_runs.get("steps") if isinstance(other_runs, dict) else None
                if isinstance(other_steps, list) and any(
                    isinstance(st, dict) and st.get("uses") == f"{LOCAL_ACTION_PREFIX}{action_name}" for st in other_steps
                ):
                    raise Refused(f"{at}: the composite is reached from composite {other!r}; its composition is unmodelled")
            body = {k: v for k, v in runs.items() if k != "steps"}
            body["steps"] = [_cache_input(st, at) if _is_rust_cache(st) else {k: v for k, v in st.items() if k != "name"} for st in steps]
            own_env = _hashed_env(step.get("env"), at)
            reached = [{**ctx, "env": {**ctx["env"], **own_env}} for ctx in contexts.get(action_name, []) if isinstance(ctx, dict)]
            reached.sort(key=lambda c: _canonical(c, at))
            sites.append((at, _prefix_key(step), {"action": body}, {"reached": reached}))
    out: list[CacheSite] = []
    for at, prefix_key, step_part, ctx in sites:
        out.append(CacheSite(at, prefix_key, _canonical({"toolchain": toolchain, "step": step_part, "context": ctx}, at)))
    return out


def composition_digest(composition: str) -> str:
    return hashlib.sha256(composition.encode()).hexdigest()[:_COMPOSITION_DIGEST_HEX]


def expected_prefix_key(site: CacheSite) -> str:
    return f"{KEY_SCHEME}-{composition_digest(site.composition)}"


def prefix_key_errors(workflows: dict[str, object], actions: dict[str, object]) -> list[str]:
    """Why a rust-cache step's `prefix-key` is not `v1-rust-<composition>` of
    the committed inputs its `env_hash` folds, or []. A deliberate change to
    any of them moves the literal, so it opens a new key family rather than a
    second `env_hash` in the old one; an unparseable workflow is a refusal."""
    try:
        sites = cache_sites(workflows, actions)
    except Refused as e:
        return [str(e)]
    errors: list[str] = []
    for site in sites:
        want = expected_prefix_key(site)
        if site.prefix_key != want:
            errors.append(
                f"{site.where}: Swatinem/rust-cache `prefix-key` is {site.prefix_key!r}, not {want!r} "
                "(the digest of its toolchain action, pin, inputs, runner, matrix and hashed env): "
                f"set `{PREFIX_KEY_INPUT}: {want}`"
            )
    return errors


def declared_prefix_keys(workflows: dict[str, object], actions: dict[str, object]) -> frozenset[str]:
    """The `prefix-key` every rust-cache step of the tree saves under: its
    literal, or the action's `v0-rust` default when it passes none. A value
    that is not a non-empty string, or that holds an expression, is refused:
    the key it saves under cannot be read from the tree, and an undeclared key
    would leave that step's entries uncounted."""
    keys: set[str] = set()
    for site in cache_sites(workflows, actions):
        if site.prefix_key is None:
            keys.add(LEGACY_PREFIX_KEY)
        elif isinstance(site.prefix_key, str) and site.prefix_key and "${{" not in site.prefix_key:
            keys.add(site.prefix_key)
        else:
            raise Refused(f"{site.where}: `{PREFIX_KEY_INPUT}` {site.prefix_key!r} is not a key")
    return frozenset(keys)


_CACHE_ACTIONS = (RUST_CACHE_ACTION, "actions/cache@", "actions/cache/save@")


def oracle_reservation(workflows: dict[str, object], actions: dict[str, object]) -> int:
    """`ORACLE_RESERVED_BYTES` unless a cache step of the tree (a rust-cache,
    `actions/cache` or `actions/cache/save` step of a workflow job or a local
    composite) names `ORACLE_TARGET_DIR` in its inputs; then 0, as the listing
    counts that entry. A step this cannot read keeps the reservation."""
    steps: list[object] = []
    for wf in workflows.values():
        jobs = wf.get("jobs") if isinstance(wf, dict) else None
        for job in jobs.values() if isinstance(jobs, dict) else ():
            if isinstance(job, dict) and isinstance(job.get("steps"), list):
                steps.extend(job["steps"])
    for doc in actions.values():
        runs = doc.get("runs") if isinstance(doc, dict) else None
        if isinstance(runs, dict) and isinstance(runs.get("steps"), list):
            steps.extend(runs["steps"])
    for st in steps:
        if not isinstance(st, dict) or not str(st.get("uses", "")).lower().startswith(_CACHE_ACTIONS):
            continue
        if ORACLE_TARGET_DIR in _canonical(st.get("with"), "a cache step"):
            return 0
    return ORACLE_RESERVED_BYTES


def superseded(entries: list[Entry], declared: frozenset[str]) -> list[Entry]:
    """The `main` rust-cache entries no step of the tree that declares
    `declared` can restore, in listing order: an undeclared `prefix-key`, or a
    `lock_hash` other than that of its family's newest entry (by `created_at`,
    then id). An entry of the newest lock generation is never returned, so
    its `env_hash` values stay in the listing `check` judges."""
    keyed = [(e, k) for e in entries if e.ref == MAIN_REF and (k := parse_rust_cache_key(e)) is not None]
    newest: dict[str, tuple[Created, int, str]] = {}
    for e, k in keyed:
        if k.prefix_key in declared:
            mark = (e.created_at, e.id, k.lock_hash)
            if k.job_prefix not in newest or mark > newest[k.job_prefix]:
                newest[k.job_prefix] = mark
    return [
        e
        for e, k in keyed
        if k.prefix_key not in declared or (k.job_prefix in newest and newest[k.job_prefix][2] != k.lock_hash)
    ]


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


def load_tree(root: str) -> tuple[dict[str, object], dict[str, object]]:
    """The workflows (by file name) and local actions (by directory name)
    under the `.github` directory `root`, parsed strictly."""
    import strict_yaml  # noqa: PLC0415 - only a run that reads the tree needs PyYAML

    workflows: dict[str, object] = {}
    actions: dict[str, object] = {}
    try:
        for name in sorted(os.listdir(os.path.join(root, "workflows"))):
            if name.endswith((".yml", ".yaml")):
                with open(os.path.join(root, "workflows", name), encoding="utf-8") as fh:
                    workflows[name] = strict_yaml.safe_load(fh)
        for name in sorted(os.listdir(os.path.join(root, "actions"))):
            found = [
                path
                for path in (os.path.join(root, "actions", name, f) for f in ("action.yml", "action.yaml"))
                if os.path.exists(path)
            ]
            if len(found) > 1:
                raise Refused(f"local action {name!r} has both action.yml and action.yaml")
            for path in found:
                with open(path, encoding="utf-8") as fh:
                    actions[name] = strict_yaml.safe_load(fh)
    except (OSError, ValueError, strict_yaml.yaml.YAMLError) as e:
        raise Refused(f"the workflow tree under {root} cannot be read: {e}") from None
    if not workflows:
        raise Refused(f"no workflow under {root}")
    return workflows, actions


def pick(env: dict[str, str], root: str) -> list[int]:
    """The ids `--prune` deletes for the run `env` describes; empty when main moved."""
    repo = env.get("REPO", "")
    if not _REPO.match(repo):
        raise Refused(f"REPO {repo!r} is not owner/name")
    sha = env.get("GITHUB_SHA", "")
    if not _SHA.match(sha):
        raise Refused(f"GITHUB_SHA {sha!r} is not a commit id")
    declared = declared_prefix_keys(*load_tree(root))

    def main_moved() -> bool:
        head = _gh([f"repos/{repo}/commits/main", "--jq", ".sha"]).strip()
        if head != sha:
            print(f"cache budget: main is at {head!r}, not {sha}; pruning nothing", file=sys.stderr)
        return head != sha

    if main_moved():
        return []
    listing = fetch_listing(repo)
    # A newer main commit pushed while the listing was read can already have
    # saved under a prefix-key this tree does not declare; only a head that
    # held across the whole read proves every listed entry predates it.
    if main_moved():
        return []
    return [e.id for e in superseded(listing, declared)]


def write_output(path: str, line: str) -> int:
    """Append `line` to the step-output file; no file or a failed write is exit 1."""
    if not path:
        print("cache budget: GITHUB_OUTPUT is unset — nothing is pruned", file=sys.stderr)
        return 1
    try:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(line + "\n")
    except OSError as exc:
        print(f"cache budget: GITHUB_OUTPUT is unwritable: {exc} — nothing is pruned", file=sys.stderr)
        return 1
    return 0


def prune(env: dict[str, str], root: str) -> int:
    try:
        ids = pick(env, root)
    except Refused as e:
        print(f"cache budget: prune refused: {e} — pruning nothing", file=sys.stderr)
        ids = []
    return write_output(env.get("GITHUB_OUTPUT", ""), "ids=" + " ".join(str(i) for i in ids))


# The events whose run saves no rust-cache entry and so cannot move the store:
# their verdict is the committed half alone. Any other event, an unset one
# included, judges the live store.
COMMITTED_ONLY_EVENTS = frozenset({"pull_request", "merge_group"})


def check_committed(workflows: dict[str, object], actions: dict[str, object], event: str) -> str:
    """A one-line summary when every rust-cache step of the tree declares its
    composition and follows the pinned toolchain; raises `Refused` otherwise."""
    errors = prefix_key_errors(workflows, actions) + toolchain_wiring_errors(workflows)
    if errors:
        raise Refused("; ".join(errors))
    return (
        f"{event}: every rust-cache step declares its composition and pinned toolchain; "
        "the live store is main's evidence and is judged on main's runs"
    )


GITHUB_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")


def main(argv: list[str], env: dict[str, str]) -> int:
    if argv == ["--prune"]:
        return prune(env, GITHUB_DIR)
    if argv:
        print(__doc__, file=sys.stderr)
        return 2
    try:
        workflows, actions = load_tree(GITHUB_DIR)
        event = env.get("GITHUB_EVENT_NAME", "")
        if event in COMMITTED_ONLY_EVENTS:
            summary = check_committed(workflows, actions, event)
        else:
            summary = check(
                fetch_listing(env.get("REPO", "")),
                declared_prefix_keys(workflows, actions),
                reserved=oracle_reservation(workflows, actions),
            )
    except Refused as e:
        print(f"cache budget: refused: {e}", file=sys.stderr)
        return 1
    print(f"cache budget: {summary}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:], dict(os.environ)))
