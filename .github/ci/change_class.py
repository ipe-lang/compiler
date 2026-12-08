#!/usr/bin/env python3
"""Fail-closed change classifier: decides which path-scoped CI tiers a PR may skip.

A scope's output is `false` (its tiers may skip) only on positive proof that
EVERY changed path is irrelevant to it; anything else — an unknown path, an
empty or unreadable diff, a non-PR event, a crash — yields `true` (run).

Irrelevance is proven one of two ways, and never by absence from an allowlist:
  * the path is PROSE: an explicitly enumerated file or directory that
    `guard()` (run as the verdict tool `prose_guard.py`) proves no build, test,
    script, or CI step reads;
  * the scope is not `code`, the path lies inside a SCOPED_ROOT (a source tree
    whose per-scope relevance is enumerated below), and it matches none of the
    scope's relevant patterns.
Every path outside PROSE and SCOPED_ROOTS (tools/, tests/, examples/, dotfile
configs, root files, a new top-level directory) runs every scope.

The scopes feed `relevance.py`, which maps a change to the gate contexts it
forces by evaluating each workflow job's `if:` over these verdicts; the local
gate reads the same mapping.

Usage: `change_class.py --SCOPE...` writes `SCOPE=true|false` per scope to
"$GITHUB_OUTPUT" (a flag names its scope with `-` for `_`: `--panic-scan`). It
is an advisory tool: a usage error or a crash leaves every output unset, which
each consumer reads as run.

Inputs (env, classify): EVENT_NAME; PR_HEAD_SHA (pull_request — the tested
commit must be the base + PR-head merge commit); MERGE_GROUP_BASE_SHA
(merge_group — the queue's base commit, which the checkout must contain).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import json
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import drift_assertion  # noqa: E402  # the one drift-assertion parser, shared with verify-manifest
import tree_walkers  # noqa: E402  # every tree walk's declared relation to PROSE

# ── The PROSE set: the only paths `code` may skip on ─────────────────────────
# Each entry is guarded (guard()): no crate, include!, drift check, script,
# workflow, or source literal may reach it. Directory entries end in "/".
PROSE_FILES = frozenset(
    {
        "CONTRIBUTING.md",
        "LICENSE",
        "NOTICE",
    }
)
PROSE_DIRS = ("docs/adr/", "docs/assets/", "misc/")
# A tracked file under PROSE_DIRS must be inert by type as well as by location.
PROSE_SUFFIXES = (".md", ".png", ".svg", ".jpg", ".jpeg", ".gif", ".webp")

# ── Scoped roots: source trees whose per-scope relevance is enumerated ──────
SCOPED_ROOTS = ("src/", "editors/")

# Relevant patterns per narrow scope, evaluated only inside SCOPED_ROOTS.
# `code` has none: it skips on PROSE alone. A scope must cover every tracked
# file the packages its jobs select compile or read (verify-manifest check 16).

# Crates the runtime compiles or tests against (its path-dependency closure).
_RUNTIME = (
    "src/runtime/**",
    "src/compiler/diagnostics/**",
    "src/compiler/env/**",
    "src/compiler/intern/**",
    "src/compiler/parse/**",
    "src/compiler/path-core/**",
    "src/compiler/syntax/**",
)
_EMIT = (
    "src/compiler/backend/**",
    "src/compiler/lower/**",
    "src/compiler/ir/**",
    "src/compiler/kernels/**",
    "src/compiler/target_toolchains/**",
    "src/stdlib/**",
) + _RUNTIME
SCOPES: dict[str, tuple[str, ...]] = {
    "code": (),
    "emit": _EMIT,
    # The asan/tsan crates' closure beyond `emit`.
    "sanitize": _EMIT
    + (
        "src/compiler/canon/**",
        "src/compiler/ffi/**",
        "src/compiler/fs_open/**",
        "src/compiler/sandbox/**",
        "src/compiler/types/**",
        "src/ffi-bindgen-macro/**",
    ),
    # The wasm32 runtime builds, plus `ipe-wasm`'s wasm32 clippy leg: the
    # whole front end and backend it compiles.
    "wasm": _EMIT
    + (
        "src/compiler/canon/**",
        "src/compiler/db/**",
        # The backend's own funnel scan reads the FFI crate's sources.
        "src/compiler/ffi/**",
        "src/compiler/types/**",
        # A backend unit test reads the driver's command table.
        "src/ipe-cli/src/driver/commands.rs",
        "src/wasm/**",
        "**/*wasm*",
    ),
    "editors": ("editors/**",),
    # `ipe-wasm` compiles the whole front end and backend, and the jail
    # runner's tests drive the `ipe` binary: every `src/` crate reaches them.
    "playground": ("src/**",),
    # tools/panic-scan/panic-scan --walk src reads every `.rs` and `Cargo.toml` under src/.
    "panic_scan": ("src/**/*.rs", "src/**/Cargo.toml"),
    # editors/tree-sitter-ipe/scripts/parity-check.sh parses src/stdlib/Ipe/ (and examples/).
    "grammar": ("editors/tree-sitter-ipe/**", "src/stdlib/Ipe/**"),
    # The generated mobile shells: the `ipe` packer that writes them, the
    # manifest grammar their delivery record parses through, and the runtime
    # text (CSP, native bridge, mount base) spliced into them. The job runs the
    # prebuilt `ipe`, so no cargo package selection reaches check 16.
    "mobile": (
        "src/ipe-cli/src/pack/**",
        "src/ipe-cli/text/**",
        "src/ipe-cli/src/bundle_www.rs",
        "src/ipe-cli/src/package_manifest.rs",
        "src/ipe-cli/src/project.rs",
        "src/runtime/rust/src/csp.rs",
        "src/runtime/rust/src/encoding.rs",
        "src/runtime/rust/src/js_port_glue.rs",
        "src/stdlib/Ipe/Browser/**",
        "src/stdlib/Ipe/Package.ipe",
    ),
}

# Paths CI consumes that must never be PROSE (the guard asserts it).
CI_CONSUMED = (
    ".cargo/",
    ".config/",
    ".github/",
    "examples/",
    "tools/",
    "AGENTS.md",
    "Cargo.lock",
    "Cargo.toml",
    "PRINCIPLES.md",
    "README.md",
    "clippy.toml",
    "deny.toml",
    "install.sh",
    "rust-toolchain.toml",
    "rustfmt.toml",
)

# Source files whose text the literal scan reads.
CODE_SUFFIXES = (
    ".rs", ".py", ".sh", ".yml", ".yaml", ".toml", ".json", ".js", ".mjs",
    ".ts", ".in", ".ipe", ".txt", ".cfg",
)
# This classifier, its tests and the walker inventory name every PROSE entry by
# construction; an edit to any of them is CODE.
SELF_FILES = frozenset(
    {".github/ci/change_class.py", ".github/ci/test_change_class.py", ".github/ci/tree_walkers.py"}
)

# ── Detector D: the literal signature of a tree walk ─────────────────────────
# A file is a walker when it holds a whole-tree primitive, or a
# directory-enumeration primitive together with a repo-root marker. Matched on
# bytes, so an undecodable file is scanned, never skipped.
WALK_WHOLE = (b"ls-files", b"ls-tree", b"git grep", b"git diff", b"git status", b"git archive")
WALK_ENUM = (
    b"read_dir", b"os.walk", b"os.scandir", b"Path.iterdir", b"rglob", b"glob(",
    b"WalkDir", b"find ", b"rust_sources(",
)
WALK_ROOT = (
    b"CARGO_MANIFEST_DIR", b"repo_root", b"workspace()", b"workspace_root",
    b"rev-parse --show-toplevel", b'"docs"', b"Path(__file__).parents",
)
# The inventory names primitives in its row comments; it walks nothing.
WALKER_INVENTORY = ".github/ci/tree_walkers.py"
CI_WORKFLOW = ".github/workflows/ci.yml"
REQUIRED_SET = ".github/ci/required-set.json"

_INCLUDE = re.compile(
    r"\binclude(?:_str|_bytes|_dir)?!\s*\(\s*(?:concat!\s*\(\s*env!\s*\(\s*\"CARGO_MANIFEST_DIR\"\s*\)\s*,\s*)?\"([^\"]+)\""
)
# A second relevance filter would reopen the allowlist class this module closes.
_FOREIGN_FILTER = re.compile(r"\buses:\s*['\"]?dorny/paths-filter")


@dataclass(frozen=True)
class Changed:
    paths: tuple[str, ...]


@dataclass(frozen=True)
class Unknown:
    reason: str


Diff = Changed | Unknown


def glob_regex(pattern: str) -> re.Pattern[str]:
    """Compile a `**`/`*` path glob (`*` stays within one segment)."""
    out = []
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("".join(out) + r"\Z")


def in_prose_set(path: str) -> bool:
    """`path` is a PROSE entry or lies under one."""
    return path in PROSE_FILES or path.startswith(PROSE_DIRS)


def _prefix_covers(prefix: str, path: str) -> bool:
    """`prefix` (a '/'-terminated dir, an exact file, or the whole tree) covers `path`."""
    if prefix == tree_walkers.WHOLE_TREE:
        return True
    return path.startswith(prefix) if prefix.endswith("/") else path == prefix


def gated_reader(path: str, walkers: Mapping[str, tree_walkers.Declaration]) -> str | None:
    """The first `Gated` walker whose reads cover `path` and whose skips do not."""
    for name, decl in sorted(walkers.items()):
        if (
            isinstance(decl, tree_walkers.Gated)
            and any(_prefix_covers(r, path) for r in decl.reads)
            and not any(_prefix_covers(s, path) for s in decl.skips)
        ):
            return name
    return None


def is_prose(path: str) -> bool:
    """A PROSE path no skippable check reads: in the set and outside every gated read."""
    return in_prose_set(path) and gated_reader(path, tree_walkers.WALKERS) is None


def forces(scope: str, path: str) -> bool:
    """True when `path` changing obliges `scope`'s tiers to run."""
    if is_prose(path):
        return False
    if scope == "code" or not path.startswith(SCOPED_ROOTS):
        return True
    return any(glob_regex(p).match(path) for p in SCOPES[scope])


def scope_runs(scope: str, diff: Diff) -> bool:
    """Fail closed: only a readable, non-empty, fully-irrelevant diff skips."""
    if isinstance(diff, Unknown) or not diff.paths:
        return True
    return any(forces(scope, p) for p in diff.paths)


def git(root: str, *args: str) -> bytes:
    return subprocess.run(
        ["git", "-C", root, *args], check=True, capture_output=True
    ).stdout


def diff_paths(root: str, base: str, head: str) -> tuple[str, ...]:
    raw = git(root, "diff", "--no-renames", "-z", "--name-only", base, head)
    return tuple(p.decode("utf-8") for p in raw.split(b"\0") if p)


def read_diff(root: str, env: dict[str, str]) -> Diff:
    event = env.get("EVENT_NAME", "")
    if event == "pull_request":
        parents = git(root, "rev-list", "--parents", "-n1", "HEAD").decode().split()[1:]
        pr_head = env.get("PR_HEAD_SHA", "")
        if len(parents) != 2 or not pr_head or parents[1] != pr_head:
            return Unknown("tested commit is not the base + PR-head merge commit")
        return Changed(diff_paths(root, "HEAD^1", "HEAD"))
    if event == "merge_group":
        base = env.get("MERGE_GROUP_BASE_SHA", "")
        if not base:
            return Unknown("merge_group without a base sha")
        return Changed(diff_paths(root, base, "HEAD"))
    return Unknown(f"event {event!r} runs every scope")


def classify(root: str, env: dict[str, str], scopes: Sequence[str]) -> dict[str, bool]:
    unknown = [s for s in scopes if s not in SCOPES]
    if unknown:
        raise ValueError(f"unknown scope(s): {', '.join(unknown)}")
    try:
        diff = read_diff(root, env)
    except Exception as err:  # noqa: BLE001 — any failure must run every scope.
        diff = Unknown(f"classifier error: {err}")
    if isinstance(diff, Unknown):
        print(f"change_class: {diff.reason} — every scope runs", file=sys.stderr)
    return {s: scope_runs(s, diff) for s in scopes}


# ── Guard: the PROSE set is provably unread ──────────────────────────────────


def _covers(entry: str, path: str) -> bool:
    """`entry` (a PROSE file or dir) and `path` overlap either way."""
    if entry.endswith("/"):
        return path.startswith(entry) or entry.startswith(path.rstrip("/") + "/")
    return path == entry or entry.startswith(path.rstrip("/") + "/")


def prose_entries() -> tuple[str, ...]:
    return tuple(sorted(PROSE_FILES)) + PROSE_DIRS


def _overlaps_prose(path: str) -> str | None:
    return next((e for e in prose_entries() if _covers(e, path)), None)


def _norm(path: str) -> str | None:
    """Normalize a repo-relative path; None when it escapes the repository."""
    parts: list[str] = []
    for seg in path.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def _crate_dir(path: str, crate_dirs: frozenset[str]) -> str:
    d = os.path.dirname(path)
    while d and d not in crate_dirs:
        d = os.path.dirname(d)
    return d


def _is_comment(line: str) -> bool:
    s = line.lstrip()
    return s.startswith(("//", "#", "*", "--", "/*", "<!--"))


def _prose_tokens() -> tuple[str, ...]:
    return tuple(sorted(PROSE_FILES)) + tuple(d.rstrip("/") for d in PROSE_DIRS)


def walk_signature(data: bytes) -> bool:
    """Detector D: `data` holds a tree-walk signature."""
    if any(p in data for p in WALK_WHOLE):
        return True
    return any(p in data for p in WALK_ENUM) and any(p in data for p in WALK_ROOT)


def _always_run_contexts(root: str) -> tuple[dict[str, str | None], frozenset[str]]:
    """Each `ci.yml` job's required-check context (None when it carries `if:`),
    and the contexts `required-set.json` lists."""
    jobs: dict[str, str | None] = {}
    with open(os.path.join(root, CI_WORKFLOW), encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    in_jobs = False
    job: str | None = None
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if not line.startswith(" "):
            in_jobs = line.rstrip() == "jobs:"
            job = None
            continue
        if not in_jobs:
            continue
        if (m := re.fullmatch(r"  ([A-Za-z0-9_-]+):\s*", line)) is not None:
            job = m.group(1)
            jobs[job] = job
        elif job is not None and jobs[job] is not None:
            if re.match(r"    if:", line):
                jobs[job] = None
            elif (m := re.match(r"    name:\s*(.+?)\s*$", line)) is not None:
                jobs[job] = m.group(1).strip("'\"")
    with open(os.path.join(root, REQUIRED_SET), encoding="utf-8") as fh:
        required = frozenset(e["context"] for e in json.load(fh))
    return jobs, required


def _walker_errors(
    root: str, files: Sequence[str], walkers: Mapping[str, tree_walkers.Declaration]
) -> list[str]:
    """Refusals 1-5: every tree walk is declared, live, and held off PROSE."""
    errors: list[str] = []
    idents = {
        i.encode(): name
        for name, decl in walkers.items()
        if isinstance(decl, tree_walkers.Helper)
        for i in decl.idents
    }
    walks: set[str] = set()
    names_ident: set[str] = set()
    for f in files:
        if f == WALKER_INVENTORY or in_prose_set(f) or not f.endswith(CODE_SUFFIXES):
            continue
        try:
            with open(os.path.join(root, f), "rb") as fh:
                data = fh.read()
        except OSError as err:
            errors.append(f"{f}: unreadable for the tree-walk detector ({err.strerror})")
            continue
        if walk_signature(data):
            walks.add(f)
            if f not in walkers:
                errors.append(f"{f}: walks a tree but has no row in {WALKER_INVENTORY}")
        for ident, helper in sorted(idents.items()):
            if ident in data:
                names_ident.add(f)
                if f not in walkers:
                    errors.append(
                        f"{f}: calls walk helper {ident.decode()!r} ({helper}) but has no row in {WALKER_INVENTORY}"
                    )
    tracked = frozenset(files)
    for name in sorted(walkers):
        if name not in tracked:
            errors.append(f"{WALKER_INVENTORY}: stale row {name!r} — no such tracked file")
        elif name not in walks and name not in names_ident:
            errors.append(f"{WALKER_INVENTORY}: stale row {name!r} — it no longer walks a tree")

    always = {n: d for n, d in walkers.items() if isinstance(d, tree_walkers.AlwaysRun)}
    if always:
        try:
            jobs, required = _always_run_contexts(root)
        except (OSError, ValueError, KeyError, TypeError) as err:
            jobs, required = {}, frozenset()
            errors.append(f"{CI_WORKFLOW} / {REQUIRED_SET}: unreadable for the AlwaysRun check ({err})")
        for name, decl in sorted(always.items()):
            if decl.job not in jobs:
                errors.append(f"{name}: AlwaysRun job {decl.job!r} is not a {CI_WORKFLOW} job")
            elif (context := jobs[decl.job]) is None:
                errors.append(f"{name}: AlwaysRun job {decl.job!r} carries an `if:` — a change can skip it")
            elif context not in required:
                errors.append(f"{name}: AlwaysRun job {decl.job!r} is not in {REQUIRED_SET}")

    for f in files:
        if in_prose_set(f) and (reader := gated_reader(f, walkers)) is not None:
            errors.append(f"{reader}: Gated reads cover tracked PROSE path {f!r} without a skip")
    for name, decl in sorted(walkers.items()):
        if isinstance(decl, tree_walkers.Bounded):
            for r in decl.roots:
                if r == tree_walkers.WHOLE_TREE or _overlaps_prose(r) is not None:
                    errors.append(f"{name}: Bounded root {r!r} overlaps PROSE")
    if tuple(sorted(tree_walkers.ALL_PROSE)) != tuple(sorted(prose_entries())):
        errors.append(f"{WALKER_INVENTORY}: ALL_PROSE differs from the PROSE set {prose_entries()}")
    return errors


def guard(
    root: str,
    tracked: Iterable[str],
    walkers: Mapping[str, tree_walkers.Declaration] | None = None,
) -> list[str]:
    """Every reason the PROSE set is not provably unread (empty when sound)."""
    files = sorted(set(tracked))
    errors: list[str] = _walker_errors(root, files, tree_walkers.WALKERS if walkers is None else walkers)

    for path in CI_CONSUMED:
        if (e := _overlaps_prose(path)) is not None:
            errors.append(f"CI-consumed path {path!r} overlaps PROSE entry {e!r}")

    crate_dirs = frozenset(
        os.path.dirname(f) for f in files if os.path.basename(f) == "Cargo.toml"
    )
    for d in sorted(crate_dirs):
        if d and (e := _overlaps_prose(d + "/")) is not None:
            errors.append(f"crate {d!r} overlaps PROSE entry {e!r}")

    for f in files:
        if in_prose_set(f) and f not in PROSE_FILES and not f.endswith(PROSE_SUFFIXES):
            errors.append(f"{f!r} under PROSE is not a prose file type {PROSE_SUFFIXES}")

    for pattern_scope, patterns in SCOPES.items():
        for p in patterns:
            if not p.startswith(SCOPED_ROOTS + ("**/",)):
                errors.append(f"scope {pattern_scope!r} pattern {p!r} lies outside SCOPED_ROOTS")
            elif not any(glob_regex(p).match(f) for f in files):
                errors.append(f"scope {pattern_scope!r} pattern {p!r} matches no tracked file")

    tokens = _prose_tokens()
    token_res = [(t, re.compile(r"(?<![\w.-])" + re.escape(t) + r"(?![\w-])")) for t in tokens]
    for f in files:
        if f in SELF_FILES or in_prose_set(f) or not f.endswith(CODE_SUFFIXES):
            continue
        try:
            with open(os.path.join(root, f), encoding="utf-8") as fh:
                text = fh.read()
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        base_dir = os.path.dirname(f)
        crate = _crate_dir(f, crate_dirs)
        for lineno, line in enumerate(text.splitlines(), 1):
            if _is_comment(line):
                continue
            for m in _INCLUDE.finditer(line):
                arg = m.group(1)
                if arg.startswith("$CARGO_MANIFEST_DIR"):
                    target = _norm(os.path.join(crate, arg[len("$CARGO_MANIFEST_DIR"):].lstrip("/")))
                elif "CARGO_MANIFEST_DIR" in m.group(0):
                    target = _norm(os.path.join(crate, arg.lstrip("/")))
                else:
                    target = _norm(os.path.join(base_dir, arg))
                if target is not None and (e := _overlaps_prose(target)) is not None:
                    errors.append(f"{f}:{lineno}: includes {target!r}, which overlaps PROSE entry {e!r}")
            if f.startswith(".github/") and _FOREIGN_FILTER.search(line):
                errors.append(f"{f}:{lineno}: path filter outside change_class.py — classify through it")
            for assertion in drift_assertion.in_shell(line):
                for arg in assertion.paths:
                    target = _norm(arg)
                    if target is not None and (e := _overlaps_prose(target + "/" if arg.endswith("/") else target)) is not None:
                        errors.append(f"{f}:{lineno}: drift check reads {arg!r}, which overlaps PROSE entry {e!r}")
            for token, token_re in token_res:
                if token_re.search(line):
                    errors.append(f"{f}:{lineno}: names PROSE entry {token!r} — a reader makes it non-prose")
    return errors


def tracked_files(root: str) -> list[str]:
    raw = git(root, "ls-files", "-z")
    return [p.decode("utf-8") for p in raw.split(b"\0") if p]


def scope_flags(argv: Sequence[str]) -> tuple[str, ...] | None:
    """The scopes `argv` names as `--SCOPE` flags, or None unless every word is
    the flag of a distinct known scope and there is at least one."""
    by_flag = {"--" + s.replace("_", "-"): s for s in SCOPES}
    scopes = tuple(by_flag.get(a, "") for a in argv)
    if not scopes or "" in scopes or len(set(scopes)) != len(scopes):
        return None
    return scopes


def main(argv: Sequence[str]) -> int:
    scopes = scope_flags(argv)
    if scopes is None:
        print(__doc__, file=sys.stderr)
        return 2
    root = git(".", "rev-parse", "--show-toplevel").decode().strip()
    result = classify(root, dict(os.environ), scopes)
    lines = [f"{s}={'true' if runs else 'false'}" for s, runs in result.items()]
    print("\n".join(lines))
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as fh:
            fh.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
