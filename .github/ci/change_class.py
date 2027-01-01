#!/usr/bin/env python3
"""Fail-closed change classifier: decides which path-scoped CI tiers a PR may skip.

A scope's output is `false` (its tiers may skip) only on positive proof that
EVERY changed path is irrelevant to it; anything else — an unknown path, an
empty or unreadable diff, a non-PR event, a crash — yields `true` (run).

Irrelevance is proven one of two ways, and never by absence from an allowlist:
  * the path is PROSE: an explicitly enumerated file or directory that
    `guard()` (run as the verdict tool `prose_guard.py`) proves no build, test,
    script, or CI step reads;
  * the scope is not `code`, the path lies inside a SCOPED_ROOT (a tree whose
    per-scope relevance is enumerated below), and it matches none of the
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

import ast
import os
import posixpath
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

# ── Scoped roots: trees whose per-scope relevance is enumerated ─────────────
# The reference pages, regenerated from the sources they describe: a narrow
# scope takes one only where a job of that scope reads it.
REFERENCE_DOCS = "docs/reference/"
SCOPED_ROOTS = ("src/", "editors/", REFERENCE_DOCS)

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
        # The `ipe_diagnostics` printed-code scan these jobs run reads them.
        REFERENCE_DOCS + "**",
        "src/compiler/canon/**",
        "src/compiler/ffi/**",
        # The `clippy.toml` reader the sandbox config test includes by path.
        "src/compiler/db/tests/support/clippy_config.rs",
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
    # runner's tests drive the `ipe` binary: every `src/` crate reaches them, and
    # that binary's sources name the reference pages.
    "playground": ("src/**", REFERENCE_DOCS + "**"),
    # panic-scan walks every workspace member's sources (verify-manifest check 35):
    # these under src/, and every path outside SCOPED_ROOTS runs the scope anyway.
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

# Source files whose text the literal scan and detector D read: these suffixes,
# plus any file that opens with a `#!` interpreter line (see `is_code`).
CODE_SUFFIXES = (
    ".rs", ".py", ".sh", ".yml", ".yaml", ".toml", ".json", ".js", ".mjs",
    ".ts", ".in", ".ipe", ".txt", ".cfg", ".tmpl", ".ps1", ".bat", ".c", ".h",
    ".el", ".lua", ".scm", ".sql", ".html", ".css",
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
    b"read_dir", b"os.walk", b"os.scandir", b"os.listdir", b"listdir(", b".iterdir(",
    b"rglob", b"glob(", b"WalkDir", b"find ", b"rust_sources(",
)
WALK_ROOT = (
    b"CARGO_MANIFEST_DIR", b"manifest_dir!(", b"repo_root", b"workspace()", b"workspace_root",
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


def prefix_covers(prefix: str, path: str) -> bool:
    """`prefix` (a '/'-terminated dir, an exact file, or the whole tree) covers `path`."""
    if prefix == tree_walkers.WHOLE_TREE:
        return True
    return path.startswith(prefix) if prefix.endswith("/") else path == prefix


def gated_reader(path: str, walkers: Mapping[str, tree_walkers.Declaration]) -> str | None:
    """The first `Gated` walker whose reads cover `path` and whose skips do not."""
    for name, decl in sorted(walkers.items()):
        if (
            isinstance(decl, tree_walkers.Gated)
            and any(prefix_covers(r, path) for r in decl.reads)
            and not any(prefix_covers(s, path) for s in decl.skips)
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


def is_code(path: str, data: bytes) -> bool:
    """A file the literal scan and detector D read: a code suffix or a `#!` line."""
    return path.endswith(CODE_SUFFIXES) or data.startswith(b"#!")


def walk_signature(data: bytes) -> bool:
    """Detector D: `data` holds a tree-walk signature."""
    if any(p in data for p in WALK_WHOLE):
        return True
    return any(p in data for p in WALK_ENUM) and any(p in data for p in WALK_ROOT)


@dataclass(frozen=True)
class _Job:
    """One `ci.yml` job as the AlwaysRun check sees it."""

    context: str
    # Why a change or a red can leave the job unrun or green; None when neither can.
    skippable: str | None
    # The `run:` text of every step that can neither be skipped nor mask its red.
    runs: tuple[str, ...]


# Step keys that leave a step unconditional, unmasked, and in the checkout root.
_PLAIN_STEP_KEYS = frozenset({"name", "id", "run", "env", "timeout-minutes"})
# Job keys under which a step could be skipped, masked, or moved off the root.
_SKIPPING_JOB_KEYS = ("if", "needs", "continue-on-error", "defaults")


def _always_run_jobs(root: str) -> tuple[dict[str, _Job], frozenset[str]]:
    """Each `ci.yml` job, and the contexts `required-set.json` lists. A
    stdlib-only line reader: jobs at two-space indent, job keys at four, step
    items at six (`- `) with their keys at eight."""
    with open(os.path.join(root, CI_WORKFLOW), encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    keys_of: dict[str, dict[str, str]] = {}
    steps_of: dict[str, list[dict[str, str]]] = {}
    in_jobs = False
    job: str | None = None
    step: dict[str, str] | None = None
    in_run = False
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if in_run and step is not None and indent > 8:
            step["run"] += "\n" + line.strip()
            continue
        in_run = False
        if indent == 0:
            if line.rstrip() == "defaults:":
                raise ValueError("a workflow-level `defaults:` can move every step off the checkout root")
            in_jobs = line.rstrip() == "jobs:"
            job = None
            step = None
            continue
        if not in_jobs:
            continue
        if indent == 2:
            if (m := re.fullmatch(r"  ([A-Za-z0-9_-]+):\s*", line)) is None:
                raise ValueError(f"unreadable job header {line.strip()!r}")
            job = m.group(1)
            keys_of.setdefault(job, {})
            steps_of.setdefault(job, [])
            step = None
            continue
        if job is None:
            continue
        if indent == 4:
            step = None
            if (m := re.match(r"    ([A-Za-z0-9_-]+):\s*(.*)$", line)) is not None:
                keys_of[job][m.group(1)] = m.group(2)
            continue
        body = line.strip()
        if indent == 6 and body.startswith("- "):
            step = {}
            steps_of[job].append(step)
            body, indent = body[2:], 8
        if step is None or indent != 8:
            continue
        if (m := re.match(r"([A-Za-z0-9_-]+):\s*(.*)$", body)) is not None:
            step[m.group(1)] = m.group(2)
            in_run = m.group(1) == "run"
    jobs: dict[str, _Job] = {}
    for name, keys in keys_of.items():
        bad = [k for k in _SKIPPING_JOB_KEYS if k in keys]
        runs = tuple(
            st["run"].strip("'\"") for st in steps_of[name] if "run" in st and set(st) <= _PLAIN_STEP_KEYS
        )
        jobs[name] = _Job(
            context=keys.get("name", name).strip("'\""),
            skippable=f"carries `{bad[0]}:`" if bad else None,
            runs=runs,
        )
    with open(os.path.join(root, REQUIRED_SET), encoding="utf-8") as fh:
        required = frozenset(e["context"] for e in json.load(fh))
    return jobs, required


# A shell operator that can mask a failing command's exit status (a pipe
# without `pipefail`, `||`, `;`, `&`), a line break that hides a later
# command, or `set +e`.
_MASKING_SHELL = re.compile(r"[|;&\n]|set \+e")
_PY_IMPORT = re.compile(
    r"^[ \t]*(?:from[ \t]+(\.*)([\w.]*)[ \t]+import[ \t]+\(?([\w., \t]+)|import[ \t]+([\w., \t]+))", re.M
)
_DISCOVER = re.compile(r"discover\(\s*os\.path\.join\(\s*HERE\s*,\s*\"([\w/]+)\"\s*\)")


def _module_paths(base: str, dotted: str, tracked: frozenset[str]) -> list[str]:
    rel = posixpath.join(base, *dotted.split(".")) if dotted else base
    return [p for p in (rel + ".py", posixpath.join(rel, "__init__.py")) if p in tracked]


def _import_names(text: str) -> list[str]:
    return [n.split(" as ")[0].strip() for n in text.split(",") if n.strip()]


def _python_reach(path: str, entry_dir: str, text: str, tracked: frozenset[str]) -> set[str]:
    """Files a `python3` run whose entry script sits in `entry_dir` loads when
    it loads `path`: static imports resolved against the importer's dir and the
    entry dir (`sys.path[0]`), a `pkgutil.iter_modules([here])` package load,
    and a `unittest` discovery over a named sibling dir."""
    here = posixpath.dirname(path)
    out: set[str] = set()
    for m in _PY_IMPORT.finditer(text):
        dots, mod, names, plain = m.groups()
        if plain is not None:
            for name in _import_names(plain):
                for base in (here, entry_dir):
                    out.update(_module_paths(base, name, tracked))
            continue
        bases = [posixpath.normpath(posixpath.join(here, *[".."] * (len(dots) - 1)))] if dots else [here, entry_dir]
        for base in bases:
            out.update(_module_paths(base, mod, tracked))
            pkg = posixpath.join(base, *mod.split(".")) if mod else base
            for name in _import_names(names):
                out.update(_module_paths(pkg, name, tracked))
    if "pkgutil.iter_modules([here])" in text:
        out.update(f for f in tracked if posixpath.dirname(f) == here and f.endswith(".py"))
    for m in _DISCOVER.finditer(text):
        group = posixpath.join(here, m.group(1)) + "/"
        out.update(
            f for f in tracked
            if f.startswith(group) and posixpath.basename(f).startswith("test_") and f.endswith(".py")
        )
    return out


def _job_reach(root: str, job: _Job, tracked: frozenset[str]) -> set[str]:
    """Every tracked file an unmasked step of `job` names, closed over the
    Python modules each such file loads."""
    reached: set[str] = set()
    work: list[tuple[str, str]] = []
    for run in job.runs:
        if _MASKING_SHELL.search(run):
            continue
        for word in re.findall(r"[\w./-]+", run):
            if (f := word.removeprefix("./")) in tracked:
                work.append((f, posixpath.dirname(f)))
    while work:
        f, entry_dir = work.pop()
        if f in reached:
            continue
        reached.add(f)
        if f.endswith(".py"):
            with open(os.path.join(root, f), "rb") as fh:
                text = fh.read().decode("utf-8", errors="surrogateescape")
            work.extend((g, entry_dir) for g in _python_reach(f, entry_dir, text, tracked) if g not in reached)
    return reached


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
        if f == WALKER_INVENTORY or in_prose_set(f):
            continue
        try:
            with open(os.path.join(root, f), "rb") as fh:
                data = fh.read()
        except OSError as err:
            errors.append(f"{f}: unreadable for the tree-walk detector ({err.strerror})")
            continue
        if not is_code(f, data):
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
    tracked_dirs = frozenset(f[: i + 1] for f in files for i, c in enumerate(f) if c == "/")
    for name in sorted(walkers):
        if name not in tracked:
            errors.append(f"{WALKER_INVENTORY}: stale row {name!r} — no such tracked file")
        elif name not in walks and name not in names_ident:
            errors.append(f"{WALKER_INVENTORY}: stale row {name!r} — it no longer walks a tree")

    always = {n: d for n, d in walkers.items() if isinstance(d, tree_walkers.AlwaysRun)}
    if always:
        try:
            jobs, required = _always_run_jobs(root)
        except (OSError, ValueError, KeyError, TypeError) as err:
            jobs, required = {}, frozenset()
            errors.append(f"{CI_WORKFLOW} / {REQUIRED_SET}: unreadable for the AlwaysRun check ({err})")
        reach: dict[str, set[str]] = {}
        for name, decl in sorted(always.items()):
            if (job := jobs.get(decl.job)) is None:
                errors.append(f"{name}: AlwaysRun job {decl.job!r} is not a {CI_WORKFLOW} job")
            elif job.skippable is not None:
                errors.append(f"{name}: AlwaysRun job {decl.job!r} {job.skippable} — a change can skip it")
            elif job.context not in required:
                errors.append(f"{name}: AlwaysRun job {decl.job!r} is not in {REQUIRED_SET}")
            else:
                if decl.job not in reach:
                    try:
                        reach[decl.job] = _job_reach(root, job, tracked)
                    except OSError as err:
                        reach[decl.job] = set()
                        errors.append(f"{name}: unreadable while tracing job {decl.job!r} ({err.strerror})")
                if name not in reach[decl.job]:
                    errors.append(
                        f"{name}: AlwaysRun job {decl.job!r} has no unconditional, unmasked step that runs it"
                    )

    for f in files:
        if in_prose_set(f) and (reader := gated_reader(f, walkers)) is not None:
            errors.append(f"{reader}: Gated reads cover tracked PROSE path {f!r} without a skip")
    for name, decl in sorted(walkers.items()):
        if isinstance(decl, tree_walkers.Bounded):
            for r in decl.roots:
                if r == tree_walkers.WHOLE_TREE or _overlaps_prose(r) is not None:
                    errors.append(f"{name}: Bounded root {r!r} overlaps PROSE")
        declared = (
            decl.roots if isinstance(decl, tree_walkers.Bounded)
            else decl.reads if isinstance(decl, tree_walkers.Gated)
            else ()
        )
        for r in declared:
            if r != tree_walkers.WHOLE_TREE and r not in (tracked_dirs if r.endswith("/") else tracked):
                errors.append(f"{name}: declared path {r!r} covers no tracked file — a misspelt root")
    if tuple(sorted(tree_walkers.ALL_PROSE)) != tuple(sorted(prose_entries())):
        errors.append(f"{WALKER_INVENTORY}: ALL_PROSE differs from the PROSE set {prose_entries()}")
    with open(tree_walkers.__file__, encoding="utf-8") as fh:
        errors.extend(all_prose_line_errors(fh.read(), tree_walkers.ALL_PROSE))
    return errors


def all_prose_line_errors(text: str, value: tuple[str, ...]) -> list[str]:
    """The Rust walkers (`e2e_support::prose`) read `ALL_PROSE` off its one
    top-level line; refuse an inventory where that line is absent, repeated, or
    names a set other than the one the module binds."""
    lines = [line for line in text.splitlines() if re.match(r"ALL_PROSE(?![\w])", line)]
    if len(lines) != 1:
        return [f"{WALKER_INVENTORY}: `ALL_PROSE` must be bound on exactly one top-level line"]
    m = re.fullmatch(r"ALL_PROSE = (\([^)]*\))\s*(?:#.*)?", lines[0])
    try:
        literal = ast.literal_eval(m.group(1)) if m is not None else None
    except (ValueError, SyntaxError):
        literal = None
    if literal != value:
        return [f"{WALKER_INVENTORY}: the `ALL_PROSE` line does not spell the set the module binds"]
    return []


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
        if f in SELF_FILES or in_prose_set(f):
            continue
        try:
            with open(os.path.join(root, f), "rb") as fh:
                data = fh.read()
        except OSError as err:
            errors.append(f"{f}: unreadable for the PROSE literal scan ({err.strerror})")
            continue
        if not is_code(f, data):
            continue
        # Undecodable bytes survive as lone surrogates, so an ASCII PROSE token
        # in a non-UTF-8 file is still seen.
        text = data.decode("utf-8", errors="surrogateescape")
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
