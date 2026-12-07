#!/usr/bin/env python3
"""The cache-writing actions the workflows may run, and the keys their steps
save under, typed once from the committed tree.

`CACHE_WRITERS` is the one table of remote actions that can save a cache:
verify-manifest holds each step to saving only on `main` through its row, and
`cache_budget` reads every row's `key_model` to know which keys the tree can
restore. A row has no default `key_model`, so a writer whose keys are not
modelled cannot enter the table.

An `actions/cache` key is a `KeyTemplate`: literal text and typed holes, each
hole with the exact set of values it can take (`runner.os`, `runner.arch`, a
literal `strategy.matrix` axis, a composite input its callers pass
literally, a `hashFiles` digest) or, for a run step's output, the token class
its producer claims. A key no template of the tree can produce is
unreachable whatever the run-time values are. Any other expression, and any
shape that would make that judgement ambiguous or unbounded, is a
`KeyRefusal` on the pull request that introduces it.

A hole is a family hole unless it is a `hashFiles` digest or lies past the
longest `restore-keys` line of its step (a restore falls back to the newest
entry under that prefix, so the holes past it pick a generation); within one
family only the newest generation is restored. Each `restore-keys` line is
also kept typed: on a miss the restore takes the newest entry the line opens,
whichever template (or none) saved it, so a line ending in a hole (which
leaves unsaid where the hole ends) is refused.
"""

from __future__ import annotations

import enum
import posixpath
import re
from dataclasses import dataclass, field

import gha_expr

# Caches are saved from `main` only. A cache saved under any other ref (a
# pull request, a merge group, a tag) is readable by no later run of another
# ref, and it evicts the ones `main` saved from the shared budget; every
# other ref restores `main`'s caches and saves none. SSOT: the ref and the
# expression every cache-writing step is pinned to.
DEFAULT_BRANCH_REF = "refs/heads/main"
MAIN_ONLY_EXPR = "${{ github.ref == '" + DEFAULT_BRANCH_REF + "' }}"
# The FreeBSD VM action's `disable-cache` on every ref: its ~1 GB image would
# evict the merge queue's caches for jobs that run only on the schedule, a
# release, or an `install.sh` change, so it is never cached.
VM_CACHE_OFF = "true"
RUST_CACHE_REPO = "Swatinem/rust-cache"
RUST_CACHE_SAVE_IF = MAIN_ONLY_EXPR


class KeyModel(enum.Enum):
    """How the keys a writer saves under are read from the tree."""

    # The `v<n>-rust-` grammar under the step's declared `prefix-key`.
    RUST_CACHE = "rust-cache"
    # `key` + `restore-keys`; saves `key` in a post step on a miss.
    RESTORE_AND_SAVE = "restore-and-save"
    # `key` + `restore-keys`; saves nothing.
    RESTORE = "restore"
    # `key` aliases or equals the key of a `RESTORE*` step of its scope.
    SAVE = "save"
    # The row's pinned inputs prove the step saves nothing on any ref.
    FORCED_OFF = "forced-off"

    @property
    def saves(self) -> bool:
        return self in (KeyModel.RUST_CACHE, KeyModel.RESTORE_AND_SAVE, KeyModel.SAVE)

    @property
    def restores(self) -> bool:
        """The step's own `key` and `restore-keys` are a template of the tree."""
        return self in (KeyModel.RESTORE_AND_SAVE, KeyModel.RESTORE)


@dataclass(frozen=True)
class CacheWriter:
    """How one remote action is held to saving only on `main`: each of
    `inputs` is `with:` text the step passes exactly (`None`: the step must
    not pass it), and `main_if` requires the step's `if:` to conjoin
    `github.ref == DEFAULT_BRANCH_REF` at its top level. `key_model` names
    how the keys it saves under are read from the tree."""

    name: str
    inputs: tuple[tuple[str, str | None], ...] = ()
    main_if: bool = False
    key_model: KeyModel = field(kw_only=True)

    @property
    def saves(self) -> bool:
        """The row lets the step save on `main` (otherwise it saves nowhere)."""
        return self.main_if or any(want == MAIN_ONLY_EXPR for _, want in self.inputs)


# Every remote action that can save a cache, keyed by (`owner/repo`,
# subpath) case-folded; subpath `""` is the action at the repo root and `"*"`
# any subpath. A `uses:` of a listed repo at a subpath no row names is
# refused (verify-manifest check 6), and a pinned action declaring an input
# whose name contains `cache` that no row covers is refused (check 24): an
# unmodelled cache writer fails closed.
CACHE_WRITERS: dict[tuple[str, str], CacheWriter] = {
    # Saves from every ref unless `save-if` says otherwise.
    ("swatinem/rust-cache", "*"): CacheWriter(
        RUST_CACHE_REPO, (("save-if", RUST_CACHE_SAVE_IF),), key_model=KeyModel.RUST_CACHE
    ),
    # `disable-cache` turns off both the restore and the save of the VM
    # image and apt cache; the action has no save-only switch, so it is
    # pinned off on every ref (`VM_CACHE_OFF`).
    ("vmactions/freebsd-vm", "*"): CacheWriter(
        "vmactions/freebsd-vm", (("disable-cache", VM_CACHE_OFF),), key_model=KeyModel.FORCED_OFF
    ),
    # Restores, then saves in a post step on a miss.
    ("actions/cache", ""): CacheWriter("actions/cache", main_if=True, key_model=KeyModel.RESTORE_AND_SAVE),
    ("actions/cache", "save"): CacheWriter("actions/cache/save", main_if=True, key_model=KeyModel.SAVE),
    ("actions/cache", "restore"): CacheWriter("actions/cache/restore", key_model=KeyModel.RESTORE),
    # `package-manager-cache` defaults to on: it caches whenever the root
    # `package.json` names a `packageManager`.
    ("actions/setup-node", "*"): CacheWriter(
        "actions/setup-node", (("cache", None), ("package-manager-cache", "false")), key_model=KeyModel.FORCED_OFF
    ),
    ("actions/setup-python", "*"): CacheWriter(
        "actions/setup-python", (("cache", None),), key_model=KeyModel.FORCED_OFF
    ),
}
# Every other pinned remote action, keyed like `CACHE_WRITERS` (no `"*"`),
# each reviewed to save no cache (an artifact is not a cache). A pinned action
# in neither table is refused (check 24), so an action that caches with no
# input naming the cache fails closed until it is classified.
CACHE_FREE: frozenset[tuple[str, str]] = frozenset({
    ("actions/checkout", ""),
    ("actions/configure-pages", ""),
    ("actions/deploy-pages", ""),
    ("actions/download-artifact", ""),
    ("actions/upload-artifact", ""),
    ("actions/upload-pages-artifact", ""),
    ("dtolnay/rust-toolchain", ""),
    ("googleapis/release-please-action", ""),
    ("taiki-e/install-action", ""),
})
# `owner/repo` and the subpath (empty at the root) of a remote `uses:`.
USES_SUBPATH_RE = re.compile(r"([^/@]+/[^/@]+)(?:/([^@]*))?(?:@|$)")


def remote_key(uses: object) -> tuple[str, str] | None:
    """The case-folded (`owner/repo`, subpath) of a remote `uses:`, or None
    (a local or `docker://` step, or no `owner/repo` shape)."""
    if not isinstance(uses, str) or uses.startswith(("./", "docker://")):
        return None
    m = USES_SUBPATH_RE.match(uses.casefold())
    return None if m is None else (m[1], m[2] or "")


def cache_writer(uses: object) -> CacheWriter | str | None:
    """The `CACHE_WRITERS` row a `uses:` runs under, a refusal when its repo
    is listed but its subpath is not, or None for an action no row lists
    (and for a local or `docker://` step)."""
    key = remote_key(uses)
    if key is None:
        return None
    repo, sub = key
    row = CACHE_WRITERS.get((repo, sub)) or CACHE_WRITERS.get((repo, "*"))
    if row is not None:
        return row
    if any(r == repo for r, _ in CACHE_WRITERS):
        return f"runs {uses!r}, a subpath of {repo!r} no `CACHE_WRITERS` row models"
    return None


# A template needs one literal run at least this long: a key that is almost
# all hole would claim every key of the store.
KEY_STEM_MIN = 4
# Bounds on one template, so matching a listing is bounded work.
MAX_TEMPLATE_HOLES = 16
MAX_DOMAIN_VALUES = 256
# GitHub's documented `runner.os` and `runner.arch` values.
RUNNER_OS_VALUES = frozenset({"Linux", "Windows", "macOS"})
RUNNER_ARCH_VALUES = frozenset({"X86", "X64", "ARM", "ARM64"})
# The token class a run step's output must hold when a key reads it.
OPAQUE_TOKEN = re.compile(r"[A-Za-z0-9._]+")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HASH_LEN = 64
LOCAL_ACTION_PREFIX = "./.github/actions/"
PRIMARY_KEY_OUTPUT = "cache-primary-key"
MATCHED_KEY_OUTPUT = "cache-matched-key"


class HoleKind(enum.Enum):
    RUNNER_OS = "runner.os"
    RUNNER_ARCH = "runner.arch"
    MATRIX = "matrix"
    INPUT = "input"
    HASH_FILES = "hashFiles"
    OPAQUE = "step output"

    @property
    def enumerated(self) -> bool:
        """The hole's values are an exact finite set read from the tree or the docs."""
        return self in (HoleKind.RUNNER_OS, HoleKind.RUNNER_ARCH, HoleKind.MATRIX, HoleKind.INPUT)


@dataclass(frozen=True)
class Lit:
    text: str


@dataclass(frozen=True)
class Hole:
    """One `${{ }}` of a key: `domain` is its exact value set when `kind` is
    enumerated, empty otherwise; `name` is the expression it reads."""

    kind: HoleKind
    domain: frozenset[str]
    name: str


Segment = Lit | Hole
# The value each hole of a template took in one parse, in segment order.
Binding = tuple[str, ...]


@dataclass(frozen=True)
class KeyRefusal:
    """A cache key the tree declares that this model cannot judge."""

    where: str
    why: str

    def __str__(self) -> str:
        return f"{self.where}: {self.why}"


@dataclass(frozen=True)
class KeyTemplate:
    """A declared `key`, typed: `segments` in order, holes before index
    `family_end` (but `HASH_FILES`) are family holes, the rest generation
    holes; `sites` names every step that declares it."""

    text: str
    segments: tuple[Segment, ...]
    family_end: int
    sites: tuple[str, ...]
    # Every `restore-keys` line of every site, typed: a restore that misses
    # `key` takes the newest `main` entry whose key opens with one of these,
    # whichever template (or none) saved it.
    restore_prefixes: tuple[tuple[Segment, ...], ...]

    @property
    def holes(self) -> tuple[Hole, ...]:
        return tuple(s for s in self.segments if isinstance(s, Hole))

    def is_family(self, hole_index: int) -> bool:
        """Whether the `hole_index`-th hole names the family, not the generation."""
        n = -1
        for i, seg in enumerate(self.segments):
            if isinstance(seg, Hole):
                n += 1
                if n == hole_index:
                    return seg.kind is not HoleKind.HASH_FILES and i < self.family_end
        raise IndexError(hole_index)

    def split(self, binding: Binding) -> tuple[Binding, Binding]:
        """`binding` as its (family, generation) values."""
        fam = tuple(v for i, v in enumerate(binding) if self.is_family(i))
        gen = tuple(v for i, v in enumerate(binding) if not self.is_family(i))
        return fam, gen

    def parses(self, key: str, *, cap: int = 2) -> list[Binding]:
        """Up to `cap` distinct ways the tree's values produce `key`."""
        return self._parses(key, cap, widened=False)

    def claim_widened_parses(self, key: str, *, cap: int = 2) -> list[Binding]:
        """`parses` with every step-output hole admitting any non-empty text:
        the token-class claim removed, every enumerated domain kept."""
        return self._parses(key, cap, widened=True)

    def prefix_parses(self, prefix_index: int, key: str, *, cap: int = 2) -> list[Binding]:
        """Up to `cap` distinct ways the tree's values make `restore_prefixes[prefix_index]` open `key`."""
        return _match(self.restore_prefixes[prefix_index], key, cap, widened=False, anchored=False)

    def prefix_opens_past_claim(self, prefix_index: int, key: str) -> bool:
        """Whether `restore_prefixes[prefix_index]` opens `key` with some
        step-output value outside its token class, whatever else opens it."""
        return _opens_past_claim(self.restore_prefixes[prefix_index], key)

    def key_prefix_parses(self, key: str, *, cap: int = 2) -> list[Binding]:
        """Up to `cap` distinct ways the tree's values make this `key` itself
        open `key` as a prefix (a restore that misses `key` exactly searches
        for prefix matches of it before any `restore-keys` line). A trailing
        step-output hole renders the whole token it opens: its value is one
        generation's, never a strict prefix of another's."""
        return _match(self.segments, key, cap, widened=False, anchored=False, maximal_tail=True)

    def key_opens_past_claim(self, key: str) -> bool:
        """`prefix_opens_past_claim` for this `key` itself."""
        return _opens_past_claim(self.segments, key)

    def _parses(self, key: str, cap: int, widened: bool) -> list[Binding]:
        return _match(self.segments, key, cap, widened=widened, anchored=True)


def _ends(hole: Hole, key: str, off: int, widened: bool, maximal: bool = False) -> list[int]:
    """Every offset at which `hole`, starting at `off`, can end in `key`
    (`maximal`: a step-output hole ends only where its token does)."""
    if hole.kind.enumerated:
        return sorted({off + len(v) for v in hole.domain if key.startswith(v, off)})
    if hole.kind is HoleKind.HASH_FILES:
        ends = [off]
        if _HEX64.match(key, off) is not None:
            ends.append(off + _HASH_LEN)
        return ends
    if widened:
        return list(range(off + 1, len(key) + 1))
    m = OPAQUE_TOKEN.match(key, off)
    if m is None:
        return []
    return [m.end()] if maximal else list(range(off + 1, m.end() + 1))


def _opens_past_claim(segs: tuple[Segment, ...], key: str) -> bool:
    """Whether `segs` render a prefix of `key` with at least one step-output
    hole bound outside `OPAQUE_TOKEN`: a restore the token-class claim alone
    keeps from opening `key`, even where an in-class binding opens it too."""
    memo: dict[tuple[int, int, bool], bool] = {}

    def reach(i: int, off: int, past: bool) -> bool:
        if i == len(segs):
            return past
        if (i, off, past) in memo:
            return memo[(i, off, past)]
        seg = segs[i]
        hit = False
        if isinstance(seg, Lit):
            hit = key.startswith(seg.text, off) and reach(i + 1, off + len(seg.text), past)
        elif seg.kind is HoleKind.OPAQUE:
            m = OPAQUE_TOKEN.match(key, off)
            in_class_end = off if m is None else m.end()
            hit = any(reach(i + 1, end, past or end > in_class_end) for end in range(off + 1, len(key) + 1))
        else:
            hit = any(reach(i + 1, end, past) for end in _ends(seg, key, off, widened=False))
        memo[(i, off, past)] = hit
        return hit

    return reach(0, 0, False)


def _match(
    segs: tuple[Segment, ...], key: str, cap: int, *, widened: bool, anchored: bool, maximal_tail: bool = False
) -> list[Binding]:
    """Up to `cap` distinct bindings of `segs`' holes that render `key`
    (`anchored`) or a prefix of it (not `anchored`, a `restore-keys` line or
    the `key` itself); `maximal_tail` makes a last step-output hole end only
    where its token does."""
    memo: dict[tuple[int, int], int] = {}

    def ends(i: int, seg: Hole, off: int) -> list[int]:
        return _ends(seg, key, off, widened, maximal_tail and i == len(segs) - 1)

    def count(i: int, off: int) -> int:
        if i == len(segs):
            return 1 if off == len(key) or not anchored else 0
        if (i, off) in memo:
            return memo[(i, off)]
        seg = segs[i]
        n = 0
        if isinstance(seg, Lit):
            if key.startswith(seg.text, off):
                n = count(i + 1, off + len(seg.text))
        else:
            for end in ends(i, seg, off):
                n = min(cap, n + count(i + 1, end))
                if n >= cap:
                    break
        memo[(i, off)] = n
        return n

    out: list[Binding] = []

    def walk(i: int, off: int, acc: tuple[str, ...]) -> None:
        if len(out) >= cap or count(i, off) == 0:
            return
        if i == len(segs):
            out.append(acc)
            return
        seg = segs[i]
        if isinstance(seg, Lit):
            walk(i + 1, off + len(seg.text), acc)
            return
        for end in ends(i, seg, off):
            walk(i + 1, end, acc + (key[off:end],))
            if len(out) >= cap:
                return

    walk(0, 0, ())
    return out


def render(segs: tuple[Segment, ...], binding: Binding) -> str:
    """The text `segs` render to with their holes bound to `binding`, in order."""
    holes = sum(isinstance(seg, Hole) for seg in segs)
    if holes != len(binding):
        raise ValueError(f"{len(binding)} values bind {holes} holes")
    out: list[str] = []
    n = 0
    for seg in segs:
        if isinstance(seg, Lit):
            out.append(seg.text)
        else:
            out.append(binding[n])
            n += 1
    return "".join(out)


@dataclass(frozen=True)
class _Scope:
    """What a key's holes can read where its step runs: the job's matrix
    axes (or why they are unmodelled) and the composite's inputs (or why)."""

    where: str
    matrix: dict[str, frozenset[str] | str] | str
    inputs: dict[str, frozenset[str] | str] | str


def _scalar(value: object) -> str | None:
    """A matrix or `with:` value as the text an expression renders, or None
    when it is not a literal scalar."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str) and "${{" not in value:
        return value
    return None


def _matrix_domains(strategy: object) -> dict[str, frozenset[str] | str] | str:
    """Every axis of a job's literal `strategy.matrix` with its values (the
    axis lists and `include` rows), or why the matrix is not literal."""
    if strategy is None:
        return {}
    if not isinstance(strategy, dict):
        return "`strategy` is not a mapping"
    matrix = strategy.get("matrix")
    if matrix is None:
        return {}
    if not isinstance(matrix, dict):
        return f"`strategy.matrix` {matrix!r} is an expression, not a literal matrix"
    axes: dict[str, set[str] | str] = {}

    def add(axis: object, value: object) -> None:
        if not isinstance(axis, str):
            return
        text = _scalar(value)
        current = axes.setdefault(axis, set())
        if text is None:
            axes[axis] = f"matrix axis {axis!r} holds {value!r}, not a literal scalar"
        elif isinstance(current, set):
            current.add(text)

    for axis, values in matrix.items():
        if axis == "exclude":
            continue
        if axis == "include":
            if not isinstance(values, list) or not all(isinstance(row, dict) for row in values):
                return f"`strategy.matrix.include` {values!r} is not a literal list of rows"
            for row in values:
                for k, v in row.items():
                    add(k, v)
            continue
        if not isinstance(values, list):
            axes[axis] = f"matrix axis {axis!r} is {values!r}, not a literal list"
            continue
        for v in values:
            add(axis, v)
    return {k: (frozenset(v) if isinstance(v, set) else v) for k, v in axes.items()}


def local_action_name(uses: object) -> str | None:
    """The `.github/actions/<name>` directory a local `uses:` runs, however it
    is spelled (`./.github/actions/x/` and `./.github/actions/./x` run `x`),
    or None for any other `uses:`."""
    if not isinstance(uses, str) or not uses.startswith("./"):
        return None
    head, _, name = posixpath.normpath(uses).rpartition("/")
    return name if head == LOCAL_ACTION_PREFIX.removeprefix("./").rstrip("/") and name else None


def _input_domains(action: dict, callers: list[tuple[str, dict]]) -> dict[str, frozenset[str] | str] | str:
    """Every declared input of a composite with each value a caller can give
    it: a literal `with:` value, or its `default` (`""` when it has none) when
    a caller omits it; or why the inputs are unmodelled."""
    declared = action.get("inputs") or {}
    if not isinstance(declared, dict):
        return "`inputs` is not a mapping"
    out: dict[str, frozenset[str] | str] = {}
    for inp, spec in declared.items():
        default = spec.get("default", "") if isinstance(spec, dict) else ""
        values: set[str] = set()
        why: str | None = None
        for where, with_ in callers:
            # Input names are case-insensitive: `with: {V: x}` sets input `v`.
            given = [v for k, v in with_.items() if isinstance(k, str) and k.casefold() == str(inp).casefold()]
            if len(given) > 1:
                why = f"{where} passes input {inp!r} {len(given)} times under different cases"
                break
            raw = given[0] if given else default
            text = _scalar(raw)
            if text is None:
                why = f"{where} passes input {inp!r} as {raw!r}, not a literal"
                break
            values.add(text)
        out[str(inp)] = why if why is not None else frozenset(values)
    return out


def _hole_of(expr: object, scope: _Scope, runs: frozenset[str]) -> Hole | str:
    """The hole `expr` is in a key at `scope` after the run steps `runs`
    (case-folded ids), or why it is not a modelled key node."""
    if isinstance(expr, gha_expr.Call) and expr.name.casefold() == "hashfiles":
        if expr.args and all(isinstance(a, gha_expr.Literal) and a.is_string for a in expr.args):
            args = ", ".join(repr(a.value) for a in expr.args)  # type: ignore[union-attr]
            return Hole(HoleKind.HASH_FILES, frozenset(), f"hashFiles({args})")
        return f"`hashFiles` takes {expr.args!r}, not string literals"
    if not isinstance(expr, gha_expr.ContextRef) or not all(isinstance(p, gha_expr.Prop) for p in expr.path):
        return f"{expr!r} is not a modelled key expression (runner.os, runner.arch, matrix.*, inputs.*, hashFiles, a run step's output)"
    ctx = expr.ctx.casefold()
    path = tuple(p.name for p in expr.path)  # type: ignore[union-attr]
    name = ".".join((ctx, *path))
    if ctx == "runner" and len(path) == 1 and path[0].casefold() in ("os", "arch"):
        if path[0].casefold() == "os":
            return Hole(HoleKind.RUNNER_OS, RUNNER_OS_VALUES, name)
        return Hole(HoleKind.RUNNER_ARCH, RUNNER_ARCH_VALUES, name)
    if ctx in ("matrix", "inputs") and len(path) == 1:
        table = scope.matrix if ctx == "matrix" else scope.inputs
        kind = HoleKind.MATRIX if ctx == "matrix" else HoleKind.INPUT
        if isinstance(table, str):
            return f"`{name}`: {table}"
        domain = table.get(path[0])
        if domain is None:
            return f"`{name}` names no declared {'matrix axis' if ctx == 'matrix' else 'input'}"
        if isinstance(domain, str):
            return f"`{name}`: {domain}"
        if len(domain) > MAX_DOMAIN_VALUES:
            return f"`{name}` takes {len(domain)} values, over {MAX_DOMAIN_VALUES}"
        return Hole(kind, domain, name)
    if ctx == "steps" and len(path) == 3 and path[1].casefold() == "outputs":
        output = path[2].casefold()
        if output in (PRIMARY_KEY_OUTPUT, MATCHED_KEY_OUTPUT):
            return f"`{name}` reads a cache step's key inside a key; only a save's whole key may alias `{PRIMARY_KEY_OUTPUT}`"
        if path[0].casefold() in runs:
            return Hole(HoleKind.OPAQUE, frozenset(), name)
        return f"`{name}` is not the output of an earlier `run:` step of its scope"
    return f"`{name}` is not a modelled key expression (runner.os, runner.arch, matrix.*, inputs.*, hashFiles, a run step's output)"


def _segments(text: str, scope: _Scope, runs: frozenset[str]) -> tuple[Segment, ...] | str:
    """`text` typed into literal and hole segments, or why it cannot be."""
    t = gha_expr.parse_template(text)
    if isinstance(t, gha_expr.Refusal):
        return t.why
    segs: list[Segment] = []
    pos = 0
    for expr, (start, end) in zip(t.exprs, t.spans):
        if start > pos:
            segs.append(Lit(text[pos:start]))
        hole = _hole_of(expr, scope, runs)
        if isinstance(hole, str):
            return hole
        if segs and isinstance(segs[-1], Hole):
            return f"holes `{segs[-1].name}` and `{hole.name}` touch with no literal between them, so a key splits more than one way"
        segs.append(hole)
        pos = end
    if pos < len(text):
        segs.append(Lit(text[pos:]))
    holes = sum(isinstance(s, Hole) for s in segs)
    if holes > MAX_TEMPLATE_HOLES:
        return f"{holes} holes, over {MAX_TEMPLATE_HOLES}"
    if not any(isinstance(s, Lit) and len(s.text) >= KEY_STEM_MIN for s in segs):
        return f"no literal run of {KEY_STEM_MIN} characters or more, so it claims almost any key"
    return tuple(segs)


def _prefix_len(prefix: tuple[Segment, ...], key: tuple[Segment, ...]) -> int | None:
    """How many segments of `key` the `restore-keys` line `prefix` covers, or
    None when it is not a segment-prefix (its last literal may end inside
    `key`'s literal at that place)."""
    if not prefix or len(prefix) > len(key):
        return None
    for i, seg in enumerate(prefix):
        want = key[i]
        last = i == len(prefix) - 1
        if isinstance(seg, Lit) and isinstance(want, Lit) and last:
            if not want.text.startswith(seg.text):
                return None
        elif seg != want:
            return None
    return len(prefix)


def _string_input(step: dict, name: str) -> str | None:
    w = step.get("with")
    v = w.get(name) if isinstance(w, dict) else None
    return v if isinstance(v, str) else None


def _alias(text: str) -> tuple[str, str] | None:
    """(`id`, output) when `text` is exactly one `steps.<id>.outputs.<output>`."""
    t = gha_expr.parse_template(text)
    if isinstance(t, gha_expr.Refusal) or len(t.exprs) != 1 or t.spans[0] != (0, len(text)):
        return None
    e = t.exprs[0]
    if (
        isinstance(e, gha_expr.ContextRef)
        and e.ctx.casefold() == "steps"
        and len(e.path) == 3
        and all(isinstance(p, gha_expr.Prop) for p in e.path)
        and e.path[1].name.casefold() == "outputs"  # type: ignore[union-attr]
    ):
        return e.path[0].name.casefold(), e.path[2].name.casefold()  # type: ignore[union-attr]
    return None


def _scope_templates(steps: list, scope: _Scope, out: list[KeyTemplate], errors: list[KeyRefusal]) -> None:
    """The `RESTORE*` templates of one job's or composite's `steps`, and a
    refusal for every key there this model cannot judge."""
    runs: set[str] = set()
    restores: dict[str, str] = {}
    restore_texts: set[str] = set()
    saves: list[tuple[str, str]] = []
    for i, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        at = f"{scope.where} step {i}"
        sid = step.get("id")
        sid = sid.casefold() if isinstance(sid, str) else None
        row = cache_writer(step.get("uses"))
        if isinstance(row, str):
            errors.append(KeyRefusal(at, row))
        elif isinstance(row, CacheWriter) and row.key_model in (KeyModel.RESTORE_AND_SAVE, KeyModel.RESTORE, KeyModel.SAVE):
            key = _string_input(step, "key")
            if key is None:
                errors.append(KeyRefusal(at, f"{row.name} has no string `key`"))
            elif row.key_model is KeyModel.SAVE:
                saves.append((at, key))
            else:
                t = _restore_template(at, step, key, scope, frozenset(runs), errors)
                if t is not None:
                    out.append(t)
                    restore_texts.add(key)
                    if sid is not None:
                        restores[sid] = key
        if sid is not None and "run" in step:
            runs.add(sid)
    for at, key in saves:
        alias = _alias(key)
        if alias is not None and alias[1] == PRIMARY_KEY_OUTPUT and alias[0] in restores:
            continue
        if alias is not None and alias[1] == MATCHED_KEY_OUTPUT:
            errors.append(KeyRefusal(at, f"the save key {key!r} is a restore's `{MATCHED_KEY_OUTPUT}`, a key the tree does not declare"))
        elif key not in restore_texts:
            errors.append(KeyRefusal(at, f"the save key {key!r} neither aliases a restore step's `{PRIMARY_KEY_OUTPUT}` nor equals the key of a restore step of its scope, so no step restores what it saves"))


def _restore_template(
    at: str, step: dict, key: str, scope: _Scope, runs: frozenset[str], errors: list[KeyRefusal]
) -> KeyTemplate | None:
    segs = _segments(key, scope, runs)
    if isinstance(segs, str):
        errors.append(KeyRefusal(at, f"key {key!r}: {segs}"))
        return None
    family_end = len(segs)
    prefixes: list[tuple[Segment, ...]] = []
    raw = step.get("with", {}).get("restore-keys")
    if raw is not None:
        if not isinstance(raw, str):
            errors.append(KeyRefusal(at, f"`restore-keys` {raw!r} is not text"))
            return None
        lines = [ln.strip() for ln in raw.split("\n") if ln.strip()]
        longest = 0
        for ln in lines:
            pre = _segments(ln, scope, runs)
            if isinstance(pre, str):
                errors.append(KeyRefusal(at, f"restore key {ln!r}: {pre}"))
                return None
            if isinstance(pre[-1], Hole):
                errors.append(KeyRefusal(at, f"restore key {ln!r} ends in hole `{pre[-1].name}`, so the keys it opens do not say where the hole ends"))
                return None
            n = _prefix_len(pre, segs)
            if n is None:
                errors.append(KeyRefusal(at, f"restore key {ln!r} is not a prefix of key {key!r}"))
                return None
            longest = max(longest, n)
            prefixes.append(pre)
        if lines:
            family_end = longest
    return KeyTemplate(key, segs, family_end, (at,), tuple(prefixes))


def _merge(templates: list[KeyTemplate], errors: list[KeyRefusal]) -> tuple[KeyTemplate, ...]:
    """One template per key text: the domains of its holes unioned over every
    site, and the widest family any site restores by."""
    by_text: dict[str, KeyTemplate] = {}
    for t in templates:
        seen = by_text.get(t.text)
        if seen is None:
            by_text[t.text] = t
            continue
        segs: list[Segment] = []
        for a, b in zip(seen.segments, t.segments):
            if isinstance(a, Hole) and isinstance(b, Hole):
                segs.append(Hole(a.kind, a.domain | b.domain, a.name))
            else:
                segs.append(a)
        prefixes = seen.restore_prefixes + tuple(p for p in t.restore_prefixes if p not in seen.restore_prefixes)
        by_text[t.text] = KeyTemplate(
            t.text, tuple(segs), max(seen.family_end, t.family_end), seen.sites + t.sites, prefixes
        )
    for t in by_text.values():
        for h in t.holes:
            if len(h.domain) > MAX_DOMAIN_VALUES:
                errors.append(KeyRefusal(", ".join(t.sites), f"`{h.name}` takes {len(h.domain)} values, over {MAX_DOMAIN_VALUES}"))
    return tuple(sorted(by_text.values(), key=lambda t: t.text))


def _has_cache_key_step(steps: list) -> bool:
    for st in steps:
        row = cache_writer(st.get("uses")) if isinstance(st, dict) else None
        if isinstance(row, str) or (isinstance(row, CacheWriter) and row.key_model is not KeyModel.FORCED_OFF and row.key_model is not KeyModel.RUST_CACHE):
            return True
    return False


def declared_templates(workflows: dict[str, object], actions: dict[str, object]) -> tuple[tuple[KeyTemplate, ...], list[KeyRefusal]]:
    """Every `RESTORE*` key template of the workflow jobs and local
    composites, merged by key text, and every `KeyRefusal` of the tree."""
    out: list[KeyTemplate] = []
    errors: list[KeyRefusal] = []
    callers: dict[str, list[tuple[str, dict]]] = {}
    for name, wf in sorted(workflows.items()):
        jobs = wf.get("jobs") if isinstance(wf, dict) else None
        if not isinstance(jobs, dict):
            continue
        for job_id, job in jobs.items():
            if not isinstance(job, dict) or "uses" in job or not isinstance(job.get("steps"), list):
                continue
            where = f"{name} job {job_id!r}"
            for i, st in enumerate(job["steps"]):
                local = local_action_name(st.get("uses")) if isinstance(st, dict) else None
                if local is not None:
                    w = st.get("with")
                    callers.setdefault(local, []).append(
                        (f"{where} step {i}", w if isinstance(w, dict) else {})
                    )
            if _has_cache_key_step(job["steps"]):
                scope = _Scope(where, _matrix_domains(job.get("strategy")), "a workflow job has no composite inputs")
                _scope_templates(job["steps"], scope, out, errors)
    for name, doc in sorted(actions.items()):
        runs = doc.get("runs") if isinstance(doc, dict) else None
        if not isinstance(runs, dict) or runs.get("using") != "composite" or not isinstance(runs.get("steps"), list):
            continue
        if not _has_cache_key_step(runs["steps"]):
            continue
        nested = sorted(
            other
            for other, other_doc in actions.items()
            if isinstance(other_doc, dict)
            and isinstance(other_doc.get("runs"), dict)
            and isinstance(other_doc["runs"].get("steps"), list)
            and any(isinstance(st, dict) and local_action_name(st.get("uses")) == name for st in other_doc["runs"]["steps"])
        )
        where = f"action {name!r}"
        if nested:
            errors.append(KeyRefusal(where, f"the composite holds a cache key and is reached from composite {nested[0]!r}; its scope is unmodelled"))
            continue
        scope = _Scope(where, "a composite reads no job matrix", _input_domains(doc, callers.get(name, [])))
        _scope_templates(runs["steps"], scope, out, errors)
    return _merge(out, errors), errors


def key_template_errors(workflows: dict[str, object], actions: dict[str, object]) -> list[str]:
    """Why a cache key the tree declares cannot be judged, or []."""
    return [str(e) for e in declared_templates(workflows, actions)[1]]
