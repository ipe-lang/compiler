#!/usr/bin/env python3
"""CI wiring generated from its sources of truth.

Every wiring fact a workflow or committed file repeats from a CI source of
truth is written here, never by hand:

  test-watchers     ci.yml: one `cancel-on-test-red-<id>` merge-group watcher
                    job per `deterministic-checks.json` `test_watchers` id, its
                    `PRODUCER` the producer's context (its `name:`, else id).
  cheap-red-needs   ci.yml: `cancel-on-cheap-red`'s `needs:`, the job of each
                    `deterministic-checks.json` `checks` context, in order.
  verdict <job>     the producer workflow: the phase-verdict aggregator of each
                    `check-manifest.yml` entry with `aggregates` — `name:` its
                    context, `needs:` `changes` then the aggregates in order,
                    and the phase and scopes its aggregated jobs' `if:` name.
  count lines       every workflow: the `N` of each
                    `cargo test … | python3 tools/scripts/wasm-test/wasm_test_count.py N`,
                    the `expect_tests` of the `test-claims.yml` cell it runs.
  required-set.json the branch-protection required set the manifest derives.

A generated region of a workflow sits between the markers

    # >>> generated: <label> (python3 .github/ci/generate_wiring.py --write)
    # <<< generated: <label>

at the indentation of what it holds. The inputs a region is generated from
(the producers' names and `if:`, the checkout pin) are read outside every
region, so a second run regenerates the first run's text byte for byte.

Modes:
  --check   (default) exit 0 iff every generated region, count line and
            `required-set.json` equals its generated text and every generated
            region loads, as YAML reads the whole file, as exactly what its
            text generates (a key below an end marker joins the job above
            it); otherwise name each file and region that differs.
  --write   rewrite them all from their sources; a region that loads
            otherwise than its text is refused with nothing written, since
            the key that changes it sits outside every region.

Every unreadable, malformed or unmatched input — a missing, unknown or
unclosed marker, a count line no cell claims, an aggregated job whose `if:`
names no phase — is refused (exit 1) and nothing is written.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import textwrap
from dataclasses import dataclass

CI_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, CI_DIR)
import cargo_invocation  # noqa: E402
import check_required_set  # noqa: E402
import claims_table  # noqa: E402
import strict_yaml  # noqa: E402
import yaml  # noqa: E402

GITHUB_ROOT = os.path.dirname(CI_DIR)
COMMAND = "python3 .github/ci/generate_wiring.py --write"
FIX = f"regenerate it: {COMMAND}"

MANIFEST = ("ci", "check-manifest.yml")
DETERMINISTIC_CHECKS = ("ci", "deterministic-checks.json")
TEST_CLAIMS = ("ci", "test-claims.yml")
REQUIRED_SET = ("ci", "required-set.json")
WORKFLOWS = "workflows"

WATCHER_WORKFLOW = "ci.yml"
WATCHER_PREFIX = "cancel-on-test-red-"
WATCHERS_LABEL = "test-watchers"
CHEAP_RED_LABEL = "cheap-red-needs"
VERDICT_LABEL = "verdict"
CLASSIFIER_JOB = "changes"
# The phases a verdict judges, each the `changes` output its aggregated jobs
# and its `tier` read.
VERDICT_PHASES = ("tests", "post_merge")
COUNT_SCRIPT = "tools/scripts/wasm-test/wasm_test_count.py"
# The job whose `needs:` list the `cheap-red-needs` region holds.
CHEAP_RED_JOB = "cancel-on-cheap-red"

_JOB_ID = re.compile(r"[A-Za-z_][A-Za-z0-9_-]*\Z")
_BEGIN = re.compile(r"( *)# >>> generated: (\S.*?) \(python3 \.github/ci/generate_wiring\.py --write\)\n?\Z")
_END = re.compile(r"( *)# <<< generated: (\S.*?)\n?\Z")
_MARKER = re.compile(r"(>>>|<<<) generated")
_CHECKOUT = re.compile(r" *(?:- )?uses: (actions/checkout@[0-9a-f]{40}(?: # \S+)?)\n?\Z")
_COUNT = re.compile(
    r"(?P<head> *(?:- )?run: )(?P<src>cargo(?: [A-Za-z0-9_./,=+-]+)+)"
    rf" \| python3 {re.escape(COUNT_SCRIPT)} (?P<n>[0-9]+)(?P<eol>\n?)\Z"
)


class Refused(Exception):
    """An input the generator cannot read into its typed form."""


@dataclass(frozen=True)
class Verdict:
    """A manifest entry with `aggregates`: the aggregator job `job` of
    workflow `producer` reports context `context` over `aggregates`."""

    context: str
    producer: str
    job: str
    aggregates: tuple[str, ...]


@dataclass(frozen=True)
class Region:
    """The lines strictly between a begin and an end marker."""

    label: str
    indent: str
    start: int
    stop: int


@dataclass(frozen=True)
class Unit:
    """One generated piece of one file: its committed and generated text.

    A `loaded` unit compares, as YAML loads the committed file, what a
    region's text generates: a key written below an end marker joins the
    job above it, which the region's own text never shows. `--write`
    cannot regenerate it — the key sits outside every region."""

    path: str
    where: str
    committed: str
    generated: str
    loaded: bool = False

    def message(self) -> str:
        if self.loaded:
            return (
                f"{self.path}: {self.where} does not load as its generated text "
                "(a key outside the markers joins it); move that key out of it or into its source"
            )
        return f"{self.path}: {self.where} differs from its generated text; {FIX}"


@dataclass(frozen=True)
class Plan:
    """Every generated unit, and each touched file's generated whole text."""

    units: tuple[Unit, ...]
    files: dict[str, str]

    def drift(self) -> list[Unit]:
        return [u for u in self.units if u.committed != u.generated]


def _job_id(value: object, what: str) -> str:
    if not isinstance(value, str) or not _JOB_ID.match(value):
        raise Refused(f"{what} {value!r} is not a job id")
    return value


def _read(path: str) -> str:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError) as e:
        raise Refused(f"{path} is unreadable: {e}") from e


def _parse_yaml(text: str, path: str) -> object:
    try:
        return strict_yaml.safe_load(text)
    except yaml.YAMLError as e:
        raise Refused(f"{path} is not strict YAML: {e}") from e


def _load_yaml(path: str) -> object:
    return _parse_yaml(_read(path), path)


def aggregator_job(raw: dict, where: str) -> str:
    """The job id of the aggregator a manifest entry with `aggregates`
    names: its `job:`, a job id other than its context, else its context,
    which must then be a job id. The one reader of `job:`."""
    ctx = raw.get("context")
    if "job" in raw:
        job = _job_id(raw["job"], f"{where}: `job:`")
        if job == ctx:
            raise Refused(f"{where}: `job:` repeats the context; drop it")
        return job
    return _job_id(ctx, f"{where}: context (the aggregator's job id unless `job:` names it)")


def load_manifest(root: str) -> tuple[object, list[Verdict]]:
    """The manifest document and its typed `aggregates` entries."""
    doc = _load_yaml(os.path.join(root, *MANIFEST))
    checks = doc.get("checks") if isinstance(doc, dict) else None
    if not isinstance(checks, list):
        raise Refused(f"{'/'.join(MANIFEST)} has no `checks:` list")
    verdicts: list[Verdict] = []
    for raw in checks:
        if not isinstance(raw, dict) or "aggregates" not in raw:
            if isinstance(raw, dict) and "job" in raw:
                raise Refused(f"{'/'.join(MANIFEST)} entry {raw.get('context')!r} sets `job:` but aggregates nothing")
            continue
        ctx, producer, aggs = raw.get("context"), raw.get("producer"), raw.get("aggregates")
        where = f"{'/'.join(MANIFEST)} entry {ctx!r}"
        if not isinstance(ctx, str) or not ctx or not ctx.isprintable() or ctx != ctx.strip() or "${{" in ctx:
            raise Refused(f"{where}: `context:` is not a printable literal")
        if not isinstance(producer, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+\.yml", producer):
            raise Refused(f"{where}: `producer:` {producer!r} is not a workflow file name")
        if not isinstance(aggs, list) or not aggs:
            raise Refused(f"{where}: `aggregates:` is not a non-empty list")
        ids = tuple(_job_id(a, f"{where}: aggregate") for a in aggs)
        if len(set(ids)) != len(ids) or CLASSIFIER_JOB in ids:
            raise Refused(f"{where}: `aggregates:` repeats a job or names {CLASSIFIER_JOB!r}")
        verdicts.append(Verdict(ctx, producer, aggregator_job(raw, where), ids))
    seen: set[tuple[str, str]] = set()
    for v in verdicts:
        if (v.producer, v.job) in seen:
            raise Refused(f"{'/'.join(MANIFEST)}: two entries name aggregator {v.producer}:{v.job}")
        seen.add((v.producer, v.job))
    return doc, verdicts


def load_deterministic(root: str) -> tuple[list[str], list[str]]:
    """`deterministic-checks.json`'s test-watcher producers and check contexts."""
    path = os.path.join(root, *DETERMINISTIC_CHECKS)
    try:
        doc = json.loads(_read(path))
    except json.JSONDecodeError as e:
        raise Refused(f"{path} is not JSON: {e}") from e
    if not isinstance(doc, dict):
        raise Refused(f"{path}: top level is not an object")
    watchers = doc.get("test_watchers", [])
    if not isinstance(watchers, list) or ("test_watchers" in doc and not watchers):
        raise Refused(f"{path}: `test_watchers` is not a non-empty list")
    producers = [_job_id(w, f"{path}: test_watchers member") for w in watchers]
    checks = doc.get("checks")
    if not isinstance(checks, list) or not checks:
        raise Refused(f"{path}: `checks` is not a non-empty list")
    contexts: list[str] = []
    for c in checks:
        ctx = c.get("context") if isinstance(c, dict) else None
        if not isinstance(ctx, str) or not ctx:
            raise Refused(f"{path}: a `checks` member has no context")
        contexts.append(ctx)
    for what, xs in (("test_watchers", producers), ("checks", contexts)):
        if len(set(xs)) != len(xs):
            raise Refused(f"{path}: `{what}` names a member twice")
    return producers, contexts


def aggregated_scope(cond: object, phase: str) -> str | None:
    """`<scope>` of an aggregated job's `if:` exactly
    `needs.changes.outputs.<phase> == 'true' && needs.changes.outputs.<scope> == 'true'`, else None."""
    if not isinstance(cond, str):
        return None
    m = re.fullmatch(
        rf"needs\.changes\.outputs\.{re.escape(phase)} == 'true' && needs\.changes\.outputs\.([a-z_]+) == 'true'",
        cond,
    )
    return m.group(1) if m else None


def yaml_scalar(text: str) -> str:
    """`text` as a YAML flow scalar: plain when it reads back as itself,
    else double-quoted."""
    try:
        if strict_yaml.safe_load(f"k: {text}\n") == {"k": text}:
            return text
    except yaml.YAMLError:
        pass
    return json.dumps(text)


def _context(job_id: str, job: object, where: str) -> str:
    """A non-matrix job's status context: its literal `name:`, else its id."""
    name = job.get("name", job_id) if isinstance(job, dict) else job_id
    if not isinstance(name, str) or "${{" in name or name != name.strip() or not name.isprintable() or not name:
        raise Refused(f"{where}: job {job_id!r} has a templated or unprintable context {name!r}")
    return name


def watcher_job(producer: str, context: str, checkout: str) -> str:
    """The merge-group test watcher of `producer` (status context `context`)."""
    quoted = "'" + context.replace("'", "''") + "'"
    return (
        f"  {WATCHER_PREFIX}{producer}:\n"
        "    runs-on: ubuntu-latest\n"
        f"    needs: [{CLASSIFIER_JOB}, {producer}]\n"
        "    if: failure() && needs.changes.outputs.merge_group == 'true'\n"
        "    permissions:\n"
        "      actions: write\n"
        "      contents: read\n"
        "    steps:\n"
        f"      - uses: {checkout}\n"
        "        with:\n"
        "          persist-credentials: false\n"
        "          sparse-checkout: |\n"
        "            .github/ci/rerun_policy.py\n"
        "          sparse-checkout-cone-mode: false\n"
        "      - name: Prove a test red\n"
        "        id: proof\n"
        "        env:\n"
        "          GH_TOKEN: ${{ github.token }}\n"
        "          REPO: ${{ github.repository }}\n"
        "          RUN_ID: ${{ github.run_id }}\n"
        "          RUN_ATTEMPT: ${{ github.run_attempt }}\n"
        f"          PRODUCER: {quoted}\n"
        "        run: python3 .github/ci/rerun_policy.py --proven-test-red\n"
        "      - name: Cancel the run on a proven test red\n"
        "        if: steps.proof.outputs.cancel == 'true'\n"
        "        env:\n"
        "          GH_TOKEN: ${{ github.token }}\n"
        "          REPO: ${{ github.repository }}\n"
        "          RUN_ID: ${{ github.run_id }}\n"
        '        run: gh run cancel "$RUN_ID" --repo "$REPO" || echo "::warning::gh run cancel failed for run $RUN_ID."\n'
    )


def generated_jobs(text: str) -> dict:
    """The jobs a generated region's text holds, as YAML loads them."""
    doc = _parse_yaml(textwrap.dedent(text), "generated text")
    if not isinstance(doc, dict):
        raise Refused("generated text is not a mapping of jobs")
    return doc


def verdict_phase(aggregates: tuple[str, ...], jobs: dict, where: str) -> tuple[str, str, list[tuple[str, str]]]:
    """The phase, scope and narrowed `(job, scope)` pairs a verdict over
    `aggregates` judges, read from each aggregated job's `if:`: one phase
    for all; the scope is the first job's, each job keyed on another scope
    is narrowed, in order."""
    phase: str | None = None
    scopes: list[tuple[str, str]] = []
    for a in aggregates:
        job = jobs.get(a)
        if not isinstance(job, dict):
            raise Refused(f"{where}: aggregated job {a!r} is not a job of the workflow")
        found = [(p, s) for p in VERDICT_PHASES if (s := aggregated_scope(job.get("if"), p)) is not None]
        if len(found) != 1:
            raise Refused(
                f"{where}: aggregated job {a!r} `if:` is not exactly "
                "`needs.changes.outputs.<phase> == 'true' && needs.changes.outputs.<scope> == 'true'` "
                f"for a phase in {list(VERDICT_PHASES)}"
            )
        p, s = found[0]
        if phase is not None and p != phase:
            raise Refused(f"{where}: aggregated jobs run in phases {phase!r} and {p!r}; one verdict judges one phase")
        phase = p
        scopes.append((a, s))
    if phase is None:
        raise Refused(f"{where}: the verdict aggregates no job")
    scope = scopes[0][1]
    return phase, scope, [(a, s) for a, s in scopes if s != scope]


def verdict_job(v: Verdict, jobs: dict, checkout: str, where: str) -> str:
    """The phase-verdict aggregator job of `v`."""
    phase, scope, narrowed = verdict_phase(v.aggregates, jobs, where)
    needs = (CLASSIFIER_JOB, *v.aggregates)
    results = "".join(f"            {n}=${{{{ needs.{n}.result }}}}\n" for n in needs)
    text = (
        f"  {v.job}:\n"
        f"    name: {yaml_scalar(v.context)}\n"
        "    runs-on: ubuntu-latest\n"
        f"    needs: [{', '.join(needs)}]\n"
        "    if: always()\n"
        "    steps:\n"
        f"      - uses: {checkout}\n"
        "        with:\n"
        "          persist-credentials: false\n"
        "          sparse-checkout: .github/actions/phase-verdict\n"
        "      - name: Judge the aggregated jobs\n"
        "        uses: ./.github/actions/phase-verdict\n"
        "        with:\n"
        "          results: >-\n"
        f"{results}"
        f"          phase: {phase}\n"
        f"          tier: ${{{{ needs.changes.outputs.{phase} }}}}\n"
        f"          scope: ${{{{ needs.changes.outputs.{scope} }}}}\n"
    )
    if narrowed:
        text += "          scopes: " + " ".join(f"{a}=${{{{ needs.changes.outputs.{s} }}}}" for a, s in narrowed) + "\n"
    return text


# A job key of a generated region: the region holds whole jobs at this indent.
_REGION_JOB = re.compile(r"  ([^\s#:][^:]*):[ \t]*\n?")


def context_jobs(jobs: dict, lines: list[str], spans: list[Region], generated: dict) -> dict[str, list[str]]:
    """The non-matrix jobs of each context of a watcher workflow, read only
    from what a run does not regenerate: the committed jobs outside every
    region and the jobs `generated` (the parsed text the run writes into the
    regions), each under its `name:`, else its id. A hand-edited job inside a
    region names no context: it is drift, never an input."""
    in_region = {
        m.group(1)
        for r in spans
        for line in lines[r.start : r.stop]
        if (m := _REGION_JOB.fullmatch(line))
    }
    by_ctx: dict[str, list[str]] = {}
    sources = [(jid, job) for jid, job in jobs.items() if str(jid) not in in_region]
    for jid, job in [*sources, *generated.items()]:
        if not isinstance(job, dict) or isinstance(job.get("strategy"), dict):
            continue
        name_ = job.get("name", jid)
        if isinstance(name_, str):
            by_ctx.setdefault(name_, []).append(str(jid))
    return by_ctx


def regions(lines: list[str], path: str) -> list[Region]:
    """Every marked region of a file, in order; an unclosed, nested,
    misspelt or repeated marker is refused."""
    out: list[Region] = []
    open_at: tuple[int, str, str] | None = None
    for i, line in enumerate(lines):
        if not _MARKER.search(line):
            continue
        b, e = _BEGIN.fullmatch(line), _END.fullmatch(line)
        if b:
            if open_at is not None:
                raise Refused(f"{path}:{i + 1}: region {b.group(2)!r} opens inside region {open_at[2]!r}")
            open_at = (i, b.group(1), b.group(2))
        elif e:
            if open_at is None or e.group(2) != open_at[2] or e.group(1) != open_at[1]:
                raise Refused(f"{path}:{i + 1}: end marker {e.group(2)!r} closes no open region of that label and indent")
            out.append(Region(open_at[2], open_at[1], open_at[0] + 1, i))
            open_at = None
        else:
            raise Refused(f"{path}:{i + 1}: a generated-region marker is not `# >>> generated: <label> ({COMMAND})` or `# <<< generated: <label>`")
    if open_at is not None:
        raise Refused(f"{path}:{open_at[0] + 1}: region {open_at[2]!r} is never closed")
    labels = [r.label for r in out]
    for label in labels:
        if labels.count(label) > 1:
            raise Refused(f"{path}: region {label!r} is marked twice")
    return out


def _checkout(lines: list[str], spans: list[Region], path: str) -> str:
    """The workflow's pinned checkout, read outside every region."""
    inside = {i for r in spans for i in range(r.start, r.stop)}
    for i, line in enumerate(lines):
        m = _CHECKOUT.fullmatch(line)
        if m and i not in inside:
            return m.group(1)
    raise Refused(f"{path}: no pinned `actions/checkout@<sha>` step outside the generated regions")


def _count_lines(lines: list[str], path: str, cells: dict) -> dict[int, str]:
    """Each count line's index -> its generated text."""
    out: dict[int, str] = {}
    for i, line in enumerate(lines):
        if COUNT_SCRIPT not in line or line.lstrip().startswith("#"):
            continue
        m = _COUNT.fullmatch(line)
        if m is None:
            raise Refused(f"{path}:{i + 1}: a count line is not `run: cargo … | python3 {COUNT_SCRIPT} N`")
        inv = cargo_invocation.parse(m.group("src").split(" ")[1:])
        if isinstance(inv, str):
            raise Refused(f"{path}:{i + 1}: its cargo command is unreadable: {inv}")
        key = claims_table.cell_key(inv)
        if isinstance(key, str):
            raise Refused(f"{path}:{i + 1}: {key}")
        cell = cells.get(key)
        if cell is None:
            raise Refused(f"{path}:{i + 1}: it counts {' '.join(key)}, which no cell of {'/'.join(TEST_CLAIMS)} lists")
        out[i] = f"{m.group('head')}{m.group('src')} | python3 {COUNT_SCRIPT} {cell.expect_tests}{m.group('eol')}"
    return out


def plan(root: str = GITHUB_ROOT) -> Plan:
    """Every generated unit under the `.github` tree `root`."""
    manifest, verdicts = load_manifest(root)
    producers, check_contexts = load_deterministic(root)
    cells_or = claims_table.load_cells(os.path.join(root, *TEST_CLAIMS))
    if isinstance(cells_or, str):
        raise Refused(cells_or)
    cells = {c.key: c for c in cells_or}
    wf_dir = os.path.join(root, WORKFLOWS)
    try:
        names = sorted(n for n in os.listdir(wf_dir) if n.endswith((".yml", ".yaml")))
    except OSError as e:
        raise Refused(f"{wf_dir} is unreadable: {e}") from e
    for v in verdicts:
        if v.producer not in names:
            raise Refused(f"{'/'.join(MANIFEST)} entry {v.context!r}: producer {v.producer!r} is not a workflow")
    if WATCHER_WORKFLOW not in names:
        raise Refused(f"{WORKFLOWS}/{WATCHER_WORKFLOW} is absent")
    units: list[Unit] = []
    files: dict[str, str] = {}
    for name in names:
        rel = f".github/{WORKFLOWS}/{name}"
        path = os.path.join(wf_dir, name)
        text = _read(path)
        doc = _parse_yaml(text, path)
        jobs = doc.get("jobs") if isinstance(doc, dict) else None
        jobs = jobs if isinstance(jobs, dict) else {}
        lines = text.splitlines(keepends=True)
        spans = regions(lines, rel)
        want: dict[str, tuple[str, str]] = {}
        for v in (v for v in verdicts if v.producer == name):
            want[f"{VERDICT_LABEL} {v.job}"] = ("  ", "")
        if name == WATCHER_WORKFLOW:
            want[WATCHERS_LABEL] = ("  ", "")
            want[CHEAP_RED_LABEL] = ("      ", "")
        got = {r.label: r for r in spans}
        for label in sorted(set(want) - set(got)):
            raise Refused(f"{rel}: generated region {label!r} is not marked; add its markers where it belongs")
        for label in sorted(set(got) - set(want)):
            raise Refused(f"{rel}: region {label!r} has no source to generate it from; remove its markers")
        for label, r in got.items():
            if r.indent != want[label][0]:
                raise Refused(f"{rel}: region {label!r} must be indented {len(want[label][0])} spaces")
        checkout = _checkout(lines, spans, rel) if spans else ""
        bodies: dict[str, str] = {}
        for label in got:
            where = f"{rel}: region {label!r}"
            if label == WATCHERS_LABEL:
                parts = []
                for p in producers:
                    if p not in jobs or p.startswith(WATCHER_PREFIX):
                        raise Refused(f"{where}: test_watchers names {p!r}, which is not a {WATCHER_WORKFLOW} producer job")
                    parts.append(watcher_job(p, _context(p, jobs[p], where), checkout))
                bodies[label] = "\n".join(parts)
            elif label != CHEAP_RED_LABEL:
                v = next(v for v in verdicts if v.producer == name and label == f"{VERDICT_LABEL} {v.job}")
                bodies[label] = verdict_job(v, jobs, checkout, where)
        if CHEAP_RED_LABEL in got:
            # After every other region: a generated job's context is read
            # from the very text this run writes for it.
            where = f"{rel}: region {CHEAP_RED_LABEL!r}"
            generated = {
                jid: job for body in bodies.values() if body for jid, job in generated_jobs(body).items()
            }
            by_ctx = context_jobs(jobs, lines, spans, generated)
            needs = []
            for ctx in check_contexts:
                hit = by_ctx.get(ctx, [])
                if len(hit) != 1:
                    raise Refused(f"{where}: check context {ctx!r} is the context of {len(hit)} non-matrix jobs, not one")
                needs.append(f"      - {hit[0]}\n")
            bodies[CHEAP_RED_LABEL] = "".join(needs)
        for label, r in got.items():
            if "".join(lines[r.start : r.stop]) != bodies[label]:
                continue
            where = f"region {label!r}"
            if label == CHEAP_RED_LABEL:
                want_needs = [line.strip().removeprefix("- ") for line in bodies[label].splitlines()]
                owner = jobs.get(CHEAP_RED_JOB)
                got_needs = owner.get("needs") if isinstance(owner, dict) else None
                if got_needs != want_needs:
                    units.append(Unit(rel, f"`{CHEAP_RED_JOB}` `needs:` of {where}", repr(got_needs), repr(want_needs), True))
                continue
            for jid, want_job in generated_jobs(bodies[label]).items():
                if jobs.get(jid) != want_job:
                    units.append(Unit(rel, f"job {jid!r} of {where}", repr(jobs.get(jid)), repr(want_job), True))
        counts = _count_lines(lines, rel, cells)
        out: list[str] = []
        i = 0
        starts = {r.start: r for r in spans}
        while i < len(lines):
            r = starts.get(i)
            if r is not None:
                committed = "".join(lines[r.start : r.stop])
                units.append(Unit(rel, f"region {r.label!r}", committed, bodies[r.label]))
                out.append(bodies[r.label])
                i = r.stop
                continue
            if i in counts:
                units.append(Unit(rel, f"line {i + 1} (wasm test count)", lines[i], counts[i]))
                out.append(counts[i])
            else:
                out.append(lines[i])
            i += 1
        if spans or counts:
            files[path] = "".join(out)
    try:
        required = check_required_set.derive(manifest)
    except check_required_set.Refused as e:
        raise Refused(str(e)) from e
    rs_path = os.path.join(root, *REQUIRED_SET)
    try:
        committed = _read(rs_path)
    except Refused:
        committed = ""
    rendered = check_required_set.render(required)
    units.append(Unit(".github/" + "/".join(REQUIRED_SET), "the required set", committed, rendered))
    files[rs_path] = rendered
    return Plan(tuple(units), files)


def main(argv: list[str] | None = None, root: str = GITHUB_ROOT) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--write", action="store_true")
    args = ap.parse_args(argv)
    try:
        p = plan(root)
    except Refused as e:
        print(f"generate_wiring: {e}; refused", file=sys.stderr)
        return 1
    if args.write:
        stuck = [u for u in p.drift() if u.loaded]
        if stuck:
            for u in stuck:
                print(f"{u.message()}; refused, nothing written", file=sys.stderr)
            return 1
        changed = 0
        for path, text in p.files.items():
            try:
                with open(path, encoding="utf-8") as f:
                    same = f.read() == text
            except (OSError, UnicodeDecodeError):
                same = False
            if not same:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                changed += 1
        print(f"generate_wiring: wrote {changed} file(s); {len(p.units)} generated units match their sources.")
        return 0
    drift = p.drift()
    if drift:
        for u in drift:
            print(u.message(), file=sys.stderr)
        return 1
    print(f"generate_wiring: {len(p.units)} generated units match their sources.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
