"""Fixtures the `manifest_checks` refusal suites share: fixture trees, sample
workflow text and the typed workflow load `main` runs. Not a suite itself."""

from __future__ import annotations

import os as _os
import sys as _sys

_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

import json
import os
import sys
import tempfile
import textwrap
import unittest

from manifest_checks import apt as apt_mod
from manifest_checks import ci_suites
from manifest_checks import claimed_tests
from manifest_checks import deny_emittable
from manifest_checks import deny_stale
from manifest_checks import dependabot_budget
from manifest_checks import drift_untracked
from manifest_checks import fast_gate
from manifest_checks import feature_coverage
from manifest_checks import merge_queue
from manifest_checks import model
from manifest_checks import one_ipe_build
from manifest_checks import one_lock
from manifest_checks import phase_routing
from manifest_checks import pull_request_target
from manifest_checks import push_concurrency
from manifest_checks import references
from manifest_checks import release_only
from manifest_checks import release_parity
from manifest_checks import required_guards
from manifest_checks import runtime_clippy
from manifest_checks import scoped_coverage
from manifest_checks import trust_roots_live
from manifest_checks import wasm_clippy
from manifest_checks import workflow_steps
from manifest_checks import workspace_inheritance

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def verifier_sources() -> list[tuple[str, str]]:
    """`(name, path)` of every verifier source: the entry point and each
    `manifest_checks` module that is neither a suite nor this fixture."""
    pkg = os.path.join(HERE, "manifest_checks")
    out = [("verify-manifest.py", os.path.join(HERE, "verify-manifest.py"))]
    for name in sorted(os.listdir(pkg)):
        if name.endswith(".py") and not name.startswith("test_") and name != "testkit.py":
            out.append((f"manifest_checks/{name}", os.path.join(pkg, name)))
    return out

import cache_keys  # noqa: E402  # the cache-writer table the checks read

check_workflow_steps = workflow_steps.check_workflow_steps
check_merge_queue = merge_queue.check_merge_queue
check_release_only_skips = release_only.check_release_only_skips
check_fast_gate_first = fast_gate.check_fast_gate_first
check_pull_request_target = pull_request_target.check_pull_request_target
check_trust_roots = trust_roots_live.check_trust_roots
check_concurrency_sites = push_concurrency.check_concurrency_sites
check_push_concurrency = push_concurrency.check_push_concurrency
check_one_lock_per_graph = one_lock.check_one_lock_per_graph
check_one_ipe_build = one_ipe_build.check_one_ipe_build
check_scoped_package_coverage = scoped_coverage.check_scoped_package_coverage
check_drift_sees_untracked = drift_untracked.check_drift_sees_untracked
check_apt_one_path = apt_mod.check_apt_one_path
check_dependabot_pr_budget = dependabot_budget.check_dependabot_pr_budget
check_workspace_inheritance = workspace_inheritance.check_workspace_inheritance
check_test_claims = claimed_tests.check_test_claims
check_ci_suites_required = ci_suites.check_ci_suites_required
check_feature_coverage = feature_coverage.check_feature_coverage
check_release_target_parity = release_parity.check_release_target_parity
check_wasm_clippy_legs = wasm_clippy.check_wasm_clippy_legs
check_runtime_clippy_all_targets = runtime_clippy.check_runtime_clippy_all_targets

def _load(root: str, errors: list[str]) -> model.WorkflowSet:
    """The typed workflow load `main` runs once, its refusals recorded as
    `main` records them, for a check under test to consume."""
    wfs = model.WorkflowSet.load(root)
    errors.extend(wfs.rendered())
    return wfs


with open(os.path.join(HERE, "github-env-allowlist.txt")) as _f:
    VALID_ENV_ALLOWLIST = _f.read()


def _write(path: str, content: str) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        f.write(content)


# The `.github/ci/` tools a fixture holds: a tool run names a file that exists.
FIXTURE_TOOLS = (
    "verify-manifest.py", "artifact-guard.sh", "github-env.sh", "strict_yaml.py", "release_only.py",
    "deterministic_checks_output.py", "change_class.py",
)


class WorkflowFixture:
    """A scratch repository whose `.github/` holds workflows/, actions/, ci/ —
    `repo` is the repository root local `uses: ./...` resolve against."""

    def __init__(self, tmp: str):
        self.repo = tmp
        self.root = os.path.join(tmp, ".github")
        os.makedirs(self.root, exist_ok=True)
        tmp = self.root
        _write(os.path.join(tmp, "ci", "github-env-allowlist.txt"), VALID_ENV_ALLOWLIST)
        for tool in FIXTURE_TOOLS:
            _write(os.path.join(tmp, "ci", tool), "")
        self.deterministic_checks(context="unrelated", step="Unrelated step")

    def workflow(self, fname: str, content: str) -> None:
        _write(os.path.join(self.root, "workflows", fname), content)

    def composite(self, name: str, content: str) -> None:
        """Write an arbitrary local composite action at
        `.github/actions/<name>/action.yml`."""
        _write(os.path.join(self.root, "actions", name, "action.yml"), content)

    def deterministic_checks(self, *, context: str, step: str) -> None:
        import json

        _write(
            os.path.join(self.root, "ci", "deterministic-checks.json"),
            json.dumps({"about": "fixture", "checks": [{"context": context, "step": step}]}),
        )

    def errors(self) -> list[str]:
        errors: list[str] = []
        check_workflow_steps(_load(self.root, errors), errors)
        return errors



def _served(workflow: str) -> str:
    """`workflow` (from `_ci`) triggered on a pull request too, so a cache its
    job saves serves the runs that read it."""
    return workflow.replace("on: push\n", "on: [push, pull_request]\n", 1)


def _ci(job_body: str, *, top: str = "") -> str:
    """A one-job `ci.yml` (job id `clippy`) with `job_body` under the job."""
    return (
        "name: ci\non: push\n"
        + top
        + "jobs:\n  clippy:\n    runs-on: ubuntu-latest\n"
        + textwrap.indent(textwrap.dedent(job_body), "    ")
    )


_SHA40 = "55cc8345863c7cc4c66a329aec7e433d2d1c52a9"
_MAIN = "github.ref == 'refs/heads/main'"


_HELPER_CALL = 'bash "$GITHUB_WORKSPACE/.github/ci/github-env.sh"'
_REQS = '"$GITHUB_WORKSPACE/.github/ci/requirements.txt"'
_PINNED_SHA = "0123456789abcdef0123456789abcdef01234567"
_DIGEST = "sha256:" + "ab" * 32


def _block(run: str) -> str:
    """A one-step job whose `run:` is `run` as a YAML literal block."""
    body = "".join(f"      {line}\n" for line in run.split("\n"))
    return f"steps:\n  - name: P\n    run: |\n{body}"


_CANONICAL_PIP = (
    "PIP_CONFIG_FILE=/dev/null python3 -m pip install --isolated --require-hashes "
    f"--only-binary :all: -r {_REQS}"
)


_CHECKOUT = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
_SETUP_PY = "actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"
_TOOL = "python3 .github/ci/verify-manifest.py"
_LIVE_PIP = workflow_steps.CANONICAL_PIP_INSTALL


def _job(steps: str, *, runs_on: str = "ubuntu-latest", job: str = "", top: str = "") -> str:
    """A one-job workflow (job id `t`) whose steps are the YAML `steps`."""
    return (
        "name: t\non: push\n" + top + "jobs:\n  t:\n"
        f"    runs-on: {runs_on}\n" + textwrap.indent(job, "    ")
        + "    steps:\n" + textwrap.indent(steps, "      ")
    )


def _block_step(name: str, run: str) -> str:
    """A step whose `run:` is `run` as a YAML literal block."""
    return f"- name: {name}\n  run: |\n" + textwrap.indent(run, "    ") + "\n"


def _run(name: str, run: str, extra: str = "") -> str:
    return f"- name: {name}\n  run: {json.dumps(run)}\n" + textwrap.indent(extra, "  ")


_PAIR_A = {"context": "a", "integration_id": 15368}
_RS_A = json.dumps([_PAIR_A]).encode()


def _status_rule(checks: list | None = None, **over: object) -> dict:
    params = {
        "strict_required_status_checks_policy": False,
        "do_not_enforce_on_create": False,
        "required_status_checks": [_PAIR_A] if checks is None else checks,
    }
    params.update(over)
    return {"type": "required_status_checks", "parameters": params}


def _pr_rule(**over: object) -> dict:
    """The pinned `pull_request` rule (`check_required_set.PULL_REQUEST`), with `over` applied."""
    import copy  # noqa: PLC0415
    import check_required_set  # noqa: PLC0415  # sibling module; SSOT of the review pins

    params = copy.deepcopy(check_required_set.PULL_REQUEST)
    params.update(over)
    return {"type": "pull_request", "parameters": params}


def _queue_pin(key: str) -> object:
    """The pinned value of merge-queue parameter `key` (`check_required_set.MERGE_QUEUE`)."""
    import check_required_set  # noqa: PLC0415  # sibling module; SSOT of the queue pins

    return check_required_set.MERGE_QUEUE[key]


def _queue_rule(**over: object) -> dict:
    """The pinned `merge_queue` rule (`check_required_set.MERGE_QUEUE`), with `over` applied."""
    import check_required_set  # noqa: PLC0415  # sibling module; SSOT of the queue pins

    params = dict(check_required_set.MERGE_QUEUE)
    params.update(over)
    return {"type": "merge_queue", "parameters": params}


def _ruleset(checks: list | None = None, **over: object) -> dict:
    """A ruleset GET body, in the live response's full shape, requiring
    `checks` (default: context `a`)."""
    rs = {
        "id": 22326541,
        "name": "main-protection",
        "target": "branch",
        "source_type": "Repository",
        "source": "o/r",
        "enforcement": "active",
        "conditions": {"ref_name": {"exclude": [], "include": ["~DEFAULT_BRANCH"]}},
        "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, _pr_rule(), _status_rule(checks), _queue_rule()],
        "node_id": "n",
        "created_at": "t",
        "updated_at": "t",
        "bypass_actors": [],
        "current_user_can_bypass": "never",
        "_links": {"self": {"href": "h"}},
    }
    rs.update(over)
    return rs


def _with_rules(*swap: tuple[str, object]) -> dict:
    """`_ruleset()` with the rule of each named type replaced (None drops it)."""
    rules = []
    table = dict(swap)
    for rule in _ruleset()["rules"]:
        if rule["type"] not in table:
            rules.append(rule)
        elif table[rule["type"]] is not None:
            rules.append(table[rule["type"]])
    return _ruleset(rules=rules)


_ENV_MAIN_ONLY = {
    "name": "ruleset-admin-read",
    "can_admins_bypass": False,
    "deployment_branch_policy": {"protected_branches": False, "custom_branch_policies": True},
}
_POLICIES_MAIN = {"total_count": 1, "branch_policies": [{"id": 1, "name": "main", "type": "branch"}]}


def crs_put_keys() -> tuple[str, ...]:
    """`check_required_set.PUT_KEYS`, imported from this directory."""
    import check_required_set  # noqa: PLC0415

    return check_required_set.PUT_KEYS


_MQ_OK = """\
on:
  push:
    branches: [main]
  pull_request:
  merge_group:
permissions:
  contents: read
jobs:
  full:
    runs-on: ubuntu-latest
    if: needs.changes.outputs.code == 'true' || (github.event_name != 'pull_request' && github.event_name != 'merge_group')
    steps:
      - run: echo full
  cancel:
    runs-on: ubuntu-latest
    if: >-
      failure() &&
      github.event_name == 'pull_request' &&
      github.event.pull_request.head.repo.full_name == github.repository
    permissions:
      actions: write
    steps:
      - run: echo cancel
"""


_ADMIN_FILE = "ruleset-admin-read.yml"


def _admin_read(*, extra: str = "", ref: str = "${{ secrets.RULESET_READ_TOKEN }}", job: str = "ruleset-admin-read",
                env: str = "    environment: ruleset-admin-read\n") -> str:
    """A schedule-only workflow whose job `job` reads the admin-read secret."""
    return (
        f"on:\n  schedule:\n    - cron: '30 4 * * *'\n{extra}permissions:\n  contents: read\n"
        f"jobs:\n  {job}:\n    runs-on: ubuntu-latest\n{env}    steps:\n"
        f"      - run: echo x\n        env:\n          T: {ref}\n"
    )


_RO_OK = """\
on: [pull_request, merge_group]
permissions:
  contents: read
jobs:
  changes:
    runs-on: ubuntu-latest
    steps:
      - run: echo classify
  heavy:
    name: heavy (${{ matrix.os }})
    strategy:
      matrix:
        os: [linux]
    runs-on: ubuntu-latest
    needs: [changes]
    if: >-
      needs.changes.outputs.code == 'true'
      || needs.changes.outputs.release_only == 'true'
    steps:
      - name: Release-only diff - trivial pass
        if: needs.changes.outputs.release_only == 'true'
        run: echo "release-only diff; trivial pass, not a skip."
      - if: needs.changes.outputs.release_only != 'true'
        run: cargo build
"""

_RO_SKIP_IF = (
    "    if: >-\n"
    "      needs.changes.outputs.code == 'true'\n"
    "      || needs.changes.outputs.release_only == 'true'\n"
)


_FG_OK = textwrap.dedent(
    """\
    on: [pull_request]
    jobs:
      changes:
        runs-on: ubuntu-latest
        steps: [{run: "true"}]
      fmt:
        runs-on: ubuntu-latest
        steps: [{run: "true"}]
      clippy:
        needs: changes
        runs-on: ubuntu-latest
        steps: [{run: "true"}]
      manifest-lock-consistency:
        runs-on: ubuntu-latest
        steps: [{run: "true"}]
      panic-scan:
        runs-on: ubuntu-latest
        steps: [{run: "true"}]
      test-prep:
        needs: changes
        runs-on: ubuntu-latest
        steps: [{run: "true"}]
      test-run:
        needs: [test-prep, fmt, clippy, manifest-lock-consistency, panic-scan]
        runs-on: ubuntu-latest
        strategy: {matrix: {shard: [1, 2]}}
        steps:
          - uses: actions/download-artifact@v7
            with: {name: nextest-archive}
      e2e:
        needs: [changes, test-prep, fmt, clippy, manifest-lock-consistency, panic-scan]
        if: needs.changes.outputs.code == 'true'
        runs-on: ubuntu-latest
        strategy: {matrix: {shard: [1, 2]}}
        steps:
          - uses: actions/download-artifact@v7
            with: {name: nextest-archive}
    """
)
_FG_GATES = {"fmt", "clippy", "manifest-lock-consistency", "panic-scan"}


# A head-free pull_request_target + merge_group workflow: the shape
# `trust-root-diff.yml` takes (the live file is proven in `TestPullRequestTarget`).
_PRT_OK = """\
name: prt
on:
  pull_request_target:
    types: [opened, synchronize]
  merge_group:
permissions:
  contents: read
  pull-requests: read
jobs:
  check:
    name: check
    runs-on: ubuntu-latest
    steps:
      - name: Decide
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          set -euo pipefail
          gh api "repos/$GITHUB_REPOSITORY/contents/x?ref=$GITHUB_SHA" > "$RUNNER_TEMP/x"
          python3 "$RUNNER_TEMP/x"
"""


check_phase_routing = phase_routing.check_phase_routing

_PH_CHECKOUT = (
    "      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\n"
    "        with:\n"
    "          persist-credentials: false\n"
    "          sparse-checkout: .github/actions/phase-verdict\n"
)


def _ph_verdict(needs: list[str], phase: str, scope: str) -> str:
    pairs = "".join(f"            {n}=${{{{ needs.{n}.result }}}}\n" for n in needs)
    return (
        "      - name: Judge the aggregated jobs\n"
        "        uses: ./.github/actions/phase-verdict\n"
        "        with:\n"
        "          results: >-\n"
        f"{pairs}"
        f"          phase: {phase}\n"
        f"          tier: ${{{{ needs.changes.outputs.{phase} }}}}\n"
        f"          scope: ${{{{ needs.changes.outputs.{scope} }}}}\n"
    )


# A routed workflow holding one job of every phase, each phase-11/12 job
# behind its own phase verdict. Every refusal below is one edit of it.
_PH_OK = (
    "on:\n  push:\n    branches: [main]\n  pull_request:\n  merge_group:\n  workflow_dispatch:\n"
    "permissions:\n  contents: read\n"
    "jobs:\n"
    "  changes:\n"
    "    runs-on: ubuntu-latest\n"
    "    outputs:\n"
    "      cheap: ${{ github.event_name != 'push' }}\n"
    "      tests: ${{ github.event_name != 'pull_request' && github.event_name != 'push' }}\n"
    "      post_merge: ${{ github.event_name != 'pull_request' && github.event_name != 'merge_group' }}\n"
    "      code: ${{ steps.classify.outputs.code != 'false' }}\n"
    "      release_only: ${{ steps.release.outputs.release_only == 'true' }}\n"
    "    steps:\n      - run: echo classify\n"
    "  guard:\n"
    "    runs-on: ubuntu-latest\n"
    "    steps:\n      - run: echo guard\n"
    "  fmt:\n"
    "    runs-on: ubuntu-latest\n"
    "    needs: changes\n"
    "    if: needs.changes.outputs.cheap == 'true'\n"
    "    steps:\n      - run: echo fmt\n"
    "  floor:\n"
    "    runs-on: ubuntu-latest\n"
    "    needs: [changes, fmt]\n"
    "    if: (needs.changes.outputs.cheap == 'true' && needs.changes.outputs.code == 'true') || needs.changes.outputs.release_only == 'true'\n"
    "    steps:\n      - run: echo floor\n"
    "  test-run:\n"
    "    runs-on: ubuntu-latest\n"
    "    needs: [changes, fmt, guard]\n"
    "    if: needs.changes.outputs.tests == 'true' && needs.changes.outputs.code == 'true'\n"
    "    steps:\n      - run: echo test\n"
    "  test:\n"
    "    runs-on: ubuntu-latest\n"
    "    needs: [changes, test-run]\n"
    "    if: always()\n"
    "    steps:\n"
    + _PH_CHECKOUT
    + _ph_verdict(["changes", "test-run"], "tests", "code")
    + "  asan:\n"
    "    runs-on: ubuntu-latest\n"
    "    needs: changes\n"
    "    if: needs.changes.outputs.post_merge == 'true' && needs.changes.outputs.code == 'true'\n"
    "    steps:\n      - run: echo asan\n"
    "  asan-all:\n"
    "    runs-on: ubuntu-latest\n"
    "    needs: [changes, asan]\n"
    "    if: always()\n"
    "    steps:\n"
    + _PH_CHECKOUT
    + _ph_verdict(["changes", "asan"], "post_merge", "code")
    + "      - name: Extra proof\n"
    "        if: needs.asan.result == 'success'\n"
    "        run: echo proof\n"
    "  cancel:\n"
    "    runs-on: ubuntu-latest\n"
    "    needs: [fmt, guard]\n"
    "    if: failure() && github.event_name == 'pull_request'\n"
    "    steps:\n      - run: echo cancel\n"
)
_PH_GATES = frozenset({"fmt", "test", "asan-all", "guard", "changes"})


def _phase_verdict_script() -> str:
    import yaml

    with open(os.path.join(HERE, "..", "actions", "phase-verdict", "action.yml")) as f:
        action = yaml.safe_load(f)
    steps = action["runs"]["steps"]
    assert len(steps) == 1 and steps[0]["shell"] == "bash"
    return steps[0]["run"]


# `_PRT_OK` naming the protected tree the way `trust-root-diff.yml` does: it
# fetches `.github/ci/*` through the REST API into the runner temp directory.
_PRT_TREE = _PRT_OK.replace(
    '          gh api "repos/$GITHUB_REPOSITORY/contents/x?ref=$GITHUB_SHA" > "$RUNNER_TEMP/x"\n',
    "          for f in .github/ci/trust_roots.py .github/CODEOWNERS; do\n"
    '            gh api "repos/$GITHUB_REPOSITORY/contents/$f?ref=$GITHUB_SHA" > "$RUNNER_TEMP/${f##*/}"\n'
    "          done\n",
)
_NOT_CLOSED = "but is not itself one of"
_WRITES_TREE = "writes into .github/ci/"


_PUSH_WF = """\
name: w
on:
  push:
    branches: [main]
  pull_request:
concurrency:
  group: GROUP
  cancel-in-progress: true
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: 'true'
"""


_MERGE_GROUP_WF = """\
name: w
on:
  pull_request:
  merge_group:
concurrency:
  group: GROUP
  cancel-in-progress: CANCEL
jobs:
  j:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
"""


def _lock(*packages: tuple[str, str | None]) -> str:
    out = ["# This file is automatically @generated by Cargo.", "version = 4", ""]
    for name, source in packages:
        out += ["[[package]]", f'name = "{name}"', 'version = "1.0.0"']
        if source is not None:
            out.append(f'source = "{source}"')
        out.append("")
    return "\n".join(out)


_REG = "registry+https://github.com/rust-lang/crates.io-index"
_ROOT_LOCK = _lock(("ipe", None), ("panic-scan", None), ("syn", _REG))
_DEPENDABOT = """\
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule: {interval: weekly}
  - package-ecosystem: cargo
    %s
    schedule: {interval: weekly}
"""



_BUDGET = """\
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule: {interval: weekly}
    %s
  - package-ecosystem: cargo
    %s
    schedule: {interval: weekly}
    %s
"""


_IB_OK = """\
on: pull_request
jobs:
  changes:
    runs-on: ubuntu-latest
    steps:
      - run: echo classify
  build-tools:
    runs-on: ubuntu-latest
    steps:
      - run: |
          cargo build --release -p ipe
          cargo build --release -p regen-cli-transcripts
      - uses: actions/upload-artifact@0000000000000000000000000000000000000000
        with:
          name: ci-ipe-release
          path: target/release/ipe
  consumer:
    needs: [changes, build-tools]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@0000000000000000000000000000000000000000
        with:
          name: ci-ipe-release
          path: /tmp/ipe-release
      - run: |
          cd "$EMITTED"
          cargo build --release
          cargo build -p ipe-runtime-rust --target wasm32-unknown-unknown
          cargo nextest run -p ipe
"""
_IB_CONSUMER_RUN = "          cargo nextest run -p ipe\n"


_IB_FILES = {
    "Cargo.toml": '[workspace]\nmembers = ["src/ipe-cli", "src/ipe-docs", "tools/panic-scan"]\n',
    "src/ipe-cli/Cargo.toml": '[package]\nname = "ipe"\n',
    "src/ipe-cli/src/main.rs": "fn main() {}\n",
    "src/ipe-docs/Cargo.toml": '[package]\nname = "ipe_docs"\n',
    "tools/panic-scan/Cargo.toml": '[package]\nname = "panic-scan"\n',
    "editors/grammar/README.md": "x\n",
}



_SC_LOCK = """\
version = 4

[[package]]
name = "rt"
version = "0.1.0"
dependencies = [
 "dx",
 "serde 1.0.0",
]

[[package]]
name = "dx"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
_SC_FILES = {
    "Cargo.toml": '[workspace]\nmembers = ["src/rt", "src/dx", "src/other"]\n',
    "Cargo.lock": _SC_LOCK,
    "src/rt/Cargo.toml": '[package]\nname = "rt"\n',
    "src/rt/src/lib.rs": 'const F: &str = include_str!("../../shared/f.txt");\nconst R: &str = "../..";\n',
    "src/dx/Cargo.toml": '[package]\nname = "dx"\n',
    "src/dx/src/lib.rs": "pub fn f() {}\n",
    "src/shared/f.txt": "data\n",
    "src/other/Cargo.toml": '[package]\nname = "other"\n',
    "src/other/src/lib.rs": "pub fn g() {}\n",
}
_SC_WF = """\
on: pull_request
jobs:
  changes:
    runs-on: ubuntu-latest
    steps:
      - run: echo classify
  asan:
    needs: changes
    if: needs.changes.outputs.emit != 'false' || github.event_name != 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - run: cargo +nightly --locked test -p rt
"""
_SC_SCOPE = ("src/rt/**", "src/dx/**", "src/shared/**")



_APT_WF = """\
on: pull_request
jobs:
  jail:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/apt-install
        with:
          packages: bubblewrap
      - run: {run}
"""
_APT_ACTION = """\
name: x
description: x
runs:
  using: composite
  steps:
    - shell: bash
      run: {run}
"""


_DU_WF = """\
on: pull_request
jobs:
  drift:
    runs-on: ubuntu-latest
    steps:
      - run: ./gen --repo-root .
      - run: tools/scripts/generated-unchanged.sh docs/reference/x.md docs/reference/x/
"""
_DU_MANIFEST = """\
checks:
  - context: drift
    disposition: gate
    producer: ci.yml
    local:
      tier: quick
      run:
        - cmd: cargo run -p gen -- --repo-root {repo_root}
          differs: local build
        - tools/scripts/generated-unchanged.sh docs/reference/x.md
"""


_WI_ROOT = """\
[workspace]
members = ["a", "rt"]

[workspace.package]
edition = "2024"

[workspace.lints.clippy]
unwrap_used = "deny"
"""
_WI_INHERITS = '[package]\nname = "a"\nedition.workspace = true\n\n[lints]\nworkspace = true\n'
_WI_OWN = '[package]\nname = "rt"\nedition = "2024"\n\n[lints.clippy]\npanic = "deny"\n'


_TC_CLAIMS = """\
cells:
  - package: p
    target: lib
    platform: wasm32-unknown-unknown
    features: [a]
    owner: wasm
    expect_tests: 3
"""
_TC_LOCK = _lock(("p", None), ("wasm-bindgen", _REG)).replace(
    'name = "wasm-bindgen"\nversion = "1.0.0"', 'name = "wasm-bindgen"\nversion = "0.2.126"'
)
_TC_MANIFEST = """\
checks:
  - context: wasm
    disposition: gate
    producer: ci.yml
"""
_TC_PIN = """\
      - uses: taiki-e/install-action@4cef1412cce204788f482e778a0b9187f9626a29 # v2
        with:
          tool: wasm-bindgen@0.2.126
"""
_TC_RUN = (
    "cargo test -p p --target wasm32-unknown-unknown --features a --lib"
    " | python3 tools/scripts/wasm-test/wasm_test_count.py 3"
)
_TC_CLAIM = """\
      - name: Count
        shell: bash
        env:
          CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER: wasm-bindgen-test-runner
        run: %s
"""


def _tc_ci(steps: str, *, job: str = "wasm", name: str = "wasm") -> str:
    return f"name: ci\non: [push]\njobs:\n  {job}:\n    name: {name}\n    runs-on: ubuntu-latest\n    steps:\n{steps}"


def _tc_env(claim: str, line: str) -> str:
    return claim.replace("        env:\n", f"        env:\n          {line}\n")


_TC_OK = _tc_ci(_TC_PIN + _TC_CLAIM % _TC_RUN)


_SUITE_WF = """\
name: w
on:
  pull_request:
jobs:
  guard:
JOB_KEYS    runs-on: ubuntu-latest
    steps:
      - run: echo hi
      - name: suite
STEP_KEYS        run: RUN
"""

_SUITE_GATE = [{"context": "guard", "disposition": "gate", "producer": "w.yml"}]

_FC_CI = """\
on: pull_request
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - run: cargo nextest run -p ipe
  wasi-run:
    runs-on: ubuntu-latest
    steps:
      - run: cargo clippy -p ipe --features wasi_run,signing --all-targets
  advisory:
    runs-on: ubuntu-latest
    steps:
      - run: cargo check -p ipe --all-features
"""
_FC_ENTRIES = [{"context": "test", "disposition": "gate", "producer": "ci.yml", "aggregates": ["wasi-run"]}]
_FC_FILES = {
    "Cargo.toml": '[workspace]\nmembers = ["src/ipe-cli", "src/compiler/ffi", "src/runtime/rust"]\n',
    "src/ipe-cli/Cargo.toml": (
        '[package]\nname = "ipe"\n'
        "[features]\nsigning = []\nwasi_run = []\n"
        '[dev-dependencies]\nipe_ffi = { path = "../compiler/ffi", features = ["testing"] }\n'
    ),
    "src/compiler/ffi/Cargo.toml": '[package]\nname = "ipe_ffi"\n[features]\ntesting = []\n',
    "src/runtime/rust/Cargo.toml": '[package]\nname = "ipe-runtime-rust"\n[features]\nasync = []\n',
}

_RT_CI = """\
on: pull_request
env:
  CARGO_TERM_COLOR: always
  CARGO_INCREMENTAL: '0'
jobs:
  release-targets-run:
    strategy:
      fail-fast: false
      matrix:
        include:
          - os: ubuntu-latest
            target: x86_64-unknown-linux-musl
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
      - uses: ./.github/actions/release-target-toolchain
        with:
          target: ${{ matrix.target }}
      - name: Check ipe + ipe-ffi-inspector
        shell: bash
        env:
          TARGET: ${{ matrix.target }}
        run: cargo check --release --locked --features wasi_run --target "$TARGET" -p ipe -p ipe-ffi-inspector
"""
_RT_MANUAL = """\
on: workflow_dispatch
jobs:
  release-targets-native:
    strategy:
      fail-fast: false
      matrix:
        include:
          - os: macos-latest
            target: aarch64-apple-darwin
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
      - uses: ./.github/actions/release-target-toolchain
        with:
          target: ${{ matrix.target }}
      - name: Check ipe + ipe-ffi-inspector
        shell: bash
        env:
          TARGET: ${{ matrix.target }}
        run: cargo check --release --locked --features wasi_run --target "$TARGET" -p ipe -p ipe-ffi-inspector
  release-targets-freebsd:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
      - uses: vmactions/freebsd-vm@0000000000000000000000000000000000000000
        with:
          disable-cache: "true"
          prepare: pkg install -y rust
          run: |
            cargo check --release --locked --features wasi_run -p ipe -p ipe-ffi-inspector
"""
_RT_RELEASE = """\
on: workflow_dispatch
jobs:
  resolve-tag:
    runs-on: ubuntu-latest
    steps:
      - run: echo "tag=v1.0.0" >> "$GITHUB_OUTPUT"
  build:
    needs: resolve-tag
    strategy:
      fail-fast: false
      matrix:
        include:
          - os: ubuntu-latest
            artifact: ipe-linux-x64
            target: x86_64-unknown-linux-musl
            ext: ''
          - os: macos-latest
            artifact: ipe-darwin-arm64
            target: aarch64-apple-darwin
            ext: ''
    runs-on: ${{ matrix.os }}
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          ref: ${{ needs.resolve-tag.outputs.tag }}
      - uses: ./.github/actions/release-target-toolchain
        with:
          target: ${{ matrix.target }}
      - name: Build ipe + ipe-ffi-inspector
        shell: bash
        env:
          TARGET: ${{ matrix.target }}
        run: cargo build --release --locked --features wasi_run --target "$TARGET" -p ipe -p ipe-ffi-inspector
      - name: Stage
        shell: bash
        env:
          TARGET: ${{ matrix.target }}
          EXT: ${{ matrix.ext }}
        run: |
          mkdir -p dist
          cp "target/$TARGET/release/ipe$EXT" dist/
  build-freebsd:
    needs: resolve-tag
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@0000000000000000000000000000000000000000
        with:
          ref: ${{ needs.resolve-tag.outputs.tag }}
      - uses: vmactions/freebsd-vm@0000000000000000000000000000000000000000
        with:
          disable-cache: "true"
          prepare: pkg install -y rust
          run: |
            cargo build --release --locked --features wasi_run -p ipe -p ipe-ffi-inspector
            mkdir -p dist
            cp target/release/ipe dist/ipe
      - uses: actions/upload-artifact@0000000000000000000000000000000000000000
        with:
          name: ipe-freebsd-x64
          path: dist/ipe-freebsd-x64.tar.gz
  release:
    needs: [build, build-freebsd]
    runs-on: ubuntu-latest
    steps:
      - run: |
          expected="ipe-linux-x64 ipe-darwin-arm64 ipe-freebsd-x64"
          echo done
"""
# The local actions the native jobs run, as the repository holds them:
# check 23 pins their bodies, so the fixture is the real text.
_RT_REPO = os.path.dirname(os.path.dirname(HERE))


def _rt_action_text(name: str) -> str:
    with open(os.path.join(_RT_REPO, ".github", "actions", name, "action.yml")) as f:
        return f.read()


_RT_ACTION = _rt_action_text("rust-toolchain-pinned")
_RT_TOOLCHAIN = _rt_action_text("release-target-toolchain")
_RT_APT = _rt_action_text("apt-install")
# The first line of `_RT_APT`'s one `run` text, where a test splices a line.
_RT_APT_RUN = "      run: |\n        set -euo pipefail\n"


action_metadata = sys.modules["action_metadata"]
_AM = action_metadata
_VM_DECL = """\
name: vm
inputs:
  sync-time:
    description: sync
  run:
    description: run
  token:
    required: true
    default: ${{ github.token }}
  usesh:
    deprecationMessage: ignored
runs:
  using: node20
  main: index.js
"""


def _tree(*entries: tuple[bytes, str, str]) -> bytes:
    """A git tree object body from (mode, name, object id) entries."""
    return b"".join(mode + b" " + name.encode("utf-8") + b"\0" + bytes.fromhex(oid) for mode, name, oid in entries)


class _PinObjects:
    """The git objects of one synthetic pinned commit: its root tree, the
    trees down `subpath`, and the action metadata blob."""

    def __init__(
        self, yml: str | bytes = _VM_DECL, subpath: tuple[str, ...] = (), fname: str = "action.yml",
        leaf_extra: tuple[tuple[bytes, str, str], ...] = (), mode: bytes = b"100644",
        commit_head: bytes | None = None,
    ) -> None:
        self.objects: dict[str, object] = {}
        blob = self.put("blob", yml if isinstance(yml, bytes) else yml.encode("utf-8"))
        tid = self.put("tree", _tree((mode, fname, blob), *leaf_extra))
        for seg in reversed(subpath):
            tid = self.put("tree", _tree((b"40000", seg, tid)))
        head = commit_head if commit_head is not None else b"tree " + tid.encode("ascii") + b"\n"
        self.sha = self.put("commit", head + b"author a <a@a> 0 +0000\n\nmsg\n")

    def put(self, otype: str, data: bytes) -> str:
        oid = _AM.object_id(otype, data)
        self.objects[oid] = _AM.GitObject(otype, data)
        return oid

    def text(self) -> str:
        return _AM.serialise(self.objects)  # type: ignore[arg-type]


_TL_OK = """\
name: ok
on: pull_request
permissions:
  contents: read
jobs:
  a:
    runs-on: ubuntu-latest
    steps:
      - run: echo a
  b:
    needs: a
    runs-on: ubuntu-latest
    steps:
      - run: echo b
  c:
    needs: [a, b]
    runs-on: ubuntu-latest
    steps:
      - run: echo c
"""


_MR_CI = """\
on: pull_request
permissions:
  contents: read
jobs:
  changes:
    runs-on: ubuntu-latest
    steps:
      - run: echo classify
  a:
    name: alpha
    needs: changes
    runs-on: ubuntu-latest
    steps:
      - run: echo a
  b:
    needs: changes
    runs-on: ubuntu-latest
    steps:
      - run: echo b
  verdict:
    if: always()
    needs: [changes, a, b]
    runs-on: ubuntu-latest
    steps:
      - run: echo verdict
"""

_MR_OTHER = """\
on: pull_request
permissions:
  contents: read
jobs:
  o:
    runs-on: ubuntu-latest
    steps:
      - run: echo o
"""


def _mr_entries() -> list[dict]:
    return [
        {"context": "verdict", "disposition": "gate", "producer": "ci.yml", "aggregates": ["a", "b"]},
        {"context": "changes", "disposition": "gate", "producer": "ci.yml"},
        {"context": "o", "disposition": "informational", "producer": "other.yml", "owner": "x"},
    ]


class _ManifestFixture(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name

    def errors(self, entries: list | None = None, ci: str = _MR_CI, other: str = _MR_OTHER,
               extra: dict[str, str] | None = None) -> list[str]:
        for name, text in {"ci.yml": ci, "other.yml": other, **(extra or {})}.items():
            _write(os.path.join(self.root, "workflows", name), text)
        errors: list[str] = []
        wfs = _load(self.root, errors)
        references.check_manifest_references(wfs, _mr_entries() if entries is None else entries, errors)
        references.check_context_stems(wfs, errors)
        return errors

    def assertKind(self, kind: str, **kw: object) -> list[str]:
        errors = self.errors(**kw)  # type: ignore[arg-type]
        self.assertTrue(any(e.endswith(f"[{kind}]") for e in errors), (kind, errors))
        return errors

    def with_entry(self, ctx: str, **fields: object) -> list[dict]:
        entries = _mr_entries()
        for e in entries:
            if e["context"] == ctx:
                e.update(fields)
                for k in [k for k, v in fields.items() if v is None]:
                    del e[k]
        return entries


_CS_MATRIX = """\
  build-m:
    name: build (${{ matrix.os }})
    strategy:
      matrix:
        os: [x]
    runs-on: ubuntu-latest
    steps:
      - run: echo m
"""


_RG_VERDICT = "python3 .github/ci/verify-manifest.py"
_RG_CHANGES = """\
  changes:
    runs-on: ubuntu-latest
    outputs:
      cheap: ${{ steps.c.outputs.cheap }}
      tests: ${{ steps.c.outputs.tests }}
      code: ${{ steps.c.outputs.code }}
      release_only: ${{ steps.c.outputs.release_only }}
    steps:
      - id: c
        run: python3 .github/ci/release_only.py
        continue-on-error: true
"""


def _rg_job(jid: str, steps: str, guard: str | None = None, needs: str | None = "[changes]", extra: str = "") -> str:
    out = f"  {jid}:\n"
    if guard is not None:
        out += f"    if: {guard}\n"
    if needs is not None:
        out += f"    needs: {needs}\n"
    out += "    runs-on: ubuntu-latest\n" + extra + "    steps:\n"
    return out + "".join(f"      {ln}\n" for ln in steps.splitlines())


def _rg_wf(jobs: str, changes: bool = True) -> str:
    head = "name: g\non: pull_request\npermissions:\n  contents: read\njobs:\n"
    return head + (_RG_CHANGES if changes else "") + jobs


_RG_DECIDE = f"- run: {_RG_VERDICT}\n"


class _GuardFixture(unittest.TestCase):
    """One workflow `g.yml` whose job `g` reports the required context `g`."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = self._tmp.name

    def errors(self, wf: str, entries: list | None = None, inline: dict | None = None,
               skips: dict | None = None, actions: dict | None = None, env_rows: dict | None = None) -> list[str]:
        _write(os.path.join(self.root, "workflows", "g.yml"), wf)
        errors: list[str] = []
        wfs = _load(self.root, errors)
        raw = entries if entries is not None else [{"context": "g", "disposition": "gate", "producer": "g.yml"}]
        typed = [e for e in (model.ManifestEntry.parse(r) for r in raw)
                 if isinstance(e, model.ManifestEntry)]
        required_guards.check_required_guards(
            wfs, typed, raw, errors, inline or {}, skips or {}, actions or {}, env_rows=env_rows or {}
        )
        return errors

    def kinds(self, wf: str, **kw: object) -> set[str]:
        return {e.rsplit("[", 1)[-1].rstrip("]") for e in self.errors(wf, **kw)}  # type: ignore[arg-type]

    def assertRefused(self, kind: str, wf: str, **kw: object) -> None:
        self.assertIn(kind, self.kinds(wf, **kw), (kind, self.errors(wf, **kw)))  # type: ignore[arg-type]

    def assertPasses(self, wf: str, **kw: object) -> None:
        self.assertEqual(self.errors(wf, **kw), [])  # type: ignore[arg-type]


_RG_UNADMITTED_JOB_GUARDS = (
    "github.actor == 'x'",
    "github.event.pull_request.author_association == 'OWNER'",
    "contains(github.event.pull_request.labels.*.name, 's')",
    "false",
    "true",
    "success()",
    "needs.changes.outputs.cheap == 'true' && github.ref == 'refs/heads/main'",
    "always()",
    "\"${{ needs.changes.outputs.cheap == 'true' }} \"",
    "needs.changes.outputs.code == 'true'",
    "needs.changes.outputs.cheap == 'true' || github.actor == 'x'",
    "needs.changes.outputs.cheap == 'true' && needs.changes.outputs.nope == 'true'",
)


_RG_CLASSIFY = "- id: cls\n  run: python3 .github/ci/change_class.py --code\n  continue-on-error: true\n"


_RG_MIRROR_A = "bash tools/a.sh"
_RG_MIRROR_B = "bash tools/b.sh"


_WC_CLAIMS = """\
cells:
  - package: ipe-runtime-rust
    target: lib
    platform: wasm32-unknown-unknown
    features: [wasm-client, debugger]
    owner: wasm-floor
    expect_tests: 3
  - package: ipe-runtime-rust
    target: {test: wasm_dom_paint}
    platform: wasm32-unknown-unknown
    features: [wasm-client]
    owner: wasm-floor
    expect_tests: 2
"""
_WC_ROOT = '[workspace]\nmembers = ["rt"]\n'
_WC_RT = '[package]\nname = "ipe-runtime-rust"\n\n[features]\ndefault = []\njson = []\nwasm-client = []\ndebugger = []\n'
_WC_GUARD = "        if: needs.changes.outputs.release_only != 'true'\n"
_WC_P = "cargo %s -p ipe-runtime-rust --target wasm32-unknown-unknown"
_WC_BUILD_B = _WC_P % "build" + " --no-default-features --features wasm-client,debugger"
_WC_BUILD_D = _WC_P % "build" + " --features json"
_WC_LEG_A = _WC_P % "clippy" + " --features wasm-client --all-targets -- -D warnings"
_WC_LEG_B = _WC_P % "clippy" + " --no-default-features --features wasm-client,debugger --all-targets -- -D warnings"
_WC_LEG_D = _WC_P % "clippy" + " --features json --lib -- -D warnings"


def _wc_step(run: str, extra: str = "") -> str:
    return f"      - {_WC_GUARD[8:]}{extra}        run: {run}\n"


def _wc_ci(*steps: str) -> str:
    return (
        "name: ci\non: [push]\njobs:\n  wasm-floor:\n    runs-on: ubuntu-latest\n    steps:\n"
        + "".join(steps)
    )


_WC_OK = (_wc_step(_WC_BUILD_B), _wc_step(_WC_BUILD_D), _wc_step(_WC_LEG_A), _wc_step(_WC_LEG_B), _wc_step(_WC_LEG_D))


_RCA_PG = "cargo clippy -p ipe-runtime-rust --features full,db-postgres --all-targets -- -D warnings"


_DG_GRAPH = """\
[graph]
all-features = false
no-default-features = false
features = ["full", "wasi_run"]
"""


_STALE_FLAGS = " ".join(f"-D {c}" for c in deny_stale.DENY_STALE_EXEMPTION_CODES)
_DENY_LINE = f"cargo deny check {_STALE_FLAGS} advisories bans licenses sources"


_REAL_REPO = os.path.dirname(os.path.dirname(HERE))
_INSTALL = "taiki-e/install-action@4cef1412cce204788f482e778a0b9187f9626a29"
_TOOLCHAIN_STEP = "- uses: ./.github/actions/rust-toolchain-pinned\n"
_TOOLCHAIN_TOML = '[toolchain]\nchannel = "1.98.1"\ncomponents = ["clippy"]\ntargets = ["wasm32-wasip1"]\n'


def _install_step(with_: str = "tool: cargo-deny@0.20.2\nfallback: none\n", uses: str = _INSTALL) -> str:
    return f"- uses: {uses}\n  with:\n" + textwrap.indent(with_, "    ")


_RF_WS = '[workspace]\nmembers = ["cli", "inspector"]\n'
_RF_CLI = (
    '[package]\nname = "ipe"\n[features]\nwasi_run = []\ntest-fixtures = []\n'
    '[dev-dependencies]\nipe-test-fixtures = { package = "ipe", path = ".", features = ["test-fixtures"] }\n'
)
_RF_INSPECTOR = '[package]\nname = "ipe-ffi-inspector"\n'



_AUDIT_RUN = "cargo audit --deny warnings --file Cargo.lock"



_DJ_RUNTIME = """\
[package]
name = "ipe-runtime-rust"

[dependencies]
serde = "1"
sqlx = { version = "0.8", optional = true }
wry = { version = "0.55", optional = true }
icu_casemap = { version = "2", optional = true }

[target.'cfg(target_arch = "wasm32")'.dependencies]
web-sys = { version = "0.3", optional = true }

[features]
default = []
db = ["dep:sqlx"]
full = ["db", "serde/derive"]
webview = ["dep:wry"]
locale = ["icu_casemap"]
wasm-client = ["web-sys", "web-sys?/Window"]
"""

_DJ_EXCEPTIONS = "".join(
    f'[[licenses.exceptions]]\ncrate = "{c}"\nallow = ["MPL-2.0"]\n\n'
    for c in ("cssparser", "cssparser-macros", "dtoa-short", "option-ext", "selectors")
)

_DJ_DENY = (
    '[graph]\nfeatures = ["full", "webview", "locale", "wasm-client"]\n\n'
    '[advisories]\nunsound = "all"\nunmaintained = "all"\nignore = []\n\n'
    "[licenses]\nallow = ["
    + ", ".join(f'"{x}"' for x in sorted(deny_emittable.DENY_LICENSE_ALLOW))
    + "]\nconfidence-threshold = 0.8\n\n"
    + _DJ_EXCEPTIONS
)
